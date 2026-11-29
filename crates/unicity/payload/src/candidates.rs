//! The local payload-builder policy for the bridge-receipt limit (bft-core#1355).
//!
//! A candidate refused by the receipt limit has already executed. Without a bound, a stream of
//! such candidates could keep a builder busy and starve independent senders. The policy here is
//! local to the builder; validators evaluate the actual block without it:
//!
//! - **Skipped-work budget.** Every attempt of one payload job draws on one finite budget. Before
//!   execution a candidate reserves its declared gas limit. A commit or a refusal before execution
//!   releases the reservation; a candidate that executed and was skipped keeps the charge.
//!   Candidates that exceed the remaining budget are not launched, and an exhausted budget stops
//!   selection. The budget admits at least one probe at the job's full ordinary capacity.
//! - **Selection cutoff.** Each job has a monotonic cutoff before its deadline; at the cutoff
//!   selection stops and the valid prefix is finished. The payload job keeps its best finished
//!   payload (an empty one with the system prefix at least), which is what a late resolve gets.
//! - **Sender rotation.** The first affordable probe of every attempt goes to the sender at the
//!   head of a rotating queue kept across attempts and jobs; new senders join behind waiting ones,
//!   and nonce order within a sender is kept. The queue is a bounded window over every eligible
//!   sender: a discovery cursor walks the full sender set in address order, and while senders wait
//!   outside the window a served sender leaves it, so the next one past the cursor enters. Every
//!   eligible sender reaches the head within one pass over the whole set.
//! - **Refusal memory.** A receipt-limit refusal is remembered, in bounded memory, under the
//!   transaction hash, the bound environment (parent and commitment) and the ordered committed
//!   prefix. The same candidate on the same prefix is not executed again; a different parent,
//!   prefix or replacement transaction is. A refusal never removes a transaction from the pool.

use alloy_primitives::{keccak256, Address, B256};
use alloy_rpc_types_engine::PayloadId;
use reth_ethereum_payload_builder::{CandidateOutcome, CandidatePolicy};
use reth_transaction_pool::{
    error::InvalidPoolTransactionError, BestTransactions, PoolTransaction, TransactionPool,
    ValidPoolTransaction,
};
use reth_unicity_execution::bridge_receipts::BridgeReceiptLimitExceeded;
use std::{
    collections::{HashMap, HashSet, VecDeque},
    fmt,
    sync::{Arc, Mutex, MutexGuard},
    time::{Duration, Instant},
};

/// Live jobs tracked before expired ones are evicted.
pub const MAX_TRACKED_JOBS: usize = 64;
/// The hard bound on tracked live jobs.
pub const MAX_LIVE_JOBS: usize = 1024;
/// Remembered receipt-limit refusals.
pub const MAX_REMEMBERED_REFUSALS: usize = 4096;
/// Senders in the rotation queue.
pub const MAX_ROTATION_SENDERS: usize = 4096;
/// The job budget in multiples of its ordinary capacity.
pub const BUDGET_CAPACITY_MULTIPLE: u64 = 2;

/// The builder's shared candidate book: budgets per job, refusal memory and the rotation queue.
#[derive(Clone, Debug, Default)]
pub struct CandidateBook {
    inner: Arc<Mutex<Book>>,
}

#[derive(Default)]
struct Book {
    jobs: HashMap<PayloadId, JobBudget>,
    /// Each live job's fallback slot: a `watch::Sender<Option<P>>`, type-erased (the book is
    /// payload-agnostic). A resolver that handed off before the first attempt finished its
    /// fallback watches the slot, so a fallback published after the handoff is still delivered.
    fallbacks: HashMap<PayloadId, Box<dyn FallbackSlot>>,
    refusals: VecDeque<RefusalKey>,
    refused: HashSet<RefusalKey>,
    rotation: VecDeque<Address>,
    /// The last sender enrolled from the pool's sender set (address order, wrapping).
    cursor: Option<Address>,
    /// The window bound (`MAX_ROTATION_SENDERS`; smaller in tests).
    bound: Option<usize>,
}

/// A job's type-erased fallback slot (a `watch::Sender<Option<P>>`).
trait FallbackSlot: Send {
    fn as_any(&self) -> &dyn std::any::Any;
    /// A resolver holds a receiver on it.
    fn subscribed(&self) -> bool;
}

impl<P: Send + Sync + 'static> FallbackSlot for tokio::sync::watch::Sender<Option<P>> {
    fn as_any(&self) -> &dyn std::any::Any {
        self
    }

    fn subscribed(&self) -> bool {
        self.receiver_count() > 0
    }
}

#[derive(Clone, Copy, Debug)]
struct JobBudget {
    remaining: u64,
    started: Instant,
    cutoff: Instant,
    /// The job's deadline: until then a retry finds this budget.
    expires: Instant,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
struct RefusalKey {
    tx: B256,
    env: B256,
    prefix: B256,
}

impl fmt::Debug for Book {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Book")
            .field("jobs", &self.jobs.len())
            .field("fallbacks", &self.fallbacks.len())
            .field("refusals", &self.refusals.len())
            .field("rotation", &self.rotation.len())
            .finish()
    }
}

impl CandidateBook {
    /// A book whose rotation window holds at most `bound` senders (tests; the default is
    /// [`MAX_ROTATION_SENDERS`]).
    pub fn with_rotation_bound(bound: usize) -> Self {
        let book = Self::default();
        book.lock().bound = Some(bound.max(1));
        book
    }

    fn lock(&self) -> MutexGuard<'_, Book> {
        self.inner.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// The policy of one attempt of job `job`, bound to environment `env` (parent hash and
    /// commitment). The job's budget and cutoff are created by its first attempt and live as long
    /// as the job (until `deadline`, the job's absolute deadline as its generator fixed it at
    /// creation): a retry of a live job always finds its own budget. The cutoff never falls after
    /// that deadline.
    /// Only expired jobs are evicted; past [`MAX_TRACKED_JOBS`] live jobs a new job is still
    /// tracked, up to [`MAX_LIVE_JOBS`], and beyond that it gets no budget (it builds its
    /// fallback and nothing speculative).
    pub fn attempt(
        &self,
        job: PayloadId,
        env: B256,
        ordinary_capacity: u64,
        cutoff: Duration,
        deadline: Instant,
    ) -> JobPolicy {
        let mut book = self.lock();
        let now = Instant::now();
        if !book.jobs.contains_key(&job) && book.jobs.len() >= MAX_TRACKED_JOBS {
            book.jobs.retain(|_, b| b.expires > now);
            let live: Vec<PayloadId> = book.jobs.keys().copied().collect();
            // a slot a resolver is subscribed to stays (the resolver of a handoff that preceded its
            // job's first attempt watches it), whichever job triggered the cleanup
            book.fallbacks.retain(|id, slot| *id == job || live.contains(id) || slot.subscribed());
        }
        if book.jobs.contains_key(&job) || book.jobs.len() < MAX_LIVE_JOBS {
            book.jobs.entry(job).or_insert_with(|| JobBudget {
                remaining: ordinary_capacity.saturating_mul(BUDGET_CAPACITY_MULTIPLE),
                started: now,
                cutoff: (now + cutoff).min(deadline).max(now),
                expires: deadline.max(now),
            });
        }
        JobPolicy { book: self.clone(), job, env, prefix: Mutex::new(env) }
    }

    /// The remaining budget of `job`.
    pub fn remaining(&self, job: PayloadId) -> u64 {
        self.lock().jobs.get(&job).map(|b| b.remaining).unwrap_or(0)
    }

    /// The rotation queue, head first (diagnostics and tests).
    pub fn rotation(&self) -> Vec<Address> {
        self.lock().rotation.iter().copied().collect()
    }

    /// The fallback slot of `job`, created empty on first use.
    fn slot<P: Clone + Send + Sync + 'static>(
        book: &mut Book,
        job: PayloadId,
    ) -> &tokio::sync::watch::Sender<Option<P>> {
        let entry = book
            .fallbacks
            .entry(job)
            .or_insert_with(|| Box::new(tokio::sync::watch::Sender::<Option<P>>::new(None)));
        if entry.as_any().downcast_ref::<tokio::sync::watch::Sender<Option<P>>>().is_none() {
            *entry = Box::new(tokio::sync::watch::Sender::<Option<P>>::new(None));
        }
        entry
            .as_any()
            .downcast_ref::<tokio::sync::watch::Sender<Option<P>>>()
            .expect("just inserted")
    }

    /// Whether `job` still has a fallback slot (tests).
    pub fn has_fallback_slot(&self, job: PayloadId) -> bool {
        self.lock().fallbacks.contains_key(&job)
    }

    /// A watch on `job`'s fallback slot: it sees a fallback the first attempt publishes later.
    pub fn watch_fallback<P: Clone + Send + Sync + 'static>(
        &self,
        job: PayloadId,
    ) -> tokio::sync::watch::Receiver<Option<P>> {
        Self::slot::<P>(&mut self.lock(), job).subscribe()
    }

    /// Keeps `payload`, a finished payload of `job` with its system prefix, as the job's fallback.
    pub fn keep_fallback<P: Clone + Send + Sync + 'static>(&self, job: PayloadId, payload: P) {
        Self::slot::<P>(&mut self.lock(), job).send_replace(Some(payload));
    }

    /// When the handoff may take `job`'s finished fallback instead of its in-flight build: one
    /// selection window after the cutoff (the finalization allowance), never past the job's
    /// deadline. Until then a resolve without a best payload waits for the in-flight attempt.
    pub fn fallback_release(&self, job: PayloadId) -> Option<Instant> {
        self.lock().jobs.get(&job).map(|b| (b.cutoff + (b.cutoff - b.started)).min(b.expires))
    }

    /// The finished fallback of `job`, if one was kept.
    pub fn fallback<P: Clone + Send + Sync + 'static>(&self, job: PayloadId) -> Option<P> {
        Self::slot::<P>(&mut self.lock(), job).borrow().clone()
    }

    /// Wraps the pool's fee order so the first affordable probe goes to the rotating sender.
    ///
    /// Discovery reads every sender of the pool (`pool.unique_senders`), not a window of the fee
    /// order, so a sender below any number of better-paying transactions still joins the queue
    /// (behind the waiting senders) and reaches its head. The head sender's lowest pending
    /// transaction is the probe; the fee order then follows, and that transaction is not offered
    /// twice. Senders that left the pool leave the queue.
    pub fn rotate<P, I>(&self, pool: &P, inner: I, budget: u64) -> RotatingBest<I>
    where
        P: TransactionPool,
        I: BestTransactions<Item = Arc<ValidPoolTransaction<P::Transaction>>>,
    {
        let senders = pool.unique_senders();
        let mut book = self.lock();
        let bound = book.bound.unwrap_or(MAX_ROTATION_SENDERS);
        book.rotation.retain(|s| senders.contains(s));
        let enrolled: HashSet<Address> = book.rotation.iter().copied().collect();
        let mut fresh: Vec<Address> =
            senders.iter().filter(|s| !enrolled.contains(*s)).copied().collect();
        fresh.sort();
        // continue after the cursor, wrapping: the whole sender set is walked, not its prefix
        if let Some(cursor) = book.cursor {
            let split = fresh.partition_point(|s| *s <= cursor);
            fresh.rotate_left(split);
        }
        let mut outside = fresh.into_iter();
        let mut waiting = outside.len();
        while book.rotation.len() < bound {
            let Some(sender) = outside.next() else { break };
            book.rotation.push_back(sender);
            book.cursor = Some(sender);
            waiting -= 1;
        }
        let probe_of = |sender: Address| {
            pool.get_pending_transactions_by_sender(sender)
                .into_iter()
                .min_by_key(|tx| tx.nonce())
                .filter(|tx| tx.gas_limit() <= budget)
        };
        let mut first = None;
        for position in 0..book.rotation.len() {
            let sender = book.rotation[position];
            if let Some(tx) = probe_of(sender) {
                first = Some(tx);
                book.rotation.remove(position);
                // with senders waiting outside the full window the served sender leaves it (it
                // re-enters when the cursor comes round); otherwise it goes to the back
                if waiting == 0 {
                    book.rotation.push_back(sender);
                }
                break;
            }
        }
        // A full window with no affordable pending head (queued-only senders, say) frees no slot:
        // discovery then advances past it along the cursor, at most one window's worth of senders
        // per pass, and the first waiting sender with an affordable pending head gets the probe.
        // The window keeps its members; the served sender is not enrolled while others wait.
        if first.is_none() {
            for sender in outside.take(bound) {
                book.cursor = Some(sender);
                if let Some(tx) = probe_of(sender) {
                    first = Some(tx);
                    break;
                }
            }
        }
        let first_hash = first.as_ref().map(|tx| *tx.hash());
        RotatingBest { inner, first, first_hash }
    }
}

/// The policy of one payload attempt.
#[derive(Debug)]
pub struct JobPolicy {
    book: CandidateBook,
    job: PayloadId,
    env: B256,
    /// `keccak(prefix ‖ tx)` over the committed candidates, starting at the environment.
    prefix: Mutex<B256>,
}

impl JobPolicy {
    fn prefix(&self) -> B256 {
        *self.prefix.lock().unwrap_or_else(|p| p.into_inner())
    }

    fn with_budget<R>(&self, f: impl FnOnce(&mut JobBudget) -> R) -> Option<R> {
        self.book.lock().jobs.get_mut(&self.job).map(f)
    }
}

impl CandidatePolicy for JobPolicy {
    fn should_stop(&self) -> bool {
        self.with_budget(|b| b.remaining == 0 || Instant::now() >= b.cutoff).unwrap_or(true)
    }

    fn admit(&self, tx_hash: B256, _sender: Address, gas_limit: u64) -> Result<(), u64> {
        let key = RefusalKey { tx: tx_hash, env: self.env, prefix: self.prefix() };
        let mut book = self.book.lock();
        let remembered = book.refused.contains(&key);
        let Some(budget) = book.jobs.get_mut(&self.job) else { return Err(0) };
        if remembered {
            metrics::counter!("unicity_builder_receipt_limit_remembered_total").increment(1);
            return Err(budget.remaining);
        }
        if gas_limit > budget.remaining {
            return Err(budget.remaining);
        }
        budget.remaining -= gas_limit;
        Ok(())
    }

    fn settle(&self, tx_hash: B256, gas_limit: u64, outcome: CandidateOutcome<'_>) {
        let executed_and_skipped = match outcome {
            CandidateOutcome::Committed => {
                let mut prefix = self.prefix.lock().unwrap_or_else(|p| p.into_inner());
                let mut preimage = [0u8; 64];
                preimage[..32].copy_from_slice(prefix.as_slice());
                preimage[32..].copy_from_slice(tx_hash.as_slice());
                *prefix = keccak256(preimage);
                false
            }
            CandidateOutcome::RefusedBeforeExecution => false,
            CandidateOutcome::Refused(error) => {
                BridgeReceiptLimitExceeded::from_invalid_tx(error).is_some()
            }
        };
        if !executed_and_skipped {
            self.with_budget(|b| b.remaining = b.remaining.saturating_add(gas_limit));
            return;
        }
        metrics::counter!("unicity_builder_receipt_limit_skips_total").increment(1);
        metrics::counter!("unicity_builder_skipped_work_gas_total").increment(gas_limit);
        let key = RefusalKey { tx: tx_hash, env: self.env, prefix: self.prefix() };
        let mut book = self.book.lock();
        if book.refused.insert(key) {
            book.refusals.push_back(key);
            if book.refusals.len() > MAX_REMEMBERED_REFUSALS &&
                let Some(old) = book.refusals.pop_front()
            {
                book.refused.remove(&old);
            }
        }
    }
}

/// The pool's fee order with one rotating probe first.
#[derive(Debug)]
pub struct RotatingBest<I: Iterator> {
    inner: I,
    first: Option<I::Item>,
    /// The probe's hash: the fee order's copy of it is skipped.
    first_hash: Option<B256>,
}

impl<I, T> Iterator for RotatingBest<I>
where
    I: BestTransactions<Item = Arc<ValidPoolTransaction<T>>>,
    T: PoolTransaction,
{
    type Item = Arc<ValidPoolTransaction<T>>;

    fn next(&mut self) -> Option<Self::Item> {
        if let Some(first) = self.first.take() {
            return Some(first);
        }
        loop {
            let tx = self.inner.next()?;
            if Some(*tx.hash()) != self.first_hash {
                return Some(tx);
            }
        }
    }
}

impl<I, T> BestTransactions for RotatingBest<I>
where
    I: BestTransactions<Item = Arc<ValidPoolTransaction<T>>>,
    T: PoolTransaction,
{
    fn mark_invalid(&mut self, transaction: &Self::Item, kind: InvalidPoolTransactionError) {
        self.inner.mark_invalid(transaction, kind);
    }

    fn no_updates(&mut self) {
        self.inner.no_updates();
    }

    fn set_skip_blobs(&mut self, skip_blobs: bool) {
        self.inner.set_skip_blobs(skip_blobs);
    }
}

/// The environment key of a job: its parent and its root-input commitment.
pub fn environment_key(parent: B256, commitment: B256) -> B256 {
    let mut preimage = [0u8; 64];
    preimage[..32].copy_from_slice(parent.as_slice());
    preimage[32..].copy_from_slice(commitment.as_slice());
    keccak256(preimage)
}
