//! Membership paths of the governed registry's block history.
//!
//! The registry appends the parent's hash in every `open` to a Merkle tree of depth 32 (leaf `i` is
//! the hash of block `i`) and keeps the root and the leaf count under each epoch it installs. A
//! path is built from the block hashes a node holds and checked by the registry's
//! `blockInHistory`. The normative text is bft-core docs/design/nb2-fresh-seals-block-history.md,
//! sections 3 and 6.

use alloy_primitives::{keccak256, B256, U256};
use reth_unicity_b1::{fixed_slot, history_epoch_slot};
use std::sync::{Mutex, PoisonError};

/// Depth of the tree.
pub const DEPTH: usize = 32;

/// Height of the subtrees whose roots [`BlockHistory`] keeps.
const CHUNK_HEIGHT: usize = 12;
/// Leaves of one kept subtree.
const CHUNK: u64 = 1 << CHUNK_HEIGHT;

/// Builds paths and remembers the roots of full subtrees of 4,096 blocks, so that only the first
/// request hashes the whole chain. The kept roots are derived data: every answer is compared with
/// the root the registry holds, and a mismatch (a reorganized block below a kept root) drops them.
#[derive(Debug, Default)]
pub struct BlockHistory {
    chunks: Mutex<Vec<B256>>,
}

impl BlockHistory {
    /// The path of block `number`, or the reason there is none.
    ///
    /// `word` reads a registry storage word and `hashes` the canonical block hashes of the range
    /// `start..end`; a shorter answer means the node doesn't hold them all. Without `epoch` the
    /// path is for the earliest recorded epoch that covers the block.
    pub fn prove<E>(
        &self,
        number: u64,
        epoch: Option<u64>,
        mut word: impl FnMut(U256) -> Result<U256, E>,
        mut hashes: impl FnMut(u64, u64) -> Result<Vec<B256>, E>,
    ) -> Result<Proof, ProofError<E>> {
        let (epoch, record) = covering(number, epoch, &mut word)?;
        for _ in 0..2 {
            let proof = self.path(number, epoch, record.count, &mut hashes)?;
            if proof.root == record.root {
                return Ok(proof);
            }
            self.chunks.lock().unwrap_or_else(PoisonError::into_inner).clear();
        }
        Err(ProofError::RootMismatch { epoch })
    }

    fn path<E>(
        &self,
        number: u64,
        epoch: u64,
        count: u64,
        hashes: &mut impl FnMut(u64, u64) -> Result<Vec<B256>, E>,
    ) -> Result<Proof, ProofError<E>> {
        let mut read = |start: u64, end: u64| {
            let got = hashes(start, end).map_err(ProofError::Provider)?;
            if got.len() as u64 == end - start {
                Ok(got)
            } else {
                Err(ProofError::MissingBlocks { start, end })
            }
        };
        let full = (count / CHUNK) as usize;
        let mut top = {
            let mut chunks = self.chunks.lock().unwrap_or_else(PoisonError::into_inner);
            while chunks.len() < full {
                let start = chunks.len() as u64 * CHUNK;
                chunks.push(fold(read(start, start + CHUNK)?, 0, 0, CHUNK_HEIGHT).0);
            }
            chunks[..full].to_vec()
        };
        let rest = read(full as u64 * CHUNK, count)?;
        if !rest.is_empty() {
            top.push(fold(rest, 0, 0, CHUNK_HEIGHT).0);
        }
        let first = number / CHUNK * CHUNK;
        let leaves = read(first, count.min(first + CHUNK))?;
        let at = (number - first) as usize;
        let block_hash = leaves[at];
        let (_, mut siblings) = fold(leaves, at, 0, CHUNK_HEIGHT);
        let (root, upper) = fold(top, (number / CHUNK) as usize, CHUNK_HEIGHT, DEPTH);
        siblings.extend(upper);
        Ok(Proof { epoch, count, root, block_hash, siblings })
    }
}

/// Whether a registry with `count` leaves has the hash of every block up to `parent` and no other:
/// leaf `i` is the hash of block `i`, so after a block's `open` there is one leaf for its parent
/// and one for each block before that.
pub fn covers_parent(count: U256, parent: u64) -> bool {
    count == U256::from(parent) + U256::from(1)
}

/// A block's membership path under the record of one epoch.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Proof {
    /// The epoch whose record the path is for.
    pub epoch: u64,
    /// Blocks the record covers: `0..count`.
    pub count: u64,
    /// The recorded root.
    pub root: B256,
    /// Hash of the requested block.
    pub block_hash: B256,
    /// The sibling at each height, leaf level first: [`DEPTH`] words.
    pub siblings: Vec<B256>,
}

/// Why there is no path.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum ProofError<E> {
    /// The epoch has no record, because the registry never installed it.
    #[error("epoch {0} has no block history record")]
    NoRecord(u64),
    /// The named epoch was installed before the block.
    #[error("the record of epoch {epoch} covers blocks below {count}, not block {number}")]
    NotCovered {
        /// Requested block.
        number: u64,
        /// Requested epoch.
        epoch: u64,
        /// Blocks its record covers.
        count: u64,
    },
    /// No epoch has been installed after the block yet.
    #[error("no epoch installed after block {0} is recorded yet")]
    NotCoveredYet(u64),
    /// The node doesn't hold every block hash the record covers.
    #[error("the node does not hold all blocks of {start}..{end}")]
    MissingBlocks {
        /// First block of the range.
        start: u64,
        /// End of the range, exclusive.
        end: u64,
    },
    /// The node's blocks and its registry state disagree.
    #[error("the node's blocks do not give the root recorded for epoch {epoch}")]
    RootMismatch {
        /// Epoch of the record.
        epoch: u64,
    },
    /// Reading the node's data failed.
    #[error("{0}")]
    Provider(E),
}

struct Record {
    root: B256,
    count: u64,
}

/// The record to prove against: the named epoch's, or the earliest one that covers `number`.
fn covering<E>(
    number: u64,
    epoch: Option<u64>,
    word: &mut impl FnMut(U256) -> Result<U256, E>,
) -> Result<(u64, Record), ProofError<E>> {
    if let Some(epoch) = epoch {
        let r = record(word, epoch)?;
        return match r.count {
            0 => Err(ProofError::NoRecord(epoch)),
            count if number >= count => Err(ProofError::NotCovered { number, epoch, count }),
            _ => Ok((epoch, r)),
        }
    }
    let mut bound = |name| word(fixed_slot(name)).map_err(ProofError::Provider);
    // Counts never decrease with the epoch, and the genesis epoch has no record (count zero).
    let mut below: u64 = bound("b1.genesisEpoch")?.saturating_to();
    let mut covers: u64 = bound("b1.importedTipEpoch")?.saturating_to();
    let mut found = record(word, covers)?;
    if covers <= below || number >= found.count {
        return Err(ProofError::NotCoveredYet(number));
    }
    while covers - below > 1 {
        let middle = below + (covers - below) / 2;
        let r = record(word, middle)?;
        if number < r.count {
            (covers, found) = (middle, r);
        } else {
            below = middle;
        }
    }
    Ok((covers, found))
}

/// Reads the record of `epoch`; the count is zero if there is none.
fn record<E>(
    word: &mut impl FnMut(U256) -> Result<U256, E>,
    epoch: u64,
) -> Result<Record, ProofError<E>> {
    let mut field = |f| word(history_epoch_slot(epoch, f)).map_err(ProofError::Provider);
    Ok(Record { root: field(0)?.into(), count: field(1)?.saturating_to() })
}

/// Hashes `nodes` of height `from` up to one node of height `to`, padding with empty subtrees.
/// Returns that node and the siblings on the way up from position `at`.
fn fold(mut nodes: Vec<B256>, mut at: usize, from: usize, to: usize) -> (B256, Vec<B256>) {
    let mut empty = (0..from).fold(B256::ZERO, |z, _| hash(z, z));
    let mut siblings = Vec::with_capacity(to - from);
    for _ in from..to {
        siblings.push(nodes.get(at ^ 1).copied().unwrap_or(empty));
        at /= 2;
        nodes = nodes
            .chunks(2)
            .map(|pair| hash(pair[0], pair.get(1).copied().unwrap_or(empty)))
            .collect();
        empty = hash(empty, empty);
    }
    (nodes.first().copied().unwrap_or(empty), siblings)
}

fn hash(left: B256, right: B256) -> B256 {
    keccak256([left.0, right.0].concat())
}
