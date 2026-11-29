//! The fallback handoff through a whole `BasicPayloadJob` (bft-core#1355).
//!
//! The job generator fixes the job's deadline at creation, before the worker acquires a build
//! permit. A builder that retains a finished fallback hands it to the resolver with that deadline
//! as its release; the resolver delivers it then, deterministically, unless a speculative build
//! finished first. The cases: a worker that never gets its permit before the deadline, a
//! finalization that straddles the handoff, a first poll after expiry, and a build that finishes
//! in time.

use alloy_consensus::{Block, Header};
use alloy_primitives::{B256, U256};
use alloy_rpc_types_engine::{PayloadAttributes, PayloadId};
use reth_basic_payload_builder::{
    BasicPayloadJobGenerator, BasicPayloadJobGeneratorConfig, BuildArguments, BuildOutcome,
    MissingPayloadBehaviour, PayloadBuilder, PayloadConfig,
};

use reth_ethereum_primitives::TransactionSigned;
use reth_payload_builder::{BuildNewPayload, EthBuiltPayload, PayloadJob, PayloadJobGenerator};
use reth_payload_builder_primitives::PayloadBuilderError;
use reth_payload_primitives::PayloadKind;
use reth_primitives_traits::{Block as _, RecoveredBlock};
use reth_provider::test_utils::MockEthProvider;
use reth_tasks::Runtime;
use std::{
    sync::Arc,
    time::{Duration, Instant},
};

const SPECULATIVE: u64 = 1;
const FALLBACK: u64 = 2;

/// A payload told apart by its block number.
fn payload(number: u64) -> EthBuiltPayload {
    let block = Block::<TransactionSigned> {
        header: Header { number, ..Default::default() },
        body: Default::default(),
    };
    EthBuiltPayload::new(
        Arc::new(RecoveredBlock::new_sealed(block.seal_slow(), vec![])),
        U256::ZERO,
        None,
        None,
    )
}

/// Every speculative build takes `build`; the retained fallback is released at the job deadline.
#[derive(Clone, Debug)]
struct Slow {
    build: Duration,
}

impl PayloadBuilder for Slow {
    type Attributes = PayloadAttributes;
    type BuiltPayload = EthBuiltPayload;

    fn try_build(
        &self,
        args: BuildArguments<Self::Attributes, Self::BuiltPayload>,
    ) -> Result<BuildOutcome<Self::BuiltPayload>, PayloadBuilderError> {
        std::thread::sleep(self.build);
        Ok(BuildOutcome::Better { payload: payload(SPECULATIVE), cached_reads: args.cached_reads })
    }

    fn on_missing_payload(
        &self,
        args: BuildArguments<Self::Attributes, Self::BuiltPayload>,
    ) -> MissingPayloadBehaviour<Self::BuiltPayload> {
        let release = args.config.deadline.expect("the generator fixes the job deadline");
        MissingPayloadBehaviour::Fallback { payload: payload(FALLBACK), release }
    }

    fn build_empty_payload(
        &self,
        _config: PayloadConfig<Self::Attributes>,
    ) -> Result<Self::BuiltPayload, PayloadBuilderError> {
        Ok(payload(3))
    }
}

struct Fixture {
    generator: BasicPayloadJobGenerator<MockEthProvider, Slow>,
    parent: B256,
}

fn fixture(build: Duration, deadline: Duration) -> Fixture {
    let provider = MockEthProvider::default();
    let parent = B256::repeat_byte(0x11);
    provider.add_header(parent, Header::default());
    let config = BasicPayloadJobGeneratorConfig::default()
        .deadline(deadline)
        .interval(Duration::from_secs(60))
        .max_payload_tasks(1);
    Fixture {
        generator: BasicPayloadJobGenerator::with_builder(
            provider,
            Runtime::test(),
            config,
            Slow { build },
        ),
        parent,
    }
}

impl Fixture {
    fn job(&self, n: u8) -> reth_basic_payload_builder::BasicPayloadJob<Slow> {
        let now =
            std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs();
        let attributes = PayloadAttributes {
            timestamp: now,
            prev_randao: B256::repeat_byte(n),
            ..Default::default()
        };
        self.generator
            .new_payload_job(
                BuildNewPayload {
                    attributes,
                    parent_hash: self.parent,
                    resources: Default::default(),
                },
                PayloadId::new([n; 8]),
            )
            .unwrap()
    }
}

async fn resolve(job: &mut reth_basic_payload_builder::BasicPayloadJob<Slow>) -> (u64, Duration) {
    let started = Instant::now();
    let (fut, _) = job.resolve_kind(PayloadKind::Earliest);
    let p = fut.await.unwrap();
    (p.block().header().number, started.elapsed())
}

/// The only build permit is held by another job's long build: this job's worker never starts
/// before its deadline, and the handoff gets the fallback at that deadline.
#[tokio::test(flavor = "multi_thread")]
async fn a_held_permit_yields_the_fallback_at_the_deadline() {
    let f = fixture(Duration::from_secs(2), Duration::from_millis(300));
    let _holder = f.job(1);
    let mut job = f.job(2);
    let (number, elapsed) = resolve(&mut job).await;
    assert_eq!(number, FALLBACK);
    assert!(elapsed >= Duration::from_millis(250), "released at the deadline: {elapsed:?}");
    assert!(elapsed < Duration::from_millis(1500), "not after the speculative build: {elapsed:?}");
}

/// A finalization that straddles the handoff (it ends after the deadline) does not win: the
/// fallback resolves at the deadline.
#[tokio::test(flavor = "multi_thread")]
async fn a_build_straddling_the_handoff_loses_to_the_fallback() {
    let f = fixture(Duration::from_millis(800), Duration::from_millis(300));
    let mut job = f.job(3);
    let (number, elapsed) = resolve(&mut job).await;
    assert_eq!(number, FALLBACK);
    assert!(elapsed < Duration::from_millis(700), "{elapsed:?}");
}

/// The first resolve arrives after the deadline, with the build still running: the fallback
/// resolves at once.
#[tokio::test(flavor = "multi_thread")]
async fn a_first_poll_after_expiry_gets_the_fallback_at_once() {
    let f = fixture(Duration::from_millis(1200), Duration::from_millis(200));
    let mut job = f.job(4);
    tokio::time::sleep(Duration::from_millis(400)).await;
    let (number, elapsed) = resolve(&mut job).await;
    assert_eq!(number, FALLBACK);
    assert!(elapsed < Duration::from_millis(200), "{elapsed:?}");
}

/// A build that finishes before the deadline wins the handoff over the fallback.
#[tokio::test(flavor = "multi_thread")]
async fn a_build_finished_in_time_wins() {
    let f = fixture(Duration::from_millis(50), Duration::from_millis(600));
    let mut job = f.job(5);
    let (number, elapsed) = resolve(&mut job).await;
    assert_eq!(number, SPECULATIVE);
    assert!(elapsed < Duration::from_millis(500), "{elapsed:?}");
}

const EMPTY: u64 = 3;

/// The first worker publishes its fallback only after the handoff: the resolver, which started a
/// separate empty build, watches the job's fallback slot.
#[derive(Clone, Debug)]
struct Publishing {
    slot: Arc<tokio::sync::watch::Sender<Option<EthBuiltPayload>>>,
    /// When the worker publishes its fallback, into its attempt.
    publish_after: Duration,
    /// The fallback release, from the handoff (`None`: the job deadline).
    release_after: Option<Duration>,
}

impl PayloadBuilder for Publishing {
    type Attributes = PayloadAttributes;
    type BuiltPayload = EthBuiltPayload;

    fn try_build(
        &self,
        args: BuildArguments<Self::Attributes, Self::BuiltPayload>,
    ) -> Result<BuildOutcome<Self::BuiltPayload>, PayloadBuilderError> {
        // the fallback is finished and published 100 ms into the attempt; speculation and its
        // finalization are then held far past the deadline
        std::thread::sleep(self.publish_after);
        self.slot.send_replace(Some(payload(FALLBACK)));
        std::thread::sleep(Duration::from_secs(2));
        Ok(BuildOutcome::Better { payload: payload(SPECULATIVE), cached_reads: args.cached_reads })
    }

    fn on_missing_payload(
        &self,
        args: BuildArguments<Self::Attributes, Self::BuiltPayload>,
    ) -> MissingPayloadBehaviour<Self::BuiltPayload> {
        let deadline = args.config.deadline.expect("the generator fixes the job deadline");
        let release =
            self.release_after.map_or(deadline, |after| (Instant::now() + after).min(deadline));
        if let Some(payload) = self.slot.borrow().clone() {
            return MissingPayloadBehaviour::Fallback { payload, release };
        }
        // no fallback yet: a separate empty build, itself held past the deadline
        MissingPayloadBehaviour::RacePayloadUntil {
            job: Box::new(|| {
                std::thread::sleep(Duration::from_secs(2));
                Ok(payload(EMPTY))
            }),
            release,
            published: Some(self.slot.subscribe()),
        }
    }

    fn build_empty_payload(
        &self,
        _config: PayloadConfig<Self::Attributes>,
    ) -> Result<Self::BuiltPayload, PayloadBuilderError> {
        Ok(payload(EMPTY))
    }
}

/// The handoff comes before the first worker has published its fallback, so the resolver starts
/// a separate empty build. The worker publishes a valid fallback before the deadline while both
/// the empty build and the speculative finalization are still held: the handoff returns the
/// published fallback at the deadline.
#[tokio::test(flavor = "multi_thread")]
async fn a_fallback_published_after_the_handoff_wins_at_the_deadline() {
    let provider = MockEthProvider::default();
    let parent = B256::repeat_byte(0x22);
    provider.add_header(parent, Header::default());
    let config = BasicPayloadJobGeneratorConfig::default()
        .deadline(Duration::from_millis(400))
        .interval(Duration::from_secs(60))
        .max_payload_tasks(1);
    let slot = Arc::new(tokio::sync::watch::Sender::new(None));
    let generator = BasicPayloadJobGenerator::with_builder(
        provider,
        Runtime::test(),
        config,
        Publishing {
            slot: slot.clone(),
            publish_after: Duration::from_millis(100),
            release_after: None,
        },
    );
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs();
    let attributes = PayloadAttributes { timestamp: now, ..Default::default() };
    let mut job = generator
        .new_payload_job(
            BuildNewPayload { attributes, parent_hash: parent, resources: Default::default() },
            PayloadId::new([9; 8]),
        )
        .unwrap();
    let started = Instant::now();
    // the handoff, before the worker publishes
    let (fut, _) = job.resolve_kind(PayloadKind::Earliest);
    assert!(slot.borrow().is_none(), "the handoff came before the fallback was published");
    let p = fut.await.unwrap();
    let elapsed = started.elapsed();
    assert_eq!(p.block().header().number, FALLBACK, "the published fallback, not the empty build");
    assert!(elapsed >= Duration::from_millis(350), "at the deadline: {elapsed:?}");
    assert!(elapsed < Duration::from_millis(1500), "while both builds are still held: {elapsed:?}");
}

/// The fallback release (100 ms) comes before the deadline (800 ms), and the worker publishes
/// between them (at about 300 ms), while the separate empty build and the speculative
/// finalization are both held for 2 s: the publication wakes the resolver, which returns it then.
#[tokio::test(flavor = "multi_thread")]
async fn a_publication_after_the_release_wakes_the_resolver() {
    let provider = MockEthProvider::default();
    let parent = B256::repeat_byte(0x33);
    provider.add_header(parent, Header::default());
    let config = BasicPayloadJobGeneratorConfig::default()
        .deadline(Duration::from_millis(800))
        .interval(Duration::from_secs(60))
        .max_payload_tasks(1);
    let slot = Arc::new(tokio::sync::watch::Sender::new(None));
    let generator = BasicPayloadJobGenerator::with_builder(
        provider,
        Runtime::test(),
        config,
        Publishing {
            slot: slot.clone(),
            publish_after: Duration::from_millis(300),
            release_after: Some(Duration::from_millis(100)),
        },
    );
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs();
    let attributes = PayloadAttributes { timestamp: now, ..Default::default() };
    let mut job = generator
        .new_payload_job(
            BuildNewPayload { attributes, parent_hash: parent, resources: Default::default() },
            PayloadId::new([10; 8]),
        )
        .unwrap();
    let started = Instant::now();
    let (fut, _) = job.resolve_kind(PayloadKind::Earliest);
    assert!(slot.borrow().is_none());
    let p = fut.await.unwrap();
    let elapsed = started.elapsed();
    assert_eq!(p.block().header().number, FALLBACK);
    assert!(elapsed >= Duration::from_millis(250), "after the publication: {elapsed:?}");
    assert!(elapsed < Duration::from_millis(700), "woken by it, before the deadline: {elapsed:?}");
}
