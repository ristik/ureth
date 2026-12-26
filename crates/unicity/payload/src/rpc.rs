//! The `engine_forkchoiceUpdatedWithSealV1`, `engine_getPayloadWithSealV1` and
//! `engine_newPayloadWithSealV1` siblings.
//!
//! This is a jsonrpsee trait in the `engine` namespace, separate from reth's own
//! [`reth_rpc_api::EngineApiServer`], so the fork adds methods without editing an upstream file. It
//! is shaped after `EngineApiInner` in `reth_rpc_engine_api`: the same provider, consensus handle
//! and shared node state.
//!
//! The three seal methods are reachable and advertised. Stock `newPayload` versions are withheld
//! because they cannot perform the authenticated seal preflight in M1.
//!
//! # Order
//!
//! The handler runs the D2 build flow in this order:
//!
//! 1. decode `sealBuildInput.rootInput` through the single canonical [`RootInputV2`] codec;
//! 2. resolve `forkchoiceState.headBlockHash` from the provider, where absence is SYNCING;
//! 3. bind the decoded input to that parent through the U3a entry points;
//! 4. build the [`UnicityEvmConfig`] and [`ResolvedPayloadJob`] with the node's published
//!    [`EthereumBuilderConfig`];
//! 5. insert the job before forwarding, because the payload service can start as soon as the update
//!    is accepted;
//! 6. forward to the consensus handle and return its [`ForkchoiceUpdated`].
//!
//! # The system operation is not run here
//!
//! "Runs the system operation as step 0" in D2 describes where the privileged `open` and `finalize`
//! pair sits in the built block, which the bounded kernel already implements. This method does not
//! trial-execute it. A system-operation failure therefore surfaces as a failed payload build, not
//! as an INVALID from this call.

use std::{
    fmt,
    path::{Path, PathBuf},
    sync::{Arc, Mutex, OnceLock, PoisonError},
    thread::JoinHandle,
};

use alloy_consensus::Header;
use alloy_primitives::{Address, Bytes, B256, U256, U64};
use alloy_rpc_types_engine::{
    CancunPayloadFields, ClientVersionV1, ExecutionData, ExecutionPayload,
    ExecutionPayloadEnvelopeV3, ExecutionPayloadSidecar, ExecutionPayloadV3, ForkchoiceState,
    ForkchoiceUpdated, PayloadId, PayloadStatus, PayloadStatusEnum,
};
use jsonrpsee::{
    core::RpcResult,
    proc_macros::rpc,
    types::{ErrorObject, ErrorObjectOwned},
    RpcModule,
};
use reth_chainspec::{ChainSpec, ChainSpecProvider};
use reth_engine_primitives::{ConsensusEngineHandle, EngineApiValidator, PayloadValidator};
use reth_ethereum_payload_builder::EthereumBuilderConfig;
use reth_node_builder::{
    rpc::{EngineApiBuilder, PayloadValidatorBuilder},
    AddOnsContext, FullNodeComponents,
};
use reth_node_core::version::{version_metadata, CLIENT_CODE};
use reth_payload_builder::PayloadStore;
use reth_payload_primitives::{
    validate_payload_timestamp, EngineApiMessageVersion, MessageValidationKind, PayloadOrAttributes,
};
use reth_revm::database::StateProviderDatabase;
use reth_rpc_api::IntoEngineApiRpcModule;
use reth_rpc_engine_api::{
    capabilities::{EngineCapabilities, CAPABILITIES},
    EngineApi, EngineApiError,
};
use reth_storage_api::{
    errors::provider::ProviderError, BlockNumReader, BlockReader, HeaderProvider,
    StateProviderFactory,
};
use reth_unicity_execution::{
    block::BlockAccountingError,
    block_executor::{replay_complete, BoundExecutionInput, UnicityEvmConfig},
    block_history::{self, BlockHistory},
    evm_factory::unicity_eth_config,
    node_evm::UnicityBlockExecutionRegistry,
    pairing::{
        attributes_digest, verify_pair_binding, ExpectedSubject, PairBinding, PairBindingError,
        PairContext,
    },
    quality,
    update::B1Job,
    wire::{bind_validated_genesis, CanonicalCborError, SealBuildInput, SealCompanion},
    RootInputV2, SEAL_REGISTRY,
};
use reth_unicity_store::{
    open as open_companion_store, CompanionStore, Lookup, StoreError, StoredAccounting,
};
use serde::{Deserialize, Serialize};

use crate::{
    fees::fee_state,
    gossip::GossipGate,
    node::{
        UnicityEngineValidator, UnicityEngineValidatorBuilder, UnicityNode, UnicityRetentionConfig,
        UnicitySealConfig,
    },
    registry::{
        ParentAccountingLease, ParentAccountingResolver, SealJobRegistry, UnicityParentAccountings,
    },
    PayloadJobResolutionError, ResolvedPayloadJob, UnicityEngineTypes, UnicityPayloadAttributes,
};

/// The `engine` namespace sibling that carries the seal build input.
#[rpc(server, namespace = "engine")]
pub trait UnicityEngineApi {
    /// Returns the node-owned, validated fee profile and collector over the JWT port.
    /// The caller pins these values on first initialization and checks the pin
    /// again on recovery and after replacing the Engine connection.
    #[method(name = "sealConfigV1")]
    async fn seal_config_v1(&self) -> RpcResult<SealConfigV1>;

    /// `engine_forkchoiceUpdatedWithSealV1`.
    ///
    /// `payloadAttributes` is required: a seal build input without attributes describes nothing,
    /// and D2 lists the V3 attributes unconditionally.
    #[method(name = "forkchoiceUpdatedWithSealV1")]
    async fn fork_choice_updated_with_seal_v1(
        &self,
        fork_choice_state: ForkchoiceState,
        payload_attributes: Option<UnicityPayloadAttributes>,
        seal_build_input: SealBuildInput,
    ) -> RpcResult<ForkchoiceUpdated>;

    /// `engine_getPayloadWithSealV1`.
    ///
    /// Returns the built payload, its block value and the companion the leader disseminates. The
    /// companion's `rootInput` is re-encoded from the job's decoded input, and its `witnesses` list
    /// is empty by design.
    ///
    /// Witnesses are verifier-owned. D2 §2 keeps `VerifiedCert` and `ExpectedTransitions` outside
    /// the header commitment and out of the execution client: the shard node holds the verified
    /// certificate on the build path and supplies them, and the execution client is not the
    /// verifier on any path. This method therefore returns the fields the node owns.
    #[method(name = "getPayloadWithSealV1")]
    async fn get_payload_with_seal_v1(
        &self,
        payload_id: PayloadId,
    ) -> RpcResult<GetPayloadWithSealV1Response>;

    /// `engine_newPayloadWithSealV1`.
    ///
    /// Validates and records one imported seal block. This is the follower and re-execution path,
    /// and it is what lets a node that followed round N lead round N+1 by recording the imported
    /// block's accounting token. Go authenticates the certificate. On the governed
    /// route ureth checks the UC projection, TR and evidence against the opened state.
    #[method(name = "newPayloadWithSealV1")]
    async fn new_payload_with_seal_v1(
        &self,
        payload: ExecutionPayloadV3,
        expected_blob_versioned_hashes: Vec<B256>,
        parent_beacon_block_root: B256,
        seal_companion: SealCompanion,
    ) -> RpcResult<PayloadStatus>;

    /// `engine_admitParentV1`: recovery admission of the canonical head.
    ///
    /// After a restart the node holds only cached accounting, which is an optimization and
    /// resolves nothing. The local Go side reauthenticates the head's named parent context from
    /// its own verified history and presents it here as a canonical pair binding. The node
    /// re-checks the binding retained with the head's companion against the canonical chain and
    /// its pins, requires the presented binding to verify for the head and to equal the retained
    /// one in everything but its subject, then takes or replays the head's accounting and admits
    /// it. Until this succeeds no restored token resolves, so a build or import on the restarted
    /// head answers SYNCING. A refusal is [`ADMISSION_REFUSED_CODE`] with the typed cause.
    #[method(name = "admitParentV1")]
    async fn admit_parent_v1(&self, pair_binding: Bytes) -> RpcResult<()>;
}

/// JSON-RPC error code of a refused recovery admission.
pub const ADMISSION_REFUSED_CODE: i32 = -39002;

/// The exact consensus fee settings the running companion uses. The bft-core
/// identity binder reads this over the JWT-authenticated Engine connection.
/// The first reply is trusted as the profile source; the binder can compare
/// the collector with its local setting, but has no separate local fee profile.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SealConfigV1 {
    /// RPC contract version.
    pub version: u64,
    /// Header gas limit.
    pub max_gas: u64,
    /// Reserved system gas.
    pub system_gas: u64,
    /// Minimum base fee.
    pub base_fee_floor: u64,
    /// EIP-1559 elasticity.
    pub elasticity: u64,
    /// Base-fee change denominator.
    pub change_denominator: u64,
    /// Configured fee beneficiary.
    pub fee_collector: Address,
    /// First block at which the current VR fee parameters apply.
    pub effective_block: u64,
    /// Genesis fee floor used in the immutable execution identity.
    pub genesis_base_fee_floor: u64,
    /// Genesis denominator used in the immutable execution identity.
    pub genesis_change_denominator: u64,
    /// Genesis collector used in the immutable execution identity.
    pub genesis_fee_collector: Address,
    /// Root network identifier the pair is pinned to.
    pub network_id: u64,
    /// Identity of the pinned root genesis. The local Go side compares both pins with its own
    /// before the first build.
    pub root_genesis_id: B256,
}

impl From<UnicitySealConfig> for SealConfigV1 {
    fn from(seal: UnicitySealConfig) -> Self {
        Self {
            version: 1,
            max_gas: seal.profile.max_gas,
            system_gas: seal.profile.system_gas,
            base_fee_floor: seal.profile.base_fee_floor,
            elasticity: seal.profile.elasticity,
            change_denominator: seal.profile.change_denominator,
            fee_collector: seal.fee_collector,
            effective_block: 0,
            genesis_base_fee_floor: seal.profile.base_fee_floor,
            genesis_change_denominator: seal.profile.change_denominator,
            genesis_fee_collector: seal.fee_collector,
            network_id: seal.pins.network_id,
            root_genesis_id: seal.pins.root_genesis_id,
        }
    }
}

/// The `engine_getPayloadWithSealV1` response.
///
/// D2 fixes the shape as `{ executionPayload, blockValue, sealCompanion }`. This is the V3
/// execution payload and block value with the companion added, not the full stock
/// [`ExecutionPayloadEnvelopeV3`], which also carries `blobsBundle` and `shouldOverrideBuilder`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GetPayloadWithSealV1Response {
    /// The built execution payload.
    pub execution_payload: ExecutionPayloadV3,
    /// The total fees the built block collected.
    pub block_value: U256,
    /// The companion the leader disseminates alongside the payload.
    pub seal_companion: SealCompanion,
}

/// A refusal from the seal build flow.
///
/// Variants that describe caller input map to an INVALID [`PayloadStatusEnum`] with this error's
/// display text in `validationError`. [`Self::UnknownParent`] maps to SYNCING. The two
/// `Unavailable` variants are internal node state, not caller input, and map to an RPC error.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SealBuildError {
    /// The required `payloadAttributes` parameter was absent.
    AttributesMissing,
    /// The validator refused the payload attributes.
    Attributes(String),
    /// `sealBuildInput.rootInput` is not a canonical root input.
    RootInput(CanonicalCborError),
    /// The provider failed to read the parent header.
    Provider(String),
    /// The forkchoice head is not known locally.
    UnknownParent,
    /// A non-genesis parent has no published accounting token yet.
    ParentAccountingUnavailable,
    /// The decoded input does not bind to the resolved parent.
    Binding(BlockAccountingError),
    /// The local pair's binding is absent or does not match what this node holds.
    PairBinding(PairBindingError),
    /// The node has not published its payload builder configuration yet.
    BuilderConfigUnavailable,
    /// The job was rejected by its own immutable binding checks.
    Job(PayloadJobResolutionError),
    /// A job with this payload id is already installed.
    DuplicatePayloadId,
}

impl fmt::Display for SealBuildError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::AttributesMissing => formatter.write_str("payload attributes are required"),
            Self::Attributes(message) => formatter.write_str(message),
            Self::RootInput(error) => {
                write!(formatter, "rootInput is not a canonical root input: {error}")
            }
            Self::Provider(error) => write!(formatter, "parent header lookup failed: {error}"),
            Self::UnknownParent => formatter.write_str("parent is unknown"),
            Self::ParentAccountingUnavailable => {
                formatter.write_str("parent accounting token is not available")
            }
            Self::Binding(error) => write!(formatter, "parent binding failed: {error:?}"),
            Self::PairBinding(error) => error.fmt(formatter),
            Self::BuilderConfigUnavailable => {
                formatter.write_str("payload builder configuration is not published")
            }
            Self::Job(error) => write!(formatter, "payload job rejected: {error}"),
            Self::DuplicatePayloadId => formatter.write_str("duplicate payload id"),
        }
    }
}

impl std::error::Error for SealBuildError {}

/// A refusal from the seal import flow.
///
/// Every variant maps to a [`PayloadStatus`]: [`Self::UnknownParent`] and
/// [`Self::ParentAccountingMissing`] are SYNCING, [`Self::Provider`] is an internal RPC error, and
/// the rest are INVALID with this error's display text in `validationError`. `ACCEPTED` is never
/// produced.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SealImportError {
    /// `sealCompanion.rootInput` is not a canonical root input.
    RootInput(CanonicalCborError),
    /// The caller supplied blob versioned hashes, which the bounded Cancun profile forbids.
    UnexpectedBlobHashes {
        /// Number of hashes the caller supplied.
        count: usize,
    },
    /// The payload could not be converted into a block with recovered senders.
    Payload(String),
    /// The version-specific Engine API fields did not match the V3 shape.
    VersionFields(String),
    /// The payload parent header is not local.
    UnknownParent,
    /// The parent is local but no accounting token is recorded for it.
    ParentAccountingMissing,
    /// The decoded input does not bind to the resolved parent.
    Binding(BlockAccountingError),
    /// The local pair's binding is absent or does not match what this node holds.
    PairBinding(PairBindingError),
    /// The companion could not be made durable, so the block is not forwarded.
    CompanionNotDurable(String),
    /// Local execution rejected the block.
    Replay(String),
    /// A provider read failed; this is internal state, not caller input.
    Provider(String),
}

impl fmt::Display for SealImportError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::RootInput(error) => {
                write!(formatter, "rootInput is not a canonical root input: {error}")
            }
            Self::UnexpectedBlobHashes { count } => {
                write!(formatter, "blob versioned hashes are unsupported ({count} supplied)")
            }
            Self::Payload(error) => write!(formatter, "payload is not well formed: {error}"),
            Self::VersionFields(error) => {
                write!(formatter, "payload version fields are invalid: {error}")
            }
            Self::UnknownParent => formatter.write_str("payload parent is unknown"),
            Self::ParentAccountingMissing => {
                formatter.write_str("parent accounting token is not retained")
            }
            Self::Binding(error) => write!(formatter, "parent binding failed: {error:?}"),
            Self::PairBinding(error) => error.fmt(formatter),
            Self::CompanionNotDurable(error) => {
                write!(formatter, "companion is not durable: {error}")
            }
            Self::Replay(error) => write!(formatter, "local execution rejected the block: {error}"),
            Self::Provider(error) => write!(formatter, "provider read failed: {error}"),
        }
    }
}

impl std::error::Error for SealImportError {}

/// A validated import ready to be registered and forwarded to the consensus engine.
struct PreparedSealImport {
    /// The payload to forward, unchanged from the caller.
    execution_data: ExecutionData,
    /// The header commitment the bound input resolves under.
    commitment: B256,
    /// The bound execution input the engine tree will resolve when it executes the block.
    input: Arc<BoundExecutionInput>,
    /// Hash of the imported block, captured before `execution_data` is moved to the engine.
    block_hash: B256,
    /// Prevents concurrent cache eviction before the engine finishes header validation.
    parent_lease: Option<ParentAccountingLease>,
}

/// Resolves and installs the seal job for one build request.
///
/// This is the ordered flow the RPC handler runs, factored out so it can be exercised without a
/// running engine. The caller forwards the returned attributes to the consensus handle after this
/// succeeds.
///
/// `context.builder_config` must be the node's published [`EthereumBuilderConfig`], not a freshly
/// derived copy. The job carries it, and the payload service re-derives the next-block attributes
/// from the configuration it was handed, so a second derivation would drift and fail resolution at
/// runtime.
pub fn prepare_seal_build<P>(
    provider: &P,
    context: &SealBuildContext,
    validator: &UnicityEngineValidator,
    state: &ForkchoiceState,
    attributes: Option<&UnicityPayloadAttributes>,
    seal_build_input: &SealBuildInput,
) -> Result<UnicityPayloadAttributes, SealBuildError>
where
    P: HeaderProvider<Header = Header>
        + BlockNumReader
        + ChainSpecProvider<ChainSpec = ChainSpec>
        + StateProviderFactory,
{
    let attributes = attributes.cloned().ok_or(SealBuildError::AttributesMissing)?;
    // Match the stock `fork_choice_updated_v3` path: reject malformed attributes before any state
    // change, so a refusal cannot leave a registry entry behind for input that should never have
    // been accepted. The refusal stays INVALID with the validator's message.
    validator
        .ensure_well_formed_attributes(EngineApiMessageVersion::V3, &attributes)
        .map_err(|error| SealBuildError::Attributes(error.to_string()))?;
    let root = seal_build_input.decode_root_input().map_err(SealBuildError::RootInput)?;
    let parent = provider
        .sealed_header_by_hash(state.head_block_hash)
        .map_err(|error| SealBuildError::Provider(error.to_string()))?
        .ok_or(SealBuildError::UnknownParent)?;

    let chain_spec = provider.chain_spec();
    let genesis_hash = chain_spec.genesis_hash();
    // The local pair's own Go verification must have named exactly this build before anything is
    // installed. No later step can substitute for it, and a missing binding never falls through.
    let job_digest = attributes_digest(
        attributes.inner.timestamp,
        attributes.inner.prev_randao,
        attributes.inner.suggested_fee_recipient,
        attributes
            .inner
            .parent_beacon_block_root
            .ok_or(SealBuildError::PairBinding(PairBindingError::JobMismatch))?,
    );
    let pair = verify_pair_binding(
        &seal_build_input.pair_binding,
        &PairContext {
            pins: context.seal.pins,
            execution_genesis_hash: genesis_hash,
            parent: &parent,
            root: &root,
            subject: ExpectedSubject::Build { attributes_digest: job_digest },
        },
    )
    .map_err(SealBuildError::PairBinding)?;
    let quality = match (governed(&chain_spec), &seal_build_input.quality_pair) {
        (true, Some(raw)) => Some(
            quality::Job::build(&root, raw.clone())
                .map_err(|e| SealBuildError::Attributes(format!("invalid qualityPair: {e:?}")))?,
        ),
        (true, None) => {
            tracing::warn!(target:"unicity::seal", round=root.authorized_round, "declining governed build without certified qualityPair");
            return Err(SealBuildError::Attributes("missing certified qualityPair".into()))
        }
        (false, Some(_)) => return Err(SealBuildError::Attributes("unexpected qualityPair".into())),
        (false, None) => None,
    };
    let b1 = B1Job {
        context: context.seal.b1,
        update: seal_build_input.b1_update.clone(),
        records: seal_build_input.records.clone(),
    };
    let fees = fee_state(provider, &chain_spec, parent.hash(), context.seal)
        .map_err(|error| SealBuildError::Provider(error.to_string()))?;
    let parent_profile = fees.for_block(parent.number).profile;
    let child = fees.for_block(parent.number + 1);
    let bound = if parent.number == 0 && parent.hash() == genesis_hash {
        bind_validated_genesis(root, b1, child.profile, &parent, genesis_hash, child.collector)
            .map_err(SealBuildError::Binding)?
    } else {
        let lease = context
            .parent_accounting
            .resolve(&parent, &chain_spec, parent_profile)
            .map_err(|_| SealBuildError::ParentAccountingUnavailable)?;
        BoundExecutionInput::from_completed_parent_with_fees(
            Arc::new(root),
            b1,
            parent_profile,
            child.profile,
            &parent,
            lease.token(),
            child.collector,
        )
        .map_err(SealBuildError::Binding)?
    };
    let bound =
        crate::rules_head::with_parent_spec(provider, parent.hash(), bound.with_quality(quality))
            .map_err(|error| SealBuildError::Provider(error.to_string()))?;

    let builder_config =
        context.builder_config.get().ok_or(SealBuildError::BuilderConfigUnavailable)?;
    let evm_config =
        UnicityEvmConfig::new(unicity_eth_config(chain_spec, &context.seal.b1), Arc::new(bound));
    let job =
        ResolvedPayloadJob::new(Arc::new(parent), attributes.clone(), evm_config, builder_config)
            .map_err(SealBuildError::Job)?
            .with_pair_binding(pair);
    context.registry.insert(job).map_err(|_| SealBuildError::DuplicatePayloadId)?;
    Ok(attributes)
}

/// Provenance label for a companion produced by the local build path, matching D2.
pub const BUILD_PROVENANCE: &str = "build";

/// Genesis selects this operation. Caller-controlled field presence cannot activate it.
pub fn governed(chain: &ChainSpec) -> bool {
    use reth_unicity_execution::{SEAL_REGISTRY, VALIDATOR_REGISTRY};
    let alloc = &chain.genesis().alloc;
    alloc.contains_key(&VALIDATOR_REGISTRY) &&
        alloc
            .get(&SEAL_REGISTRY)
            .and_then(|a| a.code.as_ref())
            .is_some_and(|code| alloy_primitives::keccak256(code) == quality::SEAL_HASH)
}

pub(crate) fn sealed_quality(
    chain: &ChainSpec,
    root: &reth_unicity_execution::RootInputV2,
    companion: &SealCompanion,
) -> Result<Option<quality::Job>, String> {
    if governed(chain) {
        return quality::Job::sealed(root, companion)
            .map(Some)
            .map_err(|e| format!("invalid sealed quality evidence: {e:?}"))
    }
    if companion.quality_proof.is_some() {
        return Err("unexpected qualityProof".into())
    }
    Ok(None)
}

/// Failure to re-encode a job's root input while building its companion.
///
/// The job's input was accepted by the canonical decoder, so the decoder's inverse should always
/// accept it. This exists so a failure is reported rather than silently producing a companion.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SealCompanionError(String);

impl fmt::Display for SealCompanionError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

impl std::error::Error for SealCompanionError {}

/// JSON-RPC error code for a payload whose build job was evicted before its companion was served.
///
/// This is a fork-specific diagnostic outside the standard Engine API error range, so an operator
/// can tell "the payload exists but its companion is no longer retained" apart from "the payload id
/// is unknown".
pub const COMPANION_NOT_RETAINED_CODE: i32 = -39001;

/// The distinct error for a payload that resolved but whose build job is no longer retained.
///
/// The payload store may still hold the payload after the bounded job registry evicts the job that
/// carried its root input. Reporting the stock unknown-payload error in that case would point an
/// operator at the payload store rather than at companion retention.
pub fn companion_not_retained_error(payload_id: PayloadId) -> EngineApiError {
    EngineApiError::other(ErrorObject::owned(
        COMPANION_NOT_RETAINED_CODE,
        format!("seal companion is no longer retained for payload {payload_id}"),
        None::<()>,
    ))
}

/// Builds the companion the leader disseminates for a payload this node built.
///
/// `root_input` is re-encoded with the canonical codec rather than retaining the caller's raw
/// bytes. That is provably byte-identical: [`RootInputV2::from_canonical_cbor`] accepts only
/// canonical encodings, and the round-trip invariant `from_canonical_cbor(canonical_cbor(v)) == v`
/// together with `canonical_cbor(from_canonical_cbor(b)) == b` is asserted in both directions, so
/// re-encoding cannot differ from what the caller supplied. Retaining a second copy would only add
/// a way for the two to disagree.
///
/// The witness list is empty because the build input carries no witnesses. Witnesses are the
/// authentication material a follower needs, bft-core holds the authenticated certificate, and it
/// is the party that can populate them before dissemination. See the crate README.
pub fn build_seal_companion(
    root_input: &RootInputV2,
    b1_update: &[u8],
    records: &[u8],
    pair_binding: &PairBinding,
) -> Result<SealCompanion, SealCompanionError> {
    let root_input =
        root_input.canonical_cbor().map_err(|error| SealCompanionError(format!("{error:?}")))?;
    Ok(SealCompanion {
        quality_proof: None,
        root_input: root_input.into(),
        b1_update: Bytes::copy_from_slice(b1_update),
        records: Bytes::copy_from_slice(records),
        pair_binding: pair_binding.canonical_cbor().into(),
        witnesses: Vec::new(),
        provenance: BUILD_PROVENANCE.to_owned(),
    })
}

/// The write surface the seal handlers use to record a companion.
///
/// The read lookup, pruning and horizon surfaces stay on [`CompanionStore`]. The trait exists so a
/// test can substitute a sink whose write fails and prove that a block is neither published nor
/// forwarded while its companion is not durable.
pub trait CompanionSink: fmt::Debug + Send + Sync {
    /// Records `companion` under `block_hash`, durable on return.
    fn put(
        &self,
        block_hash: B256,
        block_number: u64,
        companion: &SealCompanion,
    ) -> Result<(), StoreError>;

    /// Records accounting and the companion together, durable on return.
    fn put_accounting_and_companion(
        &self,
        accounting: StoredAccounting,
        block_hash: B256,
        block_number: u64,
        companion: &SealCompanion,
    ) -> Result<(), StoreError>;

    /// Drops the entry for `block_hash`, for a block the engine refused.
    fn remove(&self, block_hash: B256) -> Result<(), StoreError>;
}

impl CompanionSink for CompanionStore {
    fn put(
        &self,
        block_hash: B256,
        block_number: u64,
        companion: &SealCompanion,
    ) -> Result<(), StoreError> {
        Self::put(self, block_hash, block_number, companion)
    }

    fn put_accounting_and_companion(
        &self,
        accounting: StoredAccounting,
        block_hash: B256,
        block_number: u64,
        companion: &SealCompanion,
    ) -> Result<(), StoreError> {
        Self::put_accounting_and_companion(self, accounting, block_hash, block_number, companion)
    }

    fn remove(&self, block_hash: B256) -> Result<(), StoreError> {
        Self::remove(self, block_hash)
    }
}

/// Node-owned build state the seal build flow resolves against, before the store is opened.
///
/// The payload service and the handler share every field, so the job the handler installs is
/// resolved by the builder with the same configuration, registry and parent accounting. This is
/// [`SealBuildContext`] without the companion store: it can be built by `UnicityNode::add_ons`,
/// which has no datadir. Keeping it as one named value avoids a positional constructor that is
/// easy to transpose at the call site.
#[derive(Clone, Debug)]
pub struct SealBuildState {
    /// Registry the resolved job is installed into.
    pub registry: SealJobRegistry,
    /// Exact payload builder configuration the node resolved, once the payload service is built.
    pub builder_config: Arc<OnceLock<EthereumBuilderConfig>>,
    /// Pinned execution profile and fee collector.
    pub seal: UnicitySealConfig,
    /// Completed parent-accounting tokens published by the build path.
    pub parent_accounting: UnicityParentAccountings,
    /// Bound execution inputs the node's EVM config resolves when the engine executes a seal
    /// block.
    pub execution_inputs: UnicityBlockExecutionRegistry,
    /// Retention policy carried for the pruning path. This unit only carries it.
    pub retention: UnicityRetentionConfig,
}

/// Node-owned state the seal build flow resolves against, including the durable companion store.
///
/// The store-independent fields live in [`SealBuildState`] and are reachable by deref, so callers
/// read `context.registry` and the rest exactly as before while the store stays a distinct field.
#[derive(Clone, Debug)]
pub struct SealBuildContext {
    /// Store-independent build state shared with the payload service.
    pub state: SealBuildState,
    /// Durable companion store both seal paths write to.
    pub store: Arc<dyn CompanionSink>,
}

impl std::ops::Deref for SealBuildContext {
    type Target = SealBuildState;

    fn deref(&self) -> &Self::Target {
        &self.state
    }
}

/// Maps a preparation refusal to the handler's response.
///
/// An unknown parent or missing local accounting is recoverable, so both return SYNCING. Every
/// other refusal describes the caller's input and returns INVALID with the refusal's display text
/// in `validationError`.
pub fn refusal_response(error: SealBuildError) -> Result<ForkchoiceUpdated, EngineApiError> {
    match error {
        error @ (SealBuildError::UnknownParent | SealBuildError::ParentAccountingUnavailable) => {
            // A recoverable refusal is invisible to the caller (it only sees SYNCING): record why.
            tracing::warn!(target: "unicity::seal", cause = %error, "seal build answered SYNCING");
            Ok(ForkchoiceUpdated::from_status(PayloadStatusEnum::Syncing))
        }
        error => Ok(ForkchoiceUpdated::from_status(PayloadStatusEnum::Invalid {
            validation_error: error.to_string(),
        })),
    }
}

/// Maps an import refusal to the handler's [`PayloadStatus`].
///
/// A missing parent token is SYNCING rather than INVALID. This is an interpretation of D2: the
/// block is not invalid, the node simply cannot establish the parent accounting until the parent
/// has been seal-executed locally through this same path. Treating a never-seal-executed parent as
/// not yet local is what makes the seal chain import contiguous. A provider read failure is
/// internal state and returns an RPC error. Nothing here ever produces `ACCEPTED`.
pub fn import_response(error: SealImportError) -> Result<PayloadStatus, EngineApiError> {
    match error {
        error @ (SealImportError::UnknownParent | SealImportError::ParentAccountingMissing) => {
            tracing::warn!(target: "unicity::seal", cause = %error, "seal import answered SYNCING");
            Ok(PayloadStatus::from_status(PayloadStatusEnum::Syncing))
        }
        error @ (SealImportError::Provider(_) | SealImportError::CompanionNotDurable(_)) => {
            Err(EngineApiError::Internal(Box::new(error)))
        }
        error => Ok(PayloadStatus::from_status(PayloadStatusEnum::Invalid {
            validation_error: error.to_string(),
        })),
    }
}

/// Runtime state of the seal build handler.
pub struct UnicityEngineApiImpl<Provider> {
    provider: Provider,
    beacon_consensus: ConsensusEngineHandle<UnicityEngineTypes>,
    context: SealBuildContext,
    validator: UnicityEngineValidator,
    payload_store: PayloadStore<UnicityEngineTypes>,
    /// Opened by an accepted authenticated seal request; see [`GossipGate`].
    gossip: Option<GossipGate>,
}

impl<Provider> UnicityEngineApiImpl<Provider> {
    /// Creates the handler over the node's provider, consensus handle, shared build state,
    /// attribute validator and payload store.
    pub const fn new(
        provider: Provider,
        beacon_consensus: ConsensusEngineHandle<UnicityEngineTypes>,
        context: SealBuildContext,
        validator: UnicityEngineValidator,
        payload_store: PayloadStore<UnicityEngineTypes>,
    ) -> Self {
        Self { provider, beacon_consensus, context, validator, payload_store, gossip: None }
    }

    /// Opens `gate` when an authenticated seal request is accepted: an imported seal payload the
    /// engine found valid, or a seal build the engine accepted on an authenticated parent. That is
    /// the node's evidence that it has caught up through the shard's authenticated path, and the
    /// network then reports `Idle` so that transaction gossip starts.
    pub fn with_gossip_gate(mut self, gate: GossipGate) -> Self {
        self.gossip = Some(gate);
        self
    }

    fn authenticated_progress(&self) {
        if let Some(gate) = &self.gossip {
            gate.open();
        }
    }
}

impl<Provider> fmt::Debug for UnicityEngineApiImpl<Provider> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        // The provider is deliberately not printed: it is a database handle, not state.
        formatter
            .debug_struct("UnicityEngineApiImpl")
            .field("context", &self.context)
            .finish_non_exhaustive()
    }
}

impl<Provider> UnicityEngineApiImpl<Provider>
where
    Provider: ChainSpecProvider<ChainSpec = ChainSpec>,
{
    /// Resolves the built payload and companion, mirroring the stock `getPayloadV3` path.
    ///
    /// An unknown payload id returns the stock [`EngineApiError::UnknownPayload`]. A payload that
    /// resolves while its build job has been evicted from the bounded registry returns
    /// [`COMPANION_NOT_RETAINED_CODE`] instead, because the payload exists but its companion is
    /// gone.
    pub async fn get_payload_with_seal(
        &self,
        payload_id: PayloadId,
    ) -> Result<GetPayloadWithSealV1Response, EngineApiError> {
        // Validate the payload timestamp before resolving, as the stock `get_payload_inner` does.
        let timestamp = self
            .payload_store
            .payload_timestamp(payload_id)
            .await
            .ok_or(EngineApiError::UnknownPayload)?
            .map_err(|_| EngineApiError::UnknownPayload)?;
        let chain_spec = self.provider.chain_spec();
        validate_payload_timestamp(
            &chain_spec,
            EngineApiMessageVersion::V3,
            timestamp,
            MessageValidationKind::GetPayload,
        )?;

        let payload = self
            .payload_store
            .resolve(payload_id)
            .await
            .ok_or(EngineApiError::UnknownPayload)?
            .map_err(|_| EngineApiError::UnknownPayload)?;

        // The companion needs the job's decoded input. The job is still in the registry while its
        // payload is being served. A bounded registry can evict it before getPayload, and the
        // payload store may still resolve the payload; that is its own verdict, not an unknown id.
        let job = self
            .context
            .registry
            .snapshot(&payload_id)
            .ok_or_else(|| companion_not_retained_error(payload_id))?;
        let config = &job.evm_config;
        let binding = job.pair_binding.ok_or_else(|| companion_not_retained_error(payload_id))?;
        let mut seal_companion = build_seal_companion(
            config.root_input(),
            config.b1_update(),
            config.records(),
            &binding,
        )
        .map_err(|error| EngineApiError::Internal(Box::new(error)))?;
        if let Some(quality) = config.quality_job() {
            if payload.block().header().extra_data.as_ref() !=
                config
                    .root_input()
                    .input_commitment()
                    .map_err(|_| companion_not_retained_error(payload_id))?
                    .as_slice()
            {
                return Err(companion_not_retained_error(payload_id))
            }
            seal_companion.quality_proof =
                quality.reply().map_err(|_| companion_not_retained_error(payload_id))?;
        }

        // Capture the key before the payload is consumed by the conversion. The store key is the
        // same block hash the import path will compute for this block.
        let block_hash = payload.block().hash();
        let block_number = payload.block().header().number;

        let envelope: ExecutionPayloadEnvelopeV3 =
            payload.try_into().map_err(|_| EngineApiError::UnknownPayload)?;

        // The companion must be durable before the payload is handed to the shard node, which
        // publishes both. An unretained companion would leave a block that cannot be re-verified
        // after a restart, so a store failure is an error here, not a log line.
        self.context
            .store
            .put(block_hash, block_number, &seal_companion)
            .map_err(|error| EngineApiError::Internal(Box::new(error)))?;

        Ok(GetPayloadWithSealV1Response {
            execution_payload: envelope.execution_payload,
            block_value: envelope.block_value,
            seal_companion,
        })
    }
}

impl<Provider> UnicityEngineApiImpl<Provider>
where
    Provider: HeaderProvider<Header = Header>
        + BlockNumReader
        + ChainSpecProvider<ChainSpec = ChainSpec>
        + StateProviderFactory
        + Send
        + Sync
        + 'static,
{
    /// Validates and records one imported seal block, registers its bound input and forwards the
    /// payload to the consensus engine.
    ///
    /// The pre-checks run before the forward and keep their verdicts: VALID is not assumed, an
    /// unknown parent or a parent without a token is SYNCING, and a malformed or unbound payload is
    /// INVALID with the refusal in `validationError`. A provider read failure is an internal error.
    /// The paired adapter authenticates the UC before submission. The governed
    /// executor checks both witnesses and proof presence before forwarding.
    pub async fn new_payload_with_seal(
        &self,
        payload: ExecutionPayloadV3,
        expected_blob_versioned_hashes: Vec<B256>,
        parent_beacon_block_root: B256,
        seal_companion: &SealCompanion,
    ) -> Result<PayloadStatus, EngineApiError> {
        let prepared = match self.try_import_seal_payload(
            payload,
            expected_blob_versioned_hashes,
            parent_beacon_block_root,
            seal_companion,
        ) {
            Ok(prepared) => prepared,
            Err(error) => return import_response(error),
        };

        // Capture the key before `execution_data` is moved into the forward.
        let block_hash = prepared.block_hash;
        let _parent_lease = prepared.parent_lease;

        // The engine tree resolves this input when it executes the forwarded block. Register it
        // before the forward, because the engine can begin executing as soon as the message is
        // sent.
        self.context
            .execution_inputs
            .insert(prepared.commitment, prepared.input)
            .map_err(|error| EngineApiError::Internal(Box::new(error)))?;

        // Forward to the engine as the stock `newPayloadV3` path does and return its verdict.
        let status = self
            .beacon_consensus
            .new_payload(prepared.execution_data)
            .await
            .map_err(EngineApiError::NewPayload)?;

        // A block the engine did not accept keeps no companion; the shard node presents it again
        // with a fresh binding when it retries. The removal is best effort: a leftover entry names
        // a block that is not canonical, and recovery reads companions only by canonical hash.
        if !status.is_valid() &&
            let Err(error) = self.context.store.remove(block_hash)
        {
            tracing::error!(
                target: "reth::unicity",
                %block_hash,
                %error,
                "failed to drop the companion of a refused block"
            );
        }

        if status.is_valid() {
            self.authenticated_progress();
        }
        Ok(status)
    }

    /// Runs the ordered import flow and returns the pieces the forward needs on success.
    ///
    /// Sender recovery is this path's responsibility: `replay_complete` documents that it does not
    /// recover senders and requires the caller to have verified them, so the payload validator's
    /// `ensure_well_formed_payload` recovers them here before the block reaches the executor.
    fn try_import_seal_payload(
        &self,
        payload: ExecutionPayloadV3,
        expected_blob_versioned_hashes: Vec<B256>,
        parent_beacon_block_root: B256,
        seal_companion: &SealCompanion,
    ) -> Result<PreparedSealImport, SealImportError> {
        // 1. Decode the canonical root input.
        let root = seal_companion.decode_root_input().map_err(SealImportError::RootInput)?;
        // 2. The bounded profile disables blobs, so any expected hash is a refusal rather than
        //    something to ignore.
        if !expected_blob_versioned_hashes.is_empty() {
            return Err(SealImportError::UnexpectedBlobHashes {
                count: expected_blob_versioned_hashes.len(),
            });
        }
        // 3. Convert the payload and recover senders. Validate the version-specific fields first,
        //    exactly as the stock `newPayloadV3` path does, because this data arrives from outside
        //    the process. The bounded-profile checks in `replay_complete` cover the Cancun fields,
        //    but matching the stock order removes a difference a reviewer would have to reason
        //    about.
        let execution_data = ExecutionData {
            payload: ExecutionPayload::V3(payload),
            sidecar: ExecutionPayloadSidecar::v3(CancunPayloadFields {
                parent_beacon_block_root,
                versioned_hashes: expected_blob_versioned_hashes,
            }),
        };
        self.validator
            .validate_version_specific_fields(
                EngineApiMessageVersion::V3,
                PayloadOrAttributes::from_execution_payload(&execution_data),
            )
            .map_err(|error| SealImportError::VersionFields(error.to_string()))?;
        let block = self
            .validator
            .ensure_well_formed_payload(execution_data.clone())
            .map_err(|error| SealImportError::Payload(error.to_string()))?;

        // 4. Resolve the payload parent. Absence is a sync condition, not a bad block.
        let parent_hash = block.header().parent_hash;
        let parent = self
            .provider
            .sealed_header_by_hash(parent_hash)
            .map_err(|error| SealImportError::Provider(error.to_string()))?
            .ok_or(SealImportError::UnknownParent)?;

        // 5. The receiving pair's own Go verification must have named exactly this block, parent
        //    and input. This is the one gate every import takes, whatever the companion's
        //    provenance: live follow, fresh paired sync and re-execution all arrive here.
        let chain_spec = self.provider.chain_spec();
        let genesis_hash = chain_spec.genesis_hash();
        verify_pair_binding(
            &seal_companion.pair_binding,
            &PairContext {
                pins: self.context.seal.pins,
                execution_genesis_hash: genesis_hash,
                parent: &parent,
                root: &root,
                subject: ExpectedSubject::Import { block_hash: block.hash() },
            },
        )
        .map_err(SealImportError::PairBinding)?;

        // 5b. Bind through the U3a entry points. The token is the genesis bootstrap or the token
        //    the build path or a previous import published, never a value derived from the header.
        let b1 = B1Job {
            context: self.context.seal.b1,
            update: seal_companion.b1_update.clone(),
            records: seal_companion.records.clone(),
        };
        let fees = fee_state(&self.provider, &chain_spec, parent_hash, self.context.seal)
            .map_err(|error| SealImportError::Provider(error.to_string()))?;
        let parent_profile = fees.for_block(parent.number).profile;
        let child = fees.for_block(block.header().number);
        let (bound, parent_lease) = if parent.number == 0 && parent.hash() == genesis_hash {
            bind_validated_genesis(root, b1, child.profile, &parent, genesis_hash, child.collector)
                .map(|bound| (bound, None))
                .map_err(SealImportError::Binding)?
        } else {
            let lease = self
                .context
                .parent_accounting
                .resolve(&parent, &chain_spec, parent_profile)
                .map_err(|_| SealImportError::ParentAccountingMissing)?;
            BoundExecutionInput::from_completed_parent_with_fees(
                Arc::new(root),
                b1,
                parent_profile,
                child.profile,
                &parent,
                lease.token(),
                child.collector,
            )
            .map(|bound| (bound, Some(lease)))
            .map_err(SealImportError::Binding)?
        };
        let bound = crate::rules_head::with_parent_spec(&self.provider, parent_hash, bound)
            .map_err(|error| SealImportError::Provider(error.to_string()))?;
        let quality = sealed_quality(&chain_spec, bound.root_input(), seal_companion)
            .map_err(SealImportError::Payload)?;
        let input = Arc::new(bound.with_quality(quality));
        let config = UnicityEvmConfig::new(
            unicity_eth_config(chain_spec.clone(), &self.context.seal.b1),
            input.clone(),
        );

        // 6. Re-use the shared replay rather than a second execution or comparison path.
        let state_provider = self
            .provider
            .state_by_block_hash(parent_hash)
            .map_err(|error| SealImportError::Provider(error.to_string()))?;
        let replay = replay_complete(
            &config,
            StateProviderDatabase::new(state_provider.as_ref()),
            &state_provider,
            &block,
        )
        .map_err(|error| SealImportError::Replay(error.to_string()))?;

        // 7. Record accounting and the companion in one synced transaction, then publish the token.
        let block_hash = block.hash();
        let block_number = block.header().number;
        self.context
            .parent_accounting
            .publish_with_companion(
                block_hash,
                block_number,
                chain_spec.chain().id(),
                genesis_hash,
                replay.parent,
                seal_companion,
                self.context.store.as_ref(),
            )
            .map_err(|error| match error {
                StoreError::Corrupt(_) => {
                    SealImportError::Provider(format!("accounting persistence failed: {error}"))
                }
                _ => SealImportError::CompanionNotDurable(error.to_string()),
            })?;

        // 8. The engine executes the forwarded block and its EVM config resolves this input by the
        //    commitment in the header's extraData. Derive that key from the input itself.
        let commitment = input
            .root_input()
            .input_commitment()
            .map_err(|_| SealImportError::Payload("bound input has no commitment".to_owned()))?;
        Ok(PreparedSealImport { execution_data, commitment, input, block_hash, parent_lease })
    }
}

#[async_trait::async_trait]
impl<Provider> UnicityEngineApiServer for UnicityEngineApiImpl<Provider>
where
    Provider: BlockReader<
            Block = reth_ethereum_primitives::Block,
            Header = Header,
            Transaction = reth_ethereum_primitives::TransactionSigned,
            Receipt = reth_ethereum_primitives::Receipt,
        > + HeaderProvider<Header = Header>
        + BlockNumReader
        + ChainSpecProvider<ChainSpec = ChainSpec>
        + StateProviderFactory
        + Send
        + Sync
        + 'static,
{
    async fn seal_config_v1(&self) -> RpcResult<SealConfigV1> {
        let mut config = SealConfigV1::from(self.context.seal);
        let chain = self.provider.chain_spec();
        if crate::fees::has_registry(&chain) {
            let view = || -> eyre::Result<_> {
                let head = self.provider.best_block_number()?;
                let hash = self
                    .provider
                    .block_hash(head)?
                    .ok_or_else(|| eyre::eyre!("missing canonical head at {head}"))?;
                let fees = fee_state(&self.provider, &chain, hash, self.context.seal)?;
                Ok((fees.for_block(head + 1), fees.effective_block))
            };
            let (fees, effective) = view()
                .map_err(|error| ErrorObjectOwned::owned(-32603, error.to_string(), None::<()>))?;
            config.base_fee_floor = fees.profile.base_fee_floor;
            config.change_denominator = fees.profile.change_denominator;
            config.fee_collector = fees.collector;
            config.effective_block = effective;
        }
        Ok(config)
    }

    async fn fork_choice_updated_with_seal_v1(
        &self,
        fork_choice_state: ForkchoiceState,
        payload_attributes: Option<UnicityPayloadAttributes>,
        seal_build_input: SealBuildInput,
    ) -> RpcResult<ForkchoiceUpdated> {
        let attributes = match prepare_seal_build(
            &self.provider,
            &self.context,
            &self.validator,
            &fork_choice_state,
            payload_attributes.as_ref(),
            &seal_build_input,
        ) {
            Ok(attributes) => attributes,
            Err(error) => return refusal_response(error).map_err(Into::into),
        };

        // The job is already installed, so a payload service that starts on acceptance resolves it.
        let updated = self
            .beacon_consensus
            .fork_choice_updated(fork_choice_state, Some(attributes))
            .await
            .map_err(EngineApiError::ForkChoiceUpdate)?;
        // `prepare_seal_build` accepted the authenticated input and the engine took the update.
        if updated.payload_status.is_valid() {
            self.authenticated_progress();
        }
        Ok(updated)
    }

    async fn get_payload_with_seal_v1(
        &self,
        payload_id: PayloadId,
    ) -> RpcResult<GetPayloadWithSealV1Response> {
        Ok(self.get_payload_with_seal(payload_id).await?)
    }

    async fn new_payload_with_seal_v1(
        &self,
        payload: ExecutionPayloadV3,
        expected_blob_versioned_hashes: Vec<B256>,
        parent_beacon_block_root: B256,
        seal_companion: SealCompanion,
    ) -> RpcResult<PayloadStatus> {
        Ok(self
            .new_payload_with_seal(
                payload,
                expected_blob_versioned_hashes,
                parent_beacon_block_root,
                &seal_companion,
            )
            .await?)
    }

    async fn admit_parent_v1(&self, pair_binding: Bytes) -> RpcResult<()> {
        let accounting = &self.context.parent_accounting;
        let store = accounting.durable_store().ok_or_else(|| {
            EngineApiError::other(ErrorObject::owned(
                ADMISSION_REFUSED_CODE,
                "recovery admission: the companion store is not open",
                None::<()>,
            ))
        })?;
        crate::recovery::admit_recovered_head(
            &self.provider,
            store,
            accounting,
            self.context.seal,
            &pair_binding,
            accounting.repair_limit(),
        )
        .map_err(|error| {
            EngineApiError::other(ErrorObject::owned(
                ADMISSION_REFUSED_CODE,
                format!("recovery admission refused: {error:#}"),
                None::<()>,
            ))
        })?;
        Ok(())
    }
}

/// The authenticated engine module: the stock Engine API plus the seal sibling.
pub struct UnicityEngineApiModule<Inner, Sibling> {
    inner: Inner,
    sibling: Sibling,
}

impl<Inner, Sibling> UnicityEngineApiModule<Inner, Sibling> {
    /// Wraps the stock Engine API module and the seal sibling.
    pub const fn new(inner: Inner, sibling: Sibling) -> Self {
        Self { inner, sibling }
    }
}

impl<Inner, Sibling> fmt::Debug for UnicityEngineApiModule<Inner, Sibling> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.debug_struct("UnicityEngineApiModule").finish_non_exhaustive()
    }
}

impl<Inner, Sibling> IntoEngineApiRpcModule for UnicityEngineApiModule<Inner, Sibling>
where
    Inner: IntoEngineApiRpcModule,
    Sibling: UnicityEngineApiServer + Send + Sync + 'static,
{
    fn into_rpc_module(self) -> RpcModule<()> {
        let mut module = self.inner.into_rpc_module();
        for method in DEFERRED_NEW_PAYLOAD_METHODS {
            module.remove_method(method);
        }
        module
            .merge(UnicityEngineApiServer::into_rpc(self.sibling).remove_context())
            .expect("the seal methods are additive and cannot conflict");
        module
    }
}

/// Builds the stock Engine API plus the seal sibling, sharing the node's build state.
///
/// The companion store is not held here. Its path comes from the node's datadir, which is only
/// reachable from the add-ons context, so the builder carries the store-independent state and the
/// shared store cell, and resolves the cell in [`EngineApiBuilder::build_engine_api`].
#[derive(Clone, Debug)]
pub struct UnicityEngineApiBuilder {
    state: SealBuildState,
    store: Arc<OnceLock<Arc<CompanionStore>>>,
    gossip: Option<GossipGate>,
}

impl UnicityEngineApiBuilder {
    /// Creates the builder from the store-independent state and shared store cell [`UnicityNode`]
    /// holds.
    pub const fn new(state: SealBuildState, store: Arc<OnceLock<Arc<CompanionStore>>>) -> Self {
        Self { state, store, gossip: None }
    }

    /// Gives the seal methods the gate that starts transaction gossip when they accept
    /// authenticated progress.
    pub fn with_gossip_gate(mut self, gate: GossipGate) -> Self {
        self.gossip = Some(gate);
        self
    }
}

/// The three `engine_*WithSealV1` capability strings this node serves.
///
/// D2 requires all three to be advertised together or not at all, so this is one list and the
/// capability set is built from it in one step. A client that saw a subset would believe it could
/// complete a flow the node cannot.
pub const SEAL_CAPABILITIES: &[&str] = &[
    "engine_forkchoiceUpdatedWithSealV1",
    "engine_newPayloadWithSealV1",
    "engine_getPayloadWithSealV1",
];

/// Stock newPayload methods are unavailable until they can authenticate and bind Unicity inputs.
pub const DEFERRED_NEW_PAYLOAD_METHODS: &[&str] = &[
    "engine_newPayloadV1",
    "engine_newPayloadV2",
    "engine_newPayloadV3",
    "engine_newPayloadV4",
    "engine_newPayloadV5",
];

/// Builds the node's capability set for authenticated seal admission.
///
/// This is the only place a Unicity node changes the advertised set.
/// [`EngineCapabilities::default`] is left untouched, so `EthereumNode` still reports exactly the
/// stock list.
pub fn unicity_engine_capabilities() -> EngineCapabilities {
    EngineCapabilities::new(
        CAPABILITIES
            .iter()
            .copied()
            .filter(|capability| !DEFERRED_NEW_PAYLOAD_METHODS.contains(capability))
            .chain(SEAL_CAPABILITIES.iter().copied()),
    )
}

impl<N> EngineApiBuilder<N> for UnicityEngineApiBuilder
where
    N: FullNodeComponents<Types = UnicityNode>,
    N::Provider: BlockReader<
            Block = reth_ethereum_primitives::Block,
            Header = Header,
            Transaction = reth_ethereum_primitives::TransactionSigned,
            Receipt = reth_ethereum_primitives::Receipt,
        > + HeaderProvider<Header = Header>
        + BlockNumReader
        + ChainSpecProvider<ChainSpec = ChainSpec>
        + StateProviderFactory
        + Clone
        + Send
        + Sync
        + 'static,
{
    type EngineApi = UnicityEngineApiModule<
        EngineApi<N::Provider, UnicityEngineTypes, N::Pool, UnicityEngineValidator, ChainSpec>,
        UnicityEngineApiImpl<N::Provider>,
    >;

    async fn build_engine_api(self, ctx: &AddOnsContext<'_, N>) -> eyre::Result<Self::EngineApi> {
        // Consensus initialization already opened and hydrated the same store before any
        // validation consumer started. The add-on receives that instance for seal delivery.
        let store = companion_store(&self.store, ctx.config.datadir().data_dir())?;
        let store: Arc<dyn CompanionSink> = store;
        let context = SealBuildContext { state: self.state, store };

        // Build the validator once and share it between the stock Engine API and the seal sibling.
        let validator = UnicityEngineValidatorBuilder.build(ctx).await?;
        let client = ClientVersionV1 {
            code: CLIENT_CODE,
            name: version_metadata().name_client.to_string(),
            version: version_metadata().cargo_pkg_version.to_string(),
            commit: version_metadata().vergen_git_sha.to_string(),
        };
        // `BasicEngineApiBuilder` hardcodes `EngineCapabilities::default()`. This fork builds the
        // same `EngineApi` with the three seal methods added, so the extension stays in
        // `crates/unicity` and the stock node's advertised set is untouched. The three are added in
        // one step, never incrementally.
        let inner = EngineApi::new(
            ctx.node.provider().clone(),
            ctx.config.chain.clone(),
            ctx.beacon_engine_handle.clone(),
            PayloadStore::new(ctx.node.payload_builder_handle().clone()),
            ctx.node.pool().clone(),
            ctx.node.task_executor().clone(),
            client,
            unicity_engine_capabilities(),
            validator.clone(),
            ctx.config.engine.accept_execution_requests_hash,
            ctx.node.network().clone(),
        );
        let mut sibling = UnicityEngineApiImpl::new(
            ctx.node.provider().clone(),
            ctx.beacon_engine_handle.clone(),
            context,
            validator,
            PayloadStore::new(ctx.node.payload_builder_handle().clone()),
        );
        if let Some(gate) = self.gossip {
            sibling = sibling.with_gossip_gate(gate);
        }
        Ok(UnicityEngineApiModule::new(inner, sibling))
    }
}

/// Path of the companion store under the chain's data directory.
///
/// The store is a sibling of reth's own `db` and `static_files` directories, never inside `db`, so
/// the fork never shares an MDBX environment with reth's consistency checks and migrations.
fn companion_store_path(chain_data_dir: &Path) -> PathBuf {
    chain_data_dir.join("unicity").join("companions")
}

/// Returns the shared companion store, opening it on first use and reusing it afterwards.
///
/// Consensus initialization opens this store before it returns a validator. The Engine add-on,
/// RPC read surface, and pruning task reuse that one cell. If two callers ever raced, the loser
/// drops its newly opened environment and returns the shared one.
pub fn companion_store(
    cell: &Arc<OnceLock<Arc<CompanionStore>>>,
    chain_data_dir: &Path,
) -> Result<Arc<CompanionStore>, StoreError> {
    if let Some(store) = cell.get() {
        return Ok(store.clone());
    }
    let opened = Arc::new(open_companion_store(companion_store_path(chain_data_dir))?);
    match cell.set(opened) {
        Ok(()) => Ok(cell.get().expect("the store was just set").clone()),
        Err(_) => Ok(cell.get().expect("another caller set the store").clone()),
    }
}

/// Outcome of a `unicity_getSealCompanionV1` query, refined against the canonical chain.
///
/// This is deliberately not [`Lookup`] passed through. The store cannot tell a pruned hash from one
/// it never saw, so the handler resolves the hash to a canonical block number before answering:
/// only a number below the published horizon answers `Unavailable`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", tag = "status")]
pub enum SealCompanionLookup {
    /// The companion is present in this node's store.
    Found {
        /// The companion, byte-identical to what was stored.
        companion: SealCompanion,
    },
    /// The hash resolves to a canonical block below the published retention horizon, so pruning
    /// dropped the companion and this node cannot produce it.
    Unavailable {
        /// The node's published retention horizon.
        horizon: u64,
    },
    /// Everything else: the hash is not in this node's canonical chain, or it resolves to a number
    /// at or above the horizon, or no horizon is published.
    ///
    /// This is not a statement about the block's validity or certification, per D2 part 3.
    Unknown,
}

/// JSON-RPC code for an internal failure in the `unicity` read methods.
const UNICITY_INTERNAL_ERROR_CODE: i32 = -32603;

/// JSON-RPC code of `unicity_getBlockHistoryProofV1` while the node still computes what it needs
/// for the answer ("resource unavailable" of EIP-1474). The caller asks again after a moment.
pub const UNICITY_NOT_READY_ERROR_CODE: i32 = -32002;

/// Error type for the `unicity` read methods.
#[derive(Debug)]
#[non_exhaustive]
pub enum UnicityRpcError {
    /// The companion store could not be read.
    Store(StoreError),
    /// The provider could not resolve the block hash.
    Provider(String),
}

impl std::fmt::Display for UnicityRpcError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Store(error) => write!(formatter, "companion store error: {error}"),
            Self::Provider(error) => {
                write!(formatter, "could not resolve the block hash: {error}")
            }
        }
    }
}

impl std::error::Error for UnicityRpcError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Store(error) => Some(error),
            Self::Provider(_) => None,
        }
    }
}

impl From<StoreError> for UnicityRpcError {
    fn from(error: StoreError) -> Self {
        Self::Store(error)
    }
}

impl From<UnicityRpcError> for ErrorObjectOwned {
    fn from(error: UnicityRpcError) -> Self {
        ErrorObject::owned(UNICITY_INTERNAL_ERROR_CODE, error.to_string(), None::<()>)
    }
}

/// The `unicity` read methods on the standard RPC transports.
///
/// These are on the standard namespace, not `engine`, because their consumers are proof export and
/// an operator rather than a consensus client on the JWT channel.
#[rpc(server, namespace = "unicity")]
pub trait UnicityRpc {
    /// Returns the retained companion for `block_hash`, refined against the canonical chain.
    ///
    /// An `unknown` answer means this node has no record of the hash or the hash resolves to a
    /// block at or above the published horizon. It is not a statement about the block's validity
    /// or certification.
    #[method(name = "getSealCompanionV1")]
    async fn get_seal_companion_v1(&self, block_hash: B256) -> RpcResult<SealCompanionLookup>;

    /// Returns the published retention horizon, or `null` if this node has not pruned.
    #[method(name = "sealCompanionHorizonV1")]
    async fn seal_companion_horizon_v1(&self) -> RpcResult<Option<u64>>;

    /// The activation-schedule rules this binary knows and what its latest block resolution saw
    /// (VT-07b). The `eth_config` fork list is the chain spec's and stays at Cancun; this is the
    /// Unicity rule view next to it.
    #[method(name = "rulesV1")]
    async fn rules_v1(&self) -> RpcResult<RulesV1>;

    /// The membership path of canonical block `block_number` in the registry's block history, for
    /// `blockInHistory`. Without `epoch` it is for the earliest recorded epoch that covers the
    /// block. The caller checks the answer against the registry it trusts. For a while after a
    /// start the answer is [`UNICITY_NOT_READY_ERROR_CODE`], and the caller asks again later.
    #[method(name = "getBlockHistoryProofV1", blocking)]
    fn get_block_history_proof_v1(
        &self,
        block_number: U64,
        epoch: Option<U64>,
    ) -> RpcResult<block_history::Proof>;
}

/// Answer of `unicity_rulesV1`.
#[derive(Clone, Debug, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RulesV1 {
    /// The spec every block runs under unless an active known rule says otherwise.
    pub genesis_spec: String,
    /// The rules this binary implements.
    pub known: Vec<KnownRuleV1>,
    /// Whether a canonical head has been observed yet; the lists below are empty until then.
    pub observed: bool,
    /// Effective or latched schedule entries at the canonical head.
    pub scheduled: Vec<ScheduledRuleV1>,
    /// Scheduled rules this binary lacks, in force or not yet.
    pub lacking: Vec<LackingRuleV1>,
    /// The bridge-receipt profile (bft-core#1355) this node verified against its genesis at
    /// startup and enforces at every parent: `null` for a generation without the rule.
    pub bridge_receipts: Option<BridgeReceiptsV1>,
}

/// The verified bridge-receipt profile in [`RulesV1`].
#[derive(Clone, Debug, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct BridgeReceiptsV1 {
    /// `unicity.rule/bridge-receipt-limit-v2`.
    pub rule_id: B256,
    /// The latched genesis activation's release digest.
    pub release_digest: B256,
    /// Its `notBeforeUcTime`.
    pub not_before_uc_time: u64,
    /// The genesis emitter table digest.
    pub table_digest: B256,
    /// The receipt limit in bytes.
    pub limit: u64,
}

/// A known rule in [`RulesV1`].
#[derive(Clone, Debug, serde::Serialize)]
pub struct KnownRuleV1 {
    /// Rule name.
    pub name: String,
    /// `keccak256("unicity.rule/" + name)`.
    pub id: B256,
}

/// A schedule entry in [`RulesV1`].
#[derive(Clone, Debug, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ScheduledRuleV1 {
    /// The rule id.
    pub rule_id: B256,
    /// The release digest the schedule names.
    pub release_digest: B256,
    /// The root epoch it takes effect from.
    pub root_epoch: u64,
    /// Whether the entry is latched.
    pub latched: bool,
    /// Whether this binary knows the rule.
    pub known: bool,
}

/// A scheduled rule the binary lacks, in [`RulesV1`].
#[derive(Clone, Debug, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct LackingRuleV1 {
    /// The rule id.
    pub rule_id: B256,
    /// The release digest the schedule names.
    pub release_digest: B256,
    /// The root epoch it takes effect from.
    pub root_epoch: u64,
}

/// Runtime state of the `unicity` read surface.
#[derive(Debug)]
pub struct UnicityRpcModuleImpl<Provider> {
    provider: Provider,
    store: Arc<CompanionStore>,
    /// The generation's bridge-receipt pins this node verified at startup (bft-core#1355).
    bridge_receipts: Option<reth_unicity_execution::bridge_receipts::BridgeReceiptPins>,
    history: Arc<BlockHistory>,
    /// The thread that computes the history's subtree roots, if one was needed.
    history_builder: Mutex<Option<JoinHandle<()>>>,
}

impl<Provider> UnicityRpcModuleImpl<Provider> {
    /// Creates the handler over the node's provider and the shared companion store.
    pub fn new(provider: Provider, store: Arc<CompanionStore>) -> Self {
        Self {
            provider,
            store,
            bridge_receipts: None,
            history: Default::default(),
            history_builder: Default::default(),
        }
    }

    /// The bridge-receipt pins the node verified against its genesis at startup, published in
    /// `unicity_rulesV1` for the paired shard node to compare with its generation profile.
    pub const fn with_bridge_receipts(
        mut self,
        pins: Option<reth_unicity_execution::bridge_receipts::BridgeReceiptPins>,
    ) -> Self {
        self.bridge_receipts = pins;
        self
    }
}

impl<Provider> UnicityRpcModuleImpl<Provider>
where
    Provider: BlockNumReader,
{
    /// Answers a lookup, refining the store's lossy result against the canonical chain.
    ///
    /// [`CompanionStore::get`] cannot compare an absent hash's number to the horizon, because an
    /// absent hash has no number it can read. Once a horizon exists it therefore answers
    /// `Unavailable` for any hash it does not hold, including one this node never saw. Here the
    /// provider resolves the hash to its canonical block number, and only a number below the
    /// horizon answers `Unavailable`; anything else answers `Unknown`. The boundary is exclusive
    /// because `prune_below` drops only numbers below the horizon, so a block at the horizon was
    /// never pruned.
    fn lookup(&self, block_hash: B256) -> Result<SealCompanionLookup, UnicityRpcError> {
        if let Lookup::Found(companion) = self.store.get(block_hash)? {
            return Ok(SealCompanionLookup::Found { companion });
        }

        // `block_number` reads the canonical hash-to-number index, so `None` means the hash is not
        // a canonical block this node holds.
        let Some(number) = self
            .provider
            .block_number(block_hash)
            .map_err(|error| UnicityRpcError::Provider(error.to_string()))?
        else {
            return Ok(SealCompanionLookup::Unknown);
        };
        let Some(horizon) = self.store.horizon()? else {
            return Ok(SealCompanionLookup::Unknown);
        };
        if number < horizon {
            Ok(SealCompanionLookup::Unavailable { horizon })
        } else {
            Ok(SealCompanionLookup::Unknown)
        }
    }
}

#[async_trait::async_trait]
impl<Provider> UnicityRpcServer for UnicityRpcModuleImpl<Provider>
where
    Provider: BlockNumReader + StateProviderFactory + Clone + 'static,
{
    async fn get_seal_companion_v1(&self, block_hash: B256) -> RpcResult<SealCompanionLookup> {
        Ok(self.lookup(block_hash)?)
    }

    async fn seal_companion_horizon_v1(&self) -> RpcResult<Option<u64>> {
        Ok(self.store.horizon().map_err(UnicityRpcError::from)?)
    }

    async fn rules_v1(&self) -> RpcResult<RulesV1> {
        let rules = reth_unicity_execution::rules::UnicityRules::global();
        let head = rules.head_view();
        Ok(RulesV1 {
            genesis_spec: format!("{:?}", reth_unicity_execution::rules::GENESIS_SPEC),
            known: rules
                .known_rules()
                .iter()
                .map(|k| KnownRuleV1 { name: k.name.to_string(), id: k.id })
                .collect(),
            observed: head.is_some(),
            scheduled: head
                .iter()
                .flat_map(|h| h.scheduled.iter())
                .map(|e| ScheduledRuleV1 {
                    rule_id: e.rule_id,
                    release_digest: e.release_digest,
                    root_epoch: e.root_epoch,
                    latched: e.latched,
                    known: e.known,
                })
                .collect(),
            lacking: head
                .iter()
                .flat_map(|h| h.lacking.iter())
                .map(|l| LackingRuleV1 {
                    rule_id: l.rule_id,
                    release_digest: l.release_digest,
                    root_epoch: l.root_epoch,
                })
                .collect(),
            bridge_receipts: self.bridge_receipts.map(|p| BridgeReceiptsV1 {
                rule_id: reth_unicity_execution::bridge_receipts::bridge_receipt_rule_id(),
                release_digest: p.release_digest,
                not_before_uc_time: p.not_before_uc_time,
                table_digest: p.table_digest,
                limit: reth_unicity_execution::bridge_receipts::MAX_BRIDGE_RECEIPT_BYTES as u64,
            }),
        })
    }

    fn get_block_history_proof_v1(
        &self,
        block_number: U64,
        epoch: Option<U64>,
    ) -> RpcResult<block_history::Proof> {
        self.block_history_proof(block_number.to(), epoch.map(|e| e.to())).map_err(|error| {
            let code = if matches!(error, block_history::ProofError::NotReady) {
                self.build_block_history();
                UNICITY_NOT_READY_ERROR_CODE
            } else {
                UNICITY_INTERNAL_ERROR_CODE
            };
            ErrorObject::owned(code, error.to_string(), None::<()>)
        })
    }
}

impl<Provider> UnicityRpcModuleImpl<Provider>
where
    Provider: BlockNumReader + StateProviderFactory + Clone + 'static,
{
    /// Starts to compute the subtree roots of the block history in the background, unless that
    /// already goes on. An error isn't lost: a request that needs the same blocks meets it too.
    fn build_block_history(&self) {
        let mut builder = self.history_builder.lock().unwrap_or_else(PoisonError::into_inner);
        if builder.as_ref().is_some_and(|thread| !thread.is_finished()) {
            return;
        }
        let (provider, history) = (self.provider.clone(), self.history.clone());
        let build = move || {
            let built = history.build(
                |slot| {
                    let word = provider.latest()?.storage(SEAL_REGISTRY, slot.into())?;
                    Ok(word.unwrap_or_default())
                },
                |start, end| provider.canonical_hashes_range(start, end),
            );
            if let Err(error) = built {
                tracing::debug!(target: "unicity::rpc", %error, "block history not built");
            }
        };
        match std::thread::Builder::new().name("block-history".into()).spawn(build) {
            Ok(thread) => *builder = Some(thread),
            Err(error) => {
                tracing::warn!(target: "unicity::rpc", %error, "no thread for the block history")
            }
        }
    }

    fn block_history_proof(
        &self,
        number: u64,
        epoch: Option<u64>,
    ) -> Result<block_history::Proof, block_history::ProofError<ProviderError>> {
        let state = self.provider.latest().map_err(block_history::ProofError::Provider)?;
        self.history.prove(
            number,
            epoch,
            |slot| Ok(state.storage(SEAL_REGISTRY, slot.into())?.unwrap_or_default()),
            |start, end| self.provider.canonical_hashes_range(start, end),
        )
    }
}

/// Builds the `unicity` read module over `provider` and the shared companion store.
///
/// Starts to compute the roots `unicity_getBlockHistoryProofV1` needs, in the background.
///
/// The caller merges the returned module into the standard transports. This is the module half of
/// the `extend_rpc_modules` hook; the context half stays in the node wiring, where the concrete
/// eth-api type is known.
pub fn unicity_rpc_module<Provider>(
    provider: Provider,
    store: Arc<CompanionStore>,
    bridge_receipts: Option<reth_unicity_execution::bridge_receipts::BridgeReceiptPins>,
) -> RpcModule<()>
where
    Provider: BlockNumReader + StateProviderFactory + Clone + 'static,
{
    let module = UnicityRpcModuleImpl::new(provider, store).with_bridge_receipts(bridge_receipts);
    module.build_block_history();
    module.into_rpc().remove_context()
}

#[cfg(test)]
mod tests {
    use super::{
        companion_store_path, GetPayloadWithSealV1Response, SealConfigV1, UnicityEngineApiModule,
        UnicityEngineApiServer, DEFERRED_NEW_PAYLOAD_METHODS, SEAL_CAPABILITIES,
    };
    use crate::node::UnicitySealConfig;
    use alloy_primitives::{Address, B256};
    use alloy_rpc_types_engine::{ForkchoiceState, ForkchoiceUpdated, PayloadId, PayloadStatus};
    use jsonrpsee::{
        core::RpcResult,
        types::{ErrorObjectOwned, Response},
        RpcModule,
    };
    use reth_rpc_api::IntoEngineApiRpcModule;
    use reth_unicity_execution::{
        block::BlockProfile,
        pairing::PairPins,
        update::B1Context,
        wire::{SealBuildInput, SealCompanion},
    };
    use std::path::Path;

    struct TestStockEngineApi(RpcModule<()>);

    impl IntoEngineApiRpcModule for TestStockEngineApi {
        fn into_rpc_module(self) -> RpcModule<()> {
            self.0
        }
    }

    struct TestSealEngineApi;

    fn unused_rpc_error() -> ErrorObjectOwned {
        ErrorObjectOwned::owned(-32000, "unused test method", None::<()>)
    }

    #[async_trait::async_trait]
    impl UnicityEngineApiServer for TestSealEngineApi {
        async fn seal_config_v1(&self) -> RpcResult<SealConfigV1> {
            Err(unused_rpc_error())
        }

        async fn fork_choice_updated_with_seal_v1(
            &self,
            _fork_choice_state: ForkchoiceState,
            _payload_attributes: Option<super::UnicityPayloadAttributes>,
            _seal_build_input: SealBuildInput,
        ) -> RpcResult<ForkchoiceUpdated> {
            Err(unused_rpc_error())
        }

        async fn get_payload_with_seal_v1(
            &self,
            _payload_id: PayloadId,
        ) -> RpcResult<GetPayloadWithSealV1Response> {
            Err(unused_rpc_error())
        }

        async fn new_payload_with_seal_v1(
            &self,
            _payload: super::ExecutionPayloadV3,
            _expected_blob_versioned_hashes: Vec<B256>,
            _parent_beacon_block_root: B256,
            _seal_companion: SealCompanion,
        ) -> RpcResult<PayloadStatus> {
            Err(unused_rpc_error())
        }

        async fn admit_parent_v1(&self, _pair_binding: alloy_primitives::Bytes) -> RpcResult<()> {
            Err(unused_rpc_error())
        }
    }

    #[test]
    fn seal_config_rpc_projects_the_node_owned_profile() {
        let seal = UnicitySealConfig {
            profile: BlockProfile {
                max_gas: 30_000_000,
                system_gas: 2_000_000,
                base_fee_floor: 1_000_000,
                elasticity: 2,
                change_denominator: 8,
            },
            fee_collector: Address::repeat_byte(0x12),
            pins: PairPins { network_id: 9, root_genesis_id: B256::repeat_byte(0x44) },
            b1: B1Context {
                bridge_receipts: None,
                network: 9,
                root_genesis_id: B256::repeat_byte(0x44),
                execution_chain_id: 1337,
                profile_hash: B256::repeat_byte(2),
                genesis_commitment: B256::repeat_byte(3),
                max_epochs: 2,
                hook: Default::default(),
            },
        };
        let reported = SealConfigV1::from(seal);
        assert_eq!(reported.version, 1);
        assert_eq!(reported.max_gas, seal.profile.max_gas);
        assert_eq!(reported.system_gas, seal.profile.system_gas);
        assert_eq!(reported.base_fee_floor, seal.profile.base_fee_floor);
        assert_eq!(reported.elasticity, seal.profile.elasticity);
        assert_eq!(reported.change_denominator, seal.profile.change_denominator);
        assert_eq!(reported.fee_collector, seal.fee_collector);
        assert_eq!(reported.network_id, 9);
        assert_eq!(reported.root_genesis_id, B256::repeat_byte(0x44));
        let json = serde_json::to_value(reported).unwrap();
        assert_eq!(json["feeCollector"], serde_json::json!(seal.fee_collector));
        assert_eq!(json["changeDenominator"], 8);
        assert_eq!(json["networkId"], 9);
        assert_eq!(json["rootGenesisId"], serde_json::json!(B256::repeat_byte(0x44)));
    }

    #[test]
    fn companion_store_path_is_a_unicity_subdirectory_of_the_chain_datadir() {
        assert_eq!(
            companion_store_path(Path::new("/data/mainnet")),
            Path::new("/data/mainnet/unicity/companions")
        );
    }

    #[tokio::test]
    async fn generic_engine_pipeline_sync_methods_are_refused() {
        let mut stock = RpcModule::new(());
        for method in DEFERRED_NEW_PAYLOAD_METHODS {
            stock.register_method(method, |_, _, _| ()).unwrap();
        }
        stock.register_method("engine_forkchoiceUpdatedV3", |_, _, _| ()).unwrap();

        let module = UnicityEngineApiModule::new(TestStockEngineApi(stock), TestSealEngineApi)
            .into_rpc_module();
        let registered: Vec<_> = module.method_names().collect();
        for method in DEFERRED_NEW_PAYLOAD_METHODS {
            assert!(!registered.contains(method), "{method} would bypass paired-seal admission");
            let request = format!(r#"{{"jsonrpc":"2.0","method":"{method}","params":[],"id":1}}"#);
            let (response, _) = module.raw_json_request(&request, 1).await.unwrap();
            let response: Response<'_, serde_json::Value> =
                serde_json::from_str(response.get()).unwrap();
            let result: Result<
                jsonrpsee::types::response::Success<'_, serde_json::Value>,
                ErrorObjectOwned,
            > = response.try_into();
            let error = result.unwrap_err();
            assert_eq!(error.code(), -32601, "{method} must fail as unavailable");
        }
        for method in SEAL_CAPABILITIES {
            assert!(
                registered.contains(method),
                "the paired-seal route {method} must remain registered"
            );
        }
        assert!(registered.contains(&"engine_forkchoiceUpdatedV3"));
    }
}
