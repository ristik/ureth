//! Unicity node wiring.
//!
//! [`UnicityNode`] implements [`NodeTypes`] with [`UnicityEngineTypes`] and replaces the stock
//! payload builder with [`UnicityExecutionPayloadBuilder`] resolving through a shared
//! [`SealJobRegistry`]. The node's add-ons register the `engine_forkchoiceUpdatedWithSealV1`
//! sibling through [`UnicityEngineApiBuilder`], so a future method can insert a
//! [`ResolvedPayloadJob`](crate::ResolvedPayloadJob) into the registry and then start an ordinary
//! build, which resolves that exact job.
//!
//! The seal siblings are reachable and advertised. Stock `newPayload` versions are withheld until
//! they can perform the same authenticated preflight. The M1 network has no P2P admission.
//!
//! The add-ons also mount the `unicity_getSealCompanionV1` and `unicity_sealCompanionHorizonV1`
//! read methods on the standard transports, over the same companion store the seal paths write.

use std::sync::{Arc, OnceLock};

use alloy_primitives::Address;
use alloy_rpc_types_engine::{ExecutionData, PayloadError};
use jsonrpsee::RpcModule;
use reth_chainspec::{ChainSpec, ChainSpecProvider, EthereumHardforks};
use reth_engine_primitives::{EngineApiValidator, PayloadValidator};
use reth_ethereum_payload_builder::{EthereumBuilderConfig, EthereumExecutionPayloadValidator};
use reth_ethereum_primitives::{Block, EthPrimitives, TransactionSigned};
use reth_evm::{ConfigureEvm, NextBlockEnvAttributes};
use reth_node_builder::{
    components::{
        BasicPayloadServiceBuilder, ComponentsBuilder, ConsensusBuilder, ExecutorBuilder,
        PayloadBuilderBuilder, PoolBuilder,
    },
    rpc::{BasicEngineValidatorBuilder, Identity, PayloadValidatorBuilder, RpcAddOns, RpcContext},
    AddOnsContext, BuilderContext, FullNodeComponents, FullNodeTypes, Node, NodeAdapter, NodeTypes,
    PayloadBuilderConfig,
};
use reth_node_ethereum::{EthereumEthApiBuilder, EthereumPoolBuilder};
use reth_payload_primitives::{
    validate_execution_requests, validate_version_specific_fields, EngineApiMessageVersion,
    EngineObjectValidationError, NewPayloadError, PayloadOrAttributes,
};
use reth_payload_validator::{cancun, prague, shanghai};
use reth_primitives_traits::{Block as _, SealedBlock};
use reth_provider::{CanonStateSubscriptions, EthStorage};
use reth_rpc_eth_api::{EngineEthFilter, EthFilterApiServer, QueryLimits};
use reth_rpc_server_types::RethRpcModule;
use reth_storage_api::{
    BlockIdReader, BlockNumReader, BlockReader, HeaderProvider, StateProviderFactory,
};
use reth_transaction_pool::{
    blobstore::DiskFileBlobStore, EthTransactionPool, PoolTransaction, TransactionPool,
};
use reth_unicity_execution::{
    block::BlockProfile,
    evm_factory::unicity_eth_config,
    node_evm::{UnicityBlockExecutionRegistry, UnicityNodeEvmConfig},
    pairing::PairPins,
    update::B1Context,
};
use reth_unicity_store::CompanionStore;

use crate::{
    gossip::{GossipGate, UnicityNetworkBuilder},
    prune::run_companion_pruner,
    registry::UnicityParentAccountings,
    rpc::{companion_store, unicity_rpc_module, SealBuildState, UnicityEngineApiBuilder},
    SealJobRegistry, UnicityConsensus, UnicityEngineTypes, UnicityExecutionPayloadBuilder,
    UnicityPayloadAttributes, DEFAULT_SEAL_JOB_CAPACITY,
};

/// Pinned profile and fee collector the seal build path uses.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UnicitySealConfig {
    /// Gas and fee profile the build path pins.
    pub profile: BlockProfile,
    /// Beneficiary the payload attributes must name.
    pub fee_collector: Address,
    /// Network and root genesis this pair is pinned to. Every pair binding is compared with it.
    pub pins: PairPins,
    /// B1 profile bindings every committed update is checked against.
    pub b1: B1Context,
}

/// Retention policy for the node's companion store.
///
/// The default is D2's full-node behaviour: retain every companion indefinitely and publish no
/// retention horizon. A pruned node opts in by naming a retention **depth**: the number of blocks
/// to keep behind the tip. It is not an absolute block number, because a running node moves and an
/// operator should not have to reconfigure the value every block. The published horizon stays
/// absolute and is computed as `tip - depth` by the pruning path.
///
/// The horizon read surface reports only what the node has actually dropped, so a node configured
/// with a depth that has not yet pruned still answers `null`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct UnicityRetentionConfig {
    depth: Option<u64>,
}

impl UnicityRetentionConfig {
    /// Retains every companion indefinitely and publishes no horizon. This is the default.
    pub const fn retain_indefinitely() -> Self {
        Self { depth: None }
    }

    /// Retains the last `depth` blocks behind the tip and prunes below the published horizon.
    pub const fn retain_last(depth: u64) -> Self {
        Self { depth: Some(depth) }
    }

    /// The configured retention depth, or `None` when the node retains indefinitely.
    pub const fn depth(&self) -> Option<u64> {
        self.depth
    }
}

/// A Unicity execution node.
///
/// The node uses [`UnicityEngineTypes`], the execution-aware payload builder, fee-aware consensus,
/// and a no-op network for M1 seal-only admission. Pool and ordinary RPC components remain shared
/// with Ethereum.
///
/// A caller that needs to insert seal jobs shares the registry with the node by constructing it
/// with [`UnicityNode::new`]; all clones observe the same entries. The node also publishes the
/// exact [`EthereumBuilderConfig`] it hands to the payload builder, because a seal job is
/// constructed outside the node and must reproduce that configuration for resolution to succeed.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct UnicityNode {
    registry: SealJobRegistry,
    builder_config: Arc<OnceLock<EthereumBuilderConfig>>,
    seal: UnicitySealConfig,
    parent_accounting: UnicityParentAccountings,
    execution_inputs: UnicityBlockExecutionRegistry,
    retention: UnicityRetentionConfig,
    proof_source: bool,
    repair_limit: u64,
    max_block_bytes: usize,
    companion_store: Arc<OnceLock<Arc<CompanionStore>>>,
    gossip: GossipGate,
}

impl UnicityNode {
    /// Creates a node whose payload builder resolves through `registry`.
    pub fn new(registry: SealJobRegistry, seal: UnicitySealConfig) -> Self {
        Self {
            registry,
            builder_config: Arc::new(OnceLock::new()),
            seal,
            parent_accounting: UnicityParentAccountings::default().require_durability(),
            execution_inputs: UnicityBlockExecutionRegistry::default(),
            retention: UnicityRetentionConfig::default(),
            proof_source: true,
            repair_limit: crate::recovery::DEFAULT_REPAIR_LIMIT,
            max_block_bytes: crate::limits::DEFAULT_MAX_BLOCK_BYTES,
            companion_store: Arc::new(OnceLock::new()),
            gossip: GossipGate::new(),
        }
    }

    /// The gate that starts transaction gossip: closed until an authenticated seal request is
    /// accepted (see [`crate::gossip`]).
    pub const fn gossip_gate(&self) -> &GossipGate {
        &self.gossip
    }

    /// Sets the companion retention policy.
    ///
    /// The default retains every companion indefinitely and publishes no horizon. A pruned node
    /// opts in with [`UnicityRetentionConfig::retain_last`].
    pub const fn with_retention(mut self, retention: UnicityRetentionConfig) -> Self {
        self.retention = retention;
        self
    }

    /// Sets whether pruning that could delete data before offline proof capture is refused.
    ///
    /// This protection is enabled by default.
    pub const fn with_proof_source(mut self, enabled: bool) -> Self {
        self.proof_source = enabled;
        self
    }

    /// Sets the maximum blocks replayed from a verified durable token during startup repair.
    pub const fn with_repair_limit(mut self, limit: u64) -> Self {
        self.repair_limit = limit;
        self
    }

    /// Sets the largest RLP length of a block this node builds.
    pub const fn with_max_block_bytes(mut self, bytes: usize) -> Self {
        self.max_block_bytes = bytes;
        self
    }

    /// Returns the companion retention policy.
    pub const fn retention(&self) -> UnicityRetentionConfig {
        self.retention
    }

    /// Returns the shared companion store cell.
    ///
    /// The engine API add-on and the standard RPC read surface resolve this one cell, so the store
    /// is opened once and both see the same entries and horizon.
    pub const fn companion_store(&self) -> &Arc<OnceLock<Arc<CompanionStore>>> {
        &self.companion_store
    }

    /// Returns the seal job registry shared with the payload builder.
    pub const fn registry(&self) -> &SealJobRegistry {
        &self.registry
    }

    /// Returns the pinned execution profile and fee collector.
    pub const fn seal(&self) -> UnicitySealConfig {
        self.seal
    }

    /// Returns the parent-accounting store shared with the payload builder and the seal method.
    pub const fn parent_accounting(&self) -> &UnicityParentAccountings {
        &self.parent_accounting
    }

    /// Returns the execution-input registry shared with the node EVM config.
    pub const fn execution_inputs(&self) -> &UnicityBlockExecutionRegistry {
        &self.execution_inputs
    }

    /// Returns the exact payload builder configuration the node resolved, once the payload builder
    /// has been constructed.
    ///
    /// A seal method constructs [`ResolvedPayloadJob`](crate::ResolvedPayloadJob) outside the node
    /// and must pass this value as its builder configuration. The builder re-derives the next-block
    /// attributes from the configuration it was handed and refuses a job that does not match, so a
    /// caller that derived its own copy would drift and fail resolution at runtime. This returns
    /// `None` before the payload service has been built.
    pub fn builder_config(&self) -> Option<&EthereumBuilderConfig> {
        self.builder_config.get()
    }
}

impl NodeTypes for UnicityNode {
    type Primitives = EthPrimitives;
    type ChainSpec = ChainSpec;
    type Storage = EthStorage;
    type Payload = UnicityEngineTypes;
}

impl<N> Node<N> for UnicityNode
where
    N: FullNodeTypes<Types = Self>,
    N::Provider: BlockIdReader + CanonStateSubscriptions,
{
    type ComponentsBuilder = ComponentsBuilder<
        N,
        UnicityPoolBuilder,
        BasicPayloadServiceBuilder<UnicityPayloadBuilderBuilder>,
        UnicityNetworkBuilder,
        UnicityExecutorBuilder,
        UnicityConsensusBuilder,
    >;
    type AddOns = UnicityNodeAddOns<NodeAdapter<N>>;

    fn components_builder(&self) -> Self::ComponentsBuilder {
        ComponentsBuilder::default()
            .node_types::<N>()
            .pool(UnicityPoolBuilder)
            .executor(
                UnicityExecutorBuilder::new(self.execution_inputs.clone(), self.seal.b1)
                    .with_profile(self.seal.profile),
            )
            .payload(BasicPayloadServiceBuilder::new(
                UnicityPayloadBuilderBuilder::new(
                    self.registry.clone(),
                    self.builder_config.clone(),
                    self.parent_accounting.clone(),
                    self.companion_store.clone(),
                )
                .with_max_block_bytes(self.max_block_bytes),
            ))
            // Transaction-only gossip among the configured (trusted) validator peers: the real
            // network, with every header/body download refused and `Idle` reported only after
            // authenticated seal progress (ristik/ureth#34). P2P still cannot admit a block.
            .network(UnicityNetworkBuilder::new(self.gossip.clone()))
            .consensus(
                UnicityConsensusBuilder::new(
                    self.seal,
                    self.parent_accounting.clone(),
                    self.companion_store.clone(),
                    self.repair_limit,
                )
                .with_proof_source(self.proof_source.then_some(self.retention)),
            )
    }

    fn add_ons(&self) -> Self::AddOns {
        // Consensus initialization opens this store before validation; the Engine add-on, RPC
        // read surface, and pruning task reuse the same cell.
        let store = self.companion_store.clone();
        let depth = self.retention.depth();
        let seal = self.seal;
        let repair_limit = self.repair_limit;
        RpcAddOns::new(
            EthereumEthApiBuilder::default(),
            UnicityEngineValidatorBuilder,
            UnicityEngineApiBuilder::new(
                SealBuildState {
                    registry: self.registry.clone(),
                    builder_config: self.builder_config.clone(),
                    seal: self.seal,
                    parent_accounting: self.parent_accounting.clone(),
                    execution_inputs: self.execution_inputs.clone(),
                    retention: self.retention,
                },
                self.companion_store.clone(),
            )
            .with_gossip_gate(self.gossip.clone()),
            BasicEngineValidatorBuilder::default(),
            Default::default(),
            Identity::new(),
        )
        .extend_rpc_modules(
            move |ctx: RpcContext<'_, NodeAdapter<N>, _>| -> eyre::Result<()> {
                // The context's eth-api type is concrete here, so `config` and `provider` are
                // reachable without naming the eth-api trait. The store cell is the same one the
                // engine API add-on resolved.
                let provider = ctx.provider().clone();
                let filter = ctx.registry.eth_handlers().filter.clone();
                let genesis = ctx.config().chain.genesis().number.unwrap_or_default();
                let log_module = |engine: bool| -> eyre::Result<_> {
                    use crate::logs::{check_history, parse_filter, LogQuery};

                    let mut logs = RpcModule::new(());
                    if !engine {
                        let filter = filter.clone();
                        let provider = provider.clone();
                        logs.register_async_method("eth_newFilter", move |params, _, _| {
                            let filter = filter.clone();
                            let provider = provider.clone();
                            async move {
                                let query = parse_filter(params)?;
                                check_history(&provider, genesis, &query, LogQuery::Installed)?;
                                EthFilterApiServer::new_filter(&filter, query).await
                            }
                        })?;
                    }
                    let filter = filter.clone();
                    let provider = provider.clone();
                    logs.register_async_method("eth_getLogs", move |params, _, _| {
                        let filter = filter.clone();
                        let provider = provider.clone();
                        async move {
                            let query = parse_filter(params)?;
                            check_history(&provider, genesis, &query, LogQuery::Direct)?;
                            if engine {
                                EngineEthFilter::logs(&filter, query, QueryLimits::no_limits())
                                    .await
                            } else {
                                EthFilterApiServer::logs(&filter, query).await
                            }
                        }
                    })?;
                    Ok(logs)
                };
                ctx.auth_module.replace_auth_methods(log_module(true)?)?;
                let logs = log_module(false)?;
                if ctx.modules.module_config().contains_http(&RethRpcModule::Eth) {
                    ctx.modules.replace_http(logs.clone())?;
                }
                if ctx.modules.module_config().contains_ws(&RethRpcModule::Eth) {
                    ctx.modules.replace_ws(logs.clone())?;
                }
                if ctx.modules.module_config().contains_ipc(&RethRpcModule::Eth) {
                    ctx.modules.replace_ipc(logs)?;
                }
                let store = companion_store(&store, ctx.config().datadir().data_dir())?;
                ctx.modules.merge_configured(unicity_rpc_module(
                    provider.clone(),
                    store.clone(),
                    seal.b1.bridge_receipts,
                ))?;

                let replay_provider = provider.clone();
                let replay_store = store.clone();
                ctx.node().evm_config().set_rpc_input_reader(Arc::new(move |block| {
                    crate::recovery::retained_rpc_input(
                        &replay_provider,
                        &replay_store,
                        seal,
                        block,
                    )
                    .map_err(Into::into)
                }));

                ctx.modules.merge_if_module_configured(
                    RethRpcModule::Eth,
                    crate::schedule_config::module(
                        provider.clone(),
                        ctx.node().evm_config().clone(),
                    )?,
                )?;
                // The same stock function also registers the Flashbots `ValidationApi` and the
                // hidden `TestingApi`, and this node deliberately keeps neither. Both are
                // block-production surfaces built on stock Ethereum rules: the first validates a
                // builder submission with an `EthereumEngineValidator`, the second builds a block
                // straight through the engine handle. On this node a block is valid only when it
                // carries the root input it is bound to, so either handler would answer
                // confidently under rules this node does not execute — worse than not answering.
                // Their absence costs nothing by default, since both sit behind opt-in modules.
                // Retention is driven by the canonical-state stream on the node's own executor.
                // The stream fires on every canonical change, including reorgs, so the block
                // cadence is the rate limit and no timer is needed. A failed pass is logged inside
                // the task and never takes the node down.
                ctx.node().task_executor().spawn_task(run_companion_pruner(
                    provider,
                    store,
                    depth,
                    repair_limit,
                ));
                Ok(())
            },
        )
    }
}

/// Builds the Ethereum pool and starts the canonical activation-schedule observer.
#[derive(Debug, Clone, Copy)]
pub struct UnicityPoolBuilder;

impl<N> PoolBuilder<N, UnicityNodeEvmConfig> for UnicityPoolBuilder
where
    N: FullNodeTypes<Types = UnicityNode>,
    N::Provider: CanonStateSubscriptions,
{
    type Pool = EthTransactionPool<N::Provider, DiskFileBlobStore, UnicityNodeEvmConfig>;

    async fn build_pool(
        self,
        ctx: &BuilderContext<N>,
        evm_config: UnicityNodeEvmConfig,
    ) -> eyre::Result<Self::Pool> {
        let pool = EthereumPoolBuilder::default().build_pool(ctx, evm_config).await?;
        let provider = ctx.provider().clone();
        let rules = reth_unicity_execution::rules::UnicityRules::global();
        ctx.task_executor().spawn_task(crate::rules_head::run_rules_head_observer(provider, rules));
        Ok(pool)
    }
}

/// Builds the fee-aware consensus validator from the exact token registry shared with seal RPC.
#[derive(Clone, Debug)]
pub struct UnicityConsensusBuilder {
    proof_source: Option<UnicityRetentionConfig>,
    seal: UnicitySealConfig,
    parent_accounting: UnicityParentAccountings,
    store: Arc<OnceLock<Arc<CompanionStore>>>,
    repair_limit: u64,
}

impl UnicityConsensusBuilder {
    /// Enables proof retention checks against the resolved node configuration.
    pub const fn with_proof_source(mut self, retention: Option<UnicityRetentionConfig>) -> Self {
        self.proof_source = retention;
        self
    }

    /// Creates a builder over the node's configured profile and parent tokens.
    pub const fn new(
        seal: UnicitySealConfig,
        parent_accounting: UnicityParentAccountings,
        store: Arc<OnceLock<Arc<CompanionStore>>>,
        repair_limit: u64,
    ) -> Self {
        Self { seal, parent_accounting, store, repair_limit, proof_source: None }
    }
}

impl<N> ConsensusBuilder<N> for UnicityConsensusBuilder
where
    N: FullNodeTypes<Types = UnicityNode>,
    N::Provider: BlockReader<
            Block = Block,
            Header = alloy_consensus::Header,
            Transaction = TransactionSigned,
        > + BlockNumReader
        + HeaderProvider<Header = alloy_consensus::Header>
        + ChainSpecProvider<ChainSpec = ChainSpec>
        + StateProviderFactory,
{
    type Consensus = Arc<UnicityConsensus>;

    async fn build_consensus(self, ctx: &BuilderContext<N>) -> eyre::Result<Self::Consensus> {
        use crate::recovery::hydrate_accounting;

        if let Some(retention) = self.proof_source {
            // Match LaunchContext::prune_config: CLI segments override TOML segments.
            let mut prune = ctx.config().prune_config().unwrap_or_default();
            prune.merge(ctx.reth_config().prune.clone());
            crate::prune::validate_proof_retention(&prune.segments, retention.depth())?;
        }
        let store = companion_store(&self.store, ctx.config().datadir().data_dir())?;
        self.parent_accounting.attach_store(store);
        self.parent_accounting.set_repair_limit(self.repair_limit);
        hydrate_accounting(ctx.provider(), &self.parent_accounting, self.seal.profile)?;
        // Hydrated tokens are cached projections: none resolves until the local Go side presents
        // its reauthenticated parent context for the head (`engine_admitParentV1`), which runs the
        // full recovery admission, replaying any missing head accounting under it. Startup never
        // exposes retained accounting by itself.
        let chain = ctx.chain_spec();
        let fees = crate::fees::FeeReader::new(ctx.provider().clone(), &chain, self.seal);
        crate::fees::validate_genesis(&chain, self.seal)?;
        Ok(Arc::new(
            UnicityConsensus::new(chain, self.seal.profile, self.parent_accounting).with_fees(fees),
        ))
    }
}

/// Builds [`UnicityNodeEvmConfig`], so the engine tree executes seal blocks with their bound input.
///
/// This replaces the stock Ethereum executor component. Without it the engine tree would execute an
/// imported seal block with the stock EVM, whose pre-execution rules reject the privileged system
/// prefix, so a valid seal block would be rejected after the import path already accepted it.
#[derive(Clone, Debug)]
pub struct UnicityExecutorBuilder {
    execution_inputs: UnicityBlockExecutionRegistry,
    b1: B1Context,
    /// The block profile, for the RPC bridge-receipt projection's widest ordinary cumulative gas.
    profile: Option<reth_unicity_execution::block::BlockProfile>,
}

impl UnicityExecutorBuilder {
    /// Creates the builder from the registry shared with the import path and the B1 bindings whose
    /// deployment pins the certificate batch compares the registry against.
    pub const fn new(execution_inputs: UnicityBlockExecutionRegistry, b1: B1Context) -> Self {
        Self { execution_inputs, b1, profile: None }
    }

    /// The node's block profile: the RPC receipt projection uses its ordinary capacity.
    pub const fn with_profile(
        mut self,
        profile: reth_unicity_execution::block::BlockProfile,
    ) -> Self {
        self.profile = Some(profile);
        self
    }
}

impl<Types, Node> ExecutorBuilder<Node> for UnicityExecutorBuilder
where
    Types: NodeTypes<ChainSpec = ChainSpec, Primitives = EthPrimitives>,
    Node: FullNodeTypes<Types = Types>,
{
    type EVM = UnicityNodeEvmConfig;

    async fn build_evm(self, ctx: &BuilderContext<Node>) -> eyre::Result<Self::EVM> {
        Ok(UnicityNodeEvmConfig::new(
            unicity_eth_config(ctx.chain_spec(), &self.b1),
            self.execution_inputs,
        )
        .with_bridge_projection(
            self.profile.and_then(|p| p.ordinary_capacity().ok()),
            self.b1.bridge_receipts,
        ))
    }
}

/// Builds [`UnicityExecutionPayloadBuilder`] for the payload service.
///
/// The builder owns a clone of the node's [`SealJobRegistry`] and a clone of the node's shared
/// builder-configuration slot. On construction it derives the configuration once, publishes it in
/// that slot, and hands the same value to the payload builder, so a seal method and the payload
/// service can never resolve against different configurations.
#[derive(Clone, Debug)]
pub struct UnicityPayloadBuilderBuilder {
    registry: SealJobRegistry,
    builder_config: Arc<OnceLock<EthereumBuilderConfig>>,
    parent_accounting: UnicityParentAccountings,
    store: Arc<OnceLock<Arc<CompanionStore>>>,
    max_block_bytes: usize,
}

impl UnicityPayloadBuilderBuilder {
    /// Creates a payload builder builder that resolves through `registry` and publishes the
    /// resolved configuration into `builder_config`.
    pub const fn new(
        registry: SealJobRegistry,
        builder_config: Arc<OnceLock<EthereumBuilderConfig>>,
        parent_accounting: UnicityParentAccountings,
        store: Arc<OnceLock<Arc<CompanionStore>>>,
    ) -> Self {
        Self {
            registry,
            builder_config,
            parent_accounting,
            store,
            max_block_bytes: crate::limits::DEFAULT_MAX_BLOCK_BYTES,
        }
    }

    /// Sets the largest RLP length of a built block.
    pub const fn with_max_block_bytes(mut self, bytes: usize) -> Self {
        self.max_block_bytes = bytes;
        self
    }

    /// Returns the registry shared with the resulting payload builder.
    pub const fn registry(&self) -> &SealJobRegistry {
        &self.registry
    }
}

impl<Node, Pool, Evm> PayloadBuilderBuilder<Node, Pool, Evm> for UnicityPayloadBuilderBuilder
where
    Node: FullNodeTypes<
        Types: NodeTypes<
            Payload = UnicityEngineTypes,
            ChainSpec = ChainSpec,
            Primitives = EthPrimitives,
        >,
    >,
    Pool: TransactionPool<Transaction: PoolTransaction<Consensus = TransactionSigned>>
        + Unpin
        + 'static,
    Evm: ConfigureEvm<Primitives = EthPrimitives, NextBlockEnvCtx = NextBlockEnvAttributes>
        + 'static,
{
    type PayloadBuilder = UnicityExecutionPayloadBuilder<Pool, Node::Provider, SealJobRegistry>;

    async fn build_payload_builder(
        self,
        ctx: &BuilderContext<Node>,
        pool: Pool,
        _evm_config: Evm,
    ) -> eyre::Result<Self::PayloadBuilder> {
        let store = companion_store(&self.store, ctx.config().datadir().data_dir())?;
        self.parent_accounting.attach_store(store);
        let conf = ctx.payload_builder_config();
        let chain = ctx.chain_spec().chain();
        let gas_limit = conf.gas_limit_for(chain);
        let skip_state_root = ctx.config().tree_config().skip_state_root();

        // The commitment in each job overrides `extra_data` inside the builder, so this base value
        // is only the node's configured default for paths that never enter a Unicity job. The
        // remaining fields are the stock Ethereum payload builder configuration.
        let base_config = EthereumBuilderConfig::new()
            .with_gas_limit(gas_limit)
            .with_max_blobs_per_block(conf.max_blobs_per_block())
            .with_extra_data(conf.extra_data())
            .with_skip_state_root(skip_state_root)
            .with_max_block_rlp_bytes(Some(self.max_block_bytes));

        // Publish the exact value handed to the builder. A seal job is constructed outside the
        // node, so it must read this slot rather than derive its own copy. `get_or_init` keeps the
        // first value, so even a second construction of the payload service hands out the same
        // configuration that was published.
        let base_config = self.builder_config.get_or_init(|| base_config).clone();

        // Track `max_payload_tasks` so the registry stays above the number of builds that can be in
        // flight. `grow_capacity` only raises the floor, so an already-held job is never evicted.
        self.registry.grow_capacity(registry_capacity(conf.max_payload_tasks()));

        Ok(UnicityExecutionPayloadBuilder::new(
            ctx.provider().clone(),
            pool,
            self.registry,
            base_config,
        )
        .with_parent_accounting(self.parent_accounting)
        // selection stops well before the job deadline, leaving time to finish the prefix
        .with_selection_cutoff(crate::DEFAULT_SELECTION_CUTOFF.min(conf.deadline() * 3 / 4))
        .with_job_lifetime(conf.deadline()))
    }
}

/// Capacity a Unicity node gives its [`SealJobRegistry`].
///
/// The upstream payload service admits at most `max_payload_tasks` builds to execute at once, so
/// four times that leaves headroom for jobs that are alive but not yet executing. The floor covers
/// a node that leaves the default in place.
fn registry_capacity(max_payload_tasks: usize) -> usize {
    DEFAULT_SEAL_JOB_CAPACITY.max(max_payload_tasks.saturating_mul(4))
}

/// Engine API validator for [`UnicityEngineTypes`].
///
/// This is the stock Ethereum payload structure validator plus the standard version-specific field
/// checks. It deliberately adds no Unicity-specific verdict: certificate authentication, the
/// registry state and the body outcomes are not available at this layer, and U3c to U3e own any
/// additional rejection rules on the methods that carry the companion.
#[derive(Debug, Clone)]
pub struct UnicityEngineValidator {
    inner: EthereumExecutionPayloadValidator<ChainSpec>,
}

impl UnicityEngineValidator {
    /// Instantiates a validator over the given chain spec.
    pub const fn new(chain_spec: Arc<ChainSpec>) -> Self {
        Self { inner: EthereumExecutionPayloadValidator::new(chain_spec) }
    }

    /// Returns the chain spec used by the validator.
    #[inline]
    fn chain_spec(&self) -> &ChainSpec {
        self.inner.chain_spec()
    }
}

impl PayloadValidator<UnicityEngineTypes> for UnicityEngineValidator {
    type Block = reth_ethereum_primitives::Block;

    fn convert_payload_to_block(
        &self,
        payload: ExecutionData,
    ) -> Result<SealedBlock<Self::Block>, NewPayloadError> {
        ensure_well_formed_seal_payload(self.chain_spec(), payload).map_err(Into::into)
    }
}

/// reth's `ensure_well_formed_payload` with one check left to execution: EIP-7702 (type-4)
/// transactions.
///
/// The stock check refuses a type-4 transaction unless the chain spec schedules Prague. A Unicity
/// chain spec never moves past Cancun; the EVM spec, and with it which transaction types are valid,
/// comes from the activation schedule in the parent state (bft-core#1230), which this stateless
/// layer cannot read. The executor runs every block under that spec, and revm refuses a type-4
/// transaction under a pre-Prague spec, so the block is still refused before the rule's epoch, on
/// build, import and replay alike. Every other check stays: the hash, the Shanghai and Cancun
/// fields, and no Prague sidecar (requests) while the chain spec has no Prague.
pub fn ensure_well_formed_seal_payload(
    chain_spec: &ChainSpec,
    payload: ExecutionData,
) -> Result<SealedBlock<Block>, PayloadError> {
    let ExecutionData { payload, sidecar } = payload;
    let expected_hash = payload.block_hash();
    let sealed_block = payload.try_into_block_with_sidecar(&sidecar)?.seal_slow();
    if expected_hash != sealed_block.hash() {
        return Err(PayloadError::BlockHash {
            execution: sealed_block.hash(),
            consensus: expected_hash,
        });
    }
    let timestamp = sealed_block.timestamp;
    shanghai::ensure_well_formed_fields(
        sealed_block.body(),
        chain_spec.is_shanghai_active_at_timestamp(timestamp),
    )?;
    cancun::ensure_well_formed_fields(
        &sealed_block,
        sidecar.cancun(),
        chain_spec.is_cancun_active_at_timestamp(timestamp),
    )?;
    prague::ensure_well_formed_sidecar_fields(
        sidecar.prague(),
        chain_spec.is_prague_active_at_timestamp(timestamp),
    )?;
    Ok(sealed_block)
}

impl EngineApiValidator<UnicityEngineTypes> for UnicityEngineValidator {
    fn validate_version_specific_fields(
        &self,
        version: EngineApiMessageVersion,
        payload_or_attrs: PayloadOrAttributes<'_, ExecutionData, UnicityPayloadAttributes>,
    ) -> Result<(), EngineObjectValidationError> {
        // Mirrors `EthereumEngineValidator`: the same execution-requests check and the same
        // version-specific field checks as a plain Ethereum node. No Unicity-specific verdict is
        // added here.
        payload_or_attrs
            .execution_requests()
            .map(|requests| validate_execution_requests(requests))
            .transpose()?;
        validate_version_specific_fields(self.chain_spec(), version, payload_or_attrs)
    }

    fn ensure_well_formed_attributes(
        &self,
        version: EngineApiMessageVersion,
        attributes: &UnicityPayloadAttributes,
    ) -> Result<(), EngineObjectValidationError> {
        validate_version_specific_fields(
            self.chain_spec(),
            version,
            PayloadOrAttributes::<ExecutionData, UnicityPayloadAttributes>::PayloadAttributes(
                attributes,
            ),
        )
    }
}

/// Builds [`UnicityEngineValidator`].
#[derive(Debug, Default, Clone, Copy)]
#[non_exhaustive]
pub struct UnicityEngineValidatorBuilder;

impl<N> PayloadValidatorBuilder<N> for UnicityEngineValidatorBuilder
where
    N: FullNodeComponents<Types = UnicityNode>,
{
    type Validator = UnicityEngineValidator;

    async fn build(self, ctx: &AddOnsContext<'_, N>) -> eyre::Result<Self::Validator> {
        Ok(UnicityEngineValidator::new(ctx.config.chain.clone()))
    }
}

/// Standard RPC add-ons for a Unicity node.
///
/// The engine API builder registers the seal siblings and advertises the three seal capabilities
/// together with the stock list. The `extend_rpc_modules` hook adds the `unicity` read methods on
/// the standard transports, sharing the same companion store. No stock method changes.
pub type UnicityNodeAddOns<N> =
    RpcAddOns<N, EthereumEthApiBuilder, UnicityEngineValidatorBuilder, UnicityEngineApiBuilder>;

#[cfg(test)]
mod tests {
    use super::{registry_capacity, UnicityNode, UnicitySealConfig};
    use crate::{SealJobRegistry, DEFAULT_SEAL_JOB_CAPACITY};
    use alloy_primitives::{Address, B256};
    use reth_unicity_execution::{block::BlockProfile, pairing::PairPins, update::B1Context};

    #[test]
    fn registry_capacity_tracks_max_payload_tasks_with_a_floor() {
        assert_eq!(registry_capacity(0), DEFAULT_SEAL_JOB_CAPACITY);
        assert_eq!(registry_capacity(1), DEFAULT_SEAL_JOB_CAPACITY);
        assert_eq!(registry_capacity(4), DEFAULT_SEAL_JOB_CAPACITY);
        assert_eq!(registry_capacity(5), 20);
        assert_eq!(registry_capacity(usize::MAX), usize::MAX);
    }

    #[test]
    fn proof_source_retention_is_enabled_by_default() {
        let node = UnicityNode::new(
            SealJobRegistry::new(),
            UnicitySealConfig {
                profile: BlockProfile {
                    max_gas: 30_000_000,
                    system_gas: 2_000_000,
                    base_fee_floor: 1_000_000,
                    elasticity: 2,
                    change_denominator: 8,
                },
                fee_collector: Address::ZERO,
                pins: PairPins { network_id: 1, root_genesis_id: B256::repeat_byte(1) },
                b1: B1Context {
                    bridge_receipts: None,
                    network: 1,
                    root_genesis_id: B256::repeat_byte(1),
                    execution_chain_id: 1337,
                    profile_hash: B256::repeat_byte(2),
                    genesis_commitment: B256::repeat_byte(3),
                    max_epochs: 2,
                    hook: Default::default(),
                },
            },
        );
        assert!(node.proof_source);
    }
}
