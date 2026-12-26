//! A seal-capable Reth node binary.
//!
//! The node, its Engine API seal siblings and the `unicity` read methods all live in
//! `reth-unicity-payload`; this binary only turns operator configuration into the constructor
//! arguments of `UnicityNode`. Nothing about the block profile is compiled in.

#![allow(missing_docs)]

#[global_allocator]
static ALLOC: reth_cli_util::allocator::Allocator = reth_cli_util::allocator::new_allocator();

// Required for "override_allocator_on_supported_platforms".
#[cfg(all(feature = "jemalloc", unix))]
use reth_cli_util::allocator::tikv_jemalloc_sys as _;

#[cfg(all(feature = "jemalloc-prof", unix))]
#[unsafe(export_name = "malloc_conf")]
static MALLOC_CONF: &[u8] = b"prof:true,prof_active:true,lg_prof_sample:19\0";

mod checkpoint;

use alloy_primitives::{Address, B256};
use clap::{Args, Parser};
use reth_cli::chainspec::ChainSpecParser;
use reth_cli_runner::{CliRunner, CliRunnerConfig};
use reth_config::Config as RethConfig;
use reth_ethereum_cli::{
    chainspec::EthereumChainSpecParser,
    interface::{Cli, Commands},
};
use reth_rpc_server_types::DefaultRpcModuleValidator;
use reth_tasks::RayonConfig;
use reth_unicity_execution::{
    block::BlockProfile,
    bridge_receipts::{genesis_bears_rule, verify_chain_spec_genesis, BridgeReceiptPins},
    pairing::PairPins,
    rules::UnicityRules,
    update::B1Context,
};
use reth_unicity_payload::{
    limits::{max_transaction_bytes, DEFAULT_MAX_BLOCK_BYTES, MIN_MAX_BLOCK_BYTES},
    recovery::ACCOUNTING_WINDOW,
    SealJobRegistry, UnicityNode, UnicityRetentionConfig, UnicitySealConfig,
};
use std::{sync::Arc, time::Duration};
use tracing::{info, warn};

#[derive(Clone, Debug)]
struct UnicityChainSpecParser;

impl ChainSpecParser for UnicityChainSpecParser {
    type ChainSpec = <EthereumChainSpecParser as ChainSpecParser>::ChainSpec;

    const SUPPORTED_CHAINS: &'static [&'static str] = EthereumChainSpecParser::SUPPORTED_CHAINS;

    fn parse(s: &str) -> eyre::Result<Arc<Self::ChainSpec>> {
        let chain = EthereumChainSpecParser::parse(s)?;
        // Genesis initialization can index explicitly allocated slots with zero values.
        for (address, account) in &chain.genesis().alloc {
            eyre::ensure!(
                account.code.as_ref().is_some_and(|code| !code.is_empty()) ||
                    account.storage.as_ref().is_none_or(|slots| slots.is_empty()),
                "genesis account {address} allocates storage without code"
            );
        }
        Ok(chain)
    }
}

/// Operator configuration for the Unicity node.
///
/// Every value the node pins comes from here. The gas reservation has no binary-local default
/// because it must cover the B1 profile envelope for the chosen `W_cert`. The fee collector has no
/// sensible default — a zero address would silently burn fees — so it is required.
#[derive(Debug, Clone, Args)]
struct UnicityArgs {
    /// Beneficiary every Unicity payload attributes must name.
    #[arg(long = "unicity.fee-collector", value_name = "ADDRESS")]
    fee_collector: Address,

    /// Root network identifier this pair is pinned to. Every pair binding must name it.
    ///
    /// The explicit id keeps this argument apart from reth's own `--network-id` (the P2P override,
    /// whose clap id is `network_id`): sharing the id made this required argument unsatisfiable
    /// in the full node command.
    #[arg(id = "unicity_network_id", long = "unicity.network-id", value_name = "ID")]
    network_id: u64,

    /// Identity of the pinned root genesis this pair is pinned to. Every pair binding must name
    /// it.
    #[arg(long = "unicity.root-genesis-id", value_name = "HASH")]
    root_genesis_id: B256,

    /// Execution chain identifier every update must name.
    #[arg(long = "unicity.chain-id", value_name = "ID")]
    chain_id: u64,

    /// `SHA-256` of the complete execution profile, equal to the registry's `b1.profileHash`.
    #[arg(long = "unicity.profile-hash", value_name = "HASH")]
    profile_hash: B256,

    /// The registry's `genesisCommitment`: a deployment pin kept outside the profile hash
    /// preimage.
    #[arg(long = "unicity.genesis-commitment", value_name = "HASH")]
    genesis_commitment: B256,

    /// `B`: the most validator epochs one execution block may install (2: the supersession span).
    #[arg(long = "unicity.max-epochs-per-update", value_name = "EPOCHS")]
    max_epochs: u64,

    /// The custody contract the mandatory records hook applies imported root records to after
    /// EIP-4788. Absent: the chain has no custody and no hook. It is part of the profile hash.
    #[arg(long = "unicity.records-custody", value_name = "ADDRESS")]
    records_custody: Option<Address>,

    /// `H_records`: the most records one block's hook applies (1..=32 with a custody contract).
    #[arg(long = "unicity.h-records", default_value_t = 0, value_name = "RECORDS")]
    h_records: u32,

    /// Gross gas the profile reserves for applying one record in the hook.
    #[arg(long = "unicity.hook-record-gas", default_value_t = 0, value_name = "GAS")]
    hook_record_gas: u64,

    /// The election module whose `elect(origin)` the mandatory hook calls after the records.
    /// Absent: the chain has no election. Needs the records hook. It is part of the profile
    /// hash.
    #[arg(long = "unicity.election", value_name = "ADDRESS")]
    election: Option<Address>,

    /// Gross gas the profile reserves for one `elect` call (the genesis-measured worst case with
    /// its margin; `ubft engine-api check-elect-gas` prints it).
    #[arg(long = "unicity.elect-gas", default_value_t = 0, value_name = "GAS")]
    elect_gas: u64,

    /// Header gas limit (`g_max`), retained as the real EVM block gas limit.
    #[arg(long = "unicity.max-gas")]
    max_gas: u64,

    /// Combined gross open/finalize reservation (`g_sys`).
    #[arg(long = "unicity.system-gas")]
    system_gas: u64,

    /// Positive base-fee floor.
    #[arg(long = "unicity.base-fee-floor", default_value_t = 1_000_000)]
    base_fee_floor: u64,

    /// EIP-1559 elasticity denominator.
    #[arg(long = "unicity.elasticity", default_value_t = 2)]
    elasticity: u64,

    /// EIP-1559 base-fee change denominator.
    #[arg(long = "unicity.base-fee-change-denominator", default_value_t = 8)]
    base_fee_change_denominator: u64,

    /// Number of blocks of companions to retain behind the tip.
    ///
    /// Absent retains every companion indefinitely and publishes no horizon.
    #[arg(long = "unicity.companion-retention-depth", value_name = "BLOCKS")]
    companion_retention_depth: Option<u64>,

    /// Seconds a clean stop waits for pending writes before continuing shutdown.
    #[arg(
        long = "unicity.graceful-shutdown-timeout",
        default_value_t = 45,
        value_name = "SECONDS"
    )]
    graceful_shutdown_timeout: u64,

    /// Disable protection against pruning receipt, transaction and companion data needed for
    /// offline proof capture.
    #[arg(long = "unicity.no-proof-source")]
    no_proof_source: bool,

    /// Serve state proofs for the full retained chain on private RPC for validator-registry
    /// replay.
    #[arg(long = "unicity.archive-state-proofs")]
    archive_state_proofs: bool,

    /// Release digest of the bridge-receipt rule's latched genesis activation (bft-core#1355).
    /// Together with the two flags below it pins the generation's rule: the node then requires
    /// the latched epoch-1 entry with change id 1 and the emitter table at genesis and at every
    /// parent. All three or none.
    #[arg(long = "unicity.bridge-receipt-release", value_name = "HASH")]
    bridge_receipt_release: Option<B256>,

    /// `notBeforeUcTime` of the bridge-receipt rule's genesis activation.
    #[arg(long = "unicity.bridge-receipt-not-before", value_name = "UC_TIME")]
    bridge_receipt_not_before: Option<u64>,

    /// Digest of the genesis bridge emitter table.
    #[arg(long = "unicity.bridge-emitter-digest", value_name = "HASH")]
    bridge_emitter_digest: Option<B256>,

    /// Maximum historical blocks replayed from a durable parent-accounting token at startup.
    #[arg(long = "unicity.accounting-repair-limit", default_value_t = 64, value_name = "BLOCKS")]
    accounting_repair_limit: u64,

    /// Largest RLP length of a block this node builds. Pool transactions that don't fit are
    /// skipped. bft-core derives it from the size its execution journal retains.
    #[arg(long = "unicity.max-block-bytes", default_value_t = DEFAULT_MAX_BLOCK_BYTES, value_name = "BYTES")]
    max_block_bytes: usize,
}

impl UnicityArgs {
    /// Checks the block size limit and returns the pool's transaction limit: `configured`, or the
    /// largest transaction that fits into a block if that is smaller.
    fn pool_transaction_limit(&self, configured: usize) -> eyre::Result<usize> {
        eyre::ensure!(
            self.max_block_bytes >= MIN_MAX_BLOCK_BYTES,
            "--unicity.max-block-bytes {} is below the minimum of {MIN_MAX_BLOCK_BYTES}",
            self.max_block_bytes
        );
        Ok(configured.min(max_transaction_bytes(self.max_block_bytes)))
    }

    /// Validates the configured block profile before the node starts.
    ///
    /// The default values are the `PROFILE` constant in `crates/unicity/execution/src/block.rs`.
    /// A rejected profile names the `BlockAccountingError` variant, so the operator sees the
    /// reason instead of a later, more confusing failure.
    fn profile(&self) -> eyre::Result<BlockProfile> {
        let profile = BlockProfile {
            max_gas: self.max_gas,
            system_gas: self.system_gas,
            base_fee_floor: self.base_fee_floor,
            elasticity: self.elasticity,
            change_denominator: self.base_fee_change_denominator,
        };
        profile.validate().map_err(|err| eyre::eyre!("invalid --unicity profile: {err:?}"))
    }

    /// Validates the pinned B1 bindings and that `g_sys` covers the profile envelope.
    fn b1(&self, profile: &BlockProfile, governed: bool) -> eyre::Result<B1Context> {
        let context = B1Context {
            network: u16::try_from(self.network_id)
                .map_err(|_| eyre::eyre!("--unicity.network-id must fit 16 bits"))?,
            root_genesis_id: self.root_genesis_id,
            execution_chain_id: self.chain_id,
            profile_hash: self.profile_hash,
            genesis_commitment: self.genesis_commitment,
            max_epochs: self.max_epochs,
            hook: reth_unicity_execution::hook::RecordsHook {
                custody: self.records_custody.unwrap_or(Address::ZERO),
                h_records: self.h_records,
                record_gas: self.hook_record_gas,
                election: self.election.unwrap_or(Address::ZERO),
                elect_gas: self.elect_gas,
            },
            bridge_receipts: self.bridge_receipts()?,
        };
        context.hook.validate().map_err(|err| eyre::eyre!("invalid records hook: {err:?}"))?;
        let required = if governed {
            context.required_governed_system_gas()
        } else {
            context.required_system_gas()
        };
        let required =
            required.map_err(|err| eyre::eyre!("invalid --unicity B1 profile: {err:?}"))?;
        if profile.system_gas < required {
            eyre::bail!(
                "--unicity.system-gas {} is below the {required} the B1 profile envelope needs",
                profile.system_gas
            );
        }
        Ok(context)
    }

    /// The pair pins every binding must name.
    const fn pins(&self) -> PairPins {
        PairPins { network_id: self.network_id, root_genesis_id: self.root_genesis_id }
    }

    /// The bridge-receipt pins: all three flags or none.
    fn bridge_receipts(&self) -> eyre::Result<Option<BridgeReceiptPins>> {
        match (
            self.bridge_receipt_release,
            self.bridge_receipt_not_before,
            self.bridge_emitter_digest,
        ) {
            (None, None, None) => Ok(None),
            (Some(release_digest), Some(not_before_uc_time), Some(table_digest)) => {
                Ok(Some(BridgeReceiptPins { release_digest, not_before_uc_time, table_digest }))
            }
            _ => Err(eyre::eyre!(
                "--unicity.bridge-receipt-release, --unicity.bridge-receipt-not-before and \
                 --unicity.bridge-emitter-digest go together"
            )),
        }
    }

    /// The companion retention policy this configuration selects.
    ///
    /// An absent depth maps to indefinite retention; a configured depth is a number of blocks
    /// behind the tip, not an absolute block number.
    const fn retention(&self) -> UnicityRetentionConfig {
        match self.companion_retention_depth {
            Some(depth) => UnicityRetentionConfig::retain_last(depth),
            None => UnicityRetentionConfig::retain_indefinitely(),
        }
    }

    /// Whether this validator protects data needed for offline proof capture.
    const fn proof_source_enabled(&self) -> bool {
        !self.no_proof_source
    }

    fn validate_retention(&self) -> eyre::Result<()> {
        let Some(depth) = self.companion_retention_depth else {
            return Ok(());
        };
        let required =
            ACCOUNTING_WINDOW.checked_add(self.accounting_repair_limit).ok_or_else(|| {
                eyre::eyre!("accounting repair limit is too large for companion retention")
            })?;
        eyre::ensure!(
            depth >= required,
            "--unicity.companion-retention-depth ({depth}) must be at least accounting window + repair limit ({required})"
        );
        Ok(())
    }

    /// Reject proof-source settings that could prune required data before services start.
    fn validate_proof_source(
        &self,
        cli_prune: Option<reth_config::PruneConfig>,
        toml_prune: reth_config::PruneConfig,
    ) -> eyre::Result<()> {
        if !self.proof_source_enabled() && !self.archive_state_proofs {
            return Ok(());
        }
        let effective = match cli_prune {
            Some(mut cli) => {
                cli.merge(toml_prune);
                cli
            }
            None => toml_prune,
        };
        if self.archive_state_proofs {
            eyre::ensure!(
                effective.segments.account_history.is_none() &&
                    effective.segments.storage_history.is_none(),
                "--unicity.archive-state-proofs requires unpruned account and storage history"
            );
        }
        if self.proof_source_enabled() {
            reth_unicity_payload::prune::validate_proof_retention(
                &effective.segments,
                self.companion_retention_depth,
            )?;
        }
        Ok(())
    }
}

#[cfg(feature = "shutdown-test-hooks")]
static PROVIDER_EXIT: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

#[cfg(feature = "shutdown-test-hooks")]
extern "C" fn exit_window() {
    // Keep process exit tearing down C++ statics long enough for a live thread to reach
    // RocksDB's timer_mutex lock, reproducing the old abort deterministically.
    if std::env::var_os("UNICITY_TEST_NORMAL_EXIT").is_some() {
        std::thread::sleep(std::time::Duration::from_millis(2000));
    }
}

#[cfg(feature = "shutdown-test-hooks")]
#[used]
#[unsafe(link_section = ".fini_array")]
static EXIT_WINDOW: extern "C" fn() = exit_window;

/// Flush logs and exit without running process exit handlers or C++ destructors.
/// Shutdown has already completed; living node threads may still hold database handles.
fn exit_without_handlers(code: i32) -> ! {
    use std::io::Write;
    let _ = std::io::stdout().flush();
    let _ = std::io::stderr().flush();
    #[cfg(feature = "shutdown-test-hooks")]
    if std::env::var_os("UNICITY_TEST_KEEP_PROVIDER").is_some() {
        PROVIDER_EXIT.store(true, std::sync::atomic::Ordering::Release);
    }
    #[cfg(feature = "shutdown-test-hooks")]
    if std::env::var_os("UNICITY_TEST_NORMAL_EXIT").is_some() {
        std::process::exit(code);
    }
    #[cfg(unix)]
    unsafe {
        unsafe extern "C" {
            fn _exit(status: i32) -> !;
        }
        _exit(code)
    }
    #[cfg(not(unix))]
    std::process::exit(code)
}

fn main() {
    reth_cli_util::sigsegv_handler::install();

    // Enable backtraces unless a RUST_BACKTRACE value has already been explicitly provided.
    if std::env::var_os("RUST_BACKTRACE").is_none() {
        unsafe { std::env::set_var("RUST_BACKTRACE", "1") };
    }

    let cli = Cli::<
        UnicityChainSpecParser,
        UnicityArgs,
        DefaultRpcModuleValidator,
        checkpoint::CheckpointCommand,
    >::parse();
    let runtime_config = match &cli.command {
        Commands::Node(command) => reth_tasks::RuntimeConfig::default().with_rayon(RayonConfig {
            reserved_cpu_cores: command.engine.reserved_cpu_cores,
            proof_storage_worker_threads: command.engine.storage_worker_count,
            proof_account_worker_threads: command.engine.account_worker_count,
            prewarming_threads: command.engine.prewarming_threads,
            ..Default::default()
        }),
        _ => reth_tasks::RuntimeConfig::default(),
    };
    let timeout = match &cli.command {
        Commands::Node(command) => Duration::from_secs(command.ext.graceful_shutdown_timeout),
        _ => Duration::from_secs(45),
    };
    let runner = match CliRunner::try_with_runtime_config(runtime_config) {
        Ok(runner) => {
            runner.with_config(CliRunnerConfig::new().with_graceful_shutdown_timeout(timeout))
        }
        Err(err) => {
            eprintln!("Error: {err:?}");
            exit_without_handlers(1);
        }
    };
    if let Err(err) = cli.with_runner(runner, async move |mut builder, args: UnicityArgs| {
            checkpoint::refuse_incomplete(builder.config().datadir().data_dir())?;
            let profile = args.profile()?;
            let b1 = args.b1(&profile, reth_unicity_payload::governed(&builder.config().chain))?;
            // The genesis tuple and emitter table are verified before any service starts, so the
            // node never builds or imports a payload under a divergent activation.
            if b1.bridge_receipts.is_none() && genesis_bears_rule(&builder.config().chain) {
                eyre::bail!(
                    "the genesis carries the bridge-receipt rule (bft-core#1355) but this node pins \
                     no bridge-receipt profile: pass --unicity.bridge-receipt-release, \
                     --unicity.bridge-receipt-not-before and --unicity.bridge-emitter-digest"
                );
            }
            if let Some(pins) = b1.bridge_receipts {
                let table =
                    verify_chain_spec_genesis(&builder.config().chain, &UnicityRules::global(), &pins)
                        .map_err(|err| eyre::eyre!("bridge-receipt genesis check failed: {err}"))?;
                info!(
                    target: "reth::unicity",
                    emitters = table.entries().len(),
                    digest = %pins.table_digest,
                    "bridge-receipt rule pinned at genesis"
                );
            }
            args.validate_retention()?;
            let configured = builder.config().txpool.max_tx_input_bytes;
            let limit = args.pool_transaction_limit(configured)?;
            if limit < configured {
                warn!(
                    target: "reth::unicity",
                    configured, limit, "pool transaction limit lowered to what fits into a block"
                );
                builder.config_mut().txpool.max_tx_input_bytes = limit;
            }
            if args.proof_source_enabled() || args.archive_state_proofs {
                // Validate before launch starts payload-building and other node services.
                // Keep the same CLI-over-TOML precedence as LaunchContext::prune_config.
                let node_config = builder.config();
                let config_path = node_config
                    .config
                    .clone()
                    .unwrap_or_else(|| node_config.datadir().config());
                let disk_config = RethConfig::from_path(config_path)?;
                args.validate_proof_source(node_config.prune_config(), disk_config.prune)?;
            }
            if args.archive_state_proofs {
                let rpc = &mut builder.config_mut().rpc;
                eyre::ensure!(
                    (!rpc.http || rpc.http_addr.is_loopback()) &&
                        (!rpc.ws || rpc.ws_addr.is_loopback()) &&
                        rpc.auth_addr.is_loopback(),
                    "--unicity.archive-state-proofs requires loopback RPC addresses"
                );
                rpc.rpc_eth_proof_window = u64::MAX;
            }
            if !args.proof_source_enabled() {
                warn!(
                    target: "reth::unicity",
                    "proof-source retention protection is disabled; pruning may permanently remove data required for offline proof capture"
                );
            }
            let seal = UnicitySealConfig {
                profile,
                fee_collector: args.fee_collector,
                pins: args.pins(),
                b1,
            };

            info!(target: "reth::cli", "Launching Unicity node");
            let handle = builder
                .node(
                    UnicityNode::new(SealJobRegistry::new(), seal)
                        .with_retention(args.retention())
                        .with_proof_source(args.proof_source_enabled())
                        .with_repair_limit(args.accounting_repair_limit)
                        .with_max_block_bytes(args.max_block_bytes),
                )
                .launch()
                .await?;
            #[cfg(feature = "shutdown-test-hooks")]
            if std::env::var_os("UNICITY_TEST_KEEP_PROVIDER").is_some() {
                use reth_provider::{BlockNumReader, providers::RocksDBProvider};
                let provider = handle.node.provider.clone();
                std::thread::spawn(move || loop {
                    let _ = provider.best_block_number();
                    std::thread::sleep(Duration::from_millis(1));
                });
                let dir = std::env::var_os("UNICITY_TEST_ROCKSDB_DIR")
                    .map(std::path::PathBuf::from)
                    .unwrap_or_else(|| {
                        std::env::temp_dir().join(format!("unicity-exit-rocksdb-{}", std::process::id()))
                    });
                let _ = std::fs::create_dir_all(&dir);
                let rocksdb = RocksDBProvider::builder(&dir)
                    .with_default_tables()
                    .build()
                    .expect("open test RocksDB provider");
                std::thread::spawn(move || {
                    while !PROVIDER_EXIT.load(std::sync::atomic::Ordering::Acquire) {
                        let _ = rocksdb.db_stats();
                        std::thread::sleep(Duration::from_millis(1));
                    }
                    std::thread::sleep(std::time::Duration::from_millis(100));
                    drop(rocksdb);
                });
            }

            handle.wait_for_node_exit().await
        },
    ) {
        eprintln!("Error: {err:?}");
        exit_without_handlers(1);
    }
    exit_without_handlers(0);
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloy_primitives::Address;
    use reth_prune_types::{PruneMode, ReceiptsLogPruneConfig};

    const ROOT_GENESIS: &str =
        "--unicity.root-genesis-id=0x0101010101010101010101010101010101010101010101010101010101010101";

    fn node_command(extra: &[&str]) -> Result<(), clap::Error> {
        let mut args = vec![
            "unicity-reth",
            "node",
            "--unicity.fee-collector=0x000000000000000000000000000000000000dead",
            ROOT_GENESIS,
            "--unicity.chain-id=1337",
            "--unicity.profile-hash=0x0202020202020202020202020202020202020202020202020202020202020202",
            "--unicity.genesis-commitment=0x0303030303030303030303030303030303030303030303030303030303030303",
            "--unicity.max-epochs-per-update=2",
            "--unicity.max-gas=50000000",
            "--unicity.system-gas=43000000",
        ];
        args.extend_from_slice(extra);
        Cli::<UnicityChainSpecParser, UnicityArgs>::try_parse_from(args).map(|_| ())
    }

    #[test]
    fn node_command_rejects_genesis_storage_without_code() {
        const ACCOUNT: &str = "0x1000000000000000000000000000000000000001";
        let genesis = |account: &str| {
            format!(
                r#"{{"config":{{"chainId":1337,"shanghaiTime":0,"cancunTime":0}},"gasLimit":"0x1c9c380","alloc":{{"{ACCOUNT}":{account}}}}}"#
            )
        };
        let with_storage = |code: &str, word: u8| {
            genesis(&format!(
                r#"{{"balance":"0x1",{code}"storage":{{"0x{:064x}":"0x{word:064x}"}}}}"#,
                1
            ))
        };
        let parse = |json: &str| node_command(&["--unicity.network-id=3", "--chain", json]);
        for (code, word) in [("", 2), (r#""code":"0x","#, 2), ("", 0)] {
            let err = parse(&with_storage(code, word)).unwrap_err();
            assert_eq!(err.kind(), clap::error::ErrorKind::InvalidValue);
            assert!(
                err.to_string()
                    .contains(&format!("genesis account {ACCOUNT} allocates storage without code")),
                "{err}"
            );
        }
        parse(&with_storage(r#""code":"0x00","#, 2)).unwrap();
        parse(&genesis(r#"{"balance":"0x1","storage":{}}"#)).unwrap();
        parse(&genesis(r#"{"balance":"0x1"}"#)).unwrap();
    }

    /// The whole node command, not `UnicityArgs` alone: the pins must be satisfiable next to reth's
    /// own flags.
    #[test]
    fn full_node_command_accepts_the_unicity_network_id() {
        node_command(&["--unicity.network-id=3"]).expect("the pinned network id is accepted");
        // reth's own P2P override is a different flag and does not satisfy the pin
        node_command(&["--network-id=3"])
            .expect_err("reth's --network-id is not the root network id");
        // both together are two independent values
        node_command(&["--unicity.network-id=3", "--network-id=7"])
            .expect("the P2P override is independent of the pin");
        // the pin is required
        let err = node_command(&[]).expect_err("no network id");
        assert_eq!(err.kind(), clap::error::ErrorKind::MissingRequiredArgument);
        assert!(err.to_string().contains("--unicity.network-id"), "{err}");
    }

    #[test]
    fn companion_retention_covers_accounting_repair() {
        let args = UnicityArgs {
            fee_collector: Address::ZERO,
            network_id: 1,
            root_genesis_id: B256::repeat_byte(1),
            chain_id: 1337,
            profile_hash: B256::repeat_byte(2),
            genesis_commitment: B256::repeat_byte(3),
            max_epochs: 2,
            records_custody: None,
            h_records: 0,
            hook_record_gas: 0,
            election: None,
            elect_gas: 0,
            max_gas: 50_000_000,
            system_gas: 43_000_000,
            base_fee_floor: 1_000_000,
            elasticity: 2,
            base_fee_change_denominator: 8,
            companion_retention_depth: Some(ACCOUNTING_WINDOW + 2 - 1),
            graceful_shutdown_timeout: 45,
            accounting_repair_limit: 2,
            max_block_bytes: DEFAULT_MAX_BLOCK_BYTES,
            no_proof_source: false,
            archive_state_proofs: false,
            bridge_receipt_release: None,
            bridge_receipt_not_before: None,
            bridge_emitter_digest: None,
        };
        assert!(args.validate_retention().is_err());
        let args = UnicityArgs { companion_retention_depth: Some(ACCOUNTING_WINDOW + 2), ..args };
        assert!(args.validate_retention().is_ok());
    }

    fn proof_args(enabled: bool, companion_retention_depth: Option<u64>) -> UnicityArgs {
        UnicityArgs {
            fee_collector: Address::ZERO,
            network_id: 1,
            root_genesis_id: B256::repeat_byte(1),
            chain_id: 1337,
            profile_hash: B256::repeat_byte(2),
            genesis_commitment: B256::repeat_byte(3),
            max_epochs: 2,
            records_custody: None,
            h_records: 0,
            hook_record_gas: 0,
            election: None,
            elect_gas: 0,
            max_gas: 50_000_000,
            system_gas: 43_000_000,
            base_fee_floor: 1_000_000,
            elasticity: 2,
            base_fee_change_denominator: 8,
            companion_retention_depth,
            graceful_shutdown_timeout: 45,
            no_proof_source: !enabled,
            archive_state_proofs: false,
            bridge_receipt_release: None,
            bridge_receipt_not_before: None,
            bridge_emitter_digest: None,
            accounting_repair_limit: 64,
            max_block_bytes: DEFAULT_MAX_BLOCK_BYTES,
        }
    }

    #[test]
    fn pool_transaction_limit_never_exceeds_a_block() {
        let args = proof_args(true, None);
        assert_eq!(args.pool_transaction_limit(131_072).unwrap(), 131_072);
        assert_eq!(args.pool_transaction_limit(3_110_912).unwrap(), 3_110_912);
        assert_eq!(args.pool_transaction_limit(4 << 20).unwrap(), 3_110_912);
        let args = UnicityArgs { max_block_bytes: MIN_MAX_BLOCK_BYTES - 1, ..args };
        assert!(args.pool_transaction_limit(131_072).is_err());
    }

    #[test]
    fn archive_state_proofs_require_account_and_storage_history() {
        let args = UnicityArgs { archive_state_proofs: true, ..proof_args(false, None) };
        let mut disk = RethConfig::default().prune;
        assert!(args.validate_proof_source(None, disk.clone()).is_ok());

        disk.segments.storage_history = Some(PruneMode::Distance(64));
        assert!(args.validate_proof_source(None, disk).is_err());
        let cli = reth_config::PruneConfig {
            segments: reth_prune_types::PruneModes {
                account_history: Some(PruneMode::Distance(64)),
                ..Default::default()
            },
            ..Default::default()
        };
        assert!(args.validate_proof_source(Some(cli), RethConfig::default().prune).is_err());
    }

    #[test]
    fn proof_source_refuses_every_pruning_combination_and_accepts_defaults() {
        let receipt_modes =
            [None, Some(PruneMode::Full), Some(PruneMode::Before(1)), Some(PruneMode::Distance(1))];
        let body_modes = receipt_modes;
        for receipt in receipt_modes {
            for filter_receipts in [false, true] {
                for bodies in body_modes {
                    for companion_depth in [None, Some(1)] {
                        let mut toml = RethConfig::default();
                        toml.prune.segments.receipts = receipt;
                        toml.prune.segments.bodies_history = bodies;
                        if filter_receipts {
                            toml.prune.segments.receipts_log_filter = ReceiptsLogPruneConfig(
                                [(Address::ZERO, PruneMode::Before(1))].into(),
                            );
                        }
                        let should_reject = receipt.is_some() ||
                            filter_receipts ||
                            bodies.is_some() ||
                            companion_depth.is_some();
                        assert_eq!(
                            proof_args(true, companion_depth)
                                .validate_proof_source(None, toml.prune)
                                .is_err(),
                            should_reject,
                            "receipt={receipt:?}, filtered={filter_receipts}, bodies={bodies:?}, companion={companion_depth:?}"
                        );
                    }
                }
            }
        }

        // Account/storage history and rebuildable indexes do not remove proof-source material.
        let mut allowed = RethConfig::default();
        allowed.prune.segments.account_history = Some(PruneMode::Distance(1));
        allowed.prune.segments.storage_history = Some(PruneMode::Distance(1));
        allowed.prune.segments.sender_recovery = Some(PruneMode::Full);
        allowed.prune.segments.transaction_lookup = Some(PruneMode::Full);
        assert!(proof_args(true, None).validate_proof_source(None, allowed.prune).is_ok());
        assert!(proof_args(true, None)
            .validate_proof_source(None, RethConfig::default().prune)
            .is_ok());
    }

    #[test]
    fn effective_pruning_includes_toml_and_cli_segments() {
        let mut toml = RethConfig::default().prune;
        toml.segments.receipts = Some(PruneMode::Full);
        let cli = reth_config::PruneConfig {
            segments: reth_prune_types::PruneModes {
                account_history: Some(PruneMode::Distance(1)),
                ..Default::default()
            },
            ..Default::default()
        };
        // A CLI override of one segment must not mask a destructive TOML segment.
        assert!(proof_args(true, None).validate_proof_source(Some(cli), toml.clone()).is_err());

        let cli = reth_config::PruneConfig {
            segments: reth_prune_types::PruneModes {
                bodies_history: Some(PruneMode::Distance(1)),
                ..Default::default()
            },
            ..Default::default()
        };
        toml.segments.receipts = None;
        assert!(proof_args(true, None).validate_proof_source(Some(cli), toml).is_err());

        // Explicitly opting out keeps existing pruning configurations accepted.
        let mut destructive = RethConfig::default().prune;
        destructive.segments.receipts = Some(PruneMode::Full);
        assert!(proof_args(false, None).validate_proof_source(None, destructive).is_ok());
    }

    #[test]
    fn system_gas_must_cover_the_b1_profile_envelope() {
        let args = proof_args(true, None);
        let profile = args.profile().unwrap();
        // B = 2 needs 155936 + 2 * 3350044 + (1150000 + 2 * 250000) + the import envelope
        // (296144 admission + 18000000 execution) = 26_802_168.
        let exact = BlockProfile { system_gas: 26_802_168, max_gas: 33_802_168, ..profile };
        assert_eq!(args.b1(&exact, false).unwrap().max_epochs, 2);
        let short = BlockProfile { system_gas: 26_802_167, max_gas: 33_802_168, ..profile };
        assert!(args.b1(&short, false).is_err());
        // The governed registry's block history needs 300,000 more at B = 2.
        assert!(args.b1(&exact, true).is_err());
        let governed = BlockProfile { system_gas: exact.system_gas + 300_000, ..exact };
        assert!(args.b1(&governed, true).is_ok());
        assert!(args
            .b1(&BlockProfile { system_gas: governed.system_gas - 1, ..governed }, true)
            .is_err());
        // The records hook adds its gate reads and H records to the envelope.
        // 26_802_168 + 150_000 + 2 * 1_000_000 = 28_952_168.
        let hooked = UnicityArgs {
            records_custody: Some(Address::repeat_byte(0xc5)),
            h_records: 2,
            hook_record_gas: 1_000_000,
            ..args
        };
        let exact = BlockProfile { system_gas: 28_952_168, max_gas: 35_952_168, ..profile };
        assert_eq!(hooked.b1(&exact, false).unwrap().hook.h_records, 2);
        let short = BlockProfile { system_gas: 28_952_167, max_gas: 35_952_168, ..profile };
        assert!(hooked.b1(&short, false).is_err());
        // a hook is a custody with 1..=32 records and a price, or nothing at all
        for bad in [
            UnicityArgs { records_custody: None, ..hooked },
            UnicityArgs { h_records: 0, ..hooked },
            UnicityArgs { h_records: 33, ..hooked },
            UnicityArgs { hook_record_gas: 0, ..hooked },
        ] {
            assert!(bad.b1(&exact, false).is_err());
        }
        // The election adds its reserved `elect` price to the envelope and is part of the pinned
        // hook: 28_952_168 + 5_000_000 = 33_952_168.
        let elected = UnicityArgs {
            election: Some(Address::repeat_byte(0xe1)),
            elect_gas: 5_000_000,
            ..hooked
        };
        let exact_elect = BlockProfile { system_gas: 33_952_168, max_gas: 40_952_168, ..profile };
        let context = elected.b1(&exact_elect, false).unwrap();
        assert_eq!(context.hook.election, Address::repeat_byte(0xe1));
        assert_eq!(context.hook.elect_gas, 5_000_000);
        let short_elect = BlockProfile { system_gas: 33_952_167, max_gas: 40_952_168, ..profile };
        assert!(elected.b1(&short_elect, false).is_err());
        for bad in [
            UnicityArgs { elect_gas: 0, ..elected },
            UnicityArgs { election: None, ..elected },
            UnicityArgs { records_custody: None, h_records: 0, hook_record_gas: 0, ..elected },
        ] {
            assert!(bad.b1(&exact_elect, false).is_err());
        }
        let unmeasured = UnicityArgs { max_epochs: 3, ..args };
        assert!(unmeasured.b1(&profile, false).is_err());
    }

    #[test]
    fn proof_source_is_on_by_default_and_explicitly_opt_out() {
        use clap::FromArgMatches;

        let command = <UnicityArgs as clap::Args>::augment_args(clap::Command::new("unicity"));
        let matches = command
            .clone()
            .try_get_matches_from([
                "unicity",
                "--unicity.fee-collector=0x0000000000000000000000000000000000000000",
                "--unicity.network-id=1",
                "--unicity.root-genesis-id=0x0101010101010101010101010101010101010101010101010101010101010101",
                "--unicity.chain-id=1337",
                "--unicity.profile-hash=0x0202020202020202020202020202020202020202020202020202020202020202",
                "--unicity.genesis-commitment=0x0303030303030303030303030303030303030303030303030303030303030303",
            "--unicity.max-epochs-per-update=2",
                "--unicity.max-gas=50000000",
                "--unicity.system-gas=43000000",
            ])
            .unwrap();
        let defaults = UnicityArgs::from_arg_matches(&matches).unwrap();
        assert!(defaults.proof_source_enabled());

        let matches = command
            .try_get_matches_from([
                "unicity",
                "--unicity.fee-collector=0x0000000000000000000000000000000000000000",
                "--unicity.network-id=1",
                "--unicity.root-genesis-id=0x0101010101010101010101010101010101010101010101010101010101010101",
                "--unicity.chain-id=1337",
                "--unicity.profile-hash=0x0202020202020202020202020202020202020202020202020202020202020202",
                "--unicity.genesis-commitment=0x0303030303030303030303030303030303030303030303030303030303030303",
            "--unicity.max-epochs-per-update=2",
                "--unicity.max-gas=50000000",
                "--unicity.system-gas=43000000",
                "--unicity.no-proof-source",
            ])
            .unwrap();
        let opt_out = UnicityArgs::from_arg_matches(&matches).unwrap();
        assert!(!opt_out.proof_source_enabled());
    }

    #[test]
    fn default_proof_source_mode_refuses_destructive_pruning() {
        use clap::FromArgMatches;

        let command = <UnicityArgs as clap::Args>::augment_args(clap::Command::new("unicity"));
        let matches = command
            .try_get_matches_from([
                "unicity",
                "--unicity.fee-collector=0x0000000000000000000000000000000000000000",
                "--unicity.network-id=1",
                "--unicity.root-genesis-id=0x0101010101010101010101010101010101010101010101010101010101010101",
                "--unicity.chain-id=1337",
                "--unicity.profile-hash=0x0202020202020202020202020202020202020202020202020202020202020202",
                "--unicity.genesis-commitment=0x0303030303030303030303030303030303030303030303030303030303030303",
            "--unicity.max-epochs-per-update=2",
                "--unicity.max-gas=50000000",
                "--unicity.system-gas=43000000",
            ])
            .unwrap();
        let args = UnicityArgs::from_arg_matches(&matches).unwrap();
        assert!(args.proof_source_enabled());
        let mut destructive = RethConfig::default().prune;
        destructive.segments.receipts = Some(PruneMode::Full);
        assert!(args.validate_proof_source(None, destructive).is_err());
    }
}
