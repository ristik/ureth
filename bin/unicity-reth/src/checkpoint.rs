//! Export a finalized execution checkpoint and reconstruct a node from a certified block hash.

mod files;

use crate::{UnicityArgs, UnicityChainSpecParser};
use alloy_consensus::{Header, ReceiptWithBloom, TxReceipt};
use alloy_primitives::{keccak256, Address, Bytes, B256, U256};
use alloy_rlp::Decodable;
use clap::{Parser, Subcommand};
use eyre::{ensure, eyre, WrapErr};
use files::{
    bounded_bytes, bounded_vec, ChunkWriter, Input, Manifest, Staging, Stream, DEFAULT_INPUT_BYTES,
    FORMAT, MAX_HEADER_BYTES, STAGING_PREFIX,
};
use reth_chainspec::EthChainSpec;
use reth_cli_commands::common::{AccessRights, Environment, EnvironmentArgs};
use reth_cli_runner::CliRunner;
use reth_consensus_common::validation::validate_body_against_header;
use reth_db_api::{
    cursor::{DbCursorRW, DbDupCursorRW},
    models::{sharded_key::ShardedKey, storage_sharded_key::StorageShardedKey, AccountBeforeTx},
    tables,
    transaction::{DbTx, DbTxMut},
    BlockNumberList,
};
use reth_db_models::StorageBeforeTx;
use reth_ethereum_cli::ExtendedCommand;
use reth_ethereum_primitives::{calculate_receipt_root_no_memo, Block, EthPrimitives, Receipt};
use reth_etl::Collector;
use reth_node_ethereum::EthereumNode;
use reth_primitives_traits::{
    Account, Block as _, Bytecode, SealedBlock, SealedHeader, StorageEntry,
};
use reth_provider::{
    providers::{BlockchainProvider, RocksDBProvider, StaticFileProvider},
    BlockHashReader, BlockReader, BlockWriter, ChainSpecProvider, ChainStateBlockWriter,
    ChangeSetReader, DBProvider, DatabaseProviderFactory, HeaderProvider, PruneCheckpointReader,
    PruneCheckpointWriter, ReceiptProvider, RocksDBProviderFactory, StageCheckpointReader,
    StageCheckpointWriter, StaticFileProviderFactory, StaticFileWriter, StorageChangeSetReader,
    StorageSettingsCache, TrieWriter,
};
use reth_prune_types::{PruneCheckpoint, PruneMode, PruneSegment};
use reth_stages_types::{StageCheckpoint, StageId};
use reth_static_file_types::StaticFileSegment;
use reth_trie::{
    hash_builder::HashBuilder,
    hashed_cursor::{HashedCursor, HashedCursorFactory, HashedPostStateCursorFactory},
    HashedPostStateSorted, Nibbles, StateRoot, StateRootProgress, TrieAccount,
};
use reth_trie_db::{
    DatabaseHashedCursorFactory, DatabaseHashedPostState, DatabaseStateRoot,
    DatabaseTrieCursorFactory,
};
use reth_unicity_execution::wire::SealCompanion;
use reth_unicity_payload::{recovery::derive_base_accounting, UnicitySealConfig};
use reth_unicity_store::{Lookup, StoredAccounting};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    fs::File,
    io::{ErrorKind, Read, Write},
    path::{Path, PathBuf},
    time::Instant,
};

const MAX_BLOCK: u64 = 10_000_000_000;
const MAX_ROLLBACK_BLOCKS: u64 = 8192;
const MAX_UNDO_ROWS: usize = 1_000_000;
const MAX_BLOCK_BYTES: usize = 16 * 1024 * 1024;
const MAX_WITNESS_BYTES: usize = 4 * 1024 * 1024;
const MAX_RECEIPTS: usize = 131_072;
const MAX_CODE_BYTES: usize = 16 * 1024 * 1024;
const MAX_CODE_REFERENCES: usize = 250_000_000;
const ETL_BYTES: usize = 32 * 1024 * 1024;
/// `BLOCKHASH` in block N+1 reaches back to N-255; one more lets N itself be re-executed.
const ANCESTORS: u64 = 256;
/// Present in a data directory whose import has not finished.
const INCOMPLETE: &str = "checkpoint-import-incomplete";
/// Rows written between commits.
const COMMIT_ROWS: u64 = 500_000;

#[derive(Debug, Subcommand)]
pub(crate) enum CheckpointCommand {
    /// Export a persisted finalized block from a replica.
    CheckpointExport(Box<ExportArgs>),
    /// Initialize a new data directory from a certified execution checkpoint.
    CheckpointImport(Box<ImportArgs>),
}

#[derive(Debug, Parser)]
pub(crate) struct ExportArgs {
    #[command(flatten)]
    env: EnvironmentArgs<UnicityChainSpecParser>,
    /// Block N to export.
    #[arg(long)]
    block: u64,
    /// Directory to create.
    #[arg(long)]
    output: PathBuf,
    #[cfg(feature = "checkpoint-test-hooks")]
    #[arg(long, hide = true)]
    test_pause: Option<String>,
}

#[derive(Debug, Parser)]
pub(crate) struct ImportArgs {
    #[command(flatten)]
    env: EnvironmentArgs<UnicityChainSpecParser>,
    #[command(flatten)]
    unicity: UnicityArgs,
    /// Directory written by `checkpoint-export`.
    #[arg(long)]
    input: PathBuf,
    /// Hash of block N, taken from a certificate the caller verified.
    #[arg(long)]
    trusted_hash: B256,
    /// Local file with the caller-verified binding and witnesses for N.
    #[arg(long)]
    admission: PathBuf,
    /// Maximum total bytes accepted from the checkpoint directory.
    #[arg(long, default_value_t = DEFAULT_INPUT_BYTES)]
    max_input_bytes: u64,
    #[cfg(feature = "checkpoint-test-hooks")]
    #[arg(long, hide = true)]
    test_static_blocks_per_file: Option<std::num::NonZeroU64>,
    #[cfg(feature = "checkpoint-test-hooks")]
    #[arg(long, hide = true)]
    test_pause: Option<String>,
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Base {
    /// RLP headers of `max(1, N-256)..N-1`, ascending.
    #[serde(deserialize_with = "ancestors")]
    ancestors: Vec<Bytes>,
    /// Blocks N-1 and N. The shard node reads N-1 with `eth_getBlockByHash`, which answers only
    /// for a block whose body is stored.
    blocks: [BlockData; 2],
    companion: ReplayInput,
    /// Values before block N of everything N changed: the state at N-1 as a difference.
    #[serde(deserialize_with = "undo_rows")]
    account_changes: Vec<(Address, Option<AccountJson>)>,
    #[serde(deserialize_with = "undo_rows")]
    storage_changes: Vec<(Address, B256, U256)>,
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct BlockData {
    #[serde(deserialize_with = "bounded_bytes::<_, MAX_BLOCK_BYTES>")]
    rlp: Bytes,
    #[serde(deserialize_with = "receipts")]
    receipts: Vec<Bytes>,
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ReplayInput {
    #[serde(
        default,
        deserialize_with = "reth_unicity_execution::quality::quality_bytes",
        skip_serializing_if = "Option::is_none"
    )]
    quality_proof: Option<Bytes>,
    #[serde(
        deserialize_with = "bounded_bytes::<_, { reth_unicity_execution::wire::MAX_ROOT_INPUT_BYTES }>"
    )]
    root_input: Bytes,
    #[serde(deserialize_with = "bounded_bytes::<_, { 4 * 1024 * 1024 }>")]
    b1_update: Bytes,
    #[serde(
        deserialize_with = "bounded_bytes::<_, { reth_unicity_execution::records::MAX_IMPORT_BYTES }>"
    )]
    records: Bytes,
}

impl From<SealCompanion> for ReplayInput {
    fn from(value: SealCompanion) -> Self {
        Self {
            quality_proof: value.quality_proof,
            root_input: value.root_input,
            b1_update: value.b1_update,
            records: value.records,
        }
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Admission {
    #[serde(
        deserialize_with = "bounded_bytes::<_, { reth_unicity_execution::pairing::MAX_PAIR_BINDING_BYTES }>"
    )]
    pair_binding: Bytes,
    witnesses: [Witness; 2],
}

#[derive(Deserialize)]
#[serde(transparent)]
struct Witness(#[serde(deserialize_with = "bounded_bytes::<_, MAX_WITNESS_BYTES>")] Bytes);

impl Admission {
    fn companion(self, input: &ReplayInput, block_hash: B256) -> eyre::Result<SealCompanion> {
        use reth_unicity_execution::pairing::{PairBinding, PairSubject};
        let binding = PairBinding::from_canonical_cbor(&self.pair_binding)?;
        ensure!(
            binding.subject == (PairSubject::Import { block_hash }),
            "local admission binding does not name the checkpoint block"
        );
        let witnesses = self.witnesses.map(|witness| witness.0);
        ensure!(
            witnesses.iter().all(|witness| !witness.is_empty()),
            "local admission needs two nonempty witnesses"
        );
        ensure!(
            witnesses.iter().map(|witness| witness.len()).sum::<usize>() <= MAX_WITNESS_BYTES,
            "local admission witnesses exceed their byte limit"
        );
        Ok(SealCompanion {
            quality_proof: input.quality_proof.clone(),
            root_input: input.root_input.clone(),
            b1_update: input.b1_update.clone(),
            records: input.records.clone(),
            pair_binding: self.pair_binding,
            witnesses: witnesses.into(),
            provenance: "reexec".into(),
        })
    }
}

#[derive(Deserialize)]
#[serde(transparent)]
struct HeaderBytes(#[serde(deserialize_with = "files::header_bytes")] Bytes);

#[derive(Deserialize)]
#[serde(transparent)]
struct ReceiptBytes(#[serde(deserialize_with = "bounded_bytes::<_, MAX_BLOCK_BYTES>")] Bytes);

fn ancestors<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Vec<Bytes>, D::Error> {
    Ok(bounded_vec::<_, HeaderBytes, { ANCESTORS as usize }>(d)?.into_iter().map(|b| b.0).collect())
}

fn receipts<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Vec<Bytes>, D::Error> {
    Ok(bounded_vec::<_, ReceiptBytes, MAX_RECEIPTS>(d)?.into_iter().map(|b| b.0).collect())
}

fn undo_rows<'de, D: serde::Deserializer<'de>, T: Deserialize<'de>>(
    d: D,
) -> Result<Vec<T>, D::Error> {
    bounded_vec::<_, T, MAX_UNDO_ROWS>(d)
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct AccountJson {
    nonce: u64,
    balance: U256,
    code_hash: Option<B256>,
}

impl From<Account> for AccountJson {
    fn from(a: Account) -> Self {
        Self { nonce: a.nonce, balance: a.balance, code_hash: code_hash(&a) }
    }
}

impl From<&AccountJson> for Account {
    fn from(a: &AccountJson) -> Self {
        Self { nonce: a.nonce, balance: a.balance, bytecode_hash: a.code_hash }
    }
}

fn code_hash(account: &Account) -> Option<B256> {
    account.bytecode_hash.filter(|hash| *hash != alloy_primitives::KECCAK256_EMPTY)
}

impl ExtendedCommand for CheckpointCommand {
    fn execute(self, runner: CliRunner) -> eyre::Result<()> {
        let runtime = runner.runtime();
        match self {
            Self::CheckpointExport(args) => args.run(runtime),
            Self::CheckpointImport(args) => args.run(runtime),
        }
    }
}

/// Refuses a data directory whose import never finished.
pub(crate) fn refuse_incomplete(datadir: &Path) -> eyre::Result<()> {
    let is_staging = |path: &Path| {
        path.components()
            .any(|component| component.as_os_str().to_string_lossy().starts_with(STAGING_PREFIX))
    };
    ensure!(
        !datadir.join(INCOMPLETE).exists() &&
            !is_staging(datadir) &&
            !datadir.canonicalize().is_ok_and(|path| is_staging(&path)),
        "{} holds a staged checkpoint; use the intended destination to import again",
        datadir.display()
    );
    Ok(())
}

impl ExportArgs {
    fn run(self, runtime: reth_tasks::Runtime) -> eyre::Result<()> {
        let started = Instant::now();
        let n = self.block;
        check_number(n)?;
        let data_dir = self.env.datadir.clone().resolve_datadir(self.env.chain.chain());
        refuse_incomplete(data_dir.data_dir())?;
        ensure!(RocksDBProvider::exists(data_dir.rocksdb()), "replica RocksDB is missing");
        let Environment { provider_factory, .. } =
            self.env.init::<EthereumNode>(AccessRights::RO, runtime)?;
        ensure!(provider_factory.cached_storage_settings().is_v2(), "only storage v2 is supported");

        let provider =
            provider_factory.database_provider_ro()?.disable_long_read_transaction_safety();
        let checkpoint = provider
            .get_stage_checkpoint(StageId::Finish)?
            .ok_or_else(|| eyre!("no persisted execution checkpoint"))?;
        let tip = checkpoint.block_number;
        let state_tip = checkpoint
            .finish_stage_checkpoint()
            .and_then(|finish| finish.partial_state_trie())
            .unwrap_or(tip);
        let finalized = provider
            .tx_ref()
            .get::<tables::ChainState>(tables::ChainStateKey::LastFinalizedBlock)?
            .ok_or_else(|| eyre!("no persisted finality"))?;
        ensure!(
            n <= tip && n <= finalized,
            "block {n} is not persisted and finalized (tip {tip}, finalized {finalized})"
        );
        ensure!(
            state_tip == tip,
            "replica state is partially persisted through {state_tip} (execution tip {tip}); retry after a full state flush"
        );
        ensure!(
            tip - n <= MAX_ROLLBACK_BLOCKS,
            "block {n} is too far behind the persisted tip {tip}; export from a replica closer to N"
        );
        let chain = provider_factory.chain_spec();
        ensure!(
            provider.block_hash(0)? == Some(chain.genesis_hash()),
            "replica genesis does not match --chain"
        );
        for segment in [PruneSegment::AccountHistory, PruneSegment::StorageHistory] {
            if let Some(pruned) = provider
                .get_prune_checkpoint(segment)?
                .and_then(|checkpoint| checkpoint.block_number)
            {
                ensure!(
                    n > pruned,
                    "required {segment:?} undo at block {n} was pruned through {pruned}"
                );
            }
        }
        let hash = provider.block_hash(n)?.ok_or_else(|| eyre!("no header for block {n}"))?;
        let whole = |number: u64| -> eyre::Result<BlockData> {
            let block: Block = provider
                .block_by_number(number)?
                .ok_or_else(|| eyre!("block {number} body is missing or pruned"))?;
            let receipts = provider
                .receipts_by_block(number.into())?
                .ok_or_else(|| eyre!("block {number} receipts are missing or pruned"))?
                .into_iter()
                .map(|receipt| alloy_rlp::encode(receipt.into_with_bloom()).into())
                .collect();
            Ok(BlockData { rlp: alloy_rlp::encode(block).into(), receipts })
        };
        let blocks = [whole(n - 1)?, whole(n)?];
        let store = reth_unicity_store::open_read_only(sidecar(data_dir.data_dir()))?;
        let companion = match store.get(hash)? {
            Lookup::Found(companion) => companion.into(),
            Lookup::Unavailable { horizon } => {
                return Err(eyre!(
                    "companion for block {n} is missing (retention horizon {horizon})"
                ));
            }
            Lookup::Unknown => return Err(eyre!("companion for block {n} is missing")),
        };
        let mut ancestors = Vec::new();
        for number in n.saturating_sub(ANCESTORS).max(1)..n - 1 {
            let header: Header = provider
                .header_by_number(number)?
                .ok_or_else(|| eyre!("ancestor header {number} is missing or pruned"))?;
            ancestors.push(alloy_rlp::encode(header).into());
        }

        // Bound the in-memory overlay before asking the provider to collect the full range.
        let mut undo_rows = 0;
        for number in n..=tip {
            let accounts = provider.account_block_changeset(number)?;
            let slots = provider.storage_changeset(number)?;
            undo_rows += accounts.len() + slots.len();
            ensure!(
                undo_rows <= MAX_UNDO_ROWS,
                "too much undo data from block {n} through {tip}; export from a replica closer to N"
            );
        }
        let mut account_changes: Vec<_> = provider
            .account_block_changeset(n)?
            .into_iter()
            .map(|change| (change.address, change.info.map(AccountJson::from)))
            .collect();
        account_changes.sort_unstable_by_key(|(address, _)| *address);
        let mut storage_changes: Vec<_> = provider
            .storage_changeset(n)?
            .into_iter()
            .map(|(key, entry)| (key.address(), entry.key, entry.value))
            .collect();
        storage_changes.sort_unstable_by_key(|(address, key, _)| (*address, *key));
        let mut base = Base { ancestors, blocks, companion, account_changes, storage_changes };
        let VerifiedBase { parent, block, .. } = check_base(&base, &chain, n, hash)?;
        let parent_reverts = HashedPostStateSorted::from_reverts(&provider, n..=tip)?;
        let parent_root = reth_trie_db::with_adapter!(&provider, |A| {
            type S<'a, TX, A> = StateRoot<
                DatabaseTrieCursorFactory<&'a TX, A>,
                DatabaseHashedCursorFactory<&'a TX>,
            >;
            <S<'_, _, A> as DatabaseStateRoot<'_, _>>::overlay_root(
                provider.tx_ref(),
                &parent_reverts,
            )
        })?;
        ensure!(
            parent_root == parent.header().state_root,
            "state at N-1 is inconsistent with its header; required undo may have been pruned"
        );
        drop(parent_reverts);

        let staging = Staging::new(&self.output)?;
        let reverts = HashedPostStateSorted::from_reverts(&provider, n + 1..=tip)?;
        let cursors = HashedPostStateCursorFactory::new(
            DatabaseHashedCursorFactory::new(provider.tx_ref()),
            &reverts,
        );
        normalize_undo(&mut base, &cursors)?;
        let mut references = Collector::<B256, u64>::new(ETL_BYTES, Some(staging.path.clone()));
        let mut state = ChunkWriter::new(&staging.path, Stream::State);
        let mut root = HashBuilder::default();
        let (mut accounts, mut slots) = (0u64, 0u64);
        let mut cursor = cursors.hashed_account_cursor()?;
        let mut entry = cursor.seek(B256::ZERO)?;
        while let Some((address, account)) = entry {
            state.write_all(address.as_slice())?;
            state.write_all(&account.nonce.to_be_bytes())?;
            state.write_all(&account.balance.to_be_bytes::<32>())?;
            let code = code_hash(&account);
            if let Some(hash) = code {
                record_code(&mut references, hash)?;
            }
            state.write_all(code.unwrap_or_default().as_slice())?;
            let mut storage = cursors.hashed_storage_cursor(address)?;
            let mut storage_root = HashBuilder::default();
            let mut slot = storage.seek(B256::ZERO)?;
            while let Some((key, value)) = slot {
                state.write_all(&[1])?;
                state.write_all(key.as_slice())?;
                state.write_all(&value.to_be_bytes::<32>())?;
                storage_root.add_leaf(Nibbles::unpack(key), &alloy_rlp::encode(value));
                slots += 1;
                slot = storage.next()?;
            }
            state.write_all(&[0])?;
            root.add_leaf(
                Nibbles::unpack(address),
                &alloy_rlp::encode(TrieAccount {
                    nonce: account.nonce,
                    balance: account.balance,
                    storage_root: storage_root.root(),
                    code_hash: code.unwrap_or(alloy_primitives::KECCAK256_EMPTY),
                }),
            );
            accounts += 1;
            entry = cursor.next()?;
        }
        ensure!(root.root() == block.header().state_root, "exported state at N is inconsistent with its header; required undo may have been pruned");
        let state_chunks = state.finish()?;
        phase("state", started);
        #[cfg(feature = "checkpoint-test-hooks")]
        test_pause(self.test_pause.as_deref(), "state");

        for hash in base.account_changes.iter().filter_map(|(_, a)| a.as_ref()?.code_hash) {
            record_code(&mut references, hash)?;
        }
        let mut code = ChunkWriter::new(&staging.path, Stream::Code);
        let mut codes = 0;
        let mut last = None;
        for row in references.iter()? {
            let (key, _) = row?;
            let hash = B256::from_slice(&key);
            if last == Some(hash) {
                continue;
            }
            last = Some(hash);
            let bytes = provider
                .tx_ref()
                .get::<tables::Bytecodes>(hash)?
                .ok_or_else(|| eyre!("code {hash} is referenced but absent"))?
                .original_bytes();
            ensure!(
                !bytes.is_empty() && bytes.len() <= MAX_CODE_BYTES && keccak256(&bytes) == hash,
                "code {hash} is invalid"
            );
            code.write_all(&u32::try_from(bytes.len())?.to_be_bytes())?;
            code.write_all(&bytes)?;
            codes += 1;
        }
        drop(references);
        let code_chunks = code.finish()?;
        let base = files::write_base(&staging.path, &base)?;
        let manifest = Manifest {
            format: FORMAT.into(),
            chain_id: chain.chain().id(),
            genesis_hash: chain.genesis_hash(),
            number: n,
            anchor: alloy_rlp::encode(block.header()).into(),
            accounts,
            slots,
            codes,
            base,
            state_chunks,
            code_chunks,
        };
        files::write_manifest(&staging.path, &manifest)?;
        staging.publish(&self.output)?;
        println!(
            "{}",
            serde_json::json!({"exported": n, "hash": hash, "tip": tip, "accounts": accounts,
                "slots": slots, "codes": codes, "seconds": started.elapsed().as_secs_f64()})
        );
        Ok(())
    }
}

fn record_code(references: &mut Collector<B256, u64>, hash: B256) -> eyre::Result<()> {
    ensure!(references.len() < MAX_CODE_REFERENCES, "too many bytecode references");
    Ok(references.insert(hash, 0)?)
}

fn check_number(n: u64) -> eyre::Result<()> {
    ensure!((2..=MAX_BLOCK).contains(&n), "checkpoint block must be between 2 and {MAX_BLOCK}");
    Ok(())
}

fn sidecar(datadir: &Path) -> PathBuf {
    datadir.join("unicity").join("companions")
}

/// What the files prove before anything is written.
struct Checked {
    manifest: Manifest,
    base: Base,
    companion: SealCompanion,
    receipts: [Vec<Receipt>; 2],
    ancestors: Vec<SealedHeader<Header>>,
    parent: SealedBlock<Block>,
    block: SealedBlock<Block>,
}

/// Decodes a whole block that must have this hash and number, with its body and receipts checked
/// against its header.
fn check_block(
    data: &BlockData,
    number: u64,
    hash: B256,
) -> eyre::Result<(SealedBlock<Block>, Vec<Receipt>)> {
    ensure!(data.rlp.len() <= MAX_BLOCK_BYTES, "block {number} RLP exceeds its size limit");
    ensure!(data.receipts.len() <= MAX_RECEIPTS, "too many receipts for block {number}");
    let mut rlp = data.rlp.as_ref();
    let block = Block::decode(&mut rlp)?.seal_slow();
    ensure!(rlp.is_empty(), "trailing bytes after block {number}");
    ensure!(block.hash() == hash, "block {number} hashes to {}, not {hash}", block.hash());
    ensure!(block.header().number == number, "block {hash} is not number {number}");
    validate_body_against_header(block.body(), block.header())
        .map_err(|err| eyre!("body of block {number}: {err}"))?;
    ensure!(
        data.receipts.len() == block.body().transactions.len(),
        "receipt count of block {number} does not match the body"
    );
    let receipts = data
        .receipts
        .iter()
        .map(|encoded| {
            let mut bytes = encoded.as_ref();
            let receipt = ReceiptWithBloom::<Receipt>::decode(&mut bytes)?.receipt;
            ensure!(bytes.is_empty(), "trailing bytes in a receipt of block {number}");
            Ok(receipt)
        })
        .collect::<eyre::Result<Vec<_>>>()?;
    ensure!(
        calculate_receipt_root_no_memo(&receipts) == block.header().receipts_root,
        "receipts of block {number} do not match its header"
    );
    Ok((block, receipts))
}

struct VerifiedBase {
    parent: SealedBlock<Block>,
    block: SealedBlock<Block>,
    ancestors: Vec<SealedHeader<Header>>,
    receipts: [Vec<Receipt>; 2],
}

fn check_base(
    base: &Base,
    chain: &reth_chainspec::ChainSpec,
    n: u64,
    trusted: B256,
) -> eyre::Result<VerifiedBase> {
    ensure!(
        base.account_changes.len() + base.storage_changes.len() <= MAX_UNDO_ROWS,
        "too many undo rows"
    );
    ensure!(
        base.account_changes.windows(2).all(|pair| pair[0].0 < pair[1].0),
        "duplicate or out-of-order account undo rows"
    );
    ensure!(
        base.storage_changes.windows(2).all(|pair| (pair[0].0, pair[0].1) < (pair[1].0, pair[1].1)),
        "duplicate or out-of-order storage undo rows"
    );
    let (block, receipts) = check_block(&base.blocks[1], n, trusted)?;
    let (parent, parent_receipts) =
        check_block(&base.blocks[0], n - 1, block.header().parent_hash)?;

    // Every ancestor is proven by the parent hash of the one after it, starting from N.
    let first = n.saturating_sub(ANCESTORS).max(1);
    ensure!(
        base.ancestors.len() as u64 == n - 1 - first,
        "{} ancestors for block {n}, want {}",
        base.ancestors.len(),
        n - 1 - first
    );
    let mut expected = parent.header().parent_hash;
    let mut ancestors = Vec::with_capacity(base.ancestors.len());
    for (number, rlp) in (first..n - 1).rev().zip(base.ancestors.iter().rev()) {
        ensure!(rlp.len() <= MAX_HEADER_BYTES, "ancestor header {number} exceeds its size limit");
        let mut rlp = rlp.as_ref();
        let header = SealedHeader::seal_slow(Header::decode(&mut rlp)?);
        ensure!(rlp.is_empty(), "trailing bytes after header {number}");
        ensure!(
            header.hash() == expected && header.number == number,
            "ancestor {number} is not the parent its child names"
        );
        expected = header.parent_hash;
        ancestors.push(header);
    }
    if first == 1 {
        ensure!(expected == chain.genesis_hash(), "the ancestors do not reach genesis");
    }
    ancestors.reverse();
    Ok(VerifiedBase { parent, block, ancestors, receipts: [parent_receipts, receipts] })
}

/// The parent trie authenticates storage only for accounts present in the parent. The historical
/// storage provider can also be queried directly, so zero changes for a newly created account must
/// cover exactly the slots present at N. Drop changes for slots absent in both states.
fn normalize_undo(base: &mut Base, state: &impl HashedCursorFactory) -> eyre::Result<()> {
    let mut accounts = state.hashed_account_cursor()?;
    let mut created = BTreeMap::new();
    let mut redundant_accounts = Vec::new();
    for (address, before) in &base.account_changes {
        if before.is_none() {
            let hash = keccak256(address);
            if contains_hashed_key(&mut accounts, hash)? {
                created.insert(*address, 0);
            } else {
                redundant_accounts.push(*address);
            }
        }
    }

    let mut canonical = Vec::with_capacity(base.storage_changes.len());
    for changes in base.storage_changes.chunk_by(|a, b| a.0 == b.0) {
        let address = changes[0].0;
        let hash = keccak256(address);
        let parent_exists = match base.account_changes.binary_search_by_key(&address, |row| row.0) {
            Ok(index) => base.account_changes[index].1.is_some(),
            Err(_) => contains_hashed_key(&mut accounts, hash)?,
        };
        if parent_exists {
            canonical.extend_from_slice(changes);
            continue;
        }
        ensure!(
            changes.iter().all(|(_, _, value)| value.is_zero()),
            "nonzero storage undo for {address}, absent from the parent"
        );
        if let Some(covered) = created.get_mut(&address) {
            let mut storage = state.hashed_storage_cursor(hash)?;
            for &row in changes {
                let key = keccak256(row.1);
                if contains_hashed_key(&mut storage, key)? {
                    canonical.push(row);
                    *covered += 1;
                }
            }
        }
    }
    for (address, covered) in created {
        let mut storage = state.hashed_storage_cursor(keccak256(address))?;
        let mut entry = storage.seek(B256::ZERO)?;
        for _ in 0..covered {
            ensure!(entry.is_some(), "duplicate storage undo coverage for {address}");
            entry = storage.next()?;
        }
        ensure!(entry.is_none(), "missing zero storage undo for new account {address}");
    }
    base.account_changes.retain(|(address, _)| redundant_accounts.binary_search(address).is_err());
    base.storage_changes = canonical;
    Ok(())
}

fn contains_hashed_key(cursor: &mut impl HashedCursor, key: B256) -> eyre::Result<bool> {
    // Undo rows are sorted by plain keys. A historical overlay cursor only seeks forward
    // until reset, and hashing those keys changes the order.
    cursor.reset();
    Ok(cursor.seek(key)?.is_some_and(|(found, _)| found == key))
}

fn write_ancestor_headers(
    files: &StaticFileProvider<EthPrimitives>,
    first: u64,
    ancestors: &[SealedHeader<Header>],
) -> eyre::Result<()> {
    let mut headers = files.get_writer(first, StaticFileSegment::Headers)?;
    for number in headers.next_block_number()..first {
        headers.append_header(&Header { number, ..Default::default() }, &B256::ZERO)?;
    }
    for header in ancestors {
        headers.append_header(header.header(), &header.hash())?;
    }
    Ok(())
}

fn phase(name: &str, started: Instant) {
    println!("phase {name} {:.3}", started.elapsed().as_secs_f64());
    let _ = std::io::stdout().flush();
}

#[cfg(feature = "checkpoint-test-hooks")]
fn test_pause(pause: Option<&str>, name: &str) {
    if pause == Some(name) {
        std::thread::sleep(std::time::Duration::from_secs(15));
    }
}

impl ImportArgs {
    fn phase(&self, name: &str, started: Instant) {
        phase(name, started);
        #[cfg(feature = "checkpoint-test-hooks")]
        test_pause(self.test_pause.as_deref(), name);
    }

    fn run(mut self, runtime: reth_tasks::Runtime) -> eyre::Result<()> {
        let started = Instant::now();
        let profile = self.unicity.profile()?;
        let seal = UnicitySealConfig {
            profile,
            fee_collector: self.unicity.fee_collector,
            pins: self.unicity.pins(),
            b1: self.unicity.b1(&profile, reth_unicity_payload::governed(&self.env.chain))?,
        };
        ensure!(
            self.env.datadir.static_files_path.is_none() && self.env.datadir.rocksdb_path.is_none(),
            "checkpoint import requires database and static files under a single datadir"
        );
        ensure!(self.env.storage_settings().is_v2(), "only storage v2 is supported");
        let chain = self.env.chain.clone();
        let target =
            self.env.datadir.clone().resolve_datadir(chain.chain()).data_dir().to_path_buf();
        let input = Input::open(&self.input)?;
        let manifest = input.manifest(self.max_input_bytes)?;
        ensure!(
            manifest.chain_id == chain.chain().id() &&
                manifest.genesis_hash == chain.genesis_hash(),
            "the export is of another chain"
        );
        check_number(manifest.number)?;
        let mut encoded = manifest.anchor.as_ref();
        let header = SealedHeader::seal_slow(Header::decode(&mut encoded)?);
        ensure!(
            encoded.is_empty() &&
                header.number == manifest.number &&
                header.hash() == self.trusted_hash,
            "manifest header does not match the trusted block"
        );
        let base: Base = input.base(&manifest)?;
        let VerifiedBase { parent, block, ancestors, receipts } =
            check_base(&base, &chain, manifest.number, self.trusted_hash)?;
        let admission: Admission = files::read_admission(&self.admission)?;
        let companion = admission.companion(&base.companion, self.trusted_hash)?;
        let mut checked = Checked { manifest, base, companion, receipts, parent, block, ancestors };
        let staging = Staging::new(&target)?;
        self.phase("manifest", started);

        File::create_new(staging.path.join(INCOMPLETE))?.sync_all()?;
        self.env.datadir.datadir = staging.path.clone().into();
        self.fill(&input, &mut checked, seal, &staging.path, runtime, started)?;
        self.phase("filled", started);

        std::fs::remove_file(staging.path.join(INCOMPLETE))?;
        staging.publish(&target)?;
        println!(
            "{}",
            serde_json::json!({"imported": checked.manifest.number, "hash": checked.block.hash(),
                "seconds": started.elapsed().as_secs_f64()})
        );
        Ok(())
    }

    fn import_environment(
        &self,
        access: AccessRights,
        runtime: reth_tasks::Runtime,
    ) -> eyre::Result<Environment<EthereumNode>> {
        #[cfg(feature = "checkpoint-test-hooks")]
        if let Some(size) = self.test_static_blocks_per_file {
            // EnvironmentArgs::init uses default-sized static files. The sparse import test
            // needs matching small ranges when initializing and reopening the staging DB.
            let data_dir = self.env.datadir.clone().resolve_datadir(self.env.chain.chain());
            std::fs::create_dir_all(data_dir.static_files())?;
            std::fs::create_dir_all(data_dir.rocksdb())?;
            let files =
                reth_provider::StaticFileProviderBuilder::read_write(data_dir.static_files())
                    .with_genesis_block_number(self.env.chain.genesis().number.unwrap_or_default())
                    .with_blocks_per_file(size.get())
                    .build()?;
            let rocks =
                RocksDBProvider::builder(data_dir.rocksdb()).with_default_tables().build()?;
            let provider_factory = reth_provider::ProviderFactory::new_with_database_path(
                data_dir.db(),
                self.env.chain.clone(),
                self.env.db.database_args(),
                files,
                rocks,
                runtime,
            )?;
            reth_db_common::init::init_genesis_with_settings(
                &provider_factory,
                self.env.storage_settings(),
            )?;
            return Ok(Environment { config: Default::default(), provider_factory, data_dir });
        }
        self.env.init(access, runtime)
    }

    fn fill(
        &self,
        input: &Input,
        checked: &mut Checked,
        seal: UnicitySealConfig,
        staging: &Path,
        runtime: reth_tasks::Runtime,
        started: Instant,
    ) -> eyre::Result<()> {
        let Checked { manifest, base, companion, receipts, ancestors, parent, block } = checked;
        let n = manifest.number;
        // Initialize genesis, then reopen the unpublished database to pick writer ranges near N.
        // Genesis initialization leaves the first-range writers cached in its provider.
        drop(self.import_environment(AccessRights::RW, runtime.clone())?);
        let Environment { provider_factory: factory, .. } =
            self.import_environment(AccessRights::RwInconsistent, runtime)?;
        ensure!(factory.cached_storage_settings().is_v2(), "only storage v2 is supported");

        // Opening an empty directory writes the genesis state. Drop it: a slot that genesis set
        // and a later block cleared must not survive, and genesis history says nothing about N.
        let rw = factory.database_provider_rw()?;
        rw.tx_ref().clear::<tables::HashedAccounts>()?;
        rw.tx_ref().clear::<tables::HashedStorages>()?;
        rw.tx_ref().clear::<tables::AccountsTrie>()?;
        rw.tx_ref().clear::<tables::StoragesTrie>()?;
        rw.tx_ref().clear::<tables::Bytecodes>()?;
        rw.commit()?;
        let rocksdb = factory.rocksdb_provider();
        rocksdb.clear::<tables::AccountsHistory>()?;
        rocksdb.clear::<tables::StoragesHistory>()?;

        // A bytecode key is derived from its contents. Sorting makes duplicates impossible.
        let mut codes = 0;
        let mut last_code = None;
        let mut pending = 0;
        let mut rw = factory.database_provider_rw()?;
        let mut code = input.stream(Stream::Code, &manifest.code_chunks);
        while let Some(len) = read_or_end::<4>(&mut code)? {
            let len = u32::from_be_bytes(len) as usize;
            ensure!((1..=MAX_CODE_BYTES).contains(&len), "code object of {len} bytes");
            ensure!(codes < manifest.codes, "too many code objects");
            let mut bytes = vec![0; len];
            code.read_exact(&mut bytes)?;
            let hash = keccak256(&bytes);
            ensure!(last_code < Some(hash), "code {hash} is duplicate or out of order");
            last_code = Some(hash);
            rw.tx_ref().put::<tables::Bytecodes>(hash, Bytecode::new_raw_checked(bytes.into())?)?;
            codes += 1;
            pending += len;
            if pending >= ETL_BYTES {
                rw.commit()?;
                rw = factory.database_provider_rw()?;
                pending = 0;
            }
        }
        drop(code);
        rw.commit()?;
        ensure!(codes == manifest.codes, "incorrect code object count");
        self.phase("code", started);

        // Slots are nested under their account. Strict key ordering rules out duplicates.
        let mut references = Collector::<B256, u64>::new(ETL_BYTES, Some(staging.into()));
        let mut state = input.stream(Stream::State, &manifest.state_chunks);
        let (mut accounts, mut slots, mut pending) = (0u64, 0u64, 0u64);
        let mut rw = factory.database_provider_rw()?;
        let mut last = None;
        while let Some(address) = read_or_end::<32>(&mut state)? {
            let address = B256::from(address);
            ensure!(last < Some(address), "account {address} is out of order");
            last = Some(address);
            let nonce = u64::from_be_bytes(read(&mut state)?);
            let balance = U256::from_be_bytes(read::<32>(&mut state)?);
            let code = B256::from(read::<32>(&mut state)?);
            let account =
                Account { nonce, balance, bytecode_hash: (!code.is_zero()).then_some(code) };
            ensure!(accounts < manifest.accounts, "too many accounts");
            if let Some(hash) = account.bytecode_hash {
                ensure!(
                    rw.tx_ref().get::<tables::Bytecodes>(hash)?.is_some(),
                    "code {hash} is missing for account {address}"
                );
                record_code(&mut references, hash)?;
            }
            rw.tx_ref().cursor_write::<tables::HashedAccounts>()?.append(address, &account)?;
            accounts += 1;
            pending += 1;
            let mut last_slot = None;
            let mut cursor = rw.tx_ref().cursor_dup_write::<tables::HashedStorages>()?;
            loop {
                match read::<1>(&mut state)? {
                    [0] => break,
                    [1] => {}
                    [tag] => return Err(eyre!("slot tag {tag}")),
                }
                let key = B256::from(read::<32>(&mut state)?);
                let value = U256::from_be_bytes(read::<32>(&mut state)?);
                ensure!(last_slot < Some(key), "slot {key} of {address} is out of order");
                ensure!(!value.is_zero(), "slot {key} of {address} is zero");
                ensure!(slots < manifest.slots, "too many storage slots");
                last_slot = Some(key);
                cursor.append_dup(address, StorageEntry { key, value })?;
                slots += 1;
                pending += 1;
                if pending >= COMMIT_ROWS {
                    drop(cursor);
                    rw.commit()?;
                    rw = factory.database_provider_rw()?;
                    cursor = rw.tx_ref().cursor_dup_write::<tables::HashedStorages>()?;
                    pending = 0;
                }
            }
            drop(cursor);
            if pending >= COMMIT_ROWS {
                rw.commit()?;
                rw = factory.database_provider_rw()?;
                pending = 0;
            }
        }
        drop(state);
        rw.commit()?;
        ensure!(accounts == manifest.accounts && slots == manifest.slots, "account or slot count");
        self.phase("state", started);

        let root = state_root_from_scratch(&factory)?;
        ensure!(
            root == block.header().state_root,
            "state root of the imported data is {root}, header {n} has {}",
            block.header().state_root
        );
        self.phase("root", started);

        let provider = factory.database_provider_ro()?.disable_long_read_transaction_safety();
        normalize_undo(base, &DatabaseHashedCursorFactory::new(provider.tx_ref()))?;
        drop(provider);

        // Keep genesis and the ranges that contain the checkpoint window. A partially occupied
        // range needs its own prefix, but complete unknown ranges are left absent.
        let files = factory.static_file_provider();
        let rw = factory.database_provider_rw()?;
        write_ancestor_headers(&files, n - 1 - ancestors.len() as u64, ancestors)?;
        for header in ancestors {
            rw.tx_ref().put::<tables::HeaderNumbers>(header.hash(), header.number)?;
        }
        for (segment, first) in [
            (StaticFileSegment::Transactions, n - 1),
            (StaticFileSegment::Receipts, n - 1),
            (StaticFileSegment::TransactionSenders, n - 1),
            (StaticFileSegment::AccountChangeSets, n),
            (StaticFileSegment::StorageChangeSets, n),
        ] {
            let mut writer = files.get_writer(first, segment)?;
            for number in writer.next_block_number()..first {
                writer.increment_block(number)?;
            }
        }
        for (block, data) in [&*parent, &*block].into_iter().zip(receipts.iter()) {
            let number = block.header().number;
            let recovered = block
                .clone()
                .try_recover()
                .map_err(|_| eyre!("a sender of block {number} is invalid"))?;
            let indices = rw.insert_block(&recovered)?;
            let mut receipts = files.latest_writer(StaticFileSegment::Receipts)?;
            receipts.increment_block(number)?;
            receipts.append_receipts(
                (indices.first_tx_num..).zip(data).map(Ok::<_, reth_provider::ProviderError>),
            )?;
        }

        // Block N's own changes give the state at N-1.
        let at_n = BlockNumberList::new([n])?;
        let mut changes = Vec::with_capacity(base.account_changes.len());
        for (address, before) in &base.account_changes {
            let info = before.as_ref().map(Account::from);
            if let Some(hash) = info.as_ref().and_then(code_hash) {
                ensure!(
                    rw.tx_ref().get::<tables::Bytecodes>(hash)?.is_some(),
                    "code {hash} is missing for undo at {address}"
                );
                record_code(&mut references, hash)?;
            }
            changes.push(AccountBeforeTx { address: *address, info });
            rocksdb.put::<tables::AccountsHistory>(ShardedKey::last(*address), &at_n)?;
        }
        let (mut unique, mut last) = (0, None);
        for row in references.iter()? {
            let (key, _) = row?;
            if last.as_ref() != Some(&key) {
                unique += 1;
                last = Some(key);
            }
        }
        ensure!(unique == manifest.codes, "unreferenced bytecode in checkpoint");
        drop(references);
        files
            .latest_writer(StaticFileSegment::AccountChangeSets)?
            .append_account_changeset(changes, n)?;
        let mut changes = Vec::with_capacity(base.storage_changes.len());
        for &(address, key, value) in &base.storage_changes {
            changes.push(StorageBeforeTx { address, key, value });
            rocksdb.put::<tables::StoragesHistory>(StorageShardedKey::last(address, key), &at_n)?;
        }
        files
            .latest_writer(StaticFileSegment::StorageChangeSets)?
            .append_storage_changeset(changes, n)?;

        for stage in StageId::ALL {
            rw.save_stage_checkpoint(stage, StageCheckpoint::new(n))?;
        }
        // History starts with block N: the state at N-1 is the oldest one that can be read.
        for segment in [PruneSegment::AccountHistory, PruneSegment::StorageHistory] {
            rw.save_prune_checkpoint(
                segment,
                PruneCheckpoint {
                    block_number: Some(n - 1),
                    tx_number: None,
                    prune_mode: PruneMode::Before(n),
                },
            )?;
        }
        rw.save_finalized_block_number(n)?;
        rw.save_safe_block_number(n)?;
        rw.commit()?;
        self.phase("blocks", started);

        let provider = factory.database_provider_ro()?.disable_long_read_transaction_safety();
        let reverts = HashedPostStateSorted::from_reverts(&provider, n..=n)?;
        let root = reth_trie_db::with_adapter!(&provider, |A| {
            type S<'a, TX, A> = StateRoot<
                DatabaseTrieCursorFactory<&'a TX, A>,
                DatabaseHashedCursorFactory<&'a TX>,
            >;
            <S<'_, _, A> as DatabaseStateRoot<'_, _>>::overlay_root(provider.tx_ref(), &reverts)
        })?;
        drop(provider);
        ensure!(
            root == parent.header().state_root,
            "state root at N-1 is {root}, its header has {}",
            parent.header().state_root
        );
        self.phase("parent-root", started);

        // Our own records, derived and checked through the code that admits a head after a restart.
        let store = reth_unicity_store::open(sidecar(staging))?;
        store.put(block.hash(), n, companion)?;
        store.set_horizon(n)?;
        let chain = BlockchainProvider::new(factory)?;
        let accounting: StoredAccounting = derive_base_accounting(&chain, &store, seal, n)?;
        ensure!(
            accounting.accounting.ordinary_gas ==
                receipts[1].last().map_or(0, TxReceipt::cumulative_gas_used),
            "ordinary gas of block {n}"
        );
        store.put_accounting(accounting)?;
        println!("accounting {:?}", accounting.accounting);
        Ok(())
    }
}

fn read<const L: usize>(input: &mut impl Read) -> eyre::Result<[u8; L]> {
    let mut bytes = [0; L];
    input.read_exact(&mut bytes).wrap_err("the file is cut short")?;
    Ok(bytes)
}

/// Reads `L` bytes, or `None` at a clean end of the file.
fn read_or_end<const L: usize>(input: &mut impl Read) -> eyre::Result<Option<[u8; L]>> {
    let mut first = [0];
    loop {
        match input.read(&mut first) {
            Ok(0) => return Ok(None),
            Ok(_) => break,
            Err(err) if err.kind() == ErrorKind::Interrupted => {}
            Err(err) => return Err(err.into()),
        }
    }
    let mut bytes = [0; L];
    bytes[0] = first[0];
    input.read_exact(&mut bytes[1..]).wrap_err("the file is cut short")?;
    Ok(Some(bytes))
}

/// Computes the state root of the hashed tables and writes the trie nodes it finds, committing as
/// it goes. The trie tables must be empty. Same loop as `reth_db_common::init`, which is private.
fn state_root_from_scratch<PF>(factory: &PF) -> eyre::Result<B256>
where
    PF: DatabaseProviderFactory<
        ProviderRW: DBProvider<Tx: DbTxMut> + TrieWriter + StorageSettingsCache,
    >,
{
    let mut state = None;
    loop {
        let rw = factory.database_provider_rw()?;
        let progress = StateRoot::new(
            DatabaseTrieCursorFactory::<_, reth_trie_db::PackedKeyAdapter>::new(rw.tx_ref()),
            DatabaseHashedCursorFactory::new(rw.tx_ref()),
        )
        .with_intermediate_state(state.take())
        .with_threshold(100_000)
        .root_with_progress()?;
        match progress {
            StateRootProgress::Progress(next, _, updates) => {
                rw.write_trie_updates(updates)?;
                state = Some(*next);
                rw.commit()?;
            }
            StateRootProgress::Complete(root, _, updates) => {
                rw.write_trie_updates(updates)?;
                rw.commit()?;
                return Ok(root)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use reth_provider::StaticFileProviderBuilder;

    #[test]
    fn sparse_headers_reopen_at_ten_billion() -> eyre::Result<()> {
        let dir = tempfile::tempdir()?;
        let genesis = SealedHeader::seal_slow(Header::default());
        let checkpoint =
            SealedHeader::seal_slow(Header { number: MAX_BLOCK, ..Default::default() });
        check_number(checkpoint.number)?;
        let files = StaticFileProviderBuilder::read_write(dir.path())
            .with_blocks_per_file(1024)
            .build::<EthPrimitives>()?;
        write_ancestor_headers(&files, 0, std::slice::from_ref(&genesis))?;
        files.commit()?;
        drop(files);

        let files = StaticFileProviderBuilder::read_write(dir.path())
            .with_blocks_per_file(1024)
            .build::<EthPrimitives>()?;
        write_ancestor_headers(&files, checkpoint.number, std::slice::from_ref(&checkpoint))?;
        files.commit()?;
        drop(files);

        let files = StaticFileProviderBuilder::read_only(dir.path())
            .with_blocks_per_file(1024)
            .build::<EthPrimitives>()?;
        assert_eq!(files.block_hash(0)?, Some(genesis.hash()));
        assert_eq!(files.block_hash(checkpoint.number)?, Some(checkpoint.hash()));
        assert_eq!(files.block_hash(checkpoint.number / 2)?, None);
        Ok(())
    }
}
