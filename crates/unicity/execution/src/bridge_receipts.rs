//! The bridge-receipt limit (bft-core#1457).
//!
//! A successful ordinary transaction whose surviving logs include a proof-bearing event from a
//! pinned bridge emitter is valid in a block only if its canonical receipt trie value (the EIP-2718
//! encoding the receipt root commits to: type byte, status, cumulative ordinary gas after the
//! transaction, the 256-byte bloom and every final log) is at most [`MAX_BRIDGE_RECEIPT_BYTES`]
//! long, its receipt type is legacy, 1 or 2, and its zero-based block index fits a `u32`.
//!
//! - The emitter table is an immutable genesis account ([`BRIDGE_EMITTER_TABLE`]) whose code is a
//!   single `INVALID` byte and whose storage pins the native vault, native recovery and ERC20
//!   factory. Its digest is checked whenever the rule is active. The factory's slot-zero mapping
//!   resolves the roles of its children in the transaction's resulting state.
//! - The rule ([`BRIDGE_RECEIPT_RULE_NAME`]) is activated at genesis in VR slot `activations[0]` as
//!   a latched epoch-1 entry with change id 1. A node configured with [`BridgeReceiptPins`]
//!   requires exactly that entry, and the table digest, at every parent it executes on.
//! - The check reads the logs the EVM already produced. It charges no gas, never copies log data
//!   and never builds a second receipt; the length follows the canonical RLP rules.

use crate::rules::{self, EntryState, RuleError, RuleSet, ScheduleEntry};
use alloy_evm::InvalidTxError;
use alloy_primitives::{address, b256, keccak256, Address, Log, B256, U256};
use revm::{state::EvmState, Database};
use std::{collections::HashMap, error::Error, fmt};

/// Name of the rule (`unicity.rule/bridge-receipt-limit-v2`).
pub const BRIDGE_RECEIPT_RULE_NAME: &str = "bridge-receipt-limit-v2";

/// `R`: the most bytes the canonical receipt trie value of a protected transaction may take. A
/// `u32` index adds at most 13 bytes of trie leaf framing, so the leaf fits 4,096 bytes.
pub const MAX_BRIDGE_RECEIPT_BYTES: usize = 4083;

/// The genesis account holding the emitter table.
pub const BRIDGE_EMITTER_TABLE: Address = address!("ff000000000000000000000000000000000000e1");

/// The table account's runtime code: one `INVALID` opcode, so no call can write its storage.
pub const BRIDGE_EMITTER_TABLE_CODE: [u8; 1] = [0xfe];

/// `keccak256(0xfe)`.
pub const BRIDGE_EMITTER_TABLE_CODE_HASH: B256 =
    b256!("bcc90f2d6dada5b18e155c17a1c0a55920aae94f39857d39d0d8ed07ae8f228b");

const STATIC_EMITTERS: usize = 3;

/// Domain prefix of the table digest.
pub const EMITTER_TABLE_DOMAIN: &[u8] = b"unicity.bridge-emitters.v1";

/// The id of the rule.
pub fn bridge_receipt_rule_id() -> B256 {
    rules::rule_id(BRIDGE_RECEIPT_RULE_NAME)
}

/// What a pinned emitter is; the role fixes the events that trigger the limit.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(u8)]
pub enum EmitterRole {
    /// The native UCT vault: `Deposited`, `Paid`, `SegmentSealed`.
    NativeVault = 1,
    /// The native recovery contract: `NB2Progress11`, `NB2Complete11`, `NB2Gap11`.
    NativeRecovery = 2,
    /// An ERC20 vault: `ERC20Deposited`, `Paid`, `SegmentSealed`.
    Erc20Vault = 3,
    /// An ERC20 recovery contract: the recovery events.
    Erc20Recovery = 4,
    /// The pinned ERC20 factory: `ERC20Activated`.
    Erc20Factory = 5,
}

impl EmitterRole {
    /// The role with this code.
    pub const fn from_code(code: u8) -> Option<Self> {
        Some(match code {
            1 => Self::NativeVault,
            2 => Self::NativeRecovery,
            3 => Self::Erc20Vault,
            4 => Self::Erc20Recovery,
            5 => Self::Erc20Factory,
            _ => return None,
        })
    }

    /// Whether this role is pinned in the immutable genesis table.
    const fn is_static(self) -> bool {
        matches!(self, Self::NativeVault | Self::NativeRecovery | Self::Erc20Factory)
    }

    /// The event signature hashes (topic 0) this role emits under the limit.
    pub const fn topics(self) -> &'static [B256] {
        match self {
            Self::NativeVault => &NATIVE_VAULT_TOPICS,
            Self::Erc20Vault => &ERC20_VAULT_TOPICS,
            Self::NativeRecovery | Self::Erc20Recovery => &RECOVERY_TOPICS,
            Self::Erc20Factory => &FACTORY_TOPICS,
        }
    }
}

/// `keccak256("Deposited(uint64,bytes32,uint256,bytes32,bytes)")`.
pub const DEPOSITED: B256 =
    b256!("853a9d825910065273b44cf4f0ad33d2525f875d3da0a53f967ae40b7508d2b8");
/// `keccak256("Paid(bytes32,address,uint256)")`.
pub const PAID: B256 = b256!("606160394df2742a67735645b7e783304d61d2dbc5b550e8c6acfaf27b6291d7");
/// `keccak256("SegmentSealed(uint64,bytes32,bytes32,bytes)")`.
pub const SEGMENT_SEALED: B256 =
    b256!("06e724201a1c72937156cbdb3b9522d26b3818ee33ace10cd7cda65bb9cae916");
/// `keccak256("ERC20Deposited(uint64,address,bytes32,uint256,bytes32,bytes)")`.
pub const ERC20_DEPOSITED: B256 =
    b256!("7cf9d2e2ba746ad2833ba19ade99a882dd1f409ab414cc8e02360ed797f43a62");
/// `keccak256("ERC20Activated(address,address,address,bytes32,bytes32,bytes32)")`.
pub const ERC20_ACTIVATED: B256 =
    b256!("0ba5430ec1ff58a58d11d0c3710d23d35cf26a9cc95a56caa07c6187eaaac20b");
/// `keccak256("NB2Progress11(bytes32,uint64,bytes32)")`.
pub const NB2_PROGRESS11: B256 =
    b256!("fcaf937e1cf7559cd7648265d9c7365a5f8c21cc6097f362d1a7df670a80915f");
/// `keccak256("NB2Complete11(bytes32,uint64,bytes32,bytes32,uint64,bytes32,address,uint256)")`.
pub const NB2_COMPLETE11: B256 =
    b256!("ffc422f255cadf577bcec146996a2c928762d91082895722501aed3cc7d763ea");
/// `keccak256("NB2Gap11(bytes32,uint64,bytes32,bytes32,uint64,bytes32,address,uint256,uint64,
/// bytes32)")`.
pub const NB2_GAP11: B256 =
    b256!("8a46311ac4f3c67db8441654400fcf9d7c6eee13cf1b3a9be2f81679131f7dc3");

const NATIVE_VAULT_TOPICS: [B256; 3] = [DEPOSITED, PAID, SEGMENT_SEALED];
const ERC20_VAULT_TOPICS: [B256; 3] = [ERC20_DEPOSITED, PAID, SEGMENT_SEALED];
const RECOVERY_TOPICS: [B256; 3] = [NB2_PROGRESS11, NB2_COMPLETE11, NB2_GAP11];
const FACTORY_TOPICS: [B256; 1] = [ERC20_ACTIVATED];

/// The event signatures behind the topic constants, for the derivation test and the generators.
pub const EVENT_SIGNATURES: [(&str, B256); 8] = [
    ("Deposited(uint64,bytes32,uint256,bytes32,bytes)", DEPOSITED),
    ("Paid(bytes32,address,uint256)", PAID),
    ("SegmentSealed(uint64,bytes32,bytes32,bytes)", SEGMENT_SEALED),
    ("ERC20Deposited(uint64,address,bytes32,uint256,bytes32,bytes)", ERC20_DEPOSITED),
    ("ERC20Activated(address,address,address,bytes32,bytes32,bytes32)", ERC20_ACTIVATED),
    ("NB2Progress11(bytes32,uint64,bytes32)", NB2_PROGRESS11),
    (
        "NB2Complete11(bytes32,uint64,bytes32,bytes32,uint64,bytes32,address,uint256)",
        NB2_COMPLETE11,
    ),
    (
        "NB2Gap11(bytes32,uint64,bytes32,bytes32,uint64,bytes32,address,uint256,uint64,bytes32)",
        NB2_GAP11,
    ),
];

/// Why an emitter table or its activation cannot be used.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BridgeProfileError {
    /// The table account's code is not the single `INVALID` byte.
    TableCode(B256),
    /// The table is malformed.
    Table(&'static str),
    /// The table digest differs from the pinned one.
    TableDigest {
        /// The pinned digest.
        expected: B256,
        /// The digest of the table in the state.
        actual: B256,
    },
    /// The rule is active but the node pins no bridge-receipt profile.
    Unpinned,
    /// The node pins the profile but the rule does not resolve active.
    Inactive,
    /// The genesis activation entry differs from the pinned tuple.
    Activation(String),
    /// Reading the state failed.
    Database(String),
}

impl fmt::Display for BridgeProfileError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TableCode(hash) => write!(
                f,
                "bridge emitter table {BRIDGE_EMITTER_TABLE} has code hash {hash}, not the \
                 immutable table code"
            ),
            Self::Table(why) => write!(f, "malformed bridge emitter table: {why}"),
            Self::TableDigest { expected, actual } => write!(
                f,
                "bridge emitter table digest {actual} differs from the pinned {expected}"
            ),
            Self::Unpinned => f.write_str(
                "the bridge-receipt rule is active but this node pins no bridge-receipt profile",
            ),
            Self::Inactive => f.write_str(
                "this node pins the bridge-receipt profile but the rule is not active at the parent",
            ),
            Self::Activation(why) => write!(f, "bridge-receipt activation mismatch: {why}"),
            Self::Database(e) => write!(f, "bridge-receipt profile read failed: {e}"),
        }
    }
}

impl Error for BridgeProfileError {}

/// The authenticated generation profile's bridge-receipt tuple: the latched genesis activation
/// (rule [`BRIDGE_RECEIPT_RULE_NAME`], root epoch 1, change id 1) and the emitter-table digest.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BridgeReceiptPins {
    /// The activation's release digest.
    pub release_digest: B256,
    /// The activation's `notBeforeUcTime` (the roots check it against the genesis UC time).
    pub not_before_uc_time: u64,
    /// [`EmitterTable::digest`] of the genesis table.
    pub table_digest: B256,
}

impl BridgeReceiptPins {
    /// The exact `activations[0]` entry the pins require.
    pub fn expected_entry(&self) -> ScheduleEntry {
        ScheduleEntry {
            rule_id: bridge_receipt_rule_id(),
            release_digest: self.release_digest,
            root_epoch: 1,
            not_before_uc_time: self.not_before_uc_time,
            state: EntryState::Latched,
            change_id: 1,
        }
    }
}

/// The pinned emitters, ascending by address.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EmitterTable {
    entries: Vec<(Address, EmitterRole)>,
}

impl EmitterTable {
    /// A table of `entries`, validated as [`Self::read`] validates the stored one.
    pub fn new(mut entries: Vec<(Address, EmitterRole)>) -> Result<Self, BridgeProfileError> {
        entries.sort_by_key(|(a, _)| *a);
        Self::validate(&entries)?;
        Ok(Self { entries })
    }

    fn validate(entries: &[(Address, EmitterRole)]) -> Result<(), BridgeProfileError> {
        if entries.len() != STATIC_EMITTERS {
            return Err(BridgeProfileError::Table("expected exactly three static emitters"));
        }
        for pair in entries.windows(2) {
            if pair[0].0 >= pair[1].0 {
                return Err(BridgeProfileError::Table("addresses not strictly ascending"));
            }
        }
        for (address, role) in entries {
            if address.is_zero() || *address == BRIDGE_EMITTER_TABLE {
                return Err(BridgeProfileError::Table("zero or reserved emitter address"));
            }
            if !role.is_static() || entries.iter().filter(|(_, r)| r == role).count() != 1 {
                return Err(BridgeProfileError::Table("expected one emitter for each static role"));
            }
        }
        Ok(())
    }

    /// The entries, ascending by address.
    pub fn entries(&self) -> &[(Address, EmitterRole)] {
        &self.entries
    }

    /// The storage of the table account holding these entries: slot 0 is the count, slot
    /// `1 + i` is `role << 160 | address` of entry `i`.
    pub fn storage(&self) -> Vec<(U256, U256)> {
        let mut out = vec![(U256::ZERO, U256::from(self.entries.len()))];
        for (i, (address, role)) in self.entries.iter().enumerate() {
            out.push((U256::from(i + 1), entry_word(*address, *role)));
        }
        out
    }

    /// `keccak256(domain ‖ u8 count ‖ (address ‖ u8 role)*)`, entries ascending by address.
    pub fn digest(&self) -> B256 {
        let mut preimage =
            Vec::with_capacity(EMITTER_TABLE_DOMAIN.len() + 1 + 21 * STATIC_EMITTERS);
        preimage.extend_from_slice(EMITTER_TABLE_DOMAIN);
        preimage.push(self.entries.len() as u8);
        for (address, role) in &self.entries {
            preimage.extend_from_slice(address.as_slice());
            preimage.push(*role as u8);
        }
        keccak256(preimage)
    }

    /// Reads and validates the table from `db`, strictly: the account must carry the table code,
    /// the count must be in range, every entry word canonical, and the slot after the last entry
    /// empty.
    pub fn read<DB: Database>(db: &mut DB) -> Result<Self, BridgeProfileError> {
        let db_err = |e: DB::Error| BridgeProfileError::Database(format!("{e:?}"));
        let info = db.basic(BRIDGE_EMITTER_TABLE).map_err(db_err)?;
        let code_hash = info.map(|i| i.code_hash).unwrap_or_default();
        if code_hash != BRIDGE_EMITTER_TABLE_CODE_HASH {
            return Err(BridgeProfileError::TableCode(code_hash));
        }
        let count = db.storage(BRIDGE_EMITTER_TABLE, U256::ZERO).map_err(db_err)?;
        if count != U256::from(STATIC_EMITTERS) {
            return Err(BridgeProfileError::Table("expected exactly three static emitters"));
        }
        let count = STATIC_EMITTERS;
        let mut entries = Vec::with_capacity(count);
        for i in 0..count {
            let word = db.storage(BRIDGE_EMITTER_TABLE, U256::from(i + 1)).map_err(db_err)?;
            entries.push(decode_entry_word(word)?);
        }
        if !db.storage(BRIDGE_EMITTER_TABLE, U256::from(count + 1)).map_err(db_err)?.is_zero() {
            return Err(BridgeProfileError::Table("a word follows the last entry"));
        }
        Self::validate(&entries)?;
        Ok(Self { entries })
    }

    fn role(&self, address: Address) -> Option<EmitterRole> {
        self.entries.binary_search_by_key(&address, |(a, _)| *a).ok().map(|i| self.entries[i].1)
    }

    fn factory(&self) -> Address {
        self.entries
            .iter()
            .find(|(_, role)| *role == EmitterRole::Erc20Factory)
            .expect("validated table has a factory")
            .0
    }
}

/// Factory storage slot for `childRole[child]` at mapping base slot zero.
pub fn child_role_slot(child: Address) -> U256 {
    let mut preimage = [0; 64];
    preimage[12..32].copy_from_slice(child.as_slice());
    U256::from_be_bytes(keccak256(preimage).0)
}

fn child_topic_role(topic: &B256) -> Option<EmitterRole> {
    if ERC20_VAULT_TOPICS.contains(topic) {
        Some(EmitterRole::Erc20Vault)
    } else if RECOVERY_TOPICS.contains(topic) {
        Some(EmitterRole::Erc20Recovery)
    } else {
        None
    }
}

fn resulting_role<DB: Database>(
    db: &mut DB,
    state: &EvmState,
    factory: Address,
    child: Address,
) -> Result<U256, BridgeProfileError> {
    let slot = child_role_slot(child);
    if let Some(account) = state.get(&factory) {
        if account.is_selfdestructed() {
            return Ok(U256::ZERO);
        }
        if let Some(value) = account.storage.get(&slot) {
            return Ok(value.present_value());
        }
        if account.is_created() {
            return Ok(U256::ZERO);
        }
    }
    db.storage(factory, slot).map_err(|e| BridgeProfileError::Database(format!("{e:?}")))
}

fn entry_word(address: Address, role: EmitterRole) -> U256 {
    let mut word = [0u8; 32];
    word[11] = role as u8;
    word[12..].copy_from_slice(address.as_slice());
    U256::from_be_bytes(word)
}

fn decode_entry_word(word: U256) -> Result<(Address, EmitterRole), BridgeProfileError> {
    let bytes = word.to_be_bytes::<32>();
    if bytes[..11].iter().any(|b| *b != 0) {
        return Err(BridgeProfileError::Table("reserved bytes of an entry are not zero"));
    }
    let role = EmitterRole::from_code(bytes[11])
        .ok_or(BridgeProfileError::Table("emitter role outside 1..=5"))?;
    Ok((Address::from_slice(&bytes[12..]), role))
}

/// The rule as one block executes it: the table, loaded once from the authenticated parent.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BridgeReceiptRule {
    table: EmitterTable,
}

impl BridgeReceiptRule {
    /// The rule over `table`.
    pub const fn new(table: EmitterTable) -> Self {
        Self { table }
    }

    /// The table.
    pub const fn table(&self) -> &EmitterTable {
        &self.table
    }

    /// Returns a violation for a protected receipt. Reads child roles only when the receipt
    /// would violate the envelope. A state read failure is an execution error.
    pub fn check<DB: Database>(
        &self,
        db: &mut DB,
        state: &EvmState,
        tx_type: u8,
        index: u64,
        cumulative_gas_used: u64,
        logs: &[Log],
    ) -> Result<Option<BridgeReceiptViolation>, BridgeProfileError> {
        let candidates = || {
            logs.iter().filter_map(|log| {
                let topic = log.data.topics().first()?;
                let role = self.table.role(log.address);
                let matching_role = match role {
                    Some(role) => role.topics().contains(topic).then_some(role),
                    None => child_topic_role(topic),
                }?;
                Some((log.address, matching_role))
            })
        };
        if candidates().next().is_none() {
            return Ok(None);
        }
        let violation = if !matches!(tx_type, 0..=2) {
            BridgeReceiptViolation::ReceiptType(tx_type)
        } else if index > u64::from(u32::MAX) {
            BridgeReceiptViolation::Index(index)
        } else {
            let length = receipt_trie_value_len(tx_type, true, cumulative_gas_used, logs);
            if length <= MAX_BRIDGE_RECEIPT_BYTES {
                return Ok(None);
            }
            BridgeReceiptViolation::Oversize { length, limit: MAX_BRIDGE_RECEIPT_BYTES }
        };
        if candidates().any(|(_, role)| role.is_static()) {
            return Ok(Some(violation));
        }
        let factory = self.table.factory();
        let mut roles = HashMap::new();
        for (address, role) in candidates() {
            use std::collections::hash_map::Entry;
            let value = match roles.entry(address) {
                Entry::Occupied(entry) => *entry.get(),
                Entry::Vacant(entry) => *entry.insert(resulting_role(db, state, factory, address)?),
            };
            if value == U256::from(role as u8) {
                return Ok(Some(violation));
            }
        }
        Ok(None)
    }
}

/// Why a protected transaction is invalid in its block.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BridgeReceiptViolation {
    /// The canonical receipt is longer than the limit.
    Oversize {
        /// The encoded receipt trie value length.
        length: usize,
        /// [`MAX_BRIDGE_RECEIPT_BYTES`].
        limit: usize,
    },
    /// The receipt type is outside legacy, 1 and 2.
    ReceiptType(u8),
    /// The block index does not fit the verifier's `u32`.
    Index(u64),
}

impl fmt::Display for BridgeReceiptViolation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Oversize { length, limit } => write!(
                f,
                "bridge receipt limit exceeded: the receipt would be {length} bytes, the limit is \
                 {limit}"
            ),
            Self::ReceiptType(ty) => {
                write!(
                    f,
                    "bridge receipt limit: receipt type {ty} is not accepted for a bridge event"
                )
            }
            Self::Index(i) => write!(f, "bridge receipt limit: transaction index {i} exceeds u32"),
        }
    }
}

/// The typed refusal the executor returns under `BlockValidationError::InvalidTx`: the payload
/// builder skips the candidate (and its sender's later nonces for this pass), validation refuses
/// a block that includes it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BridgeReceiptLimitExceeded {
    /// The violation.
    pub violation: BridgeReceiptViolation,
    /// The candidate's zero-based block index.
    pub index: u64,
    /// The cumulative ordinary gas its receipt would carry.
    pub cumulative_gas_used: u64,
}

impl fmt::Display for BridgeReceiptLimitExceeded {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{} (transaction index {}, cumulative gas {})",
            self.violation, self.index, self.cumulative_gas_used
        )
    }
}

impl Error for BridgeReceiptLimitExceeded {}

impl InvalidTxError for BridgeReceiptLimitExceeded {
    fn as_invalid_tx_err(&self) -> Option<&revm::context_interface::result::InvalidTransaction> {
        None
    }
}

impl BridgeReceiptLimitExceeded {
    /// The refusal behind a boxed `InvalidTx` error, if it is one.
    pub fn from_invalid_tx(error: &dyn InvalidTxError) -> Option<&Self> {
        (error as &dyn std::any::Any).downcast_ref::<Self>()
    }
}

/// Resolves the rule for one block at its authenticated parent: `None` when it does not apply.
///
/// With `pins` the parent must hold the pinned latched genesis entry in `activations[0]`, the rule
/// must resolve active, and the table digest must match. Without pins an active rule fails
/// closed. The result never depends on the interpreter spec.
pub fn resolve_for_block<DB: Database>(
    db: &mut DB,
    active: &RuleSet,
    pins: Option<BridgeReceiptPins>,
) -> Result<Option<BridgeReceiptRule>, BridgeProfileError> {
    let is_active = active.contains(&bridge_receipt_rule_id());
    let pins = match (pins, is_active) {
        (None, false) => return Ok(None),
        (None, true) => return Err(BridgeProfileError::Unpinned),
        (Some(_), false) => return Err(BridgeProfileError::Inactive),
        (Some(pins), true) => pins,
    };
    let entries = rules::read_schedule(db, crate::VALIDATOR_REGISTRY).map_err(rule_err)?;
    check_genesis_entry(&entries, &pins)?;
    let table = EmitterTable::read(db)?;
    let actual = table.digest();
    if actual != pins.table_digest {
        return Err(BridgeProfileError::TableDigest { expected: pins.table_digest, actual });
    }
    Ok(Some(BridgeReceiptRule::new(table)))
}

fn rule_err(e: RuleError) -> BridgeProfileError {
    BridgeProfileError::Activation(e.to_string())
}

fn check_genesis_entry(
    entries: &[ScheduleEntry],
    pins: &BridgeReceiptPins,
) -> Result<(), BridgeProfileError> {
    let expected = pins.expected_entry();
    match entries.first() {
        Some(first) if *first == expected => Ok(()),
        Some(first) => Err(BridgeProfileError::Activation(format!(
            "activations[0] is {first:?}, the profile requires {expected:?}"
        ))),
        None => Err(BridgeProfileError::Activation("the schedule is empty".to_owned())),
    }
}

/// The startup check of an execution genesis state against the pins: `activations[0]` is the
/// latched genesis entry and the only entry, `nextChangeId` is 2 with no change record queued,
/// the rule resolves active at epoch 1 under `rules`, and the table digest matches.
pub fn verify_genesis<DB: Database>(
    db: &mut DB,
    rules: &rules::UnicityRules,
    pins: &BridgeReceiptPins,
) -> Result<EmitterTable, BridgeProfileError> {
    // the generated profile activates at genesis with no UC-time gate: the bound is checked here,
    // independently of the CLI pin it must also equal
    if pins.not_before_uc_time != 0 {
        return Err(BridgeProfileError::Activation(format!(
            "notBeforeUcTime {} is not the genesis activation's 0",
            pins.not_before_uc_time
        )));
    }
    let entries = rules::read_schedule(db, crate::VALIDATOR_REGISTRY).map_err(rule_err)?;
    if entries.len() != 1 {
        return Err(BridgeProfileError::Activation(format!(
            "the genesis schedule holds {} entries, the profile requires exactly the latched rule",
            entries.len()
        )));
    }
    check_genesis_entry(&entries, pins)?;
    let next = rules::read_next_change_id(db, crate::VALIDATOR_REGISTRY).map_err(rule_err)?;
    if next != 2 {
        return Err(BridgeProfileError::Activation(format!(
            "genesis nextChangeId is {next}, the profile requires 2"
        )));
    }
    for id in 1..=2 {
        if !rules::change_record_is_empty(db, crate::VALIDATOR_REGISTRY, id).map_err(rule_err)? {
            return Err(BridgeProfileError::Activation(format!(
                "the genesis registry holds change record {id}: the queue must be empty"
            )));
        }
    }
    let (_, active) = rules.resolve(db, crate::VALIDATOR_REGISTRY, 1).map_err(rule_err)?;
    if !active.contains(&bridge_receipt_rule_id()) {
        return Err(BridgeProfileError::Inactive);
    }
    let table = EmitterTable::read(db)?;
    let actual = table.digest();
    if actual != pins.table_digest {
        return Err(BridgeProfileError::TableDigest { expected: pins.table_digest, actual });
    }
    Ok(table)
}

/// [`verify_genesis`] over a chain spec's genesis allocation, before the node starts: the
/// startup check of the execution side, independent of the roots'.
pub fn verify_chain_spec_genesis(
    chain: &reth_chainspec::ChainSpec,
    rules: &rules::UnicityRules,
    pins: &BridgeReceiptPins,
) -> Result<EmitterTable, BridgeProfileError> {
    use revm::{
        database::{CacheDB, EmptyDB},
        state::{AccountInfo, Bytecode},
    };
    let mut db = CacheDB::new(EmptyDB::default());
    for (address, account) in &chain.genesis().alloc {
        let mut info = AccountInfo {
            balance: account.balance,
            nonce: account.nonce.unwrap_or_default(),
            ..Default::default()
        };
        if let Some(code) = account.code.as_ref().filter(|c| !c.is_empty()) {
            info = info.with_code(Bytecode::new_raw(code.clone()));
        }
        db.insert_account_info(*address, info);
        for (slot, value) in account.storage.iter().flatten() {
            db.insert_account_storage(
                *address,
                U256::from_be_bytes(slot.0),
                U256::from_be_bytes(value.0),
            )
            .map_err(|e| BridgeProfileError::Database(format!("{e:?}")))?;
        }
    }
    let table = verify_genesis(&mut db, rules, pins)?;
    if chain.genesis().alloc.contains_key(&table.factory()) {
        return Err(BridgeProfileError::Table("the factory must be absent at genesis"));
    }
    // the table account holds exactly the table: no other storage word, no balance or nonce
    let account = chain
        .genesis()
        .alloc
        .get(&BRIDGE_EMITTER_TABLE)
        .ok_or(BridgeProfileError::Table("no genesis table account"))?;
    if !account.balance.is_zero() || account.nonce.unwrap_or_default() != 0 {
        return Err(BridgeProfileError::Table(
            "the genesis table account holds a balance or a nonce",
        ));
    }
    let words =
        account.storage.as_ref().map(|s| s.values().filter(|v| !v.is_zero()).count()).unwrap_or(0);
    if words != table.entries().len() + 1 {
        return Err(BridgeProfileError::Table("the genesis table account holds other storage"));
    }
    Ok(table)
}

/// JSON-RPC error code of the prospective receipt-limit diagnostic.
pub const RPC_RECEIPT_LIMIT_CODE: i32 = -32_055;

/// The prospective check of a simulated successful result (`eth_call`, `eth_estimateGas`) on the
/// snapshot it ran on: the rule set resolved under the snapshot's root-epoch assignment and held to
/// the node's pins and table digest as the executor holds a parent ([`resolve_for_block`]), the
/// index unknown (0) and the cumulative gas projected at `max_cumulative_gas`, the profile's
/// ordinary capacity: the widest an ordinary prefix can make it (system gas is outside receipts).
/// Conservative near the limit; the builder and the importer use the exact prefix.
pub fn rpc_projection<DB: Database>(
    db: &mut DB,
    state: &EvmState,
    max_cumulative_gas: u64,
    pins: Option<BridgeReceiptPins>,
    tx_type: u8,
    logs: &[Log],
) -> Result<Option<reth_evm::RpcResultRefusal>, Box<dyn Error + Send + Sync>> {
    let epoch = rules::assigned_root_epoch(db)?;
    let (_, active) =
        rules::UnicityRules::global().resolve(db, crate::VALIDATOR_REGISTRY, epoch)?;
    // the executor's own resolution: the expected latched tuple and the pinned table, or an error
    let Some(rule) = resolve_for_block(db, &active, pins)? else { return Ok(None) };
    Ok(rule.check(db, state, tx_type, 0, max_cumulative_gas, logs)?.map(|violation| {
        let mut data = vec![
            ("limit", MAX_BRIDGE_RECEIPT_BYTES as u64),
            ("projectedCumulativeGas", max_cumulative_gas),
        ];
        match violation {
            BridgeReceiptViolation::Oversize { length, .. } => data.push(("length", length as u64)),
            BridgeReceiptViolation::ReceiptType(ty) => data.push(("receiptType", u64::from(ty))),
            BridgeReceiptViolation::Index(i) => data.push(("index", i)),
        }
        reth_evm::RpcResultRefusal {
            code: RPC_RECEIPT_LIMIT_CODE,
            message: violation.to_string(),
            data,
        }
    }))
}

/// Whether a chain spec's genesis carries the rule (a schedule entry of it in VR, or the table
/// account): a node started without pins on such a genesis refuses to start.
pub fn genesis_bears_rule(chain: &reth_chainspec::ChainSpec) -> bool {
    use revm::database::{CacheDB, EmptyDB};
    let alloc = &chain.genesis().alloc;
    if alloc.contains_key(&BRIDGE_EMITTER_TABLE) {
        return true;
    }
    let Some(vr) = alloc.get(&crate::VALIDATOR_REGISTRY) else { return false };
    let mut db = CacheDB::new(EmptyDB::default());
    for (slot, value) in vr.storage.iter().flatten() {
        let _ = db.insert_account_storage(
            crate::VALIDATOR_REGISTRY,
            U256::from_be_bytes(slot.0),
            U256::from_be_bytes(value.0),
        );
    }
    // a malformed schedule is the block executor's refusal; here it counts as rule-bearing
    rules::read_schedule(&mut db, crate::VALIDATOR_REGISTRY)
        .map(|entries| entries.iter().any(|e| e.rule_id == bridge_receipt_rule_id()))
        .unwrap_or(true)
}

const fn be_len(x: u64) -> usize {
    (8 - (x.leading_zeros() / 8)) as usize
}

/// Length of an RLP header for a payload of `len` bytes.
pub const fn rlp_header_len(len: usize) -> usize {
    if len < 56 {
        1
    } else {
        1 + be_len(len as u64)
    }
}

/// Length of the RLP encoding of a `u64`.
pub const fn rlp_u64_len(v: u64) -> usize {
    if v < 0x80 {
        1
    } else {
        1 + be_len(v)
    }
}

/// Length of the RLP encoding of a byte string.
pub const fn rlp_bytes_len(b: &[u8]) -> usize {
    if b.len() == 1 && b[0] < 0x80 {
        1
    } else {
        rlp_header_len(b.len()) + b.len()
    }
}

/// Length of the RLP encoding of one log: `[address, [topics...], data]`.
pub fn rlp_log_len(log: &Log) -> usize {
    let topics = 33 * log.data.topics().len();
    let payload = 21 + rlp_header_len(topics) + topics + rlp_bytes_len(&log.data.data);
    rlp_header_len(payload) + payload
}

/// Length of a receipt's trie value: the EIP-2718 encoding of `[status, cumulativeGas, bloom,
/// logs]` with the bloom (always 259 encoded bytes), prefixed with the type byte for a typed
/// receipt and with no outer string wrapper.
pub fn receipt_trie_value_len(
    tx_type: u8,
    success: bool,
    cumulative_gas_used: u64,
    logs: &[Log],
) -> usize {
    let _ = success; // both statuses encode in one byte (0x01, 0x80)
    let logs_payload: usize = logs.iter().map(rlp_log_len).sum();
    let payload =
        1 + rlp_u64_len(cumulative_gas_used) + 259 + rlp_header_len(logs_payload) + logs_payload;
    usize::from(tx_type != 0) + rlp_header_len(payload) + payload
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloy_consensus::{Eip658Value, Receipt, TxReceipt, TxType};
    use alloy_eips::eip2718::Encodable2718;
    use alloy_primitives::{Bytes, LogData};

    const VAULT: Address = address!("00000000000000000000000000000000000000a1");
    const FACTORY: Address = Address::new([0xf5; 20]);
    const RECOVERY: Address = address!("00000000000000000000000000000000000000a2");
    const OTHER: Address = address!("00000000000000000000000000000000000000b1");

    fn log(address: Address, topics: Vec<B256>, data: Vec<u8>) -> Log {
        Log { address, data: LogData::new_unchecked(topics, Bytes::from(data)) }
    }

    fn encoded(ty: TxType, success: bool, cumulative: u64, logs: &[Log]) -> Vec<u8> {
        let receipt = Receipt {
            status: Eip658Value::Eip658(success),
            cumulative_gas_used: cumulative,
            logs: logs.to_vec(),
        };
        let typed = match ty {
            TxType::Legacy => alloy_consensus::ReceiptEnvelope::Legacy(receipt.with_bloom()),
            TxType::Eip2930 => alloy_consensus::ReceiptEnvelope::Eip2930(receipt.with_bloom()),
            TxType::Eip1559 => alloy_consensus::ReceiptEnvelope::Eip1559(receipt.with_bloom()),
            TxType::Eip4844 => alloy_consensus::ReceiptEnvelope::Eip4844(receipt.with_bloom()),
            TxType::Eip7702 => alloy_consensus::ReceiptEnvelope::Eip7702(receipt.with_bloom()),
        };
        let mut out = Vec::new();
        typed.encode_2718(&mut out);
        assert_eq!(out.len(), typed.encode_2718_len());
        out
    }

    fn reth_encoded(ty: TxType, success: bool, cumulative: u64, logs: &[Log]) -> Vec<u8> {
        let receipt = reth_ethereum_primitives::Receipt {
            tx_type: ty,
            success,
            cumulative_gas_used: cumulative,
            logs: logs.to_vec(),
        };
        let mut out = Vec::new();
        receipt.with_bloom_ref().encode_2718(&mut out);
        out
    }

    fn table() -> EmitterTable {
        EmitterTable::new(vec![
            (VAULT, EmitterRole::NativeVault),
            (RECOVERY, EmitterRole::NativeRecovery),
            (FACTORY, EmitterRole::Erc20Factory),
        ])
        .unwrap()
    }

    fn check_static(
        tx_type: u8,
        index: u64,
        gas: u64,
        logs: &[Log],
    ) -> Option<BridgeReceiptViolation> {
        BridgeReceiptRule::new(table())
            .check(
                &mut revm::database::EmptyDB::default(),
                &EvmState::default(),
                tx_type,
                index,
                gas,
                logs,
            )
            .unwrap()
    }

    #[test]
    fn topics_and_code_hash_derive_from_their_preimages() {
        for (signature, topic) in EVENT_SIGNATURES {
            assert_eq!(keccak256(signature), topic, "{signature}");
        }
        assert_eq!(keccak256(BRIDGE_EMITTER_TABLE_CODE), BRIDGE_EMITTER_TABLE_CODE_HASH);
        assert_eq!(bridge_receipt_rule_id(), keccak256("unicity.rule/bridge-receipt-limit-v2"));
    }

    /// The length function against both receipt-root encoders over every accepted type, the
    /// status values, cumulative-gas RLP widths and log shapes that cross the RLP header widths
    /// (one-byte strings below and above 0x80, 55/56-byte strings and lists, 255/256 and 65,535/
    /// 65,536-byte payloads).
    #[test]
    fn length_matches_the_receipt_root_encoder() {
        let mut shapes: Vec<Vec<Log>> = vec![vec![]];
        for data in [
            vec![],
            vec![0x00],
            vec![0x7f],
            vec![0x80],
            vec![0xff],
            vec![1; 2],
            vec![1; 55],
            vec![1; 56],
            vec![1; 255],
            vec![1; 256],
            vec![1; 65_535],
            vec![1; 65_536],
        ] {
            for topics in 0..=4 {
                shapes.push(vec![log(OTHER, vec![B256::repeat_byte(7); topics], data.clone())]);
            }
        }
        shapes.push((0..170).map(|_| log(OTHER, vec![], vec![])).collect());
        shapes.push(vec![
            log(OTHER, vec![], vec![1; 3]),
            log(VAULT, vec![PAID, B256::ZERO, B256::ZERO], vec![2; 32]),
            log(OTHER, vec![B256::ZERO], vec![0x80]),
        ]);
        for logs in &shapes {
            for ty in
                [TxType::Legacy, TxType::Eip2930, TxType::Eip1559, TxType::Eip4844, TxType::Eip7702]
            {
                for success in [true, false] {
                    for cumulative in
                        [0, 1, 0x7f, 0x80, 0xff, 0x100, 0xff_ffff, 0x100_0000, u64::MAX]
                    {
                        let want = encoded(ty, success, cumulative, logs).len();
                        assert_eq!(reth_encoded(ty, success, cumulative, logs).len(), want);
                        assert_eq!(
                            receipt_trie_value_len(ty as u8, success, cumulative, logs),
                            want
                        );
                    }
                }
            }
        }
    }

    /// A paid event padded to exactly `target` encoded bytes at `cumulative`.
    fn sized(target: usize, ty: u8, cumulative: u64) -> Vec<Log> {
        for pad in 0..8192 {
            let logs = vec![
                log(VAULT, vec![PAID, B256::ZERO, B256::ZERO], vec![9; 32]),
                log(OTHER, vec![], vec![3; pad]),
            ];
            if receipt_trie_value_len(ty, true, cumulative, &logs) == target {
                return logs;
            }
        }
        panic!("no padding reaches {target}")
    }

    #[test]
    fn boundary_widths_4082_4083_4084() {
        for ty in [0u8, 1, 2] {
            for (target, ok) in [(4082, true), (4083, true), (4084, false)] {
                let logs = sized(target, ty, 21_000);
                let tx_type = TxType::try_from(ty).unwrap();
                assert_eq!(encoded(tx_type, true, 21_000, &logs).len(), target);
                let result = check_static(ty, 0, 21_000, &logs);
                if ok {
                    assert_eq!(result, None);
                } else {
                    assert_eq!(
                        result,
                        Some(BridgeReceiptViolation::Oversize { length: 4084, limit: 4083 })
                    );
                }
            }
        }
    }

    /// The same logs at cumulative gas `2^24 - 1` and at `16,798,219` (after a 21,004-gas mined
    /// revert): one more RLP byte, 4,083 then 4,084 bytes.
    #[test]
    fn cumulative_gas_width_moves_the_decision() {
        let low = 16_777_215;
        let high = low + 21_004;
        assert_eq!(high, 16_798_219);
        assert_eq!(rlp_u64_len(high), rlp_u64_len(low) + 1);
        let logs = sized(4083, 2, low);
        assert_eq!(encoded(TxType::Eip1559, true, low, &logs).len(), 4083);
        assert_eq!(encoded(TxType::Eip1559, true, high, &logs).len(), 4084);
        assert_eq!(check_static(2, 3, low, &logs), None);
        assert_eq!(
            check_static(2, 4, high, &logs),
            Some(BridgeReceiptViolation::Oversize { length: 4084, limit: 4083 })
        );
    }

    #[test]
    fn only_pinned_emitters_with_their_topics_trigger() {
        let big = vec![7u8; 5000];
        // same topic from an unpinned address
        assert_eq!(check_static(2, 0, 1, &[log(OTHER, vec![PAID], big.clone())]), None);
        // a pinned address with an unrelated topic
        assert_eq!(check_static(2, 0, 1, &[log(VAULT, vec![B256::ZERO], big.clone())]), None);
        // a recovery topic from the vault and a vault topic from the recovery
        assert_eq!(check_static(2, 0, 1, &[log(VAULT, vec![NB2_GAP11], big.clone())]), None);
        assert_eq!(check_static(2, 0, 1, &[log(RECOVERY, vec![PAID], big.clone())]), None);
        // no topics
        assert_eq!(check_static(2, 0, 1, &[log(VAULT, vec![], big)]), None);
        // unrelated logs before and after a match all count, once, against the whole receipt
        let logs = vec![
            log(OTHER, vec![], vec![1; 2000]),
            log(VAULT, vec![SEGMENT_SEALED], vec![]),
            log(RECOVERY, vec![NB2_PROGRESS11], vec![]),
            log(OTHER, vec![], vec![1; 2000]),
        ];
        let length = receipt_trie_value_len(2, true, 1, &logs);
        assert!(length > MAX_BRIDGE_RECEIPT_BYTES);
        assert_eq!(
            check_static(2, 0, 1, &logs),
            Some(BridgeReceiptViolation::Oversize { length, limit: MAX_BRIDGE_RECEIPT_BYTES })
        );
        assert_eq!(check_static(2, 0, 1, &logs[1..3]), None);
    }

    #[test]
    fn receipt_type_and_index_bounds() {
        let logs = [log(VAULT, vec![DEPOSITED], vec![])];
        assert_eq!(check_static(4, 0, 1, &logs), Some(BridgeReceiptViolation::ReceiptType(4)));
        assert_eq!(check_static(3, 0, 1, &logs), Some(BridgeReceiptViolation::ReceiptType(3)));
        // a small type-4 receipt without a bridge event is untouched
        assert_eq!(check_static(4, 0, 1, &[log(OTHER, vec![PAID], vec![])]), None);
        assert!(check_static(0, u64::from(u32::MAX), 1, &logs).is_none());
        assert_eq!(
            check_static(0, u64::from(u32::MAX) + 1, 1, &logs),
            Some(BridgeReceiptViolation::Index(u64::from(u32::MAX) + 1))
        );
    }

    #[test]
    fn child_role_uses_the_resulting_word_and_reads_only_needed_slots() {
        use revm::{
            database_interface::ErasedError,
            state::{AccountInfo, Bytecode, EvmStorageSlot},
        };

        struct Slots {
            role: U256,
            reads: usize,
            fail: bool,
        }

        impl Database for Slots {
            type Error = ErasedError;

            fn storage(&mut self, address: Address, slot: U256) -> Result<U256, Self::Error> {
                assert_eq!(address, FACTORY);
                assert_eq!(slot, child_role_slot(OTHER));
                self.reads += 1;
                if self.fail {
                    return Err(ErasedError::new(std::io::Error::other("factory role unavailable")));
                }
                Ok(self.role)
            }

            fn basic(&mut self, _: Address) -> Result<Option<AccountInfo>, Self::Error> {
                unreachable!()
            }

            fn code_by_hash(&mut self, _: B256) -> Result<Bytecode, Self::Error> {
                unreachable!()
            }

            fn block_hash(&mut self, _: u64) -> Result<B256, Self::Error> {
                unreachable!()
            }
        }

        assert_eq!(
            child_role_slot(Address::with_last_byte(1)).to_be_bytes::<32>(),
            b256!("ada5013122d395ba3c54772283fb069b10426056ef8ca54750cb9bb552a59e7d").0
        );
        let rule = BridgeReceiptRule::new(table());
        let logs =
            [log(OTHER, vec![ERC20_DEPOSITED], vec![1; 5000]), log(OTHER, vec![PAID], vec![])];
        let empty = EvmState::default();
        let mut db = Slots { role: U256::ZERO, reads: 0, fail: false };
        assert_eq!(rule.check(&mut db, &empty, 2, 0, 1, &logs), Ok(None));
        assert_eq!(db.reads, 1, "both candidate logs share one factory lookup");
        db.role = U256::from(4);
        assert_eq!(rule.check(&mut db, &empty, 2, 0, 1, &logs), Ok(None));
        db.role = U256::from(3) | (U256::from(1) << 255);
        assert_eq!(rule.check(&mut db, &empty, 2, 0, 1, &logs), Ok(None));
        db.role = U256::from(3);
        assert!(rule.check(&mut db, &empty, 2, 0, 1, &logs).unwrap().is_some());

        let mut post = EvmState::default();
        db.role = U256::ZERO;
        post.entry(FACTORY).or_default().storage.insert(
            child_role_slot(OTHER),
            EvmStorageSlot::new_changed(U256::ZERO, U256::from(3), Default::default()),
        );
        db.fail = true;
        assert!(rule.check(&mut db, &post, 2, 0, 1, &logs).unwrap().is_some());
        assert!(matches!(
            rule.check(&mut db, &empty, 2, 0, 1, &logs),
            Err(BridgeProfileError::Database(_))
        ));
        let reads = db.reads;
        assert_eq!(rule.check(&mut db, &empty, 2, 0, 1, &logs[1..]), Ok(None));
        assert_eq!(db.reads, reads, "a receipt within the envelope never reads child roles");
    }

    #[test]
    fn table_validation_and_storage_round_trip() {
        use revm::{
            database::{CacheDB, EmptyDB},
            state::{AccountInfo, Bytecode},
        };
        let valid = table();
        let mut entries = valid.entries().to_vec();
        entries.pop();
        assert!(EmitterTable::new(entries.clone()).is_err());
        entries.push((VAULT, EmitterRole::Erc20Factory));
        assert!(EmitterTable::new(entries).is_err());
        for (addr, role) in [
            (Address::ZERO, EmitterRole::Erc20Factory),
            (BRIDGE_EMITTER_TABLE, EmitterRole::Erc20Factory),
            (FACTORY, EmitterRole::NativeVault),
            (FACTORY, EmitterRole::Erc20Vault),
            (FACTORY, EmitterRole::Erc20Recovery),
        ] {
            let entries = valid
                .entries()
                .iter()
                .map(|(a, r)| if *r == EmitterRole::Erc20Factory { (addr, role) } else { (*a, *r) })
                .collect();
            assert!(EmitterTable::new(entries).is_err());
        }

        let t = table();
        let mut db = CacheDB::new(EmptyDB::default());
        // no account: refused
        assert!(matches!(EmitterTable::read(&mut db), Err(BridgeProfileError::TableCode(_))));
        db.insert_account_info(
            BRIDGE_EMITTER_TABLE,
            AccountInfo::default()
                .with_code(Bytecode::new_raw(BRIDGE_EMITTER_TABLE_CODE.to_vec().into())),
        );
        for (slot, value) in t.storage() {
            db.insert_account_storage(BRIDGE_EMITTER_TABLE, slot, value).unwrap();
        }
        assert_eq!(EmitterTable::read(&mut db).unwrap(), t);
        // a trailing word, a bad role and reserved bytes are refused
        let mut bad = db.clone();
        bad.insert_account_storage(BRIDGE_EMITTER_TABLE, U256::from(4), U256::from(1)).unwrap();
        assert!(EmitterTable::read(&mut bad).is_err());
        let mut bad = db.clone();
        bad.insert_account_storage(BRIDGE_EMITTER_TABLE, U256::from(1), U256::from(9) << 160)
            .unwrap();
        assert!(EmitterTable::read(&mut bad).is_err());
        let mut bad = db.clone();
        bad.insert_account_storage(
            BRIDGE_EMITTER_TABLE,
            U256::from(1),
            entry_word(VAULT, EmitterRole::NativeVault) | (U256::from(1) << 255),
        )
        .unwrap();
        assert!(EmitterTable::read(&mut bad).is_err());
        // the digest is order-independent input but binds every entry and role
        let other = EmitterTable::new(vec![
            (VAULT, EmitterRole::NativeVault),
            (RECOVERY, EmitterRole::NativeRecovery),
            (Address::repeat_byte(0xb4), EmitterRole::Erc20Factory),
        ])
        .unwrap();
        assert_ne!(t.digest(), other.digest());
    }

    /// The prospective RPC check resolves the rule under the snapshot's assignment and refuses an
    /// oversized successful result with the named code, projecting the widest cumulative gas.
    #[test]
    fn rpc_projection_names_the_limit() {
        use revm::{
            database::{CacheDB, EmptyDB},
            state::{AccountInfo, Bytecode},
        };
        let pins = BridgeReceiptPins {
            release_digest: B256::repeat_byte(1),
            not_before_uc_time: 0,
            table_digest: table().digest(),
        };
        let mut db = CacheDB::new(EmptyDB::default());
        rules::seed_schedule(&mut db, crate::VALIDATOR_REGISTRY, &[pins.expected_entry()]);
        db.insert_account_info(
            BRIDGE_EMITTER_TABLE,
            AccountInfo::default()
                .with_code(Bytecode::new_raw(BRIDGE_EMITTER_TABLE_CODE.to_vec().into())),
        );
        for (slot, value) in table().storage() {
            db.insert_account_storage(BRIDGE_EMITTER_TABLE, slot, value).unwrap();
        }
        let p = Some(pins);
        // before the assignment reaches epoch 1 the rule is not in force (and the pins then
        // fail closed, as the executor does)
        let big = [log(VAULT, vec![PAID], vec![1; 4_000])];
        assert!(rpc_projection(&mut db, &EvmState::default(), 30_000_000, None, 2, &big)
            .unwrap()
            .is_none());
        assert!(rpc_projection(&mut db, &EvmState::default(), 30_000_000, p, 2, &big).is_err());
        db.insert_account_storage(
            crate::SEAL_REGISTRY,
            U256::from_be_bytes(crate::ASSIGNMENT_ROOT_EPOCH_SLOT.0),
            U256::from(1),
        )
        .unwrap();
        let refusal =
            rpc_projection(&mut db, &EvmState::default(), 30_000_000, p, 2, &big).unwrap().unwrap();
        assert_eq!(refusal.code, RPC_RECEIPT_LIMIT_CODE);
        assert!(refusal.message.contains("bridge receipt limit exceeded"));
        assert!(refusal.data.contains(&("limit", 4083)));
        assert!(refusal.data.iter().any(|(k, v)| *k == "length" && *v > 4083));
        assert!(rpc_projection(
            &mut db,
            &EvmState::default(),
            30_000_000,
            p,
            2,
            &[log(VAULT, vec![PAID], vec![1; 100])]
        )
        .unwrap()
        .is_none());
        // a type-4 receipt with a bridge event is named too
        assert!(rpc_projection(
            &mut db,
            &EvmState::default(),
            30_000_000,
            p,
            4,
            &[log(VAULT, vec![PAID], vec![])]
        )
        .unwrap()
        .is_some());
        // the projection holds the snapshot to the node's expected profile: no pins, a wrong
        // release or a wrong table digest is an error, not a pass
        assert!(rpc_projection(&mut db, &EvmState::default(), 30_000_000, None, 2, &big).is_err());
        let wrong = BridgeReceiptPins { release_digest: B256::repeat_byte(2), ..pins };
        assert!(rpc_projection(&mut db, &EvmState::default(), 30_000_000, Some(wrong), 2, &big)
            .is_err());
        let wrong = BridgeReceiptPins { table_digest: B256::repeat_byte(2), ..pins };
        assert!(rpc_projection(&mut db, &EvmState::default(), 30_000_000, Some(wrong), 2, &big)
            .is_err());
        // a snapshot without the expected activation (empty schedule) is an error, not a pass
        let mut bare = CacheDB::new(EmptyDB::default());
        bare.insert_account_info(
            BRIDGE_EMITTER_TABLE,
            AccountInfo::default()
                .with_code(Bytecode::new_raw(BRIDGE_EMITTER_TABLE_CODE.to_vec().into())),
        );
        for (slot, value) in table().storage() {
            bare.insert_account_storage(BRIDGE_EMITTER_TABLE, slot, value).unwrap();
        }
        bare.insert_account_storage(
            crate::SEAL_REGISTRY,
            U256::from_be_bytes(crate::ASSIGNMENT_ROOT_EPOCH_SLOT.0),
            U256::from(1),
        )
        .unwrap();
        assert!(rpc_projection(&mut bare, &EvmState::default(), 30_000_000, p, 2, &big).is_err());
        // each one-byte width boundary of the projected ordinary cumulative gas decides the same
        // receipt as the executor would at that cumulative gas
        for boundary in [0x80u64, 0x100, 0x1_0000, 0x100_0000, 0x1_0000_0000] {
            let logs = sized(4083, 2, boundary - 1);
            assert!(
                rpc_projection(&mut db, &EvmState::default(), boundary - 1, p, 2, &logs)
                    .unwrap()
                    .is_none(),
                "{boundary}"
            );
            assert!(
                rpc_projection(&mut db, &EvmState::default(), boundary, p, 2, &logs)
                    .unwrap()
                    .is_some(),
                "{boundary}"
            );
        }
    }

    /// The startup check holds the genesis state to the pins: the latched entry alone, nextChangeId
    /// 2, no queued change record, the table digest.
    #[test]
    fn genesis_startup_check() {
        use revm::{
            database::{CacheDB, EmptyDB},
            state::{AccountInfo, Bytecode},
        };
        let pins = BridgeReceiptPins {
            release_digest: B256::repeat_byte(1),
            not_before_uc_time: 0,
            table_digest: table().digest(),
        };
        let resolver = rules::UnicityRules::with_known(rules::builtin_rules());
        let genesis = |entries: &[ScheduleEntry], next: u64, queued: bool| {
            let mut db = CacheDB::new(EmptyDB::default());
            rules::seed_schedule(&mut db, crate::VALIDATOR_REGISTRY, entries);
            let (slot, value) = rules::next_change_id_storage(next);
            db.insert_account_storage(crate::VALIDATOR_REGISTRY, slot, value).unwrap();
            if queued {
                db.insert_account_storage(
                    crate::VALIDATOR_REGISTRY,
                    rules::change_record_slot(2),
                    U256::from(1),
                )
                .unwrap();
            }
            db.insert_account_info(
                BRIDGE_EMITTER_TABLE,
                AccountInfo::default()
                    .with_code(Bytecode::new_raw(BRIDGE_EMITTER_TABLE_CODE.to_vec().into())),
            );
            for (slot, value) in table().storage() {
                db.insert_account_storage(BRIDGE_EMITTER_TABLE, slot, value).unwrap();
            }
            db
        };
        let entry = pins.expected_entry();
        assert_eq!(
            verify_genesis(&mut genesis(&[entry], 2, false), &resolver, &pins).unwrap(),
            table()
        );
        assert!(
            verify_genesis(&mut genesis(&[entry], 1, false), &resolver, &pins).is_err(),
            "counter"
        );
        assert!(
            verify_genesis(&mut genesis(&[entry], 2, true), &resolver, &pins).is_err(),
            "queue"
        );
        assert!(verify_genesis(&mut genesis(&[], 2, false), &resolver, &pins).is_err(), "missing");
        let second = ScheduleEntry { change_id: 2, rule_id: rules::noop_test_rule_id(), ..entry };
        assert!(
            verify_genesis(&mut genesis(&[entry, second], 3, false), &resolver, &pins).is_err(),
            "extra"
        );
        let wrong = BridgeReceiptPins { table_digest: B256::repeat_byte(2), ..pins };
        assert!(
            verify_genesis(&mut genesis(&[entry], 2, false), &resolver, &wrong).is_err(),
            "digest"
        );
        // a pinned future notBeforeUcTime is refused even when the genesis entry agrees with it
        let late = BridgeReceiptPins { not_before_uc_time: 5, ..pins };
        let late_entry = late.expected_entry();
        let err =
            verify_genesis(&mut genesis(&[late_entry], 2, false), &resolver, &late).unwrap_err();
        assert!(err.to_string().contains("notBeforeUcTime"), "{err}");
        // a binary that does not know the rule refuses at startup
        let unaware = rules::UnicityRules::with_known(vec![]);
        assert!(
            verify_genesis(&mut genesis(&[entry], 2, false), &unaware, &pins).is_err(),
            "unknown rule"
        );
    }

    /// The chain-spec startup check: the table account holds no balance or nonce (as Go's
    /// verifier requires), and a genesis that carries the rule is recognised without pins.
    #[test]
    fn chain_spec_genesis_shape() {
        use alloy_genesis::{Genesis, GenesisAccount};
        let pins = BridgeReceiptPins {
            release_digest: B256::repeat_byte(1),
            not_before_uc_time: 0,
            table_digest: table().digest(),
        };
        let spec = |nonce: Option<u64>, balance: U256, with_table: bool, with_entry: bool| {
            let mut g = Genesis::default();
            let mut vr: std::collections::BTreeMap<B256, B256> = Default::default();
            if with_entry {
                for (slot, value) in rules::schedule_storage(&[pins.expected_entry()]) {
                    vr.insert(
                        B256::from(slot.to_be_bytes::<32>()),
                        B256::from(value.to_be_bytes::<32>()),
                    );
                }
                let (slot, value) = rules::next_change_id_storage(2);
                vr.insert(
                    B256::from(slot.to_be_bytes::<32>()),
                    B256::from(value.to_be_bytes::<32>()),
                );
                g.alloc.insert(
                    crate::VALIDATOR_REGISTRY,
                    GenesisAccount::default()
                        .with_code(Some(vec![0u8].into()))
                        .with_storage(Some(vr)),
                );
            }
            if with_table {
                let storage = table()
                    .storage()
                    .into_iter()
                    .map(|(k, v)| {
                        (B256::from(k.to_be_bytes::<32>()), B256::from(v.to_be_bytes::<32>()))
                    })
                    .collect();
                let mut account = GenesisAccount::default()
                    .with_code(Some(BRIDGE_EMITTER_TABLE_CODE.to_vec().into()))
                    .with_storage(Some(storage))
                    .with_balance(balance);
                account.nonce = nonce;
                g.alloc.insert(BRIDGE_EMITTER_TABLE, account);
            }
            reth_chainspec::ChainSpec::from_genesis(g)
        };
        let rules = rules::UnicityRules::with_known(rules::builtin_rules());
        assert!(
            verify_chain_spec_genesis(&spec(None, U256::ZERO, true, true), &rules, &pins).is_ok()
        );
        assert!(
            verify_chain_spec_genesis(&spec(Some(1), U256::ZERO, true, true), &rules, &pins)
                .is_err(),
            "nonce"
        );
        assert!(
            verify_chain_spec_genesis(&spec(None, U256::from(1), true, true), &rules, &pins)
                .is_err(),
            "balance"
        );
        // an unpinned node recognises a rule-bearing genesis by the entry or by the table
        assert!(genesis_bears_rule(&spec(None, U256::ZERO, true, true)));
        assert!(genesis_bears_rule(&spec(None, U256::ZERO, false, true)));
        assert!(genesis_bears_rule(&spec(None, U256::ZERO, true, false)));
        assert!(!genesis_bears_rule(&spec(None, U256::ZERO, false, false)));
    }

    /// The vector bft-core's `bridgereceipts` package checks too.
    #[test]
    fn cross_language_digest_vector() {
        let t = EmitterTable::new(vec![
            (Address::repeat_byte(0xa2), EmitterRole::NativeRecovery),
            (Address::repeat_byte(0xa1), EmitterRole::NativeVault),
            (Address::repeat_byte(0xa3), EmitterRole::Erc20Factory),
        ])
        .unwrap();
        assert_eq!(
            t.digest(),
            b256!("86fe3403a2430cb07d95dfec7a0ed21c4df9dc1140c41382f41813794e825d92")
        );
        assert_eq!(
            bridge_receipt_rule_id(),
            b256!("2d85a60da0b677fda77ca9bb382151be671ebc1cded123ab901e7d64d0670b94")
        );
    }

    #[test]
    fn typed_refusal_downcasts_from_the_boxed_error() {
        let boxed: Box<dyn InvalidTxError> = Box::new(BridgeReceiptLimitExceeded {
            violation: BridgeReceiptViolation::Oversize { length: 4084, limit: 4083 },
            index: 1,
            cumulative_gas_used: 2,
        });
        assert!(BridgeReceiptLimitExceeded::from_invalid_tx(boxed.as_ref()).is_some());
        assert!(!boxed.is_nonce_too_low());
    }
}
