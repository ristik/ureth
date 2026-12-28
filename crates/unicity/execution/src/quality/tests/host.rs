//! Cold governed registry against a real `SealRegistry`, with the B1 fixture as parent.
use super::*;
use crate::{
    hook::{HookEnv, RecordsHook},
    records::RecordImport,
    update::B1Context,
    ExecutionConfig, ExecutionError, ExecutionResult, InputRecordV2, RootOriginV2,
    TechnicalRecordV2, UpdateInput, SEAL_REGISTRY, VALIDATOR_REGISTRY,
};
use alloy_primitives::Address;
use alloy_trie::TrieAccount;
use reth_trie_common::root::{state_root_unhashed, storage_root_unhashed};
use reth_unicity_b1::{entry_slot, fixed_slot, member_slot};
use revm::{
    database::{CacheDB, EmptyDB},
    state::{AccountInfo, Bytecode},
};

mod history;
#[path = "../../../tests/support/provider.rs"]
mod provider;

type State = CacheDB<EmptyDB>;

fn code(db: &mut State, address: Address, raw: Bytes, nonce: u64, balance: U256) {
    let bytecode = Bytecode::new_raw(raw);
    db.insert_account_info(
        address,
        AccountInfo {
            balance,
            nonce,
            code_hash: bytecode.hash_slow(),
            code: Some(bytecode),
            account_id: None,
        },
    );
}

fn trie(db: &State) -> B256 {
    state_root_unhashed(db.cache.accounts.iter().filter_map(|(address, account)| {
        if account.info.is_empty() {
            return None
        }
        let storage_root = storage_root_unhashed(
            account
                .storage
                .iter()
                .filter(|(_, value)| !value.is_zero())
                .map(|(slot, value)| (B256::from(slot.to_be_bytes::<32>()), *value)),
        );
        Some((
            *address,
            TrieAccount {
                nonce: account.info.nonce,
                balance: account.info.balance,
                storage_root,
                code_hash: account.info.code_hash,
            },
        ))
    }))
}

/// Hashes of blocks 0 to `count - 1`, the ancestors a case's parent state has recorded.
fn ancestors(count: u64) -> Vec<B256> {
    (0..count).map(|number| keccak256(format!("ancestor {number}"))).collect()
}

/// A pair whose current record is for `count` members of total weight `total` in root and shard
/// epoch `epoch`.
fn evidence(epoch: u64, digest: B256, count: u64, total: u64, mixed: bool) -> Bytes {
    let mut summary = vec![1];
    for field in [epoch, epoch, 2] {
        summary.extend(field.to_be_bytes());
    }
    summary.extend(digest);
    summary.push(count as u8);
    let samples = (count * 8) as u16;
    summary.extend(samples.to_be_bytes());
    summary.extend(total.to_be_bytes());
    summary.extend([0; 2]);
    for i in 0..count {
        summary.extend(samples.to_be_bytes());
        summary.extend(hex!("0001 0001 0001 0001 08 08 00000000"));
        summary.extend(if mixed && (i < 4 || i == 15) { [0, 0] } else { [8, 8] });
    }
    let mut record = vec![0x88];
    for _ in 0..7 {
        uint(&mut record, u64::MAX);
    }
    bytes(&mut record, &summary);
    frame(&record, &record).into()
}

struct Case {
    db: State,
    input: RootInputV2,
    pair: Bytes,
    b1: B1Context,
    wire: Vec<u8>,
    records: Vec<u8>,
    env: HookEnv,
}

impl Case {
    fn new(name: &str) -> Self {
        let data: Value =
            serde_json::from_str(include_str!("../../../testdata/quality-hook.json")).unwrap();
        let seal: Value =
            serde_json::from_str(include_str!("../../../testdata/quality-seal-registry.json"))
                .unwrap();
        let case = &data["cases"][name];
        let meta = &case["meta"];
        let mixed = name == "mixed";
        let count = match name {
            "mixed" => 16,
            "native" => 5,
            _ => name.parse::<u64>().unwrap_or(4),
        };
        let mut db = testing::genesis_db();
        for (addr, account) in case["accounts"].as_object().unwrap() {
            let address = addr.parse().unwrap();
            let raw = &data["code"][account["code"].as_str().unwrap()];
            code(
                &mut db,
                address,
                raw.as_str().unwrap().parse().unwrap(),
                u64::from_str_radix(
                    account["nonce"].as_str().unwrap().trim_start_matches("0x"),
                    16,
                )
                .unwrap(),
                account["balance"].as_str().unwrap().parse().unwrap(),
            );
            for (k, v) in account["storage"].as_object().unwrap() {
                db.insert_account_storage(
                    address,
                    k.parse().unwrap(),
                    v.as_str().unwrap().parse().unwrap(),
                )
                .unwrap();
            }
        }
        code(
            &mut db,
            SEAL_REGISTRY,
            seal["runtimeBytecode"].as_str().unwrap().parse().unwrap(),
            1,
            U256::ZERO,
        );
        let mut slot = |k, v| db.insert_account_storage(SEAL_REGISTRY, k, v).unwrap();
        slot(U256::from_be_bytes(crate::ASSIGNMENT_EPOCH_SLOT.0), U256::from(1));
        slot(fixed_slot("records.ucTime"), U256::ZERO);
        slot(entry_slot(1, 9), U256::from(count));
        let mut total = 0u64;
        for i in 0..count {
            let key: Bytes = meta[format!("key{i}")].as_str().unwrap().parse().unwrap();
            let weight = meta[format!("weight{i}")].as_u64().unwrap();
            total += weight;
            slot(member_slot(1, i, 5), U256::from_be_slice(&key[..32]));
            slot(member_slot(1, i, 6), U256::from(key[32]) << 248);
            slot(member_slot(1, i, 7), U256::from(weight));
        }
        slot(entry_slot(1, 10), U256::from(total));
        // The parent's block history holds blocks 0 to n - 2.
        let n = meta["height"].as_u64().unwrap();
        for (key, value) in testing::history_words(&ancestors(n - 1)) {
            slot(key, value);
        }
        let digest = meta["digest"].as_str().unwrap().parse().unwrap();
        let pair = evidence(1, digest, count, total, mixed);
        let time = meta["time"].as_u64().unwrap();
        let mut b1 = testing::b1_context();
        b1.execution_chain_id = meta["chain"].as_u64().unwrap();
        b1.hook = RecordsHook {
            custody: VALIDATOR_REGISTRY,
            h_records: 16,
            record_gas: 8_000_000,
            election: VALIDATOR_REGISTRY,
            elect_gas: 96_000_000,
        };
        let technical = TechnicalRecordV2 {
            round: n,
            epoch: 1,
            leader: "evm-node".into(),
            stat_hash: sha256(&pair[2..]),
            fee_hash: B256::repeat_byte(0xf0),
        };
        let quiet = Some(B256::repeat_byte(0x31));
        let records = RecordImport {
            progress: meta["progress"].as_u64().unwrap(),
            uc_time: time,
            target_count: 0,
            target_tip: B256::ZERO,
            entries: vec![],
        }
        .to_bytes();
        let mut input = RootInputV2 {
            version: 2,
            network_id: u64::from(b1.network),
            partition_id: 8,
            shard_id: vec![0x80],
            authorized_round: n,
            certified_epoch: 1,
            authorized_epoch: 1,
            parent_hash: sha256(&n.to_be_bytes()),
            origin: RootOriginV2 {
                network_id: u64::from(b1.network),
                root_round: if name == "native" || name.starts_with("parameters") {
                    40_000
                } else {
                    5000
                },
                root_epoch: 1,
                reference_time: time,
                tree_root: B256::repeat_byte(0xc0),
                input_record_version: 1,
                input_record: InputRecordV2 {
                    round: n - 1,
                    epoch: 1,
                    previous_hash: quiet,
                    state_hash: quiet,
                    timestamp: 1,
                    block_hash: None,
                },
                tr_hash: technical_record_hash(&technical),
                shard_conf_hash: testing::genesis_assignment().conf,
            },
            technical,
            transitions: vec![],
            b1_update_hash: B256::repeat_byte(0xb1),
            root_records_hash: sha256(&records),
        };
        let update =
            testing::update_in(&b1, &input, n - 1, testing::GENESIS_TAIL, testing::Members::Small);
        input.b1_update_hash = update.hash();
        let wire = update.to_bytes();
        let env = HookEnv::at(b1.execution_chain_id, n, time).with_root_epoch(1);
        Self { db, input, pair, b1, wire, records, env }
    }

    // A structural UC witness for a job admitted by the paired node. The
    // signature map is outside ureth's trust boundary.
    fn sealed(&self, proof: Option<Bytes>) -> wire::SealCompanion {
        let o = &self.input.origin;
        let r = &o.input_record;
        let mut uc = hex!("d99859 87 01 d9985a 8a 01").to_vec();
        uint(&mut uc, r.round);
        uint(&mut uc, r.epoch);
        bytes(&mut uc, r.previous_hash.unwrap().as_slice());
        bytes(&mut uc, r.state_hash.unwrap().as_slice());
        uc.push(0xf6);
        uint(&mut uc, r.timestamp);
        uc.extend(hex!("f6 00 f6"));
        bytes(&mut uc, o.tr_hash.as_slice());
        bytes(&mut uc, o.shard_conf_hash.as_slice());
        uc.extend(hex!("d9985b 83 01 4180 80 d9985c 83 01 08 80 d9985d 88 01"));
        for value in [o.network_id, o.root_round, o.root_epoch, o.reference_time] {
            uint(&mut uc, value);
        }
        bytes(&mut uc, B256::ZERO.as_slice());
        bytes(&mut uc, o.tree_root.as_slice());
        uc.push(0xa0);
        let mut tr = Vec::new();
        encode_technical(&mut tr, &self.input.technical);
        wire::SealCompanion {
            quality_proof: proof,
            root_input: self.input.canonical_cbor().unwrap().into(),
            b1_update: self.wire.clone().into(),
            records: self.records.clone().into(),
            pair_binding: Bytes::from_static(&[1]),
            witnesses: vec![uc.into(), tr.into()],
            provenance: "newPayload".into(),
        }
    }

    fn execute(&self, job: &Job, limit: u64) -> Result<(ExecutionResult, State), ExecutionError> {
        let mut db = self.db.clone();
        let update = UpdateInput {
            bytes: &self.wire,
            records: &self.records,
            parent_number: self.input.authorized_round - 1,
        };
        let out = crate::transition_with_hook(
            &self.input,
            update,
            &mut db,
            &Default::default(),
            ExecutionConfig { system_gas_limit: limit, b1: self.b1 },
            Some((&self.env, job)),
        )?;
        Ok((out, db))
    }
}

#[test]
fn published_and_recovery_rosters_are_derived_from_block_state() {
    use super::super::live::{bindingCall, openOutputCall, outputCall};
    use revm::{
        context::TxEnv,
        context_interface::ContextSetters,
        handler::{EvmTr, Handler, MainnetHandler, SystemCallTx},
        primitives::hardfork::SpecId,
        Context, MainBuilder, MainContext,
    };

    fn view(state: &State, to: Address, data: Vec<u8>) -> Bytes {
        let mut evm = Context::mainnet()
            .modify_cfg_chained(|cfg| cfg.set_spec_and_mainnet_gas_params(SpecId::CANCUN))
            .with_db(state.clone())
            .build_mainnet();
        let mut tx = TxEnv::new_system_tx_with_caller(crate::SYSTEM_CALLER, to, data.into());
        tx.gas_limit = 30_000_000;
        evm.ctx_mut().set_tx(tx);
        let result =
            MainnetHandler::<_, revm::context_interface::result::EVMError<_>, _>::default()
                .run_system_call(&mut evm)
                .unwrap();
        assert!(result.is_success(), "{result:?}");
        result.output().cloned().unwrap()
    }
    let mut case = Case::new("published");
    let vr = |data| view(&case.db, VALIDATOR_REGISTRY, data);
    let id = openOutputCall::abi_decode_returns(&vr(openOutputCall {}.abi_encode())).unwrap();
    let primary =
        outputCall::abi_decode_returns(&vr(outputCall { resultId: id }.abi_encode())).unwrap();
    let members: Vec<_> = primary
        .members
        .iter()
        .map(|m| {
            let binding_ref = keccak256((m.rn, m.rk, m.en, m.ek, m.payee).abi_encode());
            let b = bindingCall::abi_decode_returns(&vr(
                bindingCall { bindingRef: binding_ref }.abi_encode()
            ))
            .unwrap();
            (b.rootKey, m.weight)
        })
        .collect();
    let read =
        |case: &Case| live_assignment(&case.input, |addr, data| Ok(view(&case.db, addr, data)));
    let old = read(&case).unwrap();
    assert!(old.caught_up);
    // Primary, including the newcomer, is installed before Boundary.
    case.input.origin.root_epoch = 2;
    case.input.technical.epoch = 2;
    let mut slot = |k, v| case.db.insert_account_storage(SEAL_REGISTRY, k, v).unwrap();
    slot(entry_slot(2, 0), U256::from(1));
    slot(entry_slot(2, 9), U256::from(members.len()));
    let mut total = 0u64;
    for (i, (key, weight)) in members.iter().rev().enumerate() {
        total += weight;
        slot(member_slot(2, i as u64, 5), U256::from_be_slice(&key[..32]));
        slot(member_slot(2, i as u64, 6), U256::from(key[32]) << 248);
        slot(member_slot(2, i as u64, 7), U256::from(*weight));
    }
    slot(entry_slot(2, 10), U256::from(total));
    let new = read(&case).unwrap();
    assert!(!new.caught_up);
    assert_ne!(new.installed.digest(), old.acknowledged);
    assert_eq!(new.acknowledged, old.acknowledged);
    // A folded return installs the same keys in a fresh B1 epoch. There is
    // no history parameter, including for a freshly restored node.
    case.input.origin.root_epoch = 3;
    case.input.technical.epoch = 3;
    assert!(read(&case).is_err());
    let mut copy = |from, to| {
        let value = case.db.cache.accounts[&SEAL_REGISTRY].storage[&from];
        case.db.insert_account_storage(SEAL_REGISTRY, to, value).unwrap();
    };
    for field in [0, 9, 10] {
        copy(entry_slot(1, field), entry_slot(3, field));
    }
    for i in 0..4 {
        for field in [5, 6, 7] {
            copy(member_slot(1, i, field), member_slot(3, i, field));
        }
    }
    let recovery = read(&case).unwrap();
    assert!(!recovery.caught_up);
    assert_eq!(recovery.installed.digest(), old.acknowledged);
    for field in [5, 7] {
        let mut wrong = case.db.clone();
        wrong.insert_account_storage(SEAL_REGISTRY, member_slot(3, 0, field), U256::ZERO).unwrap();
        assert!(live_assignment(&case.input, |a, d| Ok(view(&wrong, a, d))).is_err());
    }
}

#[test]
fn complete_governed_block_and_cold_replay_match() {
    complete_block("mixed", true);
}

fn complete_block(name: &str, service: bool) {
    use crate::{
        block::BlockProfile,
        block_executor::{
            build_complete, replay_complete, BoundExecutionInput, CompletedParent,
            LocalParentAccounting, UnicityEvmConfig,
        },
        derive_beacon_root, derive_prev_randao,
        evm_factory::unicity_eth_config,
        update::B1Job,
    };
    use alloy_consensus::{SignableTransaction, TxLegacy};
    use reth_ethereum_primitives::{Transaction, TransactionSigned};
    use reth_primitives_traits::{
        crypto::secp256k1::sign_message, SealedHeader, SignedTransaction,
    };
    use std::sync::Arc;
    let mut case = Case::new(name);
    let mut provider = provider::FixtureProvider::from_cache(&case.db);
    let mut genesis: alloy_genesis::Genesis =
        serde_json::from_str(include_str!("../../../testdata/signed-beacon-genesis.json")).unwrap();
    genesis.config.chain_id = case.b1.execution_chain_id;
    let chain = Arc::new(reth_chainspec::ChainSpec::from_genesis(genesis));
    let profile = BlockProfile {
        system_gas: 256_000_000,
        max_gas: 286_000_000,
        base_fee_floor: 7,
        elasticity: 2,
        change_denominator: 8,
    };
    let mut header = chain.genesis_header().clone();
    let n = case.input.authorized_round;
    header.number = n - 1;
    header.state_root = provider.root();
    header.base_fee_per_gas = Some(7);
    header.timestamp = case.input.origin.reference_time - 1;
    header.gas_limit = profile.max_gas;
    let parent = SealedHeader::seal_slow(header);
    provider.set_block_hash(n - 1, parent.hash());
    case.input.parent_hash = parent.hash();
    case.recertify(case.pair.to_vec());
    let completed = CompletedParent::from_local_storage(
        LocalParentAccounting {
            block_hash: parent.hash(),
            profile,
            header_gas: 0,
            ordinary_gas: 0,
            system_gas: 0,
            base_fee: 7,
        },
        &parent,
        profile,
    )
    .unwrap();
    let collector = Address::repeat_byte(0x77);
    let config = |quality| {
        let b1 = B1Job {
            context: case.b1,
            update: case.wire.clone().into(),
            records: case.records.clone().into(),
        };
        let bound = BoundExecutionInput::from_completed_parent(
            Arc::new(case.input.clone()),
            b1,
            profile,
            &parent,
            completed,
            collector,
        )
        .unwrap()
        .with_quality(Some(quality));
        UnicityEvmConfig::new(unicity_eth_config(chain.clone(), &case.b1), Arc::new(bound))
    };
    let attrs = reth_evm::NextBlockEnvAttributes {
        timestamp: case.input.origin.reference_time,
        suggested_fee_recipient: collector,
        prev_randao: derive_prev_randao(case.input.origin.root_round, n),
        gas_limit: profile.max_gas,
        parent_beacon_block_root: Some(derive_beacon_root(case.input.origin.root_round, n)),
        withdrawals: Some(Default::default()),
        extra_data: case.input.input_commitment().unwrap().to_vec().into(),
        slot_number: None,
    };
    let job = Job::build(&case.input, case.pair.clone()).unwrap();
    let mut state = revm::database::State::builder()
        .with_database(provider.clone())
        .with_bundle_update()
        .build();
    // A public caller cannot prepare another gate or request the private reader.
    let origin = case.input.origin_identity().unwrap();
    let mut read = keccak256(b"readValidatorQuality(bytes32,bytes32)")[..4].to_vec();
    read.extend(origin);
    read.extend(Pair::decode(&case.pair).unwrap().current.digest);
    let transactions = [qualityGateCall { origin }.abi_encode(), read]
        .into_iter()
        .enumerate()
        .map(|(nonce, data)| {
            let tx = Transaction::Legacy(TxLegacy {
                chain_id: Some(case.b1.execution_chain_id),
                nonce: nonce as u64,
                gas_price: 10_000_000_000,
                gas_limit: 1_000_000,
                to: alloy_primitives::TxKind::Call(VALIDATOR_REGISTRY),
                value: U256::ZERO,
                input: data.into(),
            });
            let signature = sign_message(B256::with_last_byte(1), tx.signature_hash()).unwrap();
            TransactionSigned::new_unhashed(tx, signature).try_into_recovered().unwrap()
        })
        .collect();
    let built = build_complete(
        &config(job.clone()),
        &parent,
        attrs,
        &mut state,
        provider.clone(),
        transactions,
    )
    .unwrap();
    assert_eq!(built.outcome.execution_result.receipts.len(), 2);
    assert!(built.outcome.execution_result.receipts.iter().all(|receipt| !receipt.success));
    let mut after = provider.clone();
    after.apply_bundle(&state.bundle_state);
    assert_eq!(after.root(), built.outcome.block.header().state_root);
    let replay = |proof| {
        let encoded = serde_json::to_vec(&case.sealed(proof)).unwrap();
        let sealed = Job::sealed(&case.input, &serde_json::from_slice(&encoded).unwrap()).unwrap();
        replay_complete(&config(sealed), provider.clone(), &provider, &built.outcome.block)
    };
    assert_eq!(
        built.parent.for_local_storage(),
        replay(job.reply().unwrap()).unwrap().parent.for_local_storage()
    );
    assert_eq!(job.reply().unwrap().is_some(), service);
    assert!(replay((!service).then(|| case.pair.clone())).is_err());
}

#[test]
fn cold_registry() {
    for name in ["4", "7", "13", "16", "mixed"] {
        let mut case = Case::new(name);
        assert_eq!(case.b1.required_system_gas().unwrap(), 250_952_168);
        assert_eq!(case.b1.required_governed_system_gas().unwrap(), 251_252_168);
        // Keep 1.5x headroom for the complete election, including nested call reserves.
        case.b1.hook.elect_gas = case.b1.hook.elect_gas * 2 / 3;
        let job = Job::build(&case.input, case.pair.clone()).unwrap();
        let (out, db) = case.execute(&job, 200_000_000).unwrap();
        println!("{name} {out:?} root={}", trie(&db));
        let hook = out.governed_hook.unwrap();
        assert_eq!(hook.elected, Some(2));
        assert_eq!(job.reply().unwrap(), Some(case.pair.clone()));
        let sealed = case.sealed(job.reply().unwrap());
        let replay = Job::sealed(&case.input, &sealed).unwrap();
        let (again, after) = case.execute(&replay, 200_000_000).unwrap();
        assert_eq!(out, again);
        assert_eq!(trie(&db), trie(&after));
    }
}

impl Case {
    fn recertify(&mut self, raw: Vec<u8>) {
        self.pair = raw.into();
        self.input.technical.stat_hash = sha256(&self.pair[2..]);
        self.input.origin.tr_hash = technical_record_hash(&self.input.technical);
        let update = testing::update_in(
            &self.b1,
            &self.input,
            self.input.authorized_round - 1,
            testing::GENESIS_TAIL,
            testing::Members::Small,
        );
        self.input.b1_update_hash = update.hash();
        self.wire = update.to_bytes();
    }

    fn set_import(&mut self, records: RecordImport) {
        self.records = records.to_bytes();
        self.input.root_records_hash = sha256(&self.records);
    }
}

#[test]
fn hold_and_no_change_require_the_exact_proof() {
    for hold in [false, true] {
        let mut case = Case::new("idle");
        if hold {
            let mut raw = case.pair.to_vec();
            for row in raw.rchunks_exact_mut(18).take(4) {
                row[16..].fill(0);
            }
            case.recertify(raw);
        }
        let job = Job::build(&case.input, case.pair.clone()).unwrap();
        let (out, after) = case.execute(&job, 200_000_000).unwrap();
        let hook = out.governed_hook.unwrap();
        assert_eq!((hook.path, hook.elected), (Some(2), Some(3)));
        assert_eq!(job.reply().unwrap(), Some(case.pair.clone()));
        let sealed = Job::sealed(&case.input, &case.sealed(job.reply().unwrap())).unwrap();
        let (replay, db) = case.execute(&sealed, 200_000_000).unwrap();
        assert_eq!(out, replay);
        assert_eq!(trie(&after), trie(&db));
        let omitted = Job::sealed(&case.input, &case.sealed(None)).unwrap();
        assert!(case.execute(&omitted, 200_000_000).is_err());
    }
}

/// Nobody is healthy, because all four miss two root turns. The election pauses unless the root
/// names members that suffice.
#[test]
fn counted_members_let_the_election_go_on() {
    for (counted, elected) in [(0u16, 3), (0b1110, 2)] {
        let mut case = Case::new("4");
        let mut raw = case.pair.to_vec();
        for row in raw.rchunks_exact_mut(18).take(4) {
            row[11] = 6;
            row[15] = 1;
        }
        let rows = raw.len() - 4 * 18;
        raw[rows - 2..rows].copy_from_slice(&counted.to_be_bytes());
        case.recertify(raw);
        let job = Job::build(&case.input, case.pair.clone()).unwrap();
        let (out, after) = case.execute(&job, 200_000_000).unwrap();
        let hook = out.governed_hook.unwrap();
        assert_eq!((hook.path, hook.elected), (Some(2), Some(elected)));
        let sealed = Job::sealed(&case.input, &case.sealed(job.reply().unwrap())).unwrap();
        let (replay, db) = case.execute(&sealed, 200_000_000).unwrap();
        assert_eq!(out, replay);
        assert_eq!(trie(&after), trie(&db));
    }
}

#[test]
fn refused_evidence_and_unfinished_jobs_cannot_be_served() {
    let mut case = Case::new("4");
    let built = Job::build(&case.input, case.pair.clone()).unwrap();
    let mut other = case.input.clone();
    other.parent_hash = B256::repeat_byte(0x11);
    assert!(matches!(built.verify(&other), Err(Error::Certificate(Reason::Mismatch))));
    let no_proof = case.sealed(None);
    let sealed = Job::sealed(&case.input, &no_proof).unwrap();
    assert!(matches!(
        case.execute(&sealed, 200_000_000),
        Err(ExecutionError::Hook(crate::hook::HookError::Quality(Error::Proof(Reason::Missing))))
    ));
    let mut invalid = no_proof.clone();
    invalid.witnesses.clear();
    assert!(Job::sealed(&case.input, &invalid).is_err());
    for i in [0, 1] {
        let mut wrong = no_proof.clone();
        let mut raw = wrong.witnesses[i].to_vec();
        let start = raw
            .windows(32)
            .position(|w| {
                w == case.input.technical.stat_hash.as_slice() ||
                    w == case.input.origin.tr_hash.as_slice()
            })
            .unwrap();
        raw[start] ^= 1;
        wrong.witnesses[i] = raw.into();
        assert!(Job::sealed(&case.input, &wrong).is_err());
    }
    let mut raw = case.pair.to_vec();
    raw[6] ^= 1;
    assert!(matches!(Job::build(&case.input, raw.into()), Err(Error::StatHash)));
    let job = Job::build(&case.input, case.pair.clone()).unwrap();
    assert!(case.execute(&job, 8_000_000).is_err());
    assert!(job.reply().is_err());
    // Changing even a certified current digest cannot change the installed assignment.
    let mut raw = case.pair.to_vec();
    let digest = Pair::decode(&raw).unwrap().current.digest;
    let pos = raw.windows(32).rposition(|w| w == digest.as_slice()).unwrap();
    raw[pos] ^= 1;
    case.recertify(raw);
    let job = Job::build(&case.input, case.pair.clone()).unwrap();
    assert!(case.execute(&job, 200_000_000).is_err());
    assert!(job.reply().is_err());
}

#[test]
fn failed_module_without_a_bindable_native_change_retries_service() {
    // Removing both seats would cross the minimum. At the next due gate
    // Service must consume its proof and reserve the exclusion alone.
    complete_block("native", true);
    let case = Case::new("native");
    let build = Job::build(&case.input, case.pair.clone()).unwrap();
    let (out, after) = case.execute(&build, 256_000_000).unwrap();
    let hook = out.governed_hook.unwrap();
    assert_eq!((hook.path, hook.elected), (Some(2), Some(2)));
    assert!(hook.reader_gas > 0);
    assert_eq!(build.reply().unwrap(), Some(case.pair.clone()));
    let sealed = Job::sealed(&case.input, &case.sealed(Some(case.pair.clone()))).unwrap();
    let (again, db) = case.execute(&sealed, 256_000_000).unwrap();
    assert_eq!(out, again);
    assert_eq!(trie(&after), trie(&db));
    let missing = Job::sealed(&case.input, &case.sealed(None)).unwrap();
    assert!(matches!(
        case.execute(&missing, 256_000_000),
        Err(ExecutionError::Hook(crate::hook::HookError::Quality(Error::Proof(Reason::Missing))))
    ));
}

/// The registry makes the result for a scheduled timing record when no ordinary election is due,
/// with a healthy module and with a faulted one.
#[test]
fn timing_result_without_an_ordinary_election() {
    for name in ["parameters", "parameters-faulted"] {
        let case = Case::new(name);
        let job = Job::build(&case.input, case.pair.clone()).unwrap();
        let (out, after) = case.execute(&job, 256_000_000).unwrap();
        let hook = out.governed_hook.unwrap();
        assert_eq!((hook.path, hook.elected, hook.reader_gas), (Some(1), Some(2), 0), "{name}");
        assert_eq!(job.reply().unwrap(), None);
        let sealed = Job::sealed(&case.input, &case.sealed(None)).unwrap();
        let (again, db) = case.execute(&sealed, 256_000_000).unwrap();
        assert_eq!(out, again);
        assert_eq!(trie(&after), trie(&db));
    }
}

/// The registry's test over all paths (`ParameterResult.t.sol` in unicity-pos-contracts) reads the
/// same file and pins the same digest.
#[test]
fn admitted_outcomes_are_the_shared_table() {
    let raw = include_str!("../../../testdata/quality-outcomes.json");
    assert_eq!(
        sha256(raw.as_bytes()),
        B256::new(hex!("74c83a31c252c7d2c48707380809dc48cb6e262b07899b2798ed951055e1dd41"))
    );
    let table: Value = serde_json::from_str(raw).unwrap();
    let has = |list: &Value, n: u8| list.as_array().unwrap().contains(&n.into());
    let rows = table["admitted"].as_array().unwrap();
    assert_eq!(rows.len(), 5);
    for path in 0..=6u8 {
        for outcome in 0..=4u8 {
            let admitted = rows.get(usize::from(path)).is_some_and(|row| has(row, outcome));
            assert_eq!(
                check_outcome(path, Completion::Outcome(outcome)).is_ok(),
                admitted,
                "path {path}, outcome {outcome}"
            );
        }
        assert_eq!(
            check_outcome(path, Completion::ContainedFault).is_ok(),
            has(&table["containedFault"], path)
        );
    }
}

#[test]
fn non_service_replay_omits_proof_and_uses_the_same_state() {
    let mut case = Case::new("4");
    for pending in [false, true] {
        let entries = if pending {
            vec![testing::record_entry(0, B256::ZERO, 1, 1, 1, B256::repeat_byte(1).to_vec())]
        } else {
            vec![]
        };
        case.set_import(RecordImport {
            progress: if pending { 2600 } else { 1 },
            uc_time: 4800,
            target_count: entries.len() as u64,
            target_tip: entries.last().map_or(B256::ZERO, |e| e.record_id),
            entries,
        });
        let job = Job::build(&case.input, case.pair.clone()).unwrap();
        let (out, after) = case.execute(&job, 200_000_000).unwrap();
        let hook = out.governed_hook.unwrap();
        assert_eq!(hook.reader_gas, 0);
        assert_eq!(hook.applied, u64::from(pending));
        assert_eq!(job.reply().unwrap(), None);
        let replay = Job::sealed(&case.input, &case.sealed(None)).unwrap();
        let (again, db) = case.execute(&replay, 200_000_000).unwrap();
        assert_eq!(out, again);
        assert_eq!(trie(&after), trie(&db));
        let extra = Job::sealed(&case.input, &case.sealed(Some(case.pair.clone()))).unwrap();
        assert!(matches!(
            case.execute(&extra, 200_000_000),
            Err(ExecutionError::Hook(crate::hook::HookError::Quality(Error::Proof(Reason::Extra))))
        ));
    }
}

#[test]
#[ignore = "binary search the exact forwarding and system limits"]
fn cold_limits() {
    fn minimum(mut works: impl FnMut(u64) -> bool) -> u64 {
        let (mut lo, mut hi) = (0, 80_000_000);
        assert!(works(hi));
        while hi - lo > 1 {
            let mid = (lo + hi) / 2;
            if works(mid) {
                hi = mid
            } else {
                lo = mid
            }
        }
        assert!(!works(hi - 1));
        hi
    }
    for name in ["4", "7", "13", "16", "mixed"] {
        let mut case = Case::new(name);
        let job = Job::sealed(&case.input, &case.sealed(Some(case.pair.clone()))).unwrap();
        let (out, after) = case.execute(&job, 200_000_000).unwrap();
        let root = trie(&after);
        let elect = minimum(|gas| {
            case.b1.hook.elect_gas = gas;
            case.execute(&job, 200_000_000)
                .is_ok_and(|(result, db)| result == out && trie(&db) == root)
        });
        case.b1.hook.elect_gas = 80_000_000;
        let system = minimum(|gas| {
            case.execute(&job, gas).is_ok_and(|(result, db)| result == out && trie(&db) == root)
        });
        println!(
            "cold {name} elect={elect} system={system} total={} hook={:?} root={root}",
            out.total_gas_spent, out.governed_hook
        );
    }
}

/// Cross-check the paired Go codec (bft-core evm/engineapi/testdata/
/// h3-assignment-signer-subsets.json). Its root predates the final two
/// commitment fields. Neither extension changes the signed UC or TR.
#[test]
fn signed_go_witnesses_bind_the_same_projection() {
    let legacy_root = hex!(
        "8b02030841800b000158202562dcc0ee14c3c1e006c87d6a1f3f82a6ac03160224a897718b8ced91bbc5"
        "5788030c021a6553f10058203d50753bc51291125e24e0f6738b1540054a23506e47e2a022dfd07ff565"
        "27ee860000f6f600f65820082b976363cd464d1a71a908b30b7b8f557b9f9eb32986203cce490c2bc81d"
        "af582079684045b5123be05862363d247ae2bc49c3da7676884a14d3595993c1f2210c850b01666c6561"
        "6465725820a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a15820a2a2a2"
        "a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2815901948d781e554e49434954"
        "595f48414e444f46465f45564d5f5452414e534954494f4e030102000158207ec685f0f70a1eb098491c"
        "ffaa8051f68fb2b210a662740236e8f198c2c97699582079684045b5123be05862363d247ae2bc49c3da"
        "7676884a14d3595993c1f2210c0058200000000000000000000000000000000000000000000000000000"
        "000000000000582001010101010101010101010101010101010101010101010101010101010101015820"
        "42fafa1057dcf9a1b13768c229e4715941d534833d175c149794f7b8dcfcdb1e58c18873554e49434954"
        "595f48414e444f46465f41434b0258200202020202020202020202020202020202020202020202020202"
        "0202020202025820080dad5e824e5a3c4541cfd55897b148c4cd87ff2ce1d5338cd7359c185e5d4e5820"
        "2562dcc0ee14c3c1e006c87d6a1f3f82a6ac03160224a897718b8ced91bbc55758202562dcc0ee14c3c1"
        "e006c87d6a1f3f82a6ac03160224a897718b8ced91bbc5575820bbb6c4d11294f76d11bb39a3e01b0c63"
        "e6aaceea18ae06b96015649aec8976790b"
    );
    let technical = hex!(
        "850b01666c65616465725820a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1"
        "a1a15820a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2"
    );
    let first = hex!(
        "d998598701d9985a8a010000f6f6f600f600f65820082b976363cd464d1a71a908b30b7b8f557b9f9eb3"
        "2986203cce490c2bc81daf582079684045b5123be05862363d247ae2bc49c3da7676884a14d3595993c1"
        "f2210cd9985b8301418080d9985c83010880d9985d8801030c021a6553f1005820b0b0b0b0b0b0b0b0b0"
        "b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b058203d50753bc51291125e24e0f6738b154005"
        "4a23506e47e2a022dfd07ff56527eea3783531365569753248416d3577374a574d6656677a4574397068"
        "375867554c51734e543161616878385969456d387a4c737a6661586b735841b89304f3a68dcdf5eba185"
        "ddbe32316a474c0c6e965b93011b5e8d202435f39f6f66d8bc6137da64c1630c67159453525c33102d31"
        "12114db908aeddf445cbb501783531365569753248416d4637345a787869765552484461314875634467"
        "414e6954637977563270416641684a667353487235795079755841997e77342cf85795f24b50347fd5b3"
        "db12f68fcb85766bbb90883db2156aacef03faef54d49b62cb84af41f912ca10c771e02025b9f19c6516"
        "3a28abac8f177101783531365569753248416d5245707a557347565476645764434d5544667134504a77"
        "4651436950386a43424a43754737667a62453477775841ea60964391f3f51adcc1c149e0968d11c39cc0"
        "610bd69c35a40e1730dc15a1724619375115eaaa684dc0c5a03d08c8be31d9ee09ac10742094bc39c1a5"
        "2a9aa601"
    );
    let second = hex!(
        "d998598701d9985a8a010000f6f6f600f600f65820082b976363cd464d1a71a908b30b7b8f557b9f9eb3"
        "2986203cce490c2bc81daf582079684045b5123be05862363d247ae2bc49c3da7676884a14d3595993c1"
        "f2210cd9985b8301418080d9985c83010880d9985d8801030c021a6553f1005820b0b0b0b0b0b0b0b0b0"
        "b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b058203d50753bc51291125e24e0f6738b154005"
        "4a23506e47e2a022dfd07ff56527eea3783531365569753248416d3577374a574d6656677a4574397068"
        "375867554c51734e543161616878385969456d387a4c737a6661586b735841b89304f3a68dcdf5eba185"
        "ddbe32316a474c0c6e965b93011b5e8d202435f39f6f66d8bc6137da64c1630c67159453525c33102d31"
        "12114db908aeddf445cbb501783531365569753248416d45316769726778453459386835383566434473"
        "434161766e48345374584738637a6b4c695748616669656746584126d56905f4ea9240888373e3934a0d"
        "6906c33971e243ce743246f6e02c5754d634194ba881334c4acc568e4588574235bdd6ff0c9606d7e139"
        "8e7d637fc44c4601783531365569753248416d5245707a557347565476645764434d5544667134504a77"
        "4651436950386a43424a43754737667a62453477775841ea60964391f3f51adcc1c149e0968d11c39cc0"
        "610bd69c35a40e1730dc15a1724619375115eaaa684dc0c5a03d08c8be31d9ee09ac10742094bc39c1a5"
        "2a9aa601"
    );
    let mut raw = legacy_root.to_vec();
    assert_eq!(raw[0], 0x8b);
    raw[0] = 0x8d;
    for _ in 0..2 {
        bytes(&mut raw, sha256(&[1]).as_slice());
    }
    let root = RootInputV2::from_canonical_cbor(&raw).unwrap();
    for uc in [first.to_vec(), second.to_vec()] {
        let mut input = wire::SealCompanion {
            root_input: raw.clone().into(),
            b1_update: Bytes::from_static(&[1]),
            records: Bytes::from_static(&[1]),
            pair_binding: Bytes::from_static(&[1]),
            quality_proof: None,
            witnesses: vec![uc.into(), technical.to_vec().into()],
            provenance: "newPayload".into(),
        };
        Job::sealed(&root, &input).unwrap();
        input.witnesses.swap(0, 1);
        assert!(Job::sealed(&root, &input).is_err());
    }
}
