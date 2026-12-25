//! Generates the paired execution inputs for the checkpoint integration test.
//!
//! Reads one JSON request per line and answers one JSON line. The root inputs, updates, record
//! imports and pair bindings are the ones an honest pair derives in the vector world of
//! `reth_unicity_execution::testing`. There are no certificates: nothing here is signed by a root.

use alloy_consensus::{transaction::SignableTransaction, TxLegacy};
use alloy_eips::eip2718::Encodable2718;
use alloy_primitives::{hex, Address, Bytes, TxKind, B256, U256};
use alloy_rpc_types_engine::PayloadAttributes;
use jsonrpsee::{
    core::{client::ClientT, params::ArrayParams, ClientError},
    ws_client::WsClientBuilder,
};
use reth_ethereum_primitives::{Transaction, TransactionSigned};
use reth_primitives_traits::crypto::secp256k1::sign_message;
use reth_unicity_execution::{
    derive_beacon_root, derive_prev_randao, derive_timestamp,
    pairing::{attributes_digest, transitions_hash, PairBinding, PairSubject},
    records::RecordImport,
    technical_record_hash,
    testing::{self, Assignment, Tail},
    wire::{SealBuildInput, SealCompanion},
    InputRecordV2, RootInputV2, RootOriginV2, TechnicalRecordV2,
};
use reth_unicity_payload::UnicityPayloadAttributes;
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::{
    io::{BufRead, Write},
    time::Duration,
};

/// Root progress and UC time of the `poa-elect` fixture (`testdata/vr-hook.json`), less one.
const PROGRESS: u64 = 3_100;
const UC_TIME: u64 = 1_700_003_601;

#[derive(Deserialize)]
#[serde(tag = "op", rename_all = "camelCase")]
enum Request {
    /// The pins of the world.
    World,
    /// Call the test node over `WebSocket`.
    WsRpc { url: String, method: String, params: Vec<serde_json::Value> },
    /// The build request for the child of `parent`.
    #[serde(rename_all = "camelCase")]
    Next {
        round: u64,
        #[serde(default)]
        attempt: u8,
        root_epoch: u64,
        parent_hash: B256,
        parent_number: u64,
        parent_timestamp: u64,
        genesis_hash: B256,
        collector: Address,
        max_gas: u64,
        state: State,
    },
    /// Reconstruct the build request of a certified block from its retained input and pair.
    #[serde(rename_all = "camelCase")]
    RecoverBuild {
        companion: SealCompanion,
        attributes: UnicityPayloadAttributes,
        quality_pair: Bytes,
    },
    /// Inspect the exact committed inputs of a governed integration-test block.
    Inspect { input: SealBuildInput },
    /// The binding a pair presents for an existing block: the retained one, naming the block.
    #[serde(rename_all = "camelCase")]
    Bind { companion: SealCompanion, block_hash: B256 },
    /// A companion that names the block but holds another record import: everything in it agrees
    /// with itself, only the block's header contradicts it.
    #[serde(rename_all = "camelCase")]
    Forge { companion: SealCompanion },
    #[serde(rename_all = "camelCase")]
    Tx { nonce: u64, to: Option<Address>, value: U256, data: Bytes, gas: u64, gas_price: u64 },
}

/// The registry's epoch tail and assignment, carried by the caller between blocks.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct State {
    tail_epoch: u64,
    tail_start: u64,
    assigned_epoch: u64,
    assigned_shard: u64,
    conf: B256,
}

fn state_json(tail: Tail, a: Assignment) -> serde_json::Value {
    serde_json::json!({"tailEpoch": tail.epoch, "tailStart": tail.start,
        "assignedEpoch": a.root_epoch, "assignedShard": a.shard_epoch, "conf": a.conf})
}

fn answer(request: Request) -> serde_json::Value {
    let world = testing::world();
    match request {
        Request::World => {
            let context = testing::b1_context();
            serde_json::json!({
                "network": world.network, "chainId": world.execution_chain_id,
                "rootGenesisId": world.root_genesis_id, "profileHash": world.profile_hash,
                "genesisCommitment": context.genesis_commitment,
                "maxEpochs": world.max_epochs_per_update, "systemGas": world.system_gas,
                "state": state_json(testing::GENESIS_TAIL, testing::genesis_assignment()),
            })
        }
        Request::Next {
            round,
            attempt,
            root_epoch,
            parent_hash,
            parent_number,
            parent_timestamp,
            genesis_hash,
            collector,
            max_gas,
            state,
        } => {
            let tail = Tail { epoch: state.tail_epoch, start: state.tail_start };
            let mut assigned = Assignment {
                root_epoch: state.assigned_epoch,
                shard_epoch: state.assigned_shard,
                conf: state.conf,
            };
            let technical = TechnicalRecordV2 {
                round,
                epoch: assigned.shard_epoch,
                leader: "evm-node".into(),
                stat_hash: B256::repeat_byte(0xe0),
                fee_hash: B256::repeat_byte(0xf0),
            };
            let mut root = RootInputV2 {
                version: 2,
                network_id: u64::from(world.network),
                partition_id: 8,
                shard_id: vec![],
                authorized_round: round,
                certified_epoch: assigned.shard_epoch,
                authorized_epoch: assigned.shard_epoch,
                parent_hash,
                origin: RootOriginV2 {
                    network_id: u64::from(world.network),
                    root_round: round,
                    root_epoch,
                    reference_time: UC_TIME + round,
                    // Give a retried synthetic build its own commitment and payload ID.
                    tree_root: B256::repeat_byte(0xc0u8.saturating_add(attempt)),
                    input_record_version: 1,
                    input_record: InputRecordV2 {
                        round: round.saturating_sub(1),
                        epoch: assigned.shard_epoch,
                        previous_hash: (round > 1).then(|| B256::repeat_byte(0x31)),
                        state_hash: (round > 1).then(|| B256::repeat_byte(0x31)),
                        timestamp: u64::from(round > 1),
                        block_hash: None,
                    },
                    tr_hash: technical_record_hash(&technical),
                    shard_conf_hash: assigned.conf,
                },
                technical,
                transitions: vec![],
                // placeholders: an origin identity exists only for non-zero commitments
                b1_update_hash: B256::repeat_byte(0xb1),
                root_records_hash: B256::repeat_byte(0xb2),
            };
            if root_epoch != assigned.root_epoch {
                assigned = testing::rotate(&mut root, assigned);
            }
            // An empty record import that still moves the root's progress and time, as a live root
            // does. From block 1 on it is past the point where the fixture's first election is due.
            let records: Bytes = RecordImport {
                progress: PROGRESS + round,
                uc_time: UC_TIME + round,
                target_count: 0,
                target_tip: B256::ZERO,
                entries: vec![],
            }
            .to_bytes()
            .into();
            let update = testing::seal_with_import(&mut root, parent_number, tail, &records);
            let tail = if root_epoch > tail.epoch {
                Tail { epoch: root_epoch, start: round }
            } else {
                tail
            };
            let attributes = UnicityPayloadAttributes {
                inner: PayloadAttributes {
                    timestamp: derive_timestamp(root.origin.reference_time, parent_timestamp)
                        .unwrap(),
                    prev_randao: derive_prev_randao(round, round),
                    suggested_fee_recipient: collector,
                    withdrawals: Some(vec![]),
                    parent_beacon_block_root: Some(derive_beacon_root(round, round)),
                    slot_number: None,
                    target_gas_limit: Some(max_gas),
                },
                commitment: root.input_commitment().unwrap(),
                without_transactions: false,
            };
            let binding = PairBinding {
                network_id: root.network_id,
                root_genesis_id: world.root_genesis_id,
                execution_genesis_hash: genesis_hash,
                parent_hash,
                parent_number,
                origin_root_epoch: root.origin.root_epoch,
                origin_root_round: root.origin.root_round,
                configuration_id: root.origin.shard_conf_hash,
                // 0x42 is the commit that `testing::rotate` acknowledges.
                activation_id: B256::repeat_byte(if root.transitions.is_empty() {
                    0xac
                } else {
                    0x42
                }),
                root_input_hash: root.input_commitment().unwrap(),
                transitions_hash: transitions_hash(&root.transitions),
                subject: PairSubject::Build {
                    attributes_digest: attributes_digest(
                        attributes.inner.timestamp,
                        attributes.inner.prev_randao,
                        attributes.inner.suggested_fee_recipient,
                        attributes.inner.parent_beacon_block_root.unwrap(),
                    ),
                },
            };
            let input = SealBuildInput {
                quality_pair: None,
                root_input: root.canonical_cbor().unwrap().into(),
                transitions: root.transitions.iter().cloned().map(Into::into).collect(),
                b1_update: update,
                records,
                pair_binding: binding.canonical_cbor().into(),
            };
            serde_json::json!({"attributes": attributes, "input": input,
                "state": state_json(tail, assigned)})
        }
        Request::RecoverBuild { companion, attributes, quality_pair } => {
            let root = RootInputV2::from_canonical_cbor(&companion.root_input).unwrap();
            assert_eq!(root.input_commitment().unwrap(), attributes.commitment);
            let pair = reth_unicity_execution::quality::Pair::decode(&quality_pair).unwrap();
            assert_eq!(pair.stat_hash(), root.technical.stat_hash);
            let mut binding = PairBinding::from_canonical_cbor(&companion.pair_binding).unwrap();
            binding.subject = PairSubject::Build {
                attributes_digest: attributes_digest(
                    attributes.inner.timestamp,
                    attributes.inner.prev_randao,
                    attributes.inner.suggested_fee_recipient,
                    attributes.inner.parent_beacon_block_root.unwrap(),
                ),
            };
            let input = SealBuildInput {
                root_input: companion.root_input,
                transitions: root.transitions.into_iter().map(Into::into).collect(),
                b1_update: companion.b1_update,
                records: companion.records,
                pair_binding: binding.canonical_cbor().into(),
                quality_pair: Some(quality_pair),
            };
            serde_json::json!({"input": input})
        }
        Request::Inspect { input } => {
            use reth_unicity_b1::cbor::one;
            use reth_unicity_execution::{quality::Pair, records::admit_import};

            let root = input.decode_root_input().unwrap();
            let records =
                admit_import(&input.records, root.root_records_hash, u64::MAX).unwrap().import;
            let update = one(&input.b1_update, &mut 0).unwrap().array::<13>().unwrap();
            let entries = update[12]
                .children()
                .map(|entry| {
                    let fields = entry.array::<9>().unwrap();
                    let roster = fields[8].children().map(|member| {
                        let member = member.array::<3>().unwrap();
                        serde_json::json!([Bytes::copy_from_slice(member[1].data), member[2].arg])
                    }).collect::<Vec<_>>();
                    serde_json::json!({"epoch": fields[0].arg, "members": fields[8].arg, "roster": roster})
                })
                .collect::<Vec<_>>();
            let pair = Pair::decode(input.quality_pair.as_ref().unwrap()).unwrap();
            assert_eq!(pair.stat_hash(), root.technical.stat_hash);
            serde_json::json!({
                "origin": root.origin_identity().unwrap(),
                "statHash": root.technical.stat_hash,
                "trHash": root.origin.tr_hash,
                "authorizedRound": root.authorized_round,
                "rootEpoch": root.origin.root_epoch,
                "rootRound": root.origin.root_round,
                "shardEpoch": root.technical.epoch,
                "certifiedEpoch": root.certified_epoch,
                "transitions": root.transitions.len(),
                "b1Entries": entries,
                "recordTargetCount": records.target_count,
                "progress": records.progress,
                "ucTime": records.uc_time,
                "records": records.entries.iter().map(|record| serde_json::json!({
                    "kind": record.kind, "index": record.index,
                    "data": Bytes::copy_from_slice(&record.data),
                })).collect::<Vec<_>>(),
            })
        }
        Request::Bind { mut companion, block_hash } => {
            let mut binding = PairBinding::from_canonical_cbor(&companion.pair_binding).unwrap();
            binding.subject = PairSubject::Import { block_hash };
            companion.pair_binding = binding.canonical_cbor().into();
            serde_json::json!({"companion": companion, "binding": companion.pair_binding})
        }
        Request::Forge { mut companion } => {
            let mut root = RootInputV2::from_canonical_cbor(&companion.root_input).unwrap();
            let records: Bytes = RecordImport {
                progress: PROGRESS + root.authorized_round + 1,
                uc_time: UC_TIME + root.authorized_round,
                target_count: 0,
                target_tip: B256::ZERO,
                entries: vec![],
            }
            .to_bytes()
            .into();
            root.root_records_hash = B256::from_slice(&Sha256::digest(&records));
            let mut binding = PairBinding::from_canonical_cbor(&companion.pair_binding).unwrap();
            binding.root_input_hash = root.input_commitment().unwrap();
            companion.root_input = root.canonical_cbor().unwrap().into();
            companion.records = records;
            companion.pair_binding = binding.canonical_cbor().into();
            serde_json::json!({"companion": companion})
        }
        Request::Tx { nonce, to, value, data, gas, gas_price } => {
            let tx = Transaction::Legacy(TxLegacy {
                chain_id: Some(world.execution_chain_id),
                nonce,
                gas_price: gas_price.into(),
                gas_limit: gas,
                to: to.map_or(TxKind::Create, TxKind::Call),
                value,
                input: data,
            });
            let signature =
                sign_message(B256::with_last_byte(1), tx.signature_hash()).expect("the test key");
            let signed = TransactionSigned::new_unhashed(tx, signature);
            serde_json::json!({"raw": hex::encode_prefixed(signed.encoded_2718())})
        }
        Request::WsRpc { url, method, params } => ws_rpc(&url, &method, params),
    }
}

fn ws_rpc(url: &str, method: &str, params: Vec<serde_json::Value>) -> serde_json::Value {
    let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
    runtime.block_on(async {
        let client = WsClientBuilder::default()
            .connection_timeout(Duration::from_secs(30))
            .request_timeout(Duration::from_secs(30))
            .build(url)
            .await
            .expect("connect to the test node over WebSocket");
        let mut args = ArrayParams::new();
        for value in params {
            args.insert(value).unwrap();
        }
        match client.request::<serde_json::Value, _>(method, args).await {
            Ok(result) => serde_json::json!({"result": result}),
            Err(ClientError::Call(error)) => serde_json::json!({"error": error}),
            Err(error) => panic!("WebSocket request {method}: {error}"),
        }
    })
}

fn main() {
    let mut out = std::io::stdout().lock();
    for line in std::io::stdin().lock().lines() {
        let request = serde_json::from_str(&line.unwrap()).expect("request");
        writeln!(out, "{}", answer(request)).unwrap();
        out.flush().unwrap();
    }
}
