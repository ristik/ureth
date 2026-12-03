//! The bridge-receipt limit (bft-core#1355) at the request level of `eth_call` and
//! `eth_estimateGas`.
//!
//! A real Unicity node whose genesis latches the rule, allocates the emitter table and pins a
//! native-vault emitter that logs `Paid` with its calldata as data. The calldata length is chosen
//! so the type-2 receipt is exactly 4,084 bytes at the profile's ordinary capacity (and the legacy
//! one 4,083): a request that declares `type: 0x2` without fee fields, which the request converter
//! would otherwise size as legacy, is refused with `-32055`; one byte less passes, and so does the
//! same request without a declared type.

use alloy_genesis::Genesis;
use alloy_primitives::{address, b256, Address, Log, LogData, B256, U256};
use jsonrpsee::core::{client::ClientT, params::ArrayParams, ClientError};
use reth_chainspec::{ChainSpecBuilder, MAINNET};
use reth_node_builder::{NodeBuilder, NodeHandle};
use reth_node_core::{
    args::{NetworkArgs, RpcServerArgs},
    node_config::NodeConfig,
};
use reth_rpc_server_types::RpcModuleSelection;
use reth_tasks::Runtime;
use reth_unicity_execution::{
    block::BlockProfile,
    bridge_receipts::{
        child_role_slot, receipt_trie_value_len, BridgeReceiptPins, EmitterRole, EmitterTable,
        BRIDGE_EMITTER_TABLE, MAX_BRIDGE_RECEIPT_BYTES, PAID,
    },
    pairing::PairPins,
    rules::schedule_storage,
    testing::{b1_context, world},
    SEAL_REGISTRY, VALIDATOR_REGISTRY,
};
use reth_unicity_payload::{SealJobRegistry, UnicityNode, UnicitySealConfig};
use serde_json::{json, Value};
use std::sync::Arc;

const GENESIS: &str = include_str!("../../execution/testdata/signed-beacon-genesis.json");
const VAULT: Address = address!("3000000000000000000000000000000000000003");
const RECOVERY: Address = address!("3000000000000000000000000000000000000004");
const FACTORY: Address = address!("3000000000000000000000000000000000000005");
const CHILD: Address = address!("3000000000000000000000000000000000000006");
/// The `SealRegistry` assignment root epoch word (the rule is in force from root epoch 1).
const ASSIGNMENT_ROOT_EPOCH_SLOT: B256 =
    b256!("52ff97c9251b51e7f509a2b0fc46b23b06051f0336a4c2214c3a1b91f9bd79ad");

fn word_hex(v: U256) -> String {
    format!("0x{}", alloy_primitives::hex::encode(v.to_be_bytes::<32>()))
}

/// `CALLDATACOPY` the calldata to memory and `LOG1(PAID)` it.
fn emitter_code() -> String {
    let mut code = vec![0x36, 0x5f, 0x5f, 0x37, 0x7f];
    code.extend_from_slice(PAID.as_slice());
    code.extend_from_slice(&[0x36, 0x5f, 0xa1, 0x00]);
    format!("0x{}", alloy_primitives::hex::encode(code))
}

#[tokio::test]
async fn rpc_sizes_the_declared_type_at_the_4083_byte_boundary() -> eyre::Result<()> {
    let w = world();
    let profile = BlockProfile {
        max_gas: w.max_gas,
        system_gas: w.system_gas,
        base_fee_floor: 7,
        elasticity: 2,
        change_denominator: 8,
    };
    let capacity = profile.ordinary_capacity().expect("a valid profile");
    let table = EmitterTable::new(vec![
        (VAULT, EmitterRole::NativeVault),
        (RECOVERY, EmitterRole::NativeRecovery),
        (FACTORY, EmitterRole::Erc20Factory),
    ])?;
    let pins = BridgeReceiptPins {
        release_digest: B256::repeat_byte(0x55),
        not_before_uc_time: 0,
        table_digest: table.digest(),
    };

    let mut doc: Value = serde_json::from_str(GENESIS)?;
    let alloc = &mut doc["alloc"];
    alloc[format!("{SEAL_REGISTRY:#x}")]["storage"]
        [word_hex(U256::from_be_bytes(ASSIGNMENT_ROOT_EPOCH_SLOT.0))] =
        json!(word_hex(U256::from(1)));
    let mut vr = json!({});
    for (slot, value) in schedule_storage(&[pins.expected_entry()]) {
        vr[word_hex(slot)] = json!(word_hex(value));
    }
    alloc[format!("{VALIDATOR_REGISTRY:#x}")] = json!({ "balance": "0x0", "storage": vr });
    let mut words = json!({});
    for (slot, value) in table.storage() {
        words[word_hex(slot)] = json!(word_hex(value));
    }
    alloc[format!("{BRIDGE_EMITTER_TABLE:#x}")] =
        json!({ "balance": "0x0", "code": "0xfe", "storage": words });
    alloc[format!("{VAULT:#x}")] = json!({ "balance": "0x0", "code": emitter_code() });
    alloc[format!("{CHILD:#x}")] = json!({ "balance": "0x0", "code": emitter_code() });
    let genesis: Genesis = serde_json::from_value(doc)?;
    let chain_spec = Arc::new(
        ChainSpecBuilder::default()
            .chain(MAINNET.chain)
            .genesis(genesis)
            .cancun_activated()
            .build(),
    );

    let mut network = NetworkArgs::default().with_unused_ports();
    network.discovery.disable_discovery = true;
    network.discovery.disable_dns_discovery = true;
    let node_config = NodeConfig::test()
        .with_chain(chain_spec)
        .with_network(network)
        .with_unused_ports()
        .with_rpc(
            RpcServerArgs::default()
                .with_unused_ports()
                .with_http()
                .with_http_api(RpcModuleSelection::All),
        );
    let NodeHandle { node, node_exit_future: _ } = NodeBuilder::new(node_config)
        .testing_node(Runtime::test())
        .node(UnicityNode::new(
            SealJobRegistry::new(),
            UnicitySealConfig {
                profile,
                fee_collector: Address::ZERO,
                pins: PairPins {
                    network_id: u64::from(w.network),
                    root_genesis_id: w.root_genesis_id,
                },
                b1: reth_unicity_execution::update::B1Context {
                    bridge_receipts: Some(pins),
                    ..b1_context()
                },
            },
        ))
        .launch()
        .await?;
    let client = node
        .add_ons_handle
        .rpc_server_handles
        .rpc
        .http_client()
        .expect("http transport was enabled");

    // the calldata length whose type-2 receipt is exactly one byte over the limit at the widest
    // ordinary cumulative gas; the legacy receipt of the same logs is exactly at the limit
    let size = |tx_type: u8, n: usize| {
        let log =
            Log { address: VAULT, data: LogData::new_unchecked(vec![PAID], vec![0x5a; n].into()) };
        receipt_trie_value_len(tx_type, true, capacity, &[log])
    };
    let over = (1..MAX_BRIDGE_RECEIPT_BYTES)
        .find(|n| size(2, *n) == MAX_BRIDGE_RECEIPT_BYTES + 1)
        .expect("a 4,084-byte width");
    assert_eq!(size(0, over), MAX_BRIDGE_RECEIPT_BYTES, "the legacy receipt is one byte shorter");
    assert_eq!(size(2, over - 1), MAX_BRIDGE_RECEIPT_BYTES);

    let request = |to: Address, n: usize, typed: bool, overrides: Option<Value>| {
        let mut r = json!({
            "to": format!("{to:#x}"),
            "data": format!("0x{}", alloy_primitives::hex::encode(vec![0x5a; n])),
            "gas": "0x1000000",
        });
        if typed {
            r["type"] = json!("0x2");
        }
        let mut p = ArrayParams::new();
        p.insert(r).unwrap();
        p.insert(json!("latest")).unwrap();
        if let Some(overrides) = overrides {
            p.insert(overrides).unwrap();
        }
        p
    };
    // Override the factory's test code only. It writes role 3 and calls the child without
    // emitting an activation log, so a refusal requires reading the simulated storage overlay.
    let mut factory = vec![0x60, 3, 0x7f];
    factory.extend_from_slice(&child_role_slot(CHILD).to_be_bytes::<32>());
    factory.extend_from_slice(&[0x55, 0x36, 0x5f, 0x5f, 0x37]);
    factory.extend_from_slice(&[0x5f, 0x5f, 0x36, 0x5f, 0x5f, 0x73]);
    factory.extend_from_slice(CHILD.as_slice());
    factory.extend_from_slice(&[0x5a, 0xf1, 0x50, 0x00]);
    let overrides = json!({
        format!("{FACTORY:#x}"): { "code": format!("0x{}", alloy_primitives::hex::encode(factory)) }
    });
    let refused = |r: Result<Value, ClientError>| match r {
        Err(ClientError::Call(e)) => e.code() == -32055,
        _ => false,
    };
    for method in ["eth_call", "eth_estimateGas"] {
        assert!(
            refused(client.request::<Value, _>(method, request(VAULT, over, true, None)).await),
            "{method}: a declared type-2 request one byte over the limit is refused"
        );
        assert!(
            client.request::<Value, _>(method, request(VAULT, over - 1, true, None)).await.is_ok(),
            "{method}: a declared type-2 request at the limit passes"
        );
        assert!(
            client.request::<Value, _>(method, request(VAULT, over, false, None)).await.is_ok(),
            "{method}: the same request without a declared type is sized as legacy, at the limit"
        );
        assert!(
            refused(
                client
                    .request::<Value, _>(
                        method,
                        request(FACTORY, over, true, Some(overrides.clone()))
                    )
                    .await
            ),
            "{method}: the new child role is visible before commit"
        );
        assert!(
            client.request::<Value, _>(method, request(CHILD, over, true, None)).await.is_ok(),
            "{method}: simulating registration did not change the snapshot"
        );
    }
    Ok(())
}
