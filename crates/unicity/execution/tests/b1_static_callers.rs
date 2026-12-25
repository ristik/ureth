//! Actual STATICCALL callers of the B1 precompiles through the real EVM.
//!
//! Every request of bft-core's `b1-vectors/any-age-v1` corpus (shared with the native kernel's
//! tests) is sent by a contract executing `STATICCALL`, against an EVM created by
//! [`UnicityEvmFactory`] with the vector's deployment pins, with the corpus registry words written
//! into the registry account's storage. The caller returns `success ++ returndata`, so the test
//! sees exactly what a Solidity consumer would: the success flag, the 64-byte `(version, valid)`
//! answer, and the gas it paid.
//!
//! The pre-state is an injected simulation of authenticated state (the corpus says so too); the
//! authenticated admission path that produces such state is covered by the registry tests.

use alloy_evm::{eth::EthEvmFactory, precompiles::Precompile, Evm, EvmEnv, EvmFactory};
use alloy_primitives::{address, Address, Bytes, TxKind, U256};
use reth_unicity_b1::{Operation, Pins, REGISTRY};
use reth_unicity_execution::evm_factory::{b1_precompiles, UnicityEvmFactory};
use revm::{
    context::{BlockEnv, CfgEnv, TxEnv},
    context_interface::result::ExecutionResult,
    database::{CacheDB, EmptyDB},
    inspector::NoOpInspector,
    primitives::hardfork::SpecId,
    state::{AccountInfo, Bytecode},
};
use serde_json::Value;

const MANIFEST: &str = include_str!("../../b1/tests/testdata/b1-vectors-anyage.json");
const FRESH: &str = include_str!("../../b1/tests/testdata/nb2-fresh-history-v1/flag.json");
const SENDER: Address = address!("1000000000000000000000000000000000000001");
const CALLER: Address = address!("2000000000000000000000000000000000000002");
const INTRINSIC: u64 = 21_000;

fn hex(s: &str) -> Vec<u8> {
    alloy_primitives::hex::decode(s).unwrap()
}

/// A contract that forwards its calldata with `STATICCALL` to `target` and returns
/// `success(32) ++ returndata`. With `forward`, exactly that much gas is passed on; without it,
/// all gas is.
fn caller_code(target: Address, forward: Option<u64>) -> Bytes {
    let mut code = vec![0x36, 0x5f, 0x5f, 0x37]; // CALLDATASIZE PUSH0 PUSH0 CALLDATACOPY
    code.extend_from_slice(&[0x5f, 0x5f, 0x36, 0x5f]); // retSize retOffset argsSize argsOffset
    code.push(0x61); // PUSH2 address
    code.extend_from_slice(&target.0[18..20]);
    match forward {
        None => code.push(0x5a), // GAS
        Some(gas) => {
            code.push(0x63); // PUSH4 gas
            code.extend_from_slice(&u32::try_from(gas).unwrap().to_be_bytes());
        }
    }
    code.push(0xfa); // STATICCALL
    code.extend_from_slice(&[0x5f, 0x52]); // MSTORE(0, success)
    code.extend_from_slice(&[0x3d, 0x5f, 0x60, 0x20, 0x3e]); // RETURNDATACOPY(32, 0, size)
    code.extend_from_slice(&[0x3d, 0x60, 0x20, 0x01, 0x5f, 0xf3]); // RETURN(0, 32 + size)
    code.into()
}

/// The registry words a corpus pre-state lists.
fn words(pre: &Value) -> Vec<(U256, U256)> {
    pre["storage"]
        .as_array()
        .unwrap()
        .iter()
        .map(|w| {
            (
                U256::from_be_slice(&hex(w["slot"].as_str().unwrap())),
                U256::from_be_slice(&hex(w["value"].as_str().unwrap())),
            )
        })
        .collect()
}

/// The deployment pins of a corpus pre-state.
fn pins(pre: Option<&Value>) -> Pins {
    let word =
        |k: &str| pre.map_or(U256::ZERO, |p| U256::from_be_slice(&hex(p[k].as_str().unwrap())));
    Pins {
        genesis_commitment: word("pinnedGenesisCommitment"),
        profile_hash: word("pinnedProfileHash"),
    }
}

fn database(pre: Option<&Value>, code: Bytes) -> CacheDB<EmptyDB> {
    let mut db = CacheDB::new(EmptyDB::default());
    db.insert_account_info(
        SENDER,
        AccountInfo { balance: U256::from(10).pow(U256::from(20)), ..Default::default() },
    );
    db.insert_account_info(
        CALLER,
        AccountInfo {
            code_hash: Bytecode::new_raw(code.clone()).hash_slow(),
            code: Some(Bytecode::new_raw(code)),
            ..Default::default()
        },
    );
    db.insert_account_info(REGISTRY, AccountInfo::default());
    for (slot, value) in pre.map(words).unwrap_or_default() {
        db.insert_account_storage(REGISTRY, slot, value).unwrap();
    }
    db
}

struct Outcome {
    success: bool,
    returndata: Vec<u8>,
    gas_used: u64,
}

fn call(db: CacheDB<EmptyDB>, pins: Pins, request: &[u8], gas_limit: u64) -> Outcome {
    try_call(db, pins, request, gas_limit).expect("the EVM executes the transaction")
}

/// `None` when the node aborts execution (an impossible admitted registry or unavailable state).
fn try_call(db: CacheDB<EmptyDB>, pins: Pins, request: &[u8], gas_limit: u64) -> Option<Outcome> {
    let cfg = CfgEnv::new_with_spec(SpecId::CANCUN);
    let block = BlockEnv { gas_limit: 100_000_000, ..Default::default() };
    let mut evm = UnicityEvmFactory::new(pins).create_evm(db, EvmEnv::new(cfg, block));
    let tx = TxEnv {
        caller: SENDER,
        kind: TxKind::Call(CALLER),
        data: request.to_vec().into(),
        gas_limit,
        ..Default::default()
    };
    let result = evm.transact_raw(tx).ok()?.result;
    let ExecutionResult::Success { output, .. } = &result else {
        panic!("the caller contract itself must not fail: {result:?}");
    };
    let bytes = output.data().to_vec();
    Some(Outcome {
        success: bytes[31] == 1 && bytes[..31].iter().all(|b| *b == 0),
        returndata: bytes[32..].to_vec(),
        gas_used: result.gas().total_gas_spent(),
    })
}

fn address_of(op: &str) -> Address {
    match op {
        "CERT_BATCH_V2" => Operation::CertBatch,
        _ => Operation::Member,
    }
    .address()
}

fn intrinsic(request: &[u8]) -> u64 {
    INTRINSIC + request.iter().map(|b| if *b == 0 { 4 } else { 16 }).sum::<u64>()
}

#[test]
fn every_manifest_request_is_decided_and_priced_identically_through_a_real_staticcall() {
    let manifest: Value = serde_json::from_str(MANIFEST).unwrap();
    let fresh: Value = serde_json::from_str(FRESH).unwrap();
    // The fresh flag's vectors replace the one row that calls flags 1 malformed.
    let old = manifest["vectors"].as_array().unwrap().iter();
    let mut vectors: Vec<_> = old.filter(|v| v["id"] != "enc.header.flags").collect();
    assert_eq!(vectors.len() + 1, manifest["vectors"].as_array().unwrap().len());
    vectors.extend(fresh["vectors"].as_array().unwrap());
    let mut checked = 0;
    for &v in &vectors {
        let id = v["id"].as_str().unwrap();
        let request = hex(v["request"].as_str().unwrap());
        let target = address_of(v["op"].as_str().unwrap());
        let expected = &v["expected"];
        let pre = v.get("preState");
        let pins = pins(pre);
        if expected["status"] == "registry" {
            // An impossible admitted registry is not a verdict: the node aborts the execution.
            let aborted =
                try_call(database(pre, caller_code(target, None)), pins, &request, 60_000_000);
            assert!(aborted.is_none(), "{id}: a registry failure must abort execution");
            checked += 1;
            continue;
        }
        let unlimited = call(database(pre, caller_code(target, None)), pins, &request, 60_000_000);
        if expected["status"] == "error" {
            // Malformed: an exceptional halt, success 0, empty returndata, all forwarded gas burnt.
            assert!(!unlimited.success, "{id}: malformed must fail the STATICCALL");
            assert!(unlimited.returndata.is_empty(), "{id}: no returndata");
            assert!(
                unlimited.gas_used > 59_000_000,
                "{id}: a halt consumes all forwarded gas, used {}",
                unlimited.gas_used
            );
        } else {
            let charge = expected["gas"].as_u64().unwrap();
            assert!(unlimited.success, "{id}: the STATICCALL succeeds");
            assert_eq!(unlimited.returndata, hex(expected["output"].as_str().unwrap()), "{id}");
            // The paid gas is the intrinsic cost, the precompile's candidate charge and the
            // caller's own work: copying the request into memory (3 gas per word plus the memory
            // expansion `3w + w^2/512`) and a constant for the opcodes and the warm call.
            let overhead = unlimited.gas_used - intrinsic(&request) - charge;
            let words = (request.len() as u64).div_ceil(32);
            let copy = 3 * words + 3 * words + words * words / 512;
            assert!(overhead >= copy && overhead < copy + 400, "{id}: caller overhead {overhead}");
            // Exactly the charge succeeds; one less is an exceptional halt that burns what was
            // passed.
            let exact =
                call(database(pre, caller_code(target, Some(charge))), pins, &request, 60_000_000);
            assert!(exact.success, "{id}: exact gas {charge}");
            assert_eq!(exact.returndata, unlimited.returndata, "{id}");
            let short = call(
                database(pre, caller_code(target, Some(charge - 1))),
                pins,
                &request,
                60_000_000,
            );
            assert!(!short.success, "{id}: gas-1 must fail");
            assert!(short.returndata.is_empty(), "{id}");
            assert!(short.gas_used >= intrinsic(&request) + charge - 1, "{id}: OOG burns the pass");
        }
        checked += 1;
    }
    assert_eq!(checked, vectors.len());
}

#[test]
fn an_unregistered_address_answers_with_empty_success_that_a_checking_caller_rejects() {
    // 0x0103 (S1) stays inactive and 0x0105 (the removed protocol 6/7 composition,
    // bft-core#1106) is no longer registered: an unfunded STATICCALL to either succeeds with no
    // returndata, which fails the callers' length, version and boolean checks.
    for target in [
        address!("0000000000000000000000000000000000000103"),
        address!("0000000000000000000000000000000000000105"),
    ] {
        let outcome = call(database(None, caller_code(target, None)), pins(None), b"x", 1_000_000);
        assert!(outcome.success, "{target}");
        assert!(outcome.returndata.is_empty(), "{target}");
    }
}

#[test]
fn both_factory_routes_register_exactly_the_cancun_set_plus_0x0100_0x0102_0x0104() {
    // The ordinary and the inspector route (every block, eth_call and tracing EVM) install the same
    // set: the pinned Cancun precompiles and the three Unicity ones; 0x0101, 0x0103 and 0x0105 are
    // absent.
    let env = || EvmEnv::new(CfgEnv::new_with_spec(SpecId::CANCUN), BlockEnv::default());
    let sorted = |it: &mut dyn Iterator<Item = &Address>| {
        let mut v: Vec<Address> = it.copied().collect();
        v.sort();
        v
    };
    let mut expected = sorted(
        &mut EthEvmFactory::default()
            .create_evm(CacheDB::<EmptyDB>::default(), env())
            .precompiles()
            .addresses(),
    );
    expected.extend([
        address!("0000000000000000000000000000000000000100"),
        address!("0000000000000000000000000000000000000102"),
        address!("0000000000000000000000000000000000000104"),
    ]);
    expected.sort();
    let factory = UnicityEvmFactory::new(pins(None));
    let ordinary = factory.create_evm(CacheDB::<EmptyDB>::default(), env());
    let inspected =
        factory.create_evm_with_inspector(CacheDB::<EmptyDB>::default(), env(), NoOpInspector);
    assert_eq!(sorted(&mut ordinary.precompiles().addresses()), expected);
    assert_eq!(sorted(&mut inspected.precompiles().addresses()), expected);
    for absent in ["0101", "0103", "0105"] {
        let a: Address = format!("0x000000000000000000000000000000000000{absent}").parse().unwrap();
        assert!(ordinary.precompiles().get(&a).is_none(), "{a} is registered (ordinary)");
        assert!(inspected.precompiles().get(&a).is_none(), "{a} is registered (inspector)");
    }
}

#[test]
fn repeated_calls_in_one_transaction_pay_the_same_flat_charge() {
    // Warm slots must not discount the flat source allowance: the second call costs the same as the
    // first apart from the caller's own opcodes.
    let manifest: Value = serde_json::from_str(MANIFEST).unwrap();
    let v = manifest["vectors"]
        .as_array()
        .unwrap()
        .iter()
        .find(|v| v["id"] == "cert.single.ok")
        .unwrap();
    let request = hex(v["request"].as_str().unwrap());
    let charge = v["expected"]["gas"].as_u64().unwrap();
    let target = address_of("CERT_BATCH_V2");
    let pre = v.get("preState");
    let single = call(database(pre, caller_code(target, None)), pins(pre), &request, 60_000_000);
    // A caller that makes the call twice (code of one call, executed twice) is built by running two
    // transactions' worth of the same STATICCALL in one frame.
    let doubled = {
        let one = caller_code(target, None).to_vec();
        // Drop the return epilogue of the first copy: everything up to and including
        // MSTORE(0, success) stays and the second copy starts with CALLDATACOPY again.
        let body = &one[..one.len() - 11];
        let mut code = body.to_vec();
        code.extend_from_slice(&one);
        Bytes::from(code)
    };
    let double = call(database(pre, doubled), pins(pre), &request, 60_000_000);
    assert!(double.success);
    let extra = double.gas_used - single.gas_used;
    assert!(
        (charge..charge + 400).contains(&extra),
        "second call paid {extra}, flat charge {charge}"
    );
}

#[test]
fn stateful_providers_are_never_result_cached_and_the_stateless_one_may_be() {
    let pins = Pins { genesis_commitment: U256::from(1), profile_hash: U256::from(2) };
    let caching: Vec<(Address, bool)> =
        b1_precompiles(pins).into_iter().map(|(a, p)| (a, p.supports_caching())).collect();
    assert_eq!(
        caching,
        vec![(Operation::CertBatch.address(), false), (Operation::Member.address(), true)]
    );
}
