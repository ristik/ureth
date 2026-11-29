//! The EEST `test_reentrancy_selfdestruct_revert` shape on the Unicity profile
//! (ristik/bft-core#1374).
//!
//! Hive's stock-reth failure ran the Paris and Shanghai parameterizations: a pre-Cancun
//! `SELFDESTRUCT` reached through `CALLCODE` or `DELEGATECALL` destroyed a contract whose storage
//! came from the imported pre-state. Storage v2 then had to recover that storage's plain slot keys,
//! and the staged execution import failed with `missing slot preimage`. That path only runs while
//! Cancun is inactive.
//!
//! Unicity runs Cancun from genesis. The scenario here runs through the Unicity build and replay
//! adapters, with every first and second call opcode. The contracts hold pre-existing storage, as
//! in the fixture, and the assertions check the EIP-6780 result. No account is destroyed and no
//! revert asks for a storage wipe, so no slot preimage is ever needed. Pre-existing storage
//! survives, and the reverted reentrant self-destruct leaves no trace.

mod support;

use alloy_consensus::{SignableTransaction, TxLegacy};
use alloy_genesis::Genesis;
use alloy_primitives::{Address, Bytes, TxKind, B256, U256};
use reth_chainspec::{ChainSpec, EthereumHardforks};
use reth_ethereum_primitives::{Transaction, TransactionSigned};
use reth_evm::NextBlockEnvAttributes;
use reth_primitives_traits::{crypto::secp256k1::sign_message, SealedHeader, SignedTransaction};
use reth_storage_api::{AccountReader, HashedPostStateProvider};
use reth_unicity_execution::{
    block_executor::{build_complete, replay_complete, BoundExecutionInput, UnicityEvmConfig},
    derive_beacon_root, derive_prev_randao, derive_timestamp,
    evm_factory::unicity_eth_config,
    testing::GENESIS_TAIL,
    RootInputV2,
};
use revm::database::State;
use std::sync::Arc;
use support::{
    b1::{context, genesis_hash, input, profile, sealed},
    provider::FixtureProvider,
};

const FEE_COLLECTOR: Address = Address::new([0x77; 20]);
const EXECUTOR: Address = Address::new([0xe1; 20]);
const SELFDESTRUCTOR: Address = Address::new([0x5d; 20]);
const REVERT_PROXY: Address = Address::new([0x4e; 20]);
const BENEFICIARY: Address = Address::new([0xbe; 20]);

const EXECUTOR_BALANCE: u64 = 1_000;
const SELFDESTRUCTOR_BALANCE: u64 = 500;

/// Slot in which the executor records the first call's success flag.
const FIRST_RESULT_SLOT: u8 = 0x10;
/// Slot in which the executor records the revert proxy's (reverted) call result.
const SECOND_RESULT_SLOT: u8 = 0x11;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum CallOp {
    Call,
    CallCode,
    DelegateCall,
}

impl CallOp {
    const ALL: [Self; 3] = [Self::Call, Self::CallCode, Self::DelegateCall];

    /// `op(gas(), target, [0,] 0, 0, 0, 0)`, leaving the success flag on the stack.
    fn call(self, target: Address) -> Vec<u8> {
        let mut code = vec![0x5f, 0x5f, 0x5f, 0x5f]; // retSize retOffset argsSize argsOffset
        if self != Self::DelegateCall {
            code.push(0x5f); // value
        }
        code.push(0x73); // PUSH20 target
        code.extend_from_slice(target.as_slice());
        code.push(0x5a); // GAS
        code.push(match self {
            Self::Call => 0xf1,
            Self::CallCode => 0xf2,
            Self::DelegateCall => 0xf4,
        });
        code
    }
}

/// `SELFDESTRUCT(BENEFICIARY)`.
fn selfdestructor_code() -> Bytes {
    let mut code = vec![0x73];
    code.extend_from_slice(BENEFICIARY.as_slice());
    code.push(0xff);
    code.into()
}

/// Reenters the self-destruct contract with `second`, then reverts everything it did.
fn revert_proxy_code(second: CallOp) -> Bytes {
    let mut code = second.call(SELFDESTRUCTOR);
    code.extend_from_slice(&[0x50, 0x5f, 0x5f, 0xfd]); // POP, REVERT(0, 0)
    code.into()
}

/// Reaches the self-destruct contract with `first`, then calls the revert proxy, recording both
/// results.
fn executor_code(first: CallOp) -> Bytes {
    let mut code = first.call(SELFDESTRUCTOR);
    code.extend_from_slice(&[0x60, FIRST_RESULT_SLOT, 0x55]); // SSTORE(0x10, success)
    code.extend_from_slice(&CallOp::Call.call(REVERT_PROXY));
    code.extend_from_slice(&[0x60, SECOND_RESULT_SLOT, 0x55, 0x00]); // SSTORE(0x11, success)
    code.into()
}

/// Pre-existing storage, as the fixture's pre-state gives it: the slot hashes these produce
/// have no preimage, so a wipe of either account would force the storage-v2 preimage lookup.
fn executor_storage() -> [(U256, U256); 2] {
    [(U256::from(1), U256::from(0x2a)), (U256::from(2), U256::from(0x99))]
}

fn selfdestructor_storage() -> [(U256, U256); 1] {
    [(U256::from(1), U256::from(0x5e))]
}

fn attributes(input: &RootInputV2, parent_timestamp: u64) -> NextBlockEnvAttributes {
    NextBlockEnvAttributes {
        timestamp: derive_timestamp(input.origin.reference_time, parent_timestamp).unwrap(),
        suggested_fee_recipient: FEE_COLLECTOR,
        prev_randao: derive_prev_randao(input.origin.root_round, input.authorized_round),
        gas_limit: profile().max_gas,
        parent_beacon_block_root: Some(derive_beacon_root(
            input.origin.root_round,
            input.authorized_round,
        )),
        withdrawals: Some(Default::default()),
        extra_data: input.input_commitment().unwrap().to_vec().into(),
        slot_number: None,
    }
}

fn run_case(first: CallOp, second: CallOp) {
    let genesis: Genesis =
        serde_json::from_str(include_str!("../testdata/signed-beacon-genesis.json")).unwrap();
    let chain_spec = Arc::new(ChainSpec::from_genesis(genesis));
    let parent = SealedHeader::new(chain_spec.genesis_header().clone(), genesis_hash());
    assert!(chain_spec.is_cancun_active_at_timestamp(parent.timestamp));

    let mut provider = FixtureProvider::signed_genesis();
    provider.set_block_hash(0, genesis_hash());
    provider.insert_contract(
        EXECUTOR,
        executor_code(first),
        U256::from(EXECUTOR_BALANCE),
        &executor_storage(),
    );
    provider.insert_contract(
        SELFDESTRUCTOR,
        selfdestructor_code(),
        U256::from(SELFDESTRUCTOR_BALANCE),
        &selfdestructor_storage(),
    );
    provider.insert_contract(REVERT_PROXY, revert_proxy_code(second), U256::ZERO, &[]);
    let follower = provider.clone();

    let (root, job) = sealed(input(1, 1, genesis_hash()), 0, GENESIS_TAIL);
    let config = UnicityEvmConfig::new(
        unicity_eth_config(chain_spec.clone(), &context()),
        Arc::new(
            BoundExecutionInput::from_validated_genesis(
                root.clone(),
                job,
                profile(),
                &parent,
                genesis_hash(),
                FEE_COLLECTOR,
            )
            .unwrap(),
        ),
    );
    let transaction = Transaction::Legacy(TxLegacy {
        chain_id: Some(chain_spec.chain.id()),
        nonce: 0,
        gas_price: 10_000_000_000,
        gas_limit: 500_000,
        to: TxKind::Call(EXECUTOR),
        value: U256::ZERO,
        input: Bytes::new(),
    });
    let signature = sign_message(B256::with_last_byte(1), transaction.signature_hash()).unwrap();
    let transaction =
        TransactionSigned::new_unhashed(transaction, signature).try_into_recovered().unwrap();

    let mut state = State::builder().with_database(provider.clone()).with_bundle_update().build();
    let built = build_complete(
        &config,
        &parent,
        attributes(&root, parent.timestamp),
        &mut state,
        provider.clone(),
        vec![transaction],
    )
    .unwrap();
    let block = built.outcome.block;
    // The staged execution stage only runs the slot-preimage injection while Cancun is inactive at
    // the batch's first block (`crates/stages/stages/src/stages/execution/mod.rs`).
    assert!(chain_spec.is_cancun_active_at_timestamp(block.timestamp));

    let replay = replay_complete(&config, follower.clone(), &follower, &block).unwrap();
    assert_eq!(replay.output.result, built.outcome.execution_result);
    assert_eq!(replay.output.result.receipts.len(), 1);
    assert!(replay.output.result.receipts[0].success, "{first:?}/{second:?} transaction failed");

    let bundle = &replay.output.state;
    for (address, account) in &bundle.state {
        assert!(!account.status.was_destroyed(), "{first:?}/{second:?} destroyed {address}");
    }
    for block_reverts in bundle.reverts.iter() {
        for (address, revert) in block_reverts {
            assert!(!revert.wipe_storage, "{first:?}/{second:?} wipes the storage of {address}");
        }
    }
    let hashed = follower.hashed_post_state(bundle).unwrap();
    assert!(hashed.storages.values().all(|storage| !storage.wiped));

    let mut after = follower;
    after.apply_bundle(bundle);
    let mut built_after = provider;
    built_after.apply_bundle(&state.bundle_state);
    assert_eq!(after.root(), block.state_root);
    assert_eq!(built_after.root(), block.state_root);

    // EIP-6780: the reached account keeps its code and storage. Only its balance moves.
    let mut executor_slots: std::collections::BTreeMap<_, _> = executor_storage().into();
    executor_slots.insert(U256::from(FIRST_RESULT_SLOT), U256::from(1));
    // The revert proxy reverted, so its result slot stays zero and holds nothing.
    assert_eq!(after.storage_of(EXECUTOR), executor_slots, "{first:?}/{second:?}");
    assert_eq!(after.storage_of(SELFDESTRUCTOR), selfdestructor_storage().into());
    let executor = after.basic_account(&EXECUTOR).unwrap().expect("executor survives");
    let selfdestructor =
        after.basic_account(&SELFDESTRUCTOR).unwrap().expect("self-destruct contract survives");
    let beneficiary = after.basic_account(&BENEFICIARY).unwrap().expect("beneficiary was paid");
    assert!(executor.bytecode_hash.is_some() && selfdestructor.bytecode_hash.is_some());
    // CALL self-destructs the target itself. CALLCODE and DELEGATECALL run its code in the
    // executor's context, so the executor's balance moves instead.
    let (executor_balance, selfdestructor_balance, paid) = match first {
        CallOp::Call => (EXECUTOR_BALANCE, 0, SELFDESTRUCTOR_BALANCE),
        CallOp::CallCode | CallOp::DelegateCall => (0, SELFDESTRUCTOR_BALANCE, EXECUTOR_BALANCE),
    };
    assert_eq!(executor.balance, U256::from(executor_balance), "{first:?}/{second:?}");
    assert_eq!(selfdestructor.balance, U256::from(selfdestructor_balance), "{first:?}/{second:?}");
    // The reverted second self-destruct moved nothing.
    assert_eq!(beneficiary.balance, U256::from(paid), "{first:?}/{second:?}");
}

/// Every first and second call opcode of the EEST case, including the six whose Paris and
/// Shanghai variants failed in Hive (first `CALLCODE` or `DELEGATECALL`).
#[test]
fn reentrant_selfdestruct_revert_keeps_preexisting_storage_under_cancun() {
    for first in CallOp::ALL {
        for second in CallOp::ALL {
            run_case(first, second);
        }
    }
}
