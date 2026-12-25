//! The registry's block history over whole governed blocks: built, replayed, discarded, and across
//! epoch switches, with the validator registry's hooks in every block.
use super::*;
use crate::{
    block::BlockProfile,
    block_executor::{
        build_complete, replay_complete, BoundExecutionInput, CompletedBuild, CompletedParent,
        LocalParentAccounting, UnicityEvmConfig,
    },
    block_history::{BlockHistory, ProofError},
    derive_beacon_root, derive_prev_randao,
    evm_factory::unicity_eth_config,
    update::{B1Job, Member},
};
use alloy_consensus::Header;
use provider::FixtureProvider;
use reth_primitives_traits::SealedHeader;
use reth_unicity_b1::{history_count_slot, history_epoch_slot};
use std::sync::Arc;

const PROFILE: BlockProfile = BlockProfile {
    system_gas: 256_000_000,
    max_gas: 286_000_000,
    base_fee_floor: 7,
    elasticity: 2,
    change_denominator: 8,
};
const COLLECTOR: Address = Address::repeat_byte(0x77);

/// A governed chain on top of a [`Case`]'s parent state.
struct Chain {
    case: Case,
    spec: Arc<reth_chainspec::ChainSpec>,
    state: FixtureProvider,
    parent: SealedHeader<Header>,
    accounting: CompletedParent,
    /// Hash of every block so far, by number.
    hashes: Vec<B256>,
    epoch: u64,
}

impl Chain {
    fn new(name: &str) -> Self {
        let mut case = Case::new(name);
        // The case's height is the last block its state has run, so the chain goes on from it.
        let number = case.input.authorized_round;
        for (slot, value) in testing::history_words(&ancestors(number)) {
            case.db.insert_account_storage(SEAL_REGISTRY, slot, value).unwrap();
        }
        let mut state = FixtureProvider::from_cache(&case.db);
        let mut genesis: alloy_genesis::Genesis =
            serde_json::from_str(include_str!("../../../../testdata/signed-beacon-genesis.json"))
                .unwrap();
        genesis.config.chain_id = case.b1.execution_chain_id;
        let spec = Arc::new(reth_chainspec::ChainSpec::from_genesis(genesis));
        let mut header = spec.genesis_header().clone();
        header.number = number;
        header.state_root = state.root();
        header.base_fee_per_gas = Some(7);
        header.timestamp = case.input.origin.reference_time - 1;
        header.gas_limit = PROFILE.max_gas;
        let mut hashes = ancestors(header.number);
        let parent = SealedHeader::seal_slow(header);
        hashes.push(parent.hash());
        state.set_block_hash(parent.number, parent.hash());
        let accounting = CompletedParent::from_local_storage(
            LocalParentAccounting {
                block_hash: parent.hash(),
                profile: PROFILE,
                header_gas: 0,
                ordinary_gas: 0,
                system_gas: 0,
                base_fee: 7,
            },
            &parent,
            PROFILE,
        )
        .unwrap();
        let mut chain = Self { case, spec, state, parent, accounting, hashes, epoch: 1 };
        chain.next();
        chain
    }

    fn config(&self, quality: Job) -> UnicityEvmConfig {
        let b1 = B1Job {
            context: self.case.b1,
            update: self.case.wire.clone().into(),
            records: self.case.records.clone().into(),
        };
        let bound = BoundExecutionInput::from_completed_parent(
            Arc::new(self.case.input.clone()),
            b1,
            PROFILE,
            &self.parent,
            self.accounting,
            COLLECTOR,
        )
        .unwrap()
        .with_quality(Some(quality));
        UnicityEvmConfig::new(unicity_eth_config(self.spec.clone(), &self.case.b1), Arc::new(bound))
    }

    /// Builds the block of the current input. The chain doesn't move.
    fn build(&self) -> (CompletedBuild, FixtureProvider, Option<Bytes>) {
        let input = &self.case.input;
        let round = (input.origin.root_round, input.authorized_round);
        let attributes = reth_evm::NextBlockEnvAttributes {
            timestamp: input.origin.reference_time,
            suggested_fee_recipient: COLLECTOR,
            prev_randao: derive_prev_randao(round.0, round.1),
            gas_limit: PROFILE.max_gas,
            parent_beacon_block_root: Some(derive_beacon_root(round.0, round.1)),
            withdrawals: Some(Default::default()),
            extra_data: input.input_commitment().unwrap().to_vec().into(),
            slot_number: None,
        };
        let job = Job::build(input, self.case.pair.clone()).unwrap();
        let mut db = revm::database::State::builder()
            .with_database(self.state.clone())
            .with_bundle_update()
            .build();
        let config = self.config(job.clone());
        let built =
            build_complete(&config, &self.parent, attributes, &mut db, self.state.clone(), vec![])
                .unwrap();
        let mut after = self.state.clone();
        after.apply_bundle(&db.bundle_state);
        assert_eq!(after.root(), built.outcome.block.header().state_root);
        (built, after, job.reply().unwrap())
    }

    /// Builds the block, replays it as another node would, moves on to it and checks the
    /// invariant: `count = b` and leaf `i` is the hash of block `i`.
    fn block(&mut self) {
        let (built, after, proof) = self.build();
        let sealed = Job::sealed(&self.case.input, &self.case.sealed(proof)).unwrap();
        let replayed = replay_complete(
            &self.config(sealed),
            self.state.clone(),
            &self.state,
            &built.outcome.block,
        )
        .unwrap();
        // The replay checks gas, receipts and the state root of the built header.
        assert_eq!(replayed.parent.for_local_storage(), built.parent.for_local_storage());

        let header = built.outcome.block.header().clone();
        assert_eq!(header.parent_hash, self.parent.hash());
        let number = header.number;
        assert_eq!(number, self.parent.number + 1);
        let words = after.storage_of(SEAL_REGISTRY);
        assert_eq!(words[&history_count_slot()], U256::from(number));
        for (slot, value) in testing::history_words(&self.hashes) {
            assert_eq!(words[&slot], value, "block {number}");
        }

        self.state = after;
        self.parent = SealedHeader::seal_slow(header);
        self.accounting = built.parent;
        self.hashes.push(self.parent.hash());
        self.state.set_block_hash(number, self.parent.hash());
        self.next();
    }

    /// Turns the case's input into the one of the next quiet block.
    fn next(&mut self) {
        let input = &mut self.case.input;
        input.authorized_round += 1;
        input.certified_epoch = input.authorized_epoch;
        input.parent_hash = self.parent.hash();
        input.transitions.clear();
        input.technical.round = input.authorized_round;
        input.origin.root_round += 10;
        input.origin.reference_time += 1;
        input.origin.input_record.round = input.authorized_round - 1;
        input.origin.input_record.epoch = input.authorized_epoch;
        self.certify(vec![]);
    }

    /// Commits the input to the records and to an update that installs the committees `new`.
    fn certify(&mut self, new: Vec<Vec<Member>>) {
        let case = &mut self.case;
        let progress = 2600 + case.input.origin.root_round;
        case.set_import(RecordImport {
            progress,
            uc_time: case.input.origin.reference_time,
            target_count: 0,
            target_tip: B256::ZERO,
            entries: vec![],
        });
        case.input.technical.stat_hash = sha256(&case.pair[2..]);
        case.input.origin.tr_hash = technical_record_hash(&case.input.technical);
        let words = self.state.storage_of(SEAL_REGISTRY);
        let start = words.get(&entry_slot(self.epoch, 4)).map_or(0, |w| w.to());
        let tail = testing::Tail { epoch: self.epoch, start };
        let mut update = testing::update_in(
            &case.b1,
            &case.input,
            self.parent.number,
            tail,
            testing::Members::Small,
        );
        assert_eq!(update.new_entries.len(), new.len());
        for (entry, members) in update.new_entries.iter_mut().zip(new) {
            entry.members = members;
        }
        case.input.b1_update_hash = update.hash();
        case.wire = update.to_bytes();
    }

    /// Turns the current input into the acknowledgement of a switch that installs the committees
    /// `new`, the last of which signs from now on with the assignment `digest`.
    fn switch(&mut self, new: Vec<Vec<Member>>, digest: B256) {
        let (old, delta) = (self.epoch, new.len() as u64);
        let last = new.last().unwrap();
        let (count, total) = (last.len() as u64, last.iter().map(|m| m.weight).sum());
        let input = &mut self.case.input;
        let conf = B256::repeat_byte(0x57);
        let span = if delta > 1 { (delta, B256::repeat_byte(0x58)) } else { (0, B256::ZERO) };
        input.transitions = vec![testing::transition_bytes(
            old,
            old + delta,
            old,
            old + delta,
            input.origin.shard_conf_hash,
            conf,
            span.0,
            span.1,
            input.authorized_round,
            input.parent_hash,
        )];
        input.authorized_epoch = old + delta;
        input.technical.epoch = old + delta;
        input.origin.root_epoch = old + delta;
        input.origin.shard_conf_hash = conf;
        self.case.pair = evidence(old + delta, digest, count, total, false);
        self.certify(new);
        self.epoch = old + delta;
    }

    fn view(&self, to: Address, data: Vec<u8>) -> Bytes {
        let mut db = revm::database::State::builder().with_database(self.state.clone()).build();
        testing::try_system_call(&mut db, to, data.into()).unwrap().1
    }

    /// The committee the validator registry has published for the next epoch, and the digest of
    /// its assignment.
    fn published(&self) -> (Vec<Member>, B256) {
        use super::super::super::live::{bindingCall, openOutputCall, outputCall};
        let vr = |data| self.view(VALIDATOR_REGISTRY, data);
        let id = openOutputCall::abi_decode_returns(&vr(openOutputCall {}.abi_encode())).unwrap();
        let output =
            outputCall::abi_decode_returns(&vr(outputCall { resultId: id }.abi_encode())).unwrap();
        let bindings: Vec<_> = output
            .members
            .iter()
            .map(|m| {
                let reference = keccak256((m.rn, m.rk, m.en, m.ek, m.payee).abi_encode());
                let call = bindingCall { bindingRef: reference };
                bindingCall::abi_decode_returns(&vr(call.abi_encode())).unwrap()
            })
            .collect();
        let [roots, shards] = [true, false].map(|root| {
            let row = output.members.iter().zip(&bindings).map(|(m, b)| super::super::Member {
                id: m.id,
                weight: m.weight,
                node: if root { &b.rootNode } else { &b.evmNode },
                key: if root { &b.rootKey } else { &b.evmKey }.as_ref().try_into().unwrap(),
                node_word: if root { m.rn } else { m.en },
                key_hash: if root { m.rk } else { m.ek },
            });
            row.collect::<Vec<_>>()
        });
        let digest = Assignment::from_projections(&roots, &shards).unwrap().digest();
        let members = committee(
            output.members.iter().zip(&bindings).map(|(m, b)| (b.rootKey.to_vec(), m.weight)),
        );
        (members, digest)
    }

    /// The committee of epoch 1, as the registry holds it.
    fn genesis_committee(&self) -> Vec<Member> {
        let words = self.state.storage_of(SEAL_REGISTRY);
        let count: u64 = words[&entry_slot(1, 9)].to();
        committee((0..count).map(|i| {
            let mut key = words[&member_slot(1, i, 5)].to_be_bytes::<32>().to_vec();
            key.push(words[&member_slot(1, i, 6)].to_be_bytes::<32>()[0]);
            (key, words[&member_slot(1, i, 7)].to())
        }))
    }

    /// Every block the record of `epoch` covers has a path the registry accepts, and no other.
    fn check_paths(&self, epoch: u64, count: u64) {
        let words = self.state.storage_of(SEAL_REGISTRY);
        assert_eq!(words[&history_epoch_slot(epoch, 1)], U256::from(count));
        let history = BlockHistory::default();
        let mut db = revm::database::State::builder().with_database(self.state.clone()).build();
        for number in 0..self.hashes.len() as u64 {
            let answer = history.prove::<std::convert::Infallible>(
                number,
                Some(epoch),
                |slot| Ok(words.get(&slot).copied().unwrap_or_default()),
                |start, end| Ok(self.hashes[start as usize..end as usize].to_vec()),
            );
            if number < count {
                let proof = answer.unwrap();
                assert_eq!(proof.block_hash, self.hashes[number as usize]);
                assert!(testing::block_in_history(&mut db, number, &proof));
            } else {
                assert_eq!(answer, Err(ProofError::NotCovered { number, epoch, count }));
            }
        }
    }
}

fn committee(rows: impl Iterator<Item = (Vec<u8>, u64)>) -> Vec<Member> {
    rows.enumerate()
        .map(|(i, (key, weight))| Member {
            node_id: format!("member-{i:02}"),
            key: key.try_into().unwrap(),
            weight,
        })
        .collect()
}

/// A block built on the same parent from another origin, and thrown away.
fn discard_another(chain: &mut Chain) {
    let kept = (chain.case.input.clone(), chain.case.wire.clone(), chain.case.records.clone());
    if chain.case.input.transitions.is_empty() {
        chain.case.input.origin.tree_root = B256::repeat_byte(0xdd);
        chain.certify(vec![]);
    }
    let (built, after, _) = chain.build();
    assert_eq!(
        after.storage_of(SEAL_REGISTRY)[&history_count_slot()],
        U256::from(built.outcome.block.header().number)
    );
    (chain.case.input, chain.case.wire, chain.case.records) = kept;
}

#[test]
fn every_governed_block_appends_its_parent_through_an_epoch_switch() {
    let mut chain = Chain::new("published");
    let start = chain.parent.number;
    for _ in 0..3 {
        discard_another(&mut chain);
        chain.block();
    }
    let (members, digest) = chain.published();
    chain.switch(vec![members], digest);
    discard_another(&mut chain);
    chain.block();
    let count = chain.parent.number;
    assert_eq!(count, start + 4);
    for _ in 0..3 {
        discard_another(&mut chain);
        chain.block();
    }
    chain.check_paths(2, count);
}

#[test]
fn a_governed_block_that_installs_two_epochs_records_the_history_under_both() {
    let mut chain = Chain::new("published");
    chain.block();
    let (members, _) = chain.published();
    let digest = Pair::decode(&chain.case.pair).unwrap().current.digest;
    chain.switch(vec![members, chain.genesis_committee()], digest);
    discard_another(&mut chain);
    chain.block();
    let count = chain.parent.number;
    chain.block();
    for epoch in [2, 3] {
        chain.check_paths(epoch, count);
    }
    let words = chain.state.storage_of(SEAL_REGISTRY);
    assert_eq!(words[&history_epoch_slot(2, 0)], words[&history_epoch_slot(3, 0)]);
}

/// A state whose history is off by a block makes every further block invalid.
#[test]
fn a_block_on_a_wrong_history_count_is_invalid() {
    for offset in [-1i64, 1] {
        let mut case = Case::new("4");
        let job = Job::build(&case.input, case.pair.clone()).unwrap();
        case.execute(&job, 200_000_000).unwrap();
        let count = case.input.authorized_round - 1;
        let wrong = U256::from(count.checked_add_signed(offset).unwrap());
        case.db.insert_account_storage(SEAL_REGISTRY, history_count_slot(), wrong).unwrap();
        let refused = case.execute(&job, 200_000_000).unwrap_err();
        assert!(
            matches!(&refused, ExecutionError::FinalizeFailed(e) if e.contains("block history")),
            "{refused:?}"
        );
    }
}
