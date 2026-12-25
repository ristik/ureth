//! The governed registry's block history: the shared vectors of bft-core
//! `testvectors/nb2-fresh-history-v1`, the invariant that leaf `i` is the hash of block `i` over
//! whole chains, and the paths a node answers with, checked by the registry itself.
use crate::{
    block_history::{covers_parent, BlockHistory, Proof, ProofError},
    openWithParentCall, quality,
    testing::{self, history_node, try_system_call, GovernedRegistry, Members},
    SEAL_REGISTRY,
};
use alloy_primitives::{keccak256, Bytes, B256, U256};
use alloy_sol_types::SolCall;
use reth_unicity_b1::{fixed_slot, history_branch_slot, history_count_slot, history_epoch_slot};
use serde_json::Value;
use std::{cell::Cell, collections::BTreeMap, convert::Infallible};

fn tree() -> Value {
    serde_json::from_str(include_str!("../testdata/nb2-fresh-history-v1/tree.json")).unwrap()
}

/// The list under `key`; the corpus writes an empty one as null.
fn list<'a>(value: &'a Value, key: &str) -> &'a [Value] {
    match &value[key] {
        Value::Null => &[],
        rows => rows.as_array().unwrap(),
    }
}

fn data(value: &Value) -> Bytes {
    value.as_str().unwrap().parse().unwrap()
}

fn word(value: &Value) -> B256 {
    value.as_str().unwrap().parse().unwrap()
}

fn words(value: &Value) -> BTreeMap<U256, U256> {
    let words = value.as_array().unwrap().iter();
    words.map(|w| (word(&w["slot"]).into(), word(&w["value"]).into())).collect()
}

/// Every nonzero history word of `registry`, by slot.
fn history(registry: &GovernedRegistry) -> BTreeMap<U256, U256> {
    std::iter::once(history_count_slot())
        .chain((0..32).map(history_branch_slot))
        .chain((0..16).flat_map(|e| [0, 1].map(|f| history_epoch_slot(e, f))))
        .map(|slot| (slot, registry.word(slot)))
        .filter(|(_, value)| !value.is_zero())
        .collect()
}

fn leaves(domain: B256, count: u64) -> Vec<B256> {
    (0..count).map(|i| keccak256([domain.0, U256::from(i).to_be_bytes()].concat())).collect()
}

/// The path from `prover` for the chain `blocks` and the registry words `read` returns.
fn prove(
    prover: &BlockHistory,
    blocks: &[B256],
    read: impl Fn(U256) -> U256,
    number: u64,
    epoch: Option<u64>,
) -> Result<Proof, ProofError<Infallible>> {
    prover.prove(
        number,
        epoch,
        |slot| Ok(read(slot)),
        |start, end| {
            let end = end.min(blocks.len() as u64) as usize;
            Ok(blocks.get(start as usize..end).unwrap_or_default().to_vec())
        },
    )
}

#[test]
fn storage_keys_and_paths_match_the_shared_vectors() {
    let v = tree();
    let slots = &v["slots"];
    assert_eq!(B256::from(history_count_slot()), word(&slots["count"]));
    for (height, slot) in list(slots, "branch").iter().enumerate() {
        assert_eq!(B256::from(history_branch_slot(height as u64)), word(slot));
    }
    for record in list(slots, "epoch") {
        let epoch = record["epoch"].as_u64().unwrap();
        assert_eq!(B256::from(history_epoch_slot(epoch, 0)), word(&record["root"]));
        assert_eq!(B256::from(history_epoch_slot(epoch, 1)), word(&record["count"]));
    }

    let all = leaves(word(&v["leafDomain"]), 4200);
    for size in list(&v, "sizes") {
        let count = size["count"].as_u64().unwrap();
        assert_eq!(history_node(&all[..count as usize], 32, 0), word(&size["root"]));
    }
    // Every valid proof is the path this node gives; the registry answers all calls as listed.
    let (mut valid, mut refused) = (0, 0);
    let empty = GovernedRegistry::new();
    let mut check = |row: &Value| {
        let mut registry = empty.clone();
        for r in list(row, "records") {
            let epoch = r["epoch"].as_u64().unwrap();
            let count = U256::from(r["count"].as_u64().unwrap());
            for (field, value) in [(0, word(&r["root"]).into()), (1, count)] {
                let slot = history_epoch_slot(epoch, field);
                registry.db.insert_account_storage(SEAL_REGISTRY, slot, value).unwrap();
            }
        }
        let output =
            try_system_call(&mut registry.db, SEAL_REGISTRY, data(&row["call"])).unwrap().1;
        assert_eq!(output, data(&row["output"]), "{}", row["id"]);
        if row["valid"] == true {
            let number = row["number"].as_u64().unwrap();
            let epoch = row["epoch"].as_u64();
            let proof =
                prove(&Default::default(), &all, |s| registry.word(s), number, epoch).unwrap();
            assert_eq!(proof.block_hash, word(&row["blockHash"]));
            let siblings: Vec<_> = list(row, "siblings").iter().map(word).collect();
            assert_eq!(proof.siblings, siblings, "{}", row["id"]);
            assert!(registry.block_in_history(number, &proof));
            valid += 1;
        } else {
            refused += 1;
        }
    };
    list(&v, "proofs").iter().chain(list(&v, "views")).for_each(&mut check);
    assert_eq!((valid, refused), (27, 33));
}

/// The golden calldata of six blocks on the pinned runtime, and this client's encoder and count
/// check.
#[test]
fn the_golden_open_calldata_is_this_clients_and_the_runtimes() {
    let v: Value =
        serde_json::from_str(include_str!("../testdata/nb2-fresh-history-v1/open.json")).unwrap();
    assert_eq!(data(&v["selector"])[..], quality::OPEN_SELECTOR);
    assert_eq!(keccak256(v["signature"].as_str().unwrap())[..4], quality::OPEN_SELECTOR);
    let mut registry = GovernedRegistry::new();
    let account = registry.db.cache.accounts.get_mut(&SEAL_REGISTRY).unwrap();
    account.storage = words(&v["genesis"]).into_iter().collect();
    for open in list(&v, "opens") {
        let block = open["block"].as_u64().unwrap();
        let calldata = data(&open["calldata"]);
        let decoded = openWithParentCall::abi_decode_raw_validate(&calldata[4..]).unwrap();
        assert_eq!(decoded.parentHash, word(&open["parentHash"]));
        assert_eq!(decoded.abi_encode()[4..], calldata[4..], "block {block}");
        let done = try_system_call(&mut registry.db, SEAL_REGISTRY, calldata);
        if let Some(error) = open["revert"].as_str() {
            assert_eq!(done.unwrap_err()[..], keccak256(error)[..4], "block {block}");
        } else {
            done.unwrap();
            assert!(covers_parent(registry.word(history_count_slot()), block - 1));
            let phase = fixed_slot("phase");
            registry.db.insert_account_storage(SEAL_REGISTRY, phase, U256::from(2)).unwrap();
        }
        assert_eq!(history(&registry), words(&open["history"]), "block {block}");
    }
    let checks = list(&v, "clientChecks");
    assert_eq!(checks.len(), 6);
    for check in checks {
        let [count, parent] = ["count", "parentNumber"].map(|k| check[k].as_u64().unwrap());
        assert_eq!(covers_parent(U256::from(count), parent), check["blockValid"], "{check}");
    }
}

/// Runs a chain whose block `b` installs `installs[b]` epochs, with a competing block built and
/// thrown away at every height, and checks the invariant after each block.
fn chain(length: u64, installs: impl Fn(u64) -> u64) -> (GovernedRegistry, Vec<B256>) {
    let mut registry = GovernedRegistry::new();
    assert!(history(&registry).is_empty(), "genesis holds no history word");
    let mut hashes = vec![keccak256("block 0")];
    for number in 1..=length {
        let parent = *hashes.last().unwrap();
        // Another block on the same parent, and one on top of it: neither becomes canonical.
        let mut other = registry.clone();
        other.block(parent, u64::from(number % 5 == 0), Members::Small);
        other.block(keccak256("a discarded block"), 0, Members::Small);

        let before = history(&registry);
        let epochs = installs(number);
        registry.block(parent, epochs, Members::Small);
        let after = history(&registry);
        let mut replayed = after.clone();
        replayed.extend(testing::history_words(&hashes));
        assert_eq!(after, replayed, "block {number}: leaf i is the hash of block i");
        assert!(covers_parent(after[&history_count_slot()], number - 1));
        let records = |w: &BTreeMap<U256, U256>| {
            (0..16).filter(|e| w.contains_key(&history_epoch_slot(*e, 1))).count() as u64
        };
        assert_eq!(records(&after), records(&before) + epochs);
        hashes.push(keccak256(format!("block {number}")));
    }
    (registry, hashes)
}

#[test]
fn every_block_appends_its_parent_across_epoch_switches_and_discarded_blocks() {
    // One epoch in the first block, two in block 7, one each in blocks 8 and 20.
    let installs = |b| match b {
        1 | 8 | 20 => 1,
        7 => 2,
        _ => 0,
    };
    let (registry, hashes) = chain(24, installs);
    let prover = BlockHistory::default();
    let ask = |number, epoch| prove(&prover, &hashes, |slot| registry.word(slot), number, epoch);
    // Epochs 2 to 6, installed in blocks 1, 7, 7, 8 and 20.
    let covered = [(2, 1), (3, 7), (4, 7), (5, 8), (6, 20)];
    for (epoch, count) in covered {
        for number in 0..24 {
            let answer = ask(number, Some(epoch));
            if number < count {
                let proof = answer.unwrap();
                assert_eq!((proof.epoch, proof.count), (epoch, count));
                assert_eq!(proof.root, history_node(&hashes[..count as usize], 32, 0));
                assert_eq!(proof.block_hash, hashes[number as usize]);
                assert!(registry.block_in_history(number, &proof));
                assert!(!registry.block_in_history(number ^ 1, &proof));
            } else {
                assert_eq!(answer, Err(ProofError::NotCovered { number, epoch, count }));
            }
        }
    }
    for (number, epoch) in [(0, 2), (1, 3), (6, 3), (7, 5), (8, 6), (19, 6)] {
        assert_eq!(ask(number, None).unwrap().epoch, epoch, "earliest record over {number}");
    }
    for number in [20, 23, 24, 1 << 40] {
        assert_eq!(ask(number, None), Err(ProofError::NotCoveredYet(number)));
    }
    for epoch in [0, 1, 7] {
        assert_eq!(ask(0, Some(epoch)), Err(ProofError::NoRecord(epoch)));
    }
}

#[test]
fn a_chain_without_an_installed_epoch_has_no_record() {
    let (registry, hashes) = chain(3, |_| 0);
    let answer = prove(&BlockHistory::default(), &hashes, |slot| registry.word(slot), 0, None);
    assert_eq!(answer, Err(ProofError::NotCoveredYet(0)));
}

#[test]
fn kept_subtrees_shorten_the_work_and_never_outlive_a_reorganization() {
    let read = Cell::new(0);
    let prover = BlockHistory::default();
    let ask = |blocks: &[B256], words: &BTreeMap<U256, U256>, number: u64| {
        read.set(0);
        prover.prove::<Infallible>(
            number,
            None,
            |slot| Ok(words.get(&slot).copied().unwrap_or_default()),
            |start, end| {
                read.set(read.get() + end - start);
                Ok(blocks[start as usize..blocks.len().min(end as usize)].to_vec())
            },
        )
    };
    let folds = |p: &Proof, number: u64| {
        p.siblings.iter().enumerate().fold(p.block_hash, |node, (h, s)| {
            let pair = if number >> h & 1 == 1 { [s.0, node.0] } else { [node.0, s.0] };
            keccak256(pair.concat())
        }) == p.root
    };
    for count in [4095, 4096, 9000] {
        let blocks = leaves(B256::repeat_byte(count as u8), count);
        let words = one_record(&blocks);
        for number in [0, 4095, 4096, count - 1] {
            if number < count {
                let proof = ask(&blocks, &words, number).unwrap();
                assert_eq!(proof.block_hash, blocks[number as usize]);
                assert!(folds(&proof, number), "{number} of {count}");
            }
        }
    }
    // Two full subtrees are kept now: only the block's own subtree and the tail are read.
    let mut blocks = leaves(B256::repeat_byte(9000u64 as u8), 9000);
    ask(&blocks, &one_record(&blocks), 0).unwrap();
    assert_eq!(read.get(), 4096 + 9000 - 8192);
    // Block 100 is replaced: the kept root is wrong for the new record and is computed again.
    blocks[100] = B256::repeat_byte(0xee);
    let words = one_record(&blocks);
    let proof = ask(&blocks, &words, 100).unwrap();
    assert_eq!(proof.block_hash, B256::repeat_byte(0xee));
    assert!(folds(&proof, 100));
    // Blocks that disagree with the record, or are missing, give an error and never a path.
    blocks[8500] = B256::ZERO;
    assert_eq!(ask(&blocks, &words, 100), Err(ProofError::RootMismatch { epoch: 2 }));
    blocks.truncate(8600);
    let missing = ProofError::MissingBlocks { start: 8192, end: 9000 };
    assert_eq!(ask(&blocks, &words, 100), Err(missing));
}

/// The words of a registry with one record, over all of `blocks`.
fn one_record(blocks: &[B256]) -> BTreeMap<U256, U256> {
    BTreeMap::from([
        (history_count_slot(), U256::from(blocks.len())),
        (fixed_slot("b1.genesisEpoch"), U256::from(1)),
        (fixed_slot("b1.importedTipEpoch"), U256::from(2)),
        (history_epoch_slot(2, 0), history_node(blocks, 32, 0).into()),
        (history_epoch_slot(2, 1), U256::from(blocks.len())),
    ])
}

/// While one thread computes the kept roots, everybody else is answered at once: with a path if
/// its roots are there already, else with "not ready". The builder stands still here, so a caller
/// that waited for it would never return.
#[test]
fn callers_do_not_wait_for_the_builder() {
    let blocks = &leaves(B256::repeat_byte(7), 3 * 4096 + 5);
    let (words, early) = (&one_record(blocks), &one_record(&blocks[..5000]));
    let ask = |prover: &BlockHistory, words: &BTreeMap<U256, U256>, number| {
        prove(prover, blocks, |slot| words.get(&slot).copied().unwrap_or_default(), number, None)
    };
    let prover = &BlockHistory::default();
    let (reached, arrived) = std::sync::mpsc::channel();
    let (release, released) = std::sync::mpsc::channel::<()>();
    std::thread::scope(|scope| {
        let builder = scope.spawn(move || {
            prover.build::<Infallible>(
                |slot| Ok(words[&slot]),
                |start, end| {
                    if start == 4096 {
                        reached.send(()).unwrap();
                        // Also returns when a failed assertion below drops the sender.
                        let _ = released.recv();
                    }
                    Ok(blocks[start as usize..end as usize].to_vec())
                },
            )
        });
        let release = release;
        arrived.recv().unwrap();
        let callers = [0; 16].map(|_| scope.spawn(move || ask(prover, words, 0)));
        for caller in callers {
            assert_eq!(caller.join().unwrap(), Err(ProofError::NotReady));
        }
        assert_eq!(
            prover.build::<Infallible>(|slot| Ok(words[&slot]), |_, _| unreachable!()),
            Err(ProofError::NotReady)
        );
        // The first subtree is there, which is all an earlier record needs.
        assert_eq!(ask(prover, early, 4999).unwrap().block_hash, blocks[4999]);
        release.send(()).unwrap();
        assert_eq!(builder.join().unwrap(), Ok(()));
    });
    for number in [0, 9000, 3 * 4096 + 4] {
        assert_eq!(ask(prover, words, number).unwrap().block_hash, blocks[number as usize]);
    }
}

/// Without a builder a request computes a few roots itself, meets missing blocks and leaves the
/// rest to the background.
#[test]
fn a_request_computes_only_a_few_roots_itself() {
    let blocks = leaves(B256::repeat_byte(8), 34 * 4096 + 1);
    let words = one_record(&blocks);
    let read = |slot| words.get(&slot).copied().unwrap_or_default();
    let prover = BlockHistory::default();
    let missing = ProofError::MissingBlocks { start: 4096, end: 8192 };
    assert_eq!(prove(&prover, &blocks[..5000], read, 0, None), Err(missing));
    for _ in 0..2 {
        assert_eq!(prove(&prover, &blocks, read, 0, None), Err(ProofError::NotReady));
    }
    // One and twice 16 are there, and the last one is computed for this answer.
    assert_eq!(prove(&prover, &blocks, read, 0, None).unwrap().block_hash, blocks[0]);
    // A chain that doesn't give the recorded root is refused, and the kept roots are dropped.
    let mut wrong = words.clone();
    wrong.insert(history_epoch_slot(2, 0), U256::from(1));
    let read = |slot| wrong.get(&slot).copied().unwrap_or_default();
    let refused = Err(ProofError::RootMismatch { epoch: 2 });
    assert_eq!(prove(&prover, &blocks, read, 0, None), refused);
    assert_eq!(prove(&prover, &blocks, read, 0, None), Err(ProofError::NotReady));
}

/// A registry whose history already has `count` leaves, every frontier word the count needs set.
fn grown(base: &GovernedRegistry, count: u64) -> GovernedRegistry {
    let mut registry = base.clone();
    let mut set = |slot, value| {
        registry.db.insert_account_storage(SEAL_REGISTRY, slot, value).unwrap();
    };
    for height in 0..32 {
        let node = U256::from((count >> height & 1) * (0xabc0 + height));
        set(history_branch_slot(height), node);
    }
    set(history_count_slot(), U256::from(count));
    registry.number = count;
    registry
}

/// Gross gas of the registry's calls in a block, with the append at its cheapest, at its dearest
/// (2^31 - 1 leaves: 31 full subtrees are merged and a new frontier word is written) and with
/// epochs installed, against the allowance the system gas is sized with.
#[test]
fn the_dearest_append_and_epoch_records_stay_within_the_allowance() {
    use crate::update::{
        EPOCH_GAS, HISTORY_GAS_BASE, HISTORY_GAS_PER_EPOCH, REST_GAS_BASE, REST_GAS_PER_EPOCH,
        UPDATE_GAS_BASE,
    };
    let mut base = GovernedRegistry::new();
    base.block(B256::repeat_byte(1), 1, Members::Maximal);
    let dearest = (1 << 31) - 1;
    let mut measured = vec![];
    for (count, epochs) in
        [(1 << 20, 0), (dearest, 0), (1 << 20, 1), (dearest, 1), (1 << 20, 2), (dearest, 2)]
    {
        let mut registry = grown(&base, count);
        let gas = registry.block(B256::repeat_byte(2), epochs, Members::Maximal);
        let total = gas.open + gas.finalize;
        let allowed = UPDATE_GAS_BASE +
            REST_GAS_BASE +
            HISTORY_GAS_BASE +
            (EPOCH_GAS + REST_GAS_PER_EPOCH + HISTORY_GAS_PER_EPOCH) * epochs;
        println!("count {count}, {epochs} epochs: {gas:?}, {total} of {allowed}");
        assert!(total <= allowed);
        measured.push(gas.open);
    }
    // 31 cold reads and hashes; an installed epoch's root reads some of the same words again, warm.
    let extra: Vec<_> = measured.chunks(2).map(|pair| pair[1] - pair[0]).collect();
    println!("the dearest append costs {extra:?} more than one that merges nothing");
    assert!(extra.iter().all(|gas| (70_000..75_000).contains(gas)));

    let mut registry = grown(&base, 1 << 20);
    let blocks = 4096;
    let sum: u64 =
        (0..blocks).map(|_| registry.block(B256::repeat_byte(3), 0, Members::Small).open).sum();
    println!("average open over {blocks} blocks: {}", sum / blocks);
}
