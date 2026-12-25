//! Byte parity with bft-core's `b1-vectors/any-age-v1` corpus
//! (`b1ref/testdata/b1-vectors-anyage.json`, SHA-256 below): verdict, status, charge, output bytes,
//! the portable work counters of valid batches, the exact-gas and gas-1 boundaries, and zero
//! registry reads for structural failures. The same for the fresh flag's vectors
//! (bft-core `testvectors/nb2-fresh-history-v1/flag.json`).
use alloy_primitives::U256;
use reth_unicity_b1::{
    batch::{self, Counters},
    entry_slot, membership, Error, Pins, RegistryRead,
};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;

const CORPUS: &str = include_str!("testdata/b1-vectors-anyage.json");
const CORPUS_SHA256: &str = "a149dd581aba95729421abe354f122249a87ea77b82a901f707fa11a4c428d31";
const FRESH: &str = include_str!("testdata/nb2-fresh-history-v1/flag.json");
const FRESH_SHA256: &str = "5dd814e01732e264544c7c81fb148cf7ccf4e7beb7066c8fecba592e3a497a32";
/// The row of the any-age corpus that calls flags 1 malformed. The flag's vectors have the result
/// that replaces it.
const SUPERSEDED: &str = "enc.header.flags";

fn hex(s: &str) -> Vec<u8> {
    s.as_bytes()
        .chunks(2)
        .map(|p| u8::from_str_radix(core::str::from_utf8(p).unwrap(), 16).unwrap())
        .collect()
}
fn word(s: &str) -> U256 {
    U256::from_be_slice(&hex(s))
}

struct State {
    words: BTreeMap<U256, U256>,
    reads: Vec<U256>,
}
impl RegistryRead for State {
    type Error = ();
    fn sload(&mut self, key: U256) -> Result<U256, ()> {
        self.reads.push(key);
        Ok(*self.words.get(&key).unwrap_or(&U256::ZERO))
    }
}
fn state(pre: &Value) -> State {
    let words = pre["storage"]
        .as_array()
        .unwrap()
        .iter()
        .map(|w| (word(w["slot"].as_str().unwrap()), word(w["value"].as_str().unwrap())))
        .collect();
    State { words, reads: vec![] }
}

#[test]
fn the_corpus_is_the_pinned_file() {
    assert_eq!(format!("{:x}", Sha256::digest(CORPUS.as_bytes())), CORPUS_SHA256);
    assert_eq!(format!("{:x}", Sha256::digest(FRESH.as_bytes())), FRESH_SHA256);
}

#[test]
fn certificate_batch_matches_the_any_age_corpus() {
    let corpus: Value = serde_json::from_str(CORPUS).unwrap();
    let rows = corpus["vectors"].as_array().unwrap();
    let skipped = rows.iter().filter(|v| v["id"] == SUPERSEDED).count();
    assert_eq!(skipped, 1, "the superseded row is there and is the only one left out");
    let checked = check_batches(rows.iter().filter(|v| v["id"] != SUPERSEDED));
    assert!(checked > 150, "only {checked} certificate vectors");
}

#[test]
fn the_fresh_flag_matches_its_vectors() {
    let corpus: Value = serde_json::from_str(FRESH).unwrap();
    let rows = corpus["vectors"].as_array().unwrap();
    assert_eq!(check_batches(rows.iter()), 60);
    let gas = |id: &Value| {
        &rows.iter().find(|v| v["id"] == *id).unwrap_or_else(|| panic!("{id}"))["expected"]["gas"]
    };
    for v in rows.iter().filter(|v| !v["sameGasAs"].is_null()) {
        assert_eq!(&v["expected"]["gas"], gas(&v["sameGasAs"]), "{}", v["id"]);
    }
    let replacement: Vec<_> = rows.iter().filter(|v| v["supersedes"] == SUPERSEDED).collect();
    assert_eq!(replacement.len(), 1);
    // It is the very request the older row sends.
    let older: Value = serde_json::from_str(CORPUS).unwrap();
    let older = older["vectors"].as_array().unwrap().iter().find(|v| v["id"] == SUPERSEDED);
    assert_eq!(replacement[0]["request"], older.unwrap()["request"]);
}

fn check_batches<'a>(rows: impl Iterator<Item = &'a Value>) -> usize {
    let entries: BTreeMap<U256, u64> =
        (0..20).flat_map(|e| (0..11).map(move |f| (entry_slot(e, f), e))).collect();
    let mut failures = Vec::new();
    let mut checked = 0;
    for v in rows {
        if v["op"] != "CERT_BATCH_V2" {
            continue;
        }
        checked += 1;
        let id = v["id"].as_str().unwrap();
        let input = hex(v["request"].as_str().unwrap());
        let pre = &v["preState"];
        let pins = Pins {
            genesis_commitment: word(pre["pinnedGenesisCommitment"].as_str().unwrap()),
            profile_hash: word(pre["pinnedProfileHash"].as_str().unwrap()),
        };
        let want = &v["expected"];
        let mut s = state(pre);
        let mut c = Counters::default();
        let got = batch::run(&input, u64::MAX, &pins, &mut s, Some(&mut c));
        match want["status"].as_str().unwrap() {
            "error" => {
                if !matches!(got, Err(Error::Malformed(_))) || !s.reads.is_empty() {
                    failures.push(format!("{id}: {got:?} reads {}, want malformed", s.reads.len()));
                }
                continue;
            }
            "registry" => {
                if got != Err(Error::Registry) {
                    failures.push(format!("{id}: {got:?}, want Registry"));
                }
                continue;
            }
            _ => {}
        }
        let gas = want["gas"].as_u64().unwrap();
        let valid = want["valid"].as_bool().unwrap();
        match &got {
            Ok(out)
                if out.gas == gas &&
                    out.bytes.as_slice() == hex(want["output"].as_str().unwrap()) &&
                    (out.bytes[63] == 1) == valid => {}
            r => {
                failures.push(format!("{id}: {r:?}, want gas {gas} valid {valid}"));
                continue;
            }
        }
        if let Some(epochs) = v["loadedEpochs"].as_array() {
            // The epochs whose entry words were read, in the order of the first read.
            let mut loaded: Vec<_> =
                s.reads.iter().filter_map(|slot| entries.get(slot).copied()).collect();
            loaded.dedup();
            let want: Vec<u64> = epochs.iter().map(|e| e.as_u64().unwrap()).collect();
            if loaded != want {
                failures.push(format!("{id}: loaded {loaded:?}, want {want:?}"));
            }
        }
        let g = &want["grouping"];
        let d = batch::dimensions(&input).unwrap();
        let dims = [d.c, d.k, d.e, d.s, d.q, d.a, d.p];
        let wanted = ["C", "K", "E", "S", "Q", "A", "P"].map(|k| g[k].as_u64().unwrap());
        if dims != wanted || d.gas() != gas {
            failures
                .push(format!("{id}: dimensions {dims:?} gas {}, want {wanted:?} {gas}", d.gas()));
        }
        if valid {
            let k = &want["counters"];
            let have = [c.claims, c.epoch_loads, c.folds, c.key_parses, c.quorums, c.signatures];
            let need = ["claim", "epoch-load", "fold", "key-parse", "quorum", "signature"]
                .map(|n| k[n].as_u64().unwrap());
            if have != need {
                failures.push(format!("{id}: counters {have:?}, want {need:?}"));
            }
        }
        // The boundary is exact whatever the verdict.
        let mut exact = state(pre);
        if batch::run(&input, gas, &pins, &mut exact, None).is_err() {
            failures.push(format!("{id}: exact gas refused"));
        }
        let mut short = state(pre);
        if batch::run(&input, gas - 1, &pins, &mut short, None) != Err(Error::OutOfGas) {
            failures.push(format!("{id}: gas-1 accepted"));
        }
        if !short.reads.is_empty() && gas - 1 < d.gas() {
            failures.push(format!("{id}: reads {} after the debit failed", short.reads.len()));
        }
    }
    assert!(failures.is_empty(), "{} of {checked}:\n{}", failures.len(), failures.join("\n"));
    checked
}

#[test]
fn membership_matches_the_any_age_corpus() {
    let corpus: Value = serde_json::from_str(CORPUS).unwrap();
    let mut checked = 0;
    for v in corpus["vectors"].as_array().unwrap() {
        if v["op"] != "RSMT_MEMBER_V1" {
            continue;
        }
        checked += 1;
        let id = v["id"].as_str().unwrap();
        let input = hex(v["request"].as_str().unwrap());
        let want = &v["expected"];
        let got = membership::<()>(&input, u64::MAX);
        if want["status"] == "error" {
            assert!(matches!(got, Err(Error::Malformed(_))), "{id}: {got:?}");
            continue;
        }
        let out = got.unwrap_or_else(|e| panic!("{id}: {e:?}"));
        assert_eq!(out.gas, want["gas"].as_u64().unwrap(), "{id}");
        assert_eq!(out.bytes.as_slice(), hex(want["output"].as_str().unwrap()), "{id}");
        assert_eq!(membership::<()>(&input, out.gas - 1), Err(Error::OutOfGas), "{id}: gas-1");
    }
    assert!(checked > 20, "only {checked} membership vectors");
}
