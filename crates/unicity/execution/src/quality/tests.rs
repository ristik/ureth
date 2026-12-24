use super::*;
use crate::{bytes, technical_record_hash, testing, uint, wire};
use alloy_primitives::{b256, hex, keccak256, U256};
use alloy_sol_types::SolCall;
use serde_json::{json, Value};

// Compressed public test points from the shared 16-seat fixture.
fn fixture_keys() -> [[u8; 33]; 32] {
    [
        1, 2, 3, 4, 6, 8, 12, 13, 14, 16, 20, 22, 25, 27, 32, 33, 38, 39, 43, 44, 45, 47, 48, 52,
        56, 57, 59, 61, 63, 64, 66, 69,
    ]
    .map(|x| {
        let mut key = [0; 33];
        key[0] = 2;
        key[32] = x;
        key
    })
}

fn assignment(n: usize) -> Assignment {
    let names =
        ["root", "evm"].map(|role| (0..n).map(|i| format!("{role}-{i}")).collect::<Vec<_>>());
    let keys = fixture_keys();
    let [root, evm] = [0, 1].map(|role| {
        (0..n)
            .map(|i| {
                let node = names[role][i].as_str();
                let key = &keys[2 * i + role];
                Member {
                    id: i as u64 + 1,
                    weight: 1,
                    node,
                    key,
                    node_word: keccak256(node.as_bytes()),
                    key_hash: keccak256(key),
                }
            })
            .collect::<Vec<_>>()
    });
    Assignment::from_projections(&root, &evm).unwrap()
}

fn context(n: usize, profile: u8) -> RecordContext {
    RecordContext {
        profile,
        root_epoch: 1,
        shard_epoch: 0,
        assignment: assignment(n),
        issuance: Issuance::Genesis,
    }
}

fn record(c: &RecordContext, n: usize, counter: u64) -> Vec<u8> {
    let mut summary = vec![c.profile];
    summary.extend(c.root_epoch.to_be_bytes());
    summary.extend(c.shard_epoch.to_be_bytes());
    let round = if let Issuance::Resolution(r) = c.issuance { r.get() } else { 0 };
    summary.extend(round.to_be_bytes());
    summary.extend(c.assignment.digest());
    summary.push(n as u8);
    summary.extend([0; 12]);
    for _ in 0..n {
        summary.extend(hex!("0000 0000 0001 0001 0001 00 00 00000000 00 00"));
    }
    let mut out = vec![0x88];
    for _ in 0..7 {
        uint(&mut out, counter);
    }
    bytes(&mut out, &summary);
    out
}

fn frame(previous: &[u8], current: &[u8]) -> Vec<u8> {
    [&(previous.len() as u16).to_be_bytes()[..], previous, current].concat()
}

fn root(pair: &[u8]) -> RootInputV2 {
    let fixture: Value =
        serde_json::from_str(include_str!("../../testdata/pair-binding-vectors.json")).unwrap();
    let mut root = RootInputV2::from_canonical_cbor(
        &hex::decode(fixture["rootInput"].as_str().unwrap()).unwrap(),
    )
    .unwrap();
    root.technical.stat_hash = sha256(&pair[2..]);
    root.origin.tr_hash = technical_record_hash(&root.technical);
    root.b1_update_hash = sha256(&[1]);
    root.root_records_hash = sha256(&[2]);
    root
}

fn build(root: &RootInputV2, pair: &[u8]) -> Value {
    json!({
        "rootInput": Bytes::from(root.canonical_cbor().unwrap()),
        "transitions": root.transitions.iter().map(|t| Bytes::copy_from_slice(t)).collect::<Vec<_>>(),
        "b1Update": "0x01", "records": "0x02", "pairBinding": "0x03",
        "qualityPair": Bytes::copy_from_slice(pair)
    })
}

fn sealed(root: &RootInputV2, proof: Option<&[u8]>) -> Value {
    let mut input = build(root, &[]);
    input.as_object_mut().unwrap().remove("qualityPair");
    input.as_object_mut().unwrap().remove("transitions");
    let mut tr = Vec::new();
    encode_technical(&mut tr, &root.technical);
    input["witnesses"] = json!(["0x04", Bytes::from(tr)]);
    input["provenance"] = json!("reexec");
    if let Some(raw) = proof {
        input["qualityProof"] = json!(Bytes::copy_from_slice(raw));
    }
    input
}

#[derive(Default)]
struct Log {
    opened: bool,
    gates: usize,
    entries: usize,
    evidence: Option<QualityEvidence>,
    gas: u64,
}

struct Stub<'a> {
    log: &'a mut Log,
    opened: Opened,
    history: History,
    gate: Gate,
    uc_hash: B256,
    reject: bool,
    after_import: Option<u8>,
    completion: Option<Result<Completion, Reason>>,
}

impl<'a> Stub<'a> {
    fn new(log: &'a mut Log, root: &RootInputV2, history: History, path: u8) -> Self {
        let gate = Gate {
            path,
            required: path == 2,
            health: u8::from(path == 3),
            acknowledgedDigest: history.current.assignment.digest(),
            trHash: root.origin.tr_hash,
            rootEpoch: root.origin.root_epoch,
            shardEpoch: root.technical.epoch,
            authorizedRound: root.authorized_round,
            profile: history.current.profile,
            n: 4,
            nowClock: Clock { progress: 600, ucTime: 1200 },
            policyDigest: B256::repeat_byte(7),
        };
        Self {
            log,
            history,
            gate,
            opened: Opened {
                input_commitment: root.input_commitment().unwrap(),
                origin: root.origin_identity().unwrap(),
            },
            uc_hash: root.origin.tr_hash,
            reject: false,
            after_import: None,
            completion: None,
        }
    }
}

impl SystemHook for Stub<'_> {
    fn uc_tr_hash(&self, uc: &[u8]) -> Result<B256, Reason> {
        if uc != [4] {
            return Err(Reason::Mismatch)
        }
        Ok(self.uc_hash)
    }

    fn authenticate_and_open(&mut self, input: Admission<'_>) -> Result<Opened, Reason> {
        assert!(!self.log.opened);
        if self.reject || input.binding != [3] {
            return Err(Reason::Authority)
        }
        self.log.opened = true;
        if let Some(path) = self.after_import {
            assert_eq!(input.records, [2]);
            self.gate.path = path;
            self.gate.required = path == 2;
        }
        Ok(self.opened)
    }

    fn assignment(&mut self) -> Result<Assignment, Reason> {
        assert!(self.log.opened);
        Ok(self.history.current.assignment.clone())
    }

    fn quality_gate(&mut self, origin: B256) -> Result<Bytes, Reason> {
        assert!(self.log.opened);
        assert_eq!(origin, self.opened.origin);
        self.log.gates += 1;
        Ok(self.gate.abi_encode().into())
    }

    fn remaining_gas(&mut self) -> &mut u64 {
        &mut self.log.gas
    }

    fn elect(self, origin: B256, entry: Entry) -> Result<Completion, Reason> {
        assert_eq!(origin, self.opened.origin);
        assert_eq!(self.log.gates, 1);
        assert_eq!(self.log.entries, 0);
        self.log.entries += 1;
        match entry {
            Entry::Ordinary => assert!(!self.gate.required),
            Entry::Service(evidence) => {
                assert!(self.gate.required);
                self.log.evidence = Some(evidence);
            }
        }
        self.completion.unwrap_or_else(|| Ok(Completion::Outcome(self.gate.path.min(3))))
    }
}

fn genesis() -> (Vec<u8>, RootInputV2, History) {
    let current = context(4, 1);
    let r = record(&current, 4, 0);
    let pair = frame(&r, &r);
    let root = root(&pair);
    (pair, root, History { previous: current.clone(), current, known_pair: None })
}

#[test]
fn digest_and_stat_hash_match_native_go_codec() {
    // Independent smoke values from the bft-core codec at e01eb2d58.
    let (raw, _, history) = genesis();
    assert_eq!(raw.len(), 306);
    assert_eq!(
        history.current.assignment.digest(),
        b256!("eede32b198fae5c4e9e77c519d0212e470d16b112ac2849f5d55a06660cede4d")
    );
    let pair = Pair::decode(&raw).unwrap();
    assert_eq!(
        pair.stat_hash(),
        b256!("ae73fdd95696ba83f6dacda83c66accbedddf4910d8670db66fc629446f461e3")
    );
    assert_ne!(pair.stat_hash(), sha256(&raw));
    assert_eq!(pair.previous_bytes(), pair.current_bytes());
}

#[test]
fn lengths_and_canonical_forms_are_checked_on_both_sides() {
    let (raw, _, _) = genesis();
    let r = &raw[2..154];
    for len in 0..raw.len() {
        assert_eq!(Pair::decode(&raw[..len]).unwrap_err(), Error::Frame(Reason::Length));
    }
    for prefix in [0u16, 151, 153, 426, u16::MAX] {
        let mut bad = raw.clone();
        bad[..2].copy_from_slice(&prefix.to_be_bytes());
        assert_eq!(Pair::decode(&bad).unwrap_err(), Error::Frame(Reason::Length));
    }
    assert!(Pair::decode(&[0; 853]).is_err());
    let mut malformed = vec![
        [&[0x98, 8][..], &r[1..]].concat(),
        [&[0x88, 0x18, 0][..], &r[2..]].concat(),
        [&r[..8], &[0x59, 0, 142], &r[10..]].concat(),
        [r, &[0]].concat(),
    ];
    for (offset, value) in [
        (0, 0x87),
        (0, 0x89),
        (0, 0x9f),
        (1, 0x20),
        (1, 0xf9),
        (1, 0xc0),
        (8, 0x5f),
        (8, 0x78),
        (9, 141),
        (9, 143),
        (10, 0),
        (67, 3),
        (67, 5),
        (67, 17),
    ] {
        let mut bad = r.to_vec();
        bad[offset] = value;
        malformed.push(bad);
    }
    for bad in malformed {
        for data in [frame(&bad, r), frame(r, &bad)] {
            assert!(matches!(Pair::decode(&data), Err(Error::Record(_))));
        }
    }
}

#[test]
fn row_invariants_and_weight_checks_are_separate() {
    let (raw, root, history) = genesis();
    let r = &raw[2..154];
    // Offsets relative to the start of the summary. All counters have one-byte encodings.
    let check = |changes: &[(usize, u8)]| {
        let mut current = r.to_vec();
        for &(i, v) in changes {
            current[10 + i] = v;
        }
        let raw = frame(r, &current);
        Pair::decode(&raw)?.verify(&root, &history)
    };
    for bad in [
        &[(59, 33)][..],
        &[(68, 1)],
        &[(69, 16)],
        &[(67, 1)],
        &[(71, 1)],
        &[(75, 0)],
        &[(75, 2)],
        &[(77, 0), (79, 2)],
        &[(73, 1), (77, 0)],
        &[(80, 9)],
        &[(81, 1)],
        &[(80, 1)],
        &[(85, 1)],
        &[(86, 9)],
        &[(87, 1)],
        &[(59, 4), (73, 2), (75, 4)],
        &[(59, 4), (73, 3), (75, 4), (77, 2), (79, 3)],
    ] {
        assert_eq!(check(bad), Err(Error::Record(Reason::Bounds)), "{bad:?}");
    }
    for bad in [
        &[(59, 1)][..],
        &[(69, 15)],
        &[(59, 4), (67, 5)],
        &[(59, 4), (67, 2), (73, 1)],
        &[(80, 1), (85, 5)],
        &[(80, 1), (85, 1)],
    ] {
        assert_eq!(check(bad), Err(Error::Context(Reason::Bounds)), "{bad:?}");
    }
}

#[test]
fn counted_members_must_be_measured_and_hold_a_majority() {
    // Profile 1 has windows of 8 turns and needs 4. All votes and EVM turns are good.
    let mut current = context(4, 1);
    current.issuance = Issuance::Resolution(NonZeroU64::new(10).unwrap());
    let evidence = |samples: u8, counted: u16, changes: &[(usize, usize, u8)]| {
        let mut r = record(&current, 4, 0);
        let summary = &mut r[10..];
        summary[59] = samples;
        summary[67] = 4;
        summary[68..70].copy_from_slice(&counted.to_be_bytes());
        for row in summary[70..].as_chunks_mut::<18>().0 {
            // Six of eight root turns, so nobody is healthy on root duty.
            row.copy_from_slice(&hex!("001f 0007 0008 0001 0001 08 06 00000001 08 07"));
        }
        for &(i, at, value) in changes {
            summary[70 + 18 * i + at] = value;
        }
        let data = frame(&r, &r);
        let pair = Pair::decode(&data)?;
        pair.current.bind(&current.assignment)?;
        Ok(pair.current.counted)
    };
    let refused = Err(Error::Context(Reason::Bounds));
    for (counted, changes, expected) in [
        (0, &[][..], Ok(0)),
        (0b0111, &[], Ok(0b0111)),
        (0b1110, &[], Ok(0b1110)),
        (0b1111, &[], Ok(0b1111)),
        // Exactly half of the weight.
        (0b0011, &[], refused),
        (0b1_0111, &[], Err(Error::Record(Reason::Bounds))),
        // Two healthy members are no majority. Three are, so no mask is needed.
        (0b0111, &[(0, 11, 7), (1, 11, 7)], Ok(0b0111)),
        (0b0111, &[(0, 11, 7), (1, 11, 7), (3, 11, 7)], refused),
        // A healthy member needs enough root turns.
        (0b0111, &[(0, 11, 7), (1, 11, 7), (3, 10, 3), (3, 11, 3), (3, 15, 0)], Ok(0b0111)),
        // Three quarters of the votes, for a member that is named and for one that is not.
        (0b0111, &[(0, 3, 3), (0, 5, 4)], refused),
        (0b1110, &[(0, 3, 3), (0, 5, 4)], Ok(0b1110)),
        // EVM turns: too many misses, too few turns.
        (0b0111, &[(0, 17, 6)], refused),
        (0b0111, &[(0, 16, 3), (0, 17, 3)], refused),
        (0b0111, &[(0, 16, 4), (0, 17, 4)], Ok(0b0111)),
        // Poor root duty: at least four misses and at most half the turns good, before
        // collectors with more than a third of the weight.
        (0b0111, &[(0, 11, 4), (0, 15, 2)], refused),
        (0b0111, &[(0, 11, 4), (0, 15, 1)], Ok(0b0111)),
        (0b0111, &[(0, 11, 5), (0, 15, 2)], Ok(0b0111)),
        (0b0111, &[(0, 10, 6), (0, 11, 3), (0, 15, 2)], Ok(0b0111)),
    ] {
        assert_eq!(evidence(32, counted, changes), expected, "{counted:#b} {changes:?}");
    }
    // Votes are measured only over a full window of 32 blocks.
    assert_eq!(evidence(31, 0, &[]), Ok(0));
    assert_eq!(evidence(31, 0b0111, &[]), refused);
}

#[test]
fn counted_members_precede_the_rows_in_the_election_call() {
    let (raw, root, history) = genesis();
    let mut log = Log { gas: 88_896, ..Default::default() };
    let input: SealBuildInput = serde_json::from_value(build(&root, &raw)).unwrap();
    input.execute(Stub::new(&mut log, &root, history, 2)).unwrap();
    let mut evidence = log.evidence.unwrap();
    evidence.collectorWeight = 3;
    evidence.counted = 0x8001;
    let call = electWithQualityCall { origin: evidence.origin, evidence }.abi_encode();
    let signature = "electWithQuality(bytes32,(bytes32,bytes32,bytes32,uint64,uint8,uint64,uint64,\
        uint64,bytes32,uint8,uint16,uint64,uint16,(uint16,uint16,uint16,uint16,uint16,uint8,uint8,\
        uint32,uint8,uint8)[]))";
    assert_eq!(call[..4], keccak256(signature)[..4]);
    let word = |i: usize| U256::from_be_slice(&call[4 + 32 * i..][..32]);
    // Origin and the offset of the evidence, its 14 words, the row count and four rows of ten.
    assert_eq!(call.len(), 4 + 32 * (2 + 14 + 1 + 40));
    assert_eq!([word(1), word(13), word(14)], [64, 3, 0x8001].map(U256::from));
    assert_eq!([word(15), word(16)], [14 * 32, 4].map(U256::from));
}

#[test]
fn execution_does_not_consult_local_history() {
    let (raw, root, mut history) = genesis();
    history.previous = context(7, 2);
    history.known_pair = Some(Bytes::from_static(b"unrelated local history"));
    assert!(Pair::decode(&raw).unwrap().verify(&root, &history).is_err());
    let input: SealBuildInput = serde_json::from_value(build(&root, &raw)).unwrap();
    let mut log = Log { gas: 88_896, ..Default::default() };
    input.execute(Stub::new(&mut log, &root, history, 2)).unwrap();
    assert_eq!(log.entries, 1);
}

#[test]
fn only_service_emits_and_requires_the_identical_proof() {
    let (raw, root, history) = genesis();
    for path in 0..=4 {
        let input: SealBuildInput = serde_json::from_value(build(&root, &raw)).unwrap();
        let mut log = Log { gas: 88_896, ..Default::default() };
        let reply = input.execute(Stub::new(&mut log, &root, history.clone(), path)).unwrap();
        let reply = serde_json::to_value(reply).unwrap();
        assert_eq!(reply["witnesses"], json!([]));
        assert_eq!(reply["pairBinding"], "0x03");
        assert_eq!(reply.get("qualityProof").is_some(), path == 2);
        if path == 2 {
            assert_eq!(reply["qualityProof"], json!(Bytes::copy_from_slice(&raw)));
        }
        assert_eq!(log.gas, if path == 2 { 0 } else { 88_896 });
        assert_eq!(log.entries, 1);
        for proof in [None, Some(raw.as_slice())] {
            let wire = sealed(&root, proof);
            let input: SealCompanion = serde_json::from_value(wire.clone()).unwrap();
            assert_eq!(serde_json::to_value(&input).unwrap(), wire);
            for cold in [false, true] {
                let mut h = history.clone();
                h.known_pair = (!cold).then(|| Bytes::copy_from_slice(&raw));
                let mut replay = Log { gas: 88_896, ..Default::default() };
                let result = input.execute(Stub::new(&mut replay, &root, h, path));
                match (path, proof) {
                    (2, None) => assert_eq!(result, Err(Error::Proof(Reason::Missing))),
                    (2, Some(_)) | (_, None) => {
                        result.unwrap();
                        assert_eq!(log.evidence, replay.evidence);
                        assert_eq!(log.gas, replay.gas);
                    }
                    (_, Some(_)) => assert_eq!(result, Err(Error::Proof(Reason::Extra))),
                }
                assert_eq!(replay.gates, 1);
                assert_eq!(replay.entries, usize::from((path == 2) == proof.is_some()));
            }
        }
    }
}

#[test]
fn strict_governed_envelopes_cannot_cross_routes() {
    let (raw, root, _) = genesis();
    let b = build(&root, &raw);
    let s = sealed(&root, Some(&raw));
    assert!(serde_json::from_value::<wire::SealBuildInput>(b.clone()).is_ok());
    assert!(serde_json::from_value::<wire::SealCompanion>(s.clone()).is_ok());
    for (wire, field, other) in
        [(&b, "qualityPair", "qualityProof"), (&s, "qualityProof", "qualityPair")]
    {
        let accepts = |json: &str| {
            if field == "qualityPair" {
                serde_json::from_str::<SealBuildInput>(json).is_ok()
            } else {
                serde_json::from_str::<SealCompanion>(json).is_ok()
            }
        };
        let good = wire.to_string();
        assert!(accepts(&good));
        for key in [field, other, "unknown", "rootInput"] {
            let duplicate = format!(r#"{{"{key}":{},{}"#, wire[field], &good[1..]);
            assert!(!accepts(&duplicate));
        }
        let mut bad = wire.clone();
        bad.as_object_mut().unwrap().remove(field);
        assert_eq!(accepts(&bad.to_string()), field == "qualityProof");
        let digits = hex::encode(&raw);
        for value in [
            Value::Null,
            json!("0x"),
            json!([]),
            json!(digits),
            json!(format!("0X{digits}")),
            json!(format!("0x{digits}1")),
            json!(format!("0x{digits}xx")),
            json!(format!("0x0x{digits}")),
            json!(format!("0x{}", "ab".repeat(305))),
            json!(format!("0x{}", "ab".repeat(853))),
        ] {
            bad[field] = value;
            assert!(!accepts(&bad.to_string()));
        }
        for key in ["rootInput", "records", "b1Update", "pairBinding"] {
            let mut bad = wire.clone();
            bad[key] = json!("0x");
            assert!(!accepts(&bad.to_string()));
        }
    }
    for witnesses in
        [json!([]), json!(["0x04"]), json!(["0x04", "0x01", "0x02"]), json!(["0x", "0x01"])]
    {
        let mut bad = s.clone();
        bad["witnesses"] = witnesses;
        assert!(serde_json::from_value::<SealCompanion>(bad).is_err());
    }
    let mut bad = b.clone();
    bad["transitions"] = json!(["0x01", "0x02"]);
    assert!(serde_json::from_value::<SealBuildInput>(bad).is_err());
    let mut raw = raw;
    raw[3] = 1;
    let a: SealBuildInput = serde_json::from_value(b).unwrap();
    let other: SealBuildInput = serde_json::from_value(build(&root, &raw)).unwrap();
    assert_ne!(a, other);
}

#[test]
fn sealed_witness_is_checked_before_the_origin_and_uc() {
    let (raw, root, history) = genesis();
    let mut trailing = Vec::new();
    encode_technical(&mut trailing, &root.technical);
    trailing.push(0);
    let mut changed = root.technical.clone();
    changed.stat_hash = B256::ZERO;
    let mut wrong_stat = Vec::new();
    encode_technical(&mut wrong_stat, &changed);
    changed.stat_hash = root.technical.stat_hash;
    changed.round += 1;
    let mut wrong_round = Vec::new();
    encode_technical(&mut wrong_round, &changed);
    for (bytes, expected) in [
        (trailing, Error::TrHash(Reason::Canonical)),
        (wrong_stat, Error::StatHash),
        (wrong_round, Error::TrHash(Reason::Mismatch)),
    ] {
        let mut data = sealed(&root, Some(&raw));
        data["witnesses"][1] = json!(Bytes::from(bytes));
        let input: SealCompanion = serde_json::from_value(data).unwrap();
        let mut log = Log::default();
        let host = Stub::new(&mut log, &root, history.clone(), 2);
        assert_eq!(input.execute(host), Err(expected));
        assert!(!log.opened);
        assert_eq!((log.gates, log.entries), (0, 0));
    }
}

#[test]
fn first_refusal_precedes_authentication_gate_and_containment() {
    let (raw, root, history) = genesis();
    let mut log = Log::default();
    let mut data = raw.clone();
    for (at, value, expected) in [
        (0, 1, Error::Frame(Reason::Length)),
        (2, 0x87, Error::Record(Reason::Canonical)),
        (3, 1, Error::StatHash),
    ] {
        data.copy_from_slice(&raw);
        data[at] = value;
        let mut host = Stub::new(&mut log, &root, history.clone(), 1);
        host.reject = true;
        host.uc_hash = B256::ZERO;
        let input: SealCompanion = serde_json::from_value(sealed(&root, Some(&data))).unwrap();
        assert_eq!(input.execute(host), Err(expected));
        let input: SealBuildInput = serde_json::from_value(build(&root, &data)).unwrap();
        assert_eq!(
            input.execute(Stub::new(&mut log, &root, history.clone(), 1)).unwrap_err(),
            expected
        );
    }
    let mut canonical = sealed(&root, Some(&raw));
    let input: SealCompanion = serde_json::from_value(canonical.clone()).unwrap();
    canonical["witnesses"].as_array_mut().unwrap().swap(0, 1);
    let swapped: SealCompanion = serde_json::from_value(canonical).unwrap();
    assert_eq!(
        swapped.execute(Stub::new(&mut log, &root, history.clone(), 2)),
        Err(Error::TrHash(Reason::Canonical))
    );
    let mut stub = Stub::new(&mut log, &root, history.clone(), 2);
    stub.uc_hash = B256::ZERO;
    assert_eq!(input.execute(stub), Err(Error::TrHash(Reason::Mismatch)));
    let mut stub = Stub::new(&mut log, &root, history.clone(), 2);
    stub.reject = true;
    assert_eq!(input.execute(stub), Err(Error::Certificate(Reason::Authority)));
    assert!(!log.opened);
    for field in ["b1Update", "records", "pairBinding"] {
        let mut bad = sealed(&root, Some(&raw));
        bad[field] = json!("0x99");
        let bad: SealCompanion = serde_json::from_value(bad).unwrap();
        assert!(matches!(
            bad.execute(Stub::new(&mut log, &root, history.clone(), 2)),
            Err(Error::Certificate(_))
        ));
    }
    let mut stub = Stub::new(&mut log, &root, history, 2);
    stub.opened.origin = B256::ZERO;
    assert_eq!(input.execute(stub), Err(Error::Certificate(Reason::Mismatch)));
    assert_eq!((log.gates, log.entries), (0, 0));
}

#[test]
fn post_import_decision_and_checked_gate_abi() {
    let (raw, root, history) = genesis();
    for (before, after) in [(1, 2), (2, 0)] {
        let mut log = Log { gas: 88_896, ..Default::default() };
        let mut stub = Stub::new(&mut log, &root, history.clone(), before);
        stub.after_import = Some(after);
        let b: SealBuildInput = serde_json::from_value(build(&root, &raw)).unwrap();
        let reply = serde_json::to_value(b.execute(stub).unwrap()).unwrap();
        assert_eq!(reply.get("qualityProof").is_some(), after == 2);
    }
    let mut log = Log::default();
    let mut abi = Stub::new(&mut log, &root, history.clone(), 2).gate.abi_encode();
    assert_eq!(Gate::checked(&abi[..415], &root), Err(Error::Gate(Reason::Length)));
    abi[0] = 1;
    assert_eq!(Gate::checked(&abi, &root), Err(Error::Gate(Reason::Canonical)));
    for index in 0..10 {
        let mut log = Log { gas: 88_896, ..Default::default() };
        let mut stub = Stub::new(&mut log, &root, history.clone(), 2);
        let gate = &mut stub.gate;
        match index {
            0 => gate.required = false,
            1 => gate.path = 5,
            2 => gate.health = 1,
            3 => gate.trHash = B256::ZERO,
            4 => gate.rootEpoch += 1,
            5 => gate.shardEpoch += 1,
            6 => gate.authorizedRound += 1,
            7 => gate.acknowledgedDigest = B256::ZERO,
            8 => gate.profile = 2,
            _ => gate.n = 5,
        }
        let input: SealCompanion = serde_json::from_value(sealed(&root, Some(&raw))).unwrap();
        let expected =
            if index < 7 { Error::Gate(Reason::Mismatch) } else { Error::Proof(Reason::Mismatch) };
        assert_eq!(input.execute(stub), Err(expected));
        assert_eq!(log.entries, 0);
    }
}

#[test]
fn shard_handoff_uses_authorizing_epoch_and_exact_historical_roster() {
    let previous = context(5, 2);
    let mut current = context(4, 1);
    current.root_epoch = 3;
    current.shard_epoch = 2;
    current.issuance = Issuance::Reset([0; 7]);
    let raw = frame(&record(&previous, 5, 0), &record(&current, 4, 0));
    let mut root = root(&raw);
    root.origin.root_epoch = 3;
    testing::rotate(&mut root, testing::genesis_assignment());
    assert_ne!(root.certified_epoch, root.technical.epoch);
    let history = History { previous, current, known_pair: Some(Bytes::copy_from_slice(&raw)) };
    let mut log = Log { gas: 100_000, ..Default::default() };
    let input: SealBuildInput = serde_json::from_value(build(&root, &raw)).unwrap();
    input.execute(Stub::new(&mut log, &root, history.clone(), 2)).unwrap();
    let e = log.evidence.unwrap();
    assert_eq!((e.shardEpoch, e.rootEpoch, e.n, e.rows.len()), (2, 3, 4, 4));
    let pair = Pair::decode(&raw).unwrap();
    for i in 0..5 {
        let mut h = history.clone();
        match i {
            0 => h.previous.profile = 1,
            1 => h.previous.assignment = h.current.assignment.clone(),
            2 => h.current.shard_epoch = root.certified_epoch,
            3 => h.current.root_epoch = 1,
            _ => h.known_pair = Some(Bytes::from_static(&[1])),
        }
        assert_eq!(pair.verify(&root, &h), Err(Error::Context(Reason::Mismatch)));
    }
}

#[test]
fn empty_reset_differs_from_zero_qc_turns_and_reissues_keep_first_round() {
    let previous = context(4, 1);
    let mut current = previous.clone();
    current.root_epoch = 2;
    current.issuance = Issuance::Reset([11; 7]);
    let old = record(&previous, 4, 0);
    let reset = record(&current, 4, 11);
    let pair = frame(&old, &reset);
    let mut input = root(&pair);
    input.origin.root_epoch = 2;
    let mut h = History { previous, current, known_pair: None };
    Pair::decode(&pair).unwrap().verify(&input, &h).unwrap();
    h.current.issuance = Issuance::Reset([0; 7]);
    assert_eq!(
        Pair::decode(&pair).unwrap().verify(&input, &h),
        Err(Error::Context(Reason::Mismatch))
    );
    h.current.issuance = Issuance::Resolution(NonZeroU64::new(9).unwrap());
    assert_eq!(Pair::decode(&pair).unwrap().verify(&input, &h), Err(Error::Context(Reason::Stale)));
    let mut next = record(&h.current, 4, 11);
    next[90..98].copy_from_slice(&hex!("0100000000010101"));
    let data = frame(&old, &next);
    let mut input = root(&data);
    input.origin.root_epoch = 2;
    let pair = Pair::decode(&data).unwrap();
    for seal in [9, 10, 100] {
        input.origin.root_round = seal;
        pair.verify(&input, &h).unwrap();
    }
    input.origin.root_round = 8;
    assert_eq!(pair.verify(&input, &h), Err(Error::Context(Reason::Stale)));
}

#[test]
fn maximum_gas_exact_quorum_and_full_width_fields() {
    let mut current = context(16, 2);
    current.issuance = Issuance::Resolution(NonZeroU64::new(10).unwrap());
    let mut r = record(&current, 16, u64::MAX);
    assert_eq!(r.len(), 425);
    let summary = &mut r[67..];
    summary[58..60].copy_from_slice(&1024u16.to_be_bytes());
    summary[67] = 9;
    for (i, row) in summary[70..].as_chunks_mut::<18>().0.iter_mut().enumerate() {
        if i < 11 {
            row.copy_from_slice(&hex!("0400 03fe 03ff 03ff 0400 40 3f 00000010 40 40"));
        }
    }
    let data = frame(&r, &r);
    let root = root(&data);
    let h = History { previous: current.clone(), current, known_pair: None };
    let s: SealCompanion = serde_json::from_value(sealed(&root, Some(&data))).unwrap();
    for gas in [169_631, 169_632] {
        let mut log = Log { gas, ..Default::default() };
        let mut host = Stub::new(&mut log, &root, h.clone(), 2);
        host.gate.n = 16;
        let result = s.execute(host);
        if gas < 169_632 {
            assert_eq!(result, Err(Error::Proof(Reason::Bounds)));
            assert_eq!(log.entries, 0);
        } else {
            result.unwrap();
            assert_eq!(log.gas, 0);
            let e = log.evidence.unwrap();
            assert_eq!(e.rows[0].lowerNum, 1022);
            assert_eq!(e.rows[0].rootSuccesses, 63);
            assert_eq!(e.rows[0].nextCollectorWeight, 16);
            assert_eq!(e.rows[0].evmSuccesses, 64);
            assert_eq!(e.samples, 1024);
        }
    }
    r[137..139].copy_from_slice(&1023u16.to_be_bytes());
    assert_eq!(
        Pair::decode(&frame(&r, &r)).unwrap().verify(&root, &h),
        Err(Error::Context(Reason::Bounds))
    );
}

#[test]
fn binding_preimages_roles_and_total_are_checked() {
    let nodes = ["a", "b", "c", "d", "e", "f", "g", "h"];
    let keys = fixture_keys();
    let [root, evm] = [0, 4].map(|base| {
        [0, 1, 2, 3].map(|i| {
            let node = nodes[base + i];
            let key = &keys[base + i];
            Member {
                id: i as u64 + 1,
                weight: 16_384,
                node,
                key,
                node_word: keccak256(node),
                key_hash: keccak256(key),
            }
        })
    });
    assert!(Assignment::from_projections(&root, &evm).is_ok());
    let mut invalid = [0xff; 33];
    invalid[0] = 2;
    for case in 0..11 {
        let (mut r, mut e) = (root.clone(), evm.clone());
        match case {
            0 => r[1].id = 0,
            1 => e[0].weight -= 1,
            2 => e[1].node_word = B256::ZERO,
            3 => r[0].key_hash = B256::ZERO,
            4 => {
                r[0].weight += 1;
                e[0].weight += 1;
            }
            5 => e[1] = r[1].clone(),
            6 => {
                r.swap(0, 1);
                e.swap(0, 1);
            }
            7 => {
                r[0].id = 0;
                e[0].id = 0;
            }
            8 => {
                e[0].key = &invalid;
                e[0].key_hash = keccak256(invalid);
            }
            9 => {
                e[0].node = r[1].node;
                e[0].node_word = r[1].node_word;
            }
            _ => {
                e[0].key = r[1].key;
                e[0].key_hash = r[1].key_hash;
            }
        }
        assert!(Assignment::from_projections(&r, &e).is_err());
    }
}

#[test]
fn service_proof_survives_no_candidate_and_contained_fault_but_never_a_skipped_entry() {
    let (raw, root, history) = genesis();
    for completion in [
        Ok(Completion::Outcome(0)),
        Ok(Completion::Outcome(1)),
        Ok(Completion::Outcome(2)),
        Ok(Completion::Outcome(3)),
        Ok(Completion::ContainedFault),
        Err(Reason::Authority),
    ] {
        let mut log = Log { gas: 88_896, ..Default::default() };
        let mut host = Stub::new(&mut log, &root, history.clone(), 2);
        host.completion = Some(completion);
        let request: SealBuildInput = serde_json::from_value(build(&root, &raw)).unwrap();
        let result = request.execute(host);
        match completion {
            Ok(Completion::Outcome(2 | 3) | Completion::ContainedFault) => assert_eq!(
                serde_json::to_value(result.unwrap()).unwrap()["qualityProof"],
                json!(Bytes::copy_from_slice(&raw))
            ),
            _ => assert!(matches!(result, Err(Error::Output(_)))),
        }
        assert_eq!((log.gates, log.entries, log.gas), (1, 1, 0));
    }
}

mod vectors;

mod host;
