//! Consume the shared corpus verbatim. The codec/window corpus supplies no UC, root input or
//! gate. Exercise its bytes through the system hook with those external dependencies stubbed.

use super::*;
use alloy_primitives::FixedBytes;

const SOURCE: &[u8] = include_bytes!("../../../testdata/validator_quality/cases.json");
const VECTORS: &[u8] = include_bytes!("../../../testdata/validator_quality/vectors.json");
const MANIFEST: &[u8] = include_bytes!("../../../testdata/validator_quality/manifest.json");

fn number(value: &Value) -> u64 {
    value.as_str().unwrap().parse().unwrap()
}

fn binary(value: &Value) -> Bytes {
    value.as_str().unwrap().parse().unwrap()
}

fn roster(seats: &Value, bindings: &Value) -> Result<Assignment, Error> {
    let seats = seats.as_array().unwrap();
    let bindings = bindings.as_array().unwrap();
    let keys = bindings
        .iter()
        .map(|b| {
            ["rootKey", "evmKey"].map(|k| b[k].as_str().unwrap().parse::<FixedBytes<33>>().unwrap())
        })
        .collect::<Vec<_>>();
    let [roots, evms] = ["root", "evm"].map(|role| {
        seats
            .iter()
            .map(|seat| {
                let i = bindings.iter().position(|b| b["id"] == seat["id"]).unwrap();
                Member {
                    id: number(&seat["id"]),
                    weight: number(&seat["weight"]),
                    node: bindings[i][format!("{role}NodeID")].as_str().unwrap(),
                    key: &keys[i][usize::from(role == "evm")].0,
                    node_word: seat[format!("{role}NodeWord")].as_str().unwrap().parse().unwrap(),
                    key_hash: seat[format!("{role}KeyHash")].as_str().unwrap().parse().unwrap(),
                }
            })
            .collect::<Vec<_>>()
    });
    Assignment::from_projections(&roots, &evms)
}

// Read issuance and roster changes from the input trace independently of the encoded summaries.
fn history(input: &Value) -> History {
    let events = input["history"].as_array().unwrap();
    let old = &input["old"];
    let earlier = &input["context"]["previousSeats"];
    let first = if earlier.is_null() { old } else { earlier };
    let context = |event: &Value, seats: &Value, issuance| RecordContext {
        profile: number(&input["policy"]["profile"]) as u8,
        root_epoch: number(&event["rootEpoch"]),
        shard_epoch: number(&event["shardEpoch"]),
        assignment: roster(seats, &input["bindings"]).unwrap(),
        issuance,
    };
    let mut current = context(&events[0], first, Issuance::Genesis);
    let mut previous = current.clone();
    for event in &events[1..] {
        if event["kind"] == "reset" {
            let counters = if number(&event["shardEpoch"]) == current.shard_epoch {
                std::array::from_fn(|i| number(&input["context"]["counters"][i]))
            } else {
                [0; 7]
            };
            let next = context(event, old, Issuance::Reset(counters));
            if next.shard_epoch != current.shard_epoch {
                previous = current;
            }
            current = next;
        } else if event["kind"] == "ordinary" &&
            matches!(event["resolution"].as_str(), Some("block" | "impossible" | "timeout"))
        {
            current.issuance =
                Issuance::Resolution(NonZeroU64::new(number(&event["round"])).unwrap());
        }
    }
    History { previous, current, known_pair: None }
}

fn check_evidence(e: &QualityEvidence, expected: &Value, root: &RootInputV2) {
    // The model's absent root-input stage uses zero origin. The stub opens a real V2 identity.
    assert_eq!(expected["origin"], json!(B256::ZERO));
    assert_eq!(e.origin, root.origin_identity().unwrap());
    assert_eq!(expected["trHash"], json!(e.trHash));
    assert_eq!(expected["statHash"], json!(e.statHash));
    assert_eq!(expected["assignmentDigest"], json!(e.assignmentDigest));
    macro_rules! fields {
        ($actual:ident, $want:ident, $($field:ident),+) => {
            $(assert_eq!($want[stringify!($field)], $actual.$field.to_string());)+
        };
    }
    fields!(
        e,
        expected,
        authorizedRound,
        profile,
        rootEpoch,
        shardEpoch,
        observationRound,
        n,
        samples,
        collectorWeight,
        counted
    );
    let rows = expected["rows"].as_array().unwrap();
    assert_eq!(rows.len(), e.rows.len());
    for (row, want) in e.rows.iter().zip(rows) {
        fields!(
            row,
            want,
            inclusions,
            lowerNum,
            lowerDen,
            upperNum,
            upperDen,
            rootTurns,
            rootSuccesses,
            nextCollectorWeight,
            evmTurns,
            evmSuccesses
        );
    }
}

fn run(input: &Value, expected: &Value) -> Result<(), Error> {
    let auth = &input["authorization"];
    // A refused assignment has no encoded records to pass to the hook.
    if auth["previous"].is_null() && expected["pair"].is_null() {
        roster(&input["old"], &input["bindings"])?;
        panic!("accepted assignment without a record pair")
    }
    let raw = if auth["previous"].is_null() {
        binary(&expected["pair"])
    } else {
        frame(&binary(&auth["previous"]), &binary(&auth["current"])).into()
    };
    let pair = Pair::decode(&raw)?;
    let mut root = root(&raw);
    root.network_id = number(&auth["networkId"]);
    root.origin.network_id = root.network_id;
    root.partition_id = number(&auth["partitionId"]);
    root.shard_id = binary(&auth["shardId"]).to_vec();
    root.origin.root_round = number(&auth["sealRound"]);
    root.origin.root_epoch = number(&auth["rootEpoch"]);
    root.authorized_round = number(&auth["authorizedRound"]);
    root.authorized_epoch = number(&auth["authorizedEpoch"]);
    root.certified_epoch = root.authorized_epoch;
    root.origin.input_record.epoch = root.certified_epoch;
    root.technical.round = root.authorized_round;
    root.technical.epoch = root.authorized_epoch;
    root.technical.leader = input["bindings"][0]["evmNodeID"].as_str().unwrap().into();
    root.technical.fee_hash = B256::ZERO;
    // An override changes only the wire witness. Decode it in the sealed reader.
    if !auth["tr"].is_null() {
        root.origin.tr_hash = technical_record_hash(&root.technical);
        let mut data = sealed(&root, Some(&raw));
        data["witnesses"][1] = auth["tr"].clone();
        let companion: SealCompanion = serde_json::from_value(data).unwrap();
        let mut log = Log::default();
        let result = companion.execute(Stub::new(&mut log, &root, history(input), 2));
        assert!(!log.opened);
        assert_eq!((log.gates, log.entries), (0, 0));
        return result
    }
    let tr = &expected["tr"];
    if !tr.is_null() {
        let bytes = binary(tr);
        let mut reader = wire::Decoder::new(&bytes);
        root.technical = wire::decode_technical(&mut reader).unwrap();
        reader.finish().unwrap();
        let mut encoded = Vec::new();
        encode_technical(&mut encoded, &root.technical);
        assert_eq!(encoded, bytes);
    }
    root.origin.tr_hash = technical_record_hash(&root.technical);
    let history = history(input);
    // Shared vectors also cover the paired Go node's history-dependent checks.
    // Run that reference predicate only here, outside the execution reader.
    pair.verify(&root, &history)?;
    let installed = &history.current.assignment;
    let (healthy, _) = pair.current.service(installed);
    let assessment = &expected["assessment"];
    assert_eq!(assessment["healthy"], healthy.to_string());
    let pause = !installed.majority(healthy) && pair.current.counted == 0;
    assert_eq!(assessment["mode"] == "Hold", pause);
    let mut log = Log { gas: 169_632, ..Default::default() };
    let n = input["old"].as_array().unwrap().len() as u8;
    let mut host = Stub::new(&mut log, &root, history.clone(), 2);
    host.gate.n = n;
    let request: SealBuildInput = serde_json::from_value(build(&root, &raw)).unwrap();
    let reply = serde_json::to_value(request.execute(host)?).unwrap();
    assert_eq!(reply["qualityProof"], expected["pair"]);
    assert_eq!(binary(&expected["previous"]).as_ref(), pair.previous_bytes());
    assert_eq!(binary(&expected["current"]).as_ref(), pair.current_bytes());
    assert_eq!(expected["previousHash"], json!(sha256(pair.previous_bytes())));
    assert_eq!(expected["currentHash"], json!(sha256(pair.current_bytes())));
    assert_eq!(expected["statHash"], json!(pair.stat_hash()));
    assert_eq!(expected["trHash"], json!(root.origin.tr_hash));
    assert_eq!(expected["assignmentDigest"], json!(pair.current.digest));
    assert_eq!(sha256(&binary(&expected["assignmentPreimage"])), pair.current.digest);
    check_evidence(log.evidence.as_ref().unwrap(), &expected["evidence"], &root);
    let mut replay = Log { gas: 169_632, ..Default::default() };
    let mut host = Stub::new(&mut replay, &root, history, 2);
    host.gate.n = n;
    let companion: SealCompanion = serde_json::from_value(sealed(&root, Some(&raw))).unwrap();
    companion.execute(host)?;
    assert_eq!(log.evidence, replay.evidence);
    assert_eq!(log.gas, replay.gas);
    Ok(())
}

#[test]
fn shared_validator_quality_vectors() {
    assert_eq!(
        sha256(MANIFEST),
        b256!("e7264b143ee141016b6fb190b3a1d5e335ece0ac57391e5c1d461b72eff15069")
    );
    let manifest: Value = serde_json::from_slice(MANIFEST).unwrap();
    assert_eq!(manifest["modelCommit"], "1b003bee6e4cebcae285c5eb6b03753ef87c50c9");
    assert_eq!(manifest["sourceSha256"], json!(sha256(SOURCE)));
    assert_eq!(manifest["vectorsSha256"], json!(sha256(VECTORS)));
    let source: Value = serde_json::from_slice(SOURCE).unwrap();
    let vectors: Value = serde_json::from_slice(VECTORS).unwrap();
    for file in [&source, &vectors, &manifest] {
        assert_eq!(file["schema"], "validator-quality/1");
        assert_eq!(file["paper"], "59cdba6");
    }
    let inputs = source["cases"].as_array().unwrap();
    let cases = vectors["cases"].as_array().unwrap();
    assert_eq!(inputs.len(), cases.len());
    assert_eq!(manifest["count"], cases.len().to_string());
    let mut last = "";
    for (input, case) in inputs.iter().zip(cases) {
        let id = input["id"].as_str().unwrap();
        assert!(id.is_ascii() && id > last);
        last = id;
        assert_eq!(input, &case["input"], "{id}");
        let e = &case["expect"];
        let (stage, reason) = match run(input, e) {
            Ok(()) => ("accept", ""),
            Err(Error::Frame(Reason::Length)) => ("frame", "length"),
            Err(Error::Record(Reason::Canonical)) => ("record", "canonical"),
            Err(Error::Record(Reason::Bounds)) => ("record", "bounds"),
            Err(Error::TrHash(Reason::Canonical)) => ("trHash", "canonical"),
            Err(Error::StatHash) => ("statHash", "mismatch"),
            Err(Error::Context(Reason::Mismatch)) => ("context", "mismatch"),
            Err(Error::Context(Reason::Bounds)) => ("context", "bounds"),
            Err(Error::Context(Reason::Stale)) => ("context", "stale"),
            Err(other) => panic!("{id}: {other:?}"),
        };
        // The size decision follows the reader. Both build and replay must accept the evidence.
        if input["group"] == "continuity" && e["stage"] == "forward" {
            assert_eq!(e["error"], "size", "{id}");
            assert_eq!((stage, reason), ("accept", ""), "{id}");
            continue
        }
        assert_eq!(e["stage"], stage, "{id}");
        assert_eq!(e["error"], reason, "{id}");
    }
}
