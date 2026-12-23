#!/usr/bin/env python3
"""Rebuild and replay paired governed blocks from a composed generation on private nodes.

Usage: governed_checkpoint.py FIXTURE.json EMPTY_WORKDIR
UNICITY_RETH must include checkpoint-test-hooks; CHECKPOINT_CHAIN is the test example.

The fixture contains genesis (path relative to the fixture), genesisHash, unicity
(the node's --unicity.* arguments), blocks (consecutive from block 1), and sparseBase.
Each block contains the exact attributes and input from forkchoiceUpdatedWithSealV1,
the executionPayload returned by getPayloadWithSealV1, and the admitted companion
from newPayloadWithSealV1 (including the paired UC, TR and import binding).
Use a private generation's original inputs and signed witnesses; no test substitute
for the actual genesis, custody state, governance records or B1 transitions.
Each block also has proof (expected boolean); selected blocks have a check label:
genesis, primary-gap, primary-ack, recovery-gap, recovery-ack, service.
For --case timing --timing provide four distinct measurement blocks:
timing-gap (folded recovery), timing-boundary (primary installation),
timing-service (full mixed Service), timing-backlog (32 imports, 16 applied).
The backlog block names its ordered 16 expectedAppliedKinds. Both record arms
require a full batch with verified economic/registry effects.
The 60M ordinary / 290M total package is the default; --timing-profile 30m
explicitly selects the 30M / 260M alternative. --timing runs five fresh
build/import pairs per arm in each of two
resource modes on a Linux dev host with cgroup v2 and a user systemd manager.
Use a work filesystem with room for one stopped-node copy at a time.
The trace may be split into separate complete chains using the same fixture format
if the two handoff paths are mutually exclusive. In that case run each with its
own --case primary/recovery; the combined run requires both. --case genesis
qualifies the first two certified blocks and a compact checkpoint while the longer trace is prepared.
--case prefix rebuilds and imports every captured block of an initial trace,
including at least one proof-bearing block and a compact omission checkpoint.
--case sparse independently replays a proof-bearing >=273 base and its child.
--case timing --forwarding separately searches the configured per-record and
election reserves for the same finalized outcomes on copies of the captured
parents. Build the node explicitly with --features checkpoint-test-hooks,forwarding-test-hooks.
"""

import argparse
import copy
import hashlib
import json
import os
from pathlib import Path
import shutil
import statistics
import subprocess
import time

import checkpoint as cp

if not __debug__:
    raise RuntimeError("qualification checks require Python assertions")

SEAL = "0xff00000000000000000000000000000000000002"
REGISTRY = cp.VR
ACK = 2
RECOVERY_ACK = 3
BOUNDARY = 6
SESSION_CLOSED = 1
CLOSURE = 4
OUTPUT_REJECTED = 7
ROOT_SIDE_CHANGES = {6, 7, 8, 10}
TIMING_CASES = {"timing-gap", "timing-boundary", "timing-service", "timing-backlog"}
REPETITIONS = 5
DEPLOYED_MEMORY = 1536 * 1024 * 1024
SEGMENTS = ("headers", "transactions", "receipts", "transaction-senders",
            "account-change-sets", "storage-change-sets")


def words(raw):
    data = bytes.fromhex(raw.removeprefix("0x"))
    assert len(data) % 32 == 0
    return [int.from_bytes(data[i:i + 32], "big") for i in range(0, len(data), 32)]


def view(node, signature, block_hash, address=REGISTRY, args=()):
    selector = node.rpc("web3_sha3", "0x" + signature.encode().hex())[:10]
    data = selector + "".join(f"{a:064x}" for a in args)
    return words(node.rpc("eth_call", {"to": address, "data": data},
                          {"blockHash": block_hash, "requireCanonical": True}))


def quality_state(node, block_hash):
    status = view(node, "qualityStatus()", block_hash)
    assignment = view(node, "qualityAssignment()", block_hash)
    assert len(status) == 21 and status[19] != 0, status
    assert assignment[4] == 5 * 32 and 4 <= assignment[5] <= 16, assignment[:6]
    assert len(assignment) == 6 + assignment[5] * 11 and assignment[3] == status[4]
    assert status[3] in (0, 1)
    return {"acknowledged": bool(status[3]), "healthy": status[0] == 0,
            "caughtUp": bool(status[2]), "rootEpoch": assignment[1],
            "shardEpoch": assignment[2], "digest": status[4], "seats": assignment[5],
            "roster": [assignment[6 + i * 11:16 + i * 11] for i in range(assignment[5])],
            "openOutput": status[5], "pendingPair": status[6], "clock": status[7:9]}


def expected_head(nodes, block):
    expected = (block["hash"], block["payload"]["stateRoot"], block["hash"])
    for node in nodes:
        head = node.block("latest")
        canonical = node.block(block["number"])
        actual = (head["hash"], head["stateRoot"], node.block("finalized")["hash"])
        assert actual == expected and (canonical["hash"], canonical["stateRoot"]) == expected[:2], actual
    cp.log("expected head, state root and finalized block on", [node.name for node in nodes],
           block["number"], expected)


def check_proof(companion, block):
    if block["proof"]:
        assert companion["qualityProof"] == block["input"]["qualityPair"]
    else:
        assert "qualityProof" not in companion, companion.keys()
    for key in ("rootInput", "b1Update", "records"):
        assert companion[key] == block["input"][key], key


class Config:
    def __init__(self, work, fixture, source):
        self.work = work
        self.admissions = work / "admissions"
        self.admissions.mkdir()
        self.path = source.parent / fixture["genesis"]
        # The composed package uses --name=value and includes node-only flags.
        # checkpoint-import takes the identical chain pins, but has no payload service.
        self.unicity, self.node_extra, self.flags = [], [], {}
        args = iter(fixture["unicity"])
        for arg in args:
            name, sep, value = arg.partition("=")
            if not sep:
                value = next(args)
            self.flags[name] = value
            if name.startswith("--unicity."):
                self.unicity.append(f"{name}={value}")
            else:
                assert name.startswith(("--builder.", "--engine.")) or name in (
                    "--txpool.max-tx-gas", "--txpool.max-tx-input-bytes"), name
                self.node_extra.append(f"{name}={value}")
        self.genesis_hash = fixture["genesisHash"]
        self.start_timeout = 120
        self.max_gas = self.flag("--unicity.max-gas")
        self.system = self.flag("--unicity.system-gas")
        self.records = self.flag("--unicity.h-records")
        self.epochs = self.flag("--unicity.max-epochs-per-update")
        self.record_gas = self.flag("--unicity.hook-record-gas")
        self.elect_gas = self.flag("--unicity.elect-gas")
        self.ordinary = self.max_gas - self.system
        genesis = json.loads(self.path.read_text())
        alloc = {"0x" + key.lower().removeprefix("0x"): value for key, value in genesis["alloc"].items()}
        assert alloc[SEAL]["code"] and alloc[REGISTRY]["code"]
        self.genesis_sha256 = cp.digest(self.path)
        cp.log("genesis SHA-256", self.genesis_sha256, "execution genesis", self.genesis_hash,
               "max/system gas", self.max_gas, self.system)

    def flag(self, name):
        return int(self.flags[name])


def check_trace(cfg, fixture, case, timing, timing_profile="package-60m", timing_cases=None):
    labels = {}
    parent = cfg.genesis_hash
    for number, block in enumerate(fixture["blocks"], 1):
        payload = block["executionPayload"]
        block["number"] = number
        block["hash"] = payload["blockHash"]
        block["payload"] = payload
        block["beaconRoot"] = block["attributes"]["parentBeaconBlockRoot"]
        assert int(payload["blockNumber"], 16) == number and payload["parentHash"] == parent
        assert isinstance(block["proof"], bool)
        assert len(block["companion"]["witnesses"]) == 2
        assert all(w != "0x" for w in block["companion"]["witnesses"])
        check_proof(block["companion"], block)
        (cfg.admissions / block["hash"]).write_text(json.dumps({
            key: block["companion"][key] for key in ("pairBinding", "witnesses")
        }))
        if label := block.get("check"):
            assert label not in labels, label
            labels[label] = block
            block["info"] = cp.H("inspect", input=block["input"])
        parent = block["hash"]

    required = {"genesis"}
    if case in ("primary", "recovery", "both"):
        required.add("service")
    handoffs = {"both": ("primary", "recovery"), "primary": ("primary",),
                "recovery": ("recovery",)}.get(case, ())
    for handoff in handoffs:
        required.update({f"{handoff}-gap", f"{handoff}-ack"})
    if timing:
        check_timing_cases(cfg, labels, timing_profile, timing_cases)
    assert required <= labels.keys(), required - labels.keys()
    genesis = labels["genesis"]
    assert genesis["number"] == 1 and genesis["info"]["rootEpoch"] == 1
    assert genesis["info"]["shardEpoch"] == 0
    if case in ("genesis", "prefix"):
        assert not timing and len(fixture["blocks"]) >= (2 if case == "genesis" else 3)
        assert not fixture["blocks"][1]["proof"], "compact omission control"
        if case == "genesis":
            assert len(fixture["blocks"]) == 2
        else:
            assert any(block["proof"] for block in fixture["blocks"]), "prefix must exercise Service"
            if "service" in labels:
                assert labels["service"]["proof"]
        return labels
    if case == "timing":
        assert timing
    if handoffs:
        assert labels["service"]["proof"]
    for handoff, kind, span in (("primary", ACK, 1), ("recovery", RECOVERY_ACK, 2)):
        if f"{handoff}-gap" not in labels:
            continue
        gap, ack = labels[f"{handoff}-gap"], labels[f"{handoff}-ack"]
        assert gap["number"] < ack["number"] and not gap["proof"]
        assert gap["info"]["rootEpoch"] == ack["info"]["rootEpoch"]
        assert gap["info"]["shardEpoch"] == ack["info"]["shardEpoch"]
        records = ack["info"]["records"]
        boundary = next(record for record in records if record["kind"] == BOUNDARY)
        fields = words(boundary["data"])
        matching = next(record for record in records if record["kind"] == kind
                        and words(record["data"])[0] == fields[0])
        assert len(fields) == 7 and matching["index"] < boundary["index"]
        assert words(matching["data"])[0] == fields[0]
        assert fields[2:4] == [ack["info"]["rootEpoch"], ack["info"]["shardEpoch"]]
        assert fields[5] == int(span == 2), fields
    if case == "sparse" or "sparseBase" in fixture:
        n = fixture["sparseBase"]
        assert 273 <= n < len(fixture["blocks"]), n
        assert fixture["blocks"][n - 1]["proof"], "sparse base must carry the quality proof"
        assert fixture["blocks"][n]["payload"]["parentHash"] == fixture["blocks"][n - 1]["hash"]
        assert fixture["blocks"][n - 2]["payload"]["transactions"], "sparse parent must have real receipts"
    return labels


def start(node, cfg):
    node.start()
    assert node.block(0)["hash"] == cfg.genesis_hash


def build(node, block, negative=False):
    parent = block["payload"]["parentHash"]
    choice = dict.fromkeys(("headBlockHash", "safeBlockHash", "finalizedBlockHash"), parent)
    if negative:
        missing = dict(block["input"])
        del missing["qualityPair"]
        result = node.engine("engine_forkchoiceUpdatedWithSealV1", choice, block["attributes"], missing)
        assert result["payloadStatus"]["status"] == "INVALID" and result["payloadId"] is None, result
        assert "missing certified qualityPair" in result["payloadStatus"]["validationError"], result
    # Queue the exact ordinary transactions before measuring. The captured order must be
    # reproduced by the actual payload builder (e.g. use one sender for the full-load fixture).
    for raw in block["payload"]["transactions"]:
        node.rpc("eth_sendRawTransaction", raw)
    began = time.perf_counter()
    result = node.engine("engine_forkchoiceUpdatedWithSealV1", choice, block["attributes"], block["input"])
    assert result["payloadStatus"]["status"] == "VALID" and result["payloadId"], result
    built = node.engine("engine_getPayloadWithSealV1", result["payloadId"])
    elapsed = time.perf_counter() - began
    check_proof(built["sealCompanion"], block)
    assert built["executionPayload"] == block["payload"], f"build diverged at {block['number']}"
    companion = built["sealCompanion"]
    assert companion["pairBinding"] == block["input"]["pairBinding"]
    assert companion["witnesses"] == []
    # The Go leader supplies the authenticated witnesses and import binding.
    sealed = {**companion, **{key: block["companion"][key] for key in ("pairBinding", "witnesses")}}
    assert sealed == block["companion"], "sealed companion diverged from captured ureth readback"
    return elapsed, {**block, "companion": sealed}


def import_block(node, block, negative=False):
    args = (block["payload"], [], block["beaconRoot"])
    if negative:
        wrong = copy.deepcopy(block["companion"])
        if block["proof"]:
            del wrong["qualityProof"]
        else:
            wrong["qualityProof"] = block["input"]["qualityPair"]
        result = node.engine("engine_newPayloadWithSealV1", *args, wrong)
        assert result["status"] == "INVALID", result
        assert "Proof(" + ("Missing" if block["proof"] else "Extra") + ")" in result["validationError"], result
        assert node.rpc("unicity_getSealCompanionV1", block["hash"])["status"] == "unknown"
    began = time.perf_counter()
    result = node.engine("engine_newPayloadWithSealV1", *args, block["companion"])
    elapsed = time.perf_counter() - began
    assert result["status"] == "VALID", result
    began = time.perf_counter()
    node.finalize(block["hash"])
    return elapsed, time.perf_counter() - began


def restart(node, cfg, block):
    node.stop()
    start(node, cfg)
    found = node.rpc("unicity_getSealCompanionV1", block["hash"])
    assert found["status"] == "found", found
    assert found["companion"] == block["companion"], "sealed companion changed on reopening"
    # Admission of the canonical non-genesis head replays the governed head before
    # installing its parent accounting token. The next actual build/import consumes it.
    began = time.perf_counter()
    node.admit(block)
    return time.perf_counter() - began


def check_state(node, block, labels):
    label = block["check"]
    state = quality_state(node, block["hash"])
    state["installedRootEpoch"] = block["info"]["rootEpoch"]
    state["installedShardEpoch"] = block["info"]["shardEpoch"]
    cp.log(label, state)
    if label.endswith("-gap"):
        assert not state["acknowledged"] and state["healthy"], state
        span = 2 if label.startswith("recovery") else 1
        assert state["rootEpoch"] + span == state["installedRootEpoch"], state
        assert state["shardEpoch"] + span == state["installedShardEpoch"], state
        assert block["info"]["transitions"] > 0
    elif label in ("primary-ack", "recovery-ack", "genesis", "service"):
        assert state["acknowledged"] and state["healthy"] and state["caughtUp"], state
        assert state["rootEpoch"] == state["installedRootEpoch"], state
        assert state["shardEpoch"] == state["installedShardEpoch"], state
        if label == "recovery-ack":
            assert state["digest"] == labels["recovery-gap"]["state"]["digest"], state
        if label == "primary-ack":
            assert state["digest"] != labels["primary-gap"]["state"]["digest"], state
    block["state"] = state


def check_timing_cases(cfg, labels, profile="package-60m", expected_cases=None):
    ordinary = {"package-60m": 60_000_000, "30m": 30_000_000}[profile]
    assert (cfg.records, cfg.epochs, cfg.ordinary, cfg.max_gas, cfg.system) == (
        16, 2, ordinary, ordinary + 230_000_000, 230_000_000)
    assert cfg.flag("--txpool.max-tx-gas") == cfg.ordinary
    assert cfg.flag("--builder.gaslimit") == cfg.max_gas
    cases = {label: block for label, block in labels.items() if label.startswith("timing-")}
    expected_cases = TIMING_CASES if expected_cases is None else expected_cases
    assert expected_cases and expected_cases <= TIMING_CASES
    assert cases.keys() == expected_cases, cases.keys()
    assert len({block["number"] for block in cases.values()}) == len(expected_cases)
    if "timing-gap" in cases:
        gap = cases["timing-gap"]
        assert not gap["proof"] and gap["info"]["transitions"] > 0
        entries = gap["info"]["b1Entries"]
        assert len(entries) == 2 and all(entry["members"] == 16 for entry in entries)
        assert not gap["payload"]["transactions"]
    for label in expected_cases - {"timing-gap"}:
        item = cases[label]
        assert not item["info"]["transitions"] and not item["info"]["b1Entries"]
        assert item["payload"]["transactions"], label
        assert item["proof"] == (label == "timing-service"), label
    if "timing-backlog" in cases:
        backlog = cases["timing-backlog"]
        assert len(backlog["info"]["records"]) == 32
        assert len(backlog["expectedAppliedKinds"]) == cfg.records


def queue_load(queue, seat_ids, clock, policy):
    # Queue is a dynamic Solidity tuple. Offsets are relative to the tuple start.
    offers_offset, removals_offset = queue[0] // 32, queue[1] // 32
    offers, removals = queue[offers_offset], queue[removals_offset]
    assert (offers, removals) == (20, 4), (offers, removals)
    entries = [queue[offers_offset + 1 + 16 * i:offers_offset + 1 + 16 * (i + 1)]
               for i in range(offers)]
    assert all(len(entry) == 16 for entry in entries)
    changes = [queue[removals_offset + 1 + 5 * i:removals_offset + 1 + 5 * (i + 1)]
               for i in range(removals)]
    assert all(len(entry) == 5 for entry in changes)
    assert len({entry[0] for entry in entries}) == offers
    assert len(policy) >= 20
    # Service.eligible in QualitySelection: both clocks, bond, exit and defer.
    eligible = [entry for entry in entries if entry[0] not in seat_ids and entry[8] == 1
                and entry[9] == 0 and entry[15] == 0 and entry[2] >= max(policy[18], policy[19])
                and clock[0] >= entry[13] and clock[1] >= entry[14]]
    return {"offers": offers, "removals": removals, "eligibleChallengers": len(eligible),
            "eligibleIds": [entry[0] for entry in eligible],
            "incumbentExits": sum(entry[0] in seat_ids and entry[9] == 1 for entry in entries),
            "incumbentPrincipals": [entry[2] for entry in entries if entry[0] in seat_ids],
            "challengerPrincipals": [entry[2] for entry in eligible], "scheduledRemovals": changes}


def last_attempt(node, block_hash):
    raw = view(node, "lastAssessment()", block_hash)
    assert raw[0] in (0, 1)
    return raw[raw[1] // 32] if raw[0] else 0


def check_assessment(node, block, previous_attempt, load, rehearsal=False):
    """Verify the persisted mixed Service snapshot and a real reserved challenger."""
    h = block["hash"]
    raw = view(node, "lastAssessment()", h)
    assert raw[0] == 1
    assessment, evidence, seats, queue = (raw[offset // 32:] for offset in raw[1:5])
    assert assessment[0] > previous_attempt and assessment[1] != 0
    assert assessment[9] in (1, 2) and assessment[10:12] == [2, 0], assessment[:19]
    info = block["info"]
    assert (evidence[0], evidence[2], evidence[3], evidence[5], evidence[6]) == (
        int(info["origin"], 16), int(info["statHash"], 16), info["authorizedRound"],
        info["rootEpoch"], info["shardEpoch"])
    assert evidence[1] == int(info["trHash"], 16)
    assert evidence[9] == seats[0] == 16 and evidence[10] > 0
    seat_ids = {seats[1 + 11 * i] for i in range(seats[0])}
    assert len(seat_ids) == 16
    clock = assessment[3:5]
    assert clock == [info["progress"], info["ucTime"]]
    policy = view(node, "qualityPolicy()", h)
    workload = queue_load(queue, seat_ids, clock, policy)
    # The named cold mixed calibration has 16 retirement requests, four due
    # ForceRemoves and four high-bid, eligible challengers, with five poor or
    # unmeasured seats. Require those workload dimensions on the evaluated queue.
    assert workload["eligibleChallengers"] == 4 and workload["incumbentExits"] == 16, workload
    assert min(workload["challengerPrincipals"]) > max(workload["incumbentPrincipals"]), workload
    assert min(workload["challengerPrincipals"]) // policy[18] >= policy[20], workload
    for change in workload["scheduledRemovals"]:
        assert change[1] in seat_ids and change[2] <= clock[0] and change[3] <= clock[1], change
        assert change[0] in load["scheduledChangeIds"], change
        scheduled = load["scheduledChanges"][load["scheduledChangeIds"].index(change[0])]
        assert scheduled["kind"] == 10 and scheduled["payloadHash"] == change[4], change
    departures = assessment[assessment[19] // 32:]
    assert departures[0] == 16 and len(departures) >= 17
    changed = sum(reason != 0 for reason in departures[1:17])
    affected = (assessment[13] | assessment[14] | assessment[15]).bit_count()
    assert assessment[12] and affected >= 5 and changed > 0, assessment[12:19]
    rid = assessment[1]
    assert quality_state(node, h)["openOutput"] == rid
    election, = view(node, "ELECTION()", h, load["module"])
    frozen = view(node, "frozenMembers(bytes32)", h, f"0x{election:040x}", (rid,))
    assert frozen[0] == 32 and 4 <= frozen[1] <= 16 and len(frozen) == 2 + frozen[1] * 5
    selected = {frozen[2 + 5 * i] for i in range(frozen[1])} - seat_ids
    assert selected <= set(workload["eligibleIds"]), selected
    assert selected or rehearsal, selected
    return {**workload, "attempt": assessment[0], "mode": assessment[9], "outcome": assessment[10],
            "classes": assessment[12:19], "affectedSeats": affected, "departures": changed,
            "selectedChallengers": sorted(selected), "strictMixedQualified": bool(selected),
            "evaluatedClock": clock, "resultId": f"0x{rid:064x}"}


def record_at(node, h, index):
    raw = view(node, "recordAt(uint64)", h, SEAL, (index,))
    assert raw[0] == 32 and raw[1] == index
    offset = 1 + raw[7] // 32
    size = raw[offset]
    assert size % 32 == 0 and len(raw) == offset + 1 + size // 32
    return {"index": index, "kind": raw[4], "data": "0x" + "".join(f"{word:064x}" for word in raw[offset+1:])}


def array_at(raw, offset, width):
    start = offset // 32
    count = raw[start]
    result = [raw[start + 1 + i * width:start + 1 + (i + 1) * width] for i in range(count)]
    assert all(len(entry) == width for entry in result)
    return result


def output(node, h, rid):
    raw = view(node, "output(bytes32)", h, args=(rid,))
    assert raw[0] == 32
    fields = raw[1:]
    return fields[0], array_at(fields, fields[16], 10), [r[0] for r in array_at(fields, fields[17], 1)]


def change(node, h, change_id):
    raw = view(node, "change(uint64)", h, args=(change_id,))
    assert raw[0] == 32
    fields = raw[1:]
    return {"kind": fields[0], "state": fields[1], "activeEpoch": fields[5], "due": fields[3:5],
            "payloadHash": fields[7], "boundTo": fields[8], "payloadBytes": fields[fields[9] // 32]}


def check_installed_entries(node, block):
    for entry in block["info"]["b1Entries"]:
        epoch = entry["epoch"]
        h = block["hash"]
        meta = view(node, "sealEpoch(uint64)", h, SEAL, (epoch,))
        assert meta[0] == 1 and meta[6] == entry["members"]
        roster = []
        for i in range(meta[6]):
            member = view(node, "sealMember(uint64,uint256)", h, SEAL, (epoch, i))
            assert member[0] == 64 and member[2] == 33 and len(member) == 5
            key = (f"{member[3]:064x}" + f"{member[4]:064x}")[:66]
            roster.append(["0x" + key, member[1]])
        assert roster == entry["roster"] and meta[7] == sum(member[1] for member in roster)


def record_effects(node, parent, applied, custody, pending_pair):
    """Require observable effects for each record counted towards a full batch.

    Closure is skipped by the registry. Count only known, unclosed 16-seat
    custody assignments with a closure that can be checked after execution.
    Other record kinds that lack verified effects cannot qualify this batch.
    """
    outputs, closures, sessions = {}, {}, {}
    rejected = set()
    for record in applied:
        kind = record["kind"]
        rid = words(record["data"])[0]
        if kind == CLOSURE:
            assert rid not in closures
            assignment = view(node, "assignments(bytes32)", parent, custody, (rid,))
            assert len(assignment) == 16 and assignment[0] == 2 and assignment[9] == 0
            assert view(node, "assignmentSeatCount(bytes32)", parent, custody, (rid,)) == [16]
            closures[rid] = True
            continue
        assert kind in (SESSION_CLOSED, ACK, RECOVERY_ACK, BOUNDARY, OUTPUT_REJECTED), kind
        if rid not in outputs:
            outputs[rid] = output(node, parent, rid)[0]
        state = outputs[rid]
        if kind == OUTPUT_REJECTED:
            assert state in (1, 2, 3)
            outputs[rid] = 4
            rejected.add(rid)
        elif kind in (SESSION_CLOSED, ACK, RECOVERY_ACK):
            assert rid not in sessions
            session = view(node, "session(bytes32)", parent, custody, (rid,))
            assert len(session) == 5 and session[0] == 1, session
            assert view(node, "assignmentSeatCount(bytes32)", parent, custody, (session[1],)) == [16]
            sessions[rid] = {SESSION_CLOSED: 3, ACK: 2, RECOVERY_ACK: 4}[kind]
            if kind == SESSION_CLOSED:
                assert state in (1, 2, 3, 4)
                outputs[rid] = 7
            else:
                assert state in (2, 3) and pending_pair == 0
                pending_pair = rid
        else:
            assert state in (2, 3) and pending_pair == rid
            outputs[rid] = 6 if words(record["data"])[5] else 5
            pending_pair = 0
    # Rejection alone is a cheap registry write. Its paired SessionClosed
    # must resolve a known full-seat custody session in this batch.
    assert all(sessions.get(rid) == 3 for rid in rejected)
    return {"outputs": outputs, "closures": closures, "sessions": sessions, "pendingPair": pending_pair}


def check_record_effects(node, h, load):
    effects, custody = load["recordEffects"], load["custody"]
    for rid, state in effects["outputs"].items():
        assert output(node, h, rid)[0] == state
    for rid, state in effects["sessions"].items():
        assert view(node, "session(bytes32)", h, custody, (rid,))[0] == state
    for rid in effects["closures"]:
        assignment = view(node, "assignments(bytes32)", h, custody, (rid,))
        assert assignment[9] == 1 and assignment[12] != 0
    assert quality_state(node, h)["pendingPair"] == effects["pendingPair"]


def measure_load(cfg, node, block):
    """Check the actual parent and the ordered applied prefix before timing."""
    label, info = block["check"], block["info"]
    parent = block["payload"]["parentHash"]
    state = quality_state(node, parent)
    assert state["healthy"] and state["seats"] == 16
    module = view(node, "activeModule()", parent)
    assert len(module) == 21 and module[6] == 10_000_000, module
    before, = view(node, "recordCursor()", parent)
    imported, = view(node, "recordCount()", parent, SEAL)
    records = info["records"]
    assert before <= imported and [r["index"] for r in records] == list(range(imported, imported + len(records)))
    after_count = imported + len(records)
    assert after_count <= info["recordTargetCount"]
    end = min(before + cfg.records, after_count)
    applied = [record_at(node, parent, i) if i < imported else records[i - imported]
               for i in range(before, end)]
    load = {"parentState": state, "recordCursorBefore": before, "recordCountBefore": imported,
            "appliedPrefix": applied, "previousAttempt": last_attempt(node, parent),
            "module": f"0x{module[0]:040x}", "moduleCodeHash": f"0x{module[1]:064x}",
            "moduleGasBounds": module[6:14]}
    custody, = view(node, "CUSTODY()", parent, load["module"])
    election, = view(node, "ELECTION()", parent, load["module"])
    load["custody"] = f"0x{custody:040x}"
    load["election"] = f"0x{election:040x}"
    load["runtimeCodeHashes"] = {
        role: node.rpc("web3_sha3", node.rpc("eth_getCode", address, {"blockHash": parent, "requireCanonical": True}))
        for role, address in (("registry", REGISTRY), ("seal", SEAL), ("adapter", load["module"]),
                              ("custody", load["custody"]), ("election", load["election"]))
    }
    assert load["runtimeCodeHashes"]["adapter"] == load["moduleCodeHash"]
    assert view(node, "recordCursor()", parent, load["custody"]) == [before]
    if label in ("timing-boundary", "timing-backlog"):
        assert len(applied) == cfg.records == 16, "record arm needs 16 costly applied records"
        kinds = [r["kind"] for r in applied]
        if label == "timing-backlog":
            assert kinds == block["expectedAppliedKinds"], kinds
        load["recordEffects"] = record_effects(node, parent, applied, load["custody"], state["pendingPair"])
    if label == "timing-gap":
        assert state["acknowledged"] and state["caughtUp"]
        assert (info["rootEpoch"], info["shardEpoch"]) == (state["rootEpoch"] + 2, state["shardEpoch"] + 2)
        assert [e["epoch"] for e in info["b1Entries"]] == [state["rootEpoch"] + 1, info["rootEpoch"]]
        for entry in info["b1Entries"]:
            assert view(node, "sealEpoch(uint64)", parent, SEAL, (entry["epoch"],))[0] == 0
        assert not any(r["kind"] == BOUNDARY for r in applied)
    elif label == "timing-boundary":
        boundaries = [r for r in applied if r["kind"] == BOUNDARY]
        assert len(boundaries) == 1
        boundary = boundaries[0]
        fields = words(boundary["data"])
        assert len(fields) == 7 and fields[5] == 0, "measure primary installation"
        rid = fields[0]
        assert fields[2:4] == [info["rootEpoch"], info["shardEpoch"]]
        assert not state["acknowledged"]
        assert (state["rootEpoch"] + 1, state["shardEpoch"] + 1) == tuple(fields[2:4])
        # The certified Ack may have been imported or applied in an earlier block.
        assert state["pendingPair"] == rid or any(r["kind"] == ACK and r["index"] < boundary["index"]
                   and words(r["data"])[0] == rid for r in applied)
        assert view(node, "sealEpoch(uint64)", parent, SEAL, (info["rootEpoch"],))[0] == 1
        terminal, roster, bound = output(node, parent, rid)
        assert terminal == 2 and len(roster) == 16 and roster != state["roster"] and bound
        changes = [change(node, parent, i) for i in bound]
        assert all(c["state"] == 3 and c["boundTo"] == rid for c in changes)
        assert sum(c["kind"] in ROOT_SIDE_CHANGES for c in changes) == 8
        assert fields[6] < 1 << len(bound)
        assert any(not fields[6] & (1 << i) for i in range(len(bound)))
        load.update(boundary=fields, expectedRoster=roster, boundChanges=bound, changes=changes)
    else:
        assert state["acknowledged"] and state["rootEpoch"] == info["rootEpoch"]
        assert state["shardEpoch"] == info["shardEpoch"]
        assert not any(r["kind"] == BOUNDARY for r in applied)
        if label == "timing-service":
            pending = view(node, "pendingChanges()", parent)
            assert pending[:2] == [32, 32] and len(pending) == 34
            changes = [change(node, parent, i) for i in pending[2:]]
            assert all(c["state"] == 2 and c["due"][0] <= info["progress"]
                       and c["due"][1] <= info["ucTime"] for c in changes)
            load["scheduledChangeIds"] = pending[2:]
            load["scheduledChanges"] = changes
        else:
            assert len(records) == 32 and len(applied) == 16
    return load


def check_timing_result(cfg, node, block, load):
    expected_head([node], block)
    h, label, info = block["hash"], block["check"], block["info"]
    state = quality_state(node, h)
    receipts = node.rpc("eth_getBlockReceipts", h)
    assert len(receipts) == len(block["payload"]["transactions"])
    ordinary = int(receipts[-1]["cumulativeGasUsed"], 16) if receipts else 0
    gross = int(block["payload"]["gasUsed"], 16)
    cursor, = view(node, "recordCursor()", h)
    count, = view(node, "recordCount()", h, SEAL)
    target, = view(node, "recordTargetCount()", h, SEAL)
    assert count == load["recordCountBefore"] + len(info["records"])
    assert target == info["recordTargetCount"]
    applied = cursor - load["recordCursorBefore"]
    assert applied == len(load["appliedPrefix"]) and cursor <= count <= target
    assert view(node, "recordCursor()", h, load["custody"]) == [cursor]
    assert state["healthy"] and state["caughtUp"] == (cursor == count == target), state
    if label == "timing-gap":
        assert not state["acknowledged"] and not receipts
        assert state["roster"] == load["parentState"]["roster"]
        assert (state["rootEpoch"] + 2, state["shardEpoch"] + 2) == (info["rootEpoch"], info["shardEpoch"])
        check_installed_entries(node, block)
    else:
        assert 0 <= cfg.ordinary - ordinary < 21_000, ordinary
        assert state["acknowledged"] and (state["rootEpoch"], state["shardEpoch"]) == (info["rootEpoch"], info["shardEpoch"]), state
        if label == "timing-boundary":
            fields = load["boundary"]
            rid = fields[0]
            terminal, roster, bound = output(node, h, rid)
            assert terminal == 5 and roster == load["expectedRoster"] == state["roster"]
            assert bound == load["boundChanges"] and state["pendingPair"] == 0
            assert view(node, "lastAcked()", h) == [rid]
            for i, change_id in enumerate(bound):
                result = change(node, h, change_id)
                if fields[6] & (1 << i):
                    assert result["state"] == 5, result
                else:
                    assert result["state"] == 4 and result["activeEpoch"] == info["rootEpoch"], result
        else:
            assert state["roster"] == load["parentState"]["roster"]
        if label == "timing-backlog":
            assert len(info["records"]) == 32 and applied == 16 and not state["caughtUp"]
    if label in ("timing-boundary", "timing-backlog"):
        assert applied == cfg.records == 16
        check_record_effects(node, h, load)
    assert 0 <= gross - ordinary <= cfg.system
    result = {"ordinaryGas": ordinary, "ordinaryTransactions": len(receipts), "systemGas": gross - ordinary,
              "systemGasReserve": cfg.system - (gross - ordinary),
              "appliedRecords": applied, "appliedKinds": [r["kind"] for r in load["appliedPrefix"]],
              "importedRecords": len(info["records"]),
              "remainingImportedRecords": count - cursor, "remainingSourceRecords": target - count,
              "b1Entries": len(info["b1Entries"]), "state": state}
    if label == "timing-service":
        assert state["caughtUp"]
        result["assessment"] = check_assessment(node, block, load["previousAttempt"], load,
                                                rehearsal=getattr(cfg, "mixed_rehearsal", False))
    return result


def limits(cfg):
    # Match execution/src/{update,records,hook}.rs: profile admission reserves
    # the maximum B1 writes, import, H record calls, gate reads and election.
    hook = cfg.records * cfg.record_gas + 150_000 + cfg.elect_gas
    import_gas = 2_000 + 16 * 16_384 + 1_000 * 32 + 18_000_000
    required = 155_936 + 1_150_000 + (3_350_044 + 250_000) * cfg.epochs + import_gas + hook
    assert required <= cfg.system
    return {"flags": cfg.flags, "genesisHash": cfg.genesis_hash, "genesisSha256": cfg.genesis_sha256,
            "binarySha256": cp.digest(Path(shutil.which(cp.BIN) or cp.BIN)), "maxGas": cfg.max_gas, "systemGas": cfg.system,
            "ordinaryGas": cfg.ordinary, "hRecords": cfg.records, "importRecords": 32,
            "maxEpochs": cfg.epochs, "recordGas": cfg.record_gas, "electGas": cfg.elect_gas,
            "hookGasEnvelope": hook, "importGasEnvelope": import_gas,
            "requiredSystemEnvelope": required, "systemEnvelopeReserve": cfg.system - required}


def cgroup_limits(group, root=Path("/sys/fs/cgroup")):
    """Read effective hard limits, including ancestor limits on the dev host."""
    cpus, memory = [], []
    path = root / group.lstrip("/")
    while True:
        if (path / "cpu.max").exists():
            quota, period = (path / "cpu.max").read_text().split()
            if quota != "max":
                cpus.append(int(quota) / int(period))
        if (path / "memory.max").exists():
            cap = (path / "memory.max").read_text().strip()
            if cap != "max":
                memory.append(int(cap))
        if path == root:
            break
        path = path.parent
    return {"cpuQuotaCores": min(cpus, default=None), "memoryMaxBytes": min(memory, default=None)}


def timed_node(cfg, source, name, mode, action, environment=()):
    """Clone a stopped preparation node; each measured stage gets its own process."""
    target = cfg.work / name
    # Sequential copies avoid concurrent DB work and excess disk usage. GNU cp
    # supports reflinks where the dev-server filesystem permits them.
    subprocess.run(["cp", "-a", "--reflink=auto", str(source), str(target)], check=True)
    scope = f"ureth-qual-{os.getpid()}-{name}.scope"
    launcher = []
    if mode == "deployed":
        launcher = ["systemd-run", "--user", "--scope", "--quiet", f"--unit={scope}",
                    "-p", "CPUQuota=100%", "-p", f"MemoryMax={DEPLOYED_MEMORY}", "--"]
    if environment:
        launcher += ["env", *environment]
    node = cp.Node(cfg, name, target, extra=cfg.node_extra, launcher=launcher)
    try:
        began = time.perf_counter()
        start(node, cfg)
        startup = time.perf_counter() - began
        if mode == "deployed":
            group = subprocess.check_output(["systemctl", "--user", "show", "--property=ControlGroup",
                                             "--value", scope], text=True, timeout=30).strip()
            assert group.startswith("/")
        else:
            group = next(line[3:] for line in Path(f"/proc/{node.proc.pid}/cgroup").read_text().splitlines()
                         if line.startswith("0::"))
        envelope = cgroup_limits(group)
        if mode == "deployed":
            assert envelope == {"cpuQuotaCores": 1, "memoryMaxBytes": DEPLOYED_MEMORY}, envelope
        else:
            assert envelope["cpuQuotaCores"] is None or envelope["cpuQuotaCores"] > 1, envelope
            assert envelope["memoryMaxBytes"] is None or envelope["memoryMaxBytes"] > DEPLOYED_MEMORY, envelope
        envelope["affinityCores"] = len(os.sched_getaffinity(node.proc.pid))
        assert mode == "deployed" or envelope["affinityCores"] > 1, envelope
        return action(node), startup, envelope
    finally:
        if node.proc is not None:
            if mode == "deployed":
                subprocess.run(["systemctl", "--user", "stop", scope], check=True, timeout=120)
                node.proc.wait(timeout=120)
                node.proc = None
            else:
                node.stop()
        shutil.rmtree(target)


def measure_case(cfg, builder, follower, previous, block, measurements):
    load = measure_load(cfg, follower, block)
    builder.stop()
    follower.stop()
    for mode in ("deployed", "host"):
        for i in range(REPETITIONS):
            name = f"{block['check']}-{mode}-{i + 1}"

            def build_sample(node):
                began = time.perf_counter()
                node.admit(previous)
                admitted = time.perf_counter() - began
                elapsed, sealed = build(node, block)
                return admitted, elapsed, sealed

            (builder_admit, built, sealed), builder_start, builder_limits = timed_node(
                cfg, follower.datadir, name + "-build", mode, build_sample)

            def import_sample(node):
                began = time.perf_counter()
                node.admit(previous)
                admitted = time.perf_counter() - began
                elapsed, finalized = import_block(node, sealed)
                return admitted, elapsed, finalized, check_timing_result(cfg, node, sealed, load)

            (follower_admit, imported, finalized, result), follower_start, follower_limits = timed_node(
                cfg, follower.datadir, name + "-import", mode, import_sample)
            sample = {"case": block["check"], "block": block["hash"], "mode": mode, "iteration": i + 1,
                      "builderStartupSeconds": builder_start, "followerStartupSeconds": follower_start,
                      "builderParentAdmissionSeconds": builder_admit,
                      "followerParentAdmissionSeconds": follower_admit,
                      "buildSeconds": built, "importSeconds": imported, "finalizeSeconds": finalized,
                      "builderLimits": builder_limits, "followerLimits": follower_limits,
                      "load": load, **result}
            measurements.append(sample)
            cp.log(sample)
    # Continue ordinary qualification from the same unmodified parents.
    for node in (builder, follower):
        start(node, cfg)
        node.admit(previous)
    return load


def minimum_matching_cap(maximum, matches):
    """Search positive caps; check the passing and failing adjacent values."""
    low, high = 0, maximum
    assert matches(high), "configured cap does not reproduce the reference block"
    assert not matches(1), "calibration hook did not constrain a real forwarded call"
    low = 1
    while high - low > 1:
        middle = (low + high) // 2
        if matches(middle):
            high = middle
        else:
            low = middle
    return high


def record_probe_load(cfg, node, block):
    """Describe a real record application without claiming full-batch coverage."""
    parent, info = block["payload"]["parentHash"], block["info"]
    cursor, = view(node, "recordCursor()", parent)
    count, = view(node, "recordCount()", parent, SEAL)
    records = info["records"]
    assert cursor <= count and [r["index"] for r in records] == list(range(count, count + len(records)))
    end = min(cursor + cfg.records, count + len(records))
    applied = [record_at(node, parent, i) if i < count else records[i - count] for i in range(cursor, end)]
    assert applied, "record probe requires an actual nonempty batch"
    return {"recordCursorBefore": cursor, "recordCountBefore": count, "appliedPrefix": applied}


def check_record_probe(node, block, load):
    expected_head([node], block)
    h, info = block["hash"], block["info"]
    cursor, = view(node, "recordCursor()", h)
    count, = view(node, "recordCount()", h, SEAL)
    target, = view(node, "recordTargetCount()", h, SEAL)
    assert cursor == load["recordCursorBefore"] + len(load["appliedPrefix"])
    assert count == load["recordCountBefore"] + len(info["records"]) and cursor <= count <= target
    assert target == info["recordTargetCount"]
    return {"appliedRecords": len(load["appliedPrefix"]), "appliedKinds": [r["kind"] for r in load["appliedPrefix"]],
            "cursor": cursor, "count": count, "target": target}


def calibrate_case(cfg, builder, follower, previous, block, report, save, record_probe=False):
    """Constrain one real forwarded call on disposable parent copies."""
    load = record_probe_load(cfg, follower, block) if record_probe else measure_load(cfg, follower, block)
    builder.stop()
    follower.stop()
    election = block["check"] == "timing-service"
    origin = block["info"]["origin"]
    assert cp.H("inspect", input=previous["input"])["origin"] != origin
    component = "election" if election else "records"
    # record_gas is a profile reservation, not the gas forwarded to the record
    # call. The calibration-only binary caps applyRootRecords itself, or the
    # entire election budget including its gate/reader, at this exact origin.
    reserved = cfg.elect_gas if election else cfg.records * cfg.record_gas
    maximum = cfg.elect_gas if election else cfg.system
    result = {"case": block["check"], "block": block["hash"], "parent": previous["hash"],
              "stateRoot": block["payload"]["stateRoot"], "component": component,
              "configuredReserve": None if record_probe else reserved, "searchUpperCap": maximum,
              "strictArmQualified": False,
              "load": load, "probes": [], "minimumMatchingCap": None}
    report["measurements"].append(result)
    save()

    def matches(cap):
        environment = (f"UNICITY_TEST_FORWARDING_CAP={origin}:{component}:{cap}",)
        probe = {"cap": cap}
        result["probes"].append(probe)
        name = f"forward-{block['check']}-{len(result['probes'])}"

        def attempt(node):
            # The cap is scoped to the child origin. Parent admission is ordinary
            # authenticated replay at the pinned budgets; any error aborts the search.
            node.admit(previous)
            status = node.engine("engine_newPayloadWithSealV1", block["payload"], [],
                                 block["beaconRoot"], block["companion"])
            probe["status"] = status
            assert status["status"] in ("VALID", "INVALID"), status
            if status["status"] == "INVALID":
                assert status.get("validationError"), status
                expected_head([node], previous)
                return False
            node.finalize(block["hash"])
            probe["outcome"] = (check_record_probe(node, block, load) if record_probe
                                else check_timing_result(cfg, node, block, load))
            return True

        try:
            valid, _, _ = timed_node(cfg, follower.datadir, name, "host", attempt, environment)
            return valid
        finally:
            save()

    minimum = minimum_matching_cap(maximum, matches)
    result["minimumMatchingCap"] = minimum
    result["strictArmQualified"] = not record_probe and not getattr(cfg, "mixed_rehearsal", False)
    result["appliedRecords"] = len(load["appliedPrefix"])
    result["appliedKinds"] = [r["kind"] for r in load["appliedPrefix"]]
    if not record_probe:
        result["capReserve"] = reserved - minimum
        result["reserveAfter25Percent"] = reserved - (5 * minimum + 3) // 4
    save()
    for node in (builder, follower):
        start(node, cfg)
        node.admit(previous)
    return load


def summarize(measurements, cases):
    stages = ("builderStartupSeconds", "followerStartupSeconds", "builderParentAdmissionSeconds",
              "followerParentAdmissionSeconds", "buildSeconds", "importSeconds", "finalizeSeconds")
    summary = []
    for case in sorted(cases):
        for mode in ("deployed", "host"):
            samples = [m for m in measurements if m["case"] == case and m["mode"] == mode]
            assert sorted(m["iteration"] for m in samples) == list(range(1, REPETITIONS + 1))
            row = {"case": case, "mode": mode}
            for stage in stages:
                values = [m[stage] for m in samples]
                row[stage] = {"median": statistics.median(values), "maximum": max(values)}
            row["blockTimeReserveSeconds"] = 10 - max(row["buildSeconds"]["maximum"], row["importSeconds"]["maximum"])
            row["minimumSystemGasReserve"] = min(m["systemGasReserve"] for m in samples)
            summary.append(row)
    return summary


def check_checkpoint(cfg, full, blocks, n, sparse):
    head, parent = blocks[n - 1], blocks[n - 2]
    parent_receipts = full.rpc("eth_getBlockReceipts", parent["hash"])
    head_receipts = full.rpc("eth_getBlockReceipts", head["hash"])
    if sparse:
        assert head["proof"] and n < len(blocks)
        assert parent_receipts and int(parent_receipts[-1]["cumulativeGasUsed"], 16) > 0
    full.stop()
    source, target = cfg.work / "export", cfg.work / "checkpoint"
    assert cp.export(cfg, full.datadir, n, source)["hash"] == head["hash"]
    replay = json.loads((source / "base.json").read_text())["companion"]
    check_proof(replay, head)
    # ReplayInput excludes the separately supplied local admission and provenance.
    replay_keys = {"rootInput", "b1Update", "records", "qualityProof"}
    assert replay == {key: value for key, value in head["companion"].items() if key in replay_keys}
    # At the earliest legal sparse base (273), the ancestor window starts at
    # 17. Eight-block test ranges leave 8..15 wholly absent even at that base.
    extra = ["--test-static-blocks-per-file", "8"] if sparse else []
    cp.tool(cp.import_args(cfg, source, target, head["hash"], *extra))
    args = list(cfg.node_extra)
    if sparse:
        for segment in SEGMENTS:
            prefix = f"static_file_{segment}_"
            files = target / "static_files"
            assert any(files.glob(prefix + "0_7*")), segment
            assert not any(files.glob(prefix + "8_15*")), segment
            base_range = n // 8 * 8
            assert any(files.glob(prefix + f"{base_range}_{base_range + 7}*")), segment
            args += [f"--static-files.blocks-per-file.{segment}", "8"]
    restored = cp.Node(cfg, "restored", target, extra=args, binary=cp.FOLLOW)
    start(restored, cfg)
    expected_head([restored], head)
    assert restored.rpc("eth_getBlockReceipts", parent["hash"]) == parent_receipts
    assert restored.rpc("eth_getBlockReceipts", head["hash"]) == head_receipts
    stored = restored.rpc("unicity_getSealCompanionV1", head["hash"])
    assert stored["status"] == "found"
    check_proof(stored["companion"], head)
    assert stored["companion"] == {**head["companion"], "provenance": "reexec"}
    restored.admit(head)
    if n < len(blocks):
        child = blocks[n]
        _, rebuilt_child = build(restored, child)
        import_block(restored, rebuilt_child)
        found = restored.rpc("unicity_getSealCompanionV1", child["hash"])
        assert found["status"] == "found" and found["companion"] == rebuilt_child["companion"]
        expected_head([restored], child)
    restored.stop()
    cp.log("governed checkpoint parent receipts and cold admission PASS", n, "sparse", sparse)


def assemble(source, output):
    """Turn private-lane readbacks into exact Engine inputs without a proxy or key access.

    Capture the header via eth_getBlockByNumber, raw transactions by hash, and
    companion via unicity_getSealCompanionV1. The independent root history lookup
    supplies qualityPairs keyed by SHA-256 of the companion's canonical TR.
    Expected proof flags and case labels are explicit fixture inputs.
    """
    cp.H = cp.Helper()
    document = json.loads(source.read_text())
    pairs = document.pop("qualityPairs")
    document["genesis"] = str((source.parent / document["genesis"]).resolve())
    for block in document["blocks"]:
        header = block.pop("header")
        transactions = block.pop("transactions")
        assert len(transactions) == len(header["transactions"])
        payload = {key: header[key] for key in (
            "parentHash", "stateRoot", "receiptsRoot", "logsBloom", "gasLimit", "gasUsed",
            "timestamp", "extraData", "baseFeePerGas", "withdrawals", "blobGasUsed", "excessBlobGas",
        )}
        payload.update(blockHash=header["hash"], blockNumber=header["number"],
                       feeRecipient=header["miner"], prevRandao=header["mixHash"], transactions=transactions)
        attributes = {"timestamp": payload["timestamp"], "prevRandao": payload["prevRandao"],
                      "suggestedFeeRecipient": payload["feeRecipient"], "withdrawals": payload["withdrawals"],
                      "parentBeaconBlockRoot": header["parentBeaconBlockRoot"],
                      "commitment": payload["extraData"]}
        tr = bytes.fromhex(block["companion"]["witnesses"][1].removeprefix("0x"))
        pair = pairs[hashlib.sha256(tr).hexdigest()]
        block["input"] = cp.H("recoverBuild", companion=block["companion"],
                              attributes=attributes, qualityPair=pair)["input"]
        block["attributes"], block["executionPayload"] = attributes, payload
    with output.open("x") as file:
        json.dump(document, file)


def run(source, work, case, timing, timing_profile="package-60m", forwarding=False, record_probe_height=None, timing_cases=None, mixed_rehearsal=False):
    work.mkdir(parents=True, exist_ok=True)
    assert not list(work.iterdir()), "work directory must be empty"
    assert sum(map(bool, (timing, forwarding, record_probe_height))) <= 1, "run one measurement mode at a time"
    cp.H = cp.Helper()
    fixture = json.loads(source.read_text())
    cfg = Config(work, fixture, source)
    if record_probe_height:
        assert 2 <= record_probe_height <= len(fixture["blocks"])
        fixture["blocks"] = fixture["blocks"][:record_probe_height]
        fixture.pop("sparseBase", None)
        fixture["blocks"][-1]["check"] = "record-probe"
        case = "record-probe"
    selected_cases = TIMING_CASES if timing_cases is None else set(timing_cases)
    assert timing_cases is None or timing or forwarding
    assert not forwarding or selected_cases - {"timing-gap"}
    assert not mixed_rehearsal or (timing or forwarding) and selected_cases == {"timing-service"}
    cfg.mixed_rehearsal = mixed_rehearsal
    labels = check_trace(cfg, fixture, case, timing or forwarding, timing_profile, selected_cases)
    report = {"case": case, "replayPassed": False, "samplesCollected": None,
              "timeLimitPassed": None, "checkpointPassed": None}
    report_path = work / ("timings.json" if timing else "forwarding-probe.json" if record_probe_height
                          else "forwarding.json" if forwarding else "qualification.json")
    if timing or forwarding or record_probe_height:
        assert Path("/sys/fs/cgroup/cgroup.controllers").is_file(), "measurement needs Linux cgroup v2"
        report["limits"] = limits(cfg)
        report["limits"].update(fixtureSha256=cp.digest(source), timingProfile=timing_profile,
                               helperSha256=cp.digest(Path(shutil.which(cp.CHAIN) or cp.CHAIN)))
    measurements = []
    if timing or forwarding:
        report.update(selectedCases=sorted(selected_cases), fullWorkloadQualified=False, mixedRehearsal=mixed_rehearsal)
    if timing:
        report.update(samplesCollected=False, samples=measurements)
    if forwarding or record_probe_height:
        report.update(measurements=[], forwardingMeasured=False, forwardingCapsSufficient=None)

    def save():
        report_path.write_text(json.dumps(report, indent=2) + "\n")

    save()
    builder = cp.Node(cfg, "builder", extra=cfg.node_extra)
    follower = cp.Node(cfg, "follower", extra=cfg.node_extra)
    start(builder, cfg)
    start(follower, cfg)
    previous = None
    blocks = fixture["blocks"]
    try:
        for block in blocks:
            label = block.get("check", "")
            load = None
            measure = timing and label in selected_cases
            calibrate = forwarding and label in selected_cases - {"timing-gap"}
            if measure:
                assert previous is not None
                try:
                    load = measure_case(cfg, builder, follower, previous, block, measurements)
                finally:
                    if len(measurements) == len(selected_cases) * 2 * REPETITIONS:
                        report["samplesCollected"] = True
                        report["summary"] = summarize(measurements, selected_cases)
                        report["selectedTimeLimitPassed"] = all(row["blockTimeReserveSeconds"] > 0 for row in report["summary"])
                        if selected_cases == TIMING_CASES:
                            report["timeLimitPassed"] = report["selectedTimeLimitPassed"]
                    save()
            probe = record_probe_height == block["number"]
            if calibrate or probe:
                assert previous is not None
                load = calibrate_case(cfg, builder, follower, previous, block, report, save, record_probe=probe)
            sealed = block
            if label or case in ("prefix", "sparse"):
                _, sealed = build(builder, block, negative=(label == "genesis"))
            import_block(builder, sealed)
            negative = (bool(label) or (case == "prefix" and block["number"] == 2)) and not measure
            import_block(follower, sealed, negative=negative)
            expected_head([builder, follower], block)
            if probe:
                check_record_probe(follower, block, load)
            elif load is not None:
                check_timing_result(cfg, follower, block, load)
            elif label and label not in TIMING_CASES:
                check_state(follower, block, labels)
                restart(follower, cfg, block)
            previous = block
        report["replayPassed"] = True
        follower.stop()
        base = 2 if case in ("genesis", "prefix") else fixture.get("sparseBase")
        if base is not None:
            report["checkpointPassed"] = False
            save()
            check_checkpoint(cfg, builder, blocks, base, sparse=(base >= 273))
            report["checkpointPassed"] = True
            cp.log("checkpoint passed", base)
        else:
            builder.stop()
        if timing:
            cp.log("samples collected", report["samplesCollected"], len(measurements),
                   "time limit passed", report["timeLimitPassed"], "checkpoint passed", report["checkpointPassed"])
            assert report["samplesCollected"] and report["selectedTimeLimitPassed"]
        if record_probe_height:
            report["fullWorkloadQualified"] = False
            assert len(report["measurements"]) == 1 and report["measurements"][0]["minimumMatchingCap"] is not None
            report["forwardingMeasured"] = True
        if forwarding:
            assert len(report["measurements"]) == len(selected_cases - {"timing-gap"}) and all(m["minimumMatchingCap"] is not None for m in report["measurements"])
            report["forwardingMeasured"] = True
            report["selectedCapsSufficient"] = all(
                m["capReserve"] >= 0 and (m["component"] == "election" or m["appliedRecords"] == cfg.records == 16)
                for m in report["measurements"])
            if selected_cases == TIMING_CASES:
                report["forwardingCapsSufficient"] = report["selectedCapsSufficient"]
            assert report["selectedCapsSufficient"], "a configured forwarding reserve is insufficient"
        if timing or forwarding:
            report["fullWorkloadQualified"] = selected_cases == TIMING_CASES
        cp.log("GOVERNED", case.upper(), "PASSED", len(blocks), "blocks")
    finally:
        save()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("fixture", type=Path)
    parser.add_argument("work", type=Path)
    parser.add_argument("--case", choices=("both", "primary", "recovery", "genesis", "prefix", "sparse", "timing"), default="both")
    parser.add_argument("--timing", action="store_true")
    parser.add_argument("--timing-profile", choices=("package-60m", "30m"), default="package-60m")
    parser.add_argument("--forwarding", action="store_true", help="measure cap margins separately from timing")
    parser.add_argument("--timing-case", choices=sorted(TIMING_CASES), action="append",
                        help="measure only the named strict workload arm, reporting partial qualification")
    parser.add_argument("--mixed-rehearsal", action="store_true",
                        help="measure a reserved mixed Service with no admitted challenger as a rehearsal only")
    parser.add_argument("--record-probe-height", type=int, help="search one real record batch, without full-workload qualification")
    parser.add_argument("--assemble", action="store_true", help="assemble a captured readback into the replay fixture")
    args = parser.parse_args()
    if args.assemble:
        assemble(args.fixture.resolve(), args.work.resolve())
    else:
        run(args.fixture.resolve(), args.work.resolve(), args.case, args.timing, args.timing_profile, args.forwarding, args.record_probe_height, args.timing_case, args.mixed_rehearsal)
