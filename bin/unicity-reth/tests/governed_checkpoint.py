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
genesis, primary-gap, primary-ack, recovery-gap, recovery-ack, service. Optional
measurement labels are timing-ack and timing-ordinary, or timing-combined when
B1/Boundary and ordinary load are legal together. Include timing-service when
neither ordinary arm exercises Service, and a separate 32-import arm when
needed. --timing runs five fresh build/import pairs per arm in each of two
resource modes on a Linux dev host with cgroup v2 and a user systemd manager.
Use a work filesystem with room for one stopped-node copy at a time.
The trace may be split into separate complete chains using the same fixture format
if the two handoff paths are mutually exclusive. In that case run each with its
own --case primary/recovery; the combined run requires both. --case genesis
qualifies the first two certified blocks and a compact checkpoint while the longer trace is prepared.
--case prefix rebuilds and imports every captured block of an initial trace,
including at least one proof-bearing block and a compact omission checkpoint.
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
REPETITIONS = 5
DEPLOYED_MEMORY = 1536 * 1024 * 1024
SEGMENTS = ("headers", "transactions", "receipts", "transaction-senders",
            "account-change-sets", "storage-change-sets")


def words(raw):
    data = bytes.fromhex(raw.removeprefix("0x"))
    assert len(data) % 32 == 0
    return [int.from_bytes(data[i:i + 32], "big") for i in range(0, len(data), 32)]


def view(node, signature, block_hash, address=REGISTRY):
    selector = node.rpc("web3_sha3", "0x" + signature.encode().hex())[:10]
    return words(node.rpc("eth_call", {"to": address, "data": selector},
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
            "shardEpoch": assignment[2], "digest": status[4], "seats": assignment[5]}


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


def check_trace(cfg, fixture, case, timing):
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
    if case not in ("genesis", "prefix"):
        required.add("service")
    handoffs = {"both": ("primary", "recovery"), "genesis": (), "prefix": ()}.get(case, (case,))
    for handoff in handoffs:
        required.update({f"{handoff}-gap", f"{handoff}-ack"})
    if timing:
        check_timing_cases(cfg, labels)
    assert required <= labels.keys(), required - labels.keys()
    genesis = labels["genesis"]
    assert genesis["number"] == 1 and genesis["info"]["rootEpoch"] == 1
    assert genesis["info"]["shardEpoch"] == 0
    if case in ("genesis", "prefix"):
        assert not timing and len(fixture["blocks"]) >= 2
        assert not fixture["blocks"][1]["proof"], "compact omission control"
        if case == "genesis":
            assert len(fixture["blocks"]) == 2
        else:
            assert any(block["proof"] for block in fixture["blocks"]), "prefix must exercise Service"
            if "service" in labels:
                assert labels["service"]["proof"]
        return labels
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
    assert sealed == block["companion"], "sealed companion diverged from Go capture"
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
        assert not state["acknowledged"], state
        span = 2 if label.startswith("recovery") else 1
        assert state["rootEpoch"] + span == state["installedRootEpoch"], state
    elif label in ("primary-ack", "recovery-ack", "genesis", "service"):
        assert state["acknowledged"] and state["healthy"] and state["caughtUp"], state
        assert state["rootEpoch"] == state["installedRootEpoch"], state
        assert state["shardEpoch"] == state["installedShardEpoch"], state
        if label == "recovery-ack":
            assert state["digest"] == labels["recovery-gap"]["state"]["digest"], state
        if label == "primary-ack":
            assert state["digest"] != labels["primary-gap"]["state"]["digest"], state
    block["state"] = state


def check_timing_cases(cfg, labels):
    assert (cfg.records, cfg.epochs, cfg.ordinary) == (16, 2, 30_000_000)
    assert cfg.flag("--txpool.max-tx-gas") == cfg.ordinary
    assert cfg.flag("--builder.gaslimit") == cfg.max_gas
    cases = {label: block for label, block in labels.items() if label.startswith("timing-")}
    assert 2 <= len(cases) <= 3, cases.keys()
    assert cases.keys() <= {"timing-ack", "timing-ordinary", "timing-combined", "timing-service"}
    assert {"timing-ack", "timing-combined"} & cases.keys()
    ordinary = {"timing-ordinary", "timing-combined", "timing-service"}
    assert any(label in ordinary and block["proof"] for label, block in cases.items())
    assert any(not block["proof"] and len(block["info"]["records"]) == 32
               for block in cases.values()), "missing legal 32-import arm"


def queue_load(queue, seat_ids):
    # Queue is a dynamic Solidity tuple. Offsets are relative to the tuple start.
    offers_offset, removals_offset = queue[0] // 32, queue[1] // 32
    offers, removals = queue[offers_offset], queue[removals_offset]
    assert (offers, removals) == (20, 4), (offers, removals)
    entries = [queue[offers_offset + 1 + 16 * i:offers_offset + 1 + 16 * (i + 1)]
               for i in range(offers)]
    assert all(len(entry) == 16 for entry in entries)
    assert len(queue) >= removals_offset + 1 + 5 * removals
    return {"offers": offers, "removals": removals,
            "eligibleChallengers": sum(entry[0] not in seat_ids and entry[8] == 1 for entry in entries)}


def last_attempt(node, block_hash):
    raw = view(node, "lastAssessment()", block_hash)
    assert raw[0] in (0, 1)
    return raw[raw[1] // 32] if raw[0] else 0


def check_assessment(node, block, previous_attempt):
    """The Service hook must persist a new mixed selection, not a cheap Hold or fault."""
    raw = view(node, "lastAssessment()", block["hash"])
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
    load = queue_load(queue, seat_ids)
    assert load["eligibleChallengers"] >= 4, load
    departures = assessment[assessment[19] // 32:]
    assert departures[0] == 16 and len(departures) >= 17
    changed = sum(reason != 0 for reason in departures[1:17])
    assert changed > 0, departures[:17]
    # Match the expensive mixed selection shape: healthy incumbents and several
    # poor/unmeasured/silent seats competing with four eligible newcomers.
    affected = (assessment[13] | assessment[14] | assessment[15]).bit_count()
    assert assessment[12] and affected >= 4, assessment[12:19]
    return {**load, "attempt": assessment[0], "mode": assessment[9], "outcome": assessment[10],
            "classes": assessment[12:19], "affectedSeats": affected, "departures": changed}


def measure_load(cfg, node, block):
    """Validate the parent on the preparation node, before any timed process starts."""
    label = block["check"]
    info = block["info"]
    parent = block["payload"]["parentHash"]
    assert quality_state(node, parent)["seats"] == 16
    assignment = view(node, "qualityAssignment()", parent)
    seat_ids = {assignment[6 + 11 * i] for i in range(16)}
    queue = view(node, "qualityQueue()", parent)
    assert queue[0] == 32
    load = queue_load(queue[1:], seat_ids)
    pending = view(node, "pendingChanges()", parent)
    assert pending[0] == 32 and pending[1] == 32 and len(pending) == 34
    module = view(node, "activeModule()", parent)
    assert len(module) == 21 and module[6] == 10_000_000, module
    before, = view(node, "recordCursor()", parent)
    records = info["records"]
    assert len(records) == (16 if block["proof"] else 32), (label, len(records))
    if label in ("timing-ack", "timing-combined"):
        assert len(info["b1Entries"]) == 2
        assert all(entry["members"] == 16 for entry in info["b1Entries"])
        applied = [r for r in records if before <= r["index"] < before + cfg.records]
        boundary = next(r for r in applied if r["kind"] == BOUNDARY)
        fields = words(boundary["data"])
        assert len(fields) == 7 and fields[5] in (0, 1)
        assert fields[2:4] == [info["rootEpoch"], info["shardEpoch"]]
        assert any(r["kind"] == (RECOVERY_ACK if fields[5] else ACK)
                   and r["index"] < boundary["index"] and words(r["data"])[0] == fields[0]
                   for r in applied), "matching Ack must be applied before Boundary"
    if label in ("timing-ordinary", "timing-combined", "timing-service"):
        assert not info["transitions"] and block["payload"]["transactions"]
    if label == "timing-service":
        assert block["proof"]
    return {**load, "seats": 16, "pendingChanges": 32, "recordCursorBefore": before,
            "previousAttempt": last_attempt(node, parent), "moduleCodeHash": f"0x{module[1]:064x}",
            "moduleGasBounds": module[6:14]}


def check_timing_result(cfg, node, block, load):
    assert node.block("finalized")["hash"] == block["hash"]
    assert node.block(block["number"])["stateRoot"] == block["payload"]["stateRoot"]
    state = quality_state(node, block["hash"])
    receipts = node.rpc("eth_getBlockReceipts", block["hash"])
    assert len(receipts) == len(block["payload"]["transactions"])
    ordinary = int(receipts[-1]["cumulativeGasUsed"], 16) if receipts else 0
    gross = int(block["payload"]["gasUsed"], 16)
    cursor, = view(node, "recordCursor()", block["hash"])
    applied = cursor - load["recordCursorBefore"]
    assert applied == cfg.records
    if block["check"] in ("timing-ordinary", "timing-combined", "timing-service"):
        assert 0 <= cfg.ordinary - ordinary < 21_000, ordinary
    assert 0 <= gross - ordinary <= cfg.system
    result = {"ordinaryGas": ordinary, "systemGas": gross - ordinary,
              "systemGasReserve": cfg.system - (gross - ordinary),
              # Every component's actual gross spend is bounded above by system gas.
              # This is a conservative reserve bound, not a forwarding threshold.
              "recordBatchGrossReserveLowerBound": cfg.records * cfg.record_gas + 150_000 - (gross - ordinary),
              "electionGrossReserveLowerBound": cfg.elect_gas - (gross - ordinary),
              "appliedRecords": applied,
              "importedRecords": len(block["info"]["records"]),
              "b1Entries": len(block["info"]["b1Entries"])}
    if block["proof"]:
        assert state["healthy"] and state["caughtUp"] and state["acknowledged"], state
        result["assessment"] = check_assessment(node, block, load["previousAttempt"])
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
            "requiredSystemEnvelope": required, "systemEnvelopeReserve": cfg.system - required,
            "referenceForwardingCalibration": {
                "source": "#152 cold mixed host election and legacy compatibility records; composed thresholds pending",
                "electMinimum": 56_083_226, "electReserve": cfg.elect_gas - 56_083_226,
                "recordsBatchMinimum": 101_308_930, "recordsBatchReserve": cfg.records * cfg.record_gas - 101_308_930,
            }}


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


def timed_node(cfg, source, name, mode, action):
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
            if launcher:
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
            row["recordBatchGrossReserveLowerBound"] = min(m["recordBatchGrossReserveLowerBound"] for m in samples)
            row["electionGrossReserveLowerBound"] = min(m["electionGrossReserveLowerBound"] for m in samples)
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
    extra = ["--test-static-blocks-per-file", "16"] if sparse else []
    cp.tool(cp.import_args(cfg, source, target, head["hash"], *extra))
    args = list(cfg.node_extra)
    if sparse:
        for segment in SEGMENTS:
            prefix = f"static_file_{segment}_"
            files = target / "static_files"
            assert any(files.glob(prefix + "0_15*")), segment
            assert not any(files.glob(prefix + "16_31*")), segment
            args += [f"--static-files.blocks-per-file.{segment}", "16"]
    restored = cp.Node(cfg, "restored", target, extra=args, binary=cp.FOLLOW)
    start(restored, cfg)
    assert restored.block("finalized")["hash"] == head["hash"]
    assert restored.block(n)["stateRoot"] == head["payload"]["stateRoot"]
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
        assert restored.block("finalized")["hash"] == child["hash"]
        assert restored.block(child["number"])["stateRoot"] == child["payload"]["stateRoot"]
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


def run(source, work, case, timing):
    work.mkdir(parents=True, exist_ok=True)
    assert not list(work.iterdir()), "work directory must be empty"
    cp.H = cp.Helper()
    fixture = json.loads(source.read_text())
    cfg = Config(work, fixture, source)
    labels = check_trace(cfg, fixture, case, timing)
    measurements = []
    timing_limits = None
    if timing:
        assert Path("/sys/fs/cgroup/cgroup.controllers").is_file(), "timing needs Linux cgroup v2"
        timing_limits = limits(cfg)
        timing_limits["fixtureSha256"] = cp.digest(source)
        timing_limits["helperSha256"] = cp.digest(Path(shutil.which(cp.CHAIN) or cp.CHAIN))
        (work / "timings.json").write_text(json.dumps({"limits": timing_limits, "samples": [],
                                                        "complete": False}, indent=2) + "\n")
    builder = cp.Node(cfg, "builder", extra=cfg.node_extra)
    follower = cp.Node(cfg, "follower", extra=cfg.node_extra)
    start(builder, cfg)
    start(follower, cfg)
    previous = None
    blocks = fixture["blocks"]
    for block in blocks:
        label = block.get("check", "")
        measure = timing and label.startswith("timing-")
        if measure:
            assert previous is not None
            try:
                measure_case(cfg, builder, follower, previous, block, measurements)
            finally:
                (work / "timings.json").write_text(json.dumps({"limits": timing_limits, "samples": measurements,
                                                                "complete": False}, indent=2) + "\n")
        sealed = block
        if label or case == "prefix":
            _, sealed = build(builder, block, negative=(label == "genesis"))
        import_block(builder, sealed)
        negative = (bool(label) or (case == "prefix" and block["number"] == 2)) and not measure
        import_block(follower, sealed, negative=negative)
        if label or case == "prefix":
            cp.same_head([builder, follower], block["number"])
        if label:
            check_state(follower, block, labels)
            if not measure:
                restart(follower, cfg, block)
        previous = block
    follower.stop()
    if case in ("genesis", "prefix"):
        check_checkpoint(cfg, builder, blocks, 2, sparse=False)
        cp.log("GOVERNED", case.upper(), "ENGINE AND CHECKPOINT PASSED", len(blocks), "blocks")
        return
    if timing:
        cases = {label for label in labels if label.startswith("timing-")}
        summary = summarize(measurements, cases)
        (work / "timings.json").write_text(json.dumps({"limits": timing_limits, "samples": measurements,
                                                       "summary": summary, "complete": True}, indent=2) + "\n")
        assert all(row["blockTimeReserveSeconds"] > 0 for row in summary), summary
    check_checkpoint(cfg, builder, blocks, fixture["sparseBase"], sparse=True)
    cp.log("GOVERNED ENGINE AND CHECKPOINT PASSED")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("fixture", type=Path)
    parser.add_argument("work", type=Path)
    parser.add_argument("--case", choices=("both", "primary", "recovery", "genesis", "prefix"), default="both")
    parser.add_argument("--timing", action="store_true")
    parser.add_argument("--assemble", action="store_true", help="assemble a captured readback into the replay fixture")
    args = parser.parse_args()
    if args.assemble:
        assemble(args.fixture.resolve(), args.work.resolve())
    else:
        run(args.fixture.resolve(), args.work.resolve(), args.case, args.timing)
