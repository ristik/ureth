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
the complete load is legal in one block. Include timing-service if the boundary
blocks are not due for Service (see measure_load).
The trace may be split into separate complete chains using the same fixture format
if the two handoff paths are mutually exclusive. In that case run each with its
own --case primary/recovery; the combined run requires both. --case genesis
qualifies the first two certified blocks and a compact checkpoint while the longer trace is prepared.
"""

import argparse
import copy
import hashlib
import json
from pathlib import Path
import time

import checkpoint as cp

SEAL = "0xff00000000000000000000000000000000000002"
REGISTRY = cp.VR
ACK = 2
RECOVERY_ACK = 3
BOUNDARY = 6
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
                assert name.startswith(("--builder.", "--engine.")), name
                self.node_extra.append(f"{name}={value}")
        self.genesis_hash = fixture["genesisHash"]
        self.start_timeout = 120
        self.max_gas = self.flag("--unicity.max-gas")
        self.system = self.flag("--unicity.system-gas")
        self.records = self.flag("--unicity.h-records")
        self.epochs = self.flag("--unicity.max-epochs-per-update")
        genesis = json.loads(self.path.read_text())
        alloc = {"0x" + key.lower().removeprefix("0x"): value for key, value in genesis["alloc"].items()}
        assert alloc[SEAL]["code"] and alloc[REGISTRY]["code"]
        cp.log("genesis SHA-256", cp.digest(self.path), "execution genesis", self.genesis_hash,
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
    if case != "genesis":
        required.add("service")
    handoffs = {"both": ("primary", "recovery"), "genesis": ()}.get(case, (case,))
    for handoff in handoffs:
        required.update({f"{handoff}-gap", f"{handoff}-ack"})
    if timing:
        if "timing-combined" not in labels:
            required.update({"timing-ack", "timing-ordinary"})
        if not any(labels[label]["proof"] for label in ("timing-ordinary", "timing-combined") if label in labels):
            required.add("timing-service")
    assert required <= labels.keys(), required - labels.keys()
    genesis = labels["genesis"]
    assert genesis["number"] == 1 and genesis["info"]["rootEpoch"] == 1
    assert genesis["info"]["shardEpoch"] == 0 and not genesis["proof"]
    if case == "genesis":
        assert len(fixture["blocks"]) == 2 and not timing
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
    return elapsed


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
    node.finalize(block["hash"])
    return elapsed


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


def measure_load(cfg, node, block):
    """Assert the stress shapes from actual committed bytes and chain state.

    A transition acknowledgement forbids ordinary transactions. Measure the
    largest legal acknowledgement and the full ordinary case separately, and
    include all possible simultaneous record work in the latter fixture.
    """
    label = block["check"]
    info = block["info"]
    parent = block["payload"]["parentHash"]
    seats = quality_state(node, parent)["seats"]
    queue = view(node, "qualityQueue()", parent)
    assert queue[0] == 32
    offers = queue[1 + queue[1] // 32]
    removals = queue[1 + queue[2] // 32]
    pending = view(node, "pendingChanges()", parent)
    assert pending[0] == 32 and pending[1] == 32
    assert (seats, offers, removals) == (16, 20, 4), (seats, offers, removals)
    before, = view(node, "recordCursor()", parent)
    # H controls the applied custody prefix; the source import cap is 32.
    # With H=16, importing 32 fresh records cannot also be caught up for
    # Service in this block. Check the applied count from the post-state below.
    if label != "timing-service":
        assert cfg.records <= len(info["records"]) <= 32
        assert any(r["kind"] == BOUNDARY and before <= r["index"] < before + cfg.records
                   for r in info["records"]), "Boundary must be applied in this block"
    if label in ("timing-ack", "timing-combined"):
        assert len(info["b1Entries"]) == cfg.epochs == 2
        assert all(entry["members"] == 16 for entry in info["b1Entries"])
    if label in ("timing-ordinary", "timing-combined", "timing-service"):
        assert not info["transitions"] and block["payload"]["transactions"]
    if label == "timing-service":
        assert block["proof"], "the Service arm must exercise the evidence entry"
    block["recordCursorBefore"] = before
    cp.log(label, "cold parent fixture", info, "seats", seats, "offers", offers, "removals", removals, "pendingChanges", pending[1])


def check_checkpoint(cfg, full, blocks, n, sparse):
    head, parent = blocks[n - 1], blocks[n - 2]
    parent_receipts = full.rpc("eth_getBlockReceipts", parent["hash"])
    head_receipts = full.rpc("eth_getBlockReceipts", head["hash"])
    if sparse:
        assert parent_receipts and int(parent_receipts[-1]["cumulativeGasUsed"], 16) > 0
    full.stop()
    source, target = cfg.work / "export", cfg.work / "checkpoint"
    assert cp.export(cfg, full.datadir, n, source)["hash"] == head["hash"]
    replay = json.loads((source / "base.json").read_text())["companion"]
    check_proof(replay, head)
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
    for key in ("witnesses", "pairBinding"):
        assert stored["companion"][key] == head["companion"][key]
    restored.admit(head)
    if sparse:
        child = blocks[n]
        build(restored, child)
        import_block(restored, child)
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
    builder = cp.Node(cfg, "builder", extra=cfg.node_extra)
    follower = cp.Node(cfg, "follower", extra=cfg.node_extra)
    start(builder, cfg)
    start(follower, cfg)
    previous = None
    measurements = []
    blocks = fixture["blocks"]
    for block in blocks:
        label = block.get("check", "")
        measure = timing and label.startswith("timing-")
        if measure:
            # Both processes have cold execution caches; ordinary submission is
            # outside build time and finalization is outside import time.
            assert previous is not None
            builder_admit = restart(builder, cfg, previous)
            follower_admit = restart(follower, cfg, previous)
            measure_load(cfg, builder, block)
        if label:
            built_in = build(builder, block, negative=(label == "genesis"))
        import_block(builder, block)
        imported_in = import_block(follower, block, negative=bool(label) and not measure)
        if label:
            cp.same_head([builder, follower], block["number"])
            check_state(follower, block, labels)
            if measure:
                receipts = follower.rpc("eth_getBlockReceipts", block["hash"])
                ordinary = int(receipts[-1]["cumulativeGasUsed"], 16) if receipts else 0
                gross = int(block["payload"]["gasUsed"], 16)
                cursor, = view(follower, "recordCursor()", block["hash"])
                if label != "timing-service":
                    assert cursor - block["recordCursorBefore"] == cfg.records
                if label in ("timing-ordinary", "timing-combined", "timing-service"):
                    # Fill the ordinary capacity to within the smallest possible transaction.
                    assert 0 <= cfg.max_gas - cfg.system - ordinary < 21_000, ordinary
                measurements.append({"case": label, "block": block["hash"], "buildSeconds": built_in,
                                     "importSeconds": imported_in, "ordinaryGas": ordinary,
                                     "builderParentAdmissionSeconds": builder_admit,
                                     "followerParentAdmissionSeconds": follower_admit,
                                     "systemGas": gross - ordinary, "importedRecords": len(block["info"]["records"]),
                                     "appliedRecords": cursor - block["recordCursorBefore"],
                                     "b1Entries": len(block["info"]["b1Entries"])})
                cp.log(measurements[-1])
            else:
                restart(follower, cfg, block)
        previous = block
    follower.stop()
    if case == "genesis":
        check_checkpoint(cfg, builder, blocks, 2, sparse=False)
        cp.log("GOVERNED GENESIS ENGINE AND CHECKPOINT PASSED")
        return
    check_checkpoint(cfg, builder, blocks, fixture["sparseBase"], sparse=True)
    if timing:
        (work / "timings.json").write_text(json.dumps(measurements, indent=2) + "\n")
        assert all(max(m["buildSeconds"], m["importSeconds"]) < 10 for m in measurements), measurements
    cp.log("GOVERNED ENGINE AND CHECKPOINT PASSED")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("fixture", type=Path)
    parser.add_argument("work", type=Path)
    parser.add_argument("--case", choices=("both", "primary", "recovery", "genesis"), default="both")
    parser.add_argument("--timing", action="store_true")
    parser.add_argument("--assemble", action="store_true", help="assemble a captured readback into the replay fixture")
    args = parser.parse_args()
    if args.assemble:
        assemble(args.fixture.resolve(), args.work.resolve())
    else:
        run(args.fixture.resolve(), args.work.resolve(), args.case, args.timing)
