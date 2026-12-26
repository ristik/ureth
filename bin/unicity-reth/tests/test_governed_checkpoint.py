"""Synthetic checks of qualification logic; the signed Go traces run separately."""

import copy
import json
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

import governed_checkpoint as gc

# Complete checked-in bft-core cli/ubft/cmd/testdata/vr-genesis/ureth-flags.txt.
PACKAGED = [
    '--unicity.network-id=3',
    '--unicity.root-genesis-id=0xebf1ff158de2a387d4f77485f44d002041c9d0cf1ebfb10eddc601db16072f97',
    '--unicity.chain-id=3',
    '--unicity.profile-hash=0x67f34f63fda042a8fb41d272e330b3d93bc0029b2bcd97b8115e01cde854c6c6',
    '--unicity.max-epochs-per-update=2',
    '--unicity.max-gas=184732739',
    '--unicity.system-gas=124732739',
    '--txpool.max-tx-gas=60000000',
    '--txpool.max-tx-input-bytes=3110912',
    '--unicity.max-block-bytes=3112960',
    '--unicity.records-custody=0xff00000000000000000000000000000000000003',
    '--unicity.h-records=32',
    '--unicity.hook-record-gas=2743866',
    '--unicity.election=0xff00000000000000000000000000000000000003',
    '--unicity.elect-gas=9976859',
    '--unicity.genesis-commitment=0x4844296affabb043597fb04e367e66195183724db58972ead19fe6f509cabc1e',
    '--unicity.fee-collector=0x00000000000000000000000000000000000000fe',
    '--builder.gaslimit=184732739',
    '--engine.persistence-threshold=64',
]
# The composed bridge-enabled package appends these same option names.
BRIDGE = ["--unicity.bridge-receipt-release=3", "--unicity.bridge-receipt-not-before=1000",
          "--unicity.bridge-emitter-digest=0x" + "ab" * 32]


def encoded(values):
    return "0x" + "".join(f"{word:064x}" for word in values)


def block(proof=True):
    build_input = {"rootInput": "0x01", "b1Update": "0x02", "records": "0x03",
                   "pairBinding": "0xbb", "qualityPair": "0xbbcc"}
    companion = {key: build_input[key] for key in ("rootInput", "b1Update", "records")}
    companion.update(pairBinding="0xaa", witnesses=["0x01", "0x02"], provenance="build")
    if proof:
        companion["qualityProof"] = build_input["qualityPair"]
    return {"input": build_input, "companion": companion, "proof": proof, "number": 1,
            "hash": "0x11", "payload": {"parentHash": "0x00", "transactions": []}, "attributes": {}}


class QualificationTests(unittest.TestCase):
    def test_complete_packaged_flags(self):
        for vector in (PACKAGED, PACKAGED[:-3] + BRIDGE + PACKAGED[-3:]):
            with tempfile.TemporaryDirectory() as work:
                root = Path(work)
                (root / "genesis.json").write_text(json.dumps({"alloc": {
                    gc.SEAL: {"code": "0x01"}, gc.REGISTRY: {"code": "0x02"}}}))
                config = gc.Config(root, {"genesis": "genesis.json", "genesisHash": "0x00",
                                          "unicity": vector}, root / "fixture.json")
                self.assertEqual(config.unicity, [arg for arg in vector if arg.startswith("--unicity.")])
                self.assertEqual(config.node_extra, [arg for arg in vector if not arg.startswith("--unicity.")])
                self.assertIn("--txpool.max-tx-gas=60000000", config.node_extra)
                self.assertIn("--txpool.max-tx-input-bytes=3110912", config.node_extra)
                self.assertEqual(config.ordinary, 60_000_000)
                self.assertEqual(config.flags, dict(arg.split("=", 1) for arg in vector))
                import_args = gc.cp.import_args(config, root / "export", root / "restore", "0x00")
                for arg in config.unicity:
                    self.assertIn(arg, import_args)
                for arg in config.node_extra:
                    self.assertNotIn(arg, import_args)

    def test_build_reuses_actual_reply_and_refuses_wrong_binding_or_witnesses(self):
        for proof in (False, True):
            original = block(proof)
            built = {**original["companion"], "pairBinding": original["input"]["pairBinding"], "witnesses": []}
            node = Mock()
            for replacement in ({}, {"pairBinding": "0x99"}, {"witnesses": ["0x01"]}, {"provenance": "other"}):
                node.engine.side_effect = [
                    {"payloadStatus": {"status": "VALID"}, "payloadId": "0x1"},
                    {"executionPayload": original["payload"], "sealCompanion": {**built, **replacement}},
                ]
                if replacement:
                    with self.assertRaises(AssertionError):
                        gc.build(node, original)
                else:
                    _, sealed = gc.build(node, original)
                    self.assertEqual(sealed["companion"], original["companion"])
                    self.assertIsNot(sealed["companion"], original["companion"])
                    self.assertEqual(built["witnesses"], [])

    def test_initial_trace_allows_service_at_first_block(self):
        # A long bootstrap can make the first EVM block due for Service.
        # The second block still supplies the compact omission control.
        trace = []
        for n, proof in enumerate((True, False, True), 1):
            item = block(proof)
            item["executionPayload"] = {"blockNumber": hex(n), "blockHash": f"0x{n:064x}",
                                        "parentHash": f"0x{n-1:064x}", "transactions": []}
            item["attributes"]["parentBeaconBlockRoot"] = "0x00"
            trace.append(item)
        trace[0]["check"] = "genesis"
        trace[2]["check"] = "service"
        with tempfile.TemporaryDirectory() as tmp:
            cfg = SimpleNamespace(admissions=Path(tmp), genesis_hash=f"0x{0:064x}")
            with patch.object(gc.cp, "H", return_value={"rootEpoch": 1, "shardEpoch": 0}):
                gc.check_trace(cfg, {"blocks": copy.deepcopy(trace[:2])}, "genesis", False)
                gc.check_trace(cfg, {"blocks": copy.deepcopy(trace)}, "prefix", False)
                with self.assertRaises(AssertionError):
                    gc.check_trace(cfg, {"blocks": copy.deepcopy(trace[:2])}, "prefix", False)
                invalid = copy.deepcopy(trace)
                invalid[1]["proof"] = True
                invalid[1]["companion"]["qualityProof"] = invalid[1]["input"]["qualityPair"]
                with self.assertRaises(AssertionError):
                    gc.check_trace(cfg, {"blocks": invalid}, "prefix", False)

    def test_sparse_base_requires_proof_and_child(self):
        # The synthetic trace has genuine linked payload identities and explicit
        # handoff records for the parser. No Engine execution is claimed here.
        trace = []
        for n in range(1, 275):
            item = block(proof=n in (271, 273))
            h = f"0x{n:064x}"
            item["executionPayload"] = {"blockNumber": hex(n), "blockHash": h,
                                        "parentHash": f"0x{n-1:064x}", "transactions": ["0x01"]}
            item["attributes"]["parentBeaconBlockRoot"] = "0x00"
            trace.append(item)
        trace[0]["check"] = "genesis"
        trace[1]["check"] = "primary-gap"
        trace[2]["check"] = "primary-ack"
        trace[270]["check"] = "service"
        root_info = {"rootEpoch": 2, "shardEpoch": 1, "records": []}
        inspections = [{"rootEpoch": 1, "shardEpoch": 0}, root_info,
                       {**root_info, "records": [{"kind": 2, "index": 1, "data": encoded([1])},
                                                  {"kind": 6, "index": 2, "data": encoded([1, 0, 2, 1, 0, 0, 0])}]},
                       root_info]
        with tempfile.TemporaryDirectory() as tmp:
            cfg = SimpleNamespace(admissions=Path(tmp), genesis_hash=f"0x{0:064x}")
            for sparse_base in (273, 272, 274):
                with patch.object(gc.cp, "H", side_effect=inspections):
                    fixture = {"blocks": copy.deepcopy(trace), "sparseBase": sparse_base}
                    if sparse_base == 273:
                        gc.check_trace(cfg, fixture, "primary", False)
                    else:
                        with self.assertRaises(AssertionError):
                            gc.check_trace(cfg, fixture, "primary", False)
            for item in trace[1:]:
                item.pop("check", None)
            with patch.object(gc.cp, "H", return_value=inspections[0]):
                gc.check_trace(cfg, {"blocks": copy.deepcopy(trace), "sparseBase": 273}, "sparse", False)
                for bad in (272, 274):
                    with self.assertRaises(AssertionError):
                        gc.check_trace(cfg, {"blocks": copy.deepcopy(trace), "sparseBase": bad}, "sparse", False)

    def test_checkpoint_companion_uses_replay_fields_and_local_admission(self):
        parent, head, child = (block(proof) for proof in (False, True, False))
        for number, item in enumerate((parent, head, child), 272):
            item["number"] = number
            item["hash"] = f"0x{number:064x}"
            item["payload"]["stateRoot"] = item["hash"]
        replay = {key: value for key, value in head["companion"].items()
                  if key in ("qualityProof", "rootInput", "b1Update", "records")}
        local_head = {**head["companion"], "provenance": "reexec"}
        receipts = [{"cumulativeGasUsed": "0x5208"}]
        full = Mock()
        full.rpc.return_value = receipts
        restored = Mock()
        restored.block.side_effect = lambda tag: {"hash": head["hash"], "stateRoot": head["hash"]}
        restored.rpc.side_effect = [receipts, receipts, {"status": "found", "companion": local_head},
                                    {"status": "found", "companion": child["companion"]}]
        sealed = {**child, "companion": dict(child["companion"])}
        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp)
            cfg = SimpleNamespace(work=work, node_extra=[])
            (work / "export").mkdir()
            (work / "export" / "base.json").write_text(json.dumps({"companion": replay}))
            files = work / "checkpoint" / "static_files"
            files.mkdir(parents=True)
            for segment in gc.SEGMENTS:
                (files / f"static_file_{segment}_0_7").touch()
                (files / f"static_file_{segment}_272_279").touch()
            # The restored node advances to the real child after importing it.
            def import_child(node, actual):
                self.assertIs(actual, sealed)
                node.block.side_effect = lambda tag: {"hash": child["hash"], "stateRoot": child["hash"]}
            with (patch.object(gc.cp, "export", return_value={"hash": head["hash"]}),
                  patch.object(gc.cp, "import_args"), patch.object(gc.cp, "tool"),
                  patch.object(gc.cp, "Node", return_value=restored), patch.object(gc, "start"),
                  patch.object(gc, "build", return_value=(0.1, sealed)),
                  patch.object(gc, "import_block", side_effect=import_child)):
                gc.check_checkpoint(cfg, full, [None] * 271 + [parent, head, child], 273, True)
            restored.admit.assert_called_once_with(head)

    def test_candidate_gas_envelope(self):
        cfg = SimpleNamespace(records=16, record_gas=8_000_000, elect_gas=96_000_000,
                              epochs=2, system=256_000_000, max_gas=286_000_000, ordinary=30_000_000,
                              flags={}, genesis_hash="0x00", genesis_sha256="test")
        with patch.object(gc.cp, "digest", return_value="test"):
            limits = gc.limits(cfg)
        self.assertEqual(limits["requiredSystemEnvelope"], 250_952_168)
        self.assertEqual(limits["systemEnvelopeReserve"], 5_047_832)
        self.assertNotIn("referenceForwardingCalibration", limits)

    def test_distinct_legal_timing_cases_and_package_capacity(self):
        cfg = SimpleNamespace(records=16, epochs=2, ordinary=60_000_000, max_gas=316_000_000,
                              system=256_000_000)
        cfg.flag = lambda name: {"--txpool.max-tx-gas": cfg.ordinary, "--builder.gaslimit": cfg.max_gas}[name]
        entries = [{"epoch": 2, "members": 16}, {"epoch": 3, "members": 16}]
        cases = {label: {"number": i + 2, "proof": label == "timing-service",
                        "info": {"transitions": 1 if label == "timing-gap" else 0,
                                 "b1Entries": entries if label == "timing-gap" else [],
                                 "records": [None] * 32 if label == "timing-backlog" else []},
                        "payload": {"transactions": [] if label == "timing-gap" else ["0x01"]},
                        "expectedAppliedKinds": [1] * 16}
                 for i, label in enumerate(sorted(gc.TIMING_CASES))}
        gc.check_timing_cases(cfg, cases)
        service = {"timing-service": cases["timing-service"]}
        gc.check_timing_cases(cfg, service, expected_cases={"timing-service"})
        with self.assertRaises(AssertionError):
            gc.check_timing_cases(cfg, service)
        for mutate in (lambda c: c.pop("timing-boundary"),
                       lambda c: c["timing-boundary"]["info"].update(b1Entries=entries),
                       lambda c: c["timing-backlog"]["info"].update(records=[None] * 31),
                       lambda c: c["timing-backlog"].update(expectedAppliedKinds=[1]),
                       lambda c: c["timing-gap"]["payload"].update(transactions=["0x01"]),
                       lambda c: c["timing-service"].update(proof=False),
                       lambda c: c["timing-gap"].update(number=c["timing-boundary"]["number"])):
            invalid = copy.deepcopy(cases)
            mutate(invalid)
            with self.assertRaises(AssertionError):
                gc.check_timing_cases(cfg, invalid)
        cfg.ordinary, cfg.max_gas = 30_000_000, 286_000_000
        with self.assertRaises(AssertionError):
            gc.check_timing_cases(cfg, cases)
        gc.check_timing_cases(cfg, cases, "30m")
        cfg.records = 8
        with self.assertRaises(AssertionError):
            gc.check_timing_cases(cfg, cases, "30m")

    def test_assessment_checks_actual_new_mixed_reservation(self):
        assessment = [0] * 20
        assessment[0:2] = [9, 123]
        assessment[3:5] = [100, 200]
        assessment[9:12] = [1, 2, 0]
        assessment[12:16] = [0x7ff0, 0x800f, 0, 0]
        assessment[19] = 20 * 32
        assessment += [16, 3, 0, 0, 0] + [0] * 12
        evidence = [1, 2, 3, 4, 1, 5, 6, 8, 77, 16, 128, 99, 13 * 32, 0]
        seats = [16] + [word for i in range(1, 17) for word in [i] + [0] * 10]
        entries = [[i, 1, 100 if i <= 16 else 1_000_000 + i, 0, 0, 0, 0, 0,
                    1, int(i <= 16), 0, 0, 0, 100, 200, 0] for i in range(1, 21)]
        offers = [20] + [word for entry in entries for word in entry]
        removals = [4] + [word for i in range(5, 9) for word in [i, i, 100, 200, i * 7]]
        queue = [4 * 32, (4 + len(offers)) * 32, 0, 0] + offers + removals
        offsets = [5, 5 + len(assessment), 5 + len(assessment) + len(evidence),
                   5 + len(assessment) + len(evidence) + len(seats)]
        raw = [1] + [offset * 32 for offset in offsets] + assessment + evidence + seats + queue
        item = {"hash": "0x01", "info": {"origin": "0x01", "trHash": "0x02", "statHash": "0x03",
                "authorizedRound": 4, "rootEpoch": 5, "shardEpoch": 6, "progress": 100, "ucTime": 200}}
        policy = [0] * 21
        policy[18:21] = [10, 100, 10_000]
        load = {"module": "0x1234", "scheduledChangeIds": list(range(5, 9)),
                "scheduledChanges": [{"kind": 10, "payloadHash": i * 7} for i in range(5, 9)]}
        selected = [32, 16] + [word for i in range(2, 18) for word in [i, 1, 2, 2, 3]]
        responses = {"lastAssessment()": raw, "qualityPolicy()": policy, "ELECTION()": [1],
                     "frozenMembers(bytes32)": selected}
        def view(_node, signature, *_args, **_kwargs):
            return responses[signature]
        with patch.object(gc, "view", side_effect=view), patch.object(gc, "quality_state", return_value={"openOutput": 123}):
            self.assertEqual(gc.check_assessment(None, item, 8, load)["selectedChallengers"], [17])
            with self.assertRaises(AssertionError):
                gc.check_assessment(None, item, 9, load)
            for index, value in ((0, 0), (5 + 9, 0), (5 + 10, 3), (offsets[1] + 2, 99),
                                 (5 + 21, 0), (5 + 13, 1),
                                 # Each disqualifier on the first challenger.
                                 *((offsets[3] + 5 + 16 * 16 + field, value)
                                   for field, value in ((8, 0), (9, 1), (15, 1), (2, 99), (13, 101), (14, 201)))):
                invalid = list(raw)
                invalid[index] = value
                responses["lastAssessment()"] = invalid
                with self.assertRaises(AssertionError):
                    gc.check_assessment(None, item, 8, load)
            responses["lastAssessment()"] = raw
            responses["frozenMembers(bytes32)"] = [32, 16] + [word for i in range(1, 17) for word in [i, 1, 2, 2, 3]]
            with self.assertRaises(AssertionError):
                gc.check_assessment(None, item, 8, load)
            rehearsal = gc.check_assessment(None, item, 8, load, rehearsal=True)
            self.assertFalse(rehearsal["strictMixedQualified"])
            self.assertEqual(rehearsal["selectedChallengers"], [])

    def test_expected_head_refuses_agreement_on_wrong_finality(self):
        item = block()
        item["payload"]["stateRoot"] = "0x22"
        nodes = [Mock(), Mock()]
        for node in nodes:
            node.block.side_effect = lambda tag: {"hash": "0x00" if tag == "finalized" else "0x11", "stateRoot": "0x22"}
        with self.assertRaises(AssertionError):
            gc.expected_head(nodes, item)
        for node in nodes:
            node.block.side_effect = lambda tag: {"hash": "0x11", "stateRoot": "0x22"}
        gc.expected_head(nodes, item)

    def test_forwarding_search_checks_adjacent_values_without_repeats(self):
        calls = []
        def matches(cap):
            calls.append(cap)
            return cap >= 73
        self.assertEqual(gc.minimum_matching_cap(100, matches), 73)
        self.assertIn(73, calls)
        self.assertIn(72, calls)
        self.assertEqual(len(calls), len(set(calls)))
        with self.assertRaises(AssertionError):
            gc.minimum_matching_cap(100, lambda _: False)
        with self.assertRaises(AssertionError):
            gc.minimum_matching_cap(100, lambda _: True)

    def test_host_calibration_environment_uses_normal_node_cleanup(self):
        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp)
            cfg = SimpleNamespace(work=work, node_extra=[])
            node = Mock()
            node.proc.pid = 1
            def clone(*_args, **_kwargs):
                (work / "probe").mkdir()
            with (patch.object(gc.subprocess, "run", side_effect=clone) as command,
                  patch.object(gc.cp, "Node", return_value=node) as create,
                  patch.object(gc, "start"), patch.object(Path, "read_text", return_value="0::/test\n"),
                  patch.object(gc, "cgroup_limits", return_value={"cpuQuotaCores": None, "memoryMaxBytes": None}),
                  patch.object(gc.os, "sched_getaffinity", return_value={0, 1}, create=True)):
                result, _, _ = gc.timed_node(cfg, work / "parent", "probe", "host", lambda _: True,
                                             ("UNICITY_TEST_FORWARDING_CAP=probe",))
                self.assertTrue(result)
                self.assertEqual(create.call_args.kwargs["launcher"], ["env", "UNICITY_TEST_FORWARDING_CAP=probe"])
                node.stop.assert_called_once()
                command.assert_called_once()
                self.assertFalse((work / "probe").exists())

    def test_primary_boundary_requires_actual_healthy_installation_and_changes(self):
        cfg = SimpleNamespace(ordinary=60_000_000, system=256_000_000, records=16,
                              record_gas=8_000_000, elect_gas=96_000_000)
        item = block(False)
        item.update(check="timing-boundary", info={"records": [None] * 16, "b1Entries": [],
                    "rootEpoch": 2, "shardEpoch": 1, "recordTargetCount": 16})
        item["payload"].update(transactions=["0x01"], gasUsed=hex(70_000_000))
        roster = [[i] for i in range(1, 17)]
        state = {"healthy": True, "acknowledged": True, "caughtUp": True, "rootEpoch": 2,
                 "shardEpoch": 1, "roster": roster, "pendingPair": 0}
        load = {"recordCursorBefore": 0, "recordCountBefore": 0, "appliedPrefix": [{"kind": 1}] * 14 + [{"kind": 2}, {"kind": 6}],
                "custody": "0x01", "boundary": [7, 2, 2, 1, 10, 0, 2],
                "expectedRoster": roster, "boundChanges": [11, 12]}
        node = Mock()
        node.rpc.return_value = [{"cumulativeGasUsed": hex(cfg.ordinary)}]
        views = {"recordCursor()": [16], "recordCount()": [16], "recordTargetCount()": [16], "lastAcked()": [7]}
        changes = {11: {"state": 4, "activeEpoch": 2}, 12: {"state": 5}}
        with (patch.object(gc, "expected_head"), patch.object(gc, "quality_state", return_value=state),
              patch.object(gc, "check_record_effects"),
              patch.object(gc, "view", side_effect=lambda n, sig, *a, **k: views[sig]),
              patch.object(gc, "output", return_value=(5, roster, [11, 12])) as output,
              patch.object(gc, "change", side_effect=lambda n, h, i: changes[i])):
            self.assertEqual(gc.check_timing_result(cfg, node, item, load)["appliedRecords"], 16)
            original = load["appliedPrefix"]
            load["appliedPrefix"] = original[-2:]
            views["recordCursor()"] = [2]
            with self.assertRaises(AssertionError):
                gc.check_timing_result(cfg, node, item, load)
            load["appliedPrefix"] = original
            views["recordCursor()"] = [16]
            for field, invalid in (("healthy", False), ("acknowledged", False), ("shardEpoch", 0), ("roster", [])):
                old = state[field]
                state[field] = invalid
                with self.assertRaises(AssertionError):
                    gc.check_timing_result(cfg, node, item, load)
                state[field] = old
            output.return_value = (2, roster, [11, 12])
            with self.assertRaises(AssertionError):
                gc.check_timing_result(cfg, node, item, load)
            output.return_value = (5, roster, [11, 12])
            changes[11]["state"] = 3
            with self.assertRaises(AssertionError):
                gc.check_timing_result(cfg, node, item, load)

    def test_record_batch_refuses_skipped_or_duplicate_records(self):
        records = [{"kind": gc.CLOSURE, "data": encoded([i])} for i in range(1, 17)]
        assignment = [0] * 16
        assignment[0] = 2
        with patch.object(gc, "view", side_effect=lambda n, sig, *a: (
                assignment if sig == "assignments(bytes32)" else [16])):
            effects = gc.record_effects(None, "0x01", records, "0x02", 0)
            self.assertEqual(len(effects["closures"]), 16)
            assignment[0] = 0  # custody never reserved this assignment
            with self.assertRaises(AssertionError):
                gc.record_effects(None, "0x01", records, "0x02", 0)
            assignment[0] = 2
            with self.assertRaises(AssertionError):
                gc.record_effects(None, "0x01", records[:-1] + records[:1], "0x02", 0)
            with self.assertRaises(AssertionError):
                gc.check_record_effects(None, "0x03", {"recordEffects": effects, "custody": "0x02"})

    def test_applied_record_can_come_from_previously_imported_prefix(self):
        raw = [32, 7, 12, 11, 6, 100, 200, 7 * 32, 64, 42, 43]
        with patch.object(gc, "view", return_value=raw):
            self.assertEqual(gc.record_at(None, "0x01", 7), {"index": 7, "kind": 6, "data": encoded([42, 43])})

    def test_cgroup_limits_include_ancestors(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            child = root / "user" / "scope"
            child.mkdir(parents=True)
            (child / "cpu.max").write_text("100000 100000")
            (child / "memory.max").write_text(str(gc.DEPLOYED_MEMORY))
            (root / "user" / "cpu.max").write_text("50000 100000")
            (root / "memory.max").write_text("max")
            self.assertEqual(gc.cgroup_limits("/user/scope", root),
                             {"cpuQuotaCores": 0.5, "memoryMaxBytes": gc.DEPLOYED_MEMORY})

    def test_measurement_uses_fresh_nodes_after_preparation_and_imports_built_reply(self):
        builder, follower = Mock(), Mock()
        follower.datadir = Path("parent")
        previous = {"hash": "0x00"}
        item = {**block(), "check": "timing-service"}
        sealed = {**item, "companion": dict(item["companion"])}
        sampled = []
        events = []
        builder.stop.side_effect = lambda: events.append("builder stopped")
        follower.stop.side_effect = lambda: events.append("follower stopped")

        def preparation(_cfg, node, _item):
            self.assertIs(node, follower)
            events.append("prepared")
            return {"recordCursorBefore": 0}

        def fresh(_cfg, source, name, mode, action):
            self.assertEqual(events, ["prepared", "builder stopped", "follower stopped"])
            self.assertEqual(source, follower.datadir)
            node = Mock()
            sampled.append((name, mode, node))
            result = action(node)
            node.admit.assert_called_once_with(previous)
            return result, 0.1, {"cpuQuotaCores": 1 if mode == "deployed" else None}

        def checked_import(node, actual):
            self.assertIs(actual, sealed)
            self.assertIs(node, sampled[-1][2])
            return 0.2, 0.3

        measurements = []
        with (patch.object(gc, "measure_load", side_effect=preparation),
              patch.object(gc, "timed_node", side_effect=fresh),
              patch.object(gc, "build", return_value=(0.4, sealed)),
              patch.object(gc, "import_block", side_effect=checked_import),
              patch.object(gc, "check_timing_result", return_value={"systemGasReserve": 1}),
              patch.object(gc, "start"), patch.object(gc.cp, "log")):
            gc.measure_case(None, builder, follower, previous, item, measurements)
        self.assertEqual(len(measurements), 10)
        self.assertEqual(len(sampled), 20)
        self.assertEqual(len({name for name, _, _ in sampled}), 20)
        self.assertEqual(len({id(node) for _, _, node in sampled}), 20)
        self.assertEqual([mode for _, mode, _ in sampled], ["deployed"] * 10 + ["host"] * 10)
        builder.admit.assert_called_once_with(previous)
        follower.admit.assert_called_once_with(previous)

    def test_summary_requires_all_five_repetitions_in_both_modes(self):
        stages = ("builderStartupSeconds", "followerStartupSeconds", "builderParentAdmissionSeconds",
                  "followerParentAdmissionSeconds", "buildSeconds", "importSeconds", "finalizeSeconds")
        samples = [{"case": "timing-ack", "mode": mode, "iteration": i,
                    "systemGasReserve": 100 - i, **dict.fromkeys(stages, i)}
                   for mode in ("deployed", "host") for i in range(1, 6)]
        summary = gc.summarize(samples, {"timing-ack"})
        self.assertEqual(len(summary), 2)
        for row in summary:
            self.assertEqual(row["buildSeconds"], {"median": 3, "maximum": 5})
            self.assertEqual(row["blockTimeReserveSeconds"], 5)
            self.assertEqual(row["minimumSystemGasReserve"], 95)
        with self.assertRaises(AssertionError):
            gc.summarize(samples[:-1], {"timing-ack"})


if __name__ == "__main__":
    unittest.main()
