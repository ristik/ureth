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
    '--txpool.max-tx-input-bytes=4194304',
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
                self.assertIn("--txpool.max-tx-input-bytes=4194304", config.node_extra)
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
        restored.block.side_effect = lambda tag: ({"hash": head["hash"]} if tag == "finalized" else
                                                  {"stateRoot": head["hash"] if tag == 273 else child["hash"]})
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
                (files / f"static_file_{segment}_0_15").touch()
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

    def test_candidate_gas_envelope_and_reference_headroom(self):
        cfg = SimpleNamespace(records=16, record_gas=8_000_000, elect_gas=71_000_000,
                              epochs=2, system=230_000_000, max_gas=260_000_000, ordinary=30_000_000,
                              flags={}, genesis_hash="0x00", genesis_sha256="test")
        with patch.object(gc.cp, "digest", return_value="test"):
            limits = gc.limits(cfg)
        self.assertEqual(limits["requiredSystemEnvelope"], 225_952_168)
        self.assertEqual(limits["systemEnvelopeReserve"], 4_047_832)
        self.assertEqual(limits["referenceForwardingCalibration"]["electReserve"], 14_916_774)
        self.assertEqual(limits["referenceForwardingCalibration"]["recordsBatchReserve"], 26_691_070)

    def test_timing_cases_require_full_capacity_and_both_workloads(self):
        cfg = SimpleNamespace(records=16, epochs=2, ordinary=30_000_000, max_gas=260_000_000,
                              flag=lambda name: {"--txpool.max-tx-gas": 30_000_000,
                                                 "--builder.gaslimit": 260_000_000}[name])
        ack = {"proof": False, "info": {"records": [None] * 32}}
        service = {"proof": True, "info": {"records": [None] * 16}}
        cases = {"timing-ack": ack, "timing-service": service}
        gc.check_timing_cases(cfg, cases)
        for inadequate in ({"timing-ack": ack}, {"timing-ack": service, "timing-service": service},
                           {"timing-ack": {**ack, "info": {"records": [None] * 31}}, "timing-service": service}):
            with self.assertRaises(AssertionError):
                gc.check_timing_cases(cfg, inadequate)
        cfg.records = 8
        with self.assertRaises(AssertionError):
            gc.check_timing_cases(cfg, cases)

    def test_assessment_checks_actual_new_mixed_reservation(self):
        # ABI layout from Quality.sol and QualityTypes.sol.
        assessment = [0] * 20
        assessment[0:2] = [9, 123]
        assessment[9:12] = [1, 2, 0]
        assessment[12:16] = [0xfff0, 15, 0, 0]
        assessment[19] = 20 * 32
        assessment += [16, 3, 0, 0, 0] + [0] * 12
        evidence = [1, 2, 3, 4, 1, 5, 6, 8, 77, 16, 128, 99, 13 * 32, 0]
        seats = [16] + [word for i in range(1, 17) for word in [i] + [0] * 10]
        offers = [20] + [word for i in range(1, 21)
                         for word in [i] + [0] * 7 + [1] + [0] * 7]
        queue = [4 * 32, (4 + len(offers)) * 32, 0, 0] + offers + [4] + [0] * 20
        offsets = [5, 5 + len(assessment), 5 + len(assessment) + len(evidence),
                   5 + len(assessment) + len(evidence) + len(seats)]
        raw = [1] + [offset * 32 for offset in offsets] + assessment + evidence + seats + queue
        item = {"hash": "0x01", "info": {"origin": "0x01", "trHash": "0x02", "statHash": "0x03",
                "authorizedRound": 4, "rootEpoch": 5, "shardEpoch": 6}}
        with patch.object(gc, "view", return_value=raw):
            self.assertEqual(gc.check_assessment(None, item, 8)["eligibleChallengers"], 4)
            with self.assertRaises(AssertionError):
                gc.check_assessment(None, item, 9)
        for index, value in ((0, 0), (5 + 9, 0), (5 + 10, 3), (offsets[1] + 2, 99),
                             (5 + 21, 0), (5 + 13, 1)):
            invalid = list(raw)
            invalid[index] = value
            with patch.object(gc, "view", return_value=invalid), self.assertRaises(AssertionError):
                gc.check_assessment(None, item, 8)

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
                    "systemGasReserve": 100 - i, "recordBatchGrossReserveLowerBound": 80 - i,
                    "electionGrossReserveLowerBound": 50 - i, **dict.fromkeys(stages, i)}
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
