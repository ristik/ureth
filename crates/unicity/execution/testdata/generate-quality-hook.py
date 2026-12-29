"""Export cold, pre-gate state from a contracts checkout with its Foundry dependencies.

Run with python3 generate-quality-hook.py /path/to/unicity-pos-contracts
on contracts f0520a8b219e7fe9318b272edf010866cd8de155. Only a temporary copy is instrumented.
"""

import json
import os
import shutil
import subprocess
import sys
import tempfile
from hashlib import sha256
from pathlib import Path


def instrument(work):
    p=work / Path('test/vr/quality/QualityRegistry.t.sol')
    s=p.read_text()
    s=s.replace('function setUp() public override {','function setUp() public override {}\n    function _prepareHost() internal {')
    s=s.replace('    function _cold(bool reject) private {','''    function test_host() public {
            _prepareHost();
            bool reject = mixed;
    ''')
    publication = s[s.index('        _coolGeneration();', s.index('    function test_host()')):
                    s.index('            _ackRecord(rid);', s.index('    function test_host()'))]
    s=s[:s.index('        _coolGeneration();',s.index('    function test_host()'))]+'''
            string memory dir = "test/vr/fixtures/";
            string memory metaKey = "host";
            vm.serializeUint(metaKey,"height",block.number);
            vm.serializeUint(metaKey,"chain",block.chainid);
            vm.serializeUint(metaKey,"progress",progress);
            vm.serializeUint(metaKey,"time",ucTime);
            for (uint256 i=0; i<genesisSize; ++i) {
                vm.serializeBytes(metaKey,string.concat("key",vm.toString(i)),_rootKey(i));
                vm.serializeUint(metaKey,string.concat("weight",vm.toString(i)),vr.committee()[i].weight);
            }
            QualityStatus memory st = quality.qualityStatus();
            vm.writeJson(vm.serializeBytes32(metaKey,"digest",st.acknowledgedDigest), string.concat(dir,"host-meta.json"));
            vm.dumpState(string.concat(dir,"host.json"));
        }
    }
    '''
    start=s.index("        for (uint256 i = genesisSize;", s.index("function test_host()"))
    end=s.index("        _advance(600, 1200);", start)
    s=s[:start]+'        if (!vm.envBool("QUALITY_IDLE")) {\n'+s[start:end]+'        }\n'+s[end:]
    insert = s.index('string memory dir = "test/vr/fixtures/";', s.index('function test_host()'))
    s = (s[:insert] + 'if (vm.envBool("QUALITY_PUBLISHED")) {\n' + publication
         + '} else { revert(); }\n}\n' + s[insert:])
    s = s.replace("if (!mixed) return GENESIS_BOND;", "if (genesisSize == 5) return 100 * UCT; if (!mixed) return GENESIS_BOND;")
    # Five incumbents. One mandatory evidence exclusion leaves four. The
    # scheduled removal of a different seat cannot also fit. Check the
    # contract outcome on a snapshot before exporting the untouched parent.
    s = s.replace('if (!vm.envBool("QUALITY_IDLE")) {', """
        if (vm.envBool("QUALITY_NATIVE")) {
            vm.prank(MULTISIG);
            uint64 changeId = vr.queue(VRC.K_FORCE_REMOVE, abi.encode(uint64(2)));
            _advance(VRC.DELAY_ROUNDS, VRC.DELAY_SECONDS);
            vr.execute(changeId);
            vm.store(address(evidence), keccak256(abi.encode(uint64(1), uint256(11))), bytes32(uint256(1)));
            require(evidence.excluded(1));
            _advance(vr.activeModule().stallDeadline + 1, 1200);
            // The infeasible removal must leave a healthy module in Service.
            // An independent adapter fault must not strand a due retry.
            Gate memory service = gate();
            assertEq(service.path, 2);
            QualityEvidence memory proof = sample(service);
            vm.mockCallRevert(ADAPTER, bytes(""), bytes("fault"));
            assertEq(consume(proof), VRC.ELECT_NO_CANDIDATE);
            vm.clearMockedCalls();
            assertEq(vr.health(), VRC.FAULTED);
            _advance(601, 1201);
            uint256 snap = vm.snapshotState();
            Gate memory retry = gate();
            assertEq(retry.path, 2);
            assertEq(consume(sample(retry)), VRC.ELECT_RESERVED);
            assertTrue(vr.openOutput() != bytes32(0));
            require(vm.revertToState(snap));
        } else if (vm.envUint("QUALITY_PARAMETERS") != 0) {
            // A scheduled timing record waits for the block after a service
            // decision without a change, or after one that faulted the adapter.
            vm.prank(MULTISIG);
            uint64 record = vr.queue(VRC.K_SET_PARAMETERS,
                abi.encode(uint32(1), uint64(800), uint64(400), uint64(10_000), uint64(18_000)));
            _advance(VRC.DELAY_ROUNDS, VRC.DELAY_SECONDS);
            vr.execute(record);
            QualityEvidence memory held = sample(gate());
            bool fault = vm.envUint("QUALITY_PARAMETERS") == 2;
            if (fault) vm.mockCallRevert(ADAPTER, bytes(""), bytes("fault"));
            assertEq(consume(held), VRC.ELECT_NO_CANDIDATE);
            vm.clearMockedCalls();
            assertEq(vr.health(), fault ? VRC.FAULTED : VRC.HEALTHY);
            _advance(1, 1);
            uint256 before = vm.snapshotState();
            assertEq(gate().path, 1);
            assertEq(_vrElect(ORIGIN), VRC.ELECT_RESERVED);
            assertEq(vr.change(record).boundTo, vr.openOutput());
            require(vm.revertToState(before));
        } else if (!vm.envBool("QUALITY_IDLE")) {""")
    s = s.replace("_advance(600, 1200);", 'if (!vm.envBool("QUALITY_NATIVE") && vm.envUint("QUALITY_PARAMETERS") == 0) _advance(600, 1200);')
    p.write_text(s)


def pack(raw, destination):
    codes = {}
    cases = {}
    for case in CASES:
        directory = raw / case
        meta = json.loads((directory / "host-meta.json").read_text())
        state = json.loads((directory / "host.json").read_text())
        mock = state["0xff00000000000000000000000000000000000002"]["code"]
        accounts = {}
        for address, account in sorted(state.items()):
            code = account.get("code", "0x")
            if code in ("0x", mock):
                continue
            key = sha256(bytes.fromhex(code[2:])).hexdigest()
            codes[key] = code
            storage = {hex(int(k, 16)): hex(int(v, 16))
                       for k, v in account.get("storage", {}).items() if int(v, 16)}
            accounts[address] = dict(storage=storage, code=key, nonce=account["nonce"],
                                     balance=account["balance"])
        cases[case] = dict(meta=meta, accounts=accounts)
    destination.write_text(json.dumps(dict(code=codes, cases=cases),
                                      separators=(",", ":"), sort_keys=True) + "\n")


CASES = ("4", "7", "13", "16", "mixed", "idle", "published", "native", "parameters", "parameters-faulted")


def generate(contracts, destination):
    with tempfile.TemporaryDirectory() as tmp:
        work = Path(tmp)
        for folder in ("src", "test", "lib", "script", "artifacts"):
            shutil.copytree(contracts / folder, work / folder)
        shutil.copy2(contracts / "foundry.toml", work)
        instrument(work)
        for case in CASES:
            env = dict(os.environ, RAYON_NUM_THREADS="1", FOUNDRY_OFFLINE="true",
                       FOUNDRY_REMAPPINGS="@openzeppelin/=lib/openzeppelin-contracts/",
                       QUALITY_NATIVE=str(case == "native").lower(),
                       QUALITY_SEATS={"native": "5", "mixed": "16", "idle": "4", "published": "4",
                                      "parameters": "4", "parameters-faulted": "4"}.get(case, case),
                       QUALITY_PARAMETERS={"parameters": "1", "parameters-faulted": "2"}.get(case, "0"),
                       QUALITY_MIXED=str(case == "mixed").lower(),
                       QUALITY_PUBLISHED=str(case == "published").lower(),
                       QUALITY_IDLE=str(case == "idle").lower())
            subprocess.run(["forge", "test", "--threads", "1", "--match-path",
                            "test/vr/quality/QualityRegistry.t.sol", "--match-test", "test_host"],
                           cwd=work, env=env, check=True)
            (work / case).mkdir()
            for name in ("host.json", "host-meta.json"):
                shutil.copyfile(work / "test/vr/fixtures" / name, work / case / name)
        pack(work, destination / "quality-hook.json")
        shutil.copyfile(work / "artifacts/seal-registry.json", destination / "quality-seal-registry.json")
        shutil.copyfile(work / "test/vr/fixtures/quality-outcomes.json", destination / "quality-outcomes.json")


if __name__ == "__main__":
    generate(Path(sys.argv[1]), Path(__file__).parent)
