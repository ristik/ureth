#!/usr/bin/env python3
"""Start from a checkpoint and compare with a full replay.

  checkpoint.py small WORKDIR   # 400 blocks, export at 307, negative and kill tests
  checkpoint.py large WORKDIR   # measurement with one million accounts and one million slots

UNICITY_RETH and CHECKPOINT_CHAIN name the node binary and the `checkpoint_chain` example.
UNICITY_RETH_STOCK, if set, is the unmodified node that builds and replays the chain.
UNICITY_RETH_FOLLOW, if set, is the node that runs on the imported directory.
The harness stands in for the Go shard node. It derives the inputs and pair bindings of an honest
pair, but there are no certificates, so nothing here checks one.
"""

import atexit, base64, hashlib, hmac, json, os, shutil, signal, socket, struct, subprocess, sys
import time, urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
BIN = os.environ.get("UNICITY_RETH", str(ROOT / "target/release/unicity-reth"))
STOCK = os.environ.get("UNICITY_RETH_STOCK", BIN)
FOLLOW = os.environ.get("UNICITY_RETH_FOLLOW", BIN)
CHAIN = os.environ.get("CHECKPOINT_CHAIN", str(ROOT / "target/release/examples/checkpoint_chain"))
DATA = ROOT / "crates/unicity/execution/testdata"
VR = "0xff00000000000000000000000000000000000003"
SENDER = "0x7e5f4552091a69125d5dfcb7b8c2659029395bdf"
KV = "0x00000000000000000000000000000000000c0aa1"  # sstore(word0, word1), in genesis
BH = "0x00000000000000000000000000000000000c0aa2"  # sstore(word0, blockhash(word0)), in genesis
KV_CODE = "602035600035" + "5500"
BH_CODE = "6000358040" + "9055" + "00"
HOOK = {"h": 32, "record": 2_743_866, "elect": 9_976_859}


def log(*parts):
    print(time.strftime("%H:%M:%S", time.gmtime()), *parts, flush=True)


def word(n):
    return f"{n:064x}"


class Helper:
    def __init__(self):
        self.p = subprocess.Popen([CHAIN], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
        RUNNING.append(self.p)

    def __call__(self, op, **kw):
        self.p.stdin.write(json.dumps({"op": op, **kw}) + "\n")
        self.p.stdin.flush()
        line = self.p.stdout.readline()
        if not line:
            raise RuntimeError(f"helper died on {op}")
        return json.loads(line)


H = None
RUNNING = []  # every node this run started; killed by handle when the run ends


@atexit.register
def cleanup():
    for p in RUNNING:
        if p.poll() is None:
            p.kill()
            p.wait(timeout=15)


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def b64(b):
    return base64.urlsafe_b64encode(b).rstrip(b"=")


class Config:
    """The genesis and the flags every node and import of one chain shares."""

    def __init__(self, work, ordinary_gas):
        self.work = work
        self.world = H("world")
        fixture = json.loads((DATA / "vr-hook.json").read_text())
        scenario = fixture["scenarios"]["poa-elect"]
        hook = 150_000 + HOOK["h"] * HOOK["record"] + HOOK["elect"]
        self.system = self.world["systemGas"] + hook
        self.max_gas = self.system + ordinary_gas
        genesis = json.loads((DATA / "signed-beacon-genesis.json").read_text())
        genesis["gasLimit"] = hex(self.max_gas)
        alloc = genesis["alloc"]
        alloc[SENDER]["balance"] = hex(10**26)
        for account in fixture["accounts"].values():
            pre = scenario["pre"].get(account["address"], {})
            alloc[account["address"]] = {"balance": "0x0", "nonce": "0x1", "code": account["code"],
                                         "storage": {k: "0x" + word(int(v, 16)) for k, v in pre.items()}}
        # Slots 1..20 are set by genesis; the chain clears 1..10 and changes 11..15.
        alloc[KV] = {"balance": "0x0", "nonce": "0x1", "code": "0x" + KV_CODE,
                     "storage": {"0x" + word(i): "0x" + word(0xAA00 + i) for i in range(1, 21)}}
        alloc[BH] = {"balance": "0x0", "nonce": "0x1", "code": "0x" + BH_CODE}
        base = int("2015195c564edf8b5942ad7bb1fe48e96d190815eb762db2ddff1d85ce73f90b", 16)
        fees = scenario["pre"][VR]
        packed = int(fees["0x" + word(base)], 16)
        self.floor, self.denominator = packed & (2**64 - 1), packed >> 64
        self.collector = "0x" + fees["0x" + word(base + 1)][-40:]
        self.path = work / "genesis.json"
        self.path.write_text(json.dumps(genesis))
        self.unicity = [
            "--unicity.fee-collector", self.collector,
            "--unicity.network-id", str(self.world["network"]),
            "--unicity.root-genesis-id", self.world["rootGenesisId"],
            "--unicity.chain-id", str(self.world["chainId"]),
            "--unicity.profile-hash", self.world["profileHash"],
            "--unicity.genesis-commitment", self.world["genesisCommitment"],
            "--unicity.max-epochs-per-update", str(self.world["maxEpochs"]),
            "--unicity.records-custody", VR, "--unicity.election", VR,
            "--unicity.h-records", str(HOOK["h"]),
            "--unicity.hook-record-gas", str(HOOK["record"]),
            "--unicity.elect-gas", str(HOOK["elect"]),
            "--unicity.max-gas", str(self.max_gas), "--unicity.system-gas", str(self.system),
            "--unicity.base-fee-floor", str(self.floor),
            "--unicity.base-fee-change-denominator", str(self.denominator),
        ]


class Node:
    def __init__(self, cfg, name, datadir=None, extra=(), binary=BIN):
        self.cfg, self.name, self.extra, self.binary = cfg, name, list(extra), binary
        self.datadir = Path(datadir or cfg.work / name)
        self.proc = None
        self.secret = os.urandom(32)
        self.secret_path = cfg.work / f"{name}.jwt"
        self.secret_path.write_text(self.secret.hex())
        self.runs = 0

    def start(self, expect_refusal=False):
        self.auth, self.http = free_port(), free_port()
        self.runs += 1
        self.logfile = self.cfg.work / f"{self.name}.{self.runs}.log"
        command = [
            self.binary, "node", "--chain", str(self.cfg.path), "--datadir", str(self.datadir),
            "--authrpc.addr", "127.0.0.1", "--authrpc.port", str(self.auth),
            "--authrpc.jwtsecret", str(self.secret_path), "--http", "--http.addr", "127.0.0.1",
            "--http.port", str(self.http), "--http.api", "eth,debug,txpool,web3,net", "--ipcdisable",
            "--addr", "127.0.0.1", "--port", str(free_port()), "--disable-discovery",
            "--rpc.txfeecap", "0", "--txpool.gas-limit", str(self.cfg.max_gas),
            "--log.file.max-files", "0", "--color", "never", *self.cfg.unicity, *self.extra,
        ]
        self.proc = subprocess.Popen(command, stdout=self.logfile.open("w"), stderr=subprocess.STDOUT)
        RUNNING.append(self.proc)
        began = time.time()
        while time.time() - began < 120:
            if self.proc.poll() is not None:
                if expect_refusal:
                    return self.logfile.read_text()
                raise RuntimeError(f"{self.name} exited {self.proc.returncode}; see {self.logfile}")
            try:
                self.engine("engine_exchangeCapabilities", [])
                if expect_refusal:
                    raise SystemExit(f"{self.name} started but had to refuse")
                return time.time() - began
            except (OSError, RuntimeError):
                time.sleep(0.2)
        raise RuntimeError(f"{self.name} did not start; see {self.logfile}")

    def stop(self, sig=signal.SIGTERM):
        self.proc.send_signal(sig)
        self.proc.wait(timeout=120)
        self.proc = None

    def rpc(self, method, *params, port=None, headers=None):
        body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": list(params)})
        request = urllib.request.Request(f"http://127.0.0.1:{port or self.http}", body.encode(),
                                         {"Content-Type": "application/json", **(headers or {})})
        with urllib.request.urlopen(request, timeout=120) as response:
            result = json.load(response)
        if "error" in result:
            raise RuntimeError(f"{self.name} {method}: {result['error']}")
        return result["result"]

    def engine(self, method, *params):
        now = int(time.time())
        signing = b64(b'{"alg":"HS256","typ":"JWT"}') + b"." + b64(json.dumps({"iat": now}).encode())
        token = signing + b"." + b64(hmac.new(self.secret, signing, hashlib.sha256).digest())
        return self.rpc(method, *params, port=self.auth, headers={"Authorization": "Bearer " + token.decode()})

    def block(self, tag):
        return self.rpc("eth_getBlockByNumber", tag if isinstance(tag, str) else hex(tag), False)

    def import_block(self, b):
        status = self.engine("engine_newPayloadWithSealV1", b["payload"], [], b["beaconRoot"], b["companion"])
        if status["status"] != "VALID":
            raise RuntimeError(f"{self.name} block {b['number']}: {status}")
        return self.finalize(b["hash"])

    def finalize(self, h):
        choice = {"headBlockHash": h, "safeBlockHash": h, "finalizedBlockHash": h}
        result = self.engine("engine_forkchoiceUpdatedV3", choice, None)["payloadStatus"]
        if result["status"] != "VALID":
            raise RuntimeError(f"{self.name} forkchoice {h}: {result}")

    def admit(self, b):
        """What the Go side does after a restart: present the head's binding."""
        self.engine("engine_admitParentV1", b["companion"]["pairBinding"])


class Producer:
    """Builds the chain on one node and records every block as a follower receives it."""

    def __init__(self, cfg, node):
        self.cfg, self.node, self.nonce = cfg, node, 0
        genesis = node.block(0)
        self.genesis = self.parent = genesis["hash"]
        self.timestamp, self.number = int(genesis["timestamp"], 16), 0
        self.state, self.epoch, self.blocks = cfg.world["state"], cfg.world["state"]["assignedEpoch"], [None]

    def send(self, to, data="", value=0, gas=200_000, price=20_000_000_000):
        raw = H("tx", nonce=self.nonce, to=to, value=hex(value), data="0x" + data, gas=gas, gasPrice=price)["raw"]
        self.nonce += 1
        return self.node.rpc("eth_sendRawTransaction", raw)

    def produce(self, txs=0, rotate=False, wait=0.06):
        n = self.number + 1
        if rotate:
            self.epoch += 1
        job = H("next", round=n, rootEpoch=self.epoch, parentHash=self.parent, parentNumber=self.number,
                parentTimestamp=self.timestamp, genesisHash=self.genesis, collector=self.cfg.collector,
                maxGas=self.cfg.max_gas, state=self.state)
        choice = {"headBlockHash": self.parent, "safeBlockHash": self.parent, "finalizedBlockHash": self.parent}
        answer = self.node.engine("engine_forkchoiceUpdatedWithSealV1", choice, job["attributes"], job["input"])
        if not answer["payloadId"]:
            raise RuntimeError(f"block {n}: {answer}")
        time.sleep(wait)
        built = self.node.engine("engine_getPayloadWithSealV1", answer["payloadId"])
        payload = built["executionPayload"]
        if len(payload["transactions"]) != txs:
            raise RuntimeError(f"block {n}: {len(payload['transactions'])} transactions, want {txs}")
        bound = H("bind", companion=built["sealCompanion"], blockHash=payload["blockHash"])
        block = {"number": n, "hash": payload["blockHash"], "payload": payload, "txs": txs, "rotate": rotate,
                 "beaconRoot": job["attributes"]["parentBeaconBlockRoot"], "companion": bound["companion"]}
        self.node.import_block(block)
        self.blocks.append(block)
        self.parent, self.number = block["hash"], n
        self.timestamp, self.state = int(payload["timestamp"], 16), job["state"]
        return block


def deploy_code(runtime):
    return f"60{len(runtime) // 2:02x}80600b6000396000f3" + runtime


def tool(args, cwd=None, check=True):
    began = time.time()
    p = subprocess.run(args, capture_output=True, text=True, cwd=cwd, timeout=600)
    if check and p.returncode:
        raise RuntimeError(f"{args[1]} failed:\n{p.stdout[-3000:]}\n{p.stderr[-3000:]}")
    return p, time.time() - began


def export_args(cfg, datadir, block, output, *extra):
    return [BIN, "checkpoint-export", "--chain", str(cfg.path), "--datadir", str(datadir),
            "--log.file.max-files", "0", "--color", "never", "--block", str(block), "--output", str(output), *extra]


def export(cfg, datadir, block, output):
    p, _ = tool(export_args(cfg, datadir, block, output))
    return json.loads(p.stdout.strip().splitlines()[-1])


def import_args(cfg, source, datadir, trusted, *extra):
    return [BIN, "checkpoint-import", "--chain", str(cfg.path), "--datadir", str(datadir),
            "--log.file.max-files", "0", "--color", "never", "--input", str(source), "--trusted-hash", trusted, *cfg.unicity, *extra]


def size(path):
    path = Path(path)
    if path.is_file():
        return path.stat().st_blocks * 512
    return sum(p.stat().st_blocks * 512 for p in path.rglob("*") if p.is_file())


def digest(path):
    with path.open("rb") as file:
        return hashlib.file_digest(file, "sha256").hexdigest()


def snapshot(path):
    return {f.name: digest(f) for f in path.iterdir()}


# ---- comparison -------------------------------------------------------------------------------

def same_head(nodes, number):
    answers = [(n.block(number)["hash"], n.block(number)["stateRoot"], n.block("finalized")["hash"]) for n in nodes]
    assert len(set(answers)) == 1, answers
    log("same head, state root and finalized block on", [n.name for n in nodes], number, answers[0][:2])


def same_state(cfg, nodes, number):
    """Exports the whole state at `number` from every stopped node and compares the bytes."""
    seen = {}
    for n in nodes:
        out = cfg.work / f"compare-{n.name}-{number}"
        shutil.rmtree(out, ignore_errors=True)
        info = export(cfg, n.datadir, number, out)
        assert info["tip"] >= number
        seen[n.name] = {name: checksum for name, checksum in snapshot(out).items()
                        if name.startswith(("state-", "code-"))}
    assert all(value == next(iter(seen.values())) for value in seen.values()), seen
    log("byte-identical state and code chunks at", number, "on", list(seen))


# ---- small chain ------------------------------------------------------------------------------

def small_chain(cfg, total):
    node = Node(cfg, "original", binary=STOCK)
    node.start()
    p = Producer(cfg, node)
    vr_changes = 0
    roots = []
    for n in range(1, total + 1):
        if n % 50 == 0:  # an acknowledgement block carries no user transaction
            p.produce(0, rotate=True)
        else:
            p.send(KV, word(1000 + n) + word(n))
            p.send(KV, word(1000 + n - 7) + word(0))  # cleared again
            if n <= 10:
                p.send(KV, word(n) + word(0))  # clears a slot genesis set
            elif n <= 15:
                p.send(KV, word(n) + word(0xBB00 + n))
            else:
                p.send(KV, word(2000 + n % 13) + word(n if n % 3 else 0))
            p.send(BH, word(max(n - 256, 0)))
            p.send(BH, word(n - 1))
            p.send("0x" + f"{0xE0000 + n:040x}", value=n)
            txs = 6
            if n % 9 == 0:
                p.send(None, deploy_code(KV_CODE + f"{n:08x}"), gas=400_000)
                txs += 1
            p.produce(txs)
        if n in (1, 2, 49, 50, 51, 100, 306, 307, 308, total):
            root = node.rpc("eth_getProof", VR, [], "latest")["storageHash"]
            roots.append((n, root))
    log("validator registry storage roots", roots)
    log("chain built", p.number, p.parent)
    node.stop()
    return node, p


def slot(node, address, key):
    return int(node.rpc("eth_getStorageAt", address, "0x" + word(key), "latest"), 16)


CHUNK_BYTES = 16 * 1024 * 1024
STAGING_PREFIX = ".unicity-checkpoint-staging-"


def file_record(path):
    return {"bytes": path.stat().st_size, "sha256": "0x" + digest(path)}


def rewrite_manifest(path, edit):
    manifest_path = path / "manifest.json"
    manifest = json.loads(manifest_path.read_text())
    edit(manifest)
    manifest_path.write_text(json.dumps(manifest))


def mutate(cfg, source, name, change):
    """Update transport checksums so semantic tests reach the trust checks."""
    out = cfg.work / f"bad-{name}"
    shutil.copytree(source, out)
    manifest = json.loads((out / "manifest.json").read_text())
    base_path = out / "base.json"
    base = json.loads(base_path.read_text())
    base.update({key: manifest[key] for key in ("accounts", "slots", "codes")})
    state = bytearray(b"".join(p.read_bytes() for p in sorted(out.glob("state-*.bin"))))
    code = b"".join(p.read_bytes() for p in sorted(out.glob("code-*.bin")))
    result = change(base, state, code)
    if isinstance(result, tuple):
        state, code = result
    for key in ("accounts", "slots", "codes"):
        manifest[key] = base.pop(key)
    base_path.write_text(json.dumps(base))
    manifest["base"] = file_record(base_path)
    for prefix, data in [("state", state), ("code", code)]:
        for path in out.glob(f"{prefix}-*.bin"):
            path.unlink()
        chunks = []
        for off in range(0, len(data), CHUNK_BYTES):
            index = len(chunks)
            path = out / f"{prefix}-{index:08}.bin"
            path.write_bytes(data[off:off + CHUNK_BYTES])
            chunks.append({"index": index, "file": file_record(path)})
        manifest[prefix + "Chunks"] = chunks
    (out / "manifest.json").write_text(json.dumps(manifest))
    return out


def first_slot(state):
    """Offset of the first storage slot record in state.bin."""
    at = 0
    while True:
        at += 32 + 8 + 32 + 32
        if state[at] == 1:
            return at
        at += 1


def negatives(cfg, source, trusted, blocks, n):
    def account(m, state, code):
        state[32 + 8 + 31] ^= 1  # the balance of the first account

    def missing_code(m, state, code):
        length = struct.unpack(">I", code[:4])[0]
        m["codes"] -= 1
        return state, code[4 + length:]

    def changed_code(m, state, code):
        return state, code[:40] + bytes([code[40] ^ 1]) + code[41:]

    def missing_slot(m, state, code):
        at = first_slot(state)
        m["slots"] -= 1
        return state[:at] + state[at + 65:], code

    def changed_slot(m, state, code):
        state[first_slot(state) + 64] ^= 3

    def extra_zero_slot(m, state, code):
        at = first_slot(state)
        key = int.from_bytes(state[at + 1:at + 33], "big")
        m["slots"] += 1
        return state[:at] + b"\1" + (key - 1).to_bytes(32, "big") + bytes(32) + state[at:], code

    def wrong_ancestor(m, state, code):
        header = bytearray.fromhex(m["ancestors"][100][2:])
        header[-40] ^= 1
        m["ancestors"][100] = "0x" + header.hex()

    def short_ancestors(m, state, code):
        m["ancestors"] = m["ancestors"][1:]

    def parent_state(m, state, code):
        address, key, value = m["storageChanges"][0]
        m["storageChanges"][0] = [address, key, hex(int(value, 16) ^ 1)]

    def parent_state_dropped(m, state, code):
        m["storageChanges"] = m["storageChanges"][1:]

    def receipt_gas(m, state, code):
        last = m["blocks"][1]["receipts"][-1]
        key = "cumulative_gas_used" if "cumulative_gas_used" in last else "cumulativeGasUsed"
        last[key] = hex(int(last[key], 16) - 1) if isinstance(last[key], str) else last[key] - 1

    def parent_body(m, state, code):
        m["blocks"][0]["rlp"] = m["blocks"][1]["rlp"]

    def doubled_change(m, state, code):
        address, key, value = m["storageChanges"][0]
        m["storageChanges"].append([address, key, hex(int(value, 16) ^ 1)])

    def other_companion(m, state, code):
        m["companion"] = blocks[n - 1]["companion"]

    def forged_companion(m, state, code):
        m["companion"] = H("forge", companion=m["companion"])["companion"]

    def truncated(m, state, code):
        return state[:-70], code

    cases = [account, missing_code, changed_code, missing_slot, changed_slot, extra_zero_slot, wrong_ancestor,
             short_ancestors, parent_state, parent_state_dropped, receipt_gas, parent_body,
             doubled_change, other_companion,
             forged_companion, truncated]
    target = cfg.work / "negative"
    for case in cases + [None]:
        if case:
            bad, anchor, name = mutate(cfg, source, case.__name__, case), trusted, case.__name__
        else:
            bad, anchor, name = source, blocks[n - 1]["hash"], "trusted hash of another block"
        p, _ = tool(import_args(cfg, bad, target, anchor), check=False)
        why = [line for line in p.stderr.splitlines() if line.strip()]
        assert p.returncode != 0, f"{name} was accepted"
        assert "panicked" not in p.stderr, p.stderr
        assert not target.exists(), f"{name} left a data directory"
        log("refused", name, "|", " / ".join(line.strip() for line in why if "stack" not in line.lower())[:260])
        if case:
            shutil.rmtree(bad)

    def disposition(name, change, reason):
        bad = cfg.work / f"bad-{name}"
        shutil.copytree(source, bad)
        change(bad)
        p, _ = tool(import_args(cfg, bad, target, trusted), check=False)
        assert p.returncode and reason in p.stderr, (name, p.stderr[-3000:])
        assert not target.exists()
        shutil.rmtree(bad)
        log("refused", name, "|", reason)

    def flip(path, offset):
        with path.open("r+b") as file:
            file.seek(offset)
            byte = file.read(1)
            file.seek(offset)
            file.write(bytes([byte[0] ^ 1]))

    for file in ("manifest.json", "base.json", "state-00000000.bin", "code-00000000.bin"):
        reason = "decode manifest" if file == "manifest.json" else f"SHA-256 mismatch for {file}"
        disposition(f"changed-{file}", lambda out: flip(out / file, 0), reason)

    disposition("missing-chunk", lambda out: (out / "state-00000000.bin").unlink(),
                "file count does not match manifest")
    # Give the first descriptor a full length so validation reaches the repeated index.
    def duplicate(out):
        def edit(m):
            first = m["stateChunks"][0]
            m["stateChunks"] = [{"index": 0, "file": {**first["file"], "bytes": CHUNK_BYTES}}, first]
        rewrite_manifest(out, edit)
    disposition("duplicate-index", duplicate, "duplicate or reordered chunk 1")
    def reorder(out):
        def edit(m):
            first = m["stateChunks"][0]
            m["stateChunks"] = [{"index": 1, "file": first["file"]}, first]
        rewrite_manifest(out, edit)
    disposition("reordered-chunks", reorder, "duplicate or reordered chunk 0")
    disposition("oversized-chunk", lambda out: rewrite_manifest(out, lambda m:
                m["stateChunks"][0]["file"].update(bytes=CHUNK_BYTES + 1)), "invalid length for chunk")
    def oversized_file(out):
        with (out / "state-00000000.bin").open("r+b") as file:
            file.truncate(CHUNK_BYTES + 1)
    disposition("oversized-file", oversized_file, "incorrect length for state-00000000.bin")
    disposition("wrong-chain", lambda out: rewrite_manifest(out, lambda m:
                m.update(chainId=m["chainId"] + 1)), "another chain")
    def link(out):
        path = out / "state-00000000.bin"
        path.unlink()
        path.symlink_to(source / path.name)
    disposition("symlink-chunk", link, "open checkpoint file state-00000000.bin")


def start_paused(cfg, command, phase):
    logfile = cfg.work / f"pause-{command[1]}-{phase}.log"
    with logfile.open("w") as out:
        process = subprocess.Popen([*command, "--test-pause", phase], stdout=out, stderr=subprocess.STDOUT)
    RUNNING.append(process)
    deadline = time.monotonic() + 40
    while time.monotonic() < deadline and process.poll() is None:
        if any(line.startswith(f"phase {phase} ") for line in logfile.read_text().splitlines()):
            return process
        time.sleep(0.05)
    raise RuntimeError(f"no pause at {phase}: {logfile.read_text()[-3000:]}")


def kill_paused(process):
    process.kill()
    assert process.wait(timeout=15) == -signal.SIGKILL


def kills(cfg, datadir, source, trusted, block, following):
    target = cfg.work / "killed"
    interrupted = cfg.work / "killed-export"
    command = export_args(cfg, datadir, block["number"], interrupted)
    process = start_paused(cfg, command, "state")
    kill_paused(process)
    assert not interrupted.exists()
    tool(command)
    assert snapshot(interrupted) == snapshot(source)
    log("killed export left no destination; retry produced identical files")

    command = import_args(cfg, source, target, trusted)
    for phase in ("manifest", "code", "state", "root", "blocks", "parent-root", "filled"):
        before = set(cfg.work.glob(STAGING_PREFIX + "*"))
        process = start_paused(cfg, command, phase)
        kill_paused(process)
        assert not target.exists(), f"killed at {phase} but the data directory exists"
        staging, = set(cfg.work.glob(STAGING_PREFIX + "*")) - before
        refusal = Node(cfg, "half", staging / "data").start(expect_refusal=True)
        assert "holds a staged checkpoint" in refusal, refusal[-2000:]
        log("killed import at", phase, "and refused to start a node in the staging directory")

    # Create an empty competing directory after the importer checked for an existing target.
    # A plain rename would replace this empty directory.
    process = start_paused(cfg, command, "filled")
    target.mkdir()
    assert process.wait(timeout=25) != 0
    assert target.is_dir() and not list(target.iterdir())
    refused, _ = tool(command, check=False)
    assert refused.returncode and "already exists" in refused.stderr, refused.stderr
    target.rmdir()
    tool(command)
    log("atomic publication preserved a competing destination")
    node = Node(cfg, "killed", target)
    node.start()
    node.admit(block)
    node.import_block(following[0])
    node.stop()
    log("import after the kills succeeded and took the next block")

def follow(cfg, node, blocks, n, total, kill_after):
    """N+1.. through the paired Engine path, with kills and restarts at the given heights."""
    took = node.start()
    head = int(node.rpc("eth_blockNumber"), 16)
    assert head == n, head
    assert node.block("finalized")["hash"] == blocks[n]["hash"], node.block("finalized")
    log(f"node started from block {n} in {took:.1f}s, finalized {n}")
    try:
        status = node.engine("engine_newPayloadWithSealV1", blocks[n + 1]["payload"], [],
                             blocks[n + 1]["beaconRoot"], blocks[n + 1]["companion"])
        log("N+1 before admission:", status["status"], status.get("validationError"))
        assert status["status"] != "VALID"
    except RuntimeError as error:
        log("N+1 before admission: error", error)
    try:
        node.engine("engine_admitParentV1", blocks[n - 1]["companion"]["pairBinding"])
        raise SystemExit("admission took the binding of another block")
    except RuntimeError as error:
        log("admission with the wrong binding:", str(error)[:200])
    node.admit(blocks[n])
    log("admitted", n)
    number = n
    while number < total:
        number += 1
        node.import_block(blocks[number])
        assert node.block("finalized")["hash"] == blocks[number]["hash"]
        if number in kill_after:
            sig = kill_after.pop(number)
            node.stop(sig)
            node.start()
            back = int(node.rpc("eth_blockNumber"), 16)
            assert n <= back <= number and node.block(back)["hash"] == blocks[back]["hash"]
            node.admit(blocks[back])
            log(f"{sig.name} after N+{number - n}: restarted at N+{back - n}, admitted")
            number = back
    log("followed to", number)


def proofs(nodes, n):
    """bft-core asks for registry proofs at the parent of the head it admits."""
    keys = ["0x" + word(int("2015195c564edf8b5942ad7bb1fe48e96d190815eb762db2ddff1d85ce73f90b", 16) + i) for i in range(5)]
    for node in nodes:
        node.extra = ["--unicity.archive-state-proofs"]
        node.start()
    for number in (n - 2, n - 1, n, n + 1, n + 40):
        answers = []
        for node in nodes:
            try:
                answers.append(json.dumps(node.rpc("eth_getProof", VR, keys, hex(number)), sort_keys=True))
            except RuntimeError as error:
                answers.append(str(error))
        log(f"registry proof at N{number - n:+}", "identical" if len(set(answers)) == 1 else answers[-1][:160],
            len(answers[0]), "bytes")
        assert number < n - 1 or (len(set(answers)) == 1 and "accountProof" in answers[0])
    for node in nodes:
        node.stop()


def small(work, n=307, total=400):
    cfg = Config(work, 47_000_000)
    original, p = small_chain(cfg, total)
    blocks = p.blocks

    replay = Node(cfg, "replay", binary=STOCK)
    replay.start()
    began = time.time()
    for b in blocks[1:]:
        replay.import_block(b)
    log(f"full replay of {total} blocks took {time.time() - began:.1f}s")

    source = cfg.work / "export"
    info = export(cfg, original.datadir, n, source)
    log("export", info, "bytes", {f.name: f.stat().st_size for f in source.iterdir()})
    trusted = blocks[n]["hash"]
    assert info["hash"] == trusted

    repeated = cfg.work / "export-repeat"
    export(cfg, original.datadir, n, repeated)
    assert snapshot(source) == snapshot(repeated)
    log("repeated export from a stopped replica is byte-identical")
    original.start()
    live = cfg.work / "export-live"
    export(cfg, original.datadir, n, live)
    assert snapshot(source) == snapshot(live)
    log("export from the running replica is byte-identical")
    original.stop()
    refusal, _ = tool(export_args(cfg, original.datadir, total + 1, cfg.work / "unfinalized"), check=False)
    assert refusal.returncode and "not persisted and finalized" in refusal.stderr, refusal.stderr

    if "SKIP_REFUSALS" not in os.environ:
        negatives(cfg, source, trusted, blocks, n)
        kills(cfg, original.datadir, source, trusted, blocks[n], blocks[n + 1:])

    target = cfg.work / "checkpoint"
    out, seconds = tool(import_args(cfg, source, target, trusted))
    log(f"import took {seconds:.2f}s;", " ".join(out.stdout.split()))
    log("disk after import", size(target), "original", size(original.datadir))
    refusal, _ = tool(export_args(cfg, target, n - 1, cfg.work / "pruned"), check=False)
    assert refusal.returncode and "was pruned" in refusal.stderr, refusal.stderr
    node = Node(cfg, "checkpoint", binary=FOLLOW)
    follow(cfg, node, blocks, n, total,
           {n + 1: signal.SIGKILL, n + 2: signal.SIGTERM, n + 20: signal.SIGKILL, n + 50: signal.SIGTERM})
    same_head([replay, node], total)
    for key in (1, 10, 11, 20, 1000 + total, 1000 + n - 3):
        assert slot(node, KV, key) == slot(replay, KV, key), key
    assert slot(node, KV, 1) == 0 and slot(node, KV, 11) == 0xBB00 + 11
    # A block above N stored the hash of a block below N, out of BLOCKHASH.
    for below in (n + 1 - 256, n + 2 - 256, n):
        stored = slot(node, BH, below)
        assert stored == int(blocks[below]["hash"], 16), (below, hex(stored))
    log("BLOCKHASH above N returned the real hashes of", n + 1 - 256, "and", n)

    # The node started from the checkpoint also builds, and the replayed node accepts its block.
    p.node, p.nonce = node, int(node.rpc("eth_getTransactionCount", SENDER, "latest"), 16)
    p.send(KV, word(5) + word(55))
    p.send(BH, word(p.number - 200))
    built = p.produce(2, wait=0.3)
    replay.import_block(built)
    same_head([replay, node], built["number"])
    log("block", built["number"], "built by the checkpoint node, accepted by the replayed node")

    # bft-core reads the head's parent this way when it admits a head.
    for number in (n - 1, n, n + 1):
        for method in ("eth_getBlockByHash", "eth_getBlockReceipts"):
            args = [blocks[number]["hash"]] + ([False] if method == "eth_getBlockByHash" else [])
            assert replay.rpc(method, *args) == node.rpc(method, *args) is not None, (method, number)
    log("blocks and receipts N-1, N, N+1 read the same on both nodes")
    for probe, args in {
        "state at N-1": ("eth_getBalance", SENDER, hex(n - 1)),
        "state at N-2": ("eth_getBalance", SENDER, hex(n - 2)),
        "proof at N-1": ("eth_getProof", VR, [], hex(n - 1)),
        "header in the window": ("eth_getBlockByNumber", hex(n - 10), False),
        "header below the window": ("eth_getBlockByNumber", hex(5), False),
        "header by number, below the window": ("eth_getHeaderByNumber", hex(5)),
    }.items():
        for who in (replay, node):
            try:
                answer = json.dumps(who.rpc(*args))
            except RuntimeError as error:
                answer = str(error)
            log("probe", probe, who.name, answer[:150], hashlib.sha256(answer.encode()).hexdigest()[:8])
    for who in (replay, node):
        who.stop()
    proofs([replay, node], n)
    same_state(cfg, [replay, node], built["number"])
    same_state(cfg, [original, replay, node], n + 60)

    # Once more from an acknowledgement block, which has no user transaction.
    source = cfg.work / "export-ack"
    export(cfg, original.datadir, 350, source)
    tool(import_args(cfg, source, cfg.work / "ack", blocks[350]["hash"]))
    ack = Node(cfg, "ack", binary=FOLLOW)
    follow(cfg, ack, blocks, 350, total, {351: signal.SIGKILL})
    ack.stop()
    same_state(cfg, [original, ack], total - 5)
    log("SMALL PASSED")


# ---- large state ------------------------------------------------------------------------------

def large(work, rows=2_100_000, per_tx=2_000):
    """About `rows` slots and accounts, half each, written by transactions."""
    cfg = Config(work, 1_000_000_000)
    original = Node(cfg, "original", binary=STOCK)
    original.start()
    p = Producer(cfg, original)
    # for (i = word1; i != 0; i--) sstore(word0 + i, i + 1)
    slots = "6020355b8015601a578060010181600035015560019003600356" + "5b00"
    # for (i = word1; i != 0; i--) call(gas, word0 + i, 1 wei)
    calls = "6020355b8015601f57600080808060018560003501" + "5af150" + "60019003600356" + "5b00"
    contracts = []
    for runtime in (slots, calls):
        tx = p.send(None, deploy_code(runtime), value=0, gas=1_000_000)
        p.produce(1)
        contracts.append(original.rpc("eth_getTransactionReceipt", tx)["contractAddress"])
    p.send(contracts[1], word(0) + word(0), value=10**18)
    p.produce(1)
    done, began = 0, time.time()
    while done < rows:
        txs = 0
        for contract, gas in ((contracts[0], 50_000_000), (contracts[1], 80_000_000)):
            for _ in range(6):
                base = (0x7000_0000 + done) << 64
                p.send(contract, word(base) + word(per_tx), gas=gas, price=10**12)
                done += per_tx
                txs += 1
        b = p.produce(txs, wait=1.5)
        if b["number"] % 10 == 0:
            log("block", b["number"], "rows", done, "gas", int(b["payload"]["gasUsed"], 16), f"{time.time() - began:.0f}s")
    while p.number < 310:
        p.send(KV, word(3000 + p.number) + word(1))
        p.produce(1)
    n = 300
    log("large chain built", p.number)
    original.stop()
    source = cfg.work / "export"
    export_output = cfg.work / "export.log"
    measure(export_args(cfg, original.datadir, n, source), export_output)
    info = json.loads(export_output.read_text().strip().splitlines()[-1])
    log("export", info, "bytes", sum(f.stat().st_size for f in source.iterdir()))
    assert info["accounts"] + info["slots"] > rows * 0.99, info
    target = cfg.work / "checkpoint"
    command = import_args(cfg, source, target, p.blocks[n]["hash"])
    output = cfg.work / "import.log"
    measure(command, output)
    log([l for l in output.read_text().splitlines() if l.startswith(("phase", "{"))])
    log("disk after import", size(target), "original", size(original.datadir))
    node = Node(cfg, "checkpoint", binary=FOLLOW)
    follow(cfg, node, p.blocks, n, p.number, {n + 1: signal.SIGKILL})
    node.stop()
    same_state(cfg, [original, node], p.number - 3)
    log("LARGE PASSED")


def measure(command, output):
    # GNU time reports the checkpoint subprocess's peak RSS. The timeout also bounds a failed
    # large-state run on a heavily loaded development host.
    p, seconds = tool(["/usr/bin/time", "-f", "%M KiB peak RSS, %U s user", *command])
    output.write_text(p.stdout)
    log(command[1], f"{seconds:.2f} s wall,", p.stderr.strip().splitlines()[-1])


if __name__ == "__main__":
    mode, work = sys.argv[1], Path(sys.argv[2]).resolve()
    work.mkdir(parents=True)
    H = Helper()
    if mode == "large" and len(sys.argv) > 3:
        large(work, rows=int(sys.argv[3]))
    else:
        {"small": small, "large": large}[mode](work)
