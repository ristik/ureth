#!/usr/bin/env python3
"""Start from a checkpoint and compare with a full replay.

  checkpoint.py small WORKDIR   # 400 blocks, export at 307, negative and kill tests
  checkpoint.py ci WORKDIR      # compact import, negative and kill tests, plus sparse
  checkpoint.py sparse WORKDIR  # 292 blocks, import at 290 across six static-file gaps
  checkpoint.py large WORKDIR   # measurement with two million accounts and four million slots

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

    def __init__(self, work, ordinary_gas, synthetic_accounts=0):
        self.work = work
        self.admissions = work / "admissions"
        self.admissions.mkdir()
        self.start_timeout = 600 if synthetic_accounts else 120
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
        for i in range(synthetic_accounts):
            address = f"0x{0x10000000 + i:040x}"
            alloc[address] = {
                "balance": "0x1",
                "nonce": "0x1",
                "code": "0x00",
                "storage": {"0x" + word(key): "0x" + word(i + key) for key in (1, 2)},
            }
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
    def __init__(self, cfg, name, datadir=None, extra=(), binary=BIN, websocket=False, launcher=()):
        self.cfg, self.name, self.extra, self.binary = cfg, name, list(extra), binary
        self.launcher = list(launcher)
        self.websocket = websocket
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
        if self.websocket:
            self.ws_port = free_port()
            command += ["--ws", "--ws.addr", "127.0.0.1", "--ws.port", str(self.ws_port), "--ws.api", "eth"]
        self.proc = subprocess.Popen([*self.launcher, *command], stdout=self.logfile.open("w"), stderr=subprocess.STDOUT)
        RUNNING.append(self.proc)
        began = time.time()
        while time.time() - began < self.cfg.start_timeout:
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

    def rpc(self, method, *params, port=None, headers=None, named=None):
        body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": method,
                           "params": list(params) if named is None else named})
        request = urllib.request.Request(f"http://127.0.0.1:{port or self.http}", body.encode(),
                                         {"Content-Type": "application/json", **(headers or {})})
        with urllib.request.urlopen(request, timeout=120) as response:
            result = json.load(response)
        return self.rpc_result(method, result)

    def ws_rpc(self, method, *params):
        result = H("wsRpc", url=f"ws://127.0.0.1:{self.ws_port}", method=method, params=list(params))
        return self.rpc_result(method, result)

    def rpc_result(self, method, result):
        if "error" in result:
            raise RuntimeError(f"{self.name} {method}: {result['error']}")
        return result["result"]

    def engine(self, method, *params, named=None):
        now = int(time.time())
        signing = b64(b'{"alg":"HS256","typ":"JWT"}') + b"." + b64(json.dumps({"iat": now}).encode())
        token = signing + b"." + b64(hmac.new(self.secret, signing, hashlib.sha256).digest())
        return self.rpc(method, *params, port=self.auth, headers={"Authorization": "Bearer " + token.decode()},
                        named=named)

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
        self.pending = []
        genesis = node.block(0)
        self.genesis = self.parent = genesis["hash"]
        self.timestamp, self.number = int(genesis["timestamp"], 16), 0
        self.state, self.epoch, self.blocks = cfg.world["state"], cfg.world["state"]["assignedEpoch"], [None]

    def send(self, to, data="", value=0, gas=200_000, price=20_000_000_000):
        raw = H("tx", nonce=self.nonce, to=to, value=hex(value), data="0x" + data, gas=gas, gasPrice=price)["raw"]
        tx_hash = self.node.rpc("eth_sendRawTransaction", raw)
        self.nonce += 1
        self.pending.append((tx_hash, raw))
        return tx_hash

    def produce(self, txs=0, rotate=False, wait=0.06):
        n = self.number + 1
        if rotate:
            self.epoch += 1
        choice = {"headBlockHash": self.parent, "safeBlockHash": self.parent, "finalizedBlockHash": self.parent}
        for attempt in range(5):
            if attempt:
                # The pool can finish processing the previous canonical head after submission.
                for tx_hash, raw in self.pending:
                    if self.node.rpc("eth_getTransactionByHash", tx_hash) is None:
                        assert self.node.rpc("eth_sendRawTransaction", raw) == tx_hash
            job = H("next", round=n, attempt=attempt, rootEpoch=self.epoch, parentHash=self.parent,
                    parentNumber=self.number, parentTimestamp=self.timestamp, genesisHash=self.genesis,
                    collector=self.cfg.collector, maxGas=self.cfg.max_gas, state=self.state)
            answer = self.node.engine("engine_forkchoiceUpdatedWithSealV1", choice, job["attributes"], job["input"])
            if not answer["payloadId"]:
                raise RuntimeError(f"block {n}: {answer}")
            time.sleep(wait * (2**attempt))
            built = self.node.engine("engine_getPayloadWithSealV1", answer["payloadId"])
            payload = built["executionPayload"]
            if len(payload["transactions"]) == txs:
                break
            log(f"block {n}: attempt {attempt + 1} built {len(payload['transactions'])} transactions, want {txs}")
        else:
            raise RuntimeError(f"block {n}: {len(payload['transactions'])} transactions, want {txs}")
        bound = H("bind", companion=built["sealCompanion"], blockHash=payload["blockHash"])
        block = {"number": n, "hash": payload["blockHash"], "payload": payload, "txs": txs, "rotate": rotate,
                 "beaconRoot": job["attributes"]["parentBeaconBlockRoot"], "companion": bound["companion"]}
        # The local file stands in for the Go caller's verified admission evidence.
        admission = {"pairBinding": bound["companion"]["pairBinding"], "witnesses": ["0x01", "0x02"]}
        (self.cfg.admissions / block["hash"]).write_text(json.dumps(admission))
        self.node.import_block(block)
        self.pending.clear()
        self.blocks.append(block)
        self.parent, self.number = block["hash"], n
        self.timestamp, self.state = int(payload["timestamp"], 16), job["state"]
        return block


def deploy_code(runtime, init=""):
    length = len(runtime) // 2
    offset = 11 + len(init) // 2
    return f"{init}60{length:02x}8060{offset:02x}6000396000f3{runtime}"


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


def import_args(cfg, source, datadir, trusted, *extra, admission=None):
    admission = admission if admission is not None else cfg.admissions / trusted
    return [BIN, "checkpoint-import", "--chain", str(cfg.path), "--datadir", str(datadir),
            "--log.file.max-files", "0", "--color", "never", "--input", str(source), "--trusted-hash", trusted,
            "--admission", str(admission), *cfg.unicity, *extra]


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
                p.send(None, deploy_code(KV_CODE + f"{n:08x}", init="602a600155"), gas=400_000)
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
        i = len(m["ancestors"]) // 2
        header = bytearray.fromhex(m["ancestors"][i][2:])
        header[-40] ^= 1
        m["ancestors"][i] = "0x" + header.hex()

    def short_ancestors(m, state, code):
        m["ancestors"] = m["ancestors"][1:]

    def parent_state(m, state, code):
        address, key, value = m["storageChanges"][0]
        m["storageChanges"][0] = [address, key, hex(int(value, 16) ^ 1)]

    def parent_state_dropped(m, state, code):
        m["storageChanges"] = m["storageChanges"][1:]

    def receipt_root(m, state, code):
        receipts = m["blocks"][1]["receipts"]
        receipts[-1] = receipts[0]

    def parent_body(m, state, code):
        m["blocks"][0]["rlp"] = m["blocks"][1]["rlp"]

    def doubled_change(m, state, code):
        address, key, value = m["storageChanges"][0]
        m["storageChanges"].append([address, key, hex(int(value, 16) ^ 1)])

    def other_companion(m, state, code):
        m["companion"] = {key: blocks[n - 1]["companion"][key] for key in m["companion"]}

    def other_records(m, state, code):
        m["companion"]["records"] = blocks[n - 1]["companion"]["records"]

    def seed_admission(m, state, code):
        m["companion"]["pairBinding"] = blocks[n]["companion"]["pairBinding"]

    def seed_witnesses(m, state, code):
        m["companion"]["witnesses"] = ["0x01", "0x02"]

    def truncated(m, state, code):
        return state[:-70], code

    cases = [account, missing_code, changed_code, missing_slot, changed_slot, extra_zero_slot, wrong_ancestor,
             short_ancestors, parent_state, parent_state_dropped, receipt_root, parent_body,
             doubled_change, other_companion, other_records, seed_admission, seed_witnesses, truncated]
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
        if case in (seed_admission, seed_witnesses):
            assert "unknown field" in p.stderr, p.stderr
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

    declared = sum(path.stat().st_size for path in source.iterdir())
    p, _ = tool(import_args(cfg, source, target, trusted, "--max-input-bytes", str(declared - 1)), check=False)
    assert p.returncode and "byte import budget" in p.stderr and not target.exists(), p.stderr
    wrong_admission = cfg.admissions / blocks[n - 1]["hash"]
    p, _ = tool(import_args(cfg, source, target, trusted, admission=wrong_admission), check=False)
    assert p.returncode and "does not name the checkpoint block" in p.stderr and not target.exists(), p.stderr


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


def assert_installed_events(call, query, expected):
    filter_id = call("eth_newFilter", query)
    assert call("eth_getFilterLogs", filter_id) == expected
    assert call("eth_getFilterChanges", filter_id) == expected
    assert call("eth_uninstallFilter", filter_id)


def assert_missing_log_history(call, method, query, first):
    try:
        call(method, query)
    except RuntimeError as err:
        expected = f"log history is unavailable at block {first}; query a full archive node"
        assert "'code': 4444" in str(err) and expected in str(err), err
    else:
        raise AssertionError(f"{method} answered despite missing history: {query}")


def sparse(work):
    work.mkdir(exist_ok=True)
    cfg = Config(work, 47_000_000)
    n, total = 290, 292  # the 256 ancestor headers start after a whole missing file
    logger = "0x0000000000000000000000000000000000006c09"
    genesis = json.loads(cfg.path.read_text())
    genesis["alloc"][logger] = {"balance": "0x0", "nonce": "0x1", "code": "0x60006000a000"}
    cfg.path.write_text(json.dumps(genesis))
    original = Node(cfg, "original", binary=STOCK, websocket=True)
    original.start()
    p = Producer(cfg, original)
    for height in range(1, total + 1):
        produces_log = height in (1, 40) or height >= n - 1
        if produces_log:
            p.send(logger)
        p.produce(int(produces_log))
    retained = {"address": logger, "fromBlock": hex(n - 1), "toBlock": hex(total)}
    spanning = {**retained, "fromBlock": "0x1"}
    all_events = original.rpc("eth_getLogs", spanning)
    assert [int(event["blockNumber"], 16) for event in all_events] == [1, 40, *range(n - 1, total + 1)], all_events
    for call in (original.rpc, original.ws_rpc):
        assert_installed_events(call, spanning, all_events)
    expected = all_events[2:]
    original.stop()

    source, target = work / "export", work / "checkpoint"
    trusted = p.blocks[n]["hash"]
    assert export(cfg, original.datadir, n, source)["hash"] == trusted
    tool(import_args(cfg, source, target, trusted, "--test-static-blocks-per-file", "16"))
    segments = ("headers", "transactions", "receipts", "transaction-senders", "account-change-sets", "storage-change-sets")
    files = target / "static_files"
    for segment in segments:
        prefix = f"static_file_{segment}_"
        assert any(files.glob(prefix + "0_15*")), segment
        assert not any(files.glob(prefix + "16_31*")), segment
        assert any(files.glob(prefix + "288_303*")), segment
    log("sparse static files verified in all six segments")

    small_ranges = [arg for segment in segments for arg in (f"--static-files.blocks-per-file.{segment}", "16")]
    node = Node(cfg, "checkpoint", target, extra=small_ranges, binary=FOLLOW, websocket=True)
    follow(cfg, node, p.blocks, n, total, {n + 1: signal.SIGKILL})
    assert node.block(total)["stateRoot"] == p.blocks[total]["payload"]["stateRoot"]
    missing = [
        (spanning, 1), ({"fromBlock": "earliest"}, 1), ({"fromBlock": hex(n - 2)}, n - 2),
        ({"blockHash": p.blocks[40]["hash"]}, 40),
    ]
    for call in (node.rpc, node.engine):
        assert call("eth_getLogs", retained) == expected
        assert call("eth_getLogs", named={"filter": {"blockHash": p.blocks[n]["hash"]}}) == [expected[1]]
        for query, first in missing:
            assert_missing_log_history(call, "eth_getLogs", {"address": logger, **query}, first)
    for call in (node.rpc, node.ws_rpc):
        assert_installed_events(call, retained, expected)
        for query, first in [*missing, ({**spanning, "toBlock": hex(total + 1)}, 1)]:
            assert_missing_log_history(call, "eth_newFilter", {"address": logger, **query}, first)
    log("HTTP and WebSocket installed filters verified against full replay and checkpoint history")
    node.stop()
    log("SPARSE PASSED")


def ci(work):
    cfg = Config(work, 47_000_000)
    n, total = 18, 24
    original, producer = small_chain(cfg, total)
    blocks = producer.blocks
    trusted = blocks[n]["hash"]
    source = work / "export"
    assert export(cfg, original.datadir, n, source)["hash"] == trusted
    base = json.loads((source / "base.json").read_text())
    assert set(base["companion"]) == {"rootInput", "b1Update", "records"}
    negatives(cfg, source, trusted, blocks, n)
    kills(cfg, original.datadir, source, trusted, blocks[n], blocks[n + 1:])

    replay = Node(cfg, "replay", binary=STOCK)
    replay.start()
    for block in blocks[1:]:
        replay.import_block(block)
    target = work / "checkpoint"
    tool(import_args(cfg, source, target, trusted))
    node = Node(cfg, "checkpoint", target, binary=FOLLOW)
    follow(cfg, node, blocks, n, total, {n + 1: signal.SIGKILL})
    same_head([replay, node], total)
    companion = node.rpc("unicity_getSealCompanionV1", trusted)["companion"]
    assert companion["witnesses"] == ["0x01", "0x02"]
    assert companion["pairBinding"] == blocks[n]["companion"]["pairBinding"]
    receipts = replay.rpc("eth_getBlockReceipts", trusted)
    assert node.rpc("eth_getBlockReceipts", trusted) == receipts
    contract = receipts[-1]["contractAddress"]
    assert contract is not None, receipts[-1]
    for height, value in [(n - 1, 0), (n, 42)]:
        for who in (replay, node):
            assert int(who.rpc("eth_getStorageAt", contract, "0x" + word(1), hex(height)), 16) == value
    node.stop()
    replay.stop()
    same_state(cfg, [replay, node], total)
    sparse(work / "sparse")
    log("CI PASSED")


# ---- large state ------------------------------------------------------------------------------

def large(work, rows=6_300_000):
    """Measure a checkpoint with two genesis slots per synthetic account."""
    synthetic_accounts = rows // 3
    cfg = Config(work, 47_000_000, synthetic_accounts)
    original = Node(cfg, "original", binary=STOCK)
    original.start()
    p = Producer(cfg, original)
    n, total = 8, 12
    for number in range(1, total + 1):
        p.send(KV, word(3000 + number) + word(number))
        p.produce(1, wait=0.25)
    original.stop()

    source = cfg.work / "export"
    export_output = cfg.work / "export.log"
    measure(export_args(cfg, original.datadir, n, source), export_output)
    info = json.loads(export_output.read_text().strip().splitlines()[-1])
    log("export", info, "bytes", sum(f.stat().st_size for f in source.iterdir()))
    assert info["accounts"] >= synthetic_accounts and info["slots"] >= 2 * synthetic_accounts, info

    target = cfg.work / "checkpoint"
    output = cfg.work / "import.log"
    measure(import_args(cfg, source, target, p.blocks[n]["hash"]), output)
    log([line for line in output.read_text().splitlines() if line.startswith(("phase", "{"))])
    log("disk after import", size(target), "original", size(original.datadir))
    node = Node(cfg, "checkpoint", binary=FOLLOW)
    follow(cfg, node, p.blocks, n, total, {})
    assert node.block(total)["stateRoot"] == p.blocks[total]["payload"]["stateRoot"]
    assert slot(node, KV, 3000 + total) == total
    node.stop()
    log("LARGE PASSED")


def measure(command, output):
    began = time.monotonic()
    with output.open("w") as file:
        process = subprocess.Popen(command, stdout=file, stderr=subprocess.STDOUT)
        RUNNING.append(process)
        while True:
            pid, status, usage = os.wait4(process.pid, os.WNOHANG)
            if pid:
                process.returncode = os.waitstatus_to_exitcode(status)
                break
            if time.monotonic() - began >= 600:
                process.kill()
                process.wait(timeout=15)
                raise TimeoutError(f"{command[1]} exceeded the benchmark deadline")
            time.sleep(0.05)
    if process.returncode:
        raise RuntimeError(f"{command[1]} failed:\n{output.read_text()[-3000:]}")
    rss_kib = usage.ru_maxrss // 1024 if sys.platform == "darwin" else usage.ru_maxrss
    log(command[1], f"{time.monotonic() - began:.2f} s wall, {rss_kib} KiB peak RSS, {usage.ru_utime:.2f} s user")


if __name__ == "__main__":
    mode, work = sys.argv[1], Path(sys.argv[2]).resolve()
    work.mkdir(parents=True)
    H = Helper()
    if mode == "large" and len(sys.argv) > 3:
        large(work, rows=int(sys.argv[3]))
    else:
        {"small": small, "ci": ci, "sparse": sparse, "large": large}[mode](work)
