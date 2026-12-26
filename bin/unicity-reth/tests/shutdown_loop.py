#!/usr/bin/env python3
"""Stop a Unicity node repeatedly under load and check each stop and restart.

Usage: shutdown_loop.py WORKDIR [STOPS]

WORKDIR must not exist. UNICITY_RETH and CHECKPOINT_CHAIN name the node binary and
the harness helper example. The loop starts the node, builds and imports blocks,
stops the node with SIGINT or SIGTERM, and asserts that the exit status is 0 and
that the graceful network shutdown wrote known-peers.json. After each stop it
starts the node again, checks that it continues at the last built block, admits
that block, reads its companion back from the companion store, and builds the
next blocks. The harness has no certificates, so it checks execution/companion
durability at clean shutdown, not certificate semantics.
"""

import argparse
import json
import multiprocessing
import os
import resource
import signal
import sys
import time
from pathlib import Path

import checkpoint as cp


def burn():
    while True:
        pass


def start_load(workers):
    procs = [multiprocessing.Process(target=burn, daemon=True) for _ in range(workers)]
    for proc in procs:
        proc.start()
    return procs


def stop_node(node, sig, logs):
    peers = node.datadir / "known-peers.json"
    if peers.exists():
        peers.unlink()
    node.proc.send_signal(sig)
    try:
        code = node.proc.wait(timeout=120)
    except Exception:
        node.proc.kill()
        node.proc.wait(timeout=30)
        raise
    log = node.logfile
    node.proc = None
    if code != 0:
        logs.append(log)
        tail = log.read_text(errors="replace").splitlines()[-40:]
        raise RuntimeError(
            f"{node.name} run {node.runs} exited {code} on {sig.name}; log {log}\n"
            + "\n".join(tail)
        )
    if not peers.exists():
        raise RuntimeError(f"{node.name} run {node.runs} did not write {peers}")
    json.loads(peers.read_text())
    return log


def verify_restart(node, producer):
    head = int(node.rpc("eth_blockNumber"), 16)
    if head != producer.number:
        raise RuntimeError(f"restart at {head}, expected {producer.number}")
    latest = node.block(head)
    if latest["hash"] != producer.parent:
        raise RuntimeError(f"restart head {latest['hash']} != {producer.parent}")
    if node.block("finalized")["hash"] != producer.parent:
        raise RuntimeError("restart finalized block differs from the last built block")
    node.admit(producer.blocks[head])
    stored = node.rpc("unicity_getSealCompanionV1", producer.parent)
    if stored.get("status") != "found":
        raise RuntimeError(f"companion after restart: {stored}")
    if stored["companion"]["pairBinding"] != producer.blocks[head]["companion"]["pairBinding"]:
        raise RuntimeError("restart companion differs from the built block")
    return head


def run(work, stops, blocks_per_stop, txs, sig, load_workers):
    work.mkdir(parents=True)
    cp.H = cp.Helper()
    cfg = cp.Config(work, 47_000_000)
    node = cp.Node(cfg, "shutdown")
    node.start()
    producer = cp.Producer(cfg, node)
    logs = []
    load = start_load(load_workers)
    began = time.monotonic()
    try:
        for iteration in range(stops):
            if iteration:
                node.start()
                verify_restart(node, producer)
            for _ in range(blocks_per_stop):
                if txs:
                    n = producer.number + 1
                    for j in range(txs):
                        kind = j % 4
                        if kind == 0:
                            producer.send(cp.KV, cp.word(1000 + n * 4 + j) + cp.word(n + j))
                        elif kind == 1:
                            producer.send(cp.BH, cp.word(max(n - 256, 0)))
                        elif kind == 2:
                            producer.send("0x" + f"{0xE0000 + n:040x}", value=n + j)
                        else:
                            producer.send(cp.KV, cp.word(1000 + n * 4 + j) + cp.word(0))
                producer.produce(txs, wait=0.02)
            log = stop_node(node, sig, logs)
            elapsed = time.monotonic() - began
            print(
                f"stop {iteration + 1}/{stops} exit 0 at block {producer.number} "
                f"{producer.parent[:10]} ({elapsed:.1f}s)",
                flush=True,
            )
        node.start()
        verify_restart(node, producer)
        stop_node(node, sig, logs)
        print(f"{stops} stops clean; head {producer.number} {producer.parent}", flush=True)
    finally:
        for proc in load:
            proc.terminate()
        for proc in load:
            proc.join(timeout=10)
        for proc in cp.RUNNING:
            if proc.poll() is None:
                proc.kill()
                proc.wait(timeout=15)
        if cp.H is not None:
            cp.H.p.terminate()
            cp.H.p.wait(timeout=10)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("work", type=Path)
    parser.add_argument("stops", nargs="?", type=int, default=200)
    parser.add_argument("--blocks", type=int, default=2)
    parser.add_argument("--txs", type=int, default=0)
    parser.add_argument("--signal", choices=("SIGINT", "SIGTERM"), default="SIGINT")
    parser.add_argument("--load", type=int, default=8)
    args = parser.parse_args()
    resource.setrlimit(resource.RLIMIT_CORE, (resource.RLIM_INFINITY, resource.RLIM_INFINITY))
    run(
        args.work.resolve(),
        args.stops,
        args.blocks,
        args.txs,
        getattr(signal, args.signal),
        args.load,
    )


if __name__ == "__main__":
    main()
