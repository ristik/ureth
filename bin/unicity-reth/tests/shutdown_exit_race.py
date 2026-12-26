#!/usr/bin/env python3
"""Check that a live provider thread during process exit does not abort a clean stop.

Usage: shutdown_exit_race.py before|after WORKDIR [STOPS]

Needs a binary built with --features shutdown-test-hooks. The test hook starts a
thread that uses the node provider and another that drops a RocksDB provider
during exit. "before" enters the normal process exit path and expects SIGABRT
with "pthread lock: Invalid argument"; "after" uses the real _exit path and
expects exit 0 on every stop. Every stop uses a fresh datadir so a deliberate
abort cannot slow the next start.
"""

import os
import shutil
import signal
import sys
import time
from pathlib import Path

import checkpoint as cp


def main():
    if len(sys.argv) not in (3, 4) or sys.argv[1] not in ("before", "after"):
        raise SystemExit("usage: shutdown_exit_race.py before|after NEW_WORKDIR [STOPS]")
    mode, raw_work = sys.argv[1], Path(sys.argv[2])
    stops = int(sys.argv[3]) if len(sys.argv) == 4 else 100
    if raw_work.exists():
        raise SystemExit("workdir must not exist")
    work = raw_work.resolve()
    work.mkdir(parents=True)
    os.environ["UNICITY_TEST_KEEP_PROVIDER"] = "1"
    if mode == "before":
        os.environ["UNICITY_TEST_NORMAL_EXIT"] = "1"
    else:
        os.environ.pop("UNICITY_TEST_NORMAL_EXIT", None)
    cp.H = cp.Helper()
    cfg = cp.Config(work, 47_000_000)
    aborts = 0
    try:
        for i in range(stops):
            os.environ["UNICITY_TEST_ROCKSDB_DIR"] = str(work / f"exit-rocksdb-{i}")
            datadir = work / f"node-{i}"
            node = cp.Node(cfg, f"exit-race-{i}", datadir=datadir)
            node.start()
            # Let the node install its signal handler before the stop request.
            time.sleep(0.2)
            node.proc.send_signal(signal.SIGINT)
            code = node.proc.wait(timeout=120)
            node.proc = None
            log = node.logfile.read_text(errors="replace")
            if code == 0:
                if mode == "after":
                    pass
            elif mode == "before" and code == -signal.SIGABRT and "pthread lock: Invalid argument" in log:
                aborts += 1
            else:
                tail = "\n".join(log.splitlines()[-30:])
                raise RuntimeError(f"stop {i + 1} exited {code} in {mode} mode\n{tail}")
            shutil.rmtree(datadir, ignore_errors=True)
            shutil.rmtree(work / f"exit-rocksdb-{i}", ignore_errors=True)
            if (i + 1) % 10 == 0:
                print(f"{mode}: {i + 1}/{stops} stops, {aborts} aborts", flush=True)
        if mode == "before":
            if aborts == 0:
                raise RuntimeError("no abort reproduced in before mode")
            print(f"{mode}: {stops} stops, {aborts} aborts", flush=True)
        else:
            print(f"after: {stops} stops clean", flush=True)
    finally:
        for proc in cp.RUNNING:
            if proc.poll() is None:
                proc.kill()
                proc.wait(timeout=15)
        if cp.H is not None:
            cp.H.p.terminate()
            cp.H.p.wait(timeout=10)


if __name__ == "__main__":
    main()
