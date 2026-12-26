#!/usr/bin/env python3
"""Check clean stops against a slow or hanging last block write.

Usage: shutdown_slow.py slow WORKDIR
       shutdown_slow.py hang WORKDIR

UNICITY_RETH and CHECKPOINT_CHAIN name the node binary and
checkpoint_chain example. A small LD_PRELOAD library delays regular-file
writes under the datadir's static_files directory after a marker file is
created just before SIGINT.
"""

import os
import signal
import subprocess
import sys
import time
from pathlib import Path

import checkpoint as cp

SLOW_WRITER = r"""
#define _GNU_SOURCE
#include <dlfcn.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

static void delay_for(int fd, const char *op) {
    const char *marker = getenv("UNICITY_SLOW_MARKER");
    if (!marker || access(marker, F_OK) != 0) return;
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) return;
    char link[64], path[1024];
    snprintf(link, sizeof link, "/proc/self/fd/%d", fd);
    ssize_t n = readlink(link, path, sizeof path - 1);
    if (n <= 0) return;
    path[n] = 0;
    const char *match = getenv("UNICITY_SLOW_MATCH");
    if (match && strstr(path, match) == NULL) return;
    static __thread int delayed = 0;
    if (delayed) return;
    delayed = 1;
    long ms = atol(getenv("UNICITY_SLOW_MS") ? getenv("UNICITY_SLOW_MS") : "30000");
    fprintf(stderr, "[slow-writer] delaying %s on %s for %ld ms\n", op, path, ms);
    fflush(stderr);
    struct timespec ts = { ms / 1000, (ms % 1000) * 1000000L };
    nanosleep(&ts, NULL);
}

ssize_t write(int fd, const void *buf, size_t count) {
    static ssize_t (*real)(int, const void *, size_t);
    if (!real) real = dlsym(RTLD_NEXT, "write");
    delay_for(fd, "write");
    return real(fd, buf, count);
}

ssize_t pwrite(int fd, const void *buf, size_t count, off_t offset) {
    static ssize_t (*real)(int, const void *, size_t, off_t);
    if (!real) real = dlsym(RTLD_NEXT, "pwrite");
    delay_for(fd, "pwrite");
    return real(fd, buf, count, offset);
}

ssize_t pwrite64(int fd, const void *buf, size_t count, off64_t offset) {
    static ssize_t (*real)(int, const void *, size_t, off64_t);
    if (!real) real = dlsym(RTLD_NEXT, "pwrite64");
    delay_for(fd, "pwrite64");
    return real(fd, buf, count, offset);
}
"""


def build_slow_writer(work):
    source = work / "slow_writer.c"
    library = work / "slow_writer.so"
    source.write_text(SLOW_WRITER)
    subprocess.run(["cc", "-shared", "-fPIC", "-O2", "-o", str(library), str(source), "-ldl"], check=True)
    return library


def stop_node(node, timeout=90):
    marker = Path(os.environ["UNICITY_SLOW_MARKER"])
    marker.write_text("slow")
    began = time.monotonic()
    node.proc.send_signal(signal.SIGINT)
    try:
        code = node.proc.wait(timeout=timeout)
    except subprocess.TimeoutExpired:
        node.proc.kill()
        node.proc.wait(timeout=30)
        raise
    elapsed = time.monotonic() - began
    log = node.logfile.read_text(errors="replace")
    node.proc = None
    marker.unlink()
    if code != 0:
        raise RuntimeError(f"stop exited {code}\n" + "\n".join(log.splitlines()[-40:]))
    return elapsed, log


def cleanup():
    for proc in cp.RUNNING:
        if proc.poll() is None:
            proc.kill()
            proc.wait(timeout=15)
    if cp.H is not None:
        cp.H.p.terminate()
        cp.H.p.wait(timeout=10)


def main():
    mode, raw_work = sys.argv[1], Path(sys.argv[2])
    if mode not in ("slow", "hang") or raw_work.exists():
        raise SystemExit("usage: shutdown_slow.py slow|hang NEW_WORKDIR")
    work = raw_work.resolve()
    work.mkdir(parents=True)
    library = build_slow_writer(work)
    marker = work / "slow_marker"
    os.environ["LD_PRELOAD"] = str(library)
    os.environ["UNICITY_SLOW_MARKER"] = str(marker)
    os.environ["UNICITY_SLOW_MATCH"] = "/shutdown/static_files/"
    os.environ["UNICITY_SLOW_MS"] = "8000" if mode == "slow" else "120000"
    try:
        cp.H = cp.Helper()
        cfg = cp.Config(work, 47_000_000)
        extra = [] if mode == "slow" else ["--unicity.graceful-shutdown-timeout", "3"]
        node = cp.Node(cfg, "shutdown", extra=extra)
        node.start()
        producer = cp.Producer(cfg, node)
        for _ in range(2):
            producer.produce(0, wait=0.02)
        last = producer.blocks[producer.number]
        elapsed, log = stop_node(node)
        if "waiting for pending writes and tasks before shutdown" not in log:
            raise RuntimeError("stop did not log while waiting")
        if mode == "slow":
            if "graceful shutdown timed out" in log or "timeout_secs=45" not in log:
                raise RuntimeError("slow stop hit the limit instead of finishing writes")
            if elapsed < 8:
                raise RuntimeError(f"slow stop returned too early: {elapsed:.2f}s")
            node.start()
            head = int(node.rpc("eth_blockNumber"), 16)
            finalized = node.block("finalized")
            by_hash = node.rpc("eth_getBlockByHash", last["hash"], False)
            companion = node.rpc("unicity_getSealCompanionV1", last["hash"])
            if head != producer.number or finalized is None or finalized["hash"] != last["hash"]:
                raise RuntimeError(f"slow stop lost block {producer.number}: head {head}")
            if by_hash is None or companion.get("status") != "found":
                raise RuntimeError("slow stop lost block data or companion")
            node.stop()
            print(f"slow stop waited {elapsed:.1f}s and kept block {head} {last['hash']}", flush=True)
        else:
            if "timeout_secs=3" not in log or "graceful shutdown timed out; continuing" not in log:
                raise RuntimeError("hanging stop did not log the reached limit")
            if elapsed < 3 or elapsed > 20:
                raise RuntimeError(f"hanging stop ended at {elapsed:.1f}s, limit was 3s")
            print(f"hanging stop ended at {elapsed:.1f}s for limit 3s", flush=True)
    finally:
        cleanup()


if __name__ == "__main__":
    main()
