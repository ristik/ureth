#!/usr/bin/env python3
"""Collect only the finalized Engine fixture evidence from a private node.

This stdlib-only script can run via stdin inside the private validator's pod
with its loopback execution RPC. JSON lines go to stdout; no JWT, key material,
mutable RPC or proxy is needed. Supply independent root history preimages and
expected case labels before using governed_checkpoint.py --assemble.
"""

import argparse
import json
import urllib.request


def collect(url, last):
    def rpc(method, *params):
        request = urllib.request.Request(url, json.dumps({
            "jsonrpc": "2.0", "id": 1, "method": method, "params": params,
        }).encode(), {"Content-Type": "application/json"})
        with urllib.request.urlopen(request, timeout=30) as response:
            reply = json.load(response)
        if "error" in reply:
            raise RuntimeError(f"{method}: {reply['error']}")
        return reply["result"]

    final = rpc("eth_getBlockByNumber", "finalized", False)
    tip = int(final["number"], 16)
    if last is None:
        last = tip
    assert 1 <= last <= tip, (last, tip)
    parent = rpc("eth_getBlockByNumber", "0x0", False)["hash"]
    for number in range(1, last + 1):
        header = rpc("eth_getBlockByNumber", hex(number), False)
        assert header["parentHash"] == parent and int(header["number"], 16) == number
        transactions = [rpc("eth_getRawTransactionByHash", h) for h in header["transactions"]]
        assert all(transactions), number
        found = rpc("unicity_getSealCompanionV1", header["hash"])
        assert found["status"] == "found", (number, found["status"])
        companion = found["companion"]
        assert len(companion["witnesses"]) == 2, number
        print(json.dumps({"header": header, "transactions": transactions, "companion": companion}), flush=True)
        parent = header["hash"]
    assert rpc("eth_getBlockByNumber", final["number"], False)["hash"] == final["hash"]


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--port", type=int, default=8545)
    parser.add_argument("--last", type=int)
    args = parser.parse_args()
    collect(f"http://127.0.0.1:{args.port}", args.last)
