# Execution checkpoints

A checkpoint starts a fresh Unicity node at an execution block N. It contains the state at N, the undo needed to read the state at N−1, both blocks with receipts, the `BLOCKHASH` window, and the companion for block N.

## Export and import

Export from a storage v2 replica of the execution chain. N must be at or below its persisted execution and finalized heights. If the replica reports partial state persistence, retry after a full state flush. Export reads the hashed state and its undo from one MDBX snapshot. It verifies block and receipt commitments, the ancestor chain and the state roots at N and N−1 before publishing. Use a stopped replica if concurrent persistence or pruning prevents a consistent read. A replica that has dropped required history, receipts, headers or companions refuses the export. Use a replica with the necessary retention.

```sh
unicity-reth checkpoint-export --chain genesis.json --datadir replica --block "$height" --output seed/state
unicity-reth checkpoint-import --chain genesis.json --datadir restored --input seed/state \
  --trusted-hash "$certified_block_hash" \
  [same --unicity.* execution arguments used to run the node]
```

Obtain the block hash from a verified checkpoint certificate. The importer takes the chain and execution configuration from the operator. It checks the block hash, the parent and ancestors, and the bodies and receipts. It rebuilds the state trie, checks both state roots, and executes N from its parent to verify the retained companion and recover the accounting. The companion's opaque witnesses and provenance are carried through. Certificate verification remains with the caller.

Both destinations must be absent. Each command builds in its own hidden directory under the destination's parent and publishes in one rename that refuses to replace an existing path. If interrupted before publication, retry with the same destination. Leftover directories beginning `.unicity-checkpoint-staging-` can be removed after the process has stopped. A node refuses to start within one. After a successful import, the node starts with head and finality at N and uses normal paired admission to execute N+1. Use the archive for execution history below the checkpoint window and state reads before N−1.

## Bounds

The versioned manifest gives the byte length and SHA-256 of every file. The base file stores block, undo and companion data. Account and storage rows are sorted by hashed key. Bytecode objects are sorted by code hash. The two binary streams are split into 16 MiB chunks. Filenames are derived from stream and ordinal. No file in the bundle can name another path.

The format supports up to 65,536 chunks per stream, a 32 MiB manifest, a 128 MiB base file and 16 MiB per code object. N is limited to 10,000,000 because the storage format needs placeholders below the retained header window. Export bounds its overlay to at most 8,192 later blocks and one million total undo rows, including N. Size a replica's lag and retention so it can export within those bounds. Publication is supported on Linux and macOS.

## Regression test

Build `unicity-reth` with `--features checkpoint-test-hooks` and build `checkpoint_chain` with `cargo build -p reth-unicity-payload --example checkpoint_chain`. Set `UNICITY_RETH` and `CHECKPOINT_CHAIN` to those binaries, then run `python3 bin/unicity-reth/tests/checkpoint.py small <new-test-directory>`. The test uses loopback RPC, exercises interruption and damaged input, and follows a checkpoint node alongside a full replay. The `large` mode takes an optional total row count and measures export and import wall time and peak resident memory. It populates the synthetic state in genesis, so wall time and peak RSS include parsing the synthetic chain specification. The kill-test hooks are absent from the default binary.
