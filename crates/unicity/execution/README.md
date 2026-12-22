# Unicity execution kernel

This crate contains the bounded execution kernel and shared Reth block-execution adapter for the
single B1 profile: full authenticated root members in deterministically pruned ordinary EVM state.
It pins the `SealRegistry` of unicity-pos-contracts (B1 plus the authenticated root-record log with
the validator-registry kinds 6 to 9: VT-15, and kind 9 `PoPMissed` of bft-core#1319), whose runtime is in `testdata/seal-registry.json` with code hash
`0x93dae8b0e730c861e66468a0ff109395190b7f5292da4a19a6f9515fd15c1841` (contracts 85950b44: record kind 9, the certified handoff-PoP miss, bft-core#1319; the storage layout is unchanged). There is no layout version
and no older registry: the fixed words, the circular live-set queue and the entry and member words
are the one layout, and a genesis that does not carry it is refused.

## The committed update and the root-record import

The canonical root input has thirteen fields: the earlier eleven followed by
`b1UpdateHash = SHA-256(Update)` and `rootRecordsHash = SHA-256(import companion)`. Both are
mandatory; there is no shorter tuple and no alternative-arity decoder.

The import companion is the canonical CBOR `["UNICITY_P85_RECORD_IMPORT", p, t, targetCount,
targetTip, entries]` that bft-core's `rootrecords.Import` encodes: exactly the next
`min(32, targetCount - registryCount)` records of the authenticated root source log, with the
authenticated current progress and UC time. It travels beside the update (`records` in the build
envelope and the seal companion, a frame in the durable companion record), is re-executed by build,
import, replay and recovery, and is admitted in the staged order of [`records`]: the byte cap
`16384`, the scan charge `2000 + 16*C_R`, an allocation-free structural scan that reports `N`, the
entry charge `1000*N`, then the hash check. The registry's own rules (indices, links, identifiers,
anchors, targets, closure and retirement uniqueness) run inside the metered `importRootRecords`
call; this crate repeats none of them and decides which records are right never: the paired Go node
does.

The privileged sequence is admission, `open`, `importRootRecords`, `finalize`, then the stock
EIP-4788 call. `G_pre = G_admit + G_open + G_import` is what the system outcome entry
`["system", G_pre, 1, "", SHA-256(rootInput)]` commits; finalize's gas joins the total only, so
the commitment never refers to itself. The system envelope (`required_system_gas`) includes the
import's largest admission charge and `IMPORT_EXECUTION_GAS`, a bound measured by the maximal
import test (32 nine-word records) with the registry's 3/2 margin. The exact `Update` bytes travel with the root-input companion
(`b1Update` in the build envelope and the seal companion), are persisted with it, and are
re-executed by build, import, replay and recovery. [`update`] decodes them with a schema-directed
reader that accepts one encoding per value, and admits them in the design's staged order:

1. the byte cap `C_max` and the scan charge `2000 + 16*C` are checked before the bytes are read;
2. an allocation-free structural scan counts the members `T`, and the member charge `1000*T` is
   reserved before any member is allocated, any key point is parsed or any rule is checked;
3. the update must hash to the root input's committed value and bind to the pinned profile, the
   parent hash and height and the origin epoch, round and identity;
4. entries are checked for interval, window and member invariants.

Every failure rejects the whole block; none is a caller verdict. The registry's own queue and
coverage checks run inside the metered `open` call, so they cost gas like any other work and never
scan old storage natively. The paired Go node authenticates the root history; this crate does not
repeat that, and a peer's boolean or a JWT cannot authorize a projection.

## Governed validator evidence

The `quality` module supplies the Rust reader and a single-use `SystemHook` interface.
It is inactive. The deployed Engine route, journal format, precompiles, contract pins and
gas reservations are unchanged. Only the system operation calls the private reader.

On the governed route, deserialize the original JSON directly into `quality::SealBuildInput`
or `quality::SealCompanion` so duplicate keys remain visible. A build always supplies
`qualityPair`. Compare the entire request on cached job reuse. The local reply has an empty
witness list until the paired verifier adds the authorizing UC and TR. A sealed companion
requires those two witnesses in order. The local `pairBinding` identifies the authenticated
job or block and stays separate from the statistical evidence.

The host must authenticate the ordinary input, verify the pairing and parent, perform the
open and imports, and supply both historical and current installation and issuance context.
Keep this work and election in one rollback scope. The reader checks the opened commitments,
the native records and both assignment bindings. The registry prepares one gate after imports.
Only Service consumes evidence and debits `60,000 + 6,000 × current members + 16 × pair bytes`
from the remaining system budget. Even a contained module fault keeps that proof. Replay
must use the retained companion exactly as received. Never repair missing evidence from cache.

Run `cargo test --locked -p reth-unicity-execution --features test-utils --lib quality`.
The shared test pins the manifest, source and vectors from
`bft-core/core/continuity/testdata/validator_quality` under `testdata/validator_quality`.
Copy the three files byte for byte together when updating the model. The codec and window
cases use a stub for the absent UC, opened root input and gate. Local tests also exercise
sealed replay, malformed envelopes, gas exhaustion and post-import decisions.

## Gross system accounting

The system reservation `g_sys` is `G_admit + G_open + G_finalize`, all gross and pre-refund:

- `G_admit = 2000 + 16*C + 1000*T` is debited before `open`;
- `open` receives `g_sys - G_admit` and `finalize` receives `g_sys - G_admit - G_open`;
- the outcome commitment covers `G_admit + G_open` and the input commitment, so finalize's own gas
  never refers to itself;
- storage-clear refunds neither lower the total nor fund another operation, and header `gasUsed`,
  parent ordinary-gas recovery and replay use the same gross total.

A job is refused at binding time if `g_sys` is below the profile envelope
`155936 + 15626944*K + G_rest(K)` or the ring exceeds the measured cap of 31 (W_cert 30).

## Adapter

The shared adapter wraps Reth's real Ethereum block executor for build and replay. One immutable job
configuration binds the structured companion, its update, the actual parent header, the gas profile,
the fee collector and the ordinary-only parent accounting. It executes the staged registry
sequence, then the retained Cancun EIP-4788 call, then ordinary paid transactions. Standard receipts
remain ordinary-only while the header records gross system gas plus ordinary receipt gas.
Completion functions mutate disposable candidate state; callers must discard it on error. The
standalone kernel keeps its clone-on-success behavior and never mutates the supplied parent.

Authentication remains outside this crate. Its caller must authenticate the certificate, the
transition bodies, the configuration, the genesis origin and the exact parent snapshot, and must
verify recovered senders. Supplied `State` and `StateProvider` values must be consistent views of
that immutable exact parent.

## Test data

`testdata/p85-import-vectors.json` is bft-core's `rootrecords/testdata/import-vectors.json`: canonical
import companions with their `rootRecordsHash`, decoded and charged here to the unit.

`testdata/generate-b1-vectors_test.go` is run from bft-core's Go module at the commit of the same-named PR (`p85/pr1c-pin`; see the
file header). It builds the funded, EIP-4788-equipped B1 genesis (`signed-beacon-genesis.json` and
its oracle), the K=2 scenario `b1-vectors.json` (Updates, root inputs, acknowledgement
transitions and every changed registry word, all from bft-core's `b1state` model and `evmroot`
encoder) and re-encodes the executable sources of `v2-vectors.json` as thirteen-field inputs. The
Rust tests execute the real registry runtime and require every addressed word to equal bft-core's
model after each step. `system-outcome-vectors.json` was generated independently through bft-core
`evmroot.SealRegistryCommitment`. The `testing` module (feature `test-utils`) builds the updates an
honest pair derives for these fixtures from a model independent of the Go generator. The
integration tests in `tests/` use the same fixtures and are built with the feature:
`cargo test -p reth-unicity-execution --features test-utils`.

`tools/mutate_b1_guards.py` disables each admission and accounting guard once and requires a named
test to fail.

Transition bodies are unchanged by B1: a root jump larger than one is accepted only with
`span == rootDelta`, matching shard delta, a nonzero span commitment and a span of at most 2 (a
committed primary and its one recovery).

UC time: the seal timestamp is quorum-approved wall-clock time, bounded by root consensus
(monotonic against the parent, 30 s voter clock skew: ristik/bft-core#445). Importers also keep it
monotonic on one lineage.
