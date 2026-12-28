//! Governed validator evidence for the live system operation and standalone reader.
//!
//! Only the pre-transaction system operation can read evidence. There is no address, public
//! selector, claimed caller, or cache fallback. The host owns authentication and the block
//! journal. On any error it must discard the operation, including gate writes.

mod codec;
mod live;
pub(crate) use live::live_assignment;
pub use live::{Job, OPEN_SELECTOR, SEAL_HASH};
mod envelope;
#[cfg(test)]
mod tests;

pub use codec::{Assignment, Member, Pair, MAX_PAIR, MIN_PAIR};
pub use envelope::{quality_bytes, BuildReply, SealBuildInput, SealCompanion};

use crate::{
    encode_technical, sha256,
    wire::{decode_technical, CanonicalCborError, Decoder},
    RootInputV2,
};
use alloy_primitives::{Bytes, B256};
use alloy_sol_types::{sol, SolValue};
#[cfg(test)]
use codec::Record;
use envelope::{Input, Route};
#[cfg(test)]
use std::num::NonZeroU64;

sol! {
    /// Prepare exactly one decision before the consuming call.
    function qualityGate(bytes32 origin) external returns (Gate);
    /// The registry consumes the supplied authenticated rows.
    function electWithQuality(bytes32 origin, QualityEvidence evidence) external returns (uint8);

    /// Certified clocks returned by the registry.
    #[derive(Debug, PartialEq, Eq)]
    struct Clock { uint64 progress; uint64 ucTime; }

    /// The post-import registry decision. The pair is never an input to this decision.
    #[derive(Debug, PartialEq, Eq)]
    struct Gate {
        bool required; uint8 path; uint8 health; bytes32 acknowledgedDigest; bytes32 trHash;
        uint64 rootEpoch; uint64 shardEpoch; uint64 authorizedRound; uint8 profile; uint8 n;
        Clock nowClock; bytes32 policyDigest;
    }

    /// One member in staking identity order.
    #[derive(Debug, PartialEq, Eq)]
    struct QualityRow {
        uint16 inclusions; uint16 lowerNum; uint16 lowerDen; uint16 upperNum; uint16 upperDen;
        uint8 rootTurns; uint8 rootSuccesses; uint32 nextCollectorWeight;
        uint8 evmTurns; uint8 evmSuccesses;
    }

    /// Only the current summary reaches the election.
    #[derive(Debug, PartialEq, Eq)]
    struct QualityEvidence {
        bytes32 origin; bytes32 trHash; bytes32 statHash; uint64 authorizedRound;
        uint8 profile; uint64 rootEpoch; uint64 shardEpoch; uint64 observationRound;
        bytes32 assignmentDigest; uint8 n; uint16 samples; uint64 collectorWeight;
        uint16 counted;
        QualityRow[] rows;
    }
}

/// A single authenticated block operation. Never implement this over RPC parameters.
/// The gate and consuming entry share one journal. The consuming call takes ownership of it.
pub trait SystemHook: Sized {
    /// Extract `h_t` from the supplied canonical UC. This step grants no authority.
    fn uc_tr_hash(&self, uc: &[u8]) -> Result<B256, Reason>;

    /// Bind the exact local pairing witness, parent, header, network, configuration, leader,
    /// transitions, B1 and records. Require ordinary UC authentication (signer epoch, trust
    /// updates and both paths) or reuse that authenticated input from the paired verifier.
    /// Open once and apply all pre-election imports. Return the actual opened commitments.
    fn authenticate_and_open(&mut self, input: Admission<'_>) -> Result<Opened, Reason>;

    /// Read the current installed roster after applying the ordered records.
    fn assignment(&mut self) -> Result<Assignment, Reason>;

    /// Execute qualityGate exactly once after imports. Return its bounded static ABI result.
    fn quality_gate(&mut self, origin: B256) -> Result<Bytes, Reason>;

    /// Remaining system budget after preparation, also used by the consuming entry.
    fn remaining_gas(&mut self) -> &mut u64;

    /// Invoke the matching entry once. A contained module fault is a completed call. Errors
    /// here invalidate the block. The registry checks its prepared snapshot before containment.
    fn elect(self, origin: B256, entry: Entry) -> Result<Completion, Reason>;
}

/// Ordinary inputs only. Neither quality bytes nor a proof presence flag reach the gate.
#[derive(Debug)]
pub struct Admission<'a> {
    /// Canonical authorization with locally checked TR.
    pub root: &'a RootInputV2,
    /// Committed B1 update.
    pub update: &'a [u8],
    /// Committed root records.
    pub records: &'a [u8],
    /// Local build or import binding, checked by ordinary admission.
    pub binding: &'a [u8],
    /// The exact UC on sealed input. Builds use the paired verifier's authenticated job.
    pub uc: Option<&'a [u8]>,
}

/// Commitments recorded by SealRegistry.open for this block.
#[derive(Debug, Clone, Copy)]
pub struct Opened {
    /// Header extraData and opened root input commitment.
    pub input_commitment: B256,
    /// Opened originIdentity.
    pub origin: B256,
}

#[cfg(test)]
/// Verified history, independent of any proposed pair.
#[derive(Debug, Clone)]
pub struct History {
    /// Preserved historical binding, including on a later root-only recertification.
    pub previous: RecordContext,
    /// Installation for the authorizing TR.
    pub current: RecordContext,
    /// Original certified bytes if this scoped TR has already been seen.
    pub known_pair: Option<Bytes>,
}

#[cfg(test)]
/// Authenticated context for exactly one record.
#[derive(Debug, Clone)]
pub struct RecordContext {
    /// Profile at first issuance.
    pub profile: u8,
    /// Root epoch at authorization.
    pub root_epoch: u64,
    /// Authorizing shard epoch.
    pub shard_epoch: u64,
    /// Both installed role projections.
    pub assignment: Assignment,
    /// The original issuance, even on repeat or recovery.
    pub issuance: Issuance,
}

#[cfg(test)]
/// Zero observation rounds are reserved for these two explicit initialization events.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Issuance {
    /// Empty record including all native counters.
    Genesis,
    /// Empty summary with the verified native counters. Supply zeroes for a shard change
    /// or the preserved counters for a root-only change.
    Reset([u64; 7]),
    /// First resolution round, independent of sample count.
    Resolution(NonZeroU64),
}

/// The single VR entry chosen by the system operation.
#[derive(Debug)]
pub enum Entry {
    /// elect(origin)
    Ordinary,
    /// electWithQuality(origin, evidence)
    Service(QualityEvidence),
}

/// What the host observed after consuming the gate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Completion {
    /// Canonical VR outcome code, including `NoCandidate` for a completed Hold.
    Outcome(u8),
    /// The registry contained a module fault. This is host status, never an extra ABI code.
    ContainedFault,
}

/// First refusal boundary, in shared vector order.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    /// Outer bounds or framing.
    Frame(Reason),
    /// Record CBOR or summary.
    Record(Reason),
    /// Statistics commitment.
    StatHash,
    /// Canonical TR or UC and origin commitments.
    TrHash(Reason),
    /// Ordinary authenticated admission or open.
    Certificate(Reason),
    /// Historical or current installation and issuance.
    Context(Reason),
    /// Invalid post-import decision.
    Gate(Reason),
    /// Sealed proof presence, evidence binding or gas.
    Proof(Reason),
    /// Failed consuming entry, outside module containment.
    Output(Reason),
}

/// Refusal within a boundary.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reason {
    /// Byte or array length.
    Length,
    /// Noncanonical encoding.
    Canonical,
    /// Value outside the permitted range or insufficient gas.
    Bounds,
    /// Missing required input.
    Missing,
    /// Unexpected proof.
    Extra,
    /// Disagreement with a commitment or context.
    Mismatch,
    /// Incorrect issuance round.
    Stale,
    /// Failed ordinary authorization.
    Authority,
}

impl SealBuildInput {
    /// Validate availability on every governed build. Return only the proof the gate selected.
    pub fn execute(self, host: impl SystemHook) -> Result<BuildReply, Error> {
        let required = execute(self.input(), host)?;
        Ok(self.reply(required))
    }
}

impl SealCompanion {
    /// The same sealed operation for import, sync, re-execution and cold recovery.
    pub fn execute(&self, host: impl SystemHook) -> Result<(), Error> {
        execute(self.input(), host).map(drop)
    }
}

fn execute(input: Input<'_>, mut host: impl SystemHook) -> Result<bool, Error> {
    let (root, pair) = input.decode()?;
    // On replay the supplied witness has its own canonicality and statistics checks.
    // A build has only the embedded record until Go attaches the UC and TR.
    let witness;
    let tr = match input.route {
        Route::Build(_) => &root.technical,
        Route::Sealed { tr, .. } => {
            let mut reader = Decoder::new(tr);
            witness = decode_technical(&mut reader).map_err(|e| {
                Error::TrHash(match e {
                    CanonicalCborError::InvalidUtf8 => Reason::Bounds,
                    CanonicalCborError::WrongByteStringLength { .. } => Reason::Length,
                    other => other.into(),
                })
            })?;
            reader.finish().map_err(|e| Error::TrHash(e.into()))?;
            &witness
        }
    };
    if tr.leader.len() > 128 {
        return Err(Error::TrHash(Reason::Length))
    }
    if tr.round == 0 || tr.leader.is_empty() {
        return Err(Error::TrHash(Reason::Bounds))
    }
    if pair.as_ref().is_some_and(|p| p.stat_hash() != tr.stat_hash) {
        return Err(Error::StatHash)
    }
    let mut encoded = Vec::new();
    encode_technical(&mut encoded, &root.technical);
    let hash = sha256(&encoded);
    if hash != root.origin.tr_hash {
        return Err(Error::TrHash(Reason::Mismatch))
    }
    let uc = match input.route {
        Route::Build(_) => None,
        Route::Sealed { uc, tr } => {
            if tr != encoded || host.uc_tr_hash(uc).map_err(Error::TrHash)? != hash {
                return Err(Error::TrHash(Reason::Mismatch))
            }
            Some(uc)
        }
    };
    if u16::try_from(root.network_id).is_err() || u32::try_from(root.partition_id).is_err() {
        return Err(Error::Certificate(Reason::Bounds))
    }
    let invalid = Error::Certificate(Reason::Mismatch);
    let origin = root.origin_identity().map_err(|_| invalid)?;
    root.check_update(input.update).map_err(|_| invalid)?;
    root.check_records(input.records).map_err(|_| invalid)?;
    let opened = host
        .authenticate_and_open(Admission {
            root: &root,
            update: input.update,
            records: input.records,
            binding: input.binding,
            uc,
        })
        .map_err(Error::Certificate)?;
    if opened.origin != origin || opened.input_commitment != sha256(input.root) {
        return Err(invalid)
    }
    if let Some(pair) = &pair {
        pair.check_current(&root, &host.assignment().map_err(Error::Context)?)?;
    }
    let gate = Gate::checked(&host.quality_gate(origin).map_err(Error::Gate)?, &root)?;
    let entry = if gate.required {
        let pair = pair.ok_or(Error::Proof(Reason::Missing))?;
        Entry::Service(read_validator_quality(origin, &root, pair, &gate, host.remaining_gas())?)
    } else {
        if uc.is_some() && pair.is_some() {
            return Err(Error::Proof(Reason::Extra))
        }
        Entry::Ordinary
    };
    let completion = host.elect(origin, entry).map_err(Error::Output)?;
    check_outcome(gate.path, completion)?;
    Ok(gate.required)
}

/// The outcomes a path of the gate admits. `testdata/quality-outcomes.json` is the same table for
/// the registry's tests.
pub(crate) const fn check_outcome(path: u8, completion: Completion) -> Result<(), Error> {
    match (path, completion) {
        (0, Completion::Outcome(0)) |
        // A scheduled timing record gets its result in a block whose ordinary election is not due.
        (1, Completion::Outcome(1 | 2)) |
        (2, Completion::Outcome(2 | 3)) |
        // Native may consume the ordinary gate yet bind no scheduled change.
        // VR undoes that reservation and returns NotDue with the receipt set.
        (3, Completion::Outcome(1..=3)) |
        (4, Completion::Outcome(0..=3)) |
        (2 | 4, Completion::ContainedFault) => (),
        _ => return Err(Error::Output(Reason::Mismatch)),
    }
    Ok(())
}

impl Gate {
    pub(crate) fn checked(raw: &[u8], root: &RootInputV2) -> Result<Self, Error> {
        if raw.len() != 13 * 32 {
            return Err(Error::Gate(Reason::Length))
        }
        let gate = Self::abi_decode_validate(raw).map_err(|_| Error::Gate(Reason::Canonical))?;
        if gate.abi_encode() != raw {
            return Err(Error::Gate(Reason::Canonical))
        }
        // Disabled can follow any health result. Inconsistent can only disable.
        let valid = match gate.path {
            0 => gate.health <= 3,
            1 => gate.health <= 2,
            2 | 4 => gate.health == 0,
            3 => matches!(gate.health, 1 | 2),
            _ => false,
        };
        if !valid ||
            gate.required != (gate.path == 2) ||
            gate.trHash != root.origin.tr_hash ||
            gate.rootEpoch != root.origin.root_epoch ||
            gate.shardEpoch != root.technical.epoch ||
            gate.authorizedRound != root.authorized_round
        {
            return Err(Error::Gate(Reason::Mismatch))
        }
        Ok(gate)
    }
}

#[cfg(test)]
impl Pair<'_> {
    fn verify(&self, root: &RootInputV2, history: &History) -> Result<(), Error> {
        let current = &history.current;
        if current.root_epoch != root.origin.root_epoch ||
            current.shard_epoch != root.technical.epoch
        {
            return Err(Error::Context(Reason::Mismatch))
        }
        current.bind(&self.current)?;
        history.previous.bind(&self.previous)?;
        current.check_issuance(&self.current, root.origin.root_round)?;
        history.previous.check_issuance(&self.previous, root.origin.root_round)?;
        if (current.issuance == Issuance::Genesis &&
            (history.previous.issuance != Issuance::Genesis ||
                self.previous_bytes() != self.current_bytes())) ||
            history.known_pair.as_ref().is_some_and(|known| known.as_ref() != self.raw)
        {
            return Err(Error::Context(Reason::Mismatch))
        }
        Ok(())
    }
}

#[cfg(test)]
impl RecordContext {
    fn bind(&self, record: &Record) -> Result<(), Error> {
        if self.profile != record.profile ||
            self.root_epoch != record.root_epoch ||
            self.shard_epoch != record.shard_epoch
        {
            return Err(Error::Context(Reason::Mismatch))
        }
        record.bind(&self.assignment)
    }

    fn check_issuance(&self, record: &Record, seal_round: u64) -> Result<(), Error> {
        let round = match self.issuance {
            Issuance::Genesis | Issuance::Reset(_) => 0,
            Issuance::Resolution(r) => r.get(),
        };
        if record.observation_round != round || round > seal_round {
            return Err(Error::Context(Reason::Stale))
        }
        // With m=0, binding has already forced default intervals and zero weights/inclusions.
        if round == 0 &&
            (record.samples != 0 ||
                record.rows.iter().any(|r| r.rootTurns != 0 || r.evmTurns != 0))
        {
            return Err(Error::Context(Reason::Bounds))
        }
        let expected = match self.issuance {
            Issuance::Genesis => [0; 7],
            Issuance::Reset(counters) => counters,
            Issuance::Resolution(_) => return Ok(()),
        };
        if record.counters != expected {
            return Err(Error::Context(Reason::Mismatch))
        }
        Ok(())
    }
}

// Private and consuming. No election catch can swallow a failed read or turn it into a retry.
pub(crate) fn read_validator_quality(
    origin: B256,
    root: &RootInputV2,
    pair: Pair<'_>,
    gate: &Gate,
    remaining: &mut u64,
) -> Result<QualityEvidence, Error> {
    let current = pair.current;
    if (gate.acknowledgedDigest, gate.profile) != (current.digest, current.profile) ||
        usize::from(gate.n) != current.rows.len()
    {
        return Err(Error::Proof(Reason::Mismatch))
    }
    let gas = 60_000 + 6_000 * u64::from(gate.n) + 16 * pair.raw.len() as u64;
    *remaining = remaining.checked_sub(gas).ok_or(Error::Proof(Reason::Bounds))?;
    Ok(QualityEvidence {
        origin,
        trHash: root.origin.tr_hash,
        statHash: root.technical.stat_hash,
        authorizedRound: root.authorized_round,
        profile: current.profile,
        rootEpoch: current.root_epoch,
        shardEpoch: current.shard_epoch,
        observationRound: current.observation_round,
        assignmentDigest: current.digest,
        n: gate.n,
        samples: current.samples,
        collectorWeight: current.collector_weight,
        counted: current.counted,
        rows: current.rows,
    })
}
