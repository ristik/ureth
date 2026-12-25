//! Evidence attached to one immutable authenticated job. Never a source of historical authority.
use super::{Assignment, Error, Member, Pair, Reason};
use crate::{
    encode_technical, hook::HookError, sha256, wire::SealCompanion, ExecutionError, RootInputV2,
    SEAL_REGISTRY, VALIDATOR_REGISTRY,
};
use alloy_primitives::{b256, keccak256, Address, Bytes, B256, U256};
use alloy_sol_types::{sol, SolCall, SolValue};
use std::sync::{Arc, OnceLock};

/// `SealRegistry` with a mandatory per-block VR consumption receipt.
pub const SEAL_HASH: B256 =
    b256!("0907f0e1f8657d243b055053d2200fd3703cb450900f9cbffe15ab32b3653257");

/// Selector of its `open`: the arguments of [`crate::OPEN_SELECTOR`] followed by
/// `bytes32 parentHash`, from the pinned artifact's `openSelector`.
pub const OPEN_SELECTOR: [u8; 4] = [0xc9, 0xe6, 0x7f, 0xac];

/// The input is immutable. Concurrent attempts must agree on the deterministic gate result.
#[derive(Clone, Debug)]
pub struct Job {
    commitment: B256,
    pair: Option<Bytes>,
    build: Option<Arc<OnceLock<bool>>>,
}

impl Job {
    /// Called only after the parent and local build binding have been verified.
    pub fn build(root: &RootInputV2, pair: Bytes) -> Result<Self, Error> {
        validate(root, Some(&pair))?;
        let commitment =
            root.input_commitment().map_err(|_| Error::Certificate(Reason::Mismatch))?;
        Ok(Self { commitment, pair: Some(pair), build: Some(Arc::default()) })
    }

    /// Check both authorizing witnesses even if the sealed block has no proof.
    pub fn sealed(root: &RootInputV2, input: &SealCompanion) -> Result<Self, Error> {
        let [uc, tr] = input.witnesses.as_slice() else {
            return Err(Error::TrHash(Reason::Missing))
        };
        if uc.is_empty() || uc.len() > 1048576 || tr.len() > 217 {
            return Err(Error::TrHash(Reason::Length))
        }
        let linked = certificate_matches(uc, root).map_err(|_| Error::TrHash(Reason::Canonical))?;
        let mut canonical = Vec::new();
        encode_technical(&mut canonical, &root.technical);
        if canonical.as_slice() != tr.as_ref() || !linked {
            return Err(Error::TrHash(Reason::Mismatch))
        }
        validate(root, input.quality_proof.as_ref().map(AsRef::as_ref))?;
        let commitment = sha256(&input.root_input);
        if root.input_commitment().ok() != Some(commitment) {
            return Err(Error::Certificate(Reason::Mismatch))
        }
        Ok(Self { commitment, pair: input.quality_proof.clone(), build: None })
    }

    /// Exact availability bytes for a build retry.
    pub fn bytes(&self) -> Option<&[u8]> {
        self.pair.as_ref().map(AsRef::as_ref)
    }

    /// Only a completed operation may be served. A sealed job cannot be a build reply.
    pub fn reply(&self) -> Result<Option<Bytes>, Error> {
        let required =
            self.build.as_ref().and_then(|b| b.get()).ok_or(Error::Gate(Reason::Missing))?;
        Ok(if *required { self.pair.clone() } else { None })
    }

    pub(crate) fn verify<'a>(&'a self, root: &RootInputV2) -> Result<Option<Pair<'a>>, Error> {
        if root.input_commitment().ok() != Some(self.commitment) {
            return Err(Error::Certificate(Reason::Mismatch))
        }
        validate(root, self.bytes())
    }

    pub(crate) const fn check_presence(&self, required: bool) -> Result<(), Error> {
        match (required, self.pair.is_some(), self.build.is_some()) {
            (true, false, _) => Err(Error::Proof(Reason::Missing)),
            (false, true, false) => Err(Error::Proof(Reason::Extra)),
            _ => Ok(()),
        }
    }

    pub(crate) fn complete(&self, required: bool) -> Result<(), Error> {
        if let Some(decision) = &self.build &&
            *decision.get_or_init(|| required) != required
        {
            return Err(Error::Gate(Reason::Mismatch))
        }
        Ok(())
    }
}

// Validate the local UC projection, including the nullable bootstrap IR.
// Go authenticates signatures and both paths. The B1 bridge proof scanner
// has different bounds and requires a non-null state hash, so use only its
// deterministic CBOR reader here.
fn certificate_matches(raw: &[u8], root: &RootInputV2) -> Result<bool, reth_unicity_b1::Malformed> {
    use reth_unicity_b1::cbor::{one, Item};
    let uc = one(raw, &mut 0)?.tagged::<7>(39001)?;
    let ir = uc[1].tagged::<10>(39002)?;
    let shard = uc[4].tagged::<3>(39003)?;
    let tree = uc[5].tagged::<3>(39004)?;
    let seal = uc[6].tagged::<8>(39005)?;
    let o = &root.origin;
    let r = &o.input_record;
    let hash = |item: Item<'_>, value: Option<B256>| match value {
        Some(h) => item.major == 2 && item.data == h.as_slice(),
        None => item.null(),
    };
    Ok(uc[2].bytes(32)? == o.tr_hash.as_slice() &&
        uc[3].bytes(32)? == o.shard_conf_hash.as_slice() &&
        shard[1].blob(2, 1, 33)? == root.shard_id &&
        tree[1].uint(u32::MAX.into())? == root.partition_id &&
        seal[1].uint(u16::MAX.into())? == o.network_id &&
        seal[2].uint(u64::MAX)? == o.root_round &&
        seal[3].uint(u64::MAX)? == o.root_epoch &&
        seal[4].uint(u64::MAX)? == o.reference_time &&
        seal[6].bytes(32)? == o.tree_root.as_slice() &&
        seal[7].major == 5 &&
        ir[0].uint(u64::MAX)? == o.input_record_version &&
        ir[1].uint(u64::MAX)? == r.round &&
        ir[2].uint(u64::MAX)? == r.epoch &&
        hash(ir[3], r.previous_hash) &&
        hash(ir[4], r.state_hash) &&
        ir[6].uint(u64::MAX)? == r.timestamp &&
        hash(ir[7], r.block_hash) &&
        (r.round != 0 || (ir[5].null() && ir[8].uint(u64::MAX)? == 0 && ir[9].null())))
}

fn validate<'a>(root: &RootInputV2, raw: Option<&'a [u8]>) -> Result<Option<Pair<'a>>, Error> {
    let pair = raw.map(Pair::decode).transpose()?;
    if pair.as_ref().is_some_and(|p| p.stat_hash() != root.technical.stat_hash) {
        return Err(Error::StatHash)
    }
    let mut tr = Vec::new();
    encode_technical(&mut tr, &root.technical);
    if root.technical.leader.is_empty() ||
        root.technical.leader.len() > 128 ||
        root.technical.round == 0 ||
        sha256(&tr) != root.origin.tr_hash
    {
        return Err(Error::TrHash(Reason::Mismatch))
    }
    if let Some(p) = &pair {
        p.check_round(root)?;
    }
    Ok(pair)
}

impl Pair<'_> {
    fn check_round(&self, root: &RootInputV2) -> Result<(), Error> {
        let r = &self.current;
        if r.root_epoch != root.origin.root_epoch || r.shard_epoch != root.technical.epoch {
            return Err(Error::Context(Reason::Mismatch))
        }
        if r.observation_round > root.origin.root_round {
            return Err(Error::Context(Reason::Stale))
        }
        if r.observation_round == 0 &&
            (r.samples != 0 || r.rows.iter().any(|row| row.rootTurns != 0 || row.evmTurns != 0))
        {
            return Err(Error::Context(Reason::Bounds))
        }
        Ok(())
    }

    pub(crate) const fn profile(&self) -> u8 {
        self.current.profile
    }

    pub(crate) fn check_current(
        &self,
        root: &RootInputV2,
        assignment: &Assignment,
    ) -> Result<(), Error> {
        self.check_round(root)?;
        self.current.bind(assignment)
    }
}

sol! {
    struct Seat {
        uint64 id; uint64 generation; uint64 weight; uint64 rawWeight;
        bytes32 rn; bytes32 rk; bytes32 en; bytes32 ek; address payee;
        bytes32 exposure; uint256 principal;
    }
    struct Binding {
        bytes32 rn; bytes32 rk; bytes32 en; bytes32 ek; address payee;
        string rootNode; bytes rootKey; string evmNode; bytes evmKey;
    }
    struct Rate { uint16 num; uint16 den; }
    struct Interval { uint64 rounds; uint64 seconds_; }
    struct Policy {
        uint32 policyId; bytes32 moduleTag; bytes32 economicDigest;
        uint8 profile; uint8 turns; uint8 collectorMin; uint8 turnMin;
        uint8 horizonFactor; uint8 gapFactor; uint8 gapOffset;
        Interval regular; Interval emergencyMin;
        uint8 minSeats; uint8 maxSeats; uint8 maxOffers; uint8 maxLots;
        PolicyLimits limits;
    }
    // Static tuples have the same ABI when grouped at a word boundary.
    struct PolicyLimits {
        uint128 bondUnit; uint128 minBond; uint128 maxVotingStake; uint64 maxVotes;
        Rate shareCap; Rate poorRate; Rate healthyRate; Rate turnover;
        uint8 otherPoorMax; Rate routineDistance; Rate repairDistance;
        uint8 firstExclusion; uint8 maxExclusion; uint8 newcomerDeferral;
    }
    struct PublishedSeat {
        uint64 id; uint64 generation; uint64 weight; uint64 rawWeight;
        bytes32 rn; bytes32 rk; bytes32 en; bytes32 ek; address payee; bytes32 exposure;
    }
    struct Output {
        uint8 state; uint64 attempt; uint64 reserved; uint64 expires;
        bytes32 predecessor; address source; bool native_; bytes32 moduleTag;
        bytes32 membersDigest; bytes32 kDigest; bytes32 changesDigest; bytes32 snapshotDigest;
        bytes32 policyDigest; bytes32 outputCommit; uint8 invalidReason; uint64 invalidAt;
        PublishedSeat[] members; uint64[] changes;
    }
    struct Epoch {
        bool present; uint64 start; bool hasEnd; uint64 end; uint64 scheme;
        bytes32 activation; uint64 memberCount; uint64 totalWeight;
    }
    function openOutput() external view returns(bytes32);
    function output(bytes32 resultId) external view returns(Output);
    function sealEpoch(uint64 epoch) external view returns(Epoch);
    function sealMember(uint64 epoch, uint256 index) external view returns(bytes key,uint64 weight);
    function qualityPolicy() external view returns(Policy);
    function qualityAssignment() external view returns(bytes32 id,uint64 rootEpoch,uint64 shardEpoch,bytes32 digest,Seat[] seats);
    function binding(bytes32 bindingRef) external view returns(Binding);
}

pub(crate) struct LiveAssignment {
    pub installed: Assignment,
    pub profile: u8,
    pub acknowledged: B256,
    pub count: usize,
    pub caught_up: bool,
}

/// Resolve solely from authenticated block state. A single shard advance installs the
/// published primary. A folded primary + recovery carries the old committee forward.
/// The same reads run for builds and sealed blocks even when no proof is present.
pub(crate) fn live_assignment(
    root: &RootInputV2,
    mut read: impl FnMut(Address, Vec<u8>) -> Result<Bytes, ExecutionError>,
) -> Result<LiveAssignment, ExecutionError> {
    let bad = || ExecutionError::Hook(HookError::BadReturn("qualityAssignment"));
    let raw = read(VALIDATOR_REGISTRY, qualityAssignmentCall {}.abi_encode())?;
    if raw.len() > (6 + 16 * 11) * 32 {
        return Err(bad())
    }
    let roster = qualityAssignmentCall::abi_decode_returns_validate(&raw).map_err(|_| bad())?;
    if !(4..=16).contains(&roster.seats.len()) ||
        qualityAssignmentCall::abi_encode_returns(&roster) != raw.as_ref()
    {
        return Err(bad())
    }
    let epoch = root.origin.root_epoch;
    let count = roster.seats.len();
    let caught_up = epoch == roster.rootEpoch && root.technical.epoch == roster.shardEpoch;
    let delta = root.technical.epoch.checked_sub(roster.shardEpoch).ok_or_else(bad)?;
    if epoch.checked_sub(roster.rootEpoch).is_none_or(|d| d < delta) || delta > 2 {
        return Err(bad())
    }
    let seats = if delta == 1 {
        let raw = read(VALIDATOR_REGISTRY, openOutputCall {}.abi_encode())?;
        let result_id = openOutputCall::abi_decode_returns_validate(&raw).map_err(|_| bad())?;
        if result_id == B256::ZERO || raw.len() != 32 {
            return Err(bad())
        }
        let raw = read(VALIDATOR_REGISTRY, outputCall { resultId: result_id }.abi_encode())?;
        if raw.len() > 32 * (1 + 18 + 2 + 16 * 10 + 32) {
            return Err(bad())
        }
        let primary = outputCall::abi_decode_returns_validate(&raw).map_err(|_| bad())?;
        if !matches!(primary.state, 2 | 3) ||
            !(4..=16).contains(&primary.members.len()) ||
            outputCall::abi_encode_returns(&primary) != raw.as_ref()
        {
            return Err(bad())
        }
        primary.members
    } else {
        roster
            .seats
            .into_iter()
            .map(|s| PublishedSeat {
                id: s.id,
                generation: s.generation,
                weight: s.weight,
                rawWeight: s.rawWeight,
                rn: s.rn,
                rk: s.rk,
                en: s.en,
                ek: s.ek,
                payee: s.payee,
                exposure: s.exposure,
            })
            .collect()
    };
    let raw = read(SEAL_REGISTRY, sealEpochCall { epoch }.abi_encode())?;
    let installed = sealEpochCall::abi_decode_returns_validate(&raw).map_err(|_| bad())?;
    if !installed.present ||
        installed.memberCount != seats.len() as u64 ||
        sealEpochCall::abi_encode_returns(&installed) != raw.as_ref()
    {
        return Err(bad())
    }
    // B1 uses peer order, whereas the election uses staking ID order.
    let mut keys = std::collections::BTreeMap::new();
    for index in 0..seats.len() {
        let raw =
            read(SEAL_REGISTRY, sealMemberCall { epoch, index: U256::from(index) }.abi_encode())?;
        let m = sealMemberCall::abi_decode_returns_validate(&raw).map_err(|_| bad())?;
        if m.key.len() != 33 ||
            sealMemberCall::abi_encode_returns(&m) != raw.as_ref() ||
            keys.insert(m.key, m.weight).is_some()
        {
            return Err(bad())
        }
    }
    let mut bindings = Vec::with_capacity(seats.len());
    for seat in &seats {
        let binding_ref = keccak256((seat.rn, seat.rk, seat.en, seat.ek, seat.payee).abi_encode());
        let raw = read(VALIDATOR_REGISTRY, bindingCall { bindingRef: binding_ref }.abi_encode())?;
        if raw.len() > 32 * 28 {
            return Err(bad())
        }
        let b = bindingCall::abi_decode_returns_validate(&raw).map_err(|_| bad())?;
        if bindingCall::abi_encode_returns(&b) != raw.as_ref() ||
            (b.rn, b.rk, b.en, b.ek, b.payee) != (seat.rn, seat.rk, seat.en, seat.ek, seat.payee)
        {
            return Err(bad())
        }
        if keys.remove(&b.rootKey) != Some(seat.weight) {
            return Err(bad())
        }
        bindings.push(b);
    }
    let mut roots = Vec::new();
    let mut shards = Vec::new();
    for (s, b) in seats.iter().zip(&bindings) {
        roots.push(Member {
            id: s.id,
            weight: s.weight,
            node: &b.rootNode,
            key: b.rootKey.as_ref().try_into().map_err(|_| bad())?,
            node_word: s.rn,
            key_hash: s.rk,
        });
        shards.push(Member {
            id: s.id,
            weight: s.weight,
            node: &b.evmNode,
            key: b.evmKey.as_ref().try_into().map_err(|_| bad())?,
            node_word: s.en,
            key_hash: s.ek,
        });
    }
    let assignment = Assignment::from_projections(&roots, &shards).map_err(|_| bad())?;
    if (delta != 1 && assignment.digest() != roster.digest) ||
        seats.iter().map(|s| s.weight).sum::<u64>() != installed.totalWeight
    {
        return Err(bad())
    }
    // The disabled and PoA paths may report a zero gate profile. The
    // policy always carries the active generation profile.
    let raw = read(VALIDATOR_REGISTRY, qualityPolicyCall {}.abi_encode())?;
    let policy = qualityPolicyCall::abi_decode_returns_validate(&raw).map_err(|_| bad())?;
    if !matches!(policy.profile, 1 | 2) ||
        qualityPolicyCall::abi_encode_returns(&policy) != raw.as_ref()
    {
        return Err(bad())
    }
    Ok(LiveAssignment {
        installed: assignment,
        profile: policy.profile,
        acknowledged: roster.digest,
        count,
        caught_up,
    })
}
