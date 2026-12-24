//! Governed native statistical records. Decoding alone confers no authority.

use super::{Error, QualityRow, Reason};
use crate::{
    array, bytes, sha256, uint,
    wire::{CanonicalCborError, Decoder},
};
use alloy_primitives::{keccak256, B256};
use std::collections::BTreeSet;

const MEMBERS: std::ops::RangeInclusive<usize> = 4..=16;
const RECORD: std::ops::RangeInclusive<usize> = 152..=425;
const HEADER: usize = 70;
const ROW: usize = 18;
/// Shortest pair, for four members.
pub const MIN_PAIR: usize = 306;
/// Longest pair, for sixteen members and counters of eight bytes.
pub const MAX_PAIR: usize = 852;

/// The exact two records, with the original framing retained for publication or replay.
#[derive(Debug)]
pub struct Pair<'a> {
    pub(super) raw: &'a [u8],
    previous_end: usize,
    #[cfg(test)]
    pub(super) previous: Record,
    pub(super) current: Record,
}

impl<'a> Pair<'a> {
    /// Check both slice lengths before either decoder can allocate rows.
    pub fn decode(raw: &'a [u8]) -> Result<Self, Error> {
        if !(MIN_PAIR..=MAX_PAIR).contains(&raw.len()) {
            return Err(Error::Frame(Reason::Length))
        }
        let len = usize::from(read16(raw, 0));
        let previous_end = 2 + len;
        if !RECORD.contains(&len) || !RECORD.contains(&raw.len().saturating_sub(previous_end)) {
            return Err(Error::Frame(Reason::Length))
        }
        let previous = Record::decode(&raw[2..previous_end]).map_err(Error::Record)?;
        let current = Record::decode(&raw[previous_end..]).map_err(Error::Record)?;
        #[cfg(not(test))]
        drop(previous);
        Ok(Self {
            raw,
            previous_end,
            #[cfg(test)]
            previous,
            current,
        })
    }

    /// The length prefix belongs only to the transport.
    pub fn stat_hash(&self) -> B256 {
        sha256(&self.raw[2..])
    }

    /// The exact historical record preserved on rotation.
    pub fn previous_bytes(&self) -> &'a [u8] {
        &self.raw[2..self.previous_end]
    }

    /// The exact record for the authorized shard epoch.
    pub fn current_bytes(&self) -> &'a [u8] {
        &self.raw[self.previous_end..]
    }
}

/// One authenticated role projection, including the registry binding preimages.
#[derive(Debug, Clone)]
pub struct Member<'a> {
    /// Unsigned staking identity.
    pub id: u64,
    /// Installed effective votes.
    pub weight: u64,
    /// Exact peer identifier, without normalization.
    pub node: &'a str,
    /// Registered compressed public key.
    pub key: &'a [u8; 33],
    /// Registry commitment to the node identifier.
    pub node_word: B256,
    /// Registry commitment to the key.
    pub key_hash: B256,
}

/// Immutable common assignment reconstructed from installed bindings.
#[derive(Debug, Clone)]
pub struct Assignment {
    digest: B256,
    weights: Vec<u64>,
    total: u64,
}

impl Assignment {
    /// Both authenticated projections must be in strictly increasing staking ID order.
    /// Key registration and ownership are prerequisites of the binding store.
    pub fn from_projections(root: &[Member<'_>], evm: &[Member<'_>]) -> Result<Self, Error> {
        if !MEMBERS.contains(&root.len()) || root.len() != evm.len() {
            return Err(Error::Context(Reason::Bounds))
        }
        let mut encoded = Vec::new();
        array(&mut encoded, root.len() as u64);
        let mut weights = Vec::with_capacity(root.len());
        let mut total = 0;
        let mut last_id = 0;
        let mut nodes = BTreeSet::new();
        let mut keys = BTreeSet::new();
        for (r, e) in root.iter().zip(evm) {
            if r.id != e.id || r.weight != e.weight {
                return Err(Error::Context(Reason::Mismatch))
            }
            if r.id <= last_id || r.weight == 0 || r.weight > 65_536 - total {
                return Err(Error::Context(Reason::Bounds))
            }
            last_id = r.id;
            total += r.weight;
            weights.push(r.weight);
            array(&mut encoded, 6);
            let mut id = [0; 32];
            id[24..].copy_from_slice(&r.id.to_be_bytes());
            bytes(&mut encoded, &id);
            for member in [r, e] {
                if !(1..=128).contains(&member.node.len()) ||
                    secp256k1::PublicKey::from_slice(member.key).is_err() ||
                    !nodes.insert(member.node) ||
                    !keys.insert(member.key)
                {
                    return Err(Error::Context(Reason::Bounds))
                }
                if keccak256(member.node.as_bytes()) != member.node_word ||
                    keccak256(member.key) != member.key_hash
                {
                    return Err(Error::Context(Reason::Mismatch))
                }
                bytes(&mut encoded, member.node.as_bytes());
                bytes(&mut encoded, member.key);
            }
            uint(&mut encoded, r.weight);
        }
        Ok(Self { digest: sha256(&encoded), weights, total })
    }

    pub(super) fn majority(&self, members: u16) -> bool {
        let named = self.weights.iter().enumerate().filter(|(i, _)| members & (1 << i) != 0);
        2 * named.map(|(_, weight)| weight).sum::<u64>() > self.total
    }

    /// SHA-256 of the native member array, independent of epochs and registry assignment ID.
    pub const fn digest(&self) -> B256 {
        self.digest
    }
}

#[derive(Debug)]
pub(super) struct Record {
    #[cfg(test)]
    pub counters: [u64; 7],
    pub profile: u8,
    pub root_epoch: u64,
    pub shard_epoch: u64,
    pub observation_round: u64,
    pub digest: B256,
    pub samples: u16,
    pub collector_weight: u64,
    /// Bit i is row i. See [`Self::bind_counted`].
    pub counted: u16,
    pub rows: Vec<QualityRow>,
}

impl Record {
    fn decode(raw: &[u8]) -> Result<Self, Reason> {
        let mut reader = Decoder::new(raw);
        if reader.read_array()? != 8 {
            return Err(Reason::Canonical)
        }
        let mut counters = [0; 7];
        for counter in &mut counters {
            *counter = reader.read_uint()?;
        }
        let summary = reader.read_bounded_bytes("quality summary", HEADER + 16 * ROW)?;
        reader.finish()?;
        // The summary is a fixed-width byte string. Each field consumes its entire width.
        let mut canonical = Vec::with_capacity(raw.len());
        array(&mut canonical, 8);
        for value in counters {
            uint(&mut canonical, value);
        }
        bytes(&mut canonical, summary);
        if canonical != raw {
            return Err(Reason::Canonical)
        }
        if summary.len() < HEADER {
            return Err(Reason::Length)
        }
        let n = usize::from(summary[57]);
        if !MEMBERS.contains(&n) || summary.len() != HEADER + n * ROW {
            return Err(Reason::Length)
        }
        let profile = summary[0];
        let (limit, minimum) = limits(profile).ok_or(Reason::Bounds)?;
        let samples = read16(summary, 58);
        let collector_weight = read64(summary, 60);
        let counted = read16(summary, 68);
        if usize::from(samples) > n * usize::from(limit) ||
            (samples < u16::from(minimum) && collector_weight != 0) ||
            u32::from(counted) >> n != 0
        {
            return Err(Reason::Bounds)
        }
        let mut rows = Vec::with_capacity(n);
        for row in summary[HEADER..].as_chunks::<ROW>().0 {
            let item = QualityRow {
                inclusions: read16(row, 0),
                lowerNum: read16(row, 2),
                lowerDen: read16(row, 4),
                upperNum: read16(row, 6),
                upperDen: read16(row, 8),
                rootTurns: row[10],
                rootSuccesses: row[11],
                nextCollectorWeight: u32::from_be_bytes([row[12], row[13], row[14], row[15]]),
                evmTurns: row[16],
                evmSuccesses: row[17],
            };
            if item.inclusions > samples ||
                !reduced(item.lowerNum, item.lowerDen, samples) ||
                !reduced(item.upperNum, item.upperDen, samples) ||
                u32::from(item.lowerNum) * u32::from(item.upperDen) >
                    u32::from(item.upperNum) * u32::from(item.lowerDen) ||
                item.rootSuccesses > item.rootTurns ||
                item.rootTurns > limit ||
                item.evmSuccesses > item.evmTurns ||
                item.evmTurns > limit ||
                (item.nextCollectorWeight == 0) != (item.rootTurns == item.rootSuccesses)
            {
                return Err(Reason::Bounds)
            }
            rows.push(item);
        }
        Ok(Self {
            #[cfg(test)]
            counters,
            profile,
            samples,
            collector_weight,
            counted,
            rows,
            root_epoch: read64(summary, 1),
            shard_epoch: read64(summary, 9),
            observation_round: read64(summary, 17),
            digest: B256::from_slice(&summary[25..57]),
        })
    }

    pub(super) fn bind(&self, assignment: &Assignment) -> Result<(), Error> {
        let total = assignment.total;
        if (self.digest, self.rows.len()) != (assignment.digest, assignment.weights.len()) {
            return Err(Error::Context(Reason::Mismatch))
        }
        if self.collector_weight > total {
            return Err(Error::Context(Reason::Bounds))
        }
        let mut included = 0;
        for (row, weight) in self.rows.iter().zip(&assignment.weights) {
            // Reduced zero and one are unique after structural validation.
            if u64::from(row.nextCollectorWeight) > total ||
                (2 * self.collector_weight <= total &&
                    (row.lowerNum != 0 || row.upperNum != row.upperDen))
            {
                return Err(Error::Context(Reason::Bounds))
            }
            included += u64::from(row.inclusions) * weight;
        }
        if included < u64::from(self.samples) * (2 * total / 3 + 1) {
            return Err(Error::Context(Reason::Bounds))
        }
        self.bind_counted(assignment)
    }

    /// The root names these members when the healthy ones hold no majority, but one small group
    /// of next collectors explains the missed root turns. The rows show that a mask is needed and
    /// that it names measured members with a majority. Only the root's history shows the group.
    fn bind_counted(&self, assignment: &Assignment) -> Result<(), Error> {
        if self.counted == 0 {
            return Ok(())
        }
        let (healthy, serving) = self.service(assignment);
        if assignment.majority(healthy) ||
            self.counted & !serving != 0 ||
            !assignment.majority(self.counted)
        {
            return Err(Error::Context(Reason::Bounds))
        }
        Ok(())
    }

    /// The members healthy on all three duties, and those that pass the vote and EVM tests
    /// without a poor root duty.
    pub(super) fn service(&self, assignment: &Assignment) -> (u16, u16) {
        let Some((limit, minimum)) = limits(self.profile) else { return (0, 0) };
        // Without a full vote window nobody's votes are measured. Without a majority of
        // collectors `bind` has already forced a lower rate of zero.
        if usize::from(self.samples) != self.rows.len() * usize::from(limit) {
            return (0, 0)
        }
        let (mut healthy, mut serving) = (0, 0);
        for (i, row) in self.rows.iter().enumerate() {
            let poor = row.rootTurns - row.rootSuccesses >= minimum &&
                2 * row.rootSuccesses <= row.rootTurns &&
                u64::from(row.nextCollectorWeight) > (assignment.total - 1) / 3;
            if poor ||
                8 * u32::from(row.lowerNum) < 7 * u32::from(row.lowerDen) ||
                !good_duty(row.evmTurns, row.evmSuccesses, minimum)
            {
                continue
            }
            serving |= 1 << i;
            if good_duty(row.rootTurns, row.rootSuccesses, minimum) {
                healthy |= 1 << i;
            }
        }
        (healthy, serving)
    }
}

/// Window length in turns and the smallest number of turns that is enough for a judgement.
const fn limits(profile: u8) -> Option<(u8, u8)> {
    match profile {
        1 => Some((8, 4)),
        2 => Some((64, 32)),
        _ => None,
    }
}

fn good_duty(turns: u8, successes: u8, minimum: u8) -> bool {
    turns >= minimum && 8 * u32::from(successes) >= 7 * u32::from(turns)
}

impl From<CanonicalCborError> for Reason {
    fn from(value: CanonicalCborError) -> Self {
        match value {
            CanonicalCborError::TooLarge { .. } |
            CanonicalCborError::UnexpectedEof |
            CanonicalCborError::LengthOutOfRange => Self::Length,
            _ => Self::Canonical,
        }
    }
}

fn reduced(num: u16, den: u16, samples: u16) -> bool {
    if num > den || den == 0 || den > samples.max(1) {
        return false
    }
    let (mut a, mut b) = (num, den);
    while b != 0 {
        (a, b) = (b, a % b);
    }
    a == 1
}

const fn read16(data: &[u8], at: usize) -> u16 {
    u16::from_be_bytes([data[at], data[at + 1]])
}

fn read64(data: &[u8], at: usize) -> u64 {
    let mut word = [0; 8];
    word.copy_from_slice(&data[at..at + 8]);
    u64::from_be_bytes(word)
}
