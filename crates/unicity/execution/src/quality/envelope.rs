//! Bounded Engine JSON decoding shared by the standalone reader and live admission.

use super::{
    codec::{MAX_PAIR, MIN_PAIR},
    Error, Pair, Reason,
};
use crate::{
    pairing::MAX_PAIR_BINDING_BYTES,
    records::MAX_IMPORT_BYTES,
    update::{MAX_ENTRY_BYTES, MAX_MEASURED_B},
    wire::{decode_root_input, Decoder, MAX_EPOCH_TRANSITION_BYTES, MAX_ROOT_INPUT_BYTES},
    RootInputV2,
};
use alloy_primitives::{hex, Bytes};
use serde::{
    de::{self, value::MapAccessDeserializer, MapAccess, SeqAccess, Visitor},
    Deserialize, Deserializer, Serialize,
};
use std::{fmt, marker::PhantomData};

/// Mandatory build availability. Equality includes every byte, including the pair, for job reuse.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct SealBuildInput(#[serde(deserialize_with = "object")] Build);

/// Received or replayed sealed input. The original presence decision survives serialization.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct SealCompanion(#[serde(deserialize_with = "object")] Companion);

/// Local build response. Only the Go verifier can attach the two witnesses before dissemination.
/// This type deliberately cannot be deserialized as a received companion.
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct BuildReply {
    root_input: Root,
    b1_update: Update,
    records: Records,
    pair_binding: Binding,
    witnesses: [Bytes; 0],
    provenance: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    quality_proof: Option<Proof>,
}

type Root = Hex<1, MAX_ROOT_INPUT_BYTES>;
type Update = Hex<1, { 4096 + MAX_ENTRY_BYTES * MAX_MEASURED_B as usize }>;
type Records = Hex<1, MAX_IMPORT_BYTES>;
type Binding = Hex<1, MAX_PAIR_BINDING_BYTES>;
type Proof = Hex<MIN_PAIR, MAX_PAIR>;
type Transition = Hex<1, MAX_EPOCH_TRANSITION_BYTES>;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Build {
    root_input: Root,
    #[serde(deserialize_with = "transitions")]
    transitions: Vec<Transition>,
    b1_update: Update,
    records: Records,
    pair_binding: Binding,
    quality_pair: Proof,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Companion {
    root_input: Root,
    b1_update: Update,
    records: Records,
    pair_binding: Binding,
    // UC is within the native 1 MiB response body. The canonical TR is at most 217 bytes.
    witnesses: (Hex<1, 1048576>, Hex<1, 217>),
    provenance: String,
    #[serde(default, deserialize_with = "present", skip_serializing_if = "Option::is_none")]
    quality_proof: Option<Proof>,
}

impl SealBuildInput {
    pub(super) fn input(&self) -> Input<'_> {
        let b = &self.0;
        Input {
            root: &b.root_input.0,
            update: &b.b1_update.0,
            records: &b.records.0,
            binding: &b.pair_binding.0,
            pair: Some(&b.quality_pair.0),
            route: Route::Build(&b.transitions),
        }
    }

    pub(super) fn reply(self, required: bool) -> BuildReply {
        let b = self.0;
        BuildReply {
            root_input: b.root_input,
            b1_update: b.b1_update,
            records: b.records,
            pair_binding: b.pair_binding,
            witnesses: [],
            provenance: "build",
            quality_proof: required.then_some(b.quality_pair),
        }
    }
}

impl SealCompanion {
    pub(super) fn input(&self) -> Input<'_> {
        let c = &self.0;
        let (uc, tr) = &c.witnesses;
        Input {
            root: &c.root_input.0,
            update: &c.b1_update.0,
            records: &c.records.0,
            binding: &c.pair_binding.0,
            pair: c.quality_proof.as_ref().map(|p| p.0.as_ref()),
            route: Route::Sealed { uc: &uc.0, tr: &tr.0 },
        }
    }
}

pub(super) struct Input<'a> {
    pub root: &'a [u8],
    pub update: &'a [u8],
    pub records: &'a [u8],
    pub binding: &'a [u8],
    pub pair: Option<&'a [u8]>,
    pub route: Route<'a>,
}

pub(super) enum Route<'a> {
    Build(&'a [Transition]),
    Sealed { uc: &'a [u8], tr: &'a [u8] },
}

impl<'a> Input<'a> {
    pub(super) fn decode(&self) -> Result<(RootInputV2, Option<Pair<'a>>), Error> {
        // Defer origin_class (which checks trHash) until after the statHash comparison.
        let mut reader = Decoder::new(self.root);
        let root = decode_root_input(&mut reader).map_err(|e| Error::Frame(e.into()))?;
        reader.finish().map_err(|e| Error::Frame(e.into()))?;
        if let Route::Build(transitions) = self.route &&
            (transitions.len() != root.transitions.len() ||
                transitions.iter().zip(&root.transitions).any(|(a, b)| a.0.as_ref() != b))
        {
            return Err(Error::Frame(Reason::Mismatch))
        }
        let pair = self.pair.map(Pair::decode).transpose()?;
        Ok((root, pair))
    }
}

// The live endpoint also carries legacy profiles, and a local build reply has
// no witnesses yet. Route-specific presence and authentication follow decoding.
impl<'de> Deserialize<'de> for crate::wire::SealBuildInput {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(rename_all = "camelCase", deny_unknown_fields)]
        struct Fields {
            root_input: Root,
            #[serde(deserialize_with = "transitions")]
            transitions: Vec<Transition>,
            b1_update: Update,
            records: Records,
            pair_binding: Binding,
            #[serde(default, deserialize_with = "present")]
            quality_pair: Option<Proof>,
        }
        let b: Fields = object(d)?;
        Ok(Self {
            root_input: b.root_input.0,
            transitions: b.transitions.into_iter().map(|t| t.0).collect(),
            b1_update: b.b1_update.0,
            records: b.records.0,
            pair_binding: b.pair_binding.0,
            quality_pair: b.quality_pair.map(|p| p.0),
        })
    }
}

impl<'de> Deserialize<'de> for crate::wire::SealCompanion {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(rename_all = "camelCase", deny_unknown_fields)]
        struct Fields {
            root_input: Root,
            b1_update: Update,
            records: Records,
            pair_binding: Binding,
            witnesses: Vec<Hex<0, 1048576>>,
            provenance: String,
            #[serde(default, deserialize_with = "present")]
            quality_proof: Option<Proof>,
        }
        let c: Fields = object(d)?;
        Ok(Self {
            root_input: c.root_input.0,
            b1_update: c.b1_update.0,
            records: c.records.0,
            pair_binding: c.pair_binding.0,
            witnesses: c.witnesses.into_iter().map(|w| w.0).collect(),
            provenance: c.provenance,
            quality_proof: c.quality_proof.map(|p| p.0),
        })
    }
}

/// Decode a present checkpoint proof using the exact same bounds as the Engine route.
pub fn quality_bytes<'de, D: Deserializer<'de>>(d: D) -> Result<Option<Bytes>, D::Error> {
    Proof::deserialize(d).map(|p| Some(p.0))
}

// Default applies only to omission. Explicit null must reach the strict hex decoder.
fn present<'de, D: Deserializer<'de>>(d: D) -> Result<Option<Proof>, D::Error> {
    Proof::deserialize(d).map(Some)
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(transparent)]
pub(super) struct Hex<const MIN: usize, const MAX: usize>(Bytes);

impl<'de, const MIN: usize, const MAX: usize> Deserialize<'de> for Hex<MIN, MAX> {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct Bounded<const MIN: usize, const MAX: usize>;
        impl<const MIN: usize, const MAX: usize> Visitor<'_> for Bounded<MIN, MAX> {
            type Value = Hex<MIN, MAX>;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(f, "0x hex string containing {MIN}..={MAX} bytes")
            }
            fn visit_str<E: de::Error>(self, s: &str) -> Result<Self::Value, E> {
                let digits = s.strip_prefix("0x").ok_or_else(|| E::custom("missing 0x"))?;
                if !digits.len().is_multiple_of(2) || !(MIN..=MAX).contains(&(digits.len() / 2)) {
                    return Err(E::custom("invalid byte length"))
                }
                // A fixed output length also rejects a second prefix.
                let mut out = vec![0; digits.len() / 2];
                hex::decode_to_slice(digits, &mut out).map_err(E::custom)?;
                Ok(Hex(out.into()))
            }
        }
        d.deserialize_str(Bounded::<MIN, MAX>)
    }
}

// Serde also accepts positional arrays for structs. Engine envelopes are objects only.
fn object<'de, D: Deserializer<'de>, T: Deserialize<'de>>(d: D) -> Result<T, D::Error> {
    struct Object<T>(PhantomData<T>);
    impl<'de, T: Deserialize<'de>> Visitor<'de> for Object<T> {
        type Value = T;
        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("an Engine object")
        }
        fn visit_map<A: MapAccess<'de>>(self, map: A) -> Result<T, A::Error> {
            T::deserialize(MapAccessDeserializer::new(map))
        }
    }
    d.deserialize_map(Object(PhantomData))
}

fn transitions<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<Transition>, D::Error> {
    struct Transitions;
    impl<'de> Visitor<'de> for Transitions {
        type Value = Vec<Transition>;
        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("zero or one transition")
        }
        fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
            let first = seq.next_element::<Transition>()?;
            if first.is_some() && seq.next_element::<de::IgnoredAny>()?.is_some() {
                return Err(de::Error::custom("too many transitions"))
            }
            Ok(first.into_iter().collect())
        }
    }
    d.deserialize_seq(Transitions)
}
