//! Serde persistence format for Pure-PQC v3 [`Party`] (zero legacy shims).

use std::fmt;

use ratchetx2::Ratchet;
use serde::{
    Deserialize, Deserializer, Serialize, Serializer,
    de::{self, SeqAccess},
    ser::SerializeStruct,
};

use super::{AssociatedData, EvictedSet, MAX_ASSOCIATED_DATA_LEN, Party, SkippedKeys};

/// Wire version tag for Pure-PQC v3 `Party` Serde persistence.
const VERSION: u8 = 3;

const FIELDS: &[&str] = &[
    "version",
    "ratchet",
    "skipped_message_keys",
    "associated_data",
    "current_chain_evicted",
];

fn deserialize_bounded_bytes<'de, D: Deserializer<'de>, const MAX: usize>(
    deserializer: D,
) -> core::result::Result<Vec<u8>, D::Error> {
    struct BoundedBytesVisitor<const MAX: usize>;

    impl<'de, const MAX: usize> de::Visitor<'de> for BoundedBytesVisitor<MAX> {
        type Value = Vec<u8>;

        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            write!(f, "at most {MAX} bytes")
        }

        fn visit_bytes<E: de::Error>(self, v: &[u8]) -> core::result::Result<Vec<u8>, E> {
            if v.len() > MAX {
                return Err(E::invalid_length(v.len(), &self));
            }
            Ok(v.to_vec())
        }

        fn visit_byte_buf<E: de::Error>(self, v: Vec<u8>) -> core::result::Result<Vec<u8>, E> {
            if v.len() > MAX {
                return Err(E::invalid_length(v.len(), &self));
            }
            Ok(v)
        }

        fn visit_seq<A: SeqAccess<'de>>(
            self,
            mut seq: A,
        ) -> core::result::Result<Vec<u8>, A::Error> {
            if let Some(hint) = seq.size_hint()
                && hint > MAX
            {
                return Err(de::Error::invalid_length(hint, &self));
            }
            let cap = seq.size_hint().unwrap_or(0).min(MAX);
            let mut out = Vec::with_capacity(cap);
            while let Some(byte) = seq.next_element::<u8>()? {
                if out.len() >= MAX {
                    return Err(de::Error::invalid_length(MAX + 1, &self));
                }
                out.push(byte);
            }
            Ok(out)
        }
    }

    if deserializer.is_human_readable() {
        deserializer.deserialize_seq(BoundedBytesVisitor::<MAX>)
    } else {
        deserializer.deserialize_bytes(BoundedBytesVisitor::<MAX>)
    }
}

struct BytesRef<'a>(&'a [u8]);

impl Serialize for BytesRef<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> core::result::Result<S::Ok, S::Error> {
        serializer.serialize_bytes(self.0)
    }
}

impl Serialize for Party {
    fn serialize<S: Serializer>(&self, serializer: S) -> core::result::Result<S::Ok, S::Error> {
        let mut state = serializer.serialize_struct("Party", FIELDS.len())?;
        state.serialize_field("version", &VERSION)?;
        state.serialize_field("ratchet", &self.ratchet)?;
        state.serialize_field("skipped_message_keys", &self.skipped_message_keys)?;
        state.serialize_field("associated_data", &BytesRef(&self.associated_data))?;
        state.serialize_field("current_chain_evicted", &self.current_chain_evicted)?;
        state.end()
    }
}

#[derive(Deserialize)]
#[serde(rename = "Party", deny_unknown_fields)]
struct PartyWire {
    version: u8,
    ratchet: Ratchet,
    skipped_message_keys: SkippedKeys,
    #[serde(deserialize_with = "deserialize_ad")]
    associated_data: AssociatedData,
    current_chain_evicted: EvictedSet,
}

fn deserialize_ad<'de, D: Deserializer<'de>>(d: D) -> Result<AssociatedData, D::Error> {
    deserialize_bounded_bytes::<D, MAX_ASSOCIATED_DATA_LEN>(d).map(AssociatedData)
}

impl<'de> Deserialize<'de> for Party {
    fn deserialize<D: Deserializer<'de>>(d: D) -> core::result::Result<Self, D::Error> {
        let raw = PartyWire::deserialize(d)?;
        if raw.version != VERSION {
            return Err(de::Error::custom("unsupported party wire version"));
        }
        let party = Self {
            ratchet: raw.ratchet,
            skipped_message_keys: raw.skipped_message_keys,
            associated_data: raw.associated_data,
            current_chain_evicted: raw.current_chain_evicted,
        };
        party.validate().map_err(de::Error::custom)?;
        Ok(party)
    }
}
