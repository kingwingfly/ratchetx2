//! Optional format-agnostic (`postcard` + `serde_json`), bounded-allocation `serde` adapters
//! for fixed 64-byte arrays and bounded OPK batch vectors.

use core::fmt;

use serde::{
    Deserialize, Deserializer, Serialize, Serializer,
    de::{self, SeqAccess, Visitor},
};

use crate::{MAX_OPK_BATCH_SIZE, OpkBatchResignV3, OpkLeafInputV3};

/// Upper bound on batch re-signatures accepted during `serde` deserialization of a single
/// `PublishV3Record` to prevent unbounded pre-allocation on untrusted inputs.
pub(crate) const MAX_BATCH_RESIGNATURES_WIRE: usize = crate::rules::MAX_LIVE_BATCHES;

fn deserialize_array_exact<'de, D: Deserializer<'de>, const N: usize>(
    deserializer: D,
) -> Result<[u8; N], D::Error> {
    struct ExactBytesVisitor<const N: usize>;

    impl<'de, const N: usize> Visitor<'de> for ExactBytesVisitor<N> {
        type Value = [u8; N];

        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            write!(f, "a byte sequence of exact length {N}")
        }

        fn visit_bytes<E: de::Error>(self, v: &[u8]) -> Result<Self::Value, E> {
            v.try_into().map_err(|_| E::invalid_length(v.len(), &self))
        }

        fn visit_byte_buf<E: de::Error>(self, v: Vec<u8>) -> Result<Self::Value, E> {
            let len = v.len();
            v.try_into().map_err(|_| E::invalid_length(len, &self))
        }

        fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
            let mut out = [0u8; N];
            let mut count = 0usize;
            while let Some(byte) = seq.next_element::<u8>()? {
                if count >= N {
                    return Err(de::Error::invalid_length(count + 1, &self));
                }
                out[count] = byte;
                count += 1;
            }
            if count != N {
                return Err(de::Error::invalid_length(count, &self));
            }
            Ok(out)
        }
    }

    deserializer.deserialize_bytes(ExactBytesVisitor::<N>)
}

/// Serde adapter for `[u8; 64]` supporting both binary (`postcard`) and text (`serde_json`).
pub(crate) mod bytes_64 {
    use super::*;

    pub fn serialize<S: Serializer>(value: &[u8; 64], serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_bytes(value.as_slice())
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<[u8; 64], D::Error> {
        deserialize_array_exact::<D, 64>(deserializer)
    }
}

/// Serde adapter for `Option<[u8; 64]>` supporting both binary (`postcard`) and text
/// (`serde_json`).
pub(crate) mod opt_bytes_64 {
    use super::*;

    #[derive(Serialize, Deserialize)]
    #[serde(transparent)]
    struct Bytes64Wire(#[serde(with = "bytes_64")] [u8; 64]);

    pub fn serialize<S: Serializer>(
        value: &Option<[u8; 64]>,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        value.map(Bytes64Wire).serialize(serializer)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Option<[u8; 64]>, D::Error> {
        Option::<Bytes64Wire>::deserialize(deserializer).map(|opt| opt.map(|w| w.0))
    }
}

/// Serde adapter for `Vec<OpkLeafInputV3>` bounded strictly to `MAX_OPK_BATCH_SIZE` (`64`).
pub(crate) mod bounded_opk_leaves {
    use super::*;

    pub fn serialize<S: Serializer>(
        value: &[OpkLeafInputV3],
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        value.serialize(serializer)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Vec<OpkLeafInputV3>, D::Error> {
        struct BoundedLeavesVisitor;

        impl<'de> Visitor<'de> for BoundedLeavesVisitor {
            type Value = Vec<OpkLeafInputV3>;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(f, "at most {MAX_OPK_BATCH_SIZE} OPK leaves")
            }

            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
                let cap = seq.size_hint().unwrap_or(0).min(MAX_OPK_BATCH_SIZE);
                let mut out = Vec::with_capacity(cap);
                while let Some(leaf) = seq.next_element::<OpkLeafInputV3>()? {
                    if out.len() >= MAX_OPK_BATCH_SIZE {
                        return Err(de::Error::invalid_length(out.len() + 1, &self));
                    }
                    out.push(leaf);
                }
                Ok(out)
            }
        }

        deserializer.deserialize_seq(BoundedLeavesVisitor)
    }
}

/// Serde adapter for `Vec<OpkBatchResignV3>` bounded to [`MAX_BATCH_RESIGNATURES_WIRE`].
pub(crate) mod bounded_batch_resigns {
    use super::*;

    pub fn serialize<S: Serializer>(
        value: &[OpkBatchResignV3],
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        value.serialize(serializer)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Vec<OpkBatchResignV3>, D::Error> {
        struct BoundedResignsVisitor;

        impl<'de> Visitor<'de> for BoundedResignsVisitor {
            type Value = Vec<OpkBatchResignV3>;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(
                    f,
                    "at most {MAX_BATCH_RESIGNATURES_WIRE} OPK batch re-signatures"
                )
            }

            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
                let cap = seq
                    .size_hint()
                    .unwrap_or(0)
                    .min(MAX_BATCH_RESIGNATURES_WIRE);
                let mut out = Vec::with_capacity(cap);
                while let Some(item) = seq.next_element::<OpkBatchResignV3>()? {
                    if out.len() >= MAX_BATCH_RESIGNATURES_WIRE {
                        return Err(de::Error::invalid_length(out.len() + 1, &self));
                    }
                    out.push(item);
                }
                Ok(out)
            }
        }

        deserializer.deserialize_seq(BoundedResignsVisitor)
    }
}
