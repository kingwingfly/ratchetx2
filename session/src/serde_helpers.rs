//! Format-agnostic bounded `serde` helpers for fixed-length byte arrays, secret keys, and
//! bounded collections across binary (`postcard`) and text (`serde_json`) formats.

use core::fmt;
use core::marker::PhantomData;

use pq_identity::{OP_SECRET_KEY_SEED_LENGTH, OpSecretKey};
use serde::{
    Deserialize, Deserializer, Serialize, Serializer,
    de::{self, SeqAccess, Visitor},
};
use zeroize::Zeroizing;

pub(crate) fn serialize_fixed_bytes<S: Serializer>(
    bytes: &[u8],
    serializer: S,
) -> Result<S::Ok, S::Error> {
    serializer.serialize_bytes(bytes)
}

/// Deserialization seed that immediately rejects the `(MAX + 1)`th element without parsing or
/// allocating its inner structure.
struct RejectExcess<const MAX: usize>;

impl<'de, const MAX: usize> de::DeserializeSeed<'de> for RejectExcess<MAX> {
    type Value = ();

    fn deserialize<D: Deserializer<'de>>(self, _deserializer: D) -> Result<Self::Value, D::Error> {
        Err(de::Error::custom(format!(
            "sequence exceeds maximum length {MAX}"
        )))
    }
}

pub(crate) fn deserialize_array_exact<'de, D: Deserializer<'de>, const N: usize>(
    deserializer: D,
) -> Result<[u8; N], D::Error> {
    struct ExactArrayVisitor<const N: usize>;

    impl<'de, const N: usize> Visitor<'de> for ExactArrayVisitor<N> {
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
            for (idx, slot) in out.iter_mut().enumerate() {
                let Some(byte) = seq.next_element::<u8>()? else {
                    return Err(de::Error::invalid_length(idx, &self));
                };
                *slot = byte;
            }
            if seq.next_element::<de::IgnoredAny>()?.is_some() {
                return Err(de::Error::invalid_length(N + 1, &self));
            }
            Ok(out)
        }
    }

    deserializer.deserialize_bytes(ExactArrayVisitor::<N>)
}

pub(crate) mod bytes_32 {
    use super::*;

    pub(crate) fn serialize<S: Serializer>(
        bytes: &[u8; 32],
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        serialize_fixed_bytes(bytes, serializer)
    }

    pub(crate) fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<[u8; 32], D::Error> {
        deserialize_array_exact::<D, 32>(deserializer)
    }
}

pub(crate) mod bytes_64 {
    use super::*;

    pub(crate) fn serialize<S: Serializer>(
        bytes: &[u8; 64],
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        serialize_fixed_bytes(bytes, serializer)
    }

    pub(crate) fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<[u8; 64], D::Error> {
        deserialize_array_exact::<D, 64>(deserializer)
    }
}

pub(crate) mod opt_bytes_64 {
    use super::*;

    #[derive(Serialize, Deserialize)]
    struct Wrap(#[serde(with = "bytes_64")] [u8; 64]);

    pub(crate) fn serialize<S: Serializer>(
        value: &Option<[u8; 64]>,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        value.map(Wrap).serialize(serializer)
    }

    pub(crate) fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Option<[u8; 64]>, D::Error> {
        Ok(Option::<Wrap>::deserialize(deserializer)?.map(|w| w.0))
    }
}

pub(crate) mod zeroizing_32 {
    use super::*;

    pub(crate) fn serialize<S: Serializer>(
        value: &Zeroizing<[u8; 32]>,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        serialize_fixed_bytes(value.as_slice(), serializer)
    }

    pub(crate) fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Zeroizing<[u8; 32]>, D::Error> {
        Ok(Zeroizing::new(deserialize_array_exact::<D, 32>(
            deserializer,
        )?))
    }
}

pub(crate) mod op_secret_key {
    use super::*;

    pub(crate) fn serialize<S: Serializer>(
        key: &OpSecretKey,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        let seed = key.to_seed();
        serialize_fixed_bytes(seed.as_slice(), serializer)
    }

    pub(crate) fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<OpSecretKey, D::Error> {
        let seed = Zeroizing::new(deserialize_array_exact::<D, OP_SECRET_KEY_SEED_LENGTH>(
            deserializer,
        )?);
        Ok(OpSecretKey::from_seed(&seed))
    }
}

#[derive(Serialize, Deserialize)]
pub(crate) struct Bytes64Wrap(#[serde(with = "bytes_64")] pub(crate) [u8; 64]);

pub(crate) fn deserialize_bounded_vec_bytes_64<'de, D: Deserializer<'de>, const MAX: usize>(
    deserializer: D,
) -> Result<Vec<[u8; 64]>, D::Error> {
    let wrapped: Vec<Bytes64Wrap> = deserialize_bounded_vec::<D, Bytes64Wrap, MAX>(deserializer)?;
    Ok(wrapped.into_iter().map(|w| w.0).collect())
}

pub(crate) fn deserialize_bounded_bytes<'de, D: Deserializer<'de>, const MAX: usize>(
    deserializer: D,
) -> Result<Vec<u8>, D::Error> {
    struct BoundedBytesVisitor<const MAX: usize>;

    impl<'de, const MAX: usize> Visitor<'de> for BoundedBytesVisitor<MAX> {
        type Value = Vec<u8>;

        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            write!(f, "at most {MAX} bytes")
        }

        fn visit_bytes<E: de::Error>(self, v: &[u8]) -> Result<Self::Value, E> {
            if v.len() > MAX {
                return Err(E::invalid_length(v.len(), &self));
            }
            Ok(v.to_vec())
        }

        fn visit_byte_buf<E: de::Error>(self, v: Vec<u8>) -> Result<Self::Value, E> {
            if v.len() > MAX {
                return Err(E::invalid_length(v.len(), &self));
            }
            Ok(v)
        }

        fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
            if let Some(hint) = seq.size_hint()
                && hint > MAX
            {
                return Err(de::Error::invalid_length(hint, &self));
            }
            let cap = seq.size_hint().unwrap_or(0).min(MAX);
            let mut out = Vec::with_capacity(cap);
            while out.len() < MAX {
                let Some(b) = seq.next_element::<u8>()? else {
                    return Ok(out);
                };
                out.push(b);
            }
            if seq.next_element_seed(RejectExcess::<MAX>)?.is_some() {
                return Err(de::Error::invalid_length(MAX + 1, &self));
            }
            Ok(out)
        }
    }

    deserializer.deserialize_bytes(BoundedBytesVisitor::<MAX>)
}

/// Serde adapter storing bounded immutable `bytes::Bytes` with the exact wire representation of
/// `Vec<u8>` (sequence of `u8` in JSON and postcard) and zeroizing backing allocation on drop.
pub(crate) mod bounded_zeroizing_bytes {
    use bytes::Bytes;
    use serde::ser::SerializeSeq as _;

    use super::*;

    pub(crate) fn serialize<S: Serializer>(
        bytes: &Bytes,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        let mut seq = serializer.serialize_seq(Some(bytes.len()))?;
        for &b in bytes.as_ref() {
            seq.serialize_element(&b)?;
        }
        seq.end()
    }

    pub(crate) fn deserialize<'de, D: Deserializer<'de>, const MAX: usize>(
        deserializer: D,
    ) -> Result<Bytes, D::Error> {
        let raw = deserialize_bounded_bytes::<D, MAX>(deserializer)?;
        Ok(if raw.is_empty() {
            Bytes::new()
        } else {
            protocol::zeroizing_bytes(raw)
        })
    }
}

pub(crate) fn deserialize_bounded_vec<'de, D, T, const MAX: usize>(
    deserializer: D,
) -> Result<Vec<T>, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de>,
{
    struct BoundedVecVisitor<T, const MAX: usize>(PhantomData<T>);

    impl<'de, T, const MAX: usize> Visitor<'de> for BoundedVecVisitor<T, MAX>
    where
        T: Deserialize<'de>,
    {
        type Value = Vec<T>;

        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            write!(f, "a sequence of at most {MAX} items")
        }

        fn visit_seq<A>(self, mut seq: A) -> Result<Self::Value, A::Error>
        where
            A: SeqAccess<'de>,
        {
            if let Some(hint) = seq.size_hint()
                && hint > MAX
            {
                return Err(de::Error::custom(format!(
                    "sequence exceeds maximum length {MAX}"
                )));
            }
            let mut out = Vec::with_capacity(seq.size_hint().unwrap_or(0).min(MAX));
            while out.len() < MAX {
                let Some(item) = seq.next_element()? else {
                    return Ok(out);
                };
                out.push(item);
            }
            // Probe for a (MAX + 1)th element without invoking `T::deserialize`.
            if seq.next_element_seed(RejectExcess::<MAX>)?.is_some() {
                return Err(de::Error::custom(format!(
                    "sequence exceeds maximum length {MAX}"
                )));
            }
            Ok(out)
        }
    }

    deserializer.deserialize_seq(BoundedVecVisitor::<T, MAX>(PhantomData))
}

#[cfg(test)]
mod tests {
    use core::sync::atomic::{AtomicUsize, Ordering};

    use super::*;

    #[test]
    fn bounded_vec_rejects_excess_without_deserializing_max_plus_one_item() {
        static CALLS: AtomicUsize = AtomicUsize::new(0);

        struct CountingItem;

        impl<'de> Deserialize<'de> for CountingItem {
            fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
                CALLS.fetch_add(1, Ordering::SeqCst);
                let _ = de::IgnoredAny::deserialize(deserializer)?;
                Ok(Self)
            }
        }

        #[derive(Deserialize)]
        struct Wrapper {
            #[serde(deserialize_with = "deserialize_bounded_vec::<_, CountingItem, 2>")]
            items: Vec<CountingItem>,
        }

        CALLS.store(0, Ordering::SeqCst);
        let ok: Wrapper = serde_json::from_str(r#"{"items":[1,2]}"#).unwrap();
        assert_eq!(ok.items.len(), 2);
        assert_eq!(CALLS.load(Ordering::SeqCst), 2);

        CALLS.store(0, Ordering::SeqCst);
        let err = serde_json::from_str::<Wrapper>(r#"{"items":[1,2,{"huge":[1,2,3]}]}"#);
        assert!(err.is_err());
        // Element #3 MUST NOT have invoked `CountingItem::deserialize`.
        assert_eq!(CALLS.load(Ordering::SeqCst), 2);
    }
}
