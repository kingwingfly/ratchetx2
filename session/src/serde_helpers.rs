//! Format-agnostic bounded `serde` helpers for fixed-length byte arrays, secret keys, and
//! bounded collections across binary (`postcard`) and text (`serde_json`) formats.

use core::fmt;
use core::marker::PhantomData;

use pq_identity::{
    IK_KEM_SECRET_KEY_SEED_LENGTH, IkKemSecretKey, OP_SECRET_KEY_SEED_LENGTH, OpSecretKey,
};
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

/// Deserialize an exact `N`-byte secret directly into a [`Zeroizing`] array, establishing
/// zeroizing ownership before validation so rejected or partial inputs are wiped before drop.
pub(crate) fn deserialize_zeroizing_exact<'de, D: Deserializer<'de>, const N: usize>(
    deserializer: D,
) -> Result<Zeroizing<[u8; N]>, D::Error> {
    struct ZeroizingExactVisitor<const N: usize>;

    impl<'de, const N: usize> Visitor<'de> for ZeroizingExactVisitor<N> {
        type Value = Zeroizing<[u8; N]>;

        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            write!(f, "a secret byte sequence of exact length {N}")
        }

        fn visit_bytes<E: de::Error>(self, v: &[u8]) -> Result<Self::Value, E> {
            if v.len() != N {
                return Err(E::invalid_length(v.len(), &self));
            }
            let mut out = Zeroizing::new([0u8; N]);
            out.copy_from_slice(v);
            Ok(out)
        }

        fn visit_byte_buf<E: de::Error>(self, v: Vec<u8>) -> Result<Self::Value, E> {
            let v = Zeroizing::new(v);
            self.visit_bytes(&v)
        }

        fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
            let mut out = Zeroizing::new([0u8; N]);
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

    deserializer.deserialize_bytes(ZeroizingExactVisitor::<N>)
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
        deserialize_zeroizing_exact::<D, 32>(deserializer)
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
        let seed = deserialize_zeroizing_exact::<D, OP_SECRET_KEY_SEED_LENGTH>(deserializer)?;
        Ok(OpSecretKey::from_seed(&seed))
    }
}

pub(crate) mod ik_kem_secret_key {
    use super::*;

    pub(crate) fn serialize<S: Serializer>(
        key: &IkKemSecretKey,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        let seed = key.to_seed();
        serialize_fixed_bytes(seed.as_slice(), serializer)
    }

    pub(crate) fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<IkKemSecretKey, D::Error> {
        let seed = deserialize_zeroizing_exact::<D, IK_KEM_SECRET_KEY_SEED_LENGTH>(deserializer)?;
        Ok(IkKemSecretKey::from_seed(&seed))
    }
}

pub(crate) mod zeroizing_64 {
    use super::*;

    pub(crate) fn serialize<S: Serializer>(
        bytes: &Zeroizing<[u8; 64]>,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        serialize_fixed_bytes(bytes.as_slice(), serializer)
    }

    pub(crate) fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Zeroizing<[u8; 64]>, D::Error> {
        deserialize_zeroizing_exact::<D, 64>(deserializer)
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
        struct BoundedZeroizingBytesVisitor<const MAX: usize>;

        impl<'de, const MAX: usize> Visitor<'de> for BoundedZeroizingBytesVisitor<MAX> {
            type Value = Bytes;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(f, "at most {MAX} secret bytes")
            }

            fn visit_bytes<E: de::Error>(self, v: &[u8]) -> Result<Self::Value, E> {
                if v.len() > MAX {
                    return Err(E::invalid_length(v.len(), &self));
                }
                Ok(if v.is_empty() {
                    Bytes::new()
                } else {
                    protocol::zeroizing_bytes(v.to_vec())
                })
            }

            fn visit_byte_buf<E: de::Error>(self, v: Vec<u8>) -> Result<Self::Value, E> {
                let mut v = Zeroizing::new(v);
                if v.len() > MAX {
                    return Err(E::invalid_length(v.len(), &self));
                }
                Ok(if v.is_empty() {
                    Bytes::new()
                } else {
                    protocol::zeroizing_bytes(core::mem::take(&mut *v))
                })
            }

            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
                if let Some(hint) = seq.size_hint()
                    && hint > MAX
                {
                    return Err(de::Error::invalid_length(hint, &self));
                }
                let Some(first) = seq.next_element::<u8>()? else {
                    return Ok(Bytes::new());
                };
                if MAX == 0 {
                    return Err(de::Error::invalid_length(1, &self));
                }
                // Reserve the full bounded maximum once on the first byte so `Vec::push` never
                // reallocates and leaves an unzeroized earlier backing allocation behind.
                let mut out = Zeroizing::new(Vec::with_capacity(MAX));
                out.push(first);
                while out.len() < MAX {
                    let Some(b) = seq.next_element::<u8>()? else {
                        return Ok(protocol::zeroizing_bytes(core::mem::take(&mut *out)));
                    };
                    out.push(b);
                }
                if seq.next_element_seed(RejectExcess::<MAX>)?.is_some() {
                    return Err(de::Error::invalid_length(MAX + 1, &self));
                }
                Ok(protocol::zeroizing_bytes(core::mem::take(&mut *out)))
            }
        }

        deserializer.deserialize_bytes(BoundedZeroizingBytesVisitor::<MAX>)
    }
}

/// Serde adapter storing a bounded `Zeroizing<Vec<u8>>` so secret variable-length buffers are
/// bounded on deserialization and wiped on drop.
pub(crate) mod bounded_zeroizing_vec {
    use serde::ser::SerializeSeq as _;

    use super::*;

    pub(crate) fn serialize<S: Serializer>(
        bytes: &Zeroizing<Vec<u8>>,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        let mut seq = serializer.serialize_seq(Some(bytes.len()))?;
        for &b in bytes.as_slice() {
            seq.serialize_element(&b)?;
        }
        seq.end()
    }

    pub(crate) fn deserialize<'de, D: Deserializer<'de>, const MAX: usize>(
        deserializer: D,
    ) -> Result<Zeroizing<Vec<u8>>, D::Error> {
        struct BoundedZeroizingVecVisitor<const MAX: usize>;

        impl<'de, const MAX: usize> Visitor<'de> for BoundedZeroizingVecVisitor<MAX> {
            type Value = Zeroizing<Vec<u8>>;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(f, "at most {MAX} secret bytes")
            }

            fn visit_bytes<E: de::Error>(self, v: &[u8]) -> Result<Self::Value, E> {
                if v.len() > MAX {
                    return Err(E::invalid_length(v.len(), &self));
                }
                Ok(Zeroizing::new(v.to_vec()))
            }

            fn visit_byte_buf<E: de::Error>(self, v: Vec<u8>) -> Result<Self::Value, E> {
                let v = Zeroizing::new(v);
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
                let Some(first) = seq.next_element::<u8>()? else {
                    return Ok(Zeroizing::new(Vec::new()));
                };
                if MAX == 0 {
                    return Err(de::Error::invalid_length(1, &self));
                }
                let mut out = Zeroizing::new(Vec::with_capacity(MAX));
                out.push(first);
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

        deserializer.deserialize_bytes(BoundedZeroizingVecVisitor::<MAX>)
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

    #[test]
    fn zeroizing_serde_helpers_roundtrip_and_reject_invalid_lengths_across_visitors() {
        use bytes::Bytes;

        #[derive(Serialize, Deserialize)]
        struct Secrets {
            #[serde(with = "zeroizing_32")]
            key: Zeroizing<[u8; 32]>,
            #[serde(with = "op_secret_key")]
            op: OpSecretKey,
            #[serde(
                serialize_with = "bounded_zeroizing_bytes::serialize",
                deserialize_with = "bounded_zeroizing_bytes::deserialize::<_, 8>"
            )]
            buf: Bytes,
        }

        let original = Secrets {
            key: Zeroizing::new([0x42; 32]),
            op: OpSecretKey::from_seed(&[0x77; 32]),
            buf: protocol::zeroizing_bytes(vec![1, 2, 3, 4]),
        };

        // JSON (`visit_seq`) and postcard (`visit_bytes`) roundtrip.
        let json = serde_json::to_string(&original).unwrap();
        let from_json: Secrets = serde_json::from_str(&json).unwrap();
        assert_eq!(from_json.key.as_slice(), original.key.as_slice());
        assert_eq!(
            from_json.op.to_seed().as_slice(),
            original.op.to_seed().as_slice()
        );
        assert_eq!(from_json.buf.as_ref(), original.buf.as_ref());

        let pc = postcard::to_allocvec(&original).unwrap();
        let from_pc: Secrets = postcard::from_bytes(&pc).unwrap();
        assert_eq!(from_pc.key.as_slice(), original.key.as_slice());
        assert_eq!(
            from_pc.op.to_seed().as_slice(),
            original.op.to_seed().as_slice()
        );
        assert_eq!(from_pc.buf.as_ref(), original.buf.as_ref());

        // Exercise `visit_byte_buf` directly for both valid and wrong-length secret buffers.
        struct ByteBufDeserializer(Vec<u8>);
        impl<'de> Deserializer<'de> for ByteBufDeserializer {
            type Error = de::value::Error;
            fn deserialize_any<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
                visitor.visit_byte_buf(self.0)
            }
            serde::forward_to_deserialize_any! {
                bool i8 i16 i32 i64 i128 u8 u16 u32 u64 u128 f32 f64 char str string
                bytes byte_buf option unit unit_struct newtype_struct seq tuple
                tuple_struct map struct enum identifier ignored_any
            }
        }

        let ok_z = zeroizing_32::deserialize(ByteBufDeserializer(vec![0x5A; 32])).unwrap();
        assert_eq!(ok_z.as_slice(), &[0x5A; 32]);
        assert!(zeroizing_32::deserialize(ByteBufDeserializer(vec![0x5A; 31])).is_err());
        assert!(zeroizing_32::deserialize(ByteBufDeserializer(vec![0x5A; 33])).is_err());

        let ok_op = op_secret_key::deserialize(ByteBufDeserializer(vec![0x33; 32])).unwrap();
        assert_eq!(ok_op.to_seed().as_slice(), &[0x33; 32]);
        assert!(op_secret_key::deserialize(ByteBufDeserializer(vec![0x33; 16])).is_err());

        let ok_b = bounded_zeroizing_bytes::deserialize::<_, 4>(ByteBufDeserializer(vec![9, 8, 7]))
            .unwrap();
        assert_eq!(ok_b.as_ref(), &[9, 8, 7]);
        assert!(
            bounded_zeroizing_bytes::deserialize::<_, 4>(ByteBufDeserializer(vec![9; 5])).is_err()
        );

        // JSON wrong-length sequence rejection (`visit_seq` short & oversized).
        assert!(serde_json::from_str::<Secrets>(&json.replacen("[66,", "[66,66,", 1)).is_err());
    }
}
