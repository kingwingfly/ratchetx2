//! Optional `serde` implementations for `x3dh` v3 wire types and [`LocalPrekeys`].
//!
//! All sequence and byte deserializers enforce strict upper bounds **before** allocating
//! (`seq.size_hint().unwrap_or(0).min(MAX)`), preventing memory-exhaustion DoS on malformed
//! binary (`postcard`) or text (`serde_json`) inputs, and every deserialized structure is
//! validated against protocol invariants before returning.

use core::fmt;
use std::collections::BTreeSet;

use pq_identity::{
    AccountId, CERT_DIGEST_LENGTH, MAX_OPK_BATCH_SIZE, MERKLE_HASH_LENGTH, OpPublicKey,
    OpSignature, OpkMerkleProof, RootPublicKey,
};
use serde::{
    Deserialize, Deserializer, Serialize, Serializer,
    de::{self, SeqAccess, Visitor},
};
use zeroize::Zeroizing;

use crate::{
    ClaimedOpk, InitialInnerPayload, InitialMessage, LocalPrekeys, MANIFEST_DIGEST_LENGTH,
    MAX_CONFIRMED_PER_GENERATION, MAX_OPK_BATCHES_PER_GENERATION, MAX_STORED_GENERATIONS,
    MAX_USER_PAYLOAD_LEN, ML_KEM_1024_CT_LENGTH, ML_KEM_1024_EK_LENGTH, ML_KEM_1024_SEED_LENGTH,
    PrekeyId, PublishedOpkBatch, PublishedOpkLeaf, PublishedSpk, REPLAY_DIGEST_LENGTH,
    RawPrekeyBundle, ResignedOpkBatch, ValidatedBatchInput, ValidatedGenerationInput,
    ValidatedSecretInput, build_validated_local_prekeys, handshake::validate_seq, kem,
};

fn serialize_bytes_slice<S: Serializer>(bytes: &[u8], serializer: S) -> Result<S::Ok, S::Error> {
    serializer.serialize_bytes(bytes)
}

fn deserialize_vec_exact<'de, D: Deserializer<'de>>(
    deserializer: D,
    expected_len: usize,
) -> Result<Vec<u8>, D::Error> {
    struct ExactBytesVisitor(usize);

    impl<'de> Visitor<'de> for ExactBytesVisitor {
        type Value = Vec<u8>;

        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            write!(f, "a byte sequence of exact length {}", self.0)
        }

        fn visit_bytes<E: de::Error>(self, v: &[u8]) -> Result<Self::Value, E> {
            if v.len() != self.0 {
                return Err(E::invalid_length(v.len(), &self));
            }
            Ok(v.to_vec())
        }

        fn visit_byte_buf<E: de::Error>(self, v: Vec<u8>) -> Result<Self::Value, E> {
            if v.len() != self.0 {
                return Err(E::invalid_length(v.len(), &self));
            }
            Ok(v)
        }

        fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
            let cap = seq.size_hint().unwrap_or(0).min(self.0);
            let mut out = Vec::with_capacity(cap);
            while let Some(byte) = seq.next_element::<u8>()? {
                if out.len() >= self.0 {
                    return Err(de::Error::invalid_length(out.len() + 1, &self));
                }
                out.push(byte);
            }
            if out.len() != self.0 {
                return Err(de::Error::invalid_length(out.len(), &self));
            }
            Ok(out)
        }
    }

    if deserializer.is_human_readable() {
        deserializer.deserialize_seq(ExactBytesVisitor(expected_len))
    } else {
        deserializer.deserialize_bytes(ExactBytesVisitor(expected_len))
    }
}

fn deserialize_vec_bounded<'de, D: Deserializer<'de>>(
    deserializer: D,
    max_len: usize,
) -> Result<Vec<u8>, D::Error> {
    struct BoundedBytesVisitor(usize);

    impl<'de> Visitor<'de> for BoundedBytesVisitor {
        type Value = Vec<u8>;

        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            write!(f, "a byte sequence of at most {} bytes", self.0)
        }

        fn visit_bytes<E: de::Error>(self, v: &[u8]) -> Result<Self::Value, E> {
            if v.len() > self.0 {
                return Err(E::invalid_length(v.len(), &self));
            }
            Ok(v.to_vec())
        }

        fn visit_byte_buf<E: de::Error>(self, v: Vec<u8>) -> Result<Self::Value, E> {
            if v.len() > self.0 {
                return Err(E::invalid_length(v.len(), &self));
            }
            Ok(v)
        }

        fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
            let cap = seq.size_hint().unwrap_or(0).min(self.0);
            let mut out = Vec::with_capacity(cap);
            while let Some(byte) = seq.next_element::<u8>()? {
                if out.len() >= self.0 {
                    return Err(de::Error::invalid_length(out.len() + 1, &self));
                }
                out.push(byte);
            }
            Ok(out)
        }
    }

    if deserializer.is_human_readable() {
        deserializer.deserialize_seq(BoundedBytesVisitor(max_len))
    } else {
        deserializer.deserialize_bytes(BoundedBytesVisitor(max_len))
    }
}

fn deserialize_array_exact<'de, D: Deserializer<'de>, const N: usize>(
    deserializer: D,
) -> Result<[u8; N], D::Error> {
    let vec = deserialize_vec_exact(deserializer, N)?;
    vec.try_into()
        .map_err(|v: Vec<u8>| de::Error::invalid_length(v.len(), &"fixed byte array"))
}

fn deserialize_boxed_exact<'de, D: Deserializer<'de>, const N: usize>(
    deserializer: D,
) -> Result<Box<[u8; N]>, D::Error> {
    let vec = deserialize_vec_exact(deserializer, N)?;
    vec.into_boxed_slice()
        .try_into()
        .map_err(|_| de::Error::custom("unexpected byte length"))
}

fn deserialize_bounded_seq<'de, D, T, const MAX: usize>(deserializer: D) -> Result<Vec<T>, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de>,
{
    struct BoundedSeqVisitor<T, const MAX: usize>(core::marker::PhantomData<T>);

    impl<'de, T, const MAX: usize> Visitor<'de> for BoundedSeqVisitor<T, MAX>
    where
        T: Deserialize<'de>,
    {
        type Value = Vec<T>;

        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            write!(f, "a sequence of at most {MAX} items")
        }

        fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
            if let Some(hint) = seq.size_hint()
                && hint > MAX
            {
                return Err(de::Error::invalid_length(hint, &self));
            }
            let cap = seq.size_hint().unwrap_or(0).min(MAX);
            let mut out = Vec::with_capacity(cap);
            while let Some(item) = seq.next_element::<T>()? {
                if out.len() >= MAX {
                    return Err(de::Error::invalid_length(MAX + 1, &self));
                }
                out.push(item);
            }
            Ok(out)
        }
    }

    deserializer.deserialize_seq(BoundedSeqVisitor::<T, MAX>(core::marker::PhantomData))
}

#[derive(Clone, Copy)]
struct Fixed64([u8; 64]);

impl Serialize for Fixed64 {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serialize_bytes_slice(&self.0, serializer)
    }
}

impl<'de> Deserialize<'de> for Fixed64 {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        Ok(Self(deserialize_array_exact::<D, 64>(deserializer)?))
    }
}

#[derive(Clone)]
struct Kem1568(Box<[u8; ML_KEM_1024_EK_LENGTH]>);

impl Serialize for Kem1568 {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serialize_bytes_slice(self.0.as_slice(), serializer)
    }
}

impl<'de> Deserialize<'de> for Kem1568 {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        Ok(Self(deserialize_boxed_exact::<D, ML_KEM_1024_EK_LENGTH>(
            deserializer,
        )?))
    }
}

struct Seed64(Zeroizing<[u8; ML_KEM_1024_SEED_LENGTH]>);

impl Serialize for Seed64 {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serialize_bytes_slice(self.0.as_slice(), serializer)
    }
}

impl<'de> Deserialize<'de> for Seed64 {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct SeedVisitor;
        impl<'de> Visitor<'de> for SeedVisitor {
            type Value = Seed64;
            fn expecting(&self, fmt: &mut fmt::Formatter<'_>) -> fmt::Result {
                fmt.write_str("a 64-byte ML-KEM seed")
            }
            fn visit_bytes<E: de::Error>(self, bytes: &[u8]) -> Result<Seed64, E> {
                let mut seed = Zeroizing::new([0; ML_KEM_1024_SEED_LENGTH]);
                if bytes.len() != seed.len() {
                    return Err(E::invalid_length(bytes.len(), &self));
                }
                seed.copy_from_slice(bytes);
                Ok(Seed64(seed))
            }
            fn visit_byte_buf<E: de::Error>(self, bytes: Vec<u8>) -> Result<Seed64, E> {
                self.visit_bytes(&Zeroizing::new(bytes))
            }
            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Seed64, A::Error> {
                let mut seed = Zeroizing::new([0; ML_KEM_1024_SEED_LENGTH]);
                for (index, slot) in seed.iter_mut().enumerate() {
                    *slot = seq
                        .next_element()?
                        .ok_or_else(|| de::Error::invalid_length(index, &self))?;
                }
                if seq.next_element::<u8>()?.is_some() {
                    return Err(de::Error::invalid_length(seed.len() + 1, &self));
                }
                Ok(Seed64(seed))
            }
        }
        if deserializer.is_human_readable() {
            deserializer.deserialize_seq(SeedVisitor)
        } else {
            deserializer.deserialize_bytes(SeedVisitor)
        }
    }
}

fn serialize_64<S: Serializer>(bytes: &[u8; 64], serializer: S) -> Result<S::Ok, S::Error> {
    serialize_bytes_slice(bytes, serializer)
}

fn deserialize_64<'de, D: Deserializer<'de>>(deserializer: D) -> Result<[u8; 64], D::Error> {
    deserialize_array_exact::<D, 64>(deserializer)
}

fn serialize_1568<S: Serializer>(
    bytes: &[u8; ML_KEM_1024_EK_LENGTH],
    serializer: S,
) -> Result<S::Ok, S::Error> {
    serialize_bytes_slice(bytes.as_slice(), serializer)
}

fn deserialize_1568<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<Box<[u8; ML_KEM_1024_EK_LENGTH]>, D::Error> {
    deserialize_boxed_exact::<D, ML_KEM_1024_EK_LENGTH>(deserializer)
}

fn serialize_user_payload<S: Serializer>(bytes: &[u8], serializer: S) -> Result<S::Ok, S::Error> {
    serialize_bytes_slice(bytes, serializer)
}

fn deserialize_user_payload<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<Vec<u8>, D::Error> {
    deserialize_vec_bounded(deserializer, MAX_USER_PAYLOAD_LEN)
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PublishedSpkWire {
    generation: u64,
    #[serde(serialize_with = "serialize_64", deserialize_with = "deserialize_64")]
    spk_id: PrekeyId,
    #[serde(
        serialize_with = "serialize_1568",
        deserialize_with = "deserialize_1568"
    )]
    spk_ek: Box<[u8; ML_KEM_1024_EK_LENGTH]>,
    signature: OpSignature,
}

impl Serialize for PublishedSpk {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        PublishedSpkWire {
            generation: self.generation,
            spk_id: self.spk_id,
            spk_ek: self.spk_ek.clone(),
            signature: self.signature.clone(),
        }
        .serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for PublishedSpk {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let w = PublishedSpkWire::deserialize(deserializer)?;
        validate_seq(w.generation).map_err(de::Error::custom)?;
        kem::validate_ek(w.spk_ek.as_slice()).map_err(de::Error::custom)?;
        Ok(Self {
            generation: w.generation,
            spk_id: w.spk_id,
            spk_ek: w.spk_ek,
            signature: w.signature,
        })
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PublishedOpkLeafWire {
    leaf_index: u32,
    #[serde(serialize_with = "serialize_64", deserialize_with = "deserialize_64")]
    opk_id: PrekeyId,
    #[serde(
        serialize_with = "serialize_1568",
        deserialize_with = "deserialize_1568"
    )]
    opk_ek: Box<[u8; ML_KEM_1024_EK_LENGTH]>,
}

impl Serialize for PublishedOpkLeaf {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        PublishedOpkLeafWire {
            leaf_index: self.leaf_index,
            opk_id: self.opk_id,
            opk_ek: self.opk_ek.clone(),
        }
        .serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for PublishedOpkLeaf {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let w = PublishedOpkLeafWire::deserialize(deserializer)?;
        if (w.leaf_index as usize) >= MAX_OPK_BATCH_SIZE {
            return Err(de::Error::custom("leaf_index >= 64"));
        }
        kem::validate_ek(w.opk_ek.as_slice()).map_err(de::Error::custom)?;
        Ok(Self {
            leaf_index: w.leaf_index,
            opk_id: w.opk_id,
            opk_ek: w.opk_ek,
        })
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PublishedOpkBatchWire {
    generation: u64,
    batch_id: u64,
    leaf_count: u32,
    #[serde(serialize_with = "serialize_64", deserialize_with = "deserialize_64")]
    merkle_root: [u8; MERKLE_HASH_LENGTH],
    #[serde(deserialize_with = "deserialize_bounded_seq::<_, _, MAX_OPK_BATCH_SIZE>")]
    leaf_hashes: Vec<Fixed64>,
    #[serde(deserialize_with = "deserialize_bounded_seq::<_, _, MAX_OPK_BATCH_SIZE>")]
    opks: Vec<PublishedOpkLeaf>,
    batch_signature: OpSignature,
}

impl Serialize for PublishedOpkBatch {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        PublishedOpkBatchWire {
            generation: self.generation,
            batch_id: self.batch_id,
            leaf_count: self.leaf_count,
            merkle_root: self.merkle_root,
            leaf_hashes: self.leaf_hashes.iter().copied().map(Fixed64).collect(),
            opks: self.opks.clone(),
            batch_signature: self.batch_signature.clone(),
        }
        .serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for PublishedOpkBatch {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let w = PublishedOpkBatchWire::deserialize(deserializer)?;
        validate_seq(w.generation).map_err(de::Error::custom)?;
        validate_seq(w.batch_id).map_err(de::Error::custom)?;
        let n = w.leaf_count as usize;
        if n == 0 || n > MAX_OPK_BATCH_SIZE || w.leaf_hashes.len() != n || w.opks.len() != n {
            return Err(de::Error::custom("inconsistent OPK batch size"));
        }
        Ok(Self {
            generation: w.generation,
            batch_id: w.batch_id,
            leaf_count: w.leaf_count,
            merkle_root: w.merkle_root,
            leaf_hashes: w.leaf_hashes.into_iter().map(|h| h.0).collect(),
            opks: w.opks,
            batch_signature: w.batch_signature,
        })
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ResignedOpkBatchWire {
    generation: u64,
    batch_id: u64,
    leaf_count: u32,
    #[serde(serialize_with = "serialize_64", deserialize_with = "deserialize_64")]
    merkle_root: [u8; MERKLE_HASH_LENGTH],
    batch_signature: OpSignature,
}

impl Serialize for ResignedOpkBatch {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        ResignedOpkBatchWire {
            generation: self.generation,
            batch_id: self.batch_id,
            leaf_count: self.leaf_count,
            merkle_root: self.merkle_root,
            batch_signature: self.batch_signature.clone(),
        }
        .serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for ResignedOpkBatch {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let w = ResignedOpkBatchWire::deserialize(deserializer)?;
        validate_seq(w.generation).map_err(de::Error::custom)?;
        validate_seq(w.batch_id).map_err(de::Error::custom)?;
        if w.leaf_count == 0 || (w.leaf_count as usize) > MAX_OPK_BATCH_SIZE {
            return Err(de::Error::custom("invalid leaf_count"));
        }
        Ok(Self {
            generation: w.generation,
            batch_id: w.batch_id,
            leaf_count: w.leaf_count,
            merkle_root: w.merkle_root,
            batch_signature: w.batch_signature,
        })
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ClaimedOpkWire {
    batch_id: u64,
    #[serde(serialize_with = "serialize_64", deserialize_with = "deserialize_64")]
    opk_id: PrekeyId,
    #[serde(
        serialize_with = "serialize_1568",
        deserialize_with = "deserialize_1568"
    )]
    opk_ek: Box<[u8; ML_KEM_1024_EK_LENGTH]>,
    proof: OpkMerkleProof,
    batch_signature: OpSignature,
}

impl Serialize for ClaimedOpk {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        ClaimedOpkWire {
            batch_id: self.batch_id,
            opk_id: self.opk_id,
            opk_ek: self.opk_ek.clone(),
            proof: self.proof.clone(),
            batch_signature: self.batch_signature.clone(),
        }
        .serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for ClaimedOpk {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let w = ClaimedOpkWire::deserialize(deserializer)?;
        validate_seq(w.batch_id).map_err(de::Error::custom)?;
        kem::validate_ek(w.opk_ek.as_slice()).map_err(de::Error::custom)?;
        w.proof.validate_shape().map_err(de::Error::custom)?;
        Ok(Self {
            batch_id: w.batch_id,
            opk_id: w.opk_id,
            opk_ek: w.opk_ek,
            proof: w.proof,
            batch_signature: w.batch_signature,
        })
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawPrekeyBundleWire {
    root_pk: RootPublicKey,
    generation: u64,
    #[serde(serialize_with = "serialize_64", deserialize_with = "deserialize_64")]
    manifest_digest: [u8; MANIFEST_DIGEST_LENGTH],
    spk: PublishedSpk,
    opk: Option<ClaimedOpk>,
}

impl Serialize for RawPrekeyBundle {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        RawPrekeyBundleWire {
            root_pk: self.root_pk,
            generation: self.generation,
            manifest_digest: self.manifest_digest,
            spk: self.spk.clone(),
            opk: self.opk.clone(),
        }
        .serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for RawPrekeyBundle {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let w = RawPrekeyBundleWire::deserialize(deserializer)?;
        validate_seq(w.generation).map_err(de::Error::custom)?;
        Ok(Self {
            root_pk: w.root_pk,
            generation: w.generation,
            manifest_digest: w.manifest_digest,
            spk: w.spk,
            opk: w.opk,
        })
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct InitialMessageWire {
    version: u32,
    sender_account_id: AccountId,
    #[serde(serialize_with = "serialize_64", deserialize_with = "deserialize_64")]
    manifest_digest: [u8; MANIFEST_DIGEST_LENGTH],
    #[serde(serialize_with = "serialize_64", deserialize_with = "deserialize_64")]
    spk_id: PrekeyId,
    #[serde(
        serialize_with = "serialize_1568",
        deserialize_with = "deserialize_1568"
    )]
    ct_spk: Box<[u8; ML_KEM_1024_CT_LENGTH]>,
    opk_id: Option<Fixed64>,
    ct_opk: Option<Kem1568>,
    #[serde(
        serialize_with = "serialize_1568",
        deserialize_with = "deserialize_1568"
    )]
    ek_a1: Box<[u8; ML_KEM_1024_EK_LENGTH]>,
}

impl Serialize for InitialMessage {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        InitialMessageWire {
            version: self.version,
            sender_account_id: self.sender_account_id,
            manifest_digest: self.manifest_digest,
            spk_id: self.spk_id,
            ct_spk: self.ct_spk.clone(),
            opk_id: self.opk_id.map(Fixed64),
            ct_opk: self.ct_opk.clone().map(Kem1568),
            ek_a1: self.ek_a1.clone(),
        }
        .serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for InitialMessage {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let w = InitialMessageWire::deserialize(deserializer)?;
        let msg = Self {
            version: w.version,
            sender_account_id: w.sender_account_id,
            manifest_digest: w.manifest_digest,
            spk_id: w.spk_id,
            ct_spk: w.ct_spk,
            opk_id: w.opk_id.map(|id| id.0),
            ct_opk: w.ct_opk.map(|ct| ct.0),
            ek_a1: w.ek_a1,
        };
        msg.validate().map_err(de::Error::custom)?;
        Ok(msg)
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct InitialInnerPayloadWire {
    cert_seq_a: u64,
    #[serde(serialize_with = "serialize_64", deserialize_with = "deserialize_64")]
    cert_digest_a: [u8; CERT_DIGEST_LENGTH],
    sig_a: OpSignature,
    #[serde(
        serialize_with = "serialize_user_payload",
        deserialize_with = "deserialize_user_payload"
    )]
    user_payload: Vec<u8>,
}

impl Serialize for InitialInnerPayload {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        InitialInnerPayloadWire {
            cert_seq_a: self.cert_seq_a,
            cert_digest_a: self.cert_digest_a,
            sig_a: self.sig_a.clone(),
            user_payload: self.user_payload.clone(),
        }
        .serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for InitialInnerPayload {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let w = InitialInnerPayloadWire::deserialize(deserializer)?;
        validate_seq(w.cert_seq_a).map_err(de::Error::custom)?;
        if w.user_payload.len() > MAX_USER_PAYLOAD_LEN {
            return Err(de::Error::custom("user_payload exceeds 8 KiB"));
        }
        Ok(Self {
            cert_seq_a: w.cert_seq_a,
            cert_digest_a: w.cert_digest_a,
            sig_a: w.sig_a,
            user_payload: w.user_payload,
        })
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PrekeySecretWire {
    #[serde(serialize_with = "serialize_64", deserialize_with = "deserialize_64")]
    id: PrekeyId,
    #[serde(
        serialize_with = "serialize_1568",
        deserialize_with = "deserialize_1568"
    )]
    encapsulation_key: Box<[u8; ML_KEM_1024_EK_LENGTH]>,
    seed: Seed64,
    leaf_index: Option<u32>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct OpkBatchWire {
    batch_id: u64,
    leaf_count: u32,
    #[serde(serialize_with = "serialize_64", deserialize_with = "deserialize_64")]
    merkle_root: [u8; MERKLE_HASH_LENGTH],
    #[serde(deserialize_with = "deserialize_bounded_seq::<_, _, MAX_OPK_BATCH_SIZE>")]
    remaining_opks: Vec<PrekeySecretWire>,
    #[serde(deserialize_with = "deserialize_bounded_seq::<_, _, MAX_OPK_BATCH_SIZE>")]
    leaf_hashes: Vec<Fixed64>,
    batch_sig: OpSignature,
    signer: OpPublicKey,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct GenerationWire {
    account_id: AccountId,
    any_opk_consumed: bool,
    generation: u64,
    signed_prekey: PrekeySecretWire,
    #[serde(deserialize_with = "deserialize_bounded_seq::<_, _, MAX_OPK_BATCHES_PER_GENERATION>")]
    opk_batches: Vec<OpkBatchWire>,
    #[serde(deserialize_with = "deserialize_bounded_seq::<_, _, MAX_CONFIRMED_PER_GENERATION>")]
    spk_only_replay_digests: Vec<Fixed64>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct LocalPrekeysWire {
    #[serde(deserialize_with = "deserialize_bounded_seq::<_, _, MAX_STORED_GENERATIONS>")]
    generations: Vec<GenerationWire>,
    next_batch_id: u64,
}

impl Serialize for LocalPrekeys {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let generations = self
            .generations
            .iter()
            .map(|g| GenerationWire {
                generation: g.generation,
                account_id: g.account_id,
                any_opk_consumed: g.any_opk_consumed,
                signed_prekey: PrekeySecretWire {
                    leaf_index: None,
                    id: g.signed_prekey.id,
                    encapsulation_key: g.signed_prekey.ek.clone(),
                    seed: Seed64(g.signed_prekey.seed.clone()),
                },
                opk_batches: g
                    .opk_batches
                    .iter()
                    .map(|b| OpkBatchWire {
                        batch_id: b.descriptor.batch_id,
                        leaf_count: b.descriptor.leaf_count,
                        merkle_root: b.descriptor.merkle_root,
                        leaf_hashes: b.leaf_hashes.iter().copied().map(Fixed64).collect(),
                        signer: b.signer.clone(),
                        batch_sig: b.signature.clone(),
                        remaining_opks: b
                            .remaining_opks
                            .values()
                            .map(|(index, opk)| PrekeySecretWire {
                                leaf_index: Some(*index),
                                id: opk.id,
                                encapsulation_key: opk.ek.clone(),
                                seed: Seed64(opk.seed.clone()),
                            })
                            .collect(),
                    })
                    .collect(),
                spk_only_replay_digests: g.spk_only_replay.iter().copied().map(Fixed64).collect(),
            })
            .collect();
        LocalPrekeysWire {
            generations,
            next_batch_id: self.next_batch_id,
        }
        .serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for LocalPrekeys {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let w = LocalPrekeysWire::deserialize(deserializer)?;
        let mut gens = Vec::with_capacity(w.generations.len());
        for g in w.generations {
            let mut replay = BTreeSet::new();
            for Fixed64(d) in g.spk_only_replay_digests {
                let digest: [u8; REPLAY_DIGEST_LENGTH] = d;
                if !replay.insert(digest) {
                    return Err(de::Error::custom("duplicate SPK-only replay digest"));
                }
            }
            let batches = g
                .opk_batches
                .into_iter()
                .map(|b| {
                    Ok(ValidatedBatchInput {
                        leaf_hashes: b.leaf_hashes.into_iter().map(|h| h.0).collect(),
                        signer: b.signer,
                        signature: b.batch_sig,
                        batch_id: b.batch_id,
                        leaf_count: b.leaf_count,
                        merkle_root: b.merkle_root,
                        remaining_opks: b
                            .remaining_opks
                            .into_iter()
                            .map(|o| {
                                Ok((
                                    o.leaf_index
                                        .ok_or_else(|| de::Error::custom("missing OPK index"))?,
                                    ValidatedSecretInput {
                                        id: o.id,
                                        ek: o.encapsulation_key,
                                        seed: o.seed.0,
                                    },
                                ))
                            })
                            .collect::<Result<_, D::Error>>()?,
                    })
                })
                .collect::<Result<_, D::Error>>()?;
            if g.signed_prekey.leaf_index.is_some() {
                return Err(de::Error::custom("unexpected SPK index"));
            }
            gens.push(ValidatedGenerationInput {
                account_id: g.account_id,
                any_opk_consumed: g.any_opk_consumed,
                generation: g.generation,
                signed_prekey: ValidatedSecretInput {
                    id: g.signed_prekey.id,
                    ek: g.signed_prekey.encapsulation_key,
                    seed: g.signed_prekey.seed.0,
                },
                opk_batches: batches,
                spk_only_replay: replay,
            });
        }
        build_validated_local_prekeys(gens, w.next_batch_id).map_err(de::Error::custom)
    }
}
