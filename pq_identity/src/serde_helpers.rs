//! Optional `serde` implementations for public `pq_identity` types.
//!
//! Uses a format-agnostic byte visitor (`visit_bytes` + `visit_seq`) so both binary formats
//! (`postcard`) and text formats (`serde_json`) round-trip cleanly without huge array macros,
//! while enforcing exact byte lengths and invariants on deserialization.

use core::fmt;

use serde::{
    Deserialize, Deserializer, Serialize, Serializer,
    de::{self, SeqAccess, Visitor},
};

use crate::{
    ACCOUNT_ID_LENGTH, AccountId, CERT_BODY_DIGEST_LENGTH, CertPin, DelegationCert,
    MAX_OPK_MERKLE_DEPTH, MERKLE_HASH_LENGTH, OP_PUBLIC_KEY_LENGTH, OP_SIGNATURE_LENGTH,
    OpPublicKey, OpSignature, OpkMerkleProof, ROOT_PUBLIC_KEY_LENGTH, ROOT_SIGNATURE_LENGTH,
    RootPublicKey, RootSignature,
};

fn serialize_fixed_bytes<S: Serializer>(bytes: &[u8], serializer: S) -> Result<S::Ok, S::Error> {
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

    deserializer.deserialize_bytes(ExactBytesVisitor(expected_len))
}

fn deserialize_array_exact<'de, D: Deserializer<'de>, const N: usize>(
    deserializer: D,
) -> Result<[u8; N], D::Error> {
    let vec = deserialize_vec_exact(deserializer, N)?;
    vec.try_into()
        .map_err(|v: Vec<u8>| de::Error::invalid_length(v.len(), &"fixed byte array"))
}

impl Serialize for AccountId {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serialize_fixed_bytes(self.as_bytes(), serializer)
    }
}

impl<'de> Deserialize<'de> for AccountId {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let bytes = deserialize_array_exact::<D, ACCOUNT_ID_LENGTH>(deserializer)?;
        Ok(Self::from_bytes(bytes))
    }
}

impl Serialize for RootPublicKey {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serialize_fixed_bytes(self.as_bytes(), serializer)
    }
}

impl<'de> Deserialize<'de> for RootPublicKey {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let bytes = deserialize_array_exact::<D, ROOT_PUBLIC_KEY_LENGTH>(deserializer)?;
        Ok(Self::from_bytes(bytes))
    }
}

impl Serialize for RootSignature {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serialize_fixed_bytes(self.as_slice(), serializer)
    }
}

impl<'de> Deserialize<'de> for RootSignature {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let vec = deserialize_vec_exact(deserializer, ROOT_SIGNATURE_LENGTH)?;
        Self::from_vec(vec).map_err(de::Error::custom)
    }
}

impl Serialize for OpPublicKey {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serialize_fixed_bytes(self.as_slice(), serializer)
    }
}

impl<'de> Deserialize<'de> for OpPublicKey {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let vec = deserialize_vec_exact(deserializer, OP_PUBLIC_KEY_LENGTH)?;
        Self::from_slice(&vec).map_err(de::Error::custom)
    }
}

impl Serialize for OpSignature {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serialize_fixed_bytes(self.as_slice(), serializer)
    }
}

impl<'de> Deserialize<'de> for OpSignature {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let vec = deserialize_vec_exact(deserializer, OP_SIGNATURE_LENGTH)?;
        Self::from_slice(&vec).map_err(de::Error::custom)
    }
}

#[derive(Serialize, Deserialize)]
struct CertWire {
    version: u32,
    root_pk: RootPublicKey,
    #[serde(
        serialize_with = "serialize_op_pk_bytes",
        deserialize_with = "deserialize_op_pk_bytes"
    )]
    op_pk: Vec<u8>,
    cert_seq: u64,
    issued_at: u64,
    expires_at: u64,
    signature: RootSignature,
}

fn serialize_op_pk_bytes<S: Serializer>(bytes: &[u8], serializer: S) -> Result<S::Ok, S::Error> {
    serialize_fixed_bytes(bytes, serializer)
}

fn deserialize_op_pk_bytes<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<Vec<u8>, D::Error> {
    deserialize_vec_exact(deserializer, OP_PUBLIC_KEY_LENGTH)
}

impl Serialize for DelegationCert {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let wire = CertWire {
            version: self.version(),
            root_pk: self.root_pk(),
            op_pk: self.op_pk_bytes().as_slice().to_vec(),
            cert_seq: self.cert_seq(),
            issued_at: self.issued_at(),
            expires_at: self.expires_at(),
            signature: self.signature().clone(),
        };
        wire.serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for DelegationCert {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let wire = CertWire::deserialize(deserializer)?;
        let cert = Self::from_raw_parts(
            wire.version,
            wire.root_pk.as_bytes(),
            &wire.op_pk,
            wire.cert_seq,
            wire.issued_at,
            wire.expires_at,
            wire.signature.as_slice(),
        )
        .map_err(de::Error::custom)?;
        cert.validate_cheap(None, None).map_err(de::Error::custom)?;
        Ok(cert)
    }
}

#[derive(Serialize, Deserialize)]
struct CertPinWire {
    root_pk: RootPublicKey,
    highest_cert_seq: u64,
    #[serde(
        serialize_with = "serialize_digest_64",
        deserialize_with = "deserialize_digest_64"
    )]
    cert_body_digest: [u8; CERT_BODY_DIGEST_LENGTH],
}

fn serialize_digest_64<S: Serializer>(
    bytes: &[u8; CERT_BODY_DIGEST_LENGTH],
    serializer: S,
) -> Result<S::Ok, S::Error> {
    serialize_fixed_bytes(bytes, serializer)
}

fn deserialize_digest_64<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<[u8; CERT_BODY_DIGEST_LENGTH], D::Error> {
    deserialize_array_exact::<D, CERT_BODY_DIGEST_LENGTH>(deserializer)
}

impl Serialize for CertPin {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let wire = CertPinWire {
            root_pk: self.root_pk,
            highest_cert_seq: self.highest_cert_seq,
            cert_body_digest: self.cert_body_digest,
        };
        wire.serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for CertPin {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let wire = CertPinWire::deserialize(deserializer)?;
        Self::new(wire.root_pk, wire.highest_cert_seq, wire.cert_body_digest)
            .map_err(de::Error::custom)
    }
}

#[derive(Serialize, Deserialize)]
struct MerkleNodeWire(
    #[serde(
        serialize_with = "serialize_merkle_hash",
        deserialize_with = "deserialize_merkle_hash"
    )]
    [u8; MERKLE_HASH_LENGTH],
);

fn serialize_merkle_hash<S: Serializer>(
    bytes: &[u8; MERKLE_HASH_LENGTH],
    serializer: S,
) -> Result<S::Ok, S::Error> {
    serialize_fixed_bytes(bytes, serializer)
}

fn deserialize_merkle_hash<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<[u8; MERKLE_HASH_LENGTH], D::Error> {
    deserialize_array_exact::<D, MERKLE_HASH_LENGTH>(deserializer)
}

fn deserialize_bounded_siblings<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<Vec<MerkleNodeWire>, D::Error> {
    struct BoundedSiblingsVisitor;

    impl<'de> Visitor<'de> for BoundedSiblingsVisitor {
        type Value = Vec<MerkleNodeWire>;

        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            write!(
                f,
                "at most {MAX_OPK_MERKLE_DEPTH} 64-byte RFC 9162 Merkle sibling hashes"
            )
        }

        fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
            let cap = seq.size_hint().unwrap_or(0).min(MAX_OPK_MERKLE_DEPTH);
            let mut out = Vec::with_capacity(cap);
            while let Some(node) = seq.next_element::<MerkleNodeWire>()? {
                if out.len() >= MAX_OPK_MERKLE_DEPTH {
                    return Err(de::Error::invalid_length(out.len() + 1, &self));
                }
                out.push(node);
            }
            Ok(out)
        }
    }

    deserializer.deserialize_seq(BoundedSiblingsVisitor)
}

#[derive(Serialize, Deserialize)]
struct MerkleProofWire {
    leaf_index: u32,
    leaf_count: u32,
    #[serde(deserialize_with = "deserialize_bounded_siblings")]
    siblings: Vec<MerkleNodeWire>,
}

impl Serialize for OpkMerkleProof {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let wire = MerkleProofWire {
            leaf_index: self.leaf_index,
            leaf_count: self.leaf_count,
            siblings: self.siblings.iter().copied().map(MerkleNodeWire).collect(),
        };
        wire.serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for OpkMerkleProof {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let wire = MerkleProofWire::deserialize(deserializer)?;
        let proof = Self {
            leaf_index: wire.leaf_index,
            leaf_count: wire.leaf_count,
            siblings: wire.siblings.into_iter().map(|n| n.0).collect(),
        };
        proof.validate_shape().map_err(de::Error::custom)?;
        Ok(proof)
    }
}
