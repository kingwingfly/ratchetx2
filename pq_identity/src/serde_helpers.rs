//! Optional `serde` implementations for public `pq_identity` types.
//!
//! Uses a format-agnostic byte visitor (`visit_bytes` + `visit_seq`) so both binary formats
//! (`postcard`) and text formats (`serde_json`) round-trip cleanly without huge array macros,
//! while enforcing exact byte lengths and invariants on deserialization.

use core::fmt;

use serde::{
    Deserialize, Deserializer, Serialize, Serializer,
    de::{self, SeqAccess, Visitor},
    ser::SerializeSeq,
};

use crate::{
    ACCOUNT_ID_LENGTH, AccountId, CERT_BODY_DIGEST_LENGTH, CertPin, DelegationCert,
    IK_KEM_PUBLIC_KEY_LENGTH, IkKemPublicKey, MAX_OPK_MERKLE_DEPTH, MERKLE_HASH_LENGTH,
    OP_PUBLIC_KEY_LENGTH, OP_SIGNATURE_LENGTH, OpPublicKey, OpSignature, OpkMerkleProof,
    ROOT_PUBLIC_KEY_LENGTH, ROOT_SIGNATURE_LENGTH, RootPublicKey, RootSignature,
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
        Self::from_vec(vec).map_err(de::Error::custom)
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
        Self::from_vec(vec).map_err(de::Error::custom)
    }
}

impl Serialize for IkKemPublicKey {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serialize_fixed_bytes(self.as_slice(), serializer)
    }
}

impl<'de> Deserialize<'de> for IkKemPublicKey {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let vec = deserialize_vec_exact(deserializer, IK_KEM_PUBLIC_KEY_LENGTH)?;
        Self::from_vec(vec).map_err(de::Error::custom)
    }
}

#[derive(Serialize)]
#[serde(rename = "CertWire")]
struct CertWireRef<'a> {
    version: u32,
    root_pk: RootPublicKey,
    #[serde(serialize_with = "serialize_op_pk_bytes")]
    op_pk: &'a [u8],
    #[serde(serialize_with = "serialize_op_pk_bytes")]
    ik_kem_pk: &'a [u8],
    cert_seq: u64,
    issued_at: u64,
    expires_at: u64,
    signature: &'a RootSignature,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CertWire {
    version: u32,
    root_pk: RootPublicKey,
    #[serde(deserialize_with = "deserialize_op_pk_bytes")]
    op_pk: Box<[u8; OP_PUBLIC_KEY_LENGTH]>,
    #[serde(deserialize_with = "deserialize_ik_kem_pk_bytes")]
    ik_kem_pk: Box<[u8; IK_KEM_PUBLIC_KEY_LENGTH]>,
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
) -> Result<Box<[u8; OP_PUBLIC_KEY_LENGTH]>, D::Error> {
    let vec = deserialize_vec_exact(deserializer, OP_PUBLIC_KEY_LENGTH)?;
    vec.into_boxed_slice()
        .try_into()
        .map_err(|_| de::Error::custom("invalid ML-DSA-87 operational public key length"))
}

fn deserialize_ik_kem_pk_bytes<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<Box<[u8; IK_KEM_PUBLIC_KEY_LENGTH]>, D::Error> {
    let vec = deserialize_vec_exact(deserializer, IK_KEM_PUBLIC_KEY_LENGTH)?;
    vec.into_boxed_slice()
        .try_into()
        .map_err(|_| de::Error::custom("invalid ML-KEM-1024 identity public key length"))
}

impl Serialize for DelegationCert {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        CertWireRef {
            version: self.version(),
            root_pk: self.root_pk(),
            op_pk: self.op_pk_bytes().as_slice(),
            ik_kem_pk: self.ik_kem_pk_bytes().as_slice(),
            cert_seq: self.cert_seq(),
            issued_at: self.issued_at(),
            expires_at: self.expires_at(),
            signature: self.signature(),
        }
        .serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for DelegationCert {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let wire = CertWire::deserialize(deserializer)?;
        let cert = Self::from_owned_parts(
            wire.version,
            wire.root_pk,
            wire.op_pk,
            wire.ik_kem_pk,
            wire.cert_seq,
            wire.issued_at,
            wire.expires_at,
            wire.signature,
        );
        cert.validate_cheap(None, None).map_err(de::Error::custom)?;
        Ok(cert)
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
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

#[derive(Deserialize)]
struct MerkleNodeWire(
    #[serde(deserialize_with = "deserialize_merkle_hash")] [u8; MERKLE_HASH_LENGTH],
);

struct MerkleNodeRef<'a>(&'a [u8; MERKLE_HASH_LENGTH]);

impl Serialize for MerkleNodeRef<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serialize_fixed_bytes(self.0, serializer)
    }
}

struct MerkleNodesRef<'a>(&'a [[u8; MERKLE_HASH_LENGTH]]);

impl Serialize for MerkleNodesRef<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut seq = serializer.serialize_seq(Some(self.0.len()))?;
        for node in self.0 {
            seq.serialize_element(&MerkleNodeRef(node))?;
        }
        seq.end()
    }
}

fn deserialize_merkle_hash<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<[u8; MERKLE_HASH_LENGTH], D::Error> {
    if deserializer.is_human_readable() {
        // JSON's ordinary sequence type error unescapes a string to format the diagnostic.
        // Inspect the raw token first, including strings injected as array elements.
        return numeric_node(deserializer);
    }
    deserialize_array_exact::<D, MERKLE_HASH_LENGTH>(deserializer)
}

// serde_json lends the raw token for slices and supplies an owned token for readers.
// Other human-readable deserializers pass through the newtype to the sequence visitor.
fn numeric_node<'de, D: Deserializer<'de>>(d: D) -> Result<[u8; MERKLE_HASH_LENGTH], D::Error> {
    struct Node;
    impl<'de> Visitor<'de> for Node {
        type Value = [u8; MERKLE_HASH_LENGTH];

        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("a numeric array of exactly 64 bytes")
        }

        fn visit_newtype_struct<D: Deserializer<'de>>(self, d: D) -> Result<Self::Value, D::Error> {
            d.deserialize_seq(self)
        }

        fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
            let mut out = [0; MERKLE_HASH_LENGTH];
            for (i, byte) in out.iter_mut().enumerate() {
                *byte = seq
                    .next_element()?
                    .ok_or_else(|| de::Error::invalid_length(i, &self))?;
            }
            if seq.next_element::<u8>()?.is_some() {
                return Err(de::Error::invalid_length(MERKLE_HASH_LENGTH + 1, &self));
            }
            Ok(out)
        }

        fn visit_map<A: de::MapAccess<'de>>(self, mut raw: A) -> Result<Self::Value, A::Error> {
            raw.next_key::<de::IgnoredAny>()?
                .ok_or_else(|| de::Error::custom("missing raw node"))?;
            raw.next_value_seed(self)
        }

        fn visit_str<E: de::Error>(self, token: &str) -> Result<Self::Value, E> {
            if !token.starts_with('[') || token.contains('"') {
                return Err(E::custom("Merkle sibling must be a numeric array"));
            }
            serde::Deserializer::deserialize_seq(
                &mut serde_json::Deserializer::from_str(token),
                self,
            )
            .map_err(E::custom)
        }
    }
    impl<'de> de::DeserializeSeed<'de> for Node {
        type Value = [u8; MERKLE_HASH_LENGTH];
        fn deserialize<D: Deserializer<'de>>(self, d: D) -> Result<Self::Value, D::Error> {
            d.deserialize_str(self)
        }
    }
    d.deserialize_newtype_struct("$serde_json::private::RawValue", Node)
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

#[derive(Serialize)]
#[serde(rename = "MerkleProofWire")]
struct MerkleProofWireRef<'a> {
    leaf_index: u32,
    leaf_count: u32,
    siblings: MerkleNodesRef<'a>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct MerkleProofWire {
    leaf_index: u32,
    leaf_count: u32,
    #[serde(deserialize_with = "deserialize_bounded_siblings")]
    siblings: Vec<MerkleNodeWire>,
}

impl Serialize for OpkMerkleProof {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        MerkleProofWireRef {
            leaf_index: self.leaf_index,
            leaf_count: self.leaf_count,
            siblings: MerkleNodesRef(&self.siblings),
        }
        .serialize(serializer)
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
