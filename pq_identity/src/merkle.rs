//! Exact RFC 9162 Merkle Tree Hash (`SHA-512`, unbalanced, zero padding) for One-Time Prekey
//! (OPK) batches, plus canonical `spk_id`, `opk_id`, and prekey signing-input helpers.

use sha2::{Digest, Sha512};
use subtle::ConstantTimeEq;

use crate::{AccountId, Error, OpPublicKey, Result};

/// Length in bytes of an `ML-KEM-1024` encapsulation key.
pub const ML_KEM_1024_EK_LENGTH: usize = 1_568;

/// Length in bytes of `spk_id` and `opk_id` (`SHA-512`).
pub const PREKEY_ID_LENGTH: usize = 64;

/// Length in bytes of each RFC 9162 Merkle leaf/internal node hash (`SHA-512`).
pub const MERKLE_HASH_LENGTH: usize = 64;

/// Maximum number of OPKs per signed batch (`1 <= N <= 64`, max proof depth = `6`).
pub const MAX_OPK_BATCH_SIZE: usize = 64;

/// Maximum RFC 9162 inclusion proof depth for `MAX_OPK_BATCH_SIZE` (`log2(64) = 6` siblings).
pub const MAX_OPK_MERKLE_DEPTH: usize = 6;

/// RFC 9162 leaf domain prefix byte (`0x00`).
pub const MERKLE_LEAF_PREFIX: u8 = 0x00;

/// RFC 9162 internal node domain prefix byte (`0x01`).
pub const MERKLE_NODE_PREFIX: u8 = 0x01;

/// Domain separator for `spk_id = SHA-512(b"pqake.v3/spk-id\0" || spk_ek[1568])`.
pub const SPK_ID_DOMAIN: &[u8] = b"pqake.v3/spk-id\0";

/// Domain separator for `opk_id = SHA-512(b"pqake.v3/opk-id\0" || opk_ek[1568])`.
pub const OPK_ID_DOMAIN: &[u8] = b"pqake.v3/opk-id\0";

/// FIPS 204 `ML-DSA-87` context string for signing a Signed Prekey (`SPK`).
pub const SPK_SIGN_CONTEXT: &[u8] = b"pqake.v3/spk";

/// FIPS 204 `ML-DSA-87` context string for signing an OPK batch Merkle root.
pub const OPK_BATCH_SIGN_CONTEXT: &[u8] = b"pqake.v3/opk-batch";

/// Exact byte length of canonical SPK signing input:
/// `account_id[32] || u64be(generation) || spk_id[64] || spk_ek[1568]`.
pub const SPK_SIGNING_BYTES_LENGTH: usize = 32 + 8 + PREKEY_ID_LENGTH + ML_KEM_1024_EK_LENGTH;

/// Exact byte length of canonical OPK batch signing input:
/// `account_id[32] || u64be(generation) || u64be(batch_id) || u32be(leaf_count) || merkle_root[64]`.
pub const OPK_BATCH_SIGNING_BYTES_LENGTH: usize = 32 + 8 + 8 + 4 + MERKLE_HASH_LENGTH;

const _: () = {
    assert!(SPK_SIGNING_BYTES_LENGTH == 1_672);
    assert!(OPK_BATCH_SIGNING_BYTES_LENGTH == 116);
    assert!((1usize << MAX_OPK_MERKLE_DEPTH) == MAX_OPK_BATCH_SIZE);
};

/// The immutable fields signed together for one OPK batch.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BatchDescriptor {
    /// Signed prekey generation containing this batch.
    pub generation: u64,
    /// Batch identifier within the generation.
    pub batch_id: u64,
    /// Original number of leaves.
    pub leaf_count: u32,
    /// RFC 9162 root of the original ordered leaves.
    pub merkle_root: [u8; MERKLE_HASH_LENGTH],
}

impl BatchDescriptor {
    /// Canonical operational signing input for this account and batch.
    #[must_use]
    pub fn signing_bytes(&self, account: &AccountId) -> [u8; OPK_BATCH_SIGNING_BYTES_LENGTH] {
        opk_batch_signing_bytes(
            account,
            self.generation,
            self.batch_id,
            self.leaf_count,
            &self.merkle_root,
        )
    }
}

/// Role-independent SHA-512 inventory fingerprint of an encoded ML-KEM-1024 public key.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct KemFingerprint([u8; 64]);

impl KemFingerprint {
    /// Hash canonical encapsulation-key bytes without an SPK or OPK domain prefix.
    #[must_use]
    pub fn from_ek(ek: &[u8; ML_KEM_1024_EK_LENGTH]) -> Self {
        Self(Sha512::digest(ek).into())
    }

    /// Borrow the 64-byte fingerprint.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8; 64] {
        &self.0
    }
}

/// Compute `spk_id = SHA-512(b"pqake.v3/spk-id\0" || spk_ek[1568])` (`64` bytes).
pub fn spk_id(spk_ek: &[u8]) -> Result<[u8; PREKEY_ID_LENGTH]> {
    if spk_ek.len() != ML_KEM_1024_EK_LENGTH {
        return Err(Error::InvalidKemPublicKey);
    }
    let digest = Sha512::new()
        .chain_update(SPK_ID_DOMAIN)
        .chain_update(spk_ek)
        .finalize();
    let mut out = [0u8; PREKEY_ID_LENGTH];
    out.copy_from_slice(digest.as_slice());
    Ok(out)
}

/// Compute `opk_id = SHA-512(b"pqake.v3/opk-id\0" || opk_ek[1568])` (`64` bytes).
pub fn opk_id(opk_ek: &[u8]) -> Result<[u8; PREKEY_ID_LENGTH]> {
    if opk_ek.len() != ML_KEM_1024_EK_LENGTH {
        return Err(Error::InvalidKemPublicKey);
    }
    let digest = Sha512::new()
        .chain_update(OPK_ID_DOMAIN)
        .chain_update(opk_ek)
        .finalize();
    let mut out = [0u8; PREKEY_ID_LENGTH];
    out.copy_from_slice(digest.as_slice());
    Ok(out)
}

/// Build the canonical 1,672-byte SPK signing message for `ML-DSA-87` with
/// `ctx = b"pqake.v3/spk"`:
///
/// `account_id[32] || u64be(generation) || spk_id[64] || spk_ek[1568]`.
pub fn spk_signing_bytes(
    account_id: &AccountId,
    generation: u64,
    spk_id: &[u8; PREKEY_ID_LENGTH],
    spk_ek: &[u8],
) -> Result<Vec<u8>> {
    if spk_ek.len() != ML_KEM_1024_EK_LENGTH {
        return Err(Error::InvalidKemPublicKey);
    }
    let mut out = Vec::with_capacity(SPK_SIGNING_BYTES_LENGTH);
    out.extend_from_slice(account_id.as_bytes());
    out.extend_from_slice(&generation.to_be_bytes());
    out.extend_from_slice(spk_id);
    out.extend_from_slice(spk_ek);
    debug_assert_eq!(out.len(), SPK_SIGNING_BYTES_LENGTH);
    Ok(out)
}

/// Build the canonical 116-byte OPK batch signing message for `ML-DSA-87` with
/// `ctx = b"pqake.v3/opk-batch"`:
///
/// `account_id[32] || u64be(generation) || u64be(batch_id) || u32be(leaf_count) || merkle_root[64]`.
#[must_use]
pub fn opk_batch_signing_bytes(
    account_id: &AccountId,
    generation: u64,
    batch_id: u64,
    leaf_count: u32,
    merkle_root: &[u8; MERKLE_HASH_LENGTH],
) -> [u8; OPK_BATCH_SIGNING_BYTES_LENGTH] {
    let mut out = [0u8; OPK_BATCH_SIGNING_BYTES_LENGTH];
    out[0..32].copy_from_slice(account_id.as_bytes());
    out[32..40].copy_from_slice(&generation.to_be_bytes());
    out[40..48].copy_from_slice(&batch_id.to_be_bytes());
    out[48..52].copy_from_slice(&leaf_count.to_be_bytes());
    out[52..116].copy_from_slice(merkle_root);
    out
}

/// Compute the RFC 9162 leaf hash for OPK leaf `leaf_index`:
///
/// `MTH([e_i]) = SHA-512(0x00 || u32be(leaf_index) || opk_id[64] || opk_ek[1568])`.
pub fn opk_leaf_hash(
    leaf_index: u32,
    opk_id: &[u8; PREKEY_ID_LENGTH],
    opk_ek: &[u8],
) -> Result<[u8; MERKLE_HASH_LENGTH]> {
    if opk_ek.len() != ML_KEM_1024_EK_LENGTH {
        return Err(Error::InvalidKemPublicKey);
    }
    let digest = Sha512::new()
        .chain_update([MERKLE_LEAF_PREFIX])
        .chain_update(leaf_index.to_be_bytes())
        .chain_update(opk_id)
        .chain_update(opk_ek)
        .finalize();
    let mut out = [0u8; MERKLE_HASH_LENGTH];
    out.copy_from_slice(digest.as_slice());
    Ok(out)
}

/// Compute `(opk_id, leaf_hash)` for an OPK encapsulation key at `leaf_index`.
pub fn opk_leaf_hash_from_ek(
    leaf_index: u32,
    opk_ek: &[u8],
) -> Result<([u8; PREKEY_ID_LENGTH], [u8; MERKLE_HASH_LENGTH])> {
    let id = opk_id(opk_ek)?;
    let leaf = opk_leaf_hash(leaf_index, &id, opk_ek)?;
    Ok((id, leaf))
}

/// Compute the RFC 9162 internal node hash:
///
/// `SHA-512(0x01 || left[64] || right[64])`.
#[must_use]
pub fn merkle_node_hash(
    left: &[u8; MERKLE_HASH_LENGTH],
    right: &[u8; MERKLE_HASH_LENGTH],
) -> [u8; MERKLE_HASH_LENGTH] {
    let digest = Sha512::new()
        .chain_update([MERKLE_NODE_PREFIX])
        .chain_update(left)
        .chain_update(right)
        .finalize();
    let mut out = [0u8; MERKLE_HASH_LENGTH];
    out.copy_from_slice(digest.as_slice());
    out
}

/// Largest power of two strictly less than `n` (requires `n >= 2`).
#[inline]
const fn largest_power_of_two_less_than(n: usize) -> usize {
    debug_assert!(n >= 2);
    1usize << (n - 1).ilog2()
}

/// Compute the exact RFC 9162 Merkle inclusion proof length for `(leaf_index, leaf_count)`.
///
/// Enforces `1 <= leaf_count <= MAX_OPK_BATCH_SIZE` (`64`) and `leaf_index < leaf_count`.
/// For `leaf_count == 1`, returns `Ok(0)`.
pub fn expected_proof_len(leaf_index: u32, leaf_count: u32) -> Result<usize> {
    let n = leaf_count as usize;
    if n == 0 || n > MAX_OPK_BATCH_SIZE {
        return Err(Error::InvalidMerkleBatchSize(n));
    }
    if leaf_index >= leaf_count {
        return Err(Error::InvalidMerkleLeafIndex {
            leaf_index,
            leaf_count,
        });
    }
    let mut m = leaf_index as usize;
    let mut rem = n;
    let mut depth = 0usize;
    while rem > 1 {
        let k = largest_power_of_two_less_than(rem);
        depth += 1;
        if m < k {
            rem = k;
        } else {
            m -= k;
            rem -= k;
        }
    }
    Ok(depth)
}

/// Recursive RFC 9162 §2.1.1 Merkle Tree Hash over precomputed `leaves` (`1 <= leaves.len() <= 64`).
fn mth_recursive(leaves: &[[u8; MERKLE_HASH_LENGTH]]) -> [u8; MERKLE_HASH_LENGTH] {
    let n = leaves.len();
    debug_assert!(n >= 1);
    if n == 1 {
        return leaves[0];
    }
    let k = largest_power_of_two_less_than(n);
    let left = mth_recursive(&leaves[..k]);
    let right = mth_recursive(&leaves[k..]);
    merkle_node_hash(&left, &right)
}

/// Compute the RFC 9162 Merkle root directly from `1..=64` precomputed leaf hashes.
pub fn mth_from_leaf_hashes(
    leaves: &[[u8; MERKLE_HASH_LENGTH]],
) -> Result<[u8; MERKLE_HASH_LENGTH]> {
    if leaves.is_empty() || leaves.len() > MAX_OPK_BATCH_SIZE {
        return Err(Error::InvalidMerkleBatchSize(leaves.len()));
    }
    Ok(mth_recursive(leaves))
}

/// Build an RFC 9162 §2.1.3.1 inclusion path (`PATH(m, D[n])`) in leaf-to-root order.
fn path_recursive(
    m: usize,
    leaves: &[[u8; MERKLE_HASH_LENGTH]],
    out: &mut Vec<[u8; MERKLE_HASH_LENGTH]>,
) {
    let n = leaves.len();
    debug_assert!(m < n);
    if n == 1 {
        return;
    }
    let k = largest_power_of_two_less_than(n);
    if m < k {
        path_recursive(m, &leaves[..k], out);
        out.push(mth_recursive(&leaves[k..]));
    } else {
        path_recursive(m - k, &leaves[k..], out);
        out.push(mth_recursive(&leaves[..k]));
    }
}

/// Walk an RFC 9162 inclusion path from `leaf_hash` up to the root using the exact split recursion.
fn root_from_proof_recursive(
    leaf_hash: &[u8; MERKLE_HASH_LENGTH],
    m: usize,
    n: usize,
    siblings: &[[u8; MERKLE_HASH_LENGTH]],
) -> [u8; MERKLE_HASH_LENGTH] {
    debug_assert!(m < n);
    if n == 1 {
        debug_assert!(siblings.is_empty());
        return *leaf_hash;
    }
    let k = largest_power_of_two_less_than(n);
    let (&sibling, rest) = siblings
        .split_last()
        .expect("proof length already verified against expected_proof_len");
    if m < k {
        let left = root_from_proof_recursive(leaf_hash, m, k, rest);
        merkle_node_hash(&left, &sibling)
    } else {
        let right = root_from_proof_recursive(leaf_hash, m - k, n - k, rest);
        merkle_node_hash(&sibling, &right)
    }
}

/// Exact RFC 9162 `SHA-512` Merkle tree for an OPK batch (`1 <= N <= 64`).
///
/// Retaining the immutable `leaf_hashes` (`N × 64 B`) allows a relay / Durable Object to produce
/// valid inclusion proofs for every remaining leaf even after other leaves in the batch have been
/// claimed and deleted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpkMerkleTree {
    leaf_hashes: Vec<[u8; MERKLE_HASH_LENGTH]>,
    root: [u8; MERKLE_HASH_LENGTH],
}

impl OpkMerkleTree {
    /// Build an [`OpkMerkleTree`] from `1..=64` raw `ML-KEM-1024` OPK encapsulation keys
    /// (`1,568` bytes each).
    pub fn from_opk_eks<T: AsRef<[u8]>>(opk_eks: &[T]) -> Result<Self> {
        if opk_eks.is_empty() || opk_eks.len() > MAX_OPK_BATCH_SIZE {
            return Err(Error::InvalidMerkleBatchSize(opk_eks.len()));
        }
        let mut leaf_hashes = Vec::with_capacity(opk_eks.len());
        for (idx, ek) in opk_eks.iter().enumerate() {
            let leaf_index = u32::try_from(idx).expect("idx < 64 fits in u32");
            let (_, leaf) = opk_leaf_hash_from_ek(leaf_index, ek.as_ref())?;
            leaf_hashes.push(leaf);
        }
        let root = mth_recursive(&leaf_hashes);
        Ok(Self { leaf_hashes, root })
    }

    /// Reconstruct an [`OpkMerkleTree`] directly from `1..=64` persisted immutable leaf hashes
    /// (`N × 64` bytes).
    pub fn from_leaf_hashes(leaf_hashes: Vec<[u8; MERKLE_HASH_LENGTH]>) -> Result<Self> {
        let root = mth_from_leaf_hashes(&leaf_hashes)?;
        Ok(Self { leaf_hashes, root })
    }

    /// Number of leaves in this batch (`1..=64`).
    #[must_use]
    pub fn leaf_count(&self) -> u32 {
        u32::try_from(self.leaf_hashes.len()).expect("leaf_count <= 64 fits in u32")
    }

    /// Borrow the immutable leaf hashes (`N × 64 B`).
    #[must_use]
    pub fn leaf_hashes(&self) -> &[[u8; MERKLE_HASH_LENGTH]] {
        &self.leaf_hashes
    }

    /// Return the 64-byte RFC 9162 Merkle root.
    #[must_use]
    pub const fn root(&self) -> [u8; MERKLE_HASH_LENGTH] {
        self.root
    }

    /// Generate the RFC 9162 inclusion proof for `leaf_index` (`0 <= leaf_index < leaf_count`).
    ///
    /// For `leaf_count == 1`, returns an empty sibling list (`siblings = []`).
    pub fn proof(&self, leaf_index: u32) -> Result<OpkMerkleProof> {
        let leaf_count = self.leaf_count();
        let depth = expected_proof_len(leaf_index, leaf_count)?;
        let mut siblings = Vec::with_capacity(depth);
        path_recursive(leaf_index as usize, &self.leaf_hashes, &mut siblings);
        debug_assert_eq!(siblings.len(), depth);
        Ok(OpkMerkleProof {
            leaf_index,
            leaf_count,
            siblings,
        })
    }
}

/// RFC 9162 Merkle inclusion proof for a single OPK within a signed batch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpkMerkleProof {
    /// 0-based leaf index within the batch (`0 <= leaf_index < leaf_count`).
    pub leaf_index: u32,
    /// Total number of leaves in the batch (`1 <= leaf_count <= 64`).
    pub leaf_count: u32,
    /// Leaf-to-root sibling hashes (`len == expected_proof_len(leaf_index, leaf_count)`).
    pub siblings: Vec<[u8; MERKLE_HASH_LENGTH]>,
}

impl OpkMerkleProof {
    /// Validate proof structural bounds (`1 <= leaf_count <= 64`, `leaf_index < leaf_count`, and
    /// exact RFC 9162 sibling count for `(leaf_index, leaf_count)`).
    pub fn validate_shape(&self) -> Result<()> {
        let expected = expected_proof_len(self.leaf_index, self.leaf_count)?;
        if self.siblings.len() != expected {
            return Err(Error::InvalidMerkleProofLength {
                expected,
                actual: self.siblings.len(),
            });
        }
        Ok(())
    }

    /// Recompute the RFC 9162 Merkle root from a precomputed `leaf_hash`.
    pub fn compute_root_from_leaf_hash(
        &self,
        leaf_hash: &[u8; MERKLE_HASH_LENGTH],
    ) -> Result<[u8; MERKLE_HASH_LENGTH]> {
        self.validate_shape()?;
        Ok(root_from_proof_recursive(
            leaf_hash,
            self.leaf_index as usize,
            self.leaf_count as usize,
            &self.siblings,
        ))
    }

    /// Verify that `leaf_hash` is included at `self.leaf_index` in a tree of `self.leaf_count`
    /// leaves with root `expected_root`.
    pub fn verify_leaf_hash(
        &self,
        leaf_hash: &[u8; MERKLE_HASH_LENGTH],
        expected_root: &[u8; MERKLE_HASH_LENGTH],
    ) -> Result<()> {
        let computed = self.compute_root_from_leaf_hash(leaf_hash)?;
        if !bool::from(computed.as_slice().ct_eq(expected_root.as_slice())) {
            return Err(Error::InvalidMerkleProof);
        }
        Ok(())
    }

    /// Verify that `opk_ek` (1,568 bytes) is included at `self.leaf_index` under `expected_root`.
    ///
    /// Recomputes `opk_id = SHA-512(b"pqake.v3/opk-id\0" || opk_ek)`, optionally checks equality
    /// against `expected_opk_id`, validates exact RFC 9162 proof depth, walks the proof to the
    /// root, and returns the recomputed `opk_id`.
    pub fn verify_opk(
        &self,
        opk_ek: &[u8],
        expected_opk_id: Option<&[u8; PREKEY_ID_LENGTH]>,
        expected_root: &[u8; MERKLE_HASH_LENGTH],
    ) -> Result<[u8; PREKEY_ID_LENGTH]> {
        self.validate_shape()?;
        let computed_id = opk_id(opk_ek)?;
        if let Some(declared) = expected_opk_id
            && !bool::from(computed_id.as_slice().ct_eq(declared.as_slice()))
        {
            return Err(Error::OpkIdMismatch);
        }
        let leaf = opk_leaf_hash(self.leaf_index, &computed_id, opk_ek)?;
        self.verify_leaf_hash(&leaf, expected_root)?;
        Ok(computed_id)
    }
}

/// Complete `ClaimBundleV3` OPK batch verification helper:
///
/// 1. Validates proof shape (`1 <= leaf_count <= 64`, `leaf_index < leaf_count`, exact RFC 9162
///    depth).
/// 2. Recomputes `opk_id` from `opk_ek` (verifying `expected_opk_id` if provided) and walks the
///    Merkle proof to compute `merkle_root`.
/// 3. Verifies `batch_signature` (`ML-DSA-87`, `ctx = b"pqake.v3/opk-batch"`) over
///    `account_id || u64be(generation) || u64be(batch_id) || u32be(leaf_count) || merkle_root`.
///
/// Returns `(opk_id, merkle_root)` on success.
#[allow(clippy::too_many_arguments)]
pub fn verify_opk_batch_claim(
    op_pk: &OpPublicKey,
    account_id: &AccountId,
    generation: u64,
    batch_id: u64,
    opk_ek: &[u8],
    expected_opk_id: Option<&[u8; PREKEY_ID_LENGTH]>,
    proof: &OpkMerkleProof,
    batch_signature: &[u8],
) -> Result<([u8; PREKEY_ID_LENGTH], [u8; MERKLE_HASH_LENGTH])> {
    proof.validate_shape()?;
    let computed_id = opk_id(opk_ek)?;
    if let Some(declared) = expected_opk_id
        && !bool::from(computed_id.as_slice().ct_eq(declared.as_slice()))
    {
        return Err(Error::OpkIdMismatch);
    }
    let leaf = opk_leaf_hash(proof.leaf_index, &computed_id, opk_ek)?;
    let merkle_root = proof.compute_root_from_leaf_hash(&leaf)?;
    let signing_input = opk_batch_signing_bytes(
        account_id,
        generation,
        batch_id,
        proof.leaf_count,
        &merkle_root,
    );
    op_pk.verify(OPK_BATCH_SIGN_CONTEXT, &signing_input, batch_signature)?;
    Ok((computed_id, merkle_root))
}
