//! Pure post-quantum v3 handshake wire types, key schedule (`TH_pre`, `HKDF-SHA512`, `AD`),
//! encrypted sender authentication (`TH_full`, [`InitialInnerPayload`]), and prekey bundle
//! verification.

use core::fmt;

use hkdf::Hkdf;
use pq_identity::{
    AccountId, CERT_DIGEST_LENGTH, DelegationCert, MAX_OPK_BATCH_SIZE, MAX_SAFE_INTEGER,
    MERKLE_HASH_LENGTH, OP_SIGNATURE_LENGTH, OPK_BATCH_SIGN_CONTEXT, OpPublicKey, OpSecretKey,
    OpSignature, OpkMerkleProof, OpkMerkleTree, PREKEY_ID_LENGTH, RootPublicKey, SPK_SIGN_CONTEXT,
    opk_batch_signing_bytes, opk_id, opk_leaf_hash_from_ek, spk_id, spk_signing_bytes,
    verify_opk_batch_claim,
};
use sha2::{Digest, Sha512};
use subtle::ConstantTimeEq;
use zeroize::{ZeroizeOnDrop, Zeroizing};

use crate::{
    ASSOCIATED_DATA_LENGTH, ErrorKind, HANDSHAKE_ID_DOMAIN, HANDSHAKE_ID_LENGTH, HANDSHAKE_VERSION,
    HKDF_INFO_CK_A1, HKDF_INFO_HK_A1, HKDF_INFO_NHK_B1, HKDF_INFO_RK0, HKDF_INFO_WT_INIT,
    HKDF_INFO_WT_RESP, INITIAL_INNER_HEADER_LENGTH, INITIATOR_AUTH_CONTEXT, KEY_LENGTH,
    MANIFEST_DIGEST_LENGTH, MAX_AUDIENCE_LENGTH, MAX_INITIAL_INNER_ENCODED_LEN,
    MAX_USER_PAYLOAD_LEN, ML_KEM_1024_CT_LENGTH, ML_KEM_1024_EK_LENGTH, ML_KEM_1024_SEED_LENGTH,
    ML_KEM_1024_SS_LENGTH, PrekeyId, REPLAY_DIGEST_LENGTH, Result, TH_FULL_DOMAIN, TH_PRE_DOMAIN,
    TRANSCRIPT_HASH_LENGTH, kem,
};

pub(crate) fn validate_audience(audience: &str) -> Result<()> {
    if audience.is_empty() || audience.len() > MAX_AUDIENCE_LENGTH {
        return Err(ErrorKind::InvalidAudience.into());
    }
    Ok(())
}

pub(crate) fn validate_seq(value: u64) -> Result<()> {
    if value == 0 || value > MAX_SAFE_INTEGER {
        return Err(ErrorKind::MalformedState.into());
    }
    Ok(())
}

/// Compute the deterministic 32-byte handshake identifier:
///
/// `handshake_id = SHA-512(b"pqake.v3/hid\0" || ct_spk[1568] || has_opk_u8 || ct_opk)[..32]`.
#[must_use]
pub fn compute_handshake_id(
    ct_spk: &[u8; ML_KEM_1024_CT_LENGTH],
    ct_opk: Option<&[u8; ML_KEM_1024_CT_LENGTH]>,
) -> [u8; HANDSHAKE_ID_LENGTH] {
    let mut h = Sha512::new();
    h.update(HANDSHAKE_ID_DOMAIN);
    h.update(ct_spk.as_slice());
    match ct_opk {
        Some(ct) => {
            h.update([1u8]);
            h.update(ct.as_slice());
        }
        None => {
            h.update([0u8]);
        }
    }
    let digest = h.finalize();
    let mut out = [0u8; HANDSHAKE_ID_LENGTH];
    out.copy_from_slice(&digest[..HANDSHAKE_ID_LENGTH]);
    out
}

/// Compute the 64-byte SPK-only replay digest: `SHA-512(ct_spk)`.
#[must_use]
pub fn compute_spk_replay_digest(
    ct_spk: &[u8; ML_KEM_1024_CT_LENGTH],
) -> [u8; REPLAY_DIGEST_LENGTH] {
    let digest = Sha512::digest(ct_spk.as_slice());
    let mut out = [0u8; REPLAY_DIGEST_LENGTH];
    out.copy_from_slice(digest.as_slice());
    out
}

/// Compute Stage-1 outer bootstrap transcript hash (`TH_pre`, 64 bytes):
///
/// ```text
/// TH_pre = SHA-512(
///   b"pqake.v3/th-pre\0"
///   || len_u32be(audience) || audience
///   || account_id_A[32] || account_id_B[32] || root_pk_B[64]
///   || manifest_digest_B[64]
///   || spk_id[64] || ct_spk[1568]
///   || has_opk_u8 || opk_id[0|64] || ct_opk[0|1568]
///   || ek_A1[1568]
/// )
/// ```
#[allow(clippy::too_many_arguments)]
pub fn compute_th_pre(
    audience: &str,
    account_id_a: &AccountId,
    account_id_b: &AccountId,
    root_pk_b: &RootPublicKey,
    manifest_digest_b: &[u8; MANIFEST_DIGEST_LENGTH],
    spk_id_b: &PrekeyId,
    ct_spk: &[u8; ML_KEM_1024_CT_LENGTH],
    opk: Option<(&PrekeyId, &[u8; ML_KEM_1024_CT_LENGTH])>,
    ek_a1: &[u8; ML_KEM_1024_EK_LENGTH],
) -> Result<[u8; TRANSCRIPT_HASH_LENGTH]> {
    validate_audience(audience)?;
    if root_pk_b.account_id() != *account_id_b {
        return Err(ErrorKind::UnexpectedIdentity.into());
    }
    let audience_len = u32::try_from(audience.len()).map_err(|_| ErrorKind::InvalidAudience)?;
    let mut h = Sha512::new();
    h.update(TH_PRE_DOMAIN);
    h.update(audience_len.to_be_bytes());
    h.update(audience.as_bytes());
    h.update(account_id_a.as_bytes());
    h.update(account_id_b.as_bytes());
    h.update(root_pk_b.as_bytes());
    h.update(manifest_digest_b.as_slice());
    h.update(spk_id_b.as_slice());
    h.update(ct_spk.as_slice());
    match opk {
        Some((id, ct)) => {
            h.update([1u8]);
            h.update(id.as_slice());
            h.update(ct.as_slice());
        }
        None => {
            h.update([0u8]);
        }
    }
    h.update(ek_a1.as_slice());
    let digest = h.finalize();
    let mut out = [0u8; TRANSCRIPT_HASH_LENGTH];
    out.copy_from_slice(digest.as_slice());
    Ok(out)
}

/// Build the role-ordered 128-byte session associated data:
/// `AD = account_id_A[32] || account_id_B[32] || TH_pre[64]`.
#[must_use]
pub fn compute_associated_data(
    account_id_a: &AccountId,
    account_id_b: &AccountId,
    th_pre: &[u8; TRANSCRIPT_HASH_LENGTH],
) -> [u8; ASSOCIATED_DATA_LENGTH] {
    let mut ad = [0u8; ASSOCIATED_DATA_LENGTH];
    ad[0..32].copy_from_slice(account_id_a.as_bytes());
    ad[32..64].copy_from_slice(account_id_b.as_bytes());
    ad[64..128].copy_from_slice(th_pre.as_slice());
    ad
}

/// Compute Stage-2 full sender authentication transcript hash (`TH_full`, 64 bytes):
///
/// ```text
/// TH_full = SHA-512(
///   b"pqake.v3/th-full\0"
///   || TH_pre[64]
///   || u64be(cert_seq_A)
///   || cert_digest_A[64]
///   || SHA-512(user_payload)[64]
/// )
/// ```
pub fn compute_th_full(
    th_pre: &[u8; TRANSCRIPT_HASH_LENGTH],
    cert_seq_a: u64,
    cert_digest_a: &[u8; CERT_DIGEST_LENGTH],
    user_payload: &[u8],
) -> Result<[u8; TRANSCRIPT_HASH_LENGTH]> {
    validate_seq(cert_seq_a)?;
    if user_payload.len() > MAX_USER_PAYLOAD_LEN {
        return Err(ErrorKind::InvalidPayload.into());
    }
    let payload_digest = Sha512::digest(user_payload);
    let mut h = Sha512::new();
    h.update(TH_FULL_DOMAIN);
    h.update(th_pre.as_slice());
    h.update(cert_seq_a.to_be_bytes());
    h.update(cert_digest_a.as_slice());
    h.update(payload_digest.as_slice());
    let digest = h.finalize();
    let mut out = [0u8; TRANSCRIPT_HASH_LENGTH];
    out.copy_from_slice(digest.as_slice());
    Ok(out)
}

/// Derive all Stage-1 session bootstrap keys via `HKDF-SHA512(salt = TH_pre, ikm = ss_spk || ss_opk)`.
pub(crate) fn derive_agreement(
    account_id_a: &AccountId,
    account_id_b: &AccountId,
    handshake_id: [u8; HANDSHAKE_ID_LENGTH],
    th_pre: [u8; TRANSCRIPT_HASH_LENGTH],
    ss_spk: &[u8; ML_KEM_1024_SS_LENGTH],
    ss_opk: Option<&[u8; ML_KEM_1024_SS_LENGTH]>,
) -> Agreement {
    let mut ikm = Zeroizing::new(Vec::with_capacity(
        ML_KEM_1024_SS_LENGTH * if ss_opk.is_some() { 2 } else { 1 },
    ));
    ikm.extend_from_slice(ss_spk.as_slice());
    if let Some(opk_ss) = ss_opk {
        ikm.extend_from_slice(opk_ss.as_slice());
    }

    let hk = Hkdf::<Sha512>::new(Some(&th_pre), ikm.as_slice());
    let expand = |info: &[u8]| -> Zeroizing<[u8; KEY_LENGTH]> {
        let mut out = Zeroizing::new([0u8; KEY_LENGTH]);
        hk.expand(info, out.as_mut_slice())
            .expect("32-byte HKDF-SHA512 output is within bounds");
        out
    };

    let rk_0 = expand(HKDF_INFO_RK0);
    let ck_a1 = expand(HKDF_INFO_CK_A1);
    let hk_a1 = expand(HKDF_INFO_HK_A1);
    let nhk_b1 = expand(HKDF_INFO_NHK_B1);
    let wt_a_to_b = expand(HKDF_INFO_WT_INIT);
    let wt_b_to_a = expand(HKDF_INFO_WT_RESP);
    let associated_data = compute_associated_data(account_id_a, account_id_b, &th_pre);

    Agreement {
        rk_0,
        ck_a1,
        hk_a1,
        nhk_b1,
        wt_a_to_b,
        wt_b_to_a,
        associated_data,
        transcript_hash_pre: th_pre,
        handshake_id,
    }
}

/// Output of the Stage-1 pure-PQC handshake key schedule, identical for Alice and Bob.
///
/// Every secret symmetric key is wrapped in [`Zeroizing`] (zeroized on drop); implementing
/// [`ZeroizeOnDrop`] without a custom `Drop` allows callers to destructure fields by move without
/// cloning secrets while preserving guaranteed zeroization on drop. [`Debug`] redacts all secrets.
pub struct Agreement {
    /// Initial root key `RK_0` (`HKDF-Expand(PRK, b"pqake.v3/rk0\0", 32)`).
    pub rk_0: Zeroizing<[u8; KEY_LENGTH]>,
    /// Alice's Turn-1 sending chain key `CK_A1` (`HKDF-Expand(PRK, b"pqake.v3/ck-a1\0", 32)`).
    pub ck_a1: Zeroizing<[u8; KEY_LENGTH]>,
    /// Alice's Turn-1 header key `HK_A1` (`HKDF-Expand(PRK, b"pqake.v3/hk-a1\0", 32)`).
    pub hk_a1: Zeroizing<[u8; KEY_LENGTH]>,
    /// Bob's first next-header key `NHK_B1` (`HKDF-Expand(PRK, b"pqake.v3/nhk-b1\0", 32)`).
    pub nhk_b1: Zeroizing<[u8; KEY_LENGTH]>,
    /// Directional write token Alice -> Bob (`HKDF-Expand(PRK, b"pqake.v3/wt-init\0", 32)`).
    pub wt_a_to_b: Zeroizing<[u8; KEY_LENGTH]>,
    /// Directional write token Bob -> Alice (`HKDF-Expand(PRK, b"pqake.v3/wt-resp\0", 32)`).
    pub wt_b_to_a: Zeroizing<[u8; KEY_LENGTH]>,
    /// Role-ordered 128-byte session associated data: `account_id_A || account_id_B || TH_pre`.
    pub associated_data: [u8; ASSOCIATED_DATA_LENGTH],
    /// Stage-1 outer bootstrap transcript hash (`TH_pre`, 64 bytes).
    pub transcript_hash_pre: [u8; TRANSCRIPT_HASH_LENGTH],
    /// Deterministic 32-byte handshake identifier (`SHA-512(b"pqake.v3/hid\0" || ...)[..32]`).
    pub handshake_id: [u8; HANDSHAKE_ID_LENGTH],
}

impl ZeroizeOnDrop for Agreement {}

impl fmt::Debug for Agreement {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Agreement")
            .field("handshake_id", &self.handshake_id)
            .finish_non_exhaustive()
    }
}

/// Signed Prekey (`ML-KEM-1024`) published in a `CapabilityManifestV3` / `ClaimBundleV3`.
#[derive(Clone, PartialEq, Eq)]
pub struct PublishedSpk {
    /// Strictly positive monotonic SPK generation counter (`1..=MAX_SAFE_INTEGER`).
    pub generation: u64,
    /// `spk_id = SHA-512(b"pqake.v3/spk-id\0" || spk_ek[1568])` (`64` bytes).
    pub spk_id: PrekeyId,
    /// `ML-KEM-1024` encapsulation key (`1,568` bytes).
    pub spk_ek: Box<[u8; ML_KEM_1024_EK_LENGTH]>,
    /// `ML-DSA-87` signature (`ctx = b"pqake.v3/spk"`) over
    /// `account_id[32] || u64be(generation) || spk_id[64] || spk_ek[1568]`.
    pub signature: OpSignature,
}

impl PublishedSpk {
    /// Verify `generation` bounds, FIPS 203 `spk_ek` validity, `spk_id` derivation, and the
    /// `ML-DSA-87` signature under `op_pk` for `account_id`.
    pub fn verify(&self, op_pk: &OpPublicKey, account_id: &AccountId) -> Result<()> {
        validate_seq(self.generation)?;
        kem::validate_ek(self.spk_ek.as_slice())?;
        let computed_id = spk_id(self.spk_ek.as_slice())?;
        if !bool::from(computed_id.as_slice().ct_eq(self.spk_id.as_slice())) {
            return Err(ErrorKind::InvalidPublicKey.into());
        }
        let msg = spk_signing_bytes(
            account_id,
            self.generation,
            &computed_id,
            self.spk_ek.as_slice(),
        )?;
        op_pk.verify(SPK_SIGN_CONTEXT, &msg, self.signature.as_slice())?;
        Ok(())
    }
}

impl fmt::Debug for PublishedSpk {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PublishedSpk")
            .field("generation", &self.generation)
            .field("spk_id_prefix", &&self.spk_id[..8])
            .finish_non_exhaustive()
    }
}

/// One public OPK leaf within a published [`PublishedOpkBatch`].
#[derive(Clone, PartialEq, Eq)]
pub struct PublishedOpkLeaf {
    /// 0-based leaf index within the batch (`0 <= leaf_index < leaf_count`).
    pub leaf_index: u32,
    /// `opk_id = SHA-512(b"pqake.v3/opk-id\0" || opk_ek[1568])` (`64` bytes).
    pub opk_id: PrekeyId,
    /// `ML-KEM-1024` encapsulation key (`1,568` bytes).
    pub opk_ek: Box<[u8; ML_KEM_1024_EK_LENGTH]>,
}

impl fmt::Debug for PublishedOpkLeaf {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PublishedOpkLeaf")
            .field("leaf_index", &self.leaf_index)
            .field("opk_id_prefix", &&self.opk_id[..8])
            .finish_non_exhaustive()
    }
}

/// A newly minted `1..=64` OPK batch signed with a single `ML-DSA-87` signature over its
/// RFC 9162 `SHA-512` Merkle root, ready for `PublishV3` or `RefillPrekeysV3`.
#[derive(Clone, PartialEq, Eq)]
pub struct PublishedOpkBatch {
    /// SPK generation to which this OPK batch belongs (`1..=MAX_SAFE_INTEGER`).
    pub generation: u64,
    /// Strictly positive monotonic batch identifier (`1..=MAX_SAFE_INTEGER`).
    pub batch_id: u64,
    /// Number of leaves (`1 <= leaf_count <= 64`).
    pub leaf_count: u32,
    /// 64-byte RFC 9162 `SHA-512` Merkle root.
    pub merkle_root: [u8; MERKLE_HASH_LENGTH],
    /// Immutable RFC 9162 leaf hashes (`leaf_count * 64` bytes) for relay proof generation.
    pub leaf_hashes: Vec<[u8; MERKLE_HASH_LENGTH]>,
    /// Public OPK leaves in index order `0..leaf_count`.
    pub opks: Vec<PublishedOpkLeaf>,
    /// Single `ML-DSA-87` signature (`ctx = b"pqake.v3/opk-batch"`) over
    /// `account_id[32] || u64be(generation) || u64be(batch_id) || u32be(leaf_count) || merkle_root[64]`.
    pub batch_signature: OpSignature,
}

impl PublishedOpkBatch {
    /// Verify batch bounds, every leaf's FIPS 203 `opk_ek` & `opk_id` & RFC 9162 leaf hash,
    /// recompute `merkle_root`, and verify `batch_signature` under `op_pk`.
    pub fn verify(&self, op_pk: &OpPublicKey, account_id: &AccountId) -> Result<()> {
        validate_seq(self.generation)?;
        validate_seq(self.batch_id)?;
        let n = self.leaf_count as usize;
        if n == 0 || n > MAX_OPK_BATCH_SIZE {
            return Err(ErrorKind::InvalidBatchSize.into());
        }
        if self.opks.len() != n || self.leaf_hashes.len() != n {
            return Err(ErrorKind::InvalidMerkleProof.into());
        }
        let mut recomputed_leaves = Vec::with_capacity(n);
        for (idx, leaf) in self.opks.iter().enumerate() {
            let expected_idx = u32::try_from(idx).expect("idx < 64 fits in u32");
            if leaf.leaf_index != expected_idx {
                return Err(ErrorKind::InvalidMerkleProof.into());
            }
            kem::validate_ek(leaf.opk_ek.as_slice())?;
            let (computed_id, computed_leaf_hash) =
                opk_leaf_hash_from_ek(expected_idx, leaf.opk_ek.as_slice())?;
            if !bool::from(computed_id.as_slice().ct_eq(leaf.opk_id.as_slice())) {
                return Err(ErrorKind::InvalidMerkleProof.into());
            }
            if !bool::from(
                computed_leaf_hash
                    .as_slice()
                    .ct_eq(self.leaf_hashes[idx].as_slice()),
            ) {
                return Err(ErrorKind::InvalidMerkleProof.into());
            }
            recomputed_leaves.push(computed_leaf_hash);
        }
        let tree = OpkMerkleTree::from_leaf_hashes(recomputed_leaves)?;
        if !bool::from(tree.root().as_slice().ct_eq(self.merkle_root.as_slice())) {
            return Err(ErrorKind::InvalidMerkleProof.into());
        }
        let signing_input = opk_batch_signing_bytes(
            account_id,
            self.generation,
            self.batch_id,
            self.leaf_count,
            &self.merkle_root,
        );
        op_pk.verify(
            OPK_BATCH_SIGN_CONTEXT,
            &signing_input,
            self.batch_signature.as_slice(),
        )?;
        Ok(())
    }
}

impl fmt::Debug for PublishedOpkBatch {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PublishedOpkBatch")
            .field("generation", &self.generation)
            .field("batch_id", &self.batch_id)
            .field("leaf_count", &self.leaf_count)
            .finish_non_exhaustive()
    }
}

/// Output of minting a new prekey generation on Bob's device (`SPK` + optional initial OPK batch).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PublishedGeneration {
    /// Newly generated and signed `ML-KEM-1024` SPK.
    pub spk: PublishedSpk,
    /// Optional initial OPK batch (`Some` when `opk_count in 1..=64`, `None` when `opk_count == 0`).
    pub opk_batch: Option<PublishedOpkBatch>,
}

/// Re-signed OPK batch root emitted during `DelegationCert` operational-key rotation so `PublishV3`
/// can atomically swap every outstanding batch signature without changing `generation` or `batch_id`.
#[derive(Clone, PartialEq, Eq)]
pub struct ResignedOpkBatch {
    /// Existing generation number (unchanged across `op_sk` rotation).
    pub generation: u64,
    /// Existing monotonic batch identifier (unchanged).
    pub batch_id: u64,
    /// Original batch leaf count (`1..=64`, unchanged).
    pub leaf_count: u32,
    /// Immutable 64-byte RFC 9162 Merkle root (unchanged).
    pub merkle_root: [u8; MERKLE_HASH_LENGTH],
    /// Fresh `ML-DSA-87` signature under the rotated `op_sk` (`ctx = b"pqake.v3/opk-batch"`).
    pub batch_signature: OpSignature,
}

impl ResignedOpkBatch {
    /// Verify that `batch_signature` validates under `op_pk` for `(account_id, generation, batch_id, leaf_count, merkle_root)`.
    pub fn verify(&self, op_pk: &OpPublicKey, account_id: &AccountId) -> Result<()> {
        validate_seq(self.generation)?;
        validate_seq(self.batch_id)?;
        let n = self.leaf_count as usize;
        if n == 0 || n > MAX_OPK_BATCH_SIZE {
            return Err(ErrorKind::InvalidBatchSize.into());
        }
        let signing_input = opk_batch_signing_bytes(
            account_id,
            self.generation,
            self.batch_id,
            self.leaf_count,
            &self.merkle_root,
        );
        op_pk.verify(
            OPK_BATCH_SIGN_CONTEXT,
            &signing_input,
            self.batch_signature.as_slice(),
        )?;
        Ok(())
    }
}

impl fmt::Debug for ResignedOpkBatch {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ResignedOpkBatch")
            .field("generation", &self.generation)
            .field("batch_id", &self.batch_id)
            .field("leaf_count", &self.leaf_count)
            .finish_non_exhaustive()
    }
}

/// Complete set of prekey re-signatures required on `PublishV3` during operational-key rotation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RotationResignature {
    /// Active SPK re-signed under the new `op_sk` (same `generation` and `spk_ek`).
    pub spk: PublishedSpk,
    /// Every outstanding OPK batch root in the active generation re-signed under the new `op_sk`.
    pub opk_batches: Vec<ResignedOpkBatch>,
}

/// One claimed OPK with its RFC 9162 Merkle inclusion proof and signed batch signature, as
/// returned in `ClaimBundleV3`.
#[derive(Clone, PartialEq, Eq)]
pub struct ClaimedOpk {
    /// Batch identifier (`1..=MAX_SAFE_INTEGER`).
    pub batch_id: u64,
    /// Declared 64-byte `opk_id = SHA-512(b"pqake.v3/opk-id\0" || opk_ek)`.
    pub opk_id: PrekeyId,
    /// `ML-KEM-1024` encapsulation key (`1,568` bytes).
    pub opk_ek: Box<[u8; ML_KEM_1024_EK_LENGTH]>,
    /// Exact RFC 9162 inclusion proof (`1 <= leaf_count <= 64`, `leaf_index < leaf_count`, exact depth).
    pub proof: OpkMerkleProof,
    /// `ML-DSA-87` batch signature (`ctx = b"pqake.v3/opk-batch"`).
    pub batch_signature: OpSignature,
}

impl ClaimedOpk {
    /// Strictly verify `ClaimBundleV3` OPK fields:
    ///
    /// - `1 <= batch_id <= MAX_SAFE_INTEGER` and `1 <= generation <= MAX_SAFE_INTEGER`,
    /// - FIPS 203 validity of `opk_ek`,
    /// - `1 <= leaf_count <= 64`, `leaf_index < leaf_count`, exact RFC 9162 proof depth,
    /// - recomputed `opk_id` matches `self.opk_id`,
    /// - walking the Merkle proof yields `merkle_root`,
    /// - `batch_signature` verifies under `op_pk` with `(account_id, generation, batch_id, leaf_count, merkle_root)`.
    ///
    /// Returns the verified 64-byte `merkle_root`.
    pub fn verify(
        &self,
        op_pk: &OpPublicKey,
        account_id: &AccountId,
        generation: u64,
    ) -> Result<[u8; MERKLE_HASH_LENGTH]> {
        validate_seq(generation)?;
        validate_seq(self.batch_id)?;
        kem::validate_ek(self.opk_ek.as_slice())?;
        let (_verified_id, merkle_root) = verify_opk_batch_claim(
            op_pk,
            account_id,
            generation,
            self.batch_id,
            self.opk_ek.as_slice(),
            Some(&self.opk_id),
            &self.proof,
            self.batch_signature.as_slice(),
        )?;
        Ok(merkle_root)
    }
}

impl fmt::Debug for ClaimedOpk {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ClaimedOpk")
            .field("batch_id", &self.batch_id)
            .field("leaf_index", &self.proof.leaf_index)
            .field("leaf_count", &self.proof.leaf_count)
            .finish_non_exhaustive()
    }
}

/// Untrusted claim fields received from the relay.
#[derive(Clone, PartialEq, Eq)]
pub struct RawPrekeyBundle {
    /// Bob's pinned 64-byte `SLH-DSA-SHA2-256f` root public key.
    pub root_pk: RootPublicKey,
    /// Bob's active `CapabilityManifestV3` generation (`1..=MAX_SAFE_INTEGER`).
    pub generation: u64,
    /// 64-byte `SHA-512` commitment to Bob's verified `CapabilityManifestV3`.
    pub manifest_digest: [u8; MANIFEST_DIGEST_LENGTH],
    /// Bob's active signed prekey (`ML-KEM-1024`).
    pub spk: PublishedSpk,
    /// Optional claimed one-time prekey with its RFC 9162 Merkle proof and batch signature.
    pub opk: Option<ClaimedOpk>,
}

impl RawPrekeyBundle {
    /// Authenticate every claim against the manifest and its root-certified operational key.
    pub fn verify(
        self,
        manifest: &pq_identity::manifest::VerifiedManifest<'_>,
    ) -> Result<VerifiedBundle> {
        let cert = manifest.cert();
        let body = manifest.body();
        if &self.root_pk != cert.root_pk() {
            return Err(ErrorKind::UnexpectedIdentity.into());
        }
        if self.generation != body.generation
            || self.spk.generation != body.generation
            || self.spk.spk_id != body.spk_id
            || &self.manifest_digest != manifest.digest()
        {
            return Err(ErrorKind::InvalidSignature.into());
        }
        self.spk.verify(cert.op_pk(), cert.account_id())?;
        let opk_root = self
            .opk
            .as_ref()
            .map(|opk| {
                if pq_identity::KemFingerprint::from_ek(&self.spk.spk_ek)
                    == pq_identity::KemFingerprint::from_ek(&opk.opk_ek)
                {
                    return Err(ErrorKind::InvalidPublicKey.into());
                }
                opk.verify(cert.op_pk(), cert.account_id(), body.generation)
            })
            .transpose()?;
        Ok(VerifiedBundle {
            raw: self,
            audience: body.audience.to_owned(),
            opk_root,
        })
    }
}

/// A bundle authenticated for a particular recipient and relay audience.
#[derive(Clone, Debug)]
pub struct VerifiedBundle {
    raw: RawPrekeyBundle,
    audience: String,
    opk_root: Option<[u8; MERKLE_HASH_LENGTH]>,
}

impl VerifiedBundle {
    /// Inspect the authenticated fields.
    pub fn raw(&self) -> &RawPrekeyBundle {
        &self.raw
    }

    /// Authenticated root obtained from the claimed leaf and its inclusion proof.
    pub fn opk_root(&self) -> Option<&[u8; MERKLE_HASH_LENGTH]> {
        self.opk_root.as_ref()
    }

    /// Alice's side: execute Stage 1 (`ML-KEM-1024` encapsulation + Turn-1
    /// `ek_a1` keygen + `TH_pre` + `HKDF-SHA512`) and Stage 2 (`TH_full` + hedged `ML-DSA-87`
    /// sender auth signature), returning [`InitiationOutput`].
    ///
    /// Callers MUST ensure `alice_cert` has at least 31 days of remaining runway before calling
    /// `initiate` (per §3.3 / §5.2).
    pub fn initiate(
        &self,
        alice_cert: &DelegationCert,
        alice_op_sk: &OpSecretKey,
        expected_bob_root_pk: &RootPublicKey,
        audience: &str,
        user_payload: &[u8],
    ) -> Result<InitiationOutput> {
        let mut m_spk = Zeroizing::new([0u8; 32]);
        getrandom::fill(m_spk.as_mut_slice()).map_err(|_| ErrorKind::Rng)?;
        let m_opk = if self.raw.opk.is_some() {
            let mut m = Zeroizing::new([0u8; 32]);
            getrandom::fill(m.as_mut_slice()).map_err(|_| ErrorKind::Rng)?;
            Some(m)
        } else {
            None
        };
        let mut dk_a1_seed = Zeroizing::new([0u8; ML_KEM_1024_SEED_LENGTH]);
        getrandom::fill(dk_a1_seed.as_mut_slice()).map_err(|_| ErrorKind::Rng)?;

        self.initiate_inner(
            alice_cert,
            alice_op_sk,
            expected_bob_root_pk,
            audience,
            user_payload,
            &m_spk,
            m_opk.as_deref(),
            &dk_a1_seed,
            SigningMode::Hedged,
        )
    }

    /// Deterministic initiation variant for FIPS 203/204/205 KAT testing only; production callers
    /// MUST use [`initiate`](Self::initiate).
    #[allow(clippy::too_many_arguments)]
    #[cfg(feature = "kat")]
    pub fn initiate_deterministic_for_kat(
        &self,
        alice_cert: &DelegationCert,
        alice_op_sk: &OpSecretKey,
        expected_bob_root_pk: &RootPublicKey,
        audience: &str,
        user_payload: &[u8],
        m_spk: &[u8; 32],
        m_opk: Option<&[u8; 32]>,
        dk_a1_seed: &[u8; ML_KEM_1024_SEED_LENGTH],
        sig_randomizer: Option<&[u8; 32]>,
    ) -> Result<InitiationOutput> {
        self.initiate_inner(
            alice_cert,
            alice_op_sk,
            expected_bob_root_pk,
            audience,
            user_payload,
            m_spk,
            m_opk,
            dk_a1_seed,
            SigningMode::Explicit(sig_randomizer.copied()),
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn initiate_inner(
        &self,
        alice_cert: &DelegationCert,
        alice_op_sk: &OpSecretKey,
        expected_bob_root_pk: &RootPublicKey,
        audience: &str,
        user_payload: &[u8],
        m_spk: &[u8; 32],
        m_opk: Option<&[u8; 32]>,
        dk_a1_seed: &[u8; ML_KEM_1024_SEED_LENGTH],
        signing_mode: SigningMode,
    ) -> Result<InitiationOutput> {
        validate_audience(audience)?;
        if user_payload.len() > MAX_USER_PAYLOAD_LEN {
            return Err(ErrorKind::InvalidPayload.into());
        }
        alice_cert.validate_cheap(None, None)?;
        if alice_cert.op_pk_bytes() != alice_op_sk.public_key().as_bytes() {
            return Err(ErrorKind::UnexpectedIdentity.into());
        }
        if self.raw.root_pk != *expected_bob_root_pk || self.audience != audience {
            return Err(ErrorKind::UnexpectedIdentity.into());
        }

        let (ct_spk, ss_spk) =
            kem::encapsulate_deterministic(self.raw.spk.spk_ek.as_slice(), m_spk)?;
        let (opk_id_out, ct_opk, ss_opk) = match (&self.raw.opk, m_opk) {
            (Some(opk), Some(m)) => {
                let (ct, ss) = kem::encapsulate_deterministic(opk.opk_ek.as_slice(), m)?;
                (Some(opk.opk_id), Some(ct), Some(ss))
            }
            (Some(_), None) => return Err(ErrorKind::InvalidCiphertext.into()),
            (None, _) => (None, None, None),
        };

        let ek_a1 = kem::derive_ek(dk_a1_seed);
        let alice_account_id = alice_cert.account_id();
        let bob_account_id = self.raw.root_pk.account_id();

        let handshake_id = compute_handshake_id(&ct_spk, ct_opk.as_deref());
        let opk_tuple = match (&opk_id_out, &ct_opk) {
            (Some(id), Some(ct)) => Some((id, ct.as_ref())),
            _ => None,
        };
        let th_pre = compute_th_pre(
            audience,
            &alice_account_id,
            &bob_account_id,
            &self.raw.root_pk,
            &self.raw.manifest_digest,
            &self.raw.spk.spk_id,
            &ct_spk,
            opk_tuple,
            &ek_a1,
        )?;
        let agreement = derive_agreement(
            &alice_account_id,
            &bob_account_id,
            handshake_id,
            th_pre,
            &ss_spk,
            ss_opk.as_deref(),
        );

        let cert_seq_a = alice_cert.cert_seq();
        let cert_digest_a = alice_cert.cert_digest();
        let inner_payload = match signing_mode {
            SigningMode::Hedged => InitialInnerPayload::sign(
                alice_op_sk,
                &th_pre,
                cert_seq_a,
                cert_digest_a,
                user_payload,
            )?,
            #[cfg(feature = "kat")]
            SigningMode::Explicit(rnd) => InitialInnerPayload::sign_with_randomizer(
                alice_op_sk,
                &th_pre,
                cert_seq_a,
                cert_digest_a,
                user_payload,
                rnd.as_ref(),
            )?,
        };

        let message = InitialMessage {
            version: HANDSHAKE_VERSION,
            sender_account_id: alice_account_id,
            manifest_digest: self.raw.manifest_digest,
            spk_id: self.raw.spk.spk_id,
            ct_spk,
            opk_id: opk_id_out,
            ct_opk,
            ek_a1,
        };

        Ok(InitiationOutput {
            message,
            inner_payload,
            agreement,
            local_dk_a1_seed: Zeroizing::new(*dk_a1_seed),
        })
    }
}

impl fmt::Debug for RawPrekeyBundle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RawPrekeyBundle")
            .field("root_pk", &self.root_pk)
            .field("generation", &self.generation)
            .field("has_opk", &self.opk.is_some())
            .finish_non_exhaustive()
    }
}

enum SigningMode {
    Hedged,
    #[cfg(feature = "kat")]
    Explicit(Option<[u8; 32]>),
}

/// Clear outer fields of Alice's `InitialMessageV3` (carried alongside the `party`-encrypted
/// `first_message` containing [`InitialInnerPayload`]).
///
/// Notice the relay NEVER sees `sig_A` or Alice's 50 KB `DelegationCert` inline.
#[derive(Clone, PartialEq, Eq)]
pub struct InitialMessage {
    /// Handshake protocol version (must equal [`HANDSHAKE_VERSION`] = `3`).
    pub version: u32,
    /// Alice's 32-byte [`AccountId`].
    pub sender_account_id: AccountId,
    /// 64-byte `SHA-512` commitment to Bob's `CapabilityManifestV3`.
    pub manifest_digest: [u8; MANIFEST_DIGEST_LENGTH],
    /// 64-byte identifier of Bob's signed prekey (`spk_id`).
    pub spk_id: PrekeyId,
    /// 1,568-byte `ML-KEM-1024` ciphertext encapsulated to `SPK_B`.
    pub ct_spk: Box<[u8; ML_KEM_1024_CT_LENGTH]>,
    /// Optional 64-byte identifier of Bob's one-time prekey (`opk_id`).
    pub opk_id: Option<PrekeyId>,
    /// Optional 1,568-byte `ML-KEM-1024` ciphertext encapsulated to `OPK_B` (present iff `opk_id` is).
    pub ct_opk: Option<Box<[u8; ML_KEM_1024_CT_LENGTH]>>,
    /// Alice's Turn-1 receiving `ML-KEM-1024` encapsulation key (`1,568` bytes).
    pub ek_a1: Box<[u8; ML_KEM_1024_EK_LENGTH]>,
}

impl InitialMessage {
    /// Validate cheap outer invariants (`version == 3`, consistent `opk_id`/`ct_opk` presence, and
    /// FIPS 203 `ek_a1` modulus validity).
    pub fn validate(&self) -> Result<()> {
        if self.version != HANDSHAKE_VERSION {
            return Err(ErrorKind::UnsupportedVersion.into());
        }
        if self.opk_id.is_some() != self.ct_opk.is_some() {
            return Err(ErrorKind::InvalidCiphertext.into());
        }
        kem::validate_ek(self.ek_a1.as_slice())?;
        Ok(())
    }

    /// Compute the deterministic 32-byte `handshake_id` for this initial message.
    #[must_use]
    pub fn handshake_id(&self) -> [u8; HANDSHAKE_ID_LENGTH] {
        compute_handshake_id(&self.ct_spk, self.ct_opk.as_deref())
    }

    /// Compute the 64-byte SPK-only replay digest `SHA-512(ct_spk)`.
    #[must_use]
    pub fn spk_replay_digest(&self) -> [u8; REPLAY_DIGEST_LENGTH] {
        compute_spk_replay_digest(&self.ct_spk)
    }

    /// Returns `true` when this initial message encapsulated to a one-time prekey.
    #[must_use]
    pub fn uses_opk(&self) -> bool {
        self.opk_id.is_some() && self.ct_opk.is_some()
    }
}

impl fmt::Debug for InitialMessage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("InitialMessage")
            .field("version", &self.version)
            .field("sender_account_id", &self.sender_account_id)
            .field("uses_opk", &self.uses_opk())
            .finish_non_exhaustive()
    }
}

/// Encrypted inner payload carried inside Turn-1 message `#0` (`first_message`), binding Alice's
/// `DelegationCert` (`cert_seq_a`, `cert_digest_a`) and `user_payload` (`<= 8 KiB`) via an
/// `ML-DSA-87` signature over `TH_full`.
#[derive(Clone, PartialEq, Eq)]
pub struct InitialInnerPayload {
    /// Alice's active delegation certificate sequence number (`1..=MAX_SAFE_INTEGER`).
    pub cert_seq_a: u64,
    /// Canonical 64-byte `DelegationCert::cert_digest` of Alice's signing certificate.
    pub cert_digest_a: [u8; CERT_DIGEST_LENGTH],
    /// `ML-DSA-87` signature (`ctx = b"pqake.v3/initiator-auth"`) over `TH_full`.
    pub sig_a: OpSignature,
    /// First application payload (`<= 8,192` bytes).
    pub user_payload: Vec<u8>,
}

impl InitialInnerPayload {
    /// Sign `TH_full` with hedged `ML-DSA-87` (`ctx = b"pqake.v3/initiator-auth"`) and build an
    /// [`InitialInnerPayload`].
    pub fn sign(
        alice_op_sk: &OpSecretKey,
        th_pre: &[u8; TRANSCRIPT_HASH_LENGTH],
        cert_seq_a: u64,
        cert_digest_a: [u8; CERT_DIGEST_LENGTH],
        user_payload: &[u8],
    ) -> Result<Self> {
        let th_full = compute_th_full(th_pre, cert_seq_a, &cert_digest_a, user_payload)?;
        let sig_a = alice_op_sk.try_sign(INITIATOR_AUTH_CONTEXT, &th_full)?;
        Ok(Self {
            cert_seq_a,
            cert_digest_a,
            sig_a,
            user_payload: user_payload.to_vec(),
        })
    }

    /// Sign `TH_full` with an explicit optional 32-byte FIPS 204 randomizer (for deterministic KATs
    /// only; production callers MUST use [`sign`](Self::sign)).
    #[cfg(feature = "kat")]
    pub fn sign_with_randomizer(
        alice_op_sk: &OpSecretKey,
        th_pre: &[u8; TRANSCRIPT_HASH_LENGTH],
        cert_seq_a: u64,
        cert_digest_a: [u8; CERT_DIGEST_LENGTH],
        user_payload: &[u8],
        rnd: Option<&[u8; 32]>,
    ) -> Result<Self> {
        let th_full = compute_th_full(th_pre, cert_seq_a, &cert_digest_a, user_payload)?;
        let sig_a = alice_op_sk.sign_with_randomizer(INITIATOR_AUTH_CONTEXT, &th_full, rnd)?;
        Ok(Self {
            cert_seq_a,
            cert_digest_a,
            sig_a,
            user_payload: user_payload.to_vec(),
        })
    }

    /// Encode canonically as:
    /// `u64be(cert_seq_a) || cert_digest_a[64] || sig_a[4627] || u32be(user_payload.len()) || user_payload`.
    pub fn encode(&self) -> Result<Vec<u8>> {
        validate_seq(self.cert_seq_a)?;
        if self.user_payload.len() > MAX_USER_PAYLOAD_LEN {
            return Err(ErrorKind::InvalidPayload.into());
        }
        let payload_len =
            u32::try_from(self.user_payload.len()).map_err(|_| ErrorKind::InvalidPayload)?;
        let mut out = Vec::with_capacity(INITIAL_INNER_HEADER_LENGTH + self.user_payload.len());
        out.extend_from_slice(&self.cert_seq_a.to_be_bytes());
        out.extend_from_slice(&self.cert_digest_a);
        out.extend_from_slice(self.sig_a.as_slice());
        out.extend_from_slice(&payload_len.to_be_bytes());
        out.extend_from_slice(&self.user_payload);
        Ok(out)
    }

    /// Decode and strictly bound-check canonical [`InitialInnerPayload`] bytes (rejecting
    /// truncated inputs, payloads `> 8 KiB`, invalid `cert_seq_a`, or trailing bytes).
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        if bytes.len() < INITIAL_INNER_HEADER_LENGTH || bytes.len() > MAX_INITIAL_INNER_ENCODED_LEN
        {
            return Err(ErrorKind::InvalidPayload.into());
        }
        let cert_seq_a = u64::from_be_bytes(bytes[0..8].try_into().expect("8-byte cert_seq_a"));
        if cert_seq_a == 0 || cert_seq_a > MAX_SAFE_INTEGER {
            return Err(ErrorKind::InvalidPayload.into());
        }
        let mut cert_digest_a = [0u8; CERT_DIGEST_LENGTH];
        cert_digest_a.copy_from_slice(&bytes[8..8 + CERT_DIGEST_LENGTH]);
        let sig_start = 8 + CERT_DIGEST_LENGTH;
        let sig_end = sig_start + OP_SIGNATURE_LENGTH;
        let sig_a = OpSignature::from_slice(&bytes[sig_start..sig_end])
            .map_err(|_| ErrorKind::InvalidPayload)?;
        let len_end = sig_end + 4;
        let payload_len =
            u32::from_be_bytes(bytes[sig_end..len_end].try_into().expect("4-byte len")) as usize;
        if payload_len > MAX_USER_PAYLOAD_LEN
            || INITIAL_INNER_HEADER_LENGTH.checked_add(payload_len) != Some(bytes.len())
        {
            return Err(ErrorKind::InvalidPayload.into());
        }
        let user_payload = bytes[len_end..].to_vec();
        Ok(Self {
            cert_seq_a,
            cert_digest_a,
            sig_a,
            user_payload,
        })
    }

    /// Verify Stage-2 sender authentication against `th_pre` and Alice's already-verified
    /// [`DelegationCert`]:
    ///
    /// 1. `self.cert_seq_a == sender_cert.cert_seq()`
    /// 2. `self.cert_digest_a == sender_cert.cert_digest()` (constant-time)
    /// 3. `self.user_payload.len() <= MAX_USER_PAYLOAD_LEN`
    /// 4. `ML-DSA-87::Verify(sender_cert.op_public_key(), ctx = b"pqake.v3/initiator-auth", TH_full, sig_a)`
    pub fn verify(
        &self,
        th_pre: &[u8; TRANSCRIPT_HASH_LENGTH],
        sender_cert: &DelegationCert,
    ) -> Result<[u8; TRANSCRIPT_HASH_LENGTH]> {
        if self.cert_seq_a != sender_cert.cert_seq() {
            return Err(ErrorKind::UnexpectedIdentity.into());
        }
        let expected_digest = sender_cert.cert_digest();
        if !bool::from(
            self.cert_digest_a
                .as_slice()
                .ct_eq(expected_digest.as_slice()),
        ) {
            return Err(ErrorKind::UnexpectedIdentity.into());
        }
        let th_full = compute_th_full(
            th_pre,
            self.cert_seq_a,
            &self.cert_digest_a,
            &self.user_payload,
        )?;
        sender_cert.op_public_key().verify(
            INITIATOR_AUTH_CONTEXT,
            &th_full,
            self.sig_a.as_slice(),
        )?;
        Ok(th_full)
    }
}

impl fmt::Debug for InitialInnerPayload {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("InitialInnerPayload")
            .field("cert_seq_a", &self.cert_seq_a)
            .field("user_payload_len", &self.user_payload.len())
            .finish_non_exhaustive()
    }
}

/// Complete output returned to Alice from [`VerifiedBundle::initiate`].
///
/// All secret fields (`agreement` and `local_dk_a1_seed`) are [`ZeroizeOnDrop`].
pub struct InitiationOutput {
    /// Outer clear initial message fields (`InitialMessageV3` header).
    pub message: InitialMessage,
    /// Stage-2 signed inner payload to encode and encrypt as Turn-1 message `#0`.
    pub inner_payload: InitialInnerPayload,
    /// Derived Stage-1 bootstrap keys (`RK_0`, `CK_A1`, `HK_A1`, `NHK_B1`, `WT_*`) and `AD`.
    pub agreement: Agreement,
    /// Alice's Turn-1 receiving `ML-KEM-1024` FIPS 203 seed (`dk_A1`), passed into
    /// `ratchetx2` / `party::Party::init_initiator`.
    pub local_dk_a1_seed: Zeroizing<[u8; ML_KEM_1024_SEED_LENGTH]>,
}

impl ZeroizeOnDrop for InitiationOutput {}

impl fmt::Debug for InitiationOutput {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("InitiationOutput")
            .field("message", &self.message)
            .field("agreement", &self.agreement)
            .finish_non_exhaustive()
    }
}

/// Provisional responder-side handshake state returned by
/// [`LocalPrekeys::accept_provisional`](crate::LocalPrekeys::accept_provisional) **before** any
/// OPK consumption or replay-cache mutation.
///
/// Authenticate the decrypted inner payload before confirming this transcript.
pub struct ProvisionalAccept {
    pub(crate) agreement: Agreement,
    pub(crate) sender_account_id: AccountId,
    pub(crate) recipient: AccountId,
    pub(crate) generation: u64,
    pub(crate) spk_id: PrekeyId,
    pub(crate) opk_id: Option<PrekeyId>,
    pub(crate) spk_only_replay_digest: Option<[u8; REPLAY_DIGEST_LENGTH]>,
    pub(crate) peer_ek_a1: Box<[u8; ML_KEM_1024_EK_LENGTH]>,
}

/// Root-signed sender certificate valid under the supplied enqueue-time policy.
pub struct CertAtEnqueue<'a>(&'a DelegationCert);

impl<'a> CertAtEnqueue<'a> {
    /// Verify the identity, revocation, supersession, freshness, pin and root signature.
    pub fn verify(
        cert: &'a DelegationCert,
        sender: &AccountId,
        root: Option<&RootPublicKey>,
        pin: Option<&pq_identity::CertPin>,
        enqueued_at: u64,
        revoked_before: u64,
        superseded_at: Option<u64>,
    ) -> pq_identity::Result<Self> {
        cert.verify_for_initial(
            sender,
            root,
            pin,
            enqueued_at,
            revoked_before,
            superseded_at,
            pq_identity::MAX_CLOCK_SKEW_MS,
        )?;
        Ok(Self(cert))
    }
}

/// Sender-authenticated transcript and the exact prekey transition it authorizes.
#[derive(Debug)]
pub struct AuthenticatedAccept {
    pub(crate) provisional: ProvisionalAccept,
    inner: InitialInnerPayload,
    th_full: [u8; TRANSCRIPT_HASH_LENGTH],
}

/// Result of committing the authenticated prekey transition.
pub struct ConfirmedAccept(pub(crate) AuthenticatedAccept);

impl ConfirmedAccept {
    /// The full authenticated transcript commitment.
    pub fn transcript_hash_full(&self) -> &[u8; TRANSCRIPT_HASH_LENGTH] {
        &self.0.th_full
    }

    /// Release the bootstrap agreement and authenticated application payload.
    pub fn into_parts(self) -> (Agreement, Vec<u8>) {
        (self.0.provisional.agreement, self.0.inner.user_payload)
    }
}

impl ZeroizeOnDrop for ProvisionalAccept {}

const _: () = {
    const fn assert_zeroize_on_drop<T: ZeroizeOnDrop>() {}
    assert_zeroize_on_drop::<Zeroizing<[u8; KEY_LENGTH]>>();
    assert_zeroize_on_drop::<Zeroizing<[u8; ML_KEM_1024_SEED_LENGTH]>>();
    assert_zeroize_on_drop::<Agreement>();
    assert_zeroize_on_drop::<InitiationOutput>();
    assert_zeroize_on_drop::<ProvisionalAccept>();
};

impl ProvisionalAccept {
    /// Borrow the provisional bootstrap keys to decrypt the first message.
    pub const fn agreement(&self) -> &Agreement {
        &self.agreement
    }
    /// Sender declared in the outer transcript.
    pub const fn sender_account_id(&self) -> AccountId {
        self.sender_account_id
    }
    /// Turn-1 public key bound into the transcript.
    pub fn peer_ek_a1(&self) -> &[u8; ML_KEM_1024_EK_LENGTH] {
        &self.peer_ek_a1
    }
    /// Whether this transcript used an OPK.
    pub const fn uses_opk(&self) -> bool {
        self.opk_id.is_some()
    }

    /// Consume this transcript and verify the inner signature with the enqueue-time certificate.
    pub fn authenticate(
        self,
        inner: InitialInnerPayload,
        cert: &CertAtEnqueue<'_>,
    ) -> Result<AuthenticatedAccept> {
        if cert.0.account_id() != self.sender_account_id {
            return Err(ErrorKind::UnexpectedIdentity.into());
        }
        let th_full = inner.verify(&self.agreement.transcript_hash_pre, cert.0)?;
        Ok(AuthenticatedAccept {
            provisional: self,
            inner,
            th_full,
        })
    }
}

/// Helper for tests/callers verifying a raw `opk_id` matches `opk_ek`.
#[allow(dead_code)]
pub(crate) fn check_opk_id(opk_ek: &[u8], expected: &PrekeyId) -> Result<()> {
    let computed = opk_id(opk_ek)?;
    if !bool::from(computed.as_slice().ct_eq(expected.as_slice())) {
        return Err(ErrorKind::InvalidPublicKey.into());
    }
    Ok(())
}

const _: () = {
    assert!(PREKEY_ID_LENGTH == 64);
};

impl fmt::Debug for ProvisionalAccept {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ProvisionalAccept")
            .field("sender", &self.sender_account_id)
            .field("generation", &self.generation)
            .field("uses_opk", &self.uses_opk())
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
pub(crate) fn kat_vector_bundle(raw: RawPrekeyBundle, audience: &str) -> VerifiedBundle {
    VerifiedBundle {
        raw,
        audience: audience.to_owned(),
        opk_root: None,
    }
}
