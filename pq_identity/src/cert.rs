//! Version-3 [`DelegationCert`], canonical signed body (`cert_body_bytes`), digest commitments,
//! freshness checks, and full-field anti-rollback / anti-equivocation pinning ([`CertPin`]).

use core::fmt;
use std::sync::Arc;

use sha2::{Digest, Sha512};
use subtle::ConstantTimeEq;

use crate::{
    AccountId, Error, IK_KEM_PUBLIC_KEY_LENGTH, IkKemPublicKey, OP_PUBLIC_KEY_LENGTH, OpPublicKey,
    ROOT_PUBLIC_KEY_LENGTH, Result, RootPublicKey, RootSecretKey, RootSignature,
};

/// Wire version for Pure-PQC v3 delegation certificates.
pub const DELEGATION_CERT_VERSION: u32 = 3;

/// FIPS 205 `SLH-DSA-SHA2-256f` context string for signing [`DelegationCert`] bodies.
pub const DELEGATION_CERT_CONTEXT: &[u8] = b"ratchetx2.delegation.v3";

/// Domain separator for [`DelegationCert::cert_digest`]:
/// `SHA-512(b"ratchetx2.cert-digest.v3\0" || cert_body_bytes || signature)`.
pub const CERT_DIGEST_DOMAIN: &[u8] = b"ratchetx2.cert-digest.v3\0";

/// Exact byte length of canonical `cert_body_bytes`:
/// `u32be(version) || root_pk[64] || op_pk[2592] || ik_kem_pk[1568] || u64be(cert_seq) || u64be(issued_at) || u64be(expires_at)`.
pub const CERT_BODY_LENGTH: usize =
    4 + ROOT_PUBLIC_KEY_LENGTH + OP_PUBLIC_KEY_LENGTH + IK_KEM_PUBLIC_KEY_LENGTH + 8 + 8 + 8;

/// Length in bytes of `cert_body_digest = SHA-512(cert_body_bytes)`.
pub const CERT_BODY_DIGEST_LENGTH: usize = 64;

/// Length in bytes of `cert_digest = SHA-512(b"ratchetx2.cert-digest.v3\0" || cert_body_bytes || signature)`.
pub const CERT_DIGEST_LENGTH: usize = 64;

/// Maximum exact JavaScript/SQLite-safe integer (`2^53 - 1`), enforced on sequence numbers and
/// millisecond timestamps.
pub const MAX_SAFE_INTEGER: u64 = (1u64 << 53) - 1;

/// Milliseconds in one 24-hour day (`86,400,000`).
pub const MS_PER_DAY: u64 = 86_400_000;

/// Default operational certificate lifetime: 90 days (`7,776,000,000` ms).
pub const DEFAULT_CERT_TTL_MS: u64 = 90 * MS_PER_DAY;

/// Maximum permitted certificate TTL (`expires_at - issued_at`): 95 days (`8,208,000,000` ms).
pub const MAX_CERT_TTL_MS: u64 = 95 * MS_PER_DAY;

/// Silent background renewal threshold: 50 days after `issued_at` (leaving a 40-day runway).
pub const CERT_RENEWAL_AGE_MS: u64 = 50 * MS_PER_DAY;

/// Minimum remaining certificate runway required before originating a new `InitialMessageV3`:
/// 31 days (strictly exceeding the 30-day inbox TTL + clock skew).
pub const MIN_INITIAL_RUNWAY_MS: u64 = 31 * MS_PER_DAY;

/// Durable Object retention period for superseded certificates: 35 days.
pub const SUPERSEDED_CERT_RETENTION_MS: u64 = 35 * MS_PER_DAY;

/// Default maximum clock skew tolerance: 5 minutes (`300,000` ms), matching `protocol::MAX_CLOCK_SKEW`.
pub const MAX_CLOCK_SKEW_MS: u64 = 5 * 60 * 1_000;

const _: () = {
    assert!(CERT_BODY_LENGTH == 4_252);
};

fn validate_timestamp(ts: u64) -> Result<()> {
    if ts == 0 || ts > MAX_SAFE_INTEGER {
        return Err(Error::InvalidTimestamp);
    }
    Ok(())
}

fn validate_cert_fields_cheap(
    version: u32,
    cert_seq: u64,
    issued_at: u64,
    expires_at: u64,
) -> Result<()> {
    if version != DELEGATION_CERT_VERSION {
        return Err(Error::UnsupportedCertVersion(version));
    }
    if cert_seq == 0 || cert_seq > MAX_SAFE_INTEGER {
        return Err(Error::InvalidCertSeq);
    }
    if issued_at == 0 || expires_at <= issued_at || expires_at > MAX_SAFE_INTEGER {
        return Err(Error::InvalidCertValidity);
    }
    if expires_at - issued_at > MAX_CERT_TTL_MS {
        return Err(Error::CertTtlTooLong);
    }
    Ok(())
}

/// Unsigned canonical body of a v3 [`DelegationCert`] (`4,252` bytes).
#[derive(Clone, PartialEq, Eq)]
pub struct DelegationCertBody {
    version: u32,
    root_pk: RootPublicKey,
    op_pk_bytes: Box<[u8; OP_PUBLIC_KEY_LENGTH]>,
    ik_kem_pk_bytes: Box<[u8; IK_KEM_PUBLIC_KEY_LENGTH]>,
    cert_seq: u64,
    issued_at: u64,
    expires_at: u64,
}

impl DelegationCertBody {
    /// Construct a validated v3 [`DelegationCertBody`], rejecting invalid `cert_seq`, timestamps,
    /// or TTL `> 95` days.
    pub fn new(
        root_pk: RootPublicKey,
        op_pk: &OpPublicKey,
        ik_kem_pk: &IkKemPublicKey,
        cert_seq: u64,
        issued_at: u64,
        expires_at: u64,
    ) -> Result<Self> {
        validate_cert_fields_cheap(DELEGATION_CERT_VERSION, cert_seq, issued_at, expires_at)?;
        Ok(Self {
            version: DELEGATION_CERT_VERSION,
            root_pk,
            op_pk_bytes: op_pk.to_boxed_bytes(),
            ik_kem_pk_bytes: ik_kem_pk.to_boxed_bytes(),
            cert_seq,
            issued_at,
            expires_at,
        })
    }

    /// Construct a validated v3 [`DelegationCertBody`] with the default 90-day TTL
    /// (`expires_at = issued_at + 90 days`).
    pub fn new_with_default_ttl(
        root_pk: RootPublicKey,
        op_pk: &OpPublicKey,
        ik_kem_pk: &IkKemPublicKey,
        cert_seq: u64,
        issued_at: u64,
    ) -> Result<Self> {
        let expires_at = issued_at
            .checked_add(DEFAULT_CERT_TTL_MS)
            .ok_or(Error::InvalidCertValidity)?;
        Self::new(root_pk, op_pk, ik_kem_pk, cert_seq, issued_at, expires_at)
    }

    /// Parse and strictly validate canonical 4,252-byte `cert_body_bytes`.
    ///
    /// Performs zero ML-DSA matrix expansion so ephemeral `SLH-DSA` signer workers can validate
    /// requests cheaply before signing, while checking FIPS 203 modulus bounds on `ik_kem_pk`.
    pub fn from_body_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() != CERT_BODY_LENGTH {
            return Err(Error::InvalidCertBodyLength);
        }
        let version = u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
        let root_end = 4 + ROOT_PUBLIC_KEY_LENGTH;
        let op_end = root_end + OP_PUBLIC_KEY_LENGTH;
        let ik_kem_end = op_end + IK_KEM_PUBLIC_KEY_LENGTH;
        let cert_seq = u64::from_be_bytes(
            bytes[ik_kem_end..ik_kem_end + 8]
                .try_into()
                .expect("exact 8-byte slice"),
        );
        let issued_at = u64::from_be_bytes(
            bytes[ik_kem_end + 8..ik_kem_end + 16]
                .try_into()
                .expect("exact 8-byte slice"),
        );
        let expires_at = u64::from_be_bytes(
            bytes[ik_kem_end + 16..ik_kem_end + 24]
                .try_into()
                .expect("exact 8-byte slice"),
        );

        validate_cert_fields_cheap(version, cert_seq, issued_at, expires_at)?;

        let root_pk = RootPublicKey::from_slice(&bytes[4..root_end])?;
        let op_pk_bytes: Box<[u8; OP_PUBLIC_KEY_LENGTH]> = bytes[root_end..op_end]
            .to_vec()
            .into_boxed_slice()
            .try_into()
            .map_err(|_| Error::InvalidOpPublicKey)?;
        let ik_kem_pk = IkKemPublicKey::from_slice(&bytes[op_end..ik_kem_end])?;

        Ok(Self {
            version,
            root_pk,
            op_pk_bytes,
            ik_kem_pk_bytes: ik_kem_pk.to_boxed_bytes(),
            cert_seq,
            issued_at,
            expires_at,
        })
    }

    /// Encode the canonical 4,252-byte `cert_body_bytes`:
    /// `u32be(version) || root_pk[64] || op_pk[2592] || ik_kem_pk[1568] || u64be(cert_seq) || u64be(issued_at) || u64be(expires_at)`.
    #[must_use]
    pub fn to_body_bytes(&self) -> Box<[u8; CERT_BODY_LENGTH]> {
        encode_body_bytes(
            self.version,
            &self.root_pk,
            &self.op_pk_bytes,
            &self.ik_kem_pk_bytes,
            self.cert_seq,
            self.issued_at,
            self.expires_at,
        )
    }

    /// Compute `cert_body_digest = SHA-512(cert_body_bytes)` (`64` bytes).
    #[must_use]
    pub fn body_digest(&self) -> [u8; CERT_BODY_DIGEST_LENGTH] {
        compute_body_digest(
            self.version,
            &self.root_pk,
            &self.op_pk_bytes,
            &self.ik_kem_pk_bytes,
            self.cert_seq,
            self.issued_at,
            self.expires_at,
        )
    }

    /// Certificate format version (`3`).
    #[must_use]
    pub const fn version(&self) -> u32 {
        self.version
    }

    /// Root `SLH-DSA-SHA2-256f` public key.
    #[must_use]
    pub const fn root_pk(&self) -> RootPublicKey {
        self.root_pk
    }

    /// Derived 32-byte [`AccountId`].
    #[must_use]
    pub fn account_id(&self) -> AccountId {
        self.root_pk.account_id()
    }

    /// Raw 2,592-byte operational `ML-DSA-87` public key.
    #[must_use]
    pub fn op_pk_bytes(&self) -> &[u8; OP_PUBLIC_KEY_LENGTH] {
        &self.op_pk_bytes
    }

    /// Expand and return the operational [`OpPublicKey`].
    #[must_use]
    pub fn op_public_key(&self) -> OpPublicKey {
        OpPublicKey::from_bytes(&self.op_pk_bytes)
    }

    /// Raw 1,568-byte certified `ML-KEM-1024` identity public key.
    #[must_use]
    pub fn ik_kem_pk_bytes(&self) -> &[u8; IK_KEM_PUBLIC_KEY_LENGTH] {
        &self.ik_kem_pk_bytes
    }

    /// Return the validated certified [`IkKemPublicKey`].
    #[must_use]
    pub fn ik_kem_public_key(&self) -> IkKemPublicKey {
        IkKemPublicKey::from_bytes(&self.ik_kem_pk_bytes)
            .expect("DelegationCertBody always holds a validated ML-KEM-1024 key")
    }

    /// Monotonic delegation sequence number (`1..=MAX_SAFE_INTEGER`).
    #[must_use]
    pub const fn cert_seq(&self) -> u64 {
        self.cert_seq
    }

    /// Issuance timestamp in ms since Unix epoch (`1..=MAX_SAFE_INTEGER`).
    #[must_use]
    pub const fn issued_at(&self) -> u64 {
        self.issued_at
    }

    /// Expiration timestamp in ms since Unix epoch (`issued_at < expires_at <= MAX_SAFE_INTEGER`).
    #[must_use]
    pub const fn expires_at(&self) -> u64 {
        self.expires_at
    }
}

impl fmt::Debug for DelegationCertBody {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DelegationCertBody")
            .field("version", &self.version)
            .field("root_pk", &self.root_pk)
            .field("cert_seq", &self.cert_seq)
            .field("issued_at", &self.issued_at)
            .field("expires_at", &self.expires_at)
            .finish_non_exhaustive()
    }
}

/// Validate canonical 4,252-byte `cert_body_bytes` structure and bounds.
pub fn validate_cert_body_bytes(bytes: &[u8]) -> Result<DelegationCertBody> {
    DelegationCertBody::from_body_bytes(bytes)
}

/// Validate canonical 4,252-byte `cert_body_bytes` AND assert its embedded `root_pk` matches
/// `expected_root_pk`.
///
/// Used by `e2ee_chat_signer` before running `SLH-DSA-SHA2-256f` signing so the worker can never
/// act as an arbitrary signing oracle or sign a certificate for a mismatched root key.
pub fn validate_cert_body_bytes_for_root(
    bytes: &[u8],
    expected_root_pk: &RootPublicKey,
) -> Result<DelegationCertBody> {
    let body = DelegationCertBody::from_body_bytes(bytes)?;
    if body.root_pk != *expected_root_pk {
        return Err(Error::RootKeyMismatch);
    }
    Ok(body)
}

fn encode_body_bytes(
    version: u32,
    root_pk: &RootPublicKey,
    op_pk_bytes: &[u8; OP_PUBLIC_KEY_LENGTH],
    ik_kem_pk_bytes: &[u8; IK_KEM_PUBLIC_KEY_LENGTH],
    cert_seq: u64,
    issued_at: u64,
    expires_at: u64,
) -> Box<[u8; CERT_BODY_LENGTH]> {
    let mut vec = Vec::with_capacity(CERT_BODY_LENGTH);
    vec.extend_from_slice(&version.to_be_bytes());
    vec.extend_from_slice(root_pk.as_bytes());
    vec.extend_from_slice(op_pk_bytes.as_slice());
    vec.extend_from_slice(ik_kem_pk_bytes.as_slice());
    vec.extend_from_slice(&cert_seq.to_be_bytes());
    vec.extend_from_slice(&issued_at.to_be_bytes());
    vec.extend_from_slice(&expires_at.to_be_bytes());
    debug_assert_eq!(vec.len(), CERT_BODY_LENGTH);
    vec.into_boxed_slice()
        .try_into()
        .expect("encoded cert body is exactly 4,252 bytes")
}

fn compute_body_digest(
    version: u32,
    root_pk: &RootPublicKey,
    op_pk_bytes: &[u8; OP_PUBLIC_KEY_LENGTH],
    ik_kem_pk_bytes: &[u8; IK_KEM_PUBLIC_KEY_LENGTH],
    cert_seq: u64,
    issued_at: u64,
    expires_at: u64,
) -> [u8; CERT_BODY_DIGEST_LENGTH] {
    let digest = Sha512::new()
        .chain_update(version.to_be_bytes())
        .chain_update(root_pk.as_bytes())
        .chain_update(op_pk_bytes.as_slice())
        .chain_update(ik_kem_pk_bytes.as_slice())
        .chain_update(cert_seq.to_be_bytes())
        .chain_update(issued_at.to_be_bytes())
        .chain_update(expires_at.to_be_bytes())
        .finalize();
    let mut out = [0u8; CERT_BODY_DIGEST_LENGTH];
    out.copy_from_slice(digest.as_slice());
    out
}

/// Version-3 delegation certificate binding a 64-byte `SLH-DSA-SHA2-256f` root key to a rotating
/// 2,592-byte `ML-DSA-87` operational signing key and a rotating 1,568-byte `ML-KEM-1024`
/// deniable identity encapsulation key.
#[derive(Clone, PartialEq, Eq)]
pub struct DelegationCert {
    version: u32,
    root_pk: RootPublicKey,
    op_pk_bytes: Arc<[u8; OP_PUBLIC_KEY_LENGTH]>,
    ik_kem_pk_bytes: Arc<[u8; IK_KEM_PUBLIC_KEY_LENGTH]>,
    cert_seq: u64,
    issued_at: u64,
    expires_at: u64,
    signature: RootSignature,
}

impl DelegationCert {
    /// Sign a new v3 [`DelegationCert`] using **hedged** `SLH-DSA-SHA2-256f` with
    /// `ctx = b"ratchetx2.delegation.v3"`.
    ///
    /// Validates `cert_seq`, timestamps, and `<= 95`-day TTL before invoking `SLH-DSA`.
    pub fn sign(
        root_sk: &RootSecretKey,
        op_pk: &OpPublicKey,
        ik_kem_pk: &IkKemPublicKey,
        cert_seq: u64,
        issued_at: u64,
        expires_at: u64,
    ) -> Result<Self> {
        let root_pk = root_sk.public_key();
        let body =
            DelegationCertBody::new(root_pk, op_pk, ik_kem_pk, cert_seq, issued_at, expires_at)?;
        let body_bytes = body.to_body_bytes();
        let signature = root_sk.try_sign(DELEGATION_CERT_CONTEXT, body_bytes.as_slice())?;
        Ok(Self {
            version: body.version,
            root_pk: body.root_pk,
            op_pk_bytes: Arc::from(body.op_pk_bytes),
            ik_kem_pk_bytes: Arc::from(body.ik_kem_pk_bytes),
            cert_seq: body.cert_seq,
            issued_at: body.issued_at,
            expires_at: body.expires_at,
            signature,
        })
    }

    /// Sign a new v3 [`DelegationCert`] with the default 90-day TTL (`expires_at = issued_at + 90 days`).
    pub fn sign_with_default_ttl(
        root_sk: &RootSecretKey,
        op_pk: &OpPublicKey,
        ik_kem_pk: &IkKemPublicKey,
        cert_seq: u64,
        issued_at: u64,
    ) -> Result<Self> {
        let expires_at = issued_at
            .checked_add(DEFAULT_CERT_TTL_MS)
            .ok_or(Error::InvalidCertValidity)?;
        Self::sign(root_sk, op_pk, ik_kem_pk, cert_seq, issued_at, expires_at)
    }

    /// Sign a [`DelegationCert`] with an explicit optional 32-byte FIPS 205 randomizer (`None`
    /// selects deterministic signing).
    ///
    /// Intended for deterministic KAT tests; production certificates MUST use
    /// [`sign`](Self::sign) (hedged).
    #[cfg(feature = "kat")]
    pub fn sign_with_opt_rand(
        root_sk: &RootSecretKey,
        op_pk: &OpPublicKey,
        ik_kem_pk: &IkKemPublicKey,
        cert_seq: u64,
        issued_at: u64,
        expires_at: u64,
        opt_rand: Option<&[u8; crate::SLH_RANDOMIZER_LENGTH]>,
    ) -> Result<Self> {
        let root_pk = root_sk.public_key();
        let body =
            DelegationCertBody::new(root_pk, op_pk, ik_kem_pk, cert_seq, issued_at, expires_at)?;
        let body_bytes = body.to_body_bytes();
        let signature =
            root_sk.sign_with_opt_rand(DELEGATION_CERT_CONTEXT, body_bytes.as_slice(), opt_rand)?;
        Ok(Self {
            version: body.version,
            root_pk: body.root_pk,
            op_pk_bytes: Arc::from(body.op_pk_bytes),
            ik_kem_pk_bytes: Arc::from(body.ik_kem_pk_bytes),
            cert_seq: body.cert_seq,
            issued_at: body.issued_at,
            expires_at: body.expires_at,
            signature,
        })
    }

    /// Assemble a [`DelegationCert`] from a validated [`DelegationCertBody`] and a signature
    /// produced externally (for example, by the ephemeral `slh_signer` Web Worker).
    ///
    /// Does NOT verify the signature; callers should verify before trusting unauthenticated input.
    #[must_use]
    pub fn from_body_and_signature(body: DelegationCertBody, signature: RootSignature) -> Self {
        Self {
            version: body.version,
            root_pk: body.root_pk,
            op_pk_bytes: Arc::from(body.op_pk_bytes),
            ik_kem_pk_bytes: Arc::from(body.ik_kem_pk_bytes),
            cert_seq: body.cert_seq,
            issued_at: body.issued_at,
            expires_at: body.expires_at,
            signature,
        }
    }

    /// Construct a [`DelegationCert`] from already-owned parts without copying `op_pk`, `ik_kem_pk`,
    /// or the 49,856-byte `SLH-DSA` signature.
    #[cfg(feature = "serde")]
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn from_owned_parts(
        version: u32,
        root_pk: RootPublicKey,
        op_pk_bytes: Box<[u8; OP_PUBLIC_KEY_LENGTH]>,
        ik_kem_pk_bytes: Box<[u8; IK_KEM_PUBLIC_KEY_LENGTH]>,
        cert_seq: u64,
        issued_at: u64,
        expires_at: u64,
        signature: RootSignature,
    ) -> Self {
        Self {
            version,
            root_pk,
            op_pk_bytes: Arc::from(op_pk_bytes),
            ik_kem_pk_bytes: Arc::from(ik_kem_pk_bytes),
            cert_seq,
            issued_at,
            expires_at,
            signature,
        }
    }

    /// Construct a [`DelegationCert`] from raw wire field slices, validating exact key/signature
    /// byte lengths ONLY so callers can invoke [`validate_cheap`](Self::validate_cheap) and
    /// verification methods explicitly.
    ///
    /// Performs zero ML-DSA matrix expansion and zero SLH-DSA verification.
    #[allow(clippy::too_many_arguments)]
    pub fn from_raw_parts(
        version: u32,
        root_pk: &[u8],
        op_pk: &[u8],
        ik_kem_pk: &[u8],
        cert_seq: u64,
        issued_at: u64,
        expires_at: u64,
        signature: &[u8],
    ) -> Result<Self> {
        let root_pk = RootPublicKey::from_slice(root_pk)?;
        if op_pk.len() != OP_PUBLIC_KEY_LENGTH {
            return Err(Error::InvalidOpPublicKey);
        }
        let op_pk_bytes: Arc<[u8; OP_PUBLIC_KEY_LENGTH]> = Arc::<[u8]>::from(op_pk)
            .try_into()
            .map_err(|_| Error::InvalidOpPublicKey)?;
        if ik_kem_pk.len() != IK_KEM_PUBLIC_KEY_LENGTH {
            return Err(Error::InvalidKemPublicKey);
        }
        let ik_kem_pk_bytes: Arc<[u8; IK_KEM_PUBLIC_KEY_LENGTH]> = Arc::<[u8]>::from(ik_kem_pk)
            .try_into()
            .map_err(|_| Error::InvalidKemPublicKey)?;
        let signature = RootSignature::from_slice(signature)?;
        Ok(Self {
            version,
            root_pk,
            op_pk_bytes,
            ik_kem_pk_bytes,
            cert_seq,
            issued_at,
            expires_at,
            signature,
        })
    }

    /// Certificate format version (must equal `3`).
    #[must_use]
    pub const fn version(&self) -> u32 {
        self.version
    }

    /// Root `SLH-DSA-SHA2-256f` public key.
    #[must_use]
    pub const fn root_pk(&self) -> RootPublicKey {
        self.root_pk
    }

    /// Derived 32-byte [`AccountId`] (`SHA-512(b"ratchetx2.account.v3\0" || root_pk)[..32]`).
    #[must_use]
    pub fn account_id(&self) -> AccountId {
        self.root_pk.account_id()
    }

    /// Borrow the raw 2,592-byte operational `ML-DSA-87` public key bytes.
    #[must_use]
    pub fn op_pk_bytes(&self) -> &[u8; OP_PUBLIC_KEY_LENGTH] {
        &self.op_pk_bytes
    }

    /// Expand and return the operational [`OpPublicKey`].
    #[must_use]
    pub fn op_public_key(&self) -> OpPublicKey {
        OpPublicKey::from_bytes(&self.op_pk_bytes)
    }

    /// Borrow the raw 1,568-byte certified `ML-KEM-1024` identity public key bytes.
    #[must_use]
    pub fn ik_kem_pk_bytes(&self) -> &[u8; IK_KEM_PUBLIC_KEY_LENGTH] {
        &self.ik_kem_pk_bytes
    }

    /// Validate and return the certified [`IkKemPublicKey`].
    pub fn ik_kem_public_key(&self) -> Result<IkKemPublicKey> {
        IkKemPublicKey::from_bytes(&self.ik_kem_pk_bytes)
    }

    /// Monotonic delegation sequence number.
    #[must_use]
    pub const fn cert_seq(&self) -> u64 {
        self.cert_seq
    }

    /// Issuance timestamp in ms since Unix epoch.
    #[must_use]
    pub const fn issued_at(&self) -> u64 {
        self.issued_at
    }

    /// Expiration timestamp in ms since Unix epoch.
    #[must_use]
    pub const fn expires_at(&self) -> u64 {
        self.expires_at
    }

    /// Borrow the 49,856-byte `SLH-DSA-SHA2-256f` signature.
    #[must_use]
    pub fn signature(&self) -> &RootSignature {
        &self.signature
    }

    /// Return the canonical 4,252-byte signed body (`cert_body_bytes`).
    #[must_use]
    pub fn cert_body_bytes(&self) -> Box<[u8; CERT_BODY_LENGTH]> {
        encode_body_bytes(
            self.version,
            &self.root_pk,
            &self.op_pk_bytes,
            &self.ik_kem_pk_bytes,
            self.cert_seq,
            self.issued_at,
            self.expires_at,
        )
    }

    /// Compute `cert_body_digest = SHA-512(cert_body_bytes)` (`64` bytes), used for full-field
    /// anti-equivocation pinning.
    #[must_use]
    pub fn cert_body_digest(&self) -> [u8; CERT_BODY_DIGEST_LENGTH] {
        compute_body_digest(
            self.version,
            &self.root_pk,
            &self.op_pk_bytes,
            &self.ik_kem_pk_bytes,
            self.cert_seq,
            self.issued_at,
            self.expires_at,
        )
    }

    /// Compute the canonical 64-byte commitment:
    /// `SHA-512(b"ratchetx2.cert-digest.v3\0" || cert_body_bytes || signature)`.
    #[must_use]
    pub fn cert_digest(&self) -> [u8; CERT_DIGEST_LENGTH] {
        let digest = Sha512::new()
            .chain_update(CERT_DIGEST_DOMAIN)
            .chain_update(self.version.to_be_bytes())
            .chain_update(self.root_pk.as_bytes())
            .chain_update(self.op_pk_bytes.as_slice())
            .chain_update(self.ik_kem_pk_bytes.as_slice())
            .chain_update(self.cert_seq.to_be_bytes())
            .chain_update(self.issued_at.to_be_bytes())
            .chain_update(self.expires_at.to_be_bytes())
            .chain_update(self.signature.as_slice())
            .finalize();
        let mut out = [0u8; CERT_DIGEST_LENGTH];
        out.copy_from_slice(digest.as_slice());
        out
    }

    /// Execute ALL cheap structural and account-binding checks strictly BEFORE `SLH-DSA` verify:
    /// - `version == 3`
    /// - `1 <= cert_seq <= MAX_SAFE_INTEGER`
    /// - `1 <= issued_at < expires_at <= MAX_SAFE_INTEGER`
    /// - `expires_at - issued_at <= 95 days`
    /// - `ik_kem_pk` satisfies FIPS 203 `ML-KEM-1024` coefficient modulus bounds (`< 3329`)
    /// - If `expected_account_id` is `Some`, `AccountId(root_pk) == expected_account_id`
    /// - If `expected_root_pk` is `Some`, `root_pk == expected_root_pk`
    pub fn validate_cheap(
        &self,
        expected_account_id: Option<&AccountId>,
        expected_root_pk: Option<&RootPublicKey>,
    ) -> Result<()> {
        validate_cert_fields_cheap(self.version, self.cert_seq, self.issued_at, self.expires_at)?;
        let _ = IkKemPublicKey::from_bytes(&self.ik_kem_pk_bytes)?;
        if let Some(expected_root) = expected_root_pk
            && self.root_pk != *expected_root
        {
            return Err(Error::RootKeyMismatch);
        }
        if let Some(expected_id) = expected_account_id
            && self.account_id() != *expected_id
        {
            return Err(Error::AccountIdMismatch);
        }
        Ok(())
    }

    /// Check certificate freshness for live RPCs / `PublishV3`:
    /// `issued_at <= server_now + max_clock_skew_ms` and
    /// `server_now - max_clock_skew_ms < expires_at`.
    pub fn check_freshness_live(&self, server_now_ms: u64, max_clock_skew_ms: u64) -> Result<()> {
        validate_timestamp(server_now_ms)?;
        let now = u128::from(server_now_ms);
        let skew = u128::from(max_clock_skew_ms);
        if u128::from(self.issued_at) > now + skew {
            return Err(Error::CertNotYetValid);
        }
        if now >= u128::from(self.expires_at) + skew {
            return Err(Error::CertExpired);
        }
        Ok(())
    }

    /// Check certificate freshness against relay-assigned `enqueued_at` for `InitialMessageV3`:
    /// `issued_at <= enqueued_at + max_clock_skew_ms` and
    /// `enqueued_at <= expires_at + max_clock_skew_ms`.
    pub fn check_freshness_at_enqueue(
        &self,
        enqueued_at_ms: u64,
        max_clock_skew_ms: u64,
    ) -> Result<()> {
        validate_timestamp(enqueued_at_ms)?;
        let enq = u128::from(enqueued_at_ms);
        let skew = u128::from(max_clock_skew_ms);
        if u128::from(self.issued_at) > enq + skew {
            return Err(Error::CertNotYetValid);
        }
        if enq > u128::from(self.expires_at) + skew {
            return Err(Error::CertExpired);
        }
        Ok(())
    }

    /// Check revocation floor (`cert_seq >= revoked_before_seq`) and optional superseded cutoff
    /// (`enqueued_at <= superseded_at + max_clock_skew_ms`).
    pub fn check_revocation_and_superseded(
        &self,
        revoked_before_seq: u64,
        superseded_at_ms: Option<u64>,
        enqueued_at_ms: u64,
        max_clock_skew_ms: u64,
    ) -> Result<()> {
        if revoked_before_seq > MAX_SAFE_INTEGER {
            return Err(Error::InvalidRevocationSeq);
        }
        validate_timestamp(enqueued_at_ms)?;
        if self.cert_seq < revoked_before_seq {
            return Err(Error::CertRevoked);
        }
        if let Some(sup_at) = superseded_at_ms {
            validate_timestamp(sup_at)?;
            if u128::from(enqueued_at_ms) > u128::from(sup_at) + u128::from(max_clock_skew_ms) {
                return Err(Error::CertSuperseded);
            }
        }
        Ok(())
    }

    /// Verify the `SLH-DSA-SHA2-256f` cryptographic signature over `cert_body_bytes` with
    /// `ctx = b"ratchetx2.delegation.v3"`.
    ///
    /// Validates the intrinsic version, sequence and validity bounds before signature work.
    /// For account binding, freshness and pin checks, use [`verify_live`](Self::verify_live) / [`verify_for_initial`](Self::verify_for_initial).
    pub fn verify_signature(&self) -> Result<()> {
        self.validate_cheap(None, None)?;
        let body_bytes = self.cert_body_bytes();
        self.root_pk.verify(
            DELEGATION_CERT_CONTEXT,
            body_bytes.as_slice(),
            self.signature.as_slice(),
        )
    }

    /// Verify cheap structural invariants, account/root binding, live freshness, anti-rollback /
    /// anti-equivocation against an optional [`CertPin`], and ONLY THEN verify the `SLH-DSA`
    /// signature.
    ///
    /// Returns the [`CertPinOutcome`] describing whether an existing pin stayed unchanged or
    /// advanced to a higher `cert_seq`.
    pub fn verify_live(
        &self,
        expected_account_id: &AccountId,
        expected_root_pk: Option<&RootPublicKey>,
        pin: Option<&CertPin>,
        server_now_ms: u64,
        max_clock_skew_ms: u64,
    ) -> Result<CertPinOutcome> {
        // 1. Cheap structural + account/root binding checks first.
        self.validate_cheap(Some(expected_account_id), expected_root_pk)?;
        // 2. Cheap live freshness check before SLH-DSA verify.
        self.check_freshness_live(server_now_ms, max_clock_skew_ms)?;
        // 3. Cheap anti-rollback / anti-equivocation check against pin before SLH-DSA verify.
        let outcome = match pin {
            Some(existing) => existing.check_live(self)?,
            None => CertPinOutcome::Advance(CertPin::from_cert(self)),
        };
        // 4. Expensive SLH-DSA-SHA2-256f verify only after all cheap checks pass.
        self.verify_signature()?;
        Ok(outcome)
    }

    /// Verify cheap structural invariants, account/root binding, revocation/superseded bounds,
    /// enqueue-time freshness, anti-rollback / anti-equivocation against an optional [`CertPin`],
    /// and ONLY THEN verify the `SLH-DSA` signature for an `InitialMessageV3`.
    #[allow(clippy::too_many_arguments)]
    pub fn verify_for_initial(
        &self,
        expected_account_id: &AccountId,
        expected_root_pk: Option<&RootPublicKey>,
        pin: Option<&CertPin>,
        enqueued_at_ms: u64,
        revoked_before_seq: u64,
        superseded_at_ms: Option<u64>,
        max_clock_skew_ms: u64,
    ) -> Result<CertPinOutcome> {
        // 1. Cheap structural + account/root binding checks first.
        self.validate_cheap(Some(expected_account_id), expected_root_pk)?;
        // 2. Cheap revocation + superseded cutoff check.
        self.check_revocation_and_superseded(
            revoked_before_seq,
            superseded_at_ms,
            enqueued_at_ms,
            max_clock_skew_ms,
        )?;
        // 3. Cheap freshness check against relay-assigned `enqueued_at`.
        self.check_freshness_at_enqueue(enqueued_at_ms, max_clock_skew_ms)?;
        // 4. Cheap pin anti-rollback / anti-equivocation check.
        let outcome = match pin {
            Some(existing) => existing.check_for_initial(
                self,
                enqueued_at_ms,
                revoked_before_seq,
                superseded_at_ms,
                max_clock_skew_ms,
            )?,
            None => CertPinOutcome::Advance(CertPin::from_cert(self)),
        };
        // 5. Expensive SLH-DSA-SHA2-256f verify only after all cheap checks pass.
        self.verify_signature()?;
        Ok(outcome)
    }

    /// Returns `true` when silent background renewal should trigger (`now_ms >= issued_at + 50 days`).
    #[must_use]
    pub const fn needs_renewal(&self, now_ms: u64) -> bool {
        now_ms >= self.issued_at.saturating_add(CERT_RENEWAL_AGE_MS)
    }

    /// Returns `true` when the certificate still has at least 31 days of runway before `expires_at`
    /// (`expires_at - now_ms >= 31 days`), required to originate a new `InitialMessageV3`.
    #[must_use]
    pub const fn has_initial_runway(&self, now_ms: u64) -> bool {
        self.expires_at.saturating_sub(now_ms) >= MIN_INITIAL_RUNWAY_MS
    }
}

impl fmt::Debug for DelegationCert {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DelegationCert")
            .field("version", &self.version)
            .field("root_pk", &self.root_pk)
            .field("cert_seq", &self.cert_seq)
            .field("issued_at", &self.issued_at)
            .field("expires_at", &self.expires_at)
            .field("signature", &self.signature)
            .finish_non_exhaustive()
    }
}

/// Full-field anti-rollback / anti-equivocation pin stored per [`AccountId`] by both the
/// `IdentityV3` Durable Object and peer clients.
///
/// Pinning `cert_body_digest = SHA-512(cert_body_bytes)` alongside `highest_cert_seq` prevents
/// silent validity-date or operational-key equivocation at the same sequence number.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct CertPin {
    /// Derived 32-byte account routing handle.
    pub account_id: AccountId,
    /// Pinned 64-byte `SLH-DSA-SHA2-256f` root public key.
    pub root_pk: RootPublicKey,
    /// Highest verified `cert_seq` observed for this account.
    pub highest_cert_seq: u64,
    /// `SHA-512(cert_body_bytes)` of the certificate pinned at `highest_cert_seq`.
    pub cert_body_digest: [u8; CERT_BODY_DIGEST_LENGTH],
}

impl CertPin {
    /// Construct a pin from a certificate (callers MUST only persist pins built from verified
    /// certificates).
    #[must_use]
    pub fn from_cert(cert: &DelegationCert) -> Self {
        Self {
            account_id: cert.account_id(),
            root_pk: cert.root_pk(),
            highest_cert_seq: cert.cert_seq(),
            cert_body_digest: cert.cert_body_digest(),
        }
    }

    /// Construct a [`CertPin`] from persisted fields, validating `account_id == root_pk.account_id()`
    /// and `1 <= highest_cert_seq <= MAX_SAFE_INTEGER`.
    pub fn new(
        root_pk: RootPublicKey,
        highest_cert_seq: u64,
        cert_body_digest: [u8; CERT_BODY_DIGEST_LENGTH],
    ) -> Result<Self> {
        if highest_cert_seq == 0 || highest_cert_seq > MAX_SAFE_INTEGER {
            return Err(Error::InvalidCertSeq);
        }
        Ok(Self {
            account_id: root_pk.account_id(),
            root_pk,
            highest_cert_seq,
            cert_body_digest,
        })
    }

    /// Check a candidate certificate against this pin for live RPCs / `PublishV3`.
    ///
    /// Rejects any `root_pk` mismatch, any `cert_seq < highest_cert_seq`, and any
    /// `cert_seq == highest_cert_seq` whose `cert_body_digest` differs from the pinned digest.
    pub fn check_live(&self, cert: &DelegationCert) -> Result<CertPinOutcome> {
        if cert.root_pk != self.root_pk {
            return Err(Error::RootKeyMismatch);
        }
        if cert.account_id() != self.account_id {
            return Err(Error::AccountIdMismatch);
        }
        if cert.cert_seq < self.highest_cert_seq {
            return Err(Error::CertRollback {
                seen: cert.cert_seq,
                pinned: self.highest_cert_seq,
            });
        }
        if cert.cert_seq == self.highest_cert_seq {
            let digest = cert.cert_body_digest();
            if !bool::from(digest.as_slice().ct_eq(self.cert_body_digest.as_slice())) {
                return Err(Error::CertEquivocation {
                    cert_seq: cert.cert_seq,
                });
            }
            return Ok(CertPinOutcome::Unchanged);
        }
        Ok(CertPinOutcome::Advance(Self::from_cert(cert)))
    }

    /// Check a candidate certificate against this pin for an `InitialMessageV3` enqueued at
    /// `enqueued_at_ms`.
    ///
    /// Unlike [`check_live`](Self::check_live), a strictly older `cert_seq < highest_cert_seq` is
    /// accepted **only** when it is not revoked (`cert_seq >= revoked_before_seq`) AND was
    /// superseded strictly on or after `enqueued_at_ms - max_clock_skew_ms`
    /// (`superseded_at_ms` is `Some(t)` with `enqueued_at_ms <= t + max_clock_skew_ms`). Accepting
    /// a superseded in-flight initial returns [`CertPinOutcome::SupersededAccepted`] and never
    /// downgrades `highest_cert_seq`.
    pub fn check_for_initial(
        &self,
        cert: &DelegationCert,
        enqueued_at_ms: u64,
        revoked_before_seq: u64,
        superseded_at_ms: Option<u64>,
        max_clock_skew_ms: u64,
    ) -> Result<CertPinOutcome> {
        if cert.root_pk != self.root_pk {
            return Err(Error::RootKeyMismatch);
        }
        if cert.account_id() != self.account_id {
            return Err(Error::AccountIdMismatch);
        }
        cert.check_revocation_and_superseded(
            revoked_before_seq,
            superseded_at_ms,
            enqueued_at_ms,
            max_clock_skew_ms,
        )?;
        if cert.cert_seq < self.highest_cert_seq {
            if superseded_at_ms.is_none() {
                return Err(Error::CertRollback {
                    seen: cert.cert_seq,
                    pinned: self.highest_cert_seq,
                });
            }
            return Ok(CertPinOutcome::SupersededAccepted);
        }
        if cert.cert_seq == self.highest_cert_seq {
            let digest = cert.cert_body_digest();
            if !bool::from(digest.as_slice().ct_eq(self.cert_body_digest.as_slice())) {
                return Err(Error::CertEquivocation {
                    cert_seq: cert.cert_seq,
                });
            }
            return Ok(CertPinOutcome::Unchanged);
        }
        Ok(CertPinOutcome::Advance(Self::from_cert(cert)))
    }
}

impl fmt::Debug for CertPin {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CertPin")
            .field("account_id", &self.account_id)
            .field("root_pk", &self.root_pk)
            .field("highest_cert_seq", &self.highest_cert_seq)
            .finish_non_exhaustive()
    }
}

/// Outcome of checking a certificate against an existing [`CertPin`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CertPinOutcome {
    /// Same `cert_seq` and identical `cert_body_digest` as the pinned certificate.
    Unchanged,
    /// Strictly newer `cert_seq`; persist this updated pin once full verification succeeds.
    Advance(CertPin),
    /// Verified pre-`superseded_at` in-flight initial using an older, non-revoked `cert_seq`;
    /// keep the existing pin unchanged (never downgrade `highest_cert_seq`).
    SupersededAccepted,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{IkKemSecretKey, OpSecretKey, RootSecretKey};

    #[test]
    fn delegation_cert_clone_shares_backing_signature_and_key_buffers() {
        let root_sk = RootSecretKey::from_seeds(&[0x11; 32], &[0x22; 32], &[0x33; 32]);
        let op_sk = OpSecretKey::from_seed(&[0x44; 32]);
        let ik_kem_sk = IkKemSecretKey::from_seed(&[0x55; 64]);
        let cert = DelegationCert::sign_with_default_ttl(
            &root_sk,
            &op_sk.public_key(),
            &ik_kem_sk.public_key(),
            1,
            1_700_000_000_000,
        )
        .unwrap();
        let cloned = cert.clone();
        assert_eq!(cert, cloned);
        assert!(core::ptr::eq(
            cert.signature().as_bytes().as_ptr(),
            cloned.signature().as_bytes().as_ptr(),
        ));
        assert!(core::ptr::eq(
            cert.op_pk_bytes().as_ptr(),
            cloned.op_pk_bytes().as_ptr(),
        ));
        assert!(core::ptr::eq(
            cert.ik_kem_pk_bytes().as_ptr(),
            cloned.ik_kem_pk_bytes().as_ptr(),
        ));
        let boxed = cloned.signature().clone().into_boxed_bytes();
        assert_eq!(boxed.as_slice(), cert.signature().as_slice());
    }
}
