//! Certificate rotation candidate preparation, runway/renewal checks, and off-thread signing
//! assembly (`PreparedCertRotation`, `SignedCertRotation`).

use core::fmt;

use pq_identity::{
    CERT_BODY_LENGTH, DELEGATION_CERT_CONTEXT, DelegationCert, DelegationCertBody, IkKemSecretKey,
    OpSecretKey, RootPublicKey, RootSecretKey, RootSignature,
};
use protocol::MAX_SAFE_INTEGER;
use zeroize::ZeroizeOnDrop;

use crate::{
    Client,
    error::{ErrorKind, Result},
};

/// Generate fresh `ML-DSA-87` operational and `ML-KEM-1024` deniable identity secret keys and a
/// canonical 4,252-byte `DelegationCertBody` (`cert_seq = 1`, 90-day TTL) for initial account
/// creation (e.g. before passing `cert_body_bytes` to the browser `slh_signer` Web Worker).
pub fn prepare_initial_cert(
    root_pk: RootPublicKey,
    issued_at: u64,
) -> Result<PreparedCertRotation> {
    prepare_cert_rotation_for_root(root_pk, 1, issued_at)
}

/// Generate fresh `ML-DSA-87` operational and `ML-KEM-1024` deniable identity secret keys and a
/// canonical 4,252-byte `DelegationCertBody` for `(root_pk, cert_seq, issued_at)` with the default
/// 90-day TTL.
pub fn prepare_cert_rotation_for_root(
    root_pk: RootPublicKey,
    cert_seq: u64,
    issued_at: u64,
) -> Result<PreparedCertRotation> {
    let op_key = OpSecretKey::try_generate()?;
    let ik_kem_key = IkKemSecretKey::try_generate()?;
    let body = DelegationCertBody::new_with_default_ttl(
        root_pk,
        &op_key.public_key(),
        &ik_kem_key.public_key(),
        cert_seq,
        issued_at,
    )?;
    let cert_body_bytes = body.to_body_bytes();
    Ok(PreparedCertRotation {
        op_key,
        ik_kem_key,
        body,
        cert_body_bytes,
    })
}

/// Unsigned candidate operational + deniable identity keypairs and canonical 4,252-byte
/// `cert_body_bytes` produced by [`Client::prepare_cert_rotation`] or [`prepare_initial_cert`],
/// ready for off-thread `SLH-DSA-SHA2-256f` signing in the browser `slh_signer` Web Worker or
/// synchronous signing via [`PreparedCertRotation::sign_with_root`].
///
/// Zeroizes both candidate secret seeds on drop; its [`Debug`] redacts all key material.
pub struct PreparedCertRotation {
    op_key: OpSecretKey,
    ik_kem_key: IkKemSecretKey,
    body: DelegationCertBody,
    cert_body_bytes: Box<[u8; CERT_BODY_LENGTH]>,
}

impl ZeroizeOnDrop for PreparedCertRotation {}

impl fmt::Debug for PreparedCertRotation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PreparedCertRotation")
            .field("body", &self.body)
            .finish_non_exhaustive()
    }
}

impl PreparedCertRotation {
    /// Canonical 4,252-byte `cert_body_bytes` to pass to the ephemeral `slh_signer` Web Worker
    /// (`"slh_sign_cert"`).
    #[must_use]
    pub fn cert_body_bytes(&self) -> &[u8; CERT_BODY_LENGTH] {
        &self.cert_body_bytes
    }

    /// Validated unsigned [`DelegationCertBody`].
    #[must_use]
    pub fn body(&self) -> &DelegationCertBody {
        &self.body
    }

    /// Sequence number assigned to this candidate certificate.
    #[must_use]
    pub const fn cert_seq(&self) -> u64 {
        self.body.cert_seq()
    }

    /// Issuance timestamp (ms since Unix epoch).
    #[must_use]
    pub const fn issued_at(&self) -> u64 {
        self.body.issued_at()
    }

    /// Expiration timestamp (ms since Unix epoch).
    #[must_use]
    pub const fn expires_at(&self) -> u64 {
        self.body.expires_at()
    }

    /// Assemble and cryptographically verify a [`SignedCertRotation`] from the 49,856-byte
    /// `SLH-DSA-SHA2-256f` `signature` produced externally (e.g. by the `slh_signer` Web Worker).
    pub fn finish_with_signature(self, signature: RootSignature) -> Result<SignedCertRotation> {
        let cert = DelegationCert::from_body_and_signature(self.body, signature);
        cert.verify_signature()?;
        Ok(SignedCertRotation {
            op_key: self.op_key,
            ik_kem_key: self.ik_kem_key,
            cert,
        })
    }

    /// Convenience synchronous signing path for native callers and tests using `root_sk` directly
    /// (hedged `SLH-DSA-SHA2-256f` with `ctx = b"ratchetx2.delegation.v3"`).
    pub fn sign_with_root(self, root_sk: &RootSecretKey) -> Result<SignedCertRotation> {
        if root_sk.public_key() != self.body.root_pk() {
            return Err(ErrorKind::UnexpectedPeer.into());
        }
        let signature =
            root_sk.try_sign(DELEGATION_CERT_CONTEXT, self.cert_body_bytes.as_slice())?;
        let cert = DelegationCert::from_body_and_signature(self.body, signature);
        Ok(SignedCertRotation {
            op_key: self.op_key,
            ik_kem_key: self.ik_kem_key,
            cert,
        })
    }
}

/// Verified candidate `(op_key, ik_kem_key, cert)` tuple ready to pass into
/// [`Client::stage_pending_cert`] or [`Client::from_initial_cert`].
///
/// Zeroizes `op_key` and `ik_kem_key` on drop; [`Debug`] redacts key material.
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct SignedCertRotation {
    #[cfg_attr(feature = "serde", serde(with = "crate::serde_helpers::op_secret_key"))]
    pub(crate) op_key: OpSecretKey,
    #[cfg_attr(
        feature = "serde",
        serde(with = "crate::serde_helpers::ik_kem_secret_key")
    )]
    pub(crate) ik_kem_key: IkKemSecretKey,
    pub(crate) cert: DelegationCert,
}

impl ZeroizeOnDrop for SignedCertRotation {}

impl fmt::Debug for SignedCertRotation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SignedCertRotation")
            .field("cert", &self.cert)
            .finish_non_exhaustive()
    }
}

impl SignedCertRotation {
    /// Borrow the signed [`DelegationCert`].
    #[must_use]
    pub fn cert(&self) -> &DelegationCert {
        &self.cert
    }

    /// Sequence number of the signed certificate.
    #[must_use]
    pub const fn cert_seq(&self) -> u64 {
        self.cert.cert_seq()
    }

    /// Consume and return `(op_key, ik_kem_key, cert)` (e.g. for [`Client::from_initial_cert`]).
    #[must_use]
    pub fn into_parts(self) -> (OpSecretKey, IkKemSecretKey, DelegationCert) {
        (self.op_key, self.ik_kem_key, self.cert)
    }
}

impl<H> Client<H> {
    /// Returns `true` when silent background renewal of the active `DelegationCert` should trigger
    /// (`now >= issued_at + 50 days`, leaving a 40-day runway).
    #[must_use]
    pub fn needs_cert_renewal(&self) -> bool {
        self.needs_cert_renewal_at(self.clock.now())
    }

    /// Returns `true` when silent background renewal should trigger at `now_ms`
    /// (`now_ms >= active_cert.issued_at() + 50 days`).
    #[must_use]
    pub const fn needs_cert_renewal_at(&self, now_ms: u64) -> bool {
        self.state.active_cert.needs_renewal(now_ms)
    }

    /// Returns `true` when the active `DelegationCert` still has at least 31 days of runway
    /// before `expires_at` (required to originate a new `InitialBodyV3`).
    #[must_use]
    pub fn has_initial_runway(&self) -> bool {
        self.has_initial_runway_at(self.clock.now())
    }

    /// Returns `true` when the active `DelegationCert` has at least 31 days of remaining runway
    /// at `now_ms`.
    #[must_use]
    pub const fn has_initial_runway_at(&self, now_ms: u64) -> bool {
        self.state.active_cert.has_initial_runway(now_ms)
    }

    /// Compute the next non-equivocating certificate sequence number:
    /// `max(local_highest_cert_seq, relay_cert_seq, server_cert_seq) + 1` (checked against
    /// `MAX_SAFE_INTEGER`).
    pub fn next_cert_seq_for_server(&self, server_cert_seq: u64) -> Result<u64> {
        if server_cert_seq > MAX_SAFE_INTEGER {
            return Err(ErrorKind::InvalidArgument.into());
        }
        let base = self
            .state
            .highest_local_cert_seq()
            .max(self.state.relay_cert_seq)
            .max(server_cert_seq);
        base.checked_add(1)
            .filter(|&seq| seq <= MAX_SAFE_INTEGER)
            .ok_or_else(|| ErrorKind::CounterExhausted.into())
    }

    /// Whether a previously committed empty-install rotation still has an unfinished follow-up
    /// OPK refill recorded on this [`Client`].
    /// Whether an in-memory empty-install certificate rotation on this [`Client`] instance has
    /// already committed on the relay and is only awaiting its follow-up OPK refill.
    ///
    /// Note: this marker is in-memory on `Client` (not serialized in [`crate::ClientState`]).
    /// Across process restarts, inspect [`Client::active_cert_seq`] and
    /// [`Client::pending_mutation`] and resume refills via [`Client::resume_mutation`] or
    /// [`Client::refill_prekeys_v3`].
    #[must_use]
    pub fn has_pending_post_rotation_refill(&self) -> bool {
        self.pending_post_rotation_refill.is_some()
    }

    /// Phase 1 of non-blocking `DelegationCert` rotation (read-only, safe outside engine locks):
    /// generates fresh `ML-DSA-87` `op_sk_pending` and `ML-KEM-1024` `ik_kem_sk_pending` keys and
    /// builds canonical 4,252-byte `cert_body_bytes` with
    /// `cert_seq = max(local_cert_seq, relay_cert_seq, server_cert_seq) + 1` and 90-day TTL
    /// stamped from the client's trusted clock.
    pub fn prepare_cert_rotation(
        &self,
        server_cert_seq: Option<u64>,
    ) -> Result<PreparedCertRotation> {
        let issued_at = self.trusted_timestamp()?;
        self.prepare_cert_rotation_at(issued_at, server_cert_seq)
    }

    /// Like [`prepare_cert_rotation`](Self::prepare_cert_rotation) with an explicit `issued_at`
    /// timestamp in milliseconds since the Unix epoch.
    pub fn prepare_cert_rotation_at(
        &self,
        issued_at: u64,
        server_cert_seq: Option<u64>,
    ) -> Result<PreparedCertRotation> {
        let next_seq = self.next_cert_seq_for_server(server_cert_seq.unwrap_or(0))?;
        prepare_cert_rotation_for_root(self.root_pk, next_seq, issued_at)
    }

    pub(super) fn validate_candidate_cert(&self, signed: &SignedCertRotation) -> Result<()> {
        if self.pending_mutation().is_some() && !self.recovery_base_available() {
            return Err(ErrorKind::StaleVersion.into());
        }
        signed
            .cert
            .validate_cheap(Some(&self.account_id), Some(&self.root_pk))?;
        if signed.cert.op_pk_bytes() != signed.op_key.public_key().as_bytes()
            || signed.cert.ik_kem_pk_bytes() != signed.ik_kem_key.public_key().as_bytes()
        {
            return Err(ErrorKind::InvalidKeys.into());
        }
        let min_existing_seq = self
            .state
            .highest_local_cert_seq()
            .max(self.state.relay_cert_seq);
        if signed.cert.cert_seq() <= min_existing_seq {
            return Err(ErrorKind::CertEquivocation.into());
        }
        Ok(())
    }
}
