//! Two-tier `{active, pending}` `DelegationCert` rotation, prekey publishing (`PublishV3`),
//! non-rotating OPK batch refills (`RefillPrekeysV3`), relay reconciliation (`GetManifestV3`),
//! and `StaleCertSeq` re-sign recovery (§3.2–§3.3).
//!
//! # Browser `slh_signer` Web Worker Flow (Zero Engine Locks Across Signing/RPCs)
//!
//! 1. **Prepare** ([`Client::prepare_cert_rotation`]): read-only; generates a fresh `ML-DSA-87`
//!    operational secret key `op_sk_pending` and builds the canonical 2,684-byte
//!    `cert_body_bytes` for `next_cert_seq = max(local_cert_seq, server_cert_seq) + 1`.
//! 2. **Sign** (outside all locks): pass `cert_body_bytes` to the ephemeral `slh_signer` Web
//!    Worker (`slh_sign_cert`) and assemble with [`PreparedCertRotation::finish_with_signature`],
//!    or in native/tests call [`PreparedCertRotation::sign_with_root`].
//! 3. **Stage** ([`Client::stage_pending_cert`]): re-signs the active SPK and every outstanding
//!    OPK batch Merkle root via [`x3dh::LocalPrekeys::resign_for_rotation`] (never incrementing
//!    SPK `generation` and never evicting retained decapsulation keys), mints a fresh private
//!    32-byte `notify_key`, builds `PublishV3Request` (with `compromise_revoke`), and stores
//!    `{pending_op_key, pending_cert, pending_notify_key}` while keeping routine RPCs signing
//!    with `active_op_key`. Persist [`Client::state`] BEFORE transmitting!
//! 4. **Transmit** ([`transmit_publish_v3_with`] / [`Client::transmit_publish_v3`]) outside locks.
//! 5. **Commit or Reconcile**: call [`Client::commit_pending_cert`] on ACK,
//!    [`Client::rollback_pending_cert_on_refusal`] on definitive server refusal, or
//!    [`Client::reconcile_with_manifest_v3`] / [`Client::reconcile_with_server`] after an
//!    ambiguous network failure or `StaleCertSeq`.

use core::fmt;
use protocol::handshake_v3::{OwnerBase, new_operation_id};

use bytes::Bytes;
use pq_identity::{
    CERT_BODY_LENGTH, DELEGATION_CERT_CONTEXT, DelegationCert, DelegationCertBody,
    MAX_OPK_BATCH_SIZE, OpSecretKey, RootPublicKey, RootSecretKey, RootSignature,
    opk_batch_signing_bytes,
};
use protocol::{
    MAX_CLOCK_SKEW, MAX_SAFE_INTEGER, NormalizedAudience, PROTOCOL_VERSION,
    auth::AuthContext,
    handshake_v3::{
        CapabilityManifestV3, GetManifestV3Request, GetManifestV3Response, LocalHandshakeV3,
        NOTIFY_KEY_LENGTH, OpkBatchV3, PublishV3Request, PublishV3Response, RefillPrekeysV3Request,
        RefillPrekeysV3Response, SpkInstallV3, SpkResignV3, SpkUpdate,
    },
};
use subtle::ConstantTimeEq;
use x3dh::{EvictedGeneration, MANIFEST_DIGEST_LENGTH, PrekeyId};
use zeroize::{ZeroizeOnDrop, Zeroizing};

use crate::{
    Client, DEFAULT_MANIFEST_TTL_MS, EvictedManifestDigest,
    error::{ErrorKind, Result},
};

/// Generate a fresh `ML-DSA-87` operational secret key and canonical 2,684-byte
/// `DelegationCertBody` (`cert_seq = 1`, 90-day TTL) for initial account creation (e.g. before
/// passing `cert_body_bytes` to the browser `slh_signer` Web Worker).
pub fn prepare_initial_cert(
    root_pk: RootPublicKey,
    issued_at: u64,
) -> Result<PreparedCertRotation> {
    prepare_cert_rotation_for_root(root_pk, 1, issued_at)
}

/// Generate a fresh `ML-DSA-87` operational secret key and canonical 2,684-byte
/// `DelegationCertBody` for `(root_pk, cert_seq, issued_at)` with the default 90-day TTL.
pub fn prepare_cert_rotation_for_root(
    root_pk: RootPublicKey,
    cert_seq: u64,
    issued_at: u64,
) -> Result<PreparedCertRotation> {
    let op_key = OpSecretKey::try_generate()?;
    let body = DelegationCertBody::new_with_default_ttl(
        root_pk,
        &op_key.public_key(),
        cert_seq,
        issued_at,
    )?;
    let cert_body_bytes = body.to_body_bytes();
    Ok(PreparedCertRotation {
        op_key,
        body,
        cert_body_bytes,
    })
}

/// Unsigned candidate operational keypair and canonical 2,684-byte `cert_body_bytes` produced by
/// [`Client::prepare_cert_rotation`] or [`prepare_initial_cert`], ready for off-thread
/// `SLH-DSA-SHA2-256f` signing in the browser `slh_signer` Web Worker or synchronous signing via
/// [`PreparedCertRotation::sign_with_root`].
///
/// Zeroizes the candidate `ML-DSA-87` secret seed on drop; its [`Debug`] redacts all key material.
pub struct PreparedCertRotation {
    op_key: OpSecretKey,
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
    /// Canonical 2,684-byte `cert_body_bytes` to pass to the ephemeral `slh_signer` Web Worker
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
            cert,
        })
    }
}

/// Verified candidate operational keypair `(op_key, cert)` ready to pass into
/// [`Client::stage_pending_cert`] or [`Client::from_initial_cert`].
///
/// Zeroizes `op_key` on drop; [`Debug`] redacts key material.
pub struct SignedCertRotation {
    pub(crate) op_key: OpSecretKey,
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

    /// Consume and return `(op_key, cert)` (e.g. for [`Client::from_initial_cert`]).
    #[must_use]
    pub fn into_parts(self) -> (OpSecretKey, DelegationCert) {
        (self.op_key, self.cert)
    }
}

/// A staged `{active, pending}` delegation certificate rotation ready to transmit via
/// [`transmit_publish_v3_with`] / [`Client::transmit_publish_v3`] AFTER persisting
/// [`Client::state`].
///
/// Call [`Client::commit_pending_cert`] once `PublishV3` succeeds, or
/// [`Client::rollback_pending_cert_on_refusal`] if the relay definitively refuses it.
pub struct PreparedCertPublishV3 {
    /// Signed `PublishV3Request` carrying the new `DelegationCert`, signed manifest, re-signed
    /// SPK + OPK batch roots (or newly installed generation), fresh `notify_key`, and
    /// `compromise_revoke` flag.
    pub request: PublishV3Request,
    /// Certificate sequence number staged in `pending_cert`.
    pub cert_seq: u64,
    /// Manifest sequence number assigned to this publish.
    pub manifest_seq: u64,
    /// SPK generation bound by the manifest.
    pub generation: u64,
    /// Whether compromise revocation was requested (`revoked_before_seq = cert_seq`).
    pub compromise_revoke: bool,
    pub(crate) spk_id: PrekeyId,
    pub(crate) manifest_digest: [u8; MANIFEST_DIGEST_LENGTH],
    pub(crate) evicted_manifest_digest: Vec<EvictedManifestDigest>,
    pub(crate) prev_manifest_seq: u64,
    pub(crate) prev_prekey_generation: u64,
    pub(crate) prev_publishing: bool,
    pub(crate) prev_pending_op_key: Option<OpSecretKey>,
    pub(crate) prev_pending_cert: Option<DelegationCert>,
    pub(crate) prev_pending_notify_key: Option<Zeroizing<[u8; NOTIFY_KEY_LENGTH]>>,
    pub(crate) installed_spk_evicted: Option<EvictedGeneration>,
    pub(crate) installed_new_generation: bool,
}

impl ZeroizeOnDrop for PreparedCertPublishV3 {}

impl fmt::Debug for PreparedCertPublishV3 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PreparedCertPublishV3")
            .field("cert_seq", &self.cert_seq)
            .field("manifest_seq", &self.manifest_seq)
            .field("generation", &self.generation)
            .field("compromise_revoke", &self.compromise_revoke)
            .field("installed_new_generation", &self.installed_new_generation)
            .finish_non_exhaustive()
    }
}

/// A staged SPK-installing `PublishV3` (initial publish or periodic SPK rotation using the
/// existing `active_op_key` + `active_cert`).
///
/// Persist [`Client::state`] BEFORE calling [`transmit_publish_v3_with`] /
/// [`Client::transmit_publish_v3`], then call [`Client::commit_publish_v3`] on success or
/// [`Client::rollback_publish_v3_on_refusal`] on definitive refusal.
pub struct PreparedPublishV3 {
    /// Signed `PublishV3Request` installing the new SPK generation (and optional initial OPK
    /// batch) plus a fresh `notify_key`.
    pub request: PublishV3Request,
    /// Manifest sequence number assigned to this publish.
    pub manifest_seq: u64,
    /// SPK generation number assigned to this publish.
    pub generation: u64,
    /// 64-byte `spk_id` of the newly minted signed prekey.
    pub spk_id: PrekeyId,
    pub(crate) manifest_digest: [u8; MANIFEST_DIGEST_LENGTH],
    pub(crate) evicted_manifest_digest: Vec<EvictedManifestDigest>,
    pub(crate) prev_manifest_seq: u64,
    pub(crate) prev_prekey_generation: u64,
    pub(crate) prev_publishing: bool,
    pub(crate) prev_pending_notify_key: Option<Zeroizing<[u8; NOTIFY_KEY_LENGTH]>>,
    pub(crate) evicted: Option<EvictedGeneration>,
    pub(crate) preserve_spk_ids: Vec<PrekeyId>,
    pub(crate) preserve_manifest_digests: Vec<[u8; MANIFEST_DIGEST_LENGTH]>,
}

impl ZeroizeOnDrop for PreparedPublishV3 {}

impl fmt::Debug for PreparedPublishV3 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PreparedPublishV3")
            .field("manifest_seq", &self.manifest_seq)
            .field("generation", &self.generation)
            .field("spk_id_prefix", &&self.spk_id[..8])
            .finish_non_exhaustive()
    }
}

impl PreparedPublishV3 {
    /// SPK ID of the oldest generation tentatively evicted from local prekey storage by this
    /// rotating publish, if any.
    #[must_use]
    pub fn evicted_spk_id(&self) -> Option<PrekeyId> {
        self.evicted.as_ref().map(EvictedGeneration::spk_id)
    }
}

/// A staged non-rotating OPK batch refill request (`RefillPrekeysV3`).
///
/// Persist [`Client::state`] BEFORE calling [`transmit_refill_v3_with`] /
/// [`Client::transmit_refill_v3`], then call [`Client::commit_refill_v3`] on success or
/// [`Client::rollback_refill_v3_on_refusal`] on definitive refusal.
#[derive(Debug, Clone)]
pub struct PreparedRefillV3 {
    /// Signed `RefillPrekeysV3Request` carrying the newly minted RFC 9162 Merkle OPK batch.
    pub request: RefillPrekeysV3Request,
    /// SPK generation to which this OPK batch belongs.
    pub generation: u64,
    /// Monotonic batch identifier allocated for this batch.
    pub batch_id: u64,
    pub(crate) prev_last_timestamp: u64,
}

/// Outcome of reconciling local `{active, pending}` certificate and publish state against a
/// verified `GetManifestV3Response` from the relay.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReconcileOutcome {
    /// A previously staged `pending_cert` had already landed on the relay and has now been
    /// promoted to `active_cert` / `active_op_key` (clearing `pending`).
    PendingCertPromoted {
        /// Newly promoted active `cert_seq`.
        cert_seq: u64,
    },
    /// The relay's active certificate matches our local `active_cert`.
    ActiveMatchesServer {
        /// Matching active `cert_seq`.
        cert_seq: u64,
        /// Whether a previously interrupted SPK publish had landed and was committed.
        publish_landed: bool,
        /// Whether a staged `pending_cert` is still waiting (not yet landed on the relay).
        has_unlanded_pending_cert: bool,
    },
    /// The relay holds a higher `cert_seq` than our local `active_cert` (and not matching any
    /// staged `pending_cert`), e.g. after a vault rollback. Perform a fresh rotation using
    /// `next_cert_seq = max(local_cert_seq, server_cert_seq) + 1`.
    RotationRequired {
        /// Relay's current active `cert_seq`.
        server_cert_seq: u64,
        /// Next safe non-equivocating sequence number (`max(local, server) + 1`).
        next_cert_seq: u64,
        /// `true` when the relay's active SPK / generation no longer matches our local prekeys
        /// (e.g. a vault rollback past an SPK rotation), meaning the caller must stage the
        /// recovery rotation with [`Client::stage_pending_cert_with_new_generation`] rather than
        /// [`Client::stage_pending_cert`].
        needs_new_spk_generation: bool,
    },
}

/// Generate a fresh 32-byte random `notify_key`.
pub(crate) fn generate_notify_key() -> Result<Zeroizing<[u8; NOTIFY_KEY_LENGTH]>> {
    let mut key = Zeroizing::new([0u8; NOTIFY_KEY_LENGTH]);
    getrandom::fill(key.as_mut_slice()).map_err(|_| ErrorKind::Protocol)?;
    Ok(key)
}

/// Lock-free transmission of a prepared `PublishV3Request` (after persisting [`Client::state`]).
pub async fn transmit_publish_v3_with(
    handshake: &impl LocalHandshakeV3,
    request: &PublishV3Request,
) -> Result<PublishV3Response> {
    Ok(handshake.publish_v3(request.clone()).await?)
}

/// Lock-free transmission of a prepared `RefillPrekeysV3Request` (after persisting
/// [`Client::state`]).
pub async fn transmit_refill_v3_with(
    handshake: &impl LocalHandshakeV3,
    request: &RefillPrekeysV3Request,
) -> Result<RefillPrekeysV3Response> {
    Ok(handshake.refill_prekeys_v3(request.clone()).await?)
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
    /// `max(local_highest_cert_seq, server_cert_seq) + 1` (checked against `MAX_SAFE_INTEGER`).
    pub fn next_cert_seq_for_server(&self, server_cert_seq: u64) -> Result<u64> {
        if server_cert_seq > MAX_SAFE_INTEGER {
            return Err(ErrorKind::InvalidArgument.into());
        }
        let base = self.state.highest_local_cert_seq().max(server_cert_seq);
        base.checked_add(1)
            .filter(|&seq| seq <= MAX_SAFE_INTEGER)
            .ok_or_else(|| ErrorKind::Protocol.into())
    }

    /// Phase 1 of non-blocking `DelegationCert` rotation (read-only, safe outside engine locks):
    /// generates a fresh `ML-DSA-87` `op_sk_pending` and builds canonical 2,684-byte
    /// `cert_body_bytes` with `cert_seq = max(local_cert_seq, server_cert_seq) + 1` and 90-day
    /// TTL stamped from `self.clock().now()`.
    pub fn prepare_cert_rotation(
        &self,
        server_cert_seq: Option<u64>,
    ) -> Result<PreparedCertRotation> {
        let issued_at = self.current_timestamp()?;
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

    /// Phase 2 of `{active, pending}` `DelegationCert` rotation (after off-thread `slh_signer`
    /// signing or [`PreparedCertRotation::sign_with_root`]):
    ///
    /// - Re-signs the active SPK and every outstanding OPK batch Merkle root under the candidate
    ///   `op_sk_pending` via [`x3dh::LocalPrekeys::resign_for_rotation`] (never incrementing SPK
    ///   `generation` and never evicting retained decapsulation keys).
    /// - Generates a fresh private 32-byte `notify_key` and builds a `PublishV3Request` with
    ///   `compromise_revoke`.
    /// - Stages `{pending_op_key, pending_cert, pending_notify_key}` into [`Client::state`] while
    ///   keeping `active_op_key` / `active_cert` unchanged so routine RPCs continue signing with
    ///   `active_op_key` until `PublishV3` commits!
    ///
    /// Persist [`Client::state`] BEFORE transmitting [`PreparedCertPublishV3::request`].
    pub fn stage_pending_cert(
        &mut self,
        audience: &str,
        signed: SignedCertRotation,
        compromise_revoke: bool,
    ) -> Result<PreparedCertPublishV3> {
        let norm_audience = NormalizedAudience::parse(audience)?;
        self.validate_candidate_cert(&signed)?;
        if self.state.prekeys.generation_count() == 0 || self.state.prekey_generation == 0 {
            return Err(ErrorKind::Protocol.into());
        }
        if self.state.prekeys.current_generation() != Some(self.state.prekey_generation) {
            return Err(ErrorKind::StaleVersion.into());
        }

        let timestamp = self.current_timestamp()?;
        signed
            .cert
            .check_freshness_live(timestamp, MAX_CLOCK_SKEW)?;

        let resign = self.state.prekeys.resign_for_rotation(
            &self.account_id,
            &self.state.active_cert.op_public_key(),
            &signed.op_key,
        )?;
        let generation = resign.spk.generation;
        let spk_id = resign.spk.spk_id;

        let prev_manifest_seq = self.state.manifest_seq;
        let prev_prekey_generation = self.state.prekey_generation;
        let prev_publishing = self.state.publishing;
        let manifest_seq = prev_manifest_seq
            .checked_add(1)
            .filter(|&s| s <= MAX_SAFE_INTEGER)
            .ok_or(ErrorKind::Protocol)?;

        let expires_at = timestamp
            .checked_add(DEFAULT_MANIFEST_TTL_MS)
            .filter(|&t| t <= MAX_SAFE_INTEGER)
            .ok_or(ErrorKind::Protocol)?;

        let mut manifest = CapabilityManifestV3 {
            version: PROTOCOL_VERSION,
            audience: norm_audience.as_str().to_owned(),
            account_id: Bytes::copy_from_slice(self.account_id.as_bytes()),
            cert_seq: signed.cert.cert_seq(),
            manifest_seq,
            generation,
            issued_at: timestamp,
            expires_at,
            spk_id: Bytes::copy_from_slice(&spk_id),
            signature: Bytes::new(),
        };
        manifest.sign(&signed.op_key)?;
        let manifest_digest = manifest.digest()?;

        let notify_key = generate_notify_key()?;
        let request = PublishV3Request::sign(
            &signed.op_key,
            &norm_audience,
            timestamp,
            &signed.cert,
            manifest,
            SpkUpdate::Resign(SpkResignV3::from(&resign)),
            compromise_revoke,
            &notify_key,
            new_operation_id()?,
            if prev_manifest_seq == 0 {
                OwnerBase::genesis()
            } else {
                OwnerBase::active(
                    signed.cert.cert_seq() - 1,
                    prev_manifest_seq,
                    self.state.prekeys.next_batch_id().saturating_sub(1),
                )
            },
        )?;

        let cert_seq = signed.cert.cert_seq();
        let prev_pending_op_key = self.state.pending_op_key.replace(signed.op_key);
        let prev_pending_cert = self.state.pending_cert.replace(signed.cert);
        let prev_pending_notify_key = self.state.pending_notify_key.replace(notify_key);
        self.state.manifest_seq = manifest_seq;
        let evicted_manifest_digest =
            self.state
                .stage_manifest_digest(manifest_digest, Some(spk_id), &[]);

        Ok(PreparedCertPublishV3 {
            request,
            cert_seq,
            manifest_seq,
            generation,
            compromise_revoke,
            spk_id,
            manifest_digest,
            evicted_manifest_digest,
            prev_manifest_seq,
            prev_prekey_generation,
            prev_publishing,
            prev_pending_op_key,
            prev_pending_cert,
            prev_pending_notify_key,
            installed_spk_evicted: None,
            installed_new_generation: false,
        })
    }

    /// Like [`stage_pending_cert`](Self::stage_pending_cert), but simultaneously installs a brand
    /// new SPK generation (with `0..=64` initial OPKs) instead of re-signing the existing SPK.
    /// Useful when rotating a certificate on an account that has not yet published prekeys or
    /// when combining SPK rotation with certificate rotation.
    pub fn stage_pending_cert_with_new_generation(
        &mut self,
        audience: &str,
        signed: SignedCertRotation,
        opk_count: usize,
        compromise_revoke: bool,
    ) -> Result<PreparedCertPublishV3> {
        let norm_audience = NormalizedAudience::parse(audience)?;
        self.validate_candidate_cert(&signed)?;
        if opk_count > MAX_OPK_BATCH_SIZE {
            return Err(ErrorKind::InvalidArgument.into());
        }

        let timestamp = self.current_timestamp()?;
        signed
            .cert
            .check_freshness_live(timestamp, MAX_CLOCK_SKEW)?;

        let prev_manifest_seq = self.state.manifest_seq;
        let prev_prekey_generation = self.state.prekey_generation;
        let prev_publishing = self.state.publishing;
        let manifest_seq = prev_manifest_seq
            .checked_add(1)
            .filter(|&s| s <= MAX_SAFE_INTEGER)
            .ok_or(ErrorKind::Protocol)?;

        let next_gen = prev_prekey_generation
            .max(self.state.prekeys.current_generation().unwrap_or(0))
            .checked_add(1)
            .filter(|&g| g <= MAX_SAFE_INTEGER)
            .ok_or(ErrorKind::Protocol)?;

        let (published, evicted) = self.state.prekeys.generate_pending_with_generation(
            &self.account_id,
            &signed.op_key,
            next_gen,
            opk_count,
        )?;
        let spk_id = published.spk.spk_id;
        let generation = published.spk.generation;

        let built = (|| -> Result<([u8; MANIFEST_DIGEST_LENGTH], Zeroizing<[u8; NOTIFY_KEY_LENGTH]>, PublishV3Request)> {
            let expires_at = timestamp
                .checked_add(DEFAULT_MANIFEST_TTL_MS)
                .filter(|&t| t <= MAX_SAFE_INTEGER)
                .ok_or(ErrorKind::Protocol)?;
            let mut manifest = CapabilityManifestV3 {
                version: PROTOCOL_VERSION,
                audience: norm_audience.as_str().to_owned(),
                account_id: Bytes::copy_from_slice(self.account_id.as_bytes()),
                cert_seq: signed.cert.cert_seq(),
                manifest_seq,
                generation,
                issued_at: timestamp,
                expires_at,
                spk_id: Bytes::copy_from_slice(&spk_id),
                signature: Bytes::new(),
            };
            manifest.sign(&signed.op_key)?;
            let manifest_digest = manifest.digest()?;
            let notify_key = generate_notify_key()?;
            let request = PublishV3Request::sign(
                &signed.op_key,
                &norm_audience,
                timestamp,
                &signed.cert,
                manifest,
                SpkUpdate::Install(SpkInstallV3::from(&published)),
                compromise_revoke,
                &notify_key, new_operation_id()?, if prev_manifest_seq==0 {OwnerBase::genesis()}else{OwnerBase {cert_seq:signed.cert.cert_seq()-1,manifest_seq:prev_manifest_seq,max_batch_id:published.opk_batch.as_ref().map(|b|b.batch_id-1)}})?;
            Ok((manifest_digest, notify_key, request))
        })();

        let (manifest_digest, notify_key, request) = match built {
            Ok(values) => values,
            Err(err) => {
                self.state.prekeys.rollback_generation(&spk_id, evicted);
                return Err(err);
            }
        };

        let cert_seq = signed.cert.cert_seq();
        let prev_pending_op_key = self.state.pending_op_key.replace(signed.op_key);
        let prev_pending_cert = self.state.pending_cert.replace(signed.cert);
        let prev_pending_notify_key = self.state.pending_notify_key.replace(notify_key);
        self.state.manifest_seq = manifest_seq;
        self.state.prekey_generation = generation;
        self.state.publishing = true;
        let evicted_manifest_digest =
            self.state
                .stage_manifest_digest(manifest_digest, Some(spk_id), &[]);

        Ok(PreparedCertPublishV3 {
            request,
            cert_seq,
            manifest_seq,
            generation,
            compromise_revoke,
            spk_id,
            manifest_digest,
            evicted_manifest_digest,
            prev_manifest_seq,
            prev_prekey_generation,
            prev_publishing,
            prev_pending_op_key,
            prev_pending_cert,
            prev_pending_notify_key,
            installed_spk_evicted: evicted,
            installed_new_generation: true,
        })
    }

    fn validate_candidate_cert(&self, signed: &SignedCertRotation) -> Result<()> {
        signed
            .cert
            .validate_cheap(Some(&self.account_id), Some(&self.root_pk))?;
        if signed.cert.op_pk_bytes() != signed.op_key.public_key().as_bytes() {
            return Err(ErrorKind::InvalidKeys.into());
        }
        if signed.cert.cert_seq() <= self.state.highest_local_cert_seq() {
            return Err(ErrorKind::CertEquivocation.into());
        }
        Ok(())
    }

    /// Phase 3 of `{active, pending}` `DelegationCert` rotation: promote `pending_op_key` and
    /// `pending_cert` to active, install the fresh `notify_key` + `notify_key_gen`, clear
    /// `pending`, and confirm the manifest digest.
    pub fn commit_pending_cert(
        &mut self,
        prepared: PreparedCertPublishV3,
        response: &PublishV3Response,
    ) -> Result<()> {
        if response.cert_seq != prepared.cert_seq
            || response.notify_key_gen == 0
            || response.notify_key_gen > MAX_SAFE_INTEGER
        {
            return Err(ErrorKind::InvalidResponse.into());
        }
        let pending_matches = self
            .state
            .pending_cert
            .as_ref()
            .is_some_and(|c| c.cert_seq() == prepared.cert_seq);
        if !pending_matches {
            return Err(ErrorKind::Protocol.into());
        }
        self.state.prekeys.promote_batch_signer(
            &self.account_id,
            &self.state.active_cert.op_public_key(),
            self.state
                .pending_op_key
                .as_ref()
                .ok_or(ErrorKind::Protocol)?,
        )?;
        let pending_op = self
            .state
            .pending_op_key
            .take()
            .ok_or(ErrorKind::Protocol)?;
        let pending_cert = self.state.pending_cert.take().ok_or(ErrorKind::Protocol)?;
        self.state.active_op_key = pending_op;
        self.state.active_cert = pending_cert;
        if let Some(nk) = self.state.pending_notify_key.take() {
            self.state.notify_key = nk;
        }
        self.state.notify_key_gen = response.notify_key_gen;
        if prepared.installed_new_generation {
            self.state.publishing = false;
            self.state.prekeys.prune_to_kept(&[]);
        }
        self.state
            .record_confirmed_manifest_digest(prepared.manifest_digest, Some(prepared.spk_id));
        self.state.prune_manifest_digests_preserving(&[]);
        Ok(())
    }

    /// Roll back a staged [`PreparedCertPublishV3`] ONLY after [`crate::Error::is_server_refusal`]
    /// confirms the relay definitively refused `PublishV3` before committing.
    pub fn rollback_pending_cert_on_refusal(&mut self, prepared: PreparedCertPublishV3) {
        let matches_current = self
            .state
            .pending_cert
            .as_ref()
            .is_some_and(|c| c.cert_seq() == prepared.cert_seq)
            && self.state.manifest_seq == prepared.manifest_seq;
        if !matches_current {
            return;
        }
        if prepared.installed_new_generation {
            let _ = self
                .state
                .prekeys
                .rollback_generation(&prepared.spk_id, prepared.installed_spk_evicted);
            self.state.prekey_generation = prepared.prev_prekey_generation;
            self.state.publishing = prepared.prev_publishing;
        }
        self.state.pending_op_key = prepared.prev_pending_op_key;
        self.state.pending_cert = prepared.prev_pending_cert;
        self.state.pending_notify_key = prepared.prev_pending_notify_key;
        self.state.manifest_seq = prepared.prev_manifest_seq;
        self.state
            .rollback_manifest_digest(prepared.manifest_digest, &prepared.evicted_manifest_digest);
    }

    /// Reconcile local `{active, pending}` certificate and publish state against a
    /// [`GetManifestV3Response`] fetched for this own account (e.g. after a lost `PublishV3`
    /// response or a `StaleCertSeq` refusal).
    ///
    /// Cryptographically verifies the server's active certificate (against `self.root_pk`) and
    /// manifest (against `audience` and `self.account_id`) BEFORE mutating any local state.
    pub fn reconcile_with_manifest_v3(
        &mut self,
        response: &GetManifestV3Response,
        audience: &str,
    ) -> Result<ReconcileOutcome> {
        let norm_audience = NormalizedAudience::parse(audience)?;
        if response.cert_seq == 0 || response.cert_seq > MAX_SAFE_INTEGER {
            return Err(ErrorKind::InvalidResponse.into());
        }

        // 1. Resolve & verify the server's active DelegationCert against our own `root_pk`.
        let server_cert = match response.active_cert()? {
            Some(cert) => {
                cert.validate_cheap(Some(&self.account_id), Some(&self.root_pk))?;
                if cert.cert_seq() != response.cert_seq {
                    return Err(ErrorKind::InvalidResponse.into());
                }
                let matches_local_active = cert.cert_seq() == self.state.active_cert.cert_seq()
                    && bool::from(
                        cert.cert_digest()
                            .as_slice()
                            .ct_eq(self.state.active_cert.cert_digest().as_slice()),
                    );
                let matches_local_pending = self.state.pending_cert.as_ref().is_some_and(|p| {
                    cert.cert_seq() == p.cert_seq()
                        && bool::from(
                            cert.cert_digest()
                                .as_slice()
                                .ct_eq(p.cert_digest().as_slice()),
                        )
                });
                if !matches_local_active && !matches_local_pending {
                    cert.verify_signature()?;
                }
                cert
            }
            None => {
                if response.cert_seq == self.state.active_cert.cert_seq() {
                    self.state.active_cert.clone()
                } else {
                    return Err(ErrorKind::InvalidResponse.into());
                }
            }
        };

        // 2. Verify the server's active manifest under `server_cert.op_public_key()`.
        let manifest = response
            .manifest
            .as_ref()
            .ok_or(ErrorKind::InvalidResponse)?;
        manifest.verify(
            &server_cert.op_public_key(),
            norm_audience.as_str(),
            &self.account_id,
        )?;
        if manifest.cert_seq != server_cert.cert_seq() {
            return Err(ErrorKind::InvalidResponse.into());
        }
        let relay_digest = manifest.digest()?;
        let relay_spk_id: PrekeyId = protocol::fixed(&manifest.spk_id)?;

        // 3. Check if our staged `pending_cert` landed on the server.
        if let Some(pending) = &self.state.pending_cert
            && server_cert.cert_seq() == pending.cert_seq()
        {
            if !bool::from(
                server_cert
                    .cert_body_digest()
                    .as_slice()
                    .ct_eq(pending.cert_body_digest().as_slice()),
            ) {
                return Err(ErrorKind::CertEquivocation.into());
            }
            if self.state.prekeys.contains_spk_id(&relay_spk_id) {
                self.state
                    .record_confirmed_manifest_digest(relay_digest, Some(relay_spk_id));
            }
            self.state.prekeys.promote_batch_signer(
                &self.account_id,
                &self.state.active_cert.op_public_key(),
                self.state
                    .pending_op_key
                    .as_ref()
                    .ok_or(ErrorKind::Protocol)?,
            )?;
            let pending_op = self
                .state
                .pending_op_key
                .take()
                .ok_or(ErrorKind::Protocol)?;
            let pending_cert = self.state.pending_cert.take().ok_or(ErrorKind::Protocol)?;
            let promoted_seq = pending_cert.cert_seq();
            self.state.active_op_key = pending_op;
            self.state.active_cert = pending_cert;
            if let Some(nk) = self.state.pending_notify_key.take() {
                self.state.notify_key = nk;
                self.state.notify_key_gen = self
                    .state
                    .notify_key_gen
                    .saturating_add(1)
                    .clamp(1, MAX_SAFE_INTEGER);
            }
            self.state.manifest_seq = self.state.manifest_seq.max(manifest.manifest_seq);
            self.state.prekey_generation = self.state.prekey_generation.max(manifest.generation);
            if Some(relay_spk_id) == self.state.prekeys.current_spk_id() {
                self.state.publishing = false;
                self.state.prekeys.prune_to_kept(&[relay_spk_id]);
                self.state
                    .prune_manifest_digests_preserving(&[relay_digest]);
            }
            return Ok(ReconcileOutcome::PendingCertPromoted {
                cert_seq: promoted_seq,
            });
        }

        // 4. Server active cert matches our local `active_cert`.
        if server_cert.cert_seq() == self.state.active_cert.cert_seq() {
            if !bool::from(
                server_cert
                    .cert_body_digest()
                    .as_slice()
                    .ct_eq(self.state.active_cert.cert_body_digest().as_slice()),
            ) {
                return Err(ErrorKind::CertEquivocation.into());
            }
            if self.state.prekeys.contains_spk_id(&relay_spk_id) {
                self.state
                    .record_confirmed_manifest_digest(relay_digest, Some(relay_spk_id));
            }
            let publish_landed = Some(relay_spk_id) == self.state.prekeys.current_spk_id()
                && manifest.manifest_seq >= self.state.manifest_seq;
            if publish_landed {
                self.state.manifest_seq = manifest.manifest_seq;
                self.state.prekey_generation = manifest.generation;
                self.state.publishing = false;
                if let Some(nk) = self.state.pending_notify_key.take() {
                    self.state.notify_key = nk;
                    self.state.notify_key_gen = self
                        .state
                        .notify_key_gen
                        .saturating_add(1)
                        .clamp(1, MAX_SAFE_INTEGER);
                }
                self.state.prekeys.prune_to_kept(&[relay_spk_id]);
                self.state
                    .prune_manifest_digests_preserving(&[relay_digest]);
            } else {
                self.state.manifest_seq = self.state.manifest_seq.max(manifest.manifest_seq);
                self.state.prekey_generation =
                    self.state.prekey_generation.max(manifest.generation);
            }
            return Ok(ReconcileOutcome::ActiveMatchesServer {
                cert_seq: server_cert.cert_seq(),
                publish_landed,
                has_unlanded_pending_cert: self.state.pending_cert.is_some(),
            });
        }

        // 5. Server active cert is strictly older than our local active_cert -> relay rollback!
        if server_cert.cert_seq() < self.state.active_cert.cert_seq() {
            return Err(ErrorKind::CertEquivocation.into());
        }

        // 6. Server is ahead (a higher cert_seq we don't hold the secret key for):
        //    update local manifest/generation watermarks and require a fresh cert rotation at
        //    `max(local_cert_seq, server_cert_seq) + 1`.
        if self.state.prekeys.contains_spk_id(&relay_spk_id) {
            self.state
                .record_confirmed_manifest_digest(relay_digest, Some(relay_spk_id));
        }
        self.state.manifest_seq = self.state.manifest_seq.max(manifest.manifest_seq);
        self.state.prekey_generation = self.state.prekey_generation.max(manifest.generation);
        let needs_new_spk_generation = Some(relay_spk_id) != self.state.prekeys.current_spk_id()
            || self.state.prekeys.current_generation() != Some(manifest.generation);
        let next_cert_seq = self.next_cert_seq_for_server(server_cert.cert_seq())?;
        Ok(ReconcileOutcome::RotationRequired {
            server_cert_seq: server_cert.cert_seq(),
            next_cert_seq,
            needs_new_spk_generation,
        })
    }

    /// Prepare an SPK-installing `PublishV3` (initial publish or periodic SPK rotation) using the
    /// active operational key and `active_cert`, minting a new `ML-KEM-1024` SPK and optional
    /// RFC 9162 OPK batch (`0..=64` OPKs) plus a fresh private `notify_key`.
    ///
    /// Persist [`Client::state`] BEFORE calling [`transmit_publish_v3_with`] /
    /// [`Client::transmit_publish_v3`].
    pub fn prepare_publish_v3(
        &mut self,
        audience: &str,
        opk_count: usize,
    ) -> Result<PreparedPublishV3> {
        self.prepare_publish_v3_preserving(audience, opk_count, &[], &[])
    }

    /// Like [`prepare_publish_v3`](Self::prepare_publish_v3), preserving any `spk_id`s and
    /// manifest digests specified by the caller during post-commit pruning.
    pub fn prepare_publish_v3_preserving(
        &mut self,
        audience: &str,
        opk_count: usize,
        preserve_spk_ids: &[PrekeyId],
        preserve_manifest_digests: &[[u8; MANIFEST_DIGEST_LENGTH]],
    ) -> Result<PreparedPublishV3> {
        let norm_audience = NormalizedAudience::parse(audience)?;
        if self.state.pending_cert.is_some() {
            return Err(ErrorKind::Protocol.into());
        }
        if opk_count > MAX_OPK_BATCH_SIZE {
            return Err(ErrorKind::InvalidArgument.into());
        }
        if !self
            .state
            .has_spare_manifest_digest_slot(preserve_manifest_digests)
        {
            return Err(ErrorKind::LimitExceeded.into());
        }

        let timestamp = self.trusted_timestamp()?;
        self.state
            .active_cert
            .check_freshness_live(timestamp, MAX_CLOCK_SKEW)?;

        let expires_at = timestamp
            .checked_add(DEFAULT_MANIFEST_TTL_MS)
            .filter(|&t| t <= MAX_SAFE_INTEGER)
            .ok_or(ErrorKind::Protocol)?;

        let prev_manifest_seq = self.state.manifest_seq;
        let prev_prekey_generation = self.state.prekey_generation;
        let prev_publishing = self.state.publishing;
        let manifest_seq = prev_manifest_seq
            .checked_add(1)
            .filter(|&s| s <= MAX_SAFE_INTEGER)
            .ok_or(ErrorKind::Protocol)?;

        if !prev_publishing {
            self.state.prekeys.prune_to_kept(preserve_spk_ids);
        }
        let next_gen = prev_prekey_generation
            .max(self.state.prekeys.current_generation().unwrap_or(0))
            .checked_add(1)
            .filter(|&g| g <= MAX_SAFE_INTEGER)
            .ok_or(ErrorKind::Protocol)?;

        let (published, evicted) = self.state.prekeys.generate_pending_with_generation(
            &self.account_id,
            &self.state.active_op_key,
            next_gen,
            opk_count,
        )?;
        let spk_id = published.spk.spk_id;
        let generation = published.spk.generation;

        let built = (|| -> Result<([u8; MANIFEST_DIGEST_LENGTH], Zeroizing<[u8; NOTIFY_KEY_LENGTH]>, PublishV3Request)> {
            let mut manifest = CapabilityManifestV3 {
                version: PROTOCOL_VERSION,
                audience: norm_audience.as_str().to_owned(),
                account_id: Bytes::copy_from_slice(self.account_id.as_bytes()),
                cert_seq: self.state.active_cert.cert_seq(),
                manifest_seq,
                generation,
                issued_at: timestamp,
                expires_at,
                spk_id: Bytes::copy_from_slice(&spk_id),
                signature: Bytes::new(),
            };
            manifest.sign(&self.state.active_op_key)?;
            let manifest_digest = manifest.digest()?;
            let notify_key = generate_notify_key()?;
            let request = PublishV3Request::sign(
                &self.state.active_op_key,
                &norm_audience,
                timestamp,
                &self.state.active_cert,
                manifest,
                SpkUpdate::Install(SpkInstallV3::from(&published)),
                false,
                &notify_key, new_operation_id()?, if prev_manifest_seq==0 {OwnerBase::genesis()}else{OwnerBase::active(self.active_cert().cert_seq(),prev_manifest_seq,published.opk_batch.as_ref().map_or(self.state.prekeys.next_batch_id().saturating_sub(1), |b|b.batch_id-1))})?;
            Ok((manifest_digest, notify_key, request))
        })();

        let (manifest_digest, notify_key, request) = match built {
            Ok(values) => values,
            Err(err) => {
                self.state.prekeys.rollback_generation(&spk_id, evicted);
                return Err(err);
            }
        };

        self.state.manifest_seq = manifest_seq;
        self.state.prekey_generation = generation;
        self.state.publishing = true;
        let prev_pending_notify_key = self.state.pending_notify_key.replace(notify_key);
        let evicted_manifest_digest = self.state.stage_manifest_digest(
            manifest_digest,
            Some(spk_id),
            preserve_manifest_digests,
        );

        Ok(PreparedPublishV3 {
            request,
            manifest_seq,
            generation,
            spk_id,
            manifest_digest,
            evicted_manifest_digest,
            prev_manifest_seq,
            prev_prekey_generation,
            prev_publishing,
            prev_pending_notify_key,
            evicted,
            preserve_spk_ids: preserve_spk_ids.to_vec(),
            preserve_manifest_digests: preserve_manifest_digests.to_vec(),
        })
    }

    /// Confirm an SPK-installing [`PreparedPublishV3`] after the relay returns
    /// [`PublishV3Response`], activating the fresh `notify_key` + `notify_key_gen` and pruning
    /// superseded prekey generations and manifest digests.
    pub fn commit_publish_v3(
        &mut self,
        prepared: PreparedPublishV3,
        response: &PublishV3Response,
    ) -> Result<()> {
        if response.notify_key_gen == 0 || response.notify_key_gen > MAX_SAFE_INTEGER {
            return Err(ErrorKind::InvalidResponse.into());
        }
        self.state.publishing = false;
        if let Some(nk) = self.state.pending_notify_key.take() {
            self.state.notify_key = nk;
        }
        self.state.notify_key_gen = response.notify_key_gen;
        self.state
            .record_confirmed_manifest_digest(prepared.manifest_digest, Some(prepared.spk_id));
        self.state.prekeys.prune_to_kept(&prepared.preserve_spk_ids);
        self.state
            .prune_manifest_digests_preserving(&prepared.preserve_manifest_digests);
        Ok(())
    }

    /// Roll back an SPK-installing [`PreparedPublishV3`] ONLY after [`crate::Error::is_server_refusal`]
    /// proves the relay rejected it before storing.
    pub fn rollback_publish_v3_on_refusal(&mut self, prepared: PreparedPublishV3) {
        if self.state.manifest_seq == prepared.manifest_seq
            && self
                .state
                .prekeys
                .rollback_generation(&prepared.spk_id, prepared.evicted)
        {
            self.state.prekey_generation = prepared.prev_prekey_generation;
            self.state.publishing = prepared.prev_publishing;
            self.state.manifest_seq = prepared.prev_manifest_seq;
            self.state.pending_notify_key = prepared.prev_pending_notify_key;
            self.state.rollback_manifest_digest(
                prepared.manifest_digest,
                &prepared.evicted_manifest_digest,
            );
        }
    }

    /// Prepare a non-rotating OPK batch refill (`RefillPrekeysV3`, `1..=64` OPKs) in the active
    /// SPK generation without rotating the SPK.
    ///
    /// Persist [`Client::state`] BEFORE transmitting [`PreparedRefillV3::request`].
    pub fn prepare_refill_v3(
        &mut self,
        audience: &str,
        opk_count: usize,
    ) -> Result<PreparedRefillV3> {
        let norm_audience = NormalizedAudience::parse(audience)?;
        if opk_count == 0 || opk_count > MAX_OPK_BATCH_SIZE {
            return Err(ErrorKind::InvalidArgument.into());
        }
        if self.state.prekey_generation == 0 || self.state.prekeys.generation_count() == 0 {
            return Err(ErrorKind::Protocol.into());
        }
        let prev_last_timestamp = self.state.last_timestamp;
        let timestamp = self.next_timestamp()?;
        let batch = match self.state.prekeys.add_opk_batch(
            &self.account_id,
            &self.state.active_op_key,
            opk_count,
        ) {
            Ok(batch) => batch,
            Err(err) => {
                self.state.last_timestamp = prev_last_timestamp;
                return Err(err.into());
            }
        };
        let generation = batch.generation;
        let batch_id = batch.batch_id;
        let auth = AuthContext::new(
            &norm_audience,
            self.account_id,
            self.state.active_cert.cert_seq(),
            timestamp,
        );
        let request = match RefillPrekeysV3Request::sign(
            &self.state.active_op_key,
            &auth,
            OpkBatchV3::from(&batch),
            new_operation_id()?,
            OwnerBase::active(
                self.active_cert().cert_seq(),
                self.state.manifest_seq,
                batch_id - 1,
            ),
        ) {
            Ok(req) => req,
            Err(err) => {
                self.state.prekeys.retract_opk_batch(generation, batch_id);
                self.state.last_timestamp = prev_last_timestamp;
                return Err(err.into());
            }
        };
        Ok(PreparedRefillV3 {
            request,
            generation,
            batch_id,
            prev_last_timestamp,
        })
    }

    /// Re-sign an in-flight [`RefillPrekeysV3Request`] once with the promoted `active_op_key` and
    /// `active_cert.cert_seq()` after a [`ErrorKind::StaleCertSeq`] refusal, preserving the exact
    /// original `batch_id`, `generation`, leaves, and RFC 9162 Merkle root.
    pub fn resign_refill_prekeys_v3(
        &self,
        original: &RefillPrekeysV3Request,
    ) -> Result<RefillPrekeysV3Request> {
        let norm_audience = NormalizedAudience::parse(&original.audience)?;
        let mut batch = original.batch.clone().ok_or(ErrorKind::InvalidArgument)?;
        let leaf_count =
            u32::try_from(batch.leaves.len()).map_err(|_| ErrorKind::InvalidArgument)?;
        let merkle_root: [u8; 64] = protocol::fixed(&batch.merkle_root)?;
        let signing_input = opk_batch_signing_bytes(
            &self.account_id,
            batch.generation,
            batch.batch_id,
            leaf_count,
            &merkle_root,
        );
        let new_batch_sig = self
            .state
            .active_op_key
            .try_sign(pq_identity::OPK_BATCH_SIGN_CONTEXT, &signing_input)?;
        batch.batch_sig = Bytes::copy_from_slice(new_batch_sig.as_slice());

        let timestamp = self.current_timestamp()?;
        let auth = AuthContext::new(
            &norm_audience,
            self.account_id,
            self.state.active_cert.cert_seq(),
            timestamp,
        );
        Ok(RefillPrekeysV3Request::sign(
            &self.state.active_op_key,
            &auth,
            batch,
            protocol::fixed(&original.operation_id)?,
            OwnerBase::active(
                self.active_cert_seq(),
                self.state.manifest_seq,
                original
                    .expected_base
                    .and_then(|base| base.max_batch_id)
                    .ok_or(ErrorKind::InvalidArgument)?,
            ),
        )?)
    }

    /// Confirm a prepared OPK refill after the server accepted it.
    pub fn commit_refill_v3(&mut self, _prepared: PreparedRefillV3) {}

    /// Roll back a prepared OPK refill ONLY after [`crate::Error::is_server_refusal`] confirms the relay
    /// rejected it before storing.
    pub fn rollback_refill_v3_on_refusal(&mut self, prepared: PreparedRefillV3) {
        self.state
            .prekeys
            .retract_opk_batch(prepared.generation, prepared.batch_id);
        if self.state.last_timestamp == prepared.request.timestamp {
            self.state.last_timestamp = prepared.prev_last_timestamp;
        }
    }
}

impl<H: LocalHandshakeV3> Client<H> {
    /// Transmit a prepared `PublishV3Request` (SPK install or cert rotation).
    pub async fn transmit_publish_v3(
        &self,
        request: &PublishV3Request,
    ) -> Result<PublishV3Response> {
        transmit_publish_v3_with(&self.handshake, request).await
    }

    /// Transmit a prepared `RefillPrekeysV3Request`.
    pub async fn transmit_refill_v3(
        &self,
        request: &RefillPrekeysV3Request,
    ) -> Result<RefillPrekeysV3Response> {
        transmit_refill_v3_with(&self.handshake, request).await
    }

    /// Fetch this client's own manifest from the relay via `GetManifestV3` and reconcile local
    /// `{active, pending}` cert and publish state via [`Client::reconcile_with_manifest_v3`].
    pub async fn reconcile_with_server(&mut self, audience: &str) -> Result<ReconcileOutcome> {
        let response = self
            .handshake
            .get_manifest_v3(GetManifestV3Request {
                account_id: Bytes::copy_from_slice(self.account_id.as_bytes()),
                known_cert_seq: self.state.active_cert.cert_seq(),
                requested_cert_seq: 0,
            })
            .await?;
        self.reconcile_with_manifest_v3(&response, audience)
    }

    /// Attempt to recover once from a [`ErrorKind::StaleCertSeq`] refusal on an in-flight signed
    /// request:
    ///
    /// - If `self.active_cert_seq()` is already ahead of `sent_cert_seq`, immediately returns
    ///   `Ok(true)` so the caller can re-sign with the promoted active key.
    /// - Otherwise, if a `pending_cert` is staged, reconciles via `GetManifestV3` and returns
    ///   `Ok(true)` iff the pending certificate had already landed and was promoted.
    pub(crate) async fn try_recover_stale_cert_seq(
        &mut self,
        audience: &str,
        sent_cert_seq: u64,
    ) -> Result<bool> {
        if self.state.active_cert.cert_seq() > sent_cert_seq {
            return Ok(true);
        }
        if self.state.pending_cert.is_some() {
            match self.reconcile_with_server(audience).await? {
                ReconcileOutcome::PendingCertPromoted { cert_seq } if cert_seq > sent_cert_seq => {
                    return Ok(true);
                }
                _ => {}
            }
        }
        Ok(false)
    }

    /// Convenience synchronous-root cert rotation wrapper: prepares, signs with `root_sk`, stages
    /// `{active, pending}` with SPK + OPK batch re-signing, transmits `PublishV3`, and commits
    /// (or rolls back on definitive server refusal).
    pub async fn rotate_cert_with_root(
        &mut self,
        audience: &str,
        root_sk: &RootSecretKey,
        compromise_revoke: bool,
    ) -> Result<PublishV3Response> {
        let prepared_cert = self.prepare_cert_rotation(None)?;
        let signed = prepared_cert.sign_with_root(root_sk)?;
        let staged = self.stage_pending_cert(audience, signed, compromise_revoke)?;
        match self.transmit_publish_v3(&staged.request).await {
            Ok(response) => {
                self.commit_pending_cert(staged, &response)?;
                Ok(response)
            }
            Err(err) if err.is_server_refusal() => {
                self.rollback_pending_cert_on_refusal(staged);
                Err(err)
            }
            Err(err) => Err(err),
        }
    }

    /// Generate and publish a new SPK generation + optional OPK batch (`0..=64` OPKs) + fresh
    /// `notify_key` via `PublishV3`, committing on ACK or rolling back on definitive refusal.
    pub async fn publish_v3(
        &mut self,
        audience: &str,
        opk_count: usize,
    ) -> Result<PublishV3Response> {
        let prepared = self.prepare_publish_v3(audience, opk_count)?;
        match self.transmit_publish_v3(&prepared.request).await {
            Ok(response) => {
                self.commit_publish_v3(prepared, &response)?;
                Ok(response)
            }
            Err(err) if err.is_server_refusal() => {
                self.rollback_publish_v3_on_refusal(prepared);
                Err(err)
            }
            Err(err) => Err(err),
        }
    }

    /// Mint and publish a non-rotating OPK batch (`1..=64` OPKs) via `RefillPrekeysV3`.
    ///
    /// On [`ErrorKind::StaleCertSeq`], reconciles once and re-signs the exact same batch (same
    /// `batch_id`, `generation`, leaves, and Merkle root) under the promoted `active_op_key`.
    pub async fn refill_prekeys_v3(
        &mut self,
        audience: &str,
        opk_count: usize,
    ) -> Result<RefillPrekeysV3Response> {
        let prepared = self.prepare_refill_v3(audience, opk_count)?;
        match self.transmit_refill_v3(&prepared.request).await {
            Ok(response) => {
                self.commit_refill_v3(prepared);
                Ok(response)
            }
            Err(err) if err.kind() == ErrorKind::StaleCertSeq => {
                if self
                    .try_recover_stale_cert_seq(audience, prepared.request.cert_seq)
                    .await?
                {
                    let resigned = self.resign_refill_prekeys_v3(&prepared.request)?;
                    match self.transmit_refill_v3(&resigned).await {
                        Ok(response) => {
                            self.commit_refill_v3(prepared);
                            return Ok(response);
                        }
                        Err(retry_err) if retry_err.is_server_refusal() => {
                            self.rollback_refill_v3_on_refusal(prepared);
                            return Err(retry_err);
                        }
                        Err(retry_err) => return Err(retry_err),
                    }
                }
                self.rollback_refill_v3_on_refusal(prepared);
                Err(err)
            }
            Err(err) if err.is_server_refusal() => {
                self.rollback_refill_v3_on_refusal(prepared);
                Err(err)
            }
            Err(err) => Err(err),
        }
    }
}
