//! Staging, committing, cancelling, and transmitting `PublishV3` mutations (certificate
//! rotation resign/install, periodic SPK install, and notify-key repair).

use core::fmt;

use bytes::Bytes;
use pq_identity::{DelegationCert, MAX_OPK_BATCH_SIZE, OpSecretKey};
use protocol::{
    MAX_CLOCK_SKEW, MAX_SAFE_INTEGER, PROTOCOL_VERSION,
    handshake_v3::{
        CapabilityManifestV3, LocalHandshakeV3, PublishV3Request, PublishV3Response, SpkInstallV3,
        SpkResignV3, SpkUpdate,
    },
};
use x3dh::{EvictedGeneration, MANIFEST_DIGEST_LENGTH, PrekeyId};
use zeroize::ZeroizeOnDrop;

use super::{SignedCertRotation, generate_notify_key, generate_operation_id};
use crate::{
    Client, DEFAULT_MANIFEST_TTL_MS, EvictedManifestDigest, OwnerMutation, PendingMutation,
    RotationMode,
    error::{ErrorKind, Result},
    owner,
};

/// A staged `{active, pending}` delegation certificate rotation ready to transmit via
/// [`transmit_publish_v3_with`] / [`Client::transmit_publish_v3`] AFTER persisting
/// [`Client::state`].
///
/// Call [`Client::commit_pending_cert`] once `PublishV3` succeeds, or
/// [`Client::cancel_pending_cert_before_send`] if its durable save fails before transmission.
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
    evicted_manifest_digest: Vec<EvictedManifestDigest>,
    installed_spk_evicted: Option<EvictedGeneration>,
    installed_new_generation: bool,
    displaced_mutation: Option<PendingMutation>,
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
/// [`Client::cancel_publish_before_send`] if preparation fails before transmission.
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
    evicted_manifest_digest: Vec<EvictedManifestDigest>,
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

/// Lock-free transmission of a prepared `PublishV3Request` (after persisting [`Client::state`]).
pub async fn transmit_publish_v3_with(
    handshake: &impl LocalHandshakeV3,
    request: &PublishV3Request,
) -> Result<PublishV3Response> {
    Ok(handshake.publish_v3(request.clone()).await?)
}

pub(crate) struct BuiltCertPublish {
    pub(crate) manifest_seq: u64,
    pub(crate) generation: u64,
    pub(crate) spk_id: [u8; 64],
    pub(crate) manifest_digest: [u8; MANIFEST_DIGEST_LENGTH],
    pub(crate) compromise_revoke: bool,
    pub(crate) evicted: Option<x3dh::EvictedGeneration>,
    pub(crate) request: PublishV3Request,
}

impl<H> Client<H> {
    /// Shared private manifest and `PublishV3Request` builder used by all four publish paths
    /// (certificate rotation resign, certificate rotation install, SPK install, and notify repair)
    /// so overflow checks, manifest signing, notify key minting, and operation ID generation stay
    /// identical everywhere.
    #[allow(clippy::too_many_arguments)]
    fn build_signed_publish_request(
        &self,
        op_key: &OpSecretKey,
        cert: &DelegationCert,
        norm_audience: &protocol::NormalizedAudience,
        timestamp: u64,
        manifest_seq: u64,
        generation: u64,
        spk_id: &PrekeyId,
        spk_update: SpkUpdate,
        compromise_revoke: bool,
    ) -> Result<([u8; MANIFEST_DIGEST_LENGTH], PublishV3Request)> {
        let expires_at = timestamp
            .checked_add(DEFAULT_MANIFEST_TTL_MS)
            .filter(|&t| t <= MAX_SAFE_INTEGER)
            .ok_or(ErrorKind::CounterExhausted)?;
        let mut manifest = CapabilityManifestV3 {
            version: PROTOCOL_VERSION,
            audience: norm_audience.as_str().to_owned(),
            account_id: Bytes::copy_from_slice(self.account_id.as_bytes()),
            cert_seq: cert.cert_seq(),
            manifest_seq,
            generation,
            issued_at: timestamp,
            expires_at,
            spk_id: Bytes::copy_from_slice(spk_id),
            signature: Bytes::new(),
        };
        manifest.sign(op_key)?;
        let manifest_digest = manifest.digest()?;
        let notify_key = generate_notify_key()?;
        let request = PublishV3Request::sign(
            op_key,
            norm_audience,
            timestamp,
            cert,
            manifest,
            spk_update,
            compromise_revoke,
            &notify_key,
            generate_operation_id()?,
            self.state.owner_base(),
        )?;
        Ok((manifest_digest, request))
    }

    pub(crate) fn build_pending_cert_resign(
        &self,
        audience: &str,
        signed: &SignedCertRotation,
        compromise_revoke: bool,
    ) -> Result<BuiltCertPublish> {
        let norm_audience = owner::audience(audience)?;
        self.validate_candidate_cert(signed)?;
        if self.state.prekeys.generation_count() == 0 || self.state.prekey_generation == 0 {
            return Err(ErrorKind::Protocol.into());
        }
        if self.state.prekeys.current_generation() != Some(self.state.prekey_generation) {
            return Err(ErrorKind::StaleVersion.into());
        }

        let timestamp = self.trusted_timestamp()?;
        signed
            .cert
            .check_freshness_live(timestamp, MAX_CLOCK_SKEW)?;

        if self.recovery_base_available() {
            return Err(ErrorKind::StaleVersion.into());
        }
        let mut resign = self.state.prekeys.resign_for_rotation(
            &self.account_id,
            &self.state.active_cert.op_public_key(),
            &signed.op_key,
        )?;
        if let Some((base, live)) = &self.live_batch_ids
            && *base == self.state.owner_base()
        {
            resign.opk_batches.retain(|b| live.contains(&b.batch_id));
        }
        let generation = resign.spk.generation;
        let spk_id = resign.spk.spk_id;

        let manifest_seq = self
            .state
            .manifest_seq
            .checked_add(1)
            .filter(|&s| s <= MAX_SAFE_INTEGER)
            .ok_or(ErrorKind::CounterExhausted)?;

        let (manifest_digest, request) = self.build_signed_publish_request(
            &signed.op_key,
            &signed.cert,
            &norm_audience,
            timestamp,
            manifest_seq,
            generation,
            &spk_id,
            SpkUpdate::Resign(SpkResignV3::from(&resign)),
            compromise_revoke,
        )?;
        Ok(BuiltCertPublish {
            manifest_seq,
            generation,
            spk_id,
            manifest_digest,
            compromise_revoke,
            evicted: None,
            request,
        })
    }

    /// Phase 2 of `{active, pending}` `DelegationCert` rotation (after off-thread `slh_signer`
    /// signing or [`PreparedCertRotation::sign_with_root`](super::PreparedCertRotation::sign_with_root)):
    ///
    /// - Re-signs the active SPK and every outstanding OPK batch Merkle root under the candidate
    ///   `op_sk_pending` via [`x3dh::LocalPrekeys::resign_for_rotation`] (never incrementing SPK
    ///   `generation` and never evicting retained decapsulation keys).
    /// - Generates a fresh private 32-byte `notify_key` and builds a `PublishV3Request` with
    ///   `compromise_revoke`.
    /// - Journals the mode, candidate and exact publish effect in [`Client::state`]. Routine RPCs
    ///   continue signing with the active operational key until the receipt promotes the candidate.
    ///
    /// Persist [`Client::state`] BEFORE transmitting [`PreparedCertPublishV3::request`].
    pub fn stage_pending_cert(
        &mut self,
        audience: &str,
        signed: SignedCertRotation,
        compromise_revoke: bool,
    ) -> Result<PreparedCertPublishV3> {
        let built = self.build_pending_cert_resign(audience, &signed, compromise_revoke)?;

        let cert_seq = signed.cert.cert_seq();
        let displaced_mutation = self.stage_mutation(OwnerMutation::Rotate {
            mode: if built.compromise_revoke {
                RotationMode::CompromiseRevoke
            } else {
                RotationMode::Graceful
            },
            candidate: Box::new(signed),
            update: Box::new(built.request.clone()),
        })?;
        self.record_displaced_batches(&displaced_mutation);
        let evicted_manifest_digest =
            self.state
                .stage_manifest_digest(built.manifest_digest, built.spk_id, &[]);

        Ok(PreparedCertPublishV3 {
            request: built.request,
            cert_seq,
            manifest_seq: built.manifest_seq,
            generation: built.generation,
            compromise_revoke: built.compromise_revoke,
            spk_id: built.spk_id,
            evicted_manifest_digest,
            installed_spk_evicted: None,
            installed_new_generation: false,
            displaced_mutation,
        })
    }

    pub(crate) fn build_pending_cert_install(
        &mut self,
        audience: &str,
        signed: &SignedCertRotation,
        opk_count: usize,
        compromise_revoke: bool,
    ) -> Result<BuiltCertPublish> {
        let norm_audience = owner::audience(audience)?;
        self.validate_candidate_cert(signed)?;
        let compromise_revoke = compromise_revoke || self.pending_compromise();
        let recovering = self.state.relay_cert_seq != 0
            && (self.state.relay_cert_seq != self.active_cert_seq()
                || self.state.max_batch_id.is_none());
        let opk_count = if recovering { 0 } else { opk_count };
        if opk_count > MAX_OPK_BATCH_SIZE {
            return Err(ErrorKind::InvalidArgument.into());
        }

        let timestamp = self.trusted_timestamp()?;
        signed
            .cert
            .check_freshness_live(timestamp, MAX_CLOCK_SKEW)?;

        // Preflight retained generation capacity BEFORE mutating `prekeys`: ensure installing a
        // fresh SPK generation during cert rotation cannot evict a generation still referenced by
        // an unexpired pending inbound handshake (`MAX_STORED_GENERATIONS`).
        let effective_preserve = self.effective_preserve_spk_ids_at(timestamp, &[]);
        let retained_after_prune = self
            .state
            .prekeys
            .retained_spk_ids_after_prune(&effective_preserve);
        let evict_count = retained_after_prune
            .len()
            .saturating_sub(x3dh::MAX_STORED_GENERATIONS.saturating_sub(1));
        if retained_after_prune
            .iter()
            .take(evict_count)
            .any(|id| effective_preserve.contains(id))
        {
            return Err(ErrorKind::LimitExceeded.into());
        }

        let manifest_seq = self
            .state
            .manifest_seq
            .checked_add(1)
            .filter(|&s| s <= MAX_SAFE_INTEGER)
            .ok_or(ErrorKind::CounterExhausted)?;

        let next_gen = self
            .state
            .prekey_generation
            .max(self.state.prekeys.current_generation().unwrap_or(0))
            .checked_add(1)
            .filter(|&g| g <= MAX_SAFE_INTEGER)
            .ok_or(ErrorKind::CounterExhausted)?;

        let (published, evicted) = self.state.prekeys.generate_pending_with_generation(
            &self.account_id,
            &signed.op_key,
            next_gen,
            opk_count,
        )?;
        let spk_id = published.spk.spk_id;
        let generation = published.spk.generation;

        let (manifest_digest, request) = match self.build_signed_publish_request(
            &signed.op_key,
            &signed.cert,
            &norm_audience,
            timestamp,
            manifest_seq,
            generation,
            &spk_id,
            SpkUpdate::Install(SpkInstallV3::from(&published)),
            compromise_revoke,
        ) {
            Ok(values) => values,
            Err(err) => {
                self.state.prekeys.rollback_generation(&spk_id, evicted);
                return Err(err);
            }
        };
        Ok(BuiltCertPublish {
            manifest_seq,
            generation,
            spk_id,
            manifest_digest,
            compromise_revoke,
            evicted,
            request,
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
        let built =
            self.build_pending_cert_install(audience, &signed, opk_count, compromise_revoke)?;

        let cert_seq = signed.cert.cert_seq();
        let displaced_mutation = match self.stage_mutation(OwnerMutation::Rotate {
            mode: if built.compromise_revoke {
                RotationMode::CompromiseRevoke
            } else {
                RotationMode::Graceful
            },
            candidate: Box::new(signed),
            update: Box::new(built.request.clone()),
        }) {
            Ok(prev) => prev,
            Err(err) => {
                self.state
                    .prekeys
                    .rollback_generation(&built.spk_id, built.evicted);
                return Err(err);
            }
        };
        self.record_displaced_batches(&displaced_mutation);
        let evicted_manifest_digest =
            self.state
                .stage_manifest_digest(built.manifest_digest, built.spk_id, &[]);

        Ok(PreparedCertPublishV3 {
            request: built.request,
            cert_seq,
            manifest_seq: built.manifest_seq,
            generation: built.generation,
            compromise_revoke: built.compromise_revoke,
            spk_id: built.spk_id,
            evicted_manifest_digest,
            installed_spk_evicted: built.evicted,
            installed_new_generation: true,
            displaced_mutation,
        })
    }

    /// Phase 3 of `{active, pending}` `DelegationCert` rotation: promote `pending_op_key` and
    /// `pending_cert` to active, install the fresh `notify_key` + `notify_key_gen`, clear
    /// `pending`, and confirm the manifest digest.
    pub fn commit_pending_cert(
        &mut self,
        prepared: PreparedCertPublishV3,
        response: &PublishV3Response,
    ) -> Result<()> {
        if response.operation_id != prepared.request.operation_id
            || response.effect_digest.as_ref() != prepared.request.effect_digest()?
        {
            return Err(ErrorKind::InvalidResponse.into());
        }
        if self.apply_mutation_receipt(response)? {
            self.displaced_protected_batches = None;
            let preserve_spk_ids = self.effective_preserve_spk_ids(&[]);
            self.state.prekeys.prune_to_kept(&preserve_spk_ids);
            self.state.prune_manifest_digests_preserving(&[]);
        }
        Ok(())
    }

    /// Cancel a rotation whose durable save failed before its first transmission, restoring any
    /// previous pending mutation displaced during recovery staging.
    pub fn cancel_pending_cert_before_send(&mut self, prepared: PreparedCertPublishV3) {
        if !self.cancel_local_preparation(&prepared.request.operation_id) {
            return;
        }
        self.displaced_protected_batches = None;
        self.state.pending_mutation = prepared.displaced_mutation;
        if prepared.installed_new_generation {
            self.state
                .prekeys
                .rollback_generation(&prepared.spk_id, prepared.installed_spk_evicted);
        }
        if let Some(m) = &prepared.request.manifest
            && let Ok(digest) = m.digest()
        {
            self.state
                .rollback_manifest_digest(digest, &prepared.evicted_manifest_digest);
        }
    }

    pub(crate) fn stage_notify_repair(&mut self, raw_audience: &str) -> Result<()> {
        let norm_audience = owner::audience(raw_audience)?;
        let timestamp = self.trusted_timestamp()?;
        let spk = self
            .state
            .prekeys
            .resign_active_spk(&self.account_id, &self.state.active_op_key)?;
        let manifest_seq = self
            .state
            .manifest_seq
            .checked_add(1)
            .filter(|n| *n <= MAX_SAFE_INTEGER)
            .ok_or(ErrorKind::CounterExhausted)?;
        let update = SpkResignV3 {
            spk_ek: Bytes::copy_from_slice(spk.spk_ek.as_slice()),
            spk_sig: Bytes::copy_from_slice(spk.signature.as_slice()),
            batch_resignatures: Vec::new(),
        };
        let (digest, request) = self.build_signed_publish_request(
            &self.state.active_op_key,
            self.active_cert(),
            &norm_audience,
            timestamp,
            manifest_seq,
            spk.generation,
            &spk.spk_id,
            SpkUpdate::Resign(update),
            false,
        )?;
        self.stage_mutation(OwnerMutation::PublishSpk(Box::new(request)))?;
        self.state.stage_manifest_digest(digest, spk.spk_id, &[]);
        Ok(())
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
    ///
    /// Returns [`ErrorKind::LimitExceeded`] without mutating prekey state if local retained
    /// generation capacity cannot accommodate a new generation without evicting an explicitly
    /// preserved `spk_id`.
    pub fn prepare_publish_v3_preserving(
        &mut self,
        audience: &str,
        opk_count: usize,
        preserve_spk_ids: &[PrekeyId],
        preserve_manifest_digests: &[[u8; MANIFEST_DIGEST_LENGTH]],
    ) -> Result<PreparedPublishV3> {
        let norm_audience = owner::audience(audience)?;
        if self.pending_mutation().is_some() {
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

        // Preflight retained generation capacity BEFORE mutating `prekeys`: merge caller-supplied
        // preservation IDs with every unexpired pending inbound handshake's SPK ID using the
        // validated `timestamp` so a failed clock check never mutates pending handshakes.
        let effective_preserve = self.effective_preserve_spk_ids_at(timestamp, preserve_spk_ids);
        let retained_after_prune = self
            .state
            .prekeys
            .retained_spk_ids_after_prune(&effective_preserve);
        let evict_count = retained_after_prune
            .len()
            .saturating_sub(x3dh::MAX_STORED_GENERATIONS.saturating_sub(1));
        if retained_after_prune
            .iter()
            .take(evict_count)
            .any(|id| effective_preserve.contains(id))
        {
            return Err(ErrorKind::LimitExceeded.into());
        }

        let prev_manifest_seq = self.state.manifest_seq;
        let prev_prekey_generation = self.state.prekey_generation;
        let manifest_seq = prev_manifest_seq
            .checked_add(1)
            .filter(|&s| s <= MAX_SAFE_INTEGER)
            .ok_or(ErrorKind::CounterExhausted)?;

        let next_gen = prev_prekey_generation
            .max(self.state.prekeys.current_generation().unwrap_or(0))
            .checked_add(1)
            .filter(|&g| g <= MAX_SAFE_INTEGER)
            .ok_or(ErrorKind::CounterExhausted)?;

        // Check expires_at before pruning or generating keys.
        timestamp
            .checked_add(DEFAULT_MANIFEST_TTL_MS)
            .filter(|&t| t <= MAX_SAFE_INTEGER)
            .ok_or(ErrorKind::CounterExhausted)?;

        // Let `generate_pending_with_generation` perform any front eviction atomically AFTER all
        // fallible keygen and signing succeed, capturing the evicted generation in `evicted` so
        // downstream failures or `cancel_publish_before_send` restore retained keys losslessly.
        let (published, evicted) = self.state.prekeys.generate_pending_with_generation(
            &self.account_id,
            &self.state.active_op_key,
            next_gen,
            opk_count,
        )?;
        let spk_id = published.spk.spk_id;
        let generation = published.spk.generation;

        let (manifest_digest, request) = match self.build_signed_publish_request(
            &self.state.active_op_key,
            &self.state.active_cert,
            &norm_audience,
            timestamp,
            manifest_seq,
            generation,
            &spk_id,
            SpkUpdate::Install(SpkInstallV3::from(&published)),
            false,
        ) {
            Ok(values) => values,
            Err(err) => {
                self.state.prekeys.rollback_generation(&spk_id, evicted);
                return Err(err);
            }
        };

        if let Err(err) = self.stage_mutation(OwnerMutation::PublishSpk(Box::new(request.clone())))
        {
            self.state.prekeys.rollback_generation(&spk_id, evicted);
            return Err(err);
        }
        let evicted_manifest_digest =
            self.state
                .stage_manifest_digest(manifest_digest, spk_id, preserve_manifest_digests);

        Ok(PreparedPublishV3 {
            request,
            manifest_seq,
            generation,
            spk_id,
            evicted_manifest_digest,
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
        if response.operation_id != prepared.request.operation_id
            || response.effect_digest.as_ref() != prepared.request.effect_digest()?
        {
            return Err(ErrorKind::InvalidResponse.into());
        }
        if self.apply_mutation_receipt(response)? {
            // Recompute preservation at commit time so any pending inbound challenges issued while
            // `PublishV3` was in flight keep their SPK generation intact.
            let preserve_spk_ids = self.effective_preserve_spk_ids(&prepared.preserve_spk_ids);
            self.state.prekeys.prune_to_kept(&preserve_spk_ids);
            self.state
                .prune_manifest_digests_preserving(&prepared.preserve_manifest_digests);
        }
        Ok(())
    }

    /// Cancel a publish whose durable save failed before transmission.
    pub fn cancel_publish_before_send(&mut self, prepared: PreparedPublishV3) {
        if !self.cancel_local_preparation(&prepared.request.operation_id) {
            return;
        }
        self.state
            .prekeys
            .rollback_generation(&prepared.spk_id, prepared.evicted);
        if let Some(m) = &prepared.request.manifest
            && let Ok(d) = m.digest()
        {
            self.state
                .rollback_manifest_digest(d, &prepared.evicted_manifest_digest);
        }
    }

    pub(super) fn cancel_local_preparation(&mut self, id: &[u8]) -> bool {
        if self
            .pending_mutation()
            .is_some_and(|p| p.operation_id.as_slice() == id)
        {
            self.state.pending_mutation = None;
            true
        } else {
            false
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
}
