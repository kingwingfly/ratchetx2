//! Durable owner mutations and their authoritative relay outcomes.
use crate::{
    Client, ClientState, DelegationCert, ErrorKind, MAX_SAFE_INTEGER, NormalizedAudience, Result,
    SignedCertRotation,
};
use bytes::Bytes;
#[cfg(feature = "prost")]
use prost::Message;
use protocol::{
    auth::{AuthContext, SignedRequest},
    handshake_v3::{
        GetOwnStateV3Request, MutationReceipt, OwnerBase, OwnerSnapshot, PublishV3Request,
        RefillPrekeysV3Request, notify_key_commitment,
    },
};
use zeroize::Zeroizing;

/// Relay mutation receipt retention window (matches `storage::owner::MAX_MUTATION_RECEIPTS`).
const RELAY_MUTATION_RECEIPT_WINDOW: u64 = 128;

/// The revocation policy selected when the candidate certificate was prepared.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub enum RotationMode {
    /// Earlier certificates remain valid for greetings enqueued before supersession.
    Graceful,
    /// The receipt must revoke every certificate older than the candidate.
    CompromiseRevoke,
}

/// A prepared owner mutation with all material needed to repeat its exact effect.
#[derive(Debug)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub enum OwnerMutation {
    /// Install or refresh the active operational key's published prekeys.
    PublishSpk(Box<PublishV3Request>),
    /// Append a batch under the active operational key.
    Refill(Box<RefillPrekeysV3Request>),
    /// Activate a newly root-certified key with the selected policy.
    Rotate {
        /// Durable policy for all future retries.
        mode: RotationMode,
        /// New operational secret and its verified root certificate.
        candidate: Box<SignedCertRotation>,
        /// Exact signed publish body, including the staged notification credential.
        update: Box<PublishV3Request>,
    },
}

/// A durable identity and predecessor for one prepared logical mutation.
#[derive(Debug)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct PendingMutation {
    /// Random identifier reused for every transmission.
    pub operation_id: [u8; 16],
    /// Relay state against which the operation was prepared.
    pub base: OwnerBase,
    /// Canonical semantic commitment across freshly signed retries.
    #[cfg_attr(feature = "serde", serde(with = "crate::serde_helpers::bytes_64"))]
    pub effect_digest: [u8; 64],
    /// Staged operation and candidate private material.
    pub operation: OwnerMutation,
}

/// A newly timestamped transmission of the journaled operation.
#[derive(Debug)]
pub enum OwnerRequest {
    /// Publish an SPK or rotate the operational key.
    Publish(Box<PublishV3Request>),
    /// Refill the current generation.
    Refill(Box<RefillPrekeysV3Request>),
}

pub(crate) fn audience(input: &str) -> Result<NormalizedAudience> {
    Ok(if input.contains("://") {
        NormalizedAudience::parse(input)?
    } else {
        NormalizedAudience::from_authority(input).or_else(|_| NormalizedAudience::parse(input))?
    })
}
impl PendingMutation {
    pub(crate) fn new(operation: OwnerMutation) -> Result<Self> {
        let (id, base, digest) = match &operation {
            OwnerMutation::PublishSpk(r) | OwnerMutation::Rotate { update: r, .. } => {
                (r.operation_id.as_ref(), r.expected_base, r.effect_digest()?)
            }
            OwnerMutation::Refill(r) => {
                (r.operation_id.as_ref(), r.expected_base, r.effect_digest()?)
            }
        };
        Ok(Self {
            operation_id: protocol::fixed(id)?,
            base: base.ok_or(ErrorKind::MalformedState)?,
            effect_digest: digest,
            operation,
        })
    }
    pub(crate) fn publish(&self) -> Option<&PublishV3Request> {
        match &self.operation {
            OwnerMutation::PublishSpk(r) | OwnerMutation::Rotate { update: r, .. } => Some(r),
            _ => None,
        }
    }
    /// Whether this candidate was installed using only the public predecessor counters.
    pub fn is_recovery_install(&self) -> bool {
        self.base.cert_seq > 0
            && self.base.max_batch_id.is_none()
            && matches!(&self.operation,
            OwnerMutation::Rotate { update, .. } if matches!(&update.spk_update,
                Some(protocol::handshake_v3::SpkUpdate::Install(i)) if i.initial_opk_batch.is_none()))
    }
    pub(crate) fn candidate(&self) -> Option<&SignedCertRotation> {
        match &self.operation {
            OwnerMutation::Rotate { candidate, .. } => Some(candidate),
            _ => None,
        }
    }
    /// All local OPK batch `(generation, batch_id)` pairs referenced by this pending mutation.
    pub(crate) fn referenced_opk_batches(&self) -> Vec<(u64, u64)> {
        match &self.operation {
            OwnerMutation::Refill(r) => r
                .batch
                .as_ref()
                .map(|b| vec![(b.generation, b.batch_id)])
                .unwrap_or_default(),
            OwnerMutation::PublishSpk(r) | OwnerMutation::Rotate { update: r, .. } => {
                let manifest_gen = r.manifest.as_ref().map(|m| m.generation);
                match r.spk_update.as_ref() {
                    Some(protocol::handshake_v3::SpkUpdate::Install(install)) => install
                        .initial_opk_batch
                        .as_ref()
                        .map(|b| vec![(b.generation, b.batch_id)])
                        .unwrap_or_default(),
                    Some(protocol::handshake_v3::SpkUpdate::Resign(resign)) => {
                        let Some(generation) = manifest_gen else {
                            return Vec::new();
                        };
                        resign
                            .batch_resignatures
                            .iter()
                            .map(|b| (generation, b.batch_id))
                            .collect()
                    }
                    None => Vec::new(),
                }
            }
        }
    }

    /// Whether this pending mutation references local OPK batch `(generation, batch_id)` (as a
    /// `Refill`, `PublishSpk`/`Rotate` `Install`, or `Resign` batch re-signature).
    pub(crate) fn references_opk_batch(&self, generation: u64, batch_id: u64) -> bool {
        self.referenced_opk_batches()
            .contains(&(generation, batch_id))
    }

    pub(crate) fn validate_for_state(
        &self,
        state: &ClientState,
        allow_recovery_tombstone: bool,
    ) -> Result<()> {
        let bad = ErrorKind::MalformedState;
        let account = state.root_pk.account_id();
        // When an expired candidate rotation transitioned into recovery mode (`relay_cert_seq != 0`
        // and `max_batch_id == None`), its unlanded local generation and staged manifest binding
        // may already have been popped to protect the live published generation. Keep such
        // snapshots readable on restore (`allow_recovery_tombstone = true`) to preserve the
        // expired candidate's `cert_seq` high-water mark and compromise-revocation policy, while
        // still refusing retransmission (`allow_recovery_tombstone = false` in `pending_request`).
        let is_recovery_tombstone = allow_recovery_tombstone
            && state.relay_cert_seq != 0
            && state.max_batch_id.is_none()
            && matches!(self.operation, OwnerMutation::Rotate { .. });
        let (id, base, digest, owner, seq) = match &self.operation {
            OwnerMutation::Refill(r) => {
                let batch = r.batch.as_ref().ok_or(bad)?;
                let published = x3dh::PublishedOpkBatch::try_from(batch).map_err(|_| bad)?;
                published
                    .verify(&state.active_cert.op_public_key(), &account)
                    .map_err(|_| bad)?;
                if batch.batch_id == 0
                    || batch.batch_id >= state.prekeys.next_batch_id()
                    || !state.prekeys.contains_published_batch(&account, &published)
                {
                    return Err(bad.into());
                }
                (
                    r.operation_id.as_ref(),
                    r.expected_base,
                    r.effect_digest()?,
                    &r.account_id,
                    r.cert_seq,
                )
            }
            OwnerMutation::PublishSpk(r) | OwnerMutation::Rotate { update: r, .. } => {
                let candidate = self.candidate();
                let cert = candidate.map_or(&state.active_cert, |c| &c.cert);
                if let Some(c) = candidate {
                    if c.cert.op_pk_bytes() != c.op_key.public_key().as_bytes()
                        || c.cert.ik_kem_pk_bytes() != c.ik_kem_key.public_key().as_bytes()
                        || c.cert.cert_seq() <= state.active_cert.cert_seq()
                        || c.cert.root_pk() != state.root_pk
                    {
                        return Err(bad.into());
                    }
                    c.cert.verify_signature().map_err(|_| bad)?;
                }
                if DelegationCert::try_from(r.cert.as_ref().ok_or(bad)?)?.cert_digest()
                    != cert.cert_digest()
                    || r.compromise_revoke
                        != matches!(
                            self.operation,
                            OwnerMutation::Rotate {
                                mode: RotationMode::CompromiseRevoke,
                                ..
                            }
                        )
                {
                    return Err(bad.into());
                }
                let manifest = r.manifest.as_ref().ok_or(bad)?;
                if manifest.cert_seq != r.cert_seq {
                    return Err(bad.into());
                }
                let spk_id: x3dh::PrekeyId = protocol::fixed(&manifest.spk_id).map_err(|_| bad)?;
                let manifest_digest = manifest.digest().map_err(|_| bad)?;
                if !is_recovery_tombstone
                    && !state
                        .manifest_bindings
                        .iter()
                        .any(|b| b.digest == manifest_digest && b.spk_id == spk_id)
                {
                    return Err(bad.into());
                }
                match r.spk_update.as_ref() {
                    Some(protocol::handshake_v3::SpkUpdate::Install(install)) => {
                        let spk = install.spk.as_ref().ok_or(bad)?;
                        if spk.generation != manifest.generation
                            || spk.spk_id.as_ref() != spk_id.as_slice()
                        {
                            return Err(bad.into());
                        }
                        if !is_recovery_tombstone
                            && !state.prekeys.contains_spk_record(
                                &account,
                                manifest.generation,
                                &spk_id,
                                &spk.spk_ek,
                            )
                        {
                            return Err(bad.into());
                        }
                        if let Some(batch) = install.initial_opk_batch.as_ref() {
                            let published =
                                x3dh::PublishedOpkBatch::try_from(batch).map_err(|_| bad)?;
                            published
                                .verify(&cert.op_public_key(), &account)
                                .map_err(|_| bad)?;
                            if batch.generation != manifest.generation
                                || batch.batch_id == 0
                                || batch.batch_id >= state.prekeys.next_batch_id()
                                || (!is_recovery_tombstone
                                    && !state
                                        .prekeys
                                        .contains_published_batch(&account, &published))
                            {
                                return Err(bad.into());
                            }
                        }
                    }
                    Some(protocol::handshake_v3::SpkUpdate::Resign(resign)) => {
                        if !is_recovery_tombstone
                            && !state.prekeys.contains_spk_record(
                                &account,
                                manifest.generation,
                                &spk_id,
                                &resign.spk_ek,
                            )
                        {
                            return Err(bad.into());
                        }
                        for batch in &resign.batch_resignatures {
                            if batch.batch_id == 0
                                || batch.batch_id >= state.prekeys.next_batch_id()
                                || (!is_recovery_tombstone
                                    && !state.prekeys.contains_batch_descriptor(
                                        &account,
                                        manifest.generation,
                                        batch.batch_id,
                                        batch.leaf_count,
                                        &batch.merkle_root,
                                    ))
                            {
                                return Err(bad.into());
                            }
                        }
                    }
                    None => return Err(bad.into()),
                }
                (
                    r.operation_id.as_ref(),
                    r.expected_base,
                    r.effect_digest()?,
                    &r.account_id,
                    r.cert_seq,
                )
            }
        };
        if id != self.operation_id
            || base != Some(self.base)
            || digest != self.effect_digest
            || owner.as_ref() != account.as_bytes()
            || seq
                != self
                    .candidate()
                    .map_or(state.active_cert.cert_seq(), |c| c.cert_seq())
        {
            return Err(bad.into());
        }
        Ok(())
    }
}

impl ClientState {
    pub(crate) fn owner_base(&self) -> OwnerBase {
        OwnerBase {
            cert_seq: self.relay_cert_seq,
            manifest_seq: self.manifest_seq,
            max_batch_id: self.max_batch_id,
        }
    }
}

impl<H> Client<H> {
    /// Whether a relay expiry refusal applies to the credential that is still active.
    pub fn expiry_requires_rotation(&self, signed_cert_seq: u64) -> bool {
        self.active_cert_seq() == signed_cert_seq
    }

    /// Current journal entry. Persist the client state before transmitting it.
    pub fn pending_mutation(&self) -> Option<&PendingMutation> {
        self.state.pending_mutation.as_ref()
    }
    pub(crate) fn recovery_base_available(&self) -> bool {
        self.state.relay_cert_seq != 0 && self.state.max_batch_id.is_none()
    }
    pub(crate) fn pending_compromise(&self) -> bool {
        self.pending_mutation().is_some_and(|p| {
            matches!(
                p.operation,
                OwnerMutation::Rotate {
                    mode: RotationMode::CompromiseRevoke,
                    ..
                }
            )
        })
    }
    /// Whether a staged `PublishV3` (ordinary SPK publish or certificate rotation) carries a
    /// signed manifest whose validity window has expired or is skewed ahead of the current clock.
    #[must_use]
    pub fn has_expired_pending_publish(&self) -> bool {
        let Ok(now) = self.current_timestamp() else {
            return false;
        };
        self.pending_mutation()
            .and_then(PendingMutation::publish)
            .and_then(|r| r.manifest.as_ref())
            .is_some_and(|m| {
                m.expires_at <= now || m.issued_at > now.saturating_add(protocol::MAX_CLOCK_SKEW)
            })
    }

    pub(crate) fn stage_mutation(
        &mut self,
        operation: OwnerMutation,
    ) -> Result<Option<PendingMutation>> {
        if self.pending_mutation().is_some()
            && !(self.recovery_base_available()
                && matches!(operation, OwnerMutation::Rotate { .. }))
        {
            return Err(ErrorKind::StaleVersion.into());
        }
        let next = PendingMutation::new(operation)?;
        Ok(self.state.pending_mutation.replace(next))
    }
    /// Create a fresh authorization for the same operation ID, base and effect.
    pub fn pending_request(&self) -> Result<Option<OwnerRequest>> {
        let Some(p) = self.pending_mutation() else {
            return Ok(None);
        };
        p.validate_for_state(&self.state, false)?;
        let timestamp = self.current_timestamp()?;
        if let Some(original) = p.publish() {
            let key = p
                .candidate()
                .map_or(&self.state.active_op_key, |c| &c.op_key);
            let mut r = original.clone();
            r.timestamp = timestamp;
            r.signature = Bytes::copy_from_slice(
                key.try_sign(PublishV3Request::CONTEXT, &r.signing_input()?)?
                    .as_slice(),
            );
            Ok(Some(OwnerRequest::Publish(Box::new(r))))
        } else if let OwnerMutation::Refill(original) = &p.operation {
            let mut r = original.clone();
            r.timestamp = timestamp;
            r.signature = Bytes::copy_from_slice(
                self.state
                    .active_op_key
                    .try_sign(RefillPrekeysV3Request::CONTEXT, &r.signing_input()?)?
                    .as_slice(),
            );
            Ok(Some(OwnerRequest::Refill(r)))
        } else {
            unreachable!()
        }
    }
    /// Query the authoritative owner state with the current operational key.
    pub fn owner_state_request(&self, relay_audience: &str) -> Result<GetOwnStateV3Request> {
        self.owner_request_for_seq(relay_audience, self.active_cert_seq())
    }
    /// Select a pending key only when the relay's signed manifest and canonical certificate
    /// identify that key as already active.
    pub fn owner_request_after_discovery(
        &self,
        relay_audience: &str,
        public: &protocol::handshake_v3::GetManifestV3Response,
    ) -> Result<GetOwnStateV3Request> {
        if self.active_cert_seq() != public.cert_seq {
            let c = self
                .pending_cert()
                .filter(|c| c.cert_seq() == public.cert_seq)
                .ok_or(ErrorKind::StaleCertSeq)?;
            let wire = public.active_cert()?.ok_or(ErrorKind::InvalidResponse)?;
            if wire.cert_digest() != c.cert_digest() {
                return Err(ErrorKind::CertEquivocation.into());
            }
            let m = public.manifest.as_ref().ok_or(ErrorKind::InvalidResponse)?;
            if m.cert_seq != c.cert_seq() {
                return Err(ErrorKind::InvalidResponse.into());
            }
            m.verify(
                &c.op_public_key(),
                audience(relay_audience)?.as_str(),
                &self.account_id,
            )?;
        }
        self.owner_request_for_seq(relay_audience, public.cert_seq)
    }
    fn owner_request_for_seq(
        &self,
        relay_audience: &str,
        active_seq: u64,
    ) -> Result<GetOwnStateV3Request> {
        let key = if self.active_cert_seq() == active_seq {
            &self.state.active_op_key
        } else {
            &self
                .pending_mutation()
                .and_then(PendingMutation::candidate)
                .filter(|c| c.cert_seq() == active_seq)
                .ok_or(ErrorKind::StaleCertSeq)?
                .op_key
        };
        let auth = AuthContext::new(
            &audience(relay_audience)?,
            self.account_id,
            active_seq,
            self.current_timestamp()?,
        );
        Ok(GetOwnStateV3Request::sign(
            key,
            &auth,
            self.pending_mutation().map(|p| p.operation_id),
        )?)
    }
    /// Validate a matching receipt against the staged pending mutation without mutating `self`.
    /// Returns `Ok(None)` if no pending mutation matches `r.operation_id`, or
    /// `Ok(Some(ValidatedReceipt))` when `r` is a valid receipt for the staged mutation.
    fn validate_matching_receipt(&self, r: &MutationReceipt) -> Result<Option<ValidatedReceipt>> {
        let Some(p) = self.pending_mutation() else {
            return Ok(None);
        };
        if r.operation_id.as_ref() != p.operation_id {
            return Ok(None);
        }
        let invalid = ErrorKind::InvalidResponse;
        if r.effect_digest.as_ref() != p.effect_digest
            || r.cert_digest.len() != 64
            || r.manifest_digest.len() != 64
            || r.notify_key_gen == 0
            || r.notify_key_gen > MAX_SAFE_INTEGER
            || r.notify_key_gen < self.state.notify_key_gen
            || r.cert_seq == 0
            || r.cert_seq > MAX_SAFE_INTEGER
            || r.manifest_seq == 0
            || r.manifest_seq > MAX_SAFE_INTEGER
            || r.manifest_seq < self.state.manifest_seq
            || r.max_batch_id > MAX_SAFE_INTEGER
            || r.max_batch_id < p.base.max_batch_id.unwrap_or(0)
            || r.revoked_before_seq > r.cert_seq
        {
            return Err(invalid.into());
        }
        let manifest_digest = protocol::fixed(&r.manifest_digest)?;
        let mut published = None;
        let resulting_cert_seq;
        match &p.operation {
            OwnerMutation::PublishSpk(req) | OwnerMutation::Rotate { update: req, .. } => {
                let m = req.manifest.as_ref().ok_or(invalid)?;
                if r.cert_seq != req.cert_seq
                    || r.manifest_seq != m.manifest_seq
                    || m.digest()? != manifest_digest
                    || (req.compromise_revoke && r.revoked_before_seq < req.cert_seq)
                {
                    return Err(invalid.into());
                }
                let cert = p.candidate().map_or(&self.state.active_cert, |c| &c.cert);
                if r.cert_digest.as_ref() != cert.cert_digest() {
                    return Err(invalid.into());
                }
                match req.spk_update.as_ref() {
                    Some(protocol::handshake_v3::SpkUpdate::Install(install)) => {
                        if let Some(batch) = install.initial_opk_batch.as_ref() {
                            let descriptor = r.batch.as_ref().ok_or(invalid)?;
                            if r.max_batch_id != batch.batch_id
                                || descriptor.batch_id != batch.batch_id
                                || descriptor.generation != batch.generation
                                || descriptor.leaf_count as usize != batch.leaves.len()
                                || descriptor.merkle_root != batch.merkle_root
                            {
                                return Err(invalid.into());
                            }
                        } else if r.batch.is_some()
                            || p.base
                                .max_batch_id
                                .is_some_and(|base_max| r.max_batch_id != base_max)
                        {
                            return Err(invalid.into());
                        }
                    }
                    Some(protocol::handshake_v3::SpkUpdate::Resign(_)) => {
                        if r.batch.is_some()
                            || p.base
                                .max_batch_id
                                .is_some_and(|base_max| r.max_batch_id != base_max)
                        {
                            return Err(invalid.into());
                        }
                    }
                    None => return Err(invalid.into()),
                }
                resulting_cert_seq = cert.cert_seq();
                published = Some((
                    m.generation,
                    protocol::fixed(&m.spk_id)?,
                    Zeroizing::new(protocol::fixed(&req.notify_key)?),
                ));
            }
            OwnerMutation::Refill(req) => {
                let batch = req.batch.as_ref().ok_or(invalid)?;
                let descriptor = r.batch.as_ref().ok_or(invalid)?;
                if r.cert_seq != req.cert_seq
                    || r.manifest_seq != p.base.manifest_seq
                    || r.max_batch_id != batch.batch_id
                    || (self.state.notify_key_gen > 0
                        && r.notify_key_gen != self.state.notify_key_gen)
                    || r.cert_digest.as_ref() != self.active_cert().cert_digest()
                    || descriptor.batch_id != batch.batch_id
                    || descriptor.generation != batch.generation
                    || descriptor.leaf_count as usize != batch.leaves.len()
                    || descriptor.merkle_root != batch.merkle_root
                {
                    return Err(invalid.into());
                }
                resulting_cert_seq = self.active_cert_seq();
            }
        }
        Ok(Some(ValidatedReceipt {
            resulting_cert_seq,
            manifest_digest,
            published,
        }))
    }

    fn apply_validated_receipt(
        &mut self,
        r: &MutationReceipt,
        validated: ValidatedReceipt,
    ) -> Result<bool> {
        if let Some(OwnerMutation::Rotate { candidate, .. }) =
            self.state.pending_mutation.as_ref().map(|p| &p.operation)
        {
            self.state.prekeys.promote_batch_signer(
                &self.account_id,
                &self.state.active_cert.op_public_key(),
                &candidate.op_key,
            )?;
        }
        self.state.prekeys.advance_batch_id_floor(r.max_batch_id)?;
        if let Some(PendingMutation {
            operation: OwnerMutation::Rotate {
                mode, candidate, ..
            },
            ..
        }) = self.state.pending_mutation.take()
        {
            let (key, ik_kem_key, cert) = candidate.into_parts();
            let old_cert_seq = self.state.active_cert.cert_seq();
            let old_expires_at = self.state.active_cert.expires_at();
            let old_ik_kem = core::mem::replace(&mut self.state.active_ik_kem_key, ik_kem_key);
            if mode == RotationMode::CompromiseRevoke {
                self.state.retained_ik_kem_keys.clear();
            } else {
                self.state
                    .retain_superseded_ik_kem_key(old_cert_seq, old_ik_kem, old_expires_at);
                let now_ms = self.clock.now().min(MAX_SAFE_INTEGER);
                let _ = self.prune_expired_retained_ik_kem_keys(now_ms);
            }
            self.state.active_op_key = key;
            self.state.active_cert = cert;
        }
        if let Some((generation, spk, key)) = validated.published {
            self.state
                .record_confirmed_manifest_digest(validated.manifest_digest, spk);
            self.state.prekey_generation = generation;
            self.state.notify_key = key;
        }
        self.state.notify_key_gen = r.notify_key_gen;
        self.state.manifest_seq = r.manifest_seq;
        self.state.relay_cert_seq = r.cert_seq;
        self.state.max_batch_id = Some(r.max_batch_id);
        self.pending_post_rotation_refill = None;
        Ok(true)
    }

    /// Apply a matching receipt once. Late ACKs for other operations have no effect.
    pub fn apply_mutation_receipt(&mut self, r: &MutationReceipt) -> Result<bool> {
        let Some(validated) = self.validate_matching_receipt(r)? else {
            return Ok(false);
        };
        self.apply_validated_receipt(r, validated)
    }
    /// Consume a single authenticated owner snapshot. An inventory or credential mismatch stages
    /// an empty fresh-generation install for durable transmission before reconnecting.
    pub fn apply_owner_snapshot(
        &mut self,
        request: &GetOwnStateV3Request,
        view: &OwnerSnapshot,
    ) -> Result<crate::ReconcileOutcome> {
        self.apply_owner_snapshot_with_refill(request, view, pq_identity::MAX_OPK_BATCH_SIZE)
    }

    /// Apply owner evidence and stage the requested refill after a recovered empty-install ACK.
    pub fn apply_owner_snapshot_with_refill(
        &mut self,
        request: &GetOwnStateV3Request,
        view: &OwnerSnapshot,
        refill_size: usize,
    ) -> Result<crate::ReconcileOutcome> {
        if !(1..=pq_identity::MAX_OPK_BATCH_SIZE).contains(&refill_size) {
            return Err(ErrorKind::InvalidArgument.into());
        }
        let recovery_install = self
            .pending_mutation()
            .is_some_and(PendingMutation::is_recovery_install);
        if request.cert_seq != view.cert_seq
            || request.account_id.as_ref() != self.account_id.as_bytes()
        {
            return Err(ErrorKind::InvalidResponse.into());
        }
        let relay_audience = &request.audience;
        let queried_id = (!request.operation_id.is_empty())
            .then(|| protocol::fixed::<16>(&request.operation_id))
            .transpose()?;
        if self.pending_mutation().map(|p| p.operation_id) != queried_id {
            // A response to an older query cannot fence or clear a subsequently prepared operation.
            return Ok(crate::ReconcileOutcome::ActiveMatchesServer {
                cert_seq: self.active_cert_seq(),
                publish_landed: false,
                has_unlanded_pending_cert: self.has_pending_cert(),
            });
        }
        let old_seq = self.active_cert_seq();
        if view.cert_seq == 0
            || view.cert_seq > MAX_SAFE_INTEGER
            || view.notify_key_commitment.len() != 64
            || view.notify_key_gen == 0
            || view.notify_key_gen > MAX_SAFE_INTEGER
            || view.batches.len() > 16
            || view.revoked_before_seq > view.cert_seq
            || view.generation == 0
            || view.generation > MAX_SAFE_INTEGER
            || view.manifest_seq == 0
            || view.manifest_seq > MAX_SAFE_INTEGER
            || view.max_batch_id > MAX_SAFE_INTEGER
        {
            return Err(ErrorKind::InvalidResponse.into());
        }
        if view.cert_seq < old_seq.max(self.state.relay_cert_seq)
            || view.manifest_seq < self.state.manifest_seq
            || view.generation < self.state.prekey_generation
            || view.notify_key_gen < self.state.notify_key_gen
            || self
                .state
                .max_batch_id
                .is_some_and(|b| view.max_batch_id < b)
        {
            return Err(ErrorKind::StaleVersion.into());
        }
        let expected = if old_seq == view.cert_seq {
            self.active_cert()
        } else {
            self.pending_cert()
                .filter(|c| c.cert_seq() == view.cert_seq)
                .ok_or(ErrorKind::StaleCertSeq)?
        };
        if view.cert_body_digest.as_ref() != expected.cert_body_digest()
            || view.cert_digest.as_ref() != expected.cert_digest()
        {
            return Err(ErrorKind::InvalidResponse.into());
        }
        // Validate every live batch descriptor and reject duplicate batch IDs or invalid masks
        // before mutating any state.
        let mut seen_batch_ids = [0u64; 16];
        for (i, live) in view.batches.iter().enumerate() {
            let desc = live.descriptor.as_ref().ok_or(ErrorKind::InvalidResponse)?;
            if desc.generation != view.generation
                || desc.batch_id == 0
                || desc.batch_id > view.max_batch_id
                || desc.leaf_count == 0
                || desc.leaf_count > 64
                || desc.merkle_root.len() != 64
                || (desc.leaf_count < 64 && (live.remaining_leaves >> desc.leaf_count) != 0)
                || seen_batch_ids[..i].contains(&desc.batch_id)
            {
                return Err(ErrorKind::InvalidResponse.into());
            }
            seen_batch_ids[i] = desc.batch_id;
        }
        let digest = protocol::fixed(&view.manifest_digest)?;
        let spk = protocol::fixed(&view.spk_id)?;
        // Pre-validate any attached receipt AND full consistency against `view` strictly
        // BEFORE mutating `self.state` or `self.state.prekeys`.
        // Because `queried_id == self.pending_mutation().map(|p| p.operation_id)` was already
        // verified above, ANY attached receipt whose `operation_id` differs from `queried_id` (or
        // an unsolicited receipt attached when `queried_id` is `None`) is malformed (`Round 8c #3`).
        let validated_receipt = if let Some(r) = &view.receipt {
            let Some(expected_op_id) = queried_id else {
                return Err(ErrorKind::InvalidResponse.into());
            };
            if r.operation_id.as_ref() != expected_op_id.as_slice() {
                return Err(ErrorKind::InvalidResponse.into());
            }
            let validated = self
                .validate_matching_receipt(r)?
                .ok_or(ErrorKind::InvalidResponse)?;
            if validated.resulting_cert_seq != view.cert_seq {
                return Err(ErrorKind::InvalidResponse.into());
            }
            if r.manifest_seq > view.manifest_seq
                || r.max_batch_id > view.max_batch_id
                || r.notify_key_gen > view.notify_key_gen
                || r.revoked_before_seq != view.revoked_before_seq
                || (r.cert_seq == view.cert_seq && r.cert_digest != view.cert_digest)
                || (r.manifest_seq == view.manifest_seq && validated.manifest_digest != digest)
            {
                return Err(ErrorKind::InvalidResponse.into());
            }
            if let Some((r_gen, r_spk, _)) = &validated.published
                && (*r_gen > view.generation
                    || (r.manifest_seq == view.manifest_seq
                        && (*r_gen != view.generation || *r_spk != spk)))
            {
                return Err(ErrorKind::InvalidResponse.into());
            }
            Some(validated)
        } else {
            if old_seq != view.cert_seq {
                return Err(ErrorKind::InvalidResponse.into());
            }
            None
        };
        let receipt_matches = validated_receipt.is_some();
        // Check clock availability upfront if we may need to stage a repair or restage a displaced
        // mutation, and detect an expired unlanded pending publish whose manifest is no longer
        // publishable even at the same base so it cannot wedge renewals indefinitely.
        let now_for_expiry = self.current_timestamp().ok();
        let floor = view.base();
        let will_displace = !receipt_matches
            && self.pending_mutation().is_some_and(|p| {
                p.base != floor
                    || p.publish()
                        .and_then(|r| r.manifest.as_ref())
                        .is_some_and(|m| {
                            now_for_expiry.is_some_and(|now| {
                                m.expires_at <= now
                                    || m.issued_at > now.saturating_add(protocol::MAX_CLOCK_SKEW)
                            })
                        })
            });
        // Check `advance_batch_id_floor` feasibility before mutating (cannot fail unless
        // `view.max_batch_id == MAX_SAFE_INTEGER`, which `advance_batch_id_floor` rejects).
        if view.max_batch_id == MAX_SAFE_INTEGER {
            return Err(ErrorKind::MalformedState.into());
        }

        // Snapshot pre-mutation state when no receipt landed so any error during follow-up
        // restaging/repair rolls back `self` completely (scalars, pending mutation, prekeys, and
        // manifest bindings).
        let prev_max_batch_id = self.state.max_batch_id;
        let prev_relay_cert_seq = self.state.relay_cert_seq;
        let prev_manifest_seq = self.state.manifest_seq;
        let prev_prekey_generation = self.state.prekey_generation;
        let prev_notify_key_gen = self.state.notify_key_gen;
        let prev_live_batch_ids = self.live_batch_ids.clone();
        let prev_manifest_bindings =
            (!receipt_matches).then(|| self.state.manifest_bindings.clone());

        let landed = if let Some(validated) = validated_receipt {
            let applied = self.apply_validated_receipt(
                view.receipt.as_ref().expect("checked above"),
                validated,
            )?;
            // Safe to advance allocator floor immediately once the relay receipt landed, so a
            // recovery refill below allocates above `view.max_batch_id`.
            self.state
                .prekeys
                .advance_batch_id_floor(view.max_batch_id)?;
            applied
        } else {
            false
        };
        let mut displaced = if will_displace {
            self.state.pending_mutation.take()
        } else {
            None
        };
        let mut popped_latest = None;
        let mut deferred_retract_batch: Option<(u64, u64)> = None;
        // Compare the relay inventory with keys that could have landed. A fenced
        // install can otherwise hide the live SPK behind its staged generation.
        if let Some(p) = &displaced {
            if let Some(r) = p.publish()
                && matches!(
                    r.spk_update,
                    Some(protocol::handshake_v3::SpkUpdate::Install(_))
                )
                && let Some(m) = &r.manifest
                && m.generation > view.generation
                && self
                    .current_spk_id()
                    .is_some_and(|id| id.as_slice() == m.spk_id.as_ref())
                && let Some(popped) = self
                    .state
                    .prekeys
                    .pop_unconfirmed_latest_if_not_with_rollback(&spk)
            {
                popped_latest = Some(popped);
                if let Ok(d) = m.digest() {
                    self.state.rollback_manifest_digest(d, &[]);
                }
            }
            if let OwnerMutation::Refill(r) = &p.operation
                && let Some(batch) = &r.batch
            {
                let batch_present_matching = view
                    .batches
                    .iter()
                    .filter_map(|b| b.descriptor.as_ref())
                    .any(|d| {
                        d.generation == batch.generation
                            && d.batch_id == batch.batch_id
                            && d.merkle_root == batch.merkle_root
                    });
                let batch_conflicted = view
                    .batches
                    .iter()
                    .filter_map(|b| b.descriptor.as_ref())
                    .any(|d| {
                        d.generation == batch.generation
                            && d.batch_id == batch.batch_id
                            && d.merkle_root != batch.merkle_root
                    });
                let batch_never_reached = view.max_batch_id < batch.batch_id;
                let mutations_since_base = view
                    .manifest_seq
                    .saturating_sub(p.base.manifest_seq)
                    .saturating_add(
                        view.max_batch_id
                            .saturating_sub(p.base.max_batch_id.unwrap_or(0)),
                    );
                let receipt_window_intact = mutations_since_base < RELAY_MUTATION_RECEIPT_WINDOW;
                // Only retract locally generated private OPK leaves when non-commitment is
                // authoritatively proven (conflicting Merkle root at the same batch_id, relay
                // never reached batch_id, or fewer than 128 mutations occurred so a committed
                // receipt could not have been evicted). Retain ambiguous batches for delayed
                // inbound handshakes. Deferred until follow-up staging succeeds so error rollback
                // never drops private keys still referenced by a restored pending mutation.
                if !batch_present_matching
                    && (batch_conflicted || batch_never_reached || receipt_window_intact)
                {
                    deferred_retract_batch = Some((batch.generation, batch.batch_id));
                }
            }
        }
        // Collect local batch inventory once instead of recomputing per relay batch.
        let local_batches: Vec<_> = self.state.prekeys.current_batch_inventory().collect();
        let covered = self.state.prekeys.current_generation() == Some(view.generation)
            && self.current_spk_id() == Some(spk)
            && view.batches.iter().all(|b| {
                b.descriptor.as_ref().is_some_and(|d| {
                    local_batches.iter().any(|(local, mask)| {
                        local.generation == d.generation
                            && local.batch_id == d.batch_id
                            && local.leaf_count == d.leaf_count
                            && local.merkle_root.as_slice() == d.merkle_root.as_ref()
                            && mask & b.remaining_leaves == b.remaining_leaves
                    })
                })
            });
        self.live_batch_ids = Some((
            floor,
            view.batches
                .iter()
                .filter_map(|b| b.descriptor.as_ref().map(|d| d.batch_id))
                .collect(),
        ));
        self.state.max_batch_id = Some(view.max_batch_id);
        self.state.relay_cert_seq = view.cert_seq;
        self.state.manifest_seq = view.manifest_seq;
        self.state.prekey_generation = view.generation;
        self.state.notify_key_gen = view.notify_key_gen;
        if self.state.prekeys.contains_spk_id(&spk) {
            self.state.record_confirmed_manifest_digest(digest, spk);
        }
        let matches_key = notify_key_commitment(self.state.notify_key.as_slice()).as_slice()
            == view.notify_key_commitment.as_ref();

        macro_rules! rollback_unlanded {
            () => {
                if !landed {
                    if let Some(prev) = displaced.take() {
                        self.state.pending_mutation = Some(prev);
                    }
                    if let Some(popped) = popped_latest.take() {
                        self.state.prekeys.restore_unconfirmed_latest(popped);
                    }
                    if let Some(bindings) = prev_manifest_bindings {
                        self.state.manifest_bindings = bindings;
                    }
                    self.state.max_batch_id = prev_max_batch_id;
                    self.state.relay_cert_seq = prev_relay_cert_seq;
                    self.state.manifest_seq = prev_manifest_seq;
                    self.state.prekey_generation = prev_prekey_generation;
                    self.state.notify_key_gen = prev_notify_key_gen;
                    self.live_batch_ids = prev_live_batch_ids;
                }
            };
        }

        if displaced
            .as_ref()
            .is_some_and(|p| matches!(p.operation, OwnerMutation::Rotate { .. }))
        {
            // Restage while borrowing `candidate` (no 50 KiB cert clone or OpSecretKey rebuild)
            // and transfer ownership only after the new publish request and digest succeed.
            let built = match &displaced.as_ref().expect("checked above").operation {
                OwnerMutation::Rotate {
                    candidate, mode, ..
                } => {
                    let revoke = *mode == RotationMode::CompromiseRevoke;
                    if covered {
                        self.build_pending_cert_resign(relay_audience, candidate, revoke)
                    } else {
                        self.build_pending_cert_install(relay_audience, candidate, 0, revoke)
                    }
                }
                _ => unreachable!(),
            };
            match built {
                Ok(built) => {
                    let prepared_meta = (|| -> Result<([u8; 16], OwnerBase, [u8; 64])> {
                        Ok((
                            protocol::fixed(&built.request.operation_id)?,
                            built
                                .request
                                .expected_base
                                .ok_or(ErrorKind::MalformedState)?,
                            built.request.effect_digest()?,
                        ))
                    })();
                    let (operation_id, base, effect_digest) = match prepared_meta {
                        Ok(meta) => meta,
                        Err(error) => {
                            self.state
                                .prekeys
                                .rollback_generation(&built.spk_id, built.evicted);
                            rollback_unlanded!();
                            return Err(error);
                        }
                    };
                    let OwnerMutation::Rotate {
                        candidate, mode, ..
                    } = displaced.take().expect("checked above").operation
                    else {
                        unreachable!()
                    };
                    self.state.pending_mutation = Some(PendingMutation {
                        operation_id,
                        base,
                        effect_digest,
                        operation: OwnerMutation::Rotate {
                            mode,
                            candidate,
                            update: Box::new(built.request),
                        },
                    });
                    self.state
                        .stage_manifest_digest(built.manifest_digest, built.spk_id, &[]);
                }
                Err(error) => {
                    if error.kind() == ErrorKind::CertExpired {
                        // Restore the displaced candidate BEFORE computing `next_cert_seq_for_server`
                        // so `highest_local_cert_seq()` accounts for the expired candidate's seq.
                        // Keep any popped unpublished generation removed so recovery installation
                        // does not evict the last live published generation during pruning.
                        self.state.pending_mutation = displaced.take();
                        let next_cert_seq = match self.next_cert_seq_for_server(view.cert_seq) {
                            Ok(seq) => seq,
                            Err(seq_err) => {
                                displaced = self.state.pending_mutation.take();
                                rollback_unlanded!();
                                return Err(seq_err);
                            }
                        };
                        self.state
                            .prekeys
                            .advance_batch_id_floor(view.max_batch_id)?;
                        self.state.max_batch_id = None;
                        self.pending_post_rotation_refill = None;
                        return Ok(crate::ReconcileOutcome::RotationRequired {
                            server_cert_seq: view.cert_seq,
                            next_cert_seq,
                            needs_new_spk_generation: true,
                        });
                    }
                    rollback_unlanded!();
                    return Err(error);
                }
            }
        }
        if self.state.pending_mutation.is_none() {
            let followup = if !covered {
                self.prepare_publish_v3(relay_audience, 0).map(|_| ())
            } else if !matches_key {
                self.stage_notify_repair(relay_audience).map(|_| ())
            } else if recovery_install && landed && view.batches.is_empty() {
                self.prepare_refill_v3(relay_audience, refill_size)
                    .map(|_| ())
            } else {
                Ok(())
            };
            if let Err(error) = followup {
                rollback_unlanded!();
                return Err(error);
            }
        }
        // Commit deferred non-landed prekey cleanup and allocator floor advancement strictly AFTER
        // all fallible follow-up staging has succeeded.
        if !landed {
            if let Some((generation, batch_id)) = deferred_retract_batch {
                self.state.prekeys.retract_opk_batch(generation, batch_id);
            }
            self.state
                .prekeys
                .advance_batch_id_floor(view.max_batch_id)?;
        }
        if old_seq < self.active_cert_seq() {
            return Ok(crate::ReconcileOutcome::PendingCertPromoted {
                cert_seq: view.cert_seq,
            });
        }
        Ok(crate::ReconcileOutcome::ActiveMatchesServer {
            cert_seq: view.cert_seq,
            publish_landed: landed
                || (queried_id.is_none()
                    && covered
                    && matches_key
                    && self.pending_mutation().is_none()),
            has_unlanded_pending_cert: self.has_pending_cert(),
        })
    }
}

struct ValidatedReceipt {
    resulting_cert_seq: u64,
    manifest_digest: [u8; 64],
    published: Option<(u64, [u8; 64], Zeroizing<[u8; 32]>)>,
}

#[cfg(test)]
const _: () = {
    assert!(RELAY_MUTATION_RECEIPT_WINDOW as usize == storage::owner::MAX_MUTATION_RECEIPTS);
};

#[cfg(feature = "prost")]
impl From<&PendingMutation> for crate::proto::PendingMutation {
    fn from(p: &PendingMutation) -> Self {
        use crate::proto::pending_mutation::Operation;
        let (operation, request, candidate_op_key_seed, candidate_ik_kem_seed) = match &p.operation
        {
            OwnerMutation::PublishSpk(r) => {
                (Operation::PublishSpk, r.encode_to_vec(), vec![], vec![])
            }
            OwnerMutation::Refill(r) => (Operation::Refill, r.encode_to_vec(), vec![], vec![]),
            OwnerMutation::Rotate {
                mode,
                candidate,
                update,
            } => (
                if *mode == RotationMode::CompromiseRevoke {
                    Operation::RotateCompromiseRevoke
                } else {
                    Operation::RotateGraceful
                },
                update.encode_to_vec(),
                candidate.op_key.to_seed().to_vec(),
                candidate.ik_kem_key.to_seed().to_vec(),
            ),
        };
        Self {
            operation_id: p.operation_id.to_vec(),
            base_cert_seq: p.base.cert_seq,
            base_manifest_seq: p.base.manifest_seq,
            base_max_batch_id: p.base.max_batch_id,
            effect_digest: p.effect_digest.to_vec(),
            operation: operation as i32,
            request,
            candidate_op_key_seed,
            candidate_ik_kem_seed,
        }
    }
}
#[cfg(feature = "prost")]
impl TryFrom<&crate::proto::PendingMutation> for PendingMutation {
    type Error = crate::Error;
    fn try_from(p: &crate::proto::PendingMutation) -> Result<Self> {
        use crate::proto::pending_mutation::Operation;
        let bad = ErrorKind::MalformedState;
        if p.request.len() > protocol::limits::PUBLISH_V3_MAX_BODY {
            return Err(bad.into());
        }
        let operation = match Operation::try_from(p.operation).map_err(|_| bad)? {
            Operation::PublishSpk
                if p.candidate_op_key_seed.is_empty() && p.candidate_ik_kem_seed.is_empty() =>
            {
                OwnerMutation::PublishSpk(Box::new(
                    PublishV3Request::decode(p.request.as_slice()).map_err(|_| bad)?,
                ))
            }
            Operation::Refill
                if p.candidate_op_key_seed.is_empty() && p.candidate_ik_kem_seed.is_empty() =>
            {
                OwnerMutation::Refill(Box::new(
                    RefillPrekeysV3Request::decode(p.request.as_slice()).map_err(|_| bad)?,
                ))
            }
            mode @ (Operation::RotateGraceful | Operation::RotateCompromiseRevoke) => {
                let update =
                    Box::new(PublishV3Request::decode(p.request.as_slice()).map_err(|_| bad)?);
                let cert = DelegationCert::try_from(update.cert.as_ref().ok_or(bad)?)?;
                let op_key = crate::OpSecretKey::from_seed_slice(&p.candidate_op_key_seed)
                    .map_err(|_| bad)?;
                let ik_kem_key = crate::IkKemSecretKey::from_seed_slice(&p.candidate_ik_kem_seed)
                    .map_err(|_| bad)?;
                OwnerMutation::Rotate {
                    mode: if mode == Operation::RotateCompromiseRevoke {
                        RotationMode::CompromiseRevoke
                    } else {
                        RotationMode::Graceful
                    },
                    candidate: Box::new(SignedCertRotation {
                        cert,
                        op_key,
                        ik_kem_key,
                    }),
                    update,
                }
            }
            _ => return Err(bad.into()),
        };
        let real = Self::new(operation)?;
        if real.operation_id.as_slice() != p.operation_id
            || real.effect_digest.as_slice() != p.effect_digest
            || real.base
                != (OwnerBase {
                    cert_seq: p.base_cert_seq,
                    manifest_seq: p.base_manifest_seq,
                    max_batch_id: p.base_max_batch_id,
                })
        {
            return Err(bad.into());
        }
        Ok(real)
    }
}
