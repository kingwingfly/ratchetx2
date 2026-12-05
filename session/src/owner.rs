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
    pub(crate) fn validate(&self, state: &ClientState) -> Result<()> {
        let bad = ErrorKind::MalformedState;
        let account = state.root_pk.account_id();
        let (id, base, digest, owner, seq) = match &self.operation {
            OwnerMutation::Refill(r) => (
                r.operation_id.as_ref(),
                r.expected_base,
                r.effect_digest()?,
                &r.account_id,
                r.cert_seq,
            ),
            OwnerMutation::PublishSpk(r) | OwnerMutation::Rotate { update: r, .. } => {
                let candidate = self.candidate();
                let cert = candidate.map_or(&state.active_cert, |c| &c.cert);
                if let Some(c) = candidate {
                    if c.cert.op_pk_bytes() != c.op_key.public_key().as_bytes()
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
    pub(crate) fn stage_mutation(&mut self, operation: OwnerMutation) -> Result<()> {
        if self.pending_mutation().is_some()
            && !(self.recovery_base_available()
                && matches!(operation, OwnerMutation::Rotate { .. }))
        {
            return Err(ErrorKind::StaleVersion.into());
        }
        self.state.pending_mutation = Some(PendingMutation::new(operation)?);
        Ok(())
    }
    /// Create a fresh authorization for the same operation ID, base and effect.
    pub fn pending_request(&self) -> Result<Option<OwnerRequest>> {
        let Some(p) = self.pending_mutation() else {
            return Ok(None);
        };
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
    /// Apply a matching receipt once. Late ACKs for other operations have no effect.
    pub fn apply_mutation_receipt(&mut self, r: &MutationReceipt) -> Result<bool> {
        let Some(p) = self.pending_mutation() else {
            return Ok(false);
        };
        if r.operation_id.as_ref() != p.operation_id {
            return Ok(false);
        }
        let invalid = ErrorKind::InvalidResponse;
        if r.effect_digest.as_ref() != p.effect_digest
            || r.cert_digest.len() != 64
            || r.manifest_digest.len() != 64
            || r.notify_key_gen == 0
            || r.notify_key_gen > MAX_SAFE_INTEGER
            || r.max_batch_id > MAX_SAFE_INTEGER
            || r.max_batch_id < p.base.max_batch_id.unwrap_or(0)
            || r.revoked_before_seq > r.cert_seq
        {
            return Err(invalid.into());
        }
        let manifest_digest = protocol::fixed(&r.manifest_digest)?;
        let mut published = None;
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
                    || r.cert_digest.as_ref() != self.active_cert().cert_digest()
                    || descriptor.batch_id != batch.batch_id
                    || descriptor.generation != batch.generation
                    || descriptor.leaf_count as usize != batch.leaves.len()
                    || descriptor.merkle_root != batch.merkle_root
                {
                    return Err(invalid.into());
                }
            }
        }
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
            operation: OwnerMutation::Rotate { candidate, .. },
            ..
        }) = self.state.pending_mutation.take()
        {
            let (key, cert) = candidate.into_parts();
            self.state.active_op_key = key;
            self.state.active_cert = cert;
        }
        if let Some((generation, spk, key)) = published {
            self.state
                .record_confirmed_manifest_digest(manifest_digest, spk);
            self.state.prekey_generation = generation;
            self.state.notify_key = key;
        }
        self.state.notify_key_gen = r.notify_key_gen;
        self.state.manifest_seq = r.manifest_seq;
        self.state.relay_cert_seq = r.cert_seq;
        self.state.max_batch_id = Some(r.max_batch_id);
        Ok(true)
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
        if view.cert_seq < old_seq
            || view.manifest_seq < self.state.manifest_seq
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
            || view.notify_key_commitment.len() != 64
            || view.notify_key_gen == 0
            || view.notify_key_gen > MAX_SAFE_INTEGER
            || view.batches.len() > 16
            || view.revoked_before_seq > view.cert_seq
            || view.generation == 0
            || view.manifest_seq == 0
        {
            return Err(ErrorKind::InvalidResponse.into());
        }
        let digest = protocol::fixed(&view.manifest_digest)?;
        let spk = protocol::fixed(&view.spk_id)?;
        let landed = if let Some(r) = &view.receipt {
            self.apply_mutation_receipt(r)?
        } else {
            false
        };
        if self.active_cert_seq() != view.cert_seq {
            return Err(ErrorKind::InvalidResponse.into());
        }
        self.state
            .prekeys
            .advance_batch_id_floor(view.max_batch_id)?;
        let floor = view.base();
        let displaced =
            if view.receipt.is_none() && self.pending_mutation().is_some_and(|p| p.base != floor) {
                self.state.pending_mutation.take()
            } else {
                None
            };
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
                && self.state.prekeys.pop_unconfirmed_latest_if_not(&spk)
            {
                self.state.rollback_manifest_digest(m.digest()?, &[]);
            }
            if let OwnerMutation::Refill(r) = &p.operation
                && let Some(batch) = &r.batch
                && !view
                    .batches
                    .iter()
                    .filter_map(|b| b.descriptor.as_ref())
                    .any(|d| {
                        d.generation == batch.generation
                            && d.batch_id == batch.batch_id
                            && d.merkle_root == batch.merkle_root
                    })
            {
                self.state
                    .prekeys
                    .retract_opk_batch(batch.generation, batch.batch_id);
            }
        }
        let covered = self.state.prekeys.current_generation() == Some(view.generation)
            && self.current_spk_id() == Some(spk)
            && view.batches.iter().all(|b| {
                b.descriptor.as_ref().is_some_and(|d| {
                    self.state
                        .prekeys
                        .current_batch_inventory()
                        .any(|(local, mask)| {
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
        if let Some(previous) = displaced
            && let OwnerMutation::Rotate {
                candidate, mode, ..
            } = &previous.operation
        {
            let revoke = *mode == RotationMode::CompromiseRevoke;
            let signed = SignedCertRotation {
                cert: candidate.cert.clone(),
                op_key: pq_identity::OpSecretKey::from_seed(&candidate.op_key.to_seed()),
            };
            let restaged = if covered {
                self.stage_pending_cert(relay_audience, signed, revoke)
            } else {
                self.stage_pending_cert_with_new_generation(relay_audience, signed, 0, revoke)
            };
            if let Err(error) = restaged {
                self.state.pending_mutation = Some(previous);
                if error.kind() == ErrorKind::CertExpired {
                    self.state.max_batch_id = None;
                    return Ok(crate::ReconcileOutcome::RotationRequired {
                        server_cert_seq: view.cert_seq,
                        next_cert_seq: self.next_cert_seq_for_server(view.cert_seq)?,
                        needs_new_spk_generation: true,
                    });
                }
                return Err(error);
            }
        }
        if self.state.pending_mutation.is_none() {
            if !covered {
                self.prepare_publish_v3(relay_audience, 0)?;
            } else if !matches_key {
                self.stage_notify_repair(relay_audience)?;
            } else if recovery_install && landed && view.batches.is_empty() {
                self.prepare_refill_v3(relay_audience, refill_size)?;
            }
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

#[cfg(feature = "prost")]
impl From<&PendingMutation> for crate::proto::PendingMutation {
    fn from(p: &PendingMutation) -> Self {
        use crate::proto::pending_mutation::Operation;
        let (operation, request, candidate_op_key_seed) = match &p.operation {
            OwnerMutation::PublishSpk(r) => (Operation::PublishSpk, r.encode_to_vec(), vec![]),
            OwnerMutation::Refill(r) => (Operation::Refill, r.encode_to_vec(), vec![]),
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
            Operation::PublishSpk if p.candidate_op_key_seed.is_empty() => {
                OwnerMutation::PublishSpk(Box::new(
                    PublishV3Request::decode(p.request.as_slice()).map_err(|_| bad)?,
                ))
            }
            Operation::Refill if p.candidate_op_key_seed.is_empty() => OwnerMutation::Refill(
                Box::new(RefillPrekeysV3Request::decode(p.request.as_slice()).map_err(|_| bad)?),
            ),
            mode @ (Operation::RotateGraceful | Operation::RotateCompromiseRevoke) => {
                let update =
                    Box::new(PublishV3Request::decode(p.request.as_slice()).map_err(|_| bad)?);
                let cert = DelegationCert::try_from(update.cert.as_ref().ok_or(bad)?)?;
                let op_key = crate::OpSecretKey::from_seed_slice(&p.candidate_op_key_seed)
                    .map_err(|_| bad)?;
                OwnerMutation::Rotate {
                    mode: if mode == Operation::RotateCompromiseRevoke {
                        RotationMode::CompromiseRevoke
                    } else {
                        RotationMode::Graceful
                    },
                    candidate: Box::new(SignedCertRotation { cert, op_key }),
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
