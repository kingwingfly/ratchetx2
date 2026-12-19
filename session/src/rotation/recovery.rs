//! High-level durable mutation resumption, root-key certificate rotation orchestration
//! (`rotate_cert_with_root` / `rotate_cert_with_root_separated`), and prekey publish/refill
//! wrappers (`publish_v3`, `refill_prekeys_v3`).

use pq_identity::{MAX_OPK_BATCH_SIZE, RootSecretKey};
use protocol::{
    MAX_CLOCK_SKEW,
    handshake_v3::{LocalHandshakeV3, PublishV3Response, RefillPrekeysV3Response, SpkUpdate},
};

use super::ReconcileOutcome;
use crate::{
    Client, OwnerMutation, OwnerRequest, RotationMode,
    error::{ErrorKind, Result},
};

/// Separated result of [`Client::rotate_cert_with_root_separated`], distinguishing a committed
/// certificate rotation from its optional post-rotation OPK refill so callers can retry only the
/// refill without minting another certificate.
#[derive(Debug)]
pub struct CompletedCertRotation {
    /// Authoritative `PublishV3Response` receipt confirming the certificate rotation.
    pub receipt: PublishV3Response,
    /// Follow-up OPK refill outcome when an empty recovery install rotated without initial OPKs
    /// (`None` when existing OPK inventory was re-signed or already non-empty).
    pub refill: Option<Result<RefillPrekeysV3Response>>,
}

impl<H> Client<H> {
    /// Recover an uncommitted expired genesis publish AFTER the relay authoritatively confirmed
    /// (`NotFound`) that the account has never published yet.
    ///
    /// - For an ordinary expired genesis [`OwnerMutation::PublishSpk`], discards the unlanded
    ///   publish and rolls back its local SPK and manifest digest so a fresh publish can be
    ///   staged. Returns `Ok(true)`.
    /// - For an expired genesis [`OwnerMutation::Rotate`], NEVER discards the staged candidate or
    ///   compromise-revocation intent: if the candidate certificate is still fresh, atomically
    ///   rebuilds its 30-day manifest and fresh SPK generation preserving `mode`, `candidate`, and
    ///   initial OPK count (returning `Ok(true)`); if the candidate certificate itself has
    ///   expired, retains the pending mutation intact and returns
    ///   [`ErrorKind::CertRenewalRequired`].
    /// - Returns `Ok(false)` when the account is not at genesis (`relay_cert_seq != 0 ||
    ///   manifest_seq != 0`) or no expired genesis publish is staged.
    pub fn recover_unlanded_genesis_publish(&mut self, audience: &str) -> Result<bool> {
        if self.state.relay_cert_seq != 0
            || self.state.manifest_seq != 0
            || !self.has_expired_pending_publish()
        {
            return Ok(false);
        }
        let is_genesis_base = self
            .state
            .pending_mutation
            .as_ref()
            .is_some_and(|p| p.base.cert_seq == 0 && p.base.manifest_seq == 0);
        if !is_genesis_base {
            return Ok(false);
        }
        match self.state.pending_mutation.as_ref().map(|p| &p.operation) {
            Some(OwnerMutation::PublishSpk(_)) => {
                let pending = self.state.pending_mutation.take().expect("checked above");
                if let OwnerMutation::PublishSpk(req) = pending.operation
                    && let Some(m) = &req.manifest
                {
                    if let Ok(spk_id) = protocol::fixed::<64>(&m.spk_id) {
                        let _ = self.state.prekeys.rollback_generation(&spk_id, None);
                    }
                    if let Ok(digest) = m.digest() {
                        self.state.rollback_manifest_digest(digest, &[]);
                    }
                }
                Ok(true)
            }
            Some(OwnerMutation::Rotate {
                candidate, update, ..
            }) => {
                let now = self.trusted_timestamp()?;
                if candidate
                    .cert
                    .check_freshness_live(now, MAX_CLOCK_SKEW)
                    .is_err()
                {
                    return Err(ErrorKind::CertRenewalRequired.into());
                }
                let opk_count = match &update.spk_update {
                    Some(SpkUpdate::Install(install)) => install
                        .initial_opk_batch
                        .as_ref()
                        .map_or(0, |b| b.leaves.len()),
                    _ => 0,
                };
                let old_spk_id = update
                    .manifest
                    .as_ref()
                    .and_then(|m| protocol::fixed::<64>(&m.spk_id).ok());
                let old_digest = update.manifest.as_ref().and_then(|m| m.digest().ok());

                let prev_bindings = self.state.manifest_bindings.clone();
                let pending = self.state.pending_mutation.take().expect("checked above");
                let popped = old_spk_id
                    .filter(|id| self.state.prekeys.current_spk_id() == Some(*id))
                    .and_then(|id| {
                        let mut non_matching = id;
                        non_matching[0] ^= 0xff;
                        self.state
                            .prekeys
                            .pop_unconfirmed_latest_if_not_with_rollback(&non_matching)
                    });
                if let Some(d) = old_digest {
                    self.state.rollback_manifest_digest(d, &[]);
                }

                let OwnerMutation::Rotate {
                    mode,
                    candidate,
                    update: old_update,
                } = pending.operation
                else {
                    unreachable!();
                };
                let compromise_revoke = matches!(mode, RotationMode::CompromiseRevoke);
                let rebuilt = self.build_pending_cert_install(
                    audience,
                    &candidate,
                    opk_count,
                    compromise_revoke,
                );
                let built = match rebuilt {
                    Ok(built) => built,
                    Err(err) => {
                        if let Some(evicted) = popped {
                            self.state.prekeys.restore_unconfirmed_latest(evicted);
                        }
                        self.state.manifest_bindings = prev_bindings;
                        self.state.pending_mutation = Some(crate::PendingMutation {
                            operation_id: pending.operation_id,
                            base: pending.base,
                            effect_digest: pending.effect_digest,
                            operation: OwnerMutation::Rotate {
                                mode,
                                candidate,
                                update: old_update,
                            },
                        });
                        return Err(err);
                    }
                };
                let prepared_meta =
                    (|| -> Result<([u8; 16], protocol::handshake_v3::OwnerBase, [u8; 64])> {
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
                    Err(err) => {
                        self.state
                            .prekeys
                            .rollback_generation(&built.spk_id, built.evicted);
                        if let Some(evicted) = popped {
                            self.state.prekeys.restore_unconfirmed_latest(evicted);
                        }
                        self.state.manifest_bindings = prev_bindings;
                        self.state.pending_mutation = Some(crate::PendingMutation {
                            operation_id: pending.operation_id,
                            base: pending.base,
                            effect_digest: pending.effect_digest,
                            operation: OwnerMutation::Rotate {
                                mode,
                                candidate,
                                update: old_update,
                            },
                        });
                        return Err(err);
                    }
                };
                self.state.pending_mutation = Some(crate::PendingMutation {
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
                Ok(true)
            }
            _ => Ok(false),
        }
    }
}

impl<H: LocalHandshakeV3> Client<H> {
    /// Transmit the durably staged operation, using a fresh timestamp for the original effect.
    pub async fn resume_mutation(&mut self) -> Result<Option<PublishV3Response>> {
        let Some(request) = self.pending_request()? else {
            return Ok(None);
        };
        let expected_op_id = self
            .pending_mutation()
            .ok_or(ErrorKind::MalformedState)?
            .operation_id;
        let (audience, receipt) = match request {
            OwnerRequest::Publish(r) => (r.audience.clone(), self.transmit_publish_v3(&r).await?),
            OwnerRequest::Refill(r) => (r.audience.clone(), self.transmit_refill_v3(&r).await?),
        };
        if receipt.operation_id.as_ref() != expected_op_id {
            return Err(ErrorKind::InvalidResponse.into());
        }
        self.reconcile_canonical_cert(&audience, receipt.cert_seq, &receipt.cert_digest)
            .await?;
        if !self.apply_mutation_receipt(&receipt)? {
            return Err(ErrorKind::InvalidResponse.into());
        }
        Ok(Some(receipt))
    }

    /// Discover relay state and rotate using an active inventory or an empty recovery install,
    /// returning the committed certificate receipt and any follow-up OPK refill outcome separately.
    ///
    /// Same-client retry-idempotent: if a previous empty-install rotation already committed on
    /// this [`Client`] instance and only its follow-up refill failed, calling this method again
    /// resumes the refill without minting another certificate (unless the active certificate
    /// became stale/expired on the relay, in which case normal rotation recovery proceeds).
    /// Because this retry marker lives in memory on `Client` rather than in persisted
    /// [`crate::ClientState`], callers resuming after a process restart should inspect
    /// [`Client::active_cert_seq`] and [`Client::pending_mutation`] and resume refills via
    /// [`Client::resume_mutation`] or [`Client::refill_prekeys_v3`] instead of unconditionally
    /// re-invoking rotation.
    pub async fn rotate_cert_with_root_separated(
        &mut self,
        audience: &str,
        root_sk: &RootSecretKey,
        compromise_revoke: bool,
    ) -> Result<CompletedCertRotation> {
        // If an earlier empty-install rotation already committed on this Client and only its
        // follow-up OPK refill failed, resume the refill instead of minting a fresh certificate.
        // If the committed credential has since been superseded or expired, clear the stale
        // marker and proceed with normal rotation recovery.
        if let Some((saved_receipt, saved_revoke)) = self.pending_post_rotation_refill.clone() {
            let still_same_cert = saved_receipt.cert_seq == self.active_cert_seq()
                && self.state.relay_cert_seq <= saved_receipt.cert_seq;
            if !still_same_cert {
                self.pending_post_rotation_refill = None;
            } else {
                // Propagate temporary clock errors (invalid clock or backward jump making the
                // freshly-committed certificate appear premature) while retaining the retry
                // marker; clear it only once a valid clock confirms expiration (`Round 8c #4`).
                let now = self.trusted_timestamp()?;
                match self.active_cert().check_freshness_live(now, MAX_CLOCK_SKEW) {
                    Err(pq_identity::Error::CertNotYetValid) => {
                        return Err(ErrorKind::ClockSkew.into());
                    }
                    Err(_) => {
                        self.pending_post_rotation_refill = None;
                    }
                    Ok(()) if !compromise_revoke || saved_revoke => {
                        let refill = self.refill_prekeys_v3(audience, MAX_OPK_BATCH_SIZE).await;
                        match &refill {
                            Ok(_) => {
                                self.pending_post_rotation_refill = None;
                                return Ok(CompletedCertRotation {
                                    receipt: saved_receipt,
                                    refill: Some(refill),
                                });
                            }
                            Err(err)
                                if matches!(
                                    err.kind(),
                                    ErrorKind::CertExpired
                                        | ErrorKind::CertRenewalRequired
                                        | ErrorKind::StaleCertSeq
                                        | ErrorKind::CertRevoked
                                ) =>
                            {
                                self.pending_post_rotation_refill = None;
                            }
                            Err(_) => {
                                return Ok(CompletedCertRotation {
                                    receipt: saved_receipt,
                                    refill: Some(refill),
                                });
                            }
                        }
                    }
                    Ok(()) => {}
                }
            }
        }

        let compromise_revoke = compromise_revoke || self.pending_compromise();
        let prior_rotation = self.pending_cert().map(|c| c.cert_seq());
        if prior_rotation.is_some() {
            let fulfills_intent = !compromise_revoke || self.pending_compromise();
            let empty_install = self.pending_mutation().and_then(|p| p.publish()).is_some_and(|r|
                matches!(&r.spk_update, Some(SpkUpdate::Install(i)) if i.initial_opk_batch.is_none()));

            if !self.has_expired_pending_publish() {
                match self.resume_mutation().await {
                    Ok(Some(r)) if fulfills_intent => {
                        let refill = if empty_install {
                            self.pending_post_rotation_refill =
                                Some((r.clone(), compromise_revoke));
                            let res = self.refill_prekeys_v3(audience, MAX_OPK_BATCH_SIZE).await;
                            if res.is_ok() {
                                self.pending_post_rotation_refill = None;
                            }
                            Some(res)
                        } else {
                            None
                        };
                        return Ok(CompletedCertRotation { receipt: r, refill });
                    }
                    Ok(_) => {}
                    Err(e)
                        if matches!(
                            e.kind(),
                            ErrorKind::StaleVersion
                                | ErrorKind::CertExpired
                                | ErrorKind::StaleCertSeq
                                | ErrorKind::CertEquivocation
                        ) || (e.kind() == ErrorKind::Protocol
                            && self.has_expired_pending_publish()) => {}
                    Err(e) => return Err(e),
                }
            }
        }
        let public = self.discover_owner().await?;
        let result = self.reconcile_with_manifest_v3(&public, audience)?;
        let mut empty = matches!(result, ReconcileOutcome::RotationRequired { .. });
        if !empty {
            let request = self.owner_request_after_discovery(audience, &public)?;
            match self.handshake.get_own_state_v3(request.clone()).await {
                Ok(view) => {
                    let outcome = self.apply_owner_snapshot(&request, &view)?;
                    empty = matches!(outcome, ReconcileOutcome::RotationRequired { .. });
                    if !empty {
                        if let Some(rotation_receipt) = view.receipt.filter(|r| {
                            Some(r.cert_seq) == prior_rotation
                                && (!compromise_revoke || r.revoked_before_seq >= r.cert_seq)
                        }) {
                            let needs_refill = self
                                .pending_mutation()
                                .is_some_and(|p| matches!(p.operation, OwnerMutation::Refill(_)))
                                || (rotation_receipt.remaining_opks == 0
                                    && view.batches.is_empty());
                            let refill = if needs_refill {
                                self.pending_post_rotation_refill =
                                    Some((rotation_receipt.clone(), compromise_revoke));
                                let res =
                                    self.refill_prekeys_v3(audience, MAX_OPK_BATCH_SIZE).await;
                                if res.is_ok() {
                                    self.pending_post_rotation_refill = None;
                                }
                                Some(res)
                            } else {
                                let _ = self.resume_mutation().await?;
                                None
                            };
                            return Ok(CompletedCertRotation {
                                receipt: rotation_receipt,
                                refill,
                            });
                        }
                        let resumed_empty_install = self
                            .pending_mutation()
                            .and_then(|p| p.publish())
                            .is_some_and(|r| {
                                matches!(
                                    &r.spk_update,
                                    Some(SpkUpdate::Install(i)) if i.initial_opk_batch.is_none()
                                )
                            });
                        let resumed = self.resume_mutation().await?;
                        let refilled = resumed.as_ref().is_some_and(|r| r.batch.is_some());
                        if let Some(r) = resumed
                            && Some(r.cert_seq) == prior_rotation
                            && (!compromise_revoke || r.revoked_before_seq >= r.cert_seq)
                        {
                            let refill = if r.remaining_opks == 0
                                && !refilled
                                && (resumed_empty_install || view.batches.is_empty())
                            {
                                self.pending_post_rotation_refill =
                                    Some((r.clone(), compromise_revoke));
                                let res =
                                    self.refill_prekeys_v3(audience, MAX_OPK_BATCH_SIZE).await;
                                if res.is_ok() {
                                    self.pending_post_rotation_refill = None;
                                }
                                Some(res)
                            } else {
                                None
                            };
                            return Ok(CompletedCertRotation { receipt: r, refill });
                        }
                    }
                }
                Err(e) if e.kind() == protocol::ErrorKind::CertExpired => {
                    self.recover_expired_base(&public, audience, request.cert_seq)?;
                    empty = true;
                }
                Err(e) => return Err(e.into()),
            }
        }
        let signed = self
            .prepare_cert_rotation(Some(public.cert_seq))?
            .sign_with_root(root_sk)?;
        let staged = if empty {
            self.stage_pending_cert_with_new_generation(audience, signed, 0, compromise_revoke)?
        } else {
            self.stage_pending_cert(audience, signed, compromise_revoke)?
        };
        let receipt = self.transmit_publish_v3(&staged.request).await?;
        self.commit_pending_cert(staged, &receipt)?;
        let refill = if empty {
            self.pending_post_rotation_refill = Some((receipt.clone(), compromise_revoke));
            let res = self.refill_prekeys_v3(audience, MAX_OPK_BATCH_SIZE).await;
            if res.is_ok() {
                self.pending_post_rotation_refill = None;
            }
            Some(res)
        } else {
            None
        };
        Ok(CompletedCertRotation { receipt, refill })
    }

    /// Discover relay state and rotate using an active inventory or an empty recovery install.
    ///
    /// Same-client retry-idempotent: if an empty-install rotation commits on the relay and its
    /// follow-up OPK refill fails, retrying `rotate_cert_with_root` on the same [`Client`]
    /// resumes only the refill and returns the original rotation receipt without minting another
    /// certificate. Call [`Self::rotate_cert_with_root_separated`] to inspect the committed
    /// rotation receipt and refill outcome independently. Across process restarts where
    /// [`crate::ClientState`] is restored into a new `Client`, inspect [`Client::active_cert_seq`]
    /// and [`Client::pending_mutation`] and resume refills via [`Client::resume_mutation`] or
    /// [`Client::refill_prekeys_v3`] rather than unconditionally rotating again.
    pub async fn rotate_cert_with_root(
        &mut self,
        audience: &str,
        root_sk: &RootSecretKey,
        compromise_revoke: bool,
    ) -> Result<PublishV3Response> {
        let completed = self
            .rotate_cert_with_root_separated(audience, root_sk, compromise_revoke)
            .await?;
        if let Some(refill) = completed.refill {
            refill?;
        }
        Ok(completed.receipt)
    }

    /// Publish a new generation and retain the journal through ambiguous outcomes.
    pub async fn publish_v3(
        &mut self,
        audience: &str,
        opk_count: usize,
    ) -> Result<PublishV3Response> {
        self.mutate_prekeys(audience, PrekeyChange::Install(opk_count))
            .await
    }

    /// Refill from the last authoritative watermark, reconciling a competing write once.
    pub async fn refill_prekeys_v3(
        &mut self,
        audience: &str,
        opk_count: usize,
    ) -> Result<RefillPrekeysV3Response> {
        self.mutate_prekeys(audience, PrekeyChange::Refill(opk_count))
            .await
    }

    async fn reconcile_for_prekey_mutation(&mut self, audience: &str) -> Result<()> {
        match self.reconcile_with_server(audience).await {
            Ok(ReconcileOutcome::RotationRequired { .. }) => {
                Err(ErrorKind::CertRenewalRequired.into())
            }
            Ok(_) => Ok(()),
            Err(e)
                if e.kind() == ErrorKind::NotFound
                    && self.state.relay_cert_seq == 0
                    && self.state.manifest_seq == 0
                    && self.has_expired_pending_publish() =>
            {
                let _ = self.recover_unlanded_genesis_publish(audience)?;
                Ok(())
            }
            Err(e) => Err(e),
        }
    }

    async fn mutate_prekeys(
        &mut self,
        audience: &str,
        change: PrekeyChange,
    ) -> Result<PublishV3Response> {
        if self.has_expired_pending_publish() {
            self.reconcile_for_prekey_mutation(audience).await?;
        }
        match self.mutate_prekeys_once(audience, change).await {
            Err(e)
                if e.kind() == ErrorKind::StaleVersion
                    || (e.kind() == ErrorKind::Protocol && self.has_expired_pending_publish()) =>
            {
                self.reconcile_for_prekey_mutation(audience).await?;
                self.mutate_prekeys_once(audience, change).await
            }
            result => result,
        }
    }

    async fn mutate_prekeys_once(
        &mut self,
        audience: &str,
        change: PrekeyChange,
    ) -> Result<PublishV3Response> {
        if let Some(p) = self.pending_mutation() {
            let fulfills = change.matches(&p.operation);
            if let Some(r) = self.resume_mutation().await?
                && fulfills
            {
                return Ok(r);
            }
        }
        match change {
            PrekeyChange::Install(n) => {
                let prepared = self.prepare_publish_v3(audience, n)?;
                let r = self.transmit_publish_v3(&prepared.request).await?;
                self.reconcile_canonical_cert(audience, r.cert_seq, &r.cert_digest)
                    .await?;
                self.commit_publish_v3(prepared, &r)?;
                Ok(r)
            }
            PrekeyChange::Refill(n) => {
                let prepared = self.prepare_refill_v3(audience, n)?;
                let r = self.transmit_refill_v3(&prepared.request).await?;
                self.reconcile_canonical_cert(audience, r.cert_seq, &r.cert_digest)
                    .await?;
                self.commit_refill_v3(prepared, &r)?;
                Ok(r)
            }
        }
    }
}

#[derive(Clone, Copy)]
enum PrekeyChange {
    Install(usize),
    Refill(usize),
}

impl PrekeyChange {
    fn matches(self, operation: &OwnerMutation) -> bool {
        match (self, operation) {
            (Self::Install(n), OwnerMutation::PublishSpk(r)) => matches!(&r.spk_update,
                Some(SpkUpdate::Install(i)) if i.initial_opk_batch.as_ref().map_or(0, |b| b.leaves.len()) == n),
            (Self::Refill(n), OwnerMutation::Refill(r)) => {
                r.batch.as_ref().is_some_and(|b| b.leaves.len() == n)
            }
            _ => false,
        }
    }
}
