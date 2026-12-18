//! Relay manifest reconciliation (`GetManifestV3`), expired-base recovery, canonical certificate
//! adoption, server state reconciliation, and single-shot `StaleCertSeq` recovery.

use bytes::Bytes;
use protocol::{
    MAX_SAFE_INTEGER,
    handshake_v3::{GetManifestV3Request, GetManifestV3Response, LocalHandshakeV3},
};
use subtle::ConstantTimeEq;
use x3dh::PrekeyId;

use crate::{
    Client, OwnerMutation,
    error::{ErrorKind, Result},
    owner,
};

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

impl<H> Client<H> {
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
        let norm_audience = owner::audience(audience)?;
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
                let matches_local_pending = self.pending_cert().is_some_and(|p| {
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

        if server_cert.cert_seq() < self.active_cert_seq().max(self.state.relay_cert_seq) {
            return Err(ErrorKind::CertEquivocation.into());
        }
        if manifest.manifest_seq < self.state.manifest_seq
            || manifest.generation < self.state.prekey_generation
        {
            return Err(ErrorKind::StaleVersion.into());
        }
        if let Some(ours) = self
            .pending_cert()
            .filter(|c| c.cert_seq() == server_cert.cert_seq())
            .or_else(|| {
                (server_cert.cert_seq() == self.active_cert_seq()).then_some(self.active_cert())
            })
        {
            if ours.cert_body_digest() != server_cert.cert_body_digest() {
                return Err(ErrorKind::CertEquivocation.into());
            }
            if self.active_cert_seq() == server_cert.cert_seq() {
                self.state.active_cert = server_cert.clone();
                if let Some(OwnerMutation::PublishSpk(request)) = self
                    .state
                    .pending_mutation
                    .as_mut()
                    .map(|p| &mut p.operation)
                {
                    request.cert = Some((&server_cert).into());
                }
            } else if let Some(OwnerMutation::Rotate {
                candidate, update, ..
            }) = self
                .state
                .pending_mutation
                .as_mut()
                .map(|p| &mut p.operation)
                && candidate.cert.cert_digest() != server_cert.cert_digest()
            {
                candidate.cert = server_cert.clone();
                update.cert = Some((&server_cert).into());
            }
            // A public manifest selects the active signer. Only an authenticated snapshot
            // or matching receipt may promote secrets or confirm notification generations.
            return Ok(ReconcileOutcome::ActiveMatchesServer {
                cert_seq: server_cert.cert_seq(),
                publish_landed: false,
                has_unlanded_pending_cert: self.has_pending_cert(),
            });
        }
        // Compute fallible `next_cert_seq` BEFORE mutating any local counters or manifest bindings.
        let next_cert_seq = self.next_cert_seq_for_server(server_cert.cert_seq())?;
        if self.state.prekeys.contains_spk_id(&relay_spk_id) {
            self.state
                .record_confirmed_manifest_digest(relay_digest, relay_spk_id);
        }
        self.state.relay_cert_seq = server_cert.cert_seq();
        self.state.manifest_seq = manifest.manifest_seq;
        self.state.prekey_generation = manifest.generation;
        self.state.max_batch_id = None;
        self.pending_post_rotation_refill = None;
        Ok(ReconcileOutcome::RotationRequired {
            server_cert_seq: server_cert.cert_seq(),
            next_cert_seq,
            needs_new_spk_generation: true,
        })
    }

    /// Discover an empty-install predecessor after the relay rejects the specified expired key.
    pub fn recover_expired_base(
        &mut self,
        public: &GetManifestV3Response,
        audience: &str,
        signed_cert_seq: u64,
    ) -> Result<ReconcileOutcome> {
        let result = self.reconcile_with_manifest_v3(public, audience)?;
        if matches!(result, ReconcileOutcome::RotationRequired { .. })
            || public.cert_seq != signed_cert_seq
            || !(self.expiry_requires_rotation(signed_cert_seq)
                || self
                    .pending_cert()
                    .is_some_and(|c| c.cert_seq() == signed_cert_seq))
        {
            return Ok(result);
        }
        let m = public.manifest.as_ref().ok_or(ErrorKind::InvalidResponse)?;
        if m.manifest_seq < self.state.manifest_seq || m.generation < self.state.prekey_generation {
            return Err(ErrorKind::StaleVersion.into());
        }
        // Compute fallible `next_cert_seq` BEFORE mutating any local counters.
        let next_cert_seq = self.next_cert_seq_for_server(public.cert_seq)?;
        self.state.relay_cert_seq = public.cert_seq;
        self.state.manifest_seq = m.manifest_seq;
        self.state.prekey_generation = m.generation;
        self.state.max_batch_id = None;
        self.pending_post_rotation_refill = None;
        Ok(ReconcileOutcome::RotationRequired {
            server_cert_seq: public.cert_seq,
            next_cert_seq,
            needs_new_spk_generation: true,
        })
    }
}

impl<H: LocalHandshakeV3> Client<H> {
    pub(super) async fn discover_owner(&self) -> Result<GetManifestV3Response> {
        Ok(self
            .handshake
            .get_manifest_v3(GetManifestV3Request {
                account_id: Bytes::copy_from_slice(self.account_id.as_bytes()),
                known_cert_seq: 0,
                requested_cert_seq: 0,
            })
            .await?)
    }

    /// Verify and adopt the relay's canonical encoding when a root signed the same body twice.
    pub(super) async fn reconcile_canonical_cert(
        &mut self,
        audience: &str,
        seq: u64,
        digest: &[u8],
    ) -> Result<()> {
        let local = self
            .pending_cert()
            .filter(|c| c.cert_seq() == seq)
            .or_else(|| (self.active_cert_seq() == seq).then_some(self.active_cert()));
        if local.is_some_and(|c| digest != c.cert_digest()) {
            let public = self.discover_owner().await?;
            self.reconcile_with_manifest_v3(&public, audience)?;
        }
        Ok(())
    }

    /// Read the current inventory with the active operational key. On a credential refusal,
    /// use the verified public manifest to discover the relay's canonical signer and predecessor.
    pub async fn reconcile_with_server(&mut self, audience: &str) -> Result<ReconcileOutcome> {
        let active = self.owner_state_request(audience)?;
        let signed_seq = active.cert_seq;
        let rejected = match self.handshake.get_own_state_v3(active.clone()).await {
            Ok(view) => {
                self.reconcile_canonical_cert(audience, view.cert_seq, &view.cert_digest)
                    .await?;
                return self.apply_owner_snapshot(&active, &view);
            }
            Err(e)
                if matches!(
                    e.kind(),
                    protocol::ErrorKind::StaleCertSeq | protocol::ErrorKind::CertExpired
                ) =>
            {
                e.kind()
            }
            Err(e) => return Err(e.into()),
        };
        let public = self.discover_owner().await?;
        let outcome = if rejected == protocol::ErrorKind::CertExpired {
            self.recover_expired_base(&public, audience, signed_seq)?
        } else {
            self.reconcile_with_manifest_v3(&public, audience)?
        };
        if matches!(outcome, ReconcileOutcome::RotationRequired { .. }) {
            return Ok(outcome);
        }
        let request = self.owner_request_after_discovery(audience, &public)?;
        match self.handshake.get_own_state_v3(request.clone()).await {
            Ok(view) => self.apply_owner_snapshot(&request, &view),
            Err(e) if e.kind() == protocol::ErrorKind::CertExpired => {
                self.recover_expired_base(&public, audience, public.cert_seq)
            }
            Err(e) => Err(e.into()),
        }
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
        if self.pending_mutation().is_some() {
            match self.reconcile_with_server(audience).await? {
                ReconcileOutcome::PendingCertPromoted { cert_seq } if cert_seq > sent_cert_seq => {
                    return Ok(true);
                }
                _ => {}
            }
        }
        Ok(false)
    }
}
