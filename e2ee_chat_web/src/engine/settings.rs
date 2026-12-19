//! Operational signing key rotation, compromise revocation, manifest reconciliation, and alert dismissal.

use super::{
    Engine, MANUAL_CERT_ROTATION_COOLDOWN_MS, ONE_TIME_PREKEYS, ProtocolRpcScope, VaultStore,
    origin, same_server,
};
use crate::state::Phase;
use crate::theme::{ThemePreference, apply_preference, write_stored_preference};
use crate::transport::Fetch;
use crate::util::{describe, monotonic_now_ms};
use crate::vault::{SECURITY_ALERT_NONE, ThemeState};
use bytes::Bytes;
use leptos::prelude::*;
use pq_identity::AccountId;
use session::protocol::handshake_v3::{GetManifestV3Request, LocalHandshakeV3};
use session::{ErrorKind, ReconcileOutcome};
use std::future::Future;
use std::rc::Rc;

/// Explicit trigger for [`Engine::rotate_operational_key_for_reason`] so reactive recovery
/// (`ServerAhead` after `StaleCertSeq` + `RotationRequired`, or `ServerCertExpired` after
/// `CertExpired`) never silently coalesces away when the local certificate is `< 50 days` old.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum CertRotationReason {
    /// Background day-50 renewal or `< 31 days` runway forced renewal.
    ScheduledRenewal,
    /// User clicked "Rotate key" in Settings (rate-limited, never coalesces).
    Manual,
    /// User clicked "Revoke compromised key" in Settings (`compromise_revoke = true`,
    /// forces new SPK generation, rate-limited, never coalesces).
    CompromiseRevoke,
    /// `GetManifestV3` proved the relay's active `cert_seq` is ahead of ours (`RotationRequired`).
    /// Coalesces ONLY once `active_cert_seq() > server_cert_seq && !has_pending_cert()`.
    ServerAhead {
        server_cert_seq: u64,
        force_new_generation: bool,
    },
    /// Relay rejected a signed RPC with `CertExpired` while our active cert was `expired_cert_seq`.
    /// Coalesces ONLY once `active_cert_seq() > expired_cert_seq && !has_pending_cert()`.
    ServerCertExpired { expired_cert_seq: u64 },
}

/// Recovery step determined by inspecting a `StaleCertSeq` / `CertExpired` error without
/// acquiring `cert_rotation_lock` or `publish_lock`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum CertRecoveryNeed {
    /// `GetManifestV3` reconciliation updated local state (or promoted `pending_cert`), so the
    /// caller can immediately re-sign and retry under its existing lock.
    ResignReady,
    /// An off-thread `slh_signer` rotation is required; the caller MUST drop any R2/R3/R4 lock
    /// (`publish_lock`, `inbox_lock`, `grant_sync_lock`, `mailbox_lock`) BEFORE calling
    /// [`Engine::rotate_operational_key_for_reason`].
    RotateThenRetry(CertRotationReason),
}

/// Outcome of reconciling a `GetManifestV3 -> NotFound` response against any local owner journal.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum AbsentManifestOutcome {
    /// An expired unlanded genesis publish was cleanly cleared locally.
    Cleared { cert_seq: u64 },
    /// A live local owner journal entry was resumed and accepted by the relay.
    Resumed { cert_seq: u64, cert_promoted: bool },
    /// No local owner journal entry was pending.
    NoPending,
}

#[cfg(all(test, not(target_arch = "wasm32")))]
pub(super) mod test_theme_mirror {
    use crate::theme::ThemePreference;
    use std::cell::RefCell;

    thread_local! {
        static MIRROR: RefCell<Option<ThemePreference>> = const { RefCell::new(None) };
        static WRITES: RefCell<Vec<ThemePreference>> = const { RefCell::new(Vec::new()) };
    }

    pub(in crate::engine) fn reset(initial: Option<ThemePreference>) {
        MIRROR.with(|cell| *cell.borrow_mut() = initial);
        WRITES.with(|cell| cell.borrow_mut().clear());
    }

    pub(in crate::engine) fn record(pref: ThemePreference) {
        MIRROR.with(|cell| *cell.borrow_mut() = Some(pref));
        WRITES.with(|cell| cell.borrow_mut().push(pref));
    }

    pub(in crate::engine) fn current() -> Option<ThemePreference> {
        MIRROR.with(|cell| *cell.borrow())
    }

    pub(in crate::engine) fn writes() -> Vec<ThemePreference> {
        WRITES.with(|cell| cell.borrow().clone())
    }
}

fn mirror_theme_preference(pref: ThemePreference) {
    write_stored_preference(pref);
    #[cfg(all(test, not(target_arch = "wasm32")))]
    test_theme_mirror::record(pref);
}

impl<V: VaultStore> super::Inner<V> {
    pub(super) fn has_pending_operation(&self, id: &[u8]) -> bool {
        self.client
            .pending_mutation()
            .is_some_and(|pending| pending.operation_id.as_slice() == id)
    }
}

impl<V: VaultStore> Engine<V> {
    /// Rotate or compromise-revoke this account's `ML-DSA-87` operational signing key using the
    /// off-thread `slh_signer` Web Worker and the two-phase `{active, pending}` protocol (§3.3).
    ///
    /// - Serialized behind single-flight `cert_rotation_lock` (coalescing silent day-50 renewal,
    ///   `< 31 days` runway forced renewal, and manual Settings clicks).
    /// - Strictly preserves the Lock DAG (`cert_rotation_lock -> publish_lock (R2) -> Engine::inner (R5)`)
    ///   and NEVER holds `Engine::inner` across any `slh_signer` call or network RPC.
    /// - Persists `{active, pending}` + re-signed SPK/OPK batch roots durably to Vault v4 BEFORE
    ///   transmitting `PublishV3(compromise_revoke)`.
    /// - Checks `is_live(vgen)` across every `slh_signer`, lock, and network await.
    pub async fn rotate_operational_key(
        &self,
        compromise_revoke: bool,
        manual: bool,
    ) -> Result<(), String> {
        let reason = if compromise_revoke {
            CertRotationReason::CompromiseRevoke
        } else if manual {
            CertRotationReason::Manual
        } else {
            CertRotationReason::ScheduledRenewal
        };
        self.rotate_operational_key_for_reason(reason).await
    }

    /// Execute operational signing key rotation for an explicit [`CertRotationReason`].
    ///
    /// **Lock-DAG precondition**: callers MUST NOT hold `publish_lock (R2)`, `inbox_lock (R3)`,
    /// `grant_sync_lock (R4)`, `mailbox_lock (R4)`, or `Engine::inner (R5)`.
    pub(super) async fn rotate_operational_key_for_reason(
        &self,
        reason: CertRotationReason,
    ) -> Result<(), String> {
        let manual = matches!(
            reason,
            CertRotationReason::Manual | CertRotationReason::CompromiseRevoke
        );
        let compromise_revoke = matches!(reason, CertRotationReason::CompromiseRevoke);
        let vgen = self.vault_gen();
        if !self.is_live(vgen) {
            return Err("locked".into());
        }
        if manual {
            if self.cert_rotating.get() {
                return Err("An operational key rotation is already in progress.".to_string());
            }
            let now_mono = monotonic_now_ms();
            let last = self.last_manual_cert_rotation_ms.get();
            if last != 0 && now_mono.saturating_sub(last) < MANUAL_CERT_ROTATION_COOLDOWN_MS {
                return Err(
                    "Please wait a few seconds before rotating your operational key again."
                        .to_string(),
                );
            }
            self.last_manual_cert_rotation_ms.set(now_mono);
        }

        let _rot_guard = self.cert_rotation_lock.lock().await;
        if !self.is_live(vgen) {
            return Err("locked".into());
        }

        // Coalesce redundant automatic/reactive rotations ONLY when a concurrent rotation has
        // already satisfied `reason` and cleared any staged pending cert.
        {
            let guard = self.lock_inner().await;
            if !self.is_live(vgen) {
                return Err("locked".into());
            }
            let inner = guard.as_ref().ok_or("locked")?;
            let satisfied = match reason {
                CertRotationReason::ScheduledRenewal => {
                    !inner.client.needs_cert_renewal()
                        && inner.client.has_initial_runway()
                        && !inner.client.has_pending_cert()
                }
                CertRotationReason::ServerAhead {
                    server_cert_seq, ..
                } => {
                    inner.client.active_cert_seq() > server_cert_seq
                        && !inner.client.has_pending_cert()
                }
                CertRotationReason::ServerCertExpired { expired_cert_seq } => {
                    inner.client.active_cert_seq() > expired_cert_seq
                        && !inner.client.has_pending_cert()
                }
                CertRotationReason::Manual | CertRotationReason::CompromiseRevoke => false,
            };
            if satisfied {
                return Ok(());
            }
        }

        self.set_cert_rotating(true);
        let _rotating_guard = scopeguard::guard((), |()| {
            self.set_cert_rotating(false);
            if self.is_live(vgen)
                && let Some(guard) = self.inner.try_lock()
                && let Some(inner) = guard.as_ref()
            {
                self.refresh_me(inner);
            }
        });
        {
            let guard = self.lock_inner().await;
            if self.is_live(vgen)
                && let Some(inner) = guard.as_ref()
            {
                self.refresh_me(inner);
            }
        }

        // Phase 1: Reconcile our own manifest with the relay outside `self.inner` so any
        // previously staged `pending_cert` or interrupted genesis publish that already landed (or
        // expired locally) is reconciled first and we never equivocate on `cert_seq`.
        let (server, audience, account_id, should_probe_manifest) = {
            let guard = self.lock_inner().await;
            if !self.is_live(vgen) {
                return Err("locked".into());
            }
            let inner = guard.as_ref().ok_or("locked")?;
            (
                inner.server.clone(),
                inner.audience.clone(),
                inner.client.account_id(),
                inner.client.has_pending_cert()
                    || inner.client.pending_mutation().is_some()
                    || inner.client.prekey_generation() > 0
                    || matches!(
                        reason,
                        CertRotationReason::ServerAhead { .. }
                            | CertRotationReason::ServerCertExpired { .. }
                    ),
            )
        };

        let mut server_cert_seq: Option<u64> = match reason {
            CertRotationReason::ServerAhead {
                server_cert_seq, ..
            } => Some(server_cert_seq),
            _ => None,
        };
        let mut force_new_generation = matches!(
            reason,
            CertRotationReason::CompromiseRevoke
                | CertRotationReason::ServerAhead {
                    force_new_generation: true,
                    ..
                }
        );
        if should_probe_manifest {
            let probe = Fetch::client_without_refused_hook(&server)
                .get_manifest_v3(GetManifestV3Request {
                    account_id: Bytes::copy_from_slice(account_id.as_bytes()),
                    known_cert_seq: 0,
                    requested_cert_seq: 0,
                })
                .await
                .map_err(session::Error::from);
            if !self.is_live(vgen) {
                return Err("locked".into());
            }
            match probe {
                Ok(resp) => {
                    let expired = match reason {
                        CertRotationReason::ServerCertExpired { expired_cert_seq } => {
                            Some(expired_cert_seq)
                        }
                        _ => None,
                    };
                    let outcome = self
                        .reconcile_public_owner(vgen, &server, &audience, &resp, expired, !manual)
                        .await?;
                    match outcome {
                        ReconcileOutcome::PendingCertPromoted { cert_seq } => {
                            if !manual {
                                return Ok(());
                            }
                            server_cert_seq = Some(cert_seq);
                        }
                        ReconcileOutcome::ActiveMatchesServer { cert_seq, .. } => {
                            server_cert_seq = Some(cert_seq)
                        }
                        ReconcileOutcome::RotationRequired {
                            server_cert_seq: seq,
                            ..
                        } => {
                            server_cert_seq = Some(seq);
                            force_new_generation = true;
                        }
                    }
                }
                Err(e) if e.kind() == ErrorKind::NotFound => {
                    // Serialize absent-manifest journal recovery under `publish_lock` (respecting
                    // Lock DAG `cert_rotation_lock -> publish_lock -> Engine::inner`) so an
                    // interrupted genesis publish is cleared or resumed before staging a rotation.
                    let outcome = {
                        let _pub_guard = self.publish_lock.lock().await;
                        if !self.is_live(vgen) {
                            return Err("locked".into());
                        }
                        self.reconcile_absent_manifest_v3(vgen, &audience, !manual)
                            .await?
                    };
                    match outcome {
                        AbsentManifestOutcome::Cleared { .. }
                        | AbsentManifestOutcome::NoPending => {
                            force_new_generation = true;
                        }
                        AbsentManifestOutcome::Resumed {
                            cert_seq,
                            cert_promoted,
                        } => {
                            if cert_promoted && !manual {
                                let guard = self.lock_inner().await;
                                if !self.is_live(vgen) {
                                    return Err("locked".into());
                                }
                                let satisfied = guard.as_ref().is_some_and(|inner| {
                                    !inner.client.needs_cert_renewal()
                                        && inner.client.has_initial_runway()
                                        && !inner.client.has_pending_cert()
                                });
                                if satisfied {
                                    return Ok(());
                                }
                            }
                            server_cert_seq = Some(cert_seq);
                        }
                    }
                }
                Err(e) => {
                    self.check_protocol_error(ProtocolRpcScope::CoreV3, &e);
                    if e.kind() == ErrorKind::SignInRequired && same_server(&server, &origin()) {
                        self.startup.set_publish_waits_sign_in(true);
                        self.ask_sign_in_for(!manual);
                    }
                    return Err(describe(&e));
                }
            }
        }

        // Prepare the body under the writer guard. The signer reads the root only after startup.
        let prepared_cert = {
            let guard = self.lock_inner().await;
            if !self.is_live(vgen) {
                return Err("locked".into());
            }
            let inner = guard.as_ref().ok_or("locked")?;
            inner
                .client
                .prepare_cert_rotation(server_cert_seq)
                .map_err(|e| describe(&e))?
        };
        let sig = crate::signer::slh_sign_cert_async(
            &self.root.handle(vgen),
            prepared_cert.cert_body_bytes(),
            None,
        )
        .await
        .map_err(|e| e.to_string())?;
        if !self.is_live(vgen) {
            return Err("locked".into());
        }
        let signed = prepared_cert
            .finish_with_signature(sig)
            .map_err(|e| describe(&e))?;

        // Phase 4: Stage `{active, pending}` + re-signed SPK/OPK batch roots under `publish_lock (R2)`
        // -> `Engine::inner (R5)` and persist durably to Vault v4 BEFORE transmitting `PublishV3`.
        let _publish_guard = self.publish_lock.lock().await;
        if !self.is_live(vgen) {
            return Err("locked".into());
        }

        let (staged, installed_new_gen, server, signs_in_here, request) = {
            let mut guard = self.lock_inner().await;
            if !self.is_live(vgen) {
                return Err("locked".into());
            }
            let inner = guard.as_mut().ok_or("locked")?;
            let needs_new_gen = force_new_generation
                || compromise_revoke
                || inner.client.prekey_generation() == 0
                || inner.client.current_spk_id().is_none()
                || inner.client.has_unreconciled_publish();
            let staged = if needs_new_gen {
                inner.client.stage_pending_cert_with_new_generation(
                    &inner.audience,
                    signed,
                    ONE_TIME_PREKEYS,
                    compromise_revoke,
                )
            } else {
                inner
                    .client
                    .stage_pending_cert(&inner.audience, signed, compromise_revoke)
            }
            .map_err(|e| describe(&e))?;

            if let Err(save_err) = inner.save(&[]).await {
                inner.client.cancel_pending_cert_before_send(staged);
                return Err(describe(&save_err));
            }
            if !self.is_live(vgen) {
                return Err("locked".into());
            }
            let server = inner.server.clone();
            let signs_in_here = same_server(&server, &origin());
            let request = staged.request.clone();
            (staged, needs_new_gen, server, signs_in_here, request)
        };

        // Phase 5: Transmit `PublishV3(compromise_revoke)` outside `self.inner` (with one-shot
        // retry if same-origin auth epoch advanced while the request was in flight).
        let mut publish_auth_epoch = self.startup.origin_auth_epoch();
        let mut publish_sign_out_gen = self.startup.sign_out_gen();
        let mut retried_after_auth = false;
        let publish_res = loop {
            let res = session::transmit_publish_v3_with(
                &Fetch::client_without_refused_hook(&server),
                &request,
            )
            .await;
            if !self.is_live(vgen) {
                return Err("locked".into());
            }
            if signs_in_here
                && res
                    .as_ref()
                    .is_err_and(|e| e.kind() == ErrorKind::SignInRequired)
                && self.startup.origin_auth_epoch() != publish_auth_epoch
                && !retried_after_auth
            {
                retried_after_auth = true;
                publish_auth_epoch = self.startup.origin_auth_epoch();
                publish_sign_out_gen = self.startup.sign_out_gen();
                continue;
            }
            break res;
        };

        // Phase 6: Commit promotion `pending -> active` (or roll back on definitive refusal; leave
        // `pending` staged for `GetManifestV3` reconciliation on ambiguous network errors).
        let mut guard = self.lock_inner().await;
        if !self.is_live(vgen) {
            return Err("locked".into());
        }
        let inner = guard.as_mut().ok_or("locked")?;
        if signs_in_here
            && (publish_res.is_ok()
                || publish_res
                    .as_ref()
                    .is_err_and(|e| e.is_server_refusal() && e.kind() != ErrorKind::SignInRequired))
        {
            self.on_origin_auth_proven_locked(vgen, publish_sign_out_gen, inner);
        }

        match publish_res {
            Ok(resp) => {
                let new_cert_seq = staged.cert_seq;
                let compromise_revoke = staged.compromise_revoke;
                let current = inner.has_pending_operation(&request.operation_id);
                let refill_after_recovery = inner
                    .client
                    .pending_mutation()
                    .is_some_and(session::PendingMutation::is_recovery_install);
                inner
                    .client
                    .commit_pending_cert(staged, &resp)
                    .map_err(|e| describe(&e))?;
                if !current {
                    return Ok(());
                }
                let (_, uploaded_opk_ids) = super::handshake::extract_publish_opk_ids(&request);
                let published_at = request
                    .manifest
                    .as_ref()
                    .map(|m| m.issued_at)
                    .filter(|&t| t > 0)
                    .unwrap_or_else(|| inner.client.clock().now());
                inner.record_owner_opk_receipt(
                    resp.remaining_opks,
                    &uploaded_opk_ids,
                    installed_new_gen,
                    Some(published_at),
                );
                inner.state.needs_publish = false;
                if compromise_revoke {
                    let retired = inner.retire_uncompletable_outbound_handshakes();
                    if !retired.is_empty() {
                        self.refresh_contacts(inner);
                    }
                }
                if refill_after_recovery {
                    inner
                        .client
                        .prepare_refill_v3(&inner.audience, ONE_TIME_PREKEYS)
                        .map_err(|e| describe(&e))?;
                }
                if let Err(save_err) = inner.save_state().await
                    && self.is_live(vgen)
                {
                    self.ui.log(format!(
                        "rotated operational key (cert #{new_cert_seq}), vault save will retry: {}",
                        describe(&save_err)
                    ));
                }
                if !self.is_live(vgen) {
                    return Err("locked".into());
                }
                self.startup.on_publish_succeeded();
                self.set_cert_rotating(false);
                self.refresh_me(inner);
                self.close_ws_for_notify_key_reload();
                if compromise_revoke {
                    self.ui.log(format!(
                        "revoked compromised operational key and activated cert #{new_cert_seq}"
                    ));
                } else {
                    self.ui.log(format!(
                        "rotated operational signing key to cert #{new_cert_seq}"
                    ));
                }
                drop(guard);
                if refill_after_recovery {
                    self.resume_owner_mutation(vgen, !manual).await?;
                }
                drop(_publish_guard);
                if self.is_live(vgen) {
                    self.wake();
                }
                Ok(())
            }
            Err(e) => {
                self.check_protocol_error(ProtocolRpcScope::CoreV3, &e);
                if e.kind() == ErrorKind::ClockSkew {
                    self.warn_clock_skew(inner.client.clock().offset_ms());
                }
                if e.is_server_refusal() {
                    // Keep the durably staged keys until owner reconciliation.
                    let _ = inner.save_state().await;
                    if !self.is_live(vgen) {
                        return Err("locked".into());
                    }
                    if e.kind() == ErrorKind::SignInRequired && signs_in_here {
                        if self.startup.origin_auth_epoch() == publish_auth_epoch {
                            self.startup.set_publish_waits_sign_in(true);
                            self.ask_sign_in_for(!manual);
                        } else {
                            self.wake();
                        }
                    }
                } else {
                    // Ambiguous network error: keep `pending_cert` persisted in Vault v4 so the
                    // next sync or `StaleCertSeq` reconciles via `GetManifestV3`.
                    self.ui.log(format!(
                        "operational key publish status uncertain; will reconcile with relay: {}",
                        describe(&e)
                    ));
                }
                self.set_cert_rotating(false);
                self.refresh_me(inner);
                Err(describe(&e))
            }
        }
    }

    /// Force operational signing key renewal when `< 31 days` of runway remain (or a pending cert
    /// awaits reconciliation) strictly BEFORE originating a new `InitialBodyV3` (§3.3 / §5.2).
    pub(super) async fn ensure_cert_runway_for_initial(&self, vgen: u64) -> Result<(), String> {
        let needs_renewal = {
            let guard = self.lock_inner().await;
            if !self.is_live(vgen) {
                return Err("locked".into());
            }
            let inner = guard.as_ref().ok_or("locked")?;
            inner.client.has_pending_cert() || !inner.client.has_initial_runway()
        };
        if !needs_renewal {
            return Ok(());
        }
        self.rotate_operational_key(false, false).await?;
        let guard = self.lock_inner().await;
        if !self.is_live(vgen) {
            return Err("locked".into());
        }
        let inner = guard.as_ref().ok_or("locked")?;
        if !inner.client.has_initial_runway() {
            return Err(
                "Operational signing key renewal did not restore sufficient validity runway."
                    .to_string(),
            );
        }
        Ok(())
    }

    /// Route typed protocol, clock-skew, and same-origin `SignInRequired` errors from owner
    /// publication/rotation recovery through the exact same policy as normal publication
    /// (`Round 8e M8`).
    async fn handle_owner_recovery_rpc_error(
        &self,
        vgen: u64,
        server: &str,
        auth_epoch: u64,
        background: bool,
        err: &session::Error,
    ) {
        self.check_protocol_error(ProtocolRpcScope::CoreV3, err);
        if err.kind() == ErrorKind::ClockSkew {
            let offset = {
                let guard = self.lock_inner().await;
                guard.as_ref().map(|i| i.client.clock().offset_ms())
            };
            if let Some(offset) = offset {
                self.warn_clock_skew(offset);
            }
        }
        if !self.is_live(vgen) {
            return;
        }
        if err.kind() == ErrorKind::SignInRequired && same_server(server, &origin()) {
            if self.startup.origin_auth_epoch() == auth_epoch {
                self.startup.set_publish_waits_sign_in(true);
                self.ask_sign_in_for(background);
            } else {
                self.wake();
            }
        }
    }

    /// Transmit the exact durable operation after releasing the engine lock.
    pub(super) async fn resume_owner_mutation(
        &self,
        vgen: u64,
        background: bool,
    ) -> Result<Option<session::protocol::handshake_v3::MutationReceipt>, String> {
        let (receipt, refill_staged) = self.transmit_owner_journal(vgen, background).await?;
        if refill_staged {
            self.transmit_owner_journal(vgen, background).await?;
        }
        Ok(receipt)
    }

    async fn transmit_owner_journal(
        &self,
        vgen: u64,
        background: bool,
    ) -> Result<
        (
            Option<session::protocol::handshake_v3::MutationReceipt>,
            bool,
        ),
        String,
    > {
        let (server, request, recovery_install) = {
            let mut guard = self.lock_inner().await;
            if !self.is_live(vgen) {
                return Err("locked".into());
            }
            let inner = guard.as_mut().ok_or("locked")?;
            let Some(r) = inner.client.pending_request().map_err(|e| describe(&e))? else {
                return Ok((None, false));
            };
            let recovery_install = inner
                .client
                .pending_mutation()
                .is_some_and(session::PendingMutation::is_recovery_install);
            inner.save_state().await.map_err(|e| describe(&e))?;
            (inner.server.clone(), r, recovery_install)
        };
        if !self.is_live(vgen) {
            return Err("locked".into());
        }
        let signs_in_here = same_server(&server, &origin());
        let (installed_new_gen, uploaded_opk_ids, mark_published, manifest_issued_at) =
            match &request {
                session::OwnerRequest::Publish(r) => {
                    let (installed, ids) = super::handshake::extract_publish_opk_ids(r);
                    let issued_at = r.manifest.as_ref().map(|m| m.issued_at).filter(|&t| t > 0);
                    (installed, ids, true, issued_at)
                }
                session::OwnerRequest::Refill(r) => (
                    false,
                    super::handshake::extract_opk_batch_ids(r.batch.as_ref()),
                    false,
                    None,
                ),
            };
        let mut auth_epoch = self.startup.origin_auth_epoch();
        let mut sign_out_gen = self.startup.sign_out_gen();
        let mut retried_after_auth = false;
        let send_res = loop {
            let transport = Fetch::client_without_refused_hook(&server);
            let res = match &request {
                session::OwnerRequest::Publish(r) => {
                    session::transmit_publish_v3_with(&transport, r).await
                }
                session::OwnerRequest::Refill(r) => {
                    session::transmit_refill_v3_with(&transport, r).await
                }
            };
            if !self.is_live(vgen) {
                return Err("locked".into());
            }
            if signs_in_here
                && res
                    .as_ref()
                    .is_err_and(|e| e.kind() == ErrorKind::SignInRequired)
                && self.startup.origin_auth_epoch() != auth_epoch
                && !retried_after_auth
            {
                retried_after_auth = true;
                auth_epoch = self.startup.origin_auth_epoch();
                sign_out_gen = self.startup.sign_out_gen();
                continue;
            }
            break res;
        };
        let receipt = match send_res {
            Ok(receipt) => receipt,
            Err(e) => {
                if signs_in_here && e.is_server_refusal() && e.kind() != ErrorKind::SignInRequired {
                    let mut guard = self.lock_inner().await;
                    if self.is_live(vgen)
                        && let Some(inner) = guard.as_mut()
                    {
                        self.on_origin_auth_proven_locked(vgen, sign_out_gen, inner);
                    }
                }
                self.handle_owner_recovery_rpc_error(vgen, &server, auth_epoch, background, &e)
                    .await;
                return Err(describe(&e));
            }
        };
        let mut near_expiry_wake = false;
        let (_applied, should_refill) = {
            let mut guard = self.lock_inner().await;
            if !self.is_live(vgen) {
                return Err("locked".into());
            }
            let inner = guard.as_mut().ok_or("locked")?;
            if signs_in_here {
                self.on_origin_auth_proven_locked(vgen, sign_out_gen, inner);
            }
            let applied = inner
                .client
                .apply_mutation_receipt(&receipt)
                .map_err(|e| describe(&e))?;
            if applied {
                let published_at = mark_published
                    .then(|| manifest_issued_at.unwrap_or_else(|| inner.client.clock().now()));
                inner.record_owner_opk_receipt(
                    receipt.remaining_opks,
                    &uploaded_opk_ids,
                    installed_new_gen,
                    published_at,
                );
                if mark_published
                    && inner.state.published_at > 0
                    && inner
                        .client
                        .clock()
                        .now()
                        .saturating_sub(inner.state.published_at)
                        >= super::handshake::MANIFEST_RENEW_MANDATORY_AGE
                {
                    inner.state.needs_publish = true;
                    near_expiry_wake = true;
                }
                if recovery_install {
                    inner
                        .client
                        .prepare_refill_v3(&inner.audience, ONE_TIME_PREKEYS)
                        .map_err(|e| describe(&e))?;
                }
                inner.save_state().await.map_err(|e| describe(&e))?;
                if mark_published && self.is_live(vgen) {
                    self.startup.on_publish_succeeded();
                }
            }
            (applied, applied && recovery_install)
        };
        if near_expiry_wake && self.is_live(vgen) {
            self.wake();
        }
        Ok((Some(receipt), should_refill))
    }

    /// Verify public discovery, fetch the active-key owner snapshot, and apply it to the live vault.
    async fn reconcile_public_owner(
        &self,
        vgen: u64,
        server: &str,
        audience: &str,
        public: &session::protocol::handshake_v3::GetManifestV3Response,
        expired: Option<u64>,
        background: bool,
    ) -> Result<ReconcileOutcome, String> {
        let (request, previous_seq, previous_gen, pre_generation, pre_manifest_seq) = {
            let mut guard = self.lock_inner().await;
            if !self.is_live(vgen) {
                return Err("locked".into());
            }
            let inner = guard.as_mut().ok_or("locked")?;
            let outcome = if let Some(seq) = expired {
                inner.client.recover_expired_base(public, audience, seq)
            } else {
                inner.client.reconcile_with_manifest_v3(public, audience)
            }
            .map_err(|e| describe(&e))?;
            if matches!(outcome, ReconcileOutcome::RotationRequired { .. }) {
                inner.save_state().await.map_err(|e| describe(&e))?;
                return Ok(outcome);
            }
            (
                inner
                    .client
                    .owner_request_after_discovery(audience, public)
                    .map_err(|e| describe(&e))?,
                inner.client.active_cert_seq(),
                inner.client.notify_key_gen(),
                inner.client.prekey_generation(),
                inner.client.manifest_seq(),
            )
        };
        let signed_seq = request.cert_seq;
        let signs_in_here = same_server(server, &origin());
        let mut auth_epoch = self.startup.origin_auth_epoch();
        let mut retried_after_auth = false;
        let result = loop {
            let res = Fetch::client_without_refused_hook(server)
                .get_own_state_v3(request.clone())
                .await
                .map_err(session::Error::from);
            if !self.is_live(vgen) {
                return Err("locked".into());
            }
            if signs_in_here
                && res
                    .as_ref()
                    .is_err_and(|e| e.kind() == ErrorKind::SignInRequired)
                && self.startup.origin_auth_epoch() != auth_epoch
                && !retried_after_auth
            {
                retried_after_auth = true;
                auth_epoch = self.startup.origin_auth_epoch();
                continue;
            }
            break res;
        };
        if let Err(ref e) = result
            && e.kind() != ErrorKind::CertExpired
        {
            // Round 8e DR #6: `GetOwnStateV3` is excluded from worker `requires_sign_in()`, so
            // server refusals on `GetOwnStateV3` MUST NOT call `on_origin_auth_proven_locked` or
            // clear unrelated browser sign-in waits.
            self.handle_owner_recovery_rpc_error(vgen, server, auth_epoch, background, e)
                .await;
            return Err(describe(e));
        }
        let (outcome, pending, near_expiry_wake, superseded) = {
            let mut guard = self.lock_inner().await;
            if !self.is_live(vgen) {
                return Err("locked".into());
            }
            let inner = guard.as_mut().ok_or("locked")?;
            let mut near_expiry_wake = false;
            match result {
                Ok(view) => {
                    // Round 8e DR #6: `GetOwnStateV3` does not pass through the worker's sign-in
                    // gate, so a 200 response MUST NOT advance `origin_auth_epoch` or clear
                    // browser sign-in waits.
                    // M4: Discard obsolete snapshots when the pending operation changed or newer
                    // publication/cert state landed while `GetOwnStateV3` was in flight so stale
                    // server counts/timestamps can never overwrite newer engine bookkeeping.
                    let current_op_id = inner
                        .client
                        .pending_mutation()
                        .map(|p| p.operation_id.as_slice());
                    let is_superseded = if !request.operation_id.is_empty() {
                        current_op_id != Some(request.operation_id.as_ref())
                    } else {
                        current_op_id.is_some()
                            || inner.client.active_cert_seq() > previous_seq
                            || inner.client.prekey_generation() > pre_generation
                            || inner.client.manifest_seq() > pre_manifest_seq
                    };
                    if is_superseded {
                        let cert_seq = inner.client.active_cert_seq();
                        let outcome = if cert_seq > previous_seq {
                            ReconcileOutcome::PendingCertPromoted { cert_seq }
                        } else {
                            ReconcileOutcome::ActiveMatchesServer {
                                cert_seq,
                                publish_landed: false,
                                has_unlanded_pending_cert: inner.client.has_pending_cert(),
                            }
                        };
                        (outcome, false, false, true)
                    } else {
                        let remaining_opks: u32 = view
                            .batches
                            .iter()
                            .map(|b| b.remaining_leaves.count_ones())
                            .sum();
                        let prev_generation = inner.client.prekey_generation();
                        let queried_pending = inner.client.pending_mutation().and_then(|p| {
                            (!request.operation_id.is_empty()
                                && p.operation_id.as_slice() == request.operation_id.as_ref())
                            .then(|| match &p.operation {
                                session::OwnerMutation::PublishSpk(req)
                                | session::OwnerMutation::Rotate { update: req, .. } => {
                                    let (installed, ids) =
                                        super::handshake::extract_publish_opk_ids(req);
                                    let issued_at = req
                                        .manifest
                                        .as_ref()
                                        .map(|m| m.issued_at)
                                        .filter(|&t| t > 0);
                                    (true, installed, ids, issued_at)
                                }
                                session::OwnerMutation::Refill(req) => (
                                    false,
                                    false,
                                    super::handshake::extract_opk_batch_ids(req.batch.as_ref()),
                                    None,
                                ),
                            })
                        });
                        let had_matching_receipt = !request.operation_id.is_empty()
                            && view.receipt.as_ref().is_some_and(|r| {
                                r.operation_id.as_ref() == request.operation_id.as_ref()
                            });
                        let outcome = inner
                            .client
                            .apply_owner_snapshot_with_refill(&request, &view, ONE_TIME_PREKEYS)
                            .map_err(|e| describe(&e))?;
                        let landed = had_matching_receipt
                            && matches!(
                                outcome,
                                ReconcileOutcome::PendingCertPromoted { .. }
                                    | ReconcileOutcome::ActiveMatchesServer {
                                        publish_landed: true,
                                        ..
                                    }
                            );
                        let public_issued_at = public
                            .manifest
                            .as_ref()
                            .map(|m| m.issued_at)
                            .filter(|&t| t > 0);
                        let gen_changed = view.generation != prev_generation;
                        if let Some((
                            was_publish,
                            installed_new_gen,
                            uploaded_opk_ids,
                            req_issued_at,
                        )) = queried_pending
                        {
                            if landed {
                                let published_at = was_publish.then(|| {
                                    req_issued_at
                                        .or(public_issued_at)
                                        .unwrap_or_else(|| inner.client.clock().now())
                                });
                                inner.record_owner_opk_receipt(
                                    remaining_opks,
                                    &uploaded_opk_ids,
                                    installed_new_gen,
                                    published_at,
                                );
                                if was_publish && self.is_live(vgen) {
                                    self.startup.on_publish_succeeded();
                                }
                            } else {
                                inner.reconcile_owner_snapshot_baseline(
                                    remaining_opks,
                                    public_issued_at,
                                    gen_changed,
                                );
                            }
                        } else {
                            inner.reconcile_owner_snapshot_baseline(
                                remaining_opks,
                                public_issued_at,
                                gen_changed,
                            );
                        }
                        let server_now = inner.client.clock().now();
                        if inner.state.published_at > 0
                            && server_now.saturating_sub(inner.state.published_at)
                                >= super::handshake::MANIFEST_RENEW_MANDATORY_AGE
                        {
                            inner.state.needs_publish = true;
                            near_expiry_wake = true;
                        }
                        inner.save_state().await.map_err(|e| describe(&e))?;
                        (
                            outcome,
                            inner.client.pending_mutation().is_some(),
                            near_expiry_wake,
                            false,
                        )
                    }
                }
                Err(_) => {
                    // Only `CertExpired` reaches here.
                    let outcome = inner
                        .client
                        .recover_expired_base(public, audience, signed_seq)
                        .map_err(|e| describe(&e))?;
                    inner.save_state().await.map_err(|e| describe(&e))?;
                    (
                        outcome,
                        inner.client.pending_mutation().is_some(),
                        near_expiry_wake,
                        false,
                    )
                }
            }
        };
        if superseded {
            return Ok(outcome);
        }
        if matches!(outcome, ReconcileOutcome::RotationRequired { .. }) {
            return Ok(outcome);
        }
        if pending {
            self.resume_owner_mutation(vgen, background).await?;
        }
        if near_expiry_wake && self.is_live(vgen) {
            self.wake();
        }
        let guard = self.lock_inner().await;
        if !self.is_live(vgen) {
            return Err("locked".into());
        }
        let inner = guard.as_ref().ok_or("locked")?;
        if previous_gen != inner.client.notify_key_gen() {
            self.close_ws_for_notify_key_reload();
            self.refresh_me(inner);
        }
        let cert_seq = inner.client.active_cert_seq();
        if cert_seq > previous_seq {
            return Ok(ReconcileOutcome::PendingCertPromoted { cert_seq });
        }
        if pending {
            return Ok(ReconcileOutcome::ActiveMatchesServer {
                cert_seq,
                publish_landed: true,
                has_unlanded_pending_cert: false,
            });
        }
        Ok(outcome)
    }

    /// Reconcile an owner event, including an idle stale-version or notification-key rotation.
    pub(super) async fn reconcile_own_manifest_only(
        &self,
        vgen: u64,
    ) -> Result<ReconcileOutcome, String> {
        self.reconcile_own_manifest_only_with_mode(vgen, true).await
    }

    pub(super) async fn reconcile_own_manifest_only_with_mode(
        &self,
        vgen: u64,
        background: bool,
    ) -> Result<ReconcileOutcome, String> {
        let (server, audience, account_id) = {
            let guard = self.lock_inner().await;
            if !self.is_live(vgen) {
                return Err("locked".into());
            }
            let inner = guard.as_ref().ok_or("locked")?;
            (
                inner.server.clone(),
                inner.audience.clone(),
                inner.client.account_id(),
            )
        };
        let auth_epoch = self.startup.origin_auth_epoch();
        let public = Fetch::client_without_refused_hook(&server)
            .get_manifest_v3(GetManifestV3Request {
                account_id: Bytes::copy_from_slice(account_id.as_bytes()),
                known_cert_seq: 0,
                requested_cert_seq: 0,
            })
            .await
            .map_err(session::Error::from);
        match public {
            Ok(public) => {
                self.reconcile_public_owner(vgen, &server, &audience, &public, None, background)
                    .await
            }
            Err(e) if e.kind() == ErrorKind::NotFound => {
                match self
                    .reconcile_absent_manifest_v3(vgen, &audience, background)
                    .await?
                {
                    AbsentManifestOutcome::Cleared { cert_seq } => {
                        Ok(ReconcileOutcome::ActiveMatchesServer {
                            cert_seq,
                            publish_landed: false,
                            has_unlanded_pending_cert: false,
                        })
                    }
                    AbsentManifestOutcome::Resumed {
                        cert_seq,
                        cert_promoted,
                    } => {
                        if cert_promoted {
                            Ok(ReconcileOutcome::PendingCertPromoted { cert_seq })
                        } else {
                            Ok(ReconcileOutcome::ActiveMatchesServer {
                                cert_seq,
                                publish_landed: true,
                                has_unlanded_pending_cert: false,
                            })
                        }
                    }
                    AbsentManifestOutcome::NoPending => Err(describe(&e)),
                }
            }
            Err(e) => {
                self.handle_owner_recovery_rpc_error(vgen, &server, auth_epoch, background, &e)
                    .await;
                Err(describe(&e))
            }
        }
    }

    /// Reconcile an absent relay manifest (`GetManifestV3 -> NotFound`):
    /// clears an expired unlanded genesis publish (or rebuilds an expired genesis rotation
    /// manifest if its candidate cert is still fresh), resumes any remaining live journal entry,
    /// or reports [`AbsentManifestOutcome::NoPending`] when no journal entry is staged.
    async fn reconcile_absent_manifest_v3(
        &self,
        vgen: u64,
        audience: &str,
        background: bool,
    ) -> Result<AbsentManifestOutcome, String> {
        let (previous_seq, previous_gen, cleared_cert_seq, has_pending) = {
            let mut guard = self.lock_inner().await;
            if !self.is_live(vgen) {
                return Err("locked".into());
            }
            let inner = guard.as_mut().ok_or("locked")?;
            let prev_seq = inner.client.active_cert_seq();
            let prev_gen = inner.client.notify_key_gen();
            let mut cleared = None;
            if inner.client.has_expired_pending_publish() {
                let recovered = inner
                    .client
                    .recover_unlanded_genesis_publish(audience)
                    .map_err(|e| describe(&e))?;
                if recovered {
                    inner.save_state().await.map_err(|e| describe(&e))?;
                    if inner.client.pending_mutation().is_none() {
                        cleared = Some(inner.client.active_cert_seq());
                    }
                }
            }
            (
                prev_seq,
                prev_gen,
                cleared,
                inner.client.pending_mutation().is_some(),
            )
        };
        if let Some(cert_seq) = cleared_cert_seq {
            return Ok(AbsentManifestOutcome::Cleared { cert_seq });
        }
        if !has_pending {
            return Ok(AbsentManifestOutcome::NoPending);
        }
        let Some(receipt) = self.resume_owner_mutation(vgen, background).await? else {
            return Ok(AbsentManifestOutcome::NoPending);
        };
        let guard = self.lock_inner().await;
        if !self.is_live(vgen) {
            return Err("locked".into());
        }
        if let Some(inner) = guard.as_ref()
            && previous_gen != inner.client.notify_key_gen()
        {
            self.close_ws_for_notify_key_reload();
            self.refresh_me(inner);
        }
        Ok(AbsentManifestOutcome::Resumed {
            cert_seq: receipt.cert_seq,
            cert_promoted: receipt.cert_seq > previous_seq,
        })
    }

    /// Inspect a `StaleCertSeq` (`error.needs_resign()`) or `CertExpired`
    /// (`error.needs_cert_renewal()`) RPC failure without acquiring `cert_rotation_lock` or
    /// `publish_lock`, returning either [`CertRecoveryNeed::ResignReady`] or
    /// [`CertRecoveryNeed::RotateThenRetry`] so callers holding R2/R3/R4 locks can drop them first.
    pub(super) async fn plan_cert_recovery_without_rotating(
        &self,
        vgen: u64,
        error: &session::Error,
        signed_cert_seq: u64,
    ) -> Result<CertRecoveryNeed, String> {
        if error.needs_cert_renewal() {
            let guard = self.lock_inner().await;
            if !self.is_live(vgen) {
                return Err("locked".into());
            }
            if !guard
                .as_ref()
                .ok_or("locked")?
                .client
                .expiry_requires_rotation(signed_cert_seq)
            {
                return Ok(CertRecoveryNeed::ResignReady);
            }
            return Ok(CertRecoveryNeed::RotateThenRetry(
                CertRotationReason::ServerCertExpired {
                    expired_cert_seq: signed_cert_seq,
                },
            ));
        }
        match self.reconcile_own_manifest_only(vgen).await? {
            ReconcileOutcome::PendingCertPromoted { .. }
            | ReconcileOutcome::ActiveMatchesServer { .. } => Ok(CertRecoveryNeed::ResignReady),
            ReconcileOutcome::RotationRequired {
                server_cert_seq,
                needs_new_spk_generation,
                ..
            } => Ok(CertRecoveryNeed::RotateThenRetry(
                CertRotationReason::ServerAhead {
                    server_cert_seq,
                    force_new_generation: needs_new_spk_generation,
                },
            )),
        }
    }

    /// Close the live notification WebSocket so `listen()` immediately reconnects using the
    /// latest `notify_key` + `notify_key_gen` from `ClientState`.
    pub(super) fn close_ws_for_notify_key_reload(&self) {
        if let Some(handle) = self.ws_close.borrow_mut().take() {
            handle.close();
        }
    }

    /// Dismiss a non-blocking security alert banner for `peer`, pinned to
    /// `expected_conversation_gen`.
    pub async fn dismiss_security_alert_for_gen(
        &self,
        peer: AccountId,
        expected_conversation_gen: u64,
    ) -> Result<(), String> {
        self.change_contact_checked(peer, Some(expected_conversation_gen), |contact| {
            contact.state.security_alert = SECURITY_ALERT_NONE;
        })
        .await?;
        self.wake();
        Ok(())
    }

    /// Synchronously apply `pref` to `ui.theme` and the DOM, and stage it as the latest desired
    /// preference for serialized Vault v4 persistence. Writing the `localStorage` boot mirror is
    /// deferred until Vault v4 persistence commits so locking or `pagehide` mid-save never leaves
    /// `localStorage` ahead of the encrypted vault.
    fn stage_theme_preference(&self, pref: ThemePreference) -> Result<u64, String> {
        let vgen = self.vault_gen();
        if !self.is_live(vgen) || self.ui.phase.get_untracked() != Phase::Unlocked {
            return Err("locked".into());
        }
        let seq = self.theme_save_seq.get().wrapping_add(1).max(1);
        self.theme_save_seq.set(seq);
        self.theme_desired.set(Some((vgen, seq, pref)));
        self.ui.theme.set(pref);
        apply_preference(pref, self.ui.os_dark.get_untracked());
        Ok(vgen)
    }

    /// Persist the latest staged appearance preference into Vault v4 `AppState`, coalescing
    /// concurrent rapid selections so the latest preference always wins and rolling back only if
    /// persistence fails with no newer selection superseding it.
    ///
    /// Updates the `localStorage` boot mirror only after durable Vault v4 persistence commits (or
    /// when Vault already holds the exact target preference), and restores mirror parity on
    /// un-superseded rollback.
    async fn persist_staged_theme(&self, vgen: u64) -> Result<(), String> {
        let _theme_guard = self.theme_save_lock.lock().await;
        if !self.is_live(vgen) {
            return Err("locked".into());
        }
        let Some((dvgen, _, _)) = self.theme_desired.get() else {
            return Ok(());
        };
        if dvgen != vgen {
            return Err("locked".into());
        }

        let mut guard = self.lock_inner().await;
        if !self.is_live(vgen) {
            return Err("locked".into());
        }
        let Some((dvgen, target_seq, target_pref)) = self.theme_desired.get() else {
            return Ok(());
        };
        if dvgen != vgen {
            return Err("locked".into());
        }
        let Some(inner) = guard.as_mut() else {
            self.theme_desired.set(None);
            return Err("locked".into());
        };

        let desired_state = ThemeState::from_preference(target_pref);
        if inner.state.theme.as_ref() == Some(&desired_state) {
            mirror_theme_preference(target_pref);
            if self
                .theme_desired
                .get()
                .is_some_and(|(cur_vgen, cur_seq, _)| cur_vgen == vgen && cur_seq == target_seq)
            {
                self.theme_desired.set(None);
            }
            return Ok(());
        }

        let prev_theme = inner.state.theme.clone();
        inner.state.set_theme_preference(target_pref);
        if let Err(err) = inner.save(&[]).await {
            inner.state.theme = prev_theme;
            if !self.is_live(vgen) {
                return Err("locked".into());
            }
            let still_latest = self
                .theme_desired
                .get()
                .is_some_and(|(cur_vgen, cur_seq, _)| cur_vgen == vgen && cur_seq == target_seq);
            if still_latest {
                self.theme_desired.set(None);
                let rollback_pref = inner.state.theme_preference();
                self.ui.theme.set(rollback_pref);
                mirror_theme_preference(rollback_pref);
                apply_preference(rollback_pref, self.ui.os_dark.get_untracked());
                return Err(describe(&err));
            }
            // A newer theme selection superseded this failed attempt; leave the newer optimistic
            // state in place so the queued persistence pass commits it.
            return Ok(());
        }
        if !self.is_live(vgen) {
            return Err("locked".into());
        }
        mirror_theme_preference(target_pref);
        if self
            .theme_desired
            .get()
            .is_some_and(|(cur_vgen, cur_seq, _)| cur_vgen == vgen && cur_seq == target_seq)
        {
            self.theme_desired.set(None);
        }
        Ok(())
    }

    /// Update `ui.theme` and the DOM synchronously, then return a future that persists the latest
    /// appearance preference into encrypted Vault v4 `AppState` and updates the `localStorage`
    /// boot mirror only once durable persistence commits.
    pub fn set_theme_preference(
        self: &Rc<Self>,
        pref: ThemePreference,
    ) -> impl Future<Output = Result<(), String>> + 'static
    where
        V: 'static,
    {
        let staged = self.stage_theme_preference(pref);
        let engine = Rc::clone(self);
        async move {
            let vgen = staged?;
            engine.persist_staged_theme(vgen).await
        }
    }
}
