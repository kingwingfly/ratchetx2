//! Server notifications (`notify.v3`), synchronization, write-token grants/revocations, and
//! unified `mailbox.v3` receive with cross-peer stall isolation.

use super::contact::Contact;
use super::handshake::{
    DEFERRED_REPLAY_WINDOW_MS, StageCarried, backfill_deferred_timestamps,
    record_carried_timestamps, stage_carried_initial_one,
};
use super::outbox::{RekeyOutcome, RequeueOutcome, needs_new_session};
use super::settings::{CertRecoveryNeed, CertRotationReason};
use super::{
    AWAY_CHECK, Engine, HIDDEN_GRACE, Inner, POLL_AWAY, POLL_FAST, POLL_LIVE, POLL_SLOW, POLL_STEP,
    ProtocolRpcScope, RESUBSCRIBE_MAX, RESUBSCRIBE_MIN, UNFOCUSED_GRACE, VaultStore, origin,
    records, same_server, should_require_update_for_rpc,
};
use crate::content::{Content, Kind};
use crate::notify::{Event, Subscription};
use crate::state::Link;
use crate::transport::Fetch;
use crate::util::{describe, monotonic_now_ms, now, short, sleep};
use crate::vault::{
    ContactState, DeferredEnvelope, Farewell, GREETING_DELIVERY_CONFIRMED,
    GREETING_DELIVERY_UNCERTAIN, GREETING_DELIVERY_UNSENT, HistoryEntry, OutgoingRecord,
    SECURITY_ALERT_NONE,
};
use futures_util::future::{Either, select};
use leptos::prelude::*;
use leptos::task::spawn_local;
use pq_identity::{AccountId, RootPublicKey};
use prost::Message as _;
use session::HANDSHAKE_ID_LENGTH;
use session::ReconcileOutcome;
use session::protocol::handshake_v3::{
    ListedInitialV3 as WireInitialMessageV3, LocalHandshakeV3, SendInitialV3Request,
};
use session::protocol::mailbox_v3::WRITE_TOKEN_HASH_LENGTH;
use session::protocol::mailbox_v3::{LocalMailboxV3, PushV3Request};
use session::protocol::notify_v3::{self, Notification};
use session::{ClientState, ErrorKind, PeerCertPin, proto};
use std::cell::Cell;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::rc::Rc;

/// Maximum raw mailbox envelopes buffered per stalled/rekeying peer.
pub(super) const MAX_DEFERRED_ENVELOPES_PER_PEER: usize = 64;
/// Maximum raw mailbox envelopes buffered across all active stalled/rekeying peers.
pub(super) const MAX_TOTAL_DEFERRED_ENVELOPES: usize = 256;
/// Separate cap on raw mailbox envelopes preserved for quarantined (skipped) peers so saturated
/// quarantined contacts can never block active mailbox traffic (`Round 8e DR #3`).
pub(super) const MAX_TOTAL_QUARANTINED_DEFERRED_ENVELOPES: usize = 256;
/// Safety bound on unified mailbox pages drained in a single `receive_mailbox` call.
const MAX_MAILBOX_PAGES: usize = 20;

fn active_deferred_envelope_count(envelopes: &[DeferredEnvelope], contacts: &[Contact]) -> usize {
    envelopes
        .iter()
        .filter(|e| {
            contacts
                .iter()
                .any(|c| c.peer.as_bytes() == e.peer.as_slice())
        })
        .count()
}

/// Prune expired (`> DEFERRED_REPLAY_WINDOW_MS`), malformed, duplicate, or unknown-peer
/// `DeferredEnvelope`s on unlock or before replay, and backfill unknown (`0`) `deferred_at`
/// timestamps when trustworthy `now_ms > 0` is available (`Round 8e M1`, `DR #3`, `Round 8h DR #3`),
/// while preserving envelopes belonging to quarantined (skipped) contacts under an isolated budget
/// so unrelated unlocks never destroy recoverable sidecar data and quarantined peers can never
/// block active mailbox traffic. Returns `(removed_count, modified)`.
pub(super) fn prune_deferred_envelopes(
    envelopes: &mut Vec<DeferredEnvelope>,
    contacts: &mut [Contact],
    preserved_invalid: &[ContactState],
    now_ms: u64,
) -> (usize, bool) {
    let before = envelopes.len();
    let mut seen: BTreeSet<(AccountId, u64)> = BTreeSet::new();
    let mut per_peer: HashMap<AccountId, usize> = HashMap::new();
    let mut active_total: usize = 0;
    let mut quarantined_total: usize = 0;
    let quarantined_peers: HashSet<AccountId> = preserved_invalid
        .iter()
        .filter_map(|c| AccountId::from_slice(c.peer.as_slice()).ok())
        .collect();
    envelopes.retain(|env| {
        let Ok(peer) = AccountId::from_slice(env.peer.as_slice()) else {
            return false;
        };
        let is_active = contacts.iter().any(|c| c.peer == peer);
        if !is_active && !quarantined_peers.contains(&peer) {
            return false;
        }
        // Round 8h P2-1: Only expire locally buffered deferred envelopes when a trustworthy
        // server timestamp is available (`now_ms > 0`); preserve them offline or under clock skew.
        if now_ms > 0
            && env.deferred_at != 0
            && now_ms.saturating_sub(env.deferred_at) > DEFERRED_REPLAY_WINDOW_MS
        {
            return false;
        }
        if !seen.insert((peer, env.sequence)) {
            return false;
        }
        let count = per_peer.entry(peer).or_insert(0);
        if *count >= MAX_DEFERRED_ENVELOPES_PER_PEER {
            return false;
        }
        if is_active {
            if active_total >= MAX_TOTAL_DEFERRED_ENVELOPES {
                return false;
            }
            active_total += 1;
        } else {
            if quarantined_total >= MAX_TOTAL_QUARANTINED_DEFERRED_ENVELOPES {
                return false;
            }
            quarantined_total += 1;
        }
        *count += 1;
        true
    });
    let removed = before - envelopes.len();
    let mut modified = removed > 0;
    if now_ms > 0 {
        for env in envelopes.iter_mut() {
            if env.deferred_at == 0 {
                env.deferred_at = now_ms;
                modified = true;
            }
        }
    }
    (removed, modified)
}

/// Buffer one raw mailbox envelope for active `peer` into `envelopes`, enforcing per-peer (`64`)
/// and active-only total (`256`) caps so quarantined peers never steal active replay budget
/// (`Round 8e DR #3`). Returns `true` if stored or already present, `false` on cap overflow.
pub(super) fn push_deferred_envelope(
    envelopes: &mut Vec<DeferredEnvelope>,
    contacts: &[Contact],
    peer: &AccountId,
    sequence: u64,
    message: Option<party::EncryptedMessage>,
    initial_message: Option<WireInitialMessageV3>,
    now_ms: u64,
) -> bool {
    if envelopes
        .iter()
        .any(|e| e.peer.as_slice() == peer.as_bytes() && e.sequence == sequence)
    {
        return true;
    }
    let peer_count = envelopes
        .iter()
        .filter(|e| e.peer.as_slice() == peer.as_bytes())
        .count();
    let active_total = active_deferred_envelope_count(envelopes, contacts);
    if peer_count >= MAX_DEFERRED_ENVELOPES_PER_PEER || active_total >= MAX_TOTAL_DEFERRED_ENVELOPES
    {
        return false;
    }
    envelopes.push(DeferredEnvelope {
        peer: peer.as_bytes().to_vec(),
        sequence,
        message,
        initial_message,
        deferred_at: now_ms,
    });
    true
}

/// Outcome of [`Engine::flush_pending_grants_for_peer_cancellable`].
#[derive(Debug)]
pub(super) enum GrantFlushOutcome {
    Completed { attempted_rpc: bool },
    Cancelled { attempted_rpc: bool },
    Error { err: String, attempted_rpc: bool },
}

impl GrantFlushOutcome {
    pub(super) fn attempted_rpc(&self) -> bool {
        match self {
            Self::Completed { attempted_rpc }
            | Self::Cancelled { attempted_rpc }
            | Self::Error { attempted_rpc, .. } => *attempted_rpc,
        }
    }
}

impl<V: VaultStore> Engine<V> {
    /// Lock-free flush of staged `RegisterWriteTokenV3` grants for `peer` serialized under
    /// `self.grant_sync_lock`: signs each request under `self.inner`, drops `self.inner` across
    /// the network RPC, handles one-shot `StaleCertSeq` re-sign and `CertExpired` renewal
    /// (dropping `grant_sync_lock` before rotating to preserve the Lock DAG), then re-acquires
    /// `self.inner`, validates `is_live(vgen)`, and removes the confirmed grant.
    pub(super) async fn flush_pending_grants_for_peer(
        &self,
        peer: &AccountId,
    ) -> Result<(), String> {
        match self
            .flush_pending_grants_for_peer_cancellable(peer, None)
            .await
        {
            GrantFlushOutcome::Completed { .. } | GrantFlushOutcome::Cancelled { .. } => Ok(()),
            GrantFlushOutcome::Error { err, .. } => Err(err),
        }
    }

    /// Cancellable variant of [`Self::flush_pending_grants_for_peer`] used by chat-request
    /// acceptance (`DR-12`), rechecking `submission_id` cancellation after acquiring
    /// `grant_sync_lock` and after any operational-key rotation before transmitting
    /// `RegisterWriteTokenV3`.
    pub(super) async fn flush_pending_grants_for_peer_cancellable(
        &self,
        peer: &AccountId,
        submission_id: Option<u64>,
    ) -> GrantFlushOutcome {
        let is_cancelled = || submission_id.is_some_and(|id| self.is_submission_cancelled(id));
        let vgen = self.vault_gen();
        let mut attempted_rpc = false;
        if !self.is_live(vgen) {
            return GrantFlushOutcome::Completed { attempted_rpc };
        }
        if is_cancelled() {
            return GrantFlushOutcome::Cancelled { attempted_rpc };
        }
        let mut grant_guard = Some(self.grant_sync_lock.lock().await);
        if !self.is_live(vgen) {
            return GrantFlushOutcome::Completed { attempted_rpc };
        }
        if is_cancelled() {
            return GrantFlushOutcome::Cancelled { attempted_rpc };
        }
        let mut first_err: Option<String> = None;
        let mut attempted: Vec<([u8; WRITE_TOKEN_HASH_LENGTH], u64)> = Vec::new();
        loop {
            if !self.is_live(vgen) {
                return GrantFlushOutcome::Completed { attempted_rpc };
            }
            if is_cancelled() {
                return GrantFlushOutcome::Cancelled { attempted_rpc };
            }
            let next = {
                let guard = self.lock_inner().await;
                if !self.is_live(vgen) {
                    return GrantFlushOutcome::Completed { attempted_rpc };
                }
                if is_cancelled() {
                    return GrantFlushOutcome::Cancelled { attempted_rpc };
                }
                let Some(inner) = guard.as_ref() else {
                    return GrantFlushOutcome::Completed { attempted_rpc };
                };
                let Some(contact) = inner.contacts.iter().find(|c| c.peer == *peer) else {
                    break;
                };
                let Some(grant) = contact
                    .session
                    .pending_register_grants()
                    .iter()
                    .find(|g| !attempted.contains(&(g.token_hash, g.grant_version)))
                    .copied()
                else {
                    break;
                };
                let peer_slot_id = inner.client.peer_slot_id(peer);
                let has_pending_revoke = inner
                    .state
                    .pending_revokes
                    .iter()
                    .any(|r| r.peer_slot_id.as_slice() == peer_slot_id.as_slice());
                if has_pending_revoke {
                    None
                } else {
                    match inner.client.sign_register_write_token_v3(
                        &inner.audience,
                        peer,
                        &grant.token_hash,
                        grant.grant_version,
                        grant.pin_active,
                    ) {
                        Ok(request) => Some((inner.server.clone(), grant, request)),
                        Err(e) => {
                            if e.kind() == ErrorKind::ClockSkew {
                                self.warn_clock_skew(inner.client.clock().offset_ms());
                            }
                            first_err = Some(describe(&e));
                            break;
                        }
                    }
                }
            };
            let Some((server, grant, mut request)) = next else {
                if let Err(err) = self
                    .flush_pending_revoke_for_peer_locked(vgen, peer, &mut grant_guard)
                    .await
                {
                    return GrantFlushOutcome::Error { err, attempted_rpc };
                }
                continue;
            };
            attempted.push((grant.token_hash, grant.grant_version));
            let mut resigned = false;
            let mut renewed = false;
            let mut grant_dropped_during_rotation = false;
            let rpc_res: session::Result<()> = loop {
                if is_cancelled() {
                    return GrantFlushOutcome::Cancelled { attempted_rpc };
                }
                attempted_rpc = true;
                let res = Fetch::client(&server)
                    .register_write_token_v3(request.clone())
                    .await
                    .map(|_| ())
                    .map_err(session::Error::from);
                if !self.is_live(vgen) {
                    return GrantFlushOutcome::Completed { attempted_rpc };
                }
                match res {
                    Err(e) if e.needs_resign() && !resigned => {
                        resigned = true;
                        match self
                            .plan_cert_recovery_without_rotating(vgen, &e, request.cert_seq)
                            .await
                        {
                            Ok(CertRecoveryNeed::ResignReady) => {}
                            Ok(CertRecoveryNeed::RotateThenRetry(reason)) => {
                                drop(grant_guard.take());
                                if self
                                    .rotate_operational_key_for_reason(reason)
                                    .await
                                    .is_err()
                                {
                                    break Err(e);
                                }
                                if !self.is_live(vgen) {
                                    return GrantFlushOutcome::Completed { attempted_rpc };
                                }
                                if is_cancelled() {
                                    return GrantFlushOutcome::Cancelled { attempted_rpc };
                                }
                                grant_guard = Some(self.grant_sync_lock.lock().await);
                            }
                            Err(_) => break Err(e),
                        }
                        if is_cancelled() {
                            return GrantFlushOutcome::Cancelled { attempted_rpc };
                        }
                        let guard = self.lock_inner().await;
                        if !self.is_live(vgen) {
                            return GrantFlushOutcome::Completed { attempted_rpc };
                        }
                        if is_cancelled() {
                            return GrantFlushOutcome::Cancelled { attempted_rpc };
                        }
                        let still_pending = guard.as_ref().is_some_and(|inner| {
                            inner.contacts.iter().any(|c| {
                                c.peer == *peer
                                    && c.session.pending_register_grants().iter().any(|g| {
                                        g.token_hash == grant.token_hash
                                            && g.grant_version == grant.grant_version
                                    })
                            })
                        });
                        if !still_pending {
                            grant_dropped_during_rotation = true;
                            break Ok(());
                        }
                        if let Some(inner) = guard.as_ref()
                            && let Ok(next_req) =
                                inner.client.resign_register_write_token_v3(&request)
                        {
                            request = next_req;
                            continue;
                        }
                        break Err(e);
                    }
                    Err(e) if e.needs_cert_renewal() && !renewed => {
                        renewed = true;
                        match self
                            .plan_cert_recovery_without_rotating(vgen, &e, request.cert_seq)
                            .await
                        {
                            Ok(CertRecoveryNeed::ResignReady) => {}
                            Ok(CertRecoveryNeed::RotateThenRetry(reason)) => {
                                drop(grant_guard.take());
                                if self
                                    .rotate_operational_key_for_reason(reason)
                                    .await
                                    .is_err()
                                {
                                    break Err(e);
                                }
                                if !self.is_live(vgen) {
                                    return GrantFlushOutcome::Completed { attempted_rpc };
                                }
                                if is_cancelled() {
                                    return GrantFlushOutcome::Cancelled { attempted_rpc };
                                }
                                grant_guard = Some(self.grant_sync_lock.lock().await);
                            }
                            Err(_) => break Err(e),
                        }
                        if is_cancelled() {
                            return GrantFlushOutcome::Cancelled { attempted_rpc };
                        }
                        let guard = self.lock_inner().await;
                        if !self.is_live(vgen) {
                            return GrantFlushOutcome::Completed { attempted_rpc };
                        }
                        if is_cancelled() {
                            return GrantFlushOutcome::Cancelled { attempted_rpc };
                        }
                        let still_pending = guard.as_ref().is_some_and(|inner| {
                            inner.contacts.iter().any(|c| {
                                c.peer == *peer
                                    && c.session.pending_register_grants().iter().any(|g| {
                                        g.token_hash == grant.token_hash
                                            && g.grant_version == grant.grant_version
                                    })
                            })
                        });
                        if !still_pending {
                            grant_dropped_during_rotation = true;
                            break Ok(());
                        }
                        if let Some(inner) = guard.as_ref()
                            && let Ok(next_req) =
                                inner.client.resign_register_write_token_v3(&request)
                        {
                            request = next_req;
                            continue;
                        }
                        break Err(e);
                    }
                    other => break other,
                }
            };
            if grant_dropped_during_rotation {
                continue;
            }
            if !self.is_live(vgen) {
                return GrantFlushOutcome::Completed { attempted_rpc };
            }
            let (remove, reconcile_active_stale) = match rpc_res {
                Ok(()) => (true, false),
                Err(e) if e.kind() == ErrorKind::StaleVersion => {
                    first_err = Some(describe(&e));
                    (true, true)
                }
                Err(e) if e.kind() == ErrorKind::LimitExceeded => {
                    let msg = format!(
                        "Could not register write token for {}: active server grant limit reached ({})",
                        short(peer),
                        describe(&e)
                    );
                    self.ui.log(msg.clone());
                    self.ui.notify(msg);
                    first_err = Some(describe(&e));
                    break;
                }
                Err(e) => {
                    self.check_protocol_error(ProtocolRpcScope::CoreV3, &e);
                    first_err = Some(describe(&e));
                    break;
                }
            };
            if remove {
                let mut guard = self.lock_inner().await;
                if !self.is_live(vgen) {
                    return GrantFlushOutcome::Completed { attempted_rpc };
                }
                let mut active_restaged = false;
                if let Some(inner) = guard.as_mut() {
                    let still_pending = inner
                        .contacts
                        .iter()
                        .find(|c| c.peer == *peer)
                        .is_some_and(|c| {
                            c.session.pending_register_grants().iter().any(|g| {
                                g.token_hash == grant.token_hash
                                    && g.grant_version == grant.grant_version
                            })
                        });
                    let is_active = reconcile_active_stale
                        && still_pending
                        && inner
                            .contacts
                            .iter()
                            .find(|c| c.peer == *peer)
                            .and_then(|c| c.session.active_inbound_token_hash())
                            == Some(grant.token_hash);
                    if is_active {
                        if inner
                            .stage_write_token_grant(peer, grant.token_hash, true)
                            .is_ok()
                        {
                            active_restaged = true;
                            let _ = inner.save_state().await;
                        }
                    } else {
                        let removed = inner.contact(peer).is_some_and(|contact| {
                            contact
                                .session
                                .remove_pending_grant(&grant.token_hash, grant.grant_version)
                        });
                        if reconcile_active_stale {
                            first_err = None;
                        }
                        if removed {
                            let _ = inner.save_state().await;
                        }
                    }
                }
                if active_restaged {
                    break;
                }
            }
        }
        if is_cancelled() {
            return GrantFlushOutcome::Cancelled { attempted_rpc };
        }
        match first_err {
            Some(err) => GrantFlushOutcome::Error { err, attempted_rpc },
            None => GrantFlushOutcome::Completed { attempted_rpc },
        }
    }

    /// Register a single non-pinned (`pin_active = false`) write-token grant (used by Bob to
    /// authorize Alice's Flight-3 `HandshakeConfirm` before transmitting Flight 2).
    ///
    /// Revalidates that `handshake_id` is still pending before signing and on `StaleVersion`
    /// bumps + persists a fresh monotonic `grant_version` once before retrying instead of
    /// silently treating a rejected registration as success.
    ///
    /// When `non_blocking` is `true` and `grant_sync_lock` is already held (e.g. a concurrent
    /// `start_chat` is paused mid-RPC), returns `Ok(false)` without blocking so the caller can
    /// defer Flight-2 delivery to the next sync cycle without deadlocking.
    pub(super) async fn register_ephemeral_write_token(
        &self,
        vgen: u64,
        peer: &AccountId,
        handshake_id: &[u8; HANDSHAKE_ID_LENGTH],
        token_hash: &[u8; WRITE_TOKEN_HASH_LENGTH],
        grant_version: u64,
        non_blocking: bool,
    ) -> Result<bool, String> {
        if !self.is_live(vgen) {
            return Ok(false);
        }
        let mut grant_guard = if non_blocking {
            let Some(g) = self.grant_sync_lock.try_lock() else {
                return Ok(false);
            };
            Some(g)
        } else {
            Some(self.grant_sync_lock.lock().await)
        };
        if !self.is_live(vgen) {
            return Ok(false);
        }
        let mut current_version = grant_version;
        let mut retried_stale = false;
        let mut resigned = false;
        let mut renewed = false;
        loop {
            let next = {
                let guard = self.lock_inner().await;
                if !self.is_live(vgen) {
                    return Ok(false);
                }
                let Some(inner) = guard.as_ref() else {
                    return Ok(false);
                };
                if inner
                    .client
                    .pending_inbound_challenge_by_id(handshake_id)
                    .is_none()
                {
                    return Ok(false);
                }
                let peer_slot_id = inner.client.peer_slot_id(peer);
                let has_pending_revoke = inner
                    .state
                    .pending_revokes
                    .iter()
                    .any(|r| r.peer_slot_id.as_slice() == peer_slot_id.as_slice());
                if has_pending_revoke {
                    None
                } else {
                    match inner.client.sign_register_write_token_v3(
                        &inner.audience,
                        peer,
                        token_hash,
                        current_version,
                        false,
                    ) {
                        Ok(req) => Some((inner.server.clone(), req)),
                        Err(e) => {
                            if e.kind() == ErrorKind::ClockSkew {
                                self.warn_clock_skew(inner.client.clock().offset_ms());
                            }
                            return Err(describe(&e));
                        }
                    }
                }
            };
            let Some((server, request)) = next else {
                self.flush_pending_revoke_for_peer_locked(vgen, peer, &mut grant_guard)
                    .await?;
                continue;
            };
            let res = Fetch::client(&server)
                .register_write_token_v3(request.clone())
                .await
                .map(|_| ())
                .map_err(session::Error::from);
            if !self.is_live(vgen) {
                return Ok(false);
            }
            match res {
                Ok(()) => return Ok(true),
                Err(e) if e.kind() == ErrorKind::StaleVersion && !retried_stale => {
                    retried_stale = true;
                    let mut guard = self.lock_inner().await;
                    if !self.is_live(vgen) {
                        return Ok(false);
                    }
                    let Some(inner) = guard.as_mut() else {
                        return Ok(false);
                    };
                    let Some(bumped) = inner
                        .client
                        .bump_inbound_challenge_grant_version(handshake_id)
                        .map_err(|err| describe(&err))?
                    else {
                        return Ok(false);
                    };
                    inner.save_state().await.map_err(|err| describe(&err))?;
                    if !self.is_live(vgen) {
                        return Ok(false);
                    }
                    current_version = bumped;
                    continue;
                }
                Err(e) if e.needs_resign() && !resigned => {
                    resigned = true;
                    match self
                        .plan_cert_recovery_without_rotating(vgen, &e, request.cert_seq)
                        .await
                    {
                        Ok(CertRecoveryNeed::ResignReady) => continue,
                        Ok(CertRecoveryNeed::RotateThenRetry(reason)) => {
                            drop(grant_guard.take());
                            self.rotate_operational_key_for_reason(reason).await?;
                            if !self.is_live(vgen) {
                                return Ok(false);
                            }
                            grant_guard = Some(self.grant_sync_lock.lock().await);
                            continue;
                        }
                        Err(err) => return Err(err),
                    }
                }
                Err(e) if e.needs_cert_renewal() && !renewed => {
                    renewed = true;
                    match self
                        .plan_cert_recovery_without_rotating(vgen, &e, request.cert_seq)
                        .await
                    {
                        Ok(CertRecoveryNeed::ResignReady) => continue,
                        Ok(CertRecoveryNeed::RotateThenRetry(reason)) => {
                            drop(grant_guard.take());
                            self.rotate_operational_key_for_reason(reason).await?;
                            if !self.is_live(vgen) {
                                return Ok(false);
                            }
                            grant_guard = Some(self.grant_sync_lock.lock().await);
                            continue;
                        }
                        Err(err) => return Err(err),
                    }
                }
                Err(e) => {
                    self.check_protocol_error(ProtocolRpcScope::CoreV3, &e);
                    return Err(describe(&e));
                }
            }
        }
    }

    /// Flush staged `RegisterWriteTokenV3` grants across all contacts without holding `self.inner`
    /// across network RPCs.
    pub(super) async fn flush_pending_grants(&self) -> Result<(), String> {
        let vgen = self.vault_gen();
        let peers: Vec<AccountId> = {
            let guard = self.lock_inner().await;
            if !self.is_live(vgen) {
                return Ok(());
            }
            let Some(inner) = guard.as_ref() else {
                return Ok(());
            };
            inner
                .contacts
                .iter()
                .filter(|c| {
                    !c.state.provisional
                        && !c.state.request
                        && !c.session.pending_register_grants().is_empty()
                })
                .map(|c| c.peer)
                .collect()
        };
        let mut first_err: Option<String> = None;
        for peer in peers {
            if !self.is_live(vgen) {
                return Ok(());
            }
            if let Err(e) = self.flush_pending_grants_for_peer(&peer).await {
                first_err.get_or_insert(e);
            }
        }
        match first_err {
            Some(e) => Err(e),
            None => Ok(()),
        }
    }

    /// Flush any pending `RevokeWriteTokenV3` targeting `peer`'s slot while holding
    /// `self.grant_sync_lock` (releasing it around any cert rotation to preserve the Lock DAG).
    async fn flush_pending_revoke_for_peer_locked<'a>(
        &'a self,
        vgen: u64,
        peer: &AccountId,
        grant_guard: &mut Option<futures_util::lock::MutexGuard<'a, ()>>,
    ) -> Result<(), String> {
        loop {
            if !self.is_live(vgen) {
                return Ok(());
            }
            let next = {
                let guard = self.lock_inner().await;
                if !self.is_live(vgen) {
                    return Ok(());
                }
                let Some(inner) = guard.as_ref() else {
                    return Ok(());
                };
                let slot_id = inner.client.peer_slot_id(peer);
                let Some(revoke) = inner
                    .state
                    .pending_revokes
                    .iter()
                    .find(|r| r.peer_slot_id.as_slice() == slot_id.as_slice())
                    .cloned()
                else {
                    return Ok(());
                };
                match inner.client.sign_revoke_write_token_v3(
                    &inner.audience,
                    &slot_id,
                    None,
                    revoke.min_grant_version,
                ) {
                    Ok(request) => (inner.server.clone(), revoke, request),
                    Err(e) => {
                        if e.kind() == ErrorKind::ClockSkew {
                            self.warn_clock_skew(inner.client.clock().offset_ms());
                        }
                        return Err(describe(&e));
                    }
                }
            };
            let (server, revoke, mut request) = next;
            let mut resigned = false;
            let mut renewed = false;
            let rpc_res: session::Result<_> = loop {
                let res = Fetch::client(&server)
                    .revoke_write_token_v3(request.clone())
                    .await
                    .map_err(session::Error::from);
                if !self.is_live(vgen) {
                    return Ok(());
                }
                match res {
                    Err(e) if e.needs_resign() && !resigned => {
                        resigned = true;
                        match self
                            .plan_cert_recovery_without_rotating(vgen, &e, request.cert_seq)
                            .await
                        {
                            Ok(CertRecoveryNeed::ResignReady) => {}
                            Ok(CertRecoveryNeed::RotateThenRetry(reason)) => {
                                drop(grant_guard.take());
                                if self
                                    .rotate_operational_key_for_reason(reason)
                                    .await
                                    .is_err()
                                {
                                    break Err(e);
                                }
                                if !self.is_live(vgen) {
                                    return Ok(());
                                }
                                *grant_guard = Some(self.grant_sync_lock.lock().await);
                            }
                            Err(_) => break Err(e),
                        }
                        let guard = self.lock_inner().await;
                        if !self.is_live(vgen) {
                            return Ok(());
                        }
                        if let Some(inner) = guard.as_ref()
                            && let Ok(next_req) =
                                inner.client.resign_revoke_write_token_v3(&request)
                        {
                            request = next_req;
                            continue;
                        }
                        break Err(e);
                    }
                    Err(e) if e.needs_cert_renewal() && !renewed => {
                        renewed = true;
                        match self
                            .plan_cert_recovery_without_rotating(vgen, &e, request.cert_seq)
                            .await
                        {
                            Ok(CertRecoveryNeed::ResignReady) => {}
                            Ok(CertRecoveryNeed::RotateThenRetry(reason)) => {
                                drop(grant_guard.take());
                                if self
                                    .rotate_operational_key_for_reason(reason)
                                    .await
                                    .is_err()
                                {
                                    break Err(e);
                                }
                                if !self.is_live(vgen) {
                                    return Ok(());
                                }
                                *grant_guard = Some(self.grant_sync_lock.lock().await);
                            }
                            Err(_) => break Err(e),
                        }
                        let guard = self.lock_inner().await;
                        if !self.is_live(vgen) {
                            return Ok(());
                        }
                        if let Some(inner) = guard.as_ref()
                            && let Ok(next_req) =
                                inner.client.resign_revoke_write_token_v3(&request)
                        {
                            request = next_req;
                            continue;
                        }
                        break Err(e);
                    }
                    other => break other,
                }
            };
            if !self.is_live(vgen) {
                return Ok(());
            }
            match rpc_res {
                Ok(_) => {}
                Err(e) if e.kind() == ErrorKind::NotFound => {}
                Err(e) => {
                    self.check_protocol_error(ProtocolRpcScope::CoreV3, &e);
                    return Err(describe(&e));
                }
            }
            let mut guard = self.lock_inner().await;
            if !self.is_live(vgen) {
                return Ok(());
            }
            let Some(inner) = guard.as_mut() else {
                return Ok(());
            };
            if let Some(pos) = inner.state.pending_revokes.iter().position(|r| {
                r.peer_slot_id == revoke.peer_slot_id
                    && r.min_grant_version <= revoke.min_grant_version
            }) {
                inner.state.pending_revokes.remove(pos);
                inner.save_state().await.map_err(|e| describe(&e))?;
            }
        }
    }

    /// Flush durably staged `RevokeWriteTokenV3` entries from `AppState.pending_revokes` without
    /// holding `self.inner` across network RPCs.
    pub(super) async fn flush_pending_revokes(&self) -> Result<(), String> {
        let vgen = self.vault_gen();
        let mut grant_guard = Some(self.grant_sync_lock.lock().await);
        loop {
            if !self.is_live(vgen) {
                return Ok(());
            }
            let next = {
                let mut guard = self.lock_inner().await;
                if !self.is_live(vgen) {
                    return Ok(());
                }
                let Some(inner) = guard.as_mut() else {
                    return Ok(());
                };
                let Some(revoke) = inner.state.pending_revokes.first().cloned() else {
                    return Ok(());
                };
                let Ok(slot_id) = <[u8; 32]>::try_from(revoke.peer_slot_id.as_slice()) else {
                    inner.state.pending_revokes.remove(0);
                    let _ = inner.save_state().await;
                    continue;
                };
                match inner.client.sign_revoke_write_token_v3(
                    &inner.audience,
                    &slot_id,
                    None,
                    revoke.min_grant_version,
                ) {
                    Ok(request) => (inner.server.clone(), revoke, request),
                    Err(e) => {
                        if e.kind() == ErrorKind::ClockSkew {
                            self.warn_clock_skew(inner.client.clock().offset_ms());
                        }
                        return Err(describe(&e));
                    }
                }
            };
            let (server, revoke, mut request) = next;
            let mut resigned = false;
            let mut renewed = false;
            let rpc_res: session::Result<_> = loop {
                let res = Fetch::client(&server)
                    .revoke_write_token_v3(request.clone())
                    .await
                    .map_err(session::Error::from);
                if !self.is_live(vgen) {
                    return Ok(());
                }
                match res {
                    Err(e) if e.needs_resign() && !resigned => {
                        resigned = true;
                        match self
                            .plan_cert_recovery_without_rotating(vgen, &e, request.cert_seq)
                            .await
                        {
                            Ok(CertRecoveryNeed::ResignReady) => {}
                            Ok(CertRecoveryNeed::RotateThenRetry(reason)) => {
                                drop(grant_guard.take());
                                if self
                                    .rotate_operational_key_for_reason(reason)
                                    .await
                                    .is_err()
                                {
                                    break Err(e);
                                }
                                if !self.is_live(vgen) {
                                    return Ok(());
                                }
                                grant_guard = Some(self.grant_sync_lock.lock().await);
                            }
                            Err(_) => break Err(e),
                        }
                        let guard = self.lock_inner().await;
                        if !self.is_live(vgen) {
                            return Ok(());
                        }
                        if let Some(inner) = guard.as_ref()
                            && let Ok(next_req) =
                                inner.client.resign_revoke_write_token_v3(&request)
                        {
                            request = next_req;
                            continue;
                        }
                        break Err(e);
                    }
                    Err(e) if e.needs_cert_renewal() && !renewed => {
                        renewed = true;
                        match self
                            .plan_cert_recovery_without_rotating(vgen, &e, request.cert_seq)
                            .await
                        {
                            Ok(CertRecoveryNeed::ResignReady) => {}
                            Ok(CertRecoveryNeed::RotateThenRetry(reason)) => {
                                drop(grant_guard.take());
                                if self
                                    .rotate_operational_key_for_reason(reason)
                                    .await
                                    .is_err()
                                {
                                    break Err(e);
                                }
                                if !self.is_live(vgen) {
                                    return Ok(());
                                }
                                grant_guard = Some(self.grant_sync_lock.lock().await);
                            }
                            Err(_) => break Err(e),
                        }
                        let guard = self.lock_inner().await;
                        if !self.is_live(vgen) {
                            return Ok(());
                        }
                        if let Some(inner) = guard.as_ref()
                            && let Ok(next_req) =
                                inner.client.resign_revoke_write_token_v3(&request)
                        {
                            request = next_req;
                            continue;
                        }
                        break Err(e);
                    }
                    other => break other,
                }
            };
            if !self.is_live(vgen) {
                return Ok(());
            }
            match rpc_res {
                Ok(_) => {}
                Err(e) if e.kind() == ErrorKind::NotFound => {}
                Err(e) => {
                    self.check_protocol_error(ProtocolRpcScope::CoreV3, &e);
                    return Err(describe(&e));
                }
            }
            let mut guard = self.lock_inner().await;
            if !self.is_live(vgen) {
                return Ok(());
            }
            let Some(inner) = guard.as_mut() else {
                return Ok(());
            };
            if let Some(pos) = inner.state.pending_revokes.iter().position(|r| {
                r.peer_slot_id == revoke.peer_slot_id
                    && r.min_grant_version <= revoke.min_grant_version
            }) {
                inner.state.pending_revokes.remove(pos);
                inner.save_state().await.map_err(|e| describe(&e))?;
            }
        }
    }

    /// Whether the user is here: the page shown and in focus, or hidden for less than
    /// [`HIDDEN_GRACE`], or out of focus for less than [`UNFOCUSED_GRACE`].
    pub(super) fn present(&self) -> bool {
        if self.shutting_down.get() || crate::glue::lock_released() {
            return false;
        }
        if self.has_active_or_ringing_call() {
            self.away_since.set(None);
            if self.ui.away.get_untracked() {
                self.ui.away.set(false);
            }
            return true;
        }
        let document = document();
        let grace = if document.hidden() {
            Some(HIDDEN_GRACE)
        } else if !document.has_focus().unwrap_or(true) {
            Some(UNFOCUSED_GRACE)
        } else {
            None
        };
        let present = match grace {
            Some(grace) => {
                let now = monotonic_now_ms();
                let since = *self.away_since.get().get_or_insert(now);
                self.away_since.set(Some(since));
                now.saturating_sub(since) < grace
            }
            None => {
                self.away_since.set(None);
                true
            }
        };
        if self.ui.away.get_untracked() == present {
            self.ui.away.set(!present);
        }
        present
    }

    /// Sync until the page goes.
    pub(super) fn run(self: Rc<Self>, vgen: u64) {
        spawn_local(async move {
            let mut delay = POLL_FAST;
            loop {
                if !self.is_live(vgen) {
                    return;
                }
                let asked = self.ui.syncing.get_untracked();
                let active = self.sync().await;
                if !self.is_live(vgen) {
                    return;
                }
                if asked {
                    self.ui.syncing.set(false);
                }
                delay = if self.ui.live.get_untracked()
                    || self.ui.update_required.with_untracked(Option::is_some)
                {
                    POLL_LIVE
                } else if active {
                    POLL_FAST
                } else {
                    (delay * 3 / 2).min(POLL_SLOW)
                };
                let mut waited = 0;
                let mut was_present = self.present();
                loop {
                    if !self.is_live(vgen) {
                        return;
                    }
                    if self.queue.take_wake() {
                        delay = POLL_FAST;
                        break;
                    }
                    let present = self.present();
                    if present && !was_present {
                        delay = POLL_FAST;
                        break;
                    }
                    was_present = present;
                    if waited >= if present { delay } else { delay.max(POLL_AWAY) } {
                        break;
                    }
                    sleep(POLL_STEP).await;
                    waited += POLL_STEP;
                }
            }
        });
    }

    /// Subscribe to `notify.v3` notifications while the user is here, waiting for `notify_key_gen > 0`
    /// (first `PublishV3` commit), suspending immediately on sign-out, preserving exponential
    /// jittered backoff across failed and short-lived sockets, rate-limiting manifest
    /// reconciliation independently, and maintaining an unstarved away-check timer.
    pub(super) fn listen(self: Rc<Self>, vgen: u64) {
        spawn_local(async move {
            let mut backoff = WsReconnectPolicy::new();
            loop {
                if !self.is_live(vgen) {
                    return;
                }
                if self.ui.update_required.with_untracked(Option::is_some) {
                    self.ui.live.set(false);
                    return;
                }
                while !self.present() || self.startup.is_notify_suspended_signed_out() {
                    if !self.is_live(vgen) {
                        return;
                    }
                    if self.ui.update_required.with_untracked(Option::is_some) {
                        self.ui.live.set(false);
                        return;
                    }
                    if self.startup.is_notify_suspended_signed_out() {
                        let resumed = self.startup.wait_notify_resumed();
                        let _ = select(resumed, Box::pin(sleep(AWAY_CHECK))).await;
                    } else {
                        sleep(AWAY_CHECK).await;
                    }
                }
                if !self.is_live(vgen) {
                    return;
                }
                enum ListenAcquire {
                    Wait,
                    WaitNotifyKey,
                    Ready {
                        signs_in_here: bool,
                        notify_key_gen: u64,
                        open_sign_out_gen: u64,
                        subscribed: Result<Subscription, String>,
                    },
                }
                let acquired = {
                    let mut guard = self.lock_inner().await;
                    if !self.is_live(vgen) {
                        return;
                    }
                    if self.ui.update_required.with_untracked(Option::is_some) {
                        self.ui.live.set(false);
                        return;
                    }
                    // Revalidate temporary suspension/presence AFTER acquiring `inner` and BEFORE
                    // opening a WebSocket so sign-out or backgrounding during lock wait never opens
                    // a socket or terminates the listener task.
                    if !self.present() || self.startup.is_notify_suspended_signed_out() {
                        ListenAcquire::Wait
                    } else {
                        let Some(inner) = guard.as_mut() else {
                            return;
                        };
                        let notify_key_gen = inner.client.notify_key_gen();
                        if notify_key_gen == 0 {
                            ListenAcquire::WaitNotifyKey
                        } else {
                            let signs_in_here = same_server(&inner.server, &origin());
                            let open_sign_out_gen = self.startup.sign_out_gen();
                            let subscribed = inner
                                .client
                                .subscription_for_audience(&inner.audience)
                                .map_err(|e| describe(&e))
                                .and_then(|request| Subscription::open(&inner.server, &request));
                            ListenAcquire::Ready {
                                signs_in_here,
                                notify_key_gen,
                                open_sign_out_gen,
                                subscribed,
                            }
                        }
                    }
                };
                if !self.is_live(vgen) {
                    return;
                }
                let (signs_in_here, notify_key_gen, open_sign_out_gen, subscribed) = match acquired
                {
                    ListenAcquire::Wait => continue,
                    ListenAcquire::WaitNotifyKey => {
                        // Wait for the initial `PublishV3` to commit and issue `notify_key_gen >= 1`.
                        sleep(AWAY_CHECK).await;
                        continue;
                    }
                    ListenAcquire::Ready {
                        signs_in_here,
                        notify_key_gen,
                        open_sign_out_gen,
                        subscribed,
                    } => (signs_in_here, notify_key_gen, open_sign_out_gen, subscribed),
                };
                let left_flag = Rc::new(Cell::new(false));
                let mut rotated_target_gen: Option<u64> = None;
                let mut opened_at: Option<u64> = None;
                match subscribed {
                    Ok(mut subscription) => {
                        let close_handle = subscription.close_handle();
                        *self.ws_close.borrow_mut() = Some(close_handle.clone());
                        let _clear_ws = scopeguard::guard((), |()| {
                            *self.ws_close.borrow_mut() = None;
                        });
                        if !self.is_live(vgen) {
                            return;
                        }
                        if self.ui.update_required.with_untracked(Option::is_some) {
                            self.ui.live.set(false);
                            return;
                        }
                        if !self.present() || self.startup.is_notify_suspended_signed_out() {
                            close_handle.close();
                            backoff.reset_backoff();
                            continue;
                        }
                        // Independent presence/update/sign-out watchdog task: checks `AWAY_CHECK`
                        // even while `subscription.next()` has continuous frames or `self.notified()`
                        // is paging through mailbox fetches, closing the socket immediately on away,
                        // update-required, or sign-out.
                        let watchdog_cancel = crate::util::CancelSignal::default();
                        {
                            let watchdog_engine = self.clone();
                            let watchdog_stop = watchdog_cancel.clone();
                            let watchdog_left = Rc::clone(&left_flag);
                            let watchdog_close = close_handle.clone();
                            spawn_local(async move {
                                loop {
                                    match select(
                                        Box::pin(watchdog_stop.cancelled()),
                                        Box::pin(sleep(AWAY_CHECK)),
                                    )
                                    .await
                                    {
                                        Either::Left(_) => return,
                                        Either::Right(_) => {}
                                    }
                                    if !watchdog_engine.is_live(vgen)
                                        || watchdog_engine
                                            .ui
                                            .update_required
                                            .with_untracked(Option::is_some)
                                    {
                                        watchdog_close.close();
                                        return;
                                    }
                                    if !watchdog_engine.present()
                                        || watchdog_engine.startup.is_notify_suspended_signed_out()
                                    {
                                        watchdog_left.set(true);
                                        watchdog_close.close();
                                        return;
                                    }
                                }
                            });
                        }
                        let _stop_watchdog = scopeguard::guard(watchdog_cancel, |sig| {
                            sig.cancel();
                        });
                        loop {
                            if !self.is_live(vgen) {
                                return;
                            }
                            if self.ui.update_required.with_untracked(Option::is_some) {
                                self.ui.live.set(false);
                                return;
                            }
                            match subscription.next().await {
                                _ if !self.is_live(vgen) => return,
                                Event::Open => {
                                    opened_at = Some(crate::util::monotonic_now_ms());
                                    self.ui.live.set(true);
                                    if signs_in_here {
                                        self.on_origin_auth_proven_async(vgen, open_sign_out_gen)
                                            .await;
                                        if !self.is_live(vgen) {
                                            return;
                                        }
                                    }
                                    self.wake();
                                }
                                Event::Notification(notification) => {
                                    if let Some(notify_v3::Event::NotifyKeyRotated(reported_gen)) =
                                        notification.event
                                    {
                                        if reported_gen > notify_key_gen {
                                            rotated_target_gen = Some(reported_gen);
                                            break;
                                        }
                                        continue;
                                    }
                                    self.notified(notification).await;
                                }
                                Event::Closed => break,
                            }
                        }
                    }
                    Err(e) if self.is_live(vgen) => self
                        .ui
                        .log(format!("cannot subscribe to notifications: {e}")),
                    Err(_) => return,
                }
                // Capture disconnect timestamp immediately BEFORE manifest reconciliation or `/auth`
                // probes so reconciliation latency never counts toward WebSocket stability.
                let closed_at = crate::util::monotonic_now_ms();
                if !self.is_live(vgen) {
                    return;
                }
                let was_live = self.ui.live.get_untracked();
                self.ui.live.set(false);
                if self.ui.update_required.with_untracked(Option::is_some) {
                    return;
                }
                if self.startup.is_notify_suspended_signed_out() {
                    backoff.reset_backoff();
                    continue;
                }
                if left_flag.get() {
                    backoff.on_clean_away(opened_at, closed_at);
                    continue;
                }
                if was_live && self.is_live(vgen) {
                    self.wake();
                }

                // Determine whether to rate-limit-reconcile own manifest or probe `/auth`.
                let mut key_advanced = false;
                let ever_opened = opened_at.is_some();
                let should_reconcile =
                    backoff.should_reconcile(rotated_target_gen.is_some(), !ever_opened, closed_at);
                if should_reconcile && self.is_live(vgen) {
                    backoff.record_reconcile_attempt(closed_at);
                    if let Ok(ReconcileOutcome::RotationRequired {
                        server_cert_seq,
                        needs_new_spk_generation,
                        ..
                    }) = self.reconcile_own_manifest_only(vgen).await
                    {
                        let _ = self
                            .rotate_operational_key_for_reason(CertRotationReason::ServerAhead {
                                server_cert_seq,
                                force_new_generation: needs_new_spk_generation,
                            })
                            .await;
                    }
                    if !self.is_live(vgen) {
                        return;
                    }
                    let current_key_gen = {
                        let guard = self.lock_inner().await;
                        if !self.is_live(vgen) {
                            return;
                        }
                        guard
                            .as_ref()
                            .map_or(notify_key_gen, |inner| inner.client.notify_key_gen())
                    };
                    key_advanced = current_key_gen > notify_key_gen;
                }

                if !ever_opened
                    && signs_in_here
                    && backoff.should_probe_auth(crate::util::monotonic_now_ms())
                {
                    backoff.record_auth_probe(crate::util::monotonic_now_ms());
                    let probe_auth_epoch = self.startup.origin_auth_epoch();
                    if matches!(self.check_signed_in().await, Ok(None))
                        && self.is_live(vgen)
                        && self
                            .startup
                            .suspend_notify_signed_out_if_auth_unchanged(probe_auth_epoch)
                    {
                        backoff.reset_backoff();
                        continue;
                    }
                    if !self.is_live(vgen) {
                        return;
                    }
                }

                let sleep_ms = backoff.finish_attempt(opened_at, closed_at, key_advanced);
                if let Some(delay_ms) = sleep_ms {
                    let jittered = crate::util::jittered_delay_ms(
                        delay_ms,
                        RESUBSCRIBE_MIN as u64,
                        RESUBSCRIBE_MAX as u64,
                    );
                    let delay_i32 = i32::try_from(jittered).unwrap_or(RESUBSCRIBE_MAX);
                    sleep(delay_i32).await;
                    if !self.is_live(vgen) {
                        return;
                    }
                }
            }
        });
    }

    /// Fetch what sender-blind `notify.v3` notification says arrived; if that fails, sync soon.
    async fn notified(&self, notification: Notification) {
        let vgen = self.vault_gen();
        if !self.is_live(vgen) {
            return;
        }
        let fetched = match notification.event {
            Some(notify_v3::Event::Message(true)) => match self.receive_mailbox().await {
                Ok(affected_peers) => {
                    for peer in affected_peers {
                        if !self.is_live(vgen) {
                            return;
                        }
                        self.clear_approval_backoff(&peer);
                        #[cfg(target_arch = "wasm32")]
                        self.schedule_peer_flush(vgen, peer);
                        #[cfg(not(target_arch = "wasm32"))]
                        {
                            let _ = self.flush_background(&peer).await;
                        }
                    }
                    Ok(())
                }
                Err(e) => Err(e),
            },
            Some(notify_v3::Event::InitialMessage(true)) => {
                match self.take_initial_messages().await {
                    Ok(true) => {
                        if self.is_live(vgen) {
                            self.wake();
                        }
                        Ok(())
                    }
                    Ok(false) => Ok(()),
                    Err(e) => Err(e),
                }
            }
            _ => return,
        };
        if fetched.is_err() && self.is_live(vgen) {
            self.wake();
        }
    }

    /// Sync soon.
    pub fn wake(&self) {
        if !self.shutting_down.get() && !crate::glue::lock_released() {
            self.queue.request_wake();
        }
    }

    /// Sync now, as asked on the page, clearing per-peer approval backoff and showing it until done.
    pub fn sync_now(&self) {
        if self.shutting_down.get() || crate::glue::lock_released() {
            return;
        }
        self.queue.clear_all_approval_backoffs();
        self.ui.syncing.set(true);
        self.wake();
    }

    /// Query `GetServerInfoV3` verifying `server_id == normalize(expected_audience)` and
    /// `protocol_version == 3`, releasing `self.inner` across the network RPC.
    pub(super) async fn refresh_server_info(&self) {
        let vgen = self.vault_gen();
        let (server, audience) = {
            let guard = self.lock_inner().await;
            if !self.is_live(vgen) {
                return;
            }
            let Some(inner) = guard.as_ref() else {
                return;
            };
            (inner.server.clone(), inner.audience.clone())
        };
        let info_res = session::check_server_info_v3_with(&Fetch::client(&server), &audience).await;
        if !self.is_live(vgen) {
            return;
        }
        match info_res {
            Ok(_) => {
                let guard = self.lock_inner().await;
                if let Some(inner) = guard.as_ref()
                    && !inner.client.clock().is_drift_exceeded()
                {
                    self.startup.clear_clock_skew_warned();
                }
            }
            Err(e) if should_require_update_for_rpc(ProtocolRpcScope::CoreV3, &e) => {
                self.require_update(describe(&e));
            }
            Err(e) if e.kind() == ErrorKind::DowngradeDetected => {
                self.ui.log(format!(
                    "server identity or protocol version mismatch for {audience}: possible relay impersonation or downgrade"
                ));
                self.ui.notify(format!(
                    "Server identity or protocol version mismatch for {audience}."
                ));
            }
            Err(_) => {}
        }
    }

    /// One round: recover unsaved state, promote waiting uploads after cross-tab sign-in, check
    /// server info, push farewells, flush revocations, take initial messages, renew operational
    /// signing cert at day 50 / publish or refill prekeys, flush write-token grants, receive the
    /// unified mailbox, and flush per-peer outboxes. Returns whether anything happened.
    pub(super) async fn sync(self: &Rc<Self>) -> bool {
        let vgen = self.vault_gen();
        if !self.is_live(vgen) {
            return false;
        }
        let (mut active, mut failure) = match Box::pin(self.recover_local_changes()).await {
            Ok(recovered) => (recovered, None),
            Err(e) => (false, Some(e)),
        };
        if !self.is_live(vgen) {
            return false;
        }
        if self.uploads.restore_needed() {
            self.restore_uploads_from_vault().await;
            if !self.is_live(vgen) {
                return false;
            }
        }
        self.kick_pending_deletes(false).await;
        if !self.is_live(vgen) {
            return false;
        }
        // P2-14: Retry any download/stream-observed `NotFound` gone marks whose local vault
        // commit failed transiently.
        for (gone_peer, gone_index, gone_id, gone_gen) in self.media.pending_gone_marks() {
            if !self.is_live(vgen) {
                return false;
            }
            match self
                .note_gone_by_id_for_gen(&gone_peer, gone_index, &gone_id, gone_gen)
                .await
            {
                Ok(()) => {
                    if self.is_live(vgen) {
                        self.media
                            .clear_pending_gone_mark(&(gone_peer, gone_index, gone_id, gone_gen));
                        active = true;
                    }
                }
                Err(e) => {
                    failure.get_or_insert(e);
                }
            }
        }
        for (
            dl_peer,
            dl_index,
            dl_clock,
            dl_conv_gen,
            verify_fetching,
            allow_fallback,
            expected_id,
            expected_key_hash,
        ) in self.media.pending_download_receipts()
        {
            if !self.is_live(vgen) {
                return false;
            }
            if let Some(fetching) = verify_fetching {
                match self.all_kept(vgen, &fetching).await {
                    super::streaming::AllKept::Complete => {}
                    super::streaming::AllKept::Incomplete => {
                        if self.is_live(vgen) {
                            self.media.clear_pending_download_receipt(
                                &dl_peer,
                                dl_index,
                                dl_clock,
                                dl_conv_gen,
                            );
                        }
                        continue;
                    }
                    super::streaming::AllKept::TransientError => {
                        failure.get_or_insert_with(|| {
                            "could not verify downloaded attachment chunks".to_string()
                        });
                        continue;
                    }
                }
                if !self.is_live(vgen) {
                    return false;
                }
            }
            match self
                .queue_downloaded_for_gen_with_identity(
                    dl_peer,
                    dl_index,
                    dl_clock,
                    Some(dl_conv_gen),
                    allow_fallback,
                    expected_id,
                    expected_key_hash,
                )
                .await
            {
                Ok(queued) => {
                    active |= queued;
                }
                Err(e) => {
                    if e != "no such chat" {
                        failure.get_or_insert(e);
                    }
                }
            }
        }
        if !self.is_live(vgen) {
            return false;
        }
        // Round 8e DR #9: Drain durable overflow download receipts persisted on `ContactState`
        // (surviving page reloads/teardown) as soon as `events.downloaded` has capacity.
        struct DurablePendingReceiptItem {
            peer: AccountId,
            index: u64,
            clock: u64,
            conv_gen: u64,
            expected_id: Option<[u8; 16]>,
            expected_key_hash: Option<[u8; 32]>,
        }
        let durable_pending_receipts: Vec<DurablePendingReceiptItem> = {
            let guard = self.lock_inner().await;
            if !self.is_live(vgen) {
                return false;
            }
            guard
                .as_ref()
                .map(|inner| {
                    let mut out = Vec::new();
                    for c in &inner.contacts {
                        if c.state.pending_download_receipts.is_empty() {
                            continue;
                        }
                        let current_downloaded =
                            c.state.events.as_ref().map_or(0, |e| e.downloaded.len());
                        let room = super::EVENTS_KEPT.saturating_sub(current_downloaded);
                        if room == 0 {
                            continue;
                        }
                        for r in c.state.pending_download_receipts.iter().take(room) {
                            let expected_id = <[u8; 16]>::try_from(r.attachment_id.as_slice()).ok();
                            let expected_key_hash =
                                <[u8; 32]>::try_from(r.key_hash.as_slice()).ok();
                            out.push(DurablePendingReceiptItem {
                                peer: c.peer,
                                index: r.history_index,
                                clock: r.clock,
                                conv_gen: c.state.conversation_gen,
                                expected_id,
                                expected_key_hash,
                            });
                        }
                    }
                    out
                })
                .unwrap_or_default()
        };
        for item in durable_pending_receipts {
            if !self.is_live(vgen) {
                return false;
            }
            match self
                .queue_downloaded_for_gen_with_identity(
                    item.peer,
                    item.index,
                    item.clock,
                    Some(item.conv_gen),
                    true,
                    item.expected_id,
                    item.expected_key_hash,
                )
                .await
            {
                Ok(queued) => {
                    active |= queued;
                }
                Err(e) => {
                    if e != "no such chat" {
                        failure.get_or_insert(e);
                    }
                }
            }
        }
        if !self.is_live(vgen) {
            return false;
        }
        if self.startup.can_sign_in_here() && self.has_latched_sign_in_wait() {
            let sign_out_gen = self.startup.sign_out_gen();
            if let Ok(Some(_)) = self.check_signed_in().await {
                if !self.is_live(vgen) {
                    return false;
                }
                if self
                    .on_origin_auth_proven_async_no_wake(vgen, sign_out_gen)
                    .await
                {
                    if !self.is_live(vgen) {
                        return false;
                    }
                    active = true;
                }
            } else if !self.is_live(vgen) {
                return false;
            }
        }
        if self.uploads.start_waiting_needed()
            && !self.uploads.waiting_uploads_wait_sign_in()
            && crate::util::monotonic_now_ms() >= self.uploads.start_waiting_backoff_until_ms()
        {
            active |= Box::pin(self.start_waiting_uploads()).await;
            if !self.is_live(vgen) {
                return false;
            }
        }
        self.refresh_server_info().await;
        if !self.is_live(vgen) {
            return false;
        }
        #[cfg(target_arch = "wasm32")]
        self.kick_farewells(vgen);
        #[cfg(not(target_arch = "wasm32"))]
        if let Err(e) = self.say_farewells().await {
            failure.get_or_insert(e);
        }
        if !self.is_live(vgen) {
            return false;
        }
        if let Err(e) = self.flush_pending_revokes().await {
            failure.get_or_insert(e);
        }
        if !self.is_live(vgen) {
            return false;
        }
        self.prune_expired_handshake_state(vgen).await;
        if !self.is_live(vgen) {
            return false;
        }
        let inbox_drained_all = match Box::pin(self.take_initial_messages_with_replayed()).await {
            Ok((taken, _, drained_all)) => {
                active |= taken;
                drained_all
            }
            Err(e) => {
                failure.get_or_insert(e);
                false
            }
        };
        if !self.is_live(vgen) {
            return false;
        }
        match Box::pin(self.flush_pending_inbound_challenges(vgen)).await {
            Ok(sent) => active |= sent,
            Err(e) => {
                failure.get_or_insert(e);
            }
        }
        if !self.is_live(vgen) {
            return false;
        }
        // Silent background operational signing key renewal at day 50 (or pending-cert reconciliation),
        // coalesced with manual clicks via `cert_rotation_lock`.
        let needs_silent_cert_renewal = !self.startup.is_publish_paused() && {
            let guard = self.lock_inner().await;
            self.is_live(vgen)
                && guard.as_ref().is_some_and(|inner| {
                    inner.client.has_pending_cert() || inner.client.needs_cert_renewal()
                })
        };
        if needs_silent_cert_renewal {
            if let Err(e) = Box::pin(self.rotate_operational_key(false, false)).await {
                failure.get_or_insert(e);
            } else {
                active = true;
            }
        }
        if !self.is_live(vgen) {
            return false;
        }
        if let Err(e) = Box::pin(self.publish_with_rotation_gate(false, inbox_drained_all)).await {
            failure.get_or_insert(e);
        }
        if !self.is_live(vgen) {
            return false;
        }
        if let Err(e) = Box::pin(self.flush_pending_grants()).await {
            failure.get_or_insert(e);
        }
        if !self.is_live(vgen) {
            return false;
        }
        #[cfg(target_arch = "wasm32")]
        {
            self.kick_pending_greetings(vgen).await;
            if !self.is_live(vgen) {
                return false;
            }
            match Box::pin(self.receive_mailbox()).await {
                Ok(affected) => {
                    if !affected.is_empty() {
                        active = true;
                        for peer in affected {
                            self.clear_approval_backoff(&peer);
                        }
                    }
                }
                Err(e) => {
                    failure.get_or_insert(e);
                }
            }
            if !self.is_live(vgen) {
                return false;
            }
            for peer in self.actionable_flush_peers(vgen).await {
                if !self.is_live(vgen) {
                    return false;
                }
                if !self.queue.waits_for_sign_in(&peer) && !self.queue.is_approval_backed_off(&peer)
                {
                    self.schedule_peer_flush(vgen, peer);
                }
            }
        }
        #[cfg(not(target_arch = "wasm32"))]
        {
            use futures_util::stream::StreamExt as _;
            const NATIVE_FLUSH_CONCURRENCY: usize = 4;
            let greetings_fut = Box::pin(self.retry_pending_greetings());
            let traffic_fut = Box::pin(async {
                let mut traffic_active = false;
                let mut traffic_err: Option<String> = None;
                match Box::pin(self.receive_mailbox()).await {
                    Ok(affected) => {
                        if !affected.is_empty() {
                            traffic_active = true;
                            for peer in affected {
                                self.clear_approval_backoff(&peer);
                            }
                        }
                    }
                    Err(e) => {
                        traffic_err.get_or_insert(e);
                    }
                }
                if !self.is_live(vgen) {
                    return (traffic_active, traffic_err);
                }
                let peers = self.actionable_flush_peers(vgen).await;
                let mut flush_results = futures_util::stream::iter(
                    peers
                        .into_iter()
                        .map(|peer| async move { self.flush_background(&peer).await }),
                )
                .buffer_unordered(NATIVE_FLUSH_CONCURRENCY);
                while let Some(res) = flush_results.next().await {
                    if !self.is_live(vgen) {
                        break;
                    }
                    match res {
                        Ok(pushed) => traffic_active |= pushed,
                        Err(e) => {
                            traffic_err.get_or_insert(e);
                        }
                    }
                }
                (traffic_active, traffic_err)
            });
            let (greetings_res, (traffic_active, traffic_err)) =
                futures_util::future::join(greetings_fut, traffic_fut).await;
            match greetings_res {
                Ok(retried) => active |= retried,
                Err(e) => {
                    failure.get_or_insert(e);
                }
            }
            active |= traffic_active;
            if let Some(e) = traffic_err {
                failure.get_or_insert(e);
            }
        }
        if self.is_live(vgen) {
            self.kick_pending_deletes(false).await;
        }
        if !self.is_live(vgen) {
            return false;
        }
        match failure {
            None => self.ui.link.set(Link::Synced(now())),
            Some(e) => self.ui.link.set(Link::Offline(e)),
        }
        active
    }

    /// Schedule a single-flight detached farewell drainer on `wasm32`.
    #[cfg(target_arch = "wasm32")]
    fn kick_farewells(&self, vgen: u64) {
        if !self.is_live(vgen) || !self.queue.try_begin_farewells_drain() {
            return;
        }
        let Some(engine) = self.handle.upgrade() else {
            self.queue.end_farewells_drain();
            return;
        };
        spawn_local(async move {
            let _guard = scopeguard::guard((), |()| {
                if engine.is_live(vgen) {
                    engine.queue.end_farewells_drain();
                }
            });
            let mut retried_after_error = false;
            loop {
                if !engine.is_live(vgen) {
                    return;
                }
                if let Err(e) = engine.say_farewells().await {
                    if !engine.is_live(vgen) {
                        return;
                    }
                    if !retried_after_error && engine.queue.take_farewells_dirty() {
                        retried_after_error = true;
                        continue;
                    }
                    engine.ui.link.set(Link::Offline(e));
                    return;
                }
                retried_after_error = false;
                if !engine.is_live(vgen) || !engine.queue.take_farewells_dirty() {
                    return;
                }
            }
        });
    }

    /// Schedule independent per-peer single-flight greeting retry workers on `wasm32`.
    #[cfg(target_arch = "wasm32")]
    async fn kick_pending_greetings(&self, vgen: u64) {
        if !self.is_live(vgen) {
            return;
        }
        let candidates = self.greeting_retry_candidates(vgen).await;
        if !self.is_live(vgen) {
            return;
        }
        for peer in candidates {
            if !self.queue.waits_for_sign_in(&peer) {
                self.schedule_peer_greeting_retry(vgen, peer);
            }
        }
    }

    #[cfg(target_arch = "wasm32")]
    fn schedule_peer_greeting_retry(&self, vgen: u64, peer: AccountId) {
        if !self.is_live(vgen) || !self.queue.try_begin_bg_greeting(peer) {
            return;
        }
        let Some(engine) = self.handle.upgrade() else {
            self.queue.end_bg_greeting(&peer);
            return;
        };
        spawn_local(async move {
            let _guard = scopeguard::guard((), |()| {
                if engine.is_live(vgen) {
                    engine.queue.end_bg_greeting(&peer);
                }
            });
            let mut retried_after_error = false;
            loop {
                if !engine.is_live(vgen) {
                    return;
                }
                match engine.retry_pending_greeting_for_peer(vgen, peer).await {
                    Ok(true) => {
                        retried_after_error = false;
                        if engine.is_live(vgen) {
                            engine.wake();
                        }
                    }
                    Ok(false) => {
                        retried_after_error = false;
                    }
                    Err(e) => {
                        if !engine.is_live(vgen) {
                            return;
                        }
                        if !retried_after_error && engine.queue.take_bg_greeting_dirty(&peer) {
                            retried_after_error = true;
                            continue;
                        }
                        engine.ui.link.set(Link::Offline(e));
                        return;
                    }
                }
                if !engine.is_live(vgen) || !engine.queue.take_bg_greeting_dirty(&peer) {
                    return;
                }
            }
        });
    }

    /// Retry failed writes, join carried/deferred initials outside `self.inner`, and replay
    /// eligible deferred envelopes.
    pub(super) async fn recover_local_changes(&self) -> Result<bool, String> {
        let vgen = self.vault_gen();
        let pending = {
            let mut guard = self.lock_inner().await;
            if !self.is_live(vgen) {
                return Ok(false);
            }
            let Some(inner) = guard.as_mut() else {
                return Ok(false);
            };
            let needs_state_save = inner.needs_save();
            // DR-P2-4: Keep peerless delete staging independent from `inner.needs_save()` so a
            // full delete queue never blocks `ack_pending_inbox_v3()`, and gate standalone
            // promotion retries by capacity + bounded backoff.
            let should_try_promote_peerless = !inner.pending_unsaved_peerless_deletes.is_empty()
                && (needs_state_save
                    || (inner.state.pending_attachment_deletes.len()
                        < super::attachments::machine::HARD_MAX_PENDING_ATTACHMENT_DELETES
                        && crate::util::monotonic_now_ms()
                            >= self.uploads.peerless_promote_backoff_until_ms()));
            let promoted_snapshot = if should_try_promote_peerless {
                super::attachments::delete::promote_unsaved_peerless_deletes_locked(inner)
            } else {
                None
            };
            if needs_state_save || promoted_snapshot.is_some() {
                if let Err(e) = inner.save(&[]).await {
                    if let Some((saved_pending, saved_unsaved)) = promoted_snapshot {
                        inner.state.pending_attachment_deletes = saved_pending;
                        inner.pending_unsaved_peerless_deletes = saved_unsaved;
                        self.uploads.record_peerless_promote_failure();
                    }
                    return Err(describe(&e));
                }
                if promoted_snapshot.is_some() {
                    self.uploads.reset_peerless_promote_backoff();
                }
            }
            if !self.is_live(vgen) {
                return Ok(false);
            }
            let late = std::mem::take(&mut inner.saved_late);
            if std::mem::take(&mut inner.contacts_dirty_late) || !late.is_empty() {
                self.refresh_me(inner);
                if let Some(open) = self.ui.open.get_untracked()
                    && late.contains(&open)
                {
                    self.reconcile_open_chat_read(inner, &open, true).await;
                }
                if !self.is_live(vgen) {
                    return Ok(false);
                }
                self.refresh_contacts(inner);
            }
            inner
                .contacts
                .iter()
                .filter(|c| {
                    !c.state.pending_carried_initials.is_empty()
                        && (c.deferred_carried < c.state.pending_carried_initials.len()
                            || !self.queue.is_carried_backed_off(&c.peer))
                })
                .map(|c| c.peer)
                .collect::<Vec<_>>()
        };

        let mut grant_peers: BTreeSet<AccountId> = BTreeSet::new();
        grant_peers.extend(self.replay_deferred_initials(vgen).await?);
        if !self.is_live(vgen) {
            return Ok(false);
        }
        for peer in &pending {
            if !self.is_live(vgen) {
                return Ok(false);
            }
            let join = self.join_carried(vgen, peer).await?;
            grant_peers.extend(join.grant_peers);
        }
        if !self.is_live(vgen) {
            return Ok(false);
        }
        let (replayed_peers, replay_grants) = self
            .replay_deferred_envelopes(vgen, None, None, None, None)
            .await?;
        grant_peers.extend(replay_grants);
        let recovered = !pending.is_empty() || !replayed_peers.is_empty();
        for peer in grant_peers {
            if !self.is_live(vgen) {
                return Ok(false);
            }
            let _ = self.flush_pending_grants_for_peer(&peer).await;
        }
        Ok(recovered)
    }

    /// Helper invoked after `accept_for_gen` to replay any deferred envelopes for `only_peer`
    /// without holding `self.inner` across sender-cert verification RPCs.
    pub(super) async fn replay_deferred_envelopes_for_peer(
        &self,
        vgen: u64,
        only_peer: Option<&AccountId>,
    ) -> BTreeSet<AccountId> {
        match self
            .replay_deferred_envelopes(vgen, only_peer, None, None, None)
            .await
        {
            Ok((_, grants)) => grants,
            Err(_) => BTreeSet::new(),
        }
    }

    /// Push the messages telling peers that their chats were deleted here, releasing `self.inner`
    /// across each `PushV3` network RPC. Recipient-specific temporary refusals (such as
    /// `MailboxFull`) back off only that recipient while unrelated recipients continue draining.
    pub(super) async fn say_farewells(&self) -> Result<(), String> {
        let vgen = self.vault_gen();
        let mut skipped_recipients: HashSet<Vec<u8>> = HashSet::new();
        let mut first_err: Option<String> = None;
        let mut consecutive_server_errors: usize = 0;
        const MAX_CONSECUTIVE_SERVER_ERRORS: usize = 3;
        loop {
            if !self.is_live(vgen) || self.startup.farewells_wait_sign_in() {
                return match first_err {
                    Some(e) => Err(e),
                    None => Ok(()),
                };
            }
            let next = {
                let mut guard = self.lock_inner().await;
                if !self.is_live(vgen) {
                    return Ok(());
                }
                let Some(inner) = guard.as_mut() else {
                    return Ok(());
                };
                let mut picked = None;
                let mut idx = 0usize;
                let mut dropped_invalid = false;
                while idx < inner.state.farewells.len() {
                    let Some(v3_req) = farewell_push_v3_request(&inner.state.farewells[idx]) else {
                        inner.state.farewells.remove(idx);
                        dropped_invalid = true;
                        continue;
                    };
                    let recip_key = if !v3_req.recipient_account_id.is_empty() {
                        v3_req.recipient_account_id.to_vec()
                    } else {
                        v3_req.write_token.to_vec()
                    };
                    if skipped_recipients.contains(&recip_key)
                        || self.queue.is_farewell_backed_off(&recip_key)
                    {
                        idx += 1;
                        continue;
                    }
                    let farewell = inner.state.farewells[idx].clone();
                    let signs_in_here = same_server(&inner.server, &origin());
                    picked = Some((
                        inner.server.clone(),
                        signs_in_here,
                        recip_key,
                        farewell,
                        v3_req,
                    ));
                    break;
                }
                if dropped_invalid {
                    inner.save_state().await.map_err(|e| describe(&e))?;
                }
                picked
            };
            let Some((server, signs_in_here, recip_key, farewell, v3_req)) = next else {
                return match first_err {
                    Some(e) => Err(e),
                    None => Ok(()),
                };
            };
            let auth_epoch = self.startup.origin_auth_epoch();
            let farewell_sign_out_gen = self.startup.sign_out_gen();
            let pushed: session::Result<()> = Fetch::client_without_refused_hook(&server)
                .push_v3(v3_req)
                .await
                .map(|_| ())
                .map_err(session::Error::from);
            if !self.is_live(vgen) {
                return Ok(());
            }
            let auth_proven = match pushed {
                Ok(()) => {
                    consecutive_server_errors = 0;
                    self.queue.clear_farewell_backoff(&recip_key);
                    signs_in_here
                }
                Err(e) if e.kind() == ErrorKind::SignInRequired && signs_in_here => {
                    if self.startup.origin_auth_epoch() != auth_epoch {
                        continue;
                    }
                    let still_queued = {
                        let guard = self.lock_inner().await;
                        if self.is_live(vgen) && self.startup.origin_auth_epoch() != auth_epoch {
                            drop(guard);
                            continue;
                        }
                        self.is_live(vgen)
                            && guard.as_ref().is_some_and(|inner| {
                                inner
                                    .state
                                    .farewells
                                    .iter()
                                    .any(|f| f.push_v3 == farewell.push_v3)
                            })
                    };
                    if still_queued && self.is_live(vgen) {
                        if self.startup.origin_auth_epoch() != auth_epoch {
                            continue;
                        }
                        self.startup.set_farewells_wait_sign_in(true);
                        self.ask_sign_in_background();
                    }
                    return match first_err {
                        Some(err) => Err(err),
                        None => Ok(()),
                    };
                }
                Err(e) if e.kind() == ErrorKind::MailboxFull || e.kind() == ErrorKind::Server => {
                    if signs_in_here && e.is_server_refusal() {
                        self.on_origin_auth_proven_async(vgen, farewell_sign_out_gen)
                            .await;
                        if !self.is_live(vgen) {
                            return Ok(());
                        }
                    }
                    self.queue.record_farewell_backoff(recip_key.clone());
                    skipped_recipients.insert(recip_key);
                    first_err.get_or_insert_with(|| describe(&e));
                    if e.kind() == ErrorKind::Server {
                        consecutive_server_errors += 1;
                        if consecutive_server_errors >= MAX_CONSECUTIVE_SERVER_ERRORS {
                            return Err(first_err.unwrap_or_else(|| describe(&e)));
                        }
                    }
                    continue;
                }
                Err(e)
                    if e.is_server_refusal()
                        && matches!(
                            e.kind(),
                            ErrorKind::WriteTokenRejected
                                | ErrorKind::LimitExceeded
                                | ErrorKind::Protocol
                                | ErrorKind::SignInRequired
                        ) =>
                {
                    consecutive_server_errors = 0;
                    self.queue.clear_farewell_backoff(&recip_key);
                    self.ui.log(format!(
                        "could not tell a deleted chat's peer of it: {}",
                        describe(&e)
                    ));
                    signs_in_here && e.kind() != ErrorKind::SignInRequired
                }
                Err(e) => {
                    if signs_in_here
                        && e.is_server_refusal()
                        && e.kind() != ErrorKind::SignInRequired
                    {
                        self.on_origin_auth_proven_async(vgen, farewell_sign_out_gen)
                            .await;
                        if !self.is_live(vgen) {
                            return Ok(());
                        }
                    }
                    self.check_protocol_error(ProtocolRpcScope::CoreV3, &e);
                    return Err(describe(&e));
                }
            };
            let mut guard = self.lock_inner().await;
            if !self.is_live(vgen) {
                return Ok(());
            }
            let Some(inner) = guard.as_mut() else {
                return Ok(());
            };
            if auth_proven {
                self.on_origin_auth_proven_locked(vgen, farewell_sign_out_gen, inner);
            }
            if let Some(pos) = inner
                .state
                .farewells
                .iter()
                .position(|f| f.push_v3 == farewell.push_v3)
            {
                inner.state.farewells.remove(pos);
                inner.save_state().await.map_err(|e| describe(&e))?;
            }
        }
    }
}

/// Window (28 days) during which a sender may retry an `UNCERTAIN` greeting or probe a
/// `CONFIRMED` greeting after two peer SPK rotations (`manifest.generation >= target_generation + 2`).
pub(super) const GREETING_AUTO_RECLAIM_WINDOW_MS: u64 = 28 * 24 * 60 * 60 * 1000;

/// Whether a `CONFIRMED` greeting is eligible for a post-2-rotation SPK-eviction probe.
pub(super) fn confirmed_greeting_probe_eligible(state: &ContactState, now_ms: u64) -> bool {
    !state.provisional
        && !state.greeting_delivery_verified
        && state.greeting_target_generation > 0
        && state.greeting_sent_at > 0
        && now_ms.saturating_sub(state.greeting_sent_at) <= GREETING_AUTO_RECLAIM_WINDOW_MS
}

/// Whether an `UNCERTAIN` greeting is still within the server's delivery-tombstone TTL window.
pub(super) fn uncertain_greeting_reclaim_eligible(state: &ContactState, now_ms: u64) -> bool {
    !state.provisional
        && state.greeting_sent_at > 0
        && now_ms.saturating_sub(state.greeting_sent_at) <= GREETING_AUTO_RECLAIM_WINDOW_MS
}

/// Shared post-RPC predicate governing whether `SendInitialV3`'s `StaleVersion` refusal may retire
/// an unreceived session and clear matching `dispatched` markers (`B3-P2-3`).
pub(super) fn greeting_stale_version_reclaim_allowed(
    state: &ContactState,
    promoted_from_unsent: bool,
    was_confirmed_probe: bool,
    now_ms: u64,
) -> bool {
    promoted_from_unsent
        || (was_confirmed_probe && confirmed_greeting_probe_eligible(state, now_ms))
        || (!was_confirmed_probe && uncertain_greeting_reclaim_eligible(state, now_ms))
}

/// Shared predicate for whether `contact` has durable greeting retry, retirement reclamation, or
/// confirmed-greeting probe work eligible at `now_ms`, independent of temporary scheduling backoff
/// (`DR2-P2-5`). Used by both `greeting_retry_candidates` and `Engine::reconcile_peer_sign_in_wait`.
pub(super) fn contact_has_eligible_greeting_work(c: &Contact, now_ms: u64) -> bool {
    !c.state.provisional
        && !c.state.request
        && !c.session.is_known_by_peer()
        && !c.session.has_pending_active_grant()
        && ((c.state.greeting_delivery != GREETING_DELIVERY_CONFIRMED
            && ((!c.session.needs_new_session()
                && (c.state.greeting_delivery == GREETING_DELIVERY_UNSENT
                    || uncertain_greeting_reclaim_eligible(&c.state, now_ms))
                && c.session.pending_initial_request().is_some())
                || (c.session.needs_new_session()
                    && c.state.security_alert == SECURITY_ALERT_NONE)))
            || (c.state.greeting_delivery == GREETING_DELIVERY_CONFIRMED
                && !c.session.needs_new_session()
                && confirmed_greeting_probe_eligible(&c.state, now_ms)
                && c.session.pending_initial_request().is_some()))
}

/// Verified peer manifest summary returned by [`Engine::probe_confirmed_greeting_spk_rotated`].
pub(super) struct SpkRotationProbe {
    pub(super) rotated: bool,
    pub(super) updated_pin: PeerCertPin,
}

impl<V: VaultStore> Engine<V> {
    /// Non-consuming read-only `GetManifestV3` probe checking whether `peer`'s current signed
    /// manifest has rotated at least two generations past `target_generation`.
    #[allow(clippy::too_many_arguments)]
    pub(super) async fn probe_confirmed_greeting_spk_rotated(
        &self,
        server: &str,
        audience: &str,
        peer_root_pk: &RootPublicKey,
        existing_pin: Option<&PeerCertPin>,
        greeting_spk_id: &[u8],
        target_generation: u64,
        clock: &session::ServerClock,
    ) -> Option<SpkRotationProbe> {
        if target_generation == 0 {
            return None;
        }
        let verified = session::get_peer_manifest_v3_with(
            &Fetch::client(server),
            audience,
            peer_root_pk,
            existing_pin,
            clock,
        )
        .await
        .ok()?;
        Some(SpkRotationProbe {
            rotated: verified.manifest.spk_id.as_ref() != greeting_spk_id
                && verified.manifest.generation >= target_generation.saturating_add(2),
            updated_pin: verified.updated_pin,
        })
    }

    async fn greeting_retry_candidates(&self, vgen: u64) -> Vec<AccountId> {
        let now_ms = now();
        let guard = self.lock_inner().await;
        if !self.is_live(vgen) {
            return Vec::new();
        }
        let Some(inner) = guard.as_ref() else {
            return Vec::new();
        };
        inner
            .contacts
            .iter()
            .filter(|c| contact_has_eligible_greeting_work(c, now_ms))
            .map(|c| c.peer)
            .collect()
    }

    /// Lock-free retry of unconfirmed initial greetings (`SendInitialV3`).
    #[cfg(not(target_arch = "wasm32"))]
    pub(super) async fn retry_pending_greetings(&self) -> Result<bool, String> {
        use futures_util::stream::StreamExt as _;
        const GREETING_RETRY_CONCURRENCY: usize = 4;
        let vgen = self.vault_gen();
        if !self.is_live(vgen) {
            return Ok(false);
        }
        let candidates = self.greeting_retry_candidates(vgen).await;
        if !self.is_live(vgen) || candidates.is_empty() {
            return Ok(false);
        }
        let mut results = futures_util::stream::iter(
            candidates
                .into_iter()
                .map(|peer| async move { self.retry_pending_greeting_for_peer(vgen, peer).await }),
        )
        .buffer_unordered(GREETING_RETRY_CONCURRENCY);
        let mut retried_any = false;
        let mut first_err: Option<String> = None;
        while let Some(res) = results.next().await {
            if !self.is_live(vgen) {
                return Ok(false);
            }
            match res {
                Ok(retried) => retried_any |= retried,
                Err(e) => {
                    first_err.get_or_insert(e);
                }
            }
        }
        match first_err {
            Some(e) => Err(e),
            None => Ok(retried_any),
        }
    }

    async fn retry_pending_greeting_for_peer(
        &self,
        vgen: u64,
        peer: AccountId,
    ) -> Result<bool, String> {
        if !self.is_live(vgen) || self.queue.waits_for_sign_in(&peer) {
            return Ok(false);
        }
        let peer_lock = self.queue.peer_flush_lock(&peer);
        let peer_guard = peer_lock.lock().await;
        if !self.is_live(vgen) || self.queue.waits_for_sign_in(&peer) {
            return Ok(false);
        }
        let mut retried_any = false;
        let mut first_err: Option<String> = None;
        {
            enum GreetingRetryAction {
                Skip,
                ReclaimRetired,
                Send(Box<GreetingRetrySend>),
            }
            struct GreetingRetrySend {
                server: String,
                signs_in_here: bool,
                conversation_gen: u64,
                session_id: Option<[u8; HANDSHAKE_ID_LENGTH]>,
                peer_root_pk: RootPublicKey,
                existing_pin: Option<PeerCertPin>,
                req: SendInitialV3Request,
                promoted_from_unsent: bool,
                was_confirmed_probe: bool,
                target_generation: u64,
                audience: String,
                clock: session::ServerClock,
            }
            let action = {
                let mut guard = self.lock_inner().await;
                if !self.is_live(vgen) {
                    return Ok(false);
                }
                let Some(inner) = guard.as_mut() else {
                    return Ok(false);
                };
                let Some(contact) = inner.contacts.iter().find(|c| c.peer == peer) else {
                    return Ok(false);
                };
                if contact.state.provisional
                    || contact.state.request
                    || contact.session.is_known_by_peer()
                    || contact.session.has_pending_active_grant()
                {
                    GreetingRetryAction::Skip
                } else if contact.state.greeting_delivery == GREETING_DELIVERY_CONFIRMED {
                    // Probe/recover confirmed Flight-1 greetings via `pending_initial_request()`
                    // independently of outbox occupancy (queued messages wait while awaiting
                    // Flight 2 and do not carry initials).
                    if !contact.session.needs_new_session()
                        && confirmed_greeting_probe_eligible(&contact.state, now())
                        && !self.queue.is_confirmed_probe_backed_off(&peer)
                        && let Some(req) = contact.session.pending_initial_request()
                    {
                        GreetingRetryAction::Send(Box::new(GreetingRetrySend {
                            server: inner.server.clone(),
                            signs_in_here: same_server(&inner.server, &origin()),
                            conversation_gen: contact.state.conversation_gen,
                            session_id: contact.session.active_handshake_id().copied(),
                            peer_root_pk: contact.root_pk,
                            existing_pin: inner.client.peer_pin(&peer).cloned(),
                            req,
                            promoted_from_unsent: false,
                            was_confirmed_probe: true,
                            target_generation: contact.state.greeting_target_generation,
                            audience: inner.audience.clone(),
                            clock: inner.client.clock().clone(),
                        }))
                    } else {
                        GreetingRetryAction::Skip
                    }
                } else if self.queue.is_approval_backed_off(&peer) {
                    GreetingRetryAction::Skip
                } else if contact.session.needs_new_session() {
                    if contact.state.security_alert == SECURITY_ALERT_NONE {
                        GreetingRetryAction::ReclaimRetired
                    } else {
                        GreetingRetryAction::Skip
                    }
                } else if let Some(req) = contact.session.pending_initial_request() {
                    let conversation_gen = contact.state.conversation_gen;
                    let session_id = contact.session.active_handshake_id().copied();
                    let peer_root_pk = contact.root_pk;
                    let existing_pin = inner.client.peer_pin(&peer).cloned();
                    let promoted_from_unsent =
                        contact.state.greeting_delivery == GREETING_DELIVERY_UNSENT;
                    if !promoted_from_unsent
                        && !uncertain_greeting_reclaim_eligible(&contact.state, now())
                    {
                        GreetingRetryAction::Skip
                    } else {
                        if promoted_from_unsent {
                            inner
                                .with_contact_tx(&peer, async |inner| {
                                    if let Some(c) = inner.contact(&peer) {
                                        c.state.greeting_delivery = GREETING_DELIVERY_UNCERTAIN;
                                        if c.state.greeting_sent_at == 0 {
                                            c.state.greeting_sent_at = now();
                                        }
                                    }
                                    inner.save(&[]).await.map_err(|e| describe(&e))
                                })
                                .await?;
                            if !self.is_live(vgen) {
                                return Ok(false);
                            }
                        }
                        GreetingRetryAction::Send(Box::new(GreetingRetrySend {
                            server: inner.server.clone(),
                            signs_in_here: same_server(&inner.server, &origin()),
                            conversation_gen,
                            session_id,
                            peer_root_pk,
                            existing_pin,
                            req,
                            promoted_from_unsent,
                            was_confirmed_probe: false,
                            target_generation: 0,
                            audience: inner.audience.clone(),
                            clock: inner.client.clock().clone(),
                        }))
                    }
                } else {
                    GreetingRetryAction::Skip
                }
            };
            let (
                server,
                signs_in_here,
                conversation_gen,
                session_id,
                peer_root_pk,
                existing_pin,
                req,
                promoted_from_unsent,
                was_confirmed_probe,
                target_generation,
                audience,
                clock,
            ) = match action {
                GreetingRetryAction::Skip => return Ok(false),
                GreetingRetryAction::ReclaimRetired => {
                    match self.ensure_session_for_outbox(vgen, &peer, true).await {
                        Ok(RekeyOutcome::Aborted) => return Ok(false),
                        Ok(RekeyOutcome::Ready) => {
                            self.clear_approval_backoff(&peer);
                            retried_any = true;
                        }
                        Ok(RekeyOutcome::Failed) => {
                            self.queue.record_approval_backoff(&peer);
                        }
                        Ok(RekeyOutcome::UpdateRequired(reason)) => {
                            self.require_update(reason.clone());
                            first_err.get_or_insert(reason);
                        }
                        Ok(RekeyOutcome::Paused | RekeyOutcome::ContactGone) => {}
                        Err(e) => {
                            self.queue.record_approval_backoff(&peer);
                            first_err.get_or_insert(e);
                        }
                    }
                    drop(peer_guard);
                    if self.is_live(vgen) {
                        self.kick_pending_deletes(true).await;
                    }
                    return match first_err {
                        Some(e) => Err(e),
                        None => Ok(retried_any),
                    };
                }
                GreetingRetryAction::Send(boxed) => {
                    let GreetingRetrySend {
                        server,
                        signs_in_here,
                        conversation_gen,
                        session_id,
                        peer_root_pk,
                        existing_pin,
                        req,
                        promoted_from_unsent,
                        was_confirmed_probe,
                        target_generation,
                        audience,
                        clock,
                    } = *boxed;
                    (
                        server,
                        signs_in_here,
                        conversation_gen,
                        session_id,
                        peer_root_pk,
                        existing_pin,
                        req,
                        promoted_from_unsent,
                        was_confirmed_probe,
                        target_generation,
                        audience,
                        clock,
                    )
                }
            };
            if was_confirmed_probe {
                let greeting_spk_id = req
                    .message
                    .as_ref()
                    .map(|m| m.spk_id.as_ref())
                    .unwrap_or(&[]);
                let probe = self
                    .probe_confirmed_greeting_spk_rotated(
                        &server,
                        &audience,
                        &peer_root_pk,
                        existing_pin.as_ref(),
                        greeting_spk_id,
                        target_generation,
                        &clock,
                    )
                    .await;
                if !self.is_live(vgen) {
                    return Ok(false);
                }
                let (matches_session, still_eligible) = {
                    let mut guard = self.lock_inner().await;
                    if !self.is_live(vgen) {
                        return Ok(false);
                    }
                    if let Some(ref probe) = probe
                        && let Some(inner) = guard.as_mut()
                        && inner
                            .client
                            .upsert_peer_pin(probe.updated_pin.clone())
                            .is_ok()
                    {
                        let _ = inner.save_state().await;
                        if !self.is_live(vgen) {
                            return Ok(false);
                        }
                        self.refresh_contacts(inner);
                    }
                    let matches_session = guard.as_ref().is_some_and(|inner| {
                        inner
                            .contacts
                            .iter()
                            .find(|c| c.peer == peer)
                            .is_some_and(|c| {
                                !c.state.provisional
                                    && !c.state.request
                                    && c.state.conversation_gen == conversation_gen
                                    && !c.session.needs_new_session()
                                    && c.session.active_handshake_id() == session_id.as_ref()
                                    && !c.session.is_known_by_peer()
                                    && !c.session.has_pending_active_grant()
                            })
                    });
                    let still_eligible = matches_session
                        && probe.is_some_and(|p| p.rotated)
                        && guard.as_ref().is_some_and(|inner| {
                            inner
                                .contacts
                                .iter()
                                .find(|c| c.peer == peer)
                                .is_some_and(|c| confirmed_greeting_probe_eligible(&c.state, now()))
                        });
                    (matches_session, still_eligible)
                };
                if !still_eligible {
                    if matches_session {
                        self.queue.record_confirmed_probe_backoff(&peer);
                    }
                    return Ok(false);
                }
            }
            let auth_epoch = self.startup.origin_auth_epoch();
            let greeting_sign_out_gen = self.startup.sign_out_gen();
            let send_res: session::Result<()> = Fetch::client_without_refused_hook(&server)
                .send_initial_v3(req)
                .await
                .map(|_| ())
                .map_err(session::Error::from);
            if !self.is_live(vgen) {
                return Ok(false);
            }
            let mut reclaim_retired = false;
            {
                let mut guard = self.lock_inner().await;
                if !self.is_live(vgen) {
                    return Ok(false);
                }
                let Some(inner) = guard.as_mut() else {
                    return Ok(false);
                };
                let matches_session =
                    inner
                        .contacts
                        .iter()
                        .find(|c| c.peer == peer)
                        .is_some_and(|c| {
                            c.state.conversation_gen == conversation_gen
                                && !c.session.needs_new_session()
                                && c.session.active_handshake_id() == session_id.as_ref()
                                && !c.session.is_known_by_peer()
                        });
                if signs_in_here
                    && (send_res.is_ok()
                        || send_res.as_ref().is_err_and(|e| {
                            e.is_server_refusal() && e.kind() != ErrorKind::SignInRequired
                        }))
                {
                    self.on_origin_auth_proven_locked(vgen, greeting_sign_out_gen, inner);
                }
                match send_res {
                    Ok(()) if matches_session => {
                        if was_confirmed_probe {
                            if let Some(c) = inner.contact(&peer)
                                && !c.state.greeting_delivery_verified
                            {
                                c.state.greeting_delivery_verified = true;
                                let _ = inner.save_state().await;
                                if !self.is_live(vgen) {
                                    return Ok(false);
                                }
                            }
                            self.queue.record_confirmed_probe_backoff(&peer);
                        } else {
                            self.clear_approval_backoff(&peer);
                            self.queue.record_confirmed_probe_backoff(&peer);
                            if inner
                                .contact(&peer)
                                .is_some_and(Contact::mark_greeting_confirmed)
                            {
                                let _ = inner.save_state().await;
                                if !self.is_live(vgen) {
                                    return Ok(false);
                                }
                            }
                            self.refresh_contacts(inner);
                            retried_any = true;
                        }
                    }
                    Ok(()) => {}
                    Err(e)
                        if e.is_server_refusal()
                            && e.kind() == ErrorKind::StaleVersion
                            && matches_session =>
                    {
                        let allow_reclaim = inner.contact(&peer).is_some_and(|c| {
                            greeting_stale_version_reclaim_allowed(
                                &c.state,
                                promoted_from_unsent,
                                was_confirmed_probe,
                                now(),
                            )
                        });
                        if allow_reclaim {
                            match inner
                                .retire_unreceived_session_on_stale_version(
                                    &peer,
                                    session_id.as_ref().map(|id| id.as_slice()),
                                )
                                .await
                            {
                                Ok(true) => {
                                    if !self.is_live(vgen) {
                                        return Ok(false);
                                    }
                                    self.refresh_contacts(inner);
                                    reclaim_retired = true;
                                }
                                Ok(false) => {
                                    if !self.is_live(vgen) {
                                        return Ok(false);
                                    }
                                }
                                Err(err) => {
                                    if !self.is_live(vgen) {
                                        return Ok(false);
                                    }
                                    first_err.get_or_insert(err);
                                }
                            }
                        } else if was_confirmed_probe {
                            self.queue.record_confirmed_probe_backoff(&peer);
                        } else {
                            self.queue.record_approval_backoff(&peer);
                        }
                    }
                    Err(e) => {
                        if e.is_server_refusal()
                            && promoted_from_unsent
                            && !was_confirmed_probe
                            && matches_session
                        {
                            let reverted = inner.contact(&peer).is_some_and(|c| {
                                if c.state.greeting_delivery == GREETING_DELIVERY_UNCERTAIN {
                                    c.state.greeting_delivery = GREETING_DELIVERY_UNSENT;
                                    c.state.greeting_sent_at = 0;
                                    true
                                } else {
                                    false
                                }
                            });
                            if reverted {
                                let _ = inner.save_state().await;
                                if !self.is_live(vgen) {
                                    return Ok(false);
                                }
                            }
                        }
                        if e.kind() == ErrorKind::SignInRequired && signs_in_here && matches_session
                        {
                            if self.startup.origin_auth_epoch() != auth_epoch {
                                self.wake();
                            } else {
                                self.queue.mark_waits_sign_in(peer);
                                self.hold_outbox_head_for_sign_in(inner, &peer);
                                self.ask_sign_in_background();
                            }
                            self.refresh_contacts(inner);
                        } else if e.kind() == ErrorKind::SignInRequired && signs_in_here {
                            // Superseded/deleted session.
                        } else if was_confirmed_probe {
                            self.check_protocol_error(ProtocolRpcScope::CoreV3, &e);
                            if matches_session {
                                self.queue.record_confirmed_probe_backoff(&peer);
                                self.refresh_contacts(inner);
                            }
                        } else {
                            self.check_protocol_error(ProtocolRpcScope::CoreV3, &e);
                            if matches_session {
                                if e.is_server_refusal() {
                                    self.queue.record_approval_backoff(&peer);
                                }
                                self.refresh_contacts(inner);
                                first_err.get_or_insert(describe(&e));
                            }
                        }
                    }
                }
            }
            if reclaim_retired {
                match self.ensure_session_for_outbox(vgen, &peer, true).await {
                    Ok(RekeyOutcome::Aborted) => return Ok(false),
                    Ok(RekeyOutcome::Ready) => {
                        self.clear_approval_backoff(&peer);
                        self.queue.record_confirmed_probe_backoff(&peer);
                        retried_any = true;
                    }
                    Ok(RekeyOutcome::Failed) => {
                        self.queue.record_approval_backoff(&peer);
                    }
                    Ok(RekeyOutcome::UpdateRequired(reason)) => {
                        self.require_update(reason.clone());
                        first_err.get_or_insert(reason);
                    }
                    Ok(RekeyOutcome::Paused | RekeyOutcome::ContactGone) => {}
                    Err(e) => {
                        self.queue.record_approval_backoff(&peer);
                        first_err.get_or_insert(e);
                    }
                }
                drop(peer_guard);
                if self.is_live(vgen) {
                    self.kick_pending_deletes(true).await;
                }
            }
        }
        match first_err {
            Some(e) => Err(e),
            None => Ok(retried_any),
        }
    }

    /// Collect only contacts with pending outbound/requeue/receipt work in one lock acquisition so
    /// idle synchronization never performs quadratic scans across idle contacts.
    pub(super) async fn actionable_flush_peers(&self, vgen: u64) -> Vec<AccountId> {
        let guard = self.lock_inner().await;
        if !self.is_live(vgen) {
            return Vec::new();
        }
        guard
            .as_ref()
            .map(|inner| {
                inner
                    .contacts
                    .iter()
                    .filter(|c| {
                        !c.state.outbox.is_empty()
                            || c.state.pending_handshake_confirm.is_some()
                            || c.state.events.as_ref().is_some_and(|e| {
                                !e.read.is_empty() || !e.downloaded.is_empty() || e.accepted
                            })
                            || c.state.sealed_events.is_some()
                            || c.state.needs_requeue_sealed
                            || inner.in_flight_push.contains_key(&c.peer)
                    })
                    .map(|c| c.peer)
                    .collect()
            })
            .unwrap_or_default()
    }

    /// Drain this identity's unified `mailbox.v3` queue with cross-peer stall isolation.
    ///
    /// Envelopes arriving for an unconfirmed initiator (`!needs_new_session() && !is_known_by_peer()`)
    /// are ALWAYS durably deferred until a subsequent `ListInitialMessagesV3` drain establishes the
    /// causal crossed-start barrier (`env.sequence <= pre_final_list_cursor`, `DR-3`). If deferring
    /// hits the per-peer (`64`) or global (`256`) buffer cap, the page stops cleanly at the
    /// committed prefix (`processed_up_to_seq`), releases `mailbox_lock`, drains the inbox, replays
    /// buffered envelopes, and resumes fetching only if buffer space was freed (`DR-1`).
    pub(super) async fn receive_mailbox(&self) -> Result<Vec<AccountId>, String> {
        let vgen = self.vault_gen();
        if !self.is_live(vgen) {
            return Ok(Vec::new());
        }
        let mut affected_peers: BTreeSet<AccountId> = BTreeSet::new();
        let mut grant_peers: BTreeSet<AccountId> = BTreeSet::new();
        let mut confirm_flush_peers: BTreeSet<AccountId> = BTreeSet::new();
        let mut pages_fetched = 0usize;
        let mut made_progress_total = false;
        let mut exhausted_with_more = false;

        while pages_fetched < MAX_MAILBOX_PAGES {
            if !self.is_live(vgen) {
                return Ok(Vec::new());
            }
            let mut peers_needing_replay: BTreeSet<AccountId> = BTreeSet::new();
            let mut peers_with_committed_carried: BTreeSet<AccountId> = BTreeSet::new();
            let mut round_exhausted_with_more = false;
            let mut stopped_for_deferred_cap = false;

            let mut mailbox_guard = Some(self.mailbox_lock.lock().await);
            if !self.is_live(vgen) {
                return Ok(Vec::new());
            }

            while pages_fetched < MAX_MAILBOX_PAGES {
                if !self.is_live(vgen) {
                    return Ok(Vec::new());
                }
                let (
                    server,
                    mut fetch_req,
                    mut req_limit,
                    mut piggybacked_ack,
                    mut expected_cursor,
                ) = {
                    let guard = self.lock_inner().await;
                    if !self.is_live(vgen) {
                        return Ok(Vec::new());
                    }
                    let Some(inner) = guard.as_ref() else {
                        break;
                    };
                    match inner.client.sign_fetch_mailbox_v3(&inner.audience, 100, 0) {
                        Ok(req) => (
                            inner.server.clone(),
                            req.clone(),
                            req.limit,
                            req.ack_up_to_sequence,
                            inner.client.mailbox_cursor(),
                        ),
                        Err(e) => {
                            if e.kind() == ErrorKind::ClockSkew {
                                self.warn_clock_skew(inner.client.clock().offset_ms());
                            }
                            self.check_protocol_error(ProtocolRpcScope::CoreV3, &e);
                            return Err(describe(&e));
                        }
                    }
                };
                pages_fetched += 1;

                let mut resigned = false;
                let mut renewed = false;
                let raw_page: session::Result<_> = loop {
                    let res = Fetch::client(&server)
                        .fetch_signed_v3(fetch_req.clone())
                        .await
                        .map_err(session::Error::from);
                    if !self.is_live(vgen) {
                        return Ok(Vec::new());
                    }
                    match res {
                        Err(e) if e.needs_resign() && !resigned => {
                            resigned = true;
                            match self
                                .plan_cert_recovery_without_rotating(vgen, &e, fetch_req.cert_seq)
                                .await
                            {
                                Ok(CertRecoveryNeed::ResignReady) => {
                                    let guard = self.lock_inner().await;
                                    if !self.is_live(vgen) {
                                        return Ok(Vec::new());
                                    }
                                    if let Some(inner) = guard.as_ref()
                                        && let Ok(next_req) =
                                            inner.client.resign_fetch_mailbox_v3(&fetch_req)
                                    {
                                        fetch_req = next_req;
                                        continue;
                                    }
                                }
                                Ok(CertRecoveryNeed::RotateThenRetry(reason)) => {
                                    drop(mailbox_guard.take());
                                    if self
                                        .rotate_operational_key_for_reason(reason)
                                        .await
                                        .is_err()
                                    {
                                        break Err(e);
                                    }
                                    if !self.is_live(vgen) {
                                        return Ok(Vec::new());
                                    }
                                    mailbox_guard = Some(self.mailbox_lock.lock().await);
                                    let guard = self.lock_inner().await;
                                    if !self.is_live(vgen) {
                                        return Ok(Vec::new());
                                    }
                                    if let Some(inner) = guard.as_ref()
                                        && let Ok(next_req) = inner.client.sign_fetch_mailbox_v3(
                                            &inner.audience,
                                            100,
                                            0,
                                        )
                                    {
                                        req_limit = next_req.limit;
                                        piggybacked_ack = next_req.ack_up_to_sequence;
                                        expected_cursor = inner.client.mailbox_cursor();
                                        fetch_req = next_req;
                                        continue;
                                    }
                                }
                                Err(_) => {}
                            }
                            break Err(e);
                        }
                        Err(e) if e.needs_cert_renewal() && !renewed => {
                            renewed = true;
                            match self
                                .plan_cert_recovery_without_rotating(vgen, &e, fetch_req.cert_seq)
                                .await
                            {
                                Ok(CertRecoveryNeed::ResignReady) => {
                                    let guard = self.lock_inner().await;
                                    if !self.is_live(vgen) {
                                        return Ok(Vec::new());
                                    }
                                    if let Some(inner) = guard.as_ref()
                                        && let Ok(next_req) =
                                            inner.client.resign_fetch_mailbox_v3(&fetch_req)
                                    {
                                        fetch_req = next_req;
                                        continue;
                                    }
                                }
                                Ok(CertRecoveryNeed::RotateThenRetry(reason)) => {
                                    drop(mailbox_guard.take());
                                    let rot_ok = self
                                        .rotate_operational_key_for_reason(reason)
                                        .await
                                        .is_ok();
                                    if !self.is_live(vgen) {
                                        return Ok(Vec::new());
                                    }
                                    if rot_ok {
                                        mailbox_guard = Some(self.mailbox_lock.lock().await);
                                        let guard = self.lock_inner().await;
                                        if !self.is_live(vgen) {
                                            return Ok(Vec::new());
                                        }
                                        if let Some(inner) = guard.as_ref()
                                            && let Ok(next_req) = inner
                                                .client
                                                .sign_fetch_mailbox_v3(&inner.audience, 100, 0)
                                        {
                                            req_limit = next_req.limit;
                                            piggybacked_ack = next_req.ack_up_to_sequence;
                                            expected_cursor = inner.client.mailbox_cursor();
                                            fetch_req = next_req;
                                            continue;
                                        }
                                    }
                                }
                                Err(_) => {}
                            }
                            break Err(e);
                        }
                        other => break other,
                    }
                };
                if !self.is_live(vgen) {
                    return Ok(Vec::new());
                }
                let response = match raw_page {
                    Ok(resp) => resp,
                    Err(e) => {
                        self.check_protocol_error(ProtocolRpcScope::CoreV3, &e);
                        return Err(describe(&e));
                    }
                };

                let mut explicit_ack: Option<(
                    String,
                    u64,
                    session::protocol::mailbox_v3::AckMessagesV3Request,
                )> = None;
                let mut should_break = false;
                let mut page_call_signals: Vec<crate::call::manager::ReceivedMailboxCallSignal> =
                    Vec::new();
                {
                    let mut guard = self.lock_inner().await;
                    if !self.is_live(vgen) {
                        return Ok(Vec::new());
                    }
                    let Some(inner) = guard.as_mut() else {
                        break;
                    };
                    if inner.client.mailbox_cursor() != expected_cursor {
                        continue;
                    }
                    let page = match inner.client.validate_mailbox_page(
                        req_limit,
                        piggybacked_ack,
                        response,
                    ) {
                        Ok(page) => page,
                        Err(e) => {
                            self.check_protocol_error(ProtocolRpcScope::CoreV3, &e);
                            return Err(describe(&e));
                        }
                    };
                    if page.messages.is_empty() {
                        if page.piggybacked_ack > 0 {
                            inner.client.clear_pending_mailbox_ack(page.piggybacked_ack);
                            let _ = inner.save_state().await;
                        }
                        round_exhausted_with_more = false;
                        break;
                    }

                    let mut token_map: HashMap<[u8; WRITE_TOKEN_HASH_LENGTH], (usize, AccountId)> =
                        HashMap::new();
                    for (idx, contact) in inner.contacts.iter().enumerate() {
                        for th in contact.session.inbound_token_hashes() {
                            token_map.insert(th, (idx, contact.peer));
                        }
                    }

                    let has_more = page.has_more;
                    let piggybacked_ack = page.piggybacked_ack;

                    let client_snapshot = proto::ClientState::from(inner.client.state());
                    let saved_envelopes = inner.deferred_envelopes.clone();
                    let saved_carried_ts = inner.carried_deferred_timestamps.clone();
                    let saved_pending_deletes = inner.state.pending_attachment_deletes.clone();
                    let saved_next_conv_gen = inner.state.next_conversation_gen;
                    let saved_preserved_invalid = inner.preserved_invalid_contacts.clone();
                    let saved_opk_accounting = OpkAccountingSnapshot::capture(inner);
                    let mut contact_snapshots: HashMap<
                        AccountId,
                        (proto::SessionState, ContactState),
                    > = HashMap::new();
                    let mut new_request_peers: BTreeSet<AccountId> = BTreeSet::new();
                    let mut quarantined_replacement: Option<(AccountId, u64)> = None;
                    let mut peers_needing_requeue: BTreeSet<AccountId> = BTreeSet::new();

                    let mut per_peer_entries = crate::vault::ZeroizingHistoryMap::new();
                    let mut per_peer_steps: BTreeMap<AccountId, Vec<super::contact::ReceiptStep>> =
                        BTreeMap::new();
                    let mut per_peer_settled: BTreeMap<
                        AccountId,
                        Vec<super::contact::SettledOutbox>,
                    > = BTreeMap::new();
                    let mut peers_with_staged_carried: BTreeSet<AccountId> = BTreeSet::new();
                    let mut peer_deleted: BTreeSet<AccountId> = BTreeSet::new();
                    let mut peer_evicted_counts: HashMap<AccountId, usize> = HashMap::new();
                    let trusted_now_ms = inner.trusted_server_now_for_prune();

                    let mut processed_up_to_seq = expected_cursor;
                    let mut stopped_early_for_deferred_cap = false;
                    let mut stopped_early_for_quarantine = false;
                    let mut process_err: Option<String> = None;

                    let page_len = page.messages.len();
                    for (env_idx, env) in page.messages.into_iter().enumerate() {
                        let Ok(token_hash) =
                            <[u8; WRITE_TOKEN_HASH_LENGTH]>::try_from(env.token_hash.as_ref())
                        else {
                            processed_up_to_seq = processed_up_to_seq.max(env.sequence);
                            continue;
                        };

                        // Case A (Bob receiving Flight 3 `HandshakeConfirm`):
                        if let Some((claimed_sender, spk_id, opk_id)) =
                            inner.client.pending_inbound_prekey_info(&token_hash)
                        {
                            if let Some(existing_idx) =
                                inner.contacts.iter().position(|c| c.peer == claimed_sender)
                            {
                                contact_snapshots
                                    .entry(claimed_sender)
                                    .or_insert_with(|| inner.contacts[existing_idx].snapshot());
                            }
                            match inner
                                .client
                                .complete_inbound_confirm_v3(&env, Fetch::client(&inner.server))
                            {
                                Ok(Some(session::AcceptInitialOutcome::Accepted(accepted))) => {
                                    let peer = accepted.sender_account_id;
                                    let root_pk = accepted.sender_root_pk;
                                    let mut replaced_quarantined = false;
                                    let contact_idx = if let Some(idx) =
                                        inner.contacts.iter().position(|c| c.peer == peer)
                                    {
                                        if inner.contacts[idx].root_pk != root_pk {
                                            inner.note_accepted_opk_ids(&spk_id, opk_id);
                                            self.ui.log(format!(
                                                "rejected Flight-3 handshake from {} (root key mismatch)",
                                                short(&peer)
                                            ));
                                            processed_up_to_seq =
                                                processed_up_to_seq.max(env.sequence);
                                            continue;
                                        }
                                        let took_over = match inner.contacts[idx]
                                            .replace_session(accepted.session)
                                        {
                                            Ok(t) => t,
                                            Err(e) => {
                                                inner.note_accepted_opk_ids(&spk_id, opk_id);
                                                self.ui.log(format!(
                                                    "rejected Flight-3 replacement from {}: {}",
                                                    short(&peer),
                                                    describe(&e)
                                                ));
                                                processed_up_to_seq =
                                                    processed_up_to_seq.max(env.sequence);
                                                continue;
                                            }
                                        };
                                        inner.contacts[idx].state.security_alert =
                                            SECURITY_ALERT_NONE;
                                        if took_over
                                            && inner.contacts[idx].state.needs_requeue_sealed
                                        {
                                            peers_needing_requeue.insert(peer);
                                        }
                                        if !inner.contacts[idx].state.request
                                            && !inner.contacts[idx].state.provisional
                                        {
                                            if let Err(e) = inner.stage_write_token_grant(
                                                &peer,
                                                accepted.inbound_token_hash,
                                                took_over,
                                            ) {
                                                process_err = Some(e);
                                                break;
                                            }
                                            grant_peers.insert(peer);
                                        }
                                        idx
                                    } else {
                                        let max_q = inner.max_quarantined_contact_gen(&peer);
                                        let mut conv_gen = inner.allocate_conversation_gen();
                                        if let Some(max_q_gen) = max_q {
                                            let Some(min_fresh) = max_q_gen.checked_add(1) else {
                                                process_err =
                                                    Some("conversation generation overflow".into());
                                                break;
                                            };
                                            if conv_gen < min_fresh {
                                                conv_gen = min_fresh;
                                                inner.state.next_conversation_gen = inner
                                                    .state
                                                    .next_conversation_gen
                                                    .max(conv_gen.saturating_add(1));
                                            }
                                            // Keep `inner.preserved_invalid_contacts` intact until
                                            // `stage_peerless_deletes_for_quarantined_peer` reads
                                            // its generations/outbox/tombstones at commit time.
                                            quarantined_replacement = Some((peer, max_q_gen));
                                            replaced_quarantined = true;
                                        }
                                        if conv_gen == u64::MAX {
                                            process_err =
                                                Some("conversation generation overflow".into());
                                            break;
                                        }
                                        inner.contacts.push(Contact {
                                            peer,
                                            root_pk,
                                            session: accepted.session,
                                            deferred_carried: 0,
                                            state: ContactState {
                                                peer: peer.as_bytes().to_vec(),
                                                root_pk: root_pk.as_bytes().to_vec(),
                                                request: true,
                                                greeting_delivery: GREETING_DELIVERY_CONFIRMED,
                                                conversation_gen: conv_gen,
                                                ..Default::default()
                                            },
                                        });
                                        new_request_peers.insert(peer);
                                        inner.contacts.len() - 1
                                    };

                                    // Update `token_map` immediately so subsequent envelopes from
                                    // `peer` in this same mailbox page decrypt without waiting!
                                    for th in
                                        inner.contacts[contact_idx].session.inbound_token_hashes()
                                    {
                                        token_map.insert(th, (contact_idx, peer));
                                    }

                                    let server_now = inner.client.clock().now();
                                    let content = Content::from_bytes(&accepted.first_message);
                                    if let Some(Kind::Hello(ref hello)) = content.kind {
                                        inner.contacts[contact_idx].session.check_peer_hello(hello);
                                    }
                                    match inner.contacts[contact_idx]
                                        .add_received_at(content, false, server_now)
                                    {
                                        Ok(entry) => {
                                            per_peer_entries.entry(peer).or_default().push(entry);
                                        }
                                        Err(reason) => {
                                            process_err = Some(reason.to_string());
                                            break;
                                        }
                                    }
                                    inner.note_accepted_opk_ids(&spk_id, opk_id);
                                    affected_peers.insert(peer);
                                    processed_up_to_seq = processed_up_to_seq.max(env.sequence);
                                    if replaced_quarantined {
                                        // Commit this quarantined peer replacement in its own
                                        // atomic Vault transaction (`save_snapshot_replacing_quarantined_peer`)
                                        // so older quarantined indices and attachments are cleanly
                                        // forgotten before processing remaining envelopes on the page.
                                        if env_idx + 1 < page_len {
                                            stopped_early_for_quarantine = true;
                                        }
                                        break;
                                    }
                                    continue;
                                }
                                Ok(Some(session::AcceptInitialOutcome::Duplicate { .. })) => {
                                    processed_up_to_seq = processed_up_to_seq.max(env.sequence);
                                    continue;
                                }
                                Ok(None) => {}
                                Err(e) if e.kind() == ErrorKind::StaleVersion => {
                                    // Protected pending OPK batch: stop before this envelope so
                                    // Flight 3 retries cleanly after `resume_mutation`.
                                    stopped_early_for_deferred_cap = true;
                                    break;
                                }
                                Err(e) => {
                                    self.ui.log(format!(
                                        "ignored invalid Flight-3 confirm from {}: {}",
                                        short(&claimed_sender),
                                        describe(&e)
                                    ));
                                    processed_up_to_seq = processed_up_to_seq.max(env.sequence);
                                    continue;
                                }
                            }
                        }

                        let Some(&(contact_idx, peer)) = token_map.get(&token_hash) else {
                            processed_up_to_seq = processed_up_to_seq.max(env.sequence);
                            continue;
                        };

                        // Case B (Alice receiving Flight 2 `HandshakeChallenge`):
                        if inner.contacts[contact_idx]
                            .session
                            .pending_outbound_token_hash()
                            == Some(token_hash)
                        {
                            contact_snapshots
                                .entry(peer)
                                .or_insert_with(|| inner.contacts[contact_idx].snapshot());
                            match inner.client.complete_handshake_challenge_v3(
                                &mut inner.contacts[contact_idx].session,
                                &env,
                            ) {
                                Ok(completed) => {
                                    inner.contacts[contact_idx].state.pending_handshake_confirm =
                                        Some(OutgoingRecord::sealed(
                                            completed.confirm_sealed,
                                            &completed.handshake_id,
                                        ));
                                    inner.contacts[contact_idx].state.greeting_delivery =
                                        GREETING_DELIVERY_CONFIRMED;
                                    // Do NOT clear `awaiting_peer_acceptance` on Flight 2: Bob has
                                    // only challenged the handshake and has not yet clicked Accept.
                                    // Flight 3 uses the dedicated `wt_confirm_a_to_b` token while
                                    // Stage-2 application messages stay gated on `wt_a_to_b_auth`.
                                    token_map.insert(
                                        completed.new_inbound_token_hash,
                                        (contact_idx, peer),
                                    );
                                    grant_peers.insert(peer);
                                    confirm_flush_peers.insert(peer);
                                    affected_peers.insert(peer);
                                }
                                Err(e) if e.kind() == ErrorKind::CertRevoked => {
                                    // Alice rotated with compromise revocation (or the superseded
                                    // retained IK-KEM key expired) before Flight 2 arrived: retire
                                    // the uncompletable bootstrap session while preserving queued
                                    // outbox messages so recovery starts a fresh handshake.
                                    inner.contacts[contact_idx].session.discard_active();
                                    inner.contacts[contact_idx].state.pending_handshake_confirm =
                                        None;
                                    inner.contacts[contact_idx].state.greeting_delivery =
                                        GREETING_DELIVERY_UNSENT;
                                    affected_peers.insert(peer);
                                    self.ui.log(format!(
                                        "retiring revoked pending handshake with {}; will re-initiate",
                                        short(&peer)
                                    ));
                                }
                                Err(e) => {
                                    self.ui.log(format!(
                                        "ignored invalid Flight-2 challenge from {}: {}",
                                        short(&peer),
                                        describe(&e)
                                    ));
                                }
                            }
                            processed_up_to_seq = processed_up_to_seq.max(env.sequence);
                            continue;
                        }

                        let peer_has_buffered = inner
                            .deferred_envelopes
                            .iter()
                            .any(|e| e.peer.as_slice() == peer.as_bytes());
                        let is_unconfirmed_initiator =
                            !inner.contacts[contact_idx].session.needs_new_session()
                                && !inner.contacts[contact_idx].session.is_known_by_peer();
                        if peer_has_buffered || is_unconfirmed_initiator {
                            let initial_message = env
                                .initial_message
                                .filter(|wire| wire.validate().is_ok())
                                .map(|body| body.delivered(0, env.enqueued_at));
                            // Round 8h DR #3: Record `0` (not relay `enqueued_at`) when no
                            // trustworthy server timestamp is available; the first trusted
                            // observation initializes `deferred_at` so aged relay envelopes
                            // always receive a full local replay window.
                            let buffered = push_deferred_envelope(
                                &mut inner.deferred_envelopes,
                                &inner.contacts,
                                &peer,
                                env.sequence,
                                env.message,
                                initial_message,
                                trusted_now_ms,
                            );
                            if !buffered {
                                // Stop cleanly at `processed_up_to_seq` for ANY deferred-buffer
                                // overflow (confirmed peer, unconfirmed initiator, or active global
                                // cap) without evicting valid envelopes or advancing the cursor
                                // past an unprocessed message; the outer loop drains the inbox,
                                // replays buffered envelopes, and resumes fetching (`DR-1`,
                                // `Round 8e H1`, `DR #3`).
                                if active_deferred_envelope_count(
                                    &inner.deferred_envelopes,
                                    &inner.contacts,
                                ) >= MAX_TOTAL_DEFERRED_ENVELOPES
                                {
                                    for e in &inner.deferred_envelopes {
                                        if let Ok(p) = AccountId::from_slice(e.peer.as_slice())
                                            && inner.contacts.iter().any(|c| c.peer == p)
                                        {
                                            peers_needing_replay.insert(p);
                                        }
                                    }
                                }
                                stopped_early_for_deferred_cap = true;
                                peers_needing_replay.insert(peer);
                                break;
                            }
                            peers_needing_replay.insert(peer);
                            processed_up_to_seq = processed_up_to_seq.max(env.sequence);
                            continue;
                        }

                        contact_snapshots
                            .entry(peer)
                            .or_insert_with(|| inner.contacts[contact_idx].snapshot());

                        let mut staged_carried_init = false;
                        if let Some(ref wire_init) = env.initial_message
                            && wire_init.validate().is_ok()
                        {
                            match stage_carried_initial_one(
                                &mut inner.contacts[contact_idx].state,
                                &wire_init.clone().delivered(0, env.enqueued_at),
                            ) {
                                Ok(StageCarried::Updated) => {
                                    peers_with_staged_carried.insert(peer);
                                    staged_carried_init = true;
                                }
                                Ok(StageCarried::Duplicate) => {
                                    staged_carried_init = true;
                                }
                                Ok(StageCarried::Capped) => {}
                                Err(reason) => {
                                    process_err = Some(reason);
                                    break;
                                }
                            }
                        }
                        let Some(ref msg) = env.message else {
                            processed_up_to_seq = processed_up_to_seq.max(env.sequence);
                            continue;
                        };
                        match inner.contacts[contact_idx].session.decrypt_envelope(msg) {
                            Ok(decrypted) => {
                                let server_now = inner.client.clock().now();
                                if let Err(reason) = apply_decrypted_envelope(
                                    &mut inner.contacts[contact_idx],
                                    peer,
                                    decrypted,
                                    server_now,
                                    &mut affected_peers,
                                    &mut per_peer_steps,
                                    &mut per_peer_settled,
                                    &mut page_call_signals,
                                    &mut peer_deleted,
                                    &mut per_peer_entries,
                                ) {
                                    process_err = Some(reason);
                                    break;
                                }
                            }
                            Err(e) if e.kind() == ErrorKind::DuplicateMessage => {}
                            Err(e) if e.kind() == ErrorKind::EvictedMessage => {
                                match inner.contacts[contact_idx].add_evicted() {
                                    Ok(entry) => {
                                        per_peer_entries.entry(peer).or_default().push(entry);
                                        *peer_evicted_counts.entry(peer).or_insert(0) += 1;
                                        affected_peers.insert(peer);
                                    }
                                    Err(reason) => {
                                        process_err = Some(reason.to_string());
                                        break;
                                    }
                                }
                            }
                            Err(_) => {
                                let deferred_init = if staged_carried_init {
                                    None
                                } else {
                                    env.initial_message
                                        .filter(|wire| wire.validate().is_ok())
                                        .map(|body| body.delivered(0, env.enqueued_at))
                                };
                                // Round 8h DR #3: Store `0` (not relay `enqueued_at`) when
                                // trustworthy server time is unavailable; backfilled on first
                                // trusted observation.
                                let buffered = push_deferred_envelope(
                                    &mut inner.deferred_envelopes,
                                    &inner.contacts,
                                    &peer,
                                    env.sequence,
                                    env.message,
                                    deferred_init,
                                    trusted_now_ms,
                                );
                                if !buffered {
                                    // Stop cleanly without evicting or advancing cursor past this
                                    // envelope; drain/replay existing deferred active peers and
                                    // resume fetching (`Round 8e H1`, `DR #3`).
                                    if active_deferred_envelope_count(
                                        &inner.deferred_envelopes,
                                        &inner.contacts,
                                    ) >= MAX_TOTAL_DEFERRED_ENVELOPES
                                    {
                                        for e in &inner.deferred_envelopes {
                                            if let Ok(p) = AccountId::from_slice(e.peer.as_slice())
                                                && inner.contacts.iter().any(|c| c.peer == p)
                                            {
                                                peers_needing_replay.insert(p);
                                            }
                                        }
                                    }
                                    stopped_early_for_deferred_cap = true;
                                    peers_needing_replay.insert(peer);
                                    break;
                                }
                                peers_needing_replay.insert(peer);
                            }
                        }
                        processed_up_to_seq = processed_up_to_seq.max(env.sequence);
                    }

                    if let Some(err) = process_err {
                        rollback_mailbox_page_with_requests(
                            inner,
                            client_snapshot,
                            contact_snapshots,
                            &new_request_peers,
                            saved_next_conv_gen,
                            saved_preserved_invalid,
                            saved_opk_accounting,
                            saved_envelopes,
                            saved_carried_ts,
                            saved_pending_deletes,
                        )?;
                        return Err(err);
                    }

                    if processed_up_to_seq == expected_cursor {
                        // Envelope 0 stopped immediately on an already-full deferred buffer:
                        // do not advance the mailbox cursor or write a no-op commit.
                        if piggybacked_ack > 0 {
                            inner.client.clear_pending_mailbox_ack(piggybacked_ack);
                            let _ = inner.save_state().await;
                        }
                        stopped_for_deferred_cap = true;
                        should_break = true;
                        round_exhausted_with_more = true;
                    } else {
                        let mut all_records = crate::vault::ZeroizingHistoryRecords::new();
                        let mut all_outbox_updates: Vec<(AccountId, u64, Option<OutgoingRecord>)> =
                            Vec::new();
                        let mut per_peer_changed = crate::vault::ZeroizingHistoryMap::new();
                        let mut requeued_outcomes: Vec<(AccountId, RequeueOutcome)> = Vec::new();
                        let mut corrupt_receipt_indices: Vec<(AccountId, Vec<u64>)> = Vec::new();

                        let mut touched_peers: BTreeSet<AccountId> =
                            contact_snapshots.keys().copied().collect();
                        touched_peers.extend(new_request_peers.iter().copied());
                        for peer in &touched_peers {
                            if peers_with_staged_carried.contains(peer)
                                && let Some(contact) = inner.contact(peer)
                            {
                                let carried = contact.state.pending_carried_initials.clone();
                                let _ = record_carried_timestamps(
                                    &mut inner.carried_deferred_timestamps,
                                    &carried,
                                    trusted_now_ms,
                                );
                            }

                            let steps = per_peer_steps.remove(peer).unwrap_or_default();
                            let settled = per_peer_settled.remove(peer).unwrap_or_default();
                            let deleted = peer_deleted.contains(peer);
                            let mut changed = crate::vault::ZeroizingHistoryBTree::new();
                            if !steps.is_empty() {
                                match inner.step(peer, &mut changed, steps).await {
                                    Ok(skipped) if !skipped.is_empty() => {
                                        corrupt_receipt_indices.push((*peer, skipped));
                                    }
                                    Ok(_) => {}
                                    Err(e) => {
                                        rollback_mailbox_page_with_requests(
                                            inner,
                                            client_snapshot,
                                            contact_snapshots,
                                            &new_request_peers,
                                            saved_next_conv_gen,
                                            saved_preserved_invalid,
                                            saved_opk_accounting,
                                            saved_envelopes,
                                            saved_carried_ts,
                                            saved_pending_deletes,
                                        )?;
                                        return Err(describe(&e));
                                    }
                                }
                            }
                            let mut settled_non_attachments: Vec<(u64, u64)> = Vec::new();
                            for settled_item in &settled {
                                let history_index = settled_item.history_index;
                                let clock = settled_item.clock;
                                let matches_changed =
                                    if let Some(entry) = changed.get(&history_index) {
                                        match inner
                                            .entry_matches_settled_outbox(peer, entry, settled_item)
                                            .await
                                        {
                                            Ok(m) => m,
                                            Err(e) => {
                                                rollback_mailbox_page_with_requests(
                                                    inner,
                                                    client_snapshot,
                                                    contact_snapshots,
                                                    &new_request_peers,
                                                    saved_next_conv_gen,
                                                    saved_preserved_invalid,
                                                    saved_opk_accounting,
                                                    saved_envelopes,
                                                    saved_carried_ts,
                                                    saved_pending_deletes,
                                                )?;
                                                return Err(describe(&e));
                                            }
                                        }
                                    } else {
                                        false
                                    };
                                if matches_changed
                                    && let Some(entry) = changed.get_mut(&history_index)
                                {
                                    if entry.place == 0 {
                                        entry.place = clock;
                                        entry.content.get_or_insert_default().clock = clock;
                                    }
                                    let is_attachment = matches!(
                                        entry.content.as_ref().and_then(|c| c.kind.as_ref()),
                                        Some(Kind::Attachment(_))
                                    );
                                    if !is_attachment {
                                        settled_non_attachments.push((history_index, clock));
                                    }
                                } else if settled_item.non_attachment
                                    || settled_item.attachment_id.len() != 16
                                {
                                    settled_non_attachments.push((history_index, clock));
                                }
                                if inner.contact(peer).is_none_or(|c| {
                                    !c.state
                                        .outbox
                                        .iter()
                                        .any(|o| o.history_index == history_index)
                                }) {
                                    all_outbox_updates.push((*peer, history_index, None));
                                }
                            }
                            if !settled_non_attachments.is_empty()
                                && let Some(contact) = inner.contact(peer)
                            {
                                contact.state.awaiting.retain(|a| {
                                    !settled_non_attachments.contains(&(a.history_index, a.place))
                                });
                            }
                            if deleted
                                || needs_new_session(inner, peer)
                                || peers_needing_requeue.contains(peer)
                            {
                                match inner.requeue_excluding_gone(peer, deleted, &changed).await {
                                    Ok(requeued) => {
                                        all_outbox_updates.extend(requeued.outbox.clone());
                                        changed.extend(requeued.history.iter().cloned());
                                        requeued_outcomes.push((*peer, requeued));
                                    }
                                    Err(e) => {
                                        rollback_mailbox_page_with_requests(
                                            inner,
                                            client_snapshot,
                                            contact_snapshots,
                                            &new_request_peers,
                                            saved_next_conv_gen,
                                            saved_preserved_invalid,
                                            saved_opk_accounting,
                                            saved_envelopes,
                                            saved_carried_ts,
                                            saved_pending_deletes,
                                        )?;
                                        return Err(e);
                                    }
                                }
                            }
                            let changed_vec = changed.into_vec();
                            if let Some(entries) = per_peer_entries.get(peer) {
                                all_records.extend(records(peer, entries));
                            }
                            all_records.extend(records(peer, &changed_vec));
                            if !changed_vec.is_empty() {
                                per_peer_changed.insert(*peer, changed_vec);
                            }
                        }

                        if piggybacked_ack > 0 {
                            inner.client.clear_pending_mailbox_ack(piggybacked_ack);
                        }
                        if let Err(e) = inner
                            .client
                            .commit_mailbox_page(processed_up_to_seq, processed_up_to_seq)
                        {
                            rollback_mailbox_page_with_requests(
                                inner,
                                client_snapshot,
                                contact_snapshots,
                                &new_request_peers,
                                saved_next_conv_gen,
                                saved_preserved_invalid,
                                saved_opk_accounting,
                                saved_envelopes,
                                saved_carried_ts,
                                saved_pending_deletes,
                            )?;
                            return Err(describe(&e));
                        }

                        if let Some((q_peer, max_q_gen)) = quarantined_replacement {
                            let mut staged_deletes = inner.state.pending_attachment_deletes.clone();
                            if let Err(e) = self
                                .stage_peerless_deletes_for_quarantined_peer(
                                    inner,
                                    &q_peer,
                                    &mut staged_deletes,
                                )
                                .await
                            {
                                rollback_mailbox_page_with_requests(
                                    inner,
                                    client_snapshot,
                                    contact_snapshots,
                                    &new_request_peers,
                                    saved_next_conv_gen,
                                    saved_preserved_invalid,
                                    saved_opk_accounting,
                                    saved_envelopes,
                                    saved_carried_ts,
                                    saved_pending_deletes,
                                )?;
                                return Err(e);
                            }
                            if !self.is_live(vgen) {
                                return Ok(Vec::new());
                            }
                            let mut state = inner.app_state();
                            // Strip quarantined records for `q_peer` while keeping the freshly
                            // created replacement contact (`conversation_gen > max_q_gen`).
                            state.contacts.retain(|c| {
                                c.peer.as_slice() != q_peer.as_bytes()
                                    || c.conversation_gen > max_q_gen
                            });
                            state.pending_attachment_deletes = staged_deletes.clone();
                            let deferred = inner.deferred_record_without_peer(&q_peer);
                            if let Err(e) = inner
                                .save_snapshot_replacing_quarantined_peer(
                                    state,
                                    &deferred,
                                    &q_peer,
                                    max_q_gen,
                                    &all_records,
                                    &all_outbox_updates,
                                )
                                .await
                            {
                                rollback_mailbox_page_with_requests(
                                    inner,
                                    client_snapshot,
                                    contact_snapshots,
                                    &new_request_peers,
                                    saved_next_conv_gen,
                                    saved_preserved_invalid,
                                    saved_opk_accounting,
                                    saved_envelopes,
                                    saved_carried_ts,
                                    saved_pending_deletes,
                                )?;
                                return Err(describe(&e));
                            }
                            inner
                                .preserved_invalid_contacts
                                .retain(|raw| raw.peer.as_slice() != q_peer.as_bytes());
                            inner.state.pending_attachment_deletes = staged_deletes;
                            inner.deferred_initials = deferred.entries;
                            inner.carried_deferred_timestamps = deferred.carried_timestamps;
                            inner.deferred_envelopes = deferred.envelopes;
                        } else if let Err(e) =
                            inner.save_with(&all_records, &all_outbox_updates).await
                        {
                            rollback_mailbox_page_with_requests(
                                inner,
                                client_snapshot,
                                contact_snapshots,
                                &new_request_peers,
                                saved_next_conv_gen,
                                saved_preserved_invalid,
                                saved_opk_accounting,
                                saved_envelopes,
                                saved_carried_ts,
                                saved_pending_deletes,
                            )?;
                            return Err(describe(&e));
                        }
                        if !self.is_live(vgen) {
                            return Ok(Vec::new());
                        }
                        for peer in &new_request_peers {
                            self.ui.log(format!("chat request from {}", short(peer)));
                        }
                        for peer in &peers_with_staged_carried {
                            self.queue.clear_carried_backoff(peer);
                        }
                        peers_with_committed_carried.extend(peers_with_staged_carried);
                        for (p, idx, rec) in &all_outbox_updates {
                            if rec.is_none() {
                                self.on_outbox_index_settled(inner, p, *idx);
                            }
                        }

                        for (peer, evicted_count) in peer_evicted_counts {
                            self.ui.log(format!(
                                "{evicted_count} message(s) from {} could not be decrypted or exceeded the deferred buffer cap",
                                short(&peer)
                            ));
                        }
                        for (peer, outcome) in requeued_outcomes {
                            outcome.log_missing(&self.ui, &peer);
                            self.finalize_requeue_gone(vgen, inner, &peer, &outcome)
                                .await;
                            if !self.is_live(vgen) {
                                return Ok(Vec::new());
                            }
                        }
                        for (peer, skipped) in corrupt_receipt_indices {
                            self.ui.log(format!(
                                "skipped delivery receipt(s) for {} corrupt history entry(ies) in {}",
                                skipped.len(),
                                short(&peer)
                            ));
                        }
                        if let Some(open) = self.ui.open.get_untracked() {
                            if let Some(changed_vec) = per_peer_changed.get(&open) {
                                self.show_changes(inner, &open, changed_vec);
                            }
                            if let Some(entries) = per_peer_entries.remove(&open)
                                && !entries.is_empty()
                            {
                                let displayed_entries: Vec<_> = entries
                                    .iter()
                                    .map(|(index, entry)| {
                                        let (counts_unread, clock) =
                                            super::handshake::entry_read_tracking(entry);
                                        super::contact::DisplayedEntry {
                                            index: *index,
                                            counts_unread,
                                            clock,
                                        }
                                    })
                                    .collect();
                                let server_now = inner.client.clock().now();
                                let views: Option<Vec<_>> = inner.contact(&open).map(|contact| {
                                    entries
                                        .into_iter()
                                        .map(|(index, entry)| {
                                            contact.message_at(index, entry, server_now)
                                        })
                                        .collect()
                                });
                                if let Some(views) = views {
                                    self.show_new(inner, &open, views);
                                    self.acknowledge_appended_displayed(
                                        vgen,
                                        inner,
                                        &open,
                                        &displayed_entries,
                                    )
                                    .await;
                                }
                            }
                        }
                        if !self.is_live(vgen) {
                            return Ok(Vec::new());
                        }
                        self.refresh_contacts(inner);

                        made_progress_total = true;
                        if stopped_early_for_deferred_cap {
                            stopped_for_deferred_cap = true;
                            should_break = true;
                            round_exhausted_with_more = true;
                        } else if stopped_early_for_quarantine {
                            round_exhausted_with_more = true;
                        } else if !has_more {
                            should_break = true;
                            round_exhausted_with_more = false;
                            let up_to = inner.client.pending_mailbox_ack();
                            if up_to > 0 {
                                match inner.client.sign_ack_mailbox_v3(&inner.audience, up_to) {
                                    Ok(ack_req) => {
                                        explicit_ack = Some((inner.server.clone(), up_to, ack_req));
                                    }
                                    Err(e) => {
                                        self.check_protocol_error(ProtocolRpcScope::CoreV3, &e);
                                    }
                                }
                            }
                        } else {
                            round_exhausted_with_more = true;
                        }
                    }
                }

                if !page_call_signals.is_empty() && self.is_live(vgen) {
                    self.dispatch_received_mailbox_call_signals(page_call_signals);
                }

                if let Some((ack_server, up_to, mut ack_req)) = explicit_ack {
                    let mut resigned = false;
                    let mut renewed = false;
                    let ack_res: session::Result<_> = loop {
                        let res = Fetch::client(&ack_server)
                            .ack_messages_v3(ack_req.clone())
                            .await
                            .map_err(session::Error::from);
                        if !self.is_live(vgen) {
                            return Ok(Vec::new());
                        }
                        match res {
                            Err(e) if e.needs_resign() && !resigned => {
                                resigned = true;
                                match self
                                    .plan_cert_recovery_without_rotating(vgen, &e, ack_req.cert_seq)
                                    .await
                                {
                                    Ok(CertRecoveryNeed::ResignReady) => {}
                                    Ok(CertRecoveryNeed::RotateThenRetry(reason)) => {
                                        drop(mailbox_guard.take());
                                        if self
                                            .rotate_operational_key_for_reason(reason)
                                            .await
                                            .is_err()
                                        {
                                            break Err(e);
                                        }
                                        if !self.is_live(vgen) {
                                            return Ok(Vec::new());
                                        }
                                        mailbox_guard = Some(self.mailbox_lock.lock().await);
                                    }
                                    Err(_) => break Err(e),
                                }
                                let guard = self.lock_inner().await;
                                if !self.is_live(vgen) {
                                    return Ok(Vec::new());
                                }
                                if let Some(inner) = guard.as_ref()
                                    && let Ok(next_req) =
                                        inner.client.resign_ack_mailbox_v3(&ack_req)
                                {
                                    ack_req = next_req;
                                    continue;
                                }
                                break Err(e);
                            }
                            Err(e) if e.needs_cert_renewal() && !renewed => {
                                renewed = true;
                                match self
                                    .plan_cert_recovery_without_rotating(vgen, &e, ack_req.cert_seq)
                                    .await
                                {
                                    Ok(CertRecoveryNeed::ResignReady) => {}
                                    Ok(CertRecoveryNeed::RotateThenRetry(reason)) => {
                                        drop(mailbox_guard.take());
                                        if self
                                            .rotate_operational_key_for_reason(reason)
                                            .await
                                            .is_err()
                                        {
                                            break Err(e);
                                        }
                                        if !self.is_live(vgen) {
                                            return Ok(Vec::new());
                                        }
                                        mailbox_guard = Some(self.mailbox_lock.lock().await);
                                    }
                                    Err(_) => break Err(e),
                                }
                                let guard = self.lock_inner().await;
                                if !self.is_live(vgen) {
                                    return Ok(Vec::new());
                                }
                                if let Some(inner) = guard.as_ref()
                                    && let Ok(next_req) =
                                        inner.client.resign_ack_mailbox_v3(&ack_req)
                                {
                                    ack_req = next_req;
                                    continue;
                                }
                                break Err(e);
                            }
                            other => break other,
                        }
                    };
                    if !self.is_live(vgen) {
                        return Ok(Vec::new());
                    }
                    match ack_res {
                        Ok(_) => {
                            let mut guard = self.lock_inner().await;
                            if !self.is_live(vgen) {
                                return Ok(Vec::new());
                            }
                            if let Some(inner) = guard.as_mut() {
                                inner.client.clear_pending_mailbox_ack(up_to);
                                let _ = inner.save_state().await;
                            }
                        }
                        Err(e) => {
                            self.check_protocol_error(ProtocolRpcScope::CoreV3, &e);
                        }
                    }
                    if mailbox_guard.is_none() {
                        break;
                    }
                }
                if should_break {
                    break;
                }
            }

            let (pre_inbox_cursor, deferred_before_replay) = if (!peers_needing_replay.is_empty()
                || !peers_with_committed_carried.is_empty())
                && self.is_live(vgen)
            {
                let guard = self.lock_inner().await;
                if !self.is_live(vgen) {
                    return Ok(Vec::new());
                }
                guard.as_ref().map_or((0, 0), |inner| {
                    (
                        inner.client.mailbox_cursor(),
                        active_deferred_envelope_count(&inner.deferred_envelopes, &inner.contacts),
                    )
                })
            } else {
                (0, 0)
            };
            drop(mailbox_guard.take());

            // Only join carried initials whose queue actually changed in this round (`DR-13`);
            // `replay_deferred_envelopes` Phase A independently respects backoff for unchanged entries.
            for peer in &peers_with_committed_carried {
                if !self.is_live(vgen) {
                    return Ok(Vec::new());
                }
                if let Ok(join) = self.join_carried(vgen, peer).await {
                    grant_peers.extend(join.grant_peers);
                }
            }

            let mut freed_deferred_space = false;
            if !peers_needing_replay.is_empty() {
                if !self.is_live(vgen) {
                    return Ok(Vec::new());
                }
                let inbox_drained_all =
                    match Box::pin(self.take_initial_messages_with_replayed()).await {
                        Ok((_, replayed_during_inbox, drained_all)) => {
                            affected_peers.extend(replayed_during_inbox);
                            drained_all
                        }
                        Err(_) => false,
                    };
                if !self.is_live(vgen) {
                    return Ok(Vec::new());
                }
                let drop_up_to = inbox_drained_all.then_some(pre_inbox_cursor);
                let unconfirmed_max_seq = inbox_drained_all.then_some(pre_inbox_cursor);
                if let Ok((replayed, replay_grants)) = Box::pin(self.replay_deferred_envelopes(
                    vgen,
                    None,
                    drop_up_to,
                    Some(&peers_needing_replay),
                    unconfirmed_max_seq,
                ))
                .await
                {
                    affected_peers.extend(replayed);
                    grant_peers.extend(replay_grants);
                }
                if stopped_for_deferred_cap && self.is_live(vgen) {
                    let guard = self.lock_inner().await;
                    if self.is_live(vgen)
                        && let Some(inner) = guard.as_ref()
                    {
                        freed_deferred_space = active_deferred_envelope_count(
                            &inner.deferred_envelopes,
                            &inner.contacts,
                        ) < deferred_before_replay;
                    }
                }
            }

            exhausted_with_more = round_exhausted_with_more;
            if stopped_for_deferred_cap {
                if freed_deferred_space && pages_fetched < MAX_MAILBOX_PAGES {
                    continue;
                }
                if !freed_deferred_space {
                    exhausted_with_more = false;
                }
                break;
            }
            break;
        }

        if exhausted_with_more && made_progress_total && self.is_live(vgen) {
            self.wake();
        }
        for peer in grant_peers {
            if !self.is_live(vgen) {
                return Ok(Vec::new());
            }
            let _ = self.flush_pending_grants_for_peer(&peer).await;
        }
        for peer in confirm_flush_peers {
            if !self.is_live(vgen) {
                return Ok(Vec::new());
            }
            #[cfg(target_arch = "wasm32")]
            self.schedule_peer_flush(vgen, peer);
            #[cfg(not(target_arch = "wasm32"))]
            {
                let _ = self.flush_background(&peer).await;
            }
        }
        Ok(affected_peers.into_iter().collect())
    }

    /// Periodic trusted-time maintenance: prune expired pending inbound handshakes (> 35 days),
    /// prune expired retained superseded `ML-KEM-1024` identity keys, and retire any outbound
    /// awaiting-challenge session whose `cert_seq_a` no longer has a local identity key.
    pub(super) async fn prune_expired_handshake_state(&self, vgen: u64) {
        let mut guard = self.lock_inner().await;
        if !self.is_live(vgen) {
            return;
        }
        let Some(inner) = guard.as_mut() else {
            return;
        };
        let trusted_now_ms = inner.trusted_server_now_for_prune();
        if trusted_now_ms == 0 {
            return;
        }
        let mut changed = false;
        if inner.client.prune_expired_pending_inbounds(trusted_now_ms) > 0 {
            changed = true;
        }
        if inner
            .client
            .prune_expired_retained_ik_kem_keys(trusted_now_ms)
            > 0
        {
            changed = true;
        }
        let retired = inner.retire_uncompletable_outbound_handshakes();
        if !retired.is_empty() {
            changed = true;
            self.refresh_contacts(inner);
        }
        if changed {
            let _ = inner.save_state().await;
        }
    }

    /// Locally replay buffered `DeferredEnvelope`s (optionally restricted to `only_peer`).
    /// Releases `self.inner` while joining carried initials via lock-free `join_carried`, then
    /// decrypts and commits atomically under `self.inner`.
    ///
    /// When `unconfirmed_max_seq` is `Some(max_seq)`, envelopes for unconfirmed initiators are
    /// eligible to decrypt strictly when `env.sequence <= max_seq` (proving a clean
    /// `ListInitialMessagesV3` barrier ran after the envelope was fetched, `DR-3`).
    pub(super) async fn replay_deferred_envelopes(
        &self,
        vgen: u64,
        only_peer: Option<&AccountId>,
        drop_undecryptable_up_to_seq: Option<u64>,
        drop_only_peers: Option<&BTreeSet<AccountId>>,
        unconfirmed_max_seq: Option<u64>,
    ) -> Result<(BTreeSet<AccountId>, BTreeSet<AccountId>), String> {
        // Phase A (under `self.inner`): stage carried initials from eligible buffered envelopes.
        let (peers_to_join, staging_capped_peers) = {
            let mut guard = self.lock_inner().await;
            if !self.is_live(vgen) {
                return Ok((BTreeSet::new(), BTreeSet::new()));
            }
            let Some(inner) = guard.as_mut() else {
                return Ok((BTreeSet::new(), BTreeSet::new()));
            };
            if inner.deferred_envelopes.is_empty() {
                return Ok((BTreeSet::new(), BTreeSet::new()));
            }
            let trusted_now_ms = inner.trusted_server_now_for_prune();
            // Round 8h DR #2 & #3: Initialize unknown (`0`) deferral timestamps on the first
            // trustworthy server observation BEFORE evaluating expiry so aged relay messages
            // receive a full local replay window and offline-staged carried initials stay bounded.
            let backfilled_ts = backfill_deferred_timestamps(inner, trusted_now_ms);
            // Round 8e DR #3 + Round 8h P2-1: Prune expired quarantined/orphan deferred envelopes
            // during runtime only when trustworthy server time is available (`trusted_now_ms > 0`).
            let before_quarantine_prune = inner.deferred_envelopes.len();
            let contacts_ref = &inner.contacts;
            let preserved_ref = &inner.preserved_invalid_contacts;
            inner.deferred_envelopes.retain(|env| {
                let Ok(peer) = AccountId::from_slice(env.peer.as_slice()) else {
                    return false;
                };
                if contacts_ref.iter().any(|c| c.peer == peer) {
                    return true;
                }
                let is_quarantined = preserved_ref
                    .iter()
                    .any(|c| c.peer.as_slice() == peer.as_bytes());
                if !is_quarantined {
                    return false;
                }
                !(trusted_now_ms > 0
                    && env.deferred_at != 0
                    && trusted_now_ms.saturating_sub(env.deferred_at) > DEFERRED_REPLAY_WINDOW_MS)
            });
            if backfilled_ts || inner.deferred_envelopes.len() != before_quarantine_prune {
                let _ = inner.save_state().await;
                if !self.is_live(vgen) {
                    return Ok((BTreeSet::new(), BTreeSet::new()));
                }
            }
            let mut initial_eligible = BTreeSet::new();
            for env in &inner.deferred_envelopes {
                let Ok(peer) = AccountId::from_slice(env.peer.as_slice()) else {
                    continue;
                };
                if only_peer.is_some_and(|wanted| wanted != &peer) {
                    continue;
                }
                if inner.contacts.iter().any(|c| c.peer == peer) {
                    initial_eligible.insert(peer);
                }
            }
            if initial_eligible.is_empty() {
                return Ok((BTreeSet::new(), BTreeSet::new()));
            }
            let mut carried_indices: Vec<(u64, usize, AccountId)> = inner
                .deferred_envelopes
                .iter()
                .enumerate()
                .filter_map(|(idx, env)| {
                    env.initial_message.as_ref()?;
                    if trusted_now_ms > 0
                        && env.deferred_at != 0
                        && trusted_now_ms.saturating_sub(env.deferred_at)
                            > DEFERRED_REPLAY_WINDOW_MS
                    {
                        return None;
                    }
                    let peer = AccountId::from_slice(env.peer.as_slice()).ok()?;
                    initial_eligible
                        .contains(&peer)
                        .then_some((env.sequence, idx, peer))
                })
                .collect();
            carried_indices.sort_by_key(|&(seq, idx, _)| (seq, idx));

            let mut peers_with_carried: BTreeSet<AccountId> = BTreeSet::new();
            let mut staging_capped: BTreeSet<AccountId> = BTreeSet::new();
            let mut phase_a_envelopes: Option<Vec<DeferredEnvelope>> = None;
            let mut phase_a_carried_ts: Option<Vec<crate::vault::CarriedDeferredTimestamp>> = None;
            let mut phase_a_pending: HashMap<AccountId, Vec<Vec<u8>>> = HashMap::new();
            let mut phase_a_dirty = false;

            for (_, idx, peer) in carried_indices {
                if staging_capped.contains(&peer) {
                    continue;
                }
                let Some(contact_idx) = inner.contacts.iter().position(|c| c.peer == peer) else {
                    continue;
                };
                let valid_wire = inner.deferred_envelopes[idx]
                    .initial_message
                    .as_ref()
                    .filter(|wire| wire.checked_body().is_ok())
                    .cloned();
                match valid_wire {
                    Some(wire) => {
                        let prev_pending = inner.contacts[contact_idx]
                            .state
                            .pending_carried_initials
                            .clone();
                        match stage_carried_initial_one(
                            &mut inner.contacts[contact_idx].state,
                            &wire,
                        ) {
                            Ok(StageCarried::Updated) => {
                                phase_a_envelopes
                                    .get_or_insert_with(|| inner.deferred_envelopes.clone());
                                phase_a_carried_ts.get_or_insert_with(|| {
                                    inner.carried_deferred_timestamps.clone()
                                });
                                phase_a_pending.entry(peer).or_insert(prev_pending);
                                inner.deferred_envelopes[idx].initial_message = None;
                                peers_with_carried.insert(peer);
                                phase_a_dirty = true;
                            }
                            Ok(StageCarried::Duplicate) => {
                                phase_a_envelopes
                                    .get_or_insert_with(|| inner.deferred_envelopes.clone());
                                phase_a_carried_ts.get_or_insert_with(|| {
                                    inner.carried_deferred_timestamps.clone()
                                });
                                inner.deferred_envelopes[idx].initial_message = None;
                                phase_a_dirty = true;
                            }
                            Ok(StageCarried::Capped) | Err(_) => {
                                staging_capped.insert(peer);
                            }
                        }
                    }
                    None => {
                        phase_a_envelopes.get_or_insert_with(|| inner.deferred_envelopes.clone());
                        phase_a_carried_ts
                            .get_or_insert_with(|| inner.carried_deferred_timestamps.clone());
                        inner.deferred_envelopes[idx].initial_message = None;
                        phase_a_dirty = true;
                    }
                }
            }
            if phase_a_dirty {
                for peer in &peers_with_carried {
                    if let Some(contact) = inner.contact(peer) {
                        let carried = contact.state.pending_carried_initials.clone();
                        let _ = record_carried_timestamps(
                            &mut inner.carried_deferred_timestamps,
                            &carried,
                            trusted_now_ms,
                        );
                    }
                }
                if let Err(e) = inner.save(&[]).await {
                    if let Some(envelopes) = phase_a_envelopes {
                        inner.deferred_envelopes = envelopes;
                    }
                    if let Some(carried_ts) = phase_a_carried_ts {
                        inner.carried_deferred_timestamps = carried_ts;
                    }
                    for (peer, pending) in phase_a_pending {
                        if let Some(contact) = inner.contact(&peer) {
                            contact.state.pending_carried_initials = pending;
                        }
                    }
                    return Err(describe(&e));
                }
                for peer in &peers_with_carried {
                    self.queue.clear_carried_backoff(peer);
                }
            }
            let peers_to_join: BTreeSet<AccountId> = initial_eligible
                .iter()
                .copied()
                .filter(|peer| {
                    peers_with_carried.contains(peer)
                        || inner.contacts.iter().any(|c| {
                            c.peer == *peer
                                && !c.state.pending_carried_initials.is_empty()
                                && (c.deferred_carried < c.state.pending_carried_initials.len()
                                    || !self.queue.is_carried_backed_off(&c.peer))
                        })
                })
                .collect();
            (peers_to_join, staging_capped)
        };

        // Join carried initials OUTSIDE `self.inner` so sender-cert RPCs never hold `Engine::inner`.
        let mut grant_peers: BTreeSet<AccountId> = BTreeSet::new();
        for peer in peers_to_join {
            if !self.is_live(vgen) {
                return Ok((BTreeSet::new(), BTreeSet::new()));
            }
            let outcome = self.join_carried(vgen, &peer).await?;
            grant_peers.extend(outcome.grant_peers);
        }
        if !self.is_live(vgen) {
            return Ok((BTreeSet::new(), BTreeSet::new()));
        }

        // Phase B (under `self.inner`): decrypt & commit eligible envelopes atomically.
        let mut guard = self.lock_inner().await;
        if !self.is_live(vgen) {
            return Ok((BTreeSet::new(), grant_peers));
        }
        let Some(inner) = guard.as_mut() else {
            return Ok((BTreeSet::new(), grant_peers));
        };
        if inner.deferred_envelopes.is_empty() {
            return Ok((BTreeSet::new(), grant_peers));
        }

        let unconfirmed_peers: HashSet<AccountId> = inner
            .contacts
            .iter()
            .filter(|c| !c.session.needs_new_session() && !c.session.is_known_by_peer())
            .map(|c| c.peer)
            .collect();
        let mut eligible_peers = BTreeSet::new();
        for env in &inner.deferred_envelopes {
            let Ok(peer) = AccountId::from_slice(env.peer.as_slice()) else {
                continue;
            };
            if only_peer.is_some_and(|wanted| wanted != &peer) {
                continue;
            }
            let unconfirmed_allowed =
                unconfirmed_max_seq.is_some_and(|max_seq| env.sequence <= max_seq);
            if inner.contacts.iter().any(|c| {
                c.peer == peer
                    && c.deferred_carried == 0
                    && (unconfirmed_allowed
                        || c.session.is_known_by_peer()
                        || c.session.needs_new_session())
            }) {
                eligible_peers.insert(peer);
            }
        }
        if eligible_peers.is_empty() {
            return Ok((BTreeSet::new(), grant_peers));
        }

        let trusted_now_ms = inner.trusted_server_now_for_prune();
        let is_expired = |env: &DeferredEnvelope| -> bool {
            trusted_now_ms > 0
                && env.deferred_at != 0
                && trusted_now_ms.saturating_sub(env.deferred_at) > DEFERRED_REPLAY_WINDOW_MS
        };
        let mut blocked_from_seq: HashMap<AccountId, u64> = HashMap::new();
        let mut peers_with_unstaged_carried: BTreeSet<AccountId> = staging_capped_peers;
        for env in &inner.deferred_envelopes {
            if env.initial_message.is_some()
                && !is_expired(env)
                && let Ok(peer) = AccountId::from_slice(env.peer.as_slice())
            {
                peers_with_unstaged_carried.insert(peer);
                blocked_from_seq
                    .entry(peer)
                    .and_modify(|min_seq| *min_seq = (*min_seq).min(env.sequence))
                    .or_insert(env.sequence);
            }
        }

        let client_snapshot = proto::ClientState::from(inner.client.state());
        let saved_envelopes = inner.deferred_envelopes.clone();
        let saved_carried_ts = inner.carried_deferred_timestamps.clone();
        let saved_pending_deletes = inner.state.pending_attachment_deletes.clone();
        let mut contact_snapshots: HashMap<AccountId, (proto::SessionState, ContactState)> =
            HashMap::new();
        let backfilled_phase_b = backfill_deferred_timestamps(inner, trusted_now_ms);

        let mut to_replay: Vec<DeferredEnvelope> = Vec::new();
        let mut retained: Vec<DeferredEnvelope> = Vec::new();
        for env in std::mem::take(&mut inner.deferred_envelopes) {
            let parsed_peer = AccountId::from_slice(env.peer.as_slice()).ok();
            let expired = is_expired(&env);
            let blocked_by_unstaged = !expired
                && parsed_peer.is_some_and(|p| {
                    env.initial_message.is_some()
                        || blocked_from_seq
                            .get(&p)
                            .is_some_and(|&min_seq| env.sequence >= min_seq)
                });
            let unconfirmed_seq_ok = parsed_peer.is_none_or(|p| {
                !unconfirmed_peers.contains(&p)
                    || unconfirmed_max_seq.is_some_and(|max_seq| env.sequence <= max_seq)
            });
            let is_eligible = !blocked_by_unstaged
                && unconfirmed_seq_ok
                && parsed_peer.is_some_and(|p| eligible_peers.contains(&p));
            if is_eligible {
                to_replay.push(env);
            } else {
                retained.push(env);
            }
        }
        inner.deferred_envelopes = retained;
        to_replay.sort_by_key(|e| e.sequence);

        let contact_indices: HashMap<AccountId, usize> = inner
            .contacts
            .iter()
            .enumerate()
            .map(|(idx, c)| (c.peer, idx))
            .collect();

        let mut replayed_peers: BTreeSet<AccountId> = BTreeSet::new();
        let mut per_peer_entries = crate::vault::ZeroizingHistoryMap::new();
        let mut per_peer_steps: BTreeMap<AccountId, Vec<super::contact::ReceiptStep>> =
            BTreeMap::new();
        let mut per_peer_settled: BTreeMap<AccountId, Vec<super::contact::SettledOutbox>> =
            BTreeMap::new();
        let mut peer_deleted: BTreeSet<AccountId> = BTreeSet::new();
        let mut skipped_counts: HashMap<AccountId, usize> = HashMap::new();
        let mut replayed_call_signals: Vec<crate::call::manager::ReceivedMailboxCallSignal> =
            Vec::new();
        let mut mutated = backfilled_phase_b;
        let mut process_err: Option<String> = None;

        for env in to_replay {
            let Ok(peer) = AccountId::from_slice(env.peer.as_slice()) else {
                mutated = true;
                continue;
            };
            if is_expired(&env) {
                mutated = true;
                continue;
            }
            let Some(&contact_idx) = contact_indices.get(&peer) else {
                mutated = true;
                continue;
            };
            contact_snapshots
                .entry(peer)
                .or_insert_with(|| inner.contacts[contact_idx].snapshot());

            let Some(ref msg) = env.message else {
                mutated = true;
                continue;
            };
            match inner.contacts[contact_idx].session.decrypt_envelope(msg) {
                Ok(decrypted) => {
                    mutated = true;
                    let server_now = inner.client.clock().now();
                    if let Err(reason) = apply_decrypted_envelope(
                        &mut inner.contacts[contact_idx],
                        peer,
                        decrypted,
                        server_now,
                        &mut replayed_peers,
                        &mut per_peer_steps,
                        &mut per_peer_settled,
                        &mut replayed_call_signals,
                        &mut peer_deleted,
                        &mut per_peer_entries,
                    ) {
                        process_err = Some(reason);
                        break;
                    }
                }
                Err(e) if e.kind() == ErrorKind::DuplicateMessage => {
                    mutated = true;
                }
                Err(e) if e.kind() == ErrorKind::EvictedMessage => {
                    match inner.contacts[contact_idx].add_evicted() {
                        Ok(entry) => {
                            mutated = true;
                            per_peer_entries.entry(peer).or_default().push(entry);
                            replayed_peers.insert(peer);
                        }
                        Err(reason) => {
                            process_err = Some(reason.to_string());
                            break;
                        }
                    }
                }
                Err(_) => {
                    let allow_drop = drop_undecryptable_up_to_seq
                        .is_some_and(|max_seq| env.sequence <= max_seq)
                        && drop_only_peers.is_none_or(|allowed| allowed.contains(&peer))
                        && !peers_with_unstaged_carried.contains(&peer);
                    if allow_drop {
                        mutated = true;
                        *skipped_counts.entry(peer).or_insert(0) += 1;
                    } else {
                        inner.deferred_envelopes.push(env);
                    }
                }
            }
        }

        if let Some(reason) = process_err {
            rollback_mailbox_page(
                inner,
                client_snapshot,
                contact_snapshots,
                saved_envelopes,
                saved_carried_ts,
                saved_pending_deletes,
            )?;
            return Err(reason);
        }

        let mut all_records = crate::vault::ZeroizingHistoryRecords::new();
        let mut all_outbox_updates: Vec<(AccountId, u64, Option<OutgoingRecord>)> = Vec::new();
        let mut per_peer_changed = crate::vault::ZeroizingHistoryMap::new();
        let mut requeued_outcomes: Vec<(AccountId, RequeueOutcome)> = Vec::new();
        let mut corrupt_receipt_indices: Vec<(AccountId, Vec<u64>)> = Vec::new();

        for peer in &eligible_peers {
            let steps = per_peer_steps.remove(peer).unwrap_or_default();
            let settled = per_peer_settled.remove(peer).unwrap_or_default();
            let deleted = peer_deleted.contains(peer);
            let needs_requeue = deleted || needs_new_session(inner, peer);
            if steps.is_empty() && settled.is_empty() && !needs_requeue {
                if let Some(entries) = per_peer_entries.get(peer) {
                    all_records.extend(records(peer, entries));
                }
                continue;
            }
            if let Some(c) = inner.contacts.iter().find(|c| c.peer == *peer) {
                contact_snapshots
                    .entry(*peer)
                    .or_insert_with(|| c.snapshot());
            }
            let mut changed = crate::vault::ZeroizingHistoryBTree::new();
            if !steps.is_empty() {
                mutated = true;
                match inner.step(peer, &mut changed, steps).await {
                    Ok(skipped) if !skipped.is_empty() => {
                        corrupt_receipt_indices.push((*peer, skipped));
                    }
                    Ok(_) => {}
                    Err(e) => {
                        rollback_mailbox_page(
                            inner,
                            client_snapshot,
                            contact_snapshots,
                            saved_envelopes,
                            saved_carried_ts,
                            saved_pending_deletes,
                        )?;
                        return Err(describe(&e));
                    }
                }
            }
            let mut settled_non_attachments: Vec<(u64, u64)> = Vec::new();
            for settled_item in &settled {
                mutated = true;
                let history_index = settled_item.history_index;
                let clock = settled_item.clock;
                let matches_changed = if let Some(entry) = changed.get(&history_index) {
                    match inner
                        .entry_matches_settled_outbox(peer, entry, settled_item)
                        .await
                    {
                        Ok(m) => m,
                        Err(e) => {
                            rollback_mailbox_page(
                                inner,
                                client_snapshot,
                                contact_snapshots,
                                saved_envelopes,
                                saved_carried_ts,
                                saved_pending_deletes,
                            )?;
                            return Err(describe(&e));
                        }
                    }
                } else {
                    false
                };
                if matches_changed && let Some(entry) = changed.get_mut(&history_index) {
                    if entry.place == 0 {
                        entry.place = clock;
                        entry.content.get_or_insert_default().clock = clock;
                    }
                    let is_attachment = matches!(
                        entry.content.as_ref().and_then(|c| c.kind.as_ref()),
                        Some(Kind::Attachment(_))
                    );
                    if !is_attachment {
                        settled_non_attachments.push((history_index, clock));
                    }
                } else if settled_item.non_attachment || settled_item.attachment_id.len() != 16 {
                    settled_non_attachments.push((history_index, clock));
                }
                if inner.contact(peer).is_none_or(|c| {
                    !c.state
                        .outbox
                        .iter()
                        .any(|o| o.history_index == history_index)
                }) {
                    all_outbox_updates.push((*peer, history_index, None));
                }
            }
            if !settled_non_attachments.is_empty()
                && let Some(contact) = inner.contact(peer)
            {
                contact
                    .state
                    .awaiting
                    .retain(|a| !settled_non_attachments.contains(&(a.history_index, a.place)));
            }
            if needs_requeue {
                match inner.requeue_excluding_gone(peer, deleted, &changed).await {
                    Ok(requeued) => {
                        if !requeued.outbox.is_empty()
                            || !requeued.history.is_empty()
                            || !requeued.dropped_attachment_ids.is_empty()
                            || !requeued.gone_indices.is_empty()
                        {
                            mutated = true;
                        }
                        all_outbox_updates.extend(requeued.outbox.clone());
                        changed.extend(requeued.history.iter().cloned());
                        requeued_outcomes.push((*peer, requeued));
                    }
                    Err(e) => {
                        rollback_mailbox_page(
                            inner,
                            client_snapshot,
                            contact_snapshots,
                            saved_envelopes,
                            saved_carried_ts,
                            saved_pending_deletes,
                        )?;
                        return Err(e);
                    }
                }
            }
            let changed_vec = changed.into_vec();
            if let Some(entries) = per_peer_entries.get(peer) {
                all_records.extend(records(peer, entries));
            }
            all_records.extend(records(peer, &changed_vec));
            if !changed_vec.is_empty() {
                per_peer_changed.insert(*peer, changed_vec);
            }
        }

        let contact_state_changed = contact_snapshots.iter().any(|(peer, (_, prev_state))| {
            inner
                .contacts
                .iter()
                .find(|c| c.peer == *peer)
                .is_some_and(|c| c.state != *prev_state)
        });
        let deletes_changed = inner.state.pending_attachment_deletes != saved_pending_deletes;
        if !mutated
            && !contact_state_changed
            && !deletes_changed
            && all_records.is_empty()
            && all_outbox_updates.is_empty()
        {
            // Nothing changed (all retained envelopes remained undecryptable and no contact
            // metadata changed): restore original envelope order without a redundant vault write.
            inner.deferred_envelopes = saved_envelopes;
            return Ok((BTreeSet::new(), grant_peers));
        }

        if let Err(e) = inner.save_with(&all_records, &all_outbox_updates).await {
            rollback_mailbox_page(
                inner,
                client_snapshot,
                contact_snapshots,
                saved_envelopes,
                saved_carried_ts,
                saved_pending_deletes,
            )?;
            return Err(describe(&e));
        }
        if !self.is_live(vgen) {
            return Ok((BTreeSet::new(), BTreeSet::new()));
        }
        for (p, idx, rec) in &all_outbox_updates {
            if rec.is_none() {
                self.on_outbox_index_settled(inner, p, *idx);
            }
        }

        for (peer, count) in skipped_counts {
            let label = inner
                .contact(&peer)
                .map_or_else(|| short(&peer), |c| c.view_with(false, 0).label());
            self.ui.log(format!(
                "skipped {count} deferred message(s) from {label} that do not decrypt"
            ));
        }
        for (peer, skipped) in corrupt_receipt_indices {
            let label = inner
                .contact(&peer)
                .map_or_else(|| short(&peer), |c| c.view_with(false, 0).label());
            self.ui.log(format!(
                "skipped delivery receipt(s) for {} corrupt history entry(ies) in {label}",
                skipped.len()
            ));
        }
        for (peer, outcome) in requeued_outcomes {
            outcome.log_missing(&self.ui, &peer);
            self.finalize_requeue_gone(vgen, inner, &peer, &outcome)
                .await;
            if !self.is_live(vgen) {
                return Ok((BTreeSet::new(), BTreeSet::new()));
            }
        }
        if let Some(open) = self.ui.open.get_untracked() {
            if let Some(changed_vec) = per_peer_changed.get(&open) {
                self.show_changes(inner, &open, changed_vec);
            }
            if let Some(entries) = per_peer_entries.remove(&open)
                && !entries.is_empty()
            {
                let displayed_entries: Vec<_> = entries
                    .iter()
                    .map(|(index, entry)| {
                        let (counts_unread, clock) = super::handshake::entry_read_tracking(entry);
                        super::contact::DisplayedEntry {
                            index: *index,
                            counts_unread,
                            clock,
                        }
                    })
                    .collect();
                let server_now = inner.client.clock().now();
                let views: Option<Vec<_>> = inner.contact(&open).map(|contact| {
                    entries
                        .into_iter()
                        .map(|(index, entry)| contact.message_at(index, entry, server_now))
                        .collect()
                });
                if let Some(views) = views {
                    self.show_new(inner, &open, views);
                    self.acknowledge_appended_displayed(vgen, inner, &open, &displayed_entries)
                        .await;
                }
            }
        }
        let has_more_for_replayed = !replayed_peers.is_empty()
            && inner.deferred_envelopes.iter().any(|e| {
                AccountId::from_slice(e.peer.as_slice())
                    .ok()
                    .is_some_and(|p| replayed_peers.contains(&p))
            });
        if self.is_live(vgen) {
            self.refresh_contacts(inner);
        }
        drop(guard);
        if has_more_for_replayed && self.is_live(vgen) {
            self.wake();
        }
        if !replayed_call_signals.is_empty() && self.is_live(vgen) {
            self.dispatch_received_mailbox_call_signals(replayed_call_signals);
        }
        Ok((replayed_peers, grant_peers))
    }
}

/// Apply one decrypted mailbox envelope to `contact`, shared by both live `receive_mailbox` and
/// `replay_deferred_envelopes` so both paths enforce identical receipt, call-signal, deletion,
/// and transactional history-insertion error semantics.
#[allow(clippy::too_many_arguments)]
fn apply_decrypted_envelope(
    contact: &mut Contact,
    peer: AccountId,
    decrypted: session::DecryptedMessage,
    server_now: u64,
    affected_peers: &mut BTreeSet<AccountId>,
    per_peer_steps: &mut BTreeMap<AccountId, Vec<super::contact::ReceiptStep>>,
    per_peer_settled: &mut BTreeMap<AccountId, Vec<super::contact::SettledOutbox>>,
    call_signals: &mut Vec<crate::call::manager::ReceivedMailboxCallSignal>,
    peer_deleted: &mut BTreeSet<AccountId>,
    per_peer_entries: &mut BTreeMap<AccountId, Vec<(u64, HistoryEntry)>>,
) -> Result<(), String> {
    let mut content = Content::from_bytes(&decrypted.content);
    if !decrypted.earlier {
        contact.mark_greeting_confirmed();
        contact.state.awaiting_peer_acceptance = false;
    }
    affected_peers.insert(peer);
    if let Some(events) = content.events.take() {
        let told = contact.told(&events);
        per_peer_steps.entry(peer).or_default().extend(told.steps);
        per_peer_settled
            .entry(peer)
            .or_default()
            .extend(told.settled_outbox);
        if content.kind.is_none() && content.call_signal.is_none() {
            return Ok(());
        }
    }
    if let Some(signal) = content.call_signal.take() {
        if signal.validate().is_ok() {
            let handshake_id = (!decrypted.earlier)
                .then(|| contact.session.handshake_id())
                .flatten();
            call_signals.push(crate::call::manager::ReceivedMailboxCallSignal {
                peer,
                conversation_gen: contact.state.conversation_gen,
                signal,
                earlier_session: decrypted.earlier,
                handshake_id,
            });
        }
        if content.kind.is_none() {
            return Ok(());
        }
    }
    if let Some(Kind::Hello(ref hello)) = content.kind {
        contact.session.check_peer_hello(hello);
    }
    if matches!(content.kind, Some(Kind::Deleted(_))) && !decrypted.earlier {
        contact.session.retire();
        peer_deleted.insert(peer);
    }
    let entry = contact
        .add_received_at(content, false, server_now)
        .map_err(str::to_string)?;
    per_peer_entries.entry(peer).or_default().push(entry);
    Ok(())
}

struct OpkAccountingSnapshot {
    used_one_time_prekeys: u32,
    relay_claimed_opks: std::collections::HashSet<session::PrekeyId>,
    relay_opk_queue: Option<std::collections::VecDeque<session::PrekeyId>>,
    accepted_opks_since_baseline: std::collections::HashSet<session::PrekeyId>,
    opk_fallback_probe_pending: bool,
}

impl OpkAccountingSnapshot {
    fn capture<V: VaultStore>(inner: &Inner<V>) -> Self {
        Self {
            used_one_time_prekeys: inner.state.used_one_time_prekeys,
            relay_claimed_opks: inner.relay_claimed_opks.clone(),
            relay_opk_queue: inner.relay_opk_queue.clone(),
            accepted_opks_since_baseline: inner.accepted_opks_since_baseline.clone(),
            opk_fallback_probe_pending: inner.opk_fallback_probe_pending,
        }
    }

    fn restore<V: VaultStore>(self, inner: &mut Inner<V>) {
        inner.state.used_one_time_prekeys = self.used_one_time_prekeys;
        inner.relay_claimed_opks = self.relay_claimed_opks;
        inner.relay_opk_queue = self.relay_opk_queue;
        inner.accepted_opks_since_baseline = self.accepted_opks_since_baseline;
        inner.opk_fallback_probe_pending = self.opk_fallback_probe_pending;
    }
}

#[allow(clippy::too_many_arguments)]
fn rollback_mailbox_page_with_requests<V: VaultStore>(
    inner: &mut Inner<V>,
    client_snapshot: proto::ClientState,
    contact_snapshots: HashMap<AccountId, (proto::SessionState, ContactState)>,
    new_request_peers: &BTreeSet<AccountId>,
    saved_next_conv_gen: u64,
    saved_preserved_invalid: Vec<ContactState>,
    saved_opk_accounting: OpkAccountingSnapshot,
    saved_envelopes: Vec<DeferredEnvelope>,
    saved_carried_ts: Vec<crate::vault::CarriedDeferredTimestamp>,
    saved_pending_deletes: Vec<crate::vault::PendingAttachmentDelete>,
) -> Result<(), String> {
    if !new_request_peers.is_empty() {
        inner
            .contacts
            .retain(|c| !new_request_peers.contains(&c.peer));
    }
    inner.state.next_conversation_gen = saved_next_conv_gen;
    inner.preserved_invalid_contacts = saved_preserved_invalid;
    saved_opk_accounting.restore(inner);
    rollback_mailbox_page(
        inner,
        client_snapshot,
        contact_snapshots,
        saved_envelopes,
        saved_carried_ts,
        saved_pending_deletes,
    )
}

#[allow(clippy::too_many_arguments)]
fn rollback_mailbox_page<V: VaultStore>(
    inner: &mut Inner<V>,
    client_snapshot: proto::ClientState,
    contact_snapshots: HashMap<AccountId, (proto::SessionState, ContactState)>,
    saved_envelopes: Vec<DeferredEnvelope>,
    saved_carried_ts: Vec<crate::vault::CarriedDeferredTimestamp>,
    saved_pending_deletes: Vec<crate::vault::PendingAttachmentDelete>,
) -> Result<(), String> {
    if let Ok(restored_client) = ClientState::try_from(&client_snapshot) {
        let clock = inner.client.clock().clone();
        inner.client = session::Client::restore(Fetch::client(&inner.server), restored_client)
            .with_clock(clock);
    }
    for (peer, snapshot) in contact_snapshots {
        inner.roll_back(&peer, snapshot)?;
    }
    inner.deferred_envelopes = saved_envelopes;
    inner.carried_deferred_timestamps = saved_carried_ts;
    inner.state.pending_attachment_deletes = saved_pending_deletes;
    Ok(())
}

/// Decode a persisted [`Farewell`] into a wire [`PushV3Request`], backfilling a deterministic
/// `client_message_id` when empty.
pub(super) fn farewell_push_v3_request(farewell: &Farewell) -> Option<PushV3Request> {
    if farewell.push_v3.is_empty() {
        return None;
    }
    let mut req = PushV3Request::decode(farewell.push_v3.as_slice()).ok()?;
    if req.client_message_id.is_empty()
        && let Some(ref msg) = req.message
    {
        req.client_message_id =
            bytes::Bytes::copy_from_slice(&session::Sealed::client_message_id_for(msg));
    }
    Some(req)
}

/// Minimum open duration (10 seconds) before a WebSocket connection counts as stable and resets
/// reconnect exponential backoff.
const WS_STABLE_CONNECTION_MS: u64 = 10_000;
/// Minimum interval (15 seconds) between manifest reconciliations triggered by failed opens.
const WS_RECONCILE_MIN_INTERVAL_MS: u64 = 15_000;
/// Cooldown (5 seconds) between manifest reconciliations triggered by `NotifyKeyRotated`.
const WS_RECONCILE_ROTATION_COOLDOWN_MS: u64 = 5_000;
/// Minimum interval (30 seconds) between `/auth` probes after consecutive failed WS upgrades.
const WS_AUTH_PROBE_MIN_INTERVAL_MS: u64 = 30_000;
/// Number of consecutive failed opens before probing `/auth` to detect silent session expiry.
const WS_AUTH_PROBE_AFTER_FAILURES: u32 = 2;

/// Pure reconnect backoff and reconciliation rate-limit policy for [`Engine::listen`].
#[derive(Debug, Clone)]
pub(super) struct WsReconnectPolicy {
    retry_ms: u64,
    last_reconcile_ms: Option<u64>,
    last_auth_probe_ms: Option<u64>,
    consecutive_open_failures: u32,
}

impl WsReconnectPolicy {
    pub(super) fn new() -> Self {
        Self {
            retry_ms: RESUBSCRIBE_MIN as u64,
            last_reconcile_ms: None,
            last_auth_probe_ms: None,
            consecutive_open_failures: 0,
        }
    }

    pub(super) fn reset_backoff(&mut self) {
        self.retry_ms = RESUBSCRIBE_MIN as u64;
        self.consecutive_open_failures = 0;
    }

    pub(super) fn on_clean_away(&mut self, opened_at: Option<u64>, now_ms: u64) {
        if opened_at.is_some_and(|t| now_ms.saturating_sub(t) >= WS_STABLE_CONNECTION_MS) {
            self.reset_backoff();
        }
    }

    pub(super) fn should_reconcile(
        &self,
        strictly_newer_rotation: bool,
        failed_to_open: bool,
        now_ms: u64,
    ) -> bool {
        if strictly_newer_rotation {
            return self
                .last_reconcile_ms
                .is_none_or(|t| now_ms.saturating_sub(t) >= WS_RECONCILE_ROTATION_COOLDOWN_MS);
        }
        if failed_to_open {
            return self
                .last_reconcile_ms
                .is_none_or(|t| now_ms.saturating_sub(t) >= WS_RECONCILE_MIN_INTERVAL_MS);
        }
        false
    }

    pub(super) fn record_reconcile_attempt(&mut self, now_ms: u64) {
        self.last_reconcile_ms = Some(now_ms);
    }

    pub(super) fn should_probe_auth(&self, now_ms: u64) -> bool {
        self.consecutive_open_failures.saturating_add(1) >= WS_AUTH_PROBE_AFTER_FAILURES
            && self
                .last_auth_probe_ms
                .is_none_or(|t| now_ms.saturating_sub(t) >= WS_AUTH_PROBE_MIN_INTERVAL_MS)
    }

    pub(super) fn record_auth_probe(&mut self, now_ms: u64) {
        self.last_auth_probe_ms = Some(now_ms);
    }

    /// Update backoff state after a connection ends and return the base delay (ms) to sleep before
    /// the next attempt, or `None` for an immediate reconnect after confirmed key advancement.
    pub(super) fn finish_attempt(
        &mut self,
        opened_at: Option<u64>,
        now_ms: u64,
        key_advanced: bool,
    ) -> Option<u64> {
        if key_advanced {
            self.reset_backoff();
            return None;
        }
        if let Some(opened) = opened_at {
            self.consecutive_open_failures = 0;
            if now_ms.saturating_sub(opened) >= WS_STABLE_CONNECTION_MS {
                self.retry_ms = RESUBSCRIBE_MIN as u64;
                let delay = self.retry_ms;
                self.retry_ms = (self.retry_ms.saturating_mul(2)).min(RESUBSCRIBE_MAX as u64);
                return Some(delay);
            }
        } else {
            self.consecutive_open_failures = self.consecutive_open_failures.saturating_add(1);
        }
        let delay = self.retry_ms;
        self.retry_ms = (self.retry_ms.saturating_mul(2)).min(RESUBSCRIBE_MAX as u64);
        Some(delay)
    }
}

#[cfg(test)]
mod ws_backoff_tests {
    use super::*;

    #[test]
    fn backoff_preserves_growth_across_failed_opens_and_short_lived_sockets() {
        let mut policy = WsReconnectPolicy::new();

        // Consecutive failed upgrades MUST double from 1s -> 2s -> 4s -> 8s -> 16s -> 32s -> 60s
        // even when manifest reconciliation runs on the first failure without advancing key_gen.
        assert!(policy.should_reconcile(false, true, 1_000));
        policy.record_reconcile_attempt(1_000);
        assert_eq!(policy.finish_attempt(None, 1_000, false), Some(1_000));

        // Second failure 2s later is rate-limited from re-reconciling and doubles delay to 2s.
        assert!(!policy.should_reconcile(false, true, 3_000));
        assert!(policy.should_probe_auth(3_000));
        policy.record_auth_probe(3_000);
        assert_eq!(policy.finish_attempt(None, 3_000, false), Some(2_000));

        // Short-lived open (< 10s) MUST NOT reset backoff.
        assert_eq!(
            policy.finish_attempt(Some(5_000), 6_500, false),
            Some(4_000)
        );
        assert_eq!(policy.finish_attempt(None, 11_000, false), Some(8_000));

        // After >= 15s, failed-open reconciliation is allowed again.
        assert!(policy.should_reconcile(false, true, 16_500));
        // Confirmed key advancement resets backoff and reconnects immediately.
        assert_eq!(policy.finish_attempt(None, 16_500, true), None);
        assert_eq!(policy.finish_attempt(None, 17_000, false), Some(1_000));

        // Stable connection (>= 10s open) resets backoff cleanly on disconnect.
        assert_eq!(policy.finish_attempt(None, 18_000, false), Some(2_000));
        assert_eq!(policy.finish_attempt(None, 20_000, false), Some(4_000));
        assert_eq!(
            policy.finish_attempt(Some(24_000), 40_000, false),
            Some(1_000)
        );
    }
}
