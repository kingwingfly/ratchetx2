//! Pure-PQC v3 prekey publishing, non-rotating OPK batch refills, lock-free 3-phase provisional
//! initial-message acceptance, and chat initiation (`start_chat`).

use super::FarewellMode;
use super::contact::{Contact, forget_told};
use super::settings::{CertRecoveryNeed, CertRotationReason};
use super::{
    DisplayedEntry, Engine, Inner, InnerGuard, ONE_TIME_PREKEYS, ProtocolRpcScope, REFILL_USED,
    REPUBLISH_AGE, SERVER_MAX_ONE_TIME_PREKEYS, StartChatError, VaultStore, origin, records,
    same_server,
};
use crate::content::{Content, Deleted, Events, Kind, stamp};
use crate::state::{Delivery, MessageView};
use crate::transport::{Connect, Fetch};
use crate::util::{describe, now, root_pk_from_text, short};
use crate::vault::{
    CarriedDeferredTimestamp, ContactState, DeferredInitial, Farewell, GREETING_DELIVERY_CONFIRMED,
    GREETING_DELIVERY_UNCERTAIN, GREETING_DELIVERY_UNSENT, HistoryEntry, IndexRange,
    OutgoingRecord, PendingRevoke, SECURITY_ALERT_NONE, SealedEvents,
};
use bytes::Bytes;
use leptos::prelude::*;
use pq_identity::{AccountId, RootPublicKey};
use prost::Message as _;
use session::protocol::content::Hello;
use session::protocol::handshake_v3::{GetManifestV3Request, InitialMessageV3, LocalHandshakeV3};
use session::{ErrorKind, PrekeyId, ProvisionalInitialOutcome, ReconcileOutcome, Session};
use std::collections::{BTreeSet, HashSet};

/// Outcome of reconciling an interrupted local SPK publish or pending cert rotation under
/// `publish_lock`.
enum ReconcilePendingPublish {
    NoOp,
    Landed,
    NeedsRotation(CertRotationReason),
}

/// Outcome of executing an SPK-installing `PublishV3` under `publish_lock`.
enum PublishLockedOutcome {
    Skipped,
    Published,
    ResignRetry,
    NeedsRotation(CertRotationReason),
}

/// Outcome of executing a non-rotating `RefillPrekeysV3` under `publish_lock`.
enum RefillLockedOutcome {
    Done,
    NeedsRotation(CertRotationReason),
}

/// Incoming wire initial message type (`handshake.v3.InitialMessageV3`).
pub(super) type Incoming = InitialMessageV3;

/// Maximum pending carried initials queued per contact before rejecting further entries.
const MAX_PENDING_CARRIED_INITIALS: usize = 2 * 64;
/// Maximum deferred inbox initials retained locally.
const MAX_DEFERRED_INITIALS: usize = 100;
/// Maximum retention window for deferred prekey preservation (30 days).
pub(super) const DEFERRED_REPLAY_WINDOW_MS: u64 = 30 * 24 * 60 * 60 * 1000;
/// Cooldown after an SPK-only fallback OPK refill probe when the relay reports stocked OPKs.
const OPK_FALLBACK_PROBE_COOLDOWN_MS: u64 = 60 * 60 * 1000;
/// Maximum inbox pages drained per `take_initial_messages` pass.
const MAX_INBOX_PAGES: usize = 10;
/// Maximum distinct local manifest digests pinned by deferred initials, reserving
/// [`session::MAX_RECENT_MANIFEST_DIGESTS`] (16) slots for rolling manifest renewals.
const MAX_DEFERRED_PINNED_DIGESTS: usize =
    session::MAX_RETAINED_MANIFEST_DIGESTS - session::MAX_RECENT_MANIFEST_DIGESTS;

/// Construct a Pure-PQC v3 [`Hello`] greeting for a newly initiated chat (before `Session` exists).
pub(super) fn make_v3_hello(name: String, session_seq: u64) -> Hello {
    Hello {
        name,
        pq_capable: true,
        max_version: session::protocol::PROTOCOL_VERSION,
        session_seq,
        offered_suites: vec![session::protocol::PROTOCOL_VERSION],
        pq_ratchet_capable: true,
    }
}

/// Result of [`Engine::join_carried`].
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub(super) struct JoinCarriedOutcome {
    /// Whether at least one carried initial for this contact remains queued (e.g. transient
    /// sender-certificate fetch failure).
    pub(super) has_deferred: bool,
    /// Peers whose newly joined sessions staged write-token grants to flush outside `self.inner`.
    pub(super) grant_peers: BTreeSet<AccountId>,
}

/// Stage a single carried `InitialMessageV3` into `state.pending_carried_initials`, returning
/// `Ok(true)` if stored (or already present) and `Ok(false)` if the queue reached
/// [`MAX_PENDING_CARRIED_INITIALS`].
pub(super) fn stage_carried_initial_one(
    state: &mut ContactState,
    message: &Incoming,
) -> Result<bool, String> {
    message.validate().map_err(|e| describe(&e))?;
    let mut normalized = message.clone();
    normalized.id = 0;
    let bytes = normalized.encode_to_vec();
    if bytes.len() > session::protocol::limits::MAX_INITIAL_MESSAGE_SIZE {
        return Err("Carried initial message exceeds 24 KiB limit.".into());
    }
    let pending = &mut state.pending_carried_initials;
    if pending.contains(&bytes) {
        return Ok(true);
    }
    if pending.len() >= MAX_PENDING_CARRIED_INITIALS {
        return Ok(false);
    }
    pending.push(bytes);
    Ok(true)
}

/// Validate, normalize (`id = 0`), deduplicate by `carried_digest`, cap, and timestamp deferred
/// inbox initials restored from disk. Returns `(removed_count, modified)`.
pub(super) fn sanitize_deferred_initials(
    entries: &mut Vec<DeferredInitial>,
    now_ms: u64,
) -> (usize, bool) {
    let mut cleaned: Vec<DeferredInitial> =
        Vec::with_capacity(entries.len().min(MAX_DEFERRED_INITIALS));
    let mut seen_digests: Vec<[u8; 64]> = Vec::with_capacity(entries.len());
    let mut removed = 0usize;
    let mut modified = false;
    for entry in entries.drain(..) {
        let Some(mut wire) = entry.initial else {
            removed += 1;
            modified = true;
            continue;
        };
        if wire.id != 0 {
            wire.id = 0;
            modified = true;
        }
        if wire.validate().is_err() {
            removed += 1;
            modified = true;
            continue;
        }
        let digest = wire.carried_digest();
        let deferred_at = if entry.deferred_at == 0 {
            if now_ms != 0 {
                modified = true;
            }
            now_ms
        } else {
            entry.deferred_at
        };
        if let Some(pos) = seen_digests.iter().position(|d| *d == digest) {
            let existing = &mut cleaned[pos];
            if deferred_at != 0 && (existing.deferred_at == 0 || deferred_at < existing.deferred_at)
            {
                existing.deferred_at = deferred_at;
            }
            removed += 1;
            modified = true;
            continue;
        }
        if cleaned.len() >= MAX_DEFERRED_INITIALS {
            removed += 1;
            modified = true;
            continue;
        }
        seen_digests.push(digest);
        cleaned.push(DeferredInitial {
            initial: Some(wire),
            deferred_at,
        });
    }
    *entries = cleaned;
    (removed, modified)
}

fn initial_spk_and_digest(wire: &Incoming) -> Option<(PrekeyId, [u8; 64])> {
    let spk_id: PrekeyId = wire.spk_id.as_ref().try_into().ok()?;
    let digest: [u8; 64] = wire.manifest_digest.as_ref().try_into().ok()?;
    Some((spk_id, digest))
}

/// Record earliest retention timestamps for carried initials staged in `pending_carried_initials`
/// so prekey preservation stays bounded to [`DEFERRED_REPLAY_WINDOW_MS`].
pub(super) fn record_carried_timestamps(
    timestamps: &mut Vec<CarriedDeferredTimestamp>,
    pending_carried: &[Vec<u8>],
    now_ms: u64,
) {
    for bytes in pending_carried {
        let Some(wire) = session::protocol::mailbox_v3::decode_carried_initial(bytes) else {
            continue;
        };
        let Some((spk_id, _)) = initial_spk_and_digest(&wire) else {
            continue;
        };
        if !timestamps
            .iter()
            .any(|t| t.signed_prekey.as_slice() == spk_id.as_slice())
        {
            timestamps.push(CarriedDeferredTimestamp {
                signed_prekey: spk_id.to_vec(),
                deferred_at: now_ms,
            });
        }
    }
}

/// Prune `carried_deferred_timestamps` entries whose 64-byte `spk_id` is no longer referenced by
/// any contact's `pending_carried_initials`. Returns how many entries were removed.
pub(super) fn prune_carried_timestamps_for_contacts<'a>(
    timestamps: &mut Vec<CarriedDeferredTimestamp>,
    contacts: impl IntoIterator<Item = &'a Contact>,
) -> usize {
    if timestamps.is_empty() {
        return 0;
    }
    let mut active_spks: HashSet<PrekeyId> = HashSet::new();
    for contact in contacts {
        for bytes in &contact.state.pending_carried_initials {
            if let Some(wire) = session::protocol::mailbox_v3::decode_carried_initial(bytes)
                && let Some((spk_id, _)) = initial_spk_and_digest(&wire)
            {
                active_spks.insert(spk_id);
            }
        }
    }
    let before = timestamps.len();
    timestamps.retain(|entry| {
        PrekeyId::try_from(entry.signed_prekey.as_slice())
            .is_ok_and(|spk_id| active_spks.contains(&spk_id))
    });
    before - timestamps.len()
}

/// Collect 64-byte `spk_id`s and manifest digests referenced by deferred inbox initials, carried
/// initials, and buffered `DeferredEnvelope`s so scheduled SPK rotations do not evict prekeys
/// needed to replay them.
pub(super) fn preserved_deferred_prekeys<V: VaultStore>(
    inner: &Inner<V>,
    now_ms: u64,
) -> (Vec<PrekeyId>, Vec<[u8; 64]>) {
    let mut spks: Vec<PrekeyId> = Vec::new();
    let mut digests: Vec<[u8; 64]> = Vec::new();

    let push_pair = |spk_id: PrekeyId,
                     digest: [u8; 64],
                     spks: &mut Vec<PrekeyId>,
                     digests: &mut Vec<[u8; 64]>| {
        if !spks.contains(&spk_id) {
            spks.push(spk_id);
        }
        if digests.len() < MAX_DEFERRED_PINNED_DIGESTS && !digests.contains(&digest) {
            digests.push(digest);
        }
    };

    for entry in &inner.deferred_initials {
        let within_window = entry.deferred_at == 0
            || now_ms.saturating_sub(entry.deferred_at) <= DEFERRED_REPLAY_WINDOW_MS;
        if !within_window {
            continue;
        }
        if let Some(wire) = entry.initial.as_ref()
            && let Some((spk_id, digest)) = initial_spk_and_digest(wire)
        {
            push_pair(spk_id, digest, &mut spks, &mut digests);
        }
    }

    for contact in &inner.contacts {
        for bytes in &contact.state.pending_carried_initials {
            if let Some(wire) = session::protocol::mailbox_v3::decode_carried_initial(bytes)
                && let Some((spk_id, digest)) = initial_spk_and_digest(&wire)
            {
                let within_window = inner
                    .carried_deferred_timestamps
                    .iter()
                    .find(|t| t.signed_prekey.as_slice() == spk_id.as_slice())
                    .is_none_or(|t| {
                        t.deferred_at == 0
                            || now_ms.saturating_sub(t.deferred_at) <= DEFERRED_REPLAY_WINDOW_MS
                    });
                if within_window {
                    push_pair(spk_id, digest, &mut spks, &mut digests);
                }
            }
        }
    }

    for env in &inner.deferred_envelopes {
        let within_window = env.deferred_at == 0
            || now_ms.saturating_sub(env.deferred_at) <= DEFERRED_REPLAY_WINDOW_MS;
        if !within_window {
            continue;
        }
        if let Some(wire) = env.initial_message.as_ref()
            && let Some((spk_id, digest)) = initial_spk_and_digest(wire)
        {
            push_pair(spk_id, digest, &mut spks, &mut digests);
        }
    }

    (spks, digests)
}

#[derive(Default)]
pub(super) struct InitialBatch {
    dirty: bool,
    records: Vec<(AccountId, u64, HistoryEntry)>,
    views: Vec<(AccountId, MessageView, DisplayedEntry)>,
    requeue: BTreeSet<AccountId>,
    grant_peers: BTreeSet<AccountId>,
    touched_peers: BTreeSet<AccountId>,
}

fn is_valid_inbox_ack_id(id: u64) -> bool {
    id != 0 && id <= session::protocol::MAX_SAFE_INTEGER
}

/// Zero is reserved for carried initial messages in mailbox envelopes.
pub(super) fn stage_inbox_ack(pending: &mut Vec<u64>, id: u64) -> bool {
    if !is_valid_inbox_ack_id(id) || pending.contains(&id) {
        return false;
    }
    pending.push(id);
    true
}

pub(super) fn prune_invalid_inbox_acks(pending: &mut Vec<u64>) -> usize {
    let before = pending.len();
    let mut seen = HashSet::new();
    pending.retain(|&id| is_valid_inbox_ack_id(id) && seen.insert(id));
    before - pending.len()
}

/// Outcome of the lock-free 3-phase `accept_one_initial_v3` pipeline for one `InitialMessageV3`.
enum AcceptOneOutcome {
    /// Accepted, committed into `inner`, and ready to be saved + ACKed.
    Accepted,
    /// Already committed earlier (`SHA-512` `carried_digest` dedup); safe to ACK/drop.
    Duplicate,
    /// Permanently invalid or policy-rejected (OPK was NEVER consumed); safe to ACK/drop.
    PermanentDrop,
    /// Transient failure (e.g. relay unreachable during `GetManifestV3` or `ClockSkew`):
    /// OPK was NEVER consumed; caller MUST keep the initial un-ACKed / queued for retry.
    TransientKeep,
    /// Vault generation locked / torn down while awaiting network I/O.
    Aborted,
}

impl<V: VaultStore> Inner<V> {
    pub(super) fn check_outgoing_peer(&self, peer: &AccountId) -> Result<(), StartChatError> {
        if *peer == self.client.account_id() {
            return Err(StartChatError::Other(
                "You cannot start a chat with your own identity key.".into(),
            ));
        }
        Ok(())
    }

    pub(super) async fn save_inbox_changes(
        &mut self,
        history: Vec<(AccountId, u64, HistoryEntry)>,
        outbox: Vec<(AccountId, u64, Option<OutgoingRecord>)>,
    ) -> Result<(), String> {
        if let Err(e) = self.save_with(&history, &outbox).await {
            self.unsaved.extend(history);
            self.unsaved_outbox.extend(outbox);
            self.unsaved_state = true;
            return Err(describe(&e));
        }
        Ok(())
    }

    /// Record OPK consumption or SPK-only fallback probing for an accepted `InitialMessageV3`.
    fn note_accepted_initial_opk(&mut self, wire: &Incoming) {
        const MAX_TRACKED_OPK_CLAIMS: usize = 1024;
        let current_spk = self.client.current_spk_id();
        let on_current_spk = current_spk
            .as_ref()
            .is_some_and(|cur| cur.as_slice() == wire.spk_id.as_ref());
        let unreconciled = self.client.has_unreconciled_publish();

        if let Ok(opk_id) = PrekeyId::try_from(wire.opk_id.as_ref()) {
            if !self.relay_claimed_opks.remove(&opk_id) {
                let charge_pool = unreconciled
                    || match self.relay_opk_queue.as_ref() {
                        Some(queue) => queue.contains(&opk_id),
                        None => on_current_spk,
                    };
                if charge_pool {
                    self.state.used_one_time_prekeys =
                        self.state.used_one_time_prekeys.saturating_add(1);
                    if self.accepted_opks_since_baseline.len() < MAX_TRACKED_OPK_CLAIMS {
                        self.accepted_opks_since_baseline.insert(opk_id);
                    }
                }
            }
        } else if on_current_spk && !unreconciled && now() >= self.opk_fallback_probe_cooldown_until
        {
            self.state.used_one_time_prekeys = self.state.used_one_time_prekeys.max(REFILL_USED);
            self.opk_fallback_probe_pending = true;
        }
    }
}

impl<V: VaultStore> Engine<V> {
    /// Acknowledge persisted inbox IDs via `handshake.v3/AckInitialMessagesV3`, releasing
    /// `self.inner` across network RTTs and handling one-shot `StaleCertSeq` re-sign without
    /// acquiring `cert_rotation_lock`. Returns `Ok(Some(reason))` if the caller must drop
    /// `inbox_lock` and run `rotate_operational_key_for_reason(reason)` before retrying.
    async fn ack_pending_inbox_v3(
        &self,
        vgen: u64,
        allow_rotation: bool,
    ) -> Result<Option<CertRotationReason>, String> {
        loop {
            if !self.is_live(vgen) {
                return Ok(None);
            }
            let next_batch = {
                let mut guard = self.lock_inner().await;
                if !self.is_live(vgen) {
                    return Ok(None);
                }
                let Some(inner) = guard.as_mut() else {
                    return Ok(None);
                };
                if prune_invalid_inbox_acks(&mut inner.state.pending_inbox_acks) > 0 {
                    inner.save_state().await.map_err(|e| describe(&e))?;
                    if !self.is_live(vgen) {
                        return Ok(None);
                    }
                }
                if inner.needs_save() || inner.state.pending_inbox_acks.is_empty() {
                    return Ok(None);
                }
                let count = inner.state.pending_inbox_acks.len().min(100);
                let ids = inner.state.pending_inbox_acks[..count].to_vec();
                match inner
                    .client
                    .sign_ack_initial_messages_v3(&inner.audience, &ids)
                {
                    Ok(mut reqs) => match reqs.pop() {
                        Some(req) => (inner.server.clone(), req, ids),
                        None => return Ok(None),
                    },
                    Err(e) => {
                        if e.kind() == ErrorKind::ClockSkew {
                            self.warn_clock_skew(inner.client.clock().offset_ms());
                        }
                        self.check_protocol_error(ProtocolRpcScope::CoreV3, &e);
                        return Err(describe(&e));
                    }
                }
            };

            let (server, mut req, ids) = next_batch;
            let ack_res = Fetch::client(&server)
                .ack_initial_messages_v3(req.clone())
                .await
                .map_err(session::Error::from);
            if !self.is_live(vgen) {
                return Ok(None);
            }
            match ack_res {
                Ok(_) => {
                    let mut guard = self.lock_inner().await;
                    if !self.is_live(vgen) {
                        return Ok(None);
                    }
                    if let Some(inner) = guard.as_mut() {
                        let id_set: HashSet<u64> = ids.into_iter().collect();
                        let before = inner.state.pending_inbox_acks.len();
                        inner
                            .state
                            .pending_inbox_acks
                            .retain(|id| !id_set.contains(id));
                        if before != inner.state.pending_inbox_acks.len()
                            && let Err(e) = inner.save_state().await
                            && self.is_live(vgen)
                        {
                            self.ui.log(format!(
                                "failed to save acknowledged inbox IDs (will retry): {}",
                                describe(&e)
                            ));
                        }
                    }
                }
                Err(e) if e.needs_resign() || e.needs_cert_renewal() => {
                    match self.plan_cert_recovery_without_rotating(vgen, &e).await? {
                        CertRecoveryNeed::RotateThenRetry(reason) => {
                            if allow_rotation {
                                return Ok(Some(reason));
                            }
                            self.check_protocol_error(ProtocolRpcScope::CoreV3, &e);
                            return Err(describe(&e));
                        }
                        CertRecoveryNeed::ResignReady => {
                            let resigned = {
                                let guard = self.lock_inner().await;
                                if !self.is_live(vgen) {
                                    return Ok(None);
                                }
                                guard
                                    .as_ref()
                                    .ok_or("locked")?
                                    .client
                                    .resign_ack_initial_messages_v3(&req)
                                    .map_err(|err| describe(&err))?
                            };
                            req = resigned;
                            let retry_res = Fetch::client(&server)
                                .ack_initial_messages_v3(req)
                                .await
                                .map_err(session::Error::from);
                            if !self.is_live(vgen) {
                                return Ok(None);
                            }
                            match retry_res {
                                Ok(_) => {
                                    let mut guard = self.lock_inner().await;
                                    if self.is_live(vgen)
                                        && let Some(inner) = guard.as_mut()
                                    {
                                        let id_set: HashSet<u64> = ids.into_iter().collect();
                                        inner
                                            .state
                                            .pending_inbox_acks
                                            .retain(|id| !id_set.contains(id));
                                        let _ = inner.save_state().await;
                                    }
                                    continue;
                                }
                                Err(retry_err) => {
                                    if retry_err.needs_cert_renewal()
                                        && allow_rotation
                                        && let CertRecoveryNeed::RotateThenRetry(reason) = self
                                            .plan_cert_recovery_without_rotating(vgen, &retry_err)
                                            .await?
                                    {
                                        return Ok(Some(reason));
                                    }
                                    self.check_protocol_error(ProtocolRpcScope::CoreV3, &retry_err);
                                    return Err(describe(&retry_err));
                                }
                            }
                        }
                    }
                }
                Err(e) => {
                    self.check_protocol_error(ProtocolRpcScope::CoreV3, &e);
                    return Err(describe(&e));
                }
            }
        }
    }

    async fn acquire_inbox_lock<'a>(
        &'a self,
        cancel: &mut Option<(&mut futures_channel::oneshot::Receiver<()>, &mut bool)>,
    ) -> Option<futures_util::lock::MutexGuard<'a, ()>> {
        if let Some((rx, settled)) = cancel.as_mut() {
            let lock_fut = self.inbox_lock.lock();
            futures_util::pin_mut!(lock_fut);
            match futures_util::future::select(lock_fut, &mut **rx).await {
                futures_util::future::Either::Left((guard, _)) => Some(guard),
                futures_util::future::Either::Right(_) => {
                    **settled = true;
                    None
                }
            }
        } else {
            Some(self.inbox_lock.lock().await)
        }
    }

    /// Run `ack_pending_inbox_v3` while strictly respecting Lock DAG: if `StaleCertSeq`
    /// (`RotationRequired`) or `CertExpired` requires off-thread `slh_signer` rotation, drops
    /// `inbox_guard` BEFORE calling `rotate_operational_key_for_reason`, re-acquires
    /// `inbox_lock`, and retries once. Returns `Ok(false)` if cancelled while re-acquiring lock.
    async fn ack_pending_inbox_with_lock_drop<'a>(
        &'a self,
        vgen: u64,
        inbox_guard: &mut Option<futures_util::lock::MutexGuard<'a, ()>>,
        cancel: &mut Option<(&mut futures_channel::oneshot::Receiver<()>, &mut bool)>,
    ) -> Result<bool, String> {
        if let Some(reason) = self.ack_pending_inbox_v3(vgen, true).await? {
            drop(inbox_guard.take());
            self.rotate_operational_key_for_reason(reason).await?;
            if !self.is_live(vgen) {
                return Ok(true);
            }
            let Some(g) = self.acquire_inbox_lock(cancel).await else {
                return Ok(false);
            };
            *inbox_guard = Some(g);
            if !self.is_live(vgen) {
                return Ok(true);
            }
            let _ = self.ack_pending_inbox_v3(vgen, false).await?;
        }
        Ok(true)
    }

    /// Unified lock-free 3-phase initial receive pipeline (standalone inbox, deferred inbox, or
    /// carried mailbox `InitialMessageV3`):
    ///
    /// 1. Under `self.inner`: `begin_accept_initial_v3` (zero mutations; OPK unconsumed).
    /// 2. Outside ALL locks: `fetch_and_verify_sender_cert_v3` (all 6 §5.2 checks).
    /// 3. Under `self.inner`: `commit_accept_initial_v3` + apply to contact / `InitialBatch`.
    async fn accept_one_initial_v3(
        &self,
        vgen: u64,
        wire: &Incoming,
        expected_peer: Option<&AccountId>,
        batch: &mut InitialBatch,
    ) -> AcceptOneOutcome {
        // Step 1: Provisional decapsulation & AEAD under `self.inner` (zero mutations).
        let (prov, server, clock, existing_pin) = {
            let guard = self.lock_inner().await;
            if !self.is_live(vgen) {
                return AcceptOneOutcome::Aborted;
            }
            let Some(inner) = guard.as_ref() else {
                return AcceptOneOutcome::Aborted;
            };
            match inner.client.begin_accept_initial_v3(&inner.audience, wire) {
                Ok(ProvisionalInitialOutcome::Duplicate { .. }) => {
                    return AcceptOneOutcome::Duplicate;
                }
                Ok(ProvisionalInitialOutcome::Provisional(prov)) => {
                    let sender_id = prov.sender_account_id();
                    if sender_id == inner.client.account_id() {
                        self.ui
                            .log("ignored incoming initial message from own account");
                        return AcceptOneOutcome::PermanentDrop;
                    }
                    if let Some(expected) = expected_peer
                        && sender_id != *expected
                    {
                        self.ui.log(format!(
                            "ignored carried initial from {} inside {}'s mailbox slot",
                            short(&sender_id),
                            short(expected)
                        ));
                        return AcceptOneOutcome::PermanentDrop;
                    }
                    let existing_pin = inner.client.peer_pin(&sender_id).cloned();
                    let server = inner.server.clone();
                    let clock = inner.client.clock().clone();
                    (prov, server, clock, existing_pin)
                }
                Err(e) => {
                    if e.is_transient_inbox_error() {
                        return AcceptOneOutcome::TransientKeep;
                    }
                    self.ui.log(format!(
                        "ignored invalid incoming initial message: {}",
                        describe(&e)
                    ));
                    return AcceptOneOutcome::PermanentDrop;
                }
            }
        };

        let sender_id = prov.sender_account_id();

        // Step 2: Fetch & verify sender `DelegationCert` outside ALL locks (§5.2).
        let verified = match session::fetch_and_verify_sender_cert_v3(
            &Fetch::client(&server),
            &prov,
            existing_pin.as_ref(),
            &clock,
        )
        .await
        {
            Ok(v) => v,
            Err(e) => {
                if !self.is_live(vgen) {
                    return AcceptOneOutcome::Aborted;
                }
                self.check_protocol_error(ProtocolRpcScope::CoreV3, &e);
                if e.kind() == ErrorKind::ClockSkew {
                    self.warn_clock_skew(clock.offset_ms());
                }
                if e.is_transient_inbox_error() {
                    self.ui.log(format!(
                        "deferring initial message from {} until sender certificate can be verified: {}",
                        short(&sender_id),
                        describe(&e)
                    ));
                    return AcceptOneOutcome::TransientKeep;
                }
                // Permanent rejection: record security alert on any existing contact (OPK unconsumed).
                {
                    let mut guard = self.lock_inner().await;
                    if !self.is_live(vgen) {
                        return AcceptOneOutcome::Aborted;
                    }
                    if let Some(inner) = guard.as_mut()
                        && let Some(contact) = inner.contact(&sender_id)
                        && contact.record_policy_error(e.kind())
                    {
                        batch.dirty = true;
                    }
                }
                self.ui.log(format!(
                    "rejected initial message from {}: {}",
                    short(&sender_id),
                    describe(&e)
                ));
                return AcceptOneOutcome::PermanentDrop;
            }
        };

        if !self.is_live(vgen) {
            return AcceptOneOutcome::Aborted;
        }

        // Step 3: Commit OPK consumption / SPK replay & update contact under `self.inner`.
        let mut guard = self.lock_inner().await;
        if !self.is_live(vgen) {
            return AcceptOneOutcome::Aborted;
        }
        let Some(inner) = guard.as_mut() else {
            return AcceptOneOutcome::Aborted;
        };
        let accepted = match inner.client.commit_accept_initial_v3(
            *prov,
            verified,
            Fetch::client(&inner.server),
        ) {
            Ok(a) => a,
            Err(e) if e.kind() == ErrorKind::DuplicateMessage => {
                return AcceptOneOutcome::Duplicate;
            }
            Err(e) => {
                if let Some(contact) = inner.contact(&sender_id)
                    && contact.record_policy_error(e.kind())
                {
                    batch.dirty = true;
                }
                self.ui.log(format!(
                    "could not commit initial message from {}: {}",
                    short(&sender_id),
                    describe(&e)
                ));
                return AcceptOneOutcome::PermanentDrop;
            }
        };

        inner.note_accepted_initial_opk(wire);
        self.apply_accepted_initial(inner, accepted, batch);
        batch.dirty = true;
        AcceptOneOutcome::Accepted
    }

    fn apply_accepted_initial(
        &self,
        inner: &mut Inner<V>,
        accepted: session::AcceptedInitial<Connect>,
        batch: &mut InitialBatch,
    ) {
        let peer = accepted.sender_account_id;
        let root_pk = accepted.sender_root_pk;
        let server_now = inner.client.clock().now();
        let incoming_token_hash = accepted.inbound_token_hash;
        let first_message = accepted.first_message;
        let session = accepted.session;

        let contact = match inner.contacts.iter().position(|c| c.peer == peer) {
            Some(index) => {
                if inner.contacts[index].root_pk != root_pk {
                    self.ui.log(format!(
                        "rejected initial message from {}: root identity key mismatch",
                        short(&peer)
                    ));
                    return;
                }
                let auto_register_grant = match inner.contacts[index].replace_session(session) {
                    Ok(took_over) => {
                        inner.contacts[index].state.security_alert = SECURITY_ALERT_NONE;
                        if took_over && inner.contacts[index].state.needs_requeue_sealed {
                            batch.requeue.insert(peer);
                        }
                        (!inner.contacts[index].state.request
                            && !inner.contacts[index].state.provisional)
                            .then_some(took_over)
                    }
                    Err(e) => {
                        self.ui.log(format!(
                            "rejected incoming session from {}: {}",
                            short(&peer),
                            describe(&e)
                        ));
                        inner.contacts[index].record_policy_error(e.kind());
                        return;
                    }
                };
                if let Some(pin_active) = auto_register_grant
                    && inner
                        .stage_write_token_grant(&peer, incoming_token_hash, pin_active)
                        .is_ok()
                {
                    batch.grant_peers.insert(peer);
                }
                &mut inner.contacts[index]
            }
            None => {
                let conversation_gen = inner.allocate_conversation_gen();
                let contact = Contact {
                    peer,
                    root_pk,
                    session,
                    deferred_carried: 0,
                    state: ContactState {
                        peer: peer.as_bytes().to_vec(),
                        root_pk: root_pk.as_bytes().to_vec(),
                        request: true,
                        greeting_delivery: GREETING_DELIVERY_CONFIRMED,
                        conversation_gen,
                        ..Default::default()
                    },
                };
                self.ui.log(format!("chat request from {}", short(&peer)));
                inner.contacts.push(contact);
                inner.contacts.last_mut().expect("just pushed")
            }
        };

        batch.touched_peers.insert(peer);
        let content = Content::from_bytes(&first_message);
        if let Some(Kind::Hello(ref hello)) = content.kind {
            let _ = contact.session.check_peer_hello(hello);
        }
        let (index, entry) = match contact.add_received_at(content, false, server_now) {
            Ok(record) => record,
            Err(reason) => {
                self.ui.log(format!(
                    "Skipped initial message history entry for {}. {reason}",
                    short(&peer)
                ));
                return;
            }
        };
        if self.ui.open.get_untracked() == Some(peer) {
            let (counts_unread, clock) = entry_read_tracking(&entry);
            batch.views.push((
                peer,
                contact.message_at(index, entry.clone(), server_now),
                DisplayedEntry {
                    index,
                    counts_unread,
                    clock,
                },
            ));
        }
        batch.records.push((peer, index, entry));
    }

    pub(super) async fn save_initial_batch(
        &self,
        inner: &mut Inner<V>,
        mut batch: InitialBatch,
    ) -> Result<(), String> {
        let vgen = self.vault_gen();
        let mut outgoing = vec![];
        let mut changed = vec![];
        let mut requeued_outcomes = vec![];
        for peer in batch.requeue {
            match inner.requeue_sealed(&peer).await {
                Ok(outcome) => {
                    if !self.is_live(vgen) {
                        return Ok(());
                    }
                    outcome.log_missing(&self.ui, &peer);
                    outgoing.extend(outcome.outbox.clone());
                    batch.records.extend(records(&peer, &outcome.history));
                    changed.push((peer, outcome.history.clone()));
                    requeued_outcomes.push((peer, outcome));
                }
                Err(e) => {
                    if !self.is_live(vgen) {
                        return Ok(());
                    }
                    self.ui.log(format!(
                        "could not requeue pending messages for {} (will retry): {e}",
                        short(&peer)
                    ));
                }
            }
        }
        inner.save_inbox_changes(batch.records, outgoing).await?;
        if !self.is_live(vgen) {
            return Ok(());
        }
        for (peer, outcome) in &requeued_outcomes {
            self.finalize_requeue_gone(vgen, inner, peer, outcome).await;
            if !self.is_live(vgen) {
                return Ok(());
            }
        }
        for (peer, history) in changed {
            self.show_changes(inner, &peer, &history);
        }
        if let Some(open) = self.ui.open.get_untracked() {
            let mut views = Vec::new();
            let mut displayed_entries = Vec::new();
            for (peer, view, displayed) in batch.views {
                if peer == open {
                    views.push(view);
                    displayed_entries.push(displayed);
                }
            }
            let showed_views = !views.is_empty();
            self.show_new(inner, &open, views);
            if showed_views {
                self.acknowledge_appended_displayed(inner, &open, &displayed_entries)
                    .await;
            }
        }
        if self.is_live(vgen) {
            self.refresh_contacts(inner);
        }
        Ok(())
    }

    /// Take every pending initial message waiting in our inbox.
    pub(super) async fn take_initial_messages(&self) -> Result<bool, String> {
        self.take_initial_messages_inner(None)
            .await
            .map(|(any_progress, _, _)| any_progress)
    }

    /// Cancel-safe variant of [`Self::take_initial_messages`] for bounded `flush_through_index`.
    pub(super) async fn take_initial_messages_until_settled(
        &self,
        cancel: &mut futures_channel::oneshot::Receiver<()>,
        settled: &mut bool,
    ) -> Result<bool, String> {
        self.take_initial_messages_inner(Some((cancel, settled)))
            .await
            .map(|(any_progress, _, _)| any_progress)
    }

    /// Drain pending inbox initials and replay any newly unblocked deferred envelopes.
    ///
    /// Returns `(any_progress, replayed_peers, drained_all)`.
    pub(super) async fn take_initial_messages_with_replayed(
        &self,
    ) -> Result<(bool, BTreeSet<AccountId>, bool), String> {
        self.take_initial_messages_inner(None).await
    }

    async fn take_initial_messages_inner(
        &self,
        mut cancel: Option<(&mut futures_channel::oneshot::Receiver<()>, &mut bool)>,
    ) -> Result<(bool, BTreeSet<AccountId>, bool), String> {
        let vgen = self.vault_gen();
        let mut any_progress = false;
        let mut drained_all = false;
        let mut any_transient_unacked = false;
        let mut pre_final_list_cursor = 0u64;
        let mut after_id = 0u64;
        let mut all_grant_peers: BTreeSet<AccountId> = BTreeSet::new();
        let mut inbox_peers: BTreeSet<AccountId> = BTreeSet::new();
        let mut all_replayed: BTreeSet<AccountId> = BTreeSet::new();

        let Some(first_guard) = self.acquire_inbox_lock(&mut cancel).await else {
            return Ok((false, BTreeSet::new(), false));
        };
        let mut inbox_guard = Some(first_guard);
        if !self.is_live(vgen) {
            return Ok((false, BTreeSet::new(), false));
        }

        for _ in 0..MAX_INBOX_PAGES {
            if !self.is_live(vgen) {
                return Ok((false, BTreeSet::new(), false));
            }
            if let Some((rx, settled)) = cancel.as_mut()
                && !matches!(rx.try_recv(), Ok(None))
            {
                **settled = true;
                break;
            }
            {
                let mut guard = self.lock_inner().await;
                if !self.is_live(vgen) {
                    return Ok((false, BTreeSet::new(), false));
                }
                let Some(inner) = guard.as_mut() else {
                    break;
                };
                if inner.needs_save() {
                    inner.save(&[]).await.map_err(|e| describe(&e))?;
                }
                if !self.is_live(vgen) {
                    return Ok((false, BTreeSet::new(), false));
                }
            }
            if !self
                .ack_pending_inbox_with_lock_drop(vgen, &mut inbox_guard, &mut cancel)
                .await?
            {
                return Ok((any_progress, all_replayed, false));
            }
            if !self.is_live(vgen) {
                return Ok((false, BTreeSet::new(), false));
            }
            if let Some((rx, settled)) = cancel.as_mut()
                && !matches!(rx.try_recv(), Ok(None))
            {
                **settled = true;
                break;
            }

            let mut retried_list_cert = false;
            let (inbox, cursor_before_list) = loop {
                let (server, mut list_req, cursor_now) = {
                    let guard = self.lock_inner().await;
                    if !self.is_live(vgen) {
                        return Ok((false, BTreeSet::new(), false));
                    }
                    let Some(inner) = guard.as_ref() else {
                        return Ok((any_progress, all_replayed, drained_all));
                    };
                    let cursor_now = inner.client.mailbox_cursor();
                    match inner
                        .client
                        .sign_list_initial_messages_v3(&inner.audience, after_id, 0)
                    {
                        Ok(req) => (inner.server.clone(), req, cursor_now),
                        Err(e) => {
                            if e.kind() == ErrorKind::ClockSkew {
                                self.warn_clock_skew(inner.client.clock().offset_ms());
                            }
                            self.check_protocol_error(ProtocolRpcScope::CoreV3, &e);
                            return Err(describe(&e));
                        }
                    }
                };
                self.inbox_drained_clean.set(false);
                let raw_inbox: session::Result<_> = if let Some((rx, settled)) = cancel.as_mut() {
                    let client = Fetch::client(&server);
                    let list_fut = client.list_initial_messages_v3(list_req.clone());
                    futures_util::pin_mut!(list_fut);
                    match futures_util::future::select(list_fut, &mut **rx).await {
                        futures_util::future::Either::Left((res, _)) => {
                            res.map_err(session::Error::from)
                        }
                        futures_util::future::Either::Right(_) => {
                            **settled = true;
                            return Ok((any_progress, all_replayed, false));
                        }
                    }
                } else {
                    Fetch::client(&server)
                        .list_initial_messages_v3(list_req.clone())
                        .await
                        .map_err(session::Error::from)
                };
                if !self.is_live(vgen) {
                    return Ok((false, BTreeSet::new(), false));
                }
                match raw_inbox {
                    Ok(resp) => {
                        break (session::parse_listed_initial_messages_v3(&resp), cursor_now);
                    }
                    Err(e)
                        if (e.needs_resign() || e.needs_cert_renewal()) && !retried_list_cert =>
                    {
                        retried_list_cert = true;
                        match self.plan_cert_recovery_without_rotating(vgen, &e).await? {
                            CertRecoveryNeed::RotateThenRetry(reason) => {
                                drop(inbox_guard.take());
                                self.rotate_operational_key_for_reason(reason).await?;
                                if !self.is_live(vgen) {
                                    return Ok((false, BTreeSet::new(), false));
                                }
                                let Some(g) = self.acquire_inbox_lock(&mut cancel).await else {
                                    return Ok((any_progress, all_replayed, false));
                                };
                                inbox_guard = Some(g);
                                if !self.is_live(vgen) {
                                    return Ok((false, BTreeSet::new(), false));
                                }
                                continue;
                            }
                            CertRecoveryNeed::ResignReady => {
                                let resigned = {
                                    let guard = self.lock_inner().await;
                                    if !self.is_live(vgen) {
                                        return Ok((false, BTreeSet::new(), false));
                                    }
                                    guard
                                        .as_ref()
                                        .ok_or("locked")?
                                        .client
                                        .resign_list_initial_messages_v3(&list_req)
                                        .map_err(|err| describe(&err))?
                                };
                                list_req = resigned;
                                let retry_res: session::Result<_> = if let Some((rx, settled)) =
                                    cancel.as_mut()
                                {
                                    let client = Fetch::client(&server);
                                    let list_fut = client.list_initial_messages_v3(list_req);
                                    futures_util::pin_mut!(list_fut);
                                    match futures_util::future::select(list_fut, &mut **rx).await {
                                        futures_util::future::Either::Left((res, _)) => {
                                            res.map_err(session::Error::from)
                                        }
                                        futures_util::future::Either::Right(_) => {
                                            **settled = true;
                                            return Ok((any_progress, all_replayed, false));
                                        }
                                    }
                                } else {
                                    Fetch::client(&server)
                                        .list_initial_messages_v3(list_req)
                                        .await
                                        .map_err(session::Error::from)
                                };
                                if !self.is_live(vgen) {
                                    return Ok((false, BTreeSet::new(), false));
                                }
                                match retry_res {
                                    Ok(resp) => {
                                        break (
                                            session::parse_listed_initial_messages_v3(&resp),
                                            cursor_now,
                                        );
                                    }
                                    Err(retry_err) if retry_err.needs_cert_renewal() => {
                                        if let CertRecoveryNeed::RotateThenRetry(reason) = self
                                            .plan_cert_recovery_without_rotating(vgen, &retry_err)
                                            .await?
                                        {
                                            drop(inbox_guard.take());
                                            self.rotate_operational_key_for_reason(reason).await?;
                                            if !self.is_live(vgen) {
                                                return Ok((false, BTreeSet::new(), false));
                                            }
                                            let Some(g) =
                                                self.acquire_inbox_lock(&mut cancel).await
                                            else {
                                                return Ok((any_progress, all_replayed, false));
                                            };
                                            inbox_guard = Some(g);
                                            if !self.is_live(vgen) {
                                                return Ok((false, BTreeSet::new(), false));
                                            }
                                            continue;
                                        }
                                        self.check_protocol_error(
                                            ProtocolRpcScope::CoreV3,
                                            &retry_err,
                                        );
                                        return Err(describe(&retry_err));
                                    }
                                    Err(retry_err) => {
                                        self.check_protocol_error(
                                            ProtocolRpcScope::CoreV3,
                                            &retry_err,
                                        );
                                        return Err(describe(&retry_err));
                                    }
                                }
                            }
                        }
                    }
                    Err(e) => {
                        self.check_protocol_error(ProtocolRpcScope::CoreV3, &e);
                        return Err(describe(&e));
                    }
                }
            };

            pre_final_list_cursor = cursor_before_list;
            let has_more = inbox.has_more;
            let next_after_id = inbox.next_after_id;

            let mut batch = InitialBatch::default();
            let mut ids_to_ack: Vec<u64> = inbox.malformed_ids;
            if !ids_to_ack.is_empty() {
                self.ui.log(format!(
                    "discarded {} malformed initial message(s) from inbox",
                    ids_to_ack.len()
                ));
            }

            for wire in &inbox.messages {
                match self
                    .accept_one_initial_v3(vgen, wire, None, &mut batch)
                    .await
                {
                    AcceptOneOutcome::Accepted
                    | AcceptOneOutcome::Duplicate
                    | AcceptOneOutcome::PermanentDrop => {
                        ids_to_ack.push(wire.id);
                    }
                    AcceptOneOutcome::TransientKeep => {
                        any_transient_unacked = true;
                    }
                    AcceptOneOutcome::Aborted => {
                        return Ok((false, BTreeSet::new(), false));
                    }
                }
            }

            let dirty = {
                let mut guard = self.lock_inner().await;
                if !self.is_live(vgen) {
                    return Ok((false, BTreeSet::new(), false));
                }
                let Some(inner) = guard.as_mut() else {
                    break;
                };
                for id in ids_to_ack {
                    if stage_inbox_ack(&mut inner.state.pending_inbox_acks, id) {
                        batch.dirty = true;
                    }
                }
                if batch.dirty {
                    any_progress = true;
                    let grant_peers = std::mem::take(&mut batch.grant_peers);
                    let touched_peers = std::mem::take(&mut batch.touched_peers);
                    self.save_initial_batch(inner, batch).await?;
                    if !self.is_live(vgen) {
                        return Ok((false, BTreeSet::new(), false));
                    }
                    all_grant_peers.extend(grant_peers);
                    inbox_peers.extend(touched_peers);
                    true
                } else {
                    false
                }
            };

            if dirty {
                if !self.is_live(vgen) {
                    return Ok((false, BTreeSet::new(), false));
                }
                if !self
                    .ack_pending_inbox_with_lock_drop(vgen, &mut inbox_guard, &mut cancel)
                    .await?
                {
                    return Ok((any_progress, all_replayed, false));
                }
            }
            if !has_more {
                drained_all = !any_transient_unacked;
                break;
            }
            match next_after_id {
                Some(next) if next > after_id => after_id = next,
                _ => break,
            }
        }

        if drained_all && self.is_live(vgen) {
            let guard = self.lock_inner().await;
            if self.is_live(vgen)
                && guard
                    .as_ref()
                    .is_some_and(|inner| inner.state.pending_inbox_acks.is_empty())
            {
                self.inbox_drained_clean.set(true);
            }
        }
        // Release `inbox_lock` BEFORE grant flushes and deferred-envelope replay.
        drop(inbox_guard.take());

        for peer in all_grant_peers {
            if !self.is_live(vgen) {
                return Ok((false, BTreeSet::new(), false));
            }
            let _ = self.flush_pending_grants_for_peer(&peer).await;
        }

        let drop_up_to = drained_all.then_some(pre_final_list_cursor);
        let mut replay_grants = BTreeSet::new();
        if !inbox_peers.is_empty() && self.is_live(vgen) {
            for peer in inbox_peers {
                if !self.is_live(vgen) {
                    return Ok((false, BTreeSet::new(), false));
                }
                if let Ok((replayed_peers, grants)) = self
                    .replay_deferred_envelopes(vgen, Some(&peer), drop_up_to, None)
                    .await
                {
                    for replayed in &replayed_peers {
                        self.clear_approval_backoff(replayed);
                    }
                    all_replayed.extend(replayed_peers);
                    replay_grants.extend(grants);
                }
            }
        }
        for peer in replay_grants {
            if !self.is_live(vgen) {
                return Ok((false, BTreeSet::new(), false));
            }
            let _ = self.flush_pending_grants_for_peer(&peer).await;
        }
        Ok((any_progress, all_replayed, drained_all))
    }

    /// Lock-free replay of any deferred inbox initials persisted locally. Returns peers whose
    /// newly accepted sessions staged write-token grants to flush outside `self.inner`.
    pub(super) async fn replay_deferred_initials(
        &self,
        vgen: u64,
    ) -> Result<BTreeSet<AccountId>, String> {
        let (entries, mut dirty) = {
            let mut guard = self.lock_inner().await;
            if !self.is_live(vgen) {
                return Ok(BTreeSet::new());
            }
            let Some(inner) = guard.as_mut() else {
                return Ok(BTreeSet::new());
            };
            let (pruned, modified) =
                sanitize_deferred_initials(&mut inner.deferred_initials, now());
            if pruned > 0 {
                self.ui.log(format!(
                    "Removed {pruned} invalid, duplicate, or excess deferred initial message(s)."
                ));
            }
            let entries = std::mem::take(&mut inner.deferred_initials);
            (entries, pruned > 0 || modified)
        };
        if entries.is_empty() && !dirty {
            return Ok(BTreeSet::new());
        }

        let mut batch = InitialBatch {
            dirty,
            ..Default::default()
        };
        let mut remaining = Vec::new();

        for entry in entries {
            let Some(wire) = entry.initial.as_ref() else {
                batch.dirty = true;
                continue;
            };
            match self
                .accept_one_initial_v3(vgen, wire, None, &mut batch)
                .await
            {
                AcceptOneOutcome::Accepted
                | AcceptOneOutcome::Duplicate
                | AcceptOneOutcome::PermanentDrop => {
                    batch.dirty = true;
                }
                AcceptOneOutcome::TransientKeep => {
                    remaining.push(entry);
                }
                AcceptOneOutcome::Aborted => {
                    return Ok(BTreeSet::new());
                }
            }
        }

        let mut guard = self.lock_inner().await;
        if !self.is_live(vgen) {
            return Ok(BTreeSet::new());
        }
        let Some(inner) = guard.as_mut() else {
            return Ok(BTreeSet::new());
        };
        if !remaining.is_empty() {
            remaining.extend(std::mem::take(&mut inner.deferred_initials));
            let _ = sanitize_deferred_initials(&mut remaining, now());
            inner.deferred_initials = remaining;
        }
        if !batch.dirty {
            dirty = false;
            let _ = dirty;
            return Ok(BTreeSet::new());
        }
        let grant_peers = std::mem::take(&mut batch.grant_peers);
        self.save_initial_batch(inner, batch).await?;
        Ok(grant_peers)
    }

    /// Lock-free join of carried `InitialMessageV3`s queued on `peer`. Releases `self.inner`
    /// while verifying sender certificates via `GetManifestV3` so no lock is ever held across I/O.
    pub(super) async fn join_carried(
        &self,
        vgen: u64,
        peer: &AccountId,
    ) -> Result<JoinCarriedOutcome, String> {
        let carried_bytes = {
            let mut guard = self.lock_inner().await;
            if !self.is_live(vgen) {
                return Ok(JoinCarriedOutcome::default());
            }
            let Some(inner) = guard.as_mut() else {
                return Ok(JoinCarriedOutcome::default());
            };
            let Some(contact) = inner.contact(peer) else {
                return Ok(JoinCarriedOutcome::default());
            };
            if contact.state.pending_carried_initials.is_empty() {
                contact.deferred_carried = 0;
                return Ok(JoinCarriedOutcome::default());
            }
            std::mem::take(&mut contact.state.pending_carried_initials)
        };

        let mut batch = InitialBatch::default();
        let mut remaining: Vec<Vec<u8>> = Vec::new();

        for raw in carried_bytes {
            let Some(wire) = session::protocol::mailbox_v3::decode_carried_initial(&raw) else {
                batch.dirty = true;
                continue;
            };
            match self
                .accept_one_initial_v3(vgen, &wire, Some(peer), &mut batch)
                .await
            {
                AcceptOneOutcome::Accepted
                | AcceptOneOutcome::Duplicate
                | AcceptOneOutcome::PermanentDrop => {
                    batch.dirty = true;
                }
                AcceptOneOutcome::TransientKeep => {
                    remaining.push(raw);
                }
                AcceptOneOutcome::Aborted => {
                    return Ok(JoinCarriedOutcome::default());
                }
            }
        }

        let mut guard = self.lock_inner().await;
        if !self.is_live(vgen) {
            return Ok(JoinCarriedOutcome::default());
        }
        let Some(inner) = guard.as_mut() else {
            return Ok(JoinCarriedOutcome::default());
        };
        let has_deferred = !remaining.is_empty();
        if let Some(contact) = inner.contact(peer) {
            let existing = std::mem::take(&mut contact.state.pending_carried_initials);
            for raw in existing {
                if !remaining.contains(&raw) && remaining.len() < MAX_PENDING_CARRIED_INITIALS {
                    remaining.push(raw);
                }
            }
            contact.deferred_carried = remaining.len();
            contact.state.pending_carried_initials = remaining;
        }
        if prune_carried_timestamps_for_contacts(
            &mut inner.carried_deferred_timestamps,
            &inner.contacts,
        ) > 0
        {
            batch.dirty = true;
        }
        let grant_peers = std::mem::take(&mut batch.grant_peers);
        if batch.dirty {
            self.save_initial_batch(inner, batch).await?;
        }
        Ok(JoinCarriedOutcome {
            has_deferred,
            grant_peers,
        })
    }

    /// Reconcile an interrupted local SPK publish or pending cert rotation against the relay via
    /// `GetManifestV3` while holding `self.publish_lock` (releasing `self.inner` across network I/O).
    async fn reconcile_pending_publish_locked(
        &self,
        vgen: u64,
    ) -> Result<ReconcilePendingPublish, String> {
        let (server, audience, account_id, known_cert_seq) = {
            let guard = self.lock_inner().await;
            if !self.is_live(vgen) {
                return Ok(ReconcilePendingPublish::NoOp);
            }
            let Some(inner) = guard.as_ref() else {
                return Ok(ReconcilePendingPublish::NoOp);
            };
            if !inner.client.has_unreconciled_publish() && !inner.client.has_pending_cert() {
                return Ok(ReconcilePendingPublish::NoOp);
            }
            (
                inner.server.clone(),
                inner.audience.clone(),
                inner.client.account_id(),
                inner.client.active_cert_seq(),
            )
        };

        let resp = match Fetch::client_without_refused_hook(&server)
            .get_manifest_v3(GetManifestV3Request {
                account_id: Bytes::copy_from_slice(account_id.as_bytes()),
                known_cert_seq,
                requested_cert_seq: 0,
            })
            .await
        {
            Ok(r) => r,
            Err(e) => {
                let se = session::Error::from(e);
                if se.kind() == ErrorKind::NotFound {
                    return Ok(ReconcilePendingPublish::NoOp);
                }
                self.check_protocol_error(ProtocolRpcScope::CoreV3, &se);
                return Err(describe(&se));
            }
        };
        if !self.is_live(vgen) {
            return Ok(ReconcilePendingPublish::NoOp);
        }

        let mut guard = self.lock_inner().await;
        if !self.is_live(vgen) {
            return Ok(ReconcilePendingPublish::NoOp);
        }
        let Some(inner) = guard.as_mut() else {
            return Ok(ReconcilePendingPublish::NoOp);
        };
        match inner.client.reconcile_with_manifest_v3(&resp, &audience) {
            Ok(ReconcileOutcome::PendingCertPromoted { cert_seq }) => {
                inner.state.needs_publish = false;
                if inner.state.published_at == 0 {
                    inner.state.published_at = now();
                }
                let _ = inner.save_state().await;
                if self.is_live(vgen) {
                    self.startup.on_publish_succeeded();
                    self.refresh_me(inner);
                    self.close_ws_for_notify_key_reload();
                    self.ui.log(format!(
                        "reconciled operational signing key rotation (cert #{cert_seq})"
                    ));
                }
                Ok(ReconcilePendingPublish::Landed)
            }
            Ok(ReconcileOutcome::ActiveMatchesServer {
                publish_landed: true,
                ..
            }) => {
                inner.state.needs_publish = false;
                inner.state.published_at = now();
                let _ = inner.save_state().await;
                if self.is_live(vgen) {
                    self.startup.on_publish_succeeded();
                    self.refresh_me(inner);
                    self.close_ws_for_notify_key_reload();
                }
                Ok(ReconcilePendingPublish::Landed)
            }
            Ok(ReconcileOutcome::ActiveMatchesServer {
                publish_landed: false,
                ..
            }) => Ok(ReconcilePendingPublish::NoOp),
            Ok(ReconcileOutcome::RotationRequired {
                server_cert_seq,
                needs_new_spk_generation,
                ..
            }) => Ok(ReconcilePendingPublish::NeedsRotation(
                CertRotationReason::ServerAhead {
                    server_cert_seq,
                    force_new_generation: needs_new_spk_generation,
                },
            )),
            Err(e) => {
                self.check_protocol_error(ProtocolRpcScope::CoreV3, &e);
                Err(describe(&e))
            }
        }
    }

    /// Execute an SPK-installing `PublishV3` under `self.publish_lock` (releasing `self.inner`
    /// across network RTTs). Always persists private prekeys to Vault v4 BEFORE transmitting.
    async fn publish_full_v3_locked(
        &self,
        vgen: u64,
        now_anyway: bool,
    ) -> Result<PublishLockedOutcome, String> {
        match self.reconcile_pending_publish_locked(vgen).await? {
            ReconcilePendingPublish::Landed if !now_anyway => {
                return Ok(PublishLockedOutcome::Published);
            }
            ReconcilePendingPublish::NeedsRotation(reason) => {
                return Ok(PublishLockedOutcome::NeedsRotation(reason));
            }
            ReconcilePendingPublish::Landed | ReconcilePendingPublish::NoOp => {}
        }
        if !self.is_live(vgen) {
            return Ok(PublishLockedOutcome::Skipped);
        }

        let (prepared, server, signs_in_here, request) = {
            let mut guard = self.lock_inner().await;
            if !self.is_live(vgen) {
                return Ok(PublishLockedOutcome::Skipped);
            }
            let Some(inner) = guard.as_mut() else {
                return Ok(PublishLockedOutcome::Skipped);
            };
            if inner.client.has_pending_cert() {
                return Ok(PublishLockedOutcome::Skipped);
            }
            let (preserve_spks, preserve_digests) = preserved_deferred_prekeys(inner, now());
            let prepared = match inner.client.prepare_publish_v3_preserving(
                &inner.audience,
                ONE_TIME_PREKEYS,
                &preserve_spks,
                &preserve_digests,
            ) {
                Ok(p) => p,
                Err(e) => {
                    if e.kind() == ErrorKind::ClockSkew {
                        self.warn_clock_skew(inner.client.clock().offset_ms());
                    }
                    return Err(describe(&e));
                }
            };
            if let Err(save_err) = inner.save(&[]).await {
                inner.client.rollback_publish_v3_on_refusal(prepared);
                return Err(describe(&save_err));
            }
            if !self.is_live(vgen) {
                return Ok(PublishLockedOutcome::Skipped);
            }
            let server = inner.server.clone();
            let signs_in_here = same_server(&server, &origin());
            let request = prepared.request.clone();
            (prepared, server, signs_in_here, request)
        };

        let mut publish_auth_epoch = self.startup.origin_auth_epoch();
        let mut retried_after_auth = false;
        let publish_res = loop {
            let res = session::transmit_publish_v3_with(
                &Fetch::client_without_refused_hook(&server),
                &request,
            )
            .await;
            if !self.is_live(vgen) {
                return Ok(PublishLockedOutcome::Skipped);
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
                continue;
            }
            break res;
        };

        let cert_err_for_recovery = {
            let mut guard = self.lock_inner().await;
            if !self.is_live(vgen) {
                return Ok(PublishLockedOutcome::Skipped);
            }
            let Some(inner) = guard.as_mut() else {
                return Ok(PublishLockedOutcome::Skipped);
            };
            if signs_in_here
                && (publish_res.is_ok()
                    || publish_res.as_ref().is_err_and(|e| {
                        e.is_server_refusal() && e.kind() != ErrorKind::SignInRequired
                    }))
            {
                self.on_origin_auth_proven_locked(vgen, inner);
            }

            match publish_res {
                Ok(resp) => {
                    inner
                        .client
                        .commit_publish_v3(prepared, &resp)
                        .map_err(|e| describe(&e))?;
                    inner.state.published_at = now();
                    inner.state.used_one_time_prekeys = 0;
                    inner.state.needs_publish = false;
                    inner.last_server_opks = Some(ONE_TIME_PREKEYS as u32);
                    inner.relay_opk_queue = None;
                    inner.relay_claimed_opks.clear();
                    inner.accepted_opks_since_baseline.clear();
                    inner.opk_fallback_probe_pending = false;
                    inner.opk_fallback_probe_cooldown_until = 0;
                    if let Err(e) = inner.save_state().await
                        && self.is_live(vgen)
                    {
                        self.ui.log(format!(
                            "published prekeys, vault save will retry: {}",
                            describe(&e)
                        ));
                    }
                    if !self.is_live(vgen) {
                        return Ok(PublishLockedOutcome::Skipped);
                    }
                    self.startup.on_publish_succeeded();
                    self.refresh_me(inner);
                    self.close_ws_for_notify_key_reload();
                    self.ui
                        .log(format!("published {ONE_TIME_PREKEYS} one-time prekeys"));
                    return Ok(PublishLockedOutcome::Published);
                }
                Err(e) => {
                    self.check_protocol_error(ProtocolRpcScope::CoreV3, &e);
                    if e.kind() == ErrorKind::ClockSkew {
                        self.warn_clock_skew(inner.client.clock().offset_ms());
                    }
                    if e.is_server_refusal() {
                        inner.client.rollback_publish_v3_on_refusal(prepared);
                        let _ = inner.save_state().await;
                        if !self.is_live(vgen) {
                            return Ok(PublishLockedOutcome::Skipped);
                        }
                        if e.kind() == ErrorKind::SignInRequired && signs_in_here {
                            if self.startup.origin_auth_epoch() == publish_auth_epoch {
                                self.startup.set_publish_waits_sign_in(true);
                                self.ask_sign_in_for(!now_anyway);
                            } else {
                                self.wake();
                            }
                        }
                    }
                    if e.needs_resign() || e.needs_cert_renewal() {
                        Some(e)
                    } else {
                        return Err(describe(&e));
                    }
                }
            }
        };

        if let Some(cert_err) = cert_err_for_recovery {
            return match self
                .plan_cert_recovery_without_rotating(vgen, &cert_err)
                .await?
            {
                CertRecoveryNeed::RotateThenRetry(reason) => {
                    Ok(PublishLockedOutcome::NeedsRotation(reason))
                }
                CertRecoveryNeed::ResignReady => Ok(PublishLockedOutcome::ResignRetry),
            };
        }
        Ok(PublishLockedOutcome::Skipped)
    }

    /// Non-rotating `RefillPrekeysV3` under `self.publish_lock` (releasing `self.inner` across
    /// network RTTs), with lock-DAG-safe `StaleCertSeq` / `CertExpired` recovery.
    async fn try_refill_v3_locked(
        &self,
        vgen: u64,
        count: usize,
    ) -> Result<RefillLockedOutcome, String> {
        let (prepared, server, signs_in_here, mut request) = {
            let mut guard = self.lock_inner().await;
            if !self.is_live(vgen) {
                return Ok(RefillLockedOutcome::Done);
            }
            let Some(inner) = guard.as_mut() else {
                return Ok(RefillLockedOutcome::Done);
            };
            let prepared = inner
                .client
                .prepare_refill_v3(&inner.audience, count)
                .map_err(|e| describe(&e))?;
            if let Err(save_err) = inner.save(&[]).await {
                inner.client.rollback_refill_v3_on_refusal(prepared);
                return Err(describe(&save_err));
            }
            if !self.is_live(vgen) {
                return Ok(RefillLockedOutcome::Done);
            }
            let server = inner.server.clone();
            let signs_in_here = same_server(&server, &origin());
            let request = prepared.request.clone();
            (prepared, server, signs_in_here, request)
        };

        let refill_auth_epoch = self.startup.origin_auth_epoch();
        let mut refill_res = session::transmit_refill_v3_with(
            &Fetch::client_without_refused_hook(&server),
            &request,
        )
        .await;
        if !self.is_live(vgen) {
            return Ok(RefillLockedOutcome::Done);
        }
        let mut needed_rotation: Option<CertRotationReason> = None;
        if let Err(ref e) = refill_res
            && e.needs_resign()
        {
            match self.plan_cert_recovery_without_rotating(vgen, e).await {
                Ok(CertRecoveryNeed::ResignReady) if self.is_live(vgen) => {
                    let resigned = {
                        let guard = self.lock_inner().await;
                        guard
                            .as_ref()
                            .and_then(|inner| inner.client.resign_refill_prekeys_v3(&request).ok())
                    };
                    if let Some(resigned) = resigned {
                        request = resigned;
                        refill_res = session::transmit_refill_v3_with(
                            &Fetch::client_without_refused_hook(&server),
                            &request,
                        )
                        .await;
                    }
                }
                Ok(CertRecoveryNeed::RotateThenRetry(reason)) => {
                    needed_rotation = Some(reason);
                }
                Ok(CertRecoveryNeed::ResignReady) | Err(_) => {}
            }
        }
        if !self.is_live(vgen) {
            return Ok(RefillLockedOutcome::Done);
        }
        if needed_rotation.is_none()
            && let Err(ref e) = refill_res
            && e.needs_cert_renewal()
            && let Ok(CertRecoveryNeed::RotateThenRetry(reason)) =
                self.plan_cert_recovery_without_rotating(vgen, e).await
        {
            needed_rotation = Some(reason);
        }
        if !self.is_live(vgen) {
            return Ok(RefillLockedOutcome::Done);
        }

        let mut guard = self.lock_inner().await;
        if !self.is_live(vgen) {
            return Ok(RefillLockedOutcome::Done);
        }
        let Some(inner) = guard.as_mut() else {
            return Ok(RefillLockedOutcome::Done);
        };
        if signs_in_here
            && (refill_res.is_ok()
                || refill_res
                    .as_ref()
                    .is_err_and(|e| e.is_server_refusal() && e.kind() != ErrorKind::SignInRequired))
        {
            self.on_origin_auth_proven_locked(vgen, inner);
        }

        match refill_res {
            Ok(resp) => {
                inner.client.commit_refill_v3(prepared);
                inner.state.used_one_time_prekeys = 0;
                inner.last_server_opks = Some(resp.remaining_opks);
                inner.accepted_opks_since_baseline.clear();
                if inner.opk_fallback_probe_pending {
                    inner.opk_fallback_probe_pending = false;
                    if resp.remaining_opks as usize > count {
                        inner.opk_fallback_probe_cooldown_until =
                            now().saturating_add(OPK_FALLBACK_PROBE_COOLDOWN_MS);
                    }
                }
                let _ = inner.save_state().await;
                Ok(RefillLockedOutcome::Done)
            }
            Err(e) => {
                self.check_protocol_error(ProtocolRpcScope::CoreV3, &e);
                if e.is_server_refusal() {
                    inner.client.rollback_refill_v3_on_refusal(prepared);
                    let _ = inner.save_state().await;
                    if !self.is_live(vgen) {
                        return Ok(RefillLockedOutcome::Done);
                    }
                    if e.kind() == ErrorKind::SignInRequired && signs_in_here {
                        if self.startup.origin_auth_epoch() == refill_auth_epoch {
                            self.startup.set_publish_waits_sign_in(true);
                            self.ask_sign_in_for(true);
                        } else {
                            self.wake();
                        }
                    }
                }
                if let Some(reason) = needed_rotation {
                    return Ok(RefillLockedOutcome::NeedsRotation(reason));
                }
                Err(describe(&e))
            }
        }
    }

    /// Publish new prekeys (SPK rotation / initial publish) if due or requested, or replenish low
    /// OPKs via non-rotating `RefillPrekeysV3`.
    pub async fn publish(&self, now_anyway: bool) -> Result<(), String> {
        self.publish_with_rotation_gate(now_anyway, true).await
    }

    /// Like [`Self::publish`], allowing `sync()` to defer scheduled SPK rotations whenever inbox
    /// draining left unacknowledged items on the relay, and automatically running operational cert
    /// renewal BEFORE acquiring `publish_lock` when due (or dropping `publish_lock` before
    /// rotating on `StaleCertSeq`/`CertExpired` so Lock DAG `cert_rotation -> publish -> inner`
    /// is never inverted).
    pub(super) async fn publish_with_rotation_gate(
        &self,
        now_anyway: bool,
        allow_scheduled_rotation: bool,
    ) -> Result<(), String> {
        const MANIFEST_RENEW_MANDATORY_AGE: u64 = 25 * 24 * 60 * 60 * 1000;

        let vgen = self.vault_gen();
        if !self.is_live(vgen) {
            return Ok(());
        }

        // Handle pending or due operational signing key rotation BEFORE acquiring `publish_lock`
        // so Lock DAG (`cert_rotation -> publish -> inner`) is strictly respected.
        let needs_cert_rotation = {
            let guard = self.lock_inner().await;
            if !self.is_live(vgen) {
                return Ok(());
            }
            guard.as_ref().is_some_and(|inner| {
                inner.client.has_pending_cert() || inner.client.needs_cert_renewal()
            })
        };
        if needs_cert_rotation && (!self.startup.is_publish_paused() || now_anyway) {
            self.rotate_operational_key_for_reason(CertRotationReason::ScheduledRenewal)
                .await?;
            if !now_anyway {
                return Ok(());
            }
        }

        for cert_attempt in 0..2 {
            let publish_guard = self.publish_lock.lock().await;
            if !self.is_live(vgen) {
                return Ok(());
            }

            let should_try_full = {
                let guard = self.lock_inner().await;
                if !self.is_live(vgen) {
                    return Ok(());
                }
                let Some(inner) = guard.as_ref() else {
                    return Ok(());
                };
                let now_ms = now();
                let needs_initial = inner.client.manifest_seq() == 0
                    || inner.client.prekey_generation() == 0
                    || inner.client.notify_key_gen() == 0;
                let manifest_near_expiry = inner.state.published_at > 0
                    && now_ms.saturating_sub(inner.state.published_at)
                        >= MANIFEST_RENEW_MANDATORY_AGE;
                let mandatory_full = now_anyway
                    || inner.state.published_at == 0
                    || inner.state.needs_publish
                    || needs_initial
                    || manifest_near_expiry
                    || inner.client.has_unreconciled_publish();
                let scheduled_full = allow_scheduled_rotation
                    && self.inbox_drained_clean.get()
                    && inner.state.pending_inbox_acks.is_empty()
                    && now_ms.saturating_sub(inner.state.published_at) > REPUBLISH_AGE;
                mandatory_full || scheduled_full
            };

            if should_try_full {
                if self.startup.is_publish_paused() && !now_anyway {
                    return Ok(());
                }
                match self.publish_full_v3_locked(vgen, now_anyway).await? {
                    PublishLockedOutcome::Published => return Ok(()),
                    PublishLockedOutcome::Skipped => {}
                    PublishLockedOutcome::ResignRetry if cert_attempt == 0 => {
                        drop(publish_guard);
                        continue;
                    }
                    PublishLockedOutcome::NeedsRotation(reason) if cert_attempt == 0 => {
                        drop(publish_guard);
                        self.rotate_operational_key_for_reason(reason).await?;
                        if !self.is_live(vgen) {
                            return Ok(());
                        }
                        continue;
                    }
                    PublishLockedOutcome::ResignRetry | PublishLockedOutcome::NeedsRotation(_) => {
                        return Err("operational signing key recovery failed".into());
                    }
                }
            }

            if !self.is_live(vgen) || self.startup.is_publish_paused() {
                return Ok(());
            }
            let refill_count = {
                let guard = self.lock_inner().await;
                if !self.is_live(vgen) {
                    return Ok(());
                }
                let Some(inner) = guard.as_ref() else {
                    return Ok(());
                };
                if inner.state.published_at == 0
                    || inner.client.manifest_seq() == 0
                    || inner.client.prekey_generation() == 0
                    || inner.client.has_unreconciled_publish()
                    || inner.client.has_pending_cert()
                {
                    return Ok(());
                }
                refill_batch_count(inner.state.used_one_time_prekeys, inner.last_server_opks)
            };
            if refill_count > 0 {
                match self.try_refill_v3_locked(vgen, refill_count).await? {
                    RefillLockedOutcome::Done => return Ok(()),
                    RefillLockedOutcome::NeedsRotation(reason) if cert_attempt == 0 => {
                        drop(publish_guard);
                        self.rotate_operational_key_for_reason(reason).await?;
                        if !self.is_live(vgen) {
                            return Ok(());
                        }
                        continue;
                    }
                    RefillLockedOutcome::NeedsRotation(_) => {
                        return Err("operational signing key recovery failed".into());
                    }
                }
            }
            return Ok(());
        }
        Ok(())
    }

    fn map_start_chat_session_error(
        &self,
        vgen: u64,
        submission_id: u64,
        signs_in_here: bool,
        clock: &session::ServerClock,
        e: session::Error,
    ) -> StartChatError {
        self.check_protocol_error(ProtocolRpcScope::CoreV3, &e);
        if !self.is_live(vgen) || self.is_submission_cancelled(submission_id) {
            return StartChatError::Cancelled;
        }
        match e.kind() {
            ErrorKind::SignInRequired => {
                if signs_in_here {
                    StartChatError::SignInRequired
                } else {
                    StartChatError::Other(super::NOT_SIGNED_IN_HERE.into())
                }
            }
            ErrorKind::CertRevoked => StartChatError::CertRevoked,
            ErrorKind::CertEquivocation => StartChatError::CertEquivocation,
            ErrorKind::DowngradeDetected => StartChatError::DowngradeDetected,
            ErrorKind::PeerManifestExpired | ErrorKind::CertExpired => {
                StartChatError::PeerManifestExpired
            }
            ErrorKind::ClockSkew => {
                self.warn_clock_skew(clock.offset_ms());
                StartChatError::Other(super::CLOCK_SKEW_MESSAGE.into())
            }
            ErrorKind::NotFound => StartChatError::Other(
                "That person has not published keys on this server yet.".into(),
            ),
            _ => StartChatError::Other(describe(&e)),
        }
    }

    /// Complete `start_chat` when `peer` already exists locally (accepting a pending request or
    /// opening an existing chat).
    #[allow(clippy::too_many_arguments)]
    async fn finish_existing_contact_start_chat(
        &self,
        mut guard: InnerGuard<'_, V>,
        peer_guard: impl Drop,
        vgen: u64,
        submission_id: u64,
        peer: AccountId,
        root_pk: RootPublicKey,
        name: String,
    ) -> Result<AccountId, StartChatError> {
        let stage_revoke = |inner: &mut Inner<V>| {
            let peer_slot_id = inner.client.peer_slot_id(&peer);
            if let Ok(min_grant_version) = inner.client.allocate_grant_version() {
                if let Some(existing) = inner
                    .state
                    .pending_revokes
                    .iter_mut()
                    .find(|r| r.peer_slot_id.as_slice() == peer_slot_id.as_slice())
                {
                    existing.min_grant_version = existing.min_grant_version.max(min_grant_version);
                } else {
                    inner.state.pending_revokes.push(PendingRevoke {
                        peer_slot_id: peer_slot_id.to_vec(),
                        min_grant_version,
                    });
                }
            }
        };

        let (initial_conv_gen, initial_was_request, initial_was_provisional) = {
            let inner = guard
                .as_ref()
                .ok_or_else(|| StartChatError::Other("locked".into()))?;
            let Some(contact) = inner.contacts.iter().find(|c| c.peer == peer) else {
                self.startup.end_new_chat_submit(submission_id);
                return Err(StartChatError::Cancelled);
            };
            if contact.root_pk != root_pk {
                return Err(StartChatError::Other(
                    "Root identity key does not match the saved contact.".into(),
                ));
            }
            (
                contact.state.conversation_gen,
                contact.state.request,
                contact.state.provisional,
            )
        };

        const MAX_GRANT_PASSES: usize = 4;
        let mut staged_tokens: BTreeSet<
            [u8; session::protocol::mailbox_v3::WRITE_TOKEN_HASH_LENGTH],
        > = BTreeSet::new();
        let mut flushed_grants = false;
        let mut marked_provisional_for_accept = false;

        for _ in 0..MAX_GRANT_PASSES {
            let need_flush = {
                let inner = guard
                    .as_mut()
                    .ok_or_else(|| StartChatError::Other("locked".into()))?;
                if self.is_submission_cancelled(submission_id) {
                    self.startup.end_new_chat_submit(submission_id);
                    if (flushed_grants || marked_provisional_for_accept)
                        && let Some(c) = inner.contacts.iter_mut().find(|c| {
                            c.peer == peer && c.state.conversation_gen == initial_conv_gen
                        })
                        && ((initial_was_request && c.state.request)
                            || (initial_was_provisional && c.state.provisional))
                    {
                        if marked_provisional_for_accept {
                            c.state.provisional = false;
                        }
                        c.session.clear_pending_grants();
                        if flushed_grants {
                            stage_revoke(inner);
                        }
                        if inner.save_state().await.is_err() {
                            inner.unsaved_state = true;
                        }
                        if !self.is_live(vgen) {
                            return Err(StartChatError::Cancelled);
                        }
                        self.refresh_contacts(inner);
                        drop(guard);
                        drop(peer_guard);
                        if flushed_grants {
                            self.wake();
                        }
                    }
                    return Err(StartChatError::Cancelled);
                }
                let Some(index) = inner
                    .contacts
                    .iter()
                    .position(|c| c.peer == peer && c.state.conversation_gen == initial_conv_gen)
                else {
                    self.startup.end_new_chat_submit(submission_id);
                    return Err(StartChatError::Cancelled);
                };
                if !inner.contacts[index].state.request && !inner.contacts[index].state.provisional
                {
                    false
                } else {
                    let active_hash = inner.contacts[index].session.active_inbound_token_hash();
                    let all_hashes: Vec<
                        [u8; session::protocol::mailbox_v3::WRITE_TOKEN_HASH_LENGTH],
                    > = inner.contacts[index]
                        .session
                        .inbound_token_hashes()
                        .collect();
                    let mut newly_staged = false;
                    for hash in all_hashes {
                        if staged_tokens.insert(hash) {
                            let pin_active = active_hash == Some(hash);
                            inner
                                .stage_write_token_grant(&peer, hash, pin_active)
                                .map_err(StartChatError::Other)?;
                            newly_staged = true;
                        }
                    }
                    let has_pending = !inner.contacts[index]
                        .session
                        .pending_register_grants()
                        .is_empty();
                    if has_pending && !inner.contacts[index].state.provisional {
                        inner.contacts[index].state.provisional = true;
                        marked_provisional_for_accept = true;
                        newly_staged = true;
                    }
                    if newly_staged {
                        inner
                            .save_state()
                            .await
                            .map_err(|e| StartChatError::Other(describe(&e)))?;
                        if !self.is_live(vgen) {
                            return Err(StartChatError::Cancelled);
                        }
                    }
                    has_pending
                }
            };

            if !need_flush {
                break;
            }
            drop(guard);
            flushed_grants = true;
            let flush_res = self.flush_pending_grants_for_peer(&peer).await;
            if !self.is_live(vgen) {
                return Err(StartChatError::Cancelled);
            }
            if let Err(err) = flush_res {
                return Err(StartChatError::Other(err));
            }
            guard = self.lock_inner().await;
            if !self.is_live(vgen) {
                return Err(StartChatError::Cancelled);
            }
        }

        // Phase B: Commit acceptance / optional rename and open the chat.
        let inner = guard
            .as_mut()
            .ok_or_else(|| StartChatError::Other("locked".into()))?;
        if self.is_submission_cancelled(submission_id) {
            self.startup.end_new_chat_submit(submission_id);
            if flushed_grants || marked_provisional_for_accept {
                if let Some(c) = inner
                    .contacts
                    .iter_mut()
                    .find(|c| c.peer == peer && c.state.conversation_gen == initial_conv_gen)
                {
                    if marked_provisional_for_accept {
                        c.state.provisional = false;
                    }
                    c.session.clear_pending_grants();
                }
                if flushed_grants {
                    stage_revoke(inner);
                }
                let _ = inner.save_state().await;
                if self.is_live(vgen) {
                    self.refresh_contacts(inner);
                }
            }
            return Err(StartChatError::Cancelled);
        }
        let Some(contact) = inner
            .contacts
            .iter_mut()
            .find(|c| c.peer == peer && c.state.conversation_gen == initial_conv_gen)
        else {
            self.startup.end_new_chat_submit(submission_id);
            return Err(StartChatError::Cancelled);
        };
        let mut changed = false;
        let accepted_now = contact.state.request || contact.state.provisional;
        if accepted_now {
            contact
                .accept_request(&name)
                .map_err(StartChatError::Other)?;
            contact.state.provisional = false;
            contact.state.events.get_or_insert_default().accepted = true;
            changed = true;
        } else if !name.is_empty() && contact.state.name.is_empty() {
            let checked = super::checked_name(&name).map_err(StartChatError::Other)?;
            contact.state.name = checked;
            changed = true;
        }
        if changed {
            if let Err(e) = inner.save_state().await {
                return Err(StartChatError::Other(describe(&e)));
            }
            if !self.is_live(vgen) {
                return Err(StartChatError::Cancelled);
            }
        }
        self.startup.end_new_chat_submit(submission_id);
        self.refresh_contacts(inner);
        drop(guard);
        drop(peer_guard);
        if accepted_now {
            let _ = self.flush(&peer).await;
        }
        self.wake();
        Ok(peer)
    }

    /// Start a new Pure-PQC v3 chat with the peer identified by 64-byte root public key `key`
    /// (86-char unpadded base64url).
    ///
    /// Enforces `< 31 days` operational cert runway before originating `InitialMessageV3`
    /// (§3.3 / §5.2), releases `self.inner` across all network RPCs, and persists the newly
    /// established session to Vault v4 BEFORE transmitting.
    pub async fn start_chat(
        &self,
        submission_id: u64,
        key: &str,
        name: String,
        server: Option<&str>,
    ) -> Result<AccountId, StartChatError> {
        let vgen = self.vault_gen();
        if !self.is_live(vgen) {
            return Err(StartChatError::Cancelled);
        }
        let root_pk = root_pk_from_text(key)
            .ok_or_else(|| StartChatError::Other("that is not an identity key".into()))?;
        let peer = root_pk.account_id();
        let name = super::checked_name(&name).map_err(StartChatError::Other)?;

        let peer_lock = self.queue.peer_flush_lock(&peer);
        let peer_guard = peer_lock.lock().await;
        if !self.is_live(vgen) || self.is_submission_cancelled(submission_id) {
            return Err(StartChatError::Cancelled);
        }

        let mut guard = self.lock_inner().await;
        if !self.is_live(vgen) || self.is_submission_cancelled(submission_id) {
            return Err(StartChatError::Cancelled);
        }

        self.startup.set_in_flight_start_chat(submission_id, false);
        let _in_flight = scopeguard::guard((), |()| {
            self.startup.clear_in_flight_start_chat(submission_id);
        });

        {
            let inner = guard
                .as_mut()
                .ok_or_else(|| StartChatError::Other("locked".into()))?;
            validate_start_chat_server(server, &inner.server)?;
            inner.check_outgoing_peer(&peer)?;
            if inner.contacts.iter().any(|c| c.peer == peer) {
                return self
                    .finish_existing_contact_start_chat(
                        guard,
                        peer_guard,
                        vgen,
                        submission_id,
                        peer,
                        root_pk,
                        name,
                    )
                    .await;
            }
        }
        drop(guard);

        // §3.3 / §5.2: Force operational signing key renewal when `< 31 days` runway remains
        // strictly BEFORE claiming a bundle or originating a new `InitialMessageV3`.
        if let Err(err) = self.ensure_cert_runway_for_initial(vgen).await {
            if !self.is_live(vgen) || self.is_submission_cancelled(submission_id) {
                return Err(StartChatError::Cancelled);
            }
            return Err(StartChatError::Other(err));
        }

        guard = self.lock_inner().await;
        if !self.is_live(vgen) || self.is_submission_cancelled(submission_id) {
            return Err(StartChatError::Cancelled);
        }

        // Phase 1: Lock-free `ClaimBundleV3` (with one-shot same-origin auth epoch retry and
        // one-shot cert runway retry if the clock ticked across the 31-day boundary).
        let (claimed, server_url, clock, signs_in_here) = {
            let mut retried_claim_after_auth = false;
            loop {
                let (server_url, audience, existing_pin, clock, signs_in_here) = {
                    let inner = guard
                        .as_ref()
                        .ok_or_else(|| StartChatError::Other("locked".into()))?;
                    let server_url = inner.server.clone();
                    let audience = inner.audience.clone();
                    let existing_pin = inner.client.peer_pin(&peer).cloned();
                    let clock = inner.client.clock().clone();
                    let signs_in_here = same_server(&server_url, &origin());
                    (server_url, audience, existing_pin, clock, signs_in_here)
                };
                drop(guard);

                let claim_auth_epoch = self.startup.origin_auth_epoch();
                let claim_res = session::claim_peer_bundle_v3(
                    &Fetch::client_without_refused_hook(&server_url),
                    &audience,
                    &root_pk,
                    existing_pin.as_ref(),
                    &clock,
                )
                .await;

                match claim_res {
                    Ok(claimed) => {
                        if !self.is_live(vgen) {
                            return Err(StartChatError::Cancelled);
                        }
                        guard = self.lock_inner().await;
                        if !self.is_live(vgen) {
                            return Err(StartChatError::Cancelled);
                        }
                        {
                            let inner = guard
                                .as_mut()
                                .ok_or_else(|| StartChatError::Other("locked".into()))?;
                            if signs_in_here {
                                self.on_origin_auth_proven_locked(vgen, inner);
                            }
                            if self.is_submission_cancelled(submission_id) {
                                return Err(StartChatError::Cancelled);
                            }
                            inner.check_outgoing_peer(&peer)?;
                            if inner.contacts.iter().any(|c| c.peer == peer) {
                                let _ = inner.client.upsert_peer_pin(claimed.updated_pin);
                                return self
                                    .finish_existing_contact_start_chat(
                                        guard,
                                        peer_guard,
                                        vgen,
                                        submission_id,
                                        peer,
                                        root_pk,
                                        name,
                                    )
                                    .await;
                            }
                        }
                        break (claimed, server_url, clock, signs_in_here);
                    }
                    Err(e) => {
                        if signs_in_here
                            && e.kind() == ErrorKind::SignInRequired
                            && !retried_claim_after_auth
                            && self.startup.origin_auth_epoch() != claim_auth_epoch
                        {
                            if !self.is_live(vgen) {
                                return Err(StartChatError::Cancelled);
                            }
                            guard = self.lock_inner().await;
                            if !self.is_live(vgen) || self.is_submission_cancelled(submission_id) {
                                return Err(StartChatError::Cancelled);
                            }
                            if guard
                                .as_ref()
                                .is_some_and(|i| i.contacts.iter().any(|c| c.peer == peer))
                            {
                                return self
                                    .finish_existing_contact_start_chat(
                                        guard,
                                        peer_guard,
                                        vgen,
                                        submission_id,
                                        peer,
                                        root_pk,
                                        name,
                                    )
                                    .await;
                            }
                            retried_claim_after_auth = true;
                            continue;
                        }
                        if signs_in_here
                            && e.is_server_refusal()
                            && e.kind() != ErrorKind::SignInRequired
                        {
                            self.on_origin_auth_proven_async(vgen).await;
                        }
                        return Err(self.map_start_chat_session_error(
                            vgen,
                            submission_id,
                            signs_in_here,
                            &clock,
                            e,
                        ));
                    }
                }
            }
        };

        // Phase 2: Synchronous handshake completion and durable Vault v4 save under `self.inner`.
        let (created_session_id, created_conv_gen, outgoing_request, retained_farewells) = {
            let inner = guard
                .as_mut()
                .ok_or_else(|| StartChatError::Other("locked".into()))?;
            let initial_session_seq = inner.next_new_chat_session_seq();
            let hello = Kind::Hello(make_v3_hello(inner.state.name.clone(), initial_session_seq));
            let mut greeting = hello.to_bytes();
            stamp(&mut greeting, 1);

            let target_prekey_generation = claimed.bundle.generation;
            let prepared = inner
                .client
                .finish_prepare_initiate_v3(claimed, &greeting, Fetch::client(&inner.server))
                .map_err(|e| {
                    self.map_start_chat_session_error(vgen, submission_id, signs_in_here, &clock, e)
                })?;

            let mut session = prepared.session;
            let outgoing_request = prepared.request;
            let created_session_id = Some(prepared.handshake_id);
            let grant_version = inner
                .client
                .allocate_grant_version()
                .map_err(|e| StartChatError::Other(describe(&e)))?;
            session
                .queue_pending_grant(session::PendingGrant {
                    token_hash: prepared.inbound_token_hash,
                    grant_version,
                    pin_active: true,
                })
                .map_err(|e| StartChatError::Other(describe(&e)))?;

            let saved_farewells = inner.state.farewells.clone();
            let mut retained_farewells = Vec::new();
            inner.state.farewells.retain(|farewell| {
                if farewell.recipient() == Some(peer) {
                    retained_farewells.push(farewell.clone());
                    false
                } else {
                    true
                }
            });

            let sent_at = now();
            let entry = HistoryEntry {
                outgoing: true,
                at: sent_at,
                content: Some(Content {
                    clock: 1,
                    kind: Some(hello),
                    events: None,
                }),
                delivery: Delivery::Sent.into(),
                place: 1,
                ..HistoryEntry::default()
            };
            let last_message = Some(super::contact::preview_for_entry(&entry));
            let conversation_gen = inner.allocate_conversation_gen();
            inner.contacts.push(Contact {
                peer,
                root_pk,
                session,
                deferred_carried: 0,
                state: ContactState {
                    peer: peer.as_bytes().to_vec(),
                    root_pk: root_pk.as_bytes().to_vec(),
                    name,
                    history_len: 1,
                    last_activity: sent_at,
                    last_message,
                    clock: 1,
                    greeting_delivery: GREETING_DELIVERY_UNSENT,
                    acked_ranges: vec![IndexRange { start: 0, end: 1 }],
                    fallback_farewells: retained_farewells.clone(),
                    conversation_gen,
                    provisional: true,
                    greeting_target_generation: target_prekey_generation,
                    greeting_sent_at: 0,
                    greeting_delivery_verified: false,
                    awaiting_peer_acceptance: true,
                    ..ContactState::default()
                },
            });
            let prev_next_session_seq = inner.state.next_session_seq;
            inner.state.next_session_seq = initial_session_seq
                .saturating_add(1)
                .min(session::protocol::MAX_SAFE_INTEGER);
            let record = (peer, 0, entry);
            if let Err(e) = inner.save(std::slice::from_ref(&record)).await {
                inner.contacts.pop();
                inner.state.farewells = saved_farewells;
                inner.state.next_session_seq = prev_next_session_seq;
                if !self.is_live(vgen) {
                    return Err(StartChatError::Cancelled);
                }
                return Err(StartChatError::Other(describe(&e)));
            }
            if !self.is_live(vgen) {
                return Err(StartChatError::Cancelled);
            }
            (
                created_session_id,
                conversation_gen,
                outgoing_request,
                retained_farewells,
            )
        };
        drop(guard);

        // Phase 3: Register inbound write-token grant outside `self.inner`.
        let grant_res = self.flush_pending_grants_for_peer(&peer).await;
        if !self.is_live(vgen) {
            return Err(StartChatError::Cancelled);
        }
        {
            let mut guard = self.lock_inner().await;
            if !self.is_live(vgen) {
                return Err(StartChatError::Cancelled);
            }
            let inner = guard
                .as_mut()
                .ok_or_else(|| StartChatError::Other("locked".into()))?;
            if self.is_submission_cancelled(submission_id) {
                self.startup.end_new_chat_submit(submission_id);
                let _ = self
                    .handle_cancelled_start_chat_locked(
                        vgen,
                        inner,
                        &peer,
                        created_conv_gen,
                        created_session_id.as_ref(),
                        &retained_farewells,
                        true,
                    )
                    .await;
                return Err(StartChatError::Cancelled);
            }
            if let Err(grant_err) = grant_res {
                let _ = self
                    .handle_cancelled_start_chat_locked(
                        vgen,
                        inner,
                        &peer,
                        created_conv_gen,
                        created_session_id.as_ref(),
                        &retained_farewells,
                        true,
                    )
                    .await;
                return Err(StartChatError::Other(grant_err));
            }
            if let Some(contact) = inner
                .contacts
                .iter_mut()
                .find(|c| c.peer == peer && c.state.conversation_gen == created_conv_gen)
            {
                contact.state.provisional = false;
                if contact.state.greeting_delivery == GREETING_DELIVERY_UNSENT {
                    contact.state.greeting_delivery = GREETING_DELIVERY_UNCERTAIN;
                    contact.state.greeting_sent_at = now();
                }
            }
            if let Err(e) = inner.save_state().await {
                return Err(StartChatError::Other(describe(&e)));
            }
            if !self.is_live(vgen) {
                return Err(StartChatError::Cancelled);
            }
            self.startup.set_in_flight_start_chat(submission_id, true);
            self.refresh_contacts(inner);
        }

        // Phase 4: Transmit `SendInitialV3` outside `self.inner` (with one-shot auth epoch retry).
        let mut send_auth_epoch = self.startup.origin_auth_epoch();
        let mut retried_send_after_auth = false;
        let send_res = loop {
            let res = session::send_initial_v3_with(
                &Fetch::client_without_refused_hook(&server_url),
                &outgoing_request,
            )
            .await;
            if !self.is_live(vgen) {
                return Err(StartChatError::Cancelled);
            }
            if signs_in_here
                && res
                    .as_ref()
                    .is_err_and(|e| e.kind() == ErrorKind::SignInRequired)
                && self.startup.origin_auth_epoch() != send_auth_epoch
                && !retried_send_after_auth
            {
                retried_send_after_auth = true;
                send_auth_epoch = self.startup.origin_auth_epoch();
                continue;
            }
            break res;
        };

        // Phase 5: Commit delivery confirmation (or keep uncertain for background retry).
        {
            let mut guard = self.lock_inner().await;
            if !self.is_live(vgen) {
                return Err(StartChatError::Cancelled);
            }
            if let Some(inner) = guard.as_mut() {
                if signs_in_here
                    && (send_res.is_ok()
                        || send_res.as_ref().is_err_and(|e| {
                            e.is_server_refusal() && e.kind() != ErrorKind::SignInRequired
                        }))
                {
                    self.on_origin_auth_proven_locked(vgen, inner);
                }
                match send_res {
                    Ok(_) => {
                        if let Some(contact) = inner.contacts.iter_mut().find(|c| {
                            c.peer == peer && c.state.conversation_gen == created_conv_gen
                        }) {
                            contact.mark_greeting_confirmed();
                        }
                        let _ = inner.save_state().await;
                    }
                    Err(e) => {
                        self.check_protocol_error(ProtocolRpcScope::CoreV3, &e);
                        if e.kind() == ErrorKind::SignInRequired
                            && signs_in_here
                            && self.startup.origin_auth_epoch() == send_auth_epoch
                        {
                            let dialog = self
                                .startup
                                .on_chat_created_greeting_needs_sign_in(submission_id);
                            self.ui.dialog.set(Some(dialog));
                        }
                        self.ui.log(format!(
                            "initial greeting to {} pending retry: {}",
                            short(&peer),
                            describe(&e)
                        ));
                    }
                }
                if self.is_live(vgen) {
                    self.refresh_contacts(inner);
                }
            }
        }

        self.startup.end_new_chat_submit(submission_id);
        drop(peer_guard);
        self.wake();
        Ok(peer)
    }

    /// Unified `conversation_gen`-keyed cancellation handler for `start_chat`.
    #[allow(clippy::too_many_arguments)]
    async fn handle_cancelled_start_chat_locked(
        &self,
        vgen: u64,
        inner: &mut Inner<V>,
        peer: &AccountId,
        created_conv_gen: u64,
        created_session_id: Option<&[u8; 32]>,
        retained_farewells: &[Farewell],
        revoke_grant: bool,
    ) -> bool {
        let Some(contact) = inner
            .contacts
            .iter()
            .find(|c| c.peer == *peer && c.state.conversation_gen == created_conv_gen)
        else {
            return self.is_live(vgen);
        };
        let pure_unconfirmed = (contact.state.provisional
            || contact.state.greeting_delivery == GREETING_DELIVERY_UNSENT
            || contact.state.greeting_delivery == GREETING_DELIVERY_UNCERTAIN)
            && is_pure_unconfirmed_start(contact, created_session_id);
        if pure_unconfirmed {
            self.rollback_cancelled_start_chat(inner, peer, retained_farewells, revoke_grant)
                .await;
        } else {
            self.convert_crossed_cancelled_start_to_request(inner, peer)
                .await;
        }
        self.is_live(vgen)
    }

    /// Convert a cancelled outbound `start_chat` contact that received a crossed-start inbound
    /// session into an explicit unaccepted request (`request = true, provisional = false`).
    pub(super) async fn convert_crossed_cancelled_start_to_request(
        &self,
        inner: &mut Inner<V>,
        peer: &AccountId,
    ) {
        inner.stage_write_token_revoke(peer);
        if let Some(c) = inner.contact(peer) {
            if !c.session.is_known_by_peer() {
                c.session.discard_active();
            }
            c.session.clear_pending_grants();
            c.state.request = true;
            c.state.provisional = false;
            c.state.greeting_delivery = GREETING_DELIVERY_CONFIRMED;
            c.state.greeting_sent_at = 0;
            c.state.awaiting_peer_acceptance = false;
        }
        if inner.save_state().await.is_err() {
            inner.unsaved_state = true;
        }
        if !self.shutting_down.get() && !crate::glue::lock_released() {
            self.refresh_contacts(inner);
        }
    }

    /// Roll back a newly saved but never-transmitted chat after cancellation.
    pub(super) async fn rollback_cancelled_start_chat(
        &self,
        inner: &mut Inner<V>,
        peer: &AccountId,
        retained_farewells: &[Farewell],
        revoke_grant: bool,
    ) {
        self.queue.clear_peer_sign_in_wait(peer);
        let staged_revoke = if revoke_grant {
            let peer_slot_id = inner.client.peer_slot_id(peer);
            inner
                .client
                .allocate_grant_version()
                .ok()
                .map(|min_grant_version| (peer_slot_id, min_grant_version))
        } else {
            None
        };
        let mut last_err = None;
        for _ in 0..2 {
            if self.shutting_down.get() || crate::glue::lock_released() {
                return;
            }
            let mut state = inner.app_state();
            state
                .contacts
                .retain(|contact| contact.peer.as_slice() != peer.as_bytes().as_slice());
            if let Some((peer_slot_id, min_grant_version)) = staged_revoke {
                if let Some(existing) = state
                    .pending_revokes
                    .iter_mut()
                    .find(|r| r.peer_slot_id.as_slice() == peer_slot_id.as_slice())
                {
                    existing.min_grant_version = existing.min_grant_version.max(min_grant_version);
                } else {
                    state.pending_revokes.push(PendingRevoke {
                        peer_slot_id: peer_slot_id.to_vec(),
                        min_grant_version,
                    });
                }
            }
            for farewell in retained_farewells {
                if !state
                    .farewells
                    .iter()
                    .any(|existing| existing.push_v3 == farewell.push_v3)
                {
                    state.farewells.push(farewell.clone());
                }
            }
            let deferred = inner.deferred_record();
            match inner.forget_peer(peer, state, deferred).await {
                Ok(()) => {
                    if !self.shutting_down.get() && !crate::glue::lock_released() {
                        self.refresh_contacts(inner);
                    }
                    return;
                }
                Err(e) => last_err = Some(e),
            }
        }
        if self.shutting_down.get() || crate::glue::lock_released() {
            return;
        }
        if let Some(contact) = inner.contact(peer) {
            contact.session.discard_active();
            contact.session.clear_pending_grants();
            contact.state.request = true;
            contact.state.provisional = true;
            contact.state.greeting_delivery = GREETING_DELIVERY_CONFIRMED;
            contact.state.awaiting_peer_acceptance = false;
            contact.state.fallback_farewells.clear();
        }
        if let Some((peer_slot_id, min_grant_version)) = staged_revoke {
            if let Some(existing) = inner
                .state
                .pending_revokes
                .iter_mut()
                .find(|r| r.peer_slot_id.as_slice() == peer_slot_id.as_slice())
            {
                existing.min_grant_version = existing.min_grant_version.max(min_grant_version);
            } else {
                inner.state.pending_revokes.push(PendingRevoke {
                    peer_slot_id: peer_slot_id.to_vec(),
                    min_grant_version,
                });
            }
        }
        for farewell in retained_farewells {
            if !inner
                .state
                .farewells
                .iter()
                .any(|existing| existing.push_v3 == farewell.push_v3)
            {
                inner.state.farewells.push(farewell.clone());
            }
        }
        if inner.save_state().await.is_err() {
            inner.unsaved_state = true;
        }
        if self.shutting_down.get() || crate::glue::lock_released() {
            return;
        }
        self.refresh_contacts(inner);
        if let Some(err) = last_err {
            let detail = describe(&err);
            self.ui.log(format!(
                "cancelled chat with {} could not be removed from storage (greeting was never sent): {detail}",
                short(peer)
            ));
            self.ui.notify(format!(
                "Cancelled chat with {} could not be removed from storage ({detail}); delete it from the chat list.",
                short(peer)
            ));
        }
    }
}

/// Validate an optional invitation `invited_server` against this vault's `local_server`:
/// rejects invalid relay URLs and foreign relays before any contact lookup or mutation.
pub(super) fn validate_start_chat_server(
    invited_server: Option<&str>,
    local_server: &str,
) -> Result<(), StartChatError> {
    let Some(raw) = invited_server.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(());
    };
    let canonical = crate::util::validate_relay_url(raw).map_err(|reason| {
        StartChatError::Other(format!("Invalid invitation server address: {reason}."))
    })?;
    if !same_server(&canonical, local_server) {
        return Err(StartChatError::Other(format!(
            "This invitation is for a different server ({canonical}); you cannot start it on this server."
        )));
    }
    Ok(())
}

/// Extract `(counts_unread, readable_clock)` for a newly received `HistoryEntry`.
pub(super) fn entry_read_tracking(entry: &HistoryEntry) -> (bool, Option<u64>) {
    if entry.outgoing || entry.evicted {
        return (false, None);
    }
    let Some(content) = entry.content.as_ref() else {
        return (false, None);
    };
    let counts_unread = !matches!(content.kind, Some(Kind::Hello(_)));
    let readable_clock = content
        .kind
        .as_ref()
        .is_some_and(Kind::is_readable)
        .then_some(content.clock)
        .filter(|&clock| clock > 0);
    (counts_unread, readable_clock)
}

/// Build a persisted [`Farewell`] for `sealed` on `session`, optionally stripping any carried
/// `initial_message` when greeting delivery was uncertain.
pub(super) fn build_farewell_for_session(
    session: &Session<Connect>,
    sealed: session::Sealed,
    strip_initial: bool,
) -> Farewell {
    let mut v3 = session.push_v3_request(&sealed);
    if strip_initial {
        v3.initial_message = None;
    }
    Farewell {
        push_v3: v3.encode_to_vec(),
    }
}

/// Encrypt any pending read/download events and a `Deleted` farewell message on `session`.
pub(super) fn encrypt_session_farewells(
    session: &mut Session<Connect>,
    clock: u64,
    sealed_events: Option<SealedEvents>,
    mut events: Option<Events>,
    mode: FarewellMode,
) -> Vec<Farewell> {
    if mode == FarewellMode::Suppress {
        return vec![];
    }
    let strip_initial = mode == FarewellMode::WithoutInitial;
    let mut farewells = vec![];
    let mut deleted = Kind::Deleted(Deleted {}).to_bytes();
    stamp(&mut deleted, clock);
    let active = session.active_handshake_id().map(|id| id.to_vec());
    if let Some(sealed) = sealed_events
        && Some(&sealed.session) == active.as_ref()
    {
        if let Some(sealed_msg) = sealed.record.as_ref().and_then(OutgoingRecord::to_sealed) {
            farewells.push(build_farewell_for_session(
                session,
                sealed_msg,
                strip_initial,
            ));
        }
        if let (Some(events), Some(told)) = (&mut events, &sealed.events) {
            forget_told(events, told);
        }
    }
    let events = events.filter(|events| !events.is_empty());
    for content in events
        .map(|events| events.to_bytes())
        .into_iter()
        .chain([deleted])
    {
        if let Ok(message) = session.encrypt(&content) {
            farewells.push(build_farewell_for_session(session, message, strip_initial));
        }
    }
    farewells
}

fn is_pure_unconfirmed_start(contact: &Contact, created_session_id: Option<&[u8; 32]>) -> bool {
    contact.session.active_handshake_id() == created_session_id && contact.state.history_len == 1
}

/// Pure helper: compute ML-KEM-1024 OPK refill batch size bounded to
/// [`SERVER_MAX_ONE_TIME_PREKEYS`] (64 per RFC 9162 Merkle batch).
pub(super) fn refill_batch_count(used_opks: u32, server_opks_known: Option<u32>) -> usize {
    let low_water = ONE_TIME_PREKEYS.saturating_sub(REFILL_USED as usize);
    let remaining =
        server_opks_known.map(|known| (known as usize).saturating_sub(used_opks as usize));
    let needs_refill = used_opks >= REFILL_USED || remaining.is_some_and(|rem| rem <= low_water);
    if !needs_refill {
        return 0;
    }
    let deficit = remaining.map_or(used_opks as usize, |rem| {
        ONE_TIME_PREKEYS.saturating_sub(rem)
    });
    let desired = (used_opks as usize).max(deficit).clamp(1, ONE_TIME_PREKEYS);
    match remaining {
        Some(est_remaining) => {
            let headroom = SERVER_MAX_ONE_TIME_PREKEYS.saturating_sub(est_remaining);
            desired.min(headroom)
        }
        None => desired.min(REFILL_USED as usize),
    }
}
