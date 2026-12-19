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
use crate::state::Delivery;
use crate::transport::{Connect, Fetch};
use crate::util::{describe, now, root_pk_from_text, short};
use crate::vault::{
    CarriedDeferredTimestamp, ContactState, DeferredInitial, Farewell, GREETING_DELIVERY_CONFIRMED,
    GREETING_DELIVERY_UNCERTAIN, GREETING_DELIVERY_UNSENT, HistoryEntry, IndexRange,
    OutgoingRecord, PendingRevoke, SECURITY_ALERT_NONE, SealedEvents,
};
use leptos::prelude::*;
use pq_identity::{AccountId, RootPublicKey};
use prost::Message as _;
use session::protocol::content::Hello;
use session::protocol::handshake_v3::{ListedInitialV3, LocalHandshakeV3};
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

/// Incoming wire initial message type (`handshake.v3.InitialBodyV3`).
pub(super) type Incoming = ListedInitialV3;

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

/// Outcome of staging a single carried `InitialBodyV3` into `ContactState::pending_carried_initials`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum StageCarried {
    /// Newly inserted into the queue, or updated an existing queued item's `enqueued_at`.
    Updated,
    /// Identical carried initial was already queued with an equal or earlier `enqueued_at`.
    Duplicate,
    /// Queue already reached [`MAX_PENDING_CARRIED_INITIALS`].
    Capped,
}

/// Stage a single carried `InitialBodyV3` into `state.pending_carried_initials`, distinguishing
/// newly inserted / materially updated entries from unchanged duplicates and cap overflow.
pub(super) fn stage_carried_initial_one(
    state: &mut ContactState,
    message: &Incoming,
) -> Result<StageCarried, String> {
    let digest = message
        .checked_body()
        .map_err(|e| describe(&e))?
        .carried_digest();
    let pending = &mut state.pending_carried_initials;
    for raw in pending.iter_mut() {
        if let Some((key, mut existing)) = queued_carried(raw)
            && key == digest
        {
            if message.enqueued_at < existing.enqueued_at {
                existing.enqueued_at = message.enqueued_at;
                *raw = existing.encode_to_vec();
                return Ok(StageCarried::Updated);
            }
            return Ok(StageCarried::Duplicate);
        }
    }
    if pending.len() >= MAX_PENDING_CARRIED_INITIALS {
        return Ok(StageCarried::Capped);
    }
    let mut delivery = message.clone();
    delivery.id = 0;
    pending.push(delivery.encode_to_vec());
    Ok(StageCarried::Updated)
}

fn queued_carried(raw: &[u8]) -> Option<([u8; 64], Incoming)> {
    let mut wire = Incoming::decode(raw).ok()?;
    wire.id = 0;
    let digest = wire.checked_body().ok()?.carried_digest();
    Some((digest, wire))
}

/// Rebuild the digest index for queues from earlier v4 saves, preserving first-seen order.
pub(super) fn normalize_carried_queue(pending: &mut Vec<Vec<u8>>) -> bool {
    let mut positions = std::collections::HashMap::<[u8; 64], usize>::new();
    let mut kept = Vec::<Incoming>::new();
    for raw in pending.iter() {
        let Some((digest, wire)) = queued_carried(raw) else {
            continue;
        };
        if let Some(&index) = positions.get(&digest) {
            kept[index].enqueued_at = kept[index].enqueued_at.min(wire.enqueued_at);
        } else if kept.len() < MAX_PENDING_CARRIED_INITIALS {
            positions.insert(digest, kept.len());
            kept.push(wire);
        }
    }
    let normalized: Vec<_> = kept.iter().map(prost::Message::encode_to_vec).collect();
    if *pending == normalized {
        return false;
    }
    *pending = normalized;
    true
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
        let Ok(body) = wire.checked_body() else {
            removed += 1;
            modified = true;
            continue;
        };
        let digest = body.carried_digest();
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
            if let Some(first) = &mut existing.initial {
                first.enqueued_at = first.enqueued_at.min(wire.enqueued_at);
            }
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
    let wire = wire.checked_body().ok()?;
    let spk_id: PrekeyId = wire.spk_id.as_ref().try_into().ok()?;
    let digest: [u8; 64] = wire.manifest_digest.as_ref().try_into().ok()?;
    Some((spk_id, digest))
}

/// Record earliest retention timestamps for carried initials staged in `pending_carried_initials`
/// so prekey preservation stays bounded to [`DEFERRED_REPLAY_WINDOW_MS`]. Also backfills any
/// previously unknown (`0`) timestamp once trustworthy `now_ms > 0` becomes available
/// (`Round 8h DR #2`). Returns whether `timestamps` was modified.
pub(super) fn record_carried_timestamps(
    timestamps: &mut Vec<CarriedDeferredTimestamp>,
    pending_carried: &[Vec<u8>],
    now_ms: u64,
) -> bool {
    let mut modified = false;
    for bytes in pending_carried {
        let Some(wire) = Incoming::decode(bytes.as_slice()).ok() else {
            continue;
        };
        let Some((spk_id, _)) = initial_spk_and_digest(&wire) else {
            continue;
        };
        if let Some(existing) = timestamps
            .iter_mut()
            .find(|t| t.signed_prekey.as_slice() == spk_id.as_slice())
        {
            if existing.deferred_at == 0 && now_ms != 0 {
                existing.deferred_at = now_ms;
                modified = true;
            }
        } else {
            timestamps.push(CarriedDeferredTimestamp {
                signed_prekey: spk_id.to_vec(),
                deferred_at: now_ms,
            });
            modified = true;
        }
    }
    modified
}

/// Backfill unknown (`0`) carried-initial retention timestamps across all active and quarantined
/// contacts once trustworthy `now_ms > 0` is available (`Round 8h DR #2`). Returns whether any
/// entry was added or updated.
pub(super) fn backfill_carried_timestamps_for_contacts<'a>(
    timestamps: &mut Vec<CarriedDeferredTimestamp>,
    contacts: impl IntoIterator<Item = &'a ContactState>,
    now_ms: u64,
) -> bool {
    if now_ms == 0 {
        return false;
    }
    let mut modified = false;
    for contact in contacts {
        if !contact.pending_carried_initials.is_empty() {
            modified |=
                record_carried_timestamps(timestamps, &contact.pending_carried_initials, now_ms);
        }
    }
    for entry in timestamps.iter_mut() {
        if entry.deferred_at == 0 {
            entry.deferred_at = now_ms;
            modified = true;
        }
    }
    modified
}

/// Backfill all unknown (`0`) local deferral timestamps across deferred initials, deferred
/// envelopes, and carried-initial timestamps when trustworthy `now_ms > 0` is available
/// (`Round 8h DR #2` & `#3`). Returns whether any timestamp was initialized.
pub(super) fn backfill_deferred_timestamps<V: VaultStore>(
    inner: &mut Inner<V>,
    now_ms: u64,
) -> bool {
    if now_ms == 0 {
        return false;
    }
    let mut modified = false;
    for entry in &mut inner.deferred_initials {
        if entry.deferred_at == 0 {
            entry.deferred_at = now_ms;
            modified = true;
        }
    }
    for env in &mut inner.deferred_envelopes {
        if env.deferred_at == 0 {
            env.deferred_at = now_ms;
            modified = true;
        }
    }
    let contacts = &inner.contacts;
    let preserved = &inner.preserved_invalid_contacts;
    modified |= backfill_carried_timestamps_for_contacts(
        &mut inner.carried_deferred_timestamps,
        contacts.iter().map(|c| &c.state).chain(preserved.iter()),
        now_ms,
    );
    modified
}

/// Prune `carried_deferred_timestamps` entries whose 64-byte `spk_id` is no longer referenced by
/// any contact's `pending_carried_initials`. Returns how many entries were removed.
pub(super) fn prune_carried_timestamps_for_contacts<'a>(
    timestamps: &mut Vec<CarriedDeferredTimestamp>,
    contacts: impl IntoIterator<Item = &'a ContactState>,
) -> usize {
    if timestamps.is_empty() {
        return 0;
    }
    let mut active_spks: HashSet<PrekeyId> = HashSet::new();
    for contact in contacts {
        for bytes in &contact.pending_carried_initials {
            if let Some(wire) = Incoming::decode(bytes.as_slice()).ok()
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
            if let Some(wire) = Incoming::decode(bytes.as_slice()).ok()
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

/// Private working state for one verified delivery. Only the affected contact is forked.
struct InitialAcceptance<V> {
    candidate: Inner<V>,
    peer: AccountId,
    first: (AccountId, u64, HistoryEntry),
    requeue: Option<super::outbox::RequeueOutcome>,
    grant: bool,
    new_contact: bool,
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

/// Delivery origin for [`Engine::accept_one_initial_v3`] so deferred inbox replay and carried
/// replay revalidate their queued membership and original conversation generation across every
/// network suspension (`Round 8e M3`).
#[derive(Clone, Copy)]
enum InitialDeliverySource<'a> {
    LiveInbox,
    DeferredInbox {
        expected_conv_gen: Option<u64>,
    },
    Carried {
        expected_peer: &'a AccountId,
        expected_conv_gen: u64,
    },
}

fn deferred_initials_contains_digest(entries: &[DeferredInitial], digest: &[u8; 64]) -> bool {
    entries.iter().any(|entry| {
        entry
            .initial
            .as_ref()
            .and_then(|w| w.checked_body().ok())
            .is_some_and(|b| b.carried_digest() == *digest)
    })
}

/// Outcome of the lock-free 3-phase `accept_one_initial_v3` pipeline for one `InitialBodyV3`.
enum AcceptOneOutcome {
    /// Accepted, committed into `inner`, and ready to be saved + ACKed.
    Accepted { peer: AccountId, grant: bool },
    /// Already committed earlier (`SHA-512` `carried_digest` dedup); safe to ACK/drop.
    Duplicate,
    /// Delivery snapshot became stale while awaiting verification (conversation deleted/replaced
    /// or deferred item already retired); caller MUST treat as a no-op without mutating queues
    /// (`Round 8e DR #7`).
    Stale,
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

    fn initial_candidate(&self, peer: AccountId) -> Result<Self, String> {
        let saved = session::proto::ClientState::from(self.client.state());
        let state = session::ClientState::try_from(&saved).map_err(|e| describe(&e))?;
        let client = session::Client::restore(Fetch::client(&self.server), state)
            .with_clock(self.client.clock().clone());
        let mut contacts = Vec::new();
        if let Some(c) = self.contacts.iter().find(|c| c.peer == peer) {
            let (session, state) = c.snapshot();
            let session = session::SessionState::try_from(&session).map_err(|e| describe(&e))?;
            contacts.push(Contact {
                peer,
                root_pk: c.root_pk,
                state,
                deferred_carried: c.deferred_carried,
                session: Session::restore(Fetch::client(&self.server), session),
            });
        }
        let mut state = self.state.clone();
        if contacts.is_empty() {
            state.next_conversation_gen = state.next_conversation_gen.max(
                self.contacts
                    .iter()
                    .map(|c| c.state.conversation_gen)
                    .max()
                    .unwrap_or(0)
                    .checked_add(1)
                    .ok_or("conversation generation overflow")?,
            );
        }
        let mut candidate = Self::new(
            self.vault.clone(),
            self.server.clone(),
            self.audience.clone(),
            state,
            client,
            contacts,
            self.deferred_record(),
        );
        candidate.relay_opk_queue.clone_from(&self.relay_opk_queue);
        candidate
            .relay_claimed_opks
            .clone_from(&self.relay_claimed_opks);
        candidate
            .accepted_opks_since_baseline
            .clone_from(&self.accepted_opks_since_baseline);
        candidate.opk_fallback_probe_pending = self.opk_fallback_probe_pending;
        candidate.opk_fallback_probe_cooldown_until = self.opk_fallback_probe_cooldown_until;
        if let Some(push) = self.in_flight_push.get(&peer) {
            candidate.in_flight_push.insert(peer, *push);
        }
        candidate
            .deferred_acks_after_save
            .clone_from(&self.deferred_acks_after_save);
        Ok(candidate)
    }
}

const MAX_TRACKED_OPK_CLAIMS: usize = 1024;

pub(super) fn extract_opk_batch_ids(
    batch: Option<&session::protocol::handshake_v3::OpkBatchV3>,
) -> Vec<PrekeyId> {
    let Some(batch) = batch else {
        return Vec::new();
    };
    batch
        .leaves
        .iter()
        .filter_map(|leaf| PrekeyId::try_from(leaf.opk_id.as_ref()).ok())
        .collect()
}

pub(super) fn extract_publish_opk_ids(
    request: &session::protocol::handshake_v3::PublishV3Request,
) -> (bool, Vec<PrekeyId>) {
    match &request.spk_update {
        Some(session::protocol::handshake_v3::SpkUpdate::Install(install)) => (
            true,
            extract_opk_batch_ids(install.initial_opk_batch.as_ref()),
        ),
        _ => (false, Vec::new()),
    }
}

/// Mandatory manifest renewal threshold (25 days of a 30-day manifest lifetime).
pub(super) const MANIFEST_RENEW_MANDATORY_AGE: u64 = 25 * 24 * 60 * 60 * 1000;

impl<V: VaultStore> Inner<V> {
    /// Centralize owner publication/refill OPK inventory accounting across direct receipts,
    /// journal retransmissions, and landed snapshot recoveries (`B2-P2-07`, `B2-P2-08`, `DR-5`, `DR-6`).
    ///
    /// Pass `published_at = Some(verified_manifest_issued_at)` whenever a `PublishV3` (either SPK
    /// installation or certificate-only re-signing) landed, so manifest expiry tracking reflects
    /// the verified server-clock issuance timestamp rather than wall-clock recovery time.
    pub(super) fn record_owner_opk_receipt(
        &mut self,
        remaining_opks: u32,
        uploaded_opk_ids: &[PrekeyId],
        installed_new_gen: bool,
        published_at: Option<u64>,
    ) {
        self.state.used_one_time_prekeys = 0;
        self.last_server_opks = Some(remaining_opks);
        if installed_new_gen {
            let mut queue: std::collections::VecDeque<PrekeyId> =
                uploaded_opk_ids.iter().copied().collect();
            self.relay_claimed_opks.clear();
            if queue.len() >= remaining_opks as usize {
                let excess = queue.len() - remaining_opks as usize;
                for _ in 0..excess {
                    if let Some(id) = queue.pop_front()
                        && self.relay_claimed_opks.len() < MAX_TRACKED_OPK_CLAIMS
                    {
                        self.relay_claimed_opks.insert(id);
                    }
                }
                self.relay_opk_queue = Some(queue);
            } else {
                self.relay_opk_queue = None;
            }
            self.opk_fallback_probe_pending = false;
            self.opk_fallback_probe_cooldown_until = 0;
        } else if let Some(queue) = self.relay_opk_queue.as_mut() {
            if !self.accepted_opks_since_baseline.is_empty() {
                queue.retain(|id| !self.accepted_opks_since_baseline.contains(id));
            }
            queue.extend(uploaded_opk_ids.iter().copied());
            if queue.len() >= remaining_opks as usize {
                let excess = queue.len() - remaining_opks as usize;
                for _ in 0..excess {
                    if let Some(id) = queue.pop_front()
                        && !self.accepted_opks_since_baseline.contains(&id)
                        && self.relay_claimed_opks.len() < MAX_TRACKED_OPK_CLAIMS
                    {
                        self.relay_claimed_opks.insert(id);
                    }
                }
            } else {
                self.relay_opk_queue = None;
                self.relay_claimed_opks.clear();
            }
        }
        self.accepted_opks_since_baseline.clear();
        if let Some(issued_at) = published_at {
            self.state.published_at = issued_at;
            self.state.needs_publish = false;
        }
    }

    /// Refresh local OPK inventory baseline from a verified owner snapshot without appending
    /// unlanded or displaced batch IDs (`DR-5`, `DR-6`). Invalidates the FIFO queue whenever
    /// generation changed or the tracked queue cannot reconcile with `remaining_opks`.
    pub(super) fn reconcile_owner_snapshot_baseline(
        &mut self,
        remaining_opks: u32,
        verified_manifest_issued_at: Option<u64>,
        invalidate_fifo: bool,
    ) {
        self.state.used_one_time_prekeys = 0;
        self.last_server_opks = Some(remaining_opks);
        if invalidate_fifo {
            self.relay_opk_queue = None;
            self.relay_claimed_opks.clear();
        } else if let Some(queue) = self.relay_opk_queue.as_mut() {
            if !self.accepted_opks_since_baseline.is_empty() {
                queue.retain(|id| !self.accepted_opks_since_baseline.contains(id));
            }
            if queue.len() >= remaining_opks as usize {
                let excess = queue.len() - remaining_opks as usize;
                for _ in 0..excess {
                    if let Some(id) = queue.pop_front()
                        && !self.accepted_opks_since_baseline.contains(&id)
                        && self.relay_claimed_opks.len() < MAX_TRACKED_OPK_CLAIMS
                    {
                        self.relay_claimed_opks.insert(id);
                    }
                }
            } else {
                self.relay_opk_queue = None;
                self.relay_claimed_opks.clear();
            }
        }
        self.accepted_opks_since_baseline.clear();
        if let Some(issued_at) = verified_manifest_issued_at
            && issued_at > 0
        {
            self.state.published_at = issued_at;
        }
    }

    /// Record OPK consumption or SPK-only fallback probing for an accepted `InitialBodyV3`.
    fn note_accepted_initial_opk(&mut self, wire: &Incoming) {
        let Ok(wire) = wire.checked_body() else {
            return;
        };
        let current_spk = self.client.current_spk_id();
        let on_current_spk = current_spk
            .as_ref()
            .is_some_and(|cur| cur.as_slice() == wire.spk_id.as_ref());
        let unreconciled = self.client.has_unreconciled_publish();

        if let Ok(opk_id) = PrekeyId::try_from(wire.opk_id.as_ref()) {
            if !self.relay_claimed_opks.remove(&opk_id) {
                let charge_pool = if self.accepted_opks_since_baseline.contains(&opk_id) {
                    false
                } else if unreconciled {
                    true
                } else if let Some(queue) = self.relay_opk_queue.as_mut() {
                    if let Some(pos) = queue.iter().position(|id| id == &opk_id) {
                        queue.remove(pos);
                        true
                    } else {
                        false
                    }
                } else {
                    on_current_spk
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

fn remove_carried(state: &mut ContactState, digest: &[u8; 64]) -> bool {
    let before = state.pending_carried_initials.len();
    state
        .pending_carried_initials
        .retain(|raw| queued_carried(raw).is_some_and(|(key, _)| &key != digest));
    state.pending_carried_initials.len() != before
}

fn remove_deferred(entries: &mut Vec<DeferredInitial>, digest: &[u8; 64]) {
    entries.retain(|entry| {
        entry
            .initial
            .as_ref()
            .and_then(|w| w.checked_body().ok())
            .is_some_and(|body| &body.carried_digest() != digest)
    });
}

enum InitialPlanError {
    Policy(session::Error),
    Local(String),
}

impl From<String> for InitialPlanError {
    fn from(error: String) -> Self {
        Self::Local(error)
    }
}

impl<V: VaultStore> InitialAcceptance<V> {
    async fn plan(
        mut candidate: Inner<V>,
        accepted: session::AcceptedInitial<Connect>,
        wire: &Incoming,
    ) -> Result<Self, InitialPlanError> {
        let peer = accepted.sender_account_id;
        let root_pk = accepted.sender_root_pk;
        let new_contact = candidate.contacts.is_empty();
        let mut grant = false;
        let mut needs_requeue = false;
        if let Some(contact) = candidate.contact(&peer) {
            if contact.root_pk != root_pk {
                return Err(InitialPlanError::Policy(ErrorKind::UnexpectedPeer.into()));
            }
            let took_over = contact
                .replace_session(accepted.session)
                .map_err(InitialPlanError::Policy)?;
            contact.state.security_alert = SECURITY_ALERT_NONE;
            needs_requeue = took_over && contact.state.needs_requeue_sealed;
            grant = !contact.state.request && !contact.state.provisional;
            if grant {
                candidate.stage_write_token_grant(&peer, accepted.inbound_token_hash, took_over)?;
            }
        } else {
            let conversation_gen = candidate.allocate_conversation_gen();
            if conversation_gen == u64::MAX {
                return Err("conversation generation overflow".to_owned().into());
            }
            candidate.contacts.push(Contact {
                peer,
                root_pk,
                session: accepted.session,
                deferred_carried: 0,
                state: ContactState {
                    peer: peer.as_bytes().to_vec(),
                    root_pk: root_pk.as_bytes().to_vec(),
                    request: true,
                    greeting_delivery: GREETING_DELIVERY_CONFIRMED,
                    conversation_gen,
                    ..Default::default()
                },
            });
        }

        let now = candidate.client.clock().now();
        let contact = candidate.contact(&peer).expect("planned contact");
        let content = Content::from_bytes(&accepted.first_message);
        if let Some(Kind::Hello(ref hello)) = content.kind {
            contact.session.check_peer_hello(hello);
        }
        let (index, first) = contact
            .add_received_at(content, false, now)
            .map_err(str::to_owned)?;
        if remove_carried(&mut contact.state, &accepted.initial_digest) {
            contact.deferred_carried = 0;
        } else {
            contact.deferred_carried = contact
                .deferred_carried
                .min(contact.state.pending_carried_initials.len());
        }
        remove_deferred(&mut candidate.deferred_initials, &accepted.initial_digest);
        candidate.note_accepted_initial_opk(wire);
        stage_inbox_ack(&mut candidate.state.pending_inbox_acks, wire.id);
        let requeue = if needs_requeue {
            Some(candidate.requeue_sealed(&peer).await?)
        } else {
            None
        };
        Ok(Self {
            candidate,
            peer,
            first: (peer, index, first),
            requeue,
            grant,
            new_contact,
        })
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
                    match self
                        .plan_cert_recovery_without_rotating(vgen, &e, req.cert_seq)
                        .await?
                    {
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
                            let retry_seq = req.cert_seq;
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
                                            .plan_cert_recovery_without_rotating(
                                                vgen, &retry_err, retry_seq,
                                            )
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
    /// carried mailbox `InitialBodyV3`):
    ///
    /// 1. Under `self.inner`: `begin_accept_initial_v3` (zero mutations; OPK unconsumed).
    /// 2. Outside ALL locks: `fetch_and_verify_sender_cert_v3` (all 6 §5.2 checks).
    /// 3. Under `self.inner`: `commit_accept_initial_v3` and persist the prospective state and history atomically.
    async fn accept_one_initial_v3(
        &self,
        vgen: u64,
        wire: &Incoming,
        source: InitialDeliverySource<'_>,
    ) -> Result<AcceptOneOutcome, String> {
        let mut delivery = wire.clone();
        loop {
            let wire = &delivery;
            // The carried copy can acquire an earlier trusted stamp while the manifest is in flight.
            // Reverify at that time before consuming its prekey or retiring the queue entry.

            let (prov, server, clock, existing_pin) = {
                let guard = self.lock_inner().await;
                if !self.is_live(vgen) {
                    return Ok(AcceptOneOutcome::Aborted);
                }
                let Some(inner) = guard.as_ref() else {
                    return Ok(AcceptOneOutcome::Aborted);
                };
                match inner.client.begin_accept_initial_v3(&inner.audience, wire) {
                    Ok(ProvisionalInitialOutcome::Duplicate { .. }) => {
                        return Ok(AcceptOneOutcome::Duplicate);
                    }
                    Ok(ProvisionalInitialOutcome::Provisional(prov)) => {
                        let sender_id = prov.sender_account_id();
                        if sender_id == inner.client.account_id() {
                            self.ui
                                .log("ignored incoming initial message from own account");
                            return Ok(AcceptOneOutcome::PermanentDrop);
                        }
                        match source {
                            InitialDeliverySource::LiveInbox => {}
                            InitialDeliverySource::DeferredInbox { expected_conv_gen } => {
                                if !deferred_initials_contains_digest(
                                    &inner.deferred_initials,
                                    prov.initial_digest(),
                                ) {
                                    return Ok(AcceptOneOutcome::Stale);
                                }
                                if let Some(expected_gen) = expected_conv_gen
                                    && inner
                                        .contacts
                                        .iter()
                                        .find(|c| c.peer == sender_id)
                                        .is_none_or(|c| c.state.conversation_gen != expected_gen)
                                {
                                    return Ok(AcceptOneOutcome::Stale);
                                }
                            }
                            InitialDeliverySource::Carried {
                                expected_peer,
                                expected_conv_gen,
                            } => {
                                if sender_id != *expected_peer {
                                    self.ui.log(format!(
                                        "ignored carried initial from {} inside {}'s mailbox slot",
                                        short(&sender_id),
                                        short(expected_peer)
                                    ));
                                    return Ok(AcceptOneOutcome::PermanentDrop);
                                }
                                if inner
                                    .contacts
                                    .iter()
                                    .find(|c| c.peer == sender_id)
                                    .is_none_or(|c| c.state.conversation_gen != expected_conv_gen)
                                {
                                    return Ok(AcceptOneOutcome::Stale);
                                }
                            }
                        }
                        let existing_pin = inner.client.peer_pin(&sender_id).cloned();
                        let server = inner.server.clone();
                        let clock = inner.client.clock().clone();
                        (prov, server, clock, existing_pin)
                    }
                    Err(e) => {
                        if e.is_transient_inbox_error() {
                            return Ok(AcceptOneOutcome::TransientKeep);
                        }
                        self.ui.log(format!(
                            "ignored invalid incoming initial message: {}",
                            describe(&e)
                        ));
                        return Ok(AcceptOneOutcome::PermanentDrop);
                    }
                }
            };

            let sender_id = prov.sender_account_id();

            // Step 2: Fetch & verify sender `DelegationCert` outside ALL locks (§5.2).
            let digest = *prov.initial_digest();
            let evidence = session::fetch_and_verify_sender_cert_v3(
                &Fetch::client(&server),
                *prov,
                existing_pin.as_ref(),
                &clock,
            )
            .await;
            let mut guard = self.lock_inner().await;
            if !self.is_live(vgen) {
                return Ok(AcceptOneOutcome::Aborted);
            }
            let inner = guard.as_mut().ok_or("locked")?;
            let queued = inner
                .contacts
                .iter()
                .find(|c| c.peer == sender_id)
                .and_then(|c| {
                    c.state
                        .pending_carried_initials
                        .iter()
                        .filter_map(|raw| queued_carried(raw))
                        .find(|(d, _)| *d == digest)
                        .map(|(_, w)| (c.state.conversation_gen, w.enqueued_at))
                });
            match source {
                InitialDeliverySource::LiveInbox => {}
                InitialDeliverySource::DeferredInbox { expected_conv_gen } => {
                    // Revalidate deferred queue membership and original conversation generation
                    // after network verification so deleting a conversation mid-verification can
                    // never be resurrected by a stale snapshot (`Round 8e M3`, `DR #7`).
                    if !deferred_initials_contains_digest(&inner.deferred_initials, &digest) {
                        return Ok(AcceptOneOutcome::Stale);
                    }
                    if let Some(expected_gen) = expected_conv_gen
                        && inner
                            .contacts
                            .iter()
                            .find(|c| c.peer == sender_id)
                            .is_none_or(|c| c.state.conversation_gen != expected_gen)
                    {
                        return Ok(AcceptOneOutcome::Stale);
                    }
                }
                InitialDeliverySource::Carried {
                    expected_conv_gen, ..
                } => {
                    if !queued.is_some_and(|(conv_gen, _)| conv_gen == expected_conv_gen) {
                        return Ok(AcceptOneOutcome::Stale);
                    }
                }
            }
            if let Some((_, earliest)) = queued
                && earliest < wire.enqueued_at
            {
                delivery.enqueued_at = earliest;
                continue;
            }
            let verified = match evidence {
                Ok(v) => v,
                Err(e) => {
                    self.check_protocol_error(ProtocolRpcScope::CoreV3, &e);
                    if e.kind() == ErrorKind::ClockSkew {
                        self.warn_clock_skew(clock.offset_ms());
                    }
                    return self.reject_initial(vgen, inner, sender_id, e).await;
                }
            };
            let mut candidate = inner.initial_candidate(sender_id)?;
            let accepted = match candidate
                .client
                .commit_accept_initial_v3(verified, Fetch::client(&server))
            {
                Ok(a) => a,
                Err(e) => return self.reject_initial(vgen, inner, sender_id, e).await,
            };
            let acceptance = match InitialAcceptance::plan(candidate, accepted, wire).await {
                Ok(plan) => plan,
                Err(InitialPlanError::Local(error)) => return Err(error),
                Err(InitialPlanError::Policy(error)) => {
                    return self.reject_initial(vgen, inner, sender_id, error).await;
                }
            };
            let (peer, grant) = (acceptance.peer, acceptance.grant);
            self.commit_initial(vgen, inner, acceptance).await?;
            return Ok(AcceptOneOutcome::Accepted { peer, grant });
        }
    }

    async fn reject_initial(
        &self,
        vgen: u64,
        inner: &mut Inner<V>,
        sender: AccountId,
        error: session::Error,
    ) -> Result<AcceptOneOutcome, String> {
        if error.kind() == ErrorKind::DuplicateMessage {
            return Ok(AcceptOneOutcome::Duplicate);
        }
        if error.is_transient_inbox_error() {
            self.ui.log(format!(
                "deferring initial message from {}: {}",
                short(&sender),
                describe(&error)
            ));
            return Ok(AcceptOneOutcome::TransientKeep);
        }
        let pin_covers_revocation = error.initial_revocation_floor().is_some_and(|floor| {
            inner
                .client
                .peer_pin(&sender)
                .is_some_and(|p| p.highest_cert_seq >= floor)
        });
        if !pin_covers_revocation
            && let Some(contact) = inner.contact(&sender)
            && contact.record_policy_error(error.kind())
        {
            inner.save_state().await.map_err(|e| describe(&e))?;
            if self.is_live(vgen) {
                self.refresh_contacts(inner);
            }
        }
        if self.is_live(vgen) {
            self.ui.log(format!(
                "rejected initial message from {}: {}",
                short(&sender),
                describe(&error)
            ));
        }
        Ok(AcceptOneOutcome::PermanentDrop)
    }

    async fn commit_initial(
        &self,
        vgen: u64,
        live: &mut Inner<V>,
        acceptance: InitialAcceptance<V>,
    ) -> Result<(), String> {
        let InitialAcceptance {
            mut candidate,
            peer,
            first,
            requeue,
            grant: _,
            new_contact,
        } = acceptance;
        let mut state = candidate.app_state();
        let mut contacts = super::stored_contacts(&live.contacts);
        let prospective = state.contacts.pop().expect("planned contact");
        if let Some(pos) = live.contacts.iter().position(|c| c.peer == peer) {
            contacts[pos] = prospective;
            contacts.extend(live.preserved_invalid_contacts.iter().cloned());
        } else {
            contacts.push(prospective);
            contacts.extend(
                live.preserved_invalid_contacts
                    .iter()
                    .filter(|preserved| preserved.peer.as_slice() != peer.as_bytes())
                    .cloned(),
            );
        }
        state.contacts = contacts;
        let mut deferred = candidate.deferred_record();
        let mut entries = crate::vault::ZeroizingHistoryRecords(vec![first]);
        let mut outbox = &[][..];
        if let Some(outcome) = &requeue {
            entries.extend(records(&peer, &outcome.history));
            outbox = &outcome.outbox;
        }
        if !self.is_live(vgen) {
            return Err("locked".into());
        }
        // Round 8e M2 + DR #1, #4, #5, #8: When a new incoming contact replaces one or more
        // skipped/quarantined records for `peer`, stage peerless relay deletes for the quarantined
        // generation(s), filter `deferred` consistently, bump `conversation_gen` past the maximum
        // quarantined generation, and commit forget + replacement in ONE atomic Vault v4 tx!
        let max_quarantined_gen = if new_contact {
            live.max_quarantined_contact_gen(&peer)
        } else {
            None
        };
        if let Some(max_q_gen) = max_quarantined_gen {
            let mut staged_deletes = state.pending_attachment_deletes.clone();
            self.stage_peerless_deletes_for_quarantined_peer(live, &peer, &mut staged_deletes)
                .await?;
            if !self.is_live(vgen) {
                return Err("locked".into());
            }
            state.pending_attachment_deletes = staged_deletes.clone();
            candidate.state.pending_attachment_deletes = staged_deletes;
            let min_fresh_gen = max_q_gen
                .checked_add(1)
                .ok_or_else(|| "conversation generation overflow".to_string())?;
            let state_next_gen = state.next_conversation_gen;
            if let Some(prospective) = state
                .contacts
                .iter_mut()
                .find(|c| c.peer.as_slice() == peer.as_bytes())
                && prospective.conversation_gen < min_fresh_gen
            {
                let fresh_gen = live
                    .state
                    .next_conversation_gen
                    .max(state_next_gen)
                    .max(min_fresh_gen);
                let next_after = fresh_gen
                    .checked_add(1)
                    .ok_or_else(|| "conversation generation overflow".to_string())?;
                prospective.conversation_gen = fresh_gen;
                if let Some(planned) = candidate.contacts.last_mut() {
                    planned.state.conversation_gen = fresh_gen;
                }
                candidate.state.next_conversation_gen =
                    candidate.state.next_conversation_gen.max(next_after);
                state.next_conversation_gen = state.next_conversation_gen.max(next_after);
            }
            deferred
                .envelopes
                .retain(|env| env.peer.as_slice() != peer.as_bytes());
            prune_carried_timestamps_for_contacts(
                &mut deferred.carried_timestamps,
                &state.contacts,
            );
            live.save_snapshot_replacing_quarantined_peer(
                state, &deferred, &peer, max_q_gen, &entries, outbox,
            )
            .await
            .map_err(|e| describe(&e))?;
        } else {
            prune_carried_timestamps_for_contacts(
                &mut deferred.carried_timestamps,
                &state.contacts,
            );
            live.save_snapshot(state, &deferred, &entries, outbox)
                .await
                .map_err(|e| describe(&e))?;
        }
        if !self.is_live(vgen) {
            return Err("locked".into());
        }

        // The writer guard still excludes every other save. Installation is now infallible.
        candidate.state.pending_inbox_acks = std::mem::take(&mut live.state.pending_inbox_acks);
        live.state = candidate.state;
        live.client = candidate.client;
        live.relay_opk_queue = candidate.relay_opk_queue;
        live.relay_claimed_opks = candidate.relay_claimed_opks;
        live.accepted_opks_since_baseline = candidate.accepted_opks_since_baseline;
        live.opk_fallback_probe_pending = candidate.opk_fallback_probe_pending;
        live.deferred_initials = deferred.entries;
        live.carried_deferred_timestamps = deferred.carried_timestamps;
        live.deferred_envelopes = deferred.envelopes;
        let contact = candidate.contacts.pop().expect("planned contact");
        let carried_cleared = contact.deferred_carried == 0;
        if let Some(existing) = live.contact(&peer) {
            *existing = contact;
        } else {
            live.contacts.push(contact);
            live.preserved_invalid_contacts
                .retain(|raw| raw.peer.as_slice() != peer.as_bytes());
        }
        if carried_cleared {
            self.queue.clear_carried_backoff(&peer);
        }
        if new_contact {
            self.ui.log(format!("chat request from {}", short(&peer)));
        }
        if let Some(outcome) = &requeue {
            outcome.log_missing(&self.ui, &peer);
            self.show_changes(live, &peer, &outcome.history);
            self.finalize_requeue_gone(vgen, live, &peer, outcome).await;
        }
        if self.is_live(vgen) && self.ui.open.get_untracked() == Some(peer) {
            let (_, index, entry) = &entries[0];
            let server_now = live.client.clock().now();
            let view = live.contact(&peer).expect("installed contact").message_at(
                *index,
                entry.clone(),
                server_now,
            );
            let (counts_unread, clock) = entry_read_tracking(entry);
            self.show_new(live, &peer, vec![view]);
            self.acknowledge_appended_displayed(
                vgen,
                live,
                &peer,
                &[DisplayedEntry {
                    index: *index,
                    counts_unread,
                    clock,
                }],
            )
            .await;
        }
        if self.is_live(vgen) {
            self.refresh_contacts(live);
        }
        Ok(())
    }

    /// Persist ACKs and retirement of already processed or permanently rejected deliveries.
    /// For carried initials (`carried_peer = Some((peer, expected_conv_gen))`), revalidates the
    /// exact conversation generation under `self.inner` so a stale verification can never mutate
    /// a replacement conversation (`Round 8e DR #7`).
    async fn retire_initials(
        &self,
        vgen: u64,
        ids: &[u64],
        wire: Option<&Incoming>,
        carried_peer: Option<(&AccountId, u64)>,
    ) -> Result<(), String> {
        let mut guard = self.lock_inner().await;
        if !self.is_live(vgen) {
            return Err("locked".into());
        }
        let live = guard.as_mut().ok_or("locked")?;
        let contact_index = carried_peer.and_then(|(p, expected_gen)| {
            live.contacts
                .iter()
                .position(|c| &c.peer == p && c.state.conversation_gen == expected_gen)
        });
        if carried_peer.is_some() && contact_index.is_none() && ids.is_empty() {
            return Ok(());
        }
        let mut state = live.app_state();
        for &id in ids {
            stage_inbox_ack(&mut state.pending_inbox_acks, id);
        }
        let mut deferred = live.deferred_record();
        if let Some(wire) = wire {
            let digest = wire
                .checked_body()
                .map_err(|e| describe(&e))?
                .carried_digest();
            if let Some(index) = contact_index {
                remove_carried(&mut state.contacts[index], &digest);
            } else if carried_peer.is_none() && wire.id == 0 {
                remove_deferred(&mut deferred.entries, &digest);
            }
            prune_carried_timestamps_for_contacts(
                &mut deferred.carried_timestamps,
                &state.contacts,
            );
        }
        let queue = contact_index.map(|i| state.contacts[i].pending_carried_initials.clone());
        live.save_snapshot(state, &deferred, &[], &[])
            .await
            .map_err(|e| describe(&e))?;
        live.deferred_initials = deferred.entries;
        live.carried_deferred_timestamps = deferred.carried_timestamps;
        if let (Some(i), Some(queue)) = (contact_index, queue) {
            let changed = live.contacts[i].state.pending_carried_initials != queue;
            live.contacts[i].state.pending_carried_initials = queue;
            if changed {
                live.contacts[i].deferred_carried = 0;
                self.queue.clear_carried_backoff(&live.contacts[i].peer);
            }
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

        for page in 0..MAX_INBOX_PAGES {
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
                        match self
                            .plan_cert_recovery_without_rotating(vgen, &e, list_req.cert_seq)
                            .await?
                        {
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
                                let retry_seq = list_req.cert_seq;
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
                                            .plan_cert_recovery_without_rotating(
                                                vgen, &retry_err, retry_seq,
                                            )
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

            let mut ids_to_ack = inbox.malformed_ids;
            if !ids_to_ack.is_empty() {
                self.ui.log(format!(
                    "discarded {} malformed initial message(s) from inbox",
                    ids_to_ack.len()
                ));
            }
            let mut dirty = false;
            for wire in &inbox.messages {
                match self
                    .accept_one_initial_v3(vgen, wire, InitialDeliverySource::LiveInbox)
                    .await?
                {
                    AcceptOneOutcome::Accepted { peer, grant } => {
                        dirty = true;
                        inbox_peers.insert(peer);
                        if grant {
                            all_grant_peers.insert(peer);
                        }
                    }
                    AcceptOneOutcome::Duplicate | AcceptOneOutcome::PermanentDrop => {
                        ids_to_ack.push(wire.id)
                    }
                    AcceptOneOutcome::Stale => {}
                    AcceptOneOutcome::TransientKeep => any_transient_unacked = true,
                    AcceptOneOutcome::Aborted => return Ok((false, BTreeSet::new(), false)),
                }
            }
            if !ids_to_ack.is_empty() {
                self.retire_initials(vgen, &ids_to_ack, None, None).await?;
                dirty = true;
            }
            if dirty {
                any_progress = true;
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
                Some(next) if next > after_id => {
                    after_id = next;
                    if page + 1 == MAX_INBOX_PAGES && (any_progress || dirty) && self.is_live(vgen)
                    {
                        self.wake();
                    }
                }
                _ => break,
            }
        }

        let mut replay_peers = inbox_peers.clone();
        if drained_all && self.is_live(vgen) {
            let guard = self.lock_inner().await;
            if self.is_live(vgen)
                && let Some(inner) = guard.as_ref()
            {
                if inner.state.pending_inbox_acks.is_empty() {
                    self.inbox_drained_clean.set(true);
                }
                // After every clean inbox drain (even an empty one), collect all persisted
                // deferred-envelope peers whose envelopes fall at or below `pre_final_list_cursor`
                // so previously deferred replies never stall across inbox recovery or restart.
                for env in &inner.deferred_envelopes {
                    if env.sequence <= pre_final_list_cursor
                        && let Ok(peer) = AccountId::from_slice(env.peer.as_slice())
                        && inner.contacts.iter().any(|c| c.peer == peer)
                    {
                        replay_peers.insert(peer);
                    }
                }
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
        let unconfirmed_max_seq = drained_all.then_some(pre_final_list_cursor);
        let mut replay_grants = BTreeSet::new();
        if !replay_peers.is_empty() && self.is_live(vgen) {
            for peer in replay_peers {
                if !self.is_live(vgen) {
                    return Ok((false, BTreeSet::new(), false));
                }
                let peer_drop_up_to = inbox_peers.contains(&peer).then_some(drop_up_to).flatten();
                if let Ok((replayed_peers, grants)) = Box::pin(self.replay_deferred_envelopes(
                    vgen,
                    Some(&peer),
                    peer_drop_up_to,
                    None,
                    unconfirmed_max_seq,
                ))
                .await
                {
                    for replayed in &replayed_peers {
                        self.clear_approval_backoff(replayed);
                    }
                    if !replayed_peers.is_empty() {
                        any_progress = true;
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
        let entries = {
            let mut guard = self.lock_inner().await;
            if !self.is_live(vgen) {
                return Ok(BTreeSet::new());
            }
            let inner = guard.as_mut().ok_or("locked")?;
            let trusted_now_ms = inner.trusted_server_now_for_prune();
            let (_, mut modified) =
                sanitize_deferred_initials(&mut inner.deferred_initials, trusted_now_ms);
            modified |= backfill_deferred_timestamps(inner, trusted_now_ms);
            if modified {
                inner.save_state().await.map_err(|e| describe(&e))?;
            }
            let snapshot: Vec<(Incoming, Option<u64>)> = inner
                .deferred_initials
                .iter()
                .filter_map(|entry| {
                    let wire = entry.initial.as_ref()?.clone();
                    let expected_conv_gen = wire
                        .checked_body()
                        .ok()
                        .and_then(|b| AccountId::from_slice(&b.sender_account_id).ok())
                        .and_then(|p| {
                            inner
                                .contacts
                                .iter()
                                .find(|c| c.peer == p)
                                .map(|c| c.state.conversation_gen)
                        });
                    Some((wire, expected_conv_gen))
                })
                .collect();
            snapshot
        };
        let mut grants = BTreeSet::new();
        for (wire, expected_conv_gen) in &entries {
            match self
                .accept_one_initial_v3(
                    vgen,
                    wire,
                    InitialDeliverySource::DeferredInbox {
                        expected_conv_gen: *expected_conv_gen,
                    },
                )
                .await?
            {
                AcceptOneOutcome::Accepted { peer, grant } => {
                    if grant {
                        grants.insert(peer);
                    }
                }
                AcceptOneOutcome::Duplicate | AcceptOneOutcome::PermanentDrop => {
                    self.retire_initials(vgen, &[], Some(wire), None).await?;
                }
                AcceptOneOutcome::Stale | AcceptOneOutcome::TransientKeep => (),
                AcceptOneOutcome::Aborted => break,
            }
        }
        Ok(grants)
    }

    /// Verify queued bodies without removing them from snapshots taken during the fetch.
    pub(super) async fn join_carried(
        &self,
        vgen: u64,
        peer: &AccountId,
    ) -> Result<JoinCarriedOutcome, String> {
        let (queue, expected_conv_gen) = {
            let mut guard = self.lock_inner().await;
            if !self.is_live(vgen) {
                return Ok(JoinCarriedOutcome::default());
            }
            let Some(inner) = guard.as_mut() else {
                return Ok(JoinCarriedOutcome::default());
            };
            let trusted_now_ms = inner.trusted_server_now_for_prune();
            if backfill_deferred_timestamps(inner, trusted_now_ms) {
                let _ = inner.save_state().await;
                if !self.is_live(vgen) {
                    return Ok(JoinCarriedOutcome::default());
                }
            }
            let Some(contact) = inner.contacts.iter().find(|c| c.peer == *peer) else {
                return Ok(JoinCarriedOutcome::default());
            };
            (
                contact.state.pending_carried_initials.clone(),
                contact.state.conversation_gen,
            )
        };
        let mut result = JoinCarriedOutcome::default();
        let mut deferred = HashSet::new();
        for raw in queue {
            let Some((digest, wire)) = queued_carried(&raw) else {
                continue;
            };
            match self
                .accept_one_initial_v3(
                    vgen,
                    &wire,
                    InitialDeliverySource::Carried {
                        expected_peer: peer,
                        expected_conv_gen,
                    },
                )
                .await?
            {
                AcceptOneOutcome::Accepted { peer, grant } => {
                    if grant {
                        result.grant_peers.insert(peer);
                    }
                }
                AcceptOneOutcome::Duplicate | AcceptOneOutcome::PermanentDrop => {
                    self.retire_initials(vgen, &[], Some(&wire), Some((peer, expected_conv_gen)))
                        .await?;
                }
                AcceptOneOutcome::Stale => return Ok(result),
                AcceptOneOutcome::TransientKeep => {
                    deferred.insert(digest);
                }
                AcceptOneOutcome::Aborted => return Ok(result),
            }
        }
        if let Some(contact) = self
            .lock_inner()
            .await
            .as_mut()
            .and_then(|i| i.contact(peer))
            .filter(|c| c.state.conversation_gen == expected_conv_gen)
        {
            contact.deferred_carried = contact
                .state
                .pending_carried_initials
                .iter()
                .take_while(|raw| {
                    queued_carried(raw).is_some_and(|(digest, _)| deferred.contains(&digest))
                })
                .count();
            if contact.deferred_carried > 0 {
                self.queue.record_carried_backoff(peer);
            } else {
                self.queue.clear_carried_backoff(peer);
            }
            result.has_deferred = !contact.state.pending_carried_initials.is_empty();
        }
        Ok(result)
    }

    /// Reconcile an interrupted local SPK publish or pending cert rotation against the relay via
    /// `GetManifestV3` while holding `self.publish_lock` (releasing `self.inner` across network I/O).
    async fn reconcile_pending_publish_locked(
        &self,
        vgen: u64,
        background: bool,
    ) -> Result<ReconcilePendingPublish, String> {
        {
            let guard = self.lock_inner().await;
            if !self.is_live(vgen)
                || !guard
                    .as_ref()
                    .is_some_and(|inner| inner.client.pending_mutation().is_some())
            {
                return Ok(ReconcilePendingPublish::NoOp);
            }
        }
        match self
            .reconcile_own_manifest_only_with_mode(vgen, background)
            .await?
        {
            ReconcileOutcome::RotationRequired {
                server_cert_seq,
                needs_new_spk_generation,
                ..
            } => Ok(ReconcilePendingPublish::NeedsRotation(
                CertRotationReason::ServerAhead {
                    server_cert_seq,
                    force_new_generation: needs_new_spk_generation,
                },
            )),
            ReconcileOutcome::ActiveMatchesServer {
                publish_landed: false,
                has_unlanded_pending_cert: false,
                ..
            } => Ok(ReconcilePendingPublish::NoOp),
            _ => Ok(ReconcilePendingPublish::Landed),
        }
    }

    /// Execute an SPK-installing `PublishV3` under `self.publish_lock` (releasing `self.inner`
    /// across network RTTs). Always persists private prekeys to Vault v4 BEFORE transmitting.
    async fn publish_full_v3_locked(
        &self,
        vgen: u64,
        now_anyway: bool,
    ) -> Result<PublishLockedOutcome, String> {
        match self
            .reconcile_pending_publish_locked(vgen, !now_anyway)
            .await?
        {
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
            let trusted_now_ms = inner.trusted_server_now_for_prune();
            if backfill_deferred_timestamps(inner, trusted_now_ms) {
                inner.unsaved_state = true;
            }
            let (preserve_spks, preserve_digests) =
                preserved_deferred_prekeys(inner, trusted_now_ms);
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
                inner.client.cancel_publish_before_send(prepared);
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
        let mut publish_sign_out_gen = self.startup.sign_out_gen();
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
                publish_sign_out_gen = self.startup.sign_out_gen();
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
                self.on_origin_auth_proven_locked(vgen, publish_sign_out_gen, inner);
            }

            match publish_res {
                Ok(resp) => {
                    let current = inner.has_pending_operation(&request.operation_id);
                    inner
                        .client
                        .commit_publish_v3(prepared, &resp)
                        .map_err(|e| describe(&e))?;
                    if !current {
                        return Ok(PublishLockedOutcome::Skipped);
                    }
                    let (installed_new_gen, uploaded_opk_ids) = extract_publish_opk_ids(&request);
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
                        // Keep the durably staged keys until owner reconciliation.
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
                    if e.needs_resign()
                        || e.needs_cert_renewal()
                        || e.kind() == ErrorKind::StaleVersion
                    {
                        Some(e)
                    } else {
                        return Err(describe(&e));
                    }
                }
            }
        };

        if let Some(cert_err) = cert_err_for_recovery {
            return match self
                .plan_cert_recovery_without_rotating(vgen, &cert_err, request.cert_seq)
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
        let (mut prepared, server, signs_in_here, mut request) = {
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
                inner.client.cancel_refill_before_send(prepared);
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
        let mut refill_sign_out_gen = self.startup.sign_out_gen();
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
            && (e.needs_resign() || e.needs_cert_renewal() || e.kind() == ErrorKind::StaleVersion)
        {
            match self
                .plan_cert_recovery_without_rotating(vgen, e, request.cert_seq)
                .await
            {
                Ok(CertRecoveryNeed::ResignReady) if self.is_live(vgen) => {
                    let mut guard = self.lock_inner().await;
                    if !self.is_live(vgen) {
                        return Ok(RefillLockedOutcome::Done);
                    }
                    let inner = guard.as_mut().ok_or("locked")?;
                    if inner.client.pending_mutation().is_some() {
                        request = inner
                            .client
                            .resign_refill_prekeys_v3(&request)
                            .map_err(|e| describe(&e))?;
                    } else {
                        // The owner snapshot consumed the receipt or fenced the old base.
                        // Refill only the deficit remaining after that reconciliation.
                        let deficit = refill_batch_count(
                            inner.state.used_one_time_prekeys,
                            inner.last_server_opks,
                        );
                        if deficit == 0 {
                            return Ok(RefillLockedOutcome::Done);
                        }
                        prepared = inner
                            .client
                            .prepare_refill_v3(&inner.audience, deficit)
                            .map_err(|e| describe(&e))?;
                        if let Err(e) = inner.save_state().await {
                            inner.client.cancel_refill_before_send(prepared);
                            return Err(describe(&e));
                        }
                        request = prepared.request.clone();
                    }
                    drop(guard);
                    if !self.is_live(vgen) {
                        return Ok(RefillLockedOutcome::Done);
                    }
                    refill_sign_out_gen = self.startup.sign_out_gen();
                    refill_res = session::transmit_refill_v3_with(
                        &Fetch::client_without_refused_hook(&server),
                        &request,
                    )
                    .await;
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
            && let Ok(CertRecoveryNeed::RotateThenRetry(reason)) = self
                .plan_cert_recovery_without_rotating(vgen, e, request.cert_seq)
                .await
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
            self.on_origin_auth_proven_locked(vgen, refill_sign_out_gen, inner);
        }

        match refill_res {
            Ok(resp) => {
                let current = inner.has_pending_operation(&request.operation_id);
                inner
                    .client
                    .commit_refill_v3(prepared, &resp)
                    .map_err(|e| describe(&e))?;
                if !current {
                    return Ok(RefillLockedOutcome::Done);
                }
                let uploaded_opk_ids = extract_opk_batch_ids(request.batch.as_ref());
                inner.record_owner_opk_receipt(resp.remaining_opks, &uploaded_opk_ids, false, None);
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
                    // Keep the durably staged keys until owner reconciliation.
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
                let now_ms = inner.client.clock().now();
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
                    || inner.client.pending_mutation().is_some();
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
            ErrorKind::PeerCertExpired => StartChatError::PeerCertExpired,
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
        let mut staged_any = false;
        let mut converged = false;

        // Consolidated Phase A cleanup helper preserving concurrently received sessions and
        // history while restoring acceptance-specific state (`provisional`, pending grants, and
        // slot revocation when any registration RPC was already attempted).
        let cleanup_phase_a_locked = async |inner: &mut Inner<V>,
                                            flushed: bool,
                                            marked_provisional: bool,
                                            did_stage: bool|
               -> bool {
            if !flushed && !marked_provisional && !did_stage {
                return false;
            }
            let Some(c) = inner
                .contacts
                .iter_mut()
                .find(|c| c.peer == peer && c.state.conversation_gen == initial_conv_gen)
            else {
                return false;
            };
            let still_unaccepted = (initial_was_request && c.state.request)
                || (initial_was_provisional && c.state.provisional);
            if !still_unaccepted {
                return false;
            }
            if marked_provisional {
                c.state.provisional = false;
            }
            c.session.clear_pending_grants();
            if flushed {
                stage_revoke(inner);
            }
            if inner.save_state().await.is_err() {
                inner.unsaved_state = true;
            }
            if self.is_live(vgen) {
                self.refresh_contacts(inner);
            }
            flushed
        };

        for _ in 0..MAX_GRANT_PASSES {
            let need_flush = {
                let inner = guard
                    .as_mut()
                    .ok_or_else(|| StartChatError::Other("locked".into()))?;
                if self.is_submission_cancelled(submission_id) {
                    self.startup.end_new_chat_submit(submission_id);
                    let wake_after = cleanup_phase_a_locked(
                        inner,
                        flushed_grants,
                        marked_provisional_for_accept,
                        staged_any,
                    )
                    .await;
                    drop(guard);
                    drop(peer_guard);
                    if wake_after && self.is_live(vgen) {
                        self.wake();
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
                    let mut stage_err: Option<String> = None;
                    for hash in all_hashes {
                        if staged_tokens.insert(hash) {
                            let pin_active = active_hash == Some(hash);
                            if let Err(err) = inner.stage_write_token_grant(&peer, hash, pin_active)
                            {
                                stage_err = Some(err);
                                break;
                            }
                            newly_staged = true;
                            staged_any = true;
                        }
                    }
                    if let Some(err) = stage_err {
                        let wake_after = cleanup_phase_a_locked(
                            inner,
                            flushed_grants,
                            marked_provisional_for_accept,
                            staged_any,
                        )
                        .await;
                        drop(guard);
                        drop(peer_guard);
                        if wake_after && self.is_live(vgen) {
                            self.wake();
                        }
                        return Err(StartChatError::Other(err));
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
                        if let Err(e) = inner.save(&[]).await {
                            let wake_after = cleanup_phase_a_locked(
                                inner,
                                flushed_grants,
                                marked_provisional_for_accept,
                                staged_any,
                            )
                            .await;
                            drop(guard);
                            drop(peer_guard);
                            if wake_after && self.is_live(vgen) {
                                self.wake();
                            }
                            return Err(StartChatError::Other(describe(&e)));
                        }
                        if !self.is_live(vgen) {
                            return Err(StartChatError::Cancelled);
                        }
                        if self.is_submission_cancelled(submission_id) {
                            self.startup.end_new_chat_submit(submission_id);
                            let wake_after = cleanup_phase_a_locked(
                                inner,
                                flushed_grants,
                                marked_provisional_for_accept,
                                staged_any,
                            )
                            .await;
                            drop(guard);
                            drop(peer_guard);
                            if wake_after && self.is_live(vgen) {
                                self.wake();
                            }
                            return Err(StartChatError::Cancelled);
                        }
                    }
                    has_pending
                }
            };

            if !need_flush {
                converged = true;
                break;
            }
            drop(guard);
            let flush_outcome = self
                .flush_pending_grants_for_peer_cancellable(&peer, Some(submission_id))
                .await;
            flushed_grants |= flush_outcome.attempted_rpc();
            if !self.is_live(vgen) {
                return Err(StartChatError::Cancelled);
            }
            guard = self.lock_inner().await;
            if !self.is_live(vgen) {
                return Err(StartChatError::Cancelled);
            }
            match flush_outcome {
                super::sync::GrantFlushOutcome::Completed { .. } => {}
                super::sync::GrantFlushOutcome::Cancelled { .. } => {
                    self.startup.end_new_chat_submit(submission_id);
                    let wake_after = if let Some(inner) = guard.as_mut() {
                        cleanup_phase_a_locked(
                            inner,
                            flushed_grants,
                            marked_provisional_for_accept,
                            staged_any,
                        )
                        .await
                    } else {
                        false
                    };
                    drop(guard);
                    drop(peer_guard);
                    if wake_after && self.is_live(vgen) {
                        self.wake();
                    }
                    return Err(StartChatError::Cancelled);
                }
                super::sync::GrantFlushOutcome::Error { err, .. } => {
                    let wake_after = if let Some(inner) = guard.as_mut() {
                        cleanup_phase_a_locked(
                            inner,
                            flushed_grants,
                            marked_provisional_for_accept,
                            staged_any,
                        )
                        .await
                    } else {
                        false
                    };
                    drop(guard);
                    drop(peer_guard);
                    if wake_after && self.is_live(vgen) {
                        self.wake();
                    }
                    return Err(StartChatError::Other(err));
                }
            }
        }

        // Verify explicit convergence under the final guard before entering Phase B: if the fourth
        // grant pass observed another concurrent incoming session with unstaged or pending grants,
        // restore recoverable pending state and ask the caller/sync to retry instead of accepting
        // an unregistered session.
        let inner = guard
            .as_mut()
            .ok_or_else(|| StartChatError::Other("locked".into()))?;
        if self.is_submission_cancelled(submission_id) {
            self.startup.end_new_chat_submit(submission_id);
            let wake_after = cleanup_phase_a_locked(
                inner,
                flushed_grants,
                marked_provisional_for_accept,
                staged_any,
            )
            .await;
            drop(guard);
            drop(peer_guard);
            if wake_after && self.is_live(vgen) {
                self.wake();
            }
            return Err(StartChatError::Cancelled);
        }
        if !converged {
            let Some(contact) = inner
                .contacts
                .iter()
                .find(|c| c.peer == peer && c.state.conversation_gen == initial_conv_gen)
            else {
                self.startup.end_new_chat_submit(submission_id);
                return Err(StartChatError::Cancelled);
            };
            let fully_reconciled = (!contact.state.request && !contact.state.provisional)
                || (contact.session.pending_register_grants().is_empty()
                    && contact
                        .session
                        .inbound_token_hashes()
                        .all(|hash| staged_tokens.contains(&hash)));
            if !fully_reconciled {
                let wake_after = cleanup_phase_a_locked(
                    inner,
                    flushed_grants,
                    marked_provisional_for_accept,
                    staged_any,
                )
                .await;
                drop(guard);
                drop(peer_guard);
                if self.is_live(vgen) {
                    let _ = wake_after;
                    self.wake();
                }
                return Err(StartChatError::Other(
                    "Peer session updated concurrently while registering write tokens; please retry."
                        .into(),
                ));
            }
        }

        // Phase B: Commit acceptance / optional rename transactionally and open the chat.
        let Some(contact_idx) = inner
            .contacts
            .iter()
            .position(|c| c.peer == peer && c.state.conversation_gen == initial_conv_gen)
        else {
            self.startup.end_new_chat_submit(submission_id);
            return Err(StartChatError::Cancelled);
        };
        let phase_b_snapshot = inner.contacts[contact_idx].snapshot();
        let mut changed = false;
        let accepted_now = inner.contacts[contact_idx].state.request
            || inner.contacts[contact_idx].state.provisional;
        if accepted_now {
            if let Err(err) = inner.contacts[contact_idx].accept_request(&name) {
                let _ = inner.roll_back(&peer, phase_b_snapshot);
                let wake_after = cleanup_phase_a_locked(
                    inner,
                    flushed_grants,
                    marked_provisional_for_accept,
                    staged_any,
                )
                .await;
                drop(guard);
                drop(peer_guard);
                if wake_after && self.is_live(vgen) {
                    self.wake();
                }
                return Err(StartChatError::Other(err));
            }
            inner.contacts[contact_idx].state.provisional = false;
            inner.contacts[contact_idx]
                .state
                .events
                .get_or_insert_default()
                .accepted = true;
            changed = true;
        } else if !name.is_empty() && inner.contacts[contact_idx].state.name.is_empty() {
            let checked = match super::checked_name(&name) {
                Ok(checked) => checked,
                Err(err) => {
                    let _ = inner.roll_back(&peer, phase_b_snapshot);
                    return Err(StartChatError::Other(err));
                }
            };
            inner.contacts[contact_idx].state.name = checked;
            changed = true;
        }
        if changed {
            let committed_snapshot = inner.contacts[contact_idx].snapshot();
            let save_res = inner.save(&[]).await;
            if !self.is_live(vgen) {
                return Err(StartChatError::Cancelled);
            }
            if let Err(e) = save_res {
                let cancelled = self.is_submission_cancelled(submission_id);
                if cancelled {
                    self.startup.end_new_chat_submit(submission_id);
                }
                let _ = inner.roll_back(&peer, phase_b_snapshot);
                let wake_after = cleanup_phase_a_locked(
                    inner,
                    flushed_grants,
                    marked_provisional_for_accept,
                    staged_any,
                )
                .await;
                drop(guard);
                drop(peer_guard);
                if wake_after && self.is_live(vgen) {
                    self.wake();
                }
                return if cancelled {
                    Err(StartChatError::Cancelled)
                } else {
                    Err(StartChatError::Other(describe(&e)))
                };
            }
            if self.is_submission_cancelled(submission_id) {
                // Phase B acceptance ALREADY became durable on disk. Attempt a durable
                // compensating write reverting to the unaccepted state; if that write fails,
                // keep memory/UI synchronized with the durable accepted state instead of
                // falsely reporting `Cancelled` (`DR-4`).
                self.startup.end_new_chat_submit(submission_id);
                let saved_revokes = inner.state.pending_revokes.clone();
                let _ = inner.roll_back(&peer, phase_b_snapshot);
                if marked_provisional_for_accept
                    && let Some(c) = inner
                        .contacts
                        .iter_mut()
                        .find(|c| c.peer == peer && c.state.conversation_gen == initial_conv_gen)
                    && ((initial_was_request && c.state.request)
                        || (initial_was_provisional && c.state.provisional))
                {
                    c.state.provisional = false;
                    c.session.clear_pending_grants();
                }
                if flushed_grants {
                    stage_revoke(inner);
                }
                match inner.save(&[]).await {
                    Ok(()) => {
                        if self.is_live(vgen) {
                            self.refresh_contacts(inner);
                        }
                        drop(guard);
                        drop(peer_guard);
                        if flushed_grants && self.is_live(vgen) {
                            self.wake();
                        }
                        return Err(StartChatError::Cancelled);
                    }
                    Err(_) => {
                        inner.state.pending_revokes = saved_revokes;
                        let _ = inner.roll_back(&peer, committed_snapshot);
                        if self.is_live(vgen) {
                            self.refresh_contacts(inner);
                        }
                        drop(guard);
                        drop(peer_guard);
                        if self.is_live(vgen) {
                            self.wake();
                        }
                        return Err(StartChatError::Other(
                            "Chat acceptance was already saved before cancellation could be undone."
                                .into(),
                        ));
                    }
                }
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
    /// Enforces `< 31 days` operational cert runway before originating `InitialBodyV3`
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
        // strictly BEFORE claiming a bundle or originating a new `InitialBodyV3`.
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
                let (server_url, ticket, clock, signs_in_here) = {
                    let inner = guard
                        .as_ref()
                        .ok_or_else(|| StartChatError::Other("locked".into()))?;
                    let server_url = inner.server.clone();
                    let audience = inner.audience.clone();
                    let ticket = inner
                        .client
                        .claim_ticket(&audience, &root_pk)
                        .map_err(|e| StartChatError::Other(e.to_string()))?;
                    let clock = inner.client.clock().clone();
                    let signs_in_here = same_server(&server_url, &origin());
                    (server_url, ticket, clock, signs_in_here)
                };
                drop(guard);

                let claim_auth_epoch = self.startup.origin_auth_epoch();
                let claim_sign_out_gen = self.startup.sign_out_gen();
                let claim_res = session::claim_peer_bundle_v3(
                    &Fetch::client_without_refused_hook(&server_url),
                    ticket,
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
                                self.on_origin_auth_proven_locked(vgen, claim_sign_out_gen, inner);
                            }
                            if self.is_submission_cancelled(submission_id) {
                                return Err(StartChatError::Cancelled);
                            }
                            inner.check_outgoing_peer(&peer)?;
                            if inner.contacts.iter().any(|c| c.peer == peer) {
                                let _ = inner.client.upsert_peer_pin(claimed.updated_pin().clone());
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
                            self.on_origin_auth_proven_async(vgen, claim_sign_out_gen)
                                .await;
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
        let (
            created_session_id,
            created_inbound_token_hash,
            created_conv_gen,
            outgoing_request,
            retained_farewells,
        ) = {
            let inner = guard
                .as_mut()
                .ok_or_else(|| StartChatError::Other("locked".into()))?;
            let initial_session_seq = inner.next_new_chat_session_seq();
            let hello = Kind::Hello(make_v3_hello(inner.state.name.clone(), initial_session_seq));
            let mut greeting = hello.to_bytes();
            stamp(&mut greeting, 1);

            let target_prekey_generation = claimed.bundle().raw().generation;
            let prepared = inner
                .client
                .finish_prepare_initiate_v3(claimed, &greeting, Fetch::client(&inner.server))
                .map_err(|e| {
                    self.map_start_chat_session_error(vgen, submission_id, signs_in_here, &clock, e)
                })?;

            let mut session = prepared.session;
            let outgoing_request = prepared.request;
            let created_session_id = Some(prepared.handshake_id);
            let created_inbound_token_hash = prepared.inbound_token_hash;
            let grant_version = inner
                .client
                .allocate_grant_version()
                .map_err(|e| StartChatError::Other(describe(&e)))?;
            session
                .queue_pending_grant(session::PendingGrant {
                    token_hash: created_inbound_token_hash,
                    grant_version,
                    pin_active: true,
                })
                .map_err(|e| StartChatError::Other(describe(&e)))?;

            let mut next_farewells = Vec::with_capacity(inner.state.farewells.len());
            let mut retained_farewells = Vec::new();
            for farewell in &inner.state.farewells {
                if farewell.recipient() == Some(peer) {
                    retained_farewells.push(farewell.clone());
                } else {
                    next_farewells.push(farewell.clone());
                }
            }

            let sent_at = now();
            let entry = HistoryEntry {
                outgoing: true,
                at: sent_at,
                content: Some(Content {
                    clock: 1,
                    kind: Some(hello),
                    events: None,
                    call_signal: None,
                }),
                delivery: Delivery::Sent.into(),
                place: 1,
                ..HistoryEntry::default()
            };
            let last_message = Some(super::contact::preview_for_entry(&entry));
            // Round 8e M2 + DR #1, #4, #5, #8: If `peer` has one or more quarantined (skipped)
            // records, stage peerless relay deletes, build the prospective replacement state and
            // filtered deferred sidecar, and commit forget + replacement in ONE atomic Vault v4
            // transaction before mutating any in-memory state!
            let max_quarantined_gen = inner.max_quarantined_contact_gen(&peer);
            let next_session_seq = initial_session_seq
                .saturating_add(1)
                .min(session::protocol::MAX_SAFE_INTEGER);
            let conversation_gen = if let Some(max_q_gen) = max_quarantined_gen {
                let min_fresh_gen = max_q_gen.checked_add(1).ok_or_else(|| {
                    StartChatError::Other("conversation generation overflow".into())
                })?;
                inner.state.next_conversation_gen.max(min_fresh_gen).max(1)
            } else {
                inner.state.next_conversation_gen.max(1)
            };
            let next_conv_gen_after = conversation_gen
                .checked_add(1)
                .ok_or_else(|| StartChatError::Other("conversation generation overflow".into()))?;
            let new_contact_entry = Contact {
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
            };
            let record = crate::vault::ZeroizingHistoryRecords(vec![(peer, 0, entry)]);
            if let Some(max_q_gen) = max_quarantined_gen {
                let mut staged_deletes = inner.state.pending_attachment_deletes.clone();
                self.stage_peerless_deletes_for_quarantined_peer(inner, &peer, &mut staged_deletes)
                    .await
                    .map_err(StartChatError::Other)?;
                if !self.is_live(vgen) {
                    return Err(StartChatError::Cancelled);
                }
                let mut state = inner.app_state();
                state
                    .contacts
                    .retain(|c| c.peer.as_slice() != peer.as_bytes());
                state
                    .contacts
                    .extend(super::contact::stored_contacts(std::slice::from_ref(
                        &new_contact_entry,
                    )));
                state.farewells = next_farewells.clone();
                state.pending_attachment_deletes = staged_deletes.clone();
                state.next_session_seq = next_session_seq;
                state.next_conversation_gen = state.next_conversation_gen.max(next_conv_gen_after);
                let deferred = inner.deferred_record_without_peer(&peer);
                if let Err(e) = inner
                    .save_snapshot_replacing_quarantined_peer(
                        state,
                        &deferred,
                        &peer,
                        max_q_gen,
                        &record,
                        &[],
                    )
                    .await
                {
                    if !self.is_live(vgen) {
                        return Err(StartChatError::Cancelled);
                    }
                    return Err(StartChatError::Other(describe(&e)));
                }
                if !self.is_live(vgen) {
                    return Err(StartChatError::Cancelled);
                }
                inner.contacts.push(new_contact_entry);
                inner
                    .preserved_invalid_contacts
                    .retain(|raw| raw.peer.as_slice() != peer.as_bytes());
                inner.state.farewells = next_farewells;
                inner.state.pending_attachment_deletes = staged_deletes;
                inner.state.next_session_seq = next_session_seq;
                inner.state.next_conversation_gen =
                    inner.state.next_conversation_gen.max(next_conv_gen_after);
                inner.deferred_initials = deferred.entries;
                inner.carried_deferred_timestamps = deferred.carried_timestamps;
                inner.deferred_envelopes = deferred.envelopes;
            } else {
                let saved_farewells = inner.state.farewells.clone();
                let prev_next_session_seq = inner.state.next_session_seq;
                let prev_next_conv_gen = inner.state.next_conversation_gen;
                inner.state.farewells = next_farewells;
                inner.state.next_session_seq = next_session_seq;
                inner.state.next_conversation_gen =
                    inner.state.next_conversation_gen.max(next_conv_gen_after);
                inner.contacts.push(new_contact_entry);
                if let Err(e) = inner.save(&record).await {
                    inner.contacts.pop();
                    inner.state.farewells = saved_farewells;
                    inner.state.next_session_seq = prev_next_session_seq;
                    inner.state.next_conversation_gen = prev_next_conv_gen;
                    if !self.is_live(vgen) {
                        return Err(StartChatError::Cancelled);
                    }
                    return Err(StartChatError::Other(describe(&e)));
                }
                if !self.is_live(vgen) {
                    return Err(StartChatError::Cancelled);
                }
            }
            (
                created_session_id,
                created_inbound_token_hash,
                conversation_gen,
                outgoing_request,
                retained_farewells,
            )
        };
        drop(guard);

        // Phase 3: Register inbound write-token grants outside `self.inner`, reconciling any
        // crossed-start inbound session grants that were skipped while `provisional == true`, and
        // rolling back on cancellation OR persistence failure before leaving Phase 3.
        let mut staged_tokens = std::collections::HashSet::from([created_inbound_token_hash]);
        let should_dispatch_greeting = loop {
            let grant_res = self.flush_pending_grants_for_peer(&peer).await;
            if !self.is_live(vgen) {
                return Err(StartChatError::Cancelled);
            }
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
            let Some(contact_idx) = inner
                .contacts
                .iter()
                .position(|c| c.peer == peer && c.state.conversation_gen == created_conv_gen)
            else {
                self.startup.end_new_chat_submit(submission_id);
                return Err(StartChatError::Cancelled);
            };
            // Reconcile any crossed-start inbound session write-token grants that
            // `InitialAcceptance::plan` skipped while `contact.state.provisional == true`.
            let active_hash = inner.contacts[contact_idx]
                .session
                .active_inbound_token_hash();
            let all_hashes: Vec<[u8; session::protocol::mailbox_v3::WRITE_TOKEN_HASH_LENGTH]> =
                inner.contacts[contact_idx]
                    .session
                    .inbound_token_hashes()
                    .collect();
            let mut newly_staged = false;
            for hash in all_hashes {
                if staged_tokens.insert(hash) {
                    let pin_active = active_hash == Some(hash);
                    if let Err(e) = inner.stage_write_token_grant(&peer, hash, pin_active) {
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
                        return Err(StartChatError::Other(e));
                    }
                    newly_staged = true;
                }
            }
            let has_pending_grants = !inner.contacts[contact_idx]
                .session
                .pending_register_grants()
                .is_empty();
            if newly_staged || has_pending_grants {
                if newly_staged {
                    let stage_save = inner.save_state().await;
                    if !self.is_live(vgen) {
                        return Err(StartChatError::Cancelled);
                    }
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
                    if let Err(e) = stage_save {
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
                        return Err(StartChatError::Other(describe(&e)));
                    }
                }
                drop(guard);
                continue;
            }

            let dispatch_local_greeting = {
                let contact = &mut inner.contacts[contact_idx];
                contact.state.provisional = false;
                let dispatch = can_dispatch_start_greeting(contact, created_session_id.as_ref());
                if dispatch {
                    if contact.state.greeting_delivery == GREETING_DELIVERY_UNSENT {
                        contact.state.greeting_delivery = GREETING_DELIVERY_UNCERTAIN;
                        contact.state.greeting_sent_at = now();
                    }
                } else {
                    contact.state.greeting_delivery = GREETING_DELIVERY_CONFIRMED;
                    contact.state.greeting_sent_at = 0;
                }
                dispatch
            };
            let save_res = inner.save_state().await;
            if !self.is_live(vgen) {
                return Err(StartChatError::Cancelled);
            }
            // Check submission cancellation BEFORE inspecting `save_res`: if Escape/Back fired
            // during a failing Phase 3 save, we must still roll back the in-memory non-provisional
            // `UNCERTAIN` mutation so background greeting recovery can never transmit it.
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
            if let Err(e) = save_res {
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
                return Err(StartChatError::Other(describe(&e)));
            }
            let Some(contact) = inner
                .contacts
                .iter()
                .find(|c| c.peer == peer && c.state.conversation_gen == created_conv_gen)
            else {
                self.startup.end_new_chat_submit(submission_id);
                return Err(StartChatError::Cancelled);
            };
            if contact.state.request {
                self.startup.end_new_chat_submit(submission_id);
                return Err(StartChatError::Cancelled);
            }
            // If another crossed inbound initial arrived during `save_state()`, stage and flush
            // its write-token grant before completing or dispatching.
            let extra_unregistered = contact
                .session
                .inbound_token_hashes()
                .any(|h| !staged_tokens.contains(&h))
                || !contact.session.pending_register_grants().is_empty();
            if extra_unregistered {
                drop(guard);
                continue;
            }
            let final_dispatch = dispatch_local_greeting
                && can_dispatch_start_greeting(contact, created_session_id.as_ref());
            if final_dispatch {
                self.startup.set_in_flight_start_chat(submission_id, true);
            }
            self.refresh_contacts(inner);
            break final_dispatch;
        };

        if !should_dispatch_greeting {
            // A crossed-start inbound session won the deterministic `handshake_id` tie-break (or
            // the peer already replied): its grant is registered and the chat is live without
            // needing to transmit our superseded outbound greeting.
            self.startup.end_new_chat_submit(submission_id);
            drop(peer_guard);
            self.wake();
            return Ok(peer);
        }

        // Phase 4: Transmit `SendInitialV3` outside `self.inner` (with one-shot auth epoch retry).
        let mut send_auth_epoch = self.startup.origin_auth_epoch();
        let mut send_sign_out_gen = self.startup.sign_out_gen();
        let mut retried_send_after_auth = false;
        let send_res = loop {
            if !self.is_live(vgen) || self.is_submission_cancelled(submission_id) {
                return Err(StartChatError::Cancelled);
            }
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
                if self.is_submission_cancelled(submission_id) {
                    return Err(StartChatError::Cancelled);
                }
                // Revalidate contact generation and dispatch eligibility before retrying after sign-in.
                enum RetryCheck {
                    Retry,
                    SupersededLive,
                    Cancelled,
                }
                let check = {
                    let guard = self.lock_inner().await;
                    if !self.is_live(vgen) || self.is_submission_cancelled(submission_id) {
                        RetryCheck::Cancelled
                    } else if let Some(contact) = guard.as_ref().and_then(|inner| {
                        inner.contacts.iter().find(|c| {
                            c.peer == peer && c.state.conversation_gen == created_conv_gen
                        })
                    }) {
                        if can_dispatch_start_greeting(contact, created_session_id.as_ref()) {
                            RetryCheck::Retry
                        } else if !contact.state.request {
                            RetryCheck::SupersededLive
                        } else {
                            RetryCheck::Cancelled
                        }
                    } else {
                        RetryCheck::Cancelled
                    }
                };
                match check {
                    RetryCheck::Retry => {
                        retried_send_after_auth = true;
                        send_auth_epoch = self.startup.origin_auth_epoch();
                        send_sign_out_gen = self.startup.sign_out_gen();
                        continue;
                    }
                    RetryCheck::SupersededLive => break res,
                    RetryCheck::Cancelled => return Err(StartChatError::Cancelled),
                }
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
                    self.on_origin_auth_proven_locked(vgen, send_sign_out_gen, inner);
                }
                match send_res {
                    Ok(_) => {
                        if let Some(contact) = inner.contacts.iter_mut().find(|c| {
                            c.peer == peer
                                && matches_start_session(
                                    c,
                                    created_conv_gen,
                                    created_session_id.as_ref(),
                                )
                        }) {
                            contact.mark_greeting_confirmed();
                            let _ = inner.save_state().await;
                        }
                    }
                    Err(e) => {
                        self.check_protocol_error(ProtocolRpcScope::CoreV3, &e);
                        let contact_matches = inner.contacts.iter().any(|c| {
                            c.peer == peer
                                && matches_start_session(
                                    c,
                                    created_conv_gen,
                                    created_session_id.as_ref(),
                                )
                                && !c.session.is_known_by_peer()
                        });
                        if e.kind() == ErrorKind::SignInRequired
                            && signs_in_here
                            && contact_matches
                            && !self.is_submission_cancelled(submission_id)
                            && self.startup.origin_auth_epoch() == send_auth_epoch
                            && let Some(dialog) = self
                                .startup
                                .on_chat_created_greeting_needs_sign_in(submission_id)
                        {
                            self.show_dialog_if_changed(dialog);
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
            state.remove_contact(peer);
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

/// Rollback eligibility predicate: true ONLY when the contact still holds our exact initial
/// outbound session with no crossed inbound messages (`history_len == 1`).
fn is_pure_unconfirmed_start(contact: &Contact, created_session_id: Option<&[u8; 32]>) -> bool {
    contact.session.active_handshake_id() == created_session_id && contact.state.history_len == 1
}

/// Dispatch eligibility predicate: true when the contact is non-provisional, accepted (not a
/// request), and our locally created session is still the active unconfirmed session (allowing
/// `history_len > 1` when a lower-ID crossed inbound initial was archived behind our session).
fn can_dispatch_start_greeting(contact: &Contact, created_session_id: Option<&[u8; 32]>) -> bool {
    !contact.state.request
        && !contact.state.provisional
        && !contact.session.needs_new_session()
        && contact.session.active_handshake_id() == created_session_id
        && !contact.session.is_known_by_peer()
}

/// Delivery confirmation predicate: requires matching conversation incarnation AND matching active
/// handshake identity (following `engine/sync.rs`'s greeting recovery predicate).
fn matches_start_session(
    contact: &Contact,
    created_conv_gen: u64,
    created_session_id: Option<&[u8; 32]>,
) -> bool {
    contact.state.conversation_gen == created_conv_gen
        && !contact.session.needs_new_session()
        && contact.session.active_handshake_id() == created_session_id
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
