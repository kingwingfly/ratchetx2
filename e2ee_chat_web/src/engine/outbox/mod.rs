//! Durable outgoing messages, delivery updates, and session replacement recovery.

mod auth;
mod commit;
mod events;
mod flush;
mod recovery;
mod rekey;
mod requeue;

pub(in crate::engine) use requeue::RequeueOutcome;

use super::{Connect, Engine, Inner, VaultStore};
use crate::content::Kind;
use crate::state::Delivery;
use crate::util::describe;
use crate::vault::{HistoryEntry, Outgoing, OutgoingRecord, PendingUpload, UPLOAD_PHASE_UPLOADING};
#[cfg(target_arch = "wasm32")]
use leptos::prelude::Set;
use pq_identity::AccountId;
use session::{ErrorKind, Session};

/// Conservative byte overhead added when promoting a waiting attachment placeholder (`id = []`,
/// `key = []`, `expires = 0`) to a concrete pointer (`16`-byte relay ID + `32`-byte key +
/// varint `expires` + field tags/length varints).
pub(in crate::engine) const ATTACHMENT_PLACEHOLDER_PROMOTE_OVERHEAD: usize = 65;

/// Conservative upper bound on inline plaintext size (`Kind` bytes + up to 11-byte clock stamp)
/// before sealing on `session` (`§7`).
pub(in crate::engine) fn max_inline_plaintext_for_session(session: &Session<Connect>) -> usize {
    session.max_inline_plaintext_len().unwrap_or(
        session::protocol::limits::MAX_INLINE_MESSAGE_SIZE
            .saturating_sub(session::protocol::limits::MAX_HEADER_SIZE)
            .saturating_sub(112),
    )
}

/// Validate that `kind` (plus up to 11-byte clock stamp and `placeholder_overhead`) fits within
/// `session`'s inline plaintext limit without allocating a temporary serialized buffer or decoding
/// carried initial bytes (`B3-P2-4`, `B3-P3-11`, `DR2-P3-2`).
pub(in crate::engine) fn validate_inline_kind_size(
    session: &Session<Connect>,
    kind: &Kind,
    placeholder_overhead: usize,
) -> Result<(), String> {
    let estimated_stamped_len = kind
        .encoded_len()
        .saturating_add(placeholder_overhead)
        .saturating_add(11);
    if estimated_stamped_len > max_inline_plaintext_for_session(session) {
        return Err(
            "Message is too large to send inline (maximum 64 KiB encrypted envelope).".into(),
        );
    }
    if session.carried_initial_len() > session::protocol::limits::MAX_INITIAL_MESSAGE_SIZE {
        return Err("Carried initial message exceeds 24 KiB limit.".into());
    }
    Ok(())
}

/// Classification of an outbox row's relationship to a candidate [`PendingUpload`]
/// (`B3-P1-1`, `DR2-P1-1`, `DR2-P1-2`, `DR2-P1-3`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(in crate::engine) enum UploadOwnership {
    /// Strict owner (`pending.history_index == outgoing.history_index` and matching metadata):
    /// both readiness checks and destructive cleanup are authorized (when no sibling shares it).
    Owned,
    /// Relocated concrete resend (`pending.history_index != outgoing.history_index`, same 128-bit
    /// `relay_id` and `conversation_gen`, `UPLOAD_PHASE_UPLOADING`, no surviving sibling outbox
    /// row owns it): readiness association is allowed so a fresh-index requeue resend waits for
    /// upload chunks and delivers cleanly; destructive cleanup additionally requires checking that
    /// `HistoryEntry[pending.history_index]` is not a live delivered attachment for `relay_id`.
    RelocatedResend,
    /// Belongs to a different upload/message; MUST NOT be used for readiness or destroyed.
    Unowned,
}

impl UploadOwnership {
    /// Whether this row may associate with `pending` for read-only upload readiness checks.
    pub(in crate::engine) fn is_associated(self) -> bool {
        matches!(self, Self::Owned | Self::RelocatedResend)
    }
}

/// Result of centralized destructive upload/relay cleanup authorization (`DR2-P1-1`, `DR2-P1-3`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(in crate::engine) struct AuthorizedUploadCleanup {
    /// Authorized `attempt_id` that may be deleted/aborted for this outbox row.
    pub(in crate::engine) attempt_id: Option<[u8; 16]>,
    /// Whether relay-level cleanup (both `PendingAttachmentDelete` and `abort_relay_id` / preview
    /// cache eviction for `relay_id`) is authorized for this outbox row.
    pub(in crate::engine) allow_relay_cleanup: bool,
}

/// Classify `pending` relative to `outgoing` at `(conv_gen, attempt_id, relay_id)`.
pub(in crate::engine) fn classify_pending_upload_for_outbox(
    pending: &PendingUpload,
    conv_gen: u64,
    outgoing: &Outgoing,
    attempt_id: &[u8; 16],
    relay_id: Option<[u8; 16]>,
    sibling_owns_attempt_or_relay: bool,
) -> UploadOwnership {
    if outgoing.non_attachment
        || outgoing.awaits_upload != pending.is_waiting()
        || pending.attempt_id.as_slice() != attempt_id.as_slice()
        || pending.conversation_gen != conv_gen
        || (!outgoing.awaits_upload
            && pending.relay_id.len() == 16
            && relay_id.is_none_or(|rid| pending.relay_id.as_slice() != rid.as_slice()))
        || !relay_id.is_none_or(|rid| {
            pending.relay_id.is_empty() || pending.relay_id.as_slice() == rid.as_slice()
        })
    {
        return UploadOwnership::Unowned;
    }
    if pending.history_index == outgoing.history_index {
        return UploadOwnership::Owned;
    }
    if !outgoing.awaits_upload
        && !sibling_owns_attempt_or_relay
        && pending.phase == UPLOAD_PHASE_UPLOADING
        && let Some(rid) = relay_id
        && pending.relay_id.as_slice() == rid.as_slice()
    {
        return UploadOwnership::RelocatedResend;
    }
    UploadOwnership::Unowned
}

impl<V: VaultStore> Inner<V> {
    /// Whether `HistoryEntry(peer, history_index)` is a live non-gone delivered outgoing
    /// attachment with `AttachmentPointer.id == relay_id`.
    pub(super) async fn history_row_owns_live_attachment(
        &self,
        peer: &AccountId,
        history_index: u64,
        relay_id: &[u8; 16],
    ) -> Result<bool, String> {
        match self.vault.entry(peer, history_index).await {
            Ok(Some(entry)) => {
                let guard = crate::vault::ZeroizingHistoryEntry::new(entry);
                Ok(guard.as_ref().is_some_and(|e| {
                    e.outgoing
                        && !e.gone
                        && matches!(
                            e.delivery(),
                            Delivery::Sent | Delivery::Read | Delivery::Downloaded
                        )
                        && matches!(
                            e.content.as_ref().and_then(|c| c.kind.as_ref()),
                            Some(Kind::Attachment(ptr)) if ptr.id.as_slice() == relay_id.as_slice()
                        )
                }))
            }
            Ok(None) | Err(crate::vault::Error::Corrupt(_)) => Ok(false),
            Err(e) => Err(describe(&e)),
        }
    }

    /// Centralized destructive upload/relay cleanup authorization used across flush, refusal,
    /// recovery, rekey, and requeue (`DR2-P1-1`, `DR2-P1-2`, `DR2-P1-3`):
    /// - Never authorizes deleting/aborting an `attempt_id` or `relay_id` owned by any surviving
    ///   outbox sibling or by an unauthorized tracked checkpoint / live delivered history row.
    /// - On `Err(())` (corrupt `PendingUpload`), requires an authenticated tracked checkpoint to
    ///   corroborate ownership before authorizing destructive deletion/abort.
    #[allow(clippy::too_many_arguments)]
    pub(in crate::engine) async fn authorize_outbox_upload_cleanup(
        &self,
        peer: &AccountId,
        conv_gen: u64,
        outgoing: &Outgoing,
        surviving_outbox: &[Outgoing],
        candidate_aid: Option<[u8; 16]>,
        candidate_rid: Option<[u8; 16]>,
        pending_lookup: Result<Option<&PendingUpload>, ()>,
    ) -> Result<AuthorizedUploadCleanup, String> {
        if outgoing.non_attachment {
            return Ok(AuthorizedUploadCleanup {
                attempt_id: None,
                allow_relay_cleanup: false,
            });
        }
        let sibling_owns_attempt = candidate_aid.is_some_and(|aid| {
            surviving_outbox
                .iter()
                .any(|o| o.upload_attempt_id.as_slice() == aid.as_slice())
        });
        let sibling_owns_relay = candidate_rid.is_some_and(|rid| {
            surviving_outbox
                .iter()
                .any(|o| !o.non_attachment && o.attachment_id.as_slice() == rid.as_slice())
        });
        let checkpoints: Vec<_> = self
            .vault
            .tracked_upload_checkpoints(Some(peer))
            .into_iter()
            .filter(|cp| cp.conversation_gen == conv_gen)
            .collect();
        let cp_for_aid = candidate_aid.and_then(|aid| {
            checkpoints
                .iter()
                .find(|cp| cp.attempt_id.as_slice() == aid.as_slice())
        });

        let authorized_aid = if let Some(aid) = candidate_aid
            && !sibling_owns_attempt
        {
            match pending_lookup {
                Ok(Some(pending)) => {
                    match classify_pending_upload_for_outbox(
                        pending,
                        conv_gen,
                        outgoing,
                        &aid,
                        candidate_rid,
                        sibling_owns_attempt || sibling_owns_relay,
                    ) {
                        UploadOwnership::Owned => Some(aid),
                        UploadOwnership::RelocatedResend => {
                            let Some(rid) = candidate_rid else {
                                return Ok(AuthorizedUploadCleanup {
                                    attempt_id: None,
                                    allow_relay_cleanup: false,
                                });
                            };
                            if self
                                .history_row_owns_live_attachment(peer, pending.history_index, &rid)
                                .await?
                            {
                                None
                            } else {
                                Some(aid)
                            }
                        }
                        UploadOwnership::Unowned => None,
                    }
                }
                Err(()) => {
                    // Corrupt `PendingUpload` record: require an authenticated tracked checkpoint
                    // to corroborate ownership before authorizing deletion or worker abort.
                    if let Some(cp) = cp_for_aid {
                        if cp.is_waiting() != outgoing.awaits_upload {
                            None
                        } else if cp.history_index == outgoing.history_index
                            && (outgoing.awaits_upload
                                || candidate_rid
                                    .is_some_and(|rid| cp.relay_id.as_slice() == rid.as_slice()))
                        {
                            Some(aid)
                        } else if !outgoing.awaits_upload
                            && !sibling_owns_relay
                            && let Some(rid) = candidate_rid
                            && cp.relay_id.as_slice() == rid.as_slice()
                            && !self
                                .history_row_owns_live_attachment(peer, cp.history_index, &rid)
                                .await?
                        {
                            Some(aid)
                        } else {
                            None
                        }
                    } else {
                        None
                    }
                }
                Ok(None) => {
                    if let Some(cp) = cp_for_aid {
                        if cp.is_waiting() != outgoing.awaits_upload {
                            None
                        } else if cp.history_index == outgoing.history_index
                            && (outgoing.awaits_upload
                                || candidate_rid
                                    .is_some_and(|rid| cp.relay_id.as_slice() == rid.as_slice()))
                        {
                            Some(aid)
                        } else {
                            None
                        }
                    } else {
                        Some(aid)
                    }
                }
            }
        } else {
            None
        };

        let allow_relay_cleanup = if let Some(rid) = candidate_rid {
            if sibling_owns_relay {
                false
            } else if let Ok(Some(pending)) = pending_lookup
                && authorized_aid.is_none()
                && pending.relay_id.as_slice() == rid.as_slice()
            {
                false
            } else {
                let conflicting_checkpoint = checkpoints.iter().any(|cp| {
                    cp.relay_id.as_slice() == rid.as_slice()
                        && authorized_aid
                            .is_none_or(|aid| cp.attempt_id.as_slice() != aid.as_slice())
                });
                !conflicting_checkpoint
            }
        } else {
            false
        };

        Ok(AuthorizedUploadCleanup {
            attempt_id: authorized_aid,
            allow_relay_cleanup,
        })
    }
}

/// Whether `history_ptr` and `verified_ptr` refer to the exact same attachment message and differ
/// solely in `history_ptr.key` (`R60-P2-6`): requires a valid 32-byte `verified_ptr.key`, exact
/// equality of all non-key metadata (`id`, `name`, `size`, `mime`, `expires`), AND (when a 32-byte
/// `expected_digest` is present) that substituting `verified_ptr.key` into `history_ptr`
/// reproduces `expected_digest`.
pub(in crate::engine) fn attachment_pointer_only_key_damaged(
    history_ptr: &crate::content::AttachmentPointer,
    verified_ptr: &crate::content::AttachmentPointer,
    expected_digest: &[u8],
) -> bool {
    if verified_ptr.key.len() != session::attachment::KEY_LENGTH
        || history_ptr.id != verified_ptr.id
        || history_ptr.name != verified_ptr.name
        || history_ptr.size != verified_ptr.size
        || history_ptr.mime != verified_ptr.mime
        || history_ptr.expires != verified_ptr.expires
        || history_ptr.voice_note != verified_ptr.voice_note
        || history_ptr.duration_ms != verified_ptr.duration_ms
        || history_ptr.waveform != verified_ptr.waveform
    {
        return false;
    }
    if expected_digest.len() == 32 {
        // R62-P3-3: Metadata equality was already verified above, so hash a `ZeroizingKind`
        // constructed directly from `verified_ptr` without ever cloning `history_ptr.key`.
        let kind = crate::vault::ZeroizingKind::new(Kind::Attachment(verified_ptr.clone()));
        return kind.as_ref().is_some_and(|k| {
            crate::vault::content_kind_digest_of(k).as_slice() == expected_digest
        });
    }
    true
}

/// Outcome of committing one completed outbox item under `self.inner`.
pub(in crate::engine) enum CommitOutcome {
    Committed,
    Aborted,
}

/// Outcome of establishing a replacement session via lock-free `ClaimBundleV3` +
/// `RegisterWriteTokenV3` + `SendInitialV3`.
pub(in crate::engine) enum RekeyOutcome {
    /// Active session is now ready (either newly created or an inbound session arrived).
    Ready,
    /// Paused pending explicit user security decision (alert/approval already persisted).
    Paused,
    /// Permanently failed (`NotFound` / `InvalidKeys`): waiting outbox items marked failed.
    Failed,
    /// Contact was deleted or isolated concurrently while rekeying.
    ContactGone,
    /// Server rejected v3 protocol (`Unimplemented`); prompt user to refresh.
    UpdateRequired(String),
    /// `pagehide` / vault teardown fired while rekeying.
    Aborted,
}

/// Result of sealing one unsealed outbox item on an already-active session under `self.inner`.
pub(in crate::engine) enum LocalSealOutcome {
    /// No unsealed outbox item remained at the head.
    Ready,
    /// Freshly encrypted & persisted sealed record, returned directly so `flush` avoids a
    /// redundant IndexedDB reload (`B3-P3-10`).
    Sealed {
        index: u64,
        clock: u64,
        record: Box<OutgoingRecord>,
    },
    /// Undispatched head permanently exceeded inline envelope limits (`B3-P2-4`); caller settles
    /// the head locally and advances the FIFO instead of wedging the peer indefinitely.
    PermanentFailed { index: u64, reason: String },
    CorruptDropped {
        index: u64,
        history: Vec<(u64, HistoryEntry)>,
        attachment_id: Vec<u8>,
        unconfirmed_digest_reject: bool,
        dropped_attempt_id: Option<[u8; 16]>,
    },
}

/// Result of [`Inner::recover_corrupt_outbox`].
pub(in crate::engine) enum CorruptOutboxRecovery {
    /// Rebuilt unsealed content bytes (zeroized on drop, preallocated for stamping) from
    /// `history`/`file` and reset the outbox item to unsealed.
    Rebuilt(zeroize::Zeroizing<Vec<u8>>),
    /// Original history content was missing/corrupt or record was already dispatched on the wire:
    /// dropped the outbox item without duplicating (`was_dispatched == true` leaves `Pending` +
    /// `Awaiting` and preserves attachments; `was_dispatched == false` marks `Failed`).
    Dropped {
        history: Vec<(u64, HistoryEntry)>,
        was_dispatched: bool,
        unconfirmed_digest_reject: bool,
        dropped_attempt_id: Option<[u8; 16]>,
    },
}

pub(in crate::engine) struct FailWaitingOutcome {
    pub(in crate::engine) reason: String,
    pub(in crate::engine) released_indices: Vec<u64>,
    pub(in crate::engine) aborted_attempts: Vec<[u8; 16]>,
    pub(in crate::engine) cleared_relay_ids: Vec<[u8; 16]>,
    pub(in crate::engine) staged_deletes: bool,
}

impl<V: VaultStore> Engine<V> {
    /// Push the messages waiting for `peer`, in order, each encrypted as its turn comes, then
    /// the events to tell the peer. Returns whether any went.
    ///
    /// Serialized per peer via `peer_flush_locks` while releasing `Engine::inner` across every
    /// network RPC (`ClaimBundleV3`, `RegisterWriteTokenV3`, `SendInitialV3`, `PushV3`,
    /// `push_events`) so UI operations and independent peers' flushes never stall behind slow RTTs.
    pub(in crate::engine) async fn flush(&self, peer: &AccountId) -> Result<bool, String> {
        self.flush_with_mode(peer, false).await
    }

    /// Background variant of [`Self::flush`] used by periodic `sync()` and WebSocket notification
    /// handlers so `SignInRequired` respects `declined_sign_in` and never hijacks an unrelated
    /// active `start_chat` (`R24-P2-4`).
    pub(in crate::engine) async fn flush_background(
        &self,
        peer: &AccountId,
    ) -> Result<bool, String> {
        self.flush_with_mode(peer, true).await
    }

    pub(in crate::engine) async fn flush_with_mode(
        &self,
        peer: &AccountId,
        background: bool,
    ) -> Result<bool, String> {
        Box::pin(self.flush_with_mode_inner(peer, background)).await
    }

    /// Push `peer`'s outbox only through `target_index`, stopping once `target_index` leaves
    /// `outbox` so an attachment upload can start chunk transfers immediately without waiting
    /// behind slower trailing messages (scheduling a background pass for any trailing work).
    ///
    /// If another unrestricted flusher (e.g. `Engine::send` on `wasm32`) already holds
    /// `peer_flush_lock` and durably settles `target_index` before stalling on a trailing message,
    /// the one-shot waiter registered under `self.inner` wakes immediately without blocking on
    /// `peer_flush_lock` (`R7-4`).
    pub(in crate::engine) async fn flush_through_index(
        &self,
        peer: &AccountId,
        target_index: u64,
        background: bool,
    ) -> Result<bool, String> {
        let vgen = self.vault_gen();
        if !self.is_live(vgen) {
            return Ok(false);
        }
        if (background && self.queue.waits_for_sign_in(peer))
            || self.queue.is_approval_backed_off(peer)
        {
            return Ok(false);
        }
        // R8-9: Register the settlement waiter under `Engine::inner` BEFORE any `take_initial_messages`
        // preflight so if another flusher establishes the session and sends `target_index` while
        // we are listing inbox initials OR waiting for `peer_flush_lock`, we wake immediately.
        let (waits, mut settled_rx) = {
            let guard = self.lock_inner().await;
            if !self.is_live(vgen) {
                return Ok(false);
            }
            let Some(inner) = guard.as_ref() else {
                return Ok(false);
            };
            let Some(contact) = inner.contacts.iter().find(|c| c.peer == *peer) else {
                return Ok(false);
            };
            if contact.state.request
                || contact.state.provisional
                || !contact
                    .state
                    .outbox
                    .iter()
                    .any(|o| o.history_index == target_index)
            {
                return Ok(false);
            }
            let rx = self.queue.wait_outbox_index_settled(*peer, target_index);
            (contact.session.needs_new_session(), rx)
        };
        let mut pending_rx = if waits {
            // R9-1: Only cancel `take_initial_messages` at clean pre-commit suspension points
            // (`inbox_lock.lock()` and `list_initial_messages`) rather than wrapping the entire
            // future in `select(...)`, so settlement never drops an in-progress IndexedDB commit,
            // skips `pending_attachment_deletes` persistence, or skips upgrade/deferred replays.
            let mut settled_during_inbox = false;
            let _ = self
                .take_initial_messages_until_settled(&mut settled_rx, &mut settled_during_inbox)
                .await;
            if settled_during_inbox {
                None
            } else {
                Some(settled_rx)
            }
        } else {
            Some(settled_rx)
        };
        if !self.is_live(vgen) {
            return Ok(false);
        }
        let peer_lock = self.queue.peer_flush_lock(peer);
        let peer_guard = loop {
            let settled_rx = match pending_rx.take() {
                Some(rx) => rx,
                None => {
                    let guard = self.lock_inner().await;
                    if !self.is_live(vgen) {
                        return Ok(false);
                    }
                    let still_in_outbox = guard.as_ref().is_some_and(|inner| {
                        inner.contacts.iter().any(|c| {
                            c.peer == *peer
                                && !c.state.request
                                && !c.state.provisional
                                && c.state
                                    .outbox
                                    .iter()
                                    .any(|o| o.history_index == target_index)
                        })
                    });
                    if !still_in_outbox {
                        return Ok(false);
                    }
                    self.queue.wait_outbox_index_settled(*peer, target_index)
                }
            };
            let lock_fut = peer_lock.lock();
            futures_util::pin_mut!(lock_fut);
            futures_util::pin_mut!(settled_rx);
            match futures_util::future::select(lock_fut, settled_rx).await {
                futures_util::future::Either::Left((guard, _)) => break guard,
                futures_util::future::Either::Right((_, _)) => {
                    if !self.is_live(vgen) {
                        return Ok(false);
                    }
                }
            }
        };
        if !self.is_live(vgen) {
            return Ok(false);
        }
        Box::pin(self.flush_with_mode_locked(
            vgen,
            peer,
            background,
            Some(target_index),
            peer_guard,
        ))
        .await
    }

    /// Schedule a single-flight detached background flush for `peer` on `wasm32`, so one peer's
    /// stalled `PushV2` never blocks periodic sync, WebSocket notification delivery for other
    /// chats, or opening a downloaded attachment.
    #[cfg(target_arch = "wasm32")]
    pub(in crate::engine) fn schedule_peer_flush(&self, vgen: u64, peer: AccountId) {
        if !self.is_live(vgen) || !self.queue.try_begin_bg_flush(peer) {
            return;
        }
        let Some(engine) = self.handle.upgrade() else {
            self.queue.end_bg_flush(&peer);
            return;
        };
        leptos::task::spawn_local(async move {
            let _guard = scopeguard::guard((), |()| {
                if engine.is_live(vgen) {
                    engine.queue.end_bg_flush(&peer);
                }
            });
            let mut retried_after_error = false;
            loop {
                if !engine.is_live(vgen) {
                    return;
                }
                match engine.flush_background(&peer).await {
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
                        if !retried_after_error && engine.queue.take_bg_flush_dirty(&peer) {
                            retried_after_error = true;
                            continue;
                        }
                        engine.ui.link.set(crate::state::Link::Offline(e));
                        return;
                    }
                }
                if !engine.is_live(vgen) || !engine.queue.take_bg_flush_dirty(&peer) {
                    return;
                }
            }
        });
    }

    /// Schedule a single-flight detached interactive flush for `peer` on `wasm32`, coalescing
    /// bursty sends into at most one active task and one pending follow-up pass per peer while
    /// preserving interactive sign-in semantics separately from [`Self::schedule_peer_flush`].
    #[cfg(target_arch = "wasm32")]
    pub(in crate::engine) fn schedule_interactive_peer_flush(&self, vgen: u64, peer: AccountId) {
        self.schedule_interactive_peer_flush_with_delay(vgen, peer, 0, true);
    }

    #[cfg(target_arch = "wasm32")]
    fn schedule_interactive_peer_flush_with_delay(
        &self,
        vgen: u64,
        peer: AccountId,
        initial_delay_ms: i32,
        allow_followup_on_error: bool,
    ) {
        if !self.is_live(vgen) || !self.queue.try_begin_interactive_flush(peer) {
            return;
        }
        let Some(engine) = self.handle.upgrade() else {
            self.queue.end_interactive_flush(&peer);
            return;
        };
        leptos::task::spawn_local(async move {
            let released_explicitly = std::rc::Rc::new(std::cell::Cell::new(false));
            let _guard = {
                let engine = engine.clone();
                let released_explicitly = std::rc::Rc::clone(&released_explicitly);
                scopeguard::guard((), move |()| {
                    if !released_explicitly.get() && engine.is_live(vgen) {
                        engine.queue.end_interactive_flush(&peer);
                    }
                })
            };
            if initial_delay_ms > 0 {
                crate::util::sleep(initial_delay_ms).await;
                if !engine.is_live(vgen) {
                    return;
                }
            }
            let mut retried_after_error = false;
            loop {
                if !engine.is_live(vgen) {
                    return;
                }
                match engine.flush(&peer).await {
                    Ok(_) => {
                        retried_after_error = false;
                        if engine.is_live(vgen) {
                            engine.wake();
                        }
                    }
                    Err(e) => {
                        if !engine.is_live(vgen) {
                            return;
                        }
                        if !retried_after_error && engine.queue.take_interactive_flush_dirty(&peer)
                        {
                            retried_after_error = true;
                            continue;
                        }
                        engine.ui.link.set(crate::state::Link::Offline(e));
                        engine.wake();
                        released_explicitly.set(true);
                        let has_fresh_dirty = engine.queue.finish_interactive_flush(&peer);
                        if has_fresh_dirty && allow_followup_on_error && engine.is_live(vgen) {
                            engine.schedule_interactive_peer_flush_with_delay(
                                vgen, peer, 1_000, false,
                            );
                        }
                        return;
                    }
                }
                if !engine.is_live(vgen) || !engine.queue.take_interactive_flush_dirty(&peer) {
                    return;
                }
            }
        });
    }
}

/// Whether a `claim_peer_bundle_v3` error proves the relay's sign-in gate passed.
pub(in crate::engine) fn is_post_auth_claim_error(e: &session::Error) -> bool {
    matches!(
        e.kind(),
        ErrorKind::CertRevoked
            | ErrorKind::CertEquivocation
            | ErrorKind::DowngradeDetected
            | ErrorKind::PeerManifestExpired
            | ErrorKind::PeerCertExpired
            | ErrorKind::CertExpired
            | ErrorKind::ClockSkew
    ) || (e.is_server_refusal() && e.kind() != ErrorKind::SignInRequired)
}

/// Whether the chat with `peer` has no session to send on.
pub(in crate::engine) fn needs_new_session<V>(inner: &Inner<V>, peer: &AccountId) -> bool {
    inner
        .contacts
        .iter()
        .any(|contact| contact.peer == *peer && contact.session.needs_new_session())
}
