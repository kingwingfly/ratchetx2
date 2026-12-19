use crate::engine::{Engine, Inner, VaultStore};
use crate::util::monotonic_now_ms;
#[cfg(target_arch = "wasm32")]
use leptos::task::spawn_local;
use pq_identity::AccountId;
use std::collections::{HashMap, HashSet};
use std::rc::Rc;

impl<V: VaultStore> Engine<V> {
    /// Promote all `WaitingSignIn` uploads and resume all `paused_for_sign_in` / `deferred_retry`
    /// (`#12`) uploads that still hold local file handles once sign-in or server `Retry-After`
    /// allows progress.
    ///
    /// Returns `true` if any upload made synchronous progress (returns `false` on `wasm32` when
    /// only spawning background transfer tasks so sync polling backoff is preserved).
    pub(in crate::engine) async fn start_waiting_uploads(self: &Rc<Self>) -> bool {
        let vgen = self.vault_gen();
        if !self.is_live(vgen) || !self.uploads.try_begin_start_waiting() {
            return false;
        }
        let _guard = scopeguard::guard((), |()| {
            self.uploads.end_start_waiting();
        });
        if monotonic_now_ms() < self.uploads.start_waiting_retry_after_until_ms() {
            // Preserve `start_waiting_needed` while a server `Retry-After` floor is still active.
            return false;
        }
        self.uploads.clear_start_waiting_needed();
        self.uploads.set_waiting_uploads_wait_sign_in(false);

        let candidates = {
            let guard = self.lock_inner().await;
            if !self.is_live(vgen) {
                return false;
            }
            let Some(inner) = guard.as_ref() else {
                return false;
            };
            // P3-13: Build O(1) lookup maps once instead of scanning quadratically.
            let live_gens: HashMap<AccountId, u64> = inner
                .contacts
                .iter()
                .map(|c| (c.peer, c.state.conversation_gen))
                .collect();
            let mut skipped_active = false;
            match inner.vault.uploads(None).await {
                _ if !self.is_live(vgen) => return false,
                Ok(uploads) => {
                    let mut list = Vec::new();
                    let mut seen_ids: HashSet<[u8; 16]> = HashSet::with_capacity(uploads.len());
                    for (peer, pending) in uploads {
                        let Some(attempt_id) = pending.attempt_id_array() else {
                            continue;
                        };
                        seen_ids.insert(attempt_id);
                        // P2-1 / `#16`: Never re-select attempts with pending termination, active
                        // user cancellation, or quarantined ownership conflict.
                        if self.uploads.has_pending_termination(&attempt_id)
                            || self.uploads.is_cancelling(&attempt_id)
                            || self.uploads.is_quarantined(&attempt_id)
                        {
                            continue;
                        }
                        if live_gens.get(&peer).copied() != Some(pending.conversation_gen) {
                            continue;
                        }
                        if !self.uploads.has_upload_file(&attempt_id) {
                            continue;
                        }
                        if pending.is_waiting()
                            || self.uploads.is_paused_for_sign_in(&attempt_id)
                            || self.uploads.is_deferred_retry(&attempt_id)
                        {
                            if self.uploads.is_active(&attempt_id) {
                                skipped_active = true;
                                continue;
                            }
                            list.push((peer, attempt_id, pending.is_waiting()));
                        }
                    }
                    // Also check any attempt explicitly marked `paused_for_sign_in` or
                    // `deferred_retry` (`#12`) not already present in the bulk `uploads(None)` list.
                    let mut extra_entries = self.uploads.paused_for_sign_in_entries();
                    extra_entries.extend(self.uploads.deferred_retry_entries());
                    for (aid, peer) in extra_entries {
                        if !seen_ids.insert(aid) {
                            continue;
                        }
                        if self.uploads.has_pending_termination(&aid)
                            || self.uploads.is_cancelling(&aid)
                            || self.uploads.is_quarantined(&aid)
                        {
                            continue;
                        }
                        match inner.vault.upload(&peer, &aid).await {
                            _ if !self.is_live(vgen) => return false,
                            Ok(Some(pending)) => {
                                if live_gens.get(&peer).copied() == Some(pending.conversation_gen)
                                    && self.uploads.has_upload_file(&aid)
                                {
                                    if self.uploads.is_active(&aid) {
                                        skipped_active = true;
                                        continue;
                                    }
                                    list.push((peer, aid, pending.is_waiting()));
                                }
                            }
                            Ok(None) | Err(crate::vault::Error::Corrupt(_)) => {
                                self.uploads.clear_paused_for_sign_in(&aid);
                                self.uploads.clear_deferred_retry(&aid);
                            }
                            Err(_) => {
                                self.uploads.mark_start_waiting_needed();
                                self.uploads.record_start_waiting_transient_failure(None);
                                return false;
                            }
                        }
                    }
                    if skipped_active {
                        self.uploads.mark_start_waiting_needed();
                    }
                    Ok(list)
                }
                Err(_) => {
                    self.uploads.mark_start_waiting_needed();
                    self.uploads.record_start_waiting_transient_failure(None);
                    Err(())
                }
            }
        };
        let Ok(candidates) = candidates else {
            return false;
        };
        if candidates.is_empty() {
            return false;
        }

        #[cfg(target_arch = "wasm32")]
        {
            for (peer, attempt_id, is_waiting) in candidates {
                let engine = Rc::clone(self);
                spawn_local(async move {
                    if !engine.is_live(vgen)
                        || engine.uploads.waiting_uploads_wait_sign_in()
                        || engine.uploads.has_pending_termination(&attempt_id)
                        || engine.uploads.is_cancelling(&attempt_id)
                        || engine.uploads.is_quarantined(&attempt_id)
                    {
                        return;
                    }
                    if monotonic_now_ms() < engine.uploads.start_waiting_retry_after_until_ms() {
                        engine.uploads.mark_start_waiting_needed();
                        return;
                    }
                    if is_waiting {
                        let _ = engine
                            .promote_and_run_waiting(vgen, peer, attempt_id, true)
                            .await;
                    } else {
                        // `#28`: Pass known peer for O(log N) checkpoint lookup.
                        let _ = engine
                            .resume_upload_attempt_for_peer(Some(peer), attempt_id, None, true)
                            .await;
                    }
                });
            }
            false
        }
        #[cfg(not(target_arch = "wasm32"))]
        {
            let mut progressed = false;
            for (peer, attempt_id, is_waiting) in candidates {
                if !self.is_live(vgen) || self.uploads.waiting_uploads_wait_sign_in() {
                    break;
                }
                if self.uploads.has_pending_termination(&attempt_id)
                    || self.uploads.is_cancelling(&attempt_id)
                    || self.uploads.is_quarantined(&attempt_id)
                {
                    continue;
                }
                if monotonic_now_ms() < self.uploads.start_waiting_retry_after_until_ms() {
                    self.uploads.mark_start_waiting_needed();
                    break;
                }
                let ok = if is_waiting {
                    self.promote_and_run_waiting(vgen, peer, attempt_id, true)
                        .await
                        .is_ok()
                } else {
                    self.resume_upload_attempt_for_peer(Some(peer), attempt_id, None, true)
                        .await
                        .is_ok()
                };
                progressed |= ok;
            }
            progressed
        }
    }

    /// Reconcile `waiting_uploads_wait_sign_in` and `start_waiting_needed` after retiring or
    /// deleting an upload/peer: keep `waiting_uploads_wait_sign_in` set ONLY while at least one
    /// sign-in-paused upload or live-contact non-quarantined `WaitingSignIn` upload with a local
    /// file handle still exists, and keep `start_waiting_needed` while deferred retries exist (`#12`).
    pub(in crate::engine) fn reconcile_waiting_sign_in_latch(
        &self,
        inner: &Inner<impl VaultStore>,
    ) {
        let has_waiting_with_file = inner
            .vault
            .tracked_upload_checkpoints(None)
            .into_iter()
            .any(|cp| {
                cp.is_waiting()
                    && <[u8; 16]>::try_from(cp.attempt_id.as_slice())
                        .ok()
                        .is_some_and(|aid| {
                            self.uploads.has_upload_file(&aid) && !self.uploads.is_quarantined(&aid)
                        })
                    && inner.contacts.iter().any(|c| {
                        c.peer.as_bytes().as_slice() == cp.peer.as_slice()
                            && c.state.conversation_gen == cp.conversation_gen
                    })
            });
        if !self.uploads.has_any_paused_for_sign_in() && !has_waiting_with_file {
            self.uploads.set_waiting_uploads_wait_sign_in(false);
            if !self.uploads.has_any_deferred_retry() {
                self.uploads.clear_start_waiting_needed();
            }
        }
    }
}
