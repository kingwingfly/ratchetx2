//! Outbox sign-in hold markers and origin authentication epoch reconciliation.

use crate::engine::{Engine, Inner, VaultStore};
use leptos::prelude::*;
use pq_identity::AccountId;

impl<V: VaultStore> Engine<V> {
    /// Record the peer's non-`awaits_upload` outbox head in `ui.held` when signing in is
    /// required (`R25-P1-1`, `R26-P3-1`), so the UI displays `"waiting for server sign-in"` and
    /// `"Cancel it"` consistently across flush, rekey, greeting retry, and PQ upgrade paths.
    pub(in crate::engine) fn hold_outbox_head_for_sign_in(
        &self,
        inner: &Inner<V>,
        peer: &AccountId,
    ) {
        if let Some(head_idx) = inner
            .contacts
            .iter()
            .find(|c| c.peer == *peer)
            .and_then(|c| c.state.outbox.first())
            .filter(|o| !o.awaits_upload)
            .map(|o| o.history_index)
        {
            self.hold(peer, head_idx);
        }
    }

    /// Release all `ui.held` rows whose outbox entry is not an unstarted `awaits_upload`
    /// placeholder (`R27-P2-1`), returning whether any held row was removed so proven sign-in
    /// clears `"waiting for server sign-in"` even when a peer remains queued on approval backoff,
    /// rekey, or a transient error.
    pub(in crate::engine) fn release_non_waiting_held(&self, inner: &Inner<V>) -> bool {
        if self.shutting_down.get() || crate::glue::lock_released() {
            return false;
        }
        let mut released = false;
        self.ui.held.update(|held| {
            let before = held.len();
            held.retain(|(p, idx)| {
                inner.contacts.iter().any(|c| {
                    c.peer == *p
                        && c.state
                            .outbox
                            .iter()
                            .any(|o| o.history_index == *idx && o.awaits_upload)
                })
            });
            released = held.len() < before;
        });
        released
    }

    /// Whether any same-origin sign-in wait is currently latched across peer outboxes, prekey
    /// publishing, deletion farewells, or waiting uploads (`R29-P1-1`).
    pub(in crate::engine) fn has_latched_sign_in_wait(&self) -> bool {
        self.queue.has_any_sign_in_wait()
            || self.startup.publish_waits_sign_in()
            || self.startup.farewells_wait_sign_in()
            || self.uploads.waiting_uploads_wait_sign_in()
    }

    fn on_origin_auth_proven_inner(
        &self,
        vgen: u64,
        expected_sign_out_gen: u64,
        wake: bool,
    ) -> Option<bool> {
        if !self.is_live(vgen) {
            return None;
        }
        self.startup
            .bump_origin_auth_epoch_if_current(expected_sign_out_gen)?;
        let cleared_peers = self.queue.clear_all_sign_in_waits();
        let cleared_publish = self.startup.set_publish_waits_sign_in(false);
        let cleared_farewells = self.startup.set_farewells_wait_sign_in(false);
        let cleared_waiting_uploads = self.uploads.set_waiting_uploads_wait_sign_in(false);
        if cleared_waiting_uploads {
            self.uploads.reset_start_waiting_backoff();
            self.uploads.mark_start_waiting_needed();
        }
        self.startup.reset_declined();
        let cleared =
            cleared_peers || cleared_publish || cleared_farewells || cleared_waiting_uploads;
        if wake && cleared {
            self.wake();
        }
        Some(cleared)
    }

    /// Consolidated guarded transition recording that an authenticated same-origin RPC or `/auth`
    /// check passed the relay's sign-in gate while `vgen` is live AND `expected_sign_out_gen` has
    /// not been invalidated by an intervening `sign_out()` (`R26-P2-1`, `R27-P2-2`, `R27-P2-3`,
    /// `R27-P3-1`, `R28-P2-2`): clears all latched origin-wide sign-in wait flags, resets
    /// `declined_sign_in`, resumes suspended notifications, schedules waiting-upload promotion if
    /// any upload waited for sign-in, and wakes `Engine::run` whenever any latched wait cleared.
    ///
    /// Returns `Some(cleared)` if the auth proof was current and applied, or `None` if stale.
    pub(in crate::engine) fn on_origin_auth_proven(
        &self,
        vgen: u64,
        expected_sign_out_gen: u64,
    ) -> Option<bool> {
        self.on_origin_auth_proven_inner(vgen, expected_sign_out_gen, true)
    }

    /// Locked variant of [`Self::on_origin_auth_proven`] that also releases non-`awaits_upload`
    /// `ui.held` rows immediately under the held `Engine::inner` guard (`R27-P2-1`, `R28-P2-2`).
    pub(in crate::engine) fn on_origin_auth_proven_locked(
        &self,
        vgen: u64,
        expected_sign_out_gen: u64,
        inner: &Inner<V>,
    ) -> bool {
        let Some(cleared) = self.on_origin_auth_proven(vgen, expected_sign_out_gen) else {
            return false;
        };
        let released = self.release_non_waiting_held(inner);
        if released && !cleared {
            self.wake();
        }
        true
    }

    /// Async variant of [`Self::on_origin_auth_proven`] for callers that do not currently hold any
    /// lock (acquiring `Engine::inner` only when `ui.held` is non-empty, preserving Lock DAG, and
    /// re-checking `expected_sign_out_gen` after awaiting `lock_inner()`).
    pub(in crate::engine) async fn on_origin_auth_proven_async(
        &self,
        vgen: u64,
        expected_sign_out_gen: u64,
    ) -> bool {
        self.on_origin_auth_proven_async_with_wake(vgen, expected_sign_out_gen, true)
            .await
    }

    /// Like [`Self::on_origin_auth_proven_async`] without calling `self.wake()` (used inside
    /// `Engine::sync` when the current sync round is already about to drain all unblocked work).
    pub(in crate::engine) async fn on_origin_auth_proven_async_no_wake(
        &self,
        vgen: u64,
        expected_sign_out_gen: u64,
    ) -> bool {
        self.on_origin_auth_proven_async_with_wake(vgen, expected_sign_out_gen, false)
            .await
    }

    pub(in crate::engine) async fn on_origin_auth_proven_async_with_wake(
        &self,
        vgen: u64,
        expected_sign_out_gen: u64,
        wake: bool,
    ) -> bool {
        let Some(cleared) = self.on_origin_auth_proven_inner(vgen, expected_sign_out_gen, wake)
        else {
            return false;
        };
        if self.ui.held.with_untracked(|held| !held.is_empty()) {
            let guard = self.lock_inner().await;
            if !self.is_live(vgen) || self.startup.sign_out_gen() != expected_sign_out_gen {
                return false;
            }
            if let Some(inner) = guard.as_ref() {
                let released = self.release_non_waiting_held(inner);
                if wake && released && !cleared {
                    self.wake();
                }
            }
        }
        self.is_live(vgen) && self.startup.sign_out_gen() == expected_sign_out_gen
    }
}
