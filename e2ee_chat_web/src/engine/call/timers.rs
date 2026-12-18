//! Call ring, connect, disconnect, and transport-failure watchdogs plus connected background loops.

use super::*;

impl<V: VaultStore> Engine<V> {
    #[allow(dead_code)] // Used by Engine::start_call (Phase 2b UI entrypoint).
    pub(super) fn make_outgoing_ring_timeout(&self, vgen: u64, seq: u64) -> Timeout {
        let weak = self.handle.clone();
        Timeout::new(CALL_RING_TIMEOUT_MS, move || {
            let Some(engine) = weak.upgrade() else {
                return;
            };
            if !engine.is_live(vgen) || !engine.call.is_active_seq(seq) {
                return;
            }
            spawn_local(async move {
                let still_ringing = {
                    let state = engine.call.inner.borrow();
                    state.active.as_ref().is_some_and(|a| {
                        a.seq == seq && matches!(a.phase, CallPhase::Calling | CallPhase::Ringing)
                    })
                };
                if still_ringing {
                    engine
                        .fail_active_call(
                            vgen,
                            seq,
                            CallEndReason::Timeout,
                            Some("No answer.".to_string()),
                        )
                        .await;
                }
            });
        })
    }

    pub(super) fn make_incoming_ring_timeout(&self, vgen: u64, seq: u64, delay_ms: i32) -> Timeout {
        let weak = self.handle.clone();
        Timeout::new(delay_ms, move || {
            let Some(engine) = weak.upgrade() else {
                return;
            };
            if !engine.is_live(vgen) || !engine.call.is_incoming_seq(seq) {
                return;
            }
            spawn_local(async move {
                let ended_at = now();
                let taken = {
                    let mut state = engine.call.inner.borrow_mut();
                    if state.incoming.as_ref().is_some_and(|i| i.seq == seq) {
                        let taken = state.incoming.take();
                        if let Some(ref inc) = taken {
                            state.record_terminal_call(
                                inc.conversation_gen,
                                inc.peer,
                                inc.call_id,
                                ended_at,
                            );
                        }
                        taken
                    } else {
                        None
                    }
                };
                if let Some(mut incoming) = taken {
                    incoming.ring_timeout = None;
                    bridge::stop_all_ringtones();
                    engine.call.sync_incoming_ui(&engine.ui);
                    // Persist missed call locally before awaiting remote reject push (`P2-14`).
                    engine
                        .record_call_log_bound(
                            vgen,
                            Some(incoming.conversation_gen),
                            incoming.peer,
                            CallLogEntry {
                                video: incoming.offer.video,
                                outgoing: false,
                                outcome: CallLogOutcome::Missed.into(),
                                duration_secs: None,
                            },
                            ended_at,
                        )
                        .await;
                    let _ = engine
                        .send_reject_signal_bound(
                            vgen,
                            Some(incoming.conversation_gen),
                            incoming.peer,
                            incoming.call_id,
                            CallEndReason::Timeout,
                        )
                        .await;
                }
            });
        })
    }

    pub(super) fn make_connect_timeout(&self, vgen: u64, seq: u64) -> Timeout {
        let weak = self.handle.clone();
        Timeout::new(CALL_CONNECT_TIMEOUT_MS, move || {
            let Some(engine) = weak.upgrade() else {
                return;
            };
            if !engine.is_live(vgen) || !engine.call.is_active_seq(seq) {
                return;
            }
            spawn_local(async move {
                engine.handle_connect_timeout(vgen, seq).await;
            });
        })
    }

    pub(in crate::engine) async fn handle_connect_timeout(&self, vgen: u64, seq: u64) {
        if !self.is_live(vgen) {
            return;
        }
        let still_connecting = {
            let state = self.call.inner.borrow();
            state.active.as_ref().is_some_and(|a| {
                a.seq == seq && a.phase == CallPhase::Connecting && a.started_at_ms.is_none()
            })
        };
        if still_connecting {
            self.fail_active_call(
                vgen,
                seq,
                CallEndReason::Failed,
                Some("Call connection timed out.".to_string()),
            )
            .await;
        }
    }

    /// Synchronously transition call state when `ConnectionState::Failed` or
    /// `IceConnectionState::Failed` fires:
    /// - For already-connected calls (`started_at_ms.is_some()`), move to `Reconnecting`, arm the
    ///   15s `disconnect_timeout` if not already armed, and recover via ICE restart under that
    ///   15s grace window instead of aborting after 250ms.
    /// - For pre-connect calls, fail unless the call already reached `Connected`.
    pub(in crate::engine) fn transition_on_transport_failed(
        &self,
        vgen: u64,
        seq: u64,
    ) -> TransportFailAction {
        if !self.is_live(vgen) || !self.call.is_active_seq(seq) {
            return TransportFailAction::Ignore;
        }
        let timer = self.make_disconnect_timeout(vgen, seq);
        let action = {
            let mut state = self.call.inner.borrow_mut();
            let Some(active) = state.active.as_mut().filter(|a| a.seq == seq) else {
                return TransportFailAction::Ignore;
            };
            if active.started_at_ms.is_some() {
                let ui_changed = active.phase != CallPhase::Reconnecting;
                active.phase = CallPhase::Reconnecting;
                if active.disconnect_timeout.is_none() {
                    active.disconnect_timeout = Some(timer);
                }
                TransportFailAction::Recover {
                    role: active.role,
                    ui_changed,
                }
            } else if active.phase == CallPhase::Connected {
                TransportFailAction::Ignore
            } else {
                TransportFailAction::FailPreConnect
            }
        };
        if let TransportFailAction::Recover {
            ui_changed: true, ..
        } = action
        {
            self.release_push_to_talk();
            self.call.sync_active_ui(&self.ui);
        }
        action
    }

    pub(in crate::engine) async fn execute_transport_fail_action(
        &self,
        vgen: u64,
        seq: u64,
        action: TransportFailAction,
        pre_connect_notice: &'static str,
    ) {
        match action {
            TransportFailAction::Ignore => {}
            TransportFailAction::Recover { role, .. } => {
                let delay_ms = if role == CallRole::Initiator {
                    // Brief grace so an in-flight `CallHangup(Normal)` over DC or `mailbox.v3`
                    // wins cleanly over emitting an unnecessary ICE restart offer.
                    CALL_CONNECTED_FAIL_GRACE_MS
                } else {
                    // Give the initiator priority to avoid glare; if the responder switched
                    // networks and is still `Reconnecting`, recover under the 15s grace window.
                    CALL_RESPONDER_FOREGROUND_ICE_RESTART_DELAY_MS
                };
                let cancel = self
                    .call
                    .inner
                    .borrow()
                    .active
                    .as_ref()
                    .filter(|a| a.seq == seq)
                    .map(|a| a.coord.cancel.clone());
                if let Some(cancel) = cancel {
                    if race_cancel(&cancel, sleep(delay_ms)).await.is_none() {
                        return;
                    }
                } else {
                    return;
                }
                if !self.is_live(vgen) || !self.call.is_active_seq(seq) {
                    return;
                }
                let still_reconnecting = {
                    let state = self.call.inner.borrow();
                    state
                        .active
                        .as_ref()
                        .is_some_and(|a| a.seq == seq && a.phase == CallPhase::Reconnecting)
                };
                if still_reconnecting {
                    self.attempt_ice_restart(vgen, seq).await;
                }
            }
            TransportFailAction::FailPreConnect => {
                if !self.is_live(vgen) || !self.call.is_active_seq(seq) {
                    return;
                }
                // Re-check that the call has not already recovered/connected before failing.
                let already_connected = {
                    let state = self.call.inner.borrow();
                    state.active.as_ref().is_some_and(|a| {
                        a.seq == seq
                            && (a.phase == CallPhase::Connected || a.started_at_ms.is_some())
                    })
                };
                if already_connected {
                    return;
                }
                self.fail_active_call(
                    vgen,
                    seq,
                    CallEndReason::Failed,
                    Some(pre_connect_notice.to_string()),
                )
                .await;
            }
        }
    }

    pub(super) fn handle_transport_failed(
        &self,
        vgen: u64,
        seq: u64,
        pre_connect_notice: &'static str,
    ) {
        let action = self.transition_on_transport_failed(vgen, seq);
        if matches!(action, TransportFailAction::Ignore) {
            return;
        }
        let Some(engine) = self.handle.upgrade() else {
            return;
        };
        spawn_local(async move {
            engine
                .execute_transport_fail_action(vgen, seq, action, pre_connect_notice)
                .await;
        });
    }

    pub(super) fn make_disconnect_timeout(&self, vgen: u64, seq: u64) -> Timeout {
        let weak = self.handle.clone();
        Timeout::new(CALL_DISCONNECT_GRACE_MS, move || {
            let Some(engine) = weak.upgrade() else {
                return;
            };
            if !engine.is_live(vgen) || !engine.call.is_active_seq(seq) {
                return;
            }
            spawn_local(async move {
                let still_reconnecting = {
                    let state = engine.call.inner.borrow();
                    state
                        .active
                        .as_ref()
                        .is_some_and(|a| a.seq == seq && a.phase == CallPhase::Reconnecting)
                };
                if still_reconnecting {
                    engine
                        .fail_active_call(
                            vgen,
                            seq,
                            CallEndReason::Failed,
                            Some("Call connection lost.".to_string()),
                        )
                        .await;
                }
            });
        })
    }

    pub(super) fn start_connected_loops(&self, vgen: u64, seq: u64, is_initiator: bool) {
        let Some(cancel) = self
            .call
            .inner
            .borrow()
            .active
            .as_ref()
            .filter(|a| a.seq == seq)
            .map(|a| a.coord.cancel.clone())
        else {
            return;
        };
        // 1-second monotonic elapsed duration clock (`P2.5`), decoupled from WebRTC/worker
        // `getStats()` polling so slow, failing, or stalled telemetry never freezes the timer.
        let clock_weak = self.handle.clone();
        let clock_cancel = cancel.clone();
        spawn_local(async move {
            loop {
                if race_cancel(&clock_cancel, sleep(CALL_STATS_INTERVAL_MS))
                    .await
                    .is_none()
                {
                    return;
                }
                let Some(engine) = clock_weak.upgrade() else {
                    return;
                };
                if !engine.is_live(vgen) || !engine.call.is_active_seq(seq) {
                    return;
                }
                engine.call.refresh_elapsed_secs(seq, &engine.ui);
            }
        });

        // Bounded-timeout, single-flight WebRTC/E2EE stats refresh loop (`P2.5`). Holds only
        // `Weak<Engine<V>>` across awaits so ending a call drops the task immediately (`P3-3`).
        const CALL_STATS_TIMEOUT_MS: i32 = 4_000;
        let stats_weak = self.handle.clone();
        let stats_cancel = cancel.clone();
        spawn_local(async move {
            loop {
                let bridge = {
                    let Some(engine) = stats_weak.upgrade() else {
                        return;
                    };
                    if !engine.is_live(vgen) || !engine.call.is_active_seq(seq) {
                        return;
                    }
                    let state = engine.call.inner.borrow();
                    state
                        .active
                        .as_ref()
                        .filter(|a| a.seq == seq)
                        .and_then(|a| a.bridge.clone())
                };
                if let Some(bridge) = bridge {
                    // Single-flight bounded-timeout stats poll: if `get_stats()` exceeds 4s, mark
                    // telemetry stale immediately AND keep awaiting the same single request until
                    // it settles or the call cancels so stalled JS promises never accumulate (`P2` #6).
                    let stats_fut = Box::pin(bridge.get_stats());
                    let timeout_fut = Box::pin(sleep(CALL_STATS_TIMEOUT_MS));
                    let first_race = race_cancel(
                        &stats_cancel,
                        futures_util::future::select(stats_fut, timeout_fut),
                    )
                    .await;
                    let Some(first_outcome) = first_race else {
                        return;
                    };
                    let settled = match first_outcome {
                        futures_util::future::Either::Left((res, _)) => Some(res.ok()),
                        futures_util::future::Either::Right(((), pending_stats_fut)) => {
                            if let Some(engine) = stats_weak.upgrade()
                                && engine.is_live(vgen)
                                && engine.call.is_active_seq(seq)
                            {
                                engine.call.mark_stats_stale(seq, &engine.ui);
                            }
                            let Some(late_res) =
                                race_cancel(&stats_cancel, pending_stats_fut).await
                            else {
                                return;
                            };
                            Some(late_res.ok())
                        }
                    };
                    if let Some(maybe_stats) = settled
                        && let Some(engine) = stats_weak.upgrade()
                        && engine.is_live(vgen)
                        && engine.call.is_active_seq(seq)
                    {
                        match maybe_stats {
                            Some(stats) => engine.call.apply_stats(seq, stats, &engine.ui),
                            None => engine.call.mark_stats_stale(seq, &engine.ui),
                        }
                    }
                }
                if race_cancel(&stats_cancel, sleep(CALL_STATS_INTERVAL_MS))
                    .await
                    .is_none()
                {
                    return;
                }
            }
        });

        // 5-minute periodic ML-KEM-1024 mid-call rekey loop (driven by initiator).
        if is_initiator {
            let rekey_weak = self.handle.clone();
            let rekey_cancel = cancel;
            spawn_local(async move {
                loop {
                    if race_cancel(&rekey_cancel, sleep(CALL_REKEY_INTERVAL_MS))
                        .await
                        .is_none()
                    {
                        return;
                    }
                    let Some(engine) = rekey_weak.upgrade() else {
                        return;
                    };
                    if !engine.is_live(vgen) || !engine.call.is_active_seq(seq) {
                        return;
                    }
                    let should_rekey = {
                        let state = engine.call.inner.borrow();
                        state.active.as_ref().is_some_and(|a| {
                            a.seq == seq
                                && a.phase == CallPhase::Connected
                                && a.key_session.is_some()
                                && !a.rekey_in_flight
                                && !a.dc_send_gated
                                && a.coord.responder_rekey_retry_epoch.is_none()
                        })
                    };
                    if should_rekey && let Err(err) = engine.rekey_call_inner(false).await {
                        engine.log_if_live(vgen, format!("periodic call rekey failed: {err}"));
                    }
                }
            });
        }
    }
}
