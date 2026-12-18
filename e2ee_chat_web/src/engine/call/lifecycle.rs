//! Call termination, decline, hangup, remote-end handling, failure, and teardown.

use super::*;

impl<V: VaultStore> Engine<V> {
    /// Decline the currently ringing incoming call.
    #[allow(dead_code)] // Consumed by Phase 2b call UI.
    pub async fn decline_call(&self) -> Result<(), String> {
        let vgen = self.vault_gen();
        let ended_at = now();
        let incoming = {
            let mut state = self.call.inner.borrow_mut();
            let taken = state.incoming.take();
            if let Some(ref inc) = taken {
                state.record_terminal_call(inc.conversation_gen, inc.peer, inc.call_id, ended_at);
            }
            taken
        };
        bridge::stop_all_ringtones();
        self.call.sync_incoming_ui(&self.ui);
        let Some(mut incoming) = incoming else {
            return Ok(());
        };
        incoming.ring_timeout = None;
        // Persist local call history immediately and independently of remote signaling (`P2-14`).
        self.record_call_log_bound(
            vgen,
            Some(incoming.conversation_gen),
            incoming.peer,
            CallLogEntry {
                video: incoming.offer.video,
                outgoing: false,
                outcome: CallLogOutcome::Declined.into(),
                duration_secs: None,
            },
            ended_at,
        )
        .await;
        let _ = self
            .send_reject_signal_bound(
                vgen,
                Some(incoming.conversation_gen),
                incoming.peer,
                incoming.call_id,
                CallEndReason::Declined,
            )
            .await;
        Ok(())
    }

    /// End the currently active call cleanly (never implicitly declining an unrelated incoming
    /// call).
    #[allow(dead_code)] // Consumed by Phase 2b call UI.
    pub async fn hangup_call(&self) -> Result<(), String> {
        let vgen = self.vault_gen();
        let seq = self.call.inner.borrow().active.as_ref().map(|a| a.seq);
        let Some(seq) = seq else {
            return Ok(());
        };
        self.teardown_and_end_active_call(vgen, seq, CallEndReason::Normal, None)
            .await;
        Ok(())
    }

    pub(super) fn take_active_call(
        &self,
        expected_seq: Option<u64>,
        defer_bridge_dispose: bool,
    ) -> Option<TornDownCall> {
        let torn = if defer_bridge_dispose {
            self.call
                .take_active_with_options(expected_seq, true, &self.ui)
        } else {
            self.call.take_active(expected_seq, &self.ui)
        };
        if let Some(ref torn) = torn {
            self.call.inner.borrow_mut().record_terminal_call(
                torn.conversation_gen,
                torn.peer,
                torn.call_id,
                torn.ended_at_ms,
            );
            self.schedule_mark_open_chat_read();
        }
        torn
    }

    pub(super) async fn handle_remote_end(
        &self,
        vgen: u64,
        conversation_gen: Option<u64>,
        peer: AccountId,
        call_id: [u8; CALL_ID_LENGTH],
        reason: CallEndReason,
        is_reject: bool,
    ) {
        let ended_at = now();
        // Check incoming ringing call first.
        let taken_incoming = {
            let mut state = self.call.inner.borrow_mut();
            if state.incoming.as_ref().is_some_and(|i| {
                i.peer == peer
                    && i.call_id == call_id
                    && conversation_gen.is_none_or(|cgen| i.conversation_gen == cgen)
            }) {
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
        if let Some(mut incoming) = taken_incoming {
            incoming.ring_timeout = None;
            bridge::stop_all_ringtones();
            self.call.sync_incoming_ui(&self.ui);
            let outcome = end_reason_to_outcome(reason, false);
            self.record_call_log_bound(
                vgen,
                Some(incoming.conversation_gen),
                incoming.peer,
                CallLogEntry {
                    video: incoming.offer.video,
                    outgoing: false,
                    outcome: outcome.into(),
                    duration_secs: None,
                },
                ended_at,
            )
            .await;
            return;
        }

        // Check active call.
        let matching_seq = {
            let state = self.call.inner.borrow();
            state
                .active
                .as_ref()
                .filter(|a| {
                    a.peer == peer
                        && a.call_id == call_id
                        && conversation_gen.is_none_or(|cgen| a.conversation_gen == cgen)
                })
                .map(|a| a.seq)
        };
        let Some(seq) = matching_seq else {
            // P2-3: Remember pre-offer or post-teardown remote terminal signals so a delayed
            // out-of-order `CallOffer` with the same `(conversation_gen, peer, call_id)` never
            // rings or creates a phantom missed-call entry.
            let resolved_cgen = match conversation_gen {
                Some(cgen) => Some(cgen),
                None => {
                    let guard = self.lock_inner().await;
                    guard.as_ref().and_then(|inner| {
                        inner
                            .contacts
                            .iter()
                            .find(|c| c.peer == peer)
                            .map(|c| c.state.conversation_gen)
                    })
                }
            };
            if let Some(cgen) = resolved_cgen {
                self.call
                    .inner
                    .borrow_mut()
                    .record_terminal_call(cgen, peer, call_id, ended_at);
            }
            return;
        };
        let Some(torn) = self.take_active_call(Some(seq), false) else {
            return;
        };
        if !self.is_live(vgen) {
            return;
        }
        if is_reject && !torn.was_connected {
            let notice = match reason {
                CallEndReason::Busy => Some("Contact is busy on another call."),
                CallEndReason::Declined => Some("Call declined."),
                CallEndReason::Timeout => Some("No answer."),
                CallEndReason::Unsupported => {
                    Some("Contact's browser does not support encrypted calls.")
                }
                CallEndReason::Failed => Some("Call failed on peer's device."),
                CallEndReason::Normal | CallEndReason::Unspecified => None,
            };
            if let Some(msg) = notice {
                self.notify_if_live(vgen, msg);
            }
        }
        let outcome = end_reason_to_outcome(reason, torn.was_connected);
        self.record_call_log_bound(
            vgen,
            Some(torn.conversation_gen),
            torn.peer,
            CallLogEntry {
                video: torn.video,
                outgoing: torn.outgoing,
                outcome: outcome.into(),
                duration_secs: torn.duration_secs,
            },
            torn.ended_at_ms,
        )
        .await;
        if let Some(competing) = torn.glare_competing_offer {
            let _ = self
                .send_reject_signal_bound(
                    vgen,
                    Some(competing.conversation_gen),
                    torn.peer,
                    competing.call_id,
                    CallEndReason::Failed,
                )
                .await;
        }
    }

    /// Tear down active call `seq`, persist its local [`CallLogEntry`] immediately and
    /// independently of network delivery (`P2-14`), emit any UI notice (`P3-2`), and deliver
    /// remote `CallHangup` when the peer may have seen our call (`P2-2`) plus any preserved glare
    /// competing-offer rejection (`P2-4`).
    pub(super) async fn teardown_and_end_active_call(
        &self,
        vgen: u64,
        seq: u64,
        reason: CallEndReason,
        notice: Option<String>,
    ) {
        let prepared = {
            let mut state = self.call.inner.borrow_mut();
            let Some(active) = state.active.as_mut().filter(|a| a.seq == seq) else {
                return;
            };
            let peer = active.peer;
            let should_notify_peer =
                !active.outgoing || active.offer_delivery.is_sent_or_ambiguous();
            let hangup = CallSignal {
                call_id: active.call_id.to_vec(),
                sent_at_ms: now(),
                payload: Some(CallPayload::Hangup(CallHangup {
                    reason: reason.into(),
                })),
            };
            let dc_sent = if should_notify_peer
                && active.control_open
                && !active.dc_send_gated
                && active.coord.prefer_mailbox_until_peer_epoch.is_none()
                && let (Some(bridge), Some(ks)) =
                    (active.bridge.as_ref(), active.key_session.as_mut())
            {
                let encoded = Zeroizing::new(hangup.to_bytes());
                ks.encrypt_control(&encoded)
                    .ok()
                    .is_some_and(|frame| bridge.send_control_bytes(&frame).is_ok())
            } else {
                false
            };
            (peer, hangup, dc_sent, should_notify_peer)
        };
        let (peer, hangup, dc_sent, should_notify_peer) = prepared;

        let Some(torn) = self.take_active_call(Some(seq), dc_sent) else {
            return;
        };

        // P3 #15: Start the bounded 300ms DataChannel hangup flush & bridge disposal timer
        // IMMEDIATELY after taking down the active call (never after potentially slow IndexedDB
        // persistence), so a slow/dropped history write never retains the PeerConnection/DC.
        let dc_flush_scheduled = if should_notify_peer
            && dc_sent
            && let Some(bridge) = torn.bridge.clone()
        {
            self.spawn_hangup_flush_and_fallback(
                vgen,
                Some(torn.conversation_gen),
                peer,
                hangup.clone(),
                bridge,
            );
            true
        } else {
            false
        };

        if let Some(msg) = notice {
            self.notify_if_live(vgen, msg);
        }

        // Persist terminal call history BEFORE awaiting best-effort remote mailbox hangup
        // (`P2-14`), suppressing misleading outgoing Missed/Failed entries for unsent local
        // attempts (`P2-2`).
        if (torn.was_connected || should_notify_peer) && self.is_live(vgen) {
            let outcome = end_reason_to_outcome(reason, torn.was_connected);
            self.record_call_log_bound(
                vgen,
                Some(torn.conversation_gen),
                torn.peer,
                CallLogEntry {
                    video: torn.video,
                    outgoing: torn.outgoing,
                    outcome: outcome.into(),
                    duration_secs: torn.duration_secs,
                },
                torn.ended_at_ms,
            )
            .await;
        }

        if should_notify_peer && !dc_flush_scheduled {
            let _ = self
                .push_call_signal_bound(
                    vgen,
                    peer,
                    Some(torn.conversation_gen),
                    hangup,
                    false,
                    None,
                )
                .await;
        }

        if let Some(competing) = torn.glare_competing_offer {
            let _ = self
                .send_reject_signal_bound(
                    vgen,
                    Some(competing.conversation_gen),
                    torn.peer,
                    competing.call_id,
                    CallEndReason::Failed,
                )
                .await;
        }
    }

    pub(super) fn spawn_hangup_flush_and_fallback(
        &self,
        vgen: u64,
        conversation_gen: Option<u64>,
        peer: AccountId,
        hangup: CallSignal,
        bridge: Rc<CallBridge>,
    ) {
        #[cfg(target_arch = "wasm32")]
        {
            let Some(engine) = self.handle.upgrade() else {
                self.call.finish_draining_bridge(&bridge);
                return;
            };
            spawn_local(async move {
                let peer_closed = bridge.wait_control_flush(CALL_HANGUP_FLUSH_MS).await;
                engine.call.finish_draining_bridge(&bridge);
                if !peer_closed && engine.is_live(vgen) {
                    let _ = engine
                        .push_call_signal_bound(vgen, peer, conversation_gen, hangup, false, None)
                        .await;
                }
            });
        }
        #[cfg(not(target_arch = "wasm32"))]
        {
            let _ = (vgen, conversation_gen, peer, hangup, CALL_HANGUP_FLUSH_MS);
            self.call.finish_draining_bridge(&bridge);
        }
    }

    pub(super) async fn fail_active_call(
        &self,
        vgen: u64,
        seq: u64,
        reason: CallEndReason,
        notice: Option<String>,
    ) {
        self.teardown_and_end_active_call(vgen, seq, reason, notice)
            .await;
    }
}
