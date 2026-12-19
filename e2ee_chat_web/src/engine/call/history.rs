//! Encrypted Vault call-log entry persistence and UI history updates.

use super::*;

/// Immutable terminal call-log event captured at the exact moment a call finishes (`P1-3` / `P2-14`),
/// persisted independently of best-effort remote signaling delivery.
#[derive(Debug, Clone)]
pub(in crate::engine) struct TerminalCallEvent {
    pub(in crate::engine) vault_gen: u64,
    pub(in crate::engine) conversation_gen: Option<u64>,
    pub(in crate::engine) peer: AccountId,
    pub(in crate::engine) entry: CallLogEntry,
    pub(in crate::engine) at_ms: u64,
}

impl<V: VaultStore> Engine<V> {
    /// Persist an immutable [`TerminalCallEvent`] bound to its originating vault and conversation
    /// generation (`P1-3`), recording errors visibly rather than silently discarding them (`P2-14`).
    pub(in crate::engine) async fn record_terminal_call_log(
        &self,
        event: TerminalCallEvent,
    ) -> Result<(), String> {
        let vgen = event.vault_gen;
        if !self.is_live(vgen) {
            return Err("locked".into());
        }
        let mut guard = self.lock_inner().await;
        if !self.is_live(vgen) {
            return Err("locked".into());
        }
        let Some(inner) = guard.as_mut() else {
            return Err("locked".into());
        };
        let saved = inner
            .with_contact_tx(&event.peer, async |inner| {
                let server_now = inner.client.clock().now();
                let contact = inner
                    .contact(&event.peer)
                    .ok_or_else(|| "no such chat".to_string())?;
                if let Some(expected_cgen) = event.conversation_gen
                    && contact.state.conversation_gen != expected_cgen
                {
                    return Err("conversation replaced".to_string());
                }
                if contact.state.request || contact.state.provisional {
                    return Err("chat not accepted".to_string());
                }
                let at = event.at_ms;
                let index = contact.next_history_index().map_err(str::to_string)?;
                contact.mark_non_unread_index_acked(index);
                let place = contact.state.clock.saturating_add(1);
                contact.state.clock = place;
                contact.state.last_activity = contact.state.last_activity.max(at);
                let entry = HistoryEntry {
                    outgoing: event.entry.outgoing,
                    at,
                    content: None,
                    delivery: Delivery::Received.into(),
                    place,
                    call_log: Some(event.entry.clone()),
                    ..HistoryEntry::default()
                };
                contact.record_last_message(&entry);
                let view = contact.message_at(index, entry.clone(), server_now);
                inner
                    .save(&[(event.peer, index, entry)])
                    .await
                    .map_err(|e| describe(&e))?;
                Ok(view)
            })
            .await;
        match saved {
            Ok(view) => {
                if self.is_live(vgen) {
                    self.show_new(inner, &event.peer, vec![view]);
                    self.refresh_contacts(inner);
                }
                Ok(())
            }
            Err(err) => {
                if self.is_live(vgen)
                    && err != "no such chat"
                    && err != "conversation replaced"
                    && err != "chat not accepted"
                {
                    self.ui
                        .log(format!("could not persist call history entry: {err}"));
                    if err.to_ascii_lowercase().contains("quota")
                        || err.to_ascii_lowercase().contains("storage")
                    {
                        self.ui
                            .notify("Browser storage is full; could not save call history entry.");
                    }
                }
                Err(err)
            }
        }
    }

    /// Persist a call-log entry bound to `(vgen, conversation_gen)` at an explicit timestamp
    /// `at_ms` (`P1-3` / `P2-14`).
    pub(super) async fn record_call_log_bound(
        &self,
        vgen: u64,
        conversation_gen: Option<u64>,
        peer: AccountId,
        call_log: CallLogEntry,
        at_ms: u64,
    ) {
        let _ = self
            .record_terminal_call_log(TerminalCallEvent {
                vault_gen: vgen,
                conversation_gen,
                peer,
                entry: call_log,
                at_ms,
            })
            .await;
    }
}
