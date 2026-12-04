//! `NotifyStoreV3` implementation for [`MemoryStore`].

use pq_identity::{AccountId, MAX_SAFE_INTEGER};

use crate::{ErrorKind, NotifyAuthRecord, NotifyStoreV3, Result, WsNonceOutcome, WsReplayKey};

use super::{MemoryStore, check_positive_safe_int, check_safe_int};

impl NotifyStoreV3 for MemoryStore {
    async fn get_notify_auth(&self, account_id: &AccountId) -> Result<Option<NotifyAuthRecord>> {
        let inner = self.inner.lock();
        Ok(inner.accounts.get(account_id).map(|acct| NotifyAuthRecord {
            notify_key: *acct.cert.notify_key,
            notify_key_gen: acct.cert.notify_key_gen,
        }))
    }

    async fn check_and_record_ws_nonce(
        &self,
        account_id: &AccountId,
        replay_key: &WsReplayKey,
        timestamp: u64,
        skew_ms: u64,
        now_ms: u64,
    ) -> Result<WsNonceOutcome> {
        check_positive_safe_int(timestamp)?;
        check_safe_int(skew_ms)?;
        check_positive_safe_int(now_ms)?;

        let mut inner = self.inner.lock();
        if !inner.accounts.contains_key(account_id) {
            return Ok(WsNonceOutcome::UnknownAccount);
        }
        if now_ms.abs_diff(timestamp) > skew_ms {
            return Err(ErrorKind::StaleTimestamp.into());
        }

        let table = inner.ws_replays.entry(*account_id).or_default();
        // Entries stay live through `expires_at` inclusive (`expires_at == now_ms` is still live).
        table.retain(|_, expires_at| *expires_at >= now_ms);

        if table.contains_key(replay_key) {
            return Ok(WsNonceOutcome::Replayed);
        }
        if table.len() >= self.ws_replay_capacity {
            return Ok(WsNonceOutcome::CapacityExceeded);
        }

        let expires_at = timestamp.saturating_add(skew_ms).min(MAX_SAFE_INTEGER);
        table.insert(*replay_key, expires_at);
        Ok(WsNonceOutcome::Accepted)
    }
}
