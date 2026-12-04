//! Pure-PQC v3 WebSocket `/notifications` (`notify.v3`) authentication lookup and replay-nonce
//! tracking storage records and traits.

use core::fmt;

use pq_identity::AccountId;
use sha2::{Digest, Sha512};
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::{ErrorKind, NOTIFY_KEY_LENGTH, Result, WS_NONCE_LENGTH, WS_REPLAY_CAPACITY};

/// 16-byte client-generated WebSocket subscription nonce.
pub type WsNonce = [u8; WS_NONCE_LENGTH];

/// 64-byte `SHA-512` replay-protection key stored in `ws_replay`.
pub type WsReplayKey = [u8; 64];

/// Domain separator for [`ws_replay_key`]:
/// `SHA-512(b"notify.v3/replay\0" || account_id[32] || len_u32be(audience) || audience || u64be(notify_key_gen) || u64be(timestamp) || nonce[16])`.
pub const WS_REPLAY_KEY_DOMAIN: &[u8] = b"notify.v3/replay\0";

/// Compute the canonical 64-byte `SHA-512` replay-protection key for a v3 `/notifications`
/// WebSocket subscription.
pub fn ws_replay_key(
    account_id: &AccountId,
    audience: &str,
    notify_key_gen: u64,
    timestamp: u64,
    nonce: &WsNonce,
) -> Result<WsReplayKey> {
    let aud_len = u32::try_from(audience.len()).map_err(|_| ErrorKind::InvalidArgument)?;
    let digest = Sha512::new()
        .chain_update(WS_REPLAY_KEY_DOMAIN)
        .chain_update(account_id.as_bytes())
        .chain_update(aud_len.to_be_bytes())
        .chain_update(audience.as_bytes())
        .chain_update(notify_key_gen.to_be_bytes())
        .chain_update(timestamp.to_be_bytes())
        .chain_update(nonce)
        .finalize();
    let mut out = [0u8; 64];
    out.copy_from_slice(digest.as_slice());
    Ok(out)
}

/// Private WebSocket notification authentication material returned by
/// [`LocalNotifyStoreV3::get_notify_auth`].
///
/// NEVER expose [`notify_key`](Self::notify_key) in public manifest or bundle responses. Its
/// [`Debug`](core::fmt::Debug) implementation redacts `notify_key`.
#[derive(Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct NotifyAuthRecord {
    /// Private 32-byte `HMAC-SHA512` key rotated on every `PublishV3`.
    pub notify_key: [u8; NOTIFY_KEY_LENGTH],
    /// Strictly monotonic generation counter (`>= 1`) incremented on every `PublishV3`.
    pub notify_key_gen: u64,
}

impl Zeroize for NotifyAuthRecord {
    fn zeroize(&mut self) {
        self.notify_key.zeroize();
        self.notify_key_gen.zeroize();
    }
}

impl Drop for NotifyAuthRecord {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl ZeroizeOnDrop for NotifyAuthRecord {}

impl fmt::Debug for NotifyAuthRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NotifyAuthRecord")
            .field("notify_key", &"[REDACTED]")
            .field("notify_key_gen", &self.notify_key_gen)
            .finish()
    }
}

/// Outcome of [`LocalNotifyStoreV3::check_and_record_ws_nonce`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub enum WsNonceOutcome {
    /// Nonce was unseen and has been persisted through `min(timestamp + skew_ms, MAX_SAFE_INTEGER)`.
    Accepted,
    /// Account does not exist (zero replay storage allocated).
    UnknownAccount,
    /// Replay key was already recorded and has not yet expired.
    Replayed,
    /// Per-account live replay table is at [`WS_REPLAY_CAPACITY`] (`256`); rejected without
    /// evicting any live entry.
    CapacityExceeded,
}

/// Storage for Pure-PQC v3 WebSocket `/notifications` authentication and replay-nonce tracking.
/// Every method is atomic.
#[trait_variant::make(NotifyStoreV3: Send)]
pub trait LocalNotifyStoreV3 {
    /// Look up the private `(notify_key, notify_key_gen)` for `account_id`, returning `Ok(None)`
    /// for unknown accounts without allocating persistent storage.
    async fn get_notify_auth(&self, account_id: &AccountId) -> Result<Option<NotifyAuthRecord>>;

    /// Atomically validate and record a WebSocket subscription replay key for `account_id`:
    ///
    /// - Returns [`WsNonceOutcome::UnknownAccount`] for unknown accounts without allocating state.
    /// - Rejects timestamps outside `now_ms ± skew_ms` with
    ///   [`ErrorKind::StaleTimestamp`] (preventing far-future
    ///   slot pinning or stale replay insertion).
    /// - Prunes expired entries (`expires_at < now_ms`).
    /// - Persists live entries through `expires_at = min(timestamp + skew_ms, MAX_SAFE_INTEGER)`
    ///   (including future-dated timestamps within clock skew).
    /// - Rejects duplicate live replay keys with [`WsNonceOutcome::Replayed`].
    /// - Enforces the [`WS_REPLAY_CAPACITY`] (`256`) cap per account, returning
    ///   [`WsNonceOutcome::CapacityExceeded`] without evicting any live entry.
    async fn check_and_record_ws_nonce(
        &self,
        account_id: &AccountId,
        replay_key: &WsReplayKey,
        timestamp: u64,
        skew_ms: u64,
        now_ms: u64,
    ) -> Result<WsNonceOutcome>;
}

const _: () = {
    const fn assert_zeroize_on_drop<T: ZeroizeOnDrop>() {}
    assert_zeroize_on_drop::<NotifyAuthRecord>();
    assert!(WS_REPLAY_CAPACITY == 256);
    assert!(WS_NONCE_LENGTH == 16);
    assert!(NOTIFY_KEY_LENGTH == 32);
};
