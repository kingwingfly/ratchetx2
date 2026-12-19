//! The `IdentityV3` Durable Object of a 32-byte `account_id`: its `SLH-DSA-SHA2-256f` delegation
//! certificate (`identity_cert` + 35-day `superseded_certs`), `ML-DSA-87` capability manifest,
//! RFC 9162 `SHA-512` Merkle OPK batches (`opk_batches` + chunked `opk_leaves` + persistent
//! `max_batch_id`), byte-budgeted handshake inbox (`inbox_v3`), 64-byte `SHA-512` write-token
//! grants, unified sealed-sender-lite inline mailbox queue (`mailbox_v3`, zero R2 dependency),
//! and `HMAC-SHA512` authenticated hibernating WebSockets (`notify.v3`).
//!
//! ALL `SLH-DSA-SHA2-256f`, `ML-DSA-87`, and `HMAC-SHA512` verification executes inside this DO
//! (Workers Paid plan 30 s DO CPU budget), using an in-memory [`MemoryCertVerifyCache`] for
//! idempotent `PublishV3` retries (while always rechecking freshness). Reads and unauthorized
//! writes of an unknown account leave all SQLite tables unallocated.

mod handshake;
mod mailbox;
mod rows;
mod schema;
mod ws;

use std::{cell::Cell, sync::Arc};

use pq_identity::{AccountId, SUPERSEDED_CERT_RETENTION_MS};
use protocol::{
    Clock,
    auth::{AccountGate, MemoryCertVerifyCache},
    connect::{self, ProcedureV3},
    handshake_v3::HandshakeV3Server,
    mailbox_v3::{MailboxV3Limits, MailboxV3Server},
    notify_v3::Notification,
};
use storage::{
    ACKED_INITIAL_TOMBSTONE_TTL_MS, Bytes, ClaimedBundleV3, Error as StorageError,
    ErrorKind as StorageErrorKind, HandshakeSnapshotV3, IdentityCertRecord, InitialDispositionV3,
    InitialMessagePageV3, LocalHandshakeStoreV3, LocalMailboxStoreV3, LocalNotifyStoreV3,
    MAX_SAFE_INTEGER, MailboxPageV3, ManifestV3View, NotifyAuthRecord, PublishV3Record,
    PublishV3Status, REVOCATION_TOMBSTONE_TTL_MS, RefillPrekeysV3Record, RefillV3Status,
    RegisterWriteTokenV3Record, Result as StorageResult, RevokeWriteTokenV3Record,
    StoredInitialMessageV3, WriteTokenHash, WsNonceOutcome, WsReplayKey,
};
use worker::{
    Date, DurableObject, Env, Error, Method, Request, Response, Result, State, WebSocket,
    WebSocketIncomingMessage, WebSocketRequestResponsePair, console_error, durable_object,
};

use super::{
    ConnectReply, IdentityCall, MAX_IDENTITY_RPC_REQUEST_BYTES, RETRY_ALARM, alarm_at, answer_rpc,
    decode, rpc,
    sql::{SqlExec, WorkerSql, params},
};
use rows::{DeletedPeerBytesRow, OldestRow};
pub use ws::{
    HEADER_DEPLOYMENT_AUTH, HEADER_EXPECTED_ACCOUNT, HEADER_EXPECTED_AUDIENCE,
    HEADER_SESSION_EXPIRES, HEADER_WS_SUBPROTOCOL, HEADER_WS_SUBSCRIBE_B64, WS_SUBPROTOCOL_V3,
    WS_SUBPROTOCOL_V3_ALT,
};

/// Default unread mailbox retention, configurable through `RETENTION_DAYS`.
pub const DEFAULT_RETENTION_DAYS: u64 = 30;
/// Delay before re-firing `IdentityV3::alarm` when bounded `dedup` cleanup hits its per-run cap
/// and additional overdue rows remain.
const DEDUP_CONTINUE_ALARM_MS: u64 = 1_000;
/// Number of verified `DelegationCert` digests cached in DO memory for idempotent `PublishV3`
/// retries (freshness is always rechecked).
const DO_CERT_CACHE_CAPACITY: usize = 16;

/// Maps an internal SQLite / worker error into a `storage::Error`, logging internal details on
/// wasm32 without leaking raw SQL errors to callers.
pub(super) fn sql_err(err: Error) -> StorageError {
    #[cfg(target_arch = "wasm32")]
    {
        console_error!("identity SQLite storage failed: {err}");
        StorageError::new(
            StorageErrorKind::Unavailable,
            "storage temporarily unavailable",
        )
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        StorageError::new(StorageErrorKind::Unavailable, err.to_string())
    }
}

/// Per-instance schema and verified-counter cache shared between [`IdentityV3`] and
/// [`IdentityStore`].
#[derive(Default)]
pub(crate) struct SchemaCache {
    pub(super) schema_ready: Cell<bool>,
    /// Last verified `(message_count, total_bytes)` of `recipient_stats` for this warm Durable
    /// Object instance (`Round 8h P2-2`, `DR #4`).
    ///
    /// On cold start (or after any error/mismatch), deletions verify `recipient_stats` against the
    /// full `mailbox_v3` aggregate and cache the resulting `(message_count, total_bytes)`. Warm
    /// pushes and deletions validate returned counters against the expected delta, amortizing O(N)
    /// full-table scans while still failing closed on any out-of-band counter drift.
    pub(super) verified_recipient_stats: Cell<Option<(u64, u64)>>,
}

/// SQL-backed core of [`IdentityV3`], parameterized over [`SqlExec`] and timestamps so native
/// SQLite tests can drive every query, constraint, counter, budget, and rollback deterministically.
pub(crate) struct IdentityStore<'a, S: SqlExec> {
    pub(super) sql: &'a S,
    pub(super) cache: &'a SchemaCache,
    pub(super) retention_ms: u64,
}

impl<'a, S: SqlExec> IdentityStore<'a, S> {
    pub(crate) fn new(sql: &'a S, cache: &'a SchemaCache, retention_ms: u64) -> Self {
        Self {
            sql,
            cache,
            retention_ms,
        }
    }

    /// Expires inline mailbox messages (`mailbox_v3`), inbox initial messages (`inbox_v3`),
    /// ACKed-initial tombstones (`acked_initial_v3`), and evicted-tombstone Bloom buckets
    /// (`evicted_initial_buckets_v3`) atomically while updating O(1) `peer_grants` and
    /// `recipient_stats` counters (preserving `last_sequence`).
    pub(super) fn expire_messages_and_initials(&self, now_ms: u64) -> Result<()> {
        let before = now_ms.saturating_sub(self.retention_ms);
        let expected_stats = self.cache.verified_recipient_stats.get();
        let next_verified = Cell::new(None);
        let res = self.sql.transaction_sync(|sql| {
            let deleted: Vec<DeletedPeerBytesRow> = sql.query(
                "DELETE FROM mailbox_v3 WHERE created_at < ? \
                 RETURNING peer_slot_id, bytes, \
                           (length(header) + length(content) + coalesce(length(carried_initial), 0)) AS actual_bytes",
                params![before]?,
            )?;
            match mailbox::apply_deleted_usage(sql, deleted, Some(now_ms), expected_stats)? {
                Ok((_, _, verified_after)) => {
                    next_verified.set(verified_after);
                }
                Err(err) => return Err(Error::RustError(err.to_string())),
            }
            sql.exec(
                "DELETE FROM inbox_v3 WHERE enqueued_at <= ?",
                params![now_ms.saturating_sub(storage::INBOX_TTL_MS)]?,
            )?;
            sql.exec(
                "DELETE FROM acked_initial_v3 WHERE expires_at <= ?",
                params![now_ms]?,
            )?;
            sql.exec(
                "DELETE FROM evicted_initial_buckets_v3 WHERE expires_at <= ?",
                params![now_ms]?,
            )
        });
        match &res {
            Ok(()) => {
                if let Some(verified) = next_verified.get() {
                    self.cache.verified_recipient_stats.set(Some(verified));
                }
            }
            Err(_) => self.cache.verified_recipient_stats.set(None),
        }
        res
    }

    /// Computes the earliest upcoming expiry across all indexed `SCHEMA_V8` tables and live
    /// WebSockets.
    #[cfg(all(test, not(target_arch = "wasm32")))]
    fn compute_earliest_deadline(&self, socket_at: Option<u64>) -> Result<Option<u64>> {
        self.compute_earliest_deadline_with_dedup_rearm(socket_at, None)
    }

    /// Computes the earliest upcoming expiry across all indexed `SCHEMA_V8` tables and live
    /// WebSockets, clamping overdue `dedup` cleanup re-arm to `overdue_dedup_rearm` when bounded
    /// dedup cleanup reported additional overdue rows remaining.
    fn compute_earliest_deadline_with_dedup_rearm(
        &self,
        socket_at: Option<u64>,
        overdue_dedup_rearm: Option<u64>,
    ) -> Result<Option<u64>> {
        if !self.has_tables()? {
            return Ok(socket_at);
        }
        let retention = self.retention_ms;

        let message_at = self
            .sql
            .query_opt::<OldestRow>("SELECT min(created_at) AS oldest FROM mailbox_v3", vec![])?
            .and_then(|row| row.oldest)
            .map(|ts| ts.saturating_add(retention).saturating_add(1));

        let initial_at = self
            .sql
            .query_opt::<OldestRow>("SELECT min(enqueued_at) AS oldest FROM inbox_v3", vec![])?
            .and_then(|row| row.oldest)
            .map(|ts| ts.saturating_add(storage::INBOX_TTL_MS));

        let acked_initial_at = self
            .sql
            .query_opt::<OldestRow>(
                "SELECT min(expires_at) AS oldest FROM acked_initial_v3",
                vec![],
            )?
            .and_then(|row| row.oldest);

        let evicted_buckets_at = self
            .sql
            .query_opt::<OldestRow>(
                "SELECT min(expires_at) AS oldest FROM evicted_initial_buckets_v3",
                vec![],
            )?
            .and_then(|row| row.oldest);

        let superseded_at = self
            .sql
            .query_opt::<OldestRow>(
                "SELECT min(superseded_at) AS oldest FROM superseded_certs",
                vec![],
            )?
            .and_then(|row| row.oldest)
            .map(|ts| ts.saturating_add(SUPERSEDED_CERT_RETENTION_MS));

        let mut dedup_at = self
            .sql
            .query_opt::<OldestRow>("SELECT min(expires_at) AS oldest FROM dedup", vec![])?
            .and_then(|row| row.oldest);
        if let Some(rearm) = overdue_dedup_rearm {
            dedup_at = dedup_at.map(|ts| ts.max(rearm)).or(Some(rearm));
        }

        let revoke_tombstone_at = self
            .sql
            .query_opt::<OldestRow>(
                "SELECT min(revoked_at) AS oldest FROM peer_grants \
                 WHERE revoked_at > 0 AND message_count = 0 \
                   AND NOT EXISTS ( \
                       SELECT 1 FROM write_tokens w WHERE w.peer_slot_id = peer_grants.peer_slot_id \
                   )",
                vec![],
            )?
            .and_then(|row| row.oldest)
            .map(|ts| {
                ts.saturating_add(REVOCATION_TOMBSTONE_TTL_MS)
                    .saturating_add(1)
            });

        let ws_replay_at = self
            .sql
            .query_opt::<OldestRow>("SELECT min(expires_at) AS oldest FROM ws_replay", vec![])?
            .and_then(|row| row.oldest)
            .map(|ts| ts.saturating_add(1));

        Ok([
            message_at,
            initial_at,
            acked_initial_at,
            evicted_buckets_at,
            superseded_at,
            dedup_at,
            revoke_tombstone_at,
            ws_replay_at,
            socket_at,
        ]
        .into_iter()
        .flatten()
        .min())
    }

    /// Computes the earliest strictly-future (`> after_ms`) deadline across all indexed
    /// `SCHEMA_V8` tables, filtering overdue rows BEFORE taking the minimum so a failing cleanup
    /// step leaving an overdue row never masks an upcoming future deadline during alarm recovery.
    fn compute_earliest_future_deadline(&self, after_ms: u64) -> Result<Option<u64>> {
        if !self.has_tables()? {
            return Ok(None);
        }
        let retention = self.retention_ms;

        let message_at = self
            .sql
            .query_opt::<OldestRow>(
                "SELECT min(created_at) AS oldest FROM mailbox_v3 WHERE created_at >= ?",
                params![after_ms.saturating_sub(retention)]?,
            )?
            .and_then(|row| row.oldest)
            .map(|ts| ts.saturating_add(retention).saturating_add(1))
            .filter(|&d| d > after_ms);

        let initial_at = if after_ms < storage::INBOX_TTL_MS {
            self.sql
                .query_opt::<OldestRow>("SELECT min(enqueued_at) AS oldest FROM inbox_v3", vec![])?
        } else {
            self.sql.query_opt::<OldestRow>(
                "SELECT min(enqueued_at) AS oldest FROM inbox_v3 WHERE enqueued_at > ?",
                params![after_ms - storage::INBOX_TTL_MS]?,
            )?
        }
        .and_then(|row| row.oldest)
        .map(|ts| ts.saturating_add(storage::INBOX_TTL_MS))
        .filter(|&d| d > after_ms);

        let acked_initial_at = self
            .sql
            .query_opt::<OldestRow>(
                "SELECT min(expires_at) AS oldest FROM acked_initial_v3 WHERE expires_at > ?",
                params![after_ms]?,
            )?
            .and_then(|row| row.oldest);

        let evicted_buckets_at = self
            .sql
            .query_opt::<OldestRow>(
                "SELECT min(expires_at) AS oldest FROM evicted_initial_buckets_v3 WHERE expires_at > ?",
                params![after_ms]?,
            )?
            .and_then(|row| row.oldest);

        let superseded_at = if after_ms < SUPERSEDED_CERT_RETENTION_MS {
            self.sql.query_opt::<OldestRow>(
                "SELECT min(superseded_at) AS oldest FROM superseded_certs",
                vec![],
            )?
        } else {
            self.sql.query_opt::<OldestRow>(
                "SELECT min(superseded_at) AS oldest FROM superseded_certs WHERE superseded_at > ?",
                params![after_ms - SUPERSEDED_CERT_RETENTION_MS]?,
            )?
        }
        .and_then(|row| row.oldest)
        .map(|ts| ts.saturating_add(SUPERSEDED_CERT_RETENTION_MS))
        .filter(|&d| d > after_ms);

        let dedup_at = self
            .sql
            .query_opt::<OldestRow>(
                "SELECT min(expires_at) AS oldest FROM dedup WHERE expires_at > ?",
                params![after_ms]?,
            )?
            .and_then(|row| row.oldest);

        let revoke_tombstone_at = self
            .sql
            .query_opt::<OldestRow>(
                "SELECT min(revoked_at) AS oldest FROM peer_grants \
                 WHERE revoked_at > 0 \
                   AND revoked_at >= ? \
                   AND message_count = 0 \
                   AND NOT EXISTS ( \
                       SELECT 1 FROM write_tokens w WHERE w.peer_slot_id = peer_grants.peer_slot_id \
                   )",
                params![after_ms.saturating_sub(REVOCATION_TOMBSTONE_TTL_MS)]?,
            )?
            .and_then(|row| row.oldest)
            .map(|ts| {
                ts.saturating_add(REVOCATION_TOMBSTONE_TTL_MS)
                    .saturating_add(1)
            })
            .filter(|&d| d > after_ms);

        let ws_replay_at = self
            .sql
            .query_opt::<OldestRow>(
                "SELECT min(expires_at) AS oldest FROM ws_replay WHERE expires_at >= ?",
                params![after_ms]?,
            )?
            .and_then(|row| row.oldest)
            .map(|ts| ts.saturating_add(1))
            .filter(|&d| d > after_ms);

        Ok([
            message_at,
            initial_at,
            acked_initial_at,
            evicted_buckets_at,
            superseded_at,
            dedup_at,
            revoke_tombstone_at,
            ws_replay_at,
        ]
        .into_iter()
        .flatten()
        .min())
    }
}

/// Alarm scheduling mode for [`IdentityV3::update_alarm`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum AlarmUpdate {
    /// Pull the alarm earlier to `at` if no earlier alarm is already scheduled.
    PullEarlier(u64),
    /// Recompute the next earliest deadline across all tables and surviving open sockets.
    Recompute {
        socket_at: Option<u64>,
        overdue_dedup_rearm: Option<u64>,
    },
}

fn resolve_alarm_update(
    update: AlarmUpdate,
    existing: Option<i64>,
    recomputed_earliest: Option<u64>,
) -> Option<u64> {
    match update {
        AlarmUpdate::PullEarlier(at) => existing
            .is_none_or(|cur| i128::from(at) < i128::from(cur))
            .then_some(at),
        AlarmUpdate::Recompute { .. } => recomputed_earliest,
    }
}

/// Computes a fallback alarm timestamp after an `alarm()` failure without postponing any strictly
/// future socket or durable-table deadline (`> now_ms`) beyond `now_ms + RETRY_ALARM`.
fn fallback_retry_alarm(now_ms: u64, socket_at: Option<u64>, db_earliest: Option<u64>) -> u64 {
    let retry_at = now_ms.saturating_add(RETRY_ALARM).min(MAX_SAFE_INTEGER);
    [
        Some(retry_at),
        socket_at.filter(|&ts| ts > now_ms),
        db_earliest.filter(|&ts| ts > now_ms),
    ]
    .into_iter()
    .flatten()
    .min()
    .unwrap_or(retry_at)
}

#[durable_object]
pub struct IdentityV3 {
    state: State,
    env: Env,
    cache: SchemaCache,
    cert_cache: Arc<MemoryCertVerifyCache>,
    account_gate: AccountGate,
}

impl DurableObject for IdentityV3 {
    fn new(state: State, env: Env) -> Self {
        match WebSocketRequestResponsePair::new(ws::PING, ws::PONG) {
            Ok(pair) => {
                if let Err(e) = ws::try_set_websocket_auto_response(&state, &pair) {
                    console_error!("cannot enable websocket auto-response: {e:?}");
                }
            }
            Err(e) => console_error!("cannot answer pings: {e:?}"),
        }
        Self {
            state,
            env,
            cache: SchemaCache::default(),
            cert_cache: Arc::new(MemoryCertVerifyCache::new(DO_CERT_CACHE_CAPACITY)),
            account_gate: AccountGate::default(),
        }
    }

    async fn fetch(&self, mut request: Request) -> Result<Response> {
        match request.method() {
            Method::Get => self.accept_websocket(&request).await,
            Method::Post => {
                let call = match decode(&mut request, MAX_IDENTITY_RPC_REQUEST_BYTES).await {
                    Ok(call) => call,
                    Err(err) => return err.into_response(),
                };
                self.serve(call).await
            }
            _ => Response::error("method not allowed", 405),
        }
    }

    async fn alarm(&self) -> Result<Response> {
        if let Err(e) = self.run_alarm().await {
            console_error!("identity alarm failed, scheduling retry: {e}");
            let now = Date::now().as_millis();
            let socket_at = self.earliest_unexpired_socket_deadline(now);
            let db_earliest = self
                .with_store(|store| store.compute_earliest_future_deadline(now))
                .ok()
                .flatten();
            let retry_at = fallback_retry_alarm(now, socket_at, db_earliest);
            if let Err(arm_err) = self.update_alarm(AlarmUpdate::PullEarlier(retry_at)).await {
                console_error!("cannot re-arm identity alarm after error: {arm_err}");
                // Propagate the failure so Cloudflare's automatic alarm retry fallback fires.
                return Err(e);
            }
        }
        Response::empty()
    }

    async fn websocket_message(
        &self,
        socket: WebSocket,
        message: WebSocketIncomingMessage,
    ) -> Result<()> {
        self.handle_websocket_message(socket, message).await
    }

    async fn websocket_close(
        &self,
        socket: WebSocket,
        _code: usize,
        _reason: String,
        _was_clean: bool,
    ) -> Result<()> {
        let _ = socket.close(Some(1000), Some("closed"));
        Ok(())
    }

    async fn websocket_error(&self, socket: WebSocket, _error: Error) -> Result<()> {
        let _ = socket.close(Some(1011), Some("error"));
        Ok(())
    }
}

/// Direct local storage adapter used inside [`IdentityV3`] by [`HandshakeV3Server`] and
/// [`MailboxV3Server`], keeping every cryptographic check and SQLite commit inside the DO with
/// zero extra network hops.
struct DoStore<'a> {
    do_obj: &'a IdentityV3,
    expected_account_id: AccountId,
    max_fetch_bytes: usize,
}

impl<'a> DoStore<'a> {
    fn check_account(&self, account_id: &AccountId) -> StorageResult<()> {
        if *account_id != self.expected_account_id {
            return Err(StorageErrorKind::InvalidArgument.into());
        }
        Ok(())
    }
}

impl LocalHandshakeStoreV3 for DoStore<'_> {
    async fn publish_v3(
        &self,
        record: PublishV3Record,
        now_ms: u64,
    ) -> StorageResult<PublishV3Status> {
        self.check_account(&record.manifest.account_id)?;
        self.do_obj.exec_publish_v3(record, now_ms).await
    }

    async fn refill_prekeys_v3(
        &self,
        record: RefillPrekeysV3Record,
        now_ms: u64,
    ) -> StorageResult<RefillV3Status> {
        self.check_account(&record.account_id)?;
        self.do_obj
            .with_store(|store| Ok(store.refill_prekeys_v3(record, now_ms)))
            .map_err(sql_err)?
    }

    async fn get_own_state_v3(
        &self,
        account_id: &AccountId,
        cert_seq: u64,
        operation_id: Option<[u8; 16]>,
    ) -> StorageResult<storage::owner::OwnerSnapshot> {
        self.check_account(account_id)?;
        self.do_obj
            .with_store(|store| Ok(store.get_own_state_v3(cert_seq, operation_id)))
            .map_err(sql_err)?
    }

    async fn get_identity_cert(
        &self,
        account_id: &AccountId,
    ) -> StorageResult<Option<IdentityCertRecord>> {
        self.check_account(account_id)?;
        self.do_obj
            .with_store(|store| Ok(store.get_identity_cert()))
            .map_err(sql_err)?
    }

    async fn get_manifest_v3(
        &self,
        account_id: &AccountId,
        known_cert_seq: Option<u64>,
        requested_cert_seq: Option<u64>,
        now_ms: u64,
    ) -> StorageResult<Option<ManifestV3View>> {
        self.check_account(account_id)?;
        self.do_obj
            .with_store(|store| {
                Ok(store.get_manifest_v3(known_cert_seq, requested_cert_seq, now_ms))
            })
            .map_err(sql_err)?
    }

    async fn claim_bundle_v3(
        &self,
        account_id: &AccountId,
        known_cert_seq: Option<u64>,
        now_ms: u64,
    ) -> StorageResult<Option<ClaimedBundleV3>> {
        self.check_account(account_id)?;
        self.do_obj
            .with_store(|store| Ok(store.claim_bundle_v3(*account_id, known_cert_seq, now_ms)))
            .map_err(sql_err)?
    }

    async fn store_initial_v3(
        &self,
        initial_message: StoredInitialMessageV3,
        limit: usize,
        now_ms: u64,
    ) -> StorageResult<InitialDispositionV3> {
        self.check_account(&initial_message.recipient_account_id)?;
        self.do_obj
            .exec_store_initial_v3(initial_message, limit as u64, now_ms)
            .await
    }

    async fn list_initial_messages_v3(
        &self,
        account_id: &AccountId,
        after_id: u64,
        max_bytes: usize,
        now_ms: u64,
    ) -> StorageResult<InitialMessagePageV3> {
        self.check_account(account_id)?;
        self.do_obj
            .with_store(|store| {
                Ok(store.list_initial_messages_v3(*account_id, after_id, max_bytes as u64, now_ms))
            })
            .map_err(sql_err)?
    }

    async fn ack_initial_messages_v3(
        &self,
        account_id: &AccountId,
        ids: &[u64],
        now_ms: u64,
    ) -> StorageResult<usize> {
        self.check_account(account_id)?;
        let deleted = self
            .do_obj
            .exec_ack_initial_messages_v3(ids, now_ms)
            .await?;
        Ok(deleted as usize)
    }

    async fn handshake_snapshot_v3(
        &self,
        account_id: &AccountId,
        now_ms: u64,
    ) -> StorageResult<HandshakeSnapshotV3> {
        self.check_account(account_id)?;
        self.do_obj
            .with_store(|store| Ok(store.handshake_snapshot_v3(now_ms)))
            .map_err(sql_err)?
    }
}

impl LocalMailboxStoreV3 for DoStore<'_> {
    async fn push_v3(
        &self,
        recipient: &AccountId,
        token_hash: &WriteTokenHash,
        header: Bytes,
        content: Bytes,
        carried_initial: Option<Bytes>,
        client_message_id: Option<[u8; 16]>,
        now_ms: u64,
    ) -> StorageResult<u64> {
        self.check_account(recipient)?;
        self.do_obj
            .exec_push_v3(
                token_hash,
                &header,
                &content,
                carried_initial.as_deref(),
                client_message_id.as_ref(),
                now_ms,
            )
            .await
    }

    async fn fetch_signed_v3(
        &self,
        recipient: &AccountId,
        after_sequence: u64,
        limit: u32,
        max_size: usize,
        ack_up_to_sequence: u64,
    ) -> StorageResult<MailboxPageV3> {
        self.check_account(recipient)?;
        if max_size < storage::MIN_FETCH_BYTES {
            return Err(StorageErrorKind::InvalidArgument.into());
        }
        let capped = max_size.min(self.max_fetch_bytes) as u64;
        self.do_obj
            .exec_fetch_signed_v3(
                after_sequence,
                limit,
                capped,
                ack_up_to_sequence,
                Date::now().as_millis(),
            )
            .await
    }

    async fn ack_messages_v3(
        &self,
        recipient: &AccountId,
        up_to_sequence: u64,
    ) -> StorageResult<u64> {
        self.check_account(recipient)?;
        self.do_obj
            .exec_ack_messages_v3(up_to_sequence, Date::now().as_millis())
            .await
    }

    async fn register_write_token_v3(
        &self,
        record: RegisterWriteTokenV3Record,
        now_ms: u64,
    ) -> StorageResult<()> {
        self.check_account(&record.recipient)?;
        self.do_obj
            .with_store(|store| Ok(store.register_write_token_v3(&record, now_ms)))
            .map_err(sql_err)?
    }

    async fn revoke_write_token_v3(
        &self,
        record: RevokeWriteTokenV3Record,
        now_ms: u64,
    ) -> StorageResult<u32> {
        self.check_account(&record.recipient)?;
        self.do_obj
            .exec_revoke_write_token_v3(&record, now_ms)
            .await
    }
}

impl LocalNotifyStoreV3 for DoStore<'_> {
    async fn get_notify_auth(
        &self,
        account_id: &AccountId,
    ) -> StorageResult<Option<NotifyAuthRecord>> {
        self.check_account(account_id)?;
        self.do_obj
            .with_store(|store| Ok(store.get_notify_auth()))
            .map_err(sql_err)?
    }

    async fn check_and_record_ws_nonce(
        &self,
        account_id: &AccountId,
        replay_key: &WsReplayKey,
        timestamp: u64,
        skew_ms: u64,
        now_ms: u64,
    ) -> StorageResult<WsNonceOutcome> {
        self.check_account(account_id)?;
        self.do_obj
            .exec_check_and_record_ws_nonce(replay_key, timestamp, skew_ms, now_ms)
            .await
    }
}

impl IdentityV3 {
    fn retention(&self) -> u64 {
        crate::millis(crate::period(
            &self.env,
            "RETENTION_DAYS",
            DEFAULT_RETENTION_DAYS,
        ))
    }

    pub(super) fn with_store<T>(
        &self,
        f: impl FnOnce(&IdentityStore<'_, WorkerSql<'_>>) -> Result<T>,
    ) -> Result<T> {
        let sql = self.state.storage().sql();
        let worker_sql = WorkerSql(&self.state, &sql);
        let store = IdentityStore::new(&worker_sql, &self.cache, self.retention());
        f(&store)
    }

    /// Purely local synchronous SQLite + WebSocket cleanup (zero R2 calls).
    async fn run_alarm(&self) -> Result<()> {
        let now = Date::now().as_millis();
        let current_notify_gen = match self.with_store(|store| store.current_notify_key_gen())? {
            Some(generation) => ws::NotifyGenState::Active(generation),
            None => ws::NotifyGenState::UnknownAccount,
        };
        let socket_at = self.prune_sockets(now, current_notify_gen);

        let has_more_dedup = self.with_store(|store| {
            if store.has_tables()? {
                store.prune_ws_replay(now)?;
                store.prune_expired_superseded_certs(now)?;
                let more = store.expire_dedup_bounded(now)?;
                store.expire_messages_and_initials(now)?;
                store.prune_expired_peer_grants(now)?;
                return Ok(more);
            }
            Ok(false)
        })?;

        let overdue_dedup_rearm = has_more_dedup.then(|| {
            now.saturating_add(DEDUP_CONTINUE_ALARM_MS)
                .min(MAX_SAFE_INTEGER)
        });
        self.update_alarm(AlarmUpdate::Recompute {
            socket_at,
            overdue_dedup_rearm,
        })
        .await
    }

    async fn exec_publish_v3(
        &self,
        record: PublishV3Record,
        now_ms: u64,
    ) -> StorageResult<PublishV3Status> {
        let sql = self.state.storage().sql();
        let worker_sql = WorkerSql(&self.state, &sql);
        let store = IdentityStore::new(&worker_sql, &self.cache, self.retention());
        let status = store
            .publish_after_arming(record, now_ms, |deadline| async move {
                self.update_alarm(AlarmUpdate::PullEarlier(deadline))
                    .await
                    .map_err(sql_err)
            })
            .await?;
        if let PublishV3Status::Stored(receipt) = &status {
            // Reconcile against the current durable generation (never downgrading if an older
            // receipt was replayed idempotently).
            self.evict_old_notify_gen(self.current_notify_key_gen_state(), receipt.notify_key_gen);
        }
        Ok(status)
    }

    async fn exec_store_initial_v3(
        &self,
        mut message: StoredInitialMessageV3,
        limit: u64,
        now_ms: u64,
    ) -> StorageResult<InitialDispositionV3> {
        // Match `MemoryStore` error precedence: validate timestamp & initial-message structure
        // before checking account existence.
        mailbox::check_positive_safe_int(now_ms)?;
        message.byte_len = message.validate_and_resolve_byte_len()?;
        if !self
            .with_store(|store| store.has_identity_cert())
            .map_err(sql_err)?
        {
            return Err(StorageErrorKind::NotFound.into());
        }
        self.schedule_initial_expiry(now_ms)
            .await
            .map_err(sql_err)?;
        let (disposition, inserted) = self
            .with_store(|store| Ok(store.store_initial_v3(message, limit, now_ms)))
            .map_err(sql_err)??;
        if inserted {
            self.notify(&Notification::initial_message());
        }
        Ok(disposition)
    }

    async fn exec_ack_initial_messages_v3(&self, ids: &[u64], now_ms: u64) -> StorageResult<u64> {
        mailbox::check_positive_safe_int(now_ms)?;
        for &id in ids {
            mailbox::check_safe_int(id)?;
        }
        if ids.is_empty()
            || !self
                .with_store(|store| store.has_tables())
                .map_err(sql_err)?
        {
            return Ok(0);
        }
        // Arm the tombstone cleanup alarm BEFORE committing `acked_initial_v3` rows so a transient
        // alarm error fails cleanly instead of creating unexpiring tombstones.
        let prune_at = now_ms
            .saturating_add(ACKED_INITIAL_TOMBSTONE_TTL_MS)
            .min(MAX_SAFE_INTEGER);
        self.update_alarm(AlarmUpdate::PullEarlier(prune_at))
            .await
            .map_err(sql_err)?;
        self.with_store(|store| Ok(store.ack_initial_messages_v3(ids, now_ms)))
            .map_err(sql_err)?
    }

    async fn exec_push_v3(
        &self,
        token_hash: &WriteTokenHash,
        header: &[u8],
        content: &[u8],
        carried_initial: Option<&[u8]>,
        client_message_id: Option<&[u8; 16]>,
        now_ms: u64,
    ) -> StorageResult<u64> {
        // Match `MemoryStore` error precedence: validate timestamp and payload bounds before
        // checking write-token existence.
        mailbox::check_positive_safe_int(now_ms)?;
        storage::rules::validate_mailbox_push_payload(header, content, carried_initial)?;
        if !self
            .with_store(|store| Ok(store.has_write_token(token_hash)))
            .map_err(sql_err)??
        {
            return Err(StorageErrorKind::WriteTokenRejected.into());
        }
        self.schedule_message_expiry(now_ms, client_message_id.is_some())
            .await
            .map_err(sql_err)?;
        let (sequence, inserted, revoked_tombstone_at) = self
            .with_store(|store| {
                Ok(store.push_v3_with_alarm(
                    token_hash,
                    header,
                    content,
                    carried_initial,
                    client_message_id,
                    now_ms,
                ))
            })
            .map_err(sql_err)??;
        if let Some(prune_at) = revoked_tombstone_at
            && let Err(e) = self.update_alarm(AlarmUpdate::PullEarlier(prune_at)).await
        {
            console_error!(
                "cannot schedule revoked peer_grants prune alarm after expiry reclaim: {e}"
            );
        }
        if inserted {
            self.notify(&Notification::message());
        }
        Ok(sequence)
    }

    async fn exec_fetch_signed_v3(
        &self,
        after_sequence: u64,
        limit: u32,
        max_size: u64,
        ack_up_to_sequence: u64,
        now_ms: u64,
    ) -> StorageResult<MailboxPageV3> {
        let prearmed_at = if ack_up_to_sequence > 0 {
            let candidate = self
                .with_store(|store| {
                    store.earliest_revoked_tombstone_for_ack(ack_up_to_sequence, now_ms)
                })
                .map_err(sql_err)?;
            if let Some(prune_at) = candidate {
                self.update_alarm(AlarmUpdate::PullEarlier(prune_at))
                    .await
                    .map_err(sql_err)?;
            }
            candidate
        } else {
            None
        };
        let (page, revoked_tombstone_at) = self
            .with_store(|store| {
                Ok(store.fetch_signed_v3_with_alarm(
                    after_sequence,
                    limit,
                    max_size,
                    ack_up_to_sequence,
                    now_ms,
                ))
            })
            .map_err(sql_err)??;
        if let Some(prune_at) = revoked_tombstone_at
            && prearmed_at.is_none_or(|armed| prune_at < armed)
            && let Err(e) = self.update_alarm(AlarmUpdate::PullEarlier(prune_at)).await
        {
            console_error!("cannot schedule revoked peer_grants prune alarm after fetch ACK: {e}");
        }
        Ok(page)
    }

    async fn exec_ack_messages_v3(&self, up_to_sequence: u64, now_ms: u64) -> StorageResult<u64> {
        let prearmed_at = self
            .with_store(|store| store.earliest_revoked_tombstone_for_ack(up_to_sequence, now_ms))
            .map_err(sql_err)?;
        if let Some(prune_at) = prearmed_at {
            self.update_alarm(AlarmUpdate::PullEarlier(prune_at))
                .await
                .map_err(sql_err)?;
        }
        let (deleted, revoked_tombstone_at) = self
            .with_store(|store| Ok(store.ack_messages_v3_with_alarm(up_to_sequence, Some(now_ms))))
            .map_err(sql_err)??;
        if let Some(prune_at) = revoked_tombstone_at
            && prearmed_at.is_none_or(|armed| prune_at < armed)
            && let Err(e) = self.update_alarm(AlarmUpdate::PullEarlier(prune_at)).await
        {
            console_error!("cannot schedule revoked peer_grants prune alarm after ACK: {e}");
        }
        Ok(deleted)
    }

    async fn exec_revoke_write_token_v3(
        &self,
        record: &RevokeWriteTokenV3Record,
        now_ms: u64,
    ) -> StorageResult<u32> {
        // Match `MemoryStore` error precedence: validate `now_ms` and `min_grant_version`, then
        // check account existence, then validate optional `target_through_version`.
        mailbox::check_positive_safe_int(now_ms)?;
        mailbox::check_positive_safe_int(record.min_grant_version)?;
        if !self
            .with_store(|store| store.has_identity_cert())
            .map_err(sql_err)?
        {
            return Err(StorageErrorKind::NotFound.into());
        }
        if record.token_hash.is_none() && record.target_through_version.is_some() {
            return Err(StorageErrorKind::InvalidArgument.into());
        }
        if let Some(target) = record.target_through_version {
            mailbox::check_positive_safe_int(target)?;
        }
        // Arm the revocation-tombstone cleanup alarm BEFORE committing the revocation.
        let prune_at = now_ms
            .saturating_add(REVOCATION_TOMBSTONE_TTL_MS)
            .saturating_add(1)
            .min(MAX_SAFE_INTEGER);
        self.update_alarm(AlarmUpdate::PullEarlier(prune_at))
            .await
            .map_err(sql_err)?;
        self.with_store(|store| Ok(store.revoke_write_token_v3(record, now_ms)))
            .map_err(sql_err)?
    }

    #[cfg_attr(not(any(test, feature = "conformance")), allow(dead_code))]
    async fn exec_check_and_record_ws_nonce(
        &self,
        replay_key: &WsReplayKey,
        timestamp: u64,
        skew_ms: u64,
        now_ms: u64,
    ) -> StorageResult<WsNonceOutcome> {
        let pre = self
            .with_store(
                |store| Ok(store.precheck_ws_replay(replay_key, timestamp, skew_ms, now_ms)),
            )
            .map_err(sql_err)??;
        if pre != WsNonceOutcome::Accepted {
            return Ok(pre);
        }
        let expires_at = ws::ws_replay_expiry(timestamp, skew_ms);
        self.update_alarm(AlarmUpdate::PullEarlier(expires_at.saturating_add(1)))
            .await
            .map_err(sql_err)?;
        self.with_store(|store| {
            Ok(store.check_and_record_ws_nonce(replay_key, timestamp, skew_ms, now_ms))
        })
        .map_err(sql_err)?
    }

    /// Serves a Connect v3 RPC directly inside this [`IdentityV3`] DO using [`HandshakeV3Server`]
    /// and [`MailboxV3Server`], executing all `SLH-DSA-SHA2-256f` / `ML-DSA-87` verification here
    /// under the DO's 30 s CPU budget.
    async fn handle_connect_v3(&self, mut req: rpc::ConnectV3) -> Result<ConnectReply> {
        let procedure = ProcedureV3::from(req.method);
        let expected_account_id = AccountId::from_bytes(req.account_id);
        let server_id = req.server_id.clone();
        let body = protocol::zeroizing_bytes(std::mem::take(&mut req.body));
        drop(req);

        let limits = MailboxV3Limits::default();
        let clock = Clock::new(|| Date::now().as_millis());
        let hs_store = DoStore {
            do_obj: self,
            expected_account_id,
            max_fetch_bytes: limits.max_fetch_bytes,
        };
        let mb_store = DoStore {
            do_obj: self,
            expected_account_id,
            max_fetch_bytes: limits.max_fetch_bytes,
        };
        let handshake = HandshakeV3Server::builder(hs_store)
            .server_id(server_id.clone())
            .clock(clock.clone())
            .cert_cache(self.cert_cache.clone())
            .gate(self.account_gate.clone())
            .build();
        let mailbox = MailboxV3Server::builder(mb_store)
            .server_id(server_id)
            .clock(clock)
            .limits(limits)
            .gate(self.account_gate.clone())
            .build();

        let response = connect::handle_v3(
            &handshake,
            &mailbox,
            procedure,
            Some(connect::CONTENT_TYPE),
            body,
        )
        .await;
        Ok(ConnectReply::from(response))
    }

    async fn serve(&self, call: IdentityCall) -> Result<Response> {
        match call {
            IdentityCall::ConnectV3(req) => {
                answer_rpc::<rpc::ConnectV3>(Box::pin(self.handle_connect_v3(req)).await)
            }
            #[cfg(any(test, feature = "conformance"))]
            IdentityCall::PublishV3(req) => answer_rpc::<rpc::PublishV3>(Ok(self
                .exec_publish_v3(*req.record, req.now_ms)
                .await
                .map_err(|e| e.kind().into()))),
            #[cfg(any(test, feature = "conformance"))]
            IdentityCall::RefillPrekeysV3(req) => answer_rpc::<rpc::RefillPrekeysV3>(Ok(self
                .with_store(|store| Ok(store.refill_prekeys_v3(req.record, req.now_ms)))?
                .map_err(|e| e.kind().into()))),
            #[cfg(any(test, feature = "conformance"))]
            IdentityCall::GetOwnStateV3(req) => answer_rpc::<rpc::GetOwnStateV3>(Ok(self
                .with_store(|store| Ok(store.get_own_state_v3(req.cert_seq, req.operation_id)))?
                .map_err(|e| e.kind().into()))),
            #[cfg(any(test, feature = "conformance"))]
            IdentityCall::GetIdentityCert(_) => answer_rpc::<rpc::GetIdentityCert>(Ok(self
                .with_store(|store| Ok(store.get_identity_cert()))?
                .map_err(|e| e.kind().into()))),
            #[cfg(any(test, feature = "conformance"))]
            IdentityCall::GetManifestV3(req) => answer_rpc::<rpc::GetManifestV3>(Ok(self
                .with_store(|store| {
                    Ok(store.get_manifest_v3(
                        req.known_cert_seq,
                        req.requested_cert_seq,
                        req.now_ms,
                    ))
                })?
                .map_err(|e| e.kind().into()))),
            #[cfg(any(test, feature = "conformance"))]
            IdentityCall::ClaimBundleV3(req) => answer_rpc::<rpc::ClaimBundleV3>(Ok(self
                .with_store(|store| {
                    Ok(store.claim_bundle_v3(req.account_id, req.known_cert_seq, req.now_ms))
                })?
                .map_err(|e| e.kind().into()))),
            #[cfg(any(test, feature = "conformance"))]
            IdentityCall::StoreInitialV3(req) => answer_rpc::<rpc::StoreInitialV3>(Ok(self
                .exec_store_initial_v3(*req.message, req.limit, req.now_ms)
                .await
                .map_err(|e| e.kind().into()))),
            #[cfg(any(test, feature = "conformance"))]
            IdentityCall::ListInitialMessagesV3(req) => {
                answer_rpc::<rpc::ListInitialMessagesV3>(Ok(self
                    .with_store(|store| {
                        Ok(store.list_initial_messages_v3(
                            req.recipient,
                            req.after_id,
                            req.max_bytes,
                            req.now_ms,
                        ))
                    })?
                    .map_err(|e| e.kind().into())))
            }
            #[cfg(any(test, feature = "conformance"))]
            IdentityCall::AckInitialMessagesV3(req) => {
                answer_rpc::<rpc::AckInitialMessagesV3>(Ok(self
                    .exec_ack_initial_messages_v3(&req.ids, req.now_ms)
                    .await
                    .map_err(|e| e.kind().into())))
            }
            #[cfg(any(test, feature = "conformance"))]
            IdentityCall::HandshakeSnapshotV3(req) => {
                answer_rpc::<rpc::HandshakeSnapshotV3>(Ok(self
                    .with_store(|store| Ok(store.handshake_snapshot_v3(req.now_ms)))?
                    .map_err(|e| e.kind().into())))
            }
            #[cfg(any(test, feature = "conformance"))]
            IdentityCall::PushV3(req) => {
                let token_hash: std::result::Result<WriteTokenHash, _> = req.token_hash.try_into();
                let reply = match token_hash {
                    Ok(hash) => self
                        .exec_push_v3(
                            &hash,
                            &req.header,
                            &req.content,
                            req.carried_initial.as_deref(),
                            req.client_message_id.as_ref(),
                            req.now_ms,
                        )
                        .await
                        .map_err(|e| e.kind().into()),
                    Err(_) => Err(StorageErrorKind::InvalidArgument.into()),
                };
                answer_rpc::<rpc::PushV3>(Ok(reply))
            }
            #[cfg(any(test, feature = "conformance"))]
            IdentityCall::FetchSignedV3(req) => answer_rpc::<rpc::FetchSignedV3>(Ok(self
                .exec_fetch_signed_v3(
                    req.after_sequence,
                    req.limit,
                    req.max_size,
                    req.ack_up_to_sequence,
                    Date::now().as_millis(),
                )
                .await
                .map_err(|e| e.kind().into()))),
            #[cfg(any(test, feature = "conformance"))]
            IdentityCall::AckMessagesV3(req) => answer_rpc::<rpc::AckMessagesV3>(Ok(self
                .exec_ack_messages_v3(req.up_to_sequence, Date::now().as_millis())
                .await
                .map_err(|e| e.kind().into()))),
            #[cfg(any(test, feature = "conformance"))]
            IdentityCall::RegisterWriteTokenV3(req) => {
                answer_rpc::<rpc::RegisterWriteTokenV3>(Ok(self
                    .with_store(|store| Ok(store.register_write_token_v3(&req.record, req.now_ms)))?
                    .map_err(|e| e.kind().into())))
            }
            #[cfg(any(test, feature = "conformance"))]
            IdentityCall::RevokeWriteTokenV3(req) => {
                answer_rpc::<rpc::RevokeWriteTokenV3>(Ok(self
                    .exec_revoke_write_token_v3(&req.record, req.now_ms)
                    .await
                    .map_err(|e| e.kind().into())))
            }
            #[cfg(any(test, feature = "conformance"))]
            IdentityCall::GetNotifyAuth(_) => answer_rpc::<rpc::GetNotifyAuth>(Ok(self
                .with_store(|store| Ok(store.get_notify_auth()))?
                .map_err(|e| e.kind().into()))),
            #[cfg(any(test, feature = "conformance"))]
            IdentityCall::CheckAndRecordWsNonce(req) => {
                let replay_key: std::result::Result<WsReplayKey, _> = req.replay_key.try_into();
                let reply = match replay_key {
                    Ok(key) => self
                        .exec_check_and_record_ws_nonce(
                            &key,
                            req.timestamp,
                            req.skew_ms,
                            req.now_ms,
                        )
                        .await
                        .map_err(|e| e.kind().into()),
                    Err(_) => Err(StorageErrorKind::InvalidArgument.into()),
                };
                answer_rpc::<rpc::CheckAndRecordWsNonce>(Ok(reply))
            }
        }
    }

    /// Arm the alarm before inserting an `inbox_v3` row (`enqueued_at + INBOX_TTL_MS`).
    async fn schedule_initial_expiry(&self, now: u64) -> Result<()> {
        let at = now
            .saturating_add(storage::INBOX_TTL_MS)
            .min(MAX_SAFE_INTEGER);
        self.update_alarm(AlarmUpdate::PullEarlier(at)).await
    }

    /// Arm the alarm before inserting a `mailbox_v3` row (`created_at + retention_ms + 1`).
    async fn schedule_message_expiry(&self, now: u64, with_tombstone: bool) -> Result<()> {
        let mut at = now
            .saturating_add(self.retention())
            .saturating_add(1)
            .min(MAX_SAFE_INTEGER);
        if with_tombstone {
            at = at.min(
                now.saturating_add(mailbox::DEDUP_TTL_MS)
                    .min(MAX_SAFE_INTEGER),
            );
        }
        self.update_alarm(AlarmUpdate::PullEarlier(at)).await
    }

    /// Updates the Durable Object alarm according to `update`.
    pub(super) async fn update_alarm(&self, update: AlarmUpdate) -> Result<()> {
        let storage = self.state.storage();
        match update {
            AlarmUpdate::PullEarlier(_) => {
                let existing = storage.get_alarm().await?;
                if let Some(target) = resolve_alarm_update(update, existing, None) {
                    storage.set_alarm(alarm_at(target)).await?;
                }
                Ok(())
            }
            AlarmUpdate::Recompute {
                socket_at,
                overdue_dedup_rearm,
            } => {
                let earliest = self.with_store(|store| {
                    store.compute_earliest_deadline_with_dedup_rearm(socket_at, overdue_dedup_rearm)
                })?;
                if let Some(target) = resolve_alarm_update(update, None, earliest) {
                    storage.set_alarm(alarm_at(target)).await?;
                }
                Ok(())
            }
        }
    }
}

#[cfg(all(test, not(target_arch = "wasm32")))]
pub(super) struct TestIdentity {
    pub(super) sql: crate::objects::sql::TestSql,
    pub(super) cache: SchemaCache,
    pub(super) retention_ms: u64,
}

#[cfg(all(test, not(target_arch = "wasm32")))]
impl TestIdentity {
    pub(super) fn new(retention_ms: u64) -> Self {
        Self {
            sql: crate::objects::sql::TestSql::in_memory(),
            cache: SchemaCache::default(),
            retention_ms,
        }
    }

    pub(super) fn store(&self) -> IdentityStore<'_, crate::objects::sql::TestSql> {
        IdentityStore::new(&self.sql, &self.cache, self.retention_ms)
    }

    pub(super) fn store_with_cache<'a>(
        &'a self,
        cache: &'a SchemaCache,
    ) -> IdentityStore<'a, crate::objects::sql::TestSql> {
        IdentityStore::new(&self.sql, cache, self.retention_ms)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn alarm_update_pull_earlier_only_reschedules_when_sooner_or_unset() {
        assert_eq!(
            resolve_alarm_update(AlarmUpdate::PullEarlier(5_000), None, None),
            Some(5_000)
        );
        assert_eq!(
            resolve_alarm_update(AlarmUpdate::PullEarlier(5_000), Some(10_000), None),
            Some(5_000)
        );
        assert_eq!(
            resolve_alarm_update(AlarmUpdate::PullEarlier(10_000), Some(10_000), None),
            None
        );
        assert_eq!(
            resolve_alarm_update(AlarmUpdate::PullEarlier(15_000), Some(10_000), None),
            None
        );
    }

    #[test]
    fn alarm_update_recompute_uses_earliest_computed_deadline() {
        assert_eq!(
            resolve_alarm_update(
                AlarmUpdate::Recompute {
                    socket_at: None,
                    overdue_dedup_rearm: None,
                },
                Some(1_000),
                Some(20_000)
            ),
            Some(20_000)
        );
        assert_eq!(
            resolve_alarm_update(
                AlarmUpdate::Recompute {
                    socket_at: None,
                    overdue_dedup_rearm: None,
                },
                Some(1_000),
                None
            ),
            None
        );
    }

    #[test]
    fn fallback_retry_alarm_preserves_earliest_future_socket_or_db_deadline() {
        let now = 100_000;
        let retry_at = now + RETRY_ALARM;
        assert_eq!(fallback_retry_alarm(now, None, None), retry_at);
        // Earlier future socket deadline wins over hourly retry.
        assert_eq!(
            fallback_retry_alarm(now, Some(now + 15_000), Some(now + 60_000)),
            now + 15_000
        );
        // Earlier future DB deadline wins over hourly retry and later socket.
        assert_eq!(
            fallback_retry_alarm(now, Some(now + 60_000), Some(now + 5_000)),
            now + 5_000
        );
        // Already-overdue (`<= now`) DB rows do not cause a tight spin loop.
        assert_eq!(fallback_retry_alarm(now, None, Some(now)), retry_at);
        assert_eq!(
            fallback_retry_alarm(now, Some(now + 30_000), Some(now - 5_000)),
            now + 30_000
        );
    }

    #[cfg(not(target_arch = "wasm32"))]
    mod native_sqlite_tests {
        use pq_identity::{
            DEFAULT_CERT_TTL_MS, DelegationCert, ML_KEM_1024_EK_LENGTH, OP_PUBLIC_KEY_LENGTH,
            OP_SIGNATURE_LENGTH, OpSignature, ROOT_PUBLIC_KEY_LENGTH, ROOT_SIGNATURE_LENGTH,
            RootPublicKey, spk_id,
        };
        use storage::{
            Bytes, PublishV3Record, PublishV3Status, RegisterWriteTokenV3Record,
            RevokeWriteTokenV3Record, SpkPublishV3, StoredCapabilityManifestV3, StoredSpkV3,
            V3_PROTOCOL_VERSION, hash_write_token,
        };

        use super::*;

        #[test]
        fn compute_earliest_deadline_tracks_messages_superseded_certs_tombstones_ws_and_sockets() {
            let retention = 100_000;
            let env = TestIdentity::new(retention);
            let store = env.store();

            assert_eq!(store.compute_earliest_deadline(None).unwrap(), None);
            assert!(!store.has_tables().unwrap());

            let now = 1_750_000_000_000;
            let root = RootPublicKey::from_bytes([0x11; ROOT_PUBLIC_KEY_LENGTH]);
            let bob = root.account_id();
            let ek = Bytes::from(vec![0x22; ML_KEM_1024_EK_LENGTH]);
            let spk = StoredSpkV3 {
                generation: 1,
                spk_id: spk_id(&ek).unwrap(),
                spk_ek: ek,
                spk_sig: OpSignature::from_slice(&vec![0x33; OP_SIGNATURE_LENGTH]).unwrap(),
            };
            let cert1 = DelegationCert::from_raw_parts(
                V3_PROTOCOL_VERSION,
                root.as_bytes(),
                &vec![0x11; OP_PUBLIC_KEY_LENGTH],
                &vec![0x01; pq_identity::IK_KEM_PUBLIC_KEY_LENGTH],
                1,
                now,
                now + DEFAULT_CERT_TTL_MS,
                &vec![0x44; ROOT_SIGNATURE_LENGTH],
            )
            .unwrap();
            let manifest1 = StoredCapabilityManifestV3 {
                version: V3_PROTOCOL_VERSION,
                audience: "relay.example".into(),
                account_id: bob,
                cert_seq: 1,
                manifest_seq: 1,
                generation: 1,
                issued_at: now,
                expires_at: now + DEFAULT_CERT_TTL_MS,
                spk_id: spk.spk_id,
                signature: spk.spk_sig.clone(),
                manifest_blob: Bytes::from_static(b"m1"),
            };
            assert!(matches!(store
                    .publish_v3(
                        PublishV3Record {
                            mutation:storage::testing::test_mutation(0,0,0),
                            cert: cert1.clone(),
                            manifest: manifest1.clone(),
                            spk_update: SpkPublishV3::Install {
                                spk: spk.clone(),
                                initial_opk_batch: None,
                            },
                            compromise_revoke: false,
                            notify_key: [0xA1; 32].into(),
                            timestamp: now,
                        },
                        now,
                    )
                    .unwrap(), PublishV3Status::Stored(receipt) if receipt.notify_key_gen == 1 && receipt.cert_digest.as_ref() == cert1.cert_digest()));

            // Rotate cert1 -> cert2 so superseded_certs gets a 35-day deadline!
            let rot = now + 5_000;
            let cert2 = DelegationCert::from_raw_parts(
                V3_PROTOCOL_VERSION,
                root.as_bytes(),
                &vec![0x12; OP_PUBLIC_KEY_LENGTH],
                &vec![0x02; pq_identity::IK_KEM_PUBLIC_KEY_LENGTH],
                2,
                rot,
                rot + DEFAULT_CERT_TTL_MS,
                &vec![0x45; ROOT_SIGNATURE_LENGTH],
            )
            .unwrap();
            let mut manifest2 = manifest1;
            manifest2.cert_seq = 2;
            manifest2.manifest_seq = 2;
            assert!(matches!(store
                    .publish_v3(
                        PublishV3Record {
                            mutation:storage::testing::test_mutation(1,1,0),
                            cert: cert2.clone(),
                            manifest: manifest2,
                            spk_update: SpkPublishV3::KeepAndResign {
                                spk_sig: spk.spk_sig,
                                batch_resignatures: vec![],
                            },
                            compromise_revoke: false,
                            notify_key: [0xA2; 32].into(),
                            timestamp: rot,
                        },
                        rot,
                    )
                    .unwrap(), PublishV3Status::Stored(receipt) if receipt.notify_key_gen == 2 && receipt.cert_digest.as_ref() == cert2.cert_digest()));
            assert_eq!(
                store.compute_earliest_deadline(None).unwrap(),
                Some(rot + SUPERSEDED_CERT_RETENTION_MS)
            );

            // Inline message at t = rot + 1_000 -> deadline rot + 1_000 + retention + 1 (beats 35d).
            let slot = [0xA0; 32];
            let token_hash = hash_write_token(&[0xA1; 32]);
            store
                .register_write_token_v3(
                    &RegisterWriteTokenV3Record {
                        recipient: bob,
                        peer_slot_id: slot,
                        token_hash,
                        grant_version: 1,
                        pin_active: true,
                        timestamp: rot + 1_000,
                    },
                    rot + 1_000,
                )
                .unwrap();
            assert_eq!(
                store
                    .push_v3(&token_hash, b"hdr", b"body", None, None, rot + 1_000)
                    .unwrap(),
                (1, true)
            );
            assert_eq!(
                store.compute_earliest_deadline(None).unwrap(),
                Some(rot + 1_000 + retention + 1)
            );

            // Socket deadline beats message expiry when sooner.
            assert_eq!(
                store.compute_earliest_deadline(Some(rot + 50_000)).unwrap(),
                Some(rot + 50_000)
            );

            // Expire message -> falls back to 35-day superseded_certs deadline.
            store
                .expire_messages_and_initials(rot + 1_000 + retention + 1)
                .unwrap();
            assert_eq!(
                store.compute_earliest_deadline(None).unwrap(),
                Some(rot + SUPERSEDED_CERT_RETENTION_MS)
            );

            // Prune superseded_certs at 35 days -> deadline clears!
            store
                .prune_expired_superseded_certs(rot + SUPERSEDED_CERT_RETENTION_MS)
                .unwrap();
            assert_eq!(store.compute_earliest_deadline(None).unwrap(), None);

            // Revoke grant -> tombstone deadline = revoked_at + REVOCATION_TOMBSTONE_TTL_MS + 1.
            let rev_at = rot + 20_000;
            store
                .revoke_write_token_v3(
                    &RevokeWriteTokenV3Record {
                        target_through_version: None,
                        recipient: bob,
                        peer_slot_id: slot,
                        token_hash: None,
                        min_grant_version: 2,
                    },
                    rev_at,
                )
                .unwrap();
            assert_eq!(
                store.compute_earliest_deadline(None).unwrap(),
                Some(rev_at + REVOCATION_TOMBSTONE_TTL_MS + 1)
            );
            store
                .prune_expired_peer_grants(rev_at + REVOCATION_TOMBSTONE_TTL_MS + 1)
                .unwrap();
            assert_eq!(store.compute_earliest_deadline(None).unwrap(), None);

            // Recovery future-deadline query must ignore overdue rows instead of letting them
            // mask an upcoming future deadline.
            let recovery_now = rev_at + 100_000;
            env.sql
                .exec(
                    "INSERT INTO dedup (token_hash, client_message_id, sequence, created_at, expires_at) \
                     VALUES (?, ?, 1, ?, ?)",
                    params![
                        token_hash.as_slice(),
                        [0x11u8; 16].as_slice(),
                        recovery_now - 50_000,
                        recovery_now - 10_000
                    ]
                    .unwrap(),
                )
                .unwrap();
            env.sql
                .exec(
                    "INSERT INTO dedup (token_hash, client_message_id, sequence, created_at, expires_at) \
                     VALUES (?, ?, 2, ?, ?)",
                    params![
                        token_hash.as_slice(),
                        [0x22u8; 16].as_slice(),
                        recovery_now,
                        recovery_now + 5_000
                    ]
                    .unwrap(),
                )
                .unwrap();
            assert_eq!(
                store
                    .compute_earliest_future_deadline(recovery_now)
                    .unwrap(),
                Some(recovery_now + 5_000)
            );
            assert_eq!(
                fallback_retry_alarm(
                    recovery_now,
                    None,
                    store
                        .compute_earliest_future_deadline(recovery_now)
                        .unwrap()
                ),
                recovery_now + 5_000
            );
        }
    }
}
