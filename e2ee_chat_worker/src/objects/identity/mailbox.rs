//! Pure-PQC v3 unified sealed-sender-lite mailbox queue (`mailbox_v3`), recipient-versioned
//! 64-byte `SHA-512` write-token grants, O(1) quotas charging full `carried_initial` bytes,
//! monotonic prefix ACK, and `token_hash`-keyed deduplication (zero R2 dependency).

use std::collections::{HashMap, HashSet};

use storage::{
    Error as StorageError, ErrorKind as StorageErrorKind, MAILBOX_DEDUP_TTL_MS,
    MAX_AUTHORIZED_PEERS, MAX_CLOCK_SKEW_MS, MAX_GRANTS_PER_PEER, MAX_QUEUE_BYTES,
    MAX_QUEUE_MESSAGES, MAX_RECIPIENT_BYTES, MAX_RECIPIENT_MESSAGES, MAX_SAFE_INTEGER,
    MIN_FETCH_BYTES, MailboxPageV3, REVOCATION_TOMBSTONE_TTL_MS, RegisterWriteTokenV3Record,
    Result as StorageResult, RevokeWriteTokenV3Record, StoredMessageV3, WriteTokenHash,
};
use subtle::ConstantTimeEq;
use worker::Result as WorkerResult;

use super::{IdentityStore, rows::*, sql_err};
use crate::objects::sql::{Blob, SqlExec, checked_integer, params};

pub(super) const DEDUP_TTL_MS: u64 = MAILBOX_DEDUP_TTL_MS;
pub(super) const MAX_DEDUP_TOMBSTONES_PER_TOKEN: u64 = 4096;
/// Maximum expired `dedup` rows deleted in a single DO alarm invocation.
pub(super) const DEDUP_EXPIRE_BATCH_LIMIT: u64 = 512;
/// Maximum distinct expired token buckets pruned across tokens during a single `PushV3`, matching
/// `MemoryStore::sweep_dedup`'s per-push bucket budget while bounding each bucket by
/// `MAX_DEDUP_TOMBSTONES_PER_TOKEN`.
const DEDUP_PUSH_SWEEP_TOKEN_LIMIT: usize = 8;
/// Maximum distinct peers updated per batched `apply_deleted_usage` SQL round trip.
const PEER_DELETE_BATCH_SIZE: usize = 64;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct MailboxQuotaSnapshot {
    peer_message_count: u64,
    peer_bytes: u64,
    recipient_message_count: u64,
    recipient_bytes: u64,
}

fn within_mailbox_quotas(snapshot: MailboxQuotaSnapshot, incoming_bytes: u64) -> bool {
    snapshot.peer_message_count < MAX_QUEUE_MESSAGES as u64
        && snapshot.peer_bytes.saturating_add(incoming_bytes) <= MAX_QUEUE_BYTES
        && snapshot.recipient_message_count < MAX_RECIPIENT_MESSAGES as u64
        && snapshot.recipient_bytes.saturating_add(incoming_bytes) <= MAX_RECIPIENT_BYTES
}

pub(super) fn check_safe_int(value: u64) -> StorageResult<()> {
    if value > MAX_SAFE_INTEGER {
        return Err(StorageErrorKind::InvalidArgument.into());
    }
    Ok(())
}

pub(super) fn check_positive_safe_int(value: u64) -> StorageResult<()> {
    if value == 0 || value > MAX_SAFE_INTEGER {
        return Err(StorageErrorKind::InvalidArgument.into());
    }
    Ok(())
}

fn encode_hex_blob_list(blobs: &[&[u8]]) -> WorkerResult<String> {
    let encoded: Vec<String> = blobs.iter().map(|b| crate::hex(b)).collect();
    serde_json::to_string(&encoded).map_err(|e| worker::Error::RustError(e.to_string()))
}

fn encode_peer_delta_batch(batch: &[(Vec<u8>, u64, u64)]) -> WorkerResult<String> {
    let encoded: Vec<(String, u64, u64)> = batch
        .iter()
        .map(|(peer_slot_id, count, bytes)| (crate::hex(peer_slot_id), *count, *bytes))
        .collect();
    serde_json::to_string(&encoded).map_err(|e| worker::Error::RustError(e.to_string()))
}

/// Production SQL for ACK alarm preflight (`L1`), shared with the `EXPLAIN QUERY PLAN` test so
/// plan verification always targets the exact query executed at runtime (`Round 8h DR #7`).
const ACK_ALARM_PREFLIGHT_SQL: &str = "SELECT min(pg.revoked_at) AS oldest \
     FROM peer_grants pg \
     WHERE pg.revoked_at > 0 \
       AND pg.revoked_at >= ? \
       AND pg.message_count > 0 \
       AND NOT EXISTS ( \
           SELECT 1 FROM write_tokens w WHERE w.peer_slot_id = pg.peer_slot_id \
       ) \
       AND NOT EXISTS ( \
           SELECT 1 FROM mailbox_v3 m \
           WHERE m.peer_slot_id = pg.peer_slot_id AND m.sequence > ? \
       )";

/// Return value of [`apply_deleted_usage`] and [`ack_messages_sql`]:
/// `(deleted_count, earliest_revoked_tombstone_at, verified_post_delete_stats)`.
pub(super) type DeletedUsageOutcome = (u64, Option<u64>, Option<(u64, u64)>);

/// Decrements `peer_grants.{message_count, total_bytes}` and `recipient_stats.{message_count,
/// total_bytes}` after rows are deleted from `mailbox_v3` (by prefix ACK or retention expiry),
/// preserving `recipient_stats.last_sequence` monotonically.
///
/// Fails closed with `StorageErrorKind::Corrupt` (triggering transaction rollback) if any deleted
/// row's persisted `bytes` is negative or disagrees with its actual payload length, if any matching
/// `peer_grants` or `recipient_stats` row is missing or has understated counters, if a zeroed
/// counter leaves non-zero bytes or remaining queued rows behind, or if residual recipient counters
/// disagree with either the warm verified expectation or the full `mailbox_v3` aggregate.
///
/// Peer updates and residual checks execute in bounded set-based SQL batches (`PEER_DELETE_BATCH_SIZE`)
/// so large multi-peer ACKs scale with batch count rather than peer count.
///
/// Returns `(deleted_count, earliest_revoked_tombstone_at, verified_post_delete_stats)`.
pub(super) fn apply_deleted_usage<S: SqlExec>(
    sql: &S,
    deleted: Vec<DeletedPeerBytesRow>,
    now_ms: Option<u64>,
    expected_before: Option<(u64, u64)>,
) -> WorkerResult<StorageResult<DeletedUsageOutcome>> {
    #[derive(serde::Deserialize)]
    struct PeerAfterDeleteRow {
        peer_slot_id: Blob,
        message_count: i64,
        total_bytes: i64,
        revoked_at: i64,
    }

    #[derive(serde::Deserialize)]
    struct PeerSlotRow {
        peer_slot_id: Blob,
    }

    #[derive(serde::Deserialize)]
    struct PeerResidualRow {
        peer_slot_id: Blob,
        message_count: i64,
        sum_bytes: i64,
        sum_actual_bytes: i64,
    }

    #[derive(serde::Deserialize)]
    struct StatsAfterDeleteRow {
        message_count: i64,
        total_bytes: i64,
    }

    #[derive(serde::Deserialize)]
    struct RecipientResidualRow {
        message_count: i64,
        sum_bytes: i64,
        sum_actual_bytes: i64,
    }

    if deleted.is_empty() {
        return Ok(Ok((0, None, None)));
    }
    let total_count = deleted.len() as u64;
    let mut total_bytes = 0u64;
    let mut by_peer: HashMap<Vec<u8>, (u64, u64)> = HashMap::new();
    for row in deleted {
        let (Ok(bytes), Ok(actual_bytes)) =
            (u64::try_from(row.bytes), u64::try_from(row.actual_bytes))
        else {
            return Ok(Err(StorageError::new(
                StorageErrorKind::Corrupt,
                format!(
                    "corrupt stored mailbox negative bytes: recorded {}, actual {}",
                    row.bytes, row.actual_bytes
                ),
            )));
        };
        if bytes != actual_bytes {
            return Ok(Err(StorageError::new(
                StorageErrorKind::Corrupt,
                format!(
                    "corrupt stored mailbox bytes mismatch: recorded {bytes}, actual {actual_bytes}"
                ),
            )));
        }
        let Some(next_total) = total_bytes.checked_add(bytes) else {
            return Ok(Err(StorageError::new(
                StorageErrorKind::Corrupt,
                "deleted mailbox byte total overflow",
            )));
        };
        total_bytes = next_total;
        let entry = by_peer.entry(row.peer_slot_id.into_vec()).or_insert((0, 0));
        let Some(next_peer_bytes) = entry.1.checked_add(bytes) else {
            return Ok(Err(StorageError::new(
                StorageErrorKind::Corrupt,
                "deleted peer mailbox byte total overflow",
            )));
        };
        entry.0 = entry.0.saturating_add(1);
        entry.1 = next_peer_bytes;
    }
    let peer_deltas: Vec<(Vec<u8>, u64, u64)> = by_peer
        .into_iter()
        .map(|(peer_slot_id, (count, bytes))| (peer_slot_id, count, bytes))
        .collect();

    let mut earliest_revoked_prune: Option<u64> = None;
    for batch in peer_deltas.chunks(PEER_DELETE_BATCH_SIZE) {
        let batch_json = encode_peer_delta_batch(batch)?;
        let updated_peers: Vec<PeerAfterDeleteRow> = sql.query(
            "WITH deltas(peer_slot_id, delta_count, delta_bytes) AS ( \
                 SELECT \
                     unhex(json_extract(value, '$[0]')), \
                     CAST(json_extract(value, '$[1]') AS INTEGER), \
                     CAST(json_extract(value, '$[2]') AS INTEGER) \
                 FROM json_each(?) \
             ) \
             UPDATE peer_grants \
             SET message_count = peer_grants.message_count - deltas.delta_count, \
                 total_bytes = peer_grants.total_bytes - deltas.delta_bytes \
             FROM deltas \
             WHERE peer_grants.peer_slot_id = deltas.peer_slot_id \
               AND peer_grants.message_count >= deltas.delta_count \
               AND peer_grants.total_bytes >= deltas.delta_bytes \
             RETURNING peer_grants.peer_slot_id, \
                       peer_grants.message_count, \
                       peer_grants.total_bytes, \
                       peer_grants.revoked_at",
            params![batch_json.as_str()]?,
        )?;
        if updated_peers.len() != batch.len() {
            return Ok(Err(StorageError::new(
                StorageErrorKind::Corrupt,
                "inconsistent peer_grants mailbox counters",
            )));
        }

        let mut zero_count_peers: Vec<Vec<u8>> = Vec::new();
        let mut nonempty_peers: HashMap<Vec<u8>, (u64, u64)> = HashMap::new();
        let mut emptied_revoked_peers: Vec<(Vec<u8>, u64)> = Vec::new();

        for peer in updated_peers {
            let (Ok(message_count), Ok(peer_total_bytes), Ok(revoked_at)) = (
                u64::try_from(peer.message_count),
                u64::try_from(peer.total_bytes),
                u64::try_from(peer.revoked_at),
            ) else {
                return Ok(Err(StorageError::new(
                    StorageErrorKind::Corrupt,
                    "negative peer_grants mailbox counters after deletion",
                )));
            };
            let peer_slot_id = peer.peer_slot_id.into_vec();
            if message_count == 0 {
                if peer_total_bytes != 0 {
                    return Ok(Err(StorageError::new(
                        StorageErrorKind::Corrupt,
                        "inconsistent peer_grants mailbox counters after deletion",
                    )));
                }
                if revoked_at > 0 {
                    emptied_revoked_peers.push((peer_slot_id.clone(), revoked_at));
                }
                zero_count_peers.push(peer_slot_id);
            } else {
                nonempty_peers.insert(peer_slot_id, (message_count, peer_total_bytes));
            }
        }

        if !zero_count_peers.is_empty() {
            let refs: Vec<&[u8]> = zero_count_peers.iter().map(Vec::as_slice).collect();
            let peers_json = encode_hex_blob_list(&refs)?;
            let has_remaining = sql
                .query_opt::<CountRow>(
                    "SELECT 1 AS count FROM mailbox_v3 \
                     WHERE peer_slot_id IN (SELECT unhex(value) FROM json_each(?)) \
                     LIMIT 1",
                    params![peers_json.as_str()]?,
                )?
                .is_some();
            if has_remaining {
                return Ok(Err(StorageError::new(
                    StorageErrorKind::Corrupt,
                    "inconsistent peer_grants mailbox counters after deletion",
                )));
            }
        }

        if !nonempty_peers.is_empty() {
            let refs: Vec<&[u8]> = nonempty_peers.keys().map(Vec::as_slice).collect();
            let peers_json = encode_hex_blob_list(&refs)?;
            let residuals: Vec<PeerResidualRow> = sql.query(
                "SELECT \
                     peer_slot_id, \
                     count(*) AS message_count, \
                     coalesce(sum(bytes), 0) AS sum_bytes, \
                     coalesce(sum(length(header) + length(content) + coalesce(length(carried_initial), 0)), 0) AS sum_actual_bytes \
                 FROM mailbox_v3 \
                 WHERE peer_slot_id IN (SELECT unhex(value) FROM json_each(?)) \
                 GROUP BY peer_slot_id",
                params![peers_json.as_str()]?,
            )?;
            if residuals.len() != nonempty_peers.len() {
                return Ok(Err(StorageError::new(
                    StorageErrorKind::Corrupt,
                    "inconsistent peer_grants residual mailbox counters after deletion",
                )));
            }
            for residual in residuals {
                let Some(&(expected_count, expected_bytes)) =
                    nonempty_peers.get(residual.peer_slot_id.as_ref())
                else {
                    return Ok(Err(StorageError::new(
                        StorageErrorKind::Corrupt,
                        "unexpected peer_grants residual row after deletion",
                    )));
                };
                let (Ok(actual_count), Ok(sum_bytes), Ok(sum_actual_bytes)) = (
                    u64::try_from(residual.message_count),
                    u64::try_from(residual.sum_bytes),
                    u64::try_from(residual.sum_actual_bytes),
                ) else {
                    return Ok(Err(StorageError::new(
                        StorageErrorKind::Corrupt,
                        "negative residual mailbox counters after deletion",
                    )));
                };
                if actual_count != expected_count
                    || sum_bytes != expected_bytes
                    || sum_actual_bytes != expected_bytes
                {
                    return Ok(Err(StorageError::new(
                        StorageErrorKind::Corrupt,
                        "inconsistent peer_grants byte aggregate after partial deletion",
                    )));
                }
            }
        }

        if !emptied_revoked_peers.is_empty() {
            let refs: Vec<&[u8]> = emptied_revoked_peers
                .iter()
                .map(|(peer_slot_id, _)| peer_slot_id.as_slice())
                .collect();
            let peers_json = encode_hex_blob_list(&refs)?;
            let live_token_peers: HashSet<Vec<u8>> = sql
                .query::<PeerSlotRow>(
                    "SELECT DISTINCT peer_slot_id FROM write_tokens \
                     WHERE peer_slot_id IN (SELECT unhex(value) FROM json_each(?))",
                    params![peers_json.as_str()]?,
                )?
                .into_iter()
                .map(|row| row.peer_slot_id.into_vec())
                .collect();

            let mut due_revoked_to_delete: Vec<Vec<u8>> = Vec::new();
            for (peer_slot_id, revoked_at) in emptied_revoked_peers {
                if live_token_peers.contains(&peer_slot_id) {
                    continue;
                }
                if now_ms.is_some_and(|now| {
                    now > REVOCATION_TOMBSTONE_TTL_MS
                        && revoked_at < now - REVOCATION_TOMBSTONE_TTL_MS
                }) {
                    due_revoked_to_delete.push(peer_slot_id);
                } else {
                    let prune_at = revoked_at
                        .saturating_add(REVOCATION_TOMBSTONE_TTL_MS)
                        .saturating_add(1)
                        .min(MAX_SAFE_INTEGER);
                    earliest_revoked_prune =
                        Some(earliest_revoked_prune.map_or(prune_at, |cur| cur.min(prune_at)));
                }
            }
            if !due_revoked_to_delete.is_empty() {
                let delete_refs: Vec<&[u8]> =
                    due_revoked_to_delete.iter().map(Vec::as_slice).collect();
                let delete_json = encode_hex_blob_list(&delete_refs)?;
                sql.exec(
                    "DELETE FROM peer_grants \
                     WHERE peer_slot_id IN (SELECT unhex(value) FROM json_each(?))",
                    params![delete_json.as_str()]?,
                )?;
            }
        }
    }

    let Some(updated_stats) = sql.query_opt::<StatsAfterDeleteRow>(
        "UPDATE recipient_stats \
         SET message_count = message_count - ?, \
             total_bytes = total_bytes - ? \
         WHERE only = 0 \
           AND message_count >= ? \
           AND total_bytes >= ? \
         RETURNING message_count, total_bytes",
        params![total_count, total_bytes, total_count, total_bytes]?,
    )?
    else {
        return Ok(Err(StorageError::new(
            StorageErrorKind::Corrupt,
            "inconsistent recipient_stats mailbox counters",
        )));
    };
    let (Ok(stats_count), Ok(stats_bytes)) = (
        u64::try_from(updated_stats.message_count),
        u64::try_from(updated_stats.total_bytes),
    ) else {
        return Ok(Err(StorageError::new(
            StorageErrorKind::Corrupt,
            "negative recipient_stats mailbox counters after deletion",
        )));
    };
    if stats_count == 0 {
        let has_remaining = sql
            .query_opt::<CountRow>("SELECT 1 AS count FROM mailbox_v3 LIMIT 1", vec![])?
            .is_some();
        let expected_matches = expected_before.is_none_or(|(exp_c, exp_b)| {
            exp_c.checked_sub(total_count) == Some(0) && exp_b.checked_sub(total_bytes) == Some(0)
        });
        if stats_bytes != 0 || has_remaining || !expected_matches {
            return Ok(Err(StorageError::new(
                StorageErrorKind::Corrupt,
                "inconsistent recipient_stats mailbox counters after deletion",
            )));
        }
    } else {
        let warm_matches = expected_before.is_some_and(|(exp_c, exp_b)| {
            exp_c.checked_sub(total_count) == Some(stats_count)
                && exp_b.checked_sub(total_bytes) == Some(stats_bytes)
        });
        if !warm_matches {
            let residual: RecipientResidualRow = sql.query_one(
                "SELECT \
                     count(*) AS message_count, \
                     coalesce(sum(bytes), 0) AS sum_bytes, \
                     coalesce(sum(length(header) + length(content) + coalesce(length(carried_initial), 0)), 0) AS sum_actual_bytes \
                 FROM mailbox_v3",
                vec![],
            )?;
            let (Ok(actual_count), Ok(sum_bytes), Ok(sum_actual_bytes)) = (
                u64::try_from(residual.message_count),
                u64::try_from(residual.sum_bytes),
                u64::try_from(residual.sum_actual_bytes),
            ) else {
                return Ok(Err(StorageError::new(
                    StorageErrorKind::Corrupt,
                    "negative recipient_stats residual mailbox counters after deletion",
                )));
            };
            if actual_count != stats_count
                || sum_bytes != stats_bytes
                || sum_actual_bytes != stats_bytes
            {
                return Ok(Err(StorageError::new(
                    StorageErrorKind::Corrupt,
                    "inconsistent recipient_stats byte aggregate after partial deletion",
                )));
            }
        }
    }
    Ok(Ok((
        total_count,
        earliest_revoked_prune,
        Some((stats_count, stats_bytes)),
    )))
}

/// Prunes empty revoked `peer_grants` tombstones once
/// `revoked_at + REVOCATION_TOMBSTONE_TTL_MS < now_ms`.
pub(super) fn prune_expired_peer_grants_sql<S: SqlExec>(sql: &S, now_ms: u64) -> WorkerResult<()> {
    if now_ms <= REVOCATION_TOMBSTONE_TTL_MS {
        return Ok(());
    }
    let cutoff = now_ms - REVOCATION_TOMBSTONE_TTL_MS;
    sql.exec(
        "DELETE FROM peer_grants \
         WHERE revoked_at > 0 \
           AND revoked_at < ? \
           AND message_count = 0 \
           AND NOT EXISTS ( \
               SELECT 1 FROM write_tokens w WHERE w.peer_slot_id = peer_grants.peer_slot_id \
           )",
        params![cutoff]?,
    )
}

fn ack_messages_sql<S: SqlExec>(
    sql: &S,
    up_to_sequence: u64,
    now_ms: Option<u64>,
    expected_before: Option<(u64, u64)>,
) -> WorkerResult<StorageResult<DeletedUsageOutcome>> {
    if up_to_sequence == 0 || up_to_sequence > MAX_SAFE_INTEGER {
        return Ok(Err(StorageErrorKind::InvalidArgument.into()));
    }
    let last_sequence = sql
        .query_opt::<LastSequenceRow>(
            "SELECT last_sequence FROM recipient_stats WHERE only = 0",
            vec![],
        )?
        .map_or(0, |row| row.last_sequence);
    if up_to_sequence > last_sequence {
        return Ok(Err(StorageErrorKind::InvalidArgument.into()));
    }
    let deleted: Vec<DeletedPeerBytesRow> = sql.query(
        "DELETE FROM mailbox_v3 WHERE sequence <= ? \
         RETURNING peer_slot_id, bytes, \
                   (length(header) + length(content) + coalesce(length(carried_initial), 0)) AS actual_bytes",
        params![up_to_sequence]?,
    )?;
    apply_deleted_usage(sql, deleted, now_ms, expected_before)
}

impl<S: SqlExec> IdentityStore<'_, S> {
    /// Returns `true` iff the identity's tables exist and `token_hash` matches a live grant
    /// (constant-time comparison). Used before arming expiry alarms so rejected `PushV3` calls
    /// never schedule alarms on idle recipients.
    pub(super) fn has_write_token(&self, token_hash: &WriteTokenHash) -> StorageResult<bool> {
        if !self.has_tables().map_err(sql_err)? {
            return Ok(false);
        }
        let Some(row) = self
            .sql
            .query_opt::<WriteTokenAuthRow>(
                "SELECT token_hash, peer_slot_id, grant_version \
                 FROM write_tokens WHERE token_hash = ?",
                params![token_hash.as_slice()].map_err(sql_err)?,
            )
            .map_err(sql_err)?
        else {
            return Ok(false);
        };
        if !bool::from(row.token_hash.as_ref().ct_eq(token_hash.as_slice())) {
            return Ok(false);
        }
        let Some(raw_peer) = self
            .sql
            .query_opt::<PeerGrantRow>(
                "SELECT max_version, revoked_below_version, active_token_hash, \
                 message_count, total_bytes \
                 FROM peer_grants WHERE peer_slot_id = ?",
                params![row.peer_slot_id.as_ref()].map_err(sql_err)?,
            )
            .map_err(sql_err)?
        else {
            return Ok(false);
        };
        let peer = raw_peer.try_into_valid()?;
        Ok(row.grant_version > peer.revoked_below_version)
    }

    /// Read-only pre-check predicting the earliest not-yet-due revoked `peer_grants` tombstone
    /// prune deadline that an ACK through `up_to_sequence` would unlock, so the DO alarm can be
    /// armed BEFORE mutating `mailbox_v3`.
    pub(super) fn earliest_revoked_tombstone_for_ack(
        &self,
        up_to_sequence: u64,
        now_ms: u64,
    ) -> WorkerResult<Option<u64>> {
        if up_to_sequence == 0 || up_to_sequence > MAX_SAFE_INTEGER || !self.has_tables()? {
            return Ok(None);
        }
        let last_sequence = self
            .sql
            .query_opt::<LastSequenceRow>(
                "SELECT last_sequence FROM recipient_stats WHERE only = 0",
                vec![],
            )?
            .map_or(0, |row| row.last_sequence);
        if up_to_sequence > last_sequence {
            return Ok(None);
        }
        let min_not_yet_due = now_ms.saturating_sub(REVOCATION_TOMBSTONE_TTL_MS);
        let oldest = self
            .sql
            .query_opt::<OldestRow>(
                ACK_ALARM_PREFLIGHT_SQL,
                params![min_not_yet_due, up_to_sequence]?,
            )?
            .and_then(|row| row.oldest);
        Ok(oldest.map(|ts| {
            ts.saturating_add(REVOCATION_TOMBSTONE_TTL_MS)
                .saturating_add(1)
                .min(MAX_SAFE_INTEGER)
        }))
    }

    /// Auth-before-dedup unified append into `mailbox_v3` authorized by 64-byte `token_hash`.
    /// Returns `(sequence, inserted)` where `inserted` is `true` only for a brand-new row (not a
    /// deduplicated retry). Never allocates DO tables for unknown accounts or rejected tokens.
    #[cfg(all(test, not(target_arch = "wasm32")))]
    pub(super) fn push_v3(
        &self,
        token_hash: &WriteTokenHash,
        header: &[u8],
        content: &[u8],
        carried_initial: Option<&[u8]>,
        client_message_id: Option<&[u8; 16]>,
        now_ms: u64,
    ) -> StorageResult<(u64, bool)> {
        self.push_v3_with_alarm(
            token_hash,
            header,
            content,
            carried_initial,
            client_message_id,
            now_ms,
        )
        .map(|(seq, inserted, _)| (seq, inserted))
    }

    /// Auth-before-dedup unified append into `mailbox_v3`, returning `(sequence, inserted,
    /// earliest_revoked_tombstone_at)` where the optional deadline is populated if reclaiming
    /// expired rows on quota pressure emptied a not-yet-due revoked peer grant.
    pub(super) fn push_v3_with_alarm(
        &self,
        token_hash: &WriteTokenHash,
        header: &[u8],
        content: &[u8],
        carried_initial: Option<&[u8]>,
        client_message_id: Option<&[u8; 16]>,
        now_ms: u64,
    ) -> StorageResult<(u64, bool, Option<u64>)> {
        check_positive_safe_int(now_ms)?;
        storage::rules::validate_mailbox_push_payload(header, content, carried_initial)?;
        if !self.has_tables().map_err(sql_err)? {
            return Err(StorageErrorKind::WriteTokenRejected.into());
        }

        let cached_stats = self.cache.verified_recipient_stats.get();
        let next_verified = std::cell::Cell::new(None);
        let tx_res = self
            .sql
            .transaction_sync_result(|sql| -> WorkerResult<StorageResult<(u64, bool, Option<u64>)>> {
                // 1. Auth-before-dedup: verify 64-byte `write_tokens` with constant-time comparison
                //    AND `grant_version > peer_grants.revoked_below_version` BEFORE inspecting `dedup`.
                let Some(token_row) = sql.query_opt::<WriteTokenAuthRow>(
                    "SELECT token_hash, peer_slot_id, grant_version \
                     FROM write_tokens WHERE token_hash = ?",
                    params![token_hash.as_slice()]?,
                )?
                else {
                    return Ok(Err(StorageErrorKind::WriteTokenRejected.into()));
                };
                if !bool::from(token_row.token_hash.as_ref().ct_eq(token_hash.as_slice())) {
                    return Ok(Err(StorageErrorKind::WriteTokenRejected.into()));
                }
                let peer_slot_id = token_row.peer_slot_id;
                let Some(raw_peer) = sql.query_opt::<PeerGrantRow>(
                    "SELECT max_version, revoked_below_version, active_token_hash, \
                     message_count, total_bytes \
                     FROM peer_grants WHERE peer_slot_id = ?",
                    params![peer_slot_id.as_ref()]?,
                )?
                else {
                    return Ok(Err(StorageErrorKind::WriteTokenRejected.into()));
                };
                let mut peer = match raw_peer.try_into_valid() {
                    Ok(valid) => valid,
                    Err(err) => return Ok(Err(err)),
                };
                if token_row.grant_version <= peer.revoked_below_version {
                    return Ok(Err(StorageErrorKind::WriteTokenRejected.into()));
                }

                // 2. Expired dedup pruning gated by a single O(1) `dedup_by_expiry` probe: when
                //    any expired row exists, prune this token's expired rows plus up to
                //    `DEDUP_PUSH_SWEEP_TOKEN_LIMIT` complete expired token buckets (matching
                //    `MemoryStore::sweep_dedup` + `prune_dedup` under both single-token and
                //    cross-token clock regression), then look up `(token_hash, client_message_id)`.
                if sql
                    .query_opt::<CountRow>(
                        "SELECT 1 AS count FROM dedup WHERE expires_at <= ? LIMIT 1",
                        params![now_ms]?,
                    )?
                    .is_some()
                {
                    prune_token_expired_dedup_sql(sql, token_hash.as_slice(), now_ms)?;
                    sweep_expired_dedup_tokens_sql(sql, now_ms, DEDUP_PUSH_SWEEP_TOKEN_LIMIT)?;
                }

                let mut replacing_expired_dedup = false;
                if let Some(cid) = client_message_id
                    && let Some(existing) = sql.query_opt::<DedupRow>(
                        "SELECT sequence, expires_at FROM dedup \
                         WHERE token_hash = ? AND client_message_id = ?",
                        params![token_hash.as_slice(), cid.as_slice()]?,
                    )?
                {
                    if existing.expires_at > now_ms {
                        return Ok(Ok((existing.sequence, false, None)));
                    }
                    replacing_expired_dedup = true;
                }

                // 3. Enforce per-peer and recipient-wide quotas in O(1) charging FULL
                //    `header + content + carried_initial` bytes BEFORE allocating sequence.
                //    On quota rejection, reclaim expired `mailbox_v3` rows once transactionally
                //    (preserving `last_sequence` and `dedup` tombstones) and reevaluate quota.
                let incoming_bytes = (header.len() as u64)
                    .saturating_add(content.len() as u64)
                    .saturating_add(carried_initial.map_or(0, |m| m.len() as u64));
                let Some(raw_stats) = sql.query_opt::<RecipientStatsRow>(
                    "SELECT last_sequence, message_count, total_bytes, authorized_peer_count \
                     FROM recipient_stats WHERE only = 0",
                    vec![],
                )?
                else {
                    return Ok(Err(StorageError::new(
                        StorageErrorKind::Corrupt,
                        "missing recipient_stats row for authorized mailbox push",
                    )));
                };
                let mut stats = match raw_stats.try_into_valid() {
                    Ok(valid) => valid,
                    Err(err) => return Ok(Err(err)),
                };

                let mut revoked_tombstone_at: Option<u64> = None;
                let mut expected_before_push = cached_stats;
                let quota = MailboxQuotaSnapshot {
                    peer_message_count: peer.message_count,
                    peer_bytes: peer.total_bytes,
                    recipient_message_count: stats.message_count,
                    recipient_bytes: stats.total_bytes,
                };
                if !within_mailbox_quotas(quota, incoming_bytes) {
                    let expire_before = now_ms.saturating_sub(self.retention_ms);
                    let expired: Vec<DeletedPeerBytesRow> = sql.query(
                        "DELETE FROM mailbox_v3 WHERE created_at < ? \
                         RETURNING peer_slot_id, bytes, \
                                   (length(header) + length(content) + coalesce(length(carried_initial), 0)) AS actual_bytes",
                        params![expire_before]?,
                    )?;
                    if expired.is_empty() {
                        return Ok(Err(StorageErrorKind::MailboxFull.into()));
                    }
                    let (_, reclaimed_tombstone_at, verified_after_reclaim) =
                        match apply_deleted_usage(sql, expired, Some(now_ms), expected_before_push)? {
                            Ok(usage) => usage,
                            Err(err) => return Ok(Err(err)),
                        };
                    expected_before_push = verified_after_reclaim;
                    revoked_tombstone_at = reclaimed_tombstone_at;
                    let Some(raw_refreshed_peer) = sql.query_opt::<PeerGrantRow>(
                        "SELECT max_version, revoked_below_version, active_token_hash, \
                         message_count, total_bytes \
                         FROM peer_grants WHERE peer_slot_id = ?",
                        params![peer_slot_id.as_ref()]?,
                    )?
                    else {
                        return Ok(Err(StorageErrorKind::WriteTokenRejected.into()));
                    };
                    peer = match raw_refreshed_peer.try_into_valid() {
                        Ok(valid) => valid,
                        Err(err) => return Ok(Err(err)),
                    };
                    let Some(raw_refreshed_stats) = sql.query_opt::<RecipientStatsRow>(
                        "SELECT last_sequence, message_count, total_bytes, authorized_peer_count \
                         FROM recipient_stats WHERE only = 0",
                        vec![],
                    )?
                    else {
                        return Ok(Err(StorageError::new(
                            StorageErrorKind::Corrupt,
                            "missing recipient_stats row after mailbox quota reclamation",
                        )));
                    };
                    stats = match raw_refreshed_stats.try_into_valid() {
                        Ok(valid) => valid,
                        Err(err) => return Ok(Err(err)),
                    };
                    let refreshed_quota = MailboxQuotaSnapshot {
                        peer_message_count: peer.message_count,
                        peer_bytes: peer.total_bytes,
                        recipient_message_count: stats.message_count,
                        recipient_bytes: stats.total_bytes,
                    };
                    if !within_mailbox_quotas(refreshed_quota, incoming_bytes) {
                        return Ok(Err(StorageErrorKind::MailboxFull.into()));
                    }
                }

                let Some(next_sequence) = stats
                    .last_sequence
                    .checked_add(1)
                    .filter(|&seq| seq <= MAX_SAFE_INTEGER)
                else {
                    return Ok(Err(StorageErrorKind::LimitExceeded.into()));
                };

                // 4. Insert message row and update counters atomically.
                sql.exec(
                    "INSERT INTO mailbox_v3 \
                     (sequence, peer_slot_id, token_hash, header, content, carried_initial, bytes, created_at) \
                     VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                    params![
                        next_sequence,
                        peer_slot_id.as_ref(),
                        token_hash.as_slice(),
                        header,
                        content,
                        carried_initial,
                        incoming_bytes,
                        now_ms
                    ]?,
                )?;
                sql.exec(
                    "UPDATE peer_grants \
                     SET message_count = message_count + 1, total_bytes = total_bytes + ? \
                     WHERE peer_slot_id = ?",
                    params![incoming_bytes, peer_slot_id.as_ref()]?,
                )?;
                #[derive(serde::Deserialize)]
                struct StatsAfterPushRow {
                    message_count: i64,
                    total_bytes: i64,
                }
                let Some(updated_stats) = sql.query_opt::<StatsAfterPushRow>(
                    "UPDATE recipient_stats \
                     SET last_sequence = ?, \
                         message_count = message_count + 1, \
                         total_bytes = total_bytes + ? \
                     WHERE only = 0 \
                     RETURNING message_count, total_bytes",
                    params![next_sequence, incoming_bytes]?,
                )?
                else {
                    return Ok(Err(StorageError::new(
                        StorageErrorKind::Corrupt,
                        "missing recipient_stats row during mailbox push update",
                    )));
                };
                let (Ok(actual_count), Ok(actual_bytes)) = (
                    u64::try_from(updated_stats.message_count),
                    u64::try_from(updated_stats.total_bytes),
                ) else {
                    return Ok(Err(StorageError::new(
                        StorageErrorKind::Corrupt,
                        "negative recipient_stats mailbox counters after push",
                    )));
                };
                if let Some((exp_c, exp_b)) = expected_before_push {
                    if exp_c.checked_add(1) != Some(actual_count)
                        || exp_b.checked_add(incoming_bytes) != Some(actual_bytes)
                    {
                        return Ok(Err(StorageError::new(
                            StorageErrorKind::Corrupt,
                            "inconsistent recipient_stats mailbox counters after push",
                        )));
                    }
                    next_verified.set(Some((actual_count, actual_bytes)));
                }

                if let Some(cid) = client_message_id {
                    record_tombstone(
                        sql,
                        token_hash,
                        cid,
                        next_sequence,
                        now_ms,
                        replacing_expired_dedup,
                    )?;
                }
                Ok(Ok((next_sequence, true, revoked_tombstone_at)))
            });
        let result = match tx_res {
            Ok(res) => res,
            Err(err) => {
                self.cache.verified_recipient_stats.set(None);
                return Err(sql_err(err));
            }
        };
        match &result {
            Ok((_, true, _)) => {
                if let Some(verified) = next_verified.get() {
                    self.cache.verified_recipient_stats.set(Some(verified));
                }
            }
            Err(err) if err.kind() == StorageErrorKind::Corrupt => {
                self.cache.verified_recipient_stats.set(None);
            }
            _ => {}
        }
        result
    }

    /// Reads unexpired unified mailbox messages strictly after `after_sequence`, optionally
    /// atomically executing a piggybacked monotonic prefix ACK (`sequence <= ack_up_to_sequence`)
    /// first. Never allocates DO tables for unknown accounts.
    #[cfg(all(test, not(target_arch = "wasm32")))]
    pub(super) fn fetch_signed_v3(
        &self,
        after_sequence: u64,
        limit: u32,
        max_size: u64,
        ack_up_to_sequence: u64,
        now_ms: u64,
    ) -> StorageResult<MailboxPageV3> {
        self.fetch_signed_v3_with_alarm(after_sequence, limit, max_size, ack_up_to_sequence, now_ms)
            .map(|(page, _)| page)
    }

    /// Reads unexpired unified mailbox messages strictly after `after_sequence`, returning the page
    /// plus an optional revoked-peer tombstone expiry deadline if a piggybacked ACK emptied a
    /// not-yet-due revoked peer slot.
    pub(super) fn fetch_signed_v3_with_alarm(
        &self,
        after_sequence: u64,
        limit: u32,
        max_size: u64,
        ack_up_to_sequence: u64,
        now_ms: u64,
    ) -> StorageResult<(MailboxPageV3, Option<u64>)> {
        check_safe_int(after_sequence)?;
        check_safe_int(ack_up_to_sequence)?;
        if max_size < MIN_FETCH_BYTES as u64 {
            return Err(StorageErrorKind::InvalidArgument.into());
        }
        let _ = checked_integer(after_sequence).map_err(sql_err)?;
        let _ = checked_integer(ack_up_to_sequence).map_err(sql_err)?;
        if !self.has_tables().map_err(sql_err)? {
            if ack_up_to_sequence > 0 {
                return Err(StorageErrorKind::InvalidArgument.into());
            }
            return Ok((MailboxPageV3::default(), None));
        }

        let cutoff = now_ms.saturating_sub(self.retention_ms);
        let expected_stats = self.cache.verified_recipient_stats.get();
        let next_verified = std::cell::Cell::new(None);
        let tx_res = self.sql.transaction_sync_result(
            |sql| -> WorkerResult<StorageResult<(MailboxPageV3, Option<u64>)>> {
                let mut revoked_tombstone_at = None;
                if ack_up_to_sequence > 0 {
                    match ack_messages_sql(sql, ack_up_to_sequence, Some(now_ms), expected_stats)? {
                        Ok((_, tombstone_at, verified_after)) => {
                            revoked_tombstone_at = tombstone_at;
                            next_verified.set(verified_after);
                        }
                        Err(err) => return Ok(Err(err)),
                    }
                }

                    if limit == 0 {
                        let any_more = sql
                            .query_opt::<SequenceRow>(
                                "SELECT sequence FROM mailbox_v3 \
                                 WHERE sequence > ? AND created_at >= ? \
                                 ORDER BY sequence LIMIT 1",
                                params![after_sequence, cutoff]?,
                            )?
                            .is_some();
                        return Ok(Ok((
                            MailboxPageV3 {
                                messages: vec![],
                                has_more: any_more,
                            },
                            revoked_tombstone_at,
                        )));
                    }

                    // Step 1: lightweight metadata query (limit + 1 so `has_more` is exact),
                    // validating persisted `bytes` against SQLite `length(...)` before page
                    // selection so overstated first rows fail closed instead of wedging fetches.
                    let query_limit = u64::from(limit).saturating_add(1);
                    let metas: Vec<MessageMetaRow> = sql.query(
                        "SELECT sequence, bytes, \
                                (length(header) + length(content) + coalesce(length(carried_initial), 0)) AS actual_bytes \
                         FROM mailbox_v3 \
                         WHERE sequence > ? AND created_at >= ? \
                         ORDER BY sequence LIMIT ?",
                        params![after_sequence, cutoff, query_limit]?,
                    )?;
                    if metas.is_empty() {
                        return Ok(Ok((MailboxPageV3::default(), revoked_tombstone_at)));
                    }

                    let mut total_bytes = 0u64;
                    let mut cutoff_sequence: Option<u64> = None;
                    let mut has_more = false;
                    for (taken, meta) in metas.iter().enumerate() {
                        if taken >= limit as usize {
                            has_more = true;
                            break;
                        }
                        let (Ok(recorded_bytes), Ok(actual_bytes)) =
                            (u64::try_from(meta.bytes), u64::try_from(meta.actual_bytes))
                        else {
                            return Ok(Err(StorageError::new(
                                StorageErrorKind::Corrupt,
                                format!(
                                    "corrupt stored mailbox negative bytes: recorded {}, actual {}",
                                    meta.bytes, meta.actual_bytes
                                ),
                            )));
                        };
                        if recorded_bytes != actual_bytes {
                            return Ok(Err(StorageError::new(
                                StorageErrorKind::Corrupt,
                                format!(
                                    "corrupt stored mailbox bytes mismatch: recorded {recorded_bytes}, actual {actual_bytes}"
                                ),
                            )));
                        }
                        let next_bytes = total_bytes.saturating_add(recorded_bytes);
                        if next_bytes > max_size {
                            has_more = true;
                            break;
                        }
                        total_bytes = next_bytes;
                        cutoff_sequence = Some(meta.sequence);
                    }

                    let Some(cutoff_sequence) = cutoff_sequence else {
                        return Ok(Ok((
                            MailboxPageV3 {
                                messages: Vec::new(),
                                has_more,
                            },
                            revoked_tombstone_at,
                        )));
                    };

                    // Step 2: materialize ONLY the exact rows within `limit` and `max_size`,
                    // validating persisted `bytes` against actual payload lengths inside the tx.
                    let rows: Vec<MailboxRow> = sql.query(
                        "SELECT created_at, sequence, token_hash, header, content, carried_initial, bytes \
                         FROM mailbox_v3 \
                         WHERE sequence > ? AND sequence <= ? AND created_at >= ? \
                         ORDER BY sequence",
                        params![after_sequence, cutoff_sequence, cutoff]?,
                    )?;
                    let messages = match rows
                        .into_iter()
                        .map(StoredMessageV3::try_from)
                        .collect::<WorkerResult<Vec<_>>>()
                    {
                        Ok(messages) => messages,
                        Err(e) => {
                            return Ok(Err(StorageError::new(
                                StorageErrorKind::Corrupt,
                                e.to_string(),
                            )));
                        }
                    };
                    Ok(Ok((
                        MailboxPageV3 { messages, has_more },
                        revoked_tombstone_at,
                    )))
                },
            );
        let result = match tx_res {
            Ok(res) => res,
            Err(err) => {
                self.cache.verified_recipient_stats.set(None);
                return Err(sql_err(err));
            }
        };
        match &result {
            Ok(_) => {
                if let Some(verified) = next_verified.get() {
                    self.cache.verified_recipient_stats.set(Some(verified));
                }
            }
            Err(_) => self.cache.verified_recipient_stats.set(None),
        }
        result
    }

    /// Explicitly deletes all messages with `sequence <= up_to_sequence`, preserving
    /// `recipient_stats.last_sequence` monotonically.
    #[cfg(all(test, not(target_arch = "wasm32")))]
    pub(super) fn ack_messages_v3(&self, up_to_sequence: u64) -> StorageResult<u64> {
        self.ack_messages_v3_with_alarm(up_to_sequence, None)
            .map(|(deleted, _)| deleted)
    }

    /// Explicitly deletes all messages with `sequence <= up_to_sequence`, immediately pruning any
    /// already-due empty revoked peer grants when `now_ms` is supplied, and returning `(deleted,
    /// earliest_revoked_tombstone_at)` if any not-yet-due revoked peer slot just emptied.
    pub(super) fn ack_messages_v3_with_alarm(
        &self,
        up_to_sequence: u64,
        now_ms: Option<u64>,
    ) -> StorageResult<(u64, Option<u64>)> {
        check_positive_safe_int(up_to_sequence)?;
        if !self.has_tables().map_err(sql_err)? {
            return Err(StorageErrorKind::InvalidArgument.into());
        }
        let expected_stats = self.cache.verified_recipient_stats.get();
        let tx_res = self.sql.transaction_sync_result(|sql| {
            ack_messages_sql(sql, up_to_sequence, now_ms, expected_stats)
        });
        let result = match tx_res {
            Ok(res) => res,
            Err(err) => {
                self.cache.verified_recipient_stats.set(None);
                return Err(sql_err(err));
            }
        };
        match result {
            Ok((deleted, tombstone_at, verified_after)) => {
                if let Some(verified) = verified_after {
                    self.cache.verified_recipient_stats.set(Some(verified));
                }
                Ok((deleted, tombstone_at))
            }
            Err(err) => {
                self.cache.verified_recipient_stats.set(None);
                Err(err)
            }
        }
    }

    /// Registers a 64-byte write-token hash for `record.peer_slot_id` under recipient grant
    /// versioning.
    pub(super) fn register_write_token_v3(
        &self,
        record: &RegisterWriteTokenV3Record,
        now_ms: u64,
    ) -> StorageResult<()> {
        self.register_write_token_with_cap(record, now_ms, MAX_AUTHORIZED_PEERS as u64)
    }

    pub(super) fn register_write_token_with_cap(
        &self,
        record: &RegisterWriteTokenV3Record,
        now_ms: u64,
        max_authorized_peers: u64,
    ) -> StorageResult<()> {
        check_positive_safe_int(now_ms)?;
        check_positive_safe_int(record.grant_version)?;
        if !self.has_tables().map_err(sql_err)? {
            return Err(StorageErrorKind::NotFound.into());
        }

        self.sql
            .transaction_sync_result(|sql| -> WorkerResult<StorageResult<()>> {
                if !Self::has_identity_cert_sql(sql)? {
                    return Ok(Err(StorageErrorKind::NotFound.into()));
                }
                if record.timestamp == 0
                    || record.timestamp > MAX_SAFE_INTEGER
                    || now_ms.abs_diff(record.timestamp) > MAX_CLOCK_SKEW_MS
                {
                    return Ok(Err(StorageErrorKind::StaleTimestamp.into()));
                }
                prune_expired_peer_grants_sql(sql, now_ms)?;

                // Check cross-peer `token_hash` PK collision before any mutation.
                let existing_token = sql.query_opt::<WriteTokenRow>(
                    "SELECT peer_slot_id FROM write_tokens WHERE token_hash = ?",
                    params![record.token_hash.as_slice()]?,
                )?;
                if let Some(ref existing) = existing_token
                    && existing.peer_slot_id.as_ref() != record.peer_slot_id.as_slice()
                {
                    return Ok(Err(StorageErrorKind::InvalidArgument.into()));
                }

                let peer = match sql
                    .query_opt::<PeerGrantRow>(
                        "SELECT max_version, revoked_below_version, active_token_hash, \
                         message_count, total_bytes \
                         FROM peer_grants WHERE peer_slot_id = ?",
                        params![record.peer_slot_id.as_slice()]?,
                    )?
                    .map(PeerGrantRow::try_into_valid)
                    .transpose()
                {
                    Ok(valid) => valid,
                    Err(err) => return Ok(Err(err)),
                };
                let floor: CountRow = sql.query_one(
                    "SELECT coalesce(max(floor), 0) AS count FROM revoked_token_floors \
                     WHERE peer_slot_id = ? AND token_hash IN (x'', ?)",
                    params![record.peer_slot_id.as_slice(), record.token_hash.as_slice()]?,
                )?;
                if let Err(err) = storage::rules::check_grant_version(
                    record.grant_version,
                    peer.as_ref().map_or(0, |p| p.revoked_below_version),
                    floor.count,
                ) {
                    return Ok(Err(err));
                }

                // Duplicate `token_hash` for the same `peer_slot_id`.
                if existing_token.is_some() {
                    if let Some(ref p) = peer
                        && record.pin_active
                        && (record.grant_version > p.max_version || p.active_token_hash.is_none())
                    {
                        let next_max = p.max_version.max(record.grant_version);
                        sql.exec(
                            "UPDATE peer_grants \
                             SET active_token_hash = ?, max_version = ? \
                             WHERE peer_slot_id = ?",
                            params![
                                record.token_hash.as_slice(),
                                next_max,
                                record.peer_slot_id.as_slice()
                            ]?,
                        )?;
                        sql.exec(
                            "UPDATE write_tokens \
                             SET grant_version = max(grant_version, ?) \
                             WHERE token_hash = ?",
                            params![record.grant_version, record.token_hash.as_slice()]?,
                        )?;
                    }
                    return Ok(Ok(()));
                }

                // New `token_hash`: enforce authorized-peer cap on 0 -> 1 live token transition,
                // and refuse to recreate a vanished `recipient_stats` row once any mailbox state
                // already exists (preventing `last_sequence` reset to 0 after inconsistent storage).
                let existing_stats = match sql
                    .query_opt::<RecipientStatsRow>(
                        "SELECT last_sequence, message_count, total_bytes, authorized_peer_count \
                         FROM recipient_stats WHERE only = 0",
                        vec![],
                    )?
                    .map(RecipientStatsRow::try_into_valid)
                    .transpose()
                {
                    Ok(valid) => valid,
                    Err(err) => return Ok(Err(err)),
                };
                if existing_stats.is_none() {
                    let has_prior_mailbox_state = sql
                        .query_opt::<CountRow>(
                            "SELECT 1 AS count FROM peer_grants LIMIT 1",
                            vec![],
                        )?
                        .is_some()
                        || sql
                            .query_opt::<CountRow>(
                                "SELECT 1 AS count FROM write_tokens LIMIT 1",
                                vec![],
                            )?
                            .is_some()
                        || sql
                            .query_opt::<CountRow>(
                                "SELECT 1 AS count FROM mailbox_v3 LIMIT 1",
                                vec![],
                            )?
                            .is_some()
                        || sql
                            .query_opt::<CountRow>("SELECT 1 AS count FROM dedup LIMIT 1", vec![])?
                            .is_some();
                    if has_prior_mailbox_state {
                        return Ok(Err(StorageError::new(
                            StorageErrorKind::Corrupt,
                            "missing recipient_stats row for previously initialized mailbox",
                        )));
                    }
                }
                let live_tokens: CountRow = sql.query_one(
                    "SELECT count(*) AS count FROM write_tokens WHERE peer_slot_id = ?",
                    params![record.peer_slot_id.as_slice()]?,
                )?;
                if live_tokens.count == 0 {
                    let authorized = existing_stats.as_ref().map_or(0, |s| s.authorized_peer_count);
                    if authorized >= max_authorized_peers {
                        return Ok(Err(StorageErrorKind::LimitExceeded.into()));
                    }
                    if existing_stats.is_some() {
                        sql.exec(
                            "UPDATE recipient_stats \
                             SET authorized_peer_count = authorized_peer_count + 1 \
                             WHERE only = 0",
                            vec![],
                        )?;
                    } else {
                        sql.exec(
                            "INSERT INTO recipient_stats \
                             (only, last_sequence, message_count, total_bytes, authorized_peer_count) \
                             VALUES (0, 0, 0, 0, 1)",
                            vec![],
                        )?;
                    }
                }

                let should_pin = record.pin_active
                    && peer.as_ref().is_none_or(|p| {
                        record.grant_version > p.max_version || p.active_token_hash.is_none()
                    });
                let next_active: Option<Vec<u8>> = if should_pin {
                    Some(record.token_hash.to_vec())
                } else {
                    peer.as_ref()
                        .and_then(|p| p.active_token_hash.as_ref().map(|b| b.as_ref().to_vec()))
                };
                let next_max_version = peer.as_ref().map_or(record.grant_version, |p| {
                    p.max_version.max(record.grant_version)
                });

                sql.exec(
                    "INSERT INTO peer_grants \
                     (peer_slot_id, max_version, revoked_below_version, revoked_at, \
                      active_token_hash, message_count, total_bytes) \
                     VALUES (?, ?, 0, 0, ?, 0, 0) \
                     ON CONFLICT (peer_slot_id) DO UPDATE SET \
                     max_version = excluded.max_version, \
                     active_token_hash = excluded.active_token_hash",
                    params![
                        record.peer_slot_id.as_slice(),
                        next_max_version,
                        next_active.as_deref()
                    ]?,
                )?;
                sql.exec(
                    "INSERT INTO write_tokens (token_hash, peer_slot_id, grant_version, created_at) \
                     VALUES (?, ?, ?, ?)",
                    params![
                        record.token_hash.as_slice(),
                        record.peer_slot_id.as_slice(),
                        record.grant_version,
                        now_ms
                    ]?,
                )?;

                // Enforce `MAX_GRANTS_PER_PEER`, evicting lowest `(grant_version, rowid)` rows
                // strictly excluding the pinned `active_token_hash` (matching `MailboxStoreV3`).
                let total_for_peer = live_tokens.count.saturating_add(1);
                if total_for_peer > MAX_GRANTS_PER_PEER as u64 {
                    let to_evict = total_for_peer - MAX_GRANTS_PER_PEER as u64;
                    sql.exec(
                        "DELETE FROM write_tokens WHERE token_hash IN ( \
                             SELECT token_hash FROM write_tokens \
                             WHERE peer_slot_id = ? \
                               AND (? IS NULL OR token_hash != ?) \
                             ORDER BY grant_version ASC, rowid ASC \
                             LIMIT ? \
                         )",
                        params![
                            record.peer_slot_id.as_slice(),
                            next_active.as_deref(),
                            next_active.as_deref(),
                            to_evict
                        ]?,
                    )?;
                    let survived = sql
                        .query_opt::<WriteTokenRow>(
                            "SELECT peer_slot_id FROM write_tokens WHERE token_hash = ?",
                            params![record.token_hash.as_slice()]?,
                        )?
                        .is_some();
                    if !survived {
                        return Ok(Err(StorageErrorKind::StaleVersion.into()));
                    }
                }

                Ok(Ok(()))
            })
            .map_err(sql_err)?
    }

    /// Revokes one or all write tokens for `record.peer_slot_id` and advances
    /// `revoked_below_version` and `max_version` to at least `record.min_grant_version`.
    pub(super) fn revoke_write_token_v3(
        &self,
        record: &RevokeWriteTokenV3Record,
        now_ms: u64,
    ) -> StorageResult<u32> {
        check_positive_safe_int(now_ms)?;
        check_positive_safe_int(record.min_grant_version)?;
        if !self.has_tables().map_err(sql_err)? {
            return Err(StorageErrorKind::NotFound.into());
        }

        self.sql
            .transaction_sync_result(|sql| -> WorkerResult<StorageResult<u32>> {
                if !Self::has_identity_cert_sql(sql)? {
                    return Ok(Err(StorageErrorKind::NotFound.into()));
                }
                prune_expired_peer_grants_sql(sql, now_ms)?;

                let before_count: CountRow = sql.query_one(
                    "SELECT count(*) AS count FROM write_tokens WHERE peer_slot_id = ?",
                    params![record.peer_slot_id.as_slice()]?,
                )?;
                let had_live_tokens = before_count.count > 0;

                let slot = record.peer_slot_id.as_slice();
                let old_slot: CountRow = sql.query_one(
                    "SELECT coalesce(max(floor), 0) AS count FROM revoked_token_floors \
                     WHERE peer_slot_id = ? AND token_hash = x''",
                    params![slot]?,
                )?;
                let (old_target, prior_captured, deleted_version) =
                    if let Some(hash) = &record.token_hash {
                        let deleted: Option<CountRow> = sql.query_opt(
                            "SELECT grant_version AS count FROM write_tokens \
                             WHERE peer_slot_id = ? AND token_hash = ?",
                            params![slot, hash.as_slice()]?,
                        )?;
                        let prior: Option<RevokedFloorRow> = sql.query_opt(
                            "SELECT floor, captured_target FROM revoked_token_floors \
                             WHERE peer_slot_id = ? AND token_hash = ?",
                            params![slot, hash.as_slice()]?,
                        )?;
                        let (prior_floor, prior_cap) = match prior {
                            Some(row) => (row.floor, row.captured_target),
                            None => (0, None),
                        };
                        (prior_floor, prior_cap, deleted.map(|r| r.count))
                    } else {
                        (0, None, None)
                    };
                let plan = match storage::rules::revoke_floors_with_capture(
                    record,
                    old_slot.count,
                    old_target,
                    prior_captured,
                    deleted_version,
                ) {
                    Ok(plan) => plan,
                    Err(err) => return Ok(Err(err)),
                };
                let slot_floor = plan.slot_floor;
                let target_floor = plan.target_floor;
                sql.exec(
                    "INSERT INTO revoked_token_floors(peer_slot_id, token_hash, floor, captured_target) \
                     VALUES (?, x'', ?, NULL) \
                     ON CONFLICT(peer_slot_id, token_hash) DO UPDATE SET floor = excluded.floor",
                    params![slot, slot_floor]?,
                )?;
                // Compact only enforcement-only hash rows (`captured_target IS NULL`) subsumed by
                // `slot_floor`; capture-bearing rows stay intact so retries after wildcard
                // compaction never recapture a newer grant.
                sql.exec(
                    "DELETE FROM revoked_token_floors \
                     WHERE peer_slot_id = ? AND token_hash != x'' AND floor <= ? \
                       AND captured_target IS NULL",
                    params![slot, slot_floor]?,
                )?;
                if let Some(hash) = record.token_hash.as_ref()
                    && (target_floor.is_some() || plan.captured_target.is_some())
                {
                    let stored_floor = target_floor
                        .or(plan.captured_target)
                        .expect("either target_floor or captured_target is Some");
                    sql.exec(
                        "INSERT INTO revoked_token_floors(peer_slot_id, token_hash, floor, captured_target) \
                         VALUES (?, ?, ?, ?) \
                         ON CONFLICT(peer_slot_id, token_hash) DO UPDATE SET \
                           floor = max(revoked_token_floors.floor, excluded.floor), \
                           captured_target = COALESCE(excluded.captured_target, revoked_token_floors.captured_target)",
                        params![slot, hash.as_slice(), stored_floor, plan.captured_target]?,
                    )?;
                }
                let deleted: Vec<TokenHashRow> = sql.query(
                    "DELETE FROM write_tokens WHERE peer_slot_id = ? AND (grant_version <= ? OR (token_hash = ? AND grant_version <= ?)) \
                     RETURNING token_hash",
                    params![
                        slot,
                        slot_floor,
                        record.token_hash.as_ref().map(|h| h.as_slice()),
                        target_floor
                    ]?,
                )?;
                let revoked = deleted.len() as u32;

                let remaining: CountRow = sql.query_one(
                    "SELECT count(*) AS count FROM write_tokens WHERE peer_slot_id = ?",
                    params![record.peer_slot_id.as_slice()]?,
                )?;
                let highest_remaining = sql
                    .query_opt::<TokenHashRow>(
                        "SELECT token_hash FROM write_tokens \
                         WHERE peer_slot_id = ? \
                         ORDER BY grant_version DESC, rowid DESC LIMIT 1",
                        params![record.peer_slot_id.as_slice()]?,
                    )?
                    .map(|row| row.token_hash.into_vec());

                let existing_active = sql
                    .query_opt::<PeerGrantRow>(
                        "SELECT max_version, revoked_below_version, active_token_hash, \
                         message_count, total_bytes \
                         FROM peer_grants WHERE peer_slot_id = ?",
                        params![record.peer_slot_id.as_slice()]?,
                    )?
                    .and_then(|p| p.active_token_hash.map(|b| b.into_vec()));

                let next_active = match existing_active {
                    Some(active)
                        if sql
                            .query_opt::<TokenHashRow>(
                                "SELECT token_hash FROM write_tokens WHERE token_hash = ?",
                                params![active.as_slice()]?,
                            )?
                            .is_some() =>
                    {
                        Some(active)
                    }
                    _ => highest_remaining,
                };

                sql.exec(
                    "INSERT INTO peer_grants \
                     (peer_slot_id, max_version, revoked_below_version, revoked_at, \
                      active_token_hash, message_count, total_bytes) \
                     VALUES (?, ?, ?, ?, ?, 0, 0) \
                     ON CONFLICT (peer_slot_id) DO UPDATE SET \
                     max_version = max(peer_grants.max_version, excluded.max_version), \
                     revoked_below_version = max(peer_grants.revoked_below_version, excluded.revoked_below_version), \
                     revoked_at = max(peer_grants.revoked_at, excluded.revoked_at), \
                     active_token_hash = excluded.active_token_hash",
                    params![
                        record.peer_slot_id.as_slice(),
                        record.min_grant_version,
                        record.min_grant_version,
                        now_ms,
                        next_active.as_deref()
                    ]?,
                )?;

                if had_live_tokens && remaining.count == 0 {
                    sql.exec(
                        "UPDATE recipient_stats \
                         SET authorized_peer_count = max(0, authorized_peer_count - 1) \
                         WHERE only = 0",
                        vec![],
                    )?;
                }

                Ok(Ok(revoked))
            })
            .map_err(sql_err)?
    }

    /// Deletes at most `DEDUP_EXPIRE_BATCH_LIMIT` expired `dedup` rows ordered by
    /// `dedup_by_expiry`, updates and prunes ONLY the affected `dedup_counts` entries, and returns
    /// `true` when additional overdue `dedup` rows still remain for follow-up alarm runs.
    pub(super) fn expire_dedup_bounded(&self, now_ms: u64) -> WorkerResult<bool> {
        self.sql
            .transaction_sync(|sql| expire_dedup_batch_sql(sql, now_ms, DEDUP_EXPIRE_BATCH_LIMIT))
    }

    /// Drains all expired `dedup` rows in bounded batches (test helper).
    #[cfg(all(test, not(target_arch = "wasm32")))]
    pub(super) fn expire_dedup(&self, now_ms: u64) -> WorkerResult<()> {
        while self.expire_dedup_bounded(now_ms)? {}
        Ok(())
    }

    /// Prunes empty revoked `peer_grants` tombstones past `REVOCATION_TOMBSTONE_TTL_MS`.
    pub(super) fn prune_expired_peer_grants(&self, now_ms: u64) -> WorkerResult<()> {
        prune_expired_peer_grants_sql(self.sql, now_ms)
    }
}

fn prune_token_expired_dedup_sql<S: SqlExec>(
    sql: &S,
    token_hash: &[u8],
    now_ms: u64,
) -> WorkerResult<()> {
    sql.exec(
        "DELETE FROM dedup WHERE token_hash = ? AND expires_at <= ?",
        params![token_hash, now_ms]?,
    )?;
    let pruned = sql
        .query_opt::<CountRow>("SELECT changes() AS count", vec![])?
        .map_or(0, |row| row.count);
    if pruned > 0 {
        // Recompute exact surviving count via the `(token_hash, client_message_id)` primary key
        // index so any missing or drifted `dedup_counts` row is healed transactionally instead of
        // hidden by `saturating_sub`.
        let remaining: CountRow = sql.query_one(
            "SELECT count(*) AS count FROM dedup WHERE token_hash = ?",
            params![token_hash]?,
        )?;
        if remaining.count == 0 {
            sql.exec(
                "DELETE FROM dedup_counts WHERE token_hash = ?",
                params![token_hash]?,
            )?;
        } else {
            sql.exec(
                "INSERT INTO dedup_counts (token_hash, count) VALUES (?, ?) \
                 ON CONFLICT (token_hash) DO UPDATE SET count = excluded.count",
                params![token_hash, remaining.count]?,
            )?;
        }
    }
    Ok(())
}

/// Sweeps up to `max_tokens` distinct token buckets containing expired `dedup` rows ordered by
/// `(expires_at ASC, token_hash ASC)`, pruning every expired entry of each visited bucket
/// transactionally (bounded per bucket by `MAX_DEDUP_TOMBSTONES_PER_TOKEN`) and maintaining
/// `dedup_counts` (matching `MemoryStore::sweep_dedup_for_recipient`).
fn sweep_expired_dedup_tokens_sql<S: SqlExec>(
    sql: &S,
    now_ms: u64,
    max_tokens: usize,
) -> WorkerResult<()> {
    for _ in 0..max_tokens {
        let Some(oldest) = sql.query_opt::<TokenHashRow>(
            "SELECT token_hash FROM dedup \
             WHERE expires_at <= ? \
             ORDER BY expires_at ASC, token_hash ASC \
             LIMIT 1",
            params![now_ms]?,
        )?
        else {
            break;
        };
        prune_token_expired_dedup_sql(sql, oldest.token_hash.as_ref(), now_ms)?;
    }
    Ok(())
}

fn expire_dedup_batch_sql<S: SqlExec>(sql: &S, now_ms: u64, limit: u64) -> WorkerResult<bool> {
    let deleted: Vec<TokenHashRow> = sql.query(
        "DELETE FROM dedup \
         WHERE rowid IN ( \
             SELECT rowid FROM dedup \
             WHERE expires_at <= ? \
             ORDER BY expires_at ASC \
             LIMIT ? \
         ) \
         RETURNING token_hash",
        params![now_ms, limit]?,
    )?;
    if deleted.is_empty() {
        return Ok(false);
    }
    let deleted_len = deleted.len() as u64;
    let mut by_token: HashMap<Vec<u8>, u64> = HashMap::new();
    for row in deleted {
        *by_token.entry(row.token_hash.into_vec()).or_insert(0) += 1;
    }
    for (token_hash, count) in by_token {
        let updated: Option<CountRow> = sql.query_opt(
            "UPDATE dedup_counts \
             SET count = max(0, count - ?) \
             WHERE token_hash = ? \
             RETURNING count",
            params![count, token_hash.as_slice()]?,
        )?;
        if updated.is_some_and(|row| row.count == 0) {
            sql.exec(
                "DELETE FROM dedup_counts WHERE token_hash = ? AND count <= 0",
                params![token_hash.as_slice()]?,
            )?;
        }
    }
    if deleted_len < limit {
        return Ok(false);
    }
    let more = sql
        .query_opt::<CountRow>(
            "SELECT 1 AS count FROM dedup WHERE expires_at <= ? LIMIT 1",
            params![now_ms]?,
        )?
        .is_some();
    Ok(more)
}

fn record_tombstone<S: SqlExec>(
    sql: &S,
    token_hash: &WriteTokenHash,
    cid: &[u8; 16],
    sequence: u64,
    now: u64,
    replacing_existing: bool,
) -> WorkerResult<()> {
    if !replacing_existing {
        let mut count = sql
            .query_opt::<CountRow>(
                "SELECT count FROM dedup_counts WHERE token_hash = ?",
                params![token_hash.as_slice()]?,
            )?
            .map_or(0, |row| row.count);
        if count >= MAX_DEDUP_TOMBSTONES_PER_TOKEN {
            sql.exec(
                "DELETE FROM dedup WHERE token_hash = ? AND expires_at <= ?",
                params![token_hash.as_slice(), now]?,
            )?;
            let pruned = sql
                .query_opt::<CountRow>("SELECT changes() AS count", vec![])?
                .map_or(0, |row| row.count);
            count = count.saturating_sub(pruned);
            if count >= MAX_DEDUP_TOMBSTONES_PER_TOKEN {
                let to_evict = count - MAX_DEDUP_TOMBSTONES_PER_TOKEN + 1;
                // Evict lowest sequence first via `dedup_by_token_sequence` (matching MemoryStore).
                sql.exec(
                    "DELETE FROM dedup WHERE token_hash = ? AND client_message_id IN ( \
                        SELECT client_message_id FROM dedup WHERE token_hash = ? \
                        ORDER BY sequence ASC LIMIT ?)",
                    params![token_hash.as_slice(), token_hash.as_slice(), to_evict]?,
                )?;
                let evicted = sql
                    .query_opt::<CountRow>("SELECT changes() AS count", vec![])?
                    .map_or(0, |row| row.count);
                count = count.saturating_sub(evicted);
            }
        }
        let next_count = count.saturating_add(1);
        sql.exec(
            "INSERT INTO dedup_counts (token_hash, count) VALUES (?, ?) \
             ON CONFLICT (token_hash) DO UPDATE SET count = excluded.count",
            params![token_hash.as_slice(), next_count]?,
        )?;
    }
    let expires_at = now.saturating_add(DEDUP_TTL_MS).min(MAX_SAFE_INTEGER);
    sql.exec(
        "INSERT INTO dedup (token_hash, client_message_id, sequence, created_at, expires_at) \
         VALUES (?, ?, ?, ?, ?) ON CONFLICT (token_hash, client_message_id) DO UPDATE SET \
         sequence = excluded.sequence, created_at = excluded.created_at, \
         expires_at = excluded.expires_at",
        params![
            token_hash.as_slice(),
            cid.as_slice(),
            sequence,
            now,
            expires_at
        ]?,
    )?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mailbox_quotas_enforce_per_peer_and_per_recipient_caps() {
        let base = MailboxQuotaSnapshot {
            peer_message_count: 0,
            peer_bytes: 0,
            recipient_message_count: 0,
            recipient_bytes: 0,
        };
        assert!(within_mailbox_quotas(base, 1024));
        assert!(!within_mailbox_quotas(
            MailboxQuotaSnapshot {
                peer_message_count: MAX_QUEUE_MESSAGES as u64,
                ..base
            },
            1
        ));
        assert!(!within_mailbox_quotas(
            MailboxQuotaSnapshot {
                peer_bytes: MAX_QUEUE_BYTES,
                ..base
            },
            1
        ));
        assert!(!within_mailbox_quotas(
            MailboxQuotaSnapshot {
                recipient_message_count: MAX_RECIPIENT_MESSAGES as u64,
                ..base
            },
            1
        ));
        assert!(within_mailbox_quotas(
            MailboxQuotaSnapshot {
                recipient_message_count: (MAX_RECIPIENT_MESSAGES - 1) as u64,
                ..base
            },
            1
        ));
        assert!(!within_mailbox_quotas(
            MailboxQuotaSnapshot {
                recipient_bytes: MAX_RECIPIENT_BYTES,
                ..base
            },
            1
        ));
        assert!(within_mailbox_quotas(
            MailboxQuotaSnapshot {
                recipient_bytes: MAX_RECIPIENT_BYTES - 10,
                ..base
            },
            10
        ));
    }

    #[cfg(not(target_arch = "wasm32"))]
    mod native_sqlite_tests {
        use pq_identity::{
            AccountId, DEFAULT_CERT_TTL_MS, DelegationCert, ML_KEM_1024_EK_LENGTH,
            OP_PUBLIC_KEY_LENGTH, OP_SIGNATURE_LENGTH, OpSignature, ROOT_PUBLIC_KEY_LENGTH,
            ROOT_SIGNATURE_LENGTH, RootPublicKey, spk_id,
        };
        use storage::{
            Bytes, PeerSlotId, PublishV3Record, PublishV3Status, SpkPublishV3,
            StoredCapabilityManifestV3, StoredSpkV3, V3_PROTOCOL_VERSION, hash_write_token,
        };

        use super::*;
        use crate::objects::identity::TestIdentity;

        fn bob_account() -> (RootPublicKey, AccountId) {
            let root = RootPublicKey::from_bytes([0x22; ROOT_PUBLIC_KEY_LENGTH]);
            let id = root.account_id();
            (root, id)
        }

        fn publish_bob(env: &TestIdentity, now_ms: u64) -> AccountId {
            let (root, bob) = bob_account();
            let cert = DelegationCert::from_raw_parts(
                V3_PROTOCOL_VERSION,
                root.as_bytes(),
                &vec![0x11; OP_PUBLIC_KEY_LENGTH],
                &vec![0x01; pq_identity::IK_KEM_PUBLIC_KEY_LENGTH],
                1,
                now_ms,
                now_ms + DEFAULT_CERT_TTL_MS,
                &vec![0x33; ROOT_SIGNATURE_LENGTH],
            )
            .unwrap();
            let ek = Bytes::from(vec![0x44; ML_KEM_1024_EK_LENGTH]);
            let id = spk_id(&ek).unwrap();
            let sig = OpSignature::from_slice(&vec![0x55; OP_SIGNATURE_LENGTH]).unwrap();
            let spk = StoredSpkV3 {
                generation: 1,
                spk_id: id,
                spk_ek: ek,
                spk_sig: sig.clone(),
            };
            let manifest = StoredCapabilityManifestV3 {
                version: V3_PROTOCOL_VERSION,
                audience: "relay.example".into(),
                account_id: bob,
                cert_seq: 1,
                manifest_seq: 1,
                generation: 1,
                issued_at: now_ms,
                expires_at: now_ms + DEFAULT_CERT_TTL_MS,
                spk_id: id,
                signature: sig,
                manifest_blob: Bytes::from_static(b"manifest"),
            };
            assert!(matches!(env.store()
                    .publish_v3(
                        PublishV3Record {
                            mutation:storage::testing::test_mutation(0,0,0),
                            cert: cert.clone(),
                            manifest,
                            spk_update: SpkPublishV3::Install {
                                spk,
                                initial_opk_batch: None,
                            },
                            compromise_revoke: false,
                            notify_key: [0x77; 32].into(),
                            timestamp: now_ms,
                        },
                        now_ms,
                    )
                    .unwrap(), PublishV3Status::Stored(receipt) if receipt.notify_key_gen == 1 && receipt.cert_digest.as_ref() == cert.cert_digest()));
            bob
        }

        fn slot(n: u32) -> PeerSlotId {
            let mut out = [0u8; 32];
            out[..4].copy_from_slice(&n.to_be_bytes());
            out
        }

        fn tok(n: u32) -> WriteTokenHash {
            let mut raw = [0xAA; 32];
            raw[..4].copy_from_slice(&n.to_be_bytes());
            hash_write_token(&raw)
        }

        #[derive(serde::Deserialize)]
        struct FullRecipientStatsRow {
            last_sequence: u64,
            message_count: u64,
            total_bytes: u64,
            authorized_peer_count: u64,
        }

        fn stats(env: &TestIdentity) -> FullRecipientStatsRow {
            env.sql
                .query_one(
                    "SELECT last_sequence, message_count, total_bytes, authorized_peer_count \
                     FROM recipient_stats WHERE only = 0",
                    vec![],
                )
                .unwrap()
        }

        #[test]
        fn carried_initial_bytes_are_charged_against_peer_and_recipient_quotas_and_refunded_on_ack()
        {
            let env = TestIdentity::new(100_000);
            let now = 500_000;
            let bob = publish_bob(&env, now);
            let store = env.store();

            store
                .register_write_token_v3(
                    &RegisterWriteTokenV3Record {
                        recipient: bob,
                        peer_slot_id: slot(1),
                        token_hash: tok(1),
                        grant_version: 1,
                        pin_active: true,
                        timestamp: now,
                    },
                    now,
                )
                .unwrap();

            // Oversized carried_initial (> 24 KiB) rejected before mutation.
            let oversized = vec![0xEE; storage::MAX_INITIAL_MESSAGE_SIZE + 1];
            assert_eq!(
                store
                    .push_v3(&tok(1), b"hdr", b"body", Some(&oversized), None, now)
                    .unwrap_err()
                    .kind(),
                StorageErrorKind::InvalidArgument
            );

            // Carried initial (16 KiB) bytes are fully charged against peer_grants & recipient_stats.
            let carried = vec![0xCC; 16 * 1024];
            let (seq1, inserted) = store
                .push_v3(&tok(1), b"hdr", b"body", Some(&carried), None, now)
                .unwrap();
            assert_eq!(seq1, 1);
            assert!(inserted);

            let expected_bytes = 3 + 4 + (16 * 1024) as u64;
            let s = stats(&env);
            assert_eq!(s.total_bytes, expected_bytes);
            assert_eq!(s.message_count, 1);
            assert_eq!(s.authorized_peer_count, 1);
            let peer = env
                .sql
                .query_one::<PeerGrantRow>(
                    "SELECT max_version, revoked_below_version, active_token_hash, \
                     message_count, total_bytes FROM peer_grants WHERE peer_slot_id = ?",
                    params![slot(1).as_slice()].unwrap(),
                )
                .unwrap()
                .try_into_valid()
                .unwrap();
            assert_eq!(peer.total_bytes, expected_bytes);
            assert_eq!(peer.message_count, 1);

            // Simulate near-full peer quota: adding carried initial pushes over MAX_QUEUE_BYTES -> MailboxFull.
            env.sql
                .exec(
                    "UPDATE peer_grants SET total_bytes = ? WHERE peer_slot_id = ?",
                    params![MAX_QUEUE_BYTES - 1024, slot(1).as_slice()].unwrap(),
                )
                .unwrap();
            assert_eq!(
                store
                    .push_v3(&tok(1), b"h", b"c", Some(&carried), None, now + 1)
                    .unwrap_err()
                    .kind(),
                StorageErrorKind::MailboxFull
            );

            // Restore real counter and ACK -> counters return to 0.
            env.sql
                .exec(
                    "UPDATE peer_grants SET total_bytes = ? WHERE peer_slot_id = ?",
                    params![expected_bytes, slot(1).as_slice()].unwrap(),
                )
                .unwrap();
            assert_eq!(store.ack_messages_v3(1).unwrap(), 1);
            let s_after = stats(&env);
            assert_eq!(s_after.total_bytes, 0);
            assert_eq!(s_after.message_count, 0);
            assert_eq!(s_after.last_sequence, 1);
        }

        #[test]
        fn grant_auth_before_dedup_revocation_floor_and_dedup_pruning_work_with_sha512_hashes() {
            let env = TestIdentity::new(100_000);
            let now = 500_000;
            let bob = publish_bob(&env, now);
            let store = env.store();

            store
                .register_write_token_v3(
                    &RegisterWriteTokenV3Record {
                        recipient: bob,
                        peer_slot_id: slot(1),
                        token_hash: tok(1),
                        grant_version: 1,
                        pin_active: true,
                        timestamp: now,
                    },
                    now,
                )
                .unwrap();

            let cid = [0x42; 16];
            assert_eq!(
                store
                    .push_v3(&tok(1), b"h", b"c", None, Some(&cid), now)
                    .unwrap(),
                (1, true)
            );
            assert_eq!(
                store
                    .push_v3(&tok(1), b"h", b"c", None, Some(&cid), now + 10)
                    .unwrap(),
                (1, false)
            );

            // Revoke -> auth-before-dedup rejects cid retry!
            assert_eq!(
                store
                    .revoke_write_token_v3(
                        &RevokeWriteTokenV3Record {
                            target_through_version: None,
                            recipient: bob,
                            peer_slot_id: slot(1),
                            token_hash: Some(tok(1)),
                            min_grant_version: 2,
                        },
                        now + 20,
                    )
                    .unwrap(),
                1
            );
            assert_eq!(
                store
                    .push_v3(&tok(1), b"h", b"c", None, Some(&cid), now + 30)
                    .unwrap_err()
                    .kind(),
                StorageErrorKind::WriteTokenRejected
            );

            // Expire dedup -> dedup_counts zeroed row pruned.
            store.expire_dedup(now + DEDUP_TTL_MS).unwrap();
            let remaining: CountRow = env
                .sql
                .query_one("SELECT count(*) AS count FROM dedup_counts", vec![])
                .unwrap();
            assert_eq!(remaining.count, 0);
        }

        #[test]
        fn fetch_signed_v3_rolls_back_piggybacked_ack_when_later_row_is_corrupt() {
            let env = TestIdentity::new(100_000);
            let now = 700_000;
            let bob = publish_bob(&env, now);
            let store = env.store();

            store
                .register_write_token_v3(
                    &RegisterWriteTokenV3Record {
                        recipient: bob,
                        peer_slot_id: slot(1),
                        token_hash: tok(1),
                        grant_version: 1,
                        pin_active: true,
                        timestamp: now,
                    },
                    now,
                )
                .unwrap();

            let (seq1, _) = store
                .push_v3(&tok(1), b"h1", b"body-one", None, None, now)
                .unwrap();
            let (seq2, _) = store
                .push_v3(&tok(1), b"h2", b"body-two", None, None, now)
                .unwrap();
            assert_eq!((seq1, seq2), (1, 2));

            let stats_before = stats(&env);
            let peer_before: PeerGrantRow = env
                .sql
                .query_one(
                    "SELECT max_version, revoked_below_version, active_token_hash, \
                     message_count, total_bytes FROM peer_grants WHERE peer_slot_id = ?",
                    params![slot(1).as_slice()].unwrap(),
                )
                .unwrap();

            // Corrupt row 2's stored `token_hash` length so `StoredMessageV3::try_from` returns
            // `Ok(Err(Corrupt))` AFTER the piggybacked `ack_messages_sql(1)` has already run.
            env.sql
                .exec(
                    "UPDATE mailbox_v3 SET token_hash = ? WHERE sequence = 2",
                    params![&[0xFFu8; 8][..]].unwrap(),
                )
                .unwrap();

            let err = store.fetch_signed_v3(0, 10, 1 << 20, 1, now).unwrap_err();
            assert_eq!(err.kind(), StorageErrorKind::Corrupt);

            // Row 1 MUST still exist and all counters MUST be rolled back identically!
            let remaining_rows: CountRow = env
                .sql
                .query_one("SELECT count(*) AS count FROM mailbox_v3", vec![])
                .unwrap();
            assert_eq!(remaining_rows.count, 2);
            let stats_after = stats(&env);
            assert_eq!(stats_after.last_sequence, stats_before.last_sequence);
            assert_eq!(stats_after.message_count, stats_before.message_count);
            assert_eq!(stats_after.total_bytes, stats_before.total_bytes);
            assert_eq!(
                stats_after.authorized_peer_count,
                stats_before.authorized_peer_count
            );
            let peer_after: PeerGrantRow = env
                .sql
                .query_one(
                    "SELECT max_version, revoked_below_version, active_token_hash, \
                     message_count, total_bytes FROM peer_grants WHERE peer_slot_id = ?",
                    params![slot(1).as_slice()].unwrap(),
                )
                .unwrap();
            assert_eq!(peer_after.message_count, peer_before.message_count);
            assert_eq!(peer_after.total_bytes, peer_before.total_bytes);
        }

        #[test]
        fn register_write_token_rolls_back_all_writes_on_stale_version_eviction() {
            let env = TestIdentity::new(100_000);
            let now = 800_000;
            let bob = publish_bob(&env, now);
            let store = env.store();

            for i in 1..=4u32 {
                store
                    .register_write_token_v3(
                        &RegisterWriteTokenV3Record {
                            recipient: bob,
                            peer_slot_id: slot(1),
                            token_hash: tok(i),
                            grant_version: u64::from(i) * 10,
                            pin_active: i == 4,
                            timestamp: now,
                        },
                        now,
                    )
                    .unwrap();
            }

            // Unpinned grant at version 5 is strictly lower than all 4 stored tokens (10..=40),
            // so cap eviction deletes it and returns `Ok(Err(StaleVersion))` -> MUST roll back!
            let err = store
                .register_write_token_v3(
                    &RegisterWriteTokenV3Record {
                        recipient: bob,
                        peer_slot_id: slot(1),
                        token_hash: tok(99),
                        grant_version: 5,
                        pin_active: false,
                        timestamp: now,
                    },
                    now,
                )
                .unwrap_err();
            assert_eq!(err.kind(), StorageErrorKind::StaleVersion);

            let live_count: CountRow = env
                .sql
                .query_one(
                    "SELECT count(*) AS count FROM write_tokens WHERE peer_slot_id = ?",
                    params![slot(1).as_slice()].unwrap(),
                )
                .unwrap();
            assert_eq!(live_count.count, 4);
            for i in 1..=4u32 {
                assert!(store.has_write_token(&tok(i)).unwrap());
            }
            assert!(!store.has_write_token(&tok(99)).unwrap());
        }

        #[test]
        fn fetch_signed_v3_rejects_below_min_budget_before_ack_and_never_exceeds_first_message_budget()
         {
            let env = TestIdentity::new(100_000);
            let now = 900_000;
            let bob = publish_bob(&env, now);
            let store = env.store();

            store
                .register_write_token_v3(
                    &RegisterWriteTokenV3Record {
                        recipient: bob,
                        peer_slot_id: slot(1),
                        token_hash: tok(1),
                        grant_version: 1,
                        pin_active: true,
                        timestamp: now,
                    },
                    now,
                )
                .unwrap();
            let (seq1, _) = store
                .push_v3(
                    &tok(1),
                    b"header-1",
                    b"body-payload-0123456789",
                    None,
                    None,
                    now,
                )
                .unwrap();
            assert_eq!(seq1, 1);

            // max_size < MIN_FETCH_BYTES rejected BEFORE piggybacked ACK runs.
            for bad in [0u64, 1] {
                assert_eq!(
                    store
                        .fetch_signed_v3(0, 10, bad, 1, now)
                        .unwrap_err()
                        .kind(),
                    StorageErrorKind::InvalidArgument
                );
            }
            assert_eq!(stats(&env).message_count, 1);

            // Budget >= MIN_FETCH_BYTES smaller than first message returns empty page with has_more=true.
            let page = store.fetch_signed_v3(0, 10, 2, 0, now).unwrap();
            assert!(page.messages.is_empty());
            assert!(page.has_more);
        }

        #[test]
        fn push_v3_enforces_header_inline_and_recipient_message_count_caps() {
            let env = TestIdentity::new(100_000);
            let now = 950_000;
            let bob = publish_bob(&env, now);
            let store = env.store();

            store
                .register_write_token_v3(
                    &RegisterWriteTokenV3Record {
                        recipient: bob,
                        peer_slot_id: slot(1),
                        token_hash: tok(1),
                        grant_version: 1,
                        pin_active: true,
                        timestamp: now,
                    },
                    now,
                )
                .unwrap();

            // Oversized header (> 8 KiB) rejected even when header + content < 64 KiB.
            let huge_header = vec![0xAA; storage::MAX_HEADER_SIZE + 1];
            assert_eq!(
                store
                    .push_v3(&tok(1), &huge_header, b"x", None, None, now)
                    .unwrap_err()
                    .kind(),
                StorageErrorKind::InvalidArgument
            );
            // Oversized inline message (header + content > 64 KiB) rejected.
            let huge_content = vec![0xBB; storage::MAX_INLINE_MESSAGE_SIZE];
            assert_eq!(
                store
                    .push_v3(&tok(1), b"h", &huge_content, None, None, now)
                    .unwrap_err()
                    .kind(),
                StorageErrorKind::InvalidArgument
            );

            // Recipient-wide message count cap (`MAX_RECIPIENT_MESSAGES = 16_384`).
            // Populate real consistent rows across helper peers so `ack_messages_v3(1)` passes full
            // residual validation while freeing capacity from the exact cap.
            let cid = [0x99; 16];
            let (seq1, inserted) = store
                .push_v3(&tok(1), b"h", b"c", None, Some(&cid), now)
                .unwrap();
            assert_eq!((seq1, inserted), (1, true));
            let extra_rows = (MAX_RECIPIENT_MESSAGES as u64) - 1;
            env.sql
                .transaction_sync(|sql| {
                    let helper_slot = slot(999);
                    let helper_tok = tok(999);
                    sql.exec(
                        "INSERT INTO peer_grants \
                         (peer_slot_id, max_version, revoked_below_version, revoked_at, \
                          active_token_hash, message_count, total_bytes) \
                         VALUES (?, 1, 0, 0, ?, ?, ?)",
                        params![
                            helper_slot.as_slice(),
                            helper_tok.as_slice(),
                            extra_rows,
                            extra_rows * 2
                        ]?,
                    )?;
                    for seq in 2..=(MAX_RECIPIENT_MESSAGES as u64) {
                        sql.exec(
                            "INSERT INTO mailbox_v3 \
                             (sequence, peer_slot_id, token_hash, header, content, carried_initial, bytes, created_at) \
                             VALUES (?, ?, ?, ?, ?, NULL, 2, ?)",
                            params![
                                seq,
                                helper_slot.as_slice(),
                                helper_tok.as_slice(),
                                b"h".as_slice(),
                                b"c".as_slice(),
                                now
                            ]?,
                        )?;
                    }
                    sql.exec(
                        "UPDATE recipient_stats \
                         SET last_sequence = ?, message_count = ?, total_bytes = ? \
                         WHERE only = 0",
                        params![
                            MAX_RECIPIENT_MESSAGES as u64,
                            MAX_RECIPIENT_MESSAGES as u64,
                            (MAX_RECIPIENT_MESSAGES as u64) * 2
                        ]?,
                    )?;
                    Ok(())
                })
                .unwrap();
            // New message rejected as MailboxFull without advancing sequence.
            assert_eq!(
                store
                    .push_v3(&tok(1), b"h", b"c", None, None, now + 1)
                    .unwrap_err()
                    .kind(),
                StorageErrorKind::MailboxFull
            );
            assert_eq!(stats(&env).last_sequence, MAX_RECIPIENT_MESSAGES as u64);
            // Duplicate retry still succeeds at capacity!
            assert_eq!(
                store
                    .push_v3(&tok(1), b"h", b"c", None, Some(&cid), now + 2)
                    .unwrap(),
                (1, false)
            );
            // ACK frees capacity.
            assert_eq!(store.ack_messages_v3(1).unwrap(), 1);
            assert_eq!(
                store
                    .push_v3(&tok(1), b"h", b"c", None, None, now + 3)
                    .unwrap(),
                (MAX_RECIPIENT_MESSAGES as u64 + 1, true)
            );
        }

        #[test]
        fn targeted_revocation_capture_survives_wildcard_compaction_versioned_first_and_cold_restart()
         {
            let env = TestIdentity::new(100_000);
            let now = 1_000_000;
            let bob = publish_bob(&env, now);
            let store = env.store();

            // 1. Unversioned capture followed by wildcard compaction + cold restart.
            store
                .register_write_token_v3(
                    &RegisterWriteTokenV3Record {
                        recipient: bob,
                        peer_slot_id: slot(1),
                        token_hash: tok(1),
                        grant_version: 5,
                        pin_active: true,
                        timestamp: now,
                    },
                    now,
                )
                .unwrap();
            assert_eq!(
                store
                    .revoke_write_token_v3(
                        &RevokeWriteTokenV3Record {
                            recipient: bob,
                            peer_slot_id: slot(1),
                            token_hash: Some(tok(1)),
                            min_grant_version: 3,
                            target_through_version: None,
                        },
                        now + 1,
                    )
                    .unwrap(),
                1
            );
            // Wildcard raises slot floor to 5 (compacts enforcement-only rows, retains capture).
            assert_eq!(
                store
                    .revoke_write_token_v3(
                        &RevokeWriteTokenV3Record {
                            recipient: bob,
                            peer_slot_id: slot(1),
                            token_hash: None,
                            min_grant_version: 5,
                            target_through_version: None,
                        },
                        now + 2,
                    )
                    .unwrap(),
                0
            );
            // Register v6 and simulate cold DO restart before retrying the original unversioned revoke.
            store
                .register_write_token_v3(
                    &RegisterWriteTokenV3Record {
                        recipient: bob,
                        peer_slot_id: slot(1),
                        token_hash: tok(1),
                        grant_version: 6,
                        pin_active: true,
                        timestamp: now + 3,
                    },
                    now + 3,
                )
                .unwrap();
            let cold_cache = crate::objects::identity::SchemaCache::default();
            let cold = env.store_with_cache(&cold_cache);
            assert_eq!(
                cold.revoke_write_token_v3(
                    &RevokeWriteTokenV3Record {
                        recipient: bob,
                        peer_slot_id: slot(1),
                        token_hash: Some(tok(1)),
                        min_grant_version: 3,
                        target_through_version: None,
                    },
                    now + 4,
                )
                .unwrap(),
                0
            );
            assert!(cold.has_write_token(&tok(1)).unwrap());

            // 2. Versioned-first revocation must NOT prevent a subsequent first unversioned capture.
            cold.register_write_token_v3(
                &RegisterWriteTokenV3Record {
                    recipient: bob,
                    peer_slot_id: slot(2),
                    token_hash: tok(2),
                    grant_version: 5,
                    pin_active: true,
                    timestamp: now + 5,
                },
                now + 5,
            )
            .unwrap();
            assert_eq!(
                cold.revoke_write_token_v3(
                    &RevokeWriteTokenV3Record {
                        recipient: bob,
                        peer_slot_id: slot(2),
                        token_hash: Some(tok(2)),
                        min_grant_version: 3,
                        target_through_version: Some(5),
                    },
                    now + 6,
                )
                .unwrap(),
                1
            );
            cold.register_write_token_v3(
                &RegisterWriteTokenV3Record {
                    recipient: bob,
                    peer_slot_id: slot(2),
                    token_hash: tok(2),
                    grant_version: 6,
                    pin_active: true,
                    timestamp: now + 7,
                },
                now + 7,
            )
            .unwrap();
            // First unversioned revoke captures v6.
            assert_eq!(
                cold.revoke_write_token_v3(
                    &RevokeWriteTokenV3Record {
                        recipient: bob,
                        peer_slot_id: slot(2),
                        token_hash: Some(tok(2)),
                        min_grant_version: 3,
                        target_through_version: None,
                    },
                    now + 8,
                )
                .unwrap(),
                1
            );
            // Register v7 and retry unversioned revoke -> v7 MUST survive.
            cold.register_write_token_v3(
                &RegisterWriteTokenV3Record {
                    recipient: bob,
                    peer_slot_id: slot(2),
                    token_hash: tok(2),
                    grant_version: 7,
                    pin_active: true,
                    timestamp: now + 9,
                },
                now + 9,
            )
            .unwrap();
            assert_eq!(
                cold.revoke_write_token_v3(
                    &RevokeWriteTokenV3Record {
                        recipient: bob,
                        peer_slot_id: slot(2),
                        token_hash: Some(tok(2)),
                        min_grant_version: 3,
                        target_through_version: None,
                    },
                    now + 10,
                )
                .unwrap(),
                0
            );
            assert!(cold.has_write_token(&tok(2)).unwrap());
        }

        #[test]
        fn ack_messages_v3_reports_revoked_peer_tombstone_deadline_when_emptied() {
            let env = TestIdentity::new(100_000);
            let now = 1_100_000;
            let bob = publish_bob(&env, now);
            let store = env.store();

            store
                .register_write_token_v3(
                    &RegisterWriteTokenV3Record {
                        recipient: bob,
                        peer_slot_id: slot(1),
                        token_hash: tok(1),
                        grant_version: 1,
                        pin_active: true,
                        timestamp: now,
                    },
                    now,
                )
                .unwrap();
            let (seq1, _) = store.push_v3(&tok(1), b"h", b"b", None, None, now).unwrap();
            assert_eq!(seq1, 1);

            let revoke_at = now + 50;
            assert_eq!(
                store
                    .revoke_write_token_v3(
                        &RevokeWriteTokenV3Record {
                            recipient: bob,
                            peer_slot_id: slot(1),
                            token_hash: None,
                            min_grant_version: 2,
                            target_through_version: None,
                        },
                        revoke_at,
                    )
                    .unwrap(),
                1
            );

            // ACKing the final queued message empties the revoked peer grant and returns its
            // exact tombstone prune deadline when not yet due.
            let (deleted, tombstone_at) = store
                .ack_messages_v3_with_alarm(1, Some(revoke_at + 10))
                .unwrap();
            assert_eq!(deleted, 1);
            assert_eq!(
                tombstone_at,
                Some(revoke_at + REVOCATION_TOMBSTONE_TTL_MS + 1)
            );
        }

        #[test]
        fn ack_messages_immediately_prunes_already_due_revoked_peer_grant() {
            let env = TestIdentity::new(100_000);
            let now = 1_100_000;
            let bob = publish_bob(&env, now);
            let store = env.store();

            store
                .register_write_token_v3(
                    &RegisterWriteTokenV3Record {
                        recipient: bob,
                        peer_slot_id: slot(1),
                        token_hash: tok(1),
                        grant_version: 1,
                        pin_active: true,
                        timestamp: now,
                    },
                    now,
                )
                .unwrap();
            let (seq1, _) = store.push_v3(&tok(1), b"h", b"b", None, None, now).unwrap();
            assert_eq!(seq1, 1);

            let revoke_at = now + 50;
            store
                .revoke_write_token_v3(
                    &RevokeWriteTokenV3Record {
                        recipient: bob,
                        peer_slot_id: slot(1),
                        token_hash: None,
                        min_grant_version: 2,
                        target_through_version: None,
                    },
                    revoke_at,
                )
                .unwrap();

            let after_ttl = revoke_at + REVOCATION_TOMBSTONE_TTL_MS + 1;
            assert_eq!(
                store
                    .earliest_revoked_tombstone_for_ack(1, after_ttl)
                    .unwrap(),
                None
            );
            let (deleted, tombstone_at) = store
                .ack_messages_v3_with_alarm(1, Some(after_ttl))
                .unwrap();
            assert_eq!(deleted, 1);
            assert_eq!(tombstone_at, None);
            let remaining: CountRow = env
                .sql
                .query_one(
                    "SELECT count(*) AS count FROM peer_grants WHERE peer_slot_id = ?",
                    params![slot(1).as_slice()].unwrap(),
                )
                .unwrap();
            assert_eq!(remaining.count, 0);
        }

        #[test]
        fn push_v3_reclaims_expired_rows_on_quota_rejection_preserving_sequence_and_dedup() {
            let retention = 10_000;
            let env = TestIdentity::new(retention);
            let now = 1_500_000;
            let bob = publish_bob(&env, now);
            let store = env.store();

            store
                .register_write_token_v3(
                    &RegisterWriteTokenV3Record {
                        recipient: bob,
                        peer_slot_id: slot(1),
                        token_hash: tok(1),
                        grant_version: 1,
                        pin_active: true,
                        timestamp: now,
                    },
                    now,
                )
                .unwrap();

            // Fill peer's byte quota using a small number of large messages, keeping one dedup ID.
            let cid_old = [0xAA; 16];
            let payload = vec![0x77; 32 * 1024];
            let (seq1, inserted) = store
                .push_v3(&tok(1), b"hdr", &payload, None, Some(&cid_old), now)
                .unwrap();
            assert_eq!((seq1, inserted), (1, true));
            // Simulate a full peer queue of expired rows by pushing 1 more row and filling quota
            // via 2,000 expired rows directly matching real accounting.
            let mut total_bytes = (3 + payload.len()) as u64;
            env.sql
                .transaction_sync(|sql| {
                    for seq in 2..=(MAX_QUEUE_MESSAGES as u64) {
                        sql.exec(
                            "INSERT INTO mailbox_v3 \
                             (sequence, peer_slot_id, token_hash, header, content, carried_initial, bytes, created_at) \
                             VALUES (?, ?, ?, ?, ?, NULL, 2, ?)",
                            params![
                                seq,
                                slot(1).as_slice(),
                                tok(1).as_slice(),
                                b"h".as_slice(),
                                b"c".as_slice(),
                                now
                            ]?,
                        )?;
                        total_bytes += 2;
                    }
                    sql.exec(
                        "UPDATE peer_grants SET message_count = ?, total_bytes = ? WHERE peer_slot_id = ?",
                        params![MAX_QUEUE_MESSAGES as u64, total_bytes, slot(1).as_slice()]?,
                    )?;
                    sql.exec(
                        "UPDATE recipient_stats SET last_sequence = ?, message_count = ?, total_bytes = ? WHERE only = 0",
                        params![MAX_QUEUE_MESSAGES as u64, MAX_QUEUE_MESSAGES as u64, total_bytes]?,
                    )?;
                    Ok(())
                })
                .unwrap();

            // Before retention elapses, push MUST still reject with MailboxFull.
            assert_eq!(
                store
                    .push_v3(&tok(1), b"h", b"new", None, None, now + retention)
                    .unwrap_err()
                    .kind(),
                StorageErrorKind::MailboxFull
            );

            // Once retention elapses (`created_at < now_ms - retention`), push MUST reclaim the
            // expired rows transactionally, preserve `last_sequence` and `dedup`, and succeed!
            let after_exp = now + retention + 1;
            let (next_seq, next_inserted) = store
                .push_v3(&tok(1), b"h", b"new", None, None, after_exp)
                .unwrap();
            assert_eq!(next_seq, MAX_QUEUE_MESSAGES as u64 + 1);
            assert!(next_inserted);

            let s = stats(&env);
            assert_eq!(s.last_sequence, MAX_QUEUE_MESSAGES as u64 + 1);
            assert_eq!(s.message_count, 1);
            assert_eq!(s.total_bytes, 4);

            // Dedup tombstone from seq 1 (24h TTL > 10s retention) MUST still be preserved!
            assert_eq!(
                store
                    .push_v3(
                        &tok(1),
                        b"hdr",
                        &payload,
                        None,
                        Some(&cid_old),
                        after_exp + 1
                    )
                    .unwrap(),
                (1, false)
            );
        }

        #[test]
        fn ack_and_expiry_fail_closed_and_roll_back_on_understated_counters() {
            let env = TestIdentity::new(10_000);
            let now = 1_600_000;
            let bob = publish_bob(&env, now);
            let store = env.store();

            store
                .register_write_token_v3(
                    &RegisterWriteTokenV3Record {
                        recipient: bob,
                        peer_slot_id: slot(1),
                        token_hash: tok(1),
                        grant_version: 1,
                        pin_active: true,
                        timestamp: now,
                    },
                    now,
                )
                .unwrap();
            store
                .push_v3(&tok(1), b"hdr", b"payload", None, None, now)
                .unwrap();

            // Understate `peer_grants.total_bytes` -> ACK must fail as Corrupt and roll back deletion.
            env.sql
                .exec(
                    "UPDATE peer_grants SET total_bytes = 1 WHERE peer_slot_id = ?",
                    params![slot(1).as_slice()].unwrap(),
                )
                .unwrap();
            assert_eq!(
                store.ack_messages_v3(1).unwrap_err().kind(),
                StorageErrorKind::Corrupt
            );
            let rows_after_peer_err: CountRow = env
                .sql
                .query_one("SELECT count(*) AS count FROM mailbox_v3", vec![])
                .unwrap();
            assert_eq!(rows_after_peer_err.count, 1);

            // Restore peer counters, understate `recipient_stats.message_count` -> ACK & expiry roll back!
            env.sql
                .exec(
                    "UPDATE peer_grants SET total_bytes = 10 WHERE peer_slot_id = ?",
                    params![slot(1).as_slice()].unwrap(),
                )
                .unwrap();
            env.sql
                .exec(
                    "UPDATE recipient_stats SET message_count = 0 WHERE only = 0",
                    vec![],
                )
                .unwrap();
            assert_eq!(
                store.ack_messages_v3(1).unwrap_err().kind(),
                StorageErrorKind::Corrupt
            );
            assert!(store.expire_messages_and_initials(now + 20_000).is_err());
            let rows_after_stats_err: CountRow = env
                .sql
                .query_one("SELECT count(*) AS count FROM mailbox_v3", vec![])
                .unwrap();
            assert_eq!(rows_after_stats_err.count, 1);
        }

        #[test]
        fn fetch_signed_v3_rejects_understated_mailbox_bytes_and_rolls_back_piggybacked_ack() {
            let env = TestIdentity::new(100_000);
            let now = 1_700_000;
            let bob = publish_bob(&env, now);
            let store = env.store();

            store
                .register_write_token_v3(
                    &RegisterWriteTokenV3Record {
                        recipient: bob,
                        peer_slot_id: slot(1),
                        token_hash: tok(1),
                        grant_version: 1,
                        pin_active: true,
                        timestamp: now,
                    },
                    now,
                )
                .unwrap();
            store
                .push_v3(&tok(1), b"h1", b"first-body", None, None, now)
                .unwrap();
            store
                .push_v3(&tok(1), b"h2", b"second-body-much-longer", None, None, now)
                .unwrap();

            // Tamper with persisted `bytes` on seq 2 so it claims only 1 byte.
            env.sql
                .exec("UPDATE mailbox_v3 SET bytes = 1 WHERE sequence = 2", vec![])
                .unwrap();

            let err = store.fetch_signed_v3(0, 10, 16, 1, now).unwrap_err();
            assert_eq!(err.kind(), StorageErrorKind::Corrupt);

            // Piggybacked ACK of seq 1 MUST have rolled back.
            let count: CountRow = env
                .sql
                .query_one("SELECT count(*) AS count FROM mailbox_v3", vec![])
                .unwrap();
            assert_eq!(count.count, 2);

            // Deleting a row with understated `bytes` MUST fail closed instead of leaving phantom
            // bytes charged to `peer_grants` / `recipient_stats`.
            assert_eq!(
                store.ack_messages_v3(2).unwrap_err().kind(),
                StorageErrorKind::Corrupt
            );
            let count_after_ack: CountRow = env
                .sql
                .query_one("SELECT count(*) AS count FROM mailbox_v3", vec![])
                .unwrap();
            assert_eq!(count_after_ack.count, 2);

            // Overstating the first row's `bytes` beyond `max_size` MUST fail as Corrupt in Step 1
            // instead of returning an indefinitely empty page with `has_more = true`.
            env.sql
                .exec(
                    "UPDATE mailbox_v3 SET bytes = 25 WHERE sequence = 2",
                    vec![],
                )
                .unwrap();
            env.sql
                .exec(
                    "UPDATE mailbox_v3 SET bytes = 99999999 WHERE sequence = 1",
                    vec![],
                )
                .unwrap();
            assert_eq!(
                store
                    .fetch_signed_v3(0, 10, 1024, 0, now)
                    .unwrap_err()
                    .kind(),
                StorageErrorKind::Corrupt
            );
        }

        #[test]
        fn partial_ack_does_not_delete_revoked_grant_or_orphan_rows_when_peer_count_understated() {
            let env = TestIdentity::new(100_000);
            let now = 1_750_000;
            let bob = publish_bob(&env, now);
            let store = env.store();

            store
                .register_write_token_v3(
                    &RegisterWriteTokenV3Record {
                        recipient: bob,
                        peer_slot_id: slot(1),
                        token_hash: tok(1),
                        grant_version: 1,
                        pin_active: true,
                        timestamp: now,
                    },
                    now,
                )
                .unwrap();
            store
                .push_v3(&tok(1), b"h1", b"body1", None, None, now)
                .unwrap();
            store
                .push_v3(&tok(1), b"h2", b"body2", None, None, now + 1)
                .unwrap();

            let revoke_at = now + 10;
            store
                .revoke_write_token_v3(
                    &RevokeWriteTokenV3Record {
                        recipient: bob,
                        peer_slot_id: slot(1),
                        token_hash: None,
                        min_grant_version: 2,
                        target_through_version: None,
                    },
                    revoke_at,
                )
                .unwrap();

            // Understate `peer_grants.message_count = 1` (while 2 messages remain) and advance
            // past tombstone TTL. Partial ACK of seq 1 MUST roll back as Corrupt instead of
            // deleting `peer_grants` and orphaning seq 2.
            env.sql
                .exec(
                    "UPDATE peer_grants SET message_count = 1, total_bytes = 7 WHERE peer_slot_id = ?",
                    params![slot(1).as_slice()].unwrap(),
                )
                .unwrap();
            let after_ttl = revoke_at + REVOCATION_TOMBSTONE_TTL_MS + 1;
            assert_eq!(
                store
                    .ack_messages_v3_with_alarm(1, Some(after_ttl))
                    .unwrap_err()
                    .kind(),
                StorageErrorKind::Corrupt
            );
            let remaining_msgs: CountRow = env
                .sql
                .query_one("SELECT count(*) AS count FROM mailbox_v3", vec![])
                .unwrap();
            let remaining_grant: CountRow = env
                .sql
                .query_one(
                    "SELECT count(*) AS count FROM peer_grants WHERE peer_slot_id = ?",
                    params![slot(1).as_slice()].unwrap(),
                )
                .unwrap();
            assert_eq!(remaining_msgs.count, 2);
            assert_eq!(remaining_grant.count, 1);
        }

        #[test]
        fn expire_dedup_bounded_deletes_in_capped_batches_and_reports_remaining_work() {
            let env = TestIdentity::new(100_000);
            let now = 1_800_000;
            let bob = publish_bob(&env, now);
            let store = env.store();

            store
                .register_write_token_v3(
                    &RegisterWriteTokenV3Record {
                        recipient: bob,
                        peer_slot_id: slot(1),
                        token_hash: tok(1),
                        grant_version: 1,
                        pin_active: true,
                        timestamp: now,
                    },
                    now,
                )
                .unwrap();

            let total_rows = DEDUP_EXPIRE_BATCH_LIMIT + 37;
            env.sql
                .transaction_sync(|sql| {
                    for i in 0..total_rows {
                        let mut cid = [0u8; 16];
                        cid[..8].copy_from_slice(&i.to_be_bytes());
                        sql.exec(
                            "INSERT INTO dedup (token_hash, client_message_id, sequence, created_at, expires_at) \
                             VALUES (?, ?, ?, ?, ?)",
                            params![tok(1).as_slice(), cid.as_slice(), i + 1, now, now + 100 + i]?,
                        )?;
                    }
                    sql.exec(
                        "INSERT INTO dedup_counts (token_hash, count) VALUES (?, ?)",
                        params![tok(1).as_slice(), total_rows]?,
                    )?;
                    Ok(())
                })
                .unwrap();

            let expire_now = now + 100 + total_rows;
            // First bounded call deletes exactly DEDUP_EXPIRE_BATCH_LIMIT rows and reports more work.
            assert!(store.expire_dedup_bounded(expire_now).unwrap());
            let after_first: CountRow = env
                .sql
                .query_one("SELECT count(*) AS count FROM dedup", vec![])
                .unwrap();
            assert_eq!(after_first.count, 37);
            let count_row: CountRow = env
                .sql
                .query_one(
                    "SELECT count FROM dedup_counts WHERE token_hash = ?",
                    params![tok(1).as_slice()].unwrap(),
                )
                .unwrap();
            assert_eq!(count_row.count, 37);

            // Second bounded call deletes the remaining 37 rows, removes `dedup_counts`, and reports caught up.
            assert!(!store.expire_dedup_bounded(expire_now).unwrap());
            let after_second: CountRow = env
                .sql
                .query_one("SELECT count(*) AS count FROM dedup", vec![])
                .unwrap();
            assert_eq!(after_second.count, 0);
            let remaining_counts: CountRow = env
                .sql
                .query_one("SELECT count(*) AS count FROM dedup_counts", vec![])
                .unwrap();
            assert_eq!(remaining_counts.count, 0);
        }

        #[test]
        fn dedup_clock_regression_matches_memory_store_parity() {
            use futures_util::FutureExt;
            use storage::{MailboxStoreV3, MemoryStore};

            let env = TestIdentity::new(100_000);
            let now = 2_000_000;
            let bob = publish_bob(&env, now);
            let sqlite = env.store();

            let memory = MemoryStore::default();
            let (root, _) = bob_account();
            let cert = DelegationCert::from_raw_parts(
                V3_PROTOCOL_VERSION,
                root.as_bytes(),
                &vec![0x11; OP_PUBLIC_KEY_LENGTH],
                &vec![0x01; pq_identity::IK_KEM_PUBLIC_KEY_LENGTH],
                1,
                now,
                now + DEFAULT_CERT_TTL_MS,
                &vec![0x33; ROOT_SIGNATURE_LENGTH],
            )
            .unwrap();
            let ek = Bytes::from(vec![0x44; ML_KEM_1024_EK_LENGTH]);
            let id = spk_id(&ek).unwrap();
            let sig = OpSignature::from_slice(&vec![0x55; OP_SIGNATURE_LENGTH]).unwrap();
            let spk = StoredSpkV3 {
                generation: 1,
                spk_id: id,
                spk_ek: ek,
                spk_sig: sig.clone(),
            };
            let manifest = StoredCapabilityManifestV3 {
                version: V3_PROTOCOL_VERSION,
                audience: "relay.example".into(),
                account_id: bob,
                cert_seq: 1,
                manifest_seq: 1,
                generation: 1,
                issued_at: now,
                expires_at: now + DEFAULT_CERT_TTL_MS,
                spk_id: id,
                signature: sig,
                manifest_blob: Bytes::from_static(b"manifest"),
            };
            storage::HandshakeStoreV3::publish_v3(
                &memory,
                PublishV3Record {
                    mutation: storage::testing::test_mutation(0, 0, 0),
                    cert,
                    manifest,
                    spk_update: SpkPublishV3::Install {
                        spk,
                        initial_opk_batch: None,
                    },
                    compromise_revoke: false,
                    notify_key: [0x77; 32].into(),
                    timestamp: now,
                },
                now,
            )
            .now_or_never()
            .unwrap()
            .unwrap();

            let grant_a = RegisterWriteTokenV3Record {
                recipient: bob,
                peer_slot_id: slot(1),
                token_hash: tok(1),
                grant_version: 1,
                pin_active: true,
                timestamp: now,
            };
            let grant_b = RegisterWriteTokenV3Record {
                recipient: bob,
                peer_slot_id: slot(2),
                token_hash: tok(2),
                grant_version: 1,
                pin_active: true,
                timestamp: now,
            };
            for grant in [grant_a, grant_b] {
                sqlite.register_write_token_v3(&grant, now).unwrap();
                memory
                    .register_write_token_v3(grant, now)
                    .now_or_never()
                    .unwrap()
                    .unwrap();
            }

            // Single-token clock regression: A -> B (same token at A expiry) -> A (1 ms earlier).
            let cid_a = [0xAA; 16];
            let cid_b = [0xBB; 16];
            let sql_1 = sqlite
                .push_v3(&tok(1), b"h", b"a", None, Some(&cid_a), now)
                .unwrap()
                .0;
            let mem_1 = memory
                .push_v3(
                    &bob,
                    &tok(1),
                    Bytes::from_static(b"h"),
                    Bytes::from_static(b"a"),
                    None,
                    Some(cid_a),
                    now,
                )
                .now_or_never()
                .unwrap()
                .unwrap();
            assert_eq!((sql_1, mem_1), (1, 1));

            let exp_ts = now + DEDUP_TTL_MS;
            let sql_2 = sqlite
                .push_v3(&tok(1), b"h", b"b", None, Some(&cid_b), exp_ts)
                .unwrap()
                .0;
            let mem_2 = memory
                .push_v3(
                    &bob,
                    &tok(1),
                    Bytes::from_static(b"h"),
                    Bytes::from_static(b"b"),
                    None,
                    Some(cid_b),
                    exp_ts,
                )
                .now_or_never()
                .unwrap()
                .unwrap();
            assert_eq!((sql_2, mem_2), (2, 2));

            let regressed = exp_ts - 1;
            let sql_3 = sqlite
                .push_v3(&tok(1), b"h", b"a", None, Some(&cid_a), regressed)
                .unwrap()
                .0;
            let mem_3 = memory
                .push_v3(
                    &bob,
                    &tok(1),
                    Bytes::from_static(b"h"),
                    Bytes::from_static(b"a"),
                    None,
                    Some(cid_a),
                    regressed,
                )
                .now_or_never()
                .unwrap()
                .unwrap();
            assert_eq!((sql_3, mem_3), (3, 3));

            // Cross-token clock regression: token A -> token B (at A expiry) -> retry token A 1 ms earlier.
            let cid_c = [0xCC; 16];
            let cid_d = [0xDD; 16];
            let t2 = exp_ts + 10_000;
            let sql_4 = sqlite
                .push_v3(&tok(1), b"h", b"c", None, Some(&cid_c), t2)
                .unwrap()
                .0;
            let mem_4 = memory
                .push_v3(
                    &bob,
                    &tok(1),
                    Bytes::from_static(b"h"),
                    Bytes::from_static(b"c"),
                    None,
                    Some(cid_c),
                    t2,
                )
                .now_or_never()
                .unwrap()
                .unwrap();
            assert_eq!((sql_4, mem_4), (4, 4));

            let exp_t2 = t2 + DEDUP_TTL_MS;
            let sql_5 = sqlite
                .push_v3(&tok(2), b"h", b"d", None, Some(&cid_d), exp_t2)
                .unwrap()
                .0;
            let mem_5 = memory
                .push_v3(
                    &bob,
                    &tok(2),
                    Bytes::from_static(b"h"),
                    Bytes::from_static(b"d"),
                    None,
                    Some(cid_d),
                    exp_t2,
                )
                .now_or_never()
                .unwrap()
                .unwrap();
            assert_eq!((sql_5, mem_5), (5, 5));

            let sql_6 = sqlite
                .push_v3(&tok(1), b"h", b"c", None, Some(&cid_c), exp_t2 - 1)
                .unwrap()
                .0;
            let mem_6 = memory
                .push_v3(
                    &bob,
                    &tok(1),
                    Bytes::from_static(b"h"),
                    Bytes::from_static(b"c"),
                    None,
                    Some(cid_c),
                    exp_t2 - 1,
                )
                .now_or_never()
                .unwrap()
                .unwrap();
            assert_eq!((sql_6, mem_6), (6, 6));

            // 65-entry cross-token clock regression: 64 distinct IDs on token A at `t3`, 65th ID
            // at `t3 + 1`, token B push at `t3 + 1 + DEDUP_TTL_MS`, then retry token A's 65th ID
            // 1 ms earlier (`t3 + DEDUP_TTL_MS`). Both SQLite and `MemoryStore` must prune token
            // A's entire expired bucket during token B's sweep and allocate a fresh sequence.
            let t3 = exp_t2 + 10_000;
            let mut last_cid = [0u8; 16];
            for i in 0..65u64 {
                let mut cid = [0u8; 16];
                cid[0] = 0xE5;
                cid[8..16].copy_from_slice(&i.to_be_bytes());
                let ts = if i == 64 { t3 + 1 } else { t3 };
                let s = sqlite
                    .push_v3(&tok(1), b"h", b"m", None, Some(&cid), ts)
                    .unwrap()
                    .0;
                let m = memory
                    .push_v3(
                        &bob,
                        &tok(1),
                        Bytes::from_static(b"h"),
                        Bytes::from_static(b"m"),
                        None,
                        Some(cid),
                        ts,
                    )
                    .now_or_never()
                    .unwrap()
                    .unwrap();
                assert_eq!(s, m);
                last_cid = cid;
            }
            let sweep_ts = t3 + 1 + DEDUP_TTL_MS;
            let cid_b_sweep = [0xF0; 16];
            let s_b = sqlite
                .push_v3(&tok(2), b"h", b"b", None, Some(&cid_b_sweep), sweep_ts)
                .unwrap()
                .0;
            let m_b = memory
                .push_v3(
                    &bob,
                    &tok(2),
                    Bytes::from_static(b"h"),
                    Bytes::from_static(b"b"),
                    None,
                    Some(cid_b_sweep),
                    sweep_ts,
                )
                .now_or_never()
                .unwrap()
                .unwrap();
            assert_eq!(s_b, m_b);

            let s_retry = sqlite
                .push_v3(&tok(1), b"h", b"m", None, Some(&last_cid), sweep_ts - 1)
                .unwrap()
                .0;
            let m_retry = memory
                .push_v3(
                    &bob,
                    &tok(1),
                    Bytes::from_static(b"h"),
                    Bytes::from_static(b"m"),
                    None,
                    Some(last_cid),
                    sweep_ts - 1,
                )
                .now_or_never()
                .unwrap()
                .unwrap();
            assert_eq!(s_retry, m_retry);
            assert_eq!(s_retry, s_b + 1);

            // >8-bucket (9 distinct tokens) cross-token clock regression: both SQLite and
            // `MemoryStore` select the 8 oldest expired buckets in `(expires_at ASC, token_hash ASC)`
            // order, so retrying the 9th token 1 ms earlier produces identical outcomes.
            let t4 = sweep_ts + 10_000;
            for idx in 10u32..=19u32 {
                let grant = RegisterWriteTokenV3Record {
                    recipient: bob,
                    peer_slot_id: slot(idx),
                    token_hash: tok(idx),
                    grant_version: 1,
                    pin_active: true,
                    timestamp: t4,
                };
                sqlite.register_write_token_v3(&grant, t4).unwrap();
                memory
                    .register_write_token_v3(grant, t4)
                    .now_or_never()
                    .unwrap()
                    .unwrap();
            }
            let mut ninth_cid = [0u8; 16];
            for offset in 0u64..9 {
                let tok_idx = 10 + offset as u32;
                let mut cid = [0u8; 16];
                cid[0] = 0xD9;
                cid[8..16].copy_from_slice(&offset.to_be_bytes());
                let s = sqlite
                    .push_v3(&tok(tok_idx), b"h", b"m", None, Some(&cid), t4 + offset)
                    .unwrap()
                    .0;
                let m = memory
                    .push_v3(
                        &bob,
                        &tok(tok_idx),
                        Bytes::from_static(b"h"),
                        Bytes::from_static(b"m"),
                        None,
                        Some(cid),
                        t4 + offset,
                    )
                    .now_or_never()
                    .unwrap()
                    .unwrap();
                assert_eq!(s, m);
                if offset == 8 {
                    ninth_cid = cid;
                }
            }
            let t4_sweep = t4 + 8 + DEDUP_TTL_MS;
            let cid_10th = [0xDA; 16];
            let s10 = sqlite
                .push_v3(&tok(19), b"h", b"x", None, Some(&cid_10th), t4_sweep)
                .unwrap()
                .0;
            let m10 = memory
                .push_v3(
                    &bob,
                    &tok(19),
                    Bytes::from_static(b"h"),
                    Bytes::from_static(b"x"),
                    None,
                    Some(cid_10th),
                    t4_sweep,
                )
                .now_or_never()
                .unwrap()
                .unwrap();
            assert_eq!(s10, m10);

            let s9_retry = sqlite
                .push_v3(&tok(18), b"h", b"m", None, Some(&ninth_cid), t4_sweep - 1)
                .unwrap()
                .0;
            let m9_retry = memory
                .push_v3(
                    &bob,
                    &tok(18),
                    Bytes::from_static(b"h"),
                    Bytes::from_static(b"m"),
                    None,
                    Some(ninth_cid),
                    t4_sweep - 1,
                )
                .now_or_never()
                .unwrap()
                .unwrap();
            assert_eq!(s9_retry, m9_retry);
        }

        #[test]
        fn push_v3_fails_closed_when_recipient_stats_missing() {
            let env = TestIdentity::new(100_000);
            let now = 2_100_000;
            let bob = publish_bob(&env, now);
            let store = env.store();

            store
                .register_write_token_v3(
                    &RegisterWriteTokenV3Record {
                        recipient: bob,
                        peer_slot_id: slot(1),
                        token_hash: tok(1),
                        grant_version: 1,
                        pin_active: true,
                        timestamp: now,
                    },
                    now,
                )
                .unwrap();
            let (seq1, inserted) = store
                .push_v3(&tok(1), b"hdr", b"one", None, None, now)
                .unwrap();
            assert_eq!((seq1, inserted), (1, true));
            assert_eq!(store.ack_messages_v3(1).unwrap(), 1);

            // Simulate inconsistent storage where `recipient_stats` vanished after ACK.
            env.sql
                .exec("DELETE FROM recipient_stats WHERE only = 0", vec![])
                .unwrap();

            let err = store
                .push_v3(&tok(1), b"hdr", b"two", None, None, now + 1)
                .unwrap_err();
            assert_eq!(err.kind(), StorageErrorKind::Corrupt);

            // Transaction must have rolled back without allocating seq 1 or recreating stats.
            let msg_rows: CountRow = env
                .sql
                .query_one("SELECT count(*) AS count FROM mailbox_v3", vec![])
                .unwrap();
            let stats_rows: CountRow = env
                .sql
                .query_one("SELECT count(*) AS count FROM recipient_stats", vec![])
                .unwrap();
            assert_eq!(msg_rows.count, 0);
            assert_eq!(stats_rows.count, 0);

            // Registering another peer MUST ALSO fail as Corrupt instead of recreating
            // `recipient_stats` with `last_sequence = 0` (Round 8b diff-review #3).
            let reg_err = store
                .register_write_token_v3(
                    &RegisterWriteTokenV3Record {
                        recipient: bob,
                        peer_slot_id: slot(2),
                        token_hash: tok(2),
                        grant_version: 1,
                        pin_active: true,
                        timestamp: now + 2,
                    },
                    now + 2,
                )
                .unwrap_err();
            assert_eq!(reg_err.kind(), StorageErrorKind::Corrupt);
            let stats_rows_after_reg: CountRow = env
                .sql
                .query_one("SELECT count(*) AS count FROM recipient_stats", vec![])
                .unwrap();
            assert_eq!(stats_rows_after_reg.count, 0);
        }

        #[test]
        fn partial_ack_validates_understated_overstated_and_zero_byte_residuals() {
            let env = TestIdentity::new(100_000);
            let now = 2_200_000;
            let bob = publish_bob(&env, now);
            let store = env.store();

            for idx in [1u32, 2u32] {
                store
                    .register_write_token_v3(
                        &RegisterWriteTokenV3Record {
                            recipient: bob,
                            peer_slot_id: slot(idx),
                            token_hash: tok(idx),
                            grant_version: 1,
                            pin_active: true,
                            timestamp: now,
                        },
                        now,
                    )
                    .unwrap();
            }

            // Two 10-byte messages on peer 1.
            store
                .push_v3(&tok(1), b"hdr1", b"body1!", None, None, now)
                .unwrap();
            store
                .push_v3(&tok(1), b"hdr2", b"body2!", None, None, now + 1)
                .unwrap();

            // 1. Understated peer `total_bytes = 10`: partial ACK leaves `(1, 0)` while a 10-byte
            //    row remains -> must fail as `Corrupt` and roll back.
            env.sql
                .exec(
                    "UPDATE peer_grants SET total_bytes = 10 WHERE peer_slot_id = ?",
                    params![slot(1).as_slice()].unwrap(),
                )
                .unwrap();
            assert_eq!(
                store.ack_messages_v3(1).unwrap_err().kind(),
                StorageErrorKind::Corrupt
            );
            let count: CountRow = env
                .sql
                .query_one("SELECT count(*) AS count FROM mailbox_v3", vec![])
                .unwrap();
            assert_eq!(count.count, 2);

            // 2. Overstated peer `total_bytes > MAX_QUEUE_BYTES`: partial ACK -> `Corrupt` + rollback.
            env.sql
                .exec(
                    "UPDATE peer_grants SET total_bytes = ? WHERE peer_slot_id = ?",
                    params![MAX_QUEUE_BYTES + 20, slot(1).as_slice()].unwrap(),
                )
                .unwrap();
            assert_eq!(
                store.ack_messages_v3(1).unwrap_err().kind(),
                StorageErrorKind::Corrupt
            );
            let count: CountRow = env
                .sql
                .query_one("SELECT count(*) AS count FROM mailbox_v3", vec![])
                .unwrap();
            assert_eq!(count.count, 2);

            // Restore peer 1 to exact 20 bytes; now test recipient_stats understated & overstated.
            env.sql
                .exec(
                    "UPDATE peer_grants SET total_bytes = 20 WHERE peer_slot_id = ?",
                    params![slot(1).as_slice()].unwrap(),
                )
                .unwrap();
            env.sql
                .exec(
                    "UPDATE recipient_stats SET total_bytes = 10 WHERE only = 0",
                    vec![],
                )
                .unwrap();
            assert_eq!(
                store.ack_messages_v3(1).unwrap_err().kind(),
                StorageErrorKind::Corrupt
            );
            let count: CountRow = env
                .sql
                .query_one("SELECT count(*) AS count FROM mailbox_v3", vec![])
                .unwrap();
            assert_eq!(count.count, 2);

            env.sql
                .exec(
                    "UPDATE recipient_stats SET total_bytes = ? WHERE only = 0",
                    params![MAX_RECIPIENT_BYTES + 20].unwrap(),
                )
                .unwrap();
            assert_eq!(
                store.ack_messages_v3(1).unwrap_err().kind(),
                StorageErrorKind::Corrupt
            );
            let count: CountRow = env
                .sql
                .query_one("SELECT count(*) AS count FROM mailbox_v3", vec![])
                .unwrap();
            assert_eq!(count.count, 2);

            // 2b. Ordinary-sized inconsistent peer residuals (`(2, 19) -> (1, 9)`, `(2, 21) -> (1, 11)`,
            //     and `(3, 30) -> (2, 20)` with 2 actual 10-byte rows): must fail as `Corrupt` + rollback!
            for (bad_count, bad_bytes) in [(2u64, 19u64), (2u64, 21u64), (3u64, 30u64)] {
                env.sql
                    .exec(
                        "UPDATE peer_grants SET message_count = ?, total_bytes = ? WHERE peer_slot_id = ?",
                        params![bad_count, bad_bytes, slot(1).as_slice()].unwrap(),
                    )
                    .unwrap();
                assert_eq!(
                    store.ack_messages_v3(1).unwrap_err().kind(),
                    StorageErrorKind::Corrupt
                );
                let count: CountRow = env
                    .sql
                    .query_one("SELECT count(*) AS count FROM mailbox_v3", vec![])
                    .unwrap();
                assert_eq!(count.count, 2);
            }
            env.sql
                .exec(
                    "UPDATE peer_grants SET message_count = 2, total_bytes = 20 WHERE peer_slot_id = ?",
                    params![slot(1).as_slice()].unwrap(),
                )
                .unwrap();

            // 2c. Ordinary-sized inconsistent recipient_stats residuals (`19` / `21` bytes): Corrupt + rollback!
            for bad_bytes in [19u64, 21u64] {
                env.sql
                    .exec(
                        "UPDATE recipient_stats SET total_bytes = ? WHERE only = 0",
                        params![bad_bytes].unwrap(),
                    )
                    .unwrap();
                assert_eq!(
                    store.ack_messages_v3(1).unwrap_err().kind(),
                    StorageErrorKind::Corrupt
                );
                let count: CountRow = env
                    .sql
                    .query_one("SELECT count(*) AS count FROM mailbox_v3", vec![])
                    .unwrap();
                assert_eq!(count.count, 2);
            }

            // Restore exact recipient_stats and ACK both messages cleanly.
            env.sql
                .exec(
                    "UPDATE recipient_stats SET total_bytes = 20 WHERE only = 0",
                    vec![],
                )
                .unwrap();
            assert_eq!(store.ack_messages_v3(2).unwrap(), 2);

            // 3. Legitimate storage-level zero-byte messages MUST still succeed on partial ACK.
            let (z1, _) = store
                .push_v3(&tok(2), b"", b"", None, None, now + 2)
                .unwrap();
            let (z2, _) = store
                .push_v3(&tok(2), b"", b"", None, None, now + 3)
                .unwrap();
            assert_eq!(store.ack_messages_v3(z1).unwrap(), 1);
            let page = store.fetch_signed_v3(0, 10, 1024, 0, now + 4).unwrap();
            assert_eq!(page.messages.len(), 1);
            assert_eq!(page.messages[0].sequence, z2);
        }

        #[test]
        fn negative_mailbox_bytes_return_corrupt_and_roll_back() {
            let env = TestIdentity::new(100_000);
            let now = 2_300_000;
            let bob = publish_bob(&env, now);
            let store = env.store();

            store
                .register_write_token_v3(
                    &RegisterWriteTokenV3Record {
                        recipient: bob,
                        peer_slot_id: slot(1),
                        token_hash: tok(1),
                        grant_version: 1,
                        pin_active: true,
                        timestamp: now,
                    },
                    now,
                )
                .unwrap();
            store
                .push_v3(&tok(1), b"h1", b"body1", None, None, now)
                .unwrap();
            store
                .push_v3(&tok(1), b"h2", b"body2", None, None, now + 1)
                .unwrap();

            env.sql
                .exec(
                    "UPDATE mailbox_v3 SET bytes = -1 WHERE sequence = 2",
                    vec![],
                )
                .unwrap();

            let fetch_err = store.fetch_signed_v3(0, 10, 1024, 1, now + 2).unwrap_err();
            assert_eq!(fetch_err.kind(), StorageErrorKind::Corrupt);
            let ack_err = store.ack_messages_v3(2).unwrap_err();
            assert_eq!(ack_err.kind(), StorageErrorKind::Corrupt);

            // Negative `peer_grants` and `recipient_stats` quota counters also return `Corrupt`
            // (not `Unavailable`) during authorization and push.
            env.sql
                .exec("UPDATE mailbox_v3 SET bytes = 7 WHERE sequence = 2", vec![])
                .unwrap();
            env.sql
                .exec(
                    "UPDATE peer_grants SET total_bytes = -5 WHERE peer_slot_id = ?",
                    params![slot(1).as_slice()].unwrap(),
                )
                .unwrap();
            assert_eq!(
                store.has_write_token(&tok(1)).unwrap_err().kind(),
                StorageErrorKind::Corrupt
            );
            assert_eq!(
                store
                    .push_v3(&tok(1), b"h3", b"body3", None, None, now + 3)
                    .unwrap_err()
                    .kind(),
                StorageErrorKind::Corrupt
            );
            env.sql
                .exec(
                    "UPDATE peer_grants SET total_bytes = 14 WHERE peer_slot_id = ?",
                    params![slot(1).as_slice()].unwrap(),
                )
                .unwrap();
            env.sql
                .exec(
                    "UPDATE recipient_stats SET total_bytes = -5 WHERE only = 0",
                    vec![],
                )
                .unwrap();
            assert_eq!(
                store
                    .push_v3(&tok(1), b"h3", b"body3", None, None, now + 4)
                    .unwrap_err()
                    .kind(),
                StorageErrorKind::Corrupt
            );
        }

        #[test]
        fn batched_ack_statement_count_scales_with_batch_count() {
            use std::cell::Cell;

            use serde::de::DeserializeOwned;
            use worker::SqlStorageValue;

            struct CountingSql<'a> {
                inner: &'a crate::objects::sql::TestSql,
                statements: Cell<usize>,
            }

            impl SqlExec for CountingSql<'_> {
                fn exec(
                    &self,
                    statement: &str,
                    bindings: Vec<SqlStorageValue>,
                ) -> WorkerResult<()> {
                    self.statements.set(self.statements.get() + 1);
                    self.inner.exec(statement, bindings)
                }

                fn exec_batch(&self, statements: &str) -> WorkerResult<()> {
                    self.statements.set(self.statements.get() + 1);
                    self.inner.exec_batch(statements)
                }

                fn query<T: DeserializeOwned>(
                    &self,
                    statement: &str,
                    bindings: Vec<SqlStorageValue>,
                ) -> WorkerResult<Vec<T>> {
                    self.statements.set(self.statements.get() + 1);
                    self.inner.query(statement, bindings)
                }

                fn transaction_sync_result<T, E>(
                    &self,
                    f: impl FnOnce(&Self) -> WorkerResult<std::result::Result<T, E>>,
                ) -> WorkerResult<std::result::Result<T, E>> {
                    self.inner.transaction_sync_result(|_| f(self))
                }
            }

            fn run_for_peers(peer_count: usize) -> usize {
                let env = TestIdentity::new(100_000);
                let now = 2_400_000;
                publish_bob(&env, now);

                env.sql
                    .transaction_sync(|sql| {
                        sql.exec(
                            "INSERT INTO recipient_stats \
                             (only, last_sequence, message_count, total_bytes, authorized_peer_count) \
                             VALUES (0, ?, ?, ?, ?) \
                             ON CONFLICT (only) DO UPDATE SET \
                             last_sequence = excluded.last_sequence, \
                             message_count = excluded.message_count, \
                             total_bytes = excluded.total_bytes, \
                             authorized_peer_count = excluded.authorized_peer_count",
                            params![
                                peer_count as u64,
                                peer_count as u64,
                                (peer_count as u64) * 4,
                                peer_count as u64
                            ]?,
                        )?;
                        for i in 0..peer_count {
                            let mut peer_slot = [0u8; 32];
                            peer_slot[..8].copy_from_slice(&(i as u64 + 1).to_be_bytes());
                            let mut token_hash = [0u8; 64];
                            token_hash[..8].copy_from_slice(&(i as u64 + 1).to_be_bytes());
                            sql.exec(
                                "INSERT INTO peer_grants \
                                 (peer_slot_id, max_version, revoked_below_version, revoked_at, \
                                  active_token_hash, message_count, total_bytes) \
                                 VALUES (?, 1, 0, 0, ?, 1, 4)",
                                params![peer_slot.as_slice(), token_hash.as_slice()]?,
                            )?;
                            sql.exec(
                                "INSERT INTO mailbox_v3 \
                                 (sequence, peer_slot_id, token_hash, header, content, carried_initial, bytes, created_at) \
                                 VALUES (?, ?, ?, ?, ?, NULL, 4, ?)",
                                params![
                                    i as u64 + 1,
                                    peer_slot.as_slice(),
                                    token_hash.as_slice(),
                                    b"hh".as_slice(),
                                    b"bb".as_slice(),
                                    now
                                ]?,
                            )?;
                        }
                        Ok(())
                    })
                    .unwrap();

                let counting = CountingSql {
                    inner: &env.sql,
                    statements: Cell::new(0),
                };
                let store = IdentityStore::new(&counting, &env.cache, 100_000);
                // Warm `has_tables` cache so we measure only the ACK transaction statements.
                assert!(store.has_tables().unwrap());
                counting.statements.set(0);

                let (deleted, _) = store
                    .ack_messages_v3_with_alarm(peer_count as u64, Some(now + 10))
                    .unwrap();
                assert_eq!(deleted, peer_count as u64);
                let final_stats = stats(&env);
                assert_eq!(final_stats.message_count, 0);
                assert_eq!(final_stats.total_bytes, 0);
                counting.statements.get()
            }

            let stmts_1 = run_for_peers(1);
            let stmts_64 = run_for_peers(64);
            let stmts_4096 = run_for_peers(4096);

            // 1 and 64 peers fit in a single batch and must execute the exact same statement count.
            assert_eq!(stmts_1, stmts_64);
            // 4,096 peers = 64 batches: 2 statements/batch + 4 fixed statements (132 total vs 8,196 unbatched).
            let expected_batches = 4096 / PEER_DELETE_BATCH_SIZE;
            assert!(
                stmts_4096 <= expected_batches * 3 + 10,
                "expected batched SQL scaling, got {stmts_4096} statements for 4096 peers"
            );
        }

        #[test]
        fn round8h_warm_ack_amortizes_full_scan_and_preflight_uses_partial_index() {
            use serde::de::DeserializeOwned;
            use std::cell::Cell;
            use worker::SqlStorageValue;

            #[derive(serde::Deserialize)]
            struct PlanRow {
                detail: String,
            }

            struct ScanCountingSql<'a> {
                inner: &'a crate::objects::sql::TestSql,
                full_scans: Cell<usize>,
            }

            impl SqlExec for ScanCountingSql<'_> {
                fn exec(
                    &self,
                    statement: &str,
                    bindings: Vec<SqlStorageValue>,
                ) -> WorkerResult<()> {
                    self.inner.exec(statement, bindings)
                }

                fn exec_batch(&self, statements: &str) -> WorkerResult<()> {
                    self.inner.exec_batch(statements)
                }

                fn query<T: DeserializeOwned>(
                    &self,
                    statement: &str,
                    bindings: Vec<SqlStorageValue>,
                ) -> WorkerResult<Vec<T>> {
                    if statement.contains("sum(length(header) + length(content)")
                        && !statement.contains("WHERE")
                    {
                        self.full_scans.set(self.full_scans.get() + 1);
                    }
                    self.inner.query(statement, bindings)
                }

                fn transaction_sync_result<T, E>(
                    &self,
                    f: impl FnOnce(&Self) -> WorkerResult<std::result::Result<T, E>>,
                ) -> WorkerResult<std::result::Result<T, E>> {
                    self.inner.transaction_sync_result(|_| f(self))
                }
            }

            let env = TestIdentity::new(100_000);
            let now = 2_600_000;
            let bob = publish_bob(&env, now);
            let counting = ScanCountingSql {
                inner: &env.sql,
                full_scans: Cell::new(0),
            };
            let store = IdentityStore::new(&counting, &env.cache, 100_000);

            // 1. L1 + DR #7: Production ACK alarm preflight query uses the dedicated
            //    `peer_grants_revoked_nonempty` partial index instead of scanning `peer_grants`.
            let explain_sql = format!("EXPLAIN QUERY PLAN {ACK_ALARM_PREFLIGHT_SQL}");
            let plan: Vec<PlanRow> = env
                .sql
                .query(
                    &explain_sql,
                    params![now.saturating_sub(1_000), 1u64].unwrap(),
                )
                .unwrap();
            assert!(
                plan.iter()
                    .any(|row| row.detail.contains("peer_grants_revoked_nonempty")),
                "L1: expected production preflight query to use peer_grants_revoked_nonempty index, got: {:?}",
                plan.iter().map(|r| &r.detail).collect::<Vec<_>>()
            );

            // 2. P2-2 + DR #4 + DR #7: Cold partial ACK runs exactly one full mailbox_v3 aggregate
            //    scan and caches verified `(message_count, total_bytes)`. Subsequent warm partial
            //    ACKs and pushes perform ZERO additional full-table scans while still failing
            //    closed on out-of-band counter drift.
            store
                .register_write_token_v3(
                    &RegisterWriteTokenV3Record {
                        recipient: bob,
                        peer_slot_id: slot(1),
                        token_hash: tok(1),
                        grant_version: 1,
                        pin_active: true,
                        timestamp: now,
                    },
                    now,
                )
                .unwrap();
            for i in 0..4u64 {
                store
                    .push_v3(&tok(1), b"hdr", b"payload", None, None, now + i)
                    .unwrap();
            }
            assert_eq!(env.cache.verified_recipient_stats.get(), None);
            assert_eq!(counting.full_scans.get(), 0);

            // Cold partial ACK -> 1 full scan, caches verified (3, 30).
            assert_eq!(store.ack_messages_v3(1).unwrap(), 1);
            assert_eq!(counting.full_scans.get(), 1);
            assert_eq!(env.cache.verified_recipient_stats.get(), Some((3, 30)));

            // Warm partial ACK -> 0 additional full scans, updates cached expectation to (2, 20).
            assert_eq!(store.ack_messages_v3(2).unwrap(), 1);
            assert_eq!(counting.full_scans.get(), 1);
            assert_eq!(env.cache.verified_recipient_stats.get(), Some((2, 20)));

            // Warm push updates cached expectation to (3, 30) with 0 full scans.
            store
                .push_v3(&tok(1), b"hdr", b"payload", None, None, now + 10)
                .unwrap();
            assert_eq!(counting.full_scans.get(), 1);
            assert_eq!(env.cache.verified_recipient_stats.get(), Some((3, 30)));

            // Another warm partial ACK -> still 0 additional full scans, cached (2, 20).
            assert_eq!(store.ack_messages_v3(3).unwrap(), 1);
            assert_eq!(counting.full_scans.get(), 1);
            assert_eq!(env.cache.verified_recipient_stats.get(), Some((2, 20)));

            // DR #4: Inject out-of-band counter drift on a warm DO (`total_bytes` 20 -> 19).
            // Next partial ACK MUST detect the delta mismatch, run full reconciliation, fail closed
            // with Corrupt, invalidate the cache, and roll back the deletion!
            env.sql
                .exec(
                    "UPDATE recipient_stats SET total_bytes = 19 WHERE only = 0",
                    vec![],
                )
                .unwrap();
            let err = store.ack_messages_v3(4).unwrap_err();
            assert_eq!(err.kind(), StorageErrorKind::Corrupt);
            assert_eq!(
                counting.full_scans.get(),
                2,
                "DR #4: mismatch against warm verified counters must trigger full reconciliation"
            );
            assert_eq!(env.cache.verified_recipient_stats.get(), None);
            // Both remaining messages (seq 4 & 5) must still exist after rollback.
            assert_eq!(
                env.sql
                    .query_one::<CountRow>("SELECT count(*) AS count FROM mailbox_v3", vec![])
                    .unwrap()
                    .count,
                2
            );

            // Restore exact counter and drain remaining messages cleanly.
            env.sql
                .exec(
                    "UPDATE recipient_stats SET total_bytes = 20 WHERE only = 0",
                    vec![],
                )
                .unwrap();
            assert_eq!(store.ack_messages_v3(5).unwrap(), 2);
            assert_eq!(stats(&env).message_count, 0);
            assert_eq!(stats(&env).total_bytes, 0);
            assert_eq!(env.cache.verified_recipient_stats.get(), Some((0, 0)));
        }
    }
}
