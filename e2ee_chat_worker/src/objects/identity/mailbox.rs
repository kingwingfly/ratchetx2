//! Pure-PQC v3 unified sealed-sender-lite mailbox queue (`mailbox_v3`), recipient-versioned
//! 64-byte `SHA-512` write-token grants, O(1) quotas charging full `carried_initial` bytes,
//! monotonic prefix ACK, and `token_hash`-keyed deduplication (zero R2 dependency).

use std::collections::HashMap;

use storage::{
    Error as StorageError, ErrorKind as StorageErrorKind, MAILBOX_DEDUP_TTL_MS,
    MAX_AUTHORIZED_PEERS, MAX_CLOCK_SKEW_MS, MAX_GRANTS_PER_PEER, MAX_INITIAL_MESSAGE_SIZE,
    MAX_QUEUE_BYTES, MAX_QUEUE_MESSAGES, MAX_RECIPIENT_BYTES, MAX_SAFE_INTEGER, MailboxPageV3,
    REVOCATION_TOMBSTONE_TTL_MS, RegisterWriteTokenV3Record, Result as StorageResult,
    RevokeWriteTokenV3Record, StoredMessageV3, WriteTokenHash,
};
use subtle::ConstantTimeEq;
use worker::Result as WorkerResult;

use super::{IdentityStore, rows::*, sql_err};
use crate::objects::sql::{SqlExec, checked_integer, params};

pub(super) const DEDUP_TTL_MS: u64 = MAILBOX_DEDUP_TTL_MS;
pub(super) const MAX_DEDUP_TOMBSTONES_PER_TOKEN: u64 = 4096;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct MailboxQuotaSnapshot {
    peer_message_count: u64,
    peer_bytes: u64,
    recipient_bytes: u64,
}

fn within_mailbox_quotas(snapshot: MailboxQuotaSnapshot, incoming_bytes: u64) -> bool {
    snapshot.peer_message_count < MAX_QUEUE_MESSAGES as u64
        && snapshot.peer_bytes.saturating_add(incoming_bytes) <= MAX_QUEUE_BYTES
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

/// Decrements `peer_grants.{message_count, total_bytes}` and `recipient_stats.{message_count,
/// total_bytes}` after rows are deleted from `mailbox_v3` (by prefix ACK or retention expiry),
/// preserving `recipient_stats.last_sequence` monotonically.
pub(super) fn apply_deleted_usage<S: SqlExec>(
    sql: &S,
    deleted: Vec<DeletedPeerBytesRow>,
) -> WorkerResult<u64> {
    if deleted.is_empty() {
        return Ok(0);
    }
    let total_count = deleted.len() as u64;
    let mut total_bytes = 0u64;
    let mut by_peer: HashMap<Vec<u8>, (u64, u64)> = HashMap::new();
    for row in deleted {
        total_bytes = total_bytes.saturating_add(row.bytes);
        let entry = by_peer.entry(row.peer_slot_id.into_vec()).or_insert((0, 0));
        entry.0 = entry.0.saturating_add(1);
        entry.1 = entry.1.saturating_add(row.bytes);
    }
    for (peer_slot_id, (count, bytes)) in by_peer {
        sql.exec(
            "UPDATE peer_grants \
             SET message_count = max(0, message_count - ?), \
                 total_bytes = max(0, total_bytes - ?) \
             WHERE peer_slot_id = ?",
            params![count, bytes, peer_slot_id.as_slice()]?,
        )?;
    }
    sql.exec(
        "UPDATE recipient_stats \
         SET message_count = max(0, message_count - ?), \
             total_bytes = max(0, total_bytes - ?) \
         WHERE only = 0",
        params![total_count, total_bytes]?,
    )?;
    Ok(total_count)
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

fn ack_messages_sql<S: SqlExec>(sql: &S, up_to_sequence: u64) -> WorkerResult<Option<u64>> {
    if up_to_sequence == 0 || up_to_sequence > MAX_SAFE_INTEGER {
        return Ok(None);
    }
    let last_sequence = sql
        .query_opt::<LastSequenceRow>(
            "SELECT last_sequence FROM recipient_stats WHERE only = 0",
            vec![],
        )?
        .map_or(0, |row| row.last_sequence);
    if up_to_sequence > last_sequence {
        return Ok(None);
    }
    let deleted: Vec<DeletedPeerBytesRow> = sql.query(
        "DELETE FROM mailbox_v3 WHERE sequence <= ? RETURNING peer_slot_id, bytes",
        params![up_to_sequence]?,
    )?;
    let count = apply_deleted_usage(sql, deleted)?;
    Ok(Some(count))
}

impl<S: SqlExec> IdentityStore<'_, S> {
    /// Returns `true` iff the identity's tables exist and `token_hash` matches a live grant
    /// (constant-time comparison). Used before arming expiry alarms so rejected `PushV3` calls
    /// never schedule alarms on idle recipients.
    pub(super) fn has_write_token(&self, token_hash: &WriteTokenHash) -> WorkerResult<bool> {
        if !self.has_tables()? {
            return Ok(false);
        }
        let Some(row) = self.sql.query_opt::<WriteTokenAuthRow>(
            "SELECT token_hash, peer_slot_id, grant_version \
             FROM write_tokens WHERE token_hash = ?",
            params![token_hash.as_slice()]?,
        )?
        else {
            return Ok(false);
        };
        if !bool::from(row.token_hash.as_ref().ct_eq(token_hash.as_slice())) {
            return Ok(false);
        }
        let Some(peer) = self.sql.query_opt::<PeerGrantRow>(
            "SELECT max_version, revoked_below_version, active_token_hash, \
             message_count, total_bytes \
             FROM peer_grants WHERE peer_slot_id = ?",
            params![row.peer_slot_id.as_ref()]?,
        )?
        else {
            return Ok(false);
        };
        Ok(row.grant_version > peer.revoked_below_version)
    }

    /// Auth-before-dedup unified append into `mailbox_v3` authorized by 64-byte `token_hash`.
    /// Returns `(sequence, inserted)` where `inserted` is `true` only for a brand-new row (not a
    /// deduplicated retry). Never allocates DO tables for unknown accounts or rejected tokens.
    pub(super) fn push_v3(
        &self,
        token_hash: &WriteTokenHash,
        header: &[u8],
        content: &[u8],
        carried_initial: Option<&[u8]>,
        client_message_id: Option<&[u8; 16]>,
        now_ms: u64,
    ) -> StorageResult<(u64, bool)> {
        check_positive_safe_int(now_ms)?;
        if let Some(init) = carried_initial
            && init.len() > MAX_INITIAL_MESSAGE_SIZE
        {
            return Err(StorageErrorKind::InvalidArgument.into());
        }
        if !self.has_tables().map_err(sql_err)? {
            return Err(StorageErrorKind::WriteTokenRejected.into());
        }

        self.sql
            .transaction_sync_result(|sql| -> WorkerResult<StorageResult<(u64, bool)>> {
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
                let Some(peer) = sql.query_opt::<PeerGrantRow>(
                    "SELECT max_version, revoked_below_version, active_token_hash, \
                     message_count, total_bytes \
                     FROM peer_grants WHERE peer_slot_id = ?",
                    params![peer_slot_id.as_ref()]?,
                )?
                else {
                    return Ok(Err(StorageErrorKind::WriteTokenRejected.into()));
                };
                if token_row.grant_version <= peer.revoked_below_version {
                    return Ok(Err(StorageErrorKind::WriteTokenRejected.into()));
                }

                // 2. Deduplication lookup scoped to `(token_hash, client_message_id)`.
                let mut replacing_expired_dedup = false;
                if let Some(cid) = client_message_id
                    && let Some(existing) = sql.query_opt::<DedupRow>(
                        "SELECT sequence, expires_at FROM dedup \
                         WHERE token_hash = ? AND client_message_id = ?",
                        params![token_hash.as_slice(), cid.as_slice()]?,
                    )?
                {
                    if existing.expires_at > now_ms {
                        return Ok(Ok((existing.sequence, false)));
                    }
                    replacing_expired_dedup = true;
                }

                // 3. Enforce per-peer and recipient-wide quotas in O(1) charging FULL
                //    `header + content + carried_initial` bytes BEFORE allocating sequence.
                let incoming_bytes = (header.len() as u64)
                    .saturating_add(content.len() as u64)
                    .saturating_add(carried_initial.map_or(0, |m| m.len() as u64));
                let stats = sql
                    .query_opt::<RecipientStatsRow>(
                        "SELECT last_sequence, total_bytes, authorized_peer_count \
                         FROM recipient_stats WHERE only = 0",
                        vec![],
                    )?
                    .unwrap_or(RecipientStatsRow {
                        last_sequence: 0,
                        total_bytes: 0,
                        authorized_peer_count: 0,
                    });

                let quota = MailboxQuotaSnapshot {
                    peer_message_count: peer.message_count,
                    peer_bytes: peer.total_bytes,
                    recipient_bytes: stats.total_bytes,
                };
                if !within_mailbox_quotas(quota, incoming_bytes) {
                    return Ok(Err(StorageErrorKind::MailboxFull.into()));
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
                sql.exec(
                    "INSERT INTO recipient_stats \
                     (only, last_sequence, message_count, total_bytes, authorized_peer_count) \
                     VALUES (0, ?, 1, ?, ?) \
                     ON CONFLICT (only) DO UPDATE SET \
                     last_sequence = excluded.last_sequence, \
                     message_count = recipient_stats.message_count + 1, \
                     total_bytes = recipient_stats.total_bytes + ?",
                    params![
                        next_sequence,
                        incoming_bytes,
                        stats.authorized_peer_count,
                        incoming_bytes
                    ]?,
                )?;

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
                Ok(Ok((next_sequence, true)))
            })
            .map_err(sql_err)?
    }

    /// Reads unexpired unified mailbox messages strictly after `after_sequence`, optionally
    /// atomically executing a piggybacked monotonic prefix ACK (`sequence <= ack_up_to_sequence`)
    /// first. Never allocates DO tables for unknown accounts.
    pub(super) fn fetch_signed_v3(
        &self,
        after_sequence: u64,
        limit: u32,
        max_size: u64,
        ack_up_to_sequence: u64,
        now_ms: u64,
    ) -> StorageResult<MailboxPageV3> {
        check_safe_int(after_sequence)?;
        check_safe_int(ack_up_to_sequence)?;
        let _ = checked_integer(after_sequence).map_err(sql_err)?;
        let _ = checked_integer(ack_up_to_sequence).map_err(sql_err)?;
        if !self.has_tables().map_err(sql_err)? {
            if ack_up_to_sequence > 0 {
                return Err(StorageErrorKind::InvalidArgument.into());
            }
            return Ok(MailboxPageV3::default());
        }

        let cutoff = now_ms.saturating_sub(self.retention_ms);
        self.sql
            .transaction_sync_result(|sql| -> WorkerResult<StorageResult<MailboxPageV3>> {
                if ack_up_to_sequence > 0 && ack_messages_sql(sql, ack_up_to_sequence)?.is_none() {
                    return Ok(Err(StorageErrorKind::InvalidArgument.into()));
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
                    return Ok(Ok(MailboxPageV3 {
                        messages: vec![],
                        has_more: any_more,
                    }));
                }

                // Step 1: lightweight metadata query (limit + 1 so `has_more` is exact).
                let query_limit = u64::from(limit).saturating_add(1);
                let metas: Vec<MessageMetaRow> = sql.query(
                    "SELECT sequence, bytes FROM mailbox_v3 \
                     WHERE sequence > ? AND created_at >= ? \
                     ORDER BY sequence LIMIT ?",
                    params![after_sequence, cutoff, query_limit]?,
                )?;
                if metas.is_empty() {
                    return Ok(Ok(MailboxPageV3::default()));
                }

                let mut total_bytes = 0u64;
                let mut cutoff_sequence = metas[0].sequence;
                let mut has_more = false;
                for (taken, meta) in metas.iter().enumerate() {
                    if taken >= limit as usize {
                        has_more = true;
                        break;
                    }
                    let next_bytes = total_bytes.saturating_add(meta.bytes);
                    if taken > 0 && next_bytes > max_size {
                        has_more = true;
                        break;
                    }
                    total_bytes = next_bytes;
                    cutoff_sequence = meta.sequence;
                }

                // Step 2: materialize ONLY the exact rows within `limit` and `max_size`.
                let rows: Vec<MailboxRow> = sql.query(
                    "SELECT created_at, sequence, token_hash, header, content, carried_initial \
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
                Ok(Ok(MailboxPageV3 { messages, has_more }))
            })
            .map_err(sql_err)?
    }

    /// Explicitly deletes all messages with `sequence <= up_to_sequence`, preserving
    /// `recipient_stats.last_sequence` monotonically.
    pub(super) fn ack_messages_v3(&self, up_to_sequence: u64) -> StorageResult<u64> {
        check_positive_safe_int(up_to_sequence)?;
        if !self.has_tables().map_err(sql_err)? {
            return Err(StorageErrorKind::InvalidArgument.into());
        }
        self.sql
            .transaction_sync_result(|sql| -> WorkerResult<StorageResult<u64>> {
                match ack_messages_sql(sql, up_to_sequence)? {
                    Some(deleted) => Ok(Ok(deleted)),
                    None => Ok(Err(StorageErrorKind::InvalidArgument.into())),
                }
            })
            .map_err(sql_err)?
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

                let peer = sql.query_opt::<PeerGrantRow>(
                    "SELECT max_version, revoked_below_version, active_token_hash, \
                     message_count, total_bytes \
                     FROM peer_grants WHERE peer_slot_id = ?",
                    params![record.peer_slot_id.as_slice()]?,
                )?;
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

                // New `token_hash`: enforce authorized-peer cap on 0 -> 1 live token transition.
                let live_tokens: CountRow = sql.query_one(
                    "SELECT count(*) AS count FROM write_tokens WHERE peer_slot_id = ?",
                    params![record.peer_slot_id.as_slice()]?,
                )?;
                if live_tokens.count == 0 {
                    let authorized = sql
                        .query_opt::<RecipientStatsRow>(
                            "SELECT last_sequence, total_bytes, authorized_peer_count \
                             FROM recipient_stats WHERE only = 0",
                            vec![],
                        )?
                        .map_or(0, |s| s.authorized_peer_count);
                    if authorized >= max_authorized_peers {
                        return Ok(Err(StorageErrorKind::LimitExceeded.into()));
                    }
                    sql.exec(
                        "INSERT INTO recipient_stats \
                         (only, last_sequence, message_count, total_bytes, authorized_peer_count) \
                         VALUES (0, 0, 0, 0, 1) \
                         ON CONFLICT (only) DO UPDATE SET \
                         authorized_peer_count = recipient_stats.authorized_peer_count + 1",
                        vec![],
                    )?;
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

                // Enforce `MAX_GRANTS_PER_PEER`, evicting lowest `(grant_version, created_at, rowid)`
                // rows strictly excluding the pinned `active_token_hash`.
                let total_for_peer = live_tokens.count.saturating_add(1);
                if total_for_peer > MAX_GRANTS_PER_PEER as u64 {
                    let to_evict = total_for_peer - MAX_GRANTS_PER_PEER as u64;
                    sql.exec(
                        "DELETE FROM write_tokens WHERE token_hash IN ( \
                             SELECT token_hash FROM write_tokens \
                             WHERE peer_slot_id = ? \
                               AND (? IS NULL OR token_hash != ?) \
                             ORDER BY grant_version ASC, created_at ASC, rowid ASC \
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
                     WHERE peer_slot_id = ? AND token_hash = x''", params![slot]?,
                )?;
                let (old_target, deleted_version) = if let Some(hash) = &record.token_hash {
                    let deleted: Option<CountRow> = sql.query_opt(
                        "SELECT grant_version AS count FROM write_tokens WHERE peer_slot_id = ? AND token_hash = ?",
                        params![slot, hash.as_slice()]?,
                    )?;
                    let prior: Option<CountRow> = sql.query_opt(
                        "SELECT floor AS count FROM revoked_token_floors WHERE peer_slot_id = ? AND token_hash = ?",
                        params![slot, hash.as_slice()]?,
                    )?;
                    (prior.map_or(0, |r| r.count), deleted.map(|r| r.count))
                } else {
                    (0, None)
                };
                let (slot_floor, target_floor) = match storage::rules::revoke_floors(
                    record, old_slot.count, old_target, deleted_version,
                ) {
                    Ok(floors) => floors,
                    Err(err) => return Ok(Err(err)),
                };
                let upsert = "INSERT INTO revoked_token_floors(peer_slot_id, token_hash, floor) VALUES (?, ?, ?) \
                              ON CONFLICT(peer_slot_id, token_hash) DO UPDATE SET floor = excluded.floor";
                sql.exec(upsert, params![slot, &[] as &[u8], slot_floor]?)?;
                sql.exec(
                    "DELETE FROM revoked_token_floors WHERE peer_slot_id = ? AND token_hash != x'' AND floor <= ?",
                    params![slot, slot_floor]?,
                )?;
                if let Some((hash, floor)) = record.token_hash.as_ref().zip(target_floor) {
                    sql.exec(upsert, params![slot, hash.as_slice(), floor]?)?;
                }
                let deleted: Vec<TokenHashRow> = sql.query(
                    "DELETE FROM write_tokens WHERE peer_slot_id = ? AND (grant_version <= ? OR (token_hash = ? AND grant_version <= ?)) \
                     RETURNING token_hash", params![slot, slot_floor, record.token_hash.as_ref().map(|h| h.as_slice()), target_floor]?,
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

    /// Expires `dedup` rows, updates `dedup_counts`, and prunes zeroed `dedup_counts` rows
    /// (`DELETE FROM dedup_counts WHERE count <= 0`) in one transaction.
    pub(super) fn expire_dedup(&self, now_ms: u64) -> WorkerResult<()> {
        self.sql.transaction_sync(|sql| {
            let expired: Vec<TokenCountRow> = sql.query(
                "SELECT token_hash, count(*) AS count FROM dedup \
                 WHERE expires_at <= ? GROUP BY token_hash",
                params![now_ms]?,
            )?;
            if !expired.is_empty() {
                sql.exec("DELETE FROM dedup WHERE expires_at <= ?", params![now_ms]?)?;
                for row in expired {
                    sql.exec(
                        "UPDATE dedup_counts SET count = max(0, count - ?) WHERE token_hash = ?",
                        params![row.count, row.token_hash.as_ref()]?,
                    )?;
                }
            }
            sql.exec("DELETE FROM dedup_counts WHERE count <= 0", vec![])?;
            Ok(())
        })
    }

    /// Prunes empty revoked `peer_grants` tombstones past `REVOCATION_TOMBSTONE_TTL_MS`.
    pub(super) fn prune_expired_peer_grants(&self, now_ms: u64) -> WorkerResult<()> {
        prune_expired_peer_grants_sql(self.sql, now_ms)
    }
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
                sql.exec(
                    "DELETE FROM dedup WHERE token_hash = ? AND client_message_id IN ( \
                        SELECT d.client_message_id FROM dedup d WHERE d.token_hash = ? \
                        ORDER BY CASE WHEN EXISTS (SELECT 1 FROM mailbox_v3 m \
                            WHERE m.sequence = d.sequence) THEN 1 ELSE 0 END ASC, \
                            d.created_at ASC, d.sequence ASC LIMIT ?)",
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
            let oversized = vec![0xEE; MAX_INITIAL_MESSAGE_SIZE + 1];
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
            let peer: PeerGrantRow = env
                .sql
                .query_one(
                    "SELECT max_version, revoked_below_version, active_token_hash, \
                     message_count, total_bytes FROM peer_grants WHERE peer_slot_id = ?",
                    params![slot(1).as_slice()].unwrap(),
                )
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
    }
}
