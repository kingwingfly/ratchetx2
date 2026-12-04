//! Canonical `SCHEMA_V6` identity tables (`CURRENT_SCHEMA_VERSION = 6`, fail-closed on version
//! mismatch).
//!
//! Cloudflare Durable Object SQLite does not support `PRAGMA user_version`, so schema readiness
//! is persisted in `meta.schema_version` and cached per Durable Object instance in
//! `SchemaCache::schema_ready` (`Cell<bool>`), eliminating per-write DDL and `sqlite_master`
//! lookups.

use storage::{MAILBOX_DEDUP_TTL_MS, MAX_SAFE_INTEGER};
use worker::{Error, Result};

use super::{IdentityStore, rows::SchemaVersionRow};
use crate::objects::{
    has_table,
    sql::{SqlExec, params},
};

pub(super) const CURRENT_SCHEMA_VERSION: u64 = 6;

const _: () = assert!(MAX_SAFE_INTEGER > MAILBOX_DEDUP_TTL_MS);

/// Canonical `SCHEMA_V6` tables and indexes for [`IdentityV3`](super::IdentityV3) (zero legacy
/// v1–v5 tables, zero mailbox R2 columns or tables).
const SCHEMA_V6: &str = "
CREATE TABLE IF NOT EXISTS meta (
    only INTEGER PRIMARY KEY CHECK (only = 0),
    schema_version INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS identity_cert (
    only INTEGER PRIMARY KEY CHECK (only = 0),
    root_pk BLOB NOT NULL,
    cert_seq INTEGER NOT NULL,
    op_pk BLOB NOT NULL,
    issued_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL,
    cert_body_digest BLOB NOT NULL,
    cert_blob BLOB NOT NULL,
    revoked_before_seq INTEGER NOT NULL DEFAULT 0,
    notify_key BLOB NOT NULL,
    notify_key_gen INTEGER NOT NULL,
    max_batch_id INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS superseded_certs (
    cert_seq INTEGER PRIMARY KEY,
    cert_blob BLOB NOT NULL,
    superseded_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS superseded_certs_by_superseded_at ON superseded_certs (superseded_at);
CREATE TABLE IF NOT EXISTS manifest (
    only INTEGER PRIMARY KEY CHECK (only = 0),
    version INTEGER NOT NULL,
    audience TEXT NOT NULL,
    account_id BLOB NOT NULL,
    cert_seq INTEGER NOT NULL,
    manifest_seq INTEGER NOT NULL,
    generation INTEGER NOT NULL,
    issued_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL,
    spk_id BLOB NOT NULL,
    prev_spk_id BLOB,
    spk_ek BLOB NOT NULL,
    spk_sig BLOB NOT NULL,
    manifest_sig BLOB NOT NULL,
    manifest_blob BLOB NOT NULL
);
CREATE TABLE IF NOT EXISTS opk_batches (
    batch_id INTEGER PRIMARY KEY,
    generation INTEGER NOT NULL,
    leaf_count INTEGER NOT NULL,
    merkle_root BLOB NOT NULL,
    batch_sig BLOB NOT NULL,
    leaf_hashes BLOB NOT NULL
);
CREATE TABLE IF NOT EXISTS opk_leaves (
    batch_id INTEGER NOT NULL,
    leaf_index INTEGER NOT NULL,
    opk_id BLOB NOT NULL UNIQUE,
    opk_ek BLOB NOT NULL,
    PRIMARY KEY (batch_id, leaf_index)
);
CREATE TABLE IF NOT EXISTS claim_budget (
    only INTEGER PRIMARY KEY CHECK (only = 0),
    window_start INTEGER NOT NULL,
    claims INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS inbox_v3 (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    enqueued_at INTEGER NOT NULL,
    version INTEGER NOT NULL,
    sender_account_id BLOB NOT NULL,
    handshake_id BLOB NOT NULL,
    manifest_digest BLOB NOT NULL,
    spk_id BLOB NOT NULL,
    ct_spk BLOB NOT NULL,
    opk_id BLOB,
    ct_opk BLOB,
    ek_a1 BLOB NOT NULL,
    first_header BLOB NOT NULL,
    first_content BLOB NOT NULL,
    byte_len INTEGER NOT NULL,
    payload_hash BLOB NOT NULL,
    listed INTEGER NOT NULL DEFAULT 0,
    UNIQUE (sender_account_id, handshake_id)
);
CREATE INDEX IF NOT EXISTS inbox_v3_by_age ON inbox_v3 (enqueued_at);
CREATE TABLE IF NOT EXISTS acked_initial_v3 (
    sender_account_id BLOB NOT NULL,
    handshake_id BLOB NOT NULL,
    id INTEGER NOT NULL,
    enqueued_at INTEGER NOT NULL,
    payload_hash BLOB NOT NULL,
    expires_at INTEGER NOT NULL,
    PRIMARY KEY (sender_account_id, handshake_id)
);
CREATE INDEX IF NOT EXISTS acked_initial_v3_by_expiry ON acked_initial_v3 (expires_at);
CREATE TABLE IF NOT EXISTS recipient_stats (
    only INTEGER PRIMARY KEY CHECK (only = 0),
    last_sequence INTEGER NOT NULL DEFAULT 0,
    message_count INTEGER NOT NULL DEFAULT 0,
    total_bytes INTEGER NOT NULL DEFAULT 0,
    authorized_peer_count INTEGER NOT NULL DEFAULT 0,
    acked_initial_evicted_until INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS peer_grants (
    peer_slot_id BLOB PRIMARY KEY,
    max_version INTEGER NOT NULL DEFAULT 0,
    revoked_below_version INTEGER NOT NULL DEFAULT 0,
    revoked_at INTEGER NOT NULL DEFAULT 0,
    active_token_hash BLOB,
    message_count INTEGER NOT NULL DEFAULT 0,
    total_bytes INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS write_tokens (
    token_hash BLOB PRIMARY KEY,
    peer_slot_id BLOB NOT NULL,
    grant_version INTEGER NOT NULL,
    created_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS write_tokens_by_peer ON write_tokens (peer_slot_id, grant_version);
CREATE TABLE IF NOT EXISTS mailbox_v3 (
    sequence INTEGER PRIMARY KEY,
    peer_slot_id BLOB NOT NULL,
    token_hash BLOB NOT NULL,
    header BLOB NOT NULL,
    content BLOB NOT NULL,
    carried_initial BLOB,
    bytes INTEGER NOT NULL,
    created_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS mailbox_v3_by_age ON mailbox_v3 (created_at);
CREATE INDEX IF NOT EXISTS mailbox_v3_by_peer ON mailbox_v3 (peer_slot_id, sequence);
CREATE TABLE IF NOT EXISTS dedup (
    token_hash BLOB NOT NULL,
    client_message_id BLOB NOT NULL,
    sequence INTEGER NOT NULL,
    created_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL,
    PRIMARY KEY (token_hash, client_message_id)
);
CREATE INDEX IF NOT EXISTS dedup_by_expiry ON dedup (expires_at);
CREATE INDEX IF NOT EXISTS dedup_by_token ON dedup (token_hash, created_at, sequence);
CREATE TABLE IF NOT EXISTS dedup_counts (
    token_hash BLOB PRIMARY KEY,
    count INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS ws_replay (
    replay_key BLOB PRIMARY KEY,
    expires_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS ws_replay_by_expiry ON ws_replay (expires_at);
";

fn version_mismatch_error(found: u64) -> Error {
    Error::RustError(format!(
        "unsupported identity schema version {found} (expected {CURRENT_SCHEMA_VERSION})"
    ))
}

impl<S: SqlExec> IdentityStore<'_, S> {
    /// Whether canonical `SCHEMA_V6` tables exist, leaving unknown-account DOs unallocated and
    /// failing closed if `meta.schema_version != 6`. Strictly read-only (zero DDL).
    pub(super) fn has_tables(&self) -> Result<bool> {
        if self.cache.schema_ready.get() {
            return Ok(true);
        }
        if !has_table(self.sql, "meta")? {
            return Ok(false);
        }
        match self.sql.query_opt::<SchemaVersionRow>(
            "SELECT schema_version FROM meta WHERE only = 0",
            vec![],
        )? {
            Some(row) if row.schema_version == CURRENT_SCHEMA_VERSION => {
                self.cache.schema_ready.set(true);
                Ok(true)
            }
            Some(row) => Err(version_mismatch_error(row.schema_version)),
            None => Ok(false),
        }
    }

    /// Ensures all `SCHEMA_V6` tables and indexes exist, failing closed on any
    /// `meta.schema_version != 6`.
    ///
    /// Fast path: zero SQL statements after the first check in this DO instance, and zero DDL
    /// statements on cold start when `meta.schema_version == 6`.
    pub(super) fn ensure_v6_tables(&self) -> Result<()> {
        if self.has_tables()? {
            return Ok(());
        }
        self.sql.transaction_sync(|sql| {
            if has_table(sql, "meta")?
                && let Some(row) = sql.query_opt::<SchemaVersionRow>(
                    "SELECT schema_version FROM meta WHERE only = 0",
                    vec![],
                )?
            {
                if row.schema_version == CURRENT_SCHEMA_VERSION {
                    return Ok(());
                }
                return Err(version_mismatch_error(row.schema_version));
            }
            sql.exec_batch(SCHEMA_V6)?;
            sql.exec(
                "INSERT INTO meta (only, schema_version) VALUES (0, ?) \
                 ON CONFLICT (only) DO UPDATE SET schema_version = excluded.schema_version",
                params![CURRENT_SCHEMA_VERSION]?,
            )?;
            Ok(())
        })?;
        self.cache.schema_ready.set(true);
        Ok(())
    }
}

#[cfg(all(test, not(target_arch = "wasm32")))]
mod tests {
    use serde::Deserialize;

    use super::*;
    use crate::objects::identity::{SchemaCache, TestIdentity};

    #[derive(Debug, Deserialize)]
    struct NameSqlRow {
        name: String,
        sql: Option<String>,
    }

    #[test]
    fn fresh_init_creates_canonical_v6_tables_and_indexes_without_legacy_tables() {
        let env = TestIdentity::new(30_000);
        let store = env.store();

        assert!(!store.has_tables().unwrap());
        assert!(!env.cache.schema_ready.get());

        store.ensure_v6_tables().unwrap();
        assert!(env.cache.schema_ready.get());
        assert!(store.has_tables().unwrap());

        let version: SchemaVersionRow = env
            .sql
            .query_one("SELECT schema_version FROM meta WHERE only = 0", vec![])
            .unwrap();
        assert_eq!(version.schema_version, CURRENT_SCHEMA_VERSION);

        for table in [
            "meta",
            "identity_cert",
            "superseded_certs",
            "manifest",
            "opk_batches",
            "opk_leaves",
            "claim_budget",
            "inbox_v3",
            "acked_initial_v3",
            "recipient_stats",
            "peer_grants",
            "write_tokens",
            "mailbox_v3",
            "dedup",
            "dedup_counts",
            "ws_replay",
        ] {
            assert!(
                has_table(&env.sql, table).unwrap(),
                "missing expected SCHEMA_V6 table {table}"
            );
        }

        // Legacy v1-v5 tables must NOT exist.
        for deleted_table in [
            "capability_manifest",
            "one_time_prekeys",
            "pq_last_resort",
            "pq_one_time_prekeys",
            "opk_claim_budget",
            "publish_watermarks",
            "initial_messages",
            "messages",
            "mailbox_dedup",
            "acked_initial_messages",
            "seen_subscribes",
        ] {
            assert!(
                !has_table(&env.sql, deleted_table).unwrap(),
                "unexpected legacy table {deleted_table}"
            );
        }

        let indexes: Vec<NameSqlRow> = env
            .sql
            .query(
                "SELECT name, sql FROM sqlite_master WHERE type = 'index' AND sql IS NOT NULL",
                vec![],
            )
            .unwrap();
        let index_map: std::collections::HashMap<String, String> = indexes
            .into_iter()
            .filter_map(|r| r.sql.map(|s| (r.name, s)))
            .collect();
        for idx in [
            "superseded_certs_by_superseded_at",
            "inbox_v3_by_age",
            "acked_initial_v3_by_expiry",
            "write_tokens_by_peer",
            "mailbox_v3_by_age",
            "mailbox_v3_by_peer",
            "dedup_by_expiry",
            "dedup_by_token",
            "ws_replay_by_expiry",
        ] {
            assert!(index_map.contains_key(idx), "missing expected index {idx}");
        }
    }

    #[test]
    fn repeated_init_is_idempotent_across_warm_and_cold_starts() {
        let env = TestIdentity::new(30_000);
        let store = env.store();
        store.ensure_v6_tables().unwrap();
        store.ensure_v6_tables().unwrap();

        let cold_cache = SchemaCache::default();
        let cold_store = env.store_with_cache(&cold_cache);
        assert!(!cold_cache.schema_ready.get());
        cold_store.ensure_v6_tables().unwrap();
        assert!(cold_cache.schema_ready.get());
    }

    #[test]
    fn schema_enforces_singleton_and_unique_constraints() {
        let env = TestIdentity::new(30_000);
        let store = env.store();
        store.ensure_v6_tables().unwrap();

        assert!(
            env.sql
                .exec(
                    "INSERT INTO meta (only, schema_version) VALUES (1, 6)",
                    vec![]
                )
                .is_err()
        );
        assert!(
            env.sql
                .exec(
                    "INSERT INTO claim_budget (only, window_start, claims) VALUES (1, 0, 0)",
                    vec![]
                )
                .is_err()
        );
        assert!(
            env.sql
                .exec(
                    "INSERT INTO recipient_stats (only, last_sequence, message_count, total_bytes, authorized_peer_count) \
                     VALUES (1, 0, 0, 0, 0)",
                    vec![]
                )
                .is_err()
        );

        // opk_leaves UNIQUE(opk_id) rejects duplicate opk_ids across batches.
        env.sql
            .exec(
                "INSERT INTO opk_leaves (batch_id, leaf_index, opk_id, opk_ek) VALUES (1, 0, ?, ?)",
                params![[0xAAu8; 64].as_slice(), [0xBBu8; 8].as_slice()].unwrap(),
            )
            .unwrap();
        assert!(
            env.sql
                .exec(
                    "INSERT INTO opk_leaves (batch_id, leaf_index, opk_id, opk_ek) VALUES (2, 0, ?, ?)",
                    params![[0xAAu8; 64].as_slice(), [0xCCu8; 8].as_slice()].unwrap(),
                )
                .is_err()
        );

        // inbox_v3 UNIQUE(sender_account_id, handshake_id) rejects duplicates.
        env.sql
            .exec(
                "INSERT INTO inbox_v3 \
                 (enqueued_at, version, sender_account_id, handshake_id, manifest_digest, spk_id, \
                  ct_spk, ek_a1, first_header, first_content, byte_len, payload_hash) \
                 VALUES (100, 3, ?, ?, ?, ?, ?, ?, ?, ?, 100, ?)",
                params![
                    [1u8; 32].as_slice(),
                    [2u8; 32].as_slice(),
                    [3u8; 64].as_slice(),
                    [4u8; 64].as_slice(),
                    b"ct".as_slice(),
                    b"ek".as_slice(),
                    b"h".as_slice(),
                    b"c".as_slice(),
                    [5u8; 64].as_slice()
                ]
                .unwrap(),
            )
            .unwrap();
        assert!(
            env.sql
                .exec(
                    "INSERT INTO inbox_v3 \
                     (enqueued_at, version, sender_account_id, handshake_id, manifest_digest, spk_id, \
                      ct_spk, ek_a1, first_header, first_content, byte_len, payload_hash) \
                     VALUES (101, 3, ?, ?, ?, ?, ?, ?, ?, ?, 100, ?)",
                    params![
                        [1u8; 32].as_slice(),
                        [2u8; 32].as_slice(),
                        [3u8; 64].as_slice(),
                        [4u8; 64].as_slice(),
                        b"ct".as_slice(),
                        b"ek".as_slice(),
                        b"h".as_slice(),
                        b"c".as_slice(),
                        [5u8; 64].as_slice()
                    ]
                    .unwrap(),
                )
                .is_err()
        );
    }

    #[test]
    fn incompatible_schema_version_fails_closed_for_both_older_and_newer_versions() {
        for bad_version in [5u64, 7u64, 99u64] {
            let env = TestIdentity::new(30_000);
            env.sql
                .exec_batch(&format!(
                    "CREATE TABLE meta (only INTEGER PRIMARY KEY CHECK (only = 0), schema_version INTEGER NOT NULL); \
                     INSERT INTO meta (only, schema_version) VALUES (0, {bad_version});"
                ))
                .unwrap();

            let err_read = env.store().has_tables().unwrap_err();
            assert!(err_read.to_string().contains(&format!(
                "unsupported identity schema version {bad_version}"
            )));
            let err_write = env.store().ensure_v6_tables().unwrap_err();
            assert!(err_write.to_string().contains(&format!(
                "unsupported identity schema version {bad_version}"
            )));
            assert!(!env.cache.schema_ready.get());
        }

        // Empty `meta` table cleanly re-initializes to CURRENT_SCHEMA_VERSION.
        let empty_meta = TestIdentity::new(30_000);
        empty_meta
            .sql
            .exec_batch(
                "CREATE TABLE meta (only INTEGER PRIMARY KEY CHECK (only = 0), schema_version INTEGER NOT NULL);",
            )
            .unwrap();
        assert!(!empty_meta.store().has_tables().unwrap());
        empty_meta.store().ensure_v6_tables().unwrap();
        assert!(empty_meta.cache.schema_ready.get());
        let ver: SchemaVersionRow = empty_meta
            .sql
            .query_one("SELECT schema_version FROM meta WHERE only = 0", vec![])
            .unwrap();
        assert_eq!(ver.schema_version, CURRENT_SCHEMA_VERSION);
    }
}
