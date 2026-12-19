//! Canonical `SCHEMA_V8` identity tables (`CURRENT_SCHEMA_VERSION = 8`, transactional upgrade from
//! v7 and fail-closed on unsupported versions).
//!
//! Cloudflare Durable Object SQLite does not support `PRAGMA user_version`, so schema readiness
//! is persisted in `meta.schema_version` and cached per Durable Object instance in
//! `SchemaCache::schema_ready` (`Cell<bool>`), eliminating per-write DDL and `sqlite_master`
//! lookups.
//!
//! Compatibility note for v7 -> v8 upgrades:
//! - Historical v7 rows in `revoked_token_floors` retain `captured_target = NULL` because v7 did
//!   not distinguish versioned targeted revocations (`target_through_version = Some(...)`) from
//!   unversioned captures (`target_through_version = None`). Migration intentionally avoids an
//!   unconditional backfill of `captured_target` so a previously versioned revocation can still
//!   capture a later unversioned revocation; consequently, an unversioned retry against a
//!   migrated `captured_target = NULL` floor will capture once against a newer grant unless the
//!   caller preserves explicit `target_through_version` on retries.

use storage::owner::MutationReceipts;
use storage::{MAILBOX_DEDUP_TTL_MS, MAX_SAFE_INTEGER};
use worker::{Error, Result};

use super::{
    IdentityStore,
    rows::{SchemaVersionRow, decode_receipt},
};
use crate::objects::{
    has_table,
    sql::{Blob, SqlExec, params},
};

pub(super) const CURRENT_SCHEMA_VERSION: u64 = 8;
const LEGACY_V7_SCHEMA_VERSION: u64 = 7;

/// All non-`meta` identity tables in `SCHEMA_V8` (and legacy v7). Checked explicitly instead of
/// `sqlite_master.name NOT LIKE 'sqlite_%'` so Cloudflare DO internal `_cf_*` tables never
/// trigger false positives on fresh objects.
const IDENTITY_TABLES: &[&str] = &[
    "mutation_receipts",
    "active_cert_receipt",
    "identity_cert",
    "superseded_certs",
    "manifest",
    "opk_batches",
    "opk_leaves",
    "claim_timestamps",
    "revoked_token_floors",
    "inbox_v3",
    "acked_initial_v3",
    "evicted_initial_buckets_v3",
    "recipient_stats",
    "peer_grants",
    "write_tokens",
    "mailbox_v3",
    "dedup",
    "dedup_counts",
    "ws_replay",
];

const _: () = assert!(MAX_SAFE_INTEGER > MAILBOX_DEDUP_TTL_MS);

const RECEIPTS: &str = "CREATE TABLE IF NOT EXISTS mutation_receipts (
    seq INTEGER PRIMARY KEY,
    operation_id BLOB NOT NULL UNIQUE CHECK(length(operation_id)=16),
    cert_seq INTEGER NOT NULL,
    receipt BLOB NOT NULL
);
CREATE TABLE IF NOT EXISTS active_cert_receipt (
    only INTEGER PRIMARY KEY CHECK(only=0),
    cert_seq INTEGER NOT NULL,
    operation_id BLOB NOT NULL CHECK(length(operation_id)=16),
    receipt BLOB NOT NULL
);";

/// Canonical `SCHEMA_V8` identity tables and indexes.
const SCHEMA_V8: &str = "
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
    kem_fingerprint BLOB NOT NULL CHECK(length(kem_fingerprint) = 64),
    spk_sig BLOB NOT NULL,
    manifest_sig BLOB NOT NULL,
    manifest_blob BLOB NOT NULL
);
CREATE UNIQUE INDEX IF NOT EXISTS manifest_by_kem_fingerprint ON manifest(kem_fingerprint);
CREATE TABLE IF NOT EXISTS opk_batches (
    batch_id INTEGER PRIMARY KEY,
    generation INTEGER NOT NULL,
    leaf_count INTEGER NOT NULL CHECK(leaf_count BETWEEN 1 AND 64),
    merkle_root BLOB NOT NULL,
    batch_sig BLOB,
    leaf_hashes BLOB,
    CHECK ((batch_sig IS NULL) = (leaf_hashes IS NULL))
);
CREATE TRIGGER IF NOT EXISTS opk_batch_descriptor_immutable
BEFORE UPDATE OF generation, batch_id, leaf_count, merkle_root ON opk_batches
BEGIN
    SELECT RAISE(ABORT, 'immutable OPK batch descriptor');
END;
CREATE INDEX IF NOT EXISTS live_opk_batches ON opk_batches(batch_id) WHERE batch_sig IS NOT NULL;
CREATE TABLE IF NOT EXISTS opk_leaves (
    batch_id INTEGER NOT NULL,
    leaf_index INTEGER NOT NULL,
    opk_id BLOB NOT NULL UNIQUE,
    opk_ek BLOB NOT NULL,
    kem_fingerprint BLOB NOT NULL CHECK(length(kem_fingerprint) = 64),
    PRIMARY KEY (batch_id, leaf_index)
);
CREATE UNIQUE INDEX IF NOT EXISTS opk_leaves_by_kem_fingerprint ON opk_leaves(kem_fingerprint);
CREATE TABLE IF NOT EXISTS claim_timestamps (
    claimed_at INTEGER NOT NULL CHECK(claimed_at > 0)
);
CREATE INDEX IF NOT EXISTS claim_by_timestamp ON claim_timestamps(claimed_at);
CREATE TABLE IF NOT EXISTS revoked_token_floors (
    peer_slot_id BLOB NOT NULL,
    token_hash BLOB NOT NULL CHECK(length(token_hash) IN (0,64)),
    floor INTEGER NOT NULL CHECK(floor > 0),
    captured_target INTEGER CHECK(captured_target IS NULL OR captured_target BETWEEN 1 AND 9007199254740991),
    PRIMARY KEY (peer_slot_id, token_hash)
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
CREATE INDEX IF NOT EXISTS acked_initial_v3_by_expiry_id ON acked_initial_v3 (expires_at, id);
CREATE TABLE IF NOT EXISTS evicted_initial_buckets_v3 (
    bucket_id INTEGER PRIMARY KEY CHECK(bucket_id BETWEEN 0 AND 9007199254740991),
    expires_at INTEGER NOT NULL CHECK(expires_at BETWEEN 1 AND 9007199254740991),
    insertions INTEGER NOT NULL CHECK(insertions >= 0),
    saturated INTEGER NOT NULL CHECK(saturated IN (0, 1)),
    bits BLOB NOT NULL CHECK(length(bits) = 4096)
);
CREATE INDEX IF NOT EXISTS evicted_initial_buckets_v3_by_expiry ON evicted_initial_buckets_v3 (expires_at);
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
CREATE INDEX IF NOT EXISTS peer_grants_prune
    ON peer_grants (revoked_at, peer_slot_id)
    WHERE revoked_at > 0 AND message_count = 0;
CREATE INDEX IF NOT EXISTS peer_grants_revoked_nonempty
    ON peer_grants (revoked_at, peer_slot_id)
    WHERE revoked_at > 0 AND message_count > 0;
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
CREATE INDEX IF NOT EXISTS dedup_by_token_sequence ON dedup (token_hash, sequence);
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

const V8_UPGRADE_DDL: &str = "
CREATE TABLE IF NOT EXISTS evicted_initial_buckets_v3 (
    bucket_id INTEGER PRIMARY KEY CHECK(bucket_id BETWEEN 0 AND 9007199254740991),
    expires_at INTEGER NOT NULL CHECK(expires_at BETWEEN 1 AND 9007199254740991),
    insertions INTEGER NOT NULL CHECK(insertions >= 0),
    saturated INTEGER NOT NULL CHECK(saturated IN (0, 1)),
    bits BLOB NOT NULL CHECK(length(bits) = 4096)
);
CREATE INDEX IF NOT EXISTS evicted_initial_buckets_v3_by_expiry ON evicted_initial_buckets_v3 (expires_at);
CREATE INDEX IF NOT EXISTS acked_initial_v3_by_expiry_id ON acked_initial_v3 (expires_at, id);
DROP INDEX IF EXISTS acked_initial_v3_by_expiry;
CREATE INDEX IF NOT EXISTS peer_grants_prune
    ON peer_grants (revoked_at, peer_slot_id)
    WHERE revoked_at > 0 AND message_count = 0;
CREATE INDEX IF NOT EXISTS peer_grants_revoked_nonempty
    ON peer_grants (revoked_at, peer_slot_id)
    WHERE revoked_at > 0 AND message_count > 0;
CREATE INDEX IF NOT EXISTS dedup_by_token_sequence ON dedup (token_hash, sequence);
DROP INDEX IF EXISTS dedup_by_token;
";

fn version_mismatch_error(found: u64) -> Error {
    Error::RustError(format!(
        "unsupported identity schema version {found} (expected {CURRENT_SCHEMA_VERSION})"
    ))
}

fn missing_schema_metadata_error() -> Error {
    Error::RustError("inconsistent identity storage: missing schema_version metadata".into())
}

fn has_any_identity_table<S: SqlExec>(sql: &S) -> Result<bool> {
    let placeholders = vec!["?"; IDENTITY_TABLES.len()].join(", ");
    let query = format!(
        "SELECT count(*) AS count FROM sqlite_master WHERE type = 'table' AND name IN ({placeholders})"
    );
    let bindings = IDENTITY_TABLES
        .iter()
        .map(|&name| worker::SqlStorageValue::String(name.to_owned()))
        .collect();
    let row: super::rows::CountRow = sql.query_one(&query, bindings)?;
    Ok(row.count > 0)
}

pub(super) fn create_schema<S: SqlExec>(sql: &S) -> Result<()> {
    if has_any_identity_table(sql)? {
        return Err(missing_schema_metadata_error());
    }
    sql.exec_batch(SCHEMA_V8)?;
    sql.exec_batch(RECEIPTS)?;
    sql.exec(
        "INSERT INTO meta (only, schema_version) VALUES (0, ?) \
         ON CONFLICT(only) DO UPDATE SET schema_version = excluded.schema_version",
        params![CURRENT_SCHEMA_VERSION]?,
    )
}

fn migrate_receipts<S: SqlExec>(sql: &S) -> Result<()> {
    #[derive(serde::Deserialize)]
    struct LegacyReceipt {
        seq: u64,
        receipt: Blob,
    }

    // Original v7 receipts have only a rowid and an encoded certificate sequence.
    // Read in commit order and rewrite only the bounded set needed for recovery.
    let mut history = MutationReceipts::default();
    let mut after = 0;
    loop {
        let rows: Vec<LegacyReceipt> = sql.query(
            "SELECT rowid AS seq, receipt FROM mutation_receipts WHERE rowid>? ORDER BY rowid LIMIT 128",
            params![after]?,
        )?;
        if rows.is_empty() {
            break;
        }
        for entry in rows {
            after = entry.seq;
            history.insert(decode_receipt(&entry.receipt)?);
        }
    }
    sql.exec_batch("DROP TABLE mutation_receipts")?;
    sql.exec_batch(RECEIPTS)?;
    let (activation, recent) = history.into_parts();
    if let Some(receipt) = activation {
        super::handshake::save_cert_receipt(sql, &receipt)?;
    }
    for receipt in recent {
        super::handshake::insert_recent_receipt(sql, &receipt)?;
    }
    Ok(())
}

fn migrate_v7_to_v8<S: SqlExec>(sql: &S) -> Result<()> {
    // Stage 2 used the same v7 public inventory. Upgrade its pending inbox rows in bounded chunks
    // before serving pages or comparing body commitments.
    if !has_table(sql, "mutation_receipts")? {
        let mut after = 0u64;
        loop {
            let rows: Vec<super::rows::InboxRow> = sql.query(
                "SELECT * FROM inbox_v3 WHERE id>? ORDER BY id LIMIT 16",
                params![after]?,
            )?;
            if rows.is_empty() {
                break;
            }
            for row in rows {
                let msg = row.into_stored(pq_identity::AccountId::from_bytes([0; 32]))?;
                after = msg.id;
                sql.exec(
                    "UPDATE inbox_v3 SET byte_len=?,payload_hash=? WHERE id=?",
                    params![
                        msg.listed_len(msg.id, msg.enqueued_at),
                        storage::initial_v3_payload_hash(&msg).as_slice(),
                        msg.id
                    ]?,
                )?;
            }
        }
        sql.exec_batch(RECEIPTS)?;
    } else if !has_table(sql, "active_cert_receipt")? {
        migrate_receipts(sql)?;
    }

    // Preserve historical v7 enforcement floors with `captured_target = NULL`.
    sql.exec_batch(
        "ALTER TABLE revoked_token_floors ADD COLUMN captured_target INTEGER \
         CHECK(captured_target IS NULL OR captured_target BETWEEN 1 AND 9007199254740991);",
    )?;
    sql.exec_batch(V8_UPGRADE_DDL)?;

    // Preserve any live v7 `recipient_stats.acked_initial_evicted_until` watermark as a saturated
    // evicted-tombstone bucket so retries of previously evicted ACKs remain fail-closed (`InboxFull`)
    // until that watermark expires.
    if has_table(sql, "recipient_stats")? {
        #[derive(serde::Deserialize)]
        struct LegacyEvictedUntilRow {
            acked_initial_evicted_until: u64,
        }
        if let Some(row) = sql.query_opt::<LegacyEvictedUntilRow>(
            "SELECT acked_initial_evicted_until FROM recipient_stats WHERE only = 0",
            vec![],
        )? && row.acked_initial_evicted_until > 0
            && row.acked_initial_evicted_until <= MAX_SAFE_INTEGER
        {
            let expires_at = row.acked_initial_evicted_until;
            let bucket_id =
                storage::rules::EvictedTombstoneBucket::bucket_id_for_expiry(expires_at);
            let empty_bits = vec![0u8; storage::rules::EVICTED_TOMBSTONE_BUCKET_BYTES];
            sql.exec(
                "INSERT INTO evicted_initial_buckets_v3 \
                 (bucket_id, expires_at, insertions, saturated, bits) \
                 VALUES (?, ?, ?, 1, ?) \
                 ON CONFLICT (bucket_id) DO UPDATE SET \
                   expires_at = max(evicted_initial_buckets_v3.expires_at, excluded.expires_at), \
                   saturated = 1",
                params![
                    bucket_id,
                    expires_at,
                    storage::rules::MAX_EVICTED_TOMBSTONE_BUCKET_INSERTIONS as u64,
                    empty_bits.as_slice()
                ]?,
            )?;
        }
    }

    sql.exec(
        "UPDATE meta SET schema_version = ? WHERE only = 0",
        params![CURRENT_SCHEMA_VERSION]?,
    )
}

impl<S: SqlExec> IdentityStore<'_, S> {
    /// Whether canonical `SCHEMA_V8` tables exist, leaving unknown-account DOs unallocated,
    /// upgrading v7 databases atomically in one transaction, and failing closed on unsupported
    /// schema versions.
    pub(super) fn has_tables(&self) -> Result<bool> {
        if self.cache.schema_ready.get() {
            return Ok(true);
        }
        if !has_table(self.sql, "meta")? {
            if has_any_identity_table(self.sql)? {
                return Err(missing_schema_metadata_error());
            }
            return Ok(false);
        }
        match self.sql.query_opt::<SchemaVersionRow>(
            "SELECT schema_version FROM meta WHERE only = 0",
            vec![],
        )? {
            Some(row) if row.schema_version == CURRENT_SCHEMA_VERSION => {
                // Support older test/staging databases that already had `schema_version == 8`
                // or downgraded receipt tables during recovery tests, and provision the partial
                // ACK-alarm preflight index (`Round 8h L1`) once on cold start.
                if !has_table(self.sql, "active_cert_receipt")?
                    && has_table(self.sql, "mutation_receipts")?
                {
                    self.sql.transaction_sync(migrate_receipts)?;
                }
                self.sql.exec_batch(
                    "CREATE INDEX IF NOT EXISTS peer_grants_revoked_nonempty \
                     ON peer_grants (revoked_at, peer_slot_id) \
                     WHERE revoked_at > 0 AND message_count > 0;",
                )?;
                self.cache.schema_ready.set(true);
                Ok(true)
            }
            Some(row) if row.schema_version == LEGACY_V7_SCHEMA_VERSION => {
                self.sql.transaction_sync(migrate_v7_to_v8)?;
                self.cache.schema_ready.set(true);
                Ok(true)
            }
            Some(row) => Err(version_mismatch_error(row.schema_version)),
            None => {
                if has_any_identity_table(self.sql)? {
                    return Err(missing_schema_metadata_error());
                }
                Ok(false)
            }
        }
    }

    /// Ensures all `SCHEMA_V8` tables and indexes exist, failing closed on unsupported
    /// `meta.schema_version`.
    ///
    /// Fast path: zero SQL statements after the first check in this DO instance, and only a single
    /// idempotent `CREATE INDEX IF NOT EXISTS peer_grants_revoked_nonempty` backfill on cold start
    /// when `meta.schema_version == 8`.
    #[cfg(all(test, not(target_arch = "wasm32")))]
    pub(super) fn ensure_v8_tables(&self) -> Result<()> {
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
                if row.schema_version == LEGACY_V7_SCHEMA_VERSION {
                    return migrate_v7_to_v8(sql);
                }
                return Err(version_mismatch_error(row.schema_version));
            }
            create_schema(sql)?;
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
    fn fresh_init_creates_canonical_v8_tables_and_indexes_without_legacy_tables() {
        let env = TestIdentity::new(30_000);
        let store = env.store();

        assert!(!store.has_tables().unwrap());
        assert!(!env.cache.schema_ready.get());

        store.ensure_v8_tables().unwrap();
        assert!(env.cache.schema_ready.get());
        assert!(store.has_tables().unwrap());

        let version: SchemaVersionRow = env
            .sql
            .query_one("SELECT schema_version FROM meta WHERE only = 0", vec![])
            .unwrap();
        assert_eq!(version.schema_version, CURRENT_SCHEMA_VERSION);

        for table in [
            "meta",
            "mutation_receipts",
            "active_cert_receipt",
            "identity_cert",
            "superseded_certs",
            "manifest",
            "opk_batches",
            "opk_leaves",
            "claim_timestamps",
            "revoked_token_floors",
            "inbox_v3",
            "acked_initial_v3",
            "evicted_initial_buckets_v3",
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
                "missing expected SCHEMA_V8 table {table}"
            );
        }

        // Legacy v1-v6 tables must NOT exist.
        for deleted_table in [
            "capability_manifest",
            "one_time_prekeys",
            "pq_last_resort",
            "pq_one_time_prekeys",
            "opk_claim_budget",
            "claim_budget",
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
            "manifest_by_kem_fingerprint",
            "opk_leaves_by_kem_fingerprint",
            "live_opk_batches",
            "claim_by_timestamp",
            "superseded_certs_by_superseded_at",
            "inbox_v3_by_age",
            "acked_initial_v3_by_expiry_id",
            "evicted_initial_buckets_v3_by_expiry",
            "peer_grants_prune",
            "write_tokens_by_peer",
            "mailbox_v3_by_age",
            "mailbox_v3_by_peer",
            "dedup_by_expiry",
            "dedup_by_token_sequence",
            "ws_replay_by_expiry",
        ] {
            assert!(index_map.contains_key(idx), "missing expected index {idx}");
        }
    }

    #[test]
    fn repeated_init_is_idempotent_across_warm_and_cold_starts() {
        let env = TestIdentity::new(30_000);
        let store = env.store();
        store.ensure_v8_tables().unwrap();
        store.ensure_v8_tables().unwrap();

        let cold_cache = SchemaCache::default();
        let cold_store = env.store_with_cache(&cold_cache);
        assert!(!cold_cache.schema_ready.get());
        cold_store.ensure_v8_tables().unwrap();
        assert!(cold_cache.schema_ready.get());
    }

    #[test]
    fn schema_enforces_singleton_and_unique_constraints() {
        let env = TestIdentity::new(30_000);
        let store = env.store();
        store.ensure_v8_tables().unwrap();

        env.sql.exec(
            "INSERT INTO opk_batches (batch_id, generation, leaf_count, merkle_root) VALUES (1, 1, 1, zeroblob(64))", vec![],
        ).unwrap();
        assert!(
            env.sql
                .exec(
                    "UPDATE opk_batches SET leaf_count = 2 WHERE batch_id = 1",
                    vec![]
                )
                .is_err()
        );
        assert!(
            env.sql
                .exec(
                    "INSERT INTO meta (only, schema_version) VALUES (1, 7)",
                    vec![]
                )
                .is_err()
        );
        assert!(
            env.sql
                .exec(
                    "INSERT INTO claim_timestamps (claimed_at) VALUES (0)",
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
                "INSERT INTO opk_leaves (batch_id, leaf_index, opk_id, opk_ek,kem_fingerprint) VALUES (1, 0, ?, ?,zeroblob(64))",
                params![[0xAAu8; 64].as_slice(), [0xBBu8; 8].as_slice()].unwrap(),
            )
            .unwrap();
        assert!(
            env.sql
                .exec(
                    "INSERT INTO opk_leaves (batch_id, leaf_index, opk_id, opk_ek,kem_fingerprint) VALUES (2, 0, ?, ?,zeroblob(64))",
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
    fn v7_database_upgrades_transactionally_to_v8_preserving_historical_floors() {
        let env = TestIdentity::new(30_000);
        // Simulate a deployed v7 database (without `captured_target` or `evicted_initial_buckets_v3`).
        env.sql
            .exec_batch(
                "CREATE TABLE meta (only INTEGER PRIMARY KEY CHECK (only = 0), schema_version INTEGER NOT NULL);
                 INSERT INTO meta (only, schema_version) VALUES (0, 7);
                 CREATE TABLE revoked_token_floors (
                     peer_slot_id BLOB NOT NULL,
                     token_hash BLOB NOT NULL CHECK(length(token_hash) IN (0,64)),
                     floor INTEGER NOT NULL CHECK(floor > 0),
                     PRIMARY KEY (peer_slot_id, token_hash)
                 );
                 CREATE TABLE acked_initial_v3 (
                     sender_account_id BLOB NOT NULL,
                     handshake_id BLOB NOT NULL,
                     id INTEGER NOT NULL,
                     enqueued_at INTEGER NOT NULL,
                     payload_hash BLOB NOT NULL,
                     expires_at INTEGER NOT NULL,
                     PRIMARY KEY (sender_account_id, handshake_id)
                 );
                 CREATE INDEX acked_initial_v3_by_expiry ON acked_initial_v3 (expires_at);
                 CREATE TABLE peer_grants (
                     peer_slot_id BLOB PRIMARY KEY,
                     max_version INTEGER NOT NULL DEFAULT 0,
                     revoked_below_version INTEGER NOT NULL DEFAULT 0,
                     revoked_at INTEGER NOT NULL DEFAULT 0,
                     active_token_hash BLOB,
                     message_count INTEGER NOT NULL DEFAULT 0,
                     total_bytes INTEGER NOT NULL DEFAULT 0
                 );
                 CREATE TABLE dedup (
                     token_hash BLOB NOT NULL,
                     client_message_id BLOB NOT NULL,
                     sequence INTEGER NOT NULL,
                     created_at INTEGER NOT NULL,
                     expires_at INTEGER NOT NULL,
                     PRIMARY KEY (token_hash, client_message_id)
                 );
                 CREATE INDEX dedup_by_token ON dedup (token_hash, created_at, sequence);
                 CREATE TABLE recipient_stats (
                     only INTEGER PRIMARY KEY CHECK (only = 0),
                     last_sequence INTEGER NOT NULL DEFAULT 0,
                     message_count INTEGER NOT NULL DEFAULT 0,
                     total_bytes INTEGER NOT NULL DEFAULT 0,
                     authorized_peer_count INTEGER NOT NULL DEFAULT 0,
                     acked_initial_evicted_until INTEGER NOT NULL DEFAULT 0
                 );
                 INSERT INTO recipient_stats (only, acked_initial_evicted_until) VALUES (0, 2000000000000);",
            )
            .unwrap();
        env.sql.exec_batch(RECEIPTS).unwrap();
        let slot = [0x11u8; 32];
        let hash = [0x22u8; 64];
        env.sql
            .exec(
                "INSERT INTO revoked_token_floors (peer_slot_id, token_hash, floor) VALUES (?, ?, 7)",
                params![slot.as_slice(), hash.as_slice()].unwrap(),
            )
            .unwrap();

        assert!(env.store().has_tables().unwrap());
        assert!(env.cache.schema_ready.get());
        let ver: SchemaVersionRow = env
            .sql
            .query_one("SELECT schema_version FROM meta WHERE only = 0", vec![])
            .unwrap();
        assert_eq!(ver.schema_version, CURRENT_SCHEMA_VERSION);
        assert!(has_table(&env.sql, "evicted_initial_buckets_v3").unwrap());
        // Historical row preserved with captured_target = NULL (not backfilled).
        let migrated: super::super::rows::RevokedFloorRow = env
            .sql
            .query_one(
                "SELECT floor, captured_target FROM revoked_token_floors WHERE peer_slot_id = ? AND token_hash = ?",
                params![slot.as_slice(), hash.as_slice()].unwrap(),
            )
            .unwrap();
        assert_eq!(migrated.floor, 7);
        assert_eq!(migrated.captured_target, None);
        // Live v7 `acked_initial_evicted_until` is preserved as a saturated eviction bucket.
        let migrated_bucket: super::super::rows::EvictedBucketRow = env
            .sql
            .query_one(
                "SELECT bucket_id, expires_at, insertions, saturated, bits FROM evicted_initial_buckets_v3",
                vec![],
            )
            .unwrap();
        assert_eq!(migrated_bucket.expires_at, 2_000_000_000_000);
        assert_eq!(migrated_bucket.saturated, 1);
        assert_eq!(
            migrated_bucket.bits.len(),
            storage::rules::EVICTED_TOMBSTONE_BUCKET_BYTES
        );
    }

    #[test]
    fn incompatible_schema_version_fails_closed_for_both_older_and_newer_versions() {
        for bad_version in [6u64, 9u64, 99u64] {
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
            let err_write = env.store().ensure_v8_tables().unwrap_err();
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
        empty_meta.store().ensure_v8_tables().unwrap();
        assert!(empty_meta.cache.schema_ready.get());
        let ver: SchemaVersionRow = empty_meta
            .sql
            .query_one("SELECT schema_version FROM meta WHERE only = 0", vec![])
            .unwrap();
        assert_eq!(ver.schema_version, CURRENT_SCHEMA_VERSION);
    }

    #[test]
    fn missing_or_empty_meta_rejects_populated_storage_while_ignoring_cf_internal_tables() {
        // Cloudflare DO internal `_cf_*` tables must NOT block fresh initialization.
        let cf_fresh = TestIdentity::new(30_000);
        cf_fresh
            .sql
            .exec_batch("CREATE TABLE _cf_KV (key TEXT PRIMARY KEY, value BLOB);")
            .unwrap();
        assert!(!cf_fresh.store().has_tables().unwrap());
        cf_fresh.store().ensure_v8_tables().unwrap();
        assert!(cf_fresh.cache.schema_ready.get());

        // Pre-existing identity table with MISSING `meta` must fail closed.
        let missing_meta = TestIdentity::new(30_000);
        missing_meta.store().ensure_v8_tables().unwrap();
        missing_meta
            .sql
            .exec(
                "INSERT INTO recipient_stats (only, last_sequence, message_count, total_bytes, authorized_peer_count) \
                 VALUES (0, 7, 0, 0, 0)",
                vec![],
            )
            .unwrap();
        missing_meta.sql.exec_batch("DROP TABLE meta;").unwrap();
        let cold_cache = SchemaCache::default();
        let cold = missing_meta.store_with_cache(&cold_cache);
        let err = cold.has_tables().unwrap_err();
        assert!(err.to_string().contains("missing schema_version metadata"));
        assert!(!cold_cache.schema_ready.get());
        let err_write = cold.ensure_v8_tables().unwrap_err();
        assert!(
            err_write
                .to_string()
                .contains("missing schema_version metadata")
        );
        assert!(!cold_cache.schema_ready.get());
        let preserved: super::super::rows::LastSequenceRow = missing_meta
            .sql
            .query_one(
                "SELECT last_sequence FROM recipient_stats WHERE only = 0",
                vec![],
            )
            .unwrap();
        assert_eq!(preserved.last_sequence, 7);

        // Pre-existing identity table with EMPTY `meta` (missing singleton row) must also fail closed.
        let empty_meta_populated = TestIdentity::new(30_000);
        empty_meta_populated.store().ensure_v8_tables().unwrap();
        empty_meta_populated
            .sql
            .exec("DELETE FROM meta WHERE only = 0", vec![])
            .unwrap();
        let cold_cache2 = SchemaCache::default();
        let cold2 = empty_meta_populated.store_with_cache(&cold_cache2);
        let err2 = cold2.has_tables().unwrap_err();
        assert!(err2.to_string().contains("missing schema_version metadata"));
        assert!(!cold_cache2.schema_ready.get());
        let err2_write = cold2.ensure_v8_tables().unwrap_err();
        assert!(
            err2_write
                .to_string()
                .contains("missing schema_version metadata")
        );
        assert!(!cold_cache2.schema_ready.get());
    }

    #[test]
    fn migrated_v7_revoked_floor_preserves_versioned_retry_and_documents_unversioned_capture() {
        use pq_identity::{
            DEFAULT_CERT_TTL_MS, DelegationCert, ML_KEM_1024_EK_LENGTH, OP_PUBLIC_KEY_LENGTH,
            OP_SIGNATURE_LENGTH, OpSignature, ROOT_PUBLIC_KEY_LENGTH, ROOT_SIGNATURE_LENGTH,
            RootPublicKey, spk_id,
        };
        use storage::{
            Bytes, PublishV3Record, RegisterWriteTokenV3Record, RevokeWriteTokenV3Record,
            SpkPublishV3, StoredCapabilityManifestV3, StoredSpkV3, V3_PROTOCOL_VERSION,
            hash_write_token,
        };

        let env = TestIdentity::new(100_000);
        let now = 1_750_000_000_000;
        let root = RootPublicKey::from_bytes([0x41; ROOT_PUBLIC_KEY_LENGTH]);
        let bob = root.account_id();
        let cert = DelegationCert::from_raw_parts(
            V3_PROTOCOL_VERSION,
            root.as_bytes(),
            &vec![0x11; OP_PUBLIC_KEY_LENGTH],
            &vec![0x01; pq_identity::IK_KEM_PUBLIC_KEY_LENGTH],
            1,
            now,
            now + DEFAULT_CERT_TTL_MS,
            &vec![0x22; ROOT_SIGNATURE_LENGTH],
        )
        .unwrap();
        let ek = Bytes::from(vec![0x33; ML_KEM_1024_EK_LENGTH]);
        let spk_id_val = spk_id(&ek).unwrap();
        let sig = OpSignature::from_slice(&vec![0x44; OP_SIGNATURE_LENGTH]).unwrap();
        env.store()
            .publish_v3(
                PublishV3Record {
                    mutation: storage::testing::test_mutation(0, 0, 0),
                    cert,
                    manifest: StoredCapabilityManifestV3 {
                        version: V3_PROTOCOL_VERSION,
                        audience: "relay.example".into(),
                        account_id: bob,
                        cert_seq: 1,
                        manifest_seq: 1,
                        generation: 1,
                        issued_at: now,
                        expires_at: now + DEFAULT_CERT_TTL_MS,
                        spk_id: spk_id_val,
                        signature: sig.clone(),
                        manifest_blob: Bytes::from_static(b"m1"),
                    },
                    spk_update: SpkPublishV3::Install {
                        spk: StoredSpkV3 {
                            generation: 1,
                            spk_id: spk_id_val,
                            spk_ek: ek,
                            spk_sig: sig,
                        },
                        initial_opk_batch: None,
                    },
                    compromise_revoke: false,
                    notify_key: [0x55; 32].into(),
                    timestamp: now,
                },
                now,
            )
            .unwrap();

        // Downgrade `revoked_token_floors` & `meta` to v7 layout (no `captured_target`) with two
        // historical targeted floors at version 5.
        let slot_ver = [0xA1; 32];
        let tok_ver = hash_write_token(&[0xB1; 32]);
        let slot_unver = [0xA2; 32];
        let tok_unver = hash_write_token(&[0xB2; 32]);
        env.sql
            .exec_batch(
                "DROP TABLE evicted_initial_buckets_v3;
                 DROP TABLE revoked_token_floors;
                 CREATE TABLE revoked_token_floors (
                     peer_slot_id BLOB NOT NULL,
                     token_hash BLOB NOT NULL CHECK(length(token_hash) IN (0,64)),
                     floor INTEGER NOT NULL CHECK(floor > 0),
                     PRIMARY KEY (peer_slot_id, token_hash)
                 );
                 UPDATE meta SET schema_version = 7 WHERE only = 0;",
            )
            .unwrap();
        for (slot, tok) in [(slot_ver, tok_ver), (slot_unver, tok_unver)] {
            env.sql
                .exec(
                    "INSERT INTO revoked_token_floors (peer_slot_id, token_hash, floor) VALUES (?, ?, 5)",
                    params![slot.as_slice(), tok.as_slice()].unwrap(),
                )
                .unwrap();
        }

        // Cold restart triggers v7 -> v8 upgrade preserving `captured_target = NULL`.
        let cold_cache = SchemaCache::default();
        let cold = env.store_with_cache(&cold_cache);
        assert!(cold.has_tables().unwrap());
        for (slot, tok) in [(slot_ver, tok_ver), (slot_unver, tok_unver)] {
            cold.register_write_token_v3(
                &RegisterWriteTokenV3Record {
                    recipient: bob,
                    peer_slot_id: slot,
                    token_hash: tok,
                    grant_version: 6,
                    pin_active: true,
                    timestamp: now + 10,
                },
                now + 10,
            )
            .unwrap();
        }

        // 1. Versioned retry (`target_through_version = Some(5)`) leaves version 6 intact.
        assert_eq!(
            cold.revoke_write_token_v3(
                &RevokeWriteTokenV3Record {
                    recipient: bob,
                    peer_slot_id: slot_ver,
                    token_hash: Some(tok_ver),
                    min_grant_version: 3,
                    target_through_version: Some(5),
                },
                now + 20,
            )
            .unwrap(),
            0
        );
        assert!(cold.has_write_token(&tok_ver).unwrap());

        // 2. Unversioned retry against migrated `captured_target = NULL` captures v6 once,
        //    recording `captured_target = Some(6)`, so a subsequent retry leaves v7 intact.
        assert_eq!(
            cold.revoke_write_token_v3(
                &RevokeWriteTokenV3Record {
                    recipient: bob,
                    peer_slot_id: slot_unver,
                    token_hash: Some(tok_unver),
                    min_grant_version: 3,
                    target_through_version: None,
                },
                now + 30,
            )
            .unwrap(),
            1
        );
        assert!(!cold.has_write_token(&tok_unver).unwrap());
        cold.register_write_token_v3(
            &RegisterWriteTokenV3Record {
                recipient: bob,
                peer_slot_id: slot_unver,
                token_hash: tok_unver,
                grant_version: 7,
                pin_active: true,
                timestamp: now + 40,
            },
            now + 40,
        )
        .unwrap();
        assert_eq!(
            cold.revoke_write_token_v3(
                &RevokeWriteTokenV3Record {
                    recipient: bob,
                    peer_slot_id: slot_unver,
                    token_hash: Some(tok_unver),
                    min_grant_version: 3,
                    target_through_version: None,
                },
                now + 50,
            )
            .unwrap(),
            0
        );
        assert!(cold.has_write_token(&tok_unver).unwrap());
    }

    #[test]
    fn all_three_historical_v7_layouts_roll_back_atomically_before_version_update_and_retry_cleanly()
     {
        use prost::Message;

        const V7_COMMON_DDL: &str = "
            CREATE TABLE meta (only INTEGER PRIMARY KEY CHECK (only = 0), schema_version INTEGER NOT NULL);
            INSERT INTO meta (only, schema_version) VALUES (0, 7);
            CREATE TABLE revoked_token_floors (
                peer_slot_id BLOB NOT NULL,
                token_hash BLOB NOT NULL CHECK(length(token_hash) IN (0,64)),
                floor INTEGER NOT NULL CHECK(floor > 0),
                PRIMARY KEY (peer_slot_id, token_hash)
            );
            CREATE TABLE inbox_v3 (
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
            CREATE TABLE acked_initial_v3 (
                sender_account_id BLOB NOT NULL,
                handshake_id BLOB NOT NULL,
                id INTEGER NOT NULL,
                enqueued_at INTEGER NOT NULL,
                payload_hash BLOB NOT NULL,
                expires_at INTEGER NOT NULL,
                PRIMARY KEY (sender_account_id, handshake_id)
            );
            CREATE INDEX acked_initial_v3_by_expiry ON acked_initial_v3 (expires_at);
            CREATE TABLE peer_grants (
                peer_slot_id BLOB PRIMARY KEY,
                max_version INTEGER NOT NULL DEFAULT 0,
                revoked_below_version INTEGER NOT NULL DEFAULT 0,
                revoked_at INTEGER NOT NULL DEFAULT 0,
                active_token_hash BLOB,
                message_count INTEGER NOT NULL DEFAULT 0,
                total_bytes INTEGER NOT NULL DEFAULT 0
            );
            CREATE TABLE dedup (
                token_hash BLOB NOT NULL,
                client_message_id BLOB NOT NULL,
                sequence INTEGER NOT NULL,
                created_at INTEGER NOT NULL,
                expires_at INTEGER NOT NULL,
                PRIMARY KEY (token_hash, client_message_id)
            );
            CREATE INDEX dedup_by_token ON dedup (token_hash, created_at, sequence);
            CREATE TABLE recipient_stats (
                only INTEGER PRIMARY KEY CHECK (only = 0),
                last_sequence INTEGER NOT NULL DEFAULT 0,
                message_count INTEGER NOT NULL DEFAULT 0,
                total_bytes INTEGER NOT NULL DEFAULT 0,
                authorized_peer_count INTEGER NOT NULL DEFAULT 0,
                acked_initial_evicted_until INTEGER NOT NULL DEFAULT 0
            );
            INSERT INTO recipient_stats (only, acked_initial_evicted_until) VALUES (0, 2000000000000);
        ";

        #[derive(Debug, Clone, Copy)]
        enum HistoricalV7Layout {
            Stage2NoReceipts,
            LegacySingleReceiptTable,
            SplitReceiptTables,
        }

        let slot = [0x11u8; 32];
        let hash = [0x22u8; 64];
        let legacy_inbox_hash = [0x99u8; 64];
        let receipt = storage::owner::MutationReceipt {
            operation_id: [0x7Au8; 16].to_vec().into(),
            effect_digest: [0x33u8; 64].to_vec().into(),
            cert_seq: 1,
            manifest_seq: 1,
            max_batch_id: 0,
            revoked_before_seq: 0,
            notify_key_gen: 1,
            cert_digest: [0x11u8; 64].to_vec().into(),
            manifest_digest: [0x22u8; 64].to_vec().into(),
            batch: None,
            remaining_opks: 0,
            live_batches: 0,
        };

        for layout in [
            HistoricalV7Layout::Stage2NoReceipts,
            HistoricalV7Layout::LegacySingleReceiptTable,
            HistoricalV7Layout::SplitReceiptTables,
        ] {
            let env = TestIdentity::new(30_000);
            env.sql.exec_batch(V7_COMMON_DDL).unwrap();
            env.sql
                .exec(
                    "INSERT INTO revoked_token_floors (peer_slot_id, token_hash, floor) VALUES (?, ?, 7)",
                    params![slot.as_slice(), hash.as_slice()].unwrap(),
                )
                .unwrap();

            match layout {
                HistoricalV7Layout::Stage2NoReceipts => {
                    env.sql
                        .exec(
                            "INSERT INTO inbox_v3 \
                             (enqueued_at, version, sender_account_id, handshake_id, manifest_digest, \
                              spk_id, ct_spk, ek_a1, first_header, first_content, byte_len, payload_hash) \
                             VALUES (1000, 3, ?, ?, ?, ?, ?, ?, ?, ?, 123, ?)",
                            params![
                                [1u8; 32].as_slice(),
                                [2u8; 32].as_slice(),
                                [3u8; 64].as_slice(),
                                [4u8; 64].as_slice(),
                                vec![5u8; storage::ML_KEM_1024_CT_LENGTH].as_slice(),
                                vec![6u8; pq_identity::ML_KEM_1024_EK_LENGTH].as_slice(),
                                b"hdr".as_slice(),
                                b"cnt".as_slice(),
                                legacy_inbox_hash.as_slice()
                            ]
                            .unwrap(),
                        )
                        .unwrap();
                }
                HistoricalV7Layout::LegacySingleReceiptTable => {
                    env.sql
                        .exec_batch(
                            "CREATE TABLE mutation_receipts (operation_id BLOB PRIMARY KEY, receipt BLOB NOT NULL);",
                        )
                        .unwrap();
                    env.sql
                        .exec(
                            "INSERT INTO mutation_receipts VALUES (?, ?)",
                            params![receipt.operation_id.as_ref(), receipt.encode_to_vec()]
                                .unwrap(),
                        )
                        .unwrap();
                }
                HistoricalV7Layout::SplitReceiptTables => {
                    env.sql.exec_batch(RECEIPTS).unwrap();
                    super::super::handshake::save_cert_receipt(&env.sql, &receipt).unwrap();
                    super::super::handshake::insert_recent_receipt(&env.sql, &receipt).unwrap();
                }
            }

            // Inject failure immediately before the final `UPDATE meta SET schema_version = 8`.
            env.sql
                .exec_batch(
                    "CREATE TRIGGER fail_v8_version BEFORE UPDATE ON meta \
                     BEGIN SELECT RAISE(ABORT, 'simulated v8 version-update failure'); END;",
                )
                .unwrap();

            assert!(
                env.store().has_tables().is_err(),
                "{layout:?} migration should abort on trigger"
            );
            assert!(!env.cache.schema_ready.get());
            let ver_after_fail: SchemaVersionRow = env
                .sql
                .query_one("SELECT schema_version FROM meta WHERE only = 0", vec![])
                .unwrap();
            assert_eq!(ver_after_fail.schema_version, LEGACY_V7_SCHEMA_VERSION);
            assert!(
                !has_table(&env.sql, "evicted_initial_buckets_v3").unwrap(),
                "{layout:?} DDL should have rolled back"
            );
            assert!(
                env.sql
                    .query_opt::<super::super::rows::RevokedFloorRow>(
                        "SELECT floor, captured_target FROM revoked_token_floors",
                        vec![],
                    )
                    .is_err(),
                "{layout:?} ALTER TABLE should have rolled back"
            );
            match layout {
                HistoricalV7Layout::Stage2NoReceipts => {
                    assert!(!has_table(&env.sql, "mutation_receipts").unwrap());
                    let inbox_row: super::super::rows::InboxIdempotencyRow = env
                        .sql
                        .query_one("SELECT id, enqueued_at, payload_hash FROM inbox_v3", vec![])
                        .unwrap();
                    assert_eq!(inbox_row.payload_hash.as_ref(), &legacy_inbox_hash);
                }
                HistoricalV7Layout::LegacySingleReceiptTable => {
                    assert!(!has_table(&env.sql, "active_cert_receipt").unwrap());
                    let count: super::super::rows::CountRow = env
                        .sql
                        .query_one("SELECT count(*) AS count FROM mutation_receipts", vec![])
                        .unwrap();
                    assert_eq!(count.count, 1);
                }
                HistoricalV7Layout::SplitReceiptTables => {
                    assert!(has_table(&env.sql, "active_cert_receipt").unwrap());
                }
            }

            // Remove injected failure and retry migration on a cold cache.
            env.sql.exec_batch("DROP TRIGGER fail_v8_version;").unwrap();
            assert!(env.store().has_tables().unwrap());
            assert!(env.cache.schema_ready.get());
            let ver_after_retry: SchemaVersionRow = env
                .sql
                .query_one("SELECT schema_version FROM meta WHERE only = 0", vec![])
                .unwrap();
            assert_eq!(ver_after_retry.schema_version, CURRENT_SCHEMA_VERSION);
            assert!(has_table(&env.sql, "evicted_initial_buckets_v3").unwrap());
            assert!(has_table(&env.sql, "mutation_receipts").unwrap());
            assert!(has_table(&env.sql, "active_cert_receipt").unwrap());
            let migrated: super::super::rows::RevokedFloorRow = env
                .sql
                .query_one(
                    "SELECT floor, captured_target FROM revoked_token_floors WHERE peer_slot_id = ? AND token_hash = ?",
                    params![slot.as_slice(), hash.as_slice()].unwrap(),
                )
                .unwrap();
            assert_eq!(migrated.floor, 7);
            assert_eq!(migrated.captured_target, None);
            if matches!(layout, HistoricalV7Layout::Stage2NoReceipts) {
                let inbox_row: super::super::rows::InboxIdempotencyRow = env
                    .sql
                    .query_one("SELECT id, enqueued_at, payload_hash FROM inbox_v3", vec![])
                    .unwrap();
                assert_ne!(inbox_row.payload_hash.as_ref(), &legacy_inbox_hash);
            } else {
                let active: super::super::rows::CountRow = env
                    .sql
                    .query_one("SELECT count(*) AS count FROM active_cert_receipt", vec![])
                    .unwrap();
                assert_eq!(active.count, 1);
            }
        }
    }
}
