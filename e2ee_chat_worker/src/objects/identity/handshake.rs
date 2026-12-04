//! Pure-PQC v3 handshake, delegation certificate, RFC 9162 Merkle OPK batch, and byte-budgeted
//! inbox storage operations over `SCHEMA_V6`.

use std::collections::{HashMap, HashSet};

use pq_identity::{
    AccountId, MAX_CLOCK_SKEW_MS, MAX_OPK_BATCH_SIZE, MAX_SAFE_INTEGER, MERKLE_HASH_LENGTH,
    ML_KEM_1024_EK_LENGTH, OpSignature, OpkMerkleTree, SUPERSEDED_CERT_RETENTION_MS,
    opk_id as compute_opk_id, opk_leaf_hash,
};
use storage::{
    ACKED_INITIAL_TOMBSTONE_TTL_MS, ClaimedBundleV3, ClaimedOpkV3, Error as StorageError,
    ErrorKind as StorageErrorKind, HandshakeSnapshotV3, IdentityCertRecord, InitialDispositionV3,
    InitialMessagePageV3, MAX_ACKED_INITIAL_TOMBSTONES, MAX_LIST_INITIAL_BYTES, ManifestV3View,
    OpkBatchInputV3, OpkLeafInputV3, PrekeyId, PublishV3Record, PublishV3Status,
    RefillPrekeysV3Record, RefillV3Status, RequestedCertV3, Result as StorageResult, SpkPublishV3,
    StoredCapabilityManifestV3, StoredInitialMessageV3, V3_PROTOCOL_VERSION,
    initial_v3_payload_hash, opk_budget_step,
};
use subtle::ConstantTimeEq;
use worker::{Error as WorkerError, Result as WorkerResult, SqlStorageValue};
use zeroize::Zeroizing;

use super::{IdentityStore, rows::*, sql_err};
use crate::objects::sql::{SqlExec, checked_integer, params};

/// Maximum `opk_leaves` rows inserted in a single SQL statement (`20 * 4 = 80 <= 100` bindings,
/// safely below Cloudflare Durable Object SQLite's 100-parameter limit).
pub(super) const OPK_LEAF_INSERT_CHUNK_ROWS: usize = 20;

const _: () = assert!(OPK_LEAF_INSERT_CHUNK_ROWS * 4 <= 80);

/// Outcome of [`IdentityStore::publish_v3`] including whether a prior cert was moved to
/// `superseded_certs` (so the DO knows to arm the 35-day retention alarm).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct PublishCommit {
    pub(super) status: PublishV3Status,
    pub(super) superseded_inserted: bool,
}

enum BatchValidationError {
    InvalidBatch,
    DuplicatePrekey,
}

struct ValidatedOpkBatch {
    batch_id: u64,
    generation: u64,
    merkle_root: [u8; MERKLE_HASH_LENGTH],
    batch_sig: OpSignature,
    leaf_hashes_blob: Vec<u8>,
    leaves: Vec<OpkLeafInputV3>,
}

fn check_safe_int(value: u64) -> StorageResult<()> {
    if value > MAX_SAFE_INTEGER {
        return Err(StorageErrorKind::InvalidArgument.into());
    }
    Ok(())
}

fn check_positive_safe_int(value: u64) -> StorageResult<()> {
    if value == 0 || value > MAX_SAFE_INTEGER {
        return Err(StorageErrorKind::InvalidArgument.into());
    }
    Ok(())
}

fn validate_manifest_cheap(
    manifest: &StoredCapabilityManifestV3,
    expected_cert_seq: u64,
) -> StorageResult<()> {
    if manifest.version != V3_PROTOCOL_VERSION {
        return Err(StorageErrorKind::InvalidArgument.into());
    }
    if manifest.audience.is_empty() {
        return Err(StorageErrorKind::InvalidArgument.into());
    }
    if manifest.cert_seq != expected_cert_seq {
        return Err(StorageErrorKind::InvalidArgument.into());
    }
    check_positive_safe_int(manifest.manifest_seq)?;
    check_positive_safe_int(manifest.generation)?;
    check_positive_safe_int(manifest.issued_at)?;
    check_positive_safe_int(manifest.expires_at)?;
    if manifest.expires_at <= manifest.issued_at {
        return Err(StorageErrorKind::InvalidArgument.into());
    }
    Ok(())
}

fn validate_and_build_opk_batch(
    batch: OpkBatchInputV3,
    existing_live_opk_ids: &HashSet<PrekeyId>,
    active_spk_id: &PrekeyId,
) -> std::result::Result<ValidatedOpkBatch, BatchValidationError> {
    if batch.leaves.is_empty() || batch.leaves.len() > MAX_OPK_BATCH_SIZE {
        return Err(BatchValidationError::InvalidBatch);
    }

    let mut seen_in_batch = HashSet::with_capacity(batch.leaves.len());
    let mut leaf_hashes = Vec::with_capacity(batch.leaves.len());
    let mut leaf_hashes_blob = Vec::with_capacity(batch.leaves.len() * MERKLE_HASH_LENGTH);

    for (idx, leaf) in batch.leaves.iter().enumerate() {
        if leaf.opk_ek.len() != ML_KEM_1024_EK_LENGTH {
            return Err(BatchValidationError::InvalidBatch);
        }
        let expected_id =
            compute_opk_id(&leaf.opk_ek).map_err(|_| BatchValidationError::InvalidBatch)?;
        if !bool::from(expected_id.as_slice().ct_eq(leaf.opk_id.as_slice())) {
            return Err(BatchValidationError::InvalidBatch);
        }
        if bool::from(leaf.opk_id.as_slice().ct_eq(active_spk_id.as_slice()))
            || existing_live_opk_ids.contains(&leaf.opk_id)
            || !seen_in_batch.insert(leaf.opk_id)
        {
            return Err(BatchValidationError::DuplicatePrekey);
        }
        let leaf_index = u32::try_from(idx).expect("idx < 64 fits in u32");
        let leaf_hash = opk_leaf_hash(leaf_index, &leaf.opk_id, &leaf.opk_ek)
            .map_err(|_| BatchValidationError::InvalidBatch)?;
        leaf_hashes.push(leaf_hash);
        leaf_hashes_blob.extend_from_slice(&leaf_hash);
    }

    let tree = OpkMerkleTree::from_leaf_hashes(leaf_hashes)
        .map_err(|_| BatchValidationError::InvalidBatch)?;
    if !bool::from(tree.root().as_slice().ct_eq(batch.merkle_root.as_slice())) {
        return Err(BatchValidationError::InvalidBatch);
    }

    Ok(ValidatedOpkBatch {
        batch_id: batch.batch_id,
        generation: batch.generation,
        merkle_root: batch.merkle_root,
        batch_sig: batch.batch_sig,
        leaf_hashes_blob,
        leaves: batch.leaves,
    })
}

/// Inserts an OPK batch row into `opk_batches` and its leaves into `opk_leaves` in chunks of
/// `<= OPK_LEAF_INSERT_CHUNK_ROWS` (`20` rows = `80` bindings per statement, strictly below
/// Cloudflare's 100-binding limit) inside the active transaction.
fn insert_opk_batch_sql<S: SqlExec>(sql: &S, batch: &ValidatedOpkBatch) -> WorkerResult<()> {
    let leaf_count = u32::try_from(batch.leaves.len())
        .map_err(|_| WorkerError::RustError("invalid OPK leaf count".into()))?;
    sql.exec(
        "INSERT INTO opk_batches (batch_id, generation, leaf_count, merkle_root, batch_sig, leaf_hashes) \
         VALUES (?, ?, ?, ?, ?, ?)",
        params![
            batch.batch_id,
            batch.generation,
            leaf_count,
            batch.merkle_root.as_slice(),
            batch.batch_sig.as_slice(),
            batch.leaf_hashes_blob.as_slice()
        ]?,
    )?;
    insert_opk_leaves_chunked_sql(sql, batch.batch_id, &batch.leaves)
}

fn insert_opk_leaves_chunked_sql<S: SqlExec>(
    sql: &S,
    batch_id: u64,
    leaves: &[OpkLeafInputV3],
) -> WorkerResult<()> {
    for (chunk_idx, chunk) in leaves.chunks(OPK_LEAF_INSERT_CHUNK_ROWS).enumerate() {
        let base_index = chunk_idx * OPK_LEAF_INSERT_CHUNK_ROWS;
        let mut query =
            String::from("INSERT INTO opk_leaves (batch_id, leaf_index, opk_id, opk_ek) VALUES ");
        let mut bindings = Vec::with_capacity(chunk.len() * 4);
        for (offset, leaf) in chunk.iter().enumerate() {
            if offset > 0 {
                query.push_str(", ");
            }
            query.push_str("(?, ?, ?, ?)");
            let leaf_index = u32::try_from(base_index + offset)
                .map_err(|_| WorkerError::RustError("leaf index overflow".into()))?;
            bindings.push(checked_integer(batch_id)?);
            bindings.push(checked_integer(u64::from(leaf_index))?);
            bindings.push(SqlStorageValue::Blob(leaf.opk_id.to_vec()));
            bindings.push(SqlStorageValue::Blob(leaf.opk_ek.to_vec()));
        }
        debug_assert!(bindings.len() <= OPK_LEAF_INSERT_CHUNK_ROWS * 4);
        sql.exec(&query, bindings)?;
    }
    Ok(())
}

pub(super) fn prune_expired_superseded_certs_sql<S: SqlExec>(
    sql: &S,
    now_ms: u64,
) -> WorkerResult<()> {
    if now_ms < SUPERSEDED_CERT_RETENTION_MS {
        return Ok(());
    }
    let cutoff = now_ms - SUPERSEDED_CERT_RETENTION_MS;
    sql.exec(
        "DELETE FROM superseded_certs WHERE superseded_at <= ?",
        params![cutoff]?,
    )
}

fn record_claim_budget_sql<S: SqlExec>(
    sql: &S,
    window_start: u64,
    claims: u64,
) -> WorkerResult<()> {
    sql.exec(
        "INSERT INTO claim_budget (only, window_start, claims) VALUES (0, ?, ?) \
         ON CONFLICT (only) DO UPDATE SET window_start = excluded.window_start, \
         claims = excluded.claims",
        params![window_start, claims]?,
    )
}

fn enforce_acked_initial_cap_sql<S: SqlExec>(sql: &S, now_ms: u64) -> WorkerResult<()> {
    let total: CountRow =
        sql.query_one("SELECT count(*) AS count FROM acked_initial_v3", vec![])?;
    let cap = MAX_ACKED_INITIAL_TOMBSTONES as u64;
    if total.count > cap {
        let excess = total.count - cap;
        let evicted: Vec<ExpiresAtRow> = sql.query(
            "DELETE FROM acked_initial_v3 \
             WHERE rowid IN ( \
               SELECT rowid FROM acked_initial_v3 \
               ORDER BY expires_at ASC, id ASC LIMIT ? \
             ) \
             RETURNING expires_at",
            params![excess]?,
        )?;
        if let Some(max_unexpired) = evicted
            .into_iter()
            .map(|row| row.expires_at)
            .filter(|&exp| exp > now_ms)
            .max()
        {
            sql.exec(
                "INSERT INTO recipient_stats (only, acked_initial_evicted_until) \
                 VALUES (0, ?) \
                 ON CONFLICT (only) DO UPDATE SET \
                  acked_initial_evicted_until = max( \
                    recipient_stats.acked_initial_evicted_until, \
                    excluded.acked_initial_evicted_until \
                  )",
                params![max_unexpired]?,
            )?;
        }
    }
    Ok(())
}

impl<S: SqlExec> IdentityStore<'_, S> {
    /// Whether an active `identity_cert` row exists (zero DDL allocation for unknown accounts).
    pub(super) fn has_identity_cert(&self) -> WorkerResult<bool> {
        if !self.has_tables()? {
            return Ok(false);
        }
        Self::has_identity_cert_sql(self.sql)
    }

    pub(super) fn has_identity_cert_sql(sql: &S) -> WorkerResult<bool> {
        Ok(sql
            .query_opt::<CertSeqRow>("SELECT cert_seq FROM identity_cert WHERE only = 0", vec![])?
            .is_some())
    }

    /// Prunes superseded certs past the 35-day retention window (called by the DO alarm).
    pub(super) fn prune_expired_superseded_certs(&self, now_ms: u64) -> WorkerResult<()> {
        prune_expired_superseded_certs_sql(self.sql, now_ms)
    }

    /// Atomically publishes or rotates an account's delegation cert, capability manifest, SPK
    /// (new generation or re-signed active generation + live OPK batches), and private
    /// `notify_key`.
    pub(super) fn publish_v3(
        &self,
        mut record: PublishV3Record,
        now_ms: u64,
    ) -> StorageResult<PublishCommit> {
        let notify_key = Zeroizing::new(record.notify_key);
        record.zeroize_notify_key();

        check_positive_safe_int(now_ms)?;
        check_positive_safe_int(record.timestamp)?;
        record
            .cert
            .validate_cheap(Some(&record.manifest.account_id), None)
            .map_err(|_| StorageErrorKind::InvalidArgument)?;
        validate_manifest_cheap(&record.manifest, record.cert.cert_seq())?;

        if let Err(err) = record.cert.check_freshness_live(now_ms, MAX_CLOCK_SKEW_MS) {
            return match err {
                pq_identity::Error::CertExpired | pq_identity::Error::CertNotYetValid => {
                    Ok(PublishCommit {
                        status: PublishV3Status::CertExpired,
                        superseded_inserted: false,
                    })
                }
                _ => Err(StorageErrorKind::InvalidArgument.into()),
            };
        }

        if let SpkPublishV3::Install {
            ref spk,
            ref initial_opk_batch,
        } = record.spk_update
        {
            spk.validate()?;
            if spk.generation != record.manifest.generation
                || !bool::from(
                    spk.spk_id
                        .as_slice()
                        .ct_eq(record.manifest.spk_id.as_slice()),
                )
            {
                return Err(StorageErrorKind::InvalidArgument.into());
            }
            if let Some(batch) = initial_opk_batch {
                check_positive_safe_int(batch.batch_id)?;
                check_positive_safe_int(batch.generation)?;
            }
        }

        let new_cert_seq = record.cert.cert_seq();
        let new_body_digest = record.cert.cert_body_digest();
        let new_root_pk = record.cert.root_pk();
        let new_op_pk = record.cert.op_public_key();
        let new_cert_blob = encode_cert_blob(&record.cert);

        // Reject invalid initial-publish shapes BEFORE creating SQLite tables so unknown accounts
        // stay completely unallocated on error.
        let tables_exist = self.has_tables().map_err(sql_err)?;
        if !tables_exist {
            let SpkPublishV3::Install {
                spk,
                initial_opk_batch,
            } = record.spk_update
            else {
                return Ok(PublishCommit {
                    status: PublishV3Status::InvalidSpkTransition,
                    superseded_inserted: false,
                });
            };
            let built_batch = if let Some(batch) = initial_opk_batch {
                if batch.generation != record.manifest.generation {
                    return Ok(PublishCommit {
                        status: PublishV3Status::InvalidSpkTransition,
                        superseded_inserted: false,
                    });
                }
                match validate_and_build_opk_batch(batch, &HashSet::new(), &spk.spk_id) {
                    Ok(built) => Some(built),
                    Err(_) => {
                        return Ok(PublishCommit {
                            status: PublishV3Status::InvalidOpkBatch,
                            superseded_inserted: false,
                        });
                    }
                }
            } else {
                None
            };

            self.ensure_v6_tables().map_err(sql_err)?;
            let revoked_before_seq = if record.compromise_revoke {
                new_cert_seq
            } else {
                0
            };
            let max_batch_id = built_batch.as_ref().map_or(0, |b| b.batch_id);
            let manifest = &record.manifest;
            self.sql
                .transaction_sync(|sql| {
                    sql.exec(
                        "INSERT INTO identity_cert \
                         (only, root_pk, cert_seq, op_pk, issued_at, expires_at, cert_body_digest, \
                          cert_blob, revoked_before_seq, notify_key, notify_key_gen, max_batch_id) \
                         VALUES (0, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?)",
                        params![
                            new_root_pk.as_bytes().as_slice(),
                            new_cert_seq,
                            new_op_pk.as_bytes().as_slice(),
                            record.cert.issued_at(),
                            record.cert.expires_at(),
                            new_body_digest.as_slice(),
                            new_cert_blob.as_slice(),
                            revoked_before_seq,
                            notify_key.as_slice(),
                            max_batch_id
                        ]?,
                    )?;
                    sql.exec(
                        "INSERT INTO manifest \
                         (only, version, audience, account_id, cert_seq, manifest_seq, generation, \
                          issued_at, expires_at, spk_id, prev_spk_id, spk_ek, spk_sig, \
                          manifest_sig, manifest_blob) \
                         VALUES (0, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, ?, ?, ?, ?)",
                        params![
                            manifest.version,
                            manifest.audience.as_str(),
                            manifest.account_id.as_bytes().as_slice(),
                            manifest.cert_seq,
                            manifest.manifest_seq,
                            manifest.generation,
                            manifest.issued_at,
                            manifest.expires_at,
                            manifest.spk_id.as_slice(),
                            spk.spk_ek.as_ref(),
                            spk.spk_sig.as_slice(),
                            manifest.signature.as_slice(),
                            manifest.manifest_blob.as_ref()
                        ]?,
                    )?;
                    if let Some(ref built) = built_batch {
                        insert_opk_batch_sql(sql, built)?;
                    }
                    Ok(())
                })
                .map_err(sql_err)?;
            return Ok(PublishCommit {
                status: PublishV3Status::Stored { notify_key_gen: 1 },
                superseded_inserted: false,
            });
        }

        self.sql
            .transaction_sync_result(|sql| -> WorkerResult<StorageResult<PublishCommit>> {
                let existing_cert = sql.query_opt::<IdentityCertRow>(
                    "SELECT root_pk, cert_seq, op_pk, issued_at, expires_at, cert_body_digest, \
                     cert_blob, revoked_before_seq, notify_key, notify_key_gen, max_batch_id \
                     FROM identity_cert WHERE only = 0",
                    vec![],
                )?;
                let existing_manifest = sql.query_opt::<ManifestRow>(
                    "SELECT version, audience, account_id, cert_seq, manifest_seq, generation, \
                     issued_at, expires_at, spk_id, prev_spk_id, spk_ek, spk_sig, manifest_sig, \
                     manifest_blob FROM manifest WHERE only = 0",
                    vec![],
                )?;

                let (Some(existing_cert), Some(existing_manifest)) =
                    (existing_cert, existing_manifest)
                else {
                    // Tables exist (e.g. initialized empty) but no identity_cert yet.
                    let SpkPublishV3::Install {
                        spk,
                        initial_opk_batch,
                    } = record.spk_update
                    else {
                        return Ok(Ok(PublishCommit {
                            status: PublishV3Status::InvalidSpkTransition,
                            superseded_inserted: false,
                        }));
                    };
                    let built_batch = if let Some(batch) = initial_opk_batch {
                        if batch.generation != record.manifest.generation {
                            return Ok(Ok(PublishCommit {
                                status: PublishV3Status::InvalidSpkTransition,
                                superseded_inserted: false,
                            }));
                        }
                        match validate_and_build_opk_batch(batch, &HashSet::new(), &spk.spk_id) {
                            Ok(built) => Some(built),
                            Err(_) => {
                                return Ok(Ok(PublishCommit {
                                    status: PublishV3Status::InvalidOpkBatch,
                                    superseded_inserted: false,
                                }));
                            }
                        }
                    } else {
                        None
                    };
                    let revoked_before_seq = if record.compromise_revoke {
                        new_cert_seq
                    } else {
                        0
                    };
                    let max_batch_id = built_batch.as_ref().map_or(0, |b| b.batch_id);
                    let manifest = &record.manifest;
                    sql.exec(
                        "INSERT INTO identity_cert \
                         (only, root_pk, cert_seq, op_pk, issued_at, expires_at, cert_body_digest, \
                          cert_blob, revoked_before_seq, notify_key, notify_key_gen, max_batch_id) \
                         VALUES (0, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?)",
                        params![
                            new_root_pk.as_bytes().as_slice(),
                            new_cert_seq,
                            new_op_pk.as_bytes().as_slice(),
                            record.cert.issued_at(),
                            record.cert.expires_at(),
                            new_body_digest.as_slice(),
                            new_cert_blob.as_slice(),
                            revoked_before_seq,
                            notify_key.as_slice(),
                            max_batch_id
                        ]?,
                    )?;
                    sql.exec(
                        "INSERT INTO manifest \
                         (only, version, audience, account_id, cert_seq, manifest_seq, generation, \
                          issued_at, expires_at, spk_id, prev_spk_id, spk_ek, spk_sig, \
                          manifest_sig, manifest_blob) \
                         VALUES (0, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, ?, ?, ?, ?)",
                        params![
                            manifest.version,
                            manifest.audience.as_str(),
                            manifest.account_id.as_bytes().as_slice(),
                            manifest.cert_seq,
                            manifest.manifest_seq,
                            manifest.generation,
                            manifest.issued_at,
                            manifest.expires_at,
                            manifest.spk_id.as_slice(),
                            spk.spk_ek.as_ref(),
                            spk.spk_sig.as_slice(),
                            manifest.signature.as_slice(),
                            manifest.manifest_blob.as_ref()
                        ]?,
                    )?;
                    if let Some(ref built) = built_batch {
                        insert_opk_batch_sql(sql, built)?;
                    }
                    return Ok(Ok(PublishCommit {
                        status: PublishV3Status::Stored { notify_key_gen: 1 },
                        superseded_inserted: false,
                    }));
                };

                // 1. Root key pinning & full-field `(cert_seq, cert_body_digest)` anti-equivocation.
                if existing_cert.root_pk.as_ref() != new_root_pk.as_bytes().as_slice() {
                    return Ok(Ok(PublishCommit {
                        status: PublishV3Status::CertEquivocation,
                        superseded_inserted: false,
                    }));
                }
                if new_cert_seq < existing_cert.cert_seq {
                    return Ok(Ok(PublishCommit {
                        status: PublishV3Status::CertRollback,
                        superseded_inserted: false,
                    }));
                }
                let cert_rotated = new_cert_seq > existing_cert.cert_seq;
                if !cert_rotated {
                    if !bool::from(
                        new_body_digest
                            .as_slice()
                            .ct_eq(existing_cert.cert_body_digest.as_ref()),
                    ) {
                        return Ok(Ok(PublishCommit {
                            status: PublishV3Status::CertEquivocation,
                            superseded_inserted: false,
                        }));
                    }
                    if record.compromise_revoke {
                        return Ok(Ok(PublishCommit {
                            status: PublishV3Status::InvalidRevocation,
                            superseded_inserted: false,
                        }));
                    }
                }

                // 2. Strictly monotonic manifest_seq (decoupled from cert_seq and generation).
                if record.manifest.manifest_seq <= existing_manifest.manifest_seq {
                    return Ok(Ok(PublishCommit {
                        status: PublishV3Status::StaleManifestSeq,
                        superseded_inserted: false,
                    }));
                }

                let Some(next_notify_key_gen) = existing_cert
                    .notify_key_gen
                    .checked_add(1)
                    .filter(|&g| g <= MAX_SAFE_INTEGER)
                else {
                    return Ok(Err(StorageErrorKind::LimitExceeded.into()));
                };

                // 3. Validate SPK + OPK batch transition completely BEFORE mutating any state.
                enum PreparedTransition {
                    Keep {
                        spk_sig: OpSignature,
                        live_resignatures: Vec<(u64, OpSignature)>,
                    },
                    Install {
                        spk: Box<storage::StoredSpkV3>,
                        batch: Option<ValidatedOpkBatch>,
                    },
                }

                let prepared = match record.spk_update {
                    SpkPublishV3::KeepAndResign {
                        spk_sig,
                        batch_resignatures,
                    } => {
                        if record.manifest.generation != existing_manifest.generation
                            || !bool::from(
                                record
                                    .manifest
                                    .spk_id
                                    .as_slice()
                                    .ct_eq(existing_manifest.spk_id.as_ref()),
                            )
                        {
                            return Ok(Ok(PublishCommit {
                                status: PublishV3Status::InvalidSpkTransition,
                                superseded_inserted: false,
                            }));
                        }

                        let live_rows: Vec<OpkBatchRootRow> = sql.query(
                            "SELECT batch_id, merkle_root FROM opk_batches",
                            vec![],
                        )?;
                        let live_map: HashMap<u64, Vec<u8>> = live_rows
                            .into_iter()
                            .map(|r| (r.batch_id, r.merkle_root.into_vec()))
                            .collect();

                        let mut seen_resign_ids = HashSet::with_capacity(batch_resignatures.len());
                        let mut live_resignatures = Vec::with_capacity(live_map.len());
                        for resign in batch_resignatures {
                            if resign.batch_id == 0
                                || resign.batch_id > existing_cert.max_batch_id
                                || !seen_resign_ids.insert(resign.batch_id)
                            {
                                return Ok(Ok(PublishCommit {
                                    status: PublishV3Status::BatchResignMismatch,
                                    superseded_inserted: false,
                                }));
                            }
                            if let Some(live_root) = live_map.get(&resign.batch_id) {
                                if !bool::from(
                                    live_root.as_slice().ct_eq(resign.merkle_root.as_slice()),
                                ) {
                                    return Ok(Ok(PublishCommit {
                                        status: PublishV3Status::BatchResignMismatch,
                                        superseded_inserted: false,
                                    }));
                                }
                                live_resignatures.push((resign.batch_id, resign.batch_sig));
                            }
                            // Batch `1..=max_batch_id` exhausted concurrently: ignore cleanly.
                        }

                        if cert_rotated {
                            for live_id in live_map.keys() {
                                if !seen_resign_ids.contains(live_id) {
                                    return Ok(Ok(PublishCommit {
                                        status: PublishV3Status::MissingBatchResign,
                                        superseded_inserted: false,
                                    }));
                                }
                            }
                        }

                        PreparedTransition::Keep {
                            spk_sig,
                            live_resignatures,
                        }
                    }
                    SpkPublishV3::Install {
                        spk,
                        initial_opk_batch,
                    } => {
                        if spk.generation <= existing_manifest.generation {
                            return Ok(Ok(PublishCommit {
                                status: PublishV3Status::InvalidSpkTransition,
                                superseded_inserted: false,
                            }));
                        }
                        let built_batch = if let Some(batch) = initial_opk_batch {
                            if batch.generation != record.manifest.generation {
                                return Ok(Ok(PublishCommit {
                                    status: PublishV3Status::InvalidSpkTransition,
                                    superseded_inserted: false,
                                }));
                            }
                            if batch.batch_id <= existing_cert.max_batch_id {
                                return Ok(Ok(PublishCommit {
                                    status: PublishV3Status::StaleBatchId,
                                    superseded_inserted: false,
                                }));
                            }
                            match validate_and_build_opk_batch(batch, &HashSet::new(), &spk.spk_id)
                            {
                                Ok(built) => Some(built),
                                Err(_) => {
                                    return Ok(Ok(PublishCommit {
                                        status: PublishV3Status::InvalidOpkBatch,
                                        superseded_inserted: false,
                                    }));
                                }
                            }
                        } else {
                            None
                        };
                        PreparedTransition::Install {
                            spk: Box::new(spk),
                            batch: built_batch,
                        }
                    }
                };

                // 4. Commit atomically now that every check succeeded.
                let mut next_revoked_before_seq = existing_cert.revoked_before_seq;
                let mut superseded_inserted = false;
                if cert_rotated {
                    if record.compromise_revoke {
                        next_revoked_before_seq = next_revoked_before_seq.max(new_cert_seq);
                        sql.exec("DELETE FROM superseded_certs", vec![])?;
                    } else {
                        sql.exec(
                            "INSERT INTO superseded_certs (cert_seq, cert_blob, superseded_at, expires_at) \
                             VALUES (?, ?, ?, ?) \
                             ON CONFLICT (cert_seq) DO UPDATE SET \
                              cert_blob = excluded.cert_blob, \
                              superseded_at = excluded.superseded_at, \
                              expires_at = excluded.expires_at",
                            params![
                                existing_cert.cert_seq,
                                existing_cert.cert_blob.as_ref(),
                                now_ms,
                                existing_cert.expires_at
                            ]?,
                        )?;
                        superseded_inserted = true;
                        prune_expired_superseded_certs_sql(sql, now_ms)?;
                    }
                } else {
                    prune_expired_superseded_certs_sql(sql, now_ms)?;
                }

                let next_max_batch_id = match &prepared {
                    PreparedTransition::Keep { .. } => existing_cert.max_batch_id,
                    PreparedTransition::Install { batch, .. } => batch
                        .as_ref()
                        .map_or(existing_cert.max_batch_id, |b| b.batch_id),
                };

                sql.exec(
                    "UPDATE identity_cert SET \
                     cert_seq = ?, op_pk = ?, issued_at = ?, expires_at = ?, \
                     cert_body_digest = ?, cert_blob = ?, revoked_before_seq = ?, \
                     notify_key = ?, notify_key_gen = ?, max_batch_id = ? \
                     WHERE only = 0",
                    params![
                        new_cert_seq,
                        new_op_pk.as_bytes().as_slice(),
                        record.cert.issued_at(),
                        record.cert.expires_at(),
                        new_body_digest.as_slice(),
                        new_cert_blob.as_slice(),
                        next_revoked_before_seq,
                        notify_key.as_slice(),
                        next_notify_key_gen,
                        next_max_batch_id
                    ]?,
                )?;

                let manifest = &record.manifest;
                match prepared {
                    PreparedTransition::Keep {
                        spk_sig,
                        live_resignatures,
                    } => {
                        sql.exec(
                            "UPDATE manifest SET \
                             version = ?, audience = ?, account_id = ?, cert_seq = ?, \
                             manifest_seq = ?, issued_at = ?, expires_at = ?, \
                             spk_sig = ?, manifest_sig = ?, manifest_blob = ? \
                             WHERE only = 0",
                            params![
                                manifest.version,
                                manifest.audience.as_str(),
                                manifest.account_id.as_bytes().as_slice(),
                                manifest.cert_seq,
                                manifest.manifest_seq,
                                manifest.issued_at,
                                manifest.expires_at,
                                spk_sig.as_slice(),
                                manifest.signature.as_slice(),
                                manifest.manifest_blob.as_ref()
                            ]?,
                        )?;
                        for (batch_id, new_sig) in live_resignatures {
                            sql.exec(
                                "UPDATE opk_batches SET batch_sig = ? WHERE batch_id = ?",
                                params![new_sig.as_slice(), batch_id]?,
                            )?;
                        }
                    }
                    PreparedTransition::Install { spk, batch } => {
                        let prev_spk_id: Option<Vec<u8>> =
                            if existing_manifest.spk_id.as_ref() != spk.spk_id.as_slice() {
                                Some(existing_manifest.spk_id.into_vec())
                            } else {
                                existing_manifest.prev_spk_id.map(|b| b.into_vec())
                            };
                        sql.exec(
                            "UPDATE manifest SET \
                             version = ?, audience = ?, account_id = ?, cert_seq = ?, \
                             manifest_seq = ?, generation = ?, issued_at = ?, expires_at = ?, \
                             spk_id = ?, prev_spk_id = ?, spk_ek = ?, spk_sig = ?, \
                             manifest_sig = ?, manifest_blob = ? \
                             WHERE only = 0",
                            params![
                                manifest.version,
                                manifest.audience.as_str(),
                                manifest.account_id.as_bytes().as_slice(),
                                manifest.cert_seq,
                                manifest.manifest_seq,
                                manifest.generation,
                                manifest.issued_at,
                                manifest.expires_at,
                                spk.spk_id.as_slice(),
                                prev_spk_id.as_deref(),
                                spk.spk_ek.as_ref(),
                                spk.spk_sig.as_slice(),
                                manifest.signature.as_slice(),
                                manifest.manifest_blob.as_ref()
                            ]?,
                        )?;
                        sql.exec("DELETE FROM opk_leaves", vec![])?;
                        sql.exec("DELETE FROM opk_batches", vec![])?;
                        if let Some(ref built) = batch {
                            insert_opk_batch_sql(sql, built)?;
                        }
                        // Purge ONLY unlisted (`listed = 0`) inbox initials whose target SPK is
                        // no longer retained, preserving already-listed rows for explicit ACK or
                        // ordinary 30-day TTL expiry.
                        if let Some(ref prev) = prev_spk_id {
                            sql.exec(
                                "DELETE FROM inbox_v3 \
                                 WHERE listed = 0 AND spk_id != ? AND spk_id != ?",
                                params![spk.spk_id.as_slice(), prev.as_slice()]?,
                            )?;
                        } else {
                            sql.exec(
                                "DELETE FROM inbox_v3 WHERE listed = 0 AND spk_id != ?",
                                params![spk.spk_id.as_slice()]?,
                            )?;
                        }
                    }
                }

                Ok(Ok(PublishCommit {
                    status: PublishV3Status::Stored {
                        notify_key_gen: next_notify_key_gen,
                    },
                    superseded_inserted,
                }))
            })
            .map_err(sql_err)?
    }

    pub(super) fn refill_prekeys_v3(
        &self,
        record: RefillPrekeysV3Record,
        now_ms: u64,
    ) -> StorageResult<RefillV3Status> {
        check_positive_safe_int(now_ms)?;
        check_positive_safe_int(record.timestamp)?;
        check_positive_safe_int(record.batch.batch_id)?;
        check_positive_safe_int(record.batch.generation)?;

        if !self.has_tables().map_err(sql_err)? {
            return Ok(RefillV3Status::NotFound);
        }

        self.sql
            .transaction_sync(|sql| {
                let Some(cert) = sql.query_opt::<CertHeaderRow>(
                    "SELECT cert_seq, revoked_before_seq, cert_blob, max_batch_id \
                     FROM identity_cert WHERE only = 0",
                    vec![],
                )?
                else {
                    return Ok(RefillV3Status::NotFound);
                };
                let Some(manifest) = sql.query_opt::<ManifestGenSpkRow>(
                    "SELECT generation, spk_id FROM manifest WHERE only = 0",
                    vec![],
                )?
                else {
                    return Ok(RefillV3Status::NotFound);
                };

                if record.batch.generation != manifest.generation {
                    return Ok(RefillV3Status::StaleGeneration);
                }
                if record.batch.batch_id <= cert.max_batch_id {
                    return Ok(RefillV3Status::StaleBatchId);
                }
                if record.batch.leaves.is_empty() || record.batch.leaves.len() > MAX_OPK_BATCH_SIZE
                {
                    return Ok(RefillV3Status::InvalidBatch);
                }

                let existing_id_rows: Vec<OpkIdRow> =
                    sql.query("SELECT opk_id FROM opk_leaves", vec![])?;
                let current_live = existing_id_rows.len();
                if current_live.saturating_add(record.batch.leaves.len()) > record.max_live_opks {
                    return Ok(RefillV3Status::LimitExceeded);
                }

                let mut existing_ids = HashSet::with_capacity(current_live);
                for row in existing_id_rows {
                    existing_ids.insert(fixed_blob(row.opk_id, "opk_id")?);
                }
                let active_spk_id: PrekeyId = fixed_blob(manifest.spk_id, "spk_id")?;

                let built =
                    match validate_and_build_opk_batch(record.batch, &existing_ids, &active_spk_id)
                    {
                        Ok(built) => built,
                        Err(BatchValidationError::InvalidBatch) => {
                            return Ok(RefillV3Status::InvalidBatch);
                        }
                        Err(BatchValidationError::DuplicatePrekey) => {
                            return Ok(RefillV3Status::DuplicatePrekey);
                        }
                    };

                sql.exec(
                    "UPDATE identity_cert SET max_batch_id = ? WHERE only = 0",
                    params![built.batch_id]?,
                )?;
                insert_opk_batch_sql(sql, &built)?;

                let live_batches: CountRow =
                    sql.query_one("SELECT count(*) AS count FROM opk_batches", vec![])?;
                let remaining_opks = current_live + built.leaves.len();
                Ok(RefillV3Status::Stored {
                    remaining_opks,
                    live_batches: live_batches.count as usize,
                })
            })
            .map_err(sql_err)
    }

    pub(super) fn get_identity_cert(&self) -> StorageResult<Option<IdentityCertRecord>> {
        if !self.has_tables().map_err(sql_err)? {
            return Ok(None);
        }
        let Some(row) = self
            .sql
            .query_opt::<IdentityCertRow>(
                "SELECT root_pk, cert_seq, op_pk, issued_at, expires_at, cert_body_digest, \
                 cert_blob, revoked_before_seq, notify_key, notify_key_gen, max_batch_id \
                 FROM identity_cert WHERE only = 0",
                vec![],
            )
            .map_err(sql_err)?
        else {
            return Ok(None);
        };
        IdentityCertRecord::try_from(row)
            .map(Some)
            .map_err(|e| StorageError::new(StorageErrorKind::Corrupt, e.to_string()))
    }

    pub(super) fn get_manifest_v3(
        &self,
        known_cert_seq: Option<u64>,
        requested_cert_seq: Option<u64>,
        now_ms: u64,
    ) -> StorageResult<Option<ManifestV3View>> {
        check_positive_safe_int(now_ms)?;
        if let Some(seq) = known_cert_seq {
            check_safe_int(seq)?;
        }
        if let Some(seq) = requested_cert_seq {
            check_safe_int(seq)?;
        }
        if !self.has_tables().map_err(sql_err)? {
            return Ok(None);
        }

        let Some(cert_row) = self
            .sql
            .query_opt::<CertHeaderRow>(
                "SELECT cert_seq, revoked_before_seq, cert_blob, max_batch_id \
                 FROM identity_cert WHERE only = 0",
                vec![],
            )
            .map_err(sql_err)?
        else {
            return Ok(None);
        };
        let Some(manifest_row) = self
            .sql
            .query_opt::<ManifestRow>(
                "SELECT version, audience, account_id, cert_seq, manifest_seq, generation, \
                 issued_at, expires_at, spk_id, prev_spk_id, spk_ek, spk_sig, manifest_sig, \
                 manifest_blob FROM manifest WHERE only = 0",
                vec![],
            )
            .map_err(sql_err)?
        else {
            return Ok(None);
        };

        let (manifest, _) = manifest_row
            .into_manifest_and_spk()
            .map_err(|e| StorageError::new(StorageErrorKind::Corrupt, e.to_string()))?;

        let cert = if known_cert_seq == Some(cert_row.cert_seq) {
            None
        } else {
            Some(
                decode_cert_blob(&cert_row.cert_blob)
                    .map_err(|e| StorageError::new(StorageErrorKind::Corrupt, e.to_string()))?,
            )
        };

        let requested_cert = match requested_cert_seq {
            None => None,
            Some(req_seq) if req_seq == cert_row.cert_seq => {
                let active_cert = match &cert {
                    Some(c) => c.clone(),
                    None => decode_cert_blob(&cert_row.cert_blob)
                        .map_err(|e| StorageError::new(StorageErrorKind::Corrupt, e.to_string()))?,
                };
                Some(RequestedCertV3 {
                    cert: active_cert,
                    superseded_at: None,
                })
            }
            Some(req_seq) if req_seq < cert_row.revoked_before_seq => None,
            Some(req_seq) => {
                let sup_row = self
                    .sql
                    .query_opt::<SupersededCertRow>(
                        "SELECT cert_blob, superseded_at FROM superseded_certs WHERE cert_seq = ?",
                        params![req_seq].map_err(sql_err)?,
                    )
                    .map_err(sql_err)?;
                match sup_row {
                    Some(sup)
                        if now_ms
                            < sup
                                .superseded_at
                                .saturating_add(SUPERSEDED_CERT_RETENTION_MS) =>
                    {
                        let sup_cert = decode_cert_blob(&sup.cert_blob).map_err(|e| {
                            StorageError::new(StorageErrorKind::Corrupt, e.to_string())
                        })?;
                        Some(RequestedCertV3 {
                            cert: sup_cert,
                            superseded_at: Some(sup.superseded_at),
                        })
                    }
                    _ => None,
                }
            }
        };

        Ok(Some(ManifestV3View {
            manifest,
            cert_seq: cert_row.cert_seq,
            revoked_before_seq: cert_row.revoked_before_seq,
            cert,
            requested_cert,
        }))
    }

    pub(super) fn claim_bundle_v3(
        &self,
        account_id: AccountId,
        known_cert_seq: Option<u64>,
        now_ms: u64,
    ) -> StorageResult<Option<ClaimedBundleV3>> {
        check_positive_safe_int(now_ms)?;
        if let Some(seq) = known_cert_seq {
            check_safe_int(seq)?;
        }
        if !self.has_tables().map_err(sql_err)? {
            return Ok(None);
        }

        self.sql
            .transaction_sync(|sql| {
                let Some(cert_row) = sql.query_opt::<CertHeaderRow>(
                    "SELECT cert_seq, revoked_before_seq, cert_blob, max_batch_id \
                     FROM identity_cert WHERE only = 0",
                    vec![],
                )?
                else {
                    return Ok(None);
                };
                let Some(manifest_row) = sql.query_opt::<ManifestRow>(
                    "SELECT version, audience, account_id, cert_seq, manifest_seq, generation, \
                     issued_at, expires_at, spk_id, prev_spk_id, spk_ek, spk_sig, manifest_sig, \
                     manifest_blob FROM manifest WHERE only = 0",
                    vec![],
                )?
                else {
                    return Ok(None);
                };

                let (manifest, spk) = manifest_row.into_manifest_and_spk()?;
                let cert = if known_cert_seq == Some(cert_row.cert_seq) {
                    None
                } else {
                    Some(decode_cert_blob(&cert_row.cert_blob)?)
                };

                let current_budget = sql
                    .query_opt::<ClaimBudgetRow>(
                        "SELECT window_start, claims FROM claim_budget WHERE only = 0",
                        vec![],
                    )?
                    .map(|row| (row.window_start, row.claims));
                let (budget_allows, next_window_start, next_claims) =
                    opk_budget_step(current_budget, now_ms);

                let opk = if budget_allows {
                    if let Some(leaf) = sql.query_opt::<OpkLeafRow>(
                        "SELECT batch_id, leaf_index, opk_id, opk_ek \
                         FROM opk_leaves ORDER BY batch_id ASC, leaf_index ASC LIMIT 1",
                        vec![],
                    )? {
                        sql.exec(
                            "DELETE FROM opk_leaves WHERE batch_id = ? AND leaf_index = ?",
                            params![leaf.batch_id, leaf.leaf_index]?,
                        )?;
                        let batch_row: OpkBatchRow = sql.query_one(
                            "SELECT leaf_count, merkle_root, batch_sig, leaf_hashes \
                             FROM opk_batches WHERE batch_id = ?",
                            params![leaf.batch_id]?,
                        )?;
                        let remaining: CountRow = sql.query_one(
                            "SELECT count(*) AS count FROM opk_leaves WHERE batch_id = ?",
                            params![leaf.batch_id]?,
                        )?;
                        if remaining.count == 0 {
                            // Delete exhausted batch row while keeping `identity_cert.max_batch_id`.
                            sql.exec(
                                "DELETE FROM opk_batches WHERE batch_id = ?",
                                params![leaf.batch_id]?,
                            )?;
                        }

                        let leaf_hashes = batch_row.decode_leaf_hashes()?;
                        let tree = OpkMerkleTree::from_leaf_hashes(leaf_hashes).map_err(|e| {
                            WorkerError::RustError(format!("corrupt opk_batches tree: {e}"))
                        })?;
                        let merkle_proof = tree.proof(leaf.leaf_index).map_err(|e| {
                            WorkerError::RustError(format!("corrupt opk leaf_index: {e}"))
                        })?;
                        let merkle_root = fixed_blob(batch_row.merkle_root, "merkle_root")?;
                        let batch_sig =
                            OpSignature::from_slice(&batch_row.batch_sig).map_err(|_| {
                                WorkerError::RustError("corrupt stored batch_sig length".into())
                            })?;
                        let opk_id = fixed_blob(leaf.opk_id, "opk_id")?;

                        record_claim_budget_sql(sql, next_window_start, next_claims)?;

                        Some(ClaimedOpkV3 {
                            batch_id: leaf.batch_id,
                            opk_id,
                            opk_ek: storage::Bytes::from(leaf.opk_ek.into_vec()),
                            merkle_proof,
                            merkle_root,
                            batch_sig,
                        })
                    } else {
                        None
                    }
                } else {
                    None
                };

                Ok(Some(ClaimedBundleV3 {
                    account_id,
                    cert,
                    cert_seq: cert_row.cert_seq,
                    revoked_before_seq: cert_row.revoked_before_seq,
                    manifest,
                    spk,
                    opk,
                }))
            })
            .map_err(sql_err)
    }

    /// Inserts an initial message into `inbox_v3`, returning `(disposition, inserted)` where
    /// `inserted` is `true` only for a brand-new row (not an idempotent retry).
    pub(super) fn store_initial_v3(
        &self,
        mut message: StoredInitialMessageV3,
        limit: u64,
        now_ms: u64,
    ) -> StorageResult<(InitialDispositionV3, bool)> {
        check_positive_safe_int(now_ms)?;
        let resolved_byte_len = message.validate_and_resolve_byte_len()?;
        message.byte_len = resolved_byte_len;
        let payload_hash = initial_v3_payload_hash(&message);

        if !self.has_tables().map_err(sql_err)? {
            return Err(StorageErrorKind::NotFound.into());
        }

        let cutoff = now_ms.saturating_sub(self.retention_ms);
        let bindings = params![
            now_ms,
            message.version,
            message.sender_account_id.as_bytes().as_slice(),
            message.handshake_id.as_slice(),
            message.manifest_digest.as_slice(),
            message.spk_id.as_slice(),
            message.ct_spk.as_ref(),
            message.opk_id.as_ref().map(|id| id.as_slice()),
            message.ct_opk.as_deref(),
            message.ek_a1.as_ref(),
            message.first_header.as_ref(),
            message.first_content.as_ref(),
            message.byte_len,
            payload_hash.as_slice()
        ]
        .map_err(sql_err)?;

        self.sql
            .transaction_sync_result(
                |sql| -> WorkerResult<StorageResult<(InitialDispositionV3, bool)>> {
                let Some(retained) = sql.query_opt::<RetainedSpkRow>(
                    "SELECT spk_id, prev_spk_id FROM manifest WHERE only = 0",
                    vec![],
                )?
                else {
                    return Ok(Err(StorageErrorKind::NotFound.into()));
                };

                // Prune expired rows & expired ACK tombstones BEFORE idempotency lookup.
                sql.exec(
                    "DELETE FROM inbox_v3 WHERE enqueued_at <= ?",
                    params![cutoff]?,
                )?;
                sql.exec(
                    "DELETE FROM acked_initial_v3 WHERE expires_at <= ?",
                    params![now_ms]?,
                )?;

                // Check `(sender_account_id, handshake_id)` idempotency against live inbox rows
                // AND delivered ACK tombstones strictly BEFORE SPK retention & capacity checks.
                if let Some(existing) = sql.query_opt::<InboxIdempotencyRow>(
                    "SELECT id, enqueued_at, payload_hash FROM inbox_v3 \
                     WHERE sender_account_id = ? AND handshake_id = ? AND enqueued_at > ?",
                    params![
                        message.sender_account_id.as_bytes().as_slice(),
                        message.handshake_id.as_slice(),
                        cutoff
                    ]?,
                )? {
                    if bool::from(
                        existing
                            .payload_hash
                            .as_ref()
                            .ct_eq(payload_hash.as_slice()),
                    ) {
                        return Ok(Ok((
                            InitialDispositionV3::Added {
                                id: existing.id,
                                enqueued_at: existing.enqueued_at,
                            },
                            false,
                        )));
                    }
                    return Ok(Err(StorageErrorKind::InvalidArgument.into()));
                }

                if let Some(acked) = sql.query_opt::<InboxIdempotencyRow>(
                    "SELECT id, enqueued_at, payload_hash FROM acked_initial_v3 \
                     WHERE sender_account_id = ? AND handshake_id = ? AND expires_at > ?",
                    params![
                        message.sender_account_id.as_bytes().as_slice(),
                        message.handshake_id.as_slice(),
                        now_ms
                    ]?,
                )? {
                    if bool::from(acked.payload_hash.as_ref().ct_eq(payload_hash.as_slice())) {
                        return Ok(Ok((
                            InitialDispositionV3::Added {
                                id: acked.id,
                                enqueued_at: acked.enqueued_at,
                            },
                            false,
                        )));
                    }
                    return Ok(Err(StorageErrorKind::InvalidArgument.into()));
                }

                let spk_retained = retained.spk_id.as_ref() == message.spk_id.as_slice()
                    || retained
                        .prev_spk_id
                        .as_ref()
                        .is_some_and(|prev| prev.as_ref() == message.spk_id.as_slice());
                if !spk_retained {
                    let evicted_until = sql
                        .query_opt::<EvictedUntilRow>(
                            "SELECT acked_initial_evicted_until FROM recipient_stats WHERE only = 0",
                            vec![],
                        )?
                        .map_or(0, |row| row.acked_initial_evicted_until);
                    if evicted_until > now_ms {
                        return Ok(Ok((InitialDispositionV3::InboxFull, false)));
                    }
                    return Ok(Err(StorageErrorKind::StaleVersion.into()));
                }

                let count: CountRow =
                    sql.query_one("SELECT count(*) AS count FROM inbox_v3", vec![])?;
                if count.count >= limit {
                    return Ok(Ok((InitialDispositionV3::InboxFull, false)));
                }

                let inserted: InboxIdRow = sql.query_one(
                    "INSERT INTO inbox_v3 \
                     (enqueued_at, version, sender_account_id, handshake_id, manifest_digest, \
                      spk_id, ct_spk, opk_id, ct_opk, ek_a1, first_header, first_content, \
                      byte_len, payload_hash, listed) \
                     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0) \
                     RETURNING id",
                    bindings,
                )?;
                if inserted.id > MAX_SAFE_INTEGER {
                    return Ok(Err(StorageErrorKind::LimitExceeded.into()));
                }
                Ok(Ok((
                    InitialDispositionV3::Added {
                        id: inserted.id,
                        enqueued_at: now_ms,
                    },
                    true,
                )))
            })
            .map_err(sql_err)?
    }

    /// Selects pending unexpired initial messages strictly within `min(max_bytes, 1 MiB)` encoded
    /// response bytes BEFORE materializing blobs or setting `listed = 1`.
    pub(super) fn list_initial_messages_v3(
        &self,
        recipient: AccountId,
        after_id: u64,
        max_bytes: u64,
        now_ms: u64,
    ) -> StorageResult<InitialMessagePageV3> {
        check_safe_int(after_id)?;
        check_positive_safe_int(now_ms)?;
        if !self.has_tables().map_err(sql_err)? {
            return Ok(InitialMessagePageV3::default());
        }

        let cutoff = now_ms.saturating_sub(self.retention_ms);
        let budget = max_bytes.min(MAX_LIST_INITIAL_BYTES as u64);

        let (rows, has_more) = self
            .sql
            .transaction_sync(|sql| {
                // Step 1: lightweight metadata query (zero blob materialization) to determine the
                // exact prefix fitting strictly within `budget`.
                let metas: Vec<InboxMetaRow> = sql.query(
                    "SELECT id, byte_len FROM inbox_v3 \
                     WHERE id > ? AND enqueued_at > ? \
                     ORDER BY id",
                    params![after_id, cutoff]?,
                )?;
                if metas.is_empty() {
                    return Ok((Vec::new(), false));
                }

                let mut selected_count = 0usize;
                let mut used_bytes = 0u64;
                let mut last_selected_id = 0u64;
                for meta in &metas {
                    if let Some(next_bytes) = used_bytes.checked_add(meta.byte_len)
                        && next_bytes <= budget
                    {
                        used_bytes = next_bytes;
                        selected_count += 1;
                        last_selected_id = meta.id;
                    } else {
                        break;
                    }
                }

                let has_more = selected_count < metas.len();
                if selected_count == 0 {
                    return Ok((Vec::new(), has_more));
                }

                // Step 2: materialize ONLY the selected prefix and mark ONLY those rows `listed = 1`.
                let rows: Vec<InboxRow> = sql.query(
                    "SELECT id, enqueued_at, version, sender_account_id, handshake_id, \
                     manifest_digest, spk_id, ct_spk, opk_id, ct_opk, ek_a1, first_header, \
                     first_content, byte_len \
                     FROM inbox_v3 \
                     WHERE id > ? AND id <= ? AND enqueued_at > ? \
                     ORDER BY id",
                    params![after_id, last_selected_id, cutoff]?,
                )?;
                sql.exec(
                    "UPDATE inbox_v3 SET listed = 1 \
                     WHERE id > ? AND id <= ? AND enqueued_at > ?",
                    params![after_id, last_selected_id, cutoff]?,
                )?;
                Ok((rows, has_more))
            })
            .map_err(sql_err)?;

        let messages = rows
            .into_iter()
            .map(|row| row.into_stored(recipient))
            .collect::<WorkerResult<Vec<_>>>()
            .map_err(|e| StorageError::new(StorageErrorKind::Corrupt, e.to_string()))?;
        Ok(InitialMessagePageV3 { messages, has_more })
    }

    pub(super) fn ack_initial_messages_v3(&self, ids: &[u64], now_ms: u64) -> StorageResult<u64> {
        check_positive_safe_int(now_ms)?;
        for &id in ids {
            check_safe_int(id)?;
        }
        if ids.is_empty() || !self.has_tables().map_err(sql_err)? {
            return Ok(0);
        }
        let ids_json = serde_json::to_string(ids)
            .map_err(|e| StorageError::new(StorageErrorKind::InvalidArgument, e.to_string()))?;
        let expires_at = now_ms
            .saturating_add(ACKED_INITIAL_TOMBSTONE_TTL_MS)
            .min(MAX_SAFE_INTEGER);

        self.sql
            .transaction_sync(|sql| {
                sql.exec(
                    "DELETE FROM acked_initial_v3 WHERE expires_at <= ?",
                    params![now_ms]?,
                )?;
                let deleted: Vec<AckedInitialRow> = sql.query(
                    "DELETE FROM inbox_v3 \
                     WHERE id IN (SELECT value FROM json_each(?)) \
                     RETURNING id, enqueued_at, sender_account_id, handshake_id, payload_hash",
                    params![ids_json.as_str()]?,
                )?;
                for row in &deleted {
                    sql.exec(
                        "INSERT INTO acked_initial_v3 \
                         (sender_account_id, handshake_id, id, enqueued_at, payload_hash, expires_at) \
                         VALUES (?, ?, ?, ?, ?, ?) \
                         ON CONFLICT (sender_account_id, handshake_id) DO UPDATE SET \
                          id = excluded.id, enqueued_at = excluded.enqueued_at, \
                          payload_hash = excluded.payload_hash, expires_at = excluded.expires_at",
                        params![
                            row.sender_account_id.as_ref(),
                            row.handshake_id.as_ref(),
                            row.id,
                            row.enqueued_at,
                            row.payload_hash.as_ref(),
                            expires_at
                        ]?,
                    )?;
                }
                if !deleted.is_empty() {
                    enforce_acked_initial_cap_sql(sql, now_ms)?;
                }
                Ok(deleted.len() as u64)
            })
            .map_err(sql_err)
    }

    pub(super) fn handshake_snapshot_v3(&self, now_ms: u64) -> StorageResult<HandshakeSnapshotV3> {
        check_positive_safe_int(now_ms)?;
        if !self.has_tables().map_err(sql_err)? {
            return Ok(HandshakeSnapshotV3::default());
        }
        let Some(cert) = self
            .sql
            .query_opt::<CertHeaderRow>(
                "SELECT cert_seq, revoked_before_seq, cert_blob, max_batch_id \
                 FROM identity_cert WHERE only = 0",
                vec![],
            )
            .map_err(sql_err)?
        else {
            return Ok(HandshakeSnapshotV3::default());
        };
        let manifest = self
            .sql
            .query_opt::<ManifestRow>(
                "SELECT version, audience, account_id, cert_seq, manifest_seq, generation, \
                 issued_at, expires_at, spk_id, prev_spk_id, spk_ek, spk_sig, manifest_sig, \
                 manifest_blob FROM manifest WHERE only = 0",
                vec![],
            )
            .map_err(sql_err)?
            .map(ManifestRow::into_manifest_and_spk)
            .transpose()
            .map_err(|e| StorageError::new(StorageErrorKind::Corrupt, e.to_string()))?
            .map(|(m, _)| m);

        let sup_count: CountRow = if now_ms < SUPERSEDED_CERT_RETENTION_MS {
            self.sql
                .query_one("SELECT count(*) AS count FROM superseded_certs", vec![])
                .map_err(sql_err)?
        } else {
            let sup_cutoff = now_ms - SUPERSEDED_CERT_RETENTION_MS;
            self.sql
                .query_one(
                    "SELECT count(*) AS count FROM superseded_certs WHERE superseded_at > ?",
                    params![sup_cutoff].map_err(sql_err)?,
                )
                .map_err(sql_err)?
        };
        let live_batches: CountRow = self
            .sql
            .query_one("SELECT count(*) AS count FROM opk_batches", vec![])
            .map_err(sql_err)?;
        let remaining_opks: CountRow = self
            .sql
            .query_one("SELECT count(*) AS count FROM opk_leaves", vec![])
            .map_err(sql_err)?;
        let inbox_cutoff = now_ms.saturating_sub(self.retention_ms);
        let pending_initials: CountRow = self
            .sql
            .query_one(
                "SELECT count(*) AS count FROM inbox_v3 WHERE enqueued_at > ?",
                params![inbox_cutoff].map_err(sql_err)?,
            )
            .map_err(sql_err)?;

        Ok(HandshakeSnapshotV3 {
            manifest,
            cert_seq: cert.cert_seq,
            revoked_before_seq: cert.revoked_before_seq,
            superseded_cert_count: sup_count.count as usize,
            max_batch_id: cert.max_batch_id,
            live_batch_count: live_batches.count as usize,
            remaining_opk_count: remaining_opks.count as usize,
            pending_initial_messages: pending_initials.count as usize,
        })
    }
}

#[cfg(all(test, not(target_arch = "wasm32")))]
mod tests {
    use pq_identity::{
        DEFAULT_CERT_TTL_MS, DelegationCert, OP_PUBLIC_KEY_LENGTH, OP_SIGNATURE_LENGTH,
        OpSignature, OpkMerkleTree, ROOT_PUBLIC_KEY_LENGTH, ROOT_SIGNATURE_LENGTH, RootPublicKey,
        opk_id, spk_id,
    };
    use storage::{
        Bytes, INBOX_TTL_MS, ML_KEM_1024_CT_LENGTH, OpkBatchResignV3, StoredSpkV3,
        compute_handshake_id,
    };

    use super::*;
    use crate::objects::identity::TestIdentity;

    fn test_root_pk(seed: u8) -> RootPublicKey {
        let mut bytes = [seed; ROOT_PUBLIC_KEY_LENGTH];
        bytes[0] = seed;
        bytes[63] = seed.wrapping_mul(3).wrapping_add(1);
        RootPublicKey::from_bytes(bytes)
    }

    fn test_cert(
        root_pk: RootPublicKey,
        op_tag: u8,
        cert_seq: u64,
        issued_at: u64,
        expires_at: u64,
    ) -> DelegationCert {
        let mut op_pk = vec![op_tag; OP_PUBLIC_KEY_LENGTH];
        op_pk[0] = op_tag;
        op_pk[1] = (cert_seq & 0xFF) as u8;
        let sig = vec![op_tag.wrapping_add(0x40); ROOT_SIGNATURE_LENGTH];
        DelegationCert::from_raw_parts(
            V3_PROTOCOL_VERSION,
            root_pk.as_bytes(),
            &op_pk,
            cert_seq,
            issued_at,
            expires_at,
            &sig,
        )
        .unwrap()
    }

    fn test_op_sig(tag: u8) -> OpSignature {
        OpSignature::from_slice(&vec![tag; OP_SIGNATURE_LENGTH]).unwrap()
    }

    fn test_spk(generation: u64, tag: u8, sig_tag: u8) -> StoredSpkV3 {
        let mut ek = vec![tag; ML_KEM_1024_EK_LENGTH];
        ek[0] = tag;
        ek[1] = (generation & 0xFF) as u8;
        let ek = Bytes::from(ek);
        let id = spk_id(&ek).unwrap();
        StoredSpkV3 {
            generation,
            spk_id: id,
            spk_ek: ek,
            spk_sig: test_op_sig(sig_tag),
        }
    }

    fn test_opk_batch(
        batch_id: u64,
        generation: u64,
        count: usize,
        seed: u8,
        sig_tag: u8,
    ) -> OpkBatchInputV3 {
        let mut leaves = Vec::with_capacity(count);
        let mut eks = Vec::with_capacity(count);
        for idx in 0..count {
            let mut ek = vec![seed; ML_KEM_1024_EK_LENGTH];
            ek[0] = seed;
            ek[1] = (batch_id & 0xFF) as u8;
            ek[2] = ((batch_id >> 8) & 0xFF) as u8;
            ek[3] = idx as u8;
            let ek_bytes = Bytes::from(ek);
            let id = opk_id(&ek_bytes).unwrap();
            eks.push(ek_bytes.clone());
            leaves.push(OpkLeafInputV3 {
                opk_id: id,
                opk_ek: ek_bytes,
            });
        }
        let tree = OpkMerkleTree::from_opk_eks(&eks).unwrap();
        OpkBatchInputV3 {
            batch_id,
            generation,
            merkle_root: tree.root(),
            batch_sig: test_op_sig(sig_tag),
            leaves,
        }
    }

    fn test_manifest(
        account_id: AccountId,
        cert_seq: u64,
        manifest_seq: u64,
        spk: &StoredSpkV3,
        now_ms: u64,
        sig_tag: u8,
    ) -> StoredCapabilityManifestV3 {
        StoredCapabilityManifestV3 {
            version: V3_PROTOCOL_VERSION,
            audience: "relay.example".into(),
            account_id,
            cert_seq,
            manifest_seq,
            generation: spk.generation,
            issued_at: now_ms,
            expires_at: now_ms + DEFAULT_CERT_TTL_MS,
            spk_id: spk.spk_id,
            signature: test_op_sig(sig_tag),
            manifest_blob: Bytes::from(format!("manifest-{cert_seq}-{manifest_seq}")),
        }
    }

    fn test_initial(
        sender: AccountId,
        recipient: AccountId,
        spk_id: [u8; 64],
        tag: u8,
        content_len: usize,
    ) -> StoredInitialMessageV3 {
        let mut ct_spk = vec![tag; ML_KEM_1024_CT_LENGTH];
        ct_spk[0] = tag;
        let ct_spk = Bytes::from(ct_spk);
        let handshake_id = compute_handshake_id(&ct_spk, None).unwrap();
        StoredInitialMessageV3 {
            id: 0,
            enqueued_at: 0,
            version: V3_PROTOCOL_VERSION,
            sender_account_id: sender,
            recipient_account_id: recipient,
            handshake_id,
            manifest_digest: [tag.wrapping_add(1); 64],
            spk_id,
            ct_spk,
            opk_id: None,
            ct_opk: None,
            ek_a1: Bytes::from(vec![tag.wrapping_add(2); ML_KEM_1024_EK_LENGTH]),
            first_header: Bytes::from(vec![tag.wrapping_add(3); 64]),
            first_content: Bytes::from(vec![tag.wrapping_add(4); content_len]),
            byte_len: 0,
        }
    }

    #[test]
    fn full_64_leaf_opk_batch_inserts_in_chunks_claims_with_merkle_proofs_and_persists_max_batch_id()
     {
        let env = TestIdentity::new(INBOX_TTL_MS);
        let store = env.store();
        let now = 1_750_000_000_000;
        let bob_root = test_root_pk(0x02);
        let bob = bob_root.account_id();

        let cert1 = test_cert(bob_root, 0x11, 1, now, now + DEFAULT_CERT_TTL_MS);
        let spk1 = test_spk(1, 0x21, 0x31);
        let manifest1 = test_manifest(bob, 1, 1, &spk1, now, 0x41);
        let batch64 = test_opk_batch(1, 1, MAX_OPK_BATCH_SIZE, 0x51, 0x61);

        let commit = store
            .publish_v3(
                PublishV3Record {
                    cert: cert1,
                    manifest: manifest1,
                    spk_update: SpkPublishV3::Install {
                        spk: spk1,
                        initial_opk_batch: Some(batch64.clone()),
                    },
                    compromise_revoke: false,
                    notify_key: [0xA1; 32],
                    timestamp: now,
                },
                now,
            )
            .unwrap();
        assert_eq!(commit.status, PublishV3Status::Stored { notify_key_gen: 1 });
        assert!(!commit.superseded_inserted);

        let snap = store.handshake_snapshot_v3(now).unwrap();
        assert_eq!(snap.live_batch_count, 1);
        assert_eq!(snap.remaining_opk_count, 64);
        assert_eq!(snap.max_batch_id, 1);

        // Claim all 64 leaves across two hourly windows (32/hr budget), verifying every Merkle proof.
        for i in 0..64u32 {
            let t = if i < 32 {
                now + u64::from(i)
            } else {
                now + storage::OPK_CLAIM_BUDGET_WINDOW_MS + u64::from(i)
            };
            let claimed = store.claim_bundle_v3(bob, Some(1), t).unwrap().unwrap();
            assert_eq!(claimed.cert, None);
            let opk = claimed.opk.expect("expected opk");
            assert_eq!(opk.batch_id, 1);
            assert_eq!(opk.merkle_proof.leaf_index, i);
            assert_eq!(opk.merkle_proof.leaf_count, 64);
            assert_eq!(opk.merkle_proof.siblings.len(), 6);
            opk.merkle_proof
                .verify_opk(&opk.opk_ek, Some(&opk.opk_id), &batch64.merkle_root)
                .expect("valid RFC 9162 proof");
        }

        // Batch 1 is exhausted & deleted, yet max_batch_id = 1 survives!
        let exhausted = store
            .handshake_snapshot_v3(now + storage::OPK_CLAIM_BUDGET_WINDOW_MS + 100)
            .unwrap();
        assert_eq!(exhausted.live_batch_count, 0);
        assert_eq!(exhausted.remaining_opk_count, 0);
        assert_eq!(exhausted.max_batch_id, 1);

        assert_eq!(
            store
                .refill_prekeys_v3(
                    RefillPrekeysV3Record {
                        account_id: bob,
                        batch: test_opk_batch(1, 1, 1, 0x99, 0x88),
                        max_live_opks: 128,
                        timestamp: now + 10_000,
                    },
                    now + 10_000,
                )
                .unwrap(),
            RefillV3Status::StaleBatchId
        );
    }

    #[test]
    fn cert_rotation_supersedes_and_compromise_revoke_drops_superseded_and_resigns_batches() {
        let env = TestIdentity::new(INBOX_TTL_MS);
        let store = env.store();
        let now = 1_750_000_000_000;
        let bob_root = test_root_pk(0x03);
        let bob = bob_root.account_id();

        let cert1 = test_cert(bob_root, 0x11, 1, now, now + DEFAULT_CERT_TTL_MS);
        let spk1 = test_spk(1, 0x21, 0x31);
        let batch1 = test_opk_batch(1, 1, 3, 0x51, 0x61);
        store
            .publish_v3(
                PublishV3Record {
                    cert: cert1.clone(),
                    manifest: test_manifest(bob, 1, 1, &spk1, now, 0x41),
                    spk_update: SpkPublishV3::Install {
                        spk: spk1.clone(),
                        initial_opk_batch: Some(batch1.clone()),
                    },
                    compromise_revoke: false,
                    notify_key: [0xA1; 32],
                    timestamp: now,
                },
                now,
            )
            .unwrap();

        // Normal rotation 1 -> 2 moves cert1 into superseded_certs and swaps spk_sig + batch_sig.
        let rot1 = now + 5_000;
        let cert2 = test_cert(bob_root, 0x12, 2, rot1, rot1 + DEFAULT_CERT_TTL_MS);
        let commit2 = store
            .publish_v3(
                PublishV3Record {
                    cert: cert2.clone(),
                    manifest: test_manifest(bob, 2, 2, &spk1, rot1, 0x42),
                    spk_update: SpkPublishV3::KeepAndResign {
                        spk_sig: test_op_sig(0x72),
                        batch_resignatures: vec![OpkBatchResignV3 {
                            batch_id: 1,
                            merkle_root: batch1.merkle_root,
                            batch_sig: test_op_sig(0x82),
                        }],
                    },
                    compromise_revoke: false,
                    notify_key: [0xA2; 32],
                    timestamp: rot1,
                },
                rot1,
            )
            .unwrap();
        assert_eq!(
            commit2.status,
            PublishV3Status::Stored { notify_key_gen: 2 }
        );
        assert!(commit2.superseded_inserted);

        let view = store
            .get_manifest_v3(Some(2), Some(1), rot1 + SUPERSEDED_CERT_RETENTION_MS - 1)
            .unwrap()
            .unwrap();
        assert_eq!(view.cert, None);
        assert_eq!(view.requested_cert.as_ref().unwrap().cert, cert1);
        assert_eq!(
            view.requested_cert.as_ref().unwrap().superseded_at,
            Some(rot1)
        );

        // Compromise revoke 2 -> 3 drops superseded_certs immediately and sets revoked_before_seq = 3.
        let rot2 = rot1 + 5_000;
        let cert3 = test_cert(bob_root, 0x13, 3, rot2, rot2 + DEFAULT_CERT_TTL_MS);
        let commit3 = store
            .publish_v3(
                PublishV3Record {
                    cert: cert3,
                    manifest: test_manifest(bob, 3, 3, &spk1, rot2, 0x43),
                    spk_update: SpkPublishV3::KeepAndResign {
                        spk_sig: test_op_sig(0x73),
                        batch_resignatures: vec![OpkBatchResignV3 {
                            batch_id: 1,
                            merkle_root: batch1.merkle_root,
                            batch_sig: test_op_sig(0x83),
                        }],
                    },
                    compromise_revoke: true,
                    notify_key: [0xA3; 32],
                    timestamp: rot2,
                },
                rot2,
            )
            .unwrap();
        assert_eq!(
            commit3.status,
            PublishV3Status::Stored { notify_key_gen: 3 }
        );
        assert!(!commit3.superseded_inserted);

        let after_revoke = store
            .get_manifest_v3(Some(3), Some(1), rot2)
            .unwrap()
            .unwrap();
        assert_eq!(after_revoke.revoked_before_seq, 3);
        assert_eq!(after_revoke.requested_cert, None);
        assert_eq!(
            store
                .handshake_snapshot_v3(rot2)
                .unwrap()
                .superseded_cert_count,
            0
        );
    }

    #[test]
    fn inbox_byte_budget_selects_before_marking_listed_and_respects_30d_ttl() {
        let env = TestIdentity::new(INBOX_TTL_MS);
        let store = env.store();
        let now = 1_750_000_000_000;
        let alice = test_root_pk(0x01).account_id();
        let bob_root = test_root_pk(0x02);
        let bob = bob_root.account_id();
        let spk1 = test_spk(1, 0x21, 0x31);
        let cert1 = test_cert(bob_root, 0x11, 1, now, now + DEFAULT_CERT_TTL_MS);

        store
            .publish_v3(
                PublishV3Record {
                    cert: cert1.clone(),
                    manifest: test_manifest(bob, 1, 1, &spk1, now, 0x41),
                    spk_update: SpkPublishV3::Install {
                        spk: spk1.clone(),
                        initial_opk_batch: None,
                    },
                    compromise_revoke: false,
                    notify_key: [0xA1; 32],
                    timestamp: now,
                },
                now,
            )
            .unwrap();

        let msg1 = test_initial(alice, bob, spk1.spk_id, 0x81, 4_000);
        let msg2 = test_initial(alice, bob, spk1.spk_id, 0x82, 4_000);
        let msg1_len = msg1.raw_byte_len() as u64;
        let (InitialDispositionV3::Added { id: id1, .. }, true) =
            store.store_initial_v3(msg1, 10, now).unwrap()
        else {
            panic!("expected msg1 added");
        };
        let (InitialDispositionV3::Added { id: id2, .. }, true) =
            store.store_initial_v3(msg2.clone(), 10, now + 100).unwrap()
        else {
            panic!("expected msg2 added");
        };

        // Budget smaller than msg1 returns 0 rows and leaves BOTH rows unlisted.
        let tiny = store
            .list_initial_messages_v3(bob, 0, msg1_len - 1, now + 200)
            .unwrap();
        assert!(tiny.messages.is_empty());
        assert!(tiny.has_more);

        // Budget fitting only msg1 marks ONLY msg1 listed=1.
        let page1 = store
            .list_initial_messages_v3(bob, 0, msg1_len, now + 200)
            .unwrap();
        assert_eq!(page1.messages.len(), 1);
        assert_eq!(page1.messages[0].id, id1);
        assert!(page1.has_more);

        // Rotate SPK twice -> msg1 (listed=1) survives, msg2 (listed=0) is purged!
        let spk2 = test_spk(2, 0x22, 0x32);
        let spk3 = test_spk(3, 0x23, 0x33);
        store
            .publish_v3(
                PublishV3Record {
                    cert: cert1.clone(),
                    manifest: test_manifest(bob, 1, 2, &spk2, now + 300, 0x42),
                    spk_update: SpkPublishV3::Install {
                        spk: spk2,
                        initial_opk_batch: None,
                    },
                    compromise_revoke: false,
                    notify_key: [0xA2; 32],
                    timestamp: now + 300,
                },
                now + 300,
            )
            .unwrap();
        store
            .publish_v3(
                PublishV3Record {
                    cert: cert1,
                    manifest: test_manifest(bob, 1, 3, &spk3, now + 400, 0x43),
                    spk_update: SpkPublishV3::Install {
                        spk: spk3,
                        initial_opk_batch: None,
                    },
                    compromise_revoke: false,
                    notify_key: [0xA3; 32],
                    timestamp: now + 400,
                },
                now + 400,
            )
            .unwrap();

        assert_eq!(
            store
                .store_initial_v3(msg2, 10, now + 500)
                .unwrap_err()
                .kind(),
            StorageErrorKind::StaleVersion
        );
        assert_eq!(store.ack_initial_messages_v3(&[id1], now + 500).unwrap(), 1);
        assert!(id2 > id1);
    }
}
