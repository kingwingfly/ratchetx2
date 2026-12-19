//! Pure-PQC v3 handshake, delegation certificate, RFC 9162 Merkle OPK batch, and byte-budgeted
//! inbox storage operations over `SCHEMA_V8`.

use pq_identity::{
    AccountId, DelegationCert, MAX_SAFE_INTEGER, OpSignature, OpkMerkleTree,
    SUPERSEDED_CERT_RETENTION_MS,
};
use std::collections::{BTreeMap, BTreeSet};
use storage::{
    ACKED_INITIAL_TOMBSTONE_TTL_MS, ClaimedBundleV3, ClaimedOpkV3, Error as StorageError,
    ErrorKind as StorageErrorKind, HandshakeSnapshotV3, INBOX_TTL_MS, IdentityCertRecord,
    InitialDispositionV3, InitialMessagePageV3, MAX_ACKED_INITIAL_TOMBSTONES,
    MAX_LIST_INITIAL_BYTES, MAX_OPK_BATCH_SIZE, MIN_LIST_INITIAL_BYTES, ManifestV3View,
    PublishV3Record, PublishV3Status, RefillPrekeysV3Record, RefillV3Status, RequestedCertV3,
    Result as StorageResult, StoredInitialMessageV3, initial_v3_payload_hash,
    rules::{
        self, CertChange, EvictedTombstoneBucket, EvictedTombstoneRing,
        MAX_EVICTED_TOMBSTONE_BUCKET_INSERTIONS, PublishBase, PublishPlan, SpkPlan, ValidatedBatch,
    },
};
use subtle::ConstantTimeEq;
use worker::{Error as WorkerError, Result as WorkerResult, SqlStorageValue};

use super::{
    IdentityStore,
    mailbox::{check_positive_safe_int, check_safe_int},
    rows::*,
    sql_err,
};
use crate::objects::sql::{SqlExec, checked_integer, params};

/// Five bindings per leaf fit exactly in Cloudflare's 100-parameter statement limit.
pub(super) const OPK_LEAF_INSERT_CHUNK_ROWS: usize = 20;
const _: () = assert!(OPK_LEAF_INSERT_CHUNK_ROWS * 5 <= 100);

const SELECT_IDENTITY_CERT: &str = "SELECT root_pk, cert_seq, op_pk, issued_at, expires_at, cert_body_digest, \
     cert_blob, revoked_before_seq, notify_key, notify_key_gen, max_batch_id \
     FROM identity_cert WHERE only = 0";

/// Historical v7 `initial_v3_payload_hash` digest format (`b"initial_v3/payload_hash\0"`).
///
/// Used solely as a backward-compatibility fallback when checking migrated v7 `acked_initial_v3`
/// tombstones whose full message bodies were no longer stored at v7 -> v8 upgrade time.
fn legacy_v7_initial_v3_payload_hash(msg: &StoredInitialMessageV3) -> [u8; 64] {
    use sha2::{Digest, Sha512};

    let mut h = Sha512::new();
    h.update(b"initial_v3/payload_hash\0");
    h.update(msg.version.to_be_bytes());
    h.update(msg.sender_account_id.as_bytes());
    h.update(msg.recipient_account_id.as_bytes());
    h.update(msg.handshake_id);
    h.update(msg.manifest_digest);
    h.update(msg.spk_id);
    h.update((msg.ct_spk.len() as u32).to_be_bytes());
    h.update(&msg.ct_spk);
    match (&msg.opk_id, &msg.ct_opk) {
        (Some(opk_id), Some(ct_opk)) => {
            h.update([1u8]);
            h.update(opk_id);
            h.update((ct_opk.len() as u32).to_be_bytes());
            h.update(ct_opk);
        }
        _ => {
            h.update([0u8]);
        }
    }
    h.update((msg.ek_a1.len() as u32).to_be_bytes());
    h.update(&msg.ek_a1);
    h.update((msg.first_header.len() as u32).to_be_bytes());
    h.update(&msg.first_header);
    h.update((msg.first_content.len() as u32).to_be_bytes());
    h.update(&msg.first_content);
    h.finalize().into()
}

fn stored_receipt<S: SqlExec>(
    sql: &S,
    id: &[u8; 16],
) -> WorkerResult<Option<storage::owner::MutationReceipt>> {
    sql.query_opt::<ReceiptRow>(
        "SELECT receipt FROM mutation_receipts WHERE operation_id=?1 UNION ALL \
         SELECT receipt FROM active_cert_receipt WHERE operation_id=?1 LIMIT 1",
        params![id.as_slice()]?,
    )?
    .map(|r| decode_receipt(&r.receipt))
    .transpose()
}

fn insert_recent_receipt_encoded<S: SqlExec>(
    sql: &S,
    operation_id: &[u8],
    cert_seq: u64,
    encoded: &[u8],
) -> WorkerResult<()> {
    sql.exec(
        "INSERT INTO mutation_receipts(operation_id,cert_seq,receipt) VALUES (?,?,?)",
        params![operation_id, cert_seq, encoded]?,
    )
}

fn save_cert_receipt_encoded<S: SqlExec>(
    sql: &S,
    operation_id: &[u8],
    cert_seq: u64,
    encoded: &[u8],
) -> WorkerResult<()> {
    sql.exec(
        "INSERT INTO active_cert_receipt(only,cert_seq,operation_id,receipt) VALUES (0,?,?,?) \
         ON CONFLICT(only) DO UPDATE SET cert_seq=excluded.cert_seq, operation_id=excluded.operation_id, \
         receipt=excluded.receipt WHERE excluded.cert_seq > active_cert_receipt.cert_seq",
        params![cert_seq, operation_id, encoded]?,
    )
}

pub(super) fn insert_recent_receipt<S: SqlExec>(
    sql: &S,
    receipt: &storage::owner::MutationReceipt,
) -> WorkerResult<()> {
    use prost::Message;
    let encoded = receipt.encode_to_vec();
    insert_recent_receipt_encoded(
        sql,
        receipt.operation_id.as_ref(),
        receipt.cert_seq,
        &encoded,
    )
}

pub(super) fn save_cert_receipt<S: SqlExec>(
    sql: &S,
    receipt: &storage::owner::MutationReceipt,
) -> WorkerResult<()> {
    use prost::Message;
    let encoded = receipt.encode_to_vec();
    save_cert_receipt_encoded(
        sql,
        receipt.operation_id.as_ref(),
        receipt.cert_seq,
        &encoded,
    )
}

fn save_receipt<S: SqlExec>(
    sql: &S,
    receipt: &storage::owner::MutationReceipt,
) -> WorkerResult<()> {
    use prost::Message;
    let encoded = receipt.encode_to_vec();
    insert_recent_receipt_encoded(
        sql,
        receipt.operation_id.as_ref(),
        receipt.cert_seq,
        &encoded,
    )?;
    save_cert_receipt_encoded(
        sql,
        receipt.operation_id.as_ref(),
        receipt.cert_seq,
        &encoded,
    )?;
    sql.exec(
        "DELETE FROM mutation_receipts WHERE seq <= (SELECT seq FROM mutation_receipts \
         ORDER BY seq DESC LIMIT 1 OFFSET ?)",
        params![storage::owner::MAX_MUTATION_RECEIPTS as u64]?,
    )
}

fn owner_refs<S: SqlExec>(sql: &S) -> WorkerResult<storage::owner::OwnerSnapshot> {
    let row: IdentityCertRow = sql.query_one(SELECT_IDENTITY_CERT, vec![])?;
    let manifest: ManifestRow = sql.query_one("SELECT * FROM manifest WHERE only=0", vec![])?;
    let (manifest, _) = manifest.into_manifest_and_spk()?;
    storage::owner::OwnerSnapshot::from_active(
        &decode_cert_blob(&row.cert_blob)?,
        &manifest,
        row.max_batch_id,
        row.revoked_before_seq,
        row.notify_key_gen,
        row.notify_key.as_ref(),
    )
    .map_err(|e| WorkerError::RustError(e.to_string()))
}

fn insert_opk_batch_sql<S: SqlExec>(sql: &S, batch: &ValidatedBatch) -> WorkerResult<()> {
    let hashes = batch.tree.leaf_hashes().concat();
    sql.exec(
        "INSERT INTO opk_batches (batch_id, generation, leaf_count, merkle_root, batch_sig, leaf_hashes) \
         VALUES (?, ?, ?, ?, ?, ?)",
        params![
            batch.batch_id, batch.generation, batch.tree.leaf_count(),
            batch.tree.root().as_slice(), batch.batch_sig.as_slice(), hashes.as_slice()
        ]?,
    )?;
    let rows: Vec<_> = batch.remaining_leaves.iter().collect();
    for chunk in rows.chunks(OPK_LEAF_INSERT_CHUNK_ROWS) {
        let groups = vec!["(?,?,?,?,?)"; chunk.len()].join(",");
        let query = format!(
            "INSERT INTO opk_leaves (batch_id,leaf_index,opk_id,opk_ek,kem_fingerprint) VALUES {groups}"
        );
        let mut bindings = Vec::with_capacity(chunk.len() * 5);
        for &(index, leaf) in chunk {
            let fp = rules::fingerprint(&leaf.opk_ek)
                .map_err(|e| WorkerError::RustError(e.to_string()))?;
            bindings.extend([
                checked_integer(batch.batch_id)?,
                checked_integer(u64::from(*index))?,
                SqlStorageValue::Blob(leaf.opk_id.to_vec()),
                SqlStorageValue::Blob(leaf.opk_ek.to_vec()),
                SqlStorageValue::Blob(fp.as_bytes().to_vec()),
            ]);
        }
        sql.exec(&query, bindings)?;
    }
    Ok(())
}

fn publish_base<'a, S: SqlExec>(
    sql: &S,
    record: &PublishV3Record,
    row: &'a IdentityCertRow,
    cert: &'a DelegationCert,
) -> WorkerResult<PublishBase<'a>> {
    let manifest: PublishManifestRow = sql.query_one(
        "SELECT generation, manifest_seq, spk_id FROM manifest WHERE only = 0",
        vec![],
    )?;
    let live: Vec<OpkBatchRootRow> = sql.query(
        "SELECT generation, batch_id, leaf_count, merkle_root FROM opk_batches WHERE batch_sig IS NOT NULL",
        vec![],
    )?;
    let batches = live
        .into_iter()
        .map(OpkBatchRootRow::descriptor)
        .collect::<WorkerResult<Vec<_>>>()?;
    let leaves: CountRow = sql.query_one("SELECT count(*) AS count FROM opk_leaves", vec![])?;
    // A rotation can race a final pop. Fetch only the historical descriptors it names.
    let mut exhausted = Vec::new();
    for r in record
        .spk_update
        .batch_resignatures()
        .iter()
        .take(rules::MAX_LIVE_BATCHES)
    {
        if r.batch_id <= row.max_batch_id
            && !batches.iter().any(|b| b.batch_id == r.batch_id)
            && let Some(old) = sql.query_opt::<OpkBatchRootRow>(
                "SELECT generation, batch_id, leaf_count, merkle_root FROM opk_batches \
                 WHERE batch_id = ? AND batch_sig IS NULL",
                params![r.batch_id]?,
            )?
        {
            exhausted.push(old.descriptor()?);
        }
    }
    Ok(PublishBase {
        cert,
        manifest_seq: manifest.manifest_seq,
        spk: (manifest.generation, fixed_blob(manifest.spk_id, "spk_id")?),
        notify: (row.notify_key.as_ref(), row.notify_key_gen),
        max_batch_id: row.max_batch_id,
        revoked_before_seq: row.revoked_before_seq,
        remaining_opks: leaves.count as u32,
        batches,
        exhausted,
    })
}

fn apply_publish<S: SqlExec>(
    sql: &S,
    plan: PublishPlan,
    old: Option<&IdentityCertRow>,
    now: u64,
) -> WorkerResult<()> {
    match plan.change {
        CertChange::Supersede => {
            let old = old.expect("supersession has an active certificate");
            sql.exec(
                "INSERT INTO superseded_certs (cert_seq, cert_blob, superseded_at, expires_at) \
                 VALUES (?, ?, ?, ?)",
                params![old.cert_seq, old.cert_blob.as_ref(), now, old.expires_at]?,
            )?;
        }
        CertChange::Revoke => sql.exec("DELETE FROM superseded_certs", vec![])?,
        CertChange::Keep => (),
    }
    prune_expired_superseded_certs_sql(sql, now)?;
    let cert = &plan.cert;
    let blob = encode_cert_blob(cert);
    sql.exec(
        "INSERT INTO identity_cert (only, root_pk, cert_seq, op_pk, issued_at, expires_at, \
             cert_body_digest, cert_blob, revoked_before_seq, notify_key, notify_key_gen, max_batch_id) \
         VALUES (0, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT(only) DO UPDATE SET \
             cert_seq = excluded.cert_seq, op_pk = excluded.op_pk, issued_at = excluded.issued_at, \
             expires_at = excluded.expires_at, cert_body_digest = excluded.cert_body_digest, \
             cert_blob = CASE WHEN identity_cert.cert_seq = excluded.cert_seq \
                 THEN identity_cert.cert_blob ELSE excluded.cert_blob END, \
             revoked_before_seq = excluded.revoked_before_seq, notify_key = excluded.notify_key, \
             notify_key_gen = excluded.notify_key_gen, max_batch_id = excluded.max_batch_id",
        params![
            cert.root_pk().as_bytes().as_slice(), cert.cert_seq(), cert.op_pk_bytes().as_slice(),
            cert.issued_at(), cert.expires_at(), cert.cert_body_digest().as_slice(), blob.as_slice(),
            // Note: binding `plan.notify_key` crosses `worker::SqlStorageValue::Blob(Vec<u8>)`,
            // which copies into a JS `Uint8Array` and frees the transient Rust `Vec<u8>` without
            // zeroizing (`worker` crate API limitation); all caller-owned copies remain zeroized.
            plan.revoked_before_seq, plan.notify_key.as_slice(), plan.notify_key_gen, plan.max_batch_id
        ]?,
    )?;
    let m = plan.manifest;
    match plan.spk {
        SpkPlan::Keep(sig, resigns) => {
            sql.exec(
                "UPDATE manifest SET version = ?, audience = ?, account_id = ?, cert_seq = ?, \
                 manifest_seq = ?, issued_at = ?, expires_at = ?, spk_sig = ?, manifest_sig = ?, \
                 manifest_blob = ? WHERE only = 0",
                params![
                    m.version,
                    m.audience.as_str(),
                    m.account_id.as_bytes().as_slice(),
                    m.cert_seq,
                    m.manifest_seq,
                    m.issued_at,
                    m.expires_at,
                    sig.as_slice(),
                    m.signature.as_slice(),
                    m.manifest_blob.as_ref()
                ]?,
            )?;
            for (id, sig) in resigns {
                sql.exec(
                    "UPDATE opk_batches SET batch_sig = ? WHERE batch_id = ?",
                    params![sig.as_slice(), id]?,
                )?;
            }
        }
        SpkPlan::Install(spk, batch) => {
            let fp = rules::fingerprint(&spk.spk_ek)
                .map_err(|e| WorkerError::RustError(e.to_string()))?;
            sql.exec(
                "INSERT INTO manifest (only, version, audience, account_id, cert_seq, manifest_seq, \
                     generation, issued_at, expires_at, spk_id, spk_ek, kem_fingerprint, spk_sig, \
                     manifest_sig, manifest_blob) VALUES (0, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) \
                 ON CONFLICT(only) DO UPDATE SET version = excluded.version, audience = excluded.audience, \
                     account_id = excluded.account_id, cert_seq = excluded.cert_seq, manifest_seq = excluded.manifest_seq, \
                     generation = excluded.generation, issued_at = excluded.issued_at, expires_at = excluded.expires_at, \
                     prev_spk_id = CASE WHEN manifest.spk_id != excluded.spk_id \
                         THEN manifest.spk_id ELSE manifest.prev_spk_id END, \
                     spk_id = excluded.spk_id, spk_ek = excluded.spk_ek, kem_fingerprint = excluded.kem_fingerprint, \
                     spk_sig = excluded.spk_sig, manifest_sig = excluded.manifest_sig, manifest_blob = excluded.manifest_blob",
                params![
                    m.version, m.audience.as_str(), m.account_id.as_bytes().as_slice(), m.cert_seq,
                    m.manifest_seq, m.generation, m.issued_at, m.expires_at, m.spk_id.as_slice(),
                    spk.spk_ek.as_ref(), fp.as_bytes().as_slice(), spk.spk_sig.as_slice(),
                    m.signature.as_slice(), m.manifest_blob.as_ref()
                ]?,
            )?;
            sql.exec("DELETE FROM opk_leaves", vec![])?;
            sql.exec("DELETE FROM opk_batches", vec![])?;
            if let Some(batch) = batch {
                insert_opk_batch_sql(sql, &batch)?;
            }
            sql.exec(
                "DELETE FROM inbox_v3 WHERE listed = 0 AND NOT EXISTS (SELECT 1 FROM manifest m \
                 WHERE inbox_v3.spk_id = m.spk_id OR inbox_v3.spk_id = m.prev_spk_id)",
                vec![],
            )?;
        }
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

fn load_live_evicted_ring<S: SqlExec>(
    sql: &S,
    now_ms: u64,
) -> WorkerResult<StorageResult<EvictedTombstoneRing>> {
    sql.exec(
        "DELETE FROM evicted_initial_buckets_v3 WHERE expires_at <= ?",
        params![now_ms]?,
    )?;
    let rows: Vec<EvictedBucketRow> = sql.query(
        "SELECT bucket_id, expires_at, insertions, saturated, bits \
         FROM evicted_initial_buckets_v3 WHERE expires_at > ?",
        params![now_ms]?,
    )?;
    let mut buckets = Vec::with_capacity(rows.len());
    for row in rows {
        let Ok(insertions) = usize::try_from(row.insertions) else {
            return Ok(Err(StorageError::new(
                StorageErrorKind::Corrupt,
                "corrupt evicted bucket insertions",
            )));
        };
        let saturated = match row.saturated {
            0 => false,
            1 => true,
            _ => {
                return Ok(Err(StorageError::new(
                    StorageErrorKind::Corrupt,
                    "corrupt evicted bucket saturated flag",
                )));
            }
        };
        match EvictedTombstoneBucket::from_persisted(
            row.bucket_id,
            row.expires_at,
            insertions,
            saturated,
            row.bits.as_ref(),
        ) {
            Ok(bucket) => buckets.push(bucket),
            Err(err) => return Ok(Err(err)),
        }
    }
    Ok(Ok(EvictedTombstoneRing::from_buckets(buckets)))
}

fn persist_evicted_bucket<S: SqlExec>(
    sql: &S,
    bucket: &EvictedTombstoneBucket,
) -> WorkerResult<()> {
    let bits = bucket.bits_to_bytes();
    sql.exec(
        "INSERT INTO evicted_initial_buckets_v3 \
         (bucket_id, expires_at, insertions, saturated, bits) \
         VALUES (?, ?, ?, ?, ?) \
         ON CONFLICT (bucket_id) DO UPDATE SET \
           expires_at = excluded.expires_at, \
           insertions = excluded.insertions, \
           saturated = excluded.saturated, \
           bits = excluded.bits",
        params![
            bucket.bucket_id(),
            bucket.max_expires_at_ms(),
            bucket.insertions() as u64,
            u8::from(bucket.is_saturated()),
            bits.as_slice()
        ]?,
    )
}

fn enforce_acked_initial_cap_sql<S: SqlExec>(
    sql: &S,
    now_ms: u64,
) -> WorkerResult<StorageResult<()>> {
    let total: CountRow =
        sql.query_one("SELECT count(*) AS count FROM acked_initial_v3", vec![])?;
    let cap = MAX_ACKED_INITIAL_TOMBSTONES as u64;
    if total.count > cap {
        let excess = total.count - cap;
        let evicted: Vec<EvictedAckRow> = sql.query(
            "DELETE FROM acked_initial_v3 \
             WHERE rowid IN ( \
               SELECT rowid FROM acked_initial_v3 \
               ORDER BY expires_at ASC, id ASC LIMIT ? \
             ) \
             RETURNING sender_account_id, handshake_id, expires_at",
            params![excess]?,
        )?;
        let mut live_evicted = Vec::new();
        for row in evicted {
            if row.expires_at > now_ms {
                let sender =
                    AccountId::from_bytes(fixed_blob(row.sender_account_id, "sender_account_id")?);
                let handshake_id = fixed_blob(row.handshake_id, "handshake_id")?;
                live_evicted.push((sender, handshake_id, row.expires_at));
            }
        }
        if !live_evicted.is_empty() {
            let mut ring = match load_live_evicted_ring(sql, now_ms)? {
                Ok(ring) => ring,
                Err(err) => return Ok(Err(err)),
            };
            let mut touched_ids = BTreeSet::new();
            for (sender, handshake_id, expires_at) in live_evicted {
                touched_ids.insert(EvictedTombstoneBucket::bucket_id_for_expiry(expires_at));
                ring.insert(
                    &sender,
                    &handshake_id,
                    expires_at,
                    MAX_EVICTED_TOMBSTONE_BUCKET_INSERTIONS,
                );
            }
            for bucket in ring.buckets() {
                if touched_ids.contains(&bucket.bucket_id()) {
                    persist_evicted_bucket(sql, bucket)?;
                }
            }
        }
    }
    Ok(Ok(()))
}

fn query_live_opk_collisions<S: SqlExec>(
    sql: &S,
    leaves: &[storage::OpkLeafInputV3],
) -> WorkerResult<BTreeSet<[u8; 64]>> {
    let mut collisions = BTreeSet::new();
    if leaves.is_empty() || leaves.len() > MAX_OPK_BATCH_SIZE {
        return Ok(collisions);
    }
    let mut candidate_fps = Vec::with_capacity(leaves.len());
    for leaf in leaves {
        if let Ok(fp) = rules::fingerprint(&leaf.opk_ek) {
            candidate_fps.push(fp);
        }
    }
    if candidate_fps.is_empty() {
        return Ok(collisions);
    }
    let placeholders = vec!["?"; candidate_fps.len()].join(",");
    let query =
        format!("SELECT kem_fingerprint FROM opk_leaves WHERE kem_fingerprint IN ({placeholders})");
    let bindings: Vec<SqlStorageValue> = candidate_fps
        .into_iter()
        .map(|fp| SqlStorageValue::Blob(fp.as_bytes().to_vec()))
        .collect();
    let rows: Vec<FingerprintRow> = sql.query(&query, bindings)?;
    for row in rows {
        collisions.insert(fixed_blob(row.kem_fingerprint, "kem_fingerprint")?);
    }
    Ok(collisions)
}

fn load_live_batches_with_masks<S: SqlExec>(
    sql: &S,
) -> WorkerResult<Vec<storage::owner::LiveBatch>> {
    let live: Vec<OpkBatchRootRow> = sql.query(
        "SELECT generation, batch_id, leaf_count, merkle_root \
         FROM opk_batches WHERE batch_sig IS NOT NULL ORDER BY batch_id",
        vec![],
    )?;
    if live.is_empty() {
        return Ok(Vec::new());
    }
    let all_leaves: Vec<BatchLeafIndexRow> = sql.query(
        "SELECT batch_id, leaf_index FROM opk_leaves ORDER BY batch_id, leaf_index",
        vec![],
    )?;
    let mut by_batch: BTreeMap<u64, Vec<u32>> = BTreeMap::new();
    for leaf in all_leaves {
        by_batch
            .entry(leaf.batch_id)
            .or_default()
            .push(leaf.leaf_index);
    }
    let mut out = Vec::with_capacity(live.len());
    for row in live {
        let descriptor = row.descriptor()?;
        let mut mask = 0u64;
        if let Some(indices) = by_batch.remove(&descriptor.batch_id) {
            for leaf_index in indices {
                if leaf_index >= descriptor.leaf_count || leaf_index >= 64 {
                    return Err(WorkerError::RustError("invalid live leaf index".into()));
                }
                mask |= 1u64 << leaf_index;
            }
        }
        out.push(storage::owner::LiveBatch {
            descriptor: Some(descriptor.into()),
            remaining_leaves: mask,
        });
    }
    Ok(out)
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

    /// Secure a cleanup wakeup before any transaction which could archive the active certificate.
    pub(super) async fn publish_after_arming<F>(
        &self,
        record: PublishV3Record,
        now: u64,
        arm: impl FnOnce(u64) -> F,
    ) -> StorageResult<PublishV3Status>
    where
        F: std::future::Future<Output = StorageResult<()>>,
    {
        if !record.compromise_revoke && self.has_tables().map_err(sql_err)? {
            let active = self
                .sql
                .query_opt::<CertSeqRow>("SELECT cert_seq FROM identity_cert WHERE only=0", vec![])
                .map_err(sql_err)?;
            if active.is_some_and(|r| r.cert_seq < record.cert.cert_seq()) {
                arm(now
                    .saturating_add(SUPERSEDED_CERT_RETENTION_MS)
                    .min(MAX_SAFE_INTEGER))
                .await?;
            }
        }
        self.publish_v3(record, now)
    }

    /// Atomically publishes or rotates an account's delegation cert, capability manifest, SPK
    /// (new generation or re-signed active generation + live OPK batches), and private
    /// `notify_key`.
    pub(super) fn publish_v3(
        &self,
        record: PublishV3Record,
        now_ms: u64,
    ) -> StorageResult<PublishV3Status> {
        let ready = self.has_tables().map_err(sql_err)?;
        let status = self
            .sql
            .transaction_sync_result(|sql| {
                let old = if ready {
                    sql.query_opt::<IdentityCertRow>(SELECT_IDENTITY_CERT, vec![])?
                } else {
                    None
                };
                let stamp = record.mutation.clone();
                if let Some(row) = &old
                    && record.cert.cert_seq() >= row.cert_seq
                    && let Some(r) = stored_receipt(sql, &stamp.operation_id)?
                {
                    return Ok(stamp.replay(r).map(PublishV3Status::Stored));
                }
                let cert = old
                    .as_ref()
                    .map(|r| decode_cert_blob(&r.cert_blob))
                    .transpose()?;
                let base = old
                    .as_ref()
                    .zip(cert.as_ref())
                    .map(|(r, c)| publish_base(sql, &record, r, c))
                    .transpose()?;
                let plan = match rules::publish(record, base.as_ref(), now_ms) {
                    Ok(Ok(plan)) => plan,
                    Ok(Err(status)) => return Ok(Ok(status)),
                    Err(err) => return Ok(Err(err)),
                };
                let receipt = match plan.receipt(&stamp) {
                    Ok(receipt) => receipt,
                    Err(err) => return Ok(Err(err)),
                };
                if !ready {
                    super::schema::create_schema(sql)?;
                }
                apply_publish(sql, plan, old.as_ref(), now_ms)?;
                save_receipt(sql, &receipt)?;
                Ok(Ok(PublishV3Status::Stored(Box::new(receipt))))
            })
            .map_err(sql_err)??;
        if matches!(status, PublishV3Status::Stored(_)) {
            self.cache.schema_ready.set(true);
        }
        Ok(status)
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
            .transaction_sync_result(|sql| {
                let Some(row) = sql.query_opt::<RefillBaseRow>(
                    "SELECT identity_cert.cert_seq, manifest_seq, max_batch_id, generation, spk_ek \
                 FROM identity_cert JOIN manifest USING (only) WHERE only = 0",
                    vec![],
                )?
                else {
                    return Ok(Ok(RefillV3Status::NotFound));
                };
                if row.cert_seq != record.cert_seq {
                    return Ok(Ok(RefillV3Status::StaleCertSeq));
                }
                let stamp = record.mutation.clone();
                if let Some(r) = stored_receipt(sql, &stamp.operation_id)? {
                    return Ok(stamp.replay(r).map(RefillV3Status::Stored));
                }
                let live_leaf_count: CountRow =
                    sql.query_one("SELECT count(*) AS count FROM opk_leaves", vec![])?;
                let live_leaf_count = live_leaf_count.count as usize;
                let collisions = query_live_opk_collisions(sql, &record.batch.leaves)?;
                let count: CountRow = sql.query_one(
                    "SELECT count(*) AS count FROM opk_batches WHERE batch_sig IS NOT NULL",
                    vec![],
                )?;
                let batch = match rules::refill_with_live_count(
                    record,
                    &storage::owner::OwnerBase::active(
                        row.cert_seq,
                        row.manifest_seq,
                        row.max_batch_id,
                    ),
                    row.generation,
                    row.spk_ek.as_ref(),
                    count.count as usize,
                    live_leaf_count,
                    &collisions,
                ) {
                    Ok(batch) => batch,
                    Err(status) => return Ok(Ok(status)),
                };
                sql.exec(
                    "UPDATE identity_cert SET max_batch_id = ? WHERE only = 0",
                    params![batch.batch_id]?,
                )?;
                insert_opk_batch_sql(sql, &batch)?;
                let receipt = owner_refs(sql)?.receipt_for(
                    &stamp,
                    Some(batch.descriptor().into()),
                    (live_leaf_count + batch.remaining_leaves.len()) as u32,
                    count.count as u32 + 1,
                );
                save_receipt(sql, &receipt)?;
                Ok(Ok(RefillV3Status::Stored(Box::new(receipt))))
            })
            .map_err(sql_err)?
    }

    pub(super) fn get_own_state_v3(
        &self,
        cert_seq: u64,
        operation_id: Option<[u8; 16]>,
    ) -> StorageResult<storage::owner::OwnerSnapshot> {
        if !self.has_tables().map_err(sql_err)? {
            return Err(StorageErrorKind::NotFound.into());
        }
        self.sql
            .transaction_sync_result(|sql| {
                let mut snapshot = owner_refs(sql)?;
                if snapshot.cert_seq != cert_seq {
                    return Ok(Err(StorageErrorKind::StaleCertSeq.into()));
                }
                snapshot.receipt = operation_id
                    .map(|id| stored_receipt(sql, &id))
                    .transpose()?
                    .flatten();
                snapshot.batches = load_live_batches_with_masks(sql)?;
                Ok(Ok(snapshot))
            })
            .map_err(sql_err)?
    }

    pub(super) fn get_identity_cert(&self) -> StorageResult<Option<IdentityCertRecord>> {
        if !self.has_tables().map_err(sql_err)? {
            return Ok(None);
        }
        let Some(row) = self
            .sql
            .query_opt::<IdentityCertRow>(SELECT_IDENTITY_CERT, vec![])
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
            .query_opt::<CertManifestHeaderRow>(
                "SELECT cert_seq, revoked_before_seq, \
                        CASE WHEN (? IS NOT NULL AND cert_seq = ?) \
                              AND (? IS NULL OR cert_seq != ?) \
                             THEN NULL ELSE cert_blob END AS cert_blob \
                 FROM identity_cert WHERE only = 0",
                params![
                    known_cert_seq,
                    known_cert_seq,
                    requested_cert_seq,
                    requested_cert_seq
                ]
                .map_err(sql_err)?,
            )
            .map_err(sql_err)?
        else {
            return Ok(None);
        };
        let Some(manifest_row) = self
            .sql
            .query_opt::<ManifestRow>(
                "SELECT version, audience, account_id, cert_seq, manifest_seq, generation, \
                 issued_at, expires_at, spk_id, spk_ek, spk_sig, manifest_sig, \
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

        let decoded_active_cert = cert_row
            .cert_blob
            .as_deref()
            .map(decode_cert_blob)
            .transpose()
            .map_err(|e| StorageError::new(StorageErrorKind::Corrupt, e.to_string()))?;

        let cert = if known_cert_seq == Some(cert_row.cert_seq) {
            None
        } else {
            Some(decoded_active_cert.clone().ok_or_else(|| {
                StorageError::new(StorageErrorKind::Corrupt, "missing active cert_blob")
            })?)
        };

        let requested_cert = match requested_cert_seq {
            None => None,
            Some(req_seq) if req_seq == cert_row.cert_seq => {
                let active_cert = decoded_active_cert.ok_or_else(|| {
                    StorageError::new(StorageErrorKind::Corrupt, "missing active cert_blob")
                })?;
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
            .transaction_sync_result(|sql| {
                let Some(cert_row) = sql.query_opt::<CertHeaderRow>(
                    "SELECT cert_seq, revoked_before_seq, cert_blob, max_batch_id \
                     FROM identity_cert WHERE only = 0",
                    vec![],
                )?
                else {
                    return Ok(Ok(None));
                };
                let Some(manifest_row) = sql.query_opt::<ManifestRow>(
                    "SELECT version, audience, account_id, cert_seq, manifest_seq, generation, \
                     issued_at, expires_at, spk_id, spk_ek, spk_sig, manifest_sig, \
                     manifest_blob FROM manifest WHERE only = 0",
                    vec![],
                )?
                else {
                    return Ok(Ok(None));
                };

                let (manifest, spk) = manifest_row.into_manifest_and_spk()?;
                let active = decode_cert_blob(&cert_row.cert_blob)?;
                let rows: Vec<ClaimTimestampRow> =
                    sql.query("SELECT claimed_at FROM claim_timestamps", vec![])?;
                let timestamps: Vec<_> = rows.into_iter().map(|r| r.claimed_at).collect();
                let window = match rules::claim(&active, &manifest, &timestamps, now_ms) {
                    Ok(w) => w,
                    Err(e) => return Ok(Err(e)),
                };
                sql.exec(
                    "DELETE FROM claim_timestamps WHERE claimed_at<=?",
                    params![window.cutoff]?,
                )?;
                let cert = (known_cert_seq != Some(cert_row.cert_seq)).then_some(active);
                let opk = if window.may_pop {
                    if let Some(leaf) = sql.query_opt::<OpkLeafRow>(
                        "SELECT batch_id, leaf_index, opk_id, opk_ek \
                         FROM opk_leaves ORDER BY batch_id ASC, leaf_index ASC LIMIT 1",
                        vec![],
                    )? {
                        let Some(batch_row) = sql.query_opt::<OpkBatchRow>(
                            "SELECT leaf_count, merkle_root, batch_sig, leaf_hashes \
                             FROM opk_batches \
                             WHERE batch_id = ? AND batch_sig IS NOT NULL AND leaf_hashes IS NOT NULL",
                            params![leaf.batch_id]?,
                        )?
                        else {
                            return Ok(Err(StorageError::new(
                                StorageErrorKind::Corrupt,
                                "opk leaf references missing or exhausted batch",
                            )));
                        };

                        let leaf_hashes = match batch_row.decode_leaf_hashes() {
                            Ok(hashes) => hashes,
                            Err(err) => {
                                return Ok(Err(StorageError::new(
                                    StorageErrorKind::Corrupt,
                                    err.to_string(),
                                )));
                            }
                        };
                        let merkle_root = match fixed_blob(batch_row.merkle_root, "merkle_root") {
                            Ok(root) => root,
                            Err(err) => {
                                return Ok(Err(StorageError::new(
                                    StorageErrorKind::Corrupt,
                                    err.to_string(),
                                )));
                            }
                        };
                        let opk_id = match fixed_blob(leaf.opk_id, "opk_id") {
                            Ok(id) => id,
                            Err(err) => {
                                return Ok(Err(StorageError::new(
                                    StorageErrorKind::Corrupt,
                                    err.to_string(),
                                )));
                            }
                        };
                        let batch_sig = match OpSignature::from_slice(&batch_row.batch_sig) {
                            Ok(sig) => sig,
                            Err(_) => {
                                return Ok(Err(StorageError::new(
                                    StorageErrorKind::Corrupt,
                                    "corrupt stored batch_sig length",
                                )));
                            }
                        };
                        let (derived_opk_id, derived_leaf_hash) =
                            match pq_identity::opk_leaf_hash_from_ek(leaf.leaf_index, &leaf.opk_ek)
                            {
                                Ok(pair) => pair,
                                Err(err) => {
                                    return Ok(Err(StorageError::new(
                                        StorageErrorKind::Corrupt,
                                        format!("corrupt stored opk leaf ek: {err}"),
                                    )));
                                }
                            };
                        if derived_opk_id != opk_id
                            || leaf_hashes.get(leaf.leaf_index as usize) != Some(&derived_leaf_hash)
                        {
                            return Ok(Err(StorageError::new(
                                StorageErrorKind::Corrupt,
                                "stored opk leaf does not match batch leaf hash or opk_id",
                            )));
                        }
                        let tree = match OpkMerkleTree::from_leaf_hashes(leaf_hashes) {
                            Ok(tree) => tree,
                            Err(err) => {
                                return Ok(Err(StorageError::new(
                                    StorageErrorKind::Corrupt,
                                    format!("corrupt opk_batches tree: {err}"),
                                )));
                            }
                        };
                        if tree.root() != merkle_root {
                            return Ok(Err(StorageError::new(
                                StorageErrorKind::Corrupt,
                                "stored opk_batches merkle_root mismatch",
                            )));
                        }
                        let merkle_proof = match tree.proof(leaf.leaf_index) {
                            Ok(proof) => proof,
                            Err(err) => {
                                return Ok(Err(StorageError::new(
                                    StorageErrorKind::Corrupt,
                                    format!("corrupt opk leaf_index: {err}"),
                                )));
                            }
                        };

                        sql.exec(
                            "DELETE FROM opk_leaves WHERE batch_id = ? AND leaf_index = ?",
                            params![leaf.batch_id, leaf.leaf_index]?,
                        )?;
                        let remaining: CountRow = sql.query_one(
                            "SELECT count(*) AS count FROM opk_leaves WHERE batch_id = ?",
                            params![leaf.batch_id]?,
                        )?;
                        if remaining.count == 0 {
                            // Retain the descriptor for rotations racing this final pop.
                            sql.exec(
                                "UPDATE opk_batches SET batch_sig = NULL, leaf_hashes = NULL WHERE batch_id = ?",
                                params![leaf.batch_id]?,
                            )?;
                        }
                        sql.exec(
                            "INSERT INTO claim_timestamps(claimed_at) VALUES (?)",
                            params![now_ms]?,
                        )?;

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

                Ok(Ok(Some(ClaimedBundleV3 {
                    account_id,
                    cert,
                    cert_seq: cert_row.cert_seq,
                    revoked_before_seq: cert_row.revoked_before_seq,
                    manifest,
                    spk,
                    opk,
                })))
            })
            .map_err(sql_err)?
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

        let cutoff = now_ms.saturating_sub(INBOX_TTL_MS);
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
                        let legacy_hash = legacy_v7_initial_v3_payload_hash(&message);
                        if bool::from(acked.payload_hash.as_ref().ct_eq(legacy_hash.as_slice())) {
                            sql.exec(
                                "UPDATE acked_initial_v3 SET payload_hash = ? \
                                 WHERE sender_account_id = ? AND handshake_id = ?",
                                params![
                                    payload_hash.as_slice(),
                                    message.sender_account_id.as_bytes().as_slice(),
                                    message.handshake_id.as_slice()
                                ]?,
                            )?;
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

                    // Check evicted unexpired ACK tombstones strictly BEFORE SPK retention & inbox
                    // capacity checks so an evicted ACK retry targeting a current or retired SPK
                    // receives `InboxFull` backpressure instead of being re-inserted or misclassified
                    // as `StaleVersion`, while unrelated initials to retired SPKs still return
                    // `StaleVersion`.
                    let evicted_ring = match load_live_evicted_ring(sql, now_ms)? {
                        Ok(ring) => ring,
                        Err(err) => return Ok(Err(err)),
                    };
                    if evicted_ring.should_reject(&message.sender_account_id, &message.handshake_id)
                    {
                        return Ok(Ok((InitialDispositionV3::InboxFull, false)));
                    }

                    let spk_retained = retained.spk_id.as_ref() == message.spk_id.as_slice()
                        || retained
                            .prev_spk_id
                            .as_ref()
                            .is_some_and(|prev| prev.as_ref() == message.spk_id.as_slice());
                    if !spk_retained {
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
                    sql.exec(
                        "UPDATE inbox_v3 SET byte_len=? WHERE id=?",
                        params![message.listed_len(inserted.id, now_ms), inserted.id]?,
                    )?;
                    Ok(Ok((
                        InitialDispositionV3::Added {
                            id: inserted.id,
                            enqueued_at: now_ms,
                        },
                        true,
                    )))
                },
            )
            .map_err(sql_err)?
    }

    /// Selects pending unexpired initial messages strictly within `min(max_bytes, 1 MiB)` encoded
    /// response bytes, validating every selected row inside the transaction BEFORE committing
    /// `listed = 1`.
    pub(super) fn list_initial_messages_v3(
        &self,
        recipient: AccountId,
        after_id: u64,
        max_bytes: u64,
        now_ms: u64,
    ) -> StorageResult<InitialMessagePageV3> {
        check_safe_int(after_id)?;
        check_positive_safe_int(now_ms)?;
        if max_bytes < MIN_LIST_INITIAL_BYTES as u64 {
            return Err(StorageErrorKind::InvalidArgument.into());
        }
        if !self.has_tables().map_err(sql_err)? {
            return Ok(InitialMessagePageV3::default());
        }

        let cutoff = now_ms.saturating_sub(INBOX_TTL_MS);
        let budget = max_bytes.min(MAX_LIST_INITIAL_BYTES as u64);

        self.sql
            .transaction_sync_result(|sql| -> WorkerResult<StorageResult<InitialMessagePageV3>> {
                sql.exec(
                    "DELETE FROM inbox_v3 WHERE enqueued_at <= ?",
                    params![cutoff]?,
                )?;
                // Step 1: lightweight metadata query (zero blob materialization) to determine the
                // exact prefix fitting strictly within `budget`.
                let metas: Vec<InboxMetaRow> = sql.query(
                    "SELECT id, byte_len FROM inbox_v3 \
                     WHERE id > ? AND enqueued_at > ? \
                     ORDER BY id",
                    params![after_id, cutoff]?,
                )?;
                if metas.is_empty() {
                    return Ok(Ok(InitialMessagePageV3::default()));
                }

                let mut selected_count = 0usize;
                let mut used_bytes = 0u64;
                let mut last_selected_id = 0u64;
                for (index, meta) in metas.iter().enumerate() {
                    let has_more_overhead = 2 * u64::from(index + 1 < metas.len());
                    if let Some(next_bytes) = used_bytes.checked_add(meta.byte_len)
                        && next_bytes
                            .checked_add(has_more_overhead)
                            .is_some_and(|total| total <= budget)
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
                    let Some(required_bytes) = u32::try_from(metas[0].byte_len)
                        .ok()
                        .and_then(|n| n.checked_add(2 * u32::from(metas.len() > 1)))
                    else {
                        return Ok(Err(StorageError::new(
                            StorageErrorKind::Corrupt,
                            "stored inbox byte_len overflow",
                        )));
                    };
                    return Ok(Ok(InitialMessagePageV3 {
                        messages: Vec::new(),
                        has_more,
                        required_bytes,
                    }));
                }

                // Step 2: materialize, convert, and validate ONLY the selected prefix BEFORE
                // marking those rows `listed = 1`, so corrupt persisted rows roll back cleanly.
                let rows: Vec<InboxRow> = sql.query(
                    "SELECT id, enqueued_at, version, sender_account_id, handshake_id, \
                     manifest_digest, spk_id, ct_spk, opk_id, ct_opk, ek_a1, first_header, \
                     first_content, byte_len \
                     FROM inbox_v3 \
                     WHERE id > ? AND id <= ? AND enqueued_at > ? \
                     ORDER BY id",
                    params![after_id, last_selected_id, cutoff]?,
                )?;
                let mut messages = Vec::with_capacity(rows.len());
                for row in rows {
                    let stored = match row.into_stored(recipient) {
                        Ok(msg) => msg,
                        Err(e) => {
                            return Ok(Err(StorageError::new(
                                StorageErrorKind::Corrupt,
                                e.to_string(),
                            )));
                        }
                    };
                    if let Err(err) = stored.validate_committed() {
                        return Ok(Err(StorageError::new(
                            StorageErrorKind::Corrupt,
                            format!("corrupt persisted inbox row: {err}"),
                        )));
                    }
                    messages.push(stored);
                }

                sql.exec(
                    "UPDATE inbox_v3 SET listed = 1 \
                     WHERE id > ? AND id <= ? AND enqueued_at > ?",
                    params![after_id, last_selected_id, cutoff]?,
                )?;
                Ok(Ok(InitialMessagePageV3 {
                    messages,
                    has_more,
                    required_bytes: 0,
                }))
            })
            .map_err(sql_err)?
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
        let inbox_cutoff = now_ms.saturating_sub(INBOX_TTL_MS);
        let expires_at = now_ms
            .saturating_add(ACKED_INITIAL_TOMBSTONE_TTL_MS)
            .min(MAX_SAFE_INTEGER);

        self.sql
            .transaction_sync_result(|sql| -> WorkerResult<StorageResult<u64>> {
                // Prune expired pending inbox rows BEFORE acknowledging so ACK behavior at or
                // past `INBOX_TTL_MS` never depends on whether list/alarm ran first and never
                // creates fresh tombstones for already-expired messages.
                sql.exec(
                    "DELETE FROM inbox_v3 WHERE enqueued_at <= ?",
                    params![inbox_cutoff]?,
                )?;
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
                if !deleted.is_empty()
                    && let Err(err) = enforce_acked_initial_cap_sql(sql, now_ms)?
                {
                    return Ok(Err(err));
                }
                Ok(Ok(deleted.len() as u64))
            })
            .map_err(sql_err)?
    }

    pub(super) fn handshake_snapshot_v3(&self, now_ms: u64) -> StorageResult<HandshakeSnapshotV3> {
        check_positive_safe_int(now_ms)?;
        if !self.has_tables().map_err(sql_err)? {
            return Ok(HandshakeSnapshotV3::default());
        }
        let Some(cert) = self
            .sql
            .query_opt::<CertMetaRow>(
                "SELECT cert_seq, revoked_before_seq, max_batch_id \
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
                 issued_at, expires_at, spk_id, spk_ek, spk_sig, manifest_sig, \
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
            .query_one(
                "SELECT count(*) AS count FROM opk_batches WHERE batch_sig IS NOT NULL",
                vec![],
            )
            .map_err(sql_err)?;
        let remaining_opks: CountRow = self
            .sql
            .query_one("SELECT count(*) AS count FROM opk_leaves", vec![])
            .map_err(sql_err)?;
        let inbox_cutoff = now_ms.saturating_sub(INBOX_TTL_MS);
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
    use pq_identity::{MAX_OPK_BATCH_SIZE, ML_KEM_1024_EK_LENGTH};
    use storage::{
        OpkBatchInputV3, OpkLeafInputV3, SpkPublishV3, StoredCapabilityManifestV3,
        V3_PROTOCOL_VERSION,
    };

    mod parity;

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
        let mut ik_kem_pk = vec![op_tag & 0x0F; pq_identity::IK_KEM_PUBLIC_KEY_LENGTH];
        ik_kem_pk[0] = op_tag & 0x0F;
        ik_kem_pk[1] = (cert_seq & 0x0F) as u8;
        let sig = vec![op_tag.wrapping_add(0x40); ROOT_SIGNATURE_LENGTH];
        DelegationCert::from_raw_parts(
            V3_PROTOCOL_VERSION,
            root_pk.as_bytes(),
            &op_pk,
            &ik_kem_pk,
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
                    mutation: storage::testing::test_mutation(0, 0, 0),
                    cert: cert1.clone(),
                    manifest: manifest1,
                    spk_update: SpkPublishV3::Install {
                        spk: spk1,
                        initial_opk_batch: Some(batch64.clone()),
                    },
                    compromise_revoke: false,
                    notify_key: [0xA1; 32].into(),
                    timestamp: now,
                },
                now,
            )
            .unwrap();
        assert!(
            matches!(commit, PublishV3Status::Stored(receipt) if receipt.notify_key_gen == 1 && receipt.cert_digest.as_ref() == cert1.cert_digest())
        );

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
                        mutation: storage::testing::test_mutation(1, 1, 1),
                        cert_seq: 1,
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
                    mutation: storage::testing::test_mutation(0, 0, 0),
                    cert: cert1.clone(),
                    manifest: test_manifest(bob, 1, 1, &spk1, now, 0x41),
                    spk_update: SpkPublishV3::Install {
                        spk: spk1.clone(),
                        initial_opk_batch: Some(batch1.clone()),
                    },
                    compromise_revoke: false,
                    notify_key: [0xA1; 32].into(),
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
                    mutation: storage::testing::test_mutation(1, 1, 1),
                    cert: cert2.clone(),
                    manifest: test_manifest(bob, 2, 2, &spk1, rot1, 0x42),
                    spk_update: SpkPublishV3::KeepAndResign {
                        spk_sig: test_op_sig(0x72),
                        batch_resignatures: vec![OpkBatchResignV3 {
                            generation: 1,
                            leaf_count: batch1.leaves.len() as u32,
                            batch_id: 1,
                            merkle_root: batch1.merkle_root,
                            batch_sig: test_op_sig(0x82),
                        }],
                    },
                    compromise_revoke: false,
                    notify_key: [0xA2; 32].into(),
                    timestamp: rot1,
                },
                rot1,
            )
            .unwrap();
        assert!(
            matches!(commit2, PublishV3Status::Stored(receipt) if receipt.notify_key_gen == 2 && receipt.cert_digest.as_ref() == cert2.cert_digest())
        );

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
                    mutation: storage::testing::test_mutation(2, 2, 1),
                    cert: cert3.clone(),
                    manifest: test_manifest(bob, 3, 3, &spk1, rot2, 0x43),
                    spk_update: SpkPublishV3::KeepAndResign {
                        spk_sig: test_op_sig(0x73),
                        batch_resignatures: vec![OpkBatchResignV3 {
                            generation: 1,
                            leaf_count: batch1.leaves.len() as u32,
                            batch_id: 1,
                            merkle_root: batch1.merkle_root,
                            batch_sig: test_op_sig(0x83),
                        }],
                    },
                    compromise_revoke: true,
                    notify_key: [0xA3; 32].into(),
                    timestamp: rot2,
                },
                rot2,
            )
            .unwrap();
        assert!(
            matches!(commit3, PublishV3Status::Stored(receipt) if receipt.notify_key_gen == 3 && receipt.cert_digest.as_ref() == cert3.cert_digest())
        );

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
                    mutation: storage::testing::test_mutation(0, 0, 0),
                    cert: cert1.clone(),
                    manifest: test_manifest(bob, 1, 1, &spk1, now, 0x41),
                    spk_update: SpkPublishV3::Install {
                        spk: spk1.clone(),
                        initial_opk_batch: None,
                    },
                    compromise_revoke: false,
                    notify_key: [0xA1; 32].into(),
                    timestamp: now,
                },
                now,
            )
            .unwrap();

        let msg1 = test_initial(alice, bob, spk1.spk_id, 0x81, 4_000);
        let msg2 = test_initial(alice, bob, spk1.spk_id, 0x82, 4_000);
        let msg1_len = u64::from(msg1.listed_len(1, now)) + 2;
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
                    mutation: storage::testing::test_mutation(1, 1, 0),
                    cert: cert1.clone(),
                    manifest: test_manifest(bob, 1, 2, &spk2, now + 300, 0x42),
                    spk_update: SpkPublishV3::Install {
                        spk: spk2,
                        initial_opk_batch: None,
                    },
                    compromise_revoke: false,
                    notify_key: [0xA2; 32].into(),
                    timestamp: now + 300,
                },
                now + 300,
            )
            .unwrap();
        store
            .publish_v3(
                PublishV3Record {
                    mutation: storage::testing::test_mutation(1, 2, 0),
                    cert: cert1.clone(),
                    manifest: test_manifest(bob, 1, 3, &spk3, now + 400, 0x43),
                    spk_update: SpkPublishV3::Install {
                        spk: spk3,
                        initial_opk_batch: None,
                    },
                    compromise_revoke: false,
                    notify_key: [0xA3; 32].into(),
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

    #[test]
    fn list_initial_enforces_min_budget_and_rolls_back_listed_flag_on_corrupt_row() {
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
                    mutation: storage::testing::test_mutation(0, 0, 0),
                    cert: cert1,
                    manifest: test_manifest(bob, 1, 1, &spk1, now, 0x41),
                    spk_update: SpkPublishV3::Install {
                        spk: spk1.clone(),
                        initial_opk_batch: None,
                    },
                    compromise_revoke: false,
                    notify_key: [0xA1; 32].into(),
                    timestamp: now,
                },
                now,
            )
            .unwrap();

        // Budget below MIN_LIST_INITIAL_BYTES (6) rejected cleanly.
        for bad in 0..MIN_LIST_INITIAL_BYTES as u64 {
            assert_eq!(
                store
                    .list_initial_messages_v3(bob, 0, bad, now)
                    .unwrap_err()
                    .kind(),
                StorageErrorKind::InvalidArgument
            );
        }

        let msg1 = test_initial(alice, bob, spk1.spk_id, 0x91, 64);
        let msg2 = test_initial(alice, bob, spk1.spk_id, 0x92, 64);
        let (InitialDispositionV3::Added { id: id1, .. }, true) =
            store.store_initial_v3(msg1, 10, now).unwrap()
        else {
            panic!("msg1");
        };
        let (InitialDispositionV3::Added { id: id2, .. }, true) =
            store.store_initial_v3(msg2, 10, now + 1).unwrap()
        else {
            panic!("msg2");
        };

        // Corrupt row 2's first_header to empty so `validate_committed()` fails inside the listing tx.
        env.sql
            .exec(
                "UPDATE inbox_v3 SET first_header = x'' WHERE id = ?",
                params![id2].unwrap(),
            )
            .unwrap();

        assert_eq!(
            store
                .list_initial_messages_v3(bob, 0, MAX_LIST_INITIAL_BYTES as u64, now + 10)
                .unwrap_err()
                .kind(),
            StorageErrorKind::Corrupt
        );
        // Row 1 MUST NOT have been marked `listed = 1`!
        let listed_count: CountRow = env
            .sql
            .query_one(
                "SELECT count(*) AS count FROM inbox_v3 WHERE id = ? AND listed = 1",
                params![id1].unwrap(),
            )
            .unwrap();
        assert_eq!(listed_count.count, 0);
    }

    #[test]
    fn ack_initial_prunes_expired_inbox_rows_before_deleting_and_creating_tombstones() {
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
                    mutation: storage::testing::test_mutation(0, 0, 0),
                    cert: cert1,
                    manifest: test_manifest(bob, 1, 1, &spk1, now, 0x41),
                    spk_update: SpkPublishV3::Install {
                        spk: spk1.clone(),
                        initial_opk_batch: None,
                    },
                    compromise_revoke: false,
                    notify_key: [0xA1; 32].into(),
                    timestamp: now,
                },
                now,
            )
            .unwrap();

        let msg = test_initial(alice, bob, spk1.spk_id, 0xA5, 64);
        let (InitialDispositionV3::Added { id, .. }, true) =
            store.store_initial_v3(msg, 10, now).unwrap()
        else {
            panic!("expected added");
        };

        // At exactly `now + INBOX_TTL_MS`, direct ACK (without a prior list/alarm) MUST prune
        // the expired inbox row, return 0 deleted, and insert 0 ACK tombstones.
        assert_eq!(
            store
                .ack_initial_messages_v3(&[id], now + INBOX_TTL_MS)
                .unwrap(),
            0
        );
        let tombstones: CountRow = env
            .sql
            .query_one("SELECT count(*) AS count FROM acked_initial_v3", vec![])
            .unwrap();
        assert_eq!(tombstones.count, 0);
    }

    #[test]
    fn evicted_initial_ack_buckets_persist_across_cold_restarts_and_expire_independently() {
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
                    mutation: storage::testing::test_mutation(0, 0, 0),
                    cert: cert1.clone(),
                    manifest: test_manifest(bob, 1, 1, &spk1, now, 0x41),
                    spk_update: SpkPublishV3::Install {
                        spk: spk1.clone(),
                        initial_opk_batch: None,
                    },
                    compromise_revoke: false,
                    notify_key: [0xA1; 32].into(),
                    timestamp: now,
                },
                now,
            )
            .unwrap();

        // Store and ACK `evicted_msg` with the earliest expiry so it will be evicted first.
        let evicted_msg = test_initial(alice, bob, spk1.spk_id, 0x10, 64);
        let (InitialDispositionV3::Added { id: evicted_id, .. }, true) = store
            .store_initial_v3(evicted_msg.clone(), 10, now)
            .unwrap()
        else {
            panic!("evicted_msg added");
        };
        assert_eq!(
            store.ack_initial_messages_v3(&[evicted_id], now).unwrap(),
            1
        );
        let evicted_expiry = now + ACKED_INITIAL_TOMBSTONE_TTL_MS;

        // Seed 4,095 newer tombstones directly so ACKing 1 more pushes total to 4,097 and evicts
        // `evicted_msg` into `evicted_initial_buckets_v3`.
        env.sql
            .transaction_sync(|sql| {
                for i in 1..MAX_ACKED_INITIAL_TOMBSTONES {
                    let mut hid = [0u8; 32];
                    hid[..4].copy_from_slice(&(i as u32).to_be_bytes());
                    sql.exec(
                        "INSERT INTO acked_initial_v3 \
                         (sender_account_id, handshake_id, id, enqueued_at, payload_hash, expires_at) \
                         VALUES (?, ?, ?, ?, ?, ?)",
                        params![
                            alice.as_bytes().as_slice(),
                            hid.as_slice(),
                            (i + 10) as u64,
                            now + 1000,
                            [0x55u8; 64].as_slice(),
                            evicted_expiry + 10_000 + i as u64
                        ]?,
                    )?;
                }
                Ok(())
            })
            .unwrap();

        let trigger_msg = test_initial(alice, bob, spk1.spk_id, 0x20, 64);
        let (InitialDispositionV3::Added { id: trigger_id, .. }, true) = store
            .store_initial_v3(trigger_msg, 10, now + 2_000)
            .unwrap()
        else {
            panic!("trigger added");
        };
        assert_eq!(
            store
                .ack_initial_messages_v3(&[trigger_id], now + 2_000)
                .unwrap(),
            1
        );

        // Simulate a cold DO restart (`SchemaCache::default()`).
        let cold_cache = crate::objects::identity::SchemaCache::default();
        let cold = env.store_with_cache(&cold_cache);

        // Retry of the evicted ACK targeting the STILL-ACTIVE SPK MUST return InboxFull (not Added!).
        assert_eq!(
            cold.store_initial_v3(evicted_msg, 10, now + 3_000).unwrap(),
            (InitialDispositionV3::InboxFull, false)
        );

        // Unrelated initial targeting a RETIRED SPK still returns StaleVersion (no false InboxFull!).
        let retired_spk = test_spk(99, 0x99, 0x98);
        let unrelated_retired = test_initial(alice, bob, retired_spk.spk_id, 0x30, 64);
        assert_eq!(
            cold.store_initial_v3(unrelated_retired, 10, now + 3_000)
                .unwrap_err()
                .kind(),
            StorageErrorKind::StaleVersion
        );

        // Earliest alarm deadline tracks the persisted evicted bucket expiry.
        let earliest = cold.compute_earliest_deadline(None).unwrap();
        assert_eq!(earliest, Some(evicted_expiry));

        // After bucket expiry, alarm cleanup removes the bucket cleanly.
        cold.expire_messages_and_initials(evicted_expiry).unwrap();
        let remaining_buckets: CountRow = env
            .sql
            .query_one(
                "SELECT count(*) AS count FROM evicted_initial_buckets_v3",
                vec![],
            )
            .unwrap();
        assert_eq!(remaining_buckets.count, 0);
    }

    #[test]
    fn legacy_v7_acked_initial_retry_upgrades_digest_without_extending_expiry() {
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
                    mutation: storage::testing::test_mutation(0, 0, 0),
                    cert: cert1,
                    manifest: test_manifest(bob, 1, 1, &spk1, now, 0x41),
                    spk_update: SpkPublishV3::Install {
                        spk: spk1.clone(),
                        initial_opk_batch: None,
                    },
                    compromise_revoke: false,
                    notify_key: [0xA1; 32].into(),
                    timestamp: now,
                },
                now,
            )
            .unwrap();

        let mut msg_with_opk = test_initial(alice, bob, spk1.spk_id, 0x61, 48);
        let ct_opk = Bytes::from(vec![0x62; ML_KEM_1024_CT_LENGTH]);
        msg_with_opk.handshake_id =
            compute_handshake_id(&msg_with_opk.ct_spk, Some(&ct_opk)).unwrap();
        msg_with_opk.opk_id = Some([0x63; 64]);
        msg_with_opk.ct_opk = Some(ct_opk);

        let msg_no_opk = test_initial(alice, bob, spk1.spk_id, 0x71, 48);

        for (idx, msg) in [msg_no_opk, msg_with_opk].into_iter().enumerate() {
            let legacy_hash = legacy_v7_initial_v3_payload_hash(&msg);
            let canonical_hash = initial_v3_payload_hash(&msg);
            assert_ne!(legacy_hash, canonical_hash);
            let original_id = 100 + idx as u64;
            let original_enqueued = now - 5_000;
            let original_expiry = now + 500_000;
            env.sql
                .exec(
                    "INSERT INTO acked_initial_v3 \
                     (sender_account_id, handshake_id, id, enqueued_at, payload_hash, expires_at) \
                     VALUES (?, ?, ?, ?, ?, ?)",
                    params![
                        msg.sender_account_id.as_bytes().as_slice(),
                        msg.handshake_id.as_slice(),
                        original_id,
                        original_enqueued,
                        legacy_hash.as_slice(),
                        original_expiry
                    ]
                    .unwrap(),
                )
                .unwrap();

            // Mutated body with same `(sender, handshake_id)` must still be rejected.
            let mut mutated = msg.clone();
            mutated.first_content = Bytes::from(vec![0xFF; 48]);
            assert_eq!(
                store
                    .store_initial_v3(mutated, 10, now + 10)
                    .unwrap_err()
                    .kind(),
                StorageErrorKind::InvalidArgument
            );

            // Exact retry matches legacy v7 digest, upgrades stored digest in place, and preserves `expires_at`.
            assert_eq!(
                store.store_initial_v3(msg.clone(), 10, now + 20).unwrap(),
                (
                    InitialDispositionV3::Added {
                        id: original_id,
                        enqueued_at: original_enqueued,
                    },
                    false
                )
            );
            #[derive(serde::Deserialize)]
            struct AckDigestRow {
                payload_hash: crate::objects::sql::Blob,
                expires_at: u64,
            }
            let upgraded: AckDigestRow = env
                .sql
                .query_one(
                    "SELECT payload_hash, expires_at FROM acked_initial_v3 \
                     WHERE sender_account_id = ? AND handshake_id = ?",
                    params![
                        msg.sender_account_id.as_bytes().as_slice(),
                        msg.handshake_id.as_slice()
                    ]
                    .unwrap(),
                )
                .unwrap();
            assert_eq!(upgraded.payload_hash.as_ref(), canonical_hash.as_slice());
            assert_eq!(upgraded.expires_at, original_expiry);

            // Subsequent retry hits the upgraded canonical digest.
            assert_eq!(
                store.store_initial_v3(msg, 10, now + 30).unwrap(),
                (
                    InitialDispositionV3::Added {
                        id: original_id,
                        enqueued_at: original_enqueued,
                    },
                    false
                )
            );
        }
    }

    #[test]
    fn claim_bundle_v3_rejects_corrupt_opk_leaf_or_root_and_rolls_back_atomically() {
        for tamper_case in ["opk_ek", "opk_id", "merkle_root"] {
            let env = TestIdentity::new(INBOX_TTL_MS);
            let store = env.store();
            let now = 1_750_000_000_000;
            let bob_root = test_root_pk(0x04);
            let bob = bob_root.account_id();
            let cert1 = test_cert(bob_root, 0x11, 1, now, now + DEFAULT_CERT_TTL_MS);
            let spk1 = test_spk(1, 0x21, 0x31);
            let batch1 = test_opk_batch(1, 1, 1, 0x51, 0x61);

            store
                .publish_v3(
                    PublishV3Record {
                        mutation: storage::testing::test_mutation(0, 0, 0),
                        cert: cert1,
                        manifest: test_manifest(bob, 1, 1, &spk1, now, 0x41),
                        spk_update: SpkPublishV3::Install {
                            spk: spk1,
                            initial_opk_batch: Some(batch1.clone()),
                        },
                        compromise_revoke: false,
                        notify_key: [0xA1; 32].into(),
                        timestamp: now,
                    },
                    now,
                )
                .unwrap();

            match tamper_case {
                "opk_ek" => {
                    let mut bad_ek = batch1.leaves[0].opk_ek.to_vec();
                    bad_ek[0] ^= 0xFF;
                    env.sql
                        .exec(
                            "UPDATE opk_leaves SET opk_ek = ? WHERE batch_id = 1 AND leaf_index = 0",
                            params![bad_ek.as_slice()].unwrap(),
                        )
                        .unwrap();
                }
                "opk_id" => {
                    let mut bad_id = batch1.leaves[0].opk_id;
                    bad_id[0] ^= 0xFF;
                    env.sql
                        .exec(
                            "UPDATE opk_leaves SET opk_id = ? WHERE batch_id = 1 AND leaf_index = 0",
                            params![bad_id.as_slice()].unwrap(),
                        )
                        .unwrap();
                }
                "merkle_root" => {
                    let mut bad_root = batch1.merkle_root;
                    bad_root[0] ^= 0xFF;
                    env.sql
                        .exec(
                            "UPDATE opk_batches SET batch_sig = batch_sig WHERE batch_id = 1",
                            vec![],
                        )
                        .unwrap();
                    env.sql
                        .exec_batch("DROP TRIGGER opk_batch_descriptor_immutable;")
                        .unwrap();
                    env.sql
                        .exec(
                            "UPDATE opk_batches SET merkle_root = ? WHERE batch_id = 1",
                            params![bad_root.as_slice()].unwrap(),
                        )
                        .unwrap();
                }
                _ => unreachable!(),
            }

            let err = store.claim_bundle_v3(bob, Some(1), now + 10).unwrap_err();
            assert_eq!(
                err.kind(),
                StorageErrorKind::Corrupt,
                "tamper case {tamper_case} must return Corrupt"
            );

            // Leaf, live batch, and claim_timestamps MUST remain completely untouched.
            let leaves: CountRow = env
                .sql
                .query_one("SELECT count(*) AS count FROM opk_leaves", vec![])
                .unwrap();
            let live_batches: CountRow = env
                .sql
                .query_one(
                    "SELECT count(*) AS count FROM opk_batches WHERE batch_sig IS NOT NULL",
                    vec![],
                )
                .unwrap();
            let claims: CountRow = env
                .sql
                .query_one("SELECT count(*) AS count FROM claim_timestamps", vec![])
                .unwrap();
            assert_eq!(leaves.count, 1, "{tamper_case} must not delete leaf");
            assert_eq!(
                live_batches.count, 1,
                "{tamper_case} must not exhaust batch"
            );
            assert_eq!(
                claims.count, 0,
                "{tamper_case} must not record claim timestamp"
            );
        }
    }

    #[test]
    fn publish_v3_preserves_storage_error_kind_when_receipt_construction_fails() {
        let env = TestIdentity::new(INBOX_TTL_MS);
        let store = env.store();
        let now = 1_750_000_000_000;
        let bob_root = test_root_pk(0x05);
        let bob = bob_root.account_id();
        let cert1 = test_cert(bob_root, 0x11, 1, now, now + DEFAULT_CERT_TTL_MS);
        let spk1 = test_spk(1, 0x21, 0x31);
        let mut manifest = test_manifest(bob, 1, 1, &spk1, now, 0x41);
        manifest.audience = String::new(); // Causes `ManifestBody::digest()` -> InvalidArgument.

        let err = store
            .publish_v3(
                PublishV3Record {
                    mutation: storage::testing::test_mutation(0, 0, 0),
                    cert: cert1,
                    manifest,
                    spk_update: SpkPublishV3::Install {
                        spk: spk1,
                        initial_opk_batch: None,
                    },
                    compromise_revoke: false,
                    notify_key: [0xA1; 32].into(),
                    timestamp: now,
                },
                now,
            )
            .unwrap_err();
        assert_eq!(err.kind(), StorageErrorKind::InvalidArgument);
        assert!(!store.has_tables().unwrap());
    }
}
