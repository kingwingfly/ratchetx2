//! The object of an attachment: how many chunks it has, the hashes of its two tokens, and which
//! chunks were put, while its chunks are R2 objects named `v2/attachments/<id>/<index>`. An alarm
//! deletes it, chunks first, once `FILE_RETENTION_DAYS` old, as deleting it does.

use serde::Deserialize;
use storage::{MAX_SAFE_INTEGER, StoredAttachment};
use worker::{
    Date, DurableObject, Env, Error, Method, Request, Response, Result, State, console_error,
    durable_object,
};

use super::{
    AddAttachmentReply, AttachmentCall, MAX_ATTACHMENT_RPC_BYTES, NoteChunkReply, RETRY_ALARM,
    alarm_at, answer_rpc, decode, has_table, rpc,
    sql::{Blob, SqlExec, WorkerSql, params},
};

/// How long attachments are kept, unless the `FILE_RETENTION_DAYS` variable says: longer than
/// messages, as recipients may download them again, e.g. on a new device.
pub const DEFAULT_FILE_RETENTION_DAYS: u64 = 90;

/// Its table, a single row while it is kept.
const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS attachment (
    only INTEGER PRIMARY KEY CHECK (only = 0),
    id BLOB NOT NULL,
    chunks INTEGER NOT NULL CHECK (chunks > 0),
    -- SHA-256 of its upload token, and of its delete token.
    token_hash BLOB NOT NULL,
    delete_hash BLOB NOT NULL,
    -- The chunks put so far, chunk i as bit i: one put and gone from R2 since, as the bucket's
    -- lifecycle rules deleted it, expired, rather than is still to come.
    uploaded INTEGER NOT NULL DEFAULT 0 CHECK (uploaded >= 0),
    -- Being deleted: gone for every call, while its chunks go, see `AttachmentV2::delete`.
    deleting INTEGER NOT NULL DEFAULT 0,
    created_at INTEGER NOT NULL
);
";

/// Upper bound on chunks accepted for newly created attachments (far above the 50/53-chunk
/// protocol limits while preventing pathological storage rows).
pub(crate) const MAX_STORED_ATTACHMENT_CHUNKS: u32 = 10_000;
/// Maximum R2 `delete_multiple` batches (1,000 keys each) executed in a single DO invocation
/// before persisting progress and yielding to the retry alarm.
const MAX_R2_DELETE_BATCHES_PER_CALL: usize = 20;

/// Validates initial attachment metadata before allocating tables, alarms, or storage state.
pub(crate) fn valid_new_attachment(attachment: &StoredAttachment) -> bool {
    attachment.chunks > 0
        && attachment.chunks <= MAX_STORED_ATTACHMENT_CHUNKS
        && attachment.uploaded == 0
}

/// Decision for an [`AttachmentV2`] alarm invocation after inspecting durable metadata.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum AlarmAction {
    /// No `attachment` table exists (nothing allocated).
    None,
    /// An empty `attachment` table exists with zero rows (e.g. from an interrupted creation);
    /// wipe storage idempotently so no empty table lingers behind.
    CleanupEmpty,
    /// Attachment is already being deleted or has passed `created_at + retention_ms`.
    DeleteNow,
    /// Attachment is still live (e.g. early alarm delivery or increased retention); re-arm for
    /// the returned millisecond (`created_at + retention_ms + 1`).
    Reschedule(u64),
}

/// SQL-backed core of [`AttachmentV2`], parameterized over [`SqlExec`] and timestamps so native
/// SQLite tests can drive every query, constraint, bitmask, expiry, and deletion transition.
pub(crate) struct AttachmentStore<'a, S: SqlExec> {
    sql: &'a S,
    retention_ms: u64,
}

impl<'a, S: SqlExec> AttachmentStore<'a, S> {
    pub(crate) fn new(sql: &'a S, retention_ms: u64) -> Self {
        Self { sql, retention_ms }
    }

    fn expiry_cutoff(&self, now_ms: u64) -> u64 {
        now_ms.saturating_sub(self.retention_ms)
    }

    /// Load the stored attachment row. When `only_live` is `true`, hides rows being deleted or
    /// already past `FILE_RETENTION_DAYS` even if the expiry alarm has not run yet.
    fn load_row(&self, only_live: bool, now_ms: u64) -> Result<Option<AttachmentDbRow>> {
        if !has_table(self.sql, "attachment")? {
            return Ok(None);
        }
        if only_live {
            self.sql.query_opt(
                "SELECT id, chunks, token_hash, delete_hash, uploaded FROM attachment \
                 WHERE deleting = 0 AND created_at >= ?",
                params![self.expiry_cutoff(now_ms)]?,
            )
        } else {
            self.sql.query_opt(
                "SELECT id, chunks, token_hash, delete_hash, uploaded FROM attachment",
                vec![],
            )
        }
    }

    /// Read-only probe checking whether `attachment` metadata is valid and the single slot
    /// (`only = 0`) is unoccupied so the caller can arm the expiry alarm BEFORE allocating any
    /// SQLite table.
    ///
    /// Rejects invalid metadata (`chunks == 0` or `uploaded != 0`) and never creates storage.
    pub(crate) fn prepare_add(&self, attachment: &StoredAttachment) -> Result<AddAttachmentReply> {
        if !valid_new_attachment(attachment) {
            return Ok(AddAttachmentReply::InvalidArgument);
        }
        if !has_table(self.sql, "attachment")? {
            return Ok(AddAttachmentReply::Added);
        }
        let kept: CountRow = self
            .sql
            .query_one("SELECT count(*) AS count FROM attachment", vec![])?;
        if kept.count == 0 {
            Ok(AddAttachmentReply::Added)
        } else {
            Ok(AddAttachmentReply::AlreadyExists)
        }
    }

    /// Creates the `attachment` schema if absent and inserts the single attachment row (`only = 0`)
    /// atomically using `ON CONFLICT (only) DO NOTHING`. Called only after the expiry alarm has
    /// already been scheduled.
    pub(crate) fn insert_row(
        &self,
        attachment: &StoredAttachment,
        now_ms: u64,
    ) -> Result<AddAttachmentReply> {
        if !valid_new_attachment(attachment) {
            return Ok(AddAttachmentReply::InvalidArgument);
        }
        self.sql.transaction_sync(|sql| {
            sql.exec_batch(SCHEMA)?;
            let inserted: Option<OnlyRow> = sql.query_opt(
                "INSERT INTO attachment (only, id, chunks, token_hash, delete_hash, uploaded, created_at) \
                 VALUES (0, ?, ?, ?, ?, 0, ?) ON CONFLICT (only) DO NOTHING RETURNING only",
                params![
                    attachment.id.as_slice(),
                    attachment.chunks,
                    attachment.token_hash.as_slice(),
                    attachment.delete_hash.as_slice(),
                    now_ms
                ]?,
            )?;
            Ok(if inserted.is_some() {
                AddAttachmentReply::Added
            } else {
                AddAttachmentReply::AlreadyExists
            })
        })
    }

    /// The attachment, unless gone, being deleted, or expired.
    pub(crate) fn get(&self, now_ms: u64) -> Result<Option<StoredAttachment>> {
        self.load_row(true, now_ms)?
            .map(StoredAttachment::try_from)
            .transpose()
    }

    /// Evaluates what an alarm firing at `now_ms` should do: resume an in-progress deletion,
    /// delete an expired row (`created_at < now_ms - retention_ms`), or re-arm if still live.
    pub(crate) fn alarm_action(&self, now_ms: u64) -> Result<AlarmAction> {
        if !has_table(self.sql, "attachment")? {
            return Ok(AlarmAction::None);
        }
        let Some(row) = self.sql.query_opt::<AlarmStateRow>(
            "SELECT deleting, created_at FROM attachment WHERE only = 0",
            vec![],
        )?
        else {
            return Ok(AlarmAction::CleanupEmpty);
        };
        if row.deleting != 0 || row.created_at < self.expiry_cutoff(now_ms) {
            Ok(AlarmAction::DeleteNow)
        } else {
            let expire_at = row
                .created_at
                .saturating_add(self.retention_ms)
                .saturating_add(1);
            Ok(AlarmAction::Reschedule(expire_at))
        }
    }

    /// Atomically validates `index < chunks` against live attachment metadata and notes chunk
    /// `index` as uploaded, returning [`NoteChunkReply`] so callers distinguish missing/deleted
    /// attachments from out-of-range chunk indices.
    pub(crate) fn note(&self, index: u32, now_ms: u64) -> Result<NoteChunkReply> {
        if !has_table(self.sql, "attachment")? {
            return Ok(NoteChunkReply::NotFound);
        }
        let cutoff = self.expiry_cutoff(now_ms);
        self.sql.transaction_sync(|sql| {
            let Some(meta) = sql.query_opt::<ChunksRow>(
                "SELECT chunks FROM attachment WHERE deleting = 0 AND created_at >= ?",
                params![cutoff]?,
            )?
            else {
                return Ok(NoteChunkReply::NotFound);
            };
            if index >= meta.chunks {
                return Ok(NoteChunkReply::InvalidIndex);
            }
            let updated: Option<OnlyRow> = sql.query_opt(
                "UPDATE attachment SET uploaded = uploaded | ? \
                 WHERE deleting = 0 AND created_at >= ? AND ? < chunks RETURNING only",
                params![storage::uploaded_bit(index), cutoff, index]?,
            )?;
            Ok(if updated.is_some() {
                NoteChunkReply::Recorded
            } else {
                NoteChunkReply::NotFound
            })
        })
    }

    /// Read-only probe checking whether a row exists that should be deleted at `now_ms` without
    /// yet mutating `deleting = 1`, so callers can arm the durable retry alarm BEFORE hiding the
    /// attachment from clients.
    fn peek_delete(
        &self,
        only_if_incomplete: bool,
        now_ms: u64,
    ) -> Result<Option<AttachmentDbRow>> {
        let Some(attachment) = self.load_row(false, 0)? else {
            return Ok(None);
        };
        if only_if_incomplete && self.get(now_ms)?.is_some_and(|stored| stored.is_complete()) {
            return Ok(None);
        }
        Ok(Some(attachment))
    }

    /// Marks the attachment row as `deleting = 1` (if any row exists, including expired or
    /// previously-marked rows awaiting R2 retry) and returns the stored row for chunk deletion.
    ///
    /// When `only_if_incomplete` is `true`, an unexpired, non-deleting row whose chunks are all
    /// uploaded (`StoredAttachment::is_complete`) is preserved untouched and `Ok(None)` is returned.
    fn begin_delete(
        &self,
        only_if_incomplete: bool,
        now_ms: u64,
    ) -> Result<Option<AttachmentDbRow>> {
        let Some(attachment) = self.peek_delete(only_if_incomplete, now_ms)? else {
            return Ok(None);
        };
        self.sql
            .exec("UPDATE attachment SET deleting = 1", vec![])?;
        Ok(Some(attachment))
    }

    /// Persists top-down R2 deletion progress (`remaining_chunks > 0`) on a `deleting = 1` row so
    /// subsequent alarm retries resume from the remaining prefix rather than restarting from zero.
    pub(crate) fn record_delete_progress(&self, remaining_chunks: u32) -> Result<()> {
        if remaining_chunks == 0 {
            return Ok(());
        }
        self.sql.exec(
            "UPDATE attachment SET chunks = ? WHERE only = 0 AND deleting = 1",
            params![remaining_chunks]?,
        )
    }
}

#[durable_object]
pub struct AttachmentV2 {
    state: State,
    env: Env,
}

impl DurableObject for AttachmentV2 {
    fn new(state: State, env: Env) -> Self {
        Self { state, env }
    }

    async fn fetch(&self, mut request: Request) -> Result<Response> {
        if request.method() != Method::Post {
            return Response::error("method not allowed", 405);
        }
        let call = match decode(&mut request, MAX_ATTACHMENT_RPC_BYTES).await {
            Ok(call) => call,
            Err(err) => return err.into_response(),
        };
        match call {
            AttachmentCall::Add(req) => {
                answer_rpc::<rpc::AddAttachment>(self.add(&req.attachment).await)
            }
            AttachmentCall::Get(_) => answer_rpc::<rpc::GetAttachment>(self.get()),
            AttachmentCall::Note(req) => answer_rpc::<rpc::NoteChunk>(self.note(req.index)),
            AttachmentCall::Delete(_) => {
                answer_rpc::<rpc::DeleteAttachment>(self.delete(false).await.map(|_| ()))
            }
            AttachmentCall::DeleteIfIncomplete(_) => {
                answer_rpc::<rpc::DeleteAttachmentIfIncomplete>(self.delete(true).await)
            }
        }
    }

    async fn alarm(&self) -> Result<Response> {
        if let Err(e) = self.run_alarm().await {
            console_error!("attachment alarm failed, scheduling retry: {e}");
            let retry_at = Date::now().as_millis().saturating_add(RETRY_ALARM);
            if let Err(arm_err) = self.pull_alarm_earlier(retry_at).await {
                console_error!("cannot re-arm attachment alarm after error: {arm_err}");
                // Propagate failure so Cloudflare's automatic alarm retry fallback fires.
                return Err(e);
            }
        }
        Response::empty()
    }
}

impl AttachmentV2 {
    async fn pull_alarm_earlier(&self, target_ms: u64) -> Result<()> {
        let storage = self.state.storage();
        let existing = storage.get_alarm().await?;
        let should_update = existing.is_none_or(|current| {
            u64::try_from(current).map_or(true, |current_ms| current_ms > target_ms)
        });
        if should_update {
            storage.set_alarm(alarm_at(target_ms)).await?;
        }
        Ok(())
    }

    async fn run_alarm(&self) -> Result<()> {
        let now_ms = Date::now().as_millis();
        match self.with_store(|store| store.alarm_action(now_ms))? {
            AlarmAction::None => {}
            AlarmAction::CleanupEmpty => {
                let storage = self.state.storage();
                storage.delete_all().await?;
                if let Err(e) = storage.delete_alarm().await {
                    console_error!("cannot delete attachment alarm after empty cleanup: {e}");
                }
            }
            AlarmAction::Reschedule(at) => {
                self.state.storage().set_alarm(alarm_at(at)).await?;
            }
            AlarmAction::DeleteNow => {
                let _ = self.delete(false).await?;
            }
        }
        Ok(())
    }
    fn retention(&self) -> u64 {
        crate::millis(crate::period(
            &self.env,
            "FILE_RETENTION_DAYS",
            DEFAULT_FILE_RETENTION_DAYS,
        ))
    }

    fn with_store<T>(
        &self,
        f: impl FnOnce(AttachmentStore<'_, WorkerSql<'_>>) -> Result<T>,
    ) -> Result<T> {
        let sql = self.state.storage().sql();
        let worker_sql = WorkerSql(&self.state, &sql);
        f(AttachmentStore::new(&worker_sql, self.retention()))
    }

    /// Keep the attachment, unless kept already, and set its alarm: first, so that failing to
    /// set it keeps nothing, rather than an attachment that never expires. Its table is created
    /// here, and only here, see `has_table`.
    async fn add(&self, attachment: &StoredAttachment) -> Result<AddAttachmentReply> {
        match self.with_store(|store| store.prepare_add(attachment))? {
            AddAttachmentReply::Added => {}
            other => return Ok(other),
        }
        let created_at = Date::now().as_millis();
        let expire_at = created_at
            .saturating_add(self.retention())
            .saturating_add(1);
        self.state.storage().set_alarm(alarm_at(expire_at)).await?;
        self.with_store(|store| store.insert_row(attachment, created_at))
    }

    /// The attachment, unless gone, being deleted, or expired.
    fn get(&self) -> Result<Option<StoredAttachment>> {
        self.with_store(|store| store.get(Date::now().as_millis()))
    }

    /// Note chunk `index` as put, validating `index < chunks` and liveness atomically.
    fn note(&self, index: u32) -> Result<NoteChunkReply> {
        self.with_store(|store| store.note(index, Date::now().as_millis()))
    }

    /// Delete the attachment: gone for every call at once, then its chunks, then its row, so
    /// that a chunk put meanwhile, which finds it gone, is deleted by the Worker, and a failure
    /// leaves the row, rather than chunks no row names. If R2 fails, the alarm tries again
    /// later; the attachment is gone meanwhile.
    ///
    /// When `only_if_incomplete` is `true`, returns `Ok(false)` without deleting if the row is
    /// still live and every chunk has already been noted as uploaded.
    async fn delete(&self, only_if_incomplete: bool) -> Result<bool> {
        let now_ms = Date::now().as_millis();
        // Probe read-only FIRST and arm the durable early retry alarm BEFORE setting `deleting = 1`
        // so a failed alarm schedule never leaves an invisible row stuck waiting until 90-day expiry.
        let Some(candidate) =
            self.with_store(|store| store.peek_delete(only_if_incomplete, now_ms))?
        else {
            return Ok(false);
        };
        let _ = fixed_blob::<16>(candidate.id, "id")?;
        let retry_at = Date::now().as_millis().saturating_add(RETRY_ALARM);
        self.pull_alarm_earlier(retry_at).await?;

        // Re-check atomically (in case a concurrent chunk completed during `set_alarm`) and commit
        // `deleting = 1`.
        let Some(attachment) = self
            .with_store(|store| store.begin_delete(only_if_incomplete, Date::now().as_millis()))?
        else {
            return Ok(false);
        };
        let id = fixed_blob::<16>(attachment.id, "id")?;
        let storage = self.state.storage();
        let bucket = match self.env.bucket(crate::BUCKET) {
            Ok(bucket) => bucket,
            Err(e) => {
                console_error!("cannot resolve R2 bucket while deleting attachment: {e}");
                let next_retry = Date::now().as_millis().saturating_add(RETRY_ALARM);
                self.pull_alarm_earlier(next_retry).await?;
                return Ok(true);
            }
        };

        // Delete R2 keys top-down in bounded 1,000-key batches (capped per invocation) and persist
        // remaining chunk count after each non-final batch so retries resume without repeating work.
        let mut remaining = attachment.chunks;
        let mut batches_run = 0usize;
        while remaining > 0 {
            if batches_run >= MAX_R2_DELETE_BATCHES_PER_CALL {
                let next_retry = Date::now().as_millis().saturating_add(RETRY_ALARM);
                self.pull_alarm_earlier(next_retry).await?;
                return Ok(true);
            }
            let start = remaining.saturating_sub(crate::store::R2_DELETE_BATCH_SIZE);
            if let Err(e) =
                crate::store::delete_attachment_chunk_range(&bucket, &id, start, remaining).await
            {
                console_error!("cannot delete an attachment's chunks: {e}");
                let next_retry = Date::now().as_millis().saturating_add(RETRY_ALARM);
                self.pull_alarm_earlier(next_retry).await?;
                return Ok(true);
            }
            remaining = start;
            batches_run += 1;
            if remaining > 0
                && let Err(e) = self.with_store(|store| store.record_delete_progress(remaining))
            {
                console_error!("cannot persist attachment deletion progress: {e}");
            }
        }
        storage.delete_all().await?;
        if let Err(e) = storage.delete_alarm().await {
            console_error!("cannot delete attachment alarm after deleting storage: {e}");
        }
        Ok(true)
    }
}

#[derive(Deserialize)]
struct CountRow {
    count: u64,
}

#[derive(Deserialize)]
struct OnlyRow {
    #[allow(dead_code)]
    only: i64,
}

#[derive(Deserialize)]
struct ChunksRow {
    chunks: u32,
}

#[derive(Deserialize)]
struct AlarmStateRow {
    deleting: i64,
    created_at: u64,
}

#[derive(Debug, PartialEq, Eq, Deserialize)]
struct AttachmentDbRow {
    id: Blob,
    chunks: u32,
    token_hash: Blob,
    delete_hash: Blob,
    /// A 53-bit non-negative bitmask stored as a SQLite integer.
    uploaded: i64,
}

fn fixed_blob<const N: usize>(blob: Blob, name: &str) -> Result<[u8; N]> {
    blob.into_vec()
        .try_into()
        .map_err(|_| Error::RustError(format!("corrupt stored attachment {name} length")))
}

impl TryFrom<AttachmentDbRow> for StoredAttachment {
    type Error = Error;

    fn try_from(row: AttachmentDbRow) -> Result<Self> {
        if row.chunks == 0 {
            return Err(Error::RustError(
                "corrupt stored attachment chunks == 0".into(),
            ));
        }
        let uploaded = u64::try_from(row.uploaded)
            .ok()
            .filter(|&mask| mask <= MAX_SAFE_INTEGER)
            .ok_or_else(|| Error::RustError("corrupt stored attachment uploaded bitmask".into()))?;
        Ok(Self {
            id: fixed_blob(row.id, "id")?,
            chunks: row.chunks,
            token_hash: fixed_blob(row.token_hash, "token_hash")?,
            delete_hash: fixed_blob(row.delete_hash, "delete_hash")?,
            uploaded,
        })
    }
}

#[cfg(all(test, not(target_arch = "wasm32")))]
mod tests {
    use super::*;
    use crate::objects::sql::TestSql;

    const RETENTION_MS: u64 = 10_000;

    fn sample_attachment(id_byte: u8, chunks: u32) -> StoredAttachment {
        StoredAttachment {
            id: [id_byte; 16],
            chunks,
            token_hash: [id_byte.wrapping_add(1); 32],
            delete_hash: [id_byte.wrapping_add(2); 32],
            uploaded: 0,
        }
    }

    #[test]
    fn reads_and_notes_leave_unallocated_storage_untouched() {
        let sql = TestSql::in_memory();
        let store = AttachmentStore::new(&sql, RETENTION_MS);

        assert!(store.get(1_000).unwrap().is_none());
        assert_eq!(store.note(0, 1_000).unwrap(), NoteChunkReply::NotFound);
        assert!(store.load_row(false, 1_000).unwrap().is_none());
        assert!(store.begin_delete(false, 1_000).unwrap().is_none());
        assert!(store.begin_delete(true, 1_000).unwrap().is_none());
        assert_eq!(store.alarm_action(1_000).unwrap(), AlarmAction::None);
        assert!(!has_table(&sql, "attachment").unwrap());
    }

    #[test]
    fn invalid_metadata_and_out_of_range_note_are_rejected_without_allocation() {
        let sql = TestSql::in_memory();
        let store = AttachmentStore::new(&sql, RETENTION_MS);

        let zero = sample_attachment(0x01, 0);
        assert_eq!(
            store.prepare_add(&zero).unwrap(),
            AddAttachmentReply::InvalidArgument
        );
        assert!(!has_table(&sql, "attachment").unwrap());

        let too_many = sample_attachment(0x01, MAX_STORED_ATTACHMENT_CHUNKS + 1);
        assert_eq!(
            store.prepare_add(&too_many).unwrap(),
            AddAttachmentReply::InvalidArgument
        );
        assert!(!has_table(&sql, "attachment").unwrap());

        let mut pre_marked = sample_attachment(0x02, 2);
        pre_marked.uploaded = 0b1;
        assert_eq!(
            store.prepare_add(&pre_marked).unwrap(),
            AddAttachmentReply::InvalidArgument
        );
        assert!(!has_table(&sql, "attachment").unwrap());

        let valid = sample_attachment(0x03, 2);
        assert_eq!(
            store.prepare_add(&valid).unwrap(),
            AddAttachmentReply::Added
        );
        // Read-only `prepare_add` MUST NOT allocate SQLite schema before `set_alarm` succeeds.
        assert!(!has_table(&sql, "attachment").unwrap());
        assert_eq!(
            store.insert_row(&valid, 5_000).unwrap(),
            AddAttachmentReply::Added
        );
        assert!(has_table(&sql, "attachment").unwrap());
        // Out-of-range index returns InvalidIndex and leaves `uploaded` untouched.
        assert_eq!(store.note(2, 5_500).unwrap(), NoteChunkReply::InvalidIndex);
        assert_eq!(store.get(5_500).unwrap().unwrap().uploaded, 0);
        // Valid index succeeds.
        assert_eq!(store.note(1, 5_500).unwrap(), NoteChunkReply::Recorded);
        assert_eq!(
            store.get(5_500).unwrap().unwrap().uploaded,
            storage::uploaded_bit(1)
        );
    }

    #[test]
    fn alarm_action_reschedules_live_rows_and_deletes_expired_or_deleting_rows() {
        let sql = TestSql::in_memory();
        let store = AttachmentStore::new(&sql, RETENTION_MS);
        let att = sample_attachment(0x09, 2);
        assert_eq!(store.prepare_add(&att).unwrap(), AddAttachmentReply::Added);
        assert_eq!(
            store.insert_row(&att, 10_000).unwrap(),
            AddAttachmentReply::Added
        );

        // Before and exactly at the inclusive retention boundary: still live -> reschedule.
        assert_eq!(
            store.alarm_action(10_000 + RETENTION_MS - 1).unwrap(),
            AlarmAction::Reschedule(10_000 + RETENTION_MS + 1)
        );
        assert_eq!(
            store.alarm_action(10_000 + RETENTION_MS).unwrap(),
            AlarmAction::Reschedule(10_000 + RETENTION_MS + 1)
        );
        // 1 ms past retention: delete now.
        assert_eq!(
            store.alarm_action(10_000 + RETENTION_MS + 1).unwrap(),
            AlarmAction::DeleteNow
        );
        // Already marked `deleting = 1`: continue cleanup even at early timestamp.
        assert!(store.begin_delete(false, 10_000).unwrap().is_some());
        assert_eq!(store.alarm_action(10_000).unwrap(), AlarmAction::DeleteNow);

        // An empty `attachment` table (0 rows) requests idempotent empty-storage cleanup.
        sql.exec("DELETE FROM attachment", vec![]).unwrap();
        assert_eq!(
            store.alarm_action(10_000).unwrap(),
            AlarmAction::CleanupEmpty
        );
    }

    #[test]
    fn negative_or_over_safe_uploaded_bitmask_is_rejected_as_corrupt() {
        let sql = TestSql::in_memory();
        let store = AttachmentStore::new(&sql, RETENTION_MS);
        let att = sample_attachment(0x0A, 2);
        assert_eq!(store.prepare_add(&att).unwrap(), AddAttachmentReply::Added);
        assert_eq!(
            store.insert_row(&att, 10_000).unwrap(),
            AddAttachmentReply::Added
        );

        // CHECK (uploaded >= 0) prevents negative inserts/updates on new tables.
        assert!(
            sql.exec("UPDATE attachment SET uploaded = -1 WHERE only = 0", vec![])
                .is_err()
        );
        // > MAX_SAFE_INTEGER fails TryFrom cleanly.
        sql.exec(
            "UPDATE attachment SET uploaded = ? WHERE only = 0",
            vec![worker::SqlStorageValue::Integer(
                (MAX_SAFE_INTEGER + 1) as i64,
            )],
        )
        .unwrap();
        assert!(store.get(10_000).is_err());
    }

    #[test]
    fn single_row_constraint_and_on_conflict_do_nothing() {
        let sql = TestSql::in_memory();
        let store = AttachmentStore::new(&sql, RETENTION_MS);
        let first = sample_attachment(0x11, 4);
        let second = sample_attachment(0x22, 9);

        assert_eq!(
            store.prepare_add(&first).unwrap(),
            AddAttachmentReply::Added
        );
        assert_eq!(
            store.insert_row(&first, 5_000).unwrap(),
            AddAttachmentReply::Added
        );
        // `prepare_add` sees the existing row before setting an alarm.
        assert_eq!(
            store.prepare_add(&second).unwrap(),
            AddAttachmentReply::AlreadyExists
        );
        // Direct concurrent `insert_row` hits `ON CONFLICT (only) DO NOTHING` without overwriting.
        assert_eq!(
            store.insert_row(&second, 6_000).unwrap(),
            AddAttachmentReply::AlreadyExists
        );
        // CHECK (only = 0) rejects any second slot.
        let check_err = sql.exec(
            "INSERT INTO attachment (only, id, chunks, token_hash, delete_hash, created_at) \
             VALUES (1, ?, 1, ?, ?, 5000)",
            params![
                second.id.as_slice(),
                second.token_hash.as_slice(),
                second.delete_hash.as_slice()
            ]
            .unwrap(),
        );
        assert!(check_err.is_err());

        let row = store.get(5_000).unwrap().expect("stored attachment");
        assert_eq!(row, first);
    }

    #[test]
    fn note_updates_uploaded_bitmask_across_chunks() {
        let sql = TestSql::in_memory();
        let store = AttachmentStore::new(&sql, RETENTION_MS);
        let att = sample_attachment(0x33, 60);
        assert_eq!(store.prepare_add(&att).unwrap(), AddAttachmentReply::Added);
        assert_eq!(
            store.insert_row(&att, 1_000).unwrap(),
            AddAttachmentReply::Added
        );

        assert_eq!(store.note(0, 1_500).unwrap(), NoteChunkReply::Recorded);
        assert_eq!(store.note(3, 1_500).unwrap(), NoteChunkReply::Recorded);
        assert_eq!(
            store.note(storage::UPLOADED_NOTED - 1, 1_500).unwrap(),
            NoteChunkReply::Recorded
        );
        // Re-noting the same bit is idempotent.
        assert_eq!(store.note(3, 1_600).unwrap(), NoteChunkReply::Recorded);
        // Chunks at or above UPLOADED_NOTED (still < chunks = 60) succeed without corrupting bits.
        assert_eq!(
            store.note(storage::UPLOADED_NOTED, 1_600).unwrap(),
            NoteChunkReply::Recorded
        );
        // Chunk >= chunks is rejected.
        assert_eq!(store.note(60, 1_600).unwrap(), NoteChunkReply::InvalidIndex);

        let row = store.get(1_600).unwrap().unwrap();
        let expected =
            storage::uploaded_bit(0) | storage::uploaded_bit(3) | storage::uploaded_bit(52);
        assert_eq!(row.uploaded, expected);
    }

    #[test]
    fn load_row_live_vs_all_handles_expiry_and_deleting_retry_lifecycle() {
        let sql = TestSql::in_memory();
        let store = AttachmentStore::new(&sql, RETENTION_MS);
        let att = sample_attachment(0x44, 3);
        assert_eq!(store.prepare_add(&att).unwrap(), AddAttachmentReply::Added);
        assert_eq!(
            store.insert_row(&att, 10_000).unwrap(),
            AddAttachmentReply::Added
        );

        // Exactly at retention boundary (created_at == now - retention): still live.
        assert!(
            store
                .load_row(true, 10_000 + RETENTION_MS)
                .unwrap()
                .is_some()
        );
        assert_eq!(
            store.note(0, 10_000 + RETENTION_MS).unwrap(),
            NoteChunkReply::Recorded
        );

        // 1 ms past retention: hidden from `load_row(true)` / `get` / `note`,
        // but still visible to `load_row(false)` for alarm R2 cleanup.
        let expired_now = 10_000 + RETENTION_MS + 1;
        assert!(store.load_row(true, expired_now).unwrap().is_none());
        assert!(store.get(expired_now).unwrap().is_none());
        assert_eq!(
            store.note(1, expired_now).unwrap(),
            NoteChunkReply::NotFound
        );
        let raw_expired = store
            .load_row(false, expired_now)
            .unwrap()
            .expect("expired row retained for cleanup");
        assert_eq!(raw_expired.id.as_ref(), &att.id);
        assert_eq!(raw_expired.uploaded as u64, storage::uploaded_bit(0));

        // Transition to `deleting = 1` (e.g. while R2 deletion is in flight or retrying).
        let started = store
            .begin_delete(false, 10_000)
            .unwrap()
            .expect("row returned for R2 delete");
        assert_eq!(started.chunks, 3);

        // Even at an unexpired timestamp, `deleting = 1` hides the row from `load_row(true)` /
        // `get` / `note` immediately.
        assert!(store.load_row(true, 10_000).unwrap().is_none());
        assert!(store.get(10_000).unwrap().is_none());
        assert_eq!(store.note(2, 10_000).unwrap(), NoteChunkReply::NotFound);

        // `load_row(false)` and subsequent `begin_delete()` retries still see the row until wipe.
        let retry = store
            .load_row(false, 10_000)
            .unwrap()
            .expect("deleting row retained for R2 retry");
        assert_eq!(retry.id.as_ref(), &att.id);
        assert!(store.begin_delete(false, 10_000).unwrap().is_some());

        // After storage wipe (simulated `delete_all`), row is gone for all callers.
        sql.exec("DROP TABLE attachment", vec![]).unwrap();
        assert!(store.load_row(false, 10_000).unwrap().is_none());
        assert!(store.begin_delete(false, 10_000).unwrap().is_none());
    }

    #[test]
    fn begin_delete_only_if_incomplete_preserves_complete_and_deletes_incomplete() {
        // 1. Live complete attachment is preserved by `only_if_incomplete = true`.
        let sql = TestSql::in_memory();
        let store = AttachmentStore::new(&sql, RETENTION_MS);
        let att = sample_attachment(0x55, 2);
        assert_eq!(store.prepare_add(&att).unwrap(), AddAttachmentReply::Added);
        assert_eq!(
            store.insert_row(&att, 10_000).unwrap(),
            AddAttachmentReply::Added
        );
        assert_eq!(store.note(0, 10_100).unwrap(), NoteChunkReply::Recorded);
        assert_eq!(store.note(1, 10_200).unwrap(), NoteChunkReply::Recorded);
        assert!(store.get(10_300).unwrap().unwrap().is_complete());
        assert!(store.begin_delete(true, 10_300).unwrap().is_none());
        // Still live and readable after the conditional delete!
        assert!(store.get(10_300).unwrap().is_some());
        // Unconditional delete still marks it for deletion.
        assert!(store.begin_delete(false, 10_300).unwrap().is_some());
        assert!(store.get(10_300).unwrap().is_none());

        // 2. Live incomplete attachment IS deleted by `only_if_incomplete = true`.
        let sql2 = TestSql::in_memory();
        let store2 = AttachmentStore::new(&sql2, RETENTION_MS);
        let att2 = sample_attachment(0x66, 2);
        assert_eq!(
            store2.prepare_add(&att2).unwrap(),
            AddAttachmentReply::Added
        );
        assert_eq!(
            store2.insert_row(&att2, 10_000).unwrap(),
            AddAttachmentReply::Added
        );
        assert_eq!(store2.note(0, 10_100).unwrap(), NoteChunkReply::Recorded);
        assert!(!store2.get(10_200).unwrap().unwrap().is_complete());
        assert!(store2.peek_delete(true, 10_200).unwrap().is_some());
        // Read-only `peek_delete` leaves the row live until `begin_delete` commits.
        assert!(store2.get(10_200).unwrap().is_some());
        assert!(store2.begin_delete(true, 10_200).unwrap().is_some());
        assert!(store2.get(10_200).unwrap().is_none());
        assert_eq!(store2.note(1, 10_200).unwrap(), NoteChunkReply::NotFound);
        // Persisting top-down deletion progress updates `chunks` on the deleting row.
        store2.record_delete_progress(1).unwrap();
        assert_eq!(store2.load_row(false, 10_200).unwrap().unwrap().chunks, 1);
    }
}
