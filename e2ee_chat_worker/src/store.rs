//! The attachment store over `AttachmentV2` Durable Objects and R2 (`v2/attachments/{hex}/{idx}`),
//! plus conformance-only `LocalHandshakeStoreV3` / `LocalMailboxStoreV3` / `LocalNotifyStoreV3`
//! bridges over `IdentityV3` Durable Objects.
//!
//! In production builds, all `handshake.v3`, `mailbox.v3`, and `notify.v3` operations execute
//! directly inside the target account's [`IdentityV3`](crate::IdentityV3) Durable Object (which
//! has zero R2 dependency and a 30-second CPU budget for `SLH-DSA-SHA2-256f` / `ML-DSA-87` /
//! `HMAC-SHA512` verification).

#[cfg(any(test, feature = "conformance"))]
use storage::{
    AccountId, ClaimedBundleV3, HandshakeSnapshotV3, IdentityCertRecord, InitialDispositionV3,
    InitialMessagePageV3, LocalHandshakeStoreV3, LocalMailboxStoreV3, LocalNotifyStoreV3,
    MAX_SAFE_INTEGER, MailboxPageV3, ManifestV3View, NotifyAuthRecord, PublishV3Record,
    PublishV3Status, RefillPrekeysV3Record, RefillV3Status, RegisterWriteTokenV3Record,
    RevokeWriteTokenV3Record, StoredInitialMessageV3, WriteTokenHash, WsNonceOutcome, WsReplayKey,
};
use storage::{
    AttachmentId, Bytes, Error, ErrorKind, LocalAttachmentStore, Result, StoredAttachment,
    UPLOADED_NOTED,
};
use worker::{Bucket, Conditional, Env, console_error};

use crate::objects::{self, AddAttachmentReply, AttachmentRpc, NoteChunkReply, RpcError, rpc};
#[cfg(any(test, feature = "conformance"))]
use crate::objects::{IdentityRpc, StorageReply};

/// The stores over `env`'s objects and its R2 bucket (attachments only).
#[derive(Clone)]
pub struct Store {
    env: Env,
    /// Strict byte cap for one mailbox read (including the first message).
    #[cfg_attr(not(any(test, feature = "conformance")), allow(dead_code))]
    max_read_size: usize,
}

impl Store {
    /// The stores over `env`'s bindings, whose mailbox reads return at most `max_read_size` bytes.
    ///
    /// Resolves the R2 `BUCKET` lazily inside attachment operations so a missing R2 binding never
    /// breaks SQLite-backed handshake or mailbox RPCs.
    pub fn new(env: &Env, max_read_size: usize) -> worker::Result<Self> {
        Ok(Self {
            env: env.clone(),
            max_read_size,
        })
    }

    fn bucket(&self) -> Result<Bucket> {
        self.env.bucket(crate::BUCKET).map_err(unavailable)
    }

    /// Make typed `call` of the `IdentityV3` object of `account_id` (conformance only).
    #[cfg(any(test, feature = "conformance"))]
    async fn identity<R: IdentityRpc>(&self, account_id: &AccountId, call: R) -> Result<R::Reply> {
        let stub = objects::identity(&self.env, account_id.as_bytes()).map_err(unavailable)?;
        objects::call_rpc(&stub, call).await.map_err(map_rpc_error)
    }

    /// Make typed `call` of the `AttachmentV2` object of `id`.
    async fn attachment_call<R: AttachmentRpc>(
        &self,
        id: &AttachmentId,
        call: R,
    ) -> Result<R::Reply> {
        let stub = objects::attachment(&self.env, id).map_err(unavailable)?;
        objects::call_rpc(&stub, call).await.map_err(map_rpc_error)
    }

    /// Read an attachment chunk from R2 under `object`; `None` if not uploaded or expired.
    ///
    /// Enforces a defensive [`protocol::attachment::MAX_CHUNK_SIZE`] (2 MiB) cap BEFORE
    /// materializing the R2 body into WASM linear memory and rejects length mismatches as
    /// [`ErrorKind::Corrupt`].
    async fn object(&self, object: &str) -> Result<Option<Bytes>> {
        let Some(object) = self
            .bucket()?
            .get(object)
            .execute()
            .await
            .map_err(unavailable)?
        else {
            return Ok(None);
        };
        let declared_size = object.size();
        if declared_size > protocol::attachment::MAX_CHUNK_SIZE as u64 {
            return Err(Error::new(
                ErrorKind::Corrupt,
                "stored attachment chunk exceeds maximum size",
            ));
        }
        let body = object
            .body()
            .ok_or_else(|| Error::new(ErrorKind::Corrupt, "an R2 object without a body"))?;
        let bytes = body.bytes().await.map_err(unavailable)?;
        if bytes.len() > protocol::attachment::MAX_CHUNK_SIZE || bytes.len() as u64 != declared_size
        {
            return Err(Error::new(
                ErrorKind::Corrupt,
                "stored attachment chunk size mismatch",
            ));
        }
        Ok(Some(Bytes::from(bytes)))
    }
}

fn map_rpc_error(err: RpcError) -> Error {
    match err {
        RpcError::Transport(e) => unavailable(e),
        RpcError::MalformedReply(msg) => {
            console_error!("corrupt internal durable object reply: {msg}");
            Error::new(ErrorKind::Corrupt, "corrupt internal storage reply")
        }
    }
}

#[cfg(any(test, feature = "conformance"))]
fn map_reply<T>(reply: StorageReply<T>) -> Result<T> {
    reply.map_err(|code| ErrorKind::from(code).into())
}

#[cfg(any(test, feature = "conformance"))]
fn check_safe(value: u64) -> Result<()> {
    if value > MAX_SAFE_INTEGER {
        return Err(ErrorKind::InvalidArgument.into());
    }
    Ok(())
}

#[cfg(any(test, feature = "conformance"))]
fn check_positive_safe(value: u64) -> Result<()> {
    if value == 0 || value > MAX_SAFE_INTEGER {
        return Err(ErrorKind::InvalidArgument.into());
    }
    Ok(())
}

#[cfg(any(test, feature = "conformance"))]
impl LocalHandshakeStoreV3 for Store {
    async fn publish_v3(
        &self,
        mut record: PublishV3Record,
        now_ms: u64,
    ) -> Result<PublishV3Status> {
        // `storage::OpkBatchInputV3`'s serde deserializer caps `leaves` at `MAX_OPK_BATCH_SIZE`
        // (64); normalize an oversized conformance test batch to empty so it traverses postcard
        // cleanly and hits the exact same `InvalidOpkBatch` rejection inside `IdentityV3`.
        if let storage::SpkPublishV3::Install {
            initial_opk_batch: Some(batch),
            ..
        } = &mut record.spk_update
            && batch.leaves.len() > storage::MAX_OPK_BATCH_SIZE
        {
            batch.leaves.clear();
        }
        let account_id = record.cert.account_id();
        map_reply(
            self.identity(
                &account_id,
                rpc::PublishV3 {
                    record: Box::new(record),
                    now_ms,
                },
            )
            .await?,
        )
    }

    async fn refill_prekeys_v3(
        &self,
        mut record: RefillPrekeysV3Record,
        now_ms: u64,
    ) -> Result<RefillV3Status> {
        // Same as `publish_v3`: keep >64-leaf conformance test inputs postcard-decodable so
        // `IdentityV3` runs all ordering checks and returns `RefillV3Status::InvalidBatch`.
        if record.batch.leaves.len() > storage::MAX_OPK_BATCH_SIZE {
            record.batch.leaves.clear();
        }
        let account_id = record.account_id;
        map_reply(
            self.identity(&account_id, rpc::RefillPrekeysV3 { record, now_ms })
                .await?,
        )
    }

    async fn get_own_state_v3(
        &self,
        account_id: &AccountId,
        cert_seq: u64,
        operation_id: Option<[u8; 16]>,
    ) -> Result<storage::owner::OwnerSnapshot> {
        map_reply(
            self.identity(
                account_id,
                rpc::GetOwnStateV3 {
                    cert_seq,
                    operation_id,
                },
            )
            .await?,
        )
    }
    async fn get_identity_cert(
        &self,
        account_id: &AccountId,
    ) -> Result<Option<IdentityCertRecord>> {
        map_reply(self.identity(account_id, rpc::GetIdentityCert).await?)
    }

    async fn get_manifest_v3(
        &self,
        account_id: &AccountId,
        known_cert_seq: Option<u64>,
        requested_cert_seq: Option<u64>,
        now_ms: u64,
    ) -> Result<Option<ManifestV3View>> {
        map_reply(
            self.identity(
                account_id,
                rpc::GetManifestV3 {
                    known_cert_seq,
                    requested_cert_seq,
                    now_ms,
                },
            )
            .await?,
        )
    }

    async fn claim_bundle_v3(
        &self,
        account_id: &AccountId,
        known_cert_seq: Option<u64>,
        now_ms: u64,
    ) -> Result<Option<ClaimedBundleV3>> {
        map_reply(
            self.identity(
                account_id,
                rpc::ClaimBundleV3 {
                    account_id: *account_id,
                    known_cert_seq,
                    now_ms,
                },
            )
            .await?,
        )
    }

    async fn store_initial_v3(
        &self,
        initial_message: StoredInitialMessageV3,
        limit: usize,
        now_ms: u64,
    ) -> Result<InitialDispositionV3> {
        let recipient = initial_message.recipient_account_id;
        map_reply(
            self.identity(
                &recipient,
                rpc::StoreInitialV3 {
                    message: Box::new(initial_message),
                    limit: limit as u64,
                    now_ms,
                },
            )
            .await?,
        )
    }

    async fn list_initial_messages_v3(
        &self,
        account_id: &AccountId,
        after_id: u64,
        max_bytes: usize,
        now_ms: u64,
    ) -> Result<InitialMessagePageV3> {
        check_safe(after_id)?;
        if max_bytes < storage::MIN_LIST_INITIAL_BYTES {
            return Err(ErrorKind::InvalidArgument.into());
        }
        map_reply(
            self.identity(
                account_id,
                rpc::ListInitialMessagesV3 {
                    recipient: *account_id,
                    after_id,
                    max_bytes: max_bytes as u64,
                    now_ms,
                },
            )
            .await?,
        )
    }

    async fn ack_initial_messages_v3(
        &self,
        account_id: &AccountId,
        ids: &[u64],
        now_ms: u64,
    ) -> Result<usize> {
        for &id in ids {
            check_safe(id)?;
        }
        let deleted = map_reply(
            self.identity(
                account_id,
                rpc::AckInitialMessagesV3 {
                    ids: ids.to_vec(),
                    now_ms,
                },
            )
            .await?,
        )?;
        Ok(deleted as usize)
    }

    async fn handshake_snapshot_v3(
        &self,
        account_id: &AccountId,
        now_ms: u64,
    ) -> Result<HandshakeSnapshotV3> {
        map_reply(
            self.identity(account_id, rpc::HandshakeSnapshotV3 { now_ms })
                .await?,
        )
    }
}

#[cfg(any(test, feature = "conformance"))]
impl LocalMailboxStoreV3 for Store {
    async fn push_v3(
        &self,
        recipient: &AccountId,
        token_hash: &WriteTokenHash,
        header: Bytes,
        content: Bytes,
        carried_initial: Option<Bytes>,
        client_message_id: Option<[u8; 16]>,
        now_ms: u64,
    ) -> Result<u64> {
        map_reply(
            self.identity(
                recipient,
                rpc::PushV3::new(
                    *token_hash,
                    header,
                    content,
                    carried_initial,
                    client_message_id,
                    now_ms,
                ),
            )
            .await?,
        )
    }

    async fn fetch_signed_v3(
        &self,
        recipient: &AccountId,
        after_sequence: u64,
        limit: u32,
        max_size: usize,
        ack_up_to_sequence: u64,
    ) -> Result<MailboxPageV3> {
        check_safe(after_sequence)?;
        check_safe(ack_up_to_sequence)?;
        if max_size < storage::MIN_FETCH_BYTES {
            return Err(ErrorKind::InvalidArgument.into());
        }
        let capped_size = max_size.min(self.max_read_size) as u64;
        map_reply(
            self.identity(
                recipient,
                rpc::FetchSignedV3 {
                    after_sequence,
                    limit,
                    max_size: capped_size,
                    ack_up_to_sequence,
                },
            )
            .await?,
        )
    }

    async fn ack_messages_v3(&self, recipient: &AccountId, up_to_sequence: u64) -> Result<u64> {
        check_positive_safe(up_to_sequence)?;
        map_reply(
            self.identity(recipient, rpc::AckMessagesV3 { up_to_sequence })
                .await?,
        )
    }

    async fn register_write_token_v3(
        &self,
        record: RegisterWriteTokenV3Record,
        now_ms: u64,
    ) -> Result<()> {
        check_positive_safe(record.grant_version)?;
        let recipient = record.recipient;
        map_reply(
            self.identity(&recipient, rpc::RegisterWriteTokenV3 { record, now_ms })
                .await?,
        )
    }

    async fn revoke_write_token_v3(
        &self,
        record: RevokeWriteTokenV3Record,
        now_ms: u64,
    ) -> Result<u32> {
        check_positive_safe(record.min_grant_version)?;
        let recipient = record.recipient;
        map_reply(
            self.identity(&recipient, rpc::RevokeWriteTokenV3 { record, now_ms })
                .await?,
        )
    }
}

#[cfg(any(test, feature = "conformance"))]
impl LocalNotifyStoreV3 for Store {
    async fn get_notify_auth(&self, account_id: &AccountId) -> Result<Option<NotifyAuthRecord>> {
        map_reply(self.identity(account_id, rpc::GetNotifyAuth).await?)
    }

    async fn check_and_record_ws_nonce(
        &self,
        account_id: &AccountId,
        replay_key: &WsReplayKey,
        timestamp: u64,
        skew_ms: u64,
        now_ms: u64,
    ) -> Result<WsNonceOutcome> {
        map_reply(
            self.identity(
                account_id,
                rpc::CheckAndRecordWsNonce::new(*replay_key, timestamp, skew_ms, now_ms),
            )
            .await?,
        )
    }
}

impl LocalAttachmentStore for Store {
    async fn add_attachment(&self, attachment: StoredAttachment) -> Result<bool> {
        if attachment.chunks == 0 || attachment.uploaded != 0 {
            return Err(Error::new(
                ErrorKind::InvalidArgument,
                "invalid attachment metadata",
            ));
        }
        let _ = self.bucket()?;
        let id = attachment.id;
        match self
            .attachment_call(&id, rpc::AddAttachment { attachment })
            .await?
        {
            AddAttachmentReply::Added => Ok(true),
            AddAttachmentReply::AlreadyExists => Ok(false),
            AddAttachmentReply::InvalidArgument => Err(Error::new(
                ErrorKind::InvalidArgument,
                "invalid attachment metadata",
            )),
        }
    }

    async fn attachment(&self, id: &AttachmentId) -> Result<Option<StoredAttachment>> {
        self.attachment_call(id, rpc::GetAttachment).await
    }

    /// Uploads chunk `index` to R2 (first-write-wins via `only_if`) and commits its upload marker
    /// in the [`AttachmentV2`](crate::AttachmentV2) Durable Object.
    ///
    /// Crash-recovery semantics:
    /// - Validates live attachment existence and `index < chunks` BEFORE writing R2 so invalid or
    ///   deleted attachments never allocate R2 objects.
    /// - If `NoteChunk` returns `NotFound` or `InvalidIndex`, the R2 object is cleaned up.
    /// - If `NoteChunk` fails with a transient transport error (ambiguous outcome), performs one
    ///   bounded `GetAttachment` metadata recheck:
    ///   - If the attachment is definitively absent (`Ok(None)`) or `index >= meta.chunks`,
    ///     deletes the newly uploaded R2 orphan and returns `NotFound`/`InvalidArgument`.
    ///   - If the chunk is already marked uploaded (`index < UPLOADED_NOTED && meta.was_uploaded`),
    ///     preserves the R2 object and succeeds idempotently.
    ///   - If the commit outcome remains ambiguous (still unrecorded, `index >= UPLOADED_NOTED`, or
    ///     metadata recheck itself fails), preserves the R2 object and returns the original error.
    async fn put_chunk(&self, id: &AttachmentId, index: u32, data: Bytes) -> Result<()> {
        if data.len() > protocol::attachment::MAX_CHUNK_SIZE {
            return Err(Error::new(
                ErrorKind::InvalidArgument,
                "chunk exceeds maximum allowed size",
            ));
        }
        let Some(meta) = self.attachment(id).await? else {
            return Err(Error::new(
                ErrorKind::NotFound,
                "the attachment was deleted",
            ));
        };
        if index >= meta.chunks {
            return Err(Error::new(
                ErrorKind::InvalidArgument,
                "chunk index out of range",
            ));
        }

        let object = chunk_object(id, index);
        let absent = Conditional {
            etag_does_not_match: Some("*".to_string()),
            ..Conditional::default()
        };
        let bucket = self.bucket()?;
        let min_existing_size = if data.len() >= protocol::attachment::MIN_CHUNK_SIZE {
            protocol::attachment::MIN_CHUNK_SIZE as u64
        } else {
            1
        };
        // `Vec::from(data)` reuses the allocation zero-copy when `data` is uniquely owned, and
        // `PutOptionsBuilder::execute` copies into a JS `Uint8Array` and drops the Rust `Vec`
        // BEFORE awaiting the R2 put promise.
        let put_result = bucket
            .put(&object, Vec::from(data))
            .only_if(absent)
            .execute()
            .await
            .map_err(unavailable)?;
        if put_result.is_none() {
            // Conditional first-write-wins PUT did not write because an object already existed:
            // inspect its metadata before committing `NoteChunk` so an oversized or truncated
            // pre-existing object is never marked uploaded and cached as unreadable, and a racing
            // deletion is distinguished from valid recovery.
            let Some(existing) = bucket.head(&object).await.map_err(unavailable)? else {
                return Err(Error::new(
                    ErrorKind::Unavailable,
                    "storage temporarily unavailable",
                ));
            };
            if existing.size() < min_existing_size
                || existing.size() > protocol::attachment::MAX_CHUNK_SIZE as u64
            {
                return Err(Error::new(
                    ErrorKind::Corrupt,
                    "stored attachment chunk size out of bounds",
                ));
            }
        }
        let note_result = self.attachment_call(id, rpc::NoteChunk { index }).await;
        finish_put_chunk_note(
            index,
            note_result,
            || self.attachment(id),
            || async { bucket.delete(&object).await.map_err(unavailable) },
        )
        .await
    }

    async fn chunk(&self, id: &AttachmentId, index: u32) -> Result<Option<Bytes>> {
        // Consult DO metadata authoritatively so uncommitted R2 writes (after a failed `NoteChunk`),
        // out-of-range indices, and deleting/expired attachments are never exposed.
        let Some(meta) = self.attachment(id).await? else {
            return Ok(None);
        };
        if index >= meta.chunks || (index < UPLOADED_NOTED && !meta.was_uploaded(index)) {
            return Ok(None);
        }
        self.object(&chunk_object(id, index)).await
    }

    async fn delete_attachment(&self, id: &AttachmentId) -> Result<()> {
        self.attachment_call(id, rpc::DeleteAttachment).await
    }

    async fn delete_attachment_if_incomplete(&self, id: &AttachmentId) -> Result<bool> {
        self.attachment_call(id, rpc::DeleteAttachmentIfIncomplete)
            .await
    }
}

async fn delete_confirmed_orphan<FDelete, FutDelete>(mut delete_fn: FDelete) -> Result<()>
where
    FDelete: FnMut() -> FutDelete,
    FutDelete: std::future::Future<Output = Result<()>>,
{
    match delete_fn().await {
        Ok(()) => Ok(()),
        Err(_) => delete_fn().await,
    }
}

/// Resolves the post-PUT `NoteChunk` outcome with bounded orphan cleanup:
/// - `NotFound` / `InvalidIndex` delete the R2 object (with one bounded retry on transient R2
///   delete failure, propagating any remaining cleanup failure).
/// - Ambiguous `NoteChunk` errors trigger a single bounded `GetAttachment` recheck and delete the
///   object ONLY when definitive absence or out-of-range index is confirmed; committed or
///   unresolved states preserve the object.
async fn finish_put_chunk_note<FRecheck, FutRecheck, FDelete, FutDelete>(
    index: u32,
    note_result: Result<NoteChunkReply>,
    recheck_meta: FRecheck,
    delete_object: FDelete,
) -> Result<()>
where
    FRecheck: FnOnce() -> FutRecheck,
    FutRecheck: std::future::Future<Output = Result<Option<StoredAttachment>>>,
    FDelete: FnMut() -> FutDelete,
    FutDelete: std::future::Future<Output = Result<()>>,
{
    match note_result {
        Ok(NoteChunkReply::Recorded) => Ok(()),
        Ok(NoteChunkReply::InvalidIndex) => {
            delete_confirmed_orphan(delete_object).await?;
            Err(Error::new(
                ErrorKind::InvalidArgument,
                "chunk index out of range",
            ))
        }
        Ok(NoteChunkReply::NotFound) => {
            delete_confirmed_orphan(delete_object).await?;
            Err(Error::new(
                ErrorKind::NotFound,
                "the attachment was deleted",
            ))
        }
        Err(note_err) => match recheck_meta().await {
            Ok(None) => {
                delete_confirmed_orphan(delete_object).await?;
                Err(Error::new(
                    ErrorKind::NotFound,
                    "the attachment was deleted",
                ))
            }
            Ok(Some(meta)) if index >= meta.chunks => {
                delete_confirmed_orphan(delete_object).await?;
                Err(Error::new(
                    ErrorKind::InvalidArgument,
                    "chunk index out of range",
                ))
            }
            Ok(Some(meta)) if index < UPLOADED_NOTED && meta.was_uploaded(index) => Ok(()),
            Ok(Some(_)) | Err(_) => Err(note_err),
        },
    }
}

/// The opaque R2 object key of chunk `index` of attachment `id` (zero identity keys in R2).
pub(crate) fn chunk_object(id: &[u8], index: u32) -> String {
    format!("v2/attachments/{}/{index}", hex(id))
}

/// Maximum keys accepted by a single R2 `delete_multiple` batch.
pub(crate) const R2_DELETE_BATCH_SIZE: u32 = 1000;

/// Delete one bounded batch `[start..end)` of R2 chunk objects for attachment `id` without
/// materializing the full chunk list up front.
pub(crate) async fn delete_attachment_chunk_range(
    bucket: &Bucket,
    id: &[u8; 16],
    start: u32,
    end: u32,
) -> worker::Result<()> {
    if start >= end {
        return Ok(());
    }
    let prefix = format!("v2/attachments/{}/", hex(id));
    let mut batch = Vec::with_capacity((end - start) as usize);
    for index in start..end {
        batch.push(format!("{prefix}{index}"));
    }
    bucket.delete_multiple(batch).await
}

/// Lowercase hex encoder backed by `const-hex`.
pub(crate) fn hex(bytes: &[u8]) -> String {
    const_hex::encode(bytes)
}

/// Strict fixed-length hex decoder backed by `const-hex` (accepts lowercase and uppercase ASCII
/// hex digits, rejects wrong lengths, `0x`/`0X` prefixes, and invalid characters).
pub(crate) fn decode_hex_fixed<const N: usize>(hex: &str) -> Option<[u8; N]> {
    if hex.len() != N * 2 {
        return None;
    }
    const_hex::decode_to_array(hex).ok()
}

/// A failed object or R2 call, logged internally while returning a generic message to clients.
fn unavailable(error: worker::Error) -> Error {
    console_error!("storage failed: {error}");
    Error::new(ErrorKind::Unavailable, "storage temporarily unavailable")
}

#[cfg(test)]
mod tests {
    use std::cell::Cell;

    use futures_util::FutureExt;
    use storage::{Error, ErrorKind, StoredAttachment};

    use super::{
        NoteChunkReply, UPLOADED_NOTED, chunk_object, decode_hex_fixed, finish_put_chunk_note, hex,
    };

    #[test]
    fn finish_put_chunk_note_distinguishes_committed_deleted_and_unresolved_states() {
        let transport_err = || Error::new(ErrorKind::Unavailable, "transient rpc failure");

        // 1. Ambiguous NoteChunk failure where metadata recheck confirms attachment was deleted:
        //    must delete the orphaned R2 object and return NotFound.
        let deleted = Cell::new(false);
        let err = finish_put_chunk_note(
            0,
            Err(transport_err()),
            || async { Ok(None) },
            || async {
                deleted.set(true);
                Ok(())
            },
        )
        .now_or_never()
        .unwrap()
        .unwrap_err();
        assert!(deleted.get());
        assert_eq!(err.kind(), ErrorKind::NotFound);

        // 2. Same definitively deleted race: first transient R2 delete failure retries once and
        //    succeeds cleanly; persistent failure on both attempts propagates Unavailable.
        let delete_attempts = Cell::new(0u32);
        let err = finish_put_chunk_note(
            0,
            Err(transport_err()),
            || async { Ok(None) },
            || {
                let attempt = delete_attempts.get() + 1;
                delete_attempts.set(attempt);
                async move {
                    if attempt == 1 {
                        Err(Error::new(ErrorKind::Unavailable, "transient r2 error"))
                    } else {
                        Ok(())
                    }
                }
            },
        )
        .now_or_never()
        .unwrap()
        .unwrap_err();
        assert_eq!(delete_attempts.get(), 2);
        assert_eq!(err.kind(), ErrorKind::NotFound);

        let persistent_attempts = Cell::new(0u32);
        let err = finish_put_chunk_note(
            0,
            Err(transport_err()),
            || async { Ok(None) },
            || {
                persistent_attempts.set(persistent_attempts.get() + 1);
                async { Err(Error::new(ErrorKind::Unavailable, "r2 delete failed")) }
            },
        )
        .now_or_never()
        .unwrap()
        .unwrap_err();
        assert_eq!(persistent_attempts.get(), 2);
        assert_eq!(err.kind(), ErrorKind::Unavailable);

        // 3. Ambiguous NoteChunk failure where metadata recheck confirms chunk was committed:
        //    must preserve the R2 object and return Ok(()).
        let deleted = Cell::new(false);
        let res = finish_put_chunk_note(
            2,
            Err(transport_err()),
            || async {
                Ok(Some(StoredAttachment {
                    id: [0x11; 16],
                    chunks: 4,
                    token_hash: [0x22; 32],
                    delete_hash: [0x33; 32],
                    uploaded: 1u64 << 2,
                }))
            },
            || async {
                deleted.set(true);
                Ok(())
            },
        )
        .now_or_never()
        .unwrap();
        assert!(res.is_ok());
        assert!(!deleted.get());

        // 4. Ambiguous NoteChunk failure where attachment exists but chunk is not yet marked
        //    (or index >= UPLOADED_NOTED): must preserve the R2 object and return original error.
        for index in [1u32, UPLOADED_NOTED] {
            let deleted = Cell::new(false);
            let err = finish_put_chunk_note(
                index,
                Err(transport_err()),
                || async {
                    Ok(Some(StoredAttachment {
                        id: [0x11; 16],
                        chunks: UPLOADED_NOTED + 4,
                        token_hash: [0x22; 32],
                        delete_hash: [0x33; 32],
                        uploaded: 0,
                    }))
                },
                || async {
                    deleted.set(true);
                    Ok(())
                },
            )
            .now_or_never()
            .unwrap()
            .unwrap_err();
            assert!(!deleted.get());
            assert_eq!(err.kind(), ErrorKind::Unavailable);
        }

        // 5. Metadata recheck itself fails (still unresolved): preserve R2 object & return original error.
        let deleted = Cell::new(false);
        let err = finish_put_chunk_note(
            0,
            Err(transport_err()),
            || async { Err(Error::new(ErrorKind::Unavailable, "recheck failed")) },
            || async {
                deleted.set(true);
                Ok(())
            },
        )
        .now_or_never()
        .unwrap()
        .unwrap_err();
        assert!(!deleted.get());
        assert_eq!(err.kind(), ErrorKind::Unavailable);

        // 6. InvalidIndex cleanup failure is reported consistently instead of swallowed.
        let err = finish_put_chunk_note(
            9,
            Ok(NoteChunkReply::InvalidIndex),
            || async { panic!("recheck should not run on explicit reply") },
            || async { Err(Error::new(ErrorKind::Unavailable, "r2 delete failed")) },
        )
        .now_or_never()
        .unwrap()
        .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::Unavailable);
    }

    #[test]
    fn chunk_object_uses_opaque_v2_attachments_prefix() {
        let id = [0xab; 16];
        assert_eq!(
            chunk_object(&id, 7),
            "v2/attachments/abababababababababababababababab/7"
        );
    }

    #[test]
    fn hex_encodes_all_byte_values_and_round_trips() {
        assert_eq!(hex(&[]), "");
        let all_bytes: [u8; 256] = std::array::from_fn(|i| i as u8);
        let encoded = hex(&all_bytes);
        assert_eq!(encoded.len(), 512);
        assert!(
            encoded
                .bytes()
                .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
        );
        assert_eq!(decode_hex_fixed::<256>(&encoded), Some(all_bytes));

        let key = std::array::from_fn(|i| i as u8);
        assert_eq!(decode_hex_fixed::<32>(&hex(&key)), Some(key));
        assert_eq!(decode_hex_fixed::<64>(&"aB".repeat(64)), Some([0xab; 64]));
    }

    #[test]
    fn fixed_hex_rejects_wrong_lengths_and_invalid_digits() {
        for len in [0, 63, 65, 128] {
            assert!(decode_hex_fixed::<32>(&"0".repeat(len)).is_none());
        }
        assert!(decode_hex_fixed::<32>(&format!("0x{}", "0".repeat(64))).is_none());
        assert!(decode_hex_fixed::<32>(&format!("0X{}", "0".repeat(64))).is_none());
        for pair in ["+1", "zz", "é"] {
            assert!(decode_hex_fixed::<32>(&pair.repeat(32)).is_none());
        }
    }
}
