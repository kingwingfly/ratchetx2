//! Attachment uploads, downloads and local file storage.

use super::{
    Engine, HISTORY_SHOWN, Inner, MAX_FILE_SIZE, NOT_SIGNED_IN_HERE, POLL_CHUNK_MAX,
    POLL_CHUNK_MIN, RETRY_MAX, RETRY_MIN, STALLED, VaultStore, WAITS_SIGN_IN, attachment_key_hash,
    origin, records, same_server,
};
use crate::content::{AttachmentPointer, Content, Kind};
use crate::preview;
use crate::preview::Sort;
use crate::state::{
    Attachment, Body, Delivery, FileView, Link, Opening, Step, UploadState, UploadView,
};
use crate::transport::{Connect, Fetch, Progress};
use crate::util::{describe, js_error, size_u64, sleep};
use crate::vault::{
    OutgoingRecord, PendingUpload, UPLOAD_STATE_ANNOUNCED, UPLOAD_STATE_STARTED,
    UPLOAD_STATE_WAITING,
};
use leptos::prelude::*;
#[cfg(target_arch = "wasm32")]
use leptos::task::spawn_local;
use session::attachment::{CHUNK_SIZE, Upload};
use session::{ErrorKind, PublicKey, attachment};
use sha2::{Digest, Sha256};
use std::cell::Cell;
use std::collections::{HashMap, HashSet};
use std::rc::Rc;
use std::sync::Arc;
use wasm_bindgen_futures::JsFuture;
use zeroize::Zeroizing;

#[cfg(all(test, not(target_arch = "wasm32")))]
type ChunkReadGate = Rc<
    std::cell::RefCell<
        Option<(
            futures_channel::oneshot::Sender<()>,
            futures_channel::oneshot::Receiver<()>,
        )>,
    >,
>;

/// Local plaintext file source for an active upload or cached sender preview.
#[derive(Clone)]
pub(super) enum ChunkSource {
    File(web_sys::File),
    #[cfg(all(test, not(target_arch = "wasm32")))]
    Bytes {
        name: String,
        mime: String,
        data: Arc<Vec<u8>>,
    },
    #[cfg(all(test, not(target_arch = "wasm32")))]
    GatedBytes {
        name: String,
        mime: String,
        data: Arc<Vec<u8>>,
        gate: ChunkReadGate,
    },
}

pub(super) enum ReadAllError {
    TooLarge(String),
    #[cfg_attr(not(target_arch = "wasm32"), allow(dead_code))]
    Unreadable,
}

impl ChunkSource {
    #[cfg(all(test, not(target_arch = "wasm32")))]
    pub(super) fn from_bytes(
        name: impl Into<String>,
        mime: impl Into<String>,
        data: impl Into<Vec<u8>>,
    ) -> Self {
        Self::Bytes {
            name: name.into(),
            mime: mime.into(),
            data: Arc::new(data.into()),
        }
    }

    #[cfg(all(test, not(target_arch = "wasm32")))]
    pub(super) fn from_gated_bytes(
        name: impl Into<String>,
        mime: impl Into<String>,
        data: impl Into<Vec<u8>>,
    ) -> (
        Self,
        futures_channel::oneshot::Receiver<()>,
        futures_channel::oneshot::Sender<()>,
    ) {
        let (entered_tx, entered_rx) = futures_channel::oneshot::channel();
        let (release_tx, release_rx) = futures_channel::oneshot::channel();
        (
            Self::GatedBytes {
                name: name.into(),
                mime: mime.into(),
                data: Arc::new(data.into()),
                gate: Rc::new(std::cell::RefCell::new(Some((entered_tx, release_rx)))),
            },
            entered_rx,
            release_tx,
        )
    }

    pub(super) fn name(&self) -> String {
        match self {
            Self::File(file) => file.name(),
            #[cfg(all(test, not(target_arch = "wasm32")))]
            Self::Bytes { name, .. } | Self::GatedBytes { name, .. } => name.clone(),
        }
    }

    pub(super) fn mime(&self) -> String {
        match self {
            Self::File(file) => file.type_(),
            #[cfg(all(test, not(target_arch = "wasm32")))]
            Self::Bytes { mime, .. } | Self::GatedBytes { mime, .. } => mime.clone(),
        }
    }

    pub(super) fn size(&self) -> u64 {
        match self {
            Self::File(file) => file.size() as u64,
            #[cfg(all(test, not(target_arch = "wasm32")))]
            Self::Bytes { data, .. } | Self::GatedBytes { data, .. } => data.len() as u64,
        }
    }

    pub(super) async fn read_all(&self) -> Result<Zeroizing<Vec<u8>>, ReadAllError> {
        match self {
            Self::File(file) => {
                let buffer = JsFuture::from(file.array_buffer())
                    .await
                    .map_err(|_| ReadAllError::Unreadable)?;
                let arr = js_sys::Uint8Array::new(&buffer);
                // R45-P3-2 + R46-P2-15: Reserve fallibly with `try_reserve_exact` inside
                // `Zeroizing<Vec<u8>>` and ALWAYS wipe the JS `Uint8Array` on both success and
                // allocation failure so large cached files never abort Wasm.
                let len = usize::try_from(arr.length()).map_err(|_| {
                    arr.fill(0, 0, arr.length());
                    ReadAllError::TooLarge(format!("{} is too large for this device", file.name()))
                })?;
                let mut bytes = Zeroizing::new(Vec::new());
                if bytes.try_reserve_exact(len).is_err() {
                    arr.fill(0, 0, arr.length());
                    return Err(ReadAllError::TooLarge(format!(
                        "{} is too large for this device",
                        file.name()
                    )));
                }
                bytes.resize(len, 0);
                arr.copy_to(&mut bytes);
                arr.fill(0, 0, arr.length());
                Ok(bytes)
            }
            #[cfg(all(test, not(target_arch = "wasm32")))]
            Self::Bytes { name, data, .. } => {
                let mut bytes = Zeroizing::new(Vec::new());
                bytes.try_reserve_exact(data.len()).map_err(|_| {
                    ReadAllError::TooLarge(format!("{name} is too large for this device"))
                })?;
                bytes.extend_from_slice(data);
                Ok(bytes)
            }
            #[cfg(all(test, not(target_arch = "wasm32")))]
            Self::GatedBytes {
                name, data, gate, ..
            } => {
                let pending = gate.borrow_mut().take();
                if let Some((entered_tx, release_rx)) = pending {
                    let _ = entered_tx.send(());
                    let _ = release_rx.await;
                }
                let mut bytes = Zeroizing::new(Vec::new());
                bytes.try_reserve_exact(data.len()).map_err(|_| {
                    ReadAllError::TooLarge(format!("{name} is too large for this device"))
                })?;
                bytes.extend_from_slice(data);
                Ok(bytes)
            }
        }
    }
}

/// Ownership scope captured when a [`ServerDeleteJob`] is scheduled (`R37-P2-6`, `R38-P2-3`).
/// Prevents stale or orphan jobs from touching a newly created replacement chat while still
/// allowing isolated/orphan IDB uploads to be cleaned up when their scope remains unchanged.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(super) enum DeleteJobTarget {
    /// Belongs to a live contact in `inner.contacts` at exact `conversation_gen`.
    LiveContact(u64),
    /// Belongs to an isolated contact in `inner.isolated_contacts` at exact `conversation_gen`;
    /// never matches a live contact in `inner.contacts`.
    IsolatedContact(u64),
    /// Truly ownerless upload/checkpoint whose peer is in neither `inner.contacts` nor
    /// `inner.isolated_contacts`; matches only while `peer` remains absent from both.
    Orphan,
}

/// Result of [`Engine::started_upload_is_failed_or_gone`], returning any matched failed/gone
/// `HistoryEntry` wrapped in [`crate::vault::ZeroizingHistoryEntry`] so callers can recover its
/// delete key while wiping plaintext/key buffers on drop (`R38-P2-5`, `R49-P3-1`, `R57-P1-1`).
pub(super) enum FailedUploadCheck {
    Active,
    /// `peer`'s own outgoing history row permanently failed (`!gone`), while another surviving
    /// live or isolated contact still holds a live outgoing reference to the same relay attachment
    /// ID (`R57-P1-1`): clean up `peer`'s dead upload without deleting an already-complete relay
    /// copy (using `only_if_incomplete = true` if still incomplete).
    FailedWithCrossPeerLiveSibling(Option<(u64, Box<crate::vault::ZeroizingHistoryEntry>)>),
    FailedOrGone(Option<(u64, Box<crate::vault::ZeroizingHistoryEntry>)>),
}

/// Scope of durable tag-25 rows authorized to be cleared locally by a [`ServerDeleteKind::DropLocalOnly`]
/// retry (`R50-P2-1`). Strictly ordered (`None < ConditionalOnly < All`) so merging a passive 404
/// retry (`None`) with a conditional retry (`ConditionalOnly`) NEVER escalates to `All`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(super) enum DurableClearScope {
    None,
    ConditionalOnly,
    All,
}

/// Outcome of executing one [`DetachedServerDelete`] outside `Engine::inner` (`R50-P2-1`,
/// `R51-P2-3`).
#[derive(Clone, Debug, Default)]
pub(super) struct DetachedDeleteOutcome {
    pub(super) settled: bool,
    pub(super) deleted_on_server: bool,
    pub(super) preserved_complete: bool,
    pub(super) rejected_keys: Vec<Zeroizing<[u8; attachment::KEY_LENGTH]>>,
    pub(super) rejected_upload_tokens: Vec<Zeroizing<[u8; session::attachment::TOKEN_LENGTH]>>,
}

type RefusedCredentialLists = (
    Vec<Zeroizing<[u8; attachment::KEY_LENGTH]>>,
    Vec<Zeroizing<[u8; session::attachment::TOKEN_LENGTH]>>,
);

/// Aggregated outcomes across a batch of server attachment deletes (`R50-P2-1`, `R50-P2-4`,
/// `R50-P2-5`, `R51-P2-2`), propagated from pre-loop restore/cancel passes into `Engine::sync()`
/// Loops 1–3. Tracks unconditional relay attempts separately from conditional checks so a
/// conditional `200 OK { deleted: false }` (`preserved_complete`) never suppresses a same-pass
/// unconditional delete.
#[derive(Default)]
pub(super) struct ServerDeleteBatchReport {
    pub(super) attempted_ids: HashSet<[u8; 16]>,
    pub(super) attempted_unconditional_ids: HashSet<[u8; 16]>,
    pub(super) confirmed_deleted_ids: HashSet<[u8; 16]>,
    pub(super) confirmed_preserved_complete_ids: HashSet<[u8; 16]>,
    pub(super) refused_creds_by_id: HashMap<[u8; 16], RefusedCredentialLists>,
}

impl ServerDeleteBatchReport {
    pub(super) fn record_attempt(&mut self, id: [u8; 16], is_conditional: bool) {
        self.attempted_ids.insert(id);
        if !is_conditional {
            self.attempted_unconditional_ids.insert(id);
        }
    }

    pub(super) fn should_skip_relay_rpc(&self, id: &[u8; 16], is_conditional: bool) -> bool {
        if is_conditional {
            self.attempted_ids.contains(id)
        } else {
            self.attempted_unconditional_ids.contains(id)
                || (self.attempted_ids.contains(id)
                    && !self.confirmed_preserved_complete_ids.contains(id))
        }
    }

    pub(super) fn record_refused(
        &mut self,
        id: [u8; 16],
        keys: &[Zeroizing<[u8; attachment::KEY_LENGTH]>],
        tokens: &[Zeroizing<[u8; session::attachment::TOKEN_LENGTH]>],
    ) {
        if keys.is_empty() && tokens.is_empty() {
            return;
        }
        let (refused_keys, refused_tokens) = self.refused_creds_by_id.entry(id).or_default();
        for k in keys {
            push_unique_delete_key(refused_keys, k.clone());
        }
        for t in tokens {
            push_unique_upload_token(refused_tokens, t.clone());
        }
    }

    pub(super) fn merge(&mut self, other: Self) {
        self.attempted_ids.extend(other.attempted_ids);
        self.attempted_unconditional_ids
            .extend(other.attempted_unconditional_ids);
        self.confirmed_deleted_ids
            .extend(other.confirmed_deleted_ids);
        self.confirmed_preserved_complete_ids
            .extend(other.confirmed_preserved_complete_ids);
        for (id, (keys, tokens)) in other.refused_creds_by_id {
            self.record_refused(id, &keys, &tokens);
        }
    }
}

/// Outcome of executing one [`ServerDeleteJob`] outside `Engine::inner` (`R41-P2-7`, `R41-P2-8`,
/// `R42-P2-3`, `R43-P2-11`, `R50-P2-5`). Carries exact credentials rejected with
/// `ErrorKind::Protocol` and any surviving untried/transient credentials so callers never wipe
/// concurrently staged working keys or resend permanently refused credentials.
#[derive(Clone, Debug)]
pub(super) struct ServerDeleteResult {
    pub(super) confirmed: bool,
    pub(super) deleted_on_server: bool,
    pub(super) preserved_complete: bool,
    pub(super) note_gone_ok: bool,
    pub(super) rejected_keys: Vec<Zeroizing<[u8; attachment::KEY_LENGTH]>>,
    pub(super) rejected_upload_tokens: Vec<Zeroizing<[u8; session::attachment::TOKEN_LENGTH]>>,
    pub(super) preserve_keys: Vec<Zeroizing<[u8; attachment::KEY_LENGTH]>>,
    pub(super) preserve_tokens: Vec<Zeroizing<[u8; session::attachment::TOKEN_LENGTH]>>,
}

impl ServerDeleteResult {
    fn unconfirmed() -> Self {
        Self {
            confirmed: false,
            deleted_on_server: false,
            preserved_complete: false,
            note_gone_ok: false,
            rejected_keys: Vec::new(),
            rejected_upload_tokens: Vec::new(),
            preserve_keys: Vec::new(),
            preserve_tokens: Vec::new(),
        }
    }
}

/// Append a 32-byte attachment delete key to `keys` if it is not already present (`R41-P2-9`).
pub(super) fn push_unique_delete_key(
    keys: &mut Vec<Zeroizing<[u8; attachment::KEY_LENGTH]>>,
    key: Zeroizing<[u8; attachment::KEY_LENGTH]>,
) {
    if !keys
        .iter()
        .any(|existing| existing.as_slice() == key.as_slice())
    {
        keys.push(key);
    }
}

/// Append a 16-byte attachment upload token to `tokens` if it is not already present (`R43-P2-11`).
pub(super) fn push_unique_upload_token(
    tokens: &mut Vec<Zeroizing<[u8; session::attachment::TOKEN_LENGTH]>>,
    token: Zeroizing<[u8; session::attachment::TOKEN_LENGTH]>,
) {
    if !tokens
        .iter()
        .any(|existing| existing.as_slice() == token.as_slice())
    {
        tokens.push(token);
    }
}

/// Build an [`Upload`] handle suitable solely for token-based `CancelUpload` RPCs when only a
/// durable 16-byte upload token is known (`R42-P2-11`). Paired with `CancelUploadToken` so the
/// synthetic zero key is never tried as a key-based delete fallback.
pub(super) fn upload_for_cancel_token(
    id: [u8; 16],
    token: Zeroizing<[u8; session::attachment::TOKEN_LENGTH]>,
) -> Upload {
    Upload::resume_with_digests(
        id,
        token,
        Zeroizing::new([0u8; attachment::KEY_LENGTH]),
        1,
        0,
        HashMap::new(),
    )
}

/// Network deletion job prepared under `Engine::inner` and executed outside the lock so slow
/// server deletes never freeze chat/streaming/UI.
pub(super) struct ServerDeleteJob {
    server: String,
    pub(super) id: [u8; 16],
    pub(super) history_index: Option<u64>,
    /// Contact/orphan scope when this job was scheduled (`R37-P2-6`, `R38-P2-3`), preventing
    /// racing `forget_upload` / `note_gone` / retry re-insertion against deleted or recreated chats.
    pub(super) target: DeleteJobTarget,
    pub(super) name: String,
    pub(super) kind: ServerDeleteKind,
    /// Independent 32-byte encryption/delete keys (e.g. from `HistoryEntry`, `OutgoingRecord`,
    /// or durable tag 25) tried if the primary upload token or delete key receives a permanent
    /// `ErrorKind::Protocol` refusal (`R39-P2-4`, `R41-P2-9`).
    pub(super) fallback_delete_keys: Vec<Zeroizing<[u8; attachment::KEY_LENGTH]>>,
    /// Independent 16-byte upload tokens (e.g. from durable tag 25 or `PendingUpload`) tried if
    /// the primary token or key receives a permanent `ErrorKind::Protocol` refusal (`R43-P2-11`).
    pub(super) fallback_upload_tokens: Vec<Zeroizing<[u8; session::attachment::TOKEN_LENGTH]>>,
    /// Permanently `Protocol`-refused 32-byte delete keys already known for this job (`R65-P2-4`),
    /// seeded into `finish_server_delete_one_inner` so fallback harvesting never re-submits them.
    pub(super) pre_rejected_keys: Vec<Zeroizing<[u8; attachment::KEY_LENGTH]>>,
    /// Permanently `Protocol`-refused 16-byte upload tokens already known for this job (`R65-P2-4`),
    /// seeded into `finish_server_delete_one_inner` so fallback harvesting never re-submits them.
    pub(super) pre_rejected_upload_tokens: Vec<Zeroizing<[u8; session::attachment::TOKEN_LENGTH]>>,
    /// When `true`, the local `PendingUpload` / `UploadCheckpoint` was intentionally retained in
    /// IndexedDB until server deletion confirms, so offline relay failures never strand blobs
    /// (`R36-P2-5`).
    pub(super) forget_after_delete: bool,
    /// When `true`, a live local `UPLOAD_STATE_WAITING` placeholder on `peer` currently shares
    /// `id` (`R65-P1-3`), so confirmed relay deletion records `confirmed_deleted_ids` without
    /// inserting `id` into global `cancelled` or evicting waiting UI cards.
    pub(super) preserve_waiting_id: bool,
}

/// Peerless, filename-free in-memory relay deletion retry for an already-deleted (or
/// deleted-and-recreated) chat (`R37-P2-6`). Retried outside `Engine::inner` with zero vault or
/// peer touches and wiped on lock / teardown.
pub(super) struct DetachedServerDelete {
    pub(super) server: String,
    pub(super) id: [u8; 16],
    pub(super) kind: DetachedServerDeleteKind,
    pub(super) fallback_delete_keys: Vec<Zeroizing<[u8; attachment::KEY_LENGTH]>>,
    pub(super) fallback_upload_tokens: Vec<Zeroizing<[u8; session::attachment::TOKEN_LENGTH]>>,
}

pub(super) enum DetachedServerDeleteKind {
    CancelUpload(Upload),
    /// Token-only `CancelUpload` reconstructed from durable tag 25; on `Protocol` refusal, falls
    /// back solely to `fallback_upload_tokens` and `fallback_delete_keys` (never `upload.key()`).
    CancelUploadToken(Upload),
    CancelUploadIfIncomplete(Upload),
    /// Token-only conditional `CancelUpload` (`only_if_incomplete = true`) whose `upload.key()` is
    /// synthetic and must never be tried as a delete-key fallback (`R43-P2-3`).
    CancelUploadTokenIfIncomplete(Upload),
    DeleteCompleted(Zeroizing<[u8; attachment::KEY_LENGTH]>),
    DeleteCompletedIfIncomplete(Zeroizing<[u8; attachment::KEY_LENGTH]>),
}

impl DetachedServerDeleteKind {
    pub(super) fn is_conditional(&self) -> bool {
        matches!(
            self,
            Self::CancelUploadIfIncomplete(_)
                | Self::CancelUploadTokenIfIncomplete(_)
                | Self::DeleteCompletedIfIncomplete(_)
        )
    }

    /// Upgrade a conditional detached delete to unconditional when durable tag 25 already records
    /// unconditional delete intent for the same ID (`R51-P2-1`).
    pub(super) fn upgrade_to_unconditional(&mut self) {
        let placeholder = Self::DeleteCompleted(Zeroizing::new([0u8; attachment::KEY_LENGTH]));
        let upgraded = match std::mem::replace(self, placeholder) {
            Self::CancelUploadIfIncomplete(u) => Self::CancelUpload(u),
            Self::CancelUploadTokenIfIncomplete(u) => Self::CancelUploadToken(u),
            Self::DeleteCompletedIfIncomplete(k) => Self::DeleteCompleted(k),
            other => other,
        };
        *self = upgraded;
    }
}

pub(super) enum ServerDeleteKind {
    CancelUpload(Upload),
    /// Token-only `CancelUpload` reconstructed from durable tag 25 (`R42-P2-11`); on `Protocol`
    /// refusal, tries durable tag-25 keys and `fallback_delete_keys` without touching the
    /// synthetic `upload.key()`.
    CancelUploadToken(Upload),
    /// Token-only conditional `CancelUpload` (`only_if_incomplete = true`) reconstructed from a
    /// conditional durable tag-25 row (`R49-P2-1`); preserves already-complete blobs on the relay
    /// while cleaning up unfinished uploads after offline chat deletion + reload.
    CancelUploadTokenIfIncomplete(Upload),
    DeleteCompleted(Zeroizing<[u8; attachment::KEY_LENGTH]>),
    /// Conditional delete (`only_if_incomplete = true`) used when retiring an already-dispatched
    /// upload whose local `PendingUpload` disappeared or became corrupt, or when retrying a
    /// conditional durable tag-25 row (`R34-P2-1`, `R49-P2-1`), so any server-complete copy is
    /// preserved while genuinely incomplete orphan chunks are cleaned up.
    DeleteCompletedIfIncomplete(Zeroizing<[u8; attachment::KEY_LENGTH]>),
    /// Server deletion already confirmed; only the deferred local `vault.forget_upload` remains
    /// to retry once IndexedDB recovers (`R36-P2-5`, `R40-P2-6`). Never clears durable tag 25.
    ForgetOnly,
    /// Relay permanently refused all previously tried credentials (`Protocol`), and reading
    /// `PendingUpload` from IndexedDB hit a transient storage error (`R62-P1-2`); retry locally
    /// on the next sync without sending rejected RPCs or erasing `PendingUpload` until we confirm
    /// whether untried credentials exist in `PendingUpload`.
    RecheckPendingCredentials {
        only_if_incomplete: bool,
        rejected_keys: Vec<Zeroizing<[u8; attachment::KEY_LENGTH]>>,
        rejected_upload_tokens: Vec<Zeroizing<[u8; session::attachment::TOKEN_LENGTH]>>,
    },
    /// Server deletion (or conditional already-complete confirmation) already succeeded; only
    /// local `note_gone` (when `needs_note_gone` is `true`), upload drop/forget, and/or durable
    /// tag-25 clearing remain to retry once IndexedDB recovers (`R43-P2-4`, `R44-P2-4`,
    /// `R49-P2-1`, `R49-P3-3`, `R50-P2-1`). `clear_scope` is strictly ordered so passive retries
    /// (`None`) merged with conditional retries (`ConditionalOnly`) never escalate to `All`, and
    /// `relay_deleted == false` replays `forget_upload_if_target_matches` without marking an
    /// already-complete attachment cancelled or gone.
    DropLocalOnly {
        clear_scope: DurableClearScope,
        needs_note_gone: bool,
        relay_deleted: bool,
        passive_404: bool,
    },
}

impl ServerDeleteKind {
    pub(super) fn is_local_only(&self) -> bool {
        matches!(
            self,
            Self::DropLocalOnly { .. } | Self::RecheckPendingCredentials { .. } | Self::ForgetOnly
        )
    }

    pub(super) fn is_conditional(&self) -> bool {
        matches!(
            self,
            Self::CancelUploadTokenIfIncomplete(_)
                | Self::DeleteCompletedIfIncomplete(_)
                | Self::RecheckPendingCredentials {
                    only_if_incomplete: true,
                    ..
                }
        )
    }

    /// Whether this job carries unconditional relay-delete intent (`R63-P1-1`), including an
    /// unconditional `RecheckPendingCredentials { only_if_incomplete: false, .. }` awaiting IDB
    /// recovery to harvest untried `PendingUpload` credentials.
    pub(super) fn has_unconditional_delete_intent(&self) -> bool {
        matches!(
            self,
            Self::CancelUpload(_)
                | Self::CancelUploadToken(_)
                | Self::DeleteCompleted(_)
                | Self::RecheckPendingCredentials {
                    only_if_incomplete: false,
                    ..
                }
        )
    }

    /// Upgrade a conditional server delete to unconditional when durable tag 25 already records
    /// unconditional delete intent for the same ID (`R51-P2-1`).
    pub(super) fn upgrade_to_unconditional(&mut self) {
        let upgraded = match std::mem::replace(self, Self::ForgetOnly) {
            Self::CancelUploadTokenIfIncomplete(u) => Self::CancelUploadToken(u),
            Self::DeleteCompletedIfIncomplete(k) => Self::DeleteCompleted(k),
            Self::RecheckPendingCredentials {
                rejected_keys,
                rejected_upload_tokens,
                ..
            } => Self::RecheckPendingCredentials {
                only_if_incomplete: false,
                rejected_keys,
                rejected_upload_tokens,
            },
            other => other,
        };
        *self = upgraded;
    }
}

/// Typed local-cleanup result returned by [`Engine::finish_server_delete_with_local_cleanup`]
/// (`R62-P1-2`, `R62-P2-7`) so callers convert a `Protocol`-exhausted confirmation to `ForgetOnly`
/// STRICTLY when `vault.forget_upload` itself failed transiently after confirming zero untried
/// credentials remain in `PendingUpload`.
#[derive(Debug)]
pub(super) enum LocalCleanupOutcome {
    Ok,
    ForgetUploadErr(String),
    UntriedCredentials {
        err: String,
        untried_token: Option<Zeroizing<[u8; session::attachment::TOKEN_LENGTH]>>,
        untried_key: Option<Zeroizing<[u8; attachment::KEY_LENGTH]>>,
    },
    OtherErr(String),
}

impl LocalCleanupOutcome {
    #[cfg(test)]
    pub(super) fn is_ok(&self) -> bool {
        matches!(self, Self::Ok)
    }

    #[cfg(test)]
    pub(super) fn unwrap(self) {
        if let Some(err) = self.err_str() {
            panic!("LocalCleanupOutcome::unwrap failed: {err}");
        }
    }

    pub(super) fn is_err(&self) -> bool {
        !matches!(self, Self::Ok)
    }

    pub(super) fn err_str(&self) -> Option<&str> {
        match self {
            Self::Ok => None,
            Self::ForgetUploadErr(e)
            | Self::UntriedCredentials { err: e, .. }
            | Self::OtherErr(e) => Some(e.as_str()),
        }
    }
}

/// Convert `job` for retry after a confirmed server delete outcome (`deleted_on_server`,
/// `preserved_complete`, or `Protocol`-exhausted) based on the exact [`LocalCleanupOutcome`]
/// (`R62-P1-2`, `R62-P2-7`, `R62-P3-6`). Returns `true` if `job` was updated and should be
/// requeued.
pub(super) fn prepare_confirmed_local_retry(
    job: &mut ServerDeleteJob,
    res: &ServerDeleteResult,
    local: &LocalCleanupOutcome,
) -> bool {
    if convert_job_for_confirmed_local_retry(job, res) {
        return true;
    }
    if !job.forget_after_delete {
        return false;
    }
    match local {
        LocalCleanupOutcome::ForgetUploadErr(_) => {
            job.kind = ServerDeleteKind::ForgetOnly;
            job.fallback_delete_keys.clear();
            job.fallback_upload_tokens.clear();
            job.pre_rejected_keys.clear();
            job.pre_rejected_upload_tokens.clear();
            true
        }
        LocalCleanupOutcome::UntriedCredentials {
            untried_token,
            untried_key,
            ..
        } => {
            let only_if_incomplete = job.kind.is_conditional();
            job.fallback_delete_keys.clear();
            job.fallback_upload_tokens.clear();
            let mut rejected_keys = Vec::new();
            let mut rejected_upload_tokens = Vec::new();
            for k in &job.pre_rejected_keys {
                push_unique_delete_key(&mut rejected_keys, k.clone());
            }
            for tok in &job.pre_rejected_upload_tokens {
                push_unique_upload_token(&mut rejected_upload_tokens, tok.clone());
            }
            if let ServerDeleteKind::RecheckPendingCredentials {
                rejected_keys: prev_keys,
                rejected_upload_tokens: prev_tokens,
                ..
            } = &job.kind
            {
                for k in prev_keys {
                    push_unique_delete_key(&mut rejected_keys, k.clone());
                }
                for tok in prev_tokens {
                    push_unique_upload_token(&mut rejected_upload_tokens, tok.clone());
                }
            }
            for k in &res.rejected_keys {
                push_unique_delete_key(&mut rejected_keys, k.clone());
            }
            for tok in &res.rejected_upload_tokens {
                push_unique_upload_token(&mut rejected_upload_tokens, tok.clone());
            }
            if let Some(tok) = untried_token {
                let u = upload_for_cancel_token(job.id, tok.clone());
                job.kind = if only_if_incomplete {
                    ServerDeleteKind::CancelUploadTokenIfIncomplete(u)
                } else {
                    ServerDeleteKind::CancelUploadToken(u)
                };
                if let Some(key) = untried_key {
                    push_unique_delete_key(&mut job.fallback_delete_keys, key.clone());
                }
                job.pre_rejected_keys = rejected_keys;
                job.pre_rejected_upload_tokens = rejected_upload_tokens;
                true
            } else if let Some(key) = untried_key {
                job.kind = if only_if_incomplete {
                    ServerDeleteKind::DeleteCompletedIfIncomplete(key.clone())
                } else {
                    ServerDeleteKind::DeleteCompleted(key.clone())
                };
                job.pre_rejected_keys = rejected_keys;
                job.pre_rejected_upload_tokens = rejected_upload_tokens;
                true
            } else {
                job.pre_rejected_keys.clear();
                job.pre_rejected_upload_tokens.clear();
                job.kind = ServerDeleteKind::RecheckPendingCredentials {
                    only_if_incomplete,
                    rejected_keys,
                    rejected_upload_tokens,
                };
                true
            }
        }
        LocalCleanupOutcome::Ok | LocalCleanupOutcome::OtherErr(_) => false,
    }
}

/// Convert `job` into a `DropLocalOnly` retry when `res` confirmed either `deleted_on_server` OR
/// `preserved_complete` (`R50-P2-1`, `R57-P2-12`), preserving any prior narrower `clear_scope`
/// and `passive_404` flag on an existing `DropLocalOnly` job. Returns `true` if converted (`false`
/// if `res` was `Protocol`-exhausted).
pub(super) fn convert_job_for_confirmed_local_retry(
    job: &mut ServerDeleteJob,
    res: &ServerDeleteResult,
) -> bool {
    if res.deleted_on_server {
        let (clear_scope, passive_404, orig_needs_note_gone) = match job.kind {
            ServerDeleteKind::DropLocalOnly {
                clear_scope,
                passive_404,
                needs_note_gone,
                ..
            } => (clear_scope, passive_404, needs_note_gone),
            _ => (DurableClearScope::All, false, false),
        };
        let needs_note_gone = if passive_404 && clear_scope == DurableClearScope::None {
            orig_needs_note_gone
        } else {
            !res.note_gone_ok
                && matches!(
                    job.target,
                    DeleteJobTarget::LiveContact(_) | DeleteJobTarget::IsolatedContact(_)
                )
        };
        job.kind = ServerDeleteKind::DropLocalOnly {
            clear_scope,
            needs_note_gone,
            relay_deleted: true,
            passive_404: passive_404 && clear_scope == DurableClearScope::None,
        };
        job.pre_rejected_keys.clear();
        job.pre_rejected_upload_tokens.clear();
        true
    } else if res.preserved_complete {
        let clear_scope = match job.kind {
            ServerDeleteKind::DropLocalOnly { clear_scope, .. } => clear_scope,
            _ => DurableClearScope::ConditionalOnly,
        };
        job.kind = ServerDeleteKind::DropLocalOnly {
            clear_scope,
            needs_note_gone: false,
            relay_deleted: false,
            passive_404: false,
        };
        job.pre_rejected_keys.clear();
        job.pre_rejected_upload_tokens.clear();
        true
    } else {
        false
    }
}

/// Advance `job` past any permanently `Protocol`-refused primary/fallback credentials and absorb
/// any surviving untried/transient credentials discovered during fallback execution (`R50-P2-5`,
/// `R65-P2-4`).
pub(super) fn trim_server_delete_job_past_rejected(
    job: &mut ServerDeleteJob,
    res: &ServerDeleteResult,
) {
    for k in &res.rejected_keys {
        push_unique_delete_key(&mut job.pre_rejected_keys, k.clone());
    }
    for tok in &res.rejected_upload_tokens {
        push_unique_upload_token(&mut job.pre_rejected_upload_tokens, tok.clone());
    }
    if job.pre_rejected_keys.is_empty()
        && job.pre_rejected_upload_tokens.is_empty()
        && res.preserve_keys.is_empty()
        && res.preserve_tokens.is_empty()
    {
        return;
    }
    let only_if_incomplete = matches!(
        job.kind,
        ServerDeleteKind::CancelUploadTokenIfIncomplete(_)
            | ServerDeleteKind::DeleteCompletedIfIncomplete(_)
    );
    let tok_rejected = |t: &[u8]| {
        job.pre_rejected_upload_tokens
            .iter()
            .any(|r| r.as_slice() == t)
    };
    let key_rejected = |k: &[u8]| job.pre_rejected_keys.iter().any(|r| r.as_slice() == k);
    let mut surviving_tokens = Vec::new();
    for tok in res
        .preserve_tokens
        .iter()
        .chain(job.fallback_upload_tokens.iter())
    {
        if !tok_rejected(tok.as_slice()) {
            push_unique_upload_token(&mut surviving_tokens, tok.clone());
        }
    }
    let mut surviving_keys = Vec::new();
    for k in res
        .preserve_keys
        .iter()
        .chain(job.fallback_delete_keys.iter())
    {
        if !key_rejected(k.as_slice()) {
            push_unique_delete_key(&mut surviving_keys, k.clone());
        }
    }
    let mut downgrade_to_token_only: Option<Zeroizing<[u8; session::attachment::TOKEN_LENGTH]>> =
        None;
    let primary_rejected = match &job.kind {
        ServerDeleteKind::CancelUpload(u) => {
            if tok_rejected(u.token()) {
                if !key_rejected(u.key()) {
                    push_unique_delete_key(&mut surviving_keys, Zeroizing::new(*u.key()));
                }
                true
            } else {
                if key_rejected(u.key()) {
                    downgrade_to_token_only = Some(Zeroizing::new(*u.token()));
                }
                false
            }
        }
        ServerDeleteKind::CancelUploadToken(u)
        | ServerDeleteKind::CancelUploadTokenIfIncomplete(u) => tok_rejected(u.token()),
        ServerDeleteKind::DeleteCompleted(k) | ServerDeleteKind::DeleteCompletedIfIncomplete(k) => {
            key_rejected(k.as_slice())
        }
        ServerDeleteKind::ForgetOnly
        | ServerDeleteKind::RecheckPendingCredentials { .. }
        | ServerDeleteKind::DropLocalOnly { .. } => false,
    };
    if let Some(tok) = downgrade_to_token_only {
        let u = upload_for_cancel_token(job.id, tok);
        job.kind = if only_if_incomplete {
            ServerDeleteKind::CancelUploadTokenIfIncomplete(u)
        } else {
            ServerDeleteKind::CancelUploadToken(u)
        };
    }
    if primary_rejected {
        if !surviving_tokens.is_empty() {
            let next_tok = surviving_tokens.remove(0);
            let u = upload_for_cancel_token(job.id, next_tok);
            job.kind = if only_if_incomplete {
                ServerDeleteKind::CancelUploadTokenIfIncomplete(u)
            } else {
                ServerDeleteKind::CancelUploadToken(u)
            };
        } else if !surviving_keys.is_empty() {
            let next_key = surviving_keys.remove(0);
            job.kind = if only_if_incomplete {
                ServerDeleteKind::DeleteCompletedIfIncomplete(next_key)
            } else {
                ServerDeleteKind::DeleteCompleted(next_key)
            };
        }
    }
    job.fallback_upload_tokens = surviving_tokens;
    job.fallback_delete_keys = surviving_keys;
}

/// Strip definitively `Protocol`-refused keys/tokens from a runnable [`ServerDeleteJob`] (e.g.
/// when merging a `RecheckPendingCredentials` entry with a higher-rank job in `runtime.rs`,
/// `R64-P2-6`), downgrading `CancelUpload` to `CancelUploadToken` if only its key was refused.
/// Returns `false` when no unrefused primary or fallback credential survives.
pub(super) fn trim_server_delete_job_against_rejected_lists(
    job: &mut ServerDeleteJob,
    rejected_keys: &[Zeroizing<[u8; attachment::KEY_LENGTH]>],
    rejected_tokens: &[Zeroizing<[u8; session::attachment::TOKEN_LENGTH]>],
) -> bool {
    if job.kind.is_local_only() || (rejected_keys.is_empty() && rejected_tokens.is_empty()) {
        return true;
    }
    let only_if_incomplete = job.kind.is_conditional();
    let tok_rejected = |t: &[u8]| rejected_tokens.iter().any(|r| r.as_slice() == t);
    let key_rejected = |k: &[u8]| rejected_keys.iter().any(|r| r.as_slice() == k);
    let mut surviving_tokens = Vec::new();
    for tok in &job.fallback_upload_tokens {
        if !tok_rejected(tok.as_slice()) {
            push_unique_upload_token(&mut surviving_tokens, tok.clone());
        }
    }
    let mut surviving_keys = Vec::new();
    for k in &job.fallback_delete_keys {
        if !key_rejected(k.as_slice()) {
            push_unique_delete_key(&mut surviving_keys, k.clone());
        }
    }
    let mut downgrade_to_token_only: Option<Zeroizing<[u8; session::attachment::TOKEN_LENGTH]>> =
        None;
    let primary_rejected = match &job.kind {
        ServerDeleteKind::CancelUpload(u) => {
            if tok_rejected(u.token()) {
                if !key_rejected(u.key()) {
                    push_unique_delete_key(&mut surviving_keys, Zeroizing::new(*u.key()));
                }
                true
            } else {
                if key_rejected(u.key()) {
                    downgrade_to_token_only = Some(Zeroizing::new(*u.token()));
                }
                false
            }
        }
        ServerDeleteKind::CancelUploadToken(u)
        | ServerDeleteKind::CancelUploadTokenIfIncomplete(u) => tok_rejected(u.token()),
        ServerDeleteKind::DeleteCompleted(k) | ServerDeleteKind::DeleteCompletedIfIncomplete(k) => {
            key_rejected(k.as_slice())
        }
        ServerDeleteKind::ForgetOnly
        | ServerDeleteKind::RecheckPendingCredentials { .. }
        | ServerDeleteKind::DropLocalOnly { .. } => return true,
    };
    if let Some(tok) = downgrade_to_token_only {
        let u = upload_for_cancel_token(job.id, tok);
        job.kind = if only_if_incomplete {
            ServerDeleteKind::CancelUploadTokenIfIncomplete(u)
        } else {
            ServerDeleteKind::CancelUploadToken(u)
        };
    }
    if primary_rejected {
        if !surviving_tokens.is_empty() {
            let next_tok = surviving_tokens.remove(0);
            let u = upload_for_cancel_token(job.id, next_tok);
            job.kind = if only_if_incomplete {
                ServerDeleteKind::CancelUploadTokenIfIncomplete(u)
            } else {
                ServerDeleteKind::CancelUploadToken(u)
            };
        } else if !surviving_keys.is_empty() {
            let next_key = surviving_keys.remove(0);
            job.kind = if only_if_incomplete {
                ServerDeleteKind::DeleteCompletedIfIncomplete(next_key)
            } else {
                ServerDeleteKind::DeleteCompleted(next_key)
            };
        } else {
            return false;
        }
    }
    job.fallback_upload_tokens = surviving_tokens;
    job.fallback_delete_keys = surviving_keys;
    true
}

/// Advance a [`DetachedServerDelete`] past any permanently `Protocol`-refused keys/tokens recorded
/// earlier in the same `sync()` pass (`R51-P2-3`). Returns `false` if NO unrefused credentials
/// remain (so Loop 3 drops the exhausted entry immediately instead of re-queuing refused creds).
pub(super) fn trim_detached_server_delete_past_rejected(
    job: &mut DetachedServerDelete,
    rejected_keys: &[Zeroizing<[u8; attachment::KEY_LENGTH]>],
    rejected_tokens: &[Zeroizing<[u8; session::attachment::TOKEN_LENGTH]>],
) -> bool {
    if rejected_keys.is_empty() && rejected_tokens.is_empty() {
        return true;
    }
    let only_if_incomplete = job.kind.is_conditional();
    let tok_rejected = |t: &[u8]| rejected_tokens.iter().any(|r| r.as_slice() == t);
    let key_rejected = |k: &[u8]| rejected_keys.iter().any(|r| r.as_slice() == k);
    let mut surviving_tokens = Vec::new();
    for tok in &job.fallback_upload_tokens {
        if !tok_rejected(tok.as_slice()) {
            push_unique_upload_token(&mut surviving_tokens, tok.clone());
        }
    }
    let mut surviving_keys = Vec::new();
    for k in &job.fallback_delete_keys {
        if !key_rejected(k.as_slice()) {
            push_unique_delete_key(&mut surviving_keys, k.clone());
        }
    }
    let mut downgrade_to_token_only: Option<Zeroizing<[u8; session::attachment::TOKEN_LENGTH]>> =
        None;
    let primary_rejected = match &job.kind {
        DetachedServerDeleteKind::CancelUpload(u)
        | DetachedServerDeleteKind::CancelUploadIfIncomplete(u) => {
            if tok_rejected(u.token()) {
                if !key_rejected(u.key()) {
                    push_unique_delete_key(&mut surviving_keys, Zeroizing::new(*u.key()));
                }
                true
            } else {
                // R52-P3-2: If the embedded delete key was definitively `Protocol`-rejected while
                // the upload token survived, convert the primary to the token-only variant
                // (preserving `only_if_incomplete`) so later fallback cannot re-extract and
                // resubmit the rejected key.
                if key_rejected(u.key()) {
                    downgrade_to_token_only = Some(Zeroizing::new(*u.token()));
                }
                false
            }
        }
        DetachedServerDeleteKind::CancelUploadToken(u)
        | DetachedServerDeleteKind::CancelUploadTokenIfIncomplete(u) => tok_rejected(u.token()),
        DetachedServerDeleteKind::DeleteCompleted(k)
        | DetachedServerDeleteKind::DeleteCompletedIfIncomplete(k) => key_rejected(k.as_slice()),
    };
    if let Some(tok) = downgrade_to_token_only {
        let u = upload_for_cancel_token(job.id, tok);
        job.kind = if only_if_incomplete {
            DetachedServerDeleteKind::CancelUploadTokenIfIncomplete(u)
        } else {
            DetachedServerDeleteKind::CancelUploadToken(u)
        };
    }
    if primary_rejected {
        if !surviving_tokens.is_empty() {
            let next_tok = surviving_tokens.remove(0);
            let u = upload_for_cancel_token(job.id, next_tok);
            job.kind = if only_if_incomplete {
                DetachedServerDeleteKind::CancelUploadTokenIfIncomplete(u)
            } else {
                DetachedServerDeleteKind::CancelUploadToken(u)
            };
        } else if !surviving_keys.is_empty() {
            let next_key = surviving_keys.remove(0);
            job.kind = if only_if_incomplete {
                DetachedServerDeleteKind::DeleteCompletedIfIncomplete(next_key)
            } else {
                DetachedServerDeleteKind::DeleteCompleted(next_key)
            };
        } else {
            return false;
        }
    }
    job.fallback_upload_tokens = surviving_tokens;
    job.fallback_delete_keys = surviving_keys;
    true
}

/// First-attempt auth probe signal reported by `resume_upload_source_with_mode` during
/// `resume_paused_for_sign_in_batch` so one upload entering `PutChunk` retry backoff never starves
/// unrelated paused uploads (`R34-P2-6`).
#[derive(Clone, Copy, PartialEq, Eq)]
enum AuthProbe {
    /// Authenticated `PutChunk` succeeded: all remaining paused uploads may launch immediately.
    Proven,
    /// `PutChunk` hit same-origin `403 SignInRequired`: halt the batch and re-queue remaining items.
    SignInRequired,
    /// First attempt did not hit `403` (e.g. entered `503` retry backoff or hit a local/404 error):
    /// move on to the next paused upload while this one proceeds independently.
    Continue,
}

/// Post-epilogue flag action returned by `upload_chunks_with_mode` so `run_upload_with_mode` arms
/// `paused_for_sign_in` / `start_waiting_needed` strictly AFTER releasing `running_guard` (`R34-P2-2`).
#[derive(Clone, Copy, PartialEq, Eq)]
enum PostUploadStop {
    None,
    /// Re-queue a sign-in-paused upload; `wake` is `true` for stale-403 `PutChunk` retries and
    /// foreground storage errors, and `false` for background IDB write failures so `Engine::run`
    /// preserves polling backoff instead of spinning (`R37-P2-1`).
    RetryPausedForSignIn {
        wake: bool,
    },
    PauseForSignIn {
        ask_sign_in_bg: bool,
        auth_epoch: u64,
    },
}

#[derive(Clone, Copy, Default)]
pub(super) struct FailOutboxStageOpts {
    /// Whether `recovered_pointer` was fabricated as a synthetic empty placeholder (`R58-P3-2`).
    pub(super) recovered_pointer_is_synthetic: bool,
    /// Skip durable tag-25 staging when a live same-peer sibling owns the attachment (`R58-P1-1`).
    pub(super) skip_tag25_staging: bool,
    /// Stage durable tag-25 as conditional (`only_if_incomplete = true`) when a cross-peer live
    /// sibling references the attachment (`R58-P1-1`).
    pub(super) only_if_incomplete: bool,
    /// Optional authenticated 32-byte content digest of the failing outbox row so a colliding
    /// `Delivery::Sent | Read | Downloaded` (or distinct `Pending`) history entry sharing
    /// `(index, id)` is never overwritten (`R59-P2-10`).
    pub(super) expected_digest: Option<[u8; 32]>,
    /// Optional fallback `PendingUpload.expires` applied strictly AFTER `entry_belongs` is
    /// evaluated (and on missing/corrupt tombstones) so mutating `recovered_pointer.expires` ahead
    /// of ownership checks never causes classification/settlement divergence (`R60-P2-7`).
    pub(super) fallback_expires: u64,
}

/// Outcome of announcing a newly allocated or resumed upload (`R60-P1-8`).
enum AnnounceOutcome {
    /// Announcement succeeded and returned `(pending, flushed_new)`.
    Announced(Box<PendingUpload>, bool),
    /// Cleanup was already performed (sibling-aware `FailedOrGone` / `FailedWithCrossPeerLiveSibling`
    /// or concurrent `cancel_upload` / `delete_inner`); caller must NOT run unconditional
    /// compensating `cancel_allocated_upload_or_detach`.
    AlreadySettled,
    /// Fresh server allocation was not announced and no other path owns cleanup; caller should
    /// cancel the allocation unconditionally.
    NeedsCancelAllocation,
}

/// Mode for settling a corrupt/missing waiting upload during resume (`R60-P2-1`).
#[derive(Clone, Copy, PartialEq, Eq)]
enum CorruptWaitingSettleMode {
    /// No surviving non-waiting outbox row for this ID on `peer`.
    Standalone,
    /// Coexisting non-waiting outbox row on a non-`WAITING` (state 0 / `STARTED` / `ANNOUNCED`)
    /// checkpoint: settle ONLY the waiting outbox row without forgetting the shared checkpoint,
    /// peer-cancelling, or clearing UI/caches before `handle_missing_or_corrupt_started_resume_locked`.
    KeepSharedUploadForRecovery,
    /// Coexisting non-waiting outbox row while the corrupt/missing checkpoint itself is
    /// `UPLOAD_STATE_WAITING`: settle any waiting outbox row, forget the corrupt waiting
    /// checkpoint, and prune its UI card WITHOUT calling `mark_peer_cancelled` or evicting caches.
    TerminalWaitingWithNonWaitingSibling,
}

/// Build a deferred `ServerDeleteJob` for a started (`STARTED`/`ANNOUNCED`) `PendingUpload`,
/// honoring `upload_of(pending)`, falling back to `CancelUploadToken` whenever `pending.token` is
/// a valid 16-byte upload token (`R43-P2-3`), and preserving all distinct 32-byte keys from
/// `pending.key` and `extra_key` as fallbacks.
pub(super) fn server_delete_job_for_started_pending(
    server: &str,
    id: [u8; 16],
    history_index: Option<u64>,
    target: DeleteJobTarget,
    pending: &PendingUpload,
    extra_key: Option<Zeroizing<[u8; attachment::KEY_LENGTH]>>,
    forget_after_delete: bool,
) -> Option<ServerDeleteJob> {
    let pending_key = copy_zeroizing_array::<{ attachment::KEY_LENGTH }>(&pending.key);
    if let Ok(upload) = upload_of(pending) {
        let mut fallback_delete_keys = Vec::new();
        if let Some(ek) = extra_key {
            push_unique_delete_key(&mut fallback_delete_keys, ek);
        }
        if let Some(pk) = pending_key {
            push_unique_delete_key(&mut fallback_delete_keys, pk);
        }
        return Some(ServerDeleteJob {
            server: server.to_string(),
            id,
            history_index,
            target,
            name: pending.name.clone(),
            kind: ServerDeleteKind::CancelUpload(upload),
            fallback_delete_keys,
            fallback_upload_tokens: Vec::new(),
            pre_rejected_keys: Vec::new(),
            pre_rejected_upload_tokens: Vec::new(),
            forget_after_delete,
            preserve_waiting_id: false,
        });
    }
    if let Some(tok) = copy_zeroizing_array::<{ session::attachment::TOKEN_LENGTH }>(&pending.token)
    {
        let mut fallback_delete_keys = Vec::new();
        if let Some(ek) = extra_key {
            push_unique_delete_key(&mut fallback_delete_keys, ek);
        }
        if let Some(pk) = pending_key {
            push_unique_delete_key(&mut fallback_delete_keys, pk);
        }
        return Some(ServerDeleteJob {
            server: server.to_string(),
            id,
            history_index,
            target,
            name: pending.name.clone(),
            kind: ServerDeleteKind::CancelUploadToken(upload_for_cancel_token(id, tok)),
            fallback_delete_keys,
            fallback_upload_tokens: Vec::new(),
            pre_rejected_keys: Vec::new(),
            pre_rejected_upload_tokens: Vec::new(),
            forget_after_delete,
            preserve_waiting_id: false,
        });
    }
    let (primary, fallback_delete_keys) = match (pending_key, extra_key) {
        (Some(pk), Some(ek)) => {
            let mut fbs = Vec::new();
            if ek.as_slice() != pk.as_slice() {
                fbs.push(ek);
            }
            (Some(pk), fbs)
        }
        (Some(pk), None) => (Some(pk), Vec::new()),
        (None, Some(ek)) => (Some(ek), Vec::new()),
        (None, None) => (None, Vec::new()),
    };
    primary.map(|key| ServerDeleteJob {
        server: server.to_string(),
        id,
        history_index,
        target,
        name: pending.name.clone(),
        kind: ServerDeleteKind::DeleteCompleted(key),
        fallback_delete_keys,
        fallback_upload_tokens: Vec::new(),
        pre_rejected_keys: Vec::new(),
        pre_rejected_upload_tokens: Vec::new(),
        forget_after_delete,
        preserve_waiting_id: false,
    })
}

/// Build a deferred `ServerDeleteJob` for an incomplete `STARTED`/`ANNOUNCED` upload whose history
/// row is already permanently `Failed` or `gone` (`R34-P2-4`, `R37-P2-5`, `R39-P2-4`, `R43-P2-3`,
/// `R57-P1-1`).
#[cfg(all(test, not(target_arch = "wasm32")))]
pub(super) fn delete_job_for_failed_pending(
    server: &str,
    pending: &PendingUpload,
    target: DeleteJobTarget,
    fallback_entry: Option<(u64, &crate::vault::HistoryEntry)>,
) -> Option<ServerDeleteJob> {
    delete_job_for_failed_pending_with_mode(server, pending, target, fallback_entry, false)
}

/// Like [`delete_job_for_failed_pending`], constructing a conditional (`only_if_incomplete = true`)
/// delete job when another surviving peer still references the same relay attachment ID
/// (`R57-P1-1`).
pub(super) fn delete_job_for_failed_pending_with_mode(
    server: &str,
    pending: &PendingUpload,
    target: DeleteJobTarget,
    fallback_entry: Option<(u64, &crate::vault::HistoryEntry)>,
    only_if_incomplete: bool,
) -> Option<ServerDeleteJob> {
    let id = <[u8; 16]>::try_from(pending.id.as_slice()).ok()?;
    let history_index = pending
        .has_announced_state()
        .then_some(pending.history_index)
        .or_else(|| fallback_entry.map(|(idx, _)| idx));
    let entry_key = fallback_entry.and_then(|(_, entry)| {
        if entry.gone {
            return None;
        }
        match entry.content.as_ref().and_then(|c| c.kind.as_ref()) {
            Some(Kind::Attachment(ptr)) if ptr.id.as_slice() == id.as_slice() => {
                copy_zeroizing_array::<{ attachment::KEY_LENGTH }>(&ptr.key)
            }
            _ => None,
        }
    });
    let mut job = server_delete_job_for_started_pending(
        server,
        id,
        history_index,
        target,
        pending,
        entry_key,
        true,
    )?;
    if only_if_incomplete {
        downgrade_server_delete_job_to_conditional(&mut job);
    }
    Some(job)
}

pub(super) fn downgrade_server_delete_job_to_conditional(job: &mut ServerDeleteJob) {
    let id = job.id;
    let placeholder = ServerDeleteKind::ForgetOnly;
    job.kind = match std::mem::replace(&mut job.kind, placeholder) {
        ServerDeleteKind::CancelUpload(upload) => {
            push_unique_delete_key(&mut job.fallback_delete_keys, Zeroizing::new(*upload.key()));
            ServerDeleteKind::CancelUploadTokenIfIncomplete(upload_for_cancel_token(
                id,
                Zeroizing::new(*upload.token()),
            ))
        }
        ServerDeleteKind::CancelUploadToken(upload) => {
            ServerDeleteKind::CancelUploadTokenIfIncomplete(upload)
        }
        ServerDeleteKind::DeleteCompleted(key) => {
            ServerDeleteKind::DeleteCompletedIfIncomplete(key)
        }
        other => other,
    };
}

/// Build a deferred `ServerDeleteJob` from a `HistoryEntry` for an orphaned upload checkpoint or
/// malformed `PendingUpload` whose own credentials are unusable (`R35-P2-1`, `R38-P2-5`).
pub(super) fn delete_job_for_orphan_entry(
    server: &str,
    id: [u8; 16],
    history_index: u64,
    target: DeleteJobTarget,
    entry: &crate::vault::HistoryEntry,
    only_if_incomplete: bool,
) -> Option<ServerDeleteJob> {
    if entry.gone {
        return None;
    }
    let Some(Kind::Attachment(ptr)) = entry.content.as_ref().and_then(|c| c.kind.as_ref()) else {
        return None;
    };
    if ptr.id.as_slice() != id.as_slice() {
        return None;
    }
    let key = copy_zeroizing_array::<{ attachment::KEY_LENGTH }>(&ptr.key)?;
    Some(ServerDeleteJob {
        server: server.to_string(),
        id,
        history_index: Some(history_index),
        target,
        name: ptr.name.clone(),
        kind: if only_if_incomplete {
            ServerDeleteKind::DeleteCompletedIfIncomplete(key)
        } else {
            ServerDeleteKind::DeleteCompleted(key)
        },
        fallback_delete_keys: Vec::new(),
        fallback_upload_tokens: Vec::new(),
        pre_rejected_keys: Vec::new(),
        pre_rejected_upload_tokens: Vec::new(),
        forget_after_delete: true,
        preserve_waiting_id: false,
    })
}

impl ServerDeleteJob {
    pub(super) fn for_cancelled_pending(
        server: String,
        pending: &PendingUpload,
        target: DeleteJobTarget,
    ) -> Result<Self, String> {
        let id: [u8; 16] = pending
            .id
            .as_slice()
            .try_into()
            .map_err(|_| "corrupt upload id".to_string())?;
        server_delete_job_for_started_pending(
            &server,
            id,
            Some(pending.history_index),
            target,
            pending,
            None,
            false,
        )
        .ok_or_else(|| "corrupt upload credentials".to_string())
    }

    #[cfg(test)]
    pub(super) fn for_completed_deferred_forget(
        server: String,
        id: [u8; 16],
        history_index: Option<u64>,
        target: DeleteJobTarget,
        name: String,
        key: Zeroizing<[u8; attachment::KEY_LENGTH]>,
    ) -> Self {
        Self {
            server,
            id,
            history_index,
            target,
            name,
            kind: ServerDeleteKind::DeleteCompleted(key),
            fallback_delete_keys: Vec::new(),
            fallback_upload_tokens: Vec::new(),
            pre_rejected_keys: Vec::new(),
            pre_rejected_upload_tokens: Vec::new(),
            forget_after_delete: true,
            preserve_waiting_id: false,
        }
    }

    pub(super) fn for_durable_pending_delete(
        server: String,
        id: [u8; 16],
        history_index: Option<u64>,
        target: DeleteJobTarget,
        key: Zeroizing<[u8; attachment::KEY_LENGTH]>,
        forget_after_delete: bool,
        only_if_incomplete: bool,
    ) -> Self {
        Self {
            server,
            id,
            history_index,
            target,
            name: "attachment".to_string(),
            kind: if only_if_incomplete {
                ServerDeleteKind::DeleteCompletedIfIncomplete(key)
            } else {
                ServerDeleteKind::DeleteCompleted(key)
            },
            fallback_delete_keys: Vec::new(),
            fallback_upload_tokens: Vec::new(),
            pre_rejected_keys: Vec::new(),
            pre_rejected_upload_tokens: Vec::new(),
            forget_after_delete,
            preserve_waiting_id: false,
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn for_durable_pending_cancel(
        server: String,
        id: [u8; 16],
        history_index: Option<u64>,
        target: DeleteJobTarget,
        upload_token: Zeroizing<[u8; session::attachment::TOKEN_LENGTH]>,
        fallback_delete_keys: Vec<Zeroizing<[u8; attachment::KEY_LENGTH]>>,
        forget_after_delete: bool,
        only_if_incomplete: bool,
    ) -> Self {
        let u = upload_for_cancel_token(id, upload_token);
        Self {
            server,
            id,
            history_index,
            target,
            name: "attachment".to_string(),
            kind: if only_if_incomplete {
                ServerDeleteKind::CancelUploadTokenIfIncomplete(u)
            } else {
                ServerDeleteKind::CancelUploadToken(u)
            },
            fallback_delete_keys,
            fallback_upload_tokens: Vec::new(),
            pre_rejected_keys: Vec::new(),
            pre_rejected_upload_tokens: Vec::new(),
            forget_after_delete,
            preserve_waiting_id: false,
        }
    }

    pub(super) fn for_forget_only(server: String, id: [u8; 16], target: DeleteJobTarget) -> Self {
        Self {
            server,
            id,
            history_index: None,
            target,
            name: String::new(),
            kind: ServerDeleteKind::ForgetOnly,
            fallback_delete_keys: Vec::new(),
            fallback_upload_tokens: Vec::new(),
            pre_rejected_keys: Vec::new(),
            pre_rejected_upload_tokens: Vec::new(),
            forget_after_delete: true,
            preserve_waiting_id: false,
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn for_recheck_pending_credentials(
        server: String,
        id: [u8; 16],
        history_index: Option<u64>,
        target: DeleteJobTarget,
        only_if_incomplete: bool,
        rejected_keys: Vec<Zeroizing<[u8; attachment::KEY_LENGTH]>>,
        rejected_upload_tokens: Vec<Zeroizing<[u8; session::attachment::TOKEN_LENGTH]>>,
        forget_after_delete: bool,
    ) -> Self {
        Self {
            server,
            id,
            history_index,
            target,
            name: String::new(),
            kind: ServerDeleteKind::RecheckPendingCredentials {
                only_if_incomplete,
                rejected_keys,
                rejected_upload_tokens,
            },
            fallback_delete_keys: Vec::new(),
            fallback_upload_tokens: Vec::new(),
            pre_rejected_keys: Vec::new(),
            pre_rejected_upload_tokens: Vec::new(),
            forget_after_delete,
            preserve_waiting_id: false,
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn for_drop_local_only(
        server: String,
        id: [u8; 16],
        history_index: Option<u64>,
        target: DeleteJobTarget,
        clear_scope: DurableClearScope,
        needs_note_gone: bool,
        relay_deleted: bool,
        forget_after_delete: bool,
    ) -> Self {
        Self {
            server,
            id,
            history_index,
            target,
            name: String::new(),
            kind: ServerDeleteKind::DropLocalOnly {
                clear_scope,
                needs_note_gone,
                relay_deleted,
                passive_404: false,
            },
            fallback_delete_keys: Vec::new(),
            fallback_upload_tokens: Vec::new(),
            pre_rejected_keys: Vec::new(),
            pre_rejected_upload_tokens: Vec::new(),
            forget_after_delete,
            preserve_waiting_id: false,
        }
    }

    /// Convert a peer-scoped server delete job into a peerless, filename-free
    /// [`DetachedServerDelete`] when its contact was deleted or recreated (`R37-P2-6`).
    pub(super) fn into_detached(self) -> Option<DetachedServerDelete> {
        let kind = match self.kind {
            ServerDeleteKind::CancelUpload(upload) => {
                DetachedServerDeleteKind::CancelUpload(upload)
            }
            ServerDeleteKind::CancelUploadToken(upload) => {
                DetachedServerDeleteKind::CancelUploadToken(upload)
            }
            ServerDeleteKind::CancelUploadTokenIfIncomplete(upload) => {
                DetachedServerDeleteKind::CancelUploadTokenIfIncomplete(upload)
            }
            ServerDeleteKind::DeleteCompleted(key) => {
                DetachedServerDeleteKind::DeleteCompleted(key)
            }
            ServerDeleteKind::DeleteCompletedIfIncomplete(key) => {
                DetachedServerDeleteKind::DeleteCompletedIfIncomplete(key)
            }
            ServerDeleteKind::ForgetOnly
            | ServerDeleteKind::RecheckPendingCredentials { .. }
            | ServerDeleteKind::DropLocalOnly { .. } => return None,
        };
        let mut detached = DetachedServerDelete {
            server: self.server,
            id: self.id,
            kind,
            fallback_delete_keys: self.fallback_delete_keys,
            fallback_upload_tokens: self.fallback_upload_tokens,
        };
        if !trim_detached_server_delete_past_rejected(
            &mut detached,
            &self.pre_rejected_keys,
            &self.pre_rejected_upload_tokens,
        ) {
            return None;
        }
        Some(detached)
    }
}

/// Verified prefix hash, cached plaintext chunks, and per-chunk SHA-256 digests for resuming an
/// interrupted upload without re-reading already-encrypted chunks from a mutable `File` handle.
pub(super) struct VerifiedResume {
    pub(super) hasher: Sha256,
    pub(super) verified_chunks: HashMap<u32, Zeroizing<Vec<u8>>>,
    pub(super) digests: HashMap<u32, [u8; 32]>,
}

impl VerifiedResume {
    pub(super) fn fresh() -> Self {
        Self {
            hasher: Sha256::new(),
            verified_chunks: HashMap::new(),
            digests: HashMap::new(),
        }
    }
}

/// Pure, incrementally-fed verifier for resumed upload prefixes (`0..pending.encrypted`),
/// confirming both `prefix_hash` and `sealed_chunk_hash` while retaining the exact verified bytes
/// for `pending.uploaded..pending.encrypted`.
pub(super) struct ResumeVerifier {
    uploaded: u32,
    encrypted: u32,
    next_index: u32,
    size: u64,
    chunks: u32,
    expected_prefix_hash: Zeroizing<Vec<u8>>,
    expected_sealed_chunk_hash: Zeroizing<Vec<u8>>,
    name: String,
    hasher: Sha256,
    verified_chunks: HashMap<u32, Zeroizing<Vec<u8>>>,
    digests: HashMap<u32, [u8; 32]>,
}

impl ResumeVerifier {
    pub(super) fn new(pending: &PendingUpload, file_size: u64) -> Result<Self, String> {
        let other = || format!("that is not {}, or it changed", pending.name);
        if file_size != pending.size {
            return Err(other());
        }
        let chunks = u32::try_from(attachment::chunk_count(pending.size)).map_err(|_| other())?;
        if pending.uploaded > pending.encrypted || pending.encrypted > chunks {
            return Err(format!("the upload of {} is corrupt", pending.name));
        }
        if pending.encrypted > pending.uploaded
            && !pending.sealed_chunk_hash.is_empty()
            && pending.sealed_chunk_hash.len() != 32
        {
            return Err(format!("the upload of {} is corrupt", pending.name));
        }
        Ok(Self {
            uploaded: pending.uploaded,
            encrypted: pending.encrypted,
            next_index: 0,
            size: pending.size,
            chunks,
            expected_prefix_hash: Zeroizing::new(pending.prefix_hash.clone()),
            expected_sealed_chunk_hash: Zeroizing::new(pending.sealed_chunk_hash.clone()),
            name: pending.name.clone(),
            hasher: Sha256::new(),
            verified_chunks: HashMap::new(),
            digests: HashMap::new(),
        })
    }

    pub(super) fn push_chunk(&mut self, bytes: Zeroizing<Vec<u8>>) -> Result<(), String> {
        let other = || format!("that is not {}, or it changed", self.name);
        let index = self.next_index;
        if index >= self.encrypted {
            return Err(other());
        }
        let expected_len = expected_chunk_len(self.size, index, self.chunks).ok_or_else(other)?;
        if bytes.len() != expected_len {
            return Err(other());
        }
        self.hasher.update(&bytes);
        if index >= self.uploaded {
            let digest: [u8; 32] = Sha256::digest(&bytes).into();
            if index == self.uploaded
                && !self.expected_sealed_chunk_hash.is_empty()
                && digest.as_slice() != self.expected_sealed_chunk_hash.as_slice()
            {
                return Err(other());
            }
            self.digests.insert(index, digest);
            self.verified_chunks.insert(index, bytes);
        }
        self.next_index += 1;
        Ok(())
    }

    pub(super) fn finish(self) -> Result<VerifiedResume, String> {
        let other = || format!("that is not {}, or it changed", self.name);
        if self.next_index != self.encrypted {
            return Err(other());
        }
        if self.hasher.clone().finalize().as_slice() != self.expected_prefix_hash.as_slice() {
            return Err(other());
        }
        Ok(VerifiedResume {
            hasher: self.hasher,
            verified_chunks: self.verified_chunks,
            digests: self.digests,
        })
    }
}

/// Expected plaintext byte length of chunk `index` for an attachment of `total_size` bytes split
/// into `chunks` chunks (`CHUNK_SIZE` for every non-last chunk, remainder for the last).
pub(super) fn expected_chunk_len(total_size: u64, index: u32, chunks: u32) -> Option<usize> {
    if chunks == 0 || index >= chunks {
        return None;
    }
    if index + 1 < chunks {
        let end = u64::from(index + 1).checked_mul(CHUNK_SIZE as u64)?;
        (end <= total_size).then_some(CHUNK_SIZE)
    } else {
        let start = u64::from(index).checked_mul(CHUNK_SIZE as u64)?;
        let rem = total_size.checked_sub(start)?;
        (rem <= CHUNK_SIZE as u64).then_some(rem as usize)
    }
}

/// Copy `bytes` directly into a `Zeroizing<[u8; N]>` without creating an unzeroized stack array.
pub(super) fn copy_zeroizing_array<const N: usize>(bytes: &[u8]) -> Option<Zeroizing<[u8; N]>> {
    if bytes.len() != N {
        return None;
    }
    let mut out = Zeroizing::new([0u8; N]);
    out.copy_from_slice(bytes);
    Some(out)
}

/// Error fetching an attachment chunk, preserving HTTP 404 (`NotFound`) and the pinned
/// conversation generation so callers only mark the attachment gone in the same conversation.
#[derive(Debug)]
pub(super) enum FetchError {
    NotFound {
        message: String,
        conversation_gen: Option<u64>,
    },
    Other(String),
}

/// Error announcing a newly started attachment in chat history, distinguishing pre-send failure
/// (safe to cancel on the server) from post-send vault save failure (where the peer may already
/// hold the attachment pointer).
pub(super) enum AnnounceError {
    NotSent(String),
    SaveAfterSend {
        error: String,
        pending: Box<PendingUpload>,
    },
}

impl AnnounceError {
    fn into_message(self) -> String {
        match self {
            Self::NotSent(msg) | Self::SaveAfterSend { error: msg, .. } => msg,
        }
    }
}

impl FetchError {
    fn into_message(self) -> String {
        match self {
            Self::NotFound { message, .. } | Self::Other(message) => message,
        }
    }
}

/// What fetching an attachment's chunks takes, see [`Engine::chunk`].
pub(super) struct Fetching {
    /// The chat it is in.
    pub(super) peer: PublicKey,
    /// Conversation generation captured when starting the fetch (`R8-P2-5`).
    pub(super) conversation_gen: u64,
    /// Its entry in the history.
    pub(super) index: u64,
    pub(super) id: [u8; 16],
    pub(super) key: Zeroizing<[u8; attachment::KEY_LENGTH]>,
    pub(super) key_hash: [u8; 32],
    pub(super) name: String,
    pub(super) size: u64,
    pub(super) chunks: u32,
    /// How far this client's own upload of it got, if it is unfinished, its file gone with the
    /// page: what the server lacks only comes once the file is chosen again.
    pub(super) unfinished: Option<u32>,
    /// Whether this attachment is already known deleted/missing on the server (`R22-P3-3`):
    /// locally cached chunks still open offline, while cache misses fail immediately without
    /// issuing `GetChunk`.
    pub(super) known_gone: bool,
    /// Whether this attachment belongs to our own outgoing message (`R36-P2-8`), gating access to
    /// and eviction of the local outgoing upload `ChunkSource` cache.
    pub(super) outgoing: bool,
    /// Declared byte size of any active `PendingUpload` for `(peer, id)` (`R36-P2-8`), so a
    /// conflicting pointer size can never evict a valid local upload handle.
    pub(super) pending_upload_size: Option<u64>,
    pub(super) attachments: Connect,
}

/// Who waits for an attachment.
#[derive(Clone, Copy)]
pub(super) enum Waiter<'a> {
    /// The viewer, for the preview request identified by its monotonic token, until it closes or
    /// goes on to another request.
    Viewer(u64),
    /// The chat, showing it in place, while this says it does.
    Chat(&'a dyn Fn() -> bool),
}

impl<V: VaultStore> Engine<V> {
    /// Whether upload `id` was cancelled globally (unconditional cancel/delete) on this page.
    pub(super) fn is_cancelled(&self, id: &[u8; 16]) -> bool {
        self.uploads.is_cancelled(id)
    }

    /// Whether upload `id` was cancelled globally OR peer-scoped for `peer` (`R52-P2-4`).
    pub(super) fn is_cancelled_for_peer(&self, peer: &PublicKey, id: &[u8; 16]) -> bool {
        self.uploads.is_cancelled_for_peer(peer, id)
    }

    /// Send `peer` an attachment of `file`, then upload it: the peer can download it meanwhile,
    /// and what was sent after it goes without waiting for the upload. Its chunks are kept here
    /// too, so it opens without the server. Each chunk is read as its turn comes, and the upload
    /// is kept in the vault as it goes, so that it can go on after the page goes.
    pub(super) async fn send_attachment(
        self: &Rc<Self>,
        peer: PublicKey,
        file: ChunkSource,
    ) -> Result<(), String> {
        let vgen = self.vault_gen();
        if !self.is_live(vgen) {
            return Err("locked".into());
        }
        let size = file.size();
        let (server, conv_gen) = {
            let guard = self.lock_inner().await;
            if !self.is_live(vgen) {
                return Err("locked".into());
            }
            let inner = guard.as_ref().ok_or("locked")?;
            let contact = inner
                .contacts
                .iter()
                .find(|c| c.peer == peer)
                .ok_or("no such chat")?;
            if contact.state.request {
                return Err("accept the request first".into());
            }
            if contact.state.provisional {
                return Err("chat is still starting; please wait.".into());
            }
            if contact.state.quarantined {
                return Err("approve classical encryption or upgrade to post-quantum first".into());
            }
            (inner.server.clone(), contact.state.conversation_gen)
        };
        let signs_in_here = same_server(&server, &origin());
        let mut retried_after_auth = false;
        let upload = loop {
            let auth_epoch = self.startup.origin_auth_epoch();
            let started =
                session::start_upload_with(&Fetch::client_without_refused_hook(&server), size)
                    .await;
            if !self.is_live(vgen) {
                if let Ok(upload) = started {
                    let _ = upload.cancel(&Fetch::client(&server)).await;
                }
                return Err("locked".into());
            }
            match started {
                Ok(upload) => {
                    if signs_in_here {
                        self.on_origin_auth_proven_async(vgen).await;
                        if !self.is_live(vgen) {
                            let _ = upload.cancel(&Fetch::client(&server)).await;
                            return Err("locked".into());
                        }
                    }
                    break upload;
                }
                // The server keeps attachments only for those signed in to it: its message takes
                // its place in the chat, and waits, with what is sent after it, until this browser
                // is. R35-P2-9: If sign-in succeeded while this pre-cookie `StartUpload` was in
                // flight, retry once instead of parking and re-opening `Dialog::SignIn`.
                Err(e) if e.kind() == ErrorKind::SignInRequired && signs_in_here => {
                    if !retried_after_auth && self.startup.origin_auth_epoch() != auth_epoch {
                        retried_after_auth = true;
                        continue;
                    }
                    self.wait_for_sign_in(peer, conv_gen, file).await?;
                    if self.is_live(vgen) {
                        if self.startup.origin_auth_epoch() != auth_epoch {
                            self.uploads.set_waiting_uploads_wait_sign_in(false);
                            self.uploads.mark_start_waiting_needed();
                            self.wake();
                        } else {
                            self.ask_sign_in();
                        }
                    }
                    return Ok(());
                }
                // This page cannot sign in to the server, so the file never would go.
                Err(e) if e.kind() == ErrorKind::SignInRequired => {
                    return Err(format!(
                        "{} could not be sent: {NOT_SIGNED_IN_HERE}",
                        file.name()
                    ));
                }
                Err(e) => {
                    if signs_in_here && e.is_server_refusal() {
                        self.on_origin_auth_proven_async(vgen).await;
                    }
                    // Report attachment 404/Unimplemented locally without tripping global update_required.
                    return Err(describe(&e));
                }
            }
        };
        // R35-P1-1: Claim single-flight `running` ownership BEFORE persisting `PendingUpload` to
        // IndexedDB so `restore_uploads_from_vault` / manual `Resume` can never launch a second
        // concurrent uploader while `announce_for_gen` yields across network flush.
        if !self.uploads.start_running(*upload.id()) {
            self.cancel_allocated_upload_or_detach(vgen, &server, upload)
                .await;
            return Err("upload already running".into());
        }
        let running_guard = scopeguard::guard(*upload.id(), |id| {
            self.uploads.stop_running(&id);
        });
        let pending = PendingUpload {
            id: upload.id().to_vec(),
            token: upload.token().to_vec(),
            key: upload.key().to_vec(),
            expires: upload.expires().unwrap_or_default(),
            name: file.name(),
            mime: file.mime(),
            size,
            uploaded: 0,
            encrypted: 0,
            prefix_hash: Sha256::digest([]).to_vec(),
            announced: false,
            history_index: 0,
            upload_state: UPLOAD_STATE_STARTED,
            sealed_chunk_hash: Vec::new(),
        };
        if let Err(e) = self
            .save_upload_for_gen(&peer, &pending, Some(conv_gen))
            .await
        {
            // R9-P1-1: If vault teardown / `pagehide` fired during the IDB commit, the write may
            // already have committed before `ensure_lock_owned()` failed; preserve the server
            // allocation so unlock can resume cleanly instead of stranding a 404 orphan.
            if self.is_live(vgen) {
                self.cancel_allocated_upload_or_detach(vgen, &server, upload)
                    .await;
            }
            return Err(e);
        }
        if !self.is_live(vgen) {
            // R8-P1-4: `save_upload_for_gen` already persisted `PendingUpload` durably; preserve
            // the server allocation across lock/`pagehide` teardown so unlock can resume cleanly.
            return Err("locked".into());
        }
        self.uploads.insert_file(
            (peer, *upload.id(), attachment_key_hash(upload.key())),
            file.clone(),
        );
        let pending = match self
            .announce_for_gen_with_flushed(&peer, pending, Some(conv_gen))
            .await
        {
            Ok(AnnounceOutcome::Announced(pending, _)) => *pending,
            Ok(AnnounceOutcome::AlreadySettled) => {
                if !self.is_live(vgen) {
                    return Err("locked".into());
                }
                return Ok(());
            }
            Ok(AnnounceOutcome::NeedsCancelAllocation) => {
                if !self.is_live(vgen) {
                    return Err("locked".into());
                }
                // R62-P2-11: Re-verify `conv_gen` under `Engine::inner` before touching vault/state
                // (mirroring `AnnounceError::NotSent`), atomically retire `PendingUpload` via
                // `promote_upload_with` when tag 25 retains the credentials, refrain from relay
                // `CancelUpload` when local persistence fails (queuing `insert_pending_cancel`
                // instead), and pass `forget_after_delete: !credentials_retained` through
                // `finish_server_deletes` on cap overflow so `PendingUpload` is never stranded.
                enum NeedsCancelState {
                    Locked,
                    GenChanged,
                    Retained(DeleteJobTarget, bool),
                    SaveFailed,
                }
                let state = {
                    let mut guard = self.lock_inner().await;
                    if !self.is_live(vgen) {
                        NeedsCancelState::Locked
                    } else if let Some(inner) = guard.as_mut() {
                        let same_gen = inner
                            .contacts
                            .iter()
                            .any(|c| c.peer == peer && c.state.conversation_gen == conv_gen);
                        if !same_gen {
                            NeedsCancelState::GenChanged
                        } else {
                            self.uploads.mark_cancelled(*upload.id());
                            self.remove_attachment_caches(&peer, upload.id());
                            let target = inner.delete_job_target(&peer);
                            let saved_pending_deletes =
                                inner.state.pending_attachment_deletes.clone();
                            let credentials_retained = inner
                                .stage_pending_attachment_delete_with_token(
                                    &peer,
                                    *upload.id(),
                                    upload.key().to_vec(),
                                    Some(upload.token().to_vec()),
                                    None,
                                );
                            let save_res = if credentials_retained {
                                inner
                                    .promote_upload_with(&peer, upload.id(), None, &[], &[])
                                    .await
                            } else {
                                inner.save_state().await
                            };
                            match save_res {
                                Ok(()) if self.is_live(vgen) => {
                                    NeedsCancelState::Retained(target, credentials_retained)
                                }
                                Ok(()) => NeedsCancelState::Locked,
                                Err(_) => {
                                    inner.state.pending_attachment_deletes = saved_pending_deletes;
                                    NeedsCancelState::SaveFailed
                                }
                            }
                        }
                    } else {
                        NeedsCancelState::Locked
                    }
                };
                match state {
                    NeedsCancelState::Locked => {}
                    NeedsCancelState::GenChanged => {
                        self.cancel_allocated_upload_or_detach(vgen, &server, upload)
                            .await;
                    }
                    NeedsCancelState::Retained(target, credentials_retained) => {
                        let upload_id = *upload.id();
                        let upload_key = Zeroizing::new(*upload.key());
                        let job = ServerDeleteJob {
                            server: server.clone(),
                            id: upload_id,
                            history_index: None,
                            target,
                            name: file.name(),
                            kind: ServerDeleteKind::CancelUpload(upload),
                            fallback_delete_keys: vec![upload_key],
                            fallback_upload_tokens: Vec::new(),
                            pre_rejected_keys: Vec::new(),
                            pre_rejected_upload_tokens: Vec::new(),
                            forget_after_delete: !credentials_retained,
                            preserve_waiting_id: false,
                        };
                        self.finish_server_deletes(&peer, vec![job]).await;
                    }
                    NeedsCancelState::SaveFailed => {
                        if self.is_live(vgen) {
                            self.uploads.insert_pending_cancel(peer, *upload.id());
                        }
                    }
                }
                return Ok(());
            }
            Err(AnnounceError::NotSent(e)) => {
                // R9-P1-1 + R46-P3-3: `PendingUpload` was already saved durably before
                // `announce_for_gen`; NEVER send `DeleteAttachment` on vault lock / `pagehide`
                // teardown or if local persistence failed. Atomically stage durable tag 25 with
                // `upload.token()` / `upload.key()` alongside retiring `PendingUpload` (preserving
                // `PendingUpload` on tag-25 cap overflow) so a transient relay cancel error
                // followed by page reload still cancels the reservation via Sync Loop 2.
                if !self.is_live(vgen) {
                    return Err(e);
                }
                self.uploads.mark_cancelled(*upload.id());
                self.remove_attachment_caches(&peer, upload.id());
                let retired = {
                    let mut guard = self.lock_inner().await;
                    if !self.is_live(vgen) {
                        None
                    } else if let Some(inner) = guard.as_mut() {
                        let target = inner.delete_job_target(&peer);
                        let saved_pending_deletes = inner.state.pending_attachment_deletes.clone();
                        let credentials_retained = inner
                            .stage_pending_attachment_delete_with_token(
                                &peer,
                                *upload.id(),
                                upload.key().to_vec(),
                                Some(upload.token().to_vec()),
                                None,
                            );
                        let save_res = if credentials_retained {
                            inner
                                .promote_upload_with(&peer, upload.id(), None, &[], &[])
                                .await
                        } else {
                            inner.save_state().await
                        };
                        match save_res {
                            Ok(()) if self.is_live(vgen) => Some((target, credentials_retained)),
                            Ok(()) => None,
                            Err(_) => {
                                inner.state.pending_attachment_deletes = saved_pending_deletes;
                                None
                            }
                        }
                    } else {
                        None
                    }
                };
                if let Some((target, credentials_retained)) = retired {
                    let upload_id = *upload.id();
                    let upload_key = Zeroizing::new(*upload.key());
                    let job = ServerDeleteJob {
                        server: server.clone(),
                        id: upload_id,
                        history_index: None,
                        target,
                        name: file.name(),
                        kind: ServerDeleteKind::CancelUpload(upload),
                        fallback_delete_keys: vec![upload_key],
                        fallback_upload_tokens: Vec::new(),
                        pre_rejected_keys: Vec::new(),
                        pre_rejected_upload_tokens: Vec::new(),
                        forget_after_delete: !credentials_retained,
                        preserve_waiting_id: false,
                    };
                    self.finish_server_deletes(&peer, vec![job]).await;
                } else if self.is_live(vgen) {
                    // R45-P2-12: `PendingUpload` survived a transient storage error while the
                    // upload is already marked cancelled (skipped by restore); enqueue
                    // `pending_cancellations` so `sync()` settles local IDB and cancels the relay
                    // allocation once storage recovers.
                    self.uploads.insert_pending_cancel(peer, *upload.id());
                }
                return Err(e);
            }
            Err(AnnounceError::SaveAfterSend { error, pending }) => {
                // R8-P1-4 + R61-P1-3: Once `PendingUpload` + `inner.add` were persisted and
                // `flush` ran, NEVER send unconditional `DeleteAttachment`/`CancelUpload` on
                // lock/teardown OR when `!may_keep_for_gen` (meaning `cancel_upload` /
                // `delete_inner` already ran and owns sibling-/completion-aware cleanup).
                if !self.is_live(vgen) {
                    return Err(error);
                }
                enum PostSendAction {
                    Locked,
                    Keep,
                    AlreadyDiscarded,
                }
                let action = {
                    let guard = self.lock_inner().await;
                    if !self.is_live(vgen) {
                        PostSendAction::Locked
                    } else if let Some(inner) = guard.as_ref() {
                        if self.may_keep_for_gen(inner, &peer, upload.id(), Some(conv_gen)) {
                            PostSendAction::Keep
                        } else {
                            PostSendAction::AlreadyDiscarded
                        }
                    } else {
                        PostSendAction::Locked
                    }
                };
                match action {
                    PostSendAction::Locked => {}
                    PostSendAction::Keep => {
                        self.show_upload(&peer, &pending, UploadState::Paused(error.clone()));
                    }
                    PostSendAction::AlreadyDiscarded => {
                        let id = *upload.id();
                        self.remove_attachment_caches(&peer, &id);
                        self.ui.uploads.update(|uploads| {
                            uploads.retain(|item| !(item.peer == peer && item.id == id))
                        });
                    }
                }
                return Err(error);
            }
        };
        if !self.is_live(vgen) {
            return Err("locked".into());
        }
        if self.is_cancelled_for_peer(&peer, upload.id()) {
            return Ok(());
        }
        // R35-P1-1: Transfer single-flight `running` ownership cleanly to the single `run_upload`
        // task (which immediately installs its own `scopeguard`).
        let _ = scopeguard::ScopeGuard::into_inner(running_guard);
        self.show_upload(&peer, &pending, UploadState::Running);
        let engine = self.clone();
        #[cfg(target_arch = "wasm32")]
        spawn_local(async move {
            if let Err(e) = engine
                .run_upload(peer, pending, file, VerifiedResume::fresh(), true)
                .await
                && engine.is_live(vgen)
            {
                engine.ui.notify(e);
            }
        });
        #[cfg(not(target_arch = "wasm32"))]
        if let Err(e) = engine
            .run_upload(peer, pending, file, VerifiedResume::fresh(), true)
            .await
            && engine.is_live(vgen)
        {
            engine.ui.notify(e);
        }
        Ok(())
    }

    /// Keep `file`, to `peer`, until this browser signs in to the server, which takes no
    /// attachment before: its message takes its place in the chat at once, waiting, and what is
    /// sent after it waits for it, see `flush`. Its upload, kept under an ID of this client's,
    /// starts once signed in, see [`start_waiting`](Self::start_waiting); after the page goes,
    /// once the file is chosen again.
    pub(super) async fn wait_for_sign_in(
        &self,
        peer: PublicKey,
        expected_conv_gen: u64,
        file: ChunkSource,
    ) -> Result<(), String> {
        let vgen = self.vault_gen();
        let mut id = [0; 16];
        getrandom::fill(&mut id).map_err(|e| e.to_string())?;
        let mut guard = self.lock_inner().await;
        if !self.is_live(vgen) {
            return Err("locked".into());
        }
        let inner = guard.as_mut().ok_or("locked")?;
        let contact = inner.contact(&peer).ok_or("no such chat")?;
        if contact.state.conversation_gen != expected_conv_gen {
            return Err("chat changed; please retry.".into());
        }
        if contact.state.request {
            return Err("accept the request first".into());
        }
        if contact.state.provisional {
            return Err("chat is still starting; please wait.".into());
        }
        if contact.state.quarantined {
            return Err("approve classical encryption or upgrade to post-quantum first".into());
        }
        let waiting = PendingUpload {
            id: id.to_vec(),
            name: file.name(),
            mime: file.mime(),
            size: file.size(),
            announced: false,
            history_index: contact.state.history_len,
            token: Vec::new(),
            key: Vec::new(),
            uploaded: 0,
            encrypted: 0,
            prefix_hash: Vec::new(),
            expires: 0,
            upload_state: UPLOAD_STATE_WAITING,
            sealed_chunk_hash: Vec::new(),
        };
        let pointer = AttachmentPointer {
            id: vec![],
            key: vec![],
            size: waiting.size,
            name: waiting.name.clone(),
            mime: waiting.mime.clone(),
            expires: 0,
        };
        // R17-P2-7: Persist `waiting` checkpoint + placeholder `HistoryEntry` + `OutgoingRecord` +
        // `Outgoing { awaits_upload: true, attachment_id: waiting.id }` in ONE atomic transaction
        // so a storage failure can never leave two waiting uploads claiming the same index.
        let view = inner.add_waiting_upload(&peer, pointer, &waiting).await?;
        if !self.is_live(vgen) {
            return Err("locked".into());
        }
        self.show_new(inner, &peer, vec![view]);
        self.refresh_contacts(inner);
        drop(guard);
        self.uploads
            .insert_file((peer, id, attachment_key_hash(&[])), file);
        self.show_upload(
            &peer,
            &waiting,
            UploadState::Paused(WAITS_SIGN_IN.to_string()),
        );
        self.hold(&peer, waiting.history_index);
        self.uploads.set_waiting_uploads_wait_sign_in(true);
        Ok(())
    }

    /// Clear `waiting_uploads_wait_sign_in` and `start_waiting_needed` once no contact retains an
    /// `awaits_upload` outbox entry and no mid-upload `403`-paused transfer awaits sign-in so
    /// `Engine::sync` stops probing `GET /auth` (`R30-P3-3`, `R32-P2-4`).
    pub(super) fn reconcile_waiting_upload_flags(&self, inner: &Inner<impl VaultStore>) {
        if !self.uploads.has_paused_for_sign_in()
            && !inner
                .contacts
                .iter()
                .any(|c| c.state.outbox.iter().any(|o| o.awaits_upload))
        {
            self.uploads.set_waiting_uploads_wait_sign_in(false);
            let _ = self.uploads.take_start_waiting_needed();
        }
    }

    /// Start the uploads that waited for this browser to sign in, whose files are still here, and
    /// resume any started uploads paused mid-transfer by a same-origin `403 SignInRequired`.
    /// Returns whether any upload actually promoted or resumed (`R30-P3-1`, `R32-P2-4`).
    pub(super) async fn start_waiting_uploads(self: &Rc<Self>) -> bool {
        let vgen = self.vault_gen();
        let _ = self.uploads.take_start_waiting_needed();
        let had_wait = self.uploads.set_waiting_uploads_wait_sign_in(false);
        let (waiting, missing_waiting) = {
            let guard = self.lock_inner().await;
            if !self.is_live(vgen) {
                return false;
            }
            let Some(inner) = guard.as_ref() else {
                return false;
            };
            let uploads = match inner.vault.uploads(None).await {
                Ok(uploads) => uploads,
                Err(e) => {
                    // R29-P2-1 + R31-P2-1: Re-arm `start_waiting_needed` (and preserve any prior
                    // `waiting_uploads_wait_sign_in` latch) on transient IDB read failure so future
                    // `sync()` rounds retry without dropping sign-in gating.
                    if self.is_live(vgen) {
                        if had_wait {
                            self.uploads.set_waiting_uploads_wait_sign_in(true);
                        }
                        self.uploads.mark_start_waiting_needed();
                        self.ui.notify(describe(&e));
                    }
                    return false;
                }
            };
            // R33-P3-3: `vault.uploads(None)` skips undecodable corrupt records; collect any
            // tracked `UPLOAD_STATE_WAITING` checkpoints absent from `uploads` so we point-check
            // and settle corrupt/missing waiting uploads instead of stranding their outbox/card.
            let returned_ids: std::collections::HashSet<(PublicKey, [u8; 16])> = uploads
                .iter()
                .filter_map(|(p, u)| {
                    <[u8; 16]>::try_from(u.id.as_slice())
                        .ok()
                        .map(|id| (*p, id))
                })
                .collect();
            let mut missing_waiting = Vec::new();
            for cp in inner.vault.tracked_upload_checkpoints(None) {
                if cp.upload_state != crate::vault::UPLOAD_STATE_WAITING {
                    continue;
                }
                let Ok(cp_peer) = PublicKey::try_from(cp.peer.as_slice()) else {
                    continue;
                };
                let Ok(cp_id) = <[u8; 16]>::try_from(cp.id.as_slice()) else {
                    continue;
                };
                if !returned_ids.contains(&(cp_peer, cp_id))
                    && !self.is_cancelled_for_peer(&cp_peer, &cp_id)
                    && !self.uploads.is_running(&cp_id)
                {
                    missing_waiting.push((cp_peer, cp_id));
                }
            }
            (uploads, missing_waiting)
        };
        // R30-P3-1: Partition waiting uploads so in-memory `ChunkSource` uploads run BEFORE
        // file-less post-reload uploads regardless of IndexedDB opaque-key iteration order. If any
        // in-memory upload hits `403 SignInRequired` and re-latches `waiting_uploads_wait_sign_in`,
        // we stop before sending redundant guaranteed-403 RPCs or rewriting post-reload waiting cards.
        let mut with_file = Vec::new();
        let mut without_file = Vec::new();
        for (peer, pending) in waiting.into_iter().filter(|(_, p)| !p.has_started_state()) {
            let Ok(id) = <[u8; 16]>::try_from(pending.id.as_slice()) else {
                continue;
            };
            if self.is_cancelled_for_peer(&peer, &id) || self.uploads.is_running(&id) {
                continue;
            }
            let key = (peer, id, attachment_key_hash(&pending.key));
            if let Some(file) = self
                .uploads
                .get_file(&key)
                .or_else(|| self.uploads.get_pending_resume_file(&peer, &id))
            {
                // R32-P3-5: Skip waiting uploads that already received a definitive server refusal
                // so an unrelated transient retry on another upload does not repeat refused RPCs.
                if !self.uploads.is_waiting_refused(&peer, &id) {
                    with_file.push((peer, id, file));
                }
            } else {
                without_file.push((peer, id, pending));
            }
        }
        let mut started_any = false;
        for (peer, id, file) in with_file {
            if !self.is_live(vgen) {
                return started_any;
            }
            if self.uploads.waiting_uploads_wait_sign_in() {
                break;
            }
            // R33-P3-1: Re-check `is_waiting_refused` right before starting each item in case an
            // interactive Resume on `id` received a definitive 429 while an earlier item awaited.
            if self.is_cancelled_for_peer(&peer, &id)
                || self.uploads.is_waiting_refused(&peer, &id)
                || !self.uploads.start_running(id)
            {
                continue;
            }
            let running_guard = scopeguard::guard(id, |id| {
                self.uploads.stop_running(&id);
            });
            let result = self.start_waiting_with_mode(peer, id, file, true).await;
            drop(running_guard);
            match result {
                Ok(promoted) => started_any |= promoted,
                Err(e) if self.is_live(vgen) => self.ui.notify(e),
                Err(_) => {}
            }
        }
        for (peer, id, pending) in without_file {
            if !self.is_live(vgen) {
                return started_any;
            }
            if self.uploads.waiting_uploads_wait_sign_in() {
                break;
            }
            if self.is_cancelled_for_peer(&peer, &id) || self.uploads.is_running(&id) {
                continue;
            }
            // Re-check under the lock so an upload already promoted by a concurrent
            // `resume_upload` or dropped by `SealOutcome::Failed` is never resurrected, AND verify
            // its placeholder `HistoryEntry` still exists (`R32-P2-1`) so a missing/corrupt
            // placeholder settles and unblocks the peer's outbox immediately.
            let mut wake_after_settle = false;
            let still_waiting = {
                let mut guard = self.lock_inner().await;
                if !self.is_live(vgen) {
                    return started_any;
                }
                let Some(inner) = guard.as_mut() else {
                    return started_any;
                };
                if self.is_cancelled_for_peer(&peer, &id) || self.uploads.is_running(&id) {
                    false
                } else {
                    match inner.vault.upload(&peer, &id).await {
                        Ok(Some(p)) if !p.has_started_state() => {
                            match inner
                                .waiting_slot_matches_upload_with(&peer, &p, &id, |cid| {
                                    self.uploads.has_file_or_pending_cancel_file(&peer, cid)
                                })
                                .await
                            {
                                Ok(super::WaitingSlotMatch::Promotable(_)) => true,
                                Ok(super::WaitingSlotMatch::Unpromotable(_err)) => {
                                    let waiting_has_file =
                                        self.uploads.has_file_or_pending_cancel_file(&peer, &id);
                                    wake_after_settle = self
                                        .settle_unpromotable_waiting_upload_locked(
                                            vgen,
                                            inner,
                                            &peer,
                                            &p,
                                            id,
                                            waiting_has_file,
                                        )
                                        .await;
                                    false
                                }
                                Ok(super::WaitingSlotMatch::NotOwned) => {
                                    // R42-P2-8 + R42-P3-2 + R43-P2-1 + R44-P2-13 + R62-P2-5:
                                    // Stale waiting record whose index no longer belongs to it —
                                    // forget ONLY this waiting record without touching any live
                                    // outbox slot or evicting a live same-peer sibling's caches/UI,
                                    // and arm `restore_needed` on transient `forget_upload` error.
                                    if !self.slot_still_held(inner, &peer, p.history_index) {
                                        self.release(&peer, p.history_index);
                                    }
                                    let has_live_ref = match Box::pin(
                                        inner.has_same_peer_live_outgoing_attachment_ref(
                                            &peer,
                                            &[],
                                            &id,
                                        ),
                                    )
                                    .await
                                    {
                                        _ if !self.is_live(vgen) => return started_any,
                                        Ok(has) => has,
                                        Err(_) => true,
                                    };
                                    if has_live_ref {
                                        self.uploads.remove_file(&(
                                            peer,
                                            id,
                                            attachment_key_hash(&[]),
                                        ));
                                        // R63-P2-2: Remove ONLY the retired waiting UI card so
                                        // clicking Cancel on it cannot later delete a live sibling.
                                        self.ui.uploads.update(|uploads| {
                                            uploads.retain(|u| {
                                                !(u.peer == peer
                                                    && u.id == id
                                                    && u.waiting_history_index
                                                        == Some(p.history_index))
                                            })
                                        });
                                    } else {
                                        self.remove_attachment_caches(&peer, &id);
                                        self.ui.uploads.update(|uploads| {
                                            uploads.retain(|u| !(u.peer == peer && u.id == id))
                                        });
                                    }
                                    if inner.vault.forget_upload(&peer, &id).await.is_err()
                                        && self.is_live(vgen)
                                    {
                                        self.uploads.set_restore_needed(true);
                                    }
                                    self.reconcile_waiting_upload_flags(inner);
                                    false
                                }
                                Err(_) => {
                                    if self.is_live(vgen) {
                                        self.uploads.mark_start_waiting_needed();
                                    }
                                    false
                                }
                            }
                        }
                        Ok(None) => {
                            // R33-P3-3 + R62-P2-6: If the standalone waiting record disappeared
                            // while an `awaits_upload` outbox entry or `WAITING` checkpoint still
                            // exists, settle it immediately and re-arm `start_waiting_needed` on
                            // transient storage error so sync retries cleanly.
                            let still_tracked = inner
                                .vault
                                .tracked_upload_checkpoints(Some(&peer))
                                .iter()
                                .any(|cp| {
                                    cp.id.as_slice() == id.as_slice()
                                        && cp.upload_state == crate::vault::UPLOAD_STATE_WAITING
                                })
                                || inner.contact(&peer).is_some_and(|c| {
                                    c.state.outbox.iter().any(|o| {
                                        !o.non_attachment
                                            && o.awaits_upload
                                            && o.attachment_id.as_slice() == id.as_slice()
                                    })
                                });
                            if still_tracked {
                                match self
                                    .settle_corrupt_waiting_upload_locked(vgen, inner, &peer, id)
                                    .await
                                {
                                    Ok(s) => wake_after_settle = s,
                                    Err(_) => {
                                        if self.is_live(vgen) {
                                            self.uploads.mark_start_waiting_needed();
                                        }
                                    }
                                }
                            }
                            false
                        }
                        Ok(Some(_)) => false,
                        Err(crate::vault::Error::Corrupt(_)) => {
                            // R33-P3-3 + R62-P2-6: Settle permanently corrupt waiting upload
                            // records here too, re-arming `start_waiting_needed` on transient error.
                            match self
                                .settle_corrupt_waiting_upload_locked(vgen, inner, &peer, id)
                                .await
                            {
                                Ok(s) => wake_after_settle = s,
                                Err(_) => {
                                    if self.is_live(vgen) {
                                        self.uploads.mark_start_waiting_needed();
                                    }
                                }
                            }
                            false
                        }
                        Err(_) => {
                            // R30-P3-1 + R31-P3-2: Re-arm `start_waiting_needed` on transient IDB
                            // read error so post-reload waiting cards still transition once IDB
                            // recovers without spinning on corrupt records.
                            if self.is_live(vgen) {
                                self.uploads.mark_start_waiting_needed();
                            }
                            false
                        }
                    }
                }
            };
            if wake_after_settle && self.is_live(vgen) {
                self.wake();
            }
            if still_waiting && self.is_live(vgen) && !self.uploads.waiting_uploads_wait_sign_in() {
                self.show_upload(
                    &peer,
                    &pending,
                    UploadState::Paused("choose the file again to upload".to_string()),
                );
            }
        }
        // R33-P3-3: Settle any tracked `UPLOAD_STATE_WAITING` checkpoint whose standalone
        // `PendingUpload` was corrupt-skipped or disappeared from `vault.uploads(None)`.
        for (peer, id) in missing_waiting {
            if !self.is_live(vgen) {
                return started_any;
            }
            if self.is_cancelled_for_peer(&peer, &id) || self.uploads.is_running(&id) {
                continue;
            }
            let wake_after_settle = {
                let mut guard = self.lock_inner().await;
                if !self.is_live(vgen) {
                    return started_any;
                }
                let Some(inner) = guard.as_mut() else {
                    return started_any;
                };
                if self.is_cancelled_for_peer(&peer, &id) || self.uploads.is_running(&id) {
                    false
                } else {
                    match inner.vault.upload(&peer, &id).await {
                        Ok(None) | Err(crate::vault::Error::Corrupt(_)) => {
                            match self
                                .settle_corrupt_waiting_upload_locked(vgen, inner, &peer, id)
                                .await
                            {
                                Ok(s) => s,
                                Err(_) => {
                                    if self.is_live(vgen) {
                                        self.uploads.mark_start_waiting_needed();
                                    }
                                    false
                                }
                            }
                        }
                        Ok(Some(_)) => false,
                        Err(_) => {
                            if self.is_live(vgen) {
                                self.uploads.mark_start_waiting_needed();
                            }
                            false
                        }
                    }
                }
            };
            if wake_after_settle && self.is_live(vgen) {
                self.wake();
            }
        }
        // R32-P2-4 + R33-P2-4 + R34-P2-6 + R35-P2-3 + R36-P2-3: Resume started uploads that paused
        // mid-transfer on same-origin `403 SignInRequired` while their `ChunkSource` handle is
        // still in memory. Snapshot markers without draining them so each marker stays owned until
        // a caller acquires `start_running`. If another batch is already in flight, re-arm
        // `start_waiting_needed` so late additions/re-arms are never dropped, and have `_batch_guard`
        // re-arm (and wake when new items arrived or progress was made) once the batch finishes.
        if !self.uploads.waiting_uploads_wait_sign_in() && self.is_live(vgen) {
            let paused_started = self.uploads.snapshot_paused_for_sign_in();
            if !paused_started.is_empty() {
                if !self.uploads.try_begin_paused_sign_in_batch() {
                    self.uploads.mark_start_waiting_needed();
                } else {
                    #[cfg(target_arch = "wasm32")]
                    {
                        started_any |=
                            self.spawn_paused_for_sign_in_batch(vgen, paused_started, |fut| {
                                spawn_local(fut)
                            });
                    }
                    #[cfg(not(target_arch = "wasm32"))]
                    {
                        let attempted: std::collections::HashSet<(PublicKey, [u8; 16])> =
                            paused_started.iter().copied().collect();
                        let made_progress = std::cell::Cell::new(false);
                        let _batch_guard = scopeguard::guard((), |_| {
                            self.finish_paused_sign_in_batch(vgen, &attempted, made_progress.get());
                        });
                        let (batch_started, progress) = self
                            .resume_paused_for_sign_in_batch(vgen, paused_started)
                            .await;
                        made_progress.set(progress);
                        started_any |= batch_started;
                    }
                }
            }
        }
        started_any
    }

    /// Detached `wasm32` paused-upload batch launcher (`R38-P2-7`, `R39-P3-5`): filters eligible
    /// `paused_for_sign_in` uploads, hands the single-flight batch future to `spawn` (which is
    /// `spawn_local` on `wasm32`), and returns `false` so spawning alone never resets `Engine::run`
    /// polling backoff — `finish_paused_sign_in_batch` wakes `Engine::run` strictly when the batch
    /// makes progress or new paused items arrive.
    #[cfg(any(target_arch = "wasm32", test))]
    pub(super) fn spawn_paused_for_sign_in_batch<F>(
        self: &Rc<Self>,
        vgen: u64,
        paused_started: Vec<(PublicKey, [u8; 16])>,
        spawn: F,
    ) -> bool
    where
        F: FnOnce(std::pin::Pin<Box<dyn std::future::Future<Output = ()>>>),
    {
        let mut eligible = Vec::new();
        for (peer, id) in paused_started {
            if self.is_cancelled_for_peer(&peer, &id) || !self.has_file(&peer, &id) {
                self.uploads.clear_paused_for_sign_in(&peer, &id);
                continue;
            }
            if !self.uploads.is_running(&id) && self.uploads.is_paused_for_sign_in(&peer, &id) {
                eligible.push((peer, id));
            }
        }
        if !eligible.is_empty() {
            let attempted: std::collections::HashSet<(PublicKey, [u8; 16])> =
                eligible.iter().copied().collect();
            let made_progress = std::rc::Rc::new(std::cell::Cell::new(false));
            let guard_progress = made_progress.clone();
            let engine = self.clone();
            spawn(Box::pin(async move {
                let _batch_guard = scopeguard::guard((), |_| {
                    engine.finish_paused_sign_in_batch(vgen, &attempted, guard_progress.get());
                });
                let (_, progress) = engine.resume_paused_for_sign_in_batch(vgen, eligible).await;
                made_progress.set(progress);
            }));
        } else {
            self.uploads.end_paused_sign_in_batch();
        }
        false
    }

    /// Release single-flight ownership of a `paused_for_sign_in` resume batch and re-arm
    /// `start_waiting_needed` if eligible paused uploads remain (waking immediately when new
    /// uploads arrived mid-batch or the batch made progress, while avoiding busy-loops on
    /// persistent IDB outages) (`R36-P2-3`).
    pub(super) fn finish_paused_sign_in_batch(
        &self,
        vgen: u64,
        attempted: &std::collections::HashSet<(PublicKey, [u8; 16])>,
        made_progress: bool,
    ) {
        self.uploads.end_paused_sign_in_batch();
        if !self.is_live(vgen) || self.uploads.waiting_uploads_wait_sign_in() {
            return;
        }
        let mut any_eligible = false;
        let mut any_new_eligible = false;
        for (peer, id) in self.uploads.snapshot_paused_for_sign_in() {
            if self.is_cancelled_for_peer(&peer, &id) || !self.has_file(&peer, &id) {
                self.uploads.clear_paused_for_sign_in(&peer, &id);
                continue;
            }
            if !self.uploads.is_running(&id) {
                any_eligible = true;
                if !attempted.contains(&(peer, id)) {
                    any_new_eligible = true;
                }
            }
        }
        if any_eligible {
            self.uploads.mark_start_waiting_needed();
            if any_new_eligible || made_progress {
                self.wake();
            }
        } else if made_progress {
            self.wake();
        }
    }

    async fn resume_paused_for_sign_in_batch(
        self: &Rc<Self>,
        vgen: u64,
        paused_started: Vec<(PublicKey, [u8; 16])>,
    ) -> (bool, bool) {
        #[cfg(target_arch = "wasm32")]
        {
            let mut started_any = false;
            let mut made_progress = false;
            let mut auth_proven = false;
            for (peer, id) in paused_started {
                if !self.is_live(vgen) || self.uploads.waiting_uploads_wait_sign_in() {
                    break;
                }
                if !self.has_file(&peer, &id) {
                    self.uploads.clear_paused_for_sign_in(&peer, &id);
                    continue;
                }
                if self.is_cancelled_for_peer(&peer, &id)
                    || self.uploads.is_running(&id)
                    || !self.uploads.is_paused_for_sign_in(&peer, &id)
                {
                    continue;
                }
                if auth_proven {
                    let engine = self.clone();
                    spawn_local(async move {
                        if let Err(e) = engine
                            .resume_upload_source_with_mode(peer, id, None, true, true, None)
                            .await
                            && engine.is_live(vgen)
                            && !engine.uploads.waiting_uploads_wait_sign_in()
                        {
                            engine.ui.notify(e);
                        }
                    });
                    started_any = true;
                    made_progress = true;
                    continue;
                }
                let (probe_tx, probe_rx) = futures_channel::oneshot::channel::<AuthProbe>();
                let engine = self.clone();
                spawn_local(async move {
                    if let Err(e) = engine
                        .resume_upload_source_with_mode(peer, id, None, true, true, Some(probe_tx))
                        .await
                        && engine.is_live(vgen)
                        && !engine.uploads.waiting_uploads_wait_sign_in()
                    {
                        engine.ui.notify(e);
                    }
                });
                started_any = true;
                match probe_rx.await {
                    Ok(AuthProbe::Proven) => {
                        auth_proven = true;
                        made_progress = true;
                    }
                    Ok(AuthProbe::SignInRequired) => {
                        break;
                    }
                    Ok(AuthProbe::Continue) => {
                        made_progress = true;
                    }
                    Err(_) => {}
                }
            }
            (started_any, made_progress)
        }
        #[cfg(not(target_arch = "wasm32"))]
        {
            use futures_util::future::{Either, select};
            use futures_util::stream::{FuturesUnordered, StreamExt as _};

            let mut started_any = false;
            let mut made_progress = false;
            let mut auth_proven = false;
            type ResumeTask =
                std::pin::Pin<Box<dyn std::future::Future<Output = Result<(), String>>>>;
            let mut in_flight: FuturesUnordered<ResumeTask> = FuturesUnordered::new();
            for (peer, id) in paused_started {
                if !self.is_live(vgen) || self.uploads.waiting_uploads_wait_sign_in() {
                    break;
                }
                if !self.has_file(&peer, &id) {
                    self.uploads.clear_paused_for_sign_in(&peer, &id);
                    continue;
                }
                if self.is_cancelled_for_peer(&peer, &id)
                    || self.uploads.is_running(&id)
                    || !self.uploads.is_paused_for_sign_in(&peer, &id)
                {
                    continue;
                }
                if auth_proven {
                    let engine = self.clone();
                    in_flight.push(Box::pin(async move {
                        engine
                            .resume_upload_source_with_mode(peer, id, None, true, true, None)
                            .await
                    }));
                    continue;
                }
                let (probe_tx, mut probe_rx) = futures_channel::oneshot::channel::<AuthProbe>();
                let engine = self.clone();
                in_flight.push(Box::pin(async move {
                    engine
                        .resume_upload_source_with_mode(peer, id, None, true, true, Some(probe_tx))
                        .await
                }));
                let probe_res = loop {
                    match select(&mut probe_rx, in_flight.next()).await {
                        Either::Left((res, _)) => break res,
                        Either::Right((Some(res), _)) => match res {
                            Ok(()) => {
                                started_any = true;
                                made_progress = true;
                            }
                            Err(e)
                                if self.is_live(vgen)
                                    && !self.uploads.waiting_uploads_wait_sign_in() =>
                            {
                                self.ui.notify(e);
                            }
                            Err(_) => {}
                        },
                        Either::Right((None, _)) => break Err(futures_channel::oneshot::Canceled),
                    }
                };
                match probe_res {
                    Ok(AuthProbe::Proven) => {
                        auth_proven = true;
                        made_progress = true;
                    }
                    Ok(AuthProbe::SignInRequired) => {
                        break;
                    }
                    Ok(AuthProbe::Continue) => {
                        made_progress = true;
                    }
                    Err(_) => {}
                }
            }
            while let Some(res) = in_flight.next().await {
                match res {
                    Ok(()) => {
                        started_any = true;
                        made_progress = true;
                    }
                    Err(e)
                        if self.is_live(vgen) && !self.uploads.waiting_uploads_wait_sign_in() =>
                    {
                        self.ui.notify(e);
                    }
                    Err(_) => {}
                }
            }
            (started_any, made_progress)
        }
    }

    /// Reconcile `waiting_uploads_wait_sign_in` / `start_waiting_needed` outside a held lock when
    /// no mid-upload sign-in pause remains (`R33-P2-4`).
    pub(super) async fn reconcile_waiting_upload_flags_async(&self, vgen: u64) {
        if !self.is_live(vgen)
            || !self.uploads.waiting_uploads_wait_sign_in()
            || self.uploads.has_paused_for_sign_in()
        {
            return;
        }
        let guard = self.lock_inner().await;
        if !self.is_live(vgen) {
            return;
        }
        if let Some(inner) = guard.as_ref() {
            self.reconcile_waiting_upload_flags(inner);
        }
    }

    /// Start the upload `waiting`, to `peer`, of `file`, which waited for this browser to sign
    /// in: its message, which kept its place in the chat, gets the attachment and goes, with
    /// what waited for it, and the upload runs. Refused again, it waits again.
    pub(super) async fn start_waiting(
        self: &Rc<Self>,
        peer: PublicKey,
        waiting: [u8; 16],
        file: ChunkSource,
    ) -> Result<(), String> {
        // R32-P3-5: Explicit interactive Resume clears any earlier definitive-refusal suppression.
        self.uploads.clear_waiting_refused(&peer, &waiting);
        self.start_waiting_with_mode(peer, waiting, file, false)
            .await
            .map(|_| ())
    }

    /// Settle a `UPLOAD_STATE_WAITING` upload whose placeholder `HistoryEntry` is missing or
    /// permanently corrupt so it neither loops `start_waiting_needed` nor wedges the peer's outbox
    /// and upload card on `WAITS_SIGN_IN` (`R31-P3-2`, `R32-P2-2`, `R46-P2-1`).
    pub(super) async fn settle_unpromotable_waiting_upload_locked(
        &self,
        vgen: u64,
        inner: &mut Inner<V>,
        peer: &PublicKey,
        kept: &PendingUpload,
        waiting: [u8; 16],
        waiting_has_file: bool,
    ) -> bool {
        let res = self
            .fail_waiting_outbox_and_forget_upload_with_file(
                vgen,
                inner,
                peer,
                kept.history_index,
                &waiting,
                waiting_has_file,
            )
            .await;
        let settled = matches!(res, Ok(true));
        if self.is_live(vgen) {
            // R61-P1-1: Never call `mark_peer_cancelled` or evict media caches when a surviving
            // same-peer non-waiting outbox row or live `!gone && delivery != Failed` history entry
            // shares `waiting` (checking conservatively on transient read error).
            let has_same_peer_live = match Box::pin(
                inner.has_same_peer_live_outgoing_attachment_ref(peer, &[], &waiting),
            )
            .await
            {
                _ if !self.is_live(vgen) => return settled,
                Ok(has) => has,
                Err(_) => {
                    self.uploads.set_restore_needed(true);
                    true
                }
            };
            if !has_same_peer_live {
                self.uploads.mark_peer_cancelled(*peer, waiting);
                self.remove_attachment_caches(peer, &waiting);
                self.ui
                    .uploads
                    .update(|uploads| uploads.retain(|u| !(u.peer == *peer && u.id == waiting)));
            } else {
                // R64-P2-7: Remove only the waiting file handle and matching waiting card when a
                // surviving same-peer live sibling shares `waiting`, preserving the live card and
                // decrypted media caches.
                self.uploads
                    .remove_file(&(*peer, waiting, attachment_key_hash(&kept.key)));
                if settled {
                    self.ui.uploads.update(|uploads| {
                        uploads.retain(|u| {
                            !(u.peer == *peer
                                && u.id == waiting
                                && u.waiting_history_index == Some(kept.history_index))
                        });
                    });
                }
            }
            if settled {
                self.reconcile_waiting_upload_flags(inner);
            } else if res.is_err() {
                // R32-P2-2 + R61-P1-1: Settlement transaction failed transiently; retry via
                // `pending_cancellations` when no same-peer live reference exists, or via restore
                // when a same-peer live reference must stay uncancelled.
                if has_same_peer_live {
                    self.uploads.set_restore_needed(true);
                } else {
                    self.uploads
                        .insert_pending_cancel_with_file(*peer, waiting, waiting_has_file);
                }
            }
        }
        settled
    }

    /// Settle a `UPLOAD_STATE_WAITING` upload whose `PendingUpload` record is missing or
    /// permanently corrupt (`R31-P3-2`, `R32-P2-2`, `R32-P3-2`, `R61-P1-1`).
    async fn settle_corrupt_waiting_upload_locked(
        &self,
        vgen: u64,
        inner: &mut Inner<V>,
        peer: &PublicKey,
        waiting: [u8; 16],
    ) -> Result<bool, String> {
        self.settle_corrupt_waiting_upload_with_hint_locked(vgen, inner, peer, waiting, None, false)
            .await
    }

    async fn settle_corrupt_waiting_upload_with_hint_locked(
        &self,
        vgen: u64,
        inner: &mut Inner<V>,
        peer: &PublicKey,
        waiting: [u8; 16],
        hint_history_index: Option<u64>,
        waiting_has_file: bool,
    ) -> Result<bool, String> {
        let cp_is_started = inner
            .vault
            .tracked_upload_checkpoints(Some(peer))
            .into_iter()
            .any(|cp| {
                cp.id.as_slice() == waiting.as_slice()
                    && matches!(
                        cp.upload_state,
                        crate::vault::UPLOAD_STATE_STARTED | crate::vault::UPLOAD_STATE_ANNOUNCED
                    )
            });
        let cp_is_waiting = inner
            .vault
            .tracked_upload_checkpoints(Some(peer))
            .into_iter()
            .any(|cp| {
                cp.id.as_slice() == waiting.as_slice()
                    && cp.upload_state == crate::vault::UPLOAD_STATE_WAITING
            });
        let has_non_waiting =
            Box::pin(inner.has_same_peer_live_outbox_for_attachment(peer, &[], &waiting))
                .await
                .map_err(|e| describe(&e))?;
        if !self.is_live(vgen) {
            return Err("locked".into());
        }
        let mode = if cp_is_started || (has_non_waiting && !cp_is_waiting) {
            CorruptWaitingSettleMode::KeepSharedUploadForRecovery
        } else if has_non_waiting {
            CorruptWaitingSettleMode::TerminalWaitingWithNonWaitingSibling
        } else {
            CorruptWaitingSettleMode::Standalone
        };
        self.settle_corrupt_waiting_upload_with_mode_and_hint(
            vgen,
            inner,
            peer,
            waiting,
            mode,
            hint_history_index,
            waiting_has_file,
        )
        .await
    }

    /// Settle a corrupt/missing waiting upload according to `mode` (`R59-P2-7`, `R60-P2-1`,
    /// `R61-P1-1`, `R61-P3-3`), propagating transient storage errors instead of misreporting
    /// terminal upload loss or clearing UI cards before commit.
    async fn settle_corrupt_waiting_upload_with_mode(
        &self,
        vgen: u64,
        inner: &mut Inner<V>,
        peer: &PublicKey,
        waiting: [u8; 16],
        mode: CorruptWaitingSettleMode,
    ) -> Result<bool, String> {
        self.settle_corrupt_waiting_upload_with_mode_and_hint(
            vgen, inner, peer, waiting, mode, None, false,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn settle_corrupt_waiting_upload_with_mode_and_hint(
        &self,
        vgen: u64,
        inner: &mut Inner<V>,
        peer: &PublicKey,
        waiting: [u8; 16],
        mode: CorruptWaitingSettleMode,
        hint_history_index: Option<u64>,
        waiting_has_file: bool,
    ) -> Result<bool, String> {
        let cp_idx = inner
            .vault
            .tracked_upload_checkpoints(Some(peer))
            .into_iter()
            .find_map(|cp| (cp.id.as_slice() == waiting.as_slice()).then_some(cp.history_index))
            .or(hint_history_index);
        let matching_idx = inner.contact(peer).and_then(|c| {
            let by_att = c.state.outbox.iter().find_map(|o| {
                (!o.non_attachment
                    && o.awaits_upload
                    && o.attachment_id.as_slice() == waiting.as_slice())
                .then_some(o.history_index)
            });
            by_att.or_else(|| {
                let cp_idx = cp_idx?;
                c.state.outbox.iter().find_map(|o| {
                    (!o.non_attachment
                        && o.awaits_upload
                        && o.attachment_id.is_empty()
                        && o.history_index == cp_idx)
                        .then_some(o.history_index)
                })
            })
        });
        let res: Result<bool, String> = match (matching_idx, mode) {
            (Some(history_index), CorruptWaitingSettleMode::KeepSharedUploadForRecovery) => self
                .fail_outbox_with_upload_forget_with_opts(
                    vgen,
                    inner,
                    peer,
                    history_index,
                    &waiting,
                    false,
                    false,
                    true,
                    None,
                    false,
                    None,
                    &[],
                    FailOutboxStageOpts::default(),
                )
                .await
                .map(|(removed, forgot)| removed || forgot),
            (
                Some(history_index),
                CorruptWaitingSettleMode::Standalone
                | CorruptWaitingSettleMode::TerminalWaitingWithNonWaitingSibling,
            ) => {
                self.fail_waiting_outbox_and_forget_upload_with_file(
                    vgen,
                    inner,
                    peer,
                    history_index,
                    &waiting,
                    waiting_has_file,
                )
                .await
            }
            (None, CorruptWaitingSettleMode::KeepSharedUploadForRecovery) => Ok(true),
            (
                None,
                CorruptWaitingSettleMode::Standalone
                | CorruptWaitingSettleMode::TerminalWaitingWithNonWaitingSibling,
            ) => inner
                .vault
                .forget_upload(peer, &waiting)
                .await
                .map(|()| true)
                .map_err(|e| describe(&e)),
        };
        if self.is_live(vgen) {
            match &res {
                Ok(_) => {
                    match mode {
                        CorruptWaitingSettleMode::Standalone => {
                            let has_same_peer_live =
                                match Box::pin(inner.has_same_peer_live_outgoing_attachment_ref(
                                    peer,
                                    &[],
                                    &waiting,
                                ))
                                .await
                                {
                                    _ if !self.is_live(vgen) => return res,
                                    Ok(has) => has,
                                    Err(_) => {
                                        self.uploads.set_restore_needed(true);
                                        true
                                    }
                                };
                            self.uploads.clear_paused_for_sign_in(peer, &waiting);
                            if has_same_peer_live {
                                self.uploads.remove_file(&(
                                    *peer,
                                    waiting,
                                    attachment_key_hash(&[]),
                                ));
                                self.ui.uploads.update(|uploads| {
                                    uploads.retain(|u| {
                                        !(u.peer == *peer
                                            && u.id == waiting
                                            && u.waiting_history_index.is_some())
                                    })
                                });
                            } else {
                                self.uploads.mark_peer_cancelled(*peer, waiting);
                                self.remove_attachment_caches(peer, &waiting);
                                self.ui.uploads.update(|uploads| {
                                    uploads.retain(|u| !(u.peer == *peer && u.id == waiting))
                                });
                            }
                        }
                        CorruptWaitingSettleMode::TerminalWaitingWithNonWaitingSibling => {
                            self.uploads.clear_paused_for_sign_in(peer, &waiting);
                            self.uploads
                                .remove_file(&(*peer, waiting, attachment_key_hash(&[])));
                            self.ui.uploads.update(|uploads| {
                                uploads.retain(|u| {
                                    !(u.peer == *peer
                                        && u.id == waiting
                                        && u.waiting_history_index.is_some())
                                })
                            });
                        }
                        CorruptWaitingSettleMode::KeepSharedUploadForRecovery => {}
                    }
                    self.reconcile_waiting_upload_flags(inner);
                }
                Err(_) => match mode {
                    CorruptWaitingSettleMode::Standalone => {
                        let has_same_peer_live = match Box::pin(
                            inner.has_same_peer_live_outgoing_attachment_ref(peer, &[], &waiting),
                        )
                        .await
                        {
                            _ if !self.is_live(vgen) => return res,
                            Ok(has) => has,
                            Err(_) => true,
                        };
                        if has_same_peer_live {
                            self.uploads.set_restore_needed(true);
                        } else {
                            // R32-P2-2: Retry via `pending_cancellations` once IndexedDB recovers.
                            self.uploads.insert_pending_cancel(*peer, waiting);
                        }
                    }
                    CorruptWaitingSettleMode::TerminalWaitingWithNonWaitingSibling
                    | CorruptWaitingSettleMode::KeepSharedUploadForRecovery => {
                        self.uploads.set_restore_needed(true);
                    }
                },
            }
        }
        res
    }

    /// Compensate for an already-allocated `StartUpload` that could not be promoted (cancelled,
    /// locked, chat changed, or vault commit error): attempt immediate `upload.cancel` outside
    /// `Engine::inner`, and on transient relay errors while `vgen` stays live retain the
    /// allocation in `detached_server_deletes` so `sync()` retries cancellation (`R43-P3-3`).
    pub(super) async fn cancel_allocated_upload_or_detach(
        &self,
        vgen: u64,
        server: &str,
        upload: Upload,
    ) {
        match upload.cancel(&Fetch::client(server)).await {
            Ok(()) => {}
            Err(e) if e.kind() == ErrorKind::NotFound => {}
            Err(e) if e.is_server_refusal() && e.kind() == ErrorKind::Protocol => {}
            Err(_) if self.is_live(vgen) => {
                let id = *upload.id();
                self.uploads
                    .insert_detached_server_delete(DetachedServerDelete {
                        server: server.to_string(),
                        id,
                        kind: DetachedServerDeleteKind::CancelUpload(upload),
                        fallback_delete_keys: Vec::new(),
                        fallback_upload_tokens: Vec::new(),
                    });
            }
            Err(_) => {}
        }
    }

    pub(super) async fn start_waiting_with_mode(
        self: &Rc<Self>,
        peer: PublicKey,
        waiting: [u8; 16],
        file: ChunkSource,
        background: bool,
    ) -> Result<bool, String> {
        let vgen = self.vault_gen();
        // R64-P1-4: Release any zero-refcount `cancelled_waiting_slots` entry for `(peer, waiting)`
        // on EVERY exit path (including `Ok(false)`, `SignInRequired`, `Err`, and short-circuited
        // checks) while leaving active (`active_cancel_count > 0`) cancel markers intact.
        let _waiting_starter_guard = scopeguard::guard((), |()| {
            self.uploads.finish_waiting_starter(&peer, &waiting);
        });
        let (kept, server, conv_gen) = {
            let mut guard = self.lock_inner().await;
            if !self.is_live(vgen) || self.is_cancelled_for_peer(&peer, &waiting) {
                return Ok(false);
            }
            let inner = guard.as_mut().ok_or("locked")?;
            let kept = match inner.vault.upload(&peer, &waiting).await {
                Ok(Some(pending)) if !pending.has_started_state() => pending,
                Ok(_) => return Ok(false),
                Err(e) => {
                    let err = describe(&e);
                    if matches!(e, crate::vault::Error::Corrupt(_)) {
                        // R31-P3-2 + R32-P2-2 + R61-P1-1 + R62-P2-6: Permanent upload record
                        // corruption cannot succeed on retry; settle any matching `awaits_upload`
                        // outbox row (using sibling-aware mode so shared checkpoints/live siblings
                        // stay intact), propagating transient settlement read errors and
                        // re-arming `start_waiting_needed` so recovery retries when storage clears.
                        match self
                            .settle_corrupt_waiting_upload_locked(vgen, inner, &peer, waiting)
                            .await
                        {
                            Ok(settled) => {
                                drop(guard);
                                if settled && self.is_live(vgen) {
                                    self.wake();
                                }
                                return Err(err);
                            }
                            Err(settle_err) => {
                                drop(guard);
                                if self.is_live(vgen)
                                    && !self.is_cancelled_for_peer(&peer, &waiting)
                                    && !self.uploads.has_any_waiting_slot_cancelled(&peer, &waiting)
                                {
                                    self.uploads.mark_start_waiting_needed();
                                }
                                return Err(settle_err);
                            }
                        }
                    }
                    // R30-P3-2: Update any matching waiting card away from stale `WAITS_SIGN_IN`,
                    // retain `file` for seamless retry, and re-arm `start_waiting_needed` on
                    // transient storage errors so future `sync()` rounds retry on IDB recovery.
                    if self.is_live(vgen)
                        && !self.is_cancelled_for_peer(&peer, &waiting)
                        && !self.uploads.has_any_waiting_slot_cancelled(&peer, &waiting)
                    {
                        self.uploads
                            .insert_file((peer, waiting, attachment_key_hash(&[])), file);
                        self.ui.uploads.update(|uploads| {
                            if let Some(u) = uploads
                                .iter_mut()
                                .find(|u| u.peer == peer && u.id == waiting)
                            {
                                u.state = UploadState::Paused(err.clone());
                            }
                        });
                        self.uploads.mark_start_waiting_needed();
                    }
                    return Err(err);
                }
            };
            // R64-P1-4: Abort immediately before size-mismatch UI updates, slot checks, or
            // `StartUpload` RPC when a waiting-slot cancel is already active for `(peer,
            // kept.history_index, waiting)`.
            if !self.is_live(vgen)
                || self.is_cancelled_for_peer(&peer, &waiting)
                || self
                    .uploads
                    .is_waiting_slot_cancelled(&peer, kept.history_index, &waiting)
            {
                return Ok(false);
            }
            if file.size() != kept.size {
                // R30-P2-1: Evict any stale/changed cached handle so clicking Resume opens
                // `<input type="file">` instead of repeatedly retrying the invalidated handle.
                self.uploads
                    .remove_file(&(peer, waiting, attachment_key_hash(&kept.key)));
                let err = format!("that is not {}, or it changed", kept.name);
                if self.is_live(vgen)
                    && !self.is_cancelled_for_peer(&peer, &waiting)
                    && !self
                        .uploads
                        .is_waiting_slot_cancelled(&peer, kept.history_index, &waiting)
                {
                    self.show_upload(&peer, &kept, UploadState::Paused(err.clone()));
                }
                return Err(err);
            }
            // Its message still waits for it, unless this record outlived its start, as forgetting
            // it failed: that message has its attachment, and a second upload must not replace it.
            // R41-P2-4 + R42-P2-8 + R42-P3-2: Verify unambiguous placeholder ownership (exact
            // `outgoing.attachment_id == waiting` or sole matching placeholder pointer for empty
            // `attachment_id`) AND validate the placeholder `HistoryEntry` BEFORE allocating a
            // server upload so a stale waiting upload can never hijack another message or clear
            // `ui.held` for a live message sharing `history_index`.
            match inner
                .waiting_slot_matches_upload_with(&peer, &kept, &waiting, |cid| {
                    cid == &waiting || self.uploads.has_file_or_pending_cancel_file(&peer, cid)
                })
                .await
            {
                Ok(super::WaitingSlotMatch::Promotable(_)) => {}
                Ok(super::WaitingSlotMatch::NotOwned) => {
                    if !self.slot_still_held(inner, &peer, kept.history_index) {
                        self.release(&peer, kept.history_index);
                    }
                    let has_live_ref = match Box::pin(
                        inner.has_same_peer_live_outgoing_attachment_ref(&peer, &[], &waiting),
                    )
                    .await
                    {
                        _ if !self.is_live(vgen) => return Err("locked".into()),
                        Ok(has) => has,
                        Err(_) => true,
                    };
                    if has_live_ref {
                        self.uploads
                            .remove_file(&(peer, waiting, attachment_key_hash(&kept.key)));
                        self.ui.uploads.update(|uploads| {
                            uploads.retain(|u| {
                                !(u.peer == peer
                                    && u.id == waiting
                                    && u.waiting_history_index == Some(kept.history_index))
                            });
                        });
                    } else {
                        self.remove_attachment_caches(&peer, &waiting);
                        self.ui.uploads.update(|uploads| {
                            uploads.retain(|upload| !(upload.peer == peer && upload.id == waiting))
                        });
                    }
                    self.reconcile_waiting_upload_flags(inner);
                    return inner
                        .vault
                        .forget_upload(&peer, &waiting)
                        .await
                        .map(|()| false)
                        .map_err(|e| describe(&e));
                }
                Ok(super::WaitingSlotMatch::Unpromotable(err)) => {
                    let settled = self
                        .settle_unpromotable_waiting_upload_locked(
                            vgen, inner, &peer, &kept, waiting, true,
                        )
                        .await;
                    drop(guard);
                    if settled && self.is_live(vgen) {
                        self.wake();
                    }
                    return Err(err);
                }
                Err(e) => {
                    let err = describe(&e);
                    if self.is_live(vgen)
                        && !self.is_cancelled_for_peer(&peer, &waiting)
                        && !self.uploads.is_waiting_slot_cancelled(
                            &peer,
                            kept.history_index,
                            &waiting,
                        )
                    {
                        self.uploads
                            .insert_file((peer, waiting, attachment_key_hash(&kept.key)), file);
                        self.show_upload(&peer, &kept, UploadState::Paused(err.clone()));
                        self.uploads.mark_start_waiting_needed();
                    }
                    return Err(err);
                }
            }
            let Some(contact) = inner.contact(&peer) else {
                return Err("no such chat".into());
            };
            let conv_gen = contact.state.conversation_gen;
            if !self.is_live(vgen)
                || self.is_cancelled_for_peer(&peer, &waiting)
                || self
                    .uploads
                    .is_waiting_slot_cancelled(&peer, kept.history_index, &waiting)
                || (background && self.uploads.is_waiting_refused(&peer, &waiting))
            {
                return Ok(false);
            }
            (kept, inner.server.clone(), conv_gen)
        };
        let signs_in_here = same_server(&server, &origin());
        let mut retried_after_auth = false;
        let upload = loop {
            let auth_epoch = self.startup.origin_auth_epoch();
            let started =
                session::start_upload_with(&Fetch::client_without_refused_hook(&server), kept.size)
                    .await;
            match started {
                Ok(upload) => {
                    // R27-P3-1 + R27-P2-3: Guard origin auth clearing strictly on `self.is_live(vgen)`
                    // (enforced inside `on_origin_auth_proven_async`).
                    if signs_in_here {
                        self.on_origin_auth_proven_async(vgen).await;
                    }
                    break upload;
                }
                Err(e) if e.kind() == ErrorKind::SignInRequired => {
                    if !self.is_live(vgen)
                        || self.is_cancelled_for_peer(&peer, &waiting)
                        || self.uploads.is_waiting_slot_cancelled(
                            &peer,
                            kept.history_index,
                            &waiting,
                        )
                    {
                        return Ok(false);
                    }
                    // R35-P2-9: If sign-in succeeded while this pre-cookie `StartUpload` was in
                    // flight, retry once with the fresh session cookie.
                    if signs_in_here
                        && !retried_after_auth
                        && self.startup.origin_auth_epoch() != auth_epoch
                    {
                        retried_after_auth = true;
                        continue;
                    }
                    // R23-P2-1: Re-validate conversation generation and waiting outbox entry under
                    // `self.inner` before re-caching `file`, showing a paused card, or opening
                    // `Dialog::SignIn` so a late 403 after chat delete/recreate or cancellation
                    // never leaks file handles or pops a spurious sign-in dialog.
                    let still_awaited = {
                        let guard = self.lock_inner().await;
                        self.is_live(vgen)
                            && !self.is_cancelled_for_peer(&peer, &waiting)
                            && !self.uploads.is_waiting_slot_cancelled(
                                &peer,
                                kept.history_index,
                                &waiting,
                            )
                            && guard.as_ref().is_some_and(|inner| {
                                inner.contacts.iter().any(|c| {
                                    c.peer == peer
                                        && c.state.conversation_gen == conv_gen
                                        && c.state.outbox.iter().any(|outgoing| {
                                            outgoing.history_index == kept.history_index
                                                && !outgoing.non_attachment
                                                && outgoing.awaits_upload
                                                && (outgoing.attachment_id.is_empty()
                                                    || outgoing.attachment_id == kept.id)
                                        })
                                })
                            })
                    };
                    if !still_awaited
                        || !self.is_live(vgen)
                        || self.is_cancelled_for_peer(&peer, &waiting)
                        || self.uploads.is_waiting_slot_cancelled(
                            &peer,
                            kept.history_index,
                            &waiting,
                        )
                    {
                        return Ok(false);
                    }
                    if signs_in_here && self.startup.origin_auth_epoch() != auth_epoch {
                        if !retried_after_auth {
                            retried_after_auth = true;
                            continue;
                        }
                        self.uploads
                            .insert_file((peer, waiting, attachment_key_hash(&kept.key)), file);
                        self.uploads.mark_start_waiting_needed();
                        self.wake();
                        return Ok(false);
                    }
                    self.uploads
                        .insert_file((peer, waiting, attachment_key_hash(&kept.key)), file);
                    self.show_upload(&peer, &kept, UploadState::Paused(WAITS_SIGN_IN.to_string()));
                    if signs_in_here {
                        self.uploads.set_waiting_uploads_wait_sign_in(true);
                        self.ask_sign_in_for(background);
                    }
                    return Ok(false);
                }
                Err(e) => {
                    // R29-P3-2: Record origin auth proof BEFORE `is_cancelled(&waiting)` (symmetric
                    // with `Ok(upload)`), guarded strictly on `self.is_live(vgen)` inside the helper.
                    if signs_in_here && e.is_server_refusal() {
                        self.on_origin_auth_proven_async(vgen).await;
                    }
                    if !self.is_live(vgen)
                        || self.is_cancelled_for_peer(&peer, &waiting)
                        || self.uploads.is_waiting_slot_cancelled(
                            &peer,
                            kept.history_index,
                            &waiting,
                        )
                    {
                        return Ok(false);
                    }
                    // R29-P2-1: Replace stale `"waits for you to sign in to the server"` card UI
                    // with the actual error, retain `file` for seamless retry, and re-arm
                    // `start_waiting_needed` ONLY on transient non-refusal failures (never looping
                    // on definitive server refusals like `429 LimitExceeded`).
                    let err = describe(&e);
                    self.uploads
                        .insert_file((peer, waiting, attachment_key_hash(&kept.key)), file);
                    self.show_upload(&peer, &kept, UploadState::Paused(err.clone()));
                    if !e.is_server_refusal() {
                        self.uploads.mark_start_waiting_needed();
                    } else {
                        // R32-P3-5: Suppress automatic retries on definitively refused waiting
                        // uploads so unrelated transient failures on other uploads do not repeat
                        // refused RPCs.
                        self.uploads.mark_waiting_refused(peer, waiting);
                    }
                    // Report attachment 404/Unimplemented locally without tripping global update_required.
                    return Err(err);
                }
            }
        };
        // Cancelled or locked meanwhile: cancel on server outside `self.inner` (retaining in
        // `detached_server_deletes` on transient relay errors while live, `R43-P3-3`).
        if !self.is_live(vgen)
            || self.is_cancelled_for_peer(&peer, &waiting)
            || self
                .uploads
                .is_waiting_slot_cancelled(&peer, kept.history_index, &waiting)
        {
            self.cancel_allocated_upload_or_detach(vgen, &server, upload)
                .await;
            return Ok(false);
        }
        let mut guard = self.lock_inner().await;
        if !self.is_live(vgen)
            || self.is_cancelled_for_peer(&peer, &waiting)
            || self
                .uploads
                .is_waiting_slot_cancelled(&peer, kept.history_index, &waiting)
        {
            drop(guard);
            self.cancel_allocated_upload_or_detach(vgen, &server, upload)
                .await;
            return Ok(false);
        }
        let Some(inner) = guard.as_mut() else {
            drop(guard);
            self.cancel_allocated_upload_or_detach(vgen, &server, upload)
                .await;
            return Err("locked".into());
        };
        let same_gen = inner
            .contact(&peer)
            .is_some_and(|contact| contact.state.conversation_gen == conv_gen);
        if !same_gen {
            drop(guard);
            self.cancel_allocated_upload_or_detach(vgen, &server, upload)
                .await;
            return Ok(false);
        }
        let mut entry = match inner
            .waiting_slot_matches_upload_with(&peer, &kept, &waiting, |cid| {
                cid == &waiting || self.uploads.has_file_or_pending_cancel_file(&peer, cid)
            })
            .await
        {
            Ok(super::WaitingSlotMatch::Promotable(entry)) => *entry,
            Ok(super::WaitingSlotMatch::NotOwned) => {
                if !self.slot_still_held(inner, &peer, kept.history_index) {
                    self.release(&peer, kept.history_index);
                }
                let has_live_ref = match Box::pin(inner.has_same_peer_live_outgoing_attachment_ref(
                    &peer,
                    &[],
                    &waiting,
                ))
                .await
                {
                    // R63-P3-1: Even on vault teardown mid-lookup, route through the post-guard
                    // `cancel_allocated_upload_or_detach` so the unpersisted fresh relay
                    // allocation is never stranded.
                    _ if !self.is_live(vgen) => {
                        drop(guard);
                        self.cancel_allocated_upload_or_detach(vgen, &server, upload)
                            .await;
                        return Err("locked".into());
                    }
                    Ok(has) => has,
                    Err(_) => true,
                };
                if has_live_ref {
                    self.uploads
                        .remove_file(&(peer, waiting, attachment_key_hash(&kept.key)));
                    self.ui.uploads.update(|uploads| {
                        uploads.retain(|u| {
                            !(u.peer == peer
                                && u.id == waiting
                                && u.waiting_history_index == Some(kept.history_index))
                        })
                    });
                } else {
                    self.remove_attachment_caches(&peer, &waiting);
                    self.ui
                        .uploads
                        .update(|uploads| uploads.retain(|u| !(u.peer == peer && u.id == waiting)));
                }
                if inner.vault.forget_upload(&peer, &waiting).await.is_err() && self.is_live(vgen) {
                    self.uploads.set_restore_needed(true);
                }
                self.reconcile_waiting_upload_flags(inner);
                drop(guard);
                self.cancel_allocated_upload_or_detach(vgen, &server, upload)
                    .await;
                return Ok(false);
            }
            Ok(super::WaitingSlotMatch::Unpromotable(err)) => {
                let settled = self
                    .settle_unpromotable_waiting_upload_locked(
                        vgen, inner, &peer, &kept, waiting, true,
                    )
                    .await;
                drop(guard);
                self.cancel_allocated_upload_or_detach(vgen, &server, upload)
                    .await;
                if settled && self.is_live(vgen) {
                    self.wake();
                }
                return Err(err);
            }
            Err(e) => {
                drop(guard);
                self.cancel_allocated_upload_or_detach(vgen, &server, upload)
                    .await;
                let err = describe(&e);
                if self.is_live(vgen)
                    && !self.is_cancelled_for_peer(&peer, &waiting)
                    && !self
                        .uploads
                        .is_waiting_slot_cancelled(&peer, kept.history_index, &waiting)
                {
                    self.uploads
                        .insert_file((peer, waiting, attachment_key_hash(&kept.key)), file);
                    self.show_upload(&peer, &kept, UploadState::Paused(err.clone()));
                    self.uploads.mark_start_waiting_needed();
                }
                return Err(err);
            }
        };
        if !self.is_live(vgen)
            || self.is_cancelled_for_peer(&peer, &waiting)
            || self
                .uploads
                .is_waiting_slot_cancelled(&peer, kept.history_index, &waiting)
        {
            drop(guard);
            self.cancel_allocated_upload_or_detach(vgen, &server, upload)
                .await;
            return Ok(false);
        }
        let pointer = AttachmentPointer {
            id: upload.id().to_vec(),
            key: upload.key().to_vec(),
            size: kept.size,
            name: kept.name.clone(),
            mime: kept.mime.clone(),
            expires: upload.expires().unwrap_or_default(),
        };
        let mut pending = PendingUpload {
            id: upload.id().to_vec(),
            token: upload.token().to_vec(),
            key: upload.key().to_vec(),
            prefix_hash: Sha256::digest([]).to_vec(),
            history_index: kept.history_index,
            expires: upload.expires().unwrap_or_default(),
            name: kept.name.clone(),
            mime: kept.mime.clone(),
            size: kept.size,
            uploaded: kept.uploaded,
            encrypted: kept.encrypted,
            announced: true,
            upload_state: UPLOAD_STATE_ANNOUNCED,
            sealed_chunk_hash: Vec::new(),
        };
        let content = Kind::Attachment(pointer);
        let content_bytes = content.to_bytes();
        let content_digest = crate::vault::content_kind_digest(&content_bytes);
        let record = OutgoingRecord::unsealed(content_bytes);
        let old_entry_digest = entry
            .content
            .as_ref()
            .and_then(|c| c.kind.as_ref())
            .map(crate::vault::content_kind_digest_of);
        entry.content = Some(Content {
            kind: Some(content),
            ..entry.content.unwrap_or_default()
        });
        // R35-P1-1: Claim single-flight `running` ownership of `new_id` BEFORE committing
        // `promote_upload_with` so no concurrent restore or resume can race on the promoted ID.
        let new_id = *upload.id();
        if !self.uploads.start_running(new_id) {
            drop(guard);
            self.cancel_allocated_upload_or_detach(vgen, &server, upload)
                .await;
            return Err("upload already running".into());
        }
        let new_running_guard = scopeguard::guard(new_id, |id| {
            self.uploads.stop_running(&id);
        });
        let vault_history_upper = inner.history_scan_bound(&peer);
        let mut changed = [(kept.history_index, entry)];
        let mut promoted_idx = kept.history_index;
        // Atomically commit the new server-assigned `PendingUpload`, delete the old waiting
        // placeholder record, update the `HistoryEntry` and `OutgoingRecord`, and save `AppState`
        // in ONE single IndexedDB transaction so a crash can never orphan an upload from its chat
        // pointer.
        // R50-P2-9 + R51-P2-8 + R51-P2-9: Require an eligible undispatched matching waiting outbox
        // row BEFORE committing (cancelling the new reservation on absence), and whenever a
        // colliding sibling shares `kept.history_index`, atomically relocate the promoted outbox
        // row, `HistoryEntry`, `OutgoingRecord`, and `PendingUpload` to a fresh index so the
        // sibling's `OutgoingRecord` is never overwritten.
        let promoted = inner
            .with_contact_tx(&peer, async |inner| {
                let contact = inner
                    .contact(&peer)
                    .ok_or_else(|| "no such chat".to_string())?;
                let matched_pos = contact
                    .state
                    .outbox
                    .iter()
                    .position(|o| {
                        o.history_index == kept.history_index
                            && !o.non_attachment
                            && o.awaits_upload
                            && !o.dispatched
                            && o.attachment_id.as_slice() == waiting.as_slice()
                    })
                    .or_else(|| {
                        old_entry_digest.as_ref().and_then(|digest| {
                            contact.state.outbox.iter().position(|o| {
                                o.history_index == kept.history_index
                                    && !o.non_attachment
                                    && o.awaits_upload
                                    && !o.dispatched
                                    && o.attachment_id.is_empty()
                                    && o.content_digest.as_slice() == digest.as_slice()
                            })
                        })
                    })
                    .or_else(|| {
                        contact.state.outbox.iter().position(|o| {
                            o.history_index == kept.history_index
                                && !o.non_attachment
                                && o.awaits_upload
                                && !o.dispatched
                                && o.attachment_id.is_empty()
                                && o.content_digest.len() != 32
                        })
                    });
                let Some(pos) = matched_pos else {
                    return Err("waiting message is no longer pending".to_string());
                };
                let has_sibling_at_idx = contact
                    .state
                    .outbox
                    .iter()
                    .enumerate()
                    .any(|(p, o)| p != pos && o.history_index == kept.history_index);
                let target_idx = if has_sibling_at_idx {
                    let mut next_free = contact.state.history_len.max(vault_history_upper);
                    let mut bump = |idx: u64| -> Result<(), String> {
                        let next = idx
                            .checked_add(1)
                            .ok_or_else(|| "history index overflow".to_string())?;
                        next_free = next_free.max(next);
                        Ok(())
                    };
                    for o in &contact.state.outbox {
                        bump(o.history_index)?;
                    }
                    for a in &contact.state.awaiting {
                        bump(a.history_index)?;
                    }
                    if next_free == u64::MAX {
                        return Err("history index overflow".to_string());
                    }
                    next_free
                } else {
                    kept.history_index
                };
                // R52-P2-9: When relocating a colliding waiting upload away from
                // R52-P2-9 + R53-P2-13 + R53-P3-3: When relocating away from a sibling-occupied
                // `kept.history_index`, rebuild `HistoryEntry(kept.history_index)` from any
                // verified surviving unsealed sibling `OutgoingRecord(kept.history_index)` —
                // including another unsealed `awaits_upload` sibling whose placeholder matches its
                // `content_digest` and waiting `PendingUpload` metadata — while wiping all
                // temporary decrypted `HistoryEntry` copies on drop via `ZeroizingHistoryEntry` /
                // `scopeguard`.
                let mut hist_to_save = scopeguard::guard(
                    vec![(target_idx, changed[0].1.clone())],
                    |mut entries: Vec<(u64, crate::vault::HistoryEntry)>| {
                        for (_, entry) in &mut entries {
                            entry.zeroize_secrets();
                        }
                    },
                );
                let mut rebuilt_old_entry: Option<(u64, crate::vault::ZeroizingHistoryEntry)> =
                    None;
                if has_sibling_at_idx {
                    let sibling_candidates: Vec<_> = contact
                        .state
                        .outbox
                        .iter()
                        .enumerate()
                        .filter(|&(p, o)| {
                            p != pos && o.history_index == kept.history_index && !o.sealed
                        })
                        .map(|(_, o)| {
                            (
                                o.awaits_upload,
                                o.non_attachment,
                                o.attachment_id.clone(),
                                o.content_digest.clone(),
                                o.attachment_expires.is_some(),
                            )
                        })
                        .collect();
                    let explicit_waiting_ids: HashSet<[u8; 16]> = contact
                        .state
                        .outbox
                        .iter()
                        .filter(|o| {
                            o.history_index == kept.history_index
                                && o.awaits_upload
                                && !o.non_attachment
                        })
                        .filter_map(|o| <[u8; 16]>::try_from(o.attachment_id.as_slice()).ok())
                        .chain(std::iter::once(waiting))
                        .collect();
                    if !sibling_candidates.is_empty() {
                        match inner.vault.outgoing(&peer, kept.history_index).await {
                            Ok(sibling_rec) => {
                                let rec_digest =
                                    crate::vault::content_kind_digest(&sibling_rec.content);
                                let mut kind_guard =
                                    crate::vault::ZeroizingKind::from_bytes(&sibling_rec.content);
                                let mut kind_matches_sibling = false;
                                if let Some(kind) = kind_guard.as_ref().and_then(|k| k.as_ref()) {
                                    for (awaits_upload, non_att, att_id, dig, has_att_expires) in
                                        &sibling_candidates
                                    {
                                        let dig_ok = dig.len() != 32
                                            || dig.as_slice() == rec_digest.as_slice();
                                        if !dig_ok {
                                            continue;
                                        }
                                        if *awaits_upload {
                                            if let Kind::Attachment(ptr) = kind
                                                && !*non_att
                                                && ptr.id.is_empty()
                                            {
                                                if let Ok(sib_id) =
                                                    <[u8; 16]>::try_from(att_id.as_slice())
                                                {
                                                    match inner.vault.upload(&peer, &sib_id).await {
                                                        Ok(Some(sib_pending))
                                                            if !sib_pending.has_started_state()
                                                                && ptr.size == sib_pending.size
                                                                && ptr.name == sib_pending.name
                                                                && ptr.mime == sib_pending.mime =>
                                                        {
                                                            kind_matches_sibling = true;
                                                            break;
                                                        }
                                                        Ok(_)
                                                        | Err(crate::vault::Error::Corrupt(_)) => {}
                                                        Err(e) => return Err(describe(&e)),
                                                    }
                                                } else if dig.len() == 32
                                                    && (ptr.size != kept.size
                                                        || ptr.name != kept.name
                                                        || ptr.mime != kept.mime)
                                                {
                                                    kind_matches_sibling = true;
                                                    break;
                                                } else {
                                                    // R54-P2-3: For a digestless empty-ID waiting
                                                    // sibling (or one with identical metadata to
                                                    // `kept`), verify `OutgoingRecord`'s
                                                    // placeholder against remaining non-excluded
                                                    // `UPLOAD_STATE_WAITING` checkpoints at
                                                    // `kept.history_index`.
                                                    let remaining_cps: Vec<[u8; 16]> = inner
                                                        .vault
                                                        .tracked_upload_checkpoints(Some(&peer))
                                                        .into_iter()
                                                        .filter_map(|cp| {
                                                            let cid = <[u8; 16]>::try_from(
                                                                cp.id.as_slice(),
                                                            )
                                                            .ok()?;
                                                            (cp.upload_state
                                                                == crate::vault::UPLOAD_STATE_WAITING
                                                                && cp.history_index
                                                                    == kept.history_index
                                                                && !explicit_waiting_ids
                                                                    .contains(&cid))
                                                            .then_some(cid)
                                                        })
                                                        .collect();
                                                    for cid in remaining_cps {
                                                        match inner.vault.upload(&peer, &cid).await
                                                        {
                                                            Ok(Some(sib_pending))
                                                                if !sib_pending
                                                                    .has_started_state()
                                                                    && ptr.size
                                                                        == sib_pending.size
                                                                    && ptr.name
                                                                        == sib_pending.name
                                                                    && ptr.mime
                                                                        == sib_pending.mime =>
                                                            {
                                                                kind_matches_sibling = true;
                                                                break;
                                                            }
                                                            Ok(_)
                                                            | Err(
                                                                crate::vault::Error::Corrupt(_),
                                                            ) => {}
                                                            Err(e) => return Err(describe(&e)),
                                                        }
                                                    }
                                                    if kind_matches_sibling {
                                                        break;
                                                    }
                                                }
                                            }
                                            continue;
                                        }
                                        let matched = match kind {
                                            Kind::Attachment(ptr) => {
                                                !*non_att
                                                    && !ptr.id.is_empty()
                                                    && (att_id.len() != 16
                                                        || ptr.id.as_slice() == att_id.as_slice())
                                            }
                                            // R65-P2-5: Never let a non-waiting sibling with a
                                            // truncated/non-empty `attachment_id` or authenticated
                                            // `attachment_expires` adopt stale `Kind::Text`.
                                            _ => *non_att || (att_id.is_empty() && !*has_att_expires),
                                        };
                                        if matched {
                                            kind_matches_sibling = true;
                                            break;
                                        }
                                    }
                                }
                                if kind_matches_sibling
                                    && let Some(sibling_kind) =
                                        kind_guard.as_mut().and_then(|k| k.take())
                                {
                                    let mut rebuilt = crate::vault::HistoryEntry {
                                        outgoing: true,
                                        at: changed[0].1.at,
                                        content: Some(Content {
                                            clock: 0,
                                            kind: Some(sibling_kind),
                                            events: None,
                                        }),
                                        ..crate::vault::HistoryEntry::default()
                                    };
                                    rebuilt.set_delivery(Delivery::Pending);
                                    hist_to_save.push((kept.history_index, rebuilt.clone()));
                                    rebuilt_old_entry = Some((
                                        kept.history_index,
                                        crate::vault::ZeroizingHistoryEntry::new(rebuilt),
                                    ));
                                }
                            }
                            Err(crate::vault::Error::Corrupt(_)) => {}
                            Err(e) => return Err(describe(&e)),
                        }
                    }
                }
                let contact = inner
                    .contact(&peer)
                    .ok_or_else(|| "no such chat".to_string())?;
                promoted_idx = target_idx;
                pending.history_index = target_idx;
                changed[0].0 = target_idx;
                let outgoing = &mut contact.state.outbox[pos];
                outgoing.history_index = target_idx;
                outgoing.awaits_upload = false;
                outgoing.content_digest = content_digest.clone();
                outgoing.attachment_id = pending.id.clone();
                outgoing.attachment_expires = Some(pending.expires);
                contact.state.history_len =
                    contact.state.history_len.max(target_idx.saturating_add(1));
                let save_records = scopeguard::guard(
                    records(&peer, &hist_to_save),
                    |mut recs: Vec<(PublicKey, u64, crate::vault::HistoryEntry)>| {
                        for (_, _, entry) in &mut recs {
                            entry.zeroize_secrets();
                        }
                    },
                );
                inner
                    .promote_upload_with(
                        &peer,
                        &waiting,
                        Some(&pending),
                        &save_records,
                        &[(peer, target_idx, Some(record))],
                    )
                    .await
                    .map_err(|e| describe(&e))?;
                drop(save_records);
                drop(hist_to_save);
                Ok::<_, String>(rebuilt_old_entry)
            })
            .await;
        let rebuilt_old_entry = match promoted {
            Ok(rebuilt) => rebuilt,
            Err(e) => {
                drop(guard);
                // R9-P1-1: If vault teardown / `pagehide` fired while the atomic promotion transaction
                // was committing, `promote_upload_with` may have already committed before
                // `ensure_lock_owned()` returned `Err`; preserve the server allocation across teardown.
                if self.is_live(vgen) {
                    self.cancel_allocated_upload_or_detach(vgen, &server, upload)
                        .await;
                    // R34-P3-3: Re-check `self.is_live(vgen)` after the compensating `upload.cancel`
                    // network RPC so `pagehide` / lock teardown firing mid-RPC never reinserts a
                    // plaintext `File` handle or re-arms `start_waiting_needed` on a revoked engine.
                    if self.is_live(vgen)
                        && !self.is_cancelled_for_peer(&peer, &waiting)
                        && !self.uploads.is_waiting_slot_cancelled(
                            &peer,
                            kept.history_index,
                            &waiting,
                        )
                    {
                        self.uploads
                            .insert_file((peer, waiting, attachment_key_hash(&kept.key)), file);
                        self.show_upload(&peer, &kept, UploadState::Paused(e.clone()));
                        self.uploads.mark_start_waiting_needed();
                    }
                }
                return Err(e);
            }
        };
        if !self.is_live(vgen) {
            return Ok(false);
        }
        // Cancelled while it started, which found nothing left to cancel: it goes no further,
        // and its message reverts to an un-uploaded failed attachment without publishing the
        // cancelled pointer ID to the UI.
        if self.is_cancelled_for_peer(&peer, &waiting)
            || self
                .uploads
                .is_waiting_slot_cancelled(&peer, kept.history_index, &waiting)
        {
            if let Some(Kind::Attachment(pointer)) = changed[0]
                .1
                .content
                .as_mut()
                .and_then(|content| content.kind.as_mut())
            {
                pointer.id.clear();
                pointer.key.clear();
                pointer.expires = 0;
            }
            changed[0].1.set_delivery(Delivery::Failed);
            // R10-P2-6 + R39-P2-8: Atomically delete the newly promoted `PendingUpload`, remove
            // the outbox item, delete the `OutgoingRecord`, stage durable `pending_attachment_deletes`,
            // and mark the `HistoryEntry` `Failed` in ONE IndexedDB transaction BEFORE cancelling
            // the server upload allocation so a 503 + reload never leaks the server allocation.
            let upload_id = *upload.id();
            let upload_key = Zeroizing::new(*upload.key());
            let upload_token = Zeroizing::new(*upload.token());
            let reverted = inner
                .with_contact_tx(&peer, async |inner| {
                    let contact = inner
                        .contact(&peer)
                        .ok_or_else(|| "no such chat".to_string())?;
                    // R50-P2-9: Remove ONLY the single promoted outbox row (preferring
                    // `pending.id`, then `waiting`, then digest-matched empty-ID) and omit
                    // `(peer, kept.history_index, None)` when a colliding sibling remains at
                    // `kept.history_index`.
                    let remove_pos = contact
                        .state
                        .outbox
                        .iter()
                        .position(|o| {
                            o.history_index == promoted_idx
                                && !o.non_attachment
                                && !o.dispatched
                                && o.attachment_id.as_slice() == pending.id.as_slice()
                        })
                        .or_else(|| {
                            contact.state.outbox.iter().position(|o| {
                                o.history_index == promoted_idx
                                    && !o.non_attachment
                                    && !o.dispatched
                                    && o.attachment_id.as_slice() == waiting.as_slice()
                            })
                        })
                        .or_else(|| {
                            contact.state.outbox.iter().position(|o| {
                                o.history_index == promoted_idx
                                    && !o.non_attachment
                                    && !o.dispatched
                                    && o.attachment_id.is_empty()
                                    && (o.content_digest.as_slice() == content_digest.as_slice()
                                        || old_entry_digest.as_deref()
                                            == Some(o.content_digest.as_slice()))
                            })
                        });
                    if let Some(pos) = remove_pos {
                        contact.state.outbox.remove(pos);
                    }
                    let has_remaining_at_idx = contact
                        .state
                        .outbox
                        .iter()
                        .any(|o| o.history_index == promoted_idx);
                    let outbox_deletes: Vec<(PublicKey, u64, Option<OutgoingRecord>)> =
                        if has_remaining_at_idx {
                            Vec::new()
                        } else {
                            vec![(peer, promoted_idx, None)]
                        };
                    let saved_pending_deletes = inner.state.pending_attachment_deletes.clone();
                    let credentials_retained = inner.stage_pending_attachment_delete_with_token(
                        &peer,
                        upload_id,
                        upload_key.to_vec(),
                        Some(upload_token.to_vec()),
                        None,
                    );
                    let save_res = if credentials_retained {
                        inner
                            .promote_upload_with(
                                &peer,
                                &upload_id,
                                None,
                                &records(&peer, &changed),
                                &outbox_deletes,
                            )
                            .await
                    } else {
                        inner
                            .save_with(&records(&peer, &changed), &outbox_deletes)
                            .await
                    };
                    if let Err(e) = save_res {
                        inner.state.pending_attachment_deletes = saved_pending_deletes;
                        return Err(describe(&e));
                    }
                    Ok(credentials_retained)
                })
                .await;
            if self.is_live(vgen) {
                self.uploads.mark_cancelled(upload_id);
                // R64-P1-5: Preserve decrypted media caches and live upload cards for a surviving
                // same-peer sibling sharing `waiting`, and clear `pending_cancellations(&peer,
                // &waiting)` so a racing `cancel_upload` does not subsequently settle the sibling.
                let has_same_peer_live_waiting = Box::pin(
                    inner.has_same_peer_live_outgoing_attachment_ref(&peer, &[], &waiting),
                )
                .await
                .unwrap_or(true);
                if !self.is_live(vgen) {
                    return Ok(false);
                }
                if has_same_peer_live_waiting {
                    self.uploads
                        .remove_file(&(peer, waiting, attachment_key_hash(&kept.key)));
                    self.ui.uploads.update(|uploads| {
                        uploads.retain(|u| {
                            !(u.peer == peer
                                && u.id == waiting
                                && u.waiting_history_index == Some(kept.history_index))
                        });
                    });
                } else {
                    self.remove_attachment_caches(&peer, &waiting);
                }
                self.uploads.remove_pending_cancel(&peer, &waiting);
                self.remove_attachment_caches(&peer, &upload_id);
                if promoted_idx != kept.history_index
                    && let Some((old_idx, mut rebuilt_guard)) = rebuilt_old_entry
                    && self.ui.open.get_untracked() == Some(peer)
                    && let Some(rebuilt_entry) = rebuilt_guard.take()
                {
                    let single = scopeguard::guard(
                        vec![(old_idx, rebuilt_entry)],
                        |mut v: Vec<(u64, crate::vault::HistoryEntry)>| {
                            for (_, e) in &mut v {
                                e.zeroize_secrets();
                            }
                        },
                    );
                    self.show_changes(inner, &peer, &single);
                }
                if reverted.is_ok() {
                    self.release_if_unheld(inner, &peer, kept.history_index);
                    if promoted_idx != kept.history_index {
                        self.release_if_unheld(inner, &peer, promoted_idx);
                    }
                    self.reconcile_waiting_upload_flags(inner);
                    if promoted_idx != kept.history_index {
                        let server_now = inner.client.clock().now();
                        if let Some(contact) = inner.contacts.iter().find(|c| c.peer == peer) {
                            let view =
                                contact.message_at(promoted_idx, changed[0].1.clone(), server_now);
                            self.show_new(inner, &peer, vec![view]);
                        }
                    } else {
                        self.show_changes(inner, &peer, &changed);
                    }
                } else {
                    // R11-P2-1 + R40-P2-8: Atomic rollback failed transiently. Block
                    // `Engine::flush` from announcing the cancelled pointer, bind `waiting_id` so
                    // `cancel_upload(peer, waiting_id)` executes the rollback instead of reporting
                    // a false `Ok(())`, and enqueue `pending_cancellations` on `upload_id` so
                    // `sync()` completes the atomic rollback + server `DeleteAttachment` once
                    // storage recovers.
                    self.uploads.insert_pending_cancel_rollback(
                        (peer, promoted_idx),
                        super::runtime::PendingCancelRollback {
                            conversation_gen: conv_gen,
                            waiting_id: Some(waiting),
                            pending: pending.clone(),
                            failed_entry: changed[0].1.clone(),
                        },
                    );
                    self.uploads.insert_pending_cancel(peer, upload_id);
                }
            }
            // R46-P2-2: Build ONE single cancel job reflecting `forget_after_delete:
            // !credentials_retained` (preserving `PendingUpload` until confirmed on tag-25 cap
            // overflow without duplicating a second job into `pending_server_deletes`).
            let cancel_job = reverted
                .as_ref()
                .ok()
                .map(|&credentials_retained| ServerDeleteJob {
                    server: server.clone(),
                    id: upload_id,
                    history_index: None,
                    target: DeleteJobTarget::LiveContact(conv_gen),
                    name: pending.name.clone(),
                    kind: ServerDeleteKind::CancelUpload(upload),
                    fallback_delete_keys: vec![upload_key],
                    fallback_upload_tokens: Vec::new(),
                    pre_rejected_keys: Vec::new(),
                    pre_rejected_upload_tokens: Vec::new(),
                    forget_after_delete: !credentials_retained,
                    preserve_waiting_id: false,
                });
            drop(guard);
            if let Some(job) = cancel_job
                && self.is_live(vgen)
            {
                self.finish_server_deletes(&peer, vec![job]).await;
            }
            reverted?;
            if self.is_live(vgen)
                && let Err(e) = self.flush_with_mode(&peer, background).await
                && self.is_live(vgen)
            {
                self.ui.link.set(Link::Offline(e));
            }
            return Ok(false);
        }
        if !self.is_live(vgen) {
            return Ok(false);
        }
        self.reconcile_waiting_upload_flags(inner);
        let still_held = self.slot_still_held(inner, &peer, kept.history_index);
        // R52-P2-9 + R52-P3-4 + R53-P3-3: When promotion relocated the message to a fresh
        // `promoted_idx`, refresh the rebuilt sibling entry at `kept.history_index` via
        // `show_changes` (only cloning when the chat is open, zeroizing temporary buffers) AND
        // append the newly allocated `promoted_idx` row via `show_new` so it appears immediately.
        if promoted_idx != kept.history_index {
            if let Some((old_idx, mut rebuilt_guard)) = rebuilt_old_entry
                && self.ui.open.get_untracked() == Some(peer)
                && let Some(rebuilt_entry) = rebuilt_guard.take()
            {
                let single = scopeguard::guard(
                    vec![(old_idx, rebuilt_entry)],
                    |mut v: Vec<(u64, crate::vault::HistoryEntry)>| {
                        for (_, e) in &mut v {
                            e.zeroize_secrets();
                        }
                    },
                );
                self.show_changes(inner, &peer, &single);
            }
            let server_now = inner.client.clock().now();
            if let Some(contact) = inner.contacts.iter().find(|c| c.peer == peer) {
                let view = contact.message_at(promoted_idx, changed[0].1.clone(), server_now);
                self.show_new(inner, &peer, vec![view]);
            }
        } else {
            self.show_changes(inner, &peer, &changed);
        }
        // R65-P2-3: Check for any surviving same-peer live outgoing sibling sharing `waiting`
        // BEFORE dropping `Engine::inner` so happy-path promotion preserves the sibling's keyed
        // file handle, decrypted media chunks, and non-waiting UI card.
        let has_same_peer_live_waiting =
            Box::pin(inner.has_same_peer_live_outgoing_attachment_ref(&peer, &[], &waiting))
                .await
                .unwrap_or(true);
        if !self.is_live(vgen) {
            drop(guard);
            return Ok(false);
        }
        drop(guard);
        // Under the server's ID and key hash from now on.
        // R65-P2-1: Leave `running` ownership of `waiting` strictly to the caller's `running_guard`
        // so `stop_running(&waiting)` is NEVER called twice (which could drop a concurrent
        // starter's running flag and reap its zero-count cancel marker).
        if has_same_peer_live_waiting {
            self.uploads
                .remove_file(&(peer, waiting, attachment_key_hash(&kept.key)));
            self.ui.uploads.update(|uploads| {
                uploads.retain(|upload| {
                    !(upload.peer == peer
                        && upload.id == waiting
                        && upload.waiting_history_index == Some(kept.history_index))
                });
            });
        } else {
            self.remove_attachment_caches(&peer, &waiting);
            self.ui.uploads.update(|uploads| {
                uploads.retain(|upload| !(upload.peer == peer && upload.id == waiting))
            });
        }
        self.uploads.insert_file(
            (peer, *upload.id(), attachment_key_hash(upload.key())),
            file.clone(),
        );
        self.show_upload(&peer, &pending, UploadState::Running);
        if !still_held {
            self.release(&peer, kept.history_index);
        }
        if let Err(e) = self.flush_with_mode(&peer, background).await
            && self.is_live(vgen)
        {
            self.ui.link.set(Link::Offline(e));
        }
        // If `flush` permanently failed or `cancel_held`/`cancel_upload` cancelled the upload
        // while announcing, stop without uploading chunks to R2.
        let cancelled = !self.is_live(vgen) || self.is_cancelled_for_peer(&peer, &new_id);
        let failed_or_cancelled = if cancelled {
            true
        } else {
            let guard = self.lock_inner().await;
            if let Some(inner) = guard.as_ref() {
                inner
                    .vault
                    .entry(&peer, promoted_idx)
                    .await
                    .ok()
                    .flatten()
                    .map(crate::vault::ZeroizingHistoryEntry::new)
                    .is_some_and(|e| e.as_ref().is_some_and(|e| e.delivery() == Delivery::Failed))
            } else {
                true
            }
        };
        if failed_or_cancelled {
            drop(new_running_guard);
            if self.is_live(vgen) {
                self.wake();
            }
            return Ok(false);
        }
        // Transfer running ownership to the spawned `run_upload` task (which installs its own
        // `scopeguard` immediately).
        let _ = scopeguard::ScopeGuard::into_inner(new_running_guard);
        self.wake();
        let engine = self.clone();
        #[cfg(target_arch = "wasm32")]
        spawn_local(async move {
            if let Err(e) = engine
                .run_upload(peer, pending, file, VerifiedResume::fresh(), true)
                .await
                && engine.is_live(vgen)
            {
                engine.ui.notify(e);
            }
        });
        #[cfg(not(target_arch = "wasm32"))]
        if let Err(e) = engine
            .run_upload(peer, pending, file, VerifiedResume::fresh(), true)
            .await
            && engine.is_live(vgen)
        {
            engine.ui.notify(e);
        }
        Ok(true)
    }

    /// Send the attachment of `pending` to `peer`, unless sent already, and keep that it was.
    /// Returns `Ok(Some(pending))` when kept, or `Ok(None)` if the announcement permanently failed
    /// or was cancelled during `flush`.
    #[cfg(test)]
    pub(super) async fn announce_for_gen(
        &self,
        peer: &PublicKey,
        pending: PendingUpload,
        expected_gen: Option<u64>,
    ) -> Result<Option<PendingUpload>, AnnounceError> {
        self.announce_for_gen_with_flushed(peer, pending, expected_gen)
            .await
            .map(|outcome| match outcome {
                AnnounceOutcome::Announced(p, _) => Some(*p),
                AnnounceOutcome::AlreadySettled | AnnounceOutcome::NeedsCancelAllocation => None,
            })
    }

    async fn announce_for_gen_with_flushed(
        &self,
        peer: &PublicKey,
        mut pending: PendingUpload,
        expected_gen: Option<u64>,
    ) -> Result<AnnounceOutcome, AnnounceError> {
        let vgen = self.vault_gen();
        if !self.is_live(vgen) {
            return Err(AnnounceError::NotSent("locked".into()));
        }
        if pending.has_announced_state() {
            return Ok(AnnounceOutcome::Announced(Box::new(pending), false));
        }
        let id_arr = <[u8; 16]>::try_from(pending.id.as_slice()).ok();
        // Hold one lock across scanning history for an already-persisted announcement, checking
        // cancellation/chat deletion, and adding a new outgoing message so a queued `cancel_upload`
        // or `delete(peer)` cannot slip in before `inner.add` and send a deleted attachment.
        let (index, added_new) = {
            let mut guard = self.lock_inner().await;
            if !self.is_live(vgen) {
                return Err(AnnounceError::NotSent("locked".into()));
            }
            let Some(inner) = guard.as_mut() else {
                return Err(AnnounceError::NotSent("locked".into()));
            };
            let found = inner
                .find_attachment_entry(peer, None, &pending.id, Some(true))
                .await
                .map_err(|e| AnnounceError::NotSent(describe(&e)))?
                .map(|(idx, _)| idx);
            if !self.is_live(vgen) {
                return Err(AnnounceError::NotSent("locked".into()));
            }
            if !self.may_keep_for_gen(inner, peer, &pending.id, expected_gen) {
                if let Some(id) = id_arr {
                    self.remove_attachment_caches(peer, &id);
                    let global_cancelled = self.is_cancelled(&id);
                    self.ui.uploads.update(|uploads| {
                        if global_cancelled {
                            uploads.retain(|item| item.id != id);
                        } else {
                            uploads.retain(|item| !(item.peer == *peer && item.id == id));
                        }
                    });
                }
                // R60-P1-8: `may_keep_for_gen` returned false because `cancel_upload` or
                // `delete_inner` already owns cleanup; report `AlreadySettled` so `send_attachment`
                // does not repeat unconditional cancellation.
                return Ok(AnnounceOutcome::AlreadySettled);
            }
            // R61-P2-8 + R62-P2-8 + R62-P2-11: Independently check persisted `deleted_attachments`
            // / unconditional tag-25 delete intent BEFORE enqueueing so a fresh server allocation
            // colliding with a durable tombstone is immediately retired (`NeedsCancelAllocation`
            // when unconfirmed and no cross-peer live sibling exists, or `AlreadySettled`
            // otherwise) instead of being enqueued and leaked until expiry. On a transient sibling
            // lookup error, return `SaveAfterSend` + `set_restore_needed(true)` instead of
            // `NotSent` so `send_attachment` NEVER issues an unauthorized unconditional cancel.
            if let Some(id) = id_arr
                && inner.has_durable_delete_intent(peer, &id)
            {
                if self.uploads.is_confirmed_deleted(&id) {
                    self.remove_attachment_caches(peer, &id);
                    self.ui.uploads.update(|uploads| {
                        uploads.retain(|item| !(item.peer == *peer && item.id == id))
                    });
                    if inner.vault.forget_upload(peer, &id).await.is_err() && self.is_live(vgen) {
                        self.uploads.insert_pending_server_delete(
                            *peer,
                            ServerDeleteJob::for_forget_only(
                                inner.server.clone(),
                                id,
                                inner.delete_job_target(peer),
                            ),
                        );
                        self.wake();
                    }
                    return Ok(AnnounceOutcome::AlreadySettled);
                }
                let cross_peer_live = match Box::pin(
                    inner.has_cross_peer_live_outgoing_attachment(peer, &pending.id),
                )
                .await
                {
                    _ if !self.is_live(vgen) => {
                        return Err(AnnounceError::SaveAfterSend {
                            error: "locked".into(),
                            pending: Box::new(pending),
                        });
                    }
                    Ok(has) => has,
                    Err(e) => {
                        self.uploads.set_restore_needed(true);
                        return Err(AnnounceError::SaveAfterSend {
                            error: describe(&e),
                            pending: Box::new(pending),
                        });
                    }
                };
                self.remove_attachment_caches(peer, &id);
                self.ui.uploads.update(|uploads| {
                    uploads.retain(|item| !(item.peer == *peer && item.id == id))
                });
                let keep_for_durable = inner.has_any_durable_pending_attachment_delete(peer, &id);
                if cross_peer_live {
                    if !keep_for_durable
                        && inner.vault.forget_upload(peer, &pending.id).await.is_err()
                        && self.is_live(vgen)
                    {
                        self.uploads.insert_pending_server_delete(
                            *peer,
                            ServerDeleteJob::for_forget_only(
                                inner.server.clone(),
                                id,
                                inner.delete_job_target(peer),
                            ),
                        );
                        self.wake();
                    }
                    return Ok(AnnounceOutcome::AlreadySettled);
                }
                return Ok(AnnounceOutcome::NeedsCancelAllocation);
            }
            // R8-P2-1: If the conversation still exists at the same `conversation_gen` and the
            // upload was NOT cancelled, but the contact became a request or quarantined before
            // announcement, return `Err(AnnounceError::NotSent)` instead of `Ok(None)` so
            // `send_attachment` forgets the vault record + cancels server allocation + reports the
            // error, while `resume_upload_source` keeps the upload visibly paused with the reason.
            if found.is_none()
                && let Some(c) = inner.contacts.iter().find(|c| c.peer == *peer)
                && (c.state.request || c.state.quarantined)
            {
                let reason = if c.state.request {
                    "accept the request first"
                } else {
                    "approve classical encryption or upgrade to post-quantum first"
                };
                return Err(AnnounceError::NotSent(reason.into()));
            }
            match found {
                Some(index) => (index, false),
                None => {
                    let pointer = AttachmentPointer {
                        id: pending.id.clone(),
                        key: pending.key.clone(),
                        size: pending.size,
                        name: pending.name.clone(),
                        mime: pending.mime.clone(),
                        expires: pending.expires,
                    };
                    let view = inner
                        .add(peer, Kind::Attachment(pointer), false)
                        .await
                        .map_err(|e| {
                            if !self.is_live(vgen) {
                                AnnounceError::SaveAfterSend {
                                    error: e,
                                    pending: Box::new(pending.clone()),
                                }
                            } else {
                                AnnounceError::NotSent(e)
                            }
                        })?;
                    if !self.is_live(vgen) {
                        // R9-P1-1: `inner.add` already persisted the `HistoryEntry` and `Outbox`
                        // item durably; classify as `SaveAfterSend` so callers never delete the
                        // server upload allocation on teardown.
                        pending.history_index = view.index;
                        return Err(AnnounceError::SaveAfterSend {
                            error: "locked".into(),
                            pending: Box::new(pending),
                        });
                    }
                    let index = view.index;
                    // R13-P2-1: Mark `PendingUpload` announced with its exact `history_index`
                    // BEFORE releasing `self.inner` to invoke `self.flush(peer)` so a reload or
                    // `pagehide` during flush never strands it in `UPLOAD_STATE_STARTED` (`history_index == 0`).
                    pending.announced = true;
                    pending.upload_state = UPLOAD_STATE_ANNOUNCED;
                    pending.history_index = index;
                    if let Err(e) = inner.vault.save_upload(peer, &pending).await {
                        if self.is_live(vgen) {
                            self.show_new(inner, peer, vec![view]);
                            self.refresh_contacts(inner);
                        }
                        return Err(AnnounceError::SaveAfterSend {
                            error: describe(&e),
                            pending: Box::new(pending),
                        });
                    }
                    if !self.is_live(vgen) {
                        return Err(AnnounceError::SaveAfterSend {
                            error: "locked".into(),
                            pending: Box::new(pending),
                        });
                    }
                    self.show_new(inner, peer, vec![view]);
                    self.refresh_contacts(inner);
                    (index, true)
                }
            }
        };
        if added_new {
            // Saved, so it goes in a later sync if not now.
            if let Err(e) = self.flush(peer).await
                && self.is_live(vgen)
            {
                self.ui.link.set(Link::Offline(e));
            }
            self.wake();
        }
        // Hold one lock across checking delivery failure, concurrent cancellation/chat deletion,
        // and persisting `announced = true` so a concurrent cancel cannot race into a spurious
        // `"the upload of ... was cancelled"` error toast or mark an offline cancel gone early.
        let needs_announce_save = !added_new;
        pending.announced = true;
        pending.upload_state = UPLOAD_STATE_ANNOUNCED;
        pending.history_index = index;
        let mut guard = self.lock_inner().await;
        if !self.is_live(vgen) {
            return Err(AnnounceError::SaveAfterSend {
                error: "locked".into(),
                pending: Box::new(pending),
            });
        }
        let Some(inner) = guard.as_mut() else {
            return Err(AnnounceError::SaveAfterSend {
                error: "locked".into(),
                pending: Box::new(pending),
            });
        };
        // R40-P1-1: Verify `may_keep_for_gen` BEFORE reading `vault.entry(peer, index)` so a
        // deleted/recreated chat's failed entry at a reused `history_index` cannot trigger cleanup
        // of an unrelated attachment or race with an already-running `cancel_upload`.
        if !self.may_keep_for_gen(inner, peer, &pending.id, expected_gen) {
            if let Some(id) = id_arr {
                self.remove_attachment_caches(peer, &id);
                let global_cancelled = self.is_cancelled(&id);
                self.ui.uploads.update(|uploads| {
                    if global_cancelled {
                        uploads.retain(|item| item.id != id);
                    } else {
                        uploads.retain(|item| !(item.peer == *peer && item.id == id));
                    }
                });
            }
            return Ok(AnnounceOutcome::AlreadySettled);
        }
        // R47-P2-8: Reuse `started_upload_is_failed_or_gone` instead of inspecting `vault.entry`
        // Delivery::Failed in isolation so an upload actively owned by `contact.state.outbox` (or
        // facing an unrelated failed row at `index`) is never cancelled right after `resume`
        // classified it `Active`.
        let failed_check = match self
            .started_upload_is_failed_or_gone(inner, peer, &pending)
            .await
        {
            Ok(check) => check,
            Err(e) => {
                return Err(AnnounceError::SaveAfterSend {
                    error: describe(&e),
                    pending: Box::new(pending),
                });
            }
        };
        if !self.is_live(vgen) {
            return Err(AnnounceError::SaveAfterSend {
                error: "locked".into(),
                pending: Box::new(pending),
            });
        }
        // R41-P3-1: Re-check `may_keep_for_gen` after awaiting `started_upload_is_failed_or_gone`
        // so a concurrent `cancel_upload` / chat deletion during IDB I/O never persists
        // `save_upload` or starts duplicate cleanup.
        if !self.may_keep_for_gen(inner, peer, &pending.id, expected_gen) {
            if let Some(id) = id_arr {
                self.remove_attachment_caches(peer, &id);
                let global_cancelled = self.is_cancelled(&id);
                self.ui.uploads.update(|uploads| {
                    if global_cancelled {
                        uploads.retain(|item| item.id != id);
                    } else {
                        uploads.retain(|item| !(item.peer == *peer && item.id == id));
                    }
                });
            }
            return Ok(AnnounceOutcome::AlreadySettled);
        }
        match failed_check {
            FailedUploadCheck::FailedOrGone(matched_entry) => {
                let extra_att_ids: Vec<[u8; 16]> = id_arr.into_iter().collect();
                let (failed_indices_vec, matching_known): (
                    Vec<u64>,
                    Vec<(u64, crate::vault::HistoryEntry)>,
                ) = match matched_entry {
                    Some((found_idx, mut entry_guard)) => {
                        if let Some(entry) = entry_guard.take() {
                            (vec![found_idx], vec![(found_idx, entry)])
                        } else {
                            (Vec::new(), Vec::new())
                        }
                    }
                    None => (Vec::new(), Vec::new()),
                };
                let jobs = self
                    .prepare_cancel_uploads_for_failed_with_entries(
                        inner,
                        peer,
                        &failed_indices_vec,
                        &matching_known,
                        &extra_att_ids,
                    )
                    .await;
                drop(guard);
                if self.is_live(vgen) {
                    self.finish_server_deletes(peer, jobs).await;
                }
                return Ok(AnnounceOutcome::AlreadySettled);
            }
            FailedUploadCheck::FailedWithCrossPeerLiveSibling(matched_entry) => {
                // R58-P2-1: Never promote a permanently failed upload to `UPLOAD_STATE_ANNOUNCED`
                // just because another peer holds a live sibling reference to the same relay
                // object. Clean up `peer`'s dead upload peer-locally if already complete on the
                // relay, or schedule a conditional (`only_if_incomplete = true`) delete job with
                // peer-scoped cancellation/UI cleanup if incomplete.
                let total_chunks = attachment::chunk_count(pending.size);
                let is_complete = if id_arr.is_some_and(|id| self.uploads.is_server_completed(&id))
                    || u64::from(pending.uploaded) >= total_chunks
                {
                    true
                } else {
                    match inner.vault.chunks_kept(peer, &pending.id).await {
                        _ if !self.is_live(vgen) => {
                            return Err(AnnounceError::SaveAfterSend {
                                error: "locked".into(),
                                pending: Box::new(pending),
                            });
                        }
                        Ok(kept) => u64::from(kept) >= total_chunks,
                        Err(e) => {
                            return Err(AnnounceError::SaveAfterSend {
                                error: describe(&e),
                                pending: Box::new(pending),
                            });
                        }
                    }
                };
                if let Some(id) = id_arr {
                    self.uploads.mark_peer_cancelled(*peer, id);
                    self.uploads.clear_server_completed_for_peer(peer, &id);
                    self.uploads.clear_paused_for_sign_in(peer, &id);
                    self.remove_attachment_caches(peer, &id);
                    self.ui.uploads.update(|uploads| {
                        uploads.retain(|item| !(item.peer == *peer && item.id == id))
                    });
                }
                let target = inner.delete_job_target(peer);
                let keep_for_durable = id_arr.is_some_and(|id| {
                    !self.uploads.is_confirmed_deleted(&id)
                        && inner.has_any_durable_pending_attachment_delete(peer, &id)
                });
                let jobs = if is_complete {
                    if !keep_for_durable
                        && let Some(id) = id_arr
                        && inner.vault.forget_upload(peer, &id).await.is_err()
                    {
                        // R59-P2-2 + R60-P1-5: Enqueue a peer-scoped `DropLocalOnly` job with
                        // `relay_deleted: false` (relay blob was preserved) so Sync Loop 1 replays
                        // `forget_upload_if_target_matches` without marking surviving rows gone.
                        vec![ServerDeleteJob::for_drop_local_only(
                            inner.server.clone(),
                            id,
                            Some(pending.history_index),
                            target,
                            DurableClearScope::None,
                            false,
                            false,
                            true,
                        )]
                    } else {
                        Vec::new()
                    }
                } else {
                    let fallback_ref = matched_entry
                        .as_ref()
                        .and_then(|(idx, eg)| eg.as_ref().as_ref().map(|e| (*idx, e)));
                    if let Some(job) = delete_job_for_failed_pending_with_mode(
                        &inner.server,
                        &pending,
                        target,
                        fallback_ref,
                        true,
                    ) {
                        vec![job]
                    } else if !keep_for_durable
                        && let Some(id) = id_arr
                        && inner.vault.forget_upload(peer, &id).await.is_err()
                    {
                        vec![ServerDeleteJob::for_drop_local_only(
                            inner.server.clone(),
                            id,
                            Some(pending.history_index),
                            target,
                            DurableClearScope::None,
                            false,
                            false,
                            true,
                        )]
                    } else {
                        Vec::new()
                    }
                };
                self.reconcile_waiting_upload_flags(inner);
                drop(guard);
                if self.is_live(vgen) && !jobs.is_empty() {
                    self.finish_server_deletes(peer, jobs).await;
                }
                return Ok(AnnounceOutcome::AlreadySettled);
            }
            FailedUploadCheck::Active => {}
        }
        if needs_announce_save && let Err(e) = inner.vault.save_upload(peer, &pending).await {
            return Err(AnnounceError::SaveAfterSend {
                error: describe(&e),
                pending: Box::new(pending),
            });
        }
        Ok(AnnounceOutcome::Announced(Box::new(pending), added_new))
    }

    /// The bytes of the file of the history entry `index` of the chat with `peer`, which are
    /// kept apart from it.
    pub async fn file(&self, peer: PublicKey, index: u64) -> Result<Arc<Vec<u8>>, String> {
        let guard = self.lock_inner().await;
        let inner = guard.as_ref().ok_or("locked")?;
        inner
            .vault
            .file(&peer, index)
            .await
            .map(Arc::new)
            .map_err(|e| describe(&e))
    }

    /// Purge in-memory file and decrypted chunk caches for `(peer, id)`.
    pub(super) fn remove_attachment_caches(&self, peer: &PublicKey, id: &[u8; 16]) {
        self.uploads.remove_attachment_files(peer, id);
        self.media.remove_attachment_chunks(peer, id);
    }

    /// Whether the file of the upload `id` for `peer` is still here, so that it can go on without
    /// the file chosen again.
    pub fn has_file(&self, peer: &PublicKey, id: &[u8; 16]) -> bool {
        self.uploads.has_file(peer, id)
    }

    /// Go on with the upload `id`, in the chat with `peer`: with `file`, chosen again, or else
    /// with the file still here. The file must begin as it did, as far as it may have been
    /// encrypted.
    pub async fn resume_upload(
        self: &Rc<Self>,
        peer: PublicKey,
        id: [u8; 16],
        file: Option<web_sys::File>,
    ) -> Result<(), String> {
        self.resume_upload_source(peer, id, file.map(ChunkSource::File))
            .await
    }

    /// Whether a started (`UPLOAD_STATE_STARTED` or `UPLOAD_STATE_ANNOUNCED`) upload's message is
    /// already permanently `Failed` or `gone` (or durably recorded deleted on the contact) and no
    /// longer in `contact.state.outbox` (`R34-P2-4`, `R37-P2-5`, `R38-P2-5`, `R41-P2-3`).
    pub(super) async fn started_upload_is_failed_or_gone(
        &self,
        inner: &Inner<V>,
        peer: &PublicKey,
        pending: &PendingUpload,
    ) -> crate::vault::Result<FailedUploadCheck> {
        if !pending.has_started_state() {
            return Ok(FailedUploadCheck::Active);
        }
        let id_arr = <[u8; 16]>::try_from(pending.id.as_slice()).ok();
        // R42-P2-1 + R44-P2-10 + R45-P2-7: Check durable `ContactState.deleted_attachments` AND
        // any outstanding durable tag-25 `pending_attachment_deletes` row for `(peer, id)` BEFORE
        // returning `Active` on an outbox match or forgetting a completed upload on reload so
        // `PendingUpload`'s working token/key is never destroyed before deletion settles, while
        // still harvesting any matching readable `HistoryEntry`'s delete key before retiring the
        // deletion intent.
        if let Some(id) = id_arr
            && inner.has_durable_delete_intent(peer, &id)
        {
            let hint_idx = pending
                .has_announced_state()
                .then_some(pending.history_index);
            let matched_entry = match inner
                .find_attachment_entry(peer, hint_idx, &id, Some(true))
                .await
            {
                Ok(Some((idx, entry))) => Some((
                    idx,
                    Box::new(crate::vault::ZeroizingHistoryEntry::new(entry)),
                )),
                Ok(None) | Err(crate::vault::Error::Corrupt(_)) => None,
                Err(e) => return Err(e),
            };
            // R63-P1-4: When the ONLY deletion evidence is a contact-local `deleted_attachments`
            // tombstone (neither globally confirmed deleted nor an unconditional durable tag-25
            // delete), re-check cross-peer live outgoing references so a deferred announcement
            // restored after a transient sibling read error never unconditionally deletes another
            // peer's completed relay blob.
            if !self.uploads.is_confirmed_deleted(&id)
                && !inner.has_durable_pending_attachment_delete(peer, &id)
                && Box::pin(inner.has_cross_peer_live_outgoing_attachment(peer, &pending.id))
                    .await?
            {
                return Ok(FailedUploadCheck::FailedWithCrossPeerLiveSibling(
                    matched_entry,
                ));
            }
            return Ok(FailedUploadCheck::FailedOrGone(matched_entry));
        }
        // R62-P1-1 + R62-P1-4: Scan BOTH `inner.contacts` and `inner.isolated_contacts`, and treat
        // any non-16-byte non-waiting `attachment_id` as a payload-verified candidate.
        let exact_in_outbox =
            inner.contacts.iter().any(|c| {
                c.peer == *peer
                    && c.state.outbox.iter().any(|o| {
                        !o.non_attachment && !o.awaits_upload && o.attachment_id == pending.id
                    })
            }) || inner.isolated_contacts.iter().any(|iso| {
                iso.peer.as_slice() == peer.as_slice()
                    && iso.outbox.iter().any(|o| {
                        !o.non_attachment && !o.awaits_upload && o.attachment_id == pending.id
                    })
            });
        if exact_in_outbox {
            return Ok(FailedUploadCheck::Active);
        }
        if pending.has_announced_state()
            && let Some(id) = id_arr
            && (inner.contacts.iter().any(|c| {
                c.peer == *peer
                    && c.state.outbox.iter().any(|o| {
                        !o.non_attachment
                            && !o.awaits_upload
                            && o.attachment_id.len() != 16
                            && o.history_index == pending.history_index
                    })
            }) || inner.isolated_contacts.iter().any(|iso| {
                iso.peer.as_slice() == peer.as_slice()
                    && iso.outbox.iter().any(|o| {
                        !o.non_attachment
                            && !o.awaits_upload
                            && o.attachment_id.len() != 16
                            && o.history_index == pending.history_index
                    })
            }))
            && !inner
                .slot_conflicts_with_started_upload(peer, pending.history_index, &id)
                .await?
        {
            return Ok(FailedUploadCheck::Active);
        }
        // R54-P2-1 + R62-P1-1: Also check verified legacy/malformed-ID `!awaits_upload` outbox
        // rows at OTHER `history_index` values (including live and isolated contacts) so a dropped
        // duplicate writing `Delivery::Failed` at `pending.history_index` cannot cause
        // restore/resume/delete to delete a surviving attachment.
        if let Some(id) = id_arr
            && (Box::pin(inner.find_verified_legacy_outbox_for_attachment(peer, &id))
                .await?
                .is_some()
                || Box::pin(inner.has_same_peer_live_outbox_for_attachment(peer, &[], &id)).await?)
        {
            return Ok(FailedUploadCheck::Active);
        }
        let history_slot_active = async |found_idx: u64| -> crate::vault::Result<bool> {
            let has_explicit = inner.contacts.iter().any(|c| {
                c.peer == *peer
                    && c.state.outbox.iter().any(|o| {
                        o.history_index == found_idx
                            && !o.non_attachment
                            && !o.awaits_upload
                            && o.attachment_id == pending.id
                    })
            }) || inner.isolated_contacts.iter().any(|iso| {
                iso.peer.as_slice() == peer.as_slice()
                    && iso.outbox.iter().any(|o| {
                        o.history_index == found_idx
                            && !o.non_attachment
                            && !o.awaits_upload
                            && o.attachment_id == pending.id
                    })
            });
            if has_explicit {
                return Ok(true);
            }
            let has_empty_id = inner.contacts.iter().any(|c| {
                c.peer == *peer
                    && c.state.outbox.iter().any(|o| {
                        o.history_index == found_idx
                            && !o.non_attachment
                            && !o.awaits_upload
                            && o.attachment_id.len() != 16
                    })
            }) || inner.isolated_contacts.iter().any(|iso| {
                iso.peer.as_slice() == peer.as_slice()
                    && iso.outbox.iter().any(|o| {
                        o.history_index == found_idx
                            && !o.non_attachment
                            && !o.awaits_upload
                            && o.attachment_id.len() != 16
                    })
            });
            if !has_empty_id {
                return Ok(false);
            }
            // R48-P2-13: Validate empty/malformed-ID outbox rows against
            // `slot_conflicts_with_started_upload` in both `ANNOUNCED` and `STARTED` history
            // branches so a colliding row for another message B can never keep failed attachment
            // A `Active`.
            match id_arr {
                Some(id) => Ok(!inner
                    .slot_conflicts_with_started_upload(peer, found_idx, &id)
                    .await?),
                None => Ok(true),
            }
        };
        let hint_idx = pending
            .has_announced_state()
            .then_some(pending.history_index);
        // R37-P2-5 + R46-P2-12 + R55-P2-3: Require `entry.outgoing == true` and resolve by
        // attachment ID via `find_attachment_entry(..., Some(true))` so an incoming locally-
        // expired copy at `pending.history_index` can never cancel a live relay upload; AND when
        // the matched entry is `Delivery::Failed && !entry.gone` (e.g. a dropped duplicate row at
        // `pending.history_index`), verify no other outgoing entry at another `history_index` is
        // still live (`!gone && delivery != Failed`, e.g. already pushed out of `outbox` as Sent).
        match inner
            .find_attachment_entry(peer, hint_idx, &pending.id, Some(true))
            .await
        {
            Ok(Some((found_idx, entry))) => {
                let entry = crate::vault::ZeroizingHistoryEntry::new(entry);
                let idx_in_outbox = history_slot_active(found_idx).await?;
                if !idx_in_outbox
                    && let Some(e) = entry.as_ref()
                    && (e.delivery() == Delivery::Failed || e.gone)
                {
                    let confirmed_deleted =
                        id_arr.is_some_and(|id| self.uploads.is_confirmed_deleted(&id));
                    if !e.gone {
                        match inner
                            .same_peer_outgoing_attachment_sibling_state(
                                peer,
                                found_idx,
                                &pending.id,
                            )
                            .await?
                        {
                            super::SamePeerAttachmentSibling::LiveSibling => {
                                return Ok(FailedUploadCheck::Active);
                            }
                            super::SamePeerAttachmentSibling::AnyGone if confirmed_deleted => {}
                            super::SamePeerAttachmentSibling::None
                            | super::SamePeerAttachmentSibling::AnyGone => {
                                if Box::pin(
                                    inner
                                        .has_same_peer_delivered_or_dispatched_outgoing_attachment(
                                            peer,
                                            &pending.id,
                                        ),
                                )
                                .await?
                                {
                                    return Ok(FailedUploadCheck::Active);
                                }
                                if Box::pin(
                                    inner
                                        .has_cross_peer_live_outgoing_attachment(peer, &pending.id),
                                )
                                .await?
                                {
                                    return Ok(FailedUploadCheck::FailedWithCrossPeerLiveSibling(
                                        Some((found_idx, Box::new(entry))),
                                    ));
                                }
                            }
                        }
                    } else if !confirmed_deleted {
                        // R59-P1-5 + R62-P1-1: Row-local `e.gone` (which per-row local expiry
                        // alone can set without relay deletion) must still check surviving
                        // same-peer history, same-peer delivered/dispatched live/isolated outbox
                        // rows, and cross-peer live references before promoting to unconditional
                        // deletion.
                        if Box::pin(inner.same_peer_has_live_outgoing_entry_excluding(
                            peer,
                            found_idx,
                            &pending.id,
                        ))
                        .await?
                            || Box::pin(
                                inner.has_same_peer_delivered_or_dispatched_outgoing_attachment(
                                    peer,
                                    &pending.id,
                                ),
                            )
                            .await?
                        {
                            return Ok(FailedUploadCheck::Active);
                        }
                        if inner
                            .has_cross_peer_live_outgoing_attachment(peer, &pending.id)
                            .await?
                        {
                            return Ok(FailedUploadCheck::FailedWithCrossPeerLiveSibling(Some((
                                found_idx,
                                Box::new(entry),
                            ))));
                        }
                    }
                    Ok(FailedUploadCheck::FailedOrGone(Some((
                        found_idx,
                        Box::new(entry),
                    ))))
                } else {
                    Ok(FailedUploadCheck::Active)
                }
            }
            Ok(None) | Err(crate::vault::Error::Corrupt(_)) => Ok(FailedUploadCheck::Active),
            Err(e) => Err(e),
        }
    }

    /// Reconcile a non-waiting (`STARTED`/`ANNOUNCED`) upload whose standalone `PendingUpload`
    /// row is missing (`Ok(None)`) or permanently `Error::Corrupt` during Resume (`R34-P2-1`).
    ///
    /// Mirrors `restore_uploads_from_vault`: checks durable completion (`is_server_completed`,
    /// `cp.uploaded >= total_chunks`, `chunks_kept >= total_chunks`) and resolves outbox rows via
    /// `find_outbox_match_for_checkpoint` + `find_attachment_entry`. Never cancels or
    /// unconditionally deletes a completed or already-dispatched attachment; preserves state on
    /// transient IDB errors; and uses conditional `DeleteCompletedIfIncomplete` for
    /// confirmed-incomplete already-dispatched uploads.
    pub(super) async fn handle_missing_or_corrupt_started_resume_locked(
        &self,
        vgen: u64,
        inner: &mut Inner<V>,
        peer: &PublicKey,
        id: [u8; 16],
        cp: Option<crate::vault::UploadCheckpoint>,
        base_err: &str,
    ) -> Result<(bool, Option<ServerDeleteJob>, bool, bool), String> {
        let mut outbox_match = match cp.as_ref() {
            Some(cp) => match inner
                .find_outbox_match_for_checkpoint_with(peer, cp, &id, |cid| {
                    self.uploads.has_file_or_pending_cancel_file(peer, cid)
                })
                .await
            {
                _ if !self.is_live(vgen) => return Err("locked".into()),
                Ok(m) => m.map(|o| {
                    (
                        o.history_index,
                        o.dispatched,
                        o.sealed,
                        o.awaits_upload,
                        o.content_digest,
                    )
                }),
                Err(e) => {
                    let err = describe(&e);
                    if self.is_live(vgen) && !self.is_cancelled_for_peer(peer, &id) {
                        self.uploads.set_restore_needed(true);
                        self.ui.uploads.update(|uploads| {
                            if let Some(u) =
                                uploads.iter_mut().find(|u| u.peer == *peer && u.id == id)
                            {
                                u.state = UploadState::Paused(err.clone());
                            }
                        });
                    }
                    return Err(err);
                }
            },
            None => {
                let explicit = inner.contact(peer).and_then(|c| {
                    c.state
                        .outbox
                        .iter()
                        .find(|o| {
                            !o.non_attachment
                                && !o.awaits_upload
                                && o.attachment_id.as_slice() == id.as_slice()
                                && !o.dispatched
                        })
                        .or_else(|| {
                            c.state.outbox.iter().find(|o| {
                                !o.non_attachment
                                    && !o.awaits_upload
                                    && o.attachment_id.as_slice() == id.as_slice()
                            })
                        })
                        .map(|o| {
                            (
                                o.history_index,
                                o.dispatched,
                                o.sealed,
                                o.awaits_upload,
                                o.content_digest.clone(),
                            )
                        })
                });
                match explicit {
                    Some(m) => Some(m),
                    None => match inner
                        .find_verified_legacy_outbox_for_attachment(peer, &id)
                        .await
                    {
                        _ if !self.is_live(vgen) => return Err("locked".into()),
                        Ok(Some(o)) => Some((
                            o.history_index,
                            o.dispatched,
                            o.sealed,
                            o.awaits_upload,
                            o.content_digest,
                        )),
                        Ok(None) => inner.contact(peer).and_then(|c| {
                            // R62-P1-6: Prefer non-waiting rows (`!o.dispatched` first, then
                            // `o.dispatched`) ahead of `o.awaits_upload` so a stale waiting row
                            // never hijacks a started upload whose checkpoint is missing.
                            c.state
                                .outbox
                                .iter()
                                .find(|o| {
                                    !o.non_attachment
                                        && !o.awaits_upload
                                        && !o.dispatched
                                        && o.attachment_id.as_slice() == id.as_slice()
                                })
                                .or_else(|| {
                                    c.state.outbox.iter().find(|o| {
                                        !o.non_attachment
                                            && !o.awaits_upload
                                            && o.attachment_id.as_slice() == id.as_slice()
                                    })
                                })
                                .or_else(|| {
                                    c.state.outbox.iter().find(|o| {
                                        !o.non_attachment
                                            && !o.dispatched
                                            && o.attachment_id.as_slice() == id.as_slice()
                                    })
                                })
                                .or_else(|| {
                                    c.state.outbox.iter().find(|o| {
                                        !o.non_attachment
                                            && o.attachment_id.as_slice() == id.as_slice()
                                    })
                                })
                                .map(|o| {
                                    (
                                        o.history_index,
                                        o.dispatched,
                                        o.sealed,
                                        o.awaits_upload,
                                        o.content_digest.clone(),
                                    )
                                })
                        }),
                        Err(e) => {
                            let err = describe(&e);
                            if self.is_live(vgen) && !self.is_cancelled_for_peer(peer, &id) {
                                self.uploads.set_restore_needed(true);
                                self.ui.uploads.update(|uploads| {
                                    if let Some(u) =
                                        uploads.iter_mut().find(|u| u.peer == *peer && u.id == id)
                                    {
                                        u.state = UploadState::Paused(err.clone());
                                    }
                                });
                            }
                            return Err(err);
                        }
                    },
                }
            }
        };
        let hint_idx = outbox_match
            .as_ref()
            .map(|(idx, _, _, _, _)| *idx)
            .or_else(|| {
                cp.as_ref()
                    .filter(|c| c.upload_state == crate::vault::UPLOAD_STATE_ANNOUNCED)
                    .map(|c| c.history_index)
            });
        let entry_found = match inner
            .find_attachment_entry(peer, hint_idx, &id, Some(true))
            .await
        {
            _ if !self.is_live(vgen) => return Err("locked".into()),
            Ok(found) => found.map(|(idx, e)| (idx, crate::vault::ZeroizingHistoryEntry::new(e))),
            Err(crate::vault::Error::Corrupt(_)) => None,
            Err(e) => {
                let err = describe(&e);
                if self.is_live(vgen) && !self.is_cancelled_for_peer(peer, &id) {
                    self.uploads.set_restore_needed(true);
                    self.ui.uploads.update(|uploads| {
                        if let Some(u) = uploads.iter_mut().find(|u| u.peer == *peer && u.id == id)
                        {
                            u.state = UploadState::Paused(err.clone());
                        }
                    });
                }
                return Err(err);
            }
        };
        // R52-P2-7: Validate any fallback outbox match at `entry_found`'s index via
        // `find_outbox_match_for_found_entry` (matching `open_inner` and
        // `restore_uploads_from_vault_recording`) so a colliding empty-ID sibling with a different
        // digest can never suppress `entry_failed` and silently forget an upload without deleting
        // its relay blob.
        if outbox_match.is_none()
            && let Some((idx, entry_guard)) = &entry_found
            && let Some(entry_ref) = entry_guard.as_ref()
        {
            match inner
                .find_outbox_match_for_found_entry(peer, *idx, &id, entry_ref, false)
                .await
            {
                _ if !self.is_live(vgen) => return Err("locked".into()),
                Ok(m) => {
                    outbox_match = m.map(|o| {
                        (
                            o.history_index,
                            o.dispatched,
                            o.sealed,
                            o.awaits_upload,
                            o.content_digest,
                        )
                    });
                }
                Err(e) => {
                    let err = describe(&e);
                    if self.is_live(vgen) && !self.is_cancelled_for_peer(peer, &id) {
                        self.uploads.set_restore_needed(true);
                        self.ui.uploads.update(|uploads| {
                            if let Some(u) =
                                uploads.iter_mut().find(|u| u.peer == *peer && u.id == id)
                            {
                                u.state = UploadState::Paused(err.clone());
                            }
                        });
                    }
                    return Err(err);
                }
            }
        }

        // R35-P2-1 + R45-P2-7 + R46-P2-5 + R56-P1-1 + R64-P1-2: Permanently `Delivery::Failed`
        // (out of outbox, with no live outgoing sibling for `id`) OR `entry.gone` OR durably-
        // deleted history rows NOT still un-dispatched in outbox schedule server cleanup (even
        // when all chunks are already uploaded) so the server copy is deleted and `entry.gone` is
        // persisted — keeping contact-local `deleted_attachments` tombstones conditional
        // (`only_if_incomplete = true`) whenever another live/isolated peer holds a live outgoing
        // copy of `id`; un-dispatched outbox rows with durable delete intent force
        // `is_complete = false` below so they settle outbox and harvest `OutgoingRecord` keys.
        let has_global_durable_delete = self.uploads.is_confirmed_deleted(&id)
            || inner.has_durable_pending_attachment_delete(peer, &id);
        let has_durable_delete_intent = inner.has_durable_delete_intent(peer, &id);
        let undispatched_in_outbox = matches!(outbox_match, Some((_, false, _, _, _)));
        let (entry_failed, delete_only_if_incomplete) = if undispatched_in_outbox {
            (false, false)
        } else if has_global_durable_delete {
            (true, false)
        } else if has_durable_delete_intent {
            match Box::pin(inner.has_cross_peer_live_outgoing_attachment(peer, &id)).await {
                _ if !self.is_live(vgen) => return Err("locked".into()),
                Ok(has_cross) => (true, has_cross),
                Err(e) => {
                    let err = describe(&e);
                    if self.is_live(vgen) && !self.is_cancelled_for_peer(peer, &id) {
                        self.uploads.set_restore_needed(true);
                        self.ui.uploads.update(|uploads| {
                            if let Some(u) =
                                uploads.iter_mut().find(|u| u.peer == *peer && u.id == id)
                            {
                                u.state = UploadState::Paused(err.clone());
                            }
                        });
                    }
                    return Err(err);
                }
            }
        } else if outbox_match.is_none()
            && let Some((found_idx, entry_guard)) = entry_found.as_ref()
            && let Some(entry) = entry_guard.as_ref()
            && (entry.gone || entry.delivery() == Delivery::Failed)
        {
            if self.uploads.is_confirmed_deleted(&id) {
                (true, false)
            } else {
                // R59-P1-5 + R60-P1-1: Neither row-local `entry.gone` nor a sibling row's `e.gone`
                // flag may veto surviving same-peer or cross-peer live references unless globally
                // confirmed deleted.
                match Box::pin(
                    inner.has_live_outgoing_attachment_sibling_ignoring_gone(peer, *found_idx, &id),
                )
                .await
                {
                    _ if !self.is_live(vgen) => return Err("locked".into()),
                    Ok(has_live) => (!has_live, false),
                    Err(e) => {
                        let err = describe(&e);
                        if self.is_live(vgen) && !self.is_cancelled_for_peer(peer, &id) {
                            self.uploads.set_restore_needed(true);
                            self.ui.uploads.update(|uploads| {
                                if let Some(u) =
                                    uploads.iter_mut().find(|u| u.peer == *peer && u.id == id)
                                {
                                    u.state = UploadState::Paused(err.clone());
                                }
                            });
                        }
                        return Err(err);
                    }
                }
            }
        } else {
            (false, false)
        };
        let target = inner.delete_job_target(peer);
        if entry_failed {
            let delete_job = entry_found.as_ref().and_then(|(idx, entry)| {
                entry.as_ref().and_then(|entry| {
                    delete_job_for_orphan_entry(
                        &inner.server,
                        id,
                        *idx,
                        target,
                        entry,
                        delete_only_if_incomplete,
                    )
                })
            });
            if delete_job.is_some() {
                if self.is_live(vgen) {
                    self.uploads.clear_server_completed_for_peer(peer, &id);
                    self.uploads.clear_paused_for_sign_in(peer, &id);
                    self.remove_attachment_caches(peer, &id);
                    self.ui
                        .uploads
                        .update(|uploads| uploads.retain(|u| !(u.peer == *peer && u.id == id)));
                    self.reconcile_waiting_upload_flags(inner);
                }
                return Ok((false, delete_job, true, false));
            }
            // R62-P2-9: Keep tracked checkpoint intact while an unconfirmed durable tag-25 delete
            // still awaits Sync Loop 2.
            let keep_for_durable = !self.uploads.is_confirmed_deleted(&id)
                && inner.has_any_durable_pending_attachment_delete(peer, &id);
            let forgot = if keep_for_durable {
                true
            } else {
                inner.vault.forget_upload(peer, &id).await.is_ok()
            };
            if self.is_live(vgen) {
                self.uploads.clear_server_completed_for_peer(peer, &id);
                self.uploads.clear_paused_for_sign_in(peer, &id);
                self.remove_attachment_caches(peer, &id);
                self.ui
                    .uploads
                    .update(|uploads| uploads.retain(|u| !(u.peer == *peer && u.id == id)));
                if !forgot {
                    self.uploads.set_restore_needed(true);
                }
                self.reconcile_waiting_upload_flags(inner);
            }
            return Ok((false, None, false, !forgot));
        }

        let mut is_complete = if has_durable_delete_intent {
            false
        } else {
            self.uploads.is_server_completed(&id)
        };
        if !has_durable_delete_intent && !is_complete {
            // R61-P1-5: When an active outbox row exists, derive the declared attachment size from
            // the digest-verified unsealed `OutgoingRecord` / matching outgoing `HistoryEntry`
            // (`attachment_size_for_outbox`) BEFORE ever consulting an unverified `entry_found`
            // so a colliding smaller history pointer cannot fake completion.
            let att_size = match outbox_match.as_ref() {
                Some((idx, _, sealed, _, expected_digest)) => match inner
                    .attachment_size_for_outbox(peer, *idx, &id, *sealed, expected_digest)
                    .await
                {
                    _ if !self.is_live(vgen) => return Err("locked".into()),
                    Ok(size) => size,
                    Err(e) => {
                        let err = describe(&e);
                        if self.is_live(vgen) && !self.is_cancelled_for_peer(peer, &id) {
                            self.uploads.set_restore_needed(true);
                            self.ui.uploads.update(|uploads| {
                                if let Some(u) =
                                    uploads.iter_mut().find(|u| u.peer == *peer && u.id == id)
                                {
                                    u.state = UploadState::Paused(err.clone());
                                }
                            });
                        }
                        return Err(err);
                    }
                },
                None => entry_found.as_ref().and_then(|(_, entry)| {
                    match entry
                        .as_ref()
                        .filter(|e| e.outgoing)
                        .and_then(|e| e.content.as_ref())
                        .and_then(|c| c.kind.as_ref())
                    {
                        Some(Kind::Attachment(ptr)) => Some(ptr.size),
                        _ => None,
                    }
                }),
            };
            if let Some(size) = att_size {
                let total_chunks = attachment::chunk_count(size);
                if cp
                    .as_ref()
                    .is_some_and(|c| u64::from(c.uploaded) >= total_chunks)
                {
                    is_complete = true;
                } else {
                    match inner.vault.chunks_kept(peer, &id).await {
                        _ if !self.is_live(vgen) => return Err("locked".into()),
                        Ok(kept) => {
                            if u64::from(kept) >= total_chunks {
                                is_complete = true;
                            }
                        }
                        Err(e) => {
                            let err = describe(&e);
                            if self.is_live(vgen) && !self.is_cancelled_for_peer(peer, &id) {
                                self.uploads.set_restore_needed(true);
                                self.ui.uploads.update(|uploads| {
                                    if let Some(u) =
                                        uploads.iter_mut().find(|u| u.peer == *peer && u.id == id)
                                    {
                                        u.state = UploadState::Paused(err.clone());
                                    }
                                });
                            }
                            return Err(err);
                        }
                    }
                }
            }
        }

        if is_complete {
            // R60-P2-4: Keep `PendingUpload` / checkpoint intact while ANY unconfirmed durable
            // tag-25 row still awaits Sync Loop 2.
            let keep_for_durable = !self.uploads.is_confirmed_deleted(&id)
                && inner.has_any_durable_pending_attachment_delete(peer, &id);
            let forgot = if keep_for_durable {
                true
            } else {
                inner.vault.forget_upload(peer, &id).await.is_ok()
            };
            if self.is_live(vgen) {
                self.uploads.clear_paused_for_sign_in(peer, &id);
                if forgot {
                    self.uploads.clear_server_completed_for_peer(peer, &id);
                    let has_live_ref =
                        Box::pin(inner.has_same_peer_live_outgoing_attachment_ref(peer, &[], &id))
                            .await
                            .unwrap_or(true);
                    if !self.is_live(vgen) {
                        return Err("locked".into());
                    }
                    if has_live_ref {
                        self.uploads
                            .remove_file(&(*peer, id, attachment_key_hash(&[])));
                    } else {
                        self.remove_attachment_caches(peer, &id);
                    }
                    self.ui
                        .uploads
                        .update(|uploads| uploads.retain(|u| !(u.peer == *peer && u.id == id)));
                } else {
                    self.uploads.set_restore_needed(true);
                    self.ui.uploads.update(|uploads| {
                        if let Some(u) = uploads.iter_mut().find(|u| u.peer == *peer && u.id == id)
                        {
                            u.state = UploadState::Paused(base_err.to_string());
                        }
                    });
                }
                self.reconcile_waiting_upload_flags(inner);
            }
            return Ok((forgot, None, false, !forgot));
        }

        if let Some((outbox_idx, false, outbox_sealed, awaits_upload, matched_digest)) =
            outbox_match
        {
            // R59-P1-4 + R60-P1-7 + R60-P2-5 + R61-P2-1 + R64-P1-2: For incomplete un-dispatched
            // non-waiting outbox rows without global durable delete intent (including rows with
            // only a contact-local `deleted_attachments` tombstone), mirror
            // `fail_unresumable_upload_outbox_with_meta` (preserving delivered OR colliding
            // distinct `Delivery::Pending` history siblings, computing `entry_mismatched` from
            // un-gated delivery/digest flags even when `e.gone == true`, and selecting exact
            // removal positions) before classifying sibling protection.
            if !awaits_upload && !has_global_durable_delete {
                let expected_digest = if matched_digest.len() == 32 {
                    matched_digest
                } else {
                    inner
                        .contact(peer)
                        .and_then(|c| {
                            c.state
                                .outbox
                                .iter()
                                .find(|o| {
                                    o.history_index == outbox_idx
                                        && !o.non_attachment
                                        && !o.awaits_upload
                                        && !o.dispatched
                                        && o.attachment_id.as_slice() == id.as_slice()
                                })
                                .or_else(|| {
                                    c.state.outbox.iter().find(|o| {
                                        o.history_index == outbox_idx
                                            && !o.non_attachment
                                            && !o.awaits_upload
                                            && !o.dispatched
                                            && o.attachment_id.len() != 16
                                    })
                                })
                                .map(|o| o.content_digest.clone())
                        })
                        .unwrap_or_default()
                };
                let mut history_ptr = scopeguard::guard(None::<AttachmentPointer>, |mut opt| {
                    if let Some(ref mut ptr) = opt {
                        zeroize::Zeroize::zeroize(&mut ptr.key);
                    }
                });
                let mut history_raw_digest: Option<Vec<u8>> = None;
                let mut history_digest_ok = false;
                let mut raw_history_is_delivered = false;
                let mut raw_history_digest_mismatch = false;
                let mut history_is_delivered = false;
                let mut history_digest_mismatch = false;
                let mut history_entry_live_mismatch = false;
                let mut history_entry_wrong_owner = false;
                match inner.vault.entry(peer, outbox_idx).await {
                    _ if !self.is_live(vgen) => return Err("locked".into()),
                    Ok(Some(entry)) => {
                        let eg = crate::vault::ZeroizingHistoryEntry::new(entry);
                        let e = eg.as_ref().unwrap();
                        let is_delivered = matches!(
                            e.delivery(),
                            Delivery::Sent | Delivery::Read | Delivery::Downloaded
                        );
                        if e.outgoing
                            && let Some(kind @ Kind::Attachment(ptr)) =
                                e.content.as_ref().and_then(|c| c.kind.as_ref())
                            && ptr.id.as_slice() == id.as_slice()
                        {
                            let raw_dig = crate::vault::content_kind_digest_of(kind);
                            let dig_ok = expected_digest.len() == 32 && raw_dig == expected_digest;
                            let digest_mismatch = expected_digest.len() == 32 && !dig_ok;
                            history_raw_digest = Some(raw_dig);
                            raw_history_is_delivered = is_delivered;
                            raw_history_digest_mismatch = digest_mismatch;
                            if is_delivered && !e.gone {
                                history_is_delivered = true;
                            }
                            if digest_mismatch && !e.gone {
                                history_digest_mismatch = true;
                            }
                            if !is_delivered || dig_ok || expected_digest.len() != 32 {
                                history_digest_ok = dig_ok;
                                *history_ptr = Some(ptr.clone());
                            }
                        } else if !e.outgoing
                            || e.content.as_ref().and_then(|c| c.kind.as_ref()).is_some()
                        {
                            history_entry_wrong_owner = true;
                            if e.outgoing && !e.gone && e.delivery() != Delivery::Failed {
                                history_entry_live_mismatch = true;
                            }
                        }
                    }
                    Ok(None) | Err(crate::vault::Error::Corrupt(_)) => {}
                    Err(e) => {
                        let err = describe(&e);
                        if self.is_live(vgen) && !self.is_cancelled_for_peer(peer, &id) {
                            self.uploads.set_restore_needed(true);
                            self.ui.uploads.update(|uploads| {
                                if let Some(u) =
                                    uploads.iter_mut().find(|u| u.peer == *peer && u.id == id)
                                {
                                    u.state = UploadState::Paused(err.clone());
                                }
                            });
                        }
                        return Err(err);
                    }
                }
                let mut outgoing_ptr = scopeguard::guard(None::<AttachmentPointer>, |mut opt| {
                    if let Some(ref mut ptr) = opt {
                        zeroize::Zeroize::zeroize(&mut ptr.key);
                    }
                });
                let mut outgoing_key_valid = false;
                let mut outgoing_digest_ok = false;
                if !outbox_sealed {
                    match inner.vault.outgoing(peer, outbox_idx).await {
                        _ if !self.is_live(vgen) => return Err("locked".into()),
                        Ok(rec) => {
                            let mut kind = crate::vault::ZeroizingKind::from_bytes(&rec.content);
                            if let Some(Kind::Attachment(ptr)) =
                                kind.as_mut().and_then(|k| k.as_mut())
                                && ptr.id.as_slice() == id.as_slice()
                            {
                                outgoing_key_valid = ptr.key.len() == attachment::KEY_LENGTH;
                                outgoing_digest_ok = expected_digest.len() == 32
                                    && crate::vault::content_kind_digest(&rec.content)
                                        == expected_digest;
                                *outgoing_ptr = Some(std::mem::take(ptr));
                            }
                        }
                        Err(crate::vault::Error::Corrupt(_)) => {}
                        Err(e) => {
                            let err = describe(&e);
                            if self.is_live(vgen) && !self.is_cancelled_for_peer(peer, &id) {
                                self.uploads.set_restore_needed(true);
                                self.ui.uploads.update(|uploads| {
                                    if let Some(u) =
                                        uploads.iter_mut().find(|u| u.peer == *peer && u.id == id)
                                    {
                                        u.state = UploadState::Paused(err.clone());
                                    }
                                });
                            }
                            return Err(err);
                        }
                    }
                }
                let prefer_recovered_pointer =
                    outgoing_digest_ok && outgoing_key_valid && !history_digest_ok;
                let history_healable_pending = !raw_history_is_delivered
                    && prefer_recovered_pointer
                    && history_ptr.as_ref().is_some_and(|hp| {
                        outgoing_ptr.as_ref().is_some_and(|op| {
                            super::outbox::attachment_pointer_only_key_damaged(
                                hp,
                                op,
                                &expected_digest,
                            )
                        })
                    });
                let history_entry_mismatched = history_entry_wrong_owner
                    || (raw_history_digest_mismatch && !history_healable_pending);
                let history_will_stay_live = history_entry_live_mismatch
                    || history_is_delivered
                    || (history_digest_mismatch && !history_healable_pending);
                let hist_entry_digest = if history_entry_mismatched {
                    None
                } else {
                    history_raw_digest.as_deref()
                };
                let exclude_positions = match inner
                    .select_non_waiting_outbox_removal_positions(
                        peer,
                        outbox_idx,
                        &id,
                        history_entry_mismatched,
                        hist_entry_digest,
                    )
                    .await
                {
                    _ if !self.is_live(vgen) => return Err("locked".into()),
                    Ok(positions) => positions,
                    Err(e) => {
                        let err = describe(&e);
                        if self.is_live(vgen) && !self.is_cancelled_for_peer(peer, &id) {
                            self.uploads.set_restore_needed(true);
                            self.ui.uploads.update(|uploads| {
                                if let Some(u) =
                                    uploads.iter_mut().find(|u| u.peer == *peer && u.id == id)
                                {
                                    u.state = UploadState::Paused(err.clone());
                                }
                            });
                        }
                        return Err(err);
                    }
                };
                let exclude_history: &[u64] = if history_will_stay_live {
                    &[]
                } else {
                    &[outbox_idx]
                };
                match Box::pin(inner.classify_attachment_sibling_protection(
                    peer,
                    exclude_history,
                    &exclude_positions,
                    &id,
                ))
                .await
                {
                    _ if !self.is_live(vgen) => return Err("locked".into()),
                    Ok(
                        super::AttachmentSiblingProtection::SamePeerLive
                        | super::AttachmentSiblingProtection::CrossPeerLive,
                    ) => {
                        let mut jobs = Vec::new();
                        match Box::pin(self.fail_unresumable_upload_outbox_with_meta(
                            vgen,
                            inner,
                            peer,
                            outbox_idx,
                            outbox_sealed,
                            id,
                            None,
                            None,
                            String::new(),
                            String::new(),
                            0,
                            0,
                            false,
                            &mut jobs,
                        ))
                        .await
                        {
                            Ok(Some(progressed)) => {
                                return Ok((false, jobs.pop(), false, progressed));
                            }
                            Ok(None) => return Err("locked".into()),
                            Err(err) => {
                                if self.is_live(vgen) && !self.is_cancelled_for_peer(peer, &id) {
                                    self.uploads.set_restore_needed(true);
                                    self.ui.uploads.update(|uploads| {
                                        if let Some(u) = uploads
                                            .iter_mut()
                                            .find(|u| u.peer == *peer && u.id == id)
                                        {
                                            u.state = UploadState::Paused(err.clone());
                                        }
                                    });
                                }
                                return Err(err);
                            }
                        }
                    }
                    Ok(super::AttachmentSiblingProtection::None) => {}
                    Err(e) => {
                        let err = describe(&e);
                        if self.is_live(vgen) && !self.is_cancelled_for_peer(peer, &id) {
                            self.uploads.set_restore_needed(true);
                            self.ui.uploads.update(|uploads| {
                                if let Some(u) =
                                    uploads.iter_mut().find(|u| u.peer == *peer && u.id == id)
                                {
                                    u.state = UploadState::Paused(err.clone());
                                }
                            });
                        }
                        return Err(err);
                    }
                }
            }
            // Confirmed incomplete and un-dispatched waiting upload OR explicit durable delete
            // intent: keep `cp` intact in IDB so `settle_cancelled_upload_locked` atomically fails
            // the outbox item, recovers `ptr.key` for `DeleteCompleted` (when started), and forgets
            // `cp`.
            // R57-P2-7 + R64-P1-2: Require positive started evidence (or global durable delete
            // intent) before promoting global cancellation so waiting, unknown-state, or
            // contact-local-tombstone-only rows stay peer-scoped.
            let cp_is_started = cp.as_ref().is_some_and(|c| {
                matches!(
                    c.upload_state,
                    crate::vault::UPLOAD_STATE_STARTED | crate::vault::UPLOAD_STATE_ANNOUNCED
                )
            });
            let promote_global =
                has_global_durable_delete || (!awaits_upload && (cp_is_started || cp.is_none()));
            if promote_global {
                self.uploads.mark_cancelled(id);
                self.uploads.clear_server_completed(&id);
                self.uploads.clear_paused_for_sign_in(peer, &id);
                self.uploads.insert_pending_cancel(*peer, id);
                self.remove_attachment_caches(peer, &id);
                self.ui.uploads.update(|uploads| {
                    uploads.retain(|u| u.id != id);
                });
                self.reconcile_waiting_upload_flags(inner);
                return Ok((false, None, false, true));
            }
            // R62-P1-6 + R65-P2-2: Never call `mark_peer_cancelled`, `insert_pending_cancel`, or
            // `remove_attachment_caches` on a stale WAITING row (`awaits_upload == true`) when
            // `peer` still holds a live outgoing reference to `id`; non-waiting `upload_state == 0`
            // rows (`!awaits_upload && !promote_global`) have already passed sibling protection
            // above and must proceed through peer-scoped cancellation so their outbox row and
            // server blob settle instead of invoking `settle_corrupt_waiting_upload_with_mode`.
            self.uploads.clear_paused_for_sign_in(peer, &id);
            if awaits_upload {
                let has_same_peer_live = match Box::pin(
                    inner.has_same_peer_live_outgoing_attachment_ref(peer, &[], &id),
                )
                .await
                {
                    _ if !self.is_live(vgen) => return Err("locked".into()),
                    Ok(has) => has,
                    Err(e) => return Err(describe(&e)),
                };
                if has_same_peer_live {
                    // R63-P2-6: Delegate unresumable waiting-row settlement to
                    // `settle_corrupt_waiting_upload_with_mode` so the stale `awaits_upload` outbox
                    // row, state-0/WAITING checkpoint, and waiting UI card are settled cleanly
                    // without peer-cancelling or evicting the surviving live sibling's caches.
                    Box::pin(self.settle_corrupt_waiting_upload_with_mode(
                        vgen,
                        inner,
                        peer,
                        id,
                        CorruptWaitingSettleMode::TerminalWaitingWithNonWaitingSibling,
                    ))
                    .await?;
                    return Ok((false, None, false, false));
                }
            }
            self.uploads.mark_peer_cancelled(*peer, id);
            self.uploads.clear_server_completed_for_peer(peer, &id);
            self.uploads.insert_pending_cancel(*peer, id);
            self.remove_attachment_caches(peer, &id);
            self.ui.uploads.update(|uploads| {
                uploads.retain(|u| !(u.peer == *peer && u.id == id));
            });
            self.reconcile_waiting_upload_flags(inner);
            return Ok((false, None, false, true));
        }

        // Already dispatched/sent (or no outbox item): NEVER call `mark_cancelled(id)` (which
        // would block `keep_chunk_for_gen` on future sender reads) and NEVER enqueue
        // `pending_cancellations` (which runs unconditional `DeleteCompleted`). Instead, schedule
        // a conditional `DeleteCompletedIfIncomplete` job and defer `forget_upload` until the
        // server confirms deletion or completeness (`R35-P2-5`).
        let mut delete_job = entry_found.as_ref().and_then(|(idx, entry)| {
            entry.as_ref().and_then(|entry| {
                delete_job_for_orphan_entry(&inner.server, id, *idx, target, entry, true)
            })
        });
        if let Some(ref mut job) = delete_job
            && job.kind.is_conditional()
            && inner.has_durable_pending_attachment_delete(peer, &id)
        {
            job.kind.upgrade_to_unconditional();
        }
        if delete_job.is_some() {
            let has_live_ref =
                Box::pin(inner.has_same_peer_live_outgoing_attachment_ref(peer, &[], &id))
                    .await
                    .unwrap_or(true);
            if self.is_live(vgen) {
                self.uploads.clear_paused_for_sign_in(peer, &id);
                if has_live_ref {
                    self.uploads
                        .remove_file(&(*peer, id, attachment_key_hash(&[])));
                } else {
                    self.remove_attachment_caches(peer, &id);
                }
                self.ui
                    .uploads
                    .update(|uploads| uploads.retain(|u| !(u.peer == *peer && u.id == id)));
                self.reconcile_waiting_upload_flags(inner);
            }
            return Ok((false, delete_job, true, false));
        }
        // R62-P2-9: Keep tracked checkpoint intact while an unconfirmed durable tag-25 delete
        // still awaits Sync Loop 2.
        let keep_for_durable = !self.uploads.is_confirmed_deleted(&id)
            && inner.has_any_durable_pending_attachment_delete(peer, &id);
        let forgot = if keep_for_durable {
            true
        } else {
            inner.vault.forget_upload(peer, &id).await.is_ok()
        };
        let has_live_ref =
            Box::pin(inner.has_same_peer_live_outgoing_attachment_ref(peer, &[], &id))
                .await
                .unwrap_or(true);
        if self.is_live(vgen) {
            self.uploads.clear_paused_for_sign_in(peer, &id);
            if has_live_ref {
                self.uploads
                    .remove_file(&(*peer, id, attachment_key_hash(&[])));
            } else {
                self.remove_attachment_caches(peer, &id);
            }
            self.ui
                .uploads
                .update(|uploads| uploads.retain(|u| !(u.peer == *peer && u.id == id)));
            if !forgot {
                self.uploads.set_restore_needed(true);
            }
            self.reconcile_waiting_upload_flags(inner);
        }
        Ok((false, None, false, !forgot))
    }

    pub(super) async fn resume_upload_source(
        self: &Rc<Self>,
        peer: PublicKey,
        id: [u8; 16],
        file: Option<ChunkSource>,
    ) -> Result<(), String> {
        self.resume_upload_source_with_mode(peer, id, file, false, false, None)
            .await
    }

    async fn resume_upload_source_with_mode(
        self: &Rc<Self>,
        peer: PublicKey,
        id: [u8; 16],
        file: Option<ChunkSource>,
        background: bool,
        auto_from_sign_in: bool,
        probe: Option<futures_channel::oneshot::Sender<AuthProbe>>,
    ) -> Result<(), String> {
        // R35-P2-3: Automatic sign-in batch resumes only claim uploads that still carry their
        // `paused_for_sign_in` marker (skipping any upload already claimed/finished by a
        // concurrent manual Resume).
        if auto_from_sign_in && !self.uploads.is_paused_for_sign_in(&peer, &id) {
            return Ok(());
        }
        // Guard the upload ID in `self.uploads` up front so double-clicking Resume on either a
        // sign-in-held (`!started()`) upload or a started upload cannot race `start_waiting` and
        // surface a spurious `"that upload is gone"` error.
        if self.is_cancelled_for_peer(&peer, &id) || !self.uploads.start_running(id) {
            return Ok(());
        }
        // R33-P3-1: Clear any earlier definitive-refusal suppression up front on interactive
        // Resume so even a transient initial `vault.upload` read error allows the retry to proceed.
        if !background {
            self.uploads.clear_waiting_refused(&peer, &id);
        }
        let was_paused_for_sign_in =
            self.uploads.clear_paused_for_sign_in(&peer, &id) || auto_from_sign_in;
        let running_guard = scopeguard::guard(id, |id| {
            self.uploads.stop_running(&id);
        });
        // Look up the pending upload once under the lock, exiting quietly if it was cancelled or
        // forgotten concurrently (e.g. by `cancel_upload`, `SealOutcome::Failed`, or `delete`).
        let vgen = self.vault_gen();
        let (pending, expected_gen) = {
            let mut guard = self.lock_inner().await;
            if !self.is_live(vgen) {
                return Err("locked".into());
            }
            let Some(inner) = guard.as_mut() else {
                return Err("locked".into());
            };
            let expected_gen = inner
                .contacts
                .iter()
                .find(|c| c.peer == peer)
                .map(|c| c.state.conversation_gen);
            match inner.vault.upload(&peer, &id).await {
                Ok(Some(pending)) => {
                    if !self.is_live(vgen) || self.is_cancelled_for_peer(&peer, &id) {
                        return Ok(());
                    }
                    // R34-P2-4 + R35-P2-2 + R35-P2-5 + R37-P2-5: Refuse to resume a started
                    // (`STARTED` or `ANNOUNCED`) upload whose history row already permanently
                    // `Failed` (or is `gone`) and left `outbox`; propagate transient IDB read
                    // errors instead of uploading chunks; and delete on the server BEFORE
                    // forgetting locally so offline relays never drop cleanup.
                    if pending.has_started_state() {
                        match self
                            .started_upload_is_failed_or_gone(inner, &peer, &pending)
                            .await
                        {
                            Ok(
                                check @ (FailedUploadCheck::FailedOrGone(_)
                                | FailedUploadCheck::FailedWithCrossPeerLiveSibling(_)),
                            ) => {
                                if !self.is_live(vgen) {
                                    return Ok(());
                                }
                                let (only_if_incomplete, matched_entry) = match check {
                                    FailedUploadCheck::FailedOrGone(e) => (false, e),
                                    FailedUploadCheck::FailedWithCrossPeerLiveSibling(e) => {
                                        (true, e)
                                    }
                                    FailedUploadCheck::Active => unreachable!(),
                                };
                                let mut already_complete_for_sibling = false;
                                if only_if_incomplete {
                                    let chunks = attachment::chunk_count(pending.size);
                                    if self.uploads.is_server_completed(&id)
                                        || u64::from(pending.uploaded) >= chunks
                                    {
                                        already_complete_for_sibling = true;
                                    } else {
                                        match inner.vault.chunks_kept(&peer, &pending.id).await {
                                            _ if !self.is_live(vgen) => return Err("locked".into()),
                                            Ok(kept) => {
                                                if u64::from(kept) >= chunks
                                                    || self.uploads.is_server_completed(&id)
                                                {
                                                    already_complete_for_sibling = true;
                                                }
                                            }
                                            Err(e) => {
                                                let err = describe(&e);
                                                if !self.is_cancelled_for_peer(&peer, &id) {
                                                    self.show_upload(
                                                        &peer,
                                                        &pending,
                                                        UploadState::Paused(err.clone()),
                                                    );
                                                }
                                                drop(guard);
                                                drop(running_guard);
                                                if self.is_live(vgen) {
                                                    self.uploads.set_restore_needed(true);
                                                }
                                                return Err(err);
                                            }
                                        }
                                    }
                                }
                                let target = inner.delete_job_target(&peer);
                                let delete_job = if already_complete_for_sibling {
                                    None
                                } else {
                                    delete_job_for_failed_pending_with_mode(
                                        &inner.server,
                                        &pending,
                                        target,
                                        matched_entry.as_ref().and_then(|(idx, e)| {
                                            e.as_ref().as_ref().map(|entry| (*idx, entry))
                                        }),
                                        only_if_incomplete,
                                    )
                                    .or_else(|| {
                                        matched_entry.as_ref().and_then(|(idx, entry)| {
                                            delete_job_for_orphan_entry(
                                                &inner.server,
                                                id,
                                                *idx,
                                                target,
                                                entry.as_ref().as_ref()?,
                                                only_if_incomplete,
                                            )
                                        })
                                    })
                                };
                                let name = pending.name.clone();
                                let server = inner.server.clone();
                                // R36-P2-4 + R37-P2-6 + R38-P2-3 + R38-P2-5 + R56-P2-4: Do NOT mark
                                // `cancelled` or route through `pending_cancellations`; scope
                                // `clear_server_completed` to `peer`, guard `forget_upload` on the
                                // target scope remaining unchanged, fall back to the failed
                                // `HistoryEntry` delete key when `PendingUpload` lacks valid
                                // credentials, demote to `DetachedServerDelete` if the contact was
                                // deleted mid-RPC, and schedule `set_restore_needed(true)` strictly
                                // AFTER releasing `running_guard`.
                                self.uploads.clear_server_completed_for_peer(&peer, &id);
                                self.uploads.clear_paused_for_sign_in(&peer, &id);
                                self.remove_attachment_caches(&peer, &id);
                                self.ui.uploads.update(|uploads| {
                                    uploads.retain(|u| !(u.peer == peer && u.id == id))
                                });
                                self.reconcile_waiting_upload_flags(inner);
                                let keep_for_durable = !self.uploads.is_confirmed_deleted(&id)
                                    && inner.has_any_durable_pending_attachment_delete(&peer, &id);
                                drop(guard);
                                let mut needs_restore = false;
                                if let Some(mut job) = delete_job {
                                    if self.is_live(vgen)
                                        && self.uploads.try_begin_server_delete(job.id)
                                    {
                                        let _del_guard = scopeguard::guard(job.id, |del_id| {
                                            self.uploads.end_server_delete(&del_id);
                                        });
                                        let (res, local_res) = self
                                            .finish_server_delete_with_local_cleanup(
                                                vgen,
                                                &peer,
                                                &job,
                                                !background,
                                            )
                                            .await;
                                        if self.is_live(vgen) {
                                            if res.confirmed {
                                                if local_res.is_err() || !res.note_gone_ok {
                                                    if !self.is_cancelled_for_peer(&peer, &id) {
                                                        needs_restore = true;
                                                    }
                                                    if prepare_confirmed_local_retry(
                                                        &mut job, &res, &local_res,
                                                    ) {
                                                        self.requeue_or_detach_server_delete(
                                                            vgen, peer, job,
                                                        )
                                                        .await;
                                                    } else {
                                                        needs_restore = true;
                                                    }
                                                }
                                            } else {
                                                let had_refusals = !res.rejected_keys.is_empty()
                                                    || !res.rejected_upload_tokens.is_empty();
                                                trim_server_delete_job_past_rejected(
                                                    &mut job, &res,
                                                );
                                                if self
                                                    .contact_matches_target(vgen, &peer, target)
                                                    .await
                                                {
                                                    needs_restore = true;
                                                    if had_refusals {
                                                        self.requeue_or_detach_server_delete(
                                                            vgen, peer, job,
                                                        )
                                                        .await;
                                                    }
                                                } else if self.is_live(vgen)
                                                    && let Some(detached) = job.into_detached()
                                                {
                                                    self.uploads
                                                        .insert_detached_server_delete(detached);
                                                }
                                            }
                                        }
                                    } else if self.is_live(vgen) {
                                        if self.contact_matches_target(vgen, &peer, target).await {
                                            needs_restore = true;
                                        } else if self.is_live(vgen)
                                            && let Some(detached) = job.into_detached()
                                        {
                                            self.uploads.insert_detached_server_delete(detached);
                                        }
                                    }
                                } else if !keep_for_durable && self.is_live(vgen) {
                                    // R61-P1-2: Never destroy `PendingUpload` credentials while an
                                    // unconfirmed tag-25 row awaits Loop 2, never mark a preserved
                                    // cross-peer live blob `gone = true` via
                                    // `drop_upload_for_target_with_scope`, and enqueue retries with
                                    // `relay_deleted: false`.
                                    let local_res =
                                        if already_complete_for_sibling || only_if_incomplete {
                                            self.forget_upload_if_target_matches(
                                                vgen, &peer, &id, target,
                                            )
                                            .await
                                        } else {
                                            self.drop_upload_for_target_with_scope(
                                                &peer,
                                                id,
                                                Some(pending.history_index),
                                                Some(target),
                                                false,
                                            )
                                            .await
                                        };
                                    if local_res.is_err() && self.is_live(vgen) {
                                        needs_restore = true;
                                        self.requeue_or_detach_server_delete(
                                            vgen,
                                            peer,
                                            ServerDeleteJob::for_drop_local_only(
                                                server,
                                                id,
                                                Some(pending.history_index),
                                                target,
                                                DurableClearScope::None,
                                                false,
                                                false,
                                                true,
                                            ),
                                        )
                                        .await;
                                    }
                                }
                                drop(running_guard);
                                if needs_restore && self.is_live(vgen) {
                                    self.uploads.set_restore_needed(true);
                                }
                                return Err(format!("{name} failed to send"));
                            }
                            Ok(FailedUploadCheck::Active) => {}
                            Err(e) => {
                                let err = describe(&e);
                                let mut rearm_paused = false;
                                if self.is_live(vgen) && !self.is_cancelled_for_peer(&peer, &id) {
                                    if let Some(file) = file {
                                        self.uploads.insert_pending_resume_file(peer, id, file);
                                    }
                                    self.show_upload(
                                        &peer,
                                        &pending,
                                        UploadState::Paused(err.clone()),
                                    );
                                    if was_paused_for_sign_in && self.has_file(&peer, &id) {
                                        rearm_paused = true;
                                    } else if was_paused_for_sign_in {
                                        self.reconcile_waiting_upload_flags(inner);
                                    }
                                }
                                drop(guard);
                                drop(running_guard);
                                if rearm_paused
                                    && self.is_live(vgen)
                                    && !self.is_cancelled_for_peer(&peer, &id)
                                    && self.has_file(&peer, &id)
                                {
                                    self.uploads.mark_paused_for_sign_in(peer, id);
                                    self.uploads.mark_start_waiting_needed();
                                    if !background {
                                        self.wake();
                                    }
                                }
                                return Err(err);
                            }
                        }
                    }
                    // R36-P3-1: Check durable completion for started uploads whose final
                    // `forget_upload` failed transiently so clicking Resume forgets and dismisses
                    // the card cleanly instead of re-hashing/re-uploading or demanding the file.
                    if pending.has_started_state() {
                        let chunks = attachment::chunk_count(pending.size);
                        let mut already_complete = self.uploads.is_server_completed(&id)
                            || u64::from(pending.uploaded) >= chunks;
                        if !already_complete {
                            match inner.vault.chunks_kept(&peer, &pending.id).await {
                                _ if !self.is_live(vgen)
                                    || self.is_cancelled_for_peer(&peer, &id) =>
                                {
                                    return Ok(());
                                }
                                Ok(kept) => {
                                    already_complete = u64::from(kept) >= chunks;
                                }
                                Err(e) => {
                                    let err = describe(&e);
                                    let mut rearm_paused = false;
                                    if self.is_live(vgen) && !self.is_cancelled_for_peer(&peer, &id)
                                    {
                                        if let Some(file) = file {
                                            self.uploads.insert_pending_resume_file(peer, id, file);
                                        }
                                        self.show_upload(
                                            &peer,
                                            &pending,
                                            UploadState::Paused(err.clone()),
                                        );
                                        if was_paused_for_sign_in && self.has_file(&peer, &id) {
                                            rearm_paused = true;
                                        } else if was_paused_for_sign_in {
                                            self.reconcile_waiting_upload_flags(inner);
                                        }
                                    }
                                    drop(guard);
                                    drop(running_guard);
                                    if rearm_paused
                                        && self.is_live(vgen)
                                        && !self.is_cancelled_for_peer(&peer, &id)
                                        && self.has_file(&peer, &id)
                                    {
                                        self.uploads.mark_paused_for_sign_in(peer, id);
                                        self.uploads.mark_start_waiting_needed();
                                        if !background {
                                            self.wake();
                                        }
                                    }
                                    return Err(err);
                                }
                            }
                        }
                        if already_complete {
                            // R61-P1-2: Preserve `PendingUpload` credentials while ANY unconfirmed
                            // durable tag-25 row still awaits Sync Loop 2.
                            if !self.uploads.is_confirmed_deleted(&id)
                                && inner.has_any_durable_pending_attachment_delete(&peer, &id)
                            {
                                if self.is_live(vgen) {
                                    self.uploads.clear_server_completed_for_peer(&peer, &id);
                                    self.uploads.clear_paused_for_sign_in(&peer, &id);
                                    self.remove_attachment_caches(&peer, &id);
                                    self.ui.uploads.update(|uploads| {
                                        uploads.retain(|u| !(u.peer == peer && u.id == id))
                                    });
                                    self.reconcile_waiting_upload_flags(inner);
                                }
                                drop(guard);
                                drop(running_guard);
                                return Ok(());
                            }
                            match inner.vault.forget_upload(&peer, &id).await {
                                Ok(()) => {
                                    if self.is_live(vgen) {
                                        self.uploads.clear_server_completed_for_peer(&peer, &id);
                                        self.uploads.clear_paused_for_sign_in(&peer, &id);
                                        self.remove_attachment_caches(&peer, &id);
                                        self.ui.uploads.update(|uploads| {
                                            uploads.retain(|u| !(u.peer == peer && u.id == id))
                                        });
                                        self.reconcile_waiting_upload_flags(inner);
                                    }
                                    drop(guard);
                                    drop(running_guard);
                                    return Ok(());
                                }
                                Err(e) => {
                                    let err = describe(&e);
                                    if self.is_live(vgen) && !self.is_cancelled_for_peer(&peer, &id)
                                    {
                                        self.show_upload(
                                            &peer,
                                            &pending,
                                            UploadState::Paused(err.clone()),
                                        );
                                    }
                                    drop(guard);
                                    drop(running_guard);
                                    if self.is_live(vgen) {
                                        self.uploads.set_restore_needed(true);
                                    }
                                    return Err(err);
                                }
                            }
                        }
                    }
                    (pending, expected_gen)
                }
                Ok(None) => {
                    if !self.is_live(vgen) || self.is_cancelled_for_peer(&peer, &id) {
                        return Ok(());
                    }
                    // R32-P3-2 + R33-P2-5 + R34-P2-1: Settle orphaned `UPLOAD_STATE_WAITING`
                    // checkpoints atomically, reconcile missing `STARTED`/`ANNOUNCED` checkpoints
                    // with full completion & safe dispatched cleanup, and prune zombie UI cards.
                    let cp = inner
                        .vault
                        .tracked_upload_checkpoints(Some(&peer))
                        .into_iter()
                        .find(|cp| cp.id.as_slice() == id.as_slice());
                    // R57-P2-7 + R58-P2-8: Treat `UPLOAD_STATE_WAITING` checkpoints and explicit
                    // `awaits_upload` outbox rows as waiting uploads, and treat unknown
                    // `upload_state` checkpoints as waiting ONLY when no exact non-waiting outbox
                    // row exists for `id` (avoiding stranding a non-waiting head behind
                    // `mark_peer_cancelled`).
                    let has_waiting_outbox = inner.contact(&peer).is_some_and(|c| {
                        c.state.outbox.iter().any(|o| {
                            !o.non_attachment
                                && o.awaits_upload
                                && o.attachment_id.as_slice() == id.as_slice()
                        })
                    });
                    // R60-P2-1: Detect both explicit and legacy empty-ID verified non-waiting
                    // outbox owners on `peer` consistently with `unlock` and `restore`.
                    let has_non_waiting_outbox = match Box::pin(
                        inner.has_same_peer_live_outbox_for_attachment(&peer, &[], &id),
                    )
                    .await
                    {
                        _ if !self.is_live(vgen) => return Ok(()),
                        Ok(has) => has,
                        Err(e) => {
                            let err = describe(&e);
                            if self.is_live(vgen) && !self.is_cancelled_for_peer(&peer, &id) {
                                self.uploads.set_restore_needed(true);
                                self.ui.uploads.update(|uploads| {
                                    if let Some(u) =
                                        uploads.iter_mut().find(|u| u.peer == peer && u.id == id)
                                    {
                                        u.state = UploadState::Paused(err.clone());
                                    }
                                });
                            }
                            return Err(err);
                        }
                    };
                    let cp_is_started_state = cp.as_ref().is_some_and(|cp| {
                        matches!(
                            cp.upload_state,
                            crate::vault::UPLOAD_STATE_STARTED
                                | crate::vault::UPLOAD_STATE_ANNOUNCED
                        )
                    });
                    let cp_is_waiting_state = cp
                        .as_ref()
                        .is_some_and(|cp| cp.upload_state == crate::vault::UPLOAD_STATE_WAITING);
                    let cp_is_unknown_state =
                        cp.as_ref().is_some() && !cp_is_started_state && !cp_is_waiting_state;
                    let is_waiting_only = !cp_is_started_state
                        && !has_non_waiting_outbox
                        && (cp_is_waiting_state || has_waiting_outbox || cp_is_unknown_state);
                    if cp_is_waiting_state && has_non_waiting_outbox {
                        match self
                            .settle_corrupt_waiting_upload_with_mode(
                                vgen,
                                inner,
                                &peer,
                                id,
                                CorruptWaitingSettleMode::TerminalWaitingWithNonWaitingSibling,
                            )
                            .await
                        {
                            Ok(settled) => {
                                drop(guard);
                                if settled && self.is_live(vgen) {
                                    self.wake();
                                }
                            }
                            Err(settle_err) => {
                                if self.is_live(vgen) && !self.is_cancelled_for_peer(&peer, &id) {
                                    self.ui.uploads.update(|uploads| {
                                        if let Some(u) = uploads
                                            .iter_mut()
                                            .find(|u| u.peer == peer && u.id == id)
                                        {
                                            u.state = UploadState::Paused(settle_err.clone());
                                        }
                                    });
                                }
                                return Err(settle_err);
                            }
                        }
                    } else if is_waiting_only {
                        match self
                            .settle_corrupt_waiting_upload_with_mode(
                                vgen,
                                inner,
                                &peer,
                                id,
                                CorruptWaitingSettleMode::Standalone,
                            )
                            .await
                        {
                            Ok(settled) => {
                                drop(guard);
                                if settled && self.is_live(vgen) {
                                    self.wake();
                                }
                            }
                            Err(settle_err) => {
                                if self.is_live(vgen) && !self.is_cancelled_for_peer(&peer, &id) {
                                    self.ui.uploads.update(|uploads| {
                                        if let Some(u) = uploads
                                            .iter_mut()
                                            .find(|u| u.peer == peer && u.id == id)
                                        {
                                            u.state = UploadState::Paused(settle_err.clone());
                                        }
                                    });
                                }
                                return Err(settle_err);
                            }
                        }
                    } else if cp.is_some() || has_non_waiting_outbox {
                        // R59-P2-7 + R60-P2-1 + R61-P1-1: When a stale waiting row coexists with a
                        // live non-waiting row OR a `STARTED`/`ANNOUNCED` checkpoint, settle ONLY
                        // the waiting row first without forgetting the shared checkpoint or
                        // peer-cancelling `id`; abort before non-waiting recovery if that
                        // transaction fails transiently.
                        let mut settled_waiting = false;
                        if has_waiting_outbox && (has_non_waiting_outbox || cp_is_started_state) {
                            match self
                                .settle_corrupt_waiting_upload_with_mode(
                                    vgen,
                                    inner,
                                    &peer,
                                    id,
                                    CorruptWaitingSettleMode::KeepSharedUploadForRecovery,
                                )
                                .await
                            {
                                Ok(settled) => {
                                    if !self.is_live(vgen) {
                                        return Ok(());
                                    }
                                    settled_waiting = settled;
                                }
                                Err(settle_err) => {
                                    if !self.is_live(vgen) {
                                        return Ok(());
                                    }
                                    self.uploads.set_restore_needed(true);
                                    if !self.is_cancelled_for_peer(&peer, &id) {
                                        self.ui.uploads.update(|uploads| {
                                            if let Some(u) = uploads
                                                .iter_mut()
                                                .find(|u| u.peer == peer && u.id == id)
                                            {
                                                u.state = UploadState::Paused(settle_err.clone());
                                            }
                                        });
                                    }
                                    return Err(settle_err);
                                }
                            }
                        }
                        let (completed, delete_job, forget_after_delete, mut wake) = self
                            .handle_missing_or_corrupt_started_resume_locked(
                                vgen,
                                inner,
                                &peer,
                                id,
                                cp,
                                "that upload is gone",
                            )
                            .await?;
                        wake |= settled_waiting;
                        drop(guard);
                        let mut needs_restore = false;
                        if let Some(mut job) = delete_job
                            && self.is_live(vgen)
                        {
                            // R44-P2-3: Route missing-PendingUpload recovery through
                            // `finish_server_delete_with_local_cleanup` so live-contact deletes run
                            // `drop_upload_for_target`, preserve IDB on `!res.note_gone_ok`, and
                            // clear durable tag 25 strictly after both succeed.
                            let attempted = if self.uploads.try_begin_server_delete(job.id) {
                                let _del_guard = scopeguard::guard(job.id, |del_id| {
                                    self.uploads.end_server_delete(&del_id);
                                });
                                Some(
                                    self.finish_server_delete_with_local_cleanup(
                                        vgen,
                                        &peer,
                                        &job,
                                        !background,
                                    )
                                    .await,
                                )
                            } else {
                                None
                            };
                            if self.is_live(vgen) {
                                match attempted {
                                    Some((res, local_res)) if res.confirmed => {
                                        let effective_forget_after =
                                            forget_after_delete || job.forget_after_delete;
                                        if (effective_forget_after
                                            && (local_res.is_err() || !res.note_gone_ok))
                                            || (!effective_forget_after
                                                && (res.deleted_on_server
                                                    || res.preserved_complete)
                                                && (local_res.is_err() || !res.note_gone_ok))
                                        {
                                            if prepare_confirmed_local_retry(
                                                &mut job, &res, &local_res,
                                            ) {
                                                if effective_forget_after
                                                    && !self.is_cancelled_for_peer(&peer, &id)
                                                {
                                                    needs_restore = true;
                                                }
                                                wake = true;
                                                self.requeue_or_detach_server_delete(
                                                    vgen, peer, job,
                                                )
                                                .await;
                                            } else {
                                                needs_restore = true;
                                                wake = true;
                                            }
                                        }
                                    }
                                    Some((res, _)) if forget_after_delete => {
                                        let had_refusals = !res.rejected_keys.is_empty()
                                            || !res.rejected_upload_tokens.is_empty();
                                        trim_server_delete_job_past_rejected(&mut job, &res);
                                        if self
                                            .contact_matches_target(vgen, &peer, job.target)
                                            .await
                                        {
                                            needs_restore = true;
                                            wake = true;
                                            if had_refusals {
                                                self.requeue_or_detach_server_delete(
                                                    vgen, peer, job,
                                                )
                                                .await;
                                            }
                                        } else if self.is_live(vgen)
                                            && let Some(detached) = job.into_detached()
                                        {
                                            self.uploads.insert_detached_server_delete(detached);
                                        }
                                    }
                                    None if forget_after_delete => {
                                        if self
                                            .contact_matches_target(vgen, &peer, job.target)
                                            .await
                                        {
                                            needs_restore = true;
                                            wake = true;
                                        } else if self.is_live(vgen)
                                            && let Some(detached) = job.into_detached()
                                        {
                                            self.uploads.insert_detached_server_delete(detached);
                                        }
                                    }
                                    Some((res, _)) => {
                                        trim_server_delete_job_past_rejected(&mut job, &res);
                                        self.requeue_or_detach_server_delete(vgen, peer, job).await;
                                    }
                                    None => {
                                        self.requeue_or_detach_server_delete(vgen, peer, job).await;
                                    }
                                }
                            }
                        }
                        drop(running_guard);
                        if needs_restore && self.is_live(vgen) {
                            self.uploads.set_restore_needed(true);
                        }
                        if wake && self.is_live(vgen) {
                            self.wake();
                        }
                        if completed {
                            return Ok(());
                        }
                    } else {
                        let has_live_ref = Box::pin(
                            inner.has_same_peer_live_outgoing_attachment_ref(&peer, &[], &id),
                        )
                        .await
                        .unwrap_or(true);
                        if !self.is_live(vgen) {
                            return Err("locked".into());
                        }
                        if has_live_ref {
                            self.uploads
                                .remove_file(&(peer, id, attachment_key_hash(&[])));
                        } else {
                            self.remove_attachment_caches(&peer, &id);
                        }
                        self.ui
                            .uploads
                            .update(|uploads| uploads.retain(|u| !(u.peer == peer && u.id == id)));
                        self.reconcile_waiting_upload_flags(inner);
                    }
                    return Err("that upload is gone".into());
                }
                Err(e) => {
                    let err = describe(&e);
                    if matches!(e, crate::vault::Error::Corrupt(_)) {
                        // R32-P3-2 + R33-P2-5 + R34-P2-1: Settle corrupt `UPLOAD_STATE_WAITING`
                        // uploads immediately, and reconcile corrupt `STARTED`/`ANNOUNCED` records
                        // with full completion checks and safe dispatched cleanup.
                        let cp = inner
                            .vault
                            .tracked_upload_checkpoints(Some(&peer))
                            .into_iter()
                            .find(|cp| cp.id.as_slice() == id.as_slice());
                        let has_waiting_outbox = inner.contact(&peer).is_some_and(|c| {
                            c.state.outbox.iter().any(|o| {
                                !o.non_attachment
                                    && o.awaits_upload
                                    && o.attachment_id.as_slice() == id.as_slice()
                            })
                        });
                        // R60-P2-1: Detect both explicit and legacy empty-ID verified non-waiting
                        // outbox owners on `peer` consistently with `unlock` and `restore`.
                        let has_non_waiting_outbox = match Box::pin(
                            inner.has_same_peer_live_outbox_for_attachment(&peer, &[], &id),
                        )
                        .await
                        {
                            _ if !self.is_live(vgen) => return Err("locked".into()),
                            Ok(has) => has,
                            Err(e) => {
                                let read_err = describe(&e);
                                if self.is_live(vgen) && !self.is_cancelled_for_peer(&peer, &id) {
                                    self.uploads.set_restore_needed(true);
                                    self.ui.uploads.update(|uploads| {
                                        if let Some(u) = uploads
                                            .iter_mut()
                                            .find(|u| u.peer == peer && u.id == id)
                                        {
                                            u.state = UploadState::Paused(read_err.clone());
                                        }
                                    });
                                }
                                return Err(read_err);
                            }
                        };
                        let cp_is_started_state = cp.as_ref().is_some_and(|cp| {
                            matches!(
                                cp.upload_state,
                                crate::vault::UPLOAD_STATE_STARTED
                                    | crate::vault::UPLOAD_STATE_ANNOUNCED
                            )
                        });
                        let cp_is_waiting_state = cp.as_ref().is_some_and(|cp| {
                            cp.upload_state == crate::vault::UPLOAD_STATE_WAITING
                        });
                        let cp_is_unknown_state =
                            cp.as_ref().is_some() && !cp_is_started_state && !cp_is_waiting_state;
                        let is_waiting_only = !cp_is_started_state
                            && !has_non_waiting_outbox
                            && (cp_is_waiting_state || has_waiting_outbox || cp_is_unknown_state);
                        if cp_is_waiting_state && has_non_waiting_outbox {
                            match self
                                .settle_corrupt_waiting_upload_with_mode(
                                    vgen,
                                    inner,
                                    &peer,
                                    id,
                                    CorruptWaitingSettleMode::TerminalWaitingWithNonWaitingSibling,
                                )
                                .await
                            {
                                Ok(settled) => {
                                    drop(guard);
                                    if settled && self.is_live(vgen) {
                                        self.wake();
                                    }
                                    return Err(err);
                                }
                                Err(settle_err) => {
                                    if self.is_live(vgen) && !self.is_cancelled_for_peer(&peer, &id)
                                    {
                                        self.ui.uploads.update(|uploads| {
                                            if let Some(u) = uploads
                                                .iter_mut()
                                                .find(|u| u.peer == peer && u.id == id)
                                            {
                                                u.state = UploadState::Paused(settle_err.clone());
                                            }
                                        });
                                    }
                                    return Err(settle_err);
                                }
                            }
                        }
                        if is_waiting_only {
                            match self
                                .settle_corrupt_waiting_upload_with_mode(
                                    vgen,
                                    inner,
                                    &peer,
                                    id,
                                    CorruptWaitingSettleMode::Standalone,
                                )
                                .await
                            {
                                Ok(settled) => {
                                    drop(guard);
                                    if settled && self.is_live(vgen) {
                                        self.wake();
                                    }
                                    return Err(err);
                                }
                                Err(settle_err) => {
                                    if self.is_live(vgen) && !self.is_cancelled_for_peer(&peer, &id)
                                    {
                                        self.ui.uploads.update(|uploads| {
                                            if let Some(u) = uploads
                                                .iter_mut()
                                                .find(|u| u.peer == peer && u.id == id)
                                            {
                                                u.state = UploadState::Paused(settle_err.clone());
                                            }
                                        });
                                    }
                                    return Err(settle_err);
                                }
                            }
                        }
                        let mut settled_waiting = false;
                        if has_waiting_outbox && (has_non_waiting_outbox || cp_is_started_state) {
                            match self
                                .settle_corrupt_waiting_upload_with_mode(
                                    vgen,
                                    inner,
                                    &peer,
                                    id,
                                    CorruptWaitingSettleMode::KeepSharedUploadForRecovery,
                                )
                                .await
                            {
                                Ok(settled) => {
                                    if !self.is_live(vgen) {
                                        return Err("locked".into());
                                    }
                                    settled_waiting = settled;
                                }
                                Err(settle_err) => {
                                    if !self.is_live(vgen) {
                                        return Err("locked".into());
                                    }
                                    self.uploads.set_restore_needed(true);
                                    if !self.is_cancelled_for_peer(&peer, &id) {
                                        self.ui.uploads.update(|uploads| {
                                            if let Some(u) = uploads
                                                .iter_mut()
                                                .find(|u| u.peer == peer && u.id == id)
                                            {
                                                u.state = UploadState::Paused(settle_err.clone());
                                            }
                                        });
                                    }
                                    return Err(settle_err);
                                }
                            }
                        }
                        let (completed, delete_job, forget_after_delete, mut wake) = self
                            .handle_missing_or_corrupt_started_resume_locked(
                                vgen, inner, &peer, id, cp, &err,
                            )
                            .await?;
                        wake |= settled_waiting;
                        drop(guard);
                        let mut needs_restore = false;
                        if let Some(mut job) = delete_job
                            && self.is_live(vgen)
                        {
                            // R44-P2-3: Route missing-PendingUpload recovery through
                            // `finish_server_delete_with_local_cleanup` so live-contact deletes run
                            // `drop_upload_for_target`, preserve IDB on `!res.note_gone_ok`, and
                            // clear durable tag 25 strictly after both succeed.
                            let attempted = if self.uploads.try_begin_server_delete(job.id) {
                                let _del_guard = scopeguard::guard(job.id, |del_id| {
                                    self.uploads.end_server_delete(&del_id);
                                });
                                Some(
                                    self.finish_server_delete_with_local_cleanup(
                                        vgen,
                                        &peer,
                                        &job,
                                        !background,
                                    )
                                    .await,
                                )
                            } else {
                                None
                            };
                            if self.is_live(vgen) {
                                match attempted {
                                    Some((res, local_res)) if res.confirmed => {
                                        let effective_forget_after =
                                            forget_after_delete || job.forget_after_delete;
                                        if (effective_forget_after
                                            && (local_res.is_err() || !res.note_gone_ok))
                                            || (!effective_forget_after
                                                && (res.deleted_on_server
                                                    || res.preserved_complete)
                                                && (local_res.is_err() || !res.note_gone_ok))
                                        {
                                            if prepare_confirmed_local_retry(
                                                &mut job, &res, &local_res,
                                            ) {
                                                if effective_forget_after
                                                    && !self.is_cancelled_for_peer(&peer, &id)
                                                {
                                                    needs_restore = true;
                                                }
                                                wake = true;
                                                self.requeue_or_detach_server_delete(
                                                    vgen, peer, job,
                                                )
                                                .await;
                                            } else {
                                                needs_restore = true;
                                                wake = true;
                                            }
                                        }
                                    }
                                    Some((res, _)) if forget_after_delete => {
                                        let had_refusals = !res.rejected_keys.is_empty()
                                            || !res.rejected_upload_tokens.is_empty();
                                        trim_server_delete_job_past_rejected(&mut job, &res);
                                        if self
                                            .contact_matches_target(vgen, &peer, job.target)
                                            .await
                                        {
                                            needs_restore = true;
                                            wake = true;
                                            if had_refusals {
                                                self.requeue_or_detach_server_delete(
                                                    vgen, peer, job,
                                                )
                                                .await;
                                            }
                                        } else if self.is_live(vgen)
                                            && let Some(detached) = job.into_detached()
                                        {
                                            self.uploads.insert_detached_server_delete(detached);
                                        }
                                    }
                                    None if forget_after_delete => {
                                        if self
                                            .contact_matches_target(vgen, &peer, job.target)
                                            .await
                                        {
                                            needs_restore = true;
                                            wake = true;
                                        } else if self.is_live(vgen)
                                            && let Some(detached) = job.into_detached()
                                        {
                                            self.uploads.insert_detached_server_delete(detached);
                                        }
                                    }
                                    Some((res, _)) => {
                                        trim_server_delete_job_past_rejected(&mut job, &res);
                                        self.requeue_or_detach_server_delete(vgen, peer, job).await;
                                    }
                                    None => {
                                        self.requeue_or_detach_server_delete(vgen, peer, job).await;
                                    }
                                }
                            }
                        }
                        drop(running_guard);
                        if needs_restore && self.is_live(vgen) {
                            self.uploads.set_restore_needed(true);
                        }
                        if wake && self.is_live(vgen) {
                            self.wake();
                        }
                        return if completed { Ok(()) } else { Err(err) };
                    }
                    // R32-P3-4 + R33-P2-2 + R33-P2-4 + R34-P2-2: On transient `vault.upload` read
                    // failures, store freshly picked files in isolated `pending_resume_files`,
                    // update the card UI, release `running_guard`, and ONLY AFTER releasing
                    // `running_guard` re-arm retry flags so concurrent `take_paused_for_sign_in`
                    // never skips an active `is_running(&id)` entry.
                    let mut rearm_waiting = false;
                    let mut rearm_paused = false;
                    if self.is_live(vgen) && !self.is_cancelled_for_peer(&peer, &id) {
                        if let Some(file) = file {
                            self.uploads.insert_pending_resume_file(peer, id, file);
                        }
                        self.ui.uploads.update(|uploads| {
                            if let Some(u) =
                                uploads.iter_mut().find(|u| u.peer == peer && u.id == id)
                            {
                                u.state = UploadState::Paused(err.clone());
                            }
                        });
                        let is_waiting = inner
                            .vault
                            .tracked_upload_checkpoints(Some(&peer))
                            .iter()
                            .any(|cp| {
                                cp.id.as_slice() == id.as_slice()
                                    && cp.upload_state == crate::vault::UPLOAD_STATE_WAITING
                            });
                        if is_waiting && self.has_file(&peer, &id) {
                            rearm_waiting = true;
                        } else if was_paused_for_sign_in && self.has_file(&peer, &id) {
                            rearm_paused = true;
                        } else if was_paused_for_sign_in {
                            self.reconcile_waiting_upload_flags(inner);
                        }
                    }
                    drop(guard);
                    drop(running_guard);
                    if self.is_live(vgen) && !self.is_cancelled_for_peer(&peer, &id) {
                        if rearm_waiting {
                            self.uploads.mark_start_waiting_needed();
                            if !background {
                                self.wake();
                            }
                        } else if rearm_paused && self.has_file(&peer, &id) {
                            self.uploads.mark_paused_for_sign_in(peer, id);
                            self.uploads.mark_start_waiting_needed();
                            if !background {
                                self.wake();
                            }
                        }
                    }
                    return Err(err);
                }
            }
        };
        // One that waited for a sign-in starts, its message in its place.
        if !pending.has_started_state() {
            let key = (peer, id, attachment_key_hash(&[]));
            let pending_file = self.uploads.take_pending_resume_file(&peer, &id);
            let file = file
                .or(pending_file)
                .or_else(|| self.uploads.get_file(&key));
            let Some(file) = file else {
                drop(running_guard);
                self.reconcile_waiting_upload_flags_async(vgen).await;
                return Err("choose the file again".into());
            };
            if !background {
                return self.start_waiting(peer, id, file).await;
            }
            return self
                .start_waiting_with_mode(peer, id, file, true)
                .await
                .map(|_| ());
        }
        // R24-P1-2: Validate upload metadata (`id`, `token`, `key`, `chunks`) BEFORE checking,
        // caching the file handle, or announcing so a malformed empty-token `UPLOAD_STATE_STARTED`
        // record with valid `prefix_hash` can never announce and flush a dead pointer to the peer.
        if let Err(e) = upload_of(&pending) {
            if self.is_live(vgen) && !self.is_cancelled_for_peer(&peer, &id) {
                self.show_upload(&peer, &pending, UploadState::Paused(e.clone()));
            }
            drop(running_guard);
            self.reconcile_waiting_upload_flags_async(vgen).await;
            return Err(e);
        }
        let cache_key = (peer, id, attachment_key_hash(&pending.key));
        let pending_file = self.uploads.take_pending_resume_file(&peer, &id);
        let file = file
            .or(pending_file)
            .or_else(|| self.uploads.get_file(&cache_key));
        let Some(file) = file else {
            drop(running_guard);
            self.reconcile_waiting_upload_flags_async(vgen).await;
            return Err("choose the file again".into());
        };
        let resume = match self.check(&peer, &pending, &file).await {
            Ok(resume) => resume,
            Err(e) => {
                // R35-P3-4 + R53-P2-2: If Resume was cancelled (globally or peer-scoped) or the
                // vault locked during `check()`, stop quietly without surfacing a spurious error
                // toast or resurrecting a zombie paused card.
                if !self.is_live(vgen) || self.is_cancelled_for_peer(&peer, &id) {
                    return Ok(());
                }
                // R30-P2-1: Evict the unreadable/changed cached handle so clicking Resume opens
                // `<input type="file">` instead of repeatedly retrying the invalidated handle.
                self.uploads.remove_attachment_files(&peer, &id);
                self.show_upload(&peer, &pending, UploadState::Paused(e.clone()));
                drop(running_guard);
                self.reconcile_waiting_upload_flags_async(vgen).await;
                return Err(e);
            }
        };
        // Cancelled while the file was checked: it is not sent.
        if !self.is_live(vgen) || self.is_cancelled_for_peer(&peer, &id) {
            return Ok(());
        }
        self.uploads.insert_file(cache_key, file.clone());
        let before_announce = pending.clone();
        let (pending, announced_flushed) = match self
            .announce_for_gen_with_flushed(&peer, pending, expected_gen)
            .await
        {
            Ok(AnnounceOutcome::Announced(pending, flushed)) => (*pending, flushed),
            Ok(AnnounceOutcome::AlreadySettled) => {
                drop(running_guard);
                self.reconcile_waiting_upload_flags_async(vgen).await;
                return Ok(());
            }
            Ok(AnnounceOutcome::NeedsCancelAllocation) => {
                drop(running_guard);
                if self.is_live(vgen) {
                    self.uploads.set_restore_needed(true);
                    self.wake();
                }
                self.reconcile_waiting_upload_flags_async(vgen).await;
                return Ok(());
            }
            Err(err) => {
                let msg = err.into_message();
                let should_rearm = was_paused_for_sign_in
                    && self.is_live(vgen)
                    && !self.is_cancelled_for_peer(&peer, &id)
                    && self.has_file(&peer, &id);
                if self.is_live(vgen) && !self.is_cancelled_for_peer(&peer, &id) {
                    self.show_upload(&peer, &before_announce, UploadState::Paused(msg.clone()));
                }
                drop(running_guard);
                if should_rearm {
                    // R34-P3-1 + R34-P2-2: Preserve `paused_for_sign_in` across pre-`put_chunk`
                    // transient IDB errors for both automatic and interactive Resume, armed only
                    // after `running_guard` drops.
                    if self.is_live(vgen)
                        && !self.is_cancelled_for_peer(&peer, &id)
                        && self.has_file(&peer, &id)
                    {
                        self.uploads.mark_paused_for_sign_in(peer, id);
                        self.uploads.mark_start_waiting_needed();
                        if !background {
                            self.wake();
                        }
                    }
                } else {
                    self.reconcile_waiting_upload_flags_async(vgen).await;
                }
                return Err(msg);
            }
        };
        // R12-P1-4 + R13-P2-1 + R26-P2-1 + R28-P3-2 + R35-P3-2: Flush before chunk upload when
        // `announce` did NOT already flush (`!announced_flushed`) and either
        // `before_announce.uploaded == 0` OR `waits_for_sign_in` was set. When probing auth for a
        // post-sign-in batch, release `AuthProbe::Proven` immediately on the first authenticated
        // `PushV2` (`origin_auth_epoch` advance) while still finishing `flush_with_mode` to
        // preserve announcement ordering for this upload.
        let mut probe = probe;
        if !announced_flushed
            && (before_announce.uploaded == 0 || self.queue.waits_for_sign_in(&peer))
            && self.is_live(vgen)
            && !self.is_cancelled_for_peer(&peer, &id)
        {
            let flush_res = if let Some(tx) = probe.take() {
                use futures_util::future::{Either, select};
                let mut auth_rx = self.startup.wait_origin_auth_proven();
                let mut tx = Some(tx);
                let mut flush_fut = Box::pin(self.flush_with_mode(&peer, background));
                let res = match select(&mut flush_fut, &mut auth_rx).await {
                    Either::Left((res, _)) => res,
                    Either::Right((Ok(()), _)) => {
                        if let Some(tx) = tx.take() {
                            let _ = tx.send(AuthProbe::Proven);
                        }
                        flush_fut.await
                    }
                    Either::Right((Err(_), _)) => flush_fut.await,
                };
                if let Some(tx) = tx {
                    probe = Some(tx);
                }
                res
            } else {
                self.flush_with_mode(&peer, background).await
            };
            if let Err(e) = flush_res
                && self.is_live(vgen)
            {
                self.ui.link.set(Link::Offline(e));
            }
        }
        // R34-P2-2: Transfer single-flight `running` ownership cleanly to `run_upload_with_mode`
        // (no double `stop_running` when returning) and pass `was_paused_for_sign_in` (`R34-P3-1`).
        let _ = scopeguard::ScopeGuard::into_inner(running_guard);
        self.run_upload_with_mode(
            peer,
            pending,
            file,
            resume,
            background,
            was_paused_for_sign_in,
            probe,
        )
        .await
    }

    /// Settle the local vault/outbox state for a cancelled upload under held `peer_flush_lock` and
    /// `Engine::inner`, returning deferred server-delete jobs and whether the peer outbox should
    /// flush afterward (`R15-P2-7`, `R15-P2-8`, `R16-P2-7`, `R16-P2-8`, `R16-P2-9`).
    pub(super) async fn settle_cancelled_upload_locked(
        &self,
        vgen: u64,
        inner: &mut Inner<V>,
        peer: &PublicKey,
        id: [u8; 16],
    ) -> Result<(Vec<ServerDeleteJob>, bool), String> {
        // R40-P2-8: If a cancel-after-promote rollback is pending for `id` (matching either the
        // pre-promotion `waiting_id` or the promoted `pending.id`), execute the atomic rollback
        // right here instead of falling through to `vault.upload(peer, &waiting_id) == Ok(None)`
        // and falsely reporting `Ok(())` on continued storage failure.
        if let Some((rb_idx, cancel_rb)) = self
            .uploads
            .find_pending_cancel_rollback_by_upload_id(peer, &id)
        {
            let gen_matches = inner
                .contacts
                .iter()
                .any(|c| c.peer == *peer && c.state.conversation_gen == cancel_rb.conversation_gen);
            if !gen_matches {
                self.uploads.remove_pending_cancel_rollback(peer, rb_idx);
            } else {
                let failed_changes = [(rb_idx, cancel_rb.failed_entry.clone())];
                let credentials_retained = inner
                    .with_contact_tx(peer, async |inner| {
                        let contact = inner
                            .contact(peer)
                            .ok_or_else(|| "no such chat".to_string())?;
                        // R49-P2-3: Remove ONLY the single promoted attachment row at `rb_idx`
                        // (never wiping colliding siblings sharing `rb_idx`), and preserve
                        // `OutgoingRecord` whenever another outbox row still shares `rb_idx`.
                        let remove_pos = contact
                            .state
                            .outbox
                            .iter()
                            .position(|o| {
                                o.history_index == rb_idx
                                    && !o.non_attachment
                                    && !o.dispatched
                                    && !cancel_rb.pending.id.is_empty()
                                    && o.attachment_id == cancel_rb.pending.id
                            })
                            .or_else(|| {
                                cancel_rb.waiting_id.and_then(|wid| {
                                    contact.state.outbox.iter().position(|o| {
                                        o.history_index == rb_idx
                                            && !o.non_attachment
                                            && !o.dispatched
                                            && o.attachment_id.as_slice() == wid.as_slice()
                                    })
                                })
                            })
                            .or_else(|| {
                                contact.state.outbox.iter().position(|o| {
                                    o.history_index == rb_idx
                                        && !o.non_attachment
                                        && !o.dispatched
                                        && if o.awaits_upload {
                                            o.attachment_id.is_empty()
                                        } else {
                                            o.attachment_id.len() != 16
                                        }
                                })
                            });
                        if let Some(pos) = remove_pos {
                            contact.state.outbox.remove(pos);
                        }
                        let has_remaining_at_idx = contact
                            .state
                            .outbox
                            .iter()
                            .any(|o| o.history_index == rb_idx);
                        let outbox_deletes: Vec<(
                            PublicKey,
                            u64,
                            Option<crate::vault::OutgoingRecord>,
                        )> = if has_remaining_at_idx {
                            Vec::new()
                        } else {
                            vec![(*peer, rb_idx, None)]
                        };
                        let saved_pending_deletes = inner.state.pending_attachment_deletes.clone();
                        let mut credentials_retained = true;
                        if cancel_rb.pending.has_started_state()
                            && let Ok(att_id) =
                                <[u8; 16]>::try_from(cancel_rb.pending.id.as_slice())
                        {
                            credentials_retained = inner
                                .stage_pending_attachment_delete_with_token(
                                    peer,
                                    att_id,
                                    cancel_rb.pending.key.clone(),
                                    Some(cancel_rb.pending.token.clone()),
                                    None,
                                );
                        }
                        let save_res = if credentials_retained {
                            inner
                                .promote_upload_with(
                                    peer,
                                    &cancel_rb.pending.id,
                                    None,
                                    &records(peer, &failed_changes),
                                    &outbox_deletes,
                                )
                                .await
                        } else {
                            inner
                                .save_with(&records(peer, &failed_changes), &outbox_deletes)
                                .await
                        };
                        if let Err(e) = save_res {
                            inner.state.pending_attachment_deletes = saved_pending_deletes;
                            return Err(describe(&e));
                        }
                        Ok(credentials_retained)
                    })
                    .await?;
                if !self.is_live(vgen) {
                    return Err("locked".into());
                }
                self.uploads.remove_pending_cancel_rollback(peer, rb_idx);
                if let Some(waiting_id) = cancel_rb.waiting_id {
                    self.uploads.remove_pending_cancel(peer, &waiting_id);
                }
                if let Ok(promoted_id) = <[u8; 16]>::try_from(cancel_rb.pending.id.as_slice()) {
                    if cancel_rb.pending.has_started_state() {
                        self.uploads.mark_cancelled(promoted_id);
                        self.uploads.clear_server_completed(&promoted_id);
                    } else {
                        self.uploads.mark_peer_cancelled(*peer, promoted_id);
                        self.uploads
                            .clear_server_completed_for_peer(peer, &promoted_id);
                    }
                    self.uploads.clear_paused_for_sign_in(peer, &promoted_id);
                    self.uploads.remove_pending_cancel(peer, &promoted_id);
                    self.ui.uploads.update(|uploads| {
                        if cancel_rb.pending.has_started_state() {
                            uploads.retain(|u| u.id != promoted_id);
                        } else {
                            uploads.retain(|u| !(u.peer == *peer && u.id == promoted_id));
                        }
                    });
                }
                self.release_if_unheld(inner, peer, rb_idx);
                self.show_changes_or_new(inner, peer, &failed_changes);
                let mut jobs = Vec::new();
                if let Ok(mut job) = ServerDeleteJob::for_cancelled_pending(
                    inner.server.clone(),
                    &cancel_rb.pending,
                    DeleteJobTarget::LiveContact(cancel_rb.conversation_gen),
                ) {
                    if !credentials_retained {
                        job.forget_after_delete = true;
                    }
                    jobs.push(job);
                }
                return Ok((jobs, true));
            }
        }
        // R15-P2-7 + R21-P2-7 + R22-P2-9: Route `Error::Corrupt` AND malformed started
        // `PendingUpload` records (including `UPLOAD_STATE_STARTED` / `UPLOAD_STATE_ANNOUNCED`
        // rows whose upload token was emptied or corrupted so `upload_of` fails) into the
        // recovery path below while retaining any valid 32-byte `pending.key` as a delete-key
        // fallback (even for unannounced `STARTED` uploads that have no history row yet).
        let mut malformed_pending = false;
        // R45-P3-4: Store recovered delete key in `Zeroizing` from the initial copy so storage
        // errors across subsequent awaits wipe the 32-byte key on drop.
        let mut malformed_delete_key: Option<(String, Zeroizing<[u8; attachment::KEY_LENGTH]>)> =
            None;
        let mut malformed_upload_token: Option<(
            String,
            Zeroizing<[u8; session::attachment::TOKEN_LENGTH]>,
        )> = None;
        let pending = match inner.vault.upload(peer, &id).await {
            _ if !self.is_live(vgen) => return Err("locked".into()),
            Ok(Some(pending)) if pending.has_started_state() && upload_of(&pending).is_err() => {
                malformed_pending = true;
                if let Some(key) = copy_zeroizing_array::<{ attachment::KEY_LENGTH }>(&pending.key)
                {
                    malformed_delete_key = Some((pending.name.clone(), key));
                }
                if let Some(tok) =
                    copy_zeroizing_array::<{ session::attachment::TOKEN_LENGTH }>(&pending.token)
                {
                    malformed_upload_token = Some((pending.name.clone(), tok));
                }
                None
            }
            Ok(pending) => pending,
            Err(crate::vault::Error::Corrupt(_)) => None,
            Err(e) => return Err(describe(&e)),
        };
        // One that waited for a sign-in never went: its message fails only if that outbox entry
        // still unambiguously awaits THIS waiting upload (a stale unstarted record left behind
        // after `start_waiting` promoted the message or reused the slot must only be forgotten,
        // without failing the active message or releasing its `ui.held` slot, `R42-P2-8`,
        // `R42-P3-2`).
        if let Some(waiting) = pending
            .as_ref()
            .filter(|pending| !pending.has_started_state())
        {
            let owns_slot = match inner
                .waiting_slot_matches_upload_with(peer, waiting, &id, |cid| {
                    self.uploads.has_file_or_pending_cancel_file(peer, cid)
                })
                .await
            {
                _ if !self.is_live(vgen) => return Err("locked".into()),
                Ok(
                    super::WaitingSlotMatch::Promotable(_)
                    | super::WaitingSlotMatch::Unpromotable(_),
                ) => true,
                Ok(super::WaitingSlotMatch::NotOwned) => false,
                Err(e) => return Err(describe(&e)),
            };
            if owns_slot {
                // R32-P2-2 + R32-P2-3: Atomically settle the outbox item, overwrite any corrupt
                // placeholder row, and forget the waiting upload in one vault transaction.
                let _ = self
                    .fail_waiting_outbox_and_forget_upload(
                        vgen,
                        inner,
                        peer,
                        waiting.history_index,
                        &id,
                    )
                    .await?;
            } else {
                if !self.slot_still_held(inner, peer, waiting.history_index) {
                    self.release(peer, waiting.history_index);
                }
                inner
                    .vault
                    .forget_upload(peer, &id)
                    .await
                    .map_err(|e| describe(&e))?;
            }
            if !self.is_live(vgen) {
                return Err("locked".into());
            }
            // R63-P2-1: When settling a confirmed `UPLOAD_STATE_WAITING` record while `peer`
            // holds a surviving live non-waiting/delivered sibling sharing `id`, clear any
            // upfront peer-cancel marker so `flush` is never wedged on the surviving sibling.
            let has_same_peer_live =
                Box::pin(inner.has_same_peer_live_outgoing_attachment_ref(peer, &[], &id))
                    .await
                    .unwrap_or(true);
            if !self.is_live(vgen) {
                return Err("locked".into());
            }
            if has_same_peer_live {
                self.uploads.clear_peer_cancelled(peer, &id);
                self.ui.uploads.update(|uploads| {
                    uploads.retain(|u| {
                        !(u.peer == *peer
                            && u.id == id
                            && u.waiting_history_index == Some(waiting.history_index))
                    });
                });
            }
            return Ok((Vec::new(), owns_slot || has_same_peer_live));
        }
        let Some(pending) = pending else {
            // R14-P2-3: Even if the separate `PendingUpload` record is missing or corrupt,
            // clean up any orphaned tracked upload checkpoint and its un-dispatched outbox
            // head so subsequent messages to `peer` are never permanently wedged.
            let orphan_cp = inner
                .vault
                .tracked_upload_checkpoints(Some(peer))
                .into_iter()
                .find(|cp| cp.id.as_slice() == id.as_slice());
            let Some(cp) = orphan_cp else {
                // R15-P2-8 + R16-P2-8 + R17-P2-6: If `run_upload` finished `forget_upload` while
                // Cancel was waiting for `self.inner`, neither `PendingUpload` nor its checkpoint
                // remains, yet the completed file may still be downloadable on the server. Locate
                // its outgoing pointer in history (scanning around unrelated corrupt rows) or a
                // surviving unsealed `OutgoingRecord`, fail any un-dispatched outbox item, and
                // schedule `DeleteCompleted` using its delete key.
                let mut delete_jobs = Vec::new();
                let mut should_flush = false;
                let mut outbox_match = inner.contact(peer).and_then(|c| {
                    // R62-P1-6: Prefer non-waiting rows (`!o.dispatched` first, then `o.dispatched`)
                    // ahead of `o.awaits_upload` so a stale waiting row never hijacks post-forget
                    // started/delivered attachment cancellation.
                    c.state
                        .outbox
                        .iter()
                        .find(|o| {
                            !o.non_attachment
                                && !o.awaits_upload
                                && o.attachment_id.as_slice() == id.as_slice()
                                && !o.dispatched
                        })
                        .or_else(|| {
                            c.state.outbox.iter().find(|o| {
                                !o.non_attachment
                                    && !o.awaits_upload
                                    && o.attachment_id.as_slice() == id.as_slice()
                            })
                        })
                        .or_else(|| {
                            c.state.outbox.iter().find(|o| {
                                !o.non_attachment
                                    && o.attachment_id.as_slice() == id.as_slice()
                                    && !o.dispatched
                            })
                        })
                        .or_else(|| {
                            c.state.outbox.iter().find(|o| {
                                !o.non_attachment && o.attachment_id.as_slice() == id.as_slice()
                            })
                        })
                        .map(|o| (o.history_index, o.dispatched, o.sealed, o.awaits_upload))
                });
                let hint_idx = outbox_match.map(|(idx, _, _, _)| idx);
                let mut hist_hint = hint_idx;
                // R58-P1-3 + R62-P1-6: Classify an unstarted `awaits_upload` outbox row BEFORE
                // scanning history or harvesting unsealed outgoing keys ONLY when `id` has NOT
                // already been promoted to global cancellation (e.g. a started/server-completed
                // upload raced `forget_upload` while waiting for `peer_flush_lock`), so cancelling
                // a waiting-only upload with missing checkpoint (`R58-P1-3`) never deletes an older
                // `Delivery::Sent` attachment sharing `id`, while a raced started/completed upload
                // coexisting with a stale `awaits_upload` row still schedules `DeleteCompleted`.
                let mut for_waiting_upload = !malformed_pending
                    && !self.uploads.is_cancelled(&id)
                    && matches!(outbox_match, Some((_, _, _, true)));
                if !for_waiting_upload {
                    match inner
                        .find_attachment_entry(peer, hint_idx, &id, Some(true))
                        .await
                    {
                        _ if !self.is_live(vgen) => return Err("locked".into()),
                        Ok(Some((idx, entry))) => {
                            let entry = crate::vault::ZeroizingHistoryEntry::new(entry);
                            hist_hint = Some(idx);
                            if outbox_match.is_none()
                                && let Some(entry_ref) = entry.as_ref()
                            {
                                match inner
                                    .find_outbox_match_for_found_entry(
                                        peer, idx, &id, entry_ref, false,
                                    )
                                    .await
                                {
                                    _ if !self.is_live(vgen) => return Err("locked".into()),
                                    Ok(m) => {
                                        outbox_match = m.map(|o| {
                                            (
                                                o.history_index,
                                                o.dispatched,
                                                o.sealed,
                                                o.awaits_upload,
                                            )
                                        });
                                        for_waiting_upload = !malformed_pending
                                            && !self.uploads.is_cancelled(&id)
                                            && matches!(outbox_match, Some((_, _, _, true)));
                                    }
                                    Err(e) => return Err(describe(&e)),
                                }
                            }
                            let target = inner.delete_job_target(peer);
                            if !for_waiting_upload
                                && let Some(entry_ref) = entry.as_ref()
                                && !entry_ref.gone
                                && let Some(Kind::Attachment(ptr)) =
                                    entry_ref.content.as_ref().and_then(|c| c.kind.as_ref())
                                && let Ok(key) = <[u8; 32]>::try_from(ptr.key.as_slice())
                            {
                                delete_jobs.push(ServerDeleteJob {
                                    server: inner.server.clone(),
                                    id,
                                    history_index: Some(idx),
                                    target,
                                    name: ptr.name.clone(),
                                    kind: ServerDeleteKind::DeleteCompleted(key.into()),
                                    fallback_delete_keys: Vec::new(),
                                    fallback_upload_tokens: Vec::new(),
                                    pre_rejected_keys: Vec::new(),
                                    pre_rejected_upload_tokens: Vec::new(),
                                    forget_after_delete: false,
                                    preserve_waiting_id: false,
                                });
                            }
                        }
                        Ok(_) | Err(crate::vault::Error::Corrupt(_)) => {}
                        Err(e) => return Err(describe(&e)),
                    }
                }
                let target = inner.delete_job_target(peer);
                // R50-P2-6 + R58-P1-3: Harvest 32-byte delete keys from ALL matching unsealed
                // `OutgoingRecord`s (never shadowed by an earlier sealed colliding sibling) BEFORE
                // outbox settlement deletes `OutgoingRecord`, skipping positively waiting uploads.
                if !for_waiting_upload {
                    match inner
                        .harvest_unsealed_outgoing_delete_keys(peer, &id, hist_hint, None)
                        .await
                    {
                        _ if !self.is_live(vgen) => return Err("locked".into()),
                        Ok(found) => {
                            for item in found {
                                if let Some(job) = delete_jobs.first_mut() {
                                    if !matches!(&job.kind, ServerDeleteKind::DeleteCompleted(pk) if pk.as_slice() == item.key.as_slice())
                                    {
                                        push_unique_delete_key(
                                            &mut job.fallback_delete_keys,
                                            item.key,
                                        );
                                    }
                                } else {
                                    delete_jobs.push(ServerDeleteJob {
                                        server: inner.server.clone(),
                                        id,
                                        history_index: Some(item.history_index),
                                        target,
                                        name: item.name,
                                        kind: ServerDeleteKind::DeleteCompleted(item.key),
                                        fallback_delete_keys: Vec::new(),
                                        fallback_upload_tokens: Vec::new(),
                                        pre_rejected_keys: Vec::new(),
                                        pre_rejected_upload_tokens: Vec::new(),
                                        forget_after_delete: false,
                                        preserve_waiting_id: false,
                                    });
                                }
                            }
                        }
                        Err(e) => return Err(describe(&e)),
                    }
                }
                if let Some((name, key)) = malformed_delete_key.take() {
                    if let Some(job) = delete_jobs.first_mut() {
                        if !matches!(&job.kind, ServerDeleteKind::DeleteCompleted(pk) if pk.as_slice() == key.as_slice())
                        {
                            push_unique_delete_key(&mut job.fallback_delete_keys, key);
                        }
                    } else {
                        delete_jobs.push(ServerDeleteJob {
                            server: inner.server.clone(),
                            id,
                            history_index: outbox_match.map(|(idx, _, _, _)| idx),
                            target,
                            name,
                            kind: ServerDeleteKind::DeleteCompleted(key),
                            fallback_delete_keys: Vec::new(),
                            fallback_upload_tokens: Vec::new(),
                            pre_rejected_keys: Vec::new(),
                            pre_rejected_upload_tokens: Vec::new(),
                            forget_after_delete: false,
                            preserve_waiting_id: false,
                        });
                    }
                }
                let malformed_tok_slice = malformed_upload_token.as_ref().map(|(_, t)| t.clone());
                if let Some((tok_name, tok)) = malformed_upload_token.take() {
                    if let Some(job) = delete_jobs.first_mut() {
                        if let ServerDeleteKind::DeleteCompleted(primary_key) = std::mem::replace(
                            &mut job.kind,
                            ServerDeleteKind::CancelUploadToken(upload_for_cancel_token(id, tok)),
                        ) {
                            let mut fb = vec![primary_key];
                            for k in std::mem::take(&mut job.fallback_delete_keys) {
                                push_unique_delete_key(&mut fb, k);
                            }
                            job.fallback_delete_keys = fb;
                        }
                    } else {
                        delete_jobs.push(ServerDeleteJob {
                            server: inner.server.clone(),
                            id,
                            history_index: outbox_match.map(|(idx, _, _, _)| idx),
                            target,
                            name: tok_name,
                            kind: ServerDeleteKind::CancelUploadToken(upload_for_cancel_token(
                                id, tok,
                            )),
                            fallback_delete_keys: Vec::new(),
                            fallback_upload_tokens: Vec::new(),
                            pre_rejected_keys: Vec::new(),
                            pre_rejected_upload_tokens: Vec::new(),
                            forget_after_delete: false,
                            preserve_waiting_id: false,
                        });
                    }
                }
                let recovered_ptr = delete_jobs.first().and_then(|job| {
                    let key_opt = match &job.kind {
                        ServerDeleteKind::DeleteCompleted(key) => Some(key),
                        ServerDeleteKind::CancelUploadToken(_) => job.fallback_delete_keys.first(),
                        _ => None,
                    };
                    key_opt.map(|key| AttachmentPointer {
                        id: id.to_vec(),
                        key: key.to_vec(),
                        size: 0,
                        name: job.name.clone(),
                        mime: String::new(),
                        expires: 0,
                    })
                });
                let extra_delete_keys: Vec<Zeroizing<[u8; attachment::KEY_LENGTH]>> = delete_jobs
                    .first()
                    .map(|j| j.fallback_delete_keys.clone())
                    .unwrap_or_default();
                let mut forgot_upload = false;
                let mut preserve_upload = false;
                let waiting_only_orphan = !malformed_pending
                    && delete_jobs.is_empty()
                    && outbox_match.is_some_and(|(_, _, _, awaits)| awaits);
                if !waiting_only_orphan
                    && (!delete_jobs.is_empty() || malformed_pending || outbox_match.is_some())
                {
                    self.uploads.mark_cancelled(id);
                    self.uploads.clear_server_completed(&id);
                    self.ui
                        .uploads
                        .update(|uploads| uploads.retain(|u| u.id != id));
                }
                if let Some((idx, dispatched, _, awaits_upload)) = outbox_match {
                    if !dispatched {
                        // R40-P2-3 + R42-P2-11 + R45-P2-13 + R63-P2-5: Atomically heal
                        // `entry.ptr.key` from `recovered_ptr`, stage durable tag 25 (including
                        // any valid `upload_token`), remove outbox, delete `OutgoingRecord`, and
                        // (when `malformed_pending` AND every credential fit in tag 25) forget the
                        // upload in ONE transaction. When `awaits_upload` is `true`, pass
                        // `forget_upload = false` and `recovered_pointer = None` so
                        // `malformed_pending` is never erased before durable tag-25 staging below
                        // and the started key is never written onto a waiting placeholder.
                        let (_, actually_forgot) = self
                            .fail_outbox_with_upload_forget_with_opts(
                                vgen,
                                inner,
                                peer,
                                idx,
                                &id,
                                false,
                                malformed_pending && !awaits_upload,
                                awaits_upload,
                                if awaits_upload {
                                    None
                                } else {
                                    recovered_ptr.clone()
                                },
                                false,
                                malformed_tok_slice
                                    .as_deref()
                                    .map(<[u8; session::attachment::TOKEN_LENGTH]>::as_slice),
                                &extra_delete_keys,
                                FailOutboxStageOpts {
                                    // R59-P3-1: `recovered_ptr` was reconstructed purely from a
                                    // delete key with fabricated `size: 0, mime: ""`, so mark it
                                    // synthetic when missing history falls back to it.
                                    recovered_pointer_is_synthetic: true,
                                    ..Default::default()
                                },
                            )
                            .await?;
                        forgot_upload = actually_forgot;
                        if malformed_pending && !awaits_upload && !actually_forgot {
                            preserve_upload = true;
                        }
                    }
                    should_flush = true;
                }
                let pending_stage = delete_jobs.first().and_then(|job| match &job.kind {
                    ServerDeleteKind::DeleteCompleted(key) => {
                        let mut keys = vec![key.to_vec()];
                        for fb in &job.fallback_delete_keys {
                            keys.push(fb.to_vec());
                        }
                        Some((keys, None, job.history_index))
                    }
                    ServerDeleteKind::CancelUploadToken(upload) => {
                        let keys: Vec<Vec<u8>> = job
                            .fallback_delete_keys
                            .iter()
                            .map(|fb| fb.to_vec())
                            .collect();
                        Some((keys, Some(upload.token().to_vec()), job.history_index))
                    }
                    _ => None,
                });
                if malformed_pending && !forgot_upload && !preserve_upload {
                    let saved_pending_deletes = inner.state.pending_attachment_deletes.clone();
                    let mut all_retained = true;
                    if let Some((keys, tok, h_idx)) = pending_stage {
                        if keys.is_empty() {
                            if let Some(tok) = tok {
                                all_retained &= inner.stage_pending_attachment_delete_with_token(
                                    peer,
                                    id,
                                    Vec::new(),
                                    Some(tok),
                                    h_idx,
                                );
                            }
                        } else {
                            let mut tok_once = tok;
                            for key in keys {
                                all_retained &= inner.stage_pending_attachment_delete_with_token(
                                    peer,
                                    id,
                                    key,
                                    tok_once.take(),
                                    h_idx,
                                );
                            }
                        }
                    }
                    let save_res = if all_retained {
                        inner.promote_upload_with(peer, &id, None, &[], &[]).await
                    } else {
                        preserve_upload = true;
                        if inner.state.pending_attachment_deletes != saved_pending_deletes {
                            inner.save_state().await
                        } else {
                            Ok(())
                        }
                    };
                    if let Err(e) = save_res {
                        inner.state.pending_attachment_deletes = saved_pending_deletes;
                        return Err(describe(&e));
                    }
                    if !self.is_live(vgen) {
                        return Err("locked".into());
                    }
                } else if let Some((keys, tok, h_idx)) = pending_stage {
                    let saved_pending_deletes = inner.state.pending_attachment_deletes.clone();
                    if keys.is_empty() {
                        if let Some(tok) = tok {
                            let _ = inner.stage_pending_attachment_delete_with_token(
                                peer,
                                id,
                                Vec::new(),
                                Some(tok),
                                h_idx,
                            );
                        }
                    } else {
                        let mut tok_once = tok;
                        for key in keys {
                            let _ = inner.stage_pending_attachment_delete_with_token(
                                peer,
                                id,
                                key,
                                tok_once.take(),
                                h_idx,
                            );
                        }
                    }
                    if inner.state.pending_attachment_deletes != saved_pending_deletes
                        && let Err(e) = inner.save_state().await
                    {
                        inner.state.pending_attachment_deletes = saved_pending_deletes;
                        return Err(describe(&e));
                    }
                    if !self.is_live(vgen) {
                        return Err("locked".into());
                    }
                }
                if preserve_upload {
                    for job in &mut delete_jobs {
                        job.forget_after_delete = true;
                    }
                }
                return Ok((delete_jobs, should_flush));
            };
            // R16-P2-7 + R16-P2-8 + R17-P2-6 + R41-P2-3: Match `WAITING` / `ANNOUNCED` checkpoints
            // at every valid index (including index `0`, verifying slot content for empty-ID
            // `ANNOUNCED` outbox rows) and resolve the outgoing pointer delete key from history or
            // a surviving unsealed `OutgoingRecord` so already-uploaded R2 chunks are deleted via
            // `DeleteCompleted` even when `PendingUpload` or history is corrupt.
            let mut outbox_match = match inner
                .find_outbox_match_for_checkpoint_with(peer, &cp, &id, |cid| {
                    self.uploads.has_file_or_pending_cancel_file(peer, cid)
                })
                .await
            {
                _ if !self.is_live(vgen) => return Err("locked".into()),
                Ok(m) => m.map(|o| (o.history_index, o.dispatched, o.sealed, o.awaits_upload)),
                Err(e) => return Err(describe(&e)),
            };
            let cp_is_started = matches!(
                cp.upload_state,
                crate::vault::UPLOAD_STATE_STARTED | crate::vault::UPLOAD_STATE_ANNOUNCED
            );
            // R57-P2-6 + R57-P2-7 + R58-P2-8 + R61-P1-1: Treat `UPLOAD_STATE_WAITING` checkpoints
            // as waiting uploads, and for non-started unknown checkpoints treat explicit
            // `awaits_upload == true` (or missing non-waiting outbox) as waiting; NEVER let a
            // stale waiting outbox row reclassify a positively started `STARTED`/`ANNOUNCED`
            // checkpoint as waiting.
            let mut for_waiting_upload = cp.upload_state == crate::vault::UPLOAD_STATE_WAITING
                || (!cp_is_started
                    && (matches!(outbox_match, Some((_, _, _, true)))
                        || !matches!(outbox_match, Some((_, _, _, false)))));
            let hint_idx = (cp.upload_state == crate::vault::UPLOAD_STATE_ANNOUNCED)
                .then_some(cp.history_index)
                .or_else(|| outbox_match.map(|(idx, _, _, _)| idx));
            let mut delete_jobs = Vec::new();
            let mut hist_hint = hint_idx;
            // R57-P2-6 + R57-P2-7: When positively identified as a never-started waiting upload
            // (non-started checkpoint or `awaits_upload == true` outbox match), settle locally
            // without harvesting delete keys from history or unsealed records (preventing a
            // colliding client waiting ID from borrowing an older sent attachment's relay key).
            if !for_waiting_upload {
                match inner
                    .find_attachment_entry(peer, hint_idx, &id, Some(true))
                    .await
                {
                    _ if !self.is_live(vgen) => return Err("locked".into()),
                    Ok(Some((idx, entry))) => {
                        let entry = crate::vault::ZeroizingHistoryEntry::new(entry);
                        hist_hint = Some(idx);
                        if outbox_match.is_none()
                            && let Some(entry_ref) = entry.as_ref()
                        {
                            match inner
                                .find_outbox_match_for_found_entry(peer, idx, &id, entry_ref, false)
                                .await
                            {
                                _ if !self.is_live(vgen) => return Err("locked".into()),
                                Ok(m) => {
                                    outbox_match = m.map(|o| {
                                        (o.history_index, o.dispatched, o.sealed, o.awaits_upload)
                                    });
                                    if matches!(outbox_match, Some((_, _, _, true))) {
                                        for_waiting_upload = true;
                                    }
                                }
                                Err(e) => return Err(describe(&e)),
                            }
                        }
                        let target = inner.delete_job_target(peer);
                        if !for_waiting_upload
                            && let Some(entry_ref) = entry.as_ref()
                            && !entry_ref.gone
                            && let Some(Kind::Attachment(ptr)) =
                                entry_ref.content.as_ref().and_then(|c| c.kind.as_ref())
                            && let Ok(key) = <[u8; 32]>::try_from(ptr.key.as_slice())
                        {
                            delete_jobs.push(ServerDeleteJob {
                                server: inner.server.clone(),
                                id,
                                history_index: Some(idx),
                                target,
                                name: ptr.name.clone(),
                                kind: ServerDeleteKind::DeleteCompleted(key.into()),
                                fallback_delete_keys: Vec::new(),
                                fallback_upload_tokens: Vec::new(),
                                pre_rejected_keys: Vec::new(),
                                pre_rejected_upload_tokens: Vec::new(),
                                forget_after_delete: false,
                                preserve_waiting_id: false,
                            });
                        }
                    }
                    Ok(_) | Err(crate::vault::Error::Corrupt(_)) => {}
                    Err(e) => return Err(describe(&e)),
                }
            }
            let target = inner.delete_job_target(peer);
            // R50-P2-6: Harvest 32-byte delete keys from ALL matching unsealed `OutgoingRecord`s
            // (passing `Some(&cp)` and never shadowed by earlier sealed colliding siblings) strictly
            // for started uploads.
            if !for_waiting_upload {
                match inner
                    .harvest_unsealed_outgoing_delete_keys(peer, &id, hist_hint, Some(&cp))
                    .await
                {
                    _ if !self.is_live(vgen) => return Err("locked".into()),
                    Ok(found) => {
                        for item in found {
                            if let Some(job) = delete_jobs.first_mut() {
                                if !matches!(&job.kind, ServerDeleteKind::DeleteCompleted(pk) if pk.as_slice() == item.key.as_slice())
                                {
                                    push_unique_delete_key(&mut job.fallback_delete_keys, item.key);
                                }
                            } else {
                                delete_jobs.push(ServerDeleteJob {
                                    server: inner.server.clone(),
                                    id,
                                    history_index: Some(item.history_index),
                                    target,
                                    name: item.name,
                                    kind: ServerDeleteKind::DeleteCompleted(item.key),
                                    fallback_delete_keys: Vec::new(),
                                    fallback_upload_tokens: Vec::new(),
                                    pre_rejected_keys: Vec::new(),
                                    pre_rejected_upload_tokens: Vec::new(),
                                    forget_after_delete: false,
                                    preserve_waiting_id: false,
                                });
                            }
                        }
                    }
                    Err(e) => return Err(describe(&e)),
                }
            }
            if let Some((name, key)) = malformed_delete_key.take() {
                if let Some(job) = delete_jobs.first_mut() {
                    if !matches!(&job.kind, ServerDeleteKind::DeleteCompleted(pk) if pk.as_slice() == key.as_slice())
                    {
                        push_unique_delete_key(&mut job.fallback_delete_keys, key);
                    }
                } else {
                    delete_jobs.push(ServerDeleteJob {
                        server: inner.server.clone(),
                        id,
                        history_index: outbox_match.map(|(idx, _, _, _)| idx),
                        target,
                        name,
                        kind: ServerDeleteKind::DeleteCompleted(key),
                        fallback_delete_keys: Vec::new(),
                        fallback_upload_tokens: Vec::new(),
                        pre_rejected_keys: Vec::new(),
                        pre_rejected_upload_tokens: Vec::new(),
                        forget_after_delete: false,
                        preserve_waiting_id: false,
                    });
                }
            }
            let malformed_tok_slice = malformed_upload_token.as_ref().map(|(_, t)| t.clone());
            if let Some((tok_name, tok)) = malformed_upload_token.take() {
                if let Some(job) = delete_jobs.first_mut() {
                    if let ServerDeleteKind::DeleteCompleted(primary_key) = std::mem::replace(
                        &mut job.kind,
                        ServerDeleteKind::CancelUploadToken(upload_for_cancel_token(id, tok)),
                    ) {
                        let mut fb = vec![primary_key];
                        for k in std::mem::take(&mut job.fallback_delete_keys) {
                            push_unique_delete_key(&mut fb, k);
                        }
                        job.fallback_delete_keys = fb;
                    }
                } else {
                    delete_jobs.push(ServerDeleteJob {
                        server: inner.server.clone(),
                        id,
                        history_index: outbox_match.map(|(idx, _, _, _)| idx),
                        target,
                        name: tok_name,
                        kind: ServerDeleteKind::CancelUploadToken(upload_for_cancel_token(id, tok)),
                        fallback_delete_keys: Vec::new(),
                        fallback_upload_tokens: Vec::new(),
                        pre_rejected_keys: Vec::new(),
                        pre_rejected_upload_tokens: Vec::new(),
                        forget_after_delete: false,
                        preserve_waiting_id: false,
                    });
                }
            }
            let recovered_ptr = delete_jobs.first().and_then(|job| {
                let key_opt = match &job.kind {
                    ServerDeleteKind::DeleteCompleted(key) => Some(key),
                    ServerDeleteKind::CancelUploadToken(_) => job.fallback_delete_keys.first(),
                    _ => None,
                };
                key_opt.map(|key| AttachmentPointer {
                    id: id.to_vec(),
                    key: key.to_vec(),
                    size: 0,
                    name: job.name.clone(),
                    mime: String::new(),
                    expires: 0,
                })
            });
            let extra_delete_keys: Vec<Zeroizing<[u8; attachment::KEY_LENGTH]>> = delete_jobs
                .first()
                .map(|j| j.fallback_delete_keys.clone())
                .unwrap_or_default();
            let mut should_flush = false;
            let mut forgot_upload = false;
            let mut preserve_upload = false;
            if let Some((idx, dispatched, _, _)) = outbox_match {
                if !dispatched {
                    // R18-P2-4 + R39-P2-8 + R42-P2-11 + R45-P2-13 + R57-P2-7: Atomically remove the
                    // outbox entry, mark history refused, stage durable `pending_attachment_deletes`
                    // (including any valid `upload_token`), delete `OutgoingRecord`, and forget
                    // the upload checkpoint in ONE vault transaction (keeping `PendingUpload` if
                    // tag 25 hit cap).
                    let (_, actually_forgot) = self
                        .fail_outbox_with_upload_forget_with_opts(
                            vgen,
                            inner,
                            peer,
                            idx,
                            &id,
                            false,
                            true,
                            for_waiting_upload,
                            recovered_ptr,
                            false,
                            malformed_tok_slice
                                .as_deref()
                                .map(<[u8; session::attachment::TOKEN_LENGTH]>::as_slice),
                            &extra_delete_keys,
                            FailOutboxStageOpts {
                                // R59-P3-1: `recovered_ptr` was reconstructed purely from a delete
                                // key with fabricated `size: 0, mime: ""`, so mark it synthetic.
                                recovered_pointer_is_synthetic: true,
                                ..Default::default()
                            },
                        )
                        .await?;
                    forgot_upload = actually_forgot;
                    if !actually_forgot {
                        preserve_upload = true;
                    }
                }
                should_flush = true;
            }
            if !forgot_upload && !preserve_upload {
                let saved_pending_deletes = inner.state.pending_attachment_deletes.clone();
                let mut all_retained = true;
                if let Some(job) = delete_jobs.first() {
                    match &job.kind {
                        ServerDeleteKind::DeleteCompleted(key) => {
                            all_retained &= inner.stage_pending_attachment_delete(
                                peer,
                                id,
                                key.to_vec(),
                                job.history_index,
                            );
                            for fb in &job.fallback_delete_keys {
                                all_retained &= inner.stage_pending_attachment_delete(
                                    peer,
                                    id,
                                    fb.to_vec(),
                                    job.history_index,
                                );
                            }
                        }
                        ServerDeleteKind::CancelUploadToken(upload) => {
                            if job.fallback_delete_keys.is_empty() {
                                all_retained &= inner.stage_pending_attachment_delete_with_token(
                                    peer,
                                    id,
                                    Vec::new(),
                                    Some(upload.token().to_vec()),
                                    job.history_index,
                                );
                            } else {
                                let mut tok_once = Some(upload.token().to_vec());
                                for fb in &job.fallback_delete_keys {
                                    all_retained &= inner
                                        .stage_pending_attachment_delete_with_token(
                                            peer,
                                            id,
                                            fb.to_vec(),
                                            tok_once.take(),
                                            job.history_index,
                                        );
                                }
                            }
                        }
                        _ => {}
                    }
                }
                let save_res = if all_retained {
                    inner.promote_upload_with(peer, &id, None, &[], &[]).await
                } else {
                    preserve_upload = true;
                    if inner.state.pending_attachment_deletes != saved_pending_deletes {
                        inner.save_state().await
                    } else {
                        Ok(())
                    }
                };
                if let Err(e) = save_res {
                    inner.state.pending_attachment_deletes = saved_pending_deletes;
                    return Err(describe(&e));
                }
                if !self.is_live(vgen) {
                    return Err("locked".into());
                }
            }
            if preserve_upload {
                for job in &mut delete_jobs {
                    job.forget_after_delete = true;
                }
            }
            if matches!(
                cp.upload_state,
                crate::vault::UPLOAD_STATE_STARTED | crate::vault::UPLOAD_STATE_ANNOUNCED
            ) || !delete_jobs.is_empty()
            {
                self.uploads.mark_cancelled(id);
                self.uploads.clear_server_completed(&id);
                self.ui
                    .uploads
                    .update(|uploads| uploads.retain(|u| u.id != id));
            }
            return Ok((delete_jobs, should_flush));
        };
        // R54-P2-4: Relay-backed started/announced upload established — promote cancellation to
        // global scope now so any duplicate reference stops before transmitting a deleted blob.
        self.uploads.mark_cancelled(id);
        self.uploads.clear_server_completed(&id);
        self.ui
            .uploads
            .update(|uploads| uploads.retain(|u| u.id != id));
        let upload = upload_of(&pending)?;
        // R17-P2-5 + R23-P2-2 + R40-P2-1 + R40-P2-4 + R41-P2-2: Resolve `announced_index` by exact
        // `Outgoing.attachment_id` first, then by `find_attachment_entry` (with
        // `pending.history_index` as hint, also recovering any intact `HistoryEntry` delete key),
        // and ONLY fall back to `pending.history_index` when `slot_conflicts_with_started_upload`
        // confirms neither outbox (`awaits_upload` / other ID), history (incoming / non-attachment
        // / empty-ID / other ID), nor unsealed `OutgoingRecord` belongs to another message.
        let mut history_delete_key: Option<Zeroizing<[u8; attachment::KEY_LENGTH]>> = None;
        let mut announced_index = inner.contact(peer).and_then(|c| {
            // R62-P1-6: Filter `!o.awaits_upload` (preferring `!o.dispatched` before `o.dispatched`)
            // so a stale waiting row sharing `id` never hijacks `announced_index` for a started
            // upload.
            c.state
                .outbox
                .iter()
                .find(|o| {
                    !o.non_attachment
                        && !o.awaits_upload
                        && !o.dispatched
                        && o.attachment_id.as_slice() == id.as_slice()
                })
                .or_else(|| {
                    c.state.outbox.iter().find(|o| {
                        !o.non_attachment
                            && !o.awaits_upload
                            && o.attachment_id.as_slice() == id.as_slice()
                    })
                })
                .map(|o| o.history_index)
        });
        let hint_idx = announced_index.or_else(|| {
            pending
                .has_announced_state()
                .then_some(pending.history_index)
        });
        match inner
            .find_attachment_entry(peer, hint_idx, &id, Some(true))
            .await
        {
            _ if !self.is_live(vgen) => return Err("locked".into()),
            Ok(Some((idx, entry))) => {
                let entry = crate::vault::ZeroizingHistoryEntry::new(entry);
                if announced_index.is_none() {
                    announced_index = Some(idx);
                }
                if let Some(entry_ref) = entry.as_ref()
                    && !entry_ref.gone
                    && let Some(Kind::Attachment(ptr)) =
                        entry_ref.content.as_ref().and_then(|c| c.kind.as_ref())
                    && ptr.id.as_slice() == id.as_slice()
                {
                    history_delete_key =
                        copy_zeroizing_array::<{ attachment::KEY_LENGTH }>(&ptr.key);
                }
            }
            Ok(None) | Err(crate::vault::Error::Corrupt(_)) => {}
            Err(e) => return Err(describe(&e)),
        }
        if announced_index.is_none() && pending.has_announced_state() {
            let fallback_idx = pending.history_index;
            let conflicts = inner
                .slot_conflicts_with_started_upload(peer, fallback_idx, &id)
                .await
                .map_err(|e| describe(&e))?;
            if !self.is_live(vgen) {
                return Err("locked".into());
            }
            if !conflicts {
                announced_index = Some(fallback_idx);
            }
        }
        let pending_delete_key = copy_zeroizing_array::<{ attachment::KEY_LENGTH }>(&pending.key);
        let mut fallback_delete_keys = Vec::new();
        if let Some(ref hk) = history_delete_key {
            push_unique_delete_key(&mut fallback_delete_keys, hk.clone());
        }
        // R50-P2-6: Also harvest 32-byte delete keys from any matching unsealed `OutgoingRecord`
        // BEFORE `fail_outbox_with_upload_forget_result` deletes `OutgoingRecord` so a stale
        // `pending.key`/`pending.token` with missing history never loses the working outbox key.
        let tracked_cp = inner
            .vault
            .tracked_upload_checkpoints(Some(peer))
            .into_iter()
            .find(|cp| cp.id.as_slice() == id.as_slice());
        match inner
            .harvest_unsealed_outgoing_delete_keys(peer, &id, announced_index, tracked_cp.as_ref())
            .await
        {
            _ if !self.is_live(vgen) => return Err("locked".into()),
            Ok(found) => {
                for item in &found {
                    if item.digest_ok {
                        push_unique_delete_key(&mut fallback_delete_keys, item.key.clone());
                    }
                }
                for item in found {
                    if !item.digest_ok {
                        push_unique_delete_key(&mut fallback_delete_keys, item.key);
                    }
                }
            }
            Err(e) => return Err(describe(&e)),
        }
        if let Some(ref pk) = pending_delete_key {
            push_unique_delete_key(&mut fallback_delete_keys, pk.clone());
        }
        let recovered_key = fallback_delete_keys
            .first()
            .cloned()
            .or_else(|| pending_delete_key.clone());
        let recovered_ptr = recovered_key.as_ref().map(|key| AttachmentPointer {
            id: id.to_vec(),
            key: key.to_vec(),
            size: pending.size,
            name: pending.name.clone(),
            mime: pending.mime.clone(),
            expires: 0,
        });
        let mut should_flush = false;
        let mut forgot_upload = false;
        let mut preserve_upload = false;
        let mut extra_server_deletes = Vec::new();
        if let Some(idx) = announced_index {
            let relayed_commit = inner
                .in_flight_push
                .get(peer)
                .copied()
                .filter(|f| f.relayed && f.history_index == idx)
                .and_then(|relayed| {
                    let c = inner.contacts.iter().find(|c| c.peer == *peer)?;
                    if c.state.conversation_gen != relayed.conversation_gen {
                        return None;
                    }
                    let head = c.state.outbox.first()?;
                    if head.history_index == relayed.history_index
                        && head.sealed
                        && head.clock == relayed.clock
                        && !head.non_attachment
                        && !head.awaits_upload
                        && (head.attachment_id.len() != 16
                            || head.attachment_id.as_slice() == id.as_slice())
                    {
                        let confirm_session = !c.session.needs_new_session()
                            && !c.state.needs_requeue_sealed
                            && (relayed.session_id.is_none()
                                || c.session.active_id() == relayed.session_id.as_ref());
                        Some((head.clone(), confirm_session))
                    } else {
                        None
                    }
                });
            if let Some((head, confirm_session)) = relayed_commit {
                // The announcement already reached the relay (`relayed == true`) and only
                // lacked local commit: settle it as `Step::Pushed` (retaining receipt tracking
                // and releasing the send slot) rather than rewriting it to `Step::Refused`.
                match self
                    .commit_outbox_item(
                        vgen,
                        inner,
                        peer,
                        &head,
                        Step::Pushed,
                        head.clock,
                        confirm_session,
                        &mut extra_server_deletes,
                    )
                    .await
                {
                    Ok(super::outbox::CommitOutcome::Committed) => {
                        inner.in_flight_push.remove(peer);
                        self.clear_approval_backoff(peer);
                        self.release_if_unheld(inner, peer, head.history_index);
                        should_flush = true;
                    }
                    Ok(super::outbox::CommitOutcome::Aborted) => return Err("locked".into()),
                    Err(e) => return Err(e),
                }
            } else {
                // R49-P2-3: Inspect the specific attachment outbox row owned by `id` (preferring
                // explicit `o.attachment_id == id` over empty-ID fallback, and undispatched over
                // dispatched) rather than reading `dispatched` from an unrelated colliding sibling.
                let outbox_state = inner.contact(peer).and_then(|contact| {
                    let exact_undisp = contact.state.outbox.iter().find(|o| {
                        o.history_index == idx
                            && !o.non_attachment
                            && !o.awaits_upload
                            && o.attachment_id.as_slice() == id.as_slice()
                            && !o.dispatched
                    });
                    let exact_any = exact_undisp.or_else(|| {
                        contact.state.outbox.iter().find(|o| {
                            o.history_index == idx
                                && !o.non_attachment
                                && !o.awaits_upload
                                && o.attachment_id.as_slice() == id.as_slice()
                        })
                    });
                    let matched = exact_any.or_else(|| {
                        contact
                            .state
                            .outbox
                            .iter()
                            .find(|o| {
                                o.history_index == idx
                                    && !o.non_attachment
                                    && !o.awaits_upload
                                    && o.attachment_id.len() != 16
                                    && !o.dispatched
                            })
                            .or_else(|| {
                                contact.state.outbox.iter().find(|o| {
                                    o.history_index == idx
                                        && !o.non_attachment
                                        && !o.awaits_upload
                                        && o.attachment_id.len() != 16
                                })
                            })
                    });
                    matched.map(|o| o.dispatched)
                });
                match outbox_state {
                    Some(false) => {
                        // Never transmitted on the wire: atomically fail/drop from outbox, stage
                        // durable `pending_attachment_deletes` (including `upload_token`,
                        // `R42-P2-11`), and forget the upload in one tx (preserving it if tag 25
                        // hit cap, `R45-P2-13`).
                        let (settled_slot, actually_forgot) = self
                            .fail_outbox_with_upload_forget_result(
                                vgen,
                                inner,
                                peer,
                                idx,
                                &id,
                                false,
                                true,
                                false,
                                recovered_ptr,
                                false,
                                Some(pending.token.as_slice()),
                                &fallback_delete_keys,
                            )
                            .await?;
                        forgot_upload = actually_forgot;
                        if !actually_forgot {
                            preserve_upload = true;
                        }
                        should_flush = settled_slot;
                    }
                    Some(true) => {
                        // Previously dispatched with an ambiguous outcome (e.g. lost response
                        // or reload): keep the sealed head in the outbox so the subsequent
                        // `flush` reconciles its exact `client_message_id` idempotently rather
                        // than falsely marking an already-delivered announcement as `Refused`.
                        should_flush = true;
                    }
                    None => {}
                }
            }
        }
        if !forgot_upload && !preserve_upload {
            // R39-P2-8 + R40-P2-4 + R41-P2-8 + R42-P2-11 + R45-P2-13: Stage all distinct 32-byte
            // delete keys AND the 16-byte `upload_token` into durable `pending_attachment_deletes`
            // atomically with forgetting `PendingUpload` / `UploadCheckpoint`, preserving
            // `PendingUpload` if tag 25 hit its extra-credential cap.
            let saved_pending_deletes = inner.state.pending_attachment_deletes.clone();
            let mut all_retained = true;
            if fallback_delete_keys.is_empty() {
                all_retained &= inner.stage_pending_attachment_delete_with_token(
                    peer,
                    id,
                    Vec::new(),
                    Some(pending.token.clone()),
                    announced_index,
                );
            } else {
                let mut tok_once = Some(pending.token.clone());
                for key in &fallback_delete_keys {
                    all_retained &= inner.stage_pending_attachment_delete_with_token(
                        peer,
                        id,
                        key.to_vec(),
                        tok_once.take(),
                        announced_index,
                    );
                }
            }
            let save_res = if all_retained {
                inner.promote_upload_with(peer, &id, None, &[], &[]).await
            } else {
                preserve_upload = true;
                if inner.state.pending_attachment_deletes != saved_pending_deletes {
                    inner.save_state().await
                } else {
                    Ok(())
                }
            };
            if let Err(e) = save_res {
                inner.state.pending_attachment_deletes = saved_pending_deletes;
                return Err(describe(&e));
            }
            if !self.is_live(vgen) {
                return Err("locked".into());
            }
        }
        let target = inner.delete_job_target(peer);
        let job = ServerDeleteJob {
            server: inner.server.clone(),
            id,
            history_index: announced_index,
            target,
            name: pending.name.clone(),
            kind: ServerDeleteKind::CancelUpload(upload),
            fallback_delete_keys,
            fallback_upload_tokens: Vec::new(),
            pre_rejected_keys: Vec::new(),
            pre_rejected_upload_tokens: Vec::new(),
            forget_after_delete: preserve_upload,
            preserve_waiting_id: false,
        };
        extra_server_deletes.push(job);
        Ok((extra_server_deletes, should_flush))
    }

    /// Stop the upload `id`, in the chat with `peer`, and forget it. The server deletes what it
    /// has, so the peer finds the attachment gone; if it cannot be reached, what it has expires.
    pub async fn cancel_upload(&self, peer: PublicKey, id: [u8; 16]) -> Result<(), String> {
        self.cancel_upload_returning_attempted(peer, id)
            .await
            .map(|_| ())
    }

    /// Internal [`Self::cancel_upload`] variant returning the [`ServerDeleteBatchReport`] of server
    /// deletes executed in this call so `Engine::sync()` propagates attempted, confirmed-deleted,
    /// confirmed-preserved-complete, and permanently refused credentials into Loops 1–3
    /// (`R40-P3-1`, `R41-P3-2`, `R50-P2-4`).
    pub(super) async fn cancel_upload_returning_attempted(
        &self,
        peer: PublicKey,
        id: [u8; 16],
    ) -> Result<ServerDeleteBatchReport, String> {
        let vgen = self.vault_gen();
        if !self.is_live(vgen) {
            return Err("locked".into());
        }
        // R16-P2-9 + R45-P2-5 + R54-P2-4 + R55-P1-1 + R55-P2-1:
        // 1. Synchronously BEFORE any `.await`, mark `(peer, id)` peer-cancelled, record
        //    `pending_cancellations` (with pre-cache `had_file`), drop peer caches, and remove
        //    `(peer, id)` from `ui.uploads`. Concurrent `start_waiting_with_mode` promotion,
        //    `delete_inner`, `flush`, and `announce_for_gen` observe cancellation immediately even
        //    while holding `Engine::inner` across IDB awaits.
        // 2. Briefly inspect in-memory checkpoint/outbox/rollback/completion state under
        //    `Engine::inner` (dropped strictly BEFORE `peer_flush_lock`, preserving Invariants A &
        //    B) to promote to global `mark_cancelled(id)` + `clear_server_completed(&id)` + global
        //    UI removal ONLY on affirmative peer-scoped started/relay-backed evidence (`R13-P3-3`),
        //    keeping unknown, repeated-waiting, rollback-`waiting_id`, and legacy waiting rows
        //    peer-scoped so Peer B's same-ID waiting upload stays intact.
        let had_file = self.uploads.has_file_for_id(&peer, &id);
        let has_peer_started_rollback = self
            .uploads
            .pending_cancel_rollbacks_for_peer(&peer)
            .iter()
            .any(|rb| rb.pending.has_started_state() && rb.pending.id.as_slice() == id.as_slice());
        let has_peer_server_completed = self.uploads.server_completed_for_peer(&peer).contains(&id);
        // R63-P2-1 + R63-P2-2 + R64-P1-4 + R64-P1-5: Inspect waiting UI cards synchronously BEFORE
        // any `.await`: when cancelling a waiting-only card with no started rollback/completion
        // evidence, arm refcounted waiting-slot cancellation without setting `peer_cancelled`,
        // `pending_cancellations`, or evicting decrypted media caches belonging to a surviving
        // same-peer live sibling sharing `id`.
        let (waiting_card_indices, has_non_waiting_card): (Vec<u64>, bool) =
            self.ui.uploads.with_untracked(|uploads| {
                let mut waiting_indices = Vec::new();
                let mut non_waiting = false;
                for u in uploads {
                    if u.peer == peer && u.id == id {
                        if let Some(widx) = u.waiting_history_index {
                            waiting_indices.push(widx);
                        } else {
                            non_waiting = true;
                        }
                    }
                }
                (waiting_indices, non_waiting)
            });
        let marked_waiting_slots: Rc<std::cell::RefCell<Vec<u64>>> =
            Rc::new(std::cell::RefCell::new(Vec::new()));
        let marked_waiting_slots_guard = marked_waiting_slots.clone();
        let _waiting_slot_cancel_guard = scopeguard::guard((), |()| {
            for widx in marked_waiting_slots_guard.borrow().iter().copied() {
                self.uploads.end_waiting_slot_cancel(&peer, widx, &id);
            }
        });
        let begin_waiting_slot = |widx: u64| {
            let mut slots = marked_waiting_slots.borrow_mut();
            if !slots.contains(&widx) {
                slots.push(widx);
                self.uploads.begin_waiting_slot_cancel(peer, widx, id);
            }
        };
        let upfront_waiting_only_card = !has_peer_started_rollback
            && !has_peer_server_completed
            && !waiting_card_indices.is_empty()
            && !has_non_waiting_card;
        let mut removed_waiting_file =
            self.uploads
                .take_file(&(peer, id, attachment_key_hash(&[])));
        if upfront_waiting_only_card {
            for &widx in &waiting_card_indices {
                begin_waiting_slot(widx);
            }
            self.ui.uploads.update(|uploads| {
                uploads.retain(|upload| {
                    !(upload.peer == peer
                        && upload.id == id
                        && upload.waiting_history_index.is_some())
                });
            });
        } else {
            self.uploads.mark_peer_cancelled(peer, id);
            self.uploads
                .insert_pending_cancel_with_file(peer, id, had_file);
            if has_peer_started_rollback || has_peer_server_completed {
                self.remove_attachment_caches(&peer, &id);
                self.ui.uploads.update(|uploads| {
                    uploads.retain(|upload| !(upload.peer == peer && upload.id == id));
                });
            }
        }
        enum UpfrontCancelPlan {
            Proceed { promote_global: bool },
            DelegateWaiting(u64),
            SettleCorruptWaiting(Option<u64>),
            SettleRollback([u8; 16]),
            AlreadyRetired,
        }
        let plan = if has_peer_started_rollback || has_peer_server_completed {
            UpfrontCancelPlan::Proceed {
                promote_global: true,
            }
        } else {
            let guard = self.lock_inner().await;
            if !self.is_live(vgen) {
                return Err("locked".into());
            }
            if let Some(inner) = guard.as_ref() {
                let mut has_started_cp = false;
                let mut waiting_cp_indices: Vec<u64> = Vec::new();
                for cp in inner.vault.tracked_upload_checkpoints(Some(&peer)) {
                    if cp.id.as_slice() != id.as_slice() {
                        continue;
                    }
                    match cp.upload_state {
                        crate::vault::UPLOAD_STATE_STARTED
                        | crate::vault::UPLOAD_STATE_ANNOUNCED => has_started_cp = true,
                        crate::vault::UPLOAD_STATE_WAITING
                            if !waiting_cp_indices.contains(&cp.history_index) =>
                        {
                            waiting_cp_indices.push(cp.history_index);
                        }
                        _ => {}
                    }
                }
                // R65-P1-4: Check for a deferred `PendingCancelRollback` bound to `waiting_id ==
                // Some(id)` (or `pending.id == id`) BEFORE falling into `AlreadyRetired`, routing
                // promoted rollback settlement directly to `promoted_id` without peer-cancelling
                // or wiping caches for any surviving sibling sharing `id`.
                if let Some((_, rb)) = self
                    .uploads
                    .find_pending_cancel_rollback_by_upload_id(&peer, &id)
                {
                    if let Ok(promoted_id) = <[u8; 16]>::try_from(rb.pending.id.as_slice())
                        && promoted_id != id
                    {
                        if !upfront_waiting_only_card {
                            let has_same_peer_live = Box::pin(
                                inner.has_same_peer_live_outgoing_attachment_ref(&peer, &[], &id),
                            )
                            .await
                            .unwrap_or(true);
                            if !self.is_live(vgen) {
                                return Err("locked".into());
                            }
                            if has_same_peer_live
                                || (!has_started_cp && waiting_cp_indices.is_empty())
                            {
                                self.uploads.remove_pending_cancel(&peer, &id);
                            }
                            if has_same_peer_live {
                                self.uploads.clear_peer_cancelled(&peer, &id);
                            }
                        }
                        self.uploads.insert_pending_cancel(peer, promoted_id);
                        UpfrontCancelPlan::SettleRollback(promoted_id)
                    } else {
                        self.uploads.mark_peer_cancelled(peer, id);
                        self.uploads
                            .insert_pending_cancel_with_file(peer, id, had_file);
                        self.remove_attachment_caches(&peer, &id);
                        self.ui.uploads.update(|uploads| {
                            uploads.retain(|upload| !(upload.peer == peer && upload.id == id));
                        });
                        UpfrontCancelPlan::Proceed {
                            promote_global: rb.pending.has_started_state(),
                        }
                    }
                } else {
                    // R64-P1-5: Point-read `vault.upload(&peer, &id)` whenever tracked checkpoints
                    // have neither a started nor a waiting state (covering protobuf-default
                    // `upload_state == 0` waiting records AND concurrent waiting retirement before
                    // lock #1) so a waiting cancellation NEVER falls into global cancellation
                    // against a surviving same-peer live sibling.
                    let mut corrupt_waiting_record = false;
                    if !has_started_cp && waiting_cp_indices.is_empty() {
                        match inner.vault.upload(&peer, &id).await {
                            _ if !self.is_live(vgen) => return Err("locked".into()),
                            Ok(Some(pending)) if !pending.has_started_state() => {
                                waiting_cp_indices.push(pending.history_index);
                            }
                            Ok(Some(_)) => {
                                has_started_cp = true;
                            }
                            Ok(None) => {}
                            Err(crate::vault::Error::Corrupt(_)) => {
                                corrupt_waiting_record = true;
                            }
                            Err(e) => {
                                if upfront_waiting_only_card {
                                    // R65-P2-6: Restore the evicted waiting `File` handle and arm
                                    // `restore_needed` so transient IDB read errors never strand
                                    // the waiting upload without its file or card.
                                    if let Some(file) = removed_waiting_file.take()
                                        && !self.is_cancelled_for_peer(&peer, &id)
                                    {
                                        self.uploads.insert_file(
                                            (peer, id, attachment_key_hash(&[])),
                                            file,
                                        );
                                    }
                                    self.uploads.set_restore_needed(true);
                                    return Err(describe(&e));
                                }
                            }
                        }
                    }
                    // R62-P2-2 + R63-P2-1 + R64-P1-5 + R65-P1-4: Never promote a confirmed waiting
                    // record (or a waiting-only card whose checkpoint already retired, or a mixed
                    // waiting+started state) to global cancellation or peer-cancel a surviving
                    // same-peer live sibling sharing `id`.
                    if !waiting_cp_indices.is_empty()
                        && (!has_started_cp || upfront_waiting_only_card)
                    {
                        for &widx in &waiting_cp_indices {
                            begin_waiting_slot(widx);
                        }
                        let has_same_peer_live = Box::pin(
                            inner.has_same_peer_live_outgoing_attachment_ref(&peer, &[], &id),
                        )
                        .await
                        .unwrap_or(true);
                        if !self.is_live(vgen) {
                            return Err("locked".into());
                        }
                        if has_same_peer_live || has_started_cp {
                            self.uploads.clear_peer_cancelled(&peer, &id);
                            self.uploads.remove_pending_cancel(&peer, &id);
                            self.ui.uploads.update(|uploads| {
                                uploads.retain(|upload| {
                                    !(upload.peer == peer
                                        && upload.id == id
                                        && upload.waiting_history_index.is_some())
                                });
                            });
                            UpfrontCancelPlan::DelegateWaiting(waiting_cp_indices[0])
                        } else {
                            self.uploads.mark_peer_cancelled(peer, id);
                            self.uploads
                                .insert_pending_cancel_with_file(peer, id, had_file);
                            self.remove_attachment_caches(&peer, &id);
                            self.ui.uploads.update(|uploads| {
                                uploads.retain(|upload| !(upload.peer == peer && upload.id == id));
                            });
                            UpfrontCancelPlan::Proceed {
                                promote_global: false,
                            }
                        }
                    } else if upfront_waiting_only_card {
                        // R65-P1-4: Even when `vault.upload(&peer, &id)` returns `Ok(None)`,
                        // check for a stuck `awaits_upload` outbox row owning `id` (or the
                        // waiting card's legacy empty-ID slot) so Cancel settles it instead of
                        // short-circuiting to `AlreadyRetired`.
                        let has_waiting_outbox = inner.contacts.iter().any(|c| {
                            c.peer == peer
                                && c.state.outbox.iter().any(|o| {
                                    !o.non_attachment
                                        && o.awaits_upload
                                        && (o.attachment_id.as_slice() == id.as_slice()
                                            || (o.attachment_id.is_empty()
                                                && waiting_card_indices.contains(&o.history_index)))
                                })
                        });
                        if corrupt_waiting_record || has_waiting_outbox {
                            let has_same_peer_live = Box::pin(
                                inner.has_same_peer_live_outgoing_attachment_ref(&peer, &[], &id),
                            )
                            .await
                            .unwrap_or(true);
                            if !self.is_live(vgen) {
                                return Err("locked".into());
                            }
                            if has_same_peer_live || has_started_cp {
                                UpfrontCancelPlan::SettleCorruptWaiting(
                                    waiting_card_indices.first().copied(),
                                )
                            } else {
                                self.uploads.mark_peer_cancelled(peer, id);
                                self.uploads
                                    .insert_pending_cancel_with_file(peer, id, had_file);
                                self.remove_attachment_caches(&peer, &id);
                                self.ui.uploads.update(|uploads| {
                                    uploads
                                        .retain(|upload| !(upload.peer == peer && upload.id == id));
                                });
                                UpfrontCancelPlan::Proceed {
                                    promote_global: false,
                                }
                            }
                        } else {
                            // The waiting-only card was already retired/promoted before lock #1;
                            // never fall through to `settle_cancelled_upload_locked` or destroy a
                            // surviving same-peer live sibling sharing `id`.
                            self.ui.uploads.update(|uploads| {
                                uploads.retain(|upload| {
                                    !(upload.peer == peer
                                        && upload.id == id
                                        && upload.waiting_history_index.is_some())
                                });
                            });
                            UpfrontCancelPlan::AlreadyRetired
                        }
                    } else {
                        self.uploads.mark_peer_cancelled(peer, id);
                        self.remove_attachment_caches(&peer, &id);
                        self.ui.uploads.update(|uploads| {
                            uploads.retain(|upload| !(upload.peer == peer && upload.id == id));
                        });
                        let has_started_outbox = inner.contacts.iter().any(|c| {
                            c.peer == peer
                                && c.state.outbox.iter().any(|o| {
                                    !o.non_attachment
                                        && !o.awaits_upload
                                        && o.attachment_id.as_slice() == id.as_slice()
                                })
                        });
                        UpfrontCancelPlan::Proceed {
                            promote_global: has_started_cp || has_started_outbox,
                        }
                    }
                }
            } else {
                UpfrontCancelPlan::Proceed {
                    promote_global: false,
                }
            }
        };
        let promote_global_upfront = match plan {
            UpfrontCancelPlan::AlreadyRetired => return Ok(ServerDeleteBatchReport::default()),
            UpfrontCancelPlan::DelegateWaiting(widx) => {
                if let Err(e) = Box::pin(
                    self.cancel_waiting_upload_for_held_with_file(peer, widx, id, had_file),
                )
                .await
                {
                    if self.is_live(vgen) {
                        if let Some(file) = removed_waiting_file.take()
                            && !self.is_cancelled_for_peer(&peer, &id)
                        {
                            self.uploads
                                .insert_file((peer, id, attachment_key_hash(&[])), file);
                        }
                        self.uploads.set_restore_needed(true);
                    }
                    return Err(e);
                }
                return Ok(ServerDeleteBatchReport::default());
            }
            UpfrontCancelPlan::SettleCorruptWaiting(hint_idx) => {
                let peer_lock = self.queue.peer_flush_lock(&peer);
                let peer_guard = peer_lock.lock().await;
                if !self.is_live(vgen) {
                    return Err("locked".into());
                }
                let settled = {
                    let mut guard = self.lock_inner().await;
                    if !self.is_live(vgen) {
                        return Err("locked".into());
                    }
                    let inner = guard.as_mut().ok_or("locked")?;
                    match self
                        .settle_corrupt_waiting_upload_with_hint_locked(
                            vgen, inner, &peer, id, hint_idx, had_file,
                        )
                        .await
                    {
                        Ok(settled) => settled,
                        Err(e) => {
                            if self.is_live(vgen) {
                                if let Some(file) = removed_waiting_file.take()
                                    && !self.is_cancelled_for_peer(&peer, &id)
                                {
                                    self.uploads
                                        .insert_file((peer, id, attachment_key_hash(&[])), file);
                                }
                                self.uploads.set_restore_needed(true);
                            }
                            return Err(e);
                        }
                    }
                };
                drop(peer_guard);
                if settled && self.is_live(vgen) {
                    self.queue.clear_peer_sign_in_wait(&peer);
                    if let Err(e) = self.flush_background(&peer).await
                        && self.is_live(vgen)
                    {
                        self.ui.link.set(Link::Offline(e));
                    }
                    self.wake();
                }
                return Ok(ServerDeleteBatchReport::default());
            }
            UpfrontCancelPlan::SettleRollback(promoted_id) => {
                let peer_lock = self.queue.peer_flush_lock(&peer);
                let peer_guard = peer_lock.lock().await;
                if !self.is_live(vgen) {
                    return Err("locked".into());
                }
                let (delete_jobs, should_flush) = {
                    let mut guard = self.lock_inner().await;
                    if !self.is_live(vgen) {
                        return Err("locked".into());
                    }
                    let inner = guard.as_mut().ok_or("locked")?;
                    if !self.uploads.has_pending_cancel(&peer, &promoted_id)
                        && self
                            .uploads
                            .find_pending_cancel_rollback_by_upload_id(&peer, &promoted_id)
                            .is_none()
                    {
                        self.reconcile_waiting_upload_flags(inner);
                        (Vec::new(), false)
                    } else {
                        let settled = self
                            .settle_cancelled_upload_locked(vgen, inner, &peer, promoted_id)
                            .await?;
                        self.uploads.remove_pending_cancel(&peer, &promoted_id);
                        self.reconcile_waiting_upload_flags(inner);
                        settled
                    }
                };
                drop(peer_guard);
                let mut report = if !delete_jobs.is_empty() {
                    self.finish_server_deletes_reporting(&peer, delete_jobs)
                        .await
                } else {
                    ServerDeleteBatchReport::default()
                };
                if should_flush && self.is_live(vgen) {
                    self.queue.clear_peer_sign_in_wait(&peer);
                    let (flush_res, flush_report) = self.flush_background_reporting(&peer).await;
                    report.merge(flush_report);
                    if let Err(e) = flush_res
                        && self.is_live(vgen)
                    {
                        self.ui.link.set(Link::Offline(e));
                    }
                    self.wake();
                }
                return Ok(report);
            }
            UpfrontCancelPlan::Proceed { promote_global } => promote_global,
        };
        if promote_global_upfront {
            self.uploads.mark_cancelled(id);
            self.uploads.clear_server_completed(&id);
            self.ui
                .uploads
                .update(|uploads| uploads.retain(|upload| upload.id != id));
        }
        // Serialize outbox/announcement settlement behind any in-flight `Engine::flush(&peer)`
        // (preserving `peer_flush_lock -> self.inner`) so an already-accepted announcement whose
        // `PushV2` response is in flight is settled as `Step::Pushed` instead of `Step::Refused`.
        let peer_lock = self.queue.peer_flush_lock(&peer);
        let peer_guard = peer_lock.lock().await;
        if !self.is_live(vgen) {
            return Err("locked".into());
        }
        let (delete_jobs, should_flush) = {
            let mut guard = self.lock_inner().await;
            if !self.is_live(vgen) {
                return Err("locked".into());
            }
            let inner = guard.as_mut().ok_or("locked")?;
            // R56-P2-5: Recheck `has_pending_cancel(&peer, &id)` after acquiring `peer_flush_lock`
            // + `Engine::inner` — an in-flight `flush(&peer)` or `delete_inner` may have already
            // drained and settled this cancellation while we waited for `peer_flush_lock`.
            if !self.uploads.has_pending_cancel(&peer, &id) {
                self.reconcile_waiting_upload_flags(inner);
                (Vec::new(), false)
            } else {
                let settled = self
                    .settle_cancelled_upload_locked(vgen, inner, &peer, id)
                    .await?;
                self.uploads.remove_pending_cancel(&peer, &id);
                self.reconcile_waiting_upload_flags(inner);
                settled
            }
        };
        drop(peer_guard);
        // Perform the HTTP cancel/delete outside `self.inner.lock()` and `peer_flush_lock` so slow
        // deletes never block the UI and `self.flush(&peer)` can re-acquire cleanly.
        let mut report = if !delete_jobs.is_empty() {
            self.finish_server_deletes_reporting(&peer, delete_jobs)
                .await
        } else {
            ServerDeleteBatchReport::default()
        };
        if should_flush && self.is_live(vgen) {
            // R25-P1-1 + R25-P2-1 + R51-P3-3: Clear any stale peer sign-in wait held by the
            // cancelled upload so the next queued message attempts delivery or gets marked in
            // `ui.held`, flushing in background mode and merging any flushed `server_deletes`
            // outcomes into `report` so `sync()` Loop 1 sees transient failures or confirmations
            // from cancellation-triggered flushes.
            self.queue.clear_peer_sign_in_wait(&peer);
            let (flush_res, flush_report) = self.flush_background_reporting(&peer).await;
            report.merge(flush_report);
            if let Err(e) = flush_res
                && self.is_live(vgen)
            {
                self.ui.link.set(Link::Offline(e));
            }
            self.wake();
        }
        Ok(report)
    }

    /// Cancel the message at `index`, to `peer`, held until this browser signs in to the server:
    /// it fails, and what waited for it goes, unless it too needs the sign-in. One whose
    /// Cancel a message held for sign-in, pinned to `expected_conversation_gen` so a stale click
    /// cannot fail a message at the same reused `history_index` in a recreated conversation.
    pub async fn cancel_held_for_gen(
        &self,
        peer: PublicKey,
        index: u64,
        expected_conversation_gen: u64,
    ) -> Result<(), String> {
        let vgen = self.vault_gen();
        let waiting = {
            let guard = self.lock_inner().await;
            if !self.is_live(vgen) {
                return Err("locked".into());
            }
            let inner = guard.as_ref().ok_or("locked")?;
            let current_gen = inner
                .contacts
                .iter()
                .find(|c| c.peer == peer)
                .map(|c| c.state.conversation_gen);
            if current_gen != Some(expected_conversation_gen) {
                return Err("chat changed; please retry.".to_string());
            }
            // R43-P2-2 + R50-P2-10 + R51-P2-10: Capture ALL `awaits_upload` rows (id + digest) at
            // `index`, excluding IDs explicitly claimed by colliding siblings when selecting a
            // waiting upload for an empty-ID target row and matching candidates against the target
            // row's digest so an explicit sibling is never cancelled instead of the intended row.
            let awaits_rows: Vec<(Vec<u8>, Vec<u8>)> = inner
                .contacts
                .iter()
                .find(|c| c.peer == peer)
                .map(|c| {
                    c.state
                        .outbox
                        .iter()
                        .filter(|o| {
                            !o.non_attachment && o.history_index == index && o.awaits_upload
                        })
                        .map(|o| (o.attachment_id.clone(), o.content_digest.clone()))
                        .collect()
                })
                .unwrap_or_default();
            let awaits_att_id: Option<Vec<u8>> = awaits_rows.first().map(|(id, _)| id.clone());
            let awaits_digest: Vec<u8> = awaits_rows
                .first()
                .map(|(_, digest)| digest.clone())
                .unwrap_or_default();
            let empty_waiting_before = awaits_rows.iter().filter(|(id, _)| id.is_empty()).count();
            let other_explicit_waiting_ids: HashSet<Vec<u8>> = awaits_rows
                .iter()
                .skip(1)
                .filter(|(id, _)| !id.is_empty())
                .map(|(id, _)| id.clone())
                .collect();
            let other_empty_waiting_digests: Vec<Vec<u8>> = awaits_rows
                .iter()
                .skip(1)
                .filter(|(id, _)| id.is_empty())
                .map(|(_, digest)| digest.clone())
                .collect();
            let has_other_empty_waiting = !other_empty_waiting_digests.is_empty();
            let pending_placeholder_digest = |pending: &PendingUpload| {
                let synth = Kind::Attachment(AttachmentPointer {
                    id: Vec::new(),
                    key: Vec::new(),
                    size: pending.size,
                    name: pending.name.clone(),
                    mime: pending.mime.clone(),
                    expires: 0,
                });
                let bytes = Zeroizing::new(synth.to_bytes());
                crate::vault::content_kind_digest(&bytes)
            };
            let uploads = inner
                .vault
                .uploads(Some(&peer))
                .await
                .map_err(|e| describe(&e))?;
            if !self.is_live(vgen) {
                return Err("locked".into());
            }
            let waiting_candidates: Vec<([u8; 16], PendingUpload)> = uploads
                .into_iter()
                .filter_map(|(_, pending)| {
                    if !pending.has_started_state() && pending.history_index == index {
                        let id = <[u8; 16]>::try_from(pending.id.as_slice()).ok()?;
                        Some((id, pending))
                    } else {
                        None
                    }
                })
                .collect();
            let mut selected: Option<[u8; 16]> = None;
            let mut stale_to_forget: Vec<[u8; 16]> = Vec::new();
            if let Some(ref want_att_id) = awaits_att_id {
                for (cand_id, pending) in waiting_candidates {
                    let owns_target = if !want_att_id.is_empty() {
                        pending.id.as_slice() == want_att_id.as_slice()
                    } else if other_explicit_waiting_ids.contains(&pending.id)
                        || (awaits_digest.len() == 32
                            && pending_placeholder_digest(&pending).as_slice()
                                != awaits_digest.as_slice())
                    {
                        false
                    } else {
                        match inner
                            .waiting_slot_matches_upload_with(&peer, &pending, &cand_id, |cid| {
                                self.uploads.has_file_or_pending_cancel_file(&peer, cid)
                            })
                            .await
                        {
                            _ if !self.is_live(vgen) => return Err("locked".into()),
                            Ok(
                                super::WaitingSlotMatch::Promotable(_)
                                | super::WaitingSlotMatch::Unpromotable(_),
                            ) => true,
                            Ok(super::WaitingSlotMatch::NotOwned) => false,
                            Err(e) => return Err(describe(&e)),
                        }
                    };
                    if owns_target && selected.is_none() {
                        selected = Some(cand_id);
                    } else {
                        let owned_by_sibling = if other_explicit_waiting_ids.contains(&pending.id) {
                            true
                        } else if has_other_empty_waiting {
                            let cand_digest = pending_placeholder_digest(&pending);
                            if other_empty_waiting_digests
                                .iter()
                                .any(|d| d.len() == 32 && d.as_slice() == cand_digest.as_slice())
                            {
                                true
                            } else {
                                match inner
                                    .waiting_slot_matches_upload_with(
                                        &peer,
                                        &pending,
                                        &cand_id,
                                        |cid| {
                                            self.uploads.has_file_or_pending_cancel_file(&peer, cid)
                                        },
                                    )
                                    .await
                                {
                                    _ if !self.is_live(vgen) => return Err("locked".into()),
                                    Ok(
                                        super::WaitingSlotMatch::Promotable(_)
                                        | super::WaitingSlotMatch::Unpromotable(_),
                                    ) => true,
                                    Ok(super::WaitingSlotMatch::NotOwned) => false,
                                    Err(e) => return Err(describe(&e)),
                                }
                            }
                        } else {
                            false
                        };
                        if !owned_by_sibling {
                            stale_to_forget.push(cand_id);
                        }
                    }
                }
            } else {
                for (cand_id, _) in waiting_candidates {
                    stale_to_forget.push(cand_id);
                }
            }
            for stale_id in stale_to_forget {
                match inner.vault.forget_upload(&peer, &stale_id).await {
                    Ok(()) if self.is_live(vgen) => {
                        // R63-P2-6 + R63-P2-2: Guard same-peer live siblings before evicting
                        // caches/UI cards on stale waiting records, pruning ONLY the matching
                        // waiting UI card when a live sibling exists.
                        let has_live_ref = Box::pin(
                            inner.has_same_peer_live_outgoing_attachment_ref(&peer, &[], &stale_id),
                        )
                        .await
                        .unwrap_or(true);
                        if !self.is_live(vgen) {
                            return Err("locked".into());
                        }
                        if has_live_ref {
                            self.uploads
                                .remove_file(&(peer, stale_id, attachment_key_hash(&[])));
                            self.ui.uploads.update(|uploads| {
                                uploads.retain(|u| {
                                    !(u.peer == peer
                                        && u.id == stale_id
                                        && u.waiting_history_index == Some(index))
                                })
                            });
                        } else {
                            self.remove_attachment_caches(&peer, &stale_id);
                            self.ui.uploads.update(|uploads| {
                                uploads.retain(|u| !(u.peer == peer && u.id == stale_id))
                            });
                        }
                        self.reconcile_waiting_upload_flags(inner);
                    }
                    Ok(()) => return Err("locked".into()),
                    Err(_) if self.is_live(vgen) => {
                        self.uploads.set_restore_needed(true);
                    }
                    Err(_) => return Err("locked".into()),
                }
            }
            // R63-P1-3 + R64-P1-4: Record refcounted waiting-slot cancellation BEFORE releasing
            // `Engine::inner` so any in-flight `start_waiting` `StartUpload` cannot promote &
            // dispatch the cancelled file across the lock drop before
            // `cancel_waiting_upload_for_held_with_file` acquires `peer_flush_lock`.
            if let Some(sel_id) = selected {
                self.uploads.begin_waiting_slot_cancel(peer, index, sel_id);
            }
            let waiting_info: (Option<[u8; 16]>, Option<Vec<u8>>, usize) =
                (selected, awaits_att_id, empty_waiting_before);
            waiting_info
        };
        let (waiting, awaits_att_id, empty_waiting_before) = waiting;
        // R64-P1-4: Pair `begin_waiting_slot_cancel` with a `scopeguard` inside `cancel_held_for_gen`
        // so vault teardown or early `?` return before `cancel_waiting_upload_for_held_with_file`
        // never leaks a waiting-slot cancel refcount.
        let _waiting_slot_cancel_guard = scopeguard::guard(waiting, |w| {
            if let Some(sel_id) = w {
                self.uploads.end_waiting_slot_cancel(&peer, index, &sel_id);
            }
        });
        let prefer_awaits_upload = awaits_att_id.is_some();
        if !self.is_live(vgen) {
            return Err("locked".into());
        }
        if let Some(id) = waiting {
            // R62-P2-2 + R63-P1-3: Cancel strictly the selected `WAITING` upload without promoting
            // global cancellation or touching any surviving non-waiting/cross-peer upload sharing `id`.
            Box::pin(self.cancel_waiting_upload_for_held_with_file(peer, index, id, false)).await?;
            // Verify that cancelling `id` actually settled the targeted `awaits_upload` outbox
            // row without being fooled by a surviving colliding `awaits_upload` sibling at `index`
            // (`R50-P2-10`).
            let still_awaits = {
                let guard = self.lock_inner().await;
                if !self.is_live(vgen) {
                    return Err("locked".into());
                }
                let inner = guard.as_ref().ok_or("locked")?;
                let want_explicit = awaits_att_id.as_deref().filter(|b| !b.is_empty());
                inner
                    .contacts
                    .iter()
                    .find(|c| {
                        c.peer == peer && c.state.conversation_gen == expected_conversation_gen
                    })
                    .is_some_and(|c| {
                        if let Some(explicit_id) = want_explicit {
                            c.state.outbox.iter().any(|o| {
                                !o.non_attachment
                                    && o.history_index == index
                                    && o.awaits_upload
                                    && o.attachment_id.as_slice() == explicit_id
                            })
                        } else {
                            let empty_after = c
                                .state
                                .outbox
                                .iter()
                                .filter(|o| {
                                    !o.non_attachment
                                        && o.history_index == index
                                        && o.awaits_upload
                                        && o.attachment_id.is_empty()
                                })
                                .count();
                            empty_after >= empty_waiting_before && empty_waiting_before > 0
                        }
                    })
            };
            if !still_awaits {
                return Ok(());
            }
        }
        let peer_lock = self.queue.peer_flush_lock(&peer);
        let peer_guard = peer_lock.lock().await;
        if !self.is_live(vgen) {
            return Err("locked".into());
        }
        let server_deletes = {
            let mut guard = self.lock_inner().await;
            if !self.is_live(vgen) {
                return Err("locked".into());
            }
            let inner = guard.as_mut().ok_or("locked")?;
            let current_gen = inner
                .contacts
                .iter()
                .find(|c| c.peer == peer)
                .map(|c| c.state.conversation_gen);
            if current_gen != Some(expected_conversation_gen) {
                return Err("chat changed; please retry.".to_string());
            }
            let relayed_commit = inner
                .in_flight_push
                .get(&peer)
                .copied()
                .filter(|f| f.relayed && f.history_index == index)
                .and_then(|relayed| {
                    let c = inner.contacts.iter().find(|c| c.peer == peer)?;
                    if c.state.conversation_gen != relayed.conversation_gen {
                        return None;
                    }
                    let head = c.state.outbox.first()?;
                    if head.history_index == relayed.history_index
                        && head.sealed
                        && head.clock == relayed.clock
                    {
                        let confirm_session = !c.session.needs_new_session()
                            && !c.state.needs_requeue_sealed
                            && (relayed.session_id.is_none()
                                || c.session.active_id() == relayed.session_id.as_ref());
                        Some((head.clone(), confirm_session))
                    } else {
                        None
                    }
                });
            if let Some((head, confirm_session)) = relayed_commit {
                let mut extra_deletes = Vec::new();
                match self
                    .commit_outbox_item(
                        vgen,
                        inner,
                        &peer,
                        &head,
                        Step::Pushed,
                        head.clock,
                        confirm_session,
                        &mut extra_deletes,
                    )
                    .await
                {
                    Ok(super::outbox::CommitOutcome::Committed) => {
                        inner.in_flight_push.remove(&peer);
                        self.clear_approval_backoff(&peer);
                        self.release_if_unheld(inner, &peer, head.history_index);
                        extra_deletes
                    }
                    Ok(super::outbox::CommitOutcome::Aborted) => return Err("locked".into()),
                    Err(e) => return Err(e),
                }
            } else {
                // R49-P2-3: Match the targeted held outbox row explicitly (preferring an
                // `awaits_upload` row when cancelling a waiting upload, and preferring any
                // undispatched row over a colliding dispatched sibling sharing `index`).
                let (outbox_state, require_awaits_upload) = inner
                    .contact(&peer)
                    .map(|contact| {
                        let awaits_undisp = prefer_awaits_upload
                            && contact.state.outbox.iter().any(|o| {
                                o.history_index == index
                                    && !o.non_attachment
                                    && o.awaits_upload
                                    && !o.dispatched
                            });
                        if awaits_undisp {
                            return (Some(false), Some(true));
                        }
                        let awaits_any = prefer_awaits_upload
                            && contact.state.outbox.iter().any(|o| {
                                o.history_index == index && !o.non_attachment && o.awaits_upload
                            });
                        if awaits_any {
                            return (Some(true), Some(true));
                        }
                        if contact
                            .state
                            .outbox
                            .iter()
                            .any(|o| o.history_index == index && !o.dispatched)
                        {
                            (Some(false), None)
                        } else if contact
                            .state
                            .outbox
                            .iter()
                            .any(|o| o.history_index == index)
                        {
                            (Some(true), None)
                        } else {
                            (None, None)
                        }
                    })
                    .unwrap_or((None, None));
                match outbox_state {
                    None => {
                        self.release(&peer, index);
                        return Ok(());
                    }
                    Some(true) => {
                        return Err(
                            "This message was already sent to the server before sign-in expired; \
                             sign in to confirm delivery rather than cancelling it."
                                .into(),
                        );
                    }
                    Some(false) => {
                        let (
                            _,
                            _,
                            cleanup_indices,
                            cleanup_entries,
                            extra_att_ids,
                            extra_waiting_att_ids,
                            expected_by_idx,
                            expected_waiting_by_idx,
                        ) = self
                            .fail_waiting_with_cleanup_matching_with_status(
                                inner,
                                &peer,
                                index,
                                require_awaits_upload,
                            )
                            .await?;
                        let multi_expected: std::collections::BTreeMap<u64, Vec<[u8; 16]>> =
                            expected_by_idx
                                .into_iter()
                                .map(|(idx, id)| (idx, vec![id]))
                                .collect();
                        self.prepare_cancel_uploads_for_failed_with_entries_and_multi_expected_and_waiting_map(
                            inner,
                            &peer,
                            &cleanup_indices,
                            &cleanup_entries,
                            &extra_att_ids,
                            &extra_waiting_att_ids,
                            &multi_expected,
                            &expected_waiting_by_idx,
                        )
                        .await
                    }
                }
            }
        };
        drop(peer_guard);
        if !self.is_live(vgen) {
            return Err("locked".into());
        }
        if !server_deletes.is_empty() {
            self.finish_server_deletes(&peer, server_deletes).await;
        }
        if !self.is_live(vgen) {
            return Err("locked".into());
        }
        self.queue.clear_peer_sign_in_wait(&peer);
        // R25-P2-1: Flush the next message in background mode so cancelling a held message does
        // not pop `Dialog::SignIn` after the user declined sign-in, while still marking the next
        // head in `ui.held` on 403.
        if let Err(e) = self.flush_background(&peer).await
            && self.is_live(vgen)
        {
            self.ui.link.set(Link::Offline(e));
        }
        self.wake();
        Ok(())
    }

    /// Cancel a specific `UPLOAD_STATE_WAITING` record selected by `cancel_held_for_gen` or
    /// `cancel_upload_returning_attempted` (`R62-P2-2`, `R64-P1-4`, `R64-P1-5`), preserving any
    /// surviving non-waiting or cross-peer upload sharing `id` without ever marking `id` globally
    /// cancelled. Callers own the refcounted `begin_waiting_slot_cancel` / `end_waiting_slot_cancel`
    /// guard covering the full async span.
    async fn cancel_waiting_upload_for_held_with_file(
        &self,
        peer: PublicKey,
        index: u64,
        id: [u8; 16],
        had_file: bool,
    ) -> Result<(), String> {
        let vgen = self.vault_gen();
        if !self.is_live(vgen) {
            return Err("locked".into());
        }
        let peer_lock = self.queue.peer_flush_lock(&peer);
        let peer_guard = peer_lock.lock().await;
        if !self.is_live(vgen) {
            return Err("locked".into());
        }
        let should_flush = {
            let mut guard = self.lock_inner().await;
            if !self.is_live(vgen) {
                return Err("locked".into());
            }
            let inner = guard.as_mut().ok_or("locked")?;
            let waiting = match inner.vault.upload(&peer, &id).await {
                _ if !self.is_live(vgen) => return Err("locked".into()),
                Ok(Some(pending)) if !pending.has_started_state() => Some(pending),
                Ok(Some(_)) => {
                    self.reconcile_waiting_upload_flags(inner);
                    return Ok(());
                }
                Ok(None) | Err(crate::vault::Error::Corrupt(_)) => {
                    // R65-P2-7: Settle any stuck `awaits_upload` outbox row or corrupt
                    // `UploadCheckpoint` instead of returning `Ok(())` without cleaning it up.
                    let res = self
                        .settle_corrupt_waiting_upload_with_hint_locked(
                            vgen,
                            inner,
                            &peer,
                            id,
                            Some(index),
                            had_file,
                        )
                        .await;
                    match res {
                        Ok(settled) => {
                            let _ = settled;
                            drop(guard);
                            drop(peer_guard);
                            if settled && self.is_live(vgen) {
                                self.queue.clear_peer_sign_in_wait(&peer);
                                if let Err(e) = self.flush_background(&peer).await
                                    && self.is_live(vgen)
                                {
                                    self.ui.link.set(Link::Offline(e));
                                }
                                self.wake();
                            }
                            return Ok(());
                        }
                        Err(e) => {
                            if self.is_live(vgen) {
                                self.uploads.set_restore_needed(true);
                            }
                            return Err(e);
                        }
                    }
                }
                Err(e) => {
                    if self.is_live(vgen) {
                        self.uploads.set_restore_needed(true);
                    }
                    return Err(describe(&e));
                }
            };
            let Some(waiting) = waiting else {
                self.reconcile_waiting_upload_flags(inner);
                return Ok(());
            };
            let owns_slot = match inner
                .waiting_slot_matches_upload_with(&peer, &waiting, &id, |cid| {
                    (had_file && cid == &id)
                        || self.uploads.has_file_or_pending_cancel_file(&peer, cid)
                })
                .await
            {
                _ if !self.is_live(vgen) => return Err("locked".into()),
                Ok(
                    super::WaitingSlotMatch::Promotable(_)
                    | super::WaitingSlotMatch::Unpromotable(_),
                ) => true,
                Ok(super::WaitingSlotMatch::NotOwned) => false,
                Err(e) => {
                    if self.is_live(vgen) {
                        self.uploads.set_restore_needed(true);
                    }
                    return Err(describe(&e));
                }
            };
            if owns_slot {
                // R65-P2-7: Preserve `had_file` so `fail_waiting_outbox_and_forget_upload_with_file`
                // applies the exact same legacy `W < Z` tie-breaking as the pre-check above.
                if let Err(e) = self
                    .fail_waiting_outbox_and_forget_upload_with_file(
                        vgen,
                        inner,
                        &peer,
                        waiting.history_index,
                        &id,
                        had_file,
                    )
                    .await
                {
                    if self.is_live(vgen) {
                        self.uploads.set_restore_needed(true);
                    }
                    return Err(e);
                }
            } else {
                if !self.slot_still_held(inner, &peer, waiting.history_index) {
                    self.release(&peer, waiting.history_index);
                }
                if let Err(e) = inner.vault.forget_upload(&peer, &id).await {
                    if self.is_live(vgen) {
                        self.uploads.set_restore_needed(true);
                    }
                    return Err(describe(&e));
                }
            }
            if !self.is_live(vgen) {
                return Err("locked".into());
            }
            let has_same_peer_live =
                match Box::pin(inner.has_same_peer_live_outgoing_attachment_ref(&peer, &[], &id))
                    .await
                {
                    _ if !self.is_live(vgen) => return Err("locked".into()),
                    Ok(has) => has,
                    Err(_) => true,
                };
            self.uploads.clear_paused_for_sign_in(&peer, &id);
            if has_same_peer_live {
                self.uploads
                    .remove_file(&(peer, id, attachment_key_hash(&waiting.key)));
                // R63-P2-2: Prune the retired `WAITING` UI card even when a live same-peer sibling
                // shares `id` so clicking Cancel on the stale card cannot later delete the live file.
                self.ui.uploads.update(|uploads| {
                    uploads.retain(|upload| {
                        !(upload.peer == peer
                            && upload.id == id
                            && upload.waiting_history_index == Some(waiting.history_index))
                    });
                });
            } else {
                self.uploads.mark_peer_cancelled(peer, id);
                self.remove_attachment_caches(&peer, &id);
                self.ui.uploads.update(|uploads| {
                    uploads.retain(|upload| !(upload.peer == peer && upload.id == id));
                });
            }
            self.reconcile_waiting_upload_flags(inner);
            owns_slot
        };
        drop(peer_guard);
        if should_flush && self.is_live(vgen) {
            self.queue.clear_peer_sign_in_wait(&peer);
            if let Err(e) = self.flush_background(&peer).await
                && self.is_live(vgen)
            {
                self.ui.link.set(Link::Offline(e));
            }
            self.wake();
        }
        Ok(())
    }

    /// Cancel local state and forget any unstarted or started uploads associated with permanently
    /// failed or cancelled history entries `failed_indices`, returning any server-side HTTP delete
    /// jobs to run AFTER releasing `self.inner.lock()`.
    #[cfg(test)]
    pub(super) async fn prepare_cancel_uploads_for_failed(
        &self,
        inner: &mut Inner<V>,
        peer: &PublicKey,
        failed_indices: &[u64],
    ) -> Vec<ServerDeleteJob> {
        let pre_removal_outbox_positions: Vec<usize> = inner
            .contacts
            .iter()
            .find(|c| c.peer == *peer)
            .map(|c| {
                c.state
                    .outbox
                    .iter()
                    .enumerate()
                    .filter(|(_, o)| failed_indices.contains(&o.history_index))
                    .map(|(pos, _)| pos)
                    .collect()
            })
            .unwrap_or_default();
        self.prepare_cancel_uploads_for_failed_inner(
            inner,
            peer,
            failed_indices,
            &[],
            &[],
            &[],
            &std::collections::BTreeMap::new(),
            &std::collections::BTreeMap::new(),
            failed_indices,
            &pre_removal_outbox_positions,
        )
        .await
    }

    /// Like [`Self::prepare_cancel_uploads_for_failed`], reusing already-loaded `known_entries`
    /// (avoiding transient history re-reads that would strand completed relay blobs, `R37-P2-4`)
    /// and matching any `extra_attachment_ids` (e.g. from `Outgoing.attachment_id` when a refused
    /// history row was missing/corrupt).
    pub(super) async fn prepare_cancel_uploads_for_failed_with_entries(
        &self,
        inner: &mut Inner<impl VaultStore>,
        peer: &PublicKey,
        failed_indices: &[u64],
        known_entries: &[(u64, crate::vault::HistoryEntry)],
        extra_attachment_ids: &[[u8; 16]],
    ) -> Vec<ServerDeleteJob> {
        self.prepare_cancel_uploads_for_failed_with_entries_and_expected(
            inner,
            peer,
            failed_indices,
            known_entries,
            extra_attachment_ids,
            &std::collections::BTreeMap::new(),
        )
        .await
    }

    pub(super) async fn prepare_cancel_uploads_for_failed_with_entries_and_expected<
        S: VaultStore,
    >(
        &self,
        inner: &mut Inner<S>,
        peer: &PublicKey,
        failed_indices: &[u64],
        known_entries: &[(u64, crate::vault::HistoryEntry)],
        extra_attachment_ids: &[[u8; 16]],
        expected_ids: &std::collections::BTreeMap<u64, [u8; 16]>,
    ) -> Vec<ServerDeleteJob> {
        let multi: std::collections::BTreeMap<u64, Vec<[u8; 16]>> = expected_ids
            .iter()
            .map(|(&idx, &id)| (idx, vec![id]))
            .collect();
        self.prepare_cancel_uploads_for_failed_with_entries_and_multi_expected(
            inner,
            peer,
            failed_indices,
            known_entries,
            extra_attachment_ids,
            &multi,
        )
        .await
    }

    pub(super) async fn prepare_cancel_uploads_for_failed_with_entries_and_multi_expected<
        S: VaultStore,
    >(
        &self,
        inner: &mut Inner<S>,
        peer: &PublicKey,
        failed_indices: &[u64],
        known_entries: &[(u64, crate::vault::HistoryEntry)],
        extra_attachment_ids: &[[u8; 16]],
        expected_ids: &std::collections::BTreeMap<u64, Vec<[u8; 16]>>,
    ) -> Vec<ServerDeleteJob> {
        self.prepare_cancel_uploads_for_failed_with_entries_and_multi_expected_and_waiting(
            inner,
            peer,
            failed_indices,
            known_entries,
            extra_attachment_ids,
            &[],
            expected_ids,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) async fn prepare_cancel_uploads_for_failed_with_entries_and_multi_expected_and_waiting<
        S: VaultStore,
    >(
        &self,
        inner: &mut Inner<S>,
        peer: &PublicKey,
        failed_indices: &[u64],
        known_entries: &[(u64, crate::vault::HistoryEntry)],
        extra_attachment_ids: &[[u8; 16]],
        extra_waiting_attachment_ids: &[[u8; 16]],
        expected_ids: &std::collections::BTreeMap<u64, Vec<[u8; 16]>>,
    ) -> Vec<ServerDeleteJob> {
        self.prepare_cancel_uploads_for_failed_with_entries_and_multi_expected_and_waiting_map(
            inner,
            peer,
            failed_indices,
            known_entries,
            extra_attachment_ids,
            extra_waiting_attachment_ids,
            expected_ids,
            &std::collections::BTreeMap::new(),
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) async fn prepare_cancel_uploads_for_failed_with_entries_and_multi_expected_and_waiting_map<
        S: VaultStore,
    >(
        &self,
        inner: &mut Inner<S>,
        peer: &PublicKey,
        failed_indices: &[u64],
        known_entries: &[(u64, crate::vault::HistoryEntry)],
        extra_attachment_ids: &[[u8; 16]],
        extra_waiting_attachment_ids: &[[u8; 16]],
        expected_ids: &std::collections::BTreeMap<u64, Vec<[u8; 16]>>,
        expected_waiting_ids: &std::collections::BTreeMap<u64, Vec<[u8; 16]>>,
    ) -> Vec<ServerDeleteJob> {
        // R59-P1-1: Every production caller has already removed the failed outbox row(s) and
        // committed `Delivery::Failed` to disk before calling post-commit cleanup, so pass empty
        // exclusions so surviving same-`history_index` live outbox/history siblings stay visible.
        Box::pin(self.prepare_cancel_uploads_for_failed_inner(
            inner,
            peer,
            failed_indices,
            known_entries,
            extra_attachment_ids,
            extra_waiting_attachment_ids,
            expected_ids,
            expected_waiting_ids,
            &[],
            &[],
        ))
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn prepare_cancel_uploads_for_failed_inner<S: VaultStore>(
        &self,
        inner: &mut Inner<S>,
        peer: &PublicKey,
        failed_indices: &[u64],
        known_entries: &[(u64, crate::vault::HistoryEntry)],
        extra_attachment_ids: &[[u8; 16]],
        extra_waiting_attachment_ids: &[[u8; 16]],
        expected_ids: &std::collections::BTreeMap<u64, Vec<[u8; 16]>>,
        expected_waiting_ids: &std::collections::BTreeMap<u64, Vec<[u8; 16]>>,
        exclude_history_indices: &[u64],
        exclude_outbox_positions: &[usize],
    ) -> Vec<ServerDeleteJob> {
        if failed_indices.is_empty()
            && extra_attachment_ids.is_empty()
            && extra_waiting_attachment_ids.is_empty()
        {
            return Vec::new();
        }
        let target = inner.delete_job_target(peer);
        struct FailedAttachment {
            index: u64,
            name: String,
            key: Option<Zeroizing<[u8; attachment::KEY_LENGTH]>>,
            fallback_keys: Vec<Zeroizing<[u8; attachment::KEY_LENGTH]>>,
            gone: bool,
            gone_indices: Vec<u64>,
        }
        let single_failed_index = match failed_indices {
            [idx] => Some(*idx),
            _ => None,
        };
        let mut by_id: HashMap<[u8; 16], FailedAttachment> = HashMap::new();
        let mut delivered_ids: std::collections::HashSet<[u8; 16]> =
            std::collections::HashSet::new();
        let mut non_delivered_failed_ids: std::collections::HashSet<[u8; 16]> =
            std::collections::HashSet::new();
        let mut expected_id_by_index: HashMap<u64, Vec<[u8; 16]>> = expected_ids
            .iter()
            .map(|(&idx, ids)| (idx, ids.clone()))
            .collect();
        let mut non_attachment_indices: std::collections::HashSet<u64> =
            std::collections::HashSet::new();
        let mut waiting_only_indices: std::collections::HashSet<u64> =
            std::collections::HashSet::new();
        if let (Some(idx), [att_id]) = (single_failed_index, extra_attachment_ids) {
            let wants = expected_id_by_index.entry(idx).or_default();
            if wants.is_empty() {
                wants.push(*att_id);
            }
        }
        let mut visited_indices: std::collections::HashSet<u64> = std::collections::HashSet::new();
        for &idx in failed_indices {
            if !visited_indices.insert(idx) {
                continue;
            }
            let matching_known: Vec<&crate::vault::HistoryEntry> = known_entries
                .iter()
                .filter(|(i, _)| *i == idx)
                .map(|(_, known)| known)
                .collect();
            // R65-P1-1: Never fall back to `vault.entry(peer, idx)` for a waiting-only failed
            // index (`expected_waiting_ids.contains_key(&idx)` with no concrete non-waiting ID
            // expectation) — an unrelated colliding disk entry (e.g. incoming attachment or text
            // message at `idx`) must neither enter `by_id` nor populate `non_attachment_indices`.
            let skip_disk_entry_fallback = matching_known.is_empty()
                && expected_waiting_ids.contains_key(&idx)
                && !expected_id_by_index
                    .get(&idx)
                    .is_some_and(|wants| !wants.is_empty());
            let loaded_entry = if !matching_known.is_empty() || skip_disk_entry_fallback {
                None
            } else {
                inner
                    .vault
                    .entry(peer, idx)
                    .await
                    .ok()
                    .flatten()
                    .map(crate::vault::ZeroizingHistoryEntry::new)
            };
            let entries_for_idx: Vec<&crate::vault::HistoryEntry> = if !matching_known.is_empty() {
                matching_known
            } else {
                loaded_entry
                    .as_ref()
                    .and_then(|g| g.as_ref())
                    .into_iter()
                    .collect()
            };
            let mut idx_has_waiting_placeholder = false;
            let mut idx_has_non_attachment = false;
            let mut idx_has_contentless = false;
            let mut idx_has_concrete_or_other_att = false;
            for entry in entries_for_idx {
                // R65-P1-1: Failed outbox batches cancel strictly OUTGOING uploads; an incoming
                // message colliding at `idx` must never enter `by_id`, `expected_id_by_index`, or
                // `non_attachment_indices`.
                if !entry.outgoing {
                    continue;
                }
                match entry.content.as_ref().and_then(|c| c.kind.as_ref()) {
                    Some(Kind::Attachment(pointer)) => {
                        if pointer.id.is_empty() {
                            idx_has_waiting_placeholder = true;
                        } else if let Ok(id) = <[u8; 16]>::try_from(pointer.id.as_slice()) {
                            idx_has_concrete_or_other_att = true;
                            // R40-P1-1 + R45-P1-1 + R61-P2-6: Enforce per-index expected
                            // attachment IDs (supporting multiple distinct IDs sharing `idx`) so
                            // a mismatched disk history row at `idx` can never queue a relay
                            // delete for an unrelated attachment.
                            if let Some(wants) = expected_id_by_index.get(&idx)
                                && !wants.is_empty()
                                && !wants.contains(&id)
                            {
                                continue;
                            }
                            let wants = expected_id_by_index.entry(idx).or_default();
                            if !wants.contains(&id) {
                                wants.push(id);
                            }
                            // R59-P1-2 + R60-P1-2: Never schedule relay deletion or upload
                            // cancellation for an already-delivered (`Sent`/`Read`/`Downloaded`,
                            // `!gone`) history entry, while still pinning `expected_id_by_index`
                            // so `matched_by_index` cannot tear down a competing checkpoint at `idx`.
                            if !entry.gone
                                && matches!(
                                    entry.delivery(),
                                    Delivery::Sent | Delivery::Read | Delivery::Downloaded
                                )
                            {
                                delivered_ids.insert(id);
                                continue;
                            }
                            let key =
                                copy_zeroizing_array::<{ attachment::KEY_LENGTH }>(&pointer.key);
                            non_delivered_failed_ids.insert(id);
                            // R61-P2-9 + R65-P3-2: Merge duplicate same-ID entries across
                            // multi-index batches so a `gone: true` or keyless duplicate never
                            // clobbers a `!gone` entry or discards a valid delete key, while
                            // preserving ALL `gone` indices for reactive `ui.gone` updates.
                            by_id
                                .entry(id)
                                .and_modify(|existing| {
                                    if entry.gone && !existing.gone_indices.contains(&idx) {
                                        existing.gone_indices.push(idx);
                                    }
                                    if existing.gone && !entry.gone {
                                        existing.gone = false;
                                        existing.index = idx;
                                        if !pointer.name.is_empty() {
                                            existing.name = pointer.name.clone();
                                        }
                                    } else if existing.name.is_empty() && !pointer.name.is_empty() {
                                        existing.name = pointer.name.clone();
                                    }
                                    if let Some(new_key) = key.clone() {
                                        match &existing.key {
                                            None => existing.key = Some(new_key),
                                            Some(primary)
                                                if primary.as_slice() != new_key.as_slice() =>
                                            {
                                                push_unique_delete_key(
                                                    &mut existing.fallback_keys,
                                                    new_key,
                                                );
                                            }
                                            Some(_) => {}
                                        }
                                    }
                                })
                                .or_insert(FailedAttachment {
                                    index: idx,
                                    name: pointer.name.clone(),
                                    key,
                                    fallback_keys: Vec::new(),
                                    gone: entry.gone,
                                    gone_indices: if entry.gone { vec![idx] } else { Vec::new() },
                                });
                        } else {
                            idx_has_concrete_or_other_att = true;
                        }
                    }
                    Some(_) => {
                        idx_has_non_attachment = true;
                    }
                    None => {
                        idx_has_contentless = true;
                    }
                }
            }
            // R62-P2-4 + R65-P1-1: Only classify `idx` as `waiting_only_indices` or
            // `non_attachment_indices` when EVERY entry at `idx` belongs solely to that category
            // and no concrete/started attachment entry or explicit attachment/waiting expectation
            // shares `idx`.
            let idx_has_expected_id = expected_id_by_index
                .get(&idx)
                .is_some_and(|wants| !wants.is_empty());
            let idx_has_expected_waiting_id = expected_waiting_ids.contains_key(&idx);
            if idx_has_waiting_placeholder
                && !idx_has_concrete_or_other_att
                && !idx_has_non_attachment
                && !idx_has_contentless
            {
                waiting_only_indices.insert(idx);
            } else if (idx_has_non_attachment || idx_has_contentless)
                && !idx_has_expected_id
                && !idx_has_expected_waiting_id
                && !idx_has_waiting_placeholder
                && !idx_has_concrete_or_other_att
            {
                non_attachment_indices.insert(idx);
            }
        }
        let server = inner.server.clone();
        let (uploads, uploads_failed) = match inner.vault.uploads(Some(peer)).await {
            Ok(uploads) => (uploads, false),
            Err(_) => (Vec::new(), true),
        };
        let mut handled_ids = std::collections::HashSet::new();
        let mut deferred_forget_ids = std::collections::HashSet::new();
        let mut jobs = Vec::new();
        // R58-P1-1 + R59-P1-1 + R59-P2-4: Cache live sibling protection per attachment ID
        // (`Some((prot, same_peer_live_outbox))`, or `None` when a transient IDB read error makes
        // sibling classification indeterminate — failing closed without cancelling or deleting).
        let mut sibling_cache: HashMap<
            [u8; 16],
            Option<(super::AttachmentSiblingProtection, bool)>,
        > = HashMap::new();
        let mut classify_sibling =
            async |inner: &Inner<S>,
                   id: [u8; 16]|
                   -> Option<(super::AttachmentSiblingProtection, bool)> {
                if let Some(&cached) = sibling_cache.get(&id) {
                    return cached;
                }
                let prot = match Box::pin(inner.classify_attachment_sibling_protection(
                    peer,
                    exclude_history_indices,
                    exclude_outbox_positions,
                    &id,
                ))
                .await
                {
                    Ok(p) => p,
                    Err(_) => {
                        sibling_cache.insert(id, None);
                        return None;
                    }
                };
                let same_peer_live_outbox =
                    if prot == super::AttachmentSiblingProtection::SamePeerLive {
                        match Box::pin(inner.has_same_peer_live_outbox_for_attachment(
                            peer,
                            exclude_outbox_positions,
                            &id,
                        ))
                        .await
                        {
                            Ok(has) => has,
                            Err(_) => {
                                sibling_cache.insert(id, None);
                                return None;
                            }
                        }
                    } else {
                        false
                    };
                let res = Some((prot, same_peer_live_outbox));
                sibling_cache.insert(id, res);
                res
            };
        let peer_local_cleanup = |id: [u8; 16]| {
            self.uploads.mark_peer_cancelled(*peer, id);
            self.uploads.clear_server_completed_for_peer(peer, &id);
            self.uploads.clear_paused_for_sign_in(peer, &id);
            self.remove_attachment_caches(peer, &id);
            self.ui
                .uploads
                .update(|uploads| uploads.retain(|item| !(item.peer == *peer && item.id == id)));
        };
        let peer_local_ui_cleanup_without_cancel = |id: [u8; 16]| {
            self.uploads.clear_server_completed_for_peer(peer, &id);
            self.uploads.clear_paused_for_sign_in(peer, &id);
            self.remove_attachment_caches(peer, &id);
            self.ui
                .uploads
                .update(|uploads| uploads.retain(|item| !(item.peer == *peer && item.id == id)));
        };
        let push_peer_forget_drop_local =
            |jobs: &mut Vec<ServerDeleteJob>, id: [u8; 16], hist_idx: Option<u64>| {
                // R60-P1-5: Pass `relay_deleted: false` when retrying peer-scoped `forget_upload`
                // on a preserved live sibling so Sync Loop 1 replays `forget_upload_if_target_matches`
                // without marking surviving rows gone or blocking future `needs_note_gone` upgrades.
                jobs.push(ServerDeleteJob::for_drop_local_only(
                    server.clone(),
                    id,
                    hist_idx,
                    target,
                    DurableClearScope::None,
                    false,
                    false,
                    true,
                ));
            };
        let sync_gone_ui = |item: &FailedAttachment| {
            if !item.gone_indices.is_empty() {
                self.ui.gone.update(|gone| {
                    for &gidx in &item.gone_indices {
                        gone.insert((*peer, gidx));
                    }
                });
            }
        };
        let mut protected_waiting_ids: std::collections::HashSet<[u8; 16]> =
            std::collections::HashSet::new();
        let waiting_has_explicit_surviving_owner = |inner: &Inner<S>, id: &[u8; 16]| -> bool {
            inner.contacts.iter().any(|c| {
                c.peer == *peer
                    && c.state.outbox.iter().enumerate().any(|(pos, o)| {
                        !exclude_outbox_positions.contains(&pos)
                            && !o.non_attachment
                            && o.awaits_upload
                            && o.attachment_id.as_slice() == id.as_slice()
                    })
            })
        };
        let waiting_upload_has_surviving_owner = |inner: &Inner<S>,
                                                  id: &[u8; 16],
                                                  pending: Option<&PendingUpload>,
                                                  history_index: Option<u64>|
         -> bool {
            if waiting_has_explicit_surviving_owner(inner, id) {
                return true;
            }
            let Some(hidx) = history_index else {
                return false;
            };
            // R65-P1-3: Never let a surviving legacy empty-ID waiting sibling at `hidx` claim
            // an explicit-ID failed waiting upload (`extra_waiting_attachment_ids` /
            // `expected_waiting_ids`), and verify `content_digest` against `pending`'s
            // placeholder metadata whenever both are available.
            if extra_waiting_attachment_ids.contains(id)
                || expected_waiting_ids.values().any(|ids| ids.contains(id))
            {
                return false;
            }
            let pending_placeholder_digest = pending.map(|p| {
                crate::vault::content_kind_digest_of(&Kind::Attachment(AttachmentPointer {
                    id: Vec::new(),
                    key: Vec::new(),
                    size: p.size,
                    name: p.name.clone(),
                    mime: p.mime.clone(),
                    expires: 0,
                }))
            });
            inner.contacts.iter().any(|c| {
                c.peer == *peer
                    && c.state.outbox.iter().enumerate().any(|(pos, o)| {
                        if exclude_outbox_positions.contains(&pos)
                            || o.non_attachment
                            || !o.awaits_upload
                            || !o.attachment_id.is_empty()
                            || o.history_index != hidx
                        {
                            return false;
                        }
                        if let Some(ref expected_dig) = pending_placeholder_digest
                            && o.content_digest.len() == 32
                        {
                            return o.content_digest.as_slice() == expected_dig.as_slice();
                        }
                        true
                    })
            })
        };
        let waiting_record_targeted_for_cancel = |id: &[u8; 16], hidx: u64| -> bool {
            extra_waiting_attachment_ids.contains(id)
                || (failed_indices.contains(&hidx)
                    && !non_attachment_indices.contains(&hidx)
                    && if let Some(wants) = expected_waiting_ids.get(&hidx) {
                        wants.is_empty() || wants.contains(id)
                    } else {
                        !expected_id_by_index
                            .get(&hidx)
                            .is_some_and(|wants| !wants.is_empty())
                    })
        };
        for (_, pending) in uploads {
            let Ok(id) = <[u8; 16]>::try_from(pending.id.as_slice()) else {
                continue;
            };
            if delivered_ids.contains(&id) && !non_delivered_failed_ids.contains(&id) {
                handled_ids.insert(id);
                continue;
            }
            let is_started = pending.has_started_state();
            // R64-P2-3 + R65-P1-3: Never cancel a waiting upload whose `awaits_upload` outbox
            // owner still survives, and record its ID in `protected_waiting_ids` so Loops 2, 3,
            // and 4 preserve its `PendingUpload`, `File`, waiting UI card, and uncancelled state.
            if !is_started
                && waiting_upload_has_surviving_owner(
                    inner,
                    &id,
                    Some(&pending),
                    Some(pending.history_index),
                )
            {
                protected_waiting_ids.insert(id);
                continue;
            }
            let matched_by_id = is_started && by_id.contains_key(&id);
            let matched_index = if matched_by_id {
                by_id.get(&id).map(|item| item.index)
            } else {
                None
            }
            .or_else(|| {
                (pending.has_announced_state() || !is_started)
                    .then_some(pending.history_index)
                    .filter(|idx| {
                        failed_indices.contains(idx)
                            && !non_attachment_indices.contains(idx)
                            && (!is_started || !waiting_only_indices.contains(idx))
                            && if is_started {
                                // R63-P1-5: Never let a waiting-only row's ID or an absent
                                // non-waiting expectation match a started/announced upload on a
                                // mixed index whose failed rows had waiting expectations.
                                if let Some(wants) = expected_id_by_index.get(idx)
                                    && !wants.is_empty()
                                {
                                    wants.contains(&id)
                                } else {
                                    !expected_waiting_ids.contains_key(idx)
                                }
                            } else if let Some(wants) = expected_waiting_ids.get(idx) {
                                wants.is_empty() || wants.contains(&id)
                            } else {
                                !expected_id_by_index
                                    .get(idx)
                                    .is_some_and(|wants| !wants.is_empty())
                            }
                    })
            });
            let matched_extra = if is_started {
                extra_attachment_ids.contains(&id)
            } else {
                extra_waiting_attachment_ids.contains(&id)
            };
            if matched_index.is_none() && !matched_by_id && !matched_extra {
                continue;
            }
            let job_history_index =
                matched_index.or_else(|| matched_extra.then_some(single_failed_index).flatten());
            let is_started_pending = is_started;
            if is_started_pending {
                let Some((prot, same_peer_live_outbox)) = classify_sibling(inner, id).await else {
                    handled_ids.insert(id);
                    self.uploads.set_restore_needed(true);
                    continue;
                };
                match prot {
                    super::AttachmentSiblingProtection::SamePeerLive => {
                        handled_ids.insert(id);
                        // R64-P3-2 + R65-P3-2: Keep row-local `ui.gone` synchronized for ALL failed
                        // gone entries even when a surviving same-peer sibling preserves the attachment.
                        if let Some(item) = by_id.get(&id) {
                            sync_gone_ui(item);
                        }
                        // R60-P1-2: Never `mark_peer_cancelled`, evict decrypted media caches, or
                        // forget an active/incomplete streaming upload while a live same-peer
                        // reference exists (only clean up a confirmed-complete non-running
                        // `PendingUpload` with no live outbox or durable tag-25 row).
                        if !same_peer_live_outbox
                            && !self.uploads.is_running(&id)
                            && !(!self.uploads.is_confirmed_deleted(&id)
                                && inner.has_any_durable_pending_attachment_delete(peer, &id))
                        {
                            let chunks = attachment::chunk_count(pending.size);
                            let is_complete = self.uploads.is_server_completed(&id)
                                || u64::from(pending.uploaded) >= chunks
                                || inner
                                    .vault
                                    .chunks_kept(peer, &pending.id)
                                    .await
                                    .is_ok_and(|kept| u64::from(kept) >= chunks);
                            if is_complete {
                                if inner.vault.forget_upload(peer, &id).await.is_err() {
                                    self.uploads.set_restore_needed(true);
                                } else {
                                    self.uploads.clear_paused_for_sign_in(peer, &id);
                                    self.ui.uploads.update(|uploads| {
                                        uploads
                                            .retain(|item| !(item.peer == *peer && item.id == id))
                                    });
                                }
                            }
                        }
                        continue;
                    }
                    super::AttachmentSiblingProtection::CrossPeerLive => {
                        if let Some(item) = by_id.get(&id) {
                            sync_gone_ui(item);
                        }
                        // R62-P3-2: Snapshot completion evidence BEFORE `peer_local_cleanup` clears
                        // `peer`'s `server_completed` marker.
                        let was_server_completed = self.uploads.is_server_completed(&id);
                        peer_local_cleanup(id);
                        let chunks = attachment::chunk_count(pending.size);
                        let is_complete = was_server_completed
                            || u64::from(pending.uploaded) >= chunks
                            || inner
                                .vault
                                .chunks_kept(peer, &pending.id)
                                .await
                                .is_ok_and(|kept| u64::from(kept) >= chunks);
                        let mut deferred_forget = false;
                        if is_complete {
                            handled_ids.insert(id);
                        } else {
                            // R63-P2-4: Gate `item.key`/`item.fallback_keys` on
                            // `!is_confirmed_deleted(&id)` (not `!item.gone`) so row-local
                            // unconfirmed `item.gone` entries still contribute delete keys.
                            let confirmed_deleted = self.uploads.is_confirmed_deleted(&id);
                            let extra_key = by_id.get(&id).and_then(|item| {
                                (!confirmed_deleted).then(|| item.key.clone()).flatten()
                            });
                            if let Some(mut job) = server_delete_job_for_started_pending(
                                &server,
                                id,
                                job_history_index,
                                target,
                                &pending,
                                extra_key,
                                true,
                            ) {
                                if let Some(item) = by_id.get(&id)
                                    && !confirmed_deleted
                                {
                                    for fb in &item.fallback_keys {
                                        push_unique_delete_key(
                                            &mut job.fallback_delete_keys,
                                            fb.clone(),
                                        );
                                    }
                                }
                                downgrade_server_delete_job_to_conditional(&mut job);
                                handled_ids.insert(id);
                                deferred_forget = true;
                                jobs.push(job);
                            } else if by_id
                                .get(&id)
                                .is_some_and(|item| !confirmed_deleted && item.key.is_some())
                            {
                                deferred_forget = true;
                                deferred_forget_ids.insert(id);
                            } else {
                                handled_ids.insert(id);
                            }
                        }
                        let keep_for_durable = !self.uploads.is_confirmed_deleted(&id)
                            && inner.has_any_durable_pending_attachment_delete(peer, &id);
                        if !deferred_forget
                            && !keep_for_durable
                            && inner.vault.forget_upload(peer, &id).await.is_err()
                        {
                            push_peer_forget_drop_local(&mut jobs, id, job_history_index);
                        }
                        continue;
                    }
                    super::AttachmentSiblingProtection::None => {}
                }
            }
            if is_started_pending {
                self.uploads.mark_cancelled(id);
                self.uploads.clear_server_completed(&id);
                self.remove_attachment_caches(peer, &id);
                self.ui
                    .uploads
                    .update(|uploads| uploads.retain(|item| item.id != id));
            } else {
                // R62-P2-12: Guard waiting local cleanup against live same-peer siblings so a
                // waiting record sharing `id` never peer-cancels or wipes caches for a live copy.
                let has_same_peer_live =
                    Box::pin(inner.has_same_peer_live_outgoing_attachment_ref(peer, &[], &id))
                        .await
                        .unwrap_or(true);
                self.uploads.clear_paused_for_sign_in(peer, &id);
                if has_same_peer_live {
                    self.uploads
                        .remove_file(&(*peer, id, attachment_key_hash(&pending.key)));
                    self.ui.uploads.update(|uploads| {
                        uploads.retain(|item| {
                            !(item.peer == *peer
                                && item.id == id
                                && item.waiting_history_index == Some(pending.history_index))
                        })
                    });
                } else {
                    self.uploads.mark_peer_cancelled(*peer, id);
                    self.remove_attachment_caches(peer, &id);
                    self.ui.uploads.update(|uploads| {
                        uploads.retain(|item| !(item.peer == *peer && item.id == id))
                    });
                }
            }
            let mut deferred_forget = false;
            if is_started_pending {
                if let Some(item) = by_id.get(&id) {
                    sync_gone_ui(item);
                }
                let confirmed_deleted = self.uploads.is_confirmed_deleted(&id);
                let extra_key = by_id
                    .get(&id)
                    .and_then(|item| (!confirmed_deleted).then(|| item.key.clone()).flatten());
                if let Some(mut job) = server_delete_job_for_started_pending(
                    &server,
                    id,
                    job_history_index,
                    target,
                    &pending,
                    extra_key,
                    true,
                ) {
                    if let Some(item) = by_id.get(&id)
                        && !confirmed_deleted
                    {
                        for fb in &item.fallback_keys {
                            push_unique_delete_key(&mut job.fallback_delete_keys, fb.clone());
                        }
                    }
                    handled_ids.insert(id);
                    deferred_forget = true;
                    jobs.push(job);
                } else if by_id
                    .get(&id)
                    .is_some_and(|item| !confirmed_deleted && item.key.is_some())
                {
                    // Leave `id` out of `handled_ids` so the `by_id` pass below schedules
                    // `DeleteCompleted` via `pointer.key` and forgets IDB only after confirmation.
                    deferred_forget = true;
                    deferred_forget_ids.insert(id);
                } else {
                    handled_ids.insert(id);
                }
            } else {
                handled_ids.insert(id);
            }
            let keep_for_durable = !self.uploads.is_confirmed_deleted(&id)
                && inner.has_any_durable_pending_attachment_delete(peer, &id);
            if !deferred_forget
                && !keep_for_durable
                && inner.vault.forget_upload(peer, &id).await.is_err()
            {
                if !is_started_pending
                    && Box::pin(inner.has_same_peer_live_outgoing_attachment_ref(peer, &[], &id))
                        .await
                        .unwrap_or(true)
                {
                    self.uploads.set_restore_needed(true);
                } else {
                    // R33-P2-3: Enqueue `pending_cancellations` (NOT solely `restore_needed`,
                    // which skips `is_cancelled(&id)`) so failed `forget_upload` retries and cleans
                    // IDB.
                    self.uploads.insert_pending_cancel(*peer, id);
                }
            }
        }
        // R32-P3-3 + R33-P2-3 + R36-P2-5 + R39-P2-1 + R40-P1-1 + R41-P2-4: Also clean up tracked
        // checkpoints matching `failed_indices` (guarded against conflicting
        // `expected_id_by_index` / non-attachment / waiting-only rows) or `by_id` /
        // `extra_attachment_ids` when `vault.uploads(Some(peer))` failed transiently.
        for cp in inner.vault.tracked_upload_checkpoints(Some(peer)) {
            let Ok(id) = <[u8; 16]>::try_from(cp.id.as_slice()) else {
                continue;
            };
            if handled_ids.contains(&id)
                || deferred_forget_ids.contains(&id)
                || protected_waiting_ids.contains(&id)
            {
                continue;
            }
            if delivered_ids.contains(&id) && !non_delivered_failed_ids.contains(&id) {
                handled_ids.insert(id);
                continue;
            }
            let cp_is_waiting = cp.upload_state == crate::vault::UPLOAD_STATE_WAITING;
            if cp_is_waiting {
                let owned_by_survivor = if waiting_has_explicit_surviving_owner(inner, &id) {
                    true
                } else if waiting_upload_has_surviving_owner(
                    inner,
                    &id,
                    None,
                    Some(cp.history_index),
                ) {
                    match inner.vault.upload(peer, &id).await {
                        Ok(Some(pending)) if !pending.has_started_state() => {
                            waiting_upload_has_surviving_owner(
                                inner,
                                &id,
                                Some(&pending),
                                Some(pending.history_index),
                            )
                        }
                        Ok(Some(_)) => false,
                        Ok(None) | Err(crate::vault::Error::Corrupt(_)) => {
                            waiting_upload_has_surviving_owner(
                                inner,
                                &id,
                                None,
                                Some(cp.history_index),
                            )
                        }
                        Err(_) => true,
                    }
                } else {
                    false
                };
                if owned_by_survivor {
                    protected_waiting_ids.insert(id);
                    continue;
                }
            }
            let matched_extra = if cp_is_waiting {
                extra_waiting_attachment_ids.contains(&id)
            } else {
                extra_attachment_ids.contains(&id)
            };
            let matched_by_index = failed_indices.contains(&cp.history_index)
                && !non_attachment_indices.contains(&cp.history_index)
                && match cp.upload_state {
                    crate::vault::UPLOAD_STATE_WAITING => {
                        if let Some(wants) = expected_waiting_ids.get(&cp.history_index) {
                            wants.is_empty() || wants.contains(&id)
                        } else {
                            !expected_id_by_index
                                .get(&cp.history_index)
                                .is_some_and(|wants| !wants.is_empty())
                        }
                    }
                    crate::vault::UPLOAD_STATE_ANNOUNCED => {
                        !waiting_only_indices.contains(&cp.history_index)
                            && if let Some(wants) = expected_id_by_index.get(&cp.history_index)
                                && !wants.is_empty()
                            {
                                wants.contains(&id)
                            } else {
                                !expected_waiting_ids.contains_key(&cp.history_index)
                            }
                    }
                    _ => false,
                };
            let matched_by_id = !cp_is_waiting && by_id.contains_key(&id);
            let matched = matched_by_id || matched_extra || matched_by_index;
            if !matched {
                continue;
            }
            let cp_history_index = if cp.upload_state == crate::vault::UPLOAD_STATE_ANNOUNCED {
                Some(cp.history_index)
            } else if let Some(item) = by_id.get(&id) {
                Some(item.index)
            } else if matched_extra {
                single_failed_index
            } else {
                None
            };
            // R62-P2-12 + R65-P1-3: Restrict waiting fast-path strictly to `UPLOAD_STATE_WAITING`
            // (routing protobuf-default `upload_state == 0` checkpoints through `vault.upload`
            // point-reads BEFORE deferring to Loop 3 or erasing), and guard waiting local cleanup /
            // `forget_upload` against live same-peer siblings and unconfirmed durable tag-25 rows.
            if cp_is_waiting {
                let has_same_peer_live =
                    Box::pin(inner.has_same_peer_live_outgoing_attachment_ref(peer, &[], &id))
                        .await
                        .unwrap_or(true);
                self.uploads.clear_paused_for_sign_in(peer, &id);
                if has_same_peer_live {
                    self.uploads
                        .remove_file(&(*peer, id, attachment_key_hash(&[])));
                    self.ui.uploads.update(|uploads| {
                        uploads.retain(|item| {
                            !(item.peer == *peer
                                && item.id == id
                                && item.waiting_history_index == Some(cp.history_index))
                        })
                    });
                } else {
                    peer_local_cleanup(id);
                }
                handled_ids.insert(id);
                let keep_for_durable = !self.uploads.is_confirmed_deleted(&id)
                    && inner.has_any_durable_pending_attachment_delete(peer, &id);
                if !keep_for_durable && inner.vault.forget_upload(peer, &id).await.is_err() {
                    if has_same_peer_live {
                        self.uploads.set_restore_needed(true);
                    } else {
                        self.uploads.insert_pending_cancel(*peer, id);
                    }
                }
            } else if cp.upload_state != 0
                && let Some(item) = by_id.get(&id)
                && ((item.gone && self.uploads.is_confirmed_deleted(&id))
                    || (!item.gone && item.key.is_some()))
            {
                // R61-P2-2: Defer `item.gone` to Loop 3 ONLY when globally confirmed deleted so
                // row-local `!global_confirmed` `item.gone` checkpoints still point-read
                // `vault.upload(peer, &id)` and schedule relay cleanup when `uploads_failed`.
                deferred_forget_ids.insert(id);
            } else {
                // R62-P3-5 + R65-P3-2: Preserve reactive `ui.gone` update when Loop 2 handles a
                // row-local `!is_confirmed_deleted` `item.gone` checkpoint directly instead of
                // Loop 3.
                if let Some(item) = by_id.get(&id) {
                    sync_gone_ui(item);
                }
                let Some((prot, _same_peer_live_outbox)) = classify_sibling(inner, id).await else {
                    handled_ids.insert(id);
                    self.uploads.set_restore_needed(true);
                    continue;
                };
                if prot == super::AttachmentSiblingProtection::SamePeerLive {
                    // R60-P1-2: Never `mark_peer_cancelled`, evict media caches, or forget a
                    // checkpoint while a live same-peer reference exists (defer completed cleanup
                    // to `restore_uploads_from_vault` if `uploads_failed`).
                    handled_ids.insert(id);
                    if uploads_failed {
                        self.uploads.set_restore_needed(true);
                    }
                    continue;
                }
                let cross_peer_live = prot == super::AttachmentSiblingProtection::CrossPeerLive;
                let keep_for_durable = !self.uploads.is_confirmed_deleted(&id)
                    && inner.has_any_durable_pending_attachment_delete(peer, &id);
                // `STARTED`/`ANNOUNCED` (or state-0) checkpoint missing from `by_id`, OR only a
                // keyless/row-local-gone failed tombstone exists in `by_id`: point-read
                // `vault.upload` before forgetting so we never destroy the sole surviving upload
                // token / delete key, never erase a surviving waiting upload (`R65-P1-3`), and
                // promote global cancellation ONLY when confirmed started with no live sibling
                // (`R57-P2-2`, `R58-P1-1`).
                match inner.vault.upload(peer, &id).await {
                    Ok(Some(pending)) if pending.has_started_state() => {
                        let was_server_completed = self.uploads.is_server_completed(&id);
                        if cross_peer_live {
                            peer_local_cleanup(id);
                        } else {
                            self.uploads.mark_cancelled(id);
                            self.uploads.clear_server_completed(&id);
                            self.uploads.clear_paused_for_sign_in(peer, &id);
                            self.remove_attachment_caches(peer, &id);
                            self.ui
                                .uploads
                                .update(|uploads| uploads.retain(|item| item.id != id));
                        }
                        let is_complete = cross_peer_live
                            && (was_server_completed
                                || u64::from(pending.uploaded)
                                    >= attachment::chunk_count(pending.size)
                                || inner.vault.chunks_kept(peer, &pending.id).await.is_ok_and(
                                    |k| u64::from(k) >= attachment::chunk_count(pending.size),
                                ));
                        let mut deferred_forget = false;
                        let extra_key = by_id.get(&id).and_then(|item| item.key.clone());
                        if !is_complete
                            && let Some(mut job) = server_delete_job_for_started_pending(
                                &server,
                                id,
                                cp_history_index,
                                target,
                                &pending,
                                extra_key,
                                true,
                            )
                        {
                            if let Some(item) = by_id.get(&id) {
                                for fb in &item.fallback_keys {
                                    push_unique_delete_key(
                                        &mut job.fallback_delete_keys,
                                        fb.clone(),
                                    );
                                }
                            }
                            if cross_peer_live {
                                downgrade_server_delete_job_to_conditional(&mut job);
                            }
                            handled_ids.insert(id);
                            deferred_forget = true;
                            jobs.push(job);
                        }
                        if !deferred_forget {
                            handled_ids.insert(id);
                            if !keep_for_durable
                                && inner.vault.forget_upload(peer, &id).await.is_err()
                            {
                                if cross_peer_live {
                                    push_peer_forget_drop_local(&mut jobs, id, cp_history_index);
                                } else {
                                    self.uploads.insert_pending_cancel(*peer, id);
                                }
                            }
                        }
                    }
                    Ok(Some(pending)) => {
                        // R65-P1-3: Protobuf-default `upload_state == 0` checkpoint whose
                        // `PendingUpload` is actually a WAITING upload (`!has_started_state()`).
                        // Protect it if a surviving waiting owner exists OR if it was only matched
                        // via non-waiting `by_id`/`extra_attachment_ids`.
                        if waiting_upload_has_surviving_owner(
                            inner,
                            &id,
                            Some(&pending),
                            Some(pending.history_index),
                        ) || !waiting_record_targeted_for_cancel(&id, pending.history_index)
                        {
                            protected_waiting_ids.insert(id);
                            continue;
                        }
                        let has_same_peer_live = Box::pin(
                            inner.has_same_peer_live_outgoing_attachment_ref(peer, &[], &id),
                        )
                        .await
                        .unwrap_or(true);
                        self.uploads.clear_paused_for_sign_in(peer, &id);
                        if has_same_peer_live {
                            self.uploads.remove_file(&(
                                *peer,
                                id,
                                attachment_key_hash(&pending.key),
                            ));
                            self.ui.uploads.update(|uploads| {
                                uploads.retain(|item| {
                                    !(item.peer == *peer
                                        && item.id == id
                                        && item.waiting_history_index
                                            == Some(pending.history_index))
                                })
                            });
                        } else {
                            peer_local_cleanup(id);
                        }
                        handled_ids.insert(id);
                        if !keep_for_durable && inner.vault.forget_upload(peer, &id).await.is_err()
                        {
                            if has_same_peer_live {
                                self.uploads.set_restore_needed(true);
                            } else {
                                self.uploads.insert_pending_cancel(*peer, id);
                            }
                        }
                    }
                    Ok(None) | Err(crate::vault::Error::Corrupt(_)) => {
                        // R63-P2-4: When the checkpoint affirmatively proves `STARTED`/`ANNOUNCED`
                        // state and `by_id` holds an unconfirmed delete key (e.g. row-local
                        // `!is_confirmed_deleted` `item.gone` with a missing/corrupt `PendingUpload`),
                        // schedule `DeleteCompleted`/`DeleteCompletedIfIncomplete` and defer
                        // `forget_upload` instead of dropping the key.
                        let cp_confirmed_started = matches!(
                            cp.upload_state,
                            crate::vault::UPLOAD_STATE_STARTED
                                | crate::vault::UPLOAD_STATE_ANNOUNCED
                        );
                        if cp_confirmed_started
                            && !self.uploads.is_confirmed_deleted(&id)
                            && let Some(item) = by_id.get(&id)
                            && let Some(ref key) = item.key
                        {
                            let was_server_completed = self.uploads.is_server_completed(&id);
                            let mut deferred_forget = false;
                            if cross_peer_live {
                                peer_local_cleanup(id);
                                if !was_server_completed {
                                    deferred_forget = true;
                                    jobs.push(ServerDeleteJob {
                                        server: server.clone(),
                                        id,
                                        history_index: Some(item.index),
                                        target,
                                        name: item.name.clone(),
                                        kind: ServerDeleteKind::DeleteCompletedIfIncomplete(
                                            key.clone(),
                                        ),
                                        fallback_delete_keys: item.fallback_keys.clone(),
                                        fallback_upload_tokens: Vec::new(),
                                        pre_rejected_keys: Vec::new(),
                                        pre_rejected_upload_tokens: Vec::new(),
                                        forget_after_delete: true,
                                        preserve_waiting_id: false,
                                    });
                                }
                            } else {
                                self.uploads.mark_cancelled(id);
                                self.uploads.clear_server_completed(&id);
                                self.uploads.clear_paused_for_sign_in(peer, &id);
                                self.remove_attachment_caches(peer, &id);
                                self.ui
                                    .uploads
                                    .update(|uploads| uploads.retain(|u| u.id != id));
                                deferred_forget = true;
                                jobs.push(ServerDeleteJob {
                                    server: server.clone(),
                                    id,
                                    history_index: Some(item.index),
                                    target,
                                    name: item.name.clone(),
                                    kind: ServerDeleteKind::DeleteCompleted(key.clone()),
                                    fallback_delete_keys: item.fallback_keys.clone(),
                                    fallback_upload_tokens: Vec::new(),
                                    pre_rejected_keys: Vec::new(),
                                    pre_rejected_upload_tokens: Vec::new(),
                                    forget_after_delete: true,
                                    preserve_waiting_id: false,
                                });
                            }
                            handled_ids.insert(id);
                            if !deferred_forget
                                && !keep_for_durable
                                && inner.vault.forget_upload(peer, &id).await.is_err()
                            {
                                if cross_peer_live {
                                    push_peer_forget_drop_local(&mut jobs, id, cp_history_index);
                                } else {
                                    self.uploads.insert_pending_cancel(*peer, id);
                                }
                            }
                        } else if !cp_confirmed_started
                            && waiting_upload_has_surviving_owner(
                                inner,
                                &id,
                                None,
                                Some(cp.history_index),
                            )
                        {
                            protected_waiting_ids.insert(id);
                            continue;
                        } else if !cp_confirmed_started
                            && let Some(item) = by_id.get(&id)
                            && ((item.gone && self.uploads.is_confirmed_deleted(&id))
                                || (!item.gone && item.key.is_some()))
                        {
                            deferred_forget_ids.insert(id);
                        } else {
                            peer_local_cleanup(id);
                            handled_ids.insert(id);
                            if !keep_for_durable
                                && inner.vault.forget_upload(peer, &id).await.is_err()
                            {
                                if cross_peer_live {
                                    push_peer_forget_drop_local(&mut jobs, id, cp_history_index);
                                } else {
                                    self.uploads.insert_pending_cancel(*peer, id);
                                }
                            }
                        }
                    }
                    Err(_) => {
                        // R59-P2-2 + R63-P2-4 + R65-P1-3: Preserve `PendingUpload` in IDB and retry
                        // once IDB recovers, failing closed without peer-cancelling when a
                        // state-0 checkpoint may belong to a surviving waiting upload, and
                        // promoting global cancellation ONLY when the checkpoint affirmatively
                        // proves `STARTED`/`ANNOUNCED` state.
                        let cp_confirmed_started = matches!(
                            cp.upload_state,
                            crate::vault::UPLOAD_STATE_STARTED
                                | crate::vault::UPLOAD_STATE_ANNOUNCED
                        );
                        if !cp_confirmed_started
                            && waiting_upload_has_surviving_owner(
                                inner,
                                &id,
                                None,
                                Some(cp.history_index),
                            )
                        {
                            protected_waiting_ids.insert(id);
                            self.uploads.set_restore_needed(true);
                            continue;
                        }
                        if cross_peer_live {
                            peer_local_ui_cleanup_without_cancel(id);
                            handled_ids.insert(id);
                            self.uploads.set_restore_needed(true);
                        } else if cp_confirmed_started {
                            self.uploads.mark_cancelled(id);
                            self.uploads.clear_server_completed(&id);
                            self.uploads.clear_paused_for_sign_in(peer, &id);
                            self.remove_attachment_caches(peer, &id);
                            self.ui
                                .uploads
                                .update(|uploads| uploads.retain(|item| item.id != id));
                            handled_ids.insert(id);
                            self.uploads.insert_pending_cancel(*peer, id);
                        } else {
                            peer_local_cleanup(id);
                            handled_ids.insert(id);
                            self.uploads.insert_pending_cancel(*peer, id);
                        }
                    }
                }
            }
        }
        for (id, item) in by_id {
            if handled_ids.contains(&id) {
                continue;
            }
            handled_ids.insert(id);
            sync_gone_ui(&item);
            // R65-P1-3: Never mark `id` cancelled, wipe waiting caches/UI cards, or forget a
            // surviving waiting upload on `peer` sharing `id`; still clean up any failed
            // non-waiting server blob via `preserve_waiting_id: true` / `forget_after_delete: false`.
            if protected_waiting_ids.contains(&id)
                || waiting_has_explicit_surviving_owner(inner, &id)
            {
                if !item.gone && !self.uploads.is_confirmed_deleted(&id) {
                    let Some((prot, _)) = classify_sibling(inner, id).await else {
                        self.uploads.set_restore_needed(true);
                        continue;
                    };
                    match prot {
                        super::AttachmentSiblingProtection::SamePeerLive => {}
                        super::AttachmentSiblingProtection::CrossPeerLive => {
                            if !self.uploads.is_server_completed(&id)
                                && let Some(key) = item.key
                            {
                                jobs.push(ServerDeleteJob {
                                    server: server.clone(),
                                    id,
                                    history_index: Some(item.index),
                                    target,
                                    name: item.name,
                                    kind: ServerDeleteKind::DeleteCompletedIfIncomplete(key),
                                    fallback_delete_keys: item.fallback_keys,
                                    fallback_upload_tokens: Vec::new(),
                                    pre_rejected_keys: Vec::new(),
                                    pre_rejected_upload_tokens: Vec::new(),
                                    forget_after_delete: false,
                                    preserve_waiting_id: true,
                                });
                            }
                        }
                        super::AttachmentSiblingProtection::None => {
                            if let Some(key) = item.key {
                                jobs.push(ServerDeleteJob {
                                    server: server.clone(),
                                    id,
                                    history_index: Some(item.index),
                                    target,
                                    name: item.name,
                                    kind: ServerDeleteKind::DeleteCompleted(key),
                                    fallback_delete_keys: item.fallback_keys,
                                    fallback_upload_tokens: Vec::new(),
                                    pre_rejected_keys: Vec::new(),
                                    pre_rejected_upload_tokens: Vec::new(),
                                    forget_after_delete: false,
                                    preserve_waiting_id: true,
                                });
                            }
                        }
                    }
                }
                continue;
            }
            let forget_after_delete = deferred_forget_ids.contains(&id) || uploads_failed;
            if item.gone {
                let global_confirmed = self.uploads.is_confirmed_deleted(&id);
                if global_confirmed {
                    self.uploads.mark_cancelled(id);
                    self.uploads.clear_server_completed(&id);
                    self.uploads.clear_paused_for_sign_in(peer, &id);
                    self.remove_attachment_caches(peer, &id);
                    self.ui
                        .uploads
                        .update(|uploads| uploads.retain(|entry| entry.id != id));
                    if forget_after_delete && inner.vault.forget_upload(peer, &id).await.is_err() {
                        self.uploads.insert_pending_cancel(*peer, id);
                    }
                    continue;
                }
                // R60-P1-6: Row-local `item.gone` (unconfirmed relay deletion) MUST still classify
                // live same-peer / cross-peer siblings and check durable tag-25 rows before
                // peer-cancelling, forgetting `PendingUpload`, or queueing retries.
                let Some((prot, _same_peer_live_outbox)) = classify_sibling(inner, id).await else {
                    self.uploads.set_restore_needed(true);
                    continue;
                };
                match prot {
                    super::AttachmentSiblingProtection::SamePeerLive => {
                        if uploads_failed {
                            self.uploads.set_restore_needed(true);
                        }
                    }
                    super::AttachmentSiblingProtection::CrossPeerLive => {
                        peer_local_cleanup(id);
                        if forget_after_delete
                            && !inner.has_any_durable_pending_attachment_delete(peer, &id)
                            && inner.vault.forget_upload(peer, &id).await.is_err()
                        {
                            push_peer_forget_drop_local(&mut jobs, id, Some(item.index));
                        }
                    }
                    super::AttachmentSiblingProtection::None => {
                        peer_local_cleanup(id);
                        if forget_after_delete
                            && !inner.has_any_durable_pending_attachment_delete(peer, &id)
                            && inner.vault.forget_upload(peer, &id).await.is_err()
                        {
                            self.uploads.insert_pending_cancel(*peer, id);
                        }
                    }
                }
                continue;
            }
            let Some((prot, _same_peer_live_outbox)) = classify_sibling(inner, id).await else {
                self.uploads.set_restore_needed(true);
                continue;
            };
            if prot == super::AttachmentSiblingProtection::SamePeerLive {
                // R60-P1-2: Never `mark_peer_cancelled`, evict media caches, or forget a
                // checkpoint while a live same-peer reference exists.
                if uploads_failed {
                    self.uploads.set_restore_needed(true);
                }
                continue;
            }
            let cross_peer_live = prot == super::AttachmentSiblingProtection::CrossPeerLive;
            let keep_for_durable = !self.uploads.is_confirmed_deleted(&id)
                && inner.has_any_durable_pending_attachment_delete(peer, &id);
            let Some(key) = item.key else {
                // R39-P2-1 + R57-P2-2 + R58-P1-1 + R59-P2-2 + R60-P2-4 + R65-P1-3: Never blindly
                // forget a keyless non-gone entry when `vault.uploads` failed transiently, never
                // cancel or erase a waiting `PendingUpload` from non-waiting `by_id`, defer global
                // cancellation until `vault.upload` confirms started state with no live sibling,
                // keep cross-peer live siblings conditional, preserve `PendingUpload` while any
                // unconfirmed tag-25 row exists, and push peer-scoped `DropLocalOnly` (`relay_deleted:
                // false`) on failed `forget_upload`.
                let mut promote_global = false;
                let mut skip_peer_cancel = false;
                if forget_after_delete {
                    match inner.vault.upload(peer, &id).await {
                        Ok(Some(pending)) if pending.has_started_state() => {
                            promote_global = !cross_peer_live;
                            let is_complete = cross_peer_live
                                && (self.uploads.is_server_completed(&id)
                                    || u64::from(pending.uploaded)
                                        >= attachment::chunk_count(pending.size)
                                    || inner.vault.chunks_kept(peer, &pending.id).await.is_ok_and(
                                        |k| u64::from(k) >= attachment::chunk_count(pending.size),
                                    ));
                            if !is_complete
                                && let Some(mut job) = server_delete_job_for_started_pending(
                                    &server,
                                    id,
                                    Some(item.index),
                                    target,
                                    &pending,
                                    None,
                                    true,
                                )
                            {
                                if cross_peer_live {
                                    downgrade_server_delete_job_to_conditional(&mut job);
                                }
                                jobs.push(job);
                            } else if !keep_for_durable
                                && inner.vault.forget_upload(peer, &id).await.is_err()
                            {
                                if cross_peer_live {
                                    push_peer_forget_drop_local(&mut jobs, id, Some(item.index));
                                } else {
                                    self.uploads.insert_pending_cancel(*peer, id);
                                }
                            }
                        }
                        Ok(Some(pending)) => {
                            if waiting_upload_has_surviving_owner(
                                inner,
                                &id,
                                Some(&pending),
                                Some(pending.history_index),
                            ) || !waiting_record_targeted_for_cancel(&id, pending.history_index)
                            {
                                protected_waiting_ids.insert(id);
                                continue;
                            }
                            if !keep_for_durable
                                && inner.vault.forget_upload(peer, &id).await.is_err()
                            {
                                if cross_peer_live {
                                    push_peer_forget_drop_local(&mut jobs, id, Some(item.index));
                                } else {
                                    self.uploads.insert_pending_cancel(*peer, id);
                                }
                            }
                        }
                        Ok(None) | Err(crate::vault::Error::Corrupt(_)) => {
                            if !keep_for_durable
                                && inner.vault.forget_upload(peer, &id).await.is_err()
                            {
                                if cross_peer_live {
                                    push_peer_forget_drop_local(&mut jobs, id, Some(item.index));
                                } else {
                                    self.uploads.insert_pending_cancel(*peer, id);
                                }
                            }
                        }
                        Err(_) => {
                            promote_global = !cross_peer_live && deferred_forget_ids.contains(&id);
                            if cross_peer_live {
                                skip_peer_cancel = true;
                                self.uploads.set_restore_needed(true);
                            } else {
                                self.uploads.insert_pending_cancel(*peer, id);
                            }
                        }
                    }
                }
                if promote_global {
                    self.uploads.mark_cancelled(id);
                    self.uploads.clear_server_completed(&id);
                } else {
                    if !skip_peer_cancel {
                        self.uploads.mark_peer_cancelled(*peer, id);
                    }
                    self.uploads.clear_server_completed_for_peer(peer, &id);
                }
                self.uploads.clear_paused_for_sign_in(peer, &id);
                self.remove_attachment_caches(peer, &id);
                self.ui.uploads.update(|uploads| {
                    if promote_global {
                        uploads.retain(|entry| entry.id != id);
                    } else {
                        uploads.retain(|entry| !(entry.peer == *peer && entry.id == id));
                    }
                });
                continue;
            };
            if cross_peer_live {
                let was_server_completed = self.uploads.is_server_completed(&id);
                peer_local_cleanup(id);
                if was_server_completed {
                    if forget_after_delete
                        && !keep_for_durable
                        && inner.vault.forget_upload(peer, &id).await.is_err()
                    {
                        push_peer_forget_drop_local(&mut jobs, id, Some(item.index));
                    }
                } else {
                    jobs.push(ServerDeleteJob {
                        server: server.clone(),
                        id,
                        history_index: Some(item.index),
                        target,
                        name: item.name,
                        kind: ServerDeleteKind::DeleteCompletedIfIncomplete(key),
                        fallback_delete_keys: item.fallback_keys,
                        fallback_upload_tokens: Vec::new(),
                        pre_rejected_keys: Vec::new(),
                        pre_rejected_upload_tokens: Vec::new(),
                        forget_after_delete,
                        preserve_waiting_id: false,
                    });
                }
                continue;
            }
            self.uploads.mark_cancelled(id);
            self.uploads.clear_server_completed(&id);
            self.uploads.clear_paused_for_sign_in(peer, &id);
            self.remove_attachment_caches(peer, &id);
            self.ui
                .uploads
                .update(|uploads| uploads.retain(|entry| entry.id != id));
            // Upload already finished (or checkpoint deferred): delete the server object via its
            // delete token outside `self.inner.lock()` and forget any surviving checkpoint only
            // once confirmed (`R36-P2-5`).
            jobs.push(ServerDeleteJob {
                server: server.clone(),
                id,
                history_index: Some(item.index),
                target,
                name: item.name,
                kind: ServerDeleteKind::DeleteCompleted(key),
                fallback_delete_keys: item.fallback_keys,
                fallback_upload_tokens: Vec::new(),
                pre_rejected_keys: Vec::new(),
                pre_rejected_upload_tokens: Vec::new(),
                forget_after_delete,
                preserve_waiting_id: false,
            });
        }
        if uploads_failed {
            for &id in extra_attachment_ids {
                if handled_ids.contains(&id)
                    || protected_waiting_ids.contains(&id)
                    || waiting_has_explicit_surviving_owner(inner, &id)
                {
                    continue;
                }
                if delivered_ids.contains(&id) && !non_delivered_failed_ids.contains(&id) {
                    handled_ids.insert(id);
                    continue;
                }
                let extra_history_index = single_failed_index;
                match inner.vault.upload(peer, &id).await {
                    Ok(Some(pending)) => {
                        let is_started = pending.has_started_state();
                        if !is_started {
                            // R65-P1-3: Non-waiting `extra_attachment_ids` must NEVER cancel or
                            // erase a `UPLOAD_STATE_WAITING` record; leave `id` unhandled so the
                            // `extra_waiting_attachment_ids` pass below handles it iff targeted.
                            continue;
                        }
                        handled_ids.insert(id);
                        let Some((prot, same_peer_live_outbox)) = classify_sibling(inner, id).await
                        else {
                            self.uploads.set_restore_needed(true);
                            continue;
                        };
                        match prot {
                            super::AttachmentSiblingProtection::SamePeerLive => {
                                // R60-P1-2: Never `mark_peer_cancelled`, evict media caches, or
                                // forget an active/incomplete streaming upload while a live
                                // same-peer reference exists.
                                if !same_peer_live_outbox
                                    && !self.uploads.is_running(&id)
                                    && !(!self.uploads.is_confirmed_deleted(&id)
                                        && inner
                                            .has_any_durable_pending_attachment_delete(peer, &id))
                                {
                                    let chunks = attachment::chunk_count(pending.size);
                                    let is_complete = self.uploads.is_server_completed(&id)
                                        || u64::from(pending.uploaded) >= chunks
                                        || inner
                                            .vault
                                            .chunks_kept(peer, &pending.id)
                                            .await
                                            .is_ok_and(|k| u64::from(k) >= chunks);
                                    if is_complete {
                                        if inner.vault.forget_upload(peer, &id).await.is_err() {
                                            self.uploads.set_restore_needed(true);
                                        } else {
                                            self.uploads.clear_paused_for_sign_in(peer, &id);
                                            self.ui.uploads.update(|uploads| {
                                                uploads.retain(|item| {
                                                    !(item.peer == *peer && item.id == id)
                                                })
                                            });
                                        }
                                    }
                                }
                                continue;
                            }
                            super::AttachmentSiblingProtection::CrossPeerLive => {
                                let was_server_completed = self.uploads.is_server_completed(&id);
                                peer_local_cleanup(id);
                                let chunks = attachment::chunk_count(pending.size);
                                let is_complete = was_server_completed
                                    || u64::from(pending.uploaded) >= chunks
                                    || inner
                                        .vault
                                        .chunks_kept(peer, &pending.id)
                                        .await
                                        .is_ok_and(|k| u64::from(k) >= chunks);
                                let hist_idx = pending
                                    .has_announced_state()
                                    .then_some(pending.history_index)
                                    .or(extra_history_index);
                                let keep_for_durable = !self.uploads.is_confirmed_deleted(&id)
                                    && inner.has_any_durable_pending_attachment_delete(peer, &id);
                                if !is_complete
                                    && let Some(mut job) = server_delete_job_for_started_pending(
                                        &server, id, hist_idx, target, &pending, None, true,
                                    )
                                {
                                    downgrade_server_delete_job_to_conditional(&mut job);
                                    jobs.push(job);
                                } else if !keep_for_durable
                                    && inner.vault.forget_upload(peer, &id).await.is_err()
                                {
                                    push_peer_forget_drop_local(&mut jobs, id, hist_idx);
                                }
                                continue;
                            }
                            super::AttachmentSiblingProtection::None => {}
                        }
                        let keep_for_durable = !self.uploads.is_confirmed_deleted(&id)
                            && inner.has_any_durable_pending_attachment_delete(peer, &id);
                        self.uploads.mark_cancelled(id);
                        self.uploads.clear_server_completed(&id);
                        self.remove_attachment_caches(peer, &id);
                        self.ui
                            .uploads
                            .update(|uploads| uploads.retain(|entry| entry.id != id));
                        if let Some(job) = server_delete_job_for_started_pending(
                            &server,
                            id,
                            pending
                                .has_announced_state()
                                .then_some(pending.history_index)
                                .or(extra_history_index),
                            target,
                            &pending,
                            None,
                            true,
                        ) {
                            jobs.push(job);
                        } else if !keep_for_durable
                            && inner.vault.forget_upload(peer, &id).await.is_err()
                        {
                            self.uploads.insert_pending_cancel(*peer, id);
                        }
                    }
                    Ok(None) => {
                        handled_ids.insert(id);
                    }
                    Err(crate::vault::Error::Corrupt(_)) => {
                        handled_ids.insert(id);
                        // R60-P1-6: Classify live siblings before forgetting or queueing retry on
                        // corrupt `PendingUpload` records so live blobs never get globally
                        // cancelled via `insert_pending_cancel`.
                        match classify_sibling(inner, id).await {
                            Some((super::AttachmentSiblingProtection::SamePeerLive, _)) => {
                                self.uploads.set_restore_needed(true);
                            }
                            Some((super::AttachmentSiblingProtection::CrossPeerLive, _)) => {
                                if !(!self.uploads.is_confirmed_deleted(&id)
                                    && inner.has_any_durable_pending_attachment_delete(peer, &id))
                                    && inner.vault.forget_upload(peer, &id).await.is_err()
                                {
                                    push_peer_forget_drop_local(&mut jobs, id, extra_history_index);
                                }
                            }
                            Some((super::AttachmentSiblingProtection::None, _)) => {
                                if !(!self.uploads.is_confirmed_deleted(&id)
                                    && inner.has_any_durable_pending_attachment_delete(peer, &id))
                                    && inner.vault.forget_upload(peer, &id).await.is_err()
                                {
                                    self.uploads.insert_pending_cancel(*peer, id);
                                }
                            }
                            None => {
                                self.uploads.set_restore_needed(true);
                            }
                        }
                    }
                    Err(_) => {
                        handled_ids.insert(id);
                        if let Some((super::AttachmentSiblingProtection::None, _)) =
                            classify_sibling(inner, id).await
                        {
                            self.uploads.insert_pending_cancel(*peer, id);
                        } else {
                            self.uploads.set_restore_needed(true);
                        }
                    }
                }
            }
            // R62-P1-3 + R65-P1-3: When `vault.uploads(Some(peer))` failed, also clean up explicit
            // IDs from cancelled `awaits_upload` rows STRICTLY if the record is
            // `!has_started_state()` AND has no surviving `awaits_upload` owner on `peer`.
            for &id in extra_waiting_attachment_ids {
                if protected_waiting_ids.contains(&id) || !handled_ids.insert(id) {
                    continue;
                }
                if delivered_ids.contains(&id) && !non_delivered_failed_ids.contains(&id) {
                    continue;
                }
                match inner.vault.upload(peer, &id).await {
                    Ok(Some(pending)) if !pending.has_started_state() => {
                        if waiting_upload_has_surviving_owner(
                            inner,
                            &id,
                            Some(&pending),
                            Some(pending.history_index),
                        ) {
                            protected_waiting_ids.insert(id);
                            continue;
                        }
                        let keep_for_durable = !self.uploads.is_confirmed_deleted(&id)
                            && inner.has_any_durable_pending_attachment_delete(peer, &id);
                        let has_same_peer_live = Box::pin(
                            inner.has_same_peer_live_outgoing_attachment_ref(peer, &[], &id),
                        )
                        .await
                        .unwrap_or(true);
                        self.uploads.clear_paused_for_sign_in(peer, &id);
                        if has_same_peer_live {
                            self.uploads.remove_file(&(
                                *peer,
                                id,
                                attachment_key_hash(&pending.key),
                            ));
                            self.ui.uploads.update(|uploads| {
                                uploads.retain(|entry| {
                                    !(entry.peer == *peer
                                        && entry.id == id
                                        && entry.waiting_history_index
                                            == Some(pending.history_index))
                                })
                            });
                        } else {
                            self.uploads.mark_peer_cancelled(*peer, id);
                            self.remove_attachment_caches(peer, &id);
                            self.ui.uploads.update(|uploads| {
                                uploads.retain(|entry| !(entry.peer == *peer && entry.id == id))
                            });
                        }
                        if !keep_for_durable && inner.vault.forget_upload(peer, &id).await.is_err()
                        {
                            if has_same_peer_live {
                                self.uploads.set_restore_needed(true);
                            } else {
                                self.uploads.insert_pending_cancel(*peer, id);
                            }
                        }
                    }
                    Ok(_) | Err(crate::vault::Error::Corrupt(_)) => {}
                    Err(_) => {
                        self.uploads.set_restore_needed(true);
                    }
                }
            }
        }
        self.reconcile_waiting_upload_flags(inner);
        jobs
    }

    /// Execute one deferred server-side attachment cancel/delete outside `self.inner.lock()`, mark
    /// confirmed-deleted entries `gone = true` in the vault, and return whether the server gave a
    /// definitive outcome (`true` on deleted, preserved-complete, `NotFound`, or permanent
    /// invalid-token rejection; `false` on transient network/5xx/rate-limit errors so durable
    /// retry callers retain local metadata until confirmed, `R35-P2-4`, `R35-P2-5`).
    #[cfg_attr(not(test), allow(dead_code))]
    pub(super) async fn finish_server_delete_one(
        &self,
        peer: &PublicKey,
        job: &ServerDeleteJob,
    ) -> bool {
        self.finish_server_delete_one_with_wake(peer, job, true)
            .await
    }

    /// Like [`Self::finish_server_delete_one`], controlling `wake_on_err` on failed `note_gone`
    /// commits so background `sync()` / `restore_uploads_from_vault()` loops preserve exponential
    /// polling backoff on persistent history-write errors (`R40-P2-7`).
    #[cfg_attr(not(test), allow(dead_code))]
    pub(super) async fn finish_server_delete_one_with_wake(
        &self,
        peer: &PublicKey,
        job: &ServerDeleteJob,
        wake_on_err: bool,
    ) -> bool {
        // R55-P2-11: Leave durable tag 25 intact during `note_gone` so `clear_durable_tail` clears
        // tag 25 atomically alongside cross-peer `deleted_attachments` tombstoning.
        self.finish_server_delete_one_inner(peer, job, wake_on_err, false, true)
            .await
            .confirmed
    }

    /// Execute one [`ServerDeleteJob`] outside `Engine::inner` AND run any deferred local upload /
    /// un-dispatched outbox cleanup (`drop_upload_for_target` on confirmed live-contact deletions,
    /// or `forget_upload_if_target_matches` otherwise) BEFORE clearing durable tag 25 (`R43-P2-4`,
    /// `R43-P2-9`, `R44-P2-4`, `R44-P2-6`). Preserves the IDB checkpoint while `!res.note_gone_ok`,
    /// retries `note_gone` before local drop on `DropLocalOnly { needs_note_gone: true }`, and
    /// preserves intact `PendingUpload`s whose credentials were NOT rejected when the relay
    /// returned `ErrorKind::Protocol` on stale credentials.
    pub(super) async fn finish_server_delete_with_local_cleanup(
        &self,
        vgen: u64,
        peer: &PublicKey,
        job: &ServerDeleteJob,
        wake_on_err: bool,
    ) -> (ServerDeleteResult, LocalCleanupOutcome) {
        if let ServerDeleteKind::DropLocalOnly {
            clear_scope,
            needs_note_gone,
            relay_deleted,
            passive_404,
        } = job.kind
        {
            if !self.is_live(vgen) {
                return (ServerDeleteResult::unconfirmed(), LocalCleanupOutcome::Ok);
            }
            // R54-P2-6 + R54-P2-7: Record confirmed relay deletion immediately (even before
            // `note_gone` or `forget_after_delete` checks) ONLY when `clear_scope == All`
            // (authorized confirmed relay deletion — never on passive 404 retries with
            // `clear_scope == None`, preserving `R46-P2-3`).
            if relay_deleted && clear_scope == DurableClearScope::All {
                self.uploads.record_confirmed_deleted(job.id);
                self.ui
                    .uploads
                    .update(|uploads| uploads.retain(|u| u.id != job.id));
            }
            // R56-P2-9 + R57-P2-12: ALL passive `PutChunk` 404 retries (both `ANNOUNCED` with
            // `needs_note_gone == true` and unannounced `STARTED` with `needs_note_gone == false`)
            // commit `note_gone`, undispatched outbox settlement, defensive tombstone, and
            // `forget_upload` in ONE atomic transaction so reload can never observe a committed
            // tombstone alongside a surviving `PendingUpload`.
            if passive_404
                && clear_scope == DurableClearScope::None
                && relay_deleted
                && job.forget_after_delete
            {
                let res = self
                    .drop_passive_404_upload(
                        vgen,
                        peer,
                        job.id,
                        job.history_index,
                        job.target,
                        needs_note_gone,
                    )
                    .await;
                if !self.is_live(vgen) {
                    return (ServerDeleteResult::unconfirmed(), LocalCleanupOutcome::Ok);
                }
                return match res {
                    Ok(()) => (
                        ServerDeleteResult {
                            confirmed: true,
                            deleted_on_server: true,
                            preserved_complete: false,
                            note_gone_ok: true,
                            rejected_keys: Vec::new(),
                            rejected_upload_tokens: Vec::new(),
                            preserve_keys: Vec::new(),
                            preserve_tokens: Vec::new(),
                        },
                        LocalCleanupOutcome::Ok,
                    ),
                    Err(e) => (
                        ServerDeleteResult {
                            confirmed: true,
                            deleted_on_server: true,
                            preserved_complete: false,
                            note_gone_ok: false,
                            rejected_keys: Vec::new(),
                            rejected_upload_tokens: Vec::new(),
                            preserve_keys: Vec::new(),
                            preserve_tokens: Vec::new(),
                        },
                        LocalCleanupOutcome::OtherErr(e),
                    ),
                };
            }
            if needs_note_gone {
                let note_res = match job.target {
                    DeleteJobTarget::LiveContact(conv_gen) => {
                        self.note_gone_by_id_for_gen_with_opts(
                            peer,
                            job.history_index,
                            &job.id,
                            Some(conv_gen),
                            wake_on_err,
                            false,
                        )
                        .await
                    }
                    DeleteJobTarget::IsolatedContact(conv_gen) => {
                        self.note_gone_isolated_for_gen_with_opts(
                            peer,
                            job.history_index,
                            &job.id,
                            conv_gen,
                            false,
                        )
                        .await
                    }
                    DeleteJobTarget::Orphan => Ok(()),
                };
                if let Err(e) = note_res {
                    return (
                        ServerDeleteResult {
                            confirmed: true,
                            deleted_on_server: relay_deleted,
                            preserved_complete: !relay_deleted,
                            note_gone_ok: false,
                            rejected_keys: Vec::new(),
                            rejected_upload_tokens: Vec::new(),
                            preserve_keys: Vec::new(),
                            preserve_tokens: Vec::new(),
                        },
                        LocalCleanupOutcome::OtherErr(e),
                    );
                }
            }
            if !self.is_live(vgen) {
                return (ServerDeleteResult::unconfirmed(), LocalCleanupOutcome::Ok);
            }
            // R50-P2-1 + R55-P2-2: Only call `drop_upload_for_target_with_scope` when the relay
            // actually deleted/404'd the blob (`relay_deleted == true`), scoping global vs peer
            // cancellation to `clear_scope == DurableClearScope::All` so passive 404 retries
            // (`clear_scope == None`) never globally cancel another peer's same-ID waiting upload;
            // on a conditional `preserved_complete` retry (`!relay_deleted`), replay
            // `forget_upload_if_target_matches` (guarding any surviving unconditional tag-25 row).
            let mut local_res = if !job.forget_after_delete {
                LocalCleanupOutcome::Ok
            } else if relay_deleted && matches!(job.target, DeleteJobTarget::LiveContact(_)) {
                match self
                    .drop_upload_for_target_with_scope(
                        peer,
                        job.id,
                        job.history_index,
                        Some(job.target),
                        clear_scope == DurableClearScope::All,
                    )
                    .await
                {
                    Ok(()) => LocalCleanupOutcome::Ok,
                    Err(e) => LocalCleanupOutcome::OtherErr(e),
                }
            } else {
                match self
                    .forget_upload_if_target_matches_guarding_durable(
                        vgen,
                        peer,
                        &job.id,
                        job.target,
                        false,
                        !relay_deleted,
                    )
                    .await
                {
                    Ok(()) => LocalCleanupOutcome::Ok,
                    Err(e) => LocalCleanupOutcome::OtherErr(e),
                }
            };
            if clear_scope != DurableClearScope::None && !local_res.is_err() && self.is_live(vgen) {
                let peer_scope = match job.target {
                    DeleteJobTarget::LiveContact(_) | DeleteJobTarget::IsolatedContact(_) => {
                        Some(peer)
                    }
                    DeleteJobTarget::Orphan => (peer != &[0u8; 32]).then_some(peer),
                };
                let only_conditional = clear_scope == DurableClearScope::ConditionalOnly;
                // R45-P2-9 + R49-P2-1 + R49-P3-3 + R50-P2-1: Propagate transient tag-25 clear
                // errors so `DropLocalOnly` stays queued in Loop 1 and clears durable tag 25
                // without Loop 2 firing a fresh relay RPC, respecting `clear_scope`.
                if let Err(e) = self
                    .clear_durable_pending_attachment_delete_with_mode(
                        vgen,
                        peer_scope,
                        &job.id,
                        only_conditional,
                    )
                    .await
                {
                    local_res = LocalCleanupOutcome::OtherErr(e);
                }
            }
            return (
                ServerDeleteResult {
                    confirmed: true,
                    deleted_on_server: relay_deleted,
                    preserved_complete: !relay_deleted,
                    note_gone_ok: true,
                    rejected_keys: Vec::new(),
                    rejected_upload_tokens: Vec::new(),
                    preserve_keys: Vec::new(),
                    preserve_tokens: Vec::new(),
                },
                local_res,
            );
        }
        // R62-P1-2 + R63-P1-2: Local-only recheck after a `Protocol`-exhausted delete encountered
        // a transient IDB read error on `vault.upload`: inspect `PendingUpload` against the
        // already-refused credentials without re-sending rejected relay RPCs or prematurely
        // erasing `PendingUpload`, committing tag-25 pruning and local erasure atomically.
        if let ServerDeleteKind::RecheckPendingCredentials {
            only_if_incomplete,
            rejected_keys,
            rejected_upload_tokens,
        } = &job.kind
        {
            if !self.is_live(vgen) {
                return (ServerDeleteResult::unconfirmed(), LocalCleanupOutcome::Ok);
            }
            let peer_scope = match job.target {
                DeleteJobTarget::LiveContact(_) | DeleteJobTarget::IsolatedContact(_) => Some(peer),
                DeleteJobTarget::Orphan => (peer != &[0u8; 32]).then_some(peer),
            };
            let local_res = Box::pin(self.settle_protocol_exhausted_upload_local(
                vgen,
                peer,
                peer_scope,
                job.id,
                job.history_index,
                job.target,
                *only_if_incomplete,
                true,
                true,
                rejected_keys,
                rejected_upload_tokens,
            ))
            .await;
            return (
                ServerDeleteResult {
                    confirmed: true,
                    deleted_on_server: false,
                    preserved_complete: false,
                    note_gone_ok: true,
                    rejected_keys: rejected_keys.clone(),
                    rejected_upload_tokens: rejected_upload_tokens.clone(),
                    preserve_keys: Vec::new(),
                    preserve_tokens: Vec::new(),
                },
                local_res,
            );
        }
        // R55-P2-11: Always pass `clear_durable_in_note_gone = false` (even when
        // `!job.forget_after_delete`) so durable tag 25 is NEVER erased in transaction #1 before
        // `clear_durable_pending_attachment_delete_with_mode` atomically writes cross-peer
        // `deleted_attachments` tombstones in transaction #2 below.
        let res =
            Box::pin(self.finish_server_delete_one_inner(peer, job, wake_on_err, false, false))
                .await;
        if !res.confirmed || !self.is_live(vgen) {
            return (res, LocalCleanupOutcome::Ok);
        }
        // R54-P2-6 + R54-P2-7: Record confirmed relay deletion globally BEFORE early `!note_gone_ok`
        // or `!forget_after_delete` / non-live target branches so Loop 2 peerless/isolated rows,
        // `resume_upload_source_with_mode`, and failed `note_gone` retries always mark `job.id`
        // cancelled, clear `server_completed`, and upgrade queued/drained same-ID jobs.
        if res.deleted_on_server {
            if job.preserve_waiting_id {
                self.uploads
                    .record_confirmed_deleted_preserving_waiting(job.id);
                self.ui.uploads.update(|uploads| {
                    uploads.retain(|u| u.id != job.id || u.waiting_history_index.is_some())
                });
            } else {
                self.uploads.record_confirmed_deleted(job.id);
                self.ui
                    .uploads
                    .update(|uploads| uploads.retain(|u| u.id != job.id));
            }
        }
        // R44-P2-4 + R46-P2-14: Never forget the durable IDB upload/checkpoint while `note_gone`
        // failed transiently on a live or isolated contact — preserving the checkpoint guarantees
        // `HistoryEntry.gone` and `ContactState.deleted_attachments` still commit even after a
        // page reload when no tag-25 entry exists.
        if job.forget_after_delete
            && res.deleted_on_server
            && matches!(
                job.target,
                DeleteJobTarget::LiveContact(_) | DeleteJobTarget::IsolatedContact(_)
            )
            && !res.note_gone_ok
        {
            return (
                res,
                LocalCleanupOutcome::OtherErr("pending gone retry".to_string()),
            );
        }
        let job_is_conditional = matches!(
            job.kind,
            ServerDeleteKind::DeleteCompletedIfIncomplete(_)
                | ServerDeleteKind::CancelUploadTokenIfIncomplete(_)
        );
        let peer_scope = match job.target {
            DeleteJobTarget::LiveContact(_) | DeleteJobTarget::IsolatedContact(_) => Some(peer),
            DeleteJobTarget::Orphan => (peer != &[0u8; 32]).then_some(peer),
        };
        // R62-P2-7 + R63-P1-2: When every tried credential was permanently `Protocol`-refused
        // (`confirmed`, `!deleted_on_server`, `!preserved_complete`, `!ForgetOnly`), NEVER remove
        // durable tag-25 rows before `PendingUpload` is inspected and NEVER swallow pruning errors.
        // When `job.forget_after_delete` is true, `settle_protocol_exhausted_upload_local` reads
        // `PendingUpload` FIRST, then commits tag-25 pruning + local erasure atomically via
        // `promote_upload_with` (or persists a durable `forget_only = true` marker on transient
        // erase failure so reload never resurrects `PendingUpload` and Loop 2 never repeats refused
        // RPCs).
        let is_protocol_exhausted = !res.deleted_on_server
            && !res.preserved_complete
            && !matches!(job.kind, ServerDeleteKind::ForgetOnly);
        let mut local_res = if !job.forget_after_delete {
            if is_protocol_exhausted && res.note_gone_ok {
                let prune_res = if job_is_conditional {
                    self.prune_durable_pending_attachment_delete_credentials_preserving_fallbacks(
                        vgen,
                        peer_scope,
                        &job.id,
                        &res.rejected_keys,
                        &res.rejected_upload_tokens,
                        &[],
                        &[],
                        true,
                        true,
                    )
                    .await
                } else {
                    self.remove_durable_pending_attachment_delete_credentials(
                        vgen,
                        peer_scope,
                        &job.id,
                        &res.rejected_keys,
                        &res.rejected_upload_tokens,
                    )
                    .await
                };
                match prune_res {
                    Ok(()) => LocalCleanupOutcome::Ok,
                    Err(e) => LocalCleanupOutcome::OtherErr(e),
                }
            } else {
                LocalCleanupOutcome::Ok
            }
        } else if res.deleted_on_server && matches!(job.target, DeleteJobTarget::LiveContact(_)) {
            match self
                .drop_upload_for_target(peer, job.id, job.history_index, Some(job.target))
                .await
            {
                Ok(()) => LocalCleanupOutcome::Ok,
                Err(e) => LocalCleanupOutcome::OtherErr(e),
            }
        } else if res.deleted_on_server || res.preserved_complete {
            match self
                .forget_upload_if_target_matches_guarding_durable(
                    vgen,
                    peer,
                    &job.id,
                    job.target,
                    false,
                    res.preserved_complete,
                )
                .await
            {
                Ok(()) => LocalCleanupOutcome::Ok,
                Err(e) => LocalCleanupOutcome::OtherErr(e),
            }
        } else if matches!(job.kind, ServerDeleteKind::ForgetOnly) {
            // R62-P1-2: `ForgetOnly` must recheck outstanding durable tag-25 delete intent under
            // `Engine::inner` before erasing `PendingUpload`.
            match self
                .forget_upload_if_target_matches_guarding_durable(
                    vgen, peer, &job.id, job.target, true, false,
                )
                .await
            {
                Ok(()) => LocalCleanupOutcome::Ok,
                Err(e) => LocalCleanupOutcome::ForgetUploadErr(e),
            }
        } else {
            // R43-P2-9 + R44-P2-6 + R62-P1-2 + R63-P1-2: Relay permanently refused the tried
            // credentials (`Protocol`), so inspect `PendingUpload` BEFORE pruning/removing tag 25,
            // commit tag-25 pruning + local erasure atomically via `promote_upload_with`, and
            // persist `forget_only = true` on transient local erase failure.
            Box::pin(self.settle_protocol_exhausted_upload_local(
                vgen,
                peer,
                peer_scope,
                job.id,
                job.history_index,
                job.target,
                job_is_conditional,
                res.note_gone_ok,
                false,
                &res.rejected_keys,
                &res.rejected_upload_tokens,
            ))
            .await
        };
        if !self.is_live(vgen) {
            return (res, local_res);
        }
        if res.note_gone_ok
            && !local_res.is_err()
            && !matches!(job.kind, ServerDeleteKind::ForgetOnly)
        {
            if res.deleted_on_server {
                if let Err(e) = self
                    .clear_durable_pending_attachment_delete_with_mode(
                        vgen, peer_scope, &job.id, false,
                    )
                    .await
                {
                    local_res = LocalCleanupOutcome::OtherErr(e);
                }
            } else if res.preserved_complete
                && let Err(e) = self
                    .clear_durable_pending_attachment_delete_with_mode(
                        vgen, peer_scope, &job.id, true,
                    )
                    .await
            {
                local_res = LocalCleanupOutcome::OtherErr(e);
            }
        }
        (res, local_res)
    }

    #[allow(clippy::too_many_arguments)]
    async fn settle_protocol_exhausted_upload_local(
        &self,
        vgen: u64,
        peer: &PublicKey,
        peer_scope: Option<&PublicKey>,
        id: [u8; 16],
        history_index: Option<u64>,
        target: DeleteJobTarget,
        only_if_incomplete: bool,
        prune_durable: bool,
        prune_empty_in_scope: bool,
        rejected_keys: &[Zeroizing<[u8; attachment::KEY_LENGTH]>],
        rejected_upload_tokens: &[Zeroizing<[u8; session::attachment::TOKEN_LENGTH]>],
    ) -> LocalCleanupOutcome {
        let mut guard = self.lock_inner().await;
        if !self.is_live(vgen) {
            return LocalCleanupOutcome::Ok;
        }
        let Some(inner) = guard.as_mut() else {
            return LocalCleanupOutcome::Ok;
        };
        let has_rejected = !rejected_keys.is_empty() || !rejected_upload_tokens.is_empty();
        if !inner.matches_delete_job_target(peer, target) {
            if prune_durable && (has_rejected || prune_empty_in_scope) {
                let saved = inner.state.pending_attachment_deletes.clone();
                let changed = inner.prune_pending_attachment_delete_rows(
                    peer_scope,
                    &id,
                    rejected_keys,
                    rejected_upload_tokens,
                    &[],
                    &[],
                    true,
                    only_if_incomplete,
                );
                if changed && let Err(e) = inner.save_state().await {
                    inner.state.pending_attachment_deletes = saved;
                    return LocalCleanupOutcome::OtherErr(describe(&e));
                }
            }
            return LocalCleanupOutcome::Ok;
        }
        // R63-P1-2 + R65-P1-5: Read `PendingUpload` FIRST (before modifying or removing tag 25) so
        // a transient read failure or newly discovered untried credential never drops durable
        // delete intent before reload, and a live `UPLOAD_STATE_WAITING` record owned by an active
        // `awaits_upload` outbox row is preserved while pruning exhausted tag-25 rows.
        let mut preserve_live_waiting_upload = false;
        match inner.vault.upload(peer, &id).await {
            _ if !self.is_live(vgen) => return LocalCleanupOutcome::Ok,
            Ok(Some(pending)) if pending.has_started_state() => {
                let untried_token =
                    copy_zeroizing_array::<{ session::attachment::TOKEN_LENGTH }>(&pending.token)
                        .filter(|tok| {
                            !rejected_upload_tokens
                                .iter()
                                .any(|r| r.as_slice() == tok.as_slice())
                        });
                let untried_key = copy_zeroizing_array::<{ attachment::KEY_LENGTH }>(&pending.key)
                    .filter(|key| !rejected_keys.iter().any(|r| r.as_slice() == key.as_slice()));
                if untried_token.is_some() || untried_key.is_some() {
                    let saved = inner.state.pending_attachment_deletes.clone();
                    if prune_durable && has_rejected {
                        inner.prune_pending_attachment_delete_rows(
                            peer_scope,
                            &id,
                            rejected_keys,
                            rejected_upload_tokens,
                            &[],
                            &[],
                            false,
                            only_if_incomplete,
                        );
                    }
                    let _ = inner.stage_pending_attachment_delete_with_token_mode(
                        peer,
                        id,
                        untried_key.as_ref().map(|k| k.to_vec()).unwrap_or_default(),
                        untried_token.as_ref().map(|t| t.to_vec()),
                        history_index,
                        only_if_incomplete,
                    );
                    if inner.state.pending_attachment_deletes != saved
                        && inner.save_state().await.is_err()
                    {
                        inner.state.pending_attachment_deletes = saved;
                    }
                    return LocalCleanupOutcome::UntriedCredentials {
                        err: "untried upload credentials remain".to_string(),
                        untried_token,
                        untried_key,
                    };
                }
            }
            Ok(Some(pending)) => {
                let expected_dig =
                    crate::vault::content_kind_digest_of(&Kind::Attachment(AttachmentPointer {
                        id: Vec::new(),
                        key: Vec::new(),
                        size: pending.size,
                        name: pending.name.clone(),
                        mime: pending.mime.clone(),
                        expires: 0,
                    }));
                let waiting_owner_live = inner.contact(peer).is_some_and(|c| {
                    c.state.outbox.iter().any(|o| {
                        !o.non_attachment
                            && o.awaits_upload
                            && (o.attachment_id.as_slice() == id.as_slice()
                                || (o.attachment_id.is_empty()
                                    && o.history_index == pending.history_index
                                    && (o.content_digest.len() != 32
                                        || o.content_digest.as_slice() == expected_dig.as_slice())))
                    })
                });
                if waiting_owner_live {
                    preserve_live_waiting_upload = true;
                }
            }
            Ok(None) | Err(crate::vault::Error::Corrupt(_)) => {}
            Err(e) => {
                let err = describe(&e);
                if prune_durable && has_rejected {
                    let saved = inner.state.pending_attachment_deletes.clone();
                    // Keep `remove_if_empty = false` so durable tag-25 delete intent survives page
                    // reload while `vault.upload` is transiently unreadable.
                    let changed = inner.prune_pending_attachment_delete_rows(
                        peer_scope,
                        &id,
                        rejected_keys,
                        rejected_upload_tokens,
                        &[],
                        &[],
                        false,
                        only_if_incomplete,
                    );
                    if changed && inner.save_state().await.is_err() {
                        inner.state.pending_attachment_deletes = saved;
                    }
                }
                return LocalCleanupOutcome::UntriedCredentials {
                    err,
                    untried_token: None,
                    untried_key: None,
                };
            }
        }
        let saved = inner.state.pending_attachment_deletes.clone();
        if prune_durable && (has_rejected || prune_empty_in_scope) {
            inner.prune_pending_attachment_delete_rows(
                peer_scope,
                &id,
                rejected_keys,
                rejected_upload_tokens,
                &[],
                &[],
                true,
                only_if_incomplete,
            );
        }
        if preserve_live_waiting_upload
            || (!self.uploads.is_confirmed_deleted(&id)
                && inner.has_durable_pending_attachment_delete_for_peer(peer, &id))
        {
            if inner.state.pending_attachment_deletes != saved
                && let Err(e) = inner.save_state().await
            {
                inner.state.pending_attachment_deletes = saved;
                return LocalCleanupOutcome::OtherErr(describe(&e));
            }
            return LocalCleanupOutcome::Ok;
        }
        inner.remove_durable_forget_only_rows(peer, &id);
        let erase_res = if inner.state.pending_attachment_deletes != saved {
            inner.promote_upload_with(peer, &id, None, &[], &[]).await
        } else {
            inner.vault.forget_upload(peer, &id).await
        };
        match erase_res {
            Ok(()) => LocalCleanupOutcome::Ok,
            Err(e) => {
                let err = describe(&e);
                inner.state.pending_attachment_deletes = saved.clone();
                if self.is_live(vgen) {
                    // Persist pruned refused credentials + a credentialless durable
                    // `forget_only = true` marker so page reload erases `PendingUpload` atomically
                    // instead of resurrecting it and Loop 2 never repeats refused RPCs (`R63-P1-2`).
                    if prune_durable && (has_rejected || prune_empty_in_scope) {
                        inner.prune_pending_attachment_delete_rows(
                            peer_scope,
                            &id,
                            rejected_keys,
                            rejected_upload_tokens,
                            &[],
                            &[],
                            true,
                            only_if_incomplete,
                        );
                    }
                    inner.stage_durable_forget_only_upload(peer, id, history_index);
                    if inner.state.pending_attachment_deletes != saved
                        && inner.save_state().await.is_err()
                    {
                        inner.state.pending_attachment_deletes = saved;
                    }
                }
                LocalCleanupOutcome::ForgetUploadErr(err)
            }
        }
    }

    /// Execute one deferred server-side attachment cancel/delete outside `Engine::inner`, trying
    /// all distinct fallback tokens and keys from tag 25 (`upload_token`, `extra_upload_tokens`,
    /// `key`, `extra_keys`), live `PendingUpload` (when `forget_after_delete`), and
    /// `job.fallback_upload_tokens` / `job.fallback_delete_keys` on `ErrorKind::Protocol` refusals
    /// (`R41-P2-8`, `R41-P2-9`, `R42-P2-3`, `R42-P2-11`, `R43-P2-11`, `R44-P2-6`, `R44-P2-11`),
    /// removing ONLY actually rejected credentials so concurrently staged keys/tokens survive, and
    /// NEVER clearing durable tag 25 when conditional `DeleteCompletedIfIncomplete` preserves an
    /// already-complete file (`R41-P2-7`).
    pub(super) async fn finish_server_delete_one_inner(
        &self,
        peer: &PublicKey,
        job: &ServerDeleteJob,
        wake_on_err: bool,
        clear_durable_in_note_gone: bool,
        clear_durable_tail: bool,
    ) -> ServerDeleteResult {
        let vgen = self.vault_gen();
        if !self.is_live(vgen) {
            return ServerDeleteResult::unconfirmed();
        }
        let client = Fetch::client(&job.server);
        type DurableDeleteCreds = (
            Vec<Zeroizing<[u8; attachment::KEY_LENGTH]>>,
            Vec<Zeroizing<[u8; session::attachment::TOKEN_LENGTH]>>,
            bool,
        );
        let read_durable_credentials = async || -> DurableDeleteCreds {
            let guard = self.lock_inner().await;
            if !self.is_live(vgen) {
                return (Vec::new(), Vec::new(), false);
            }
            let mut keys = Vec::new();
            let mut tokens = Vec::new();
            let mut upload_read_err = false;
            if let Some(inner) = guard.as_ref() {
                let mut history_hint = job.history_index;
                // R51-P2-4: Collect ALL live/isolated peers that participate in durable tag 25 for
                // `job.id` alongside `peer` (when `job.target` still matches) so a peerless or
                // cross-peer unconditional delete harvests working keys/tokens from participating
                // peers' `PendingUpload`, `HistoryEntry`, and unsealed `OutgoingRecord` rows
                // before ever treating `job.id` as `Protocol`-exhausted.
                let mut harvest_peers: Vec<(PublicKey, Option<u64>, bool)> = Vec::new();
                for d in inner
                    .state
                    .pending_attachment_deletes
                    .iter()
                    .filter(|d| !d.forget_only && d.id.as_slice() == job.id.as_slice())
                {
                    if history_hint.is_none() && d.peer.as_slice() == peer.as_slice() {
                        history_hint = d.history_index;
                    }
                    if let Some(k) = copy_zeroizing_array::<{ attachment::KEY_LENGTH }>(&d.key) {
                        push_unique_delete_key(&mut keys, k);
                    }
                    for extra in &d.extra_keys {
                        if let Some(k) = copy_zeroizing_array::<{ attachment::KEY_LENGTH }>(extra) {
                            push_unique_delete_key(&mut keys, k);
                        }
                    }
                    for raw_tok in
                        std::iter::once(&d.upload_token).chain(d.extra_upload_tokens.iter())
                    {
                        if let Some(tok) =
                            copy_zeroizing_array::<{ session::attachment::TOKEN_LENGTH }>(raw_tok)
                        {
                            push_unique_upload_token(&mut tokens, tok);
                        }
                    }
                    if let Ok(d_peer) = PublicKey::try_from(d.peer.as_slice()) {
                        let matches_live = inner.contacts.iter().any(|c| {
                            c.peer == d_peer
                                && (d.conversation_gen == 0
                                    || c.state.conversation_gen == d.conversation_gen)
                        });
                        let matches_iso = !matches_live
                            && inner.isolated_contacts.iter().any(|iso| {
                                iso.peer.as_slice() == d_peer.as_slice()
                                    && (d.conversation_gen == 0
                                        || iso.conversation_gen == d.conversation_gen)
                            });
                        if matches_live || matches_iso {
                            if let Some(existing) =
                                harvest_peers.iter_mut().find(|(hp, _, _)| *hp == d_peer)
                            {
                                existing.1 = existing.1.or(d.history_index);
                                existing.2 = true;
                            } else {
                                harvest_peers.push((d_peer, d.history_index, true));
                            }
                        }
                    }
                }
                if inner.matches_delete_job_target(peer, job.target) {
                    if let Some(existing) = harvest_peers.iter_mut().find(|(hp, _, _)| hp == peer) {
                        existing.1 = history_hint.or(existing.1);
                        existing.2 |= job.forget_after_delete;
                    } else {
                        harvest_peers.insert(0, (*peer, history_hint, job.forget_after_delete));
                    }
                }
                for (hp, hp_hint, check_upload) in harvest_peers {
                    if check_upload {
                        match inner.vault.upload(&hp, &job.id).await {
                            Ok(Some(pending)) if pending.has_started_state() => {
                                if let Some(tok) = copy_zeroizing_array::<
                                    { session::attachment::TOKEN_LENGTH },
                                >(&pending.token)
                                {
                                    push_unique_upload_token(&mut tokens, tok);
                                }
                                if let Some(k) =
                                    copy_zeroizing_array::<{ attachment::KEY_LENGTH }>(&pending.key)
                                {
                                    push_unique_delete_key(&mut keys, k);
                                }
                            }
                            Ok(_) | Err(crate::vault::Error::Corrupt(_)) => {}
                            Err(_) => {
                                upload_read_err = true;
                            }
                        }
                    }
                    // R46-P2-13 + R47-P2-5 + R51-P2-4: Harvest EVERY distinct valid 32-byte delete
                    // key across ALL matching `HistoryEntry` rows for `job.id` (both directions,
                    // regardless of `entry.gone`). Set `upload_read_err = true` on transient
                    // storage errors so tag 25 is never prematurely pruned.
                    match inner
                        .find_all_attachment_entries(&hp, hp_hint, &job.id)
                        .await
                    {
                        Ok(entries) => {
                            for (_, entry) in entries {
                                let entry = crate::vault::ZeroizingHistoryEntry::new(entry);
                                if let Some(Kind::Attachment(ptr)) = entry
                                    .as_ref()
                                    .and_then(|e| e.content.as_ref())
                                    .and_then(|c| c.kind.as_ref())
                                    && let Some(k) =
                                        copy_zeroizing_array::<{ attachment::KEY_LENGTH }>(&ptr.key)
                                {
                                    push_unique_delete_key(&mut keys, k);
                                }
                            }
                        }
                        Err(crate::vault::Error::Corrupt(_)) => {}
                        Err(_) => {
                            upload_read_err = true;
                        }
                    }
                    // R49-P2-5 + R50-P2-6 + R51-P2-4: Also harvest 32-byte delete keys from any
                    // matching unsealed `OutgoingRecord` (live or isolated contact, passing the
                    // tracked `UploadCheckpoint` so legacy empty-ID rows with an announced
                    // checkpoint index are found).
                    let tracked_cp = inner
                        .vault
                        .tracked_upload_checkpoints(Some(&hp))
                        .into_iter()
                        .find(|cp| cp.id.as_slice() == job.id.as_slice());
                    match inner
                        .harvest_unsealed_outgoing_delete_keys(
                            &hp,
                            &job.id,
                            hp_hint,
                            tracked_cp.as_ref(),
                        )
                        .await
                    {
                        Ok(found) => {
                            for item in found {
                                push_unique_delete_key(&mut keys, item.key);
                            }
                        }
                        Err(_) => {
                            upload_read_err = true;
                        }
                    }
                }
            }
            (keys, tokens, upload_read_err)
        };
        let mut rejected_keys: Vec<Zeroizing<[u8; attachment::KEY_LENGTH]>> =
            job.pre_rejected_keys.clone();
        let mut rejected_upload_tokens: Vec<Zeroizing<[u8; session::attachment::TOKEN_LENGTH]>> =
            job.pre_rejected_upload_tokens.clone();
        let mut preserve_keys: Vec<Zeroizing<[u8; attachment::KEY_LENGTH]>> = Vec::new();
        let mut preserve_tokens: Vec<Zeroizing<[u8; session::attachment::TOKEN_LENGTH]>> =
            Vec::new();
        let try_fallback_loop =
            async |only_if_incomplete: bool,
                   extra_upload_key: Option<Zeroizing<[u8; attachment::KEY_LENGTH]>>,
                   rejected_keys: &mut Vec<Zeroizing<[u8; attachment::KEY_LENGTH]>>,
                   rejected_upload_tokens: &mut Vec<
                Zeroizing<[u8; session::attachment::TOKEN_LENGTH]>,
            >,
                   preserve_keys: &mut Vec<Zeroizing<[u8; attachment::KEY_LENGTH]>>,
                   preserve_tokens: &mut Vec<
                Zeroizing<[u8; session::attachment::TOKEN_LENGTH]>,
            >|
                   -> Option<(bool, bool, bool)> {
                loop {
                    let (durable_keys, durable_tokens, upload_read_err) =
                        read_durable_credentials().await;
                    if !self.is_live(vgen) {
                        return None;
                    }
                    let mut next_tokens = Vec::new();
                    for tok in durable_tokens
                        .into_iter()
                        .chain(job.fallback_upload_tokens.iter().cloned())
                    {
                        if !rejected_upload_tokens
                            .iter()
                            .any(|r| r.as_slice() == tok.as_slice())
                        {
                            push_unique_upload_token(&mut next_tokens, tok);
                        }
                    }
                    let mut next_keys = Vec::new();
                    for k in durable_keys
                        .into_iter()
                        .chain(job.fallback_delete_keys.iter().cloned())
                        .chain(extra_upload_key.iter().cloned())
                    {
                        if !rejected_keys.iter().any(|r| r.as_slice() == k.as_slice()) {
                            push_unique_delete_key(&mut next_keys, k);
                        }
                    }
                    if next_tokens.is_empty() && next_keys.is_empty() {
                        return Some((!upload_read_err, false, false));
                    }
                    for tidx in 0..next_tokens.len() {
                        if !self.is_live(vgen) {
                            return None;
                        }
                        let tok = &next_tokens[tidx];
                        let u = upload_for_cancel_token(job.id, tok.clone());
                        let res = if only_if_incomplete {
                            u.cancel_if_incomplete(&client).await
                        } else {
                            u.cancel(&client).await.map(|()| true)
                        };
                        match res {
                            Ok(deleted) => return Some((true, deleted, !deleted)),
                            Err(del_err) if del_err.kind() == ErrorKind::NotFound => {
                                return Some((true, true, false));
                            }
                            Err(del_err)
                                if del_err.is_server_refusal()
                                    && del_err.kind() == ErrorKind::Protocol =>
                            {
                                push_unique_upload_token(rejected_upload_tokens, tok.clone());
                                continue;
                            }
                            Err(del_err) => {
                                if self.is_live(vgen) {
                                    self.ui.log(format!(
                                        "could not delete cancelled attachment from server: {}",
                                        describe(&del_err)
                                    ));
                                }
                                for t in &next_tokens[tidx..] {
                                    push_unique_upload_token(preserve_tokens, t.clone());
                                }
                                for k in &next_keys {
                                    push_unique_delete_key(preserve_keys, k.clone());
                                }
                                return Some((false, false, false));
                            }
                        }
                    }
                    for kidx in 0..next_keys.len() {
                        if !self.is_live(vgen) {
                            return None;
                        }
                        let key = &next_keys[kidx];
                        let res = if only_if_incomplete {
                            attachment::delete_if_incomplete(&client, &job.id, key).await
                        } else {
                            attachment::delete(&client, &job.id, key)
                                .await
                                .map(|()| true)
                        };
                        match res {
                            Ok(deleted) => return Some((true, deleted, !deleted)),
                            Err(del_err) if del_err.kind() == ErrorKind::NotFound => {
                                return Some((true, true, false));
                            }
                            Err(del_err)
                                if del_err.is_server_refusal()
                                    && del_err.kind() == ErrorKind::Protocol =>
                            {
                                push_unique_delete_key(rejected_keys, key.clone());
                                continue;
                            }
                            Err(del_err) => {
                                if self.is_live(vgen) {
                                    self.ui.log(format!(
                                        "could not delete cancelled attachment from server: {}",
                                        describe(&del_err)
                                    ));
                                }
                                for k in &next_keys[kidx..] {
                                    push_unique_delete_key(preserve_keys, k.clone());
                                }
                                return Some((false, false, false));
                            }
                        }
                    }
                }
            };
        let (confirmed, deleted_on_server, preserved_complete) = match &job.kind {
            ServerDeleteKind::ForgetOnly
            | ServerDeleteKind::RecheckPendingCredentials { .. }
            | ServerDeleteKind::DropLocalOnly { .. } => (true, false, false),
            ServerDeleteKind::CancelUpload(upload)
            | ServerDeleteKind::CancelUploadToken(upload) => {
                let extra_upload_key = matches!(&job.kind, ServerDeleteKind::CancelUpload(_))
                    .then(|| Zeroizing::new(*upload.key()));
                if rejected_upload_tokens
                    .iter()
                    .any(|r| r.as_slice() == upload.token())
                {
                    let Some(outcome) = try_fallback_loop(
                        false,
                        extra_upload_key,
                        &mut rejected_keys,
                        &mut rejected_upload_tokens,
                        &mut preserve_keys,
                        &mut preserve_tokens,
                    )
                    .await
                    else {
                        return ServerDeleteResult::unconfirmed();
                    };
                    outcome
                } else {
                    match upload.cancel(&client).await {
                        Ok(()) => (true, true, false),
                        Err(e) if e.kind() == ErrorKind::NotFound => (true, true, false),
                        Err(e) if e.is_server_refusal() && e.kind() == ErrorKind::Protocol => {
                            push_unique_upload_token(
                                &mut rejected_upload_tokens,
                                Zeroizing::new(*upload.token()),
                            );
                            let Some(outcome) = try_fallback_loop(
                                false,
                                extra_upload_key,
                                &mut rejected_keys,
                                &mut rejected_upload_tokens,
                                &mut preserve_keys,
                                &mut preserve_tokens,
                            )
                            .await
                            else {
                                return ServerDeleteResult::unconfirmed();
                            };
                            if outcome == (true, false, false) && self.is_live(vgen) {
                                self.ui.log(format!(
                                    "the server keeps what it has of {} until it expires: {}",
                                    job.name,
                                    describe(&e)
                                ));
                            }
                            outcome
                        }
                        Err(e) => {
                            if self.is_live(vgen) {
                                self.ui.log(format!(
                                    "the server keeps what it has of {} until it expires: {}",
                                    job.name,
                                    describe(&e)
                                ));
                            }
                            (false, false, false)
                        }
                    }
                }
            }
            ServerDeleteKind::CancelUploadTokenIfIncomplete(upload) => {
                if rejected_upload_tokens
                    .iter()
                    .any(|r| r.as_slice() == upload.token())
                {
                    let Some(outcome) = try_fallback_loop(
                        true,
                        None,
                        &mut rejected_keys,
                        &mut rejected_upload_tokens,
                        &mut preserve_keys,
                        &mut preserve_tokens,
                    )
                    .await
                    else {
                        return ServerDeleteResult::unconfirmed();
                    };
                    outcome
                } else {
                    match upload.cancel_if_incomplete(&client).await {
                        Ok(deleted) => (true, deleted, !deleted),
                        Err(e) if e.kind() == ErrorKind::NotFound => (true, true, false),
                        Err(e) if e.is_server_refusal() && e.kind() == ErrorKind::Protocol => {
                            push_unique_upload_token(
                                &mut rejected_upload_tokens,
                                Zeroizing::new(*upload.token()),
                            );
                            let Some(outcome) = try_fallback_loop(
                                true,
                                None,
                                &mut rejected_keys,
                                &mut rejected_upload_tokens,
                                &mut preserve_keys,
                                &mut preserve_tokens,
                            )
                            .await
                            else {
                                return ServerDeleteResult::unconfirmed();
                            };
                            if outcome == (true, false, false) && self.is_live(vgen) {
                                self.ui.log(format!(
                                    "could not clean up incomplete attachment from server: {}",
                                    describe(&e)
                                ));
                            }
                            outcome
                        }
                        Err(e) => {
                            if self.is_live(vgen) {
                                self.ui.log(format!(
                                    "could not clean up incomplete attachment from server: {}",
                                    describe(&e)
                                ));
                            }
                            (false, false, false)
                        }
                    }
                }
            }
            ServerDeleteKind::DeleteCompleted(key) => {
                if rejected_keys.iter().any(|r| r.as_slice() == key.as_slice()) {
                    let Some(outcome) = try_fallback_loop(
                        false,
                        None,
                        &mut rejected_keys,
                        &mut rejected_upload_tokens,
                        &mut preserve_keys,
                        &mut preserve_tokens,
                    )
                    .await
                    else {
                        return ServerDeleteResult::unconfirmed();
                    };
                    outcome
                } else {
                    match attachment::delete(&client, &job.id, key).await {
                        Ok(()) => (true, true, false),
                        Err(e) if e.kind() == ErrorKind::NotFound => (true, true, false),
                        Err(e) if e.is_server_refusal() && e.kind() == ErrorKind::Protocol => {
                            push_unique_delete_key(&mut rejected_keys, key.clone());
                            let Some(outcome) = try_fallback_loop(
                                false,
                                None,
                                &mut rejected_keys,
                                &mut rejected_upload_tokens,
                                &mut preserve_keys,
                                &mut preserve_tokens,
                            )
                            .await
                            else {
                                return ServerDeleteResult::unconfirmed();
                            };
                            if outcome == (true, false, false) && self.is_live(vgen) {
                                self.ui.log(format!(
                                    "could not delete cancelled attachment from server: {}",
                                    describe(&e)
                                ));
                            }
                            outcome
                        }
                        Err(e) => {
                            if self.is_live(vgen) {
                                self.ui.log(format!(
                                    "could not delete cancelled attachment from server: {}",
                                    describe(&e)
                                ));
                            }
                            (false, false, false)
                        }
                    }
                }
            }
            ServerDeleteKind::DeleteCompletedIfIncomplete(key) => {
                if rejected_keys.iter().any(|r| r.as_slice() == key.as_slice()) {
                    let Some(outcome) = try_fallback_loop(
                        true,
                        None,
                        &mut rejected_keys,
                        &mut rejected_upload_tokens,
                        &mut preserve_keys,
                        &mut preserve_tokens,
                    )
                    .await
                    else {
                        return ServerDeleteResult::unconfirmed();
                    };
                    outcome
                } else {
                    match attachment::delete_if_incomplete(&client, &job.id, key).await {
                        // R35-P2-4: `deleted == true` confirms the relay deleted the incomplete
                        // attachment (persist `gone = true` tombstone so unread requeue cannot resend
                        // a dead pointer); `deleted == false` confirms the relay preserved an
                        // already-complete copy (leave `gone` clear).
                        Ok(deleted) => (true, deleted, !deleted),
                        Err(e) if e.kind() == ErrorKind::NotFound => (true, true, false),
                        Err(e) if e.is_server_refusal() && e.kind() == ErrorKind::Protocol => {
                            push_unique_delete_key(&mut rejected_keys, key.clone());
                            let Some(outcome) = try_fallback_loop(
                                true,
                                None,
                                &mut rejected_keys,
                                &mut rejected_upload_tokens,
                                &mut preserve_keys,
                                &mut preserve_tokens,
                            )
                            .await
                            else {
                                return ServerDeleteResult::unconfirmed();
                            };
                            if outcome == (true, false, false) && self.is_live(vgen) {
                                self.ui.log(format!(
                                    "could not clean up incomplete attachment from server: {}",
                                    describe(&e)
                                ));
                            }
                            outcome
                        }
                        Err(e) => {
                            if self.is_live(vgen) {
                                self.ui.log(format!(
                                    "could not clean up incomplete attachment from server: {}",
                                    describe(&e)
                                ));
                            }
                            (false, false, false)
                        }
                    }
                }
            }
        };
        // R39-P3-1 + R40-P2-6 + R40-P2-7 + R41-P2-7 + R42-P2-1 + R46-P2-14 + R54-P2-6 + R54-P2-7:
        // Record confirmed relay deletion globally immediately upon relay confirmation (before
        // `note_gone` awaits IDB), keep durable tag 25 until a matching live OR isolated contact's
        // `HistoryEntry.gone = true` AND local upload drop commit, NEVER clear tag 25 inside
        // `note_gone_inner` when `clear_durable_in_note_gone == false`, NEVER clear tag 25 on
        // `ForgetOnly`, and NEVER clear an explicit durable tag-25 request when conditional
        // `DeleteCompletedIfIncomplete` reports `deleted_on_server == false`.
        if confirmed && deleted_on_server && self.is_live(vgen) {
            if job.preserve_waiting_id {
                self.uploads
                    .record_confirmed_deleted_preserving_waiting(job.id);
                self.ui.uploads.update(|uploads| {
                    uploads.retain(|u| u.id != job.id || u.waiting_history_index.is_some())
                });
            } else {
                self.uploads.record_confirmed_deleted(job.id);
                self.ui
                    .uploads
                    .update(|uploads| uploads.retain(|u| u.id != job.id));
            }
        }
        let note_gone_ok = if deleted_on_server && self.is_live(vgen) {
            match job.target {
                DeleteJobTarget::LiveContact(conv_gen) => self
                    .note_gone_by_id_for_gen_with_opts(
                        peer,
                        job.history_index,
                        &job.id,
                        Some(conv_gen),
                        wake_on_err,
                        clear_durable_in_note_gone,
                    )
                    .await
                    .is_ok(),
                DeleteJobTarget::IsolatedContact(conv_gen) => self
                    .note_gone_isolated_for_gen_with_opts(
                        peer,
                        job.history_index,
                        &job.id,
                        conv_gen,
                        clear_durable_in_note_gone,
                    )
                    .await
                    .is_ok(),
                DeleteJobTarget::Orphan => true,
            }
        } else {
            true
        };
        if clear_durable_tail
            && confirmed
            && note_gone_ok
            && !matches!(
                job.kind,
                ServerDeleteKind::ForgetOnly
                    | ServerDeleteKind::RecheckPendingCredentials { .. }
                    | ServerDeleteKind::DropLocalOnly { .. }
            )
            && self.is_live(vgen)
        {
            let peer_scope = match job.target {
                DeleteJobTarget::LiveContact(_) | DeleteJobTarget::IsolatedContact(_) => Some(peer),
                DeleteJobTarget::Orphan => (peer != &[0u8; 32]).then_some(peer),
            };
            let job_is_conditional = matches!(
                job.kind,
                ServerDeleteKind::DeleteCompletedIfIncomplete(_)
                    | ServerDeleteKind::CancelUploadTokenIfIncomplete(_)
            );
            if deleted_on_server {
                let _ = self
                    .clear_durable_pending_attachment_delete_with_mode(
                        vgen, peer_scope, &job.id, false,
                    )
                    .await;
            } else if preserved_complete {
                let _ = self
                    .clear_durable_pending_attachment_delete_with_mode(
                        vgen, peer_scope, &job.id, true,
                    )
                    .await;
            } else if job_is_conditional {
                let _ = self
                    .prune_durable_pending_attachment_delete_credentials_preserving_fallbacks(
                        vgen,
                        peer_scope,
                        &job.id,
                        &rejected_keys,
                        &rejected_upload_tokens,
                        &[],
                        &[],
                        true,
                        true,
                    )
                    .await;
            } else {
                let _ = self
                    .remove_durable_pending_attachment_delete_credentials(
                        vgen,
                        peer_scope,
                        &job.id,
                        &rejected_keys,
                        &rejected_upload_tokens,
                    )
                    .await;
            }
        } else if !confirmed
            && (!rejected_keys.is_empty() || !rejected_upload_tokens.is_empty())
            && !matches!(
                job.kind,
                ServerDeleteKind::ForgetOnly
                    | ServerDeleteKind::RecheckPendingCredentials { .. }
                    | ServerDeleteKind::DropLocalOnly { .. }
            )
            && self.is_live(vgen)
        {
            // R50-P2-5: A fallback credential hit a transient error after one or more credentials
            // were permanently `Protocol`-refused — prune refused credentials from tag 25 while
            // preserving/staging the surviving fallback credentials (`remove_if_empty = false`) so
            // tag-25 cap overflow never drops a working fallback key across reload.
            let peer_scope = match job.target {
                DeleteJobTarget::LiveContact(_) | DeleteJobTarget::IsolatedContact(_) => Some(peer),
                DeleteJobTarget::Orphan => (peer != &[0u8; 32]).then_some(peer),
            };
            let job_is_conditional = matches!(
                job.kind,
                ServerDeleteKind::DeleteCompletedIfIncomplete(_)
                    | ServerDeleteKind::CancelUploadTokenIfIncomplete(_)
            );
            let _ = self
                .prune_durable_pending_attachment_delete_credentials_preserving_fallbacks(
                    vgen,
                    peer_scope,
                    &job.id,
                    &rejected_keys,
                    &rejected_upload_tokens,
                    &preserve_keys,
                    &preserve_tokens,
                    false,
                    job_is_conditional,
                )
                .await;
        }
        ServerDeleteResult {
            confirmed,
            deleted_on_server,
            preserved_complete,
            note_gone_ok,
            rejected_keys,
            rejected_upload_tokens,
            preserve_keys,
            preserve_tokens,
        }
    }

    /// Remove `(peer, id)` (or all peerless rows for `id` when `peer` is `None`) from durable
    /// `AppState.pending_attachment_deletes` once relay deletion has confirmed (`R38-P2-4`,
    /// `R42-P3-4`). No-op if already removed (e.g. inside `note_gone_inner_with_clear`).
    pub(super) async fn clear_durable_pending_attachment_delete(
        &self,
        vgen: u64,
        peer: Option<&PublicKey>,
        id: &[u8; 16],
    ) -> Result<(), String> {
        self.clear_durable_pending_attachment_delete_with_mode(vgen, peer, id, false)
            .await
    }

    /// Like [`Self::clear_durable_pending_attachment_delete`], restricting removal to conditional
    /// (`only_if_incomplete == true`) rows when `only_conditional` is `true` so already-complete
    /// conditional checks never clear an unconditional delete intent (`R41-P2-7`, `R49-P2-1`).
    pub(super) async fn clear_durable_pending_attachment_delete_with_mode(
        &self,
        vgen: u64,
        peer: Option<&PublicKey>,
        id: &[u8; 16],
        only_conditional: bool,
    ) -> Result<(), String> {
        let mut guard = self.lock_inner().await;
        if !self.is_live(vgen) {
            return Ok(());
        }
        let Some(inner) = guard.as_mut() else {
            return Ok(());
        };
        // R51-P2-1 + R57-P2-9: When `only_conditional == true` (a conditional check saw the blob
        // already complete on the relay), NEVER wipe conditional tag-25 rows for `id` if ANY
        // durable tag-25 row OR any in-memory delete queue (`detached_server_deletes`,
        // `pending_server_deletes`, `in_flight_pending_server_deletes`) holds unconditional delete
        // intent for `id`, because the conditional row may hold the sole pooled working key/token
        // needed by the unconditional delete (which will clear all rows for `id` once deleted).
        if only_conditional
            && (inner.state.pending_attachment_deletes.iter().any(|d| {
                !d.forget_only && d.id.as_slice() == id.as_slice() && !d.only_if_incomplete
            }) || self
                .uploads
                .detached_server_delete_unconditional_ids()
                .contains(id)
                || self
                    .uploads
                    .pending_server_delete_unconditional_ids()
                    .contains(id)
                || self
                    .uploads
                    .in_flight_pending_server_delete_unconditional_ids()
                    .contains(id))
        {
            return Ok(());
        }
        // R53-P2-11 + R57-P3-1: When relay deletion confirmed (`!only_conditional`), also record
        // `deleted_attachments` atomically on every surviving live/isolated contact that still
        // holds a matching outbox row for `id` so no surviving peer can send the deleted pointer,
        // rechecking `is_live(vgen)` immediately after the await.
        let (matched_live, matched_iso) = if !only_conditional {
            let found = inner
                .find_surviving_outbox_contacts_for_attachment(id)
                .await
                .map_err(|e| describe(&e))?;
            if !self.is_live(vgen) {
                return Ok(());
            }
            found
        } else {
            (Vec::new(), Vec::new())
        };
        let matches = |d: &crate::vault::PendingAttachmentDelete| {
            !d.forget_only
                && d.id.as_slice() == id.as_slice()
                && (!only_conditional || d.only_if_incomplete)
                && match peer {
                    Some(p) => d.peer.len() != 32 || d.peer.as_slice() == p.as_slice(),
                    None => d.peer.len() != 32,
                }
        };
        let has_matching_pending = inner.state.pending_attachment_deletes.iter().any(matches);
        if !has_matching_pending && matched_live.is_empty() && matched_iso.is_empty() {
            return Ok(());
        }
        let saved = inner.state.pending_attachment_deletes.clone();
        let saved_live_deleted: Vec<(usize, Vec<crate::vault::DeletedAttachment>)> = matched_live
            .iter()
            .map(|&(ci, _)| (ci, inner.contacts[ci].state.deleted_attachments.clone()))
            .collect();
        let saved_iso_deleted: Vec<(usize, Vec<crate::vault::DeletedAttachment>)> = matched_iso
            .iter()
            .map(|&(ii, _)| (ii, inner.isolated_contacts[ii].deleted_attachments.clone()))
            .collect();
        let mut changed = false;
        if has_matching_pending {
            for d in &mut inner.state.pending_attachment_deletes {
                if matches(d) {
                    d.zeroize_secrets();
                }
            }
            inner
                .state
                .pending_attachment_deletes
                .retain(|d| !matches(d));
            changed = true;
        }
        if !matched_live.is_empty() || !matched_iso.is_empty() {
            let server_now = inner.client.clock().now();
            // R55-P2-8: Use defensive tombstoning so cross-peer writes never shorten an existing
            // tombstone expiry or downgrade an unexpirable (`expires == 0`) tombstone to finite.
            for &(ci, exp) in &matched_live {
                changed |=
                    inner.contacts[ci].record_deleted_attachment_defensive(id, exp, server_now);
            }
            for &(ii, exp) in &matched_iso {
                changed |= super::contact::record_deleted_attachment_defensive_in_state(
                    &mut inner.isolated_contacts[ii],
                    id,
                    exp,
                    server_now,
                );
            }
        }
        if changed && let Err(e) = inner.save_state().await {
            inner.state.pending_attachment_deletes = saved;
            for (ci, prev) in saved_live_deleted {
                inner.contacts[ci].state.deleted_attachments = prev;
            }
            for (ii, prev) in saved_iso_deleted {
                inner.isolated_contacts[ii].deleted_attachments = prev;
            }
            return Err(describe(&e));
        }
        Ok(())
    }

    /// Remove ONLY the credentials (`rejected_keys` and/or `rejected_upload_tokens`) that the
    /// relay actually rejected with `ErrorKind::Protocol` from durable tag 25 for `(peer, id)`,
    /// promoting any remaining valid `extra_keys` / `extra_upload_tokens` entry and dropping the
    /// row ONLY when no valid untried key or `upload_token` remains (`R41-P2-8`, `R42-P2-3`,
    /// `R42-P3-4`, `R48-P2-9`).
    pub(super) async fn remove_durable_pending_attachment_delete_credentials(
        &self,
        vgen: u64,
        peer: Option<&PublicKey>,
        id: &[u8; 16],
        rejected_keys: &[Zeroizing<[u8; attachment::KEY_LENGTH]>],
        rejected_upload_tokens: &[Zeroizing<[u8; session::attachment::TOKEN_LENGTH]>],
    ) -> Result<(), String> {
        self.prune_durable_pending_attachment_delete_credentials_preserving_fallbacks(
            vgen,
            peer,
            id,
            rejected_keys,
            rejected_upload_tokens,
            &[],
            &[],
            true,
            false,
        )
        .await
    }

    /// Prune relay-refused credentials from matching durable tag-25 rows while optionally staging
    /// surviving transient-error fallback credentials and preserving the row when
    /// `remove_if_empty` is `false` (`R48-P2-4`, `R48-P2-9`, `R48-P2-10`, `R49-P2-1`). When
    /// `only_conditional` is `true`, touches ONLY `d.only_if_incomplete == true` rows.
    #[allow(clippy::too_many_arguments)]
    pub(super) async fn prune_durable_pending_attachment_delete_credentials_preserving_fallbacks(
        &self,
        vgen: u64,
        peer: Option<&PublicKey>,
        id: &[u8; 16],
        rejected_keys: &[Zeroizing<[u8; attachment::KEY_LENGTH]>],
        rejected_upload_tokens: &[Zeroizing<[u8; session::attachment::TOKEN_LENGTH]>],
        preserve_keys: &[Zeroizing<[u8; attachment::KEY_LENGTH]>],
        preserve_tokens: &[Zeroizing<[u8; session::attachment::TOKEN_LENGTH]>],
        remove_if_empty: bool,
        only_conditional: bool,
    ) -> Result<(), String> {
        if rejected_keys.is_empty()
            && rejected_upload_tokens.is_empty()
            && preserve_keys.is_empty()
            && preserve_tokens.is_empty()
        {
            return Ok(());
        }
        let mut guard = self.lock_inner().await;
        if !self.is_live(vgen) {
            return Ok(());
        }
        let Some(inner) = guard.as_mut() else {
            return Ok(());
        };
        let saved = inner.state.pending_attachment_deletes.clone();
        let changed = inner.prune_pending_attachment_delete_rows(
            peer,
            id,
            rejected_keys,
            rejected_upload_tokens,
            preserve_keys,
            preserve_tokens,
            remove_if_empty,
            only_conditional,
        );
        if !changed {
            return Ok(());
        }
        if let Err(e) = inner.save_state().await {
            inner.state.pending_attachment_deletes = saved;
            return Err(describe(&e));
        }
        Ok(())
    }

    /// Execute one peerless, filename-free detached relay delete outside `Engine::inner`
    /// (`R37-P2-6`, `R41-P2-9`, `R42-P2-11`, `R48-P2-10`, `R49-P2-1`, `R49-P3-2`, `R50-P2-1`),
    /// clearing/pruning any matching peerless durable tag-25 row (`peer_scope = None`) strictly
    /// after relay calls complete, advancing `job` past permanently `Protocol`-refused credentials
    /// on transient fallback failure, and returning a [`DetachedDeleteOutcome`].
    pub(super) async fn finish_detached_server_delete(
        &self,
        job: &mut DetachedServerDelete,
    ) -> DetachedDeleteOutcome {
        let vgen = self.vault_gen();
        if !self.is_live(vgen) {
            return DetachedDeleteOutcome::default();
        }
        let client = Fetch::client(&job.server);
        let only_if_incomplete = matches!(
            &job.kind,
            DetachedServerDeleteKind::CancelUploadIfIncomplete(_)
                | DetachedServerDeleteKind::CancelUploadTokenIfIncomplete(_)
                | DetachedServerDeleteKind::DeleteCompletedIfIncomplete(_)
        );
        let mut rejected_keys: Vec<Zeroizing<[u8; attachment::KEY_LENGTH]>> = Vec::new();
        let mut rejected_tokens: Vec<Zeroizing<[u8; session::attachment::TOKEN_LENGTH]>> =
            Vec::new();
        let mut preserve_keys: Vec<Zeroizing<[u8; attachment::KEY_LENGTH]>> = Vec::new();
        let mut preserve_tokens: Vec<Zeroizing<[u8; session::attachment::TOKEN_LENGTH]>> =
            Vec::new();
        enum DetachedOutcome {
            Confirmed { deleted_on_server: bool },
            ProtocolExhausted,
            Transient,
        }
        let try_detached_fallbacks = async |only_if_incomplete: bool,
                                            skip_token: Option<&[u8]>,
                                            skip_key: Option<&[u8]>,
                                            extra_upload_key: Option<
            Zeroizing<[u8; attachment::KEY_LENGTH]>,
        >,
                                            rejected_keys: &mut Vec<
            Zeroizing<[u8; attachment::KEY_LENGTH]>,
        >,
                                            rejected_tokens: &mut Vec<
            Zeroizing<[u8; session::attachment::TOKEN_LENGTH]>,
        >,
                                            preserve_keys: &mut Vec<
            Zeroizing<[u8; attachment::KEY_LENGTH]>,
        >,
                                            preserve_tokens: &mut Vec<
            Zeroizing<[u8; session::attachment::TOKEN_LENGTH]>,
        >|
               -> DetachedOutcome {
            let mut tokens: Vec<Zeroizing<[u8; session::attachment::TOKEN_LENGTH]>> = Vec::new();
            for tok in &job.fallback_upload_tokens {
                if skip_token.is_none_or(|st| st != tok.as_slice()) {
                    push_unique_upload_token(&mut tokens, tok.clone());
                }
            }
            let mut keys: Vec<Zeroizing<[u8; attachment::KEY_LENGTH]>> = Vec::new();
            for k in &job.fallback_delete_keys {
                if skip_key.is_none_or(|sk| sk != k.as_slice()) {
                    push_unique_delete_key(&mut keys, k.clone());
                }
            }
            if let Some(uk) = extra_upload_key
                && skip_key.is_none_or(|sk| sk != uk.as_slice())
            {
                push_unique_delete_key(&mut keys, uk);
            }
            // R51-P2-4: Before concluding `ProtocolExhausted`, harvest any additional
            // credentials from durable tag-25 rows and participating live/isolated peers'
            // uploads/history/unsealed outbox records (releasing `Engine::inner` strictly
            // before any network RPC per Invariant A).
            let mut harvest_read_err = false;
            {
                let guard = self.lock_inner().await;
                if !self.is_live(vgen) {
                    return DetachedOutcome::Transient;
                }
                if let Some(inner) = guard.as_ref() {
                    let mut harvest_peers: Vec<(PublicKey, Option<u64>)> = Vec::new();
                    for d in inner
                        .state
                        .pending_attachment_deletes
                        .iter()
                        .filter(|d| !d.forget_only && d.id.as_slice() == job.id.as_slice())
                    {
                        for raw_tok in
                            std::iter::once(&d.upload_token).chain(d.extra_upload_tokens.iter())
                        {
                            if let Some(tok) = copy_zeroizing_array::<
                                { session::attachment::TOKEN_LENGTH },
                            >(raw_tok)
                                && skip_token.is_none_or(|st| st != tok.as_slice())
                            {
                                push_unique_upload_token(&mut tokens, tok);
                            }
                        }
                        for raw_key in std::iter::once(&d.key).chain(d.extra_keys.iter()) {
                            if let Some(k) =
                                copy_zeroizing_array::<{ attachment::KEY_LENGTH }>(raw_key)
                                && skip_key.is_none_or(|sk| sk != k.as_slice())
                            {
                                push_unique_delete_key(&mut keys, k);
                            }
                        }
                        if let Ok(d_peer) = PublicKey::try_from(d.peer.as_slice()) {
                            let matches_peer = inner.contacts.iter().any(|c| {
                                c.peer == d_peer
                                    && (d.conversation_gen == 0
                                        || c.state.conversation_gen == d.conversation_gen)
                            }) || inner.isolated_contacts.iter().any(|iso| {
                                iso.peer.as_slice() == d_peer.as_slice()
                                    && (d.conversation_gen == 0
                                        || iso.conversation_gen == d.conversation_gen)
                            });
                            if matches_peer {
                                if let Some(existing) =
                                    harvest_peers.iter_mut().find(|(hp, _)| *hp == d_peer)
                                {
                                    existing.1 = existing.1.or(d.history_index);
                                } else {
                                    harvest_peers.push((d_peer, d.history_index));
                                }
                            }
                        }
                    }
                    for (hp, hp_hint) in harvest_peers {
                        match inner.vault.upload(&hp, &job.id).await {
                            Ok(Some(pending)) if pending.has_started_state() => {
                                if let Some(tok) = copy_zeroizing_array::<
                                    { session::attachment::TOKEN_LENGTH },
                                >(&pending.token)
                                    && skip_token.is_none_or(|st| st != tok.as_slice())
                                {
                                    push_unique_upload_token(&mut tokens, tok);
                                }
                                if let Some(k) =
                                    copy_zeroizing_array::<{ attachment::KEY_LENGTH }>(&pending.key)
                                    && skip_key.is_none_or(|sk| sk != k.as_slice())
                                {
                                    push_unique_delete_key(&mut keys, k);
                                }
                            }
                            Ok(_) | Err(crate::vault::Error::Corrupt(_)) => {}
                            Err(_) => harvest_read_err = true,
                        }
                        match inner
                            .find_all_attachment_entries(&hp, hp_hint, &job.id)
                            .await
                        {
                            Ok(entries) => {
                                for (_, entry) in entries {
                                    let entry = crate::vault::ZeroizingHistoryEntry::new(entry);
                                    if let Some(Kind::Attachment(ptr)) = entry
                                        .as_ref()
                                        .and_then(|e| e.content.as_ref())
                                        .and_then(|c| c.kind.as_ref())
                                        && let Some(k) =
                                            copy_zeroizing_array::<{ attachment::KEY_LENGTH }>(
                                                &ptr.key,
                                            )
                                        && skip_key.is_none_or(|sk| sk != k.as_slice())
                                    {
                                        push_unique_delete_key(&mut keys, k);
                                    }
                                }
                            }
                            Err(crate::vault::Error::Corrupt(_)) => {}
                            Err(_) => harvest_read_err = true,
                        }
                        let tracked_cp = inner
                            .vault
                            .tracked_upload_checkpoints(Some(&hp))
                            .into_iter()
                            .find(|cp| cp.id.as_slice() == job.id.as_slice());
                        match inner
                            .harvest_unsealed_outgoing_delete_keys(
                                &hp,
                                &job.id,
                                hp_hint,
                                tracked_cp.as_ref(),
                            )
                            .await
                        {
                            Ok(found) => {
                                for item in found {
                                    if skip_key.is_none_or(|sk| sk != item.key.as_slice()) {
                                        push_unique_delete_key(&mut keys, item.key);
                                    }
                                }
                            }
                            Err(_) => harvest_read_err = true,
                        }
                    }
                }
            }
            for tidx in 0..tokens.len() {
                if !self.is_live(vgen) {
                    return DetachedOutcome::Transient;
                }
                let tok = &tokens[tidx];
                let u = upload_for_cancel_token(job.id, tok.clone());
                let res = if only_if_incomplete {
                    u.cancel_if_incomplete(&client).await
                } else {
                    u.cancel(&client).await.map(|()| true)
                };
                match res {
                    Ok(deleted_on_server) => {
                        return DetachedOutcome::Confirmed { deleted_on_server };
                    }
                    Err(e) if e.kind() == ErrorKind::NotFound => {
                        return DetachedOutcome::Confirmed {
                            deleted_on_server: true,
                        };
                    }
                    Err(e) if e.is_server_refusal() && e.kind() == ErrorKind::Protocol => {
                        push_unique_upload_token(rejected_tokens, tok.clone());
                        continue;
                    }
                    Err(_) => {
                        preserve_tokens.extend_from_slice(&tokens[tidx..]);
                        preserve_keys.extend_from_slice(&keys);
                        return DetachedOutcome::Transient;
                    }
                }
            }
            for idx in 0..keys.len() {
                if !self.is_live(vgen) {
                    return DetachedOutcome::Transient;
                }
                let key = &keys[idx];
                let res = if only_if_incomplete {
                    attachment::delete_if_incomplete(&client, &job.id, key).await
                } else {
                    attachment::delete(&client, &job.id, key)
                        .await
                        .map(|()| true)
                };
                match res {
                    Ok(deleted_on_server) => {
                        return DetachedOutcome::Confirmed { deleted_on_server };
                    }
                    Err(e) if e.kind() == ErrorKind::NotFound => {
                        return DetachedOutcome::Confirmed {
                            deleted_on_server: true,
                        };
                    }
                    Err(e) if e.is_server_refusal() && e.kind() == ErrorKind::Protocol => {
                        push_unique_delete_key(rejected_keys, key.clone());
                        continue;
                    }
                    Err(_) => {
                        preserve_keys.extend_from_slice(&keys[idx..]);
                        return DetachedOutcome::Transient;
                    }
                }
            }
            if harvest_read_err {
                DetachedOutcome::Transient
            } else {
                DetachedOutcome::ProtocolExhausted
            }
        };
        let outcome = match &job.kind {
            DetachedServerDeleteKind::CancelUpload(upload)
            | DetachedServerDeleteKind::CancelUploadToken(upload) => {
                let extra_upload_key =
                    matches!(&job.kind, DetachedServerDeleteKind::CancelUpload(_))
                        .then(|| Zeroizing::new(*upload.key()));
                match upload.cancel(&client).await {
                    Ok(()) => DetachedOutcome::Confirmed {
                        deleted_on_server: true,
                    },
                    Err(e) if e.kind() == ErrorKind::NotFound => DetachedOutcome::Confirmed {
                        deleted_on_server: true,
                    },
                    Err(e) if e.is_server_refusal() && e.kind() == ErrorKind::Protocol => {
                        push_unique_upload_token(
                            &mut rejected_tokens,
                            Zeroizing::new(*upload.token()),
                        );
                        try_detached_fallbacks(
                            false,
                            Some(upload.token()),
                            None,
                            extra_upload_key,
                            &mut rejected_keys,
                            &mut rejected_tokens,
                            &mut preserve_keys,
                            &mut preserve_tokens,
                        )
                        .await
                    }
                    Err(_) => DetachedOutcome::Transient,
                }
            }
            DetachedServerDeleteKind::CancelUploadIfIncomplete(upload)
            | DetachedServerDeleteKind::CancelUploadTokenIfIncomplete(upload) => {
                let extra_upload_key = matches!(
                    &job.kind,
                    DetachedServerDeleteKind::CancelUploadIfIncomplete(_)
                )
                .then(|| Zeroizing::new(*upload.key()));
                match upload.cancel_if_incomplete(&client).await {
                    Ok(deleted_on_server) => DetachedOutcome::Confirmed { deleted_on_server },
                    Err(e) if e.kind() == ErrorKind::NotFound => DetachedOutcome::Confirmed {
                        deleted_on_server: true,
                    },
                    Err(e) if e.is_server_refusal() && e.kind() == ErrorKind::Protocol => {
                        push_unique_upload_token(
                            &mut rejected_tokens,
                            Zeroizing::new(*upload.token()),
                        );
                        try_detached_fallbacks(
                            true,
                            Some(upload.token()),
                            None,
                            extra_upload_key,
                            &mut rejected_keys,
                            &mut rejected_tokens,
                            &mut preserve_keys,
                            &mut preserve_tokens,
                        )
                        .await
                    }
                    Err(_) => DetachedOutcome::Transient,
                }
            }
            DetachedServerDeleteKind::DeleteCompleted(key) => {
                match attachment::delete(&client, &job.id, key).await {
                    Ok(()) => DetachedOutcome::Confirmed {
                        deleted_on_server: true,
                    },
                    Err(e) if e.kind() == ErrorKind::NotFound => DetachedOutcome::Confirmed {
                        deleted_on_server: true,
                    },
                    Err(e) if e.is_server_refusal() && e.kind() == ErrorKind::Protocol => {
                        push_unique_delete_key(&mut rejected_keys, key.clone());
                        try_detached_fallbacks(
                            false,
                            None,
                            Some(key.as_slice()),
                            None,
                            &mut rejected_keys,
                            &mut rejected_tokens,
                            &mut preserve_keys,
                            &mut preserve_tokens,
                        )
                        .await
                    }
                    Err(_) => DetachedOutcome::Transient,
                }
            }
            DetachedServerDeleteKind::DeleteCompletedIfIncomplete(key) => {
                match attachment::delete_if_incomplete(&client, &job.id, key).await {
                    Ok(deleted_on_server) => DetachedOutcome::Confirmed { deleted_on_server },
                    Err(e) if e.kind() == ErrorKind::NotFound => DetachedOutcome::Confirmed {
                        deleted_on_server: true,
                    },
                    Err(e) if e.is_server_refusal() && e.kind() == ErrorKind::Protocol => {
                        push_unique_delete_key(&mut rejected_keys, key.clone());
                        try_detached_fallbacks(
                            true,
                            None,
                            Some(key.as_slice()),
                            None,
                            &mut rejected_keys,
                            &mut rejected_tokens,
                            &mut preserve_keys,
                            &mut preserve_tokens,
                        )
                        .await
                    }
                    Err(_) => DetachedOutcome::Transient,
                }
            }
        };
        if !self.is_live(vgen) {
            return DetachedDeleteOutcome::default();
        }
        match outcome {
            DetachedOutcome::Confirmed { deleted_on_server } => {
                if deleted_on_server && self.is_live(vgen) {
                    self.uploads.record_confirmed_deleted(job.id);
                    self.ui
                        .uploads
                        .update(|uploads| uploads.retain(|u| u.id != job.id));
                }
                if (deleted_on_server || only_if_incomplete)
                    && self
                        .clear_durable_pending_attachment_delete_with_mode(
                            vgen,
                            None,
                            &job.id,
                            !deleted_on_server,
                        )
                        .await
                        .is_err()
                    && self.is_live(vgen)
                {
                    // R48-P2-10 + R49-P2-1 + R50-P2-1: Relay confirmation succeeded, but local
                    // peerless tag-25 clear failed transiently: queue a local-only retry under
                    // `([0u8; 32], Orphan)` so Loop 1 clears tag 25 without Loop 2 or Loop 3
                    // firing another relay RPC.
                    self.requeue_or_detach_server_delete(
                        vgen,
                        [0u8; 32],
                        ServerDeleteJob {
                            server: job.server.clone(),
                            id: job.id,
                            history_index: None,
                            target: DeleteJobTarget::Orphan,
                            name: String::new(),
                            kind: ServerDeleteKind::DropLocalOnly {
                                clear_scope: if deleted_on_server {
                                    DurableClearScope::All
                                } else {
                                    DurableClearScope::ConditionalOnly
                                },
                                needs_note_gone: false,
                                relay_deleted: deleted_on_server,
                                passive_404: false,
                            },
                            fallback_delete_keys: Vec::new(),
                            fallback_upload_tokens: Vec::new(),
                            pre_rejected_keys: Vec::new(),
                            pre_rejected_upload_tokens: Vec::new(),
                            forget_after_delete: false,
                            preserve_waiting_id: false,
                        },
                    )
                    .await;
                }
                DetachedDeleteOutcome {
                    settled: true,
                    deleted_on_server,
                    preserved_complete: !deleted_on_server,
                    rejected_keys,
                    rejected_upload_tokens: rejected_tokens,
                }
            }
            DetachedOutcome::ProtocolExhausted => {
                let _ = self
                    .prune_durable_pending_attachment_delete_credentials_preserving_fallbacks(
                        vgen,
                        None,
                        &job.id,
                        &rejected_keys,
                        &rejected_tokens,
                        &[],
                        &[],
                        true,
                        only_if_incomplete,
                    )
                    .await;
                DetachedDeleteOutcome {
                    settled: true,
                    deleted_on_server: false,
                    preserved_complete: false,
                    rejected_keys,
                    rejected_upload_tokens: rejected_tokens,
                }
            }
            DetachedOutcome::Transient => {
                if !rejected_keys.is_empty() || !rejected_tokens.is_empty() {
                    let _ = self
                        .prune_durable_pending_attachment_delete_credentials_preserving_fallbacks(
                            vgen,
                            None,
                            &job.id,
                            &rejected_keys,
                            &rejected_tokens,
                            &preserve_keys,
                            &preserve_tokens,
                            false,
                            only_if_incomplete,
                        )
                        .await;
                    // R49-P3-2: Trim/advance `job` in place past all permanently `Protocol`-refused
                    // credentials so re-queuing `job` in `sync()` Loop 3 retries ONLY the
                    // transient/untried credentials in `preserve_tokens` / `preserve_keys`
                    // (preserving `only_if_incomplete` mode).
                    if !preserve_tokens.is_empty() {
                        let primary_tok = preserve_tokens.remove(0);
                        let tok_upload = upload_for_cancel_token(job.id, primary_tok);
                        job.kind = if only_if_incomplete {
                            DetachedServerDeleteKind::CancelUploadTokenIfIncomplete(tok_upload)
                        } else {
                            DetachedServerDeleteKind::CancelUploadToken(tok_upload)
                        };
                        job.fallback_upload_tokens = preserve_tokens;
                        job.fallback_delete_keys = preserve_keys;
                    } else if !preserve_keys.is_empty() {
                        let primary_key = preserve_keys.remove(0);
                        job.kind = if only_if_incomplete {
                            DetachedServerDeleteKind::DeleteCompletedIfIncomplete(primary_key)
                        } else {
                            DetachedServerDeleteKind::DeleteCompleted(primary_key)
                        };
                        job.fallback_upload_tokens = Vec::new();
                        job.fallback_delete_keys = preserve_keys;
                    }
                }
                DetachedDeleteOutcome {
                    settled: false,
                    deleted_on_server: false,
                    preserved_complete: false,
                    rejected_keys,
                    rejected_upload_tokens: rejected_tokens,
                }
            }
        }
    }

    /// Check under `Engine::inner` whether `peer` still matches `target` (`R37-P2-6`, `R38-P2-3`).
    pub(super) async fn contact_matches_target(
        &self,
        vgen: u64,
        peer: &PublicKey,
        target: DeleteJobTarget,
    ) -> bool {
        if !self.is_live(vgen) {
            return false;
        }
        let guard = self.lock_inner().await;
        if !self.is_live(vgen) {
            return false;
        }
        guard
            .as_ref()
            .is_some_and(|inner| inner.matches_delete_job_target(peer, target))
    }

    /// Forget upload `id` in IDB strictly when `peer` still matches `target`, treating a deleted
    /// or recreated contact as already forgotten with zero vault writes (`R37-P2-6`, `R38-P2-3`).
    pub(super) async fn forget_upload_if_target_matches(
        &self,
        vgen: u64,
        peer: &PublicKey,
        id: &[u8; 16],
        target: DeleteJobTarget,
    ) -> Result<(), String> {
        self.forget_upload_if_target_matches_guarding_durable(vgen, peer, id, target, false, false)
            .await
    }

    async fn forget_upload_if_target_matches_guarding_durable(
        &self,
        vgen: u64,
        peer: &PublicKey,
        id: &[u8; 16],
        target: DeleteJobTarget,
        guard_any_durable: bool,
        guard_unconditional_durable: bool,
    ) -> Result<(), String> {
        let mut guard = self.lock_inner().await;
        if !self.is_live(vgen) {
            return Ok(());
        }
        let Some(inner) = guard.as_mut() else {
            return Ok(());
        };
        if !inner.matches_delete_job_target(peer, target) {
            // R63-P1-2: Clean up stale generation-scoped `forget_only` markers when the chat was
            // deleted or recreated without touching any recreated chat's uploads or markers.
            let saved = inner.state.pending_attachment_deletes.clone();
            let live_gen = inner
                .contacts
                .iter()
                .find(|c| c.peer == *peer)
                .map(|c| c.state.conversation_gen);
            let iso_gen = inner
                .isolated_contacts
                .iter()
                .find(|iso| iso.peer.as_slice() == peer.as_slice())
                .map(|iso| iso.conversation_gen);
            let before = inner.state.pending_attachment_deletes.len();
            inner.state.pending_attachment_deletes.retain(|d| {
                if !(d.forget_only
                    && d.id.as_slice() == id.as_slice()
                    && d.peer.as_slice() == peer.as_slice())
                {
                    return true;
                }
                match target {
                    DeleteJobTarget::LiveContact(g) | DeleteJobTarget::IsolatedContact(g) => {
                        d.conversation_gen != g
                    }
                    DeleteJobTarget::Orphan => {
                        d.conversation_gen != 0
                            && (live_gen == Some(d.conversation_gen)
                                || iso_gen == Some(d.conversation_gen))
                    }
                }
            });
            if inner.state.pending_attachment_deletes.len() != before
                && let Err(e) = inner.save_state().await
            {
                inner.state.pending_attachment_deletes = saved;
                return Err(describe(&e));
            }
            return Ok(());
        }
        if !self.uploads.is_confirmed_deleted(id)
            && ((guard_any_durable && inner.has_any_durable_pending_attachment_delete(peer, id))
                || (guard_unconditional_durable
                    && inner.has_durable_pending_attachment_delete(peer, id)))
        {
            return Ok(());
        }
        let saved = inner.state.pending_attachment_deletes.clone();
        let removed_forget_only = inner.remove_durable_forget_only_rows(peer, id);
        let res = if removed_forget_only {
            inner.promote_upload_with(peer, id, None, &[], &[]).await
        } else {
            inner.vault.forget_upload(peer, id).await
        };
        if let Err(e) = res {
            if removed_forget_only {
                inner.state.pending_attachment_deletes = saved;
            }
            return Err(describe(&e));
        }
        Ok(())
    }

    /// Re-queue a failed `ServerDeleteJob` into `pending_server_deletes` if `peer` still matches
    /// `job.target`, demote a `DropLocalOnly` job with `clear_scope != None` to peerless
    /// `([0u8; 32], Orphan)` so cross-peer `deleted_attachments` tombstoning and peerless tag-25
    /// clearing still run (`R55-P2-7`), or demote a relay-RPC job into a peerless
    /// `DetachedServerDelete` if the chat was deleted or recreated while the RPC was in flight
    /// (`R37-P2-6`, `R38-P2-3`).
    pub(super) async fn requeue_or_detach_server_delete(
        &self,
        vgen: u64,
        peer: PublicKey,
        job: ServerDeleteJob,
    ) {
        if !self.is_live(vgen) {
            return;
        }
        if self.contact_matches_target(vgen, &peer, job.target).await {
            if self.is_live(vgen) {
                self.uploads.insert_pending_server_delete(peer, job);
            }
        } else if self.is_live(vgen) {
            if let ServerDeleteKind::DropLocalOnly {
                clear_scope,
                relay_deleted,
                ..
            } = job.kind
            {
                if clear_scope != DurableClearScope::None {
                    let peerless = ServerDeleteJob::for_drop_local_only(
                        job.server,
                        job.id,
                        None,
                        DeleteJobTarget::Orphan,
                        clear_scope,
                        false,
                        relay_deleted,
                        false,
                    );
                    self.uploads
                        .insert_pending_server_delete([0u8; 32], peerless);
                }
            } else if let Some(detached) = job.into_detached() {
                self.uploads.insert_detached_server_delete(detached);
            }
        }
    }

    /// Execute deferred server-side attachment cancels/deletes outside `self.inner.lock()`, mark
    /// confirmed-deleted entries `gone = true` in the vault, forget deferred upload checkpoints
    /// only after server confirmation, and retain any unconfirmed jobs in `pending_server_deletes`
    /// (or peerless `detached_server_deletes` if the chat was deleted concurrently) so
    /// `Engine::sync()` retries across offline relay windows (`R36-P2-5`, `R37-P2-6`, `R38-P2-3`,
    /// `R50-P2-1`, `R50-P2-4`, `R50-P2-5`).
    pub(super) async fn finish_server_deletes(&self, peer: &PublicKey, jobs: Vec<ServerDeleteJob>) {
        let _ = self.finish_server_deletes_reporting(peer, jobs).await;
    }

    pub(super) async fn finish_server_deletes_reporting(
        &self,
        peer: &PublicKey,
        jobs: Vec<ServerDeleteJob>,
    ) -> ServerDeleteBatchReport {
        let mut report = ServerDeleteBatchReport::default();
        self.finish_server_deletes_with_report(peer, jobs, &mut report)
            .await;
        report
    }

    /// Execute deferred server deletes while sharing `report` (`R52-P3-1`), upgrading any job
    /// whose ID was already confirmed deleted/preserved-complete in this batch and skipping
    /// duplicate relay RPCs for IDs already attempted in the same `sync()` pass.
    pub(super) async fn finish_server_deletes_with_report(
        &self,
        peer: &PublicKey,
        jobs: Vec<ServerDeleteJob>,
        report: &mut ServerDeleteBatchReport,
    ) {
        let vgen = self.vault_gen();
        for mut job in jobs {
            if !self.is_live(vgen) {
                return;
            }
            if report.confirmed_deleted_ids.contains(&job.id)
                || self.uploads.is_confirmed_deleted(&job.id)
            {
                report.confirmed_deleted_ids.insert(job.id);
                super::runtime::upgrade_job_for_confirmed_deleted(&mut job);
            } else if !job.kind.is_local_only() {
                if job.kind.is_conditional()
                    && report.confirmed_preserved_complete_ids.contains(&job.id)
                {
                    job.kind = ServerDeleteKind::DropLocalOnly {
                        clear_scope: DurableClearScope::ConditionalOnly,
                        needs_note_gone: false,
                        relay_deleted: false,
                        passive_404: false,
                    };
                } else if report.should_skip_relay_rpc(&job.id, job.kind.is_conditional()) {
                    self.requeue_or_detach_server_delete(vgen, *peer, job).await;
                    continue;
                }
            }
            if !self.uploads.try_begin_server_delete(job.id) {
                self.requeue_or_detach_server_delete(vgen, *peer, job).await;
                continue;
            }
            let _del_guard = scopeguard::guard(job.id, |id| {
                self.uploads.end_server_delete(&id);
            });
            let is_local_only = job.kind.is_local_only();
            let job_is_conditional = job.kind.is_conditional();
            if !is_local_only {
                report.record_attempt(job.id, job_is_conditional);
            }
            let authorized_cross_peer_delete = !matches!(
                job.kind,
                ServerDeleteKind::DropLocalOnly {
                    clear_scope: DurableClearScope::None | DurableClearScope::ConditionalOnly,
                    ..
                } | ServerDeleteKind::RecheckPendingCredentials { .. }
                    | ServerDeleteKind::ForgetOnly
            );
            let authorized_cross_peer_preserved = !matches!(
                job.kind,
                ServerDeleteKind::DropLocalOnly {
                    clear_scope: DurableClearScope::None,
                    ..
                } | ServerDeleteKind::RecheckPendingCredentials { .. }
                    | ServerDeleteKind::ForgetOnly
            );
            let (res, local_res) = self
                .finish_server_delete_with_local_cleanup(vgen, peer, &job, true)
                .await;
            if !self.is_live(vgen) {
                return;
            }
            if !res.deleted_on_server
                && (!res.rejected_keys.is_empty() || !res.rejected_upload_tokens.is_empty())
            {
                report.record_refused(job.id, &res.rejected_keys, &res.rejected_upload_tokens);
            }
            if res.confirmed {
                if res.deleted_on_server && authorized_cross_peer_delete {
                    report.confirmed_deleted_ids.insert(job.id);
                    // R53-P2-14 + R54-P2-7: Record confirmed relay deletion globally and upgrade
                    // already-queued same-ID local cleanup retries immediately.
                    if job.preserve_waiting_id {
                        self.uploads
                            .record_confirmed_deleted_preserving_waiting(job.id);
                    } else {
                        self.uploads.record_confirmed_deleted(job.id);
                    }
                } else if res.preserved_complete && authorized_cross_peer_preserved {
                    report.confirmed_preserved_complete_ids.insert(job.id);
                }
                if ((job.forget_after_delete && (local_res.is_err() || !res.note_gone_ok))
                    || (!job.forget_after_delete
                        && (res.deleted_on_server || res.preserved_complete)
                        && (local_res.is_err() || !res.note_gone_ok)))
                    && self.is_live(vgen)
                {
                    if prepare_confirmed_local_retry(&mut job, &res, &local_res) {
                        self.requeue_or_detach_server_delete(vgen, *peer, job).await;
                    } else {
                        self.uploads.set_restore_needed(true);
                    }
                }
            } else {
                trim_server_delete_job_past_rejected(&mut job, &res);
                self.requeue_or_detach_server_delete(vgen, *peer, job).await;
            }
        }
    }

    /// Whether outbox slot `idx` for `peer` still legitimately owns a `ui.held` marker (either
    /// awaiting an unstarted upload OR actively held behind sign-in, `R44-P2-13`).
    pub(super) fn slot_still_held(
        &self,
        inner: &Inner<impl VaultStore>,
        peer: &PublicKey,
        idx: u64,
    ) -> bool {
        let waits_sign_in = self.queue.waits_for_sign_in(peer);
        inner.contacts.iter().any(|c| {
            c.peer == *peer
                && c.state
                    .outbox
                    .iter()
                    .any(|o| o.history_index == idx && (o.awaits_upload || waits_sign_in))
        })
    }

    /// Release `(peer, idx)` from `ui.held` only if no surviving colliding outbox row at `idx`
    /// still legitimately holds it (`R50-P2-8`).
    pub(super) fn release_if_unheld(
        &self,
        inner: &Inner<impl VaultStore>,
        peer: &PublicKey,
        idx: u64,
    ) {
        if !self.slot_still_held(inner, peer, idx) {
            self.release(peer, idx);
        }
    }

    /// Show the message at `index`, to `peer`, as held until this browser signs in.
    pub(super) fn hold(&self, peer: &PublicKey, index: u64) {
        if self.shutting_down.get() || crate::glue::lock_released() {
            return;
        }
        self.ui.held.update(|held| {
            held.insert((*peer, index));
        });
    }

    /// Show the message at `index`, to `peer`, as no longer held.
    pub(super) fn release(&self, peer: &PublicKey, index: u64) {
        if self.shutting_down.get() || crate::glue::lock_released() {
            return;
        }
        if self
            .ui
            .held
            .with_untracked(|held| held.contains(&(*peer, index)))
        {
            self.ui.held.update(|held| {
                held.remove(&(*peer, index));
            });
        }
    }

    /// Hash `file` as far as `pending` may have encrypted it, confirming `prefix_hash` and
    /// `sealed_chunk_hash` while retaining the exact verified bytes for
    /// `pending.uploaded..pending.encrypted` so resume never re-reads mutable file data.
    /// Stops promptly between and after chunk reads if the upload is cancelled or the vault locks
    /// (`R35-P3-4`).
    pub(super) async fn check(
        &self,
        peer: &PublicKey,
        pending: &PendingUpload,
        file: &ChunkSource,
    ) -> Result<VerifiedResume, String> {
        let vgen = self.vault_gen();
        let id = <[u8; 16]>::try_from(pending.id.as_slice()).ok();
        let cancelled =
            || !self.is_live(vgen) || id.is_some_and(|id| self.is_cancelled_for_peer(peer, &id));
        if cancelled() {
            return Err(format!("the upload of {} was cancelled", pending.name));
        }
        let mut verifier = ResumeVerifier::new(pending, file.size())?;
        self.show_upload(peer, pending, UploadState::Checking);
        for index in 0..pending.encrypted {
            if cancelled() {
                return Err(format!("the upload of {} was cancelled", pending.name));
            }
            let chunk = read_chunk(file, index, pending.size).await?;
            if cancelled() {
                return Err(format!("the upload of {} was cancelled", pending.name));
            }
            verifier.push_chunk(chunk)?;
        }
        verifier.finish()
    }

    /// Upload the chunks of `pending` from where it is: `resume` carries the verified prefix hash
    /// and any already-encrypted chunk bytes for `pending.uploaded..pending.encrypted`. While it
    /// goes, the upload shows in its chat, and if it stops, it shows paused, with why. The caller
    /// has marked it running, which this ends.
    async fn run_upload(
        &self,
        peer: PublicKey,
        pending: PendingUpload,
        file: ChunkSource,
        resume: VerifiedResume,
        background: bool,
    ) -> Result<(), String> {
        self.run_upload_with_mode(peer, pending, file, resume, background, false, None)
            .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn run_upload_with_mode(
        &self,
        peer: PublicKey,
        mut pending: PendingUpload,
        file: ChunkSource,
        resume: VerifiedResume,
        background: bool,
        was_paused_for_sign_in: bool,
        probe: Option<futures_channel::oneshot::Sender<AuthProbe>>,
    ) -> Result<(), String> {
        let vgen = self.vault_gen();
        let id: [u8; 16] = pending
            .id
            .as_slice()
            .try_into()
            .map_err(|_| format!("the upload of {} is corrupt", pending.name))?;
        // R34-P2-2: Keep `running_guard` alive across ALL post-loop vault/UI cleanup (`drop_upload`,
        // `show_upload(Paused)`, and final `forget_upload`), dropping it strictly before arming
        // `paused_for_sign_in` / `start_waiting_needed` or calling `self.wake()`.
        let running_guard = scopeguard::guard(id, |id| {
            self.uploads.stop_running(&id);
        });
        let (uploaded, post_stop) = match upload_of_with_digests(&pending, resume.digests) {
            Ok(upload) => {
                self.upload_chunks_with_mode(
                    &peer,
                    &mut pending,
                    &upload,
                    &file,
                    resume.hasher,
                    resume.verified_chunks,
                    background,
                    was_paused_for_sign_in,
                    probe,
                )
                .await
            }
            Err(e) => (Err(e), PostUploadStop::None),
        };
        // Cancelled or torn down on `pagehide`: stop quietly without touching UI or IDB.
        if !self.is_live(vgen) || self.is_cancelled_for_peer(&peer, &id) {
            if self.is_cancelled(&id) {
                self.uploads.clear_server_completed(&id);
            }
            drop(running_guard);
            return Ok(());
        }
        match uploaded {
            Ok(true) => {}
            // Deleted from the server, e.g. by the peer, who did not want it: the rest need not
            // go up.
            // R45-P2-11 + R55-P2-2 + R56-P2-9: Atomically persist `note_gone`, undispatched outbox
            // settlement, defensive tombstone (when announced or history/outbox matched), AND
            // `forget_upload` in ONE vault transaction (`drop_passive_404_upload`), keeping
            // cancellation strictly peer-scoped so reload can never observe a committed tombstone
            // alongside a surviving `PendingUpload` and turn a passive 404 into a global cancel.
            Ok(false) => {
                let is_announced = pending.has_announced_state();
                let hint = is_announced.then_some(pending.history_index);
                let (server, target) = {
                    let guard = self.lock_inner().await;
                    if !self.is_live(vgen) {
                        drop(running_guard);
                        return Ok(());
                    }
                    match guard.as_ref() {
                        Some(inner) => (inner.server.clone(), inner.delete_job_target(&peer)),
                        None => {
                            drop(running_guard);
                            return Ok(());
                        }
                    }
                };
                let drop_res = self
                    .drop_passive_404_upload(vgen, &peer, id, hint, target, is_announced)
                    .await;
                if drop_res.is_err() && self.is_live(vgen) {
                    self.requeue_or_detach_server_delete(
                        vgen,
                        peer,
                        ServerDeleteJob {
                            server,
                            id,
                            history_index: hint,
                            target,
                            name: pending.name.clone(),
                            kind: ServerDeleteKind::DropLocalOnly {
                                clear_scope: DurableClearScope::None,
                                needs_note_gone: is_announced,
                                relay_deleted: true,
                                passive_404: true,
                            },
                            fallback_delete_keys: Vec::new(),
                            fallback_upload_tokens: Vec::new(),
                            pre_rejected_keys: Vec::new(),
                            pre_rejected_upload_tokens: Vec::new(),
                            forget_after_delete: true,
                            preserve_waiting_id: false,
                        },
                    )
                    .await;
                }
                drop(running_guard);
                drop_res?;
                return Err(format!(
                    "{} is no longer on the server, so its upload stopped",
                    pending.name
                ));
            }
            Err(e) => {
                let cancelled = !self.is_live(vgen) || self.is_cancelled_for_peer(&peer, &id);
                let gone = if cancelled {
                    true
                } else {
                    let guard = self.lock_inner().await;
                    if !self.is_live(vgen) {
                        true
                    } else if let Some(inner) = guard.as_ref()
                        && !self.may_keep(inner, &peer, &id)
                    {
                        self.uploads.clear_paused_for_sign_in(&peer, &id);
                        self.reconcile_waiting_upload_flags(inner);
                        true
                    } else {
                        false
                    }
                };
                if gone {
                    let global_cancelled = self.is_cancelled(&id);
                    if global_cancelled {
                        self.uploads.clear_server_completed(&id);
                    }
                    self.uploads.clear_paused_for_sign_in(&peer, &id);
                    self.remove_attachment_caches(&peer, &id);
                    if self.is_live(vgen) {
                        self.ui.uploads.update(|uploads| {
                            if global_cancelled {
                                uploads.retain(|upload| upload.id != id);
                            } else {
                                uploads.retain(|upload| !(upload.peer == peer && upload.id == id));
                            }
                        });
                    }
                    drop(running_guard);
                    return Ok(());
                }
                self.show_upload(&peer, &pending, UploadState::Paused(e.clone()));
                drop(running_guard);
                match post_stop {
                    PostUploadStop::RetryPausedForSignIn { wake } => {
                        if self.is_live(vgen)
                            && !self.is_cancelled_for_peer(&peer, &id)
                            && self.has_file(&peer, &id)
                        {
                            self.uploads.mark_paused_for_sign_in(peer, id);
                            self.uploads.mark_start_waiting_needed();
                            if wake {
                                self.wake();
                            }
                        } else {
                            self.reconcile_waiting_upload_flags_async(vgen).await;
                        }
                    }
                    PostUploadStop::PauseForSignIn {
                        ask_sign_in_bg,
                        auth_epoch,
                    } => {
                        if self.is_live(vgen)
                            && !self.is_cancelled_for_peer(&peer, &id)
                            && self.has_file(&peer, &id)
                        {
                            if self.startup.origin_auth_epoch() != auth_epoch {
                                // R35-P2-9: Same-origin sign-in succeeded while this stale 403 was
                                // unwinding; queue auto-resume without re-latching sign-in wait or
                                // re-opening `Dialog::SignIn`.
                                self.uploads.mark_paused_for_sign_in(peer, id);
                                self.uploads.mark_start_waiting_needed();
                                self.wake();
                            } else {
                                self.uploads.mark_paused_for_sign_in(peer, id);
                                self.uploads.set_waiting_uploads_wait_sign_in(true);
                                self.ask_sign_in_for(ask_sign_in_bg);
                            }
                        } else {
                            // R35-P3-1: No cached file handle remains to auto-resume; reconcile
                            // flags so signed-out `GET /auth` polling never latches on a ghost.
                            self.reconcile_waiting_upload_flags_async(vgen).await;
                            if self.is_live(vgen)
                                && !self.is_cancelled_for_peer(&peer, &id)
                                && self.startup.origin_auth_epoch() == auth_epoch
                            {
                                self.ask_sign_in_for(ask_sign_in_bg);
                            }
                        }
                    }
                    PostUploadStop::None => {
                        self.reconcile_waiting_upload_flags_async(vgen).await;
                    }
                }
                return Err(e);
            }
        }
        // Forgotten, with its upload token, which is no use now: deleting it takes its delete
        // token, which its key gives.
        // R14-P2-1: Complete `forget_upload` BEFORE removing the local file handle and UI row so a
        // concurrent `Engine::flush` on a `<= CHUNK_SIZE` (0-checkpoint-chunks) upload or a
        // transient IndexedDB error never stalls or permanently wedges `peer`'s outbox.
        let guard = self.lock_inner().await;
        if !self.is_live(vgen) {
            drop(guard);
            drop(running_guard);
            return Ok(());
        }
        let inner = guard.as_ref().ok_or("locked")?;
        if let Err(e) = inner.vault.forget_upload(&peer, &id).await {
            let err = describe(&e);
            if self.is_live(vgen) {
                // R19-P2-4: Schedule `restore_uploads_from_vault()` in `sync()` so once storage
                // recovers the completed vault record, cached file, and paused UI card clear
                // automatically instead of remaining stranded until reload.
                self.uploads.set_restore_needed(true);
                self.show_upload(&peer, &pending, UploadState::Paused(err.clone()));
            }
            drop(guard);
            drop(running_guard);
            if self.is_live(vgen) {
                self.wake();
            }
            return Err(err);
        }
        self.uploads.clear_server_completed_for_peer(&peer, &id);
        self.uploads.clear_paused_for_sign_in(&peer, &id);
        self.remove_attachment_caches(&peer, &id);
        self.reconcile_waiting_upload_flags(inner);
        if self.is_live(vgen) {
            self.ui.uploads.update(|uploads| {
                uploads.retain(|upload| !(upload.peer == peer && upload.id == id))
            });
        }
        drop(guard);
        drop(running_guard);
        if self.is_live(vgen) {
            self.wake();
        }
        Ok(())
    }

    /// Atomically remove an un-dispatched `UPLOAD_STATE_WAITING` outbox item, mark its placeholder
    /// history entry refused, delete its `OutgoingRecord`, and forget the waiting upload in one
    /// vault transaction (`R41-P2-2`, `R42-P2-6`). Returns whether the slot at `idx` was settled.
    pub(super) async fn fail_waiting_outbox_and_forget_upload(
        &self,
        vgen: u64,
        inner: &mut Inner<V>,
        peer: &PublicKey,
        idx: u64,
        id: &[u8; 16],
    ) -> Result<bool, String> {
        self.fail_waiting_outbox_and_forget_upload_with_file(vgen, inner, peer, idx, id, false)
            .await
    }

    pub(super) async fn fail_waiting_outbox_and_forget_upload_with_file(
        &self,
        vgen: u64,
        inner: &mut Inner<V>,
        peer: &PublicKey,
        idx: u64,
        id: &[u8; 16],
        waiting_has_file: bool,
    ) -> Result<bool, String> {
        let (removed_outbox, did_forget) = self
            .fail_outbox_with_upload_forget_inner(
                vgen,
                inner,
                peer,
                idx,
                id,
                false,
                true,
                true,
                waiting_has_file,
                None,
                false,
                None,
                &[],
                FailOutboxStageOpts {
                    recovered_pointer_is_synthetic: true,
                    ..Default::default()
                },
            )
            .await?;
        Ok(removed_outbox || did_forget)
    }

    /// Atomically remove an un-dispatched attachment outbox item, mark its history entry refused
    /// (and optionally `gone`), delete its `OutgoingRecord`, and forget the upload/checkpoint in
    /// one vault transaction (`R18-P1-3`, `R18-P2-4`, `R42-P2-6`). Returns whether the slot at
    /// `idx` was settled.
    pub(super) async fn fail_outbox_and_forget_upload(
        &self,
        vgen: u64,
        inner: &mut Inner<V>,
        peer: &PublicKey,
        idx: u64,
        id: &[u8; 16],
        mark_gone: bool,
    ) -> Result<bool, String> {
        self.fail_outbox_with_upload_forget(
            vgen,
            inner,
            peer,
            idx,
            id,
            mark_gone,
            true,
            false,
            None,
            false,
            None,
            &[],
        )
        .await
    }

    /// Atomically remove an un-dispatched attachment outbox item, mark its history entry refused
    /// (and optionally `gone`), delete its `OutgoingRecord`, and optionally forget the upload /
    /// checkpoint (`forget_upload = false` retains the checkpoint in IndexedDB until a deferred
    /// relay delete confirms, `R36-P2-5`, preserving `recovered_pointer` on missing/corrupt
    /// history entries — or overwriting a corrupt 32-byte key when `prefer_recovered_pointer` is
    /// true, `R42-P3-3` — and staging `upload_token` alongside delete keys into durable tag 25,
    /// `R42-P2-11`). Returns `Ok(true)` when the outbox/history slot was settled or `Ok(false)`
    /// when a slot conflict preserved `idx`.
    #[allow(clippy::too_many_arguments)]
    pub(super) async fn fail_outbox_with_upload_forget(
        &self,
        vgen: u64,
        inner: &mut Inner<V>,
        peer: &PublicKey,
        idx: u64,
        id: &[u8; 16],
        mark_gone: bool,
        forget_upload: bool,
        for_waiting_upload: bool,
        recovered_pointer: Option<AttachmentPointer>,
        prefer_recovered_pointer: bool,
        upload_token: Option<&[u8]>,
        extra_delete_keys: &[Zeroizing<[u8; attachment::KEY_LENGTH]>],
    ) -> Result<bool, String> {
        let synthetic = recovered_pointer.as_ref().is_none_or(|p| {
            p.key.is_empty() && p.name.is_empty() && p.size == 0 && p.mime.is_empty()
        });
        let (settled_slot, _) = self
            .fail_outbox_with_upload_forget_with_opts(
                vgen,
                inner,
                peer,
                idx,
                id,
                mark_gone,
                forget_upload,
                for_waiting_upload,
                recovered_pointer,
                prefer_recovered_pointer,
                upload_token,
                extra_delete_keys,
                FailOutboxStageOpts {
                    recovered_pointer_is_synthetic: synthetic,
                    ..Default::default()
                },
            )
            .await?;
        Ok(settled_slot)
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) async fn fail_outbox_with_upload_forget_with_opts(
        &self,
        vgen: u64,
        inner: &mut Inner<V>,
        peer: &PublicKey,
        idx: u64,
        id: &[u8; 16],
        mark_gone: bool,
        forget_upload: bool,
        for_waiting_upload: bool,
        recovered_pointer: Option<AttachmentPointer>,
        prefer_recovered_pointer: bool,
        upload_token: Option<&[u8]>,
        extra_delete_keys: &[Zeroizing<[u8; attachment::KEY_LENGTH]>],
        stage_opts: FailOutboxStageOpts,
    ) -> Result<(bool, bool), String> {
        self.fail_outbox_with_upload_forget_inner(
            vgen,
            inner,
            peer,
            idx,
            id,
            mark_gone,
            forget_upload,
            for_waiting_upload,
            false,
            recovered_pointer,
            prefer_recovered_pointer,
            upload_token,
            extra_delete_keys,
            stage_opts,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn fail_outbox_with_upload_forget_result(
        &self,
        vgen: u64,
        inner: &mut Inner<V>,
        peer: &PublicKey,
        idx: u64,
        id: &[u8; 16],
        mark_gone: bool,
        forget_upload: bool,
        for_waiting_upload: bool,
        recovered_pointer: Option<AttachmentPointer>,
        prefer_recovered_pointer: bool,
        upload_token: Option<&[u8]>,
        extra_delete_keys: &[Zeroizing<[u8; attachment::KEY_LENGTH]>],
    ) -> Result<(bool, bool), String> {
        let synthetic = recovered_pointer.as_ref().is_none_or(|p| {
            p.key.is_empty() && p.name.is_empty() && p.size == 0 && p.mime.is_empty()
        });
        self.fail_outbox_with_upload_forget_inner(
            vgen,
            inner,
            peer,
            idx,
            id,
            mark_gone,
            forget_upload,
            for_waiting_upload,
            false,
            recovered_pointer,
            prefer_recovered_pointer,
            upload_token,
            extra_delete_keys,
            FailOutboxStageOpts {
                recovered_pointer_is_synthetic: synthetic,
                ..Default::default()
            },
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn fail_outbox_with_upload_forget_inner(
        &self,
        vgen: u64,
        inner: &mut Inner<V>,
        peer: &PublicKey,
        idx: u64,
        id: &[u8; 16],
        mark_gone: bool,
        forget_upload: bool,
        for_waiting_upload: bool,
        waiting_has_file: bool,
        recovered_pointer: Option<AttachmentPointer>,
        prefer_recovered_pointer: bool,
        upload_token: Option<&[u8]>,
        extra_delete_keys: &[Zeroizing<[u8; attachment::KEY_LENGTH]>],
        stage_opts: FailOutboxStageOpts,
    ) -> Result<(bool, bool), String> {
        // R63-P3-3: Always zeroize 32-byte `AttachmentPointer.key` in `recovered_pointer` on every
        // return path (including early errors and slot conflicts).
        let recovered_pointer = scopeguard::guard(recovered_pointer, |mut opt| {
            if let Some(ref mut ptr) = opt {
                zeroize::Zeroize::zeroize(&mut ptr.key);
            }
        });
        let valid_upload_token = upload_token
            .filter(|t| t.len() == session::attachment::TOKEN_LENGTH)
            .map(|t| Zeroizing::new(t.to_vec()));
        let (
            changed_raw,
            settled_slot,
            marked_entry_gone,
            entry_mismatched,
            actually_forgot,
            slot_conflicted,
        ) = inner
            .with_contact_tx(peer, async |inner| {
                // R40-P2-1 + R41-P2-2 + R42-P2-6 + R45-P2-5 + R46-P2-1: Refuse to remove/fail an
                // outbox item (or delete its `OutgoingRecord` / overwrite its `HistoryEntry`) at
                // `idx` whenever that slot belongs to another message, using the EXACT same
                // `(has_file, id)` tiebreaker as `waiting_slot_matches_upload_with`.
                let slot_conflicts = if for_waiting_upload {
                    inner
                        .slot_conflicts_with_waiting_upload_with(peer, idx, id, |cid| {
                            (cid == id && waiting_has_file)
                                || self.uploads.has_file_or_pending_cancel_file(peer, cid)
                        })
                        .await
                        .map_err(|e| describe(&e))?
                } else {
                    inner
                        .slot_conflicts_with_started_upload(peer, idx, id)
                        .await
                        .map_err(|e| describe(&e))?
                };
                if slot_conflicts {
                    let mut saved_pending_deletes = None;
                    let mut all_retained = true;
                    if !mark_gone && !for_waiting_upload && !stage_opts.skip_tag25_staging {
                        let mut stage_keys: Vec<Zeroizing<Vec<u8>>> = Vec::new();
                        if let Some(ref ptr) = *recovered_pointer
                            && ptr.id.as_slice() == id.as_slice()
                            && ptr.key.len() == attachment::KEY_LENGTH
                        {
                            stage_keys.push(Zeroizing::new(ptr.key.clone()));
                        }
                        for ek in extra_delete_keys {
                            stage_keys.push(Zeroizing::new(ek.to_vec()));
                        }
                        if !stage_keys.is_empty() || valid_upload_token.is_some() {
                            saved_pending_deletes =
                                Some(inner.state.pending_attachment_deletes.clone());
                            if stage_keys.is_empty() {
                                if let Some(ref tok) = valid_upload_token {
                                    all_retained &= inner
                                        .stage_pending_attachment_delete_with_token_mode(
                                            peer,
                                            *id,
                                            Vec::new(),
                                            Some((**tok).clone()),
                                            None,
                                            stage_opts.only_if_incomplete,
                                        );
                                }
                            } else {
                                let mut tok_once =
                                    valid_upload_token.as_ref().map(|t| (**t).clone());
                                for mut key in stage_keys {
                                    all_retained &= inner
                                        .stage_pending_attachment_delete_with_token_mode(
                                            peer,
                                            *id,
                                            std::mem::take(&mut *key),
                                            tok_once.take(),
                                            None,
                                            stage_opts.only_if_incomplete,
                                        );
                                }
                            }
                        }
                    }
                    let do_forget = forget_upload && all_retained;
                    if do_forget {
                        let prev = inner.state.pending_attachment_deletes.clone();
                        if inner.remove_durable_forget_only_rows(peer, id)
                            && saved_pending_deletes.is_none()
                        {
                            saved_pending_deletes = Some(prev);
                        }
                    }
                    let save_res = if do_forget {
                        inner.promote_upload_with(peer, id, None, &[], &[]).await
                    } else if saved_pending_deletes.is_some() {
                        inner.save_state().await
                    } else {
                        Ok(())
                    };
                    if let Err(e) = save_res {
                        if let Some(prev) = saved_pending_deletes {
                            inner.state.pending_attachment_deletes = prev;
                        }
                        return Err(describe(&e));
                    }
                    // R62-P1-5: Mark `entry_mismatched = true` and `slot_conflicted = true` so
                    // forgetting a stale upload on a conflicting slot never calls `release_if_unheld`
                    // or stamps `Delivery::Failed` onto an unrelated live/delivered UI row at `idx`.
                    return Ok((Vec::new(), false, false, true, do_forget, true));
                }
                let is_waiting_upload = for_waiting_upload;
                let fallback_ptr = || {
                    recovered_pointer
                        .clone()
                        .unwrap_or_else(|| AttachmentPointer {
                            // R40-P2-5: Never leak client-local `waiting.id` into `HistoryEntry`
                            // for unstarted `awaits_upload` placeholders.
                            id: if is_waiting_upload {
                                Vec::new()
                            } else {
                                id.to_vec()
                            },
                            key: Vec::new(),
                            size: 0,
                            name: String::new(),
                            mime: String::new(),
                            expires: 0,
                        })
                };
                // R50-P2-10: Collect ALL candidate waiting outbox digests (explicit ID if present,
                // else every undispatched empty-ID `awaits_upload` row at `idx`) so a second
                // colliding empty-ID waiting sibling is never falsely rejected against the first.
                let waiting_outbox_digests: Vec<Vec<u8>> = if is_waiting_upload {
                    inner
                        .contacts
                        .iter()
                        .find(|c| c.peer == *peer)
                        .map(|c| {
                            let explicit: Vec<Vec<u8>> = c
                                .state
                                .outbox
                                .iter()
                                .filter(|o| {
                                    o.history_index == idx
                                        && !o.non_attachment
                                        && o.awaits_upload
                                        && !o.dispatched
                                        && o.attachment_id.as_slice() == id.as_slice()
                                })
                                .map(|o| o.content_digest.clone())
                                .collect();
                            if !explicit.is_empty() {
                                explicit
                            } else {
                                c.state
                                    .outbox
                                    .iter()
                                    .filter(|o| {
                                        o.history_index == idx
                                            && !o.non_attachment
                                            && o.awaits_upload
                                            && !o.dispatched
                                            && o.attachment_id.is_empty()
                                    })
                                    .map(|o| o.content_digest.clone())
                                    .collect()
                            }
                        })
                        .unwrap_or_default()
                } else {
                    Vec::new()
                };
                let waiting_pending_meta: Option<(u64, String, String)> = if is_waiting_upload {
                    match inner.vault.upload(peer, id).await {
                        Ok(Some(pending)) if !pending.has_started_state() => {
                            Some((pending.size, pending.name.clone(), pending.mime.clone()))
                        }
                        Ok(_) | Err(crate::vault::Error::Corrupt(_)) => None,
                        Err(e) => return Err(describe(&e)),
                    }
                } else {
                    None
                };
                let waiting_synth_digest: Option<Vec<u8>> =
                    waiting_pending_meta.as_ref().map(|(size, name, mime)| {
                        let synth = Kind::Attachment(AttachmentPointer {
                            id: Vec::new(),
                            key: Vec::new(),
                            size: *size,
                            name: name.clone(),
                            mime: mime.clone(),
                            expires: 0,
                        });
                        let bytes = Zeroizing::new(synth.to_bytes());
                        crate::vault::content_kind_digest(&bytes)
                    });
                let mut hist = scopeguard::guard(
                    Vec::<(u64, crate::vault::HistoryEntry)>::new(),
                    |mut entries| {
                        for (_, e) in &mut entries {
                            e.zeroize_secrets();
                        }
                    },
                );
                let mut hist_was_missing_tombstone = false;
                let mut expires: Option<u64> = None;
                let mut replaced_hist_key: Option<Zeroizing<Vec<u8>>> = None;
                let mut marked_entry_gone = false;
                let mut entry_mismatched = false;
                let mut hist_entry_digest: Option<Vec<u8>> = None;
                match inner.vault.entry(peer, idx).await {
                    Ok(Some(entry)) => {
                        let mut entry_guard = crate::vault::ZeroizingHistoryEntry::new(entry);
                        let entry = entry_guard.as_mut().unwrap();
                        // R44-P2-8 + R46-P2-8 + R50-P2-10: Even when an explicit
                        // `Outgoing.attachment_id` binds the outbox row to `id`, check
                        // `HistoryEntry` direction, kind, attachment ID, AND (for unstarted
                        // `is_waiting_upload` empty-ID placeholders) candidate queued
                        // `content_digest` + `PendingUpload` metadata independently before mutating
                        // history so an unrelated waiting placeholder sharing `idx` stays intact.
                        let is_delivered = matches!(
                            entry.delivery(),
                            Delivery::Sent | Delivery::Read | Delivery::Downloaded
                        );
                        let entry_belongs = entry.outgoing
                            && match entry.content.as_ref().and_then(|c| c.kind.as_ref()) {
                                Some(kind @ Kind::Attachment(ptr)) => {
                                    if is_waiting_upload {
                                        let digest_ok = waiting_outbox_digests.is_empty()
                                            || waiting_outbox_digests.iter().any(|d| {
                                                d.len() != 32
                                                    || crate::vault::content_kind_digest_of(kind)
                                                        == *d
                                            });
                                        let meta_ok = waiting_pending_meta.as_ref().is_none_or(
                                            |(size, name, mime)| {
                                                ptr.size == *size
                                                    && ptr.name == *name
                                                    && ptr.mime == *mime
                                            },
                                        );
                                        if ptr.id.is_empty() {
                                            digest_ok && meta_ok
                                        } else {
                                            // R61-P2-4 + R62-P2-3: Even when a concrete `ptr.id == id`
                                            // shares `idx` with a waiting row, refuse to claim it
                                            // whenever ANY surviving non-waiting outbox row at `idx`
                                            // owns that concrete attachment (and require an exact
                                            // 32-byte waiting digest match whenever another
                                            // non-waiting row shares `idx`) so retiring a waiting
                                            // head never stamps `Failed` onto a surviving sibling's
                                            // `Delivery::Pending` history.
                                            let kind_digest =
                                                crate::vault::content_kind_digest_of(kind);
                                            let surviving_non_waiting_owns_concrete = inner
                                                .contacts
                                                .iter()
                                                .find(|c| c.peer == *peer)
                                                .is_some_and(|c| {
                                                    c.state.outbox.iter().any(|o| {
                                                        o.history_index == idx
                                                            && !o.non_attachment
                                                            && !o.awaits_upload
                                                            && (o.attachment_id.as_slice()
                                                                == id.as_slice()
                                                                || (o.attachment_id.len() != 16
                                                                    && (o.content_digest.len()
                                                                        != 32
                                                                        || o.content_digest
                                                                            .as_slice()
                                                                            == kind_digest
                                                                                .as_slice())))
                                                    })
                                                });
                                            let has_non_waiting_at_idx = inner
                                                .contacts
                                                .iter()
                                                .find(|c| c.peer == *peer)
                                                .is_some_and(|c| {
                                                    c.state.outbox.iter().any(|o| {
                                                        o.history_index == idx
                                                            && !o.non_attachment
                                                            && !o.awaits_upload
                                                    })
                                                });
                                            let concrete_digest_ok =
                                                if surviving_non_waiting_owns_concrete {
                                                    false
                                                } else if has_non_waiting_at_idx {
                                                    waiting_outbox_digests
                                                        .iter()
                                                        .any(|d| d.len() == 32 && kind_digest == *d)
                                                } else {
                                                    digest_ok
                                                };
                                            ptr.id.as_slice() == id.as_slice()
                                                && concrete_digest_ok
                                                && meta_ok
                                        }
                                    } else if ptr.id.as_slice() != id.as_slice() {
                                        false
                                    } else if let Some(want_dig) = stage_opts.expected_digest {
                                        // R59-P2-10 + R60-P2-6 + R60-P2-7: Require a matching
                                        // 32-byte digest before accepting a `Sent | Read |
                                        // Downloaded` history entry (or colliding distinct
                                        // `Pending` sibling), allowing only damaged-key healing on
                                        // non-delivered rows whose full non-key metadata and
                                        // substituted digest match `recovered_pointer`.
                                        let dig_match = crate::vault::content_kind_digest_of(kind)
                                            .as_slice()
                                            == want_dig.as_slice();
                                        dig_match
                                            || (!is_delivered
                                                && prefer_recovered_pointer
                                                && recovered_pointer.as_ref().is_some_and(|rp| {
                                                    super::outbox::attachment_pointer_only_key_damaged(
                                                        ptr,
                                                        rp,
                                                        &want_dig,
                                                    )
                                                }))
                                    } else {
                                        true
                                    }
                                }
                                None => true,
                                Some(_) => false,
                            };
                        if entry_belongs {
                            if let Some(kind) = entry.content.as_ref().and_then(|c| c.kind.as_ref())
                            {
                                hist_entry_digest =
                                    Some(crate::vault::content_kind_digest_of(kind));
                            }
                            let has_valid_key =
                                match entry.content.as_ref().and_then(|c| c.kind.as_ref()) {
                                    Some(Kind::Attachment(ptr))
                                        if ptr.id.as_slice() == id.as_slice() =>
                                    {
                                        expires = Some(match expires {
                                            Some(cur) => {
                                                super::combine_attachment_expiry(cur, ptr.expires)
                                            }
                                            None => ptr.expires,
                                        });
                                        if ptr.key.len() == attachment::KEY_LENGTH {
                                            replaced_hist_key =
                                                Some(Zeroizing::new(ptr.key.clone()));
                                            true
                                        } else {
                                            false
                                        }
                                    }
                                    _ => false,
                                };
                            // R42-P3-3 + R56-P2-3 + R57-P3-3 + R59-P2-10 + R60-P2-7 + R60-P3-2:
                            // Overwrite a corrupt 32-byte `HistoryEntry` key when
                            // `recovered_pointer` was digest-verified against
                            // `Outgoing.content_digest` (NEVER overwriting an already-delivered
                            // `Sent | Read | Downloaded` entry's content), apply
                            // `stage_opts.fallback_expires` strictly AFTER `entry_belongs`, and
                            // avoid replacing existing real pointer metadata with a synthetic
                            // size-0 delete-job pointer.
                            if !is_delivered
                                && (!has_valid_key
                                    || prefer_recovered_pointer
                                    || (entry.synthetic_attachment_placeholder
                                        && !stage_opts.recovered_pointer_is_synthetic))
                                && let Some(ptr_raw) = recovered_pointer.clone()
                            {
                                let mut ptr = scopeguard::guard(ptr_raw, |mut p| {
                                    zeroize::Zeroize::zeroize(&mut p.key);
                                });
                                if ptr.expires == 0 && stage_opts.fallback_expires > 0 {
                                    ptr.expires = stage_opts.fallback_expires;
                                }
                                let was_kindless = entry
                                    .content
                                    .as_ref()
                                    .and_then(|c| c.kind.as_ref())
                                    .is_none();
                                if !was_kindless
                                    && !prefer_recovered_pointer
                                    && stage_opts.recovered_pointer_is_synthetic
                                    && let Some(Kind::Attachment(existing_ptr)) =
                                        entry.content.as_mut().and_then(|c| c.kind.as_mut())
                                {
                                    if existing_ptr.key.len() != attachment::KEY_LENGTH
                                        && ptr.key.len() == attachment::KEY_LENGTH
                                    {
                                        existing_ptr.key = std::mem::take(&mut ptr.key);
                                    }
                                    if existing_ptr.name.is_empty() && !ptr.name.is_empty() {
                                        existing_ptr.name = std::mem::take(&mut ptr.name);
                                    }
                                    if existing_ptr.mime.is_empty() && !ptr.mime.is_empty() {
                                        existing_ptr.mime = std::mem::take(&mut ptr.mime);
                                    }
                                    if existing_ptr.size == 0 && ptr.size > 0 {
                                        existing_ptr.size = ptr.size;
                                    }
                                    if existing_ptr.expires == 0 && ptr.expires > 0 {
                                        existing_ptr.expires = ptr.expires;
                                    }
                                    expires = Some(match expires {
                                        Some(cur) => {
                                            super::combine_attachment_expiry(cur, existing_ptr.expires)
                                        }
                                        None => existing_ptr.expires,
                                    });
                                } else {
                                    entry.synthetic_attachment_placeholder =
                                        if stage_opts.recovered_pointer_is_synthetic {
                                            was_kindless || entry.synthetic_attachment_placeholder
                                        } else {
                                            false
                                        };
                                    expires = Some(match expires {
                                        Some(cur) => {
                                            super::combine_attachment_expiry(cur, ptr.expires)
                                        }
                                        None => ptr.expires,
                                    });
                                    let clock = entry.content.as_ref().map_or(0, |c| c.clock);
                                    entry.content = Some(Content {
                                        clock,
                                        kind: Some(Kind::Attachment(std::mem::take(&mut *ptr))),
                                        events: None,
                                    });
                                }
                            } else if !is_delivered && stage_opts.fallback_expires > 0 {
                                if let Some(Kind::Attachment(existing_ptr)) =
                                    entry.content.as_mut().and_then(|c| c.kind.as_mut())
                                    && existing_ptr.id.as_slice() == id.as_slice()
                                    && existing_ptr.expires == 0
                                {
                                    existing_ptr.expires = stage_opts.fallback_expires;
                                }
                                expires = Some(match expires {
                                    Some(cur) => super::combine_attachment_expiry(
                                        cur,
                                        stage_opts.fallback_expires,
                                    ),
                                    None => stage_opts.fallback_expires,
                                });
                            }
                            entry.set_delivery(entry.delivery().after(Step::Refused));
                            if mark_gone {
                                entry.gone = true;
                                marked_entry_gone = true;
                            }
                            if let Some(taken) = entry_guard.take() {
                                hist.push((idx, taken));
                            }
                        } else {
                            if let Some(ref ptr) = *recovered_pointer {
                                let eff_exp = if ptr.expires == 0 {
                                    stage_opts.fallback_expires
                                } else {
                                    ptr.expires
                                };
                                expires = Some(eff_exp);
                            } else if stage_opts.fallback_expires > 0 {
                                expires = Some(stage_opts.fallback_expires);
                            }
                            entry_mismatched = true;
                        }
                    }
                    Ok(None) => {
                        let synthetic_placeholder = recovered_pointer.is_none()
                            || stage_opts.recovered_pointer_is_synthetic;
                        let mut ptr = fallback_ptr();
                        if ptr.expires == 0 && stage_opts.fallback_expires > 0 {
                            ptr.expires = stage_opts.fallback_expires;
                        }
                        expires = Some(ptr.expires);
                        let mut entry = crate::vault::HistoryEntry {
                            outgoing: true,
                            at: crate::util::now(),
                            gone: mark_gone,
                            synthetic_attachment_placeholder: synthetic_placeholder,
                            content: Some(Content {
                                clock: 0,
                                kind: Some(Kind::Attachment(ptr)),
                                events: None,
                            }),
                            ..crate::vault::HistoryEntry::default()
                        };
                        entry.set_delivery(Delivery::Failed);
                        marked_entry_gone = mark_gone;
                        hist_was_missing_tombstone = true;
                        hist.push((idx, entry));
                    }
                    Err(crate::vault::Error::Corrupt(_)) => {
                        // R32-P2-3 + R37-P2-5 + R39-P2-8 + R40-P2-5 + R57-P3-3 + R58-P3-2:
                        // Overwrite the corrupt history row with a failed outgoing tombstone
                        // embedding `recovered_pointer` (or empty-ID placeholder for
                        // `awaits_upload` / minimal `id` pointer for started uploads) so
                        // `Vault::history` does not abort on reopen, setting
                        // `synthetic_attachment_placeholder` strictly from whether the pointer was
                        // fabricated (never misclassifying genuine unnamed 0-byte attachments).
                        let synthetic_placeholder = recovered_pointer.is_none()
                            || stage_opts.recovered_pointer_is_synthetic;
                        let mut ptr = fallback_ptr();
                        if ptr.expires == 0 && stage_opts.fallback_expires > 0 {
                            ptr.expires = stage_opts.fallback_expires;
                        }
                        expires = Some(ptr.expires);
                        let mut entry = crate::vault::HistoryEntry {
                            outgoing: true,
                            at: crate::util::now(),
                            gone: mark_gone,
                            synthetic_attachment_placeholder: synthetic_placeholder,
                            content: Some(Content {
                                clock: 0,
                                kind: Some(Kind::Attachment(ptr)),
                                events: None,
                            }),
                            ..crate::vault::HistoryEntry::default()
                        };
                        entry.set_delivery(Delivery::Failed);
                        marked_entry_gone = mark_gone;
                        hist_was_missing_tombstone = true;
                        hist.push((idx, entry));
                    }
                    Err(e) => return Err(describe(&e)),
                }
                // R48-P2-11 + R49-P2-2 + R60-P2-5: Select ONLY the undispatched outbox row(s)
                // actually owned by `id` by position — for non-waiting rows, delegate to the
                // shared `select_non_waiting_outbox_removal_positions` helper so pre-removal
                // classification and atomic settlement always remove the exact same rows.
                let mut remove_positions: std::collections::HashSet<usize> =
                    if !is_waiting_upload {
                        inner
                            .select_non_waiting_outbox_removal_positions(
                                peer,
                                idx,
                                id,
                                entry_mismatched,
                                hist_entry_digest.as_deref(),
                            )
                            .await
                            .map_err(|e| describe(&e))?
                            .into_iter()
                            .collect()
                    } else {
                        std::collections::HashSet::new()
                    };
                let mut empty_id_candidates: Vec<(usize, bool, Vec<u8>)> = Vec::new();
                if is_waiting_upload
                    && let Some(contact) = inner.contacts.iter().find(|c| c.peer == *peer)
                {
                    for (pos, o) in contact.state.outbox.iter().enumerate() {
                        if o.history_index != idx
                            || o.non_attachment
                            || !o.awaits_upload
                            || o.dispatched
                        {
                            continue;
                        }
                        if o.attachment_id.as_slice() == id.as_slice() {
                            remove_positions.insert(pos);
                        } else if o.attachment_id.is_empty() {
                            empty_id_candidates.push((pos, o.sealed, o.content_digest.clone()));
                        }
                    }
                }
                if is_waiting_upload && remove_positions.is_empty() && !empty_id_candidates.is_empty()
                {
                    let effective_digest = hist_entry_digest.as_deref().or_else(|| {
                        is_waiting_upload
                            .then_some(waiting_synth_digest.as_ref())
                            .flatten()
                            .map(|d| d.as_slice())
                    });
                    let mut cached_unsealed_rec: Option<Option<(bool, Vec<u8>)>> = None;
                    let mut exact_waiting_pos: Option<usize> = None;
                    let mut fallback_waiting_pos: Option<usize> = None;
                    for (pos, sealed, expected_digest) in empty_id_candidates {
                        let mut decided: Option<bool> = None;
                        let mut outgoing_digest_mismatch = false;
                        if !sealed {
                            if cached_unsealed_rec.is_none() {
                                match inner.vault.outgoing(peer, idx).await {
                                    Ok(rec) => {
                                        let rec_digest =
                                            crate::vault::content_kind_digest(&rec.content);
                                        let kind =
                                            crate::vault::ZeroizingKind::from_bytes(&rec.content);
                                        let parsed = match kind.as_ref().and_then(|k| k.as_ref()) {
                                            Some(Kind::Attachment(ptr)) => {
                                                // R53-P2-6: Validate empty-ID `OutgoingRecord`
                                                // placeholders against BOTH `waiting_pending_meta`
                                                // and `effective_digest` so a colliding sibling's
                                                // placeholder can never steal ownership or claim
                                                // `exact_match = true`.
                                                let id_ok = if is_waiting_upload {
                                                    if ptr.id.is_empty() {
                                                        let meta_ok = waiting_pending_meta
                                                            .as_ref()
                                                            .is_none_or(|(size, name, mime)| {
                                                                ptr.size == *size
                                                                    && ptr.name == *name
                                                                    && ptr.mime == *mime
                                                            });
                                                        let digest_ok = effective_digest
                                                            .is_none_or(|hd| {
                                                                hd == rec_digest.as_slice()
                                                            });
                                                        meta_ok && digest_ok
                                                    } else {
                                                        ptr.id.as_slice() == id.as_slice()
                                                    }
                                                } else {
                                                    ptr.id.as_slice() == id.as_slice()
                                                };
                                                Some((id_ok, rec_digest))
                                            }
                                            Some(_) => Some((false, rec_digest)),
                                            None => None,
                                        };
                                        cached_unsealed_rec = Some(parsed);
                                    }
                                    Err(crate::vault::Error::Corrupt(_)) => {
                                        cached_unsealed_rec = Some(None);
                                    }
                                    Err(e) => return Err(describe(&e)),
                                }
                            }
                            if let Some(Some((id_ok, ref rec_digest))) = cached_unsealed_rec {
                                // R50-P2-12: When the shared unsealed `OutgoingRecord(peer, idx)`
                                // belongs to a colliding sibling (its digest disagrees with this
                                // row's 32-byte `expected_digest`), leave `decided = None` and
                                // require positive `HistoryEntry` digest confirmation below.
                                if expected_digest.len() != 32
                                    || rec_digest.as_slice() == expected_digest.as_slice()
                                {
                                    decided = Some(id_ok);
                                } else {
                                    outgoing_digest_mismatch = true;
                                }
                            }
                        }
                        // R51-P2-11 + R52-P2-11 + R53-P2-6: Prefer an exact 32-byte match against
                        // `effective_digest` (verified history or reconstructed placeholder
                        // digest) ahead of any digestless fallback sibling, only allowing
                        // `decided == Some(true)` alone as exact when `effective_digest` is None.
                        let owned = match decided {
                            Some(ok) => ok,
                            None if outgoing_digest_mismatch => {
                                !entry_mismatched
                                    && effective_digest == Some(expected_digest.as_slice())
                            }
                            None => {
                                !entry_mismatched
                                    && (expected_digest.len() != 32
                                        || effective_digest
                                            .is_none_or(|hd| hd == expected_digest.as_slice()))
                            }
                        };
                        if owned {
                            if is_waiting_upload {
                                let exact_match = expected_digest.len() == 32
                                    && (effective_digest == Some(expected_digest.as_slice())
                                        || (effective_digest.is_none() && decided == Some(true)));
                                if exact_match {
                                    exact_waiting_pos = Some(pos);
                                    break;
                                }
                                fallback_waiting_pos.get_or_insert(pos);
                            } else {
                                remove_positions.insert(pos);
                            }
                        }
                    }
                    if is_waiting_upload
                        && let Some(pos) = exact_waiting_pos.or(fallback_waiting_pos)
                    {
                        remove_positions.insert(pos);
                    }
                }
                let server_now = inner.client.clock().now();
                let mut saved_pending_deletes = None;
                let removed_any_outbox = !remove_positions.is_empty();
                let mut has_remaining_outbox_at_idx = false;
                if let Some(contact) = inner.contact(peer) {
                    if removed_any_outbox {
                        let mut pos = 0usize;
                        contact.state.outbox.retain(|_| {
                            let keep = !remove_positions.contains(&pos);
                            pos += 1;
                            keep
                        });
                    }
                    has_remaining_outbox_at_idx =
                        contact.state.outbox.iter().any(|o| o.history_index == idx);
                    if hist_was_missing_tombstone && has_remaining_outbox_at_idx {
                        for (_, e) in &mut *hist {
                            e.zeroize_secrets();
                        }
                        hist.clear();
                        marked_entry_gone = false;
                        // R62-P1-5: Do not stamp `Delivery::Failed` onto a surviving colliding
                        // sibling's rendered UI row at `idx` when we skipped writing a tombstone.
                        entry_mismatched = true;
                    }
                    if !hist.is_empty() {
                        contact.state.history_len =
                            contact.state.history_len.max(idx.saturating_add(1));
                    }
                    if mark_gone {
                        contact.record_deleted_attachment_defensive(
                            id,
                            expires.unwrap_or(0),
                            server_now,
                        );
                    }
                }
                let mut candidate_keys: Vec<Zeroizing<[u8; attachment::KEY_LENGTH]>> = Vec::new();
                let all_retained = if !mark_gone
                    && !is_waiting_upload
                    && !stage_opts.skip_tag25_staging
                {
                    let mut stage_keys: Vec<Zeroizing<Vec<u8>>> = Vec::new();
                    if prefer_recovered_pointer
                        && let Some(ref ptr) = *recovered_pointer
                        && ptr.id.as_slice() == id.as_slice()
                        && ptr.key.len() == attachment::KEY_LENGTH
                    {
                        stage_keys.push(Zeroizing::new(ptr.key.clone()));
                    }
                    if let Some((_, e)) = hist.first()
                        && !e.gone
                        && let Some(Kind::Attachment(ptr)) =
                            e.content.as_ref().and_then(|c| c.kind.as_ref())
                        && ptr.id.as_slice() == id.as_slice()
                        && ptr.key.len() == attachment::KEY_LENGTH
                    {
                        stage_keys.push(Zeroizing::new(ptr.key.clone()));
                    }
                    if let Some(prev_key) = replaced_hist_key.take() {
                        stage_keys.push(prev_key);
                    }
                    if !prefer_recovered_pointer
                        && let Some(ref ptr) = *recovered_pointer
                        && ptr.id.as_slice() == id.as_slice()
                        && ptr.key.len() == attachment::KEY_LENGTH
                    {
                        stage_keys.push(Zeroizing::new(ptr.key.clone()));
                    }
                    for ek in extra_delete_keys {
                        stage_keys.push(Zeroizing::new(ek.to_vec()));
                    }
                    for k in &stage_keys {
                        if let Some(arr) = copy_zeroizing_array::<{ attachment::KEY_LENGTH }>(k) {
                            push_unique_delete_key(&mut candidate_keys, arr);
                        }
                    }
                    let mut all_retained = true;
                    if !stage_keys.is_empty() || valid_upload_token.is_some() {
                        saved_pending_deletes =
                            Some(inner.state.pending_attachment_deletes.clone());
                        if stage_keys.is_empty() {
                            if let Some(ref tok) = valid_upload_token {
                                all_retained &= inner
                                    .stage_pending_attachment_delete_with_token_mode(
                                        peer,
                                        *id,
                                        Vec::new(),
                                        Some((**tok).clone()),
                                        Some(idx),
                                        stage_opts.only_if_incomplete,
                                    );
                            }
                        } else {
                            let mut tok_once = valid_upload_token.as_ref().map(|t| (**t).clone());
                            for mut key in stage_keys {
                                all_retained &= inner
                                    .stage_pending_attachment_delete_with_token_mode(
                                        peer,
                                        *id,
                                        std::mem::take(&mut *key),
                                        tok_once.take(),
                                        Some(idx),
                                        stage_opts.only_if_incomplete,
                                    );
                            }
                        }
                    }
                    all_retained
                } else {
                    true
                };
                let do_forget = forget_upload && all_retained;
                // R47-P2-4 + R48-P2-6: If tag-25 staging overflowed (`!all_retained`), verify
                // EVERY distinct 32-byte candidate key (`recovered_pointer`, `replaced_hist_key`,
                // and `extra_delete_keys`) has a post-commit durable home (tag 25, `hist`, or a
                // surviving `PendingUpload` when `!do_forget`) before deleting `OutgoingRecord` or
                // overwriting `HistoryEntry`.
                if !all_retained && !candidate_keys.is_empty() {
                    let mut upload_key_checked = false;
                    let mut surviving_upload_key: Option<Zeroizing<[u8; attachment::KEY_LENGTH]>> =
                        None;
                    for cand_key in &candidate_keys {
                        if inner.has_staged_delete_key(peer, id, cand_key.as_slice()) {
                            continue;
                        }
                        let preserved_in_hist = hist.iter().any(|(_, e)| {
                            !e.gone
                                && matches!(
                                    e.content.as_ref().and_then(|c| c.kind.as_ref()),
                                    Some(Kind::Attachment(hp))
                                        if hp.id.as_slice() == id.as_slice()
                                            && hp.key.as_slice() == cand_key.as_slice()
                                )
                        });
                        if preserved_in_hist {
                            continue;
                        }
                        if !do_forget && !upload_key_checked {
                            upload_key_checked = true;
                            match inner.vault.upload(peer, id).await {
                                Ok(Some(pending)) if pending.has_started_state() => {
                                    surviving_upload_key =
                                        copy_zeroizing_array::<{ attachment::KEY_LENGTH }>(
                                            &pending.key,
                                        );
                                }
                                Ok(_) | Err(crate::vault::Error::Corrupt(_)) => {}
                                Err(e) => {
                                    if let Some(prev) = saved_pending_deletes {
                                        inner.state.pending_attachment_deletes = prev;
                                    }
                                    return Err(describe(&e));
                                }
                            }
                        }
                        let preserved_in_upload = surviving_upload_key
                            .as_ref()
                            .is_some_and(|uk| uk.as_slice() == cand_key.as_slice());
                        if !preserved_in_upload {
                            if let Some(prev) = saved_pending_deletes {
                                inner.state.pending_attachment_deletes = prev;
                            }
                            return Err(
                                "too many pending attachment delete credentials; sync and retry."
                                    .into(),
                            );
                        }
                    }
                }
                let outbox_deletes: Vec<(PublicKey, u64, Option<crate::vault::OutgoingRecord>)> =
                    if has_remaining_outbox_at_idx {
                        Vec::new()
                    } else {
                        vec![(*peer, idx, None)]
                    };
                if do_forget {
                    let prev = inner.state.pending_attachment_deletes.clone();
                    if inner.remove_durable_forget_only_rows(peer, id)
                        && saved_pending_deletes.is_none()
                    {
                        saved_pending_deletes = Some(prev);
                    }
                }
                let save_records = scopeguard::guard(records(peer, &hist), |mut rs| {
                    for (_, _, e) in &mut rs {
                        e.zeroize_secrets();
                    }
                });
                let save_res = if do_forget {
                    inner
                        .promote_upload_with(peer, id, None, &save_records, &outbox_deletes)
                        .await
                } else {
                    inner.save_with(&save_records, &outbox_deletes).await
                };
                if let Err(e) = save_res {
                    if let Some(prev) = saved_pending_deletes {
                        inner.state.pending_attachment_deletes = prev;
                    }
                    return Err(describe(&e));
                }
                Ok((
                    std::mem::take(&mut *hist),
                    removed_any_outbox,
                    marked_entry_gone,
                    entry_mismatched,
                    do_forget,
                    false,
                ))
            })
            .await?;
        let changed = scopeguard::guard(changed_raw, |mut entries| {
            for (_, e) in &mut entries {
                e.zeroize_secrets();
            }
        });
        if !self.is_live(vgen) {
            return Err("locked".into());
        }
        if !slot_conflicted
            && (settled_slot || !changed.is_empty() || marked_entry_gone || actually_forgot)
        {
            self.release_if_unheld(inner, peer, idx);
            if marked_entry_gone {
                self.ui.gone.update(|gone| {
                    gone.insert((*peer, idx));
                });
            }
            if !changed.is_empty() {
                self.show_changes(inner, peer, &changed);
            } else if !entry_mismatched && self.ui.open.get_untracked() == Some(*peer) {
                // R33-P3-6: When the placeholder `HistoryEntry` was already missing (`Ok(None)`),
                // `changed` is empty; still transition any already-rendered message row on screen
                // from `Delivery::Pending` to `Delivery::Failed`.
                self.ui.messages.with_untracked(|rows| {
                    if let Some(row) = rows.iter().find(|r| r.index == idx)
                        && let Some(sig) = row.delivery_signal
                    {
                        sig.set(Delivery::Failed);
                    }
                });
            }
        }
        self.reconcile_waiting_upload_flags(inner);
        Ok((settled_slot, actually_forgot))
    }

    /// Stop the upload `id`, in the chat with `peer`, if this client uploads it, for good, as
    /// the server no longer has it, settle any un-dispatched outbox announcement atomically under
    /// `peer_flush_lock`, and forget it (`R18-P1-3`).
    #[cfg(all(test, not(target_arch = "wasm32")))]
    pub(super) async fn drop_upload(
        &self,
        peer: &PublicKey,
        id: [u8; 16],
        hint_index: Option<u64>,
    ) -> Result<(), String> {
        self.drop_upload_for_target(peer, id, hint_index, None)
            .await
    }

    /// Target-scoped variant of [`Self::drop_upload`] (`R39-P2-6`, `R41-P2-8`) so an in-flight
    /// interactive `delete_attachment` or background `sync()` durable-delete retry never mutates a
    /// replacement chat created while the RPC was in flight.
    pub(super) async fn drop_upload_for_target(
        &self,
        peer: &PublicKey,
        id: [u8; 16],
        hint_index: Option<u64>,
        expected_target: Option<DeleteJobTarget>,
    ) -> Result<(), String> {
        self.drop_upload_for_target_with_scope(peer, id, hint_index, expected_target, true)
            .await
    }

    /// Scope-aware variant of [`Self::drop_upload_for_target`] (`R55-P2-2`): authorized confirmed
    /// relay deletions pass `global_cancel = true`, while passive `PutChunk` 404 cleanups (and
    /// their `clear_scope == None` retries) pass `global_cancel = false` so another peer's
    /// same-ID client-local waiting upload stays intact.
    pub(super) async fn drop_upload_for_target_with_scope(
        &self,
        peer: &PublicKey,
        id: [u8; 16],
        hint_index: Option<u64>,
        expected_target: Option<DeleteJobTarget>,
        global_cancel: bool,
    ) -> Result<(), String> {
        let vgen = self.vault_gen();
        if !self.is_live(vgen) {
            return Err("locked".into());
        }
        if let Some(target) = expected_target
            && !self.contact_matches_target(vgen, peer, target).await
        {
            return Ok(());
        }
        // Mark cancelled and drop UI/caches immediately before acquiring `peer_flush_lock` so any
        // concurrent upload task or `Engine::flush` stops before transmitting a dead pointer.
        if global_cancel {
            self.uploads.mark_cancelled(id);
            self.uploads.clear_server_completed(&id);
        } else {
            self.uploads.mark_peer_cancelled(*peer, id);
            self.uploads.clear_server_completed_for_peer(peer, &id);
        }
        self.uploads.clear_paused_for_sign_in(peer, &id);
        self.remove_attachment_caches(peer, &id);
        self.ui.uploads.update(|uploads| {
            if global_cancel {
                uploads.retain(|upload| upload.id != id);
            } else {
                uploads.retain(|upload| !(upload.peer == *peer && upload.id == id));
            }
        });
        let peer_lock = self.queue.peer_flush_lock(peer);
        let peer_guard = peer_lock.lock().await;
        if !self.is_live(vgen) {
            return Err("locked".into());
        }
        let settled_outbox = {
            let mut guard = self.lock_inner().await;
            if !self.is_live(vgen) {
                return Err("locked".into());
            }
            let inner = guard.as_mut().ok_or("locked")?;
            if let Some(target) = expected_target
                && !inner.matches_delete_job_target(peer, target)
            {
                return Ok(());
            }
            let cp = inner
                .vault
                .tracked_upload_checkpoints(Some(peer))
                .into_iter()
                .find(|cp| cp.id.as_slice() == id.as_slice());
            let has_upload = match inner.vault.upload(peer, &id).await {
                _ if !self.is_live(vgen) => return Err("locked".into()),
                Ok(Some(_)) | Err(crate::vault::Error::Corrupt(_)) => true,
                Ok(None) => cp.is_some(),
                Err(e) => {
                    // R45-P2-9: When `expected_target.is_some()`, callers already own retries via
                    // `DropLocalOnly` (never enqueue an ordinary `pending_cancellations` that
                    // could construct a fresh `CancelUpload` RPC before Loop 1 runs).
                    if expected_target.is_none() {
                        self.uploads.insert_pending_cancel(*peer, id);
                    }
                    return Err(describe(&e));
                }
            };
            let mut outbox_match = match cp.as_ref() {
                Some(cp) => match inner
                    .find_outbox_match_for_checkpoint_with(peer, cp, &id, |cid| {
                        self.uploads.has_file_or_pending_cancel_file(peer, cid)
                    })
                    .await
                {
                    _ if !self.is_live(vgen) => return Err("locked".into()),
                    Ok(m) => m.map(|o| (o.history_index, o.dispatched)),
                    Err(e) => {
                        if expected_target.is_none() {
                            self.uploads.insert_pending_cancel(*peer, id);
                        }
                        return Err(describe(&e));
                    }
                },
                None => inner.contact(peer).and_then(|c| {
                    c.state
                        .outbox
                        .iter()
                        .find(|o| {
                            !o.non_attachment
                                && o.attachment_id.as_slice() == id.as_slice()
                                && !o.dispatched
                        })
                        .or_else(|| {
                            c.state.outbox.iter().find(|o| {
                                !o.non_attachment && o.attachment_id.as_slice() == id.as_slice()
                            })
                        })
                        .map(|o| (o.history_index, o.dispatched))
                }),
            };
            if outbox_match.is_none()
                && inner
                    .contact(peer)
                    .is_some_and(|c| !c.state.outbox.is_empty())
            {
                let effective_hint = hint_index.or_else(|| {
                    cp.as_ref()
                        .filter(|cp| cp.upload_state == crate::vault::UPLOAD_STATE_ANNOUNCED)
                        .map(|cp| cp.history_index)
                });
                match inner
                    .find_attachment_entry(peer, effective_hint, &id, Some(true))
                    .await
                {
                    _ if !self.is_live(vgen) => return Err("locked".into()),
                    Ok(Some((idx, entry))) => {
                        let entry_guard = crate::vault::ZeroizingHistoryEntry::new(entry);
                        if let Some(entry_ref) = entry_guard.as_ref() {
                            match inner
                                .find_outbox_match_for_found_entry(peer, idx, &id, entry_ref, false)
                                .await
                            {
                                _ if !self.is_live(vgen) => return Err("locked".into()),
                                Ok(m) => {
                                    outbox_match = m.map(|o| (o.history_index, o.dispatched));
                                }
                                Err(e) => {
                                    if expected_target.is_none() {
                                        self.uploads.insert_pending_cancel(*peer, id);
                                    }
                                    return Err(describe(&e));
                                }
                            }
                        }
                    }
                    Ok(None) | Err(crate::vault::Error::Corrupt(_)) => {}
                    Err(e) => {
                        if expected_target.is_none() {
                            self.uploads.insert_pending_cancel(*peer, id);
                        }
                        return Err(describe(&e));
                    }
                }
            }
            if let Some((idx, false)) = outbox_match {
                if let Err(e) = self
                    .fail_outbox_and_forget_upload(vgen, inner, peer, idx, &id, true)
                    .await
                {
                    if expected_target.is_none() && self.is_live(vgen) {
                        self.uploads.insert_pending_cancel(*peer, id);
                    }
                    return Err(e);
                }
                self.uploads.remove_pending_cancel(peer, &id);
                true
            } else {
                let saved_dels = inner.state.pending_attachment_deletes.clone();
                let removed_forget_only = inner.remove_durable_forget_only_rows(peer, &id);
                if has_upload || removed_forget_only {
                    let res = if has_upload && removed_forget_only {
                        inner.promote_upload_with(peer, &id, None, &[], &[]).await
                    } else if has_upload {
                        inner.vault.forget_upload(peer, &id).await
                    } else {
                        inner.save_state().await
                    };
                    if let Err(e) = res {
                        if removed_forget_only {
                            inner.state.pending_attachment_deletes = saved_dels;
                        }
                        if expected_target.is_none() && self.is_live(vgen) {
                            self.uploads.insert_pending_cancel(*peer, id);
                        }
                        return Err(describe(&e));
                    }
                    if !self.is_live(vgen) {
                        return Err("locked".into());
                    }
                }
                self.uploads.remove_pending_cancel(peer, &id);
                self.reconcile_waiting_upload_flags(inner);
                outbox_match.is_some()
            }
        };
        drop(peer_guard);
        if settled_outbox && self.is_live(vgen) {
            self.wake();
        }
        Ok(())
    }

    /// Atomically settle a passive `PutChunk` 404 (or its `DropLocalOnly { clear_scope: None,
    /// needs_note_gone: true, relay_deleted: true }` retry) for `(peer, id)` in ONE vault
    /// transaction (`R45-P2-11`, `R46-P2-3`, `R55-P2-2`, `R56-P2-9`): marks all matching
    /// `HistoryEntry` rows `gone = true`, settles any matching undispatched outbox row (and its
    /// unshared `OutgoingRecord`), defensively records `deleted_attachments` (when announced or any
    /// history/outbox row matched), and forgets `PendingUpload` (`None`) via `promote_upload_with`.
    /// Keeps cancellation strictly peer-scoped and rolls back completely on transient IDB errors so
    /// reload can never observe an orphaned tombstone alongside a surviving `PendingUpload`.
    pub(super) async fn drop_passive_404_upload(
        &self,
        vgen: u64,
        peer: &PublicKey,
        id: [u8; 16],
        hint_index: Option<u64>,
        expected_target: DeleteJobTarget,
        record_tombstone_even_if_empty: bool,
    ) -> Result<(), String> {
        if !self.is_live(vgen) {
            return Err("locked".into());
        }
        if !self
            .contact_matches_target(vgen, peer, expected_target)
            .await
        {
            return Ok(());
        }
        self.uploads.mark_peer_cancelled(*peer, id);
        self.uploads.clear_server_completed_for_peer(peer, &id);
        self.uploads.clear_paused_for_sign_in(peer, &id);
        self.remove_attachment_caches(peer, &id);
        self.ui.uploads.update(|uploads| {
            uploads.retain(|upload| !(upload.peer == *peer && upload.id == id));
        });
        let peer_lock = self.queue.peer_flush_lock(peer);
        let peer_guard = peer_lock.lock().await;
        if !self.is_live(vgen) {
            return Err("locked".into());
        }
        let settled_outbox = {
            let mut guard = self.lock_inner().await;
            if !self.is_live(vgen) {
                return Err("locked".into());
            }
            let inner = guard.as_mut().ok_or("locked")?;
            if !inner.matches_delete_job_target(peer, expected_target) {
                return Ok(());
            }
            match expected_target {
                DeleteJobTarget::LiveContact(conv_gen) => {
                    let tx_res = inner
                        .with_contact_tx(peer, async |inner| {
                            let server_now = inner.client.clock().now();
                            let mut to_mark = scopeguard::guard(
                                inner
                                    .find_all_attachment_entries(peer, hint_index, &id)
                                    .await
                                    .map_err(|e| describe(&e))?,
                                |mut entries| {
                                    for (_, e) in &mut entries {
                                        e.zeroize_secrets();
                                    }
                                },
                            );
                            if !self.is_live(vgen) {
                                return Err("locked".into());
                            }
                            let mut folded_expires: Option<u64> = None;
                            for (_, entry) in to_mark.iter() {
                                if let Some(Kind::Attachment(ptr)) =
                                    entry.content.as_ref().and_then(|c| c.kind.as_ref())
                                {
                                    folded_expires = Some(match folded_expires {
                                        Some(cur) => {
                                            super::combine_attachment_expiry(cur, ptr.expires)
                                        }
                                        None => ptr.expires,
                                    });
                                }
                            }
                            let outgoing_matched_by_idx: HashMap<u64, &crate::vault::HistoryEntry> =
                                to_mark
                                    .iter()
                                    .filter(|(_, entry)| entry.outgoing)
                                    .map(|(idx, entry)| (*idx, entry))
                                    .collect();
                            type CandidateRow = (usize, u64, bool, Vec<u8>, Vec<u8>, Option<u64>);
                            let candidate_outbox: Vec<CandidateRow> = inner
                                .contact(peer)
                                .map(|c| {
                                    c.state
                                        .outbox
                                        .iter()
                                        .enumerate()
                                        .filter(|(_, o)| {
                                            !o.dispatched && !o.non_attachment && !o.awaits_upload
                                        })
                                        .map(|(pos, o)| {
                                            (
                                                pos,
                                                o.history_index,
                                                o.sealed,
                                                o.attachment_id.clone(),
                                                o.content_digest.clone(),
                                                o.attachment_expires,
                                            )
                                        })
                                        .collect()
                                })
                                .unwrap_or_default();
                            let mut settled_outbox_positions: HashSet<usize> = HashSet::new();
                            let mut settled_outbox_indices: HashSet<u64> = HashSet::new();
                            let mut settled_outbox_digests_by_idx: HashMap<u64, Vec<Vec<u8>>> =
                                HashMap::new();
                            let mut cached_unsealed: HashMap<u64, Option<(bool, Vec<u8>, u64)>> =
                                HashMap::new();
                            let mut empty_id_candidates: Vec<CandidateRow> = Vec::new();
                            for row in candidate_outbox {
                                if row.3.as_slice() == id.as_slice() {
                                    settled_outbox_positions.insert(row.0);
                                    settled_outbox_indices.insert(row.1);
                                    if !row.2 {
                                        // R58-P2-11: Fold the digest-verified unsealed outgoing
                                        // pointer's `expires` (e.g. `0`) for explicit-ID rows too
                                        // so a finite `o.attachment_expires` cannot produce a
                                        // prematurely prunable tombstone when a sibling occupies
                                        // the history slot.
                                        if let std::collections::hash_map::Entry::Vacant(slot) =
                                            cached_unsealed.entry(row.1)
                                        {
                                            match inner.vault.outgoing(peer, row.1).await {
                                                Ok(rec) => {
                                                    let digest = crate::vault::content_kind_digest(
                                                        &rec.content,
                                                    );
                                                    let kind =
                                                        crate::vault::ZeroizingKind::from_bytes(
                                                            &rec.content,
                                                        );
                                                    let (id_ok, ptr_exp) = match kind
                                                        .as_ref()
                                                        .and_then(|k| k.as_ref())
                                                    {
                                                        Some(Kind::Attachment(ptr))
                                                            if ptr.id.as_slice()
                                                                == id.as_slice() =>
                                                        {
                                                            (true, ptr.expires)
                                                        }
                                                        _ => (false, 0),
                                                    };
                                                    slot.insert(Some((id_ok, digest, ptr_exp)));
                                                }
                                                Err(crate::vault::Error::Corrupt(_)) => {
                                                    slot.insert(None);
                                                }
                                                Err(e) => return Err(describe(&e)),
                                            }
                                            if !self.is_live(vgen) {
                                                return Err("locked".into());
                                            }
                                        }
                                        if let Some((true, rec_digest, ptr_exp)) =
                                            cached_unsealed.get(&row.1).and_then(|v| v.as_ref())
                                            && (row.4.len() != 32
                                                || rec_digest.as_slice() == row.4.as_slice())
                                        {
                                            folded_expires = Some(match folded_expires {
                                                Some(cur) => {
                                                    super::combine_attachment_expiry(cur, *ptr_exp)
                                                }
                                                None => *ptr_exp,
                                            });
                                        }
                                    }
                                    settled_outbox_digests_by_idx
                                        .entry(row.1)
                                        .or_default()
                                        .push(row.4);
                                    if let Some(re) = row.5 {
                                        folded_expires = Some(match folded_expires {
                                            Some(cur) => super::combine_attachment_expiry(cur, re),
                                            None => re,
                                        });
                                    }
                                } else if row.3.len() != 16 {
                                    empty_id_candidates.push(row);
                                }
                            }
                            for (pos, idx, sealed, _, expected_digest, row_exp) in
                                empty_id_candidates
                            {
                                let mut unsealed_ptr_exp: Option<u64> = None;
                                let matched = if !sealed {
                                    if let std::collections::hash_map::Entry::Vacant(slot) =
                                        cached_unsealed.entry(idx)
                                    {
                                        match inner.vault.outgoing(peer, idx).await {
                                            Ok(rec) => {
                                                let digest =
                                                    crate::vault::content_kind_digest(&rec.content);
                                                let kind = crate::vault::ZeroizingKind::from_bytes(
                                                    &rec.content,
                                                );
                                                let (id_ok, ptr_exp) =
                                                    match kind.as_ref().and_then(|k| k.as_ref()) {
                                                        Some(Kind::Attachment(ptr))
                                                            if ptr.id.as_slice()
                                                                == id.as_slice() =>
                                                        {
                                                            (true, ptr.expires)
                                                        }
                                                        _ => (false, 0),
                                                    };
                                                slot.insert(Some((id_ok, digest, ptr_exp)));
                                            }
                                            Err(crate::vault::Error::Corrupt(_)) => {
                                                slot.insert(None);
                                            }
                                            Err(e) => return Err(describe(&e)),
                                        }
                                    }
                                    match cached_unsealed.get(&idx).and_then(|v| v.as_ref()) {
                                        Some((id_ok, rec_digest, ptr_exp))
                                            if expected_digest.len() != 32
                                                || rec_digest.as_slice()
                                                    == expected_digest.as_slice() =>
                                        {
                                            if *id_ok {
                                                unsealed_ptr_exp = Some(*ptr_exp);
                                            }
                                            *id_ok
                                        }
                                        _ => {
                                            outgoing_matched_by_idx.get(&idx).is_some_and(|entry| {
                                                entry
                                                    .content
                                                    .as_ref()
                                                    .and_then(|c| c.kind.as_ref())
                                                    .is_some_and(|kind| {
                                                        expected_digest.len() != 32
                                                            || crate::vault::content_kind_digest_of(
                                                                kind,
                                                            ) == expected_digest
                                                    })
                                            })
                                        }
                                    }
                                } else {
                                    outgoing_matched_by_idx.get(&idx).is_some_and(|entry| {
                                        entry
                                            .content
                                            .as_ref()
                                            .and_then(|c| c.kind.as_ref())
                                            .is_some_and(|kind| {
                                                expected_digest.len() != 32
                                                    || crate::vault::content_kind_digest_of(kind)
                                                        == expected_digest
                                            })
                                    })
                                };
                                if !self.is_live(vgen) {
                                    return Err("locked".into());
                                }
                                if matched {
                                    settled_outbox_positions.insert(pos);
                                    settled_outbox_indices.insert(idx);
                                    settled_outbox_digests_by_idx
                                        .entry(idx)
                                        .or_default()
                                        .push(expected_digest);
                                    if let Some(re) = row_exp {
                                        folded_expires = Some(match folded_expires {
                                            Some(cur) => super::combine_attachment_expiry(cur, re),
                                            None => re,
                                        });
                                    }
                                    if let Some(pe) = unsealed_ptr_exp {
                                        folded_expires = Some(match folded_expires {
                                            Some(cur) => super::combine_attachment_expiry(cur, pe),
                                            None => pe,
                                        });
                                    }
                                }
                            }
                            let has_surviving_sibling_at = |inner: &mut Inner<V>, idx: u64| {
                                inner.contact(peer).is_some_and(|c| {
                                    c.state.outbox.iter().enumerate().any(|(pos, o)| {
                                        o.history_index == idx
                                            && !settled_outbox_positions.contains(&pos)
                                    })
                                })
                            };
                            let mut extra_tombstones = scopeguard::guard(
                                Vec::<(u64, crate::vault::HistoryEntry)>::new(),
                                |mut entries| {
                                    for (_, e) in &mut entries {
                                        e.zeroize_secrets();
                                    }
                                },
                            );
                            for &idx in &settled_outbox_indices {
                                if outgoing_matched_by_idx.contains_key(&idx) {
                                    continue;
                                }
                                if has_surviving_sibling_at(inner, idx) {
                                    continue;
                                }
                                match inner.vault.entry(peer, idx).await {
                                    _ if !self.is_live(vgen) => return Err("locked".into()),
                                    Ok(Some(mut existing)) => {
                                        if existing.outgoing
                                            && existing
                                                .content
                                                .as_ref()
                                                .and_then(|c| c.kind.as_ref())
                                                .is_none()
                                        {
                                            folded_expires = Some(0);
                                            let clock =
                                                existing.content.as_ref().map_or(0, |c| c.clock);
                                            existing.gone = true;
                                            existing.synthetic_attachment_placeholder = true;
                                            existing.content = Some(Content {
                                                clock,
                                                kind: Some(Kind::Attachment(AttachmentPointer {
                                                    id: id.to_vec(),
                                                    key: Vec::new(),
                                                    size: 0,
                                                    name: String::new(),
                                                    mime: String::new(),
                                                    expires: 0,
                                                })),
                                                events: None,
                                            });
                                            existing.set_delivery(
                                                existing.delivery().after(Step::Refused),
                                            );
                                            extra_tombstones.push((idx, existing));
                                        } else {
                                            existing.zeroize_secrets();
                                        }
                                    }
                                    Ok(None) | Err(crate::vault::Error::Corrupt(_)) => {
                                        folded_expires = Some(0);
                                        let mut tombstone = crate::vault::HistoryEntry {
                                            outgoing: true,
                                            at: crate::util::now(),
                                            gone: true,
                                            synthetic_attachment_placeholder: true,
                                            content: Some(Content {
                                                clock: 0,
                                                kind: Some(Kind::Attachment(AttachmentPointer {
                                                    id: id.to_vec(),
                                                    key: Vec::new(),
                                                    size: 0,
                                                    name: String::new(),
                                                    mime: String::new(),
                                                    expires: 0,
                                                })),
                                                events: None,
                                            }),
                                            ..crate::vault::HistoryEntry::default()
                                        };
                                        tombstone.set_delivery(Delivery::Failed);
                                        extra_tombstones.push((idx, tombstone));
                                    }
                                    Err(e) => return Err(describe(&e)),
                                }
                            }
                            let mut marked_indices: Vec<u64> =
                                to_mark.iter().map(|(index, _)| *index).collect();
                            let mut marked_failed_indices: HashSet<u64> = HashSet::new();
                            let mut to_save = scopeguard::guard(
                                Vec::<(u64, crate::vault::HistoryEntry)>::new(),
                                |mut entries| {
                                    for (_, e) in &mut entries {
                                        e.zeroize_secrets();
                                    }
                                },
                            );
                            for (index, mut entry) in std::mem::take(&mut *to_mark) {
                                let mark_failed = if entry.outgoing
                                    && let Some(digests) = settled_outbox_digests_by_idx.get(&index)
                                {
                                    let entry_digest = entry
                                        .content
                                        .as_ref()
                                        .and_then(|c| c.kind.as_ref())
                                        .map(crate::vault::content_kind_digest_of);
                                    let matches_32b = digests.iter().any(|d| {
                                        d.len() == 32
                                            && entry_digest
                                                .as_deref()
                                                .is_some_and(|ed| ed == d.as_slice())
                                    });
                                    let has_legacy_undigested =
                                        digests.iter().any(|d| d.len() != 32);
                                    matches_32b
                                        || (has_legacy_undigested
                                            && !has_surviving_sibling_at(inner, index))
                                } else {
                                    false
                                };
                                if mark_failed {
                                    marked_failed_indices.insert(index);
                                }
                                if !entry.gone
                                    || (mark_failed && entry.delivery() != Delivery::Failed)
                                {
                                    entry.gone = true;
                                    if mark_failed {
                                        entry.set_delivery(entry.delivery().after(Step::Refused));
                                    }
                                    to_save.push((index, entry));
                                } else {
                                    entry.zeroize_secrets();
                                }
                            }
                            for (idx, tombstone) in std::mem::take(&mut *extra_tombstones) {
                                marked_indices.push(idx);
                                marked_failed_indices.insert(idx);
                                to_save.push((idx, tombstone));
                            }
                            let outbox_deletes: Vec<(
                                PublicKey,
                                u64,
                                Option<crate::vault::OutgoingRecord>,
                            )> = if let Some(contact) = inner.contact(peer) {
                                if !settled_outbox_positions.is_empty() {
                                    let mut pos = 0usize;
                                    contact.state.outbox.retain(|_| {
                                        let keep = !settled_outbox_positions.contains(&pos);
                                        pos += 1;
                                        keep
                                    });
                                }
                                for (idx, _) in to_save.iter() {
                                    contact.state.history_len =
                                        contact.state.history_len.max(idx.saturating_add(1));
                                }
                                if record_tombstone_even_if_empty
                                    || !marked_indices.is_empty()
                                    || !settled_outbox_indices.is_empty()
                                {
                                    contact.record_deleted_attachment_defensive(
                                        &id,
                                        folded_expires.unwrap_or(0),
                                        server_now,
                                    );
                                }
                                settled_outbox_indices
                                    .iter()
                                    .filter(|&&idx| {
                                        !contact.state.outbox.iter().any(|o| o.history_index == idx)
                                    })
                                    .map(|&idx| (*peer, idx, None))
                                    .collect()
                            } else {
                                Vec::new()
                            };
                            let save_records =
                                scopeguard::guard(records(peer, &to_save), |mut rs| {
                                    for (_, _, e) in &mut rs {
                                        e.zeroize_secrets();
                                    }
                                });
                            inner
                                .promote_upload_with(
                                    peer,
                                    &id,
                                    None,
                                    &save_records,
                                    &outbox_deletes,
                                )
                                .await
                                .map_err(|e| describe(&e))?;
                            Ok((
                                marked_indices,
                                marked_failed_indices,
                                settled_outbox_indices,
                                std::mem::take(&mut *to_save),
                            ))
                        })
                        .await;
                    let (
                        marked_indices,
                        marked_failed_indices,
                        settled_outbox_indices,
                        changed_raw,
                    ) = tx_res?;
                    let changed = scopeguard::guard(changed_raw, |mut entries| {
                        for (_, e) in &mut entries {
                            e.zeroize_secrets();
                        }
                    });
                    if !self.is_live(vgen) {
                        return Err("locked".into());
                    }
                    self.uploads.remove_pending_cancel(peer, &id);
                    self.uploads.remove_pending_gone(peer, conv_gen, &id);
                    for &idx in &settled_outbox_indices {
                        self.release_if_unheld(inner, peer, idx);
                    }
                    if !marked_indices.is_empty() {
                        self.ui.gone.update(|gone| {
                            for index in &marked_indices {
                                gone.insert((*peer, *index));
                            }
                        });
                    }
                    if !changed.is_empty() {
                        self.show_changes(inner, peer, &changed);
                    }
                    if !marked_failed_indices.is_empty()
                        && self.ui.open.get_untracked() == Some(*peer)
                    {
                        let changed_indices: HashSet<u64> =
                            changed.iter().map(|(idx, _)| *idx).collect();
                        self.ui.messages.with_untracked(|rows| {
                            for &idx in &marked_failed_indices {
                                if !changed_indices.contains(&idx)
                                    && let Some(row) = rows.iter().find(|r| r.index == idx)
                                    && let Some(sig) = row.delivery_signal
                                {
                                    sig.set(Delivery::Failed);
                                }
                            }
                        });
                    }
                    if !settled_outbox_indices.is_empty() {
                        self.refresh_contacts(inner);
                    }
                    self.reconcile_waiting_upload_flags(inner);
                    !settled_outbox_indices.is_empty()
                }
                DeleteJobTarget::IsolatedContact(conv_gen) => {
                    let Some(iso_idx) = inner.isolated_contacts.iter().position(|iso| {
                        iso.peer.as_slice() == peer.as_slice() && iso.conversation_gen == conv_gen
                    }) else {
                        return Ok(());
                    };
                    let saved_outbox = inner.isolated_contacts[iso_idx].outbox.clone();
                    let saved_history_len = inner.isolated_contacts[iso_idx].history_len;
                    let saved_deleted_attachments =
                        inner.isolated_contacts[iso_idx].deleted_attachments.clone();
                    let server_now = inner.client.clock().now();
                    let mut to_mark = scopeguard::guard(
                        inner
                            .find_all_attachment_entries(peer, hint_index, &id)
                            .await
                            .map_err(|e| describe(&e))?,
                        |mut entries| {
                            for (_, e) in &mut entries {
                                e.zeroize_secrets();
                            }
                        },
                    );
                    if !self.is_live(vgen) {
                        return Err("locked".into());
                    }
                    let mut folded_expires: Option<u64> = None;
                    for (_, entry) in to_mark.iter() {
                        if let Some(Kind::Attachment(ptr)) =
                            entry.content.as_ref().and_then(|c| c.kind.as_ref())
                        {
                            folded_expires = Some(match folded_expires {
                                Some(cur) => super::combine_attachment_expiry(cur, ptr.expires),
                                None => ptr.expires,
                            });
                        }
                    }
                    let outgoing_matched_by_idx: HashMap<u64, &crate::vault::HistoryEntry> =
                        to_mark
                            .iter()
                            .filter(|(_, entry)| entry.outgoing)
                            .map(|(idx, entry)| (*idx, entry))
                            .collect();
                    type CandidateRow = (usize, u64, bool, Vec<u8>, Vec<u8>, Option<u64>);
                    let candidate_outbox: Vec<CandidateRow> = inner.isolated_contacts[iso_idx]
                        .outbox
                        .iter()
                        .enumerate()
                        .filter(|(_, o)| !o.dispatched && !o.non_attachment && !o.awaits_upload)
                        .map(|(pos, o)| {
                            (
                                pos,
                                o.history_index,
                                o.sealed,
                                o.attachment_id.clone(),
                                o.content_digest.clone(),
                                o.attachment_expires,
                            )
                        })
                        .collect();
                    let mut settled_outbox_positions: HashSet<usize> = HashSet::new();
                    let mut settled_outbox_indices: HashSet<u64> = HashSet::new();
                    let mut settled_outbox_digests_by_idx: HashMap<u64, Vec<Vec<u8>>> =
                        HashMap::new();
                    let mut cached_unsealed: HashMap<u64, Option<(bool, Vec<u8>, u64)>> =
                        HashMap::new();
                    let mut empty_id_candidates: Vec<CandidateRow> = Vec::new();
                    for row in candidate_outbox {
                        if row.3.as_slice() == id.as_slice() {
                            settled_outbox_positions.insert(row.0);
                            settled_outbox_indices.insert(row.1);
                            if !row.2 {
                                // R58-P2-11: Fold the digest-verified unsealed outgoing pointer's
                                // `expires` (e.g. `0`) for explicit-ID isolated rows too.
                                if let std::collections::hash_map::Entry::Vacant(slot) =
                                    cached_unsealed.entry(row.1)
                                {
                                    match inner.vault.outgoing(peer, row.1).await {
                                        Ok(rec) => {
                                            let digest =
                                                crate::vault::content_kind_digest(&rec.content);
                                            let kind = crate::vault::ZeroizingKind::from_bytes(
                                                &rec.content,
                                            );
                                            let (id_ok, ptr_exp) =
                                                match kind.as_ref().and_then(|k| k.as_ref()) {
                                                    Some(Kind::Attachment(ptr))
                                                        if ptr.id.as_slice() == id.as_slice() =>
                                                    {
                                                        (true, ptr.expires)
                                                    }
                                                    _ => (false, 0),
                                                };
                                            slot.insert(Some((id_ok, digest, ptr_exp)));
                                        }
                                        Err(crate::vault::Error::Corrupt(_)) => {
                                            slot.insert(None);
                                        }
                                        Err(e) => return Err(describe(&e)),
                                    }
                                    if !self.is_live(vgen) {
                                        return Err("locked".into());
                                    }
                                }
                                if let Some((true, rec_digest, ptr_exp)) =
                                    cached_unsealed.get(&row.1).and_then(|v| v.as_ref())
                                    && (row.4.len() != 32
                                        || rec_digest.as_slice() == row.4.as_slice())
                                {
                                    folded_expires = Some(match folded_expires {
                                        Some(cur) => {
                                            super::combine_attachment_expiry(cur, *ptr_exp)
                                        }
                                        None => *ptr_exp,
                                    });
                                }
                            }
                            settled_outbox_digests_by_idx
                                .entry(row.1)
                                .or_default()
                                .push(row.4);
                            if let Some(re) = row.5 {
                                folded_expires = Some(match folded_expires {
                                    Some(cur) => super::combine_attachment_expiry(cur, re),
                                    None => re,
                                });
                            }
                        } else if row.3.len() != 16 {
                            empty_id_candidates.push(row);
                        }
                    }
                    for (pos, idx, sealed, _, expected_digest, row_exp) in empty_id_candidates {
                        let mut unsealed_ptr_exp: Option<u64> = None;
                        let matched = if !sealed {
                            if let std::collections::hash_map::Entry::Vacant(slot) =
                                cached_unsealed.entry(idx)
                            {
                                match inner.vault.outgoing(peer, idx).await {
                                    Ok(rec) => {
                                        let digest =
                                            crate::vault::content_kind_digest(&rec.content);
                                        let kind =
                                            crate::vault::ZeroizingKind::from_bytes(&rec.content);
                                        let (id_ok, ptr_exp) =
                                            match kind.as_ref().and_then(|k| k.as_ref()) {
                                                Some(Kind::Attachment(ptr))
                                                    if ptr.id.as_slice() == id.as_slice() =>
                                                {
                                                    (true, ptr.expires)
                                                }
                                                _ => (false, 0),
                                            };
                                        slot.insert(Some((id_ok, digest, ptr_exp)));
                                    }
                                    Err(crate::vault::Error::Corrupt(_)) => {
                                        slot.insert(None);
                                    }
                                    Err(e) => return Err(describe(&e)),
                                }
                            }
                            match cached_unsealed.get(&idx).and_then(|v| v.as_ref()) {
                                Some((id_ok, rec_digest, ptr_exp))
                                    if expected_digest.len() != 32
                                        || rec_digest.as_slice() == expected_digest.as_slice() =>
                                {
                                    if *id_ok {
                                        unsealed_ptr_exp = Some(*ptr_exp);
                                    }
                                    *id_ok
                                }
                                _ => outgoing_matched_by_idx.get(&idx).is_some_and(|entry| {
                                    entry
                                        .content
                                        .as_ref()
                                        .and_then(|c| c.kind.as_ref())
                                        .is_some_and(|kind| {
                                            expected_digest.len() != 32
                                                || crate::vault::content_kind_digest_of(kind)
                                                    == expected_digest
                                        })
                                }),
                            }
                        } else {
                            outgoing_matched_by_idx.get(&idx).is_some_and(|entry| {
                                entry
                                    .content
                                    .as_ref()
                                    .and_then(|c| c.kind.as_ref())
                                    .is_some_and(|kind| {
                                        expected_digest.len() != 32
                                            || crate::vault::content_kind_digest_of(kind)
                                                == expected_digest
                                    })
                            })
                        };
                        if !self.is_live(vgen) {
                            return Err("locked".into());
                        }
                        if matched {
                            settled_outbox_positions.insert(pos);
                            settled_outbox_indices.insert(idx);
                            settled_outbox_digests_by_idx
                                .entry(idx)
                                .or_default()
                                .push(expected_digest);
                            if let Some(re) = row_exp {
                                folded_expires = Some(match folded_expires {
                                    Some(cur) => super::combine_attachment_expiry(cur, re),
                                    None => re,
                                });
                            }
                            if let Some(pe) = unsealed_ptr_exp {
                                folded_expires = Some(match folded_expires {
                                    Some(cur) => super::combine_attachment_expiry(cur, pe),
                                    None => pe,
                                });
                            }
                        }
                    }
                    let has_surviving_sibling_at = |inner: &Inner<V>, idx: u64| {
                        inner.isolated_contacts[iso_idx]
                            .outbox
                            .iter()
                            .enumerate()
                            .any(|(pos, o)| {
                                o.history_index == idx && !settled_outbox_positions.contains(&pos)
                            })
                    };
                    let mut extra_tombstones = scopeguard::guard(
                        Vec::<(u64, crate::vault::HistoryEntry)>::new(),
                        |mut entries| {
                            for (_, e) in &mut entries {
                                e.zeroize_secrets();
                            }
                        },
                    );
                    for &idx in &settled_outbox_indices {
                        if outgoing_matched_by_idx.contains_key(&idx) {
                            continue;
                        }
                        if has_surviving_sibling_at(inner, idx) {
                            continue;
                        }
                        match inner.vault.entry(peer, idx).await {
                            _ if !self.is_live(vgen) => return Err("locked".into()),
                            Ok(Some(mut existing)) => {
                                if existing.outgoing
                                    && existing
                                        .content
                                        .as_ref()
                                        .and_then(|c| c.kind.as_ref())
                                        .is_none()
                                {
                                    folded_expires = Some(0);
                                    let clock = existing.content.as_ref().map_or(0, |c| c.clock);
                                    existing.gone = true;
                                    existing.synthetic_attachment_placeholder = true;
                                    existing.content = Some(Content {
                                        clock,
                                        kind: Some(Kind::Attachment(AttachmentPointer {
                                            id: id.to_vec(),
                                            key: Vec::new(),
                                            size: 0,
                                            name: String::new(),
                                            mime: String::new(),
                                            expires: 0,
                                        })),
                                        events: None,
                                    });
                                    existing.set_delivery(existing.delivery().after(Step::Refused));
                                    extra_tombstones.push((idx, existing));
                                } else {
                                    existing.zeroize_secrets();
                                }
                            }
                            Ok(None) | Err(crate::vault::Error::Corrupt(_)) => {
                                folded_expires = Some(0);
                                let mut tombstone = crate::vault::HistoryEntry {
                                    outgoing: true,
                                    at: crate::util::now(),
                                    gone: true,
                                    synthetic_attachment_placeholder: true,
                                    content: Some(Content {
                                        clock: 0,
                                        kind: Some(Kind::Attachment(AttachmentPointer {
                                            id: id.to_vec(),
                                            key: Vec::new(),
                                            size: 0,
                                            name: String::new(),
                                            mime: String::new(),
                                            expires: 0,
                                        })),
                                        events: None,
                                    }),
                                    ..crate::vault::HistoryEntry::default()
                                };
                                tombstone.set_delivery(Delivery::Failed);
                                extra_tombstones.push((idx, tombstone));
                            }
                            Err(e) => return Err(describe(&e)),
                        }
                    }
                    let had_matches = !to_mark.is_empty()
                        || !extra_tombstones.is_empty()
                        || !settled_outbox_indices.is_empty();
                    let mut to_save = scopeguard::guard(
                        Vec::<(u64, crate::vault::HistoryEntry)>::new(),
                        |mut entries| {
                            for (_, e) in &mut entries {
                                e.zeroize_secrets();
                            }
                        },
                    );
                    for (index, mut entry) in std::mem::take(&mut *to_mark) {
                        let mark_failed = if entry.outgoing
                            && let Some(digests) = settled_outbox_digests_by_idx.get(&index)
                        {
                            let entry_digest = entry
                                .content
                                .as_ref()
                                .and_then(|c| c.kind.as_ref())
                                .map(crate::vault::content_kind_digest_of);
                            let matches_32b = digests.iter().any(|d| {
                                d.len() == 32
                                    && entry_digest.as_deref().is_some_and(|ed| ed == d.as_slice())
                            });
                            let has_legacy_undigested = digests.iter().any(|d| d.len() != 32);
                            matches_32b
                                || (has_legacy_undigested
                                    && !has_surviving_sibling_at(inner, index))
                        } else {
                            false
                        };
                        if !entry.gone || (mark_failed && entry.delivery() != Delivery::Failed) {
                            entry.gone = true;
                            if mark_failed {
                                entry.set_delivery(entry.delivery().after(Step::Refused));
                            }
                            to_save.push((index, entry));
                        } else {
                            entry.zeroize_secrets();
                        }
                    }
                    for (idx, tombstone) in std::mem::take(&mut *extra_tombstones) {
                        to_save.push((idx, tombstone));
                    }
                    if !settled_outbox_positions.is_empty() {
                        let mut pos = 0usize;
                        inner.isolated_contacts[iso_idx].outbox.retain(|_| {
                            let keep = !settled_outbox_positions.contains(&pos);
                            pos += 1;
                            keep
                        });
                    }
                    for (idx, _) in to_save.iter() {
                        inner.isolated_contacts[iso_idx].history_len = inner.isolated_contacts
                            [iso_idx]
                            .history_len
                            .max(idx.saturating_add(1));
                    }
                    if record_tombstone_even_if_empty || had_matches {
                        super::contact::record_deleted_attachment_defensive_in_state(
                            &mut inner.isolated_contacts[iso_idx],
                            &id,
                            folded_expires.unwrap_or(0),
                            server_now,
                        );
                    }
                    let outbox_deletes: Vec<(
                        PublicKey,
                        u64,
                        Option<crate::vault::OutgoingRecord>,
                    )> = settled_outbox_indices
                        .iter()
                        .filter(|&&idx| {
                            !inner.isolated_contacts[iso_idx]
                                .outbox
                                .iter()
                                .any(|o| o.history_index == idx)
                        })
                        .map(|&idx| (*peer, idx, None))
                        .collect();
                    let save_records = scopeguard::guard(records(peer, &to_save), |mut rs| {
                        for (_, _, e) in &mut rs {
                            e.zeroize_secrets();
                        }
                    });
                    if let Err(e) = inner
                        .promote_upload_with(peer, &id, None, &save_records, &outbox_deletes)
                        .await
                    {
                        inner.isolated_contacts[iso_idx].outbox = saved_outbox;
                        inner.isolated_contacts[iso_idx].history_len = saved_history_len;
                        inner.isolated_contacts[iso_idx].deleted_attachments =
                            saved_deleted_attachments;
                        return Err(describe(&e));
                    }
                    if !self.is_live(vgen) {
                        return Err("locked".into());
                    }
                    self.uploads.remove_pending_cancel(peer, &id);
                    self.uploads.remove_pending_gone(peer, conv_gen, &id);
                    self.reconcile_waiting_upload_flags(inner);
                    false
                }
                DeleteJobTarget::Orphan => {
                    inner
                        .vault
                        .forget_upload(peer, &id)
                        .await
                        .map_err(|e| describe(&e))?;
                    if !self.is_live(vgen) {
                        return Err("locked".into());
                    }
                    self.uploads.remove_pending_cancel(peer, &id);
                    self.reconcile_waiting_upload_flags(inner);
                    false
                }
            }
        };
        drop(peer_guard);
        if settled_outbox && self.is_live(vgen) {
            self.wake();
        }
        Ok(())
    }

    /// Delete the attachment `pointer`, of the history entry `index` of the chat with `peer`,
    /// sent or received, from the server, with its delete token, which its key gives: neither
    /// peer can download it any more, though what they downloaded stays. One this client uploads
    /// stops; one the peer uploads stops too, sparing it the rest. The entry notes it, so that
    /// it is not offered again.
    pub async fn delete_attachment(
        &self,
        peer: PublicKey,
        index: u64,
        pointer: &AttachmentPointer,
    ) -> Result<(), String> {
        let vgen = self.vault_gen();
        let not_there = || format!("{} is not on the server", pointer.name);
        let id: [u8; 16] = pointer.id.as_slice().try_into().map_err(|_| not_there())?;
        let key = copy_zeroizing_array::<{ attachment::KEY_LENGTH }>(&pointer.key)
            .ok_or_else(not_there)?;
        // R41-P2-8: Coordinate per-ID ownership with background `sync()` / `finish_server_deletes`
        // BEFORE staging durable tag 25 or sending `DeleteAttachment` so two callers never race on
        // the same relay object or wipe each other's credentials.
        if !self.uploads.try_begin_server_delete(id) {
            return Err("already deleting this attachment; please retry.".into());
        }
        let _del_guard = scopeguard::guard(id, |id| {
            self.uploads.end_server_delete(&id);
        });
        let (server, target, staged_durable, added_new_key) = {
            let mut guard = self.lock_inner().await;
            if !self.is_live(vgen) {
                return Err("locked".into());
            }
            let inner = guard.as_mut().ok_or("locked")?;
            let server = inner.server.clone();
            let target = inner.delete_job_target(&peer);
            let mut existing_keys = Vec::new();
            for d in inner.state.pending_attachment_deletes.iter().filter(|d| {
                d.id.as_slice() == id.as_slice() && d.peer.as_slice() == peer.as_slice()
            }) {
                if let Some(k) = copy_zeroizing_array::<{ attachment::KEY_LENGTH }>(&d.key) {
                    push_unique_delete_key(&mut existing_keys, k);
                }
                for extra in &d.extra_keys {
                    if let Some(k) = copy_zeroizing_array::<{ attachment::KEY_LENGTH }>(extra) {
                        push_unique_delete_key(&mut existing_keys, k);
                    }
                }
            }
            let added_new_key = !existing_keys
                .iter()
                .any(|existing| existing.as_slice() == key.as_slice());
            // R40-P2-9 + R41-P2-8 + R46-P2-13: Durably stage `pending_attachment_deletes` BEFORE
            // sending `DeleteAttachment` (preserving any pre-existing distinct credentials in
            // `extra_keys`) so a crash/reload between relay deletion and local `note_gone` still
            // completes. When the tag-25 extra-key cap overflows (`!retained`), verify that the
            // matching `HistoryEntry` on disk holds `key` (so post-reload retry harvests it via
            // `read_durable_credentials`); otherwise roll back and fail cleanly instead of
            // silently dropping the working key.
            let staged = if matches!(target, DeleteJobTarget::LiveContact(_)) {
                let saved = inner.state.pending_attachment_deletes.clone();
                let retained =
                    inner.stage_pending_attachment_delete(&peer, id, key.to_vec(), Some(index));
                if !retained {
                    let recoverable_from_history = match inner.vault.entry(&peer, index).await {
                        Ok(Some(entry)) => {
                            let entry = crate::vault::ZeroizingHistoryEntry::new(entry);
                            matches!(
                                entry
                                    .as_ref()
                                    .and_then(|e| e.content.as_ref())
                                    .and_then(|c| c.kind.as_ref()),
                                Some(Kind::Attachment(ptr))
                                    if ptr.id.as_slice() == id.as_slice()
                                        && ptr.key.as_slice() == key.as_slice()
                            )
                        }
                        Ok(None) | Err(crate::vault::Error::Corrupt(_)) => false,
                        Err(e) => {
                            inner.state.pending_attachment_deletes = saved;
                            return Err(describe(&e));
                        }
                    };
                    if !recoverable_from_history {
                        inner.state.pending_attachment_deletes = saved;
                        return Err(
                            "too many pending attachment delete credentials; sync and retry."
                                .into(),
                        );
                    }
                }
                if let Err(e) = inner.save_state().await {
                    inner.state.pending_attachment_deletes = saved;
                    return Err(describe(&e));
                }
                if !self.is_live(vgen) {
                    return Err("locked".into());
                }
                true
            } else {
                false
            };
            (server, target, staged, added_new_key)
        };
        let client = Fetch::client(&server);
        match attachment::delete(&client, &id, &key).await {
            // Gone already, e.g. expired, or deleted by the peer, as it should be.
            Ok(()) => {}
            Err(e) if e.kind() == ErrorKind::NotFound => {}
            Err(e) if e.is_server_refusal() && e.kind() == ErrorKind::Protocol => {
                // R41-P2-8 + R42-P2-3 + R43-P2-11 + R45-P2-6: Re-read durable tag 25 AND any
                // live `PendingUpload` credentials under `Engine::inner` in a loop so keys and
                // upload tokens staged concurrently OR still held solely in `PendingUpload` are
                // also tried; preserve durable intent without pruning if reading `PendingUpload`
                // hits a transient storage error.
                let mut rejected_keys: Vec<Zeroizing<[u8; attachment::KEY_LENGTH]>> =
                    vec![key.clone()];
                let mut rejected_upload_tokens: Vec<
                    Zeroizing<[u8; session::attachment::TOKEN_LENGTH]>,
                > = Vec::new();
                let mut deleted = false;
                let mut pending_upload_storage_err: Option<String> = None;
                loop {
                    let (next_tokens, next_keys, upload_err) = {
                        let guard = self.lock_inner().await;
                        if !self.is_live(vgen) {
                            return Err("locked".into());
                        }
                        let mut out_tokens = Vec::new();
                        let mut out_keys = Vec::new();
                        let mut upload_err = None;
                        if let Some(inner) = guard.as_ref() {
                            // R53-P2-8: Harvest credentials from ALL live/isolated peers that
                            // participate in durable tag 25 for `id` alongside `peer` (matching
                            // `finish_server_delete_with_local_cleanup` and
                            // `harvest_peerless_delete_state`) before `Protocol` exhaustion can
                            // prune exhausted sibling peers' tag-25 rows.
                            let mut harvest_peers: Vec<(PublicKey, Option<u64>)> = Vec::new();
                            for d in inner
                                .state
                                .pending_attachment_deletes
                                .iter()
                                .filter(|d| !d.forget_only && d.id.as_slice() == id.as_slice())
                            {
                                for raw_tok in std::iter::once(&d.upload_token)
                                    .chain(d.extra_upload_tokens.iter())
                                {
                                    if let Some(tok) = copy_zeroizing_array::<
                                        { session::attachment::TOKEN_LENGTH },
                                    >(raw_tok)
                                        && !rejected_upload_tokens
                                            .iter()
                                            .any(|r| r.as_slice() == tok.as_slice())
                                    {
                                        push_unique_upload_token(&mut out_tokens, tok);
                                    }
                                }
                                if let Some(k) =
                                    copy_zeroizing_array::<{ attachment::KEY_LENGTH }>(&d.key)
                                    && !rejected_keys.iter().any(|r| r.as_slice() == k.as_slice())
                                {
                                    push_unique_delete_key(&mut out_keys, k);
                                }
                                for extra in &d.extra_keys {
                                    if let Some(k) =
                                        copy_zeroizing_array::<{ attachment::KEY_LENGTH }>(extra)
                                        && !rejected_keys
                                            .iter()
                                            .any(|r| r.as_slice() == k.as_slice())
                                    {
                                        push_unique_delete_key(&mut out_keys, k);
                                    }
                                }
                                if let Ok(d_peer) = PublicKey::try_from(d.peer.as_slice()) {
                                    let matches_live = inner.contacts.iter().any(|c| {
                                        c.peer == d_peer
                                            && (d.conversation_gen == 0
                                                || c.state.conversation_gen == d.conversation_gen)
                                    });
                                    let matches_iso = !matches_live
                                        && inner.isolated_contacts.iter().any(|iso| {
                                            iso.peer.as_slice() == d_peer.as_slice()
                                                && (d.conversation_gen == 0
                                                    || iso.conversation_gen == d.conversation_gen)
                                        });
                                    if matches_live || matches_iso {
                                        if let Some(existing) =
                                            harvest_peers.iter_mut().find(|(hp, _)| *hp == d_peer)
                                        {
                                            existing.1 = existing.1.or(d.history_index);
                                        } else {
                                            harvest_peers.push((d_peer, d.history_index));
                                        }
                                    }
                                }
                            }
                            if inner.matches_delete_job_target(&peer, target) {
                                if let Some(existing) =
                                    harvest_peers.iter_mut().find(|(hp, _)| *hp == peer)
                                {
                                    existing.1 = Some(index);
                                } else {
                                    harvest_peers.insert(0, (peer, Some(index)));
                                }
                            }
                            for (hp, hp_hint) in harvest_peers {
                                match inner.vault.upload(&hp, &id).await {
                                    _ if !self.is_live(vgen) => return Err("locked".into()),
                                    Ok(Some(pending)) if pending.has_started_state() => {
                                        if let Some(tok) = copy_zeroizing_array::<
                                            { session::attachment::TOKEN_LENGTH },
                                        >(
                                            &pending.token
                                        ) && !rejected_upload_tokens
                                            .iter()
                                            .any(|r| r.as_slice() == tok.as_slice())
                                        {
                                            push_unique_upload_token(&mut out_tokens, tok);
                                        }
                                        if let Some(k) =
                                            copy_zeroizing_array::<{ attachment::KEY_LENGTH }>(
                                                &pending.key,
                                            )
                                            && !rejected_keys
                                                .iter()
                                                .any(|r| r.as_slice() == k.as_slice())
                                        {
                                            push_unique_delete_key(&mut out_keys, k);
                                        }
                                    }
                                    Ok(_) | Err(crate::vault::Error::Corrupt(_)) => {}
                                    Err(err) => {
                                        upload_err.get_or_insert_with(|| describe(&err));
                                    }
                                }
                                // R47-P2-5 + R53-P2-8: Harvest every distinct valid 32-byte key
                                // from ALL matching `HistoryEntry` rows for `id` across every
                                // participating peer so a working key that overflowed tag 25 is
                                // tried before tag 25 can be pruned.
                                match inner.find_all_attachment_entries(&hp, hp_hint, &id).await {
                                    _ if !self.is_live(vgen) => return Err("locked".into()),
                                    Ok(entries) => {
                                        for (_, entry) in entries {
                                            let entry =
                                                crate::vault::ZeroizingHistoryEntry::new(entry);
                                            if let Some(Kind::Attachment(ptr)) = entry
                                                .as_ref()
                                                .and_then(|e| e.content.as_ref())
                                                .and_then(|c| c.kind.as_ref())
                                                && let Some(k) = copy_zeroizing_array::<
                                                    { attachment::KEY_LENGTH },
                                                >(
                                                    &ptr.key
                                                )
                                                && !rejected_keys
                                                    .iter()
                                                    .any(|r| r.as_slice() == k.as_slice())
                                            {
                                                push_unique_delete_key(&mut out_keys, k);
                                            }
                                        }
                                    }
                                    Err(crate::vault::Error::Corrupt(_)) => {}
                                    Err(err) => {
                                        upload_err.get_or_insert_with(|| describe(&err));
                                    }
                                }
                                // R50-P2-6 + R53-P2-8: Also harvest 32-byte delete keys from any
                                // matching unsealed `OutgoingRecord` across every participating
                                // peer before deciding the `Protocol` fallback loop is exhausted.
                                let tracked_cp = inner
                                    .vault
                                    .tracked_upload_checkpoints(Some(&hp))
                                    .into_iter()
                                    .find(|cp| cp.id.as_slice() == id.as_slice());
                                match inner
                                    .harvest_unsealed_outgoing_delete_keys(
                                        &hp,
                                        &id,
                                        hp_hint,
                                        tracked_cp.as_ref(),
                                    )
                                    .await
                                {
                                    _ if !self.is_live(vgen) => return Err("locked".into()),
                                    Ok(found) => {
                                        for item in found {
                                            if !rejected_keys
                                                .iter()
                                                .any(|r| r.as_slice() == item.key.as_slice())
                                            {
                                                push_unique_delete_key(&mut out_keys, item.key);
                                            }
                                        }
                                    }
                                    Err(err) => {
                                        upload_err.get_or_insert_with(|| describe(&err));
                                    }
                                }
                            }
                        }
                        (out_tokens, out_keys, upload_err)
                    };
                    if let Some(err) = upload_err {
                        pending_upload_storage_err = Some(err);
                    }
                    if next_tokens.is_empty() && next_keys.is_empty() {
                        break;
                    }
                    for tidx in 0..next_tokens.len() {
                        if !self.is_live(vgen) {
                            return Err("locked".into());
                        }
                        let fb_tok = &next_tokens[tidx];
                        match upload_for_cancel_token(id, fb_tok.clone())
                            .cancel(&client)
                            .await
                        {
                            Ok(()) => {
                                deleted = true;
                                break;
                            }
                            Err(fb_err) if fb_err.kind() == ErrorKind::NotFound => {
                                deleted = true;
                                break;
                            }
                            Err(fb_err)
                                if fb_err.is_server_refusal()
                                    && fb_err.kind() == ErrorKind::Protocol =>
                            {
                                push_unique_upload_token(
                                    &mut rejected_upload_tokens,
                                    fb_tok.clone(),
                                );
                                continue;
                            }
                            Err(fb_err) => {
                                // R48-P2-4: Preserve durable tag 25 on transient fallback errors
                                // by atomically staging surviving fallback credentials alongside
                                // pruning refused credentials with `remove_if_empty = false`.
                                if staged_durable && self.is_live(vgen) {
                                    let _ = self
                                        .prune_durable_pending_attachment_delete_credentials_preserving_fallbacks(
                                            vgen,
                                            Some(&peer),
                                            &id,
                                            &rejected_keys,
                                            &rejected_upload_tokens,
                                            &next_keys,
                                            &next_tokens[tidx..],
                                            false,
                                            false,
                                        )
                                        .await;
                                }
                                return Err(describe(&fb_err));
                            }
                        }
                    }
                    if deleted {
                        break;
                    }
                    for kidx in 0..next_keys.len() {
                        if !self.is_live(vgen) {
                            return Err("locked".into());
                        }
                        let fb_key = &next_keys[kidx];
                        match attachment::delete(&client, &id, fb_key).await {
                            Ok(()) => {
                                deleted = true;
                                break;
                            }
                            Err(fb_err) if fb_err.kind() == ErrorKind::NotFound => {
                                deleted = true;
                                break;
                            }
                            Err(fb_err)
                                if fb_err.is_server_refusal()
                                    && fb_err.kind() == ErrorKind::Protocol =>
                            {
                                push_unique_delete_key(&mut rejected_keys, fb_key.clone());
                                continue;
                            }
                            Err(fb_err) => {
                                // R48-P2-4: Preserve durable tag 25 on transient fallback errors
                                // by atomically staging surviving fallback credentials alongside
                                // pruning refused credentials with `remove_if_empty = false`.
                                if staged_durable && self.is_live(vgen) {
                                    let _ = self
                                        .prune_durable_pending_attachment_delete_credentials_preserving_fallbacks(
                                            vgen,
                                            Some(&peer),
                                            &id,
                                            &rejected_keys,
                                            &rejected_upload_tokens,
                                            &next_keys[kidx..],
                                            &[],
                                            false,
                                            false,
                                        )
                                        .await;
                                }
                                return Err(describe(&fb_err));
                            }
                        }
                    }
                    if deleted {
                        break;
                    }
                }
                if !deleted {
                    if let Some(storage_err) = pending_upload_storage_err {
                        // R45-P2-6: Preserve durable tag 25 when `PendingUpload` could not be read
                        // due to a transient storage error so retry recovers any working upload
                        // token / delete key once IDB recovers.
                        return Err(storage_err);
                    }
                    if staged_durable && self.is_live(vgen) {
                        let _ = self
                            .remove_durable_pending_attachment_delete_credentials(
                                vgen,
                                Some(&peer),
                                &id,
                                &rejected_keys,
                                &rejected_upload_tokens,
                            )
                            .await;
                        self.wake();
                    }
                    return Err(describe(&e));
                }
            }
            Err(e) => {
                if staged_durable
                    && added_new_key
                    && e.is_server_refusal()
                    && !matches!(
                        e.kind(),
                        ErrorKind::LimitExceeded | ErrorKind::SignInRequired
                    )
                    && self.is_live(vgen)
                {
                    let _ = self
                        .remove_durable_pending_attachment_delete_credentials(
                            vgen,
                            Some(&peer),
                            &id,
                            &[key],
                            &[],
                        )
                        .await;
                    self.wake();
                }
                // Report attachment 404/Unimplemented locally without tripping global update_required.
                return Err(describe(&e));
            }
        }
        if !self.is_live(vgen) {
            return Err("locked".into());
        }
        // R54-P2-6 + R54-P2-7: Record confirmed relay deletion immediately (BEFORE `note_gone` or
        // `drop_upload_for_target` awaits IDB) so global cancellation, `confirmed_deleted_ids`,
        // UI upload-card removal, and queued `pending_server_deletes` upgrades apply regardless of
        // `staged_durable` or transient local cleanup failures.
        self.uploads.record_confirmed_deleted(id);
        self.ui
            .uploads
            .update(|uploads| uploads.retain(|upload| upload.id != id));
        // R21-P2-9 + R39-P2-6 + R40-P2-9 + R41-P2-8 + R42-P2-1 + R44-P2-4 + R54-P2-6: Commit
        // generation-scoped `note_gone` (for both live AND isolated contacts) BEFORE forgetting
        // the upload checkpoint so a transient `note_gone` failure never erases the IDB checkpoint
        // prematurely; enqueue `DropLocalOnly` with `DurableClearScope::All` on any transient
        // local error so `sync()` finishes local cleanup, cross-peer `deleted_attachments`
        // tombstoning, and durable tag-25 clearing without firing a redundant relay RPC.
        let gone_res = match target {
            DeleteJobTarget::LiveContact(conv_gen) => {
                self.note_gone_by_id_for_gen_with_opts(
                    &peer,
                    Some(index),
                    &id,
                    Some(conv_gen),
                    true,
                    false,
                )
                .await
            }
            DeleteJobTarget::IsolatedContact(conv_gen) => {
                self.note_gone_isolated_for_gen_with_opts(&peer, Some(index), &id, conv_gen, false)
                    .await
            }
            DeleteJobTarget::Orphan => Ok(()),
        };
        if !self.is_live(vgen) {
            return Err("locked".into());
        }
        if let Err(err) = gone_res {
            if self.is_live(vgen) {
                self.requeue_or_detach_server_delete(
                    vgen,
                    peer,
                    ServerDeleteJob {
                        server,
                        id,
                        history_index: Some(index),
                        target,
                        name: pointer.name.clone(),
                        kind: ServerDeleteKind::DropLocalOnly {
                            clear_scope: DurableClearScope::All,
                            needs_note_gone: true,
                            relay_deleted: true,
                            passive_404: false,
                        },
                        fallback_delete_keys: Vec::new(),
                        fallback_upload_tokens: Vec::new(),
                        pre_rejected_keys: Vec::new(),
                        pre_rejected_upload_tokens: Vec::new(),
                        forget_after_delete: true,
                        preserve_waiting_id: false,
                    },
                )
                .await;
            }
            return Err(err);
        }
        let drop_res = self
            .drop_upload_for_target(&peer, id, Some(index), Some(target))
            .await;
        if !self.is_live(vgen) {
            return Err("locked".into());
        }
        if drop_res.is_ok() {
            // R54-P2-6: Always run `clear_durable_pending_attachment_delete` regardless of
            // `staged_durable` so `find_surviving_outbox_contacts_for_attachment` records
            // `deleted_attachments` on every surviving contact even when `peer` was isolated or
            // deleted before foreground `delete_attachment` acquired `lock_inner()`.
            let peer_scope = (peer != [0u8; 32]).then_some(&peer);
            if let Err(err) = self
                .clear_durable_pending_attachment_delete(vgen, peer_scope, &id)
                .await
            {
                if self.is_live(vgen) {
                    // R45-P2-9: Queue a local-only tag-25 clear retry so Loop 1 removes the stale
                    // durable delete entry without Loop 2 firing a fresh relay RPC.
                    self.requeue_or_detach_server_delete(
                        vgen,
                        peer,
                        ServerDeleteJob {
                            server,
                            id,
                            history_index: Some(index),
                            target,
                            name: pointer.name.clone(),
                            kind: ServerDeleteKind::DropLocalOnly {
                                clear_scope: DurableClearScope::All,
                                needs_note_gone: false,
                                relay_deleted: true,
                                passive_404: false,
                            },
                            fallback_delete_keys: Vec::new(),
                            fallback_upload_tokens: Vec::new(),
                            pre_rejected_keys: Vec::new(),
                            pre_rejected_upload_tokens: Vec::new(),
                            forget_after_delete: false,
                            preserve_waiting_id: false,
                        },
                    )
                    .await;
                }
                return Err(err);
            }
            if self.is_live(vgen) {
                self.wake();
            }
            Ok(())
        } else {
            if self.is_live(vgen) {
                self.requeue_or_detach_server_delete(
                    vgen,
                    peer,
                    ServerDeleteJob {
                        server,
                        id,
                        history_index: Some(index),
                        target,
                        name: pointer.name.clone(),
                        kind: ServerDeleteKind::DropLocalOnly {
                            clear_scope: DurableClearScope::All,
                            needs_note_gone: false,
                            relay_deleted: true,
                            passive_404: false,
                        },
                        fallback_delete_keys: Vec::new(),
                        fallback_upload_tokens: Vec::new(),
                        pre_rejected_keys: Vec::new(),
                        pre_rejected_upload_tokens: Vec::new(),
                        forget_after_delete: true,
                        preserve_waiting_id: false,
                    },
                )
                .await;
            }
            drop_res
        }
    }

    /// Locate the history entry for attachment `id` (checking `hint_index` first, then scanning
    /// history backwards if needed) and mark it `gone = true`, updating `ui.gone` immediately.
    #[cfg(all(test, not(target_arch = "wasm32")))]
    pub(super) async fn note_gone_by_id(
        &self,
        peer: &PublicKey,
        hint_index: Option<u64>,
        id: &[u8; 16],
    ) -> Result<(), String> {
        self.note_gone_by_id_for_gen(peer, hint_index, id, None)
            .await
    }

    pub(super) async fn note_gone_by_id_for_gen(
        &self,
        peer: &PublicKey,
        hint_index: Option<u64>,
        id: &[u8; 16],
        expected_gen: Option<u64>,
    ) -> Result<(), String> {
        self.note_gone_by_id_for_gen_with_wake(peer, hint_index, id, expected_gen, true)
            .await
    }

    pub(super) async fn note_gone_by_id_for_gen_with_wake(
        &self,
        peer: &PublicKey,
        hint_index: Option<u64>,
        id: &[u8; 16],
        expected_gen: Option<u64>,
        wake_on_err: bool,
    ) -> Result<(), String> {
        self.note_gone_by_id_for_gen_with_opts(
            peer,
            hint_index,
            id,
            expected_gen,
            wake_on_err,
            false,
        )
        .await
    }

    pub(super) async fn note_gone_by_id_for_gen_with_opts(
        &self,
        peer: &PublicKey,
        hint_index: Option<u64>,
        id: &[u8; 16],
        expected_gen: Option<u64>,
        wake_on_err: bool,
        clear_durable_delete: bool,
    ) -> Result<(), String> {
        let vgen = self.vault_gen();
        let res = {
            let mut guard = self.lock_inner().await;
            if !self.is_live(vgen) {
                return Err("locked".into());
            }
            let inner = guard.as_mut().ok_or("locked")?;
            let Some(conv_gen) = inner
                .contacts
                .iter()
                .find(|c| c.peer == *peer)
                .map(|c| c.state.conversation_gen)
            else {
                if let Some(expected) = expected_gen {
                    self.uploads.remove_pending_gone(peer, expected, id);
                }
                return Ok(());
            };
            if let Some(expected) = expected_gen
                && conv_gen != expected
            {
                self.uploads.remove_pending_gone(peer, expected, id);
                return Ok(());
            }
            let inner_res = self
                .note_gone_inner_with_clear(vgen, inner, peer, hint_index, id, clear_durable_delete)
                .await;
            (conv_gen, inner_res)
        };
        let (conv_gen, inner_res) = res;
        match inner_res {
            Ok(()) => {
                self.uploads.remove_pending_gone(peer, conv_gen, id);
                Ok(())
            }
            Err(e) => {
                if self.is_live(vgen) {
                    // R20-P2-8 + R21-P2-11: Queue failed `HistoryEntry.gone = true` saves for
                    // retry in `sync()` and exclude the deleted pointer from unread requeue until
                    // storage recovers. Only call `self.wake()` for foreground triggers so a
                    // persistent storage error does not disable background polling backoff.
                    self.uploads
                        .insert_pending_gone(*peer, conv_gen, *id, clear_durable_delete);
                    if wake_on_err {
                        self.wake();
                    }
                }
                Err(e)
            }
        }
    }

    /// Mark attachment `id` durably deleted/gone inside a matching `isolated_contacts` entry at
    /// exact `expected_gen` (`R46-P2-14`): records `ContactState.deleted_attachments`, marks every
    /// matching `HistoryEntry` row `gone = true`, settles any matching undispatched `outbox` row
    /// (marking its outgoing history row `Delivery::Failed` and deleting its `OutgoingRecord`),
    /// and optionally clears durable tag 25 atomically in one vault transaction so later reopening
    /// on a build that supports the isolated session can never dispatch the deleted pointer.
    pub(super) async fn note_gone_isolated_for_gen_with_opts(
        &self,
        peer: &PublicKey,
        hint_index: Option<u64>,
        id: &[u8; 16],
        expected_gen: u64,
        clear_durable_delete: bool,
    ) -> Result<(), String> {
        let vgen = self.vault_gen();
        let mut guard = self.lock_inner().await;
        if !self.is_live(vgen) {
            return Err("locked".into());
        }
        let inner = guard.as_mut().ok_or("locked")?;
        let Some(iso_idx) = inner.isolated_contacts.iter().position(|c| {
            c.peer.as_slice() == peer.as_slice() && c.conversation_gen == expected_gen
        }) else {
            return Ok(());
        };
        // R47-P3-1: Snapshot ONLY the mutated metadata fields (`outbox`, `history_len`,
        // `deleted_attachments`) of `isolated_contacts[iso_idx]` instead of cloning all isolated
        // contacts (avoiding unwiped copies of `last_message`, sessions, and quarantined plaintext).
        let saved_outbox = inner.isolated_contacts[iso_idx].outbox.clone();
        let saved_history_len = inner.isolated_contacts[iso_idx].history_len;
        let saved_deleted_attachments =
            inner.isolated_contacts[iso_idx].deleted_attachments.clone();
        let saved_durable_deletes = inner.state.pending_attachment_deletes.clone();
        let server_now = inner.client.clock().now();
        // R56-P2-3 + R57-P2-10: Capture ANY pre-existing tombstone expiry (including `0`) BEFORE
        // recording `0` so committing `HistoryEntry.gone = true` can never shorten a longer
        // pre-existing tombstone or downgrade an authoritative/retry-widened `0` tombstone to
        // finite.
        let prev_expires: Option<u64> = inner.isolated_contacts[iso_idx]
            .deleted_attachments
            .iter()
            .find(|existing| existing.id.as_slice() == id.as_slice())
            .map(|existing| existing.expires);
        let mut recorded_deleted = super::contact::record_deleted_attachment_in_state(
            &mut inner.isolated_contacts[iso_idx],
            id,
            0,
            server_now,
        );
        let mut to_mark = scopeguard::guard(
            match inner
                .find_all_attachment_entries(peer, hint_index, id)
                .await
            {
                Ok(entries) => entries,
                Err(e) => {
                    let cleared_expiry = super::contact::clear_deleted_attachment_expiry_in_state(
                        &mut inner.isolated_contacts[iso_idx],
                        id,
                    );
                    if recorded_deleted || cleared_expiry {
                        inner.unsaved_state = true;
                        if inner.save_state().await.is_ok() {
                            inner.unsaved_state = false;
                        }
                    }
                    return Err(describe(&e));
                }
            },
            |mut entries| {
                for (_, e) in &mut entries {
                    e.zeroize_secrets();
                }
            },
        );
        if !self.is_live(vgen) {
            inner.isolated_contacts[iso_idx].outbox = saved_outbox;
            inner.isolated_contacts[iso_idx].history_len = saved_history_len;
            inner.isolated_contacts[iso_idx].deleted_attachments = saved_deleted_attachments;
            return Err("locked".into());
        }
        let mut folded_expires: Option<u64> = None;
        for (_, entry) in to_mark.iter() {
            if let Some(Kind::Attachment(ptr)) =
                entry.content.as_ref().and_then(|c| c.kind.as_ref())
            {
                folded_expires = Some(match folded_expires {
                    Some(cur) => super::combine_attachment_expiry(cur, ptr.expires),
                    None => ptr.expires,
                });
            }
        }
        let outgoing_matched_by_idx: std::collections::HashMap<u64, &crate::vault::HistoryEntry> =
            to_mark
                .iter()
                .filter(|(_, entry)| entry.outgoing)
                .map(|(idx, entry)| (*idx, entry))
                .collect();
        // R47-P2-6 + R48-P2-11 + R48-P2-12 + R58-P2-11: Validate each undispatched outbox row
        // individually by position (falling back to digest-verified `HistoryEntry` whenever an
        // unsealed `OutgoingRecord` was overwritten by a colliding sibling), fold both
        // `Outgoing.attachment_expires` and digest-verified unsealed pointer expiry into
        // `folded_expires`, convert unshared kindless outgoing history rows into failed+gone
        // synthetic placeholders, and verify settled row digests before marking history `Failed`.
        type IsolatedOutboxCandidate = (usize, u64, bool, Vec<u8>, Vec<u8>, Option<u64>);
        let candidate_outbox: Vec<IsolatedOutboxCandidate> = inner.isolated_contacts[iso_idx]
            .outbox
            .iter()
            .enumerate()
            .filter(|(_, o)| !o.dispatched && !o.non_attachment && !o.awaits_upload)
            .map(|(pos, o)| {
                (
                    pos,
                    o.history_index,
                    o.sealed,
                    o.attachment_id.clone(),
                    o.content_digest.clone(),
                    o.attachment_expires,
                )
            })
            .collect();
        let mut settled_outbox_positions: std::collections::HashSet<usize> =
            std::collections::HashSet::new();
        let mut settled_outbox_indices: Vec<u64> = Vec::new();
        let mut settled_outbox_digests_by_idx: HashMap<u64, Vec<Vec<u8>>> = HashMap::new();
        let mut cached_unsealed: HashMap<u64, Option<(bool, Vec<u8>, u64)>> = HashMap::new();
        for (o_pos, o_idx, o_sealed, o_att_id, o_digest, o_exp) in candidate_outbox {
            let mut unsealed_ptr_exp: Option<u64> = None;
            let owned = if o_att_id.as_slice() == id.as_slice() {
                if !o_sealed {
                    if let std::collections::hash_map::Entry::Vacant(slot) =
                        cached_unsealed.entry(o_idx)
                    {
                        match inner.vault.outgoing(peer, o_idx).await {
                            _ if !self.is_live(vgen) => {
                                inner.isolated_contacts[iso_idx].outbox = saved_outbox;
                                inner.isolated_contacts[iso_idx].history_len = saved_history_len;
                                inner.isolated_contacts[iso_idx].deleted_attachments =
                                    saved_deleted_attachments;
                                return Err("locked".into());
                            }
                            Ok(rec) => {
                                let digest = crate::vault::content_kind_digest(&rec.content);
                                let kind = crate::vault::ZeroizingKind::from_bytes(&rec.content);
                                let (id_ok, ptr_exp) = match kind.as_ref().and_then(|k| k.as_ref())
                                {
                                    Some(Kind::Attachment(ptr))
                                        if ptr.id.as_slice() == id.as_slice() =>
                                    {
                                        (true, ptr.expires)
                                    }
                                    _ => (false, 0),
                                };
                                slot.insert(Some((id_ok, digest, ptr_exp)));
                            }
                            Err(crate::vault::Error::Corrupt(_)) => {
                                slot.insert(None);
                            }
                            Err(e) => {
                                let cleared_expiry =
                                    super::contact::clear_deleted_attachment_expiry_in_state(
                                        &mut inner.isolated_contacts[iso_idx],
                                        id,
                                    );
                                if recorded_deleted || cleared_expiry {
                                    inner.unsaved_state = true;
                                    if inner.save_state().await.is_ok() {
                                        inner.unsaved_state = false;
                                    }
                                }
                                return Err(describe(&e));
                            }
                        }
                    }
                    if let Some((true, rec_digest, ptr_exp)) =
                        cached_unsealed.get(&o_idx).and_then(|v| v.as_ref())
                        && (o_digest.len() != 32 || rec_digest.as_slice() == o_digest.as_slice())
                    {
                        unsealed_ptr_exp = Some(*ptr_exp);
                    }
                }
                true
            } else if o_att_id.len() != 16 {
                if !o_sealed {
                    if let std::collections::hash_map::Entry::Vacant(slot) =
                        cached_unsealed.entry(o_idx)
                    {
                        match inner.vault.outgoing(peer, o_idx).await {
                            _ if !self.is_live(vgen) => {
                                inner.isolated_contacts[iso_idx].outbox = saved_outbox;
                                inner.isolated_contacts[iso_idx].history_len = saved_history_len;
                                inner.isolated_contacts[iso_idx].deleted_attachments =
                                    saved_deleted_attachments;
                                return Err("locked".into());
                            }
                            Ok(rec) => {
                                let digest = crate::vault::content_kind_digest(&rec.content);
                                let kind = crate::vault::ZeroizingKind::from_bytes(&rec.content);
                                let (id_ok, ptr_exp) = match kind.as_ref().and_then(|k| k.as_ref())
                                {
                                    Some(Kind::Attachment(ptr))
                                        if ptr.id.as_slice() == id.as_slice() =>
                                    {
                                        (true, ptr.expires)
                                    }
                                    _ => (false, 0),
                                };
                                slot.insert(Some((id_ok, digest, ptr_exp)));
                            }
                            Err(crate::vault::Error::Corrupt(_)) => {
                                slot.insert(None);
                            }
                            Err(e) => {
                                let cleared_expiry =
                                    super::contact::clear_deleted_attachment_expiry_in_state(
                                        &mut inner.isolated_contacts[iso_idx],
                                        id,
                                    );
                                if recorded_deleted || cleared_expiry {
                                    inner.unsaved_state = true;
                                    if inner.save_state().await.is_ok() {
                                        inner.unsaved_state = false;
                                    }
                                }
                                return Err(describe(&e));
                            }
                        }
                    }
                    match cached_unsealed.get(&o_idx).and_then(|v| v.as_ref()) {
                        Some((id_ok, rec_digest, ptr_exp))
                            if o_digest.len() != 32
                                || rec_digest.as_slice() == o_digest.as_slice() =>
                        {
                            if *id_ok {
                                unsealed_ptr_exp = Some(*ptr_exp);
                            }
                            *id_ok
                        }
                        _ => outgoing_matched_by_idx
                            .get(&o_idx)
                            .is_some_and(|hist_entry| {
                                o_digest.len() != 32
                                    || hist_entry
                                        .content
                                        .as_ref()
                                        .and_then(|c| c.kind.as_ref())
                                        .is_some_and(|k| {
                                            crate::vault::content_kind_digest_of(k) == o_digest
                                        })
                            }),
                    }
                } else {
                    outgoing_matched_by_idx
                        .get(&o_idx)
                        .is_some_and(|hist_entry| {
                            o_digest.len() != 32
                                || hist_entry
                                    .content
                                    .as_ref()
                                    .and_then(|c| c.kind.as_ref())
                                    .is_some_and(|k| {
                                        crate::vault::content_kind_digest_of(k) == o_digest
                                    })
                        })
                }
            } else {
                false
            };
            if owned {
                settled_outbox_positions.insert(o_pos);
                if !settled_outbox_indices.contains(&o_idx) {
                    settled_outbox_indices.push(o_idx);
                }
                settled_outbox_digests_by_idx
                    .entry(o_idx)
                    .or_default()
                    .push(o_digest);
                if let Some(re) = o_exp {
                    folded_expires = Some(match folded_expires {
                        Some(cur) => super::combine_attachment_expiry(cur, re),
                        None => re,
                    });
                }
                if let Some(pe) = unsealed_ptr_exp {
                    folded_expires = Some(match folded_expires {
                        Some(cur) => super::combine_attachment_expiry(cur, pe),
                        None => pe,
                    });
                }
            }
        }
        // R47-P2-6 + R58-P2-11: For any settled outbox index absent from `to_mark`, inspect disk
        // before committing and convert missing, `Corrupt`, or kindless outgoing `HistoryEntry`
        // rows into a `Delivery::Failed` + `gone: true` synthetic placeholder tombstone when no
        // surviving sibling shares `idx` (never touching an unrelated concrete readable row).
        let to_mark_indices: std::collections::HashSet<u64> =
            to_mark.iter().map(|(idx, _)| *idx).collect();
        let mut extra_tombstones = scopeguard::guard(
            Vec::<(u64, crate::vault::HistoryEntry)>::new(),
            |mut entries| {
                for (_, e) in &mut entries {
                    e.zeroize_secrets();
                }
            },
        );
        for &idx in &settled_outbox_indices {
            if to_mark_indices.contains(&idx) {
                continue;
            }
            // R57-P2-12: Preserve missing/corrupt/kindless history untouched when an unsettled
            // outbox sibling still owns `idx` (matching `drop_passive_404_upload`).
            let has_surviving_sibling = inner.isolated_contacts[iso_idx]
                .outbox
                .iter()
                .enumerate()
                .any(|(pos, o)| o.history_index == idx && !settled_outbox_positions.contains(&pos));
            if has_surviving_sibling {
                continue;
            }
            match inner.vault.entry(peer, idx).await {
                _ if !self.is_live(vgen) => {
                    inner.isolated_contacts[iso_idx].outbox = saved_outbox;
                    inner.isolated_contacts[iso_idx].history_len = saved_history_len;
                    inner.isolated_contacts[iso_idx].deleted_attachments =
                        saved_deleted_attachments;
                    return Err("locked".into());
                }
                Ok(Some(mut existing)) => {
                    if existing.outgoing
                        && existing
                            .content
                            .as_ref()
                            .and_then(|c| c.kind.as_ref())
                            .is_none()
                    {
                        let clock = existing.content.as_ref().map_or(0, |c| c.clock);
                        existing.gone = true;
                        existing.synthetic_attachment_placeholder = true;
                        existing.content = Some(Content {
                            clock,
                            kind: Some(Kind::Attachment(crate::content::AttachmentPointer {
                                id: id.to_vec(),
                                key: Vec::new(),
                                size: 0,
                                name: String::new(),
                                mime: String::new(),
                                expires: 0,
                            })),
                            events: None,
                        });
                        existing.set_delivery(existing.delivery().after(Step::Refused));
                        extra_tombstones.push((idx, existing));
                    } else {
                        let _wipe = crate::vault::ZeroizingHistoryEntry::new(existing);
                    }
                }
                Ok(None) | Err(crate::vault::Error::Corrupt(_)) => {
                    let mut tombstone = crate::vault::HistoryEntry {
                        outgoing: true,
                        at: crate::util::now(),
                        gone: true,
                        synthetic_attachment_placeholder: true,
                        content: Some(Content {
                            clock: 0,
                            kind: Some(Kind::Attachment(crate::content::AttachmentPointer {
                                id: id.to_vec(),
                                key: Vec::new(),
                                size: 0,
                                name: String::new(),
                                mime: String::new(),
                                expires: 0,
                            })),
                            events: None,
                        }),
                        ..crate::vault::HistoryEntry::default()
                    };
                    tombstone.set_delivery(Delivery::Failed);
                    extra_tombstones.push((idx, tombstone));
                }
                Err(e) => {
                    let cleared_expiry = super::contact::clear_deleted_attachment_expiry_in_state(
                        &mut inner.isolated_contacts[iso_idx],
                        id,
                    );
                    if recorded_deleted || cleared_expiry {
                        inner.unsaved_state = true;
                        if inner.save_state().await.is_ok() {
                            inner.unsaved_state = false;
                        }
                    }
                    return Err(describe(&e));
                }
            }
        }
        let surviving_sibling_at = |inner: &Inner<V>, idx: u64| {
            inner.isolated_contacts[iso_idx]
                .outbox
                .iter()
                .enumerate()
                .any(|(pos, o)| o.history_index == idx && !settled_outbox_positions.contains(&pos))
        };
        let mut to_save = scopeguard::guard(
            Vec::<(u64, crate::vault::HistoryEntry)>::new(),
            |mut entries| {
                for (_, e) in &mut entries {
                    e.zeroize_secrets();
                }
            },
        );
        for (index, mut entry) in std::mem::take(&mut *to_mark) {
            let mark_failed = if entry.outgoing
                && let Some(digests) = settled_outbox_digests_by_idx.get(&index)
            {
                let entry_digest = entry
                    .content
                    .as_ref()
                    .and_then(|c| c.kind.as_ref())
                    .map(crate::vault::content_kind_digest_of);
                let matches_32b = digests.iter().any(|d| {
                    d.len() == 32 && entry_digest.as_deref().is_some_and(|ed| ed == d.as_slice())
                });
                let has_legacy_undigested = digests.iter().any(|d| d.len() != 32);
                matches_32b || (has_legacy_undigested && !surviving_sibling_at(inner, index))
            } else {
                false
            };
            if !entry.gone || (mark_failed && entry.delivery() != Delivery::Failed) {
                entry.gone = true;
                if mark_failed {
                    entry.set_delivery(entry.delivery().after(Step::Refused));
                }
                to_save.push((index, entry));
            } else {
                entry.zeroize_secrets();
            }
        }
        if !settled_outbox_positions.is_empty() {
            let mut pos = 0usize;
            inner.isolated_contacts[iso_idx].outbox.retain(|_| {
                let keep = !settled_outbox_positions.contains(&pos);
                pos += 1;
                keep
            });
        }
        let outbox_deletes: Vec<(PublicKey, u64, Option<crate::vault::OutgoingRecord>)> =
            settled_outbox_indices
                .iter()
                .filter(|&&idx| {
                    !inner.isolated_contacts[iso_idx]
                        .outbox
                        .iter()
                        .any(|o| o.history_index == idx)
                })
                .map(|&idx| (*peer, idx, None))
                .collect();
        for (idx, tombstone) in std::mem::take(&mut *extra_tombstones) {
            folded_expires = Some(0);
            inner.isolated_contacts[iso_idx].history_len = inner.isolated_contacts[iso_idx]
                .history_len
                .max(idx.saturating_add(1));
            to_save.push((idx, tombstone));
        }
        let final_expires = match (folded_expires, prev_expires) {
            (Some(f), Some(prev)) => super::combine_attachment_expiry(f, prev),
            (Some(f), None) => f,
            (None, Some(prev)) => prev,
            (None, None) => 0,
        };
        if final_expires > 0 {
            if super::contact::record_deleted_attachment_in_state(
                &mut inner.isolated_contacts[iso_idx],
                id,
                final_expires,
                server_now,
            ) {
                recorded_deleted = true;
            }
        } else if folded_expires == Some(0)
            && super::contact::clear_deleted_attachment_expiry_in_state(
                &mut inner.isolated_contacts[iso_idx],
                id,
            )
        {
            recorded_deleted = true;
        }
        let matches_peer_durable = |d: &crate::vault::PendingAttachmentDelete| {
            !d.forget_only
                && d.id.as_slice() == id.as_slice()
                && (d.peer.len() != 32 || d.peer.as_slice() == peer.as_slice())
        };
        let had_durable_delete = clear_durable_delete
            && inner
                .state
                .pending_attachment_deletes
                .iter()
                .any(matches_peer_durable);
        if had_durable_delete {
            for d in &mut inner.state.pending_attachment_deletes {
                if matches_peer_durable(d) {
                    d.zeroize_secrets();
                }
            }
            inner
                .state
                .pending_attachment_deletes
                .retain(|d| !matches_peer_durable(d));
        }
        // R49-P2-8: Persist whenever `settled_outbox_positions` mutated `iso.outbox` even if a
        // colliding sibling suppressed `outbox_deletes` and `to_save`/`recorded_deleted`/
        // `had_durable_delete` are all empty/false.
        if !to_save.is_empty()
            || !outbox_deletes.is_empty()
            || !settled_outbox_positions.is_empty()
            || recorded_deleted
            || had_durable_delete
        {
            let save_res = if to_save.is_empty() && outbox_deletes.is_empty() {
                inner.save_state().await
            } else {
                let save_records = scopeguard::guard(records(peer, &to_save), |mut rs| {
                    for (_, _, e) in &mut rs {
                        e.zeroize_secrets();
                    }
                });
                inner.save_with(&save_records, &outbox_deletes).await
            };
            if let Err(e) = save_res {
                // R47-P2-6: Mirror `note_gone_inner_with_clear` on `save_with` failure — roll back
                // outbox/history_len/tag-25 changes, RETAIN an unexpirable (`expires = 0`)
                // `deleted_attachments` tombstone in `isolated_contacts[iso_idx]`, mark
                // `unsaved_state = true`, and attempt `save_state()` so reload still recognizes
                // durable delete intent.
                inner.isolated_contacts[iso_idx].outbox = saved_outbox;
                inner.isolated_contacts[iso_idx].history_len = saved_history_len;
                inner.state.pending_attachment_deletes = saved_durable_deletes;
                super::contact::clear_deleted_attachment_expiry_in_state(
                    &mut inner.isolated_contacts[iso_idx],
                    id,
                );
                inner.unsaved_state = true;
                if inner.save_state().await.is_ok() {
                    inner.unsaved_state = false;
                }
                return Err(describe(&e));
            }
        }
        Ok(())
    }

    /// Retry one `pending_gone` entry inside `sync()`, evaluating ALL tag-25 clear preconditions
    /// (explicit authorization from a confirmed delete + no running/active/pending delete + no
    /// surviving upload checkpoint) atomically under the held `Engine::inner` guard (`R45-P2-10`).
    pub(super) async fn retry_pending_gone(
        &self,
        peer: &PublicKey,
        expected_gen: u64,
        id: &[u8; 16],
        clear_durable_authorized: bool,
    ) -> Result<(), String> {
        let vgen = self.vault_gen();
        let res = {
            let mut guard = self.lock_inner().await;
            if !self.is_live(vgen) {
                return Err("locked".into());
            }
            let inner = guard.as_mut().ok_or("locked")?;
            let Some(conv_gen) = inner
                .contacts
                .iter()
                .find(|c| c.peer == *peer)
                .map(|c| c.state.conversation_gen)
            else {
                self.uploads.remove_pending_gone(peer, expected_gen, id);
                return Ok(());
            };
            if conv_gen != expected_gen {
                self.uploads.remove_pending_gone(peer, expected_gen, id);
                return Ok(());
            }
            let can_clear_durable = clear_durable_authorized
                && !self.uploads.is_running(id)
                && !self.uploads.is_server_delete_active(id)
                && !self.uploads.has_pending_server_delete(peer, id)
                && !inner
                    .vault
                    .tracked_upload_checkpoints(Some(peer))
                    .iter()
                    .any(|cp| cp.id.as_slice() == id.as_slice());
            let inner_res = self
                .note_gone_inner_with_clear(vgen, inner, peer, None, id, can_clear_durable)
                .await;
            (conv_gen, inner_res)
        };
        let (conv_gen, inner_res) = res;
        match inner_res {
            Ok(()) => {
                self.uploads.remove_pending_gone(peer, conv_gen, id);
                Ok(())
            }
            Err(e) => {
                if self.is_live(vgen) {
                    self.uploads.insert_pending_gone(
                        *peer,
                        conv_gen,
                        *id,
                        clear_durable_authorized,
                    );
                }
                Err(e)
            }
        }
    }

    #[cfg(all(test, not(target_arch = "wasm32")))]
    pub(super) async fn note_gone_inner(
        &self,
        vgen: u64,
        inner: &mut Inner<V>,
        peer: &PublicKey,
        hint_index: Option<u64>,
        id: &[u8; 16],
    ) -> Result<(), String> {
        self.note_gone_inner_with_clear(vgen, inner, peer, hint_index, id, false)
            .await
    }

    pub(super) async fn note_gone_inner_with_clear(
        &self,
        vgen: u64,
        inner: &mut Inner<V>,
        peer: &PublicKey,
        hint_index: Option<u64>,
        id: &[u8; 16],
        clear_durable_delete: bool,
    ) -> Result<(), String> {
        // R21-P2-10 + R21-P3-3 + R22-P2-10 + R23-P2-3: Record `id` in
        // `ContactState.deleted_attachments` FIRST (before `find_all_attachment_entries`) using
        // `server_now` from `ServerClock`, with `expires = 0` (unexpirable) until every matching
        // `HistoryEntry.gone = true` is confirmed persisted.
        let server_now = inner.client.clock().now();
        // R56-P2-3 + R57-P2-10: Capture ANY pre-existing tombstone expiry (including `0`) BEFORE
        // recording `0` so committing `HistoryEntry.gone = true` never shortens a longer
        // pre-existing tombstone or downgrades an authoritative/retry-widened `0` tombstone to
        // finite.
        let prev_expires: Option<u64> = inner.contact(peer).and_then(|contact| {
            contact
                .state
                .deleted_attachments
                .iter()
                .find(|existing| existing.id.as_slice() == id.as_slice())
                .map(|existing| existing.expires)
        });
        let mut recorded_deleted = inner
            .contact(peer)
            .is_some_and(|contact| contact.record_deleted_attachment(id, 0, server_now));
        // R19-P2-3 + R20-P3-2: Locate EVERY history entry carrying attachment `id` (both the
        // original outgoing message and any reflected incoming echo(es)) so deleting from either
        // direction marks all matching rows `gone = true` atomically in one save.
        let mut to_mark = scopeguard::guard(
            match inner
                .find_all_attachment_entries(peer, hint_index, id)
                .await
            {
                Ok(entries) => entries,
                Err(e) => {
                    // R24-P2-3: Always persist `expires = 0` when clearing an existing non-zero
                    // tombstone expiry even if `record_deleted_attachment(id, 0, server_now)`
                    // returned `false` because `id` was already present.
                    let cleared_expiry = inner
                        .contact(peer)
                        .is_some_and(|contact| contact.clear_deleted_attachment_expiry(id));
                    if recorded_deleted || cleared_expiry {
                        inner.unsaved_state = true;
                        if inner.save_state().await.is_ok() {
                            inner.unsaved_state = false;
                        }
                    }
                    return Err(describe(&e));
                }
            },
            |mut entries| {
                for (_, e) in &mut entries {
                    e.zeroize_secrets();
                }
            },
        );
        if !self.is_live(vgen) {
            return Err("locked".into());
        }
        let mut folded_expires: Option<u64> = None;
        for (_, entry) in to_mark.iter() {
            if let Some(Kind::Attachment(ptr)) =
                entry.content.as_ref().and_then(|c| c.kind.as_ref())
            {
                folded_expires = Some(match folded_expires {
                    Some(cur) => super::combine_attachment_expiry(cur, ptr.expires),
                    None => ptr.expires,
                });
            }
        }
        let final_expires = match (folded_expires, prev_expires) {
            (Some(f), Some(prev)) => super::combine_attachment_expiry(f, prev),
            (Some(f), None) => f,
            (None, Some(prev)) => prev,
            (None, None) => 0,
        };
        let matches_peer_durable = |d: &crate::vault::PendingAttachmentDelete| {
            !d.forget_only
                && d.id.as_slice() == id.as_slice()
                && (d.peer.len() != 32 || d.peer.as_slice() == peer.as_slice())
        };
        if to_mark.is_empty() {
            let had_durable_delete = clear_durable_delete
                && inner
                    .state
                    .pending_attachment_deletes
                    .iter()
                    .any(matches_peer_durable);
            let saved_durable_deletes = if had_durable_delete {
                let prev = inner.state.pending_attachment_deletes.clone();
                for d in &mut inner.state.pending_attachment_deletes {
                    if matches_peer_durable(d) {
                        d.zeroize_secrets();
                    }
                }
                inner
                    .state
                    .pending_attachment_deletes
                    .retain(|d| !matches_peer_durable(d));
                Some(prev)
            } else {
                None
            };
            if (recorded_deleted || had_durable_delete)
                && let Err(e) = inner.save_state().await
            {
                if let Some(prev) = saved_durable_deletes {
                    inner.state.pending_attachment_deletes = prev;
                }
                inner.unsaved_state = true;
                return Err(describe(&e));
            }
            return Ok(());
        }
        let marked_indices: Vec<u64> = to_mark.iter().map(|(index, _)| *index).collect();
        let mut to_save = scopeguard::guard(
            Vec::<(u64, crate::vault::HistoryEntry)>::new(),
            |mut entries| {
                for (_, e) in &mut entries {
                    e.zeroize_secrets();
                }
            },
        );
        for (index, mut entry) in std::mem::take(&mut *to_mark) {
            if !entry.gone {
                entry.gone = true;
                to_save.push((index, entry));
            } else {
                entry.zeroize_secrets();
            }
        }
        if final_expires > 0 {
            if inner.contact(peer).is_some_and(|contact| {
                contact.record_deleted_attachment(id, final_expires, server_now)
            }) {
                recorded_deleted = true;
            }
        } else if folded_expires == Some(0)
            && inner
                .contact(peer)
                .is_some_and(|contact| contact.clear_deleted_attachment_expiry(id))
        {
            recorded_deleted = true;
        }
        // R38-P2-4 + R42-P2-1 + R42-P3-4: Clear durable `pending_attachment_deletes` for
        // `(peer, id)` in the same atomic vault commit ONLY when the caller explicitly authorized
        // clearing (i.e. local upload drop already committed or is unnecessary).
        let had_durable_delete = clear_durable_delete
            && inner
                .state
                .pending_attachment_deletes
                .iter()
                .any(matches_peer_durable);
        let saved_durable_deletes = if had_durable_delete {
            let prev = inner.state.pending_attachment_deletes.clone();
            for d in &mut inner.state.pending_attachment_deletes {
                if matches_peer_durable(d) {
                    d.zeroize_secrets();
                }
            }
            inner
                .state
                .pending_attachment_deletes
                .retain(|d| !matches_peer_durable(d));
            Some(prev)
        } else {
            None
        };
        // R20-P2-8 + R23-P2-3: Persist `gone = true` durably BEFORE flipping `self.ui.gone` so a
        // transient storage error never hides the delete control while leaving `gone = false` on
        // disk. If saving `HistoryEntry` fails, revert the tombstone's `expires` to `0`
        // (unexpirable) before persisting `AppState` so post-expiry pruning can never drop the
        // tombstone while `HistoryEntry.gone` is still `false`.
        if !to_save.is_empty() {
            let save_res = {
                let save_records = scopeguard::guard(records(peer, &to_save), |mut rs| {
                    for (_, _, e) in &mut rs {
                        e.zeroize_secrets();
                    }
                });
                inner.save(&save_records).await
            };
            if let Err(e) = save_res {
                if let Some(prev) = saved_durable_deletes {
                    inner.state.pending_attachment_deletes = prev;
                }
                if let Some(contact) = inner.contact(peer) {
                    contact.clear_deleted_attachment_expiry(id);
                }
                inner.unsaved_state = true;
                if inner.save_state().await.is_ok() {
                    inner.unsaved_state = false;
                }
                return Err(describe(&e));
            }
            if !self.is_live(vgen) {
                return Err("locked".into());
            }
        } else if recorded_deleted || had_durable_delete {
            if let Err(e) = inner.save_state().await {
                if let Some(prev) = saved_durable_deletes {
                    inner.state.pending_attachment_deletes = prev;
                }
                inner.unsaved_state = true;
                return Err(describe(&e));
            }
            if !self.is_live(vgen) {
                return Err("locked".into());
            }
        }
        self.ui.gone.update(|gone| {
            for index in &marked_indices {
                gone.insert((*peer, *index));
            }
        });
        if !to_save.is_empty() {
            self.show_changes(inner, peer, &to_save);
        }
        Ok(())
    }

    /// Upload the chunks of `pending` from `uploaded` on, encrypting any already-verified resumed
    /// chunk directly from `verified_chunks` and reading newer chunks from `file` in turn, unless
    /// the upload is cancelled. Returns whether the server still has the attachment: one deleted
    /// meanwhile, e.g. by the peer, is not found.
    #[allow(clippy::too_many_arguments)]
    #[cfg(test)]
    pub(super) async fn upload_chunks(
        &self,
        peer: &PublicKey,
        pending: &mut PendingUpload,
        upload: &Upload,
        file: &ChunkSource,
        hasher: Sha256,
        verified_chunks: HashMap<u32, Zeroizing<Vec<u8>>>,
        background: bool,
    ) -> Result<bool, String> {
        let (res, post_stop) = self
            .upload_chunks_with_mode(
                peer,
                pending,
                upload,
                file,
                hasher,
                verified_chunks,
                background,
                false,
                None,
            )
            .await;
        if let PostUploadStop::PauseForSignIn { ask_sign_in_bg, .. } = post_stop
            && !self.is_cancelled_for_peer(peer, upload.id())
        {
            self.uploads.mark_paused_for_sign_in(*peer, *upload.id());
            self.uploads.set_waiting_uploads_wait_sign_in(true);
            self.ask_sign_in_for(ask_sign_in_bg);
        }
        res
    }

    #[allow(clippy::too_many_arguments)]
    async fn upload_chunks_with_mode(
        &self,
        peer: &PublicKey,
        pending: &mut PendingUpload,
        upload: &Upload,
        file: &ChunkSource,
        mut hasher: Sha256,
        mut verified_chunks: HashMap<u32, Zeroizing<Vec<u8>>>,
        background: bool,
        was_paused_for_sign_in: bool,
        mut probe: Option<futures_channel::oneshot::Sender<AuthProbe>>,
    ) -> (Result<bool, String>, PostUploadStop) {
        let vgen = self.vault_gen();
        let lock_gen = crate::glue::lock_generation();
        let (server, expected_conv_gen) = {
            let guard = self.lock_inner().await;
            if !self.is_live(vgen) {
                return (Ok(true), PostUploadStop::None);
            }
            let Some(inner) = guard.as_ref() else {
                return (Err("locked".into()), PostUploadStop::None);
            };
            let Some(conv_gen) = inner
                .contacts
                .iter()
                .find(|c| c.peer == *peer)
                .map(|c| c.state.conversation_gen)
            else {
                return (Ok(true), PostUploadStop::None);
            };
            (inner.server.clone(), conv_gen)
        };
        let signs_in_here = same_server(&server, &origin());
        // Each chunk shows how far it got as it goes: the bytes before it, and its share of what
        // its request sent.
        let before = Rc::new(Cell::new(0));
        let progress: Progress = {
            let (ui, before, peer_key, id, size) =
                (self.ui, before.clone(), *peer, *upload.id(), pending.size);
            Rc::new(move |sent, total| {
                if crate::glue::lock_released() || crate::glue::lock_generation() != lock_gen {
                    return;
                }
                let chunk = (size - before.get()).min(CHUNK_SIZE as u64);
                let done = before.get() + chunk * sent / total.max(1);
                ui.uploads.update(|uploads| {
                    if let Some(upload) = uploads
                        .iter_mut()
                        .find(|upload| upload.peer == peer_key && upload.id == id)
                    {
                        upload.done = done;
                    }
                });
            })
        };
        let attachments = Fetch::reporting_without_refused_hook(&server, progress);
        for index in pending.uploaded..upload.chunks() {
            if !self.is_live(vgen) || self.is_cancelled_for_peer(peer, upload.id()) {
                return (Ok(true), PostUploadStop::None);
            }
            before.set((u64::from(index) * CHUNK_SIZE as u64).min(pending.size));
            self.show_upload(peer, pending, UploadState::Running);
            // Never re-read an already-verified resumed chunk (`pending.uploaded..pending.encrypted`)
            // from the live `File` handle, eliminating the AES-GCM nonce-reuse TOCTOU window.
            let plaintext = if let Some(verified) = verified_chunks.remove(&index) {
                verified
            } else {
                // R30-P2-1: Evict the cached handle on read or length failure so clicking Resume
                // opens `<input type="file">` rather than looping on a broken/mutated `File`.
                let raw = match read_chunk(file, index, pending.size).await {
                    Ok(bytes) => bytes,
                    Err(e) => {
                        self.uploads.remove_attachment_files(peer, upload.id());
                        return (Err(e), PostUploadStop::None);
                    }
                };
                let Some(expected_len) = expected_chunk_len(pending.size, index, upload.chunks())
                else {
                    return (
                        Err(format!("the upload of {} is corrupt", pending.name)),
                        PostUploadStop::None,
                    );
                };
                if raw.len() != expected_len {
                    self.uploads.remove_attachment_files(peer, upload.id());
                    return (
                        Err(format!("that is not {}, or it changed", pending.name)),
                        PostUploadStop::None,
                    );
                }
                raw
            };
            if !self.is_live(vgen) {
                return (Ok(true), PostUploadStop::None);
            }
            // Kept before the chunk is encrypted: from then on, the file must not change there.
            if index >= pending.encrypted {
                hasher.update(plaintext.as_slice());
                pending.encrypted = index + 1;
                pending.prefix_hash = hasher.clone().finalize().to_vec();
                pending.sealed_chunk_hash = Sha256::digest(plaintext.as_slice()).to_vec();
            }
            pending.uploaded = index;
            if let Err(e) = self
                .save_upload_for_gen(peer, pending, Some(expected_conv_gen))
                .await
            {
                // R33-P2-4 + R34-P2-2 + R34-P3-1 + R37-P2-1: Defer re-queuing sign-in-paused
                // uploads until `run_upload_with_mode` releases `running_guard`, without calling
                // `self.wake()` during background auto-resume so persistent IDB write outages keep
                // polling backoff instead of busy-looping.
                let post_stop = if was_paused_for_sign_in
                    && self.is_live(vgen)
                    && !self.is_cancelled_for_peer(peer, upload.id())
                    && self.has_file(peer, upload.id())
                {
                    PostUploadStop::RetryPausedForSignIn { wake: !background }
                } else {
                    PostUploadStop::None
                };
                return (Err(e), post_stop);
            }
            let chunk = match upload.try_encrypt(index, plaintext.as_slice()) {
                Ok(chunk) => chunk,
                Err(e) => return (Err(describe(&e)), PostUploadStop::None),
            };
            match self
                .put_chunk(
                    peer,
                    pending,
                    &attachments,
                    upload,
                    index,
                    &chunk,
                    expected_conv_gen,
                    signs_in_here,
                    background,
                    &mut probe,
                )
                .await
            {
                Ok(true) => {}
                Ok(false) => return (Ok(false), PostUploadStop::None),
                Err((e, post_stop)) => return (Err(e), post_stop),
            }
            if !self.is_live(vgen) || self.is_cancelled_for_peer(peer, upload.id()) {
                if self.is_cancelled(upload.id()) {
                    self.uploads.clear_server_completed(upload.id());
                }
                return (Ok(true), PostUploadStop::None);
            }
            pending.uploaded = index + 1;
            let is_final = pending.uploaded >= upload.chunks();
            if is_final {
                // R20-P2-4: The server now holds every chunk of this attachment. Record completion
                // immediately so a subsequent local cache-write or `forget_upload` storage error
                // never lets `delete_inner` cancel an already-complete attachment for the peer.
                self.uploads.mark_server_completed(*peer, *upload.id());
            }
            match self
                .keep_chunk_for_gen(peer, upload.id(), index, &chunk, Some(expected_conv_gen))
                .await
            {
                Ok(_) => {}
                Err(e) if is_final => {
                    // Persist `uploaded == chunks` best-effort so completion also survives reload
                    // if `forget_upload` fails next; local sender caching is strictly optional once
                    // every chunk is on the server.
                    let _ = self
                        .save_upload_for_gen(peer, pending, Some(expected_conv_gen))
                        .await;
                    if self.is_live(vgen) {
                        self.ui.log(format!(
                            "uploaded {} to server, but local chunk cache write failed: {e}",
                            pending.name
                        ));
                    }
                }
                Err(e) => {
                    let _ = self
                        .save_upload_for_gen(peer, pending, Some(expected_conv_gen))
                        .await;
                    let post_stop = if was_paused_for_sign_in
                        && self.is_live(vgen)
                        && !self.is_cancelled_for_peer(peer, upload.id())
                        && self.has_file(peer, upload.id())
                    {
                        PostUploadStop::RetryPausedForSignIn { wake: !background }
                    } else {
                        PostUploadStop::None
                    };
                    return (Err(e), post_stop);
                }
            }
        }
        (Ok(true), PostUploadStop::None)
    }

    /// Upload chunk `index` of `upload`, trying again while the server cannot be reached, unless
    /// the upload is cancelled meanwhile. Returns whether the server still has the attachment.
    #[allow(clippy::too_many_arguments)]
    async fn put_chunk(
        &self,
        peer: &PublicKey,
        pending: &PendingUpload,
        attachments: &Connect,
        upload: &Upload,
        index: u32,
        chunk: &[u8],
        expected_conv_gen: u64,
        signs_in_here: bool,
        background: bool,
        probe: &mut Option<futures_channel::oneshot::Sender<AuthProbe>>,
    ) -> Result<bool, (String, PostUploadStop)> {
        let vgen = self.vault_gen();
        let mut wait = RETRY_MIN;
        let mut retried_after_auth = false;
        loop {
            if !self.is_live(vgen) || self.is_cancelled_for_peer(peer, upload.id()) {
                return Ok(true);
            }
            let auth_epoch = self.startup.origin_auth_epoch();
            match upload.put(attachments, index, chunk).await {
                Ok(()) => {
                    // R26-P2-1 + R27-P2-3 + R32-P2-4 + R34-P2-6: Authenticated `PutChunk`
                    // succeeded; unblock any remaining paused uploads immediately, clear this
                    // upload's mid-transfer sign-in pause and latched origin waits, and release
                    // non-`awaits_upload` `ui.held` rows.
                    if let Some(tx) = probe.take() {
                        let _ = tx.send(AuthProbe::Proven);
                    }
                    self.uploads.clear_paused_for_sign_in(peer, upload.id());
                    if signs_in_here {
                        self.on_origin_auth_proven_async(vgen).await;
                    }
                    return Ok(true);
                }
                Err(e) if e.kind() == ErrorKind::NotFound => {
                    if let Some(tx) = probe.take() {
                        let _ = tx.send(AuthProbe::Continue);
                    }
                    if signs_in_here && e.is_server_refusal() {
                        self.on_origin_auth_proven_async(vgen).await;
                    }
                    return Ok(false);
                }
                Err(e) if e.kind() == ErrorKind::Server => {
                    // R34-P2-6: Release the batch probe BEFORE entering retry backoff so one
                    // retrying attachment never starves unrelated paused uploads after sign-in.
                    if let Some(tx) = probe.take() {
                        let _ = tx.send(AuthProbe::Continue);
                    }
                    if !self.is_live(vgen) || self.is_cancelled_for_peer(peer, upload.id()) {
                        return Ok(true);
                    }
                    self.show_upload(peer, pending, UploadState::Retrying);
                    sleep(wait).await;
                    wait = (wait * 2).min(RETRY_MAX);
                    if !self.is_live(vgen) || self.is_cancelled_for_peer(peer, upload.id()) {
                        return Ok(true);
                    }
                }
                Err(e) if e.kind() == ErrorKind::SignInRequired => {
                    // R35-P2-9: If same-origin sign-in / auth succeeded while this pre-cookie
                    // `PutChunk` was in flight, retry once immediately instead of latching a
                    // sign-in wait or re-opening `Dialog::SignIn`.
                    if signs_in_here
                        && !retried_after_auth
                        && self.is_live(vgen)
                        && !self.is_cancelled_for_peer(peer, upload.id())
                        && self.startup.origin_auth_epoch() != auth_epoch
                    {
                        retried_after_auth = true;
                        continue;
                    }
                    // R23-P2-1 + R27-P2-4 + R34-P2-2 + R35-P2-9 + R35-P3-1: Open `Dialog::SignIn`
                    // ONLY when the vault is live, the upload is not cancelled, the server matches
                    // this origin, the contact still exists at `expected_conv_gen`, AND origin
                    // auth has not advanced since the RPC started; defer `mark_paused_for_sign_in`
                    // until `run_upload_with_mode` releases `running_guard`.
                    let mut post_stop = PostUploadStop::None;
                    if signs_in_here
                        && self.is_live(vgen)
                        && !self.is_cancelled_for_peer(peer, upload.id())
                    {
                        let still_active = {
                            let guard = self.lock_inner().await;
                            self.is_live(vgen)
                                && !self.is_cancelled_for_peer(peer, upload.id())
                                && guard.as_ref().is_some_and(|inner| {
                                    self.may_keep_for_gen(
                                        inner,
                                        peer,
                                        upload.id(),
                                        Some(expected_conv_gen),
                                    )
                                })
                        };
                        if still_active
                            && self.is_live(vgen)
                            && !self.is_cancelled_for_peer(peer, upload.id())
                        {
                            if self.startup.origin_auth_epoch() != auth_epoch {
                                if !retried_after_auth {
                                    retried_after_auth = true;
                                    continue;
                                }
                                post_stop = PostUploadStop::RetryPausedForSignIn { wake: true };
                            } else {
                                if self.has_file(peer, upload.id()) {
                                    self.uploads.set_waiting_uploads_wait_sign_in(true);
                                }
                                if let Some(tx) = probe.take() {
                                    let _ = tx.send(AuthProbe::SignInRequired);
                                }
                                post_stop = PostUploadStop::PauseForSignIn {
                                    ask_sign_in_bg: background,
                                    auth_epoch,
                                };
                            }
                        }
                    }
                    if let Some(tx) = probe.take() {
                        let _ = tx.send(AuthProbe::Continue);
                    }
                    return Err((describe(&e), post_stop));
                }
                Err(e) => {
                    if let Some(tx) = probe.take() {
                        let _ = tx.send(AuthProbe::Continue);
                    }
                    if signs_in_here && e.is_server_refusal() {
                        self.on_origin_auth_proven_async(vgen).await;
                    }
                    return Err((describe(&e), PostUploadStop::None));
                }
            }
        }
    }

    /// Keep `pending`, of the chat with `peer`, in the vault, unless it was cancelled or its chat
    /// deleted meanwhile (optionally pinned to `expected_gen`), which forgot it: it must not come
    /// back.
    pub(super) async fn save_upload_for_gen(
        &self,
        peer: &PublicKey,
        pending: &PendingUpload,
        expected_gen: Option<u64>,
    ) -> Result<(), String> {
        let guard = self.lock_inner().await;
        let inner = guard.as_ref().ok_or("locked")?;
        if !self.may_keep_for_gen(inner, peer, &pending.id, expected_gen) {
            return Err(format!("the upload of {} was cancelled", pending.name));
        }
        if expected_gen.is_some()
            && inner
                .contacts
                .iter()
                .find(|c| c.peer == *peer)
                .is_some_and(|c| c.state.request || c.state.quarantined)
        {
            return Err("chat changed; please retry.".into());
        }
        inner
            .vault
            .save_upload(peer, pending)
            .await
            .map_err(|e| describe(&e))
    }

    /// Whether the vault may keep what goes with the attachment `id`, in the chat with `peer`:
    /// its upload was not cancelled, and the chat is still there (optionally pinned to
    /// `expected_gen`). Asked under the lock, which cancelling and deleting take to forget them,
    /// so that nothing is kept after.
    pub(super) fn may_keep(&self, inner: &Inner<V>, peer: &PublicKey, id: &[u8]) -> bool {
        self.may_keep_for_gen(inner, peer, id, None)
    }

    pub(super) fn may_keep_for_gen(
        &self,
        inner: &Inner<V>,
        peer: &PublicKey,
        id: &[u8],
        expected_gen: Option<u64>,
    ) -> bool {
        let cancelled =
            <[u8; 16]>::try_from(id).is_ok_and(|id| self.is_cancelled_for_peer(peer, &id));
        !cancelled
            && inner.contacts.iter().any(|contact| {
                contact.peer == *peer
                    && expected_gen.is_none_or(|want| contact.state.conversation_gen == want)
            })
    }

    /// Show the upload `pending`, to `peer`, as in `state`.
    pub(super) fn show_upload(
        &self,
        peer: &PublicKey,
        pending: &PendingUpload,
        state: UploadState,
    ) {
        if self.shutting_down.get() || crate::glue::lock_released() {
            return;
        }
        let Ok(id) = <[u8; 16]>::try_from(pending.id.as_slice()) else {
            return;
        };
        if self.is_cancelled_for_peer(peer, &id) {
            return;
        }
        let view = UploadView {
            peer: *peer,
            id,
            waiting_history_index: (!pending.has_started_state()).then_some(pending.history_index),
            name: pending.name.clone(),
            done: (u64::from(pending.uploaded) * CHUNK_SIZE as u64).min(pending.size),
            size: pending.size,
            state,
        };
        self.ui.uploads.update(|uploads| {
            match uploads
                .iter_mut()
                .find(|upload| upload.peer == view.peer && upload.id == view.id)
            {
                Some(upload) => *upload = view,
                None => uploads.push(view),
            }
        });
    }

    /// Open the attachment `pointer`, in the chat with `peer`, in the viewer, from the chunks
    /// kept here, or else from the server, keeping them from then on. The viewer shows how far
    /// it got meanwhile, and closing it stops it. Once one of the peer's, sent in its message
    /// at `clock`, is downloaded whole, the peer is told.
    pub async fn open_attachment(
        &self,
        token: u64,
        peer: PublicKey,
        index: u64,
        pointer: AttachmentPointer,
        clock: u64,
    ) -> Result<(), String> {
        let vgen = self.vault_gen();
        if !self.is_live(vgen) {
            return Ok(());
        }
        // A message of this client's whose upload has not started yet (waiting for sign-in,
        // waiting for file selection after reload, or cancelled/failed before upload, `R32-P3-6`,
        // `R33-P3-2`).
        if pointer.id.is_empty() {
            let waiting_card = self.ui.uploads.with_untracked(|uploads| {
                uploads
                    .iter()
                    .find(|u| u.peer == peer && u.waiting_history_index == Some(index))
                    .map(|u| u.state.clone())
            });
            match waiting_card {
                Some(UploadState::Paused(reason))
                    if !reason.contains("sign in") && !reason.contains("sign-in") =>
                {
                    return Err(format!("{} cannot be opened yet: {reason}.", pointer.name));
                }
                Some(_) => {
                    return Err(format!(
                        "{} goes once you sign in to the server.",
                        pointer.name
                    ));
                }
                None => {
                    // R33-P3-2: No active waiting upload card exists — check whether the
                    // placeholder was cancelled/failed so we never falsely promise delivery after
                    // sign-in.
                    let still_awaited = {
                        let guard = self.lock_inner().await;
                        guard.as_ref().is_some_and(|inner| {
                            inner.contacts.iter().any(|c| {
                                c.peer == peer
                                    && c.state
                                        .outbox
                                        .iter()
                                        .any(|o| o.history_index == index && o.awaits_upload)
                            })
                        })
                    };
                    if still_awaited {
                        return Err(format!(
                            "{} goes once you sign in to the server.",
                            pointer.name
                        ));
                    }
                    return Err(format!("{} was never uploaded.", pointer.name));
                }
            }
        }
        let Ok(id) = <[u8; 16]>::try_from(pointer.id.as_slice()) else {
            return Err("the attachment is malformed".to_string());
        };
        self.ui.opening.set(Some(Opening {
            token,
            peer,
            id,
            name: pointer.name.clone(),
            size: pointer.size,
            done: 0,
            waiting: false,
        }));
        let fetched = self
            .fetch_attachment(peer, index, &id, pointer, clock, Waiter::Viewer(token))
            .await;
        if !self.is_live(vgen) {
            return Ok(());
        }
        if let Err(FetchError::NotFound {
            conversation_gen, ..
        }) = &fetched
        {
            let _ = self
                .note_gone_by_id_for_gen(&peer, Some(index), &id, *conversation_gen)
                .await;
        }
        let opened = self
            .told_downloaded(
                peer,
                index,
                clock,
                fetched.map_err(FetchError::into_message),
            )
            .await;
        // Unless the viewer closed, navigated away, tore down on `pagehide`, or started another
        // request (even for the same attachment ID) meanwhile.
        if !self.is_live(vgen) || !self.opening(token, &id) {
            return Ok(());
        }
        match opened {
            Ok(Some(attachment)) => {
                self.ui.viewer.set(Some(attachment));
                self.ui.opening.set(None);
                Ok(())
            }
            Ok(None) => Ok(()),
            Err(e) => {
                self.ui.opening.set(None);
                Err(e)
            }
        }
    }

    /// The attachment `pointer`, in the chat with `peer`, for the chat to show in place, as small
    /// media, as long as `shows` says it does: from the chunks kept here, or else from the
    /// server, as [`open_attachment`](Self::open_attachment) has it, and the peer is told alike;
    /// none if it stopped showing first.
    pub async fn media(
        &self,
        peer: PublicKey,
        index: u64,
        pointer: AttachmentPointer,
        clock: u64,
        shows: &dyn Fn() -> bool,
    ) -> Result<Option<Attachment>, String> {
        let vgen = self.vault_gen();
        if !self.is_live(vgen) {
            return Ok(None);
        }
        let Ok(id) = <[u8; 16]>::try_from(pointer.id.as_slice()) else {
            return Err("the attachment is malformed".to_string());
        };
        let fetched = self
            .fetch_attachment(peer, index, &id, pointer, clock, Waiter::Chat(shows))
            .await;
        if !self.is_live(vgen) {
            return Ok(None);
        }
        if let Err(FetchError::NotFound {
            conversation_gen, ..
        }) = &fetched
        {
            let _ = self
                .note_gone_by_id_for_gen(&peer, Some(index), &id, *conversation_gen)
                .await;
        }
        self.told_downloaded(
            peer,
            index,
            clock,
            fetched.map_err(FetchError::into_message),
        )
        .await
    }

    /// The attachment `fetched`, once the peer is told it is downloaded, if it is the peer's,
    /// sent in its message at `clock`.
    async fn told_downloaded(
        &self,
        peer: PublicKey,
        index: u64,
        clock: u64,
        fetched: Result<Option<(Attachment, bool, Option<u64>)>, String>,
    ) -> Result<Option<Attachment>, String> {
        let vgen = self.vault_gen();
        let Some((attachment, from_server, conversation_gen)) = fetched? else {
            return Ok(None);
        };
        if !self.is_live(vgen) {
            return Ok(None);
        }
        // R33-P3-7: Always check `downloaded_for_gen` when `clock > 0`; `HistoryEntry.downloaded_notified`
        // ensures reload/crash between final `put_chunk` and receipt save still delivers the
        // receipt once re-opened while preventing duplicate receipts on subsequent opens.
        if clock > 0
            && let Err(e) = self
                .downloaded_for_gen(peer, index, clock, conversation_gen, from_server)
                .await
            && self.is_live(vgen)
        {
            self.ui.link.set(Link::Offline(e));
        }
        Ok(Some(attachment))
    }

    /// Tell `peer` that its attachment, sent in its message at `clock`, is downloaded, verifying
    /// `expected_gen` under `self.inner` so a stale download can never queue a receipt on a
    /// deleted-and-recreated conversation (`R8-P2-5`, `R33-P3-7`).
    /// Persist a peer attachment download receipt locally under `Engine::inner`, returning `true`
    /// when a new receipt was queued in `contact.state.events` and needs delivery (`R35-P2-7`,
    /// `R35-P3-3`).
    pub(super) async fn queue_downloaded_for_gen(
        &self,
        peer: PublicKey,
        index: u64,
        clock: u64,
        expected_gen: Option<u64>,
        from_server: bool,
    ) -> Result<bool, String> {
        let vgen = self.vault_gen();
        let mut guard = self.lock_inner().await;
        if !self.is_live(vgen) {
            return Err("locked".into());
        }
        let inner = guard.as_mut().ok_or("locked")?;
        let Some(conv_gen) = inner
            .contacts
            .iter()
            .find(|c| c.peer == peer)
            .map(|c| c.state.conversation_gen)
        else {
            if let Some(expected) = expected_gen {
                self.media
                    .clear_pending_download_receipt(&peer, index, clock, expected);
            }
            return Err("no such chat".into());
        };
        if expected_gen.is_some_and(|expected| conv_gen != expected) {
            if let Some(expected) = expected_gen {
                self.media
                    .clear_pending_download_receipt(&peer, index, clock, expected);
            }
            return Ok(false);
        }
        match inner.vault.entry(&peer, index).await {
            Ok(Some(entry)) => {
                let mut entry_guard = crate::vault::ZeroizingHistoryEntry::new(entry);
                let matches_incoming = entry_guard.as_ref().is_some_and(|e| {
                    !e.outgoing && e.content.as_ref().is_some_and(|c| c.clock == clock)
                });
                if matches_incoming {
                    let entry = entry_guard.as_mut().unwrap();
                    if entry.downloaded_notified {
                        self.media
                            .clear_pending_download_receipt(&peer, index, clock, conv_gen);
                        Ok(false)
                    } else {
                        entry.downloaded_notified = true;
                        // R34-P2-5: Snapshot full prior `contact.state.events` before mutating so a
                        // failed IDB save restores queued `accepted = true` and any evicted oldest
                        // clock verbatim.
                        let prev_events = inner
                            .contact(&peer)
                            .and_then(|contact| contact.state.events.clone());
                        let _ = inner
                            .contact(&peer)
                            .is_some_and(|contact| contact.tell_downloaded(clock));
                        let to_save = [(index, entry_guard.take().unwrap())];
                        let save_res = inner.save(&records(&peer, &to_save)).await;
                        for (_, mut saved_entry) in to_save {
                            saved_entry.zeroize_secrets();
                        }
                        if let Err(e) = save_res {
                            if let Some(contact) = inner.contact(&peer) {
                                contact.state.events = prev_events;
                            }
                            // R38-P3-3: `!entry.downloaded_notified` is already proven above, so
                            // record the pending receipt even on cached playback (`from_server == false`).
                            self.media.record_pending_download_receipt(
                                peer, index, clock, conv_gen, true,
                            );
                            return Err(describe(&e));
                        }
                        self.media
                            .clear_pending_download_receipt(&peer, index, clock, conv_gen);
                        Ok(true)
                    }
                } else {
                    // R35-P3-3 + R38-P3-3: Retry missing/corrupt-row fallback receipts only when the
                    // original download came from the server (or a previously proven unnotified row),
                    // preventing duplicate receipts on cached re-opens of missing/corrupt rows.
                    let retry_pending = self
                        .media
                        .has_pending_download_receipt_with_fallback(&peer, index, clock, conv_gen);
                    if from_server || retry_pending {
                        let prev_events = inner
                            .contact(&peer)
                            .and_then(|contact| contact.state.events.clone());
                        let queued = inner
                            .contact(&peer)
                            .is_some_and(|contact| contact.tell_downloaded(clock));
                        if queued {
                            if let Err(e) = inner.save_state().await {
                                if let Some(contact) = inner.contact(&peer) {
                                    contact.state.events = prev_events;
                                }
                                self.media.record_pending_download_receipt(
                                    peer, index, clock, conv_gen, true,
                                );
                                return Err(describe(&e));
                            }
                            self.media
                                .clear_pending_download_receipt(&peer, index, clock, conv_gen);
                            Ok(true)
                        } else {
                            self.media
                                .clear_pending_download_receipt(&peer, index, clock, conv_gen);
                            Ok(false)
                        }
                    } else {
                        self.media
                            .clear_pending_download_receipt(&peer, index, clock, conv_gen);
                        Ok(false)
                    }
                }
            }
            Ok(None) | Err(crate::vault::Error::Corrupt(_)) => {
                // R35-P3-3 + R38-P3-3: Retry missing/corrupt-row fallback receipts only when the
                // original download came from the server (or a previously proven unnotified row),
                // preventing duplicate receipts on cached re-opens of missing/corrupt rows.
                let retry_pending = self
                    .media
                    .has_pending_download_receipt_with_fallback(&peer, index, clock, conv_gen);
                if from_server || retry_pending {
                    let prev_events = inner
                        .contact(&peer)
                        .and_then(|contact| contact.state.events.clone());
                    let queued = inner
                        .contact(&peer)
                        .is_some_and(|contact| contact.tell_downloaded(clock));
                    if queued {
                        if let Err(e) = inner.save_state().await {
                            if let Some(contact) = inner.contact(&peer) {
                                contact.state.events = prev_events;
                            }
                            self.media.record_pending_download_receipt(
                                peer, index, clock, conv_gen, true,
                            );
                            return Err(describe(&e));
                        }
                        self.media
                            .clear_pending_download_receipt(&peer, index, clock, conv_gen);
                        Ok(true)
                    } else {
                        self.media
                            .clear_pending_download_receipt(&peer, index, clock, conv_gen);
                        Ok(false)
                    }
                } else {
                    self.media
                        .clear_pending_download_receipt(&peer, index, clock, conv_gen);
                    Ok(false)
                }
            }
            Err(e) => {
                // R38-P3-3: Record transient `vault.entry` failures even on cached playback so
                // `Engine::sync()` checks the row once IDB recovers, while preserving `from_server`
                // so missing/corrupt rows only trigger fallback receipts when originally fetched.
                self.media.record_pending_download_receipt(
                    peer,
                    index,
                    clock,
                    conv_gen,
                    from_server,
                );
                Err(describe(&e))
            }
        }
    }

    pub(super) async fn downloaded_for_gen(
        &self,
        peer: PublicKey,
        index: u64,
        clock: u64,
        expected_gen: Option<u64>,
        from_server: bool,
    ) -> Result<(), String> {
        let vgen = self.vault_gen();
        let should_flush = self
            .queue_downloaded_for_gen(peer, index, clock, expected_gen, from_server)
            .await?;
        if !should_flush {
            return Ok(());
        }
        if !self.is_live(vgen) {
            return Err("locked".into());
        }
        // R25-P2-1: Downloaded receipts fire automatically after unauthenticated `GetChunk`
        // fetches (including inline media); flush in background mode so they honor
        // `declined_sign_in` and `in_flight_start_chat`.
        self.flush_background(&peer).await.map(drop)
    }

    /// Whether the viewer still waits for the attachment `id` of preview request `token`.
    fn opening(&self, token: u64, id: &[u8; 16]) -> bool {
        if self.shutting_down.get() || crate::glue::lock_released() {
            return false;
        }
        self.ui.opening.with_untracked(|opening| {
            opening
                .as_ref()
                .is_some_and(|opening| opening.token == token && opening.id == *id)
        })
    }

    /// Note how far opening the attachment `id` of preview request `token` got.
    pub(super) fn opened(&self, token: u64, id: &[u8; 16], done: u64, waiting: bool) {
        if self.shutting_down.get() || crate::glue::lock_released() {
            return;
        }
        self.ui.opening.update(|opening| {
            if let Some(opening) = opening
                .as_mut()
                .filter(|opening| opening.token == token && opening.id == *id)
            {
                (opening.done, opening.waiting) = (done, waiting);
            }
        });
    }

    /// Whether `waiter` still waits for the attachment `id`.
    pub(super) fn waits(&self, waiter: Waiter<'_>, id: &[u8; 16]) -> bool {
        if self.shutting_down.get() || crate::glue::lock_released() {
            return false;
        }
        match waiter {
            Waiter::Viewer(token) => self.opening(token, id),
            Waiter::Chat(shows) => shows(),
        }
    }

    /// The file of the attachment `pointer`, whose ID is `id`, in the chat with `peer`, and
    /// whether any of it came from the server, as it was not all downloaded before; none if
    /// `waiter` stopped waiting for it. The viewer shows how far it got.
    /// Fetch the attachment `pointer`, of the history entry `index` of the chat with `peer`,
    /// decrypted into memory. Returns the attachment, whether chunks were fetched from the server,
    /// and the conversation generation authorized for download receipts.
    pub(super) async fn fetch_attachment(
        &self,
        peer: PublicKey,
        index: u64,
        id: &[u8; 16],
        mut pointer: AttachmentPointer,
        clock: u64,
        waiter: Waiter<'_>,
    ) -> Result<Option<(Attachment, bool, Option<u64>)>, FetchError> {
        let vgen = self.vault_gen();
        // The sender's own, while on the page that chose it: keyed by `(peer, id, key_hash)` so
        // another peer or mismatched key can never read a cached plaintext file (M-13), and gated
        // on outgoing ownership + matching active `PendingUpload.size` so a peer echoing an
        // announced `(id, key)` with a conflicting `pointer.size` can never evict our upload
        // `ChunkSource` or clear `paused_for_sign_in` (`R36-P2-8`).
        let key_hash = attachment_key_hash(&pointer.key);
        if let Some(file) = self.uploads.get_file(&(peer, *id, key_hash)) {
            let cached_conv_gen = {
                let guard = self.lock_inner().await;
                if !self.is_live(vgen) {
                    return Ok(None);
                }
                if let Some(inner) = guard.as_ref() {
                    // R37-P2-7 + R38-P2-6 + R45-P2-15: Require positive outgoing ownership AND
                    // capture the live `conversation_gen` before serving local sender plaintext so
                    // a chat delete+recreate during `file.read_all().await` cannot stamp a
                    // download receipt onto a replacement conversation.
                    let conv_gen = inner
                        .contacts
                        .iter()
                        .find(|c| c.peer == peer)
                        .map(|c| c.state.conversation_gen);
                    let outgoing = match inner.vault.entry(&peer, index).await {
                        Ok(Some(entry)) => {
                            let entry = crate::vault::ZeroizingHistoryEntry::new(entry);
                            entry.as_ref().is_some_and(|e| e.outgoing)
                        }
                        Ok(None) | Err(_) => false,
                    };
                    let pending_matches = if outgoing {
                        match inner.vault.upload(&peer, id).await {
                            Ok(Some(pending)) => pending.size == pointer.size,
                            Ok(None) => true,
                            Err(_) => false,
                        }
                    } else {
                        false
                    };
                    if outgoing && pending_matches {
                        conv_gen
                    } else {
                        None
                    }
                } else {
                    None
                }
            };
            if let Some(conv_gen) = cached_conv_gen {
                let cached = if file.size() == pointer.size {
                    match file.read_all().await {
                        Ok(data) if data.len() as u64 == pointer.size => Some(data),
                        Ok(_) => None,
                        // R46-P2-15: Propagate allocation failure cleanly without evicting the
                        // valid cached file handle.
                        Err(ReadAllError::TooLarge(msg)) => {
                            return Err(FetchError::Other(msg));
                        }
                        Err(ReadAllError::Unreadable) => None,
                    }
                } else {
                    None
                };
                if !self.is_live(vgen) {
                    return Ok(None);
                }
                if let Some(mut data) = cached {
                    let attachment = Attachment {
                        name: std::mem::take(&mut pointer.name),
                        mime: std::mem::take(&mut pointer.mime),
                        data: Arc::new(std::mem::take(&mut *data)),
                    };
                    return Ok(Some((attachment, false, Some(conv_gen))));
                }
                // R31-P3-3 + R35-P3-1: Cached handle is unreadable or changed size on disk; evict
                // it (also clearing any `paused_for_sign_in` marker) and reconcile wait flags
                // before falling back to kept vault/server chunks.
                self.uploads.remove_attachment_files(&peer, id);
                self.reconcile_waiting_upload_flags_async(vgen).await;
            }
        }
        let fetching = self
            .fetching_with_clock(peer, index, &pointer, clock)
            .await
            .map_err(FetchError::Other)?;
        // It grows as its chunks decrypt, not to the size the peer claims, which nothing backs
        // until they do. Keep each decrypted chunk in `Zeroizing<Vec<u8>>` until all chunks verify
        // and assemble into one exact-capacity buffer so errors or viewer cancellation wipe every
        // decrypted prefix byte with zero unprotected reallocations (`R44-P3-4`).
        let mut chunks: Vec<Zeroizing<Vec<u8>>> = Vec::new();
        let (mut total_len, mut fetched) = (0u64, false);
        for chunk_index in 0..fetching.chunks {
            let Some((plaintext, from_server)) = self.chunk(&fetching, chunk_index, waiter).await?
            else {
                return Ok(None);
            };
            fetched |= from_server;
            total_len = total_len.saturating_add(plaintext.len() as u64);
            chunks.push(plaintext);
            if let Waiter::Viewer(token) = waiter {
                self.opened(token, id, total_len, false);
            }
        }
        if total_len != pointer.size {
            return Err(FetchError::Other(format!(
                "{} is not the size it should be",
                pointer.name
            )));
        }
        let total_usize = usize::try_from(total_len).map_err(|_| {
            FetchError::Other(format!("{} is too large for this device", pointer.name))
        })?;
        // R45-P2-16: Reserve the final contiguous assembly buffer fallibly so near-100 MiB OOM
        // returns a clean `FetchError` (wiping all accumulated `Zeroizing` chunks on drop) instead
        // of aborting the WASM instance.
        let mut data = Zeroizing::new(Vec::new());
        data.try_reserve_exact(total_usize).map_err(|_| {
            FetchError::Other(format!("{} is too large for this device", pointer.name))
        })?;
        for chunk in chunks {
            data.extend_from_slice(&chunk);
        }
        let attachment = Attachment {
            name: std::mem::take(&mut pointer.name),
            mime: std::mem::take(&mut pointer.mime),
            data: Arc::new(std::mem::take(&mut *data)),
        };
        Ok(Some((attachment, fetched, Some(fetching.conversation_gen))))
    }

    /// What fetching the attachment `pointer`, in the chat with `peer`, takes.
    #[cfg_attr(not(test), allow(dead_code))]
    pub(super) async fn fetching(
        &self,
        peer: PublicKey,
        index: u64,
        pointer: &AttachmentPointer,
    ) -> Result<Fetching, String> {
        self.fetching_with_clock(peer, index, pointer, 0).await
    }

    pub(super) async fn fetching_with_clock(
        &self,
        peer: PublicKey,
        index: u64,
        pointer: &AttachmentPointer,
        clock: u64,
    ) -> Result<Fetching, String> {
        let malformed = || "the attachment is malformed".to_string();
        let id = <[u8; 16]>::try_from(pointer.id.as_slice()).map_err(|_| malformed())?;
        let key = copy_zeroizing_array::<{ attachment::KEY_LENGTH }>(&pointer.key)
            .ok_or_else(malformed)?;
        let key_hash = attachment_key_hash(key.as_slice());
        if pointer.size > MAX_FILE_SIZE as u64 {
            return Err(format!(
                "{} is {}; files go up to {}.",
                pointer.name,
                size_u64(pointer.size),
                size_u64(MAX_FILE_SIZE as u64)
            ));
        }
        let chunks =
            u32::try_from(attachment::chunk_count(pointer.size)).map_err(|_| malformed())?;
        let guard = self.lock_inner().await;
        let inner = guard.as_ref().ok_or("locked")?;
        let server_now = inner.client.clock().now();
        let (conversation_gen, deleted_in_state) = inner
            .contacts
            .iter()
            .find(|c| c.peer == peer)
            .map(|c| (c.state.conversation_gen, c.is_attachment_deleted(&id)))
            .ok_or("no such chat")?;
        let is_expired = expired(pointer, server_now);
        let _ = clock;
        // R38-P2-6: Require positive outgoing ownership from the persisted `HistoryEntry` so a
        // missing row on an incoming `clock == 0` message can never hit the `outgoing = true`
        // local plaintext cache.
        let (entry_gone_flag, outgoing) = match inner.vault.entry(&peer, index).await {
            Ok(Some(entry)) => {
                let entry = crate::vault::ZeroizingHistoryEntry::new(entry);
                entry
                    .as_ref()
                    .map_or((false, false), |e| (e.gone, e.outgoing))
            }
            Ok(None) | Err(_) => (false, false),
        };
        let entry_gone = deleted_in_state || is_expired || entry_gone_flag;
        let known_gone = deleted_in_state || entry_gone || is_expired;
        // R32-P2-5 + R33-P3-4: A corrupt `PendingUpload` must not block fetching intact locally
        // kept or server-hosted chunks, while still preserving any intact `UploadCheckpoint`
        // `uploaded` watermark so missing chunks fail fast via the single non-polling probe.
        let (unfinished, pending_upload_size) = match inner.vault.upload(&peer, &id).await {
            Ok(Some(pending)) => (Some(pending.uploaded), Some(pending.size)),
            Ok(None) | Err(crate::vault::Error::Corrupt(_)) => (
                inner
                    .vault
                    .tracked_upload_checkpoints(Some(&peer))
                    .into_iter()
                    .find(|cp| {
                        cp.id.as_slice() == id.as_slice()
                            && cp.upload_state != crate::vault::UPLOAD_STATE_WAITING
                    })
                    .map(|cp| cp.uploaded),
                None,
            ),
            Err(e) => return Err(describe(&e)),
        };
        Ok(Fetching {
            peer,
            conversation_gen,
            index,
            id,
            key,
            key_hash,
            name: pointer.name.clone(),
            size: pointer.size,
            chunks,
            unfinished,
            known_gone,
            outgoing,
            pending_upload_size,
            attachments: Fetch::client(&inner.server),
        })
    }

    /// Chunk `index` of the attachment `fetching` fetches, decrypted: kept here, or else fetched
    /// from the server, waiting for it while it is uploaded, and kept from then on; and whether
    /// it came from the server. None if `waiter` stopped waiting for it. Plaintext is wrapped in
    /// `Zeroizing` immediately upon decryption so validation or cache-write errors wipe it
    /// (`R43-P3-5`).
    pub(super) async fn chunk(
        &self,
        fetching: &Fetching,
        index: u32,
        waiter: Waiter<'_>,
    ) -> Result<Option<(Zeroizing<Vec<u8>>, bool)>, FetchError> {
        if !self.waits(waiter, &fetching.id) {
            return Ok(None);
        }
        let last = index + 1 == fetching.chunks;
        let expected_len =
            expected_chunk_len(fetching.size, index, fetching.chunks).ok_or_else(|| {
                FetchError::Other(format!("{} is not the size it should be", fetching.name))
            })?;
        let decrypt_and_validate = |ciphertext: &[u8]| -> Result<Zeroizing<Vec<u8>>, FetchError> {
            let plaintext = Zeroizing::new(
                attachment::decrypt_chunk(&fetching.key, &fetching.id, index, last, ciphertext)
                    .map_err(|_| {
                        FetchError::Other(format!("{} does not decrypt", fetching.name))
                    })?,
            );
            if plaintext.len() != expected_len {
                return Err(FetchError::Other(format!(
                    "{} is not the size it should be",
                    fetching.name
                )));
            }
            Ok(plaintext)
        };
        if let Some(cached) = self
            .kept_chunk(&fetching.peer, &fetching.id, index)
            .await
            .map_err(FetchError::Other)?
            && let Ok(plaintext) = decrypt_and_validate(&cached)
        {
            return Ok(Some((plaintext, false)));
        }
        // Missing locally, or a cached chunk failed decryption / expected length validation:
        // short-circuit immediately if already known deleted from the server (`R22-P3-3`),
        // otherwise re-fetch from the server below and repair IndexedDB via `keep_chunk`.
        if fetching.known_gone {
            return Err(FetchError::NotFound {
                message: format!("{} is gone from the server", fetching.name),
                conversation_gen: Some(fetching.conversation_gen),
            });
        }
        // R32-P2-5: `upload_chunks` checkpoints `uploaded = index` BEFORE `PutChunk(index)`, so a
        // crash right after the relay commits chunk `index` leaves `index >= uploaded` even though
        // the relay already holds the chunk. Issue a single non-polling `download_chunk` probe
        // when no local upload is actively running instead of failing without checking the relay.
        let chunk = if fetching
            .unfinished
            .is_some_and(|uploaded| index >= uploaded)
            && !self.uploads.is_running(&fetching.id)
        {
            match attachment::download_chunk(&fetching.attachments, &fetching.id, index).await {
                Ok(Some(chunk)) => chunk,
                Ok(None) => {
                    return Err(FetchError::Other(format!(
                        "{} is not all uploaded: choose the file again to go on",
                        fetching.name
                    )));
                }
                Err(e) if e.kind() == ErrorKind::NotFound => {
                    return Err(FetchError::NotFound {
                        message: format!(
                            "{} is no longer on the server: it was deleted from the server, its \
                             upload was cancelled, or it expired (the server keeps attachments \
                             temporarily)",
                            fetching.name
                        ),
                        conversation_gen: Some(fetching.conversation_gen),
                    });
                }
                Err(e) => return Err(FetchError::Other(describe(&e))),
            }
        } else {
            let Some(chunk) = self
                .await_chunk(
                    &fetching.attachments,
                    &fetching.name,
                    &fetching.id,
                    index,
                    fetching.conversation_gen,
                    waiter,
                )
                .await?
            else {
                return Ok(None);
            };
            chunk
        };
        let plaintext = decrypt_and_validate(&chunk)?;
        // Kept only once it decrypts, matches `expected_len`, AND belongs to the same
        // conversation generation (`R8-P2-5`), aborting cleanly if the chat was deleted/recreated.
        if !self
            .keep_chunk_for_gen(
                &fetching.peer,
                &fetching.id,
                index,
                &chunk,
                Some(fetching.conversation_gen),
            )
            .await
            .map_err(FetchError::Other)?
        {
            return Ok(None);
        }
        Ok(Some((plaintext, true)))
    }

    /// Chunk `index` of the attachment `id`, named `name`, from the server, waiting for it while
    /// it is uploaded, unless no chunk comes for [`STALLED`] milliseconds; none if `waiter`
    /// stopped waiting for it meanwhile.
    async fn await_chunk(
        &self,
        attachments: &Connect,
        name: &str,
        id: &[u8; 16],
        index: u32,
        conversation_gen: u64,
        waiter: Waiter<'_>,
    ) -> Result<Option<Vec<u8>>, FetchError> {
        let (mut waited, mut wait) = (0, POLL_CHUNK_MIN);
        loop {
            if !self.waits(waiter, id) {
                return Ok(None);
            }
            match attachment::download_chunk(attachments, id, index).await {
                Ok(Some(chunk)) => return Ok(Some(chunk)),
                Ok(None) if waited < STALLED => {
                    if let Waiter::Viewer(token) = waiter {
                        self.ui.opening.update(|opening| {
                            if let Some(opening) = opening
                                .as_mut()
                                .filter(|opening| opening.token == token && opening.id == *id)
                            {
                                opening.waiting = true;
                            }
                        });
                    }
                    sleep(wait).await;
                    waited += wait;
                    wait = (wait * 2).min(POLL_CHUNK_MAX);
                }
                Ok(None) => {
                    return Err(FetchError::Other(format!(
                        "{name} is still being uploaded, but nothing came for a while; open it \
                         again later"
                    )));
                }
                Err(e) if e.kind() == ErrorKind::NotFound => {
                    return Err(FetchError::NotFound {
                        message: format!(
                            "{name} is no longer on the server: it was deleted from the server, its \
                             upload was cancelled, or it expired (the server keeps attachments \
                             temporarily)"
                        ),
                        conversation_gen: Some(conversation_gen),
                    });
                }
                Err(e) => return Err(FetchError::Other(describe(&e))),
            }
        }
    }

    /// Keep chunk `index` of the attachment `id`, in the chat with `peer`, unless its upload was
    /// cancelled or the chat deleted/recreated meanwhile. Returns `Ok(true)` if kept.
    pub(super) async fn keep_chunk_for_gen(
        &self,
        peer: &PublicKey,
        id: &[u8],
        index: u32,
        chunk: &[u8],
        expected_gen: Option<u64>,
    ) -> Result<bool, String> {
        let guard = self.lock_inner().await;
        let inner = guard.as_ref().ok_or("locked")?;
        if !self.may_keep_for_gen(inner, peer, id, expected_gen) {
            return Ok(false);
        }
        inner
            .vault
            .put_chunk(peer, id, index, chunk)
            .await
            .map_err(|e| describe(&e))?;
        Ok(true)
    }

    /// Chunk `index` of the attachment `id`, in the chat with `peer`, if kept.
    async fn kept_chunk(
        &self,
        peer: &PublicKey,
        id: &[u8],
        index: u32,
    ) -> Result<Option<Vec<u8>>, String> {
        let guard = self.lock_inner().await;
        let inner = guard.as_ref().ok_or("locked")?;
        inner
            .vault
            .chunk(peer, id, index)
            .await
            .map_err(|e| describe(&e))
    }

    /// The files of the chat with `peer`, newest first, as its file browser lists them: those its
    /// messages carry, and its attachments. The whole history is read, a page at a time, without
    /// the files' bytes, each page under the lock of its own, so that syncing and sending go on
    /// meanwhile.
    pub async fn files(&self, peer: PublicKey) -> Result<Vec<FileView>, String> {
        let vgen = self.vault_gen();
        let mut files = vec![];
        // The server's time, by which the attachments it deleted already are not offered.
        let now = {
            let guard = self.lock_inner().await;
            if !self.is_live(vgen) {
                return Err("locked".into());
            }
            guard.as_ref().ok_or("locked")?.client.clock().now()
        };
        let mut end = u64::MAX;
        loop {
            let guard = self.lock_inner().await;
            if !self.is_live(vgen) {
                return Err("locked".into());
            }
            let inner = guard.as_ref().ok_or("locked")?;
            let contact = inner
                .contacts
                .iter()
                .find(|contact| contact.peer == peer)
                .ok_or("no such chat")?;
            // Not past its end, as the chat may have been deleted and started again meanwhile.
            end = end.min(contact.state.history_len);
            if end == 0 {
                break;
            }
            let page = inner
                .vault
                .history(&peer, end, HISTORY_SHOWN)
                .await
                .map_err(|e| describe(&e))?;
            for (index, entry) in page.into_iter().rev() {
                // Sorted by content as it came, if it came with its bytes; else by its name and
                // type, as an attachment.
                let sort = entry.sort();
                let gone = entry.gone;
                let message = contact.message_at(index, entry, now);
                let (name, mime, size) = match &message.body {
                    Body::File(file) => (file.name.clone(), file.mime.clone(), file.size),
                    Body::Remote(remote) => (
                        remote.pointer.name.clone(),
                        remote.pointer.mime.clone(),
                        remote.pointer.size,
                    ),
                    _ => continue,
                };
                let (deletable, gone) = match &message.body {
                    Body::Remote(remote) => {
                        let gone = gone
                            || contact.is_attachment_deleted(&remote.pointer.id)
                            || expired(&remote.pointer, now);
                        (!gone && uploaded(&remote.pointer), gone)
                    }
                    _ => (false, false),
                };
                files.push(FileView {
                    index,
                    at: message.at,
                    outgoing: message.outgoing,
                    deletable,
                    gone,
                    failed: message.delivery == Delivery::Failed,
                    sort: match sort {
                        Sort::Unknown => preview::sort(&name, &mime, &[]),
                        sort => sort,
                    },
                    name,
                    size,
                    body: message.body,
                });
            }
            end = end.saturating_sub(HISTORY_SHOWN);
        }
        Ok(files)
    }
}

/// Chunk `index` of `file`, of `size` bytes, as the attachment cuts it, wrapped immediately in
/// `Zeroizing` so cancellation or validation errors never drop unwiped plaintext (`R43-P3-5`).
pub(super) async fn read_chunk(
    file: &ChunkSource,
    index: u32,
    size: u64,
) -> Result<Zeroizing<Vec<u8>>, String> {
    let start = u64::from(index) * CHUNK_SIZE as u64;
    let end = (start + CHUNK_SIZE as u64).min(size);
    match file {
        ChunkSource::File(file) => read(file, start, end).await,
        #[cfg(all(test, not(target_arch = "wasm32")))]
        ChunkSource::Bytes { name, data, .. } => {
            let start = usize::try_from(start)
                .map_err(|_| format!("cannot read {name}: offset overflow"))?;
            let end =
                usize::try_from(end).map_err(|_| format!("cannot read {name}: offset overflow"))?;
            data.get(start..end)
                .map(|slice| Zeroizing::new(slice.to_vec()))
                .ok_or_else(|| format!("cannot read {name}: slice out of bounds"))
        }
        #[cfg(all(test, not(target_arch = "wasm32")))]
        ChunkSource::GatedBytes {
            name, data, gate, ..
        } => {
            let pending = gate.borrow_mut().take();
            if let Some((entered_tx, release_rx)) = pending {
                let _ = entered_tx.send(());
                let _ = release_rx.await;
            }
            let start = usize::try_from(start)
                .map_err(|_| format!("cannot read {name}: offset overflow"))?;
            let end =
                usize::try_from(end).map_err(|_| format!("cannot read {name}: offset overflow"))?;
            data.get(start..end)
                .map(|slice| Zeroizing::new(slice.to_vec()))
                .ok_or_else(|| format!("cannot read {name}: slice out of bounds"))
        }
    }
}

/// Whether the attachment `pointer` went up, rather than waits for a sign-in, so that either
/// peer can delete it from the server while it is there.
fn uploaded(pointer: &AttachmentPointer) -> bool {
    pointer.id.len() == 16 && pointer.key.len() == 32
}

/// Whether the attachment `pointer` expired by `now`, the server's time, as far as its message
/// tells.
fn expired(pointer: &AttachmentPointer, now: u64) -> bool {
    pointer.expires != 0 && pointer.expires <= now
}

/// The upload of `pending`, to go on with, refusing re-encryption below `pending.encrypted`
/// unless matched by a verified chunk digest.
pub(super) fn upload_of(pending: &PendingUpload) -> Result<Upload, String> {
    upload_of_with_digests(pending, HashMap::new())
}

/// The upload of `pending` bound to verified per-chunk SHA-256 `digests` for resumed chunks
/// `pending.uploaded..pending.encrypted`.
pub(super) fn upload_of_with_digests(
    pending: &PendingUpload,
    digests: HashMap<u32, [u8; 32]>,
) -> Result<Upload, String> {
    let corrupt = || format!("the upload of {} is corrupt", pending.name);
    let chunks = u32::try_from(attachment::chunk_count(pending.size)).map_err(|_| corrupt())?;
    let id: [u8; 16] = pending.id.as_slice().try_into().map_err(|_| corrupt())?;
    let token = copy_zeroizing_array::<16>(&pending.token).ok_or_else(corrupt)?;
    let key =
        copy_zeroizing_array::<{ attachment::KEY_LENGTH }>(&pending.key).ok_or_else(corrupt)?;
    let sealed_chunks = pending.encrypted.max(pending.uploaded);
    Ok(Upload::resume_with_digests(
        id,
        token,
        key,
        chunks,
        sealed_chunks,
        digests,
    ))
}

/// The bytes of `file` from `start` to `end`, copied into `Zeroizing<Vec<u8>>` with the temporary
/// JS `ArrayBuffer` wiped immediately afterwards (`R43-P3-5`).
async fn read(file: &web_sys::File, start: u64, end: u64) -> Result<Zeroizing<Vec<u8>>, String> {
    let failed = |e| format!("cannot read {}: {}", file.name(), js_error(e));
    let part = file
        .slice_with_f64_and_f64(start as f64, end as f64)
        .map_err(failed)?;
    let buffer = JsFuture::from(part.array_buffer()).await.map_err(failed)?;
    let arr = js_sys::Uint8Array::new(&buffer);
    let bytes = Zeroizing::new(arr.to_vec());
    arr.fill(0, 0, arr.length());
    Ok(bytes)
}

#[cfg(all(test, target_arch = "wasm32"))]
mod wasm_tests {
    use super::*;
    use crate::state::Ui;
    use crate::vault::{AppState, DeferredRecord, HistoryEntry};
    use wasm_bindgen_test::*;

    struct FailingUploadVault;

    impl VaultStore for FailingUploadVault {
        async fn entry(&self, _: &PublicKey, _: u64) -> crate::vault::Result<Option<HistoryEntry>> {
            Ok(None)
        }
        async fn content(
            &self,
            _: &PublicKey,
            _: u64,
            _: &HistoryEntry,
        ) -> crate::vault::Result<Option<Kind>> {
            Ok(None)
        }
        async fn save<'a>(
            &self,
            _: &AppState,
            _: &DeferredRecord,
            _: impl IntoIterator<Item = &'a (PublicKey, u64, HistoryEntry)>,
            _: impl IntoIterator<Item = &'a (PublicKey, u64, Option<OutgoingRecord>)>,
        ) -> crate::vault::Result<()> {
            Ok(())
        }
        async fn history(
            &self,
            _: &PublicKey,
            _: u64,
            _: u64,
        ) -> crate::vault::Result<Vec<(u64, HistoryEntry)>> {
            Ok(Vec::new())
        }
        async fn file(&self, _: &PublicKey, _: u64) -> crate::vault::Result<Vec<u8>> {
            Err(crate::vault::Error::Storage("unused".into()))
        }
        async fn outgoing(&self, _: &PublicKey, _: u64) -> crate::vault::Result<OutgoingRecord> {
            Err(crate::vault::Error::Storage("unused".into()))
        }
        async fn put_chunk(
            &self,
            _: &PublicKey,
            _: &[u8],
            _: u32,
            _: &[u8],
        ) -> crate::vault::Result<()> {
            Ok(())
        }
        async fn chunk(
            &self,
            _: &PublicKey,
            _: &[u8],
            _: u32,
        ) -> crate::vault::Result<Option<Vec<u8>>> {
            Ok(None)
        }
        async fn chunks_kept(&self, _: &PublicKey, _: &[u8]) -> crate::vault::Result<u32> {
            Ok(0)
        }
        async fn save_upload(&self, _: &PublicKey, _: &PendingUpload) -> crate::vault::Result<()> {
            Ok(())
        }
        async fn promote_upload<'a>(
            &self,
            _: &AppState,
            _: &DeferredRecord,
            _: &PublicKey,
            _: &[u8],
            _: Option<&PendingUpload>,
            _: impl IntoIterator<Item = &'a (PublicKey, u64, HistoryEntry)>,
            _: impl IntoIterator<Item = &'a (PublicKey, u64, Option<OutgoingRecord>)>,
        ) -> crate::vault::Result<()> {
            Ok(())
        }
        async fn forget_upload(&self, _: &PublicKey, _: &[u8]) -> crate::vault::Result<()> {
            Ok(())
        }
        async fn upload(
            &self,
            _: &PublicKey,
            _: &[u8],
        ) -> crate::vault::Result<Option<PendingUpload>> {
            Err(crate::vault::Error::Storage(
                "injected pre-transfer vault.upload failure".into(),
            ))
        }
        async fn uploads(
            &self,
            _: Option<&PublicKey>,
        ) -> crate::vault::Result<Vec<(PublicKey, PendingUpload)>> {
            Ok(Vec::new())
        }
        fn tracked_upload_checkpoints(
            &self,
            _: Option<&PublicKey>,
        ) -> Vec<crate::vault::UploadCheckpoint> {
            Vec::new()
        }
        async fn forget<'a>(
            &self,
            _: &AppState,
            _: &DeferredRecord,
            _: &PublicKey,
            _: impl IntoIterator<Item = &'a (PublicKey, u64, HistoryEntry)>,
            _: impl IntoIterator<Item = &'a (PublicKey, u64, Option<OutgoingRecord>)>,
        ) -> crate::vault::Result<()> {
            Ok(())
        }
    }

    #[wasm_bindgen_test]
    async fn r39_wasm_start_waiting_uploads_spawn_preserves_polling_backoff_on_vault_failure() {
        let _mount = leptos::mount::mount_to_body(|| ());
        let server = "http://localhost".to_string();
        let client = session::Client::new(Fetch::client(&server));
        let inner = Inner::new(
            FailingUploadVault,
            server,
            "localhost".into(),
            AppState::default(),
            client,
            Vec::new(),
            Vec::new(),
            DeferredRecord::default(),
        );
        let eng = Engine::with_inner(Ui::new(), inner);
        let peer = [0x42u8; 32];
        let id = [0x43u8; 16];
        let key = [0x44u8; attachment::KEY_LENGTH];
        let parts = js_sys::Array::new();
        parts.push(&js_sys::Uint8Array::from(&[1u8, 2, 3, 4][..]).into());
        let file = web_sys::File::new_with_u8_array_sequence(&parts, "r39_wasm.bin")
            .expect("construct browser File");
        eng.uploads.insert_file(
            (peer, id, attachment_key_hash(&key)),
            ChunkSource::File(file),
        );
        eng.uploads.mark_paused_for_sign_in(peer, id);
        let _ = eng.queue.take_wake();

        // R38-P2-7 + R39-P3-5: Calling `start_waiting_uploads` on wasm32 spawns the background
        // batch via `spawn_local` and MUST return `false` (no activity solely for spawning).
        let started_any = eng.start_waiting_uploads().await;
        assert!(
            !started_any,
            "R38-P2-7/R39-P3-5: wasm32 start_waiting_uploads must NOT report started_any = true on spawn_local"
        );
        // Yield so the spawned `resume_paused_for_sign_in_batch` task hits `FailingUploadVault::upload`
        // and runs `finish_paused_sign_in_batch(..., false)`.
        sleep(25).await;
        assert!(
            eng.uploads.start_waiting_needed() && !eng.queue.take_wake(),
            "R38-P2-7/R39-P3-5: failed wasm32 paused batch must re-arm start_waiting_needed without calling wake()"
        );
    }
}
