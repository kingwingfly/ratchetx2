//! The client: the vault, the identity and the sessions, and what the page asks of them.
//!
//! The engine keeps the state; the page only shows the [`Ui`] signals that the engine updates.
//! One lock orders everything that changes the state, so that the sync loop and the page take
//! turns, and every change is saved before it shows.

mod attachments;
mod contact;
mod handshake;
mod outbox;
mod runtime;
mod settings;
mod streaming;
mod sync;
#[cfg(test)]
mod tests;

use crate::content::Kind;
use crate::glue::LockStatus;
use crate::kdf_worker::KdfCancelToken;
use crate::notify::CloseHandle;
use crate::state::{
    ContactView, Dialog, IsolatedContactView, Link, Me, MessageView, PendingNewChat, Phase,
    ServerPqStatus, SignIn, SignInSuccessAction, Ui, UnavailableReason, UploadState, order,
    order_rows,
};
use crate::transport::{Connect, Fetch};
use crate::util::{describe, key_to_url, short, size_u64, sleep};
use crate::vault::{
    AppState, CarriedDeferredTimestamp, ContactState, DeferredEnvelope, DeferredInitial,
    DeferredRecord, HistoryEntry, OutgoingRecord, PendingRevoke, PendingUpload, Vault,
    VaultPresence,
};
use crate::{glue, transport};
use attachments::{ChunkSource, ServerDeleteJob, upload_of};
use contact::{
    Contact, DisplayedEntry, FarewellMode, isolated_contact_views, restore_contacts,
    stored_contacts,
};
use futures_util::future::{Either, select};
use futures_util::lock::Mutex;
use handshake::encrypt_session_farewells;
use leptos::prelude::*;
use leptos::task::spawn_local;
#[cfg(test)]
use runtime::OpenTracker;
use runtime::{
    DisplayedHistory, MediaStreams, OpenChatState, SendQueue, StartupFlow, UploadRegistry,
};
use session::attachment::{CHUNK_SIZE, Upload};
use session::protocol::attachment::DEFAULT_MAX_CHUNKS;
use session::{
    Client, ClientState, ErrorKind, PendingGrant, PqConfig, PublicKey, Session, SessionState,
    attachment, expected_audience_from_url, proto,
};
use sha2::{Digest, Sha256};
use std::cell::{Cell, RefCell};
use std::collections::{HashMap, HashSet};
use std::rc::Rc;
use zeroize::Zeroizing;

/// Why an attachment's upload has not started.
const WAITS_SIGN_IN: &str = "waits for you to sign in to the server";
/// Why what takes a sign-in never goes from a page that is not the server's own, which cannot
/// sign in to it.
const NOT_SIGNED_IN_HERE: &str =
    "the server keeps it only for those signed in to it, and only its own page can sign in";
/// Plain-English message surfaced when the local device clock disagrees with the server clock
/// beyond [`session::DEFAULT_MAX_TRUSTED_DRIFT_MS`].
pub(super) const CLOCK_SKEW_MESSAGE: &str = "Your device clock appears to be out of sync with the \
     server by more than 24 hours. Correct your system time and try again.";
/// Classical one-time prekeys in each initial/rotating publish.
const ONE_TIME_PREKEYS: usize = 20;
/// Post-quantum one-time prekeys per suite in each v2 initial/rotating publish.
const PQ_ONE_TIME_PREKEYS: usize = 20;
/// Server-enforced cumulative classical OPK cap (`HandshakeV2Limits::default()`).
const SERVER_MAX_ONE_TIME_PREKEYS: usize = 100;
/// Server-enforced cumulative PQOPK cap summed across all suites (`HandshakeV2Limits::default()`).
const SERVER_MAX_PQ_ONE_TIME_PREKEYS: usize = 100;
/// Replenish one-time prekeys (without rotating SPK) once this many are used...
const REFILL_USED: u32 = 10;
/// ... and rotate the signed prekey once it is this old, in milliseconds.
const REPUBLISH_AGE: u64 = 7 * 24 * 60 * 60 * 1000;
/// Structured error returned by [`Engine::create`] and [`Engine::unlock`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VaultOpenError {
    /// Key derivation was cancelled explicitly by the user or aborted on `pagehide`.
    Cancelled,
    /// Creation or unlock failed for a user-visible reason.
    Failed(String),
}

/// Structured error returned by [`Engine::start_chat`] so the UI can offer actionable prompts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StartChatError {
    /// The server requires sign-in on this page's origin before fetching prekeys / starting a chat.
    SignInRequired,
    /// The peer's verified manifest explicitly disabled PQ encryption.
    ClassicalApprovalRequired,
    /// The server/relay reported PQ encryption disabled (without asserting anything about the
    /// peer's signed manifest, `R14-P2-8`).
    ServerPqDisabledApprovalRequired,
    /// An existing unpinned classical chat request requires explicit classical approval before
    /// accepting under current local PQ settings (without asserting anything about the peer's
    /// current manifest, `R13-P2-6`).
    ExistingClassicalRequestApprovalRequired,
    DowngradeDetected,
    PeerManifestExpired,
    PqRequired,
    /// The user dismissed or backed out of the startup form before the chat was created.
    Cancelled,
    Other(String),
}
/// Maximum milliseconds to wait for a proactive `/auth` check when unlocking via an invitation link.
const AUTH_CHECK_TIMEOUT: i32 = 1_500;
/// Maximum UTF-8 byte length for an outgoing text message (32 KiB; fits well under the 64 KiB
/// `PushV2` inline envelope cap alongside ratchet/PQ headers and optional carried initial).
pub const MAX_TEXT_BYTES: usize = 32 << 10;
/// Attachments up to this many bytes that are images, videos or audio show in the chat, fetched
/// as they are about to show; larger ones show as files, fetched once opened.
pub const MEDIA_INLINE_MAX: u64 = 8 << 20;
/// The largest file to send: as many chunks as the server takes, unless it says otherwise.
pub const MAX_FILE_SIZE: usize = DEFAULT_MAX_CHUNKS as usize * CHUNK_SIZE;
pub use crate::util::{NAME_MAX, sanitize_shared_name};

/// Canonical hard PQ-pin / downgrade block predicate (`R17-P1-1`, `R17-P1-3`):
/// `true` when an active downgrade is flagged OR the peer is PQ-pinned without a newer verified
/// signed PQ-OFF manifest (`pinned_manifest_seq > 0 && !peer_pq_capable`). Preserves user-approved
/// `ServerPqDisabled` fallback sessions where `!pq_pinned && peer_pq_capable && allow_classical_exception`
/// (`session/src/pq.rs:1104-1109`).
pub(super) fn classical_hard_blocked_by_pin_or_downgrade(peer_pq: &session::PeerPqState) -> bool {
    peer_pq.downgrade_detected
        || (peer_pq.pq_pinned && (peer_pq.peer_pq_capable || peer_pq.pinned_manifest_seq == 0))
}

/// Whether current local policy forbids transmitting or accepting a classical X3DH session
/// (`R14-P1-1`, `R14-P1-2`, `R16-P1-3`, `R17-P1-1`), matching `session/src/pq.rs:1092-1162`:
/// - `strict_pq` always blocks classical.
/// - `!local_pq && !strict_pq` allows classical (even when `peer_pq.pq_pinned` recorded TOFU).
/// - When `local_pq && !strict_pq`, classical is allowed ONLY when `!downgrade_detected`, the
///   user explicitly approved `allow_classical_exception`, AND either the peer was never
///   PQ-pinned (including approved `ServerPqDisabled` fallback) or the peer published a newer
///   verified signed PQ-OFF manifest (`pinned_manifest_seq > 0 && !peer_pq_capable`).
pub(super) fn classical_policy_blocked(
    strict_pq: bool,
    local_pq: bool,
    peer_pq: &session::PeerPqState,
) -> bool {
    strict_pq
        || (local_pq
            && (classical_hard_blocked_by_pin_or_downgrade(peer_pq)
                || !peer_pq.allow_classical_exception))
}

/// Whether archived classical sessions in `contact.session.others` may be retained and have
/// relay write tokens registered (`R13-P1-1`, `R14-P1-1`, `R16-P1-3`, `R17-P1-1`). Always `false`
/// once an active PQ session exists, `strict_pq` is enabled, or an explicit `pin_pq` invitation
/// is applied.
pub(super) fn allow_earlier_classical_sessions(
    strict_pq: bool,
    local_pq: bool,
    active_is_pq: bool,
    peer_pq: &session::PeerPqState,
    explicit_pin_pq: bool,
    explicit_allow_classical: bool,
) -> bool {
    if strict_pq || explicit_pin_pq || active_is_pq {
        return false;
    }
    if !local_pq {
        return true;
    }
    if classical_hard_blocked_by_pin_or_downgrade(peer_pq) {
        return false;
    }
    explicit_allow_classical || peer_pq.allow_classical_exception
}

/// Whether authenticated upload checkpoint `cp` (with validated 16-byte `cp_id`) corresponds to
/// outbox entry `o` (`R16-P2-7`):
/// - When `o.attachment_id` is populated, compare attachment IDs directly.
/// - Otherwise match by `cp.upload_state` + `cp.history_index` (including valid `history_index == 0`
///   for `UPLOAD_STATE_WAITING` / `UPLOAD_STATE_ANNOUNCED`, while NEVER matching unannounced
///   `UPLOAD_STATE_STARTED` checkpoints whose `history_index == 0` is a sentinel).
pub(super) fn checkpoint_matches_outbox(
    cp: &crate::vault::UploadCheckpoint,
    cp_id: &[u8; 16],
    o: &crate::vault::Outgoing,
) -> bool {
    if o.non_attachment {
        return false;
    }
    if o.awaits_upload {
        return matches!(cp.upload_state, crate::vault::UPLOAD_STATE_WAITING | 0)
            && !cp.has_started_state()
            && (o.attachment_id.as_slice() == cp_id.as_slice()
                || (o.attachment_id.is_empty() && cp.history_index == o.history_index));
    }
    if cp.upload_state == crate::vault::UPLOAD_STATE_WAITING {
        return false;
    }
    if o.attachment_id.len() == 16 {
        return o.attachment_id.as_slice() == cp_id.as_slice();
    }
    // R63-P1-6 + R72-P1-2: Non-waiting rows with empty or malformed (`len() != 16`) `attachment_id`
    // match an `UPLOAD_STATE_ANNOUNCED` or legacy `upload_state == 0` checkpoint at
    // `o.history_index` so `flush` runs `slot_conflicts_with_started_upload` / disambiguation
    // before transmitting.
    matches!(cp.upload_state, crate::vault::UPLOAD_STATE_ANNOUNCED | 0)
        && cp.history_index == o.history_index
}

/// `name`, trimmed, unless it is longer than [`NAME_MAX`].
fn checked_name(name: &str) -> Result<String, String> {
    let name = name.trim();
    if name.chars().count() > NAME_MAX {
        return Err(format!("A name has at most {NAME_MAX} characters."));
    }
    Ok(name.to_string())
}
/// Milliseconds between asking for a chunk not uploaded yet, doubling up to the second...
const POLL_CHUNK_MIN: i32 = 500;
const POLL_CHUNK_MAX: i32 = 4_000;
/// ... until none came for this long, as the sender may have stopped.
const STALLED: i32 = 60_000;
/// Milliseconds before uploading a chunk again while the server cannot be reached, doubling up
/// to the second.
const RETRY_MIN: i32 = 1_000;
const RETRY_MAX: i32 = 30_000;
/// The history entries shown when a chat opens, without their files, which load when shown;
/// and read at a time to list a chat's files.
const HISTORY_SHOWN: u64 = 500;
/// Milliseconds between syncs: right after something happened, at most while idle, and while
/// the user is away, when the client has no notifications. Workers bill per request, so idle
/// pages back off, and pages left alone all but stop: the Worker and its Durable Objects then scale to
/// nothing.
const POLL_FAST: i32 = 3_000;
const POLL_SLOW: i32 = 30_000;
const POLL_AWAY: i32 = 30 * 60_000;
const POLL_STEP: i32 = 250;
/// The user is away once the page has been hidden this long, or out of focus this long, in
/// milliseconds: a glance at another tab or window keeps the notifications.
const HIDDEN_GRACE: u64 = 30_000;
const UNFOCUSED_GRACE: u64 = 5 * 60_000;
/// Milliseconds between checks of whether the user is away, while subscribed or waiting to.
const AWAY_CHECK: i32 = 1_000;
/// Milliseconds between syncs while notifications come, which only catch what they missed.
const POLL_LIVE: i32 = 300_000;
/// Milliseconds before subscribing again after the socket closed, doubling up to the second.
const RESUBSCRIBE_MIN: i32 = 1_000;
const RESUBSCRIBE_MAX: i32 = 60_000;
/// Decrypted chunks the streams keep, all of them together, as a player asks for one more than
/// once, e.g. as it seeks: beyond, the oldest go, so that however many players show, as in a file
/// browser of videos, they hold little plaintext.
const CHUNKS_DECRYPTED_KEPT: usize = 4;
/// Most clocks a chat keeps in each list of messages waiting for an event, either way: beyond,
/// the oldest are dropped, so that a chat left alone cannot grow the state, which each save
/// writes whole.
const EVENTS_KEPT: usize = 1_000;

pub struct Engine<V = Vault> {
    /// Lets callbacks and background uploads hold the engine only while they run.
    handle: std::rc::Weak<Self>,
    ui: Ui,
    inner: Rc<Mutex<Option<Inner<V>>>>,
    /// Serializes unified `mailbox.v2` fetch/ack passes without holding `self.inner` across RTTs.
    mailbox_lock: Mutex<()>,
    /// Serializes `handshake.v2` inbox `list`/`process`/`ack` pagination without holding
    /// `self.inner` across network RTTs (preventing concurrent resurrection of deleted requests).
    inbox_lock: Mutex<()>,
    /// Serializes full prekey/manifest publishes without holding `self.inner` across network RTTs.
    publish_lock: Mutex<()>,
    /// Serializes `RevokeWriteToken` and `RegisterWriteToken` RPCs across `sync()` and interactive
    /// flows (e.g. `accept_for_gen`) so a delayed cancellation revoke can never land after a newer
    /// grant registration for the same peer slot. Strictly below `peer_flush_lock` and strictly
    /// above `Engine::inner`, and disjoint from `publish_lock`, `inbox_lock`, and `mailbox_lock`.
    grant_sync_lock: Mutex<()>,
    /// Whether `take_initial_messages_with_replayed` has cleanly drained the relay inbox (`has_more
    /// == false` with zero unacked deferred items and empty `pending_inbox_acks`) since the latest
    /// unlock or inbox list start. Conservative `false` until proven clean so manual/mandatory
    /// publishes preserve `oldest_evictable_signed_prekey` instead of destroying a key needed by a
    /// `listed = 1` greeting.
    inbox_drained_clean: Cell<bool>,
    /// Monotonic vault lifecycle generation bumped on every create/unlock and synchronously inside
    /// [`Engine::teardown_on_pagehide`] so any in-flight async continuation aborts cleanly without
    /// mutating IndexedDB or repopulating `Ui` signals.
    vault_generation: Rc<Cell<u64>>,
    /// Set synchronously inside [`Engine::teardown_on_pagehide`]: if `self.inner` was held by an
    /// in-flight async task during `pagehide`, [`InnerGuard::drop`] immediately takes and drops
    /// `Inner` as soon as that task exits the mutex.
    shutting_down: Rc<Cell<bool>>,
    /// Synchronous close handle for the active notification WebSocket, invoked directly on
    /// `pagehide` without awaiting `self.inner`.
    ws_close: RefCell<Option<CloseHandle>>,
    /// Monotonic timestamp (ms) since the page has been hidden or out of focus, if it is.
    away_since: Cell<Option<u64>>,
    /// Active attachment uploads, local file sources, and cancellation state.
    uploads: UploadRegistry,
    /// Active service-worker media streams, decrypted chunk LRU cache, and inflight chunk waiters.
    media: MediaStreams,
    /// Outbox FIFO queue, sync wake flag, sign-in holds, approval backoff, and per-peer flush locks.
    queue: SendQueue,
    /// Vault unlock guard, sign-in / `NewChat` submission flow, publish-wait flags, and clock skew.
    startup: StartupFlow,
    /// Open-chat navigation tracker, displayed history window, per-row signals, and delete counter.
    open_chat: OpenChatState,
}

/// Lightweight liveness handle captured by detached background tasks spawned from `&self` methods
/// so they never write scrubbed UI state after manual lock or `pagehide` teardown (`R35-P2-8`).
#[derive(Clone)]
pub(super) struct LiveToken {
    vault_generation: Rc<Cell<u64>>,
    shutting_down: Rc<Cell<bool>>,
    vgen: u64,
}

impl LiveToken {
    pub(super) fn is_live(&self) -> bool {
        !self.shutting_down.get()
            && !crate::glue::lock_released()
            && self.vault_generation.get() == self.vgen
    }
}

/// Loaded history page returned by [`Engine::load_history_window`] together with its read-tracking
/// entries.
struct LoadedHistoryPage {
    messages: Vec<MessageView>,
    loaded_start: u64,
    entries: Vec<DisplayedEntry>,
}

/// Whether the browser tab is currently visible (always `true` in native tests).
#[cfg(target_arch = "wasm32")]
pub(super) fn is_page_visible() -> bool {
    !document().hidden()
}

#[cfg(not(target_arch = "wasm32"))]
pub(super) fn is_page_visible() -> bool {
    true
}

/// Result of [`Engine::load_history`], distinguishing a missing contact from a vault load failure.
enum LoadedHistory {
    Missing,
    Loaded(LoadedHistoryPage),
    Failed(String),
}

/// Result of [`Engine::open`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OpenOutcome {
    /// The requested chat (or chat list) is now active on screen.
    Opened,
    /// A newer [`Engine::open`] or chat deletion superseded this call before it completed.
    Superseded,
    /// The request could not be opened (vault locked, own identity key, or unknown contact).
    Ignored,
}

/// SHA-256 digest of an attachment key, binding plaintext/file caches without storing raw keys as map keys.
pub(crate) fn attachment_key_hash(key: &[u8]) -> [u8; 32] {
    Sha256::digest(key).into()
}

/// Cache key binding a local file to its exact `(peer, attachment_id, key_hash)`.
pub(crate) type AttachmentKey = (PublicKey, [u8; 16], [u8; 32]);

/// Cache key binding a stream chunk to its exact
/// `(peer, conversation_gen, outgoing, attachment_id, key_hash, size, chunk_index)`
/// (`R35-P2-6`, `R36-P2-9`, `R37-P3-2`).
pub(crate) type ChunkOf = (PublicKey, u64, bool, [u8; 16], [u8; 32], u64, u32);

/// Shared decrypted stream chunk buffer, zeroized on drop when the last reference clears.
pub type DecryptedChunk = Rc<Zeroizing<Vec<u8>>>;

/// Result of saving post-quantum encryption preferences in [`Engine::set_pq_config`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PqSaveOutcome {
    /// Config matched current vault state and no publish was pending.
    Unchanged,
    /// Config was saved locally and updated prekeys/manifest were published to the server.
    Published,
    /// Config was saved locally; publishing updated prekeys requires signing in first.
    SavedLocallyNeedsSignIn,
    /// Config was saved locally; publishing updated prekeys will retry once connected.
    SavedLocallyPendingPublish,
}

/// What was sent, waiting its turn to go: a message, or a file, which is read, or starts
/// uploading, first.
pub enum Sending {
    Content(PublicKey, Kind),
    File(PublicKey, web_sys::File),
}

impl Sending {
    pub(super) fn peer(&self) -> PublicKey {
        match self {
            Self::Content(peer, _) | Self::File(peer, _) => *peer,
        }
    }
}

/// RAII mutex guard over `Engine::inner` that automatically wipes `Inner` on exit if synchronous
/// `pagehide` teardown fired while this guard was held across an `.await`.
pub(super) struct InnerGuard<'a, V> {
    engine: &'a Engine<V>,
    guard: futures_util::lock::MutexGuard<'a, Option<Inner<V>>>,
}

impl<V> std::ops::Deref for InnerGuard<'_, V> {
    type Target = Option<Inner<V>>;
    fn deref(&self) -> &Self::Target {
        &self.guard
    }
}

impl<V> std::ops::DerefMut for InnerGuard<'_, V> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.guard
    }
}

impl<V> Drop for InnerGuard<'_, V> {
    fn drop(&mut self) {
        if self.engine.shutting_down.get() {
            let _ = self.guard.take();
        }
    }
}

/// Outbox head currently in flight in `Engine::flush`'s lock-free `PushV2` RPC (or already
/// accepted by the relay and awaiting local `commit_outbox_item` persistence), protecting it
/// from concurrent `requeue_sealed` unsealing until its local commit settles.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct InFlightPush {
    pub(super) conversation_gen: u64,
    pub(super) history_index: u64,
    pub(super) clock: u64,
    pub(super) session_id: Option<[u8; 32]>,
    pub(super) relayed: bool,
}

/// The unlocked client.
pub(super) struct Inner<V = Vault> {
    vault: V,
    /// Monotonic `glue::lock_generation()` captured when this `Inner` was constructed so any
    /// persistence attempt that outlives `pagehide` fails closed even before touching `V`.
    lock_generation: u64,
    /// The server's address.
    server: String,
    /// Canonical expected server audience derived from `server` via `expected_audience_from_url`.
    audience: String,
    /// Server PQ availability discovered via `check_server_info`.
    server_pq: ServerPqStatus,
    /// Monotonic epoch bumped whenever a `GetServerInfo` probe starts or a publish/refill/initial
    /// outcome updates `server_pq`, so stale delayed `GetServerInfo` replies are discarded.
    server_pq_epoch: u64,
    /// Last known server-stored classical OPK count (baseline at last publish or refill response,
    /// before subtracting `state.used_one_time_prekeys`).
    last_server_classical_opks: Option<u32>,
    /// Last known server-stored PQOPK counts keyed by `PqSuite` (baseline at last publish or
    /// `RefillPrekeysResponse`, before subtracting `used_pq_by_suite`).
    last_server_pq_opks_by_suite: Option<std::collections::BTreeMap<session::PqSuite, u32>>,
    /// PQ suites confirmed advertised by the relay's current published manifest (updated ONLY on
    /// full publish and verified `GetManifest` reconciliation, never overwritten by
    /// `RefillPrekeysResponse` whose `GROUP BY suite` omits 0-row exhausted suites — `R11-P2-2`).
    confirmed_relay_pq_suites: Option<std::collections::BTreeSet<session::PqSuite>>,
    /// PQ suites rejected by the relay (`Protocol` / `SuiteNotOffered`) while `needs_publish` is
    /// deferred so subsequent syncs do not repeat refused PQ refill RPCs (`R11-P3-2`). Cleared
    /// once a full publish succeeds or `needs_publish` clears.
    deferred_refill_rejected_pq_suites: std::collections::BTreeSet<session::PqSuite>,
    /// Per-suite PQOPKs consumed locally since the latest publish or refill baseline.
    used_pq_by_suite: std::collections::BTreeMap<session::PqSuite, u32>,
    /// Exact classical OPKs currently believed queued on the relay in FIFO order (front = next to
    /// be claimed by `ClaimBundle`). `Some` after a full publish; `None` after reload, publish
    /// reconciliation, or pool desync (`R10-P2-5`).
    relay_classical_opk_queue: Option<std::collections::VecDeque<PublicKey>>,
    /// Exact classical OPKs already popped from the relay FIFO queue (proven by a `RefillPrekeys`
    /// response) whose greetings have not yet been accepted locally (`R10-P2-5`).
    relay_claimed_classical_opks: HashSet<PublicKey>,
    /// Classical OPKs accepted locally via `open_initial` since the latest publish/refill baseline.
    accepted_classical_since_baseline: HashSet<PublicKey>,
    /// Per-suite exact PQOPK IDs currently believed queued on the relay in FIFO order (`R10-P2-5`).
    relay_pq_opk_queue_by_suite: Option<
        std::collections::BTreeMap<
            session::PqSuite,
            std::collections::VecDeque<session::PqPrekeyId>,
        >,
    >,
    /// Per-suite exact PQOPK IDs already popped from the relay FIFO queue whose greetings have not
    /// yet been accepted locally (`R10-P2-5`).
    relay_claimed_pq_opks_by_suite:
        std::collections::BTreeMap<session::PqSuite, HashSet<session::PqPrekeyId>>,
    /// Per-suite PQOPK IDs accepted locally via `open_initial` since the latest publish/refill
    /// baseline.
    accepted_pq_since_baseline:
        std::collections::BTreeMap<session::PqSuite, HashSet<session::PqPrekeyId>>,
    /// Whether an empty-OPK greeting on `current_signed_prekey` requested a bounded classical refill
    /// probe (`R12-P2-4`). Cleared once the probe succeeds or hits `LimitExceeded`.
    classical_fallback_probe_pending: bool,
    /// Unix ms timestamp before which classical empty-OPK greetings will not trigger another
    /// refill probe (set for 1h when a probe confirms the relay still had stocked OPKs, matching
    /// the Worker's hourly OPK claim budget — `R12-P2-4`).
    classical_fallback_probe_cooldown_until: u64,
    /// PQ suites for which a last-resort greeting on `current_signed_prekey` requested a bounded
    /// refill probe (`R12-P2-4`, `R12-P2-5`).
    pq_fallback_probe_pending: std::collections::BTreeSet<session::PqSuite>,
    /// Per-suite Unix ms cooldown timestamp after a PQ last-resort probe confirmed stocked relay
    /// PQOPKs (`R12-P2-4`).
    pq_fallback_probe_cooldown_until: std::collections::BTreeMap<session::PqSuite, u64>,
    /// What is saved besides the client and the contacts, which are kept below.
    state: AppState,
    /// Encrypted inbox initials retained in the separate `deferred` vault sidecar record.
    deferred_initials: Vec<DeferredInitial>,
    /// Earliest timestamps (Unix ms) at which unsupported carried initials referencing an SPK
    /// were retained, bounding signed-prekey preservation across rotations.
    carried_deferred_timestamps: Vec<CarriedDeferredTimestamp>,
    /// Raw mailbox envelopes buffered for stalled/quarantined/rekeying peers so the unified
    /// mailbox cursor advances immediately for all active peers.
    deferred_envelopes: Vec<DeferredEnvelope>,
    client: Client<Connect>,
    contacts: Vec<Contact>,
    /// Unreadable records retained verbatim until explicitly deleted.
    isolated_contacts: Vec<ContactState>,
    /// History namespaces reserved by unreadable contacts with no healthy active record.
    isolated_peers: HashSet<PublicKey>,
    /// A non-rollbackable state change still needs a successful transaction.
    unsaved_state: bool,
    /// Inbox IDs to commit with their deferred ciphertext before they become eligible for ack.
    deferred_acks_after_save: Vec<u64>,
    /// A later transaction committed that change. Refresh contact and identity views on sync.
    contacts_dirty_late: bool,
    /// History records that a save failed to write after what they record could not be undone:
    /// initial messages, which the server deleted once taken, and the greeting of a chat started.
    /// Each save writes them too, until one succeeds, so that the history has no gap.
    unsaved: Vec<(PublicKey, u64, HistoryEntry)>,
    /// Requeued outbox records that a save failed to write after an accepted replacement session
    /// reset `outbox[*].sealed = false` in memory. Each save writes them before any caller
    /// `outgoing` updates until one succeeds so `seal_next` never reads stale empty-content
    /// sealed outbox records from IndexedDB.
    unsaved_outbox: Vec<(PublicKey, u64, Option<OutgoingRecord>)>,
    /// The chats whose records left unsaved a save wrote, which then show them.
    saved_late: Vec<PublicKey>,
    /// Per-peer outbox head currently in flight in `PushV2`, deferred from `requeue_sealed`
    /// unsealing until the push result commits or fails.
    in_flight_push: HashMap<PublicKey, InFlightPush>,
    /// Vault-session-wide attachment-ID index across all live and isolated contacts' history
    /// entries and unsealed legacy outbox records (`R69-P1-2`, `R69-P2-9`, `R70-P3-2`). Populated
    /// lazily once per unlocked session (left `None` on transient IDB errors) and updated
    /// incrementally on every committed `save_with` / `promote_upload_with` / `forget_peer` with a
    /// global refcount map so relay-assigned upload-ID collision lookups run in true `O(1)`.
    history_attachment_ids: Option<HistoryAttachmentIdIndex>,
}

/// Companion per-peer and global-refcount index of persisted attachment IDs (`R70-P3-2`) so
/// collision probes are `O(1)` regardless of contact count while `forget_peer` removes exactly the
/// deleted peer's references.
#[derive(Default)]
pub(super) struct HistoryAttachmentIdIndex {
    by_peer: HashMap<PublicKey, HashSet<[u8; 16]>>,
    counts: HashMap<[u8; 16], usize>,
}

impl HistoryAttachmentIdIndex {
    fn insert(&mut self, peer: PublicKey, id: [u8; 16]) {
        if self.by_peer.entry(peer).or_default().insert(id) {
            *self.counts.entry(id).or_insert(0) += 1;
        }
    }

    fn insert_peer_set(&mut self, peer: PublicKey, ids: HashSet<[u8; 16]>) {
        if ids.is_empty() {
            return;
        }
        for id in ids {
            self.insert(peer, id);
        }
    }

    fn remove_peer(&mut self, peer: &PublicKey) {
        if let Some(ids) = self.by_peer.remove(peer) {
            for id in ids {
                if let std::collections::hash_map::Entry::Occupied(mut entry) =
                    self.counts.entry(id)
                {
                    let count = entry.get_mut();
                    *count = count.saturating_sub(1);
                    if *count == 0 {
                        entry.remove();
                    }
                }
            }
        }
    }

    pub(super) fn contains(&self, id: &[u8; 16]) -> bool {
        self.counts.contains_key(id)
    }
}

/// Which server RPC surface produced a protocol error, controlling whether `Unimplemented`
/// should trip the global `Ui::update_required` banner.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum ProtocolRpcScope {
    /// Required core `handshake.v2` / `mailbox.v2` RPCs.
    CoreV2,
    /// Optional `attachment.v1` upload/download/delete RPCs.
    #[cfg_attr(not(test), allow(dead_code))]
    Attachment,
}

/// Whether `error` on an RPC in `scope` should trip the global `Ui::update_required` banner
/// (and slow foreground polling to `POLL_LIVE`).
///
/// The core v2 handler must report a confirmed Connect `Unimplemented` server refusal.
pub(super) fn should_require_update_for_rpc(
    scope: ProtocolRpcScope,
    error: &session::Error,
) -> bool {
    scope == ProtocolRpcScope::CoreV2
        && error.is_server_refusal()
        && error.is_connect_error()
        && error.kind() == ErrorKind::Unimplemented
}

impl Engine<Vault> {
    pub fn new(ui: Ui) -> Rc<Self> {
        Self::empty(ui)
    }
}

#[cfg(test)]
impl<V: VaultStore> Engine<V> {
    /// Construct an already-unlocked engine backed by `inner` for deterministic async tests.
    pub(super) fn with_inner(ui: Ui, inner: Inner<V>) -> Rc<Self> {
        let engine = Self::empty(ui);
        engine.bump_vault_generation();
        engine
            .startup
            .set_can_sign_in_here(same_server(&inner.server, &origin()));
        engine.ui.me.set(Some(inner.me()));
        engine.refresh_contacts(&inner);
        engine.ui.isolated_contacts.set(inner.isolated_views());
        engine.ui.phase.set(Phase::Unlocked);
        *engine.inner.try_lock().expect("fresh engine mutex") = Some(inner);
        engine
    }
}

impl<V: VaultStore> Engine<V> {
    fn live_token(&self, vgen: u64) -> LiveToken {
        LiveToken {
            vault_generation: self.vault_generation.clone(),
            shutting_down: self.shutting_down.clone(),
            vgen,
        }
    }

    fn empty(ui: Ui) -> Rc<Self> {
        let engine = Rc::new_cyclic(|handle| Self {
            handle: handle.clone(),
            ui,
            inner: Rc::new(Mutex::new(None)),
            mailbox_lock: Mutex::new(()),
            inbox_lock: Mutex::new(()),
            publish_lock: Mutex::new(()),
            grant_sync_lock: Mutex::new(()),
            inbox_drained_clean: Cell::new(false),
            vault_generation: Rc::new(Cell::new(0)),
            shutting_down: Rc::new(Cell::new(false)),
            ws_close: RefCell::new(None),
            away_since: Cell::new(None),
            uploads: UploadRegistry::default(),
            media: MediaStreams::default(),
            queue: SendQueue::default(),
            startup: StartupFlow::default(),
            open_chat: OpenChatState::default(),
        });
        // Register synchronous `pagehide` teardown BEFORE releasing the exclusive Web Lock.
        let weak = engine.handle.clone();
        glue::on_pagehide(move || {
            if let Some(engine) = weak.upgrade() {
                engine.teardown_on_pagehide();
            }
        });
        // Whatever the server refuses for the sign-in, the user is asked to sign in.
        let weak = engine.handle.clone();
        transport::on_sign_in_required(move || {
            if let Some(engine) = weak.upgrade() {
                engine.refused_for_sign_in();
            }
        });
        let weak = engine.handle.clone();
        transport::on_clock_skew(move |offset_ms| {
            if let Some(engine) = weak.upgrade() {
                engine.warn_clock_skew(offset_ms);
            }
        });
        engine
    }

    /// Validate that no vault is currently installed BEFORE advancing `vault_generation` so a
    /// rejected duplicate `create()` or `unlock()` call never kills the live vault's background
    /// sync or notification listener tasks (`R45-P2-14`).
    async fn begin_open_generation(&self) -> Result<u64, VaultOpenError> {
        if self.lock_inner().await.is_some() {
            return Err(VaultOpenError::Failed(
                "The vault is already unlocked.".to_string(),
            ));
        }
        let vgen = self.bump_vault_generation();
        if !self.is_live(vgen) {
            return Err(VaultOpenError::Cancelled);
        }
        Ok(vgen)
    }

    pub(super) fn bump_vault_generation(&self) -> u64 {
        let next = self.vault_generation.get().wrapping_add(1).max(1);
        self.vault_generation.set(next);
        self.inbox_drained_clean.set(false);
        next
    }

    pub(super) fn vault_gen(&self) -> u64 {
        self.vault_generation.get()
    }

    /// Whether synchronous `pagehide` / manual-lock teardown has started.
    pub fn is_shutting_down(&self) -> bool {
        self.shutting_down.get()
    }

    /// Whether `vgen` still matches the active vault lifecycle generation and `pagehide` has not
    /// revoked this page.
    pub(super) fn is_live(&self, vgen: u64) -> bool {
        !self.shutting_down.get()
            && self.vault_generation.get() == vgen
            && !crate::glue::lock_released()
    }

    /// Acquire `self.inner` through [`InnerGuard`], clearing `Inner` immediately if teardown has
    /// started (and on drop if teardown fires while this guard is held across an `.await`).
    pub(super) async fn lock_inner(&self) -> InnerGuard<'_, V> {
        let mut guard = self.inner.lock().await;
        if self.shutting_down.get() || crate::glue::lock_released() {
            let _ = guard.take();
        }
        InnerGuard {
            engine: self,
            guard,
        }
    }

    /// Synchronously revoke the active vault generation and scrub all sensitive in-memory,
    /// worker, WebSocket, media-port, blob-URL, DOM, and title state. Invoked directly inside
    /// `glue.rs`'s `pagehide` handler BEFORE releasing the exclusive Web Lock (and before manual
    /// vault lock reloads). Idempotent.
    pub fn teardown_on_pagehide(&self) {
        // 1. Bump both Engine and glue generations synchronously before anything else.
        self.shutting_down.set(true);
        self.bump_vault_generation();
        crate::glue::bump_lock_generation();

        // 2. Synchronously cancel and terminate any in-flight KDF worker.
        crate::kdf_worker::cancel_active();

        // 3. Synchronously close the live notification WebSocket without awaiting `self.inner`.
        if let Some(handle) = self.ws_close.borrow_mut().take() {
            handle.close();
        }

        // 4. Synchronously abort and close all active service-worker media ports.
        crate::glue::close_all_media_ports();

        // 5. Synchronously cancel pending previews and revoke all live `blob:` URLs.
        crate::app::cancel_pending_previews();
        crate::app::revoke_all_blob_urls();

        // 6. Synchronously terminate all live preview workers and reject pending calls.
        crate::workers::terminate_all();

        // 7. Clear transient engine sub-struct caches and invalidate in-flight navigation/submissions.
        self.uploads.clear_on_teardown();
        self.media.clear_on_teardown();
        self.queue.clear_on_teardown();
        self.startup.clear_on_teardown();

        // 8. Synchronously clear displayed messages, scrub ALL sensitive `Ui` signals, and reset
        //    `document.title` to generic `"E2EE Chat"` (no unread counts or peer names).
        self.open_chat.clear_on_teardown(&self.ui);
        let _ = self.ui.me.try_set(None);
        let _ = self.ui.contacts.try_set(vec![]);
        let _ = self.ui.isolated_contacts.try_set(vec![]);
        let _ = self.ui.open.try_set(None);
        let _ = self.ui.has_older_messages.try_set(false);
        let _ = self.ui.deleted_peer.try_set(None);
        let _ = self.ui.uploads.try_set(vec![]);
        let _ = self.ui.held.try_set(HashSet::new());
        let _ = self.ui.gone.try_set(HashSet::new());
        let _ = self.ui.dialog.try_set(None);
        let _ = self.ui.viewer.try_set(None);
        let _ = self.ui.opening.try_set(None);
        let _ = self.ui.streaming.try_set(None);
        let _ = self.ui.log.try_set(vec![]);
        let _ = self.ui.notice.try_set(None);
        let _ = self.ui.update_required.try_set(None);
        let _ = self.ui.live.try_set(false);
        let _ = self.ui.syncing.try_set(false);
        let _ = self.ui.away.try_set(false);
        let _ = self.ui.link.try_set(Link::Connecting);
        let _ = self.ui.phase.try_set(Phase::Locked);
        #[cfg(target_arch = "wasm32")]
        if let Some(doc) = web_sys::window().and_then(|w| w.document()) {
            doc.set_title("E2EE Chat");
        }

        // 9. Take and drop `Inner` synchronously if uncontended; if held across an `.await`,
        //    `InnerGuard::drop` takes/drops `Inner` immediately on lock exit while `is_live(vgen)`
        //    and `ensure_vault_lock_owned()` prevent any post-`pagehide` IDB or `Ui` writes.
        if let Some(mut guard) = self.inner.try_lock() {
            let _ = guard.take();
        }
    }

    pub(super) fn clear_approval_backoff(&self, peer: &PublicKey) {
        self.queue.clear_approval_backoff(peer);
    }

    /// Log and notify the user once per drift episode when the device clock disagrees with the
    /// server beyond [`session::DEFAULT_MAX_TRUSTED_DRIFT_MS`].
    pub(super) fn warn_clock_skew(&self, offset_ms: i64) {
        if self.shutting_down.get() || crate::glue::lock_released() {
            return;
        }
        if self.startup.mark_clock_skew_warned() {
            let hours = offset_ms.unsigned_abs() / (60 * 60 * 1000);
            self.ui.log(format!(
                "device clock drift exceeds trusted limit ({hours}h): {CLOCK_SKEW_MESSAGE}"
            ));
            self.ui.notify(CLOCK_SKEW_MESSAGE);
        }
    }

    /// Surface a persistent upgrade/refresh banner when the server rejects this client's protocol
    /// (e.g. a confirmed `ErrorKind::Unimplemented` server refusal on core v2 RPCs).
    pub(super) fn require_update(&self, reason: impl Into<String>) {
        if self.shutting_down.get() || crate::glue::lock_released() {
            return;
        }
        let message = normalize_update_reason(&reason.into());
        let already_shown = self.ui.update_required.with_untracked(Option::is_some);
        if !already_shown {
            self.ui.log(format!("update required: {message}"));
            self.ui.notify(message.clone());
        }
        self.ui.update_required.set(Some(message));
    }

    /// If `error` is a confirmed `ErrorKind::Unimplemented` server refusal on a core v2
    /// procedure (`handshake.v2` / `mailbox.v2`), prompt the user to refresh/upgrade the page.
    /// Attachment errors (`ProtocolRpcScope::Attachment`) never trigger the global update banner.
    pub(super) fn check_protocol_error(&self, scope: ProtocolRpcScope, error: &session::Error) {
        if should_require_update_for_rpc(scope, error) {
            self.require_update(describe(error));
        }
    }

    /// Protocol error classification for `SendInitialV2`: a PQ v2 greeting (`version >= 2`)
    /// legitimately receives `Unimplemented` when a relay turns PQ off, so it MUST NOT trigger
    /// the global `update_required` banner (which terminates live WS notifications for every chat).
    pub(super) fn check_send_initial_protocol_error(
        &self,
        inner: &mut Inner<V>,
        outgoing_is_pq: bool,
        error: &session::Error,
    ) -> bool {
        if outgoing_is_pq && error.is_server_refusal() && error.kind() == ErrorKind::Unimplemented {
            if inner.server_pq != ServerPqStatus::Disabled {
                inner.set_server_pq(ServerPqStatus::Disabled);
                self.ui.me.set(Some(inner.me()));
            } else {
                inner.bump_server_pq_epoch();
            }
            return false;
        }
        if should_require_update_for_rpc(ProtocolRpcScope::CoreV2, error) && !outgoing_is_pq {
            self.require_update(describe(error));
            true
        } else {
            false
        }
    }

    /// Send `what` once everything sent before it went: messages go in the order they were
    /// sent, as the ratchet numbers them in the order it encrypts them. Sending each at once
    /// would not keep that order, as a file waits to be read, an attachment for its upload to
    /// start, and each waits for the lock, all of which let what was sent later go first.
    pub fn queue(self: &Rc<Self>, what: Sending) {
        if self.queue.enqueue(what) {
            let engine = self.clone();
            spawn_local(async move { engine.drain().await });
        }
    }

    /// Send what was sent, a message at a time, until none is left.
    async fn drain(self: Rc<Self>) {
        let vgen = self.vault_gen();
        let _guard = scopeguard::guard((), |()| self.queue.finish_draining());
        loop {
            if !self.is_live(vgen) {
                break;
            }
            let Some(next) = self.queue.pop_front() else {
                break;
            };
            let sent = match next {
                Sending::Content(peer, content) => self.send(peer, content).await,
                Sending::File(peer, file) => self.send_file(peer, file).await,
            };
            if !self.is_live(vgen) {
                break;
            }
            if let Err(e) = sent {
                self.ui.notify(e);
            }
        }
    }

    /// Send `file` to `peer`: all files (including 0-byte files) route unconditionally through
    /// the chunked encrypted attachment path (`attachment.v1`) so mailbox envelopes stay bounded.
    async fn send_file(
        self: &Rc<Self>,
        peer: PublicKey,
        file: web_sys::File,
    ) -> Result<(), String> {
        let name = file.name();
        let bytes = file.size() as u64;
        if bytes > MAX_FILE_SIZE as u64 {
            return Err(format!(
                "{name} is {}; files go up to {}.",
                size_u64(bytes),
                size_u64(MAX_FILE_SIZE as u64)
            ));
        }
        self.send_attachment(peer, ChunkSource::File(file)).await
    }

    /// The signals it keeps up to date.
    pub fn ui(&self) -> Ui {
        self.ui
    }

    /// Query `/auth` without side effects.
    async fn check_signed_in(&self) -> Result<Option<SignIn>, String> {
        let server = self.server().await?;
        let (status, answer) = transport::call(&server, "GET", "/auth", None).await?;
        if status != 200 {
            return Err(format!("the server answered {status}"));
        }
        Ok(SignIn::from_json(&answer))
    }

    /// Resume held peers, pending prekey publishing, and waiting uploads after observing a valid
    /// server sign-in (either via [`sign_in`](Self::sign_in) or an external sign-in discovered by
    /// [`signed_in`](Self::signed_in)).
    async fn resume_after_sign_in(&self, vgen: u64) {
        self.on_origin_auth_proven_async(vgen).await;
        if !self.is_live(vgen) {
            return;
        }
        self.startup.on_resume_after_sign_in();
        self.wake();
    }

    /// Who this browser is signed in to the server as, if anyone, which storing files there
    /// takes. If an external sign-in is observed (e.g. on another of the server's pages), resumes
    /// held peers, prekey publishing, and waiting uploads.
    pub async fn signed_in(self: &Rc<Self>) -> Result<Option<SignIn>, String> {
        let vgen = self.vault_gen();
        let signed_in = self.check_signed_in().await?;
        if !self.is_live(vgen) {
            return Err("locked".into());
        }
        if signed_in.is_some() {
            self.resume_after_sign_in(vgen).await;
            if !self.is_live(vgen) {
                return Err("locked".into());
            }
            let engine = self.clone();
            spawn_local(async move {
                engine.start_waiting_uploads().await;
            });
        }
        Ok(signed_in)
    }

    /// Sign in to the server with its `password`: what waited for it goes then.
    pub async fn sign_in(self: &Rc<Self>, password: &str) -> Result<SignIn, String> {
        let vgen = self.vault_gen();
        let server = self.server().await?;
        if !self.is_live(vgen) {
            return Err("locked".into());
        }
        // Its cookie is the server's, which only the server's own page keeps and sends; another
        // origin's calls to it cannot even read its answer.
        if !same_server(&server, &origin()) {
            return Err(
                "This page signs in only to its own server: sign in on the server's own page."
                    .to_string(),
            );
        }
        let (status, _) =
            transport::call(&server, "POST", "/auth/password", Some(password)).await?;
        if !self.is_live(vgen) {
            return Err("locked".into());
        }
        match status {
            200 => {}
            403 => return Err("Wrong password.".to_string()),
            429 => {
                return Err("Too many sign-in attempts. Wait a minute and try again.".to_string());
            }
            503 => return Err("This server takes no sign-ins: it has no password set.".to_string()),
            status => return Err(format!("The server answered {status}.")),
        }
        // Unless the browser refused the cookie, e.g. as it blocks the server's cookies.
        let signed_in = self.check_signed_in().await?.ok_or(
            "This browser kept no sign-in for the server: it may block the server's cookies.",
        )?;
        if !self.is_live(vgen) {
            return Err("locked".into());
        }
        self.resume_after_sign_in(vgen).await;
        if !self.is_live(vgen) {
            return Err("locked".into());
        }
        self.start_waiting_uploads().await;
        if self.is_live(vgen) {
            self.wake();
        }
        Ok(signed_in)
    }

    /// Sign out of the server: files wait for the next sign-in.
    pub async fn sign_out(&self) -> Result<(), String> {
        let server = self.server().await?;
        let (status, _) = transport::call(&server, "POST", "/auth/sign-out", None).await?;
        match status {
            200 => Ok(()),
            status => Err(format!("The server answered {status}.")),
        }
    }

    /// Present `dialog` only if `ui.dialog` does not already hold an equal dialog, avoiding
    /// unmounting and rebuilding an active `SignInDialog` (which would cancel its live submission
    /// and history reservation).
    pub(super) fn show_dialog_if_changed(&self, dialog: Dialog) {
        if self.shutting_down.get() || crate::glue::lock_released() {
            return;
        }
        if self
            .ui
            .dialog
            .with_untracked(|current| current.as_ref() != Some(&dialog))
        {
            self.ui.dialog.set(Some(dialog));
        }
    }

    /// Ask the user to sign in to the server, as what was sent waits for it. If `NewChat` is
    /// currently open, preserves its invitation/draft so it can resume seamlessly after sign-in.
    fn ask_sign_in(&self) {
        if self.shutting_down.get() || crate::glue::lock_released() {
            return;
        }
        let next = self
            .ui
            .dialog
            .with_untracked(|current| self.startup.on_ask_sign_in(current.as_ref()));
        if let Some(dialog) = next {
            self.show_dialog_if_changed(dialog);
        }
    }

    /// Ask the user to sign in from a background/automatic task (sync, publish, refill, farewell,
    /// greeting retry, auto-upgrade, or background chunk upload): respects `declined_sign_in`
    /// ("Not now"/Escape) and never cancels or hijacks an unrelated active `start_chat`
    /// submission (`R24-P1-1`, `R24-P2-4`).
    pub(super) fn ask_sign_in_background(&self) {
        if self.shutting_down.get() || crate::glue::lock_released() {
            return;
        }
        let next = self
            .ui
            .dialog
            .with_untracked(|current| self.startup.on_ask_sign_in_background(current.as_ref()));
        if let Some(dialog) = next {
            self.show_dialog_if_changed(dialog);
        }
    }

    /// Route a sign-in prompt to either interactive [`Self::ask_sign_in`] or background-respecting
    /// [`Self::ask_sign_in_background`].
    pub(super) fn ask_sign_in_for(&self, background: bool) {
        if background {
            self.ask_sign_in_background();
        } else {
            self.ask_sign_in();
        }
    }

    /// The server refused a call, whichever, as this browser is not signed in to it, which every
    /// write takes: ask, unless the user put it off or cancelled the in-flight startup submission.
    fn refused_for_sign_in(&self) {
        if self.shutting_down.get() || crate::glue::lock_released() {
            return;
        }
        let next = self
            .ui
            .dialog
            .with_untracked(|current| self.startup.on_refused_for_sign_in(current.as_ref()));
        if let Some(dialog) = next {
            self.show_dialog_if_changed(dialog);
        }
    }

    /// Suppress subsequent background sign-in prompts without restoring any cancelled draft
    /// (called when browser Back or an OS close dismisses `Dialog::SignIn`).
    pub fn decline_sign_in_prompts(&self) {
        self.startup.decline_background_prompts();
    }

    /// The user dismissed `SignInDialog` ("Not now" or Escape): suppress background sign-in
    /// prompts, mark any live auto-start submission cancelled, restore any preserved `NewChat` /
    /// invitation draft, and return `true` if a dialog was restored (so a native `<dialog>` cancel
    /// event keeps the modal open).
    pub fn dismiss_sign_in(&self) -> bool {
        match self.startup.dismiss_sign_in() {
            Some(restored) => {
                self.ui.dialog.set(Some(restored));
                true
            }
            None => {
                self.close_dialog_if_sign_in();
                false
            }
        }
    }

    /// Record the currently mounted `NewChat` dialog's fields so a background sign-in prompt
    /// preserves any invitation or edits.
    pub fn new_chat_mounted(
        &self,
        key: String,
        name: String,
        server: Option<String>,
        pq_pinned: bool,
    ) {
        self.startup.new_chat_mounted(key, name, server, pq_pinned);
    }

    /// Update the live `NewChat` draft as the user edits key or name.
    pub fn new_chat_edited(
        &self,
        key: String,
        name: String,
        server: Option<String>,
        pq_pinned: bool,
    ) {
        self.startup.new_chat_edited(key, name, server, pq_pinned);
    }

    /// Clear the live `NewChat` draft tracker when `NewChat` unmounts.
    pub fn new_chat_unmounted(&self) {
        self.startup.new_chat_unmounted();
    }

    /// Mark that `NewChat` has an in-flight `start_chat` submission, returning its unique ID.
    pub fn begin_new_chat_submit(&self, draft: PendingNewChat) -> u64 {
        self.startup.begin_new_chat_submit(draft)
    }

    /// Register a live `SignInDialog` auto-start task for `submission_id` so dismissal cancels it
    /// without retaining tombstones for idle dialogs.
    pub fn begin_sign_in_auto_start(&self, submission_id: u64) {
        self.startup.begin_sign_in_auto_start(submission_id);
    }

    /// Decrement the active task count for `submission_id` once its async task finishes, clearing
    /// its cancellation tombstone only once all overlapping tasks sharing `submission_id` end.
    pub fn finish_submission(&self, submission_id: u64) {
        self.startup.finish_submission(submission_id);
    }

    /// Mark a specific startup submission cancelled (e.g. on dialog unmount) so late network
    /// responses cannot reopen Sign In, send a greeting, or clobber a newer draft.
    pub fn cancel_startup_submission(&self, submission_id: u64) {
        self.startup.cancel_submission(submission_id);
    }

    /// Cancel whichever in-flight `NewChat` or auto-start `SignIn` submission is currently active
    /// (called synchronously on browser Back or native dialog cancel/close).
    pub fn cancel_active_startup_submission(&self) {
        self.startup.cancel_active_submissions();
    }

    /// Whether `submission_id` was cancelled by user Back or native dialog dismissal.
    pub fn is_submission_cancelled(&self, submission_id: u64) -> bool {
        self.startup.is_submission_cancelled(submission_id)
    }

    /// Clear any preserved `pending_new_chat` draft belonging to `submission_id` once `NewChat`
    /// has already succeeded (e.g. if a concurrent background 403 opened `SignInDialog` with this
    /// draft before `start_chat` acquired the engine mutex), without marking `submission_id`
    /// cancelled or closing `SignInDialog`.
    pub fn clear_pending_new_chat(&self, submission_id: u64) {
        self.startup.clear_pending_new_chat(submission_id);
    }

    /// Preserve a submitted `NewChat` draft (with `auto_start: true`) and immediately present
    /// `SignInDialog` cleanly when `start_chat` hits `SignInRequired`.
    pub fn require_sign_in_for_new_chat(&self, submission_id: u64, draft: PendingNewChat) {
        let dialog = self
            .startup
            .require_sign_in_for_new_chat(submission_id, draft);
        self.show_dialog_if_changed(dialog);
    }

    /// Hint for `SignInDialog` when a `NewChat` / invitation draft is waiting:
    /// `Some((auto_start, has_key))`.
    pub fn pending_new_chat_hint(&self) -> Option<(bool, bool)> {
        self.startup.pending_new_chat_hint()
    }

    /// Submission ID of a pending `auto_start: true` chat waiting behind `SignInDialog`, if any.
    pub fn pending_auto_start_id(&self) -> Option<u64> {
        self.startup.pending_auto_start_id()
    }

    /// Close the dialog only if `NewChat` is still the active dialog (avoiding clobbering
    /// `SignInDialog` if sending the greeting hit `SignInRequired` right after persisting).
    pub fn close_dialog_if_new_chat(&self) {
        if self
            .ui
            .dialog
            .with_untracked(|dialog| matches!(dialog, Some(Dialog::NewChat { .. })))
        {
            self.ui.dialog.set(None);
        }
    }

    /// Close the dialog only if `SignIn` is still the active dialog.
    pub fn close_dialog_if_sign_in(&self) {
        if self
            .ui
            .dialog
            .with_untracked(|dialog| matches!(dialog, Some(Dialog::SignIn)))
        {
            self.ui.dialog.set(None);
        }
    }

    /// Determine what `SignInDialog` should do right after `Engine::sign_in` succeeds.
    pub fn complete_sign_in_flow(&self) -> SignInSuccessAction {
        self.startup.complete_sign_in_flow()
    }

    /// Complete an automatic post-sign-in `start_chat` attempt scoped strictly to `submission_id`,
    /// closing `SignInDialog` on success or reopening `NewChat` prefilled with `err` when user
    /// attention is required.
    pub fn finish_auto_start_chat(&self, submission_id: u64, err: Option<StartChatError>) {
        let (close_sign_in, reopened) = self.startup.finish_auto_start_chat(submission_id, err);
        if close_sign_in {
            self.close_dialog_if_sign_in();
        } else if let Some(dialog) = reopened {
            self.ui.dialog.set(Some(dialog));
        }
    }

    /// Take any deferred feedback queued for a newly mounted `NewChat` dialog.
    pub fn take_new_chat_feedback(&self) -> Option<StartChatError> {
        self.startup.take_new_chat_feedback()
    }

    /// The server's address.
    async fn server(&self) -> Result<String, String> {
        let guard = self.lock_inner().await;
        Ok(guard.as_ref().ok_or("locked")?.server.clone())
    }
}

impl Engine<Vault> {
    /// Find out whether to create or unlock the vault.
    pub async fn start(&self) {
        glue::register_media_worker();
        // Two tabs on one vault would fork the sessions' ratchets. If another tab holds the lock,
        // display `Elsewhere` immediately while waiting ONLY when this tab is visible and focused,
        // so refreshing or locking a foreground tab never hands the vault to a background waiter.
        let mut lock = crate::glue::take_lock("e2ee-chat").await;
        if lock == LockStatus::HeldElsewhere
            && !crate::glue::lock_released()
            && !self.shutting_down.get()
        {
            self.ui.phase.set(Phase::Elsewhere);
            lock = crate::glue::wait_for_lock_when_active("e2ee-chat").await;
        }
        if crate::glue::lock_released() || self.shutting_down.get() {
            return;
        }
        match lock {
            LockStatus::Acquired => {}
            LockStatus::HeldElsewhere => {
                self.ui.phase.set(Phase::Elsewhere);
                return;
            }
            LockStatus::Unavailable {
                insecure_context: true,
            } => {
                self.ui.phase.set(Phase::Unavailable(
                    UnavailableReason::InsecureContext,
                    "This page requires a secure context (HTTPS or localhost) for the Web Locks \
                     API, which prevents concurrent tabs from corrupting your vault."
                        .to_string(),
                ));
                return;
            }
            LockStatus::Unavailable {
                insecure_context: false,
            } => {
                self.ui.phase.set(Phase::Unavailable(
                    UnavailableReason::LocksUnavailable,
                    "This browser does not provide the Web Locks API, so the vault cannot be \
                     opened safely without risking concurrent tab corruption."
                        .to_string(),
                ));
                return;
            }
        }
        if crate::glue::lock_released() || self.shutting_down.get() {
            return;
        }
        match Vault::inspect().await {
            Ok(_) if crate::glue::lock_released() || self.shutting_down.get() => {}
            Ok(VaultPresence::Compatible) => self.ui.phase.set(Phase::Locked),
            Ok(VaultPresence::None) => self.ui.phase.set(Phase::Create),
            Ok(VaultPresence::IncompatibleVersion(version)) => {
                self.ui.phase.set(Phase::IncompatibleVault(version));
            }
            // Offering to create one could replace a vault that is there.
            Err(crate::vault::Error::Corrupt(msg))
                if !crate::glue::lock_released() && !self.shutting_down.get() =>
            {
                self.ui
                    .phase
                    .set(Phase::Unavailable(UnavailableReason::CorruptVault, msg));
            }
            Err(e) if !crate::glue::lock_released() && !self.shutting_down.get() => {
                self.ui.phase.set(Phase::Unavailable(
                    UnavailableReason::StorageUnavailable,
                    describe(&e),
                ));
            }
            Err(_) => {}
        }
    }

    /// Create a vault with a new identity, under `passphrase`, replacing any other.
    pub async fn create(
        self: &Rc<Self>,
        name: String,
        passphrase: Zeroizing<String>,
        server: String,
        pq_enabled: bool,
        cancel: KdfCancelToken,
    ) -> Result<(), VaultOpenError> {
        if self.shutting_down.get() || crate::glue::lock_released() {
            return Err(VaultOpenError::Cancelled);
        }
        let Some(_unlock_guard) = self.startup.try_begin_unlock() else {
            return Err(VaultOpenError::Failed(
                "The vault is already being opened.".to_string(),
            ));
        };
        let vgen = self.begin_open_generation().await?;
        let raw_server = server.trim();
        let current_origin = origin();
        let (server, address) = if raw_server.is_empty() {
            let canonical =
                crate::util::validate_relay_url(&current_origin).map_err(VaultOpenError::Failed)?;
            (String::new(), canonical)
        } else {
            let canonical =
                crate::util::validate_relay_url(raw_server).map_err(VaultOpenError::Failed)?;
            // The page's own server is saved as empty, so the vault follows the page.
            let stored = if same_server(&canonical, &current_origin) {
                String::new()
            } else {
                canonical.clone()
            };
            (stored, canonical)
        };
        let audience = expected_audience_from_url(&address).map_err(|_| {
            VaultOpenError::Failed(
                "Enter a valid https:// (or http://localhost) server address.".to_string(),
            )
        })?;
        let mut client =
            Client::new(Fetch::client(&address)).with_clock(transport::clock(&address));
        let mut pq_config = PqConfig::default();
        if !pq_enabled {
            pq_config.pq_enabled = false;
            pq_config.strict_pq = false;
        }
        client
            .set_pq_config(pq_config)
            .map_err(|e| VaultOpenError::Failed(describe(&e)))?;
        let state = AppState {
            client: Some(client.state().into()),
            server,
            name: checked_name(&name).map_err(VaultOpenError::Failed)?,
            next_conversation_gen: 1,
            ..AppState::default()
        };
        let vault = Vault::create(passphrase.as_bytes(), &state, &cancel)
            .await
            .map_err(|e| match e {
                crate::vault::Error::Cancelled => VaultOpenError::Cancelled,
                other => VaultOpenError::Failed(describe(&other)),
            })?;
        drop(passphrase);
        if !self.is_live(vgen) {
            return Err(VaultOpenError::Cancelled);
        }
        if cancel.is_cancelled() {
            // The IndexedDB transaction already committed before cancellation took effect:
            // close the handle and switch the UI to the committed vault's actual state (`Locked`)
            // rather than leaving the user on the Create form.
            drop(vault);
            self.ui.phase.set(Phase::Locked);
            return Err(VaultOpenError::Cancelled);
        }
        let state = AppState {
            client: None,
            ..state
        };
        if !self
            .unlocked(
                vgen,
                Inner::new(
                    vault,
                    address,
                    audience,
                    state,
                    client,
                    vec![],
                    vec![],
                    DeferredRecord::default(),
                ),
                Some(&cancel),
            )
            .await
        {
            return Err(VaultOpenError::Cancelled);
        }
        Ok(())
    }

    /// Unlock the vault with `passphrase`.
    pub async fn unlock(
        self: &Rc<Self>,
        passphrase: Zeroizing<String>,
        cancel: KdfCancelToken,
    ) -> Result<(), VaultOpenError> {
        if self.shutting_down.get() || crate::glue::lock_released() {
            return Err(VaultOpenError::Cancelled);
        }
        let Some(_unlock_guard) = self.startup.try_begin_unlock() else {
            return Err(VaultOpenError::Failed(
                "The vault is already being opened.".to_string(),
            ));
        };
        let vgen = self.begin_open_generation().await?;
        let (vault, mut state, mut deferred) = Vault::unlock(passphrase.as_bytes(), &cancel)
            .await
            .map_err(|e| match e {
                crate::vault::Error::Cancelled => VaultOpenError::Cancelled,
                other => VaultOpenError::Failed(describe(&other)),
            })?;
        drop(passphrase);
        if !self.is_live(vgen) || cancel.is_cancelled() {
            return Err(VaultOpenError::Cancelled);
        }
        let address = address(&state.server);
        let audience = expected_audience_from_url(&address).map_err(|_| {
            VaultOpenError::Failed("the server address saved in the vault is invalid".to_string())
        })?;
        let client = state
            .client
            .take()
            .ok_or_else(|| VaultOpenError::Failed("the vault has no identity".to_string()))?;
        let client = Client::restore(
            Fetch::client(&address),
            ClientState::try_from(&client).map_err(|e| VaultOpenError::Failed(describe(&e)))?,
        )
        .with_clock(transport::clock(&address));
        let (mut contacts, mut isolated_contacts, warnings) = restore_contacts(
            std::mem::take(&mut state.contacts),
            &client.identity_key(),
            &address,
        );
        let now_ms = crate::util::now();
        let pruned = handshake::prune_invalid_inbox_acks(&mut state.pending_inbox_acks);
        let (pruned_deferred, modified_deferred) =
            handshake::sanitize_deferred_initials(&mut deferred.entries, now_ms);
        let pruned_carried_ts = handshake::prune_carried_timestamps_for_contacts(
            &mut deferred.carried_timestamps,
            contacts.iter(),
            isolated_contacts.iter(),
        );
        let pruned_envelopes = sync::prune_deferred_envelopes(
            &mut deferred.envelopes,
            &mut contacts,
            &mut isolated_contacts,
            &client.identity_key(),
            now_ms,
        );
        let mut isolated_eviction_notices: Vec<String> = Vec::new();
        for contact in &mut contacts {
            if contact.state.evicted_while_isolated > 0 {
                let count = contact.state.evicted_while_isolated;
                contact.state.evicted_while_isolated = 0;
                let label = contact.view().label();
                isolated_eviction_notices.push(format!(
                    "{count} message(s) from {label} exceeded the local offline buffer while this contact was unsupported."
                ));
            }
        }
        let mut inner = Inner::new(
            vault,
            address,
            audience,
            state,
            client,
            contacts,
            isolated_contacts,
            deferred,
        );
        if pruned > 0
            || pruned_deferred > 0
            || modified_deferred
            || pruned_carried_ts > 0
            || pruned_envelopes > 0
            || !isolated_eviction_notices.is_empty()
        {
            inner.unsaved_state = true;
        }
        let cleaned_provisional = inner.cleanup_abandoned_provisional_contacts().await;
        if !self.is_live(vgen) || cancel.is_cancelled() {
            return Err(VaultOpenError::Cancelled);
        }
        if !self.unlocked(vgen, inner, Some(&cancel)).await {
            return Err(VaultOpenError::Cancelled);
        }
        if !self.is_live(vgen) {
            return Err(VaultOpenError::Cancelled);
        }
        if !cleaned_provisional.is_empty() {
            self.ui.log(format!(
                "Cleaned up {} unfinished provisional chat(s) from a previous interrupted session.",
                cleaned_provisional.len()
            ));
        }
        if pruned > 0 {
            self.ui.log(format!(
                "Removed {pruned} invalid or duplicate inbox acknowledgement ID(s) from the vault."
            ));
        }
        if pruned_deferred > 0 {
            self.ui.log(format!(
                "Removed {pruned_deferred} invalid, duplicate, or excess deferred initial message(s) from the vault."
            ));
        }
        for notice in isolated_eviction_notices {
            self.ui.log(notice.clone());
            self.ui.notify(notice);
        }
        let warning_count = warnings.len();
        for warning in warnings {
            self.ui.log(warning);
        }
        let isolated = self.ui.isolated_contacts.with_untracked(Vec::len);
        if isolated > 0 {
            self.ui.notify(format!(
                "Vault unlocked. Isolated {isolated} corrupt contact(s). Review in Settings."
            ));
        } else if warning_count > 0 {
            self.ui.notify(format!(
                "Vault unlocked. Ignored {warning_count} corrupt duplicate contact record(s)."
            ));
        }
        Ok(())
    }

    async fn abort_cancelled_unlock(&self, vgen: u64) {
        {
            let mut slot = self.lock_inner().await;
            let _ = slot.take();
        }
        if !self.is_live(vgen) {
            return;
        }
        self.ui.me.set(None);
        self.ui.contacts.set(vec![]);
        self.ui.isolated_contacts.set(vec![]);
        self.ui.uploads.set(vec![]);
        self.ui.held.set(HashSet::new());
        self.ui.dialog.set(None);
        self.ui.phase.set(Phase::Locked);
    }

    async fn unlocked(
        self: &Rc<Self>,
        vgen: u64,
        mut inner: Inner,
        cancel: Option<&KdfCancelToken>,
    ) -> bool {
        let cancelled = || cancel.is_some_and(KdfCancelToken::is_cancelled);
        if !self.is_live(vgen) {
            return false;
        }
        if cancelled() {
            drop(inner);
            self.abort_cancelled_unlock(vgen).await;
            return false;
        }
        let can_sign_in_here = same_server(&inner.server, &origin());
        self.startup.set_can_sign_in_here(can_sign_in_here);
        self.ui.me.set(Some(inner.me()));
        self.refresh_contacts(&inner);
        self.ui.isolated_contacts.set(inner.isolated_views());
        // Uploads the page left: their files are gone with it.
        // Tuple: `(peer, id, job, forget_after_delete)`.
        let mut orphan_server_deletes: Vec<(PublicKey, [u8; 16], ServerDeleteJob, bool)> =
            Vec::new();
        let mut skip_orphan_uploads: HashSet<(PublicKey, [u8; 16])> = HashSet::new();
        let upgraded_or_pooled_ids = match inner.vault.uploads(None).await {
            Ok(uploads) => {
                let mut restore_incomplete = false;
                for (peer, pending) in uploads {
                    if !self.is_live(vgen) {
                        return false;
                    }
                    if cancelled() {
                        drop(inner);
                        self.abort_cancelled_unlock(vgen).await;
                        return false;
                    }
                    let pending_id = <[u8; 16]>::try_from(pending.id.as_slice()).ok();
                    // R63-P1-2 + R67-P1-3: Durable `forget_only` marker (all relay credentials
                    // permanently `Protocol`-refused, awaiting atomic local erasure) prevents
                    // resurrecting a cancelled started upload across reload, while never erasing a
                    // live `UPLOAD_STATE_WAITING` upload currently owned by an `awaits_upload`
                    // outbox row sharing `id`.
                    if let Some(id) = pending_id
                        && inner.has_durable_forget_only_upload(&peer, &id)
                    {
                        let live_waiting_owner = !pending.has_started_state()
                            && inner.has_live_waiting_owner_for_upload(&peer, &id, &pending);
                        // R73-P1-3 + R78-P1-6 + R79-P1-1: Preserve `PendingUpload` credentials
                        // when an active `!forget_only` tag-25 delete row OR an in-memory relay
                        // cancel coexists alongside a `forget_only` marker. When ONLY an in-memory
                        // cancel exists (no durable `!forget_only` row yet), keep BOTH
                        // `PendingUpload` AND durable `forget_only = true` intact on disk so
                        // abort/reload/waiting-only classification never escalates a passive 404
                        // into an active relay delete (`R56-P2-9`).
                        let has_durable_delete = !self.uploads.is_confirmed_deleted(&id)
                            && inner.has_durable_pending_attachment_delete_for_peer(&peer, &id);
                        let has_in_memory_cancel =
                            self.has_active_in_memory_relay_cancel_for_upload(&inner, &peer, &id);
                        if !live_waiting_owner && !has_durable_delete && has_in_memory_cancel {
                            restore_incomplete = true;
                            skip_orphan_uploads.insert((peer, id));
                            continue;
                        }
                        let preserve_upload = live_waiting_owner || has_durable_delete;
                        let saved_dels = inner.state.pending_attachment_deletes.clone();
                        inner.remove_durable_forget_only_rows(&peer, &id);
                        let res = if preserve_upload {
                            inner.save_state().await
                        } else {
                            inner.promote_upload_with(&peer, &id, None, &[], &[]).await
                        };
                        if res.is_err() {
                            inner.state.pending_attachment_deletes = saved_dels;
                            restore_incomplete = true;
                        }
                        if !self.is_live(vgen) {
                            return false;
                        }
                        if cancelled() {
                            drop(inner);
                            self.abort_cancelled_unlock(vgen).await;
                            return false;
                        }
                        if !live_waiting_owner {
                            self.prune_non_waiting_upload(&peer, &id);
                            skip_orphan_uploads.insert((peer, id));
                            continue;
                        }
                    }
                    // Done, but left behind, as forgetting it failed (or tab closed after
                    // keeping the final chunk before `forget_upload` committed).
                    // R17-P2-3: Never swallow transient `chunks_kept` or `forget_upload` errors;
                    // retain `uploads_restore_needed = true` so `sync()` retries cleanup.
                    let chunks = attachment::chunk_count(pending.size);
                    if pending.has_started_state() {
                        // R34-P2-4 + R35-P2-1 + R35-P2-5 + R37-P2-5: Check permanent
                        // `Delivery::Failed` / `gone` for ALL started (`STARTED` or `ANNOUNCED`)
                        // uploads BEFORE checking chunk completion so an already-chunk-complete
                        // failed upload still gets cancelled on the server, and defer
                        // `forget_upload` until after the server delete confirms so an offline
                        // relay or transient IDB error never discards cleanup.
                        match self
                            .started_upload_is_failed_or_gone(&inner, &peer, &pending)
                            .await
                        {
                            _ if !self.is_live(vgen) => return false,
                            Ok(
                                check @ (attachments::FailedUploadCheck::FailedOrGone(_)
                                | attachments::FailedUploadCheck::FailedWithCrossPeerLiveSibling(_)),
                            ) => {
                                if cancelled() {
                                    drop(inner);
                                    self.abort_cancelled_unlock(vgen).await;
                                    return false;
                                }
                                let (only_if_incomplete, matched_entry) = match check {
                                    attachments::FailedUploadCheck::FailedOrGone(e) => (false, e),
                                    attachments::FailedUploadCheck::FailedWithCrossPeerLiveSibling(
                                        e,
                                    ) => (true, e),
                                    attachments::FailedUploadCheck::Active => unreachable!(),
                                };
                                let mut complete_for_sibling = false;
                                if only_if_incomplete {
                                    if pending_id
                                        .is_some_and(|id| self.uploads.is_server_completed(&id))
                                        || u64::from(pending.uploaded) >= chunks
                                    {
                                        complete_for_sibling = true;
                                    } else {
                                        match inner.vault.chunks_kept(&peer, &pending.id).await {
                                            _ if !self.is_live(vgen) => return false,
                                            Ok(kept) => {
                                                if cancelled() {
                                                    drop(inner);
                                                    self.abort_cancelled_unlock(vgen).await;
                                                    return false;
                                                }
                                                if u64::from(kept) >= chunks {
                                                    complete_for_sibling = true;
                                                }
                                            }
                                            Err(_) => {
                                                restore_incomplete = true;
                                                if let Some(id) = pending_id {
                                                    skip_orphan_uploads.insert((peer, id));
                                                }
                                                continue;
                                            }
                                        }
                                    }
                                    if complete_for_sibling && let Some(id) = pending_id {
                                        self.uploads.mark_server_completed(peer, id);
                                    }
                                }
                                let target = inner.delete_job_target(&peer);
                                let job = if complete_for_sibling {
                                    None
                                } else {
                                    attachments::delete_job_for_failed_pending_with_mode(
                                        &inner.server,
                                        &pending,
                                        target,
                                        matched_entry.as_ref().and_then(|(idx, e)| {
                                            e.as_ref().as_ref().map(|entry| (*idx, entry))
                                        }),
                                        only_if_incomplete,
                                    )
                                    .or_else(|| {
                                        let id = pending_id?;
                                        matched_entry.as_ref().and_then(|(idx, entry)| {
                                            attachments::delete_job_for_orphan_entry(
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
                                if let (Some(id), Some(job)) = (pending_id, job) {
                                    skip_orphan_uploads.insert((peer, id));
                                    orphan_server_deletes.push((peer, id, job, true));
                                } else if pending_id.is_some_and(|id| {
                                    !self.uploads.is_confirmed_deleted(&id)
                                        && (inner
                                            .has_any_durable_pending_attachment_delete(&peer, &id)
                                            || self.has_active_in_memory_relay_cancel_for_upload(
                                                &inner, &peer, &id,
                                            ))
                                }) {
                                    // R60-P2-4 + R79-P1-4: Preserve `PendingUpload` credentials
                                    // while ANY unconfirmed durable tag-25 row OR active in-memory
                                    // relay cancel still awaits settlement.
                                    if let Some(id) = pending_id {
                                        if self.has_active_in_memory_relay_cancel_for_upload(
                                            &inner, &peer, &id,
                                        ) {
                                            restore_incomplete = true;
                                        }
                                        skip_orphan_uploads.insert((peer, id));
                                    }
                                } else if inner
                                    .vault
                                    .forget_upload(&peer, &pending.id)
                                    .await
                                    .is_err()
                                {
                                    restore_incomplete = true;
                                    if let Some(id) = pending_id {
                                        skip_orphan_uploads.insert((peer, id));
                                    }
                                } else if complete_for_sibling && let Some(id) = pending_id {
                                    self.retire_server_completed_for_peer_with_preserve(
                                        &inner,
                                        &peer,
                                        &id,
                                        chunks,
                                        only_if_incomplete,
                                    );
                                    if self.uploads.is_server_completed(&id)
                                        && self.ui.uploads.with_untracked(|us| {
                                            us.iter().any(|u| {
                                                u.id == id
                                                    && u.peer != peer
                                                    && u.waiting_history_index.is_none()
                                            })
                                        })
                                    {
                                        restore_incomplete = true;
                                    }
                                }
                                continue;
                            }
                            Ok(attachments::FailedUploadCheck::Active) => {}
                            Err(_) => {
                                restore_incomplete = true;
                                if let Some(id) = pending_id {
                                    skip_orphan_uploads.insert((peer, id));
                                }
                                continue;
                            }
                        }
                        let kept = match inner.vault.chunks_kept(&peer, &pending.id).await {
                            _ if !self.is_live(vgen) => return false,
                            Ok(n) => u64::from(n),
                            Err(_) => {
                                restore_incomplete = true;
                                if let Some(id) = pending_id {
                                    skip_orphan_uploads.insert((peer, id));
                                }
                                continue;
                            }
                        };
                        if cancelled() {
                            drop(inner);
                            self.abort_cancelled_unlock(vgen).await;
                            return false;
                        }
                        let id_server_completed =
                            pending_id.is_some_and(|id| self.uploads.is_server_completed(&id));
                        if id_server_completed
                            || u64::from(pending.uploaded) >= chunks
                            || kept >= chunks
                        {
                            if let Some(id) = pending_id {
                                self.uploads.mark_server_completed(peer, id);
                            }
                            // R60-P2-4 + R79-P1-4: Keep `PendingUpload` credentials intact while
                            // ANY unconfirmed durable tag-25 delete OR active in-memory relay
                            // cancel still awaits settlement.
                            if pending_id.is_some_and(|id| {
                                !self.uploads.is_confirmed_deleted(&id)
                                    && (inner.has_any_durable_pending_attachment_delete(&peer, &id)
                                        || self.has_active_in_memory_relay_cancel_for_upload(
                                            &inner, &peer, &id,
                                        ))
                            }) {
                                if let Some(id) = pending_id {
                                    if self.has_active_in_memory_relay_cancel_for_upload(
                                        &inner, &peer, &id,
                                    ) {
                                        restore_incomplete = true;
                                    }
                                    skip_orphan_uploads.insert((peer, id));
                                }
                                continue;
                            }
                            if inner.vault.forget_upload(&peer, &pending.id).await.is_err() {
                                restore_incomplete = true;
                                if let Some(id) = pending_id {
                                    skip_orphan_uploads.insert((peer, id));
                                }
                            } else if let Some(id) = pending_id {
                                // R78-P3-3 + R79-P2-1: Migrate completion to any incomplete
                                // cross-peer started sibling (and preserve peerless completion on
                                // conditional tag-25 deletes) while retiring `peer`.
                                self.retire_server_completed_for_peer_with_preserve(
                                    &inner, &peer, &id, chunks, false,
                                );
                                if self.uploads.is_server_completed(&id)
                                    && self.ui.uploads.with_untracked(|us| {
                                        us.iter().any(|u| {
                                            u.id == id
                                                && u.peer != peer
                                                && u.waiting_history_index.is_none()
                                        })
                                    })
                                {
                                    restore_incomplete = true;
                                }
                            }
                            continue;
                        }
                        // R25-P3-3 + R23-P2-2: Incomplete malformed/empty-token `STARTED` /
                        // `ANNOUNCED` rows can never resume (`upload_of` fails). Preserve the
                        // record so `pending.key` stays available for Cancel/Delete (`R23-P2-2`),
                        // and surface the corrupt error directly instead of mis-prompting
                        // `"choose the file again to go on"`.
                        if let Err(err) = attachments::upload_of(&pending) {
                            self.show_upload_for_gen(
                                &peer,
                                inner.conversation_gen(&peer).unwrap_or_default(),
                                &pending,
                                UploadState::Paused(err),
                            );
                            continue;
                        }
                    }
                    // R43-P2-1: Stale unstarted waiting upload whose outbox entry was already
                    // promoted, failed, or belongs to a different file at the same legacy
                    // empty-`attachment_id` index — verify ownership via
                    // `waiting_slot_matches_upload` so stale records are forgotten without
                    // restoring ghost paused UI cards.
                    if !pending.has_started_state() {
                        let slot_match = if let Some(id) = pending_id {
                            inner
                                .waiting_slot_matches_upload(&peer, &pending, &id)
                                .await
                        } else {
                            Ok(WaitingSlotMatch::NotOwned)
                        };
                        match slot_match {
                            _ if !self.is_live(vgen) => return false,
                            _ if cancelled() => {
                                drop(inner);
                                self.abort_cancelled_unlock(vgen).await;
                                return false;
                            }
                            Ok(WaitingSlotMatch::NotOwned) => {
                                if let Some(id) = pending_id
                                    && (inner.has_isolated_live_waiting_owner_for_upload(
                                        &peer, &id, &pending,
                                    ) || (!self.uploads.is_confirmed_deleted(&id)
                                        && inner.has_durable_pending_attachment_delete_for_peer(
                                            &peer, &id,
                                        )))
                                {
                                    skip_orphan_uploads.insert((peer, id));
                                    continue;
                                }
                                if inner.vault.forget_upload(&peer, &pending.id).await.is_err() {
                                    restore_incomplete = true;
                                }
                                continue;
                            }
                            Ok(
                                WaitingSlotMatch::Promotable(_) | WaitingSlotMatch::Unpromotable(_),
                            ) => {}
                            Err(_) => {
                                restore_incomplete = true;
                                continue;
                            }
                        }
                    }
                    if !self.is_live(vgen) {
                        return false;
                    }
                    if cancelled() {
                        drop(inner);
                        self.abort_cancelled_unlock(vgen).await;
                        return false;
                    }
                    let reason = if pending.has_started_state() {
                        "choose the file again to go on"
                    } else {
                        self.hold(&peer, pending.history_index);
                        if same_server(&inner.server, &origin()) {
                            self.uploads.set_waiting_uploads_wait_sign_in(true);
                        }
                        "choose the file again, then sign in to the server"
                    };
                    self.show_upload_for_gen(
                        &peer,
                        inner.conversation_gen(&peer).unwrap_or_default(),
                        &pending,
                        UploadState::Paused(reason.to_string()),
                    );
                }
                // R14-P2-3: Recover orphaned checkpoints whose separate `PendingUpload` record was
                // missing or corrupt from `vault.uploads(None)` so a 0-chunk or waiting orphan
                // never permanently wedges `Engine::flush` with no UI card to resume or cancel.
                let mut present_uploads: HashSet<(PublicKey, [u8; 16])> = self
                    .ui
                    .uploads
                    .get_untracked()
                    .into_iter()
                    .map(|u| (u.peer, u.id))
                    .chain(skip_orphan_uploads)
                    .collect();
                let mut orphaned_to_clean = Vec::new();
                for cp in inner.vault.tracked_upload_checkpoints(None) {
                    let Ok(cp_peer) = PublicKey::try_from(cp.peer.as_slice()) else {
                        continue;
                    };
                    let Ok(cp_id) = <[u8; 16]>::try_from(cp.id.as_slice()) else {
                        continue;
                    };
                    if present_uploads.contains(&(cp_peer, cp_id)) {
                        continue;
                    }
                    // R15-P2-5: Only classify `Ok(None)` or `Err(Error::Corrupt(_))` as an
                    // orphan; skip both valid records (`Ok(Some(_))`) and transient `Storage`
                    // read errors so temporary IDB glitches never discard a valid upload.
                    let upload_lookup = inner.vault.upload(&cp_peer, &cp_id).await;
                    if !self.is_live(vgen) {
                        return false;
                    }
                    if cancelled() {
                        drop(inner);
                        self.abort_cancelled_unlock(vgen).await;
                        return false;
                    }
                    match upload_lookup {
                        Ok(None) | Err(crate::vault::Error::Corrupt(_)) => {}
                        Ok(Some(_)) => continue,
                        Err(_) => {
                            restore_incomplete = true;
                            continue;
                        }
                    }
                    let live_waiting_cp =
                        inner.has_live_waiting_owner_for_checkpoint(&cp_peer, &cp, &cp_id);
                    if inner.has_durable_forget_only_upload(&cp_peer, &cp_id) {
                        // R73-P1-3 + R78-P1-6 + R79-P1-1: Keep BOTH orphan checkpoint and durable
                        // `forget_only = true` intact when only an in-memory relay cancel coexists
                        // (no durable `!forget_only` tag-25 row yet).
                        let has_durable_delete = !self.uploads.is_confirmed_deleted(&cp_id)
                            && inner
                                .has_durable_pending_attachment_delete_for_peer(&cp_peer, &cp_id);
                        let has_in_memory_cancel = self
                            .has_active_in_memory_relay_cancel_for_upload(&inner, &cp_peer, &cp_id);
                        if !live_waiting_cp && !has_durable_delete && has_in_memory_cancel {
                            restore_incomplete = true;
                            present_uploads.insert((cp_peer, cp_id));
                            continue;
                        }
                        let preserve_cp = live_waiting_cp || has_durable_delete;
                        let saved_dels = inner.state.pending_attachment_deletes.clone();
                        inner.remove_durable_forget_only_rows(&cp_peer, &cp_id);
                        let res = if preserve_cp {
                            inner.save_state().await
                        } else {
                            inner
                                .promote_upload_with(&cp_peer, &cp_id, None, &[], &[])
                                .await
                        };
                        if res.is_err() {
                            inner.state.pending_attachment_deletes = saved_dels;
                            restore_incomplete = true;
                        }
                        if !self.is_live(vgen) {
                            return false;
                        }
                        if cancelled() {
                            drop(inner);
                            self.abort_cancelled_unlock(vgen).await;
                            return false;
                        }
                        if !live_waiting_cp {
                            self.prune_non_waiting_upload(&cp_peer, &cp_id);
                            present_uploads.insert((cp_peer, cp_id));
                            continue;
                        }
                    }
                    orphaned_to_clean.push((cp_peer, cp_id, cp));
                }
                let mut orphans_settled = false;
                for (cp_peer, cp_id, cp) in orphaned_to_clean {
                    if !self.is_live(vgen) {
                        return false;
                    }
                    if cancelled() {
                        drop(inner);
                        self.abort_cancelled_unlock(vgen).await;
                        return false;
                    }
                    if inner.checkpoint_owned_only_by_isolated_contact(&cp_peer, &cp, &cp_id) {
                        continue;
                    }
                    let mut outbox_match = match inner
                        .find_outbox_match_for_checkpoint_with(&cp_peer, &cp, &cp_id, |cid| {
                            self.uploads
                                .has_waiting_file_or_pending_cancel_file_for_slot(
                                    &cp_peer,
                                    cid,
                                    cp.history_index,
                                )
                        })
                        .await
                    {
                        _ if !self.is_live(vgen) => return false,
                        Ok(m) => m,
                        Err(_) => {
                            restore_incomplete = true;
                            continue;
                        }
                    };
                    let hint_idx = outbox_match.as_ref().map(|o| o.history_index).or_else(|| {
                        (cp.upload_state == crate::vault::UPLOAD_STATE_ANNOUNCED)
                            .then_some(cp.history_index)
                    });
                    let entry_found = match inner
                        .find_attachment_entry(&cp_peer, hint_idx, &cp_id, Some(true))
                        .await
                    {
                        _ if !self.is_live(vgen) => return false,
                        Ok(found) => {
                            found.map(|(idx, e)| (idx, crate::vault::ZeroizingHistoryEntry::new(e)))
                        }
                        Err(crate::vault::Error::Corrupt(_)) => None,
                        Err(_) => {
                            restore_incomplete = true;
                            continue;
                        }
                    };
                    if outbox_match.is_none()
                        && let Some((idx, entry_guard)) = &entry_found
                        && let Some(entry_ref) = entry_guard.as_ref()
                    {
                        let expect_waiting = cp.upload_state == crate::vault::UPLOAD_STATE_WAITING
                            || (cp.upload_state == 0
                                && !cp.has_started_state()
                                && entry_ref
                                    .content
                                    .as_ref()
                                    .and_then(|c| c.kind.as_ref())
                                    .is_some_and(
                                        |k| matches!(k, Kind::Attachment(p) if p.id.is_empty()),
                                    ));
                        match inner
                            .find_outbox_match_for_found_entry(
                                &cp_peer,
                                *idx,
                                &cp_id,
                                entry_ref,
                                expect_waiting,
                            )
                            .await
                        {
                            _ if !self.is_live(vgen) => return false,
                            Ok(m) => {
                                outbox_match = m;
                            }
                            Err(_) => {
                                restore_incomplete = true;
                                continue;
                            }
                        }
                    }
                    let explicit_non_waiting_match = outbox_match.as_ref().is_some_and(|o| {
                        !o.awaits_upload && o.attachment_id.as_slice() == cp_id.as_slice()
                    });
                    let cp_started = cp.has_started_state()
                        || (cp.upload_state == 0 && explicit_non_waiting_match);
                    if let Some(o) = outbox_match.as_ref().filter(|o| !o.dispatched) {
                        let idx = o.history_index;
                        let sealed = o.sealed;
                        let expected_digest = &o.content_digest;
                        if o.awaits_upload {
                            let has_other_waiting = self
                                .peer_has_any_live_waiting_owner_other_than(
                                    &inner, &cp_peer, &cp_id, idx,
                                );
                            let Some(has_started_sibling) = self
                                .has_started_sibling_for_waiting_cleanup(
                                    vgen, &inner, &cp_peer, &cp_id, false,
                                )
                                .await
                            else {
                                return false;
                            };
                            if cancelled() {
                                drop(inner);
                                self.abort_cancelled_unlock(vgen).await;
                                return false;
                            }
                            let keep_for_durable = !self.uploads.is_confirmed_deleted(&cp_id)
                                && inner.has_durable_pending_attachment_delete_for_peer(
                                    &cp_peer, &cp_id,
                                );
                            let preserve_cp = keep_for_durable
                                || (cp.upload_state != crate::vault::UPLOAD_STATE_WAITING
                                    && has_started_sibling)
                                || (has_other_waiting && cp.history_index != idx);
                            let settle_res = if preserve_cp {
                                self.fail_outbox_with_upload_forget_with_opts(
                                    vgen,
                                    &mut inner,
                                    &cp_peer,
                                    idx,
                                    &cp_id,
                                    false,
                                    false,
                                    true,
                                    None,
                                    false,
                                    None,
                                    &[],
                                    attachments::FailOutboxStageOpts::default(),
                                )
                                .await
                                .map(|(removed, forgot)| removed || forgot)
                            } else {
                                self.fail_waiting_outbox_and_forget_upload(
                                    vgen, &mut inner, &cp_peer, idx, &cp_id,
                                )
                                .await
                            };
                            match settle_res {
                                Ok(_) => {
                                    if !self.is_live(vgen) {
                                        return false;
                                    }
                                    if cancelled() {
                                        drop(inner);
                                        self.abort_cancelled_unlock(vgen).await;
                                        return false;
                                    }
                                    if has_other_waiting {
                                        self.remove_unowned_waiting_slot_file(
                                            &inner, &cp_peer, &cp_id, idx,
                                        );
                                        self.ui.uploads.update(|uploads| {
                                            uploads.retain(|u| {
                                                !(u.peer == cp_peer
                                                    && u.id == cp_id
                                                    && u.waiting_history_index == Some(idx))
                                            });
                                        });
                                    } else {
                                        // R61-P1-1 + R71-P2-4: Guard waiting retirement with full
                                        // `has_started_sibling_for_waiting_cleanup` before
                                        // `mark_peer_cancelled` / cache eviction.
                                        if has_started_sibling {
                                            self.uploads.remove_file(&(
                                                cp_peer,
                                                cp_id,
                                                attachment_key_hash(&[]),
                                            ));
                                            self.uploads
                                                .remove_pending_resume_file(&cp_peer, &cp_id, true);
                                            self.ui.uploads.update(|uploads| {
                                                uploads.retain(|u| {
                                                    !(u.peer == cp_peer
                                                        && u.id == cp_id
                                                        && u.waiting_history_index.is_some())
                                                });
                                            });
                                        } else {
                                            self.uploads.mark_peer_cancelled(cp_peer, cp_id);
                                            self.uploads.clear_paused_for_sign_in(&cp_peer, &cp_id);
                                            self.remove_attachment_caches(&cp_peer, &cp_id);
                                            self.ui.uploads.update(|uploads| {
                                                uploads.retain(|u| {
                                                    !(u.peer == cp_peer && u.id == cp_id)
                                                });
                                            });
                                        }
                                    }
                                    self.reconcile_waiting_upload_flags(&inner);
                                    orphans_settled = true;
                                    continue;
                                }
                                Err(_) => {
                                    if !self.is_live(vgen) {
                                        return false;
                                    }
                                    if cancelled() {
                                        drop(inner);
                                        self.abort_cancelled_unlock(vgen).await;
                                        return false;
                                    }
                                    restore_incomplete = true;
                                    continue;
                                }
                            }
                        }
                        // R15-P2-6 + R16-P2-6 + R46-P2-5 + R61-P1-5: Check actual completion via
                        // digest-verified attachment size and `chunks_kept` lookups so transient
                        // storage errors never fail a completed 1-chunk upload and colliding
                        // history pointers never fake completion, while incomplete orphans OR rows
                        // carrying durable delete intent always route through
                        // `fail_unresumable_upload_outbox` to settle outbox and harvest keys.
                        let is_complete = if !inner.has_durable_delete_intent(&cp_peer, &cp_id)
                            && cp_started
                        {
                            let size = match inner
                                .attachment_size_for_outbox(
                                    &cp_peer,
                                    idx,
                                    &cp_id,
                                    sealed,
                                    expected_digest,
                                )
                                .await
                            {
                                _ if !self.is_live(vgen) => return false,
                                Ok(size) => size,
                                Err(_) => {
                                    restore_incomplete = true;
                                    continue;
                                }
                            };
                            if let Some(size) = size {
                                let total_chunks = attachment::chunk_count(size);
                                let kept = match inner.vault.chunks_kept(&cp_peer, &cp_id).await {
                                    _ if !self.is_live(vgen) => return false,
                                    Ok(n) => u64::from(n),
                                    Err(_) => {
                                        restore_incomplete = true;
                                        continue;
                                    }
                                };
                                u64::from(cp.uploaded) >= total_chunks || kept >= total_chunks
                            } else {
                                false
                            }
                        } else {
                            false
                        };
                        if !is_complete {
                            // R15-P2-5 + R26-P2-2: Recover `ptr.key` for `DeleteCompleted`,
                            // atomically fail the outbox item + forget the orphan checkpoint, and
                            // clear caches/UI (mirroring `Engine::flush` so reload never bypasses
                            // server cleanup or loses `OutgoingRecord` keys on transient errors).
                            let mut peer_deletes = Vec::new();
                            match self
                                .fail_unresumable_upload_outbox(
                                    vgen,
                                    &mut inner,
                                    &cp_peer,
                                    idx,
                                    sealed,
                                    cp_id,
                                    None,
                                    None,
                                    String::new(),
                                    &mut peer_deletes,
                                )
                                .await
                            {
                                Ok(true) => {
                                    if cancelled() {
                                        drop(inner);
                                        self.abort_cancelled_unlock(vgen).await;
                                        return false;
                                    }
                                    for job in peer_deletes {
                                        let forget_after = job.forget_after_delete;
                                        orphan_server_deletes.push((
                                            cp_peer,
                                            cp_id,
                                            job,
                                            forget_after,
                                        ));
                                    }
                                    orphans_settled = true;
                                    continue;
                                }
                                Ok(false) => return false,
                                Err(_) => {
                                    if !self.is_live(vgen) {
                                        return false;
                                    }
                                    if cancelled() {
                                        drop(inner);
                                        self.abort_cancelled_unlock(vgen).await;
                                        return false;
                                    }
                                    restore_incomplete = true;
                                    continue;
                                }
                            }
                        }
                    } else if cp_started {
                        // R35-P2-1 + R45-P2-7: Dispatched, durably-deleted, or permanently
                        // `Delivery::Failed` orphan checkpoints still recover `ptr.key` from
                        // `HistoryEntry`: failed/deleted rows schedule unconditional
                        // `DeleteCompleted`, while incomplete dispatched rows schedule conditional
                        // `DeleteCompletedIfIncomplete`, deferring `forget_upload` until after the
                        // server confirms.
                        let (entry_failed, entry_only_if_incomplete) = if inner
                            .has_durable_delete_intent(&cp_peer, &cp_id)
                        {
                            if self.uploads.is_confirmed_deleted(&cp_id)
                                || inner.has_durable_pending_attachment_delete(&cp_peer, &cp_id)
                            {
                                (true, false)
                            } else {
                                // R64-P1-2: Contact-local `deleted_attachments` tombstone must not
                                // unconditionally delete another peer's live completed blob.
                                match Box::pin(
                                    inner.has_cross_peer_live_outgoing_attachment(&cp_peer, &cp_id),
                                )
                                .await
                                {
                                    _ if !self.is_live(vgen) => return false,
                                    Ok(has_cross) => (true, has_cross),
                                    Err(_) => {
                                        restore_incomplete = true;
                                        continue;
                                    }
                                }
                            }
                        } else if outbox_match.is_none()
                            && let Some((found_idx, entry_guard)) = entry_found.as_ref()
                            && let Some(entry) = entry_guard.as_ref()
                            && (entry.gone || entry.delivery() == crate::state::Delivery::Failed)
                        {
                            if self.uploads.is_confirmed_deleted(&cp_id) {
                                (true, false)
                            } else {
                                // R55-P2-3 + R59-P1-5 + R60-P1-1: Neither row-local `entry.gone`
                                // (set by per-row local expiry without relay deletion) nor a
                                // sibling row's `e.gone` flag may veto surviving same-peer or
                                // cross-peer live references unless globally confirmed deleted.
                                match Box::pin(
                                    inner.has_live_outgoing_attachment_sibling_ignoring_gone(
                                        &cp_peer, *found_idx, &cp_id,
                                    ),
                                )
                                .await
                                {
                                    _ if !self.is_live(vgen) => return false,
                                    Ok(has_live) => (!has_live, false),
                                    Err(_) => {
                                        restore_incomplete = true;
                                        continue;
                                    }
                                }
                            }
                        } else {
                            (false, false)
                        };
                        let cp_target = inner.delete_job_target(&cp_peer);
                        if entry_failed {
                            if let Some(job) = entry_found.as_ref().and_then(|(idx, entry)| {
                                entry.as_ref().and_then(|entry| {
                                    attachments::delete_job_for_orphan_entry(
                                        &inner.server,
                                        cp_id,
                                        *idx,
                                        cp_target,
                                        entry,
                                        entry_only_if_incomplete,
                                    )
                                })
                            }) {
                                orphan_server_deletes.push((cp_peer, cp_id, job, true));
                                continue;
                            }
                        } else {
                            // R61-P1-5: Prefer digest-verified `attachment_size_for_outbox` when
                            // a non-waiting outbox row matches, falling back to `entry_found`
                            // (`e.outgoing`) only when no non-waiting outbox row matches.
                            let att_size = match inner
                                .attachment_size_for_orphan(
                                    &cp_peer,
                                    &cp_id,
                                    outbox_match.as_ref(),
                                    entry_found.as_ref().and_then(|(_, e)| e.as_ref()),
                                )
                                .await
                            {
                                _ if !self.is_live(vgen) => return false,
                                Ok(size) => size,
                                Err(_) => {
                                    restore_incomplete = true;
                                    continue;
                                }
                            };
                            let mut is_complete = false;
                            if let Some(size) = att_size {
                                let total_chunks = attachment::chunk_count(size);
                                if u64::from(cp.uploaded) >= total_chunks {
                                    is_complete = true;
                                } else {
                                    let kept = match inner.vault.chunks_kept(&cp_peer, &cp_id).await
                                    {
                                        _ if !self.is_live(vgen) => return false,
                                        Ok(n) => u64::from(n),
                                        Err(_) => {
                                            restore_incomplete = true;
                                            continue;
                                        }
                                    };
                                    is_complete = kept >= total_chunks;
                                }
                            }
                            if !is_complete
                                && let Some(job) = entry_found.as_ref().and_then(|(idx, entry)| {
                                    entry.as_ref().and_then(|entry| {
                                        attachments::delete_job_for_orphan_entry(
                                            &inner.server,
                                            cp_id,
                                            *idx,
                                            cp_target,
                                            entry,
                                            true,
                                        )
                                    })
                                })
                            {
                                orphan_server_deletes.push((cp_peer, cp_id, job, true));
                                continue;
                            }
                        }
                    }
                    // R61-P1-2: Preserve orphan checkpoint/upload record while ANY unconfirmed
                    // durable tag-25 delete still awaits Sync Loop 2.
                    let peer_has_waiting =
                        self.peer_has_any_live_waiting_owner(&inner, &cp_peer, &cp_id);
                    let keep_for_durable = !self.uploads.is_confirmed_deleted(&cp_id)
                        && inner.has_durable_delete_for_orphan_checkpoint(&cp_peer, &cp, &cp_id);
                    if keep_for_durable
                        || inner
                            .has_isolated_live_waiting_owner_for_checkpoint(&cp_peer, &cp, &cp_id)
                    {
                        if self.is_live(vgen) && !cancelled() {
                            self.uploads.clear_paused_for_sign_in(&cp_peer, &cp_id);
                            if peer_has_waiting {
                                self.remove_non_waiting_attachment_caches(&cp_peer, &cp_id);
                            } else {
                                self.remove_attachment_caches(&cp_peer, &cp_id);
                            }
                            self.ui.uploads.update(|uploads| {
                                uploads.retain(|u| {
                                    !(u.peer == cp_peer
                                        && u.id == cp_id
                                        && (!peer_has_waiting || u.waiting_history_index.is_none()))
                                })
                            });
                            self.reconcile_waiting_upload_flags(&inner);
                        }
                    } else if inner.vault.forget_upload(&cp_peer, &cp_id).await.is_err() {
                        restore_incomplete = true;
                    } else if self.is_live(vgen) && !cancelled() {
                        self.uploads.clear_paused_for_sign_in(&cp_peer, &cp_id);
                        if peer_has_waiting {
                            self.remove_non_waiting_attachment_caches(&cp_peer, &cp_id);
                        } else {
                            self.remove_attachment_caches(&cp_peer, &cp_id);
                        }
                        self.ui.uploads.update(|uploads| {
                            uploads.retain(|u| {
                                !(u.peer == cp_peer
                                    && u.id == cp_id
                                    && (!peer_has_waiting || u.waiting_history_index.is_none()))
                            })
                        });
                        self.reconcile_waiting_upload_flags(&inner);
                    }
                }
                if orphans_settled && self.is_live(vgen) {
                    self.refresh_contacts(&inner);
                }
                // R52-P2-5 + R53-P2-7 + R54-P2-5: Upgrade any conditional orphan server-delete job
                // whose ID already has durable unconditional delete intent in tag 25 OR an
                // unconditional sibling job inside `orphan_server_deletes` itself, pool distinct
                // credentials across same-ID sibling jobs, and order unconditional jobs ahead of
                // conditional ones.
                let upgraded_or_pooled_ids = normalize_unlock_orphan_server_deletes(
                    &inner.state.pending_attachment_deletes,
                    &mut orphan_server_deletes,
                );
                self.uploads.set_restore_needed(restore_incomplete);
                upgraded_or_pooled_ids
            }
            Err(e) if self.is_live(vgen) && !cancelled() => {
                // R16-P2-10: Retry upload-card restoration (including started 0-chunk uploads)
                // and orphan-checkpoint cleanup in `sync()` once vault storage recovers.
                self.uploads.set_restore_needed(true);
                self.ui.notify(describe(&e));
                HashSet::new()
            }
            Err(_) => {
                if cancelled() {
                    drop(inner);
                    self.abort_cancelled_unlock(vgen).await;
                }
                return false;
            }
        };
        if !self.is_live(vgen) {
            return false;
        }
        if cancelled() {
            drop(inner);
            self.abort_cancelled_unlock(vgen).await;
            return false;
        }
        {
            let mut slot = self.lock_inner().await;
            if !self.is_live(vgen) || slot.is_some() {
                return false;
            }
            if cancelled() {
                drop(slot);
                drop(inner);
                self.abort_cancelled_unlock(vgen).await;
                return false;
            }
            *slot = Some(inner);
        }
        if let Some(dialog) = invitation() {
            // Proactively check `/auth` (bounded by a short timeout so offline unlock never hangs)
            // so first-time invitees see SignInDialog directly without flashing NewChat or losing
            // the invitation link. Defer clearing the URL hash until we confirm unlock isn't
            // cancelled so cancelling during `/auth` leaves the invitation intact.
            let signed_in = if can_sign_in_here {
                match select(
                    Box::pin(self.signed_in()),
                    Box::pin(sleep(AUTH_CHECK_TIMEOUT)),
                )
                .await
                {
                    Either::Left((Ok(Some(_)), _)) => Some(true),
                    Either::Left((Ok(None), _)) => Some(false),
                    Either::Left((Err(_), _)) | Either::Right(_) => None,
                }
            } else {
                None
            };
            if !self.is_live(vgen) {
                return false;
            }
            if cancelled() {
                self.abort_cancelled_unlock(vgen).await;
                return false;
            }
            forget_invitation();
            let initial =
                self.startup
                    .on_unlock_with_invitation(dialog, can_sign_in_here, signed_in);
            self.ui.dialog.set(Some(initial));
        }
        if !self.is_live(vgen) {
            return false;
        }
        if cancelled() {
            self.abort_cancelled_unlock(vgen).await;
            return false;
        }
        self.ui.phase.set(Phase::Unlocked);
        self.ui.log("vault unlocked");
        self.clone().run(vgen);
        self.clone().listen(vgen);
        if !orphan_server_deletes.is_empty() {
            // Claim `running` up front for any deferred-forget cleanups so an early `sync()`
            // cannot run a duplicate delete concurrently.
            // R52-P2-5: When two peers in `orphan_server_deletes` share `del_id`, keep BOTH
            // entries in `claimed` under this single sequential task's shared `running` ownership
            // (and set `restore_needed(true)` if an external task already holds `del_id`) so the
            // second peer's local cleanup is never silently dropped, while sharing a
            // `ServerDeleteBatchReport` to avoid duplicate relay RPCs.
            let mut claimed = Vec::with_capacity(orphan_server_deletes.len());
            let mut claimed_running_ids: HashSet<[u8; 16]> = HashSet::new();
            for (del_peer, del_id, job, forget_after_delete) in orphan_server_deletes {
                if forget_after_delete && !claimed_running_ids.contains(&del_id) {
                    if !self.uploads.start_running(del_id) {
                        self.uploads.set_restore_needed(true);
                        continue;
                    }
                    claimed_running_ids.insert(del_id);
                }
                claimed.push((del_peer, del_id, job, forget_after_delete));
            }
            // R53-P2-7: Execute unconditional orphan deletes ahead of conditional ones (matching
            // `sync()` Loop 2).
            claimed.sort_by_key(|(_, _, job, _)| job.kind.is_conditional());
            if !claimed.is_empty() {
                let engine = self.clone();
                spawn_local(async move {
                    // R36-P2-2 + R52-P2-5: Release each claimed `running` ID as soon as its LAST
                    // entry completes (with a guard releasing any unvisited IDs on early exit),
                    // and call `set_restore_needed(true)` + `wake()` strictly AFTER dropping the
                    // `running` claim so a concurrent `restore_uploads_from_vault()` pass can
                    // never skip the failed item and clear `restore_needed`.
                    let mut init_counts: HashMap<[u8; 16], usize> = HashMap::new();
                    for (_, id, _, forget) in &claimed {
                        if *forget {
                            *init_counts.entry(*id).or_insert(0) += 1;
                        }
                    }
                    let remaining_counts = std::rc::Rc::new(std::cell::RefCell::new(init_counts));
                    let guard_counts = remaining_counts.clone();
                    let _release_all = scopeguard::guard((), |_| {
                        for (id, _) in guard_counts.borrow_mut().drain() {
                            engine.uploads.stop_running(&id);
                        }
                    });
                    let release_one_running = |id: &[u8; 16]| {
                        let mut counts = remaining_counts.borrow_mut();
                        if let Some(c) = counts.get_mut(id) {
                            if *c <= 1 {
                                counts.remove(id);
                                drop(counts);
                                engine.uploads.stop_running(id);
                            } else {
                                *c -= 1;
                            }
                        }
                    };
                    let mut report = attachments::ServerDeleteBatchReport::default();
                    for (rid, (rkeys, rtoks)) in engine.uploads.snapshot_refused_delete_creds() {
                        report.record_refused(rid, &rkeys, &rtoks);
                    }
                    let mut needs_restore = false;
                    for (del_peer, del_id, mut job, forget_after_delete) in claimed {
                        if !engine.is_live(vgen) {
                            break;
                        }
                        if report.confirmed_deleted_ids.contains(&del_id)
                            || engine.uploads.is_confirmed_deleted(&del_id)
                        {
                            report.confirmed_deleted_ids.insert(del_id);
                            runtime::upgrade_job_for_confirmed_deleted(&mut job);
                        } else {
                            // R67-P1-8 + R70-P2-2: Refresh live `refused_delete_creds` per item
                            // BEFORE folding refusals and checking `should_skip_relay_rpc` or
                            // `try_begin_server_delete`.
                            let (live_rk, live_rt) =
                                engine.uploads.refused_delete_creds_for_id(&del_id);
                            if !live_rk.is_empty() || !live_rt.is_empty() {
                                report.record_refused(del_id, &live_rk, &live_rt);
                            }
                            attachments::apply_report_refusals_to_job(&mut job, &report);
                            if !job.kind.is_local_only() {
                                if job.kind.is_conditional()
                                    && report.confirmed_preserved_complete_ids.contains(&del_id)
                                {
                                    job.kind = attachments::ServerDeleteKind::DropLocalOnly {
                                        clear_scope:
                                            attachments::DurableClearScope::ConditionalOnly,
                                        needs_note_gone: false,
                                        relay_deleted: false,
                                        passive_404: false,
                                    };
                                } else if report
                                    .should_skip_relay_rpc(&del_id, job.kind.is_conditional())
                                {
                                    // R54-P2-5 + R68-P2-6: Retain upgraded/pooled/refusal-trimmed
                                    // deferred jobs in `pending_server_deletes` instead of
                                    // discarding them so `sync()` Loop 1 executes preserved
                                    // unconditional intent, pooled keys, and refusal history.
                                    let preserve_trimmed = !job.pre_rejected_keys.is_empty()
                                        || !job.pre_rejected_upload_tokens.is_empty()
                                        || matches!(
                                            job.kind,
                                            attachments::ServerDeleteKind::RecheckPendingCredentials { .. }
                                        );
                                    if forget_after_delete {
                                        if engine.is_cancelled_for_peer(&del_peer, &del_id)
                                            || upgraded_or_pooled_ids.contains(&del_id)
                                            || preserve_trimmed
                                        {
                                            engine
                                                .requeue_or_detach_server_delete(
                                                    vgen, del_peer, job,
                                                )
                                                .await;
                                        } else {
                                            needs_restore = true;
                                        }
                                        release_one_running(&del_id);
                                    } else {
                                        engine
                                            .requeue_or_detach_server_delete(vgen, del_peer, job)
                                            .await;
                                    }
                                    continue;
                                }
                            }
                        }
                        if !engine.uploads.try_begin_server_delete(del_id) {
                            let preserve_trimmed = !job.pre_rejected_keys.is_empty()
                                || !job.pre_rejected_upload_tokens.is_empty()
                                || matches!(
                                    job.kind,
                                    attachments::ServerDeleteKind::RecheckPendingCredentials { .. }
                                );
                            if forget_after_delete {
                                if engine.is_cancelled_for_peer(&del_peer, &del_id)
                                    || upgraded_or_pooled_ids.contains(&del_id)
                                    || preserve_trimmed
                                {
                                    engine
                                        .requeue_or_detach_server_delete(vgen, del_peer, job)
                                        .await;
                                } else {
                                    needs_restore = true;
                                }
                                release_one_running(&del_id);
                            } else {
                                engine
                                    .requeue_or_detach_server_delete(vgen, del_peer, job)
                                    .await;
                            }
                            continue;
                        }
                        let is_local_only = job.kind.is_local_only();
                        let job_is_conditional = job.kind.is_conditional();
                        let _del_guard = scopeguard::guard(del_id, |id| {
                            engine.uploads.end_server_delete(&id);
                        });
                        let (res, local_res) =
                            Box::pin(engine.finish_server_delete_with_local_cleanup(
                                vgen, &del_peer, &job, true,
                            ))
                            .await;
                        if !engine.is_live(vgen) {
                            break;
                        }
                        if !res.deleted_on_server
                            && !is_local_only
                            && (!res.rejected_keys.is_empty()
                                || !res.rejected_upload_tokens.is_empty())
                        {
                            report.record_refused(
                                del_id,
                                &res.rejected_keys,
                                &res.rejected_upload_tokens,
                            );
                            engine.uploads.record_refused_delete_creds(
                                del_id,
                                &res.rejected_keys,
                                &res.rejected_upload_tokens,
                            );
                        }
                        if !res.confirmed && !is_local_only {
                            report.record_attempt(del_id, job_is_conditional);
                        }
                        if res.confirmed {
                            if res.deleted_on_server {
                                report.confirmed_deleted_ids.insert(del_id);
                                engine.uploads.record_confirmed_deleted(del_id);
                            } else if res.preserved_complete {
                                report.confirmed_preserved_complete_ids.insert(del_id);
                            }
                        }
                        let mut item_needs_restore = false;
                        if forget_after_delete {
                            if res.confirmed {
                                if (local_res.is_err() || !res.note_gone_ok) && engine.is_live(vgen)
                                {
                                    if attachments::prepare_confirmed_local_retry(
                                        &mut job, &res, &local_res,
                                    ) || engine.is_cancelled_for_peer(&del_peer, &del_id)
                                    {
                                        engine
                                            .requeue_or_detach_server_delete(vgen, del_peer, job)
                                            .await;
                                    } else {
                                        item_needs_restore = true;
                                    }
                                }
                            } else {
                                let had_refusals = !res.rejected_keys.is_empty()
                                    || !res.rejected_upload_tokens.is_empty();
                                attachments::trim_server_delete_job_past_rejected(&mut job, &res);
                                if engine.is_cancelled_for_peer(&del_peer, &del_id) {
                                    engine
                                        .requeue_or_detach_server_delete(vgen, del_peer, job)
                                        .await;
                                } else if engine
                                    .contact_matches_target(vgen, &del_peer, job.target)
                                    .await
                                {
                                    item_needs_restore = true;
                                    if had_refusals || upgraded_or_pooled_ids.contains(&del_id) {
                                        engine
                                            .requeue_or_detach_server_delete(vgen, del_peer, job)
                                            .await;
                                    }
                                } else if engine.is_live(vgen)
                                    && let Some(detached) = job.into_detached()
                                {
                                    engine.uploads.insert_detached_server_delete(detached);
                                }
                            }
                            release_one_running(&del_id);
                        } else if !res.confirmed {
                            attachments::trim_server_delete_job_past_rejected(&mut job, &res);
                            engine
                                .requeue_or_detach_server_delete(vgen, del_peer, job)
                                .await;
                        } else if (local_res.is_err() || !res.note_gone_ok) && engine.is_live(vgen)
                        {
                            // R45-P2-10 + R46-P2-3 + R50-P2-1 + R67-P1-8: Even when
                            // `forget_after_delete == false`, requeue `DropLocalOnly` (or
                            // `RecheckPendingCredentials` on `Protocol`-exhausted tag-25 prune
                            // error) whenever local persistence failed transiently.
                            if attachments::prepare_confirmed_local_retry(
                                &mut job, &res, &local_res,
                            ) {
                                engine
                                    .requeue_or_detach_server_delete(vgen, del_peer, job)
                                    .await;
                            }
                        }
                        if item_needs_restore {
                            needs_restore = true;
                        }
                    }
                    drop(_release_all);
                    if needs_restore && engine.is_live(vgen) {
                        engine.uploads.set_restore_needed(true);
                        engine.wake();
                    }
                });
            }
        }
        let engine = self.clone();
        glue::serve_media(move |request| {
            let engine = engine.clone();
            spawn_local(async move { engine.serve_media(request, vgen).await });
        });
        true
    }
}

impl<V: VaultStore> Engine<V> {
    fn prune_non_waiting_upload(&self, peer: &PublicKey, id: &[u8; 16]) {
        self.uploads.clear_paused_for_sign_in(peer, id);
        self.uploads.remove_non_waiting_files_for_id(peer, id);
        self.ui.uploads.update(|uploads| {
            uploads.retain(|u| u.peer != *peer || u.id != *id || u.waiting_history_index.is_some())
        });
    }

    /// Whether `peer` currently owns ANY live client-local `UPLOAD_STATE_WAITING` upload for `id`
    /// (`R70-P2-9`): explicit `awaits_upload` outbox row (live or isolated), tracked waiting/state-0
    /// checkpoint with live owner, or displayed waiting UI card with live owner (covering legacy
    /// empty-ID waiting uploads even when a checkpoint is missing or corrupt).
    pub(super) fn peer_has_any_live_waiting_owner(
        &self,
        inner: &Inner<impl VaultStore>,
        peer: &PublicKey,
        id: &[u8; 16],
    ) -> bool {
        inner.has_explicit_waiting_owner_for_peer(peer, id)
            || inner
                .vault
                .tracked_upload_checkpoints(Some(peer))
                .iter()
                .any(|cp| {
                    cp.id.as_slice() == id.as_slice()
                        && inner.has_live_waiting_owner_for_checkpoint(peer, cp, id)
                })
            || self.ui.uploads.with_untracked(|uploads| {
                uploads.iter().any(|u| {
                    u.peer == *peer
                        && u.id == *id
                        && u.waiting_history_index.is_some()
                        && inner.has_live_waiting_owner_for_card(peer, id, u.waiting_history_index)
                })
            })
    }

    /// Whether `peer` currently owns a live waiting upload for `id` at ANY slot other than
    /// `exclude_widx` (`R70-P1-2`, `R70-P2-1`), so settling or cancelling a stale waiting card at
    /// `exclude_widx` never strips shared waiting files, checkpoints, or cards belonging to another
    /// live waiting slot.
    pub(super) fn peer_has_any_live_waiting_owner_other_than(
        &self,
        inner: &Inner<impl VaultStore>,
        peer: &PublicKey,
        id: &[u8; 16],
        exclude_widx: u64,
    ) -> bool {
        inner.contacts.iter().any(|c| {
            c.peer == *peer
                && c.state.outbox.iter().any(|o| {
                    !o.non_attachment
                        && o.awaits_upload
                        && o.attachment_id.as_slice() == id.as_slice()
                        && o.history_index != exclude_widx
                })
        }) || inner.isolated_contacts.iter().any(|iso| {
            iso.peer.as_slice() == peer.as_slice()
                && iso.outbox.iter().any(|o| {
                    !o.non_attachment
                        && o.awaits_upload
                        && (o.attachment_id.as_slice() == id.as_slice()
                            || (o.attachment_id.is_empty() && o.history_index == exclude_widx))
                })
        }) || inner
            .vault
            .tracked_upload_checkpoints(Some(peer))
            .iter()
            .any(|cp| {
                // Only legacy empty-ID rows need a checkpoint to establish ownership.
                // The excluded slot belongs to the live conversation.
                let matches_outbox = |outbox: &[crate::vault::Outgoing]| {
                    let slot_has_non_waiting = cp.upload_state == 0
                        && outbox.iter().any(|o| {
                            !o.non_attachment
                                && !o.awaits_upload
                                && o.history_index == cp.history_index
                        });
                    !slot_has_non_waiting
                        && outbox.iter().any(|o| {
                            !o.non_attachment
                                && o.awaits_upload
                                && o.attachment_id.is_empty()
                                && o.history_index == cp.history_index
                        })
                };
                cp.id.as_slice() == id.as_slice()
                    && matches!(cp.upload_state, crate::vault::UPLOAD_STATE_WAITING | 0)
                    && !cp.has_started_state()
                    && ((cp.history_index != exclude_widx
                        && inner
                            .contacts
                            .iter()
                            .any(|c| c.peer == *peer && matches_outbox(&c.state.outbox)))
                        || inner.isolated_contacts.iter().any(|iso| {
                            iso.peer.as_slice() == peer.as_slice() && matches_outbox(&iso.outbox)
                        }))
            })
            || self.ui.uploads.with_untracked(|uploads| {
                uploads.iter().any(|u| {
                    u.peer == *peer
                        && u.id == *id
                        && matches!(u.waiting_history_index, Some(w) if w != exclude_widx)
                        && inner.has_live_waiting_owner_for_card(peer, id, u.waiting_history_index)
                })
            })
    }
    /// Retry restoring paused upload cards (both started and waiting) and settling orphaned
    /// upload checkpoints after a transient `vault.uploads(None)` failure during unlock
    /// (`R16-P2-10`). Acquires `Engine::inner` only for card restoration and `peer_flush_lock` ->
    /// `Engine::inner` per peer for orphan settlement (preserving Lock DAG `1 -> 5`).
    #[cfg(test)]
    pub(super) async fn restore_uploads_from_vault(&self) -> Result<(), String> {
        let mut report = attachments::ServerDeleteBatchReport::default();
        Box::pin(self.restore_uploads_from_vault_recording(&mut report)).await
    }

    /// Variant of [`Self::restore_uploads_from_vault`] recording server-delete outcomes
    /// (`attempted_ids`, `confirmed_deleted_ids`, `confirmed_preserved_complete_ids`, and
    /// `refused_creds_by_id`) into `report` so `Engine::sync()` avoids duplicate 503 retries while
    /// propagating confirmed deletions/preservations/refusals across Loops 1–3 (`R41-P3-2`,
    /// `R50-P2-1`, `R50-P2-4`, `R50-P2-5`).
    async fn restore_uploads_from_vault_recording(
        &self,
        report: &mut attachments::ServerDeleteBatchReport,
    ) -> Result<(), String> {
        let vgen = self.vault_gen();
        for (rid, (rkeys, rtoks)) in self.uploads.snapshot_refused_delete_creds() {
            report.record_refused(rid, &rkeys, &rtoks);
        }
        // R20-P2-7: Snapshot the monotonic restore epoch at entry so a newer `set_restore_needed`
        // request arriving while this pass yields across locks is never overwritten by `false`.
        let started_epoch = self.uploads.restore_epoch();
        type FailedAnnouncedCleanup = (
            PublicKey,
            [u8; 16],
            attachments::DeleteJobTarget,
            Option<ServerDeleteJob>,
            bool,
        );
        type RestoreInitState = (
            Vec<PublicKey>,
            Vec<FailedAnnouncedCleanup>,
            HashSet<[u8; 16]>,
            HashSet<(PublicKey, [u8; 16])>,
            bool,
            Option<String>,
        );
        // Keep completion evidence until all records and checkpoints sharing the ID have
        // been classified. A skipped peer may have no other copy of its final watermark.
        let mut retained_completion_peers: HashMap<[u8; 16], HashSet<PublicKey>> = HashMap::new();
        let mut retained_peerless_completion_ids: HashSet<[u8; 16]> = HashSet::new();
        let mut deferred_orphan_completed_peers: HashMap<[u8; 16], Vec<PublicKey>> = HashMap::new();
        let orphan_peers: RestoreInitState = {
            let mut guard = self.lock_inner().await;
            if !self.is_live(vgen) {
                return Ok(());
            }
            let Some(inner) = guard.as_mut() else {
                return Ok(());
            };
            let uploads = inner.vault.uploads(None).await.map_err(|e| describe(&e))?;
            if !self.is_live(vgen) {
                return Ok(());
            }
            let (shown_cards, shown_card_set): (Vec<_>, HashSet<_>) =
                self.ui.uploads.with_untracked(|uploads| {
                    uploads
                        .iter()
                        .map(|u| {
                            let slot = (u.peer, u.id, u.waiting_history_index);
                            (slot, (slot, u.conversation_gen))
                        })
                        .unzip()
                });
            // R33-P2-5 + R68-P2-3 + R69-P2-3: Do NOT pre-seed `present_uploads` from `shown_cards`
            // so a displayed zombie card never masks a missing/corrupt `PendingUpload` from orphan
            // checkpoint recovery, and track exact `(peer, id, waiting_history_index)` card keys
            // so stale waiting cards from older slots never suppress restoring current waiting
            // uploads or survive pruning.
            // R73-P2-2: Snapshot server-completed IDs across the entire `uploads` batch before
            // clearing any peer marker so iteration order across peers sharing `id` never strips
            // `is_server_completed(&id)` prematurely and foreign peer markers cannot leak once all
            // peers for `id` have settled.
            let server_completed_ids_at_start: HashSet<[u8; 16]> = uploads
                .iter()
                .filter_map(|(_, p)| <[u8; 16]>::try_from(p.id.as_slice()).ok())
                .filter(|id| self.uploads.is_server_completed(id))
                .collect();
            let mut present_uploads: HashSet<(PublicKey, [u8; 16])> = HashSet::new();
            let mut present_cards: HashSet<(PublicKey, [u8; 16], Option<u64>)> = HashSet::new();
            let mut failed_announced_cleanups: Vec<FailedAnnouncedCleanup> = Vec::new();
            let mut restore_incomplete = false;
            let mut first_err: Option<String> = None;
            for (peer, pending) in uploads {
                if !self.is_live(vgen) {
                    return Ok(());
                }
                let Ok(id) = <[u8; 16]>::try_from(pending.id.as_slice()) else {
                    continue;
                };
                let is_waiting = !pending.has_started_state();
                let card_key = (peer, id, is_waiting.then_some(pending.history_index));
                let id_server_completed = server_completed_ids_at_start.contains(&id)
                    || self.uploads.is_server_completed(&id);
                // R56-P2-11: Skipping an entry due to another peer's concurrent `is_running(&id)`
                // must keep `restore_incomplete = true` so `finish_restore` does not complete the
                // epoch and strand cleanup for this peer.
                if self.uploads.is_running(&id) {
                    if !is_waiting && id_server_completed {
                        self.uploads.mark_server_completed(peer, id);
                        retained_completion_peers
                            .entry(id)
                            .or_default()
                            .insert(peer);
                    }
                    restore_incomplete = true;
                    present_uploads.insert((peer, id));
                    present_cards.insert(card_key);
                    continue;
                }
                let has_forget_only = inner.has_durable_forget_only_upload(&peer, &id);
                if !has_forget_only
                    && if is_waiting {
                        self.is_waiting_cancelled_for_peer(&peer, &id)
                    } else {
                        self.is_started_cancelled_for_contact(inner, &peer, &id)
                    }
                {
                    if !is_waiting && self.is_started_cancelling_for_contact(inner, &peer, &id) {
                        restore_incomplete = true;
                    }
                    if !is_waiting && id_server_completed {
                        self.uploads.mark_server_completed(peer, id);
                        retained_completion_peers
                            .entry(id)
                            .or_default()
                            .insert(peer);
                    }
                    present_uploads.insert((peer, id));
                    present_cards.insert(card_key);
                    continue;
                }
                let chunks = attachment::chunk_count(pending.size);
                // R70-P3-1: When a non-waiting upload has a queued `pending_server_delete`, keep
                // `present_uploads` and the queued delete job intact, but if the upload is already
                // complete retire its zombie started UI card and `paused_for_sign_in` marker
                // instead of leaving them visible until the delete retry finishes.
                if !is_waiting && self.uploads.has_pending_server_delete(&peer, &id) {
                    present_uploads.insert((peer, id));
                    let completed = if pending.has_started_state() {
                        if id_server_completed || u64::from(pending.uploaded) >= chunks {
                            true
                        } else {
                            match inner.vault.chunks_kept(&peer, &pending.id).await {
                                _ if !self.is_live(vgen) => return Ok(()),
                                Ok(n) => u64::from(n) >= chunks,
                                Err(_) => false,
                            }
                        }
                    } else {
                        false
                    };
                    if completed {
                        if !self.uploads.is_confirmed_deleted(&id)
                            && inner.has_conditional_attachment_delete(&id)
                        {
                            self.uploads.mark_server_completed(peer, id);
                            retained_completion_peers
                                .entry(id)
                                .or_default()
                                .insert(peer);
                        }
                        if id_server_completed {
                            deferred_orphan_completed_peers.entry(id).or_default();
                        }
                        if u64::from(pending.uploaded) < chunks && id_server_completed {
                            let mut completed_pending = pending.clone();
                            completed_pending.uploaded = u32::try_from(chunks).unwrap_or(u32::MAX);
                            if inner
                                .vault
                                .save_upload(&peer, &completed_pending)
                                .await
                                .is_ok()
                            {
                                if !self.is_live(vgen) {
                                    return Ok(());
                                }
                                deferred_orphan_completed_peers
                                    .entry(id)
                                    .or_default()
                                    .push(peer);
                            } else {
                                if !self.is_live(vgen) {
                                    return Ok(());
                                }
                                self.uploads.mark_server_completed(peer, id);
                                retained_completion_peers
                                    .entry(id)
                                    .or_default()
                                    .insert(peer);
                                restore_incomplete = true;
                            }
                        } else if id_server_completed {
                            deferred_orphan_completed_peers
                                .entry(id)
                                .or_default()
                                .push(peer);
                        }
                        self.uploads.clear_paused_for_sign_in(&peer, &id);
                        let has_live_ref = match Box::pin(
                            inner.has_same_peer_live_outgoing_attachment_ref(&peer, &[], &id),
                        )
                        .await
                        {
                            _ if !self.is_live(vgen) => return Ok(()),
                            Ok(has) => has,
                            Err(_) => true,
                        };
                        if has_live_ref {
                            self.uploads.remove_non_waiting_files_for_id(&peer, &id);
                        } else if self.peer_has_any_live_waiting_owner(inner, &peer, &id) {
                            self.remove_non_waiting_attachment_caches(&peer, &id);
                        } else {
                            self.remove_attachment_caches(&peer, &id);
                        }
                        self.reconcile_waiting_upload_flags(inner);
                        if self.is_live(vgen) {
                            self.ui.uploads.update(|uploads| {
                                uploads.retain(|upload| {
                                    !(upload.peer == peer
                                        && upload.id == id
                                        && upload.waiting_history_index.is_none())
                                })
                            });
                        }
                    } else {
                        present_cards.insert(card_key);
                    }
                    continue;
                }
                // R63-P1-2 + R64-P3-1 + R67-P1-3 + R73-P1-3: Complete durable `forget_only`
                // erasure atomically for dead started uploads while preserving any live
                // `UPLOAD_STATE_WAITING` upload currently owned by an `awaits_upload` outbox row
                // OR any upload still needed by a coexisting active `!forget_only` tag-25 delete.
                if inner.has_durable_forget_only_upload(&peer, &id) {
                    let live_waiting_owner =
                        is_waiting && inner.has_live_waiting_owner_for_upload(&peer, &id, &pending);
                    let has_durable_delete = !self.uploads.is_confirmed_deleted(&id)
                        && inner.has_durable_pending_attachment_delete_for_peer(&peer, &id);
                    let has_in_memory_cancel =
                        self.has_active_in_memory_relay_cancel_for_upload(inner, &peer, &id);
                    if !live_waiting_owner && !has_durable_delete && has_in_memory_cancel {
                        // R79-P1-1: Keep BOTH `PendingUpload` AND durable `forget_only = true`
                        // intact while only an unsettled in-memory cancel exists, so abort/reload/
                        // waiting-only classification never escalates a passive 404 (`R56-P2-9`).
                        if !is_waiting && id_server_completed {
                            self.uploads.mark_server_completed(peer, id);
                            retained_completion_peers
                                .entry(id)
                                .or_default()
                                .insert(peer);
                        }
                        restore_incomplete = true;
                        present_uploads.insert((peer, id));
                        self.prune_non_waiting_upload(&peer, &id);
                        continue;
                    }
                    let preserve_upload = live_waiting_owner || has_durable_delete;
                    let saved_dels = inner.state.pending_attachment_deletes.clone();
                    inner.remove_durable_forget_only_rows(&peer, &id);
                    let res = if preserve_upload {
                        inner.save_state().await
                    } else {
                        inner.promote_upload_with(&peer, &id, None, &[], &[]).await
                    };
                    let saved = res.is_ok();
                    if let Err(e) = res {
                        inner.state.pending_attachment_deletes = saved_dels;
                        first_err.get_or_insert_with(|| describe(&e));
                        restore_incomplete = true;
                    }
                    if !self.is_live(vgen) {
                        return Ok(());
                    }
                    if !live_waiting_owner {
                        if !is_waiting && id_server_completed {
                            if has_durable_delete
                                || !saved
                                || (!self.uploads.is_confirmed_deleted(&id)
                                    && inner.has_conditional_attachment_delete(&id))
                            {
                                self.uploads.mark_server_completed(peer, id);
                                retained_completion_peers
                                    .entry(id)
                                    .or_default()
                                    .insert(peer);
                            } else {
                                deferred_orphan_completed_peers
                                    .entry(id)
                                    .or_default()
                                    .push(peer);
                            }
                        }
                        present_uploads.insert((peer, id));
                        self.prune_non_waiting_upload(&peer, &id);
                        continue;
                    }
                    if is_waiting && self.is_waiting_cancelled_for_peer(&peer, &id) {
                        present_uploads.insert((peer, id));
                        present_cards.insert(card_key);
                        continue;
                    }
                }
                if pending.has_started_state() {
                    // R34-P2-4 + R35-P2-1 + R35-P2-5 + R37-P2-5: Check permanent
                    // `Delivery::Failed` / `gone` for ALL started (`STARTED` or `ANNOUNCED`)
                    // uploads BEFORE checking chunk completion so an already-chunk-complete failed
                    // upload still deletes on the server, and defer `forget_upload` until after
                    // the server delete confirms so transient IDB or relay errors never drop
                    // cleanup.
                    match self
                        .started_upload_is_failed_or_gone(inner, &peer, &pending)
                        .await
                    {
                        _ if !self.is_live(vgen) => return Ok(()),
                        Ok(
                            check @ (attachments::FailedUploadCheck::FailedOrGone(_)
                            | attachments::FailedUploadCheck::FailedWithCrossPeerLiveSibling(
                                _,
                            )),
                        ) => {
                            let (only_if_incomplete, matched_entry) = match check {
                                attachments::FailedUploadCheck::FailedOrGone(e) => (false, e),
                                attachments::FailedUploadCheck::FailedWithCrossPeerLiveSibling(
                                    e,
                                ) => (true, e),
                                attachments::FailedUploadCheck::Active => unreachable!(),
                            };
                            let mut complete_for_sibling = false;
                            if only_if_incomplete {
                                if id_server_completed || u64::from(pending.uploaded) >= chunks {
                                    complete_for_sibling = true;
                                } else {
                                    match inner.vault.chunks_kept(&peer, &pending.id).await {
                                        _ if !self.is_live(vgen) => return Ok(()),
                                        Ok(kept) => {
                                            if u64::from(kept) >= chunks
                                                || id_server_completed
                                                || self.uploads.is_server_completed(&id)
                                            {
                                                complete_for_sibling = true;
                                            }
                                        }
                                        Err(e) => {
                                            if id_server_completed {
                                                self.uploads.mark_server_completed(peer, id);
                                                retained_completion_peers
                                                    .entry(id)
                                                    .or_default()
                                                    .insert(peer);
                                            }
                                            first_err.get_or_insert_with(|| describe(&e));
                                            restore_incomplete = true;
                                            present_uploads.insert((peer, id));
                                            present_cards.insert((peer, id, None));
                                            continue;
                                        }
                                    }
                                }
                            }
                            let target = inner.delete_job_target(&peer);
                            let job = if complete_for_sibling {
                                None
                            } else {
                                attachments::delete_job_for_failed_pending_with_mode(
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
                                        attachments::delete_job_for_orphan_entry(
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
                            let peer_has_waiting =
                                self.peer_has_any_live_waiting_owner(inner, &peer, &id);
                            let keep_for_durable = !self.uploads.is_confirmed_deleted(&id)
                                && inner.has_any_durable_pending_attachment_delete(&peer, &id);
                            let keep_for_in_memory_cancel = !self.uploads.is_confirmed_deleted(&id)
                                && self.has_active_in_memory_relay_cancel_for_upload(
                                    inner, &peer, &id,
                                );
                            let completed_now =
                                id_server_completed || self.uploads.is_server_completed(&id);
                            if completed_now {
                                deferred_orphan_completed_peers.entry(id).or_default();
                            }
                            if (completed_now
                                || complete_for_sibling
                                || u64::from(pending.uploaded) >= chunks)
                                && !self.uploads.is_confirmed_deleted(&id)
                            {
                                if keep_for_durable && inner.has_conditional_attachment_delete(&id)
                                {
                                    self.uploads.mark_server_completed(peer, id);
                                    retained_completion_peers
                                        .entry(id)
                                        .or_default()
                                        .insert(peer);
                                } else if only_if_incomplete {
                                    // R79-P2-1: Record peerless global completion for
                                    // `CrossPeerLive` siblings without pinning dead `peer` inside
                                    // `is_server_completed_for_peer`.
                                    self.uploads.mark_server_completed_peerless(id);
                                    retained_peerless_completion_ids.insert(id);
                                }
                            }
                            let mut peer_completed_persisted = true;
                            if (keep_for_durable || keep_for_in_memory_cancel)
                                && u64::from(pending.uploaded) < chunks
                                && (completed_now || complete_for_sibling)
                            {
                                let mut completed_pending = pending.clone();
                                completed_pending.uploaded =
                                    u32::try_from(chunks).unwrap_or(u32::MAX);
                                if inner
                                    .vault
                                    .save_upload(&peer, &completed_pending)
                                    .await
                                    .is_err()
                                {
                                    if !self.is_live(vgen) {
                                        return Ok(());
                                    }
                                    if !self.uploads.is_confirmed_deleted(&id)
                                        && !self.is_cancelled(&id)
                                    {
                                        self.uploads.mark_server_completed(peer, id);
                                        retained_completion_peers
                                            .entry(id)
                                            .or_default()
                                            .insert(peer);
                                    }
                                    peer_completed_persisted = false;
                                    restore_incomplete = true;
                                } else if !self.is_live(vgen) {
                                    return Ok(());
                                }
                            }
                            self.uploads.clear_paused_for_sign_in(&peer, &id);
                            if peer_has_waiting {
                                self.remove_non_waiting_attachment_caches(&peer, &id);
                            } else {
                                self.remove_attachment_caches(&peer, &id);
                            }
                            self.reconcile_waiting_upload_flags(inner);
                            if self.is_live(vgen) {
                                self.ui.uploads.update(|uploads| {
                                    uploads.retain(|upload| {
                                        !(upload.peer == peer
                                            && upload.id == id
                                            && (!peer_has_waiting
                                                || upload.waiting_history_index.is_none()))
                                    })
                                });
                            }
                            present_uploads.insert((peer, id));
                            if complete_for_sibling {
                                // R60-P2-4 + R79-P1-4 + R79-P2-1: Preserve `PendingUpload`
                                // credentials while ANY unconfirmed durable tag-25 row OR active
                                // in-memory relay cancel awaits settlement; on local erasure,
                                // retire dead `peer` from `server_completed[id]` while preserving
                                // peerless/migrated completion and arming `restore_incomplete` if
                                // an earlier cross-peer incomplete card was already shown.
                                if keep_for_in_memory_cancel {
                                    restore_incomplete = true;
                                }
                                if !keep_for_durable && !keep_for_in_memory_cancel {
                                    if let Err(e) =
                                        inner.vault.forget_upload(&peer, &pending.id).await
                                    {
                                        if completed_now
                                            && u64::from(pending.uploaded) < chunks
                                            && !self.uploads.is_confirmed_deleted(&id)
                                            && !self.is_cancelled(&id)
                                        {
                                            self.uploads.mark_server_completed(peer, id);
                                            retained_completion_peers
                                                .entry(id)
                                                .or_default()
                                                .insert(peer);
                                        }
                                        peer_completed_persisted = false;
                                        first_err.get_or_insert_with(|| describe(&e));
                                        restore_incomplete = true;
                                    } else if self
                                        .rescue_mid_forget_cancel_for_started(
                                            vgen, inner, &peer, id, &pending, true, true, false,
                                        )
                                        .await
                                    {
                                        if !self.is_live(vgen) {
                                            return Ok(());
                                        }
                                        if !self.uploads.is_confirmed_deleted(&id)
                                            && !self.is_cancelled(&id)
                                        {
                                            retained_completion_peers
                                                .entry(id)
                                                .or_default()
                                                .insert(peer);
                                        }
                                        peer_completed_persisted = false;
                                        restore_incomplete = true;
                                    } else if !self.uploads.is_confirmed_deleted(&id) {
                                        self.uploads.mark_server_completed_peerless(id);
                                        retained_peerless_completion_ids.insert(id);
                                        self.retire_server_completed_for_peer_with_preserve(
                                            inner, &peer, &id, chunks, true,
                                        );
                                        deferred_orphan_completed_peers
                                            .entry(id)
                                            .or_default()
                                            .push(peer);
                                    }
                                }
                                if self.uploads.is_server_completed(&id)
                                    && present_cards
                                        .iter()
                                        .any(|&(p, cid, w)| cid == id && p != peer && w.is_none())
                                {
                                    restore_incomplete = true;
                                }
                            } else if job.is_some()
                                || (!keep_for_durable && !keep_for_in_memory_cancel)
                            {
                                failed_announced_cleanups.push((
                                    peer,
                                    id,
                                    target,
                                    job,
                                    only_if_incomplete,
                                ));
                            } else if keep_for_in_memory_cancel {
                                restore_incomplete = true;
                            }
                            if completed_now && peer_completed_persisted {
                                deferred_orphan_completed_peers
                                    .entry(id)
                                    .or_default()
                                    .push(peer);
                            }
                            continue;
                        }
                        Ok(attachments::FailedUploadCheck::Active) => {}
                        Err(e) => {
                            if id_server_completed {
                                self.uploads.mark_server_completed(peer, id);
                                retained_completion_peers
                                    .entry(id)
                                    .or_default()
                                    .insert(peer);
                            }
                            first_err.get_or_insert_with(|| describe(&e));
                            restore_incomplete = true;
                            present_uploads.insert((peer, id));
                            present_cards.insert((peer, id, None));
                            continue;
                        }
                    }
                    // R35-P2-5: Mirror `open_inner` — never early-return on a single upload's
                    // transient `chunks_kept` or `forget_upload` error so deferred cleanups and
                    // remaining uploads in the batch are not discarded.
                    let kept = match inner.vault.chunks_kept(&peer, &pending.id).await {
                        _ if !self.is_live(vgen) => return Ok(()),
                        Ok(n) => u64::from(n),
                        Err(e) => {
                            if id_server_completed {
                                self.uploads.mark_server_completed(peer, id);
                                retained_completion_peers
                                    .entry(id)
                                    .or_default()
                                    .insert(peer);
                            }
                            first_err.get_or_insert_with(|| describe(&e));
                            restore_incomplete = true;
                            present_uploads.insert((peer, id));
                            present_cards.insert((peer, id, None));
                            continue;
                        }
                    };
                    let completed_now =
                        id_server_completed || self.uploads.is_server_completed(&id);
                    if completed_now || u64::from(pending.uploaded) >= chunks || kept >= chunks {
                        self.uploads.mark_server_completed(peer, id);
                        deferred_orphan_completed_peers.entry(id).or_default();
                        // R60-P2-4 + R69-P2-12(d) + R79-P1-4: Preserve `PendingUpload` credentials
                        // while ANY unconfirmed durable tag-25 delete OR active in-memory relay
                        // cancel still awaits settlement, WITHOUT marking a zombie started card
                        // present — clear `paused_for_sign_in`, non-waiting files (preserving
                        // decrypted media chunks if a live outgoing ref exists), and any stale
                        // started UI card immediately.
                        let keep_for_durable = !self.uploads.is_confirmed_deleted(&id)
                            && inner.has_any_durable_pending_attachment_delete(&peer, &id);
                        let keep_for_in_memory_cancel = !self.uploads.is_confirmed_deleted(&id)
                            && (self.is_started_cancelled_for_contact(inner, &peer, &id)
                                || self.has_active_in_memory_relay_cancel_for_upload(
                                    inner, &peer, &id,
                                ));
                        if keep_for_durable || keep_for_in_memory_cancel {
                            // R71-P2-9 + R72-P2-1 + R73-P2-2: When completion is only tracked
                            // in-memory via `server_completed`, retry persisting `uploaded = chunks`
                            // so reload never resurrects a paused upload card; defer clearing
                            // `server_completed` until after the whole batch settles so other peers
                            // sharing `id` also see completion regardless of iteration order.
                            if (keep_for_durable && inner.has_conditional_attachment_delete(&id))
                                || keep_for_in_memory_cancel
                            {
                                self.uploads.mark_server_completed(peer, id);
                                retained_completion_peers
                                    .entry(id)
                                    .or_default()
                                    .insert(peer);
                            }
                            if keep_for_in_memory_cancel {
                                restore_incomplete = true;
                            }
                            if u64::from(pending.uploaded) < chunks
                                && (completed_now || keep_for_in_memory_cancel)
                            {
                                let mut completed_pending = pending.clone();
                                completed_pending.uploaded =
                                    u32::try_from(chunks).unwrap_or(u32::MAX);
                                if inner
                                    .vault
                                    .save_upload(&peer, &completed_pending)
                                    .await
                                    .is_ok()
                                {
                                    if !self.is_live(vgen) {
                                        return Ok(());
                                    }
                                    deferred_orphan_completed_peers
                                        .entry(id)
                                        .or_default()
                                        .push(peer);
                                } else {
                                    if !self.is_live(vgen) {
                                        return Ok(());
                                    }
                                    if !self.uploads.is_confirmed_deleted(&id)
                                        && !self.is_cancelled(&id)
                                    {
                                        self.uploads.mark_server_completed(peer, id);
                                        retained_completion_peers
                                            .entry(id)
                                            .or_default()
                                            .insert(peer);
                                    }
                                    restore_incomplete = true;
                                }
                            } else if completed_now {
                                deferred_orphan_completed_peers
                                    .entry(id)
                                    .or_default()
                                    .push(peer);
                            }
                            present_uploads.insert((peer, id));
                            self.uploads.clear_paused_for_sign_in(&peer, &id);
                            let has_live_ref = match Box::pin(
                                inner.has_same_peer_live_outgoing_attachment_ref(&peer, &[], &id),
                            )
                            .await
                            {
                                _ if !self.is_live(vgen) => return Ok(()),
                                Ok(has) => has,
                                Err(_) => true,
                            };
                            if has_live_ref {
                                self.uploads.remove_non_waiting_files_for_id(&peer, &id);
                            } else {
                                let peer_has_waiting = self
                                    .peer_has_any_live_waiting_owner(inner, &peer, &id)
                                    || shown_cards.iter().any(|&(p, cid, widx)| {
                                        p == peer
                                            && cid == id
                                            && widx.is_some()
                                            && inner.has_live_waiting_owner_for_card(&p, &cid, widx)
                                    });
                                if peer_has_waiting {
                                    self.remove_non_waiting_attachment_caches(&peer, &id);
                                } else {
                                    self.remove_attachment_caches(&peer, &id);
                                }
                            }
                            self.reconcile_waiting_upload_flags(inner);
                            if self.is_live(vgen) {
                                self.ui.uploads.update(|uploads| {
                                    uploads.retain(|upload| {
                                        !(upload.peer == peer
                                            && upload.id == id
                                            && upload.waiting_history_index.is_none())
                                    })
                                });
                            }
                            continue;
                        }
                        // R17-P2-3 + R35-P2-5: Retain restore retry if `forget_upload` fails on a
                        // completed upload without aborting the rest of this restore pass.
                        if let Err(e) = inner.vault.forget_upload(&peer, &pending.id).await {
                            if u64::from(pending.uploaded) < chunks
                                && !self.uploads.is_confirmed_deleted(&id)
                                && !self.is_cancelled(&id)
                            {
                                self.uploads.mark_server_completed(peer, id);
                                retained_completion_peers
                                    .entry(id)
                                    .or_default()
                                    .insert(peer);
                            }
                            first_err.get_or_insert_with(|| describe(&e));
                            restore_incomplete = true;
                            present_uploads.insert((peer, id));
                            present_cards.insert((peer, id, None));
                            continue;
                        }
                        if self
                            .rescue_mid_forget_cancel_for_started(
                                vgen, inner, &peer, id, &pending, true, false, false,
                            )
                            .await
                        {
                            if !self.is_live(vgen) {
                                return Ok(());
                            }
                            if !self.uploads.is_confirmed_deleted(&id) && !self.is_cancelled(&id) {
                                retained_completion_peers
                                    .entry(id)
                                    .or_default()
                                    .insert(peer);
                            }
                            restore_incomplete = true;
                            present_uploads.insert((peer, id));
                            continue;
                        }
                        if !self.uploads.is_confirmed_deleted(&id)
                            && inner.has_conditional_attachment_delete(&id)
                        {
                            retained_completion_peers
                                .entry(id)
                                .or_default()
                                .insert(peer);
                        } else {
                            // R78-P3-3: Migrate completion to any incomplete cross-peer started
                            // sibling before releasing `peer`'s completion marker.
                            self.retire_server_completed_for_peer(inner, &peer, &id, chunks);
                            deferred_orphan_completed_peers
                                .entry(id)
                                .or_default()
                                .push(peer);
                            if self.uploads.is_server_completed(&id)
                                && present_cards
                                    .iter()
                                    .any(|&(p, cid, w)| cid == id && p != peer && w.is_none())
                            {
                                restore_incomplete = true;
                            }
                        }
                        // R18-P2-7 + R53-P2-2 + R56-P2-4 + R73-P3-2: Mirror `run_upload`
                        // completion cleanup, keeping `self.media` decrypted chunk caches warm when
                        // a live outgoing ref exists on `peer` and scoping UI card removal.
                        let peer_has_waiting =
                            self.peer_has_any_live_waiting_owner(inner, &peer, &id);
                        let has_live_ref = match Box::pin(
                            inner.has_same_peer_live_outgoing_attachment_ref(&peer, &[], &id),
                        )
                        .await
                        {
                            _ if !self.is_live(vgen) => return Ok(()),
                            Ok(has) => has,
                            Err(_) => true,
                        };
                        self.uploads.clear_paused_for_sign_in(&peer, &id);
                        if has_live_ref {
                            self.uploads.remove_non_waiting_files_for_id(&peer, &id);
                        } else if peer_has_waiting {
                            self.remove_non_waiting_attachment_caches(&peer, &id);
                        } else {
                            self.remove_attachment_caches(&peer, &id);
                        }
                        self.reconcile_waiting_upload_flags(inner);
                        if self.is_live(vgen) {
                            self.ui.uploads.update(|uploads| {
                                uploads.retain(|upload| {
                                    !(upload.peer == peer
                                        && upload.id == id
                                        && (!peer_has_waiting
                                            || upload.waiting_history_index.is_none()))
                                })
                            });
                        }
                        continue;
                    }
                    // R25-P3-3 + R23-P2-2: Incomplete malformed/empty-token `STARTED` /
                    // `ANNOUNCED` rows can never resume (`upload_of` fails). Preserve the record
                    // so `pending.key` stays available for Cancel/Delete (`R23-P2-2`), and surface
                    // the corrupt error directly instead of mis-prompting to re-pick the file.
                    if let Err(err) = attachments::upload_of(&pending) {
                        present_uploads.insert((peer, id));
                        present_cards.insert((peer, id, None));
                        self.show_upload_for_gen(
                            &peer,
                            inner.conversation_gen(&peer).unwrap_or_default(),
                            &pending,
                            UploadState::Paused(err),
                        );
                        continue;
                    }
                } else {
                    match inner
                        .waiting_slot_matches_upload_with(&peer, &pending, &id, |cid| {
                            self.uploads
                                .has_waiting_file_or_pending_cancel_file_for_slot(
                                    &peer,
                                    cid,
                                    pending.history_index,
                                )
                        })
                        .await
                    {
                        _ if !self.is_live(vgen) => return Ok(()),
                        Ok(WaitingSlotMatch::NotOwned) => {
                            if inner
                                .has_isolated_live_waiting_owner_for_upload(&peer, &id, &pending)
                                || (!self.uploads.is_confirmed_deleted(&id)
                                    && inner
                                        .has_durable_pending_attachment_delete_for_peer(&peer, &id))
                            {
                                self.ui.uploads.update(|uploads| {
                                    uploads.retain(|u| {
                                        !(u.peer == peer
                                            && u.id == id
                                            && u.waiting_history_index
                                                == Some(pending.history_index))
                                    })
                                });
                                self.release_if_unheld(inner, &peer, pending.history_index);
                                self.reconcile_waiting_upload_flags(inner);
                                present_uploads.insert((peer, id));
                                continue;
                            }
                            if let Err(e) = inner.vault.forget_upload(&peer, &pending.id).await {
                                first_err.get_or_insert_with(|| describe(&e));
                                restore_incomplete = true;
                                present_uploads.insert((peer, id));
                                present_cards.insert(card_key);
                            } else if !self.uploads.is_confirmed_deleted(&id)
                                && inner.has_conditional_attachment_delete(&id)
                                && (id_server_completed || self.uploads.is_server_completed(&id))
                            {
                                self.uploads.mark_server_completed(peer, id);
                                retained_completion_peers
                                    .entry(id)
                                    .or_default()
                                    .insert(peer);
                            } else if id_server_completed || self.uploads.is_server_completed(&id) {
                                deferred_orphan_completed_peers
                                    .entry(id)
                                    .or_default()
                                    .push(peer);
                            }
                            continue;
                        }
                        Ok(WaitingSlotMatch::Promotable(_) | WaitingSlotMatch::Unpromotable(_)) => {
                        }
                        Err(e) => {
                            first_err.get_or_insert_with(|| describe(&e));
                            restore_incomplete = true;
                            present_uploads.insert((peer, id));
                            present_cards.insert(card_key);
                            continue;
                        }
                    }
                }
                present_uploads.insert((peer, id));
                present_cards.insert(card_key);
                let reason = if pending.has_started_state() {
                    "choose the file again to go on"
                } else {
                    self.hold(&peer, pending.history_index);
                    if same_server(&inner.server, &origin()) {
                        self.uploads.set_waiting_uploads_wait_sign_in(true);
                    }
                    "choose the file again, then sign in to the server"
                };
                let conversation_gen = inner.conversation_gen(&peer).unwrap_or_default();
                if !shown_card_set.contains(&(card_key, conversation_gen)) {
                    self.show_upload_for_gen(
                        &peer,
                        conversation_gen,
                        &pending,
                        UploadState::Paused(reason.to_string()),
                    );
                }
            }
            // R33-P2-5 + R68-P2-3 + R69-P2-3 + R69-P3-3: Prune stale non-running UI cards by exact
            // `(peer, id, waiting_history_index)` key, preserving any waiting card/file whose
            // exact-slot `awaits_upload` outbox row still lives, protecting sibling waiting cards
            // at other slots, and preserving decrypted media chunks whenever a same-peer live
            // outgoing attachment reference still exists.
            let stale_cards: Vec<(PublicKey, [u8; 16], Option<u64>)> = shown_cards
                .iter()
                .copied()
                .filter(|&(p, id, widx)| {
                    if self.uploads.is_running(&id) {
                        return false;
                    }
                    if widx.is_some() {
                        !present_cards.contains(&(p, id, widx))
                            && !inner.has_live_contact_waiting_owner_for_card(&p, &id, widx, None)
                    } else {
                        !present_cards.contains(&(p, id, None))
                    }
                })
                .collect();
            if !stale_cards.is_empty() && self.is_live(vgen) {
                for &(stale_peer, stale_id, stale_widx) in &stale_cards {
                    if stale_widx.is_some() {
                        let has_other_live_waiting =
                            present_cards.iter().any(|&(p, id, w)| {
                                p == stale_peer && id == stale_id && w.is_some() && w != stale_widx
                            }) || shown_cards.iter().any(|&(p, id, w)| {
                                p == stale_peer
                                    && id == stale_id
                                    && w.is_some()
                                    && w != stale_widx
                                    && inner.has_live_waiting_owner_for_card(&p, &id, w)
                            }) || inner.contacts.iter().any(|c| {
                                c.peer == stale_peer
                                    && c.state.outbox.iter().any(|o| {
                                        !o.non_attachment
                                            && o.awaits_upload
                                            && o.attachment_id.as_slice() == stale_id.as_slice()
                                            && Some(o.history_index) != stale_widx
                                    })
                            }) || inner.isolated_contacts.iter().any(|iso| {
                                iso.peer.as_slice() == stale_peer.as_slice()
                                    && iso.outbox.iter().any(|o| {
                                        !o.non_attachment
                                            && o.awaits_upload
                                            && (o.attachment_id.as_slice() == stale_id.as_slice()
                                                || (o.attachment_id.is_empty()
                                                    && Some(o.history_index) == stale_widx))
                                    })
                            });
                        if has_other_live_waiting {
                            if let Some(widx) = stale_widx {
                                self.remove_unowned_waiting_slot_file(
                                    inner,
                                    &stale_peer,
                                    &stale_id,
                                    widx,
                                );
                            }
                            continue;
                        }
                        let Some(has_started_sibling) =
                            (if present_cards.contains(&(stale_peer, stale_id, None)) {
                                Some(true)
                            } else {
                                self.has_started_sibling_for_waiting_cleanup(
                                    vgen,
                                    inner,
                                    &stale_peer,
                                    &stale_id,
                                    false,
                                )
                                .await
                            })
                        else {
                            return Ok(());
                        };
                        if has_started_sibling {
                            self.uploads.remove_file(&(
                                stale_peer,
                                stale_id,
                                attachment_key_hash(&[]),
                            ));
                            self.uploads
                                .remove_pending_resume_file(&stale_peer, &stale_id, true);
                        } else {
                            self.uploads
                                .clear_paused_for_sign_in(&stale_peer, &stale_id);
                            self.remove_attachment_caches(&stale_peer, &stale_id);
                        }
                    } else {
                        self.uploads
                            .clear_paused_for_sign_in(&stale_peer, &stale_id);
                        let has_waiting = present_cards
                            .iter()
                            .any(|&(p, id, w)| p == stale_peer && id == stale_id && w.is_some())
                            || self.peer_has_any_live_waiting_owner(inner, &stale_peer, &stale_id)
                            || shown_cards.iter().any(|&(p, id, widx)| {
                                p == stale_peer
                                    && id == stale_id
                                    && widx.is_some()
                                    && inner.has_live_waiting_owner_for_card(&p, &id, widx)
                            });
                        let has_live_ref =
                            match Box::pin(inner.has_same_peer_live_outgoing_attachment_ref(
                                &stale_peer,
                                &[],
                                &stale_id,
                            ))
                            .await
                            {
                                _ if !self.is_live(vgen) => return Ok(()),
                                Ok(has) => has,
                                Err(_) => true,
                            };
                        if has_waiting {
                            if has_live_ref {
                                self.uploads
                                    .remove_non_waiting_files_for_id(&stale_peer, &stale_id);
                            } else {
                                self.remove_non_waiting_attachment_caches(&stale_peer, &stale_id);
                            }
                        } else if has_live_ref {
                            self.uploads.remove_file(&(
                                stale_peer,
                                stale_id,
                                attachment_key_hash(&[]),
                            ));
                            self.uploads
                                .remove_pending_resume_file(&stale_peer, &stale_id, false);
                        } else {
                            self.remove_attachment_caches(&stale_peer, &stale_id);
                        }
                    }
                }
                self.ui.uploads.update(|uploads| {
                    uploads.retain(|u| {
                        !stale_cards.iter().any(|&(p, id, widx)| {
                            p == u.peer && id == u.id && widx == u.waiting_history_index
                        })
                    });
                });
                self.reconcile_waiting_upload_flags(inner);
            }
            let mut peers = std::collections::BTreeSet::new();
            for cp in inner.vault.tracked_upload_checkpoints(None) {
                let Ok(cp_peer) = PublicKey::try_from(cp.peer.as_slice()) else {
                    continue;
                };
                let Ok(cp_id) = <[u8; 16]>::try_from(cp.id.as_slice()) else {
                    continue;
                };
                if !present_uploads.contains(&(cp_peer, cp_id)) {
                    peers.insert(cp_peer);
                }
            }
            let durable_unconditional_ids: HashSet<[u8; 16]> = inner
                .state
                .pending_attachment_deletes
                .iter()
                .filter(|d| !d.forget_only && !d.only_if_incomplete)
                .filter_map(|d| <[u8; 16]>::try_from(d.id.as_slice()).ok())
                .collect();
            (
                peers.into_iter().collect::<Vec<_>>(),
                failed_announced_cleanups,
                durable_unconditional_ids,
                present_uploads,
                restore_incomplete,
                first_err,
            )
        };
        let (
            orphan_peers,
            failed_announced_cleanups,
            mut durable_unconditional_ids,
            mut present_uploads,
            mut restore_incomplete,
            mut first_err,
        ) = orphan_peers;
        // R54-P2-5: Collect ALL restore delete jobs across both `failed_announced_cleanups` and
        // `orphan_peers` BEFORE executing any relay RPC so cross-peer unconditional intent and
        // sibling credentials are pooled and normalized across the entire batch (running
        // unconditional jobs ahead of conditional ones).
        let mut restore_delete_jobs: Vec<(PublicKey, [u8; 16], ServerDeleteJob, bool)> = Vec::new();
        for (del_peer, del_id, del_target, job, only_if_incomplete) in failed_announced_cleanups {
            if !self.is_live(vgen) {
                return Ok(());
            }
            match job {
                Some(job) => {
                    restore_delete_jobs.push((del_peer, del_id, job, true));
                }
                None => {
                    if !self.uploads.start_running(del_id) {
                        restore_incomplete = true;
                        continue;
                    }
                    let _running = scopeguard::guard(del_id, |id| {
                        self.uploads.stop_running(&id);
                    });
                    // R61-P1-2: Never run `drop_upload_for_target_with_scope(..., mark_gone=true)`
                    // when `only_if_incomplete` (cross-peer live sibling) preserved the relay blob;
                    // use target-scoped forget and queue retries with `relay_deleted: false`.
                    let local_res = if !only_if_incomplete
                        && matches!(del_target, attachments::DeleteJobTarget::LiveContact(_))
                    {
                        self.drop_upload_for_target_with_scope(
                            &del_peer,
                            del_id,
                            None,
                            Some(del_target),
                            false,
                        )
                        .await
                    } else {
                        self.forget_upload_if_target_matches_guarding_durable(
                            vgen, &del_peer, &del_id, del_target, true, true,
                        )
                        .await
                    };
                    if !self.is_live(vgen) {
                        return Ok(());
                    }
                    if let Err(err) = local_res {
                        first_err.get_or_insert(err);
                        restore_incomplete = true;
                        // R56-P2-11 + R61-P1-2: Enqueue a peer-scoped `DropLocalOnly` retry with
                        // `relay_deleted: false` (relay deletion did NOT happen) so Sync Loop 1
                        // forgets locally and still upgrades `needs_note_gone` if another peer
                        // later confirms relay deletion.
                        let server = {
                            let guard = self.lock_inner().await;
                            guard.as_ref().map(|inner| inner.server.clone())
                        };
                        if self.is_live(vgen)
                            && let Some(server) = server
                        {
                            self.requeue_or_detach_server_delete(
                                vgen,
                                del_peer,
                                ServerDeleteJob::for_drop_local_only(
                                    server,
                                    del_id,
                                    None,
                                    del_target,
                                    attachments::DurableClearScope::None,
                                    false,
                                    false,
                                    true,
                                ),
                            )
                            .await;
                        }
                    }
                }
            }
        }
        for cp_peer in orphan_peers {
            if !self.is_live(vgen) {
                return Ok(());
            }
            let peer_server_deletes: Vec<([u8; 16], ServerDeleteJob, bool)> = {
                let peer_lock = self.queue.peer_flush_lock(&cp_peer);
                let _peer_guard = peer_lock.lock().await;
                if !self.is_live(vgen) {
                    return Ok(());
                }
                let mut guard = self.lock_inner().await;
                if !self.is_live(vgen) {
                    return Ok(());
                }
                let Some(inner) = guard.as_mut() else {
                    return Ok(());
                };
                for d in &inner.state.pending_attachment_deletes {
                    if !d.forget_only
                        && !d.only_if_incomplete
                        && let Ok(id) = <[u8; 16]>::try_from(d.id.as_slice())
                    {
                        durable_unconditional_ids.insert(id);
                    }
                }
                let mut orphans_settled = false;
                let mut server_deletes: Vec<([u8; 16], ServerDeleteJob, bool)> = Vec::new();
                for cp in inner.vault.tracked_upload_checkpoints(Some(&cp_peer)) {
                    let Ok(cp_id) = <[u8; 16]>::try_from(cp.id.as_slice()) else {
                        continue;
                    };
                    if present_uploads.contains(&(cp_peer, cp_id)) {
                        continue;
                    }
                    let live_waiting_cp =
                        inner.has_live_waiting_owner_for_checkpoint(&cp_peer, &cp, &cp_id);
                    let mut retain_completion = || {
                        if (cp.has_started_state() || (cp.upload_state == 0 && !live_waiting_cp))
                            && self.uploads.is_server_completed(&cp_id)
                        {
                            self.uploads.mark_server_completed(cp_peer, cp_id);
                            retained_completion_peers
                                .entry(cp_id)
                                .or_default()
                                .insert(cp_peer);
                        }
                    };
                    // R56-P2-11: Keep `restore_incomplete = true` when skipping an orphan
                    // checkpoint due to another peer's concurrent `is_running(&cp_id)`.
                    if self.uploads.is_running(&cp_id) {
                        retain_completion();
                        restore_incomplete = true;
                        continue;
                    }
                    let cp_is_waiting = cp.upload_state == crate::vault::UPLOAD_STATE_WAITING;
                    let peer_has_waiting = live_waiting_cp
                        || self.peer_has_any_live_waiting_owner(inner, &cp_peer, &cp_id);
                    let has_forget_only = inner.has_durable_forget_only_upload(&cp_peer, &cp_id);
                    if !has_forget_only
                        && if cp_is_waiting || live_waiting_cp {
                            self.is_waiting_cancelled_for_peer(&cp_peer, &cp_id)
                        } else {
                            self.is_started_cancelled_for_contact(inner, &cp_peer, &cp_id)
                                || self.uploads.has_pending_server_delete(&cp_peer, &cp_id)
                        }
                    {
                        if !cp_is_waiting
                            && !live_waiting_cp
                            && self.is_started_cancelling_for_contact(inner, &cp_peer, &cp_id)
                        {
                            restore_incomplete = true;
                        }
                        retain_completion();
                        continue;
                    }
                    let upload_lookup = inner.vault.upload(&cp_peer, &cp_id).await;
                    if !self.is_live(vgen) {
                        return Ok(());
                    }
                    match upload_lookup {
                        Ok(None) | Err(crate::vault::Error::Corrupt(_)) => {}
                        Ok(Some(_)) => {
                            retain_completion();
                            continue;
                        }
                        Err(e) => {
                            retain_completion();
                            first_err.get_or_insert_with(|| describe(&e));
                            restore_incomplete = true;
                            continue;
                        }
                    }
                    if inner.has_durable_forget_only_upload(&cp_peer, &cp_id) {
                        // R79-P1-1 + R79-P1-4: Keep the orphan checkpoint available to a
                        // coexisting same-peer durable relay delete OR unsettled in-memory relay
                        // cancel; when only an in-memory cancel exists, keep durable `forget_only`
                        // intact on disk so abort/reload never escalates a passive 404.
                        let has_durable_delete = !self.uploads.is_confirmed_deleted(&cp_id)
                            && inner
                                .has_durable_pending_attachment_delete_for_peer(&cp_peer, &cp_id);
                        let has_in_memory_cancel = self
                            .has_active_in_memory_relay_cancel_for_upload(inner, &cp_peer, &cp_id);
                        if !live_waiting_cp && !has_durable_delete && has_in_memory_cancel {
                            restore_incomplete = true;
                            present_uploads.insert((cp_peer, cp_id));
                            self.prune_non_waiting_upload(&cp_peer, &cp_id);
                            retain_completion();
                            continue;
                        }
                        let preserve_cp = live_waiting_cp || has_durable_delete;
                        let saved_dels = inner.state.pending_attachment_deletes.clone();
                        inner.remove_durable_forget_only_rows(&cp_peer, &cp_id);
                        let res = if preserve_cp {
                            inner.save_state().await
                        } else {
                            inner
                                .promote_upload_with(&cp_peer, &cp_id, None, &[], &[])
                                .await
                        };
                        let saved = res.is_ok();
                        if let Err(e) = res {
                            inner.state.pending_attachment_deletes = saved_dels;
                            retain_completion();
                            first_err.get_or_insert_with(|| describe(&e));
                            restore_incomplete = true;
                        }
                        if !self.is_live(vgen) {
                            return Ok(());
                        }
                        if !live_waiting_cp {
                            present_uploads.insert((cp_peer, cp_id));
                            self.prune_non_waiting_upload(&cp_peer, &cp_id);
                            if has_durable_delete
                                || !saved
                                || (!self.uploads.is_confirmed_deleted(&cp_id)
                                    && inner.has_conditional_attachment_delete(&cp_id))
                            {
                                retain_completion();
                            } else if self.uploads.is_server_completed(&cp_id) {
                                deferred_orphan_completed_peers
                                    .entry(cp_id)
                                    .or_default()
                                    .push(cp_peer);
                            }
                            continue;
                        }
                        if live_waiting_cp && self.is_waiting_cancelled_for_peer(&cp_peer, &cp_id) {
                            retain_completion();
                            continue;
                        }
                    }
                    if inner.checkpoint_owned_only_by_isolated_contact(&cp_peer, &cp, &cp_id) {
                        retain_completion();
                        continue;
                    }
                    let mut outbox_match = match inner
                        .find_outbox_match_for_checkpoint_with(&cp_peer, &cp, &cp_id, |cid| {
                            self.uploads
                                .has_waiting_file_or_pending_cancel_file_for_slot(
                                    &cp_peer,
                                    cid,
                                    cp.history_index,
                                )
                        })
                        .await
                    {
                        _ if !self.is_live(vgen) => return Ok(()),
                        Ok(m) => m,
                        Err(e) => {
                            retain_completion();
                            first_err.get_or_insert_with(|| describe(&e));
                            restore_incomplete = true;
                            continue;
                        }
                    };
                    let hint_idx = outbox_match.as_ref().map(|o| o.history_index).or_else(|| {
                        (cp.upload_state == crate::vault::UPLOAD_STATE_ANNOUNCED)
                            .then_some(cp.history_index)
                    });
                    let entry_found = match inner
                        .find_attachment_entry(&cp_peer, hint_idx, &cp_id, Some(true))
                        .await
                    {
                        _ if !self.is_live(vgen) => return Ok(()),
                        Ok(found) => {
                            found.map(|(idx, e)| (idx, crate::vault::ZeroizingHistoryEntry::new(e)))
                        }
                        Err(crate::vault::Error::Corrupt(_)) => None,
                        Err(e) => {
                            retain_completion();
                            first_err.get_or_insert_with(|| describe(&e));
                            restore_incomplete = true;
                            continue;
                        }
                    };
                    if outbox_match.is_none()
                        && let Some((idx, entry_guard)) = &entry_found
                        && let Some(entry_ref) = entry_guard.as_ref()
                    {
                        let expect_waiting = cp.upload_state == crate::vault::UPLOAD_STATE_WAITING
                            || (cp.upload_state == 0
                                && !cp.has_started_state()
                                && entry_ref
                                    .content
                                    .as_ref()
                                    .and_then(|c| c.kind.as_ref())
                                    .is_some_and(
                                        |k| matches!(k, Kind::Attachment(p) if p.id.is_empty()),
                                    ));
                        match inner
                            .find_outbox_match_for_found_entry(
                                &cp_peer,
                                *idx,
                                &cp_id,
                                entry_ref,
                                expect_waiting,
                            )
                            .await
                        {
                            _ if !self.is_live(vgen) => return Ok(()),
                            Ok(m) => {
                                outbox_match = m;
                            }
                            Err(e) => {
                                retain_completion();
                                first_err.get_or_insert_with(|| describe(&e));
                                restore_incomplete = true;
                                continue;
                            }
                        }
                    }
                    let explicit_non_waiting_match = outbox_match.as_ref().is_some_and(|o| {
                        !o.awaits_upload && o.attachment_id.as_slice() == cp_id.as_slice()
                    });
                    let cp_started = cp.has_started_state()
                        || (cp.upload_state == 0 && explicit_non_waiting_match);
                    if let Some(o) = outbox_match.as_ref().filter(|o| !o.dispatched) {
                        let idx = o.history_index;
                        let sealed = o.sealed;
                        let expected_digest = &o.content_digest;
                        if o.awaits_upload {
                            let has_other_waiting = self
                                .peer_has_any_live_waiting_owner_other_than(
                                    inner, &cp_peer, &cp_id, idx,
                                );
                            let Some(has_started_sibling) = self
                                .has_started_sibling_for_waiting_cleanup(
                                    vgen, inner, &cp_peer, &cp_id, false,
                                )
                                .await
                            else {
                                return Ok(());
                            };
                            let keep_for_durable = !self.uploads.is_confirmed_deleted(&cp_id)
                                && inner.has_durable_pending_attachment_delete_for_peer(
                                    &cp_peer, &cp_id,
                                );
                            let preserve_cp = keep_for_durable
                                || (cp.upload_state != crate::vault::UPLOAD_STATE_WAITING
                                    && has_started_sibling)
                                || (has_other_waiting && cp.history_index != idx);
                            let settle_res = if preserve_cp {
                                self.fail_outbox_with_upload_forget_with_opts(
                                    vgen,
                                    inner,
                                    &cp_peer,
                                    idx,
                                    &cp_id,
                                    false,
                                    false,
                                    true,
                                    None,
                                    false,
                                    None,
                                    &[],
                                    attachments::FailOutboxStageOpts::default(),
                                )
                                .await
                                .map(|(removed, forgot)| removed || forgot)
                            } else {
                                self.fail_waiting_outbox_and_forget_upload(
                                    vgen, inner, &cp_peer, idx, &cp_id,
                                )
                                .await
                            };
                            match settle_res {
                                Ok(_) => {
                                    if !self.is_live(vgen) {
                                        return Ok(());
                                    }
                                    if preserve_cp {
                                        retain_completion();
                                    }
                                    if has_other_waiting {
                                        self.remove_unowned_waiting_slot_file(
                                            inner, &cp_peer, &cp_id, idx,
                                        );
                                        self.ui.uploads.update(|uploads| {
                                            uploads.retain(|u| {
                                                !(u.peer == cp_peer
                                                    && u.id == cp_id
                                                    && u.waiting_history_index == Some(idx))
                                            });
                                        });
                                    } else {
                                        // R61-P1-1 + R71-P2-4: Guard waiting retirement with full
                                        // `has_started_sibling_for_waiting_cleanup` before
                                        // `mark_peer_cancelled` / cache eviction.
                                        if has_started_sibling {
                                            self.uploads.remove_file(&(
                                                cp_peer,
                                                cp_id,
                                                attachment_key_hash(&[]),
                                            ));
                                            self.uploads
                                                .remove_pending_resume_file(&cp_peer, &cp_id, true);
                                            self.ui.uploads.update(|uploads| {
                                                uploads.retain(|u| {
                                                    !(u.peer == cp_peer
                                                        && u.id == cp_id
                                                        && u.waiting_history_index.is_some())
                                                });
                                            });
                                        } else {
                                            self.uploads.mark_peer_cancelled(cp_peer, cp_id);
                                            self.uploads.clear_paused_for_sign_in(&cp_peer, &cp_id);
                                            self.remove_attachment_caches(&cp_peer, &cp_id);
                                            self.ui.uploads.update(|uploads| {
                                                uploads.retain(|u| {
                                                    !(u.peer == cp_peer && u.id == cp_id)
                                                });
                                            });
                                        }
                                    }
                                    self.reconcile_waiting_upload_flags(inner);
                                    orphans_settled = true;
                                    continue;
                                }
                                Err(e) => {
                                    if !self.is_live(vgen) {
                                        return Ok(());
                                    }
                                    retain_completion();
                                    first_err.get_or_insert(e);
                                    restore_incomplete = true;
                                    continue;
                                }
                            }
                        }
                        let is_complete = if inner.has_durable_delete_intent(&cp_peer, &cp_id) {
                            false
                        } else if self.uploads.is_server_completed(&cp_id) {
                            true
                        } else if cp_started {
                            let size = match inner
                                .attachment_size_for_outbox(
                                    &cp_peer,
                                    idx,
                                    &cp_id,
                                    sealed,
                                    expected_digest,
                                )
                                .await
                            {
                                _ if !self.is_live(vgen) => return Ok(()),
                                Ok(size) => size,
                                Err(e) => {
                                    retain_completion();
                                    first_err.get_or_insert_with(|| describe(&e));
                                    restore_incomplete = true;
                                    continue;
                                }
                            };
                            if let Some(size) = size {
                                let total_chunks = attachment::chunk_count(size);
                                let kept = match inner.vault.chunks_kept(&cp_peer, &cp_id).await {
                                    _ if !self.is_live(vgen) => return Ok(()),
                                    Ok(n) => u64::from(n),
                                    Err(e) => {
                                        retain_completion();
                                        first_err.get_or_insert_with(|| describe(&e));
                                        restore_incomplete = true;
                                        continue;
                                    }
                                };
                                u64::from(cp.uploaded) >= total_chunks || kept >= total_chunks
                            } else {
                                false
                            }
                        } else {
                            false
                        };
                        if !is_complete {
                            // R26-P2-2 + R36-P2-5: Route incomplete orphan settlement through
                            // `fail_unresumable_upload_outbox` so `ptr.key` is recovered for
                            // `DeleteAttachment` and `forget_upload` waits for relay confirmation.
                            let mut peer_deletes = Vec::new();
                            match self
                                .fail_unresumable_upload_outbox(
                                    vgen,
                                    inner,
                                    &cp_peer,
                                    idx,
                                    sealed,
                                    cp_id,
                                    None,
                                    None,
                                    String::new(),
                                    &mut peer_deletes,
                                )
                                .await
                            {
                                Ok(true) => {
                                    for job in peer_deletes {
                                        let forget_after = job.forget_after_delete;
                                        server_deletes.push((cp_id, job, forget_after));
                                    }
                                    orphans_settled = true;
                                    continue;
                                }
                                Ok(false) => return Ok(()),
                                Err(e) => {
                                    if !self.is_live(vgen) {
                                        return Ok(());
                                    }
                                    retain_completion();
                                    first_err.get_or_insert(e);
                                    restore_incomplete = true;
                                    continue;
                                }
                            }
                        }
                    } else if cp_started {
                        // R35-P2-1 + R45-P2-7: Dispatched, durably-deleted, or permanently
                        // `Delivery::Failed` orphan checkpoints recover `ptr.key` from
                        // `HistoryEntry`: failed/deleted rows schedule unconditional
                        // `DeleteCompleted`, while incomplete dispatched rows schedule conditional
                        // `DeleteCompletedIfIncomplete`, deferring `forget_upload` until server
                        // confirmation.
                        let (entry_failed, entry_only_if_incomplete) = if inner
                            .has_durable_delete_intent(&cp_peer, &cp_id)
                        {
                            if self.uploads.is_confirmed_deleted(&cp_id)
                                || inner.has_durable_pending_attachment_delete(&cp_peer, &cp_id)
                            {
                                (true, false)
                            } else {
                                // R64-P1-2: Contact-local `deleted_attachments` tombstone must not
                                // unconditionally delete another peer's live completed blob.
                                match Box::pin(
                                    inner.has_cross_peer_live_outgoing_attachment(&cp_peer, &cp_id),
                                )
                                .await
                                {
                                    _ if !self.is_live(vgen) => return Ok(()),
                                    Ok(has_cross) => (true, has_cross),
                                    Err(e) => {
                                        retain_completion();
                                        first_err.get_or_insert_with(|| describe(&e));
                                        restore_incomplete = true;
                                        continue;
                                    }
                                }
                            }
                        } else if outbox_match.is_none()
                            && let Some((found_idx, entry_guard)) = entry_found.as_ref()
                            && let Some(entry) = entry_guard.as_ref()
                            && (entry.gone || entry.delivery() == crate::state::Delivery::Failed)
                        {
                            if self.uploads.is_confirmed_deleted(&cp_id) {
                                (true, false)
                            } else {
                                // R55-P2-3 + R59-P1-5 + R60-P1-1: Neither row-local `entry.gone`
                                // (set by per-row local expiry without relay deletion) nor a
                                // sibling row's `e.gone` flag may veto surviving same-peer or
                                // cross-peer live references unless globally confirmed deleted.
                                match Box::pin(
                                    inner.has_live_outgoing_attachment_sibling_ignoring_gone(
                                        &cp_peer, *found_idx, &cp_id,
                                    ),
                                )
                                .await
                                {
                                    _ if !self.is_live(vgen) => return Ok(()),
                                    Ok(has_live) => (!has_live, false),
                                    Err(e) => {
                                        retain_completion();
                                        first_err.get_or_insert_with(|| describe(&e));
                                        restore_incomplete = true;
                                        continue;
                                    }
                                }
                            }
                        } else {
                            (false, false)
                        };
                        let cp_target = inner.delete_job_target(&cp_peer);
                        if entry_failed {
                            if let Some(job) = entry_found.as_ref().and_then(|(idx, entry)| {
                                entry.as_ref().and_then(|entry| {
                                    attachments::delete_job_for_orphan_entry(
                                        &inner.server,
                                        cp_id,
                                        *idx,
                                        cp_target,
                                        entry,
                                        entry_only_if_incomplete,
                                    )
                                })
                            }) {
                                if entry_only_if_incomplete {
                                    retain_completion();
                                } else if self.uploads.is_server_completed(&cp_id) {
                                    deferred_orphan_completed_peers
                                        .entry(cp_id)
                                        .or_default()
                                        .push(cp_peer);
                                }
                                self.uploads.clear_paused_for_sign_in(&cp_peer, &cp_id);
                                if peer_has_waiting {
                                    self.remove_non_waiting_attachment_caches(&cp_peer, &cp_id);
                                } else {
                                    self.remove_attachment_caches(&cp_peer, &cp_id);
                                }
                                if self.is_live(vgen) {
                                    self.ui.uploads.update(|uploads| {
                                        uploads.retain(|u| {
                                            !(u.peer == cp_peer
                                                && u.id == cp_id
                                                && (!peer_has_waiting
                                                    || u.waiting_history_index.is_none()))
                                        })
                                    });
                                }
                                self.reconcile_waiting_upload_flags(inner);
                                server_deletes.push((cp_id, job, true));
                                continue;
                            }
                        } else {
                            let mut is_complete = self.uploads.is_server_completed(&cp_id);
                            if !is_complete {
                                // R61-P1-5: Prefer digest-verified `attachment_size_for_outbox`
                                // when a non-waiting outbox row matches, falling back to
                                // `entry_found` (`e.outgoing`) only when none matches.
                                let att_size = match inner
                                    .attachment_size_for_orphan(
                                        &cp_peer,
                                        &cp_id,
                                        outbox_match.as_ref(),
                                        entry_found.as_ref().and_then(|(_, e)| e.as_ref()),
                                    )
                                    .await
                                {
                                    _ if !self.is_live(vgen) => return Ok(()),
                                    Ok(size) => size,
                                    Err(e) => {
                                        retain_completion();
                                        first_err.get_or_insert_with(|| describe(&e));
                                        restore_incomplete = true;
                                        continue;
                                    }
                                };
                                if let Some(size) = att_size {
                                    let total_chunks = attachment::chunk_count(size);
                                    if u64::from(cp.uploaded) >= total_chunks {
                                        is_complete = true;
                                    } else {
                                        let kept =
                                            match inner.vault.chunks_kept(&cp_peer, &cp_id).await {
                                                _ if !self.is_live(vgen) => return Ok(()),
                                                Ok(n) => u64::from(n),
                                                Err(e) => {
                                                    retain_completion();
                                                    first_err.get_or_insert_with(|| describe(&e));
                                                    restore_incomplete = true;
                                                    continue;
                                                }
                                            };
                                        is_complete = kept >= total_chunks;
                                    }
                                }
                            }
                            if !is_complete
                                && let Some(job) = entry_found.as_ref().and_then(|(idx, entry)| {
                                    entry.as_ref().and_then(|entry| {
                                        attachments::delete_job_for_orphan_entry(
                                            &inner.server,
                                            cp_id,
                                            *idx,
                                            cp_target,
                                            entry,
                                            true,
                                        )
                                    })
                                })
                            {
                                self.uploads.clear_paused_for_sign_in(&cp_peer, &cp_id);
                                if peer_has_waiting {
                                    self.remove_non_waiting_attachment_caches(&cp_peer, &cp_id);
                                } else {
                                    self.remove_attachment_caches(&cp_peer, &cp_id);
                                }
                                if self.is_live(vgen) {
                                    self.ui.uploads.update(|uploads| {
                                        uploads.retain(|u| {
                                            !(u.peer == cp_peer
                                                && u.id == cp_id
                                                && (!peer_has_waiting
                                                    || u.waiting_history_index.is_none()))
                                        })
                                    });
                                }
                                self.reconcile_waiting_upload_flags(inner);
                                server_deletes.push((cp_id, job, true));
                                continue;
                            }
                        }
                    }
                    // R61-P1-2 + R73-P2-2: Preserve orphan checkpoint/upload record while ANY
                    // unconfirmed durable tag-25 delete still awaits Sync Loop 2, and defer
                    // `server_completed` clearing until all `orphan_peers` for `cp_id` finish.
                    let keep_for_durable = !self.uploads.is_confirmed_deleted(&cp_id)
                        && inner.has_durable_delete_for_orphan_checkpoint(&cp_peer, &cp, &cp_id);
                    if keep_for_durable
                        || inner
                            .has_isolated_live_waiting_owner_for_checkpoint(&cp_peer, &cp, &cp_id)
                    {
                        if self.is_live(vgen) {
                            // Conditional deletion still needs relay-completion evidence. An
                            // unconditional retry can release it if the checkpoint itself
                            // already records the complete verified size.
                            let conditional = inner.has_conditional_attachment_delete(&cp_id);
                            let persisted_complete = if cp.has_started_state()
                                && self.uploads.is_server_completed(&cp_id)
                                && cp.uploaded > 0
                                && !conditional
                            {
                                match inner
                                    .attachment_size_for_orphan(
                                        &cp_peer,
                                        &cp_id,
                                        outbox_match.as_ref(),
                                        entry_found.as_ref().and_then(|(_, e)| e.as_ref()),
                                    )
                                    .await
                                {
                                    _ if !self.is_live(vgen) => return Ok(()),
                                    Ok(size) => size.is_some_and(|size| {
                                        u64::from(cp.uploaded) >= attachment::chunk_count(size)
                                    }),
                                    Err(e) => {
                                        first_err.get_or_insert_with(|| describe(&e));
                                        restore_incomplete = true;
                                        false
                                    }
                                }
                            } else {
                                false
                            };
                            if persisted_complete {
                                deferred_orphan_completed_peers
                                    .entry(cp_id)
                                    .or_default()
                                    .push(cp_peer);
                            } else {
                                retain_completion();
                            }
                            self.uploads.clear_paused_for_sign_in(&cp_peer, &cp_id);
                            let has_live_ref =
                                Box::pin(inner.has_same_peer_live_outgoing_attachment_ref(
                                    &cp_peer,
                                    &[],
                                    &cp_id,
                                ))
                                .await
                                .unwrap_or(true);
                            if !self.is_live(vgen) {
                                return Ok(());
                            }
                            if has_live_ref {
                                if peer_has_waiting {
                                    self.uploads
                                        .remove_non_waiting_files_for_id(&cp_peer, &cp_id);
                                } else {
                                    self.uploads.remove_attachment_files(&cp_peer, &cp_id);
                                }
                            } else if peer_has_waiting {
                                self.remove_non_waiting_attachment_caches(&cp_peer, &cp_id);
                            } else {
                                self.remove_attachment_caches(&cp_peer, &cp_id);
                            }
                            self.ui.uploads.update(|uploads| {
                                uploads.retain(|u| {
                                    !(u.peer == cp_peer
                                        && u.id == cp_id
                                        && (!peer_has_waiting || u.waiting_history_index.is_none()))
                                })
                            });
                            self.reconcile_waiting_upload_flags(inner);
                        }
                    } else if let Err(e) = inner.vault.forget_upload(&cp_peer, &cp_id).await {
                        retain_completion();
                        first_err.get_or_insert_with(|| describe(&e));
                        restore_incomplete = true;
                    } else if self.is_live(vgen) {
                        if !self.uploads.is_confirmed_deleted(&cp_id)
                            && inner.has_conditional_attachment_delete(&cp_id)
                        {
                            retain_completion();
                        } else if self.uploads.is_server_completed(&cp_id) {
                            deferred_orphan_completed_peers
                                .entry(cp_id)
                                .or_default()
                                .push(cp_peer);
                        }
                        self.uploads.clear_paused_for_sign_in(&cp_peer, &cp_id);
                        let has_live_ref = Box::pin(
                            inner.has_same_peer_live_outgoing_attachment_ref(&cp_peer, &[], &cp_id),
                        )
                        .await
                        .unwrap_or(true);
                        if !self.is_live(vgen) {
                            return Ok(());
                        }
                        if has_live_ref {
                            self.uploads
                                .remove_non_waiting_files_for_id(&cp_peer, &cp_id);
                        } else if peer_has_waiting {
                            self.remove_non_waiting_attachment_caches(&cp_peer, &cp_id);
                        } else {
                            self.remove_attachment_caches(&cp_peer, &cp_id);
                        }
                        self.ui.uploads.update(|uploads| {
                            uploads.retain(|u| {
                                !(u.peer == cp_peer
                                    && u.id == cp_id
                                    && (!peer_has_waiting || u.waiting_history_index.is_none()))
                            })
                        });
                        self.reconcile_waiting_upload_flags(inner);
                    }
                }
                if orphans_settled && self.is_live(vgen) {
                    self.refresh_contacts(inner);
                }
                server_deletes
            };
            for (del_id, job, forget_after_delete) in peer_server_deletes {
                restore_delete_jobs.push((cp_peer, del_id, job, forget_after_delete));
            }
        }
        if !deferred_orphan_completed_peers.is_empty() && self.is_live(vgen) {
            let guard = self.lock_inner().await;
            if !self.is_live(vgen) {
                return Ok(());
            }
            let Some(inner) = guard.as_ref() else {
                return Ok(());
            };
            let live_or_isolated_peers: HashSet<_> = inner
                .contacts
                .iter()
                .map(|c| c.peer)
                .chain(
                    inner
                        .isolated_contacts
                        .iter()
                        .filter_map(|c| PublicKey::try_from(c.peer.as_slice()).ok()),
                )
                .collect();
            for (id, ok_peers) in deferred_orphan_completed_peers {
                let has_conditional = !self.uploads.is_confirmed_deleted(&id)
                    && (inner.has_conditional_attachment_delete(&id)
                        || self.uploads.has_conditional_detached_server_delete(&id));
                let keep_peerless = retained_peerless_completion_ids.contains(&id)
                    || has_conditional
                    || (!self.uploads.is_confirmed_deleted(&id)
                        && self.uploads.has_peerless_server_completed(&id)
                        && !live_or_isolated_peers.is_empty());
                let was_completed = self.uploads.is_server_completed(&id);
                self.uploads
                    .retain_server_completed_peers(&id, keep_peerless, |p| {
                        retained_completion_peers
                            .get(&id)
                            .is_some_and(|ps| ps.contains(p))
                            || (!ok_peers.contains(p)
                                && (live_or_isolated_peers.contains(p)
                                    || self.uploads.is_running(&id)))
                    });
                if was_completed && has_conditional {
                    self.uploads.mark_server_completed_peerless(id);
                }
            }
        }
        let upgraded_or_pooled_ids = if !restore_delete_jobs.is_empty() {
            let upgraded = {
                let mut job_refs: Vec<&mut ServerDeleteJob> = restore_delete_jobs
                    .iter_mut()
                    .map(|(_, _, job, _)| job)
                    .collect();
                self.uploads.normalize_server_delete_jobs_with_detached(
                    &durable_unconditional_ids,
                    &mut job_refs,
                )
            };
            restore_delete_jobs.sort_by_key(|(_, _, job, _)| job.kind.is_conditional());
            upgraded
        } else {
            HashSet::new()
        };
        for (cp_peer, del_id, mut job, forget_after_delete) in restore_delete_jobs {
            if !self.is_live(vgen) {
                return Ok(());
            }
            if report.confirmed_deleted_ids.contains(&del_id)
                || self.uploads.is_confirmed_deleted(&del_id)
            {
                report.confirmed_deleted_ids.insert(del_id);
                runtime::upgrade_job_for_confirmed_deleted(&mut job);
            } else {
                // R67-P1-8 + R70-P2-2: Refresh live `refused_delete_creds` per item BEFORE folding
                // refusals and checking `should_skip_relay_rpc`, `start_running`, or
                // `try_begin_server_delete`.
                let (live_rk, live_rt) = self.uploads.refused_delete_creds_for_id(&del_id);
                if !live_rk.is_empty() || !live_rt.is_empty() {
                    report.record_refused(del_id, &live_rk, &live_rt);
                }
                attachments::apply_report_refusals_to_job(&mut job, report);
                if !job.kind.is_local_only() {
                    if job.kind.is_conditional()
                        && report.confirmed_preserved_complete_ids.contains(&del_id)
                    {
                        job.kind = attachments::ServerDeleteKind::DropLocalOnly {
                            clear_scope: attachments::DurableClearScope::ConditionalOnly,
                            needs_note_gone: false,
                            relay_deleted: false,
                            passive_404: false,
                        };
                    } else if report.should_skip_relay_rpc(&del_id, job.kind.is_conditional()) {
                        // R54-P2-5 + R68-P2-6: Preserve upgraded/pooled/refusal-trimmed deferred
                        // jobs in `pending_server_deletes` instead of discarding them so Loop 1
                        // retains unconditional intent, pooled credentials, and refusal history.
                        let preserve_trimmed = !job.pre_rejected_keys.is_empty()
                            || !job.pre_rejected_upload_tokens.is_empty()
                            || matches!(
                                job.kind,
                                attachments::ServerDeleteKind::RecheckPendingCredentials { .. }
                            );
                        if forget_after_delete {
                            if self.is_cancelled_for_peer(&cp_peer, &del_id)
                                || upgraded_or_pooled_ids.contains(&del_id)
                                || preserve_trimmed
                            {
                                self.requeue_or_detach_server_delete(vgen, cp_peer, job)
                                    .await;
                            } else if self
                                .contact_matches_target(vgen, &cp_peer, job.target)
                                .await
                            {
                                restore_incomplete = true;
                            } else if self.is_live(vgen)
                                && let Some(detached) = job.into_detached()
                            {
                                self.uploads.insert_detached_server_delete(detached);
                            }
                        } else {
                            self.requeue_or_detach_server_delete(vgen, cp_peer, job)
                                .await;
                        }
                        continue;
                    }
                }
            }
            if forget_after_delete {
                let preserve_trimmed = !job.pre_rejected_keys.is_empty()
                    || !job.pre_rejected_upload_tokens.is_empty()
                    || matches!(
                        job.kind,
                        attachments::ServerDeleteKind::RecheckPendingCredentials { .. }
                    );
                if !self.uploads.start_running(del_id) {
                    // R55-P2-4 + R68-P2-6: Never silently drop a contended `forget_after_delete`
                    // cleanup or clear `restore_needed` when another task holds `running(del_id)`.
                    if self.is_cancelled_for_peer(&cp_peer, &del_id)
                        || upgraded_or_pooled_ids.contains(&del_id)
                        || preserve_trimmed
                    {
                        self.requeue_or_detach_server_delete(vgen, cp_peer, job)
                            .await;
                    } else if self
                        .contact_matches_target(vgen, &cp_peer, job.target)
                        .await
                    {
                        restore_incomplete = true;
                    } else if self.is_live(vgen)
                        && let Some(detached) = job.into_detached()
                    {
                        self.uploads.insert_detached_server_delete(detached);
                    }
                    continue;
                }
                let _running = scopeguard::guard(del_id, |id| {
                    self.uploads.stop_running(&id);
                });
                if !self.uploads.try_begin_server_delete(del_id) {
                    if self.is_cancelled_for_peer(&cp_peer, &del_id)
                        || upgraded_or_pooled_ids.contains(&del_id)
                        || preserve_trimmed
                    {
                        self.requeue_or_detach_server_delete(vgen, cp_peer, job)
                            .await;
                    } else if self
                        .contact_matches_target(vgen, &cp_peer, job.target)
                        .await
                    {
                        restore_incomplete = true;
                    } else if self.is_live(vgen)
                        && let Some(detached) = job.into_detached()
                    {
                        self.uploads.insert_detached_server_delete(detached);
                    }
                    continue;
                }
                let _del_guard = scopeguard::guard(del_id, |id| {
                    self.uploads.end_server_delete(&id);
                });
                let is_local_only = job.kind.is_local_only();
                let job_is_conditional = job.kind.is_conditional();
                let (res, local_res) = Box::pin(
                    self.finish_server_delete_with_local_cleanup(vgen, &cp_peer, &job, false),
                )
                .await;
                if !self.is_live(vgen) {
                    return Ok(());
                }
                if !res.deleted_on_server
                    && !is_local_only
                    && (!res.rejected_keys.is_empty() || !res.rejected_upload_tokens.is_empty())
                {
                    report.record_refused(del_id, &res.rejected_keys, &res.rejected_upload_tokens);
                    self.uploads.record_refused_delete_creds(
                        del_id,
                        &res.rejected_keys,
                        &res.rejected_upload_tokens,
                    );
                }
                if res.confirmed {
                    if res.deleted_on_server {
                        report.confirmed_deleted_ids.insert(del_id);
                        self.uploads.record_confirmed_deleted(del_id);
                    } else if res.preserved_complete {
                        report.confirmed_preserved_complete_ids.insert(del_id);
                    }
                    let local_failed = if let Some(err) = local_res.err_str() {
                        first_err.get_or_insert_with(|| err.to_string());
                        true
                    } else {
                        false
                    };
                    if local_failed || !res.note_gone_ok {
                        restore_incomplete = true;
                        if attachments::prepare_confirmed_local_retry(&mut job, &res, &local_res)
                            || self.is_cancelled_for_peer(&cp_peer, &del_id)
                        {
                            self.requeue_or_detach_server_delete(vgen, cp_peer, job)
                                .await;
                        }
                    }
                } else {
                    if !is_local_only {
                        report.record_attempt(del_id, job_is_conditional);
                    }
                    let had_refusals =
                        !res.rejected_keys.is_empty() || !res.rejected_upload_tokens.is_empty();
                    attachments::trim_server_delete_job_past_rejected(&mut job, &res);
                    if self.is_cancelled_for_peer(&cp_peer, &del_id) {
                        // R36-P2-5 + R37-P2-6: Cancelled undispatched orphans would be skipped
                        // by `restore_uploads_from_vault()` on later rounds in the same
                        // session; enqueue `pending_server_deletes` (or
                        // `detached_server_deletes` if the chat was deleted) so `sync()`
                        // retries relay deletion.
                        self.requeue_or_detach_server_delete(vgen, cp_peer, job)
                            .await;
                    } else if self
                        .contact_matches_target(vgen, &cp_peer, job.target)
                        .await
                    {
                        restore_incomplete = true;
                        if had_refusals || upgraded_or_pooled_ids.contains(&del_id) {
                            self.requeue_or_detach_server_delete(vgen, cp_peer, job)
                                .await;
                        }
                    } else if self.is_live(vgen)
                        && let Some(detached) = job.into_detached()
                    {
                        self.uploads.insert_detached_server_delete(detached);
                    }
                }
            } else {
                if !self.uploads.try_begin_server_delete(del_id) {
                    self.requeue_or_detach_server_delete(vgen, cp_peer, job)
                        .await;
                    continue;
                }
                let _del_guard = scopeguard::guard(del_id, |id| {
                    self.uploads.end_server_delete(&id);
                });
                let is_local_only = job.kind.is_local_only();
                let job_is_conditional = job.kind.is_conditional();
                let (res, local_res) = Box::pin(
                    self.finish_server_delete_with_local_cleanup(vgen, &cp_peer, &job, false),
                )
                .await;
                if !self.is_live(vgen) {
                    return Ok(());
                }
                if !res.deleted_on_server
                    && !is_local_only
                    && (!res.rejected_keys.is_empty() || !res.rejected_upload_tokens.is_empty())
                {
                    report.record_refused(del_id, &res.rejected_keys, &res.rejected_upload_tokens);
                    self.uploads.record_refused_delete_creds(
                        del_id,
                        &res.rejected_keys,
                        &res.rejected_upload_tokens,
                    );
                }
                if !res.confirmed {
                    if !is_local_only {
                        report.record_attempt(del_id, job_is_conditional);
                    }
                    attachments::trim_server_delete_job_past_rejected(&mut job, &res);
                    self.requeue_or_detach_server_delete(vgen, cp_peer, job)
                        .await;
                } else {
                    if res.deleted_on_server {
                        report.confirmed_deleted_ids.insert(del_id);
                        self.uploads.record_confirmed_deleted(del_id);
                    } else if res.preserved_complete {
                        report.confirmed_preserved_complete_ids.insert(del_id);
                    }
                    let local_failed = if let Some(err) = local_res.err_str() {
                        first_err.get_or_insert_with(|| err.to_string());
                        true
                    } else {
                        false
                    };
                    if (local_failed || !res.note_gone_ok)
                        && attachments::prepare_confirmed_local_retry(&mut job, &res, &local_res)
                    {
                        // R45-P2-10 + R46-P2-3 + R50-P2-1 + R67-P1-8: Requeue `DropLocalOnly` (or
                        // `RecheckPendingCredentials` on `Protocol`-exhausted tag-25 prune error)
                        // whenever local persistence failed transiently.
                        self.requeue_or_detach_server_delete(vgen, cp_peer, job)
                            .await;
                    }
                }
            }
        }
        self.uploads
            .finish_restore(started_epoch, restore_incomplete);
        if let Some(err) = first_err {
            return Err(err);
        }
        Ok(())
    }

    /// Save `content` for `peer`, then push it, encrypted as its turn comes. What the user sends
    /// goes through [`Engine::queue`], to go in order.
    async fn send(&self, peer: PublicKey, content: Kind) -> Result<(), String> {
        self.send_returning_index(peer, content).await.map(drop)
    }

    async fn send_returning_index(&self, peer: PublicKey, content: Kind) -> Result<u64, String> {
        let vgen = self.vault_gen();
        let index = {
            let mut guard = self.lock_inner().await;
            if !self.is_live(vgen) {
                return Err("locked".into());
            }
            let inner = guard.as_mut().ok_or("locked")?;
            let view = inner.add(&peer, content, false).await?;
            if !self.is_live(vgen) {
                return Err("locked".into());
            }
            let index = view.index;
            self.show_new(inner, &peer, vec![view]);
            self.refresh_contacts(inner);
            index
        };
        if !self.is_live(vgen) {
            return Err("locked".into());
        }
        // Saved, so it goes in a later sync if not now.
        if let Err(e) = self.flush(&peer).await
            && self.is_live(vgen)
        {
            self.ui.link.set(Link::Offline(e));
        }
        if self.is_live(vgen) {
            self.wake();
        }
        Ok(index)
    }

    /// Whether `peer` is currently displayed on screen with its history loaded and no conflicting
    /// queued navigation.
    pub fn is_settled_on(&self, peer: PublicKey) -> bool {
        self.open_chat
            .is_settled_on(self.ui.open.get_untracked(), peer)
    }

    /// Invalidate any queued [`Engine::open`] synchronously (e.g. when the user clicks in-app
    /// Close while browser `history.back()` is settling) without clearing `ui.open` prematurely,
    /// so an in-flight history load cannot open and mark a chat read after the user chose to leave.
    pub fn cancel_pending_open(&self) {
        self.open_chat.cancel_pending_open();
    }

    /// Replace the displayed message list for `peer`, reusing existing per-row reactive signals
    /// when refreshing the same chat (so `<For>` children stay wired to live signals) and
    /// disposing removed/old signals cleanly.
    fn set_displayed_messages(&self, peer: PublicKey, views: Vec<MessageView>, open_peer: bool) {
        if self.shutting_down.get() || crate::glue::lock_released() {
            return;
        }
        self.open_chat
            .set_displayed_messages(&self.ui, peer, views, open_peer);
    }

    /// Return to the chat list immediately without waiting for `inner` (which a stalled network
    /// sync or flush may hold), invalidating any in-flight [`Engine::open`] so it cannot reopen
    /// the closed chat or write stale history messages.
    pub fn close_chat(&self) {
        self.open_chat.close(&self.ui);
    }

    fn is_history_loaded_for(&self, peer: PublicKey) -> bool {
        self.open_chat.is_history_loaded_for(peer)
    }

    /// Record entries just appended to `ui.messages` for `peer` so later visibility return
    /// (`mark_read`) or quarantine clearance reconciles them idempotently by history index.
    fn record_displayed_entries(&self, peer: &PublicKey, entries: &[DisplayedEntry]) {
        self.open_chat.record_displayed_entries(peer, entries);
    }

    /// Acknowledge newly appended displayed entries immediately when visible and unquarantined, or
    /// retain them in `displayed_history` so `mark_read` / quarantine clearance reconciles them.
    async fn acknowledge_appended_displayed(
        &self,
        inner: &mut Inner<impl VaultStore>,
        peer: &PublicKey,
        entries: &[DisplayedEntry],
    ) {
        if self.ui.open.get_untracked() != Some(*peer) || entries.is_empty() {
            return;
        }
        let can_ack_now = is_page_visible()
            && inner
                .contacts
                .iter()
                .find(|c| c.peer == *peer)
                .is_some_and(|c| !c.state.quarantined);
        if can_ack_now {
            if inner
                .contact(peer)
                .is_some_and(|contact| contact.acknowledge_entries(entries))
                && let Err(e) = inner.save_state().await
            {
                self.ui.notify(describe(&e));
            }
        } else {
            self.record_displayed_entries(peer, entries);
        }
    }

    /// Acknowledge only the entries currently tracked as displayed on screen for `peer`, returning
    /// `true` if unread count, `acked_ranges`, or pending read receipts changed.
    fn acknowledge_displayed_window(
        &self,
        inner: &mut Inner<impl VaultStore>,
        peer: &PublicKey,
    ) -> bool {
        if self.ui.open.get_untracked() != Some(*peer) || !is_page_visible() {
            return false;
        }
        let Some(contact) = inner.contact(peer) else {
            return false;
        };
        if contact.state.quarantined {
            return false;
        }
        let Some(entries) = self.open_chat.take_pending_entries(peer) else {
            return false;
        };
        contact.acknowledge_entries(&entries)
    }

    /// Show the chat with `peer`, or the chat list.
    pub async fn open(&self, peer: Option<PublicKey>) -> OpenOutcome {
        let Some(peer) = peer else {
            self.close_chat();
            return OpenOutcome::Opened;
        };
        let vgen = self.vault_gen();
        if !self.is_live(vgen) {
            return OpenOutcome::Ignored;
        }
        let generation = self.open_chat.begin_open(peer);
        let mut guard = self.lock_inner().await;
        if !self.is_live(vgen) {
            return OpenOutcome::Ignored;
        }
        let current = self.open_chat.tracker();
        if current.was_deleted(generation) {
            return OpenOutcome::Ignored;
        }
        if !current.is_current(generation) {
            return OpenOutcome::Superseded;
        }
        let Some(inner) = guard.as_mut() else {
            return OpenOutcome::Ignored;
        };
        // Self-peer guard: never open a chat with one's own identity key.
        if peer == inner.client.identity_key() {
            return OpenOutcome::Ignored;
        }
        let loaded = match self.load_history(inner, &peer).await {
            LoadedHistory::Missing => return OpenOutcome::Ignored,
            LoadedHistory::Loaded(page) => Some(page),
            LoadedHistory::Failed(e) => {
                if !self.is_live(vgen) {
                    return OpenOutcome::Ignored;
                }
                self.ui.notify(e);
                None
            }
        };
        if !self.is_live(vgen) {
            return OpenOutcome::Ignored;
        }
        let current = self.open_chat.tracker();
        if current.was_deleted(generation) {
            return OpenOutcome::Ignored;
        }
        if !current.is_current(generation) {
            return OpenOutcome::Superseded;
        }
        if inner.contact(&peer).is_none() {
            return OpenOutcome::Ignored;
        }
        let (messages, has_older) = match loaded {
            Some(page) => {
                let has_older = page.loaded_start > 0;
                self.open_chat.set_displayed_history(DisplayedHistory {
                    peer,
                    history_loaded: true,
                    loaded_start: page.loaded_start,
                    pending_entries: page.entries,
                });
                (page.messages, has_older)
            }
            None => {
                self.open_chat.set_displayed_history(DisplayedHistory {
                    peer,
                    history_loaded: false,
                    loaded_start: 0,
                    pending_entries: Vec::new(),
                });
                (vec![], false)
            }
        };
        self.ui.has_older_messages.set(has_older);
        self.set_displayed_messages(peer, messages, true);
        // Do not mark quarantined messages as read, or acknowledge messages if history failed to
        // load or the tab became hidden before display (`visibilitychange` calls `mark_read` on return).
        let read = self.acknowledge_displayed_window(inner, &peer);
        if read && let Err(e) = inner.save_state().await {
            if !self.is_live(vgen) {
                return OpenOutcome::Ignored;
            }
            self.ui.notify(describe(&e));
        }
        if !self.is_live(vgen) {
            return OpenOutcome::Ignored;
        }
        self.refresh_contacts(inner);
        drop(guard);
        // The peer learns what was read (`R25-P2-1`: passive chat open flushes in background mode
        // so it honors `declined_sign_in` and `in_flight_start_chat`).
        if read
            && let Err(e) = self.flush_background(&peer).await
            && self.is_live(vgen)
        {
            self.ui.link.set(Link::Offline(e));
        }
        if !self.is_live(vgen) {
            return OpenOutcome::Ignored;
        }
        let current = self.open_chat.tracker();
        if current.was_deleted(generation) {
            OpenOutcome::Ignored
        } else if !current.is_current(generation) {
            OpenOutcome::Superseded
        } else {
            OpenOutcome::Opened
        }
    }

    /// Load up to `limit` entries immediately before `before` for `peer`, ordered for display,
    /// without touching `ui.messages`.
    async fn load_history_window(
        &self,
        inner: &mut Inner<V>,
        peer: &PublicKey,
        before: u64,
        limit: u64,
    ) -> LoadedHistory {
        if inner.contacts.iter().all(|contact| contact.peer != *peer) {
            return LoadedHistory::Missing;
        }
        let loaded_start = before.saturating_sub(limit);
        let history = inner.vault.history(peer, before, limit).await;
        let server_now = inner.client.clock().now();
        let Some(contact) = inner.contact(peer) else {
            return LoadedHistory::Missing;
        };
        match history {
            Ok(history) => {
                let mut entries = Vec::with_capacity(history.len());
                let mut messages = Vec::with_capacity(history.len());
                for (index, entry) in history {
                    let (counts_unread, clock) = handshake::entry_read_tracking(&entry);
                    entries.push(DisplayedEntry {
                        index,
                        counts_unread,
                        clock,
                    });
                    messages.push(contact.message_at(index, entry, server_now));
                }
                order(&mut messages, &inner.client.identity_key(), peer);
                LoadedHistory::Loaded(LoadedHistoryPage {
                    messages,
                    loaded_start,
                    entries,
                })
            }
            Err(e) => LoadedHistory::Failed(describe(&e)),
        }
    }

    /// Load the last [`HISTORY_SHOWN`] entries of the history of the chat with `peer`, ordered for
    /// display, without touching `ui.messages`.
    async fn load_history(&self, inner: &mut Inner<V>, peer: &PublicKey) -> LoadedHistory {
        let Some(history_len) = inner
            .contacts
            .iter()
            .find(|contact| contact.peer == *peer)
            .map(|contact| contact.state.history_len)
        else {
            return LoadedHistory::Missing;
        };
        self.load_history_window(inner, peer, history_len, HISTORY_SHOWN)
            .await
    }

    /// Refresh the history of the chat with `peer` if it is still the open chat when the read
    /// completes, preserving any earlier pages the user already loaded (`loaded_start`) instead of
    /// collapsing back to the tail [`HISTORY_SHOWN`] window. Returns `true` only when history
    /// loaded successfully and was applied to the still-open chat.
    async fn show_history(&self, inner: &mut Inner<V>, peer: &PublicKey) -> bool {
        let Some(history_len) = inner
            .contacts
            .iter()
            .find(|contact| contact.peer == *peer)
            .map(|contact| contact.state.history_len)
        else {
            return false;
        };
        let existing_start = self.open_chat.loaded_start_for(*peer);
        let limit = match existing_start {
            Some(start) => history_len.saturating_sub(start).max(HISTORY_SHOWN),
            None => HISTORY_SHOWN,
        };
        let vgen = self.vault_gen();
        match self
            .load_history_window(inner, peer, history_len, limit)
            .await
        {
            LoadedHistory::Loaded(page)
                if self.is_live(vgen) && self.ui.open.get_untracked() == Some(*peer) =>
            {
                let has_older = page.loaded_start > 0;
                self.open_chat.set_displayed_history(DisplayedHistory {
                    peer: *peer,
                    history_loaded: true,
                    loaded_start: page.loaded_start,
                    pending_entries: page.entries,
                });
                self.ui.has_older_messages.set(has_older);
                self.set_displayed_messages(*peer, page.messages, false);
                true
            }
            LoadedHistory::Failed(e) if self.is_live(vgen) => {
                self.ui.notify(e);
                false
            }
            LoadedHistory::Failed(_) | LoadedHistory::Missing | LoadedHistory::Loaded(_) => false,
        }
    }

    /// Load the preceding page of up to [`HISTORY_SHOWN`] older messages for the currently open
    /// chat so unread messages before the tail page are reachable and acknowledged once displayed.
    /// Returns `Ok(true)` when at least one older row was prepended to `ui.messages`.
    pub async fn load_earlier(&self, peer: PublicKey) -> Result<bool, String> {
        let vgen = self.vault_gen();
        let mut guard = self.lock_inner().await;
        if !self.is_live(vgen) || self.ui.open.get_untracked() != Some(peer) {
            return Ok(false);
        }
        let Some(inner) = guard.as_mut() else {
            return Err("locked".into());
        };
        let before = match self.open_chat.loaded_start_for(peer) {
            Some(start) if start > 0 => start,
            _ => {
                self.ui.has_older_messages.set(false);
                return Ok(false);
            }
        };
        let page = match self
            .load_history_window(inner, &peer, before, HISTORY_SHOWN)
            .await
        {
            LoadedHistory::Loaded(page) => page,
            LoadedHistory::Missing => return Ok(false),
            LoadedHistory::Failed(e) => return Err(e),
        };
        if !self.is_live(vgen) || self.ui.open.get_untracked() != Some(peer) {
            return Ok(false);
        }
        if self.open_chat.loaded_start_for(peer) != Some(before) {
            return Ok(false);
        }
        let has_older = page.loaded_start > 0;
        let me = inner.client.identity_key();
        let added_rows = self.open_chat.register_earlier_rows(peer, page.messages);
        let prepended = !added_rows.is_empty();
        if prepended {
            self.ui.messages.update(|messages| {
                messages.extend(added_rows);
                order_rows(messages, &me, &peer);
            });
        }
        self.open_chat
            .extend_earlier_history(peer, page.loaded_start, page.entries);
        self.ui.has_older_messages.set(has_older);
        let read = self.acknowledge_displayed_window(inner, &peer);
        if read && let Err(e) = inner.save_state().await {
            if !self.is_live(vgen) {
                return Ok(false);
            }
            self.ui.notify(describe(&e));
        }
        if !self.is_live(vgen) {
            return Ok(false);
        }
        self.refresh_contacts(inner);
        drop(guard);
        // Schedule receipt delivery asynchronously via the sync loop so local history paging never
        // blocks on a slow or stalled relay.
        if read && self.is_live(vgen) {
            self.wake();
        }
        Ok(prepended)
    }

    /// Reload the currently open chat's history when needed (e.g. after a prior history-load
    /// failure, `saved_late` / staged `unsaved` entries, or `force_reload`), then acknowledge
    /// whatever entries are displayed on a visible, non-quarantined screen and persist state.
    /// Returns `true` if unread/receipt state changed.
    async fn reconcile_open_chat_read(
        &self,
        inner: &mut Inner<V>,
        peer: &PublicKey,
        force_reload: bool,
    ) -> bool {
        let vgen = self.vault_gen();
        if !self.is_live(vgen) || self.ui.open.get_untracked() != Some(*peer) {
            return false;
        }
        if !force_reload && !is_page_visible() {
            return false;
        }
        let needs_reload = force_reload
            || !self.is_history_loaded_for(*peer)
            || inner.saved_late.contains(peer)
            || inner.unsaved.iter().any(|(p, _, _)| p == peer);
        if needs_reload {
            if self.show_history(inner, peer).await {
                inner.saved_late.retain(|saved| saved != peer);
            } else if force_reload
                && self.is_live(vgen)
                && self.ui.open.get_untracked() == Some(*peer)
                && inner.contact(peer).is_some()
            {
                inner.saved_late.push(*peer);
                return false;
            }
        }
        if !self.is_live(vgen) || self.ui.open.get_untracked() != Some(*peer) || !is_page_visible()
        {
            return false;
        }
        if !self.acknowledge_displayed_window(inner, peer) {
            return false;
        }
        if let Err(e) = inner.save_state().await
            && self.is_live(vgen)
        {
            self.ui.notify(describe(&e));
        }
        self.is_live(vgen)
    }

    /// Count the displayed messages of the chat with `peer` as read, e.g. back on the page with
    /// the chat open: if full history is not yet displayed (e.g. after a history-load failure or
    /// pending `saved_late` / staged `unsaved` entries), reload history first and acknowledge only
    /// what is actually displayed.
    pub async fn mark_read(&self, peer: PublicKey) {
        let vgen = self.vault_gen();
        let mut guard = self.lock_inner().await;
        // Re-check after acquiring the mutex: `close_chat` or `pagehide` can clear `ui.open` (or
        // the tab can hide again) while a prior `receive` held `inner`.
        if !self.is_live(vgen) || self.ui.open.get_untracked() != Some(peer) || !is_page_visible() {
            return;
        }
        let Some(inner) = guard.as_mut() else {
            return;
        };
        if !self.reconcile_open_chat_read(inner, &peer, false).await || !self.is_live(vgen) {
            return;
        }
        self.refresh_contacts(inner);
        drop(guard);
        // R25-P2-1: `mark_read` fires passively on `visibilitychange`; flush in background mode so
        // it honors `declined_sign_in` and `in_flight_start_chat`.
        if let Err(e) = self.flush_background(&peer).await
            && self.is_live(vgen)
        {
            self.ui.link.set(Link::Offline(e));
        }
    }

    /// Accept the request of `peer` (host tests only; production callers must pin
    /// `conversation_gen` via [`Self::accept_for_gen`]).
    #[cfg(all(test, not(target_arch = "wasm32")))]
    pub async fn accept(&self, peer: PublicKey, name: String) -> Result<(), String> {
        self.accept_inner(peer, name, None).await
    }

    /// Accept the request of `peer`, naming the peer `name`, registering the peer's write token
    /// grant, replaying any buffered envelopes, and sending `Events { accepted: true }` to wake
    /// the peer immediately, pinned to `expected_conversation_gen`.
    pub async fn accept_for_gen(
        &self,
        peer: PublicKey,
        name: String,
        expected_conversation_gen: u64,
    ) -> Result<(), String> {
        self.accept_inner(peer, name, Some(expected_conversation_gen))
            .await
    }

    async fn accept_inner(
        &self,
        peer: PublicKey,
        name: String,
        expected_gen: Option<u64>,
    ) -> Result<(), String> {
        let vgen = self.vault_gen();
        // R10-P1-2: Serialize request acceptance behind `peer_flush_lock(&peer)` (Rank 1, acquired
        // strictly BEFORE `self.inner` and dropped BEFORE `upgrade_to_pq_auto` / `flush(&peer)`)
        // so cancelling a `start_chat` for `peer` and immediately accepting the request never
        // interleaves a stale revoke after the fresh accept grant.
        let peer_lock = self.queue.peer_flush_lock(&peer);
        let peer_guard = peer_lock.lock().await;
        if !self.is_live(vgen) {
            return Err("locked".into());
        }
        {
            let mut guard = self.lock_inner().await;
            if !self.is_live(vgen) {
                return Err("locked".into());
            }
            let inner = guard.as_mut().ok_or("locked")?;
            inner
                .with_contact_tx(&peer, async |inner| {
                    let strict_pq = inner.client.pq_config().strict_pq;
                    let local_pq_enabled = inner.local_pq_enabled();
                    let (token_hash, earlier_tokens) = {
                        let contact = inner
                            .contact(&peer)
                            .ok_or_else(|| "no such chat".to_string())?;
                        if expected_gen.is_some_and(|want| contact.state.conversation_gen != want) {
                            return Err("chat changed; please retry.".to_string());
                        }
                        // R11-P1-2 + R12-P1-1 + R12-P1-3 + R17-P1-3: Do not silently accept an
                        // unquarantined classical request (active OR archived in `others`) when
                        // local policy blocks classical sessions (`strict_pq`, hard PQ pin or
                        // downgrade, or ordinary local PQ without an explicit classical exception).
                        if contact.state.request && contact.is_classical_session() {
                            if strict_pq {
                                return Err(
                                    "Require post-quantum (strict mode) is enabled; upgrade to PQ before accepting this classical request."
                                        .to_string(),
                                );
                            }
                            let peer_pq = contact.session.peer_pq_state();
                            if local_pq_enabled && classical_policy_blocked(false, true, peer_pq) {
                                if classical_hard_blocked_by_pin_or_downgrade(peer_pq) {
                                    return Err(
                                        "Peer is post-quantum pinned; upgrade to post-quantum encryption before accepting this classical request."
                                            .to_string(),
                                    );
                                }
                                return Err(
                                    "Post-quantum encryption is enabled; upgrade to PQ or allow classical encryption before accepting this classical request."
                                        .to_string(),
                                );
                            }
                        }
                        // R13-P1-1 + R14-P1-1: If accepting a PQ request (or under `strict_pq` /
                        // local PQ without a classical exception), drop any archived unapproved
                        // classical sessions from `others` BEFORE collecting write-token hashes.
                        let active_is_pq = contact.session.security().is_some_and(|s| s.is_pq);
                        let allow_earlier_classical = allow_earlier_classical_sessions(
                            strict_pq,
                            local_pq_enabled,
                            active_is_pq,
                            contact.session.peer_pq_state(),
                            false,
                            false,
                        );
                        if !allow_earlier_classical {
                            contact.session.prune_classical_earlier();
                        }
                        contact.accept_request(&name)?;
                        contact.state.events.get_or_insert_default().accepted = true;
                        let active = contact.session.active_inbound_token_hash();
                        let earlier: Vec<[u8; 32]> = contact
                            .session
                            .earlier_inbound_token_hashes_for_policy(allow_earlier_classical)
                            .filter(|h| Some(*h) != active)
                            .collect();
                        (active, earlier)
                    };
                    if let Some(token_hash) = token_hash {
                        inner.stage_write_token_grant(&peer, token_hash, true)?;
                    }
                    for earlier_hash in earlier_tokens {
                        inner.stage_write_token_grant(&peer, earlier_hash, false)?;
                    }
                    inner.save(&[]).await.map_err(|e| describe(&e))
                })
                .await?;
            if !self.is_live(vgen) {
                return Err("locked".into());
            }
            self.refresh_contacts(inner);
        }
        // Register write token outside `self.inner` BEFORE pushing `Events { accepted: true }` so
        // the peer's follow-up messages are immediately accepted on our DO without stalling UI.
        let grant_res = self.flush_pending_grants_for_peer(&peer).await;
        if !self.is_live(vgen) {
            return Err("locked".into());
        }
        let (replay_upgrades, replay_grants) = {
            let mut guard = self.lock_inner().await;
            if !self.is_live(vgen) {
                return Err("locked".into());
            }
            let mut upgrades = std::collections::BTreeMap::new();
            let mut grants = std::collections::BTreeSet::new();
            if let Some(inner) = guard.as_mut() {
                if let Ok((_, up, gp)) = self
                    .replay_deferred_envelopes(inner, Some(&peer), None, None)
                    .await
                {
                    upgrades = up;
                    grants = gp;
                }
                if !self.is_live(vgen) {
                    return Err("locked".into());
                }
                self.refresh_contacts(inner);
            }
            (upgrades, grants)
        };
        for gp in replay_grants {
            if !self.is_live(vgen) {
                return Err("locked".into());
            }
            let _ = self.flush_pending_grants_for_peer(&gp).await;
        }
        drop(peer_guard);
        for (up_peer, conv_gen) in replay_upgrades {
            if !self.is_live(vgen) {
                return Err("locked".into());
            }
            let _ = self.upgrade_to_pq_auto(up_peer, conv_gen).await;
        }
        if !self.is_live(vgen) {
            return Err("locked".into());
        }
        // Only push `Events { accepted: true }` once write-token registration succeeded; otherwise
        // keep `accepted = true` staged so the next sync registers the grant first, then wakes peer.
        match grant_res {
            Ok(()) => {
                let _ = self.flush(&peer).await;
            }
            Err(e) => {
                self.ui.log(format!(
                    "accepted chat with {}; write-token registration will retry before notifying peer: {e}",
                    short(&peer)
                ));
            }
        }
        if self.is_live(vgen) {
            self.wake();
        }
        Ok(())
    }

    pub async fn rename_for_gen(
        &self,
        peer: PublicKey,
        name: String,
        expected_conversation_gen: u64,
    ) -> Result<(), String> {
        self.change_contact_checked(peer, Some(expected_conversation_gen), |contact| {
            contact.state.name = name.trim().to_string();
        })
        .await
    }

    async fn change_contact_checked(
        &self,
        peer: PublicKey,
        expected_gen: Option<u64>,
        change: impl FnOnce(&mut Contact),
    ) -> Result<(), String> {
        let vgen = self.vault_gen();
        let mut guard = self.lock_inner().await;
        if !self.is_live(vgen) {
            return Err("locked".into());
        }
        let inner = guard.as_mut().ok_or("locked")?;
        inner
            .with_contact_tx(&peer, async |inner| {
                let contact = inner
                    .contact(&peer)
                    .ok_or_else(|| "no such chat".to_string())?;
                if expected_gen.is_some_and(|want| contact.state.conversation_gen != want) {
                    return Err("chat changed; please retry.".to_string());
                }
                change(contact);
                inner.save(&[]).await.map_err(|e| describe(&e))
            })
            .await?;
        if !self.is_live(vgen) {
            return Err("locked".into());
        }
        self.refresh_contacts(inner);
        Ok(())
    }

    /// Purge in-flight queued sends and viewer attachment opening state for a deleted `peer`.
    pub(super) fn purge_peer_transient_state(&self, peer: &PublicKey) {
        self.queue.purge_peer_sending(peer);
        if self
            .ui
            .opening
            .with_untracked(|opening| opening.as_ref().is_some_and(|o| o.peer == *peer))
        {
            self.ui.opening.set(None);
        }
    }

    /// Resolve an outgoing attachment's `(name, keys, size)` from BOTH history and any unsealed
    /// `OutgoingRecord` while `Engine::inner` is locked, propagating transient storage errors,
    /// preferring any `Outgoing.content_digest`-verified key first, and preserving every distinct
    /// same-ID 32-byte key as a fallback (`R18-P2-5`, `R19-P2-2`, `R20-P2-5`, `R20-P2-6`,
    /// `R42-P2-10`).
    async fn resolve_delete_pointer(
        &self,
        vgen: u64,
        inner: &Inner<V>,
        peer: &PublicKey,
        target_id: &[u8; 16],
        cp: Option<&crate::vault::UploadCheckpoint>,
        history_hint: Option<u64>,
    ) -> Result<Option<(String, Vec<zeroize::Zeroizing<[u8; 32]>>, u64)>, String> {
        let mut expected_digests: Vec<Vec<u8>> = Vec::new();
        let mut record_digest = |d: &[u8]| {
            if d.len() == 32 && !expected_digests.iter().any(|e| e.as_slice() == d) {
                expected_digests.push(d.to_vec());
            }
        };
        let mut matched_outbox_idx: Option<u64> = None;
        if let Some(cp) = cp {
            match inner
                .find_outbox_match_for_checkpoint_with(peer, cp, target_id, |cid| {
                    self.uploads
                        .has_waiting_file_or_pending_cancel_file_for_slot(
                            peer,
                            cid,
                            cp.history_index,
                        )
                })
                .await
            {
                _ if !self.is_live(vgen) => return Err("locked".into()),
                Ok(Some(o)) => {
                    matched_outbox_idx = Some(o.history_index);
                    record_digest(&o.content_digest);
                }
                Ok(None) => {}
                Err(e) => return Err(describe(&e)),
            }
        }
        if let Some(c) = inner.contacts.iter().find(|c| c.peer == *peer) {
            for o in &c.state.outbox {
                if !o.non_attachment && o.attachment_id.as_slice() == target_id.as_slice() {
                    matched_outbox_idx.get_or_insert(o.history_index);
                    record_digest(&o.content_digest);
                }
            }
        }
        if let Some(iso) = inner
            .isolated_contacts
            .iter()
            .find(|c| c.peer.as_slice() == peer.as_slice())
        {
            for o in &iso.outbox {
                if !o.non_attachment
                    && (o.attachment_id.as_slice() == target_id.as_slice()
                        || (!o.awaits_upload
                            && o.attachment_id.len() != 16
                            && (history_hint == Some(o.history_index)
                                || cp.is_some_and(|cp| {
                                    cp.upload_state == crate::vault::UPLOAD_STATE_ANNOUNCED
                                        && cp.history_index == o.history_index
                                }))))
                {
                    matched_outbox_idx.get_or_insert(o.history_index);
                    record_digest(&o.content_digest);
                }
            }
        }
        let hint_idx = history_hint
            .or_else(|| {
                cp.filter(|cp| cp.upload_state == crate::vault::UPLOAD_STATE_ANNOUNCED)
                    .map(|cp| cp.history_index)
            })
            .or(matched_outbox_idx);
        let mut history_info: Option<(String, zeroize::Zeroizing<[u8; 32]>, u64, bool)> = None;
        let mut outgoing_infos: Vec<(String, zeroize::Zeroizing<[u8; 32]>, u64, bool)> = Vec::new();
        let mut lookup_err: Option<String> = None;
        match inner
            .find_attachment_entry(peer, hint_idx, target_id, Some(true))
            .await
        {
            _ if !self.is_live(vgen) => return Err("locked".into()),
            Ok(Some((_, entry))) => {
                let entry = crate::vault::ZeroizingHistoryEntry::new(entry);
                if let Some(entry_ref) = entry.as_ref()
                    && !entry_ref.gone
                    && let Some(kind @ Kind::Attachment(ptr)) =
                        entry_ref.content.as_ref().and_then(|c| c.kind.as_ref())
                    && let Some(key) = attachments::copy_zeroizing_array::<32>(&ptr.key)
                {
                    let digest = crate::vault::content_kind_digest_of(kind);
                    let digest_ok = expected_digests
                        .iter()
                        .any(|exp| exp.as_slice() == digest.as_slice());
                    history_info = Some((ptr.name.clone(), key, ptr.size, digest_ok));
                }
            }
            Ok(None) | Err(crate::vault::Error::Corrupt(_)) => {}
            Err(e) => lookup_err = Some(describe(&e)),
        }
        // R48-P2-8 + R49-P2-5: Harvest keys from EVERY matching unsealed `OutgoingRecord` across
        // both live and isolated contacts (never shadowed by an earlier sealed row, and honoring
        // `history_hint` for empty-ID rows even when `cp == None`).
        match inner
            .harvest_unsealed_outgoing_delete_keys(peer, target_id, history_hint, cp)
            .await
        {
            _ if !self.is_live(vgen) => return Err("locked".into()),
            Ok(found) => {
                for item in found {
                    outgoing_infos.push((item.name, item.key, item.size, item.digest_ok));
                }
            }
            Err(e) => {
                if lookup_err.is_none() {
                    lookup_err = Some(describe(&e));
                }
            }
        }
        let any_digest_ok =
            history_info.as_ref().is_some_and(|h| h.3) || outgoing_infos.iter().any(|o| o.3);
        let mut keys: Vec<zeroize::Zeroizing<[u8; 32]>> = Vec::new();
        let mut cands: Vec<(String, zeroize::Zeroizing<[u8; 32]>, u64, bool)> = Vec::new();
        if let Some(h) = history_info {
            cands.push(h);
        }
        cands.extend(outgoing_infos);
        cands.sort_by_key(|c| !c.3);
        let mut meta: Option<(String, u64)> = None;
        for (name, key, size, _) in cands {
            if meta.is_none() {
                meta = Some((name, size));
            } else if let Some((ref mut existing_name, ref mut existing_size)) = meta {
                if existing_name.is_empty() && !name.is_empty() {
                    *existing_name = name;
                }
                if *existing_size == 0 && size > 0 {
                    *existing_size = size;
                }
            }
            attachments::push_unique_delete_key(&mut keys, key);
        }
        // R43-P2-10: If either source (`HistoryEntry` or unsealed `OutgoingRecord`) hit a
        // transient storage read error and no returned candidate was cryptographically verified
        // against `expected_digest`, propagate the transient error BEFORE `forget_peer` can erase
        // the unread source needed for a retry.
        if let Some(err) = lookup_err
            && !any_digest_ok
        {
            return Err(err);
        }
        if let Some((name, size)) = meta
            && !keys.is_empty()
        {
            Ok(Some((name, keys, size)))
        } else {
            Ok(None)
        }
    }

    /// Delete the chat with `peer` (host tests only; production UI callers must pin
    /// `conversation_gen` via [`Self::delete_for_gen`]).
    #[cfg(all(test, not(target_arch = "wasm32")))]
    pub async fn delete(&self, peer: PublicKey) -> Result<(), String> {
        Box::pin(self.delete_inner(peer, false, None)).await
    }

    /// Delete the chat with `peer` and its history, pinned to `expected_conversation_gen`.
    pub async fn delete_for_gen(
        &self,
        peer: PublicKey,
        expected_conversation_gen: u64,
    ) -> Result<(), String> {
        Box::pin(self.delete_inner(peer, false, Some(expected_conversation_gen))).await
    }

    async fn delete_inner(
        &self,
        peer: PublicKey,
        require_isolated: bool,
        expected_gen: Option<u64>,
    ) -> Result<(), String> {
        let vgen = self.vault_gen();
        if !crate::glue::owns_lock() || !self.is_live(vgen) {
            return Err("page is closing; tab lock released".into());
        }
        let mut guard = self.lock_inner().await;
        if !self.is_live(vgen) {
            return Err("locked".into());
        }
        let inner = guard.as_mut().ok_or("locked")?;
        if require_isolated && !inner.is_isolated_peer(&peer) {
            return Err("That contact is no longer isolated.".to_string());
        }
        if let Some(want_gen) = expected_gen {
            let current_gen = inner
                .contacts
                .iter()
                .find(|c| c.peer == peer)
                .map(|c| c.state.conversation_gen);
            if current_gen != Some(want_gen) {
                return Err("chat changed; please retry.".to_string());
            }
        }
        // Read before anything changes, as the vault forgets them with the chat: cancel any
        // unannounced, explicitly cancelled, or durably incomplete started upload (leaving
        // already-finished announced uploads intact for the recipient), and mark every vaulted
        // upload ID cancelled so racing tasks cannot resurrect ghost entries (`R19-P1-5`).
        // R17-P2-4: Include any announced uploads whose `cancel_upload` failed transiently (so
        // they were removed from `shown` and stopped, yet still need server-side cancellation
        // before chat deletion erases the upload token and clears `pending_cancellations`).
        let vault_uploads = inner
            .vault
            .uploads(Some(&peer))
            .await
            .map_err(|e| describe(&e))?;
        if !self.is_live(vgen) {
            return Err("locked".into());
        }
        let mut upload_ids: HashSet<[u8; 16]> = vault_uploads
            .iter()
            .filter_map(|(_, pending)| <[u8; 16]>::try_from(pending.id.as_slice()).ok())
            .collect();
        let mut intact_upload_ids: HashSet<[u8; 16]> = HashSet::new();
        let mut vault_uploads_by_id: HashMap<[u8; 16], crate::vault::PendingUpload> =
            HashMap::new();
        let mut forget_only_vault_uploads_by_id: HashMap<[u8; 16], crate::vault::PendingUpload> =
            HashMap::new();
        let mut unfinished: Vec<(String, Upload)> = Vec::new();
        let mut unfinished_ids: HashSet<[u8; 16]> = HashSet::new();
        let mut completed_deletes: Vec<(String, [u8; 16], zeroize::Zeroizing<[u8; 32]>)> =
            Vec::new();
        let mut completed_delete_ids: HashSet<[u8; 16]> = HashSet::new();
        // R21-P2-6: Track uploads queued solely as incomplete announced auto-cancels (not
        // unannounced and not explicitly cancelled) so if final `PutChunk` finishes during any
        // subsequent `.await` in `delete_inner`, we cancel neither `unfinished` nor
        // `completed_deletes` for that already-complete attachment.
        let mut announced_auto_cancel_ids: HashSet<[u8; 16]> = HashSet::new();
        // R56-P2-1: Do NOT seed `explicit_cancel_ids` from waiting-only `seen_pending_cancels`.
        // Insert an explicit cancel ID into `explicit_cancel_ids` ONLY when `peer` has affirmative
        // started/relay-backed evidence for that ID (started `PendingUpload`, `STARTED|ANNOUNCED`
        // checkpoint, started attachment outbox row, `server_completed_for_peer`, resolved delete
        // pointer / retained key, or unconditional tag-25/queue entry).
        let mut explicit_cancel_ids: HashSet<[u8; 16]> = HashSet::new();
        let peer_started_outbox_ids: HashSet<[u8; 16]> = inner
            .contacts
            .iter()
            .filter(|c| c.peer == peer)
            .flat_map(|c| c.state.outbox.iter())
            .chain(
                inner
                    .isolated_contacts
                    .iter()
                    .filter(|iso| iso.peer.as_slice() == peer.as_slice())
                    .flat_map(|iso| iso.outbox.iter()),
            )
            .filter(|o| !o.non_attachment && !o.awaits_upload)
            .filter_map(|o| <[u8; 16]>::try_from(o.attachment_id.as_slice()).ok())
            .collect();
        // R40-P2-4 + R41-P2-9 + R43-P2-11 + R52-P2-2 + R57-P2-13 + R58-P1-3 + R58-P2-4: Seed
        // `waiting_only_upload_ids` from waiting-only outbox rows and non-started rollbacks, and
        // seed `explicit_cancel_ids` upfront from ALL unconditional (`!only_if_incomplete`) durable
        // tag-25 rows (including sibling peers and peerless rows) AND all unconditional in-memory
        // delete queues (queued + in-flight pending + queued/in-flight detached) BEFORE scanning
        // `unfinished`, `completed_deletes`, and `tracked_checkpoints` so completion skips never
        // drop or downgrade unconditional delete intent.
        let live_contact = inner.contacts.iter().find(|c| c.peer == peer);
        let live_conv_gen = live_contact.map(|c| c.state.conversation_gen);
        let mut waiting_only_upload_ids: HashSet<[u8; 16]> = live_contact
            .into_iter()
            .flat_map(|c| &c.state.outbox)
            .chain(
                inner
                    .isolated_contacts
                    .iter()
                    .filter(|iso| iso.peer.as_slice() == peer.as_slice())
                    .flat_map(|iso| &iso.outbox),
            )
            .filter(|o| !o.non_attachment && o.awaits_upload)
            .filter_map(|o| o.attachment_id.as_slice().try_into().ok())
            .collect();
        let mut started_upload_ids = peer_started_outbox_ids.clone();
        started_upload_ids.extend(self.uploads.server_completed_for_peer(&peer));
        for rb in self.uploads.pending_cancel_rollbacks_for_peer(&peer) {
            if let Ok(id) = <[u8; 16]>::try_from(rb.pending.id.as_slice()) {
                if rb.pending.has_started_state() {
                    started_upload_ids.insert(id);
                } else {
                    waiting_only_upload_ids.insert(id);
                }
            }
            // R78-P1-4: Include generation-matching promoted waiting aliases (`waiting_id != pending.id`)
            // so a racing cardless cancel on `waiting_id` does not harvest an older delivered
            // attachment sharing `waiting_id`.
            if let Some(wid) = rb.waiting_id
                && rb.pending.id.as_slice() != wid.as_slice()
                && live_conv_gen == Some(rb.conversation_gen)
            {
                waiting_only_upload_ids.insert(wid);
            }
        }
        let tracked_checkpoints = inner.vault.tracked_upload_checkpoints(Some(&peer));
        for (_, pending) in &vault_uploads {
            if let Ok(id) = <[u8; 16]>::try_from(pending.id.as_slice()) {
                if pending.has_started_state() {
                    started_upload_ids.insert(id);
                } else {
                    waiting_only_upload_ids.insert(id);
                }
            }
        }
        for cp in &tracked_checkpoints {
            if let Ok(id) = <[u8; 16]>::try_from(cp.id.as_slice()) {
                if cp.has_started_state() {
                    started_upload_ids.insert(id);
                } else if cp.upload_state == crate::vault::UPLOAD_STATE_WAITING
                    || (cp.upload_state == 0
                        && inner.has_live_waiting_owner_for_checkpoint(&peer, cp, &id))
                {
                    waiting_only_upload_ids.insert(id);
                }
            }
        }
        waiting_only_upload_ids.retain(|id| !started_upload_ids.contains(id));
        let targets_non_waiting = |id: &[u8; 16]| {
            self.uploads.has_non_waiting_pending_cancel(&peer, id)
                || match live_conv_gen {
                    Some(g) => self.uploads.is_started_cancelling_for_gen(&peer, g, id),
                    None => self
                        .uploads
                        .has_active_started_cancel_for_id(id, |p, g| *p == peer && g.is_none()),
                }
                || (self.uploads.has_unclassified_untyped_cancel(&peer, id)
                    && (!waiting_only_upload_ids.contains(id)
                        || self.uploads.is_server_completed_for_peer(&peer, id)))
        };
        let mut seen_pending_cancels: HashSet<_> = self
            .uploads
            .pending_cancels_for_peer(&peer)
            .into_iter()
            .chain(
                self.uploads
                    .active_started_cancels_for_peer(&peer, live_conv_gen),
            )
            .filter(&targets_non_waiting)
            .collect();
        for peeked in self.uploads.peek_peer_pending_server_deletes(&peer) {
            if !peeked.only_if_incomplete {
                explicit_cancel_ids.insert(peeked.id);
            }
        }
        explicit_cancel_ids.extend(self.uploads.pending_server_delete_unconditional_ids());
        explicit_cancel_ids.extend(
            self.uploads
                .in_flight_pending_server_delete_unconditional_ids(),
        );
        explicit_cancel_ids.extend(self.uploads.detached_server_delete_unconditional_ids());
        let mut fallback_keys_by_id: HashMap<[u8; 16], Vec<zeroize::Zeroizing<[u8; 32]>>> =
            HashMap::new();
        let mut fallback_tokens_by_id: HashMap<
            [u8; 16],
            Vec<zeroize::Zeroizing<[u8; session::attachment::TOKEN_LENGTH]>>,
        > = HashMap::new();
        for del in &inner.state.pending_attachment_deletes {
            if del.forget_only {
                continue;
            }
            if let Ok(id) = <[u8; 16]>::try_from(del.id.as_slice()) {
                if !del.only_if_incomplete {
                    explicit_cancel_ids.insert(id);
                }
                if del.peer.as_slice() != peer.as_slice() {
                    if let Some(k) = attachments::copy_zeroizing_array::<32>(&del.key) {
                        attachments::push_unique_delete_key(
                            fallback_keys_by_id.entry(id).or_default(),
                            k,
                        );
                    }
                    for ek in &del.extra_keys {
                        if let Some(k) = attachments::copy_zeroizing_array::<32>(ek) {
                            attachments::push_unique_delete_key(
                                fallback_keys_by_id.entry(id).or_default(),
                                k,
                            );
                        }
                    }
                    for raw_tok in
                        std::iter::once(&del.upload_token).chain(del.extra_upload_tokens.iter())
                    {
                        if let Some(tok) = attachments::copy_zeroizing_array::<
                            { session::attachment::TOKEN_LENGTH },
                        >(raw_tok)
                        {
                            attachments::push_unique_upload_token(
                                fallback_tokens_by_id.entry(id).or_default(),
                                tok,
                            );
                        }
                    }
                }
            }
        }
        let mut token_only_cancel_ids: HashSet<[u8; 16]> = HashSet::new();
        // R18-P2-5 + R20-P3-1 + R43-P2-3 + R43-P2-11: Include any promoted uploads held in
        // `pending_cancel_rollbacks` (whose cancel-after-promote rollback failed transiently)
        // before `forget_peer` erases their upload tokens and clears `pending_cancel_rollbacks`.
        for rb in self.uploads.pending_cancel_rollbacks_for_peer(&peer) {
            if let Ok(id_arr) = <[u8; 16]>::try_from(rb.pending.id.as_slice()) {
                upload_ids.insert(id_arr);
                if rb.pending.has_started_state() {
                    explicit_cancel_ids.insert(id_arr);
                    if let Ok(upload) = upload_of(&rb.pending) {
                        if unfinished_ids.insert(id_arr) {
                            unfinished.push((rb.pending.name.clone(), upload));
                        } else {
                            attachments::push_unique_upload_token(
                                fallback_tokens_by_id.entry(id_arr).or_default(),
                                zeroize::Zeroizing::new(*upload.token()),
                            );
                            attachments::push_unique_delete_key(
                                fallback_keys_by_id.entry(id_arr).or_default(),
                                zeroize::Zeroizing::new(*upload.key()),
                            );
                        }
                    } else if let Some(tok) = attachments::copy_zeroizing_array::<
                        { session::attachment::TOKEN_LENGTH },
                    >(&rb.pending.token)
                    {
                        if let Some(key) = attachments::copy_zeroizing_array::<32>(&rb.pending.key)
                        {
                            attachments::push_unique_delete_key(
                                fallback_keys_by_id.entry(id_arr).or_default(),
                                key,
                            );
                        }
                        if unfinished_ids.insert(id_arr) {
                            token_only_cancel_ids.insert(id_arr);
                            unfinished.push((
                                rb.pending.name.clone(),
                                attachments::upload_for_cancel_token(id_arr, tok),
                            ));
                        } else {
                            attachments::push_unique_upload_token(
                                fallback_tokens_by_id.entry(id_arr).or_default(),
                                tok,
                            );
                        }
                    } else if let Some(key) =
                        attachments::copy_zeroizing_array::<32>(&rb.pending.key)
                    {
                        if !unfinished_ids.contains(&id_arr) && completed_delete_ids.insert(id_arr)
                        {
                            completed_deletes.push((rb.pending.name.clone(), id_arr, key));
                        } else {
                            attachments::push_unique_delete_key(
                                fallback_keys_by_id.entry(id_arr).or_default(),
                                key,
                            );
                        }
                    }
                }
            }
        }
        for (_, pending) in vault_uploads {
            let id_arr = <[u8; 16]>::try_from(pending.id.as_slice()).ok();
            // R22-P2-9 + R57-P2-6: Use `has_started_state()` (not `started()`, which returns false
            // on an empty upload token) so malformed started uploads are never misclassified as
            // never-started waiting uploads; record positively identified waiting uploads so Pass B
            // never borrows an older sent attachment's delete key sharing the same client ID.
            if !pending.has_started_state() {
                if let Some(id) = id_arr {
                    intact_upload_ids.insert(id);
                }
                continue;
            }
            let id_pending_cancel = id_arr.is_some_and(|id| seen_pending_cancels.contains(&id));
            if let Some(id) = id_arr
                && !id_pending_cancel
                && inner.has_durable_forget_only_upload(&peer, &id)
                && !inner.has_durable_pending_attachment_delete_for_peer(&peer, &id)
            {
                // R64-P2-2 + R73-P1-3 + R79-P1-2: Skip ordinary chat-delete relay RPCs when
                // `forget_only` is set with no active `!forget_only` tag-25 delete, while keeping
                // the `PendingUpload` in a cancel-only lookup map so any explicit cancel arriving
                // during `delete_inner` / `forget_peer` still recovers its credentials.
                forget_only_vault_uploads_by_id.insert(id, pending.clone());
                intact_upload_ids.insert(id);
                continue;
            }
            if let Some(id) = id_arr {
                vault_uploads_by_id.insert(id, pending.clone());
            }
            let valid_upload = upload_of(&pending).ok();
            if id_pending_cancel && let Some(id) = id_arr {
                explicit_cancel_ids.insert(id);
            }
            // R36-P2-6 + R37-P2-5 + R57-P1-1: Check permanent `Delivery::Failed` / `gone` BEFORE
            // chunk completion so deleting a chat while a failed-announcement cleanup is awaiting
            // relay retry still unconditionally deletes the relay blob even when all chunks were
            // uploaded, UNLESS another surviving peer still references the relay object
            // (`FailedWithCrossPeerLiveSibling`, which stays conditional and skips if complete).
            let (is_failed_announced, has_cross_peer_live_sibling) = if !id_pending_cancel {
                match self
                    .started_upload_is_failed_or_gone(inner, &peer, &pending)
                    .await
                {
                    _ if !self.is_live(vgen) => return Err("locked".into()),
                    Ok(attachments::FailedUploadCheck::FailedOrGone(matched_entry)) => {
                        if let Some(id) = id_arr
                            && let Some((_, ref entry_guard)) = matched_entry
                            && let Some(entry) = entry_guard.as_ref().as_ref()
                            && !entry.gone
                            && let Some(Kind::Attachment(ptr)) =
                                entry.content.as_ref().and_then(|c| c.kind.as_ref())
                            && ptr.id.as_slice() == id.as_slice()
                            && let Some(key) = attachments::copy_zeroizing_array::<32>(&ptr.key)
                        {
                            attachments::push_unique_delete_key(
                                fallback_keys_by_id.entry(id).or_default(),
                                key,
                            );
                        }
                        (true, false)
                    }
                    Ok(attachments::FailedUploadCheck::FailedWithCrossPeerLiveSibling(
                        matched_entry,
                    )) => {
                        if let Some(id) = id_arr
                            && let Some((_, ref entry_guard)) = matched_entry
                            && let Some(entry) = entry_guard.as_ref().as_ref()
                            && !entry.gone
                            && let Some(Kind::Attachment(ptr)) =
                                entry.content.as_ref().and_then(|c| c.kind.as_ref())
                            && ptr.id.as_slice() == id.as_slice()
                            && let Some(key) = attachments::copy_zeroizing_array::<32>(&ptr.key)
                        {
                            attachments::push_unique_delete_key(
                                fallback_keys_by_id.entry(id).or_default(),
                                key,
                            );
                        }
                        (false, true)
                    }
                    Ok(attachments::FailedUploadCheck::Active) => {
                        // R58-P1-2 + R59-P1-3: Protect BOTH cross-peer live siblings AND same-peer
                        // already-delivered/dispatched attachments stranded in `UPLOAD_STATE_STARTED`
                        // (e.g. `save_upload(ANNOUNCED)` failed after `inner.add` delivered it).
                        let effectively_announced = if !pending.has_announced_state() {
                            let same_peer_sent = match Box::pin(
                                inner.has_same_peer_delivered_or_dispatched_outgoing_attachment(
                                    &peer,
                                    &pending.id,
                                ),
                            )
                            .await
                            {
                                _ if !self.is_live(vgen) => return Err("locked".into()),
                                Ok(has) => has,
                                Err(e) => return Err(describe(&e)),
                            };
                            if same_peer_sent {
                                true
                            } else {
                                match Box::pin(
                                    inner.has_cross_peer_live_outgoing_attachment(
                                        &peer,
                                        &pending.id,
                                    ),
                                )
                                .await
                                {
                                    _ if !self.is_live(vgen) => return Err("locked".into()),
                                    Ok(has) => has,
                                    Err(e) => return Err(describe(&e)),
                                }
                            }
                        } else {
                            false
                        };
                        (false, effectively_announced)
                    }
                    Err(e) => return Err(describe(&e)),
                }
            } else {
                (false, false)
            };
            if is_failed_announced && let Some(id) = id_arr {
                explicit_cancel_ids.insert(id);
            }
            let has_explicit_or_failed = id_pending_cancel
                || is_failed_announced
                || id_arr.is_some_and(|id| explicit_cancel_ids.contains(&id));
            // R18-P2-5 + R19-P1-5 + R20-P2-4 + R21-P2-6 + R22-P2-9 + R36-P2-6 + R57-P1-1 +
            // R57-P2-13: Cancel on the server ONLY when unannounced (with no cross-peer live
            // sibling), explicitly cancelled / unconditional-queued, permanently failed/gone, OR
            // durable chunk progress shows the upload is genuinely incomplete — re-checking
            // `is_server_completed` AFTER `chunks_kept().await`.
            let should_cancel = if (!pending.has_announced_state() && !has_cross_peer_live_sibling)
                || has_explicit_or_failed
            {
                true
            } else {
                let chunks = attachment::chunk_count(pending.size);
                if id_arr.is_some_and(|id| self.uploads.is_server_completed(&id))
                    || u64::from(pending.uploaded) >= chunks
                {
                    false
                } else {
                    match inner.vault.chunks_kept(&peer, &pending.id).await {
                        _ if !self.is_live(vgen) => return Err("locked".into()),
                        Ok(kept) => {
                            u64::from(kept) < chunks
                                && !id_arr.is_some_and(|id| self.uploads.is_server_completed(&id))
                        }
                        Err(e) => return Err(describe(&e)),
                    }
                }
            };
            // R21-P2-7: Only classify `id` as intact when `upload_of(&pending)` succeeded OR we
            // proved the upload does not need auto-cancellation. A malformed started `PendingUpload`
            // needing cancellation must NOT skip delete-key recovery!
            if let Some(id) = id_arr
                && (valid_upload.is_some() || !should_cancel)
            {
                intact_upload_ids.insert(id);
            }
            if should_cancel {
                let is_announced_auto = (pending.has_announced_state()
                    || has_cross_peer_live_sibling)
                    && !has_explicit_or_failed;
                if let Some(upload) = valid_upload {
                    if let Some(id) = id_arr {
                        if unfinished_ids.insert(id) {
                            if is_announced_auto {
                                announced_auto_cancel_ids.insert(id);
                            }
                            unfinished.push((pending.name.clone(), upload));
                        } else {
                            attachments::push_unique_upload_token(
                                fallback_tokens_by_id.entry(id).or_default(),
                                zeroize::Zeroizing::new(*upload.token()),
                            );
                            attachments::push_unique_delete_key(
                                fallback_keys_by_id.entry(id).or_default(),
                                zeroize::Zeroizing::new(*upload.key()),
                            );
                        }
                    } else {
                        unfinished.push((pending.name.clone(), upload));
                    }
                } else if let Some(id) = id_arr {
                    // R22-P2-9 + R42-P2-10 + R43-P2-3: Always recover a valid 16-byte
                    // `pending.token` (`CancelUploadToken`), valid 32-byte `pending.key`, AND any
                    // history/outgoing keys (preserving all distinct keys in `fallback_keys_by_id`)
                    // before `forget_peer` erases `PendingUpload`.
                    let pending_token = attachments::copy_zeroizing_array::<
                        { session::attachment::TOKEN_LENGTH },
                    >(&pending.token);
                    let mut all_keys: Vec<zeroize::Zeroizing<[u8; 32]>> = Vec::new();
                    if let Some(key) = attachments::copy_zeroizing_array::<32>(&pending.key) {
                        attachments::push_unique_delete_key(&mut all_keys, key);
                    }
                    let mut resolved_name = pending.name.clone();
                    if !(is_announced_auto && self.uploads.is_server_completed(&id)) {
                        let cp = tracked_checkpoints
                            .iter()
                            .find(|cp| cp.id.as_slice() == id.as_slice());
                        if let Some((ptr_name, ptr_keys, _)) = self
                            .resolve_delete_pointer(vgen, inner, &peer, &id, cp, None)
                            .await?
                        {
                            if resolved_name.is_empty() && !ptr_name.is_empty() {
                                resolved_name = ptr_name;
                            }
                            for k in ptr_keys {
                                attachments::push_unique_delete_key(&mut all_keys, k);
                            }
                        }
                        if let Some(tok) = pending_token {
                            for k in all_keys {
                                attachments::push_unique_delete_key(
                                    fallback_keys_by_id.entry(id).or_default(),
                                    k,
                                );
                            }
                            if unfinished_ids.insert(id) {
                                token_only_cancel_ids.insert(id);
                                if is_announced_auto {
                                    announced_auto_cancel_ids.insert(id);
                                }
                                unfinished.push((
                                    resolved_name,
                                    attachments::upload_for_cancel_token(id, tok),
                                ));
                            } else {
                                attachments::push_unique_upload_token(
                                    fallback_tokens_by_id.entry(id).or_default(),
                                    tok,
                                );
                            }
                        } else if !all_keys.is_empty() {
                            if !unfinished_ids.contains(&id) && completed_delete_ids.insert(id) {
                                let primary = all_keys.remove(0);
                                for extra in all_keys {
                                    attachments::push_unique_delete_key(
                                        fallback_keys_by_id.entry(id).or_default(),
                                        extra,
                                    );
                                }
                                if is_announced_auto {
                                    announced_auto_cancel_ids.insert(id);
                                }
                                completed_deletes.push((resolved_name, id, primary));
                            } else {
                                for k in all_keys {
                                    attachments::push_unique_delete_key(
                                        fallback_keys_by_id.entry(id).or_default(),
                                        k,
                                    );
                                }
                            }
                        }
                    }
                }
            }
        }
        // R18-P2-5 + R19-P2-2 + R20-P2-5 + R20-P2-6: Resolve surviving outgoing delete keys for:
        // (1) incomplete started `UploadCheckpoint`s whose separate `PendingUpload` record is
        //     missing or corrupt (omitted from `vault.uploads()`), and
        // (2) explicit `pending_cancellations` (including any marked concurrently while earlier
        //     vault reads were awaiting) whose upload token could not be cancelled above.
        // Pass A (`R20-P2-5`): incomplete started checkpoints whose separate `PendingUpload` record
        // was missing or corrupt.
        for cp in &tracked_checkpoints {
            let Ok(cp_id) = <[u8; 16]>::try_from(cp.id.as_slice()) else {
                continue;
            };
            if !(cp.has_started_state()
                || (cp.upload_state == 0 && peer_started_outbox_ids.contains(&cp_id)))
            {
                continue;
            }
            upload_ids.insert(cp_id);
            if intact_upload_ids.contains(&cp_id)
                || unfinished_ids.contains(&cp_id)
                || completed_delete_ids.contains(&cp_id)
            {
                continue;
            }
            let is_pending_cancel = seen_pending_cancels.contains(&cp_id);
            if !is_pending_cancel
                && inner.has_durable_forget_only_upload(&peer, &cp_id)
                && !inner.has_durable_pending_attachment_delete_for_peer(&peer, &cp_id)
            {
                continue;
            }
            if is_pending_cancel {
                explicit_cancel_ids.insert(cp_id);
            }
            // R36-P2-6 + R46-P2-5 + R58-P1-2 + R64-P1-2: Check durable delete intent, permanent
            // `Delivery::Failed` (out of `outbox`), AND cross-peer/same-peer live outgoing
            // siblings for BOTH `UPLOAD_STATE_ANNOUNCED` and `UPLOAD_STATE_STARTED` orphan
            // checkpoints BEFORE `is_server_completed` / chunk-completion skips so:
            //  - deleting a chat with an active/failed `STARTED` checkpoint sharing an ID with a
            //    live sibling keeps cleanup conditional (`is_announced_auto = true`), never
            //    destroying a complete relay object; AND
            //  - an unannounced `STARTED` checkpoint with NO live sibling is never skipped just
            //    because `is_server_completed` is true; AND
            //  - a contact-local `deleted_attachments` tombstone without global confirmation or
            //    unconditional tag-25 intent still checks cross-peer live siblings.
            let (is_failed_announced, has_live_sibling) = if !is_pending_cancel
                && inner.has_durable_delete_intent(&peer, &cp_id)
            {
                if self.uploads.is_confirmed_deleted(&cp_id)
                    || inner.has_durable_pending_attachment_delete(&peer, &cp_id)
                {
                    (true, false)
                } else {
                    match Box::pin(inner.has_cross_peer_live_outgoing_attachment(&peer, &cp_id))
                        .await
                    {
                        _ if !self.is_live(vgen) => return Err("locked".into()),
                        Ok(has_cross) => (!has_cross, has_cross),
                        Err(e) => return Err(describe(&e)),
                    }
                }
            } else if !is_pending_cancel {
                let outbox_match = match inner
                    .find_outbox_match_for_checkpoint(&peer, cp, &cp_id)
                    .await
                {
                    _ if !self.is_live(vgen) => return Err("locked".into()),
                    Ok(m) => m,
                    Err(e) => return Err(describe(&e)),
                };
                if let Some(outbox_row) = outbox_match {
                    let effectively_announced = if cp.upload_state
                        != crate::vault::UPLOAD_STATE_ANNOUNCED
                    {
                        if outbox_row.dispatched {
                            true
                        } else {
                            // R60-P1-4: Check same-peer already-delivered/dispatched copies
                            // before cross-peer siblings when an undispatched duplicate row
                            // won `find_outbox_match_for_checkpoint`.
                            let same_sent = match Box::pin(
                                inner.has_same_peer_delivered_or_dispatched_outgoing_attachment(
                                    &peer, &cp_id,
                                ),
                            )
                            .await
                            {
                                _ if !self.is_live(vgen) => return Err("locked".into()),
                                Ok(has) => has,
                                Err(e) => return Err(describe(&e)),
                            };
                            if same_sent {
                                true
                            } else {
                                match Box::pin(
                                    inner.has_cross_peer_live_outgoing_attachment(&peer, &cp_id),
                                )
                                .await
                                {
                                    _ if !self.is_live(vgen) => return Err("locked".into()),
                                    Ok(has) => has,
                                    Err(e) => return Err(describe(&e)),
                                }
                            }
                        }
                    } else {
                        false
                    };
                    (false, effectively_announced)
                } else {
                    let hint_idx = (cp.upload_state == crate::vault::UPLOAD_STATE_ANNOUNCED)
                        .then_some(cp.history_index);
                    match inner
                        .find_attachment_entry(&peer, hint_idx, &cp_id, Some(true))
                        .await
                    {
                        _ if !self.is_live(vgen) => return Err("locked".into()),
                        Ok(Some((found_idx, entry))) => {
                            let entry = crate::vault::ZeroizingHistoryEntry::new(entry);
                            let failed_or_gone = entry
                                .as_ref()
                                .map(|e| (e.gone, e.delivery() == crate::state::Delivery::Failed));
                            match failed_or_gone {
                                Some((true, _)) => {
                                    // R59-P1-5 + R61-P1-7 + R62-P3-4: Row-local `entry.gone` (which
                                    // per-row local expiry alone can set without relay deletion)
                                    // must still check surviving same-peer delivered/dispatched
                                    // references and cross-peer references unless globally
                                    // confirmed deleted; for `UPLOAD_STATE_STARTED`, an unsent
                                    // `Delivery::Pending` sibling on the peer being deleted must
                                    // NOT flip `is_announced_auto = true` (matching Arms 3 & 4).
                                    if self.uploads.is_confirmed_deleted(&cp_id) {
                                        (true, false)
                                    } else {
                                        let same_sent = match Box::pin(
                                            inner
                                                .has_same_peer_delivered_or_dispatched_outgoing_attachment(
                                                    &peer, &cp_id,
                                                ),
                                        )
                                        .await
                                        {
                                            _ if !self.is_live(vgen) => {
                                                return Err("locked".into());
                                            }
                                            Ok(has) => has,
                                            Err(e) => return Err(describe(&e)),
                                        };
                                        if same_sent {
                                            (false, true)
                                        } else {
                                            let cross_live = match Box::pin(
                                                inner.has_cross_peer_live_outgoing_attachment(
                                                    &peer, &cp_id,
                                                ),
                                            )
                                            .await
                                            {
                                                _ if !self.is_live(vgen) => {
                                                    return Err("locked".into());
                                                }
                                                Ok(has) => has,
                                                Err(e) => return Err(describe(&e)),
                                            };
                                            if cross_live {
                                                (false, true)
                                            } else if cp.upload_state
                                                == crate::vault::UPLOAD_STATE_ANNOUNCED
                                            {
                                                let same_live = match Box::pin(
                                                    inner
                                                        .same_peer_has_live_outgoing_entry_excluding(
                                                            &peer, found_idx, &cp_id,
                                                        ),
                                                )
                                                .await
                                                {
                                                    _ if !self.is_live(vgen) => {
                                                        return Err("locked".into());
                                                    }
                                                    Ok(has) => has,
                                                    Err(e) => return Err(describe(&e)),
                                                };
                                                if same_live {
                                                    (false, true)
                                                } else {
                                                    (true, false)
                                                }
                                            } else {
                                                (true, false)
                                            }
                                        }
                                    }
                                }
                                Some((false, true)) => {
                                    // R55-P2-3 + R58-P1-2 + R59-P1-5 + R61-P1-7 + R62-P3-4: Do not
                                    // treat a dropped duplicate at `found_idx` as unconditionally
                                    // failed when a same-peer delivered/dispatched reference or a
                                    // cross-peer live outgoing copy exists; for `UPLOAD_STATE_STARTED`,
                                    // an unsent `Delivery::Pending` sibling on the deleted peer
                                    // itself must NOT flip `is_announced_auto = true`.
                                    let same_sent = match Box::pin(
                                        inner
                                            .has_same_peer_delivered_or_dispatched_outgoing_attachment(
                                                &peer, &cp_id,
                                            ),
                                    )
                                    .await
                                    {
                                        _ if !self.is_live(vgen) => return Err("locked".into()),
                                        Ok(has) => has,
                                        Err(e) => return Err(describe(&e)),
                                    };
                                    if same_sent {
                                        (false, true)
                                    } else {
                                        let cross_live = match Box::pin(
                                            inner.has_cross_peer_live_outgoing_attachment(
                                                &peer, &cp_id,
                                            ),
                                        )
                                        .await
                                        {
                                            _ if !self.is_live(vgen) => return Err("locked".into()),
                                            Ok(has) => has,
                                            Err(e) => return Err(describe(&e)),
                                        };
                                        if cross_live {
                                            (false, true)
                                        } else if cp.upload_state
                                            == crate::vault::UPLOAD_STATE_ANNOUNCED
                                        {
                                            match Box::pin(
                                                inner.same_peer_outgoing_attachment_sibling_state(
                                                    &peer, found_idx, &cp_id,
                                                ),
                                            )
                                            .await
                                            {
                                                _ if !self.is_live(vgen) => {
                                                    return Err("locked".into());
                                                }
                                                Ok(SamePeerAttachmentSibling::LiveSibling) => {
                                                    (false, true)
                                                }
                                                Ok(
                                                    SamePeerAttachmentSibling::None
                                                    | SamePeerAttachmentSibling::AnyGone,
                                                ) => (true, false),
                                                Err(e) => return Err(describe(&e)),
                                            }
                                        } else {
                                            (true, false)
                                        }
                                    }
                                }
                                _ => {
                                    // R58-P1-2 + R59-P1-3 + R73-P1-2: Any non-`ANNOUNCED` started
                                    // checkpoint (`UPLOAD_STATE_STARTED` or legacy state-0 with
                                    // progress) whose history row is already delivered (`Sent`/
                                    // `Read`/`Downloaded`) or has a live cross-peer sibling is
                                    // effectively announced (`is_announced_auto = true`).
                                    let effectively_announced = if cp.upload_state
                                        != crate::vault::UPLOAD_STATE_ANNOUNCED
                                    {
                                        let is_delivered = entry.as_ref().is_some_and(|e| {
                                            matches!(
                                                e.delivery(),
                                                crate::state::Delivery::Sent
                                                    | crate::state::Delivery::Read
                                                    | crate::state::Delivery::Downloaded
                                            )
                                        });
                                        if is_delivered {
                                            true
                                        } else {
                                            let same_sent = match Box::pin(
                                                    inner.has_same_peer_delivered_or_dispatched_outgoing_attachment(
                                                        &peer, &cp_id,
                                                    ),
                                                )
                                                .await
                                                {
                                                    _ if !self.is_live(vgen) => {
                                                        return Err("locked".into());
                                                    }
                                                    Ok(has) => has,
                                                    Err(e) => return Err(describe(&e)),
                                                };
                                            if same_sent {
                                                true
                                            } else {
                                                match Box::pin(
                                                    inner.has_cross_peer_live_outgoing_attachment(
                                                        &peer, &cp_id,
                                                    ),
                                                )
                                                .await
                                                {
                                                    _ if !self.is_live(vgen) => {
                                                        return Err("locked".into());
                                                    }
                                                    Ok(has) => has,
                                                    Err(e) => return Err(describe(&e)),
                                                }
                                            }
                                        }
                                    } else {
                                        false
                                    };
                                    (false, effectively_announced)
                                }
                            }
                        }
                        Ok(None) | Err(crate::vault::Error::Corrupt(_)) => {
                            let effectively_announced =
                                if cp.upload_state != crate::vault::UPLOAD_STATE_ANNOUNCED {
                                    // R60-P1-4: Also check same-peer dispatched isolated outbox rows
                                    // before falling back to cross-peer siblings.
                                    let same_sent = match Box::pin(
                                    inner.has_same_peer_delivered_or_dispatched_outgoing_attachment(
                                        &peer, &cp_id,
                                    ),
                                )
                                .await
                                {
                                    _ if !self.is_live(vgen) => return Err("locked".into()),
                                    Ok(has) => has,
                                    Err(e) => return Err(describe(&e)),
                                };
                                    if same_sent {
                                        true
                                    } else {
                                        match Box::pin(
                                            inner.has_cross_peer_live_outgoing_attachment(
                                                &peer, &cp_id,
                                            ),
                                        )
                                        .await
                                        {
                                            _ if !self.is_live(vgen) => return Err("locked".into()),
                                            Ok(has) => has,
                                            Err(e) => return Err(describe(&e)),
                                        }
                                    }
                                } else {
                                    false
                                };
                            (false, effectively_announced)
                        }
                        Err(e) => return Err(describe(&e)),
                    }
                }
            } else {
                (false, false)
            };
            if is_failed_announced {
                explicit_cancel_ids.insert(cp_id);
            }
            let cp_explicit_or_failed =
                is_pending_cancel || is_failed_announced || explicit_cancel_ids.contains(&cp_id);
            let is_announced_auto = !cp_explicit_or_failed
                && (cp.upload_state == crate::vault::UPLOAD_STATE_ANNOUNCED || has_live_sibling);
            if is_announced_auto && self.uploads.is_server_completed(&cp_id) {
                continue;
            }
            if let Some((name, mut keys, size)) = self
                .resolve_delete_pointer(vgen, inner, &peer, &cp_id, Some(cp), None)
                .await?
            {
                let should_delete = if !is_announced_auto {
                    true
                } else {
                    let chunks = attachment::chunk_count(size);
                    if self.uploads.is_server_completed(&cp_id) || u64::from(cp.uploaded) >= chunks
                    {
                        false
                    } else {
                        match inner.vault.chunks_kept(&peer, &cp_id).await {
                            _ if !self.is_live(vgen) => return Err("locked".into()),
                            Ok(kept) => {
                                u64::from(kept) < chunks
                                    && !self.uploads.is_server_completed(&cp_id)
                            }
                            Err(e) => return Err(describe(&e)),
                        }
                    }
                };
                if should_delete {
                    let primary = keys.remove(0);
                    for extra in keys {
                        attachments::push_unique_delete_key(
                            fallback_keys_by_id.entry(cp_id).or_default(),
                            extra,
                        );
                    }
                    completed_delete_ids.insert(cp_id);
                    if is_announced_auto {
                        announced_auto_cancel_ids.insert(cp_id);
                    }
                    completed_deletes.push((name, cp_id, primary));
                }
            }
        }
        // Pass B (`R18-P2-5`, `R19-P2-2`, `R20-P2-6`): drain all pending explicit cancellations,
        // re-polling `pending_cancels_for_peer` until quiescent so a `cancel_upload` marked while
        // vault I/O was suspended is never lost when `forget_peer` erases history and keys.
        let mut pending_cancel_queue: Vec<[u8; 16]> =
            seen_pending_cancels.iter().copied().collect();
        loop {
            for cancel_id in pending_cancel_queue.drain(..) {
                upload_ids.insert(cancel_id);
                let has_started_evidence = vault_uploads_by_id.contains_key(&cancel_id)
                    || forget_only_vault_uploads_by_id.contains_key(&cancel_id)
                    || tracked_checkpoints.iter().any(|cp| {
                        cp.id.as_slice() == cancel_id.as_slice() && cp.has_started_state()
                    })
                    || peer_started_outbox_ids.contains(&cancel_id)
                    || self
                        .uploads
                        .server_completed_for_peer(&peer)
                        .contains(&cancel_id)
                    || unfinished_ids.contains(&cancel_id)
                    || completed_delete_ids.contains(&cancel_id);
                if has_started_evidence {
                    explicit_cancel_ids.insert(cancel_id);
                } else if waiting_only_upload_ids.contains(&cancel_id)
                    && !self
                        .uploads
                        .has_non_waiting_cancel_for_peer(&peer, &cancel_id)
                {
                    // R57-P2-6 + R69-P2-11 + R70-P1-1: Positively identified waiting-only upload —
                    // settle locally without calling `resolve_delete_pointer` (which could borrow
                    // an older sent attachment's delete key sharing the same client ID), unless
                    // ANY non-waiting cancellation marker is active for `(peer, cancel_id)`.
                    continue;
                }
                if unfinished_ids.contains(&cancel_id) || completed_delete_ids.contains(&cancel_id)
                {
                    continue;
                }
                if let Some(pending) = vault_uploads_by_id
                    .get(&cancel_id)
                    .or_else(|| forget_only_vault_uploads_by_id.get(&cancel_id))
                {
                    if let Ok(upload) = upload_of(pending) {
                        unfinished_ids.insert(cancel_id);
                        unfinished.push((pending.name.clone(), upload));
                        continue;
                    }
                    if let Some(key) = attachments::copy_zeroizing_array::<32>(&pending.key) {
                        attachments::push_unique_delete_key(
                            fallback_keys_by_id.entry(cancel_id).or_default(),
                            key,
                        );
                    }
                    if let Some(tok) = attachments::copy_zeroizing_array::<
                        { session::attachment::TOKEN_LENGTH },
                    >(&pending.token)
                    {
                        unfinished_ids.insert(cancel_id);
                        token_only_cancel_ids.insert(cancel_id);
                        unfinished.push((
                            pending.name.clone(),
                            attachments::upload_for_cancel_token(cancel_id, tok),
                        ));
                        continue;
                    }
                }
                let cp = tracked_checkpoints
                    .iter()
                    .find(|cp| cp.id.as_slice() == cancel_id.as_slice());
                if let Some((name, mut keys, _)) = self
                    .resolve_delete_pointer(vgen, inner, &peer, &cancel_id, cp, None)
                    .await?
                {
                    explicit_cancel_ids.insert(cancel_id);
                    let primary = keys.remove(0);
                    for extra in keys {
                        attachments::push_unique_delete_key(
                            fallback_keys_by_id.entry(cancel_id).or_default(),
                            extra,
                        );
                    }
                    completed_delete_ids.insert(cancel_id);
                    completed_deletes.push((name, cancel_id, primary));
                } else if let Some(pending) = vault_uploads_by_id
                    .get(&cancel_id)
                    .or_else(|| forget_only_vault_uploads_by_id.get(&cancel_id))
                    && let Some(key) = attachments::copy_zeroizing_array::<32>(&pending.key)
                {
                    explicit_cancel_ids.insert(cancel_id);
                    completed_delete_ids.insert(cancel_id);
                    completed_deletes.push((pending.name.clone(), cancel_id, key));
                }
            }
            for cancel_id in self
                .uploads
                .pending_cancels_for_peer(&peer)
                .into_iter()
                .chain(
                    self.uploads
                        .active_started_cancels_for_peer(&peer, live_conv_gen),
                )
            {
                if targets_non_waiting(&cancel_id) && seen_pending_cancels.insert(cancel_id) {
                    pending_cancel_queue.push(cancel_id);
                }
            }
            if pending_cancel_queue.is_empty() {
                break;
            }
        }
        // R21-P2-8: Pre-resolve surviving delete keys BEFORE `forget_peer` erases history for any
        // candidate upload lacking a valid upload token (UI upload cards, tracked checkpoints,
        // malformed `PendingUpload`s, outbox/awaiting attachments, and peer `server_completed`
        // uploads) so an explicit `cancel_upload` arriving while `forget_peer` is awaiting IDB
        // still deletes the server object via its delete key.
        let mut retained_cancel_delete_keys: HashMap<
            [u8; 16],
            (String, zeroize::Zeroizing<[u8; 32]>),
        > = HashMap::new();
        // R72-P1-1(c): Separately retain history/outgoing delete keys for waiting-only IDs across
        // `forget_peer` WITHOUT polluting `retained_cancel_delete_keys` / `fallback_keys_by_id`,
        // so a waiting-only cancel never borrows an older sent attachment's key while a concurrent
        // non-waiting cancel arriving during `forget_peer` still recovers its delete key.
        type RetainedDeleteKeys = HashMap<
            [u8; 16],
            (
                String,
                zeroize::Zeroizing<[u8; 32]>,
                Vec<zeroize::Zeroizing<[u8; 32]>>,
            ),
        >;
        let mut retained_waiting_only_delete_keys: RetainedDeleteKeys = HashMap::new();
        let mut retain_candidates: HashSet<[u8; 16]> = HashSet::new();
        for id in self.ui.uploads.with_untracked(|uploads| {
            uploads
                .iter()
                .filter(|u| u.peer == peer)
                .map(|u| u.id)
                .collect::<Vec<_>>()
        }) {
            retain_candidates.insert(id);
        }
        for &wid in &waiting_only_upload_ids {
            retain_candidates.insert(wid);
        }
        for cp in &tracked_checkpoints {
            if cp.has_started_state()
                && let Ok(cp_id) = <[u8; 16]>::try_from(cp.id.as_slice())
            {
                retain_candidates.insert(cp_id);
            }
        }
        for (id, pending) in &vault_uploads_by_id {
            if upload_of(pending).is_err() {
                // R44-P3-2: Always preserve valid `pending.key` in `fallback_keys_by_id` AND
                // still add `*id` to `retain_candidates` so distinct `HistoryEntry` /
                // `OutgoingRecord` keys are also collected before `forget_peer` erases history.
                if let Some(key) = attachments::copy_zeroizing_array::<32>(&pending.key) {
                    attachments::push_unique_delete_key(
                        fallback_keys_by_id.entry(*id).or_default(),
                        key,
                    );
                }
                retain_candidates.insert(*id);
            }
        }
        for id in self.uploads.server_completed_for_peer(&peer) {
            retain_candidates.insert(id);
        }
        let awaiting_attachment_indices: Vec<u64> = inner
            .contacts
            .iter()
            .find(|c| c.peer == peer)
            .map(|c| {
                for o in &c.state.outbox {
                    if !o.non_attachment
                        && !o.awaits_upload
                        && let Ok(att_id) = <[u8; 16]>::try_from(o.attachment_id.as_slice())
                    {
                        retain_candidates.insert(att_id);
                    }
                }
                c.state
                    .awaiting
                    .iter()
                    .filter(|a| a.attachment)
                    .map(|a| a.history_index)
                    .collect()
            })
            .unwrap_or_default();
        let peer_server_completed: HashSet<[u8; 16]> = self
            .uploads
            .server_completed_for_peer(&peer)
            .into_iter()
            .collect();
        let is_waiting_only_without_started = |cand_id: &[u8; 16]| {
            waiting_only_upload_ids.contains(cand_id)
                && !self.uploads.has_non_waiting_cancel_for_peer(&peer, cand_id)
                && !vault_uploads_by_id.contains_key(cand_id)
                && !peer_started_outbox_ids.contains(cand_id)
                && !peer_server_completed.contains(cand_id)
        };
        for att_idx in awaiting_attachment_indices {
            match inner.vault.entry(&peer, att_idx).await {
                _ if !self.is_live(vgen) => return Err("locked".into()),
                Ok(Some(entry)) => {
                    let entry = crate::vault::ZeroizingHistoryEntry::new(entry);
                    if let Some(entry_ref) = entry.as_ref()
                        && entry_ref.outgoing
                        && !entry_ref.gone
                        && let Some(Kind::Attachment(ptr)) =
                            entry_ref.content.as_ref().and_then(|c| c.kind.as_ref())
                        && let Ok(id) = <[u8; 16]>::try_from(ptr.id.as_slice())
                        && !unfinished_ids.contains(&id)
                        && !completed_delete_ids.contains(&id)
                        && !vault_uploads_by_id
                            .get(&id)
                            .is_some_and(|p| upload_of(p).is_ok())
                        && let Ok(key) = <[u8; 32]>::try_from(ptr.key.as_slice())
                    {
                        if is_waiting_only_without_started(&id) {
                            retained_waiting_only_delete_keys
                                .entry(id)
                                .and_modify(|(_, primary, extras)| {
                                    if primary.as_slice() != key.as_slice() {
                                        attachments::push_unique_delete_key(extras, key.into());
                                    }
                                })
                                .or_insert_with(|| (ptr.name.clone(), key.into(), Vec::new()));
                        } else {
                            retained_cancel_delete_keys.insert(id, (ptr.name.clone(), key.into()));
                        }
                    }
                }
                Ok(None) | Err(crate::vault::Error::Corrupt(_)) => {}
                Err(e) => return Err(describe(&e)),
            }
        }
        // R49-P2-9 + R57-P2-6 + R72-P1-1(c): Resolve all `retain_candidates` in ONE single-pass
        // history scan plus per-candidate unsealed `OutgoingRecord` point-reads instead of
        // `O(N * H)` scans under R5, storing waiting-only candidates strictly in
        // `retained_waiting_only_delete_keys` so waiting-only cancels never borrow an older sent
        // attachment's delete key while concurrent non-waiting cancels arriving during
        // `forget_peer` still recover their delete key.
        let retain_scan_ids: HashSet<[u8; 16]> = retain_candidates
            .iter()
            .copied()
            .filter(|cand_id| {
                !unfinished_ids.contains(cand_id)
                    && !completed_delete_ids.contains(cand_id)
                    && !retained_cancel_delete_keys.contains_key(cand_id)
                    && !vault_uploads_by_id
                        .get(cand_id)
                        .is_some_and(|p| upload_of(p).is_ok())
            })
            .collect();
        if !retain_scan_ids.is_empty() {
            let mut retain_hints: Vec<u64> = Vec::new();
            for cand_id in &retain_scan_ids {
                if let Some(cp) = tracked_checkpoints
                    .iter()
                    .find(|cp| cp.id.as_slice() == cand_id.as_slice())
                    && cp.upload_state == crate::vault::UPLOAD_STATE_ANNOUNCED
                {
                    retain_hints.push(cp.history_index);
                }
            }
            if let Some(c) = inner.contacts.iter().find(|c| c.peer == peer) {
                for o in &c.state.outbox {
                    if !o.non_attachment
                        && let Ok(oid) = <[u8; 16]>::try_from(o.attachment_id.as_slice())
                        && retain_scan_ids.contains(&oid)
                    {
                        retain_hints.push(o.history_index);
                    }
                }
            }
            let retain_hist_matches = inner
                .find_all_attachment_matches_for_ids(&peer, &retain_scan_ids, &retain_hints)
                .await
                .map_err(|e| describe(&e))?;
            if !self.is_live(vgen) {
                return Err("locked".into());
            }
            for cand_id in retain_scan_ids {
                let cp = tracked_checkpoints
                    .iter()
                    .find(|cp| cp.id.as_slice() == cand_id.as_slice());
                let mut cands: Vec<(String, zeroize::Zeroizing<[u8; 32]>, bool)> = Vec::new();
                if let Some(entries) = retain_hist_matches.get(&cand_id) {
                    for m in entries {
                        if m.outgoing
                            && !m.gone
                            && let Some(ref k) = m.key
                        {
                            cands.push((m.name.clone(), k.clone(), false));
                        }
                    }
                }
                match inner
                    .harvest_unsealed_outgoing_delete_keys(&peer, &cand_id, None, cp)
                    .await
                {
                    _ if !self.is_live(vgen) => return Err("locked".into()),
                    Ok(found) => {
                        for item in found {
                            cands.push((item.name, item.key, item.digest_ok));
                        }
                    }
                    Err(e) => return Err(describe(&e)),
                }
                cands.sort_by_key(|c| !c.2);
                let mut keys: Vec<zeroize::Zeroizing<[u8; 32]>> = Vec::new();
                let mut resolved_name = String::new();
                for (name, key, _) in cands {
                    if resolved_name.is_empty() && !name.is_empty() {
                        resolved_name = name;
                    }
                    attachments::push_unique_delete_key(&mut keys, key);
                }
                if is_waiting_only_without_started(&cand_id) {
                    if !keys.is_empty() {
                        let primary = keys.remove(0);
                        retained_waiting_only_delete_keys
                            .entry(cand_id)
                            .and_modify(|(existing_name, existing_primary, existing_extras)| {
                                if existing_name.is_empty() && !resolved_name.is_empty() {
                                    *existing_name = resolved_name.clone();
                                }
                                if existing_primary.as_slice() != primary.as_slice() {
                                    attachments::push_unique_delete_key(
                                        existing_extras,
                                        primary.clone(),
                                    );
                                }
                                for extra in &keys {
                                    if existing_primary.as_slice() != extra.as_slice() {
                                        attachments::push_unique_delete_key(
                                            existing_extras,
                                            extra.clone(),
                                        );
                                    }
                                }
                            })
                            .or_insert_with(|| (resolved_name, primary, keys));
                    }
                } else if !keys.is_empty() {
                    let primary = keys.remove(0);
                    for extra in keys {
                        attachments::push_unique_delete_key(
                            fallback_keys_by_id.entry(cand_id).or_default(),
                            extra,
                        );
                    }
                    retained_cancel_delete_keys.insert(cand_id, (resolved_name, primary));
                } else if let Some(pending) = vault_uploads_by_id
                    .get(&cand_id)
                    .or_else(|| forget_only_vault_uploads_by_id.get(&cand_id))
                    && let Some(key) = attachments::copy_zeroizing_array::<32>(&pending.key)
                {
                    retained_cancel_delete_keys.insert(cand_id, (pending.name.clone(), key));
                }
            }
        }
        // Final pre-`forget_peer` poll in case an explicit `cancel_upload` arrived while
        // pre-resolving `retained_cancel_delete_keys` above.
        for cancel_id in self
            .uploads
            .pending_cancels_for_peer(&peer)
            .into_iter()
            .chain(
                self.uploads
                    .active_started_cancels_for_peer(&peer, live_conv_gen),
            )
        {
            upload_ids.insert(cancel_id);
            if !targets_non_waiting(&cancel_id) {
                continue;
            }
            if let Some((name, primary, extras)) =
                retained_waiting_only_delete_keys.remove(&cancel_id)
            {
                for extra in extras {
                    attachments::push_unique_delete_key(
                        fallback_keys_by_id.entry(cancel_id).or_default(),
                        extra,
                    );
                }
                // R73-P2-6: Preserve `primary` in `fallback_keys_by_id` when
                // `retained_cancel_delete_keys` already holds an entry for `cancel_id`.
                if let std::collections::hash_map::Entry::Vacant(slot) =
                    retained_cancel_delete_keys.entry(cancel_id)
                {
                    slot.insert((name, primary));
                } else {
                    attachments::push_unique_delete_key(
                        fallback_keys_by_id.entry(cancel_id).or_default(),
                        primary,
                    );
                }
            }
            let has_started_evidence = vault_uploads_by_id.contains_key(&cancel_id)
                || forget_only_vault_uploads_by_id.contains_key(&cancel_id)
                || retained_cancel_delete_keys.contains_key(&cancel_id)
                || tracked_checkpoints
                    .iter()
                    .any(|cp| cp.id.as_slice() == cancel_id.as_slice() && cp.has_started_state())
                || peer_started_outbox_ids.contains(&cancel_id)
                || self
                    .uploads
                    .server_completed_for_peer(&peer)
                    .contains(&cancel_id)
                || unfinished_ids.contains(&cancel_id)
                || completed_delete_ids.contains(&cancel_id);
            if has_started_evidence {
                explicit_cancel_ids.insert(cancel_id);
            }
            if unfinished_ids.contains(&cancel_id) || completed_delete_ids.contains(&cancel_id) {
                continue;
            }
            let cancel_vault_upload = vault_uploads_by_id
                .get(&cancel_id)
                .or_else(|| forget_only_vault_uploads_by_id.get(&cancel_id));
            if let Some(pending) = cancel_vault_upload
                && let Ok(upload) = upload_of(pending)
            {
                if let Some((_, retained_key)) = retained_cancel_delete_keys.remove(&cancel_id) {
                    attachments::push_unique_delete_key(
                        fallback_keys_by_id.entry(cancel_id).or_default(),
                        retained_key,
                    );
                }
                unfinished_ids.insert(cancel_id);
                unfinished.push((pending.name.clone(), upload));
            } else if let Some(pending) = cancel_vault_upload
                && let Some(tok) = attachments::copy_zeroizing_array::<
                    { session::attachment::TOKEN_LENGTH },
                >(&pending.token)
            {
                if let Some(key) = attachments::copy_zeroizing_array::<32>(&pending.key) {
                    attachments::push_unique_delete_key(
                        fallback_keys_by_id.entry(cancel_id).or_default(),
                        key,
                    );
                }
                if let Some((_, retained_key)) = retained_cancel_delete_keys.remove(&cancel_id) {
                    attachments::push_unique_delete_key(
                        fallback_keys_by_id.entry(cancel_id).or_default(),
                        retained_key,
                    );
                }
                unfinished_ids.insert(cancel_id);
                token_only_cancel_ids.insert(cancel_id);
                unfinished.push((
                    pending.name.clone(),
                    attachments::upload_for_cancel_token(cancel_id, tok),
                ));
            } else if let Some((name, key)) = retained_cancel_delete_keys.remove(&cancel_id) {
                if let Some(pending) = cancel_vault_upload
                    && let Some(pending_key) = attachments::copy_zeroizing_array::<32>(&pending.key)
                    && pending_key.as_slice() != key.as_slice()
                {
                    attachments::push_unique_delete_key(
                        fallback_keys_by_id.entry(cancel_id).or_default(),
                        pending_key,
                    );
                }
                completed_delete_ids.insert(cancel_id);
                completed_deletes.push((name, cancel_id, key));
            } else {
                let cp = tracked_checkpoints
                    .iter()
                    .find(|cp| cp.id.as_slice() == cancel_id.as_slice());
                if let Some((name, mut keys, _)) = self
                    .resolve_delete_pointer(vgen, inner, &peer, &cancel_id, cp, None)
                    .await?
                {
                    explicit_cancel_ids.insert(cancel_id);
                    let primary = keys.remove(0);
                    for extra in keys {
                        attachments::push_unique_delete_key(
                            fallback_keys_by_id.entry(cancel_id).or_default(),
                            extra,
                        );
                    }
                    if let Some(pending) = cancel_vault_upload
                        && let Some(pending_key) =
                            attachments::copy_zeroizing_array::<32>(&pending.key)
                        && pending_key.as_slice() != primary.as_slice()
                    {
                        attachments::push_unique_delete_key(
                            fallback_keys_by_id.entry(cancel_id).or_default(),
                            pending_key,
                        );
                    }
                    completed_delete_ids.insert(cancel_id);
                    completed_deletes.push((name, cancel_id, primary));
                } else if let Some(pending) = cancel_vault_upload
                    && let Some(key) = attachments::copy_zeroizing_array::<32>(&pending.key)
                {
                    explicit_cancel_ids.insert(cancel_id);
                    completed_delete_ids.insert(cancel_id);
                    completed_deletes.push((pending.name.clone(), cancel_id, key));
                }
            }
        }
        // R40-P2-4 + R41-P2-9 + R42-P2-10 + R46-P2-5 + R47-P2-5 + R48-P2-8 + R49-P2-5 + R49-P2-9:
        // Pre-resolve EVERY independent `HistoryEntry` (both incoming and outgoing, regardless of
        // `entry.gone`) in ONE single-pass history scan across ALL `pre_resolve_ids` (avoiding
        // `O(N * H)` IndexedDB reads under global R5) plus per-ID point-reads of EVERY matching
        // unsealed `OutgoingRecord` (live and isolated contacts, honoring `history_hint` even when
        // `cp == None`) BEFORE `forget_peer` erases history/outbox.
        let mut pre_resolve_ids: HashSet<[u8; 16]> = unfinished_ids
            .iter()
            .chain(completed_delete_ids.iter())
            .copied()
            .collect();
        let mut history_hints_by_id: HashMap<[u8; 16], Option<u64>> = HashMap::new();
        for del in &inner.state.pending_attachment_deletes {
            if !del.forget_only
                && del.peer.as_slice() == peer.as_slice()
                && let Ok(id) = <[u8; 16]>::try_from(del.id.as_slice())
            {
                pre_resolve_ids.insert(id);
                if del.history_index.is_some() {
                    history_hints_by_id.insert(id, del.history_index);
                }
            }
        }
        // R50-P2-2 + R50-P2-3: Seed `pre_resolve_ids` and `history_hints_by_id` from queued AND
        // Loop-1 in-flight `pending_server_deletes` for `peer` so their `HistoryEntry` and
        // unsealed `OutgoingRecord` fallback keys are harvested BEFORE `forget_peer` wipes them.
        for peeked in self.uploads.peek_peer_pending_server_deletes(&peer) {
            pre_resolve_ids.insert(peeked.id);
            if peeked.history_index.is_some() {
                history_hints_by_id
                    .entry(peeked.id)
                    .or_insert(peeked.history_index);
            }
        }
        if !pre_resolve_ids.is_empty() {
            let mut all_hints: Vec<u64> = Vec::new();
            for id in &pre_resolve_ids {
                if let Some(Some(idx)) = history_hints_by_id.get(id) {
                    all_hints.push(*idx);
                }
                if let Some(cp) = tracked_checkpoints
                    .iter()
                    .find(|cp| cp.id.as_slice() == id.as_slice())
                    && cp.upload_state == crate::vault::UPLOAD_STATE_ANNOUNCED
                {
                    all_hints.push(cp.history_index);
                }
            }
            let hist_matches = inner
                .find_all_attachment_matches_for_ids(&peer, &pre_resolve_ids, &all_hints)
                .await
                .map_err(|e| describe(&e))?;
            if !self.is_live(vgen) {
                return Err("locked".into());
            }
            for id in pre_resolve_ids {
                let cp = tracked_checkpoints
                    .iter()
                    .find(|cp| cp.id.as_slice() == id.as_slice());
                let history_hint = history_hints_by_id.get(&id).copied().flatten().or_else(|| {
                    cp.filter(|cp| cp.upload_state == crate::vault::UPLOAD_STATE_ANNOUNCED)
                        .map(|cp| cp.history_index)
                });
                let outgoing_found = inner
                    .harvest_unsealed_outgoing_delete_keys(&peer, &id, history_hint, cp)
                    .await
                    .map_err(|e| describe(&e))?;
                if !self.is_live(vgen) {
                    return Err("locked".into());
                }
                for item in &outgoing_found {
                    if item.digest_ok {
                        attachments::push_unique_delete_key(
                            fallback_keys_by_id.entry(id).or_default(),
                            item.key.clone(),
                        );
                    }
                }
                if let Some(entries) = hist_matches.get(&id) {
                    for m in entries {
                        if let Some(ref key) = m.key {
                            attachments::push_unique_delete_key(
                                fallback_keys_by_id.entry(id).or_default(),
                                key.clone(),
                            );
                        }
                    }
                }
                for item in outgoing_found {
                    if !item.digest_ok {
                        attachments::push_unique_delete_key(
                            fallback_keys_by_id.entry(id).or_default(),
                            item.key,
                        );
                    }
                }
            }
        }
        // R57-P2-8 + R60-P2-2: Scan surviving live/isolated contacts for any queued or Loop-1
        // confirmed `DropLocalOnly` / deleted job owned by `peer` in a quiescent loop BEFORE
        // snapshotting `AppState` so any confirmation arriving while earlier scans `.await` is
        // captured atomically inside `forget_peer` with zero gap before `peek_peer_pending_server_deletes`.
        let mut peeked_drop_local_confirmed_ids: HashSet<[u8; 16]> = HashSet::new();
        let mut drop_local_live_tombstones: Vec<([u8; 16], PublicKey, u64, u64)> = Vec::new();
        let mut drop_local_iso_tombstones: Vec<([u8; 16], PublicKey, u64, u64)> = Vec::new();
        loop {
            let newly_confirmed: Vec<[u8; 16]> = self
                .uploads
                .peek_peer_drop_local_confirmed_ids(&peer)
                .into_iter()
                .filter(|cid| peeked_drop_local_confirmed_ids.insert(*cid))
                .collect();
            if newly_confirmed.is_empty() {
                break;
            }
            for cid in newly_confirmed {
                let (matched_live, matched_iso) = inner
                    .find_surviving_outbox_contacts_for_attachment(&cid)
                    .await
                    .map_err(|e| describe(&e))?;
                if !self.is_live(vgen) {
                    return Err("locked".into());
                }
                for (ci, exp) in matched_live {
                    let c = &inner.contacts[ci];
                    if c.peer != peer {
                        drop_local_live_tombstones.push((
                            cid,
                            c.peer,
                            c.state.conversation_gen,
                            exp,
                        ));
                    }
                }
                for (ii, exp) in matched_iso {
                    let iso = &inner.isolated_contacts[ii];
                    if let Ok(iso_peer) = PublicKey::try_from(iso.peer.as_slice())
                        && iso_peer != peer
                    {
                        drop_local_iso_tombstones.push((cid, iso_peer, iso.conversation_gen, exp));
                    }
                }
            }
        }
        // R72-P3-2 + R73-P3-3: Validate `min_grant_version` BEFORE mutating contact `clock`/
        // pending events/farewells without mutating live `inner.client` yet; advance the staged
        // `AppState`'s `next_grant_version` and commit to live `inner.client` strictly after
        // `forget_peer` succeeds so a failed `forget_peer` never consumes `MAX_SAFE_INTEGER - 1`.
        let peer_slot_id = inner.client.peer_slot_id(&peer);
        let min_grant_version = inner
            .client
            .peek_grant_version()
            .map_err(|e| describe(&e))?;
        // The peer is told, on the session as it is now, so that its next message starts a new
        // one, which comes here as a new chat; see `say_farewells`. If forgetting fails, the
        // session goes back to this, as the farewell never goes.
        let snapshot = inner.contact(&peer).map(|contact| contact.snapshot());
        // Not for a request or quarantined chat, which a stranger may have sent: they learn
        // nothing of it. What was read and not told yet goes first, so that the peer sends again
        // only what was not.
        let strict_pq_del = inner.client.pq_config().strict_pq;
        let local_pq_del = inner.local_pq_enabled();
        let mut farewell = vec![];
        if let Some(contact) = inner.contact(&peer)
            && !contact.state.request
            && !contact.state.quarantined
        {
            let mut mode = contact.farewell_mode();
            // R15-P2-1: Never embed a classical v1 carried initial in a deletion farewell once
            // current local PQ policy blocks classical sessions.
            if mode == FarewellMode::Normal
                && contact.is_classical_session()
                && classical_policy_blocked(
                    strict_pq_del,
                    local_pq_del,
                    contact.session.peer_pq_state(),
                )
            {
                mode = FarewellMode::WithoutInitial;
            }
            if mode != FarewellMode::Normal {
                // Restore any durable fallback farewells from a previously established session (e.g.
                // before an unconfirmed PQ upgrade or recreating a previously deleted chat) so the
                // peer still learns of deletion even when the replacement greeting was unsent or
                // uncertain.
                farewell.extend(contact.state.fallback_farewells.clone());
            }
            if mode != FarewellMode::Suppress {
                contact.state.clock = contact.state.clock.saturating_add(1);
                let clock = contact.state.clock;
                let sealed_events = contact.state.sealed_events.take();
                let events = contact.state.events.take();
                farewell.extend(encrypt_session_farewells(
                    &mut contact.session,
                    clock,
                    sealed_events,
                    events,
                    mode,
                ));
            }
        }
        let server_now_for_delete = inner.client.clock().now();
        let mut state = inner.app_state();
        if let Some(client) = state.client.as_mut() {
            client.next_grant_version = client
                .next_grant_version
                .max(min_grant_version.saturating_add(1));
        }
        if !drop_local_live_tombstones.is_empty() || !drop_local_iso_tombstones.is_empty() {
            for &(cid, other_peer, other_gen, exp) in &drop_local_live_tombstones {
                if let Some(cs) = state.contacts.iter_mut().find(|c| {
                    c.peer.as_slice() == other_peer.as_slice() && c.conversation_gen == other_gen
                }) {
                    contact::record_deleted_attachment_defensive_in_state(
                        cs,
                        &cid,
                        exp,
                        server_now_for_delete,
                    );
                }
            }
            for &(cid, iso_peer, iso_gen, exp) in &drop_local_iso_tombstones {
                if let Some(iso) = state.contacts.iter_mut().find(|iso| {
                    iso.peer.as_slice() == iso_peer.as_slice() && iso.conversation_gen == iso_gen
                }) {
                    contact::record_deleted_attachment_defensive_in_state(
                        iso,
                        &cid,
                        exp,
                        server_now_for_delete,
                    );
                }
            }
        }
        if !peeked_drop_local_confirmed_ids.is_empty() {
            for d in &mut state.pending_attachment_deletes {
                if d.peer.len() != 32
                    && <[u8; 16]>::try_from(d.id.as_slice())
                        .is_ok_and(|id| peeked_drop_local_confirmed_ids.contains(&id))
                {
                    d.zeroize_secrets();
                }
            }
            state.pending_attachment_deletes.retain(|d| {
                !(d.peer.len() != 32
                    && <[u8; 16]>::try_from(d.id.as_slice())
                        .is_ok_and(|id| peeked_drop_local_confirmed_ids.contains(&id)))
            });
        }
        if let Some(existing) = state
            .pending_revokes
            .iter_mut()
            .find(|r| r.peer_slot_id.as_slice() == peer_slot_id.as_slice())
        {
            existing.min_grant_version = existing.min_grant_version.max(min_grant_version);
        } else {
            state.pending_revokes.push(PendingRevoke {
                peer_slot_id: peer_slot_id.to_vec(),
                min_grant_version,
            });
        }
        if let Some(contact) = inner.contact(&peer) {
            state.next_session_seq = state
                .next_session_seq
                .max(contact.session.next_session_seq());
        }
        type DurablePeerDelete = (
            [u8; 16],
            Vec<zeroize::Zeroizing<[u8; 32]>>,
            Vec<zeroize::Zeroizing<[u8; session::attachment::TOKEN_LENGTH]>>,
            bool,
        );
        let mut durable_peer_deletes: Vec<DurablePeerDelete> = Vec::new();
        for del in &mut state.pending_attachment_deletes {
            if del.peer.as_slice() == peer.as_slice() {
                if !del.forget_only
                    && let Ok(id) = <[u8; 16]>::try_from(del.id.as_slice())
                {
                    // R47-P2-5 + R47-P2-3: Seed freshly pre-resolved `HistoryEntry` /
                    // `OutgoingRecord` keys and any started `PendingUpload` credentials BEFORE
                    // tag-25 keys so a corrupt-length primary `del.key` OR a key that overflowed
                    // tag-25's 4-extra-key cap is preserved ahead of stale entries across
                    // `forget_peer` and page reload.
                    let mut keys = Vec::new();
                    if let Some(fb_keys) = fallback_keys_by_id.get(&id) {
                        for fk in fb_keys {
                            attachments::push_unique_delete_key(&mut keys, fk.clone());
                        }
                    }
                    let mut upload_tokens = Vec::new();
                    if let Some(fb_tokens) = fallback_tokens_by_id.get(&id) {
                        for ft in fb_tokens {
                            attachments::push_unique_upload_token(&mut upload_tokens, ft.clone());
                        }
                    }
                    if let Some(pending) = vault_uploads_by_id
                        .get(&id)
                        .or_else(|| forget_only_vault_uploads_by_id.get(&id))
                        && pending.has_started_state()
                    {
                        if let Some(tok) = attachments::copy_zeroizing_array::<
                            { session::attachment::TOKEN_LENGTH },
                        >(&pending.token)
                        {
                            attachments::push_unique_upload_token(&mut upload_tokens, tok);
                        }
                        if let Some(k) = attachments::copy_zeroizing_array::<32>(&pending.key) {
                            attachments::push_unique_delete_key(&mut keys, k);
                        }
                    }
                    if let Some(key) = attachments::copy_zeroizing_array::<32>(&del.key) {
                        attachments::push_unique_delete_key(&mut keys, key);
                    }
                    for extra in &del.extra_keys {
                        if let Some(ek) = attachments::copy_zeroizing_array::<32>(extra) {
                            attachments::push_unique_delete_key(&mut keys, ek);
                        }
                    }
                    for raw_tok in
                        std::iter::once(&del.upload_token).chain(del.extra_upload_tokens.iter())
                    {
                        if let Some(tok) = attachments::copy_zeroizing_array::<
                            { session::attachment::TOKEN_LENGTH },
                        >(raw_tok)
                        {
                            attachments::push_unique_upload_token(&mut upload_tokens, tok);
                        }
                    }
                    if !keys.is_empty() || !upload_tokens.is_empty() || !del.only_if_incomplete {
                        durable_peer_deletes.push((
                            id,
                            keys,
                            upload_tokens,
                            del.only_if_incomplete,
                        ));
                    }
                }
                del.zeroize_secrets();
            }
        }
        state
            .pending_attachment_deletes
            .retain(|del| del.peer.as_slice() != peer.as_slice());
        // R52-P2-2 + R57-P2-13: Record every unconditional ID from `durable_peer_deletes` AND a
        // fresh re-poll of `peek_peer_pending_server_deletes(&peer)` into `explicit_cancel_ids`
        // BEFORE merging `unfinished` / `completed_deletes` / `peek_peer_pending_server_deletes`,
        // so racing unconditional Loop-1/queued deletes upgrade `unfinished` and `completed_deletes`
        // peerless rows to `only_if_incomplete = false` before `forget_peer` commits.
        for (del_id, _, _, only_if_incomplete) in &durable_peer_deletes {
            if !*only_if_incomplete {
                explicit_cancel_ids.insert(*del_id);
            }
        }
        let peeked_peer_deletes = self.uploads.peek_peer_pending_server_deletes(&peer);
        let mut peeked_unconditional_ids: HashSet<[u8; 16]> = HashSet::new();
        // R68-P2-6: Collect already-refused credentials (vault-wide + peeked in-flight/queued
        // peer deletes) BEFORE persisting peerless tag-25 rows inside `forget_peer` so refused
        // keys/tokens are never written back to durable storage.
        let mut seed_refused_keys_by_id: HashMap<
            [u8; 16],
            Vec<zeroize::Zeroizing<[u8; session::attachment::KEY_LENGTH]>>,
        > = HashMap::new();
        let mut seed_refused_tokens_by_id: HashMap<
            [u8; 16],
            Vec<zeroize::Zeroizing<[u8; session::attachment::TOKEN_LENGTH]>>,
        > = HashMap::new();
        for (rid, (rkeys, rtoks)) in self.uploads.snapshot_refused_delete_creds() {
            for k in rkeys {
                attachments::push_unique_delete_key(
                    seed_refused_keys_by_id.entry(rid).or_default(),
                    k,
                );
            }
            for tok in rtoks {
                attachments::push_unique_upload_token(
                    seed_refused_tokens_by_id.entry(rid).or_default(),
                    tok,
                );
            }
        }
        for (rid, (rkeys, rtoks)) in self.uploads.peek_peer_rejected_delete_creds(&peer) {
            for k in rkeys {
                attachments::push_unique_delete_key(
                    seed_refused_keys_by_id.entry(rid).or_default(),
                    k,
                );
            }
            for tok in rtoks {
                attachments::push_unique_upload_token(
                    seed_refused_tokens_by_id.entry(rid).or_default(),
                    tok,
                );
            }
        }
        for peeked in &peeked_peer_deletes {
            if !peeked.only_if_incomplete {
                peeked_unconditional_ids.insert(peeked.id);
                explicit_cancel_ids.insert(peeked.id);
            }
            for k in &peeked.rejected_keys {
                attachments::push_unique_delete_key(
                    seed_refused_keys_by_id.entry(peeked.id).or_default(),
                    k.clone(),
                );
            }
            for tok in &peeked.rejected_tokens {
                attachments::push_unique_upload_token(
                    seed_refused_tokens_by_id.entry(peeked.id).or_default(),
                    tok.clone(),
                );
            }
        }
        let filter_out_refused = |id: &[u8; 16],
                                  keys: &mut Vec<
            zeroize::Zeroizing<[u8; session::attachment::KEY_LENGTH]>,
        >,
                                  tokens: &mut Vec<
            zeroize::Zeroizing<[u8; session::attachment::TOKEN_LENGTH]>,
        >| {
            if let Some(rks) = seed_refused_keys_by_id.get(id) {
                keys.retain(|k| !rks.iter().any(|rk| rk.as_slice() == k.as_slice()));
            }
            if let Some(rts) = seed_refused_tokens_by_id.get(id) {
                tokens.retain(|t| !rts.iter().any(|rt| rt.as_slice() == t.as_slice()));
            }
        };
        // R58-P2-4: Also re-poll cross-peer in-memory unconditional queues (queued, Loop-1
        // in-flight, and queued/Loop-3 in-flight detached) so racing sibling unconditional deletes
        // upgrade `unfinished` and `completed_deletes` before `forget_peer` commits.
        explicit_cancel_ids.extend(self.uploads.pending_server_delete_unconditional_ids());
        explicit_cancel_ids.extend(
            self.uploads
                .in_flight_pending_server_delete_unconditional_ids(),
        );
        explicit_cancel_ids.extend(self.uploads.detached_server_delete_unconditional_ids());
        // R47-P2-3 + R49-P2-1 + R68-P2-6: Persist EVERY scheduled relay cleanup for `peer` —
        // `unfinished` uploads, `completed_deletes`, queued `pending_server_deletes`,
        // `pending_cancel_rollbacks`, and pre-existing tag-25 rows (excluding permanently
        // `Protocol`-refused credentials, and preserving `only_if_incomplete` for non-explicit
        // announced auto-cancels while promoting any unconditional cancel/delete to
        // `only_if_incomplete = false`) — as peerless durable tag-25 rows (`peer = []`,
        // `conversation_gen = 0`, `history_index = None`) inside the exact same `forget_peer`
        // transaction so reloading offline after chat deletion never abandons relay blobs.
        for (_, upload) in &unfinished {
            let id = *upload.id();
            if peeked_drop_local_confirmed_ids.contains(&id) {
                continue;
            }
            let only_if_incomplete =
                announced_auto_cancel_ids.contains(&id) && !explicit_cancel_ids.contains(&id);
            if only_if_incomplete && self.uploads.is_server_completed(&id) {
                continue;
            }
            let mut tokens = vec![zeroize::Zeroizing::new(*upload.token())];
            if let Some(fts) = fallback_tokens_by_id.get(&id) {
                for ft in fts {
                    attachments::push_unique_upload_token(&mut tokens, ft.clone());
                }
            }
            let mut keys = Vec::new();
            if !token_only_cancel_ids.contains(&id) {
                attachments::push_unique_delete_key(
                    &mut keys,
                    zeroize::Zeroizing::new(*upload.key()),
                );
            }
            if let Some(fks) = fallback_keys_by_id.get(&id) {
                for fk in fks {
                    attachments::push_unique_delete_key(&mut keys, fk.clone());
                }
            }
            if let Some((_, rk)) = retained_cancel_delete_keys.get(&id) {
                attachments::push_unique_delete_key(&mut keys, rk.clone());
            }
            filter_out_refused(&id, &mut keys, &mut tokens);
            merge_peerless_pending_attachment_delete(
                &mut state.pending_attachment_deletes,
                id,
                &keys,
                &tokens,
                only_if_incomplete,
            );
        }
        for (_, id, key) in &completed_deletes {
            if peeked_drop_local_confirmed_ids.contains(id) {
                continue;
            }
            let only_if_incomplete =
                announced_auto_cancel_ids.contains(id) && !explicit_cancel_ids.contains(id);
            if only_if_incomplete && self.uploads.is_server_completed(id) {
                continue;
            }
            let mut keys = vec![key.clone()];
            if let Some(fks) = fallback_keys_by_id.get(id) {
                for fk in fks {
                    attachments::push_unique_delete_key(&mut keys, fk.clone());
                }
            }
            if let Some((_, rk)) = retained_cancel_delete_keys.get(id) {
                attachments::push_unique_delete_key(&mut keys, rk.clone());
            }
            let mut tokens = Vec::new();
            if let Some(fts) = fallback_tokens_by_id.get(id) {
                for ft in fts {
                    attachments::push_unique_upload_token(&mut tokens, ft.clone());
                }
            }
            filter_out_refused(id, &mut keys, &mut tokens);
            merge_peerless_pending_attachment_delete(
                &mut state.pending_attachment_deletes,
                *id,
                &keys,
                &tokens,
                only_if_incomplete,
            );
        }
        for peeked in peeked_peer_deletes {
            if peeked_drop_local_confirmed_ids.contains(&peeked.id) {
                continue;
            }
            let only_if_incomplete =
                peeked.only_if_incomplete && !explicit_cancel_ids.contains(&peeked.id);
            if only_if_incomplete && self.uploads.is_server_completed(&peeked.id) {
                continue;
            }
            let mut keys = peeked.keys;
            if let Some(fks) = fallback_keys_by_id.get(&peeked.id) {
                for fk in fks {
                    attachments::push_unique_delete_key(&mut keys, fk.clone());
                }
            }
            if let Some((_, rk)) = retained_cancel_delete_keys.get(&peeked.id) {
                attachments::push_unique_delete_key(&mut keys, rk.clone());
            }
            let mut tokens = peeked.tokens;
            if let Some(fts) = fallback_tokens_by_id.get(&peeked.id) {
                for ft in fts {
                    attachments::push_unique_upload_token(&mut tokens, ft.clone());
                }
            }
            filter_out_refused(&peeked.id, &mut keys, &mut tokens);
            merge_peerless_pending_attachment_delete(
                &mut state.pending_attachment_deletes,
                peeked.id,
                &keys,
                &tokens,
                only_if_incomplete,
            );
        }
        for rb in self.uploads.pending_cancel_rollbacks_for_peer(&peer) {
            if rb.pending.has_started_state()
                && let Ok(id_arr) = <[u8; 16]>::try_from(rb.pending.id.as_slice())
                && !peeked_drop_local_confirmed_ids.contains(&id_arr)
            {
                let mut keys = Vec::new();
                let mut tokens = Vec::new();
                if let Some(tok) = attachments::copy_zeroizing_array::<
                    { session::attachment::TOKEN_LENGTH },
                >(&rb.pending.token)
                {
                    attachments::push_unique_upload_token(&mut tokens, tok);
                }
                if let Some(k) = attachments::copy_zeroizing_array::<32>(&rb.pending.key) {
                    attachments::push_unique_delete_key(&mut keys, k);
                }
                if let Some((_, rk)) = retained_cancel_delete_keys.get(&id_arr) {
                    attachments::push_unique_delete_key(&mut keys, rk.clone());
                }
                filter_out_refused(&id_arr, &mut keys, &mut tokens);
                merge_peerless_pending_attachment_delete(
                    &mut state.pending_attachment_deletes,
                    id_arr,
                    &keys,
                    &tokens,
                    false,
                );
            }
        }
        // R52-P2-2: Merge `durable_peer_deletes` AFTER `unfinished`, `completed_deletes`,
        // `peek_peer_pending_server_deletes`, and `pending_cancel_rollbacks` so any
        // credentialless unconditional row for `peer` upgrades and preserves unconditional intent
        // onto the peerless row merged from `peer`'s other queues (or onto surviving sibling rows).
        for (del_id, del_keys, del_tokens, only_if_incomplete) in &durable_peer_deletes {
            if peeked_drop_local_confirmed_ids.contains(del_id) {
                continue;
            }
            // R59-P2-6: Upgrade a conditional durable-only row to unconditional when cross-peer
            // in-memory unconditional intent for `del_id` was recorded in `explicit_cancel_ids`.
            let effective_only_if_incomplete =
                *only_if_incomplete && !explicit_cancel_ids.contains(del_id);
            let mut filtered_keys = del_keys.clone();
            let mut filtered_tokens = del_tokens.clone();
            filter_out_refused(del_id, &mut filtered_keys, &mut filtered_tokens);
            merge_peerless_pending_attachment_delete(
                &mut state.pending_attachment_deletes,
                *del_id,
                &filtered_keys,
                &filtered_tokens,
                effective_only_if_incomplete,
            );
        }
        state.contacts.retain(|contact| contact.peer != peer);
        state.farewells.extend(farewell);
        let deferred = inner.deferred_record_without_peer(&peer);
        let was_isolated = inner.is_isolated_peer(&peer);
        if let Err(e) = inner.forget_peer(&peer, state, deferred).await {
            if let Some(snapshot) = snapshot {
                inner.roll_back(&peer, snapshot)?;
            }
            return Err(describe(&e));
        }
        // R73-P3-3: Commit the peeked grant version to live `inner.client` strictly after
        // `forget_peer` commits durably to the vault.
        let _ = inner.client.allocate_grant_version();
        if !self.is_live(vgen) {
            return Err("locked".into());
        }
        // R57-P2-8: Mirror the cross-peer `deleted_attachments` tombstones committed inside
        // `forget_peer` into live/isolated in-memory contacts and record confirmed relay deletion
        // so sibling peers flushing immediately never wedge behind `is_cancelled`.
        for &(cid, other_peer, _, exp) in &drop_local_live_tombstones {
            if let Some(c) = inner.contacts.iter_mut().find(|c| c.peer == other_peer) {
                c.record_deleted_attachment_defensive(&cid, exp, server_now_for_delete);
            }
        }
        for &(cid, iso_peer, iso_gen, exp) in &drop_local_iso_tombstones {
            if let Some(iso) = inner.isolated_contacts.iter_mut().find(|iso| {
                iso.peer.as_slice() == iso_peer.as_slice() && iso.conversation_gen == iso_gen
            }) {
                contact::record_deleted_attachment_defensive_in_state(
                    iso,
                    &cid,
                    exp,
                    server_now_for_delete,
                );
            }
        }
        for &cid in &peeked_drop_local_confirmed_ids {
            explicit_cancel_ids.insert(cid);
            self.uploads.record_confirmed_deleted(cid);
        }
        // R56-P2-6: Promote unconditional queued AND Loop-1 in-flight `pending_server_deletes`
        // seen via `peek_peer_pending_server_deletes` into `upload_ids` / `explicit_cancel_ids`
        // once `forget_peer` commits so global cancellation and sibling UI pruning do not miss
        // Loop-1 in-flight entries that `take_peer_pending_server_deletes` cannot see.
        for peeked_id in peeked_unconditional_ids {
            upload_ids.insert(peeked_id);
            explicit_cancel_ids.insert(peeked_id);
        }
        for (del_id, del_keys, del_tokens, del_only_if_incomplete) in durable_peer_deletes {
            if peeked_drop_local_confirmed_ids.contains(&del_id) {
                continue;
            }
            upload_ids.insert(del_id);
            if !del_only_if_incomplete || explicit_cancel_ids.contains(&del_id) {
                explicit_cancel_ids.insert(del_id);
            } else {
                announced_auto_cancel_ids.insert(del_id);
            }
            // R40-P2-4 + R41-P2-9 + R42-P2-11 + R43-P2-11 + R44-P2-11: Preserve ALL distinct
            // tag-25 keys (`key` + `extra_keys`) AND every distinct durable 16-byte upload token
            // (`upload_token` + `extra_upload_tokens`).
            for del_key in &del_keys {
                attachments::push_unique_delete_key(
                    fallback_keys_by_id.entry(del_id).or_default(),
                    del_key.clone(),
                );
            }
            let mut del_tokens_iter = del_tokens.into_iter();
            if let Some(tok) = del_tokens_iter.next() {
                if !unfinished_ids.contains(&del_id) {
                    if completed_delete_ids.remove(&del_id) {
                        let mut i = 0;
                        while i < completed_deletes.len() {
                            if completed_deletes[i].1 == del_id {
                                let (_, _, old_key) = completed_deletes.remove(i);
                                attachments::push_unique_delete_key(
                                    fallback_keys_by_id.entry(del_id).or_default(),
                                    old_key,
                                );
                            } else {
                                i += 1;
                            }
                        }
                    }
                    unfinished_ids.insert(del_id);
                    token_only_cancel_ids.insert(del_id);
                    unfinished.push((
                        "attachment".to_string(),
                        attachments::upload_for_cancel_token(del_id, tok),
                    ));
                } else {
                    attachments::push_unique_upload_token(
                        fallback_tokens_by_id.entry(del_id).or_default(),
                        tok,
                    );
                }
                for extra_tok in del_tokens_iter {
                    attachments::push_unique_upload_token(
                        fallback_tokens_by_id.entry(del_id).or_default(),
                        extra_tok,
                    );
                }
            } else if !unfinished_ids.contains(&del_id)
                && completed_delete_ids.insert(del_id)
                && let Some(primary) = del_keys.into_iter().next()
            {
                completed_deletes.push(("attachment".to_string(), del_id, primary));
            }
        }
        self.queue.clear_approval_backoff(&peer);
        self.queue.prune_peer_flush_lock(&peer);
        // Its uploads stop, as cancelled, and keep nothing more: the vault forgot them with the
        // chat, which `may_keep` now tells them is gone.
        upload_ids.extend(self.ui.uploads.with_untracked(|uploads| {
            uploads
                .iter()
                .filter(|upload| upload.peer == peer)
                .map(|upload| upload.id)
                .collect::<Vec<_>>()
        }));
        // R20-P2-6 + R21-P2-8 + R44-P3-2: Pick up any explicit cancellation or rollback marked
        // while `forget_peer` itself was awaiting IDB, using retained `vault_uploads_by_id`
        // tokens/keys AND pre-resolved `retained_cancel_delete_keys` before clearing per-peer
        // markers.
        for cancel_id in self
            .uploads
            .pending_cancels_for_peer(&peer)
            .into_iter()
            .chain(
                self.uploads
                    .active_started_cancels_for_peer(&peer, live_conv_gen),
            )
        {
            if peeked_drop_local_confirmed_ids.contains(&cancel_id) {
                continue;
            }
            upload_ids.insert(cancel_id);
            if !targets_non_waiting(&cancel_id) {
                continue;
            }
            let mut retained_entry = retained_cancel_delete_keys.remove(&cancel_id);
            if let Some((name, primary, extras)) =
                retained_waiting_only_delete_keys.remove(&cancel_id)
            {
                for extra in extras {
                    attachments::push_unique_delete_key(
                        fallback_keys_by_id.entry(cancel_id).or_default(),
                        extra,
                    );
                }
                if retained_entry.is_none() {
                    retained_entry = Some((name, primary));
                } else {
                    attachments::push_unique_delete_key(
                        fallback_keys_by_id.entry(cancel_id).or_default(),
                        primary,
                    );
                }
            }
            let has_started_evidence = vault_uploads_by_id.contains_key(&cancel_id)
                || forget_only_vault_uploads_by_id.contains_key(&cancel_id)
                || retained_entry.is_some()
                || tracked_checkpoints
                    .iter()
                    .any(|cp| cp.id.as_slice() == cancel_id.as_slice() && cp.has_started_state())
                || peer_started_outbox_ids.contains(&cancel_id)
                || self
                    .uploads
                    .server_completed_for_peer(&peer)
                    .contains(&cancel_id)
                || unfinished_ids.contains(&cancel_id)
                || completed_delete_ids.contains(&cancel_id);
            if has_started_evidence {
                explicit_cancel_ids.insert(cancel_id);
            }
            if let Some(pending) = vault_uploads_by_id
                .get(&cancel_id)
                .or_else(|| forget_only_vault_uploads_by_id.get(&cancel_id))
            {
                if let Some((_, retained_key)) = &retained_entry {
                    attachments::push_unique_delete_key(
                        fallback_keys_by_id.entry(cancel_id).or_default(),
                        retained_key.clone(),
                    );
                }
                if let Ok(upload) = upload_of(pending) {
                    if unfinished_ids.insert(cancel_id) {
                        if completed_delete_ids.remove(&cancel_id) {
                            let mut i = 0;
                            while i < completed_deletes.len() {
                                if completed_deletes[i].1 == cancel_id {
                                    let (_, _, old_key) = completed_deletes.remove(i);
                                    attachments::push_unique_delete_key(
                                        fallback_keys_by_id.entry(cancel_id).or_default(),
                                        old_key,
                                    );
                                } else {
                                    i += 1;
                                }
                            }
                        }
                        unfinished.push((pending.name.clone(), upload));
                    } else {
                        attachments::push_unique_upload_token(
                            fallback_tokens_by_id.entry(cancel_id).or_default(),
                            zeroize::Zeroizing::new(*upload.token()),
                        );
                        attachments::push_unique_delete_key(
                            fallback_keys_by_id.entry(cancel_id).or_default(),
                            zeroize::Zeroizing::new(*upload.key()),
                        );
                    }
                } else if let Some(tok) = attachments::copy_zeroizing_array::<
                    { session::attachment::TOKEN_LENGTH },
                >(&pending.token)
                {
                    if let Some(key) = attachments::copy_zeroizing_array::<32>(&pending.key) {
                        attachments::push_unique_delete_key(
                            fallback_keys_by_id.entry(cancel_id).or_default(),
                            key,
                        );
                    }
                    if unfinished_ids.insert(cancel_id) {
                        if completed_delete_ids.remove(&cancel_id) {
                            let mut i = 0;
                            while i < completed_deletes.len() {
                                if completed_deletes[i].1 == cancel_id {
                                    let (_, _, old_key) = completed_deletes.remove(i);
                                    attachments::push_unique_delete_key(
                                        fallback_keys_by_id.entry(cancel_id).or_default(),
                                        old_key,
                                    );
                                } else {
                                    i += 1;
                                }
                            }
                        }
                        token_only_cancel_ids.insert(cancel_id);
                        unfinished.push((
                            pending.name.clone(),
                            attachments::upload_for_cancel_token(cancel_id, tok),
                        ));
                    } else {
                        attachments::push_unique_upload_token(
                            fallback_tokens_by_id.entry(cancel_id).or_default(),
                            tok,
                        );
                    }
                } else {
                    let pending_key = attachments::copy_zeroizing_array::<32>(&pending.key);
                    if let Some(ref key) = pending_key {
                        attachments::push_unique_delete_key(
                            fallback_keys_by_id.entry(cancel_id).or_default(),
                            key.clone(),
                        );
                    }
                    if !unfinished_ids.contains(&cancel_id)
                        && !completed_delete_ids.contains(&cancel_id)
                    {
                        if let Some((name, key)) = retained_entry {
                            completed_delete_ids.insert(cancel_id);
                            completed_deletes.push((name, cancel_id, key));
                        } else if let Some(key) = pending_key {
                            completed_delete_ids.insert(cancel_id);
                            completed_deletes.push((pending.name.clone(), cancel_id, key));
                        }
                    }
                }
            } else if let Some((name, key)) = retained_entry {
                attachments::push_unique_delete_key(
                    fallback_keys_by_id.entry(cancel_id).or_default(),
                    key.clone(),
                );
                if !unfinished_ids.contains(&cancel_id)
                    && !completed_delete_ids.contains(&cancel_id)
                {
                    completed_delete_ids.insert(cancel_id);
                    completed_deletes.push((name, cancel_id, key));
                }
            }
        }
        for rb in self.uploads.pending_cancel_rollbacks_for_peer(&peer) {
            if let Ok(id_arr) = <[u8; 16]>::try_from(rb.pending.id.as_slice()) {
                if peeked_drop_local_confirmed_ids.contains(&id_arr) {
                    continue;
                }
                upload_ids.insert(id_arr);
                if rb.pending.has_started_state() {
                    explicit_cancel_ids.insert(id_arr);
                    if let Ok(upload) = upload_of(&rb.pending) {
                        if unfinished_ids.insert(id_arr) {
                            if completed_delete_ids.remove(&id_arr) {
                                let mut i = 0;
                                while i < completed_deletes.len() {
                                    if completed_deletes[i].1 == id_arr {
                                        let (_, _, old_key) = completed_deletes.remove(i);
                                        attachments::push_unique_delete_key(
                                            fallback_keys_by_id.entry(id_arr).or_default(),
                                            old_key,
                                        );
                                    } else {
                                        i += 1;
                                    }
                                }
                            }
                            unfinished.push((rb.pending.name.clone(), upload));
                        } else {
                            attachments::push_unique_upload_token(
                                fallback_tokens_by_id.entry(id_arr).or_default(),
                                zeroize::Zeroizing::new(*upload.token()),
                            );
                            attachments::push_unique_delete_key(
                                fallback_keys_by_id.entry(id_arr).or_default(),
                                zeroize::Zeroizing::new(*upload.key()),
                            );
                        }
                    } else if let Some(tok) = attachments::copy_zeroizing_array::<
                        { session::attachment::TOKEN_LENGTH },
                    >(&rb.pending.token)
                    {
                        if let Some(key) = attachments::copy_zeroizing_array::<32>(&rb.pending.key)
                        {
                            attachments::push_unique_delete_key(
                                fallback_keys_by_id.entry(id_arr).or_default(),
                                key,
                            );
                        }
                        if unfinished_ids.insert(id_arr) {
                            if completed_delete_ids.remove(&id_arr) {
                                let mut i = 0;
                                while i < completed_deletes.len() {
                                    if completed_deletes[i].1 == id_arr {
                                        let (_, _, old_key) = completed_deletes.remove(i);
                                        attachments::push_unique_delete_key(
                                            fallback_keys_by_id.entry(id_arr).or_default(),
                                            old_key,
                                        );
                                    } else {
                                        i += 1;
                                    }
                                }
                            }
                            token_only_cancel_ids.insert(id_arr);
                            unfinished.push((
                                rb.pending.name.clone(),
                                attachments::upload_for_cancel_token(id_arr, tok),
                            ));
                        } else {
                            attachments::push_unique_upload_token(
                                fallback_tokens_by_id.entry(id_arr).or_default(),
                                tok,
                            );
                        }
                    } else if let Some(key) =
                        attachments::copy_zeroizing_array::<32>(&rb.pending.key)
                    {
                        if !unfinished_ids.contains(&id_arr) && completed_delete_ids.insert(id_arr)
                        {
                            completed_deletes.push((rb.pending.name.clone(), id_arr, key));
                        } else {
                            attachments::push_unique_delete_key(
                                fallback_keys_by_id.entry(id_arr).or_default(),
                                key,
                            );
                        }
                    } else if !unfinished_ids.contains(&id_arr)
                        && !completed_delete_ids.contains(&id_arr)
                        && let Some((name, key)) = retained_cancel_delete_keys.remove(&id_arr)
                    {
                        completed_delete_ids.insert(id_arr);
                        completed_deletes.push((name, id_arr, key));
                    }
                }
            }
        }
        // R36-P2-5 + R36-P2-6 + R41-P2-9 + R41-P3-3 + R43-P2-11 + R56-P2-2: Drain any queued
        // `pending_server_deletes` for `peer` strictly AFTER `forget_peer` commits so a failed
        // `forget_peer` never loses pending relay cleanups, deduplicating `CancelUpload` against
        // `completed_delete_ids`, preserving EVERY distinct key AND upload token, AND retaining
        // drained `DropLocalOnly` jobs with `clear_scope != None` as peerless `([0u8; 32], Orphan)`
        // retries so surviving sibling peers still receive cross-peer tombstones and peerless
        // tag-25 clearing in `sync()` Loop 1.
        let mut peerless_drop_local_jobs: Vec<ServerDeleteJob> = Vec::new();
        let mut pre_rejected_keys_by_id = seed_refused_keys_by_id;
        let mut pre_rejected_tokens_by_id = seed_refused_tokens_by_id;
        let mut drained_recheck_by_id: HashMap<[u8; 16], bool> = HashMap::new();
        for job in self.uploads.take_peer_pending_server_deletes(&peer) {
            upload_ids.insert(job.id);
            for rk in job.pre_rejected_keys {
                attachments::push_unique_delete_key(
                    pre_rejected_keys_by_id.entry(job.id).or_default(),
                    rk,
                );
            }
            for rt in job.pre_rejected_upload_tokens {
                attachments::push_unique_upload_token(
                    pre_rejected_tokens_by_id.entry(job.id).or_default(),
                    rt,
                );
            }
            for fb in job.fallback_delete_keys {
                attachments::push_unique_delete_key(
                    fallback_keys_by_id.entry(job.id).or_default(),
                    fb,
                );
            }
            for ft in job.fallback_upload_tokens {
                attachments::push_unique_upload_token(
                    fallback_tokens_by_id.entry(job.id).or_default(),
                    ft,
                );
            }
            match job.kind {
                attachments::ServerDeleteKind::CancelUpload(upload) => {
                    explicit_cancel_ids.insert(job.id);
                    if completed_delete_ids.remove(&job.id) {
                        let mut i = 0;
                        while i < completed_deletes.len() {
                            if completed_deletes[i].1 == job.id {
                                let (_, _, old_key) = completed_deletes.remove(i);
                                attachments::push_unique_delete_key(
                                    fallback_keys_by_id.entry(job.id).or_default(),
                                    old_key,
                                );
                            } else {
                                i += 1;
                            }
                        }
                    }
                    if unfinished_ids.insert(job.id) {
                        unfinished.push((job.name, upload));
                    } else {
                        attachments::push_unique_upload_token(
                            fallback_tokens_by_id.entry(job.id).or_default(),
                            zeroize::Zeroizing::new(*upload.token()),
                        );
                        attachments::push_unique_delete_key(
                            fallback_keys_by_id.entry(job.id).or_default(),
                            zeroize::Zeroizing::new(*upload.key()),
                        );
                    }
                }
                attachments::ServerDeleteKind::CancelUploadToken(upload) => {
                    explicit_cancel_ids.insert(job.id);
                    if completed_delete_ids.remove(&job.id) {
                        let mut i = 0;
                        while i < completed_deletes.len() {
                            if completed_deletes[i].1 == job.id {
                                let (_, _, old_key) = completed_deletes.remove(i);
                                attachments::push_unique_delete_key(
                                    fallback_keys_by_id.entry(job.id).or_default(),
                                    old_key,
                                );
                            } else {
                                i += 1;
                            }
                        }
                    }
                    if unfinished_ids.insert(job.id) {
                        token_only_cancel_ids.insert(job.id);
                        unfinished.push((job.name, upload));
                    } else {
                        attachments::push_unique_upload_token(
                            fallback_tokens_by_id.entry(job.id).or_default(),
                            zeroize::Zeroizing::new(*upload.token()),
                        );
                    }
                }
                attachments::ServerDeleteKind::CancelUploadTokenIfIncomplete(upload) => {
                    if completed_delete_ids.remove(&job.id) {
                        let mut i = 0;
                        while i < completed_deletes.len() {
                            if completed_deletes[i].1 == job.id {
                                let (_, _, old_key) = completed_deletes.remove(i);
                                attachments::push_unique_delete_key(
                                    fallback_keys_by_id.entry(job.id).or_default(),
                                    old_key,
                                );
                            } else {
                                i += 1;
                            }
                        }
                    }
                    if unfinished_ids.insert(job.id) {
                        announced_auto_cancel_ids.insert(job.id);
                        token_only_cancel_ids.insert(job.id);
                        unfinished.push((job.name, upload));
                    } else {
                        attachments::push_unique_upload_token(
                            fallback_tokens_by_id.entry(job.id).or_default(),
                            zeroize::Zeroizing::new(*upload.token()),
                        );
                    }
                }
                attachments::ServerDeleteKind::DeleteCompleted(key) => {
                    explicit_cancel_ids.insert(job.id);
                    if !unfinished_ids.contains(&job.id) && completed_delete_ids.insert(job.id) {
                        completed_deletes.push((job.name, job.id, key));
                    } else {
                        attachments::push_unique_delete_key(
                            fallback_keys_by_id.entry(job.id).or_default(),
                            key,
                        );
                    }
                }
                attachments::ServerDeleteKind::DeleteCompletedIfIncomplete(key) => {
                    if !unfinished_ids.contains(&job.id) && completed_delete_ids.insert(job.id) {
                        announced_auto_cancel_ids.insert(job.id);
                        completed_deletes.push((job.name, job.id, key));
                    } else {
                        attachments::push_unique_delete_key(
                            fallback_keys_by_id.entry(job.id).or_default(),
                            key,
                        );
                    }
                }
                attachments::ServerDeleteKind::RecheckPendingCredentials {
                    only_if_incomplete,
                    rejected_keys,
                    rejected_upload_tokens,
                } => {
                    if !only_if_incomplete {
                        explicit_cancel_ids.insert(job.id);
                    }
                    for rk in rejected_keys {
                        attachments::push_unique_delete_key(
                            pre_rejected_keys_by_id.entry(job.id).or_default(),
                            rk,
                        );
                    }
                    for rt in rejected_upload_tokens {
                        attachments::push_unique_upload_token(
                            pre_rejected_tokens_by_id.entry(job.id).or_default(),
                            rt,
                        );
                    }
                    drained_recheck_by_id
                        .entry(job.id)
                        .and_modify(|cond| *cond &= only_if_incomplete)
                        .or_insert(only_if_incomplete);
                }
                attachments::ServerDeleteKind::ForgetOnly => {}
                attachments::ServerDeleteKind::DropLocalOnly {
                    clear_scope,
                    relay_deleted,
                    ..
                } => {
                    if clear_scope != attachments::DurableClearScope::None {
                        if clear_scope == attachments::DurableClearScope::All && relay_deleted {
                            explicit_cancel_ids.insert(job.id);
                            self.uploads.record_confirmed_deleted(job.id);
                        }
                        if !(clear_scope == attachments::DurableClearScope::All
                            && relay_deleted
                            && peeked_drop_local_confirmed_ids.contains(&job.id))
                        {
                            peerless_drop_local_jobs.push(ServerDeleteJob::for_drop_local_only(
                                inner.server.clone(),
                                job.id,
                                None,
                                attachments::DeleteJobTarget::Orphan,
                                clear_scope,
                                false,
                                relay_deleted,
                                false,
                            ));
                        }
                    }
                }
            }
        }
        // R21-P2-6 + R22-P2-8 + R40-P2-4 + R41-P2-9 + R43-P2-11: Drop any non-explicit announced
        // auto-cancel whose final `PutChunk` succeeded locally during `delete_inner`'s vault
        // awaits, mark remaining non-explicit announced auto-cancels `only_if_incomplete = true`,
        // and attach EVERY distinct independent fallback key AND upload token for `Protocol`
        // recovery.
        let collect_fallbacks = |id: &[u8; 16], exclude: Option<&[u8; 32]>| {
            let mut out = Vec::new();
            let pre_rk = pre_rejected_keys_by_id
                .get(id)
                .map(Vec::as_slice)
                .unwrap_or(&[]);
            if let Some(keys) = fallback_keys_by_id.get(id) {
                for k in keys {
                    if exclude.is_none_or(|ex| k.as_slice() != ex.as_slice())
                        && !pre_rk.iter().any(|r| r.as_slice() == k.as_slice())
                    {
                        attachments::push_unique_delete_key(&mut out, k.clone());
                    }
                }
            }
            if let Some((_, k)) = retained_cancel_delete_keys.get(id)
                && exclude.is_none_or(|ex| k.as_slice() != ex.as_slice())
                && !pre_rk.iter().any(|r| r.as_slice() == k.as_slice())
            {
                attachments::push_unique_delete_key(&mut out, k.clone());
            }
            out
        };
        let collect_token_fallbacks =
            |id: &[u8; 16], exclude: Option<&[u8; session::attachment::TOKEN_LENGTH]>| {
                let mut out = Vec::new();
                let pre_rt = pre_rejected_tokens_by_id
                    .get(id)
                    .map(Vec::as_slice)
                    .unwrap_or(&[]);
                if let Some(tokens) = fallback_tokens_by_id.get(id) {
                    for t in tokens {
                        if exclude.is_none_or(|ex| t.as_slice() != ex.as_slice())
                            && !pre_rt.iter().any(|r| r.as_slice() == t.as_slice())
                        {
                            attachments::push_unique_upload_token(&mut out, t.clone());
                        }
                    }
                }
                out
            };
        let mut promoted_completed_from_unfinished: Vec<CompletedPeerDelete> = Vec::new();
        let mut promoted_unfinished_from_completed: Vec<UnfinishedPeerDelete> = Vec::new();
        let mut detached_harvest_rechecks: Vec<attachments::DetachedServerDelete> = Vec::new();
        let mut runnable_delete_ids: HashSet<[u8; 16]> = HashSet::new();
        let mut unfinished: Vec<UnfinishedPeerDelete> = unfinished
            .into_iter()
            .filter_map(|(name, upload)| {
                let id = *upload.id();
                if peeked_drop_local_confirmed_ids.contains(&id) {
                    return None;
                }
                let is_announced_auto =
                    announced_auto_cancel_ids.contains(&id) && !explicit_cancel_ids.contains(&id);
                if is_announced_auto && self.uploads.is_server_completed(&id) {
                    return None;
                }
                let pre_rk = pre_rejected_keys_by_id
                    .get(&id)
                    .map(Vec::as_slice)
                    .unwrap_or(&[]);
                let pre_rt = pre_rejected_tokens_by_id
                    .get(&id)
                    .map(Vec::as_slice)
                    .unwrap_or(&[]);
                let tok_rejected = pre_rt
                    .iter()
                    .any(|r| r.as_slice() == upload.token().as_slice());
                let key_valid = !token_only_cancel_ids.contains(&id)
                    && !pre_rk
                        .iter()
                        .any(|r| r.as_slice() == upload.key().as_slice());
                let mut fallbacks = collect_fallbacks(&id, key_valid.then(|| upload.key()));
                let mut fallback_tokens = collect_token_fallbacks(&id, Some(upload.token()));
                if !tok_rejected {
                    runnable_delete_ids.insert(id);
                    Some((
                        name,
                        upload,
                        is_announced_auto,
                        key_valid,
                        fallbacks,
                        fallback_tokens,
                    ))
                } else {
                    if key_valid {
                        attachments::push_unique_delete_key(
                            &mut fallbacks,
                            zeroize::Zeroizing::new(*upload.key()),
                        );
                    }
                    if !fallback_tokens.is_empty() {
                        let next_tok = fallback_tokens.remove(0);
                        runnable_delete_ids.insert(id);
                        Some((
                            name,
                            attachments::upload_for_cancel_token(id, next_tok),
                            is_announced_auto,
                            false,
                            fallbacks,
                            fallback_tokens,
                        ))
                    } else if !fallbacks.is_empty() {
                        let next_key = fallbacks.remove(0);
                        runnable_delete_ids.insert(id);
                        promoted_completed_from_unfinished.push((
                            name,
                            id,
                            next_key,
                            is_announced_auto,
                            fallbacks,
                            Vec::new(),
                        ));
                        None
                    } else {
                        detached_harvest_rechecks.push(attachments::DetachedServerDelete {
                            server: inner.server.clone(),
                            id,
                            kind: attachments::DetachedServerDeleteKind::HarvestRecheck {
                                only_if_incomplete: is_announced_auto,
                            },
                            fallback_delete_keys: Vec::new(),
                            fallback_upload_tokens: Vec::new(),
                            pre_rejected_keys: pre_rk.to_vec(),
                            pre_rejected_upload_tokens: pre_rt.to_vec(),
                        });
                        None
                    }
                }
            })
            .collect();
        let mut completed_deletes: Vec<CompletedPeerDelete> = completed_deletes
            .into_iter()
            .filter_map(|(name, id, key)| {
                if peeked_drop_local_confirmed_ids.contains(&id) {
                    return None;
                }
                let is_announced_auto =
                    announced_auto_cancel_ids.contains(&id) && !explicit_cancel_ids.contains(&id);
                if is_announced_auto && self.uploads.is_server_completed(&id) {
                    return None;
                }
                let pre_rk = pre_rejected_keys_by_id
                    .get(&id)
                    .map(Vec::as_slice)
                    .unwrap_or(&[]);
                let pre_rt = pre_rejected_tokens_by_id
                    .get(&id)
                    .map(Vec::as_slice)
                    .unwrap_or(&[]);
                let key_rejected = pre_rk.iter().any(|r| r.as_slice() == key.as_slice());
                let mut fallbacks = collect_fallbacks(&id, Some(&key));
                let mut fallback_tokens = collect_token_fallbacks(&id, None);
                if !key_rejected {
                    runnable_delete_ids.insert(id);
                    Some((name, id, key, is_announced_auto, fallbacks, fallback_tokens))
                } else if !fallback_tokens.is_empty() {
                    let next_tok = fallback_tokens.remove(0);
                    runnable_delete_ids.insert(id);
                    promoted_unfinished_from_completed.push((
                        name,
                        attachments::upload_for_cancel_token(id, next_tok),
                        is_announced_auto,
                        false,
                        fallbacks,
                        fallback_tokens,
                    ));
                    None
                } else if !fallbacks.is_empty() {
                    let next_key = fallbacks.remove(0);
                    runnable_delete_ids.insert(id);
                    Some((name, id, next_key, is_announced_auto, fallbacks, Vec::new()))
                } else {
                    detached_harvest_rechecks.push(attachments::DetachedServerDelete {
                        server: inner.server.clone(),
                        id,
                        kind: attachments::DetachedServerDeleteKind::HarvestRecheck {
                            only_if_incomplete: is_announced_auto,
                        },
                        fallback_delete_keys: Vec::new(),
                        fallback_upload_tokens: Vec::new(),
                        pre_rejected_keys: pre_rk.to_vec(),
                        pre_rejected_upload_tokens: pre_rt.to_vec(),
                    });
                    None
                }
            })
            .collect();
        unfinished.extend(promoted_unfinished_from_completed);
        completed_deletes.extend(promoted_completed_from_unfinished);
        for (id, only_if_incomplete) in drained_recheck_by_id {
            if runnable_delete_ids.contains(&id)
                || peeked_drop_local_confirmed_ids.contains(&id)
                || self.uploads.is_confirmed_deleted(&id)
            {
                continue;
            }
            let effective_only_if_incomplete =
                only_if_incomplete && !explicit_cancel_ids.contains(&id);
            detached_harvest_rechecks.push(attachments::DetachedServerDelete {
                server: inner.server.clone(),
                id,
                kind: attachments::DetachedServerDeleteKind::HarvestRecheck {
                    only_if_incomplete: effective_only_if_incomplete,
                },
                fallback_delete_keys: Vec::new(),
                fallback_upload_tokens: Vec::new(),
                pre_rejected_keys: pre_rejected_keys_by_id
                    .get(&id)
                    .cloned()
                    .unwrap_or_default(),
                pre_rejected_upload_tokens: pre_rejected_tokens_by_id
                    .get(&id)
                    .cloned()
                    .unwrap_or_default(),
            });
        }
        // R52-P2-4 + R53-P2-9: Mark `id` globally cancelled / clear `server_completed` ONLY when
        // deleting `peer` schedules an unconditional cancellation/deletion for `id` (explicit
        // cancel, failed/gone upload, unannounced STARTED upload, or unconditional durable delete).
        // For conditional (`only_if_incomplete`) announced auto-cancels AND preserved already-
        // completed uploads (`should_cancel == false`), use peer-scoped `mark_peer_cancelled` so
        // deleting Peer A aborts Peer A's own upload tasks without blocking another live peer's
        // outbox or completed announcement.
        let mut unconditional_cancel_ids: HashSet<[u8; 16]> = explicit_cancel_ids.clone();
        for (_, upload, only_if_incomplete, _, _, _) in &unfinished {
            if !*only_if_incomplete {
                unconditional_cancel_ids.insert(*upload.id());
            }
        }
        for (_, id, _, only_if_incomplete, _, _) in &completed_deletes {
            if !*only_if_incomplete {
                unconditional_cancel_ids.insert(*id);
            }
        }
        // R68-P2-6: Also include unconditional `detached_harvest_rechecks` (e.g. unannounced
        // `UPLOAD_STATE_STARTED` uploads whose credentials were already refused) so non-waiting
        // sibling cancellation and UI eviction still apply.
        for recheck in &detached_harvest_rechecks {
            if !recheck.kind.is_conditional() {
                unconditional_cancel_ids.insert(recheck.id);
            }
        }
        for id in upload_ids {
            self.uploads.mark_peer_cancelled(peer, id);
            if unconditional_cancel_ids.contains(&id) {
                self.uploads.mark_non_waiting_cancelled(id);
                self.uploads.clear_server_completed(&id);
            }
            self.remove_attachment_caches(&peer, &id);
        }
        // R55-P2-6 + R66-P1-2: Also globally cancel non-waiting uploads and drop dead non-waiting
        // sibling UI cards for any unconditional cancel ID sourced from durable tag 25 /
        // `pending_server_deletes` (even after `forget_upload`), while preserving any other peer's
        // independent client-local `UPLOAD_STATE_WAITING` placeholder sharing `id`.
        for id in &unconditional_cancel_ids {
            self.uploads.mark_non_waiting_cancelled(*id);
            self.uploads.clear_server_completed(id);
        }
        // R80-P2-3: Retire dead `Some(peer)` from `server_completed` for every remaining attachment
        // not unconditionally deleted so recreating a chat with `peer` cannot inherit stale
        // per-peer completion, while preserving peerless global completion for surviving peers or
        // conditional deletes.
        for id in self.uploads.server_completed_for_peer(&peer) {
            let preserve_global = !self.uploads.is_confirmed_deleted(&id)
                && (inner.has_conditional_attachment_delete(&id)
                    || !inner.contacts.is_empty()
                    || !inner.isolated_contacts.is_empty()
                    || detached_harvest_rechecks
                        .iter()
                        .any(|j| j.id == id && j.kind.is_conditional()));
            self.retire_server_completed_for_peer_with_preserve(
                inner,
                &peer,
                &id,
                u64::MAX,
                preserve_global,
            );
        }
        self.purge_peer_transient_state(&peer);
        self.uploads.remove_peer_files(&peer);
        self.uploads.remove_peer_cancel_rollbacks(&peer);
        self.uploads.remove_peer_pending_cancels(&peer);
        self.uploads.remove_peer_pending_server_deletes(&peer);
        for peerless_job in peerless_drop_local_jobs {
            self.uploads
                .insert_pending_server_delete([0u8; 32], peerless_job);
        }
        for recheck_job in detached_harvest_rechecks {
            self.uploads.insert_detached_server_delete(recheck_job);
        }
        self.uploads.remove_peer_pending_gone(&peer);
        self.uploads.clear_peer_upload_tracking(&peer);
        self.media.remove_peer(&peer);
        if self
            .ui
            .streaming
            .with_untracked(|streamed| streamed.as_ref().is_some_and(|s| s.remote.peer == peer))
        {
            self.ui.streaming.set(None);
        }
        self.ui.uploads.update(|uploads| {
            uploads.retain(|upload| {
                upload.peer != peer
                    && (!unconditional_cancel_ids.contains(&upload.id)
                        || upload.waiting_history_index.is_some())
            })
        });
        self.ui.held.update(|held| held.retain(|(p, _)| *p != peer));
        self.ui.gone.update(|gone| gone.retain(|(p, _)| *p != peer));
        // Nor does what waited for a sign-in, which would otherwise hold up a chat started
        // again with the peer, or go to it. Also clear `farewells_wait_sign_in` (`R27-P2-3`) so an
        // explicit interactive deletion retries queued farewells after cross-tab sign-in.
        self.queue.clear_peer_sign_in_wait(&peer);
        self.startup.set_farewells_wait_sign_in(false);
        self.reconcile_waiting_upload_flags(inner);
        self.wake();
        // Only invalidate a queued open targeting the deleted peer; preserve queued navigation to
        // a different peer started while the vault deletion was committing.
        self.open_chat.on_peer_deleted(peer, &self.ui);
        self.refresh_contacts(inner);
        self.ui.isolated_contacts.set(inner.isolated_views());
        if was_isolated {
            self.ui.log(format!(
                "deleted isolated corrupt contact record for {}",
                short(&peer)
            ));
        }
        // R49-P2-1 + R73-P1-6: Persist any racing cancellation/delete that arrived while
        // `forget_peer` was awaiting IDB (or upgraded a conditional delete to unconditional) before
        // releasing R5. If persistence fails, mark `inner.unsaved_state = true`, wake `sync()`,
        // still run the detached relay deletes, and return the persistence error instead of
        // silently succeeding with unpersisted tag-25 state.
        let mut post_forget_save_err: Option<String> = None;
        {
            let mut post_forget_changed = false;
            for (_, upload, only_if_incomplete, key_valid, fallbacks, fallback_tokens) in
                &unfinished
            {
                let mut tokens = vec![zeroize::Zeroizing::new(*upload.token())];
                for ft in fallback_tokens {
                    attachments::push_unique_upload_token(&mut tokens, ft.clone());
                }
                let mut keys = Vec::new();
                if *key_valid {
                    attachments::push_unique_delete_key(
                        &mut keys,
                        zeroize::Zeroizing::new(*upload.key()),
                    );
                }
                for fk in fallbacks {
                    attachments::push_unique_delete_key(&mut keys, fk.clone());
                }
                post_forget_changed |= merge_peerless_pending_attachment_delete(
                    &mut inner.state.pending_attachment_deletes,
                    *upload.id(),
                    &keys,
                    &tokens,
                    *only_if_incomplete,
                );
            }
            for (_, id, key, only_if_incomplete, fallbacks, fallback_tokens) in &completed_deletes {
                let mut keys = vec![key.clone()];
                for fk in fallbacks {
                    attachments::push_unique_delete_key(&mut keys, fk.clone());
                }
                post_forget_changed |= merge_peerless_pending_attachment_delete(
                    &mut inner.state.pending_attachment_deletes,
                    *id,
                    &keys,
                    fallback_tokens,
                    *only_if_incomplete,
                );
            }
            if post_forget_changed {
                if let Err(e) = inner.save_state().await {
                    if !self.is_live(vgen) {
                        return Err("locked".into());
                    }
                    inner.unsaved_state = true;
                    self.wake();
                    post_forget_save_err = Some(describe(&e));
                } else if !self.is_live(vgen) {
                    return Err("locked".into());
                }
            }
        }
        // What the server has of the uploads that never can finish now goes, so that the peer
        // does not wait for the rest; with their upload tokens, which name nobody.
        let server = inner.server.clone();
        drop(guard);
        if !unfinished.is_empty() || !completed_deletes.is_empty() {
            let ui = self.ui;
            let live = self.live_token(vgen);
            let inner_handle = self.inner.clone();
            let detached = self.uploads.detached_server_deletes_handle();
            let peerless_rt = PeerlessDeleteRuntime {
                pending_server_deletes: self.uploads.pending_server_deletes_handle(),
                in_flight_pending_server_deletes: self
                    .uploads
                    .in_flight_pending_server_deletes_handle(),
                detached_server_deletes: detached.clone(),
                in_flight_detached_server_deletes: self
                    .uploads
                    .in_flight_detached_server_deletes_handle(),
                cancelled: self.uploads.cancelled_handle(),
                paused_for_sign_in: self.uploads.paused_for_sign_in_handle(),
                server_completed: self.uploads.server_completed_handle(),
                confirmed_deleted_ids: self.uploads.confirmed_deleted_ids_handle(),
                refused_delete_creds: self.uploads.refused_delete_creds_handle(),
            };
            let active_deletes = self.uploads.active_server_deletes_handle();
            #[cfg(target_arch = "wasm32")]
            spawn_local(async move {
                run_deleted_peer_server_deletes_with_refused(
                    ui,
                    live,
                    inner_handle,
                    detached,
                    peerless_rt,
                    active_deletes,
                    server,
                    unfinished,
                    completed_deletes,
                    pre_rejected_keys_by_id,
                    pre_rejected_tokens_by_id,
                )
                .await;
            });
            #[cfg(not(target_arch = "wasm32"))]
            {
                run_deleted_peer_server_deletes_with_refused(
                    ui,
                    live,
                    inner_handle,
                    detached,
                    peerless_rt,
                    active_deletes,
                    server,
                    unfinished,
                    completed_deletes,
                    pre_rejected_keys_by_id,
                    pre_rejected_tokens_by_id,
                )
                .await;
            }
        }
        if let Some(err) = post_forget_save_err {
            return Err(err);
        }
        Ok(())
    }

    /// Permanently delete an isolated corrupt contact record (and any local history/outbox under
    /// that peer key) after explicit user confirmation. Refuses to delete an active healthy chat.
    pub async fn delete_isolated(&self, raw_peer: Vec<u8>) -> Result<(), String> {
        if let Ok(peer) = PublicKey::try_from(raw_peer.as_slice()) {
            return Box::pin(self.delete_inner(peer, true, None)).await;
        }
        let vgen = self.vault_gen();
        let mut guard = self.lock_inner().await;
        if !self.is_live(vgen) {
            return Err("locked".into());
        }
        let inner = guard.as_mut().ok_or("locked")?;
        if !inner.delete_isolated_raw(&raw_peer).await? {
            return Err("That isolated contact record was already removed.".to_string());
        }
        if !self.is_live(vgen) {
            return Err("locked".into());
        }
        self.ui.isolated_contacts.set(inner.isolated_views());
        self.ui
            .log("deleted isolated contact record with a malformed identity key");
        Ok(())
    }

    /// Go by `name` in the greetings of new chats.
    pub async fn set_name(&self, name: String) -> Result<(), String> {
        let name = checked_name(&name)?;
        let vgen = self.vault_gen();
        let mut guard = self.lock_inner().await;
        if !self.is_live(vgen) {
            return Err("locked".into());
        }
        let inner = guard.as_mut().ok_or("locked")?;
        let prev_name = std::mem::replace(&mut inner.state.name, name);
        if let Err(e) = inner.save(&[]).await {
            inner.state.name = prev_name;
            return Err(describe(&e));
        }
        if !self.is_live(vgen) {
            return Err("locked".into());
        }
        self.ui.me.set(Some(inner.me()));
        Ok(())
    }
}

/// All vault persistence operations used by [`Engine`] and [`Inner`], using typed
/// `(PublicKey, u64, ...)` record keys so underlying storage schemes (v2 string keys, v3 opaque
/// HMAC keys, or native `MemoryVault`) require zero engine signature changes.
pub(crate) trait VaultStore: 'static {
    async fn entry(
        &self,
        peer: &PublicKey,
        index: u64,
    ) -> crate::vault::Result<Option<HistoryEntry>>;
    async fn content(
        &self,
        peer: &PublicKey,
        index: u64,
        entry: &HistoryEntry,
    ) -> crate::vault::Result<Option<Kind>>;
    async fn save<'a>(
        &self,
        state: &AppState,
        deferred: &DeferredRecord,
        entries: impl IntoIterator<Item = &'a (PublicKey, u64, HistoryEntry)>,
        outgoing: impl IntoIterator<Item = &'a (PublicKey, u64, Option<OutgoingRecord>)>,
    ) -> crate::vault::Result<()>;
    async fn history(
        &self,
        peer: &PublicKey,
        history_len: u64,
        limit: u64,
    ) -> crate::vault::Result<Vec<(u64, HistoryEntry)>>;
    async fn file(&self, peer: &PublicKey, index: u64) -> crate::vault::Result<Vec<u8>>;
    async fn outgoing(&self, peer: &PublicKey, index: u64) -> crate::vault::Result<OutgoingRecord>;
    async fn put_chunk(
        &self,
        peer: &PublicKey,
        id: &[u8],
        index: u32,
        chunk: &[u8],
    ) -> crate::vault::Result<()>;
    async fn chunk(
        &self,
        peer: &PublicKey,
        id: &[u8],
        index: u32,
    ) -> crate::vault::Result<Option<Vec<u8>>>;
    async fn chunks_kept(&self, peer: &PublicKey, id: &[u8]) -> crate::vault::Result<u32>;
    fn has_kept_chunks_for_id(&self, id: &[u8; 16]) -> bool;
    async fn save_upload(
        &self,
        peer: &PublicKey,
        upload: &PendingUpload,
    ) -> crate::vault::Result<()>;
    #[allow(clippy::too_many_arguments)]
    async fn promote_upload<'a>(
        &self,
        state: &AppState,
        deferred: &DeferredRecord,
        peer: &PublicKey,
        old_id: &[u8],
        new_upload: Option<&PendingUpload>,
        entries: impl IntoIterator<Item = &'a (PublicKey, u64, HistoryEntry)>,
        outgoing: impl IntoIterator<Item = &'a (PublicKey, u64, Option<OutgoingRecord>)>,
    ) -> crate::vault::Result<()>;
    async fn forget_upload(&self, peer: &PublicKey, id: &[u8]) -> crate::vault::Result<()>;
    async fn upload(
        &self,
        peer: &PublicKey,
        id: &[u8],
    ) -> crate::vault::Result<Option<PendingUpload>>;
    async fn uploads(
        &self,
        peer: Option<&PublicKey>,
    ) -> crate::vault::Result<Vec<(PublicKey, PendingUpload)>>;
    fn tracked_upload_checkpoints(
        &self,
        peer: Option<&PublicKey>,
    ) -> Vec<crate::vault::UploadCheckpoint>;
    fn history_upper_bound(&self, peer: &PublicKey) -> Option<u64> {
        let _ = peer;
        None
    }
    async fn forget<'a>(
        &self,
        state: &AppState,
        deferred: &DeferredRecord,
        peer: &PublicKey,
        entries: impl IntoIterator<Item = &'a (PublicKey, u64, HistoryEntry)>,
        outgoing: impl IntoIterator<Item = &'a (PublicKey, u64, Option<OutgoingRecord>)>,
    ) -> crate::vault::Result<()>;
}

impl VaultStore for Vault {
    async fn entry(
        &self,
        peer: &PublicKey,
        index: u64,
    ) -> crate::vault::Result<Option<HistoryEntry>> {
        Vault::entry(self, peer, index).await
    }
    async fn content(
        &self,
        peer: &PublicKey,
        index: u64,
        entry: &HistoryEntry,
    ) -> crate::vault::Result<Option<Kind>> {
        Vault::content(self, peer, index, entry).await
    }
    async fn save<'a>(
        &self,
        state: &AppState,
        deferred: &DeferredRecord,
        entries: impl IntoIterator<Item = &'a (PublicKey, u64, HistoryEntry)>,
        outgoing: impl IntoIterator<Item = &'a (PublicKey, u64, Option<OutgoingRecord>)>,
    ) -> crate::vault::Result<()> {
        Vault::save(self, state, deferred, entries, outgoing).await
    }
    async fn history(
        &self,
        peer: &PublicKey,
        history_len: u64,
        limit: u64,
    ) -> crate::vault::Result<Vec<(u64, HistoryEntry)>> {
        Vault::history(self, peer, history_len, limit).await
    }
    async fn file(&self, peer: &PublicKey, index: u64) -> crate::vault::Result<Vec<u8>> {
        Vault::file(self, peer, index).await
    }
    async fn outgoing(&self, peer: &PublicKey, index: u64) -> crate::vault::Result<OutgoingRecord> {
        Vault::outgoing(self, peer, index).await
    }
    async fn put_chunk(
        &self,
        peer: &PublicKey,
        id: &[u8],
        index: u32,
        chunk: &[u8],
    ) -> crate::vault::Result<()> {
        Vault::put_chunk(self, peer, id, index, chunk).await
    }
    async fn chunk(
        &self,
        peer: &PublicKey,
        id: &[u8],
        index: u32,
    ) -> crate::vault::Result<Option<Vec<u8>>> {
        Vault::chunk(self, peer, id, index).await
    }
    async fn chunks_kept(&self, peer: &PublicKey, id: &[u8]) -> crate::vault::Result<u32> {
        Vault::chunks_kept(self, peer, id).await
    }
    fn has_kept_chunks_for_id(&self, id: &[u8; 16]) -> bool {
        Vault::has_kept_chunks_for_id(self, id)
    }
    async fn save_upload(
        &self,
        peer: &PublicKey,
        upload: &PendingUpload,
    ) -> crate::vault::Result<()> {
        Vault::save_upload(self, peer, upload).await
    }
    #[allow(clippy::too_many_arguments)]
    async fn promote_upload<'a>(
        &self,
        state: &AppState,
        deferred: &DeferredRecord,
        peer: &PublicKey,
        old_id: &[u8],
        new_upload: Option<&PendingUpload>,
        entries: impl IntoIterator<Item = &'a (PublicKey, u64, HistoryEntry)>,
        outgoing: impl IntoIterator<Item = &'a (PublicKey, u64, Option<OutgoingRecord>)>,
    ) -> crate::vault::Result<()> {
        Vault::promote_upload(
            self, state, deferred, peer, old_id, new_upload, entries, outgoing,
        )
        .await
    }
    async fn forget_upload(&self, peer: &PublicKey, id: &[u8]) -> crate::vault::Result<()> {
        Vault::forget_upload(self, peer, id).await
    }
    async fn upload(
        &self,
        peer: &PublicKey,
        id: &[u8],
    ) -> crate::vault::Result<Option<PendingUpload>> {
        Vault::upload(self, peer, id).await
    }
    async fn uploads(
        &self,
        peer: Option<&PublicKey>,
    ) -> crate::vault::Result<Vec<(PublicKey, PendingUpload)>> {
        Vault::uploads(self, peer).await
    }
    fn tracked_upload_checkpoints(
        &self,
        peer: Option<&PublicKey>,
    ) -> Vec<crate::vault::UploadCheckpoint> {
        Vault::tracked_upload_checkpoints(self, peer)
    }
    fn history_upper_bound(&self, peer: &PublicKey) -> Option<u64> {
        Some(Vault::history_upper_bound(self, peer))
    }
    async fn forget<'a>(
        &self,
        state: &AppState,
        deferred: &DeferredRecord,
        peer: &PublicKey,
        entries: impl IntoIterator<Item = &'a (PublicKey, u64, HistoryEntry)>,
        outgoing: impl IntoIterator<Item = &'a (PublicKey, u64, Option<OutgoingRecord>)>,
    ) -> crate::vault::Result<()> {
        Vault::forget(self, state, deferred, peer, entries, outgoing).await
    }
}

impl<V: VaultStore> Inner<V> {
    /// Atomically promote a waiting sign-in upload (`old_id`) into a server-started `new_upload`
    /// (or delete `old_id` when `new_upload` is `None`) together with the updated state, deferred
    /// record, history entries, and outbox records in one vault transaction.
    pub(super) async fn promote_upload_with(
        &mut self,
        peer: &PublicKey,
        old_id: &[u8],
        new_upload: Option<&PendingUpload>,
        entries: &[(PublicKey, u64, HistoryEntry)],
        outgoing: &[(PublicKey, u64, Option<OutgoingRecord>)],
    ) -> crate::vault::Result<()> {
        let state = self.app_state();
        let deferred = self.deferred_record();
        if !crate::glue::owns_lock() || crate::glue::lock_generation() != self.lock_generation {
            return Err(crate::vault::Error::Storage(
                "page is closing; tab lock released".into(),
            ));
        }
        self.vault
            .promote_upload(
                &state,
                &deferred,
                peer,
                old_id,
                new_upload,
                self.unsaved.iter().chain(entries),
                self.unsaved_outbox.iter().chain(outgoing),
            )
            .await?;
        self.record_persisted_attachment_ids(entries, outgoing, None);
        self.finish_state_save(state.pending_inbox_acks);
        self.saved_late
            .extend(self.unsaved.drain(..).map(|(peer, _, _)| peer));
        self.unsaved_outbox.clear();
        Ok(())
    }

    /// Persist deletion of `peer` (and any pending records of other chats) via `VaultStore::forget`
    /// and update all in-memory peer/state tracking atomically on success.
    pub(super) async fn forget_peer(
        &mut self,
        peer: &PublicKey,
        mut state: AppState,
        deferred: DeferredRecord,
    ) -> crate::vault::Result<()> {
        if !crate::glue::owns_lock() || crate::glue::lock_generation() != self.lock_generation {
            return Err(crate::vault::Error::Storage(
                "page is closing; tab lock released".into(),
            ));
        }
        if let Some(rollback) = &mut state.pending_pq_rollback {
            rollback
                .contact_flags
                .retain(|flag| flag.peer.as_slice() != peer.as_slice());
        }
        let unsaved = self
            .unsaved
            .iter()
            .filter(|(unsaved, _, _)| unsaved != peer);
        let unsaved_outbox = self
            .unsaved_outbox
            .iter()
            .filter(|(unsaved, _, _)| unsaved != peer);
        self.vault
            .forget(&state, &deferred, peer, unsaved, unsaved_outbox)
            .await?;
        let forgotten_gen = self
            .contacts
            .iter()
            .find(|c| c.peer == *peer)
            .map(|c| c.state.conversation_gen)
            .into_iter()
            .chain(
                self.isolated_contacts
                    .iter()
                    .filter(|c| c.peer.as_slice() == peer.as_slice())
                    .map(|c| c.conversation_gen),
            )
            .max()
            .unwrap_or(0);
        self.state.next_conversation_gen = self
            .state
            .next_conversation_gen
            .max(state.next_conversation_gen)
            .max(forgotten_gen.saturating_add(1))
            .max(1);
        self.state.next_session_seq = state.next_session_seq;
        self.state.farewells = state.farewells;
        self.state.pending_revokes = state.pending_revokes;
        self.state.pending_attachment_deletes = state.pending_attachment_deletes;
        self.in_flight_push.remove(peer);
        self.contacts.retain(|contact| contact.peer != *peer);
        self.forget_isolated_peer(peer);
        if let Some(rollback) = &mut self.state.pending_pq_rollback {
            rollback
                .contact_flags
                .retain(|flag| flag.peer.as_slice() != peer.as_slice());
        }
        self.deferred_initials = deferred.entries;
        self.carried_deferred_timestamps = deferred.carried_timestamps;
        self.deferred_envelopes = deferred.envelopes;
        self.record_persisted_attachment_ids(&[], &[], Some(peer));
        if let Some(index) = self.history_attachment_ids.as_mut() {
            index.remove_peer(peer);
        }
        self.finish_state_save(state.pending_inbox_acks);
        self.saved_late.extend(
            self.unsaved
                .drain(..)
                .map(|(unsaved, _, _)| unsaved)
                .filter(|unsaved| unsaved != peer),
        );
        self.unsaved_outbox.clear();
        Ok(())
    }

    /// Locate a history entry carrying attachment `id` (checking `hint_index` first, then scanning
    /// history backwards in `HISTORY_SHOWN` pages). When `outgoing` is `Some(dir)`, matches only
    /// entries with `entry.outgoing == dir` so an incoming echo of the same attachment pointer
    /// cannot shadow an outgoing entry (`R18-P2-6`). When a page contains an unrelated corrupt row
    /// (`Error::Corrupt`), falls back to scanning individual entries in that page while still
    /// propagating transient `Error::Storage` failures (`R17-P2-6`).
    pub(super) async fn find_attachment_entry(
        &self,
        peer: &PublicKey,
        hint_index: Option<u64>,
        id: &[u8],
        outgoing: Option<bool>,
    ) -> crate::vault::Result<Option<(u64, HistoryEntry)>> {
        let matches_id = |entry: &HistoryEntry| {
            outgoing.is_none_or(|want| entry.outgoing == want)
                && matches!(
                    entry.content.as_ref().and_then(|content| content.kind.as_ref()),
                    Some(Kind::Attachment(pointer)) if pointer.id == id
                )
        };
        if let Some(index) = hint_index {
            match self.vault.entry(peer, index).await {
                Ok(Some(entry)) => {
                    let mut guard = crate::vault::ZeroizingHistoryEntry::new(entry);
                    if guard.as_ref().is_some_and(matches_id) {
                        return Ok(guard.take().map(|e| (index, e)));
                    }
                }
                Ok(None) | Err(crate::vault::Error::Corrupt(_)) => {}
                Err(e) => return Err(e),
            }
        }
        let mut end = self.history_scan_bound(peer);
        while end > 0 {
            let start = end.saturating_sub(HISTORY_SHOWN);
            match self.vault.history(peer, end, HISTORY_SHOWN).await {
                Ok(page) => {
                    let mut matched: Option<(u64, HistoryEntry)> = None;
                    for (idx, entry) in page.into_iter().rev() {
                        let mut guard = crate::vault::ZeroizingHistoryEntry::new(entry);
                        if matched.is_none() && guard.as_ref().is_some_and(matches_id) {
                            matched = guard.take().map(|e| (idx, e));
                        }
                    }
                    if let Some(found) = matched {
                        return Ok(Some(found));
                    }
                }
                Err(crate::vault::Error::Corrupt(_)) => {
                    for idx in (start..end).rev() {
                        match self.vault.entry(peer, idx).await {
                            Ok(Some(entry)) => {
                                let mut guard = crate::vault::ZeroizingHistoryEntry::new(entry);
                                if guard.as_ref().is_some_and(matches_id) {
                                    return Ok(guard.take().map(|e| (idx, e)));
                                }
                            }
                            Ok(None) | Err(crate::vault::Error::Corrupt(_)) => {}
                            Err(e) => return Err(e),
                        }
                    }
                }
                Err(e) => return Err(e),
            }
            end = start;
        }
        Ok(None)
    }

    /// Locate every history entry carrying attachment `id` (both outgoing originals and any
    /// reflected incoming echoes), preserving per-entry fallback around unrelated corrupt rows
    /// while propagating transient `Error::Storage` failures (`R20-P3-2`, `R48-P2-16`, `R48-P3-3`).
    pub(super) async fn find_all_attachment_entries(
        &self,
        peer: &PublicKey,
        hint_index: Option<u64>,
        id: &[u8],
    ) -> crate::vault::Result<Vec<(u64, HistoryEntry)>> {
        self.find_all_attachment_entries_excluding(peer, hint_index, id, &[])
            .await
    }

    /// Variant of [`Self::find_all_attachment_entries`] that skips `exclude_indices` BEFORE
    /// reading individual entries on corrupt-page fallback (preventing an already-targeted index's
    /// read failure from masking sibling classification, `R59-P2-4`).
    pub(super) async fn find_all_attachment_entries_excluding(
        &self,
        peer: &PublicKey,
        hint_index: Option<u64>,
        id: &[u8],
        exclude_indices: &[u64],
    ) -> crate::vault::Result<Vec<(u64, HistoryEntry)>> {
        let matches_id = |entry: &HistoryEntry| {
            matches!(
                entry.content.as_ref().and_then(|content| content.kind.as_ref()),
                Some(Kind::Attachment(pointer)) if pointer.id == id
            )
        };
        let mut found: Vec<(u64, crate::vault::ZeroizingHistoryEntry)> = Vec::new();
        let mut seen: HashSet<u64> = HashSet::new();
        if let Some(index) = hint_index
            && !exclude_indices.contains(&index)
        {
            match self.vault.entry(peer, index).await {
                Ok(Some(entry)) => {
                    let guard = crate::vault::ZeroizingHistoryEntry::new(entry);
                    if guard.as_ref().is_some_and(matches_id) {
                        seen.insert(index);
                        found.push((index, guard));
                    }
                }
                Ok(None) | Err(crate::vault::Error::Corrupt(_)) => {}
                Err(e) => return Err(e),
            }
        }
        let mut end = self.history_scan_bound(peer);
        while end > 0 {
            let start = end.saturating_sub(HISTORY_SHOWN);
            if (start..end).all(|idx| exclude_indices.contains(&idx)) {
                end = start;
                continue;
            }
            if !exclude_indices.is_empty() && (start..end).any(|idx| exclude_indices.contains(&idx))
            {
                for idx in (start..end).rev() {
                    if exclude_indices.contains(&idx) {
                        continue;
                    }
                    match self.vault.entry(peer, idx).await {
                        Ok(Some(entry)) => {
                            let guard = crate::vault::ZeroizingHistoryEntry::new(entry);
                            if guard.as_ref().is_some_and(matches_id) && seen.insert(idx) {
                                found.push((idx, guard));
                            }
                        }
                        Ok(None) | Err(crate::vault::Error::Corrupt(_)) => {}
                        Err(e) => return Err(e),
                    }
                }
                end = start;
                continue;
            }
            match self.vault.history(peer, end, HISTORY_SHOWN).await {
                Ok(page) => {
                    for (idx, entry) in page.into_iter().rev() {
                        if exclude_indices.contains(&idx) {
                            continue;
                        }
                        let guard = crate::vault::ZeroizingHistoryEntry::new(entry);
                        if guard.as_ref().is_some_and(matches_id) && seen.insert(idx) {
                            found.push((idx, guard));
                        }
                    }
                }
                Err(crate::vault::Error::Corrupt(_)) => {
                    for idx in (start..end).rev() {
                        if exclude_indices.contains(&idx) {
                            continue;
                        }
                        match self.vault.entry(peer, idx).await {
                            Ok(Some(entry)) => {
                                let guard = crate::vault::ZeroizingHistoryEntry::new(entry);
                                if guard.as_ref().is_some_and(matches_id) && seen.insert(idx) {
                                    found.push((idx, guard));
                                }
                            }
                            Ok(None) | Err(crate::vault::Error::Corrupt(_)) => {}
                            Err(e) => return Err(e),
                        }
                    }
                }
                Err(e) => return Err(e),
            }
            end = start;
        }
        Ok(found
            .into_iter()
            .filter_map(|(idx, mut guard)| guard.take().map(|e| (idx, e)))
            .collect())
    }

    /// Whether `peer` holds any other live (`!e.gone && e.delivery() != Delivery::Failed`)
    /// outgoing history entry for `id` at a different index than `exclude_idx` (`R59-P1-5`).
    pub(super) async fn same_peer_has_live_outgoing_entry_excluding(
        &self,
        peer: &PublicKey,
        exclude_idx: u64,
        id: &[u8],
    ) -> crate::vault::Result<bool> {
        let all = self
            .find_all_attachment_entries_excluding(peer, None, id, &[exclude_idx])
            .await?;
        Ok(all.into_iter().any(|(_, entry)| {
            let guard = crate::vault::ZeroizingHistoryEntry::new(entry);
            guard.as_ref().is_some_and(|e| {
                e.outgoing && !e.gone && e.delivery() != crate::state::Delivery::Failed
            })
        }))
    }

    /// Whether `peer` itself holds a delivered (`Delivery::Sent | Read | Downloaded`, `!gone`)
    /// outgoing history entry OR a dispatched non-waiting outbox row for `id` (`R59-P1-3`).
    pub(super) async fn has_same_peer_delivered_or_dispatched_outgoing_attachment(
        &self,
        peer: &PublicKey,
        id: &[u8],
    ) -> crate::vault::Result<bool> {
        let Ok(id_arr) = <[u8; 16]>::try_from(id) else {
            return Ok(false);
        };
        let mut empty_dispatched: Vec<(u64, bool, Vec<u8>)> = Vec::new();
        for c in &self.contacts {
            if c.peer != *peer {
                continue;
            }
            for o in &c.state.outbox {
                if o.non_attachment || o.awaits_upload || !o.dispatched {
                    continue;
                }
                if o.attachment_id.as_slice() == id_arr.as_slice() {
                    return Ok(true);
                }
                if o.attachment_id.len() != 16 {
                    empty_dispatched.push((o.history_index, o.sealed, o.content_digest.clone()));
                }
            }
        }
        for iso in &self.isolated_contacts {
            if iso.peer.as_slice() != peer.as_slice() {
                continue;
            }
            for o in &iso.outbox {
                if o.non_attachment || o.awaits_upload || !o.dispatched {
                    continue;
                }
                if o.attachment_id.as_slice() == id_arr.as_slice() {
                    return Ok(true);
                }
                if o.attachment_id.len() != 16 {
                    empty_dispatched.push((o.history_index, o.sealed, o.content_digest.clone()));
                }
            }
        }
        let mut resolved_unsealed_rows: HashSet<usize> = HashSet::new();
        for (row_pos, (h_idx, sealed, expected_digest)) in empty_dispatched.iter().enumerate() {
            if *sealed {
                continue;
            }
            match self.vault.outgoing(peer, *h_idx).await {
                Ok(rec) => {
                    let digest_ok = expected_digest.len() != 32
                        || crate::vault::content_kind_digest(&rec.content) == *expected_digest;
                    if digest_ok {
                        let kind = crate::vault::ZeroizingKind::from_bytes(&rec.content);
                        if let Some(k) = kind.as_ref().and_then(|k| k.as_ref()) {
                            if matches!(k, Kind::Attachment(ptr) if ptr.id.as_slice() == id_arr.as_slice())
                            {
                                return Ok(true);
                            }
                            resolved_unsealed_rows.insert(row_pos);
                        }
                    }
                }
                Err(crate::vault::Error::Corrupt(_)) => {}
                Err(e) => return Err(e),
            }
        }
        let entries = self.find_all_attachment_entries(peer, None, id).await?;
        for (h_idx, entry) in entries {
            let entry = crate::vault::ZeroizingHistoryEntry::new(entry);
            let Some(e) = entry.as_ref() else {
                continue;
            };
            if !e.outgoing || e.gone {
                continue;
            }
            if matches!(
                e.delivery(),
                crate::state::Delivery::Sent
                    | crate::state::Delivery::Read
                    | crate::state::Delivery::Downloaded
            ) {
                return Ok(true);
            }
            if let Some(kind) = e.content.as_ref().and_then(|c| c.kind.as_ref()) {
                let entry_digest = crate::vault::content_kind_digest_of(kind);
                if empty_dispatched.iter().enumerate().any(
                    |(row_pos, (o_idx, sealed, expected_digest))| {
                        *o_idx == h_idx
                            && (*sealed || !resolved_unsealed_rows.contains(&row_pos))
                            && (expected_digest.len() != 32
                                || expected_digest.as_slice() == entry_digest.as_slice())
                    },
                ) {
                    return Ok(true);
                }
            }
        }
        Ok(false)
    }

    /// Same-peer outgoing sibling classification for [`Engine::started_upload_is_failed_or_gone`]
    /// and [`Engine::delete_inner`] (`R55-P2-3`, `R57-P1-1`, `R60-P1-1`). `LiveSibling` always
    /// takes precedence over row-local `AnyGone` so a locally expired row never masks a surviving
    /// live outgoing copy on `peer`.
    pub(super) async fn same_peer_outgoing_attachment_sibling_state(
        &self,
        peer: &PublicKey,
        found_idx: u64,
        id: &[u8],
    ) -> crate::vault::Result<SamePeerAttachmentSibling> {
        let all = self
            .find_all_attachment_entries(peer, Some(found_idx), id)
            .await?;
        let mut has_live_sibling = false;
        let mut has_any_gone = false;
        for (other_idx, entry) in all {
            let entry = crate::vault::ZeroizingHistoryEntry::new(entry);
            let Some(e) = entry.as_ref() else {
                continue;
            };
            if !e.outgoing {
                continue;
            }
            if e.gone {
                has_any_gone = true;
                continue;
            }
            if other_idx != found_idx && e.delivery() != crate::state::Delivery::Failed {
                has_live_sibling = true;
            }
        }
        Ok(if has_live_sibling {
            SamePeerAttachmentSibling::LiveSibling
        } else if has_any_gone {
            SamePeerAttachmentSibling::AnyGone
        } else {
            SamePeerAttachmentSibling::None
        })
    }

    /// Check whether ANY other surviving live or isolated contact (excluding `peer` and any
    /// contact that already tombstoned `id`) still holds a live outgoing attachment reference to
    /// `id` — either a non-waiting attachment outbox row (`!o.non_attachment && !o.awaits_upload`,
    /// including both unsealed AND sealed legacy empty-ID rows, `R58-P1-5`) or a readable outgoing
    /// `HistoryEntry` with `!e.gone && e.delivery() != Delivery::Failed` (never letting one locally
    /// expired `e.gone` row veto another live outgoing entry on that peer, `R58-P1-4`, `R57-P1-1`).
    pub(super) async fn has_cross_peer_live_outgoing_attachment(
        &self,
        peer: &PublicKey,
        id: &[u8],
    ) -> crate::vault::Result<bool> {
        let Ok(id_arr) = <[u8; 16]>::try_from(id) else {
            return Ok(false);
        };
        type EmptyOutboxRow = (u64, bool, Vec<u8>);
        let mut other_peers: Vec<(PublicKey, Vec<EmptyOutboxRow>)> = Vec::new();
        for c in &self.contacts {
            if c.peer == *peer || c.is_attachment_deleted(&id_arr) {
                continue;
            }
            if c.state
                .outbox
                .iter()
                .any(|o| !o.non_attachment && !o.awaits_upload && o.attachment_id.as_slice() == id)
            {
                return Ok(true);
            }
            let empty_rows: Vec<EmptyOutboxRow> = c
                .state
                .outbox
                .iter()
                .filter(|o| !o.non_attachment && !o.awaits_upload && o.attachment_id.len() != 16)
                .map(|o| (o.history_index, o.sealed, o.content_digest.clone()))
                .collect();
            other_peers.push((c.peer, empty_rows));
        }
        for iso in &self.isolated_contacts {
            let Ok(iso_peer) = PublicKey::try_from(iso.peer.as_slice()) else {
                continue;
            };
            if iso_peer == *peer
                || iso
                    .deleted_attachments
                    .iter()
                    .any(|d| d.id.as_slice() == id_arr.as_slice())
            {
                continue;
            }
            if iso
                .outbox
                .iter()
                .any(|o| !o.non_attachment && !o.awaits_upload && o.attachment_id.as_slice() == id)
            {
                return Ok(true);
            }
            let empty_rows: Vec<EmptyOutboxRow> = iso
                .outbox
                .iter()
                .filter(|o| !o.non_attachment && !o.awaits_upload && o.attachment_id.len() != 16)
                .map(|o| (o.history_index, o.sealed, o.content_digest.clone()))
                .collect();
            if let Some(existing) = other_peers.iter_mut().find(|(p, _)| *p == iso_peer) {
                existing.1.extend(empty_rows);
            } else {
                other_peers.push((iso_peer, empty_rows));
            }
        }
        for (other_peer, empty_rows) in other_peers {
            // R59-P2-8 + R60-P1-9: Track unsealed empty-ID rows (by position in `empty_rows`)
            // whose `OutgoingRecord` positively decoded to a different attachment (or
            // non-attachment) so they are excluded from the history fallback below without
            // suppressing a colliding sibling row at the same `history_index`.
            let mut resolved_unsealed_rows: HashSet<usize> = HashSet::new();
            for (row_pos, (h_idx, sealed, expected_digest)) in empty_rows.iter().enumerate() {
                if *sealed {
                    continue;
                }
                match self.vault.outgoing(&other_peer, *h_idx).await {
                    Ok(rec) => {
                        let digest_ok = expected_digest.len() != 32
                            || crate::vault::content_kind_digest(&rec.content) == *expected_digest;
                        if digest_ok {
                            let kind = crate::vault::ZeroizingKind::from_bytes(&rec.content);
                            if let Some(k) = kind.as_ref().and_then(|k| k.as_ref()) {
                                if matches!(k, Kind::Attachment(ptr) if ptr.id.as_slice() == id) {
                                    return Ok(true);
                                }
                                resolved_unsealed_rows.insert(row_pos);
                            }
                        }
                    }
                    Err(crate::vault::Error::Corrupt(_)) => {}
                    Err(e) => return Err(e),
                }
            }
            let entries = self
                .find_all_attachment_entries(&other_peer, None, id)
                .await?;
            for (h_idx, entry) in entries {
                let entry = crate::vault::ZeroizingHistoryEntry::new(entry);
                let Some(e) = entry.as_ref() else {
                    continue;
                };
                if !e.outgoing || e.gone {
                    continue;
                }
                if e.delivery() != crate::state::Delivery::Failed {
                    return Ok(true);
                }
                // R58-P1-5 + R59-P2-8 + R60-P1-9: A sealed (or unreadable-unsealed) legacy empty-ID
                // non-waiting outbox row matched by `(history_index, content_digest)` against a
                // `!gone` outgoing attachment history row is still a live outgoing reference on
                // `other_peer`.
                if let Some(kind) = e.content.as_ref().and_then(|c| c.kind.as_ref()) {
                    let entry_digest = crate::vault::content_kind_digest_of(kind);
                    if empty_rows.iter().enumerate().any(
                        |(row_pos, (o_idx, sealed, expected_digest))| {
                            *o_idx == h_idx
                                && (*sealed || !resolved_unsealed_rows.contains(&row_pos))
                                && (expected_digest.len() != 32
                                    || expected_digest.as_slice() == entry_digest.as_slice())
                        },
                    ) {
                        return Ok(true);
                    }
                }
            }
        }
        Ok(false)
    }

    /// Whether `peer` itself currently holds a live non-waiting attachment outbox row for `id`
    /// (`!o.non_attachment && !o.awaits_upload`, explicit or legacy empty-ID, `R58-P1-1`).
    pub(super) async fn has_same_peer_live_outbox_for_attachment(
        &self,
        peer: &PublicKey,
        exclude_outbox_positions: &[usize],
        id: &[u8; 16],
    ) -> crate::vault::Result<bool> {
        type EmptyOutboxRow = (u64, bool, Vec<u8>);
        let mut empty_rows: Vec<EmptyOutboxRow> = Vec::new();
        if let Some(c) = self.contacts.iter().find(|c| c.peer == *peer) {
            for (pos, o) in c.state.outbox.iter().enumerate() {
                if exclude_outbox_positions.contains(&pos) || o.non_attachment || o.awaits_upload {
                    continue;
                }
                if o.attachment_id.as_slice() == id.as_slice() {
                    return Ok(true);
                }
                if o.attachment_id.len() != 16 {
                    empty_rows.push((o.history_index, o.sealed, o.content_digest.clone()));
                }
            }
        }
        for iso in &self.isolated_contacts {
            if iso.peer.as_slice() != peer.as_slice() {
                continue;
            }
            for o in &iso.outbox {
                if o.non_attachment || o.awaits_upload {
                    continue;
                }
                if o.attachment_id.as_slice() == id.as_slice() {
                    return Ok(true);
                }
                if o.attachment_id.len() != 16 {
                    empty_rows.push((o.history_index, o.sealed, o.content_digest.clone()));
                }
            }
        }
        if empty_rows.is_empty() {
            return Ok(false);
        }
        let mut resolved_unsealed_rows: HashSet<usize> = HashSet::new();
        for (row_pos, (h_idx, sealed, expected_digest)) in empty_rows.iter().enumerate() {
            if *sealed {
                continue;
            }
            match self.vault.outgoing(peer, *h_idx).await {
                Ok(rec) => {
                    let digest_ok = expected_digest.len() != 32
                        || crate::vault::content_kind_digest(&rec.content) == *expected_digest;
                    if digest_ok {
                        let kind = crate::vault::ZeroizingKind::from_bytes(&rec.content);
                        if let Some(k) = kind.as_ref().and_then(|k| k.as_ref()) {
                            if matches!(k, Kind::Attachment(ptr) if ptr.id.as_slice() == id.as_slice())
                            {
                                return Ok(true);
                            }
                            resolved_unsealed_rows.insert(row_pos);
                        }
                    }
                }
                Err(crate::vault::Error::Corrupt(_)) => {}
                Err(e) => return Err(e),
            }
        }
        let entries = self.find_all_attachment_entries(peer, None, id).await?;
        for (h_idx, entry) in entries {
            let entry = crate::vault::ZeroizingHistoryEntry::new(entry);
            let Some(e) = entry.as_ref() else {
                continue;
            };
            if !e.outgoing || e.gone {
                continue;
            }
            if let Some(kind) = e.content.as_ref().and_then(|c| c.kind.as_ref()) {
                let entry_digest = crate::vault::content_kind_digest_of(kind);
                if empty_rows.iter().enumerate().any(
                    |(row_pos, (o_idx, sealed, expected_digest))| {
                        *o_idx == h_idx
                            && (*sealed || !resolved_unsealed_rows.contains(&row_pos))
                            && (expected_digest.len() != 32
                                || expected_digest.as_slice() == entry_digest.as_slice())
                    },
                ) {
                    return Ok(true);
                }
            }
        }
        Ok(false)
    }

    /// Whether `peer` still holds ANY live non-waiting attachment reference to `id` — either a
    /// non-waiting outbox row (`!o.non_attachment && !o.awaits_upload`) or a live outgoing
    /// `HistoryEntry` (`!e.gone && e.delivery() != Delivery::Failed`, `R61-P1-1`).
    pub(super) async fn has_same_peer_live_outgoing_attachment_ref(
        &self,
        peer: &PublicKey,
        exclude_history_indices: &[u64],
        id: &[u8; 16],
    ) -> crate::vault::Result<bool> {
        if self
            .has_same_peer_live_outbox_for_attachment(peer, &[], id)
            .await?
        {
            return Ok(true);
        }
        let entries = self.find_all_attachment_entries(peer, None, id).await?;
        for (idx, entry) in entries {
            if exclude_history_indices.contains(&idx) {
                continue;
            }
            let entry = crate::vault::ZeroizingHistoryEntry::new(entry);
            if let Some(e) = entry.as_ref()
                && e.outgoing
                && !e.gone
                && e.delivery() != crate::state::Delivery::Failed
            {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// Classify live sibling protection for a live outbox failure on `(peer, id)` (`R58-P1-1`):
    /// - Returns `None` if `(peer, id)` already has explicit durable delete intent (unconditional
    ///   tag-25 or `deleted_attachments` tombstone) OR no surviving live outgoing reference exists.
    /// - Returns `SamePeerLive` if `peer` itself still holds another live non-waiting outbox row
    ///   or `!gone && delivery != Failed` outgoing history entry for `id` (excluding
    ///   `exclude_outbox_positions` / `exclude_history_indices`).
    /// - Returns `CrossPeerLive` if another live/isolated contact holds a live outgoing reference
    ///   to `id`.
    pub(super) async fn classify_attachment_sibling_protection(
        &self,
        peer: &PublicKey,
        exclude_history_indices: &[u64],
        exclude_outbox_positions: &[usize],
        id: &[u8; 16],
    ) -> crate::vault::Result<AttachmentSiblingProtection> {
        // R64-P1-2: Unconditional durable tag-25 rows assert global delete intent (`None`), while
        // a contact-local `deleted_attachments` tombstone vetoes `SamePeerLive` on `peer` but MUST
        // still check `has_cross_peer_live_outgoing_attachment` so Peer B's live copy stays
        // conditional (`CrossPeerLive`).
        if self.has_durable_pending_attachment_delete(peer, id) {
            return Ok(AttachmentSiblingProtection::None);
        }
        if self.has_durable_delete_intent(peer, id) {
            return if Box::pin(self.has_cross_peer_live_outgoing_attachment(peer, id)).await? {
                Ok(AttachmentSiblingProtection::CrossPeerLive)
            } else {
                Ok(AttachmentSiblingProtection::None)
            };
        }
        if Box::pin(self.has_same_peer_live_outbox_for_attachment(
            peer,
            exclude_outbox_positions,
            id,
        ))
        .await?
        {
            return Ok(AttachmentSiblingProtection::SamePeerLive);
        }
        let entries = Box::pin(self.find_all_attachment_entries_excluding(
            peer,
            None,
            id,
            exclude_history_indices,
        ))
        .await?;
        for (_, entry) in entries {
            let entry = crate::vault::ZeroizingHistoryEntry::new(entry);
            let Some(e) = entry.as_ref() else {
                continue;
            };
            if e.outgoing && !e.gone && e.delivery() != crate::state::Delivery::Failed {
                return Ok(AttachmentSiblingProtection::SamePeerLive);
            }
        }
        if Box::pin(self.has_cross_peer_live_outgoing_attachment(peer, id)).await? {
            return Ok(AttachmentSiblingProtection::CrossPeerLive);
        }
        Ok(AttachmentSiblingProtection::None)
    }

    /// Check whether `(peer, id)` has any surviving live (`!gone && delivery != Failed`) outgoing
    /// sibling `HistoryEntry` on `peer` (at a different `history_index` than `found_idx`) OR any
    /// surviving live outgoing attachment reference on another live/isolated contact (`R55-P2-3`,
    /// `R57-P1-1`, `R59-P1-5`, `R60-P1-1`), never letting a row-local `entry.gone` flag veto
    /// surviving same-peer or cross-peer live references.
    pub(super) async fn has_live_outgoing_attachment_sibling_ignoring_gone(
        &self,
        peer: &PublicKey,
        found_idx: u64,
        id: &[u8],
    ) -> crate::vault::Result<bool> {
        if self
            .same_peer_has_live_outgoing_entry_excluding(peer, found_idx, id)
            .await?
        {
            return Ok(true);
        }
        if Box::pin(self.has_same_peer_delivered_or_dispatched_outgoing_attachment(peer, id))
            .await?
        {
            return Ok(true);
        }
        self.has_cross_peer_live_outgoing_attachment(peer, id).await
    }

    /// Exclusive upper bound for history scans of `peer` (`R48-P2-16`, `R49-P2-7`, `R50-P2-8`):
    /// prefers the vault's authenticated `peer_storage.max_history_len` directly so BOTH an
    /// oversized (`u64::MAX`) AND an undersized (`0`) `history_len` on an isolated or desynced
    /// contact scan the exact stored extent erased by `forget_peer`.
    pub(super) fn history_scan_bound(&self, peer: &PublicKey) -> u64 {
        if let Some(upper) = self.vault.history_upper_bound(peer) {
            return upper;
        }
        self.contacts
            .iter()
            .find(|contact| contact.peer == *peer)
            .map(|contact| contact.state.history_len)
            .or_else(|| {
                self.isolated_contacts
                    .iter()
                    .find(|contact| contact.peer.as_slice() == peer.as_slice())
                    .map(|contact| contact.history_len)
            })
            .unwrap_or(0)
    }

    /// Single-pass multi-ID history scan for `peer` (`R49-P2-9`, `R49-P3-1`), collecting metadata
    /// and 32-byte delete keys for every matching `HistoryEntry` across `ids` in `O(H)` total reads
    /// (instead of `O(N * H)` under global `Engine::inner`), wiping every decoded `HistoryEntry`
    /// immediately on drop.
    pub(super) async fn find_all_attachment_matches_for_ids(
        &self,
        peer: &PublicKey,
        ids: &HashSet<[u8; 16]>,
        hint_indices: &[u64],
    ) -> crate::vault::Result<HashMap<[u8; 16], Vec<HistoryAttachmentMatch>>> {
        let mut by_id: HashMap<[u8; 16], Vec<HistoryAttachmentMatch>> = HashMap::new();
        if ids.is_empty() {
            return Ok(by_id);
        }
        let mut seen: HashSet<u64> = HashSet::new();
        let record_entry =
            |idx: u64,
             entry: HistoryEntry,
             by_id: &mut HashMap<[u8; 16], Vec<HistoryAttachmentMatch>>| {
                let entry = crate::vault::ZeroizingHistoryEntry::new(entry);
                if let Some(entry_ref) = entry.as_ref()
                    && let Some(Kind::Attachment(ptr)) =
                        entry_ref.content.as_ref().and_then(|c| c.kind.as_ref())
                    && let Ok(att_id) = <[u8; 16]>::try_from(ptr.id.as_slice())
                    && ids.contains(&att_id)
                {
                    by_id
                        .entry(att_id)
                        .or_default()
                        .push(HistoryAttachmentMatch {
                            name: ptr.name.clone(),
                            key: attachments::copy_zeroizing_array::<32>(&ptr.key),
                            outgoing: entry_ref.outgoing,
                            gone: entry_ref.gone,
                        });
                }
                let _ = idx;
            };
        for &index in hint_indices {
            if !seen.insert(index) {
                continue;
            }
            match self.vault.entry(peer, index).await {
                Ok(Some(entry)) => record_entry(index, entry, &mut by_id),
                Ok(None) | Err(crate::vault::Error::Corrupt(_)) => {}
                Err(e) => return Err(e),
            }
        }
        let mut end = self.history_scan_bound(peer);
        while end > 0 {
            let start = end.saturating_sub(HISTORY_SHOWN);
            match self.vault.history(peer, end, HISTORY_SHOWN).await {
                Ok(page) => {
                    for (idx, entry) in page.into_iter().rev() {
                        if seen.insert(idx) {
                            record_entry(idx, entry, &mut by_id);
                        } else {
                            let _wipe = crate::vault::ZeroizingHistoryEntry::new(entry);
                        }
                    }
                }
                Err(crate::vault::Error::Corrupt(_)) => {
                    for idx in (start..end).rev() {
                        if !seen.insert(idx) {
                            continue;
                        }
                        match self.vault.entry(peer, idx).await {
                            Ok(Some(entry)) => record_entry(idx, entry, &mut by_id),
                            Ok(None) | Err(crate::vault::Error::Corrupt(_)) => {}
                            Err(e) => return Err(e),
                        }
                    }
                }
                Err(e) => return Err(e),
            }
            end = start;
        }
        Ok(by_id)
    }

    /// Harvest valid 32-byte delete keys from EVERY matching unsealed (`!o.sealed`) outbox
    /// `OutgoingRecord` for `(peer, id)` across both live `contacts` and `isolated_contacts`
    /// Harvest distinct 32-byte delete keys from matching unsealed `OutgoingRecord` rows
    /// (`R48-P2-8`, `R49-P2-5`, `R51-P3-1`, `R53-P2-12`). Matches explicit `o.attachment_id == id`
    /// rows AND ALL unsealed legacy empty-ID `!o.awaits_upload` rows (so a stale or replaced
    /// `history_hint` never hides a working key), verifying `ptr.id == id` and sorting
    /// digest-verified matches first.
    pub(super) async fn harvest_unsealed_outgoing_delete_keys(
        &self,
        peer: &PublicKey,
        id: &[u8; 16],
        history_hint: Option<u64>,
        cp: Option<&crate::vault::UploadCheckpoint>,
    ) -> crate::vault::Result<Vec<HarvestedOutgoingDeleteKey>> {
        let _ = (history_hint, cp);
        let mut candidates_by_idx: std::collections::BTreeMap<u64, Vec<Vec<u8>>> =
            std::collections::BTreeMap::new();
        let mut collect_from_outbox = |outbox: &[crate::vault::Outgoing]| {
            for o in outbox {
                if o.sealed || o.non_attachment {
                    continue;
                }
                let matches = o.attachment_id.as_slice() == id.as_slice()
                    || (o.attachment_id.len() != 16 && !o.awaits_upload);
                if matches {
                    let digests = candidates_by_idx.entry(o.history_index).or_default();
                    if o.content_digest.len() == 32
                        && !digests.iter().any(|d| d == &o.content_digest)
                    {
                        digests.push(o.content_digest.clone());
                    }
                }
            }
        };
        if let Some(contact) = self.contacts.iter().find(|c| c.peer == *peer) {
            collect_from_outbox(&contact.state.outbox);
        }
        // R54-P2-9: Scan EVERY matching isolated contact record for `peer` so a second isolated
        // record holding the sole working unsealed delete key is never skipped.
        for iso in self
            .isolated_contacts
            .iter()
            .filter(|c| c.peer.as_slice() == peer.as_slice())
        {
            collect_from_outbox(&iso.outbox);
        }
        let mut out = Vec::new();
        for (idx, expected_digests) in candidates_by_idx {
            match self.vault.outgoing(peer, idx).await {
                Ok(rec) => {
                    let kind = crate::vault::ZeroizingKind::from_bytes(&rec.content);
                    if let Some(Kind::Attachment(ptr)) = kind.as_ref().and_then(|k| k.as_ref())
                        && ptr.id.as_slice() == id.as_slice()
                        && let Some(key) = attachments::copy_zeroizing_array::<32>(&ptr.key)
                    {
                        let digest = crate::vault::content_kind_digest(&rec.content);
                        let digest_ok = expected_digests
                            .iter()
                            .any(|d| d.as_slice() == digest.as_slice());
                        out.push(HarvestedOutgoingDeleteKey {
                            name: ptr.name.clone(),
                            history_index: idx,
                            size: ptr.size,
                            key,
                            digest_ok,
                        });
                    }
                }
                Err(crate::vault::Error::Corrupt(_)) => {}
                Err(e) => return Err(e),
            }
        }
        out.sort_by_key(|item| !item.digest_ok);
        Ok(out)
    }

    /// Find every surviving live or isolated contact that currently carries an outbox row OR an
    /// unread `Awaiting` attachment row (`!a.read && a.attachment`, which can re-enter the outbox
    /// on chat-deleted unread requeue) referencing attachment `id` (explicit `o.attachment_id == id`
    /// or legacy empty-ID row verified via `OutgoingRecord` / `HistoryEntry`), returning
    /// `(live_matches, iso_matches)` as `(vec_index, max_expires)` without mutating contact state
    /// (`R53-P2-11`, `R56-P2-8`, `R56-P2-13`).
    pub(super) async fn find_surviving_outbox_contacts_for_attachment(
        &self,
        id: &[u8; 16],
    ) -> crate::vault::Result<(Vec<(usize, u64)>, Vec<(usize, u64)>)> {
        async fn scan_outbox<V: VaultStore>(
            vault: &V,
            peer: &PublicKey,
            outbox: &[crate::vault::Outgoing],
            awaiting: &[crate::vault::Awaiting],
            id: &[u8; 16],
        ) -> crate::vault::Result<Option<u64>> {
            let mut explicit_exp: Option<u64> = None;
            let mut ptr_candidates: Vec<(u64, bool, Vec<u8>, Option<u64>)> = Vec::new();
            for o in outbox {
                if o.non_attachment {
                    continue;
                }
                if o.attachment_id.as_slice() == id.as_slice() {
                    let exp = o.attachment_expires.unwrap_or(0);
                    explicit_exp =
                        Some(explicit_exp.map_or(exp, |cur| combine_attachment_expiry(cur, exp)));
                    // R56-P2-13: When `o.attachment_expires` is finite `Some(T)` (`T > 0`), also
                    // inspect `OutgoingRecord` / `HistoryEntry` so a pointer carrying `0` or a
                    // longer finite expiry still gets the longest tombstone protection window.
                    if exp > 0 && !o.awaits_upload {
                        ptr_candidates.push((
                            o.history_index,
                            o.sealed,
                            o.content_digest.clone(),
                            o.attachment_expires,
                        ));
                    }
                } else if o.attachment_id.len() != 16 && !o.awaits_upload {
                    ptr_candidates.push((
                        o.history_index,
                        o.sealed,
                        o.content_digest.clone(),
                        o.attachment_expires,
                    ));
                }
            }
            // R54-P2-8 + R55-P2-8 + R56-P2-8: Accumulate across explicit outbox rows, verified
            // legacy/pointer outbox rows, AND unread `Awaiting` attachment rows (`!a.read &&
            // a.attachment`) using `combine_attachment_expiry` so unexpirable (`0`) dominates any
            // finite timestamp and longer finite expiries dominate shorter ones.
            let mut max_exp: Option<u64> = explicit_exp;
            for (h_idx, sealed, expected_digest, row_exp) in ptr_candidates {
                let mut matched_unsealed = false;
                if !sealed {
                    match vault.outgoing(peer, h_idx).await {
                        Ok(rec) => {
                            let digest_ok = expected_digest.len() != 32
                                || crate::vault::content_kind_digest(&rec.content)
                                    == expected_digest;
                            if digest_ok {
                                let kind = crate::vault::ZeroizingKind::from_bytes(&rec.content);
                                if let Some(Kind::Attachment(ptr)) =
                                    kind.as_ref().and_then(|k| k.as_ref())
                                    && ptr.id.as_slice() == id.as_slice()
                                {
                                    let exp = match row_exp {
                                        Some(re) => combine_attachment_expiry(ptr.expires, re),
                                        None => ptr.expires,
                                    };
                                    max_exp =
                                        Some(max_exp.map_or(exp, |cur| {
                                            combine_attachment_expiry(cur, exp)
                                        }));
                                    matched_unsealed = true;
                                }
                            }
                        }
                        Err(crate::vault::Error::Corrupt(_)) => {}
                        Err(e) => return Err(e),
                    }
                }
                // R57-P2-11: Fall back to digest-verified `HistoryEntry` whenever `!sealed`
                // cannot verify `OutgoingRecord` (corrupt or overwritten by a colliding sibling),
                // not only when `sealed == true`.
                if !matched_unsealed {
                    match vault.entry(peer, h_idx).await {
                        Ok(Some(entry)) => {
                            let entry = crate::vault::ZeroizingHistoryEntry::new(entry);
                            if let Some(entry) = entry.as_ref()
                                && entry.outgoing
                                && let Some(kind @ Kind::Attachment(ptr)) =
                                    entry.content.as_ref().and_then(|c| c.kind.as_ref())
                                && ptr.id.as_slice() == id.as_slice()
                            {
                                let digest_ok = expected_digest.len() != 32
                                    || crate::vault::content_kind_digest_of(kind)
                                        == expected_digest;
                                if digest_ok {
                                    let exp = match row_exp {
                                        Some(re) => combine_attachment_expiry(ptr.expires, re),
                                        None => ptr.expires,
                                    };
                                    max_exp =
                                        Some(max_exp.map_or(exp, |cur| {
                                            combine_attachment_expiry(cur, exp)
                                        }));
                                }
                            }
                        }
                        Ok(None) | Err(crate::vault::Error::Corrupt(_)) => {}
                        Err(e) => return Err(e),
                    }
                }
            }
            for a in awaiting {
                if a.read || !a.attachment {
                    continue;
                }
                match vault.entry(peer, a.history_index).await {
                    Ok(Some(entry)) => {
                        let entry = crate::vault::ZeroizingHistoryEntry::new(entry);
                        if let Some(entry) = entry.as_ref()
                            && entry.outgoing
                            && !entry.gone
                            && let Some(kind @ Kind::Attachment(ptr)) =
                                entry.content.as_ref().and_then(|c| c.kind.as_ref())
                            && ptr.id.as_slice() == id.as_slice()
                        {
                            let digest_ok = a.content_digest.len() != 32
                                || crate::vault::content_kind_digest_of(kind) == a.content_digest;
                            if digest_ok {
                                max_exp = Some(max_exp.map_or(ptr.expires, |cur| {
                                    combine_attachment_expiry(cur, ptr.expires)
                                }));
                            }
                        }
                    }
                    Ok(None) | Err(crate::vault::Error::Corrupt(_)) => {}
                    Err(e) => return Err(e),
                }
            }
            Ok(max_exp)
        }
        let mut live_matches = Vec::new();
        for (idx, c) in self.contacts.iter().enumerate() {
            if let Some(exp) =
                scan_outbox(&self.vault, &c.peer, &c.state.outbox, &c.state.awaiting, id).await?
            {
                live_matches.push((idx, exp));
            }
        }
        let mut iso_matches = Vec::new();
        for (idx, iso) in self.isolated_contacts.iter().enumerate() {
            if let Ok(iso_peer) = PublicKey::try_from(iso.peer.as_slice())
                && let Some(exp) =
                    scan_outbox(&self.vault, &iso_peer, &iso.outbox, &iso.awaiting, id).await?
            {
                iso_matches.push((idx, exp));
            }
        }
        Ok((live_matches, iso_matches))
    }

    #[allow(clippy::too_many_arguments)]
    fn new(
        vault: V,
        server: String,
        audience: String,
        mut state: AppState,
        client: Client<Connect>,
        contacts: Vec<Contact>,
        mut isolated_contacts: Vec<ContactState>,
        deferred: DeferredRecord,
    ) -> Self {
        let active_peers: HashSet<_> = contacts.iter().map(|c| c.peer).collect();
        isolated_contacts.retain(|c| {
            PublicKey::try_from(c.peer.as_slice())
                .map_or(true, |peer| !active_peers.contains(&peer))
        });
        let isolated_peers: HashSet<_> = isolated_contacts
            .iter()
            .filter_map(|c| PublicKey::try_from(c.peer.as_slice()).ok())
            .collect();
        let classical_fallback_probe_pending = state.classical_fallback_probe_pending;
        let classical_fallback_probe_cooldown_until = state.classical_fallback_probe_cooldown_until;
        let pq_fallback_probe_pending: std::collections::BTreeSet<session::PqSuite> = state
            .pq_fallback_probe_pending
            .iter()
            .filter_map(|&s| u8::try_from(s).ok().and_then(session::PqSuite::from_u8))
            .collect();
        let pq_fallback_probe_cooldown_until: std::collections::BTreeMap<session::PqSuite, u64> =
            state
                .pq_fallback_probe_cooldowns
                .iter()
                .filter_map(|entry| {
                    u8::try_from(entry.suite)
                        .ok()
                        .and_then(session::PqSuite::from_u8)
                        .map(|suite| (suite, entry.until))
                })
                .collect();
        if classical_fallback_probe_pending {
            state.used_one_time_prekeys = state.used_one_time_prekeys.max(REFILL_USED);
        }
        if !pq_fallback_probe_pending.is_empty() {
            state.used_pq_one_time_prekeys = state.used_pq_one_time_prekeys.max(REFILL_USED);
        }
        let mut used_pq_by_suite = std::collections::BTreeMap::new();
        for &suite in &pq_fallback_probe_pending {
            used_pq_by_suite.insert(suite, REFILL_USED);
        }
        Self {
            vault,
            lock_generation: crate::glue::lock_generation(),
            server,
            audience,
            state,
            deferred_initials: deferred.entries,
            carried_deferred_timestamps: deferred.carried_timestamps,
            deferred_envelopes: deferred.envelopes,
            client,
            contacts,
            isolated_contacts,
            isolated_peers,
            server_pq: ServerPqStatus::Unknown,
            server_pq_epoch: 0,
            last_server_classical_opks: None,
            last_server_pq_opks_by_suite: None,
            confirmed_relay_pq_suites: None,
            deferred_refill_rejected_pq_suites: std::collections::BTreeSet::new(),
            used_pq_by_suite,
            relay_classical_opk_queue: None,
            relay_claimed_classical_opks: HashSet::new(),
            accepted_classical_since_baseline: HashSet::new(),
            relay_pq_opk_queue_by_suite: None,
            relay_claimed_pq_opks_by_suite: std::collections::BTreeMap::new(),
            accepted_pq_since_baseline: std::collections::BTreeMap::new(),
            classical_fallback_probe_pending,
            classical_fallback_probe_cooldown_until,
            pq_fallback_probe_pending,
            pq_fallback_probe_cooldown_until,
            unsaved_state: false,
            deferred_acks_after_save: vec![],
            contacts_dirty_late: false,
            unsaved: vec![],
            unsaved_outbox: vec![],
            saved_late: vec![],
            in_flight_push: HashMap::new(),
            history_attachment_ids: None,
        }
    }

    /// Reconcile any `provisional` contacts left on disk after a reload/crash during `start_chat`
    /// (both outbound Phase 2–3 `provisional && !request` and existing-request acceptance Phase A
    /// `provisional && request`, `R10-P1-1`):
    /// - Pure abandoned outbound starts (`!request`, `history_len <= 1`, `!is_known_by_peer()`,
    ///   `!quarantined`) are rolled back cleanly (staging a `PendingRevoke`, restoring any
    ///   `fallback_farewells`, and calling `forget_peer`; if storage fails transiently, they are
    ///   neutralized into unaccepted requests so they never strand as bricked active chats).
    /// - Crossed-start contacts and interrupted existing-request acceptances (`provisional &&
    ///   request`) are preserved as explicit unaccepted requests (`request = true, provisional =
    ///   false`) with `pending_register_grants` cleared and a `PendingRevoke` staged for any
    ///   abandoned grant so the peer's message is not lost and approval requires explicit consent.
    pub(super) async fn cleanup_abandoned_provisional_contacts(&mut self) -> Vec<PublicKey> {
        let targets: Vec<(PublicKey, bool)> = self
            .contacts
            .iter()
            .filter(|c| c.state.provisional)
            .map(|c| {
                let pure_abandoned = !c.state.request
                    && c.state.history_len <= 1
                    && !c.session.is_known_by_peer()
                    && !c.state.quarantined;
                (c.peer, pure_abandoned)
            })
            .collect();
        let mut cleaned = Vec::new();
        for (peer, pure_abandoned) in targets {
            let peer_slot_id = self.client.peer_slot_id(&peer);
            let staged_revoke = self
                .client
                .allocate_grant_version()
                .ok()
                .map(|min_grant_version| (peer_slot_id, min_grant_version));
            if pure_abandoned {
                let retained_farewells = self
                    .contact(&peer)
                    .map(|c| c.state.fallback_farewells.clone())
                    .unwrap_or_default();
                let mut state = self.app_state();
                state
                    .contacts
                    .retain(|c| c.peer.as_slice() != peer.as_slice());
                if let Some((slot, min_ver)) = staged_revoke {
                    if let Some(existing) = state
                        .pending_revokes
                        .iter_mut()
                        .find(|r| r.peer_slot_id.as_slice() == slot.as_slice())
                    {
                        existing.min_grant_version = existing.min_grant_version.max(min_ver);
                    } else {
                        state.pending_revokes.push(PendingRevoke {
                            peer_slot_id: slot.to_vec(),
                            min_grant_version: min_ver,
                        });
                    }
                }
                for farewell in &retained_farewells {
                    if !state
                        .farewells
                        .iter()
                        .any(|existing| existing.push_v2 == farewell.push_v2)
                    {
                        state.farewells.push(farewell.clone());
                    }
                }
                let deferred = self.deferred_record_without_peer(&peer);
                if self.forget_peer(&peer, state, deferred).await.is_ok() {
                    cleaned.push(peer);
                    continue;
                }
                // Storage failed transiently: neutralize into an unaccepted request so the
                // abandoned start never shows as a bricked active chat or transmits a greeting.
                if let Some(contact) = self.contact(&peer) {
                    contact.session.discard_active();
                    contact.session.clear_pending_grants();
                    contact.state.request = true;
                    contact.state.provisional = false;
                    contact.state.greeting_delivery = crate::vault::GREETING_DELIVERY_CONFIRMED;
                    contact.state.awaiting_peer_acceptance = false;
                    contact.state.fallback_farewells.clear();
                }
                if let Some((slot, min_ver)) = staged_revoke {
                    if let Some(existing) = self
                        .state
                        .pending_revokes
                        .iter_mut()
                        .find(|r| r.peer_slot_id.as_slice() == slot.as_slice())
                    {
                        existing.min_grant_version = existing.min_grant_version.max(min_ver);
                    } else {
                        self.state.pending_revokes.push(PendingRevoke {
                            peer_slot_id: slot.to_vec(),
                            min_grant_version: min_ver,
                        });
                    }
                }
                for farewell in &retained_farewells {
                    if !self
                        .state
                        .farewells
                        .iter()
                        .any(|existing| existing.push_v2 == farewell.push_v2)
                    {
                        self.state.farewells.push(farewell.clone());
                    }
                }
                self.unsaved_state = true;
                cleaned.push(peer);
            } else {
                // Crossed-start inbound message or quarantined request arrived before the crash:
                // convert to an explicit unaccepted request while revoking any abandoned outbound
                // grant AND discarding our never-transmitted outbound session if it is still
                // `active` (`!is_known_by_peer()`) so later acceptance or classical approval never
                // wedges on the dead outbound session.
                if let Some(contact) = self.contact(&peer) {
                    if !contact.session.is_known_by_peer() {
                        contact.session.discard_active();
                    }
                    contact.session.clear_pending_grants();
                    contact.state.request = true;
                    contact.state.provisional = false;
                    contact.state.greeting_delivery = crate::vault::GREETING_DELIVERY_CONFIRMED;
                    contact.state.greeting_sent_at = 0;
                    contact.state.awaiting_peer_acceptance = false;
                }
                if let Some((slot, min_ver)) = staged_revoke {
                    if let Some(existing) = self
                        .state
                        .pending_revokes
                        .iter_mut()
                        .find(|r| r.peer_slot_id.as_slice() == slot.as_slice())
                    {
                        existing.min_grant_version = existing.min_grant_version.max(min_ver);
                    } else {
                        self.state.pending_revokes.push(PendingRevoke {
                            peer_slot_id: slot.to_vec(),
                            min_grant_version: min_ver,
                        });
                    }
                }
                if self.save_state().await.is_err() {
                    self.unsaved_state = true;
                }
                cleaned.push(peer);
            }
        }
        cleaned
    }

    pub(super) fn bump_server_pq_epoch(&mut self) -> u64 {
        self.server_pq_epoch = self.server_pq_epoch.wrapping_add(1).max(1);
        self.server_pq_epoch
    }

    pub(super) fn set_server_pq(&mut self, status: ServerPqStatus) {
        self.server_pq = status;
        self.bump_server_pq_epoch();
    }

    /// Allocate the next vault-wide monotonic conversation generation for a newly created contact.
    pub(super) fn allocate_conversation_gen(&mut self) -> u64 {
        let max_existing = self
            .contacts
            .iter()
            .map(|c| c.state.conversation_gen)
            .chain(self.isolated_contacts.iter().map(|c| c.conversation_gen))
            .max()
            .unwrap_or(0);
        let conv_gen = self
            .state
            .next_conversation_gen
            .max(max_existing.saturating_add(1))
            .max(1);
        self.state.next_conversation_gen = conv_gen.saturating_add(1);
        conv_gen
    }

    /// Resolve the size used to interpret an orphan checkpoint's watermark. A matching
    /// outbox row supplies the digest that verifies its pointer.
    async fn attachment_size_for_orphan(
        &self,
        peer: &PublicKey,
        id: &[u8; 16],
        outgoing: Option<&crate::vault::Outgoing>,
        entry: Option<&HistoryEntry>,
    ) -> crate::vault::Result<Option<u64>> {
        if let Some(o) = outgoing.filter(|o| !o.awaits_upload) {
            return self
                .attachment_size_for_outbox(peer, o.history_index, id, o.sealed, &o.content_digest)
                .await;
        }
        Ok(
            match entry
                .filter(|e| e.outgoing)
                .and_then(|e| e.content.as_ref())
                .and_then(|c| c.kind.as_ref())
            {
                Some(Kind::Attachment(ptr)) if ptr.id.as_slice() == id => Some(ptr.size),
                _ => None,
            },
        )
    }

    /// Look up the declared byte size of attachment `id` for outbox item `(peer, idx)` from
    /// the authoritative unsealed `OutgoingRecord` (when `!sealed`) or a digest-matching outgoing
    /// `HistoryEntry`, propagating non-`Corrupt` storage errors so transient IDB read failures
    /// never discard a completed upload and colliding history pointers never fake completion
    /// (`R16-P2-6`, `R61-P1-5`).
    pub(super) async fn attachment_size_for_outbox(
        &self,
        peer: &PublicKey,
        idx: u64,
        id: &[u8],
        sealed: bool,
        expected_digest: &[u8],
    ) -> crate::vault::Result<Option<u64>> {
        if !sealed {
            match self.vault.outgoing(peer, idx).await {
                Ok(rec) => {
                    let digest_ok = expected_digest.len() != 32
                        || crate::vault::content_kind_digest(&rec.content) == expected_digest;
                    if digest_ok {
                        let kind = crate::vault::ZeroizingKind::from_bytes(&rec.content);
                        if let Some(Kind::Attachment(ptr)) = kind.as_ref().and_then(|k| k.as_ref())
                            && ptr.id.as_slice() == id
                        {
                            return Ok(Some(ptr.size));
                        }
                    }
                }
                Err(crate::vault::Error::Corrupt(_)) => {}
                Err(e) => return Err(e),
            }
        }
        match self.vault.entry(peer, idx).await {
            Ok(Some(entry)) => {
                let entry = crate::vault::ZeroizingHistoryEntry::new(entry);
                if let Some(e) = entry.as_ref()
                    && e.outgoing
                    && let Some(kind @ Kind::Attachment(ptr)) =
                        e.content.as_ref().and_then(|c| c.kind.as_ref())
                    && ptr.id.as_slice() == id
                {
                    let digest_ok = expected_digest.len() != 32
                        || crate::vault::content_kind_digest_of(kind) == expected_digest;
                    if digest_ok {
                        return Ok(Some(ptr.size));
                    }
                }
            }
            Ok(None) | Err(crate::vault::Error::Corrupt(_)) => {}
            Err(e) => return Err(e),
        }
        Ok(None)
    }

    fn delete_job_target(&self, peer: &PublicKey) -> attachments::DeleteJobTarget {
        if let Some(contact) = self.contacts.iter().find(|c| c.peer == *peer) {
            attachments::DeleteJobTarget::LiveContact(contact.state.conversation_gen)
        } else if let Some(iso) = self
            .isolated_contacts
            .iter()
            .find(|c| c.peer.as_slice() == peer.as_slice())
        {
            attachments::DeleteJobTarget::IsolatedContact(iso.conversation_gen)
        } else {
            attachments::DeleteJobTarget::Orphan
        }
    }

    fn matches_delete_job_target(
        &self,
        peer: &PublicKey,
        target: attachments::DeleteJobTarget,
    ) -> bool {
        match target {
            attachments::DeleteJobTarget::LiveContact(expected_gen) => self
                .contacts
                .iter()
                .any(|c| c.peer == *peer && c.state.conversation_gen == expected_gen),
            attachments::DeleteJobTarget::IsolatedContact(expected_gen) => {
                !self.contacts.iter().any(|c| c.peer == *peer)
                    && self.isolated_contacts.iter().any(|c| {
                        c.peer.as_slice() == peer.as_slice() && c.conversation_gen == expected_gen
                    })
            }
            attachments::DeleteJobTarget::Orphan => {
                !self.contacts.iter().any(|c| c.peer == *peer)
                    && !self
                        .isolated_contacts
                        .iter()
                        .any(|c| c.peer.as_slice() == peer.as_slice())
            }
        }
    }

    /// Stage a durable relay attachment delete in `AppState.pending_attachment_deletes`
    /// (deduplicated by `(peer, id)`) so a 503 + page reload never strands blobs whose
    /// `PendingUpload` was already forgotten (`R38-P2-4`, `R42-P3-4`), preserving distinct
    /// existing 32-byte credentials in `extra_keys` (`R41-P2-8`), preserving any 16-byte upload
    /// token (`R42-P2-11`), and wiping duplicate/excess/invalid credentials before drop
    /// (`R42-P3-5`).
    /// Stage a durable relay deletion intent (`PendingAttachmentDelete`) for `(peer, id)` (`R38-P2-4`).
    /// Returns `true` iff every valid supplied key/token is now durably stored in the staged entry
    /// (returning `false` if a distinct valid credential could not be retained due to list cap so
    /// callers keep the source `PendingUpload` record intact, `R45-P2-13`).
    pub(super) fn stage_pending_attachment_delete(
        &mut self,
        peer: &PublicKey,
        id: [u8; 16],
        key: Vec<u8>,
        history_index: Option<u64>,
    ) -> bool {
        self.stage_pending_attachment_delete_with_token(peer, id, key, None, history_index)
    }

    pub(super) fn stage_pending_attachment_delete_with_token(
        &mut self,
        peer: &PublicKey,
        id: [u8; 16],
        key: Vec<u8>,
        upload_token: Option<Vec<u8>>,
        history_index: Option<u64>,
    ) -> bool {
        self.stage_pending_attachment_delete_with_token_mode(
            peer,
            id,
            key,
            upload_token,
            history_index,
            false,
        )
    }

    pub(super) fn stage_pending_attachment_delete_with_token_mode(
        &mut self,
        peer: &PublicKey,
        id: [u8; 16],
        key: Vec<u8>,
        upload_token: Option<Vec<u8>>,
        history_index: Option<u64>,
        only_if_incomplete: bool,
    ) -> bool {
        const MAX_EXTRA_DELETE_KEYS: usize = 4;
        const MAX_EXTRA_UPLOAD_TOKENS: usize = 8;
        let mut key = zeroize::Zeroizing::new(key);
        let mut upload_token = upload_token.map(zeroize::Zeroizing::new);
        let valid_key = key.len() == session::attachment::KEY_LENGTH;
        let valid_token = upload_token
            .as_ref()
            .is_some_and(|t| t.len() == session::attachment::TOKEN_LENGTH);
        if !valid_key && !valid_token {
            return true;
        }
        // R45-P2-8: Fall back to `isolated_contacts` when computing `conversation_gen` so
        // isolated contacts retain their scoped generation in tag 25.
        let conv_gen = self
            .contacts
            .iter()
            .find(|c| c.peer == *peer)
            .map(|c| c.state.conversation_gen)
            .or_else(|| {
                self.isolated_contacts
                    .iter()
                    .find(|c| c.peer == *peer)
                    .map(|c| c.conversation_gen)
            })
            .unwrap_or(0);
        let mut all_retained = true;
        // R73-P1-3: Match ONLY active (`!d.forget_only`) rows so a coexisting `forget_only` marker
        // never shadows a credentialless unconditional row (creating duplicate `!forget_only` rows),
        // then clear any obsolete `forget_only` marker once the active delete row is staged.
        if let Some(existing) = self.state.pending_attachment_deletes.iter_mut().find(|d| {
            !d.forget_only
                && d.id.as_slice() == id.as_slice()
                && d.peer.as_slice() == peer.as_slice()
        }) {
            if valid_key {
                if existing.key.len() != session::attachment::KEY_LENGTH {
                    let mut old_key =
                        std::mem::replace(&mut existing.key, std::mem::take(&mut *key));
                    zeroize::Zeroize::zeroize(&mut old_key);
                } else if existing.key != *key && !existing.extra_keys.iter().any(|ek| ek == &*key)
                {
                    if existing.extra_keys.len() < MAX_EXTRA_DELETE_KEYS {
                        existing.extra_keys.push(std::mem::take(&mut *key));
                    } else {
                        all_retained = false;
                    }
                }
            }
            if valid_token && let Some(ref mut tok) = upload_token {
                if existing.upload_token.len() != session::attachment::TOKEN_LENGTH {
                    let mut old_tok =
                        std::mem::replace(&mut existing.upload_token, std::mem::take(&mut **tok));
                    zeroize::Zeroize::zeroize(&mut old_tok);
                } else if existing.upload_token != **tok
                    && !existing.extra_upload_tokens.iter().any(|et| et == &**tok)
                {
                    if existing.extra_upload_tokens.len() < MAX_EXTRA_UPLOAD_TOKENS {
                        existing
                            .extra_upload_tokens
                            .push(std::mem::take(&mut **tok));
                    } else {
                        all_retained = false;
                    }
                }
            }
            if conv_gen != 0 || existing.peer.is_empty() {
                existing.peer = peer.to_vec();
                existing.conversation_gen = conv_gen;
            }
            if history_index.is_some() {
                existing.history_index = history_index;
            }
            existing.only_if_incomplete &= only_if_incomplete;
        } else {
            self.state
                .pending_attachment_deletes
                .push(crate::vault::PendingAttachmentDelete {
                    id: id.to_vec(),
                    key: if valid_key {
                        std::mem::take(&mut *key)
                    } else {
                        Vec::new()
                    },
                    peer: peer.to_vec(),
                    conversation_gen: conv_gen,
                    history_index,
                    extra_keys: Vec::new(),
                    upload_token: if valid_token {
                        upload_token
                            .as_mut()
                            .map(|t| std::mem::take(&mut **t))
                            .unwrap_or_default()
                    } else {
                        Vec::new()
                    },
                    extra_upload_tokens: Vec::new(),
                    only_if_incomplete,
                    forget_only: false,
                });
        }
        self.remove_durable_forget_only_rows(peer, &id);
        all_retained
    }

    /// Durably stage unconditional relay-delete intent (`only_if_incomplete = false`,
    /// `forget_only = false`) for `(peer, id)` WITHOUT writing a permanently refused credential
    /// into tag 25 (`R71-P2-2`): upgrades any existing `(peer, id)` row in place or appends a
    /// credentialless unconditional row so fallback retries, reload `note_gone`, and concurrent
    /// `run_upload_with_mode` `PendingUpload` preservation all remain durable.
    pub(super) fn stage_unconditional_pending_attachment_delete_intent(
        &mut self,
        peer: &PublicKey,
        id: [u8; 16],
        history_index: Option<u64>,
    ) {
        let conv_gen = self
            .contacts
            .iter()
            .find(|c| c.peer == *peer)
            .map(|c| c.state.conversation_gen)
            .or_else(|| {
                self.isolated_contacts
                    .iter()
                    .find(|c| c.peer == *peer)
                    .map(|c| c.conversation_gen)
            })
            .unwrap_or(0);
        if let Some(existing) = self.state.pending_attachment_deletes.iter_mut().find(|d| {
            !d.forget_only
                && d.id.as_slice() == id.as_slice()
                && d.peer.as_slice() == peer.as_slice()
        }) {
            existing.only_if_incomplete = false;
            if history_index.is_some() {
                existing.history_index = history_index;
            }
            if conv_gen != 0 || existing.peer.is_empty() {
                existing.peer = peer.to_vec();
                existing.conversation_gen = conv_gen;
            }
        } else {
            self.state
                .pending_attachment_deletes
                .push(crate::vault::PendingAttachmentDelete {
                    id: id.to_vec(),
                    key: Vec::new(),
                    peer: peer.to_vec(),
                    conversation_gen: conv_gen,
                    history_index,
                    extra_keys: Vec::new(),
                    upload_token: Vec::new(),
                    extra_upload_tokens: Vec::new(),
                    only_if_incomplete: false,
                    forget_only: false,
                });
        }
        self.remove_durable_forget_only_rows(peer, &id);
    }

    /// Whether `AppState.pending_attachment_deletes` holds ANY unconditional (`!only_if_incomplete`)
    /// relay-delete row for `id` (`R48-P2-2`, `R49-P2-1`, `R52-P2-3`, excluding `forget_only`
    /// local-erasure markers, `R63-P1-2`). Because relay attachment blobs are keyed globally by
    /// `id` and `sync()` Loop 2 unconditionally deletes every `!only_if_incomplete` row across all
    /// peers/peerless entries, pre-dispatch and orphan-delete checks must treat any unconditional
    /// tag-25 row for `id` as active delete intent, while conditional `only_if_incomplete` rows
    /// never assert unconditional deletion intent.
    pub(super) fn has_durable_pending_attachment_delete(
        &self,
        _peer: &PublicKey,
        id: &[u8; 16],
    ) -> bool {
        self.state
            .pending_attachment_deletes
            .iter()
            .any(|d| d.id.as_slice() == id.as_slice() && !d.only_if_incomplete && !d.forget_only)
    }

    /// Whether `AppState.pending_attachment_deletes` holds ANY active relay-delete durable tag-25
    /// row (either unconditional or conditional `only_if_incomplete`, excluding `forget_only`
    /// local-erasure markers) for `id`, used for retaining `PendingUpload` credentials until Loop 2
    /// settles (`R59-P2-3`, `R63-P1-2`).
    pub(super) fn has_any_durable_pending_attachment_delete(
        &self,
        _peer: &PublicKey,
        id: &[u8; 16],
    ) -> bool {
        self.state
            .pending_attachment_deletes
            .iter()
            .any(|d| d.id.as_slice() == id.as_slice() && !d.forget_only)
    }

    fn has_durable_delete_for_orphan_checkpoint(
        &self,
        peer: &PublicKey,
        cp: &crate::vault::UploadCheckpoint,
        id: &[u8; 16],
    ) -> bool {
        // Explicit waiting checkpoints have no relay credentials to lend to another peer.
        if cp.upload_state == crate::vault::UPLOAD_STATE_WAITING {
            self.has_durable_pending_attachment_delete_for_peer(peer, id)
        } else {
            self.has_any_durable_pending_attachment_delete(peer, id)
        }
    }

    fn has_conditional_attachment_delete(&self, id: &[u8; 16]) -> bool {
        self.state
            .pending_attachment_deletes
            .iter()
            .any(|d| !d.forget_only && d.only_if_incomplete && d.id.as_slice() == id)
    }

    /// Peer-scoped variant of `has_any_durable_pending_attachment_delete` (`R65-P1-5`): matches
    /// active `!forget_only` rows owned by `peer` (or peerless rows when `peer == [0; 32]`),
    /// excluding unrelated sibling peers so Peer A's `settle_protocol_exhausted_upload_local`
    /// atomically erases Peer A's `PendingUpload` even when Peer B or a peerless row remains.
    pub(super) fn has_durable_pending_attachment_delete_for_peer(
        &self,
        peer: &PublicKey,
        id: &[u8; 16],
    ) -> bool {
        self.state.pending_attachment_deletes.iter().any(|d| {
            !d.forget_only
                && d.id.as_slice() == id.as_slice()
                && if peer == &[0u8; 32] {
                    d.peer.len() != 32 || d.peer.as_slice() == peer.as_slice()
                } else {
                    d.peer.as_slice() == peer.as_slice()
                }
        })
    }

    /// Whether `peer` (live OR isolated, `R66-P1-2`, `R67-P1-4`, `R72-P1-3`) currently holds a
    /// live `awaits_upload` outbox row owning `pending`'s exact slot `pending.history_index`:
    /// matches explicit `o.attachment_id == id && o.history_index == pending.history_index` OR a
    /// digest-compatible legacy empty-ID waiting row at `pending.history_index`.
    pub(super) fn has_live_waiting_owner_for_upload(
        &self,
        peer: &PublicKey,
        id: &[u8; 16],
        pending: &PendingUpload,
    ) -> bool {
        let expected_dig = crate::vault::content_kind_digest_of(&Kind::Attachment(
            crate::content::AttachmentPointer {
                id: Vec::new(),
                key: Vec::new(),
                size: pending.size,
                name: pending.name.clone(),
                mime: pending.mime.clone(),
                expires: 0,
            },
        ));
        let matches_outbox = |outbox: &[crate::vault::Outgoing]| {
            outbox.iter().any(|o| {
                !o.non_attachment
                    && o.awaits_upload
                    && o.history_index == pending.history_index
                    && (o.attachment_id.as_slice() == id.as_slice()
                        || (o.attachment_id.is_empty()
                            && (o.content_digest.len() != 32
                                || o.content_digest.as_slice() == expected_dig.as_slice())))
            })
        };
        self.contacts
            .iter()
            .any(|c| c.peer == *peer && matches_outbox(&c.state.outbox))
            || self
                .isolated_contacts
                .iter()
                .any(|iso| iso.peer.as_slice() == peer.as_slice() && matches_outbox(&iso.outbox))
    }

    /// Whether an `isolated_contacts` generation for `peer` owns `pending`'s exact waiting slot
    /// (`R72-P1-3`), even when a newer live `Contact` also exists for `peer`.
    pub(super) fn has_isolated_live_waiting_owner_for_upload(
        &self,
        peer: &PublicKey,
        id: &[u8; 16],
        pending: &PendingUpload,
    ) -> bool {
        let expected_dig = crate::vault::content_kind_digest_of(&Kind::Attachment(
            crate::content::AttachmentPointer {
                id: Vec::new(),
                key: Vec::new(),
                size: pending.size,
                name: pending.name.clone(),
                mime: pending.mime.clone(),
                expires: 0,
            },
        ));
        self.isolated_contacts.iter().any(|iso| {
            iso.peer.as_slice() == peer.as_slice()
                && iso.outbox.iter().any(|o| {
                    !o.non_attachment
                        && o.awaits_upload
                        && o.history_index == pending.history_index
                        && (o.attachment_id.as_slice() == id.as_slice()
                            || (o.attachment_id.is_empty()
                                && (o.content_digest.len() != 32
                                    || o.content_digest.as_slice() == expected_dig.as_slice())))
                })
        })
    }

    /// Whether `peer` (live OR isolated, `R66-P1-2`, `R67-P1-4`) currently holds an explicit live
    /// `awaits_upload` outbox row carrying `id`.
    pub(super) fn has_explicit_waiting_owner_for_peer(
        &self,
        peer: &PublicKey,
        id: &[u8; 16],
    ) -> bool {
        let matches_outbox = |outbox: &[crate::vault::Outgoing]| {
            outbox.iter().any(|o| {
                !o.non_attachment && o.awaits_upload && o.attachment_id.as_slice() == id.as_slice()
            })
        };
        self.contacts
            .iter()
            .any(|c| c.peer == *peer && matches_outbox(&c.state.outbox))
            || self
                .isolated_contacts
                .iter()
                .any(|iso| iso.peer.as_slice() == peer.as_slice() && matches_outbox(&iso.outbox))
    }

    /// Whether `peer` (live OR isolated, `R68-P2-5`, `R72-P1-2`) currently holds a live
    /// `awaits_upload` outbox row matching checkpoint `cp` (`UPLOAD_STATE_WAITING` or unstarted
    /// protobuf-default `upload_state == 0`), covering both explicit `o.attachment_id == id` AND
    /// legacy empty-ID rows at `cp.history_index` (requiring no colliding non-waiting outbox row
    /// at `cp.history_index` when `cp.upload_state == 0` is ambiguous).
    pub(super) fn has_live_waiting_owner_for_checkpoint(
        &self,
        peer: &PublicKey,
        cp: &crate::vault::UploadCheckpoint,
        id: &[u8; 16],
    ) -> bool {
        self.contacts.iter().any(|c| {
            c.peer == *peer && Self::checkpoint_has_waiting_owner(&c.state.outbox, cp, id, false)
        }) || self.has_isolated_live_waiting_owner_for_checkpoint(peer, cp, id)
    }

    pub(super) fn has_isolated_live_waiting_owner_for_checkpoint(
        &self,
        peer: &PublicKey,
        cp: &crate::vault::UploadCheckpoint,
        id: &[u8; 16],
    ) -> bool {
        self.isolated_contacts.iter().any(|c| {
            c.peer.as_slice() == peer.as_slice()
                && Self::checkpoint_has_waiting_owner(&c.outbox, cp, id, false)
        })
    }

    fn checkpoint_owned_only_by_isolated_contact(
        &self,
        peer: &PublicKey,
        cp: &crate::vault::UploadCheckpoint,
        id: &[u8; 16],
    ) -> bool {
        self.checkpoint_waiting_owned_only_by_isolated_contact(peer, cp, id)
            && !self.has_durable_pending_attachment_delete_for_peer(peer, id)
            && !self.contacts.iter().any(|c| {
                c.peer == *peer
                    && c.state.outbox.iter().any(|o| {
                        !o.non_attachment
                            && !o.awaits_upload
                            && (o.attachment_id.as_slice() == id
                                || (o.attachment_id.is_empty()
                                    && o.history_index == cp.history_index))
                    })
            })
    }

    fn checkpoint_waiting_owned_only_by_isolated_contact(
        &self,
        peer: &PublicKey,
        cp: &crate::vault::UploadCheckpoint,
        id: &[u8; 16],
    ) -> bool {
        self.has_isolated_live_waiting_owner_for_checkpoint(peer, cp, id)
            && !self.contacts.iter().any(|c| {
                c.peer == *peer && Self::checkpoint_has_waiting_owner(&c.state.outbox, cp, id, true)
            })
    }

    fn checkpoint_has_waiting_owner(
        outbox: &[crate::vault::Outgoing],
        cp: &crate::vault::UploadCheckpoint,
        id: &[u8; 16],
        undispatched_only: bool,
    ) -> bool {
        if !matches!(cp.upload_state, crate::vault::UPLOAD_STATE_WAITING | 0)
            || cp.has_started_state()
        {
            return false;
        }
        let slot_has_non_waiting = cp.upload_state == 0
            && outbox.iter().any(|o| {
                !o.non_attachment && !o.awaits_upload && o.history_index == cp.history_index
            });
        outbox.iter().any(|o| {
            !o.non_attachment
                && o.awaits_upload
                && (!undispatched_only || !o.dispatched)
                && (o.attachment_id.as_slice() == id.as_slice()
                    || (!slot_has_non_waiting
                        && o.attachment_id.is_empty()
                        && o.history_index == cp.history_index))
        })
    }

    /// Waiting rows that a cancel can still settle in the current conversation. An evicted
    /// card can identify a legacy empty-ID row even after the checkpoint has disappeared.
    fn live_contact_has_waiting_for_id(
        &self,
        peer: &PublicKey,
        id: &[u8; 16],
        mut card_slots: impl Iterator<Item = u64>,
    ) -> bool {
        let Some(contact) = self.contacts.iter().find(|c| c.peer == *peer) else {
            return false;
        };
        let outbox = &contact.state.outbox;
        let waiting = outbox
            .iter()
            .filter(|o| !o.non_attachment && o.awaits_upload && !o.dispatched);
        waiting
            .clone()
            .any(|o| o.attachment_id.as_slice() == id.as_slice())
            || self
                .vault
                .tracked_upload_checkpoints(Some(peer))
                .iter()
                .any(|cp| {
                    cp.id.as_slice() == id.as_slice()
                        && Self::checkpoint_has_waiting_owner(outbox, cp, id, true)
                })
            || card_slots.any(|idx| {
                waiting
                    .clone()
                    .any(|o| o.attachment_id.is_empty() && o.history_index == idx)
            })
    }

    /// Whether `peer` (live OR isolated, `R68-P2-3`, `R69-P2-3`) currently holds a live
    /// `awaits_upload` outbox row matching a displayed waiting UI card `(id, waiting_history_index)`.
    /// When `waiting_history_index` is `Some(widx)`, requires `o.history_index == widx` for BOTH
    /// explicit-ID and legacy empty-ID rows so a stale waiting card from an older slot never
    /// matches a current waiting upload sharing `id` at a newer slot.
    pub(super) fn has_live_waiting_owner_for_card(
        &self,
        peer: &PublicKey,
        id: &[u8; 16],
        waiting_history_index: Option<u64>,
    ) -> bool {
        self.has_live_contact_waiting_owner_for_card(peer, id, waiting_history_index, None)
            || self.isolated_contacts.iter().any(|iso| {
                iso.peer.as_slice() == peer.as_slice()
                    && Self::outbox_owns_waiting_card(&iso.outbox, id, waiting_history_index)
            })
    }

    pub(super) fn has_live_contact_waiting_owner_for_card(
        &self,
        peer: &PublicKey,
        id: &[u8; 16],
        waiting_history_index: Option<u64>,
        expected_conv_gen: Option<u64>,
    ) -> bool {
        self.contacts.iter().any(|c| {
            c.peer == *peer
                && expected_conv_gen.is_none_or(|expected| c.state.conversation_gen == expected)
                && Self::outbox_owns_waiting_card(&c.state.outbox, id, waiting_history_index)
        })
    }

    fn outbox_owns_waiting_card(
        outbox: &[crate::vault::Outgoing],
        id: &[u8; 16],
        waiting_history_index: Option<u64>,
    ) -> bool {
        outbox.iter().any(|o| {
            !o.non_attachment
                && o.awaits_upload
                && waiting_history_index.is_none_or(|widx| o.history_index == widx)
                && (o.attachment_id.as_slice() == id.as_slice()
                    || (o.attachment_id.is_empty()
                        && Some(o.history_index) == waiting_history_index))
        })
    }

    /// Whether `(peer, id)` holds a durable `forget_only` local-erasure marker for `peer`'s
    /// current live or isolated conversation generation (`R63-P1-2`).
    pub(super) fn has_durable_forget_only_upload(&self, peer: &PublicKey, id: &[u8; 16]) -> bool {
        let cur_gen = self
            .contacts
            .iter()
            .find(|c| c.peer == *peer)
            .map(|c| c.state.conversation_gen)
            .or_else(|| {
                self.isolated_contacts
                    .iter()
                    .find(|c| c.peer.as_slice() == peer.as_slice())
                    .map(|c| c.conversation_gen)
            })
            .unwrap_or(0);
        self.state.pending_attachment_deletes.iter().any(|d| {
            d.forget_only
                && d.id.as_slice() == id.as_slice()
                && d.peer.as_slice() == peer.as_slice()
                && (d.conversation_gen == 0 || d.conversation_gen == cur_gen)
        })
    }

    /// Remove durable `forget_only` markers for `(peer, id)` from `AppState` prior to atomic
    /// `promote_upload_with(..., None, ...)` (`R63-P1-2`). Returns `true` if any row was removed.
    pub(super) fn remove_durable_forget_only_rows(
        &mut self,
        peer: &PublicKey,
        id: &[u8; 16],
    ) -> bool {
        let before = self.state.pending_attachment_deletes.len();
        self.state.pending_attachment_deletes.retain(|d| {
            !(d.forget_only
                && d.id.as_slice() == id.as_slice()
                && d.peer.as_slice() == peer.as_slice())
        });
        self.state.pending_attachment_deletes.len() != before
    }

    /// Record a credentialless durable `forget_only = true` marker in tag 25 for `(peer, id)` so a
    /// transient local erase failure after permanent `Protocol` exhaustion never resurrects the
    /// upload on reload and never repeats refused relay RPCs (`R63-P1-2`).
    pub(super) fn stage_durable_forget_only_upload(
        &mut self,
        peer: &PublicKey,
        id: [u8; 16],
        history_index: Option<u64>,
    ) {
        let conv_gen = self
            .contacts
            .iter()
            .find(|c| c.peer == *peer)
            .map(|c| c.state.conversation_gen)
            .or_else(|| {
                self.isolated_contacts
                    .iter()
                    .find(|c| c.peer.as_slice() == peer.as_slice())
                    .map(|c| c.conversation_gen)
            })
            .unwrap_or(0);
        if let Some(existing) = self.state.pending_attachment_deletes.iter_mut().find(|d| {
            d.forget_only
                && d.id.as_slice() == id.as_slice()
                && d.peer.as_slice() == peer.as_slice()
        }) {
            existing.zeroize_secrets();
            existing.key.clear();
            existing.extra_keys.clear();
            existing.upload_token.clear();
            existing.extra_upload_tokens.clear();
            if conv_gen != 0 || existing.peer.is_empty() {
                existing.peer = peer.to_vec();
                existing.conversation_gen = conv_gen;
            }
            if history_index.is_some() {
                existing.history_index = history_index;
            }
            existing.only_if_incomplete = true;
            existing.forget_only = true;
        } else {
            // R64-P1-1 + R64-P2-2: Store `only_if_incomplete: true` so a `forget_only` marker
            // never implies unconditional relay intent, and never silently drop the marker at an
            // arbitrary 256-row cap when `stage_pending_attachment_delete_with_token_mode` already
            // permitted > 256 entries.
            self.state
                .pending_attachment_deletes
                .push(crate::vault::PendingAttachmentDelete {
                    id: id.to_vec(),
                    key: Vec::new(),
                    peer: peer.to_vec(),
                    conversation_gen: conv_gen,
                    history_index,
                    extra_keys: Vec::new(),
                    upload_token: Vec::new(),
                    extra_upload_tokens: Vec::new(),
                    only_if_incomplete: true,
                    forget_only: true,
                });
        }
    }

    /// Whether `(peer, id)` has a durable deletion intent in either
    /// `ContactState.deleted_attachments` or `AppState.pending_attachment_deletes` for `peer`'s
    /// live or isolated conversation generation (`R44-P2-10`, `R45-P2-7`).
    pub(super) fn has_durable_delete_intent(&self, peer: &PublicKey, id: &[u8; 16]) -> bool {
        if self
            .contacts
            .iter()
            .any(|c| c.peer == *peer && c.is_attachment_deleted(id))
            || self.isolated_contacts.iter().any(|iso| {
                iso.peer.as_slice() == peer.as_slice()
                    && iso
                        .deleted_attachments
                        .iter()
                        .any(|d| d.id.as_slice() == id.as_slice())
            })
        {
            return true;
        }
        self.has_durable_pending_attachment_delete(peer, id)
    }

    /// Whether 32-byte `key` is already stored in `AppState.pending_attachment_deletes` for
    /// `(peer, id)` (`R47-P2-4`).
    pub(super) fn has_staged_delete_key(
        &self,
        peer: &PublicKey,
        id: &[u8; 16],
        key: &[u8],
    ) -> bool {
        key.len() == session::attachment::KEY_LENGTH
            && self.state.pending_attachment_deletes.iter().any(|d| {
                d.id.as_slice() == id.as_slice()
                    && d.peer.as_slice() == peer.as_slice()
                    && (d.key.as_slice() == key
                        || d.extra_keys.iter().any(|ek| ek.as_slice() == key))
            })
    }

    /// Prune relay-refused (`ErrorKind::Protocol`) credentials from matching durable tag-25 rows,
    /// optionally persisting surviving fallback credentials (e.g. after a transient fallback 503),
    /// promoting only valid-length credentials while zeroizing replaced corrupt primary buffers,
    /// and removing an entry ONLY when `remove_if_empty` is `true` and no valid primary or extra
    /// credential remains (`R48-P2-4`, `R48-P2-9`, `R48-P2-10`).
    #[allow(clippy::too_many_arguments)]
    pub(super) fn prune_pending_attachment_delete_rows(
        &mut self,
        peer: Option<&PublicKey>,
        id: &[u8; 16],
        rejected_keys: &[zeroize::Zeroizing<[u8; session::attachment::KEY_LENGTH]>],
        rejected_tokens: &[zeroize::Zeroizing<[u8; session::attachment::TOKEN_LENGTH]>],
        preserve_keys: &[zeroize::Zeroizing<[u8; session::attachment::KEY_LENGTH]>],
        preserve_tokens: &[zeroize::Zeroizing<[u8; session::attachment::TOKEN_LENGTH]>],
        remove_if_empty: bool,
        only_conditional: bool,
    ) -> bool {
        const MAX_EXTRA_DELETE_KEYS: usize = 4;
        const MAX_EXTRA_UPLOAD_TOKENS: usize = 8;
        // R51-P2-3: Because `finish_server_delete_one_inner` and Loop 2 pool credentials across
        // ALL tag-25 rows sharing `id`, definitively `Protocol`-refused keys/tokens are invalid
        // for EVERY row sharing `id` (even sibling peers), while preserving fallback credentials
        // and deleting exhausted rows remain strictly scoped to `(peer, only_conditional)`.
        let matches_id = |d: &crate::vault::PendingAttachmentDelete| {
            !d.forget_only && d.id.as_slice() == id.as_slice()
        };
        let in_scope = |d: &crate::vault::PendingAttachmentDelete| {
            matches_id(d)
                && (!only_conditional || d.only_if_incomplete)
                && match peer {
                    Some(p) => d.peer.len() != 32 || d.peer.as_slice() == p.as_slice(),
                    None => d.peer.len() != 32,
                }
        };
        if !self.state.pending_attachment_deletes.iter().any(matches_id) {
            return false;
        }
        let mut changed = false;
        let mut removed_unconditional = false;
        let mut i = 0;
        while i < self.state.pending_attachment_deletes.len() {
            if !matches_id(&self.state.pending_attachment_deletes[i]) {
                i += 1;
                continue;
            }
            let row_in_scope = in_scope(&self.state.pending_attachment_deletes[i]);
            let row_matches_mode =
                !only_conditional || self.state.pending_attachment_deletes[i].only_if_incomplete;
            let entry = &mut self.state.pending_attachment_deletes[i];
            let before_ek = entry.extra_keys.len();
            for ek in &mut entry.extra_keys {
                if rejected_keys
                    .iter()
                    .any(|rk| ek.as_slice() == rk.as_slice())
                {
                    zeroize::Zeroize::zeroize(ek);
                }
            }
            entry.extra_keys.retain(|ek| !ek.is_empty());
            if entry.extra_keys.len() != before_ek {
                changed = true;
            }
            if rejected_keys
                .iter()
                .any(|rk| entry.key.as_slice() == rk.as_slice())
            {
                changed = true;
                zeroize::Zeroize::zeroize(&mut entry.key);
            }
            let before_et = entry.extra_upload_tokens.len();
            for et in &mut entry.extra_upload_tokens {
                if rejected_tokens
                    .iter()
                    .any(|rt| et.as_slice() == rt.as_slice())
                {
                    zeroize::Zeroize::zeroize(et);
                }
            }
            entry.extra_upload_tokens.retain(|et| !et.is_empty());
            if entry.extra_upload_tokens.len() != before_et {
                changed = true;
            }
            if !entry.upload_token.is_empty()
                && rejected_tokens
                    .iter()
                    .any(|rt| entry.upload_token.as_slice() == rt.as_slice())
            {
                changed = true;
                zeroize::Zeroize::zeroize(&mut entry.upload_token);
            }
            // R52-P2-1: Stage preserved fallback credentials not only into in-scope rows but also
            // into any out-of-scope row whose primary credential was just wiped empty so transient
            // fallback errors never leave zombie credentialless sibling rows.
            let stage_preserved = row_in_scope
                || (entry.key.len() != session::attachment::KEY_LENGTH
                    && entry.upload_token.len() != session::attachment::TOKEN_LENGTH);
            if stage_preserved {
                for pk in preserve_keys {
                    if rejected_keys
                        .iter()
                        .any(|rk| rk.as_slice() == pk.as_slice())
                    {
                        continue;
                    }
                    if entry.key.len() != session::attachment::KEY_LENGTH {
                        let mut old_key = std::mem::replace(&mut entry.key, pk.to_vec());
                        zeroize::Zeroize::zeroize(&mut old_key);
                        changed = true;
                    } else if entry.key.as_slice() != pk.as_slice()
                        && !entry
                            .extra_keys
                            .iter()
                            .any(|ek| ek.as_slice() == pk.as_slice())
                        && entry.extra_keys.len() < MAX_EXTRA_DELETE_KEYS
                    {
                        entry.extra_keys.push(pk.to_vec());
                        changed = true;
                    }
                }
                for pt in preserve_tokens {
                    if rejected_tokens
                        .iter()
                        .any(|rt| rt.as_slice() == pt.as_slice())
                    {
                        continue;
                    }
                    if entry.upload_token.len() != session::attachment::TOKEN_LENGTH {
                        let mut old_tok = std::mem::replace(&mut entry.upload_token, pt.to_vec());
                        zeroize::Zeroize::zeroize(&mut old_tok);
                        changed = true;
                    } else if entry.upload_token.as_slice() != pt.as_slice()
                        && !entry
                            .extra_upload_tokens
                            .iter()
                            .any(|et| et.as_slice() == pt.as_slice())
                        && entry.extra_upload_tokens.len() < MAX_EXTRA_UPLOAD_TOKENS
                    {
                        entry.extra_upload_tokens.push(pt.to_vec());
                        changed = true;
                    }
                }
            }
            if entry.upload_token.len() != session::attachment::TOKEN_LENGTH
                && let Some(pos) = entry
                    .extra_upload_tokens
                    .iter()
                    .position(|et| et.len() == session::attachment::TOKEN_LENGTH)
            {
                let next_tok = entry.extra_upload_tokens.remove(pos);
                zeroize::Zeroize::zeroize(&mut entry.upload_token);
                entry.upload_token = next_tok;
                changed = true;
            }
            if entry.key.len() != session::attachment::KEY_LENGTH
                && let Some(pos) = entry
                    .extra_keys
                    .iter()
                    .position(|ek| ek.len() == session::attachment::KEY_LENGTH)
            {
                let next_key = entry.extra_keys.remove(pos);
                zeroize::Zeroize::zeroize(&mut entry.key);
                entry.key = next_key;
                changed = true;
            }
            let has_remaining_cred = entry.key.len() == session::attachment::KEY_LENGTH
                || entry
                    .extra_keys
                    .iter()
                    .any(|ek| ek.len() == session::attachment::KEY_LENGTH)
                || entry.upload_token.len() == session::attachment::TOKEN_LENGTH
                || entry
                    .extra_upload_tokens
                    .iter()
                    .any(|et| et.len() == session::attachment::TOKEN_LENGTH);
            // R52-P2-1 + R64-P2-2: Remove ANY mode-compatible exhausted row (`row_matches_mode`)
            // when all pooled credentials failed `Protocol` (`remove_if_empty == true`), EXCEPT:
            // 1) when called with empty `rejected_*` (Loop-2 credentialless recheck), restrict
            //    removal strictly to `row_in_scope` so out-of-scope sibling peers settle on their
            //    own `PendingUpload` inspection;
            // 2) when an out-of-scope sibling peer still holds a tracked upload checkpoint on disk,
            //    keep its emptied `!forget_only` row so reload / Sync Loop 2 inspects its
            //    `PendingUpload` (trying any untried sibling creds OR atomically erasing it via
            //    `RecheckPendingCredentials`) instead of stranding or prematurely discarding it.
            // When removing an unconditional row, propagate `only_if_incomplete = false` onto
            // every surviving active relay row for `id`.
            let allow_empty_prune =
                row_in_scope || !rejected_keys.is_empty() || !rejected_tokens.is_empty();
            // R64-P2-2 + R65-P1-5 + R66-P1-3 + R67-P1-6: Preserve an out-of-scope sibling peer's
            // emptied `!forget_only` row whenever that sibling holds a non-waiting tracked upload
            // checkpoint OR is a live/isolated contact matching `entry.conversation_gen` (even when
            // `peer` is `None` in peerless/detached cleanup) so Sync Loop 2 always inspects that
            // sibling's own `HistoryEntry` / unsealed `OutgoingRecord` before pruning its row.
            let sibling_has_uninspected_state = !row_in_scope
                && PublicKey::try_from(entry.peer.as_slice()).is_ok_and(|other_peer| {
                    self.vault
                        .tracked_upload_checkpoints(Some(&other_peer))
                        .iter()
                        .any(|cp| {
                            cp.upload_state != crate::vault::UPLOAD_STATE_WAITING
                                && cp.id.as_slice() == id.as_slice()
                        })
                        || self.contacts.iter().any(|c| {
                            c.peer == other_peer
                                && (entry.conversation_gen == 0
                                    || c.state.conversation_gen == entry.conversation_gen)
                        })
                        || self.isolated_contacts.iter().any(|iso| {
                            iso.peer.as_slice() == other_peer.as_slice()
                                && (entry.conversation_gen == 0
                                    || iso.conversation_gen == entry.conversation_gen)
                        })
                });
            if row_matches_mode
                && !has_remaining_cred
                && remove_if_empty
                && allow_empty_prune
                && !sibling_has_uninspected_state
            {
                if !entry.only_if_incomplete {
                    removed_unconditional = true;
                }
                changed = true;
                entry.zeroize_secrets();
                self.state.pending_attachment_deletes.remove(i);
            } else {
                i += 1;
            }
        }
        if removed_unconditional {
            for d in &mut self.state.pending_attachment_deletes {
                if !d.forget_only && d.id.as_slice() == id.as_slice() && d.only_if_incomplete {
                    d.only_if_incomplete = false;
                    changed = true;
                }
            }
        }
        changed
    }

    /// Whether history/outbox slot `idx` for `peer` belongs to a different message than started
    /// upload `id` (`R41-P2-2`, `R41-P2-3`, `R42-P2-6`, `R49-P2-2`, `R49-P3-1`): scans ALL outbox
    /// rows at `idx` (so a colliding sibling ahead of `id` never short-circuits to conflict),
    /// honors explicit `o.attachment_id == id` immediately, validates empty-ID candidates against
    /// unsealed `OutgoingRecord` / `HistoryEntry` + `content_digest`, and wraps temporary
    /// `HistoryEntry` reads in `ZeroizingHistoryEntry`.
    pub(super) async fn slot_conflicts_with_started_upload(
        &self,
        peer: &PublicKey,
        idx: u64,
        id: &[u8; 16],
    ) -> crate::vault::Result<bool> {
        let mut has_explicit_match = false;
        let mut empty_id_candidates: Vec<(bool, Vec<u8>)> = Vec::new();
        let mut has_colliding_sibling = false;
        let mut scan_outbox_slot = |outbox: &[crate::vault::Outgoing]| {
            for o in outbox {
                if o.history_index != idx {
                    continue;
                }
                if !o.non_attachment
                    && !o.awaits_upload
                    && o.attachment_id.as_slice() == id.as_slice()
                {
                    has_explicit_match = true;
                } else if !o.non_attachment && !o.awaits_upload && o.attachment_id.len() != 16 {
                    empty_id_candidates.push((o.sealed, o.content_digest.clone()));
                } else {
                    has_colliding_sibling = true;
                }
            }
        };
        if let Some(contact) = self.contacts.iter().find(|c| c.peer == *peer) {
            scan_outbox_slot(&contact.state.outbox);
        }
        // R63-P2-3: Also inspect matching `isolated_contacts` so `started_upload_is_failed_or_gone`
        // applies the same `OutgoingRecord` & `content_digest` conflict validation to isolated
        // contacts as to live contacts.
        for iso in &self.isolated_contacts {
            if iso.peer.as_slice() == peer.as_slice() {
                scan_outbox_slot(&iso.outbox);
            }
        }
        if has_explicit_match {
            return Ok(false);
        }
        if !empty_id_candidates.is_empty() {
            for (sealed, expected_digest) in empty_id_candidates {
                let mut decided: Option<bool> = None;
                let mut outgoing_digest_mismatch = false;
                if !sealed {
                    match self.vault.outgoing(peer, idx).await {
                        Ok(rec) => {
                            let rec_digest = crate::vault::content_kind_digest(&rec.content);
                            if expected_digest.len() != 32
                                || rec_digest.as_slice() == expected_digest.as_slice()
                            {
                                let kind = crate::vault::ZeroizingKind::from_bytes(&rec.content);
                                match kind.as_ref().and_then(|k| k.as_ref()) {
                                    Some(Kind::Attachment(ptr))
                                        if ptr.id.as_slice() == id.as_slice() =>
                                    {
                                        decided = Some(false);
                                    }
                                    Some(_) => decided = Some(true),
                                    None => {}
                                }
                            } else {
                                // R50-P2-12: `OutgoingRecord(peer, idx)` disagrees with this
                                // row's 32-byte `expected_digest` (e.g. colliding sibling or
                                // damaged record); require positive `HistoryEntry` confirmation
                                // below instead of short-circuiting.
                                outgoing_digest_mismatch = true;
                            }
                        }
                        Err(crate::vault::Error::Corrupt(_)) => {}
                        Err(e) => return Err(e),
                    }
                }
                let cand_conflicts = match decided {
                    Some(c) => c,
                    None => match self.vault.entry(peer, idx).await {
                        Ok(Some(entry)) => {
                            let entry = crate::vault::ZeroizingHistoryEntry::new(entry);
                            let entry_ref = entry.as_ref().unwrap();
                            if !entry_ref.outgoing {
                                true
                            } else {
                                match entry_ref.content.as_ref().and_then(|c| c.kind.as_ref()) {
                                    Some(kind @ Kind::Attachment(ptr))
                                        if ptr.id.as_slice() == id.as_slice() =>
                                    {
                                        expected_digest.len() == 32
                                            && crate::vault::content_kind_digest_of(kind)
                                                != expected_digest
                                    }
                                    Some(_) => true,
                                    None => outgoing_digest_mismatch,
                                }
                            }
                        }
                        Ok(None) | Err(crate::vault::Error::Corrupt(_)) => outgoing_digest_mismatch,
                        Err(e) => return Err(e),
                    },
                };
                if !cand_conflicts {
                    return Ok(false);
                }
            }
            return Ok(true);
        }
        if has_colliding_sibling {
            return Ok(true);
        }
        match self.vault.entry(peer, idx).await {
            Ok(Some(entry)) => {
                let entry = crate::vault::ZeroizingHistoryEntry::new(entry);
                let entry_ref = entry.as_ref().unwrap();
                if !entry_ref.outgoing {
                    return Ok(true);
                }
                match entry_ref.content.as_ref().and_then(|c| c.kind.as_ref()) {
                    Some(Kind::Attachment(ptr)) if ptr.id.as_slice() == id.as_slice() => Ok(false),
                    Some(_) => Ok(true),
                    None => Ok(false),
                }
            }
            Ok(None) | Err(crate::vault::Error::Corrupt(_)) => Ok(false),
            Err(e) => Err(e),
        }
    }

    /// Whether history/outbox slot `idx` for `peer` conflicts with unstarted `UPLOAD_STATE_WAITING`
    /// upload `id` (`R41-P2-2`, `R41-P2-3`, `R42-P2-6`, `R45-P2-5`, `R49-P2-2`): scans ALL outbox
    /// rows at `idx`, honors explicit `o.awaits_upload && o.attachment_id == id` immediately, and
    /// breaks ties between competing identical-metadata waiting uploads by `(has_file, id)`
    /// identically to [`Self::waiting_slot_matches_upload_with`].
    #[cfg(all(test, not(target_arch = "wasm32")))]
    pub(super) async fn slot_conflicts_with_waiting_upload(
        &self,
        peer: &PublicKey,
        idx: u64,
        id: &[u8; 16],
    ) -> crate::vault::Result<bool> {
        self.slot_conflicts_with_waiting_upload_with(peer, idx, id, |_| false)
            .await
    }

    pub(super) async fn slot_conflicts_with_waiting_upload_with(
        &self,
        peer: &PublicKey,
        idx: u64,
        id: &[u8; 16],
        has_file: impl Fn(&[u8; 16]) -> bool,
    ) -> crate::vault::Result<bool> {
        let mut has_explicit_match = false;
        let mut empty_id_candidates: Vec<(bool, Vec<u8>)> = Vec::new();
        let mut has_colliding_sibling = false;
        if let Some(contact) = self.contacts.iter().find(|c| c.peer == *peer) {
            for o in &contact.state.outbox {
                if o.history_index != idx {
                    continue;
                }
                if !o.non_attachment
                    && o.awaits_upload
                    && o.attachment_id.as_slice() == id.as_slice()
                {
                    has_explicit_match = true;
                } else if !o.non_attachment && o.awaits_upload && o.attachment_id.is_empty() {
                    empty_id_candidates.push((o.sealed, o.content_digest.clone()));
                } else {
                    has_colliding_sibling = true;
                }
            }
        }
        if has_explicit_match {
            return Ok(false);
        }
        if !empty_id_candidates.is_empty() {
            // R43-P2-1 + R44-P2-2 + R45-P2-5 + R49-P2-2 + R53-P2-1: Validate each legacy empty-ID
            // waiting outbox candidate at `idx`; return `Ok(false)` if any candidate is owned by
            // `id`, excluding sibling waiting checkpoints already explicitly claimed by an
            // undispatched explicit waiting row (matching `waiting_slot_matches_upload_with`).
            let explicit_waiting_ids: HashSet<[u8; 16]> = self
                .contacts
                .iter()
                .find(|c| c.peer == *peer)
                .map(|c| {
                    c.state
                        .outbox
                        .iter()
                        .filter(|o| !o.non_attachment && o.awaits_upload && !o.dispatched)
                        .filter_map(|o| <[u8; 16]>::try_from(o.attachment_id.as_slice()).ok())
                        .collect()
                })
                .unwrap_or_default();
            let other_waiting_ids: Vec<[u8; 16]> = self
                .vault
                .tracked_upload_checkpoints(Some(peer))
                .into_iter()
                .filter_map(|cp| {
                    if matches!(cp.upload_state, crate::vault::UPLOAD_STATE_WAITING | 0)
                        && !cp.has_started_state()
                        && cp.history_index == idx
                        && cp.id.as_slice() != id.as_slice()
                    {
                        let cp_id = <[u8; 16]>::try_from(cp.id.as_slice()).ok()?;
                        (!explicit_waiting_ids.contains(&cp_id)).then_some(cp_id)
                    } else {
                        None
                    }
                })
                .collect();
            let this_rank = (has_file(id), *id);
            for (sealed, expected_digest) in empty_id_candidates {
                let mut matched_meta: Option<(u64, String, String)> = None;
                let mut proved_conflict = false;
                let mut proved_ok = false;
                if !sealed {
                    match self.vault.outgoing(peer, idx).await {
                        Ok(rec) => {
                            let kind = crate::vault::ZeroizingKind::from_bytes(&rec.content);
                            match kind.as_ref().and_then(|k| k.as_ref()) {
                                Some(Kind::Attachment(ptr))
                                    if ptr.id.is_empty() || ptr.id.as_slice() == id.as_slice() =>
                                {
                                    if expected_digest.len() == 32
                                        && crate::vault::content_kind_digest(&rec.content)
                                            != expected_digest
                                    {
                                        proved_conflict = true;
                                    } else {
                                        matched_meta =
                                            Some((ptr.size, ptr.name.clone(), ptr.mime.clone()));
                                        proved_ok = true;
                                    }
                                }
                                Some(_) => proved_conflict = true,
                                None => {}
                            }
                        }
                        Err(crate::vault::Error::Corrupt(_)) => {}
                        Err(e) => return Err(e),
                    }
                }
                if proved_conflict {
                    continue;
                }
                if !proved_ok {
                    match self.vault.entry(peer, idx).await {
                        Ok(Some(entry)) => {
                            let entry = crate::vault::ZeroizingHistoryEntry::new(entry);
                            let entry_ref = entry.as_ref().unwrap();
                            if !entry_ref.outgoing {
                                continue;
                            }
                            match entry_ref.content.as_ref().and_then(|c| c.kind.as_ref()) {
                                Some(kind @ Kind::Attachment(ptr))
                                    if ptr.id.is_empty() || ptr.id.as_slice() == id.as_slice() =>
                                {
                                    if expected_digest.len() == 32
                                        && crate::vault::content_kind_digest_of(kind)
                                            != expected_digest
                                    {
                                        continue;
                                    }
                                    matched_meta =
                                        Some((ptr.size, ptr.name.clone(), ptr.mime.clone()));
                                }
                                Some(_) => continue,
                                None => {}
                            }
                        }
                        Ok(None) | Err(crate::vault::Error::Corrupt(_)) => {}
                        Err(e) => return Err(e),
                    }
                }
                let pending_matches_slot = |p: &crate::vault::PendingUpload| -> bool {
                    if let Some((size, ref name, ref mime)) = matched_meta {
                        size == p.size && name == &p.name && mime == &p.mime
                    } else if expected_digest.len() == 32 {
                        let synth = Kind::Attachment(crate::content::AttachmentPointer {
                            id: Vec::new(),
                            key: Vec::new(),
                            size: p.size,
                            name: p.name.clone(),
                            mime: p.mime.clone(),
                            expires: 0,
                        });
                        crate::vault::content_kind_digest_of(&synth) == expected_digest
                    } else {
                        true
                    }
                };
                let this_readable_matches = match self.vault.upload(peer, id).await {
                    Ok(Some(this_p))
                        if !this_p.has_started_state() && this_p.history_index == idx =>
                    {
                        pending_matches_slot(&this_p)
                    }
                    Ok(_) | Err(crate::vault::Error::Corrupt(_)) => false,
                    Err(e) => return Err(e),
                };
                let mut outranked = false;
                for &other_id in &other_waiting_ids {
                    match self.vault.upload(peer, &other_id).await {
                        Ok(Some(other))
                            if !other.has_started_state() && other.history_index == idx =>
                        {
                            if pending_matches_slot(&other)
                                && (!this_readable_matches
                                    || (has_file(&other_id), other_id) > this_rank)
                            {
                                outranked = true;
                                break;
                            }
                        }
                        Ok(_) | Err(crate::vault::Error::Corrupt(_)) => {}
                        Err(e) => return Err(e),
                    }
                }
                if !outranked {
                    return Ok(false);
                }
            }
            return Ok(true);
        }
        if has_colliding_sibling {
            return Ok(true);
        }
        match self.vault.entry(peer, idx).await {
            Ok(Some(entry)) => {
                let entry = crate::vault::ZeroizingHistoryEntry::new(entry);
                let entry_ref = entry.as_ref().unwrap();
                if !entry_ref.outgoing {
                    return Ok(true);
                }
                match entry_ref.content.as_ref().and_then(|c| c.kind.as_ref()) {
                    Some(Kind::Attachment(ptr))
                        if ptr.id.is_empty() || ptr.id.as_slice() == id.as_slice() =>
                    {
                        Ok(false)
                    }
                    Some(_) => Ok(true),
                    None => Ok(false),
                }
            }
            Ok(None) | Err(crate::vault::Error::Corrupt(_)) => Ok(false),
            Err(e) => Err(e),
        }
    }

    /// Verify unambiguous ownership and placeholder validity of `kept.history_index` for an
    /// unstarted `UPLOAD_STATE_WAITING` upload (`R42-P2-8`, `R43-P2-1`, `R44-P2-2`, `R49-P2-2`),
    /// scanning ALL `awaits_upload` outbox rows at `kept.history_index` (preferring an explicit
    /// `o.attachment_id == waiting` row before empty-ID candidates), validating placeholder
    /// metadata and digest BEFORE resolving competing legacy empty-ID waiting checkpoints, never
    /// letting an unreadable checkpoint disqualify a readable `PendingUpload`, and breaking ties
    /// deterministically by `(has_file, id)` so a unique owner always survives.
    pub(super) async fn waiting_slot_matches_upload(
        &self,
        peer: &PublicKey,
        kept: &crate::vault::PendingUpload,
        waiting: &[u8; 16],
    ) -> crate::vault::Result<WaitingSlotMatch> {
        self.waiting_slot_matches_upload_with(peer, kept, waiting, |_| false)
            .await
    }

    pub(super) async fn waiting_slot_matches_upload_with(
        &self,
        peer: &PublicKey,
        kept: &crate::vault::PendingUpload,
        waiting: &[u8; 16],
        has_file: impl Fn(&[u8; 16]) -> bool,
    ) -> crate::vault::Result<WaitingSlotMatch> {
        let Some(contact) = self.contacts.iter().find(|c| c.peer == *peer) else {
            return Ok(WaitingSlotMatch::NotOwned);
        };
        let explicit_row = contact.state.outbox.iter().find(|o| {
            o.history_index == kept.history_index
                && o.awaits_upload
                && !o.dispatched
                && !o.non_attachment
                && o.attachment_id.as_slice() == waiting.as_slice()
        });
        let candidate_rows: Vec<(&crate::vault::Outgoing, bool)> = if let Some(row) = explicit_row {
            vec![(row, true)]
        } else {
            contact
                .state
                .outbox
                .iter()
                .filter(|o| {
                    o.history_index == kept.history_index
                        && o.awaits_upload
                        && !o.dispatched
                        && !o.non_attachment
                        && o.attachment_id.is_empty()
                })
                .map(|o| (o, false))
                .collect()
        };
        if candidate_rows.is_empty() {
            return Ok(WaitingSlotMatch::NotOwned);
        }
        let mut fallback_unpromotable: Option<String> = None;
        for (outbox_row, explicit_match) in candidate_rows {
            let expected_digest = outbox_row.content_digest.as_slice();
            let matches_kept_ptr = |ptr: &crate::content::AttachmentPointer, bytes: &[u8]| {
                ptr.id.is_empty()
                    && ptr.size == kept.size
                    && ptr.name == kept.name
                    && ptr.mime == kept.mime
                    && (expected_digest.len() != 32
                        || crate::vault::content_kind_digest(bytes) == expected_digest)
            };
            // R52-P2-10: Exclude waiting checkpoints already explicitly claimed by an
            // undispatched explicit waiting sibling row (`o.attachment_id == cp.id`) so an
            // explicitly owned waiting checkpoint can never outrank and displace the true owner
            // of a colliding legacy empty-ID waiting row.
            let other_waiting_ids: Vec<[u8; 16]> = if explicit_match {
                Vec::new()
            } else {
                let explicit_waiting_ids: HashSet<[u8; 16]> = self
                    .contacts
                    .iter()
                    .find(|c| c.peer == *peer)
                    .map(|c| {
                        c.state
                            .outbox
                            .iter()
                            .filter(|o| !o.non_attachment && o.awaits_upload && !o.dispatched)
                            .filter_map(|o| <[u8; 16]>::try_from(o.attachment_id.as_slice()).ok())
                            .collect()
                    })
                    .unwrap_or_default();
                self.vault
                    .tracked_upload_checkpoints(Some(peer))
                    .into_iter()
                    .filter_map(|cp| {
                        if matches!(cp.upload_state, crate::vault::UPLOAD_STATE_WAITING | 0)
                            && !cp.has_started_state()
                            && cp.history_index == kept.history_index
                            && cp.id.as_slice() != waiting.as_slice()
                        {
                            let id = <[u8; 16]>::try_from(cp.id.as_slice()).ok()?;
                            (!explicit_waiting_ids.contains(&id)).then_some(id)
                        } else {
                            None
                        }
                    })
                    .collect()
            };
            let waiting_rank = (has_file(waiting), *waiting);
            let has_outranking_competitor = async || -> crate::vault::Result<bool> {
                for other_id in &other_waiting_ids {
                    match self.vault.upload(peer, other_id).await {
                        Ok(Some(other))
                            if !other.has_started_state()
                                && other.history_index == kept.history_index =>
                        {
                            if other.size == kept.size
                                && other.name == kept.name
                                && other.mime == kept.mime
                                && (has_file(other_id), *other_id) > waiting_rank
                            {
                                return Ok(true);
                            }
                        }
                        Ok(_) | Err(crate::vault::Error::Corrupt(_)) => {}
                        Err(e) => return Err(e),
                    }
                }
                Ok(false)
            };
            let entry_res = self.vault.entry(peer, kept.history_index).await;
            let row_outcome = match entry_res {
                Ok(Some(entry)) => {
                    let mut entry_guard = crate::vault::ZeroizingHistoryEntry::new(entry);
                    let entry_ref = entry_guard.as_ref().unwrap();
                    // R46-P2-8: Even when `explicit_match == true` (`outbox.attachment_id == waiting`),
                    // validate a readable empty-ID placeholder's metadata and queued digest before
                    // promoting so an unrelated waiting upload's placeholder at `history_index` can
                    // never be overwritten.
                    let valid_placeholder = entry_ref.outgoing
                        && match entry_ref.content.as_ref().and_then(|c| c.kind.as_ref()) {
                            Some(kind @ Kind::Attachment(ptr)) if ptr.id.is_empty() => {
                                let bytes = zeroize::Zeroizing::new(kind.to_bytes());
                                matches_kept_ptr(ptr, &bytes)
                            }
                            _ => false,
                        };
                    if !valid_placeholder {
                        if explicit_match {
                            WaitingSlotMatch::Unpromotable(
                                "its message placeholder is invalid".to_string(),
                            )
                        } else {
                            WaitingSlotMatch::NotOwned
                        }
                    } else {
                        let mut outgoing_ok = true;
                        if !explicit_match && !outbox_row.sealed {
                            match self.vault.outgoing(peer, kept.history_index).await {
                                Ok(rec) => {
                                    let kind =
                                        crate::vault::ZeroizingKind::from_bytes(&rec.content);
                                    outgoing_ok = matches!(
                                        kind.as_ref().and_then(|k| k.as_ref()),
                                        Some(Kind::Attachment(ptr)) if matches_kept_ptr(ptr, &rec.content)
                                    );
                                }
                                Err(crate::vault::Error::Corrupt(_)) => {}
                                Err(e) => return Err(e),
                            }
                        }
                        if !outgoing_ok || (!explicit_match && has_outranking_competitor().await?) {
                            WaitingSlotMatch::NotOwned
                        } else {
                            WaitingSlotMatch::Promotable(Box::new(entry_guard.take().unwrap()))
                        }
                    }
                }
                Ok(None) => {
                    let mut owned = true;
                    if !explicit_match {
                        let mut verified_by_outgoing = false;
                        if !outbox_row.sealed {
                            match self.vault.outgoing(peer, kept.history_index).await {
                                Ok(rec) => {
                                    let kind =
                                        crate::vault::ZeroizingKind::from_bytes(&rec.content);
                                    let matches_outgoing = matches!(
                                        kind.as_ref().and_then(|k| k.as_ref()),
                                        Some(Kind::Attachment(ptr)) if matches_kept_ptr(ptr, &rec.content)
                                    );
                                    if !matches_outgoing {
                                        owned = false;
                                    } else {
                                        verified_by_outgoing = true;
                                    }
                                }
                                Err(crate::vault::Error::Corrupt(_)) => {}
                                Err(e) => return Err(e),
                            }
                        }
                        if owned && !verified_by_outgoing && expected_digest.len() == 32 {
                            let synth = Kind::Attachment(crate::content::AttachmentPointer {
                                id: Vec::new(),
                                key: Vec::new(),
                                size: kept.size,
                                name: kept.name.clone(),
                                mime: kept.mime.clone(),
                                expires: 0,
                            });
                            if crate::vault::content_kind_digest(&synth.to_bytes())
                                != expected_digest
                            {
                                owned = false;
                            }
                        }
                        if owned && has_outranking_competitor().await? {
                            owned = false;
                        }
                    }
                    if owned {
                        WaitingSlotMatch::Unpromotable("its message is gone".to_string())
                    } else {
                        WaitingSlotMatch::NotOwned
                    }
                }
                Err(e @ crate::vault::Error::Corrupt(_)) => {
                    let mut owned = true;
                    if !explicit_match {
                        let mut verified_by_outgoing = false;
                        if !outbox_row.sealed {
                            match self.vault.outgoing(peer, kept.history_index).await {
                                Ok(rec) => {
                                    let kind =
                                        crate::vault::ZeroizingKind::from_bytes(&rec.content);
                                    let matches_outgoing = matches!(
                                        kind.as_ref().and_then(|k| k.as_ref()),
                                        Some(Kind::Attachment(ptr)) if matches_kept_ptr(ptr, &rec.content)
                                    );
                                    if !matches_outgoing {
                                        owned = false;
                                    } else {
                                        verified_by_outgoing = true;
                                    }
                                }
                                Err(crate::vault::Error::Corrupt(_)) => {}
                                Err(e) => return Err(e),
                            }
                        }
                        if owned && !verified_by_outgoing && expected_digest.len() == 32 {
                            let synth = Kind::Attachment(crate::content::AttachmentPointer {
                                id: Vec::new(),
                                key: Vec::new(),
                                size: kept.size,
                                name: kept.name.clone(),
                                mime: kept.mime.clone(),
                                expires: 0,
                            });
                            if crate::vault::content_kind_digest(&synth.to_bytes())
                                != expected_digest
                            {
                                owned = false;
                            }
                        }
                        if owned && has_outranking_competitor().await? {
                            owned = false;
                        }
                    }
                    if owned {
                        WaitingSlotMatch::Unpromotable(describe(&e))
                    } else {
                        WaitingSlotMatch::NotOwned
                    }
                }
                Err(e) => return Err(e),
            };
            match row_outcome {
                WaitingSlotMatch::Promotable(entry) => {
                    return Ok(WaitingSlotMatch::Promotable(entry));
                }
                WaitingSlotMatch::Unpromotable(reason) => {
                    if fallback_unpromotable.is_none() {
                        fallback_unpromotable = Some(reason);
                    }
                }
                WaitingSlotMatch::NotOwned => {}
            }
        }
        Ok(match fallback_unpromotable {
            Some(reason) => WaitingSlotMatch::Unpromotable(reason),
            None => WaitingSlotMatch::NotOwned,
        })
    }

    /// Find the outbox entry corresponding to `cp` (with validated 16-byte `cp_id`) for `peer`,
    /// preferring exact `o.attachment_id == cp_id` and validating `vault.entry` / unsealed
    /// `vault.outgoing` whenever falling back to an empty-`attachment_id` outbox row (`R41-P2-3`,
    /// `R44-P2-7`, `R45-P2-5`).
    pub(super) async fn find_outbox_match_for_checkpoint(
        &self,
        peer: &PublicKey,
        cp: &crate::vault::UploadCheckpoint,
        cp_id: &[u8; 16],
    ) -> crate::vault::Result<Option<crate::vault::Outgoing>> {
        self.find_outbox_match_for_checkpoint_with(peer, cp, cp_id, |_| false)
            .await
    }

    pub(super) async fn find_outbox_match_for_checkpoint_with(
        &self,
        peer: &PublicKey,
        cp: &crate::vault::UploadCheckpoint,
        cp_id: &[u8; 16],
        has_file: impl Fn(&[u8; 16]) -> bool,
    ) -> crate::vault::Result<Option<crate::vault::Outgoing>> {
        self.find_outbox_match_for_checkpoint_with_role(peer, cp, cp_id, false, has_file)
            .await
    }

    /// Role-scoped checkpoint-to-outbox matcher (`R73-P1-5(d)`): when `waiting_only` is `true`,
    /// matches ONLY waiting (`o.awaits_upload`) rows (explicit `o.attachment_id == cp_id` for any
    /// checkpoint, plus validated empty-ID waiting rows at `cp.history_index` when
    /// `!cp.has_started_state()`), never picking and discarding a coexisting non-waiting row.
    pub(super) async fn find_outbox_match_for_checkpoint_with_role(
        &self,
        peer: &PublicKey,
        cp: &crate::vault::UploadCheckpoint,
        cp_id: &[u8; 16],
        waiting_only: bool,
        has_file: impl Fn(&[u8; 16]) -> bool,
    ) -> crate::vault::Result<Option<crate::vault::Outgoing>> {
        let mut outbox_rows: Vec<&crate::vault::Outgoing> = Vec::new();
        if let Some(contact) = self.contacts.iter().find(|c| c.peer == *peer) {
            outbox_rows.extend(contact.state.outbox.iter());
        }
        for iso in &self.isolated_contacts {
            if iso.peer.as_slice() == peer.as_slice() {
                outbox_rows.extend(iso.outbox.iter().filter(|o| o.dispatched));
            }
        }
        if outbox_rows.is_empty() {
            return Ok(None);
        }
        let cp_is_waiting = waiting_only || cp.upload_state == crate::vault::UPLOAD_STATE_WAITING;
        let cp_is_started = cp.has_started_state();
        // R50-P2-11 + R60-P2-1 + R61-P1-1 + R62-P1-1 + R62-P1-4 + R72-P1-2 + R73-P1-5(d): Prefer
        // `!o.dispatched` among explicit `o.attachment_id == cp_id` matches (including dispatched
        // isolated-contact rows), treat any non-16B non-waiting `attachment_id` as a
        // payload-verified candidate, AND enforce checkpoint waiting/started role:
        // - `waiting_only` or `UPLOAD_STATE_WAITING`: match ONLY waiting rows (`o.awaits_upload`);
        //   only fall back to empty-ID rows at `cp.history_index` when `!cp.has_started_state()`.
        // - `UPLOAD_STATE_STARTED` / `UPLOAD_STATE_ANNOUNCED` (or state-0 with proven progress):
        //   match ONLY non-waiting rows (explicit, hint-slot legacy/malformed, or verified legacy)
        //   so a stale `awaits_upload` row can NEVER hijack a started/announced checkpoint across
        //   unlock/restore/delete/cancel.
        // - Unstarted 0-watermark state-0 (when `!waiting_only`): prefer non-waiting explicit &
        //   verified legacy rows first, falling back to an explicit waiting row or (when no
        //   colliding non-waiting row shares `cp.history_index`) a validated empty-ID waiting row
        //   at `cp.history_index`.
        if cp_is_waiting {
            if let Some(exact) = outbox_rows
                .iter()
                .copied()
                .find(|o| {
                    !o.non_attachment
                        && o.awaits_upload
                        && o.attachment_id.as_slice() == cp_id.as_slice()
                        && !o.dispatched
                })
                .or_else(|| {
                    outbox_rows.iter().copied().find(|o| {
                        !o.non_attachment
                            && o.awaits_upload
                            && o.attachment_id.as_slice() == cp_id.as_slice()
                    })
                })
            {
                return Ok(Some(exact.clone()));
            }
        } else if let Some(exact) = outbox_rows
            .iter()
            .copied()
            .find(|o| {
                !o.non_attachment
                    && !o.awaits_upload
                    && o.attachment_id.as_slice() == cp_id.as_slice()
                    && !o.dispatched
            })
            .or_else(|| {
                outbox_rows.iter().copied().find(|o| {
                    !o.non_attachment
                        && !o.awaits_upload
                        && o.attachment_id.as_slice() == cp_id.as_slice()
                })
            })
        {
            return Ok(Some(exact.clone()));
        }
        let mut empty_candidates: Vec<crate::vault::Outgoing> = outbox_rows
            .iter()
            .copied()
            .filter(|o| {
                !o.non_attachment
                    && if cp_is_waiting {
                        !cp_is_started
                            && o.awaits_upload
                            && o.attachment_id.is_empty()
                            && o.history_index == cp.history_index
                    } else {
                        match cp.upload_state {
                            crate::vault::UPLOAD_STATE_ANNOUNCED => {
                                !o.awaits_upload
                                    && o.attachment_id.len() != 16
                                    && o.history_index == cp.history_index
                            }
                            _ => false,
                        }
                    }
            })
            .cloned()
            .collect();
        let mut fallback_waiting_empty = false;
        if empty_candidates.is_empty() {
            if !cp_is_waiting {
                if let Some(legacy) = self
                    .find_verified_legacy_outbox_for_attachment(peer, cp_id)
                    .await?
                {
                    return Ok(Some(legacy));
                }
                if !cp_is_started {
                    if let Some(waiting_exact) = self
                        .contacts
                        .iter()
                        .find(|c| c.peer == *peer)
                        .and_then(|c| {
                            c.state
                                .outbox
                                .iter()
                                .find(|o| {
                                    !o.non_attachment
                                        && o.awaits_upload
                                        && o.attachment_id.as_slice() == cp_id.as_slice()
                                        && !o.dispatched
                                })
                                .or_else(|| {
                                    c.state.outbox.iter().find(|o| {
                                        !o.non_attachment
                                            && o.awaits_upload
                                            && o.attachment_id.as_slice() == cp_id.as_slice()
                                    })
                                })
                        })
                    {
                        return Ok(Some(waiting_exact.clone()));
                    }
                    // R72-P1-2: Unstarted legacy `upload_state == 0` waiting checkpoints paired
                    // with an empty-ID `awaits_upload` row at `cp.history_index` (and no colliding
                    // non-waiting row at that slot) fall through to waiting validation below.
                    let slot_has_non_waiting = outbox_rows.iter().copied().any(|o| {
                        !o.non_attachment && !o.awaits_upload && o.history_index == cp.history_index
                    });
                    if !slot_has_non_waiting {
                        empty_candidates = outbox_rows
                            .iter()
                            .copied()
                            .filter(|o| {
                                !o.non_attachment
                                    && o.awaits_upload
                                    && o.attachment_id.is_empty()
                                    && o.history_index == cp.history_index
                            })
                            .cloned()
                            .collect();
                        fallback_waiting_empty = !empty_candidates.is_empty();
                    }
                }
            }
            if empty_candidates.is_empty() {
                return Ok(None);
            }
        }
        empty_candidates.sort_by_key(|o| o.dispatched);
        let idx = cp.history_index;
        if cp_is_waiting || fallback_waiting_empty {
            if self
                .slot_conflicts_with_waiting_upload_with(peer, idx, cp_id, has_file)
                .await?
            {
                return Ok(None);
            }
            // R50-P2-11: Return the exact validated waiting row (matching `HistoryEntry` digest
            // when available, preferring `!o.dispatched` and exact 32-byte digest match before
            // digestless legacy rows).
            let hist_digest: Option<Vec<u8>> = match self.vault.entry(peer, idx).await {
                Ok(Some(entry)) => {
                    let entry = crate::vault::ZeroizingHistoryEntry::new(entry);
                    entry
                        .as_ref()
                        .filter(|e| e.outgoing)
                        .and_then(|e| e.content.as_ref())
                        .and_then(|c| c.kind.as_ref())
                        .map(crate::vault::content_kind_digest_of)
                }
                Ok(None) | Err(crate::vault::Error::Corrupt(_)) => None,
                Err(e) => return Err(e),
            };
            if let Some(ref hd) = hist_digest {
                if let Some(exact) = empty_candidates
                    .iter()
                    .find(|o| o.content_digest.as_slice() == hd.as_slice())
                {
                    return Ok(Some(exact.clone()));
                }
                if let Some(legacy) = empty_candidates
                    .iter()
                    .find(|o| o.content_digest.len() != 32)
                {
                    return Ok(Some(legacy.clone()));
                }
                return Ok(None);
            }
            return Ok(empty_candidates.into_iter().next());
        }
        // `UPLOAD_STATE_ANNOUNCED`: validate EACH empty-ID candidate individually (ordered
        // `!o.dispatched` first) against `OutgoingRecord` / `HistoryEntry` + `content_digest` and
        // return THAT exact verified row (`R50-P2-11`, `R50-P2-12`).
        let mut cached_outgoing: Option<Option<(bool, Vec<u8>)>> = None;
        let mut cached_entry: Option<Option<(bool, Option<Vec<u8>>)>> = None;
        for cand in empty_candidates {
            let mut decided: Option<bool> = None;
            let mut outgoing_digest_mismatch = false;
            if !cand.sealed {
                if cached_outgoing.is_none() {
                    cached_outgoing = Some(match self.vault.outgoing(peer, idx).await {
                        Ok(rec) => {
                            let rec_digest = crate::vault::content_kind_digest(&rec.content);
                            let kind = crate::vault::ZeroizingKind::from_bytes(&rec.content);
                            match kind.as_ref().and_then(|k| k.as_ref()) {
                                Some(Kind::Attachment(ptr)) => {
                                    Some((ptr.id.as_slice() == cp_id.as_slice(), rec_digest))
                                }
                                Some(_) => Some((false, rec_digest)),
                                None => None,
                            }
                        }
                        Err(crate::vault::Error::Corrupt(_)) => None,
                        Err(e) => return Err(e),
                    });
                }
                if let Some(Some((id_ok, ref rec_digest))) = cached_outgoing {
                    if cand.content_digest.len() != 32
                        || rec_digest.as_slice() == cand.content_digest.as_slice()
                    {
                        decided = Some(id_ok);
                    } else {
                        outgoing_digest_mismatch = true;
                    }
                }
            }
            let matched = match decided {
                Some(ok) => ok,
                None => {
                    if cached_entry.is_none() {
                        cached_entry = Some(match self.vault.entry(peer, idx).await {
                            Ok(Some(entry)) => {
                                let entry = crate::vault::ZeroizingHistoryEntry::new(entry);
                                let entry_ref = entry.as_ref().unwrap();
                                if !entry_ref.outgoing {
                                    Some((false, None))
                                } else {
                                    match entry_ref.content.as_ref().and_then(|c| c.kind.as_ref()) {
                                        Some(kind @ Kind::Attachment(ptr))
                                            if ptr.id.as_slice() == cp_id.as_slice() =>
                                        {
                                            Some((
                                                true,
                                                Some(crate::vault::content_kind_digest_of(kind)),
                                            ))
                                        }
                                        Some(_) => Some((false, None)),
                                        None => Some((true, None)),
                                    }
                                }
                            }
                            Ok(None) | Err(crate::vault::Error::Corrupt(_)) => None,
                            Err(e) => return Err(e),
                        });
                    }
                    match &cached_entry {
                        Some(Some((false, _))) => false,
                        Some(Some((true, Some(hd)))) => {
                            cand.content_digest.len() != 32
                                || hd.as_slice() == cand.content_digest.as_slice()
                        }
                        Some(Some((true, None))) | Some(None) => !outgoing_digest_mismatch,
                        None => unreachable!(),
                    }
                }
            };
            if matched {
                return Ok(Some(cand));
            }
        }
        // R54-P2-1: Also check verified legacy empty-ID `!awaits_upload` outbox rows at OTHER
        // `history_index` values (e.g. a surviving dispatched legacy duplicate at slot 2 after slot
        // 1 wrote `Delivery::Failed`).
        self.find_verified_legacy_outbox_for_attachment(peer, cp_id)
            .await
    }

    /// Locate a surviving legacy empty-ID `!awaits_upload` outbox row for `peer` at ANY
    /// `history_index` whose unsealed `OutgoingRecord` (if `!sealed`) or outgoing `HistoryEntry`
    /// (if `sealed`) positively verifies `ptr.id == id` and `content_digest` (`R54-P2-1`).
    /// Prefers undispatched rows ahead of dispatched rows.
    pub(super) async fn find_verified_legacy_outbox_for_attachment(
        &self,
        peer: &PublicKey,
        id: &[u8; 16],
    ) -> crate::vault::Result<Option<crate::vault::Outgoing>> {
        let mut legacy_rows: Vec<crate::vault::Outgoing> = Vec::new();
        if let Some(contact) = self.contacts.iter().find(|c| c.peer == *peer) {
            legacy_rows.extend(
                contact
                    .state
                    .outbox
                    .iter()
                    .filter(|o| {
                        !o.non_attachment && !o.awaits_upload && o.attachment_id.len() != 16
                    })
                    .cloned(),
            );
        }
        for iso in &self.isolated_contacts {
            if iso.peer.as_slice() == peer.as_slice() {
                legacy_rows.extend(
                    iso.outbox
                        .iter()
                        .filter(|o| {
                            !o.non_attachment
                                && !o.awaits_upload
                                && o.dispatched
                                && o.attachment_id.len() != 16
                        })
                        .cloned(),
                );
            }
        }
        if legacy_rows.is_empty() {
            return Ok(None);
        }
        legacy_rows.sort_by_key(|o| o.dispatched);
        for row in legacy_rows {
            let mut resolved_unsealed = false;
            if !row.sealed {
                match self.vault.outgoing(peer, row.history_index).await {
                    Ok(rec) => {
                        let digest_ok = row.content_digest.len() != 32
                            || crate::vault::content_kind_digest(&rec.content)
                                == row.content_digest;
                        if digest_ok {
                            let kind = crate::vault::ZeroizingKind::from_bytes(&rec.content);
                            if let Some(k) = kind.as_ref().and_then(|k| k.as_ref()) {
                                if matches!(k, Kind::Attachment(ptr) if ptr.id.as_slice() == id.as_slice())
                                {
                                    return Ok(Some(row));
                                }
                                resolved_unsealed = true;
                            }
                        }
                    }
                    Err(crate::vault::Error::Corrupt(_)) => {}
                    Err(e) => return Err(e),
                }
            }
            // R61-P1-6: Mirror `has_same_peer_live_outbox_for_attachment` and `rebuild_outbox`:
            // if a `!row.sealed` row's `OutgoingRecord` is corrupt/unresolved (or mismatched),
            // check its digest-matching `!gone` outgoing `HistoryEntry` (which can rebuild the
            // row) before concluding `id` has no live legacy outbox owner.
            if row.sealed || !resolved_unsealed {
                match self.vault.entry(peer, row.history_index).await {
                    Ok(Some(entry)) => {
                        let entry = crate::vault::ZeroizingHistoryEntry::new(entry);
                        if let Some(entry_ref) = entry.as_ref()
                            && entry_ref.outgoing
                            && !entry_ref.gone
                            && let Some(kind @ Kind::Attachment(ptr)) =
                                entry_ref.content.as_ref().and_then(|c| c.kind.as_ref())
                            && ptr.id.as_slice() == id.as_slice()
                        {
                            let digest_ok = row.content_digest.len() != 32
                                || crate::vault::content_kind_digest_of(kind) == row.content_digest;
                            if digest_ok {
                                return Ok(Some(row));
                            }
                        }
                    }
                    Ok(None) | Err(crate::vault::Error::Corrupt(_)) => {}
                    Err(e) => return Err(e),
                }
            }
        }
        Ok(None)
    }

    /// Match an outbox row at `idx` against an already-found outgoing attachment `HistoryEntry`
    /// (`R51-P2-7`), validating empty-ID rows against `entry`'s content digest and any unsealed
    /// `OutgoingRecord` so colliding empty-ID siblings at `idx` are never falsely paired with an
    /// unrelated attachment checkpoint or failed orphan.
    pub(super) async fn find_outbox_match_for_found_entry(
        &self,
        peer: &PublicKey,
        idx: u64,
        id: &[u8; 16],
        entry: &crate::vault::HistoryEntry,
        expect_waiting: bool,
    ) -> crate::vault::Result<Option<crate::vault::Outgoing>> {
        let mut outbox_rows: Vec<&crate::vault::Outgoing> = Vec::new();
        if let Some(contact) = self.contacts.iter().find(|c| c.peer == *peer) {
            outbox_rows.extend(contact.state.outbox.iter());
        }
        if !expect_waiting {
            for iso in &self.isolated_contacts {
                if iso.peer.as_slice() == peer.as_slice() {
                    outbox_rows.extend(iso.outbox.iter().filter(|o| o.dispatched));
                }
            }
        }
        if outbox_rows.is_empty() {
            return Ok(None);
        }
        if let Some(explicit) = outbox_rows
            .iter()
            .copied()
            .find(|o| {
                o.history_index == idx
                    && !o.non_attachment
                    && o.awaits_upload == expect_waiting
                    && o.attachment_id.as_slice() == id.as_slice()
                    && !o.dispatched
            })
            .or_else(|| {
                outbox_rows.iter().copied().find(|o| {
                    o.history_index == idx
                        && !o.non_attachment
                        && o.awaits_upload == expect_waiting
                        && o.attachment_id.as_slice() == id.as_slice()
                })
            })
        {
            return Ok(Some(explicit.clone()));
        }
        let mut empty_candidates: Vec<crate::vault::Outgoing> = outbox_rows
            .iter()
            .copied()
            .filter(|o| {
                o.history_index == idx
                    && !o.non_attachment
                    && o.awaits_upload == expect_waiting
                    && if expect_waiting {
                        o.attachment_id.is_empty()
                    } else {
                        o.attachment_id.len() != 16
                    }
            })
            .cloned()
            .collect();
        if empty_candidates.is_empty() {
            return Ok(None);
        }
        empty_candidates.sort_by_key(|o| o.dispatched);
        let entry_digest = entry
            .content
            .as_ref()
            .and_then(|c| c.kind.as_ref())
            .map(crate::vault::content_kind_digest_of);
        let mut cached_outgoing: Option<Option<(bool, Vec<u8>)>> = None;
        for cand in empty_candidates {
            if cand.content_digest.len() == 32
                && let Some(ref ed) = entry_digest
                && ed.as_slice() != cand.content_digest.as_slice()
            {
                continue;
            }
            if !cand.sealed {
                if cached_outgoing.is_none() {
                    cached_outgoing = Some(match self.vault.outgoing(peer, idx).await {
                        Ok(rec) => {
                            let rec_digest = crate::vault::content_kind_digest(&rec.content);
                            let kind = crate::vault::ZeroizingKind::from_bytes(&rec.content);
                            let id_ok = match kind.as_ref().and_then(|k| k.as_ref()) {
                                Some(Kind::Attachment(ptr)) => {
                                    ptr.id.as_slice() == id.as_slice()
                                        || (expect_waiting && ptr.id.is_empty())
                                }
                                _ => false,
                            };
                            Some((id_ok, rec_digest))
                        }
                        Err(crate::vault::Error::Corrupt(_)) => None,
                        Err(e) => return Err(e),
                    });
                }
                if let Some(Some((id_ok, ref rec_digest))) = cached_outgoing {
                    if cand.content_digest.len() != 32
                        || rec_digest.as_slice() == cand.content_digest.as_slice()
                    {
                        if !id_ok {
                            continue;
                        }
                    } else if entry_digest
                        .as_ref()
                        .is_none_or(|ed| ed.as_slice() != cand.content_digest.as_slice())
                    {
                        continue;
                    }
                }
            }
            return Ok(Some(cand));
        }
        Ok(None)
    }

    /// Stage durable tag-25 deletion credentials from `entry` when it is a non-gone attachment
    /// carrying a 16-byte ID and 32-byte key (`R47-P2-4`, `R58-P1-1`). Returns `true` when nothing
    /// needed staging or every credential was retained, and `false` if tag-25 overflow rejected
    /// the key.
    pub(super) fn stage_pending_attachment_delete_for_entry_mode(
        &mut self,
        peer: &PublicKey,
        history_index: u64,
        entry: &HistoryEntry,
        expected_att_id: Option<&[u8; 16]>,
        only_if_incomplete: bool,
    ) -> bool {
        if entry.gone {
            return true;
        }
        if let Some(Kind::Attachment(ptr)) = entry.content.as_ref().and_then(|c| c.kind.as_ref())
            && let Ok(id) = <[u8; 16]>::try_from(ptr.id.as_slice())
            && expected_att_id.is_none_or(|want| want.as_slice() == id.as_slice())
            && ptr.key.len() == session::attachment::KEY_LENGTH
        {
            return self.stage_pending_attachment_delete_with_token_mode(
                peer,
                id,
                ptr.key.clone(),
                None,
                Some(history_index),
                only_if_incomplete,
            );
        }
        true
    }

    pub(super) fn stage_write_token_revoke(&mut self, peer: &PublicKey) {
        let peer_slot_id = self.client.peer_slot_id(peer);
        if let Ok(min_grant_version) = self.client.allocate_grant_version() {
            if let Some(existing) = self
                .state
                .pending_revokes
                .iter_mut()
                .find(|r| r.peer_slot_id.as_slice() == peer_slot_id.as_slice())
            {
                existing.min_grant_version = existing.min_grant_version.max(min_grant_version);
            } else {
                self.state.pending_revokes.push(PendingRevoke {
                    peer_slot_id: peer_slot_id.to_vec(),
                    min_grant_version,
                });
            }
        }
    }

    pub(super) fn stage_write_token_grant(
        &mut self,
        peer: &PublicKey,
        token_hash: [u8; 32],
        pin_active: bool,
    ) -> Result<(), String> {
        let grant_version = self
            .client
            .allocate_grant_version()
            .map_err(|e| describe(&e))?;
        if let Some(contact) = self.contact(peer) {
            contact
                .session
                .queue_pending_grant(PendingGrant {
                    token_hash,
                    grant_version,
                    pin_active,
                })
                .map_err(|e| describe(&e))?;
        }
        Ok(())
    }

    /// Monotonic outgoing `Hello.session_seq` for a newly initiated chat, strictly above any
    /// previously started/deleted chat and floored with the current Unix timestamp in ms so
    /// recreating a deleted chat never collides with a peer's retained `peer_session_seq`.
    pub(super) fn next_new_chat_session_seq(&self) -> u64 {
        let contact_max = self
            .contacts
            .iter()
            .map(|c| c.session.next_session_seq())
            .max()
            .unwrap_or(1);
        self.state
            .next_session_seq
            .max(contact_max)
            .max(crate::util::now().min(session::protocol::MAX_SAFE_INTEGER))
            .clamp(1, session::protocol::MAX_SAFE_INTEGER)
    }

    /// What the vault keeps in `STATE`.
    fn app_state(&self) -> AppState {
        let mut state = AppState {
            client: Some(self.client.state().into()),
            contacts: stored_contacts(&self.contacts, &self.isolated_contacts),
            classical_fallback_probe_pending: self.classical_fallback_probe_pending,
            classical_fallback_probe_cooldown_until: self.classical_fallback_probe_cooldown_until,
            pq_fallback_probe_pending: self
                .pq_fallback_probe_pending
                .iter()
                .map(|s| u32::from(s.as_u8()))
                .collect(),
            pq_fallback_probe_cooldowns: self
                .pq_fallback_probe_cooldown_until
                .iter()
                .filter(|&(_, &until)| until > 0)
                .map(|(&suite, &until)| crate::vault::PqSuiteCooldown {
                    suite: u32::from(suite.as_u8()),
                    until,
                })
                .collect(),
            ..self.state.clone()
        };
        for &id in &self.deferred_acks_after_save {
            handshake::stage_inbox_ack(&mut state.pending_inbox_acks, id);
        }
        state
    }

    fn deferred_record(&self) -> DeferredRecord {
        DeferredRecord {
            entries: self.deferred_initials.clone(),
            carried_timestamps: self.carried_deferred_timestamps.clone(),
            envelopes: self.deferred_envelopes.clone(),
        }
    }

    pub(super) fn deferred_record_without_peer(&self, peer: &PublicKey) -> DeferredRecord {
        let entries = self
            .deferred_initials
            .iter()
            .filter(|entry| {
                entry
                    .initial
                    .as_ref()
                    .is_none_or(|w| w.identity_key.as_ref() != peer.as_slice())
            })
            .cloned()
            .collect();
        let mut carried_timestamps = self.carried_deferred_timestamps.clone();
        handshake::prune_carried_timestamps_for_contacts(
            &mut carried_timestamps,
            self.contacts.iter().filter(|c| c.peer != *peer),
            self.isolated_contacts
                .iter()
                .filter(|c| c.peer.as_slice() != peer.as_slice()),
        );
        let envelopes = self
            .deferred_envelopes
            .iter()
            .filter(|env| env.peer.as_slice() != peer.as_slice())
            .cloned()
            .collect();
        DeferredRecord {
            entries,
            carried_timestamps,
            envelopes,
        }
    }

    fn finish_state_save(&mut self, committed_acks: Vec<u64>) {
        self.state.pending_inbox_acks = committed_acks;
        self.deferred_acks_after_save.clear();
        self.contacts_dirty_late |= std::mem::take(&mut self.unsaved_state);
    }

    fn local_pq_enabled(&self) -> bool {
        cfg!(any(feature = "ml-kem-1024", feature = "ml-kem-768"))
            && self.client.pq_config().pq_enabled
            && !self.client.pq_config().offered_suites().is_empty()
    }

    fn needs_save(&self) -> bool {
        self.unsaved_state
            || !self.deferred_acks_after_save.is_empty()
            || !self.unsaved.is_empty()
            || !self.unsaved_outbox.is_empty()
    }

    /// Save a state-only mutation that remains in memory even if storage is unavailable.
    async fn save_state(&mut self) -> crate::vault::Result<()> {
        let result = self.save(&[]).await;
        if result.is_err() {
            self.unsaved_state = true;
        }
        result
    }

    /// Save the state, and `entries` with it, and the records left [unsaved](Self::unsaved).
    async fn save(
        &mut self,
        entries: &[(PublicKey, u64, HistoryEntry)],
    ) -> crate::vault::Result<()> {
        self.save_with(entries, &[]).await
    }

    /// Save as [`save`](Self::save) does, and `outgoing`, the records of messages waiting to be
    /// pushed, or none for one that went.
    async fn save_with(
        &mut self,
        entries: &[(PublicKey, u64, HistoryEntry)],
        outgoing: &[(PublicKey, u64, Option<OutgoingRecord>)],
    ) -> crate::vault::Result<()> {
        let state = self.app_state();
        let deferred = self.deferred_record();
        if !crate::glue::owns_lock() || crate::glue::lock_generation() != self.lock_generation {
            return Err(crate::vault::Error::Storage(
                "page is closing; tab lock released".into(),
            ));
        }
        self.vault
            .save(
                &state,
                &deferred,
                self.unsaved.iter().chain(entries),
                self.unsaved_outbox.iter().chain(outgoing),
            )
            .await?;
        self.record_persisted_attachment_ids(entries, outgoing, None);
        self.finish_state_save(state.pending_inbox_acks);
        self.saved_late
            .extend(self.unsaved.drain(..).map(|(peer, _, _)| peer));
        self.unsaved_outbox.clear();
        Ok(())
    }

    /// Incrementally update `history_attachment_ids` (if populated) after a committed vault
    /// transaction writes `self.unsaved` + `entries` and `self.unsaved_outbox` + `outgoing`
    /// (`R69-P1-2`, `R69-P2-9`).
    fn record_persisted_attachment_ids(
        &mut self,
        entries: &[(PublicKey, u64, HistoryEntry)],
        outgoing: &[(PublicKey, u64, Option<OutgoingRecord>)],
        skip_peer: Option<&PublicKey>,
    ) {
        let Some(index) = self.history_attachment_ids.as_mut() else {
            return;
        };
        for (peer, _, entry) in self.unsaved.iter().chain(entries.iter()) {
            if skip_peer.is_some_and(|sp| sp == peer) {
                continue;
            }
            if let Some(Kind::Attachment(ptr)) =
                entry.content.as_ref().and_then(|c| c.kind.as_ref())
                && let Ok(id) = <[u8; 16]>::try_from(ptr.id.as_slice())
            {
                index.insert(*peer, id);
            }
        }
        for (peer, _, rec_opt) in self.unsaved_outbox.iter().chain(outgoing.iter()) {
            if skip_peer.is_some_and(|sp| sp == peer) {
                continue;
            }
            if let Some(rec) = rec_opt
                && !rec.content.is_empty()
            {
                let kind = crate::vault::ZeroizingKind::from_bytes(&rec.content);
                if let Some(Kind::Attachment(ptr)) = kind.as_ref().and_then(|k| k.as_ref())
                    && let Ok(id) = <[u8; 16]>::try_from(ptr.id.as_slice())
                {
                    index.insert(*peer, id);
                }
            }
        }
    }

    /// Whether any not-yet-persisted record in `self.unsaved` / `self.unsaved_outbox` references
    /// attachment `id` (`R69-P1-2`).
    pub(super) fn has_unsaved_attachment_id(&self, id: &[u8; 16]) -> bool {
        if self.unsaved.iter().any(|(_, _, entry)| {
            matches!(
                entry.content.as_ref().and_then(|c| c.kind.as_ref()),
                Some(Kind::Attachment(ptr)) if ptr.id.as_slice() == id.as_slice()
            )
        }) {
            return true;
        }
        self.unsaved_outbox.iter().any(|(_, _, rec_opt)| {
            rec_opt.as_ref().is_some_and(|rec| {
                !rec.content.is_empty()
                    && matches!(
                        crate::vault::ZeroizingKind::from_bytes(&rec.content)
                            .as_ref()
                            .and_then(|k| k.as_ref()),
                        Some(Kind::Attachment(ptr)) if ptr.id.as_slice() == id.as_slice()
                    )
            })
        })
    }

    /// Lazily build (once per unlocked vault session) and return the vault-wide attachment-ID
    /// index across ALL live and isolated contacts' history entries and unsealed legacy outbox
    /// records (`R69-P1-2`, `R69-P1-3`, `R69-P2-9`). Leaves `self.history_attachment_ids` as
    /// `None` if ANY transient IDB error occurs so callers never rely on a partial index.
    pub(super) async fn ensure_history_attachment_ids_index(
        &mut self,
    ) -> crate::vault::Result<&HistoryAttachmentIdIndex> {
        if self.history_attachment_ids.is_none() {
            let mut peers: Vec<PublicKey> = self.contacts.iter().map(|c| c.peer).collect();
            for iso in &self.isolated_contacts {
                if let Ok(p) = PublicKey::try_from(iso.peer.as_slice())
                    && !peers.contains(&p)
                {
                    peers.push(p);
                }
            }
            let mut index = HistoryAttachmentIdIndex::default();
            for peer in peers {
                let mut ids: HashSet<[u8; 16]> = HashSet::new();
                let mut end = self.history_scan_bound(&peer);
                while end > 0 {
                    let start = end.saturating_sub(HISTORY_SHOWN);
                    match self.vault.history(&peer, end, HISTORY_SHOWN).await {
                        Ok(page) => {
                            for (_, entry) in page {
                                let guard = crate::vault::ZeroizingHistoryEntry::new(entry);
                                if let Some(Kind::Attachment(ptr)) = guard
                                    .as_ref()
                                    .and_then(|e| e.content.as_ref())
                                    .and_then(|c| c.kind.as_ref())
                                    && let Ok(id) = <[u8; 16]>::try_from(ptr.id.as_slice())
                                {
                                    ids.insert(id);
                                }
                            }
                        }
                        Err(crate::vault::Error::Corrupt(_)) => {
                            for idx in (start..end).rev() {
                                match self.vault.entry(&peer, idx).await {
                                    Ok(Some(entry)) => {
                                        let guard = crate::vault::ZeroizingHistoryEntry::new(entry);
                                        if let Some(Kind::Attachment(ptr)) = guard
                                            .as_ref()
                                            .and_then(|e| e.content.as_ref())
                                            .and_then(|c| c.kind.as_ref())
                                            && let Ok(id) = <[u8; 16]>::try_from(ptr.id.as_slice())
                                        {
                                            ids.insert(id);
                                        }
                                    }
                                    Ok(None) | Err(crate::vault::Error::Corrupt(_)) => {}
                                    Err(e) => return Err(e),
                                }
                            }
                        }
                        Err(e) => return Err(e),
                    }
                    end = start;
                }
                let mut legacy_outbox_indices: Vec<u64> = Vec::new();
                for c in self.contacts.iter().filter(|c| c.peer == peer) {
                    for o in &c.state.outbox {
                        if !o.non_attachment
                            && !o.sealed
                            && o.attachment_id.len() != 16
                            && !legacy_outbox_indices.contains(&o.history_index)
                        {
                            legacy_outbox_indices.push(o.history_index);
                        }
                    }
                }
                for iso in self
                    .isolated_contacts
                    .iter()
                    .filter(|iso| iso.peer.as_slice() == peer.as_slice())
                {
                    for o in &iso.outbox {
                        if !o.non_attachment
                            && !o.sealed
                            && o.attachment_id.len() != 16
                            && !legacy_outbox_indices.contains(&o.history_index)
                        {
                            legacy_outbox_indices.push(o.history_index);
                        }
                    }
                }
                for idx in legacy_outbox_indices {
                    match self.vault.outgoing(&peer, idx).await {
                        Ok(rec) => {
                            let kind = crate::vault::ZeroizingKind::from_bytes(&rec.content);
                            if let Some(Kind::Attachment(ptr)) =
                                kind.as_ref().and_then(|k| k.as_ref())
                                && let Ok(id) = <[u8; 16]>::try_from(ptr.id.as_slice())
                            {
                                ids.insert(id);
                            }
                        }
                        Err(crate::vault::Error::Corrupt(_)) => {}
                        Err(e) => return Err(e),
                    }
                }
                if !ids.is_empty() {
                    index.insert_peer_set(peer, ids);
                }
            }
            self.history_attachment_ids = Some(index);
        }
        Ok(self.history_attachment_ids.as_ref().unwrap())
    }

    fn conversation_gen(&self, peer: &PublicKey) -> Option<u64> {
        self.contacts
            .iter()
            .find(|c| c.peer == *peer)
            .map(|c| c.state.conversation_gen)
    }

    fn contact(&mut self, peer: &PublicKey) -> Option<&mut Contact> {
        self.contacts
            .iter_mut()
            .find(|contact| contact.peer == *peer)
    }

    pub(super) fn is_isolated_peer(&self, peer: &PublicKey) -> bool {
        self.isolated_peers.contains(peer)
    }

    /// Whether `peer` is isolated specifically because its saved session uses a known ML-KEM suite
    /// not compiled into this build (rather than structural corruption).
    pub(super) fn is_pq_incompatible_isolated_peer(&self, peer: &PublicKey) -> bool {
        let me = self.client.identity_key();
        self.is_isolated_peer(peer)
            && self
                .isolated_contacts
                .iter()
                .any(|c| c.peer == peer.as_slice() && contact::is_pq_incompatible_isolated(c, &me))
    }

    /// Whether any deferred inbox initial from `peer` is currently awaiting a capable build.
    pub(super) fn has_deferred_initial_for(&self, peer: &PublicKey) -> bool {
        self.deferred_initials.iter().any(|entry| {
            entry
                .initial
                .as_ref()
                .is_some_and(|w| w.identity_key.as_ref() == peer.as_slice())
        })
    }

    fn check_isolation(&self, peer: &PublicKey) -> Result<(), String> {
        if self.is_isolated_peer(peer) {
            return Err(format!(
                "The contact record for {} is isolated due to corruption. Recover or delete it before starting a new session.",
                crate::util::short(peer)
            ));
        }
        Ok(())
    }

    /// Release the key only after the vault has deleted the peer's records and history.
    fn forget_isolated_peer(&mut self, peer: &PublicKey) {
        self.isolated_contacts.retain(|c| c.peer != peer.as_slice());
        self.isolated_peers.remove(peer);
    }

    /// Remove and persist deletion of an isolated record with a non-32-byte malformed peer key.
    async fn delete_isolated_raw(&mut self, raw_peer: &[u8]) -> Result<bool, String> {
        let saved = self.isolated_contacts.clone();
        self.isolated_contacts.retain(|c| c.peer != raw_peer);
        if self.isolated_contacts.len() == saved.len() {
            return Ok(false);
        }
        if let Err(e) = self.save(&[]).await {
            self.isolated_contacts = saved;
            return Err(describe(&e));
        }
        Ok(true)
    }

    /// Summaries of genuinely isolated corrupt contact records for the UI.
    fn isolated_views(&self) -> Vec<IsolatedContactView> {
        isolated_contact_views(&self.isolated_contacts, &self.client.identity_key())
    }

    /// Snapshot `peer`'s session and contact state, execute `op`, and roll back to the snapshot on
    /// `Err` so failed mutations or storage commits never leave partial state in memory.
    pub(super) async fn with_contact_tx<T>(
        &mut self,
        peer: &PublicKey,
        op: impl AsyncFnOnce(&mut Self) -> Result<T, String>,
    ) -> Result<T, String> {
        let snapshot = self.contact(peer).map(|c| c.snapshot());
        match op(self).await {
            Ok(value) => Ok(value),
            Err(err) => {
                if let Some(snapshot) = snapshot {
                    self.roll_back(peer, snapshot)?;
                }
                Err(err)
            }
        }
    }

    /// Undo the changes to the contact `peer` since `snapshot`, after saving them failed, so
    /// that what is kept in memory is what the vault has.
    fn roll_back(
        &mut self,
        peer: &PublicKey,
        (session, state): (proto::SessionState, ContactState),
    ) -> Result<(), String> {
        let session = SessionState::try_from(&session).map_err(|e| describe(&e))?;
        let mailbox = Fetch::client(&self.server);
        if let Some(contact) = self.contact(peer) {
            contact.session = Session::restore(mailbox, session);
            contact.state = state;
        }
        Ok(())
    }

    /// The contacts, as shown: requests first, then the latest chats.
    fn views_with(&self, approval_backed_off: impl Fn(&PublicKey) -> bool) -> Vec<ContactView> {
        let mut views: Vec<_> = self
            .contacts
            .iter()
            .map(|contact| contact.view_with(approval_backed_off(&contact.peer)))
            .collect();
        views.sort_by_key(|view| (!view.request, u64::MAX - view.last_activity));
        views
    }

    fn me(&self) -> Me {
        Me {
            name: self.state.name.clone(),
            key: self.client.identity_key(),
            server: self.server.clone(),
            pq_config: self.client.pq_config().clone(),
            server_pq: self.server_pq.clone(),
        }
    }
}

impl<V: VaultStore> Engine<V> {
    pub(super) fn refresh_contacts(&self, inner: &Inner<impl VaultStore>) {
        self.ui
            .contacts
            .set(inner.views_with(|peer| self.queue.has_approval_backoff(peer)));
    }

    /// Show `views`, new in the chat with `peer`, if it is on screen, in its order.
    pub(super) fn show_new(
        &self,
        inner: &Inner<impl VaultStore>,
        peer: &PublicKey,
        views: Vec<MessageView>,
    ) {
        if self.shutting_down.get()
            || crate::glue::lock_released()
            || self.ui.open.get_untracked() != Some(*peer)
            || views.is_empty()
        {
            return;
        }
        let me = inner.client.identity_key();
        let added_rows = self.open_chat.upsert_new_rows(*peer, views);
        if !added_rows.is_empty() {
            self.ui.messages.update(|messages| {
                messages.extend(added_rows);
                order_rows(messages, &me, peer);
            });
        }
    }

    /// Show the history entries of the chat with `peer` that changed, `entries`, if it is on
    /// screen: how far each got, its place, and updated body (such as held attachments gaining
    /// their real upload pointer once signed in, or a relocated slot changing `Body` variant),
    /// in the chat's order.
    fn show_changes(
        &self,
        inner: &Inner<impl VaultStore>,
        peer: &PublicKey,
        entries: &[(u64, HistoryEntry)],
    ) {
        if self.shutting_down.get()
            || crate::glue::lock_released()
            || self.ui.open.get_untracked() != Some(*peer)
            || entries.is_empty()
        {
            return;
        }
        let me = inner.client.identity_key();
        let server_now = inner.client.clock().now();
        let contact = inner.contacts.iter().find(|contact| contact.peer == *peer);
        let (place_updates, replaced_rows, disposed_signals) = self
            .open_chat
            .apply_row_changes(peer, contact, entries, server_now);
        if !place_updates.is_empty() || !replaced_rows.is_empty() {
            self.ui.messages.update(|messages| {
                for row in replaced_rows {
                    if let Some(slot) = messages.iter_mut().find(|m| m.index == row.index) {
                        *slot = row;
                    }
                }
                for (index, place) in place_updates {
                    if let Some(message) = messages.iter_mut().find(|m| m.index == index) {
                        message.place = place;
                    }
                }
                order_rows(messages, &me, peer);
            });
        }
        for signals in disposed_signals {
            signals.dispose();
        }
    }

    /// Update displayed history rows for `peer` in an open chat, inserting any absent rows via
    /// [`Self::show_new`] (e.g. a relocated message whose initial cancel rollback failed before it
    /// was ever added to `ui.messages`, `R53-P3-2`).
    pub(super) fn show_changes_or_new(
        &self,
        inner: &Inner<impl VaultStore>,
        peer: &PublicKey,
        entries: &[(u64, HistoryEntry)],
    ) {
        if self.shutting_down.get()
            || crate::glue::lock_released()
            || self.ui.open.get_untracked() != Some(*peer)
            || entries.is_empty()
        {
            return;
        }
        let mut existing = Vec::new();
        let mut missing = Vec::new();
        for (idx, entry) in entries {
            if self.open_chat.has_displayed_row(peer, *idx) {
                existing.push((*idx, entry.clone()));
            } else {
                missing.push((*idx, entry.clone()));
            }
        }
        if !existing.is_empty() {
            self.show_changes(inner, peer, &existing);
        }
        if !missing.is_empty()
            && let Some(contact) = inner.contacts.iter().find(|c| c.peer == *peer)
        {
            let server_now = inner.client.clock().now();
            let views = missing
                .into_iter()
                .map(|(idx, entry)| contact.message_at(idx, entry, server_now))
                .collect();
            self.show_new(inner, peer, views);
        }
        for (_, mut e) in existing {
            e.zeroize_secrets();
        }
    }
}

/// Normalize a protocol-deprecation / `Unimplemented` reason into clear refresh guidance for the UI.
pub(super) fn normalize_update_reason(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("procedure not implemented by server") {
        return "This app version is no longer supported by the server. Refresh the page to load the latest version."
            .to_string();
    }
    let lower = trimmed.to_ascii_lowercase();
    if lower.contains("refresh") || lower.contains("reload") || lower.contains("upgrade") {
        trimmed.to_string()
    } else {
        format!(
            "This app version is out of date ({trimmed}). Refresh the page to load the latest version."
        )
    }
}

/// The typed records of `entries` of the chat with `peer`.
fn records(
    peer: &PublicKey,
    entries: &[(u64, HistoryEntry)],
) -> Vec<(PublicKey, u64, HistoryEntry)> {
    entries
        .iter()
        .map(|(index, entry)| (*peer, *index, entry.clone()))
        .collect()
}

/// The page's origin, e.g. `https://chat.example.com`.
#[cfg(target_arch = "wasm32")]
pub fn origin() -> String {
    window().location().origin().unwrap_or_default()
}

/// The page's origin in native tests.
#[cfg(not(target_arch = "wasm32"))]
pub fn origin() -> String {
    "http://localhost".to_string()
}

/// The address of `server`, as saved: the page's origin if empty.
fn address(server: &str) -> String {
    if server.is_empty() {
        origin()
    } else {
        server.to_string()
    }
}

/// Whether `a` and `b` resolve to the same HTTP/HTTPS origin (normalizing default ports such as
/// `https://host:443` == `https://host`, scheme/host case, and trailing slashes).
pub fn same_server(a: &str, b: &str) -> bool {
    let (Ok(url_a), Ok(url_b)) = (url::Url::parse(a.trim()), url::Url::parse(b.trim())) else {
        return false;
    };
    let (origin_a, origin_b) = (url_a.origin(), url_b.origin());
    origin_a.is_tuple() && origin_a == origin_b
}

/// RFC 3986 unreserved-preserving percent-encoding set for invitation fragment parameters.
const INVITE_ENCODE_SET: &percent_encoding::AsciiSet = &percent_encoding::NON_ALPHANUMERIC
    .remove(b'-')
    .remove(b'_')
    .remove(b'.')
    .remove(b'~');

/// Whether invitation links for `me` include `&pq=1` (local PQ enabled and server has not disabled
/// post-quantum encryption).
pub fn invitation_pins_pq(me: &Me) -> bool {
    me.pq_config.pq_enabled
        && !me.pq_config.offered_suites().is_empty()
        && me.server_pq != ServerPqStatus::Disabled
}

/// Build an invitation link for `me` relative to `page_origin`, appending `&pq=1` when local PQ
/// is enabled and the server has not disabled post-quantum encryption.
pub fn build_invitation_link(page_origin: &str, me: &Me) -> String {
    let mut link = format!(
        "{}/#chat={}",
        page_origin.trim_end_matches('/'),
        key_to_url(&me.key)
    );
    if !me.name.is_empty() {
        link.push_str(&format!(
            "&name={}",
            percent_encoding::utf8_percent_encode(&me.name, INVITE_ENCODE_SET)
        ));
    }
    if !same_server(&me.server, page_origin) {
        link.push_str(&format!(
            "&server={}",
            percent_encoding::utf8_percent_encode(&me.server, INVITE_ENCODE_SET)
        ));
    }
    if invitation_pins_pq(me) {
        link.push_str("&pq=1");
    }
    link
}

/// Parse a `#chat=<key>&name=<name>&server=<server>&pq=1` fragment into a `Dialog::NewChat`,
/// sanitizing any suggested `name` with [`sanitize_shared_name`].
pub fn parse_invitation_hash(hash: &str) -> Option<Dialog> {
    let mut key = None;
    let mut name = String::new();
    let mut server = None;
    let mut pq_pinned = false;
    for pair in hash.trim_start_matches('#').split('&') {
        match pair.split_once('=') {
            Some(("chat", value)) if !value.is_empty() => key = Some(value.to_string()),
            Some(("name", value)) => {
                if let Ok(decoded) = percent_encoding::percent_decode_str(value).decode_utf8() {
                    name = sanitize_shared_name(&decoded);
                } else {
                    name.clear();
                }
            }
            Some(("server", value)) => {
                server = percent_encoding::percent_decode_str(value)
                    .decode_utf8()
                    .ok()
                    .map(std::borrow::Cow::into_owned);
            }
            Some(("pq", value)) => {
                pq_pinned = value == "1" || value.eq_ignore_ascii_case("true");
            }
            _ => {}
        }
    }
    Some(Dialog::NewChat {
        key: key?,
        name,
        server,
        pq_pinned,
    })
}

/// The invitation link's `#chat=<key>&name=<name>&server=<server>&pq=1` in the page's address, as
/// a dialog to start the chat.
pub fn invitation() -> Option<Dialog> {
    let hash = window().location().hash().ok()?;
    parse_invitation_hash(&hash)
}

/// Remove the invitation from the page's address, once it shows, preserving any existing
/// `history.state` token stamped by session-history management.
fn forget_invitation() {
    let location = window().location();
    if let (Ok(history), Ok(path)) = (window().history(), location.pathname()) {
        let state = history.state().unwrap_or(wasm_bindgen::JsValue::NULL);
        let _ = history.replace_state_with_url(&state, "", Some(&path));
    }
}

/// Attachment metadata harvested from a single unsealed `OutgoingRecord` (`R51-P3-1`), keeping
/// `history_index` and `size` explicitly named so callers never confuse file byte size with
/// durable history index hints.
pub(super) struct HarvestedOutgoingDeleteKey {
    pub(super) name: String,
    pub(super) history_index: u64,
    pub(super) size: u64,
    pub(super) key: zeroize::Zeroizing<[u8; 32]>,
    pub(super) digest_ok: bool,
}

/// Single-pass history match metadata collected by [`Inner::find_all_attachment_matches_for_ids`]
/// (`R49-P2-9`, `R49-P3-1`), carrying only the attachment pointer's name, zeroizing key, and
/// direction/gone flags without retaining unwiped `HistoryEntry` structs in memory.
pub(super) struct HistoryAttachmentMatch {
    pub(super) name: String,
    pub(super) key: Option<zeroize::Zeroizing<[u8; 32]>>,
    pub(super) outgoing: bool,
    pub(super) gone: bool,
}

/// Result of validating whether an outbox/history slot belongs to an unstarted
/// `UPLOAD_STATE_WAITING` upload (`R42-P2-8`).
pub(super) enum WaitingSlotMatch {
    Promotable(Box<crate::vault::HistoryEntry>),
    Unpromotable(String),
    NotOwned,
}

/// Merge a peerless durable tag-25 deletion (`peer = []`, `conversation_gen = 0`,
/// `history_index = None`) into `list` (`R47-P2-3`, `R49-P2-1`), deduplicating all distinct
/// 32-byte keys and 16-byte upload tokens and ensuring any unconditional delete (`false`)
/// overrides a conditional `only_if_incomplete = true` row. Returns `true` if `list` was modified.
fn merge_peerless_pending_attachment_delete(
    list: &mut Vec<crate::vault::PendingAttachmentDelete>,
    id: [u8; 16],
    keys: &[zeroize::Zeroizing<[u8; 32]>],
    tokens: &[zeroize::Zeroizing<[u8; session::attachment::TOKEN_LENGTH]>],
    only_if_incomplete: bool,
) -> bool {
    // R51-P2-5: Preserve credentialless unconditional delete intent (`!only_if_incomplete`) onto
    // a peerless tag-25 row whenever another surviving row for `id` still exists (e.g. a sibling
    // peer's conditional row carrying the working credential), so deleting the unconditional peer
    // never downgrades the surviving delete to `only_if_incomplete = true`.
    let has_surviving_sibling_row = !only_if_incomplete
        && list
            .iter()
            .any(|d| !d.forget_only && d.id.as_slice() == id.as_slice());
    if keys.is_empty() && tokens.is_empty() && !has_surviving_sibling_row {
        return false;
    }
    if let Some(existing) = list
        .iter_mut()
        .find(|d| !d.forget_only && d.id.as_slice() == id.as_slice() && d.peer.is_empty())
    {
        let mut changed = false;
        if existing.only_if_incomplete && !only_if_incomplete {
            existing.only_if_incomplete = false;
            changed = true;
        }
        for k in keys {
            if existing.key.len() != session::attachment::KEY_LENGTH {
                let mut old_key = std::mem::replace(&mut existing.key, k.to_vec());
                zeroize::Zeroize::zeroize(&mut old_key);
                changed = true;
            } else if existing.key.as_slice() != k.as_slice()
                && !existing
                    .extra_keys
                    .iter()
                    .any(|ek| ek.as_slice() == k.as_slice())
            {
                existing.extra_keys.push(k.to_vec());
                changed = true;
            }
        }
        for tok in tokens {
            if existing.upload_token.len() != session::attachment::TOKEN_LENGTH {
                let mut old_tok = std::mem::replace(&mut existing.upload_token, tok.to_vec());
                zeroize::Zeroize::zeroize(&mut old_tok);
                changed = true;
            } else if existing.upload_token.as_slice() != tok.as_slice()
                && !existing
                    .extra_upload_tokens
                    .iter()
                    .any(|et| et.as_slice() == tok.as_slice())
            {
                existing.extra_upload_tokens.push(tok.to_vec());
                changed = true;
            }
        }
        changed
    } else {
        let mut keys_iter = keys.iter();
        let primary_key = keys_iter.next().map(|k| k.to_vec()).unwrap_or_default();
        let extra_keys = keys_iter.map(|k| k.to_vec()).collect();
        let mut toks_iter = tokens.iter();
        let primary_tok = toks_iter.next().map(|t| t.to_vec()).unwrap_or_default();
        let extra_upload_tokens = toks_iter.map(|t| t.to_vec()).collect();
        list.push(crate::vault::PendingAttachmentDelete {
            id: id.to_vec(),
            key: primary_key,
            peer: Vec::new(),
            conversation_gen: 0,
            history_index: None,
            extra_keys,
            upload_token: primary_tok,
            extra_upload_tokens,
            only_if_incomplete,
            forget_only: false,
        });
        true
    }
}

type UnfinishedPeerDelete = (
    String,
    Upload,
    bool,
    bool,
    Vec<zeroize::Zeroizing<[u8; 32]>>,
    Vec<zeroize::Zeroizing<[u8; session::attachment::TOKEN_LENGTH]>>,
);
type CompletedPeerDelete = (
    String,
    [u8; 16],
    zeroize::Zeroizing<[u8; 32]>,
    bool,
    Vec<zeroize::Zeroizing<[u8; 32]>>,
    Vec<zeroize::Zeroizing<[u8; session::attachment::TOKEN_LENGTH]>>,
);

/// Combine two attachment expiry values where `0` represents unexpirable/unknown (dominates any
/// finite timestamp) and two finite timestamps retain the longer protection window (`R55-P2-8`).
#[inline]
pub(super) fn combine_attachment_expiry(a: u64, b: u64) -> u64 {
    if a == 0 || b == 0 { 0 } else { a.max(b) }
}

/// Upgrade conditional delete jobs whenever durable tag 25 OR any unconditional non-local sibling
/// job in `jobs` or `detached` carries unconditional delete intent for the same ID, AND pool all
/// distinct upload tokens and delete keys across same-ID non-local sibling jobs and any queued
/// detached jobs (`R52-P2-5`, `R53-P2-7`, `R54-P2-5`, `R55-P2-12`). Returns the set of attachment
/// IDs for which at least one job in `jobs` was upgraded from conditional to unconditional OR
/// received a newly pooled sibling credential.
fn normalize_server_delete_jobs_with_detached(
    durable_unconditional_ids: &HashSet<[u8; 16]>,
    jobs: &mut [&mut ServerDeleteJob],
    detached: Option<&mut HashMap<[u8; 16], attachments::DetachedServerDelete>>,
    in_flight_detached: Option<&HashMap<[u8; 16], runtime::PeekedPeerServerDelete>>,
    refused_creds: Option<&runtime::RefusedDeleteCredsMap>,
) -> HashSet<[u8; 16]> {
    use attachments::{DetachedServerDeleteKind, ServerDeleteKind};
    let mut upgraded_or_pooled_ids = HashSet::new();
    let mut unconditional_ids = durable_unconditional_ids.clone();
    let mut pooled_tokens: HashMap<
        [u8; 16],
        Vec<zeroize::Zeroizing<[u8; session::attachment::TOKEN_LENGTH]>>,
    > = HashMap::new();
    let mut pooled_keys: HashMap<
        [u8; 16],
        Vec<zeroize::Zeroizing<[u8; session::attachment::KEY_LENGTH]>>,
    > = HashMap::new();
    let mut rejected_tokens_by_id: HashMap<
        [u8; 16],
        Vec<zeroize::Zeroizing<[u8; session::attachment::TOKEN_LENGTH]>>,
    > = HashMap::new();
    let mut rejected_keys_by_id: HashMap<
        [u8; 16],
        Vec<zeroize::Zeroizing<[u8; session::attachment::KEY_LENGTH]>>,
    > = HashMap::new();
    if let Some(refused_map) = refused_creds {
        for (&id, (rkeys, rtoks)) in refused_map {
            if !rkeys.is_empty() {
                let dst = rejected_keys_by_id.entry(id).or_default();
                for k in rkeys {
                    attachments::push_unique_delete_key(dst, k.clone());
                }
            }
            if !rtoks.is_empty() {
                let dst = rejected_tokens_by_id.entry(id).or_default();
                for tok in rtoks {
                    attachments::push_unique_upload_token(dst, tok.clone());
                }
            }
        }
    }
    for job in jobs.iter() {
        if job.kind.has_unconditional_delete_intent() {
            unconditional_ids.insert(job.id);
        }
        if !job.pre_rejected_upload_tokens.is_empty() || !job.pre_rejected_keys.is_empty() {
            let rtoks = rejected_tokens_by_id.entry(job.id).or_default();
            for tok in &job.pre_rejected_upload_tokens {
                attachments::push_unique_upload_token(rtoks, tok.clone());
            }
            let rkeys = rejected_keys_by_id.entry(job.id).or_default();
            for k in &job.pre_rejected_keys {
                attachments::push_unique_delete_key(rkeys, k.clone());
            }
        }
        if let ServerDeleteKind::RecheckPendingCredentials {
            rejected_keys,
            rejected_upload_tokens,
            ..
        } = &job.kind
        {
            let rtoks = rejected_tokens_by_id.entry(job.id).or_default();
            for tok in rejected_upload_tokens {
                attachments::push_unique_upload_token(rtoks, tok.clone());
            }
            let rkeys = rejected_keys_by_id.entry(job.id).or_default();
            for k in rejected_keys {
                attachments::push_unique_delete_key(rkeys, k.clone());
            }
        }
        if job.kind.is_local_only() {
            continue;
        }
        let tokens = pooled_tokens.entry(job.id).or_default();
        let keys = pooled_keys.entry(job.id).or_default();
        match &job.kind {
            ServerDeleteKind::CancelUpload(u) => {
                attachments::push_unique_upload_token(tokens, zeroize::Zeroizing::new(*u.token()));
                attachments::push_unique_delete_key(keys, zeroize::Zeroizing::new(*u.key()));
            }
            ServerDeleteKind::CancelUploadToken(u)
            | ServerDeleteKind::CancelUploadTokenIfIncomplete(u) => {
                attachments::push_unique_upload_token(tokens, zeroize::Zeroizing::new(*u.token()));
            }
            ServerDeleteKind::DeleteCompleted(k)
            | ServerDeleteKind::DeleteCompletedIfIncomplete(k) => {
                attachments::push_unique_delete_key(keys, k.clone());
            }
            ServerDeleteKind::ForgetOnly
            | ServerDeleteKind::RecheckPendingCredentials { .. }
            | ServerDeleteKind::DropLocalOnly { .. } => {}
        }
        for tok in &job.fallback_upload_tokens {
            attachments::push_unique_upload_token(tokens, tok.clone());
        }
        for k in &job.fallback_delete_keys {
            attachments::push_unique_delete_key(keys, k.clone());
        }
    }
    if let Some(det_map) = detached.as_deref() {
        for det in det_map.values() {
            if !det.kind.is_conditional() {
                unconditional_ids.insert(det.id);
            }
            if !det.pre_rejected_upload_tokens.is_empty() || !det.pre_rejected_keys.is_empty() {
                let rtoks = rejected_tokens_by_id.entry(det.id).or_default();
                for tok in &det.pre_rejected_upload_tokens {
                    attachments::push_unique_upload_token(rtoks, tok.clone());
                }
                let rkeys = rejected_keys_by_id.entry(det.id).or_default();
                for k in &det.pre_rejected_keys {
                    attachments::push_unique_delete_key(rkeys, k.clone());
                }
            }
            let tokens = pooled_tokens.entry(det.id).or_default();
            let keys = pooled_keys.entry(det.id).or_default();
            match &det.kind {
                DetachedServerDeleteKind::CancelUpload(u)
                | DetachedServerDeleteKind::CancelUploadIfIncomplete(u) => {
                    attachments::push_unique_upload_token(
                        tokens,
                        zeroize::Zeroizing::new(*u.token()),
                    );
                    attachments::push_unique_delete_key(keys, zeroize::Zeroizing::new(*u.key()));
                }
                DetachedServerDeleteKind::CancelUploadToken(u)
                | DetachedServerDeleteKind::CancelUploadTokenIfIncomplete(u) => {
                    attachments::push_unique_upload_token(
                        tokens,
                        zeroize::Zeroizing::new(*u.token()),
                    );
                }
                DetachedServerDeleteKind::DeleteCompleted(k)
                | DetachedServerDeleteKind::DeleteCompletedIfIncomplete(k) => {
                    attachments::push_unique_delete_key(keys, k.clone());
                }
                DetachedServerDeleteKind::HarvestRecheck { .. } => {}
            }
            for tok in &det.fallback_upload_tokens {
                attachments::push_unique_upload_token(tokens, tok.clone());
            }
            for k in &det.fallback_delete_keys {
                attachments::push_unique_delete_key(keys, k.clone());
            }
        }
    }
    if let Some(in_flight_det) = in_flight_detached {
        for snap in in_flight_det.values() {
            if !snap.only_if_incomplete {
                unconditional_ids.insert(snap.id);
            }
            if !snap.rejected_keys.is_empty() {
                let rkeys = rejected_keys_by_id.entry(snap.id).or_default();
                for k in &snap.rejected_keys {
                    attachments::push_unique_delete_key(rkeys, k.clone());
                }
            }
            if !snap.rejected_tokens.is_empty() {
                let rtoks = rejected_tokens_by_id.entry(snap.id).or_default();
                for tok in &snap.rejected_tokens {
                    attachments::push_unique_upload_token(rtoks, tok.clone());
                }
            }
            let tokens = pooled_tokens.entry(snap.id).or_default();
            let keys = pooled_keys.entry(snap.id).or_default();
            for tok in &snap.tokens {
                attachments::push_unique_upload_token(tokens, tok.clone());
            }
            for k in &snap.keys {
                attachments::push_unique_delete_key(keys, k.clone());
            }
        }
    }
    for job in jobs.iter_mut() {
        if job.kind.is_conditional() && unconditional_ids.contains(&job.id) {
            job.kind.upgrade_to_unconditional();
            upgraded_or_pooled_ids.insert(job.id);
        }
        if job.kind.is_local_only() {
            // R66-P2-7: Propagate cross-peer/detached refused credentials into sibling
            // `RecheckPendingCredentials` jobs so Peer B never re-treats Peer A's refused key as
            // untried during local recheck.
            if let ServerDeleteKind::RecheckPendingCredentials {
                rejected_keys,
                rejected_upload_tokens,
                ..
            } = &mut job.kind
            {
                if let Some(rkeys) = rejected_keys_by_id.get(&job.id) {
                    for k in rkeys {
                        attachments::push_unique_delete_key(rejected_keys, k.clone());
                    }
                }
                if let Some(rtoks) = rejected_tokens_by_id.get(&job.id) {
                    for tok in rtoks {
                        attachments::push_unique_upload_token(rejected_upload_tokens, tok.clone());
                    }
                }
            }
            continue;
        }
        let primary_tok: Option<[u8; session::attachment::TOKEN_LENGTH]> = match &job.kind {
            ServerDeleteKind::CancelUpload(u)
            | ServerDeleteKind::CancelUploadToken(u)
            | ServerDeleteKind::CancelUploadTokenIfIncomplete(u) => Some(*u.token()),
            _ => None,
        };
        let primary_key: Option<[u8; session::attachment::KEY_LENGTH]> = match &job.kind {
            ServerDeleteKind::CancelUpload(u) => Some(*u.key()),
            ServerDeleteKind::DeleteCompleted(k)
            | ServerDeleteKind::DeleteCompletedIfIncomplete(k) => Some(**k),
            _ => None,
        };
        if let Some(tokens) = pooled_tokens.get(&job.id) {
            let before = job.fallback_upload_tokens.len();
            let rtoks = rejected_tokens_by_id.get(&job.id);
            for tok in tokens {
                if rtoks.is_some_and(|list| list.iter().any(|r| r.as_slice() == tok.as_slice())) {
                    continue;
                }
                if primary_tok
                    .as_ref()
                    .is_none_or(|p| p.as_slice() != tok.as_slice())
                {
                    attachments::push_unique_upload_token(
                        &mut job.fallback_upload_tokens,
                        tok.clone(),
                    );
                }
            }
            if job.fallback_upload_tokens.len() > before {
                upgraded_or_pooled_ids.insert(job.id);
            }
        }
        if let Some(keys) = pooled_keys.get(&job.id) {
            let before = job.fallback_delete_keys.len();
            let rkeys = rejected_keys_by_id.get(&job.id);
            for k in keys {
                if rkeys.is_some_and(|list| list.iter().any(|r| r.as_slice() == k.as_slice())) {
                    continue;
                }
                if primary_key
                    .as_ref()
                    .is_none_or(|p| p.as_slice() != k.as_slice())
                {
                    attachments::push_unique_delete_key(&mut job.fallback_delete_keys, k.clone());
                }
            }
            if job.fallback_delete_keys.len() > before {
                upgraded_or_pooled_ids.insert(job.id);
            }
        }
        // R65-P2-4: Strip credentials already definitively `Protocol`-refused by any sibling
        // `RecheckPendingCredentials` or pre-rejected job for `job.id`, preserving them on
        // `job.pre_rejected_*` (or reverting to `RecheckPendingCredentials` if none survive).
        let rkeys = rejected_keys_by_id
            .get(&job.id)
            .map(Vec::as_slice)
            .unwrap_or(&[]);
        let rtoks = rejected_tokens_by_id
            .get(&job.id)
            .map(Vec::as_slice)
            .unwrap_or(&[]);
        if !rkeys.is_empty() || !rtoks.is_empty() {
            if !attachments::trim_server_delete_job_against_rejected_lists(job, rkeys, rtoks) {
                let only_if_incomplete = job.kind.is_conditional();
                job.fallback_delete_keys.clear();
                job.fallback_upload_tokens.clear();
                job.pre_rejected_keys.clear();
                job.pre_rejected_upload_tokens.clear();
                job.kind = ServerDeleteKind::RecheckPendingCredentials {
                    only_if_incomplete,
                    rejected_keys: rkeys.to_vec(),
                    rejected_upload_tokens: rtoks.to_vec(),
                };
            } else {
                for k in rkeys {
                    attachments::push_unique_delete_key(&mut job.pre_rejected_keys, k.clone());
                }
                for tok in rtoks {
                    attachments::push_unique_upload_token(
                        &mut job.pre_rejected_upload_tokens,
                        tok.clone(),
                    );
                }
            }
        }
    }
    // R64-P1-3 + R65-P2-4: Upgrade conditional queued detached jobs in place and strip any
    // credentials already `Protocol`-refused by sibling `RecheckPendingCredentials` jobs.
    if let Some(det_map) = detached {
        det_map.retain(|_, det| {
            if det.kind.is_conditional() && unconditional_ids.contains(&det.id) {
                det.kind.upgrade_to_unconditional();
                upgraded_or_pooled_ids.insert(det.id);
            }
            let rkeys = rejected_keys_by_id
                .get(&det.id)
                .map(Vec::as_slice)
                .unwrap_or(&[]);
            let rtoks = rejected_tokens_by_id
                .get(&det.id)
                .map(Vec::as_slice)
                .unwrap_or(&[]);
            if !rkeys.is_empty() || !rtoks.is_empty() {
                let only_if_incomplete = det.kind.is_conditional();
                if !attachments::trim_detached_server_delete_past_rejected(det, rkeys, rtoks) {
                    // R68-P1-3: Demote exhausted detached deletes to `HarvestRecheck` preserving
                    // unconditional intent and refused credentials rather than dropping them.
                    det.fallback_delete_keys.clear();
                    det.fallback_upload_tokens.clear();
                    det.kind = DetachedServerDeleteKind::HarvestRecheck { only_if_incomplete };
                }
                for k in rkeys {
                    attachments::push_unique_delete_key(&mut det.pre_rejected_keys, k.clone());
                }
                for tok in rtoks {
                    attachments::push_unique_upload_token(
                        &mut det.pre_rejected_upload_tokens,
                        tok.clone(),
                    );
                }
            }
            true
        });
    }
    upgraded_or_pooled_ids
}

fn normalize_server_delete_jobs(
    durable_unconditional_ids: &HashSet<[u8; 16]>,
    jobs: &mut [&mut ServerDeleteJob],
) -> HashSet<[u8; 16]> {
    normalize_server_delete_jobs_with_detached(durable_unconditional_ids, jobs, None, None, None)
}

/// Upgrade conditional unlock orphan delete jobs whenever durable tag 25 OR another sibling job in
/// `orphan_server_deletes` carries unconditional delete intent for the same ID, pool distinct
/// credentials across same-ID non-local sibling jobs, and sort unconditional jobs ahead of
/// conditional jobs (`R52-P2-5`, `R53-P2-7`, `R54-P2-5`).
fn normalize_unlock_orphan_server_deletes(
    pending_deletes: &[crate::vault::PendingAttachmentDelete],
    orphan_server_deletes: &mut [(PublicKey, [u8; 16], ServerDeleteJob, bool)],
) -> HashSet<[u8; 16]> {
    let durable_unconditional_ids: HashSet<[u8; 16]> = pending_deletes
        .iter()
        .filter(|d| !d.forget_only && !d.only_if_incomplete)
        .filter_map(|d| <[u8; 16]>::try_from(d.id.as_slice()).ok())
        .collect();
    let upgraded_or_pooled_ids = {
        let mut job_refs: Vec<&mut ServerDeleteJob> = orphan_server_deletes
            .iter_mut()
            .map(|(_, _, job, _)| job)
            .collect();
        normalize_server_delete_jobs(&durable_unconditional_ids, &mut job_refs)
    };
    orphan_server_deletes.sort_by_key(|(_, _, job, _)| job.kind.is_conditional());
    upgraded_or_pooled_ids
}

pub(super) enum SamePeerAttachmentSibling {
    AnyGone,
    LiveSibling,
    None,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum AttachmentSiblingProtection {
    None,
    CrossPeerLive,
    SamePeerLive,
}

struct PeerlessDeleteRuntime {
    pending_server_deletes: runtime::PendingServerDeletesHandle,
    in_flight_pending_server_deletes: runtime::InFlightPendingServerDeletesHandle,
    detached_server_deletes: Rc<RefCell<HashMap<[u8; 16], attachments::DetachedServerDelete>>>,
    in_flight_detached_server_deletes: runtime::InFlightDetachedServerDeletesHandle,
    cancelled: Rc<RefCell<HashSet<[u8; 16]>>>,
    paused_for_sign_in: runtime::PausedForSignInHandle,
    server_completed: runtime::ServerCompletedHandle,
    confirmed_deleted_ids: Rc<RefCell<HashSet<[u8; 16]>>>,
    refused_delete_creds: runtime::RefusedDeleteCredsHandle,
}

impl PeerlessDeleteRuntime {
    /// Whether ANY in-memory delete queue (`pending_server_deletes`,
    /// `in_flight_pending_server_deletes`, `detached_server_deletes`, or
    /// `in_flight_detached_server_deletes`) holds unconditional delete intent for `id`
    /// (`R57-P2-9`, `R58-P2-5`).
    fn has_in_memory_unconditional_delete(&self, id: &[u8; 16]) -> bool {
        self.pending_server_deletes
            .borrow()
            .values()
            .any(|job| job.id == *id && job.kind.has_unconditional_delete_intent())
            || self
                .in_flight_pending_server_deletes
                .borrow()
                .values()
                .any(|snap| snap.id == *id && !snap.only_if_incomplete)
            || self
                .detached_server_deletes
                .borrow()
                .get(id)
                .is_some_and(|job| !job.kind.is_conditional())
            || self
                .in_flight_detached_server_deletes
                .borrow()
                .get(id)
                .is_some_and(|snap| !snap.only_if_incomplete)
    }

    fn harvest_in_memory_creds(
        &self,
        id: &[u8; 16],
        keys: &mut Vec<zeroize::Zeroizing<[u8; 32]>>,
        tokens: &mut Vec<zeroize::Zeroizing<[u8; session::attachment::TOKEN_LENGTH]>>,
    ) {
        if let Some(job) = self.detached_server_deletes.borrow().get(id) {
            match &job.kind {
                attachments::DetachedServerDeleteKind::CancelUpload(u)
                | attachments::DetachedServerDeleteKind::CancelUploadIfIncomplete(u) => {
                    attachments::push_unique_upload_token(
                        tokens,
                        zeroize::Zeroizing::new(*u.token()),
                    );
                    attachments::push_unique_delete_key(keys, zeroize::Zeroizing::new(*u.key()));
                }
                attachments::DetachedServerDeleteKind::CancelUploadToken(u)
                | attachments::DetachedServerDeleteKind::CancelUploadTokenIfIncomplete(u) => {
                    attachments::push_unique_upload_token(
                        tokens,
                        zeroize::Zeroizing::new(*u.token()),
                    );
                }
                attachments::DetachedServerDeleteKind::DeleteCompleted(k)
                | attachments::DetachedServerDeleteKind::DeleteCompletedIfIncomplete(k) => {
                    attachments::push_unique_delete_key(keys, k.clone());
                }
                attachments::DetachedServerDeleteKind::HarvestRecheck { .. } => {}
            }
            for tok in &job.fallback_upload_tokens {
                attachments::push_unique_upload_token(tokens, tok.clone());
            }
            for k in &job.fallback_delete_keys {
                attachments::push_unique_delete_key(keys, k.clone());
            }
        }
        for job in self
            .pending_server_deletes
            .borrow()
            .values()
            .filter(|j| j.id == *id)
        {
            match &job.kind {
                attachments::ServerDeleteKind::CancelUpload(u) => {
                    attachments::push_unique_upload_token(
                        tokens,
                        zeroize::Zeroizing::new(*u.token()),
                    );
                    attachments::push_unique_delete_key(keys, zeroize::Zeroizing::new(*u.key()));
                }
                attachments::ServerDeleteKind::CancelUploadToken(u)
                | attachments::ServerDeleteKind::CancelUploadTokenIfIncomplete(u) => {
                    attachments::push_unique_upload_token(
                        tokens,
                        zeroize::Zeroizing::new(*u.token()),
                    );
                }
                attachments::ServerDeleteKind::DeleteCompleted(k)
                | attachments::ServerDeleteKind::DeleteCompletedIfIncomplete(k) => {
                    attachments::push_unique_delete_key(keys, k.clone());
                }
                attachments::ServerDeleteKind::ForgetOnly
                | attachments::ServerDeleteKind::RecheckPendingCredentials { .. }
                | attachments::ServerDeleteKind::DropLocalOnly { .. } => {}
            }
            for tok in &job.fallback_upload_tokens {
                attachments::push_unique_upload_token(tokens, tok.clone());
            }
            for k in &job.fallback_delete_keys {
                attachments::push_unique_delete_key(keys, k.clone());
            }
        }
        for snap in self
            .in_flight_pending_server_deletes
            .borrow()
            .values()
            .filter(|s| s.id == *id)
        {
            for tok in &snap.tokens {
                attachments::push_unique_upload_token(tokens, tok.clone());
            }
            for k in &snap.keys {
                attachments::push_unique_delete_key(keys, k.clone());
            }
        }
        if let Some(snap) = self.in_flight_detached_server_deletes.borrow().get(id) {
            for tok in &snap.tokens {
                attachments::push_unique_upload_token(tokens, tok.clone());
            }
            for k in &snap.keys {
                attachments::push_unique_delete_key(keys, k.clone());
            }
        }
    }
}

/// Clear any matching peerless durable tag-25 row (`d.peer.len() != 32`) for `id` strictly AFTER
/// relay confirmation (`R47-P2-3`, `R49-P2-1`, `R49-P3-3`, `R53-P2-11`), preserving Invariants A &
/// B (`Engine::inner` acquired strictly after the network RPC completes with no higher locks held).
/// When `only_conditional` is `false` (confirmed relay deletion / 404), also atomically records
/// `deleted_attachments` on every surviving live/isolated contact that still holds a matching
/// outbox row for `id` so no surviving peer can dispatch the deleted pointer after `active_deletes`
/// releases. Returns `false` if vault reads or `save_state()` failed while live so callers enqueue
/// a local-only retry without firing another relay RPC.
#[cfg(all(test, not(target_arch = "wasm32")))]
async fn clear_peerless_durable_delete<V: VaultStore>(
    inner_handle: &Rc<Mutex<Option<Inner<V>>>>,
    live: &LiveToken,
    id: &[u8; 16],
    only_conditional: bool,
) -> bool {
    clear_peerless_durable_delete_with_rt(inner_handle, live, None, id, only_conditional).await
}

async fn clear_peerless_durable_delete_with_rt<V: VaultStore>(
    inner_handle: &Rc<Mutex<Option<Inner<V>>>>,
    live: &LiveToken,
    peerless_rt: Option<&PeerlessDeleteRuntime>,
    id: &[u8; 16],
    only_conditional: bool,
) -> bool {
    let mut guard = inner_handle.lock().await;
    if live.shutting_down.get() {
        *guard = None;
        return true;
    }
    if !live.is_live() {
        return true;
    }
    let Some(inner) = guard.as_mut() else {
        return true;
    };
    // R51-P2-1 + R57-P2-9: Never wipe conditional peerless rows when ANY surviving tag-25 row OR
    // any in-memory delete queue (`pending_server_deletes`, `in_flight_pending_server_deletes`,
    // `detached_server_deletes`) expresses unconditional delete intent for `id`.
    if only_conditional
        && (inner
            .state
            .pending_attachment_deletes
            .iter()
            .any(|d| !d.forget_only && d.id.as_slice() == id.as_slice() && !d.only_if_incomplete)
            || peerless_rt.is_some_and(|rt| rt.has_in_memory_unconditional_delete(id)))
    {
        return true;
    }
    let (matched_live, matched_iso) = if !only_conditional {
        match inner
            .find_surviving_outbox_contacts_for_attachment(id)
            .await
        {
            Ok(found) => {
                // R57-P3-1: Recheck teardown / vault-generation liveness right after the await
                // before mutating `inner` or calling `save_state()`.
                if live.shutting_down.get() {
                    *guard = None;
                    return true;
                }
                if !live.is_live() {
                    return true;
                }
                found
            }
            Err(_) => {
                if live.shutting_down.get() {
                    *guard = None;
                    return true;
                }
                return !live.is_live();
            }
        }
    } else {
        (Vec::new(), Vec::new())
    };
    let matches = |d: &crate::vault::PendingAttachmentDelete| {
        !d.forget_only
            && d.id.as_slice() == id.as_slice()
            && d.peer.len() != 32
            && (!only_conditional || d.only_if_incomplete)
    };
    let has_matching_pending = inner.state.pending_attachment_deletes.iter().any(matches);
    if !has_matching_pending && matched_live.is_empty() && matched_iso.is_empty() {
        return true;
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
        // R55-P2-8: Use defensive tombstoning so peerless cross-peer writes never shorten an
        // existing tombstone expiry or downgrade an unexpirable (`expires == 0`) tombstone.
        for &(ci, exp) in &matched_live {
            changed |= inner.contacts[ci].record_deleted_attachment_defensive(id, exp, server_now);
        }
        for &(ii, exp) in &matched_iso {
            changed |= contact::record_deleted_attachment_defensive_in_state(
                &mut inner.isolated_contacts[ii],
                id,
                exp,
                server_now,
            );
        }
    }
    let saved_ok = if changed && inner.save_state().await.is_err() {
        inner.state.pending_attachment_deletes = saved;
        for (ci, prev) in saved_live_deleted {
            inner.contacts[ci].state.deleted_attachments = prev;
        }
        for (ii, prev) in saved_iso_deleted {
            inner.isolated_contacts[ii].deleted_attachments = prev;
        }
        false
    } else {
        true
    };
    if live.shutting_down.get() {
        *guard = None;
        return true;
    }
    saved_ok || !live.is_live()
}

/// Clear matching peerless durable tag-25 rows for `id`, record confirmed deletion for surviving
/// contacts with matching outbox rows (`R53-P2-11`), upgrade any queued same-ID
/// `pending_server_deletes` (`R53-P2-14`), prune dead sibling upload cards from `ui.uploads`
/// (`R55-P2-6`), and if `save_state()` fails transiently while still live, enqueue a peerless
/// `DropLocalOnly` retry so `sync()` Loop 1 settles locally without Loop 2 firing a redundant
/// relay RPC (`R49-P3-3`).
async fn clear_or_enqueue_peerless_drop_local<V: VaultStore>(
    ui: &Ui,
    inner_handle: &Rc<Mutex<Option<Inner<V>>>>,
    live: &LiveToken,
    peerless_rt: &PeerlessDeleteRuntime,
    server: &str,
    id: [u8; 16],
    only_conditional: bool,
) {
    if !only_conditional && live.is_live() {
        runtime::record_confirmed_deleted_in(
            &peerless_rt.confirmed_deleted_ids,
            &peerless_rt.cancelled,
            &peerless_rt.paused_for_sign_in,
            &peerless_rt.server_completed,
            &peerless_rt.pending_server_deletes,
            id,
        );
        ui.uploads
            .update(|uploads| uploads.retain(|u| u.id != id || u.waiting_history_index.is_some()));
    }
    if !clear_peerless_durable_delete_with_rt(
        inner_handle,
        live,
        Some(peerless_rt),
        &id,
        only_conditional,
    )
    .await
        && live.is_live()
    {
        let mut job = attachments::ServerDeleteJob::for_drop_local_only(
            server.to_string(),
            id,
            None,
            attachments::DeleteJobTarget::Orphan,
            if only_conditional {
                attachments::DurableClearScope::ConditionalOnly
            } else {
                attachments::DurableClearScope::All
            },
            false,
            !only_conditional,
            false,
        );
        if peerless_rt.confirmed_deleted_ids.borrow().contains(&id) {
            runtime::upgrade_job_for_confirmed_deleted(&mut job);
        }
        runtime::insert_pending_server_delete_into(
            &peerless_rt.pending_server_deletes,
            [0u8; 32],
            job,
        );
    }
}

/// Prune relay-refused (`ErrorKind::Protocol`) credentials from matching peerless durable tag-25
/// rows (`d.peer.len() != 32`) for `id` strictly AFTER relay calls complete (`R47-P2-3`,
/// `R48-P2-9`, `R48-P2-10`, `R49-P2-1`), optionally staging surviving transient-error fallback
/// credentials, scoping strictly to `d.only_if_incomplete == true` rows when `only_conditional`
/// is `true`, and preserving the row when `remove_if_empty` is `false`.
#[allow(clippy::too_many_arguments)]
async fn prune_peerless_durable_delete_credentials<V: VaultStore>(
    inner_handle: &Rc<Mutex<Option<Inner<V>>>>,
    live: &LiveToken,
    id: &[u8; 16],
    rejected_keys: &[zeroize::Zeroizing<[u8; session::attachment::KEY_LENGTH]>],
    rejected_tokens: &[zeroize::Zeroizing<[u8; session::attachment::TOKEN_LENGTH]>],
    preserve_keys: &[zeroize::Zeroizing<[u8; session::attachment::KEY_LENGTH]>],
    preserve_tokens: &[zeroize::Zeroizing<[u8; session::attachment::TOKEN_LENGTH]>],
    remove_if_empty: bool,
    only_conditional: bool,
) -> bool {
    if !remove_if_empty
        && rejected_keys.is_empty()
        && rejected_tokens.is_empty()
        && preserve_keys.is_empty()
        && preserve_tokens.is_empty()
    {
        return true;
    }
    let mut guard = inner_handle.lock().await;
    if live.shutting_down.get() {
        *guard = None;
        return true;
    }
    if !live.is_live() {
        return true;
    }
    let Some(inner) = guard.as_mut() else {
        return true;
    };
    let saved = inner.state.pending_attachment_deletes.clone();
    let changed = inner.prune_pending_attachment_delete_rows(
        None,
        id,
        rejected_keys,
        rejected_tokens,
        preserve_keys,
        preserve_tokens,
        remove_if_empty,
        only_conditional,
    );
    let saved_ok = if changed && inner.save_state().await.is_err() {
        inner.state.pending_attachment_deletes = saved;
        false
    } else {
        true
    };
    if live.shutting_down.get() {
        *guard = None;
        return true;
    }
    saved_ok || !live.is_live()
}

type PeerlessHarvestedCreds = (
    bool,
    Vec<zeroize::Zeroizing<[u8; 32]>>,
    Vec<zeroize::Zeroizing<[u8; session::attachment::TOKEN_LENGTH]>>,
    bool,
);

/// Inspect `AppState.pending_attachment_deletes` and all participating live/isolated peers for
/// `id`, releasing `inner_handle` strictly before returning (Invariant A, `R52-P2-1`). Returns
/// `(has_unconditional, harvested_keys, harvested_tokens, read_err)`.
async fn harvest_peerless_delete_state<V: VaultStore>(
    inner_handle: &Rc<Mutex<Option<Inner<V>>>>,
    live: &LiveToken,
    peerless_rt: &PeerlessDeleteRuntime,
    id: &[u8; 16],
    harvest_vaults: bool,
) -> PeerlessHarvestedCreds {
    let mut guard = inner_handle.lock().await;
    if live.shutting_down.get() {
        *guard = None;
        return (false, Vec::new(), Vec::new(), false);
    }
    if !live.is_live() {
        return (false, Vec::new(), Vec::new(), false);
    }
    let Some(inner) = guard.as_ref() else {
        return (false, Vec::new(), Vec::new(), false);
    };
    let mut has_unconditional = peerless_rt.has_in_memory_unconditional_delete(id);
    let mut keys = Vec::new();
    let mut tokens = Vec::new();
    if harvest_vaults {
        peerless_rt.harvest_in_memory_creds(id, &mut keys, &mut tokens);
    }
    let mut read_err = false;
    let mut harvest_peers: Vec<(PublicKey, Option<u64>)> = Vec::new();
    for d in inner
        .state
        .pending_attachment_deletes
        .iter()
        .filter(|d| !d.forget_only && d.id.as_slice() == id.as_slice())
    {
        if !d.only_if_incomplete {
            has_unconditional = true;
        }
        if !harvest_vaults {
            continue;
        }
        if let Some(k) = attachments::copy_zeroizing_array::<32>(&d.key) {
            attachments::push_unique_delete_key(&mut keys, k);
        }
        for ek in &d.extra_keys {
            if let Some(k) = attachments::copy_zeroizing_array::<32>(ek) {
                attachments::push_unique_delete_key(&mut keys, k);
            }
        }
        for raw_tok in std::iter::once(&d.upload_token).chain(d.extra_upload_tokens.iter()) {
            if let Some(tok) =
                attachments::copy_zeroizing_array::<{ session::attachment::TOKEN_LENGTH }>(raw_tok)
            {
                attachments::push_unique_upload_token(&mut tokens, tok);
            }
        }
        if let Ok(d_peer) = PublicKey::try_from(d.peer.as_slice()) {
            let matches_live = inner.contacts.iter().any(|c| {
                c.peer == d_peer
                    && (d.conversation_gen == 0 || c.state.conversation_gen == d.conversation_gen)
            });
            let matches_iso = !matches_live
                && inner.isolated_contacts.iter().any(|iso| {
                    iso.peer.as_slice() == d_peer.as_slice()
                        && (d.conversation_gen == 0 || iso.conversation_gen == d.conversation_gen)
                });
            if matches_live || matches_iso {
                if let Some(existing) = harvest_peers.iter_mut().find(|(hp, _)| *hp == d_peer) {
                    existing.1 = existing.1.or(d.history_index);
                } else {
                    harvest_peers.push((d_peer, d.history_index));
                }
            }
        }
    }
    if harvest_vaults {
        for (hp, hp_hint) in harvest_peers {
            match inner.vault.upload(&hp, id).await {
                Ok(Some(pending)) if pending.has_started_state() => {
                    if let Some(tok) = attachments::copy_zeroizing_array::<
                        { session::attachment::TOKEN_LENGTH },
                    >(&pending.token)
                    {
                        attachments::push_unique_upload_token(&mut tokens, tok);
                    }
                    if let Some(k) = attachments::copy_zeroizing_array::<32>(&pending.key) {
                        attachments::push_unique_delete_key(&mut keys, k);
                    }
                }
                Ok(_) | Err(crate::vault::Error::Corrupt(_)) => {}
                Err(_) => {
                    read_err = true;
                }
            }
            match inner.find_all_attachment_entries(&hp, hp_hint, id).await {
                Ok(entries) => {
                    for (_, entry) in entries {
                        let entry = crate::vault::ZeroizingHistoryEntry::new(entry);
                        if let Some(Kind::Attachment(ptr)) = entry
                            .as_ref()
                            .and_then(|e| e.content.as_ref())
                            .and_then(|c| c.kind.as_ref())
                            && let Some(k) = attachments::copy_zeroizing_array::<32>(&ptr.key)
                        {
                            attachments::push_unique_delete_key(&mut keys, k);
                        }
                    }
                }
                Err(crate::vault::Error::Corrupt(_)) => {}
                Err(_) => {
                    read_err = true;
                }
            }
            let tracked_cp = inner
                .vault
                .tracked_upload_checkpoints(Some(&hp))
                .into_iter()
                .find(|cp| cp.id.as_slice() == id.as_slice());
            match inner
                .harvest_unsealed_outgoing_delete_keys(&hp, id, hp_hint, tracked_cp.as_ref())
                .await
            {
                Ok(found) => {
                    for item in found {
                        attachments::push_unique_delete_key(&mut keys, item.key);
                    }
                }
                Err(_) => {
                    read_err = true;
                }
            }
        }
    }
    if live.shutting_down.get() {
        *guard = None;
    }
    (has_unconditional, keys, tokens, read_err)
}

/// Execute a deleted chat's server attachment cancellations/deletions outside `Engine::inner`,
/// coordinating per-ID ownership via `active_deletes` (`R48-P3-1`), falling back to every distinct
/// 16-byte upload token AND 32-byte delete key on `ErrorKind::Protocol` refusals (`R40-P2-4`,
/// `R41-P2-9`, `R42-P2-11`, `R43-P2-3`, `R43-P2-11`, `R52-P2-1`), clearing/pruning peerless
/// durable tag-25 rows strictly after relay confirmation or fallback errors (enqueueing peerless
/// `DropLocalOnly` on local save errors, `R47-P2-3`, `R48-P2-10`, `R49-P2-1`, `R49-P3-3`), and
/// enqueuing transient relay/network failures into peerless `detached_server_deletes` so
/// `Engine::sync()` retries them while the tab remains open without retaining any peer identity or
/// filename (`R37-P2-6`).
#[cfg(all(test, not(target_arch = "wasm32")))]
#[allow(clippy::too_many_arguments)]
async fn run_deleted_peer_server_deletes<V: VaultStore>(
    ui: Ui,
    live: LiveToken,
    inner_handle: Rc<Mutex<Option<Inner<V>>>>,
    detached: Rc<RefCell<HashMap<[u8; 16], attachments::DetachedServerDelete>>>,
    peerless_rt: PeerlessDeleteRuntime,
    active_deletes: Rc<RefCell<HashSet<[u8; 16]>>>,
    server: String,
    unfinished: Vec<UnfinishedPeerDelete>,
    completed_deletes: Vec<CompletedPeerDelete>,
) {
    run_deleted_peer_server_deletes_with_refused(
        ui,
        live,
        inner_handle,
        detached,
        peerless_rt,
        active_deletes,
        server,
        unfinished,
        completed_deletes,
        HashMap::new(),
        HashMap::new(),
    )
    .await;
}

#[allow(clippy::too_many_arguments)]
async fn run_deleted_peer_server_deletes_with_refused<V: VaultStore>(
    ui: Ui,
    live: LiveToken,
    inner_handle: Rc<Mutex<Option<Inner<V>>>>,
    detached: Rc<RefCell<HashMap<[u8; 16], attachments::DetachedServerDelete>>>,
    peerless_rt: PeerlessDeleteRuntime,
    active_deletes: Rc<RefCell<HashSet<[u8; 16]>>>,
    server: String,
    unfinished: Vec<UnfinishedPeerDelete>,
    completed_deletes: Vec<CompletedPeerDelete>,
    pre_rejected_keys_by_id: HashMap<
        [u8; 16],
        Vec<zeroize::Zeroizing<[u8; session::attachment::KEY_LENGTH]>>,
    >,
    pre_rejected_tokens_by_id: HashMap<
        [u8; 16],
        Vec<zeroize::Zeroizing<[u8; session::attachment::TOKEN_LENGTH]>>,
    >,
) {
    let attachments = Fetch::client(&server);
    for (
        name,
        upload,
        mut only_if_incomplete,
        key_valid,
        fallback_delete_keys,
        fallback_upload_tokens,
    ) in unfinished
    {
        if !live.is_live() {
            return;
        }
        let id = *upload.id();
        let mut seed_rejected_keys = pre_rejected_keys_by_id
            .get(&id)
            .cloned()
            .unwrap_or_default();
        let mut seed_rejected_tokens = pre_rejected_tokens_by_id
            .get(&id)
            .cloned()
            .unwrap_or_default();
        if let Some((live_rk, live_rt)) = peerless_rt.refused_delete_creds.borrow().get(&id) {
            for k in live_rk {
                attachments::push_unique_delete_key(&mut seed_rejected_keys, k.clone());
            }
            for tok in live_rt {
                attachments::push_unique_upload_token(&mut seed_rejected_tokens, tok.clone());
            }
        }
        // R55-P2-6: Short-circuit already-confirmed deletions locally without firing redundant
        // relay RPCs or logging spurious offline errors.
        if peerless_rt.confirmed_deleted_ids.borrow().contains(&id) {
            clear_or_enqueue_peerless_drop_local(
                &ui,
                &inner_handle,
                &live,
                &peerless_rt,
                &server,
                id,
                false,
            )
            .await;
            continue;
        }
        // R48-P3-1: Acquire the shared per-ID server-delete reservation so `sync()` Loop 2 and
        // `run_deleted_peer_server_deletes` never fire simultaneous relay RPCs for the same ID.
        if !active_deletes.borrow_mut().insert(id) {
            let kind = match (only_if_incomplete, key_valid) {
                (true, true) => {
                    attachments::DetachedServerDeleteKind::CancelUploadIfIncomplete(upload)
                }
                (true, false) => {
                    attachments::DetachedServerDeleteKind::CancelUploadTokenIfIncomplete(upload)
                }
                (false, true) => attachments::DetachedServerDeleteKind::CancelUpload(upload),
                (false, false) => attachments::DetachedServerDeleteKind::CancelUploadToken(upload),
            };
            runtime::insert_detached_server_delete_into(
                &detached,
                attachments::DetachedServerDelete {
                    server: server.clone(),
                    id,
                    kind,
                    fallback_delete_keys,
                    fallback_upload_tokens,
                    pre_rejected_keys: seed_rejected_keys,
                    pre_rejected_upload_tokens: seed_rejected_tokens,
                },
            );
            continue;
        }
        let _del_guard = scopeguard::guard((id, active_deletes.clone()), |(id, active)| {
            active.borrow_mut().remove(&id);
        });
        // R52-P2-1: Before running a conditional delete, upgrade to unconditional whenever ANY
        // surviving tag-25 row for `id` carries unconditional delete intent.
        if only_if_incomplete {
            let (has_uncond, _, _, _) =
                harvest_peerless_delete_state(&inner_handle, &live, &peerless_rt, &id, false).await;
            if !live.is_live() {
                return;
            }
            if peerless_rt.confirmed_deleted_ids.borrow().contains(&id) {
                clear_or_enqueue_peerless_drop_local(
                    &ui,
                    &inner_handle,
                    &live,
                    &peerless_rt,
                    &server,
                    id,
                    false,
                )
                .await;
                continue;
            }
            if has_uncond {
                only_if_incomplete = false;
            }
        }
        // R70-P2-2: Re-merge live `refused_delete_creds` after any `harvest_peerless_delete_state`
        // `.await` and skip the primary RPC immediately if `upload.token()` was already
        // permanently `Protocol`-refused in this vault session.
        if let Some((live_rk, live_rt)) = peerless_rt.refused_delete_creds.borrow().get(&id) {
            for k in live_rk {
                attachments::push_unique_delete_key(&mut seed_rejected_keys, k.clone());
            }
            for tok in live_rt {
                attachments::push_unique_upload_token(&mut seed_rejected_tokens, tok.clone());
            }
        }
        enum PeerlessUnfinishedPrimary {
            Ok(bool),
            NotFound,
            ProtocolRefused(String),
            OtherErr(session::Error),
        }
        let primary_outcome = if seed_rejected_tokens
            .iter()
            .any(|t| t.as_slice() == upload.token().as_slice())
        {
            PeerlessUnfinishedPrimary::ProtocolRefused(
                "delete credential was previously refused by the server".into(),
            )
        } else {
            let res = if only_if_incomplete {
                upload.cancel_if_incomplete(&attachments).await
            } else {
                upload.cancel(&attachments).await.map(|()| true)
            };
            match res {
                Ok(deleted_on_server) => PeerlessUnfinishedPrimary::Ok(deleted_on_server),
                Err(e) if e.kind() == ErrorKind::NotFound => PeerlessUnfinishedPrimary::NotFound,
                Err(e) if e.is_server_refusal() && e.kind() == ErrorKind::Protocol => {
                    PeerlessUnfinishedPrimary::ProtocolRefused(describe(&e))
                }
                Err(e) => PeerlessUnfinishedPrimary::OtherErr(e),
            }
        };
        match primary_outcome {
            PeerlessUnfinishedPrimary::Ok(deleted_on_server) => {
                if deleted_on_server || only_if_incomplete {
                    clear_or_enqueue_peerless_drop_local(
                        &ui,
                        &inner_handle,
                        &live,
                        &peerless_rt,
                        &server,
                        id,
                        !deleted_on_server,
                    )
                    .await;
                }
            }
            PeerlessUnfinishedPrimary::NotFound => {
                clear_or_enqueue_peerless_drop_local(
                    &ui,
                    &inner_handle,
                    &live,
                    &peerless_rt,
                    &server,
                    id,
                    false,
                )
                .await;
            }
            PeerlessUnfinishedPrimary::ProtocolRefused(err_msg) => {
                // R40-P2-4 + R41-P2-9 + R42-P2-11 + R43-P2-11 + R52-P2-1: Harvest untried tokens
                // and keys from surviving tag-25 rows and participating live/isolated peers
                // (upgrading `only_if_incomplete` if any row is unconditional), then try every
                // distinct upload token before every distinct delete key.
                let (has_uncond, harvested_keys, harvested_tokens, harvest_read_err) =
                    harvest_peerless_delete_state(&inner_handle, &live, &peerless_rt, &id, true)
                        .await;
                if !live.is_live() {
                    return;
                }
                if peerless_rt.confirmed_deleted_ids.borrow().contains(&id) {
                    clear_or_enqueue_peerless_drop_local(
                        &ui,
                        &inner_handle,
                        &live,
                        &peerless_rt,
                        &server,
                        id,
                        false,
                    )
                    .await;
                    continue;
                }
                if has_uncond {
                    only_if_incomplete = false;
                }
                let mut rejected_tokens = seed_rejected_tokens;
                attachments::push_unique_upload_token(
                    &mut rejected_tokens,
                    zeroize::Zeroizing::new(*upload.token()),
                );
                let mut rejected_keys = seed_rejected_keys;
                let mut tokens: Vec<zeroize::Zeroizing<[u8; session::attachment::TOKEN_LENGTH]>> =
                    Vec::new();
                for tok in fallback_upload_tokens.into_iter().chain(harvested_tokens) {
                    if !rejected_tokens
                        .iter()
                        .any(|r| r.as_slice() == tok.as_slice())
                    {
                        attachments::push_unique_upload_token(&mut tokens, tok);
                    }
                }
                let mut keys: Vec<zeroize::Zeroizing<[u8; 32]>> = Vec::new();
                for k in fallback_delete_keys.into_iter().chain(harvested_keys) {
                    if !rejected_keys.iter().any(|r| r.as_slice() == k.as_slice()) {
                        attachments::push_unique_delete_key(&mut keys, k);
                    }
                }
                if key_valid
                    && !rejected_keys
                        .iter()
                        .any(|r| r.as_slice() == upload.key().as_slice())
                {
                    attachments::push_unique_delete_key(
                        &mut keys,
                        zeroize::Zeroizing::new(*upload.key()),
                    );
                }
                let mut settled = false;
                for tidx in 0..tokens.len() {
                    if !live.is_live() {
                        return;
                    }
                    let tok = &tokens[tidx];
                    let tok_upload = attachments::upload_for_cancel_token(id, tok.clone());
                    let tok_res = if only_if_incomplete {
                        tok_upload.cancel_if_incomplete(&attachments).await
                    } else {
                        tok_upload.cancel(&attachments).await.map(|()| true)
                    };
                    match tok_res {
                        Ok(deleted_on_server) => {
                            if deleted_on_server || only_if_incomplete {
                                clear_or_enqueue_peerless_drop_local(
                                    &ui,
                                    &inner_handle,
                                    &live,
                                    &peerless_rt,
                                    &server,
                                    id,
                                    !deleted_on_server,
                                )
                                .await;
                            }
                            settled = true;
                            break;
                        }
                        Err(del_err) if del_err.kind() == ErrorKind::NotFound => {
                            clear_or_enqueue_peerless_drop_local(
                                &ui,
                                &inner_handle,
                                &live,
                                &peerless_rt,
                                &server,
                                id,
                                false,
                            )
                            .await;
                            settled = true;
                            break;
                        }
                        Err(del_err)
                            if del_err.is_server_refusal()
                                && del_err.kind() == ErrorKind::Protocol =>
                        {
                            attachments::push_unique_upload_token(
                                &mut rejected_tokens,
                                tok.clone(),
                            );
                            continue;
                        }
                        Err(del_err) => {
                            if live.is_live() {
                                prune_peerless_durable_delete_credentials(
                                    &inner_handle,
                                    &live,
                                    &id,
                                    &rejected_keys,
                                    &rejected_tokens,
                                    &keys,
                                    &tokens[tidx..],
                                    false,
                                    only_if_incomplete,
                                )
                                .await;
                                ui.log(format!(
                                    "the server keeps what it has of {name} until it expires: {}",
                                    describe(&del_err)
                                ));
                                let kind = if only_if_incomplete {
                                    attachments::DetachedServerDeleteKind::CancelUploadTokenIfIncomplete(
                                        tok_upload,
                                    )
                                } else {
                                    attachments::DetachedServerDeleteKind::CancelUploadToken(
                                        tok_upload,
                                    )
                                };
                                runtime::insert_detached_server_delete_into(
                                    &detached,
                                    attachments::DetachedServerDelete {
                                        server: server.clone(),
                                        id,
                                        kind,
                                        fallback_delete_keys: keys.clone(),
                                        fallback_upload_tokens: tokens[tidx + 1..].to_vec(),
                                        pre_rejected_keys: rejected_keys.clone(),
                                        pre_rejected_upload_tokens: rejected_tokens.clone(),
                                    },
                                );
                            }
                            settled = true;
                            break;
                        }
                    }
                }
                if !settled {
                    for idx in 0..keys.len() {
                        if !live.is_live() {
                            return;
                        }
                        let key = &keys[idx];
                        let del_res = if only_if_incomplete {
                            attachment::delete_if_incomplete(&attachments, &id, key).await
                        } else {
                            attachment::delete(&attachments, &id, key)
                                .await
                                .map(|()| true)
                        };
                        match del_res {
                            Ok(deleted_on_server) => {
                                if deleted_on_server || only_if_incomplete {
                                    clear_or_enqueue_peerless_drop_local(
                                        &ui,
                                        &inner_handle,
                                        &live,
                                        &peerless_rt,
                                        &server,
                                        id,
                                        !deleted_on_server,
                                    )
                                    .await;
                                }
                                settled = true;
                                break;
                            }
                            Err(del_err) if del_err.kind() == ErrorKind::NotFound => {
                                clear_or_enqueue_peerless_drop_local(
                                    &ui,
                                    &inner_handle,
                                    &live,
                                    &peerless_rt,
                                    &server,
                                    id,
                                    false,
                                )
                                .await;
                                settled = true;
                                break;
                            }
                            Err(del_err)
                                if del_err.is_server_refusal()
                                    && del_err.kind() == ErrorKind::Protocol =>
                            {
                                attachments::push_unique_delete_key(
                                    &mut rejected_keys,
                                    key.clone(),
                                );
                                continue;
                            }
                            Err(del_err) => {
                                if live.is_live() {
                                    prune_peerless_durable_delete_credentials(
                                        &inner_handle,
                                        &live,
                                        &id,
                                        &rejected_keys,
                                        &rejected_tokens,
                                        &keys[idx..],
                                        &[],
                                        false,
                                        only_if_incomplete,
                                    )
                                    .await;
                                    ui.log(format!(
                                        "the server keeps what it has of {name} until it expires: {}",
                                        describe(&del_err)
                                    ));
                                    let kind = if only_if_incomplete {
                                        attachments::DetachedServerDeleteKind::DeleteCompletedIfIncomplete(
                                            key.clone(),
                                        )
                                    } else {
                                        attachments::DetachedServerDeleteKind::DeleteCompleted(
                                            key.clone(),
                                        )
                                    };
                                    let remaining_fallbacks = keys[idx + 1..].to_vec();
                                    runtime::insert_detached_server_delete_into(
                                        &detached,
                                        attachments::DetachedServerDelete {
                                            server: server.clone(),
                                            id,
                                            kind,
                                            fallback_delete_keys: remaining_fallbacks,
                                            fallback_upload_tokens: Vec::new(),
                                            pre_rejected_keys: rejected_keys.clone(),
                                            pre_rejected_upload_tokens: rejected_tokens.clone(),
                                        },
                                    );
                                }
                                settled = true;
                                break;
                            }
                        }
                    }
                }
                if live.is_live() {
                    runtime::record_refused_delete_creds_in(
                        &peerless_rt.refused_delete_creds,
                        id,
                        &rejected_keys,
                        &rejected_tokens,
                    );
                }
                if !settled && live.is_live() {
                    let prune_ok = prune_peerless_durable_delete_credentials(
                        &inner_handle,
                        &live,
                        &id,
                        &rejected_keys,
                        &rejected_tokens,
                        &[],
                        &[],
                        !harvest_read_err,
                        only_if_incomplete,
                    )
                    .await;
                    if (harvest_read_err || !prune_ok) && live.is_live() {
                        // R67-P1-7 + R67-P1-8: Keep a `HarvestRecheck` detached retry carrying
                        // `pre_rejected_*` so Loop 3 retries harvesting or durable tag-25 pruning
                        // without resending refused credentials.
                        runtime::insert_detached_server_delete_into(
                            &detached,
                            attachments::DetachedServerDelete {
                                server: server.clone(),
                                id,
                                kind: attachments::DetachedServerDeleteKind::HarvestRecheck {
                                    only_if_incomplete,
                                },
                                fallback_delete_keys: Vec::new(),
                                fallback_upload_tokens: Vec::new(),
                                pre_rejected_keys: rejected_keys,
                                pre_rejected_upload_tokens: rejected_tokens,
                            },
                        );
                    }
                    ui.log(format!(
                        "the server keeps what it has of {name} until it expires: {err_msg}"
                    ));
                }
            }
            PeerlessUnfinishedPrimary::OtherErr(e) => {
                if live.is_live() {
                    ui.log(format!(
                        "the server keeps what it has of {name} until it expires: {}",
                        describe(&e)
                    ));
                    let kind = match (only_if_incomplete, key_valid) {
                        (true, true) => {
                            attachments::DetachedServerDeleteKind::CancelUploadIfIncomplete(upload)
                        }
                        (true, false) => {
                            attachments::DetachedServerDeleteKind::CancelUploadTokenIfIncomplete(
                                upload,
                            )
                        }
                        (false, true) => {
                            attachments::DetachedServerDeleteKind::CancelUpload(upload)
                        }
                        (false, false) => {
                            attachments::DetachedServerDeleteKind::CancelUploadToken(upload)
                        }
                    };
                    runtime::insert_detached_server_delete_into(
                        &detached,
                        attachments::DetachedServerDelete {
                            server: server.clone(),
                            id,
                            kind,
                            fallback_delete_keys,
                            fallback_upload_tokens,
                            pre_rejected_keys: seed_rejected_keys,
                            pre_rejected_upload_tokens: seed_rejected_tokens,
                        },
                    );
                }
            }
        }
    }
    for (name, id, key, mut only_if_incomplete, fallback_delete_keys, fallback_upload_tokens) in
        completed_deletes
    {
        if !live.is_live() {
            return;
        }
        let mut seed_rejected_keys = pre_rejected_keys_by_id
            .get(&id)
            .cloned()
            .unwrap_or_default();
        let mut seed_rejected_tokens = pre_rejected_tokens_by_id
            .get(&id)
            .cloned()
            .unwrap_or_default();
        if let Some((live_rk, live_rt)) = peerless_rt.refused_delete_creds.borrow().get(&id) {
            for k in live_rk {
                attachments::push_unique_delete_key(&mut seed_rejected_keys, k.clone());
            }
            for tok in live_rt {
                attachments::push_unique_upload_token(&mut seed_rejected_tokens, tok.clone());
            }
        }
        // R55-P2-6: Short-circuit already-confirmed deletions locally without firing redundant
        // relay RPCs or logging spurious offline errors.
        if peerless_rt.confirmed_deleted_ids.borrow().contains(&id) {
            clear_or_enqueue_peerless_drop_local(
                &ui,
                &inner_handle,
                &live,
                &peerless_rt,
                &server,
                id,
                false,
            )
            .await;
            continue;
        }
        // R48-P3-1: Reserve `id` in `active_deletes` before running relay delete RPCs.
        if !active_deletes.borrow_mut().insert(id) {
            let kind = if only_if_incomplete {
                attachments::DetachedServerDeleteKind::DeleteCompletedIfIncomplete(key)
            } else {
                attachments::DetachedServerDeleteKind::DeleteCompleted(key)
            };
            runtime::insert_detached_server_delete_into(
                &detached,
                attachments::DetachedServerDelete {
                    server: server.clone(),
                    id,
                    kind,
                    fallback_delete_keys,
                    fallback_upload_tokens,
                    pre_rejected_keys: seed_rejected_keys,
                    pre_rejected_upload_tokens: seed_rejected_tokens,
                },
            );
            continue;
        }
        let _del_guard = scopeguard::guard((id, active_deletes.clone()), |(id, active)| {
            active.borrow_mut().remove(&id);
        });
        // R52-P2-1: Upgrade conditional delete to unconditional whenever ANY surviving tag-25 row
        // for `id` carries unconditional delete intent.
        if only_if_incomplete {
            let (has_uncond, _, _, _) =
                harvest_peerless_delete_state(&inner_handle, &live, &peerless_rt, &id, false).await;
            if !live.is_live() {
                return;
            }
            if peerless_rt.confirmed_deleted_ids.borrow().contains(&id) {
                clear_or_enqueue_peerless_drop_local(
                    &ui,
                    &inner_handle,
                    &live,
                    &peerless_rt,
                    &server,
                    id,
                    false,
                )
                .await;
                continue;
            }
            if has_uncond {
                only_if_incomplete = false;
            }
        }
        // R70-P2-2: Re-merge live `refused_delete_creds` after any `harvest_peerless_delete_state`
        // `.await` and skip the primary RPC immediately if `key` was already permanently
        // `Protocol`-refused in this vault session.
        if let Some((live_rk, live_rt)) = peerless_rt.refused_delete_creds.borrow().get(&id) {
            for k in live_rk {
                attachments::push_unique_delete_key(&mut seed_rejected_keys, k.clone());
            }
            for tok in live_rt {
                attachments::push_unique_upload_token(&mut seed_rejected_tokens, tok.clone());
            }
        }
        enum PeerlessCompletedPrimary {
            Ok(bool),
            NotFound,
            ProtocolRefused(String),
            OtherErr(session::Error),
        }
        let primary_outcome = if seed_rejected_keys
            .iter()
            .any(|k| k.as_slice() == key.as_slice())
        {
            PeerlessCompletedPrimary::ProtocolRefused(
                "delete credential was previously refused by the server".into(),
            )
        } else {
            let res = if only_if_incomplete {
                attachment::delete_if_incomplete(&attachments, &id, &key).await
            } else {
                attachment::delete(&attachments, &id, &key)
                    .await
                    .map(|()| true)
            };
            match res {
                Ok(deleted_on_server) => PeerlessCompletedPrimary::Ok(deleted_on_server),
                Err(e) if e.kind() == ErrorKind::NotFound => PeerlessCompletedPrimary::NotFound,
                Err(e) if e.is_server_refusal() && e.kind() == ErrorKind::Protocol => {
                    PeerlessCompletedPrimary::ProtocolRefused(describe(&e))
                }
                Err(e) => PeerlessCompletedPrimary::OtherErr(e),
            }
        };
        match primary_outcome {
            PeerlessCompletedPrimary::Ok(deleted_on_server) => {
                if deleted_on_server || only_if_incomplete {
                    clear_or_enqueue_peerless_drop_local(
                        &ui,
                        &inner_handle,
                        &live,
                        &peerless_rt,
                        &server,
                        id,
                        !deleted_on_server,
                    )
                    .await;
                }
            }
            PeerlessCompletedPrimary::NotFound => {
                clear_or_enqueue_peerless_drop_local(
                    &ui,
                    &inner_handle,
                    &live,
                    &peerless_rt,
                    &server,
                    id,
                    false,
                )
                .await;
            }
            PeerlessCompletedPrimary::ProtocolRefused(err_msg) => {
                let (has_uncond, harvested_keys, harvested_tokens, harvest_read_err) =
                    harvest_peerless_delete_state(&inner_handle, &live, &peerless_rt, &id, true)
                        .await;
                if !live.is_live() {
                    return;
                }
                if peerless_rt.confirmed_deleted_ids.borrow().contains(&id) {
                    clear_or_enqueue_peerless_drop_local(
                        &ui,
                        &inner_handle,
                        &live,
                        &peerless_rt,
                        &server,
                        id,
                        false,
                    )
                    .await;
                    continue;
                }
                if has_uncond {
                    only_if_incomplete = false;
                }
                let mut rejected_keys = seed_rejected_keys;
                attachments::push_unique_delete_key(&mut rejected_keys, key.clone());
                let mut rejected_tokens = seed_rejected_tokens;
                let mut settled = false;
                let mut pooled_tokens: Vec<
                    zeroize::Zeroizing<[u8; session::attachment::TOKEN_LENGTH]>,
                > = Vec::new();
                for tok in fallback_upload_tokens.into_iter().chain(harvested_tokens) {
                    if !rejected_tokens
                        .iter()
                        .any(|r| r.as_slice() == tok.as_slice())
                    {
                        attachments::push_unique_upload_token(&mut pooled_tokens, tok);
                    }
                }
                let mut distinct_fallbacks: Vec<zeroize::Zeroizing<[u8; 32]>> = Vec::new();
                for fb in fallback_delete_keys.into_iter().chain(harvested_keys) {
                    if !rejected_keys.iter().any(|r| r.as_slice() == fb.as_slice()) {
                        attachments::push_unique_delete_key(&mut distinct_fallbacks, fb);
                    }
                }
                for tidx in 0..pooled_tokens.len() {
                    if !live.is_live() {
                        return;
                    }
                    let tok = &pooled_tokens[tidx];
                    let tok_upload = attachments::upload_for_cancel_token(id, tok.clone());
                    let tok_res = if only_if_incomplete {
                        tok_upload.cancel_if_incomplete(&attachments).await
                    } else {
                        tok_upload.cancel(&attachments).await.map(|()| true)
                    };
                    match tok_res {
                        Ok(deleted_on_server) => {
                            if deleted_on_server || only_if_incomplete {
                                clear_or_enqueue_peerless_drop_local(
                                    &ui,
                                    &inner_handle,
                                    &live,
                                    &peerless_rt,
                                    &server,
                                    id,
                                    !deleted_on_server,
                                )
                                .await;
                            }
                            settled = true;
                            break;
                        }
                        Err(fb_err) if fb_err.kind() == ErrorKind::NotFound => {
                            clear_or_enqueue_peerless_drop_local(
                                &ui,
                                &inner_handle,
                                &live,
                                &peerless_rt,
                                &server,
                                id,
                                false,
                            )
                            .await;
                            settled = true;
                            break;
                        }
                        Err(fb_err)
                            if fb_err.is_server_refusal()
                                && fb_err.kind() == ErrorKind::Protocol =>
                        {
                            attachments::push_unique_upload_token(
                                &mut rejected_tokens,
                                tok.clone(),
                            );
                            continue;
                        }
                        Err(fb_err) => {
                            if live.is_live() {
                                prune_peerless_durable_delete_credentials(
                                    &inner_handle,
                                    &live,
                                    &id,
                                    &rejected_keys,
                                    &rejected_tokens,
                                    &distinct_fallbacks,
                                    &pooled_tokens[tidx..],
                                    false,
                                    only_if_incomplete,
                                )
                                .await;
                                ui.log(format!(
                                    "the server keeps what it has of {name} until it expires: {}",
                                    describe(&fb_err)
                                ));
                                let kind = if only_if_incomplete {
                                    attachments::DetachedServerDeleteKind::CancelUploadTokenIfIncomplete(
                                        tok_upload,
                                    )
                                } else {
                                    attachments::DetachedServerDeleteKind::CancelUploadToken(
                                        tok_upload,
                                    )
                                };
                                runtime::insert_detached_server_delete_into(
                                    &detached,
                                    attachments::DetachedServerDelete {
                                        server: server.clone(),
                                        id,
                                        kind,
                                        fallback_delete_keys: distinct_fallbacks.clone(),
                                        fallback_upload_tokens: pooled_tokens[tidx + 1..].to_vec(),
                                        pre_rejected_keys: rejected_keys.clone(),
                                        pre_rejected_upload_tokens: rejected_tokens.clone(),
                                    },
                                );
                            }
                            settled = true;
                            break;
                        }
                    }
                }
                if !settled {
                    for idx in 0..distinct_fallbacks.len() {
                        if !live.is_live() {
                            return;
                        }
                        let fb_key = &distinct_fallbacks[idx];
                        let fb_res = if only_if_incomplete {
                            attachment::delete_if_incomplete(&attachments, &id, fb_key).await
                        } else {
                            attachment::delete(&attachments, &id, fb_key)
                                .await
                                .map(|()| true)
                        };
                        match fb_res {
                            Ok(deleted_on_server) => {
                                if deleted_on_server || only_if_incomplete {
                                    clear_or_enqueue_peerless_drop_local(
                                        &ui,
                                        &inner_handle,
                                        &live,
                                        &peerless_rt,
                                        &server,
                                        id,
                                        !deleted_on_server,
                                    )
                                    .await;
                                }
                                settled = true;
                                break;
                            }
                            Err(fb_err) if fb_err.kind() == ErrorKind::NotFound => {
                                clear_or_enqueue_peerless_drop_local(
                                    &ui,
                                    &inner_handle,
                                    &live,
                                    &peerless_rt,
                                    &server,
                                    id,
                                    false,
                                )
                                .await;
                                settled = true;
                                break;
                            }
                            Err(fb_err)
                                if fb_err.is_server_refusal()
                                    && fb_err.kind() == ErrorKind::Protocol =>
                            {
                                attachments::push_unique_delete_key(
                                    &mut rejected_keys,
                                    fb_key.clone(),
                                );
                                continue;
                            }
                            Err(fb_err) => {
                                if live.is_live() {
                                    prune_peerless_durable_delete_credentials(
                                        &inner_handle,
                                        &live,
                                        &id,
                                        &rejected_keys,
                                        &rejected_tokens,
                                        &distinct_fallbacks[idx..],
                                        &[],
                                        false,
                                        only_if_incomplete,
                                    )
                                    .await;
                                    ui.log(format!(
                                        "the server keeps what it has of {name} until it expires: {}",
                                        describe(&fb_err)
                                    ));
                                    let kind = if only_if_incomplete {
                                        attachments::DetachedServerDeleteKind::DeleteCompletedIfIncomplete(
                                            fb_key.clone(),
                                        )
                                    } else {
                                        attachments::DetachedServerDeleteKind::DeleteCompleted(
                                            fb_key.clone(),
                                        )
                                    };
                                    let remaining_fallbacks =
                                        distinct_fallbacks[idx + 1..].to_vec();
                                    runtime::insert_detached_server_delete_into(
                                        &detached,
                                        attachments::DetachedServerDelete {
                                            server: server.clone(),
                                            id,
                                            kind,
                                            fallback_delete_keys: remaining_fallbacks,
                                            fallback_upload_tokens: Vec::new(),
                                            pre_rejected_keys: rejected_keys.clone(),
                                            pre_rejected_upload_tokens: rejected_tokens.clone(),
                                        },
                                    );
                                }
                                settled = true;
                                break;
                            }
                        }
                    }
                }
                if live.is_live() {
                    runtime::record_refused_delete_creds_in(
                        &peerless_rt.refused_delete_creds,
                        id,
                        &rejected_keys,
                        &rejected_tokens,
                    );
                }
                if !settled && live.is_live() {
                    let prune_ok = prune_peerless_durable_delete_credentials(
                        &inner_handle,
                        &live,
                        &id,
                        &rejected_keys,
                        &rejected_tokens,
                        &[],
                        &[],
                        !harvest_read_err,
                        only_if_incomplete,
                    )
                    .await;
                    if (harvest_read_err || !prune_ok) && live.is_live() {
                        // R67-P1-7 + R67-P1-8: Keep a `HarvestRecheck` detached retry carrying
                        // `pre_rejected_*` so Loop 3 retries harvesting or durable tag-25 pruning
                        // without resending refused credentials.
                        runtime::insert_detached_server_delete_into(
                            &detached,
                            attachments::DetachedServerDelete {
                                server: server.clone(),
                                id,
                                kind: attachments::DetachedServerDeleteKind::HarvestRecheck {
                                    only_if_incomplete,
                                },
                                fallback_delete_keys: Vec::new(),
                                fallback_upload_tokens: Vec::new(),
                                pre_rejected_keys: rejected_keys,
                                pre_rejected_upload_tokens: rejected_tokens,
                            },
                        );
                    }
                    ui.log(format!(
                        "the server keeps what it has of {name} until it expires: {err_msg}"
                    ));
                }
            }
            PeerlessCompletedPrimary::OtherErr(e) => {
                if live.is_live() {
                    ui.log(format!(
                        "the server keeps what it has of {name} until it expires: {}",
                        describe(&e)
                    ));
                    let kind = if only_if_incomplete {
                        attachments::DetachedServerDeleteKind::DeleteCompletedIfIncomplete(key)
                    } else {
                        attachments::DetachedServerDeleteKind::DeleteCompleted(key)
                    };
                    runtime::insert_detached_server_delete_into(
                        &detached,
                        attachments::DetachedServerDelete {
                            server: server.clone(),
                            id,
                            kind,
                            fallback_delete_keys,
                            fallback_upload_tokens,
                            pre_rejected_keys: seed_rejected_keys,
                            pre_rejected_upload_tokens: seed_rejected_tokens,
                        },
                    );
                }
            }
        }
    }
}
