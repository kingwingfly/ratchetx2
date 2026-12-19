//! What the page shows: plain data in signals, which the engine keeps up to date.

#[cfg(target_arch = "wasm32")]
use std::time::Duration;
use std::{
    collections::{HashMap, HashSet},
    fmt,
    sync::Arc,
};

use leptos::prelude::*;
use pq_identity::{AccountId, RootPublicKey};
use session::protocol::{MAX_SAFE_INTEGER, Zeroizing};

use crate::{
    call::bridge::MediaDeviceInfo,
    content::AttachmentPointer,
    preview::Sort,
    theme::{ThemePreference, os_prefers_dark, read_stored_preference},
    util::{now, sanitize_preview_text, short},
};

/// Maximum number of recent entries retained in the UI activity log.
const MAX_ACTIVITY_LOG_ENTRIES: usize = 100;
/// Maximum cumulative UTF-8 bytes retained across all entries in the UI activity log.
const MAX_ACTIVITY_LOG_BYTES: usize = 16 << 10;
/// Maximum Unicode scalar values retained per individual UI activity log entry.
const MAX_ACTIVITY_LOG_ENTRY_CHARS: usize = 240;

/// Why the vault cannot be opened on this page.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UnavailableReason {
    /// Opened over an insecure origin (plain HTTP, non-localhost) where Web Locks are unavailable.
    InsecureContext,
    /// Browser does not expose the Web Locks API needed to prevent concurrent-tab corruption.
    LocksUnavailable,
    /// Browser storage (IndexedDB) could not be opened.
    StorageUnavailable,
    /// Vault header is missing while encrypted records or a rollback anchor survive.
    CorruptVault,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Phase {
    Loading,
    /// No vault in this browser yet.
    Create,
    Locked,
    /// Existing vault has an incompatible schema version (detected pre-KDF) and requires reset.
    IncompatibleVault(u32),
    Unlocked,
    /// Another tab has the vault open.
    Elsewhere,
    /// Storage or Web Locks failed, so whether a vault is here is unknown; the cause and error.
    Unavailable(UnavailableReason, String),
}

/// How the last sync went.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Link {
    Connecting,
    Synced(u64),
    Offline(String),
}

/// This client.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Me {
    pub name: String,
    /// Permanent 64-byte `SLH-DSA-SHA2-256f` root public key (used for invites, QR, safety numbers).
    pub root_pk: RootPublicKey,
    /// Compact 32-byte routing handle derived from `root_pk`.
    pub account_id: AccountId,
    pub server: String,
    /// Active operational signing key delegation certificate sequence number.
    pub cert_seq: u64,
    /// Active delegation certificate issuance timestamp (Unix ms).
    pub cert_issued_at: u64,
    /// Active delegation certificate expiry timestamp (Unix ms).
    pub cert_expires_at: u64,
    /// `true` while an off-thread `slh_signer` rotation or revocation is in progress.
    pub cert_rotating: bool,
}

/// Per-contact security alert displayed as an actionable banner / badge.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub enum SecurityAlert {
    #[default]
    None,
    CertRevoked,
    CertEquivocation,
    ManifestExpired,
    DowngradeDetected,
}

/// What kind of message a chat's sidebar preview represents. Non-text kinds render with a styled
/// UI badge/icon so a sender cannot impersonate media, files, shared contacts, or system notes
/// using plain text.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, prost::Enumeration)]
#[repr(i32)]
pub enum LastMessageKind {
    None = 0,
    Text = 1,
    Image = 2,
    Video = 3,
    Audio = 4,
    File = 5,
    Contact = 6,
    Hello = 7,
    Deleted = 8,
    Evicted = 9,
    Unknown = 10,
    Voice = 11,
    Call = 12,
}

/// Structured preview of the most recent message in a chat, shown in the chat list.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct LastMessage {
    pub kind: LastMessageKind,
    pub outgoing: bool,
    /// Plain text body for `Text`, sanitized filename for media/files, or shared contact label.
    pub text: String,
}

impl fmt::Debug for LastMessage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LastMessage")
            .field("kind", &self.kind)
            .field("outgoing", &self.outgoing)
            .field("text_len", &self.text.len())
            .finish()
    }
}

#[derive(Clone, PartialEq, Eq, Hash)]
pub struct ContactView {
    /// 32-byte routing/storage account identifier derived from `root_pk`.
    pub peer: AccountId,
    /// Permanent 64-byte `SLH-DSA-SHA2-256f` root public key for this peer.
    pub root_pk: RootPublicKey,
    pub conversation_gen: u64,
    pub name: String,
    /// The peer started the chat, and it is not accepted yet.
    pub request: bool,
    /// This client started the chat (or restarted it after peer deletion), and its initial
    /// greeting has not yet reached the server (will retry automatically once connected).
    pub greeting_unsent: bool,
    /// This client transmitted its initial greeting, but delivery has not yet been confirmed
    /// (e.g. connection dropped before receiving the response); retrying automatically.
    pub greeting_uncertain: bool,
    /// This client started the chat (or restarted it after peer deletion), its initial request
    /// reached the server, and the peer has not yet accepted it; outgoing messages stay queued
    /// locally until the peer accepts.
    pub awaiting_acceptance: bool,
    /// The name the peer gave in its greeting.
    pub hello_name: String,
    pub unread: u32,
    pub last_activity: u64,
    /// Structured preview of the most recent message in this chat, if any.
    pub last_message: Option<LastMessage>,
    pub has_active_session: bool,
    /// Highest verified operational delegation certificate sequence observed for this peer.
    pub cert_seq: u64,
    pub alert: SecurityAlert,
}

impl fmt::Debug for ContactView {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ContactView")
            .field("peer", &short(&self.peer))
            .field("conversation_gen", &self.conversation_gen)
            .field("request", &self.request)
            .field("unread", &self.unread)
            .field("has_active_session", &self.has_active_session)
            .field("cert_seq", &self.cert_seq)
            .field("alert", &self.alert)
            .finish_non_exhaustive()
    }
}

impl ContactView {
    /// The name, or the account ID's first bytes for a peer without one yet.
    pub fn label(&self) -> String {
        if self.name.is_empty() {
            short(&self.peer)
        } else {
            self.name.clone()
        }
    }

    /// Whether a critical security alert (equivocation, revocation, or downgrade) is active.
    pub fn has_critical_alert(&self) -> bool {
        matches!(
            self.alert,
            SecurityAlert::CertRevoked
                | SecurityAlert::CertEquivocation
                | SecurityAlert::DowngradeDetected
        )
    }
}

#[derive(Clone, PartialEq)]
pub struct MessageView {
    /// Its entry in the history.
    pub index: u64,
    /// Its place in the chat, its Lamport clock, which both sides show it by; 0 if it has none
    /// yet, as it waits to be pushed.
    pub place: u64,
    pub outgoing: bool,
    pub at: u64,
    pub body: Body,
    pub delivery: Delivery,
}

impl fmt::Debug for MessageView {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MessageView")
            .field("index", &self.index)
            .field("place", &self.place)
            .field("outgoing", &self.outgoing)
            .field("at", &self.at)
            .field("body", &self.body)
            .field("delivery", &self.delivery)
            .finish()
    }
}

/// Rendered message row carrying per-row reactive signals for mutable fields (`delivery` on
/// outgoing messages and `body` on remote attachments) and an `Arc<Body>` payload so structural
/// list updates never deep-clone message text or attachment pointers across all rows.
#[derive(Clone)]
pub struct MessageRow {
    pub index: u64,
    pub place: u64,
    pub outgoing: bool,
    pub at: u64,
    pub body: Arc<Body>,
    pub delivery: Delivery,
    pub delivery_signal: Option<RwSignal<Delivery>>,
    pub remote_body_signal: Option<RwSignal<Arc<Body>>>,
}

impl fmt::Debug for MessageRow {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MessageRow")
            .field("index", &self.index)
            .field("place", &self.place)
            .field("outgoing", &self.outgoing)
            .field("at", &self.at)
            .field("body", &*self.body)
            .field("delivery", &self.delivery)
            .finish_non_exhaustive()
    }
}

impl MessageRow {
    pub fn from_view(view: MessageView) -> Self {
        let delivery_signal = view.outgoing.then(|| RwSignal::new(view.delivery));
        let body = Arc::new(view.body);
        let remote_body_signal =
            matches!(&*body, Body::Remote(_)).then(|| RwSignal::new(Arc::clone(&body)));
        Self {
            index: view.index,
            place: view.place,
            outgoing: view.outgoing,
            at: view.at,
            body,
            delivery: view.delivery,
            delivery_signal,
            remote_body_signal,
        }
    }
}

pub(crate) fn message_order_key(
    place: u64,
    outgoing: bool,
    mine_first: bool,
    index: u64,
) -> (bool, u64, bool, u64) {
    (place == 0, place, outgoing != mine_first, index)
}

/// Put `messages`, of the chat between `me` and `peer`, in its order, the same on both sides: by
/// place, then by sender, the one with the lower account ID first. One with no place yet, as
/// it waits to be pushed, goes last, in the order it was sent.
pub fn order(messages: &mut [MessageView], me: &AccountId, peer: &AccountId) {
    let mine_first = me < peer;
    messages.sort_by_key(|message| {
        message_order_key(message.place, message.outgoing, mine_first, message.index)
    });
}

/// Put rendered [`MessageRow`]s in the exact same display order as [`order`].
pub fn order_rows(messages: &mut [MessageRow], me: &AccountId, peer: &AccountId) {
    let mine_first = me < peer;
    messages.sort_by_key(|message| {
        message_order_key(message.place, message.outgoing, mine_first, message.index)
    });
}

/// Merge `incoming` rows into an already-ordered `messages` vector in display order, avoiding
/// quadratic full-list sorts on ordered live appends (`O(K)`) and earlier-page prepends (`O(N+K)`).
pub fn merge_ordered_rows(
    messages: &mut Vec<MessageRow>,
    mut incoming: Vec<MessageRow>,
    me: &AccountId,
    peer: &AccountId,
) {
    if incoming.is_empty() {
        return;
    }
    let mine_first = me < peer;
    let key = |m: &MessageRow| message_order_key(m.place, m.outgoing, mine_first, m.index);
    if incoming.len() > 1 && !incoming.is_sorted_by_key(key) {
        incoming.sort_by_key(key);
    }
    if messages.is_empty() {
        *messages = incoming;
        return;
    }
    // Append fast path (typical live receive/send).
    if let (Some(tail), Some(first)) = (messages.last(), incoming.first())
        && key(tail) <= key(first)
    {
        messages.extend(incoming);
        return;
    }
    // Prepend fast path (typical `load_earlier` history page).
    if let (Some(last_in), Some(head)) = (incoming.last(), messages.first())
        && key(last_in) <= key(head)
    {
        let existing = std::mem::take(messages);
        incoming.reserve(existing.len());
        incoming.extend(existing);
        *messages = incoming;
        return;
    }
    // General two-pointer linear merge when both slices are ordered, falling back to sort if not.
    if !messages.is_sorted_by_key(key) {
        messages.extend(incoming);
        messages.sort_by_key(key);
        return;
    }
    let existing = std::mem::take(messages);
    let mut merged = Vec::with_capacity(existing.len() + incoming.len());
    let mut left = existing.into_iter().peekable();
    let mut right = incoming.into_iter().peekable();
    loop {
        match (left.peek(), right.peek()) {
            (Some(l), Some(r)) => {
                if key(l) <= key(r) {
                    merged.push(left.next().unwrap());
                } else {
                    merged.push(right.next().unwrap());
                }
            }
            (Some(_), None) => {
                merged.extend(left);
                break;
            }
            (None, Some(_)) => {
                merged.extend(right);
                break;
            }
            (None, None) => break,
        }
    }
    *messages = merged;
}

/// How far a message got: one received, or one this client sent, which goes from pending on,
/// one [`Step`] at a time. Kept in the history as a number.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, prost::Enumeration)]
#[repr(i32)]
pub enum Delivery {
    Received = 0,
    /// Waiting to be pushed: it has no place in the chat yet.
    Pending = 1,
    /// The server has it: one tick.
    Sent = 2,
    /// The peer read it: two ticks.
    Read = 3,
    /// The peer downloaded its attachment whole, having read it.
    Downloaded = 4,
    /// It could not be pushed, e.g. it is too large.
    Failed = 5,
}

/// What happens to a message this client sent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Step {
    /// The server took it.
    Pushed,
    /// The server refused it for good, or there is no session to send it on.
    Refused,
    /// A previously dispatched item hit an ambiguous post-dispatch refusal or corrupt outbox
    /// record: settle outbox without duplicating or deleting attachments, leaving `Pending` so a
    /// later peer receipt can still mark it `Read`/`Downloaded`.
    Unknown,
    /// The peer says it read it, ...
    Read,
    /// ... or downloaded its attachment.
    Downloaded,
    /// The peer deleted the chat without reading it: it goes again, on a new session.
    Resent,
}

impl Delivery {
    /// The delivery after `step`. What the peer tells only moves a message on, so a step told
    /// twice, or late, changes nothing; only the peer deleting the chat unread moves it back,
    /// to go again.
    pub fn after(self, step: Step) -> Self {
        match (self, step) {
            (Self::Pending, Step::Pushed) => Self::Sent,
            (Self::Pending, Step::Refused) => Self::Failed,
            (Self::Pending, Step::Unknown) => Self::Pending,
            // Pushed already, though its reply was lost.
            (Self::Pending | Self::Sent, Step::Read) => Self::Read,
            (Self::Pending | Self::Sent | Self::Read, Step::Downloaded) => Self::Downloaded,
            (Self::Sent, Step::Resent) => Self::Pending,
            (delivery, _) => delivery,
        }
    }
}

/// A peer shared inside a chat message so the recipient can start or open a chat with them.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct SharedContact {
    /// Permanent 64-byte `SLH-DSA-SHA2-256f` root public key of the shared contact.
    pub root_pk: RootPublicKey,
    pub name: String,
}

impl fmt::Debug for SharedContact {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SharedContact")
            .field("account_id", &short(&self.account_id()))
            .field("name_len", &self.name.len())
            .finish()
    }
}

impl SharedContact {
    pub fn account_id(&self) -> AccountId {
        self.root_pk.account_id()
    }
}

#[derive(Clone, PartialEq)]
pub enum Body {
    Text(String),
    /// A file sent in its message, whose bytes are kept apart, read when shown.
    File(LocalFile),
    /// A file sent as an attachment, which opening fetches unless it is kept here already.
    Remote(RemoteFile),
    /// A peer's public identity shared in the chat.
    Contact(SharedContact),
    /// A greeting, which starts a session; the name the sender goes by.
    Hello(String),
    /// The peer deleted the chat.
    Deleted,
    /// A message arrived too late and its skipped ratchet decryption key was evicted.
    Evicted,
    /// Local call summary recorded in encrypted chat history.
    CallLog(CallLogView),
    /// A history slot whose local vault record is missing or could not be recovered.
    Unavailable {
        corrupt: bool,
    },
    /// A kind of message this client cannot show.
    Unknown,
}

impl fmt::Debug for Body {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Text(text) => f
                .debug_tuple("Text")
                .field(&format_args!("<redacted {}B>", text.len()))
                .finish(),
            Self::File(file) => f.debug_tuple("File").field(file).finish(),
            Self::Remote(remote) => f.debug_tuple("Remote").field(remote).finish(),
            Self::Contact(contact) => f.debug_tuple("Contact").field(contact).finish(),
            Self::Hello(name) => f
                .debug_tuple("Hello")
                .field(&format_args!("<redacted {}B>", name.len()))
                .finish(),
            Self::Deleted => f.write_str("Deleted"),
            Self::Evicted => f.write_str("Evicted"),
            Self::CallLog(log) => f.debug_tuple("CallLog").field(log).finish(),
            Self::Unavailable { corrupt } => f
                .debug_struct("Unavailable")
                .field("corrupt", corrupt)
                .finish(),
            Self::Unknown => f.write_str("Unknown"),
        }
    }
}

/// Format an elapsed duration in whole seconds as `M:SS` (or `H:MM:SS` for >= 1 hour).
pub fn format_duration_secs(secs: u64) -> String {
    let hours = secs / 3_600;
    let mins = (secs % 3_600) / 60;
    let rem = secs % 60;
    if hours > 0 {
        format!("{hours}:{mins:02}:{rem:02}")
    } else {
        format!("{mins}:{rem:02}")
    }
}

/// Format a millisecond duration (such as a voice message length) as `M:SS` / `H:MM:SS`.
pub fn format_duration_ms(ms: u32) -> String {
    format_duration_secs(u64::from(ms) / 1_000)
}

/// Lifecycle phase of an active 1:1 E2EE call.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CallPhase {
    Calling,
    Ringing,
    Connecting,
    Connected,
    Reconnecting,
    #[allow(dead_code)] // Consumed by Phase 2b call UI.
    Ended,
}

/// Reactive state of the currently active (outgoing or accepted) 1:1 E2EE call.
#[derive(Clone, PartialEq, Eq)]
pub struct ActiveCallUi {
    pub peer: AccountId,
    pub peer_label: String,
    pub call_id_hex: String,
    pub video: bool,
    pub phase: CallPhase,
    pub started_at_ms: Option<u64>,
    pub elapsed_secs: u64,
    pub sas_digits: Option<String>,
    pub epoch: u32,
    /// `true` while a mid-call `ML-KEM-1024` key rotation is in flight awaiting peer completion.
    pub rekey_in_flight: bool,
    /// `true` once initial local microphone/camera acquisition (`start_local_media`) has completed.
    pub media_ready: bool,
    pub audio_muted: bool,
    /// `true` while push-to-talk temporarily unmuted a muted microphone (`P1.1`).
    pub ptt_active: bool,
    pub video_enabled: bool,
    pub screen_sharing: bool,
    /// `true` while `start_screen_share()` is actively capturing/setting up so the Stop control
    /// stays immediately enabled even before audio-mixer negotiation settles (`P1 #3`).
    pub screen_share_starting: bool,
    /// `true` when captured tab/system audio is being mixed alongside local mic during screen share.
    pub screen_audio_sharing: bool,
    pub remote_audio_muted: bool,
    pub remote_video_enabled: bool,
    pub remote_screen_sharing: bool,
    pub local_speaking: bool,
    pub remote_speaking: bool,
    pub has_remote_video: bool,
    /// `true` when a live remote screen-share video track (Slot 1) is attached.
    pub has_remote_screen: bool,
    pub relay_used: bool,
    pub candidate_pair_type: String,
    pub rtt_ms: Option<u32>,
    pub e2ee_encrypted_frames: u64,
    pub e2ee_decrypted_frames: u64,
    pub e2ee_dropped_frames: u64,
    /// `true` when the latest periodic telemetry poll failed or timed out while elapsed duration
    /// continues advancing independently (`P2.5`).
    pub stats_stale: bool,
    pub minimized: bool,
    pub screen_share_supported: bool,
    /// Whether this browser supports Picture-in-Picture (`document.pictureInPictureEnabled` or
    /// Safari `webkitSetPresentationMode`).
    pub pip_supported: bool,
    /// Whether a call video element is currently in browser Picture-in-Picture (manual or auto).
    pub pip_active: bool,
    /// Whether the local camera preview should be horizontally mirrored (`true` for front/`user`,
    /// `false` for rear/`environment`).
    pub local_video_mirrored: bool,
    /// Active local camera facing direction (`"user"` or `"environment"`).
    pub camera_facing: String,
    /// `true` when Safari/iOS blocked remote audio autoplay (`NotAllowedError`) and a user tap
    /// (`Engine::resume_call_media`) is needed to unlock playback.
    pub audio_playback_blocked: bool,
    /// Whether this browser supports `HTMLMediaElement.prototype.setSinkId` for speaker routing.
    pub can_set_audio_output: bool,
    pub devices: Vec<MediaDeviceInfo>,
    pub selected_audio_in: Option<String>,
    pub selected_video_in: Option<String>,
    pub selected_audio_out: Option<String>,
    pub error: Option<String>,
}

impl fmt::Debug for ActiveCallUi {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ActiveCallUi")
            .field("peer", &short(&self.peer))
            .field("video", &self.video)
            .field("phase", &self.phase)
            .field("epoch", &self.epoch)
            .field("has_sas", &self.sas_digits.is_some())
            .field("relay_used", &self.relay_used)
            .field("minimized", &self.minimized)
            .finish_non_exhaustive()
    }
}

/// Reactive state of an incoming call currently ringing for user acceptance or decline.
#[derive(Clone, PartialEq, Eq)]
pub struct IncomingCallUi {
    pub peer: AccountId,
    pub peer_label: String,
    pub call_id_hex: String,
    pub video: bool,
    pub received_at_ms: u64,
}

impl fmt::Debug for IncomingCallUi {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IncomingCallUi")
            .field("peer", &short(&self.peer))
            .field("video", &self.video)
            .field("received_at_ms", &self.received_at_ms)
            .finish_non_exhaustive()
    }
}

/// Outcome of a call recorded as a compact local note in encrypted Vault history.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, prost::Enumeration)]
#[repr(i32)]
pub enum CallLogOutcome {
    Completed = 0,
    Missed = 1,
    Declined = 2,
    Busy = 3,
    Failed = 4,
}

/// Rendered view of a local call-log history note (`Body::CallLog`).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct CallLogView {
    pub video: bool,
    pub outgoing: bool,
    pub outcome: CallLogOutcome,
    pub duration_secs: Option<u64>,
}

impl CallLogView {
    /// Human-readable single-line summary (e.g. `"Video call · 4:12"`, `"Missed voice call"`).
    pub fn summary(&self) -> String {
        let kind_title = if self.video {
            "Video call"
        } else {
            "Voice call"
        };
        let kind_lower = if self.video {
            "video call"
        } else {
            "voice call"
        };
        match self.outcome {
            CallLogOutcome::Completed => match self.duration_secs {
                Some(secs) => format!("{kind_title} · {}", format_duration_secs(secs)),
                None => kind_title.to_string(),
            },
            CallLogOutcome::Missed => format!("Missed {kind_lower}"),
            CallLogOutcome::Declined => format!("Declined {kind_lower}"),
            CallLogOutcome::Busy => format!("Busy {kind_lower}"),
            CallLogOutcome::Failed => format!("Failed {kind_lower}"),
        }
    }
}

/// Why an upload card is paused, replacing brittle substring checks on user-facing messages (`P3-2`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum UploadPauseReason {
    /// Waiting for server sign-in on this page's origin.
    SignIn,
    /// Waiting for the user to re-pick the local file after reload or file mismatch.
    PickFile,
    /// Paused due to a transient network, storage, capacity, or rate-limit condition.
    Error,
}

/// An upload of an attachment to `peer`, as shown in their chat.
/// Keyed by immutable client `attempt_id` across both `WaitingSignIn` and `Uploading` phases.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct UploadView {
    pub attempt_id: [u8; 16],
    pub peer: AccountId,
    pub conversation_gen: u64,
    /// History entry index owned by this upload.
    pub history_index: u64,
    /// `true` while durable phase is `UPLOAD_PHASE_WAITING` (awaiting `StartUpload` allocation).
    pub awaiting_allocation: bool,
    /// Explicit pause reason when `state` is [`UploadState::Paused`].
    pub pause_reason: Option<UploadPauseReason>,
    pub name: String,
    /// Bytes of the file the server has, or that are on their way, of `size`.
    pub done: u64,
    pub size: u64,
    pub state: UploadState,
}

impl fmt::Debug for UploadView {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UploadView")
            .field("peer", &short(&self.peer))
            .field("conversation_gen", &self.conversation_gen)
            .field("history_index", &self.history_index)
            .field("awaiting_allocation", &self.awaiting_allocation)
            .field("pause_reason", &self.pause_reason)
            .field("done", &self.done)
            .field("size", &self.size)
            .field("state", &self.state)
            .finish_non_exhaustive()
    }
}

#[derive(Clone, PartialEq, Eq, Hash)]
pub enum UploadState {
    Running,
    /// Verifying the chosen file's hash before resuming so encrypted chunks cannot reuse a nonce.
    Checking,
    /// The server cannot be reached; it goes on once it can.
    Retrying,
    /// Stopped, for this reason; going on may need the file chosen again.
    Paused(String),
}

impl fmt::Debug for UploadState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Running => f.write_str("Running"),
            Self::Checking => f.write_str("Checking"),
            Self::Retrying => f.write_str("Retrying"),
            Self::Paused(reason) => f
                .debug_struct("Paused")
                .field("reason_len", &reason.len())
                .finish(),
        }
    }
}

/// An attachment in the chat with `peer`.
#[derive(Clone, PartialEq)]
pub struct RemoteFile {
    pub peer: AccountId,
    /// Monotonic conversation incarnation owning this message so delayed opens/streams/receipts
    /// never rebind to a recreated conversation with the same peer (`P2-15`).
    pub conversation_gen: u64,
    /// Its entry in the history.
    pub index: u64,
    pub pointer: AttachmentPointer,
    /// The clock of the message the peer sent it in, to tell the peer once it is downloaded;
    /// 0 for this client's own.
    pub clock: u64,
    /// Whether the attachment is already known to be deleted/missing on the server (`R22-P3-3`).
    pub gone: bool,
}

impl fmt::Debug for RemoteFile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RemoteFile")
            .field("peer", &short(&self.peer))
            .field("conversation_gen", &self.conversation_gen)
            .field("index", &self.index)
            .field("size", &self.pointer.size)
            .field("mime", &self.pointer.mime)
            .field("voice_note", &self.pointer.voice_note)
            .field("gone", &self.gone)
            .finish_non_exhaustive()
    }
}

#[allow(dead_code)] // Consumed by Phase 2b voice-message UI.
impl RemoteFile {
    /// Whether this attachment carries encrypted voice-message metadata.
    pub fn is_voice_note(&self) -> bool {
        self.pointer.voice_note
    }

    /// Recorded duration in milliseconds for a voice message (`0` if unspecified).
    pub fn duration_ms(&self) -> u32 {
        self.pointer.duration_ms
    }

    /// Quantized waveform peak bars (`0..=255`, at most 128 bytes) for a voice message.
    pub fn waveform(&self) -> &[u8] {
        &self.pointer.waveform
    }
}

/// An attachment being opened: fetched, unless kept here, and decrypted, a chunk at a time.
#[derive(Clone, PartialEq, Eq)]
pub struct Opening {
    /// Monotonic preview-request token binding progress and completion strictly to this request.
    pub token: u64,
    pub peer: AccountId,
    pub id: [u8; 16],
    pub name: String,
    pub size: u64,
    /// How many of its bytes are decrypted.
    pub done: u64,
    /// Whether it waits for its sender to upload the rest.
    pub waiting: bool,
}

impl fmt::Debug for Opening {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Opening")
            .field("token", &self.token)
            .field("peer", &short(&self.peer))
            .field("size", &self.size)
            .field("done", &self.done)
            .field("waiting", &self.waiting)
            .finish_non_exhaustive()
    }
}

/// A file of a chat's history, which [`Engine::file`](crate::engine::Engine::file) reads.
#[derive(Clone, PartialEq)]
pub struct LocalFile {
    pub peer: AccountId,
    /// Its entry in the history.
    pub index: u64,
    pub name: String,
    /// The MIME type the sender gave; only a hint.
    pub mime: String,
    pub size: u64,
    /// The MIME type its first bytes show, if it is an image, a video or audio, which shows in
    /// place.
    pub media: Option<String>,
    /// Its bytes, if they are here already, as it was just sent or received.
    pub data: Option<Attachment>,
}

impl fmt::Debug for LocalFile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LocalFile")
            .field("peer", &short(&self.peer))
            .field("index", &self.index)
            .field("mime", &self.mime)
            .field("size", &self.size)
            .field("has_data", &self.data.is_some())
            .finish_non_exhaustive()
    }
}

/// A file sent or received, preserving zeroization on its decrypted plaintext bytes.
#[derive(Clone)]
pub struct Attachment {
    pub name: String,
    /// The MIME type the sender gave; only a hint.
    pub mime: String,
    pub data: Arc<Zeroizing<Vec<u8>>>,
}

impl fmt::Debug for Attachment {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Attachment")
            .field("mime", &self.mime)
            .field("size", &self.data.len())
            .finish_non_exhaustive()
    }
}

impl PartialEq for Attachment {
    fn eq(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.data, &other.data) && self.name == other.name
    }
}

/// The dialogs besides the vault's.
#[derive(Clone, PartialEq, Eq)]
pub enum Dialog {
    /// Start a chat, with the key and name filled in, e.g. from an invitation link, which names
    /// the inviter's server if it is not the page's own.
    NewChat {
        key: String,
        name: String,
        server: Option<String>,
    },
    /// This client's identity key, invitation link, and name.
    Identity,
    /// A scannable QR code for this client's invitation link.
    InviteQr { from_identity: bool },
    /// Operational signing key rotation, encryption info, and server sign-in status.
    Settings,
    /// A contact's name, key, security level, and safety number; for a request, accept or delete it.
    Contact(AccountId),
    /// Share this peer's public identity card into another accepted chat.
    ShareContact(AccountId),
    /// The files of the chat with a peer.
    Files(AccountId),
    /// Sign in to the server, which keeps files only for those who do.
    SignIn,
    /// Recent activity log (reachable on narrow mobile viewports where `Welcome` is hidden).
    Activity,
}

impl fmt::Debug for Dialog {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NewChat { key, name, server } => f
                .debug_struct("NewChat")
                .field("has_key", &!key.is_empty())
                .field("name_len", &name.len())
                .field("has_server", &server.is_some())
                .finish(),
            Self::Identity => f.write_str("Identity"),
            Self::InviteQr { from_identity } => f
                .debug_struct("InviteQr")
                .field("from_identity", from_identity)
                .finish(),
            Self::Settings => f.write_str("Settings"),
            Self::Contact(peer) => f.debug_tuple("Contact").field(&short(peer)).finish(),
            Self::ShareContact(peer) => f.debug_tuple("ShareContact").field(&short(peer)).finish(),
            Self::Files(peer) => f.debug_tuple("Files").field(&short(peer)).finish(),
            Self::SignIn => f.write_str("SignIn"),
            Self::Activity => f.write_str("Activity"),
        }
    }
}

/// A pending "New chat" / invitation draft preserved while the user signs in to the server.
#[derive(Clone, PartialEq, Eq)]
pub struct PendingNewChat {
    pub key: String,
    pub name: String,
    pub server: Option<String>,
    /// `true` when the user already clicked Start in `NewChat` and hit `SignInRequired`
    /// (so signing in automatically resumes starting the chat); `false` when sign-in preempted
    /// an opened invitation before submission (so signing in reopens `NewChat` prefilled).
    pub auto_start: bool,
}

impl fmt::Debug for PendingNewChat {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PendingNewChat")
            .field("has_key", &!self.key.is_empty())
            .field("name_len", &self.name.len())
            .field("has_server", &self.server.is_some())
            .field("auto_start", &self.auto_start)
            .finish()
    }
}

impl PendingNewChat {
    pub fn from_dialog(dialog: &Dialog, auto_start: bool) -> Option<Self> {
        match dialog {
            Dialog::NewChat { key, name, server } => Some(Self {
                key: key.clone(),
                name: name.clone(),
                server: server.clone(),
                auto_start,
            }),
            _ => None,
        }
    }

    pub fn into_dialog(self) -> Dialog {
        Dialog::NewChat {
            key: self.key,
            name: self.name,
            server: self.server,
        }
    }
}

/// What the UI should do immediately after `Engine::sign_in` succeeds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SignInSuccessAction {
    /// No pending chat draft; close the sign-in dialog.
    Close,
    /// Proactive sign-in interrupted an invitation before submission: reopen `NewChat` prefilled.
    ReopenNewChat(Dialog),
    /// User submitted `NewChat` before signing in: automatically resume starting the chat.
    AutoStartChat { id: u64, pending: PendingNewChat },
}

/// Pure state machine coordinating server sign-in prompts with invitation / `NewChat` drafts so
/// signing in or cancelling never loses a parsed invitation link or typed inputs.
#[derive(Debug, Default)]
pub struct SignInFlow {
    /// Monotonic identifier assigned to each submitted or preserved startup draft so a stale
    /// completion or error can never clobber a newer draft.
    next_submission_id: u64,
    /// Whether the user put off signing in, so background sync refusals do not interrupt again
    /// until the user explicitly initiates an action or signs in.
    declined_sign_in: bool,
    /// Live inputs of a currently mounted `NewChat` dialog, kept up to date as the user types.
    active_new_chat: Option<PendingNewChat>,
    /// Draft of an in-flight `NewChat` submission, so concurrent transport `403` hooks preserve
    /// `auto_start: true`.
    submitting_new_chat: Option<(u64, PendingNewChat)>,
    /// Preserved invitation / `NewChat` draft waiting behind `Dialog::SignIn`.
    pending_new_chat: Option<(u64, PendingNewChat)>,
    /// Incoming PWA launch invitation queued separately so it never clobbers an active
    /// `auto_start: true` submission waiting behind sign-in.
    queued_invitation: Option<PendingNewChat>,
}

impl SignInFlow {
    fn next_id(&mut self) -> u64 {
        self.next_submission_id = self.next_submission_id.wrapping_add(1).max(1);
        self.next_submission_id
    }

    pub fn has_active_submission(&self) -> bool {
        self.submitting_new_chat.is_some()
            || self
                .pending_new_chat
                .as_ref()
                .is_some_and(|(_, p)| p.auto_start)
    }

    /// Decide the initial dialog when the vault unlocks with an invitation link.
    ///
    /// `signed_in` is `Some(false)` when `/auth` confirmed the browser is not signed in,
    /// `Some(true)` when already signed in, and `None` when unknown/unreachable/cross-origin.
    pub fn on_unlock_with_invitation(
        &mut self,
        dialog: Dialog,
        can_sign_in_here: bool,
        signed_in: Option<bool>,
    ) -> Dialog {
        if can_sign_in_here
            && signed_in == Some(false)
            && let Some(pending) = PendingNewChat::from_dialog(&dialog, false)
        {
            if self.has_active_submission() {
                self.queued_invitation = Some(pending);
            } else {
                let id = self.next_id();
                self.pending_new_chat = Some((id, pending));
            }
            return Dialog::SignIn;
        }
        dialog
    }

    /// Handle an incoming PWA launch invitation without overwriting or switching away from an
    /// active `auto_start: true` chat submission or `SignInDialog`. Returns `Some(dialog)` when
    /// the active dialog should transition, or `None` when the invitation was queued behind the
    /// active flow.
    pub fn on_launch_invitation(
        &mut self,
        dialog: Dialog,
        can_sign_in_here: bool,
        signed_in: Option<bool>,
        current_dialog: Option<&Dialog>,
    ) -> Option<Dialog> {
        let invite = PendingNewChat::from_dialog(&dialog, false)?;
        if self.has_active_submission() || matches!(current_dialog, Some(Dialog::SignIn)) {
            self.queued_invitation = Some(invite);
            return None;
        }
        self.queued_invitation = None;
        Some(self.on_unlock_with_invitation(dialog, can_sign_in_here, signed_in))
    }

    /// Record a mounted `NewChat` dialog's initial values.
    pub fn on_new_chat_mounted(&mut self, key: String, name: String, server: Option<String>) {
        self.active_new_chat = Some(PendingNewChat {
            key,
            name,
            server,
            auto_start: false,
        });
    }

    /// Keep the live `NewChat` draft in sync as the user edits inputs.
    pub fn on_new_chat_edited(&mut self, key: String, name: String, server: Option<String>) {
        if let Some(active) = &mut self.active_new_chat {
            active.key = key;
            active.name = name;
            active.server = server;
        }
    }

    /// Clear the mounted `NewChat` live draft when the dialog unmounts.
    pub fn on_new_chat_unmounted(&mut self) {
        self.active_new_chat = None;
    }

    /// Mark that the user submitted `NewChat` (`Start` or `Allow classical`), returning its
    /// unique submission ID.
    pub fn begin_new_chat_submit(&mut self, mut draft: PendingNewChat) -> u64 {
        let id = self.next_id();
        draft.auto_start = true;
        self.submitting_new_chat = Some((id, draft));
        id
    }

    /// Clear the in-flight `NewChat` submission marker only if it still belongs to `submission_id`.
    pub fn end_new_chat_submit(&mut self, submission_id: u64) {
        if self
            .submitting_new_chat
            .as_ref()
            .is_some_and(|(id, _)| *id == submission_id)
        {
            self.submitting_new_chat = None;
        }
    }

    /// Cancel a specific startup submission without disturbing any newer draft or submission.
    pub fn cancel_submission(&mut self, submission_id: u64) {
        self.end_new_chat_submit(submission_id);
        if self
            .pending_new_chat
            .as_ref()
            .is_some_and(|(id, _)| *id == submission_id)
        {
            self.pending_new_chat = None;
        }
    }

    /// Cancel whichever in-flight `NewChat` submission or pending `SignIn` draft is currently
    /// active, clearing both auto-start and non-auto-start pending drafts while returning all
    /// cancelled auto-start submission IDs so the engine can suppress late network hooks.
    pub fn cancel_active_submissions(&mut self) -> Vec<u64> {
        let mut cancelled = Vec::new();
        self.active_new_chat = None;
        self.queued_invitation = None;
        if let Some((id, _)) = self.submitting_new_chat.take() {
            cancelled.push(id);
        }
        if let Some((id, pending)) = self.pending_new_chat.take()
            && pending.auto_start
            && !cancelled.contains(&id)
        {
            cancelled.push(id);
        }
        cancelled
    }

    /// Handle a server sign-in prompt (from background sync/transport when `background` is `true`,
    /// or from an explicit user action like sending a message/attachment when `background` is
    /// `false`).
    ///
    /// Returns `Some(Dialog::SignIn)` when the active dialog should switch to `SignIn`.
    pub fn on_ask_sign_in(
        &mut self,
        current_dialog: Option<&Dialog>,
        can_sign_in_here: bool,
        background: bool,
    ) -> Option<Dialog> {
        if !can_sign_in_here {
            return None;
        }
        if background && self.declined_sign_in {
            return None;
        }
        match current_dialog {
            None => Some(Dialog::SignIn),
            Some(Dialog::SignIn) => {
                if let Some(submitting) = self.submitting_new_chat.clone() {
                    self.pending_new_chat = Some(submitting);
                }
                None
            }
            Some(dialog @ Dialog::NewChat { .. }) => {
                if let Some(submitting) = self.submitting_new_chat.clone() {
                    self.pending_new_chat = Some(submitting);
                } else if let Some(draft) = self
                    .active_new_chat
                    .clone()
                    .or_else(|| PendingNewChat::from_dialog(dialog, false))
                {
                    let id = self.next_id();
                    self.pending_new_chat = Some((id, draft));
                }
                Some(Dialog::SignIn)
            }
            Some(
                Dialog::Identity
                | Dialog::InviteQr { .. }
                | Dialog::Settings
                | Dialog::Contact(_)
                | Dialog::ShareContact(_)
                | Dialog::Files(_)
                | Dialog::Activity,
            ) => {
                // R28-P2-1: Never let background sync/transport 403s hijack open modals, while
                // allowing explicit interactive actions inside those dialogs (Accept, Allow
                // classical, Upgrade to PQ, New prekeys, Save settings) to open `Dialog::SignIn`.
                if background {
                    None
                } else {
                    Some(Dialog::SignIn)
                }
            }
        }
    }

    /// Handle `start_chat` returning `SignInRequired` after the user explicitly submitted
    /// `NewChat`: always preserve the draft with `auto_start: true` and present `SignIn`, even if
    /// the user had previously declined sign-in.
    pub fn on_start_chat_sign_in_required(
        &mut self,
        submission_id: u64,
        mut draft: PendingNewChat,
    ) -> Dialog {
        self.end_new_chat_submit(submission_id);
        draft.auto_start = true;
        self.pending_new_chat = Some((submission_id, draft));
        Dialog::SignIn
    }

    /// Clear any pending `NewChat` draft belonging to `submission_id` when the chat was already
    /// created and persisted, and only sending its initial greeting hit `SignInRequired`.
    ///
    /// Returns `Some(Dialog::SignIn)` ONLY if `submission_id` is still actively owned by this flow;
    /// returns `None` if the submission was already dismissed or superseded so a late `403` cannot
    /// replace a newer dialog.
    pub fn on_chat_created_greeting_needs_sign_in(&mut self, submission_id: u64) -> Option<Dialog> {
        let owned = self
            .submitting_new_chat
            .as_ref()
            .is_some_and(|(id, _)| *id == submission_id)
            || self
                .pending_new_chat
                .as_ref()
                .is_some_and(|(id, _)| *id == submission_id);
        self.cancel_submission(submission_id);
        owned.then_some(Dialog::SignIn)
    }

    /// Clear the declined flag once sign-in succeeds.
    pub fn reset_declined(&mut self) {
        self.declined_sign_in = false;
    }

    /// Suppress subsequent background sign-in prompts without restoring any cancelled draft
    /// (e.g. when browser Back dismisses `Dialog::SignIn`).
    pub fn decline_background_prompts(&mut self) {
        self.declined_sign_in = true;
    }

    /// Decide the next action after sign-in succeeds.
    ///
    /// For `auto_start == true`, keeps `pending_new_chat` in place until `start_chat` finishes so
    /// the invitation cannot be lost if `start_chat` fails or is interrupted. Any separately
    /// queued PWA launch invitation is preserved until the auto-start completes.
    pub fn on_sign_in_succeeded(&mut self) -> SignInSuccessAction {
        self.declined_sign_in = false;
        match &self.pending_new_chat {
            Some((id, pending)) if pending.auto_start => SignInSuccessAction::AutoStartChat {
                id: *id,
                pending: pending.clone(),
            },
            Some(_) => {
                let (_, pending) = self.pending_new_chat.take().expect("checked Some");
                let next = self.queued_invitation.take().unwrap_or(pending);
                SignInSuccessAction::ReopenNewChat(next.into_dialog())
            }
            None => match self.queued_invitation.take() {
                Some(invite) => SignInSuccessAction::ReopenNewChat(invite.into_dialog()),
                None => SignInSuccessAction::Close,
            },
        }
    }

    /// Complete a direct `NewChat` submission on success, clearing any state owned by
    /// `submission_id` and draining any queued PWA invitation unless `SignInDialog` is active
    /// (e.g., if sending the initial greeting hit a secondary `SignInRequired`) or another active
    /// submission owns the flow.
    pub fn on_new_chat_submit_succeeded(
        &mut self,
        submission_id: u64,
        current_dialog: Option<&Dialog>,
    ) -> Option<Dialog> {
        self.cancel_submission(submission_id);
        if matches!(current_dialog, Some(Dialog::SignIn)) || self.has_active_submission() {
            return None;
        }
        self.queued_invitation
            .take()
            .map(PendingNewChat::into_dialog)
    }

    /// Complete an `AutoStartChat` attempt after sign-in, scoped strictly to `submission_id` so a
    /// stale error or completion can never discard a newer pending draft or close a newer dialog.
    ///
    /// - `succeeded == true`: clears `pending_new_chat` if it still matches `submission_id` and
    ///   opens any separately queued PWA invitation (returning `(false, Some(Dialog::NewChat))`),
    ///   or returns `(true, None)` (so the caller closes `SignInDialog`).
    /// - `still_needs_sign_in == true`: preserves `pending_new_chat` and keeps `SignInDialog`.
    /// - Otherwise (e.g. `ClassicalApprovalRequired` or another error): takes `pending_new_chat`
    ///   only if it still matches `submission_id` and returns `(false, Some(Dialog::NewChat))`.
    pub fn on_auto_start_finished(
        &mut self,
        submission_id: u64,
        succeeded: bool,
        still_needs_sign_in: bool,
    ) -> (bool, Option<Dialog>) {
        if !self
            .pending_new_chat
            .as_ref()
            .is_some_and(|(id, _)| *id == submission_id)
        {
            return (false, None);
        }
        if succeeded {
            self.pending_new_chat = None;
            if let Some(invite) = self.queued_invitation.take() {
                return (false, Some(invite.into_dialog()));
            }
            return (true, None);
        }
        if still_needs_sign_in {
            return (false, None);
        }
        let reopened = self
            .pending_new_chat
            .take()
            .map(|(_, pending)| pending.into_dialog());
        (false, reopened)
    }

    /// Handle cancelling / dismissing `SignInDialog` ("Not now" or Escape).
    ///
    /// Marks sign-in as declined for background syncs and returns `(cancelled_auto_start_id,
    /// restored_dialog)` where `restored_dialog` is `Some(Dialog::NewChat { .. })` if a preserved
    /// invitation/draft should be restored immediately.
    pub fn on_dismiss_sign_in(&mut self) -> (Option<u64>, Option<Dialog>) {
        self.declined_sign_in = true;
        match self.pending_new_chat.take() {
            Some((id, pending)) => {
                let cancelled = pending.auto_start.then_some(id);
                if !pending.auto_start
                    && let Some(invite) = self.queued_invitation.take()
                {
                    return (None, Some(invite.into_dialog()));
                }
                (cancelled, Some(pending.into_dialog()))
            }
            None => (
                None,
                self.queued_invitation
                    .take()
                    .map(PendingNewChat::into_dialog),
            ),
        }
    }

    /// Hint metadata for `SignInDialog`: `Some((auto_start, has_key))` when a `NewChat` draft or
    /// queued invitation is waiting behind sign-in.
    pub fn pending_new_chat_hint(&self) -> Option<(bool, bool)> {
        self.pending_new_chat
            .as_ref()
            .map(|(_, pending)| (pending.auto_start, !pending.key.trim().is_empty()))
            .or_else(|| {
                self.queued_invitation
                    .as_ref()
                    .map(|invite| (false, !invite.key.trim().is_empty()))
            })
    }

    /// Submission ID of a pending `auto_start: true` chat waiting behind `SignInDialog`, if any.
    pub fn pending_auto_start_id(&self) -> Option<u64> {
        self.pending_new_chat
            .as_ref()
            .and_then(|(id, pending)| pending.auto_start.then_some(*id))
    }
}

/// Error returned when parsing the server's `/auth` JSON status response.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuthResponseError {
    InvalidJson,
    InvalidFormat(&'static str),
    Expired,
}

impl fmt::Display for AuthResponseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidJson => f.write_str("server returned malformed authentication JSON"),
            Self::InvalidFormat(reason) => {
                write!(f, "server returned invalid authentication state: {reason}")
            }
            Self::Expired => f.write_str("server returned an expired sign-in session"),
        }
    }
}

impl std::error::Error for AuthResponseError {}

/// Who this browser is signed in to its server as, which storing files there takes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignIn {
    /// Who: `password`, for the server's password.
    pub subject: String,
    /// When it expires, in milliseconds since the Unix epoch.
    pub expires: u64,
}

impl SignIn {
    /// Parse and validate `/auth` response `json` against server-adjusted `now_ms`.
    ///
    /// - Exact `{}` means explicitly signed out (`Ok(None)`).
    /// - Strict `{ "subject": "password", "expires": <u64> }` (rejecting unknown keys and
    ///   duplicate keys) with `expires > now_ms` and `expires <= MAX_SAFE_INTEGER` returns
    ///   `Ok(Some(SignIn))`.
    /// - Malformed JSON, unexpected/duplicate fields, wrong types/subjects, or expired timestamps
    ///   return `Err(...)` so callers preserve unknown authentication state instead of treating
    ///   errors as signed-out.
    pub fn parse_json(json: &str, now_ms: u64) -> Result<Option<Self>, AuthResponseError> {
        let answer: serde_json::Value =
            serde_json::from_str(json).map_err(|_| AuthResponseError::InvalidJson)?;
        let obj = answer
            .as_object()
            .ok_or(AuthResponseError::InvalidFormat("expected JSON object"))?;
        // Count exact top-level `:` separators in the already-validated JSON object so duplicate
        // keys (which `serde_json::Value` silently deduplicates) are strictly rejected.
        let top_level_fields = count_top_level_json_object_fields(json);
        if top_level_fields != obj.len() {
            return Err(AuthResponseError::InvalidFormat("duplicate field"));
        }
        if obj.is_empty() {
            return Ok(None);
        }
        if obj.len() != 2 || !obj.contains_key("subject") || !obj.contains_key("expires") {
            return Err(AuthResponseError::InvalidFormat(
                "unexpected or missing authentication fields",
            ));
        }
        let subject = obj
            .get("subject")
            .and_then(serde_json::Value::as_str)
            .ok_or(AuthResponseError::InvalidFormat("invalid subject"))?;
        if subject != "password" {
            return Err(AuthResponseError::InvalidFormat("unrecognized subject"));
        }
        let expires = obj
            .get("expires")
            .and_then(serde_json::Value::as_u64)
            .ok_or(AuthResponseError::InvalidFormat("invalid expires"))?;
        if expires > MAX_SAFE_INTEGER {
            return Err(AuthResponseError::InvalidFormat("expires out of range"));
        }
        if expires <= now_ms {
            return Err(AuthResponseError::Expired);
        }
        Ok(Some(Self {
            subject: subject.to_string(),
            expires,
        }))
    }
}

/// Count exact top-level member entries in a syntactically valid JSON object string.
fn count_top_level_json_object_fields(json: &str) -> usize {
    let trimmed = json.trim();
    let bytes = trimmed.as_bytes();
    if bytes.first() != Some(&b'{') {
        return 0;
    }
    let mut depth = 0usize;
    let mut in_string = false;
    let mut escaped = false;
    let mut fields = 0usize;
    for &b in &bytes[1..] {
        if in_string {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                in_string = false;
            }
            continue;
        }
        match b {
            b'"' => in_string = true,
            b'{' | b'[' => depth += 1,
            b'}' | b']' => {
                if depth == 0 {
                    break;
                }
                depth -= 1;
            }
            b':' if depth == 0 => fields += 1,
            _ => {}
        }
    }
    fields
}

/// A file of a chat, as its file browser lists it.
#[derive(Clone, PartialEq)]
pub struct FileView {
    /// Its message's entry in the history.
    pub index: u64,
    /// Conversation generation of the chat when this file entry was loaded.
    pub conversation_gen: u64,
    /// When it was sent or received.
    pub at: u64,
    pub outgoing: bool,
    /// Whether it can be deleted from the server, as an attachment there, sent or received,
    /// which either peer may delete.
    pub deletable: bool,
    /// Whether it is an attachment no longer on the server, as this client deleted it, or it
    /// expired; what is kept here of it still opens.
    pub gone: bool,
    /// Whether sending or uploading this file failed or was cancelled.
    pub failed: bool,
    pub name: String,
    pub size: u64,
    pub sort: Sort,
    /// What opens it: a [`Body::File`] or a [`Body::Remote`].
    pub body: Body,
}

impl fmt::Debug for FileView {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FileView")
            .field("index", &self.index)
            .field("conversation_gen", &self.conversation_gen)
            .field("outgoing", &self.outgoing)
            .field("size", &self.size)
            .field("sort", &self.sort)
            .field("gone", &self.gone)
            .field("failed", &self.failed)
            .finish_non_exhaustive()
    }
}

/// Maximum failed-draft recovery cards retained in volatile memory per unlocked session.
pub const MAX_FAILED_DRAFTS: usize = 16;

/// Vault-scoped status for asynchronous Settings operations so closing or reopening Settings
/// preserves ongoing work, prevents stale sign-in displays, and never drops completion errors.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SettingsOpsState {
    /// Monotonic generation identifying the latest manual operational-key rotation/revocation.
    pub rotation_op_id: u64,
    /// Human-readable progress line for an active manual key rotation or compromise revocation.
    pub rotation_status: Option<String>,
    /// Failure message from the most recent manual key rotation or compromise revocation.
    pub rotation_error: Option<String>,
    /// Whether a server sign-out request is currently in flight.
    pub sign_out_busy: bool,
    /// Whether persisting `relay_only` to the vault is currently in flight.
    pub relay_only_busy: bool,
    /// Whether persisting `allow_direct_p2p` to the vault is currently in flight.
    pub allow_direct_p2p_busy: bool,
    /// Whether a browser PWA install prompt is currently active.
    pub install_busy: bool,
    /// Cached server sign-in status observed on this origin (`None` until fetched or invalidated).
    pub server_sign_in: Option<Result<Option<SignIn>, String>>,
    /// Whether an asynchronous `/auth` status probe is currently in flight (`Round 8d M8`).
    pub server_sign_in_checking: bool,
    /// Monotonic token invalidating in-flight `/auth` status checks when sign-in/sign-out mutates.
    pub server_sign_in_gen: u64,
}

impl SettingsOpsState {
    /// Whether any interactive Settings mutation is currently in progress.
    pub fn is_busy(&self, cert_rotating: bool) -> bool {
        cert_rotating
            || self.rotation_status.is_some()
            || self.sign_out_busy
            || self.relay_only_busy
            || self.allow_direct_p2p_busy
            || self.install_busy
    }
}

/// Volatile summary of a voice clip whose local IndexedDB save failed, persisted in memory for
/// the current vault session so switching chats never discards unsent recordings (`Round 8d H2`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FailedVoiceCommitSummary {
    pub token: u64,
    pub peer: AccountId,
    pub conversation_gen: u64,
    pub duration_ms: u32,
    pub error: String,
}

/// Volatile record of a text message that was admitted to the send queue but failed local
/// validation or IndexedDB persistence, enabling one-click Restore or Retry without data loss.
#[derive(Clone, PartialEq, Eq)]
pub struct FailedDraft {
    pub id: u64,
    pub peer: AccountId,
    pub conversation_gen: u64,
    pub text: String,
    pub error: String,
}

impl fmt::Debug for FailedDraft {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FailedDraft")
            .field("id", &self.id)
            .field("peer", &short(&self.peer))
            .field("conversation_gen", &self.conversation_gen)
            .field("text_len", &self.text.len())
            .finish_non_exhaustive()
    }
}

/// Structural classification of the latest `Ui::messages` mutation so scroll anchoring reacts
/// without scanning every displayed row.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum MessagesChangeKind {
    #[default]
    Reset,
    Refresh,
    Append {
        outgoing: bool,
    },
    Prepend,
    Reorder,
}

/// Monotonic change descriptor paired with `Ui::messages`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct MessagesChange {
    pub seq: u64,
    pub kind: MessagesChangeKind,
}

/// Whether the active chat transcript is genuinely visible and unobscured by browser tab hiding,
/// lock screens, modal dialogs, media viewers, or an expanded call overlay.
#[allow(clippy::too_many_arguments)]
pub fn is_chat_pane_unobscured(
    page_visible: bool,
    unlocked: bool,
    has_dialog: bool,
    has_viewer: bool,
    has_opening: bool,
    has_streaming: bool,
    call_expanded: bool,
) -> bool {
    page_visible
        && unlocked
        && !has_dialog
        && !has_viewer
        && !has_opening
        && !has_streaming
        && !call_expanded
}

/// Upload completion percentage clamped to `0..=100` without overflowing for large files.
pub fn upload_percent(done: u64, size: u64) -> u64 {
    if size == 0 {
        return 0;
    }
    ((u128::from(done) * 100) / u128::from(size)).min(100) as u64
}

#[derive(Debug, Clone, Copy)]
pub struct Ui {
    pub phase: RwSignal<Phase>,
    pub link: RwSignal<Link>,
    /// A sync asked for on the page, until a round that started after it ends.
    pub syncing: RwSignal<bool>,
    /// Notifications come over the server's WebSocket, so the client rarely polls.
    pub live: RwSignal<bool>,
    /// The user is away, so the client neither listens nor polls but rarely.
    pub away: RwSignal<bool>,
    /// The attachments being uploaded, or paused (canonical list; mutate via `Ui` upload helpers).
    pub uploads: RwSignal<Vec<UploadView>>,
    /// Synchronized `attempt_id -> index into uploads` map for O(1) progress and pause updates.
    pub uploads_slots: RwSignal<HashMap<[u8; 16], usize>>,
    /// Ordered upload identifiers `(attempt_id, peer, conversation_gen)` that only notify on add/remove.
    pub upload_order: RwSignal<Vec<([u8; 16], AccountId, u64)>>,
    /// Keyed per-attempt reactive upload signals updated only when visible upload state changes.
    pub uploads_index: RwSignal<HashMap<[u8; 16], RwSignal<UploadView>>>,
    /// O(1) lookup set of `(peer, conversation_gen, history_index)` held messages awaiting file
    /// upload (as opposed to awaiting server sign-in).
    pub held_waiting_file: RwSignal<HashSet<(AccountId, u64, u64)>>,
    /// The messages held until this browser signs in to the server, by chat and history entry,
    /// which can be cancelled.
    pub held: RwSignal<HashSet<(AccountId, u64)>>,
    /// Attachments known to be gone from the server during this session, by chat and history entry,
    /// so open file browsers reflect 404s, cancellations, and deletions immediately.
    pub gone: RwSignal<HashSet<(AccountId, u64)>>,
    /// Monotonic counter bumped whenever an attachment entry is added, promoted from a waiting
    /// placeholder, or retired, so an open `Dialog::Files` reloads fresh pointers and delete targets.
    pub files_revision: RwSignal<u64>,
    pub me: RwSignal<Option<Me>>,
    /// Independent reactive signal reflecting whether an operational key rotation/revocation is
    /// currently running, updated synchronously without requiring `Engine::inner`.
    pub cert_rotating: RwSignal<bool>,
    /// Vault-scoped Settings operation state surviving modal dismissal and reopen.
    pub settings_ops: RwSignal<SettingsOpsState>,
    /// Volatile unsent message drafts keyed by `(peer, conversation_gen)`, cleared on lock/delete.
    pub drafts: RwSignal<HashMap<(AccountId, u64), String>>,
    /// Volatile failed text submissions awaiting user Restore/Retry/Dismiss, cleared on lock/delete.
    pub failed_drafts: RwSignal<Vec<FailedDraft>>,
    /// Volatile failed voice submissions awaiting user Restore/Dismiss across chat switches,
    /// cleared on lock/delete/conversation reset (`Round 8d H2`).
    pub failed_voice_commits: RwSignal<Vec<FailedVoiceCommitSummary>>,
    /// Monotonic counter incremented whenever the vault-scoped voice commit pool changes so
    /// composers reactively enforce per-chat and global recovery capacity (`Round 8d diff P2`).
    pub voice_commit_pool_version: RwSignal<u64>,
    /// Number of in-flight draft-tracked text submissions holding reserved recovery capacity.
    pub pending_draft_sends: RwSignal<usize>,
    pub contacts: RwSignal<Vec<ContactView>>,
    /// Ordered contact peer IDs for sidebar rendering; only notifies when list order/membership changes.
    pub contact_order: RwSignal<Vec<AccountId>>,
    /// Keyed per-peer reactive contact signals so updating one contact's unread count or preview
    /// only wakes that peer's subscribers in O(1) instead of rescanning all N contacts.
    pub contacts_index: RwSignal<HashMap<AccountId, RwSignal<ContactView>>>,
    /// The chat on screen, if any.
    pub open: RwSignal<Option<AccountId>>,
    /// The messages of the chat on screen.
    pub messages: RwSignal<Vec<MessageRow>>,
    /// Explicit structural change descriptor for the latest `messages` update.
    pub messages_change: RwSignal<MessagesChange>,
    /// Whether the currently open chat has earlier history pages before the oldest displayed entry.
    pub has_older_messages: RwSignal<bool>,
    /// Monotonic deletion notification `(seq, peer)` so browser history invalidates deleted-chat
    /// tokens even when the user navigated away before the vault deletion committed.
    pub deleted_peer: RwSignal<Option<(u64, AccountId)>>,
    /// What happened, when, and its monotonic entry ID `(id, timestamp_ms, text)` for the
    /// activity list (`Round 8d L6`).
    pub log: RwSignal<Vec<(u64, u64, String)>>,
    /// Whether an in-flight server sign-in credential request is active inside `Dialog::SignIn`
    /// so Escape and backdrop dismissal match the disabled "Not now" button (`Round 8d M7`).
    pub sign_in_busy: RwSignal<bool>,
    /// Token identifying which `SignInDialog` submission currently owns `sign_in_busy` so a
    /// stale unmounted completion can never clear a newer dialog's busy state (`Round 8d diff P2`).
    sign_in_busy_owner: RwSignal<u64>,
    /// A message for the notice, and its number, so that a newer one is not hidden early.
    pub notice: RwSignal<Option<(u64, String)>>,
    /// Set when the server rejects this client's protocol (e.g. a confirmed
    /// `ErrorKind::Unimplemented` server refusal), prompting the user to refresh/reload the page.
    pub update_required: RwSignal<Option<String>>,
    /// Whether the browser fired `beforeinstallprompt` and the app can be installed from Settings.
    pub install_available: RwSignal<bool>,
    pub dialog: RwSignal<Option<Dialog>>,
    /// The file in the viewer, ...
    pub viewer: RwSignal<Option<Attachment>>,
    /// ... or the attachment it waits for, until it is opened, ...
    pub opening: RwSignal<Option<Opening>>,
    /// ... or the video or audio attachment playing in it as it is fetched.
    pub streaming: RwSignal<Option<Streamed>>,
    /// Currently active outgoing or established 1:1 E2EE call, if any.
    pub call: RwSignal<Option<ActiveCallUi>>,
    /// Incoming 1:1 E2EE call awaiting user Accept/Decline, if any.
    pub incoming_call: RwSignal<Option<IncomingCallUi>>,
    /// Persisted IP-privacy preference forcing strict fail-closed `iceTransportPolicy: "relay"`
    /// on all calls.
    pub relay_only: RwSignal<bool>,
    /// Persisted opt-in preference allowing direct P2P media even when TURN is configured
    /// (`false` by default: calls automatically relay through TURN whenever available).
    pub allow_direct_p2p: RwSignal<bool>,
    /// Active appearance theme preference (`System Auto` vs `Fixed` and selected slots).
    pub theme: RwSignal<ThemePreference>,
    /// Live operating-system `prefers-color-scheme: dark` preference.
    pub os_dark: RwSignal<bool>,
    /// Single-active-player coordination key for inline voice message bubbles.
    pub active_voice_id: RwSignal<Option<String>>,
    /// Monotonic playback-attempt generation paired with `active_voice_id` so late `play()`
    /// events or rejections from a superseded player never steal ownership (`P2-01`).
    pub active_voice_gen: RwSignal<u64>,
    /// Next inline voice-message key queued for automatic sequential playback.
    pub voice_autoplay_next: RwSignal<Option<String>>,
}

/// A video or audio attachment playing as it is fetched, from the URL of its stream, see
/// `Engine::stream_for_gen`.
#[derive(Clone, PartialEq)]
pub struct Streamed {
    pub url: String,
    pub remote: RemoteFile,
    pub video: bool,
}

impl fmt::Debug for Streamed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Streamed")
            .field("remote", &self.remote)
            .field("video", &self.video)
            .finish_non_exhaustive()
    }
}

impl Ui {
    pub fn new() -> Self {
        Self {
            phase: RwSignal::new(Phase::Loading),
            link: RwSignal::new(Link::Connecting),
            syncing: RwSignal::new(false),
            live: RwSignal::new(false),
            away: RwSignal::new(false),
            uploads: RwSignal::new(vec![]),
            uploads_slots: RwSignal::new(HashMap::new()),
            upload_order: RwSignal::new(vec![]),
            uploads_index: RwSignal::new(HashMap::new()),
            held_waiting_file: RwSignal::new(HashSet::new()),
            held: RwSignal::new(HashSet::new()),
            gone: RwSignal::new(HashSet::new()),
            files_revision: RwSignal::new(0),
            me: RwSignal::new(None),
            cert_rotating: RwSignal::new(false),
            settings_ops: RwSignal::new(SettingsOpsState::default()),
            drafts: RwSignal::new(HashMap::new()),
            failed_drafts: RwSignal::new(vec![]),
            failed_voice_commits: RwSignal::new(vec![]),
            voice_commit_pool_version: RwSignal::new(0),
            pending_draft_sends: RwSignal::new(0),
            contacts: RwSignal::new(vec![]),
            contact_order: RwSignal::new(vec![]),
            contacts_index: RwSignal::new(HashMap::new()),
            open: RwSignal::new(None),
            messages: RwSignal::new(vec![]),
            messages_change: RwSignal::new(MessagesChange::default()),
            has_older_messages: RwSignal::new(false),
            deleted_peer: RwSignal::new(None),
            log: RwSignal::new(vec![]),
            sign_in_busy: RwSignal::new(false),
            sign_in_busy_owner: RwSignal::new(0),
            notice: RwSignal::new(None),
            update_required: RwSignal::new(None),
            install_available: RwSignal::new(false),
            dialog: RwSignal::new(None),
            viewer: RwSignal::new(None),
            opening: RwSignal::new(None),
            streaming: RwSignal::new(None),
            call: RwSignal::new(None),
            incoming_call: RwSignal::new(None),
            relay_only: RwSignal::new(false),
            allow_direct_p2p: RwSignal::new(false),
            theme: RwSignal::new(read_stored_preference()),
            os_dark: RwSignal::new(os_prefers_dark()),
            active_voice_id: RwSignal::new(None),
            active_voice_gen: RwSignal::new(0),
            voice_autoplay_next: RwSignal::new(None),
        }
    }

    /// Claim single-active-player ownership for `player_key`, bumping `active_voice_gen`
    /// monotonically and returning the new playback-attempt generation (`P2-01`).
    pub fn claim_active_voice(&self, player_key: String) -> u64 {
        let mut next = 1u64;
        let _ = self.active_voice_gen.try_update(|g| {
            next = g.wrapping_add(1).max(1);
            *g = next;
        });
        let _ = self.active_voice_id.try_set(Some(player_key));
        next
    }

    /// Whether `(player_key, attempt_gen)` is still the active voice playback attempt (`P2-01`).
    pub fn is_active_voice_attempt(&self, player_key: &str, attempt_gen: u64) -> bool {
        attempt_gen != 0
            && self.active_voice_gen.try_get_untracked() == Some(attempt_gen)
            && self
                .active_voice_id
                .try_with_untracked(|cur| cur.as_deref() == Some(player_key))
                == Some(true)
    }

    /// Clear `active_voice_id` (and optionally `voice_autoplay_next`) only if
    /// `(player_key, attempt_gen)` still owns playback. Bumps `active_voice_gen` on clear so any
    /// concurrently queued callbacks for `attempt_gen` observe invalidation (`P2-01`).
    pub fn clear_active_voice_if_attempt(
        &self,
        player_key: &str,
        attempt_gen: u64,
        clear_autoplay: bool,
    ) -> bool {
        if !self.is_active_voice_attempt(player_key, attempt_gen) {
            return false;
        }
        let _ = self
            .active_voice_gen
            .try_update(|g| *g = g.wrapping_add(1).max(1));
        let _ = self.active_voice_id.try_set(None);
        if clear_autoplay {
            let _ = self.voice_autoplay_next.try_set(None);
        }
        true
    }

    /// Clear `active_voice_id` (and optionally `voice_autoplay_next`) if `player_key` is
    /// currently active, bumping `active_voice_gen` (`P2-01`).
    pub fn clear_active_voice_if_key(&self, player_key: &str, clear_autoplay: bool) -> bool {
        let is_self = self
            .active_voice_id
            .try_with_untracked(|cur| cur.as_deref() == Some(player_key))
            == Some(true);
        if !is_self {
            return false;
        }
        let _ = self
            .active_voice_gen
            .try_update(|g| *g = g.wrapping_add(1).max(1));
        let _ = self.active_voice_id.try_set(None);
        if clear_autoplay {
            let _ = self.voice_autoplay_next.try_set(None);
        }
        true
    }

    /// Unconditionally invalidate any active voice playback attempt (e.g. call start, recording
    /// start/resume, or teardown), bumping `active_voice_gen` so late callbacks cannot reclaim
    /// ownership (`P2-01`).
    pub fn clear_active_voice(&self, clear_autoplay: bool) {
        let _ = self
            .active_voice_gen
            .try_update(|g| *g = g.wrapping_add(1).max(1));
        let _ = self.active_voice_id.try_set(None);
        if clear_autoplay {
            let _ = self.voice_autoplay_next.try_set(None);
        }
    }

    /// Show `text` in the notice for a few seconds.
    pub fn notify(&self, text: impl Into<String>) {
        thread_local! {
            static NEXT_NOTICE_ID: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
        }
        let id = NEXT_NOTICE_ID.with(|next| {
            let id = next.get().wrapping_add(1).max(1);
            next.set(id);
            id
        });
        let _ = self.notice.try_set(Some((id, text.into())));
        #[cfg(target_arch = "wasm32")]
        {
            let notice = self.notice;
            set_timeout(
                move || {
                    if notice
                        .try_with_untracked(|notice| notice.as_ref().is_some_and(|(n, _)| *n == id))
                        == Some(true)
                    {
                        let _ = notice.try_set(None);
                    }
                },
                Duration::from_secs(6),
            );
        }
    }

    /// Add `text` to the activity list, sanitizing control/BiDi characters and enforcing both
    /// entry-count and cumulative UTF-8 byte limits.
    pub fn log(&self, text: impl Into<String>) {
        use std::sync::atomic::{AtomicU64, Ordering};
        static NEXT_LOG_ID: AtomicU64 = AtomicU64::new(1);

        let sanitized = sanitize_preview_text(&text.into(), MAX_ACTIVITY_LOG_ENTRY_CHARS);
        if sanitized.is_empty() {
            return;
        }
        let id = NEXT_LOG_ID.fetch_add(1, Ordering::Relaxed);
        let line = (id, now(), sanitized);
        let _ = self.log.try_update(|log| {
            log.push(line);
            while log.len() > MAX_ACTIVITY_LOG_ENTRIES {
                log.remove(0);
            }
            let mut total_bytes: usize = log.iter().map(|(_, _, s)| s.len()).sum();
            while log.len() > 1 && total_bytes > MAX_ACTIVITY_LOG_BYTES {
                let removed = log.remove(0);
                total_bytes = total_bytes.saturating_sub(removed.2.len());
            }
        });
    }

    /// Update the ordered contact list and keyed per-peer contact signals in O(N) without waking
    /// unrelated sidebar rows when a single contact changes.
    pub fn set_contacts(&self, views: Vec<ContactView>) {
        let new_order: Vec<AccountId> = views.iter().map(|c| c.peer).collect();
        let new_set: HashSet<AccountId> = new_order.iter().copied().collect();

        // Detect membership changes and update existing per-peer signals in place without
        // notifying `contacts_index` when no peers were added or removed.
        let mut additions: Vec<(AccountId, ContactView)> = Vec::new();
        let mut has_removals = false;
        let _ = self.contacts_index.try_with_untracked(|map| {
            for view in &views {
                if let Some(&sig) = map.get(&view.peer) {
                    if sig.try_with_untracked(|cur| cur != view) == Some(true) {
                        let _ = sig.try_set(view.clone());
                    }
                } else {
                    additions.push((view.peer, view.clone()));
                }
            }
            has_removals = map.keys().any(|peer| !new_set.contains(peer));
        });

        let mut removed_signals: Vec<RwSignal<ContactView>> = Vec::new();
        if !additions.is_empty() || has_removals {
            let _ = self.contacts_index.try_update(|map| {
                for (peer, view) in additions {
                    map.insert(peer, RwSignal::new(view));
                }
                if has_removals {
                    map.retain(|peer, sig| {
                        if new_set.contains(peer) {
                            true
                        } else {
                            removed_signals.push(*sig);
                            false
                        }
                    });
                }
            });
        }

        if self
            .contact_order
            .try_with_untracked(|cur| *cur != new_order)
            == Some(true)
        {
            let _ = self.contact_order.try_set(new_order);
        }
        if self.contacts.try_with_untracked(|cur| *cur != views) == Some(true) {
            let _ = self.contacts.try_set(views);
        }
        for sig in removed_signals {
            sig.dispose();
        }
    }

    /// Clear all contacts and dispose their per-peer reactive signals cleanly (safe on teardown).
    pub fn clear_contacts(&self) {
        let _ = self.contact_order.try_set(vec![]);
        let _ = self.contacts.try_set(vec![]);
        let mut removed = Vec::new();
        let _ = self.contacts_index.try_update(|map| {
            removed.extend(map.drain().map(|(_, sig)| sig));
        });
        for sig in removed {
            sig.dispose();
        }
    }

    /// The contact `peer`, looked up in O(1) via its per-peer reactive signal so field updates to
    /// other contacts do not invalidate callers subscribed to `peer`.
    pub fn contact(&self, peer: &AccountId) -> Option<ContactView> {
        let sig = self
            .contacts_index
            .try_with(|map| map.get(peer).copied())
            .flatten()?;
        sig.try_get()
    }

    /// Record a structural mutation of `messages` for scroll anchoring.
    pub fn record_messages_change(&self, kind: MessagesChangeKind) {
        let _ = self.messages_change.try_update(|cur| {
            cur.seq = cur.seq.wrapping_add(1).max(1);
            cur.kind = kind;
        });
    }

    fn upload_waits_file(view: &UploadView) -> bool {
        view.awaiting_allocation && view.pause_reason != Some(UploadPauseReason::SignIn)
    }

    fn sync_held_waiting_file(&self, key: (AccountId, u64, u64), waiting: bool) {
        let needs_change = self
            .held_waiting_file
            .try_with_untracked(|set| set.contains(&key) != waiting)
            .unwrap_or(false);
        if needs_change {
            let _ = self.held_waiting_file.try_update(|set| {
                if waiting {
                    set.insert(key);
                } else {
                    set.remove(&key);
                }
            });
        }
    }

    /// Insert or replace an `UploadView` while keeping `upload_order`, per-attempt reactive
    /// signals, and `held_waiting_file` synchronized without waking unrelated upload rows.
    pub fn upsert_upload(&self, view: UploadView) {
        let aid = view.attempt_id;
        let waiting = Self::upload_waits_file(&view);
        let held_key = (view.peer, view.conversation_gen, view.history_index);
        let mut prev_held_key: Option<(AccountId, u64, u64)> = None;
        let mut inserted_slot: Option<usize> = None;
        let existing_slot = self
            .uploads_slots
            .try_with_untracked(|slots| slots.get(&aid).copied())
            .flatten();
        let _ = self.uploads.try_update_untracked(|uploads| {
            if let Some(existing) = existing_slot
                .and_then(|slot| uploads.get_mut(slot))
                .filter(|u| u.attempt_id == aid)
            {
                let old_key = (
                    existing.peer,
                    existing.conversation_gen,
                    existing.history_index,
                );
                if old_key != held_key {
                    prev_held_key = Some(old_key);
                }
                *existing = view.clone();
            } else {
                inserted_slot = Some(uploads.len());
                uploads.push(view.clone());
            }
        });
        if let Some(slot) = inserted_slot {
            let _ = self.uploads_slots.try_update_untracked(|slots| {
                slots.insert(aid, slot);
            });
        }
        if let Some(old_key) = prev_held_key {
            self.sync_held_waiting_file(old_key, false);
        }
        self.sync_held_waiting_file(held_key, waiting);
        let existing_sig = self
            .uploads_index
            .try_with_untracked(|map| map.get(&aid).copied())
            .flatten();
        if let Some(sig) = existing_sig {
            let changed = sig.try_with_untracked(|cur| cur != &view).unwrap_or(true);
            if changed {
                let _ = sig.try_set(view);
            }
        } else {
            let order_entry = (aid, view.peer, view.conversation_gen);
            let _ = self.uploads_index.try_update(|map| {
                map.insert(aid, RwSignal::new(view));
            });
            if inserted_slot.is_some() {
                let _ = self.upload_order.try_update(|order| {
                    if !order.iter().any(|(id, _, _)| *id == aid) {
                        order.push(order_entry);
                    }
                });
            }
        }
    }

    /// Advance byte progress for a running upload in O(1), notifying its per-attempt reactive
    /// signal only when the displayed whole percentage changes.
    pub fn update_upload_done(&self, attempt_id: &[u8; 16], done: u64) {
        let Some(slot) = self
            .uploads_slots
            .try_with_untracked(|slots| slots.get(attempt_id).copied())
            .flatten()
        else {
            return;
        };
        let mut updated_view: Option<UploadView> = None;
        let mut pct_changed = false;
        let _ = self.uploads.try_update_untracked(|uploads| {
            if let Some(view) = uploads
                .get_mut(slot)
                .filter(|u| u.attempt_id == *attempt_id)
                && matches!(view.state, UploadState::Running)
            {
                let next_done = view.done.max(done);
                if next_done != view.done {
                    let prev_pct = upload_percent(view.done, view.size);
                    let next_pct = upload_percent(next_done, view.size);
                    view.done = next_done;
                    if next_pct != prev_pct {
                        pct_changed = true;
                        updated_view = Some(view.clone());
                    }
                }
            }
        });
        if pct_changed
            && let Some(next_view) = updated_view
            && let Some(sig) = self
                .uploads_index
                .try_with_untracked(|map| map.get(attempt_id).copied())
                .flatten()
        {
            let _ = sig.try_set(next_view);
        }
    }

    /// Pause an already-displayed non-paused upload card in O(1) and return
    /// `Some(awaiting_allocation)` if the card exists.
    pub fn pause_upload_if_active(
        &self,
        attempt_id: &[u8; 16],
        msg: String,
        reason: UploadPauseReason,
    ) -> Option<bool> {
        let slot = self
            .uploads_slots
            .try_with_untracked(|slots| slots.get(attempt_id).copied())
            .flatten()?;
        let mut updated_view: Option<UploadView> = None;
        let mut awaiting_allocation: Option<bool> = None;
        let _ = self.uploads.try_update_untracked(|uploads| {
            if let Some(view) = uploads
                .get_mut(slot)
                .filter(|u| u.attempt_id == *attempt_id)
            {
                awaiting_allocation = Some(view.awaiting_allocation);
                if !matches!(view.state, UploadState::Paused(_)) {
                    view.state = UploadState::Paused(msg);
                    view.pause_reason = Some(reason);
                    updated_view = Some(view.clone());
                }
            }
        });
        if let Some(next_view) = updated_view {
            let held_key = (
                next_view.peer,
                next_view.conversation_gen,
                next_view.history_index,
            );
            self.sync_held_waiting_file(held_key, Self::upload_waits_file(&next_view));
            if let Some(sig) = self
                .uploads_index
                .try_with_untracked(|map| map.get(attempt_id).copied())
                .flatten()
            {
                let _ = sig.try_set(next_view);
            }
        }
        awaiting_allocation
    }

    /// Remove a single upload attempt and dispose its per-attempt reactive signal cleanly.
    pub fn remove_upload(&self, attempt_id: &[u8; 16]) {
        let Some(pos) = self
            .uploads_slots
            .try_with_untracked(|slots| slots.get(attempt_id).copied())
            .flatten()
        else {
            return;
        };
        let mut removed_key: Option<(AccountId, u64, u64)> = None;
        let mut still_has_key = false;
        let mut shifted_ids: Vec<([u8; 16], usize)> = Vec::new();
        let _ = self.uploads.try_update_untracked(|uploads| {
            if uploads
                .get(pos)
                .is_some_and(|u| u.attempt_id == *attempt_id)
            {
                let removed = uploads.remove(pos);
                let key = (
                    removed.peer,
                    removed.conversation_gen,
                    removed.history_index,
                );
                still_has_key = uploads.iter().any(|u| {
                    (u.peer, u.conversation_gen, u.history_index) == key
                        && Self::upload_waits_file(u)
                });
                shifted_ids.extend(
                    uploads[pos..]
                        .iter()
                        .enumerate()
                        .map(|(offset, u)| (u.attempt_id, pos + offset)),
                );
                removed_key = Some(key);
            }
        });
        if let Some(key) = removed_key {
            let _ = self.uploads_slots.try_update_untracked(|slots| {
                slots.remove(attempt_id);
                for (id, next_slot) in shifted_ids {
                    slots.insert(id, next_slot);
                }
            });
            if !still_has_key {
                self.sync_held_waiting_file(key, false);
            }
            let _ = self
                .upload_order
                .try_update(|order| order.retain(|(id, _, _)| id != attempt_id));
            let mut removed_sig = None;
            let _ = self.uploads_index.try_update(|map| {
                removed_sig = map.remove(attempt_id);
            });
            if let Some(sig) = removed_sig {
                sig.dispose();
            }
        }
    }

    /// Remove every upload belonging to `peer` (e.g. when deleting the chat) and dispose signals.
    pub fn remove_uploads_for_peer(&self, peer: &AccountId) {
        let mut removed_ids: Vec<[u8; 16]> = Vec::new();
        let mut rebuilt_slots: Vec<([u8; 16], usize)> = Vec::new();
        let _ = self.uploads.try_update_untracked(|uploads| {
            uploads.retain(|u| {
                if u.peer == *peer {
                    removed_ids.push(u.attempt_id);
                    false
                } else {
                    true
                }
            });
            if !removed_ids.is_empty() {
                rebuilt_slots.extend(
                    uploads
                        .iter()
                        .enumerate()
                        .map(|(slot, u)| (u.attempt_id, slot)),
                );
            }
        });
        if removed_ids.is_empty() {
            return;
        }
        let _ = self.uploads_slots.try_update_untracked(|slots| {
            slots.clear();
            for (id, slot) in rebuilt_slots {
                slots.insert(id, slot);
            }
        });
        let _ = self
            .held_waiting_file
            .try_update(|set| set.retain(|(p, _, _)| p != peer));
        let _ = self
            .upload_order
            .try_update(|order| order.retain(|(_, p, _)| p != peer));
        let mut removed_sigs = Vec::with_capacity(removed_ids.len());
        let _ = self.uploads_index.try_update(|map| {
            for id in &removed_ids {
                if let Some(sig) = map.remove(id) {
                    removed_sigs.push(sig);
                }
            }
        });
        for sig in removed_sigs {
            sig.dispose();
        }
    }

    /// Clear all uploads and dispose per-attempt signals cleanly (lock / teardown).
    pub fn clear_uploads(&self) {
        let _ = self.uploads.try_update_untracked(Vec::clear);
        let _ = self.uploads_slots.try_update_untracked(HashMap::clear);
        let _ = self.upload_order.try_set(vec![]);
        let _ = self.held_waiting_file.try_set(HashSet::new());
        let mut removed = Vec::new();
        let _ = self.uploads_index.try_update(|map| {
            removed.extend(map.drain().map(|(_, sig)| sig));
        });
        for sig in removed {
            sig.dispose();
        }
    }

    /// Look up a single upload attempt's live reactive state in O(1).
    pub fn upload(&self, attempt_id: &[u8; 16]) -> Option<UploadView> {
        let sig = self
            .uploads_index
            .try_with(|map| map.get(attempt_id).copied())
            .flatten()?;
        sig.try_get()
    }

    /// Read the volatile unsent draft for `(peer, conversation_gen)`.
    pub fn draft(&self, peer: AccountId, conversation_gen: u64) -> String {
        self.drafts
            .try_with_untracked(|map| map.get(&(peer, conversation_gen)).cloned())
            .flatten()
            .unwrap_or_default()
    }

    /// Update or clear the volatile unsent draft for `(peer, conversation_gen)`.
    pub fn set_draft(&self, peer: AccountId, conversation_gen: u64, text: String) {
        let _ = self.drafts.try_update(|map| {
            if text.is_empty() {
                map.remove(&(peer, conversation_gen));
            } else {
                map.insert((peer, conversation_gen), text);
            }
        });
    }

    /// Reserve one failed-draft recovery slot before admitting a tracked text send so persistent
    /// storage failures can never silently evict another unsaved message (`P2 #8`).
    pub fn try_reserve_draft_recovery_slot(&self) -> bool {
        let failed = self
            .failed_drafts
            .try_with_untracked(Vec::len)
            .unwrap_or(MAX_FAILED_DRAFTS);
        let mut reserved = false;
        let _ = self.pending_draft_sends.try_update_untracked(|pending| {
            if failed.saturating_add(*pending) < MAX_FAILED_DRAFTS {
                *pending += 1;
                reserved = true;
            }
        });
        reserved
    }

    /// Release `count` previously reserved draft recovery slots when tracked sends commit, fail,
    /// or are purged on peer deletion.
    pub fn release_draft_recovery_slots(&self, count: usize) {
        if count == 0 {
            return;
        }
        let _ = self.pending_draft_sends.try_update_untracked(|pending| {
            *pending = pending.saturating_sub(count);
        });
    }

    /// Record a failed message submission so the user can Restore or Retry it without losing text.
    /// If recovery capacity is somehow full, preserves the overflow text inside the conversation's
    /// volatile draft rather than silently evicting another unsaved message.
    pub fn push_failed_draft(&self, draft: FailedDraft) {
        let mut overflow: Option<(AccountId, u64, String)> = None;
        let _ = self.failed_drafts.try_update(|list| {
            if list.iter().any(|existing| existing.id == draft.id) {
                return;
            }
            if list.len() < MAX_FAILED_DRAFTS {
                list.push(draft);
            } else {
                overflow = Some((draft.peer, draft.conversation_gen, draft.text));
            }
        });
        if let Some((peer, conv_gen, text)) = overflow {
            let _ = self.drafts.try_update(|map| {
                let entry = map.entry((peer, conv_gen)).or_default();
                if entry.trim().is_empty() {
                    *entry = text;
                } else {
                    entry.push_str("\n\n");
                    entry.push_str(&text);
                }
            });
        }
    }

    /// Remove a failed-draft recovery item by correlation ID.
    pub fn remove_failed_draft(&self, id: u64) -> Option<FailedDraft> {
        let mut removed = None;
        let _ = self.failed_drafts.try_update(|list| {
            if let Some(pos) = list.iter().position(|d| d.id == id) {
                removed = Some(list.remove(pos));
            }
        });
        removed
    }

    /// Acquire scoped ownership of `sign_in_busy` for a `SignInDialog` submission, returning a
    /// non-zero owner token to pass to [`Ui::end_sign_in_busy`] (`Round 8d diff P2`).
    pub fn begin_sign_in_busy(&self) -> u64 {
        let mut next = 1u64;
        let _ = self.sign_in_busy_owner.try_update(|owner| {
            next = owner.wrapping_add(1).max(1);
            *owner = next;
        });
        let _ = self.sign_in_busy.try_set(true);
        next
    }

    /// Release `sign_in_busy` only if `token` is still the active owner so stale unmounted
    /// completions never clear a newer sign-in submission's busy flag (`Round 8d diff P2`).
    pub fn end_sign_in_busy(&self, token: u64) {
        if token == 0 {
            return;
        }
        let mut released = false;
        let _ = self.sign_in_busy_owner.try_update(|owner| {
            if *owner == token {
                *owner = 0;
                released = true;
            }
        });
        if released {
            let _ = self.sign_in_busy.try_set(false);
        }
    }

    /// Notify subscribers that the vault-scoped voice commit pool changed capacity or membership.
    pub fn bump_voice_commit_pool_version(&self) {
        let _ = self
            .voice_commit_pool_version
            .try_update(|v| *v = v.wrapping_add(1));
    }

    /// Scrub all volatile drafts, failed drafts, and unsent voice recoveries for `peer`
    /// (e.g. on chat deletion).
    pub fn clear_drafts_for_peer(&self, peer: &AccountId) {
        let _ = self
            .drafts
            .try_update(|map| map.retain(|(p, _), _| p != peer));
        let _ = self
            .failed_drafts
            .try_update(|list| list.retain(|d| d.peer != *peer));
        crate::app::clear_voice_commits_for_peer(*peer);
        let _ = self
            .failed_voice_commits
            .try_update(|list| list.retain(|item| item.peer != *peer));
        self.bump_voice_commit_pool_version();
    }

    /// Scrub all volatile drafts, failed drafts, unsent voice recoveries, and Settings op state
    /// on lock / teardown.
    pub fn clear_volatile_session_state(&self) {
        let _ = self.settings_ops.try_set(SettingsOpsState::default());
        let _ = self.drafts.try_set(HashMap::new());
        let _ = self.failed_drafts.try_set(vec![]);
        crate::app::clear_all_voice_commits();
        let _ = self.failed_voice_commits.try_set(vec![]);
        self.bump_voice_commit_pool_version();
        let _ = self.pending_draft_sends.try_set(0);
        let _ = self.sign_in_busy_owner.try_set(0);
        let _ = self.sign_in_busy.try_set(false);
    }

    /// Start a versioned `/auth` status probe for Settings, publishing `server_sign_in_checking`
    /// and returning its unique probe generation unless a sign-out is already in flight
    /// (`P2 #12`, `Round 8d M8`).
    pub fn begin_server_sign_in_probe(&self) -> Option<u64> {
        let mut started = None;
        let _ = self.settings_ops.try_update(|ops| {
            if !ops.sign_out_busy {
                ops.server_sign_in_gen = ops.server_sign_in_gen.wrapping_add(1).max(1);
                ops.server_sign_in_checking = true;
                started = Some(ops.server_sign_in_gen);
            }
        });
        started
    }

    /// Commit the result of a Settings `/auth` probe only if no newer probe, sign-in, or sign-out
    /// has superseded `probe_gen` (`P2 #12`, `Round 8d M8`).
    pub fn finish_server_sign_in_probe(
        &self,
        probe_gen: u64,
        status: Result<Option<SignIn>, String>,
    ) {
        let _ = self.settings_ops.try_update(|ops| {
            if ops.server_sign_in_gen == probe_gen && !ops.sign_out_busy {
                ops.server_sign_in = Some(status);
                ops.server_sign_in_checking = false;
            }
        });
    }

    /// Whether an interactive Settings operation (rotation, sign-out, relay toggle, install) is active.
    pub fn is_settings_busy(&self) -> bool {
        let rotating = self.cert_rotating.try_get_untracked().unwrap_or(false);
        self.settings_ops
            .try_with_untracked(|ops| ops.is_busy(rotating))
            .unwrap_or(rotating)
    }

    /// Reactive variant of [`Self::is_settings_busy`] for UI controls.
    pub fn settings_busy_tracked(&self) -> bool {
        let rotating = self.cert_rotating.get();
        self.settings_ops.with(|ops| ops.is_busy(rotating))
    }

    /// Record an updated server sign-in status (e.g. after `sign_in` or `sign_out`), bumping
    /// `server_sign_in_gen` so stale background `/auth` checks never overwrite fresher state.
    pub fn set_server_sign_in_state(&self, status: Result<Option<SignIn>, String>) {
        let _ = self.settings_ops.try_update(|ops| {
            ops.server_sign_in_gen = ops.server_sign_in_gen.wrapping_add(1).max(1);
            ops.server_sign_in = Some(status);
            ops.server_sign_in_checking = false;
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn deliveries_only_move_on() {
        use Delivery::*;
        let steps = |steps: &[Step]| {
            steps
                .iter()
                .fold(Pending, |delivery, step| delivery.after(*step))
        };
        assert_eq!(steps(&[Step::Pushed]), Sent);
        assert_eq!(steps(&[Step::Pushed, Step::Read]), Read);
        assert_eq!(
            steps(&[Step::Pushed, Step::Read, Step::Downloaded]),
            Downloaded
        );
        // Told late, or twice.
        assert_eq!(
            steps(&[Step::Pushed, Step::Downloaded, Step::Read]),
            Downloaded
        );
        assert_eq!(steps(&[Step::Pushed, Step::Read, Step::Pushed]), Read);
        // Read, though its push seemed to fail.
        assert_eq!(steps(&[Step::Read, Step::Pushed]), Read);
        assert_eq!(steps(&[Step::Refused]), Failed);
        // Unread when the peer deleted the chat, it goes again; read, it stays.
        assert_eq!(steps(&[Step::Pushed, Step::Resent]), Pending);
        assert_eq!(steps(&[Step::Pushed, Step::Read, Step::Resent]), Read);
        assert_eq!(Received.after(Step::Read), Received);
    }

    #[test]
    fn both_sides_show_one_order() {
        let (alice, bob) = (
            AccountId::from_bytes([1; 32]),
            AccountId::from_bytes([2; 32]),
        );
        let view = |index, place, outgoing, delivery| MessageView {
            index,
            place,
            outgoing,
            at: 0,
            body: Body::Unknown,
            delivery,
        };
        // Alice's: hers at 1 and 2, written at once with Bob's at 2, and one waiting.
        let mut alice_sees = vec![
            view(0, 1, true, Delivery::Sent),
            view(1, 0, true, Delivery::Pending),
            view(2, 2, true, Delivery::Read),
            view(3, 2, false, Delivery::Received),
            view(4, 3, false, Delivery::Received),
        ];
        order(&mut alice_sees, &alice, &bob);
        let places: Vec<_> = alice_sees.iter().map(|m| (m.place, m.outgoing)).collect();
        assert_eq!(
            places,
            [(1, true), (2, true), (2, false), (3, false), (0, true)]
        );
        // Bob's, which came in another order: at 2, Alice's goes first, as her key is lower.
        let mut bob_sees = vec![
            view(0, 2, true, Delivery::Sent),
            view(1, 1, false, Delivery::Received),
            view(2, 3, true, Delivery::Sent),
            view(3, 2, false, Delivery::Received),
        ];
        order(&mut bob_sees, &bob, &alice);
        let places: Vec<_> = bob_sees.iter().map(|m| (m.place, m.outgoing)).collect();
        assert_eq!(places, [(1, false), (2, false), (2, true), (3, true)]);
    }

    #[test]
    fn sign_in_flow_case_a_proactive_unlock_preserves_invitation_across_sign_in_and_cancel() {
        let invite = Dialog::NewChat {
            key: "peer-key-123".to_string(),
            name: "Alice".to_string(),
            server: Some("https://relay.example".to_string()),
        };

        // Proactive `/auth` detection on unlock: opens SignIn without losing the invitation.
        let mut flow = SignInFlow::default();
        assert_eq!(
            flow.on_unlock_with_invitation(invite.clone(), true, Some(false)),
            Dialog::SignIn
        );
        assert_eq!(flow.pending_new_chat_hint(), Some((false, true)));

        // Signing in automatically reopens NewChat prefilled with all invitation fields intact.
        assert_eq!(
            flow.on_sign_in_succeeded(),
            SignInSuccessAction::ReopenNewChat(invite.clone())
        );
        assert_eq!(flow.pending_new_chat_hint(), None);

        // A later sign-in with no pending invitation simply closes the dialog.
        assert_eq!(flow.on_sign_in_succeeded(), SignInSuccessAction::Close);

        // Cancelling proactive SignIn restores NewChat intact and silences background prompts.
        let mut flow = SignInFlow::default();
        assert_eq!(
            flow.on_unlock_with_invitation(invite.clone(), true, Some(false)),
            Dialog::SignIn
        );
        assert_eq!(flow.on_dismiss_sign_in(), (None, Some(invite.clone())));
        assert_eq!(flow.pending_new_chat_hint(), None);
        assert_eq!(flow.on_ask_sign_in(Some(&invite), true, true), None);

        // Already signed in or cross-origin opens NewChat directly without prompting SignIn.
        let mut flow = SignInFlow::default();
        assert_eq!(
            flow.on_unlock_with_invitation(invite.clone(), true, Some(true)),
            invite
        );
        assert_eq!(
            flow.on_unlock_with_invitation(invite.clone(), false, Some(false)),
            invite
        );
    }

    #[test]
    fn sign_in_flow_case_a_background_publish_preempts_new_chat_preserving_live_edits() {
        let initial = Dialog::NewChat {
            key: "peer-key-123".to_string(),
            name: "Alice".to_string(),
            server: None,
        };
        let mut flow = SignInFlow::default();
        flow.on_new_chat_mounted("peer-key-123".into(), "Alice".into(), None);
        // User edits the peer's display name before background `publish()` returns 403.
        flow.on_new_chat_edited("peer-key-123".into(), "Alice Work".into(), None);

        // Background refusal switches cleanly to SignIn while capturing the edited draft.
        assert_eq!(
            flow.on_ask_sign_in(Some(&initial), true, true),
            Some(Dialog::SignIn)
        );
        flow.on_new_chat_unmounted();

        // After signing in, NewChat reopens with the edited name intact.
        assert_eq!(
            flow.on_sign_in_succeeded(),
            SignInSuccessAction::ReopenNewChat(Dialog::NewChat {
                key: "peer-key-123".into(),
                name: "Alice Work".into(),
                server: None,
            })
        );

        // Other dialogs (Identity, InviteQr, Settings, Contact, Files) are never hijacked by background refusals.
        assert_eq!(
            flow.on_ask_sign_in(Some(&Dialog::Identity), true, true),
            None
        );
        assert_eq!(
            flow.on_ask_sign_in(
                Some(&Dialog::InviteQr {
                    from_identity: false,
                }),
                true,
                true,
            ),
            None
        );
        assert_eq!(
            flow.on_ask_sign_in(
                Some(&Dialog::ShareContact(AccountId::from_bytes([1; 32]))),
                true,
                true
            ),
            None
        );
        assert_eq!(
            flow.on_ask_sign_in(Some(&Dialog::Settings), true, true),
            None
        );
        // R28-P2-1: Explicit interactive actions (`background == false`) inside those dialogs DO
        // open `Dialog::SignIn` (even if `declined_sign_in == true`), while cross-origin vaults
        // still return `None`.
        assert_eq!(
            flow.on_ask_sign_in(
                Some(&Dialog::Contact(AccountId::from_bytes([2; 32]))),
                true,
                false
            ),
            Some(Dialog::SignIn)
        );
        assert_eq!(
            flow.on_ask_sign_in(Some(&Dialog::Identity), true, false),
            Some(Dialog::SignIn)
        );
        assert_eq!(
            flow.on_ask_sign_in(Some(&Dialog::Settings), true, false),
            Some(Dialog::SignIn)
        );
        assert_eq!(
            flow.on_ask_sign_in(
                Some(&Dialog::Contact(AccountId::from_bytes([2; 32]))),
                false,
                false
            ),
            None
        );
        // Cross-origin vaults never show SignInDialog.
        assert_eq!(flow.on_ask_sign_in(Some(&initial), false, true), None);
    }

    #[test]
    fn sign_in_flow_case_b_submitting_new_chat_resumes_auto_start_and_handles_cancel_or_error() {
        let draft = PendingNewChat {
            key: "peer-key-456".to_string(),
            name: "Bob".to_string(),
            server: Some("https://chat.example".to_string()),
            auto_start: false,
        };
        let open_dialog = draft.clone().into_dialog();

        // Even after dismissing an earlier proactive sign-in prompt, clicking Start still opens
        // SignInDialog and preserves the draft with `auto_start: true`.
        let mut flow = SignInFlow::default();
        assert_eq!(flow.on_dismiss_sign_in(), (None, None));
        let submit_id = flow.begin_new_chat_submit(draft.clone());

        // If `transport` fires `refused_for_sign_in` concurrently while `start_chat` is in flight,
        // `auto_start: true` is preserved (not downgraded to `false`).
        let mut flow_race = SignInFlow::default();
        let race_id = flow_race.begin_new_chat_submit(draft.clone());
        assert_eq!(
            flow_race.on_ask_sign_in(Some(&open_dialog), true, true),
            Some(Dialog::SignIn)
        );
        assert_eq!(flow_race.pending_new_chat_hint(), Some((true, true)));
        assert_eq!(
            flow_race.on_sign_in_succeeded(),
            SignInSuccessAction::AutoStartChat {
                id: race_id,
                pending: PendingNewChat {
                    auto_start: true,
                    ..draft.clone()
                },
            }
        );

        // Explicit `start_chat` SignInRequired works even when `declined_sign_in == true`.
        assert_eq!(
            flow.on_start_chat_sign_in_required(submit_id, draft.clone()),
            Dialog::SignIn
        );
        assert_eq!(flow.pending_new_chat_hint(), Some((true, true)));

        // Sign-in succeeds -> triggers AutoStartChat while keeping draft until start_chat ends.
        let expected_auto = PendingNewChat {
            auto_start: true,
            ..draft.clone()
        };
        assert_eq!(
            flow.on_sign_in_succeeded(),
            SignInSuccessAction::AutoStartChat {
                id: submit_id,
                pending: expected_auto.clone(),
            }
        );

        // If start_chat still hits SignInRequired, draft stays intact for another retry.
        assert_eq!(
            flow.on_auto_start_finished(submit_id, false, true),
            (false, None)
        );
        assert_eq!(flow.pending_new_chat_hint(), Some((true, true)));

        // If start_chat fails with another error, NewChat reopens prefilled.
        assert_eq!(
            flow.on_auto_start_finished(submit_id, false, false),
            (false, Some(open_dialog.clone()))
        );
        assert_eq!(flow.pending_new_chat_hint(), None);

        // Successful AutoStartChat closes SignInDialog and clears pending state; a stale
        // submission ID cannot clobber a newer pending draft or submission.
        let submit_id_2 = flow.begin_new_chat_submit(draft.clone());
        assert_eq!(
            flow.on_start_chat_sign_in_required(submit_id_2, draft.clone()),
            Dialog::SignIn
        );
        assert_eq!(
            flow.on_auto_start_finished(submit_id, true, false),
            (false, None)
        );
        assert_eq!(
            flow.on_auto_start_finished(submit_id, false, false),
            (false, None)
        );
        assert_eq!(flow.pending_auto_start_id(), Some(submit_id_2));
        assert_eq!(
            flow.on_sign_in_succeeded(),
            SignInSuccessAction::AutoStartChat {
                id: submit_id_2,
                pending: expected_auto,
            }
        );
        assert_eq!(
            flow.on_auto_start_finished(submit_id_2, true, false),
            (true, None)
        );
        assert_eq!(flow.pending_new_chat_hint(), None);

        // Cancelling SignInDialog in Case B restores NewChat with invitation intact.
        let submit_id_3 = flow.begin_new_chat_submit(draft.clone());
        assert_eq!(
            flow.on_start_chat_sign_in_required(submit_id_3, draft.clone()),
            Dialog::SignIn
        );
        assert_eq!(
            flow.on_dismiss_sign_in(),
            (Some(submit_id_3), Some(open_dialog.clone()))
        );
        assert_eq!(flow.pending_new_chat_hint(), None);

        // If chat was already persisted and only sending greeting hit SignInRequired, pending
        // NewChat is cleared so signing in or dismissing does not re-open NewChat.
        flow.reset_declined();
        let submit_id_4 = flow.begin_new_chat_submit(draft);
        assert_eq!(
            flow.on_ask_sign_in(Some(&open_dialog), true, true),
            Some(Dialog::SignIn)
        );
        assert_eq!(
            flow.on_chat_created_greeting_needs_sign_in(submit_id_4),
            Some(Dialog::SignIn)
        );
        // Once dismissed/cancelled, a late greeting SignInRequired MUST NOT reopen SignIn.
        assert_eq!(
            flow.on_chat_created_greeting_needs_sign_in(submit_id_4),
            None
        );
        assert_eq!(flow.pending_new_chat_hint(), None);
        assert_eq!(flow.on_sign_in_succeeded(), SignInSuccessAction::Close);

        // Backing out of `Dialog::SignIn` via browser Back records the decline without restoring
        // any cancelled draft.
        let mut back_flow = SignInFlow::default();
        let back_id = back_flow.begin_new_chat_submit(PendingNewChat {
            key: "peer-key-789".into(),
            name: "Carol".into(),
            server: None,
            auto_start: true,
        });
        assert_eq!(
            back_flow.on_start_chat_sign_in_required(
                back_id,
                PendingNewChat {
                    key: "peer-key-789".into(),
                    name: "Carol".into(),
                    server: None,
                    auto_start: true,
                },
            ),
            Dialog::SignIn
        );
        assert_eq!(back_flow.cancel_active_submissions(), vec![back_id]);
        back_flow.decline_background_prompts();
        assert_eq!(back_flow.pending_new_chat_hint(), None);
        assert_eq!(back_flow.on_ask_sign_in(None, true, true), None);
        assert_eq!(
            back_flow.on_ask_sign_in(None, true, false),
            Some(Dialog::SignIn)
        );

        let mut non_auto_flow = SignInFlow::default();
        let idle_dialog = Dialog::NewChat {
            key: "peer-key-idle".into(),
            name: "Idle".into(),
            server: None,
        };
        assert_eq!(
            non_auto_flow.on_ask_sign_in(Some(&idle_dialog), true, true),
            Some(Dialog::SignIn)
        );
        assert_eq!(non_auto_flow.pending_new_chat_hint(), Some((false, true)));
        assert_eq!(non_auto_flow.cancel_active_submissions(), Vec::<u64>::new());
        assert_eq!(non_auto_flow.pending_new_chat_hint(), None);
        assert_eq!(
            non_auto_flow.on_sign_in_succeeded(),
            SignInSuccessAction::Close
        );

        let mut cancel_flow = SignInFlow::default();
        cancel_flow.on_new_chat_mounted("peer-key-esc".into(), "Escaped".into(), None);
        let esc_id = cancel_flow.begin_new_chat_submit(PendingNewChat {
            key: "peer-key-esc".into(),
            name: "Escaped".into(),
            server: None,
            auto_start: true,
        });
        assert_eq!(cancel_flow.cancel_active_submissions(), vec![esc_id]);
        assert_eq!(
            cancel_flow.on_ask_sign_in(None, true, true),
            Some(Dialog::SignIn)
        );
        assert_eq!(cancel_flow.pending_new_chat_hint(), None);
        assert_eq!(
            cancel_flow.on_sign_in_succeeded(),
            SignInSuccessAction::Close
        );
    }

    #[test]
    fn call_log_view_and_duration_formatting_and_remote_file_voice_helpers() {
        assert_eq!(format_duration_secs(0), "0:00");
        assert_eq!(format_duration_secs(42), "0:42");
        assert_eq!(format_duration_secs(252), "4:12");
        assert_eq!(format_duration_secs(3_909), "1:05:09");
        assert_eq!(format_duration_ms(0), "0:00");
        assert_eq!(format_duration_ms(14_999), "0:14");
        assert_eq!(format_duration_ms(65_000), "1:05");

        assert_eq!(
            CallLogView {
                video: true,
                outgoing: true,
                outcome: CallLogOutcome::Completed,
                duration_secs: Some(252),
            }
            .summary(),
            "Video call · 4:12"
        );
        assert_eq!(
            CallLogView {
                video: false,
                outgoing: false,
                outcome: CallLogOutcome::Completed,
                duration_secs: Some(42),
            }
            .summary(),
            "Voice call · 0:42"
        );
        assert_eq!(
            CallLogView {
                video: true,
                outgoing: false,
                outcome: CallLogOutcome::Completed,
                duration_secs: None,
            }
            .summary(),
            "Video call"
        );
        assert_eq!(
            CallLogView {
                video: true,
                outgoing: false,
                outcome: CallLogOutcome::Missed,
                duration_secs: None,
            }
            .summary(),
            "Missed video call"
        );
        assert_eq!(
            CallLogView {
                video: false,
                outgoing: false,
                outcome: CallLogOutcome::Missed,
                duration_secs: None,
            }
            .summary(),
            "Missed voice call"
        );
        assert_eq!(
            CallLogView {
                video: false,
                outgoing: false,
                outcome: CallLogOutcome::Declined,
                duration_secs: None,
            }
            .summary(),
            "Declined voice call"
        );
        assert_eq!(
            CallLogView {
                video: false,
                outgoing: true,
                outcome: CallLogOutcome::Busy,
                duration_secs: None,
            }
            .summary(),
            "Busy voice call"
        );
        assert_eq!(
            CallLogView {
                video: true,
                outgoing: true,
                outcome: CallLogOutcome::Failed,
                duration_secs: None,
            }
            .summary(),
            "Failed video call"
        );

        let remote = RemoteFile {
            peer: AccountId::from_bytes([0x55; 32]),
            conversation_gen: 1,
            index: 7,
            pointer: AttachmentPointer {
                id: vec![0xAA; 16],
                key: vec![0x11; 32],
                size: 4_096,
                name: "voice-1.ogg".into(),
                mime: "audio/ogg".into(),
                expires: 0,
                voice_note: true,
                duration_ms: 14_200,
                waveform: vec![10, 80, 200, 40],
            },
            clock: 9,
            gone: false,
        };
        assert!(remote.is_voice_note());
        assert_eq!(remote.duration_ms(), 14_200);
        assert_eq!(remote.waveform(), &[10, 80, 200, 40]);
    }

    #[test]
    fn sign_in_parse_json_validates_explicit_signed_out_subject_and_expiry() {
        let now_ms = 1_700_000_000_000;
        // Explicit signed-out response `{}` returns Ok(None).
        assert_eq!(SignIn::parse_json("{}", now_ms), Ok(None));
        // Valid password session in the future returns Ok(Some).
        let valid = format!(r#"{{"subject":"password","expires":{}}}"#, now_ms + 60_000);
        assert_eq!(
            SignIn::parse_json(&valid, now_ms),
            Ok(Some(SignIn {
                subject: "password".to_string(),
                expires: now_ms + 60_000,
            }))
        );
        // Malformed JSON returns InvalidJson (never silently None).
        assert_eq!(
            SignIn::parse_json("{not-json", now_ms),
            Err(AuthResponseError::InvalidJson)
        );
        // Missing fields or unknown subjects fail closed.
        assert!(matches!(
            SignIn::parse_json(r#"{"subject":"password"}"#, now_ms),
            Err(AuthResponseError::InvalidFormat(_))
        ));
        assert!(matches!(
            SignIn::parse_json(r#"{"subject":"evil","expires":1800000000000}"#, now_ms),
            Err(AuthResponseError::InvalidFormat(_))
        ));
        assert!(matches!(
            SignIn::parse_json("[]", now_ms),
            Err(AuthResponseError::InvalidFormat(_))
        ));
        // Expired timestamps are rejected.
        let expired = format!(r#"{{"subject":"password","expires":{now_ms}}}"#);
        assert_eq!(
            SignIn::parse_json(&expired, now_ms),
            Err(AuthResponseError::Expired)
        );
        // Unknown fields and duplicate keys are strictly rejected.
        let extra = format!(
            r#"{{"subject":"password","expires":{},"extra":true}}"#,
            now_ms + 60_000
        );
        assert!(matches!(
            SignIn::parse_json(&extra, now_ms),
            Err(AuthResponseError::InvalidFormat(_))
        ));
        let dup_subject = format!(
            r#"{{"subject":"evil","subject":"password","expires":{}}}"#,
            now_ms + 60_000
        );
        assert!(matches!(
            SignIn::parse_json(&dup_subject, now_ms),
            Err(AuthResponseError::InvalidFormat(_))
        ));
        let dup_expires = format!(
            r#"{{"subject":"password","expires":1,"expires":{}}}"#,
            now_ms + 60_000
        );
        assert!(matches!(
            SignIn::parse_json(&dup_expires, now_ms),
            Err(AuthResponseError::InvalidFormat(_))
        ));
    }

    #[test]
    fn sign_in_flow_separates_queued_invitations_from_active_auto_start_submissions() {
        let mut flow = SignInFlow::default();
        let submitted = PendingNewChat {
            key: "submitted-peer".into(),
            name: "Alice".into(),
            server: None,
            auto_start: true,
        };
        let sub_id = flow.begin_new_chat_submit(submitted.clone());
        assert_eq!(
            flow.on_start_chat_sign_in_required(sub_id, submitted.clone()),
            Dialog::SignIn
        );

        // A PWA invitation arrives while Dialog::SignIn is open for the submitted auto-start draft.
        let pwa_invite = Dialog::NewChat {
            key: "pwa-peer".into(),
            name: "Bob".into(),
            server: Some("https://other.example".into()),
        };
        assert_eq!(
            flow.on_launch_invitation(pwa_invite.clone(), true, Some(false), Some(&Dialog::SignIn)),
            None
        );
        // The submitted auto-start draft MUST remain intact!
        assert_eq!(flow.pending_auto_start_id(), Some(sub_id));
        assert_eq!(
            flow.on_sign_in_succeeded(),
            SignInSuccessAction::AutoStartChat {
                id: sub_id,
                pending: submitted,
            }
        );
        // Once the submitted auto-start succeeds, the queued PWA invitation opens automatically!
        assert_eq!(
            flow.on_auto_start_finished(sub_id, true, false),
            (false, Some(pwa_invite.clone()))
        );

        // Direct NewChat submission MUST NOT be switched to SignIn by an incoming launch while
        // submitting, and MUST drain its queued invitation upon succeeding.
        let mut direct_flow = SignInFlow::default();
        let active_draft = PendingNewChat {
            key: "active-peer".into(),
            name: "Carol".into(),
            server: None,
            auto_start: true,
        };
        let active_id = direct_flow.begin_new_chat_submit(active_draft.clone());
        let active_dialog = active_draft.into_dialog();
        assert_eq!(
            direct_flow.on_launch_invitation(
                pwa_invite.clone(),
                true,
                Some(false),
                Some(&active_dialog),
            ),
            None,
            "incoming launch must never switch away from an actively submitting NewChat dialog"
        );
        // If Phase 5 hit secondary SignInRequired, queued invitation stays behind SignIn.
        assert_eq!(
            direct_flow.on_new_chat_submit_succeeded(active_id, Some(&Dialog::SignIn)),
            None
        );
        assert_eq!(
            direct_flow.on_sign_in_succeeded(),
            SignInSuccessAction::ReopenNewChat(pwa_invite.clone())
        );

        // On normal direct submission success, queued invitation drains cleanly.
        let active_id_2 = direct_flow.begin_new_chat_submit(PendingNewChat {
            key: "active-peer-2".into(),
            name: "Dave".into(),
            server: None,
            auto_start: true,
        });
        assert_eq!(
            direct_flow.on_launch_invitation(
                pwa_invite.clone(),
                true,
                Some(true),
                Some(&active_dialog),
            ),
            None
        );
        assert_eq!(
            direct_flow.on_new_chat_submit_succeeded(active_id_2, Some(&active_dialog)),
            Some(pwa_invite)
        );
    }

    #[test]
    fn debug_formatting_redacts_sensitive_fields_and_log_bounds_bytes() {
        let secret_msg = Body::Text("super-secret-plaintext".into());
        let dbg = format!("{secret_msg:?}");
        assert!(!dbg.contains("super-secret-plaintext"), "{dbg}");

        let att = Attachment {
            name: "top-secret-payroll.pdf".into(),
            mime: "application/pdf".into(),
            data: Arc::new(Zeroizing::new(vec![1, 2, 3])),
        };
        let att_dbg = format!("{att:?}");
        assert!(!att_dbg.contains("top-secret-payroll.pdf"), "{att_dbg}");

        let streamed = Streamed {
            url: "/media/deadbeef0123456789abcdef01234567".into(),
            remote: RemoteFile {
                peer: AccountId::from_bytes([1; 32]),
                conversation_gen: 1,
                index: 1,
                pointer: AttachmentPointer::default(),
                clock: 1,
                gone: false,
            },
            video: true,
        };
        let stream_dbg = format!("{streamed:?}");
        assert!(!stream_dbg.contains("deadbeef"), "{stream_dbg}");

        let paused = UploadState::Paused("failed to read secret-tax-return-2026.pdf".into());
        let paused_dbg = format!("{paused:?}");
        assert!(paused_dbg.contains("Paused"));
        assert!(
            !paused_dbg.contains("secret-tax-return-2026.pdf"),
            "{paused_dbg}"
        );

        let owner = Owner::new();
        owner.with(|| {
            let ui = Ui::new();
            for i in 0..120 {
                ui.log(format!("entry-{i} {}", "x".repeat(300)));
            }
            let (count, total_bytes, ids_strictly_ascending) = ui.log.with_untracked(|entries| {
                let asc = entries.windows(2).all(|w| w[0].0 < w[1].0);
                (
                    entries.len(),
                    entries.iter().map(|(_, _, s)| s.len()).sum::<usize>(),
                    asc,
                )
            });
            assert!(count <= MAX_ACTIVITY_LOG_ENTRIES);
            assert!(ids_strictly_ascending);
            assert!(
                total_bytes <= MAX_ACTIVITY_LOG_BYTES,
                "total_bytes={total_bytes}"
            );
        });
    }

    #[test]
    fn ui_upload_index_volatile_drafts_and_settings_ops_stay_synchronized() {
        let owner = Owner::new();
        owner.with(|| {
            let ui = Ui::new();
            let peer = AccountId::from_bytes([0x42; 32]);
            let other = AccountId::from_bytes([0x43; 32]);
            let aid = [0xAA; 16];

            // 1. Indexed uploads + held_waiting_file + percent-gated byte updates (`P2 #12`).
            ui.upsert_upload(UploadView {
                attempt_id: aid,
                peer,
                conversation_gen: 7,
                history_index: 3,
                awaiting_allocation: true,
                pause_reason: None,
                name: "report.pdf".into(),
                done: 0,
                size: 1_000,
                state: UploadState::Running,
            });
            assert_eq!(ui.upload_order.get_untracked(), vec![(aid, peer, 7)]);
            assert!(
                ui.held_waiting_file
                    .with_untracked(|s| s.contains(&(peer, 7, 3)))
            );

            // Sub-percent tick (0% -> 0%) updates canonical vec without churning per-attempt signal.
            ui.update_upload_done(&aid, 5);
            assert_eq!(ui.uploads.with_untracked(|u| u[0].done), 5);
            assert_eq!(ui.upload(&aid).unwrap().done, 0);

            // Crossing into 1% updates per-attempt signal immediately.
            ui.update_upload_done(&aid, 15);
            assert_eq!(ui.upload(&aid).unwrap().done, 15);

            // Pausing on SignIn clears held_waiting_file so pending status switches to sign-in.
            assert_eq!(
                ui.pause_upload_if_active(&aid, "sign in".into(), UploadPauseReason::SignIn),
                Some(true)
            );
            assert!(
                !ui.held_waiting_file
                    .with_untracked(|s| s.contains(&(peer, 7, 3)))
            );

            // Second upload exercises O(1) slot shifting when the first upload is removed.
            let aid2 = [0xBB; 16];
            ui.upsert_upload(UploadView {
                attempt_id: aid2,
                peer: other,
                conversation_gen: 1,
                history_index: 9,
                awaiting_allocation: false,
                pause_reason: None,
                name: "deck.pdf".into(),
                done: 0,
                size: 1_000,
                state: UploadState::Running,
            });
            ui.remove_upload(&aid);
            assert_eq!(ui.upload_order.get_untracked(), vec![(aid2, other, 1)]);
            assert!(ui.upload(&aid).is_none());
            ui.update_upload_done(&aid2, 200);
            assert_eq!(ui.upload(&aid2).unwrap().done, 200);
            ui.remove_uploads_for_peer(&other);
            assert!(ui.upload_order.with_untracked(Vec::is_empty));
            assert!(ui.uploads_slots.with_untracked(HashMap::is_empty));

            // 2. Volatile drafts + recovery slot reservation + non-evicting overflow (`P2 #8`).
            ui.set_draft(peer, 7, "hello draft".into());
            ui.set_draft(other, 1, "other draft".into());
            for i in 0..MAX_FAILED_DRAFTS {
                assert!(ui.try_reserve_draft_recovery_slot());
                ui.release_draft_recovery_slots(1);
                ui.push_failed_draft(FailedDraft {
                    id: (i + 1) as u64,
                    peer,
                    conversation_gen: 7,
                    text: format!("unsaved-{i}"),
                    error: "quota exceeded".into(),
                });
            }
            assert!(
                !ui.try_reserve_draft_recovery_slot(),
                "must reject new reservations once recovery capacity is full"
            );
            // Direct overflow push preserves unsaved text in conversation draft instead of evicting.
            ui.push_failed_draft(FailedDraft {
                id: 999,
                peer: other,
                conversation_gen: 1,
                text: "overflow-saved".into(),
                error: "quota exceeded".into(),
            });
            assert_eq!(ui.failed_drafts.with_untracked(Vec::len), MAX_FAILED_DRAFTS);
            assert_eq!(ui.draft(other, 1), "other draft\n\noverflow-saved");
            assert_eq!(ui.draft(peer, 7), "hello draft");
            ui.clear_drafts_for_peer(&peer);
            assert_eq!(ui.draft(peer, 7), "");
            assert!(ui.failed_drafts.with_untracked(Vec::is_empty));
            assert!(ui.try_reserve_draft_recovery_slot());
            ui.release_draft_recovery_slots(1);

            // 3. Vault-scoped Settings ops, rotation_status busy check, and concurrent `/auth`
            //    probe ordering (`P2 #12`, `P3`).
            ui.settings_ops
                .update(|ops| ops.rotation_status = Some("Signing…".into()));
            assert!(
                ui.is_settings_busy(),
                "rotation_status must mark Settings busy even before cert_rotating flips"
            );
            ui.settings_ops.update(|ops| ops.rotation_status = None);
            assert!(!ui.is_settings_busy());

            let probe1 = ui.begin_server_sign_in_probe().unwrap();
            let probe2 = ui.begin_server_sign_in_probe().unwrap();
            assert!(probe2 > probe1);
            ui.finish_server_sign_in_probe(probe2, Ok(None));
            ui.finish_server_sign_in_probe(probe1, Err("stale slow timeout".into()));
            assert_eq!(
                ui.settings_ops.with_untracked(|o| o.server_sign_in.clone()),
                Some(Ok(None)),
                "stale older probe must never overwrite newer probe result"
            );

            ui.settings_ops.update(|ops| ops.sign_out_busy = true);
            assert!(ui.is_settings_busy());
            assert!(ui.begin_server_sign_in_probe().is_none());
            ui.set_server_sign_in_state(Ok(None));
            ui.clear_volatile_session_state();
            assert!(!ui.is_settings_busy());
            assert_eq!(ui.draft(other, 1), "");
        });
    }
}
