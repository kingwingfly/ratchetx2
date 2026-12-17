//! What the page shows: plain data in signals, which the engine keeps up to date.

#[cfg(target_arch = "wasm32")]
use std::time::Duration;
use std::{collections::HashSet, fmt, sync::Arc};

use leptos::prelude::*;
use pq_identity::{AccountId, RootPublicKey};

use crate::{
    call::bridge::MediaDeviceInfo,
    content::AttachmentPointer,
    preview::Sort,
    theme::{ThemePreference, os_prefers_dark, read_stored_preference},
    util::{now, short},
};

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
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct LastMessage {
    pub kind: LastMessageKind,
    pub outgoing: bool,
    /// Plain text body for `Text`, sanitized filename for media/files, or shared contact label.
    pub text: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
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

#[derive(Debug, Clone, PartialEq)]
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

/// Rendered message row carrying per-row reactive signals for mutable fields (`delivery` on
/// outgoing messages and `body` on remote attachments), avoiding O(N²) rescans of `Ui::messages`
/// as older history pages accumulate.
#[derive(Debug, Clone)]
pub struct MessageRow {
    pub index: u64,
    pub place: u64,
    pub outgoing: bool,
    pub at: u64,
    pub body: Body,
    pub delivery: Delivery,
    pub delivery_signal: Option<RwSignal<Delivery>>,
    pub remote_body_signal: Option<RwSignal<Body>>,
}

impl MessageRow {
    pub fn from_view(view: MessageView) -> Self {
        let delivery_signal = view.outgoing.then(|| RwSignal::new(view.delivery));
        let remote_body_signal =
            matches!(view.body, Body::Remote(_)).then(|| RwSignal::new(view.body.clone()));
        Self {
            index: view.index,
            place: view.place,
            outgoing: view.outgoing,
            at: view.at,
            body: view.body,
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
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct SharedContact {
    /// Permanent 64-byte `SLH-DSA-SHA2-256f` root public key of the shared contact.
    pub root_pk: RootPublicKey,
    pub name: String,
}

impl SharedContact {
    pub fn account_id(&self) -> AccountId {
        self.root_pk.account_id()
    }
}

#[derive(Debug, Clone, PartialEq)]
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
    /// A kind of message this client cannot show.
    Unknown,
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
#[derive(Debug, Clone, PartialEq, Eq)]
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
    pub video_enabled: bool,
    pub screen_sharing: bool,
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

/// Reactive state of an incoming call currently ringing for user acceptance or decline.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IncomingCallUi {
    pub peer: AccountId,
    pub peer_label: String,
    pub call_id_hex: String,
    pub video: bool,
    pub received_at_ms: u64,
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

/// An upload of an attachment to `peer`, as shown in their chat.
/// Keyed by immutable client `attempt_id` across both `WaitingSignIn` and `Uploading` phases.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct UploadView {
    pub attempt_id: [u8; 16],
    pub peer: AccountId,
    pub conversation_gen: u64,
    /// History entry index owned by this upload.
    pub history_index: u64,
    /// `true` while waiting for server sign-in before `StartUpload` allocates a relay blob.
    pub waiting_sign_in: bool,
    pub name: String,
    /// Bytes of the file the server has, or that are on their way, of `size`.
    pub done: u64,
    pub size: u64,
    pub state: UploadState,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum UploadState {
    Running,
    /// Verifying the chosen file's hash before resuming so encrypted chunks cannot reuse a nonce.
    Checking,
    /// The server cannot be reached; it goes on once it can.
    Retrying,
    /// Stopped, for this reason; going on may need the file chosen again.
    Paused(String),
}

/// An attachment in the chat with `peer`.
#[derive(Debug, Clone, PartialEq)]
pub struct RemoteFile {
    pub peer: AccountId,
    /// Its entry in the history.
    pub index: u64,
    pub pointer: AttachmentPointer,
    /// The clock of the message the peer sent it in, to tell the peer once it is downloaded;
    /// 0 for this client's own.
    pub clock: u64,
    /// Whether the attachment is already known to be deleted/missing on the server (`R22-P3-3`).
    pub gone: bool,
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
#[derive(Debug, Clone, PartialEq, Eq)]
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

/// A file of a chat's history, which [`Engine::file`](crate::engine::Engine::file) reads.
#[derive(Debug, Clone, PartialEq)]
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

/// A file sent or received.
#[derive(Clone)]
pub struct Attachment {
    pub name: String,
    /// The MIME type the sender gave; only a hint.
    pub mime: String,
    pub data: Arc<Vec<u8>>,
}

impl fmt::Debug for Attachment {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Attachment")
            .field("name", &self.name)
            .field("mime", &self.mime)
            .field("size", &self.data.len())
            .finish()
    }
}

impl PartialEq for Attachment {
    fn eq(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.data, &other.data) && self.name == other.name
    }
}

/// The dialogs besides the vault's.
#[derive(Debug, Clone, PartialEq, Eq)]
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

/// A pending "New chat" / invitation draft preserved while the user signs in to the server.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingNewChat {
    pub key: String,
    pub name: String,
    pub server: Option<String>,
    /// `true` when the user already clicked Start in `NewChat` and hit `SignInRequired`
    /// (so signing in automatically resumes starting the chat); `false` when sign-in preempted
    /// an opened invitation before submission (so signing in reopens `NewChat` prefilled).
    pub auto_start: bool,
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
}

impl SignInFlow {
    fn next_id(&mut self) -> u64 {
        self.next_submission_id = self.next_submission_id.wrapping_add(1).max(1);
        self.next_submission_id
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
            let id = self.next_id();
            self.pending_new_chat = Some((id, pending));
            return Dialog::SignIn;
        }
        dialog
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
    pub fn on_chat_created_greeting_needs_sign_in(&mut self, submission_id: u64) -> Dialog {
        self.cancel_submission(submission_id);
        Dialog::SignIn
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
    /// the invitation cannot be lost if `start_chat` fails or is interrupted.
    pub fn on_sign_in_succeeded(&mut self) -> SignInSuccessAction {
        self.declined_sign_in = false;
        match &self.pending_new_chat {
            None => SignInSuccessAction::Close,
            Some((id, pending)) if pending.auto_start => SignInSuccessAction::AutoStartChat {
                id: *id,
                pending: pending.clone(),
            },
            Some(_) => {
                let (_, pending) = self.pending_new_chat.take().expect("checked Some");
                SignInSuccessAction::ReopenNewChat(pending.into_dialog())
            }
        }
    }

    /// Complete an `AutoStartChat` attempt after sign-in, scoped strictly to `submission_id` so a
    /// stale error or completion can never discard a newer pending draft or close a newer dialog.
    ///
    /// - `succeeded == true`: clears `pending_new_chat` if it still matches `submission_id` and
    ///   returns `(true, None)` (so the caller closes `SignInDialog`), or `(false, None)` if it
    ///   was already cleared or replaced.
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
                (cancelled, Some(pending.into_dialog()))
            }
            None => (None, None),
        }
    }

    /// Hint metadata for `SignInDialog`: `Some((auto_start, has_key))` when a `NewChat` draft is
    /// waiting behind sign-in.
    pub fn pending_new_chat_hint(&self) -> Option<(bool, bool)> {
        self.pending_new_chat
            .as_ref()
            .map(|(_, pending)| (pending.auto_start, !pending.key.trim().is_empty()))
    }

    /// Submission ID of a pending `auto_start: true` chat waiting behind `SignInDialog`, if any.
    pub fn pending_auto_start_id(&self) -> Option<u64> {
        self.pending_new_chat
            .as_ref()
            .and_then(|(id, pending)| pending.auto_start.then_some(*id))
    }
}

/// Who this browser is signed in to its server as, which storing files there takes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignIn {
    /// Who: `password`, for the server's password.
    pub subject: String,
    /// When it expires, in milliseconds since the Unix epoch.
    pub expires: u64,
}

impl SignIn {
    /// The sign-in the server's answer `json` names, if any.
    pub fn from_json(json: &str) -> Option<Self> {
        let answer: serde_json::Value = serde_json::from_str(json).ok()?;
        Some(Self {
            subject: answer.get("subject")?.as_str()?.to_string(),
            expires: answer.get("expires")?.as_u64()?,
        })
    }
}

/// A file of a chat, as its file browser lists it.
#[derive(Debug, Clone, PartialEq)]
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
    /// The attachments being uploaded, or paused.
    pub uploads: RwSignal<Vec<UploadView>>,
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
    pub contacts: RwSignal<Vec<ContactView>>,
    /// The chat on screen, if any.
    pub open: RwSignal<Option<AccountId>>,
    /// The messages of the chat on screen.
    pub messages: RwSignal<Vec<MessageRow>>,
    /// Whether the currently open chat has earlier history pages before the oldest displayed entry.
    pub has_older_messages: RwSignal<bool>,
    /// Monotonic deletion notification `(seq, peer)` so browser history invalidates deleted-chat
    /// tokens even when the user navigated away before the vault deletion committed.
    pub deleted_peer: RwSignal<Option<(u64, AccountId)>>,
    /// What happened, and when, for the activity list.
    pub log: RwSignal<Vec<(u64, String)>>,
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
    /// Persisted IP-privacy preference forcing `iceTransportPolicy: "relay"` on all calls.
    pub relay_only: RwSignal<bool>,
    /// Active appearance theme preference (`System Auto` vs `Fixed` and selected slots).
    pub theme: RwSignal<ThemePreference>,
    /// Live operating-system `prefers-color-scheme: dark` preference.
    pub os_dark: RwSignal<bool>,
    /// Single-active-player coordination key for inline voice message bubbles.
    pub active_voice_id: RwSignal<Option<String>>,
    /// Next inline voice-message key queued for automatic sequential playback.
    pub voice_autoplay_next: RwSignal<Option<String>>,
}

/// A video or audio attachment playing as it is fetched, from the URL of its stream, see
/// [`Engine::stream`](crate::engine::Engine::stream).
#[derive(Debug, Clone, PartialEq)]
pub struct Streamed {
    pub url: String,
    pub remote: RemoteFile,
    pub video: bool,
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
            held: RwSignal::new(HashSet::new()),
            gone: RwSignal::new(HashSet::new()),
            files_revision: RwSignal::new(0),
            me: RwSignal::new(None),
            contacts: RwSignal::new(vec![]),
            open: RwSignal::new(None),
            messages: RwSignal::new(vec![]),
            has_older_messages: RwSignal::new(false),
            deleted_peer: RwSignal::new(None),
            log: RwSignal::new(vec![]),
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
            theme: RwSignal::new(read_stored_preference()),
            os_dark: RwSignal::new(os_prefers_dark()),
            active_voice_id: RwSignal::new(None),
            voice_autoplay_next: RwSignal::new(None),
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

    /// Add `text` to the activity list.
    pub fn log(&self, text: impl Into<String>) {
        let line = (now(), text.into());
        self.log.update(|log| {
            log.push(line);
            // Recent activity, not a history.
            if log.len() > 100 {
                log.remove(0);
            }
        });
    }

    /// The contact `peer`, as shown.
    pub fn contact(&self, peer: &AccountId) -> Option<ContactView> {
        self.contacts
            .with(|contacts| contacts.iter().find(|c| c.peer == *peer).cloned())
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
            Dialog::SignIn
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
}
