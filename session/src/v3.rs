//! Pure-PQC v3 handshake (`handshake.v3`), unified provisional initial receive (standalone inbox
//! and carried mailbox initials with `SHA-512` deduplication), sealed-sender-lite unified mailbox
//! RPCs (`mailbox.v3`), directional write-token management, and `notify.v3` subscriptions.

use core::fmt;
use std::collections::BTreeSet;

use bytes::Bytes;
use party::Party;
use pq_identity::{AccountId, DelegationCert, RootPublicKey};
use prost::Message as _;
use protocol::{
    MAX_CLOCK_SKEW, MAX_SAFE_INTEGER, NormalizedAudience, PROTOCOL_VERSION,
    auth::AuthContext,
    handshake_v3::{
        AckInitialMessagesV3Request, CapabilityManifestV3, ClaimBundleV3Request,
        GetManifestV3Request, GetServerInfoV3Request, GetServerInfoV3Response, InitialBodyV3,
        ListInitialMessagesV3Request, ListInitialMessagesV3Response, ListedInitialV3,
        LocalHandshakeV3, SendInitialV3Request, SendInitialV3Response,
    },
    limits::MAX_ACK_INITIAL_IDS,
    mailbox_v3::{
        AckMessagesV3Request, CLIENT_MESSAGE_ID_LENGTH, EnvelopeV3, FetchSignedV3Request,
        FetchSignedV3Response, LocalMailboxV3, PEER_SLOT_ID_LENGTH, PushV3Request,
        RegisterWriteTokenV3Request, RevokeWriteTokenV3Request, WRITE_TOKEN_HASH_LENGTH,
        hash_write_token,
    },
};
use ratchetx2::KemSeed;
use subtle::ConstantTimeEq;
use x3dh::{
    HANDSHAKE_ID_LENGTH, InitialInnerPayload, MAX_USER_PAYLOAD_LEN, ProvisionalAccept,
    VerifiedBundle,
};
use zeroize::{ZeroizeOnDrop, Zeroizing};

use crate::{
    Active, Client, MAX_RECEIVE_PAGE, PeerCertPin, Sealed, ServerClock, Session, WriteToken,
    checked_initial_hello,
    error::{Error, ErrorKind, Result},
    extract_hello,
};

/// Lock-free `GetServerInfoV3` probe verifying `server_id == normalize(expected_audience)` and
/// `protocol_version == 3`.
pub async fn check_server_info_v3_with(
    handshake: &impl LocalHandshakeV3,
    expected_audience: &str,
) -> Result<GetServerInfoV3Response> {
    let norm = crate::owner::audience(expected_audience)?;
    let info = handshake
        .get_server_info_v3(GetServerInfoV3Request {})
        .await?;
    if info.server_id != norm.as_str() || info.protocol_version != PROTOCOL_VERSION {
        return Err(ErrorKind::DowngradeDetected.into());
    }
    Ok(info)
}

/// Lock-free transmission of a prepared [`SendInitialV3Request`].
pub async fn send_initial_v3_with(
    handshake: &impl LocalHandshakeV3,
    request: &SendInitialV3Request,
) -> Result<SendInitialV3Response> {
    Ok(handshake.send_initial_v3(request.clone()).await?)
}

/// Verified non-consuming peer manifest and updated [`PeerCertPin`] returned by
/// [`get_peer_manifest_v3_with`] / [`Client::get_peer_manifest_v3`].
#[derive(Debug, Clone)]
pub struct VerifiedPeerManifest {
    /// Verified peer [`CapabilityManifestV3`].
    pub manifest: CapabilityManifestV3,
    /// Updated per-peer certificate & manifest pin to persist.
    pub updated_pin: PeerCertPin,
    /// Relay's compromise-revocation floor for the peer.
    pub revoked_before_seq: u64,
    /// Whether the relay omitted the 50 KB `DelegationCert` because `known_cert_seq` matched.
    pub cert_skipped_from_cache: bool,
}

/// Single-use authorization to claim a bundle after the local certificate runway check.
#[derive(Debug)]
pub struct ClaimTicket {
    cert_expires_at: u64,
    owner: AccountId,
    audience: NormalizedAudience,
    peer: RootPublicKey,
    pin: Option<PeerCertPin>,
}
impl<H> Client<H> {
    /// Check eligibility before dispatching a consumptive bundle claim.
    pub fn claim_ticket(&self, audience: &str, peer: &RootPublicKey) -> Result<ClaimTicket> {
        let (local, relay) = self.clock.trusted_clock_pair()?;
        if !self.has_initial_runway_at(local) || !self.has_initial_runway_at(relay) {
            return Err(ErrorKind::CertRenewalRequired.into());
        }
        self.active_cert()
            .check_freshness_live(relay, MAX_CLOCK_SKEW)
            .map_err(|_| ErrorKind::CertRenewalRequired)?;
        let audience = crate::owner::audience(audience)?;
        Ok(ClaimTicket {
            cert_expires_at: self.active_cert().expires_at(),
            owner: self.account_id,
            audience,
            peer: *peer,
            pin: self.peer_pin(&peer.account_id()).cloned(),
        })
    }
}

/// Verified peer prekey bundle returned by lock-free [`claim_peer_bundle_v3`], ready to complete
/// synchronously with [`Client::finish_prepare_initiate_v3`] or
/// [`Client::finish_prepare_start_again_v3`].
#[derive(Debug)]
pub struct ClaimedPeerBundle {
    owner: AccountId,
    /// Verified `x3dh` v3 prekey bundle (`root_pk`, `op_pk`, `generation`, `manifest_digest`,
    /// `SPK_B`, optional RFC 9162-verified `OPK_B`).
    bundle: VerifiedBundle,
    /// Updated per-peer [`PeerCertPin`] (with cached verified `DelegationCert` and manifest pin).
    updated_pin: PeerCertPin,
    /// Canonical normalized relay audience verified against the peer's manifest.
    audience: String,
    /// Expiry timestamp of the peer's verified manifest (rechecked in Phase 2).
    manifest_expires_at: u64,
    /// Expiry timestamp of the peer's verified delegation certificate (rechecked in Phase 2).
    cert_expires_at: u64,
    /// Whether the relay omitted the 50 KB `DelegationCert` because `known_cert_seq` matched.
    pub cert_skipped_from_cache: bool,
}

impl ClaimedPeerBundle {
    /// Verified bundle and its signed public generation.
    pub fn bundle(&self) -> &VerifiedBundle {
        &self.bundle
    }
    /// Verified peer pin produced by the claim.
    pub fn updated_pin(&self) -> &PeerCertPin {
        &self.updated_pin
    }
}

/// Result of [`Client::prepare_initiate_v3`] or [`Client::finish_prepare_initiate_v3`]:
/// persist `session.state()` and `client.state()`, register `inbound_token_hash` (`WT_B_to_A`)
/// on our relay, and then transmit `request` via [`Client::send_prepared_initiate_v3`].
#[derive(Debug)]
pub struct PreparedInitiateV3<M> {
    /// Newly established pure-PQC v3 session (Turn-1 message #0 already consumed by the initial
    /// message; next `Session::encrypt` emits Turn-1 message #1).
    pub session: Session<M>,
    /// `SendInitialV3Request` carrying `InitialBodyV3` (~10–18 KB, NO inline `cert_A`).
    pub request: SendInitialV3Request,
    /// Deterministic 32-byte `handshake_id` for retries, tombstones, and tie-breaking.
    pub handshake_id: [u8; HANDSHAKE_ID_LENGTH],
    /// `SHA-512("mailbox.v3/write-token\0" || WT_B_to_A)` to register on our mailbox relay so the
    /// peer can reply.
    pub inbound_token_hash: [u8; WRITE_TOKEN_HASH_LENGTH],
}

/// Result of [`Client::begin_accept_initial_v3`] (Step 1 of unified provisional initial receive).
#[derive(Debug)]
pub enum ProvisionalInitialOutcome {
    /// This exact `InitialBodyV3` (`carried_digest`) was already committed previously (e.g.
    /// delivered both via standalone inbox and via one or more carried `PushV3` envelopes, or
    /// replayed after a post-persist/pre-ack crash).
    Duplicate {
        /// 64-byte `SHA-512` digest of the normalized initial message (`InitialBodyV3::carried_digest`).
        initial_digest: [u8; 64],
    },
    /// Outer bounds, SPK-only replay check, `ML-KEM-1024` decapsulation, and `first_message` AEAD
    /// all passed without consuming any OPK or mutating [`ClientState`](crate::ClientState).
    /// Proceed to [`fetch_and_verify_sender_cert_v3`] (or [`verify_sender_cert_offline`]) and
    /// commit via [`Client::commit_accept_initial_v3`].
    Provisional(Box<ProvisionalInboundInitial>),
}

/// Provisional responder-side session state held between Step 1
/// ([`Client::begin_accept_initial_v3`]) and Step 3 ([`Client::commit_accept_initial_v3`]).
///
/// Zeroizes all derived handshake and ratchet secrets on drop; [`Debug`] redacts secrets and
/// plaintext payload bytes.
pub struct ProvisionalInboundInitial {
    pub(crate) provisional: ProvisionalAccept,
    pub(crate) party: Party,
    pub(crate) inner: InitialInnerPayload,
    pub(crate) enqueued_at: u64,
    pub(crate) inbox_id: u64,
    pub(crate) initial_digest: [u8; 64],
    pub(crate) audience: String,
    pub(crate) incoming_session_seq: u64,
}

impl ZeroizeOnDrop for ProvisionalInboundInitial {}

impl fmt::Debug for ProvisionalInboundInitial {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ProvisionalInboundInitial")
            .field("sender_account_id", &self.provisional.sender_account_id())
            .field("cert_seq_a", &self.inner.cert_seq_a)
            .field("enqueued_at", &self.enqueued_at)
            .field("inbox_id", &self.inbox_id)
            .field("uses_opk", &self.provisional.uses_opk())
            .finish_non_exhaustive()
    }
}

impl ProvisionalInboundInitial {
    /// Sender's declared 32-byte [`AccountId`] (authenticated only after Step 2 succeeds).
    #[must_use]
    pub const fn sender_account_id(&self) -> AccountId {
        self.provisional.sender_account_id()
    }

    /// Sender's declared `DelegationCert` sequence number from `InitialInnerPayload`.
    #[must_use]
    pub const fn cert_seq_a(&self) -> u64 {
        self.inner.cert_seq_a
    }

    /// Sender's declared 64-byte `DelegationCert::cert_digest` from `InitialInnerPayload`.
    #[must_use]
    pub const fn cert_digest_a(&self) -> &[u8; pq_identity::CERT_DIGEST_LENGTH] {
        &self.inner.cert_digest_a
    }

    /// Relay-assigned enqueue timestamp (ms since Unix epoch) used for certificate freshness and
    /// `superseded_at` checks.
    #[must_use]
    pub const fn enqueued_at(&self) -> u64 {
        self.enqueued_at
    }

    /// Relay-assigned inbox ID (`0` when carried inside a mailbox envelope).
    #[must_use]
    pub const fn inbox_id(&self) -> u64 {
        self.inbox_id
    }

    /// Canonical 64-byte `SHA-512` deduplication digest (`InitialBodyV3::carried_digest`).
    #[must_use]
    pub const fn initial_digest(&self) -> &[u8; 64] {
        &self.initial_digest
    }

    /// Deterministic 32-byte `handshake_id`.
    #[must_use]
    pub const fn handshake_id(&self) -> &[u8; HANDSHAKE_ID_LENGTH] {
        &self.provisional.agreement().handshake_id
    }

    /// Canonical relay audience bound into `TH_pre`.
    #[must_use]
    pub fn audience(&self) -> &str {
        &self.audience
    }
}

/// Verified sender [`DelegationCert`] and updated [`PeerCertPin`] produced by Step 2
/// ([`fetch_and_verify_sender_cert_v3`] or [`verify_sender_cert_offline`]) after all 6 §5.2
/// checks have passed.
#[derive(Debug)]
pub struct VerifiedInboundInitial {
    accepted: x3dh::AuthenticatedAccept,
    cert: DelegationCert,
    updated_pin: PeerCertPin,
    revoked_before_seq: u64,
    superseded_at: Option<u64>,
    cert_skipped_from_cache: bool,
    enqueued_at: u64,
    initial_digest: [u8; 64],
    party: Party,
    incoming_session_seq: u64,
}

impl VerifiedInboundInitial {
    /// Monotone pin computed after sender authentication.
    pub fn updated_pin(&self) -> &PeerCertPin {
        &self.updated_pin
    }
    /// Effective revocation floor observed while verifying this initial.
    pub fn revoked_before_seq(&self) -> u64 {
        self.revoked_before_seq
    }
}

/// Committed result of accepting an `InitialBodyV3` via [`Client::commit_accept_initial_v3`] /
/// [`Client::accept_initial_v3`].
///
/// Its [`Debug`] implementation redacts `first_message` plaintext bytes.
pub struct AcceptedInitial<M> {
    /// Newly established pure-PQC v3 session (merge into existing chat with
    /// [`Session::accept_replacement`] or [`Session::keep`]).
    pub session: Session<M>,
    /// Decrypted and Stage-2 authenticated `user_payload` carried inside Turn-1 message `#0`.
    pub first_message: Vec<u8>,
    /// Authenticated 64-byte `SLH-DSA-SHA2-256f` root public key of the sender.
    pub sender_root_pk: RootPublicKey,
    /// Authenticated 32-byte [`AccountId`] of the sender.
    pub sender_account_id: AccountId,
    /// `cert_seq` of the sender's verified delegation certificate.
    pub cert_seq: u64,
    /// Deterministic 32-byte `handshake_id`.
    pub handshake_id: [u8; HANDSHAKE_ID_LENGTH],
    /// `SHA-512("mailbox.v3/write-token\0" || WT_A_to_B)` to register on our mailbox relay to
    /// authorize the sender's subsequent pushes.
    pub inbound_token_hash: [u8; WRITE_TOKEN_HASH_LENGTH],
    /// 64-byte `SHA-512` deduplication digest of the accepted initial message.
    pub initial_digest: [u8; 64],
    /// Whether the relay skipped sending the 50 KB `DelegationCert` via `known_cert_seq`.
    pub cert_skipped_from_cache: bool,
}

impl<M: fmt::Debug> fmt::Debug for AcceptedInitial<M> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AcceptedInitial")
            .field("session", &self.session)
            .field("first_message_len", &self.first_message.len())
            .field("sender_account_id", &self.sender_account_id)
            .field("cert_seq", &self.cert_seq)
            .field("cert_skipped_from_cache", &self.cert_skipped_from_cache)
            .finish_non_exhaustive()
    }
}

/// Outcome of unified [`Client::accept_initial_v3`] / [`Client::accept_carried_initial_v3`].
#[derive(Debug)]
pub enum AcceptInitialOutcome<M> {
    /// Initial message passed all 6 §5.2 checks and was committed atomically.
    Accepted(Box<AcceptedInitial<M>>),
    /// Exact duplicate of an already-committed initial message (`SHA-512` dedup hit).
    Duplicate {
        /// 64-byte `SHA-512` digest of the duplicate initial message.
        initial_digest: [u8; 64],
    },
}

/// Validated page returned by [`Client::list_initial_messages_v3`] or
/// [`parse_listed_initial_messages_v3`].
#[derive(Debug, Clone)]
pub struct ListedInitialMessages {
    /// Structurally valid pending [`InitialBodyV3`]s, oldest first.
    pub messages: Vec<ListedInitialV3>,
    /// Inbox IDs of malformed entries that can never be accepted and are safe to acknowledge.
    pub malformed_ids: Vec<u64>,
    /// Highest validated inbox ID (`1..=MAX_SAFE_INTEGER`) observed on this page for cursor
    /// pagination.
    pub next_after_id: Option<u64>,
    /// Whether additional pending initial messages remain after this page.
    pub has_more: bool,
}

/// Batch result from [`Client::accept_listed_v3`].
///
/// Persist [`Client::state`] and every session in `accepted` durably BEFORE acknowledging
/// `ack_ids` via [`Client::ack_initial_messages_v3`].
///
/// Transient errors (e.g. relay unreachable during `GetManifestV3` or `ClockSkew`) are placed in
/// `transient_errors` and EXCLUDED from `ack_ids` so valid pending initials are never lost.
#[derive(Debug)]
pub struct AcceptedInboxBatch<M> {
    /// Initial messages accepted and committed locally (with OPKs consumed / SPK replays saved).
    pub accepted: Vec<AcceptedInitial<M>>,
    /// Inbox IDs safe to acknowledge after durable persistence: malformed IDs, accepted IDs,
    /// duplicate/replayed IDs (`replayed_ids`), and permanent local/crypto rejections.
    pub ack_ids: Vec<u64>,
    /// Inbox IDs recognized as already committed (`processed_initial_digests` hit or SPK-only
    /// `Replayed`); already included in `ack_ids`.
    pub replayed_ids: Vec<u64>,
    /// Permanently rejected inbox items `(id, claimed_sender_account_id, error)`; already
    /// included in `ack_ids`.
    pub rejected: Vec<(u64, AccountId, Error)>,
    /// Transient failures `(id, claimed_sender_account_id, error)` NOT included in `ack_ids` so
    /// the caller can retry later.
    pub transient_errors: Vec<(u64, AccountId, Error)>,
    /// Cursor for fetching the next page.
    pub next_after_id: Option<u64>,
    /// Whether additional inbox pages remain.
    pub has_more: bool,
}

/// One validated page fetched from the recipient's unified v3 mailbox via
/// [`Client::fetch_mailbox_v3`].
#[derive(Debug, Clone)]
pub struct MailboxPage {
    /// Envelopes in strictly ascending `sequence` order (`> mailbox_cursor`,
    /// `<= MAX_SAFE_INTEGER`), each carrying a 64-byte `SHA-512` `token_hash`, inline encrypted
    /// message, and optional carried [`InitialBodyV3`].
    pub messages: Vec<EnvelopeV3>,
    /// Whether additional messages remain on the server after the last returned envelope.
    pub has_more: bool,
    /// The `ack_up_to_sequence` watermark piggybacked on `FetchSignedV3` (`0` if none).
    pub piggybacked_ack: u64,
}

impl MailboxPage {
    /// Highest sequence number present on this page, if non-empty.
    #[must_use]
    pub fn last_sequence(&self) -> Option<u64> {
        self.messages.last().map(|env| env.sequence)
    }
}

/// Helper: check live certificate freshness against bounded `(local_now, server_now)`.
///
/// Validates full live freshness against `server_now` AND refuses expiration against `local_now`
/// so a compromised relay cannot make an expired certificate look fresh while avoiding false
/// `CertNotYetValid` rejections on freshly issued certs when `local_now` lags slightly behind
/// `server_now` within `DEFAULT_MAX_TRUSTED_DRIFT_MS`.
fn check_cert_live_bounded(cert: &DelegationCert, local_now: u64, server_now: u64) -> Result<()> {
    cert.check_freshness_live(server_now, MAX_CLOCK_SKEW)?;
    if u128::from(local_now) >= u128::from(cert.expires_at()) + u128::from(MAX_CLOCK_SKEW) {
        return Err(ErrorKind::CertExpired.into());
    }
    Ok(())
}

/// Helper: check manifest freshness against bounded `(local_now, server_now)`.
fn check_manifest_live_bounded(
    manifest: &CapabilityManifestV3,
    local_now: u64,
    server_now: u64,
) -> Result<()> {
    manifest
        .check_window(server_now)
        .map_err(|e| Error::new(ErrorKind::PeerManifestExpired, e))?;
    if manifest.expires_at <= local_now {
        return Err(ErrorKind::PeerManifestExpired.into());
    }
    Ok(())
}

/// Resolve and verify an active peer `DelegationCert` returned (or omitted via `known_cert_seq`)
/// by `GetManifestV3` or `ClaimBundleV3`.
fn resolve_and_verify_peer_active_cert(
    peer_root_pk: &RootPublicKey,
    response_cert_seq: u64,
    revoked_before_seq: u64,
    wire_cert: Option<DelegationCert>,
    existing_pin: Option<&PeerCertPin>,
    local_now: u64,
    server_now: u64,
) -> Result<(
    DelegationCert,
    PeerCertPin,
    pq_identity::manifest::VerifiedLiveCert,
)> {
    let peer_account_id = peer_root_pk.account_id();
    if response_cert_seq == 0 || response_cert_seq > MAX_SAFE_INTEGER {
        return Err(ErrorKind::InvalidResponse.into());
    }
    if revoked_before_seq > MAX_SAFE_INTEGER {
        return Err(ErrorKind::InvalidResponse.into());
    }
    if let Some(pin) = existing_pin
        && pin.root_pk != *peer_root_pk
    {
        return Err(ErrorKind::UnexpectedPeer.into());
    }
    let effective_revoked = existing_pin
        .map_or(0, |p| p.revoked_before_seq)
        .max(revoked_before_seq);
    if response_cert_seq < effective_revoked {
        return Err(ErrorKind::CertRevoked.into());
    }

    let cert = match wire_cert {
        Some(cert) => {
            if cert.cert_seq() != response_cert_seq {
                return Err(ErrorKind::InvalidResponse.into());
            }
            cert
        }
        None => {
            let cached = existing_pin
                .and_then(|p| p.cached_cert.as_ref())
                .filter(|c| c.cert_seq() == response_cert_seq)
                .ok_or(ErrorKind::InvalidResponse)?;
            cached.clone()
        }
    };

    // 1. Cheap structural + root/account binding checks first.
    cert.validate_cheap(Some(&peer_account_id), Some(peer_root_pk))?;
    // 2. Anti-rollback / full-field anti-equivocation check BEFORE clock/signature work.
    if let Some(pq_pin) = existing_pin.and_then(PeerCertPin::as_pq_cert_pin) {
        pq_pin.check_live(&cert)?;
    }
    // 3. Live freshness against bounded local & server clock pair.
    check_cert_live_bounded(&cert, local_now, server_now)?;
    let live = pq_identity::manifest::VerifiedLiveCert::verify(
        &cert,
        peer_root_pk,
        &peer_account_id,
        None,
        server_now,
    )?;

    let mut updated_pin = existing_pin
        .cloned()
        .unwrap_or_else(|| PeerCertPin::from_root_pk(*peer_root_pk));
    updated_pin.apply_live_cert(&cert, effective_revoked)?;
    Ok((cert, updated_pin, live))
}

/// Lock-free non-consuming read and verification of a peer's `CapabilityManifestV3` and active
/// `DelegationCert` via `GetManifestV3`, honoring `known_cert_seq` cache skip.
pub async fn get_peer_manifest_v3_with(
    handshake: &impl LocalHandshakeV3,
    audience: &str,
    peer_root_pk: &RootPublicKey,
    existing_pin: Option<&PeerCertPin>,
    clock: &ServerClock,
) -> Result<VerifiedPeerManifest> {
    let norm_audience = crate::owner::audience(audience)?;
    if let Some(pin) = existing_pin
        && pin.root_pk != *peer_root_pk
    {
        return Err(ErrorKind::UnexpectedPeer.into());
    }
    let peer_account_id = peer_root_pk.account_id();
    let known_cert_seq = existing_pin.map_or(0, PeerCertPin::known_cert_seq);
    let response = handshake
        .get_manifest_v3(GetManifestV3Request {
            account_id: Bytes::copy_from_slice(peer_account_id.as_bytes()),
            known_cert_seq,
            requested_cert_seq: 0,
        })
        .await?;
    let cert_skipped_from_cache = response.cert.is_none();
    let (local_now, server_now) = clock.trusted_clock_pair()?;
    let (cert, mut updated_pin, _) = resolve_and_verify_peer_active_cert(
        peer_root_pk,
        response.cert_seq,
        response.revoked_before_seq,
        response.active_cert()?,
        existing_pin,
        local_now,
        server_now,
    )?;

    let manifest = response.manifest.ok_or(ErrorKind::InvalidResponse)?;
    manifest
        .verify(
            &cert.op_public_key(),
            norm_audience.as_str(),
            &peer_account_id,
        )
        .map_err(|e| Error::new(ErrorKind::DowngradeDetected, e))?;
    if manifest.cert_seq != cert.cert_seq() {
        return Err(ErrorKind::DowngradeDetected.into());
    }
    let digest = manifest
        .digest()
        .map_err(|e| Error::new(ErrorKind::DowngradeDetected, e))?;
    updated_pin.check_and_pin_manifest(manifest.manifest_seq, digest)?;
    check_manifest_live_bounded(&manifest, local_now, server_now)?;

    Ok(VerifiedPeerManifest {
        manifest,
        updated_pin,
        revoked_before_seq: response.revoked_before_seq,
        cert_skipped_from_cache,
    })
}

/// Lock-free Phase 1 of Alice's Pure-PQC v3 session initiation (§5.2):
///
/// 1. Calls `ClaimBundleV3(account_id_B, known_cert_seq_B)`.
/// 2. Verifies `cert_B` against pinned `root_pk_B` (freshness, anti-rollback/anti-equivocation,
///    `!revoked`, `SLH-DSA-SHA2-256f` unless served from verified cache).
/// 3. Verifies `CapabilityManifestV3` (audience, `ML-DSA-87`, anti-rollback/equivocation,
///    freshness), `SPK_B`, and optional `OPK_B` RFC 9162 Merkle proof + batch signature.
///
/// Complete synchronously with [`Client::finish_prepare_initiate_v3`] or
/// [`Client::finish_prepare_start_again_v3`].
pub async fn claim_peer_bundle_v3(
    handshake: &impl LocalHandshakeV3,
    ticket: ClaimTicket,
    clock: &ServerClock,
) -> Result<ClaimedPeerBundle> {
    let ClaimTicket {
        cert_expires_at,
        owner,
        audience: norm_audience,
        peer,
        pin,
    } = ticket;
    let (local, relay) = clock.trusted_clock_pair()?;
    if cert_expires_at.saturating_sub(local.max(relay)) < crate::MIN_INITIAL_RUNWAY_MS {
        return Err(ErrorKind::CertRenewalRequired.into());
    }
    let peer_root_pk = &peer;
    let existing_pin = pin.as_ref();
    if let Some(pin) = existing_pin
        && pin.root_pk != *peer_root_pk
    {
        return Err(ErrorKind::UnexpectedPeer.into());
    }
    let peer_account_id = peer_root_pk.account_id();
    let known_cert_seq = existing_pin.map_or(0, PeerCertPin::known_cert_seq);
    let response = handshake
        .claim_bundle_v3(ClaimBundleV3Request {
            account_id: Bytes::copy_from_slice(peer_account_id.as_bytes()),
            known_cert_seq,
        })
        .await?;
    let cert_skipped_from_cache = response.cert.is_none();
    let (local_now, server_now) = clock.trusted_clock_pair()?;

    let (cert_b, mut updated_pin, live) = resolve_and_verify_peer_active_cert(
        peer_root_pk,
        response.cert_seq,
        response.revoked_before_seq,
        response.active_cert()?,
        existing_pin,
        local_now,
        server_now,
    )?;

    let manifest = response
        .manifest
        .as_ref()
        .ok_or(ErrorKind::InvalidResponse)?;
    let manifest_digest = manifest
        .digest()
        .map_err(|e| Error::new(ErrorKind::DowngradeDetected, e))?;
    // Enforce manifest anti-rollback / anti-equivocation BEFORE window checks.
    updated_pin.check_and_pin_manifest(manifest.manifest_seq, manifest_digest)?;
    check_manifest_live_bounded(manifest, local_now, server_now)?;

    let bundle = response
        .verify_bundle(&live, norm_audience.as_str())
        .map_err(|e| match e.kind() {
            protocol::ErrorKind::StaleTimestamp => Error::new(ErrorKind::PeerManifestExpired, e),
            protocol::ErrorKind::InvalidSignature | protocol::ErrorKind::StaleCertSeq => {
                Error::new(ErrorKind::InvalidKeys, e)
            }
            _ => Error::from(e),
        })?;

    Ok(ClaimedPeerBundle {
        owner,
        bundle,
        updated_pin,
        audience: norm_audience.into_string(),
        manifest_expires_at: manifest.expires_at,
        cert_expires_at: cert_b.expires_at(),
        cert_skipped_from_cache,
    })
}

/// Core 6-check §5.2 sender certificate & Stage-2 signature verifier shared by both
/// [`fetch_and_verify_sender_cert_v3`] and [`verify_sender_cert_offline`].
///
/// Runs all cheap structural, digest, revocation, superseded-cutoff, enqueue-freshness, and
/// pin anti-equivocation checks strictly BEFORE any expensive `SLH-DSA-SHA2-256f` verification
/// (both for `cert_a` and for any newer `unverified_newer_active_cert` returned alongside a
/// superseded `cert_a`).
#[allow(clippy::too_many_arguments)]
fn verify_sender_cert_core(
    provisional: ProvisionalInboundInitial,
    cert_a: DelegationCert,
    existing_pin: Option<PeerCertPin>,
    unverified_newer_active_cert: Option<DelegationCert>,
    revoked_before_seq: u64,
    superseded_at: Option<u64>,
    cert_skipped_from_cache: bool,
) -> Result<VerifiedInboundInitial> {
    let expected_account_id = provisional.sender_account_id();
    let expected_root_pk = existing_pin.as_ref().map(|p| p.root_pk);
    let effective_revoked = existing_pin
        .as_ref()
        .map_or(0, |p| p.revoked_before_seq)
        .max(revoked_before_seq);

    // Check 1: AccountId(cert_A.root_pk) == sender_account_id (and matches pinned root_pk_A).
    cert_a.validate_cheap(Some(&expected_account_id), expected_root_pk.as_ref())?;
    if cert_a.cert_seq() != provisional.cert_seq_a() {
        return Err(ErrorKind::InvalidInitialMessage.into());
    }
    if let Some(ref newer) = unverified_newer_active_cert
        && newer.root_pk() != cert_a.root_pk()
    {
        return Err(ErrorKind::CertEquivocation.into());
    }

    // Check 2: cert_A.cert_digest() == InitialInnerPayload.cert_digest_a (constant-time).
    let actual_digest = cert_a.cert_digest();
    if !bool::from(
        actual_digest
            .as_slice()
            .ct_eq(provisional.cert_digest_a().as_slice()),
    ) {
        return Err(ErrorKind::InvalidInitialMessage.into());
    }

    let pq_pin = existing_pin.as_ref().and_then(PeerCertPin::as_pq_cert_pin);
    let evidence = match x3dh::CertAtEnqueue::verify(
        &cert_a,
        &expected_account_id,
        expected_root_pk.as_ref(),
        pq_pin.as_ref(),
        provisional.enqueued_at,
        effective_revoked,
        superseded_at,
    ) {
        Ok(evidence) => evidence,
        Err(e @ (pq_identity::Error::CertExpired | pq_identity::Error::CertNotYetValid)) => {
            // Expiry can become a persistent contact alert. Authenticate the sender and
            // its signing key before reporting it, even though the initial is rejected.
            provisional
                .inner
                .verify(
                    &provisional.provisional.agreement().transcript_hash_pre,
                    &cert_a,
                )
                .map_err(|e| Error::new(ErrorKind::InvalidInitialMessage, e))?;
            cert_a.verify_signature()?;
            return Err(e.into());
        }
        Err(pq_identity::Error::CertRevoked) => {
            return Err(Error::revoked_initial(effective_revoked));
        }
        Err(e) => return Err(e.into()),
    };
    let accepted = provisional
        .provisional
        .authenticate(provisional.inner, &evidence)
        .map_err(|e| Error::new(ErrorKind::InvalidInitialMessage, e))?;

    // Compute updated PeerCertPin strictly AFTER all 6 checks passed (never downgrading pin!).
    let mut updated_pin =
        existing_pin.unwrap_or_else(|| PeerCertPin::from_root_pk(cert_a.root_pk()));
    updated_pin.revoked_before_seq = updated_pin.revoked_before_seq.max(effective_revoked);
    if cert_a.cert_seq() > updated_pin.highest_cert_seq {
        updated_pin.highest_cert_seq = cert_a.cert_seq();
        updated_pin.cert_body_digest = Some(cert_a.cert_body_digest());
        updated_pin.cached_cert = Some(cert_a.clone());
    }
    if let Some(newer) = unverified_newer_active_cert {
        // Verify the newer active certificate's SLH-DSA signature only after all cheap checks and
        // `cert_a` verification succeeded, then advance the pin monotonically.
        newer.verify_signature()?;
        updated_pin.apply_live_cert(&newer, effective_revoked)?;
    }

    Ok(VerifiedInboundInitial {
        accepted,
        enqueued_at: provisional.enqueued_at,
        party: provisional.party,
        initial_digest: provisional.initial_digest,
        incoming_session_seq: provisional.incoming_session_seq,
        cert: cert_a,
        updated_pin,
        revoked_before_seq: effective_revoked,
        superseded_at,
        cert_skipped_from_cache,
    })
}

/// Offline / direct Step 2 verifier running all 6 §5.2 checks against a caller-supplied
/// `sender_cert`, optional `existing_pin`, `revoked_before_seq`, and `superseded_at`.
pub fn verify_sender_cert_offline(
    provisional: ProvisionalInboundInitial,
    sender_cert: DelegationCert,
    existing_pin: Option<&PeerCertPin>,
    revoked_before_seq: u64,
    superseded_at: Option<u64>,
) -> Result<VerifiedInboundInitial> {
    if let Some(pin) = existing_pin
        && pin.account_id() != provisional.sender_account_id()
    {
        return Err(ErrorKind::UnexpectedPeer.into());
    }
    verify_sender_cert_core(
        provisional,
        sender_cert,
        existing_pin.cloned(),
        None,
        revoked_before_seq,
        superseded_at,
        false,
    )
}

/// Lock-free Step 2 of Bob's unified provisional receive (§5.2): resolve Alice's `DelegationCert`
/// from Bob's local pin cache and `GetManifestV3` (checking `revoked_before_seq` and
/// `superseded_at` while honoring `known_cert_seq` to skip 50 KB cert downloads when cached),
/// then execute all 6 §5.2 checks without mutating [`ClientState`](crate::ClientState).
pub async fn fetch_and_verify_sender_cert_v3(
    handshake: &impl LocalHandshakeV3,
    provisional: ProvisionalInboundInitial,
    existing_pin: Option<&PeerCertPin>,
    clock: &ServerClock,
) -> Result<VerifiedInboundInitial> {
    let sender_account_id = provisional.sender_account_id();
    let cert_seq_a = provisional.cert_seq_a();
    if let Some(pin) = existing_pin {
        if pin.account_id() != sender_account_id {
            return Err(ErrorKind::UnexpectedPeer.into());
        }
        if cert_seq_a < pin.revoked_before_seq {
            return Err(Error::revoked_initial(pin.revoked_before_seq));
        }
    }

    let cached_seq = existing_pin.map_or(0, PeerCertPin::known_cert_seq);
    let cache_matches_seq = cached_seq != 0 && cached_seq == cert_seq_a;

    // When our cache already holds `cert_seq_a`, pass `requested_cert_seq = 0` so the relay
    // omits the 50 KB cert in the common non-rotated case while still reporting `cert_seq` and
    // `revoked_before_seq`.
    let resp = handshake
        .get_manifest_v3(GetManifestV3Request {
            account_id: Bytes::copy_from_slice(sender_account_id.as_bytes()),
            known_cert_seq: cached_seq,
            requested_cert_seq: if cache_matches_seq { 0 } else { cert_seq_a },
        })
        .await?;

    if resp.cert_seq == 0
        || resp.cert_seq > MAX_SAFE_INTEGER
        || resp.revoked_before_seq > resp.cert_seq
    {
        return Err(ErrorKind::InvalidResponse.into());
    }
    if existing_pin.is_some_and(|pin| resp.cert_seq < pin.highest_cert_seq) {
        return Err(ErrorKind::CertEquivocation.into());
    }
    if cert_seq_a < resp.revoked_before_seq {
        return Err(Error::revoked_initial(resp.revoked_before_seq));
    }
    if resp.cert_seq < cert_seq_a {
        return Err(ErrorKind::InvalidInitialMessage.into());
    }

    // Validate clock health without imposing live-expiry on an older enqueued cert (checked at
    // `enqueued_at` inside `verify_sender_cert_core`).
    let _ = clock.trusted_clock_pair()?;

    // Run ONLY cheap structural & pin checks on any returned `active_cert` here; defer expensive
    // `SLH-DSA-SHA2-256f` verification until AFTER `cert_a`'s cheap Checks 1, 2, 4, and 5 pass.
    let active_cert_opt = resp.active_cert()?;
    if let Some(ref active_cert) = active_cert_opt {
        if active_cert.cert_seq() != resp.cert_seq {
            return Err(ErrorKind::InvalidResponse.into());
        }
        let expected_root = existing_pin.map(|p| p.root_pk);
        active_cert.validate_cheap(Some(&sender_account_id), expected_root.as_ref())?;
        if let Some(pq_pin) = existing_pin.and_then(PeerCertPin::as_pq_cert_pin) {
            pq_pin.check_live(active_cert)?;
        }
    }

    // Resolve `(cert_a, already_slh_verified, unverified_newer_active_cert, effective_revoked,
    // superseded_at, cert_skipped_from_cache)`.
    let (
        cert_a,
        unverified_newer_active_cert,
        effective_revoked,
        superseded_at,
        cert_skipped_from_cache,
    ) = if resp.cert_seq == cert_seq_a {
        if let Some(active_cert) = active_cert_opt {
            if let Some((_, Some(_))) = resp.requested()? {
                return Err(ErrorKind::InvalidResponse.into());
            }
            (active_cert, None, resp.revoked_before_seq, None, false)
        } else if resp.cert.is_none() && cache_matches_seq {
            if let Some((_, Some(_))) = resp.requested()? {
                return Err(ErrorKind::InvalidResponse.into());
            }
            let cached = existing_pin
                .and_then(|p| p.cached_cert.clone())
                .filter(|c| c.cert_seq() == cert_seq_a)
                .ok_or(ErrorKind::InvalidResponse)?;
            (cached, None, resp.revoked_before_seq, None, true)
        } else if let Some((req_cert, sup_at)) = resp.requested()? {
            if sup_at.is_some() {
                return Err(ErrorKind::InvalidResponse.into());
            }
            (req_cert, None, resp.revoked_before_seq, None, false)
        } else {
            return Err(ErrorKind::InvalidResponse.into());
        }
    } else {
        // `cert_seq_a < resp.cert_seq`: Alice rotated since sending this initial!
        let mut effective_revoked = resp.revoked_before_seq;
        let requested = if let Some(found) = resp.requested()? {
            Some(found)
        } else if cache_matches_seq {
            // We passed `requested_cert_seq = 0` on the first call assuming no rotation;
            // now fetch the superseded record's `superseded_at` (skipping active cert with
            // `known_cert_seq = resp.cert_seq`).
            let follow_up = handshake
                .get_manifest_v3(GetManifestV3Request {
                    account_id: Bytes::copy_from_slice(sender_account_id.as_bytes()),
                    known_cert_seq: resp.cert_seq,
                    requested_cert_seq: cert_seq_a,
                })
                .await?;
            if follow_up.cert_seq == 0
                || follow_up.cert_seq > MAX_SAFE_INTEGER
                || follow_up.revoked_before_seq > follow_up.cert_seq
            {
                return Err(ErrorKind::InvalidResponse.into());
            }
            if existing_pin.is_some_and(|p| follow_up.cert_seq < p.highest_cert_seq) {
                return Err(ErrorKind::CertEquivocation.into());
            }
            if follow_up.cert_seq < resp.cert_seq {
                return Err(ErrorKind::InvalidResponse.into());
            }
            effective_revoked = effective_revoked.max(follow_up.revoked_before_seq);
            if cert_seq_a < effective_revoked {
                return Err(Error::revoked_initial(effective_revoked));
            }
            follow_up.requested()?
        } else {
            None
        };

        let Some((req_cert, sup_at)) = requested else {
            return Err(ErrorKind::CertSuperseded.into());
        };
        let Some(sup_ts) = sup_at else {
            return Err(ErrorKind::CertSuperseded.into());
        };
        (
            req_cert,
            active_cert_opt,
            effective_revoked,
            Some(sup_ts),
            false,
        )
    };

    verify_sender_cert_core(
        provisional,
        cert_a,
        existing_pin.cloned(),
        unverified_newer_active_cert,
        effective_revoked,
        superseded_at,
        cert_skipped_from_cache,
    )
}

/// Decode a wire [`ListInitialMessagesV3Response`] into a validated [`ListedInitialMessages`].
pub fn parse_listed_initial_messages_v3(
    response: &ListInitialMessagesV3Response,
) -> ListedInitialMessages {
    let mut messages = Vec::with_capacity(response.messages.len());
    let mut malformed_ids = Vec::new();
    let mut next_after_id: Option<u64> = None;
    for wire in &response.messages {
        if wire.id == 0 || wire.id > MAX_SAFE_INTEGER {
            continue;
        }
        next_after_id = Some(next_after_id.map_or(wire.id, |prev| prev.max(wire.id)));
        if wire.checked_body().is_err() {
            malformed_ids.push(wire.id);
        } else {
            messages.push(wire.clone());
        }
    }
    ListedInitialMessages {
        messages,
        malformed_ids,
        next_after_id,
        has_more: response.has_more,
    }
}

impl<H> Client<H> {
    /// Synchronous Phase 2 of Alice's session initiation:
    ///
    /// - Refuses with [`ErrorKind::CertRenewalRequired`] if Alice's active `DelegationCert` has
    ///   fewer than 31 days of remaining runway.
    /// - Re-checks Bob's manifest and cert expiry against `(local_now, server_now)`.
    /// - Runs `x3dh` v3 (`TH_pre`, `HKDF-SHA512`, 128 B `AD`, `TH_full`, `sig_A`,
    ///   `InitialInnerPayload`), initializes `Party::init_initiator`, encrypts
    ///   `InitialInnerPayload` as Turn-1 message `#0`, builds `InitialBodyV3` (~10–18 KB, NO
    ///   inline `cert_A`), updates Bob's pin, and returns [`PreparedInitiateV3`].
    pub fn finish_prepare_initiate_v3<M>(
        &mut self,
        claimed: ClaimedPeerBundle,
        user_payload: &[u8],
        mailbox: M,
    ) -> Result<PreparedInitiateV3<M>> {
        let (local_now, server_now) = self.clock.trusted_clock_pair()?;

        // Refuse originating a new InitialBodyV3 if < 31 days runway left (§3.3 / §5.2).
        if !self.state.active_cert.has_initial_runway(server_now)
            || !self.state.active_cert.has_initial_runway(local_now)
        {
            return Err(ErrorKind::CertRenewalRequired.into());
        }
        self.state
            .active_cert
            .check_freshness_live(server_now, MAX_CLOCK_SKEW)
            .map_err(|_| Error::from(ErrorKind::CertRenewalRequired))?;

        // Re-check peer cert & manifest haven't expired while awaiting locks.
        if server_now >= claimed.manifest_expires_at || local_now >= claimed.manifest_expires_at {
            return Err(ErrorKind::PeerManifestExpired.into());
        }
        if u128::from(server_now)
            >= u128::from(claimed.cert_expires_at) + u128::from(MAX_CLOCK_SKEW)
            || u128::from(local_now)
                >= u128::from(claimed.cert_expires_at) + u128::from(MAX_CLOCK_SKEW)
        {
            return Err(ErrorKind::CertExpired.into());
        }

        if user_payload.len() > MAX_USER_PAYLOAD_LEN {
            return Err(ErrorKind::LimitExceeded.into());
        }

        if claimed.owner != self.account_id {
            return Err(ErrorKind::UnexpectedPeer.into());
        }
        let observed = &claimed.updated_pin;
        if let Some(live) = self.peer_pin(&observed.account_id()) {
            if live.root_pk != observed.root_pk {
                return Err(ErrorKind::UnexpectedPeer.into());
            }
            if live.revoked_before_seq > observed.revoked_before_seq
                && observed.highest_cert_seq < live.revoked_before_seq
            {
                return Err(ErrorKind::CertRevoked.into());
            }
            if live.revoked_before_seq > observed.revoked_before_seq
                || live.highest_cert_seq > observed.highest_cert_seq
                || live.highest_manifest_seq > observed.highest_manifest_seq
            {
                return Err(ErrorKind::StaleVersion.into());
            }
            if (live.highest_cert_seq == observed.highest_cert_seq
                && live.cert_body_digest != observed.cert_body_digest)
                || (live.highest_manifest_seq == observed.highest_manifest_seq
                    && live.manifest_digest != observed.manifest_digest)
            {
                return Err(ErrorKind::CertEquivocation.into());
            }
        }

        let init = claimed.bundle.initiate(
            &self.state.active_cert,
            &self.state.active_op_key,
            &claimed.bundle.raw().root_pk,
            &claimed.audience,
            user_payload,
        )?;

        let mut party = Party::init_initiator(
            (*init.agreement.rk_0).into(),
            (*init.agreement.ck_a1).into(),
            (*init.agreement.hk_a1).into(),
            (*init.agreement.nhk_b1).into(),
            KemSeed::from_bytes(*init.local_dk_a1_seed),
            init.agreement.associated_data,
        )?;

        let inner_bytes = Zeroizing::new(init.inner_payload.encode()?);
        let first_message = party.encrypt(&inner_bytes)?;

        let wire_initial = InitialBodyV3::new(&init.message, first_message);
        wire_initial.validate()?;
        let carried_bytes = wire_initial.encode_to_vec();

        // Persist Bob's updated cert/manifest pin monotonically.
        self.state.upsert_peer_pin(claimed.updated_pin)?;

        // Directional write tokens:
        // - Alice sends with WT_A_to_B (`wt_a_to_b`)
        // - Bob sends with WT_B_to_A (`wt_b_to_a`), so Alice registers `hash(wt_b_to_a)`
        let send_write_token = WriteToken(*init.agreement.wt_a_to_b);
        let inbound_token_hash = hash_write_token(&init.agreement.wt_b_to_a);
        let handshake_id = init.agreement.handshake_id;
        let peer_root_pk = claimed.bundle.raw().root_pk;
        let peer_account_id = peer_root_pk.account_id();

        let mut session = Session::new(
            mailbox,
            Active {
                party,
                id: handshake_id,
                known_by_peer: false,
                role: crate::Role::Initiator,
                initial_message: protocol::zeroizing_bytes(carried_bytes),
                send_write_token,
                inbound_token_hash,
                peer_session_seq: 0,
            },
            self.root_pk,
            peer_root_pk,
        );
        if let Some(hello) = extract_hello(user_payload)
            && hello.session_seq > 0
        {
            session.state.next_session_seq =
                hello.session_seq.saturating_add(1).min(MAX_SAFE_INTEGER);
        }

        let request = SendInitialV3Request {
            recipient_account_id: Bytes::copy_from_slice(peer_account_id.as_bytes()),
            message: Some(wire_initial),
        };

        Ok(PreparedInitiateV3 {
            session,
            request,
            handshake_id,
            inbound_token_hash,
        })
    }

    /// Synchronous Phase 2 of rekeying (`start_again`): complete `claimed` and merge into
    /// `session` via [`Session::accept_replacement`], returning [`SendInitialV3Request`] to
    /// transmit AFTER persisting `session.state()` and registering the new `inbound_token_hash`.
    pub fn finish_prepare_start_again_v3<M: Clone>(
        &mut self,
        claimed: ClaimedPeerBundle,
        session: &mut Session<M>,
        user_payload: &[u8],
    ) -> Result<SendInitialV3Request> {
        if session.state.me_root_pk != self.root_pk
            || session.state.peer_root_pk != claimed.bundle.raw().root_pk
        {
            return Err(ErrorKind::UnexpectedPeer.into());
        }
        let mailbox = session.mailbox.clone();
        let prepared = self.finish_prepare_initiate_v3(claimed, user_payload, mailbox)?;
        session.accept_replacement(prepared.session)?;
        Ok(prepared.request)
    }

    /// Step 1 of Bob's unified provisional receive path (works identically for standalone inbox
    /// `InitialBodyV3` AND mailbox-carried `EnvelopeV3.initial_message`):
    ///
    /// - Validates cheap bounds and checks `SHA-512` `carried_digest` deduplication.
    /// - Runs `LocalPrekeys::accept_provisional` (OPK UNCONSUMED, SPK-only replay checked but NOT
    ///   recorded yet!), initializes `Party::init_responder`, decrypts `first_message`, decodes
    ///   `InitialInnerPayload`, and verifies `manifest_digest` belongs to a locally published
    ///   manifest.
    /// - Performs **ZERO** mutations to `self`.
    pub fn begin_accept_initial_v3(
        &self,
        audience: &str,
        delivery: &ListedInitialV3,
    ) -> Result<ProvisionalInitialOutcome> {
        let norm_audience = crate::owner::audience(audience)?;
        let wire_initial = delivery.checked_body()?;
        let initial_digest = wire_initial.carried_digest();
        if self.state.is_initial_processed(&initial_digest) {
            return Ok(ProvisionalInitialOutcome::Duplicate { initial_digest });
        }

        let x3dh_initial = x3dh::InitialMessage::try_from(wire_initial)
            .map_err(|e| Error::new(ErrorKind::InvalidInitialMessage, e))?;
        let first_message = wire_initial
            .first_message
            .as_ref()
            .ok_or(ErrorKind::InvalidInitialMessage)?;

        let provisional = self.state.prekeys.accept_provisional(
            &self.root_pk,
            norm_audience.as_str(),
            &x3dh_initial,
        )?;

        let mut party = Party::init_responder(
            (*provisional.agreement().rk_0).into(),
            (*provisional.agreement().ck_a1).into(),
            (*provisional.agreement().hk_a1).into(),
            (*provisional.agreement().nhk_b1).into(),
            provisional.peer_ek_a1().as_slice(),
            provisional.agreement().associated_data,
        )
        .map_err(|e| Error::new(ErrorKind::InvalidInitialMessage, e))?;

        let inner_bytes = Zeroizing::new(
            party
                .decrypt(first_message)
                .map_err(|e| Error::new(ErrorKind::InvalidInitialMessage, e))?,
        );
        let inner = InitialInnerPayload::decode(&inner_bytes)
            .map_err(|e| Error::new(ErrorKind::InvalidInitialMessage, e))?;

        if !self
            .state
            .manifest_bindings
            .iter()
            .any(|b| b.digest == x3dh_initial.manifest_digest && b.spk_id == x3dh_initial.spk_id)
        {
            return Err(ErrorKind::DowngradeDetected.into());
        }

        let incoming_session_seq =
            checked_initial_hello(&inner.user_payload)?.map_or(0, |h| h.session_seq);

        Ok(ProvisionalInitialOutcome::Provisional(Box::new(
            ProvisionalInboundInitial {
                provisional,
                party,
                inner,
                enqueued_at: delivery.enqueued_at,
                inbox_id: delivery.id,
                initial_digest,
                audience: norm_audience.into_string(),
                incoming_session_seq,
            },
        )))
    }

    /// Step 3 of Bob's unified provisional receive path: commit strictly AFTER all 6 §5.2 checks
    /// passed in [`fetch_and_verify_sender_cert_v3`] or [`verify_sender_cert_offline`]:
    ///
    /// - Consumes OPK (if used) or inserts `SHA-512(ct_spk)` into SPK-only replay cache.
    /// - Records `initial_digest` in `processed_initial_digests` for carried/inbox deduplication.
    /// - Persists the sender's monotonically updated [`PeerCertPin`].
    /// - Builds and returns the responder [`Session`] with directional `WT_A_to_B` inbound grant
    ///   hash and `WT_B_to_A` outgoing write token.
    pub fn commit_accept_initial_v3<M>(
        &mut self,
        verified: VerifiedInboundInitial,
        mailbox: M,
    ) -> Result<AcceptedInitial<M>> {
        let sender_account_id = verified.cert.account_id();
        // Defense-in-depth re-check against live pin state (in case a concurrent task updated it
        // while Step 2 ran outside engine locks).
        if let Some(live_pin) = self.state.peer_pins.get(&sender_account_id) {
            if live_pin.root_pk != verified.cert.root_pk() {
                return Err(ErrorKind::UnexpectedPeer.into());
            }
            if verified.cert.cert_seq() < live_pin.revoked_before_seq {
                return Err(Error::revoked_initial(live_pin.revoked_before_seq));
            }
            if let Some(pq_pin) = live_pin.as_pq_cert_pin() {
                pq_pin.check_for_initial(
                    &verified.cert,
                    verified.enqueued_at,
                    live_pin.revoked_before_seq.max(verified.revoked_before_seq),
                    verified.superseded_at,
                    MAX_CLOCK_SKEW,
                )?;
            }
        }

        if self.state.is_initial_processed(&verified.initial_digest) {
            return Err(ErrorKind::DuplicateMessage.into());
        }

        // Validate pin merge BEFORE consuming the OPK so a pin conflict never drops prekey state.
        let mut merged_pin = self
            .state
            .peer_pins
            .get(&sender_account_id)
            .cloned()
            .unwrap_or_else(|| PeerCertPin::from_root_pk(verified.cert.root_pk()));
        merged_pin.merge_from(&verified.updated_pin)?;
        if !self.state.peer_pins.contains_key(&sender_account_id)
            && self.state.peer_pins.len() >= crate::MAX_PEER_PINS
        {
            return Err(ErrorKind::LimitExceeded.into());
        }

        // Commit OPK consumption / SPK-only replay entry strictly AFTER all checks pass!
        let (agreement, first_message) =
            self.state.prekeys.confirm(verified.accepted)?.into_parts();
        self.state
            .record_processed_initial_digest(verified.initial_digest);
        self.state.upsert_peer_pin(merged_pin)?;

        // Directional write tokens (Bob is responder):
        // - Bob sends with WT_B_to_A (`wt_b_to_a`)
        // - Alice sends with WT_A_to_B (`wt_a_to_b`), so Bob registers `hash(wt_a_to_b)`
        let send_write_token = WriteToken(*agreement.wt_b_to_a);
        let inbound_token_hash = hash_write_token(&agreement.wt_a_to_b);
        let handshake_id = agreement.handshake_id;
        let sender_root_pk = verified.cert.root_pk();

        let mut session = Session::new(
            mailbox,
            Active {
                party: verified.party,
                id: handshake_id,
                known_by_peer: true,
                role: crate::Role::Responder,
                initial_message: Bytes::new(),
                send_write_token,
                inbound_token_hash,
                peer_session_seq: verified.incoming_session_seq,
            },
            self.root_pk,
            sender_root_pk,
        );
        session.state.peer_session_seq = verified.incoming_session_seq;

        Ok(AcceptedInitial {
            session,
            first_message,
            sender_root_pk,
            sender_account_id,
            cert_seq: verified.cert.cert_seq(),
            handshake_id,
            inbound_token_hash,
            initial_digest: verified.initial_digest,
            cert_skipped_from_cache: verified.cert_skipped_from_cache,
        })
    }

    // -----------------------------------------------------------------------------------------
    // Synchronous signed-request builders & `StaleCertSeq` re-sign helpers.

    /// Build an `AuthContext` for the current active certificate and server-synced clock.
    fn current_auth_context(&self, audience: &NormalizedAudience) -> Result<AuthContext> {
        let timestamp = self.current_timestamp()?;
        Ok(AuthContext::new(
            audience,
            self.account_id,
            self.state.active_cert.cert_seq(),
            timestamp,
        ))
    }

    /// Synchronously sign a [`ListInitialMessagesV3Request`].
    pub fn sign_list_initial_messages_v3(
        &self,
        audience: &str,
        after_id: u64,
        max_bytes: u32,
    ) -> Result<ListInitialMessagesV3Request> {
        let norm = crate::owner::audience(audience)?;
        let auth = self.current_auth_context(&norm)?;
        Ok(ListInitialMessagesV3Request::sign(
            &self.state.active_op_key,
            &auth,
            after_id,
            max_bytes,
        )?)
    }

    /// Re-sign an in-flight [`ListInitialMessagesV3Request`] once with the promoted
    /// `active_op_key` preserving `after_id` and `max_bytes`.
    pub fn resign_list_initial_messages_v3(
        &self,
        original: &ListInitialMessagesV3Request,
    ) -> Result<ListInitialMessagesV3Request> {
        self.sign_list_initial_messages_v3(
            &original.audience,
            original.after_id,
            original.max_bytes,
        )
    }

    /// Synchronously sign one or more [`AckInitialMessagesV3Request`] batches (chunked to
    /// [`MAX_ACK_INITIAL_IDS`] = 100).
    pub fn sign_ack_initial_messages_v3(
        &self,
        audience: &str,
        ids: &[u64],
    ) -> Result<Vec<AckInitialMessagesV3Request>> {
        let norm = crate::owner::audience(audience)?;
        let ids: Vec<u64> = ids.iter().copied().filter(|&id| id != 0).collect();
        if ids.is_empty() {
            return Ok(Vec::new());
        }
        let mut requests = Vec::with_capacity(ids.len().div_ceil(MAX_ACK_INITIAL_IDS));
        for chunk in ids.chunks(MAX_ACK_INITIAL_IDS) {
            let auth = self.current_auth_context(&norm)?;
            requests.push(AckInitialMessagesV3Request::sign(
                &self.state.active_op_key,
                &auth,
                chunk.to_vec(),
            )?);
        }
        Ok(requests)
    }

    /// Re-sign an in-flight [`AckInitialMessagesV3Request`] once with the promoted `active_op_key`
    /// preserving exact `ids`.
    pub fn resign_ack_initial_messages_v3(
        &self,
        original: &AckInitialMessagesV3Request,
    ) -> Result<AckInitialMessagesV3Request> {
        let norm = crate::owner::audience(&original.audience)?;
        let auth = self.current_auth_context(&norm)?;
        Ok(AckInitialMessagesV3Request::sign(
            &self.state.active_op_key,
            &auth,
            original.ids.clone(),
        )?)
    }

    /// Synchronously sign a unified [`FetchSignedV3Request`] using `self.mailbox_cursor()` and
    /// piggybacking `self.pending_mailbox_ack()`.
    pub fn sign_fetch_mailbox_v3(
        &self,
        audience: &str,
        limit: u32,
        max_bytes: u32,
    ) -> Result<FetchSignedV3Request> {
        let norm = crate::owner::audience(audience)?;
        let req_limit = if limit == 0 { MAX_RECEIVE_PAGE } else { limit };
        let auth = self.current_auth_context(&norm)?;
        Ok(FetchSignedV3Request::sign(
            &self.state.active_op_key,
            &auth,
            self.state.mailbox_cursor,
            req_limit,
            max_bytes,
            self.state.pending_mailbox_ack,
        )?)
    }

    /// Re-sign an in-flight [`FetchSignedV3Request`] once with the promoted `active_op_key`
    /// preserving `after_sequence`, `limit`, `max_bytes`, and `ack_up_to_sequence`.
    pub fn resign_fetch_mailbox_v3(
        &self,
        original: &FetchSignedV3Request,
    ) -> Result<FetchSignedV3Request> {
        let norm = crate::owner::audience(&original.audience)?;
        let auth = self.current_auth_context(&norm)?;
        Ok(FetchSignedV3Request::sign(
            &self.state.active_op_key,
            &auth,
            original.after_sequence,
            original.limit,
            original.max_bytes,
            original.ack_up_to_sequence,
        )?)
    }

    /// Validate a [`FetchSignedV3Response`] against `req_limit`, `self.mailbox_cursor()`, and
    /// `piggybacked_ack`.
    pub fn validate_mailbox_page(
        &self,
        req_limit: u32,
        piggybacked_ack: u64,
        response: FetchSignedV3Response,
    ) -> Result<MailboxPage> {
        let max_items = if req_limit == 0 {
            MAX_RECEIVE_PAGE as usize
        } else {
            req_limit as usize
        };
        if response.messages.len() > max_items {
            return Err(ErrorKind::Protocol.into());
        }
        let mut prev = self.state.mailbox_cursor;
        for env in &response.messages {
            if env.sequence <= prev
                || env.sequence > MAX_SAFE_INTEGER
                || env.token_hash.len() != WRITE_TOKEN_HASH_LENGTH
                || env.message.is_none()
            {
                return Err(ErrorKind::Protocol.into());
            }
            prev = env.sequence;
        }
        Ok(MailboxPage {
            messages: response.messages,
            has_more: response.has_more,
            piggybacked_ack,
        })
    }

    /// Synchronously sign an explicit [`AckMessagesV3Request`].
    pub fn sign_ack_mailbox_v3(
        &self,
        audience: &str,
        up_to_sequence: u64,
    ) -> Result<AckMessagesV3Request> {
        let norm = crate::owner::audience(audience)?;
        if up_to_sequence == 0 || up_to_sequence > MAX_SAFE_INTEGER {
            return Err(ErrorKind::InvalidArgument.into());
        }
        let auth = self.current_auth_context(&norm)?;
        Ok(AckMessagesV3Request::sign(
            &self.state.active_op_key,
            &auth,
            up_to_sequence,
        )?)
    }

    /// Re-sign an in-flight [`AckMessagesV3Request`] once with the promoted `active_op_key`
    /// preserving `up_to_sequence`.
    pub fn resign_ack_mailbox_v3(
        &self,
        original: &AckMessagesV3Request,
    ) -> Result<AckMessagesV3Request> {
        self.sign_ack_mailbox_v3(&original.audience, original.up_to_sequence)
    }

    /// Synchronously sign a [`RegisterWriteTokenV3Request`] authorizing `token_hash` under the
    /// stable `self.peer_slot_id(peer_account_id)`.
    pub fn sign_register_write_token_v3(
        &self,
        audience: &str,
        peer_account_id: &AccountId,
        token_hash: &[u8; WRITE_TOKEN_HASH_LENGTH],
        grant_version: u64,
        pin_active: bool,
    ) -> Result<RegisterWriteTokenV3Request> {
        let norm = crate::owner::audience(audience)?;
        if grant_version == 0 || grant_version > MAX_SAFE_INTEGER {
            return Err(ErrorKind::InvalidArgument.into());
        }
        let peer_slot_id = self.peer_slot_id(peer_account_id);
        let auth = self.current_auth_context(&norm)?;
        Ok(RegisterWriteTokenV3Request::sign(
            &self.state.active_op_key,
            &auth,
            &peer_slot_id,
            token_hash,
            grant_version,
            pin_active,
        )?)
    }

    /// Re-sign an in-flight [`RegisterWriteTokenV3Request`] once with the promoted `active_op_key`
    /// preserving `peer_slot_id`, `token_hash`, `grant_version`, and `pin_active`.
    pub fn resign_register_write_token_v3(
        &self,
        original: &RegisterWriteTokenV3Request,
    ) -> Result<RegisterWriteTokenV3Request> {
        let norm = crate::owner::audience(&original.audience)?;
        let peer_slot_id: [u8; PEER_SLOT_ID_LENGTH] = protocol::fixed(&original.peer_slot_id)?;
        let token_hash: [u8; WRITE_TOKEN_HASH_LENGTH] = protocol::fixed(&original.token_hash)?;
        let auth = self.current_auth_context(&norm)?;
        Ok(RegisterWriteTokenV3Request::sign(
            &self.state.active_op_key,
            &auth,
            &peer_slot_id,
            &token_hash,
            original.grant_version,
            original.pin_active,
        )?)
    }

    /// Synchronously sign a [`RevokeWriteTokenV3Request`] revoking one (`Some(token_hash)`) or
    /// all (`None`) write tokens for `peer_slot_id` and raising `min_grant_version`.
    pub fn sign_revoke_write_token_v3(
        &self,
        audience: &str,
        peer_slot_id: &[u8; PEER_SLOT_ID_LENGTH],
        token_hash: Option<&[u8; WRITE_TOKEN_HASH_LENGTH]>,
        min_grant_version: u64,
    ) -> Result<RevokeWriteTokenV3Request> {
        let norm = crate::owner::audience(audience)?;
        if min_grant_version == 0 || min_grant_version > MAX_SAFE_INTEGER {
            return Err(ErrorKind::InvalidArgument.into());
        }
        let auth = self.current_auth_context(&norm)?;
        Ok(RevokeWriteTokenV3Request::sign(
            &self.state.active_op_key,
            &auth,
            peer_slot_id,
            token_hash,
            min_grant_version,
        )?)
    }

    /// Re-sign an in-flight [`RevokeWriteTokenV3Request`] once with the promoted `active_op_key`
    /// preserving the slot, target hash, and both signed version floors.
    pub fn resign_revoke_write_token_v3(
        &self,
        original: &RevokeWriteTokenV3Request,
    ) -> Result<RevokeWriteTokenV3Request> {
        let peer_slot_id: [u8; PEER_SLOT_ID_LENGTH] = protocol::fixed(&original.peer_slot_id)?;
        let token_hash = if original.token_hash.is_empty() {
            None
        } else {
            Some(protocol::fixed::<WRITE_TOKEN_HASH_LENGTH>(
                &original.token_hash,
            )?)
        };
        let audience = crate::owner::audience(&original.audience)?;
        let auth = self.current_auth_context(&audience)?;
        Ok(RevokeWriteTokenV3Request::sign_with_target_floor(
            &self.state.active_op_key,
            &auth,
            &peer_slot_id,
            token_hash.as_ref(),
            original.min_grant_version,
            original.target_through_version,
        )?)
    }
}

impl<H: LocalHandshakeV3> Client<H> {
    /// Query `GetServerInfoV3` and verify `server_id` and `protocol_version == 3`.
    pub async fn check_server_info_v3(
        &self,
        expected_audience: &str,
    ) -> Result<GetServerInfoV3Response> {
        check_server_info_v3_with(&self.handshake, expected_audience).await
    }

    /// Non-consuming read and verification of a peer's `CapabilityManifestV3` and active
    /// `DelegationCert`, updating `self`'s per-peer pin cache.
    pub async fn get_peer_manifest_v3(
        &mut self,
        audience: &str,
        peer_root_pk: &RootPublicKey,
    ) -> Result<VerifiedPeerManifest> {
        let existing = self
            .state
            .peer_pins
            .get(&peer_root_pk.account_id())
            .cloned();
        let verified = get_peer_manifest_v3_with(
            &self.handshake,
            audience,
            peer_root_pk,
            existing.as_ref(),
            &self.clock,
        )
        .await?;
        self.state.upsert_peer_pin(verified.updated_pin.clone())?;
        Ok(verified)
    }

    /// Claim `peer_root_pk`'s bundle via [`claim_peer_bundle_v3`] and complete synchronously via
    /// [`Client::finish_prepare_initiate_v3`] WITHOUT sending `SendInitialV3` yet so callers can
    /// persist state and register `WT_B_to_A` first.
    pub async fn prepare_initiate_v3<M>(
        &mut self,
        audience: &str,
        peer_root_pk: &RootPublicKey,
        user_payload: &[u8],
        mailbox: M,
    ) -> Result<PreparedInitiateV3<M>> {
        let ticket = self.claim_ticket(audience, peer_root_pk)?;
        let claimed = claim_peer_bundle_v3(&self.handshake, ticket, &self.clock).await?;
        self.finish_prepare_initiate_v3(claimed, user_payload, mailbox)
    }

    /// Transmit a prepared [`SendInitialV3Request`].
    pub async fn send_prepared_initiate_v3(
        &self,
        request: &SendInitialV3Request,
    ) -> Result<SendInitialV3Response> {
        send_initial_v3_with(&self.handshake, request).await
    }

    /// Convenience wrapper: claim bundle, initiate session, and transmit `SendInitialV3`.
    pub async fn initiate_v3<M>(
        &mut self,
        audience: &str,
        peer_root_pk: &RootPublicKey,
        user_payload: &[u8],
        mailbox: M,
    ) -> Result<Session<M>> {
        let prepared = self
            .prepare_initiate_v3(audience, peer_root_pk, user_payload, mailbox)
            .await?;
        self.send_prepared_initiate_v3(&prepared.request).await?;
        Ok(prepared.session)
    }

    /// Prepare starting a new session with `session`'s peer and merge via
    /// [`Session::accept_replacement`], returning [`SendInitialV3Request`] to transmit after
    /// persisting state and registering the new directional write token.
    pub async fn prepare_start_again_v3<M: Clone>(
        &mut self,
        audience: &str,
        session: &mut Session<M>,
        user_payload: &[u8],
    ) -> Result<SendInitialV3Request> {
        if session.state.me_root_pk != self.root_pk {
            return Err(ErrorKind::UnexpectedPeer.into());
        }
        let peer_root_pk = session.state.peer_root_pk;
        let ticket = self.claim_ticket(audience, &peer_root_pk)?;
        let claimed = claim_peer_bundle_v3(&self.handshake, ticket, &self.clock).await?;
        self.finish_prepare_start_again_v3(claimed, session, user_payload)
    }

    /// Convenience wrapper: start a new session with `session`'s peer and transmit `SendInitialV3`.
    pub async fn start_again_v3<M: Clone>(
        &mut self,
        audience: &str,
        session: &mut Session<M>,
        user_payload: &[u8],
    ) -> Result<SendInitialV3Response> {
        let request = self
            .prepare_start_again_v3(audience, session, user_payload)
            .await?;
        self.send_prepared_initiate_v3(&request).await
    }

    /// Non-destructively list pending initial messages strictly after `after_id` within
    /// `max_bytes` (`0` for the 1 MiB server cap), recovering once on [`ErrorKind::StaleCertSeq`].
    pub async fn list_initial_messages_v3(
        &mut self,
        audience: &str,
        after_id: u64,
        max_bytes: u32,
    ) -> Result<ListedInitialMessages> {
        let request = self.sign_list_initial_messages_v3(audience, after_id, max_bytes)?;
        let response = match self
            .handshake
            .list_initial_messages_v3(request.clone())
            .await
        {
            Ok(resp) => resp,
            Err(err) if err.kind() == protocol::ErrorKind::StaleCertSeq => {
                if self
                    .try_recover_stale_cert_seq(audience, request.cert_seq)
                    .await?
                {
                    let resigned = self.resign_list_initial_messages_v3(&request)?;
                    self.handshake.list_initial_messages_v3(resigned).await?
                } else {
                    return Err(err.into());
                }
            }
            Err(err) => return Err(err.into()),
        };
        Ok(parse_listed_initial_messages_v3(&response))
    }

    /// Explicitly acknowledge and delete pending inbox initial messages by their stable server
    /// IDs (call ONLY after durably persisting accepted sessions). Recovers once on
    /// [`ErrorKind::StaleCertSeq`] preserving the exact `ids`.
    pub async fn ack_initial_messages_v3(&mut self, audience: &str, ids: Vec<u64>) -> Result<u32> {
        let requests = self.sign_ack_initial_messages_v3(audience, &ids)?;
        let mut total = 0u32;
        for request in requests {
            let deleted = match self
                .handshake
                .ack_initial_messages_v3(request.clone())
                .await
            {
                Ok(resp) => resp.deleted,
                Err(err) if err.kind() == protocol::ErrorKind::StaleCertSeq => {
                    if self
                        .try_recover_stale_cert_seq(audience, request.cert_seq)
                        .await?
                    {
                        let resigned = self.resign_ack_initial_messages_v3(&request)?;
                        self.handshake
                            .ack_initial_messages_v3(resigned)
                            .await?
                            .deleted
                    } else {
                        return Err(err.into());
                    }
                }
                Err(err) => return Err(err.into()),
            };
            total = total.saturating_add(deleted);
        }
        Ok(total)
    }

    /// Unified provisional receive for a single `InitialBodyV3` (standalone inbox OR carried
    /// inside a mailbox envelope): runs Step 1 -> Step 2 (`GetManifestV3` + all 6 §5.2 checks) ->
    /// Step 3 (atomic commit).
    pub async fn accept_initial_v3<M>(
        &mut self,
        audience: &str,
        delivery: &ListedInitialV3,
        mailbox: M,
    ) -> Result<AcceptInitialOutcome<M>> {
        let provisional = match self.begin_accept_initial_v3(audience, delivery)? {
            ProvisionalInitialOutcome::Duplicate { initial_digest } => {
                return Ok(AcceptInitialOutcome::Duplicate { initial_digest });
            }
            ProvisionalInitialOutcome::Provisional(p) => *p,
        };
        let existing_pin = self
            .state
            .peer_pins
            .get(&provisional.sender_account_id())
            .cloned();
        let verified = fetch_and_verify_sender_cert_v3(
            &self.handshake,
            provisional,
            existing_pin.as_ref(),
            &self.clock,
        )
        .await?;
        let accepted = self.commit_accept_initial_v3(verified, mailbox)?;
        Ok(AcceptInitialOutcome::Accepted(Box::new(accepted)))
    }

    /// Unified provisional receive for an optional carried `InitialBodyV3` attached to a
    /// fetched [`EnvelopeV3`], deduplicating by `SHA-512` (`carried_digest`).
    ///
    /// Returns `Ok(None)` when `envelope.initial_message` is `None`.
    pub async fn accept_carried_initial_v3<M>(
        &mut self,
        audience: &str,
        envelope: &EnvelopeV3,
        mailbox: M,
    ) -> Result<Option<AcceptInitialOutcome<M>>> {
        let Some(carried) = &envelope.initial_message else {
            return Ok(None);
        };
        Ok(Some(
            self.accept_initial_v3(
                audience,
                &carried.clone().delivered(0, envelope.enqueued_at),
                mailbox,
            )
            .await?,
        ))
    }

    /// Process one page returned by [`Client::list_initial_messages_v3`] through the unified
    /// provisional receive path.
    ///
    /// - Deduplicates identical `carried_digest`s within the page and against persisted
    ///   `processed_initial_digests`.
    /// - Places transient relay/clock failures in `transient_errors` WITHOUT adding their IDs to
    ///   `ack_ids` so valid pending greetings are never dropped on transient errors.
    /// - Places accepted, replayed, malformed, and permanently rejected IDs in `ack_ids`.
    pub async fn accept_listed_v3<M: Clone>(
        &mut self,
        audience: &str,
        listed: &ListedInitialMessages,
        mailbox: M,
    ) -> AcceptedInboxBatch<M> {
        let can_ack = |id: u64| id != 0 && id <= MAX_SAFE_INTEGER;
        let mut ack_ids: Vec<u64> = listed
            .malformed_ids
            .iter()
            .copied()
            .filter(|&id| can_ack(id))
            .collect();
        let mut accepted = Vec::with_capacity(listed.messages.len());
        let mut replayed_ids = Vec::new();
        let mut rejected = Vec::new();
        let mut transient_errors = Vec::new();
        let mut batch_digests = BTreeSet::<[u8; 64]>::new();

        for msg in &listed.messages {
            if !can_ack(msg.id) {
                continue;
            }
            let Ok(body) = msg.checked_body() else {
                ack_ids.push(msg.id);
                continue;
            };
            let digest = body.carried_digest();
            if !batch_digests.insert(digest) {
                replayed_ids.push(msg.id);
                ack_ids.push(msg.id);
                continue;
            }
            let claimed_sender = protocol::account_id(&body.sender_account_id)
                .unwrap_or_else(|_| AccountId::from_bytes([0u8; 32]));
            match self.accept_initial_v3(audience, msg, mailbox.clone()).await {
                Ok(AcceptInitialOutcome::Accepted(item)) => {
                    ack_ids.push(msg.id);
                    accepted.push(*item);
                }
                Ok(AcceptInitialOutcome::Duplicate { .. }) => {
                    replayed_ids.push(msg.id);
                    ack_ids.push(msg.id);
                }
                Err(err) if err.is_replayed() => {
                    replayed_ids.push(msg.id);
                    ack_ids.push(msg.id);
                }
                Err(err) if err.is_transient_inbox_error() => {
                    transient_errors.push((msg.id, claimed_sender, err));
                }
                Err(err) => {
                    ack_ids.push(msg.id);
                    rejected.push((msg.id, claimed_sender, err));
                }
            }
        }

        AcceptedInboxBatch {
            accepted,
            ack_ids,
            replayed_ids,
            rejected,
            transient_errors,
            next_after_id: listed.next_after_id,
            has_more: listed.has_more,
        }
    }

    /// Fetch the next page from this recipient's unified v3 mailbox, piggybacking
    /// `self.pending_mailbox_ack()` and recovering once on [`ErrorKind::StaleCertSeq`].
    pub async fn fetch_mailbox_v3(
        &mut self,
        mailbox: &impl LocalMailboxV3,
        audience: &str,
        limit: u32,
        max_bytes: u32,
    ) -> Result<MailboxPage> {
        let request = self.sign_fetch_mailbox_v3(audience, limit, max_bytes)?;
        let req_limit = request.limit;
        let piggybacked_ack = request.ack_up_to_sequence;
        let response = match mailbox.fetch_signed_v3(request.clone()).await {
            Ok(resp) => resp,
            Err(err) if err.kind() == protocol::ErrorKind::StaleCertSeq => {
                if self
                    .try_recover_stale_cert_seq(audience, request.cert_seq)
                    .await?
                {
                    let resigned = self.resign_fetch_mailbox_v3(&request)?;
                    mailbox.fetch_signed_v3(resigned).await?
                } else {
                    return Err(err.into());
                }
            }
            Err(err) => return Err(err.into()),
        };
        self.validate_mailbox_page(req_limit, piggybacked_ack, response)
    }

    /// Explicitly acknowledge and delete unified mailbox messages up to
    /// `self.pending_mailbox_ack()`, recovering once on [`ErrorKind::StaleCertSeq`] while
    /// preserving `up_to_sequence`.
    pub async fn ack_mailbox_v3(
        &mut self,
        mailbox: &impl LocalMailboxV3,
        audience: &str,
    ) -> Result<u64> {
        let up_to = self.state.pending_mailbox_ack;
        if up_to == 0 {
            return Ok(0);
        }
        let request = self.sign_ack_mailbox_v3(audience, up_to)?;
        let response = match mailbox.ack_messages_v3(request.clone()).await {
            Ok(resp) => resp,
            Err(err) if err.kind() == protocol::ErrorKind::StaleCertSeq => {
                if self
                    .try_recover_stale_cert_seq(audience, request.cert_seq)
                    .await?
                {
                    let resigned = self.resign_ack_mailbox_v3(&request)?;
                    mailbox.ack_messages_v3(resigned).await?
                } else {
                    return Err(err.into());
                }
            }
            Err(err) => return Err(err.into()),
        };
        self.clear_pending_mailbox_ack(up_to);
        Ok(response.deleted)
    }

    /// Register `token_hash` for `peer_account_id` under the stable [`Client::peer_slot_id`] at
    /// `grant_version`, recovering once on [`ErrorKind::StaleCertSeq`] while preserving exact
    /// slot, token hash, grant version, and `pin_active`.
    pub async fn register_write_token_v3(
        &mut self,
        mailbox: &impl LocalMailboxV3,
        audience: &str,
        peer_account_id: &AccountId,
        token_hash: &[u8; WRITE_TOKEN_HASH_LENGTH],
        grant_version: u64,
        pin_active: bool,
    ) -> Result<()> {
        let request = self.sign_register_write_token_v3(
            audience,
            peer_account_id,
            token_hash,
            grant_version,
            pin_active,
        )?;
        match mailbox.register_write_token_v3(request.clone()).await {
            Ok(_) => Ok(()),
            Err(err) if err.kind() == protocol::ErrorKind::StaleCertSeq => {
                if self
                    .try_recover_stale_cert_seq(audience, request.cert_seq)
                    .await?
                {
                    let resigned = self.resign_register_write_token_v3(&request)?;
                    mailbox.register_write_token_v3(resigned).await?;
                    Ok(())
                } else {
                    Err(err.into())
                }
            }
            Err(err) => Err(err.into()),
        }
    }

    /// Revoke one (`Some(token_hash)`) or all (`None`) write tokens for `peer_slot_id` and raise
    /// `min_grant_version`, recovering once on [`ErrorKind::StaleCertSeq`].
    pub async fn revoke_write_token_v3(
        &mut self,
        mailbox: &impl LocalMailboxV3,
        audience: &str,
        peer_slot_id: &[u8; PEER_SLOT_ID_LENGTH],
        token_hash: Option<&[u8; WRITE_TOKEN_HASH_LENGTH]>,
        min_grant_version: u64,
    ) -> Result<u32> {
        let request =
            self.sign_revoke_write_token_v3(audience, peer_slot_id, token_hash, min_grant_version)?;
        let response = match mailbox.revoke_write_token_v3(request.clone()).await {
            Ok(resp) => resp,
            Err(err) if err.kind() == protocol::ErrorKind::StaleCertSeq => {
                if self
                    .try_recover_stale_cert_seq(audience, request.cert_seq)
                    .await?
                {
                    let resigned = self.resign_revoke_write_token_v3(&request)?;
                    mailbox.revoke_write_token_v3(resigned).await?
                } else {
                    return Err(err.into());
                }
            }
            Err(err) => return Err(err.into()),
        };
        Ok(response.revoked)
    }
}

impl<M> Session<M> {
    /// Build a sealed-sender-lite [`PushV3Request`] strictly from `sealed` and
    /// `self.peer_account_id()` using [`Sealed::client_message_id`].
    pub fn push_v3_request(&self, sealed: &Sealed) -> PushV3Request {
        sealed.push_v3_request(&self.peer_account_id())
    }

    /// Build a sealed-sender-lite [`PushV3Request`] strictly from `sealed` and
    /// `self.peer_account_id()` with an explicit optional 16-byte `client_message_id`.
    pub fn push_v3_request_with_id(
        &self,
        sealed: &Sealed,
        client_message_id: Option<[u8; CLIENT_MESSAGE_ID_LENGTH]>,
    ) -> PushV3Request {
        sealed.push_v3_request_with_id(&self.peer_account_id(), client_message_id)
    }
}

impl<M: LocalMailboxV3> Session<M> {
    /// Validate size limits (`header + content <= 64 KiB`, carried initial `<= 24 KiB`) and push
    /// `sealed` idempotently to the peer's unified v3 mailbox, returning the relay-assigned
    /// monotonic sequence number.
    pub async fn push_v3(&self, sealed: &Sealed) -> Result<u64> {
        sealed.validate_push_v3_limits()?;
        let request = self.push_v3_request(sealed);
        Ok(self.mailbox.push_v3(request).await?.sequence)
    }
}

#[cfg(test)]
mod sender_cert_tests {
    use super::*;
    use crate::test_env::{AUDIENCE, TestEnv, alice_root, bob_root};

    #[tokio::test]
    async fn unauthenticated_initial_fields_cannot_report_pin_rollback_or_cert_expiry() {
        let env = TestEnv::new();
        let mut alice = env.published_client(alice_root(), 0).await;
        let mut bob = env.published_client(bob_root(), 1).await;
        alice
            .initiate_v3(AUDIENCE, &bob.root_pk(), b"hello", env.mailbox.clone())
            .await
            .unwrap();
        let listed = bob.list_initial_messages_v3(AUDIENCE, 0, 0).await.unwrap();
        let pin = PeerCertPin::from_verified_cert(alice.active_cert().clone(), 0).unwrap();
        bob.upsert_peer_pin(pin.clone()).unwrap();
        let unsigned = || {
            let ProvisionalInitialOutcome::Provisional(mut p) = bob
                .begin_accept_initial_v3(AUDIENCE, &listed.messages[0])
                .unwrap()
            else {
                panic!("expected a provisional initial");
            };
            p.inner.sig_a =
                pq_identity::OpSignature::from_slice(&[0; pq_identity::OP_SIGNATURE_LENGTH])
                    .unwrap();
            *p
        };
        let mut higher = unsigned();
        higher.inner.cert_seq_a += 1;
        let err = fetch_and_verify_sender_cert_v3(&env.handshake, higher, Some(&pin), bob.clock())
            .await
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInitialMessage);

        let mut expired = unsigned();
        expired.enqueued_at = alice.active_cert().expires_at() + MAX_CLOCK_SKEW + 1;
        let err = fetch_and_verify_sender_cert_v3(&env.handshake, expired, Some(&pin), bob.clock())
            .await
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInitialMessage);

        let newer = alice
            .prepare_cert_rotation(None)
            .unwrap()
            .sign_with_root(alice_root())
            .unwrap();
        let advanced = PeerCertPin::from_verified_cert(newer.cert().clone(), 0).unwrap();
        let err = fetch_and_verify_sender_cert_v3(
            &env.handshake,
            unsigned(),
            Some(&advanced),
            bob.clock(),
        )
        .await
        .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::CertEquivocation);

        let revoked = PeerCertPin::from_verified_cert(newer.cert().clone(), 2).unwrap();
        let err = fetch_and_verify_sender_cert_v3(
            &env.handshake,
            unsigned(),
            Some(&revoked),
            bob.clock(),
        )
        .await
        .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::CertRevoked);
        assert_eq!(err.initial_revocation_floor(), Some(2));
        assert_eq!(bob.current_opk_count(), 1);
    }
}
