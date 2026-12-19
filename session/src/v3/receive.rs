//! Unified provisional initial receive path for the Pure-PQC v3 deniable 1.5-RTT implicit-KEM
//! handshake:
//!
//! 1. Step 1 ([`Client::begin_accept_initial_v3`]): read-only provisional decapsulation and
//!    `first_message` decrypt -> unsigned `InitialInnerPayload` (OPK unconsumed).
//! 2. Step 2 ([`fetch_and_verify_sender_cert_v3`] / [`verify_sender_cert_offline`]): verify Alice's
//!    `DelegationCert` (extracting certified `ik_kem_pk_A`) and compute Bob's Flight-2
//!    `HandshakeChallenge` (`ct_ik_a`, `ct_eph`, `ek_b2`, `confirm_tag_B`).
//! 3. Step 3 ([`Client::issue_handshake_challenge_v3`]): persist `PendingInboundHandshake`
//!    (still without consuming any OPK!) and emit Flight 2 (`PushV3Request` via `wt_b_to_a`) plus
//!    Bob's authenticated inbound write-token grant `hash(wt_a_to_b_auth)`.
//! 4. Step 4 ([`Client::complete_inbound_confirm_v3`]): upon receiving Alice's Flight 3
//!    (`HandshakeConfirm`) on Bob's mailbox (`hash(wt_a_to_b_auth)`), verify `confirm_tag_A`,
//!    atomically consume the OPK / record SPK-only replay, update pins, and promote the Stage-2
//!    mutually authenticated [`Session`] (`AcceptedInitial`).

use core::fmt;

use bytes::Bytes;
use party::Party;
use pq_identity::{AccountId, DelegationCert, RootPublicKey};
use prost::Message as _;
use protocol::{
    MAX_CLOCK_SKEW, MAX_SAFE_INTEGER,
    handshake_v3::{GetManifestV3Request, InitialBodyV3, ListedInitialV3, LocalHandshakeV3},
    limits::PUSH_V3_MAX_BODY,
    mailbox_v3::{
        CLIENT_MESSAGE_ID_LENGTH, EnvelopeV3, PushV3Request, WRITE_TOKEN_HASH_LENGTH,
        hash_write_token,
    },
};
use ratchetx2::KemSeed;
use sha2::{Digest, Sha512};
use subtle::ConstantTimeEq;
use x3dh::{
    ASSOCIATED_DATA_LENGTH, CONFIRM_TAG_LENGTH, HANDSHAKE_ID_LENGTH, HandshakeConfirm,
    InitialInnerPayload, MAX_USER_PAYLOAD_LEN, PendingResponderChallenge, PrekeyConfirmRecord,
    PrekeyId, ProvisionalAccept, REPLAY_DIGEST_LENGTH, ResponderChallengeOutput,
    TRANSCRIPT_HASH_LENGTH,
};
use zeroize::{ZeroizeOnDrop, Zeroizing};

#[cfg(feature = "prost")]
use crate::proto;
#[cfg(feature = "serde")]
use crate::serde_helpers;
use crate::{
    Active, Client, MAX_PENDING_INBOUND_HANDSHAKES, MAX_PENDING_INBOUND_PER_PEER,
    PENDING_INBOUND_TTL_MS, PeerCertPin, PendingGrant, ServerClock, Session, WriteToken,
    checked_initial_hello,
    error::{Error, ErrorKind, Result},
};

use super::peer::map_peer_cert_error;

const FLIGHT2_CLIENT_MSG_ID_DOMAIN: &[u8] = b"session.v3/flight2-id\0";

fn flight2_client_message_id(
    handshake_id: &[u8; HANDSHAKE_ID_LENGTH],
) -> [u8; CLIENT_MESSAGE_ID_LENGTH] {
    let digest = Sha512::new()
        .chain_update(FLIGHT2_CLIENT_MSG_ID_DOMAIN)
        .chain_update(handshake_id)
        .finalize();
    let mut out = [0u8; CLIENT_MESSAGE_ID_LENGTH];
    out.copy_from_slice(&digest[..CLIENT_MESSAGE_ID_LENGTH]);
    out
}

/// Result of [`Client::begin_accept_initial_v3`] (Step 1 of unified provisional initial receive).
#[derive(Debug)]
pub enum ProvisionalInitialOutcome {
    /// This exact `InitialBodyV3` (`carried_digest`) was already committed previously.
    Duplicate {
        /// 64-byte `SHA-512` digest of the normalized initial message (`InitialBodyV3::carried_digest`).
        initial_digest: [u8; 64],
    },
    /// This exact `InitialBodyV3` already has a persisted `PendingInboundHandshake` awaiting
    /// Flight-2 delivery or Flight-3 confirmation.
    PendingChallenge {
        /// 64-byte `SHA-512` digest of the normalized initial message.
        initial_digest: [u8; 64],
        /// Deterministic 32-byte `handshake_id` of the pending inbound handshake.
        handshake_id: [u8; HANDSHAKE_ID_LENGTH],
    },
    /// Outer bounds, SPK-only replay check, `ML-KEM-1024` decapsulation, and `first_message` AEAD
    /// all passed without consuming any OPK or mutating [`ClientState`](crate::ClientState).
    /// Proceed to [`fetch_and_verify_sender_cert_v3`] (or [`verify_sender_cert_offline`]) and
    /// [`Client::issue_handshake_challenge_v3`].
    Provisional(Box<ProvisionalInboundInitial>),
}

/// Provisional responder-side session state held between Step 1
/// ([`Client::begin_accept_initial_v3`]) and Step 3 ([`Client::issue_handshake_challenge_v3`]).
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

/// Verified sender [`DelegationCert`], computed Flight-2 challenge, and updated [`PeerCertPin`]
/// produced by Step 2 ([`fetch_and_verify_sender_cert_v3`] or [`verify_sender_cert_offline`]).
#[derive(Debug)]
pub struct VerifiedInboundInitial {
    challenge_output: ResponderChallengeOutput,
    cert: DelegationCert,
    updated_pin: PeerCertPin,
    revoked_before_seq: u64,
    superseded_at: Option<u64>,
    cert_skipped_from_cache: bool,
    enqueued_at: u64,
    initial_digest: [u8; 64],
    boot_party: Party,
    boot_wt_b_to_a: Zeroizing<[u8; x3dh::KEY_LENGTH]>,
    incoming_session_seq: u64,
}

impl VerifiedInboundInitial {
    /// Prekey consumption / SPK-only replay metadata for this handshake.
    #[must_use]
    pub fn prekey_record(&self) -> &PrekeyConfirmRecord {
        self.challenge_output.pending.prekey_record()
    }

    /// Monotone pin computed after verifying the sender's certificate.
    #[must_use]
    pub fn updated_pin(&self) -> &PeerCertPin {
        &self.updated_pin
    }

    /// Effective revocation floor observed while verifying this initial.
    #[must_use]
    pub fn revoked_before_seq(&self) -> u64 {
        self.revoked_before_seq
    }
}

/// Prepared Flight-2 challenge returned by [`Client::issue_handshake_challenge_v3`].
///
/// Persist [`Client::state`], register `inbound_token_hash` (`hash(wt_confirm_a_to_b)`) on Bob's
/// mailbox relay at `grant_version` (`pin_active: false`), then transmit `push_request` (Flight 2)
/// to Alice's mailbox via `PushV3`. Once delivered, call [`Client::mark_inbound_challenge_sent`].
/// If Alice's relay rejects the write token (`WriteTokenRejected`), call
/// [`Client::discard_inbound_challenge`] to drop the spoofed/abandoned handshake cleanly.
#[derive(Debug, Clone)]
pub struct PreparedChallengeV3 {
    /// Verified 32-byte [`AccountId`] of the initiator (Alice).
    pub sender_account_id: AccountId,
    /// Deterministic 32-byte handshake identifier.
    pub handshake_id: [u8; HANDSHAKE_ID_LENGTH],
    /// 64-byte `SHA-512` deduplication digest of Flight 1.
    pub initial_digest: [u8; 64],
    /// Dedicated Flight-3 confirmation write-token hash
    /// `SHA-512("mailbox.v3/write-token\0" || wt_confirm_a_to_b)` to register on Bob's mailbox
    /// relay (`pin_active: false`) so Alice can deliver Flight 3 (`HandshakeConfirm`) without
    /// authorizing post-acceptance Stage-2 application messages (`wt_a_to_b`).
    pub inbound_token_hash: [u8; WRITE_TOKEN_HASH_LENGTH],
    /// Monotonic grant version allocated for `inbound_token_hash`.
    pub grant_version: u64,
    /// Sealed Flight-2 [`PushV3Request`] addressed to Alice (`wt_b_to_a`).
    pub push_request: PushV3Request,
    /// Whether the relay skipped sending Alice's 50 KB `DelegationCert` via `known_cert_seq`.
    pub cert_skipped_from_cache: bool,
}

/// Outcome of [`Client::challenge_initial_v3`].
#[derive(Debug)]
pub enum ChallengeInitialOutcome {
    /// Flight-2 challenge was issued and persisted in [`ClientState`](crate::ClientState).
    Challenged(Box<PreparedChallengeV3>),
    /// Exact duplicate of an already-committed initial message (`SHA-512` dedup hit).
    Duplicate {
        /// 64-byte `SHA-512` digest of the duplicate initial message.
        initial_digest: [u8; 64],
    },
}

/// Persisted responder-side deniable handshake awaiting Alice's Flight-3 [`HandshakeConfirm`].
///
/// Zeroizes `expected_confirm_tag_a`, `user_payload`, `auth_party`, `send_write_token`, and
/// `flight2_push_request` on drop; [`Debug`] redacts all secrets and user payload bytes.
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub(crate) struct PendingInboundHandshake {
    #[cfg_attr(feature = "serde", serde(with = "serde_helpers::bytes_32"))]
    pub(crate) handshake_id: [u8; HANDSHAKE_ID_LENGTH],
    #[cfg_attr(feature = "serde", serde(with = "serde_helpers::bytes_64"))]
    pub(crate) initial_digest: [u8; 64],
    pub(crate) sender_account_id: AccountId,
    #[cfg_attr(feature = "serde", serde(with = "serde_helpers::bytes_64"))]
    pub(crate) transcript_hash_auth: [u8; TRANSCRIPT_HASH_LENGTH],
    #[cfg_attr(feature = "serde", serde(with = "serde_helpers::zeroizing_32"))]
    pub(crate) expected_confirm_tag_a: Zeroizing<[u8; CONFIRM_TAG_LENGTH]>,
    #[cfg_attr(
        feature = "serde",
        serde(
            serialize_with = "serde_helpers::bounded_zeroizing_vec::serialize",
            deserialize_with = "serde_helpers::bounded_zeroizing_vec::deserialize::<_, MAX_USER_PAYLOAD_LEN>"
        )
    )]
    pub(crate) user_payload: Zeroizing<Vec<u8>>,
    pub(crate) prekey_generation: u64,
    #[cfg_attr(feature = "serde", serde(with = "serde_helpers::bytes_64"))]
    pub(crate) prekey_spk_id: PrekeyId,
    #[cfg_attr(feature = "serde", serde(with = "opt_bytes_64"))]
    pub(crate) prekey_opk_id: Option<PrekeyId>,
    #[cfg_attr(feature = "serde", serde(with = "opt_bytes_64"))]
    pub(crate) prekey_spk_only_replay_digest: Option<[u8; REPLAY_DIGEST_LENGTH]>,
    pub(crate) auth_party: Party,
    pub(crate) send_write_token: WriteToken,
    #[cfg_attr(feature = "serde", serde(with = "serde_helpers::bytes_64"))]
    pub(crate) inbound_token_hash: [u8; WRITE_TOKEN_HASH_LENGTH],
    #[cfg_attr(feature = "serde", serde(with = "serde_helpers::bytes_64"))]
    pub(crate) confirm_token_hash: [u8; WRITE_TOKEN_HASH_LENGTH],
    pub(crate) updated_pin: PeerCertPin,
    pub(crate) sender_cert_seq: u64,
    pub(crate) cert_skipped_from_cache: bool,
    pub(crate) incoming_session_seq: u64,
    #[cfg_attr(
        feature = "serde",
        serde(
            serialize_with = "serde_helpers::bounded_zeroizing_vec::serialize",
            deserialize_with = "serde_helpers::bounded_zeroizing_vec::deserialize::<_, PUSH_V3_MAX_BODY>"
        )
    )]
    pub(crate) flight2_push_request: Zeroizing<Vec<u8>>,
    pub(crate) flight2_sent: bool,
    pub(crate) created_at: u64,
    pub(crate) grant_version: u64,
}

#[cfg(feature = "serde")]
mod opt_bytes_64 {
    use serde::{Deserialize, Deserializer, Serialize, Serializer};

    use crate::serde_helpers::Bytes64Wrap;

    pub(crate) fn serialize<S: Serializer>(
        val: &Option<[u8; 64]>,
        serializer: S,
    ) -> core::result::Result<S::Ok, S::Error> {
        val.map(Bytes64Wrap).serialize(serializer)
    }

    pub(crate) fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> core::result::Result<Option<[u8; 64]>, D::Error> {
        Ok(Option::<Bytes64Wrap>::deserialize(deserializer)?.map(|w| w.0))
    }
}

impl ZeroizeOnDrop for PendingInboundHandshake {}

impl fmt::Debug for PendingInboundHandshake {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PendingInboundHandshake")
            .field("handshake_id_prefix", &&self.handshake_id[..8])
            .field("sender_account_id", &self.sender_account_id)
            .field("sender_cert_seq", &self.sender_cert_seq)
            .field("flight2_sent", &self.flight2_sent)
            .field("created_at", &self.created_at)
            .finish_non_exhaustive()
    }
}

impl PendingInboundHandshake {
    pub(crate) fn prekey_record(&self, owner_account_id: AccountId) -> PrekeyConfirmRecord {
        PrekeyConfirmRecord {
            recipient: owner_account_id,
            generation: self.prekey_generation,
            spk_id: self.prekey_spk_id,
            opk_id: self.prekey_opk_id,
            spk_only_replay_digest: self.prekey_spk_only_replay_digest,
        }
    }

    pub(crate) fn to_prepared_challenge(&self) -> Result<Option<PreparedChallengeV3>> {
        if self.flight2_sent || self.flight2_push_request.is_empty() {
            return Ok(None);
        }
        let push_request = PushV3Request::decode(self.flight2_push_request.as_slice())
            .map_err(|_| Error::from(ErrorKind::MalformedState))?;
        Ok(Some(PreparedChallengeV3 {
            sender_account_id: self.sender_account_id,
            handshake_id: self.handshake_id,
            initial_digest: self.initial_digest,
            inbound_token_hash: self.confirm_token_hash,
            grant_version: self.grant_version,
            push_request,
            cert_skipped_from_cache: self.cert_skipped_from_cache,
        }))
    }

    pub(crate) fn validate(&self, owner_account_id: &AccountId) -> Result<()> {
        if self.handshake_id == [0u8; HANDSHAKE_ID_LENGTH]
            || self.user_payload.len() > MAX_USER_PAYLOAD_LEN
            || self.prekey_generation == 0
            || self.prekey_generation > MAX_SAFE_INTEGER
            || self.prekey_opk_id.is_some() == self.prekey_spk_only_replay_digest.is_some()
            || self.sender_cert_seq == 0
            || self.sender_cert_seq > MAX_SAFE_INTEGER
            || self.incoming_session_seq > MAX_SAFE_INTEGER
            || self.created_at > MAX_SAFE_INTEGER
            || self.grant_version == 0
            || self.grant_version > MAX_SAFE_INTEGER
            || self.confirm_token_hash == self.inbound_token_hash
            || self.flight2_push_request.len() > PUSH_V3_MAX_BODY
            || (self.flight2_sent && !self.flight2_push_request.is_empty())
            || (!self.flight2_sent && self.flight2_push_request.is_empty())
        {
            return Err(ErrorKind::MalformedState.into());
        }
        self.updated_pin.validate()?;
        if self.updated_pin.account_id() != self.sender_account_id {
            return Err(ErrorKind::MalformedState.into());
        }
        let ad = self.auth_party.associated_data();
        if ad.len() != ASSOCIATED_DATA_LENGTH
            || !bool::from(ad[..32].ct_eq(self.sender_account_id.as_bytes()))
            || !bool::from(ad[32..64].ct_eq(owner_account_id.as_bytes()))
            || !bool::from(ad[64..128].ct_eq(self.transcript_hash_auth.as_slice()))
        {
            return Err(ErrorKind::MalformedState.into());
        }
        if !self.flight2_push_request.is_empty() {
            PushV3Request::decode(self.flight2_push_request.as_slice())
                .map_err(|_| Error::from(ErrorKind::MalformedState))?;
        }
        Ok(())
    }
}

#[cfg(feature = "prost")]
impl From<&PendingInboundHandshake> for proto::PendingInboundHandshake {
    fn from(p: &PendingInboundHandshake) -> Self {
        Self {
            handshake_id: p.handshake_id.to_vec(),
            initial_digest: p.initial_digest.to_vec(),
            sender_account_id: p.sender_account_id.as_bytes().to_vec(),
            transcript_hash_auth: p.transcript_hash_auth.to_vec(),
            expected_confirm_tag_a: p.expected_confirm_tag_a.to_vec(),
            user_payload: p.user_payload.to_vec(),
            prekey_generation: p.prekey_generation,
            prekey_spk_id: p.prekey_spk_id.to_vec(),
            prekey_opk_id: p.prekey_opk_id.map_or_else(Vec::new, |v| v.to_vec()),
            prekey_spk_only_replay_digest: p
                .prekey_spk_only_replay_digest
                .map_or_else(Vec::new, |v| v.to_vec()),
            auth_party: Some((&p.auth_party).into()),
            send_write_token: p.send_write_token.0.to_vec(),
            inbound_token_hash: p.inbound_token_hash.to_vec(),
            updated_pin: Some((&p.updated_pin).into()),
            sender_cert_seq: p.sender_cert_seq,
            cert_skipped_from_cache: p.cert_skipped_from_cache,
            incoming_session_seq: p.incoming_session_seq,
            flight2_push_request: p.flight2_push_request.to_vec(),
            flight2_sent: p.flight2_sent,
            created_at: p.created_at,
            grant_version: p.grant_version,
            confirm_token_hash: p.confirm_token_hash.to_vec(),
        }
    }
}

#[cfg(feature = "prost")]
impl TryFrom<&proto::PendingInboundHandshake> for PendingInboundHandshake {
    type Error = Error;

    fn try_from(p: &proto::PendingInboundHandshake) -> Result<Self> {
        fn fixed<const N: usize>(bytes: &[u8]) -> Result<[u8; N]> {
            bytes
                .try_into()
                .map_err(|_| ErrorKind::MalformedState.into())
        }
        let sender_account_id = AccountId::from_slice(&p.sender_account_id)
            .map_err(|_| Error::from(ErrorKind::MalformedState))?;
        let prekey_opk_id = if p.prekey_opk_id.is_empty() {
            None
        } else {
            Some(fixed(&p.prekey_opk_id)?)
        };
        let prekey_spk_only_replay_digest = if p.prekey_spk_only_replay_digest.is_empty() {
            None
        } else {
            Some(fixed(&p.prekey_spk_only_replay_digest)?)
        };
        let auth_party = Party::try_from(p.auth_party.as_ref().ok_or(ErrorKind::MalformedState)?)?;
        let updated_pin =
            PeerCertPin::try_from(p.updated_pin.as_ref().ok_or(ErrorKind::MalformedState)?)?;
        Ok(Self {
            handshake_id: fixed(&p.handshake_id)?,
            initial_digest: fixed(&p.initial_digest)?,
            sender_account_id,
            transcript_hash_auth: fixed(&p.transcript_hash_auth)?,
            expected_confirm_tag_a: Zeroizing::new(fixed(&p.expected_confirm_tag_a)?),
            user_payload: Zeroizing::new(p.user_payload.clone()),
            prekey_generation: p.prekey_generation,
            prekey_spk_id: fixed(&p.prekey_spk_id)?,
            prekey_opk_id,
            prekey_spk_only_replay_digest,
            auth_party,
            send_write_token: WriteToken(fixed(&p.send_write_token)?),
            inbound_token_hash: fixed(&p.inbound_token_hash)?,
            confirm_token_hash: fixed(&p.confirm_token_hash)?,
            updated_pin,
            sender_cert_seq: p.sender_cert_seq,
            cert_skipped_from_cache: p.cert_skipped_from_cache,
            incoming_session_seq: p.incoming_session_seq,
            flight2_push_request: Zeroizing::new(p.flight2_push_request.clone()),
            flight2_sent: p.flight2_sent,
            created_at: p.created_at,
            grant_version: p.grant_version,
        })
    }
}

/// Committed result of accepting an `InitialBodyV3` after Flight 3 confirmation via
/// [`Client::complete_inbound_confirm_v3`].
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
    /// `SHA-512("mailbox.v3/write-token\0" || WT_A_to_B)` to register on our mailbox relay once
    /// the conversation is accepted to authorize the sender's Stage-2 application pushes.
    pub inbound_token_hash: [u8; WRITE_TOKEN_HASH_LENGTH],
    /// Single-use Flight-3 confirmation token hash `hash(wt_confirm_a_to_b)` that delivered
    /// `HandshakeConfirm` (callers may revoke it immediately after confirmation).
    pub confirm_token_hash: [u8; WRITE_TOKEN_HASH_LENGTH],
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

/// Outcome of [`Client::complete_inbound_confirm_v3`].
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

enum ResolvedCert<'a> {
    Owned(DelegationCert),
    Borrowed(&'a DelegationCert),
}

impl ResolvedCert<'_> {
    fn as_ref(&self) -> &DelegationCert {
        match self {
            Self::Owned(cert) => cert,
            Self::Borrowed(cert) => cert,
        }
    }

    fn into_owned(self) -> DelegationCert {
        match self {
            Self::Owned(cert) => cert,
            Self::Borrowed(cert) => cert.clone(),
        }
    }
}

/// Core 6-check §5.2 sender certificate & Stage-2 signature verifier shared by both
/// [`fetch_and_verify_sender_cert_v3`] and [`verify_sender_cert_offline`].
///
/// Runs all cheap structural, digest, revocation, superseded-cutoff, enqueue-freshness, and
/// pin anti-equivocation checks strictly BEFORE any expensive `SLH-DSA-SHA2-256f` verification
/// (both for `cert_a` and for any newer `unverified_newer_active_cert` returned alongside a
/// superseded `cert_a`), avoiding ~50 KiB pin/cert clones on rejection paths.
#[allow(clippy::too_many_arguments)]
fn verify_sender_cert_core(
    provisional: ProvisionalInboundInitial,
    cert_a: ResolvedCert<'_>,
    existing_pin: Option<&PeerCertPin>,
    unverified_newer_active_cert: Option<DelegationCert>,
    revoked_before_seq: u64,
    superseded_at: Option<u64>,
    cert_skipped_from_cache: bool,
) -> Result<VerifiedInboundInitial> {
    let expected_account_id = provisional.sender_account_id();
    let expected_root_pk = existing_pin.map(|p| p.root_pk);
    let effective_revoked = existing_pin
        .map_or(0, |p| p.revoked_before_seq)
        .max(revoked_before_seq);
    let cert_a_ref = cert_a.as_ref();

    // Check 1: AccountId(cert_A.root_pk) == sender_account_id (and matches pinned root_pk_A).
    cert_a_ref
        .validate_cheap(Some(&expected_account_id), expected_root_pk.as_ref())
        .map_err(map_peer_cert_error)?;
    if cert_a_ref.cert_seq() != provisional.cert_seq_a() {
        return Err(ErrorKind::InvalidInitialMessage.into());
    }
    if let Some(ref newer) = unverified_newer_active_cert
        && newer.root_pk() != cert_a_ref.root_pk()
    {
        return Err(ErrorKind::CertEquivocation.into());
    }

    // Check 2: cert_A.cert_digest() == InitialInnerPayload.cert_digest_a (constant-time).
    let actual_digest = cert_a_ref.cert_digest();
    if !bool::from(
        actual_digest
            .as_slice()
            .ct_eq(provisional.cert_digest_a().as_slice()),
    ) {
        return Err(ErrorKind::InvalidInitialMessage.into());
    }

    let pq_pin = existing_pin.and_then(PeerCertPin::as_pq_cert_pin);
    let evidence = match x3dh::CertAtEnqueue::verify(
        cert_a_ref,
        &expected_account_id,
        expected_root_pk.as_ref(),
        pq_pin.as_ref(),
        provisional.enqueued_at,
        effective_revoked,
        superseded_at,
    ) {
        Ok(evidence) => evidence,
        Err(pq_identity::Error::CertRevoked) => {
            return Err(Error::revoked_initial(effective_revoked));
        }
        Err(e) => return Err(map_peer_cert_error(e)),
    };
    let boot_wt_b_to_a = Zeroizing::new(*provisional.provisional.agreement().wt_b_to_a);
    let challenge_output = provisional
        .provisional
        .issue_challenge(provisional.inner, &evidence)
        .map_err(|e| Error::new(ErrorKind::InvalidInitialMessage, e))?;

    // Compute updated PeerCertPin strictly AFTER all 6 checks passed (never downgrading pin,
    // and avoiding cloning `existing_pin.cached_cert` when a newer cert replaces it!).
    let cert_a_owned = cert_a.into_owned();
    let mut updated_pin = match existing_pin {
        Some(pin) => {
            let mut updated = PeerCertPin {
                root_pk: pin.root_pk,
                highest_cert_seq: pin.highest_cert_seq,
                cert_body_digest: pin.cert_body_digest,
                cached_cert: None,
                highest_manifest_seq: pin.highest_manifest_seq,
                manifest_digest: pin.manifest_digest,
                revoked_before_seq: pin.revoked_before_seq.max(effective_revoked),
            };
            let newer_will_replace = unverified_newer_active_cert
                .as_ref()
                .is_some_and(|n| n.cert_seq() > updated.highest_cert_seq);
            if cert_a_owned.cert_seq() > updated.highest_cert_seq {
                updated.highest_cert_seq = cert_a_owned.cert_seq();
                updated.cert_body_digest = Some(cert_a_owned.cert_body_digest());
                if !newer_will_replace {
                    updated.cached_cert = Some(cert_a_owned.clone());
                }
            } else if !newer_will_replace {
                updated.cached_cert = pin.cached_cert.clone();
            }
            updated
        }
        None => {
            let mut pin = PeerCertPin::from_root_pk(cert_a_owned.root_pk());
            pin.revoked_before_seq = effective_revoked;
            pin.highest_cert_seq = cert_a_owned.cert_seq();
            pin.cert_body_digest = Some(cert_a_owned.cert_body_digest());
            if unverified_newer_active_cert.is_none() {
                pin.cached_cert = Some(cert_a_owned.clone());
            }
            pin
        }
    };
    if let Some(newer) = unverified_newer_active_cert {
        // Verify the newer active certificate's SLH-DSA signature only after all cheap checks and
        // `cert_a` verification succeeded, then advance the pin monotonically.
        newer.verify_signature()?;
        updated_pin.apply_live_cert(&newer, effective_revoked)?;
    }

    Ok(VerifiedInboundInitial {
        challenge_output,
        enqueued_at: provisional.enqueued_at,
        boot_party: provisional.party,
        boot_wt_b_to_a,
        initial_digest: provisional.initial_digest,
        incoming_session_seq: provisional.incoming_session_seq,
        cert: cert_a_owned,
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
        ResolvedCert::Owned(sender_cert),
        existing_pin,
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
    let active_cert_opt = resp
        .active_cert()
        .map_err(|e| Error::new(ErrorKind::InvalidResponse, e))?;
    if let Some(ref active_cert) = active_cert_opt {
        if active_cert.cert_seq() != resp.cert_seq {
            return Err(ErrorKind::InvalidResponse.into());
        }
        let expected_root = existing_pin.map(|p| p.root_pk);
        active_cert
            .validate_cheap(Some(&sender_account_id), expected_root.as_ref())
            .map_err(map_peer_cert_error)?;
        if let Some(pq_pin) = existing_pin.and_then(PeerCertPin::as_pq_cert_pin) {
            pq_pin
                .check_live(active_cert)
                .map_err(map_peer_cert_error)?;
        }
    }

    // Resolve `(cert_a, unverified_newer_active_cert, effective_revoked, superseded_at,
    // cert_skipped_from_cache)`.
    let (
        cert_a,
        unverified_newer_active_cert,
        effective_revoked,
        superseded_at,
        cert_skipped_from_cache,
    ) = if resp.cert_seq == cert_seq_a {
        if let Some(active_cert) = active_cert_opt {
            if let Some((_, Some(_))) = resp
                .requested()
                .map_err(|e| Error::new(ErrorKind::InvalidResponse, e))?
            {
                return Err(ErrorKind::InvalidResponse.into());
            }
            (
                ResolvedCert::Owned(active_cert),
                None,
                resp.revoked_before_seq,
                None,
                false,
            )
        } else if resp.cert.is_none() && cache_matches_seq {
            if let Some((_, Some(_))) = resp
                .requested()
                .map_err(|e| Error::new(ErrorKind::InvalidResponse, e))?
            {
                return Err(ErrorKind::InvalidResponse.into());
            }
            let cached = existing_pin
                .and_then(|p| p.cached_cert.as_ref())
                .filter(|c| c.cert_seq() == cert_seq_a)
                .ok_or(ErrorKind::InvalidResponse)?;
            (
                ResolvedCert::Borrowed(cached),
                None,
                resp.revoked_before_seq,
                None,
                true,
            )
        } else if let Some((req_cert, sup_at)) = resp
            .requested()
            .map_err(|e| Error::new(ErrorKind::InvalidResponse, e))?
        {
            if sup_at.is_some() {
                return Err(ErrorKind::InvalidResponse.into());
            }
            (
                ResolvedCert::Owned(req_cert),
                None,
                resp.revoked_before_seq,
                None,
                false,
            )
        } else {
            return Err(ErrorKind::InvalidResponse.into());
        }
    } else {
        // `cert_seq_a < resp.cert_seq`: Alice rotated since sending this initial!
        let mut effective_revoked = resp.revoked_before_seq;
        let mut latest_active_cert = active_cert_opt;
        let requested = if let Some(found) = resp
            .requested()
            .map_err(|e| Error::new(ErrorKind::InvalidResponse, e))?
        {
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
            if let Some(follow_active) = follow_up
                .active_cert()
                .map_err(|e| Error::new(ErrorKind::InvalidResponse, e))?
            {
                if follow_active.cert_seq() != follow_up.cert_seq {
                    return Err(ErrorKind::InvalidResponse.into());
                }
                let expected_root = existing_pin.map(|p| p.root_pk);
                follow_active
                    .validate_cheap(Some(&sender_account_id), expected_root.as_ref())
                    .map_err(map_peer_cert_error)?;
                if let Some(pq_pin) = existing_pin.and_then(PeerCertPin::as_pq_cert_pin) {
                    pq_pin
                        .check_live(&follow_active)
                        .map_err(map_peer_cert_error)?;
                }
                if let Some(ref prev_active) = latest_active_cert {
                    if follow_active.root_pk() != prev_active.root_pk() {
                        return Err(ErrorKind::CertEquivocation.into());
                    }
                    if follow_active.cert_seq() == prev_active.cert_seq()
                        && !bool::from(
                            follow_active
                                .cert_body_digest()
                                .as_slice()
                                .ct_eq(prev_active.cert_body_digest().as_slice()),
                        )
                    {
                        return Err(ErrorKind::CertEquivocation.into());
                    }
                }
                if follow_up.cert_seq > resp.cert_seq || latest_active_cert.is_none() {
                    latest_active_cert = Some(follow_active);
                }
            } else if follow_up.cert_seq > resp.cert_seq {
                return Err(ErrorKind::InvalidResponse.into());
            }
            follow_up
                .requested()
                .map_err(|e| Error::new(ErrorKind::InvalidResponse, e))?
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
            ResolvedCert::Owned(req_cert),
            latest_active_cert,
            effective_revoked,
            Some(sup_ts),
            false,
        )
    };

    verify_sender_cert_core(
        provisional,
        cert_a,
        existing_pin,
        unverified_newer_active_cert,
        effective_revoked,
        superseded_at,
        cert_skipped_from_cache,
    )
}

impl<H> Client<H> {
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
        let body = delivery.checked_body()?;
        let digest = body.carried_digest();
        self.begin_accept_initial_v3_validated(audience, delivery, body, digest)
    }

    pub(super) fn begin_accept_initial_v3_validated(
        &self,
        audience: &str,
        delivery: &ListedInitialV3,
        wire_initial: &InitialBodyV3,
        initial_digest: [u8; 64],
    ) -> Result<ProvisionalInitialOutcome> {
        let norm_audience = crate::owner::audience(audience)?;
        if self.state.is_initial_processed(&initial_digest) {
            return Ok(ProvisionalInitialOutcome::Duplicate { initial_digest });
        }
        if let Some(existing) = self
            .state
            .pending_inbound_handshakes
            .iter()
            .find(|p| p.initial_digest == initial_digest)
        {
            return Ok(ProvisionalInitialOutcome::PendingChallenge {
                initial_digest,
                handshake_id: existing.handshake_id,
            });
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

    /// Step 3 of Bob's deniable 1.5-RTT inbound handshake: persist a `PendingInboundHandshake`
    /// (WITHOUT consuming any OPK or mutating SPK replay state yet!) and return
    /// [`PreparedChallengeV3`] carrying Bob's encrypted Flight-2 `HandshakeChallenge` (`PushV3` to
    /// Alice via `wt_b_to_a`) and Bob's authenticated inbound write-token grant
    /// `hash(wt_a_to_b_auth)`.
    pub fn issue_handshake_challenge_v3(
        &mut self,
        mut verified: VerifiedInboundInitial,
    ) -> Result<PreparedChallengeV3> {
        let sender_account_id = verified.cert.account_id();
        // Defense-in-depth re-check against live pin state.
        if let Some(live_pin) = self.state.peer_pins.get(&sender_account_id) {
            if live_pin.root_pk != verified.cert.root_pk() {
                return Err(ErrorKind::UnexpectedPeer.into());
            }
            let effective_revoked = live_pin.revoked_before_seq.max(verified.revoked_before_seq);
            if verified.cert.cert_seq() < effective_revoked {
                return Err(Error::revoked_initial(effective_revoked));
            }
            if verified.superseded_at.is_none()
                && live_pin.highest_cert_seq > verified.cert.cert_seq()
            {
                return Err(ErrorKind::StaleVersion.into());
            }
            if let Some(pq_pin) = live_pin.as_pq_cert_pin() {
                pq_pin
                    .check_for_initial(
                        &verified.cert,
                        verified.enqueued_at,
                        effective_revoked,
                        verified.superseded_at,
                        MAX_CLOCK_SKEW,
                    )
                    .map_err(map_peer_cert_error)?;
            }
        }

        if self.state.is_initial_processed(&verified.initial_digest) {
            return Err(ErrorKind::DuplicateMessage.into());
        }
        if let Some(existing) = self
            .state
            .pending_inbound_handshakes
            .iter()
            .find(|p| p.initial_digest == verified.initial_digest)
        {
            return match existing.to_prepared_challenge()? {
                Some(prepared) => Ok(prepared),
                None => Err(ErrorKind::DuplicateMessage.into()),
            };
        }

        // Validate pin merge & map capacity early so pin conflicts never emit Flight 2.
        let _ = self
            .state
            .prepare_peer_pin_upsert(verified.updated_pin.clone())?;

        // Never issue a Flight-2 challenge that would exhaust a protected (pending or displaced)
        // OPK refill batch, and enforce SPK-only replay capacity across both committed and pending
        // inbound handshakes.
        let rec = verified.challenge_output.pending.prekey_record();
        if let Some((gen_num, batch_id, opk_id, remaining)) =
            self.state.prekeys.opk_batch_usage_for_record(rec)
            && self.is_opk_batch_protected(gen_num, batch_id)
        {
            let mut reserved = std::collections::BTreeSet::new();
            reserved.insert(opk_id);
            for p in &self.state.pending_inbound_handshakes {
                if let Some((p_gen, p_batch, p_opk, _)) = self
                    .state
                    .prekeys
                    .opk_batch_usage_for_record(&p.prekey_record(self.account_id))
                    && p_gen == gen_num
                    && p_batch == batch_id
                {
                    reserved.insert(p_opk);
                }
            }
            if remaining <= reserved.len() {
                return Err(ErrorKind::StaleVersion.into());
            }
        }
        if let Some(replay_digest) = rec.spk_only_replay_digest
            && let Some(committed_count) = self.state.prekeys.spk_only_replay_count(rec.generation)
        {
            let mut pending_spk_only = std::collections::BTreeSet::new();
            for p in &self.state.pending_inbound_handshakes {
                if p.prekey_generation == rec.generation
                    && let Some(d) = p.prekey_spk_only_replay_digest
                {
                    pending_spk_only.insert(d);
                }
            }
            if pending_spk_only.contains(&replay_digest)
                || committed_count + pending_spk_only.len() >= x3dh::MAX_CONFIRMED_PER_GENERATION
            {
                return Err(ErrorKind::InvalidInitialMessage.into());
            }
        }

        // Encrypt Flight 2 (`HandshakeChallenge`) under Bob's Stage-1 bootstrap Party.
        let challenge_bytes = Zeroizing::new(verified.challenge_output.challenge.encode());
        let flight2_encrypted = verified.boot_party.encrypt(&challenge_bytes)?;
        let handshake_id = verified.challenge_output.agreement.handshake_id;
        let client_msg_id = flight2_client_message_id(&handshake_id);
        let push_request = PushV3Request {
            recipient_account_id: Bytes::copy_from_slice(sender_account_id.as_bytes()),
            write_token: protocol::zeroizing_bytes(verified.boot_wt_b_to_a.to_vec()),
            message: Some(flight2_encrypted),
            initial_message: None,
            client_message_id: Bytes::copy_from_slice(&client_msg_id),
        };
        let push_request_bytes = push_request.encode_to_vec();
        if push_request_bytes.len() > PUSH_V3_MAX_BODY {
            return Err(ErrorKind::LimitExceeded.into());
        }

        let now_ms = self.clock.now().min(MAX_SAFE_INTEGER);
        // Prune expired pending inbounds (> 35 days) and enforce per-peer (4) and global (64)
        // caps as backpressure (return `LimitExceeded` without evicting live pending handshakes
        // or mutating `next_grant_version`).
        self.prune_expired_pending_inbounds(now_ms);
        let peer_count = self
            .state
            .pending_inbound_handshakes
            .iter()
            .filter(|p| p.sender_account_id == sender_account_id)
            .count();
        if peer_count >= MAX_PENDING_INBOUND_PER_PEER
            || self.state.pending_inbound_handshakes.len() >= MAX_PENDING_INBOUND_HANDSHAKES
        {
            return Err(ErrorKind::LimitExceeded.into());
        }

        // Initialize Bob's Stage-2 mutually authenticated Party (`init_initiator`) ready to
        // decrypt Alice's Turn-2 Flight 3 (`HandshakeConfirm`) and subsequent messages.
        let auth_party = Party::init_initiator(
            (*verified.challenge_output.agreement.rk_0).into(),
            (*verified.challenge_output.agreement.ck_b1).into(),
            (*verified.challenge_output.agreement.hk_b1).into(),
            (*verified.challenge_output.agreement.nhk_a2).into(),
            KemSeed::from_bytes(*verified.challenge_output.local_dk_b2_seed),
            verified.challenge_output.agreement.associated_data,
        )?;

        let send_write_token = WriteToken(*verified.challenge_output.agreement.wt_b_to_a);
        let inbound_token_hash = hash_write_token(&verified.challenge_output.agreement.wt_a_to_b);
        let confirm_token_hash =
            hash_write_token(&verified.challenge_output.agreement.wt_confirm_a_to_b);
        let grant_version = self.allocate_grant_version()?;
        let rec = verified.challenge_output.pending.prekey_record().clone();

        let pending = PendingInboundHandshake {
            handshake_id,
            initial_digest: verified.initial_digest,
            sender_account_id,
            transcript_hash_auth: *verified.challenge_output.pending.transcript_hash_auth(),
            expected_confirm_tag_a: Zeroizing::new(
                *verified.challenge_output.pending.expected_confirm_tag_a(),
            ),
            user_payload: Zeroizing::new(verified.challenge_output.pending.user_payload().to_vec()),
            prekey_generation: rec.generation,
            prekey_spk_id: rec.spk_id,
            prekey_opk_id: rec.opk_id,
            prekey_spk_only_replay_digest: rec.spk_only_replay_digest,
            auth_party,
            send_write_token,
            inbound_token_hash,
            confirm_token_hash,
            updated_pin: verified.updated_pin,
            sender_cert_seq: verified.cert.cert_seq(),
            cert_skipped_from_cache: verified.cert_skipped_from_cache,
            incoming_session_seq: verified.incoming_session_seq,
            flight2_push_request: Zeroizing::new(push_request_bytes),
            flight2_sent: false,
            created_at: now_ms,
            grant_version,
        };

        self.state.pending_inbound_handshakes.push(pending);

        Ok(PreparedChallengeV3 {
            sender_account_id,
            handshake_id,
            initial_digest: verified.initial_digest,
            inbound_token_hash: confirm_token_hash,
            grant_version,
            push_request,
            cert_skipped_from_cache: verified.cert_skipped_from_cache,
        })
    }

    /// Mark a persisted `PendingInboundHandshake`'s Flight-2 `PushV3` as delivered, zeroizing and
    /// clearing its buffered `PushV3Request`.
    pub fn mark_inbound_challenge_sent(
        &mut self,
        handshake_id: &[u8; HANDSHAKE_ID_LENGTH],
    ) -> bool {
        let Some(entry) = self
            .state
            .pending_inbound_handshakes
            .iter_mut()
            .find(|p| &p.handshake_id == handshake_id)
        else {
            return false;
        };
        if entry.flight2_sent && entry.flight2_push_request.is_empty() {
            return false;
        }
        entry.flight2_sent = true;
        entry.flight2_push_request = Zeroizing::new(Vec::new());
        true
    }

    /// Allocate and persist a fresh monotonic `grant_version` for an existing pending inbound
    /// handshake's ephemeral Flight-3 confirmation token (e.g. after `RegisterWriteTokenV3`
    /// returns `StaleVersion`). Returns `Ok(None)` if no matching pending handshake remains.
    pub fn bump_inbound_challenge_grant_version(
        &mut self,
        handshake_id: &[u8; HANDSHAKE_ID_LENGTH],
    ) -> Result<Option<u64>> {
        let Some(idx) = self
            .state
            .pending_inbound_handshakes
            .iter()
            .position(|p| &p.handshake_id == handshake_id)
        else {
            return Ok(None);
        };
        let next_version = self.allocate_grant_version()?;
        self.state.pending_inbound_handshakes[idx].grant_version = next_version;
        Ok(Some(next_version))
    }

    /// Discard a pending inbound handshake (e.g. when pushing Flight 2 failed with
    /// `WriteTokenRejected`, indicating a spoofed or abandoned Flight 1).
    pub fn discard_inbound_challenge(&mut self, handshake_id: &[u8; HANDSHAKE_ID_LENGTH]) -> bool {
        let before = self.state.pending_inbound_handshakes.len();
        self.state
            .pending_inbound_handshakes
            .retain(|p| &p.handshake_id != handshake_id);
        self.state.pending_inbound_handshakes.len() != before
    }

    /// Discard every persisted pending inbound handshake originated by `peer` (e.g. when deleting
    /// a conversation), returning their Flight-3 `confirm_token_hash` values so callers may also
    /// revoke any installed ephemeral confirmation grants.
    pub fn discard_inbound_challenges_for_peer(
        &mut self,
        peer: &AccountId,
    ) -> Vec<[u8; WRITE_TOKEN_HASH_LENGTH]> {
        let mut removed = Vec::new();
        self.state.pending_inbound_handshakes.retain(|p| {
            if &p.sender_account_id == peer {
                removed.push(p.confirm_token_hash);
                false
            } else {
                true
            }
        });
        removed
    }

    /// Whether any persisted `PendingInboundHandshake` originated by `peer` remains active.
    #[must_use]
    pub fn has_pending_inbound_for_peer(&self, peer: &AccountId) -> bool {
        self.state
            .pending_inbound_handshakes
            .iter()
            .any(|p| &p.sender_account_id == peer)
    }

    /// Return all pending inbound Flight-2 challenges that have not yet been confirmed delivered
    /// (for retrying after transient network errors or restarts).
    #[must_use]
    pub fn pending_inbound_challenges_to_send(&self) -> Vec<PreparedChallengeV3> {
        self.state
            .pending_inbound_handshakes
            .iter()
            .filter_map(|p| p.to_prepared_challenge().ok().flatten())
            .collect()
    }

    /// Return a buffered Flight-2 [`PreparedChallengeV3`] matching `handshake_id`, if unsent.
    #[must_use]
    pub fn pending_inbound_challenge_by_id(
        &self,
        handshake_id: &[u8; HANDSHAKE_ID_LENGTH],
    ) -> Option<PreparedChallengeV3> {
        self.state
            .pending_inbound_handshakes
            .iter()
            .find(|p| &p.handshake_id == handshake_id)
            .and_then(|p| p.to_prepared_challenge().ok().flatten())
    }

    /// Whether `token_hash` matches any persisted `PendingInboundHandshake`'s Flight-3
    /// confirmation token hash (`hash(wt_confirm_a_to_b)`).
    #[must_use]
    pub fn matches_pending_inbound_token_hash(&self, token_hash: &[u8]) -> bool {
        self.state
            .pending_inbound_handshakes
            .iter()
            .any(|p| bool::from(p.confirm_token_hash.as_slice().ct_eq(token_hash)))
    }

    /// Return `(sender_account_id, prekey_spk_id, prekey_opk_id)` for a persisted
    /// `PendingInboundHandshake` matching Flight-3 confirmation `token_hash`, if any.
    #[must_use]
    pub fn pending_inbound_prekey_info(
        &self,
        token_hash: &[u8],
    ) -> Option<(AccountId, PrekeyId, Option<PrekeyId>)> {
        self.state
            .pending_inbound_handshakes
            .iter()
            .find(|p| bool::from(p.confirm_token_hash.as_slice().ct_eq(token_hash)))
            .map(|p| (p.sender_account_id, p.prekey_spk_id, p.prekey_opk_id))
    }

    /// SPK IDs referenced by persisted `PendingInboundHandshake`s so prekey pruning preserves
    /// their generations until Flight 3 confirms or expires.
    #[must_use]
    pub fn pending_inbound_spk_ids(&self) -> Vec<PrekeyId> {
        let mut out = Vec::new();
        for p in &self.state.pending_inbound_handshakes {
            if !out.contains(&p.prekey_spk_id) {
                out.push(p.prekey_spk_id);
            }
        }
        out
    }

    /// Prune expired unconfirmed `PendingInboundHandshake` entries older than
    /// [`PENDING_INBOUND_TTL_MS`] (35 days).
    pub fn prune_expired_pending_inbounds(&mut self, now_ms: u64) -> usize {
        if now_ms == 0 {
            return 0;
        }
        let before = self.state.pending_inbound_handshakes.len();
        self.state.pending_inbound_handshakes.retain(|p| {
            p.created_at == 0 || now_ms.saturating_sub(p.created_at) <= PENDING_INBOUND_TTL_MS
        });
        before - self.state.pending_inbound_handshakes.len()
    }

    /// Step 4 of Bob's deniable 1.5-RTT inbound handshake: check if `envelope` matches a persisted
    /// `PendingInboundHandshake` by `confirm_token_hash`, decrypt Flight 3 (`HandshakeConfirm`),
    /// constant-time verify `confirm_tag_A`, atomically consume the OPK / record SPK-only replay,
    /// update the sender's pin, and promote the Stage-2 mutually authenticated [`Session`].
    ///
    /// Transactional: any preflight, decrypt, MAC verification, or prekey failure leaves
    /// `pending_inbound_handshakes`, `next_grant_version`, and `prekeys` untouched.
    ///
    /// Returns `Ok(None)` if `envelope.token_hash` does not match any pending inbound handshake.
    pub fn complete_inbound_confirm_v3<M>(
        &mut self,
        envelope: &EnvelopeV3,
        mailbox: M,
    ) -> Result<Option<AcceptInitialOutcome<M>>> {
        let Some(idx) =
            self.state.pending_inbound_handshakes.iter().position(|p| {
                bool::from(p.confirm_token_hash.as_slice().ct_eq(&envelope.token_hash))
            })
        else {
            return Ok(None);
        };

        let inline = envelope.message.as_ref().ok_or(ErrorKind::InvalidMessage)?;
        let owner_id = self.account_id;

        // Preflight duplicate / protected OPK batch / prekey confirmability / pin capacity /
        // grant version strictly BEFORE mutating `auth_party`, `next_grant_version`, or `prekeys`!
        let prekey_record = self.state.pending_inbound_handshakes[idx].prekey_record(owner_id);
        let initial_digest = self.state.pending_inbound_handshakes[idx].initial_digest;
        if self.state.is_initial_processed(&initial_digest) {
            self.state.pending_inbound_handshakes.remove(idx);
            return Ok(Some(AcceptInitialOutcome::Duplicate { initial_digest }));
        }
        if let Some((gen_num, batch_id)) = self
            .state
            .prekeys
            .would_exhaust_opk_batch_for_record(&prekey_record)
            && self.is_opk_batch_protected(gen_num, batch_id)
        {
            return Err(ErrorKind::StaleVersion.into());
        }
        self.state.prekeys.check_confirmable(&prekey_record)?;
        let (pin_id, merged_pin) = self.state.prepare_peer_pin_upsert(
            self.state.pending_inbound_handshakes[idx]
                .updated_pin
                .clone(),
        )?;
        let next_grant_version = self.peek_grant_version()?;

        // Decrypt Flight 3 on a scratch copy of `auth_party` (when `prost` is enabled) so any
        // malformed `HandshakeConfirm`, bad `confirm_tag_a`, or prekey error leaves the persisted
        // `PendingInboundHandshake.auth_party` untouched.
        #[cfg(feature = "prost")]
        let (confirm_bytes, advanced_party) = {
            let mut scratch = Party::try_from(&party::proto::Party::from(
                &self.state.pending_inbound_handshakes[idx].auth_party,
            ))?;
            let bytes = Zeroizing::new(scratch.decrypt(inline)?);
            (bytes, Some(scratch))
        };
        #[cfg(not(feature = "prost"))]
        let (confirm_bytes, advanced_party): (Zeroizing<Vec<u8>>, Option<Party>) = (
            Zeroizing::new(
                self.state.pending_inbound_handshakes[idx]
                    .auth_party
                    .decrypt(inline)?,
            ),
            None,
        );
        let confirm = HandshakeConfirm::decode(&confirm_bytes)
            .map_err(|e| Error::new(ErrorKind::InvalidInitialMessage, e))?;

        let pending_entry = &self.state.pending_inbound_handshakes[idx];
        let x3dh_pending = PendingResponderChallenge::from_parts(
            pending_entry.handshake_id,
            pending_entry.sender_account_id,
            pending_entry.transcript_hash_auth,
            Zeroizing::new(*pending_entry.expected_confirm_tag_a),
            pending_entry.user_payload.to_vec(),
            prekey_record,
        )?;
        let accepted = x3dh_pending
            .verify_confirm(&confirm)
            .map_err(|e| Error::new(ErrorKind::InvalidInitialMessage, e))?;

        // Commit OPK consumption / SPK-only replay strictly AFTER Flight-3 MAC verified!
        let confirmed = self.state.prekeys.confirm(accepted)?;
        let first_message = confirmed.into_user_payload();

        // Commit grant version, remove completed pending entry, and commit digest + pin.
        self.commit_grant_version(next_grant_version);
        let completed = self.state.pending_inbound_handshakes.remove(idx);
        self.state
            .record_processed_initial_digest(completed.initial_digest);
        self.state.install_validated_peer_pin(pin_id, merged_pin);

        let sender_root_pk = completed.updated_pin.root_pk;
        let sender_account_id = completed.sender_account_id;
        let handshake_id = completed.handshake_id;
        let inbound_token_hash = completed.inbound_token_hash;
        let confirm_token_hash = completed.confirm_token_hash;
        let final_party = advanced_party.unwrap_or(completed.auth_party);

        let mut session = Session::new(
            mailbox,
            Active {
                party: final_party,
                id: handshake_id,
                known_by_peer: true,
                role: crate::Role::Responder,
                initial_message: Bytes::new(),
                send_write_token: completed.send_write_token,
                inbound_token_hash,
                peer_session_seq: completed.incoming_session_seq,
                pending_outbound: None,
            },
            self.root_pk,
            sender_root_pk,
        );
        session.state.peer_session_seq = completed.incoming_session_seq;
        session.queue_pending_grant(PendingGrant {
            token_hash: inbound_token_hash,
            grant_version: next_grant_version,
            pin_active: true,
        })?;

        Ok(Some(AcceptInitialOutcome::Accepted(Box::new(
            AcceptedInitial {
                session,
                first_message,
                sender_root_pk,
                sender_account_id,
                cert_seq: completed.sender_cert_seq,
                handshake_id,
                inbound_token_hash,
                confirm_token_hash,
                initial_digest: completed.initial_digest,
                cert_skipped_from_cache: completed.cert_skipped_from_cache,
            },
        ))))
    }
}

impl<H: LocalHandshakeV3> Client<H> {
    /// Unified provisional receive + Flight-2 challenge issuance for a single `InitialBodyV3`:
    /// runs Step 1 -> Step 2 (`GetManifestV3` + cert checks) -> Step 3 (persist
    /// `PendingInboundHandshake` + emit [`PreparedChallengeV3`], without consuming any OPK yet).
    pub async fn challenge_initial_v3(
        &mut self,
        audience: &str,
        delivery: &ListedInitialV3,
    ) -> Result<ChallengeInitialOutcome> {
        let body = delivery.checked_body()?;
        let digest = body.carried_digest();
        self.challenge_initial_v3_validated(audience, delivery, body, digest)
            .await
    }

    pub(super) async fn challenge_initial_v3_validated(
        &mut self,
        audience: &str,
        delivery: &ListedInitialV3,
        body: &InitialBodyV3,
        digest: [u8; 64],
    ) -> Result<ChallengeInitialOutcome> {
        let provisional = match self
            .begin_accept_initial_v3_validated(audience, delivery, body, digest)?
        {
            ProvisionalInitialOutcome::Duplicate { initial_digest } => {
                return Ok(ChallengeInitialOutcome::Duplicate { initial_digest });
            }
            ProvisionalInitialOutcome::PendingChallenge {
                initial_digest,
                handshake_id,
            } => {
                return match self.pending_inbound_challenge_by_id(&handshake_id) {
                    Some(prepared) => Ok(ChallengeInitialOutcome::Challenged(Box::new(prepared))),
                    None => Ok(ChallengeInitialOutcome::Duplicate { initial_digest }),
                };
            }
            ProvisionalInitialOutcome::Provisional(p) => *p,
        };
        let verified = {
            let existing_pin = self.state.peer_pins.get(&provisional.sender_account_id());
            fetch_and_verify_sender_cert_v3(&self.handshake, provisional, existing_pin, &self.clock)
                .await?
        };
        let prepared = self.issue_handshake_challenge_v3(verified)?;
        Ok(ChallengeInitialOutcome::Challenged(Box::new(prepared)))
    }
}

#[cfg(test)]
mod sender_cert_tests {
    use super::*;
    use crate::test_env::{AUDIENCE, TestEnv, alice_root, bob_root};

    #[tokio::test]
    #[allow(deprecated)]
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
        let make_prov = || {
            let ProvisionalInitialOutcome::Provisional(p) = bob
                .begin_accept_initial_v3(AUDIENCE, &listed.messages[0])
                .unwrap()
            else {
                panic!("expected a provisional initial");
            };
            *p
        };
        let mut higher = make_prov();
        higher.inner.cert_seq_a += 1;
        let err = fetch_and_verify_sender_cert_v3(&env.handshake, higher, Some(&pin), bob.clock())
            .await
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInitialMessage);

        let mut expired = make_prov();
        expired.enqueued_at = alice.active_cert().expires_at() + MAX_CLOCK_SKEW + 1;
        let err = fetch_and_verify_sender_cert_v3(&env.handshake, expired, Some(&pin), bob.clock())
            .await
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::PeerCertExpired);

        let newer = alice
            .prepare_cert_rotation(None)
            .unwrap()
            .sign_with_root(alice_root())
            .unwrap();
        let advanced = PeerCertPin::from_verified_cert(newer.cert().clone(), 0).unwrap();
        let err = fetch_and_verify_sender_cert_v3(
            &env.handshake,
            make_prov(),
            Some(&advanced),
            bob.clock(),
        )
        .await
        .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::CertEquivocation);

        let revoked = PeerCertPin::from_verified_cert(newer.cert().clone(), 2).unwrap();
        let err = fetch_and_verify_sender_cert_v3(
            &env.handshake,
            make_prov(),
            Some(&revoked),
            bob.clock(),
        )
        .await
        .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::CertRevoked);
        assert_eq!(err.initial_revocation_floor(), Some(2));
        assert_eq!(bob.current_opk_count(), 1);
    }

    #[tokio::test]
    async fn pending_inbound_global_cap_64_65_applies_backpressure_without_eviction() {
        let env = TestEnv::new();
        let mut alice = env.published_client(alice_root(), 0).await;
        let mut bob = env.published_client(bob_root(), 4).await;

        // Seed 63 distinct-peer pending inbound handshakes (cloned from one valid Carol template)
        // so we hit the exact 64/65 global boundary without spending debug CPU on 16 SLH-DSA signs.
        let mut carol = env.published_client(crate::test_env::carol_root(), 0).await;
        let carol_prep = carol
            .prepare_initiate_v3(AUDIENCE, &bob.root_pk(), b"seed", env.mailbox.clone())
            .await
            .unwrap();
        carol
            .send_prepared_initiate_v3(&carol_prep.request)
            .await
            .unwrap();
        let listed_carol = bob.list_initial_messages_v3(AUDIENCE, 0, 0).await.unwrap();
        let batch_carol = bob.challenge_listed_v3(AUDIENCE, &listed_carol).await;
        assert_eq!(batch_carol.challenges.len(), 1);
        bob.ack_initial_messages_v3(AUDIENCE, batch_carol.ack_ids)
            .await
            .unwrap();

        let template_proto =
            proto::PendingInboundHandshake::from(&bob.state.pending_inbound_handshakes[0]);
        for i in 1u8..63 {
            let mut cloned = template_proto.clone();
            cloned.handshake_id[0] ^= i;
            cloned.initial_digest[0] ^= i;
            cloned.inbound_token_hash[0] ^= i;
            cloned.confirm_token_hash[0] ^= i;
            cloned.sender_account_id[0] ^= i;
            let entry = PendingInboundHandshake::try_from(&cloned).unwrap();
            bob.state.pending_inbound_handshakes.push(entry);
        }
        assert_eq!(bob.state.pending_inbound_handshakes.len(), 63);

        // Alice sends 2 greetings: #64 MUST be challenged & ACKed, while #65 MUST return
        // `LimitExceeded` in `transient_errors` and remain UN-ACKed without evicting any of the 64!
        for msg in [b"slot-64".as_slice(), b"slot-65".as_slice()] {
            let prep = alice
                .prepare_initiate_v3(AUDIENCE, &bob.root_pk(), msg, env.mailbox.clone())
                .await
                .unwrap();
            alice
                .send_prepared_initiate_v3(&prep.request)
                .await
                .unwrap();
        }
        let listed = bob.list_initial_messages_v3(AUDIENCE, 0, 0).await.unwrap();
        assert_eq!(listed.messages.len(), 2);
        let first_hid_before = bob.state.pending_inbound_handshakes[0].handshake_id;
        let batch = bob.challenge_listed_v3(AUDIENCE, &listed).await;
        assert_eq!(batch.challenges.len(), 1);
        assert_eq!(batch.ack_ids.len(), 1);
        assert_eq!(batch.transient_errors.len(), 1);
        assert_eq!(batch.transient_errors[0].2.kind(), ErrorKind::LimitExceeded);
        assert!(!batch.ack_ids.contains(&batch.transient_errors[0].0));
        assert_eq!(
            bob.state.pending_inbound_handshakes.len(),
            MAX_PENDING_INBOUND_HANDSHAKES
        );
        assert_eq!(
            bob.state.pending_inbound_handshakes[0].handshake_id, first_hid_before,
            "oldest pending inbound handshake must not be evicted on global cap"
        );
    }
}
