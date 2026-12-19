//! Per-peer Pure-PQC v3 conversation state (`Session`, `SessionState`, `Role`) and its
//! `serde` / `prost` persistence codecs.

use core::fmt;
use core::mem;

use bytes::Bytes;
use party::{EncryptedMessage, Party};
use pq_identity::{AccountId, IkKemSecretKey, RootPublicKey};
use prost::Message as _;
use protocol::{
    MAX_SAFE_INTEGER,
    content::Hello,
    handshake_v3::{InitialBodyV3, SendInitialV3Request},
    limits::{MAX_HEADER_SIZE, MAX_INITIAL_MESSAGE_SIZE, MAX_INLINE_MESSAGE_SIZE},
    mailbox_v3::{
        EnvelopeV3, WRITE_TOKEN_HASH_LENGTH, decode_carried_initial_bytes, hash_write_token,
    },
};
use subtle::ConstantTimeEq;
use x3dh::{HANDSHAKE_ID_LENGTH, HandshakeChallenge, InitiatorPending};
use zeroize::{ZeroizeOnDrop, Zeroizing};

use crate::envelope::{WriteToken, predict_next_encrypted_header_len};
use crate::grants::merge_pending_grants;
#[cfg(feature = "prost")]
use crate::proto;
#[cfg(feature = "serde")]
use crate::serde_helpers;
use crate::{
    DecryptedMessage, Error, ErrorKind, KEPT_SESSIONS, MAX_DIRECTION_CHANGES,
    MAX_PENDING_REGISTER_GRANTS, PARTY_AEAD_OVERHEAD, PendingGrant, Result, Sealed, call,
};

/// A Pure-PQC v3 conversation with one peer: encrypts and decrypts over the every-turn causal
/// `ML-KEM-1024` Double Ratchet ([`Party`]) and pushes sealed messages through `mailbox.v3`.
#[derive(Debug)]
pub struct Session<M> {
    pub(crate) mailbox: M,
    pub(crate) state: SessionState,
    /// One-time authorization granting [`Session::check_peer_hello`] permission to accept the
    /// equal `session_seq` carried by the initial `Hello` on a freshly established responder
    /// session without mutating `active.peer_session_seq` needed by [`Session::accept_replacement`].
    ///
    /// Always `None` on [`Session::restore`] so restarting a responder session never re-opens the
    /// equal-sequence exception.
    allow_initial_hello_id: Option<[u8; HANDSHAKE_ID_LENGTH]>,
}

/// Persisted state of a Pure-PQC v3 [`Session`] with one peer.
///
/// Zeroizes all ratchet keys and outgoing write tokens on drop; [`Debug`] redacts all secrets.
#[cfg_attr(
    feature = "serde",
    derive(serde::Serialize, serde::Deserialize),
    serde(try_from = "RawSessionState")
)]
pub struct SessionState {
    pub(crate) active: Option<Active>,
    pub(crate) others: Vec<Earlier>,
    pub(crate) me_root_pk: RootPublicKey,
    pub(crate) peer_root_pk: RootPublicKey,
    pub(crate) last: LastAction,
    pub(crate) direction_changes: u32,
    pub(crate) next_session_seq: u64,
    pub(crate) peer_session_seq: u64,
    pub(crate) pending_register_grants: Vec<PendingGrant>,
}

impl ZeroizeOnDrop for SessionState {}

impl fmt::Debug for SessionState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SessionState")
            .field("active", &self.active)
            .field("others", &self.others)
            .field("me_root_pk", &self.me_root_pk)
            .field("peer_root_pk", &self.peer_root_pk)
            .field("last", &self.last)
            .field("direction_changes", &self.direction_changes)
            .field("next_session_seq", &self.next_session_seq)
            .field("peer_session_seq", &self.peer_session_seq)
            .field(
                "pending_register_grants",
                &self.pending_register_grants.len(),
            )
            .finish()
    }
}

/// Local role in the original authenticated handshake.
#[derive(Debug, Copy, Clone, Eq, PartialEq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub enum Role {
    /// Originated the greeting.
    Initiator = 1,
    /// Authenticated and accepted the greeting.
    Responder = 2,
}

#[cfg(feature = "prost")]
impl TryFrom<i32> for Role {
    type Error = Error;

    fn try_from(value: i32) -> Result<Self> {
        match value {
            1 => Ok(Self::Initiator),
            2 => Ok(Self::Responder),
            _ => Err(ErrorKind::MalformedState.into()),
        }
    }
}

/// Result of completing Bob's Flight-2 [`HandshakeChallenge`] on Alice's initiator [`Session`].
///
/// Persist [`Session::state`] and [`Client::state`](crate::Client::state), flush the staged
/// `new_inbound_token_hash` grant on Alice's mailbox relay, push `confirm_sealed` (Flight 3) to
/// Bob's mailbox, and then flush any queued application messages.
#[derive(Debug)]
pub struct CompletedChallengeV3 {
    /// Flight-3 [`HandshakeConfirm`](x3dh::HandshakeConfirm) sealed under the Stage-2 mutually
    /// authenticated `Party` (`wt_a_to_b_auth`), ready for `Session::push_v3`.
    pub confirm_sealed: Sealed,
    /// Authenticated `SHA-512("mailbox.v3/write-token\0" || wt_b_to_a_auth)` staged in
    /// `Session::pending_register_grants` with `pin_active: true`.
    pub new_inbound_token_hash: [u8; WRITE_TOKEN_HASH_LENGTH],
    /// Monotonic grant version assigned to `new_inbound_token_hash`.
    pub grant_version: u64,
    /// Deterministic 32-byte handshake identifier.
    pub handshake_id: [u8; HANDSHAKE_ID_LENGTH],
}

#[cfg(feature = "serde")]
mod pending_outbound_serde {
    use pq_identity::{AccountId, CERT_DIGEST_LENGTH};
    use serde::{Deserialize, Deserializer, Serialize, Serializer, de};
    use x3dh::{
        HANDSHAKE_ID_LENGTH, InitiatorPending, KEY_LENGTH, ML_KEM_1024_SEED_LENGTH,
        TRANSCRIPT_HASH_LENGTH,
    };
    use zeroize::Zeroizing;

    use crate::serde_helpers;

    #[derive(Serialize)]
    struct WireRef<'a> {
        account_id_a: AccountId,
        account_id_b: AccountId,
        #[serde(with = "serde_helpers::bytes_32")]
        handshake_id: [u8; HANDSHAKE_ID_LENGTH],
        cert_seq_a: u64,
        #[serde(with = "serde_helpers::bytes_64")]
        cert_digest_a: [u8; CERT_DIGEST_LENGTH],
        #[serde(with = "serde_helpers::bytes_64")]
        user_payload_hash: [u8; TRANSCRIPT_HASH_LENGTH],
        #[serde(with = "serde_helpers::bytes_64")]
        th_pre: [u8; TRANSCRIPT_HASH_LENGTH],
        #[serde(with = "serde_helpers::zeroizing_32")]
        pre_master_secret: &'a Zeroizing<[u8; KEY_LENGTH]>,
        #[serde(with = "serde_helpers::zeroizing_64")]
        dk_a1_seed: &'a Zeroizing<[u8; ML_KEM_1024_SEED_LENGTH]>,
    }

    #[derive(Deserialize)]
    struct Wire {
        account_id_a: AccountId,
        account_id_b: AccountId,
        #[serde(with = "serde_helpers::bytes_32")]
        handshake_id: [u8; HANDSHAKE_ID_LENGTH],
        cert_seq_a: u64,
        #[serde(with = "serde_helpers::bytes_64")]
        cert_digest_a: [u8; CERT_DIGEST_LENGTH],
        #[serde(with = "serde_helpers::bytes_64")]
        user_payload_hash: [u8; TRANSCRIPT_HASH_LENGTH],
        #[serde(with = "serde_helpers::bytes_64")]
        th_pre: [u8; TRANSCRIPT_HASH_LENGTH],
        #[serde(with = "serde_helpers::zeroizing_32")]
        pre_master_secret: Zeroizing<[u8; KEY_LENGTH]>,
        #[serde(with = "serde_helpers::zeroizing_64")]
        dk_a1_seed: Zeroizing<[u8; ML_KEM_1024_SEED_LENGTH]>,
    }

    pub(crate) fn serialize<S: Serializer>(
        value: &Option<InitiatorPending>,
        serializer: S,
    ) -> core::result::Result<S::Ok, S::Error> {
        match value {
            None => serializer.serialize_none(),
            Some(p) => {
                let pms = Zeroizing::new(*p.pre_master_secret());
                let dk = Zeroizing::new(*p.dk_a1_seed());
                serializer.serialize_some(&WireRef {
                    account_id_a: p.account_id_a(),
                    account_id_b: p.account_id_b(),
                    handshake_id: *p.handshake_id(),
                    cert_seq_a: p.cert_seq_a(),
                    cert_digest_a: *p.cert_digest_a(),
                    user_payload_hash: *p.user_payload_hash(),
                    th_pre: *p.th_pre(),
                    pre_master_secret: &pms,
                    dk_a1_seed: &dk,
                })
            }
        }
    }

    pub(crate) fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> core::result::Result<Option<InitiatorPending>, D::Error> {
        let opt = Option::<Wire>::deserialize(deserializer)?;
        opt.map(|w| {
            InitiatorPending::from_parts(
                w.account_id_a,
                w.account_id_b,
                w.handshake_id,
                w.cert_seq_a,
                w.cert_digest_a,
                w.user_payload_hash,
                w.th_pre,
                w.pre_master_secret,
                w.dk_a1_seed,
            )
            .map_err(de::Error::custom)
        })
        .transpose()
    }
}

/// Active sending/receiving session inside [`SessionState`].
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub(crate) struct Active {
    pub(crate) party: Party,
    /// Deterministic 32-byte `handshake_id` shared by both peers (used for tie-breaking).
    #[cfg_attr(feature = "serde", serde(with = "serde_helpers::bytes_32"))]
    pub(crate) id: [u8; HANDSHAKE_ID_LENGTH],
    /// Whether the peer is known to have this session (peer initiated it or answered on it).
    pub(crate) known_by_peer: bool,
    /// Whether `me` initiated this session (enforces strict role-ordered 128-byte AD validation).
    pub(crate) role: Role,
    /// Encoded `InitialBodyV3` retained while `pending_outbound.is_some()` for Flight-1 retries
    /// (`<= 24 KiB`; cleared once Flight 2 completes).
    #[cfg_attr(
        feature = "serde",
        serde(
            serialize_with = "serde_helpers::bounded_zeroizing_bytes::serialize",
            deserialize_with = "serde_helpers::bounded_zeroizing_bytes::deserialize::<_, MAX_INITIAL_MESSAGE_SIZE>"
        )
    )]
    pub(crate) initial_message: Bytes,
    /// Directional 32-byte outgoing write token (`WT_A_to_B_auth` if initiator, `WT_B_to_A_auth`
    /// if responder).
    pub(crate) send_write_token: WriteToken,
    /// 64-byte `SHA-512` hash of the peer's directional write token for O(1) mailbox dispatch.
    #[cfg_attr(feature = "serde", serde(with = "serde_helpers::bytes_64"))]
    pub(crate) inbound_token_hash: [u8; WRITE_TOKEN_HASH_LENGTH],
    /// Peer's `Hello.session_seq` that created this session (`0` if locally initiated or unset).
    pub(crate) peer_session_seq: u64,
    /// Initiator-side pending deniable handshake state awaiting Bob's Flight-2 challenge.
    /// `None` for responders and for initiators after Flight 2 has completed.
    #[cfg_attr(feature = "serde", serde(default, with = "pending_outbound_serde"))]
    pub(crate) pending_outbound: Option<InitiatorPending>,
}

impl ZeroizeOnDrop for Active {}

impl fmt::Debug for Active {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Active")
            .field("party", &self.party)
            .field("handshake_id_prefix", &&self.id[..8])
            .field("known_by_peer", &self.known_by_peer)
            .field("role", &self.role)
            .field("initial_message_len", &self.initial_message.len())
            .field("peer_session_seq", &self.peer_session_seq)
            .field("awaiting_challenge", &self.pending_outbound.is_some())
            .finish_non_exhaustive()
    }
}

/// An earlier archived session inside [`SessionState`], which only decrypts.
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub(crate) struct Earlier {
    pub(crate) role: Role,
    pub(crate) party: Party,
    #[cfg_attr(feature = "serde", serde(with = "serde_helpers::bytes_64"))]
    pub(crate) inbound_token_hash: [u8; WRITE_TOKEN_HASH_LENGTH],
}

impl ZeroizeOnDrop for Earlier {}

impl fmt::Debug for Earlier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Earlier")
            .field("party", &self.party)
            .field("inbound_token_hash_prefix", &&self.inbound_token_hash[..8])
            .finish_non_exhaustive()
    }
}

impl From<Active> for Earlier {
    fn from(active: Active) -> Self {
        Self {
            role: active.role,
            party: active.party,
            inbound_token_hash: active.inbound_token_hash,
        }
    }
}

/// What was done last on a [`SessionState`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub(crate) enum LastAction {
    None,
    Sent,
    ReceivedActive,
    ReceivedEarlier,
}

/// Validate strict 128-byte role-ordered session associated data:
/// `AD = account_id_initiator[32] || account_id_responder[32] || TH_pre[64]`.
fn check_v3_party_ad(ad: &[u8], me_id: &AccountId, peer_id: &AccountId, role: Role) -> Result<()> {
    if ad.len() != x3dh::ASSOCIATED_DATA_LENGTH {
        return Err(ErrorKind::MalformedState.into());
    }
    let (init_bytes, resp_bytes) = (&ad[..32], &ad[32..64]);
    let me_is_init = bool::from(init_bytes.ct_eq(me_id.as_bytes()))
        && bool::from(resp_bytes.ct_eq(peer_id.as_bytes()));
    let peer_is_init = bool::from(init_bytes.ct_eq(peer_id.as_bytes()))
        && bool::from(resp_bytes.ct_eq(me_id.as_bytes()));
    let valid = match role {
        Role::Initiator => me_is_init,
        Role::Responder => peer_is_init,
    };
    if !valid {
        return Err(ErrorKind::MalformedState.into());
    }
    Ok(())
}

impl SessionState {
    /// This client's 64-byte root public key.
    #[must_use]
    pub const fn me_root_pk(&self) -> &RootPublicKey {
        &self.me_root_pk
    }

    /// The peer's 64-byte root public key.
    #[must_use]
    pub const fn peer_root_pk(&self) -> &RootPublicKey {
        &self.peer_root_pk
    }

    /// This client's 32-byte [`AccountId`].
    #[must_use]
    pub fn me_account_id(&self) -> AccountId {
        self.me_root_pk.account_id()
    }

    /// The peer's 32-byte [`AccountId`].
    #[must_use]
    pub fn peer_account_id(&self) -> AccountId {
        self.peer_root_pk.account_id()
    }

    /// 64-byte `SHA-512` inbound write-token hash of the active session, if any.
    #[must_use]
    pub fn active_inbound_token_hash(&self) -> Option<[u8; WRITE_TOKEN_HASH_LENGTH]> {
        self.active.as_ref().map(|active| active.inbound_token_hash)
    }

    /// All inbound write-token hashes (`SHA-512`) across the active and kept earlier sessions for
    /// O(1) unified mailbox dispatch.
    pub fn inbound_token_hashes(&self) -> impl Iterator<Item = [u8; WRITE_TOKEN_HASH_LENGTH]> + '_ {
        self.active
            .iter()
            .map(|active| active.inbound_token_hash)
            .chain(self.others.iter().map(|earlier| earlier.inbound_token_hash))
    }

    /// Inbound write-token hashes of all kept earlier (archived) sessions.
    pub fn earlier_inbound_token_hashes(
        &self,
    ) -> impl Iterator<Item = [u8; WRITE_TOKEN_HASH_LENGTH]> + '_ {
        self.others.iter().map(|earlier| earlier.inbound_token_hash)
    }

    /// Queued write-token registrations awaiting relay confirmation.
    #[must_use]
    pub fn pending_register_grants(&self) -> &[PendingGrant] {
        &self.pending_register_grants
    }

    /// Strictly validate bounded collections, integer limits, pending grants, carried initial
    /// binding, and 128-byte role-ordered AD on every `Party`.
    pub fn validate(&self) -> Result<()> {
        let me_id = self.me_root_pk.account_id();
        let peer_id = self.peer_root_pk.account_id();

        if self.others.len() > KEPT_SESSIONS
            || self.pending_register_grants.len() > MAX_PENDING_REGISTER_GRANTS
            || self.next_session_seq > MAX_SAFE_INTEGER
            || self.peer_session_seq > MAX_SAFE_INTEGER
        {
            return Err(ErrorKind::MalformedState.into());
        }
        for (idx, grant) in self.pending_register_grants.iter().enumerate() {
            if grant.grant_version == 0 || grant.grant_version > MAX_SAFE_INTEGER {
                return Err(ErrorKind::MalformedState.into());
            }
            if self.pending_register_grants[..idx]
                .iter()
                .any(|prev| prev.token_hash == grant.token_hash)
            {
                return Err(ErrorKind::MalformedState.into());
            }
        }
        for (idx, earlier) in self.others.iter().enumerate() {
            if self.others[..idx]
                .iter()
                .any(|prev| prev.inbound_token_hash == earlier.inbound_token_hash)
            {
                return Err(ErrorKind::MalformedState.into());
            }
            check_v3_party_ad(
                earlier.party.associated_data(),
                &me_id,
                &peer_id,
                earlier.role,
            )?;
        }
        if let Some(active) = &self.active {
            if self
                .others
                .iter()
                .any(|earlier| earlier.inbound_token_hash == active.inbound_token_hash)
            {
                return Err(ErrorKind::MalformedState.into());
            }
            if active.id == [0u8; HANDSHAKE_ID_LENGTH]
                || active.peer_session_seq > MAX_SAFE_INTEGER
                || active.initial_message.len() > MAX_INITIAL_MESSAGE_SIZE
            {
                return Err(ErrorKind::MalformedState.into());
            }
            if active.role == Role::Responder
                && (!active.known_by_peer
                    || !active.initial_message.is_empty()
                    || active.pending_outbound.is_some()
                    || active.peer_session_seq > self.peer_session_seq)
            {
                return Err(ErrorKind::MalformedState.into());
            }
            if active.known_by_peer
                && (!active.initial_message.is_empty() || active.pending_outbound.is_some())
            {
                return Err(ErrorKind::MalformedState.into());
            }
            if let Some(pending) = &active.pending_outbound {
                if active.role != Role::Initiator
                    || active.known_by_peer
                    || active.initial_message.is_empty()
                    || pending.handshake_id() != &active.id
                    || pending.account_id_a() != me_id
                    || pending.account_id_b() != peer_id
                {
                    return Err(ErrorKind::MalformedState.into());
                }
            } else if !active.initial_message.is_empty() {
                return Err(ErrorKind::MalformedState.into());
            }
            check_v3_party_ad(
                active.party.associated_data(),
                &me_id,
                &peer_id,
                active.role,
            )?;
            if !active.initial_message.is_empty() {
                let decoded = InitialBodyV3::decode(active.initial_message.as_ref())
                    .map_err(|_| Error::from(ErrorKind::MalformedState))?;
                decoded
                    .validate()
                    .map_err(|_| Error::from(ErrorKind::MalformedState))?;
                let sender_id = protocol::account_id(&decoded.sender_account_id)
                    .map_err(|_| Error::from(ErrorKind::MalformedState))?;
                let decoded_hid = decoded
                    .handshake_id()
                    .map_err(|_| Error::from(ErrorKind::MalformedState))?;
                if sender_id != me_id || decoded_hid != active.id {
                    return Err(ErrorKind::MalformedState.into());
                }
            }
        }
        Ok(())
    }

    fn archive(&mut self, earlier: Earlier) {
        if self
            .others
            .iter()
            .any(|existing| existing.inbound_token_hash == earlier.inbound_token_hash)
        {
            return;
        }
        self.others.insert(0, earlier);
        self.others.truncate(KEPT_SESSIONS);
    }

    fn reconcile_pending_grants(&mut self) {
        let active_hash = self.active.as_ref().map(|a| a.inbound_token_hash);
        self.pending_register_grants.retain(|g| {
            Some(g.token_hash) == active_hash
                || self
                    .others
                    .iter()
                    .any(|e| e.inbound_token_hash == g.token_hash)
        });
        for grant in &mut self.pending_register_grants {
            if Some(grant.token_hash) != active_hash {
                grant.pin_active = false;
            }
        }
    }

    fn retire_active(&mut self) {
        if let Some(active) = self.active.take()
            && active.pending_outbound.is_none()
        {
            self.archive(active.into());
        }
        self.last = LastAction::None;
        self.direction_changes = 0;
        self.reconcile_pending_grants();
    }

    fn received_earlier(&mut self) {
        if self.last == LastAction::Sent {
            self.direction_changes = self.direction_changes.saturating_add(1);
        }
        self.last = LastAction::ReceivedEarlier;
        if self.direction_changes > MAX_DIRECTION_CHANGES {
            if let Some(active) = self.active.take()
                && active.pending_outbound.is_none()
            {
                self.archive(active.into());
            }
            self.direction_changes = 0;
            self.reconcile_pending_grants();
        }
    }
}

#[cfg(feature = "serde")]
#[derive(serde::Deserialize)]
#[serde(rename = "SessionState")]
struct RawSessionState {
    active: Option<Active>,
    #[serde(deserialize_with = "serde_helpers::deserialize_bounded_vec::<_, _, KEPT_SESSIONS>")]
    others: Vec<Earlier>,
    me_root_pk: RootPublicKey,
    peer_root_pk: RootPublicKey,
    last: LastAction,
    direction_changes: u32,
    next_session_seq: u64,
    peer_session_seq: u64,
    #[serde(
        deserialize_with = "serde_helpers::deserialize_bounded_vec::<_, _, MAX_PENDING_REGISTER_GRANTS>"
    )]
    pending_register_grants: Vec<PendingGrant>,
}

#[cfg(feature = "serde")]
impl TryFrom<RawSessionState> for SessionState {
    type Error = Error;

    fn try_from(raw: RawSessionState) -> Result<Self> {
        let state = Self {
            active: raw.active,
            others: raw.others,
            me_root_pk: raw.me_root_pk,
            peer_root_pk: raw.peer_root_pk,
            last: raw.last,
            direction_changes: raw.direction_changes,
            next_session_seq: raw.next_session_seq,
            peer_session_seq: raw.peer_session_seq,
            pending_register_grants: raw.pending_register_grants,
        };
        state.validate()?;
        Ok(state)
    }
}

#[cfg(feature = "prost")]
impl From<&SessionState> for proto::SessionState {
    fn from(state: &SessionState) -> Self {
        Self {
            party: state.active.as_ref().map(|active| (&active.party).into()),
            handshake_id: state
                .active
                .as_ref()
                .map(|active| active.id.to_vec())
                .unwrap_or_default(),
            known_by_peer: state
                .active
                .as_ref()
                .is_some_and(|active| active.known_by_peer),
            role: state.active.as_ref().map_or(0, |a| a.role as i32),
            initial_message: state
                .active
                .as_ref()
                .map(|active| active.initial_message.to_vec())
                .unwrap_or_default(),
            others: state
                .others
                .iter()
                .map(|earlier| proto::EarlierSession {
                    role: earlier.role as i32,
                    party: Some((&earlier.party).into()),
                    inbound_token_hash: earlier.inbound_token_hash.to_vec(),
                })
                .collect(),
            me_root_pk: state.me_root_pk.as_bytes().to_vec(),
            peer_root_pk: state.peer_root_pk.as_bytes().to_vec(),
            last: match state.last {
                LastAction::None => proto::LastAction::Unspecified,
                LastAction::Sent => proto::LastAction::Sent,
                LastAction::ReceivedActive => proto::LastAction::ReceivedActive,
                LastAction::ReceivedEarlier => proto::LastAction::ReceivedEarlier,
            }
            .into(),
            direction_changes: state.direction_changes,
            next_session_seq: state.next_session_seq,
            peer_session_seq: state.peer_session_seq,
            active_peer_session_seq: state
                .active
                .as_ref()
                .map_or(0, |active| active.peer_session_seq),
            send_write_token: state
                .active
                .as_ref()
                .map(|active| active.send_write_token.0.to_vec())
                .unwrap_or_default(),
            inbound_token_hash: state
                .active
                .as_ref()
                .map(|active| active.inbound_token_hash.to_vec())
                .unwrap_or_default(),
            pending_register_grants: state
                .pending_register_grants
                .iter()
                .map(proto::PendingGrant::from)
                .collect(),
            pending_outbound_handshake: state
                .active
                .as_ref()
                .and_then(|active| active.pending_outbound.as_ref())
                .map(|p| proto::PendingOutboundHandshake {
                    handshake_id: p.handshake_id().to_vec(),
                    cert_seq_a: p.cert_seq_a(),
                    cert_digest_a: p.cert_digest_a().to_vec(),
                    user_payload_hash: p.user_payload_hash().to_vec(),
                    th_pre: p.th_pre().to_vec(),
                    pre_master_secret: p.pre_master_secret().to_vec(),
                    dk_a1_seed: p.dk_a1_seed().to_vec(),
                }),
        }
    }
}

#[cfg(feature = "prost")]
impl TryFrom<&proto::SessionState> for SessionState {
    type Error = Error;

    fn try_from(state: &proto::SessionState) -> Result<Self> {
        fn fixed_arr<const N: usize>(bytes: &[u8]) -> Result<[u8; N]> {
            bytes
                .try_into()
                .map_err(|_| ErrorKind::MalformedState.into())
        }

        if state.others.len() > KEPT_SESSIONS
            || state.pending_register_grants.len() > MAX_PENDING_REGISTER_GRANTS
        {
            return Err(ErrorKind::MalformedState.into());
        }

        let me_root_pk = RootPublicKey::from_slice(&state.me_root_pk)
            .map_err(|_| Error::from(ErrorKind::MalformedState))?;
        let peer_root_pk = RootPublicKey::from_slice(&state.peer_root_pk)
            .map_err(|_| Error::from(ErrorKind::MalformedState))?;
        let me_id = me_root_pk.account_id();
        let peer_id = peer_root_pk.account_id();

        let active = match &state.party {
            Some(proto_party) => {
                if state.initial_message.len() > MAX_INITIAL_MESSAGE_SIZE {
                    return Err(ErrorKind::MalformedState.into());
                }
                check_v3_party_ad(
                    &proto_party.associated_data,
                    &me_id,
                    &peer_id,
                    Role::try_from(state.role)?,
                )?;
                let initial_message = if state.initial_message.is_empty() {
                    Bytes::new()
                } else {
                    protocol::zeroizing_bytes(state.initial_message.clone())
                };
                let pending_outbound = state
                    .pending_outbound_handshake
                    .as_ref()
                    .map(|p| {
                        InitiatorPending::from_parts(
                            me_id,
                            peer_id,
                            fixed_arr(&p.handshake_id)?,
                            p.cert_seq_a,
                            fixed_arr(&p.cert_digest_a)?,
                            fixed_arr(&p.user_payload_hash)?,
                            fixed_arr(&p.th_pre)?,
                            Zeroizing::new(fixed_arr(&p.pre_master_secret)?),
                            Zeroizing::new(fixed_arr(&p.dk_a1_seed)?),
                        )
                        .map_err(|_| Error::from(ErrorKind::MalformedState))
                    })
                    .transpose()?;
                Some(Active {
                    party: Party::try_from(proto_party)?,
                    id: fixed_arr(&state.handshake_id)?,
                    known_by_peer: state.known_by_peer,
                    role: Role::try_from(state.role)?,
                    initial_message,
                    send_write_token: WriteToken(fixed_arr(&state.send_write_token)?),
                    inbound_token_hash: fixed_arr(&state.inbound_token_hash)?,
                    peer_session_seq: state.active_peer_session_seq,
                    pending_outbound,
                })
            }
            None => {
                if !state.handshake_id.is_empty()
                    || !state.send_write_token.is_empty()
                    || !state.inbound_token_hash.is_empty()
                    || state.known_by_peer
                    || state.role != 0
                    || !state.initial_message.is_empty()
                    || state.active_peer_session_seq != 0
                    || state.pending_outbound_handshake.is_some()
                {
                    return Err(ErrorKind::MalformedState.into());
                }
                None
            }
        };

        let last = match proto::LastAction::try_from(state.last) {
            Ok(proto::LastAction::Unspecified) => LastAction::None,
            Ok(proto::LastAction::Sent) => LastAction::Sent,
            Ok(proto::LastAction::ReceivedActive) => LastAction::ReceivedActive,
            Ok(proto::LastAction::ReceivedEarlier) => LastAction::ReceivedEarlier,
            Err(_) => return Err(ErrorKind::MalformedState.into()),
        };

        let pending_register_grants = state
            .pending_register_grants
            .iter()
            .map(PendingGrant::try_from)
            .collect::<Result<Vec<_>>>()?;

        let others = state
            .others
            .iter()
            .map(|earlier| {
                let proto_party = earlier.party.as_ref().ok_or(ErrorKind::MalformedState)?;
                check_v3_party_ad(
                    &proto_party.associated_data,
                    &me_id,
                    &peer_id,
                    Role::try_from(earlier.role)?,
                )?;
                Ok(Earlier {
                    role: Role::try_from(earlier.role)?,
                    party: Party::try_from(proto_party)?,
                    inbound_token_hash: fixed_arr(&earlier.inbound_token_hash)?,
                })
            })
            .collect::<Result<Vec<_>>>()?;

        let restored = Self {
            active,
            others,
            me_root_pk,
            peer_root_pk,
            last,
            direction_changes: state.direction_changes,
            next_session_seq: state.next_session_seq,
            peer_session_seq: state.peer_session_seq,
            pending_register_grants,
        };
        restored.validate()?;
        Ok(restored)
    }
}

impl<M> Session<M> {
    pub(crate) fn new(
        mailbox: M,
        active: Active,
        me_root_pk: RootPublicKey,
        peer_root_pk: RootPublicKey,
    ) -> Self {
        let last = if active.known_by_peer {
            LastAction::ReceivedActive
        } else {
            LastAction::None
        };
        let allow_initial_hello_id =
            (active.role == Role::Responder && active.peer_session_seq > 0).then_some(active.id);
        let mut session = Self::restore(
            mailbox,
            SessionState {
                active: Some(active),
                others: Vec::new(),
                me_root_pk,
                peer_root_pk,
                last,
                direction_changes: 0,
                next_session_seq: 0,
                peer_session_seq: 0,
                pending_register_grants: Vec::new(),
            },
        );
        session.allow_initial_hello_id = allow_initial_hello_id;
        session
    }

    /// Restore a [`Session`] over `mailbox` from a saved [`SessionState`].
    pub fn restore(mailbox: M, state: SessionState) -> Self {
        Self {
            mailbox,
            state,
            allow_initial_hello_id: None,
        }
    }

    /// Persisted [`SessionState`] to save atomically together with any newly [`Sealed`] outbox
    /// envelope after every encrypt (before transmitting `PushV3`), and after every decrypt.
    #[must_use]
    pub fn state(&self) -> &SessionState {
        &self.state
    }

    /// This client's 64-byte root public key.
    #[must_use]
    pub const fn me_root_pk(&self) -> &RootPublicKey {
        &self.state.me_root_pk
    }

    /// The peer's 64-byte root public key.
    #[must_use]
    pub const fn peer_root_pk(&self) -> &RootPublicKey {
        &self.state.peer_root_pk
    }

    /// This client's 32-byte [`AccountId`].
    #[must_use]
    pub fn me_account_id(&self) -> AccountId {
        self.state.me_account_id()
    }

    /// The peer's 32-byte [`AccountId`].
    #[must_use]
    pub fn peer_account_id(&self) -> AccountId {
        self.state.peer_account_id()
    }

    /// Whether this session has no active party to send on (`start_again_v3` required).
    #[must_use]
    pub fn needs_new_session(&self) -> bool {
        self.state.active.is_none()
    }

    /// Deterministic 32-byte `handshake_id` of the active session, if any.
    #[must_use]
    pub fn active_handshake_id(&self) -> Option<&[u8; HANDSHAKE_ID_LENGTH]> {
        self.state.active.as_ref().map(|active| &active.id)
    }

    /// Deterministic 32-byte `handshake_id` of the active session, copied by value.
    #[must_use]
    pub fn handshake_id(&self) -> Option<[u8; HANDSHAKE_ID_LENGTH]> {
        self.active_handshake_id().copied()
    }

    /// Build a [`call::CallContext`] bound to this session's active `handshake_id` and peer
    /// account identities, or fail with [`ErrorKind::NoSession`] if no active session exists.
    pub fn call_context(
        &self,
        call_id: [u8; call::CALL_ID_LENGTH],
        local_is_initiator: bool,
    ) -> Result<call::CallContext> {
        let handshake_id = self.handshake_id().ok_or(ErrorKind::NoSession)?;
        let me = *self.me_account_id().as_bytes();
        let peer = *self.peer_account_id().as_bytes();
        let (initiator_account_id, responder_account_id) = if local_is_initiator {
            (me, peer)
        } else {
            (peer, me)
        };
        Ok(call::CallContext {
            call_id,
            initiator_account_id,
            responder_account_id,
            handshake_id,
        })
    }

    /// Whether the peer is known to have the active session.
    #[must_use]
    pub fn is_known_by_peer(&self) -> bool {
        self.state
            .active
            .as_ref()
            .is_some_and(|active| active.known_by_peer)
    }

    /// Whether the active initiator session is still awaiting Bob's Flight-2
    /// [`HandshakeChallenge`] before application messages can be encrypted.
    #[must_use]
    pub fn is_awaiting_challenge(&self) -> bool {
        self.state
            .active
            .as_ref()
            .is_some_and(|active| active.pending_outbound.is_some())
    }

    /// The `cert_seq_a` referenced by the active pending outbound handshake, if awaiting Flight 2.
    #[must_use]
    pub fn pending_outbound_cert_seq(&self) -> Option<u64> {
        self.state
            .active
            .as_ref()?
            .pending_outbound
            .as_ref()
            .map(InitiatorPending::cert_seq_a)
    }

    /// The Stage-1 `inbound_token_hash` (`hash(wt_b_to_a)`) expecting Bob's Flight-2 challenge,
    /// if awaiting Flight 2.
    #[must_use]
    pub fn pending_outbound_token_hash(&self) -> Option<[u8; WRITE_TOKEN_HASH_LENGTH]> {
        let active = self.state.active.as_ref()?;
        active
            .pending_outbound
            .as_ref()
            .map(|_| active.inbound_token_hash)
    }

    /// Alice's Stage 3: decrypt and verify Bob's Flight-2 [`HandshakeChallenge`] from `envelope`,
    /// promote the active session onto the Stage-2 mutually authenticated `Party`, destroy the
    /// ephemeral `dk_a1_seed`, stage the authenticated inbound write-token grant
    /// `hash(wt_b_to_a_auth)`, and return [`CompletedChallengeV3`] carrying Flight 3
    /// (`HandshakeConfirm`) sealed for `Session::push_v3`.
    pub fn complete_handshake_challenge_v3(
        &mut self,
        envelope: &EnvelopeV3,
        ik_kem_sk: &IkKemSecretKey,
        next_grant_version: u64,
    ) -> Result<CompletedChallengeV3> {
        if next_grant_version == 0 || next_grant_version > MAX_SAFE_INTEGER {
            return Err(ErrorKind::InvalidArgument.into());
        }
        let active = self.state.active.as_mut().ok_or(ErrorKind::NoSession)?;
        if active.pending_outbound.is_none() {
            return Err(ErrorKind::InvalidMessage.into());
        }
        if !bool::from(
            envelope
                .token_hash
                .as_ref()
                .ct_eq(active.inbound_token_hash.as_slice()),
        ) {
            return Err(ErrorKind::Undecryptable.into());
        }
        let inline = envelope.message.as_ref().ok_or(ErrorKind::InvalidMessage)?;
        // Decrypt on a scratch copy (when `prost` is enabled) so any downstream failure in
        // `HandshakeChallenge::decode`, `complete_challenge`, `Party::init_responder`, or
        // `auth_party.encrypt` leaves `active.party` completely untouched.
        #[cfg(feature = "prost")]
        let challenge_bytes = {
            let mut scratch = Party::try_from(&party::proto::Party::from(&active.party))?;
            Zeroizing::new(scratch.decrypt(inline)?)
        };
        #[cfg(not(feature = "prost"))]
        let challenge_bytes = Zeroizing::new(active.party.decrypt(inline)?);
        let challenge = HandshakeChallenge::decode(&challenge_bytes)
            .map_err(|e| Error::new(ErrorKind::InvalidMessage, e))?;
        let pending = active
            .pending_outbound
            .as_ref()
            .expect("checked pending_outbound is Some");
        let completed = pending
            .complete_challenge(ik_kem_sk, &challenge)
            .map_err(|e| Error::new(ErrorKind::InvalidMessage, e))?;

        let mut auth_party = Party::init_responder(
            (*completed.agreement.rk_0).into(),
            (*completed.agreement.ck_b1).into(),
            (*completed.agreement.hk_b1).into(),
            (*completed.agreement.nhk_a2).into(),
            completed.peer_ek_b2.as_slice(),
            completed.agreement.associated_data,
        )?;
        let confirm_bytes = Zeroizing::new(completed.confirm.encode());
        let confirm_msg = auth_party.encrypt(confirm_bytes.as_slice())?;

        let new_send_token = WriteToken(*completed.agreement.wt_a_to_b);
        let confirm_write_token = Zeroizing::new(*completed.agreement.wt_confirm_a_to_b);
        let new_inbound_token_hash = hash_write_token(&completed.agreement.wt_b_to_a);
        let handshake_id = active.id;

        // Commit atomically: replace Stage-1 bootstrap Party with Stage-2 authenticated Party,
        // erase `pending_outbound` (zeroizing `dk_a1_seed`), and clear Flight-1 `initial_message`.
        active.party = auth_party;
        active.pending_outbound = None;
        active.initial_message = Bytes::new();
        active.send_write_token = new_send_token;
        active.inbound_token_hash = new_inbound_token_hash;
        self.state.last = LastAction::Sent;
        self.allow_initial_hello_id = None;

        self.queue_pending_grant(PendingGrant {
            token_hash: new_inbound_token_hash,
            grant_version: next_grant_version,
            pin_active: true,
        })?;
        self.state.reconcile_pending_grants();

        // Flight 3 uses the dedicated confirmation write token `wt_confirm_a_to_b` so Bob can
        // complete the handshake without opening `wt_a_to_b` (application traffic) before Accept.
        let confirm_sealed = Sealed {
            message: confirm_msg,
            write_token: confirm_write_token,
            initial_message: None,
        };
        Ok(CompletedChallengeV3 {
            confirm_sealed,
            new_inbound_token_hash,
            grant_version: next_grant_version,
            handshake_id,
        })
    }

    /// Maximum plaintext byte length that can be sealed by the next [`Session::encrypt`] call
    /// while staying within [`MAX_INLINE_MESSAGE_SIZE`] (64 KiB), or `None` if retired.
    #[must_use]
    pub fn max_inline_plaintext_len(&self) -> Option<usize> {
        let active = self.state.active.as_ref()?;
        let header_len = predict_next_encrypted_header_len(&active.party);
        MAX_INLINE_MESSAGE_SIZE.checked_sub(header_len.saturating_add(PARTY_AEAD_OVERHEAD))
    }

    /// Encoded byte length of the active session's carried `initial_message`, or `0` if none.
    #[must_use]
    pub fn carried_initial_len(&self) -> usize {
        self.state
            .active
            .as_ref()
            .map_or(0, |active| active.initial_message.len())
    }

    /// Build a wire [`SendInitialV3Request`] for the active session's carried `initial_message`,
    /// if any (used to retry an unconfirmed initial greeting).
    #[must_use]
    pub fn pending_initial_request(&self) -> Option<SendInitialV3Request> {
        let raw = &self.state.active.as_ref()?.initial_message;
        if raw.is_empty() {
            return None;
        }
        let wire = decode_carried_initial_bytes(raw.clone())?;
        Some(SendInitialV3Request {
            recipient_account_id: Bytes::copy_from_slice(self.peer_account_id().as_bytes()),
            message: Some(wire),
        })
    }

    /// 64-byte `SHA-512` inbound write-token hash of the active session, if any.
    #[must_use]
    pub fn active_inbound_token_hash(&self) -> Option<[u8; WRITE_TOKEN_HASH_LENGTH]> {
        self.state.active_inbound_token_hash()
    }

    /// All inbound write-token hashes (`SHA-512`) across active and kept earlier sessions.
    pub fn inbound_token_hashes(&self) -> impl Iterator<Item = [u8; WRITE_TOKEN_HASH_LENGTH]> + '_ {
        self.state.inbound_token_hashes()
    }

    /// Inbound write-token hashes of all kept earlier (archived) sessions.
    pub fn earlier_inbound_token_hashes(
        &self,
    ) -> impl Iterator<Item = [u8; WRITE_TOKEN_HASH_LENGTH]> + '_ {
        self.state.earlier_inbound_token_hashes()
    }

    /// Queued write-token registrations awaiting relay confirmation.
    #[must_use]
    pub fn pending_register_grants(&self) -> &[PendingGrant] {
        &self.state.pending_register_grants
    }

    /// Whether the active session's inbound write token still has a pending registration.
    #[must_use]
    pub fn has_pending_active_grant(&self) -> bool {
        self.active_inbound_token_hash().is_some_and(|active_hash| {
            self.state
                .pending_register_grants
                .iter()
                .any(|g| g.token_hash == active_hash)
        })
    }

    /// Stage a write-token grant registration on this session, deduplicating by `token_hash` and
    /// capping at [`MAX_PENDING_REGISTER_GRANTS`] while preserving the active hash.
    pub fn queue_pending_grant(&mut self, grant: PendingGrant) -> Result<()> {
        if grant.grant_version == 0 || grant.grant_version > MAX_SAFE_INTEGER {
            return Err(ErrorKind::InvalidArgument.into());
        }
        let active_hash = self.active_inbound_token_hash();
        merge_pending_grants(
            &mut self.state.pending_register_grants,
            core::iter::once(grant),
            active_hash,
        );
        Ok(())
    }

    /// Remove any staged pending grant matching `token_hash` with `grant_version <= confirmed_version`.
    pub fn remove_pending_grant(
        &mut self,
        token_hash: &[u8; WRITE_TOKEN_HASH_LENGTH],
        confirmed_version: u64,
    ) -> bool {
        let before = self.state.pending_register_grants.len();
        self.state
            .pending_register_grants
            .retain(|g| !(g.token_hash == *token_hash && g.grant_version <= confirmed_version));
        self.state.pending_register_grants.len() != before
    }

    /// Drop all staged pending write-token registrations on this session.
    pub fn clear_pending_grants(&mut self) {
        self.state.pending_register_grants.clear();
    }

    /// Next outgoing monotonic `Hello.session_seq` for this peer (`>= 1`).
    #[must_use]
    pub fn next_session_seq(&self) -> u64 {
        self.state.next_session_seq.max(1)
    }

    /// Allocate and advance the next outgoing `Hello.session_seq`, saturating at
    /// [`MAX_SAFE_INTEGER`]. Prefer [`Self::try_allocate_session_seq`] to fail explicitly on
    /// exhaustion rather than repeating [`MAX_SAFE_INTEGER`].
    pub fn allocate_session_seq(&mut self) -> u64 {
        let seq = self.next_session_seq();
        self.state.next_session_seq = seq.saturating_add(1).min(MAX_SAFE_INTEGER);
        seq
    }

    /// Checked counterpart to [`Self::allocate_session_seq`] that fails with
    /// [`ErrorKind::CounterExhausted`] once `next_session_seq` reaches [`MAX_SAFE_INTEGER`],
    /// guaranteeing strict monotonicity.
    pub fn try_allocate_session_seq(&mut self) -> Result<u64> {
        let seq = self.next_session_seq();
        if seq >= MAX_SAFE_INTEGER {
            return Err(ErrorKind::CounterExhausted.into());
        }
        self.state.next_session_seq = seq + 1;
        Ok(seq)
    }

    /// Highest `Hello.session_seq` observed from this peer.
    #[must_use]
    pub const fn peer_session_seq(&self) -> u64 {
        self.state.peer_session_seq
    }

    /// `Hello.session_seq` carried by the active peer-initiated session (`0` if none or unset).
    #[must_use]
    pub fn active_peer_session_seq(&self) -> u64 {
        self.state
            .active
            .as_ref()
            .map_or(0, |active| active.peer_session_seq)
    }

    /// Build a Pure-PQC v3 [`Hello`] greeting for starting a new session with this peer,
    /// allocating the next monotonic outgoing `session_seq`. Prefer [`Self::try_make_hello`] for
    /// checked monotonicity.
    pub fn make_hello(&mut self, name: impl Into<String>) -> Hello {
        let session_seq = self.allocate_session_seq();
        Hello {
            name: name.into(),
            pq_capable: true,
            max_version: protocol::PROTOCOL_VERSION,
            session_seq,
            offered_suites: vec![protocol::PROTOCOL_VERSION],
            pq_ratchet_capable: true,
        }
    }

    /// Checked counterpart to [`Self::make_hello`] that fails with [`ErrorKind::CounterExhausted`]
    /// if the outgoing `session_seq` counter is exhausted.
    pub fn try_make_hello(&mut self, name: impl Into<String>) -> Result<Hello> {
        let session_seq = self.try_allocate_session_seq()?;
        Ok(Hello {
            name: name.into(),
            pq_capable: true,
            max_version: protocol::PROTOCOL_VERSION,
            session_seq,
            offered_suites: vec![protocol::PROTOCOL_VERSION],
            pq_ratchet_capable: true,
        })
    }

    /// Validate a peer's decrypted [`Hello`] monotonic `session_seq`, returning `true` if fresh
    /// (updating `peer_session_seq`) or `false` if stale / out-of-range.
    ///
    /// On a freshly accepted responder session (before any subsequent messages are sent or
    /// received), the peer's initial `Hello` carrying `session_seq == active_peer_session_seq()`
    /// is accepted at most once without mutating `active_peer_session_seq()`; subsequent greetings
    /// with the same `session_seq` are rejected as stale.
    pub fn check_peer_hello(&mut self, hello: &Hello) -> bool {
        if hello.session_seq > MAX_SAFE_INTEGER {
            return false;
        }
        let own_initial_id = if (1..=MAX_SAFE_INTEGER).contains(&hello.session_seq)
            && self.state.peer_session_seq == hello.session_seq
            && self.state.last == LastAction::ReceivedActive
        {
            self.state.active.as_ref().and_then(|active| {
                let ratchet = active.party.ratchet();
                let is_fresh_responder = active.role == Role::Responder
                    && active.peer_session_seq == hello.session_seq
                    && self.allow_initial_hello_id == Some(active.id)
                    && ratchet.sending_message_number().is_none_or(|n| n == 0)
                    && ratchet.receiving_message_number() == Some(1)
                    && ratchet.previous_chain_length() == 0;
                is_fresh_responder.then_some(active.id)
            })
        } else {
            None
        };
        if self.state.peer_session_seq > 0 {
            let stale = hello.session_seq == 0
                || if own_initial_id.is_some() {
                    hello.session_seq < self.state.peer_session_seq
                } else {
                    hello.session_seq <= self.state.peer_session_seq
                };
            if stale {
                return false;
            }
        }
        if own_initial_id.is_some() || hello.session_seq > self.state.peer_session_seq {
            self.allow_initial_hello_id = None;
        }
        if hello.session_seq > self.state.peer_session_seq {
            self.state.peer_session_seq = hello.session_seq;
        }
        true
    }

    /// Retire the active session (archiving it into earlier decrypt-only sessions) and demote
    /// any pending write-token grants from `pin_active`.
    pub fn retire(&mut self) {
        self.state.retire_active();
        self.allow_initial_hello_id = None;
    }

    /// Discard the active session without archiving it and drop any pending write-token grants
    /// targeting the discarded session.
    pub fn discard_active(&mut self) {
        self.state.active = None;
        self.state.last = LastAction::None;
        self.state.direction_changes = 0;
        self.state.reconcile_pending_grants();
        self.allow_initial_hello_id = None;
    }

    /// Keep `older`, the chat with the same peer so far, with this newly started/accepted session.
    ///
    /// On crossed simultaneous starts, both peers deterministically pick the session with the
    /// lexicographically greater 32-byte `handshake_id`, archiving the loser into earlier
    /// decrypt-only sessions (up to [`KEPT_SESSIONS`]).
    ///
    /// Returns [`ErrorKind::StaleSession`] without mutating `self` if `older` shares the same
    /// active session as `self` (preventing ratchet rollback) or if `self` is stale relative to
    /// `older`.
    pub fn keep(&mut self, older: Session<M>) -> Result<()> {
        if older.state.me_root_pk != self.state.me_root_pk
            || older.state.peer_root_pk != self.state.peer_root_pk
        {
            return Err(ErrorKind::UnexpectedPeer.into());
        }
        let same_as_active = Self::validate_merge_incoming(&older.state, &self.state)?;
        if same_as_active {
            return Err(ErrorKind::StaleSession.into());
        }
        let incoming_allow = self.allow_initial_hello_id;
        let new = mem::replace(&mut self.state, older.state);
        self.allow_initial_hello_id = older.allow_initial_hello_id;
        self.apply_validated_merge(new, false, incoming_allow);
        Ok(())
    }

    /// Merge an incoming newly accepted or locally initiated session into `self` without swapping
    /// first.
    ///
    /// Returns `Ok(true)` if `incoming` became the active session, `Ok(false)` if `incoming` was
    /// archived as an earlier session (e.g. lost a crossed-start tie-break on `handshake_id`) or
    /// duplicated the current active session, or `Err(ErrorKind::StaleSession)` if its
    /// `Hello.session_seq` rolled back or attempted to reactivate an archived session.
    pub fn accept_replacement(&mut self, incoming: Session<M>) -> Result<bool> {
        if incoming.state.me_root_pk != self.state.me_root_pk
            || incoming.state.peer_root_pk != self.state.peer_root_pk
        {
            return Err(ErrorKind::UnexpectedPeer.into());
        }
        let same_as_active = Self::validate_merge_incoming(&self.state, &incoming.state)?;
        Ok(self.apply_validated_merge(
            incoming.state,
            same_as_active,
            incoming.allow_initial_hello_id,
        ))
    }

    /// Validate merging `incoming` into `target` strictly without mutating either state.
    /// Returns `Ok(true)` when `incoming.active` duplicates `target.active`.
    fn validate_merge_incoming(target: &SessionState, incoming: &SessionState) -> Result<bool> {
        if incoming.peer_session_seq > MAX_SAFE_INTEGER
            || incoming
                .active
                .as_ref()
                .is_some_and(|a| a.peer_session_seq > MAX_SAFE_INTEGER)
        {
            return Err(ErrorKind::InvalidInitialMessage.into());
        }
        let same_as_active = incoming.active.as_ref().is_some_and(|inc| {
            target.active.as_ref().is_some_and(|current| {
                current.id == inc.id || current.inbound_token_hash == inc.inbound_token_hash
            })
        });
        if let Some(inc) = &incoming.active
            && !same_as_active
            && target
                .others
                .iter()
                .any(|earlier| earlier.inbound_token_hash == inc.inbound_token_hash)
        {
            return Err(ErrorKind::StaleSession.into());
        }
        if let Some(active) = &incoming.active
            && !same_as_active
            && active.role == Role::Responder
        {
            let high_water = target.peer_session_seq;
            let incoming_seq = active.peer_session_seq;
            if high_water > 0 && (incoming_seq == 0 || incoming_seq <= high_water) {
                return Err(ErrorKind::StaleSession.into());
            }
        }
        Ok(same_as_active)
    }

    fn apply_validated_merge(
        &mut self,
        mut new: SessionState,
        same_as_active: bool,
        incoming_allow_hello_id: Option<[u8; HANDSHAKE_ID_LENGTH]>,
    ) -> bool {
        let state = &mut self.state;
        state.next_session_seq = state.next_session_seq.max(new.next_session_seq);
        state.peer_session_seq = state.peer_session_seq.max(new.peer_session_seq);
        let current_active_hash = state.active.as_ref().map(|a| a.inbound_token_hash);
        for earlier in mem::take(&mut new.others).into_iter().rev() {
            if Some(earlier.inbound_token_hash) != current_active_hash {
                state.archive(earlier);
            }
        }

        let incoming_grants = mem::take(&mut new.pending_register_grants);
        let took_over = if same_as_active {
            false
        } else if let Some(active) = new.active.take() {
            let started_here = active.role == Role::Initiator;
            if !started_here && active.peer_session_seq > state.peer_session_seq {
                state.peer_session_seq = active.peer_session_seq;
            }
            // Crossed-start tie-breaking using deterministic 32-byte `handshake_id`:
            // if both peers initiated concurrently before hearing from the other, both pick the
            // higher `handshake_id`.
            let takes_over = started_here
                || state
                    .active
                    .as_ref()
                    .is_none_or(|current| current.known_by_peer || active.id > current.id);
            if takes_over {
                let new_active_id = active.id;
                if let Some(current) = state.active.replace(active)
                    && current.pending_outbound.is_none()
                {
                    state.archive(current.into());
                }
                state.last = if started_here {
                    LastAction::None
                } else {
                    LastAction::ReceivedActive
                };
                state.direction_changes = 0;
                self.allow_initial_hello_id =
                    incoming_allow_hello_id.filter(|&id| id == new_active_id);
                true
            } else {
                state.archive(active.into());
                state.received_earlier();
                false
            }
        } else {
            false
        };

        let active_hash = state.active.as_ref().map(|a| a.inbound_token_hash);
        merge_pending_grants(
            &mut state.pending_register_grants,
            incoming_grants,
            active_hash,
        );
        state.reconcile_pending_grants();
        took_over
    }

    /// Synchronously decrypt a fetched [`EncryptedMessage`] using the active session or any kept
    /// earlier session.
    ///
    /// On active-session decryption, marks `known_by_peer = true`, clears any carried
    /// `initial_message`, and resets `direction_changes` to `0`.
    ///
    /// **Crossed-start ordering**: if `!self.is_known_by_peer()`, callers should process any
    /// pending handshake inbox initials from this peer before decrypting newly fetched mailbox
    /// replies so simultaneous crossed starts settle deterministically by `handshake_id` prior to
    /// `known_by_peer` becoming `true`.
    pub fn decrypt_envelope(&mut self, message: &EncryptedMessage) -> Result<DecryptedMessage> {
        let state = &mut self.state;
        let mut error = None;
        let mut duplicate = None;
        let mut evicted = None;
        if let Some(active) = &mut state.active
            && active.pending_outbound.is_none()
        {
            match active.party.decrypt(message) {
                Ok(content) => {
                    active.known_by_peer = true;
                    active.initial_message = Bytes::new();
                    state.last = LastAction::ReceivedActive;
                    state.direction_changes = 0;
                    self.allow_initial_hello_id = None;
                    return Ok(DecryptedMessage {
                        content,
                        earlier: false,
                    });
                }
                Err(e) if e.kind() == party::error::ErrorKind::DuplicateMessage => {
                    duplicate = Some(e);
                }
                Err(e) if e.kind() == party::error::ErrorKind::EvictedMessage => {
                    evicted = Some(e);
                }
                Err(e) => error = Some(e),
            }
        }
        for earlier in &mut state.others {
            if duplicate.is_some() || evicted.is_some() {
                break;
            }
            match earlier.party.decrypt(message) {
                Ok(content) => {
                    state.received_earlier();
                    return Ok(DecryptedMessage {
                        content,
                        earlier: true,
                    });
                }
                Err(e) if e.kind() == party::error::ErrorKind::DuplicateMessage => {
                    duplicate = Some(e);
                }
                Err(e) if e.kind() == party::error::ErrorKind::EvictedMessage => {
                    evicted = Some(e);
                }
                Err(e) => {
                    if e.kind() != party::error::ErrorKind::Undecryptable
                        && error.as_ref().is_none_or(|prev| {
                            prev.kind() == party::error::ErrorKind::Undecryptable
                        })
                    {
                        error = Some(e);
                    }
                }
            }
        }
        match duplicate.or(evicted).or(error) {
            Some(error) => Err(error.into()),
            None => Err(ErrorKind::Undecryptable.into()),
        }
    }

    /// Encrypt `content` on the active Stage-2 authenticated session, enforcing
    /// `MAX_INLINE_MESSAGE_SIZE` (64 KiB) **strictly BEFORE** advancing the Double Ratchet state.
    ///
    /// Returns [`ErrorKind::HandshakePending`] if the active initiator session is still awaiting
    /// Bob's Flight-2 challenge. Captures the sealing session's directional `send_write_token`
    /// onto [`Sealed`] so subsequent pushes stay bound to the sealing session.
    ///
    /// **Crash-safe persistence**: callers MUST atomically persist the updated [`SessionState`]
    /// together with the returned [`Sealed`] outbox record BEFORE transmitting `PushV3`, because
    /// `SessionState` alone cannot reconstruct an already-ratcheted ciphertext for retries.
    pub fn encrypt(&mut self, content: &[u8]) -> Result<Sealed> {
        let state = &mut self.state;
        let active = state.active.as_mut().ok_or(ErrorKind::NoSession)?;
        if active.pending_outbound.is_some() {
            return Err(ErrorKind::HandshakePending.into());
        }

        // Enforce inline message size budgets BEFORE mutating `active.party`!
        let predicted_header_len = predict_next_encrypted_header_len(&active.party);
        let predicted_content_len = content
            .len()
            .checked_add(PARTY_AEAD_OVERHEAD)
            .ok_or(ErrorKind::LimitExceeded)?;
        if predicted_header_len > MAX_HEADER_SIZE
            || predicted_header_len.saturating_add(predicted_content_len) > MAX_INLINE_MESSAGE_SIZE
        {
            return Err(ErrorKind::LimitExceeded.into());
        }

        let message = active.party.encrypt(content)?;
        debug_assert_eq!(message.header.len(), predicted_header_len);
        debug_assert_eq!(message.content.len(), predicted_content_len);

        let write_token = active.send_write_token.as_zeroizing();
        if state.last == LastAction::ReceivedEarlier {
            state.direction_changes = state.direction_changes.saturating_add(1);
        }
        state.last = LastAction::Sent;
        self.allow_initial_hello_id = None;
        Ok(Sealed {
            message,
            write_token,
            initial_message: None,
        })
    }
}
