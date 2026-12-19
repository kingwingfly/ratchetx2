//! The v3 sealed-sender-lite unified mailbox service (`proto/mailbox_v3.proto`, package
//! `mailbox.v3`): recipient-registered deniable write tokens hashed with domain-separated
//! `SHA-512`, idempotent `PushV3` (64 KiB of header and content plus a carried initial message of
//! at most 24 KiB), recipient-signed `FetchSignedV3` (1 MiB pages with an optional piggybacked
//! monotonic prefix ACK) and explicit `AckMessagesV3`.
//!
//! Recipient requests ([`FetchSignedV3Request`], [`AckMessagesV3Request`],
//! [`RegisterWriteTokenV3Request`], [`RevokeWriteTokenV3Request`]) implement
//! [`SignedRequest`](crate::auth::SignedRequest), each under its own FIPS 204 context string.

use core::fmt;

use bytes::Bytes;
use pq_identity::OpSecretKey;
use prost::Message as _;

use crate::{
    auth::{AuthContext, impl_signed_request, sign_request},
    check_positive_safe_integer, check_safe_integer,
    error::Result,
    fixed,
    handshake_v3::InitialBodyV3,
};

#[allow(missing_docs)]
mod proto {
    include!(concat!(env!("OUT_DIR"), "/mailbox.v3.rs"));
}

pub use proto::*;
#[cfg(feature = "server")]
pub use server::{MailboxV3Limits, MailboxV3Server};
pub use storage::{
    WRITE_TOKEN_HASH_DOMAIN, WRITE_TOKEN_HASH_LENGTH, WRITE_TOKEN_LENGTH, hash_write_token,
};

/// FIPS 204 context of [`FetchSignedV3Request`] signatures.
pub const FETCH_SIGNED_CONTEXT: &[u8] = b"mailbox.v3/fetch-signed";
/// FIPS 204 context of [`AckMessagesV3Request`] signatures.
pub const ACK_MESSAGES_CONTEXT: &[u8] = b"mailbox.v3/ack-messages";
/// FIPS 204 context of [`RegisterWriteTokenV3Request`] signatures.
pub const REGISTER_WRITE_TOKEN_CONTEXT: &[u8] = b"mailbox.v3/register-write-token";
/// FIPS 204 context of [`RevokeWriteTokenV3Request`] signatures.
pub const REVOKE_WRITE_TOKEN_CONTEXT: &[u8] = b"mailbox.v3/revoke-write-token";

/// Length of an idempotent [`PushV3Request::client_message_id`].
pub const CLIENT_MESSAGE_ID_LENGTH: usize = 16;
/// Length of an opaque per-peer slot identifier (`peer_slot_id`).
pub const PEER_SLOT_ID_LENGTH: usize = 32;

/// Decodes a carried initial message from mailbox storage, as encoded with its relay-assigned
/// `enqueued_at` at push time.
pub fn decode_carried_initial(bytes: &[u8]) -> Option<InitialBodyV3> {
    if bytes.len() > crate::limits::MAX_INITIAL_MESSAGE_SIZE {
        return None;
    }
    let body = InitialBodyV3::decode(bytes).ok()?;
    body.validate().ok()?;
    Some(body)
}

/// Zero-copy counterpart to [`decode_carried_initial`] accepting an owned [`Bytes`] buffer so
/// `prost` splits shared backing storage for byte fields instead of copying up to 24 KiB.
pub fn decode_carried_initial_bytes(bytes: Bytes) -> Option<InitialBodyV3> {
    if bytes.len() > crate::limits::MAX_INITIAL_MESSAGE_SIZE {
        return None;
    }
    let body = InitialBodyV3::decode(bytes).ok()?;
    body.validate().ok()?;
    Some(body)
}

#[cfg(feature = "server")]
fn decode_carried_initial_strict(bytes: Bytes) -> Result<InitialBodyV3> {
    if bytes.len() > crate::limits::MAX_INITIAL_MESSAGE_SIZE {
        return Err(crate::Error::new(
            crate::ErrorKind::Storage,
            "stored carried initial message exceeds MAX_INITIAL_MESSAGE_SIZE",
        ));
    }
    let body = InitialBodyV3::decode(bytes)
        .map_err(|e| crate::Error::new(crate::ErrorKind::Storage, e))?;
    body.validate()
        .map_err(|e| crate::Error::new(crate::ErrorKind::Storage, e))?;
    Ok(body)
}

impl Drop for PushV3Request {
    fn drop(&mut self) {
        // Detach sibling `Bytes` handles first so a zero-copy prost decode from an owned buffer
        // leaves `write_token` uniquely owned and wipes it in place.
        self.recipient_account_id = Bytes::new();
        self.message = None;
        self.initial_message = None;
        self.client_message_id = Bytes::new();
        crate::zeroize_bytes(&mut self.write_token);
    }
}

impl zeroize::ZeroizeOnDrop for PushV3Request {}

impl fmt::Debug for PushV3Request {
    /// Redacts `write_token`.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PushV3Request")
            .field("recipient_account_id_len", &self.recipient_account_id.len())
            .field("has_message", &self.message.is_some())
            .field("has_initial_message", &self.initial_message.is_some())
            .field("client_message_id_len", &self.client_message_id.len())
            .finish_non_exhaustive()
    }
}

/// Client side of the v3 mailbox service.
#[trait_variant::make(MailboxV3: Send)]
pub trait LocalMailboxV3 {
    /// Append a message to a recipient's queue with a deniable write token.
    async fn push_v3(&self, request: PushV3Request) -> Result<PushV3Response>;
    /// Read the recipient's queue, with an optional prefix ACK.
    async fn fetch_signed_v3(&self, request: FetchSignedV3Request)
    -> Result<FetchSignedV3Response>;
    /// Delete messages up to a sequence number.
    async fn ack_messages_v3(&self, request: AckMessagesV3Request)
    -> Result<AckMessagesV3Response>;
    /// Register a write-token hash for an opaque peer slot.
    async fn register_write_token_v3(
        &self,
        request: RegisterWriteTokenV3Request,
    ) -> Result<RegisterWriteTokenV3Response>;
    /// Revoke one or all write tokens of an opaque peer slot.
    async fn revoke_write_token_v3(
        &self,
        request: RevokeWriteTokenV3Request,
    ) -> Result<RevokeWriteTokenV3Response>;
}

impl_signed_request!(
    FetchSignedV3Request,
    FETCH_SIGNED_CONTEXT,
    |request, out| {
        out.push_u64_be(request.after_sequence);
        out.push_u32_be(request.limit);
        out.push_u32_be(request.max_bytes);
        out.push_u64_be(request.ack_up_to_sequence);
    }
);

impl_signed_request!(
    AckMessagesV3Request,
    ACK_MESSAGES_CONTEXT,
    |request, out| {
        out.push_u64_be(request.up_to_sequence);
    }
);

impl_signed_request!(
    RegisterWriteTokenV3Request,
    REGISTER_WRITE_TOKEN_CONTEXT,
    |request, out| {
        let peer_slot_id: [u8; PEER_SLOT_ID_LENGTH] = fixed(&request.peer_slot_id)?;
        let token_hash: [u8; WRITE_TOKEN_HASH_LENGTH] = fixed(&request.token_hash)?;
        out.push_bytes(&peer_slot_id);
        out.push_bytes(&token_hash);
        out.push_u64_be(request.grant_version);
        out.push_u8(u8::from(request.pin_active));
    }
);

impl_signed_request!(
    RevokeWriteTokenV3Request,
    REVOKE_WRITE_TOKEN_CONTEXT,
    |request, out| {
        let peer_slot_id: [u8; PEER_SLOT_ID_LENGTH] = fixed(&request.peer_slot_id)?;
        out.push_bytes(&peer_slot_id);
        if request.token_hash.is_empty() {
            out.push_u8(0);
        } else {
            let token_hash: [u8; WRITE_TOKEN_HASH_LENGTH] = fixed(&request.token_hash)?;
            out.push_u8(1);
            out.push_bytes(&token_hash);
        }
        out.push_u64_be(request.min_grant_version);
        if let Some(version) = request.target_through_version {
            check_positive_safe_integer(version)?;
            if request.token_hash.is_empty() {
                return Err(crate::ErrorKind::Malformed.into());
            }
            out.push_u64_be(version);
        }
    }
);

impl FetchSignedV3Request {
    /// A fetch of at most `limit` messages (0 for the maximum) within `max_bytes` (0 for the
    /// maximum) after `after_sequence`, deleting every message up to `ack_up_to_sequence` first
    /// (0 for none), signed by `signer` as `auth` says.
    pub fn sign(
        signer: &OpSecretKey,
        auth: &AuthContext,
        after_sequence: u64,
        limit: u32,
        max_bytes: u32,
        ack_up_to_sequence: u64,
    ) -> Result<Self> {
        check_safe_integer(after_sequence)?;
        check_safe_integer(ack_up_to_sequence)?;
        let (audience, account_id, cert_seq, timestamp) = auth.fields()?;
        let mut request = Self {
            audience,
            account_id,
            cert_seq,
            timestamp,
            after_sequence,
            limit,
            max_bytes,
            ack_up_to_sequence,
            signature: Bytes::new(),
        };
        request.signature = sign_request(&request, signer)?;
        Ok(request)
    }
}

impl AckMessagesV3Request {
    /// A deletion of every message up to `up_to_sequence`, signed by `signer` as `auth` says.
    pub fn sign(signer: &OpSecretKey, auth: &AuthContext, up_to_sequence: u64) -> Result<Self> {
        check_positive_safe_integer(up_to_sequence)?;
        let (audience, account_id, cert_seq, timestamp) = auth.fields()?;
        let mut request = Self {
            audience,
            account_id,
            cert_seq,
            timestamp,
            up_to_sequence,
            signature: Bytes::new(),
        };
        request.signature = sign_request(&request, signer)?;
        Ok(request)
    }
}

impl RegisterWriteTokenV3Request {
    /// A registration of `token_hash` ([`hash_write_token`]) for `peer_slot_id` at
    /// `grant_version`, optionally pinned as the peer's active grant, signed by `signer` as
    /// `auth` says.
    pub fn sign(
        signer: &OpSecretKey,
        auth: &AuthContext,
        peer_slot_id: &[u8; PEER_SLOT_ID_LENGTH],
        token_hash: &[u8; WRITE_TOKEN_HASH_LENGTH],
        grant_version: u64,
        pin_active: bool,
    ) -> Result<Self> {
        check_positive_safe_integer(grant_version)?;
        let (audience, account_id, cert_seq, timestamp) = auth.fields()?;
        let mut request = Self {
            audience,
            account_id,
            cert_seq,
            timestamp,
            peer_slot_id: Bytes::copy_from_slice(peer_slot_id),
            token_hash: Bytes::copy_from_slice(token_hash),
            grant_version,
            pin_active,
            signature: Bytes::new(),
        };
        request.signature = sign_request(&request, signer)?;
        Ok(request)
    }
}

impl RevokeWriteTokenV3Request {
    /// A revocation of `token_hash` (or every grant, if `None`) of `peer_slot_id`, raising the
    /// slot's version floor to `min_grant_version`, signed by `signer` as `auth` says.
    pub fn sign(
        signer: &OpSecretKey,
        auth: &AuthContext,
        peer_slot_id: &[u8; PEER_SLOT_ID_LENGTH],
        token_hash: Option<&[u8; WRITE_TOKEN_HASH_LENGTH]>,
        min_grant_version: u64,
    ) -> Result<Self> {
        Self::sign_with_target_floor(
            signer,
            auth,
            peer_slot_id,
            token_hash,
            min_grant_version,
            None,
        )
    }

    /// Sign independent inclusive slot and optional token-specific version floors.
    pub fn sign_with_target_floor(
        signer: &OpSecretKey,
        auth: &AuthContext,
        peer_slot_id: &[u8; PEER_SLOT_ID_LENGTH],
        token_hash: Option<&[u8; WRITE_TOKEN_HASH_LENGTH]>,
        min_grant_version: u64,
        target_through_version: Option<u64>,
    ) -> Result<Self> {
        check_positive_safe_integer(min_grant_version)?;
        let (audience, account_id, cert_seq, timestamp) = auth.fields()?;
        let mut request = Self {
            audience,
            account_id,
            cert_seq,
            timestamp,
            peer_slot_id: Bytes::copy_from_slice(peer_slot_id),
            token_hash: token_hash.map_or_else(Bytes::new, |hash| Bytes::copy_from_slice(hash)),
            min_grant_version,
            target_through_version,
            signature: Bytes::new(),
        };
        request.signature = sign_request(&request, signer)?;
        Ok(request)
    }
}

/// Compute the effective byte budget for a `FetchSignedV3` response (`MAX_FETCH_BYTES` when
/// `req_max_bytes == 0`, otherwise `min(req_max_bytes, MAX_FETCH_BYTES)`).
#[must_use]
pub fn effective_fetch_max_bytes(req_max_bytes: u32) -> usize {
    if req_max_bytes == 0 {
        crate::limits::MAX_FETCH_BYTES
    } else {
        (req_max_bytes as usize).min(crate::limits::MAX_FETCH_BYTES)
    }
}

/// Validate a [`FetchSignedV3Response`] against the request cursor (`after_sequence` and any
/// piggybacked `ack_up_to_sequence`), message limit, effective byte budget
/// ([`effective_fetch_max_bytes`]), ascending sequence numbers, per-envelope wire size caps
/// (`MAX_HEADER_SIZE`, `MAX_INLINE_MESSAGE_SIZE`), and full carried-initial structural + size
/// validation (`InitialBodyV3::validate`).
pub fn validate_fetch_signed_v3_response(
    after_sequence: u64,
    ack_up_to_sequence: u64,
    req_limit: u32,
    req_max_bytes: u32,
    resp: &FetchSignedV3Response,
) -> Result<()> {
    let invalid = |msg: &'static str| {
        crate::Error::ambiguous_response(crate::ErrorKind::InvalidResponse, msg)
    };
    if req_limit > 0 && resp.messages.len() > req_limit as usize {
        return Err(invalid(
            "FetchSignedV3Response exceeded requested message limit",
        ));
    }
    let effective_max_bytes = effective_fetch_max_bytes(req_max_bytes);
    if resp.encoded_len() > effective_max_bytes {
        return Err(invalid(
            "FetchSignedV3Response exceeded requested byte budget",
        ));
    }
    let mut prev_seq = after_sequence.max(ack_up_to_sequence);
    for env in &resp.messages {
        if env.sequence == 0 || env.sequence > crate::MAX_SAFE_INTEGER {
            return Err(invalid("EnvelopeV3 sequence out of range"));
        }
        if env.sequence <= prev_seq {
            return Err(invalid(
                "EnvelopeV3 sequences are not strictly ascending above cursor",
            ));
        }
        prev_seq = env.sequence;
        if env.enqueued_at == 0 || env.enqueued_at > crate::MAX_SAFE_INTEGER {
            return Err(invalid("EnvelopeV3 enqueued_at out of range"));
        }
        if env.token_hash.len() != WRITE_TOKEN_HASH_LENGTH {
            return Err(invalid("EnvelopeV3 invalid token_hash length"));
        }
        let msg = env
            .message
            .as_ref()
            .ok_or_else(|| invalid("EnvelopeV3 missing message"))?;
        if msg.header.is_empty() || msg.content.is_empty() {
            return Err(invalid(
                "EnvelopeV3 message missing encrypted header or content",
            ));
        }
        if msg.header.len() > crate::limits::MAX_HEADER_SIZE
            || msg.header.len().saturating_add(msg.content.len())
                > crate::limits::MAX_INLINE_MESSAGE_SIZE
        {
            return Err(invalid("EnvelopeV3 message exceeded inline size limit"));
        }
        if let Some(initial) = &env.initial_message {
            initial.validate().map_err(|_| {
                invalid("EnvelopeV3 carried initial failed structural or size validation")
            })?;
        }
    }
    Ok(())
}

#[cfg(feature = "server")]
mod server {
    use bon::Builder;
    use party::EncryptedMessage;
    use storage::{
        LocalHandshakeStoreV3, LocalMailboxStoreV3, RegisterWriteTokenV3Record,
        RevokeWriteTokenV3Record, StoredMessageV3,
    };

    use super::*;
    use crate::{
        Clock, Error, ErrorKind, account_id,
        auth::{AccountGate, server::authenticate},
        handshake_v3::validate_sent_initial,
        limits::{
            MAX_FETCH_BYTES, MAX_HEADER_SIZE, MAX_INITIAL_MESSAGE_SIZE, MAX_INLINE_MESSAGE_SIZE,
            MIN_FETCH_BYTES,
        },
    };

    /// Size and pagination limits of a [`MailboxV3Server`].
    #[derive(Debug, Clone, Copy)]
    pub struct MailboxV3Limits {
        /// Largest `header + content` of one message.
        pub max_message_size: usize,
        /// Largest encoded carried initial message.
        pub max_initial_message_size: usize,
        /// Largest encrypted header.
        pub max_header_size: usize,
        /// Largest byte budget of one `FetchSignedV3` page.
        pub max_fetch_bytes: usize,
        /// Most messages in one fetch.
        pub max_fetch: u32,
    }

    impl Default for MailboxV3Limits {
        fn default() -> Self {
            Self {
                max_message_size: MAX_INLINE_MESSAGE_SIZE,
                max_initial_message_size: MAX_INITIAL_MESSAGE_SIZE,
                max_header_size: MAX_HEADER_SIZE,
                max_fetch_bytes: MAX_FETCH_BYTES,
                max_fetch: 100,
            }
        }
    }

    /// Exact worst-case encoded size of a single-envelope `FetchSignedV3Response` (with
    /// `has_more = true`, `MAX_SAFE_INTEGER` sequence/enqueued_at, and 64-byte `token_hash`).
    pub(super) fn max_framed_envelope_bytes(
        header_len: usize,
        content_len: usize,
        carried_initial_len: usize,
    ) -> usize {
        fn len_delimited(tag: u32, payload_len: usize) -> usize {
            prost::encoding::key_len(tag)
                .saturating_add(prost::encoding::encoded_len_varint(payload_len as u64))
                .saturating_add(payload_len)
        }
        let max_safe = crate::MAX_SAFE_INTEGER;
        let encrypted_len =
            len_delimited(1, header_len).saturating_add(len_delimited(2, content_len));
        let mut envelope_len = prost::encoding::uint64::encoded_len(1, &max_safe)
            .saturating_add(prost::encoding::uint64::encoded_len(2, &max_safe))
            .saturating_add(len_delimited(3, WRITE_TOKEN_HASH_LENGTH))
            .saturating_add(len_delimited(4, encrypted_len));
        if carried_initial_len > 0 {
            envelope_len = envelope_len.saturating_add(len_delimited(5, carried_initial_len));
        }
        len_delimited(1, envelope_len).saturating_add(prost::encoding::bool::encoded_len(2, &true))
    }

    impl MailboxV3Limits {
        /// Smallest `max_fetch_bytes` guaranteed to fit the largest legal envelope permitted by
        /// `max_header_size`, `max_message_size`, and `max_initial_message_size` (with
        /// `has_more = true` framing overhead and non-empty `header` / `content`), maximized
        /// across protobuf varint length-prefix transition boundaries.
        ///
        /// Returns `0` when the configured limits permit no legal message (`max_message_size < 2`
        /// or `max_header_size == 0`).
        #[must_use]
        pub fn min_fetch_bytes_for_limits(&self) -> usize {
            let total = self.max_message_size;
            if total < 2 || self.max_header_size == 0 {
                return 0;
            }
            let min_h = 1usize;
            let max_h = self.max_header_size.min(total - 1);
            let mut worst =
                max_framed_envelope_bytes(max_h, total - max_h, self.max_initial_message_size);
            let mut consider = |h: usize| {
                if (min_h..=max_h).contains(&h) {
                    let c = total - h;
                    worst = worst.max(max_framed_envelope_bytes(
                        h,
                        c,
                        self.max_initial_message_size,
                    ));
                }
            };
            consider(min_h);
            consider(max_h);
            // Protobuf varint length prefixes step up at powers of 128 (`1 << (7 * k)`).
            let mut boundary = 128usize;
            while boundary <= total {
                consider(boundary);
                consider(boundary - 1);
                consider(total - boundary);
                consider(total - (boundary - 1));
                let Some(next) = boundary.checked_mul(128) else {
                    break;
                };
                boundary = next;
            }
            worst
        }
    }

    /// The v3 mailbox server logic over a store implementing [`LocalMailboxStoreV3`] and, to
    /// authenticate recipients against their active delegation certificates,
    /// [`LocalHandshakeStoreV3`].
    #[derive(Debug, Builder)]
    pub struct MailboxV3Server<S> {
        #[builder(start_fn)]
        store: S,
        /// Canonical relay audience bound into signed requests.
        server_id: crate::NormalizedAudience,
        /// Size and pagination limits.
        #[builder(default)]
        limits: MailboxV3Limits,
        /// The server clock.
        #[builder(default)]
        clock: Clock,
        /// Optional per-account serialization gate shared with `HandshakeV3Server` to prevent
        /// credential rotations from interleaving between authentication and operation commit.
        #[builder(default)]
        gate: AccountGate,
    }

    impl<S> MailboxV3Server<S> {
        /// A v3 mailbox server over `store` for `server_id`, with default limits, the system
        /// clock, and its own isolated [`AccountGate`].
        ///
        /// When serving [`HandshakeV3Server`](crate::handshake_v3::HandshakeV3Server) and
        /// `MailboxV3Server` over a shared store, prefer [`AccountGate::v3_servers`] (or pass
        /// `.gate(gate.clone())` to both builders) so rotations serialize with mailbox operations.
        pub fn new(store: S, server_id: crate::NormalizedAudience) -> Self {
            Self::builder(store).server_id(server_id).build()
        }

        /// The store it serves from.
        pub fn store(&self) -> &S {
            &self.store
        }

        /// The per-account serialization gate used by this server.
        pub fn gate(&self) -> &AccountGate {
            &self.gate
        }
    }

    fn page_envelopes(
        stored: Vec<StoredMessageV3>,
        max_size: usize,
        store_has_more: bool,
    ) -> Result<(Vec<EnvelopeV3>, bool)> {
        let has_more_overhead = prost::encoding::bool::encoded_len(2, &true);
        let total = stored.len();
        let mut messages = Vec::with_capacity(total);
        let mut size = 0usize;
        let mut truncated = false;
        for (idx, stored) in stored.into_iter().enumerate() {
            let initial_message = match stored.carried_initial {
                Some(bytes) => match decode_carried_initial_strict(bytes) {
                    Ok(initial) => Some(initial),
                    Err(err) => {
                        if !messages.is_empty() {
                            // Preserve an already-valid prefix so a corrupt row beyond the page
                            // boundary never invalidates earlier messages (or a committed
                            // piggybacked ACK); the error surfaces once that row reaches the front.
                            truncated = true;
                            break;
                        }
                        return Err(err);
                    }
                },
                None => None,
            };
            let envelope = EnvelopeV3 {
                sequence: stored.sequence,
                enqueued_at: stored.enqueued_at,
                token_hash: Bytes::copy_from_slice(&stored.token_hash),
                message: Some(EncryptedMessage {
                    header: stored.header,
                    content: stored.content,
                }),
                initial_message,
            };
            let next_size =
                size.saturating_add(prost::encoding::message::encoded_len(1, &envelope));
            let remaining_after = store_has_more || idx + 1 < total;
            let budget_size = if remaining_after {
                next_size.saturating_add(has_more_overhead)
            } else {
                next_size
            };
            if budget_size > max_size {
                truncated = true;
                break;
            }
            size = next_size;
            messages.push(envelope);
        }
        Ok((messages, truncated))
    }

    struct PreparedPush {
        recipient: pq_identity::AccountId,
        token_hash: [u8; WRITE_TOKEN_HASH_LENGTH],
        client_message_id: Option<[u8; CLIENT_MESSAGE_ID_LENGTH]>,
        message: EncryptedMessage,
        carried_initial: Option<Bytes>,
    }

    impl<S> MailboxV3Server<S> {
        fn prepare_push(
            &self,
            recipient: &[u8],
            write_token: &[u8],
            client_message_id: &[u8],
            message: Option<EncryptedMessage>,
            initial: Option<InitialBodyV3>,
        ) -> Result<PreparedPush> {
            let recipient = account_id(recipient)?;
            let token: &[u8; WRITE_TOKEN_LENGTH] =
                write_token.try_into().map_err(|_| ErrorKind::Malformed)?;
            let token_hash = hash_write_token(token);
            let client_message_id = if client_message_id.is_empty() {
                None
            } else {
                Some(fixed(client_message_id)?)
            };
            let message = message.ok_or(ErrorKind::Malformed)?;
            if message.header.is_empty() || message.content.is_empty() {
                return Err(ErrorKind::Malformed.into());
            }
            if message.header.len() > self.limits.max_header_size
                || message.header.len().saturating_add(message.content.len())
                    > self.limits.max_message_size
            {
                return Err(ErrorKind::LimitExceeded.into());
            }
            let carried_initial = match initial {
                Some(initial) => {
                    validate_sent_initial(&initial)?;
                    if initial.encoded_len() > self.limits.max_initial_message_size {
                        return Err(ErrorKind::LimitExceeded.into());
                    }
                    Some(Bytes::from(initial.encode_to_vec()))
                }
                None => None,
            };
            // Ensure no accepted message can ever exceed `max_fetch_bytes` once framed as a
            // single-envelope `FetchSignedV3Response` with `has_more = true`, preventing
            // misconfigured servers from accepting permanently unfetchable messages.
            if max_framed_envelope_bytes(
                message.header.len(),
                message.content.len(),
                carried_initial.as_ref().map_or(0, Bytes::len),
            ) > self.limits.max_fetch_bytes
            {
                return Err(ErrorKind::LimitExceeded.into());
            }
            Ok(PreparedPush {
                recipient,
                token_hash,
                client_message_id,
                message,
                carried_initial,
            })
        }
    }

    impl<S: LocalMailboxStoreV3 + LocalHandshakeStoreV3> LocalMailboxV3 for MailboxV3Server<S> {
        async fn push_v3(&self, mut request: PushV3Request) -> Result<PushV3Response> {
            let now = self.clock.now();
            // Take every field out up front, so the plaintext write token is hashed and wiped,
            // and no handle sharing its buffer survives, before awaiting the store.
            let recipient = core::mem::take(&mut request.recipient_account_id);
            let message = request.message.take();
            let initial = request.initial_message.take();
            let client_message_id = core::mem::take(&mut request.client_message_id);
            let write_token = core::mem::take(&mut request.write_token);
            drop(request);
            let prepared = self.prepare_push(
                &recipient,
                &write_token,
                &client_message_id,
                message,
                initial,
            );
            drop((recipient, client_message_id));
            let prepared = match write_token.try_into_mut() {
                Ok(mut buf) => {
                    zeroize::Zeroize::zeroize(buf.as_mut());
                    prepared
                }
                // A zero-copy decode may share the write token's buffer with the message: detach
                // the message so the buffer can be wiped now.
                Err(mut shared) => {
                    let prepared = prepared.map(|mut prepared| {
                        prepared.message.header = Bytes::copy_from_slice(&prepared.message.header);
                        prepared.message.content =
                            Bytes::copy_from_slice(&prepared.message.content);
                        prepared
                    });
                    crate::zeroize_bytes(&mut shared);
                    prepared
                }
            };
            let PreparedPush {
                recipient,
                token_hash,
                client_message_id,
                message: EncryptedMessage { header, content },
                carried_initial,
            } = prepared?;
            let sequence = self
                .store
                .push_v3(
                    &recipient,
                    &token_hash,
                    header,
                    content,
                    carried_initial,
                    client_message_id,
                    now,
                )
                .await?;
            Ok(PushV3Response { sequence })
        }

        async fn fetch_signed_v3(
            &self,
            request: FetchSignedV3Request,
        ) -> Result<FetchSignedV3Response> {
            let max_size = match request.max_bytes {
                0 => self.limits.max_fetch_bytes,
                requested if (requested as usize) < MIN_FETCH_BYTES => {
                    return Err(ErrorKind::Malformed.into());
                }
                requested => (requested as usize).min(self.limits.max_fetch_bytes),
            };
            check_safe_integer(request.after_sequence)?;
            check_safe_integer(request.ack_up_to_sequence)?;
            let claimed_account = account_id(&request.account_id)?;
            let _guard = self.gate.lock(claimed_account).await;
            let now = self.clock.now();
            let recipient =
                authenticate(&self.store, &request, self.server_id.as_str(), now).await?;
            let limit = match request.limit {
                0 => self.limits.max_fetch,
                limit => limit.min(self.limits.max_fetch),
            };
            let page = self
                .store
                .fetch_signed_v3(
                    &recipient,
                    request.after_sequence,
                    limit,
                    max_size,
                    request.ack_up_to_sequence,
                )
                .await?;
            let (messages, truncated) = match page_envelopes(page.messages, max_size, page.has_more)
            {
                Ok(paged) => paged,
                Err(err) if request.ack_up_to_sequence > 0 => {
                    return Err(Error::ambiguous_response(ErrorKind::Storage, err));
                }
                Err(err) => return Err(err),
            };
            Ok(FetchSignedV3Response {
                messages,
                has_more: page.has_more || truncated,
            })
        }

        async fn ack_messages_v3(
            &self,
            request: AckMessagesV3Request,
        ) -> Result<AckMessagesV3Response> {
            check_positive_safe_integer(request.up_to_sequence)?;
            let claimed_account = account_id(&request.account_id)?;
            let _guard = self.gate.lock(claimed_account).await;
            let now = self.clock.now();
            let recipient =
                authenticate(&self.store, &request, self.server_id.as_str(), now).await?;
            let deleted = self
                .store
                .ack_messages_v3(&recipient, request.up_to_sequence)
                .await?;
            Ok(AckMessagesV3Response { deleted })
        }

        async fn register_write_token_v3(
            &self,
            request: RegisterWriteTokenV3Request,
        ) -> Result<RegisterWriteTokenV3Response> {
            check_positive_safe_integer(request.grant_version)?;
            let peer_slot_id = fixed(&request.peer_slot_id)?;
            let token_hash = fixed(&request.token_hash)?;
            let claimed_account = account_id(&request.account_id)?;
            let _guard = self.gate.lock(claimed_account).await;
            let now = self.clock.now();
            let recipient =
                authenticate(&self.store, &request, self.server_id.as_str(), now).await?;
            // Resample the server clock immediately before committing so delayed auth lookups
            // cannot cross the freshness skew boundary unchecked.
            let commit_now = self.clock.now();
            self.store
                .register_write_token_v3(
                    RegisterWriteTokenV3Record {
                        recipient,
                        peer_slot_id,
                        token_hash,
                        grant_version: request.grant_version,
                        pin_active: request.pin_active,
                        timestamp: request.timestamp,
                    },
                    commit_now,
                )
                .await?;
            Ok(RegisterWriteTokenV3Response {})
        }

        async fn revoke_write_token_v3(
            &self,
            request: RevokeWriteTokenV3Request,
        ) -> Result<RevokeWriteTokenV3Response> {
            check_positive_safe_integer(request.min_grant_version)?;
            let peer_slot_id = fixed(&request.peer_slot_id)?;
            let token_hash = if request.token_hash.is_empty() {
                None
            } else {
                Some(fixed(&request.token_hash)?)
            };
            let claimed_account = account_id(&request.account_id)?;
            let _guard = self.gate.lock(claimed_account).await;
            let now = self.clock.now();
            let recipient =
                authenticate(&self.store, &request, self.server_id.as_str(), now).await?;
            let commit_now = self.clock.now();
            let revoked = self
                .store
                .revoke_write_token_v3(
                    RevokeWriteTokenV3Record {
                        recipient,
                        peer_slot_id,
                        token_hash,
                        min_grant_version: request.min_grant_version,
                        target_through_version: request.target_through_version,
                    },
                    commit_now,
                )
                .await?;
            Ok(RevokeWriteTokenV3Response { revoked })
        }
    }
}

#[cfg(test)]
mod tests {
    use pq_identity::{AccountId, OpSecretKey};
    use sha2::{Digest, Sha512};

    use super::*;
    use crate::{
        ErrorKind, NormalizedAudience,
        auth::{ActiveCert, AuthContext, verify_signed},
    };

    const NOW: u64 = 1_700_000_000_000;

    #[test]
    fn write_token_hash_and_push_debug_redaction() {
        let token = *b"SECRET_WRITE_TOKEN_DO_NOT_LEAK32";
        let hash = hash_write_token(&token);
        let expected: [u8; 64] = Sha512::new()
            .chain_update(b"mailbox.v3/write-token\0")
            .chain_update(token)
            .finalize()
            .into();
        assert_eq!(hash, expected);

        let push = PushV3Request {
            recipient_account_id: Bytes::from_static(&[1; 32]),
            message: None,
            initial_message: None,
            client_message_id: Bytes::from_static(&[2; 16]),
            write_token: Bytes::copy_from_slice(&token),
        };
        let dbg = format!("{push:?}");
        assert!(!dbg.contains("SECRET_WRITE_TOKEN"));
    }

    #[test]
    fn mailbox_signed_requests_bind_every_operation_field() {
        let op_sk = OpSecretKey::from_seed(&[0x51; 32]);
        let op_pk = op_sk.public_key();
        let account_id = AccountId::from_bytes([0x61; 32]);
        let aud = NormalizedAudience::parse("https://relay.example:443/").unwrap();
        let auth = AuthContext::new(&aud, account_id, 2, NOW);
        let active = ActiveCert {
            account_id,
            cert_seq: 2,
            issued_at: NOW - 1_000,
            expires_at: NOW + 1_000_000,
            op_pk: &op_pk,
        };
        let slot = [0xAA; PEER_SLOT_ID_LENGTH];
        let hash = hash_write_token(&[0xBB; WRITE_TOKEN_LENGTH]);

        // FetchSignedV3Request
        let fetch = FetchSignedV3Request::sign(&op_sk, &auth, 10, 50, 65_536, 9).unwrap();
        assert_eq!(
            verify_signed(&fetch, "relay.example", &active, NOW).unwrap(),
            account_id
        );
        for (name, mutate) in [
            (
                "after_sequence",
                (|r: &mut FetchSignedV3Request| r.after_sequence += 1)
                    as fn(&mut FetchSignedV3Request),
            ),
            ("limit", |r| r.limit += 1),
            ("max_bytes", |r| r.max_bytes += 1),
            ("ack_up_to_sequence", |r| r.ack_up_to_sequence += 1),
            ("timestamp", |r| r.timestamp += 1),
            ("audience", |r| r.audience = "other.example".into()),
        ] {
            let mut tampered = fetch.clone();
            mutate(&mut tampered);
            assert_eq!(
                verify_signed(&tampered, "relay.example", &active, NOW)
                    .unwrap_err()
                    .kind(),
                ErrorKind::InvalidSignature,
                "fetch {name}"
            );
        }

        // AckMessagesV3Request
        let ack = AckMessagesV3Request::sign(&op_sk, &auth, 12).unwrap();
        assert_eq!(
            verify_signed(&ack, "relay.example", &active, NOW).unwrap(),
            account_id
        );
        let mut tampered = ack.clone();
        tampered.up_to_sequence += 1;
        assert_eq!(
            verify_signed(&tampered, "relay.example", &active, NOW)
                .unwrap_err()
                .kind(),
            ErrorKind::InvalidSignature
        );
        assert_eq!(
            AckMessagesV3Request::sign(&op_sk, &auth, 0)
                .unwrap_err()
                .kind(),
            ErrorKind::Malformed
        );

        // RegisterWriteTokenV3Request
        let reg = RegisterWriteTokenV3Request::sign(&op_sk, &auth, &slot, &hash, 3, true).unwrap();
        assert_eq!(
            verify_signed(&reg, "relay.example", &active, NOW).unwrap(),
            account_id
        );
        for (name, mutate) in [
            (
                "peer_slot_id",
                (|r: &mut RegisterWriteTokenV3Request| {
                    let mut s = r.peer_slot_id.to_vec();
                    s[0] ^= 1;
                    r.peer_slot_id = s.into();
                }) as fn(&mut RegisterWriteTokenV3Request),
            ),
            ("token_hash", |r| {
                let mut h = r.token_hash.to_vec();
                h[63] ^= 1;
                r.token_hash = h.into();
            }),
            ("grant_version", |r| r.grant_version += 1),
            ("pin_active", |r| r.pin_active = !r.pin_active),
            ("timestamp", |r| r.timestamp += 1),
        ] {
            let mut tampered = reg.clone();
            mutate(&mut tampered);
            assert_eq!(
                verify_signed(&tampered, "relay.example", &active, NOW)
                    .unwrap_err()
                    .kind(),
                ErrorKind::InvalidSignature,
                "register {name}"
            );
        }

        // RevokeWriteTokenV3Request (both specific token_hash and wildcard None)
        let rev_one =
            RevokeWriteTokenV3Request::sign(&op_sk, &auth, &slot, Some(&hash), 4).unwrap();
        let rev_all = RevokeWriteTokenV3Request::sign(&op_sk, &auth, &slot, None, 4).unwrap();
        assert_eq!(
            verify_signed(&rev_one, "relay.example", &active, NOW).unwrap(),
            account_id
        );
        assert_eq!(
            verify_signed(&rev_all, "relay.example", &active, NOW).unwrap(),
            account_id
        );
        let mut bounded = RevokeWriteTokenV3Request::sign_with_target_floor(
            &op_sk,
            &auth,
            &slot,
            Some(&hash),
            4,
            Some(12),
        )
        .unwrap();
        assert_eq!(
            verify_signed(&bounded, "relay.example", &active, NOW).unwrap(),
            account_id
        );
        bounded.target_through_version = Some(13);
        assert_eq!(
            verify_signed(&bounded, "relay.example", &active, NOW)
                .unwrap_err()
                .kind(),
            ErrorKind::InvalidSignature
        );
        bounded.target_through_version = None;
        assert_eq!(
            verify_signed(&bounded, "relay.example", &active, NOW)
                .unwrap_err()
                .kind(),
            ErrorKind::InvalidSignature
        );
        for (name, mutate) in [
            (
                "peer_slot_id",
                (|r: &mut RevokeWriteTokenV3Request| {
                    let mut s = r.peer_slot_id.to_vec();
                    s[31] ^= 1;
                    r.peer_slot_id = s.into();
                }) as fn(&mut RevokeWriteTokenV3Request),
            ),
            ("clear_token_hash", |r| r.token_hash = Bytes::new()),
            ("flip_token_hash", |r| {
                let mut h = r.token_hash.to_vec();
                h[0] ^= 1;
                r.token_hash = h.into();
            }),
            ("min_grant_version", |r| r.min_grant_version += 1),
            ("timestamp", |r| r.timestamp += 1),
        ] {
            let mut tampered = rev_one.clone();
            mutate(&mut tampered);
            assert_eq!(
                verify_signed(&tampered, "relay.example", &active, NOW)
                    .unwrap_err()
                    .kind(),
                ErrorKind::InvalidSignature,
                "revoke {name}"
            );
        }
        let mut add_hash = rev_all.clone();
        add_hash.token_hash = Bytes::copy_from_slice(&hash);
        assert_eq!(
            verify_signed(&add_hash, "relay.example", &active, NOW)
                .unwrap_err()
                .kind(),
            ErrorKind::InvalidSignature
        );
    }

    #[cfg(feature = "server")]
    #[test]
    fn min_fetch_bytes_for_limits_maximizes_across_varint_boundaries() {
        // Impossible limits (no legal message with non-empty header and content) return 0.
        for (max_message_size, max_header_size) in [(0, 0), (1, 1), (10, 0)] {
            let empty = MailboxV3Limits {
                max_message_size,
                max_header_size,
                max_initial_message_size: 0,
                ..MailboxV3Limits::default()
            };
            assert_eq!(empty.min_fetch_bytes_for_limits(), 0);
        }

        let actual_framed_len = |h: usize, c: usize| -> usize {
            FetchSignedV3Response {
                messages: vec![EnvelopeV3 {
                    sequence: crate::MAX_SAFE_INTEGER,
                    enqueued_at: crate::MAX_SAFE_INTEGER,
                    token_hash: Bytes::from(vec![0xAA; WRITE_TOKEN_HASH_LENGTH]),
                    message: Some(party::EncryptedMessage {
                        header: Bytes::from(vec![0x11; h]),
                        content: Bytes::from(vec![0x22; c]),
                    }),
                    initial_message: None,
                }],
                has_more: true,
            }
            .encoded_len()
        };

        // Exact boundary where invalid `(0, 128)` would overestimate by 1 byte vs legal `(1, 127)`.
        let exact_128 = MailboxV3Limits {
            max_message_size: 128,
            max_header_size: 1,
            max_initial_message_size: 0,
            ..MailboxV3Limits::default()
        };
        assert_eq!(actual_framed_len(1, 127), 224);
        assert_eq!(exact_128.min_fetch_bytes_for_limits(), 224);

        let custom = MailboxV3Limits {
            max_message_size: 256,
            max_header_size: 200,
            max_initial_message_size: 0,
            ..MailboxV3Limits::default()
        };
        assert_eq!(custom.min_fetch_bytes_for_limits(), 354);

        // Compare against exhaustive actual `FetchSignedV3Response::encoded_len()` across legal
        // `(header_len >= 1, content_len >= 1)` splits around `127/128`.
        for (max_message_size, max_header_size) in [
            (2, 1),
            (128, 1),
            (128, 128),
            (129, 128),
            (256, 200),
            (255, 200),
            (257, 200),
        ] {
            let limits = MailboxV3Limits {
                max_message_size,
                max_header_size,
                max_initial_message_size: 0,
                ..MailboxV3Limits::default()
            };
            let max_h = max_header_size.min(max_message_size - 1);
            let mut exhaustive = 0usize;
            for h in 1..=max_h {
                exhaustive = exhaustive.max(actual_framed_len(h, max_message_size - h));
            }
            assert_eq!(
                limits.min_fetch_bytes_for_limits(),
                exhaustive,
                "limits ({max_message_size}, {max_header_size}, 0)"
            );
        }

        // Verify `16_384` varint transition boundaries against actual `encoded_len()`.
        for (max_message_size, max_header_size, probe_h) in [
            (16_384, 1, 1),
            (16_385, 16_384, 16_384),
            (16_512, 16_450, 128),
            (32_768, 20_000, 16_384),
        ] {
            let limits = MailboxV3Limits {
                max_message_size,
                max_header_size,
                max_initial_message_size: 0,
                ..MailboxV3Limits::default()
            };
            let max_h = max_header_size.min(max_message_size - 1);
            let mut exhaustive = 0usize;
            for h in 1..=max_h {
                exhaustive = exhaustive.max(super::server::max_framed_envelope_bytes(
                    h,
                    max_message_size - h,
                    0,
                ));
            }
            assert_eq!(limits.min_fetch_bytes_for_limits(), exhaustive);
            assert!(
                limits.min_fetch_bytes_for_limits()
                    >= actual_framed_len(probe_h, max_message_size - probe_h)
            );
            assert_eq!(
                super::server::max_framed_envelope_bytes(probe_h, max_message_size - probe_h, 0),
                actual_framed_len(probe_h, max_message_size - probe_h)
            );
        }
    }

    #[test]
    fn decode_carried_initial_bytes_matches_and_shares_backing_buffer() {
        use crate::PROTOCOL_VERSION;
        use crate::handshake_v3::{InitialBodyV3, ML_KEM_1024_CT_LENGTH};
        use pq_identity::ML_KEM_1024_EK_LENGTH;

        let initial = InitialBodyV3 {
            version: PROTOCOL_VERSION,
            sender_account_id: Bytes::from(vec![0x11; 32]),
            manifest_digest: Bytes::from(vec![0x22; 64]),
            spk_id: Bytes::from(vec![0x33; 64]),
            ct_spk: Bytes::from(vec![0x44; ML_KEM_1024_CT_LENGTH]),
            opk_id: Bytes::new(),
            ct_opk: Bytes::new(),
            ek_a1: Bytes::from(vec![0x55; ML_KEM_1024_EK_LENGTH]),
            first_message: Some(party::EncryptedMessage {
                header: Bytes::from(vec![0x66; 32]),
                content: Bytes::from(vec![0x77; 48]),
            }),
        };
        let raw = Bytes::from(initial.encode_to_vec());
        let start = raw.as_ptr() as usize;
        let end = start + raw.len();

        let from_slice = decode_carried_initial(&raw).expect("slice decode");
        let from_bytes = decode_carried_initial_bytes(raw.clone()).expect("bytes decode");
        assert_eq!(from_bytes, from_slice);

        // Zero-copy: decoded `Bytes` fields point strictly inside the original `raw` buffer.
        let ct_ptr = from_bytes.ct_spk.as_ptr() as usize;
        let ek_ptr = from_bytes.ek_a1.as_ptr() as usize;
        assert!(ct_ptr >= start && ct_ptr + from_bytes.ct_spk.len() <= end);
        assert!(ek_ptr >= start && ek_ptr + from_bytes.ek_a1.len() <= end);

        assert!(decode_carried_initial_bytes(Bytes::new()).is_none());
        assert!(decode_carried_initial_bytes(Bytes::from_static(b"\xff\xff\xff")).is_none());
        assert!(
            decode_carried_initial_bytes(Bytes::from(vec![
                0u8;
                crate::limits::MAX_INITIAL_MESSAGE_SIZE
                    + 1
            ]))
            .is_none()
        );
    }
}
