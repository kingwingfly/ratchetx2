//! Sealed outgoing envelopes, decrypted message wrappers, write tokens, and message framing helpers.

use core::fmt;
use core::mem;

use bytes::Bytes;
use party::{EncryptedMessage, Party};
use pq_identity::AccountId;
use prost::Message as _;
use protocol::{
    MAX_SAFE_INTEGER,
    content::{Content, Hello, Kind as ContentKind},
    limits::{MAX_HEADER_SIZE, MAX_INITIAL_MESSAGE_SIZE, MAX_INLINE_MESSAGE_SIZE},
    mailbox_v3::{
        CLIENT_MESSAGE_ID_LENGTH, PushV3Request, WRITE_TOKEN_LENGTH, decode_carried_initial_bytes,
    },
};
use sha2::{Digest, Sha512};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

#[cfg(feature = "serde")]
use crate::serde_helpers;
use crate::{CLIENT_MESSAGE_ID_DOMAIN, ErrorKind, PARTY_AEAD_OVERHEAD, Result};

/// Zeroizes the backing buffer of `bytes` in place when uniquely owned; static or shared handles
/// are detached without panicking.
pub(crate) fn zeroize_bytes(bytes: &mut Bytes) {
    let owned = mem::take(bytes);
    if let Ok(mut buf) = owned.try_into_mut() {
        Zeroize::zeroize(buf.as_mut());
    }
}

/// Extract a [`Hello`] greeting from decrypted or outgoing content bytes, if present.
pub(crate) fn extract_hello(content: &[u8]) -> Option<Hello> {
    match Content::decode(content).ok()?.kind {
        Some(ContentKind::Hello(hello)) => Some(hello),
        _ => None,
    }
}

/// Read a greeting only after authentication, before confirming the claimed prekeys.
pub(crate) fn checked_initial_hello(content: &[u8]) -> Result<Option<Hello>> {
    let hello = extract_hello(content);
    if hello
        .as_ref()
        .is_some_and(|h| h.session_seq > MAX_SAFE_INTEGER)
    {
        return Err(ErrorKind::InvalidInitialMessage.into());
    }
    Ok(hello)
}

/// A directional deniable 32-byte write-capability token from `x3dh` v3 (`WT_A_to_B` or
/// `WT_B_to_A`), zeroized on drop and redacted in [`Debug`].
#[derive(Clone, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub(crate) struct WriteToken(
    #[cfg_attr(feature = "serde", serde(with = "serde_helpers::bytes_32"))]
    pub(crate)  [u8; WRITE_TOKEN_LENGTH],
);

impl WriteToken {
    pub(crate) fn as_zeroizing(&self) -> Zeroizing<[u8; WRITE_TOKEN_LENGTH]> {
        Zeroizing::new(self.0)
    }
}

impl fmt::Debug for WriteToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("WriteToken(..)")
    }
}

/// A Double-Ratchet message sealed by [`Session::encrypt`](crate::Session::encrypt), carrying the
/// sealing session's directional deniable write token and optional carried `InitialBodyV3` (`<= 24 KiB`).
///
/// Enforces `header + content <= MAX_INLINE_MESSAGE_SIZE` (64 KiB) and carried initial
/// `<= MAX_INITIAL_MESSAGE_SIZE` (24 KiB) strictly BEFORE sealing/persisting.
/// Its [`Debug`] redacts `write_token` and ciphertext bytes; its [`Drop`] zeroizes `write_token`
/// and uniquely owned carried initial bytes.
#[derive(Clone, PartialEq, Eq)]
pub struct Sealed {
    /// The encrypted Double Ratchet message (`header <= 8 KiB`, `header + content <= 64 KiB`).
    pub message: EncryptedMessage,
    /// Directional deniable 32-byte write token captured from the sealing session at encrypt time.
    pub write_token: Zeroizing<[u8; WRITE_TOKEN_LENGTH]>,
    /// Encoded carried [`InitialBodyV3`](protocol::handshake_v3::InitialBodyV3) (`<= 24 KiB`)
    /// captured while `!known_by_peer`, or `None` once the peer is known to have the session.
    pub initial_message: Option<Bytes>,
}

impl Drop for Sealed {
    fn drop(&mut self) {
        Zeroize::zeroize(&mut *self.write_token);
        if let Some(mut carried) = self.initial_message.take() {
            zeroize_bytes(&mut carried);
        }
    }
}

impl ZeroizeOnDrop for Sealed {}

impl fmt::Debug for Sealed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Sealed")
            .field("header_len", &self.message.header.len())
            .field("content_len", &self.message.content.len())
            .field("has_initial_message", &self.initial_message.is_some())
            .finish_non_exhaustive()
    }
}

impl Sealed {
    /// Deterministic 16-byte client idempotency identifier derived from an encrypted message
    /// (`SHA-512("session.v3/client-message-id\0" || len(header) || header || len(content) || content)[..16]`).
    #[must_use]
    pub fn client_message_id_for(message: &EncryptedMessage) -> [u8; CLIENT_MESSAGE_ID_LENGTH] {
        let mut hasher = Sha512::new();
        hasher.update(CLIENT_MESSAGE_ID_DOMAIN);
        hasher.update((message.header.len() as u64).to_be_bytes());
        hasher.update(&message.header);
        hasher.update((message.content.len() as u64).to_be_bytes());
        hasher.update(&message.content);
        let digest = hasher.finalize();
        let mut id = [0u8; CLIENT_MESSAGE_ID_LENGTH];
        id.copy_from_slice(&digest[..CLIENT_MESSAGE_ID_LENGTH]);
        id
    }

    /// Deterministic 16-byte client idempotency identifier for this sealed message.
    #[must_use]
    pub fn client_message_id(&self) -> [u8; CLIENT_MESSAGE_ID_LENGTH] {
        Self::client_message_id_for(&self.message)
    }

    /// Validate that this sealed envelope fits within `PushV3` limits:
    /// `header <= MAX_HEADER_SIZE` (8 KiB), `header + content <= MAX_INLINE_MESSAGE_SIZE` (64 KiB),
    /// and optional carried initial `<= MAX_INITIAL_MESSAGE_SIZE` (24 KiB).
    pub fn validate_push_v3_limits(&self) -> Result<()> {
        if self.message.header.len() > MAX_HEADER_SIZE
            || self
                .message
                .header
                .len()
                .saturating_add(self.message.content.len())
                > MAX_INLINE_MESSAGE_SIZE
        {
            return Err(ErrorKind::LimitExceeded.into());
        }
        if let Some(carried) = &self.initial_message
            && carried.len() > MAX_INITIAL_MESSAGE_SIZE
        {
            return Err(ErrorKind::LimitExceeded.into());
        }
        Ok(())
    }

    /// Reconstruct a [`Sealed`] envelope from persisted outbox fields, validating inline and
    /// carried-initial size caps and verifying that any carried `initial_message` decodes cleanly.
    ///
    /// Crash-safe sending requires atomically persisting the advanced [`SessionState`](crate::SessionState)
    /// together with the [`Sealed`] envelope BEFORE transmitting `PushV3`, because `SessionState`
    /// alone cannot reconstruct an already-ratcheted ciphertext for idempotent retries.
    pub fn from_persisted_parts(
        message: EncryptedMessage,
        write_token: Zeroizing<[u8; WRITE_TOKEN_LENGTH]>,
        initial_message: Option<Bytes>,
    ) -> Result<Self> {
        let sealed = Self {
            message,
            write_token,
            initial_message,
        };
        sealed.validate_push_v3_limits()?;
        if sealed.message.header.is_empty() || sealed.message.content.is_empty() {
            return Err(ErrorKind::MalformedState.into());
        }
        if let Some(carried) = &sealed.initial_message
            && decode_carried_initial_bytes(carried.clone()).is_none()
        {
            return Err(ErrorKind::MalformedState.into());
        }
        Ok(sealed)
    }

    /// Build a sealed-sender-lite [`PushV3Request`] strictly from this [`Sealed`] envelope and
    /// `recipient_account_id`, using [`Self::client_message_id`].
    ///
    /// Prefer [`Self::try_push_v3_request`] when reconstructing from persisted outbox state so
    /// corrupted carried initials or oversized envelopes fail loudly instead of dropping the
    /// carried initial.
    #[must_use]
    pub fn push_v3_request(&self, recipient_account_id: &AccountId) -> PushV3Request {
        self.push_v3_request_with_id(recipient_account_id, Some(self.client_message_id()))
    }

    /// Fallible counterpart to [`Self::push_v3_request`] that validates push limits and returns
    /// [`ErrorKind::MalformedState`] if `self.initial_message` is present but fails decoding.
    pub fn try_push_v3_request(&self, recipient_account_id: &AccountId) -> Result<PushV3Request> {
        self.try_push_v3_request_with_id(recipient_account_id, Some(self.client_message_id()))
    }

    /// Fallible counterpart to [`Self::push_v3_request_with_id`] that validates push limits and
    /// returns [`ErrorKind::MalformedState`] if `self.initial_message` is present but fails
    /// decoding.
    pub fn try_push_v3_request_with_id(
        &self,
        recipient_account_id: &AccountId,
        client_message_id: Option<[u8; CLIENT_MESSAGE_ID_LENGTH]>,
    ) -> Result<PushV3Request> {
        self.validate_push_v3_limits()?;
        let initial_message = match self.initial_message.clone() {
            Some(raw) => Some(decode_carried_initial_bytes(raw).ok_or(ErrorKind::MalformedState)?),
            None => None,
        };
        Ok(PushV3Request {
            recipient_account_id: Bytes::copy_from_slice(recipient_account_id.as_bytes()),
            message: Some(self.message.clone()),
            initial_message,
            client_message_id: client_message_id
                .map_or_else(Bytes::new, |id| Bytes::copy_from_slice(&id)),
            write_token: protocol::zeroizing_bytes(self.write_token.as_slice().to_vec()),
        })
    }

    /// Build a sealed-sender-lite [`PushV3Request`] strictly from this [`Sealed`] envelope and
    /// `recipient_account_id` with an explicit optional 16-byte `client_message_id`.
    #[must_use]
    pub fn push_v3_request_with_id(
        &self,
        recipient_account_id: &AccountId,
        client_message_id: Option<[u8; CLIENT_MESSAGE_ID_LENGTH]>,
    ) -> PushV3Request {
        let initial_message = self
            .initial_message
            .clone()
            .and_then(decode_carried_initial_bytes);
        PushV3Request {
            recipient_account_id: Bytes::copy_from_slice(recipient_account_id.as_bytes()),
            message: Some(self.message.clone()),
            initial_message,
            client_message_id: client_message_id
                .map_or_else(Bytes::new, |id| Bytes::copy_from_slice(&id)),
            write_token: protocol::zeroizing_bytes(self.write_token.as_slice().to_vec()),
        }
    }
}

/// A message decrypted synchronously by [`Session::decrypt_envelope`](crate::Session::decrypt_envelope).
///
/// Its [`Debug`] implementation redacts decrypted `content` plaintext bytes.
#[derive(Clone, PartialEq, Eq)]
pub struct DecryptedMessage {
    /// Decrypted plaintext content.
    pub content: Vec<u8>,
    /// Whether the message decrypted on an earlier archived session [kept](crate::Session::keep)
    /// rather than the active one.
    pub earlier: bool,
}

impl fmt::Debug for DecryptedMessage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DecryptedMessage")
            .field("content_len", &self.content.len())
            .field("earlier", &self.earlier)
            .finish()
    }
}

fn proto_u32_field_len(value: u32) -> usize {
    if value == 0 {
        0
    } else {
        1 + prost::encoding::encoded_len_varint(u64::from(value))
    }
}

/// Predict the exact encrypted `party.v3.Header` length of the next message sent by `party`
/// BEFORE mutating the ratchet so oversized messages fail with [`ErrorKind::LimitExceeded`]
/// without advancing the sending chain counter.
pub(crate) fn predict_next_encrypted_header_len(party: &Party) -> usize {
    let ratchet = party.ratchet();
    let has_kem_ct = ratchet.pending_kem_step() || ratchet.receiving_epoch_id().is_some();
    let (prev_chain_len, msg_num) = if ratchet.pending_kem_step() {
        (ratchet.sending_message_number().unwrap_or(0), 0)
    } else {
        (
            ratchet.previous_chain_length(),
            ratchet.sending_message_number().unwrap_or(0),
        )
    };
    let mut proto_len = (1 + 2 + ratchetx2::KEM_EK_LENGTH) + (1 + 1 + ratchetx2::EPOCH_ID_LENGTH);
    if has_kem_ct {
        proto_len += (1 + 1 + ratchetx2::EK_ID_LENGTH) + (1 + 2 + ratchetx2::KEM_CT_LENGTH);
    }
    proto_len += proto_u32_field_len(prev_chain_len);
    proto_len += proto_u32_field_len(msg_num);
    proto_len + PARTY_AEAD_OVERHEAD
}
