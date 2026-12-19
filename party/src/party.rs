//! The party who participates in a Pure-PQC v3 E2EE chat session.

mod skipped;
#[cfg(feature = "serde")]
mod wire;

use std::fmt;

use aes_gcm::{
    Aes256Gcm, KeyInit, KeySizeUser,
    aead::{Aead, AeadCore, AeadInOut, Payload, array::typenum::Unsigned},
};
use bytes::Bytes;
use hkdf::Hkdf;
use hmac::{Hmac, Mac, digest::OutputSizeUser};
#[cfg(any(test, feature = "prost"))]
use prost::Message as _;
use ratchetx2::{
    ChainKey, EK_ID_LENGTH, EPOCH_ID_LENGTH, EkId, EpochId, HeaderKey, KEM_CT_LENGTH,
    KEM_EK_LENGTH, KEY_LENGTH, KemSeed, MessageKey, Ratchet, RatchetError, RatchetHeader, RootKey,
    SkipLimit, error::CryptoError,
};
use sha2::Sha512;
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use self::skipped::{EvictedSet, SkippedChain, SkippedKeys};
use crate::{
    error::{Error, ErrorKind, Result},
    proto::EncryptedMessage,
};

pub use ratchetx2::MAX_SKIP;
/// Alias for [`MAX_SKIP`].
pub const SKIP_MAX: u32 = MAX_SKIP;
/// Number of the peer's epochs (its current one and those before) whose skipped message keys are
/// retained; a message delayed longer cannot be decrypted.
pub const MAX_SKIPPED_CHAINS: usize = 5;
/// Maximum allowed wire size of an encrypted `party.v3.Header` (8 KiB).
pub const MAX_HEADER_SIZE: usize = 8 * 1024;
/// Maximum allowed byte length of `Party.associated_data` (4 KiB).
pub const MAX_ASSOCIATED_DATA_LEN: usize = 4096;

/// Session context authenticated with each header and content ciphertext.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct AssociatedData(Vec<u8>);

impl TryFrom<&[u8]> for AssociatedData {
    type Error = Error;
    fn try_from(bytes: &[u8]) -> Result<Self> {
        if bytes.len() > MAX_ASSOCIATED_DATA_LEN {
            return Err(ErrorKind::AssociatedDataTooLong.into());
        }
        Ok(Self(bytes.to_vec()))
    }
}

impl AsRef<[u8]> for AssociatedData {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

impl core::ops::Deref for AssociatedData {
    type Target = [u8];
    fn deref(&self) -> &[u8] {
        self.as_ref()
    }
}

/// The party who participates in a Pure-PQC v3 E2EE chat: encrypts and decrypts messages over a
/// pure `ML-KEM-1024` every-turn causal [`Ratchet`], without I/O.
///
/// Zeroized on drop; [`Debug`](fmt::Debug) never prints secret keys. With the `prost` feature it
/// converts to and from `proto::Party` (package `party.v3`), and with `serde` it serializes in
/// the version-3 wire format with full invariant validation on deserialization.
pub struct Party {
    ratchet: Ratchet,
    /// Keys of messages skipped while receiving, indexed by `(epoch_id, message_number)`.
    skipped_message_keys: SkippedKeys,
    /// Session associated data bound to every header and content AEAD (128 B in Pure-PQC v3).
    associated_data: AssociatedData,
    /// Message numbers whose skipped keys were evicted on the current receiving epoch.
    current_chain_evicted: EvictedSet,
}

impl Zeroize for Party {
    fn zeroize(&mut self) {
        self.ratchet.zeroize();
        self.skipped_message_keys.zeroize();
        self.associated_data.zeroize();
        self.current_chain_evicted.zeroize();
    }
}

impl Drop for Party {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl ZeroizeOnDrop for Party {}

impl fmt::Debug for Party {
    /// Shows metadata only, never keys or seeds.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Party")
            .field("pending_kem_step", &self.ratchet.pending_kem_step())
            .field(
                "sending_message_number",
                &self.ratchet.sending_message_number(),
            )
            .field(
                "receiving_message_number",
                &self.ratchet.receiving_message_number(),
            )
            .field(
                "previous_chain_length",
                &self.ratchet.previous_chain_length(),
            )
            .field("skipped_keys", &self.skipped_message_keys.len())
            .field("associated_data_len", &self.associated_data.len())
            .finish_non_exhaustive()
    }
}

impl Party {
    /// Create a [`Party`] wrapping an initialized pure `ML-KEM-1024` [`Ratchet`] and binding
    /// `associated_data` to every encrypted header and message payload.
    pub fn new(ratchet: Ratchet, associated_data: impl AsRef<[u8]>) -> Result<Self> {
        Ok(Self {
            ratchet,
            skipped_message_keys: SkippedKeys::default(),
            associated_data: AssociatedData::try_from(associated_data.as_ref())?,
            current_chain_evicted: EvictedSet::default(),
        })
    }

    /// Initialize the initiator (Alice) directly from Pure-PQC v3 handshake outputs
    /// `(rk_0, ck_a1, hk_a1, nhk_b1)`, Alice's Turn-1 receiving `ML-KEM-1024` seed `local_dk_a1`,
    /// and the session `associated_data` (128 B `account_id_A || account_id_B || TH_pre`).
    pub fn init_initiator(
        rk_0: RootKey,
        ck_a1: ChainKey,
        hk_a1: HeaderKey,
        nhk_b1: HeaderKey,
        local_dk_a1: KemSeed,
        associated_data: impl AsRef<[u8]>,
    ) -> Result<Self> {
        let ratchet = Ratchet::init_initiator(rk_0, ck_a1, hk_a1, nhk_b1, local_dk_a1);
        Self::new(ratchet, associated_data)
    }

    /// Initialize the responder (Bob) directly from Pure-PQC v3 handshake outputs
    /// `(rk_0, ck_a1, hk_a1, nhk_b1)`, Alice's Turn-1 receiving `ML-KEM-1024` encapsulation key
    /// `peer_ek_a1`, and the session `associated_data`.
    ///
    /// Fails with [`ErrorKind::InvalidPublicKey`] if `peer_ek_a1` is not a valid 1,568-byte
    /// FIPS 203 `ML-KEM-1024` encapsulation key.
    pub fn init_responder(
        rk_0: RootKey,
        ck_a1: ChainKey,
        hk_a1: HeaderKey,
        nhk_b1: HeaderKey,
        peer_ek_a1: impl AsRef<[u8]>,
        associated_data: impl AsRef<[u8]>,
    ) -> Result<Self> {
        let ratchet = Ratchet::init_responder(rk_0, ck_a1, hk_a1, nhk_b1, peer_ek_a1)
            .map_err(|e| Error::new(ErrorKind::InvalidPublicKey, e))?;
        Self::new(ratchet, associated_data)
    }

    /// Associated data bound to every header and message in this session.
    #[must_use]
    pub fn associated_data(&self) -> &[u8] {
        &self.associated_data
    }

    /// Read-only view of the underlying pure `ML-KEM-1024` causal [`Ratchet`].
    #[must_use]
    pub fn ratchet(&self) -> &Ratchet {
        &self.ratchet
    }

    /// Encrypt a message transactionally.
    ///
    /// The party's ratchet state only advances after both header and content AEAD succeed; any
    /// RNG, counter-overflow, or AEAD failure leaves `self` completely untouched.
    pub fn encrypt(&mut self, content: &[u8]) -> Result<EncryptedMessage> {
        let pending = self.ratchet.prepare_send()?;
        let header_bytes = encode_header_bytes(pending.header());
        let enc_header = encrypt(
            pending.header_key().as_bytes(),
            HEADER_INFO,
            &self.associated_data,
            &header_bytes,
        )?;
        if enc_header.len() > MAX_HEADER_SIZE {
            return Err(ErrorKind::Crypto.into());
        }
        let enc_content = encrypt(
            pending.message_key().as_bytes(),
            CONTENT_INFO,
            &content_associated_data(&self.associated_data, &enc_header),
            content,
        )?;

        // Commit staged ratchet state strictly after both AEAD operations succeed.
        pending.commit();
        Ok(EncryptedMessage {
            header: Bytes::from(enc_header),
            content: Bytes::from(enc_content),
        })
    }

    /// Decrypt a message transactionally.
    ///
    /// **ML-KEM Implicit Rejection Safety**: header open, `ML-KEM-1024` decapsulation, provisional
    /// root-key derivation, and content AEAD verification all execute before committing any state
    /// change or dropping old keys. On any failure (including corrupted `kem_ct` or tampered
    /// content), `self` is left bit-for-bit unchanged and all provisional secrets are zeroized.
    pub fn decrypt(&mut self, message: &EncryptedMessage) -> Result<Vec<u8>> {
        if message.header.len() > MAX_HEADER_SIZE {
            return Err(ErrorKind::InvalidHeader.into());
        }
        // Fast path: try the active receiving epoch's header key first (covers both in-order
        // messages and skipped messages on the current epoch in a single header AEAD check).
        if let Some(header_key) = self.ratchet.header_key_receiver()
            && let Some(header) = self.open_header(header_key, message)
        {
            let header = header?;
            if let Some(cur_epoch) = self.ratchet.receiving_epoch_id()
                && bool::from(header.epoch_id.ct_eq(&cur_epoch))
                && let Some(message_key) = self
                    .skipped_message_keys
                    .get(&cur_epoch, header.message_number)
            {
                header.validate_for_skipped(&cur_epoch)?;
                let content = open_content(&self.associated_data, message_key, message)?;
                // Remove and zeroize the skipped key strictly after content AEAD succeeds.
                self.skipped_message_keys
                    .remove(&cur_epoch, header.message_number);
                return Ok(content);
            }
            return self.receive_current_chain(&header, message);
        }
        // Next most common case: a new peer turn transition (`NHK_r` is distinct from all
        // retained skipped header keys).
        if let Some(next_header_key) = self.ratchet.next_header_key_receiver()
            && let Some(header) = self.open_header(next_header_key, message)
        {
            return self.receive_next_chain(&header?, message);
        }
        // Fallback: delayed messages from older retained skipped epochs.
        if let Some(content) = self.receive_skipped_older(message)? {
            return Ok(content);
        }
        Err(ErrorKind::Undecryptable.into())
    }

    /// Attempt decryption using retained older skipped epochs indexed by
    /// `(epoch_id, message_number)` (the active receiving epoch was already checked above).
    fn receive_skipped_older(&mut self, message: &EncryptedMessage) -> Result<Option<Vec<u8>>> {
        let active_epoch = self.ratchet.receiving_epoch_id();
        let Some((chain_epoch, header)) = self.skipped_message_keys.chains().find_map(|chain| {
            if active_epoch.is_some_and(|cur| bool::from(chain.epoch_id().ct_eq(&cur))) {
                return None;
            }
            let header = self.open_header(chain.header_key(), message)?;
            Some((chain.epoch_id(), header))
        }) else {
            return Ok(None);
        };
        let header = header?;
        if !bool::from(header.epoch_id.ct_eq(&chain_epoch)) {
            return Err(ErrorKind::InvalidHeader.into());
        }

        let Some(message_key) = self
            .skipped_message_keys
            .get(&chain_epoch, header.message_number)
        else {
            if self
                .skipped_message_keys
                .is_evicted(&chain_epoch, header.message_number)
            {
                return Err(ErrorKind::EvictedMessage.into());
            }
            header.validate_for_skipped(&chain_epoch)?;
            return Err(ErrorKind::DuplicateMessage.into());
        };

        header.validate_for_skipped(&chain_epoch)?;
        let content = open_content(&self.associated_data, message_key, message)?;
        // Remove and zeroize the skipped key strictly after content AEAD succeeds.
        self.skipped_message_keys
            .remove(&chain_epoch, header.message_number);
        Ok(Some(content))
    }

    /// Receive a message on the active receiving epoch without re-decapsulating.
    fn receive_current_chain(
        &mut self,
        header: &RatchetHeader,
        message: &EncryptedMessage,
    ) -> Result<Vec<u8>> {
        let pending = match self.ratchet.prepare_receive_current(header, SkipLimit::MAX) {
            Ok(pending) => pending,
            Err(RatchetError::OutOfOrderMessage) => {
                let evicted_in_skipped = self.ratchet.receiving_epoch_id().is_some_and(|epoch| {
                    self.skipped_message_keys
                        .is_evicted(&epoch, header.message_number)
                });
                if self.current_chain_evicted.contains(header.message_number) || evicted_in_skipped
                {
                    return Err(ErrorKind::EvictedMessage.into());
                }
                return Err(ErrorKind::DuplicateMessage.into());
            }
            Err(err) => return Err(err.into()),
        };

        let content = open_content(&self.associated_data, pending.message_key(), message)?;

        // Commit strictly after content AEAD succeeds.
        let commit = pending.commit();
        let (_prev, skipped_current) = commit.into_skipped();
        if let Some(batch) = skipped_current {
            let active_epoch = self.ratchet.receiving_epoch_id();
            self.skipped_message_keys.extend_with_evictions(
                [SkippedChain::from_batch(batch)],
                |evicted_epoch, msg_num| {
                    if active_epoch == Some(evicted_epoch) {
                        self.current_chain_evicted.insert(msg_num);
                    }
                },
            );
        }
        Ok(content)
    }

    /// Receive the first arriving message of a new peer turn (header already opened under
    /// `NHK_r` before decapsulation).
    fn receive_next_chain(
        &mut self,
        header: &RatchetHeader,
        message: &EncryptedMessage,
    ) -> Result<Vec<u8>> {
        let prev_recv_epoch = self.ratchet.receiving_epoch_id();
        let pending = self.ratchet.prepare_receive_next(header, SkipLimit::MAX)?;

        // Authenticate content BEFORE committing RK_next, skipped keys, or dropping old seeds!
        let content = open_content(&self.associated_data, pending.message_key(), message)?;

        let commit = pending.commit();
        let (skipped_previous, skipped_current) = commit.into_skipped();
        let new_recv_epoch = self.ratchet.receiving_epoch_id();

        if let Some(prev_batch) = skipped_previous {
            self.skipped_message_keys
                .extend([SkippedChain::from_batch(prev_batch)]);
        }
        if let Some(prev_epoch) = prev_recv_epoch {
            self.skipped_message_keys
                .attach_evicted(&prev_epoch, &self.current_chain_evicted);
        }
        self.skipped_message_keys.next_chain();
        self.current_chain_evicted.clear();
        if let Some(cur_batch) = skipped_current {
            self.skipped_message_keys.extend_with_evictions(
                [SkippedChain::from_batch(cur_batch)],
                |evicted_epoch, msg_num| {
                    if new_recv_epoch == Some(evicted_epoch) {
                        self.current_chain_evicted.insert(msg_num);
                    }
                },
            );
        }
        Ok(content)
    }

    /// Decrypt and decode the header with `header_key`; `None` if `header_key` does not
    /// authenticate `message.header`.
    fn open_header(
        &self,
        header_key: &HeaderKey,
        message: &EncryptedMessage,
    ) -> Option<Result<RatchetHeader>> {
        if message.header.len() > MAX_HEADER_SIZE {
            return None;
        }
        let header_bytes = Zeroizing::new(
            decrypt(
                header_key.as_bytes(),
                HEADER_INFO,
                &self.associated_data,
                &message.header,
            )
            .ok()?,
        );
        Some(decode_header_bytes(header_bytes.as_slice()))
    }

    /// Validate all party invariants on deserialization (`serde` and `prost`).
    #[cfg(any(feature = "serde", feature = "prost"))]
    fn validate(&self) -> Result<()> {
        if self.associated_data.len() > MAX_ASSOCIATED_DATA_LEN {
            return Err(ErrorKind::MalformedState.into());
        }
        let current_recv = match (
            self.ratchet.receiving_epoch_id(),
            self.ratchet.header_key_receiver(),
            self.ratchet.receiving_message_number(),
        ) {
            (Some(epoch), Some(hk), Some(msg_num)) => Some((epoch, hk, msg_num)),
            (None, None, None) => None,
            _ => return Err(ErrorKind::MalformedState.into()),
        };

        if current_recv.is_none()
            && (!self.skipped_message_keys.is_empty() || !self.current_chain_evicted.is_empty())
        {
            return Err(ErrorKind::MalformedState.into());
        }

        let current_bound = current_recv.as_ref().map(|(_, _, n)| *n);
        self.current_chain_evicted.validate(current_bound)?;
        let next_recv_hk = self.ratchet.next_header_key_receiver();
        self.skipped_message_keys.validate(
            current_recv
                .as_ref()
                .map(|(epoch, hk, msg_num)| (*epoch, &**hk, *msg_num, &self.current_chain_evicted)),
            next_recv_hk,
        )
    }
}

/// Encode `header` directly in `party.v3.Header` protobuf wire format from borrowed slices,
/// avoiding intermediate `Header`/`Bytes` heap copies of the 1,568-byte `kem_ct` and `kem_ek`.
fn encode_header_bytes(header: &RatchetHeader) -> Zeroizing<Vec<u8>> {
    use prost::encoding::{
        WireType, encode_key, encode_varint, encoded_len_varint, key_len, uint32,
    };

    fn bytes_field_len(tag: u32, slice: &[u8]) -> usize {
        if slice.is_empty() {
            0
        } else {
            key_len(tag) + encoded_len_varint(slice.len() as u64) + slice.len()
        }
    }

    fn encode_bytes_field(tag: u32, slice: &[u8], out: &mut Vec<u8>) {
        if !slice.is_empty() {
            encode_key(tag, WireType::LengthDelimited, out);
            encode_varint(slice.len() as u64, out);
            out.extend_from_slice(slice);
        }
    }

    let target_ek_id: &[u8] = header.target_ek_id.as_ref().map_or(&[], |id| id.as_slice());
    let kem_ct: &[u8] = header.kem_ct.as_deref().unwrap_or(&[]);
    let kem_ek: &[u8] = header.kem_ek.as_slice();
    let epoch_id: &[u8] = header.epoch_id.as_slice();

    let mut len = bytes_field_len(1, target_ek_id)
        + bytes_field_len(2, kem_ct)
        + bytes_field_len(3, kem_ek)
        + bytes_field_len(4, epoch_id);
    if header.previous_chain_length != 0 {
        len += uint32::encoded_len(5, &header.previous_chain_length);
    }
    if header.message_number != 0 {
        len += uint32::encoded_len(6, &header.message_number);
    }

    let mut out = Zeroizing::new(Vec::with_capacity(len));
    encode_bytes_field(1, target_ek_id, &mut out);
    encode_bytes_field(2, kem_ct, &mut out);
    encode_bytes_field(3, kem_ek, &mut out);
    encode_bytes_field(4, epoch_id, &mut out);
    if header.previous_chain_length != 0 {
        uint32::encode(5, &header.previous_chain_length, &mut *out);
    }
    if header.message_number != 0 {
        uint32::encode(6, &header.message_number, &mut *out);
    }
    out
}

/// Read a length-delimited `bytes` field as a zero-copy borrowed slice from `buf`.
fn read_bytes_slice<'a>(
    wire_type: prost::encoding::WireType,
    buf: &mut &'a [u8],
) -> Result<&'a [u8]> {
    prost::encoding::check_wire_type(prost::encoding::WireType::LengthDelimited, wire_type)
        .map_err(|e| Error::new(ErrorKind::InvalidHeader, e))?;
    let len =
        prost::encoding::decode_varint(buf).map_err(|e| Error::new(ErrorKind::InvalidHeader, e))?;
    let len = usize::try_from(len).map_err(|_| ErrorKind::InvalidHeader)?;
    if len > buf.len() {
        return Err(ErrorKind::InvalidHeader.into());
    }
    let (slice, rest) = buf.split_at(len);
    *buf = rest;
    Ok(slice)
}

/// Decode `party.v3.Header` protobuf wire bytes directly into [`RatchetHeader`] without
/// intermediate `Bytes` copies, matching `prost::Message::decode` last-value-wins semantics for
/// duplicate singular fields and validating field bounds once resolved.
fn decode_header_bytes(mut buf: &[u8]) -> Result<RatchetHeader> {
    use prost::bytes::Buf as _;
    use prost::encoding::{self, DecodeContext};

    let mut raw_target_ek_id: &[u8] = &[];
    let mut raw_kem_ct: &[u8] = &[];
    let mut raw_kem_ek: &[u8] = &[];
    let mut raw_epoch_id: &[u8] = &[];
    let mut previous_chain_length = 0u32;
    let mut message_number = 0u32;

    let ctx = DecodeContext::default();
    while buf.has_remaining() {
        let (tag, wire_type) =
            encoding::decode_key(&mut buf).map_err(|e| Error::new(ErrorKind::InvalidHeader, e))?;
        match tag {
            1 => raw_target_ek_id = read_bytes_slice(wire_type, &mut buf)?,
            2 => raw_kem_ct = read_bytes_slice(wire_type, &mut buf)?,
            3 => raw_kem_ek = read_bytes_slice(wire_type, &mut buf)?,
            4 => raw_epoch_id = read_bytes_slice(wire_type, &mut buf)?,
            5 => {
                encoding::uint32::merge(
                    wire_type,
                    &mut previous_chain_length,
                    &mut buf,
                    ctx.clone(),
                )
                .map_err(|e| Error::new(ErrorKind::InvalidHeader, e))?;
            }
            6 => {
                encoding::uint32::merge(wire_type, &mut message_number, &mut buf, ctx.clone())
                    .map_err(|e| Error::new(ErrorKind::InvalidHeader, e))?;
            }
            _ => {
                encoding::skip_field(wire_type, tag, &mut buf, ctx.clone())
                    .map_err(|e| Error::new(ErrorKind::InvalidHeader, e))?;
            }
        }
    }

    if raw_kem_ct.len() > KEM_CT_LENGTH || raw_kem_ek.len() > KEM_EK_LENGTH {
        return Err(ErrorKind::InvalidHeader.into());
    }
    let target_ek_id = if raw_target_ek_id.is_empty() {
        None
    } else {
        let id: EkId = raw_target_ek_id
            .try_into()
            .map_err(|_| ErrorKind::InvalidHeader)?;
        Some(id)
    };
    let kem_ct = if raw_kem_ct.is_empty() {
        None
    } else {
        Some(raw_kem_ct.to_vec())
    };
    let epoch_id: EpochId = raw_epoch_id
        .try_into()
        .map_err(|_| ErrorKind::InvalidHeader)?;
    const _: () = assert!(EK_ID_LENGTH == 16 && EPOCH_ID_LENGTH == 16);
    Ok(RatchetHeader {
        target_ek_id,
        kem_ct,
        kem_ek: raw_kem_ek.to_vec(),
        epoch_id,
        previous_chain_length,
        message_number,
    })
}

/// Decrypt the content with `message_key`; it only authenticates with the exact encrypted header
/// bytes it was sent with.
fn open_content(
    associated_data: &[u8],
    message_key: &MessageKey,
    message: &EncryptedMessage,
) -> Result<Vec<u8>> {
    decrypt(
        message_key.as_bytes(),
        CONTENT_INFO,
        &content_associated_data(associated_data, &message.header),
        &message.content,
    )
    .map_err(|e| Error::new(ErrorKind::Undecryptable, e))
}

#[cfg(feature = "prost")]
impl From<&Party> for crate::proto::Party {
    fn from(party: &Party) -> Self {
        let (current_chain_evicted, current_chain_evicted_below) =
            party.current_chain_evicted.to_proto();
        Self::new(crate::proto::PartyFields {
            ratchet: Some((&party.ratchet).into()),
            skipped_chains: party.skipped_message_keys.to_proto(),
            associated_data: party.associated_data.to_vec(),
            current_chain_evicted,
            current_chain_evicted_below,
        })
    }
}

#[cfg(feature = "prost")]
impl TryFrom<&crate::proto::Party> for Party {
    type Error = Error;

    fn try_from(party: &crate::proto::Party) -> Result<Self> {
        if party.associated_data.len() > MAX_ASSOCIATED_DATA_LEN
            || party.encoded_len() > ratchetx2::proto::MAX_STATE_BYTES
        {
            return Err(ErrorKind::MalformedState.into());
        }
        let ratchet = party.ratchet.as_ref().ok_or(ErrorKind::MalformedState)?;
        let restored = Self {
            ratchet: Ratchet::try_from(ratchet)
                .map_err(|e| Error::new(ErrorKind::MalformedState, e))?,
            skipped_message_keys: SkippedKeys::from_proto(&party.skipped_chains)?,
            associated_data: AssociatedData::try_from(party.associated_data.as_slice())?,
            current_chain_evicted: EvictedSet::from_proto(
                &party.current_chain_evicted,
                party.current_chain_evicted_below,
            )?,
        };
        restored.validate()?;
        Ok(restored)
    }
}

/// The content's associated data: length-prefixed `associated_data` followed by length-prefixed
/// encrypted `header`, binding both to the content AEAD.
fn content_associated_data(associated_data: &[u8], header: &[u8]) -> Vec<u8> {
    let mut aad = Vec::with_capacity(2 * size_of::<u64>() + associated_data.len() + header.len());
    for part in [associated_data, header] {
        aad.extend_from_slice(&(part.len() as u64).to_be_bytes());
        aad.extend_from_slice(part);
    }
    aad
}

/// HKDF-SHA512 info domain for header encryption.
const HEADER_INFO: &[u8] = b"party.v3/header\0";
/// HKDF-SHA512 info domain for content encryption.
const CONTENT_INFO: &[u8] = b"party.v3/content\0";

/// AES-256-GCM key length (32 bytes).
const ENCRYPTION_KEY_LEN: usize = <Aes256Gcm as KeySizeUser>::KeySize::USIZE;
/// AES-256-GCM nonce length (12 bytes).
const GCM_NONCE_LEN: usize = <Aes256Gcm as AeadCore>::NonceSize::USIZE;
/// AES-256-GCM tag length (16 bytes).
const GCM_TAG_LEN: usize = <Aes256Gcm as AeadCore>::TagSize::USIZE;
/// SHA-512 / HMAC-SHA512 output length (64 bytes).
const HASH_LEN: usize = <Sha512 as OutputSizeUser>::OutputSize::USIZE;
/// Length of the random per-encryption nonce (32 bytes = 256 bits).
const NONCE_LEN: usize = 32;
/// HMAC-SHA512 tag length (64 bytes).
const TAG_LEN: usize = <Hmac<Sha512> as OutputSizeUser>::OutputSize::USIZE;

const _: () = assert!(NONCE_LEN * 8 >= 256);
const _: () = assert!(HASH_LEN == 64 && TAG_LEN == 64 && GCM_TAG_LEN == 16);

/// Per-encryption AES-256-GCM key, nonce, and HMAC-SHA512 key; zeroized on drop.
#[derive(Zeroize, ZeroizeOnDrop)]
struct DerivedKeys {
    encryption_key: [u8; ENCRYPTION_KEY_LEN],
    gcm_nonce: [u8; GCM_NONCE_LEN],
    authentication_key: [u8; HASH_LEN],
}

/// `HKDF-SHA512` of `key` with `info || nonce`: derives the AES-256-GCM key (32 B), AES-GCM
/// nonce (12 B), and HMAC-SHA512 authentication key (64 B).
fn derive_keys(key: &[u8; KEY_LENGTH], info: &[u8], nonce: &[u8; NONCE_LEN]) -> DerivedKeys {
    let mut keys = Zeroizing::new([0u8; ENCRYPTION_KEY_LEN + GCM_NONCE_LEN + HASH_LEN]);
    let (mut prk, hkdf) = Hkdf::<Sha512>::extract(Some(&[0u8; HASH_LEN]), key);
    prk.zeroize();
    hkdf.expand_multi_info(&[info, nonce], keys.as_mut_slice())
        .expect("108 bytes is a valid HKDF-SHA512 output length");
    let (encryption_key, rest) = keys.split_at(ENCRYPTION_KEY_LEN);
    let (gcm_nonce, authentication_key) = rest.split_at(GCM_NONCE_LEN);
    DerivedKeys {
        encryption_key: encryption_key.try_into().unwrap(),
        gcm_nonce: gcm_nonce.try_into().unwrap(),
        authentication_key: authentication_key.try_into().unwrap(),
    }
}

/// Encrypt to `nonce[32] || AES-256-GCM(ciphertext + 16 B tag) || HMAC-SHA512(aad || nonce || ciphertext)[64]`.
fn encrypt(
    key: &[u8; KEY_LENGTH],
    info: &[u8],
    aad: &[u8],
    content: &[u8],
) -> core::result::Result<Vec<u8>, CryptoError> {
    let mut nonce = [0u8; NONCE_LEN];
    getrandom::fill(&mut nonce).map_err(|_| CryptoError)?;
    let keys = derive_keys(key, info, &nonce);

    let mut out = Vec::with_capacity(NONCE_LEN + content.len() + GCM_TAG_LEN + TAG_LEN);
    out.extend_from_slice(&nonce);
    out.extend_from_slice(content);
    let gcm_tag = Aes256Gcm::new(&keys.encryption_key.into())
        .encrypt_inout_detached(&keys.gcm_nonce.into(), aad, (&mut out[NONCE_LEN..]).into())
        .map_err(|_| CryptoError)?;
    out.extend_from_slice(&gcm_tag);

    let mut mac = Hmac::<Sha512>::new_from_slice(&keys.authentication_key)
        .expect("HMAC accepts keys of any length");
    mac.update(aad);
    mac.update(&out);
    out.extend(mac.finalize().into_bytes());
    Ok(out)
}

fn decrypt(
    key: &[u8; KEY_LENGTH],
    info: &[u8],
    aad: &[u8],
    encrypted: &[u8],
) -> core::result::Result<Vec<u8>, CryptoError> {
    if encrypted.len() < NONCE_LEN + GCM_TAG_LEN + TAG_LEN {
        return Err(CryptoError);
    }
    let (nonce_and_ciphertext, tag) = encrypted.split_at(encrypted.len() - TAG_LEN);
    let (nonce, ciphertext) = nonce_and_ciphertext.split_at(NONCE_LEN);
    let keys = derive_keys(key, info, nonce.try_into().unwrap());

    let mut mac = Hmac::<Sha512>::new_from_slice(&keys.authentication_key)
        .expect("HMAC accepts keys of any length");
    mac.update(aad);
    mac.update(nonce_and_ciphertext);
    mac.verify_slice(tag).map_err(|_| CryptoError)?;

    Aes256Gcm::new(&keys.encryption_key.into())
        .decrypt(
            &keys.gcm_nonce.into(),
            Payload {
                msg: ciphertext,
                aad,
            },
        )
        .map_err(|_| CryptoError)
}

#[cfg(test)]
mod tests {
    use ratchetx2::{ek_id, epoch_id};

    use super::*;
    #[cfg(feature = "serde")]
    use crate::proto::Header;

    fn test_ad() -> [u8; 128] {
        // Simulates §5.2 session AD: account_id_A[32] || account_id_B[32] || TH_pre[64].
        let mut ad = [0u8; 128];
        ad[..32].fill(0xAA);
        ad[32..64].fill(0xBB);
        ad[64..128].fill(0xCC);
        ad
    }

    fn session() -> (Party, Party) {
        let rk_0 = [0x11u8; 32];
        let ck_a1 = [0x22u8; 32];
        let hk_a1 = [0x33u8; 32];
        let nhk_b1 = [0x44u8; 32];
        let dk_a1 = KemSeed::generate();
        let ek_a1 = dk_a1.encapsulation_key();
        let ad = test_ad();
        let alice = Party::init_initiator(
            rk_0.into(),
            ck_a1.into(),
            hk_a1.into(),
            nhk_b1.into(),
            dk_a1,
            ad,
        )
        .unwrap();
        let bob = Party::init_responder(
            rk_0.into(),
            ck_a1.into(),
            hk_a1.into(),
            nhk_b1.into(),
            &ek_a1,
            ad,
        )
        .unwrap();
        (alice, bob)
    }

    /// Snapshot of every field of a [`Party`] to verify rejected operations leave state
    /// bit-for-bit identical.
    fn snapshot(party: &Party) -> Zeroizing<Vec<u8>> {
        Zeroizing::new(postcard::to_allocvec(party).unwrap())
    }

    /// Re-encrypt `message`'s header under `header_key` after mutating it with `alter`.
    fn reencrypt_header(
        party: &Party,
        header_key: &HeaderKey,
        message: &EncryptedMessage,
        alter: impl FnOnce(&mut RatchetHeader),
    ) -> EncryptedMessage {
        let mut header = party.open_header(header_key, message).unwrap().unwrap();
        alter(&mut header);
        let header_bytes = encode_header_bytes(&header);
        let enc_header = encrypt(
            header_key.as_bytes(),
            HEADER_INFO,
            &party.associated_data,
            &header_bytes,
        )
        .unwrap();
        EncryptedMessage {
            header: Bytes::from(enc_header),
            content: message.content.clone(),
        }
    }

    fn round_trip(alice: &mut Party, bob: &mut Party) {
        let b = bob.encrypt(b"b").unwrap();
        assert_eq!(alice.decrypt(&b).unwrap(), b"b");
        let a = alice.encrypt(b"a").unwrap();
        assert_eq!(bob.decrypt(&a).unwrap(), b"a");
    }

    #[test]
    fn all_constructors_enforce_the_associated_data_bound() {
        let ad = vec![7; MAX_ASSOCIATED_DATA_LEN + 1];
        assert_eq!(
            AssociatedData::try_from(&ad[..MAX_ASSOCIATED_DATA_LEN])
                .unwrap()
                .len(),
            MAX_ASSOCIATED_DATA_LEN
        );
        let keys = [0; 32];
        let seed = KemSeed::generate();
        let ek = seed.encapsulation_key();
        let initiator =
            Ratchet::init_initiator(keys.into(), keys.into(), keys.into(), keys.into(), seed);
        assert_eq!(
            Party::new(initiator, &ad).unwrap_err().kind(),
            ErrorKind::AssociatedDataTooLong
        );
        assert_eq!(
            Party::init_initiator(
                keys.into(),
                keys.into(),
                keys.into(),
                keys.into(),
                KemSeed::generate(),
                &ad
            )
            .unwrap_err()
            .kind(),
            ErrorKind::AssociatedDataTooLong
        );
        assert_eq!(
            Party::init_responder(keys.into(), keys.into(), keys.into(), keys.into(), ek, &ad)
                .unwrap_err()
                .kind(),
            ErrorKind::AssociatedDataTooLong
        );
    }

    #[cfg(feature = "serde")]
    #[test]
    fn nested_party_and_ratchet_wire_fields_are_closed() {
        let (mut alice, mut bob) = session();
        alice.encrypt(b"skip").unwrap();
        bob.decrypt(&alice.encrypt(b"receive").unwrap()).unwrap();
        let bob_json = serde_json::to_value(&bob).unwrap();
        let alice_json = serde_json::to_value(&alice).unwrap();
        for (json, path) in [
            (&bob_json, "/ratchet"),
            (&bob_json, "/ratchet/phase"),
            (&bob_json, "/ratchet/peer_ek"),
            (&bob_json, "/ratchet/receiving_chain"),
            (&alice_json, "/ratchet/sending_chain"),
            (&alice_json, "/ratchet/retained_dk_seeds/0"),
            (&bob_json, "/skipped_message_keys"),
            (&bob_json, "/skipped_message_keys/chains/0"),
            (&bob_json, "/skipped_message_keys/chains/0/evicted"),
            (&bob_json, "/current_chain_evicted"),
        ] {
            let mut bad = json.clone();
            bad.pointer_mut(path).unwrap()["unexpected"] = 1.into();
            assert!(
                serde_json::from_value::<Party>(bad)
                    .unwrap_err()
                    .to_string()
                    .contains("unknown field"),
                "{path}"
            );
        }
        let mut header = serde_json::to_value(Header::default()).unwrap();
        header["unexpected"] = 1.into();
        assert!(serde_json::from_value::<Header>(header).is_err());
    }

    #[cfg(feature = "prost")]
    #[test]
    fn standalone_prost_state_entrypoints_check_encoded_size_before_merge() {
        use prost::Message;
        use ratchetx2::proto::MAX_STATE_BYTES;
        fn check<M: Message + Default>(bytes: &[u8], accepted: bool) {
            assert_eq!(M::decode(bytes).is_ok(), accepted);
            let mut framed = Vec::new();
            prost::encode_length_delimiter(bytes.len(), &mut framed).unwrap();
            framed.extend_from_slice(bytes);
            assert_eq!(
                M::decode_length_delimited(framed.as_slice()).is_ok(),
                accepted
            );
        }
        for n in [MAX_STATE_BYTES, MAX_STATE_BYTES + 1] {
            // Valid unknown field, so only the encoded-byte budget limits it.
            let mut bytes = vec![0x7a];
            prost::encode_length_delimiter(n - 4, &mut bytes).unwrap();
            bytes.resize(n, 42);
            check::<crate::proto::Party>(&bytes, n == MAX_STATE_BYTES);
            check::<ratchetx2::proto::Ratchet>(&bytes, n == MAX_STATE_BYTES);
        }
    }

    #[test]
    fn zeroize_on_drop_and_debug_never_leaks_secrets() {
        fn assert_zeroize_on_drop<T: ZeroizeOnDrop>() {}
        assert_zeroize_on_drop::<Party>();
        #[cfg(feature = "prost")]
        {
            assert_zeroize_on_drop::<crate::proto::Party>();
            assert_zeroize_on_drop::<crate::proto::SkippedChain>();
            assert_zeroize_on_drop::<crate::proto::MessageKey>();
        }

        let rk_0 = [0xA1u8; 32];
        let ck_a1 = [0xB2u8; 32];
        let hk_a1 = [0xC3u8; 32];
        let nhk_b1 = [0xD4u8; 32];
        let dk_a1 = KemSeed::from_bytes([0xE5u8; 64]);
        let ek_a1 = dk_a1.encapsulation_key();
        let ad = test_ad();

        let mut alice = Party::init_initiator(
            rk_0.into(),
            ck_a1.into(),
            hk_a1.into(),
            nhk_b1.into(),
            dk_a1,
            ad,
        )
        .unwrap();
        let mut bob = Party::init_responder(
            rk_0.into(),
            ck_a1.into(),
            hk_a1.into(),
            nhk_b1.into(),
            &ek_a1,
            ad,
        )
        .unwrap();
        let _m0 = alice.encrypt(b"skip-me").unwrap();
        let m1 = alice.encrypt(b"deliver-me").unwrap();
        assert_eq!(bob.decrypt(&m1).unwrap(), b"deliver-me");

        let outputs = vec![
            format!("{alice:?}"),
            format!("{bob:?}"),
            #[cfg(feature = "prost")]
            format!("{:?}", crate::proto::Party::from(&alice)),
            #[cfg(feature = "prost")]
            format!("{:?}", crate::proto::Party::from(&bob)),
        ];
        for text in outputs {
            for needle in ["161, 161", "178, 178", "195, 195", "212, 212", "229, 229"] {
                assert!(!text.contains(needle), "secret leaked in Debug: {text}");
            }
        }
    }

    #[test]
    fn multi_turn_and_header_size_under_8kib() {
        let (mut alice, mut bob) = session();
        assert_eq!(alice.associated_data().len(), 128);
        assert_eq!(alice.associated_data(), bob.associated_data());
        assert!(alice.ratchet().is_paired_with(bob.ratchet()));

        // Invalid peer_ek rejected cleanly by init_responder.
        let rk = [1u8; 32];
        assert_eq!(
            Party::init_responder(
                rk.into(),
                rk.into(),
                rk.into(),
                rk.into(),
                [0xFFu8; KEM_EK_LENGTH],
                test_ad()
            )
            .unwrap_err()
            .kind(),
            ErrorKind::InvalidPublicKey
        );

        // Turn 1: Alice sends 3 messages (header carries ek_A1 only, ~1.7 KB << 8 KiB).
        for i in 0..3 {
            let text = format!("alice-turn1-{i}");
            let msg = alice.encrypt(text.as_bytes()).unwrap();
            assert!(
                msg.header.len() < 2048,
                "Turn 1 header unexpectedly large: {} bytes",
                msg.header.len()
            );
            assert_eq!(bob.decrypt(&msg).unwrap(), text.as_bytes());
        }
        assert!(alice.ratchet().is_paired_with(bob.ratchet()));

        // 10 alternating turns (Turn 2..=11): every encrypted header carries ct[1568] + ek[1568]
        // (~3.3 KB), comfortably inside MAX_HEADER_SIZE = 8 KiB!
        for turn in 0..10 {
            let (sender, receiver) = if turn % 2 == 0 {
                (&mut bob, &mut alice)
            } else {
                (&mut alice, &mut bob)
            };
            for j in 0..3 {
                let text = format!("turn-{turn}-msg-{j}");
                let msg = sender.encrypt(text.as_bytes()).unwrap();
                assert!(
                    msg.header.len() < 4096 && msg.header.len() <= MAX_HEADER_SIZE,
                    "Turn >= 2 header size out of budget: {} bytes",
                    msg.header.len()
                );
                assert_eq!(receiver.decrypt(&msg).unwrap(), text.as_bytes());
            }
            assert!(sender.ratchet().is_paired_with(receiver.ratchet()));
        }

        // Oversized wire header (> MAX_HEADER_SIZE) is rejected immediately as InvalidHeader.
        let oversized = EncryptedMessage {
            header: Bytes::from(vec![0u8; MAX_HEADER_SIZE + 1]),
            content: Bytes::from(vec![0u8; 128]),
        };
        assert_eq!(
            alice.decrypt(&oversized).unwrap_err().kind(),
            ErrorKind::InvalidHeader
        );

        // Session AD mismatch fails decryption cleanly without mutating state.
        let rk_0 = [0x11u8; 32];
        let dk = KemSeed::generate();
        let ek = dk.encapsulation_key();
        let mut p1 = Party::init_initiator(
            rk_0.into(),
            [2; 32].into(),
            [3; 32].into(),
            [4; 32].into(),
            dk,
            b"AD-1",
        )
        .unwrap();
        let mut p2 = Party::init_responder(
            rk_0.into(),
            [2; 32].into(),
            [3; 32].into(),
            [4; 32].into(),
            &ek,
            b"AD-2",
        )
        .unwrap();
        let msg = p1.encrypt(b"secret").unwrap();
        let snap = snapshot(&p2);
        assert_eq!(
            p2.decrypt(&msg).unwrap_err().kind(),
            ErrorKind::Undecryptable
        );
        assert_eq!(snapshot(&p2), snap);
    }

    #[test]
    fn simultaneous_crossing_bursts_converge() {
        let (mut alice, mut bob) = session();

        // Turn 1: Alice sends a0, a1, a2; Bob receives a0 only and immediately replies Turn 2!
        let a0 = alice.encrypt(b"a0").unwrap();
        let a1 = alice.encrypt(b"a1").unwrap();
        let a2 = alice.encrypt(b"a2").unwrap();
        assert_eq!(bob.decrypt(&a0).unwrap(), b"a0");

        let b0 = bob.encrypt(b"b0").unwrap();
        let b1 = bob.encrypt(b"b1").unwrap();
        let b2 = bob.encrypt(b"b2").unwrap();

        // Before receiving Turn 2, Alice sends crossing Turn 1 burst a3, a4, a5!
        let a3 = alice.encrypt(b"a3").unwrap();
        let a4 = alice.encrypt(b"a4").unwrap();
        let a5 = alice.encrypt(b"a5").unwrap();

        // Bob decrypts Alice's crossing Turn 1 burst out of order!
        for (msg, expected) in [
            (&a3, &b"a3"[..]),
            (&a5, &b"a5"[..]),
            (&a1, &b"a1"[..]),
            (&a4, &b"a4"[..]),
            (&a2, &b"a2"[..]),
        ] {
            assert_eq!(bob.decrypt(msg).unwrap(), expected);
        }

        // Alice decrypts Bob's Turn 2 burst out of order!
        assert_eq!(alice.decrypt(&b2).unwrap(), b"b2");
        assert_eq!(alice.decrypt(&b0).unwrap(), b"b0");
        assert_eq!(alice.decrypt(&b1).unwrap(), b"b1");
        assert!(alice.ratchet().is_paired_with(bob.ratchet()));

        // Multi-turn sustained crossing bursts with delayed reverse-order delivery!
        let a6 = alice.encrypt(b"a6").unwrap();
        let a7 = alice.encrypt(b"a7").unwrap();
        let a8 = alice.encrypt(b"a8").unwrap();
        assert_eq!(bob.decrypt(&a6).unwrap(), b"a6");

        let b3 = bob.encrypt(b"b3").unwrap();
        let b4 = bob.encrypt(b"b4").unwrap();
        let b5 = bob.encrypt(b"b5").unwrap();

        let a9 = alice.encrypt(b"a9").unwrap(); // crossing Turn 3
        let a10 = alice.encrypt(b"a10").unwrap(); // crossing Turn 3

        assert_eq!(alice.decrypt(&b3).unwrap(), b"b3");
        let a11 = alice.encrypt(b"a11").unwrap(); // Turn 5
        let a12 = alice.encrypt(b"a12").unwrap();

        // Bob receives Turn 5 (a12, a11) BEFORE receiving Turn 3's a7..a10!
        assert_eq!(bob.decrypt(&a12).unwrap(), b"a12");
        assert_eq!(bob.decrypt(&a11).unwrap(), b"a11");
        for (msg, expected) in [
            (&a10, &b"a10"[..]),
            (&a8, &b"a8"[..]),
            (&a9, &b"a9"[..]),
            (&a7, &b"a7"[..]),
        ] {
            assert_eq!(bob.decrypt(msg).unwrap(), expected);
        }
        assert_eq!(alice.decrypt(&b5).unwrap(), b"b5");
        assert_eq!(alice.decrypt(&b4).unwrap(), b"b4");

        assert_eq!(alice.skipped_message_keys.len(), 0);
        assert_eq!(bob.skipped_message_keys.len(), 0);
        assert!(alice.ratchet().is_paired_with(bob.ratchet()));
    }

    #[test]
    fn out_of_order_duplicate_and_evicted_distinction() {
        let (mut alice, mut bob) = session();

        // Within-turn out-of-order and duplicate rejection.
        let sent: Vec<_> = ["m0", "m1", "m2"]
            .into_iter()
            .map(|c| alice.encrypt(c.as_bytes()).unwrap())
            .collect();
        assert_eq!(bob.decrypt(&sent[2]).unwrap(), b"m2");
        assert_eq!(bob.decrypt(&sent[0]).unwrap(), b"m0");
        assert_eq!(bob.decrypt(&sent[1]).unwrap(), b"m1");
        assert_eq!(bob.skipped_message_keys.chain_count(), 0);
        assert_eq!(
            bob.decrypt(&sent[0]).unwrap_err().kind(),
            ErrorKind::DuplicateMessage
        );
        let m3 = alice.encrypt(b"m3").unwrap();
        assert_eq!(bob.decrypt(&m3).unwrap(), b"m3");

        // Eviction vs duplicate distinction on fresh session.
        let (mut alice, mut bob) = session();
        let evicted_0 = alice.encrypt(b"evicted-0").unwrap();
        let mut remaining = Vec::new();
        for i in 1..MAX_SKIP {
            remaining.push(alice.encrypt(format!("lost-{i}").as_bytes()).unwrap());
        }
        let pivot = alice.encrypt(b"pivot").unwrap();
        assert_eq!(bob.decrypt(&pivot).unwrap(), b"pivot");
        assert_eq!(bob.skipped_message_keys.len(), MAX_SKIP);

        // One more skipped message forces eviction of message 0.
        let delayed = alice.encrypt(b"delayed").unwrap();
        let after = alice.encrypt(b"after").unwrap();
        assert_eq!(bob.decrypt(&after).unwrap(), b"after");

        assert_eq!(
            bob.decrypt(&evicted_0).unwrap_err().kind(),
            ErrorKind::EvictedMessage
        );
        assert_eq!(
            bob.decrypt(&pivot).unwrap_err().kind(),
            ErrorKind::DuplicateMessage
        );
        assert_eq!(bob.decrypt(&delayed).unwrap(), b"delayed");
        assert_eq!(
            bob.decrypt(&delayed).unwrap_err().kind(),
            ErrorKind::DuplicateMessage
        );

        // Even after every remaining skipped key is consumed, evicted_0 STILL reports EvictedMessage!
        for msg in &remaining {
            bob.decrypt(msg).unwrap();
        }
        assert_eq!(bob.skipped_message_keys.len(), 0);
        assert_eq!(
            bob.decrypt(&evicted_0).unwrap_err().kind(),
            ErrorKind::EvictedMessage
        );
        assert_eq!(
            bob.decrypt(&pivot).unwrap_err().kind(),
            ErrorKind::DuplicateMessage
        );
    }

    #[test]
    fn skipped_keys_across_turns_and_expiry_after_max_skipped_chains() {
        let (mut alice, mut bob) = session();
        let delayed: Vec<_> = ["d0", "d1"]
            .into_iter()
            .map(|c| alice.encrypt(c.as_bytes()).unwrap())
            .collect();
        let m = alice.encrypt(b"m").unwrap();
        assert_eq!(bob.decrypt(&m).unwrap(), b"m");

        for _ in 1..MAX_SKIPPED_CHAINS {
            round_trip(&mut alice, &mut bob);
        }
        // Alice's Turn 1 is still within MAX_SKIPPED_CHAINS: d0 decrypts, and replaying d0
        // while d1 remains skipped reports DuplicateMessage!
        assert_eq!(bob.decrypt(&delayed[0]).unwrap(), b"d0");
        assert_eq!(
            bob.decrypt(&delayed[0]).unwrap_err().kind(),
            ErrorKind::DuplicateMessage
        );

        // One more turn ages Turn 1 out of MAX_SKIPPED_CHAINS -> d1 is now Undecryptable.
        round_trip(&mut alice, &mut bob);
        assert_eq!(
            bob.decrypt(&delayed[1]).unwrap_err().kind(),
            ErrorKind::Undecryptable
        );
        assert_eq!(bob.skipped_message_keys.len(), 0);
    }

    #[test]
    fn lost_first_header_of_turn_recovers_cleanly() {
        let (mut alice, mut bob) = session();
        let a0 = alice.encrypt(b"a0").unwrap();
        assert_eq!(bob.decrypt(&a0).unwrap(), b"a0");

        // Bob sends Turn 2: b0 is LOST FOREVER, b1 is delayed, b2 arrives first, b3 follows.
        let _b0_lost = bob.encrypt(b"b0-lost").unwrap();
        let b1_delayed = bob.encrypt(b"b1-delayed").unwrap();
        let b2 = bob.encrypt(b"b2").unwrap();
        let b3 = bob.encrypt(b"b3").unwrap();

        assert_eq!(alice.decrypt(&b2).unwrap(), b"b2");
        assert_eq!(alice.skipped_message_keys.len(), 2);
        assert_eq!(alice.decrypt(&b1_delayed).unwrap(), b"b1-delayed");
        assert_eq!(alice.decrypt(&b3).unwrap(), b"b3");
        assert_eq!(alice.skipped_message_keys.len(), 1); // only permanently lost b0
        assert!(alice.ratchet().is_paired_with(bob.ratchet()));

        // Alice replies Turn 3 and Bob decrypts cleanly.
        let a1 = alice.encrypt(b"a1-after-loss").unwrap();
        assert_eq!(bob.decrypt(&a1).unwrap(), b"a1-after-loss");
        assert!(alice.ratchet().is_paired_with(bob.ratchet()));
    }

    #[test]
    fn corrupted_kem_ct_and_tampered_message_leave_state_bit_for_bit_unchanged() {
        let (mut alice, mut bob) = session();
        let a0 = alice.encrypt(b"a0").unwrap();
        let a1_delayed = alice.encrypt(b"a1-delayed").unwrap();
        assert_eq!(bob.decrypt(&a0).unwrap(), b"a0");

        let b0 = bob.encrypt(b"b0").unwrap();
        let b1 = bob.encrypt(b"b1").unwrap();

        // Attack A: Corrupt 1 bit of `kem_ct` inside Turn 2 header (and recompute valid `epoch_id`),
        // re-encrypt header under Alice's `NHK_r`. ML-KEM implicit rejection yields a junk shared
        // secret; content AEAD MUST fail and leave Alice's state bit-for-bit untouched!
        let alice_nhk = alice.ratchet.next_header_key_receiver().unwrap();
        let corrupted_ct = reencrypt_header(&alice, alice_nhk, &b0, |h| {
            h.kem_ct.as_mut().unwrap()[0] ^= 0x80;
            let ct_arr: &[u8; KEM_CT_LENGTH] = h.kem_ct.as_deref().unwrap().try_into().unwrap();
            let ek_arr: &[u8; KEM_EK_LENGTH] = h.kem_ek.as_slice().try_into().unwrap();
            h.epoch_id = epoch_id(h.target_ek_id.as_ref().unwrap(), ct_arr, &ek_id(ek_arr));
        });
        let alice_before = snapshot(&alice);
        assert_eq!(
            alice.decrypt(&corrupted_ct).unwrap_err().kind(),
            ErrorKind::Undecryptable
        );
        assert_eq!(snapshot(&alice), alice_before);

        // Attack B: Tamper with body ciphertext on Turn 2 transition.
        let mut tampered_body = b0.clone();
        let mut body_bytes = tampered_body.content.to_vec();
        body_bytes[0] ^= 0xFF;
        tampered_body.content = Bytes::from(body_bytes);
        assert_eq!(
            alice.decrypt(&tampered_body).unwrap_err().kind(),
            ErrorKind::Undecryptable
        );
        assert_eq!(snapshot(&alice), alice_before);

        // Authentic b0 decrypts and commits cleanly!
        assert_eq!(alice.decrypt(&b0).unwrap(), b"b0");

        // Attack C: Mid-turn `kem_ct` tampering on b1 (same Turn 2 epoch) -> InvalidHeader!
        let alice_cur_hk = alice.ratchet.header_key_receiver().unwrap();
        let forged_mid_turn = reencrypt_header(&alice, alice_cur_hk, &b1, |h| {
            h.kem_ct.as_mut().unwrap()[7] ^= 0x01;
        });
        let alice_mid_snap = snapshot(&alice);
        assert_eq!(
            alice.decrypt(&forged_mid_turn).unwrap_err().kind(),
            ErrorKind::InvalidHeader
        );
        assert_eq!(snapshot(&alice), alice_mid_snap);
        assert_eq!(alice.decrypt(&b1).unwrap(), b"b1");

        // Attack D: Altered `previous_chain_length` on Turn 3 transition (even re-encrypted under
        // Bob's `NHK_r`) fails content AEAD (bound to encrypted header bytes) and leaves Bob's
        // state untouched so delayed Turn 1 message `a1_delayed` is NOT lost!
        let a2 = alice.encrypt(b"a2-turn3").unwrap();
        let bob_nhk = bob.ratchet.next_header_key_receiver().unwrap();
        let forged_prev_len = reencrypt_header(&bob, bob_nhk, &a2, |h| {
            assert_eq!(h.previous_chain_length, 2);
            h.previous_chain_length = 1;
        });
        let bob_before = snapshot(&bob);
        assert_eq!(
            bob.decrypt(&forged_prev_len).unwrap_err().kind(),
            ErrorKind::Undecryptable
        );
        assert_eq!(snapshot(&bob), bob_before);
        assert_eq!(bob.decrypt(&a2).unwrap(), b"a2-turn3");

        // Attack E: Re-encrypt skipped message `a1_delayed`'s header with a fresh nonce -> fails
        // content AEAD WITHOUT consuming its skipped key!
        let turn1_hk = bob
            .skipped_message_keys
            .chains()
            .next()
            .unwrap()
            .header_key();
        let reencrypted_skipped = reencrypt_header(&bob, turn1_hk, &a1_delayed, |_| {});
        let bob_skip_snap = snapshot(&bob);
        assert_eq!(
            bob.decrypt(&reencrypted_skipped).unwrap_err().kind(),
            ErrorKind::Undecryptable
        );
        assert_eq!(snapshot(&bob), bob_skip_snap);
        assert_eq!(bob.decrypt(&a1_delayed).unwrap(), b"a1-delayed");
        assert!(alice.ratchet().is_paired_with(bob.ratchet()));
    }

    #[test]
    fn counter_overflow_and_too_many_skipped_rejected_cleanly() {
        let (mut alice, mut bob) = session();
        let a0 = alice.encrypt(b"a0").unwrap();
        let hk = bob.ratchet.header_key_receiver().unwrap();

        // Header claiming u32::MAX -> CounterOverflow, state untouched.
        let overflow_msg = reencrypt_header(&bob, hk, &a0, |h| {
            h.message_number = u32::MAX;
        });
        let bob_snap = snapshot(&bob);
        assert_eq!(
            bob.decrypt(&overflow_msg).unwrap_err().kind(),
            ErrorKind::CounterOverflow
        );
        assert_eq!(snapshot(&bob), bob_snap);

        // Header claiming MAX_SKIP + 1 -> TooManySkipped, state untouched.
        let hk = bob.ratchet.header_key_receiver().unwrap();
        let too_far_msg = reencrypt_header(&bob, hk, &a0, |h| {
            h.message_number = MAX_SKIP + 1;
        });
        assert_eq!(
            bob.decrypt(&too_far_msg).unwrap_err().kind(),
            ErrorKind::TooManySkipped
        );
        assert_eq!(snapshot(&bob), bob_snap);

        // Authentic a0 still decrypts cleanly.
        assert_eq!(bob.decrypt(&a0).unwrap(), b"a0");
    }

    #[cfg(any(feature = "prost", feature = "serde"))]
    fn restored(party: &Party) -> Vec<Party> {
        let mut out = Vec::new();
        #[cfg(feature = "prost")]
        {
            let proto = crate::proto::Party::from(party);
            let encoded = proto.encode_to_vec();
            let decoded = crate::proto::Party::decode(encoded.as_slice()).unwrap();
            out.push(Party::try_from(&decoded).unwrap());
        }
        #[cfg(feature = "serde")]
        {
            let json = serde_json::to_string(party).unwrap();
            out.push(serde_json::from_str(&json).unwrap());
            let pc = postcard::to_allocvec(party).unwrap();
            out.push(postcard::from_bytes(&pc).unwrap());
        }
        out
    }

    #[test]
    #[cfg(any(feature = "prost", feature = "serde"))]
    fn persistence_roundtrips_with_skipped_and_evicted_carry_on() {
        let (mut alice, mut bob) = session();

        // Populate skipped keys AND current-chain evictions on Bob.
        let evicted_0 = alice.encrypt(b"evicted-0").unwrap();
        for i in 1..MAX_SKIP {
            alice.encrypt(format!("lost-{i}").as_bytes()).unwrap();
        }
        let pivot = alice.encrypt(b"pivot").unwrap();
        assert_eq!(bob.decrypt(&pivot).unwrap(), b"pivot");
        let delayed = alice.encrypt(b"delayed").unwrap();
        let after = alice.encrypt(b"after").unwrap();
        assert_eq!(bob.decrypt(&after).unwrap(), b"after");

        let reply = bob.encrypt(b"reply-turn2").unwrap();
        let alice_snap = snapshot(&alice);
        let bob_snap = snapshot(&bob);

        for (mut a, mut b) in restored(&alice).into_iter().zip(restored(&bob)) {
            assert_eq!(snapshot(&a), alice_snap);
            assert_eq!(snapshot(&b), bob_snap);
            assert_eq!(
                b.decrypt(&evicted_0).unwrap_err().kind(),
                ErrorKind::EvictedMessage
            );
            assert_eq!(b.decrypt(&delayed).unwrap(), b"delayed");
            assert_eq!(a.decrypt(&reply).unwrap(), b"reply-turn2");
            round_trip(&mut a, &mut b);
            assert!(a.ratchet().is_paired_with(b.ratchet()));
        }

        // Verify nested postcard tuple `(Party, u8)` roundtrips cleanly across tag values.
        #[cfg(feature = "serde")]
        for tag in [0u8, 1u8, 2u8, 0xFFu8] {
            let bytes = postcard::to_allocvec(&(&bob, tag)).unwrap();
            let (restored_bob, restored_tag): (Party, u8) = postcard::from_bytes(&bytes).unwrap();
            assert_eq!(restored_tag, tag);
            assert_eq!(snapshot(&restored_bob), bob_snap);
        }
    }

    #[test]
    #[cfg(any(feature = "prost", feature = "serde"))]
    fn rejects_malformed_persisted_party_states() {
        let (mut alice, mut bob) = session();
        let _m0 = alice.encrypt(b"m0").unwrap();
        let m1 = alice.encrypt(b"m1").unwrap();
        assert_eq!(bob.decrypt(&m1).unwrap(), b"m1");

        #[cfg(feature = "prost")]
        {
            // 1. Oversized associated_data (> MAX_ASSOCIATED_DATA_LEN).
            let mut bad = crate::proto::Party::from(&bob);
            bad.associated_data = vec![0u8; MAX_ASSOCIATED_DATA_LEN + 1];
            assert_eq!(
                Party::try_from(&bad).unwrap_err().kind(),
                ErrorKind::MalformedState
            );

            // 2. Non-empty skipped_chains when receiving_chain is None (Alice init).
            let mut bad = crate::proto::Party::from(&alice);
            bad.skipped_chains.push(crate::proto::SkippedChain {
                epoch_id: vec![1; 16],
                header_key: vec![2; 32],
                message_keys: vec![crate::proto::MessageKey {
                    message_number: 0,
                    key: vec![3; 32],
                }],
                age: 0,
                evicted: vec![],
                evicted_below: 0,
            });
            assert_eq!(
                Party::try_from(&bad).unwrap_err().kind(),
                ErrorKind::MalformedState
            );

            // 3. Exceeding MAX_SKIPPED_CHAINS (6 chains).
            let mut bad = crate::proto::Party::from(&bob);
            bad.skipped_chains.clear();
            for i in 0..=(MAX_SKIPPED_CHAINS as u8) {
                bad.skipped_chains.push(crate::proto::SkippedChain {
                    epoch_id: vec![i.wrapping_add(10); 16],
                    header_key: vec![i.wrapping_add(20); 32],
                    message_keys: vec![crate::proto::MessageKey {
                        message_number: 0,
                        key: vec![i; 32],
                    }],
                    age: u32::from(i),
                    evicted: vec![],
                    evicted_below: 0,
                });
            }
            assert_eq!(
                Party::try_from(&bad).unwrap_err().kind(),
                ErrorKind::MalformedState
            );

            // 4. Exceeding MAX_SKIP (1025 keys).
            let mut bad = crate::proto::Party::from(&bob);
            bad.skipped_chains[0].message_keys = (0..=MAX_SKIP)
                .map(|n| crate::proto::MessageKey {
                    message_number: n,
                    key: vec![1; 32],
                })
                .collect();
            assert_eq!(
                Party::try_from(&bad).unwrap_err().kind(),
                ErrorKind::MalformedState
            );

            // 5. Skipped message_number == u32::MAX.
            let mut bad = crate::proto::Party::from(&bob);
            bad.skipped_chains[0].message_keys[0].message_number = u32::MAX;
            assert_eq!(
                Party::try_from(&bad).unwrap_err().kind(),
                ErrorKind::MalformedState
            );

            // 6. Active-epoch skipped chain with mismatched header_key or age != 0.
            let mut bad = crate::proto::Party::from(&bob);
            bad.skipped_chains[0].header_key[0] ^= 0xFF;
            assert_eq!(
                Party::try_from(&bad).unwrap_err().kind(),
                ErrorKind::MalformedState
            );
            let mut bad = crate::proto::Party::from(&bob);
            bad.skipped_chains[0].age = 1;
            assert_eq!(
                Party::try_from(&bad).unwrap_err().kind(),
                ErrorKind::MalformedState
            );

            // 7. Evicted range >= current receiving_message_number.
            let mut bad = crate::proto::Party::from(&bob);
            bad.current_chain_evicted
                .push(crate::proto::EvictedRange { start: 2, end: 2 });
            assert_eq!(
                Party::try_from(&bad).unwrap_err().kind(),
                ErrorKind::MalformedState
            );

            // 8. Skipped key overlapping with its own chain's evicted set or current_chain_evicted.
            let mut bad = crate::proto::Party::from(&bob);
            bad.skipped_chains[0]
                .evicted
                .push(crate::proto::EvictedRange { start: 0, end: 0 });
            assert_eq!(
                Party::try_from(&bad).unwrap_err().kind(),
                ErrorKind::MalformedState
            );
            let mut bad = crate::proto::Party::from(&bob);
            bad.current_chain_evicted
                .push(crate::proto::EvictedRange { start: 0, end: 0 });
            assert_eq!(
                Party::try_from(&bad).unwrap_err().kind(),
                ErrorKind::MalformedState
            );
        }

        #[cfg(feature = "serde")]
        {
            let bob_json = serde_json::to_string(&bob).unwrap();

            // 1. Wrong wire version (v2 rejected cleanly — zero legacy shims!).
            let mut v: serde_json::Value = serde_json::from_str(&bob_json).unwrap();
            v["version"] = serde_json::json!(2);
            assert!(serde_json::from_value::<Party>(v).is_err());

            // 2. Unknown extension field rejected (deny_unknown_fields).
            let mut v: serde_json::Value = serde_json::from_str(&bob_json).unwrap();
            v["legacy_kem_ratchet"] = serde_json::Value::Null;
            assert!(serde_json::from_value::<Party>(v).is_err());

            // 3. Oversized associated_data (> MAX_ASSOCIATED_DATA_LEN) rejected before allocation.
            let mut v: serde_json::Value = serde_json::from_str(&bob_json).unwrap();
            v["associated_data"] = serde_json::json!(vec![0u8; MAX_ASSOCIATED_DATA_LEN + 1]);
            assert!(serde_json::from_value::<Party>(v).is_err());

            // 4. Duplicate skipped message number in JSON map rejected.
            let needle = r#""keys":{"0":"#;
            let idx = bob_json.find(needle).expect("expected skipped key 0");
            let key_end = bob_json[idx + needle.len()..]
                .find(']')
                .map(|rel| idx + needle.len() + rel + 1)
                .expect("expected end of key array");
            let entry = &bob_json[idx + r#""keys":{"#.len()..key_end];
            let dup_json = format!("{},{entry}{}", &bob_json[..key_end], &bob_json[key_end..]);
            assert!(serde_json::from_str::<Party>(&dup_json).is_err());
        }
    }

    #[test]
    fn direct_header_codec_matches_prost_header_byte_for_byte_and_rejects_oversized() {
        let cases = [
            RatchetHeader {
                target_ek_id: None,
                kem_ct: None,
                kem_ek: vec![0x11; KEM_EK_LENGTH],
                epoch_id: [0x22; EPOCH_ID_LENGTH],
                previous_chain_length: 0,
                message_number: 0,
            },
            RatchetHeader {
                target_ek_id: Some([0x33; EK_ID_LENGTH]),
                kem_ct: Some(vec![0x44; KEM_CT_LENGTH]),
                kem_ek: vec![0x55; KEM_EK_LENGTH],
                epoch_id: [0x66; EPOCH_ID_LENGTH],
                previous_chain_length: 17,
                message_number: 42,
            },
        ];

        for h in cases {
            let expected = crate::proto::Header {
                target_ek_id: h
                    .target_ek_id
                    .map_or_else(Bytes::new, |id| Bytes::copy_from_slice(&id)),
                kem_ct: h
                    .kem_ct
                    .as_deref()
                    .map_or_else(Bytes::new, Bytes::copy_from_slice),
                kem_ek: Bytes::copy_from_slice(&h.kem_ek),
                epoch_id: Bytes::copy_from_slice(&h.epoch_id),
                previous_chain_length: h.previous_chain_length,
                message_number: h.message_number,
            }
            .encode_to_vec();
            let direct = encode_header_bytes(&h);
            assert_eq!(direct.as_slice(), expected.as_slice());

            let decoded = decode_header_bytes(direct.as_slice()).unwrap();
            assert_eq!(decoded.target_ek_id, h.target_ek_id);
            assert_eq!(decoded.kem_ct, h.kem_ct);
            assert_eq!(decoded.kem_ek, h.kem_ek);
            assert_eq!(decoded.epoch_id, h.epoch_id);
            assert_eq!(decoded.previous_chain_length, h.previous_chain_length);
            assert_eq!(decoded.message_number, h.message_number);
        }

        // Unknown protobuf field is skipped cleanly while oversized `kem_ct` is rejected.
        let mut with_unknown = encode_header_bytes(&RatchetHeader {
            target_ek_id: None,
            kem_ct: None,
            kem_ek: vec![0x11; KEM_EK_LENGTH],
            epoch_id: [0x22; EPOCH_ID_LENGTH],
            previous_chain_length: 0,
            message_number: 1,
        })
        .to_vec();
        prost::encoding::uint32::encode(99, &7u32, &mut with_unknown);
        assert_eq!(
            decode_header_bytes(&with_unknown).unwrap().message_number,
            1
        );

        let oversized_ct = crate::proto::Header {
            kem_ct: Bytes::from(vec![0xAA; KEM_CT_LENGTH + 1]),
            kem_ek: Bytes::from(vec![0xBB; KEM_EK_LENGTH]),
            epoch_id: Bytes::from(vec![0xCC; EPOCH_ID_LENGTH]),
            ..Default::default()
        }
        .encode_to_vec();
        assert_eq!(
            decode_header_bytes(&oversized_ct).unwrap_err().kind(),
            ErrorKind::InvalidHeader
        );

        // Duplicate singular field resolves last-value-wins (matching Prost `Header::decode`):
        // an earlier oversized `epoch_id` overridden by a valid 16-byte `epoch_id` decodes cleanly.
        let mut dup_epoch = Vec::new();
        prost::encoding::bytes::encode(3, &vec![0x11; KEM_EK_LENGTH], &mut dup_epoch);
        prost::encoding::bytes::encode(4, &vec![0x99; EPOCH_ID_LENGTH + 1], &mut dup_epoch);
        prost::encoding::bytes::encode(4, &vec![0x22; EPOCH_ID_LENGTH], &mut dup_epoch);
        let prost_hdr = crate::proto::Header::decode(dup_epoch.as_slice()).unwrap();
        let direct_hdr = decode_header_bytes(&dup_epoch).unwrap();
        assert_eq!(direct_hdr.epoch_id.as_slice(), prost_hdr.epoch_id.as_ref());
        assert_eq!(direct_hdr.epoch_id, [0x22; EPOCH_ID_LENGTH]);
    }

    #[cfg(feature = "prost")]
    #[test]
    fn party_proto_repeated_merge_enforces_cumulative_256k_budget() {
        let mut half = crate::proto::Party::default();
        half.skipped_chains.push(crate::proto::SkippedChain {
            epoch_id: vec![0x11; EPOCH_ID_LENGTH],
            header_key: vec![0x22; KEY_LENGTH],
            message_keys: (0..4000)
                .map(|i| crate::proto::MessageKey {
                    message_number: i,
                    key: vec![0x33; KEY_LENGTH],
                })
                .collect(),
            age: 0,
            evicted: vec![],
            evicted_below: 0,
        });
        let chunk = half.encode_to_vec();
        assert!(chunk.len() > ratchetx2::proto::MAX_STATE_BYTES / 2);
        assert!(chunk.len() <= ratchetx2::proto::MAX_STATE_BYTES);

        let mut acc = crate::proto::Party::default();
        acc.merge(chunk.as_slice()).unwrap();
        assert!(acc.merge(chunk.as_slice()).is_err());

        let delimited = half.encode_length_delimited_to_vec();
        let mut acc2 = crate::proto::Party::default();
        acc2.merge_length_delimited(delimited.as_slice()).unwrap();
        assert!(acc2.merge_length_delimited(delimited.as_slice()).is_err());
    }
}
