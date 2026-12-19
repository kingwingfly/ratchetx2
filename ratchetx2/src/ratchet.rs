//! Pure `ML-KEM-1024` every-turn causal Double Ratchet.
//!
//! # Causal Root-Ratchet Invariant
//!
//! A party advances its root key `RK` **at most once**, on its **first send after receiving a new
//! peer encapsulation key distinct from recent peer turns** (`pending_kem_step == true`). Consecutive messages sent before
//! a newer peer turn arrives **never** advance `RK` — they advance only the symmetric sending
//! chain key `CK_send` and repeat the turn's cached `(target_ek_id, kem_ct, kem_ek, epoch_id)` in
//! the header.
//!
//! Because neither side can advance `RK` twice without hearing from the other, the root-key
//! sequence `RK_0 -> RK_1 -> RK_2 -> ...` is strictly linear under arbitrary crossing bursts and
//! out-of-order delivery.
//!
//! # Transactional Receive & ML-KEM Implicit Rejection
//!
//! FIPS 203 `ML-KEM-1024::Decaps` never returns an error on a corrupted ciphertext — it outputs a
//! pseudorandom shared secret. Callers therefore execute [`Ratchet::prepare_receive_current`] or
//! [`Ratchet::prepare_receive_next`] (which operate on a provisional clone without touching
//! `self`), verify message content AEAD with [`PendingReceive::message_key`], and call
//! [`PendingReceive::commit`] **strictly after** AEAD succeeds. Dropping [`PendingReceive`] leaves
//! the live [`Ratchet`] untouched and zeroizes all provisional secrets.

use core::fmt;
use std::collections::VecDeque;

use subtle::{Choice, ConstantTimeEq};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

#[cfg(any(feature = "serde", feature = "prost"))]
use crate::error::MalformedState;
use crate::{
    error::{CryptoError, RatchetError},
    key::{
        ChainKey, Digest512, EkId, EpochId, HeaderKey, KEM_CT_LENGTH, KEM_EK_LENGTH,
        KemEncapsulationKey, KemSeed, MessageKey, RootKey, chain_step_kdf, encapsulate_ek_bytes,
        epoch_id, initial_epoch_id, root_step_kdf, sha512_digest,
    },
};

/// Maximum number of local `(ek_id -> dk_seed)` receiving entries retained at once.
///
/// Older entries are zeroized and dropped once a newer peer turn commits against a newer
/// `local_ek_id` (and capped strictly at `MAX_RETAINED_DK_SEEDS`).
pub const MAX_RETAINED_DK_SEEDS: usize = 4;

/// Largest number of skipped message keys a single receive may derive.
pub const MAX_SKIP: u32 = 1024;
/// Number of recently accepted peer turn keys retained across restarts.
pub const MAX_RECENT_PEER_EK_IDS: usize = 32;

/// Per-receive budget for skipped keys across both the previous and current chain.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SkipLimit(u32);

impl SkipLimit {
    /// The maximum supported skip budget.
    pub const MAX: Self = Self(MAX_SKIP);
}

impl TryFrom<u32> for SkipLimit {
    type Error = RatchetError;
    fn try_from(value: u32) -> Result<Self, Self::Error> {
        if value > MAX_SKIP {
            return Err(RatchetError::TooManySkipped);
        }
        Ok(Self(value))
    }
}

/// Plaintext ratchet header fields carried inside an encrypted message header (`party.v3.Header`).
#[derive(Clone, PartialEq, Eq)]
pub struct RatchetHeader {
    /// 16-byte ID of the peer's receiving encapsulation key targeted by `kem_ct` (`None` on Turn 1).
    pub target_ek_id: Option<EkId>,
    /// 1,568-byte `ML-KEM-1024` ciphertext encapsulated to `target_ek_id` (`None` on Turn 1).
    pub kem_ct: Option<Vec<u8>>,
    /// 1,568-byte `ML-KEM-1024` encapsulation key of the sender's current receiving keypair.
    pub kem_ek: Vec<u8>,
    /// 16-byte deterministic identifier of the sender's current turn epoch.
    pub epoch_id: EpochId,
    /// Number of messages sent in the sender's previous sending turn (`0` on Turns 1 and 2).
    pub previous_chain_length: u32,
    /// Zero-based index of this message within the sender's current sending turn (`< u32::MAX`).
    pub message_number: u32,
}

impl Zeroize for RatchetHeader {
    fn zeroize(&mut self) {
        self.target_ek_id.zeroize();
        if let Some(ct) = self.kem_ct.as_mut() {
            ct.zeroize();
        }
        self.kem_ct = None;
        self.kem_ek.zeroize();
        self.epoch_id.zeroize();
        self.previous_chain_length.zeroize();
        self.message_number.zeroize();
    }
}

impl Drop for RatchetHeader {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl ZeroizeOnDrop for RatchetHeader {}

impl fmt::Debug for RatchetHeader {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RatchetHeader")
            .field("target_ek_id", &self.target_ek_id)
            .field("kem_ct_len", &self.kem_ct.as_ref().map(Vec::len))
            .field("kem_ek_len", &self.kem_ek.len())
            .field("epoch_id", &self.epoch_id)
            .field("previous_chain_length", &self.previous_chain_length)
            .field("message_number", &self.message_number)
            .finish()
    }
}

impl RatchetHeader {
    /// Validate header structure, `u32::MAX` counter bound, FIPS 203 `kem_ek` encoding, and
    /// deterministic `epoch_id` binding, returning the sender's 16-byte `ek_id`.
    pub fn validate(&self) -> Result<EkId, RatchetError> {
        if self.message_number == u32::MAX {
            return Err(RatchetError::CounterOverflow);
        }
        let sender_ek_id = KemEncapsulationKey::validate_and_id(&self.kem_ek)
            .map_err(|_| RatchetError::InvalidHeader)?;
        match (self.target_ek_id, self.kem_ct.as_deref()) {
            (None, None) => {
                if self.previous_chain_length != 0 {
                    return Err(RatchetError::InvalidHeader);
                }
                let expected = initial_epoch_id(&sender_ek_id);
                if !bool::from(self.epoch_id.ct_eq(&expected)) {
                    return Err(RatchetError::InvalidHeader);
                }
            }
            (Some(tid), Some(ct)) => {
                let ct_arr: &[u8; KEM_CT_LENGTH] =
                    ct.try_into().map_err(|_| RatchetError::InvalidHeader)?;
                let expected = epoch_id(&tid, ct_arr, &sender_ek_id);
                if !bool::from(self.epoch_id.ct_eq(&expected)) {
                    return Err(RatchetError::InvalidHeader);
                }
            }
            _ => return Err(RatchetError::InvalidHeader),
        }
        Ok(sender_ek_id)
    }

    /// Validate a delayed/skipped message header against the skipped chain's `expected_epoch_id`.
    pub fn validate_for_skipped(&self, expected_epoch_id: &EpochId) -> Result<EkId, RatchetError> {
        let sender_ek_id = self.validate()?;
        if !bool::from(self.epoch_id.ct_eq(expected_epoch_id)) {
            return Err(RatchetError::InvalidHeader);
        }
        Ok(sender_ek_id)
    }
}

/// Message keys skipped on a single receiving epoch while advancing to a later message.
pub struct SkippedChainKeys {
    epoch_id: EpochId,
    header_key: HeaderKey,
    keys: Vec<(u32, MessageKey)>,
}

impl Zeroize for SkippedChainKeys {
    fn zeroize(&mut self) {
        self.epoch_id.zeroize();
        self.header_key.zeroize();
        for (num, key) in &mut self.keys {
            num.zeroize();
            key.zeroize();
        }
        self.keys.clear();
    }
}

impl ZeroizeOnDrop for SkippedChainKeys {}

impl fmt::Debug for SkippedChainKeys {
    /// Shows metadata only, never header or message keys.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SkippedChainKeys")
            .field("epoch_id", &self.epoch_id)
            .field("count", &self.keys.len())
            .finish_non_exhaustive()
    }
}

impl SkippedChainKeys {
    /// The 16-byte epoch identifier for these skipped message keys.
    #[must_use]
    pub fn epoch_id(&self) -> EpochId {
        self.epoch_id
    }

    /// The 32-byte header key associated with this skipped epoch.
    #[must_use]
    pub fn header_key(&self) -> &HeaderKey {
        &self.header_key
    }

    /// The skipped `(message_number, message_key)` entries in ascending message-number order.
    #[must_use]
    pub fn keys(&self) -> &[(u32, MessageKey)] {
        &self.keys
    }

    /// Number of skipped message keys in this batch.
    #[must_use]
    pub fn len(&self) -> usize {
        self.keys.len()
    }

    /// Whether this batch contains no skipped message keys.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.keys.is_empty()
    }

    /// Move the header key and skipped message keys into storage.
    #[must_use]
    pub fn into_parts(self) -> (EpochId, HeaderKey, Vec<(u32, MessageKey)>) {
        (self.epoch_id, self.header_key, self.keys)
    }
}

/// Output of a committed one-shot [`Ratchet::send`].
pub struct SendStep {
    header_key: HeaderKey,
    message_key: MessageKey,
    header: RatchetHeader,
    did_kem_step: bool,
}

impl Zeroize for SendStep {
    fn zeroize(&mut self) {
        self.header_key.zeroize();
        self.message_key.zeroize();
        self.header.zeroize();
        self.did_kem_step.zeroize();
    }
}

impl Drop for SendStep {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl ZeroizeOnDrop for SendStep {}

impl fmt::Debug for SendStep {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SendStep")
            .field("header", &self.header)
            .field("did_kem_step", &self.did_kem_step)
            .finish_non_exhaustive()
    }
}

impl SendStep {
    /// 32-byte header key to encrypt [`Self::header`].
    #[must_use]
    pub fn header_key(&self) -> &HeaderKey {
        &self.header_key
    }

    /// 32-byte message key to encrypt the message payload.
    #[must_use]
    pub fn message_key(&self) -> &MessageKey {
        &self.message_key
    }

    /// Plaintext [`RatchetHeader`] for this message.
    #[must_use]
    pub fn header(&self) -> &RatchetHeader {
        &self.header
    }

    /// Whether this send performed a causal `ML-KEM-1024` root-ratchet step.
    #[must_use]
    pub fn did_kem_step(&self) -> bool {
        self.did_kem_step
    }
}

/// Staged mutation for [`PendingSend`], avoiding a full [`Ratchet`] snapshot on steady-state
/// symmetric sends while remaining strictly transactional on drop.
enum PendingSendChange {
    SymmetricStep {
        next_chain_key: ChainKey,
        next_message_number: u32,
        /// Populated only when `SendingChain::cached_kem_ek` was previously `None`.
        new_cached_kem_ek: Option<Zeroizing<Vec<u8>>>,
    },
    FullTransition(Box<Ratchet>),
}

impl ZeroizeOnDrop for PendingSendChange {}

/// Provisional outbound step returned by [`Ratchet::prepare_send`].
///
/// Encrypt the header with [`Self::header_key`] and content with [`Self::message_key`], then call
/// [`Self::commit`] strictly after AEAD succeeds. Dropping without committing leaves the live
/// [`Ratchet`] unchanged and zeroizes all staged key material.
///
/// ```compile_fail,E0499
/// use ratchetx2::Ratchet;
/// fn overlap(r: &mut Ratchet) {
///     let first = r.prepare_send().unwrap();
///     let second = r.prepare_send().unwrap();
///     first.commit();
///     second.commit();
/// }
/// ```
#[must_use]
pub struct PendingSend<'a> {
    ratchet: &'a mut Ratchet,
    change: PendingSendChange,
    step: SendStep,
}

impl ZeroizeOnDrop for PendingSend<'_> {}

impl fmt::Debug for PendingSend<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PendingSend")
            .field("step", &self.step)
            .finish_non_exhaustive()
    }
}

impl PendingSend<'_> {
    /// Key for encrypting the staged header.
    #[must_use]
    pub fn header_key(&self) -> &HeaderKey {
        self.step.header_key()
    }
    /// Key for encrypting the message content.
    #[must_use]
    pub fn message_key(&self) -> &MessageKey {
        self.step.message_key()
    }
    /// Plaintext header for this message.
    #[must_use]
    pub fn header(&self) -> &RatchetHeader {
        self.step.header()
    }
    /// Whether this send advances the root key.
    #[must_use]
    pub fn did_kem_step(&self) -> bool {
        self.step.did_kem_step()
    }

    /// Install the staged state in its originating ratchet.
    pub fn commit(self) {
        self.finish();
    }

    fn finish(self) -> SendStep {
        match self.change {
            PendingSendChange::SymmetricStep {
                next_chain_key,
                next_message_number,
                new_cached_kem_ek,
            } => {
                let sc = self
                    .ratchet
                    .sending_chain
                    .as_mut()
                    .expect("sending chain checked Some");
                sc.chain_key.zeroize();
                sc.chain_key = next_chain_key;
                sc.message_number = next_message_number;
                if let Some(mut ek) = new_cached_kem_ek {
                    sc.cached_kem_ek = Some(core::mem::take(&mut *ek));
                }
            }
            PendingSendChange::FullTransition(next_state) => {
                *self.ratchet = *next_state;
            }
        }
        self.step
    }
}

/// Skipped message keys produced upon committing a [`PendingReceive`].
pub struct ReceiveCommit {
    /// Keys skipped at the tail of the previous receiving epoch (if a turn transition occurred).
    pub skipped_previous: Option<SkippedChainKeys>,
    /// Keys skipped on the active receiving epoch before the received message.
    pub skipped_current: Option<SkippedChainKeys>,
    /// Whether this receive transitioned to a new peer turn (`RK` advanced).
    pub stepped_turn: bool,
}

impl Zeroize for ReceiveCommit {
    fn zeroize(&mut self) {
        if let Some(prev) = self.skipped_previous.as_mut() {
            prev.zeroize();
        }
        self.skipped_previous = None;
        if let Some(cur) = self.skipped_current.as_mut() {
            cur.zeroize();
        }
        self.skipped_current = None;
        self.stepped_turn.zeroize();
    }
}

impl Drop for ReceiveCommit {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl ZeroizeOnDrop for ReceiveCommit {}

impl ReceiveCommit {
    /// Consume this commit result and return `(skipped_previous, skipped_current)` without cloning.
    pub fn into_skipped(mut self) -> (Option<SkippedChainKeys>, Option<SkippedChainKeys>) {
        (self.skipped_previous.take(), self.skipped_current.take())
    }
}

impl fmt::Debug for ReceiveCommit {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ReceiveCommit")
            .field("skipped_previous", &self.skipped_previous)
            .field("skipped_current", &self.skipped_current)
            .field("stepped_turn", &self.stepped_turn)
            .finish()
    }
}

/// Staged mutation for [`PendingReceive`], avoiding a full [`Ratchet`] snapshot on steady-state
/// current-chain receives while remaining strictly transactional on drop.
enum PendingReceiveChange {
    CurrentChainStep {
        next_chain_key: ChainKey,
        next_message_number: u32,
    },
    FullTransition(Box<Ratchet>),
}

impl ZeroizeOnDrop for PendingReceiveChange {}

/// Provisional inbound step returned by [`Ratchet::prepare_receive_current`] or
/// [`Ratchet::prepare_receive_next`].
///
/// **ML-KEM Implicit Rejection Safety**: Callers MUST authenticate the message content AEAD using
/// [`Self::message_key`] BEFORE calling [`Self::commit`]. Dropping a [`PendingReceive`] without
/// committing leaves the live [`Ratchet`] completely untouched and zeroizes all provisional keys.
///
/// ```compile_fail,E0499
/// use ratchetx2::{Ratchet, RatchetHeader, SkipLimit};
/// fn overlap(r: &mut Ratchet, h: &RatchetHeader) {
///     let receiving = r.prepare_receive_current(h, SkipLimit::MAX).unwrap();
///     let sending = r.prepare_send().unwrap();
///     receiving.commit();
///     sending.commit();
/// }
/// ```
///
/// ```compile_fail,E0499
/// use ratchetx2::{Ratchet, RatchetHeader, SkipLimit};
/// fn overlap(r: &mut Ratchet, h: &RatchetHeader) {
///     let next = r.prepare_receive_next(h, SkipLimit::MAX).unwrap();
///     let current = r.prepare_receive_current(h, SkipLimit::MAX).unwrap();
///     next.commit();
///     current.commit();
/// }
/// ```
#[must_use]
pub struct PendingReceive<'a> {
    ratchet: &'a mut Ratchet,
    message_key: MessageKey,
    skipped_previous: Option<SkippedChainKeys>,
    skipped_current: Option<SkippedChainKeys>,
    stepped_turn: bool,
    change: PendingReceiveChange,
}

impl ZeroizeOnDrop for PendingReceive<'_> {}

impl fmt::Debug for PendingReceive<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PendingReceive")
            .field("skipped_previous", &self.skipped_previous)
            .field("skipped_current", &self.skipped_current)
            .field("stepped_turn", &self.stepped_turn)
            .finish_non_exhaustive()
    }
}

impl PendingReceive<'_> {
    /// 32-byte provisional message key for authenticating and decrypting message content.
    #[must_use]
    pub fn message_key(&self) -> &MessageKey {
        &self.message_key
    }

    /// Skipped keys from the previous receiving epoch, if any.
    #[must_use]
    pub fn skipped_previous(&self) -> Option<&SkippedChainKeys> {
        self.skipped_previous.as_ref()
    }

    /// Skipped keys from the active receiving epoch, if any.
    #[must_use]
    pub fn skipped_current(&self) -> Option<&SkippedChainKeys> {
        self.skipped_current.as_ref()
    }

    /// Whether this receive transitions to a new peer turn (`RK` advances on commit).
    #[must_use]
    pub fn stepped_turn(&self) -> bool {
        self.stepped_turn
    }

    /// Commit to the originating ratchet and return the skipped message keys for storage.
    pub fn commit(self) -> ReceiveCommit {
        match self.change {
            PendingReceiveChange::CurrentChainStep {
                next_chain_key,
                next_message_number,
            } => {
                let rc = self
                    .ratchet
                    .receiving_chain
                    .as_mut()
                    .expect("receiving chain checked Some");
                rc.chain_key.zeroize();
                rc.chain_key = next_chain_key;
                rc.message_number = next_message_number;
            }
            PendingReceiveChange::FullTransition(next_state) => {
                *self.ratchet = *next_state;
            }
        }
        ReceiveCommit {
            skipped_previous: self.skipped_previous,
            skipped_current: self.skipped_current,
            stepped_turn: self.stepped_turn,
        }
    }
}

/// Retained local `ML-KEM-1024` receiving seed indexed by its 16-byte `ek_id`.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "serde", serde(deny_unknown_fields))]
struct RetainedDkSeed {
    id: EkId,
    seed: KemSeed,
}

impl PartialEq for RetainedDkSeed {
    fn eq(&self, other: &Self) -> bool {
        bool::from(self.id.ct_eq(&other.id) & self.seed.ct_eq(&other.seed))
    }
}

impl Eq for RetainedDkSeed {}

impl fmt::Debug for RetainedDkSeed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RetainedDkSeed")
            .field("id", &self.id)
            .finish_non_exhaustive()
    }
}

/// Peer's current `ML-KEM-1024` encapsulation key queued for our next causal root step.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "serde", serde(deny_unknown_fields))]
struct PeerEk {
    id: EkId,
    #[cfg_attr(
        feature = "serde",
        serde(
            serialize_with = "crate::key::serde_helpers::serialize_bytes_slice",
            deserialize_with = "crate::key::serde_helpers::deserialize_bounded_bytes::<_, KEM_EK_LENGTH>"
        )
    )]
    ek: Vec<u8>,
}

impl PartialEq for PeerEk {
    fn eq(&self, other: &Self) -> bool {
        bool::from(self.id.ct_eq(&other.id) & self.ek.as_slice().ct_eq(other.ek.as_slice()))
    }
}

impl Eq for PeerEk {}

impl fmt::Debug for PeerEk {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PeerEk")
            .field("id", &self.id)
            .field("len", &self.ek.len())
            .finish()
    }
}

/// Active sending turn state and its cached repeatable header fields.
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "serde", serde(deny_unknown_fields))]
struct SendingChain {
    chain_key: ChainKey,
    header_key: HeaderKey,
    message_number: u32,
    previous_chain_length: u32,
    epoch_id: EpochId,
    target_ek_id: Option<EkId>,
    #[cfg_attr(
        feature = "serde",
        serde(
            serialize_with = "crate::key::serde_helpers::serialize_opt_bytes",
            deserialize_with = "crate::key::serde_helpers::deserialize_opt_bounded_bytes::<_, KEM_CT_LENGTH>"
        )
    )]
    kem_ct: Option<Vec<u8>>,
    kem_ek_id: EkId,
    /// Transient in-memory cache of the expanded 1,568-byte `kem_ek` so repeated sends in the
    /// same turn do not re-expand from seed. Ignored in `PartialEq` and skipped in serialization.
    #[cfg_attr(feature = "serde", serde(skip))]
    cached_kem_ek: Option<Vec<u8>>,
}

impl Zeroize for SendingChain {
    fn zeroize(&mut self) {
        self.chain_key.zeroize();
        self.header_key.zeroize();
        self.message_number.zeroize();
        self.previous_chain_length.zeroize();
        self.epoch_id.zeroize();
        self.target_ek_id.zeroize();
        if let Some(ct) = self.kem_ct.as_mut() {
            ct.zeroize();
        }
        self.kem_ct = None;
        self.kem_ek_id.zeroize();
        if let Some(ek) = self.cached_kem_ek.as_mut() {
            ek.zeroize();
        }
        self.cached_kem_ek = None;
    }
}

impl Drop for SendingChain {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl ZeroizeOnDrop for SendingChain {}

impl PartialEq for SendingChain {
    fn eq(&self, other: &Self) -> bool {
        let ct_eq = match (&self.kem_ct, &other.kem_ct) {
            (Some(a), Some(b)) => a.as_slice().ct_eq(b.as_slice()),
            (None, None) => Choice::from(1),
            _ => Choice::from(0),
        };
        let target_eq = match (&self.target_ek_id, &other.target_ek_id) {
            (Some(a), Some(b)) => a.ct_eq(b),
            (None, None) => Choice::from(1),
            _ => Choice::from(0),
        };
        bool::from(
            self.chain_key.ct_eq(&other.chain_key)
                & self.header_key.ct_eq(&other.header_key)
                & self.epoch_id.ct_eq(&other.epoch_id)
                & self.kem_ek_id.ct_eq(&other.kem_ek_id)
                & target_eq
                & ct_eq,
        ) && self.message_number == other.message_number
            && self.previous_chain_length == other.previous_chain_length
    }
}

impl Eq for SendingChain {}

impl fmt::Debug for SendingChain {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SendingChain")
            .field("message_number", &self.message_number)
            .field("previous_chain_length", &self.previous_chain_length)
            .field("epoch_id", &self.epoch_id)
            .finish_non_exhaustive()
    }
}

/// Active receiving turn state and its pinned epoch metadata.
#[derive(Zeroize, ZeroizeOnDrop)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "serde", serde(deny_unknown_fields))]
struct ReceivingChain {
    chain_key: ChainKey,
    header_key: HeaderKey,
    message_number: u32,
    previous_chain_length: u32,
    epoch_id: EpochId,
    target_ek_id: Option<EkId>,
    sender_ek_id: EkId,
    sender_ek_digest: Digest512,
    ct_digest: Option<Digest512>,
}

impl PartialEq for ReceivingChain {
    fn eq(&self, other: &Self) -> bool {
        let target_eq = match (&self.target_ek_id, &other.target_ek_id) {
            (Some(a), Some(b)) => a.ct_eq(b),
            (None, None) => Choice::from(1),
            _ => Choice::from(0),
        };
        let ct_eq = match (&self.ct_digest, &other.ct_digest) {
            (Some(a), Some(b)) => a.ct_eq(b),
            (None, None) => Choice::from(1),
            _ => Choice::from(0),
        };
        bool::from(
            self.chain_key.ct_eq(&other.chain_key)
                & self.header_key.ct_eq(&other.header_key)
                & self.epoch_id.ct_eq(&other.epoch_id)
                & self.sender_ek_id.ct_eq(&other.sender_ek_id)
                & self.sender_ek_digest.ct_eq(&other.sender_ek_digest)
                & target_eq
                & ct_eq,
        ) && self.message_number == other.message_number
            && self.previous_chain_length == other.previous_chain_length
    }
}

impl Eq for ReceivingChain {}

impl fmt::Debug for ReceivingChain {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ReceivingChain")
            .field("message_number", &self.message_number)
            .field("previous_chain_length", &self.previous_chain_length)
            .field("epoch_id", &self.epoch_id)
            .finish_non_exhaustive()
    }
}

impl ReceivingChain {
    /// Step the symmetric receiving chain once, updating `chain_key` and returning `MessageKey`.
    fn step(&mut self) -> MessageKey {
        let (mk, ck_next) = chain_step_kdf(&self.chain_key);
        self.chain_key.zeroize();
        self.chain_key = ck_next;
        mk
    }

    /// Collect skipped keys for `[self.message_number .. target_msg_num)`, updating `chain_key`
    /// and `message_number`.
    fn skip_to(&mut self, target_msg_num: u32) -> Option<SkippedChainKeys> {
        if self.message_number >= target_msg_num {
            return None;
        }
        let count = (target_msg_num - self.message_number) as usize;
        let mut keys = Vec::with_capacity(count);
        for num in self.message_number..target_msg_num {
            let mk = self.step();
            keys.push((num, mk));
        }
        self.message_number = target_msg_num;
        Some(SkippedChainKeys {
            epoch_id: self.epoch_id,
            header_key: (*self.header_key.as_bytes()).into(),
            keys,
        })
    }
}

/// Causal turn-token phase making invalid `(pending_kem_step, nhk_send, nhk_recv, peer_ek)`
/// combinations unrepresentable in memory.
#[derive(Zeroize, ZeroizeOnDrop)]
enum TurnPhase {
    /// `pending_kem_step == false`: waiting to receive the peer's next turn.
    /// Outbound messages only step `sending_chain` without advancing `RK`.
    AwaitPeerTurn { next_header_key_recv: HeaderKey },
    /// `pending_kem_step == true`: received a new `peer_ek`.
    /// Our very next send advances `RK` using `peer_ek` and encrypts headers with
    /// `next_header_key_send`.
    PendingKemStep {
        peer_ek: PeerEk,
        next_header_key_send: HeaderKey,
    },
}

impl PartialEq for TurnPhase {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (
                Self::AwaitPeerTurn {
                    next_header_key_recv: a,
                },
                Self::AwaitPeerTurn {
                    next_header_key_recv: b,
                },
            ) => bool::from(a.ct_eq(b)),
            (
                Self::PendingKemStep {
                    peer_ek: a_ek,
                    next_header_key_send: a_hk,
                },
                Self::PendingKemStep {
                    peer_ek: b_ek,
                    next_header_key_send: b_hk,
                },
            ) => a_ek == b_ek && bool::from(a_hk.ct_eq(b_hk)),
            _ => false,
        }
    }
}

impl Eq for TurnPhase {}

/// Pure `ML-KEM-1024` every-turn causal Double Ratchet.
///
/// Zeroized on drop; [`Debug`](fmt::Debug) never reveals keys or seeds; [`PartialEq`] performs
/// constant-time state comparison. Supports `serde` and `prost` persistence with full invariant
/// validation on deserialization.
pub struct Ratchet {
    recent_peer_ek_ids: VecDeque<EkId>,
    root_key: RootKey,
    sending_chain: Option<SendingChain>,
    receiving_chain: Option<ReceivingChain>,
    phase: TurnPhase,
    retained_dk_seeds: VecDeque<RetainedDkSeed>,
}

impl Zeroize for Ratchet {
    fn zeroize(&mut self) {
        self.recent_peer_ek_ids.clear();
        self.root_key.zeroize();
        if let Some(sc) = self.sending_chain.as_mut() {
            sc.zeroize();
        }
        self.sending_chain = None;
        if let Some(rc) = self.receiving_chain.as_mut() {
            rc.zeroize();
        }
        self.receiving_chain = None;
        self.phase.zeroize();
        for seed in &mut self.retained_dk_seeds {
            seed.zeroize();
        }
        self.retained_dk_seeds.clear();
    }
}

impl Drop for Ratchet {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl ZeroizeOnDrop for Ratchet {}

impl fmt::Debug for Ratchet {
    /// Shows metadata only, never keys or seeds.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Ratchet")
            .field("pending_kem_step", &self.pending_kem_step())
            .field("has_sending_chain", &self.sending_chain.is_some())
            .field("has_receiving_chain", &self.receiving_chain.is_some())
            .field("retained_dk_seeds", &self.retained_dk_seeds.len())
            .finish_non_exhaustive()
    }
}

impl PartialEq for Ratchet {
    /// Standard reflexive, constant-time equality between two ratchet states.
    ///
    /// To check whether Alice and Bob hold synchronized complementary states, use
    /// [`Ratchet::is_paired_with`].
    fn eq(&self, other: &Self) -> bool {
        bool::from(self.root_key.ct_eq(&other.root_key))
            && self.sending_chain == other.sending_chain
            && self.receiving_chain == other.receiving_chain
            && self.recent_peer_ek_ids == other.recent_peer_ek_ids
            && self.phase == other.phase
            && self.retained_dk_seeds == other.retained_dk_seeds
    }
}

impl Eq for Ratchet {}

impl Ratchet {
    // Construct an outbound KEM-step candidate without cloning the old `sending_chain`
    // (`kem_ct`, `cached_kem_ek`) or `phase.peer_ek` that are immediately replaced.
    fn snapshot_for_outbound_transition(
        &self,
        root_key: RootKey,
        new_seed: RetainedDkSeed,
        sending_chain: SendingChain,
        next_header_key_recv: HeaderKey,
    ) -> Self {
        let mut retained_dk_seeds = self.retained_dk_seeds.clone();
        while retained_dk_seeds.len() >= MAX_RETAINED_DK_SEEDS {
            retained_dk_seeds.pop_front();
        }
        retained_dk_seeds.push_back(new_seed);
        Self {
            root_key,
            sending_chain: Some(sending_chain),
            receiving_chain: self.receiving_chain.as_ref().map(|rc| ReceivingChain {
                chain_key: (*rc.chain_key.as_bytes()).into(),
                header_key: (*rc.header_key.as_bytes()).into(),
                message_number: rc.message_number,
                previous_chain_length: rc.previous_chain_length,
                epoch_id: rc.epoch_id,
                target_ek_id: rc.target_ek_id,
                sender_ek_id: rc.sender_ek_id,
                sender_ek_digest: rc.sender_ek_digest.clone(),
                ct_digest: rc.ct_digest.clone(),
            }),
            phase: TurnPhase::AwaitPeerTurn {
                next_header_key_recv,
            },
            retained_dk_seeds,
            recent_peer_ek_ids: self.recent_peer_ek_ids.clone(),
        }
    }

    // A staged transition owns its candidate, which is never exposed as a live ratchet.
    fn snapshot(&self) -> Self {
        Self {
            root_key: (*self.root_key.as_bytes()).into(),
            sending_chain: self.sending_chain.as_ref().map(|sc| SendingChain {
                chain_key: (*sc.chain_key.as_bytes()).into(),
                header_key: (*sc.header_key.as_bytes()).into(),
                message_number: sc.message_number,
                previous_chain_length: sc.previous_chain_length,
                epoch_id: sc.epoch_id,
                target_ek_id: sc.target_ek_id,
                kem_ct: sc.kem_ct.clone(),
                kem_ek_id: sc.kem_ek_id,
                cached_kem_ek: sc.cached_kem_ek.clone(),
            }),
            receiving_chain: self.receiving_chain.as_ref().map(|rc| ReceivingChain {
                chain_key: (*rc.chain_key.as_bytes()).into(),
                header_key: (*rc.header_key.as_bytes()).into(),
                message_number: rc.message_number,
                previous_chain_length: rc.previous_chain_length,
                epoch_id: rc.epoch_id,
                target_ek_id: rc.target_ek_id,
                sender_ek_id: rc.sender_ek_id,
                sender_ek_digest: rc.sender_ek_digest.clone(),
                ct_digest: rc.ct_digest.clone(),
            }),
            phase: match &self.phase {
                TurnPhase::AwaitPeerTurn {
                    next_header_key_recv,
                } => TurnPhase::AwaitPeerTurn {
                    next_header_key_recv: (*next_header_key_recv.as_bytes()).into(),
                },
                TurnPhase::PendingKemStep {
                    next_header_key_send,
                    peer_ek,
                } => TurnPhase::PendingKemStep {
                    next_header_key_send: (*next_header_key_send.as_bytes()).into(),
                    peer_ek: peer_ek.clone(),
                },
            },
            retained_dk_seeds: self.retained_dk_seeds.clone(),
            recent_peer_ek_ids: self.recent_peer_ek_ids.clone(),
        }
    }

    /// Initialize the initiator (Alice) from Pure-PQC v3 handshake outputs:
    /// `(rk_0, ck_a1, hk_a1, nhk_b1)` and Alice's Turn-1 receiving `ML-KEM-1024` seed
    /// `local_dk_a1`.
    ///
    /// Alice starts with Turn 1 sending chain `(ck_a1, hk_a1)` active, `pending_kem_step == false`,
    /// and `nhk_b1` ready to open Bob's Turn 2 transition header.
    pub fn init_initiator(
        rk_0: RootKey,
        ck_a1: ChainKey,
        hk_a1: HeaderKey,
        nhk_b1: HeaderKey,
        local_dk_a1: KemSeed,
    ) -> Self {
        let ek_a1 = local_dk_a1.encapsulation_key();
        let ek_id_a1 = ek_a1.id();
        let epoch_0 = initial_epoch_id(&ek_id_a1);

        let mut retained_dk_seeds = VecDeque::with_capacity(1);
        retained_dk_seeds.push_back(RetainedDkSeed {
            id: ek_id_a1,
            seed: local_dk_a1,
        });

        Self {
            recent_peer_ek_ids: VecDeque::new(),
            root_key: rk_0,
            sending_chain: Some(SendingChain {
                chain_key: ck_a1,
                header_key: hk_a1,
                message_number: 0,
                previous_chain_length: 0,
                epoch_id: epoch_0,
                target_ek_id: None,
                kem_ct: None,
                kem_ek_id: ek_id_a1,
                cached_kem_ek: Some(ek_a1.as_slice().to_vec()),
            }),
            receiving_chain: None,
            phase: TurnPhase::AwaitPeerTurn {
                next_header_key_recv: nhk_b1,
            },
            retained_dk_seeds,
        }
    }

    /// Initialize the responder (Bob) from Pure-PQC v3 handshake outputs:
    /// `(rk_0, ck_a1, hk_a1, nhk_b1)` and Alice's Turn-1 receiving `ML-KEM-1024` encapsulation key
    /// `peer_ek_a1`.
    ///
    /// Fails with [`CryptoError`] if `peer_ek_a1` is not a valid 1,568-byte FIPS 203
    /// `ML-KEM-1024` encapsulation key.
    ///
    /// Bob starts with Turn 1 receiving chain `(ck_a1, hk_a1)` ready to decrypt Alice's Turn 1
    /// messages (starting at message #0), `pending_kem_step == true`, and `nhk_b1` queued for
    /// Bob's first outbound turn (Turn 2).
    pub fn init_responder(
        rk_0: RootKey,
        ck_a1: ChainKey,
        hk_a1: HeaderKey,
        nhk_b1: HeaderKey,
        peer_ek_a1: impl AsRef<[u8]>,
    ) -> Result<Self, CryptoError> {
        let parsed_ek = KemEncapsulationKey::from_bytes(peer_ek_a1.as_ref())?;
        let peer_ek_id = parsed_ek.id();
        let peer_ek_digest = Digest512(sha512_digest(parsed_ek.as_slice()));
        let epoch_0 = initial_epoch_id(&peer_ek_id);

        Ok(Self {
            recent_peer_ek_ids: VecDeque::from([peer_ek_id]),
            root_key: rk_0,
            sending_chain: None,
            receiving_chain: Some(ReceivingChain {
                chain_key: ck_a1,
                header_key: hk_a1,
                message_number: 0,
                previous_chain_length: 0,
                epoch_id: epoch_0,
                target_ek_id: None,
                sender_ek_id: peer_ek_id,
                sender_ek_digest: peer_ek_digest,
                ct_digest: None,
            }),
            phase: TurnPhase::PendingKemStep {
                peer_ek: PeerEk {
                    id: peer_ek_id,
                    ek: parsed_ek.as_slice().to_vec(),
                },
                next_header_key_send: nhk_b1,
            },
            retained_dk_seeds: VecDeque::new(),
        })
    }

    /// Whether the next outbound send will perform a causal `ML-KEM-1024` root step.
    #[must_use]
    pub fn pending_kem_step(&self) -> bool {
        matches!(self.phase, TurnPhase::PendingKemStep { .. })
    }

    /// Active sending chain header key, or `None` on the responder before its first send.
    #[must_use]
    pub fn header_key_sender(&self) -> Option<&HeaderKey> {
        self.sending_chain.as_ref().map(|sc| &sc.header_key)
    }

    /// Queued header key for our next sending turn (`Some` iff [`Self::pending_kem_step`] is
    /// `true`).
    #[must_use]
    pub fn next_header_key_sender(&self) -> Option<&HeaderKey> {
        match &self.phase {
            TurnPhase::PendingKemStep {
                next_header_key_send,
                ..
            } => Some(next_header_key_send),
            TurnPhase::AwaitPeerTurn { .. } => None,
        }
    }

    /// Active receiving chain header key, or `None` on the initiator before receiving Turn 2.
    #[must_use]
    pub fn header_key_receiver(&self) -> Option<&HeaderKey> {
        self.receiving_chain.as_ref().map(|rc| &rc.header_key)
    }

    /// Queued header key to open the peer's next turn header BEFORE running ML-KEM decapsulation
    /// (`Some` iff [`Self::pending_kem_step`] is `false`).
    #[must_use]
    pub fn next_header_key_receiver(&self) -> Option<&HeaderKey> {
        match &self.phase {
            TurnPhase::AwaitPeerTurn {
                next_header_key_recv,
            } => Some(next_header_key_recv),
            TurnPhase::PendingKemStep { .. } => None,
        }
    }

    /// Active sending turn's 16-byte `epoch_id`, if a sending chain is established.
    #[must_use]
    pub fn sending_epoch_id(&self) -> Option<EpochId> {
        self.sending_chain.as_ref().map(|sc| sc.epoch_id)
    }

    /// Active receiving turn's 16-byte `epoch_id`, if a receiving chain is established.
    #[must_use]
    pub fn receiving_epoch_id(&self) -> Option<EpochId> {
        self.receiving_chain.as_ref().map(|rc| rc.epoch_id)
    }

    /// Next message number to send on the active sending turn, if established.
    #[must_use]
    pub fn sending_message_number(&self) -> Option<u32> {
        self.sending_chain.as_ref().map(|sc| sc.message_number)
    }

    /// Next message number expected on the active receiving turn, if established.
    #[must_use]
    pub fn receiving_message_number(&self) -> Option<u32> {
        self.receiving_chain.as_ref().map(|rc| rc.message_number)
    }

    /// `previous_chain_length` recorded on the active sending turn (`0` before any turn switch).
    #[must_use]
    pub fn previous_chain_length(&self) -> u32 {
        self.sending_chain
            .as_ref()
            .map_or(0, |sc| sc.previous_chain_length)
    }

    /// Number of retained local `ML-KEM-1024` receiving decapsulation seeds
    /// (`<= MAX_RETAINED_DK_SEEDS`).
    #[must_use]
    pub fn retained_dk_seed_count(&self) -> usize {
        self.retained_dk_seeds.len()
    }

    /// 16-byte `ek_id` of the newest local receiving keypair, if generated.
    #[must_use]
    pub fn active_local_ek_id(&self) -> Option<EkId> {
        self.retained_dk_seeds.back().map(|entry| entry.id)
    }

    /// Whether `self` and `peer` are synchronized complementary sides of the same session:
    /// matching root keys, opposite turn tokens, matching queued next-header keys, and matching
    /// active sending/receiving chains.
    #[must_use]
    pub fn is_paired_with(&self, peer: &Self) -> bool {
        if self.pending_kem_step() == peer.pending_kem_step() {
            return false;
        }
        if !bool::from(self.root_key.ct_eq(&peer.root_key)) {
            return false;
        }
        let nhk_self_send_matches_peer_recv = match (
            self.next_header_key_sender(),
            peer.next_header_key_receiver(),
        ) {
            (Some(a), Some(b)) => bool::from(a.ct_eq(b)),
            (None, None) => true,
            _ => false,
        };
        let nhk_self_recv_matches_peer_send = match (
            self.next_header_key_receiver(),
            peer.next_header_key_sender(),
        ) {
            (Some(a), Some(b)) => bool::from(a.ct_eq(b)),
            (None, None) => true,
            _ => false,
        };
        if !nhk_self_send_matches_peer_recv || !nhk_self_recv_matches_peer_send {
            return false;
        }
        chains_match(&self.sending_chain, &peer.receiving_chain)
            && chains_match(&peer.sending_chain, &self.receiving_chain)
    }

    /// Prepare an outbound message transactionally without mutating `self`.
    ///
    /// - When [`Self::pending_kem_step`] is `true`, performs exactly one causal `ML-KEM-1024`
    ///   encapsulation to the peer's new `peer_ek`, generates a fresh local receiving keypair,
    ///   advances `RK`, promotes `HK_s <- NHK_s`, and stores `NHK_r <- NHK_next`.
    /// - When [`Self::pending_kem_step`] is `false`, NEVER advances `RK` — only steps the active
    ///   symmetric sending chain and repeats the turn's cached `(target_ek_id, kem_ct, kem_ek,
    ///   epoch_id)`.
    ///
    /// Call [`PendingSend::commit`] only after header and content AEAD succeed.
    pub fn prepare_send(&mut self) -> Result<PendingSend<'_>, RatchetError> {
        match &self.phase {
            TurnPhase::PendingKemStep {
                peer_ek,
                next_header_key_send,
            } => {
                let prev_chain_len = self
                    .sending_chain
                    .as_ref()
                    .map_or(0, |sc| sc.message_number);
                let target_ek_id = peer_ek.id;
                let (kem_ct, ss_kem) = encapsulate_ek_bytes(&peer_ek.ek)?;
                let ct_arr: &[u8; KEM_CT_LENGTH] = kem_ct
                    .as_slice()
                    .try_into()
                    .map_err(|_| RatchetError::Crypto(CryptoError))?;

                let new_seed = KemSeed::try_generate()?;
                let new_ek = new_seed.encapsulation_key();
                let sender_ek_id = new_ek.id();
                if self
                    .retained_dk_seeds
                    .iter()
                    .any(|entry| entry.id == sender_ek_id)
                {
                    return Err(RatchetError::Crypto(CryptoError));
                }

                let new_epoch_id = epoch_id(&target_ek_id, ct_arr, &sender_ek_id);
                let (rk_next, ck_next, nhk_next) =
                    root_step_kdf(&self.root_key, &ss_kem, &target_ek_id, &sender_ek_id);
                let turn_hk = HeaderKey::from(*next_header_key_send.as_bytes());
                let (mk, ck_after_first) = chain_step_kdf(&ck_next);

                let ek_vec = new_ek.as_slice().to_vec();
                let header = RatchetHeader {
                    target_ek_id: Some(target_ek_id),
                    kem_ct: Some(kem_ct.clone()),
                    kem_ek: ek_vec.clone(),
                    epoch_id: new_epoch_id,
                    previous_chain_length: prev_chain_len,
                    message_number: 0,
                };

                let next_state = Box::new(self.snapshot_for_outbound_transition(
                    rk_next,
                    RetainedDkSeed {
                        id: sender_ek_id,
                        seed: new_seed,
                    },
                    SendingChain {
                        chain_key: ck_after_first,
                        header_key: (*turn_hk.as_bytes()).into(),
                        message_number: 1,
                        previous_chain_length: prev_chain_len,
                        epoch_id: new_epoch_id,
                        target_ek_id: Some(target_ek_id),
                        kem_ct: Some(kem_ct),
                        kem_ek_id: sender_ek_id,
                        cached_kem_ek: Some(ek_vec),
                    },
                    nhk_next,
                ));

                Ok(PendingSend {
                    step: SendStep {
                        header_key: turn_hk,
                        message_key: mk,
                        header,
                        did_kem_step: true,
                    },
                    change: PendingSendChange::FullTransition(next_state),
                    ratchet: self,
                })
            }
            TurnPhase::AwaitPeerTurn { .. } => {
                let sc = self
                    .sending_chain
                    .as_ref()
                    .ok_or(RatchetError::InvalidHeader)?;
                let next_msg_num = sc
                    .message_number
                    .checked_add(1)
                    .ok_or(RatchetError::CounterOverflow)?;

                let (header_kem_ek, new_cached_kem_ek) = if let Some(cached) = &sc.cached_kem_ek {
                    (cached.clone(), None)
                } else {
                    let seed = self
                        .retained_dk_seeds
                        .iter()
                        .find(|entry| entry.id == sc.kem_ek_id)
                        .ok_or(RatchetError::InvalidHeader)?;
                    let expanded = seed.seed.encapsulation_key().as_slice().to_vec();
                    let for_cache = Zeroizing::new(expanded.clone());
                    (expanded, Some(for_cache))
                };

                let (mk, ck_next) = chain_step_kdf(&sc.chain_key);
                let header = RatchetHeader {
                    target_ek_id: sc.target_ek_id,
                    kem_ct: sc.kem_ct.clone(),
                    kem_ek: header_kem_ek,
                    epoch_id: sc.epoch_id,
                    previous_chain_length: sc.previous_chain_length,
                    message_number: sc.message_number,
                };

                Ok(PendingSend {
                    step: SendStep {
                        header_key: (*sc.header_key.as_bytes()).into(),
                        message_key: mk,
                        header,
                        did_kem_step: false,
                    },
                    change: PendingSendChange::SymmetricStep {
                        next_chain_key: ck_next,
                        next_message_number: next_msg_num,
                        new_cached_kem_ek,
                    },
                    ratchet: self,
                })
            }
        }
    }

    /// Convenience one-shot send that prepares and immediately commits the sending step.
    ///
    /// Callers that perform fallible AEAD encryption (such as `party`) should prefer
    /// [`Self::prepare_send`] and commit only after AEAD succeeds.
    pub fn send(&mut self) -> Result<SendStep, RatchetError> {
        Ok(self.prepare_send()?.finish())
    }

    /// Prepare a provisional receive step for a message whose header opened under
    /// [`Self::header_key_receiver`] (the active receiving epoch).
    ///
    /// Verifies that the full `(epoch_id, target_ek_id, kem_ct, kem_ek, previous_chain_length)`
    /// tuple matches the pinned epoch metadata and advances `receiving_chain` without
    /// re-decapsulating. Leaves `self` completely untouched until [`PendingReceive::commit`] is
    /// called after content AEAD succeeds.
    pub fn prepare_receive_current(
        &mut self,
        header: &RatchetHeader,
        max_skip: SkipLimit,
    ) -> Result<PendingReceive<'_>, RatchetError> {
        let rc = self
            .receiving_chain
            .as_ref()
            .ok_or(RatchetError::NoReceivingChain)?;

        let next_recv_num = header
            .message_number
            .checked_add(1)
            .ok_or(RatchetError::CounterOverflow)?;

        // Verify the full pinned epoch tuple before advancing the chain.
        if !bool::from(header.epoch_id.ct_eq(&rc.epoch_id))
            || header.previous_chain_length != rc.previous_chain_length
            || header.target_ek_id != rc.target_ek_id
            || header.kem_ek.len() != KEM_EK_LENGTH
        {
            return Err(RatchetError::InvalidHeader);
        }
        let ek_digest = Digest512(sha512_digest(&header.kem_ek));
        if ek_digest != rc.sender_ek_digest {
            return Err(RatchetError::InvalidHeader);
        }
        match (header.kem_ct.as_deref(), rc.ct_digest.as_ref()) {
            (None, None) => {}
            (Some(ct), Some(expected_ct_digest)) if ct.len() == KEM_CT_LENGTH => {
                if Digest512(sha512_digest(ct)) != *expected_ct_digest {
                    return Err(RatchetError::InvalidHeader);
                }
            }
            _ => return Err(RatchetError::InvalidHeader),
        }

        if header.message_number < rc.message_number {
            return Err(RatchetError::OutOfOrderMessage);
        }
        let skip_count = header.message_number - rc.message_number;
        if skip_count > max_skip.0 {
            return Err(RatchetError::TooManySkipped);
        }

        let mut ck = ChainKey::from(*rc.chain_key.as_bytes());
        let skipped_current = if skip_count > 0 {
            let mut keys = Vec::with_capacity(skip_count as usize);
            for num in rc.message_number..header.message_number {
                let (mk, ck_next) = chain_step_kdf(&ck);
                ck.zeroize();
                ck = ck_next;
                keys.push((num, mk));
            }
            Some(SkippedChainKeys {
                epoch_id: rc.epoch_id,
                header_key: (*rc.header_key.as_bytes()).into(),
                keys,
            })
        } else {
            None
        };
        let (mk, ck_next) = chain_step_kdf(&ck);
        ck.zeroize();

        Ok(PendingReceive {
            ratchet: self,
            message_key: mk,
            skipped_previous: None,
            skipped_current,
            stepped_turn: false,
            change: PendingReceiveChange::CurrentChainStep {
                next_chain_key: ck_next,
                next_message_number: next_recv_num,
            },
        })
    }

    /// Prepare a provisional receive step for a message whose header opened under
    /// [`Self::next_header_key_receiver`] (a new peer turn transition).
    ///
    /// Performs FIPS 203 `ML-KEM-1024` decapsulation and root-key derivation on a cloned
    /// provisional state, leaving `self` completely untouched. Because ML-KEM implicit rejection
    /// produces a pseudorandom secret rather than an error on corrupted `kem_ct`, callers MUST
    /// verify content AEAD using [`PendingReceive::message_key`] BEFORE calling
    /// [`PendingReceive::commit`].
    pub fn prepare_receive_next(
        &mut self,
        header: &RatchetHeader,
        max_skip: SkipLimit,
    ) -> Result<PendingReceive<'_>, RatchetError> {
        let TurnPhase::AwaitPeerTurn {
            next_header_key_recv,
        } = &self.phase
        else {
            return Err(RatchetError::UnexpectedTurnTransition);
        };

        let sender_ek_id = header.validate()?;
        let target_ek_id = header.target_ek_id.ok_or(RatchetError::InvalidHeader)?;
        let kem_ct = header
            .kem_ct
            .as_deref()
            .ok_or(RatchetError::InvalidHeader)?;
        let next_recv_num = header
            .message_number
            .checked_add(1)
            .ok_or(RatchetError::CounterOverflow)?;

        // Peer must advertise a fresh receiving key on every turn, distinct from its prior turn
        // and from our own retained receiving keys.
        if self.recent_peer_ek_ids.contains(&sender_ek_id)
            || self
                .retained_dk_seeds
                .iter()
                .any(|entry| entry.id == sender_ek_id)
        {
            return Err(RatchetError::InvalidHeader);
        }

        // Validate previous-chain length and total skip budget before decapsulating.
        let skip_prev = match &self.receiving_chain {
            Some(prev_rc) => {
                if header.previous_chain_length < prev_rc.message_number {
                    return Err(RatchetError::InvalidHeader);
                }
                header.previous_chain_length - prev_rc.message_number
            }
            None => {
                if header.previous_chain_length != 0 {
                    return Err(RatchetError::InvalidHeader);
                }
                0
            }
        };
        let total_skip = skip_prev
            .checked_add(header.message_number)
            .ok_or(RatchetError::TooManySkipped)?;
        if total_skip > max_skip.0 {
            return Err(RatchetError::TooManySkipped);
        }

        // Locate the targeted local decapsulation seed and enforce strict forward progression.
        let pos = self
            .retained_dk_seeds
            .iter()
            .position(|entry| entry.id == target_ek_id)
            .ok_or(RatchetError::UnknownTargetKey)?;
        if let Some(prev_tid) = self.receiving_chain.as_ref().and_then(|rc| rc.target_ek_id) {
            if prev_tid == target_ek_id {
                return Err(RatchetError::InvalidHeader);
            }
            if let Some(prev_pos) = self
                .retained_dk_seeds
                .iter()
                .position(|entry| entry.id == prev_tid)
                && pos <= prev_pos
            {
                return Err(RatchetError::InvalidHeader);
            }
        }

        // Decapsulate and derive provisional next-turn keys.
        let ss_kem = self.retained_dk_seeds[pos].seed.decapsulate(kem_ct)?;
        let (rk_next, ck_next, nhk_next) =
            root_step_kdf(&self.root_key, &ss_kem, &target_ek_id, &sender_ek_id);

        let mut next_state = Box::new(self.snapshot());
        let skipped_previous = next_state
            .receiving_chain
            .as_mut()
            .and_then(|prev_rc| prev_rc.skip_to(header.previous_chain_length));

        // Drop retained dk_seeds strictly older than the committed target_ek_id.
        for _ in 0..pos {
            next_state.retained_dk_seeds.pop_front();
        }

        next_state.root_key.zeroize();
        next_state.root_key = rk_next;

        let mut new_rc = ReceivingChain {
            chain_key: ck_next,
            header_key: (*next_header_key_recv.as_bytes()).into(),
            message_number: 0,
            previous_chain_length: header.previous_chain_length,
            epoch_id: header.epoch_id,
            target_ek_id: Some(target_ek_id),
            sender_ek_id,
            sender_ek_digest: Digest512(sha512_digest(&header.kem_ek)),
            ct_digest: Some(Digest512(sha512_digest(kem_ct))),
        };
        let skipped_current = new_rc.skip_to(header.message_number);
        let mk = new_rc.step();
        new_rc.message_number = next_recv_num;

        if next_state.recent_peer_ek_ids.len() == MAX_RECENT_PEER_EK_IDS {
            next_state.recent_peer_ek_ids.pop_front();
        }
        next_state.recent_peer_ek_ids.push_back(sender_ek_id);
        next_state.receiving_chain = Some(new_rc);
        next_state.phase = TurnPhase::PendingKemStep {
            peer_ek: PeerEk {
                id: sender_ek_id,
                ek: header.kem_ek.clone(),
            },
            next_header_key_send: nhk_next,
        };

        Ok(PendingReceive {
            ratchet: self,
            message_key: mk,
            skipped_previous,
            skipped_current,
            stepped_turn: true,
            change: PendingReceiveChange::FullTransition(next_state),
        })
    }

    // Older v3 snapshots retained the current peer EK and sometimes the preceding target.
    #[cfg(any(feature = "serde", feature = "prost"))]
    fn restore_recent_peer_eks(&mut self, history: Option<VecDeque<EkId>>) {
        self.recent_peer_ek_ids = history.unwrap_or_else(|| {
            let mut ids = VecDeque::new();
            if let Some(rc) = &self.receiving_chain {
                if let Some(target) = self.sending_chain.as_ref().and_then(|sc| sc.target_ek_id)
                    && target != rc.sender_ek_id
                {
                    ids.push_back(target);
                }
                ids.push_back(rc.sender_ek_id);
            }
            ids
        });
    }

    /// Validate all structural and cryptographic invariants on deserialized ratchet state.
    #[cfg(any(feature = "serde", feature = "prost"))]
    pub(crate) fn validate(&self) -> Result<(), MalformedState> {
        if self.retained_dk_seeds.len() > MAX_RETAINED_DK_SEEDS {
            return Err(MalformedState);
        }

        if self.recent_peer_ek_ids.len() > MAX_RECENT_PEER_EK_IDS
            || self.recent_peer_ek_ids.back().copied()
                != self.receiving_chain.as_ref().map(|rc| rc.sender_ek_id)
            || self.recent_peer_ek_ids.iter().enumerate().any(|(i, id)| {
                self.recent_peer_ek_ids
                    .iter()
                    .take(i)
                    .any(|prev| prev == id)
            })
        {
            return Err(MalformedState);
        }

        if let Some(target) = self.sending_chain.as_ref().and_then(|sc| sc.target_ek_id)
            && !self.recent_peer_ek_ids.contains(&target)
        {
            return Err(MalformedState);
        }
        // Validate every retained seed expands to its claimed ek_id and has no duplicates.
        let mut seen_ids: Vec<EkId> = Vec::with_capacity(self.retained_dk_seeds.len());
        for entry in &self.retained_dk_seeds {
            if entry.seed.ek_id() != entry.id || seen_ids.contains(&entry.id) {
                return Err(MalformedState);
            }
            seen_ids.push(entry.id);
        }

        // Validate sending_chain invariants.
        if let Some(sc) = &self.sending_chain {
            if self.retained_dk_seeds.back().map(|e| e.id) != Some(sc.kem_ek_id) {
                return Err(MalformedState);
            }
            match (sc.target_ek_id, sc.kem_ct.as_deref()) {
                (None, None) => {
                    if sc.previous_chain_length != 0 {
                        return Err(MalformedState);
                    }
                    if sc.epoch_id != initial_epoch_id(&sc.kem_ek_id) {
                        return Err(MalformedState);
                    }
                }
                (Some(tid), Some(ct)) => {
                    if sc.message_number == 0 || seen_ids.contains(&tid) {
                        return Err(MalformedState);
                    }
                    let ct_arr: &[u8; KEM_CT_LENGTH] = ct.try_into().map_err(|_| MalformedState)?;
                    if sc.epoch_id != epoch_id(&tid, ct_arr, &sc.kem_ek_id) {
                        return Err(MalformedState);
                    }
                }
                _ => return Err(MalformedState),
            }
        } else if !self.retained_dk_seeds.is_empty() {
            return Err(MalformedState);
        }

        // Validate receiving_chain invariants.
        if let Some(rc) = &self.receiving_chain {
            match (rc.target_ek_id, rc.ct_digest.as_ref()) {
                (None, None) => {
                    if rc.previous_chain_length != 0 {
                        return Err(MalformedState);
                    }
                    if rc.epoch_id != initial_epoch_id(&rc.sender_ek_id) {
                        return Err(MalformedState);
                    }
                }
                (Some(_), Some(_)) => {
                    if rc.message_number == 0 {
                        return Err(MalformedState);
                    }
                }
                _ => return Err(MalformedState),
            }
            if seen_ids.contains(&rc.sender_ek_id) {
                return Err(MalformedState);
            }
            if let Some(sc) = &self.sending_chain
                && bool::from(sc.epoch_id.ct_eq(&rc.epoch_id))
            {
                return Err(MalformedState);
            }
        }

        // Validate cross-chain and phase invariants.
        match &self.phase {
            TurnPhase::AwaitPeerTurn { .. } => {
                let sc = self.sending_chain.as_ref().ok_or(MalformedState)?;
                if sc.target_ek_id != self.receiving_chain.as_ref().map(|rc| rc.sender_ek_id)
                    || (self.receiving_chain.is_none() && self.retained_dk_seeds.len() != 1)
                {
                    return Err(MalformedState);
                }
            }
            TurnPhase::PendingKemStep { peer_ek, .. } => {
                let rc = self.receiving_chain.as_ref().ok_or(MalformedState)?;
                if self.sending_chain.is_some() != rc.target_ek_id.is_some()
                    || self.sending_chain.as_ref().and_then(|sc| sc.target_ek_id)
                        == Some(rc.sender_ek_id)
                {
                    return Err(MalformedState);
                }
                if let Some(tid) = rc.target_ek_id
                    && self.retained_dk_seeds.front().map(|e| e.id) != Some(tid)
                {
                    return Err(MalformedState);
                }
                let parsed =
                    KemEncapsulationKey::from_bytes(&peer_ek.ek).map_err(|_| MalformedState)?;
                let derived_id = parsed.id();
                if derived_id != peer_ek.id || derived_id != rc.sender_ek_id {
                    return Err(MalformedState);
                }
                if Digest512(sha512_digest(parsed.as_slice())) != rc.sender_ek_digest {
                    return Err(MalformedState);
                }
            }
        }

        Ok(())
    }
}

/// Check whether one side's sending chain matches the other side's receiving chain.
fn chains_match(send: &Option<SendingChain>, recv: &Option<ReceivingChain>) -> bool {
    match (send, recv) {
        (None, None) => true,
        (Some(sc), Some(rc)) => {
            bool::from(
                sc.chain_key.ct_eq(&rc.chain_key)
                    & sc.header_key.ct_eq(&rc.header_key)
                    & sc.epoch_id.ct_eq(&rc.epoch_id)
                    & sc.kem_ek_id.ct_eq(&rc.sender_ek_id),
            ) && sc.target_ek_id == rc.target_ek_id
                && sc.message_number == rc.message_number
                && sc.previous_chain_length == rc.previous_chain_length
        }
        _ => false,
    }
}

#[cfg(feature = "serde")]
mod serde_impl {
    use std::collections::VecDeque;

    use super::{
        MAX_RETAINED_DK_SEEDS, PeerEk, Ratchet, ReceivingChain, RetainedDkSeed, SendingChain,
        TurnPhase,
    };
    use crate::{
        MAX_RECENT_PEER_EK_IDS,
        error::MalformedState,
        key::{EkId, HeaderKey, RootKey},
    };

    use serde::{Deserialize, Serialize};

    #[derive(Serialize)]
    #[serde(rename = "History")]
    struct HistoryRef<'a>(&'a VecDeque<EkId>);

    #[derive(Serialize, Deserialize)]
    struct History(
        #[serde(
            deserialize_with = "crate::key::serde_helpers::deserialize_bounded_vecdeque::<_, _, MAX_RECENT_PEER_EK_IDS>"
        )]
        VecDeque<EkId>,
    );

    // Postcard encoded the old phase boolean as a single byte (0 or 1). Reserving
    // those discriminants also preserves alignment when a ratchet is nested in a Party.
    #[derive(Serialize)]
    #[serde(rename = "StoredPhase")]
    #[allow(dead_code)]
    enum StoredPhaseRef<'a> {
        LegacyAwait,
        LegacyPending,
        AwaitPeerTurn(HistoryRef<'a>),
        PendingKemStep(HistoryRef<'a>),
    }

    #[derive(Serialize, Deserialize)]
    enum StoredPhase {
        LegacyAwait,
        LegacyPending,
        AwaitPeerTurn(History),
        PendingKemStep(History),
    }

    #[derive(Serialize)]
    #[serde(rename = "NamedPhase")]
    struct NamedPhaseRef<'a> {
        pending_kem_step: bool,
        recent_peer_ek_ids: HistoryRef<'a>,
    }

    #[derive(Serialize, Deserialize)]
    #[serde(deny_unknown_fields)]
    struct NamedPhase {
        pending_kem_step: bool,
        recent_peer_ek_ids: History,
    }

    #[derive(Serialize)]
    #[serde(untagged)]
    enum EncodedPhaseRef<'a> {
        Named(NamedPhaseRef<'a>),
        Binary(StoredPhaseRef<'a>),
    }

    impl<'a> StoredPhaseRef<'a> {
        fn from_parts(pending: bool, history: HistoryRef<'a>) -> Self {
            if pending {
                Self::PendingKemStep(history)
            } else {
                Self::AwaitPeerTurn(history)
            }
        }
    }

    impl StoredPhase {
        fn from_parts(pending: bool, history: History) -> Self {
            if pending {
                Self::PendingKemStep(history)
            } else {
                Self::AwaitPeerTurn(history)
            }
        }

        fn into_parts(self) -> (bool, Option<VecDeque<EkId>>) {
            match self {
                Self::LegacyAwait => (false, None),
                Self::LegacyPending => (true, None),
                Self::AwaitPeerTurn(history) => (false, Some(history.0)),
                Self::PendingKemStep(history) => (true, Some(history.0)),
            }
        }
    }

    fn deserialize_phase<'de, D: serde::Deserializer<'de>>(d: D) -> Result<StoredPhase, D::Error> {
        if !d.is_human_readable() {
            return StoredPhase::deserialize(d);
        }
        struct PhaseVisitor;
        impl<'de> serde::de::Visitor<'de> for PhaseVisitor {
            type Value = StoredPhase;
            fn expecting(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
                f.write_str("a ratchet phase and recent peer key history")
            }
            fn visit_bool<E: serde::de::Error>(self, pending: bool) -> Result<StoredPhase, E> {
                Ok(if pending {
                    StoredPhase::LegacyPending
                } else {
                    StoredPhase::LegacyAwait
                })
            }
            fn visit_map<A: serde::de::MapAccess<'de>>(
                self,
                map: A,
            ) -> Result<StoredPhase, A::Error> {
                let phase =
                    NamedPhase::deserialize(serde::de::value::MapAccessDeserializer::new(map))?;
                Ok(StoredPhase::from_parts(
                    phase.pending_kem_step,
                    phase.recent_peer_ek_ids,
                ))
            }
        }
        d.deserialize_any(PhaseVisitor)
    }

    #[derive(serde::Serialize)]
    #[serde(rename = "Ratchet", deny_unknown_fields)]
    struct RatchetWireRef<'a> {
        root_key: &'a RootKey,
        sending_chain: &'a Option<SendingChain>,
        receiving_chain: &'a Option<ReceivingChain>,
        phase: EncodedPhaseRef<'a>,
        next_header_key_send: Option<&'a HeaderKey>,
        next_header_key_recv: Option<&'a HeaderKey>,
        peer_ek: Option<&'a PeerEk>,
        retained_dk_seeds: &'a VecDeque<RetainedDkSeed>,
    }

    #[derive(serde::Deserialize)]
    #[serde(rename = "Ratchet", deny_unknown_fields)]
    struct RatchetUnchecked {
        root_key: RootKey,
        sending_chain: Option<SendingChain>,
        receiving_chain: Option<ReceivingChain>,
        #[serde(alias = "pending_kem_step", deserialize_with = "deserialize_phase")]
        phase: StoredPhase,
        next_header_key_send: Option<HeaderKey>,
        next_header_key_recv: Option<HeaderKey>,
        peer_ek: Option<PeerEk>,
        #[serde(
            deserialize_with = "crate::key::serde_helpers::deserialize_bounded_vecdeque::<_, _, MAX_RETAINED_DK_SEEDS>"
        )]
        retained_dk_seeds: VecDeque<RetainedDkSeed>,
    }

    impl serde::Serialize for Ratchet {
        fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
            let (pending_kem_step, next_header_key_send, next_header_key_recv, peer_ek) =
                match &self.phase {
                    TurnPhase::AwaitPeerTurn {
                        next_header_key_recv,
                    } => (false, None, Some(next_header_key_recv), None),
                    TurnPhase::PendingKemStep {
                        peer_ek,
                        next_header_key_send,
                    } => (true, Some(next_header_key_send), None, Some(peer_ek)),
                };
            let history = HistoryRef(&self.recent_peer_ek_ids);
            RatchetWireRef {
                root_key: &self.root_key,
                sending_chain: &self.sending_chain,
                receiving_chain: &self.receiving_chain,
                phase: if serializer.is_human_readable() {
                    EncodedPhaseRef::Named(NamedPhaseRef {
                        pending_kem_step,
                        recent_peer_ek_ids: history,
                    })
                } else {
                    EncodedPhaseRef::Binary(StoredPhaseRef::from_parts(pending_kem_step, history))
                },
                next_header_key_send,
                next_header_key_recv,
                peer_ek,
                retained_dk_seeds: &self.retained_dk_seeds,
            }
            .serialize(serializer)
        }
    }

    impl<'de> serde::Deserialize<'de> for Ratchet {
        fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
            let raw = RatchetUnchecked::deserialize(deserializer)?;
            Self::try_from(raw).map_err(serde::de::Error::custom)
        }
    }

    impl TryFrom<RatchetUnchecked> for Ratchet {
        type Error = MalformedState;

        fn try_from(mut raw: RatchetUnchecked) -> Result<Self, Self::Error> {
            let (pending, history) = raw.phase.into_parts();
            let phase = if pending {
                if raw.next_header_key_recv.is_some() {
                    return Err(MalformedState);
                }
                let next_header_key_send = raw.next_header_key_send.take().ok_or(MalformedState)?;
                let peer_ek = raw.peer_ek.take().ok_or(MalformedState)?;
                TurnPhase::PendingKemStep {
                    peer_ek,
                    next_header_key_send,
                }
            } else {
                if raw.next_header_key_send.is_some() || raw.peer_ek.is_some() {
                    return Err(MalformedState);
                }
                let next_header_key_recv = raw.next_header_key_recv.take().ok_or(MalformedState)?;
                TurnPhase::AwaitPeerTurn {
                    next_header_key_recv,
                }
            };

            let mut ratchet = Self {
                recent_peer_ek_ids: VecDeque::new(),
                root_key: raw.root_key,
                sending_chain: raw.sending_chain.take(),
                receiving_chain: raw.receiving_chain.take(),
                phase,
                retained_dk_seeds: core::mem::take(&mut raw.retained_dk_seeds),
            };
            ratchet.restore_recent_peer_eks(history);
            ratchet.validate()?;
            Ok(ratchet)
        }
    }
}

#[cfg(feature = "prost")]
mod prost_impl {
    use std::collections::VecDeque;

    use zeroize::Zeroizing;

    use super::{
        MAX_RECENT_PEER_EK_IDS, MAX_RETAINED_DK_SEEDS, PeerEk, Ratchet, ReceivingChain,
        RetainedDkSeed, SendingChain, TurnPhase,
    };
    use crate::{
        error::MalformedState,
        key::{
            ChainKey, Digest512, EK_ID_LENGTH, HeaderKey, KEM_CT_LENGTH, KEM_EK_LENGTH, KemSeed,
            RootKey,
        },
        proto,
    };

    impl From<&Ratchet> for proto::Ratchet {
        fn from(ratchet: &Ratchet) -> Self {
            let (pending_kem_step, next_header_key_send, next_header_key_recv, peer_ek) =
                match &ratchet.phase {
                    TurnPhase::AwaitPeerTurn {
                        next_header_key_recv,
                    } => (
                        false,
                        Vec::new(),
                        next_header_key_recv.as_bytes().to_vec(),
                        None,
                    ),
                    TurnPhase::PendingKemStep {
                        peer_ek,
                        next_header_key_send,
                    } => (
                        true,
                        next_header_key_send.as_bytes().to_vec(),
                        Vec::new(),
                        Some(proto::PeerEncapsulationKey {
                            id: peer_ek.id.to_vec(),
                            ek: peer_ek.ek.clone(),
                        }),
                    ),
                };

            Self::new(proto::RatchetFields {
                recent_peer_ek_ids: Some(
                    ratchet
                        .recent_peer_ek_ids
                        .iter()
                        .flatten()
                        .copied()
                        .collect(),
                ),
                root_key: ratchet.root_key.as_bytes().to_vec(),
                sending_chain: ratchet
                    .sending_chain
                    .as_ref()
                    .map(|sc| proto::SendingChain {
                        chain_key: sc.chain_key.as_bytes().to_vec(),
                        header_key: sc.header_key.as_bytes().to_vec(),
                        message_number: sc.message_number,
                        previous_chain_length: sc.previous_chain_length,
                        epoch_id: sc.epoch_id.to_vec(),
                        target_ek_id: sc.target_ek_id.map_or_else(Vec::new, |id| id.to_vec()),
                        kem_ct: sc.kem_ct.clone().unwrap_or_default(),
                        kem_ek_id: sc.kem_ek_id.to_vec(),
                    }),
                receiving_chain: ratchet
                    .receiving_chain
                    .as_ref()
                    .map(|rc| proto::ReceivingChain {
                        chain_key: rc.chain_key.as_bytes().to_vec(),
                        header_key: rc.header_key.as_bytes().to_vec(),
                        message_number: rc.message_number,
                        previous_chain_length: rc.previous_chain_length,
                        epoch_id: rc.epoch_id.to_vec(),
                        target_ek_id: rc.target_ek_id.map_or_else(Vec::new, |id| id.to_vec()),
                        sender_ek_id: rc.sender_ek_id.to_vec(),
                        sender_ek_digest: rc.sender_ek_digest.0.to_vec(),
                        ct_digest: rc
                            .ct_digest
                            .as_ref()
                            .map_or_else(Vec::new, |d| d.0.to_vec()),
                    }),
                pending_kem_step,
                next_header_key_send,
                next_header_key_recv,
                peer_ek,
                retained_dk_seeds: ratchet
                    .retained_dk_seeds
                    .iter()
                    .map(|entry| proto::RetainedDkSeed {
                        id: entry.id.to_vec(),
                        seed: entry.seed.as_bytes().to_vec(),
                    })
                    .collect(),
            })
        }
    }

    impl TryFrom<&proto::Ratchet> for Ratchet {
        type Error = MalformedState;

        fn try_from(msg: &proto::Ratchet) -> Result<Self, Self::Error> {
            if msg.retained_dk_seeds.len() > MAX_RETAINED_DK_SEEDS
                || prost::Message::encoded_len(msg) > proto::MAX_STATE_BYTES
            {
                return Err(MalformedState);
            }

            let history = msg
                .recent_peer_ek_ids
                .as_deref()
                .map(|bytes| {
                    let (ids, remainder) = bytes.as_chunks::<EK_ID_LENGTH>();
                    if ids.len() > MAX_RECENT_PEER_EK_IDS || !remainder.is_empty() {
                        return Err(MalformedState);
                    }
                    Ok(ids.iter().copied().collect())
                })
                .transpose()?;
            let root_key = RootKey::from(proto::key(&msg.root_key)?);

            let sending_chain = match &msg.sending_chain {
                Some(sc) => {
                    let target_ek_id = if sc.target_ek_id.is_empty() {
                        None
                    } else {
                        Some(proto::key(&sc.target_ek_id)?)
                    };
                    let kem_ct = if sc.kem_ct.is_empty() {
                        None
                    } else if sc.kem_ct.len() == KEM_CT_LENGTH {
                        Some(sc.kem_ct.clone())
                    } else {
                        return Err(MalformedState);
                    };
                    let chain_key = ChainKey::from(proto::key(&sc.chain_key)?);
                    let header_key = HeaderKey::from(proto::key(&sc.header_key)?);
                    Some(SendingChain {
                        chain_key,
                        header_key,
                        message_number: sc.message_number,
                        previous_chain_length: sc.previous_chain_length,
                        epoch_id: proto::key(&sc.epoch_id)?,
                        target_ek_id,
                        kem_ct,
                        kem_ek_id: proto::key(&sc.kem_ek_id)?,
                        cached_kem_ek: None,
                    })
                }
                None => None,
            };

            let receiving_chain = match &msg.receiving_chain {
                Some(rc) => {
                    let target_ek_id = if rc.target_ek_id.is_empty() {
                        None
                    } else {
                        Some(proto::key(&rc.target_ek_id)?)
                    };
                    let ct_digest = if rc.ct_digest.is_empty() {
                        None
                    } else {
                        Some(Digest512(proto::key(&rc.ct_digest)?))
                    };
                    let chain_key = ChainKey::from(proto::key(&rc.chain_key)?);
                    let header_key = HeaderKey::from(proto::key(&rc.header_key)?);
                    Some(ReceivingChain {
                        chain_key,
                        header_key,
                        message_number: rc.message_number,
                        previous_chain_length: rc.previous_chain_length,
                        epoch_id: proto::key(&rc.epoch_id)?,
                        target_ek_id,
                        sender_ek_id: proto::key(&rc.sender_ek_id)?,
                        sender_ek_digest: Digest512(proto::key(&rc.sender_ek_digest)?),
                        ct_digest,
                    })
                }
                None => None,
            };

            let phase = if msg.pending_kem_step {
                if !msg.next_header_key_recv.is_empty() {
                    return Err(MalformedState);
                }
                let next_header_key_send = HeaderKey::from(proto::key(&msg.next_header_key_send)?);
                let peer = msg.peer_ek.as_ref().ok_or(MalformedState)?;
                if peer.ek.len() != KEM_EK_LENGTH {
                    return Err(MalformedState);
                }
                TurnPhase::PendingKemStep {
                    peer_ek: PeerEk {
                        id: proto::key(&peer.id)?,
                        ek: peer.ek.clone(),
                    },
                    next_header_key_send,
                }
            } else {
                if !msg.next_header_key_send.is_empty() || msg.peer_ek.is_some() {
                    return Err(MalformedState);
                }
                let next_header_key_recv = HeaderKey::from(proto::key(&msg.next_header_key_recv)?);
                TurnPhase::AwaitPeerTurn {
                    next_header_key_recv,
                }
            };

            let mut retained_dk_seeds = VecDeque::with_capacity(msg.retained_dk_seeds.len());
            for entry in &msg.retained_dk_seeds {
                let seed_bytes = Zeroizing::new(proto::key(&entry.seed)?);
                retained_dk_seeds.push_back(RetainedDkSeed {
                    id: proto::key(&entry.id)?,
                    seed: KemSeed::from_bytes(*seed_bytes),
                });
            }

            let mut restored = Self {
                recent_peer_ek_ids: VecDeque::new(),
                root_key,
                sending_chain,
                receiving_chain,
                phase,
                retained_dk_seeds,
            };
            restored.restore_recent_peer_eks(history);
            restored.validate()?;
            Ok(restored)
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::*;
    use crate::key::{EPOCH_ID_LENGTH, ek_id};

    fn test_session() -> (Ratchet, Ratchet) {
        let rk_0 = [0x11u8; 32];
        let ck_a1 = [0x22u8; 32];
        let hk_a1 = [0x33u8; 32];
        let nhk_b1 = [0x44u8; 32];
        let dk_a1 = KemSeed::generate();
        let ek_a1 = dk_a1.encapsulation_key();
        let alice = Ratchet::init_initiator(
            rk_0.into(),
            ck_a1.into(),
            hk_a1.into(),
            nhk_b1.into(),
            dk_a1,
        );
        let bob = Ratchet::init_responder(
            rk_0.into(),
            ck_a1.into(),
            hk_a1.into(),
            nhk_b1.into(),
            &ek_a1,
        )
        .unwrap();
        (alice, bob)
    }

    /// Minimal in-memory peer simulator tracking skipped keys by `(epoch_id, message_number)` and
    /// verifying header-key routing and AEAD key equality (simulating `party` v3).
    struct PeerSim {
        ratchet: Ratchet,
        skipped: BTreeMap<(EpochId, u32), (HeaderKey, MessageKey)>,
    }

    impl PeerSim {
        fn new(ratchet: Ratchet) -> Self {
            Self {
                ratchet,
                skipped: BTreeMap::new(),
            }
        }

        fn send(&mut self) -> SendStep {
            self.ratchet.send().unwrap()
        }

        fn receive(&mut self, msg: &SendStep, max_skip: u32) {
            let max_skip = SkipLimit::try_from(max_skip).unwrap();
            let header = msg.header();
            let hk = msg.header_key();

            // 1. Check skipped keys by (epoch_id, message_number).
            if let Some((stored_hk, stored_mk)) = self
                .skipped
                .remove(&(header.epoch_id, header.message_number))
            {
                assert_eq!(&stored_hk, hk);
                header.validate_for_skipped(&header.epoch_id).unwrap();
                assert_eq!(stored_mk, *msg.message_key());
                return;
            }

            // 2. Check active receiving chain header key.
            if self.ratchet.header_key_receiver() == Some(hk) {
                let pending = self
                    .ratchet
                    .prepare_receive_current(header, max_skip)
                    .unwrap();
                assert_eq!(pending.message_key(), msg.message_key());
                let commit = pending.commit();
                self.store_skipped(commit);
                return;
            }

            // 3. Check queued next receiving chain header key (pre-decapsulation!).
            if self.ratchet.next_header_key_receiver() == Some(hk) {
                let pending = self.ratchet.prepare_receive_next(header, max_skip).unwrap();
                assert_eq!(pending.message_key(), msg.message_key());
                let commit = pending.commit();
                self.store_skipped(commit);
                return;
            }

            panic!("message header key matched neither skipped, current, nor next header key");
        }

        fn store_skipped(&mut self, commit: ReceiveCommit) {
            let (prev, cur) = commit.into_skipped();
            for batch in [prev, cur].into_iter().flatten() {
                let (epoch, hk, keys) = batch.into_parts();
                for (num, mk) in keys {
                    self.skipped
                        .insert((epoch, num), ((*hk.as_bytes()).into(), mk));
                }
            }
        }
    }

    fn use_peer_ek(header: &RatchetHeader, ek: &[u8]) -> RatchetHeader {
        let mut header = header.clone();
        header.kem_ek = ek.to_vec();
        let id = ek_id(ek.try_into().unwrap());
        header.epoch_id = epoch_id(
            header.target_ek_id.as_ref().unwrap(),
            header.kem_ct.as_deref().unwrap().try_into().unwrap(),
            &id,
        );
        header
    }

    #[test]
    fn recent_peer_turn_keys_are_committed_only_after_authentication_and_roll_over() {
        let (mut alice, mut bob) = test_session();
        let initial = alice.send().unwrap();
        let initial_ek = &initial.header().kem_ek;
        let initial_id = ek_id(initial_ek.as_slice().try_into().unwrap());
        assert_eq!(bob.recent_peer_ek_ids, [initial_id]);
        assert!(alice.recent_peer_ek_ids.is_empty());
        let mut expected = VecDeque::from([initial_id]);

        for turn in 1..=MAX_RECENT_PEER_EK_IDS + 1 {
            let outbound = bob.send().unwrap();
            let receive = alice
                .prepare_receive_next(outbound.header(), SkipLimit::MAX)
                .unwrap();
            assert_eq!(receive.message_key(), outbound.message_key());
            receive.commit();
            let inbound = alice.send().unwrap();

            if turn == 3 {
                let reused = use_peer_ek(inbound.header(), initial_ek);
                assert_eq!(
                    bob.prepare_receive_next(&reused, SkipLimit::MAX)
                        .unwrap_err(),
                    RatchetError::InvalidHeader
                );
                #[cfg(any(feature = "serde", feature = "prost"))]
                for mut restored in roundtrip_all_formats(&bob) {
                    assert_eq!(
                        restored
                            .prepare_receive_next(&reused, SkipLimit::MAX)
                            .unwrap_err(),
                        RatchetError::InvalidHeader
                    );
                }
                drop(
                    bob.prepare_receive_next(inbound.header(), SkipLimit::MAX)
                        .unwrap(),
                );
                assert_eq!(bob.recent_peer_ek_ids, expected);
            }
            if turn == MAX_RECENT_PEER_EK_IDS + 1 {
                assert!(!bob.recent_peer_ek_ids.contains(&initial_id));
                let aged_out = use_peer_ek(inbound.header(), initial_ek);
                drop(bob.prepare_receive_next(&aged_out, SkipLimit::MAX).unwrap());
            }
            let receive = bob
                .prepare_receive_next(inbound.header(), SkipLimit::MAX)
                .unwrap();
            assert_eq!(receive.message_key(), inbound.message_key());
            receive.commit();
            if expected.len() == MAX_RECENT_PEER_EK_IDS {
                expected.pop_front();
            }
            expected.push_back(ek_id(
                inbound.header().kem_ek.as_slice().try_into().unwrap(),
            ));
            assert_eq!(bob.recent_peer_ek_ids, expected);
        }
    }

    #[test]
    fn skip_limit_checks_both_chains_before_looking_up_a_decapsulation_seed() {
        assert!(SkipLimit::try_from(0).is_ok());
        assert_eq!(SkipLimit::try_from(1024), Ok(SkipLimit::MAX));
        for n in [1025, u32::MAX] {
            assert_eq!(SkipLimit::try_from(n), Err(RatchetError::TooManySkipped));
        }
        let (mut alice, mut bob) = test_session();
        let b = bob.send().unwrap();
        alice
            .prepare_receive_next(b.header(), SkipLimit::MAX)
            .unwrap()
            .commit();
        let a = alice.send().unwrap();
        let mut header = a.header().clone();
        header.target_ek_id = Some([0; 16]);
        header = use_peer_ek(&header, &a.header().kem_ek);
        header.previous_chain_length = 600;
        header.message_number = 425;
        assert_eq!(
            bob.prepare_receive_next(&header, SkipLimit::MAX)
                .unwrap_err(),
            RatchetError::TooManySkipped
        );
        header.message_number -= 1;
        assert_eq!(
            bob.prepare_receive_next(&header, SkipLimit::MAX)
                .unwrap_err(),
            RatchetError::UnknownTargetKey
        );
    }

    #[cfg(any(feature = "serde", feature = "prost"))]
    #[test]
    fn restore_checks_await_peer_target_even_with_a_self_consistent_sending_epoch() {
        let (mut alice, mut bob) = test_session();
        let b = bob.send().unwrap();
        alice
            .prepare_receive_next(b.header(), SkipLimit::MAX)
            .unwrap()
            .commit();
        alice.send().unwrap();
        let sc = alice.sending_chain.as_mut().unwrap();
        let wrong_target = [0xEF; 16];
        // A known older peer EK satisfies the history membership check.
        alice.recent_peer_ek_ids.push_front(wrong_target);
        sc.target_ek_id = Some(wrong_target);
        sc.epoch_id = epoch_id(
            &wrong_target,
            sc.kem_ct.as_deref().unwrap().try_into().unwrap(),
            &sc.kem_ek_id,
        );
        #[cfg(feature = "serde")]
        {
            assert!(
                serde_json::from_value::<Ratchet>(serde_json::to_value(&alice).unwrap()).is_err()
            );
            assert!(
                postcard::from_bytes::<Ratchet>(&postcard::to_allocvec(&alice).unwrap()).is_err()
            );
        }
        #[cfg(feature = "prost")]
        assert_eq!(
            Ratchet::try_from(&crate::proto::Ratchet::from(&alice)).unwrap_err(),
            MalformedState
        );
    }

    #[cfg(feature = "serde")]
    #[test]
    fn legacy_serde_phase_restores_known_history_and_preserves_nested_postcard_alignment() {
        let (alice, bob) = test_session();
        for r in [alice, bob] {
            let mut json = serde_json::to_value(&r).unwrap();
            let obj = json.as_object_mut().unwrap();
            obj.remove("phase");
            obj.insert("pending_kem_step".into(), r.pending_kem_step().into());
            assert_eq!(serde_json::from_value::<Ratchet>(json).unwrap(), r);

            let (send, recv, peer) = match &r.phase {
                TurnPhase::AwaitPeerTurn {
                    next_header_key_recv,
                } => (None, Some(next_header_key_recv), None),
                TurnPhase::PendingKemStep {
                    next_header_key_send,
                    peer_ek,
                } => (Some(next_header_key_send), None, Some(peer_ek)),
            };
            let old = (
                &r.root_key,
                &r.sending_chain,
                &r.receiving_chain,
                r.pending_kem_step(),
                send,
                recv,
                peer,
                &r.retained_dk_seeds,
            );
            let bytes = postcard::to_allocvec(&(old, 0xFAu8)).unwrap();
            let (restored, tail): (Ratchet, u8) = postcard::from_bytes(&bytes).unwrap();
            assert_eq!(restored, r);
            assert_eq!(tail, 0xFA);
        }
    }

    #[cfg(feature = "prost")]
    #[test]
    fn prost_restore_checks_history_shape_and_migrates_older_snapshots() {
        let (_, bob) = test_session();
        let mut msg = crate::proto::Ratchet::from(&bob);
        let id = bob.recent_peer_ek_ids[0];
        for bad in [
            vec![],
            vec![1; 15],
            vec![1; 16],
            id.repeat(2),
            id.repeat(MAX_RECENT_PEER_EK_IDS + 1),
        ] {
            msg.recent_peer_ek_ids = Some(bad);
            assert!(Ratchet::try_from(&msg).is_err());
        }
        msg.recent_peer_ek_ids = None;
        assert_eq!(Ratchet::try_from(&msg).unwrap(), bob);
    }

    #[test]
    fn init_invariants_and_pairing() {
        let (alice, bob) = test_session();
        assert_eq!(alice, alice);
        assert_eq!(bob, bob);
        assert_ne!(alice, bob);
        assert!(alice.is_paired_with(&bob));
        assert!(bob.is_paired_with(&alice));
        assert!(!alice.is_paired_with(&alice));

        assert!(!alice.pending_kem_step());
        assert!(bob.pending_kem_step());
        assert_eq!(alice.retained_dk_seed_count(), 1);
        assert_eq!(bob.retained_dk_seed_count(), 0);
        assert_eq!(alice.header_key_sender(), bob.header_key_receiver());
        assert_eq!(
            alice.next_header_key_receiver(),
            bob.next_header_key_sender()
        );
        assert!(alice.next_header_key_sender().is_none());
        assert!(bob.next_header_key_receiver().is_none());
        assert!(alice.header_key_receiver().is_none());
        assert!(bob.header_key_sender().is_none());

        // Invalid peer_ek rejected cleanly by init_responder.
        let rk = [1u8; 32];
        assert_eq!(
            Ratchet::init_responder(rk.into(), rk.into(), rk.into(), rk.into(), [0u8; 32])
                .unwrap_err(),
            CryptoError
        );
        let bad_ek = [0xFFu8; KEM_EK_LENGTH];
        assert_eq!(
            Ratchet::init_responder(rk.into(), rk.into(), rk.into(), rk.into(), bad_ek)
                .unwrap_err(),
            CryptoError
        );
    }

    #[test]
    fn multi_turn_conversation_and_header_key_transitions() {
        let (alice, bob) = test_session();
        let mut alice = PeerSim::new(alice);
        let mut bob = PeerSim::new(bob);

        // Turn 1: Alice sends 3 messages without advancing RK.
        let rk_turn1 = RootKey::from(*alice.ratchet.root_key.as_bytes());
        let a0 = alice.send();
        let a1 = alice.send();
        let a2 = alice.send();
        assert!(!a0.did_kem_step() && !a1.did_kem_step() && !a2.did_kem_step());
        assert_eq!(alice.ratchet.root_key, rk_turn1);
        assert!(a0.header().target_ek_id.is_none());
        assert!(a0.header().kem_ct.is_none());
        assert_eq!(a0.header().epoch_id, a1.header().epoch_id);
        assert_eq!(a0.header().kem_ek, a2.header().kem_ek);
        assert_eq!(a0.header().message_number, 0);
        assert_eq!(a1.header().message_number, 1);
        assert_eq!(a2.header().message_number, 2);

        bob.receive(&a0, 1024);
        bob.receive(&a1, 1024);
        bob.receive(&a2, 1024);
        assert!(alice.ratchet.is_paired_with(&bob.ratchet));

        // 8 alternating turns: Bob -> Alice -> Bob -> ...
        let mut prev_len_alice = 3u32;
        let mut prev_len_bob = 0u32;
        for turn in 0..8usize {
            let is_bob_turn = turn % 2 == 0;
            let (sender, receiver, expected_prev_len) = if is_bob_turn {
                (&mut bob, &mut alice, prev_len_bob)
            } else {
                (&mut alice, &mut bob, prev_len_alice)
            };

            let prev_rk = RootKey::from(*sender.ratchet.root_key.as_bytes());
            let expected_nhk = receiver.ratchet.next_header_key_receiver().unwrap();
            let target_local_ek = receiver.ratchet.active_local_ek_id().unwrap();

            // First message of turn steps RK once and encrypts header with already-known NHK.
            let m0 = sender.send();
            assert!(m0.did_kem_step());
            assert_ne!(sender.ratchet.root_key, prev_rk);
            assert_eq!(m0.header_key(), expected_nhk);
            assert_eq!(m0.header().target_ek_id, Some(target_local_ek));
            assert_eq!(m0.header().kem_ct.as_ref().unwrap().len(), KEM_CT_LENGTH);
            assert_eq!(m0.header().kem_ek.len(), KEM_EK_LENGTH);
            assert_eq!(m0.header().previous_chain_length, expected_prev_len);
            assert_eq!(m0.header().message_number, 0);

            // Second and third messages of the SAME turn never advance RK and repeat turn tuple.
            let rk_after_step = RootKey::from(*sender.ratchet.root_key.as_bytes());
            let m1 = sender.send();
            let m2 = sender.send();
            assert!(!m1.did_kem_step() && !m2.did_kem_step());
            assert_eq!(sender.ratchet.root_key, rk_after_step);
            assert_eq!(m0.header_key(), m1.header_key());
            assert_eq!(m0.header_key(), m2.header_key());
            assert_eq!(m0.header().target_ek_id, m1.header().target_ek_id);
            assert_eq!(m0.header().kem_ct, m1.header().kem_ct);
            assert_eq!(m0.header().kem_ek, m1.header().kem_ek);
            assert_eq!(m0.header().epoch_id, m1.header().epoch_id);
            assert_eq!(m1.header().message_number, 1);
            assert_eq!(m2.header().message_number, 2);

            // Receiver processes all three.
            receiver.receive(&m0, 1024);
            receiver.receive(&m1, 1024);
            receiver.receive(&m2, 1024);
            assert!(sender.ratchet.is_paired_with(&receiver.ratchet));
            assert!(receiver.ratchet.retained_dk_seed_count() <= MAX_RETAINED_DK_SEEDS);
            // Older retained seed dropped once newer turn committed against newer local_ek_id.
            assert_eq!(receiver.ratchet.retained_dk_seed_count(), 1);

            if is_bob_turn {
                prev_len_bob = 3;
            } else {
                prev_len_alice = 3;
            }
        }
    }

    #[test]
    fn simultaneous_crossing_bursts_never_fork_rk() {
        let (alice, bob) = test_session();
        let mut alice = PeerSim::new(alice);
        let mut bob = PeerSim::new(bob);

        // Turn 1: Alice sends a0, a1, a2. Bob receives a0 only.
        let a0 = alice.send();
        let a1 = alice.send();
        let a2 = alice.send();
        bob.receive(&a0, 1024);

        // Bob immediately replies with Turn 2 burst b0, b1, b2 (advances Bob RK_0 -> RK_1).
        let b0 = bob.send();
        let b1 = bob.send();
        let b2 = bob.send();
        assert!(b0.did_kem_step() && !b1.did_kem_step() && !b2.did_kem_step());
        let bob_rk_1 = RootKey::from(*bob.ratchet.root_key.as_bytes());

        // Simultaneously, BEFORE receiving Turn 2, Alice sends crossing Turn 1 burst a3, a4, a5!
        let a3 = alice.send();
        let a4 = alice.send();
        let a5 = alice.send();
        assert!(!a3.did_kem_step() && !a4.did_kem_step() && !a5.did_kem_step());
        assert_eq!(a3.header().epoch_id, a0.header().epoch_id);

        // Bob receives Alice's crossing Turn 1 messages out of order using retained Turn-1 chain!
        bob.receive(&a3, 1024);
        bob.receive(&a5, 1024);
        bob.receive(&a1, 1024);
        bob.receive(&a4, 1024);
        bob.receive(&a2, 1024);
        assert!(bob.skipped.is_empty());
        assert_eq!(bob.ratchet.root_key, bob_rk_1);

        // Alice now receives Bob's Turn 2 burst (out of order) -> Alice RK_0 -> RK_1!
        alice.receive(&b1, 1024);
        assert_eq!(alice.ratchet.root_key, bob_rk_1);
        alice.receive(&b0, 1024);
        alice.receive(&b2, 1024);
        assert!(alice.ratchet.is_paired_with(&bob.ratchet));

        // Now repeat sustained crossing bursts across 4 more turns with heavy interleaving!
        let mut in_flight_to_bob = Vec::new();
        let mut in_flight_to_alice = Vec::new();

        // Turn 3 (Alice): sends a6, a7, a8; Bob receives a6, starts Turn 4; Alice still sends a9, a10!
        let a6 = alice.send();
        in_flight_to_bob.push(alice.send()); // a7
        in_flight_to_bob.push(alice.send()); // a8
        bob.receive(&a6, 1024);

        let b3 = bob.send(); // Turn 4 (RK_2 -> RK_3)
        in_flight_to_alice.push(bob.send()); // b4
        in_flight_to_alice.push(bob.send()); // b5

        // Alice hasn't seen Turn 4 yet -> sends crossing Turn 3 burst a9, a10!
        in_flight_to_bob.push(alice.send()); // a9
        in_flight_to_bob.push(alice.send()); // a10
        assert!(!in_flight_to_bob.last().unwrap().did_kem_step());

        // Alice receives b3 (Turn 4) and immediately starts Turn 5 (a11, a12) BEFORE receiving b4, b5!
        alice.receive(&b3, 1024);
        let a11 = alice.send(); // Turn 5 (RK_3 -> RK_4), previous_chain_length == 5 (a6..a10)
        assert_eq!(a11.header().previous_chain_length, 5);
        let a12 = alice.send();

        // Bob receives Turn 5 (a12 first, then a11!) BEFORE receiving Turn 3's a7..a10!
        bob.receive(&a12, 1024);
        bob.receive(&a11, 1024);
        // Now deliver ALL delayed crossing Turn 3 messages (a7..a10) in reverse order to Bob!
        for msg in in_flight_to_bob.iter().rev() {
            bob.receive(msg, 1024);
        }
        // And deliver ALL delayed Turn 4 messages (b4, b5) in reverse order to Alice!
        for msg in in_flight_to_alice.iter().rev() {
            alice.receive(msg, 1024);
        }

        // Exact convergence: zero skipped keys left, RK identical, fully paired!
        assert!(alice.skipped.is_empty());
        assert!(bob.skipped.is_empty());
        assert!(alice.ratchet.is_paired_with(&bob.ratchet));
    }

    #[test]
    fn out_of_order_within_and_across_turns() {
        let (alice, bob) = test_session();
        let mut alice = PeerSim::new(alice);
        let mut bob = PeerSim::new(bob);

        // Turn 1: Alice sends 0, 1, 2, 3, 4; Bob receives 4 first -> skips 0, 1, 2, 3.
        let t1: Vec<_> = (0..5).map(|_| alice.send()).collect();
        bob.receive(&t1[4], 1024);
        assert_eq!(bob.skipped.len(), 4);
        // Deliver 2, 0, 3, 1 out of order.
        for idx in [2, 0, 3, 1] {
            bob.receive(&t1[idx], 1024);
        }
        assert!(bob.skipped.is_empty());

        // Cross-turn skipping: Alice sends Turn 1 #5, #6 (undelivered yet); Bob replies Turn 2 #0, #1, #2;
        // Alice receives Turn 2 #2 (skips Turn 2 #0, #1); Alice sends Turn 3 #0, #1;
        // Bob receives Turn 3 #1 (skips Turn 1 #5, #6 AND Turn 3 #0!).
        let t1_5 = alice.send();
        let t1_6 = alice.send();
        let t2: Vec<_> = (0..3).map(|_| bob.send()).collect();
        alice.receive(&t2[2], 1024);
        assert_eq!(alice.skipped.len(), 2);

        let t3_0 = alice.send();
        let t3_1 = alice.send();
        assert_eq!(t3_0.header().previous_chain_length, 7);

        bob.receive(&t3_1, 1024);
        // Bob now holds skipped keys for Turn 1 (#5, #6) AND Turn 3 (#0).
        assert_eq!(bob.skipped.len(), 3);
        bob.receive(&t1_6, 1024);
        bob.receive(&t3_0, 1024);
        bob.receive(&t1_5, 1024);
        alice.receive(&t2[0], 1024);
        alice.receive(&t2[1], 1024);

        assert!(alice.skipped.is_empty());
        assert!(bob.skipped.is_empty());
        assert!(alice.ratchet.is_paired_with(&bob.ratchet));
    }

    #[test]
    fn lost_first_header_of_turn_recovers_via_repeated_kem_tuple() {
        let (alice, bob) = test_session();
        let mut alice = PeerSim::new(alice);
        let mut bob = PeerSim::new(bob);

        let a0 = alice.send();
        bob.receive(&a0, 1024);

        // Bob sends Turn 2: b0 (LOST FOREVER), b1, b2, b3.
        let _b0_lost = bob.send();
        let b1 = bob.send();
        let b2 = bob.send();
        let b3 = bob.send();

        // b2 arrives first at Alice! Header carries full repeated (target_ek_id, kem_ct, kem_ek, epoch_id).
        alice.receive(&b2, 1024);
        assert_eq!(alice.skipped.len(), 2); // keys for lost b0 and delayed b1
        assert_eq!(alice.ratchet.receiving_message_number(), Some(3));

        // Delayed b1 decrypts from skipped keys; b3 decrypts via current chain without re-decapsulating.
        alice.receive(&b1, 1024);
        alice.receive(&b3, 1024);
        assert_eq!(alice.skipped.len(), 1); // only permanently-lost b0 remains
        assert!(alice.ratchet.is_paired_with(&bob.ratchet));
    }

    #[test]
    fn corrupted_kem_ct_implicit_rejection_leaves_state_untouched() {
        let (mut alice, mut bob) = test_session();
        let a0 = alice.send().unwrap();
        bob.prepare_receive_current(a0.header(), SkipLimit::MAX)
            .unwrap()
            .commit();

        let b0 = bob.send().unwrap();
        let alice_snapshot = alice.snapshot();

        // Attacker corrupts 1 bit of kem_ct AND even recomputes epoch_id cleanly.
        let mut corrupted_header = b0.header().clone();
        corrupted_header.kem_ct.as_mut().unwrap()[0] ^= 0x80;
        let sender_ek_arr: &[u8; KEM_EK_LENGTH] =
            corrupted_header.kem_ek.as_slice().try_into().unwrap();
        let ct_arr: &[u8; KEM_CT_LENGTH] = corrupted_header
            .kem_ct
            .as_deref()
            .unwrap()
            .try_into()
            .unwrap();
        corrupted_header.epoch_id = epoch_id(
            corrupted_header.target_ek_id.as_ref().unwrap(),
            ct_arr,
            &ek_id(sender_ek_arr),
        );

        // ML-KEM-1024 implicit rejection produces a pseudorandom key without error.
        let provisional = alice
            .prepare_receive_next(&corrupted_header, SkipLimit::MAX)
            .unwrap();
        assert_ne!(provisional.message_key(), b0.message_key());

        // Simulated AEAD check fails -> drop provisional without committing!
        drop(provisional);

        // Live state is 100% untouched (RK_0, retained_dk_seeds, nhk_recv, pending_kem_step).
        assert_eq!(alice, alice_snapshot);
        assert!(!alice.pending_kem_step());
        assert_eq!(alice.retained_dk_seed_count(), 1);

        // Real uncorrupted b0 now arrives and commits cleanly!
        let real_pending = alice
            .prepare_receive_next(b0.header(), SkipLimit::MAX)
            .unwrap();
        assert_eq!(real_pending.message_key(), b0.message_key());
        real_pending.commit();
        assert!(alice.is_paired_with(&bob));
    }

    #[test]
    fn active_epoch_pin_and_header_validation_reject_tampering() {
        let (mut alice, mut bob) = test_session();
        let a0 = alice.send().unwrap();
        let a1 = alice.send().unwrap();

        // Turn 1: injecting kem_ct/target_ek_id or modifying kem_ek/epoch_id/prev_len fails.
        let mut injected_turn1 = a0.header().clone();
        injected_turn1.target_ek_id = Some([0x11; 16]);
        injected_turn1.kem_ct = Some(vec![0x22; KEM_CT_LENGTH]);
        assert_eq!(
            bob.prepare_receive_current(&injected_turn1, SkipLimit::MAX)
                .unwrap_err(),
            RatchetError::InvalidHeader
        );

        bob.prepare_receive_current(a0.header(), SkipLimit::MAX)
            .unwrap()
            .commit();

        // Duplicate a0 on current chain -> OutOfOrderMessage.
        assert_eq!(
            bob.prepare_receive_current(a0.header(), SkipLimit::MAX)
                .unwrap_err(),
            RatchetError::OutOfOrderMessage
        );
        // Tampered header with old message_number -> InvalidHeader (NOT OutOfOrderMessage!).
        let mut tampered_old = a0.header().clone();
        tampered_old.kem_ek[0] ^= 0x01;
        assert_eq!(
            bob.prepare_receive_current(&tampered_old, SkipLimit::MAX)
                .unwrap_err(),
            RatchetError::InvalidHeader
        );

        // Bob sends Turn 2 (b0, b1).
        let b0 = bob.send().unwrap();
        let b1 = bob.send().unwrap();

        // UnexpectedTurnTransition when pending_kem_step == true (Bob is still AwaitPeerTurn,
        // Alice receives b0 -> PendingKemStep).
        alice
            .prepare_receive_next(b0.header(), SkipLimit::MAX)
            .unwrap()
            .commit();
        assert_eq!(
            alice
                .prepare_receive_next(b1.header(), SkipLimit::MAX)
                .unwrap_err(),
            RatchetError::UnexpectedTurnTransition
        );

        // Turn 2 active-epoch pinning checks on b1:
        let alice_snap = alice.snapshot();
        let mut bad_ct = b1.header().clone();
        bad_ct.kem_ct.as_mut().unwrap()[5] ^= 0x01;
        assert_eq!(
            alice
                .prepare_receive_current(&bad_ct, SkipLimit::MAX)
                .unwrap_err(),
            RatchetError::InvalidHeader
        );

        let mut bad_ek = b1.header().clone();
        bad_ek.kem_ek[5] ^= 0x01;
        assert_eq!(
            alice
                .prepare_receive_current(&bad_ek, SkipLimit::MAX)
                .unwrap_err(),
            RatchetError::InvalidHeader
        );

        let mut bad_target = b1.header().clone();
        bad_target.target_ek_id.as_mut().unwrap()[0] ^= 0x01;
        assert_eq!(
            alice
                .prepare_receive_current(&bad_target, SkipLimit::MAX)
                .unwrap_err(),
            RatchetError::InvalidHeader
        );

        let mut bad_epoch = b1.header().clone();
        bad_epoch.epoch_id[0] ^= 0x01;
        assert_eq!(
            alice
                .prepare_receive_current(&bad_epoch, SkipLimit::MAX)
                .unwrap_err(),
            RatchetError::InvalidHeader
        );

        let mut bad_prev_len = b1.header().clone();
        bad_prev_len.previous_chain_length = 99;
        assert_eq!(
            alice
                .prepare_receive_current(&bad_prev_len, SkipLimit::MAX)
                .unwrap_err(),
            RatchetError::InvalidHeader
        );

        let mut stripped_ct = b1.header().clone();
        stripped_ct.target_ek_id = None;
        stripped_ct.kem_ct = None;
        assert_eq!(
            alice
                .prepare_receive_current(&stripped_ct, SkipLimit::MAX)
                .unwrap_err(),
            RatchetError::InvalidHeader
        );
        assert_eq!(alice, alice_snap);

        // Legitimate b1 still succeeds.
        alice
            .prepare_receive_current(b1.header(), SkipLimit::MAX)
            .unwrap()
            .commit();

        // Alice sends Turn 3 (a2), creating a fresh local seed A3 alongside retained A1.
        let a2 = alice.send().unwrap();
        assert_eq!(alice.retained_dk_seed_count(), 2);

        // Test unknown target_ek_id and downgrade to already-committed target_ek_id (A1) on Turn 4.
        let mut fake_turn4 = b0.header().clone();
        let fresh_ek = KemSeed::generate().encapsulation_key();
        fake_turn4.kem_ek = fresh_ek.as_slice().to_vec();
        fake_turn4.previous_chain_length = 2;
        // Target A1 again (already committed on Turn 2!) -> must reject!
        let ct_arr: &[u8; KEM_CT_LENGTH] =
            fake_turn4.kem_ct.as_deref().unwrap().try_into().unwrap();
        fake_turn4.epoch_id = epoch_id(
            fake_turn4.target_ek_id.as_ref().unwrap(),
            ct_arr,
            &fresh_ek.id(),
        );
        assert_eq!(
            alice
                .prepare_receive_next(&fake_turn4, SkipLimit::MAX)
                .unwrap_err(),
            RatchetError::InvalidHeader
        );

        // Target completely unknown ek_id -> UnknownTargetKey.
        let unknown_tid = [0xEEu8; 16];
        fake_turn4.target_ek_id = Some(unknown_tid);
        fake_turn4.epoch_id = epoch_id(&unknown_tid, ct_arr, &fresh_ek.id());
        assert_eq!(
            alice
                .prepare_receive_next(&fake_turn4, SkipLimit::MAX)
                .unwrap_err(),
            RatchetError::UnknownTargetKey
        );

        // Peer reusing same kem_ek across turns -> InvalidHeader.
        let mut reused_peer_ek = b0.header().clone();
        let a3_id = alice.active_local_ek_id().unwrap();
        reused_peer_ek.target_ek_id = Some(a3_id);
        reused_peer_ek.previous_chain_length = 2;
        let peer_ek_arr: &[u8; KEM_EK_LENGTH] =
            reused_peer_ek.kem_ek.as_slice().try_into().unwrap();
        reused_peer_ek.epoch_id = epoch_id(&a3_id, ct_arr, &ek_id(peer_ek_arr));
        assert_eq!(
            alice
                .prepare_receive_next(&reused_peer_ek, SkipLimit::MAX)
                .unwrap_err(),
            RatchetError::InvalidHeader
        );

        // TooManySkipped on receive_current and receive_next.
        let mut far_a1 = a1.header().clone();
        far_a1.message_number = 50;
        assert_eq!(
            bob.prepare_receive_current(&far_a1, SkipLimit::try_from(10).unwrap())
                .unwrap_err(),
            RatchetError::TooManySkipped
        );
        let mut far_a2 = a2.header().clone();
        far_a2.message_number = 50;
        assert_eq!(
            bob.prepare_receive_next(&far_a2, SkipLimit::try_from(10).unwrap())
                .unwrap_err(),
            RatchetError::TooManySkipped
        );

        // previous_chain_length < recv_msg_num -> InvalidHeader.
        let mut short_prev = a2.header().clone();
        short_prev.previous_chain_length = 0; // Bob already received a0 (msg_num = 1)!
        assert_eq!(
            bob.prepare_receive_next(&short_prev, SkipLimit::MAX)
                .unwrap_err(),
            RatchetError::InvalidHeader
        );
    }

    #[test]
    fn header_validation_and_provisional_rollback_edge_cases() {
        let (mut alice, mut bob) = test_session();

        // Alice has no receiving chain yet -> prepare_receive_current fails with NoReceivingChain.
        let alice_snap = alice.snapshot();
        let a0_pending = alice.prepare_send().unwrap();
        let header = a0_pending.header().clone();
        drop(a0_pending);
        assert_eq!(
            alice
                .prepare_receive_current(&header, SkipLimit::MAX)
                .unwrap_err(),
            RatchetError::NoReceivingChain
        );

        // Dropping PendingSend without committing leaves Alice untouched (both non-step and step).

        assert_eq!(alice, alice_snap);
        assert_eq!(alice.sending_message_number(), Some(0));

        // Dropping PendingSend on a causal KEM step leaves Bob untouched.
        let bob_snap = bob.snapshot();
        let b0_pending = bob.prepare_send().unwrap();
        assert!(b0_pending.did_kem_step());
        drop(b0_pending);
        assert_eq!(bob, bob_snap);
        assert!(bob.pending_kem_step());
        assert_eq!(bob.retained_dk_seed_count(), 0);

        // Responder sending Turn 2 BEFORE receiving Turn 1 still converges cleanly!
        let mut alice_sim = PeerSim::new(alice.snapshot());
        let mut bob_sim = PeerSim::new(bob.snapshot());
        let early_b0 = bob_sim.send();
        let late_a0 = alice_sim.send();
        let late_a1 = alice_sim.send();
        alice_sim.receive(&early_b0, 1024);
        let a2 = alice_sim.send(); // Turn 3 with previous_chain_length == 2
        assert_eq!(a2.header().previous_chain_length, 2);
        bob_sim.receive(&a2, 1024); // skips Turn 1 a0, a1 into skipped_previous
        bob_sim.receive(&late_a1, 1024);
        bob_sim.receive(&late_a0, 1024);
        assert!(bob_sim.skipped.is_empty());
        assert!(alice_sim.ratchet.is_paired_with(&bob_sim.ratchet));

        // Alice receiving Turn 2 with non-zero previous_chain_length when receiving_chain is None.
        let mut bad_prev_turn2 = early_b0.header().clone();
        bad_prev_turn2.previous_chain_length = 1;
        assert_eq!(
            alice
                .prepare_receive_next(&bad_prev_turn2, SkipLimit::MAX)
                .unwrap_err(),
            RatchetError::InvalidHeader
        );

        // RatchetHeader::validate and validate_for_skipped edge cases.
        let valid_turn1 = late_a0.header().clone();
        valid_turn1.validate().unwrap();
        valid_turn1
            .validate_for_skipped(&valid_turn1.epoch_id)
            .unwrap();
        let wrong_epoch = [valid_turn1.epoch_id[0] ^ 0xFF; EPOCH_ID_LENGTH];
        assert_eq!(
            valid_turn1.validate_for_skipped(&wrong_epoch).unwrap_err(),
            RatchetError::InvalidHeader
        );

        let mut turn1_nonzero_prev = valid_turn1.clone();
        turn1_nonzero_prev.previous_chain_length = 1;
        assert_eq!(
            turn1_nonzero_prev.validate().unwrap_err(),
            RatchetError::InvalidHeader
        );

        let mut mismatched_opt = early_b0.header().clone();
        mismatched_opt.kem_ct = None;
        assert_eq!(
            mismatched_opt.validate().unwrap_err(),
            RatchetError::InvalidHeader
        );

        let mut short_ct = early_b0.header().clone();
        short_ct.kem_ct.as_mut().unwrap().pop();
        assert_eq!(
            short_ct.validate().unwrap_err(),
            RatchetError::InvalidHeader
        );

        let mut bad_ek_mod = valid_turn1.clone();
        bad_ek_mod.kem_ek = vec![0xFFu8; KEM_EK_LENGTH];
        assert_eq!(
            bad_ek_mod.validate().unwrap_err(),
            RatchetError::InvalidHeader
        );

        // u32 addition overflow in total_skip = skip_prev + header.message_number -> TooManySkipped.
        bob.prepare_receive_current(late_a0.header(), SkipLimit::MAX)
            .unwrap()
            .commit();
        let _b0 = bob.send().unwrap();
        let mut overflow_skip = a2.header().clone();
        overflow_skip.previous_chain_length = 10; // skip_prev = 9
        overflow_skip.message_number = u32::MAX - 2; // 9 + (u32::MAX - 2) overflows u32
        assert_eq!(
            bob.prepare_receive_next(&overflow_skip, SkipLimit::MAX)
                .unwrap_err(),
            RatchetError::TooManySkipped
        );
    }

    #[test]
    fn counter_overflow_u32_max_rejected_cleanly() {
        let (mut alice, mut bob) = test_session();

        // Sender at u32::MAX - 1 succeeds once and reaches cursor u32::MAX.
        alice.sending_chain.as_mut().unwrap().message_number = u32::MAX - 1;
        let last_ok = alice.send().unwrap();
        assert_eq!(last_ok.header().message_number, u32::MAX - 1);
        assert_eq!(alice.sending_message_number(), Some(u32::MAX));

        // Next send at u32::MAX MUST fail with CounterOverflow and leave state unchanged!
        let snap = alice.snapshot();
        assert_eq!(
            alice.prepare_send().unwrap_err(),
            RatchetError::CounterOverflow
        );
        assert_eq!(alice.send().unwrap_err(), RatchetError::CounterOverflow);
        assert_eq!(alice, snap);

        // Receiver rejects message_number == u32::MAX on both current and next receive.
        let mut overflow_cur = last_ok.header().clone();
        overflow_cur.message_number = u32::MAX;
        assert_eq!(
            bob.prepare_receive_current(&overflow_cur, SkipLimit::MAX)
                .unwrap_err(),
            RatchetError::CounterOverflow
        );

        let b0 = bob.send().unwrap();
        let mut overflow_next = b0.header().clone();
        overflow_next.message_number = u32::MAX;
        assert_eq!(
            alice
                .prepare_receive_next(&overflow_next, SkipLimit::MAX)
                .unwrap_err(),
            RatchetError::CounterOverflow
        );

        // Receiving a valid Turn 2 resets Alice's next turn to message_number = 0 with
        // previous_chain_length = u32::MAX (no overflow!).
        alice
            .prepare_receive_next(b0.header(), SkipLimit::MAX)
            .unwrap()
            .commit();
        let turn3_msg0 = alice.send().unwrap();
        assert_eq!(turn3_msg0.header().previous_chain_length, u32::MAX);
        assert_eq!(turn3_msg0.header().message_number, 0);
    }

    #[test]
    fn retained_dk_seeds_bounded_and_pruned_on_newer_commit() {
        let (mut alice, mut bob) = test_session();
        let a0 = alice.send().unwrap();
        bob.prepare_receive_current(a0.header(), SkipLimit::MAX)
            .unwrap()
            .commit();

        // Simulate retaining MAX_RETAINED_DK_SEEDS = 4 entries [K1, K2, K3, K4] on Alice where
        // K4 is the active sending turn's key and K1..K3 are earlier retained keys.
        let k1 = alice.retained_dk_seeds[0].clone();
        let k2_seed = KemSeed::generate();
        let k3_seed = KemSeed::generate();
        let k4_seed = KemSeed::generate();
        let k2 = RetainedDkSeed {
            id: k2_seed.ek_id(),
            seed: k2_seed,
        };
        let k3_ek = k3_seed.encapsulation_key();
        let k3 = RetainedDkSeed {
            id: k3_ek.id(),
            seed: k3_seed,
        };
        let k4_ek = k4_seed.encapsulation_key();
        let k4 = RetainedDkSeed {
            id: k4_ek.id(),
            seed: k4_seed,
        };

        alice.retained_dk_seeds.clear();
        alice.retained_dk_seeds.push_back(k1);
        alice.retained_dk_seeds.push_back(k2);
        alice.retained_dk_seeds.push_back(k3.clone());
        alice.retained_dk_seeds.push_back(k4.clone());
        {
            let sc = alice.sending_chain.as_mut().unwrap();
            sc.kem_ek_id = k4.id;
            sc.epoch_id = initial_epoch_id(&k4.id);
            sc.cached_kem_ek = Some(k4_ek.as_slice().to_vec());
        }
        assert_eq!(alice.retained_dk_seed_count(), MAX_RETAINED_DK_SEEDS);

        // Update Bob's peer_ek to K3 (index 2) so Bob's Turn 2 targets K3!
        if let TurnPhase::PendingKemStep { peer_ek, .. } = &mut bob.phase {
            peer_ek.id = k3.id;
            peer_ek.ek = k3_ek.as_slice().to_vec();
        }
        let b0 = bob.send().unwrap();
        let pending = alice
            .prepare_receive_next(b0.header(), SkipLimit::MAX)
            .unwrap();
        assert_eq!(pending.message_key(), b0.message_key());
        pending.commit();

        // K1 and K2 (strictly older than K3) were dropped & zeroized; [K3, K4] remain!
        assert_eq!(alice.retained_dk_seed_count(), 2);
        assert_eq!(alice.retained_dk_seeds[0].id, k3.id);
        assert_eq!(alice.retained_dk_seeds[1].id, k4.id);
    }

    #[test]
    fn debug_never_leaks_secrets() {
        let rk_0 = [0xA1u8; 32];
        let ck_a1 = [0xB2u8; 32];
        let hk_a1 = [0xC3u8; 32];
        let nhk_b1 = [0xD4u8; 32];
        let dk_a1 = KemSeed::from_bytes([0xE5u8; 64]);
        let ek_a1 = dk_a1.encapsulation_key();

        let mut alice = Ratchet::init_initiator(
            rk_0.into(),
            ck_a1.into(),
            hk_a1.into(),
            nhk_b1.into(),
            dk_a1,
        );
        let mut bob = Ratchet::init_responder(
            rk_0.into(),
            ck_a1.into(),
            hk_a1.into(),
            nhk_b1.into(),
            &ek_a1,
        )
        .unwrap();
        let outputs = vec![
            format!("{alice:?}"),
            format!("{bob:?}"),
            #[cfg(feature = "prost")]
            format!("{:?}", crate::proto::Ratchet::from(&alice)),
            #[cfg(feature = "prost")]
            format!("{:?}", crate::proto::Ratchet::from(&bob)),
        ];
        let pending_send = alice.prepare_send().unwrap();
        let pending_recv = bob
            .prepare_receive_current(pending_send.header(), SkipLimit::MAX)
            .unwrap();
        let outputs = outputs
            .into_iter()
            .chain([format!("{pending_send:?}"), format!("{pending_recv:?}")]);
        // Decimal representations of the tagged secret bytes (161, 178, 195, 212, 229) must not appear.
        for text in outputs {
            for needle in ["161, 161", "178, 178", "195, 195", "212, 212", "229, 229"] {
                assert!(!text.contains(needle), "secret leaked in Debug: {text}");
            }
        }
    }

    #[cfg(any(feature = "serde", feature = "prost"))]
    fn roundtrip_all_formats(ratchet: &Ratchet) -> Vec<Ratchet> {
        let mut out = Vec::new();
        #[cfg(feature = "serde")]
        {
            let json = serde_json::to_string(ratchet).unwrap();
            let from_json: Ratchet = serde_json::from_str(&json).unwrap();
            assert_eq!(from_json, *ratchet);
            out.push(from_json);

            let bytes = postcard::to_allocvec(ratchet).unwrap();
            let from_pc: Ratchet = postcard::from_bytes(&bytes).unwrap();
            assert_eq!(from_pc, *ratchet);
            out.push(from_pc);
        }
        #[cfg(feature = "prost")]
        {
            use prost::Message as _;
            let proto = crate::proto::Ratchet::from(ratchet);
            let encoded = proto.encode_to_vec();
            let decoded = crate::proto::Ratchet::decode(encoded.as_slice()).unwrap();
            let from_proto = Ratchet::try_from(&decoded).unwrap();
            assert_eq!(from_proto, *ratchet);
            out.push(from_proto);
        }
        out
    }

    #[test]
    #[cfg(any(feature = "serde", feature = "prost"))]
    fn persistence_roundtrips_across_all_lifecycle_phases() {
        let (mut alice, mut bob) = test_session();

        // Phase 1: fresh init (Alice has no recv chain; Bob has no send chain).
        let alice_r1 = roundtrip_all_formats(&alice);
        let bob_r1 = roundtrip_all_formats(&bob);
        for (a, b) in alice_r1.into_iter().zip(bob_r1) {
            assert!(a.is_paired_with(&b));
        }

        // Phase 2: Turn 1 message sent & received; Bob sends Turn 2 (both chains active, AwaitPeerTurn).
        let a0 = alice.send().unwrap();
        bob.prepare_receive_current(a0.header(), SkipLimit::MAX)
            .unwrap()
            .commit();
        let b0 = bob.send().unwrap();

        // Roundtrip Bob right after Turn 2 send, and Alice right after Turn 2 receive (PendingKemStep).
        alice
            .prepare_receive_next(b0.header(), SkipLimit::MAX)
            .unwrap()
            .commit();
        let alice_r2 = roundtrip_all_formats(&alice);
        let bob_r2 = roundtrip_all_formats(&bob);

        // Verify restored states continue seamlessly (including lazy cached_kem_ek expansion!).
        for (mut a, mut b) in alice_r2.into_iter().zip(bob_r2) {
            assert!(a.is_paired_with(&b));
            // Bob sends another Turn 2 message after restore (triggers lazy seed->ek expansion!).
            let b1 = b.send().unwrap();
            assert!(!b1.did_kem_step());
            let r_b1 = a
                .prepare_receive_current(b1.header(), SkipLimit::MAX)
                .unwrap();
            assert_eq!(r_b1.message_key(), b1.message_key());
            r_b1.commit();

            // Alice sends Turn 3 and Bob receives it.
            let a1 = a.send().unwrap();
            assert!(a1.did_kem_step());
            let r_a1 = b.prepare_receive_next(a1.header(), SkipLimit::MAX).unwrap();
            assert_eq!(r_a1.message_key(), a1.message_key());
            r_a1.commit();
            assert!(a.is_paired_with(&b));
        }
    }

    #[test]
    #[cfg(any(feature = "serde", feature = "prost"))]
    fn rejects_malformed_persisted_states() {
        let (mut alice, mut bob) = test_session();
        let a0 = alice.send().unwrap();
        bob.prepare_receive_current(a0.header(), SkipLimit::MAX)
            .unwrap()
            .commit();
        let b0 = bob.send().unwrap();
        alice
            .prepare_receive_next(b0.header(), SkipLimit::MAX)
            .unwrap()
            .commit();
        let a1 = alice.send().unwrap();
        bob.prepare_receive_next(a1.header(), SkipLimit::MAX)
            .unwrap()
            .commit();

        // Both chains remain individually valid. Only their relationship to the
        // pending turn distinguishes these states from a reachable transcript.
        let mut missing_target = bob.snapshot();
        let rc = missing_target.receiving_chain.as_mut().unwrap();
        rc.target_ek_id = None;
        rc.ct_digest = None;
        rc.previous_chain_length = 0;
        rc.epoch_id = initial_epoch_id(&rc.sender_ek_id);
        assert_eq!(missing_target.validate(), Err(MalformedState));

        let mut reused_target = bob.snapshot();
        let peer = reused_target.receiving_chain.as_ref().unwrap().sender_ek_id;
        let sc = reused_target.sending_chain.as_mut().unwrap();
        sc.target_ek_id = Some(peer);
        sc.epoch_id = epoch_id(
            &peer,
            sc.kem_ct.as_deref().unwrap().try_into().unwrap(),
            &sc.kem_ek_id,
        );
        assert_eq!(reused_target.validate(), Err(MalformedState));

        #[cfg(feature = "prost")]
        {
            // 1. Flip pending_kem_step without updating phase fields.
            let mut bad = crate::proto::Ratchet::from(&alice);
            bad.pending_kem_step = !bad.pending_kem_step;
            assert_eq!(Ratchet::try_from(&bad).unwrap_err(), MalformedState);

            // 2. Wrong root_key length.
            let mut bad = crate::proto::Ratchet::from(&alice);
            bad.root_key.pop();
            assert_eq!(Ratchet::try_from(&bad).unwrap_err(), MalformedState);

            // 3. Exceed MAX_RETAINED_DK_SEEDS (5 seeds).
            let mut bad = crate::proto::Ratchet::from(&alice);
            while bad.retained_dk_seeds.len() <= MAX_RETAINED_DK_SEEDS {
                let s = KemSeed::generate();
                bad.retained_dk_seeds.push(crate::proto::RetainedDkSeed {
                    id: s.ek_id().to_vec(),
                    seed: s.as_bytes().to_vec(),
                });
            }
            assert_eq!(Ratchet::try_from(&bad).unwrap_err(), MalformedState);

            // 4. Corrupted retained seed id (mismatching seed expansion).
            let mut bad = crate::proto::Ratchet::from(&alice);
            bad.retained_dk_seeds[0].id[0] ^= 0xFF;
            assert_eq!(Ratchet::try_from(&bad).unwrap_err(), MalformedState);

            // 5. Duplicate retained seed entry.
            let mut bad = crate::proto::Ratchet::from(&alice);
            let dup = bad.retained_dk_seeds[0].clone();
            bad.retained_dk_seeds.push(dup);
            assert_eq!(Ratchet::try_from(&bad).unwrap_err(), MalformedState);

            // 6. Corrupted sending_chain epoch_id.
            let mut bad = crate::proto::Ratchet::from(&alice);
            bad.sending_chain.as_mut().unwrap().epoch_id[0] ^= 0xFF;
            assert_eq!(Ratchet::try_from(&bad).unwrap_err(), MalformedState);

            // 7. Turn >= 2 sending_chain with message_number == 0.
            let mut bad = crate::proto::Ratchet::from(&alice);
            bad.sending_chain.as_mut().unwrap().message_number = 0;
            assert_eq!(Ratchet::try_from(&bad).unwrap_err(), MalformedState);

            // 8. sending_chain with target_ek_id present but kem_ct empty.
            let mut bad = crate::proto::Ratchet::from(&alice);
            bad.sending_chain.as_mut().unwrap().kem_ct.clear();
            assert_eq!(Ratchet::try_from(&bad).unwrap_err(), MalformedState);

            // 9. Turn >= 2 receiving_chain with message_number == 0.
            let mut bad = crate::proto::Ratchet::from(&alice);
            bad.receiving_chain.as_mut().unwrap().message_number = 0;
            assert_eq!(Ratchet::try_from(&bad).unwrap_err(), MalformedState);

            // 10. receiving_chain with target_ek_id present but ct_digest empty.
            let mut bad = crate::proto::Ratchet::from(&alice);
            bad.receiving_chain.as_mut().unwrap().ct_digest.clear();
            assert_eq!(Ratchet::try_from(&bad).unwrap_err(), MalformedState);

            // 11. Non-canonical FIPS 203 peer_ek in PendingKemStep (Bob).
            let mut bad = crate::proto::Ratchet::from(&bob);
            bad.peer_ek.as_mut().unwrap().ek = vec![0xFFu8; KEM_EK_LENGTH];
            assert_eq!(Ratchet::try_from(&bad).unwrap_err(), MalformedState);

            // 12. peer_ek disagreeing with receiving_chain.sender_ek_digest.
            let mut bad = crate::proto::Ratchet::from(&bob);
            bad.receiving_chain.as_mut().unwrap().sender_ek_digest[0] ^= 0xFF;
            assert_eq!(Ratchet::try_from(&bad).unwrap_err(), MalformedState);

            // 13. PendingKemStep with non-empty next_header_key_recv.
            let mut bad = crate::proto::Ratchet::from(&bob);
            bad.next_header_key_recv = vec![0x99u8; 32];
            assert_eq!(Ratchet::try_from(&bad).unwrap_err(), MalformedState);

            // 14. AwaitPeerTurn with non-empty next_header_key_send.
            let mut bad = crate::proto::Ratchet::from(&alice);
            bad.next_header_key_send = vec![0x99u8; 32];
            assert_eq!(Ratchet::try_from(&bad).unwrap_err(), MalformedState);

            // 15. sending_chain.epoch_id == receiving_chain.epoch_id.
            let mut bad = crate::proto::Ratchet::from(&alice);
            let send_epoch = bad.sending_chain.as_ref().unwrap().epoch_id.clone();
            bad.receiving_chain.as_mut().unwrap().epoch_id = send_epoch;
            assert_eq!(Ratchet::try_from(&bad).unwrap_err(), MalformedState);

            // 16. PendingKemStep where receiving_chain.target_ek_id != retained_dk_seeds[0].id.
            let mut bad = crate::proto::Ratchet::from(&bob);
            bad.receiving_chain.as_mut().unwrap().target_ek_id[0] ^= 0xFF;
            assert_eq!(Ratchet::try_from(&bad).unwrap_err(), MalformedState);
        }

        #[cfg(feature = "serde")]
        {
            let alice_json = serde_json::to_string(&alice).unwrap();
            let bob_json = serde_json::to_string(&bob).unwrap();

            // 1. Flip pending_kem_step.
            let mut v: serde_json::Value = serde_json::from_str(&alice_json).unwrap();
            v["pending_kem_step"] = serde_json::json!(true);
            assert!(serde_json::from_value::<Ratchet>(v).is_err());

            // 2. Oversized retained_dk_seeds (> MAX_RETAINED_DK_SEEDS = 4) rejected by bounded visitor!
            let mut v: serde_json::Value = serde_json::from_str(&alice_json).unwrap();
            let seed_val = v["retained_dk_seeds"][0].clone();
            v["retained_dk_seeds"] = serde_json::json!(vec![seed_val; MAX_RETAINED_DK_SEEDS + 1]);
            assert!(serde_json::from_value::<Ratchet>(v).is_err());

            // 3. Oversized kem_ct (> 1568 bytes) rejected by bounded visitor!
            let mut v: serde_json::Value = serde_json::from_str(&alice_json).unwrap();
            v["sending_chain"]["kem_ct"] = serde_json::json!(vec![0u8; KEM_CT_LENGTH + 1]);
            assert!(serde_json::from_value::<Ratchet>(v).is_err());

            // 4. Oversized peer_ek.ek (> 1568 bytes) rejected by bounded visitor!
            let mut v: serde_json::Value = serde_json::from_str(&bob_json).unwrap();
            v["peer_ek"]["ek"] = serde_json::json!(vec![0u8; KEM_EK_LENGTH + 1]);
            assert!(serde_json::from_value::<Ratchet>(v).is_err());

            // 5. Corrupted peer_ek modulus rejected by validation.
            let mut v: serde_json::Value = serde_json::from_str(&bob_json).unwrap();
            v["peer_ek"]["ek"] = serde_json::json!(vec![0xFFu8; KEM_EK_LENGTH]);
            assert!(serde_json::from_value::<Ratchet>(v).is_err());

            // 6. Corrupted sending_chain epoch_id rejected.
            let mut v: serde_json::Value = serde_json::from_str(&alice_json).unwrap();
            let first = v["sending_chain"]["epoch_id"][0].as_u64().unwrap() ^ 0xFF;
            v["sending_chain"]["epoch_id"][0] = serde_json::json!(first);
            assert!(serde_json::from_value::<Ratchet>(v).is_err());
        }
    }
}
