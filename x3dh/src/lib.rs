#![doc = include_str!("../README.md")]
#![forbid(unsafe_code)]
#![deny(
    missing_docs,
    rustdoc::broken_intra_doc_links,
    elided_lifetimes_in_paths
)]

pub mod error;
pub mod handshake;
#[cfg(test)]
mod kat;
mod kem;
#[cfg(any(feature = "prost", feature = "prost-protoc"))]
pub mod proto;
#[cfg(feature = "serde")]
mod serde_helpers;

use core::fmt;
use std::collections::{BTreeMap, BTreeSet, VecDeque};

use pq_identity::{
    AccountId, BatchDescriptor, KemFingerprint, MAX_OPK_BATCH_SIZE, MAX_SAFE_INTEGER,
    MERKLE_HASH_LENGTH, OPK_BATCH_SIGN_CONTEXT, OpPublicKey, OpSecretKey, OpSignature,
    OpkMerkleTree, PREKEY_ID_LENGTH, RootPublicKey, SPK_SIGN_CONTEXT, opk_batch_signing_bytes,
    opk_id, spk_id, spk_signing_bytes,
};
#[cfg(any(feature = "serde", feature = "prost", feature = "prost-protoc"))]
use subtle::ConstantTimeEq;
use zeroize::{ZeroizeOnDrop, Zeroizing};

pub use error::{Error, ErrorKind, Result};
pub use handshake::{
    Agreement, AuthenticatedAccept, AuthenticatedAgreement, CertAtEnqueue, ClaimedOpk,
    CompletedInitiatorHandshake, ConfirmedAccept, HandshakeChallenge, HandshakeConfirm,
    InitialInnerPayload, InitialMessage, InitiationOutput, InitiatorPending,
    PendingResponderChallenge, PrekeyConfirmRecord, ProvisionalAccept, PublishedGeneration,
    PublishedOpkBatch, PublishedOpkLeaf, PublishedSpk, RawPrekeyBundle, ResignedOpkBatch,
    ResponderChallengeOutput, RotationResignature, VerifiedBundle, compute_associated_data,
    compute_handshake_id, compute_spk_replay_digest, compute_th_auth, compute_th_pre,
};

/// Wire protocol version for Pure-PQC v3 handshake messages.
pub const HANDSHAKE_VERSION: u32 = 3;

/// Deterministic 64-byte identifier for an `ML-KEM-1024` SPK or OPK (`SHA-512`).
pub type PrekeyId = [u8; PREKEY_ID_LENGTH];

/// Length in bytes of an `ML-KEM-1024` encapsulation key.
pub const ML_KEM_1024_EK_LENGTH: usize = pq_identity::ML_KEM_1024_EK_LENGTH;
/// Length in bytes of an `ML-KEM-1024` ciphertext.
pub const ML_KEM_1024_CT_LENGTH: usize = 1_568;
/// Length in bytes of a FIPS 203 `ML-KEM-1024` `(d || z)` decapsulation seed.
pub const ML_KEM_1024_SEED_LENGTH: usize = 64;
/// Length in bytes of an `ML-KEM-1024` shared secret.
pub const ML_KEM_1024_SS_LENGTH: usize = 32;

/// Length in bytes of each derived symmetric key (`RK_0`, `CK_A1`, `HK_A1`, `NHK_B1`, `WT_*`).
pub const KEY_LENGTH: usize = 32;
/// Length in bytes of the deterministic `handshake_id`.
pub const HANDSHAKE_ID_LENGTH: usize = 32;
/// Length in bytes of `TH_pre` and `TH_auth` (`SHA-512`).
pub const TRANSCRIPT_HASH_LENGTH: usize = 64;
/// Length in bytes of a `CapabilityManifestV3` `SHA-512` commitment.
pub const MANIFEST_DIGEST_LENGTH: usize = 64;
/// Length in bytes of an SPK-only replay digest (`SHA-512(ct_spk)`).
pub const REPLAY_DIGEST_LENGTH: usize = 64;
/// Length in bytes of key-confirmation MAC tags (`confirm_tag_B`, `confirm_tag_A`).
pub const CONFIRM_TAG_LENGTH: usize = 32;
/// Length in bytes of role-ordered session associated data:
/// `account_id_A[32] || account_id_B[32] || TH[64]`.
pub const ASSOCIATED_DATA_LENGTH: usize = 128;

/// Maximum relay audience string length in bytes (matches `protocol::MAX_AUDIENCE_LENGTH`).
pub const MAX_AUDIENCE_LENGTH: usize = 1_024;
/// Maximum `InitialInnerPayload::user_payload` size in bytes (`8 KiB`).
pub const MAX_USER_PAYLOAD_LEN: usize = 8_192;
/// Fixed header size of canonical unsigned [`InitialInnerPayload`] encoding:
/// `u64be(cert_seq_a) || cert_digest_a[64] || u32be(payload_len)`.
pub const INITIAL_INNER_HEADER_LENGTH: usize = 8 + pq_identity::CERT_DIGEST_LENGTH + 4;
/// Maximum encoded byte length of [`InitialInnerPayload`].
pub const MAX_INITIAL_INNER_ENCODED_LEN: usize = INITIAL_INNER_HEADER_LENGTH + MAX_USER_PAYLOAD_LEN;
/// Exact encoded byte length of Flight-2 [`HandshakeChallenge`]:
/// `handshake_id[32] || ct_ik_a[1568] || ct_eph[1568] || ek_b2[1568] || confirm_tag_b[32]`.
pub const CHALLENGE_ENCODED_LENGTH: usize = HANDSHAKE_ID_LENGTH
    + ML_KEM_1024_CT_LENGTH
    + ML_KEM_1024_CT_LENGTH
    + ML_KEM_1024_EK_LENGTH
    + CONFIRM_TAG_LENGTH;
/// Exact encoded byte length of Flight-3 [`HandshakeConfirm`]:
/// `handshake_id[32] || confirm_tag_a[32]`.
pub const CONFIRM_ENCODED_LENGTH: usize = HANDSHAKE_ID_LENGTH + CONFIRM_TAG_LENGTH;

/// Domain separator for `handshake_id = SHA-512(b"pqake.v3/hid\0" || ct_spk || has_opk || ct_opk)[..32]`.
pub const HANDSHAKE_ID_DOMAIN: &[u8] = b"pqake.v3/hid\0";
/// Domain separator for Stage-1 outer bootstrap transcript hash `TH_pre`.
pub const TH_PRE_DOMAIN: &[u8] = b"pqake.v3/th-pre\0";
/// Domain separator for Stage-2 deniable implicit-KEM authenticated transcript hash `TH_auth`.
pub const TH_AUTH_DOMAIN: &[u8] = b"pqake.v3/th-auth\0";
/// Domain separator for Bob's Flight-2 key-confirmation MAC (`HMAC-SHA512`).
pub const CONFIRM_TAG_B_DOMAIN: &[u8] = b"pqake.v3/confirm-b\0";
/// Domain separator for Alice's Flight-3 key-confirmation MAC (`HMAC-SHA512`).
pub const CONFIRM_TAG_A_DOMAIN: &[u8] = b"pqake.v3/confirm-a\0";

/// HKDF-SHA512 info string for Stage-1 bootstrap root key `RK_0`.
pub const HKDF_INFO_RK0: &[u8] = b"pqake.v3/rk0\0";
/// HKDF-SHA512 info string for Alice's Stage-1 bootstrap sending chain key `CK_A1`.
pub const HKDF_INFO_CK_A1: &[u8] = b"pqake.v3/ck-a1\0";
/// HKDF-SHA512 info string for Alice's Stage-1 bootstrap header key `HK_A1`.
pub const HKDF_INFO_HK_A1: &[u8] = b"pqake.v3/hk-a1\0";
/// HKDF-SHA512 info string for Bob's Stage-1 bootstrap next-header key `NHK_B1`.
pub const HKDF_INFO_NHK_B1: &[u8] = b"pqake.v3/nhk-b1\0";
/// HKDF-SHA512 info string for Stage-1 initiator -> responder write token `WT_A_to_B`.
pub const HKDF_INFO_WT_INIT: &[u8] = b"pqake.v3/wt-init\0";
/// HKDF-SHA512 info string for Stage-1 responder -> initiator write token `WT_B_to_A`.
pub const HKDF_INFO_WT_RESP: &[u8] = b"pqake.v3/wt-resp\0";
/// HKDF-SHA512 info string for Stage-1 pre-master secret carried into Stage-2 authenticated KDF.
pub const HKDF_INFO_PMS: &[u8] = b"pqake.v3/pms\0";

/// HKDF-SHA512 info string for Stage-2 mutually authenticated root key `RK_auth`.
pub const HKDF_INFO_AUTH_RK0: &[u8] = b"pqake.v3/auth-rk0\0";
/// HKDF-SHA512 info string for Stage-2 mutually authenticated initial chain key `CK_auth`.
pub const HKDF_INFO_AUTH_CK: &[u8] = b"pqake.v3/auth-ck\0";
/// HKDF-SHA512 info string for Stage-2 mutually authenticated initial header key `HK_auth`.
pub const HKDF_INFO_AUTH_HK: &[u8] = b"pqake.v3/auth-hk\0";
/// HKDF-SHA512 info string for Stage-2 mutually authenticated Turn-2 next-header key `NHK_auth`.
pub const HKDF_INFO_AUTH_NHK: &[u8] = b"pqake.v3/auth-nhk\0";
/// HKDF-SHA512 info string for Stage-2 authenticated initiator -> responder write token (application traffic).
pub const HKDF_INFO_AUTH_WT_INIT: &[u8] = b"pqake.v3/auth-wt-init\0";
/// HKDF-SHA512 info string for Stage-2 authenticated Flight-3 confirmation write token
/// (`HandshakeConfirm` only, isolated from post-acceptance application traffic).
pub const HKDF_INFO_AUTH_WT_CONFIRM: &[u8] = b"pqake.v3/auth-wt-confirm\0";
/// HKDF-SHA512 info string for Stage-2 authenticated responder -> initiator write token.
pub const HKDF_INFO_AUTH_WT_RESP: &[u8] = b"pqake.v3/auth-wt-resp\0";
/// HKDF-SHA512 info string for Bob's Flight-2 key-confirmation MAC key.
pub const HKDF_INFO_CONFIRM_KEY_B: &[u8] = b"pqake.v3/confirm-key-b\0";
/// HKDF-SHA512 info string for Alice's Flight-3 key-confirmation MAC key.
pub const HKDF_INFO_CONFIRM_KEY_A: &[u8] = b"pqake.v3/confirm-key-a\0";

/// How many prekey generations [`LocalPrekeys`] retains in steady state: the active generation
/// plus the previous one for in-flight initial messages.
pub const KEPT_GENERATIONS: usize = 2;
/// Maximum prekey generations retained transiently while a rotating publish is in flight.
pub const MAX_STORED_GENERATIONS: usize = KEPT_GENERATIONS + 1;
/// Maximum unused one-time prekeys retained in a single generation.
pub const MAX_ONE_TIME_PER_GENERATION: usize = 1_024;
/// Maximum outstanding RFC 9162 OPK batches retained in a single generation (`16 * 64 = 1024`).
pub const MAX_OPK_BATCHES_PER_GENERATION: usize = MAX_ONE_TIME_PER_GENERATION / MAX_OPK_BATCH_SIZE;
/// Maximum confirmed SPK-only replay digests (`SHA-512(ct_spk)`) retained per generation.
pub const MAX_CONFIRMED_PER_GENERATION: usize = 4_096;

const _: () = {
    assert!(INITIAL_INNER_HEADER_LENGTH == 76);
    assert!(MAX_INITIAL_INNER_ENCODED_LEN == 8_268);
    assert!(CHALLENGE_ENCODED_LENGTH == 4_768);
    assert!(CONFIRM_ENCODED_LENGTH == 64);
    assert!(MAX_OPK_BATCHES_PER_GENERATION == 16);
};

/// Secret `ML-KEM-1024` prekey material persisted by its 64-byte FIPS 203 `(d || z)` seed.
#[derive(ZeroizeOnDrop)]
pub(crate) struct PrekeySecret {
    #[zeroize(skip)]
    pub(crate) id: PrekeyId,
    #[zeroize(skip)]
    pub(crate) ek: Box<[u8; ML_KEM_1024_EK_LENGTH]>,
    pub(crate) seed: Zeroizing<[u8; ML_KEM_1024_SEED_LENGTH]>,
}

/// Outstanding RFC 9162 OPK batch belonging to one SPK generation.
pub(crate) struct OpkBatchState {
    descriptor: BatchDescriptor,
    leaf_hashes: Vec<[u8; MERKLE_HASH_LENGTH]>,
    signer: OpPublicKey,
    signature: OpSignature,
    remaining_opks: BTreeMap<PrekeyId, (u32, PrekeySecret)>,
}

impl ZeroizeOnDrop for OpkBatchState {}

impl OpkBatchState {
    fn add_fingerprints(&self, inventory: &mut BTreeSet<KemFingerprint>) -> Result<()> {
        for (_, opk) in self.remaining_opks.values() {
            if !inventory.insert(KemFingerprint::from_ek(&opk.ek)) {
                return Err(ErrorKind::MalformedState.into());
            }
        }
        Ok(())
    }
}

/// One prekey generation (one `ML-KEM-1024` SPK, its outstanding OPK batches, and its SPK-only
/// replay cache).
pub(crate) struct Generation {
    account_id: AccountId,
    pub(crate) generation: u64,
    pub(crate) signed_prekey: PrekeySecret,
    pub(crate) opk_batches: Vec<OpkBatchState>,
    pub(crate) spk_only_replay: BTreeSet<[u8; REPLAY_DIGEST_LENGTH]>,
    /// Tracks confirmed OPK consumption so rolling back a generation after consuming a 1-leaf
    /// batch (whose batch row was pruned on exhaustion) is still prevented.
    pub(crate) any_opk_consumed: bool,
}

impl Generation {
    fn fingerprints(&self) -> impl Iterator<Item = KemFingerprint> + '_ {
        std::iter::once(KemFingerprint::from_ek(&self.signed_prekey.ek)).chain(
            self.opk_batches.iter().flat_map(|b| {
                b.remaining_opks
                    .values()
                    .map(|(_, opk)| KemFingerprint::from_ek(&opk.ek))
            }),
        )
    }

    fn remaining_opk_count(&self) -> usize {
        self.opk_batches
            .iter()
            .map(|b| b.remaining_opks.len())
            .sum()
    }

    fn has_confirmed_activity(&self) -> bool {
        self.any_opk_consumed
            || !self.spk_only_replay.is_empty()
            || self
                .opk_batches
                .iter()
                .any(|b| b.remaining_opks.len() != b.leaf_hashes.len())
    }

    fn find_opk(&self, id: &PrekeyId) -> Option<&PrekeySecret> {
        self.opk_batches
            .iter()
            .find_map(|batch| batch.remaining_opks.get(id).map(|(_, secret)| secret))
    }

    fn remove_opk(&mut self, id: &PrekeyId) -> bool {
        let mut found_idx = None;
        for (idx, batch) in self.opk_batches.iter_mut().enumerate() {
            if batch.remaining_opks.remove(id).is_some() {
                found_idx = Some(idx);
                break;
            }
        }
        if let Some(idx) = found_idx {
            self.any_opk_consumed = true;
            if self.opk_batches[idx].remaining_opks.is_empty() {
                self.opk_batches.remove(idx);
            }
            true
        } else {
            false
        }
    }
}

/// Older prekey generation(s) evicted during a rotating publish, kept transiently in memory so the
/// caller can restore them via [`LocalPrekeys::rollback_generation`] if the new publish is
/// definitively refused before reaching the relay.
///
/// All secret `ML-KEM-1024` seeds inside evicted generations are zeroized on drop.
pub struct EvictedGeneration {
    generations: Vec<Generation>,
}

impl ZeroizeOnDrop for EvictedGeneration {}

impl EvictedGeneration {
    /// SPK identifier of the oldest evicted generation.
    #[must_use]
    pub fn spk_id(&self) -> PrekeyId {
        self.generations
            .first()
            .expect("EvictedGeneration always contains at least one generation")
            .signed_prekey
            .id
    }

    /// Generation numbers of all evicted generations, oldest first.
    pub fn generation_numbers(&self) -> impl Iterator<Item = u64> + '_ {
        self.generations.iter().map(|g| g.generation)
    }

    /// SPK identifiers of all evicted generations, oldest first.
    pub fn spk_ids(&self) -> impl Iterator<Item = PrekeyId> + '_ {
        self.generations.iter().map(|g| g.signed_prekey.id)
    }
}

impl fmt::Debug for EvictedGeneration {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EvictedGeneration")
            .field("count", &self.generations.len())
            .finish_non_exhaustive()
    }
}

/// Bob's pure post-quantum v3 local prekey store, retaining at most [`KEPT_GENERATIONS`] in steady
/// state (up to [`MAX_STORED_GENERATIONS`] during an in-flight rotating publish).
///
/// Accepting an initial message is strictly two-phase:
/// 1. [`accept_provisional`](Self::accept_provisional) validates bounds, checks the SPK-only
///    replay cache, and decapsulates **without** consuming the OPK or mutating replay state.
/// 2. Only after `first_message` decrypts, `cert_A` verifies, Bob issues a deniable implicit-KEM
///    challenge ([`ProvisionalAccept::issue_challenge`]), and Alice returns Flight-3 key
///    confirmation ([`PendingResponderChallenge::verify_confirm`]) does the caller invoke
///    [`confirm`](Self::confirm) to consume the OPK (if used) or record `SHA-512(ct_spk)` (if
///    SPK-only).
///
/// Operational-key (`DelegationCert`) rotation NEVER increments SPK `generation` and NEVER evicts
/// retained decapsulation keys; use [`resign_for_rotation`](Self::resign_for_rotation) to atomically
/// re-sign the active SPK and all outstanding OPK batch roots under the new `op_sk`.
#[derive(Default)]
pub struct LocalPrekeys {
    pub(crate) generations: VecDeque<Generation>,
    pub(crate) next_batch_id: u64,
}

impl ZeroizeOnDrop for LocalPrekeys {}

impl fmt::Debug for LocalPrekeys {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let total_batches: usize = self.generations.iter().map(|g| g.opk_batches.len()).sum();
        let total_opks: usize = self
            .generations
            .iter()
            .map(Generation::remaining_opk_count)
            .sum();
        let total_replay: usize = self
            .generations
            .iter()
            .map(|g| g.spk_only_replay.len())
            .sum();
        f.debug_struct("LocalPrekeys")
            .field("generations", &self.generations.len())
            .field("opk_batches", &total_batches)
            .field("remaining_opks", &total_opks)
            .field("spk_only_replay", &total_replay)
            .field("next_batch_id", &self.next_batch_id)
            .finish()
    }
}

impl LocalPrekeys {
    /// Construct an empty [`LocalPrekeys`] store.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Number of retained prekey generations.
    #[must_use]
    pub fn generation_count(&self) -> usize {
        self.generations.len()
    }

    /// Active (latest) SPK generation number, if any generation exists.
    #[must_use]
    pub fn current_generation(&self) -> Option<u64> {
        self.generations.back().map(|g| g.generation)
    }

    /// Active (latest) generation's `spk_id`, if any generation exists.
    #[must_use]
    pub fn current_spk_id(&self) -> Option<PrekeyId> {
        self.generations.back().map(|g| g.signed_prekey.id)
    }

    /// Whether any retained generation has `spk_id`.
    #[must_use]
    pub fn contains_spk_id(&self, id: &PrekeyId) -> bool {
        self.generations.iter().any(|g| g.signed_prekey.id == *id)
    }

    /// Whether any retained generation has generation number `generation`.
    #[must_use]
    pub fn contains_generation(&self, generation: u64) -> bool {
        self.generations.iter().any(|g| g.generation == generation)
    }

    /// Whether every retained generation belongs to `account_id` (always `true` when empty).
    #[must_use]
    pub fn all_generations_belong_to(&self, account_id: &AccountId) -> bool {
        self.generations.iter().all(|g| g.account_id == *account_id)
    }

    /// Whether `self` retains a local SPK owned by `account_id` matching `(generation, spk_id,
    /// spk_ek)`.
    #[must_use]
    pub fn contains_spk_record(
        &self,
        account_id: &AccountId,
        generation: u64,
        spk_id: &PrekeyId,
        spk_ek: &[u8],
    ) -> bool {
        self.generations.iter().any(|g| {
            g.account_id == *account_id
                && g.generation == generation
                && g.signed_prekey.id == *spk_id
                && g.signed_prekey.ek.as_slice() == spk_ek
        })
    }

    /// Whether `self` retains an OPK batch descriptor owned by `account_id` matching
    /// `(generation, batch_id, leaf_count, merkle_root)`.
    #[must_use]
    pub fn contains_batch_descriptor(
        &self,
        account_id: &AccountId,
        generation: u64,
        batch_id: u64,
        leaf_count: u32,
        merkle_root: &[u8],
    ) -> bool {
        self.generations.iter().any(|g| {
            g.account_id == *account_id
                && g.generation == generation
                && g.opk_batches.iter().any(|b| {
                    b.descriptor.batch_id == batch_id
                        && b.descriptor.leaf_count == leaf_count
                        && b.descriptor.merkle_root.as_slice() == merkle_root
                })
        })
    }

    /// Whether `self` retains a local OPK batch owned by `account_id` matching `published`'s
    /// descriptor AND every remaining local OPK key matches its corresponding leaf in `published`.
    #[must_use]
    pub fn contains_published_batch(
        &self,
        account_id: &AccountId,
        published: &PublishedOpkBatch,
    ) -> bool {
        self.generations.iter().any(|g| {
            g.account_id == *account_id
                && g.generation == published.generation
                && g.opk_batches.iter().any(|b| {
                    b.descriptor.batch_id == published.batch_id
                        && b.descriptor.leaf_count == published.leaf_count
                        && b.descriptor.merkle_root == published.merkle_root
                        && b.leaf_hashes == published.leaf_hashes
                        && b.remaining_opks.iter().all(|(id, (leaf_index, secret))| {
                            published
                                .opks
                                .get(*leaf_index as usize)
                                .is_some_and(|leaf| {
                                    leaf.leaf_index == *leaf_index
                                        && leaf.opk_id == *id
                                        && leaf.opk_ek.as_slice() == secret.ek.as_slice()
                                })
                        })
                })
        })
    }

    /// Number of remaining unused OPKs in the active (latest) generation.
    #[must_use]
    pub fn current_opk_count(&self) -> usize {
        self.generations
            .back()
            .map_or(0, Generation::remaining_opk_count)
    }

    /// Number of outstanding OPK batches in the active (latest) generation.
    #[must_use]
    pub fn current_opk_batch_count(&self) -> usize {
        self.generations.back().map_or(0, |g| g.opk_batches.len())
    }

    /// Remaining OPK headroom in the active generation before hitting [`MAX_ONE_TIME_PER_GENERATION`].
    #[must_use]
    pub fn remaining_opk_headroom(&self) -> usize {
        MAX_ONE_TIME_PER_GENERATION.saturating_sub(self.current_opk_count())
    }

    /// Outstanding batch IDs currently retained in `generation`.
    #[must_use]
    pub fn outstanding_batch_ids(&self, generation: u64) -> Vec<u64> {
        self.generations
            .iter()
            .find(|g| g.generation == generation)
            .map(|g| {
                g.opk_batches
                    .iter()
                    .map(|b| b.descriptor.batch_id)
                    .collect()
            })
            .unwrap_or_default()
    }

    /// Number of confirmed SPK-only replay digests currently recorded for `generation`.
    #[must_use]
    pub fn spk_only_replay_count(&self, generation: u64) -> Option<usize> {
        self.generations
            .iter()
            .find(|g| g.generation == generation)
            .map(|g| g.spk_only_replay.len())
    }

    /// Next monotonic `batch_id` that will be assigned (`>= 1`).
    #[must_use]
    pub fn next_batch_id(&self) -> u64 {
        self.next_batch_id.max(1)
    }

    /// Public descriptors and locally available private-leaf positions in the current generation.
    pub fn current_batch_inventory(&self) -> impl Iterator<Item = (BatchDescriptor, u64)> + '_ {
        self.generations
            .back()
            .into_iter()
            .flat_map(|g| g.opk_batches.iter())
            .map(|b| {
                let mask = b
                    .remaining_opks
                    .values()
                    .fold(0u64, |mask, (index, _)| mask | (1u64 << index));
                (b.descriptor, mask)
            })
    }

    /// Synchronize the local monotonic `batch_id` floor with the relay's `max_batch_id` watermark
    /// (preventing batch-ID replay rejections after a vault restore).
    pub fn advance_batch_id_floor(&mut self, relay_max_batch_id: u64) -> Result<()> {
        if relay_max_batch_id > MAX_SAFE_INTEGER {
            return Err(ErrorKind::MalformedState.into());
        }
        let next = relay_max_batch_id
            .checked_add(1)
            .filter(|&v| v <= MAX_SAFE_INTEGER)
            .ok_or(ErrorKind::MalformedState)?;
        if next > self.next_batch_id {
            self.next_batch_id = next;
        }
        Ok(())
    }

    /// The `spk_id` of the oldest generation that the next [`generate`](Self::generate) would
    /// evict, if `self.generations.len() >= KEPT_GENERATIONS`.
    #[must_use]
    pub fn oldest_evictable_spk_id(&self) -> Option<PrekeyId> {
        (self.generations.len() >= KEPT_GENERATIONS)
            .then(|| self.generations.front().map(|g| g.signed_prekey.id))
            .flatten()
    }

    fn retained_spk_ids_for_total(
        &self,
        total_len: usize,
        preserve_spk_ids: &[PrekeyId],
    ) -> Vec<PrekeyId> {
        let mut start = 0;
        while total_len.saturating_sub(start) > KEPT_GENERATIONS && start < self.generations.len() {
            if preserve_spk_ids.contains(&self.generations[start].signed_prekey.id) {
                break;
            }
            start += 1;
        }
        self.generations
            .iter()
            .skip(start)
            .map(|g| g.signed_prekey.id)
            .collect()
    }

    /// `spk_id`s that [`prune_to_kept`](Self::prune_to_kept) would retain without mutating `self`.
    #[must_use]
    pub fn retained_spk_ids_after_prune(&self, preserve_spk_ids: &[PrekeyId]) -> Vec<PrekeyId> {
        self.retained_spk_ids_for_total(self.generations.len(), preserve_spk_ids)
    }

    /// Existing `spk_id`s that [`prune_to_kept`](Self::prune_to_kept) would retain after pushing
    /// one new rotated generation on top of `self`.
    #[must_use]
    pub fn retained_spk_ids_after_rotation(&self, preserve_spk_ids: &[PrekeyId]) -> Vec<PrekeyId> {
        self.retained_spk_ids_for_total(self.generations.len() + 1, preserve_spk_ids)
    }

    /// Generate a new `ML-KEM-1024` SPK generation (auto-incrementing `generation` from the latest
    /// retained generation, starting at `1`) and an optional initial OPK batch (`0 <= opk_count <= 64`).
    ///
    /// Evicts generations beyond [`KEPT_GENERATIONS`].
    pub fn generate(
        &mut self,
        account_id: &AccountId,
        op_sk: &OpSecretKey,
        opk_count: usize,
    ) -> Result<PublishedGeneration> {
        Ok(self.generate_with_rollback(account_id, op_sk, opk_count)?.0)
    }

    /// Like [`generate`](Self::generate), returning any evicted oldest generation(s) so the caller
    /// can restore them via [`rollback_generation`](Self::rollback_generation) if publishing fails.
    pub fn generate_with_rollback(
        &mut self,
        account_id: &AccountId,
        op_sk: &OpSecretKey,
        opk_count: usize,
    ) -> Result<(PublishedGeneration, Option<EvictedGeneration>)> {
        let next_gen = self.next_generation_number()?;
        self.generate_inner(account_id, op_sk, next_gen, opk_count, KEPT_GENERATIONS)
    }

    /// Generate a new SPK generation WITHOUT evicting the oldest of [`KEPT_GENERATIONS`] yet
    /// (allowing up to [`MAX_STORED_GENERATIONS`] while `PublishV3` is in flight). Call
    /// [`prune_to_kept`](Self::prune_to_kept) once the relay confirms the publish.
    pub fn generate_pending(
        &mut self,
        account_id: &AccountId,
        op_sk: &OpSecretKey,
        opk_count: usize,
    ) -> Result<(PublishedGeneration, Option<EvictedGeneration>)> {
        let next_gen = self.next_generation_number()?;
        self.generate_inner(
            account_id,
            op_sk,
            next_gen,
            opk_count,
            MAX_STORED_GENERATIONS,
        )
    }

    /// Like [`generate_pending`](Self::generate_pending), using an explicit strictly higher
    /// `generation` counter (`generation > current_generation`, `1..=MAX_SAFE_INTEGER`) when
    /// reconciling with the relay.
    pub fn generate_pending_with_generation(
        &mut self,
        account_id: &AccountId,
        op_sk: &OpSecretKey,
        generation: u64,
        opk_count: usize,
    ) -> Result<(PublishedGeneration, Option<EvictedGeneration>)> {
        self.generate_inner(
            account_id,
            op_sk,
            generation,
            opk_count,
            MAX_STORED_GENERATIONS,
        )
    }

    fn fingerprints(&self) -> BTreeSet<KemFingerprint> {
        self.generations
            .iter()
            .flat_map(Generation::fingerprints)
            .collect()
    }

    fn next_generation_number(&self) -> Result<u64> {
        let next = self
            .generations
            .back()
            .map_or(1, |g| g.generation.saturating_add(1));
        handshake::validate_seq(next)?;
        Ok(next)
    }

    fn allocate_batch_id_preview(&self) -> Result<(u64, u64)> {
        let candidate = self.next_batch_id.max(1);
        handshake::validate_seq(candidate)?;
        let next_after = candidate
            .checked_add(1)
            .filter(|&v| v <= MAX_SAFE_INTEGER)
            .ok_or(ErrorKind::MalformedState)?;
        Ok((candidate, next_after))
    }

    fn generate_inner(
        &mut self,
        account_id: &AccountId,
        op_sk: &OpSecretKey,
        generation: u64,
        opk_count: usize,
        max_generations: usize,
    ) -> Result<(PublishedGeneration, Option<EvictedGeneration>)> {
        handshake::validate_seq(generation)?;
        if let Some(latest) = self.generations.back()
            && generation <= latest.generation
        {
            return Err(ErrorKind::MalformedState.into());
        }
        if self
            .generations
            .back()
            .is_some_and(|g| g.account_id != *account_id)
        {
            return Err(ErrorKind::UnexpectedIdentity.into());
        }
        if opk_count > MAX_OPK_BATCH_SIZE {
            return Err(ErrorKind::InvalidBatchSize.into());
        }

        // Perform ALL fallible keygen and signing BEFORE mutating `self`.
        let (spk_ek, spk_seed) = kem::generate_keypair()?;
        let computed_spk_id = spk_id(spk_ek.as_slice())?;
        let spk_msg =
            spk_signing_bytes(account_id, generation, &computed_spk_id, spk_ek.as_slice())?;
        let spk_sig = op_sk.try_sign(SPK_SIGN_CONTEXT, &spk_msg)?;
        let published_spk = PublishedSpk {
            generation,
            spk_id: computed_spk_id,
            spk_ek: spk_ek.clone(),
            signature: spk_sig,
        };
        let spk_secret = PrekeySecret {
            id: computed_spk_id,
            ek: spk_ek,
            seed: spk_seed,
        };

        let (opk_batch_state, published_batch, new_next_batch_id) = if opk_count > 0 {
            let (batch_id, next_after) = self.allocate_batch_id_preview()?;
            let (state, published) =
                mint_opk_batch(account_id, op_sk, generation, batch_id, opk_count)?;
            (Some(state), Some(published), Some(next_after))
        } else {
            (None, None, None)
        };

        let mut inventory = self.fingerprints();
        if !inventory.insert(KemFingerprint::from_ek(&spk_secret.ek)) {
            return Err(ErrorKind::MalformedState.into());
        }
        if let Some(batch) = &opk_batch_state {
            batch.add_fingerprints(&mut inventory)?;
        }

        // All fallible work succeeded; commit atomically.
        let mut evicted_list = Vec::new();
        while self.generations.len() >= max_generations {
            if let Some(old) = self.generations.pop_front() {
                evicted_list.push(old);
            }
        }
        let evicted = (!evicted_list.is_empty()).then_some(EvictedGeneration {
            generations: evicted_list,
        });

        let mut opk_batches = Vec::new();
        if let Some(batch) = opk_batch_state {
            opk_batches.push(batch);
        }
        if let Some(next_id) = new_next_batch_id {
            self.next_batch_id = next_id;
        }
        self.generations.push_back(Generation {
            account_id: *account_id,
            generation,
            signed_prekey: spk_secret,
            opk_batches,
            spk_only_replay: BTreeSet::new(),
            any_opk_consumed: false,
        });

        Ok((
            PublishedGeneration {
                spk: published_spk,
                opk_batch: published_batch,
            },
            evicted,
        ))
    }

    /// Mint and sign one new RFC 9162 OPK batch (`1 <= opk_count <= 64`) in the active (latest)
    /// generation for `RefillPrekeysV3`, without rotating the SPK.
    ///
    /// Atomic: performs all key generation and signing before mutating `self`.
    pub fn add_opk_batch(
        &mut self,
        account_id: &AccountId,
        op_sk: &OpSecretKey,
        opk_count: usize,
    ) -> Result<PublishedOpkBatch> {
        if opk_count == 0 || opk_count > MAX_OPK_BATCH_SIZE {
            return Err(ErrorKind::InvalidBatchSize.into());
        }
        let latest = self.generations.back().ok_or(ErrorKind::PrekeyNotFound)?;
        if latest.opk_batches.len() >= MAX_OPK_BATCHES_PER_GENERATION
            || latest.remaining_opk_count().saturating_add(opk_count) > MAX_ONE_TIME_PER_GENERATION
        {
            return Err(ErrorKind::BatchLimitReached.into());
        }
        if latest.account_id != *account_id {
            return Err(ErrorKind::UnexpectedIdentity.into());
        }
        let generation = latest.generation;
        let (batch_id, next_after) = self.allocate_batch_id_preview()?;
        let (state, published) =
            mint_opk_batch(account_id, op_sk, generation, batch_id, opk_count)?;

        state.add_fingerprints(&mut self.fingerprints())?;
        self.next_batch_id = next_after;
        self.generations
            .back_mut()
            .expect("latest generation checked above")
            .opk_batches
            .push(state);
        Ok(published)
    }

    /// Retract an unpublished OPK batch `(generation, batch_id)` when `RefillPrekeysV3` is
    /// definitively refused by the relay (only if none of its leaves were consumed).
    pub fn retract_opk_batch(&mut self, generation: u64, batch_id: u64) -> bool {
        let Some(gen_state) = self
            .generations
            .iter_mut()
            .find(|g| g.generation == generation)
        else {
            return false;
        };
        let Some(pos) = gen_state.opk_batches.iter().position(|b| {
            b.descriptor.batch_id == batch_id && b.remaining_opks.len() == b.leaf_hashes.len()
        }) else {
            return false;
        };
        gen_state.opk_batches.remove(pos);
        true
    }

    /// Re-sign the active (latest) generation's SPK under `new_op_sk` during `DelegationCert`
    /// rotation, preserving `generation` and the SPK decapsulation key unchanged.
    pub fn resign_active_spk(
        &self,
        account_id: &AccountId,
        new_op_sk: &OpSecretKey,
    ) -> Result<PublishedSpk> {
        let latest = self.generations.back().ok_or(ErrorKind::PrekeyNotFound)?;
        if latest.account_id != *account_id {
            return Err(ErrorKind::UnexpectedIdentity.into());
        }
        let spk = &latest.signed_prekey;
        let msg = spk_signing_bytes(account_id, latest.generation, &spk.id, spk.ek.as_slice())?;
        let signature = new_op_sk.try_sign(SPK_SIGN_CONTEXT, &msg)?;
        Ok(PublishedSpk {
            generation: latest.generation,
            spk_id: spk.id,
            spk_ek: spk.ek.clone(),
            signature,
        })
    }

    /// Re-sign every outstanding OPK batch Merkle root in the active (latest) generation under
    /// `new_op_sk` during `DelegationCert` rotation, preserving `generation`, `batch_id`,
    /// `leaf_count`, `merkle_root`, and all remaining OPK decapsulation seeds unchanged.
    pub fn resign_opk_batches(
        &self,
        account_id: &AccountId,
        trusted_op_pk: &OpPublicKey,
        new_op_sk: &OpSecretKey,
    ) -> Result<Vec<ResignedOpkBatch>> {
        let latest = self.generations.back().ok_or(ErrorKind::PrekeyNotFound)?;
        if latest.account_id != *account_id {
            return Err(ErrorKind::UnexpectedIdentity.into());
        }
        let mut resigned = Vec::with_capacity(latest.opk_batches.len());
        for batch in &latest.opk_batches {
            if &batch.signer != trusted_op_pk {
                return Err(ErrorKind::UnexpectedIdentity.into());
            }
            let signing_input = batch.descriptor.signing_bytes(account_id);
            let batch_signature = new_op_sk.try_sign(OPK_BATCH_SIGN_CONTEXT, &signing_input)?;
            resigned.push(ResignedOpkBatch {
                generation: latest.generation,
                batch_id: batch.descriptor.batch_id,
                leaf_count: batch.descriptor.leaf_count,
                merkle_root: batch.descriptor.merkle_root,
                batch_signature,
            });
        }
        Ok(resigned)
    }

    /// Atomically produce all prekey re-signatures required by `PublishV3` on `DelegationCert`
    /// rotation: the active SPK plus every outstanding OPK batch root in the active generation.
    pub fn resign_for_rotation(
        &self,
        account_id: &AccountId,
        trusted_op_pk: &OpPublicKey,
        new_op_sk: &OpSecretKey,
    ) -> Result<RotationResignature> {
        let spk = self.resign_active_spk(account_id, new_op_sk)?;
        let opk_batches = self.resign_opk_batches(account_id, trusted_op_pk, new_op_sk)?;
        Ok(RotationResignature { spk, opk_batches })
    }

    /// Advance the local batch attestations when the relay promotes a new signing key.
    /// A fresh-generation install may already have minted batches with the promoted key.
    pub fn promote_batch_signer(
        &mut self,
        account_id: &AccountId,
        previous: &OpPublicKey,
        promoted: &OpSecretKey,
    ) -> Result<()> {
        let next = promoted.public_key();
        let Some(generation) = self.generations.back_mut() else {
            return Ok(());
        };
        if generation.account_id != *account_id {
            return Err(ErrorKind::UnexpectedIdentity.into());
        }
        let mut replacements = Vec::new();
        for (index, batch) in generation.opk_batches.iter().enumerate() {
            if batch.signer == next {
                continue;
            }
            if &batch.signer != previous {
                return Err(ErrorKind::UnexpectedIdentity.into());
            }
            replacements.push((
                index,
                promoted.try_sign(
                    OPK_BATCH_SIGN_CONTEXT,
                    &batch.descriptor.signing_bytes(account_id),
                )?,
            ));
        }
        for (index, sig) in replacements {
            generation.opk_batches[index].signer = next.clone();
            generation.opk_batches[index].signature = sig;
        }
        Ok(())
    }

    /// Prune excess generations older than [`KEPT_GENERATIONS`] once a rotating publish has been
    /// confirmed on the relay, preserving any generation whose `spk_id` appears in
    /// `preserve_spk_ids`.
    pub fn prune_to_kept(&mut self, preserve_spk_ids: &[PrekeyId]) {
        while self.generations.len() > KEPT_GENERATIONS {
            let Some(front) = self.generations.front() else {
                break;
            };
            if preserve_spk_ids.contains(&front.signed_prekey.id) {
                break;
            }
            self.generations.pop_front();
        }
    }

    /// Pop an unconfirmed latest generation whose `spk_id` does not match the relay's live
    /// `keep_spk_id` (used when reconciling an interrupted publish that never reached the relay).
    pub fn pop_unconfirmed_latest_if_not(&mut self, keep_spk_id: &PrekeyId) -> bool {
        self.pop_unconfirmed_latest_if_not_with_rollback(keep_spk_id)
            .is_some()
    }

    /// Like [`Self::pop_unconfirmed_latest_if_not`], returning the removed unconfirmed generation
    /// wrapped in [`EvictedGeneration`] so the caller can restore it via
    /// [`Self::restore_unconfirmed_latest`] if a subsequent follow-up step fails.
    pub fn pop_unconfirmed_latest_if_not_with_rollback(
        &mut self,
        keep_spk_id: &PrekeyId,
    ) -> Option<EvictedGeneration> {
        if self
            .generations
            .back()
            .is_some_and(|g| g.signed_prekey.id != *keep_spk_id && !g.has_confirmed_activity())
        {
            self.generations.pop_back().map(|g| EvictedGeneration {
                generations: vec![g],
            })
        } else {
            None
        }
    }

    /// Restore an unconfirmed latest generation previously removed by
    /// [`Self::pop_unconfirmed_latest_if_not_with_rollback`].
    ///
    /// Validates capacity, account identity, strictly ascending generation ordering, key
    /// fingerprints, and batch ID invariants atomically before mutating `self`.
    pub fn restore_unconfirmed_latest(&mut self, popped: EvictedGeneration) {
        if popped.generations.is_empty()
            || self.generations.len() + popped.generations.len() > MAX_STORED_GENERATIONS
        {
            return;
        }
        let mut retained_keys = self.fingerprints();
        let mut retained_batches: BTreeSet<u64> = self
            .generations
            .iter()
            .flat_map(|g| g.opk_batches.iter().map(|b| b.descriptor.batch_id))
            .collect();
        let mut expected_account = self.generations.front().map(|g| g.account_id);
        let mut prev_generation = self.generations.back().map_or(0, |g| g.generation);
        for generation in &popped.generations {
            if let Some(acct) = expected_account {
                if generation.account_id != acct {
                    return;
                }
            } else {
                expected_account = Some(generation.account_id);
            }
            if generation.generation == 0 || generation.generation <= prev_generation {
                return;
            }
            prev_generation = generation.generation;
            for fp in generation.fingerprints() {
                if !retained_keys.insert(fp) {
                    return;
                }
            }
            for batch in &generation.opk_batches {
                let id = batch.descriptor.batch_id;
                if id == 0
                    || self.next_batch_id == 0
                    || id >= self.next_batch_id
                    || !retained_batches.insert(id)
                {
                    return;
                }
            }
        }
        for generation in popped.generations {
            self.generations.push_back(generation);
        }
    }

    /// Roll back an unpublished latest generation matching `spk_id` (provided no initial message
    /// has been confirmed against it), restoring `evicted` to the front if present.
    ///
    /// Validates the resulting generation order, account identity, batch IDs, key fingerprints,
    /// and retention cap atomically before modifying inventory, returning `false` without mutating
    /// `self` if `evicted` is incompatible.
    pub fn rollback_generation(
        &mut self,
        spk_id_to_drop: &PrekeyId,
        evicted: Option<EvictedGeneration>,
    ) -> bool {
        let Some(removed) = self.generations.back() else {
            return false;
        };
        if removed.signed_prekey.id != *spk_id_to_drop || removed.has_confirmed_activity() {
            return false;
        }
        let removed_account = removed.account_id;
        let removed_generation = removed.generation;
        let remaining_len = self.generations.len() - 1;
        if let Some(ref evicted) = evicted {
            if remaining_len + evicted.generations.len() > MAX_STORED_GENERATIONS {
                return false;
            }
            let remaining = self.generations.iter().take(remaining_len);
            let mut retained_keys = BTreeSet::new();
            let mut retained_batches = BTreeSet::new();
            let mut first_remaining_gen: Option<u64> = None;
            let mut expected_account = removed_account;
            for g in remaining {
                if first_remaining_gen.is_none() {
                    first_remaining_gen = Some(g.generation);
                    expected_account = g.account_id;
                }
                retained_keys.extend(g.fingerprints());
                retained_batches.extend(g.opk_batches.iter().map(|b| b.descriptor.batch_id));
            }
            let upper_bound_gen = first_remaining_gen.unwrap_or(removed_generation);
            let mut prev_evicted_gen = 0u64;
            for generation in &evicted.generations {
                if generation.account_id != expected_account
                    || generation.generation == 0
                    || generation.generation <= prev_evicted_gen
                    || generation.generation >= upper_bound_gen
                {
                    return false;
                }
                prev_evicted_gen = generation.generation;
                for fp in generation.fingerprints() {
                    if !retained_keys.insert(fp) {
                        return false;
                    }
                }
                for batch in &generation.opk_batches {
                    let id = batch.descriptor.batch_id;
                    if id == 0
                        || self.next_batch_id == 0
                        || id >= self.next_batch_id
                        || !retained_batches.insert(id)
                    {
                        return false;
                    }
                }
            }
        }
        self.generations.pop_back();
        if let Some(evicted) = evicted {
            for generation in evicted.generations.into_iter().rev() {
                self.generations.push_front(generation);
            }
        }
        true
    }

    /// Bob's provisional Stage-1 responder path (§5.2): validate outer `InitialMessage` bounds,
    /// check OPK availability OR SPK-only replay cache, decapsulate `ct_spk` (+ optional `ct_opk`),
    /// compute `TH_pre` & `AD`, and derive [`Agreement`] **without mutating `self`**.
    ///
    /// - If `message` uses an OPK, the OPK is looked up in the SAME generation as `spk_id` and is
    ///   **not** removed until [`confirm`](Self::confirm) is called after `first_message` decrypts
    ///   and Stage-2 sender auth (`cert_A` + `sig_A`) succeeds.
    /// - If `message` is SPK-only, checks `SHA-512(ct_spk)` against the generation's bounded
    ///   `spk_only_replay` cache (`MAX_CONFIRMED_PER_GENERATION`) without inserting it until
    ///   [`confirm`](Self::confirm).
    pub fn accept_provisional(
        &self,
        bob_root_pk: &RootPublicKey,
        audience: &str,
        message: &InitialMessage,
    ) -> Result<ProvisionalAccept> {
        handshake::validate_audience(audience)?;
        message.validate()?;

        let generation = self
            .generations
            .iter()
            .find(|g| {
                g.signed_prekey.id == message.spk_id && g.account_id == bob_root_pk.account_id()
            })
            .ok_or(ErrorKind::PrekeyNotFound)?;

        let (opk_secret, spk_only_replay_digest) = match (&message.opk_id, &message.ct_opk) {
            (Some(id), Some(_)) => {
                let secret = generation
                    .find_opk(id)
                    .ok_or(ErrorKind::OneTimePrekeyNotFound)?;
                (Some(secret), None)
            }
            (None, None) => {
                let digest = message.spk_replay_digest();
                if generation.spk_only_replay.contains(&digest) {
                    return Err(ErrorKind::Replayed.into());
                }
                if generation.spk_only_replay.len() >= MAX_CONFIRMED_PER_GENERATION {
                    return Err(ErrorKind::ReplayCacheFull.into());
                }
                (None, Some(digest))
            }
            _ => return Err(ErrorKind::InvalidCiphertext.into()),
        };

        let ss_spk = kem::decapsulate(&generation.signed_prekey.seed, message.ct_spk.as_slice())?;
        let ss_opk = match (opk_secret, &message.ct_opk) {
            (Some(secret), Some(ct_opk)) => {
                Some(kem::decapsulate(&secret.seed, ct_opk.as_slice())?)
            }
            (None, None) => None,
            _ => return Err(ErrorKind::InvalidCiphertext.into()),
        };

        let bob_account_id = bob_root_pk.account_id();
        let handshake_id = message.handshake_id();
        let opk_tuple = match (&message.opk_id, &message.ct_opk) {
            (Some(id), Some(ct)) => Some((id, ct.as_ref())),
            _ => None,
        };
        let th_pre = compute_th_pre(
            audience,
            &message.sender_account_id,
            &bob_account_id,
            bob_root_pk,
            &message.manifest_digest,
            &message.spk_id,
            &message.ct_spk,
            opk_tuple,
            &message.ek_a1,
        )?;
        let agreement = handshake::derive_agreement(
            &message.sender_account_id,
            &bob_account_id,
            handshake_id,
            th_pre,
            &ss_spk,
            ss_opk.as_deref(),
        );

        Ok(ProvisionalAccept {
            agreement,
            sender_account_id: message.sender_account_id,
            prekey_record: PrekeyConfirmRecord {
                recipient: bob_account_id,
                generation: generation.generation,
                spk_id: message.spk_id,
                opk_id: message.opk_id,
                spk_only_replay_digest,
            },
            peer_ek_a1: message.ek_a1.clone(),
        })
    }

    /// If confirming `record` uses an OPK in a retained batch, returns
    /// `Some((generation, batch_id, opk_id, remaining_count))`.
    #[must_use]
    pub fn opk_batch_usage_for_record(
        &self,
        record: &PrekeyConfirmRecord,
    ) -> Option<(u64, u64, PrekeyId, usize)> {
        let opk_id = record.opk_id.as_ref()?;
        let generation = self.generations.iter().find(|g| {
            g.signed_prekey.id == record.spk_id
                && g.generation == record.generation
                && g.account_id == record.recipient
        })?;
        generation
            .opk_batches
            .iter()
            .find(|b| b.remaining_opks.contains_key(opk_id))
            .map(|b| {
                (
                    generation.generation,
                    b.descriptor.batch_id,
                    *opk_id,
                    b.remaining_opks.len(),
                )
            })
    }

    /// If confirming `accepted` uses an OPK in a retained batch, returns
    /// `Some((generation, batch_id, opk_id, remaining_count))`.
    #[must_use]
    pub fn opk_batch_usage(
        &self,
        accepted: &AuthenticatedAccept,
    ) -> Option<(u64, u64, PrekeyId, usize)> {
        self.opk_batch_usage_for_record(&accepted.prekey_record)
    }

    /// If confirming `record` would consume the final remaining OPK of an outstanding batch
    /// (causing that batch to be pruned), returns `Some((generation, batch_id))`.
    #[must_use]
    pub fn would_exhaust_opk_batch_for_record(
        &self,
        record: &PrekeyConfirmRecord,
    ) -> Option<(u64, u64)> {
        self.opk_batch_usage_for_record(record)
            .filter(|&(_, _, _, remaining)| remaining == 1)
            .map(|(generation, batch_id, _, _)| (generation, batch_id))
    }

    /// If confirming `accepted` would consume the final remaining OPK of an outstanding batch
    /// (causing that batch to be pruned), returns `Some((generation, batch_id))`.
    #[must_use]
    pub fn would_exhaust_opk_batch(&self, accepted: &AuthenticatedAccept) -> Option<(u64, u64)> {
        self.would_exhaust_opk_batch_for_record(&accepted.prekey_record)
    }

    /// If `provisional` is SPK-only (no OPK), returns
    /// `Some((generation, replay_digest, current_replay_count))`.
    #[must_use]
    pub fn spk_only_replay_usage(
        &self,
        provisional: &ProvisionalAccept,
    ) -> Option<(u64, [u8; 64], usize)> {
        let record = &provisional.prekey_record;
        let digest = record.spk_only_replay_digest?;
        let generation = self.generations.iter().find(|g| {
            g.signed_prekey.id == record.spk_id
                && g.generation == record.generation
                && g.account_id == record.recipient
        })?;
        Some((
            generation.generation,
            digest,
            generation.spk_only_replay.len(),
        ))
    }

    /// Read-only preflight verifying that [`confirm`](Self::confirm) will succeed for `record`
    /// (generation still retained, OPK still unused or SPK-only replay digest not yet seen and
    /// replay cache below [`MAX_CONFIRMED_PER_GENERATION`]).
    pub fn check_confirmable(&self, record: &PrekeyConfirmRecord) -> Result<()> {
        let generation = self
            .generations
            .iter()
            .find(|g| {
                g.signed_prekey.id == record.spk_id
                    && g.generation == record.generation
                    && g.account_id == record.recipient
            })
            .ok_or(ErrorKind::PrekeyNotFound)?;
        if let Some(opk_id) = &record.opk_id {
            if generation.find_opk(opk_id).is_none() {
                return Err(ErrorKind::OneTimePrekeyNotFound.into());
            }
        } else {
            let digest = record
                .spk_only_replay_digest
                .ok_or(ErrorKind::MalformedState)?;
            if generation.spk_only_replay.contains(&digest) {
                return Err(ErrorKind::Replayed.into());
            }
            if generation.spk_only_replay.len() >= MAX_CONFIRMED_PER_GENERATION {
                return Err(ErrorKind::ReplayCacheFull.into());
            }
        }
        Ok(())
    }

    /// Commit a previously accepted [`AuthenticatedAccept`] strictly AFTER Flight 3 key
    /// confirmation verified:
    ///
    /// - If OPK-based: deletes the OPK seed from its batch (pruning the batch if exhausted); does
    ///   not add to `spk_only_replay`.
    /// - If SPK-only: records `SHA-512(ct_spk)` in the generation's `spk_only_replay` cache
    ///   (failing with [`ErrorKind::Replayed`] if already present or [`ErrorKind::ReplayCacheFull`]
    ///   if at [`MAX_CONFIRMED_PER_GENERATION`]).
    pub fn confirm(&mut self, accepted: AuthenticatedAccept) -> Result<ConfirmedAccept> {
        let record = &accepted.prekey_record;
        let generation = self
            .generations
            .iter_mut()
            .find(|g| {
                g.signed_prekey.id == record.spk_id
                    && g.generation == record.generation
                    && g.account_id == record.recipient
            })
            .ok_or(ErrorKind::PrekeyNotFound)?;
        if let Some(opk_id) = &record.opk_id {
            if !generation.remove_opk(opk_id) {
                return Err(ErrorKind::OneTimePrekeyNotFound.into());
            }
        } else {
            let digest = record
                .spk_only_replay_digest
                .ok_or(ErrorKind::MalformedState)?;
            if generation.spk_only_replay.contains(&digest) {
                return Err(ErrorKind::Replayed.into());
            }
            if generation.spk_only_replay.len() >= MAX_CONFIRMED_PER_GENERATION {
                return Err(ErrorKind::ReplayCacheFull.into());
            }
            generation.spk_only_replay.insert(digest);
        }
        Ok(ConfirmedAccept(accepted))
    }
}

fn mint_opk_batch(
    account_id: &AccountId,
    op_sk: &OpSecretKey,
    generation: u64,
    batch_id: u64,
    opk_count: usize,
) -> Result<(OpkBatchState, PublishedOpkBatch)> {
    debug_assert!((1..=MAX_OPK_BATCH_SIZE).contains(&opk_count));
    let leaf_count = u32::try_from(opk_count).expect("opk_count <= 64 fits in u32");

    let mut eks_for_tree: Vec<Box<[u8; ML_KEM_1024_EK_LENGTH]>> = Vec::with_capacity(opk_count);
    let mut leaves = Vec::with_capacity(opk_count);
    let mut remaining_opks = BTreeMap::new();

    for idx in 0..opk_count {
        let leaf_index = u32::try_from(idx).expect("idx < 64 fits in u32");
        let (ek, seed) = kem::generate_keypair()?;
        let id = opk_id(ek.as_slice())?;
        eks_for_tree.push(ek.clone());
        leaves.push(PublishedOpkLeaf {
            leaf_index,
            opk_id: id,
            opk_ek: ek.clone(),
        });
        if remaining_opks
            .insert(id, (leaf_index, PrekeySecret { id, ek, seed }))
            .is_some()
        {
            return Err(ErrorKind::MalformedState.into());
        }
    }

    let ek_slices: Vec<&[u8]> = eks_for_tree.iter().map(|b| b.as_slice()).collect();
    let tree = OpkMerkleTree::from_opk_eks(&ek_slices)?;
    let merkle_root = tree.root();
    let leaf_hashes = tree.leaf_hashes().to_vec();

    let signing_input =
        opk_batch_signing_bytes(account_id, generation, batch_id, leaf_count, &merkle_root);
    let batch_signature = op_sk.try_sign(OPK_BATCH_SIGN_CONTEXT, &signing_input)?;

    let state = OpkBatchState {
        descriptor: BatchDescriptor {
            generation,
            batch_id,
            leaf_count,
            merkle_root,
        },
        leaf_hashes: leaf_hashes.clone(),
        signer: op_sk.public_key(),
        signature: batch_signature.clone(),
        remaining_opks,
    };
    let published = PublishedOpkBatch {
        generation,
        batch_id,
        leaf_count,
        merkle_root,
        leaf_hashes,
        opks: leaves,
        batch_signature,
    };
    Ok((state, published))
}

#[cfg(any(feature = "serde", feature = "prost", feature = "prost-protoc"))]
pub(crate) struct ValidatedSecretInput {
    pub(crate) id: PrekeyId,
    pub(crate) ek: Box<[u8; ML_KEM_1024_EK_LENGTH]>,
    pub(crate) seed: Zeroizing<[u8; ML_KEM_1024_SEED_LENGTH]>,
}

#[cfg(any(feature = "serde", feature = "prost", feature = "prost-protoc"))]
pub(crate) struct ValidatedBatchInput {
    pub(crate) batch_id: u64,
    pub(crate) leaf_count: u32,
    pub(crate) merkle_root: [u8; MERKLE_HASH_LENGTH],
    leaf_hashes: Vec<[u8; MERKLE_HASH_LENGTH]>,
    signer: OpPublicKey,
    signature: OpSignature,
    remaining_opks: Vec<(u32, ValidatedSecretInput)>,
}

#[cfg(any(feature = "serde", feature = "prost", feature = "prost-protoc"))]
pub(crate) struct ValidatedGenerationInput {
    account_id: AccountId,
    any_opk_consumed: bool,
    pub(crate) generation: u64,
    pub(crate) signed_prekey: ValidatedSecretInput,
    pub(crate) opk_batches: Vec<ValidatedBatchInput>,
    pub(crate) spk_only_replay: BTreeSet<[u8; REPLAY_DIGEST_LENGTH]>,
}

/// Shared validator for both `serde` and `prost` deserialization of [`LocalPrekeys`].
#[cfg(any(feature = "serde", feature = "prost", feature = "prost-protoc"))]
pub(crate) fn build_validated_local_prekeys(
    raw_generations: Vec<ValidatedGenerationInput>,
    next_batch_id: u64,
) -> Result<LocalPrekeys> {
    if raw_generations.len() > MAX_STORED_GENERATIONS {
        return Err(ErrorKind::MalformedState.into());
    }
    if next_batch_id > MAX_SAFE_INTEGER {
        return Err(ErrorKind::MalformedState.into());
    }

    let mut fingerprints = BTreeSet::new();
    let mut seen_batch_ids = BTreeSet::new();
    let mut last_generation: u64 = 0;
    let mut max_seen_batch_id: u64 = 0;
    let mut generations = VecDeque::with_capacity(raw_generations.len());

    for raw_gen in raw_generations {
        handshake::validate_seq(raw_gen.generation)?;
        if generations
            .back()
            .is_some_and(|g: &Generation| g.account_id != raw_gen.account_id)
            || raw_gen.generation <= last_generation
        {
            return Err(ErrorKind::MalformedState.into());
        }
        last_generation = raw_gen.generation;

        // Validate SPK seed -> ek -> spk_id consistency.
        let derived_spk_ek = kem::derive_ek(&raw_gen.signed_prekey.seed);
        if !bool::from(
            derived_spk_ek
                .as_slice()
                .ct_eq(raw_gen.signed_prekey.ek.as_slice()),
        ) {
            return Err(ErrorKind::MalformedState.into());
        }
        let derived_spk_id = spk_id(raw_gen.signed_prekey.ek.as_slice())
            .map_err(|e| Error::new(ErrorKind::MalformedState, e))?;
        if !bool::from(
            derived_spk_id
                .as_slice()
                .ct_eq(raw_gen.signed_prekey.id.as_slice()),
        ) {
            return Err(ErrorKind::MalformedState.into());
        }
        if !fingerprints.insert(KemFingerprint::from_ek(&derived_spk_ek)) {
            return Err(ErrorKind::MalformedState.into());
        }

        if raw_gen.opk_batches.len() > MAX_OPK_BATCHES_PER_GENERATION
            || raw_gen.spk_only_replay.len() > MAX_CONFIRMED_PER_GENERATION
        {
            return Err(ErrorKind::MalformedState.into());
        }

        let mut total_gen_opks = 0usize;
        let mut opk_batches = Vec::with_capacity(raw_gen.opk_batches.len());

        for raw_batch in raw_gen.opk_batches {
            handshake::validate_seq(raw_batch.batch_id)?;
            if !seen_batch_ids.insert(raw_batch.batch_id) {
                return Err(ErrorKind::MalformedState.into());
            }
            if raw_batch.batch_id > max_seen_batch_id {
                max_seen_batch_id = raw_batch.batch_id;
            }
            let leaf_count = raw_batch.leaf_count as usize;
            if leaf_count == 0
                || leaf_count > MAX_OPK_BATCH_SIZE
                || raw_batch.leaf_hashes.len() != leaf_count
                || (!raw_gen.any_opk_consumed && raw_batch.remaining_opks.len() != leaf_count)
                || raw_batch.remaining_opks.is_empty()
                || raw_batch.remaining_opks.len() > leaf_count
            {
                return Err(ErrorKind::MalformedState.into());
            }
            total_gen_opks = total_gen_opks.saturating_add(raw_batch.remaining_opks.len());
            if total_gen_opks > MAX_ONE_TIME_PER_GENERATION {
                return Err(ErrorKind::MalformedState.into());
            }

            let descriptor = BatchDescriptor {
                generation: raw_gen.generation,
                batch_id: raw_batch.batch_id,
                leaf_count: raw_batch.leaf_count,
                merkle_root: raw_batch.merkle_root,
            };
            if pq_identity::mth_from_leaf_hashes(&raw_batch.leaf_hashes)
                .map_err(|e| Error::new(ErrorKind::MalformedState, e))?
                != descriptor.merkle_root
            {
                return Err(ErrorKind::MalformedState.into());
            }
            raw_batch
                .signer
                .verify(
                    OPK_BATCH_SIGN_CONTEXT,
                    &descriptor.signing_bytes(&raw_gen.account_id),
                    raw_batch.signature.as_slice(),
                )
                .map_err(|e| Error::new(ErrorKind::MalformedState, e))?;
            let mut occupied = BTreeSet::new();
            let mut remaining_opks = BTreeMap::new();
            for (index, raw_opk) in raw_batch.remaining_opks {
                let derived_ek = kem::derive_ek(&raw_opk.seed);
                if !bool::from(derived_ek.as_slice().ct_eq(raw_opk.ek.as_slice())) {
                    return Err(ErrorKind::MalformedState.into());
                }
                let derived_id = opk_id(raw_opk.ek.as_slice())
                    .map_err(|e| Error::new(ErrorKind::MalformedState, e))?;
                if !bool::from(derived_id.as_slice().ct_eq(raw_opk.id.as_slice())) {
                    return Err(ErrorKind::MalformedState.into());
                }
                let hash = pq_identity::opk_leaf_hash(index, &derived_id, derived_ek.as_slice())
                    .map_err(|e| Error::new(ErrorKind::MalformedState, e))?;
                if raw_batch.leaf_hashes.get(index as usize) != Some(&hash)
                    || !occupied.insert(index)
                    || !fingerprints.insert(KemFingerprint::from_ek(&derived_ek))
                {
                    return Err(ErrorKind::MalformedState.into());
                }
                remaining_opks.insert(
                    derived_id,
                    (
                        index,
                        PrekeySecret {
                            id: derived_id,
                            ek: raw_opk.ek,
                            seed: raw_opk.seed,
                        },
                    ),
                );
            }

            opk_batches.push(OpkBatchState {
                descriptor,
                leaf_hashes: raw_batch.leaf_hashes,
                signer: raw_batch.signer,
                signature: raw_batch.signature,
                remaining_opks,
            });
        }

        generations.push_back(Generation {
            account_id: raw_gen.account_id,
            generation: raw_gen.generation,
            signed_prekey: PrekeySecret {
                id: derived_spk_id,
                ek: raw_gen.signed_prekey.ek,
                seed: raw_gen.signed_prekey.seed,
            },
            opk_batches,
            spk_only_replay: raw_gen.spk_only_replay,
            any_opk_consumed: raw_gen.any_opk_consumed,
        });
    }

    if next_batch_id != 0 && next_batch_id <= max_seen_batch_id {
        return Err(ErrorKind::MalformedState.into());
    }
    let normalized_next_batch = if next_batch_id == 0 && max_seen_batch_id > 0 {
        max_seen_batch_id
            .checked_add(1)
            .filter(|&v| v <= MAX_SAFE_INTEGER)
            .ok_or(ErrorKind::MalformedState)?
    } else {
        next_batch_id
    };

    Ok(LocalPrekeys {
        generations,
        next_batch_id: normalized_next_batch,
    })
}

#[cfg(any(feature = "prost", feature = "prost-protoc"))]
impl From<&LocalPrekeys> for proto::LocalPrekeys {
    fn from(prekeys: &LocalPrekeys) -> Self {
        let generations = prekeys
            .generations
            .iter()
            .map(|g| proto::Generation {
                generation: g.generation,
                account_id: g.account_id.as_bytes().to_vec(),
                any_opk_consumed: Some(g.any_opk_consumed),
                signed_prekey: Some(proto::PrekeySecret {
                    leaf_index: None,
                    id: g.signed_prekey.id.to_vec(),
                    encapsulation_key: g.signed_prekey.ek.as_slice().to_vec(),
                    seed: g.signed_prekey.seed.as_slice().to_vec(),
                }),
                opk_batches: g
                    .opk_batches
                    .iter()
                    .map(|b| proto::OpkBatch {
                        batch_id: b.descriptor.batch_id,
                        leaf_count: b.descriptor.leaf_count,
                        merkle_root: b.descriptor.merkle_root.to_vec(),
                        leaf_hashes: b.leaf_hashes.iter().map(|h| h.to_vec()).collect(),
                        batch_sig: b.signature.as_slice().to_vec(),
                        signer: b.signer.as_bytes().to_vec(),
                        remaining_opks: b
                            .remaining_opks
                            .values()
                            .map(|(index, o)| proto::PrekeySecret {
                                leaf_index: Some(*index),
                                id: o.id.to_vec(),
                                encapsulation_key: o.ek.as_slice().to_vec(),
                                seed: o.seed.as_slice().to_vec(),
                            })
                            .collect(),
                    })
                    .collect(),
                spk_only_replay_digests: g
                    .spk_only_replay
                    .iter()
                    .map(|digest| digest.to_vec())
                    .collect(),
            })
            .collect();
        Self::new(generations, prekeys.next_batch_id)
    }
}

#[cfg(any(feature = "prost", feature = "prost-protoc"))]
impl TryFrom<&proto::LocalPrekeys> for LocalPrekeys {
    type Error = Error;

    fn try_from(prekeys: &proto::LocalPrekeys) -> Result<Self> {
        fn parse_secret(p: &proto::PrekeySecret) -> Result<ValidatedSecretInput> {
            let id: PrekeyId =
                p.id.as_slice()
                    .try_into()
                    .map_err(|_| ErrorKind::MalformedState)?;
            if p.encapsulation_key.len() != ML_KEM_1024_EK_LENGTH
                || p.seed.len() != ML_KEM_1024_SEED_LENGTH
            {
                return Err(ErrorKind::MalformedState.into());
            }
            let ek: Box<[u8; ML_KEM_1024_EK_LENGTH]> = p
                .encapsulation_key
                .clone()
                .into_boxed_slice()
                .try_into()
                .map_err(|_| ErrorKind::MalformedState)?;
            let mut seed = Zeroizing::new([0u8; ML_KEM_1024_SEED_LENGTH]);
            seed.copy_from_slice(&p.seed);
            Ok(ValidatedSecretInput { id, ek, seed })
        }

        if prekeys.generations.len() > MAX_STORED_GENERATIONS
            || prost::Message::encoded_len(prekeys) > proto::MAX_STATE_BYTES
        {
            return Err(ErrorKind::MalformedState.into());
        }

        let mut gens = Vec::with_capacity(prekeys.generations.len());
        for g in &prekeys.generations {
            if g.opk_batches.len() > MAX_OPK_BATCHES_PER_GENERATION
                || g.spk_only_replay_digests.len() > MAX_CONFIRMED_PER_GENERATION
            {
                return Err(ErrorKind::MalformedState.into());
            }
            let signed = g.signed_prekey.as_ref().ok_or(ErrorKind::MalformedState)?;
            if signed.leaf_index.is_some() {
                return Err(ErrorKind::MalformedState.into());
            }
            let spk = parse_secret(signed)?;

            let mut batches = Vec::with_capacity(g.opk_batches.len());
            for b in &g.opk_batches {
                if b.remaining_opks.len() > MAX_OPK_BATCH_SIZE
                    || b.leaf_hashes.len() != b.leaf_count as usize
                    || b.leaf_hashes.len() > MAX_OPK_BATCH_SIZE
                {
                    return Err(ErrorKind::MalformedState.into());
                }
                let merkle_root: [u8; MERKLE_HASH_LENGTH] = b
                    .merkle_root
                    .as_slice()
                    .try_into()
                    .map_err(|_| ErrorKind::MalformedState)?;
                let mut remaining_opks = Vec::with_capacity(b.remaining_opks.len());
                for o in &b.remaining_opks {
                    remaining_opks.push((
                        o.leaf_index.ok_or(ErrorKind::MalformedState)?,
                        parse_secret(o)?,
                    ));
                }
                batches.push(ValidatedBatchInput {
                    batch_id: b.batch_id,
                    leaf_count: b.leaf_count,
                    merkle_root,
                    leaf_hashes: b
                        .leaf_hashes
                        .iter()
                        .map(|h| {
                            h.as_slice()
                                .try_into()
                                .map_err(|_| ErrorKind::MalformedState)
                        })
                        .collect::<core::result::Result<_, _>>()?,
                    signer: OpPublicKey::from_slice(&b.signer)
                        .map_err(|e| Error::new(ErrorKind::MalformedState, e))?,
                    signature: OpSignature::from_slice(&b.batch_sig)
                        .map_err(|e| Error::new(ErrorKind::MalformedState, e))?,
                    remaining_opks,
                });
            }

            let mut spk_only_replay = BTreeSet::new();
            for raw_digest in &g.spk_only_replay_digests {
                let digest: [u8; REPLAY_DIGEST_LENGTH] = raw_digest
                    .as_slice()
                    .try_into()
                    .map_err(|_| ErrorKind::MalformedState)?;
                if !spk_only_replay.insert(digest) {
                    return Err(ErrorKind::MalformedState.into());
                }
            }

            gens.push(ValidatedGenerationInput {
                generation: g.generation,
                account_id: AccountId::from_slice(&g.account_id)
                    .map_err(|e| Error::new(ErrorKind::MalformedState, e))?,
                any_opk_consumed: g.any_opk_consumed.ok_or(ErrorKind::MalformedState)?,
                signed_prekey: spk,
                opk_batches: batches,
                spk_only_replay,
            });
        }

        build_validated_local_prekeys(gens, prekeys.next_batch_id)
    }
}
