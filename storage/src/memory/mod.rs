//! In-memory backend implementing [`HandshakeStoreV3`](crate::HandshakeStoreV3),
//! [`MailboxStoreV3`](crate::MailboxStoreV3), [`NotifyStoreV3`](crate::NotifyStoreV3), and
//! [`AttachmentStore`](crate::AttachmentStore).

mod attachment;
mod handshake;
mod mailbox;
mod notify;
#[cfg(test)]
mod tests;

use core::fmt;
use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};

use bytes::Bytes;
use parking_lot::Mutex;
use pq_identity::{AccountId, DelegationCert, OpPublicKey, RootPublicKey};
use sha2::{Digest, Sha512};
use zeroize::Zeroizing;

use crate::{
    ACKED_INITIAL_TOMBSTONE_TTL_MS, AttachmentId, CertBodyDigest, ErrorKind, HandshakeId,
    INBOX_TTL_MS, MAILBOX_DEDUP_TTL_MS, MAX_ACKED_INITIAL_TOMBSTONES, MAX_AUTHORIZED_PEERS,
    MAX_QUEUE_BYTES, MAX_QUEUE_MESSAGES, MAX_RECIPIENT_BYTES, MAX_RECIPIENT_MESSAGES,
    MAX_SAFE_INTEGER, NOTIFY_KEY_LENGTH, PeerSlotId, PrekeyId, REVOCATION_TOMBSTONE_TTL_MS, Result,
    StoredAttachment, StoredCapabilityManifestV3, StoredInitialMessageV3, StoredMessageV3,
    StoredSpkV3, SupersededCertRecord, WS_REPLAY_CAPACITY, WriteTokenHash, WsReplayKey,
};

pub(super) fn check_safe_int(value: u64) -> Result<()> {
    if value > MAX_SAFE_INTEGER {
        return Err(ErrorKind::InvalidArgument.into());
    }
    Ok(())
}

pub(super) fn check_positive_safe_int(value: u64) -> Result<()> {
    if value == 0 || value > MAX_SAFE_INTEGER {
        return Err(ErrorKind::InvalidArgument.into());
    }
    Ok(())
}

/// Default retention for mailbox retry deduplication tombstones: 24 hours.
pub const DEFAULT_DEDUP_TTL_MS: u64 = MAILBOX_DEDUP_TTL_MS;
/// Maximum retained client-message IDs per `(recipient, token_hash)`.
pub const DEFAULT_MAX_DEDUP_TOMBSTONES: usize = 4096;
/// Maximum number of distinct `(recipient, token_hash)` deduplication buckets retained globally.
pub const DEFAULT_MAX_DEDUP_BUCKETS: usize = 4096;
/// Default retention for inbox initial messages before expiry pruning: 30 days.
pub const DEFAULT_INITIAL_MESSAGE_TTL_MS: u64 = INBOX_TTL_MS;
/// Default retention for empty revoked `peer_grants` tombstones: 11 minutes.
pub const DEFAULT_REVOCATION_TOMBSTONE_TTL_MS: u64 = REVOCATION_TOMBSTONE_TTL_MS;

const DEDUP_SWEEP_BUDGET: usize = 8;

#[derive(Debug, Clone, Copy)]
struct DedupLimits {
    ttl_ms: u64,
    max_per_token: usize,
    max_buckets: usize,
}

impl Default for DedupLimits {
    fn default() -> Self {
        Self {
            ttl_ms: DEFAULT_DEDUP_TTL_MS,
            max_per_token: DEFAULT_MAX_DEDUP_TOMBSTONES,
            max_buckets: DEFAULT_MAX_DEDUP_BUCKETS,
        }
    }
}

#[derive(Debug, Clone, Copy)]
struct MailboxQuotas {
    max_queue_messages: usize,
    max_recipient_messages: usize,
    max_queue_bytes: u64,
    max_recipient_bytes: u64,
    max_authorized_peers: usize,
}

impl Default for MailboxQuotas {
    fn default() -> Self {
        Self {
            max_queue_messages: MAX_QUEUE_MESSAGES,
            max_recipient_messages: MAX_RECIPIENT_MESSAGES,
            max_queue_bytes: MAX_QUEUE_BYTES,
            max_recipient_bytes: MAX_RECIPIENT_BYTES,
            max_authorized_peers: MAX_AUTHORIZED_PEERS,
        }
    }
}

#[derive(Debug)]
struct DedupBucket {
    /// Expiry-ordered entries `(expires_at_ms, sequence) -> client_message_id` so non-monotonic
    /// timestamps expire strictly on time rather than stalling behind a newer entry.
    by_expiry: BTreeMap<(u64, u64), [u8; 16]>,
    /// Sequence-ordered entries `sequence -> (client_message_id, expires_at_ms)` so capacity
    /// eviction drops the smallest sequence in O(log N) (guaranteed ACKed whenever any entry is).
    by_sequence: BTreeMap<u64, ([u8; 16], u64)>,
    /// O(1) lookup index from `client_message_id` to `(sequence, expires_at_ms)`.
    index: HashMap<[u8; 16], (u64, u64)>,
    sweep_index: usize,
}

/// Keeps everything in memory until dropped. Implements
/// [`HandshakeStoreV3`](crate::HandshakeStoreV3), [`MailboxStoreV3`](crate::MailboxStoreV3),
/// [`NotifyStoreV3`](crate::NotifyStoreV3), and [`AttachmentStore`](crate::AttachmentStore).
///
/// Redacts all private `notify_key` bytes in [`Debug`](core::fmt::Debug) output and zeroizes
/// stored `notify_key` buffers on rotation and drop.
pub struct MemoryStore {
    inner: Mutex<Inner>,
    dedup: DedupLimits,
    quotas: MailboxQuotas,
    revocation_tombstone_ttl_ms: u64,
    ws_replay_capacity: usize,
    max_acked_initial_tombstones: usize,
    max_evicted_bucket_insertions: usize,
}

impl fmt::Debug for MemoryStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut s = f.debug_struct("MemoryStore");
        s.field("dedup", &self.dedup)
            .field("quotas", &self.quotas)
            .field(
                "revocation_tombstone_ttl_ms",
                &self.revocation_tombstone_ttl_ms,
            )
            .field("ws_replay_capacity", &self.ws_replay_capacity)
            .field(
                "max_acked_initial_tombstones",
                &self.max_acked_initial_tombstones,
            );
        if let Some(inner) = self.inner.try_lock() {
            s.field("accounts", &inner.accounts.len())
                .field("inboxes", &inner.inboxes.len())
                .field("mailboxes", &inner.mailboxes.len())
                .field("dedup_buckets", &inner.mailbox_dedup.len())
                .field("attachments", &inner.attachments.len());
        } else {
            s.field("state", &"<locked>");
        }
        s.finish()
    }
}

impl Default for MemoryStore {
    fn default() -> Self {
        Self {
            inner: Mutex::default(),
            dedup: DedupLimits::default(),
            quotas: MailboxQuotas::default(),
            revocation_tombstone_ttl_ms: DEFAULT_REVOCATION_TOMBSTONE_TTL_MS,
            ws_replay_capacity: WS_REPLAY_CAPACITY,
            max_acked_initial_tombstones: MAX_ACKED_INITIAL_TOMBSTONES,
            max_evicted_bucket_insertions: MAX_EVICTED_TOMBSTONE_BUCKET_INSERTIONS,
        }
    }
}

impl MemoryStore {
    /// Create a store with a fixed retry window (ms) and tombstone cap per `(recipient, token_hash)`.
    /// A zero TTL or cap disables deduplication.
    #[must_use]
    pub fn with_dedup_limits(ttl_ms: u64, max_per_token: usize) -> Self {
        Self {
            dedup: DedupLimits {
                ttl_ms,
                max_per_token,
                max_buckets: DEFAULT_MAX_DEDUP_BUCKETS,
            },
            ..Self::default()
        }
    }

    /// Create a store with custom retry window (ms), per-token tombstone cap, and global bucket cap.
    #[must_use]
    pub fn with_dedup_limits_and_buckets(
        ttl_ms: u64,
        max_per_token: usize,
        max_buckets: usize,
    ) -> Self {
        Self {
            dedup: DedupLimits {
                ttl_ms,
                max_per_token,
                max_buckets,
            },
            ..Self::default()
        }
    }

    /// Create a store with custom mailbox quota bounds (useful for testing quota enforcement
    /// without allocating 256 MiB of test payloads).
    #[must_use]
    pub fn with_mailbox_quotas(
        max_queue_messages: usize,
        max_queue_bytes: u64,
        max_recipient_bytes: u64,
        max_authorized_peers: usize,
    ) -> Self {
        Self {
            quotas: MailboxQuotas {
                max_queue_messages,
                max_recipient_messages: max_queue_messages
                    .saturating_mul(max_authorized_peers)
                    .max(max_queue_messages)
                    .min(MAX_RECIPIENT_MESSAGES),
                max_queue_bytes,
                max_recipient_bytes,
                max_authorized_peers,
            },
            ..Self::default()
        }
    }

    /// Override the recipient-wide queued message count cap (including rows belonging to revoked
    /// peers) on this store.
    #[must_use]
    pub fn with_max_recipient_messages(mut self, max_recipient_messages: usize) -> Self {
        self.quotas.max_recipient_messages = max_recipient_messages;
        self
    }

    #[cfg(test)]
    #[must_use]
    pub(crate) fn with_acked_initial_cap(mut self, cap: usize) -> Self {
        self.max_acked_initial_tombstones = cap;
        self
    }

    #[cfg(test)]
    #[must_use]
    pub(crate) fn with_evicted_bucket_saturation_cap(mut self, cap: usize) -> Self {
        self.max_evicted_bucket_insertions = cap;
        self
    }
}

struct AccountCertState {
    root_pk: RootPublicKey,
    cert_seq: u64,
    op_pk: OpPublicKey,
    issued_at: u64,
    expires_at: u64,
    cert_body_digest: CertBodyDigest,
    cert: DelegationCert,
    revoked_before_seq: u64,
    notify_key: Zeroizing<[u8; NOTIFY_KEY_LENGTH]>,
    notify_key_gen: u64,
    max_batch_id: u64,
}

impl fmt::Debug for AccountCertState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AccountCertState")
            .field("root_pk", &self.root_pk)
            .field("cert_seq", &self.cert_seq)
            .field("op_pk", &self.op_pk)
            .field("issued_at", &self.issued_at)
            .field("expires_at", &self.expires_at)
            .field("cert_body_digest", &self.cert_body_digest)
            .field("cert", &self.cert)
            .field("revoked_before_seq", &self.revoked_before_seq)
            .field("notify_key", &"[REDACTED]")
            .field("notify_key_gen", &self.notify_key_gen)
            .field("max_batch_id", &self.max_batch_id)
            .finish()
    }
}

use crate::rules::ValidatedBatch as StoredOpkBatch;

#[derive(Debug)]
struct AccountState {
    receipts: crate::owner::MutationReceipts,
    cert: AccountCertState,
    superseded_certs: BTreeMap<u64, SupersededCertRecord>,
    manifest: StoredCapabilityManifestV3,
    spk: StoredSpkV3,
    prev_spk_id: Option<PrekeyId>,
    opk_batches: BTreeMap<u64, StoredOpkBatch>,
    /// Incrementally maintained role-independent fingerprints of all currently live OPK leaves.
    live_opk_fingerprints: BTreeSet<[u8; 64]>,
    exhausted: BTreeMap<u64, pq_identity::BatchDescriptor>,
    claim_timestamps: Vec<u64>,
}

#[derive(Debug, Default)]
struct PeerGrant {
    max_version: u64,
    revoked_below_version: u64,
    revoked_at_ms: Option<u64>,
    active_token_hash: Option<WriteTokenHash>,
    live_tokens: usize,
    message_count: usize,
    total_bytes: u64,
}

#[derive(Debug, Clone)]
struct WriteTokenEntry {
    token_hash: WriteTokenHash,
    peer_slot_id: PeerSlotId,
    grant_version: u64,
    created_at_ms: u64,
    insert_order: u64,
}

#[derive(Debug)]
struct QueuedMessage {
    peer_slot_id: PeerSlotId,
    bytes: u64,
    message: StoredMessageV3,
}

#[derive(Debug, Default)]
struct RecipientMailbox {
    last_sequence: u64,
    message_count: usize,
    total_bytes: u64,
    authorized_peer_count: usize,
    next_insert_order: u64,
    peer_grants: HashMap<PeerSlotId, PeerGrant>,
    revoked_floors: HashMap<PeerSlotId, (u64, HashMap<WriteTokenHash, u64>)>,
    /// Durable captured versions of unversioned targeted revocations retained independently of
    /// `revoked_floors` compaction so retries can never capture newer grants.
    captured_target_floors: HashMap<PeerSlotId, HashMap<WriteTokenHash, u64>>,
    write_tokens: HashMap<WriteTokenHash, WriteTokenEntry>,
    messages: VecDeque<QueuedMessage>,
}

#[derive(Debug, Clone)]
struct AckedInitialEntry {
    id: u64,
    enqueued_at: u64,
    payload_hash: [u8; 64],
    expires_at_ms: u64,
}

#[derive(Debug, Clone)]
struct InboxEntry {
    listed: bool,
    payload_hash: [u8; 64],
    message: StoredInitialMessageV3,
}

/// Independently expiring 5-day time buckets (4 KiB = 32,768 bits per bucket, k = 4 hashes) for
/// evicted unexpired `(sender_account_id, handshake_id)` ACK tombstones.
///
/// Dividing `ACKED_INITIAL_TOMBSTONE_TTL_MS` (35 days) into 7 buckets ensures old evictions drop
/// completely on schedule instead of accumulating stale bits under sustained traffic. At most 8
/// live buckets (32 KiB) can exist per account. If any single 5-day bucket hits its saturation
/// threshold (`MAX_EVICTED_TOMBSTONE_BUCKET_INSERTIONS`, ~2.2% FPR), it marks itself `saturated`
/// and applies deterministic `InboxFull` backpressure until that bucket expires.
const EVICTED_TOMBSTONE_BUCKET_WORDS: usize = 512; // 32,768 bits = 4 KiB
const EVICTED_TOMBSTONE_BUCKET_MASK: usize = (EVICTED_TOMBSTONE_BUCKET_WORDS * 64) - 1;
const EVICTED_TOMBSTONE_BUCKET_SPAN_MS: u64 = ACKED_INITIAL_TOMBSTONE_TTL_MS / 7;
const MAX_EVICTED_TOMBSTONE_BUCKET_INSERTIONS: usize = 4096;

#[derive(Debug)]
struct EvictedTombstoneBucket {
    bucket_id: u64,
    max_expires_at_ms: u64,
    insertions: usize,
    saturated: bool,
    bits: Box<[u64; EVICTED_TOMBSTONE_BUCKET_WORDS]>,
}

impl EvictedTombstoneBucket {
    fn new(bucket_id: u64, expires_at_ms: u64) -> Self {
        Self {
            bucket_id,
            max_expires_at_ms: expires_at_ms,
            insertions: 0,
            saturated: false,
            bits: Box::new([0u64; EVICTED_TOMBSTONE_BUCKET_WORDS]),
        }
    }

    fn indices(sender: &AccountId, handshake_id: &HandshakeId) -> [usize; 4] {
        let digest = Sha512::new()
            .chain_update(b"storage.v3/evicted-acked-initial\0")
            .chain_update(sender.as_bytes())
            .chain_update(handshake_id)
            .finalize();
        [
            usize::from(u16::from_le_bytes([digest[0], digest[1]])) & EVICTED_TOMBSTONE_BUCKET_MASK,
            usize::from(u16::from_le_bytes([digest[2], digest[3]])) & EVICTED_TOMBSTONE_BUCKET_MASK,
            usize::from(u16::from_le_bytes([digest[4], digest[5]])) & EVICTED_TOMBSTONE_BUCKET_MASK,
            usize::from(u16::from_le_bytes([digest[6], digest[7]])) & EVICTED_TOMBSTONE_BUCKET_MASK,
        ]
    }

    fn insert(
        &mut self,
        sender: &AccountId,
        handshake_id: &HandshakeId,
        expires_at_ms: u64,
        max_insertions: usize,
    ) {
        self.max_expires_at_ms = self.max_expires_at_ms.max(expires_at_ms);
        if self.saturated || self.insertions >= max_insertions {
            self.saturated = true;
            return;
        }
        for bit in Self::indices(sender, handshake_id) {
            self.bits[bit >> 6] |= 1u64 << (bit & 63);
        }
        self.insertions += 1;
    }

    fn might_contain(&self, sender: &AccountId, handshake_id: &HandshakeId) -> bool {
        self.saturated
            || Self::indices(sender, handshake_id)
                .into_iter()
                .all(|bit| (self.bits[bit >> 6] & (1u64 << (bit & 63))) != 0)
    }
}

#[derive(Debug, Default)]
struct EvictedTombstoneRing {
    buckets: Vec<EvictedTombstoneBucket>,
}

impl EvictedTombstoneRing {
    fn prune(&mut self, now_ms: u64) {
        self.buckets
            .retain(|bucket| bucket.max_expires_at_ms > now_ms);
    }

    fn insert(
        &mut self,
        sender: &AccountId,
        handshake_id: &HandshakeId,
        expires_at_ms: u64,
        max_insertions: usize,
    ) {
        let bucket_id = expires_at_ms / EVICTED_TOMBSTONE_BUCKET_SPAN_MS;
        if let Some(bucket) = self
            .buckets
            .iter_mut()
            .find(|bucket| bucket.bucket_id == bucket_id)
        {
            bucket.insert(sender, handshake_id, expires_at_ms, max_insertions);
        } else {
            let mut bucket = EvictedTombstoneBucket::new(bucket_id, expires_at_ms);
            bucket.insert(sender, handshake_id, expires_at_ms, max_insertions);
            self.buckets.push(bucket);
        }
    }

    fn should_reject(&self, sender: &AccountId, handshake_id: &HandshakeId) -> bool {
        self.buckets
            .iter()
            .any(|bucket| bucket.might_contain(sender, handshake_id))
    }
}

#[derive(Debug, Default)]
struct Inbox {
    next_id: u64,
    initial_messages: Vec<InboxEntry>,
    acked_initials: HashMap<(AccountId, HandshakeId), AckedInitialEntry>,
    evicted_acked_ring: EvictedTombstoneRing,
}

#[derive(Debug, Default)]
struct Inner {
    accounts: HashMap<AccountId, AccountState>,
    inboxes: HashMap<AccountId, Inbox>,
    mailboxes: HashMap<AccountId, RecipientMailbox>,
    mailbox_dedup: HashMap<(AccountId, WriteTokenHash), DedupBucket>,
    dedup_keys: Vec<(AccountId, WriteTokenHash)>,
    dedup_sweep_cursor: usize,
    ws_replays: HashMap<AccountId, HashMap<WsReplayKey, u64>>,
    attachments: HashMap<AttachmentId, (StoredAttachment, HashMap<u32, Bytes>)>,
}

fn prune_expired_superseded(account: &mut AccountState, now_ms: u64) {
    account
        .superseded_certs
        .retain(|_, record| !record.is_expired_at(now_ms));
}

fn prune_expired_initials(inbox: &mut Inbox, now_ms: u64, ttl_ms: u64) {
    inbox
        .initial_messages
        .retain(|entry| now_ms < entry.message.enqueued_at.saturating_add(ttl_ms));
}

fn prune_expired_evicted_filter(inbox: &mut Inbox, now_ms: u64) {
    inbox.evicted_acked_ring.prune(now_ms);
}

fn enforce_acked_initial_cap(
    inbox: &mut Inbox,
    max_tombstones: usize,
    max_bucket_insertions: usize,
    now_ms: u64,
) {
    prune_expired_evicted_filter(inbox, now_ms);
    while inbox.acked_initials.len() > max_tombstones {
        if let Some((oldest_key, oldest_expires)) = inbox
            .acked_initials
            .iter()
            .min_by_key(|(_, entry)| (entry.expires_at_ms, entry.id))
            .map(|(k, e)| (*k, e.expires_at_ms))
        {
            inbox.acked_initials.remove(&oldest_key);
            if oldest_expires > now_ms {
                inbox.evicted_acked_ring.insert(
                    &oldest_key.0,
                    &oldest_key.1,
                    oldest_expires,
                    max_bucket_insertions,
                );
            }
        } else {
            break;
        }
    }
}

fn prune_expired_peer_grants(mailbox: &mut RecipientMailbox, now_ms: u64, ttl_ms: u64) {
    mailbox.peer_grants.retain(|_, grant| {
        !(grant.live_tokens == 0
            && grant.message_count == 0
            && grant
                .revoked_at_ms
                .is_some_and(|revoked_at| now_ms > revoked_at.saturating_add(ttl_ms)))
    });
}

fn message_bytes(header: &Bytes, content: &Bytes, carried_initial: Option<&Bytes>) -> u64 {
    (header.len() as u64)
        .saturating_add(content.len() as u64)
        .saturating_add(carried_initial.map_or(0, |m| m.len() as u64))
}

impl Inner {
    fn remove_dedup_bucket(&mut self, key: &(AccountId, WriteTokenHash)) {
        let Some(bucket) = self.mailbox_dedup.remove(key) else {
            return;
        };
        let index = bucket.sweep_index;
        self.dedup_keys.swap_remove(index);
        if let Some(moved) = self.dedup_keys.get(index) {
            self.mailbox_dedup.get_mut(moved).unwrap().sweep_index = index;
        }
    }

    fn prune_dedup(&mut self, key: &(AccountId, WriteTokenHash), now_ms: u64) -> bool {
        let Some(bucket) = self.mailbox_dedup.get_mut(key) else {
            return false;
        };
        while let Some((&(expires_at_ms, _seq), _)) = bucket.by_expiry.first_key_value() {
            if expires_at_ms > now_ms {
                break;
            }
            if let Some(((exp, seq), cid)) = bucket.by_expiry.pop_first() {
                bucket.by_sequence.remove(&seq);
                if bucket.index.get(&cid) == Some(&(seq, exp)) {
                    bucket.index.remove(&cid);
                }
            }
        }
        if !bucket.by_expiry.is_empty() {
            return false;
        }
        self.remove_dedup_bucket(key);
        true
    }

    fn sweep_dedup(&mut self, now_ms: u64) {
        for _ in 0..DEDUP_SWEEP_BUDGET.min(self.dedup_keys.len()) {
            if self.dedup_sweep_cursor >= self.dedup_keys.len() {
                self.dedup_sweep_cursor = 0;
            }
            let key = self.dedup_keys[self.dedup_sweep_cursor];
            if !self.prune_dedup(&key, now_ms) {
                self.dedup_sweep_cursor += 1;
            }
        }
    }

    fn ack_messages_inner(&mut self, recipient: &AccountId, up_to_sequence: u64) -> Result<u64> {
        check_positive_safe_int(up_to_sequence)?;
        let Some(mailbox) = self.mailboxes.get_mut(recipient) else {
            return Err(ErrorKind::InvalidArgument.into());
        };
        if up_to_sequence > mailbox.last_sequence {
            return Err(ErrorKind::InvalidArgument.into());
        }
        let split = mailbox
            .messages
            .partition_point(|queued| queued.message.sequence <= up_to_sequence);
        if split == 0 {
            return Ok(0);
        }
        let mut deleted = 0u64;
        for removed in mailbox.messages.drain(..split) {
            deleted += 1;
            mailbox.message_count = mailbox.message_count.saturating_sub(1);
            mailbox.total_bytes = mailbox.total_bytes.saturating_sub(removed.bytes);
            if let Some(peer) = mailbox.peer_grants.get_mut(&removed.peer_slot_id) {
                peer.message_count = peer.message_count.saturating_sub(1);
                peer.total_bytes = peer.total_bytes.saturating_sub(removed.bytes);
            }
        }
        Ok(deleted)
    }
}

#[cfg(feature = "testing")]
mod inspection {
    use super::*;
    use pq_identity::{BatchDescriptor, OpSignature};

    /// Persisted inventory and grant state inspected by cross-backend transition tests.
    #[derive(Default, Debug, PartialEq, Eq)]
    pub struct TransitionSnapshot {
        /// Active SPK and previous SPK ID.
        pub spk: Option<(StoredSpkV3, Option<PrekeyId>)>,
        /// Immutable batch descriptors, signatures and ordered leaf commitments.
        pub batches: Vec<(BatchDescriptor, OpSignature, Vec<[u8; 64]>)>,
        /// Exhausted descriptors retained for racing re-signatures.
        pub exhausted: Vec<BatchDescriptor>,
        /// Remaining leaf indices, IDs and role-independent fingerprints.
        pub leaves: Vec<(u64, u32, PrekeyId, [u8; 64])>,
        /// Successful pop times including equal timestamps.
        pub claims: Vec<u64>,
        /// Durable slot-wide (None) and targeted (Some) revocation floors.
        pub floors: Vec<(PeerSlotId, Option<WriteTokenHash>, u64)>,
        /// Registered grants and their pinned-active status.
        pub grants: Vec<(PeerSlotId, WriteTokenHash, u64, bool)>,
        /// Inbox IDs, enqueue times, payload digests and listing flags.
        pub inbox: Vec<(u64, u64, [u8; 64], bool)>,
    }

    impl MemoryStore {
        /// Inspect storage after a command without listing an initial or consuming a prekey.
        pub fn transition_snapshot(&self, id: &AccountId) -> TransitionSnapshot {
            let inner = self.inner.lock();
            let mut snap = TransitionSnapshot::default();
            if let Some(a) = inner.accounts.get(id) {
                snap.exhausted = a.exhausted.values().copied().collect();
                snap.spk = Some((a.spk.clone(), a.prev_spk_id));
                snap.claims = a.claim_timestamps.clone();
                snap.claims.sort_unstable();
                for b in a.opk_batches.values() {
                    snap.batches.push((
                        b.descriptor(),
                        b.batch_sig.clone(),
                        b.tree.leaf_hashes().to_vec(),
                    ));
                    for (&idx, leaf) in &b.remaining_leaves {
                        snap.leaves.push((
                            b.batch_id,
                            idx,
                            leaf.opk_id,
                            *crate::rules::fingerprint(&leaf.opk_ek).unwrap().as_bytes(),
                        ));
                    }
                }
            }
            if let Some(m) = inner.mailboxes.get(id) {
                for (&slot, (floor, targets)) in &m.revoked_floors {
                    snap.floors.push((slot, None, *floor));
                    snap.floors.extend(
                        targets
                            .iter()
                            .map(|(&hash, &floor)| (slot, Some(hash), floor)),
                    );
                }
                snap.floors.sort_unstable();
                for t in m.write_tokens.values() {
                    snap.grants.push((
                        t.peer_slot_id,
                        t.token_hash,
                        t.grant_version,
                        m.peer_grants[&t.peer_slot_id].active_token_hash == Some(t.token_hash),
                    ));
                }
                snap.grants.sort_unstable();
            }
            if let Some(inbox) = inner.inboxes.get(id) {
                snap.inbox.extend(inbox.initial_messages.iter().map(|r| {
                    (
                        r.message.id,
                        r.message.enqueued_at,
                        r.payload_hash,
                        r.listed,
                    )
                }));
            }
            snap
        }
    }
}
#[cfg(feature = "testing")]
pub use inspection::TransitionSnapshot;
