//! Pure-PQC v3 unified sealed-sender-lite mailbox and write-token grant storage records and
//! traits (`SHA-512` 64-byte write-token hashes, zero SHA-256).

use bytes::Bytes;
use pq_identity::AccountId;

use crate::{PeerSlotId, Result, WriteTokenHash};

/// A message in a recipient's unified sealed-sender-lite v3 mailbox queue.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct StoredMessageV3 {
    /// Trusted relay insertion time.
    pub enqueued_at: u64,
    /// Position in the recipient's unified queue, starting at 1.
    pub sequence: u64,
    /// `SHA-512(b"mailbox.v3/write-token\0" || write_token)` that authorized this message
    /// (64 bytes, for O(1) client peer dispatch).
    #[cfg_attr(feature = "serde", serde(with = "crate::serde_helpers::bytes_64"))]
    pub token_hash: WriteTokenHash,
    /// The encrypted ratchet header.
    pub header: Bytes,
    /// The encrypted content (inline under the 64 KiB envelope cap).
    pub content: Bytes,
    /// Optional carried encoded `InitialMessageV3` (`<= 24 KiB`), sent alongside ratchet messages
    /// while the recipient has not yet answered the session.
    pub carried_initial: Option<Bytes>,
}

/// A bounded page of messages read from a recipient's unified v3 mailbox.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct MailboxPageV3 {
    /// Messages in ascending unified sequence order.
    pub messages: Vec<StoredMessageV3>,
    /// Whether additional messages remain after the last returned message.
    pub has_more: bool,
}

/// Write-token registration payload passed to [`LocalMailboxStoreV3::register_write_token_v3`].
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct RegisterWriteTokenV3Record {
    /// Recipient's 32-byte account routing handle.
    pub recipient: AccountId,
    /// Opaque 32-byte client-derived per-peer slot identifier (derived from the stable
    /// `peer_slot_key`, keeping the relay blind to peer identities across cert rotations).
    pub peer_slot_id: PeerSlotId,
    /// 64-byte `SHA-512(b"mailbox.v3/write-token\0" || write_token)` to authorize.
    #[cfg_attr(feature = "serde", serde(with = "crate::serde_helpers::bytes_64"))]
    pub token_hash: WriteTokenHash,
    /// Strictly positive monotonic grant version (`1..=MAX_SAFE_INTEGER`).
    pub grant_version: u64,
    /// Whether to pin this token as the peer's active (never-evicted) grant when `grant_version`
    /// exceeds the peer's `max_version` or no active grant is currently pinned.
    pub pin_active: bool,
    /// Signed request timestamp in ms since Unix epoch (`1..=MAX_SAFE_INTEGER`). Re-verified
    /// against `now_ms` within [`MAX_CLOCK_SKEW_MS`](crate::MAX_CLOCK_SKEW_MS) at commit time so
    /// delayed registrations can never outlive revocation-floor tombstones.
    pub timestamp: u64,
}

/// Write-token revocation payload passed to [`LocalMailboxStoreV3::revoke_write_token_v3`].
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct RevokeWriteTokenV3Record {
    /// Recipient's 32-byte account routing handle.
    pub recipient: AccountId,
    /// Opaque 32-byte client-derived per-peer slot identifier.
    pub peer_slot_id: PeerSlotId,
    /// Specific 64-byte token hash to revoke, or `None` to revoke all grants with
    /// `grant_version <= min_grant_version` for `peer_slot_id`.
    #[cfg_attr(feature = "serde", serde(with = "crate::serde_helpers::opt_bytes_64"))]
    pub token_hash: Option<WriteTokenHash>,
    /// Strictly positive monotonic version floor (`1..=MAX_SAFE_INTEGER`): registrations with
    /// `grant_version <= min_grant_version` are rejected with
    /// [`ErrorKind::StaleVersion`](crate::ErrorKind::StaleVersion).
    pub min_grant_version: u64,
    /// Signed inclusive floor for this hash alone. An omitted bound captures the current
    /// grant on the first revocation, for clients using the original command.
    #[cfg_attr(feature = "serde", serde(default))]
    pub target_through_version: Option<u64>,
}

/// Storage for the Pure-PQC v3 unified sealed-sender-lite mailbox and write-token grant service.
/// Every method is atomic.
#[trait_variant::make(MailboxStoreV3: Send)]
pub trait LocalMailboxStoreV3 {
    /// Append a message to `recipient`'s unified v3 mailbox authorized by 64-byte `token_hash`
    /// (`hash_write_token(write_token)`), enforcing **auth-before-dedup**:
    ///
    /// 1. Verify `token_hash` is registered for `recipient` using constant-time comparison,
    ///    returning [`ErrorKind::WriteTokenRejected`](crate::ErrorKind::WriteTokenRejected)
    ///    without allocating storage if unknown or revoked — strictly BEFORE checking
    ///    deduplication tombstones.
    /// 2. If `client_message_id` is `Some` and matches an unexpired tombstone for
    ///    `(recipient, token_hash, client_message_id)`, return the original sequence without
    ///    inserting a duplicate row (even after the message has been ACKed).
    /// 3. Validate `carried_initial` (`<= MAX_INITIAL_MESSAGE_SIZE` = 24 KiB) and charge full
    ///    `header.len() + content.len() + carried_initial.len()` bytes against per-peer
    ///    ([`MAX_QUEUE_MESSAGES`](crate::MAX_QUEUE_MESSAGES) /
    ///    [`MAX_QUEUE_BYTES`](crate::MAX_QUEUE_BYTES)) and recipient-wide
    ///    ([`MAX_RECIPIENT_BYTES`](crate::MAX_RECIPIENT_BYTES)) quotas, allocate the next unified
    ///    monotonic sequence, insert the message, and record the tombstone.
    #[allow(clippy::too_many_arguments)]
    async fn push_v3(
        &self,
        recipient: &AccountId,
        token_hash: &WriteTokenHash,
        header: Bytes,
        content: Bytes,
        carried_initial: Option<Bytes>,
        client_message_id: Option<[u8; 16]>,
        now_ms: u64,
    ) -> Result<u64>;

    /// Read a bounded page of messages from `recipient`'s unified v3 mailbox strictly after
    /// `after_sequence`, optionally atomically deleting all messages with
    /// `sequence <= ack_up_to_sequence` first (when `ack_up_to_sequence > 0`).
    ///
    /// Rejects `ack_up_to_sequence > last_sequence` with
    /// [`ErrorKind::InvalidArgument`](crate::ErrorKind::InvalidArgument). Must not allocate
    /// persistent storage for unknown accounts.
    async fn fetch_signed_v3(
        &self,
        recipient: &AccountId,
        after_sequence: u64,
        limit: u32,
        max_size: usize,
        ack_up_to_sequence: u64,
    ) -> Result<MailboxPageV3>;

    /// Atomically delete all messages for `recipient` with `sequence <= up_to_sequence`,
    /// preserving the recipient's monotonic high-water mark (`last_sequence`) and updating
    /// per-peer and recipient-wide usage counters.
    ///
    /// Rejects `up_to_sequence == 0` or `up_to_sequence > last_sequence` with
    /// [`ErrorKind::InvalidArgument`](crate::ErrorKind::InvalidArgument). Returns the number of
    /// messages deleted (idempotent for already-deleted prefixes).
    async fn ack_messages_v3(&self, recipient: &AccountId, up_to_sequence: u64) -> Result<u64>;

    /// Register a 64-byte write-token hash for `(record.recipient, record.peer_slot_id)` under
    /// recipient grant versioning.
    ///
    /// Enforces:
    /// - Recipient must exist (have published a v3 identity cert/manifest; `NotFound`, zero
    ///   storage allocation).
    /// - `record.timestamp` must be within [`MAX_CLOCK_SKEW_MS`](crate::MAX_CLOCK_SKEW_MS) of
    ///   `now_ms` (`StaleTimestamp`).
    /// - `grant_version` must be in `1..=MAX_SAFE_INTEGER` (`InvalidArgument`) and strictly
    ///   greater than the peer's `revoked_below_version` (`StaleVersion`).
    /// - Cross-peer `token_hash` collisions are rejected with `InvalidArgument`.
    /// - Duplicate `token_hash` for the same `peer_slot_id` never refreshes eviction priority
    ///   (except advancing version when re-pinning active at a strictly higher version).
    /// - Hard cap [`MAX_AUTHORIZED_PEERS`](crate::MAX_AUTHORIZED_PEERS) on peers transitioning
    ///   `0 -> 1` live tokens (`LimitExceeded`).
    /// - Cap [`MAX_GRANTS_PER_PEER`](crate::MAX_GRANTS_PER_PEER) per peer, evicting lowest
    ///   `(grant_version, insert_order)` rows strictly excluding the pinned `active_token_hash`.
    async fn register_write_token_v3(
        &self,
        record: RegisterWriteTokenV3Record,
        now_ms: u64,
    ) -> Result<()>;

    /// Revoke one or all write tokens for `(record.recipient, record.peer_slot_id)` and advance
    /// `revoked_below_version` and `max_version` to at least `record.min_grant_version`.
    ///
    /// Returns the number of revoked write tokens. Requires the recipient to exist (`NotFound`,
    /// zero storage allocation).
    async fn revoke_write_token_v3(
        &self,
        record: RevokeWriteTokenV3Record,
        now_ms: u64,
    ) -> Result<u32>;
}
