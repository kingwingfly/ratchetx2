#![doc = include_str!("../README.md")]
#![forbid(unsafe_code)]
#![deny(
    missing_docs,
    rustdoc::broken_intra_doc_links,
    elided_lifetimes_in_paths
)]

use std::error::Error as StdError;

pub use bytes::Bytes;
pub use pq_identity::{
    ACCOUNT_ID_LENGTH, AccountId, CERT_BODY_DIGEST_LENGTH, CERT_DIGEST_LENGTH, CertPin,
    CertPinOutcome, DEFAULT_CERT_TTL_MS, DelegationCert, DelegationCertBody, MAX_CERT_TTL_MS,
    MAX_CLOCK_SKEW_MS, MAX_OPK_BATCH_SIZE, MAX_OPK_MERKLE_DEPTH, MAX_SAFE_INTEGER,
    MERKLE_HASH_LENGTH, ML_KEM_1024_EK_LENGTH, MS_PER_DAY, OP_PUBLIC_KEY_LENGTH,
    OP_SIGNATURE_LENGTH, OpPublicKey, OpSignature, OpkMerkleProof, OpkMerkleTree, PREKEY_ID_LENGTH,
    ROOT_PUBLIC_KEY_LENGTH, ROOT_SIGNATURE_LENGTH, RootPublicKey, RootSignature,
    SUPERSEDED_CERT_RETENTION_MS,
};
use sha2::{Digest, Sha512};

pub mod handshake;
pub mod mailbox;
#[cfg(feature = "memory")]
pub mod memory;
pub mod notify;
/// Canonical owner operation bases, receipts and snapshots shared with the wire protocol.
#[allow(missing_docs)]
pub mod owner;
#[allow(dead_code)]
mod party {
    pub mod v3 {
        include!(concat!(env!("OUT_DIR"), "/party.v3.rs"));
    }
}
mod initial_wire {
    pub mod v3 {
        include!(concat!(env!("OUT_DIR"), "/handshake.v3.rs"));
    }
}
pub mod rules;
#[cfg(feature = "serde")]
pub(crate) mod serde_helpers;
#[cfg(any(test, feature = "testing"))]
pub mod testing;

pub use handshake::*;
pub use mailbox::*;
#[cfg(feature = "memory")]
pub use memory::MemoryStore;
pub use notify::*;

/// Alias for [`pq_identity::OpPublicKey`] (`ML-DSA-87` 2,592-byte operational verifying key).
pub type MlDsa87PublicKey = OpPublicKey;
/// Alias for [`pq_identity::OpSignature`] (`ML-DSA-87` 4,627-byte operational signature).
pub type MlDsa87Signature = OpSignature;

/// Wire protocol version for Pure-PQC v3 storage records.
pub const V3_PROTOCOL_VERSION: u32 = 3;

/// Maximum encoded size of an `InitialMessageV3` (standalone inbox or carried in mailbox): 24 KiB.
pub const MAX_INITIAL_MESSAGE_SIZE: usize = 24 * 1024;
/// Maximum encrypted ratchet header size in an initial or mailbox message: 8 KiB.
pub const MAX_HEADER_SIZE: usize = 8 * 1024;
/// Minimum response byte budget for `list_initial_messages_v3` covering `has_more` (2 bytes) +
/// `required_bytes` (tag + at most 3-byte varint for a 24 KiB initial message = 4 bytes).
pub const MIN_LIST_INITIAL_BYTES: usize = 6;
/// Maximum encoded response byte budget for `list_initial_messages_v3`: 1 MiB.
pub const MAX_LIST_INITIAL_BYTES: usize = 1024 * 1024;
/// Minimum response byte budget for `fetch_signed_v3` covering the `has_more` flag.
pub const MIN_FETCH_BYTES: usize = 2;
/// Inbox TTL for pending `InitialMessageV3` rows: 30 days.
pub const INBOX_TTL_MS: u64 = 30 * MS_PER_DAY;
/// Retention TTL for `(sender_account_id, handshake_id)` ACK tombstones: 35 days (exceeding
/// [`INBOX_TTL_MS`]).
pub const ACKED_INITIAL_TOMBSTONE_TTL_MS: u64 = 35 * MS_PER_DAY;
/// Maximum `(sender_account_id, handshake_id)` ACK tombstones retained per account.
pub const MAX_ACKED_INITIAL_TOMBSTONES: usize = 4096;

/// Sliding window duration for the per-recipient OPK claim budget: 1 hour.
pub const OPK_CLAIM_BUDGET_WINDOW_MS: u64 = 60 * 60 * 1_000;
/// Maximum OPK-consuming `claim_bundle_v3` calls per recipient within [`OPK_CLAIM_BUDGET_WINDOW_MS`].
pub const MAX_OPK_CLAIMS_PER_HOUR: u64 = 32;

/// Maximum inline `header + content` size for a v3 mailbox envelope: 64 KiB.
pub const MAX_INLINE_MESSAGE_SIZE: usize = 64 * 1024;
/// Maximum messages queued per peer slot in a recipient's mailbox.
pub const MAX_QUEUE_MESSAGES: usize = 2000;
/// Maximum total queued messages across all peers (including revoked peers) for one recipient.
pub const MAX_RECIPIENT_MESSAGES: usize = 16_384;
/// Maximum total bytes (`header + content + carried_initial`) per peer slot in a recipient's
/// mailbox: 64 MiB.
pub const MAX_QUEUE_BYTES: u64 = 64 << 20;
/// Maximum total queued bytes across all peers for a single recipient: 256 MiB.
pub const MAX_RECIPIENT_BYTES: u64 = 256 << 20;
/// Maximum distinct authorized peers (with at least one live write token) per recipient.
pub const MAX_AUTHORIZED_PEERS: usize = 4096;
/// Maximum concurrent write-token grants per peer slot (preserving the pinned active token).
pub const MAX_GRANTS_PER_PEER: usize = 4;
/// Default retention for mailbox idempotency deduplication tombstones: 24 hours.
pub const MAILBOX_DEDUP_TTL_MS: u64 = 24 * 60 * 60 * 1_000;
/// Default retention for empty revoked `peer_grants` tombstones (`2 * MAX_CLOCK_SKEW_MS + 1 min`
/// = 11 minutes) so a pre-revocation registration signed by a fast clock can never outlive its floor.
pub const REVOCATION_TOMBSTONE_TTL_MS: u64 = 2 * MAX_CLOCK_SKEW_MS + 60_000;

/// Length in bytes of a raw v3 mailbox write-capability token.
pub const WRITE_TOKEN_LENGTH: usize = 32;
/// Length in bytes of a v3 `SHA-512` [`WriteTokenHash`].
pub const WRITE_TOKEN_HASH_LENGTH: usize = 64;
/// Domain separator for [`hash_write_token`]:
/// `SHA-512(b"mailbox.v3/write-token\0" || token)`.
pub const WRITE_TOKEN_HASH_DOMAIN: &[u8] = b"mailbox.v3/write-token\0";

/// Length in bytes of a private `/notifications` `HMAC-SHA512` key.
pub const NOTIFY_KEY_LENGTH: usize = 32;
/// Length in bytes of a WebSocket `/notifications` subscription nonce.
pub const WS_NONCE_LENGTH: usize = 16;
/// Maximum unexpired WebSocket replay-nonce entries retained per account (overflow rejected
/// without evicting live entries).
pub const WS_REPLAY_CAPACITY: usize = 256;

/// Length in bytes of a deterministic v3 [`HandshakeId`].
pub const HANDSHAKE_ID_LENGTH: usize = 32;
/// Length in bytes of a v3 `SHA-512` [`ManifestDigest`].
pub const MANIFEST_DIGEST_LENGTH: usize = 64;

/// Opaque 32-byte client-derived per-peer slot identifier (keeps relay blind to peer identities).
pub type PeerSlotId = [u8; 32];
/// Raw 32-byte deniable write-capability token.
pub type WriteToken = [u8; WRITE_TOKEN_LENGTH];
/// 64-byte `SHA-512(b"mailbox.v3/write-token\0" || token)` write-capability token hash.
pub type WriteTokenHash = [u8; WRITE_TOKEN_HASH_LENGTH];
/// Deterministic 64-byte `SHA-512` prekey identifier (`spk_id` or `opk_id`).
pub type PrekeyId = [u8; PREKEY_ID_LENGTH];
/// 64-byte `SHA-512` RFC 9162 Merkle leaf/node/root hash.
pub type MerkleHash = [u8; MERKLE_HASH_LENGTH];
/// 64-byte `SHA-512(cert_body_bytes)` full-field anti-equivocation digest.
pub type CertBodyDigest = [u8; CERT_BODY_DIGEST_LENGTH];
/// 64-byte `SHA-512` capability manifest digest.
pub type ManifestDigest = [u8; MANIFEST_DIGEST_LENGTH];
/// Deterministic 32-byte v3 handshake identifier.
pub type HandshakeId = [u8; HANDSHAKE_ID_LENGTH];

/// Compute the v3 mailbox write-token hash:
/// `SHA-512(b"mailbox.v3/write-token\0" || token)` (`64` bytes, zero SHA-256).
#[must_use]
pub fn hash_write_token(token: &[u8; WRITE_TOKEN_LENGTH]) -> WriteTokenHash {
    let digest = Sha512::new()
        .chain_update(WRITE_TOKEN_HASH_DOMAIN)
        .chain_update(token)
        .finalize();
    let mut out = [0u8; WRITE_TOKEN_HASH_LENGTH];
    out.copy_from_slice(digest.as_slice());
    out
}

/// The random ID of an attachment, which whoever may download it knows.
pub type AttachmentId = [u8; 16];

/// An attachment: a file uploaded in encrypted chunks, which its recipients download.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct StoredAttachment {
    /// Its random ID.
    pub id: AttachmentId,
    /// Number of chunks.
    pub chunks: u32,
    /// SHA-256 of the upload token, which only the uploader knows and which writing a chunk
    /// takes.
    pub token_hash: [u8; 32],
    /// SHA-256 of the delete token, which the peers derive from the attachment's key.
    pub delete_hash: [u8; 32],
    /// The chunks put so far, chunk `i` as bit `i`, for the first [`UPLOADED_NOTED`]. One noted
    /// here that is not stored was put, and expired since, e.g. as the storage's lifecycle rules
    /// deleted it.
    pub uploaded: u64,
}

/// How many of an attachment's chunks [`StoredAttachment::uploaded`] notes: as many bits as a
/// JavaScript number holds exactly, as some stores take integers as those.
pub const UPLOADED_NOTED: u32 = 53;

impl StoredAttachment {
    /// Whether chunk `index` was put, as far as [`uploaded`](Self::uploaded) notes.
    pub fn was_uploaded(&self, index: u32) -> bool {
        self.uploaded & uploaded_bit(index) != 0
    }

    /// Whether every chunk (`0..self.chunks`) has been noted in [`uploaded`](Self::uploaded).
    ///
    /// Returns `false` when `chunks == 0` or `chunks > UPLOADED_NOTED` (where the bitmask cannot
    /// prove completeness for chunks at or above [`UPLOADED_NOTED`]).
    pub fn is_complete(&self) -> bool {
        if self.chunks == 0 || self.chunks > UPLOADED_NOTED {
            return false;
        }
        let all_chunks_mask = (1u64 << self.chunks) - 1;
        (self.uploaded & all_chunks_mask) == all_chunks_mask
    }
}

/// The bit of chunk `index` in [`StoredAttachment::uploaded`]; none from chunk
/// [`UPLOADED_NOTED`] on.
pub fn uploaded_bit(index: u32) -> u64 {
    if index < UPLOADED_NOTED {
        1 << index
    } else {
        0
    }
}

/// Storage for the attachment server (`attachment.v1`). Every method is atomic.
#[trait_variant::make(AttachmentStore: Send)]
pub trait LocalAttachmentStore {
    /// Add `attachment`, with no chunks yet, none uploaded, unless its ID is taken. Returns
    /// whether it was added.
    async fn add_attachment(&self, attachment: StoredAttachment) -> Result<bool>;
    /// The attachment `id`, if any.
    async fn attachment(&self, id: &AttachmentId) -> Result<Option<StoredAttachment>>;
    /// Store chunk `index` of the attachment `id`, which was added, unless it is stored already,
    /// as a chunk is uploaded once, and note it in the attachment's
    /// [`uploaded`](StoredAttachment::uploaded).
    async fn put_chunk(&self, id: &AttachmentId, index: u32, data: Bytes) -> Result<()>;
    /// Chunk `index` of the attachment `id`, if stored.
    async fn chunk(&self, id: &AttachmentId, index: u32) -> Result<Option<Bytes>>;
    /// Delete the attachment `id` and its chunks, if any.
    async fn delete_attachment(&self, id: &AttachmentId) -> Result<()>;
    /// Atomically delete the attachment `id` and its chunks only if it is still incomplete
    /// (`!StoredAttachment::is_complete`).
    ///
    /// Returns `true` if a stored incomplete attachment was deleted, and `false` if the
    /// attachment was absent or already complete and therefore preserved.
    async fn delete_attachment_if_incomplete(&self, id: &AttachmentId) -> Result<bool>;
}

/// The error type of this crate.
#[derive(Debug, thiserror::Error)]
#[error("{kind}")]
pub struct Error {
    kind: ErrorKind,
    source: Option<Box<dyn StdError + Send + Sync>>,
}

impl Error {
    /// New an error of `kind`, caused by `source`.
    pub fn new(kind: ErrorKind, source: impl Into<Box<dyn StdError + Send + Sync>>) -> Self {
        Self {
            kind,
            source: Some(source.into()),
        }
    }

    /// The kind of this error.
    pub fn kind(&self) -> ErrorKind {
        self.kind
    }
}

impl From<ErrorKind> for Error {
    fn from(kind: ErrorKind) -> Self {
        Self { kind, source: None }
    }
}

/// The kinds of [`Error`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, thiserror::Error)]
#[non_exhaustive]
pub enum ErrorKind {
    /// The backend cannot be reached.
    #[error("storage unavailable")]
    Unavailable,
    /// Stored data is malformed.
    #[error("corrupt stored data")]
    Corrupt,
    /// A per-peer, per-recipient, or per-inbox quota was exceeded.
    #[error("storage limit exceeded")]
    LimitExceeded,
    /// A recipient's mailbox backlog quota is temporarily full; callers should retry later.
    #[error("mailbox queue full")]
    MailboxFull,
    /// An argument violates storage bounds (e.g. an integer exceeding [`MAX_SAFE_INTEGER`],
    /// an ACK sequence beyond the high-water mark, a cross-peer `token_hash` collision, a
    /// mismatched idempotent initial payload, or an initial message exceeding
    /// [`MAX_INITIAL_MESSAGE_SIZE`]).
    #[error("invalid storage argument")]
    InvalidArgument,
    /// The referenced record (e.g. an account or attachment) does not exist.
    #[error("not found")]
    NotFound,
    /// The supplied write token hash is unknown or has been revoked.
    #[error("write token rejected")]
    WriteTokenRejected,
    /// A write-token registration's `grant_version` does not exceed the peer's revoked version
    /// floor, or an initial message targets a retired SPK.
    #[error("stale version")]
    StaleVersion,
    /// A signed storage operation's timestamp fell outside the freshness window at commit time.
    #[error("stale timestamp")]
    StaleTimestamp,
    /// The account's delegation certificate has expired (or is not yet valid).
    #[error("delegation certificate expired")]
    CertExpired,
    /// The peer certificate is outside its claim validity interval.
    #[error("peer certificate expired")]
    PeerCertExpired,
    /// The peer manifest is outside its claim validity interval.
    #[error("peer manifest expired")]
    PeerManifestExpired,
    /// A signed request referenced a stale `cert_seq` that no longer matches the active cert.
    #[error("stale certificate sequence")]
    StaleCertSeq,
    /// A delegation certificate attempted rollback or equivocation at the same `cert_seq`.
    #[error("delegation certificate equivocation")]
    CertEquivocation,
    /// Any other error; see its [`source`](std::error::Error::source).
    #[error("storage error")]
    Other,
}

/// Result type with [`Error`].
pub type Result<T> = core::result::Result<T, Error>;

#[cfg(test)]
mod unit_tests {
    use super::*;

    #[test]
    fn hash_write_token_uses_domain_separated_sha512() {
        let token = [0x42u8; WRITE_TOKEN_LENGTH];
        let hash = hash_write_token(&token);
        let expected = Sha512::new()
            .chain_update(b"mailbox.v3/write-token\0")
            .chain_update(token)
            .finalize();
        assert_eq!(hash.as_slice(), expected.as_slice());
        assert_ne!(hash, hash_write_token(&[0x43u8; WRITE_TOKEN_LENGTH]));
    }

    #[test]
    fn notify_key_is_redacted_in_debug_output() {
        let secret = [0xA5u8; NOTIFY_KEY_LENGTH];
        let auth = NotifyAuthRecord {
            notify_key: secret,
            notify_key_gen: 7,
        };
        let auth_dbg = format!("{auth:?}");
        assert!(auth_dbg.contains("[REDACTED]"));
        assert!(!auth_dbg.contains("165"));
        assert!(!auth_dbg.contains("a5"));
        assert!(!auth_dbg.contains("A5"));

        let root_pk = RootPublicKey::from_bytes([0x11u8; ROOT_PUBLIC_KEY_LENGTH]);
        let op_pk_bytes = vec![0x22u8; OP_PUBLIC_KEY_LENGTH];
        let ik_kem_pk_bytes = vec![0x02u8; pq_identity::IK_KEM_PUBLIC_KEY_LENGTH];
        let sig_bytes = vec![0x33u8; ROOT_SIGNATURE_LENGTH];
        let cert = DelegationCert::from_raw_parts(
            3,
            root_pk.as_bytes(),
            &op_pk_bytes,
            &ik_kem_pk_bytes,
            1,
            1_000,
            1_000 + DEFAULT_CERT_TTL_MS,
            &sig_bytes,
        )
        .unwrap();
        let record = IdentityCertRecord::from_cert(cert.clone(), 0, secret, 1, 0);
        let rec_dbg = format!("{record:?}");
        assert!(rec_dbg.contains("[REDACTED]"));
        assert!(!rec_dbg.contains("165, 165"));

        let spk_ek = Bytes::from(vec![0x44u8; ML_KEM_1024_EK_LENGTH]);
        let spk_id = pq_identity::spk_id(&spk_ek).unwrap();
        let op_sig = OpSignature::from_slice(&vec![0x55u8; OP_SIGNATURE_LENGTH]).unwrap();
        let manifest = StoredCapabilityManifestV3 {
            version: V3_PROTOCOL_VERSION,
            audience: "relay.example".into(),
            account_id: root_pk.account_id(),
            cert_seq: 1,
            manifest_seq: 1,
            generation: 1,
            issued_at: 1_000,
            expires_at: 2_000,
            spk_id,
            signature: op_sig.clone(),
            manifest_blob: Bytes::from_static(b"manifest"),
        };
        let publish = PublishV3Record {
            mutation: crate::testing::test_mutation(0, 0, 0),
            cert: cert.clone(),
            manifest,
            spk_update: SpkPublishV3::KeepAndResign {
                spk_sig: op_sig,
                batch_resignatures: vec![],
            },
            compromise_revoke: false,
            notify_key: secret.into(),
            timestamp: 1_000,
        };
        let pub_dbg = format!("{publish:?}");
        assert!(pub_dbg.contains("[REDACTED]"));
        assert!(!pub_dbg.contains("165, 165"));
    }
}

#[cfg(all(test, feature = "serde"))]
mod serde_tests {
    use super::*;

    fn roundtrip<T>(value: &T)
    where
        T: serde::Serialize + serde::de::DeserializeOwned + PartialEq + core::fmt::Debug,
    {
        let bin = postcard::to_allocvec(value).expect("postcard serialize");
        let decoded_bin: T = postcard::from_bytes(&bin).expect("postcard deserialize");
        assert_eq!(&decoded_bin, value);

        let json = serde_json::to_string(value).expect("json serialize");
        let decoded_json: T = serde_json::from_str(&json).expect("json deserialize");
        assert_eq!(&decoded_json, value);
    }

    #[test]
    fn all_v3_and_attachment_records_roundtrip_postcard_and_json() {
        let attachment = StoredAttachment {
            id: [0x11; 16],
            chunks: 3,
            token_hash: [0x22; 32],
            delete_hash: [0x33; 32],
            uploaded: 0b101,
        };
        roundtrip(&attachment);

        let root_pk = RootPublicKey::from_bytes([0x10; ROOT_PUBLIC_KEY_LENGTH]);
        let account_id = root_pk.account_id();
        let op_pk_bytes = vec![0x20u8; OP_PUBLIC_KEY_LENGTH];
        let ik_kem_pk_bytes = vec![0x02u8; pq_identity::IK_KEM_PUBLIC_KEY_LENGTH];
        let root_sig_bytes = vec![0x30u8; ROOT_SIGNATURE_LENGTH];
        let cert = DelegationCert::from_raw_parts(
            V3_PROTOCOL_VERSION,
            root_pk.as_bytes(),
            &op_pk_bytes,
            &ik_kem_pk_bytes,
            1,
            1_000_000,
            1_000_000 + DEFAULT_CERT_TTL_MS,
            &root_sig_bytes,
        )
        .unwrap();
        let op_sig = OpSignature::from_slice(&vec![0x40u8; OP_SIGNATURE_LENGTH]).unwrap();

        let id_cert = IdentityCertRecord::from_cert(cert.clone(), 0, [0x99; 32], 3, 5);
        roundtrip(&id_cert);

        let sup_cert = SupersededCertRecord {
            cert_seq: 1,
            cert: cert.clone(),
            superseded_at: 2_000_000,
            expires_at: cert.expires_at(),
        };
        roundtrip(&sup_cert);

        let spk_ek = Bytes::from(vec![0x50u8; ML_KEM_1024_EK_LENGTH]);
        let spk_id = pq_identity::spk_id(&spk_ek).unwrap();
        let spk = StoredSpkV3 {
            generation: 2,
            spk_id,
            spk_ek,
            spk_sig: op_sig.clone(),
        };
        roundtrip(&spk);

        let manifest = StoredCapabilityManifestV3 {
            version: V3_PROTOCOL_VERSION,
            audience: "relay.example".to_string(),
            account_id,
            cert_seq: 1,
            manifest_seq: 2,
            generation: 2,
            issued_at: 1_000_000,
            expires_at: 2_000_000,
            spk_id,
            signature: op_sig.clone(),
            manifest_blob: Bytes::from_static(b"canonical-manifest"),
        };
        roundtrip(&manifest);

        let opk_ek_0 = Bytes::from(vec![0x61u8; ML_KEM_1024_EK_LENGTH]);
        let opk_ek_1 = Bytes::from(vec![0x62u8; ML_KEM_1024_EK_LENGTH]);
        let opk_id_0 = pq_identity::opk_id(&opk_ek_0).unwrap();
        let opk_id_1 = pq_identity::opk_id(&opk_ek_1).unwrap();
        let tree = OpkMerkleTree::from_opk_eks(&[&opk_ek_0[..], &opk_ek_1[..]]).unwrap();
        let proof = tree.proof(0).unwrap();

        let batch = OpkBatchInputV3 {
            batch_id: 1,
            generation: 2,
            merkle_root: tree.root(),
            batch_sig: op_sig.clone(),
            leaves: vec![
                OpkLeafInputV3 {
                    opk_id: opk_id_0,
                    opk_ek: opk_ek_0.clone(),
                },
                OpkLeafInputV3 {
                    opk_id: opk_id_1,
                    opk_ek: opk_ek_1,
                },
            ],
        };
        roundtrip(&batch);

        let resign = OpkBatchResignV3 {
            generation: 2,
            leaf_count: tree.leaf_count(),
            batch_id: 1,
            merkle_root: tree.root(),
            batch_sig: op_sig.clone(),
        };
        roundtrip(&resign);

        roundtrip(&PublishV3Record {
            mutation: crate::testing::test_mutation(0, 0, 0),
            cert: cert.clone(),
            manifest: manifest.clone(),
            spk_update: SpkPublishV3::Install {
                spk: spk.clone(),
                initial_opk_batch: Some(batch.clone()),
            },
            compromise_revoke: false,
            notify_key: [0xAB; 32].into(),
            timestamp: 1_000_100,
        });
        roundtrip(&PublishV3Record {
            mutation: crate::testing::test_mutation(0, 0, 0),
            cert: cert.clone(),
            manifest: manifest.clone(),
            spk_update: SpkPublishV3::KeepAndResign {
                spk_sig: op_sig.clone(),
                batch_resignatures: vec![resign],
            },
            compromise_revoke: true,
            notify_key: [0xCD; 32].into(),
            timestamp: 1_000_200,
        });
        roundtrip(&PublishV3Status::Stored(Box::new(
            crate::owner::MutationReceipt {
                notify_key_gen: 2,
                cert_digest: bytes::Bytes::copy_from_slice(&cert.cert_digest()),
                ..Default::default()
            },
        )));
        roundtrip(&PublishV3Status::CertEquivocation);
        roundtrip(&PublishV3Status::MissingBatchResign);

        roundtrip(&RefillPrekeysV3Record {
            mutation: crate::testing::test_mutation(0, 0, 0),
            cert_seq: 1,
            account_id,
            batch,
            max_live_opks: 128,
            timestamp: 1_000_300,
        });
        roundtrip(&RefillV3Status::Stored(Box::new(
            crate::owner::MutationReceipt {
                remaining_opks: 2,
                live_batches: 1,
                ..Default::default()
            },
        )));
        roundtrip(&RefillV3Status::StaleBatchId);

        let claimed_opk = ClaimedOpkV3 {
            batch_id: 1,
            opk_id: opk_id_0,
            opk_ek: opk_ek_0,
            merkle_proof: proof,
            merkle_root: tree.root(),
            batch_sig: op_sig,
        };
        roundtrip(&claimed_opk);

        roundtrip(&ClaimedBundleV3 {
            account_id,
            cert: Some(cert.clone()),
            cert_seq: 1,
            revoked_before_seq: 0,
            manifest: manifest.clone(),
            spk,
            opk: Some(claimed_opk),
        });

        roundtrip(&ManifestV3View {
            manifest: manifest.clone(),
            cert_seq: 2,
            revoked_before_seq: 0,
            cert: None,
            requested_cert: Some(RequestedCertV3 {
                cert,
                superseded_at: Some(1_500_000),
            }),
        });

        let ct_spk = Bytes::from(vec![0x71u8; ML_KEM_1024_CT_LENGTH]);
        let ct_opk = Bytes::from(vec![0x72u8; ML_KEM_1024_CT_LENGTH]);
        let hid = compute_handshake_id(&ct_spk, Some(&ct_opk)).unwrap();
        let initial = StoredInitialMessageV3 {
            id: 9,
            enqueued_at: 1_234_567,
            version: V3_PROTOCOL_VERSION,
            sender_account_id: AccountId::from_bytes([0x01; 32]),
            recipient_account_id: account_id,
            handshake_id: hid,
            manifest_digest: [0x73; 64],
            spk_id,
            ct_spk,
            opk_id: Some(opk_id_0),
            ct_opk: Some(ct_opk),
            ek_a1: Bytes::from(vec![0x74u8; ML_KEM_1024_EK_LENGTH]),
            first_header: Bytes::from_static(b"hdr"),
            first_content: Bytes::from_static(b"body"),
            byte_len: 5_000,
        };
        roundtrip(&initial);
        roundtrip(&InitialDispositionV3::Added {
            id: 9,
            enqueued_at: 1_234_567,
        });
        roundtrip(&InitialDispositionV3::InboxFull);
        roundtrip(&InitialMessagePageV3 {
            required_bytes: 0,
            messages: vec![initial],
            has_more: true,
        });
        roundtrip(&HandshakeSnapshotV3 {
            manifest: Some(manifest),
            cert_seq: 1,
            revoked_before_seq: 0,
            superseded_cert_count: 1,
            max_batch_id: 2,
            live_batch_count: 1,
            remaining_opk_count: 16,
            pending_initial_messages: 3,
        });

        let token_hash = hash_write_token(&[0x88; 32]);
        let msg = StoredMessageV3 {
            enqueued_at: 1000,
            sequence: 7,
            token_hash,
            header: Bytes::from_static(b"hdr"),
            content: Bytes::from_static(b"body"),
            carried_initial: Some(Bytes::from_static(b"carried")),
        };
        roundtrip(&msg);
        roundtrip(&MailboxPageV3 {
            messages: vec![msg],
            has_more: true,
        });
        roundtrip(&RegisterWriteTokenV3Record {
            recipient: account_id,
            peer_slot_id: [0x02; 32],
            token_hash,
            grant_version: 42,
            pin_active: true,
            timestamp: 1_700_000_000_000,
        });
        roundtrip(&RevokeWriteTokenV3Record {
            target_through_version: None,
            recipient: account_id,
            peer_slot_id: [0x02; 32],
            token_hash: Some(token_hash),
            min_grant_version: 42,
        });
        roundtrip(&RevokeWriteTokenV3Record {
            target_through_version: None,
            recipient: account_id,
            peer_slot_id: [0x02; 32],
            token_hash: None,
            min_grant_version: 43,
        });

        roundtrip(&NotifyAuthRecord {
            notify_key: [0x77; 32],
            notify_key_gen: 4,
        });
        roundtrip(&WsNonceOutcome::Accepted);
        roundtrip(&WsNonceOutcome::CapacityExceeded);
    }

    #[test]
    fn serde_rejects_oversized_opk_batch_and_wrong_64_byte_length() {
        let leaf = OpkLeafInputV3 {
            opk_id: [0x11; 64],
            opk_ek: Bytes::from(vec![0x22; 4]),
        };
        let op_sig = OpSignature::from_slice(&vec![0x33u8; OP_SIGNATURE_LENGTH]).unwrap();
        let oversized = OpkBatchInputV3 {
            batch_id: 1,
            generation: 1,
            merkle_root: [0x44; 64],
            batch_sig: op_sig,
            leaves: vec![leaf; MAX_OPK_BATCH_SIZE + 1],
        };
        let bin = postcard::to_allocvec(&oversized).expect("serialize oversized");
        assert!(postcard::from_bytes::<OpkBatchInputV3>(&bin).is_err());

        let json = serde_json::to_string(&oversized).expect("json oversized");
        assert!(serde_json::from_str::<OpkBatchInputV3>(&json).is_err());

        // Mutate a known-valid JSON representation one field at a time so the failure proves
        // `token_hash` length validation rather than a missing required field.
        let valid_msg = StoredMessageV3 {
            enqueued_at: 1_700_000_000_000,
            sequence: 1,
            token_hash: [0x11; 64],
            header: Bytes::from_static(b"hdr"),
            content: Bytes::from_static(b"body"),
            carried_initial: None,
        };
        let mut msg_val = serde_json::to_value(&valid_msg).expect("serialize valid message");
        assert_eq!(
            serde_json::from_value::<StoredMessageV3>(msg_val.clone()).unwrap(),
            valid_msg
        );
        msg_val["token_hash"] = serde_json::json!([1, 2, 3]);
        assert!(serde_json::from_value::<StoredMessageV3>(msg_val).is_err());
    }
}
