//! Rows returned by canonical `SCHEMA_V8` identity SQLite queries.

use pq_identity::{
    AccountId, DelegationCert, MERKLE_HASH_LENGTH, OpPublicKey, OpSignature, RootPublicKey,
};
use prost::Message as _;
use serde::Deserialize;
use storage::{
    Bytes, IdentityCertRecord, NotifyAuthRecord, StoredCapabilityManifestV3,
    StoredInitialMessageV3, StoredMessageV3, StoredSpkV3,
};
use worker::{Error, Result};

use crate::objects::sql::{Blob, SecretBlob};

pub(super) fn fixed_blob<const N: usize>(blob: Blob, name: &str) -> Result<[u8; N]> {
    blob.into_vec()
        .try_into()
        .map_err(|_| Error::RustError(format!("corrupt stored {name} length")))
}

pub(super) fn encode_cert_blob(cert: &DelegationCert) -> Vec<u8> {
    protocol::handshake_v3::DelegationCert::from(cert).encode_to_vec()
}

pub(super) fn decode_cert_blob(blob: &[u8]) -> Result<DelegationCert> {
    let proto = protocol::handshake_v3::DelegationCert::decode(blob)
        .map_err(|e| Error::RustError(format!("corrupt stored delegation cert: {e}")))?;
    DelegationCert::try_from(&proto)
        .map_err(|e| Error::RustError(format!("corrupt stored delegation cert fields: {e}")))
}

#[derive(Deserialize)]
pub(super) struct SchemaVersionRow {
    pub(super) schema_version: u64,
}

#[derive(Deserialize)]
pub(super) struct CountRow {
    pub(super) count: u64,
}

#[derive(Deserialize)]
pub(super) struct OldestRow {
    pub(super) oldest: Option<u64>,
}

#[derive(Deserialize)]
pub(super) struct CertSeqRow {
    #[allow(dead_code)]
    pub(super) cert_seq: u64,
}

#[derive(Deserialize)]
pub(super) struct IdentityCertRow {
    pub(super) root_pk: Blob,
    pub(super) cert_seq: u64,
    pub(super) op_pk: Blob,
    pub(super) issued_at: u64,
    pub(super) expires_at: u64,
    pub(super) cert_body_digest: Blob,
    pub(super) cert_blob: Blob,
    pub(super) revoked_before_seq: u64,
    pub(super) notify_key: SecretBlob,
    pub(super) notify_key_gen: u64,
    pub(super) max_batch_id: u64,
}

impl TryFrom<IdentityCertRow> for IdentityCertRecord {
    type Error = Error;

    fn try_from(row: IdentityCertRow) -> Result<Self> {
        let root_pk = RootPublicKey::from_bytes(fixed_blob(row.root_pk, "root_pk")?);
        let op_pk = OpPublicKey::from_slice(&row.op_pk)
            .map_err(|_| Error::RustError("corrupt stored op_pk length".into()))?;
        let cert_body_digest = fixed_blob(row.cert_body_digest, "cert_body_digest")?;
        let cert = decode_cert_blob(&row.cert_blob)?;
        let mut notify_key = [0u8; storage::NOTIFY_KEY_LENGTH];
        if row.notify_key.len() != storage::NOTIFY_KEY_LENGTH {
            return Err(Error::RustError("corrupt stored notify_key length".into()));
        }
        notify_key.copy_from_slice(&row.notify_key);
        Ok(Self {
            root_pk,
            cert_seq: row.cert_seq,
            op_pk,
            issued_at: row.issued_at,
            expires_at: row.expires_at,
            cert_body_digest,
            cert,
            revoked_before_seq: row.revoked_before_seq,
            notify_key,
            notify_key_gen: row.notify_key_gen,
            max_batch_id: row.max_batch_id,
        })
    }
}

#[derive(Deserialize)]
pub(super) struct NotifyAuthRow {
    pub(super) notify_key: SecretBlob,
    pub(super) notify_key_gen: u64,
}

impl TryFrom<NotifyAuthRow> for NotifyAuthRecord {
    type Error = Error;

    fn try_from(row: NotifyAuthRow) -> Result<Self> {
        if row.notify_key.len() != storage::NOTIFY_KEY_LENGTH {
            return Err(Error::RustError("corrupt stored notify_key length".into()));
        }
        let mut notify_key = [0u8; storage::NOTIFY_KEY_LENGTH];
        notify_key.copy_from_slice(&row.notify_key);
        Ok(Self {
            notify_key,
            notify_key_gen: row.notify_key_gen,
        })
    }
}

#[derive(Deserialize)]
pub(super) struct NotifyKeyGenRow {
    pub(super) notify_key_gen: u64,
}

#[derive(Deserialize)]
pub(super) struct CertHeaderRow {
    pub(super) cert_seq: u64,
    pub(super) revoked_before_seq: u64,
    pub(super) cert_blob: Blob,
    #[allow(dead_code)]
    pub(super) max_batch_id: u64,
}

#[derive(Deserialize)]
pub(super) struct CertManifestHeaderRow {
    pub(super) cert_seq: u64,
    pub(super) revoked_before_seq: u64,
    pub(super) cert_blob: Option<Blob>,
}

#[derive(Deserialize)]
pub(super) struct CertMetaRow {
    pub(super) cert_seq: u64,
    pub(super) revoked_before_seq: u64,
    pub(super) max_batch_id: u64,
}

#[derive(Deserialize)]
pub(super) struct SupersededCertRow {
    pub(super) cert_blob: Blob,
    pub(super) superseded_at: u64,
}

#[derive(Deserialize)]
pub(super) struct ManifestRow {
    pub(super) version: u32,
    pub(super) audience: String,
    pub(super) account_id: Blob,
    pub(super) cert_seq: u64,
    pub(super) manifest_seq: u64,
    pub(super) generation: u64,
    pub(super) issued_at: u64,
    pub(super) expires_at: u64,
    pub(super) spk_id: Blob,
    pub(super) spk_ek: Blob,
    pub(super) spk_sig: Blob,
    pub(super) manifest_sig: Blob,
    pub(super) manifest_blob: Blob,
}

impl ManifestRow {
    pub(super) fn into_manifest_and_spk(self) -> Result<(StoredCapabilityManifestV3, StoredSpkV3)> {
        let account_id = AccountId::from_bytes(fixed_blob(self.account_id, "account_id")?);
        let spk_id = fixed_blob(self.spk_id, "spk_id")?;
        let manifest_sig = OpSignature::from_slice(&self.manifest_sig)
            .map_err(|_| Error::RustError("corrupt stored manifest_sig length".into()))?;
        let spk_sig = OpSignature::from_slice(&self.spk_sig)
            .map_err(|_| Error::RustError("corrupt stored spk_sig length".into()))?;
        let manifest = StoredCapabilityManifestV3 {
            version: self.version,
            audience: self.audience,
            account_id,
            cert_seq: self.cert_seq,
            manifest_seq: self.manifest_seq,
            generation: self.generation,
            issued_at: self.issued_at,
            expires_at: self.expires_at,
            spk_id,
            signature: manifest_sig,
            manifest_blob: Bytes::from(self.manifest_blob.into_vec()),
        };
        let spk = StoredSpkV3 {
            generation: self.generation,
            spk_id,
            spk_ek: Bytes::from(self.spk_ek.into_vec()),
            spk_sig,
        };
        Ok((manifest, spk))
    }
}

#[derive(Deserialize)]
pub(super) struct PublishManifestRow {
    pub(super) manifest_seq: u64,
    pub(super) generation: u64,
    pub(super) spk_id: Blob,
}

#[derive(Deserialize)]
pub(super) struct RetainedSpkRow {
    pub(super) spk_id: Blob,
    pub(super) prev_spk_id: Option<Blob>,
}

#[derive(Deserialize)]
pub(super) struct OpkBatchRootRow {
    pub(super) generation: u64,
    pub(super) leaf_count: u32,
    pub(super) batch_id: u64,
    pub(super) merkle_root: Blob,
}

impl OpkBatchRootRow {
    pub(super) fn descriptor(self) -> Result<pq_identity::BatchDescriptor> {
        Ok(pq_identity::BatchDescriptor {
            generation: self.generation,
            batch_id: self.batch_id,
            leaf_count: self.leaf_count,
            merkle_root: fixed_blob(self.merkle_root, "merkle_root")?,
        })
    }
}

#[derive(Deserialize)]
pub(super) struct OpkBatchRow {
    pub(super) leaf_count: u32,
    pub(super) merkle_root: Blob,
    pub(super) batch_sig: Blob,
    pub(super) leaf_hashes: Blob,
}

impl OpkBatchRow {
    pub(super) fn decode_leaf_hashes(&self) -> Result<Vec<[u8; MERKLE_HASH_LENGTH]>> {
        let expected_bytes = (self.leaf_count as usize).saturating_mul(MERKLE_HASH_LENGTH);
        if self.leaf_hashes.len() != expected_bytes {
            return Err(Error::RustError("corrupt stored leaf_hashes length".into()));
        }
        let (chunks, rem) = self.leaf_hashes.as_chunks::<MERKLE_HASH_LENGTH>();
        if !rem.is_empty() {
            return Err(Error::RustError("corrupt stored leaf_hashes length".into()));
        }
        Ok(chunks.to_vec())
    }
}

#[derive(Deserialize)]
pub(super) struct OpkLeafRow {
    pub(super) batch_id: u64,
    pub(super) leaf_index: u32,
    pub(super) opk_id: Blob,
    pub(super) opk_ek: Blob,
}

#[derive(Deserialize)]
pub(super) struct FingerprintRow {
    pub(super) kem_fingerprint: Blob,
}
#[derive(Deserialize)]
pub(super) struct ClaimTimestampRow {
    pub(super) claimed_at: u64,
}
#[derive(Deserialize)]
pub(super) struct ReceiptRow {
    pub(super) receipt: Blob,
}
pub(super) fn decode_receipt(blob: &[u8]) -> Result<storage::owner::MutationReceipt> {
    storage::owner::MutationReceipt::decode(blob).map_err(|e| Error::RustError(e.to_string()))
}
#[derive(Deserialize)]
pub(super) struct BatchLeafIndexRow {
    pub(super) batch_id: u64,
    pub(super) leaf_index: u32,
}
#[derive(Deserialize)]
pub(super) struct RefillBaseRow {
    pub(super) manifest_seq: u64,
    pub(super) cert_seq: u64,
    pub(super) max_batch_id: u64,
    pub(super) generation: u64,
    pub(super) spk_ek: Blob,
}

#[derive(Deserialize)]
pub(super) struct InboxIdRow {
    pub(super) id: u64,
}

#[derive(Deserialize)]
pub(super) struct InboxIdempotencyRow {
    pub(super) id: u64,
    pub(super) enqueued_at: u64,
    pub(super) payload_hash: Blob,
}

#[derive(Deserialize)]
pub(super) struct InboxMetaRow {
    pub(super) id: u64,
    pub(super) byte_len: u64,
}

#[derive(Deserialize)]
pub(super) struct InboxRow {
    pub(super) id: u64,
    pub(super) enqueued_at: u64,
    pub(super) version: u32,
    pub(super) sender_account_id: Blob,
    pub(super) handshake_id: Blob,
    pub(super) manifest_digest: Blob,
    pub(super) spk_id: Blob,
    pub(super) ct_spk: Blob,
    pub(super) opk_id: Option<Blob>,
    pub(super) ct_opk: Option<Blob>,
    pub(super) ek_a1: Blob,
    pub(super) first_header: Blob,
    pub(super) first_content: Blob,
    pub(super) byte_len: u32,
}

impl InboxRow {
    pub(super) fn into_stored(self, recipient: AccountId) -> Result<StoredInitialMessageV3> {
        Ok(StoredInitialMessageV3 {
            id: self.id,
            enqueued_at: self.enqueued_at,
            version: self.version,
            sender_account_id: AccountId::from_bytes(fixed_blob(
                self.sender_account_id,
                "sender_account_id",
            )?),
            recipient_account_id: recipient,
            handshake_id: fixed_blob(self.handshake_id, "handshake_id")?,
            manifest_digest: fixed_blob(self.manifest_digest, "manifest_digest")?,
            spk_id: fixed_blob(self.spk_id, "spk_id")?,
            ct_spk: Bytes::from(self.ct_spk.into_vec()),
            opk_id: self.opk_id.map(|b| fixed_blob(b, "opk_id")).transpose()?,
            ct_opk: self.ct_opk.map(|b| Bytes::from(b.into_vec())),
            ek_a1: Bytes::from(self.ek_a1.into_vec()),
            first_header: Bytes::from(self.first_header.into_vec()),
            first_content: Bytes::from(self.first_content.into_vec()),
            byte_len: self.byte_len,
        })
    }
}

#[derive(Deserialize)]
pub(super) struct AckedInitialRow {
    pub(super) id: u64,
    pub(super) enqueued_at: u64,
    pub(super) sender_account_id: Blob,
    pub(super) handshake_id: Blob,
    pub(super) payload_hash: Blob,
}

#[derive(Deserialize)]
pub(super) struct EvictedAckRow {
    pub(super) sender_account_id: Blob,
    pub(super) handshake_id: Blob,
    pub(super) expires_at: u64,
}

#[derive(Deserialize)]
pub(super) struct EvictedBucketRow {
    pub(super) bucket_id: u64,
    pub(super) expires_at: u64,
    pub(super) insertions: u64,
    pub(super) saturated: u64,
    pub(super) bits: Blob,
}

#[derive(Deserialize)]
pub(super) struct RevokedFloorRow {
    pub(super) floor: u64,
    pub(super) captured_target: Option<u64>,
}

#[derive(Deserialize)]
pub(super) struct RecipientStatsRow {
    pub(super) last_sequence: i64,
    pub(super) message_count: i64,
    pub(super) total_bytes: i64,
    pub(super) authorized_peer_count: i64,
}

pub(super) struct ValidRecipientStats {
    pub(super) last_sequence: u64,
    pub(super) message_count: u64,
    pub(super) total_bytes: u64,
    pub(super) authorized_peer_count: u64,
}

impl RecipientStatsRow {
    pub(super) fn try_into_valid(self) -> std::result::Result<ValidRecipientStats, storage::Error> {
        let (Ok(last_sequence), Ok(message_count), Ok(total_bytes), Ok(authorized_peer_count)) = (
            u64::try_from(self.last_sequence),
            u64::try_from(self.message_count),
            u64::try_from(self.total_bytes),
            u64::try_from(self.authorized_peer_count),
        ) else {
            return Err(storage::Error::new(
                storage::ErrorKind::Corrupt,
                "negative recipient_stats mailbox counters",
            ));
        };
        Ok(ValidRecipientStats {
            last_sequence,
            message_count,
            total_bytes,
            authorized_peer_count,
        })
    }
}

#[derive(Deserialize)]
pub(super) struct LastSequenceRow {
    pub(super) last_sequence: u64,
}

#[derive(Deserialize)]
pub(super) struct PeerGrantRow {
    pub(super) max_version: i64,
    pub(super) revoked_below_version: i64,
    pub(super) active_token_hash: Option<Blob>,
    pub(super) message_count: i64,
    pub(super) total_bytes: i64,
}

pub(super) struct ValidPeerGrant {
    pub(super) max_version: u64,
    pub(super) revoked_below_version: u64,
    pub(super) active_token_hash: Option<Blob>,
    pub(super) message_count: u64,
    pub(super) total_bytes: u64,
}

impl PeerGrantRow {
    pub(super) fn try_into_valid(self) -> std::result::Result<ValidPeerGrant, storage::Error> {
        let (Ok(max_version), Ok(revoked_below_version), Ok(message_count), Ok(total_bytes)) = (
            u64::try_from(self.max_version),
            u64::try_from(self.revoked_below_version),
            u64::try_from(self.message_count),
            u64::try_from(self.total_bytes),
        ) else {
            return Err(storage::Error::new(
                storage::ErrorKind::Corrupt,
                "negative peer_grants mailbox counters",
            ));
        };
        Ok(ValidPeerGrant {
            max_version,
            revoked_below_version,
            active_token_hash: self.active_token_hash,
            message_count,
            total_bytes,
        })
    }
}

#[derive(Deserialize)]
pub(super) struct WriteTokenRow {
    pub(super) peer_slot_id: Blob,
}

#[derive(Deserialize)]
pub(super) struct WriteTokenAuthRow {
    pub(super) token_hash: Blob,
    pub(super) peer_slot_id: Blob,
    pub(super) grant_version: u64,
}

#[derive(Deserialize)]
pub(super) struct TokenHashRow {
    pub(super) token_hash: Blob,
}

#[derive(Deserialize)]
pub(super) struct DedupRow {
    pub(super) sequence: u64,
    pub(super) expires_at: u64,
}

#[derive(Deserialize)]
pub(super) struct DeletedPeerBytesRow {
    pub(super) peer_slot_id: Blob,
    pub(super) bytes: i64,
    pub(super) actual_bytes: i64,
}

#[derive(Deserialize)]
pub(super) struct MessageMetaRow {
    pub(super) sequence: u64,
    pub(super) bytes: i64,
    pub(super) actual_bytes: i64,
}

#[derive(Deserialize)]
pub(super) struct SequenceRow {
    #[allow(dead_code)]
    pub(super) sequence: u64,
}

#[derive(Deserialize)]
pub(super) struct MailboxRow {
    pub(super) created_at: u64,
    pub(super) sequence: u64,
    pub(super) token_hash: Blob,
    pub(super) header: Blob,
    pub(super) content: Blob,
    pub(super) carried_initial: Option<Blob>,
    pub(super) bytes: i64,
}

impl TryFrom<MailboxRow> for StoredMessageV3 {
    type Error = Error;

    fn try_from(row: MailboxRow) -> Result<Self> {
        let recorded_bytes = u64::try_from(row.bytes).map_err(|_| {
            Error::RustError(format!(
                "corrupt stored mailbox negative bytes: {}",
                row.bytes
            ))
        })?;
        let actual_bytes = (row.header.len() as u64)
            .checked_add(row.content.len() as u64)
            .and_then(|n| n.checked_add(row.carried_initial.as_ref().map_or(0, |b| b.len() as u64)))
            .ok_or_else(|| Error::RustError("corrupt stored mailbox bytes overflow".into()))?;
        if recorded_bytes != actual_bytes {
            return Err(Error::RustError(format!(
                "corrupt stored mailbox bytes mismatch: recorded {recorded_bytes}, actual {actual_bytes}"
            )));
        }
        Ok(Self {
            enqueued_at: row.created_at,
            sequence: row.sequence,
            token_hash: fixed_blob(row.token_hash, "token_hash")?,
            header: Bytes::from(row.header.into_vec()),
            content: Bytes::from(row.content.into_vec()),
            carried_initial: row.carried_initial.map(|b| Bytes::from(b.into_vec())),
        })
    }
}
