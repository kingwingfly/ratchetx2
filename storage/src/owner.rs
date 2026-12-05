//! Values shared by owner recovery, authenticated commands and the relay transaction.
use crate::{ErrorKind, MAX_SAFE_INTEGER, Result, StoredCapabilityManifestV3};
use bytes::Bytes;
use sha2::{Digest, Sha512};
use std::collections::VecDeque;

include!(concat!(env!("OUT_DIR"), "/owner.v3.rs"));

/// Number of recent owner mutations retained for idempotent retries.
pub const MAX_MUTATION_RECEIPTS: usize = 128;

/// Insertion-ordered retry history plus the publish that activated the current certificate.
#[derive(Debug, Default)]
pub struct MutationReceipts {
    recent: VecDeque<MutationReceipt>,
    active_cert: Option<MutationReceipt>,
}

impl MutationReceipts {
    /// Record a newly committed operation. Replays do not change insertion order.
    pub fn insert(&mut self, receipt: MutationReceipt) {
        if self
            .active_cert
            .as_ref()
            .is_none_or(|r| r.cert_seq < receipt.cert_seq)
        {
            self.active_cert = Some(receipt.clone());
        }
        if self.recent.len() == MAX_MUTATION_RECEIPTS {
            self.recent.pop_front();
        }
        self.recent.push_back(receipt);
    }

    /// Find the outcome of a pending operation, including an older certificate activation.
    pub fn get(&self, id: &[u8; 16]) -> Option<&MutationReceipt> {
        self.recent
            .iter()
            .rev()
            .chain(self.active_cert.as_ref())
            .find(|r| r.operation_id.as_ref() == id)
    }

    /// The protected activation and the recent retry window, for restoring durable history.
    pub fn into_parts(self) -> (Option<MutationReceipt>, VecDeque<MutationReceipt>) {
        (self.active_cert, self.recent)
    }
}

impl OwnerBase {
    /// The predecessor of the first publish.
    pub const fn genesis() -> Self {
        Self {
            cert_seq: 0,
            manifest_seq: 0,
            max_batch_id: None,
        }
    }

    /// The last observed committed counters.
    pub const fn active(cert_seq: u64, manifest_seq: u64, max_batch_id: u64) -> Self {
        Self {
            cert_seq,
            manifest_seq,
            max_batch_id: Some(max_batch_id),
        }
    }

    /// Compare all signed counters. An unknown watermark is meaningful only during
    /// recovery with a cert-advancing, empty SPK installation.
    pub fn matches(&self, current: &Self, empty_rotation: bool) -> bool {
        self == current
            || (empty_rotation
                && self.max_batch_id.is_none()
                && self.cert_seq == current.cert_seq
                && self.manifest_seq == current.manifest_seq)
    }

    /// Whether these counters have a canonical representation.
    pub fn valid(&self) -> bool {
        *self == Self::genesis()
            || ((1..=MAX_SAFE_INTEGER).contains(&self.cert_seq)
                && (1..=MAX_SAFE_INTEGER).contains(&self.manifest_seq)
                && self.max_batch_id.is_none_or(|id| id <= MAX_SAFE_INTEGER))
    }
}

/// Identity of an authenticated logical operation.
#[derive(Clone, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct MutationStamp {
    /// Random per-operation token.
    pub operation_id: [u8; 16],
    /// Commitment to the semantic fields.
    #[cfg_attr(feature = "serde", serde(with = "crate::serde_helpers::bytes_64"))]
    pub effect_digest: [u8; 64],
    /// Signed state predecessor.
    pub expected_base: OwnerBase,
}

impl MutationStamp {
    /// Compare against the historical outcome before any predecessor check.
    pub fn replay(&self, receipt: MutationReceipt) -> Result<Box<MutationReceipt>> {
        if self.effect_digest.as_slice() != receipt.effect_digest.as_ref() {
            return Err(ErrorKind::InvalidArgument.into());
        }
        Ok(Box::new(receipt))
    }
}

/// Public commitment to a private notification credential.
pub fn notify_key_commitment(key: &[u8]) -> [u8; 64] {
    Sha512::new()
        .chain_update(b"notify.v3/key-commit\0")
        .chain_update(key)
        .finalize()
        .into()
}

impl From<pq_identity::BatchDescriptor> for BatchDescriptor {
    fn from(d: pq_identity::BatchDescriptor) -> Self {
        Self {
            generation: d.generation,
            batch_id: d.batch_id,
            leaf_count: d.leaf_count,
            merkle_root: Bytes::copy_from_slice(&d.merkle_root),
        }
    }
}
impl StoredCapabilityManifestV3 {
    /// Compute the canonical handshake transcript digest.
    pub fn digest(&self) -> Result<[u8; 64]> {
        pq_identity::manifest::ManifestBody {
            version: self.version,
            audience: &self.audience,
            account_id: self.account_id,
            cert_seq: self.cert_seq,
            manifest_seq: self.manifest_seq,
            generation: self.generation,
            issued_at: self.issued_at,
            expires_at: self.expires_at,
            spk_id: self.spk_id,
        }
        .digest()
        .map_err(|_| ErrorKind::InvalidArgument.into())
    }
}

impl OwnerSnapshot {
    /// The owner counters suitable for a subsequent signed operation.
    pub fn base(&self) -> OwnerBase {
        OwnerBase::active(self.cert_seq, self.manifest_seq, self.max_batch_id)
    }

    /// Bind an immutable receipt to the committed state.
    pub fn receipt_for(
        &self,
        stamp: &MutationStamp,
        batch: Option<BatchDescriptor>,
        remaining_opks: u32,
        live_batches: u32,
    ) -> MutationReceipt {
        MutationReceipt {
            operation_id: Bytes::copy_from_slice(&stamp.operation_id),
            effect_digest: Bytes::copy_from_slice(&stamp.effect_digest),
            notify_key_gen: self.notify_key_gen,
            cert_seq: self.cert_seq,
            cert_digest: self.cert_digest.clone(),
            manifest_seq: self.manifest_seq,
            manifest_digest: self.manifest_digest.clone(),
            max_batch_id: self.max_batch_id,
            revoked_before_seq: self.revoked_before_seq,
            batch,
            remaining_opks,
            live_batches,
        }
    }

    /// Assemble the common references from one transaction's committed rows.
    pub fn from_active(
        cert: &pq_identity::DelegationCert,
        manifest: &StoredCapabilityManifestV3,
        max_batch_id: u64,
        revoked_before_seq: u64,
        notify_gen: u64,
        notify_key: &[u8],
    ) -> Result<Self> {
        Ok(Self {
            cert_seq: cert.cert_seq(),
            cert_digest: Bytes::copy_from_slice(&cert.cert_digest()),
            cert_body_digest: Bytes::copy_from_slice(&cert.cert_body_digest()),
            manifest_seq: manifest.manifest_seq,
            manifest_digest: Bytes::copy_from_slice(&manifest.digest()?),
            generation: manifest.generation,
            spk_id: Bytes::copy_from_slice(&manifest.spk_id),
            revoked_before_seq,
            max_batch_id,
            notify_key_gen: notify_gen,
            notify_key_commitment: Bytes::copy_from_slice(&notify_key_commitment(notify_key)),
            batches: Vec::new(),
            receipt: None,
        })
    }
}
