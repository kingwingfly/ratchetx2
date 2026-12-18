//! Pure decisions applied under the account lock or within a SQLite transaction.

use pq_identity::{
    AccountId, BatchDescriptor, DelegationCert, KemFingerprint, MAX_OPK_BATCH_SIZE, OpSignature,
    OpkMerkleTree,
};
use sha2::{Digest, Sha512};
use std::collections::{BTreeMap, BTreeSet};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use crate::{
    ACKED_INITIAL_TOMBSTONE_TTL_MS, ErrorKind, HandshakeId, MAX_CLOCK_SKEW_MS, MAX_HEADER_SIZE,
    MAX_INITIAL_MESSAGE_SIZE, MAX_INLINE_MESSAGE_SIZE, MAX_OPK_CLAIMS_PER_HOUR, MAX_SAFE_INTEGER,
    OPK_CLAIM_BUDGET_WINDOW_MS, OpkBatchInputV3, OpkLeafInputV3, PrekeyId, PublishV3Record,
    PublishV3Status, RefillPrekeysV3Record, RefillV3Status, Result, SpkPublishV3,
    StoredCapabilityManifestV3, StoredSpkV3,
};

/// Maximum number of unexhausted batches in one generation.
pub const MAX_LIVE_BATCHES: usize = 16;
/// Maximum number of live leaves in one generation.
pub const MAX_LIVE_LEAVES: usize = MAX_LIVE_BATCHES * MAX_OPK_BATCH_SIZE;

/// Authenticated live account state used to decide a publish.
pub struct PublishBase<'a> {
    /// First committed certificate at the current sequence.
    pub cert: &'a DelegationCert,
    /// Highest committed manifest sequence.
    pub manifest_seq: u64,
    /// Active SPK generation and ID.
    pub spk: (u64, PrekeyId),
    /// Private notify credential and generation.
    pub notify: (&'a [u8], u64),
    /// Monotone batch allocation watermark.
    pub max_batch_id: u64,
    /// Unexhausted batch descriptors.
    pub batches: Vec<BatchDescriptor>,
    /// Number of unclaimed OPKs across those batches.
    pub remaining_opks: u32,
    /// Descriptors requested by the publisher for batches exhausted since its snapshot.
    pub exhausted: Vec<BatchDescriptor>,
    /// Current compromise floor.
    pub revoked_before_seq: u64,
}

/// A validated batch, ready to persist with its original leaf ordering.
#[derive(Clone, Debug)]
pub struct ValidatedBatch {
    /// Unique allocation ID.
    pub batch_id: u64,
    /// Owning generation.
    pub generation: u64,
    /// Original tree, retained through partial claims.
    pub tree: OpkMerkleTree,
    /// Operational signature over the immutable descriptor.
    pub batch_sig: OpSignature,
    /// Unclaimed leaves indexed by their original positions.
    pub remaining_leaves: BTreeMap<u32, OpkLeafInputV3>,
}

impl ValidatedBatch {
    /// The immutable signed descriptor.
    pub fn descriptor(&self) -> BatchDescriptor {
        BatchDescriptor {
            generation: self.generation,
            batch_id: self.batch_id,
            leaf_count: self.tree.leaf_count(),
            merkle_root: self.tree.root(),
        }
    }
}

/// Compute the cross-role fingerprint of an encoded SPK or OPK.
pub fn fingerprint(ek: &[u8]) -> Result<KemFingerprint> {
    Ok(KemFingerprint::from_ek(
        ek.try_into().map_err(|_| ErrorKind::InvalidArgument)?,
    ))
}

fn batch_plan(
    batch: OpkBatchInputV3,
    active_spk: &[u8],
    live: &BTreeSet<[u8; 64]>,
) -> std::result::Result<ValidatedBatch, RefillV3Status> {
    if !(1..=MAX_OPK_BATCH_SIZE).contains(&batch.leaves.len()) {
        return Err(RefillV3Status::InvalidBatch);
    }
    let mut seen = BTreeSet::from([*fingerprint(active_spk)
        .map_err(|_| RefillV3Status::InvalidBatch)?
        .as_bytes()]);
    let mut hashes = Vec::with_capacity(batch.leaves.len());
    let mut leaves = BTreeMap::new();
    for (idx, leaf) in batch.leaves.into_iter().enumerate() {
        let index = idx as u32;
        let (id, hash) = pq_identity::opk_leaf_hash_from_ek(index, &leaf.opk_ek)
            .map_err(|_| RefillV3Status::InvalidBatch)?;
        if id != leaf.opk_id {
            return Err(RefillV3Status::InvalidBatch);
        }
        let fp = *fingerprint(&leaf.opk_ek)
            .map_err(|_| RefillV3Status::InvalidBatch)?
            .as_bytes();
        if live.contains(&fp) || !seen.insert(fp) {
            return Err(RefillV3Status::DuplicatePrekey);
        }
        hashes.push(hash);
        leaves.insert(index, leaf);
    }
    let tree = OpkMerkleTree::from_leaf_hashes(hashes).map_err(|_| RefillV3Status::InvalidBatch)?;
    if tree.root() != batch.merkle_root {
        return Err(RefillV3Status::InvalidBatch);
    }
    Ok(ValidatedBatch {
        batch_id: batch.batch_id,
        generation: batch.generation,
        tree,
        batch_sig: batch.batch_sig,
        remaining_leaves: leaves,
    })
}

/// Prepared inventory mutation for a committed publish.
pub enum SpkPlan {
    /// Replace the active generation.
    Install(StoredSpkV3, Option<Box<ValidatedBatch>>),
    /// Update signatures for the active SPK and the named live batches.
    Keep(OpSignature, BTreeMap<u64, OpSignature>),
}

/// Side effect on the retained certificate history.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum CertChange {
    /// Preserve the historical rows.
    Keep,
    /// Save the prior active certificate for in-flight initials.
    Supersede,
    /// Delete superseded certificates on compromise.
    Revoke,
}

/// Complete accepted publish, including its authoritative full certificate.
pub struct PublishPlan {
    /// Canonical certificate to store.
    pub cert: DelegationCert,
    /// History mutation.
    pub change: CertChange,
    /// Resulting revocation floor.
    pub revoked_before_seq: u64,
    /// Resulting generation of the notify credential.
    pub notify_key_gen: u64,
    /// Fresh guarded notify key.
    pub notify_key: Zeroizing<[u8; 32]>,
    /// New manifest.
    pub manifest: StoredCapabilityManifestV3,
    /// Atomic inventory mutation.
    pub spk: SpkPlan,
    /// Resulting batch watermark.
    pub max_batch_id: u64,
    remaining_opks: u32,
    live_batches: u32,
}

impl PublishPlan {
    /// Canonical result returned after applying this plan.
    pub fn receipt(
        &self,
        stamp: &crate::owner::MutationStamp,
    ) -> Result<crate::owner::MutationReceipt> {
        let snapshot = crate::owner::OwnerSnapshot::from_active(
            &self.cert,
            &self.manifest,
            self.max_batch_id,
            self.revoked_before_seq,
            self.notify_key_gen,
            self.notify_key.as_slice(),
        )?;
        let installed_batch = match &self.spk {
            SpkPlan::Install(_, batch) => batch.as_ref().map(|b| b.descriptor().into()),
            SpkPlan::Keep(_, _) => None,
        };
        Ok(snapshot.receipt_for(
            stamp,
            installed_batch,
            self.remaining_opks,
            self.live_batches,
        ))
    }
}

fn positive(n: u64) -> Result<()> {
    if !(1..=MAX_SAFE_INTEGER).contains(&n) {
        return Err(ErrorKind::InvalidArgument.into());
    }
    Ok(())
}

/// Plan an initial or subsequent publish against the state observed at commit time.
pub fn publish(
    record: PublishV3Record,
    base: Option<&PublishBase<'_>>,
    now: u64,
) -> Result<std::result::Result<PublishPlan, PublishV3Status>> {
    use PublishV3Status as Status;
    let m = &record.manifest;
    for n in [
        now,
        record.timestamp,
        m.manifest_seq,
        m.generation,
        m.issued_at,
        m.expires_at,
    ] {
        positive(n)?;
    }
    record
        .cert
        .validate_cheap(Some(&m.account_id), None)
        .map_err(|_| ErrorKind::InvalidArgument)?;
    if m.version != crate::V3_PROTOCOL_VERSION
        || m.audience.is_empty()
        || m.cert_seq != record.cert.cert_seq()
        || m.issued_at >= m.expires_at
    {
        return Err(ErrorKind::InvalidArgument.into());
    }
    if record
        .cert
        .check_freshness_live(now, MAX_CLOCK_SKEW_MS)
        .is_err()
    {
        return Ok(Err(Status::CertExpired));
    }
    if m.issued_at > now.saturating_add(MAX_CLOCK_SKEW_MS) || m.expires_at <= now {
        return Ok(Err(Status::ManifestExpired));
    }
    let cert_seq = record.cert.cert_seq();
    let mut change = CertChange::Keep;
    if let Some(old) = base {
        if record.cert.root_pk() != old.cert.root_pk() {
            return Ok(Err(Status::CertEquivocation));
        }
        if cert_seq < old.cert.cert_seq() {
            return Ok(Err(Status::CertRollback));
        }
        if cert_seq == old.cert.cert_seq() {
            if record.cert.cert_body_digest() != old.cert.cert_body_digest() {
                return Ok(Err(Status::CertEquivocation));
            }
            if record.compromise_revoke {
                return Ok(Err(Status::InvalidRevocation));
            }
        } else {
            change = if record.compromise_revoke {
                CertChange::Revoke
            } else {
                CertChange::Supersede
            };
        }
    }
    let current = base.map_or_else(crate::owner::OwnerBase::genesis, |b| {
        crate::owner::OwnerBase::active(b.cert.cert_seq(), b.manifest_seq, b.max_batch_id)
    });
    let empty_rotation = change != CertChange::Keep
        && matches!(
            &record.spk_update,
            SpkPublishV3::Install {
                initial_opk_batch: None,
                ..
            }
        );
    if !record
        .mutation
        .expected_base
        .matches(&current, empty_rotation)
    {
        return Ok(Err(Status::StaleManifestSeq));
    }
    if base
        .map_or(0, |b| b.manifest_seq)
        .checked_add(1)
        .filter(|&n| n <= MAX_SAFE_INTEGER)
        != Some(m.manifest_seq)
    {
        return Ok(Err(Status::StaleManifestSeq));
    }
    let notify_key_gen = base
        .map_or(0, |b| b.notify.1)
        .checked_add(1)
        .filter(|&n| n <= MAX_SAFE_INTEGER)
        .ok_or(ErrorKind::LimitExceeded)?;
    if base.is_some_and(|b| bool::from(record.notify_key.as_slice().ct_eq(b.notify.0))) {
        return Ok(Err(Status::ReusedNotifyKey));
    }
    let mut max_batch_id = base.map_or(0, |b| b.max_batch_id);
    let (spk, remaining_opks, live_batches) = match record.spk_update {
        SpkPublishV3::Install {
            spk,
            initial_opk_batch,
        } => {
            spk.validate()?;
            if (spk.generation, spk.spk_id) != (m.generation, m.spk_id) {
                return Err(ErrorKind::InvalidArgument.into());
            }
            if base.is_some_and(|b| spk.generation <= b.spk.0) {
                return Ok(Err(Status::InvalidSpkTransition));
            }
            let batch = if let Some(batch) = initial_opk_batch {
                positive(batch.batch_id)?;
                positive(batch.generation)?;
                if batch.generation != m.generation {
                    return Ok(Err(Status::InvalidSpkTransition));
                }
                if batch.batch_id <= max_batch_id {
                    return Ok(Err(Status::StaleBatchId));
                }
                max_batch_id = batch.batch_id;
                match batch_plan(batch, &spk.spk_ek, &BTreeSet::new()) {
                    Ok(b) => Some(Box::new(b)),
                    Err(_) => return Ok(Err(Status::InvalidOpkBatch)),
                }
            } else {
                None
            };
            let remaining = batch
                .as_ref()
                .map_or(0, |b| b.remaining_leaves.len() as u32);
            let live = u32::from(batch.is_some());
            (SpkPlan::Install(spk, batch), remaining, live)
        }
        SpkPublishV3::KeepAndResign {
            spk_sig,
            batch_resignatures,
        } => {
            let Some(old) = base else {
                return Ok(Err(Status::InvalidSpkTransition));
            };
            if old.spk != (m.generation, m.spk_id) {
                return Ok(Err(Status::InvalidSpkTransition));
            }
            if batch_resignatures.len() > MAX_LIVE_BATCHES {
                return Ok(Err(Status::BatchResignMismatch));
            }
            let mut seen = BTreeSet::new();
            let mut signatures = BTreeMap::new();
            for r in batch_resignatures {
                if r.batch_id == 0
                    || r.batch_id > max_batch_id
                    || !seen.insert(r.batch_id)
                    || r.generation != m.generation
                    || !(1..=MAX_OPK_BATCH_SIZE).contains(&(r.leaf_count as usize))
                {
                    return Ok(Err(Status::BatchResignMismatch));
                }
                if let Some(desc) = old.batches.iter().find(|d| d.batch_id == r.batch_id) {
                    if *desc != r.descriptor() {
                        return Ok(Err(Status::BatchResignMismatch));
                    }
                    signatures.insert(r.batch_id, r.batch_sig);
                } else if !old.exhausted.contains(&r.descriptor()) {
                    return Ok(Err(Status::BatchResignMismatch));
                }
            }
            if change != CertChange::Keep && signatures.len() != old.batches.len() {
                return Ok(Err(Status::MissingBatchResign));
            }
            (
                SpkPlan::Keep(spk_sig, signatures),
                old.remaining_opks,
                old.batches.len() as u32,
            )
        }
    };
    let revoked_before_seq = if record.compromise_revoke {
        cert_seq
    } else {
        base.map_or(0, |b| b.revoked_before_seq)
    };
    let cert = match base {
        Some(b) if change == CertChange::Keep => b.cert.clone(),
        _ => record.cert,
    };
    Ok(Ok(PublishPlan {
        cert,
        change,
        revoked_before_seq,
        max_batch_id,
        notify_key_gen,
        notify_key: record.notify_key,
        manifest: record.manifest,
        spk,
        remaining_opks,
        live_batches,
    }))
}

/// Recheck the authenticated certificate sequence, inventory and allocation watermark on refill.
pub fn refill(
    record: RefillPrekeysV3Record,
    base: &crate::owner::OwnerBase,
    generation: u64,
    spk_ek: &[u8],
    live_batches: usize,
    live: &BTreeSet<[u8; 64]>,
) -> std::result::Result<ValidatedBatch, RefillV3Status> {
    refill_with_live_count(
        record,
        base,
        generation,
        spk_ek,
        live_batches,
        live.len(),
        live,
    )
}

/// Variant of [`refill`] for backends that count live OPK leaves separately from indexed
/// candidate-fingerprint collision lookups so refill avoids loading every live leaf fingerprint.
pub fn refill_with_live_count(
    record: RefillPrekeysV3Record,
    base: &crate::owner::OwnerBase,
    generation: u64,
    spk_ek: &[u8],
    live_batches: usize,
    live_leaf_count: usize,
    live_collisions: &BTreeSet<[u8; 64]>,
) -> std::result::Result<ValidatedBatch, RefillV3Status> {
    if record.cert_seq != base.cert_seq {
        return Err(RefillV3Status::StaleCertSeq);
    }
    if &record.mutation.expected_base != base {
        return Err(RefillV3Status::StaleBatchId);
    }
    if record.batch.generation != generation {
        return Err(RefillV3Status::StaleGeneration);
    }
    if record.batch.batch_id <= base.max_batch_id.unwrap_or(0) {
        return Err(RefillV3Status::StaleBatchId);
    }
    if !(1..=MAX_OPK_BATCH_SIZE).contains(&record.batch.leaves.len()) {
        return Err(RefillV3Status::InvalidBatch);
    }
    if live_batches >= MAX_LIVE_BATCHES
        || live_leaf_count.saturating_add(record.batch.leaves.len())
            > record.max_live_opks.min(MAX_LIVE_LEAVES)
    {
        return Err(RefillV3Status::LimitExceeded);
    }
    batch_plan(record.batch, spk_ek, live_collisions)
}

/// The rolling claim window for a currently live peer.
pub struct ClaimWindow {
    /// Timestamps at or before this time have expired.
    pub cutoff: u64,
    /// The caller may consume one OPK and record the successful pop.
    pub may_pop: bool,
}

/// Check the peer's validity before pruning timestamps or touching an OPK.
pub fn claim(
    cert: &DelegationCert,
    manifest: &StoredCapabilityManifestV3,
    timestamps: &[u64],
    now: u64,
) -> Result<ClaimWindow> {
    cert.check_freshness_live(now, MAX_CLOCK_SKEW_MS)
        .map_err(|_| ErrorKind::PeerCertExpired)?;
    if manifest.issued_at > now.saturating_add(MAX_CLOCK_SKEW_MS) || manifest.expires_at <= now {
        return Err(ErrorKind::PeerManifestExpired.into());
    }
    let cutoff = now.saturating_sub(OPK_CLAIM_BUDGET_WINDOW_MS);
    Ok(ClaimWindow {
        cutoff,
        may_pop: timestamps.iter().filter(|&&t| t > cutoff).count()
            < MAX_OPK_CLAIMS_PER_HOUR as usize,
    })
}

/// Apply both durable revocation floors to a registration.
pub fn check_grant_version(version: u64, slot_floor: u64, hash_floor: u64) -> Result<()> {
    if version <= slot_floor.max(hash_floor) {
        return Err(ErrorKind::StaleVersion.into());
    }
    Ok(())
}

/// Computed durable slot/target revocation floors plus any unversioned capture to retain across
/// slot-floor compaction.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RevokeFloorPlan {
    /// Inclusive slot-wide floor (`grant_version <= slot_floor` rejected/deleted).
    pub slot_floor: u64,
    /// Inclusive hash-specific enforcement floor strictly above `slot_floor`, if any.
    pub target_floor: Option<u64>,
    /// Durable captured version for an unversioned targeted revocation (`target_through_version == None`)
    /// or updated capture floor to preserve across slot-floor compaction so retrying the original
    /// unversioned command can never capture a newer grant registered after the first revocation.
    pub captured_target: Option<u64>,
}

/// Advance both inclusive revocation floors while tracking any unversioned targeted capture
/// independently of enforcement-floor compaction.
///
/// A versioned targeted request (`target_through_version == Some(v)`) is inherently idempotent.
/// An unversioned targeted request (`target_through_version == None`) captures `current_version`
/// on first use (or when raising `min_grant_version` strictly above `old_slot`) and reuses its
/// durable capture on retries even if `target == slot_floor` or a later wildcard revocation
/// compacted the hash-specific enforcement floor.
pub fn revoke_floors_with_capture(
    record: &crate::RevokeWriteTokenV3Record,
    old_slot: u64,
    old_target: u64,
    captured_target: Option<u64>,
    current_version: Option<u64>,
) -> Result<RevokeFloorPlan> {
    positive(record.min_grant_version)?;
    let slot_floor = record.min_grant_version.max(old_slot);
    let (requested, next_captured) = match (record.token_hash, record.target_through_version) {
        (None, None) => {
            return Ok(RevokeFloorPlan {
                slot_floor,
                target_floor: None,
                captured_target: None,
            });
        }
        (None, Some(_)) => return Err(ErrorKind::InvalidArgument.into()),
        (Some(_), Some(version)) => {
            positive(version)?;
            let target = version.max(old_target).max(slot_floor);
            return Ok(RevokeFloorPlan {
                slot_floor,
                target_floor: (target > slot_floor).then_some(target),
                captured_target: captured_target.map(|c| c.max(target)),
            });
        }
        (Some(_), None) => {
            // Only an earlier unversioned capture (`captured_target.is_some()`) satisfies
            // idempotent retry reuse; a prior versioned revocation (`old_target > 0`) MUST NOT
            // prevent the first unversioned revocation from capturing a newer live grant.
            let prior_capture = captured_target.unwrap_or(0).max(old_target);
            let requested = if captured_target.is_none() || record.min_grant_version > old_slot {
                current_version.unwrap_or(0)
            } else {
                prior_capture
            };
            let target = requested.max(prior_capture).max(slot_floor);
            (target, Some(target))
        }
    };
    let target = requested.max(old_target).max(slot_floor);
    Ok(RevokeFloorPlan {
        slot_floor,
        target_floor: (target > slot_floor).then_some(target),
        captured_target: next_captured,
    })
}

/// Advance both inclusive revocation floors. A versioned targeted request can be retried
/// after a higher version of the same grant is registered. For the original unversioned
/// command, capture the deleted grant at first use and reuse its durable floor on retries.
///
/// Backends that compact hash-specific enforcement floors when `target <= slot_floor` should
/// prefer [`revoke_floors_with_capture`] to retain unversioned captures across compaction.
#[deprecated(
    note = "cannot retain unversioned targeted captures across compaction; use revoke_floors_with_capture"
)]
pub fn revoke_floors(
    record: &crate::RevokeWriteTokenV3Record,
    old_slot: u64,
    old_target: u64,
    current_version: Option<u64>,
) -> Result<(u64, Option<u64>)> {
    let plan = revoke_floors_with_capture(record, old_slot, old_target, None, current_version)?;
    Ok((plan.slot_floor, plan.target_floor))
}

/// Validate structural size bounds for a v3 mailbox push (`header <= MAX_HEADER_SIZE`,
/// `header + content <= MAX_INLINE_MESSAGE_SIZE`, and optional `carried_initial <=
/// MAX_INITIAL_MESSAGE_SIZE`).
pub fn validate_mailbox_push_payload(
    header: &[u8],
    content: &[u8],
    carried_initial: Option<&[u8]>,
) -> Result<()> {
    if header.len() > MAX_HEADER_SIZE
        || header.len().saturating_add(content.len()) > MAX_INLINE_MESSAGE_SIZE
        || carried_initial.is_some_and(|init| init.len() > MAX_INITIAL_MESSAGE_SIZE)
    {
        return Err(ErrorKind::InvalidArgument.into());
    }
    Ok(())
}

/// Number of `u64` words in one evicted ACK tombstone Bloom bucket (`512 * 64 = 32,768` bits =
/// 4 KiB).
pub const EVICTED_TOMBSTONE_BUCKET_WORDS: usize = 512;
/// Serialized byte size of one evicted ACK tombstone Bloom bucket (`4,096` bytes).
pub const EVICTED_TOMBSTONE_BUCKET_BYTES: usize = EVICTED_TOMBSTONE_BUCKET_WORDS * 8;
const EVICTED_TOMBSTONE_BUCKET_MASK: usize = (EVICTED_TOMBSTONE_BUCKET_WORDS * 64) - 1;
/// Span of each independently expiring evicted-tombstone bucket (`ACKED_INITIAL_TOMBSTONE_TTL_MS / 7`
/// = 5 days).
pub const EVICTED_TOMBSTONE_BUCKET_SPAN_MS: u64 = ACKED_INITIAL_TOMBSTONE_TTL_MS / 7;
/// Default saturation threshold per 5-day evicted-tombstone bucket (~2.2% false-positive rate
/// before deterministic `InboxFull` backpressure).
pub const MAX_EVICTED_TOMBSTONE_BUCKET_INSERTIONS: usize = 4096;

/// One independently expiring 5-day time bucket (4 KiB = 32,768 bits, `k = 4` `SHA-512` probes)
/// tracking evicted unexpired `(sender_account_id, handshake_id)` ACK tombstones.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EvictedTombstoneBucket {
    bucket_id: u64,
    max_expires_at_ms: u64,
    insertions: usize,
    saturated: bool,
    bits: Box<[u64; EVICTED_TOMBSTONE_BUCKET_WORDS]>,
}

impl EvictedTombstoneBucket {
    /// Deterministic bucket identifier for a tombstone expiring at `expires_at_ms`.
    #[must_use]
    pub const fn bucket_id_for_expiry(expires_at_ms: u64) -> u64 {
        expires_at_ms / EVICTED_TOMBSTONE_BUCKET_SPAN_MS
    }

    /// Create an empty bucket for `bucket_id` with initial `expires_at_ms`.
    #[must_use]
    pub fn new(bucket_id: u64, expires_at_ms: u64) -> Self {
        Self {
            bucket_id,
            max_expires_at_ms: expires_at_ms,
            insertions: 0,
            saturated: false,
            bits: Box::new([0u64; EVICTED_TOMBSTONE_BUCKET_WORDS]),
        }
    }

    /// Reconstruct a bucket from durable storage (validating exact 4 KiB bitfield length and
    /// safe-integer bounds).
    pub fn from_persisted(
        bucket_id: u64,
        max_expires_at_ms: u64,
        insertions: usize,
        saturated: bool,
        bits_bytes: &[u8],
    ) -> Result<Self> {
        if bucket_id > MAX_SAFE_INTEGER
            || max_expires_at_ms == 0
            || max_expires_at_ms > MAX_SAFE_INTEGER
            || bits_bytes.len() != EVICTED_TOMBSTONE_BUCKET_BYTES
        {
            return Err(ErrorKind::Corrupt.into());
        }
        let mut bits = Box::new([0u64; EVICTED_TOMBSTONE_BUCKET_WORDS]);
        let (chunks, remainder) = bits_bytes.as_chunks::<8>();
        debug_assert!(remainder.is_empty());
        for (word, chunk) in bits.iter_mut().zip(chunks) {
            *word = u64::from_le_bytes(*chunk);
        }
        Ok(Self {
            bucket_id,
            max_expires_at_ms,
            insertions,
            saturated,
            bits,
        })
    }

    /// Encode this bucket's 32,768-bit filter as 4,096 little-endian bytes for durable storage.
    #[must_use]
    pub fn bits_to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(EVICTED_TOMBSTONE_BUCKET_BYTES);
        for word in self.bits.iter() {
            out.extend_from_slice(&word.to_le_bytes());
        }
        out
    }

    /// Bucket identifier (`expires_at_ms / EVICTED_TOMBSTONE_BUCKET_SPAN_MS`).
    #[must_use]
    pub const fn bucket_id(&self) -> u64 {
        self.bucket_id
    }

    /// Latest expiry timestamp (ms since epoch) of any evicted tombstone recorded in this bucket.
    #[must_use]
    pub const fn max_expires_at_ms(&self) -> u64 {
        self.max_expires_at_ms
    }

    /// Number of non-saturated insertions recorded in this bucket.
    #[must_use]
    pub const fn insertions(&self) -> usize {
        self.insertions
    }

    /// Whether this bucket reached its insertion cap and rejects all probes until expiry.
    #[must_use]
    pub const fn is_saturated(&self) -> bool {
        self.saturated
    }

    /// Four deterministic bit positions (`0..32_768`) for `(sender, handshake_id)`.
    #[must_use]
    pub fn indices(sender: &AccountId, handshake_id: &HandshakeId) -> [usize; 4] {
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

    /// Record an evicted unexpired tombstone in this bucket, saturating once `insertions` reaches
    /// `max_insertions`.
    pub fn insert(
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

    /// Whether `(sender, handshake_id)` might have been evicted in this bucket (always `true` when
    /// saturated).
    #[must_use]
    pub fn might_contain(&self, sender: &AccountId, handshake_id: &HandshakeId) -> bool {
        self.saturated
            || Self::indices(sender, handshake_id)
                .into_iter()
                .all(|bit| (self.bits[bit >> 6] & (1u64 << (bit & 63))) != 0)
    }
}

/// Ring of independently expiring 5-day [`EvictedTombstoneBucket`]s (at most 8 live buckets /
/// 32 KiB per account) shared by both in-memory and SQLite backends.
#[derive(Debug, Default, Clone)]
pub struct EvictedTombstoneRing {
    buckets: Vec<EvictedTombstoneBucket>,
}

impl EvictedTombstoneRing {
    /// Construct a ring from pre-loaded durable buckets.
    #[must_use]
    pub fn from_buckets(buckets: Vec<EvictedTombstoneBucket>) -> Self {
        Self { buckets }
    }

    /// Drop buckets whose `max_expires_at_ms <= now_ms`.
    pub fn prune(&mut self, now_ms: u64) {
        self.buckets
            .retain(|bucket| bucket.max_expires_at_ms > now_ms);
    }

    /// Insert an evicted unexpired `(sender, handshake_id)` tombstone into its expiry time bucket.
    pub fn insert(
        &mut self,
        sender: &AccountId,
        handshake_id: &HandshakeId,
        expires_at_ms: u64,
        max_insertions: usize,
    ) {
        let bucket_id = EvictedTombstoneBucket::bucket_id_for_expiry(expires_at_ms);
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

    /// Whether any live bucket might contain `(sender, handshake_id)` (or is saturated).
    #[must_use]
    pub fn should_reject(&self, sender: &AccountId, handshake_id: &HandshakeId) -> bool {
        self.buckets
            .iter()
            .any(|bucket| bucket.might_contain(sender, handshake_id))
    }

    /// Live buckets currently held by this ring.
    #[must_use]
    pub fn buckets(&self) -> &[EvictedTombstoneBucket] {
        &self.buckets
    }
}
