//! `HandshakeStoreV3` implementation for [`MemoryStore`].

use std::collections::{BTreeMap, HashMap, HashSet};

use pq_identity::{
    AccountId, MAX_CLOCK_SKEW_MS, MAX_OPK_BATCH_SIZE, MAX_SAFE_INTEGER, ML_KEM_1024_EK_LENGTH,
    OpSignature, OpkMerkleTree, opk_id as compute_opk_id, opk_leaf_hash,
};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use crate::{
    ACKED_INITIAL_TOMBSTONE_TTL_MS, ClaimedBundleV3, ClaimedOpkV3, ErrorKind, HandshakeSnapshotV3,
    HandshakeStoreV3, IdentityCertRecord, InitialDispositionV3, InitialMessagePageV3,
    MAX_LIST_INITIAL_BYTES, ManifestV3View, OpkBatchInputV3, PrekeyId, PublishV3Record,
    PublishV3Status, RefillPrekeysV3Record, RefillV3Status, RequestedCertV3, Result, SpkPublishV3,
    StoredCapabilityManifestV3, StoredInitialMessageV3, SupersededCertRecord, V3_PROTOCOL_VERSION,
    initial_v3_payload_hash, opk_budget_step,
};

use super::{
    AccountCertState, AccountState, AckedInitialEntry, InboxEntry, MemoryStore, StoredOpkBatch,
    check_positive_safe_int, check_safe_int, enforce_acked_initial_cap, prune_expired_initials,
    prune_expired_superseded,
};

enum BatchValidationError {
    InvalidBatch,
    DuplicatePrekey,
}

fn validate_manifest_cheap(
    manifest: &StoredCapabilityManifestV3,
    expected_cert_seq: u64,
) -> Result<()> {
    if manifest.version != V3_PROTOCOL_VERSION {
        return Err(ErrorKind::InvalidArgument.into());
    }
    if manifest.audience.is_empty() {
        return Err(ErrorKind::InvalidArgument.into());
    }
    if manifest.cert_seq != expected_cert_seq {
        return Err(ErrorKind::InvalidArgument.into());
    }
    check_positive_safe_int(manifest.manifest_seq)?;
    check_positive_safe_int(manifest.generation)?;
    check_positive_safe_int(manifest.issued_at)?;
    check_positive_safe_int(manifest.expires_at)?;
    if manifest.expires_at <= manifest.issued_at {
        return Err(ErrorKind::InvalidArgument.into());
    }
    Ok(())
}

fn validate_and_build_opk_batch(
    batch: OpkBatchInputV3,
    existing_live_opk_ids: &HashSet<PrekeyId>,
    active_spk_id: &PrekeyId,
) -> core::result::Result<StoredOpkBatch, BatchValidationError> {
    if batch.leaves.is_empty() || batch.leaves.len() > MAX_OPK_BATCH_SIZE {
        return Err(BatchValidationError::InvalidBatch);
    }

    let mut seen_in_batch = HashSet::with_capacity(batch.leaves.len());
    let mut leaf_hashes = Vec::with_capacity(batch.leaves.len());
    let mut remaining_leaves = BTreeMap::new();

    for (idx, leaf) in batch.leaves.into_iter().enumerate() {
        if leaf.opk_ek.len() != ML_KEM_1024_EK_LENGTH {
            return Err(BatchValidationError::InvalidBatch);
        }
        let expected_id =
            compute_opk_id(&leaf.opk_ek).map_err(|_| BatchValidationError::InvalidBatch)?;
        if !bool::from(expected_id.as_slice().ct_eq(leaf.opk_id.as_slice())) {
            return Err(BatchValidationError::InvalidBatch);
        }
        if bool::from(leaf.opk_id.as_slice().ct_eq(active_spk_id.as_slice()))
            || existing_live_opk_ids.contains(&leaf.opk_id)
            || !seen_in_batch.insert(leaf.opk_id)
        {
            return Err(BatchValidationError::DuplicatePrekey);
        }
        let leaf_index = u32::try_from(idx).expect("idx < 64 fits in u32");
        let leaf_hash = opk_leaf_hash(leaf_index, &leaf.opk_id, &leaf.opk_ek)
            .map_err(|_| BatchValidationError::InvalidBatch)?;
        leaf_hashes.push(leaf_hash);
        remaining_leaves.insert(leaf_index, leaf);
    }

    let tree = OpkMerkleTree::from_leaf_hashes(leaf_hashes)
        .map_err(|_| BatchValidationError::InvalidBatch)?;
    if !bool::from(tree.root().as_slice().ct_eq(batch.merkle_root.as_slice())) {
        return Err(BatchValidationError::InvalidBatch);
    }

    Ok(StoredOpkBatch {
        batch_id: batch.batch_id,
        generation: batch.generation,
        tree,
        batch_sig: batch.batch_sig,
        remaining_leaves,
    })
}

fn live_opk_ids(batches: &BTreeMap<u64, StoredOpkBatch>) -> HashSet<PrekeyId> {
    let mut ids = HashSet::new();
    for batch in batches.values() {
        for leaf in batch.remaining_leaves.values() {
            ids.insert(leaf.opk_id);
        }
    }
    ids
}

fn total_live_opks(batches: &BTreeMap<u64, StoredOpkBatch>) -> usize {
    batches.values().map(|b| b.remaining_leaves.len()).sum()
}

impl HandshakeStoreV3 for MemoryStore {
    async fn publish_v3(
        &self,
        mut record: PublishV3Record,
        now_ms: u64,
    ) -> Result<PublishV3Status> {
        let notify_key = Zeroizing::new(record.notify_key);
        record.zeroize_notify_key();

        check_positive_safe_int(now_ms)?;
        check_positive_safe_int(record.timestamp)?;
        record
            .cert
            .validate_cheap(Some(&record.manifest.account_id), None)
            .map_err(|_| ErrorKind::InvalidArgument)?;
        validate_manifest_cheap(&record.manifest, record.cert.cert_seq())?;

        if let Err(err) = record.cert.check_freshness_live(now_ms, MAX_CLOCK_SKEW_MS) {
            return match err {
                pq_identity::Error::CertExpired | pq_identity::Error::CertNotYetValid => {
                    Ok(PublishV3Status::CertExpired)
                }
                _ => Err(ErrorKind::InvalidArgument.into()),
            };
        }

        // Validate cheap bounds on SPK/batch inputs before locking.
        if let SpkPublishV3::Install {
            ref spk,
            ref initial_opk_batch,
        } = record.spk_update
        {
            spk.validate()?;
            if spk.generation != record.manifest.generation
                || !bool::from(
                    spk.spk_id
                        .as_slice()
                        .ct_eq(record.manifest.spk_id.as_slice()),
                )
            {
                return Err(ErrorKind::InvalidArgument.into());
            }
            if let Some(batch) = initial_opk_batch {
                check_positive_safe_int(batch.batch_id)?;
                check_positive_safe_int(batch.generation)?;
            }
        }

        let account_id = record.manifest.account_id;
        let new_cert_seq = record.cert.cert_seq();
        let new_body_digest = record.cert.cert_body_digest();

        let mut inner = self.inner.lock();

        if let Some(existing) = inner.accounts.get(&account_id) {
            // 1. Root key pinning & full-field `(cert_seq, cert_body_digest)` anti-equivocation.
            if record.cert.root_pk() != existing.cert.root_pk {
                return Ok(PublishV3Status::CertEquivocation);
            }
            if new_cert_seq < existing.cert.cert_seq {
                return Ok(PublishV3Status::CertRollback);
            }
            let cert_rotated = new_cert_seq > existing.cert.cert_seq;
            if !cert_rotated {
                if !bool::from(
                    new_body_digest
                        .as_slice()
                        .ct_eq(existing.cert.cert_body_digest.as_slice()),
                ) {
                    return Ok(PublishV3Status::CertEquivocation);
                }
                if record.compromise_revoke {
                    return Ok(PublishV3Status::InvalidRevocation);
                }
            }

            // 2. Strictly monotonic manifest_seq (decoupled from cert_seq and generation).
            if record.manifest.manifest_seq <= existing.manifest.manifest_seq {
                return Ok(PublishV3Status::StaleManifestSeq);
            }

            let next_notify_key_gen = existing
                .cert
                .notify_key_gen
                .checked_add(1)
                .filter(|&g| g <= MAX_SAFE_INTEGER)
                .ok_or(ErrorKind::LimitExceeded)?;

            // 3. Validate SPK + OPK batch transition completely BEFORE mutating any state.
            enum PreparedTransition {
                Keep {
                    spk_sig: OpSignature,
                    resign_map: HashMap<u64, OpSignature>,
                },
                Install {
                    spk: crate::StoredSpkV3,
                    batch: Option<StoredOpkBatch>,
                },
            }

            let prepared = match record.spk_update {
                SpkPublishV3::KeepAndResign {
                    spk_sig,
                    batch_resignatures,
                } => {
                    if record.manifest.generation != existing.spk.generation
                        || !bool::from(
                            record
                                .manifest
                                .spk_id
                                .as_slice()
                                .ct_eq(existing.spk.spk_id.as_slice()),
                        )
                    {
                        return Ok(PublishV3Status::InvalidSpkTransition);
                    }

                    let mut resign_map = HashMap::with_capacity(batch_resignatures.len());
                    for resign in batch_resignatures {
                        if resign.batch_id == 0 || resign.batch_id > existing.cert.max_batch_id {
                            return Ok(PublishV3Status::BatchResignMismatch);
                        }
                        if resign_map.contains_key(&resign.batch_id) {
                            return Ok(PublishV3Status::BatchResignMismatch);
                        }
                        if let Some(live_batch) = existing.opk_batches.get(&resign.batch_id) {
                            if !bool::from(
                                live_batch
                                    .tree
                                    .root()
                                    .as_slice()
                                    .ct_eq(resign.merkle_root.as_slice()),
                            ) {
                                return Ok(PublishV3Status::BatchResignMismatch);
                            }
                            resign_map.insert(resign.batch_id, resign.batch_sig);
                        } else {
                            // Batch `1..=max_batch_id` was exhausted concurrently; record sentinel
                            // only for duplicate-ID detection and ignore cleanly on commit.
                            resign_map.insert(resign.batch_id, resign.batch_sig);
                        }
                    }

                    if cert_rotated {
                        for live_id in existing.opk_batches.keys() {
                            if !resign_map.contains_key(live_id) {
                                return Ok(PublishV3Status::MissingBatchResign);
                            }
                        }
                    }

                    PreparedTransition::Keep {
                        spk_sig,
                        resign_map,
                    }
                }
                SpkPublishV3::Install {
                    spk,
                    initial_opk_batch,
                } => {
                    if spk.generation <= existing.spk.generation {
                        return Ok(PublishV3Status::InvalidSpkTransition);
                    }
                    let built_batch = if let Some(batch) = initial_opk_batch {
                        if batch.generation != record.manifest.generation {
                            return Ok(PublishV3Status::InvalidSpkTransition);
                        }
                        if batch.batch_id <= existing.cert.max_batch_id {
                            return Ok(PublishV3Status::StaleBatchId);
                        }
                        match validate_and_build_opk_batch(batch, &HashSet::new(), &spk.spk_id) {
                            Ok(built) => Some(built),
                            Err(_) => return Ok(PublishV3Status::InvalidOpkBatch),
                        }
                    } else {
                        None
                    };
                    PreparedTransition::Install {
                        spk,
                        batch: built_batch,
                    }
                }
            };

            // 4. Commit atomically now that every check succeeded.
            let mut inbox_spk_filter: Option<(PrekeyId, Option<PrekeyId>)> = None;
            {
                let acct = inner
                    .accounts
                    .get_mut(&account_id)
                    .expect("verified above under mutex");

                if cert_rotated {
                    if record.compromise_revoke {
                        acct.cert.revoked_before_seq =
                            acct.cert.revoked_before_seq.max(new_cert_seq);
                        acct.superseded_certs.clear();
                    } else {
                        let prior = SupersededCertRecord {
                            cert_seq: acct.cert.cert_seq,
                            cert: acct.cert.cert.clone(),
                            superseded_at: now_ms,
                            expires_at: acct.cert.expires_at,
                        };
                        acct.superseded_certs.insert(prior.cert_seq, prior);
                        prune_expired_superseded(acct, now_ms);
                    }
                    acct.cert.cert_seq = new_cert_seq;
                    acct.cert.op_pk = record.cert.op_public_key();
                    acct.cert.issued_at = record.cert.issued_at();
                    acct.cert.expires_at = record.cert.expires_at();
                    acct.cert.cert_body_digest = new_body_digest;
                    acct.cert.cert = record.cert;
                } else {
                    prune_expired_superseded(acct, now_ms);
                }

                acct.cert.notify_key = notify_key;
                acct.cert.notify_key_gen = next_notify_key_gen;
                acct.manifest = record.manifest;

                match prepared {
                    PreparedTransition::Keep {
                        spk_sig,
                        resign_map,
                    } => {
                        acct.spk.spk_sig = spk_sig;
                        for (batch_id, new_sig) in resign_map {
                            if let Some(batch) = acct.opk_batches.get_mut(&batch_id) {
                                batch.batch_sig = new_sig;
                            }
                        }
                    }
                    PreparedTransition::Install { spk, batch } => {
                        if acct.spk.spk_id != spk.spk_id {
                            acct.prev_spk_id = Some(acct.spk.spk_id);
                        }
                        let new_spk_id = spk.spk_id;
                        let kept_prev = acct.prev_spk_id;
                        acct.spk = spk;
                        acct.opk_batches.clear();
                        if let Some(built) = batch {
                            acct.cert.max_batch_id = built.batch_id;
                            acct.opk_batches.insert(built.batch_id, built);
                        }
                        inbox_spk_filter = Some((new_spk_id, kept_prev));
                    }
                }
            }

            // Purge ONLY unlisted (`listed == false`) inbox initials whose target SPK is no longer
            // retained, preserving already-listed rows until explicit ACK or ordinary 30-day TTL.
            if let Some((new_spk_id, prev_spk_id)) = inbox_spk_filter
                && let Some(inbox) = inner.inboxes.get_mut(&account_id)
            {
                inbox.initial_messages.retain(|entry| {
                    entry.listed
                        || entry.message.spk_id == new_spk_id
                        || prev_spk_id.is_some_and(|prev| entry.message.spk_id == prev)
                });
            }

            return Ok(PublishV3Status::Stored {
                notify_key_gen: next_notify_key_gen,
            });
        }

        // Initial publish for a brand-new account.
        let SpkPublishV3::Install {
            spk,
            initial_opk_batch,
        } = record.spk_update
        else {
            return Ok(PublishV3Status::InvalidSpkTransition);
        };

        let mut opk_batches = BTreeMap::new();
        let mut max_batch_id = 0u64;
        if let Some(batch) = initial_opk_batch {
            if batch.generation != record.manifest.generation {
                return Ok(PublishV3Status::InvalidSpkTransition);
            }
            match validate_and_build_opk_batch(batch, &HashSet::new(), &spk.spk_id) {
                Ok(built) => {
                    max_batch_id = built.batch_id;
                    opk_batches.insert(built.batch_id, built);
                }
                Err(_) => return Ok(PublishV3Status::InvalidOpkBatch),
            }
        }

        let revoked_before_seq = if record.compromise_revoke {
            new_cert_seq
        } else {
            0
        };
        let cert_state = AccountCertState {
            root_pk: record.cert.root_pk(),
            cert_seq: new_cert_seq,
            op_pk: record.cert.op_public_key(),
            issued_at: record.cert.issued_at(),
            expires_at: record.cert.expires_at(),
            cert_body_digest: new_body_digest,
            cert: record.cert,
            revoked_before_seq,
            notify_key,
            notify_key_gen: 1,
            max_batch_id,
        };

        inner.accounts.insert(
            account_id,
            AccountState {
                cert: cert_state,
                superseded_certs: BTreeMap::new(),
                manifest: record.manifest,
                spk,
                prev_spk_id: None,
                opk_batches,
                claim_budget: None,
            },
        );

        Ok(PublishV3Status::Stored { notify_key_gen: 1 })
    }

    async fn refill_prekeys_v3(
        &self,
        record: RefillPrekeysV3Record,
        now_ms: u64,
    ) -> Result<RefillV3Status> {
        check_positive_safe_int(now_ms)?;
        check_positive_safe_int(record.timestamp)?;
        check_positive_safe_int(record.batch.batch_id)?;
        check_positive_safe_int(record.batch.generation)?;

        let mut inner = self.inner.lock();
        let Some(acct) = inner.accounts.get_mut(&record.account_id) else {
            return Ok(RefillV3Status::NotFound);
        };

        if record.batch.generation != acct.manifest.generation {
            return Ok(RefillV3Status::StaleGeneration);
        }
        if record.batch.batch_id <= acct.cert.max_batch_id {
            return Ok(RefillV3Status::StaleBatchId);
        }
        if record.batch.leaves.is_empty() || record.batch.leaves.len() > MAX_OPK_BATCH_SIZE {
            return Ok(RefillV3Status::InvalidBatch);
        }

        let current_live = total_live_opks(&acct.opk_batches);
        if current_live.saturating_add(record.batch.leaves.len()) > record.max_live_opks {
            return Ok(RefillV3Status::LimitExceeded);
        }

        let existing_ids = live_opk_ids(&acct.opk_batches);
        let built =
            match validate_and_build_opk_batch(record.batch, &existing_ids, &acct.spk.spk_id) {
                Ok(built) => built,
                Err(BatchValidationError::InvalidBatch) => return Ok(RefillV3Status::InvalidBatch),
                Err(BatchValidationError::DuplicatePrekey) => {
                    return Ok(RefillV3Status::DuplicatePrekey);
                }
            };

        acct.cert.max_batch_id = built.batch_id;
        acct.opk_batches.insert(built.batch_id, built);

        Ok(RefillV3Status::Stored {
            remaining_opks: total_live_opks(&acct.opk_batches),
            live_batches: acct.opk_batches.len(),
        })
    }

    async fn get_identity_cert(
        &self,
        account_id: &AccountId,
    ) -> Result<Option<IdentityCertRecord>> {
        let inner = self.inner.lock();
        Ok(inner
            .accounts
            .get(account_id)
            .map(|acct| IdentityCertRecord {
                root_pk: acct.cert.root_pk,
                cert_seq: acct.cert.cert_seq,
                op_pk: acct.cert.op_pk.clone(),
                issued_at: acct.cert.issued_at,
                expires_at: acct.cert.expires_at,
                cert_body_digest: acct.cert.cert_body_digest,
                cert: acct.cert.cert.clone(),
                revoked_before_seq: acct.cert.revoked_before_seq,
                notify_key: *acct.cert.notify_key,
                notify_key_gen: acct.cert.notify_key_gen,
                max_batch_id: acct.cert.max_batch_id,
            }))
    }

    async fn get_manifest_v3(
        &self,
        account_id: &AccountId,
        known_cert_seq: Option<u64>,
        requested_cert_seq: Option<u64>,
        now_ms: u64,
    ) -> Result<Option<ManifestV3View>> {
        check_positive_safe_int(now_ms)?;
        if let Some(seq) = known_cert_seq {
            check_safe_int(seq)?;
        }
        if let Some(seq) = requested_cert_seq {
            check_safe_int(seq)?;
        }

        let mut inner = self.inner.lock();
        let Some(acct) = inner.accounts.get_mut(account_id) else {
            return Ok(None);
        };

        prune_expired_superseded(acct, now_ms);

        let cert = if known_cert_seq == Some(acct.cert.cert_seq) {
            None
        } else {
            Some(acct.cert.cert.clone())
        };

        let requested_cert = requested_cert_seq.and_then(|req_seq| {
            if req_seq == acct.cert.cert_seq {
                Some(RequestedCertV3 {
                    cert: acct.cert.cert.clone(),
                    superseded_at: None,
                })
            } else if req_seq < acct.cert.revoked_before_seq {
                None
            } else {
                acct.superseded_certs
                    .get(&req_seq)
                    .map(|sup| RequestedCertV3 {
                        cert: sup.cert.clone(),
                        superseded_at: Some(sup.superseded_at),
                    })
            }
        });

        Ok(Some(ManifestV3View {
            manifest: acct.manifest.clone(),
            cert_seq: acct.cert.cert_seq,
            revoked_before_seq: acct.cert.revoked_before_seq,
            cert,
            requested_cert,
        }))
    }

    async fn claim_bundle_v3(
        &self,
        account_id: &AccountId,
        known_cert_seq: Option<u64>,
        now_ms: u64,
    ) -> Result<Option<ClaimedBundleV3>> {
        check_positive_safe_int(now_ms)?;
        if let Some(seq) = known_cert_seq {
            check_safe_int(seq)?;
        }

        let mut inner = self.inner.lock();
        let Some(acct) = inner.accounts.get_mut(account_id) else {
            return Ok(None);
        };

        let cert = if known_cert_seq == Some(acct.cert.cert_seq) {
            None
        } else {
            Some(acct.cert.cert.clone())
        };

        let (budget_allows, next_window_start, next_claims) =
            opk_budget_step(acct.claim_budget, now_ms);

        let opk = if budget_allows {
            let claimed = if let Some(mut first_entry) = acct.opk_batches.first_entry() {
                let batch = first_entry.get_mut();
                let popped = batch
                    .remaining_leaves
                    .pop_first()
                    .map(|(leaf_index, leaf)| {
                        let merkle_proof = batch
                            .tree
                            .proof(leaf_index)
                            .expect("stored leaf_index is within tree bounds");
                        ClaimedOpkV3 {
                            batch_id: batch.batch_id,
                            opk_id: leaf.opk_id,
                            opk_ek: leaf.opk_ek,
                            merkle_proof,
                            merkle_root: batch.tree.root(),
                            batch_sig: batch.batch_sig.clone(),
                        }
                    });
                if batch.remaining_leaves.is_empty() {
                    // Delete exhausted batch row while keeping `cert.max_batch_id` persisted.
                    first_entry.remove();
                }
                popped
            } else {
                None
            };
            if claimed.is_some() {
                acct.claim_budget = Some((next_window_start, next_claims));
            }
            claimed
        } else {
            None
        };

        Ok(Some(ClaimedBundleV3 {
            account_id: *account_id,
            cert,
            cert_seq: acct.cert.cert_seq,
            revoked_before_seq: acct.cert.revoked_before_seq,
            manifest: acct.manifest.clone(),
            spk: acct.spk.clone(),
            opk,
        }))
    }

    async fn store_initial_v3(
        &self,
        mut initial_message: StoredInitialMessageV3,
        limit: usize,
        now_ms: u64,
    ) -> Result<InitialDispositionV3> {
        check_positive_safe_int(now_ms)?;
        let resolved_byte_len = initial_message.validate_and_resolve_byte_len()?;
        initial_message.byte_len = resolved_byte_len;
        let payload_hash = initial_v3_payload_hash(&initial_message);

        let mut inner = self.inner.lock();
        let Some(acct) = inner.accounts.get(&initial_message.recipient_account_id) else {
            return Err(ErrorKind::NotFound.into());
        };
        let spk_retained = initial_message.spk_id == acct.spk.spk_id
            || acct
                .prev_spk_id
                .is_some_and(|prev| initial_message.spk_id == prev);

        let inbox = inner
            .inboxes
            .entry(initial_message.recipient_account_id)
            .or_default();

        // Prune expired rows & expired ACK tombstones BEFORE idempotency lookup.
        prune_expired_initials(inbox, now_ms, self.initial_ttl_ms);
        inbox
            .acked_initials
            .retain(|_, acked| acked.expires_at_ms > now_ms);

        // Idempotency on `(sender_account_id, handshake_id)` against live rows AND ACK tombstones
        // strictly BEFORE SPK retention & capacity checks.
        if let Some(existing) = inbox.initial_messages.iter().find(|entry| {
            entry.message.sender_account_id == initial_message.sender_account_id
                && entry.message.handshake_id == initial_message.handshake_id
        }) {
            if bool::from(
                existing
                    .payload_hash
                    .as_slice()
                    .ct_eq(payload_hash.as_slice()),
            ) {
                return Ok(InitialDispositionV3::Added {
                    id: existing.message.id,
                    enqueued_at: existing.message.enqueued_at,
                });
            }
            return Err(ErrorKind::InvalidArgument.into());
        }
        if let Some(acked) = inbox.acked_initials.get(&(
            initial_message.sender_account_id,
            initial_message.handshake_id,
        )) {
            if bool::from(acked.payload_hash.as_slice().ct_eq(payload_hash.as_slice())) {
                return Ok(InitialDispositionV3::Added {
                    id: acked.id,
                    enqueued_at: acked.enqueued_at,
                });
            }
            return Err(ErrorKind::InvalidArgument.into());
        }

        if !spk_retained {
            if inbox
                .acked_initial_evicted_until_ms
                .is_some_and(|until| until > now_ms)
            {
                return Ok(InitialDispositionV3::InboxFull);
            }
            return Err(ErrorKind::StaleVersion.into());
        }

        if inbox.initial_messages.len() >= limit {
            return Ok(InitialDispositionV3::InboxFull);
        }

        let next_id = inbox
            .next_id
            .checked_add(1)
            .filter(|&id| id <= MAX_SAFE_INTEGER)
            .ok_or(ErrorKind::LimitExceeded)?;
        inbox.next_id = next_id;
        initial_message.id = next_id;
        initial_message.enqueued_at = now_ms;
        inbox.initial_messages.push(InboxEntry {
            listed: false,
            payload_hash,
            message: initial_message,
        });

        Ok(InitialDispositionV3::Added {
            id: next_id,
            enqueued_at: now_ms,
        })
    }

    async fn list_initial_messages_v3(
        &self,
        account_id: &AccountId,
        after_id: u64,
        max_bytes: usize,
        now_ms: u64,
    ) -> Result<InitialMessagePageV3> {
        check_safe_int(after_id)?;
        check_positive_safe_int(now_ms)?;

        let mut inner = self.inner.lock();
        let Some(inbox) = inner.inboxes.get_mut(account_id) else {
            return Ok(InitialMessagePageV3::default());
        };
        prune_expired_initials(inbox, now_ms, self.initial_ttl_ms);

        let budget = max_bytes.min(MAX_LIST_INITIAL_BYTES);
        let start = inbox
            .initial_messages
            .partition_point(|entry| entry.message.id <= after_id);
        let remaining = &mut inbox.initial_messages[start..];

        // Select rows strictly within `min(max_bytes, 1 MiB)` BEFORE marking `listed = true`.
        let mut selected_count = 0usize;
        let mut used_bytes = 0usize;
        for entry in remaining.iter() {
            let entry_bytes = entry.message.byte_len as usize;
            if let Some(next_bytes) = used_bytes.checked_add(entry_bytes)
                && next_bytes <= budget
            {
                used_bytes = next_bytes;
                selected_count += 1;
            } else {
                break;
            }
        }

        let has_more = selected_count < remaining.len();
        let mut messages = Vec::with_capacity(selected_count);
        for entry in remaining.iter_mut().take(selected_count) {
            entry.listed = true;
            messages.push(entry.message.clone());
        }

        Ok(InitialMessagePageV3 { messages, has_more })
    }

    async fn ack_initial_messages_v3(
        &self,
        account_id: &AccountId,
        ids: &[u64],
        now_ms: u64,
    ) -> Result<usize> {
        check_positive_safe_int(now_ms)?;
        for &id in ids {
            check_safe_int(id)?;
        }
        if ids.is_empty() {
            return Ok(0);
        }

        let expires_at_ms = now_ms
            .saturating_add(ACKED_INITIAL_TOMBSTONE_TTL_MS)
            .min(MAX_SAFE_INTEGER);
        let mut inner = self.inner.lock();
        let Some(inbox) = inner.inboxes.get_mut(account_id) else {
            return Ok(0);
        };
        inbox
            .acked_initials
            .retain(|_, acked| acked.expires_at_ms > now_ms);

        let id_set: Option<HashSet<u64>> = (ids.len() > 4).then(|| ids.iter().copied().collect());
        let mut acked_count = 0usize;
        inbox.initial_messages.retain(|entry| {
            let matched = match &id_set {
                Some(set) => set.contains(&entry.message.id),
                None => ids.contains(&entry.message.id),
            };
            if matched {
                acked_count += 1;
                inbox.acked_initials.insert(
                    (entry.message.sender_account_id, entry.message.handshake_id),
                    AckedInitialEntry {
                        id: entry.message.id,
                        enqueued_at: entry.message.enqueued_at,
                        payload_hash: entry.payload_hash,
                        expires_at_ms,
                    },
                );
                false
            } else {
                true
            }
        });
        enforce_acked_initial_cap(inbox, now_ms);
        Ok(acked_count)
    }

    async fn handshake_snapshot_v3(
        &self,
        account_id: &AccountId,
        now_ms: u64,
    ) -> Result<HandshakeSnapshotV3> {
        check_positive_safe_int(now_ms)?;
        let inner = self.inner.lock();
        let Some(acct) = inner.accounts.get(account_id) else {
            return Ok(HandshakeSnapshotV3::default());
        };
        let superseded_cert_count = acct
            .superseded_certs
            .values()
            .filter(|sup| !sup.is_expired_at(now_ms))
            .count();
        let pending_initial_messages = inner.inboxes.get(account_id).map_or(0, |inbox| {
            inbox
                .initial_messages
                .iter()
                .filter(|entry| {
                    now_ms
                        < entry
                            .message
                            .enqueued_at
                            .saturating_add(self.initial_ttl_ms)
                })
                .count()
        });
        Ok(HandshakeSnapshotV3 {
            manifest: Some(acct.manifest.clone()),
            cert_seq: acct.cert.cert_seq,
            revoked_before_seq: acct.cert.revoked_before_seq,
            superseded_cert_count,
            max_batch_id: acct.cert.max_batch_id,
            live_batch_count: acct.opk_batches.len(),
            remaining_opk_count: total_live_opks(&acct.opk_batches),
            pending_initial_messages,
        })
    }
}
