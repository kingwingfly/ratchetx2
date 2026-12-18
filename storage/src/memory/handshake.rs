//! `HandshakeStoreV3` implementation for [`MemoryStore`].

use super::{
    AccountCertState, AccountState, AckedInitialEntry, InboxEntry, MemoryStore,
    check_positive_safe_int, check_safe_int, enforce_acked_initial_cap,
    prune_expired_evicted_filter, prune_expired_initials, prune_expired_superseded,
};
use crate::{
    ACKED_INITIAL_TOMBSTONE_TTL_MS, ClaimedBundleV3, ClaimedOpkV3, ErrorKind, HandshakeSnapshotV3,
    HandshakeStoreV3, INBOX_TTL_MS, IdentityCertRecord, InitialDispositionV3, InitialMessagePageV3,
    MAX_LIST_INITIAL_BYTES, MIN_LIST_INITIAL_BYTES, ManifestV3View, PublishV3Record,
    PublishV3Status, RefillPrekeysV3Record, RefillV3Status, RequestedCertV3, Result,
    StoredInitialMessageV3, SupersededCertRecord, initial_v3_payload_hash,
    rules::{self, CertChange, PublishBase, SpkPlan, ValidatedBatch},
};
use pq_identity::{AccountId, MAX_SAFE_INTEGER};
use std::collections::{BTreeMap, BTreeSet, HashSet};
use subtle::ConstantTimeEq;

fn batch_fingerprints(batch: &ValidatedBatch) -> Result<BTreeSet<[u8; 64]>> {
    batch
        .remaining_leaves
        .values()
        .map(|leaf| rules::fingerprint(&leaf.opk_ek).map(|fp| *fp.as_bytes()))
        .collect()
}

fn total_live_opks(batches: &BTreeMap<u64, ValidatedBatch>) -> usize {
    batches.values().map(|b| b.remaining_leaves.len()).sum()
}

fn owner_refs(a: &AccountState) -> Result<crate::owner::OwnerSnapshot> {
    crate::owner::OwnerSnapshot::from_active(
        &a.cert.cert,
        &a.manifest,
        a.cert.max_batch_id,
        a.cert.revoked_before_seq,
        a.cert.notify_key_gen,
        a.cert.notify_key.as_slice(),
    )
}

impl HandshakeStoreV3 for MemoryStore {
    async fn publish_v3(&self, record: PublishV3Record, now_ms: u64) -> Result<PublishV3Status> {
        let account_id = record.manifest.account_id;
        let mut inner = self.inner.lock();
        let stamp = record.mutation.clone();
        if let Some(a) = inner.accounts.get(&account_id)
            && record.cert.cert_seq() >= a.cert.cert_seq
            && let Some(r) = a.receipts.get(&stamp.operation_id)
        {
            return stamp.replay(r.clone()).map(PublishV3Status::Stored);
        }
        let base = inner.accounts.get(&account_id).map(|a| PublishBase {
            cert: &a.cert.cert,
            manifest_seq: a.manifest.manifest_seq,
            spk: (a.spk.generation, a.spk.spk_id),
            notify: (a.cert.notify_key.as_slice(), a.cert.notify_key_gen),
            max_batch_id: a.cert.max_batch_id,
            revoked_before_seq: a.cert.revoked_before_seq,
            remaining_opks: total_live_opks(&a.opk_batches) as u32,
            exhausted: record
                .spk_update
                .batch_resignatures()
                .iter()
                .take(rules::MAX_LIVE_BATCHES)
                .filter_map(|r| a.exhausted.get(&r.batch_id).copied())
                .collect(),
            batches: a
                .opk_batches
                .values()
                .map(ValidatedBatch::descriptor)
                .collect(),
        });
        let plan = match rules::publish(record, base.as_ref(), now_ms)? {
            Ok(p) => p,
            Err(status) => return Ok(status),
        };
        let receipt = plan.receipt(&stamp)?;
        let cert = AccountCertState {
            root_pk: plan.cert.root_pk(),
            cert_seq: plan.cert.cert_seq(),
            op_pk: plan.cert.op_public_key(),
            issued_at: plan.cert.issued_at(),
            expires_at: plan.cert.expires_at(),
            cert_body_digest: plan.cert.cert_body_digest(),
            cert: plan.cert,
            revoked_before_seq: plan.revoked_before_seq,
            notify_key: plan.notify_key,
            notify_key_gen: plan.notify_key_gen,
            max_batch_id: plan.max_batch_id,
        };
        if let Some(a) = inner.accounts.get_mut(&account_id) {
            match plan.change {
                CertChange::Revoke => a.superseded_certs.clear(),
                CertChange::Supersede => {
                    a.superseded_certs.insert(
                        a.cert.cert_seq,
                        SupersededCertRecord {
                            cert_seq: a.cert.cert_seq,
                            cert: a.cert.cert.clone(),
                            superseded_at: now_ms,
                            expires_at: a.cert.expires_at,
                        },
                    );
                }
                CertChange::Keep => (),
            }
            prune_expired_superseded(a, now_ms);
            a.cert = cert;
            a.manifest = plan.manifest;
            match plan.spk {
                SpkPlan::Keep(sig, resigned) => {
                    a.spk.spk_sig = sig;
                    for (id, sig) in resigned {
                        a.opk_batches
                            .get_mut(&id)
                            .expect("planned live batch")
                            .batch_sig = sig;
                    }
                }
                SpkPlan::Install(spk, batch) => {
                    if spk.spk_id != a.spk.spk_id {
                        a.prev_spk_id = Some(a.spk.spk_id);
                    }
                    let current = spk.spk_id;
                    let previous = a.prev_spk_id;
                    a.spk = spk;
                    a.exhausted.clear();
                    a.live_opk_fingerprints = batch
                        .as_deref()
                        .map(batch_fingerprints)
                        .transpose()?
                        .unwrap_or_default();
                    a.opk_batches = batch.into_iter().map(|b| (b.batch_id, *b)).collect();
                    if let Some(inbox) = inner.inboxes.get_mut(&account_id) {
                        inbox.initial_messages.retain(|e| {
                            e.listed
                                || e.message.spk_id == current
                                || previous == Some(e.message.spk_id)
                        });
                    }
                }
            }
        } else {
            let SpkPlan::Install(spk, batch) = plan.spk else {
                unreachable!("genesis installs an SPK")
            };
            let live_opk_fingerprints = batch
                .as_deref()
                .map(batch_fingerprints)
                .transpose()?
                .unwrap_or_default();
            inner.accounts.insert(
                account_id,
                AccountState {
                    receipts: Default::default(),
                    cert,
                    manifest: plan.manifest,
                    spk,
                    prev_spk_id: None,
                    opk_batches: batch.into_iter().map(|b| (b.batch_id, *b)).collect(),
                    live_opk_fingerprints,
                    superseded_certs: BTreeMap::new(),
                    exhausted: BTreeMap::new(),
                    claim_timestamps: Vec::new(),
                },
            );
        }
        inner
            .accounts
            .get_mut(&account_id)
            .expect("published account")
            .receipts
            .insert(receipt.clone());
        Ok(PublishV3Status::Stored(Box::new(receipt)))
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
        let Some(a) = inner.accounts.get_mut(&record.account_id) else {
            return Ok(RefillV3Status::NotFound);
        };
        if record.cert_seq != a.cert.cert_seq {
            return Ok(RefillV3Status::StaleCertSeq);
        }
        let stamp = record.mutation.clone();
        if let Some(r) = a.receipts.get(&stamp.operation_id) {
            return stamp.replay(r.clone()).map(RefillV3Status::Stored);
        }
        match rules::refill(
            record,
            &crate::owner::OwnerBase::active(
                a.cert.cert_seq,
                a.manifest.manifest_seq,
                a.cert.max_batch_id,
            ),
            a.spk.generation,
            &a.spk.spk_ek,
            a.opk_batches.len(),
            &a.live_opk_fingerprints,
        ) {
            Ok(batch) => {
                let added_fps = batch_fingerprints(&batch)?;
                a.cert.max_batch_id = batch.batch_id;
                a.live_opk_fingerprints.extend(added_fps);
                let remaining_opks = a.live_opk_fingerprints.len();
                let receipt = owner_refs(a)?.receipt_for(
                    &stamp,
                    Some(batch.descriptor().into()),
                    remaining_opks as u32,
                    a.opk_batches.len() as u32 + 1,
                );
                a.opk_batches.insert(batch.batch_id, batch);
                a.receipts.insert(receipt.clone());
                Ok(RefillV3Status::Stored(Box::new(receipt)))
            }
            Err(status) => Ok(status),
        }
    }

    async fn get_own_state_v3(
        &self,
        account_id: &AccountId,
        cert_seq: u64,
        operation_id: Option<[u8; 16]>,
    ) -> Result<crate::owner::OwnerSnapshot> {
        let inner = self.inner.lock();
        let a = inner.accounts.get(account_id).ok_or(ErrorKind::NotFound)?;
        if cert_seq != a.cert.cert_seq {
            return Err(ErrorKind::StaleCertSeq.into());
        }
        let mut snapshot = owner_refs(a)?;
        snapshot.receipt = operation_id.and_then(|id| a.receipts.get(&id).cloned());
        snapshot.batches = a
            .opk_batches
            .values()
            .map(|b| crate::owner::LiveBatch {
                descriptor: Some(b.descriptor().into()),
                remaining_leaves: b
                    .remaining_leaves
                    .keys()
                    .fold(0, |mask, index| mask | (1u64 << index)),
            })
            .collect();
        Ok(snapshot)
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

        let window = rules::claim(
            &acct.cert.cert,
            &acct.manifest,
            &acct.claim_timestamps,
            now_ms,
        )?;
        let cert = if known_cert_seq == Some(acct.cert.cert_seq) {
            None
        } else {
            Some(acct.cert.cert.clone())
        };
        acct.claim_timestamps.retain(|&t| t > window.cutoff);

        let opk = if window.may_pop {
            let claimed = if let Some(mut first_entry) = acct.opk_batches.first_entry() {
                let batch = first_entry.get_mut();
                let popped = batch
                    .remaining_leaves
                    .pop_first()
                    .map(|(leaf_index, leaf)| {
                        if let Ok(fp) = rules::fingerprint(&leaf.opk_ek) {
                            acct.live_opk_fingerprints.remove(fp.as_bytes());
                        }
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
                    // Keep just the immutable descriptor until generation replacement.
                    acct.exhausted.insert(batch.batch_id, batch.descriptor());
                    first_entry.remove();
                }
                popped
            } else {
                None
            };
            if claimed.is_some() {
                acct.claim_timestamps.push(now_ms);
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

        // Prune expired rows, expired ACK tombstones, and expired evicted-tombstone filter BEFORE
        // idempotency lookup.
        prune_expired_initials(inbox, now_ms, INBOX_TTL_MS);
        inbox
            .acked_initials
            .retain(|_, acked| acked.expires_at_ms > now_ms);
        prune_expired_evicted_filter(inbox, now_ms);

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

        // Fail closed for evicted unexpired ACK tombstones (or a saturated eviction bucket)
        // regardless of whether the target SPK is still active, while leaving unrelated senders
        // and fresh handshakes unblocked under normal load.
        if inbox.evicted_acked_ring.should_reject(
            &initial_message.sender_account_id,
            &initial_message.handshake_id,
        ) {
            return Ok(InitialDispositionV3::InboxFull);
        }

        if !spk_retained {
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
        initial_message.byte_len = initial_message.listed_len(next_id, now_ms);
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
        if max_bytes < MIN_LIST_INITIAL_BYTES {
            return Err(ErrorKind::InvalidArgument.into());
        }

        let mut inner = self.inner.lock();
        let Some(inbox) = inner.inboxes.get_mut(account_id) else {
            return Ok(InitialMessagePageV3::default());
        };
        prune_expired_initials(inbox, now_ms, INBOX_TTL_MS);

        let budget = max_bytes.min(MAX_LIST_INITIAL_BYTES);
        let start = inbox
            .initial_messages
            .partition_point(|entry| entry.message.id <= after_id);
        let remaining = &mut inbox.initial_messages[start..];

        // Select rows strictly within `min(max_bytes, 1 MiB)` BEFORE marking `listed = true`.
        let mut selected_count = 0usize;
        let mut used_bytes = 0usize;
        for (index, entry) in remaining.iter().enumerate() {
            let entry_bytes = entry.message.byte_len as usize;
            if let Some(next_bytes) = used_bytes.checked_add(entry_bytes)
                && next_bytes + 2 * usize::from(index + 1 < remaining.len()) <= budget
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

        let required_bytes = if has_more && messages.is_empty() {
            remaining[0].message.byte_len + 2 * u32::from(remaining.len() > 1)
        } else {
            0
        };
        Ok(InitialMessagePageV3 {
            messages,
            has_more,
            required_bytes,
        })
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
        // Prune expired initial messages AND expired ACK tombstones under the same lock so ACK
        // counts and tombstone creation never depend on whether `list_initial_messages_v3` ran first.
        prune_expired_initials(inbox, now_ms, INBOX_TTL_MS);
        inbox
            .acked_initials
            .retain(|_, acked| acked.expires_at_ms > now_ms);
        prune_expired_evicted_filter(inbox, now_ms);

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
        enforce_acked_initial_cap(
            inbox,
            self.max_acked_initial_tombstones,
            self.max_evicted_bucket_insertions,
            now_ms,
        );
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
                .filter(|entry| now_ms < entry.message.enqueued_at.saturating_add(INBOX_TTL_MS))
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
