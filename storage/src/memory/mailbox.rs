//! `MailboxStoreV3` implementation for [`MemoryStore`].

use std::collections::{BTreeMap, HashMap};

use bytes::Bytes;
use pq_identity::{AccountId, MAX_CLOCK_SKEW_MS, MAX_SAFE_INTEGER};
use subtle::ConstantTimeEq;

use crate::{
    ErrorKind, MAX_GRANTS_PER_PEER, MIN_FETCH_BYTES, MailboxPageV3, MailboxStoreV3,
    RegisterWriteTokenV3Record, Result, RevokeWriteTokenV3Record, StoredMessageV3, WriteTokenHash,
};

use super::{
    DedupBucket, Inner, MemoryStore, QueuedMessage, WriteTokenEntry, check_positive_safe_int,
    check_safe_int, message_bytes, prune_expired_peer_grants,
};

impl MailboxStoreV3 for MemoryStore {
    async fn push_v3(
        &self,
        recipient: &AccountId,
        token_hash: &WriteTokenHash,
        header: Bytes,
        content: Bytes,
        carried_initial: Option<Bytes>,
        client_message_id: Option<[u8; 16]>,
        now_ms: u64,
    ) -> Result<u64> {
        check_positive_safe_int(now_ms)?;
        crate::rules::validate_mailbox_push_payload(
            header.as_ref(),
            content.as_ref(),
            carried_initial.as_deref(),
        )?;

        let mut inner = self.inner.lock();

        // 1. Auth-before-dedup: verify 64-byte SHA-512 write_token hash in constant time without
        //    allocating state for unknown recipients or unauthorized/revoked tokens.
        let peer_slot_id = {
            let Some(mailbox) = inner.mailboxes.get(recipient) else {
                return Err(ErrorKind::WriteTokenRejected.into());
            };
            let Some(entry) = mailbox.write_tokens.get(token_hash) else {
                return Err(ErrorKind::WriteTokenRejected.into());
            };
            if !bool::from(entry.token_hash.as_slice().ct_eq(token_hash.as_slice())) {
                return Err(ErrorKind::WriteTokenRejected.into());
            }
            let Some(peer) = mailbox.peer_grants.get(&entry.peer_slot_id) else {
                return Err(ErrorKind::WriteTokenRejected.into());
            };
            if entry.grant_version <= peer.revoked_below_version {
                return Err(ErrorKind::WriteTokenRejected.into());
            }
            entry.peer_slot_id
        };

        // 2. Deduplication lookup scoped to `(recipient, token_hash, client_message_id)`.
        //    Check for a live duplicate BEFORE mutating dedup state so a subsequent `MailboxFull`
        //    or `LimitExceeded` leaves dedup untouched (matching SQLite transaction rollback).
        let dedup_enabled =
            self.dedup.ttl_ms > 0 && self.dedup.max_per_token > 0 && self.dedup.max_buckets > 0;
        let dedup_key = (*recipient, *token_hash);
        if dedup_enabled
            && let Some(cid) = client_message_id
            && let Some(bucket) = inner.mailbox_dedup.get(&dedup_key)
            && let Some(&(seq, expires_at_ms)) = bucket.index.get(&cid)
            && now_ms < expires_at_ms
        {
            inner.prune_dedup(&dedup_key, now_ms);
            inner.sweep_dedup_for_recipient(recipient, now_ms);
            return Ok(seq);
        }

        // 3. Enforce per-peer and recipient-wide quotas (both row counts and full
        //    `header + content + carried_initial` bytes), allocate sequence, and insert.
        let incoming_bytes = message_bytes(&header, &content, carried_initial.as_ref());
        let seq = {
            let mailbox = inner
                .mailboxes
                .get_mut(recipient)
                .expect("verified above under mutex");
            let peer = mailbox
                .peer_grants
                .get(&peer_slot_id)
                .ok_or(ErrorKind::WriteTokenRejected)?;
            if peer.message_count >= self.quotas.max_queue_messages
                || mailbox.message_count >= self.quotas.max_recipient_messages
                || peer.total_bytes.saturating_add(incoming_bytes) > self.quotas.max_queue_bytes
                || mailbox.total_bytes.saturating_add(incoming_bytes)
                    > self.quotas.max_recipient_bytes
            {
                return Err(ErrorKind::MailboxFull.into());
            }
            let next = mailbox
                .last_sequence
                .checked_add(1)
                .filter(|&seq| seq <= MAX_SAFE_INTEGER)
                .ok_or(ErrorKind::LimitExceeded)?;
            mailbox.last_sequence = next;
            mailbox.message_count += 1;
            mailbox.total_bytes = mailbox.total_bytes.saturating_add(incoming_bytes);
            let peer_mut = mailbox
                .peer_grants
                .get_mut(&peer_slot_id)
                .expect("checked above");
            peer_mut.message_count += 1;
            peer_mut.total_bytes = peer_mut.total_bytes.saturating_add(incoming_bytes);
            mailbox.messages.push_back(QueuedMessage {
                peer_slot_id,
                bytes: incoming_bytes,
                message: StoredMessageV3 {
                    enqueued_at: now_ms,
                    sequence: next,
                    token_hash: *token_hash,
                    header,
                    content,
                    carried_initial,
                },
            });
            next
        };

        // 4. Commit dedup pruning & record expiry-ordered dedup tombstone. Because ACKs delete
        //    monotonic prefixes, the smallest-sequence entry is always an ACKed victim whenever
        //    any entry has been ACKed, so O(log N) smallest-sequence eviction avoids scanning the
        //    mailbox.
        if dedup_enabled {
            inner.prune_dedup(&dedup_key, now_ms);
            inner.sweep_dedup_for_recipient(recipient, now_ms);
        }
        if dedup_enabled && let Some(cid) = client_message_id {
            if !inner.mailbox_dedup.contains_key(&dedup_key)
                && inner.mailbox_dedup.len() >= self.dedup.max_buckets
                && !inner.dedup_keys.is_empty()
            {
                let cursor = inner.dedup_sweep_cursor % inner.dedup_keys.len();
                let victim = inner.dedup_keys[cursor];
                inner.remove_dedup_bucket(&victim);
            }
            let Inner {
                mailbox_dedup,
                dedup_keys,
                ..
            } = &mut *inner;
            let bucket = mailbox_dedup.entry(dedup_key).or_insert_with(|| {
                let sweep_index = dedup_keys.len();
                dedup_keys.push(dedup_key);
                DedupBucket {
                    by_expiry: BTreeMap::new(),
                    by_sequence: BTreeMap::new(),
                    index: HashMap::new(),
                    indexed_earliest_expiry: None,
                    sweep_index,
                }
            });
            // If `cid` previously had an expired tombstone not yet evicted, remove that stale
            // mapping before capacity enforcement so we do not double-count it.
            if let Some((old_seq, old_exp)) = bucket.index.remove(&cid) {
                bucket.by_sequence.remove(&old_seq);
                bucket.by_expiry.remove(&(old_exp, old_seq));
            }
            if bucket.by_sequence.len() >= self.dedup.max_per_token
                && let Some((evicted_seq, (evicted_cid, evicted_exp))) =
                    bucket.by_sequence.pop_first()
            {
                bucket.by_expiry.remove(&(evicted_exp, evicted_seq));
                if bucket.index.get(&evicted_cid) == Some(&(evicted_seq, evicted_exp)) {
                    bucket.index.remove(&evicted_cid);
                }
            }
            let expires_at_ms = now_ms.saturating_add(self.dedup.ttl_ms);
            bucket.index.insert(cid, (seq, expires_at_ms));
            bucket.by_sequence.insert(seq, (cid, expires_at_ms));
            bucket.by_expiry.insert((expires_at_ms, seq), cid);
            inner.refresh_dedup_expiry_index(&dedup_key);
        }

        Ok(seq)
    }

    async fn fetch_signed_v3(
        &self,
        recipient: &AccountId,
        after_sequence: u64,
        limit: u32,
        max_size: usize,
        ack_up_to_sequence: u64,
    ) -> Result<MailboxPageV3> {
        check_safe_int(after_sequence)?;
        check_safe_int(ack_up_to_sequence)?;
        if max_size < MIN_FETCH_BYTES {
            return Err(ErrorKind::InvalidArgument.into());
        }
        let mut inner = self.inner.lock();
        if ack_up_to_sequence > 0 {
            inner.ack_messages_inner(recipient, ack_up_to_sequence)?;
        }
        let Some(mailbox) = inner.mailboxes.get(recipient) else {
            return Ok(MailboxPageV3::default());
        };
        let start = mailbox
            .messages
            .partition_point(|queued| queued.message.sequence <= after_sequence);
        if limit == 0 {
            return Ok(MailboxPageV3 {
                messages: vec![],
                has_more: start < mailbox.messages.len(),
            });
        }
        let max_bytes = max_size as u64;
        let mut messages = Vec::new();
        let mut bytes = 0u64;
        let mut has_more = false;
        for queued in mailbox.messages.range(start..) {
            if messages.len() >= limit as usize {
                has_more = true;
                break;
            }
            let next_bytes = bytes.saturating_add(queued.bytes);
            if next_bytes > max_bytes {
                has_more = true;
                break;
            }
            bytes = next_bytes;
            messages.push(queued.message.clone());
        }
        Ok(MailboxPageV3 { messages, has_more })
    }

    async fn ack_messages_v3(&self, recipient: &AccountId, up_to_sequence: u64) -> Result<u64> {
        self.inner
            .lock()
            .ack_messages_inner(recipient, up_to_sequence)
    }

    async fn register_write_token_v3(
        &self,
        record: RegisterWriteTokenV3Record,
        now_ms: u64,
    ) -> Result<()> {
        check_positive_safe_int(now_ms)?;
        check_positive_safe_int(record.grant_version)?;
        let mut inner = self.inner.lock();

        // Recipient must have a published identity cert / manifest (zero allocation for unknown).
        if !inner.accounts.contains_key(&record.recipient) {
            return Err(ErrorKind::NotFound.into());
        }
        // Re-verify signed request freshness at commit time before pruning or mutation so a
        // delayed registration can never outlive `revocation_tombstone_ttl_ms`.
        if record.timestamp == 0
            || record.timestamp > MAX_SAFE_INTEGER
            || now_ms.abs_diff(record.timestamp) > MAX_CLOCK_SKEW_MS
        {
            return Err(ErrorKind::StaleTimestamp.into());
        }

        let mut evict = None;
        if let Some(mailbox) = inner.mailboxes.get_mut(&record.recipient) {
            if let Some(existing) = mailbox.write_tokens.get(&record.token_hash)
                && existing.peer_slot_id != record.peer_slot_id
            {
                return Err(ErrorKind::InvalidArgument.into());
            }

            if let Some((slot, targets)) = mailbox.revoked_floors.get(&record.peer_slot_id) {
                crate::rules::check_grant_version(
                    record.grant_version,
                    *slot,
                    targets.get(&record.token_hash).copied().unwrap_or(0),
                )?;
            }

            if let Some(entry) = mailbox.write_tokens.get_mut(&record.token_hash) {
                let peer = mailbox
                    .peer_grants
                    .get_mut(&record.peer_slot_id)
                    .expect("peer grant exists for existing token");
                if record.pin_active
                    && (record.grant_version > peer.max_version || peer.active_token_hash.is_none())
                {
                    peer.active_token_hash = Some(record.token_hash);
                    peer.max_version = peer.max_version.max(record.grant_version);
                    entry.grant_version = entry.grant_version.max(record.grant_version);
                }
                prune_expired_peer_grants(mailbox, now_ms, self.revocation_tombstone_ttl_ms);
                return Ok(());
            }

            let currently_has_tokens = mailbox
                .peer_grants
                .get(&record.peer_slot_id)
                .is_some_and(|p| p.live_tokens > 0);
            if !currently_has_tokens
                && mailbox.authorized_peer_count >= self.quotas.max_authorized_peers
            {
                return Err(ErrorKind::LimitExceeded.into());
            }
            if let Some(peer) = mailbox.peer_grants.get(&record.peer_slot_id)
                && peer.live_tokens >= MAX_GRANTS_PER_PEER
            {
                let pin_new = record.pin_active
                    && (record.grant_version > peer.max_version
                        || peer.active_token_hash.is_none());
                let victim = mailbox
                    .write_tokens
                    .values()
                    .filter(|t| {
                        t.peer_slot_id == record.peer_slot_id
                            && (pin_new || Some(t.token_hash) != peer.active_token_hash)
                    })
                    .min_by_key(|t| (t.grant_version, t.insert_order))
                    .expect("a full slot has an unpinned grant");
                if !pin_new && record.grant_version < victim.grant_version {
                    return Err(ErrorKind::StaleVersion.into());
                }
                evict = Some(victim.token_hash);
            }
        } else if self.quotas.max_authorized_peers == 0 {
            return Err(ErrorKind::LimitExceeded.into());
        }

        let mailbox = inner.mailboxes.entry(record.recipient).or_default();
        prune_expired_peer_grants(mailbox, now_ms, self.revocation_tombstone_ttl_ms);
        let insert_order = mailbox.next_insert_order;
        mailbox.next_insert_order = mailbox.next_insert_order.wrapping_add(1);

        let peer = mailbox.peer_grants.entry(record.peer_slot_id).or_default();
        if peer.live_tokens == 0 {
            mailbox.authorized_peer_count += 1;
        }
        if let Some(victim) = evict {
            mailbox.write_tokens.remove(&victim);
        } else {
            peer.live_tokens += 1;
        }
        if record.pin_active
            && (record.grant_version > peer.max_version || peer.active_token_hash.is_none())
        {
            peer.active_token_hash = Some(record.token_hash);
        }
        peer.max_version = peer.max_version.max(record.grant_version);
        mailbox.write_tokens.insert(
            record.token_hash,
            WriteTokenEntry {
                token_hash: record.token_hash,
                peer_slot_id: record.peer_slot_id,
                grant_version: record.grant_version,
                insert_order,
            },
        );

        Ok(())
    }

    async fn revoke_write_token_v3(
        &self,
        record: RevokeWriteTokenV3Record,
        now_ms: u64,
    ) -> Result<u32> {
        check_positive_safe_int(now_ms)?;
        check_positive_safe_int(record.min_grant_version)?;
        let mut inner = self.inner.lock();
        if !inner.accounts.contains_key(&record.recipient) {
            return Err(ErrorKind::NotFound.into());
        }

        let mailbox = inner.mailboxes.get(&record.recipient);
        let prior = mailbox.and_then(|m| m.revoked_floors.get(&record.peer_slot_id));
        let old_slot = prior.map_or(0, |p| p.0);
        let old_target = record
            .token_hash
            .and_then(|h| prior?.1.get(&h).copied())
            .unwrap_or(0);
        let prior_captured = record.token_hash.and_then(|h| {
            mailbox?
                .captured_target_floors
                .get(&record.peer_slot_id)?
                .get(&h)
                .copied()
        });
        let current = record
            .token_hash
            .and_then(|h| mailbox?.write_tokens.get(&h))
            .filter(|t| t.peer_slot_id == record.peer_slot_id)
            .map(|t| t.grant_version);
        let plan = crate::rules::revoke_floors_with_capture(
            &record,
            old_slot,
            old_target,
            prior_captured,
            current,
        )?;
        let slot = plan.slot_floor;
        let target = plan.target_floor;

        let mailbox = inner.mailboxes.entry(record.recipient).or_default();
        prune_expired_peer_grants(mailbox, now_ms, self.revocation_tombstone_ttl_ms);
        let had_live_tokens = mailbox
            .peer_grants
            .get(&record.peer_slot_id)
            .is_some_and(|p| p.live_tokens > 0);
        let floors = mailbox
            .revoked_floors
            .entry(record.peer_slot_id)
            .or_default();
        floors.0 = slot;
        floors.1.retain(|_, floor| *floor > slot);
        if let Some((hash, floor)) = record.token_hash.zip(target) {
            floors.1.insert(hash, floor);
        }
        if let Some((hash, captured)) = record.token_hash.zip(plan.captured_target) {
            mailbox
                .captured_target_floors
                .entry(record.peer_slot_id)
                .or_default()
                .insert(hash, captured);
        }

        let to_remove: Vec<WriteTokenHash> = mailbox
            .write_tokens
            .values()
            .filter(|entry| {
                entry.peer_slot_id == record.peer_slot_id
                    && (entry.grant_version <= slot
                        || (record.token_hash == Some(entry.token_hash)
                            && target.is_some_and(|floor| entry.grant_version <= floor)))
            })
            .map(|entry| entry.token_hash)
            .collect();
        for hash in &to_remove {
            mailbox.write_tokens.remove(hash);
        }
        let revoked = to_remove.len() as u32;

        let highest_remaining = mailbox
            .write_tokens
            .values()
            .filter(|entry| entry.peer_slot_id == record.peer_slot_id)
            .max_by_key(|entry| (entry.grant_version, entry.insert_order))
            .map(|entry| entry.token_hash);
        let remaining_count = mailbox
            .write_tokens
            .values()
            .filter(|entry| entry.peer_slot_id == record.peer_slot_id)
            .count();

        let peer = mailbox.peer_grants.entry(record.peer_slot_id).or_default();
        peer.revoked_below_version = peer.revoked_below_version.max(record.min_grant_version);
        peer.max_version = peer.max_version.max(record.min_grant_version);
        peer.revoked_at_ms = Some(now_ms);
        peer.live_tokens = remaining_count;
        if !peer
            .active_token_hash
            .is_some_and(|active| mailbox.write_tokens.contains_key(&active))
        {
            peer.active_token_hash = highest_remaining;
        }
        if had_live_tokens && remaining_count == 0 {
            mailbox.authorized_peer_count = mailbox.authorized_peer_count.saturating_sub(1);
        }

        Ok(revoked)
    }
}

#[cfg(test)]
mod tests {
    use futures::executor::block_on;
    use pq_identity::{
        DEFAULT_CERT_TTL_MS, DelegationCert, ML_KEM_1024_EK_LENGTH, OP_PUBLIC_KEY_LENGTH,
        OP_SIGNATURE_LENGTH, OpSignature, ROOT_PUBLIC_KEY_LENGTH, ROOT_SIGNATURE_LENGTH,
        RootPublicKey, spk_id,
    };

    use super::*;
    use crate::{
        HandshakeStoreV3, PublishV3Record, SpkPublishV3, StoredCapabilityManifestV3, StoredSpkV3,
        V3_PROTOCOL_VERSION, hash_write_token,
    };

    #[test]
    fn zero_max_authorized_peers_rejects_first_registration_without_allocating_mailbox() {
        let store = MemoryStore::with_mailbox_quotas(16, 1024 * 1024, 1024 * 1024, 0);
        let now = 1_750_000_000_000;
        let root = RootPublicKey::from_bytes([0x51; ROOT_PUBLIC_KEY_LENGTH]);
        let bob = root.account_id();
        let cert = DelegationCert::from_raw_parts(
            V3_PROTOCOL_VERSION,
            root.as_bytes(),
            &vec![0x11; OP_PUBLIC_KEY_LENGTH],
            &vec![0x01; pq_identity::IK_KEM_PUBLIC_KEY_LENGTH],
            1,
            now,
            now + DEFAULT_CERT_TTL_MS,
            &vec![0x22; ROOT_SIGNATURE_LENGTH],
        )
        .unwrap();
        let ek = Bytes::from(vec![0x33; ML_KEM_1024_EK_LENGTH]);
        let id = spk_id(&ek).unwrap();
        let sig = OpSignature::from_slice(&vec![0x44; OP_SIGNATURE_LENGTH]).unwrap();
        block_on(store.publish_v3(
            PublishV3Record {
                mutation: crate::owner::MutationStamp {
                    operation_id: [0x11; 16],
                    expected_base: crate::owner::OwnerBase::genesis(),
                    effect_digest: [0x22; 64],
                },
                cert,
                manifest: StoredCapabilityManifestV3 {
                    version: V3_PROTOCOL_VERSION,
                    audience: "relay.example".into(),
                    account_id: bob,
                    cert_seq: 1,
                    manifest_seq: 1,
                    generation: 1,
                    issued_at: now,
                    expires_at: now + DEFAULT_CERT_TTL_MS,
                    spk_id: id,
                    signature: sig.clone(),
                    manifest_blob: Bytes::from_static(b"m"),
                },
                spk_update: SpkPublishV3::Install {
                    spk: StoredSpkV3 {
                        generation: 1,
                        spk_id: id,
                        spk_ek: ek,
                        spk_sig: sig,
                    },
                    initial_opk_batch: None,
                },
                compromise_revoke: false,
                notify_key: [0x55; 32].into(),
                timestamp: now,
            },
            now,
        ))
        .unwrap();

        let err = block_on(store.register_write_token_v3(
            RegisterWriteTokenV3Record {
                recipient: bob,
                peer_slot_id: [0xAA; 32],
                token_hash: hash_write_token(&[0xBB; 32]),
                grant_version: 1,
                pin_active: true,
                timestamp: now,
            },
            now,
        ))
        .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::LimitExceeded);
        assert!(!store.inner.lock().mailboxes.contains_key(&bob));
    }
}
