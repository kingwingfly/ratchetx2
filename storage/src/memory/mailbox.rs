//! `MailboxStoreV3` implementation for [`MemoryStore`].

use std::collections::{HashMap, VecDeque};

use bytes::Bytes;
use pq_identity::{AccountId, MAX_CLOCK_SKEW_MS, MAX_SAFE_INTEGER};
use subtle::ConstantTimeEq;

use crate::{
    ErrorKind, MAX_GRANTS_PER_PEER, MAX_INITIAL_MESSAGE_SIZE, MailboxPageV3, MailboxStoreV3,
    RegisterWriteTokenV3Record, Result, RevokeWriteTokenV3Record, StoredMessageV3, WriteTokenHash,
};

use super::{
    DedupBucket, Inner, MemoryStore, QueuedMessage, Tombstone, WriteTokenEntry,
    check_positive_safe_int, check_safe_int, message_bytes, prune_expired_peer_grants,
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
        if let Some(ref init) = carried_initial
            && init.len() > MAX_INITIAL_MESSAGE_SIZE
        {
            return Err(ErrorKind::InvalidArgument.into());
        }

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
        let dedup_enabled =
            self.dedup.ttl_ms > 0 && self.dedup.max_per_token > 0 && self.dedup.max_buckets > 0;
        let dedup_key = (*recipient, *token_hash);
        if dedup_enabled {
            inner.sweep_dedup(now_ms, self.dedup.ttl_ms);
            inner.prune_dedup(&dedup_key, now_ms, self.dedup.ttl_ms);
            if let Some(cid) = client_message_id
                && let Some(bucket) = inner.mailbox_dedup.get(&dedup_key)
                && let Some(&seq) = bucket.index.get(&cid)
            {
                return Ok(seq);
            }
        }

        // 3. Enforce per-peer and recipient-wide quotas charging full
        //    `header + content + carried_initial` bytes, allocate sequence, and insert.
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
            mailbox.messages.push(QueuedMessage {
                peer_slot_id,
                bytes: incoming_bytes,
                message: StoredMessageV3 {
                    sequence: next,
                    token_hash: *token_hash,
                    header,
                    content,
                    carried_initial,
                },
            });
            next
        };

        // 4. Record dedup tombstone (preferring eviction of already-ACKed messages).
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
                mailboxes,
                ..
            } = &mut *inner;
            let bucket = mailbox_dedup.entry(dedup_key).or_insert_with(|| {
                let sweep_index = dedup_keys.len();
                dedup_keys.push(dedup_key);
                DedupBucket {
                    entries: VecDeque::new(),
                    index: HashMap::new(),
                    sweep_index,
                }
            });
            if bucket.entries.len() == self.dedup.max_per_token {
                let oldest_acked = mailboxes.get(recipient).map_or(Some(0), |mailbox| {
                    bucket.entries.iter().position(|entry| {
                        mailbox
                            .messages
                            .binary_search_by_key(&entry.sequence, |row| row.message.sequence)
                            .is_err()
                    })
                });
                if let Some(evicted) = bucket.entries.remove(oldest_acked.unwrap_or(0)) {
                    bucket.index.remove(&evicted.id);
                }
            }
            bucket.index.insert(cid, seq);
            bucket.entries.push_back(Tombstone {
                id: cid,
                sequence: seq,
                inserted_ms: now_ms,
            });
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
        for queued in &mailbox.messages[start..] {
            if messages.len() >= limit as usize {
                has_more = true;
                break;
            }
            let next_bytes = bytes.saturating_add(queued.bytes);
            if !messages.is_empty() && next_bytes > max_bytes {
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

        if let Some(mailbox) = inner.mailboxes.get_mut(&record.recipient) {
            prune_expired_peer_grants(mailbox, now_ms, self.revocation_tombstone_ttl_ms);

            if let Some(existing) = mailbox.write_tokens.get(&record.token_hash)
                && existing.peer_slot_id != record.peer_slot_id
            {
                return Err(ErrorKind::InvalidArgument.into());
            }

            if let Some(peer) = mailbox.peer_grants.get(&record.peer_slot_id)
                && record.grant_version <= peer.revoked_below_version
            {
                return Err(ErrorKind::StaleVersion.into());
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
        }

        let mailbox = inner.mailboxes.entry(record.recipient).or_default();
        let insert_order = mailbox.next_insert_order;
        mailbox.next_insert_order = mailbox.next_insert_order.wrapping_add(1);

        let peer = mailbox.peer_grants.entry(record.peer_slot_id).or_default();
        if peer.live_tokens == 0 {
            mailbox.authorized_peer_count += 1;
        }
        peer.live_tokens += 1;
        if record.pin_active
            && (record.grant_version > peer.max_version || peer.active_token_hash.is_none())
        {
            peer.active_token_hash = Some(record.token_hash);
        }
        peer.max_version = peer.max_version.max(record.grant_version);
        let pinned_active = peer.active_token_hash;
        let peer_live_tokens = peer.live_tokens;

        mailbox.write_tokens.insert(
            record.token_hash,
            WriteTokenEntry {
                token_hash: record.token_hash,
                peer_slot_id: record.peer_slot_id,
                grant_version: record.grant_version,
                created_at_ms: now_ms,
                insert_order,
            },
        );

        // Enforce MAX_GRANTS_PER_PEER, evicting lowest (grant_version, insert_order) rows strictly
        // excluding the pinned active_token_hash.
        if peer_live_tokens > MAX_GRANTS_PER_PEER {
            let mut candidates: Vec<(u64, u64, WriteTokenHash)> = mailbox
                .write_tokens
                .values()
                .filter(|entry| {
                    entry.peer_slot_id == record.peer_slot_id
                        && Some(entry.token_hash) != pinned_active
                })
                .map(|entry| (entry.grant_version, entry.insert_order, entry.token_hash))
                .collect();
            candidates.sort_unstable();
            let to_evict = peer_live_tokens - MAX_GRANTS_PER_PEER;
            let mut evicted = 0usize;
            for (_, _, victim_hash) in candidates.into_iter().take(to_evict) {
                if mailbox.write_tokens.remove(&victim_hash).is_some() {
                    evicted += 1;
                }
            }
            if let Some(peer) = mailbox.peer_grants.get_mut(&record.peer_slot_id) {
                peer.live_tokens = peer.live_tokens.saturating_sub(evicted);
            }
            if !mailbox.write_tokens.contains_key(&record.token_hash) {
                return Err(ErrorKind::StaleVersion.into());
            }
        }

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

        let mailbox = inner.mailboxes.entry(record.recipient).or_default();
        prune_expired_peer_grants(mailbox, now_ms, self.revocation_tombstone_ttl_ms);

        let had_live_tokens = mailbox
            .peer_grants
            .get(&record.peer_slot_id)
            .is_some_and(|p| p.live_tokens > 0);

        let to_remove: Vec<WriteTokenHash> = mailbox
            .write_tokens
            .values()
            .filter(|entry| {
                entry.peer_slot_id == record.peer_slot_id
                    && (entry.grant_version <= record.min_grant_version
                        || record.token_hash == Some(entry.token_hash))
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
