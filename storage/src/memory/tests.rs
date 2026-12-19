//! Unit tests for [`MemoryStore`], running all conformance suites plus internal invariants.

use bytes::Bytes;
use pq_identity::{
    DEFAULT_CERT_TTL_MS, ML_KEM_1024_EK_LENGTH, OpSecretKey, OpkMerkleTree, RootSecretKey,
    opk_batch_signing_bytes, opk_id, spk_id, spk_signing_bytes, verify_opk_batch_claim,
};

use crate::{
    AttachmentStore, ErrorKind, HandshakeStoreV3, INBOX_TTL_MS, InitialDispositionV3,
    MAX_INITIAL_MESSAGE_SIZE, MAX_LIST_INITIAL_BYTES, MailboxPageV3, MailboxStoreV3, NotifyStoreV3,
    OpkBatchInputV3, OpkBatchResignV3, OpkLeafInputV3, PublishV3Record, PublishV3Status,
    RefillPrekeysV3Record, RefillV3Status, RegisterWriteTokenV3Record, RevokeWriteTokenV3Record,
    SpkPublishV3, StoredCapabilityManifestV3, StoredSpkV3, V3_PROTOCOL_VERSION, WsNonceOutcome,
    hash_write_token, testing::BASE_NOW_MS, ws_replay_key,
};

use super::{DEDUP_SWEEP_BUDGET, DEFAULT_DEDUP_TTL_MS, MemoryStore};

fn test_root_pk(seed: u8) -> pq_identity::RootPublicKey {
    let mut raw = [seed; pq_identity::ROOT_PUBLIC_KEY_LENGTH];
    raw[0] = seed;
    raw[63] = seed.wrapping_mul(5).wrapping_add(1);
    pq_identity::RootPublicKey::from_bytes(raw)
}

async fn register_account(store: &MemoryStore, root_pk: pq_identity::RootPublicKey, now_ms: u64) {
    let account_id = root_pk.account_id();
    let op_pk = vec![0x22u8; pq_identity::OP_PUBLIC_KEY_LENGTH];
    let ik_kem_pk = vec![0x02u8; pq_identity::IK_KEM_PUBLIC_KEY_LENGTH];
    let sig = vec![0x33u8; pq_identity::ROOT_SIGNATURE_LENGTH];
    let cert = pq_identity::DelegationCert::from_raw_parts(
        V3_PROTOCOL_VERSION,
        root_pk.as_bytes(),
        &op_pk,
        &ik_kem_pk,
        1,
        now_ms,
        now_ms + DEFAULT_CERT_TTL_MS,
        &sig,
    )
    .unwrap();
    let spk_ek = Bytes::from(vec![0x44u8; ML_KEM_1024_EK_LENGTH]);
    let id = spk_id(&spk_ek).unwrap();
    let op_sig =
        pq_identity::OpSignature::from_slice(&vec![0x55u8; pq_identity::OP_SIGNATURE_LENGTH])
            .unwrap();
    let spk = StoredSpkV3 {
        generation: 1,
        spk_id: id,
        spk_ek,
        spk_sig: op_sig.clone(),
    };
    let manifest = StoredCapabilityManifestV3 {
        version: V3_PROTOCOL_VERSION,
        audience: "chat.example".into(),
        account_id,
        cert_seq: 1,
        manifest_seq: 1,
        generation: 1,
        issued_at: now_ms,
        expires_at: now_ms + DEFAULT_CERT_TTL_MS,
        spk_id: id,
        signature: op_sig,
        manifest_blob: Bytes::from_static(b"m1"),
    };
    assert!(matches!(store
            .publish_v3(
                PublishV3Record {
                    mutation:crate::testing::test_mutation(0,0,0),
                    cert: cert.clone(),
                    manifest,
                    spk_update: SpkPublishV3::Install {
                        spk,
                        initial_opk_batch: None,
                    },
                    compromise_revoke: false,
                    notify_key: [0xA5; 32].into(),
                    timestamp: now_ms,
                },
                now_ms,
            )
            .await
            .unwrap(), PublishV3Status::Stored(receipt) if receipt.notify_key_gen == 1 && receipt.cert_digest.as_ref() == cert.cert_digest()));
}

async fn register_grant(
    store: &MemoryStore,
    recipient: pq_identity::AccountId,
    peer_slot_id: [u8; 32],
    token_hash: [u8; 64],
    grant_version: u64,
    pin_active: bool,
    now_ms: u64,
) {
    store
        .register_write_token_v3(
            RegisterWriteTokenV3Record {
                recipient,
                peer_slot_id,
                token_hash,
                grant_version,
                pin_active,
                timestamp: now_ms,
            },
            now_ms,
        )
        .await
        .unwrap();
}

#[test]
fn conformance() {
    futures::executor::block_on(async {
        crate::testing::attachment_store(&MemoryStore::default()).await;
        crate::testing::handshake_store_v3(&MemoryStore::default()).await;
        crate::testing::mailbox_store_v3(&MemoryStore::default()).await;
        crate::testing::notify_store_v3(&MemoryStore::default()).await;
    });
}

#[test]
fn unknown_account_operations_allocate_zero_state() {
    futures::executor::block_on(async {
        let store = MemoryStore::default();
        let ghost = pq_identity::AccountId::from_bytes([0x99; 32]);
        let tok = hash_write_token(&[0x11; 32]);
        let now = BASE_NOW_MS;

        assert_eq!(store.get_identity_cert(&ghost).await.unwrap(), None);
        assert_eq!(
            store
                .get_manifest_v3(&ghost, None, None, now)
                .await
                .unwrap(),
            None
        );
        assert_eq!(
            store.claim_bundle_v3(&ghost, None, now).await.unwrap(),
            None
        );
        assert!(
            store
                .list_initial_messages_v3(&ghost, 0, MAX_LIST_INITIAL_BYTES, now)
                .await
                .unwrap()
                .messages
                .is_empty()
        );
        assert_eq!(
            store
                .ack_initial_messages_v3(&ghost, &[1], now)
                .await
                .unwrap(),
            0
        );
        assert_eq!(
            store.fetch_signed_v3(&ghost, 0, 10, 1024, 0).await.unwrap(),
            MailboxPageV3::default()
        );
        assert_eq!(
            store.ack_messages_v3(&ghost, 1).await.unwrap_err().kind(),
            ErrorKind::InvalidArgument
        );
        assert_eq!(
            store
                .push_v3(&ghost, &tok, Bytes::new(), Bytes::new(), None, None, now)
                .await
                .unwrap_err()
                .kind(),
            ErrorKind::WriteTokenRejected
        );
        assert_eq!(
            store
                .register_write_token_v3(
                    RegisterWriteTokenV3Record {
                        recipient: ghost,
                        peer_slot_id: [0x01; 32],
                        token_hash: tok,
                        grant_version: 1,
                        pin_active: true,
                        timestamp: now,
                    },
                    now,
                )
                .await
                .unwrap_err()
                .kind(),
            ErrorKind::NotFound
        );
        assert_eq!(
            store
                .revoke_write_token_v3(
                    RevokeWriteTokenV3Record {
                        target_through_version: None,
                        recipient: ghost,
                        peer_slot_id: [0x01; 32],
                        token_hash: None,
                        min_grant_version: 1,
                    },
                    now,
                )
                .await
                .unwrap_err()
                .kind(),
            ErrorKind::NotFound
        );
        assert_eq!(store.get_notify_auth(&ghost).await.unwrap(), None);
        let rk = ws_replay_key(&ghost, "chat.example", 1, now, &[0x01; 16]).unwrap();
        assert_eq!(
            store
                .check_and_record_ws_nonce(&ghost, &rk, now, 300_000, now)
                .await
                .unwrap(),
            WsNonceOutcome::UnknownAccount
        );

        let inner = store.inner.lock();
        assert!(inner.accounts.is_empty());
        assert!(inner.inboxes.is_empty());
        assert!(inner.mailboxes.is_empty());
        assert!(inner.ws_replays.is_empty());
    });
}

#[test]
fn memory_store_debug_redacts_notify_key() {
    futures::executor::block_on(async {
        let store = MemoryStore::default();
        let root_pk = test_root_pk(0x44);
        register_account(&store, root_pk, BASE_NOW_MS).await;
        let dbg = format!("{store:?}");
        assert!(dbg.contains("accounts: 1"), "unexpected debug: {dbg}");
        assert!(!dbg.contains("165, 165"));
        assert!(!dbg.contains("a5a5"));
        // Bounded Debug must never block if the mutex is already held.
        let _guard = store.inner.lock();
        let locked_dbg = format!("{store:?}");
        assert!(
            locked_dbg.contains("<locked>"),
            "expected non-blocking <locked>, got: {locked_dbg}"
        );
    });
}

#[test]
fn mailbox_quotas_charge_full_carried_initial_bytes_and_reclaim_on_ack() {
    futures::executor::block_on(async {
        // Small custom quotas: max 2 msgs/peer, 200 B/peer, 300 B/recipient, 2 peers.
        let store = MemoryStore::with_mailbox_quotas(2, 200, 300, 2);
        let bob_root = test_root_pk(0x55);
        let bob = bob_root.account_id();
        let now = BASE_NOW_MS;
        register_account(&store, bob_root, now).await;

        let tok_a = hash_write_token(&[0xA1; 32]);
        let tok_b = hash_write_token(&[0xB1; 32]);
        let tok_c = hash_write_token(&[0xC1; 32]);
        register_grant(&store, bob, [1; 32], tok_a, 1, true, now).await;
        register_grant(&store, bob, [2; 32], tok_b, 1, true, now).await;

        // 3rd peer exceeds max_authorized_peers = 2.
        assert_eq!(
            store
                .register_write_token_v3(
                    RegisterWriteTokenV3Record {
                        recipient: bob,
                        peer_slot_id: [3; 32],
                        token_hash: tok_c,
                        grant_version: 1,
                        pin_active: true,
                        timestamp: now,
                    },
                    now,
                )
                .await
                .unwrap_err()
                .kind(),
            ErrorKind::LimitExceeded
        );

        // Peer A pushes 40 (hdr) + 60 (content) + 80 (carried_initial) = 180 B <= 200 B.
        let seq1 = store
            .push_v3(
                &bob,
                &tok_a,
                Bytes::from(vec![1u8; 40]),
                Bytes::from(vec![2u8; 60]),
                Some(Bytes::from(vec![3u8; 80])),
                None,
                now,
            )
            .await
            .unwrap();
        assert_eq!(seq1, 1);

        // Another 25 B carried_initial pushes Peer A to 205 B > 200 B (per-peer cap) -> MailboxFull.
        assert_eq!(
            store
                .push_v3(
                    &bob,
                    &tok_a,
                    Bytes::new(),
                    Bytes::new(),
                    Some(Bytes::from(vec![4u8; 25])),
                    None,
                    now,
                )
                .await
                .unwrap_err()
                .kind(),
            ErrorKind::MailboxFull
        );

        // Peer A pushes 20 B (total 200 B, 2 messages).
        let seq2 = store
            .push_v3(
                &bob,
                &tok_a,
                Bytes::from(vec![1u8; 10]),
                Bytes::from(vec![2u8; 10]),
                None,
                None,
                now,
            )
            .await
            .unwrap();
        assert_eq!(seq2, 2);

        // 3rd zero-byte message for Peer A hits max_queue_messages = 2 -> MailboxFull.
        assert_eq!(
            store
                .push_v3(&bob, &tok_a, Bytes::new(), Bytes::new(), None, None, now)
                .await
                .unwrap_err()
                .kind(),
            ErrorKind::MailboxFull
        );

        // Peer B pushing 101 B exceeds recipient-wide 300 B cap (200 + 101 = 301) -> MailboxFull.
        assert_eq!(
            store
                .push_v3(
                    &bob,
                    &tok_b,
                    Bytes::from(vec![5u8; 50]),
                    Bytes::new(),
                    Some(Bytes::from(vec![6u8; 51])),
                    None,
                    now,
                )
                .await
                .unwrap_err()
                .kind(),
            ErrorKind::MailboxFull
        );

        // ACK seq 1 (frees 180 B from Peer A and recipient!) -> Peer B's 101 B push now succeeds!
        assert_eq!(store.ack_messages_v3(&bob, 1).await.unwrap(), 1);
        let seq3 = store
            .push_v3(
                &bob,
                &tok_b,
                Bytes::from(vec![5u8; 50]),
                Bytes::new(),
                Some(Bytes::from(vec![6u8; 51])),
                None,
                now,
            )
            .await
            .unwrap();
        assert_eq!(seq3, 3);
    });
}

#[test]
fn dedup_disabled_sweep_expiry_and_acked_first_eviction() {
    futures::executor::block_on(async {
        let bob_root = test_root_pk(0x66);
        let bob = bob_root.account_id();
        let tok_a = hash_write_token(&[0xAA; 32]);
        let tok_b = hash_write_token(&[0xBB; 32]);
        let now = BASE_NOW_MS;

        // Disabled dedup allocates zero tombstones.
        for (ttl, cap) in [(0, 4), (DEFAULT_DEDUP_TTL_MS, 0)] {
            let store = MemoryStore::with_dedup_limits(ttl, cap);
            register_account(&store, bob_root, now).await;
            register_grant(&store, bob, [1; 32], tok_a, 1, true, now).await;
            assert_eq!(
                store
                    .push_v3(
                        &bob,
                        &tok_a,
                        Bytes::new(),
                        Bytes::new(),
                        None,
                        Some([1; 16]),
                        now
                    )
                    .await
                    .unwrap(),
                1
            );
            assert_eq!(
                store
                    .push_v3(
                        &bob,
                        &tok_a,
                        Bytes::new(),
                        Bytes::new(),
                        None,
                        Some([1; 16]),
                        now
                    )
                    .await
                    .unwrap(),
                2
            );
            assert!(store.inner.lock().mailbox_dedup.is_empty());
        }

        // Acked-first eviction and deterministic TTL expiry.
        let ttl = 60_000;
        let store = MemoryStore::with_dedup_limits(ttl, 2);
        register_account(&store, bob_root, now).await;
        register_grant(&store, bob, [1; 32], tok_a, 1, true, now).await;
        register_grant(&store, bob, [2; 32], tok_b, 1, true, now).await;

        assert_eq!(
            store
                .push_v3(
                    &bob,
                    &tok_a,
                    Bytes::new(),
                    Bytes::new(),
                    None,
                    Some([1; 16]),
                    now
                )
                .await
                .unwrap(),
            1
        );
        assert_eq!(
            store
                .push_v3(
                    &bob,
                    &tok_a,
                    Bytes::new(),
                    Bytes::new(),
                    None,
                    Some([2; 16]),
                    now
                )
                .await
                .unwrap(),
            2
        );
        assert_eq!(store.ack_messages_v3(&bob, 1).await.unwrap(), 1);
        // Appending cid 3 evicts already-ACKed seq 1 tombstone BEFORE queued seq 2.
        assert_eq!(
            store
                .push_v3(
                    &bob,
                    &tok_a,
                    Bytes::new(),
                    Bytes::new(),
                    None,
                    Some([3; 16]),
                    now
                )
                .await
                .unwrap(),
            3
        );
        assert_eq!(
            store
                .push_v3(
                    &bob,
                    &tok_a,
                    Bytes::new(),
                    Bytes::new(),
                    None,
                    Some([2; 16]),
                    now
                )
                .await
                .unwrap(),
            2
        );
        assert_eq!(
            store
                .push_v3(
                    &bob,
                    &tok_a,
                    Bytes::new(),
                    Bytes::new(),
                    None,
                    Some([1; 16]),
                    now
                )
                .await
                .unwrap(),
            4
        );
        // After TTL, cid 3 expires and allocates a fresh sequence.
        assert_eq!(
            store
                .push_v3(
                    &bob,
                    &tok_a,
                    Bytes::new(),
                    Bytes::new(),
                    None,
                    Some([3; 16]),
                    now + ttl,
                )
                .await
                .unwrap(),
            5
        );

        // Bounded global dedup buckets & bounded sweeps.
        let bounded = MemoryStore::with_dedup_limits_and_buckets(ttl, 4, 2);
        register_account(&bounded, bob_root, now).await;
        for i in 0u8..5 {
            let tok = hash_write_token(&[i; 32]);
            register_grant(&bounded, bob, [i; 32], tok, 1, true, now).await;
            bounded
                .push_v3(
                    &bob,
                    &tok,
                    Bytes::new(),
                    Bytes::new(),
                    None,
                    Some([1; 16]),
                    now,
                )
                .await
                .unwrap();
        }
        assert!(bounded.inner.lock().mailbox_dedup.len() <= 2);

        // Bounded sweeps eventually prune all idle expired buckets.
        let sweep_store = MemoryStore::with_dedup_limits(ttl, 4);
        register_account(&sweep_store, bob_root, now).await;
        let active_tok = hash_write_token(&[0xFF; 32]);
        register_grant(&sweep_store, bob, [0xFF; 32], active_tok, 1, true, now).await;
        for i in 0..(2 * DEDUP_SWEEP_BUDGET + 1) {
            let tok = hash_write_token(&[i as u8; 32]);
            register_grant(&sweep_store, bob, [i as u8; 32], tok, 1, true, now).await;
            sweep_store
                .push_v3(
                    &bob,
                    &tok,
                    Bytes::new(),
                    Bytes::new(),
                    None,
                    Some([1; 16]),
                    now,
                )
                .await
                .unwrap();
        }
        let active_seq = sweep_store
            .push_v3(
                &bob,
                &active_tok,
                Bytes::new(),
                Bytes::new(),
                None,
                Some([9; 16]),
                now + 10_000,
            )
            .await
            .unwrap();
        for _ in 0..4 {
            assert_eq!(
                sweep_store
                    .push_v3(
                        &bob,
                        &active_tok,
                        Bytes::new(),
                        Bytes::new(),
                        None,
                        Some([9; 16]),
                        now + ttl,
                    )
                    .await
                    .unwrap(),
                active_seq
            );
        }
        assert_eq!(sweep_store.inner.lock().mailbox_dedup.len(), 1);
        assert_eq!(
            sweep_store
                .inner
                .lock()
                .dedup_expiry_by_recipient
                .get(&bob)
                .map_or(0, |s| s.len()),
            1
        );

        // Multi-recipient partial-bucket expiry reindexing:
        // verify exact `(earliest_expiry, token_hash)` index entries across monotonic insertion,
        // non-monotonic earlier-expiry insertion, partial expiry pruning, capacity eviction, and
        // final removal without disturbing another recipient's buckets.
        let idx_store = MemoryStore::default();
        let r1_pk = test_root_pk(0x61);
        let r2_pk = test_root_pk(0x62);
        let r1 = r1_pk.account_id();
        let r2 = r2_pk.account_id();
        let r1_tok = [0x71; 64];
        let r2_tok = [0x72; 64];
        let base_t = 10_000_000u64;
        let idx_ttl = DEFAULT_DEDUP_TTL_MS;
        register_account(&idx_store, r1_pk, base_t).await;
        register_account(&idx_store, r2_pk, base_t).await;
        for (recipient, token_hash) in [(r1, r1_tok), (r2, r2_tok)] {
            idx_store
                .register_write_token_v3(
                    RegisterWriteTokenV3Record {
                        recipient,
                        peer_slot_id: [0x88; 32],
                        token_hash,
                        grant_version: 1,
                        pin_active: true,
                        timestamp: base_t,
                    },
                    base_t,
                )
                .await
                .unwrap();
        }
        // Seed r2 with one entry to confirm recipient isolation throughout r1's mutations.
        idx_store
            .push_v3(
                &r2,
                &r2_tok,
                Bytes::from_static(b"h"),
                Bytes::from_static(b"c"),
                None,
                Some([0xAA; 16]),
                base_t + 50,
            )
            .await
            .unwrap();
        let expected_r2 = vec![(base_t + 50 + idx_ttl, r2_tok)];

        // 1. Monotonic insert for r1 at `base_t + 200` -> earliest expiry `base_t + 200 + idx_ttl`.
        idx_store
            .push_v3(
                &r1,
                &r1_tok,
                Bytes::from_static(b"h"),
                Bytes::from_static(b"c"),
                None,
                Some([1; 16]),
                base_t + 200,
            )
            .await
            .unwrap();
        {
            let guard = idx_store.inner.lock();
            let r1_idx: Vec<_> = guard
                .dedup_expiry_by_recipient
                .get(&r1)
                .unwrap()
                .iter()
                .copied()
                .collect();
            let r2_idx: Vec<_> = guard
                .dedup_expiry_by_recipient
                .get(&r2)
                .unwrap()
                .iter()
                .copied()
                .collect();
            assert_eq!(r1_idx, vec![(base_t + 200 + idx_ttl, r1_tok)]);
            assert_eq!(r2_idx, expected_r2);
        }

        // 2. Non-monotonic earlier insert at `base_t + 100` lowers the bucket's indexed expiry.
        idx_store
            .push_v3(
                &r1,
                &r1_tok,
                Bytes::from_static(b"h"),
                Bytes::from_static(b"c"),
                None,
                Some([2; 16]),
                base_t + 100,
            )
            .await
            .unwrap();
        {
            let guard = idx_store.inner.lock();
            let r1_idx: Vec<_> = guard
                .dedup_expiry_by_recipient
                .get(&r1)
                .unwrap()
                .iter()
                .copied()
                .collect();
            assert_eq!(r1_idx, vec![(base_t + 100 + idx_ttl, r1_tok)]);
        }

        // 3. Partial pruning at `base_t + 150 + idx_ttl` expires `[2]` (`base_t + 100 + idx_ttl`) while
        //    keeping `[1]` (`base_t + 200 + idx_ttl`) and adding `[3]` (`base_t + 150 + 2*idx_ttl`).
        idx_store
            .push_v3(
                &r1,
                &r1_tok,
                Bytes::from_static(b"h"),
                Bytes::from_static(b"c"),
                None,
                Some([3; 16]),
                base_t + 150 + idx_ttl,
            )
            .await
            .unwrap();
        {
            let guard = idx_store.inner.lock();
            let r1_idx: Vec<_> = guard
                .dedup_expiry_by_recipient
                .get(&r1)
                .unwrap()
                .iter()
                .copied()
                .collect();
            assert_eq!(r1_idx, vec![(base_t + 200 + idx_ttl, r1_tok)]);
        }

        // 4. Capacity eviction inside `r1_tok` bucket: fill to `DEFAULT_MAX_DEDUP_TOMBSTONES` and
        //    insert one more so the oldest remaining entry (`[1]` at `base_t + 200 + idx_ttl`) is
        //    evicted and the bucket's earliest expiry advances to `[3]` (`base_t + 150 + 2*idx_ttl`).
        let mut next_ts = base_t + 300 + idx_ttl;
        for i in 4u32..=(super::DEFAULT_MAX_DEDUP_TOMBSTONES as u32 + 2) {
            let mut cid = [0u8; 16];
            cid[..4].copy_from_slice(&i.to_le_bytes());
            // Keep `mailbox` message count below recipient cap by acknowledging periodically.
            let seq = idx_store
                .push_v3(
                    &r1,
                    &r1_tok,
                    Bytes::from_static(b"h"),
                    Bytes::from_static(b"c"),
                    None,
                    Some(cid),
                    next_ts,
                )
                .await
                .unwrap();
            if seq % 128 == 0 {
                idx_store.ack_messages_v3(&r1, seq).await.unwrap();
            }
            next_ts += 1;
        }
        {
            let guard = idx_store.inner.lock();
            let r1_idx: Vec<_> = guard
                .dedup_expiry_by_recipient
                .get(&r1)
                .unwrap()
                .iter()
                .copied()
                .collect();
            assert_eq!(r1_idx, vec![(base_t + 150 + 2 * idx_ttl, r1_tok)]);
        }

        // 5. Final expiry sweep removes `r1`'s bucket completely while `r2`'s index is intact.
        let far_future = next_ts + idx_ttl + 1_000;
        let _ = idx_store
            .push_v3(
                &r1,
                &r1_tok,
                Bytes::from_static(b"h"),
                Bytes::from_static(b"c"),
                None,
                None,
                far_future,
            )
            .await
            .unwrap();
        {
            let guard = idx_store.inner.lock();
            assert!(
                guard
                    .dedup_expiry_by_recipient
                    .get(&r1)
                    .is_none_or(|s| s.is_empty())
            );
            let r2_idx: Vec<_> = guard
                .dedup_expiry_by_recipient
                .get(&r2)
                .unwrap()
                .iter()
                .copied()
                .collect();
            assert_eq!(r2_idx, expected_r2);
        }
    });
}

#[test]
fn real_crypto_end_to_end_publish_resign_and_merkle_claim_verification() {
    futures::executor::block_on(async {
        let store = MemoryStore::default();
        let now = BASE_NOW_MS;

        // Real SLH-DSA-SHA2-256f root key + two real ML-DSA-87 operational keys!
        let root_sk = RootSecretKey::from_seeds(&[0x11; 32], &[0x22; 32], &[0x33; 32]);
        let account_id = root_sk.account_id();
        let op_sk_1 = OpSecretKey::from_seed(&[0x44; 32]);
        let op_pk_1 = op_sk_1.public_key();
        let op_sk_2 = OpSecretKey::from_seed(&[0x55; 32]);
        let op_pk_2 = op_sk_2.public_key();
        let ik_pk_1 = pq_identity::IkKemSecretKey::from_seed(&[0x66; 64]).public_key();
        let ik_pk_2 = pq_identity::IkKemSecretKey::from_seed(&[0x77; 64]).public_key();

        let cert_1 = pq_identity::DelegationCert::sign_with_opt_rand(
            &root_sk,
            &op_pk_1,
            &ik_pk_1,
            1,
            now,
            now + DEFAULT_CERT_TTL_MS,
            None,
        )
        .unwrap();

        let spk_ek = Bytes::from(vec![0x7Au8; ML_KEM_1024_EK_LENGTH]);
        let spk_id_val = spk_id(&spk_ek).unwrap();
        let spk_msg = spk_signing_bytes(&account_id, 1, &spk_id_val, &spk_ek).unwrap();
        let spk_sig_1 = op_sk_1
            .sign_with_randomizer(pq_identity::SPK_SIGN_CONTEXT, &spk_msg, None)
            .unwrap();

        // Build a 7-leaf unbalanced RFC 9162 OPK batch signed by op_sk_1.
        let mut eks = Vec::new();
        let mut leaves = Vec::new();
        for idx in 0u8..7 {
            let mut ek = vec![0x80u8; ML_KEM_1024_EK_LENGTH];
            ek[0] = idx;
            let ek = Bytes::from(ek);
            let id = opk_id(&ek).unwrap();
            eks.push(ek.clone());
            leaves.push(OpkLeafInputV3 {
                opk_id: id,
                opk_ek: ek,
            });
        }
        let tree = OpkMerkleTree::from_opk_eks(&eks).unwrap();
        let batch_msg = opk_batch_signing_bytes(&account_id, 1, 1, 7, &tree.root());
        let batch_sig_1 = op_sk_1
            .sign_with_randomizer(pq_identity::OPK_BATCH_SIGN_CONTEXT, &batch_msg, None)
            .unwrap();

        let manifest_1 = StoredCapabilityManifestV3 {
            version: V3_PROTOCOL_VERSION,
            audience: "relay.example".into(),
            account_id,
            cert_seq: 1,
            manifest_seq: 1,
            generation: 1,
            issued_at: now,
            expires_at: now + DEFAULT_CERT_TTL_MS,
            spk_id: spk_id_val,
            signature: op_sk_1
                .sign_with_randomizer(b"handshake.v3/manifest", b"m1", None)
                .unwrap(),
            manifest_blob: Bytes::from_static(b"m1"),
        };

        assert!(matches!(store
                .publish_v3(
                    PublishV3Record {
                        mutation:crate::testing::test_mutation(0,0,0),
                        cert: cert_1.clone(),
                        manifest: manifest_1,
                        spk_update: SpkPublishV3::Install {
                            spk: StoredSpkV3 {
                                generation: 1,
                                spk_id: spk_id_val,
                                spk_ek: spk_ek.clone(),
                                spk_sig: spk_sig_1,
                            },
                            initial_opk_batch: Some(OpkBatchInputV3 {
                                batch_id: 1,
                                generation: 1,
                                merkle_root: tree.root(),
                                batch_sig: batch_sig_1,
                                leaves,
                            }),
                        },
                        compromise_revoke: false,
                        notify_key: [0x11; 32].into(),
                        timestamp: now,
                    },
                    now,
                )
                .await
                .unwrap(), PublishV3Status::Stored(receipt) if receipt.notify_key_gen == 1 && receipt.cert_digest.as_ref() == cert_1.cert_digest()));

        // Claim 2 leaves under cert_1 and cryptographically verify via `pq_identity::verify_opk_batch_claim`!
        for _ in 0..2 {
            let bundle = store
                .claim_bundle_v3(&account_id, None, now)
                .await
                .unwrap()
                .unwrap();
            let claimed_cert = bundle.cert.as_ref().unwrap();
            claimed_cert
                .verify_live(&account_id, Some(&root_sk.public_key()), None, now, 300_000)
                .unwrap();
            let op_pk = claimed_cert.op_public_key();
            let opk = bundle.opk.unwrap();
            verify_opk_batch_claim(
                &op_pk,
                &account_id,
                bundle.manifest.generation,
                opk.batch_id,
                &opk.opk_ek,
                Some(&opk.opk_id),
                &opk.merkle_proof,
                opk.batch_sig.as_slice(),
            )
            .expect("cryptographic ML-DSA-87 + RFC 9162 proof verification under cert 1");
        }

        // Rotate cert_1 -> cert_2 while keeping SPK generation = 1 and atomically re-signing
        // active SPK + remaining 5 leaves of batch 1 under op_sk_2!
        let rot_now = now + 10_000;
        let cert_2 = pq_identity::DelegationCert::sign_with_opt_rand(
            &root_sk,
            &op_pk_2,
            &ik_pk_2,
            2,
            rot_now,
            rot_now + DEFAULT_CERT_TTL_MS,
            None,
        )
        .unwrap();
        let spk_sig_2 = op_sk_2
            .sign_with_randomizer(pq_identity::SPK_SIGN_CONTEXT, &spk_msg, None)
            .unwrap();
        let batch_sig_2 = op_sk_2
            .sign_with_randomizer(pq_identity::OPK_BATCH_SIGN_CONTEXT, &batch_msg, None)
            .unwrap();
        let manifest_2 = StoredCapabilityManifestV3 {
            version: V3_PROTOCOL_VERSION,
            audience: "relay.example".into(),
            account_id,
            cert_seq: 2,
            manifest_seq: 2,
            generation: 1,
            issued_at: rot_now,
            expires_at: rot_now + DEFAULT_CERT_TTL_MS,
            spk_id: spk_id_val,
            signature: op_sk_2
                .sign_with_randomizer(b"handshake.v3/manifest", b"m2", None)
                .unwrap(),
            manifest_blob: Bytes::from_static(b"m2"),
        };

        assert!(matches!(store
                .publish_v3(
                    PublishV3Record {
                        mutation:crate::testing::test_mutation(1,1,1),
                        cert: cert_2.clone(),
                        manifest: manifest_2,
                        spk_update: SpkPublishV3::KeepAndResign {
                            spk_sig: spk_sig_2,
                            batch_resignatures: vec![OpkBatchResignV3 {
                                generation: 1,
                                leaf_count: tree.leaf_count(),
                                batch_id: 1,
                                merkle_root: tree.root(),
                                batch_sig: batch_sig_2,
                            }],
                        },
                        compromise_revoke: false,
                        notify_key: [0x22; 32].into(),
                        timestamp: rot_now,
                    },
                    rot_now,
                )
                .await
                .unwrap(), PublishV3Status::Stored(receipt) if receipt.notify_key_gen == 2 && receipt.cert_digest.as_ref() == cert_2.cert_digest()));

        // Claim the remaining 5 leaves under cert_2 and verify EVERY leaf cryptographically under op_pk_2!
        for _ in 0..5 {
            let bundle = store
                .claim_bundle_v3(&account_id, None, rot_now)
                .await
                .unwrap()
                .unwrap();
            let claimed_cert = bundle.cert.as_ref().unwrap();
            claimed_cert
                .verify_live(
                    &account_id,
                    Some(&root_sk.public_key()),
                    None,
                    rot_now,
                    300_000,
                )
                .unwrap();
            let op_pk = claimed_cert.op_public_key();
            op_pk
                .verify(
                    pq_identity::SPK_SIGN_CONTEXT,
                    &spk_msg,
                    bundle.spk.spk_sig.as_slice(),
                )
                .expect("re-signed SPK verifies under op_pk_2");
            let opk = bundle.opk.unwrap();
            verify_opk_batch_claim(
                &op_pk,
                &account_id,
                bundle.manifest.generation,
                opk.batch_id,
                &opk.opk_ek,
                Some(&opk.opk_id),
                &opk.merkle_proof,
                opk.batch_sig.as_slice(),
            )
            .expect("re-signed OPK batch + RFC 9162 proof verifies under op_pk_2");
        }
        assert_eq!(
            store
                .handshake_snapshot_v3(&account_id, rot_now)
                .await
                .unwrap()
                .live_batch_count,
            0
        );
    });
}

#[test]
fn recipient_message_count_quota_bounds_empty_and_revoked_peer_rows() {
    futures::executor::block_on(async {
        let store =
            MemoryStore::with_mailbox_quotas(10, 1024, 4096, 10).with_max_recipient_messages(3);
        let bob_root = test_root_pk(0x91);
        let bob = bob_root.account_id();
        let now = BASE_NOW_MS;
        register_account(&store, bob_root, now).await;

        let tok_a = hash_write_token(&[0xA1; 32]);
        let tok_b = hash_write_token(&[0xB1; 32]);
        register_grant(&store, bob, [1; 32], tok_a, 1, true, now).await;
        for _ in 0..3 {
            store
                .push_v3(&bob, &tok_a, Bytes::new(), Bytes::new(), None, None, now)
                .await
                .unwrap();
        }
        // Revoke peer A (freeing its authorization slot while leaving 3 rows queued).
        store
            .revoke_write_token_v3(
                RevokeWriteTokenV3Record {
                    recipient: bob,
                    peer_slot_id: [1; 32],
                    token_hash: None,
                    min_grant_version: 1,
                    target_through_version: None,
                },
                now,
            )
            .await
            .unwrap();
        register_grant(&store, bob, [2; 32], tok_b, 1, true, now).await;
        // Peer B cannot exceed recipient-wide row cap even with zero-byte payloads.
        assert_eq!(
            store
                .push_v3(&bob, &tok_b, Bytes::new(), Bytes::new(), None, None, now)
                .await
                .unwrap_err()
                .kind(),
            ErrorKind::MailboxFull
        );
        // ACKing 1 row reclaims recipient-wide row quota.
        assert_eq!(store.ack_messages_v3(&bob, 1).await.unwrap(), 1);
        assert_eq!(
            store
                .push_v3(&bob, &tok_b, Bytes::new(), Bytes::new(), None, None, now)
                .await
                .unwrap(),
            4
        );
    });
}

#[test]
fn dedup_expiry_handles_non_monotonic_timestamps_and_reused_client_ids() {
    futures::executor::block_on(async {
        let store = MemoryStore::with_dedup_limits(10, 4);
        let bob_root = test_root_pk(0x92);
        let bob = bob_root.account_id();
        let now = BASE_NOW_MS;
        register_account(&store, bob_root, now).await;

        let tok = hash_write_token(&[0xC1; 32]);
        register_grant(&store, bob, [1; 32], tok, 1, true, now).await;

        let cid_a = [0x0A; 16];
        let cid_b = [0x0B; 16];
        // Insert A at t = now + 105 (expires at now + 115), then B at t = now + 100 (expires at now + 110).
        let seq_a = store
            .push_v3(
                &bob,
                &tok,
                Bytes::from_static(b"h"),
                Bytes::from_static(b"a"),
                None,
                Some(cid_a),
                now + 105,
            )
            .await
            .unwrap();
        let seq_b = store
            .push_v3(
                &bob,
                &tok,
                Bytes::from_static(b"h"),
                Bytes::from_static(b"b"),
                None,
                Some(cid_b),
                now + 100,
            )
            .await
            .unwrap();
        assert_eq!((seq_a, seq_b), (1, 2));

        // At t = now + 110, A is still valid while B has expired and must allocate a fresh sequence.
        assert_eq!(
            store
                .push_v3(
                    &bob,
                    &tok,
                    Bytes::from_static(b"h"),
                    Bytes::from_static(b"a"),
                    None,
                    Some(cid_a),
                    now + 110,
                )
                .await
                .unwrap(),
            1
        );
        let seq_b2 = store
            .push_v3(
                &bob,
                &tok,
                Bytes::from_static(b"h"),
                Bytes::from_static(b"b2"),
                None,
                Some(cid_b),
                now + 110,
            )
            .await
            .unwrap();
        assert_eq!(seq_b2, 3);
        // At t = now + 115, A expires while reused `cid_b` (expires now + 120) stays deduplicated.
        assert_eq!(
            store
                .push_v3(
                    &bob,
                    &tok,
                    Bytes::from_static(b"h"),
                    Bytes::from_static(b"b2"),
                    None,
                    Some(cid_b),
                    now + 115,
                )
                .await
                .unwrap(),
            3
        );
    });
}

#[test]
fn ack_initial_is_order_independent_at_ttl_boundary_and_evicted_tombstones_fail_closed() {
    futures::executor::block_on(async {
        // 1. Order-independence of ACK vs list at TTL-1, TTL, and TTL+1.
        for (delta, expect_deleted) in [
            (INBOX_TTL_MS - 1, 1usize),
            (INBOX_TTL_MS, 0usize),
            (INBOX_TTL_MS + 1, 0usize),
        ] {
            let store_ack_first = MemoryStore::default();
            let store_list_first = MemoryStore::default();
            let bob_root = test_root_pk(0x93);
            let bob = bob_root.account_id();
            let alice = test_root_pk(0x94).account_id();
            let now = BASE_NOW_MS;
            register_account(&store_ack_first, bob_root, now).await;
            register_account(&store_list_first, bob_root, now).await;
            let spk_id = spk_id(&[0x44u8; ML_KEM_1024_EK_LENGTH]).unwrap();

            let msg = crate::testing::test_initial_message(alice, bob, spk_id, 0x11, 64);
            let InitialDispositionV3::Added { id: id_a, .. } = store_ack_first
                .store_initial_v3(msg.clone(), 10, now)
                .await
                .unwrap()
            else {
                panic!("expected added");
            };
            let InitialDispositionV3::Added { id: id_b, .. } = store_list_first
                .store_initial_v3(msg, 10, now)
                .await
                .unwrap()
            else {
                panic!("expected added");
            };

            let _ = store_list_first
                .list_initial_messages_v3(&bob, 0, MAX_LIST_INITIAL_BYTES, now + delta)
                .await
                .unwrap();
            let del_ack_first = store_ack_first
                .ack_initial_messages_v3(&bob, &[id_a], now + delta)
                .await
                .unwrap();
            let del_list_first = store_list_first
                .ack_initial_messages_v3(&bob, &[id_b], now + delta)
                .await
                .unwrap();
            assert_eq!(del_ack_first, expect_deleted, "delta={delta}");
            assert_eq!(del_list_first, expect_deleted, "delta={delta}");
        }

        // 2. Evicted unexpired ACK tombstone fails closed even while SPK remains active, without
        //    blocking unrelated senders/handshakes.
        let store = MemoryStore::default().with_acked_initial_cap(3);
        let bob_root = test_root_pk(0x95);
        let bob = bob_root.account_id();
        let alice = test_root_pk(0x96).account_id();
        let now = BASE_NOW_MS;
        register_account(&store, bob_root, now).await;
        let spk_id = spk_id(&[0x44u8; ML_KEM_1024_EK_LENGTH]).unwrap();

        let mut msgs = Vec::new();
        for tag in 0..4u8 {
            let msg = crate::testing::test_initial_message(alice, bob, spk_id, 0x20 + tag, 64);
            let InitialDispositionV3::Added { id, .. } = store
                .store_initial_v3(msg.clone(), 10, now + u64::from(tag))
                .await
                .unwrap()
            else {
                panic!("expected added");
            };
            assert_eq!(
                store
                    .ack_initial_messages_v3(&bob, &[id], now + 100 + u64::from(tag))
                    .await
                    .unwrap(),
                1
            );
            msgs.push(msg);
        }
        // Oldest ACKed initial (`msgs[0]`) was evicted from the 3-entry cap; retrying it while
        // `spk_id` is STILL active MUST NOT create a duplicate inbox ID (returns `InboxFull`).
        assert_eq!(
            store
                .store_initial_v3(msgs[0].clone(), 10, now + 200)
                .await
                .unwrap(),
            InitialDispositionV3::InboxFull
        );
        // Mutating payload of the evicted handshake also fails closed (`InboxFull`).
        let mut mutated = msgs[0].clone();
        mutated.first_content = Bytes::from(vec![0xEE; 64]);
        assert_eq!(
            store
                .store_initial_v3(mutated, 10, now + 201)
                .await
                .unwrap(),
            InitialDispositionV3::InboxFull
        );
        // An unrelated fresh initial from Alice is NOT globally blocked.
        let fresh = crate::testing::test_initial_message(alice, bob, spk_id, 0x99, 64);
        assert!(matches!(
            store.store_initial_v3(fresh, 10, now + 202).await.unwrap(),
            InitialDispositionV3::Added { .. }
        ));

        // 3. Independently expiring time buckets drop old evictions on schedule even while
        //    a newer bucket receives fresh evictions, and explicit saturation backpressure
        //    clears once the saturated bucket expires.
        let sat_store = MemoryStore::default()
            .with_acked_initial_cap(1)
            .with_evicted_bucket_saturation_cap(2);
        let carol_root = test_root_pk(0x9A);
        let carol = carol_root.account_id();
        register_account(&sat_store, carol_root, now).await;
        // Bucket 1: 4 ACKs -> 3 evictions (cap 1): first 2 fill bucket (insertions=2),
        // 3rd sets `saturated = true`.
        for tag in 0..4u8 {
            let m = crate::testing::test_initial_message(alice, carol, spk_id, 0x40 + tag, 64);
            let InitialDispositionV3::Added { id, .. } = sat_store
                .store_initial_v3(m, 10, now + u64::from(tag))
                .await
                .unwrap()
            else {
                panic!("expected added");
            };
            assert_eq!(
                sat_store
                    .ack_initial_messages_v3(&carol, &[id], now + 10 + u64::from(tag))
                    .await
                    .unwrap(),
                1
            );
        }
        // While saturated bucket is unexpired, even fresh handshakes receive deterministic
        // `InboxFull` backpressure.
        let blocked_fresh = crate::testing::test_initial_message(alice, carol, spk_id, 0xA0, 64);
        assert_eq!(
            sat_store
                .store_initial_v3(blocked_fresh.clone(), 10, now + 100)
                .await
                .unwrap(),
            InitialDispositionV3::InboxFull
        );
        // Once past the first bucket's expiry (ACKED_INITIAL_TOMBSTONE_TTL_MS), the saturated
        // bucket is pruned completely and fresh handshakes succeed again.
        let after_expiry = now + 20 + crate::ACKED_INITIAL_TOMBSTONE_TTL_MS;
        assert!(matches!(
            sat_store
                .store_initial_v3(blocked_fresh, 10, after_expiry)
                .await
                .unwrap(),
            InitialDispositionV3::Added { .. }
        ));

        // Verify two separate buckets: an older bucket expires cleanly while a newer bucket
        // (10 days later) still rejects its own evicted tombstone.
        let rot_store = MemoryStore::default().with_acked_initial_cap(1);
        let dave_root = test_root_pk(0x9B);
        let dave = dave_root.account_id();
        register_account(&rot_store, dave_root, now).await;
        let old_msg = crate::testing::test_initial_message(alice, dave, spk_id, 0xB0, 64);
        let InitialDispositionV3::Added { id: old_id, .. } = rot_store
            .store_initial_v3(old_msg.clone(), 10, now)
            .await
            .unwrap()
        else {
            panic!("expected added");
        };
        rot_store
            .ack_initial_messages_v3(&dave, &[old_id], now + 10)
            .await
            .unwrap();
        let day10 = now + 10 * 86_400_000;
        let mid_msg = crate::testing::test_initial_message(alice, dave, spk_id, 0xB1, 64);
        let InitialDispositionV3::Added { id: mid_id, .. } = rot_store
            .store_initial_v3(mid_msg.clone(), 10, day10)
            .await
            .unwrap()
        else {
            panic!("expected added");
        };
        // ACKing `mid_msg` evicts `old_msg` into the day-0 bucket.
        rot_store
            .ack_initial_messages_v3(&dave, &[mid_id], day10 + 10)
            .await
            .unwrap();
        let new_msg = crate::testing::test_initial_message(alice, dave, spk_id, 0xB2, 64);
        let InitialDispositionV3::Added { id: new_id, .. } = rot_store
            .store_initial_v3(new_msg, 10, day10 + 20)
            .await
            .unwrap()
        else {
            panic!("expected added");
        };
        // ACKing `new_msg` evicts `mid_msg` into the day-10 bucket.
        rot_store
            .ack_initial_messages_v3(&dave, &[new_id], day10 + 30)
            .await
            .unwrap();
        // At `now + 10 + ACKED_INITIAL_TOMBSTONE_TTL_MS`, the day-0 bucket has expired while
        // the day-10 bucket is still live: `mid_msg` is still blocked, while `old_msg`'s bucket
        // has been dropped so `old_msg` is no longer in the ring.
        let t_bucket0_expired = now + 10 + crate::ACKED_INITIAL_TOMBSTONE_TTL_MS;
        assert_eq!(
            rot_store
                .store_initial_v3(mid_msg, 10, t_bucket0_expired)
                .await
                .unwrap(),
            InitialDispositionV3::InboxFull
        );
        assert!(matches!(
            rot_store
                .store_initial_v3(old_msg, 10, t_bucket0_expired)
                .await
                .unwrap(),
            InitialDispositionV3::Added { .. }
        ));
    });
}

#[test]
fn pagination_impossible_budget_rejected_before_ack_and_header_limit_enforced() {
    futures::executor::block_on(async {
        let store = MemoryStore::default();
        let bob_root = test_root_pk(0x97);
        let bob = bob_root.account_id();
        let alice = test_root_pk(0x98).account_id();
        let now = BASE_NOW_MS;
        register_account(&store, bob_root, now).await;

        let tok = hash_write_token(&[0xD1; 32]);
        register_grant(&store, bob, [1; 32], tok, 1, true, now).await;
        assert_eq!(
            store
                .push_v3(
                    &bob,
                    &tok,
                    Bytes::from_static(b"hdr"),
                    Bytes::from_static(b"body"),
                    None,
                    None,
                    now,
                )
                .await
                .unwrap(),
            1
        );
        // Impossible budget (`max_size = 1 < MIN_FETCH_BYTES`) fails BEFORE piggybacked ACK runs.
        assert_eq!(
            store
                .fetch_signed_v3(&bob, 0, 10, 1, 1)
                .await
                .unwrap_err()
                .kind(),
            ErrorKind::InvalidArgument
        );
        // Message 1 is STILL present (piggybacked ACK did not run).
        let page = store.fetch_signed_v3(&bob, 0, 10, 1024, 0).await.unwrap();
        assert_eq!(page.messages.len(), 1);
        // Small valid budget (`max_size = 2`) smaller than message payload returns empty + has_more.
        let small = store.fetch_signed_v3(&bob, 0, 10, 2, 0).await.unwrap();
        assert!(small.messages.is_empty());
        assert!(small.has_more);

        // `list_initial_messages_v3` rejects budgets < MIN_LIST_INITIAL_BYTES (6) and accepts 6.
        assert_eq!(
            store
                .list_initial_messages_v3(&bob, 0, crate::MIN_LIST_INITIAL_BYTES - 1, now)
                .await
                .unwrap_err()
                .kind(),
            ErrorKind::InvalidArgument
        );
        let spk_id = spk_id(&[0x44u8; ML_KEM_1024_EK_LENGTH]).unwrap();
        let big_valid = crate::testing::test_initial_message(alice, bob, spk_id, 0x50, 20_000);
        assert!(big_valid.body_encoded_len() <= MAX_INITIAL_MESSAGE_SIZE);
        assert!(matches!(
            store.store_initial_v3(big_valid, 10, now).await.unwrap(),
            InitialDispositionV3::Added { .. }
        ));
        let min_page = store
            .list_initial_messages_v3(&bob, 0, crate::MIN_LIST_INITIAL_BYTES, now)
            .await
            .unwrap();
        assert!(min_page.messages.is_empty());
        assert!(min_page.has_more);
        assert!(min_page.required_bytes > crate::MIN_LIST_INITIAL_BYTES as u32);

        // Storage rejects initial messages whose first_header exceeds 8 KiB even if total <= 24 KiB.
        let mut big_hdr = crate::testing::test_initial_message(alice, bob, spk_id, 0x51, 32);
        big_hdr.first_header = Bytes::from(vec![0x77; crate::MAX_HEADER_SIZE + 1]);
        assert!(big_hdr.body_encoded_len() < MAX_INITIAL_MESSAGE_SIZE);
        assert_eq!(
            store
                .store_initial_v3(big_hdr, 10, now)
                .await
                .unwrap_err()
                .kind(),
            ErrorKind::InvalidArgument
        );

        // Storage rejects initial messages with empty first_header or empty first_content so
        // accepted initials always pass the Connect list-response validator.
        let mut empty_hdr = crate::testing::test_initial_message(alice, bob, spk_id, 0x52, 32);
        empty_hdr.first_header = Bytes::new();
        assert_eq!(
            store
                .store_initial_v3(empty_hdr, 10, now)
                .await
                .unwrap_err()
                .kind(),
            ErrorKind::InvalidArgument
        );
        let mut empty_body = crate::testing::test_initial_message(alice, bob, spk_id, 0x53, 32);
        empty_body.first_content = Bytes::new();
        assert_eq!(
            store
                .store_initial_v3(empty_body, 10, now)
                .await
                .unwrap_err()
                .kind(),
            ErrorKind::InvalidArgument
        );

        // Storage push_v3 rejects headers exceeding 8 KiB even when combined <= 64 KiB.
        assert_eq!(
            store
                .push_v3(
                    &bob,
                    &tok,
                    Bytes::from(vec![0xAA; crate::MAX_HEADER_SIZE + 1]),
                    Bytes::from_static(b"body"),
                    None,
                    None,
                    now,
                )
                .await
                .unwrap_err()
                .kind(),
            ErrorKind::InvalidArgument
        );

        // EvictedTombstoneBucket persistence round-trips cleanly and rejects corrupt lengths.
        let mut bucket = crate::rules::EvictedTombstoneBucket::new(
            crate::rules::EvictedTombstoneBucket::bucket_id_for_expiry(now + 1000),
            now + 1000,
        );
        bucket.insert(&alice, &[0x42; 32], now + 1000, 4096);
        let encoded = bucket.bits_to_bytes();
        let restored = crate::rules::EvictedTombstoneBucket::from_persisted(
            bucket.bucket_id(),
            bucket.max_expires_at_ms(),
            bucket.insertions(),
            bucket.is_saturated(),
            &encoded,
        )
        .unwrap();
        assert_eq!(restored, bucket);
        assert!(restored.might_contain(&alice, &[0x42; 32]));
        assert_eq!(
            crate::rules::EvictedTombstoneBucket::from_persisted(
                bucket.bucket_id(),
                bucket.max_expires_at_ms(),
                bucket.insertions(),
                bucket.is_saturated(),
                &encoded[..16],
            )
            .unwrap_err()
            .kind(),
            ErrorKind::Corrupt
        );

        // Bounded `MemoryStore::Debug` reports counts without dumping queued message contents.
        let dbg = format!("{store:?}");
        assert!(dbg.contains("MemoryStore"), "{dbg}");
        assert!(dbg.contains("accounts: 1"), "{dbg}");
        assert!(!dbg.contains("body"), "{dbg}");
    });
}

#[test]
fn list_initial_messages_respects_1_mib_hard_ceiling() {
    futures::executor::block_on(async {
        let store = MemoryStore::default();
        let bob_root = test_root_pk(0x77);
        let bob = bob_root.account_id();
        let alice = test_root_pk(0x78).account_id();
        let now = BASE_NOW_MS;
        register_account(&store, bob_root, now).await;

        let spk_ek = Bytes::from(vec![0x44u8; ML_KEM_1024_EK_LENGTH]);
        let spk_id_val = spk_id(&spk_ek).unwrap();

        // Insert 70 initial messages of exactly 16 KiB each (= 1,120 KiB > 1 MiB).
        for i in 0u8..70 {
            let mut ct_spk = vec![i; crate::ML_KEM_1024_CT_LENGTH];
            ct_spk[0] = i;
            let ct_spk = Bytes::from(ct_spk);
            let hid = crate::compute_handshake_id(&ct_spk, None).unwrap();
            let mut msg = crate::StoredInitialMessageV3 {
                id: 0,
                enqueued_at: 0,
                version: V3_PROTOCOL_VERSION,
                sender_account_id: alice,
                recipient_account_id: bob,
                handshake_id: hid,
                manifest_digest: [0x11; 64],
                spk_id: spk_id_val,
                ct_spk,
                opk_id: None,
                ct_opk: None,
                ek_a1: Bytes::from(vec![0x22; ML_KEM_1024_EK_LENGTH]),
                first_header: Bytes::from(vec![0x33; 64]),
                first_content: Bytes::from(vec![0x44; 1024]),
                byte_len: 0,
            };
            // Pad entries so the first 64 entries plus the single 2-byte `has_more` field hit
            // `MAX_LIST_INITIAL_BYTES` (1 MiB) on the nose (`63 * 16_384 + 16_382 + 2 = 1_048_576`).
            let target_len = if i == 63 { 16 * 1024 - 2 } else { 16 * 1024 };
            let padding = target_len - msg.listed_len(u64::from(i) + 1, now) as usize;
            msg.first_content = Bytes::from(vec![0x44; 1024 + padding]);
            assert_eq!(msg.listed_len(u64::from(i) + 1, now) as usize, target_len);
            assert!(matches!(
                store.store_initial_v3(msg, 100, now).await.unwrap(),
                InitialDispositionV3::Added { .. }
            ));
        }

        // Requesting 1 byte short of 1 MiB MUST return only 63 entries (exact boundary proof).
        let short_page = store
            .list_initial_messages_v3(&bob, 0, MAX_LIST_INITIAL_BYTES - 1, now)
            .await
            .unwrap();
        assert_eq!(short_page.messages.len(), 63);
        assert!(short_page.has_more);

        // Requesting 10 MiB MUST still cap at MAX_LIST_INITIAL_BYTES (1 MiB = 64 entries + 2 B).
        let page1 = store
            .list_initial_messages_v3(&bob, 0, 10 * MAX_LIST_INITIAL_BYTES, now)
            .await
            .unwrap();
        assert_eq!(page1.messages.len(), 64);
        assert!(page1.has_more);
        let total_bytes: usize = page1.messages.iter().map(|m| m.byte_len as usize).sum();
        assert_eq!(total_bytes + 2, MAX_LIST_INITIAL_BYTES);
        for m in &page1.messages {
            m.validate_committed().unwrap();
        }

        // Verify ONLY the first 64 rows were marked `listed = true`; rows 65..=70 stay `listed = false`!
        {
            let inner = store.inner.lock();
            let inbox = &inner.inboxes[&bob];
            assert!(inbox.initial_messages[..64].iter().all(|e| e.listed));
            assert!(inbox.initial_messages[64..].iter().all(|e| !e.listed));
        }

        let last_id = page1.messages.last().unwrap().id;
        let page2 = store
            .list_initial_messages_v3(&bob, last_id, MAX_LIST_INITIAL_BYTES, now)
            .await
            .unwrap();
        assert_eq!(page2.messages.len(), 6);
        assert!(!page2.has_more);
    });
}

#[test]
fn revocation_tombstone_expiry_repinning_and_delayed_eviction() {
    futures::executor::block_on(async {
        let store = MemoryStore::default();
        let bob_root = test_root_pk(0x88);
        let bob = bob_root.account_id();
        let now = BASE_NOW_MS;
        register_account(&store, bob_root, now).await;

        // 1. Delayed lower-version `pin_active: true` grant against a full 4-token slot with a
        //    newer pinned token is immediately evicted -> returns `StaleVersion`.
        let full_slot = [0x52; 32];
        register_grant(
            &store,
            bob,
            full_slot,
            hash_write_token(&[0xD0; 32]),
            10,
            true,
            now,
        )
        .await;
        register_grant(
            &store,
            bob,
            full_slot,
            hash_write_token(&[0xD6; 32]),
            6,
            false,
            now,
        )
        .await;
        register_grant(
            &store,
            bob,
            full_slot,
            hash_write_token(&[0xD7; 32]),
            7,
            false,
            now,
        )
        .await;
        register_grant(
            &store,
            bob,
            full_slot,
            hash_write_token(&[0xD8; 32]),
            8,
            false,
            now,
        )
        .await;
        assert_eq!(
            store
                .register_write_token_v3(
                    RegisterWriteTokenV3Record {
                        recipient: bob,
                        peer_slot_id: full_slot,
                        token_hash: hash_write_token(&[0xD5; 32]),
                        grant_version: 5,
                        pin_active: true,
                        timestamp: now,
                    },
                    now,
                )
                .await
                .unwrap_err()
                .kind(),
            ErrorKind::StaleVersion
        );

        // 2. Re-pinning an existing active token at a higher version advances its stored
        //    `grant_version` so a delayed lower-version revoke cannot delete it.
        let slot_r7 = [0x77; 32];
        let tok_r7 = hash_write_token(&[0x78; 32]);
        register_grant(&store, bob, slot_r7, tok_r7, 1, true, now).await;
        register_grant(&store, bob, slot_r7, tok_r7, 3, true, now).await;
        assert_eq!(
            store
                .revoke_write_token_v3(
                    RevokeWriteTokenV3Record {
                        target_through_version: None,
                        recipient: bob,
                        peer_slot_id: slot_r7,
                        token_hash: None,
                        min_grant_version: 2,
                    },
                    now,
                )
                .await
                .unwrap(),
            0
        );
        assert!(
            store
                .push_v3(&bob, &tok_r7, Bytes::new(), Bytes::new(), None, None, now)
                .await
                .is_ok()
        );

        // 3. Empty revoked peer_grant tombstone blocks grant_version <= floor while unexpired
        //    (<= 11 min), and is pruned once `now_ms > revoked_at + REVOCATION_TOMBSTONE_TTL_MS`.
        let slot_rev = [0x91; 32];
        let tok_rev = hash_write_token(&[0x92; 32]);
        register_grant(&store, bob, slot_rev, tok_rev, 5, true, now).await;
        assert_eq!(
            store
                .revoke_write_token_v3(
                    RevokeWriteTokenV3Record {
                        target_through_version: None,
                        recipient: bob,
                        peer_slot_id: slot_rev,
                        token_hash: None,
                        min_grant_version: 5,
                    },
                    now,
                )
                .await
                .unwrap(),
            1
        );
        // At exactly `now + REVOCATION_TOMBSTONE_TTL_MS`, tombstone is still enforced (`StaleVersion`).
        let at_edge = now + crate::REVOCATION_TOMBSTONE_TTL_MS;
        assert_eq!(
            store
                .register_write_token_v3(
                    RegisterWriteTokenV3Record {
                        recipient: bob,
                        peer_slot_id: slot_rev,
                        token_hash: hash_write_token(&[0x93; 32]),
                        grant_version: 5,
                        pin_active: true,
                        timestamp: at_edge,
                    },
                    at_edge,
                )
                .await
                .unwrap_err()
                .kind(),
            ErrorKind::StaleVersion
        );
        // The durable floor still applies after empty grant metadata can be pruned.
        let past_edge = at_edge + 1;
        let mut retry = RegisterWriteTokenV3Record {
            recipient: bob,
            peer_slot_id: slot_rev,
            token_hash: hash_write_token(&[0x93; 32]),
            grant_version: 1,
            pin_active: true,
            timestamp: past_edge,
        };
        assert_eq!(
            store
                .register_write_token_v3(retry.clone(), past_edge)
                .await
                .unwrap_err()
                .kind(),
            ErrorKind::StaleVersion
        );
        retry.grant_version = 6;
        store
            .register_write_token_v3(retry, past_edge)
            .await
            .unwrap();
    });
}

#[test]
fn attachment_store_impl_available() {
    futures::executor::block_on(async {
        let store = MemoryStore::default();
        assert_eq!(store.attachment(&[0; 16]).await.unwrap(), None);
        assert_eq!(
            store
                .refill_prekeys_v3(
                    RefillPrekeysV3Record {
                        mutation: crate::testing::test_mutation(0, 0, 0),
                        cert_seq: 1,
                        account_id: pq_identity::AccountId::from_bytes([0; 32]),
                        batch: OpkBatchInputV3 {
                            batch_id: 1,
                            generation: 1,
                            merkle_root: [0; 64],
                            batch_sig: pq_identity::OpSignature::from_slice(
                                &vec![0u8; pq_identity::OP_SIGNATURE_LENGTH],
                            )
                            .unwrap(),
                            leaves: vec![],
                        },
                        max_live_opks: 10,
                        timestamp: BASE_NOW_MS,
                    },
                    BASE_NOW_MS,
                )
                .await
                .unwrap(),
            RefillV3Status::NotFound
        );
    });
}
