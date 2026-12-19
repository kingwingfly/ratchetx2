//! Conformance suite for [`LocalMailboxStoreV3`].

use bytes::Bytes;

use crate::{
    ErrorKind, LocalHandshakeStoreV3, LocalMailboxStoreV3, MAX_CLOCK_SKEW_MS,
    MAX_INITIAL_MESSAGE_SIZE, MailboxPageV3, PublishV3Status, RegisterWriteTokenV3Record,
    RevokeWriteTokenV3Record, StoredMessageV3, hash_write_token,
};

use super::{BASE_NOW_MS, test_initial_publish, test_root_pk};

/// Conformance suite for [`LocalMailboxStoreV3`] at [`BASE_NOW_MS`].
pub async fn mailbox_store_v3<S: LocalHandshakeStoreV3 + LocalMailboxStoreV3>(store: &S) {
    mailbox_store_v3_at(store, BASE_NOW_MS).await;
}

/// Conformance suite for [`LocalMailboxStoreV3`] using an explicit wall-clock `now_ms`.
pub async fn mailbox_store_v3_at<S: LocalHandshakeStoreV3 + LocalMailboxStoreV3>(
    store: &S,
    now_ms: u64,
) {
    let bob_root = test_root_pk(0x22);
    let bob = bob_root.account_id();
    let peer_a = [0xA0; 32];
    let peer_b = [0xB0; 32];
    let tok_a1 = hash_write_token(&[0xA1; 32]);
    let tok_a2 = hash_write_token(&[0xA2; 32]);
    let tok_a3 = hash_write_token(&[0xA3; 32]);
    let tok_a4 = hash_write_token(&[0xA4; 32]);
    let tok_a5 = hash_write_token(&[0xA5; 32]);
    let tok_a9 = hash_write_token(&[0xA9; 32]);
    let tok_b1 = hash_write_token(&[0xB1; 32]);
    let cid1 = [0x42; 16];

    // 1. Unregistered recipient fails closed on grants, writes, and non-zero ACK without alloc.
    assert_eq!(
        store
            .register_write_token_v3(
                RegisterWriteTokenV3Record {
                    recipient: bob,
                    peer_slot_id: peer_a,
                    token_hash: tok_a1,
                    grant_version: 1,
                    pin_active: true,
                    timestamp: now_ms,
                },
                now_ms,
            )
            .await
            .unwrap_err()
            .kind(),
        ErrorKind::NotFound
    );
    assert_eq!(
        store
            .push_v3(
                &bob,
                &tok_a1,
                Bytes::from_static(b"h"),
                Bytes::from_static(b"c"),
                None,
                Some(cid1),
                now_ms,
            )
            .await
            .unwrap_err()
            .kind(),
        ErrorKind::WriteTokenRejected
    );
    assert_eq!(
        store.fetch_signed_v3(&bob, 0, 10, 1024, 0).await.unwrap(),
        MailboxPageV3::default()
    );
    assert_eq!(
        store.ack_messages_v3(&bob, 1).await.unwrap_err().kind(),
        ErrorKind::InvalidArgument
    );

    // Publish Bob's v3 identity cert & manifest.
    assert!(matches!(store
            .publish_v3(
                test_initial_publish(bob_root, now_ms, None, [0x77; 32]),
                now_ms
            )
            .await
            .unwrap(), PublishV3Status::Stored(receipt) if receipt.notify_key_gen == 1 && receipt.cert_digest.as_ref() == test_initial_publish(bob_root, now_ms, None, [0x77; 32])
                .cert
                .cert_digest()));

    // 1b. Zero and stale timestamps on register_write_token_v3 are rejected (`StaleTimestamp`).
    for bad_ts in [
        0,
        now_ms.saturating_sub(MAX_CLOCK_SKEW_MS + 1),
        now_ms.saturating_add(MAX_CLOCK_SKEW_MS + 1),
    ] {
        assert_eq!(
            store
                .register_write_token_v3(
                    RegisterWriteTokenV3Record {
                        recipient: bob,
                        peer_slot_id: peer_a,
                        token_hash: tok_a1,
                        grant_version: 1,
                        pin_active: true,
                        timestamp: bad_ts,
                    },
                    now_ms,
                )
                .await
                .unwrap_err()
                .kind(),
            ErrorKind::StaleTimestamp
        );
    }

    // 2. Grant registration invariants: pinned active preserved across 5th grant eviction,
    //    duplicate token never refreshes eviction priority, cross-peer token_hash rejected.
    store
        .register_write_token_v3(
            RegisterWriteTokenV3Record {
                recipient: bob,
                peer_slot_id: peer_a,
                token_hash: tok_a1,
                grant_version: 1,
                pin_active: true,
                timestamp: now_ms,
            },
            now_ms,
        )
        .await
        .unwrap();
    // Cross-peer token_hash collision -> InvalidArgument.
    assert_eq!(
        store
            .register_write_token_v3(
                RegisterWriteTokenV3Record {
                    recipient: bob,
                    peer_slot_id: peer_b,
                    token_hash: tok_a1,
                    grant_version: 1,
                    pin_active: true,
                    timestamp: now_ms,
                },
                now_ms,
            )
            .await
            .unwrap_err()
            .kind(),
        ErrorKind::InvalidArgument
    );
    for (tok, ver) in [(tok_a2, 2), (tok_a3, 3), (tok_a4, 4)] {
        store
            .register_write_token_v3(
                RegisterWriteTokenV3Record {
                    recipient: bob,
                    peer_slot_id: peer_a,
                    token_hash: tok,
                    grant_version: ver,
                    pin_active: false,
                    timestamp: now_ms,
                },
                now_ms,
            )
            .await
            .unwrap();
    }
    // Duplicate registration of tok_a2 with higher version must NOT refresh its eviction priority.
    store
        .register_write_token_v3(
            RegisterWriteTokenV3Record {
                recipient: bob,
                peer_slot_id: peer_a,
                token_hash: tok_a2,
                grant_version: 99,
                pin_active: false,
                timestamp: now_ms,
            },
            now_ms,
        )
        .await
        .unwrap();
    // 5th grant tok_a5 evicts tok_a2 (v=2), strictly preserving pinned tok_a1 (v=1).
    store
        .register_write_token_v3(
            RegisterWriteTokenV3Record {
                recipient: bob,
                peer_slot_id: peer_a,
                token_hash: tok_a5,
                grant_version: 5,
                pin_active: false,
                timestamp: now_ms,
            },
            now_ms,
        )
        .await
        .unwrap();
    assert_eq!(
        store
            .push_v3(
                &bob,
                &tok_a2,
                Bytes::new(),
                Bytes::new(),
                None,
                None,
                now_ms
            )
            .await
            .unwrap_err()
            .kind(),
        ErrorKind::WriteTokenRejected
    );

    // Oversized carried_initial (> 24 KiB) rejected with InvalidArgument.
    assert_eq!(
        store
            .push_v3(
                &bob,
                &tok_a1,
                Bytes::from_static(b"h"),
                Bytes::from_static(b"c"),
                Some(Bytes::from(vec![0xFF; MAX_INITIAL_MESSAGE_SIZE + 1])),
                None,
                now_ms,
            )
            .await
            .unwrap_err()
            .kind(),
        ErrorKind::InvalidArgument
    );

    // Pinned tok_a1 succeeds with carried_initial <= 24 KiB.
    let seq1 = store
        .push_v3(
            &bob,
            &tok_a1,
            Bytes::from_static(b"h1"),
            Bytes::from_static(b"c1"),
            Some(Bytes::from_static(b"initial-v3")),
            Some(cid1),
            now_ms,
        )
        .await
        .unwrap();
    assert_eq!(seq1, 1);

    // 3. Idempotent retry returns original sequence.
    assert_eq!(
        store
            .push_v3(
                &bob,
                &tok_a1,
                Bytes::from_static(b"h1"),
                Bytes::from_static(b"c1"),
                Some(Bytes::from_static(b"initial-v3")),
                Some(cid1),
                now_ms + 1_000,
            )
            .await
            .unwrap(),
        1
    );

    // 4. Unified monotonic sequence across multiple peers.
    store
        .register_write_token_v3(
            RegisterWriteTokenV3Record {
                recipient: bob,
                peer_slot_id: peer_b,
                token_hash: tok_b1,
                grant_version: 1,
                pin_active: true,
                timestamp: now_ms,
            },
            now_ms,
        )
        .await
        .unwrap();
    let seq2 = store
        .push_v3(
            &bob,
            &tok_b1,
            Bytes::from_static(b"h2"),
            Bytes::from_static(b"c2"),
            None,
            Some(cid1), // Same client_message_id under a DIFFERENT token_hash is independent.
            now_ms + 2_000,
        )
        .await
        .unwrap();
    assert_eq!(seq2, 2);

    // 5. FetchSigned pagination with has_more, 64-byte token_hash, and piggybacked prefix ACK.
    let page1 = store.fetch_signed_v3(&bob, 0, 1, 1024, 0).await.unwrap();
    assert!(page1.has_more);
    assert_eq!(
        page1.messages,
        vec![StoredMessageV3 {
            enqueued_at: now_ms,
            sequence: 1,
            token_hash: tok_a1,
            header: Bytes::from_static(b"h1"),
            content: Bytes::from_static(b"c1"),
            carried_initial: Some(Bytes::from_static(b"initial-v3")),
        }]
    );
    let page2 = store.fetch_signed_v3(&bob, 1, 10, 1024, 1).await.unwrap();
    assert!(!page2.has_more);
    assert_eq!(page2.messages.len(), 1);
    assert_eq!(page2.messages[0].sequence, 2);
    assert_eq!(page2.messages[0].token_hash, tok_b1);

    // Seq 1 deleted, yet retrying cid1 under still-valid tok_a1 returns seq 1 without duplicating.
    assert_eq!(
        store
            .push_v3(
                &bob,
                &tok_a1,
                Bytes::new(),
                Bytes::new(),
                None,
                Some(cid1),
                now_ms + 3_000,
            )
            .await
            .unwrap(),
        1
    );
    assert_eq!(
        store
            .fetch_signed_v3(&bob, 0, 10, 1024, 0)
            .await
            .unwrap()
            .messages
            .len(),
        1
    );

    // 6. AckMessages bounds: rejects 0, rejects > last_sequence, idempotent on <= last_sequence.
    assert_eq!(
        store.ack_messages_v3(&bob, 0).await.unwrap_err().kind(),
        ErrorKind::InvalidArgument
    );
    assert_eq!(
        store.ack_messages_v3(&bob, 3).await.unwrap_err().kind(),
        ErrorKind::InvalidArgument
    );
    assert_eq!(
        store
            .fetch_signed_v3(&bob, 0, 10, 1024, 3)
            .await
            .unwrap_err()
            .kind(),
        ErrorKind::InvalidArgument
    );
    assert_eq!(store.ack_messages_v3(&bob, 2).await.unwrap(), 1);
    assert_eq!(store.ack_messages_v3(&bob, 2).await.unwrap(), 0);
    assert!(
        store
            .fetch_signed_v3(&bob, 0, 10, 1024, 0)
            .await
            .unwrap()
            .messages
            .is_empty()
    );
    let seq3 = store
        .push_v3(
            &bob,
            &tok_b1,
            Bytes::from_static(b"h3"),
            Bytes::from_static(b"c3"),
            None,
            None,
            now_ms + 4_000,
        )
        .await
        .unwrap();
    assert_eq!(seq3, 3);

    // 7. Auth-before-dedup on revocation & monotonic version-floor enforcement.
    assert_eq!(
        store
            .revoke_write_token_v3(
                RevokeWriteTokenV3Record {
                    target_through_version: None,
                    recipient: bob,
                    peer_slot_id: peer_a,
                    token_hash: Some(tok_a1),
                    min_grant_version: 2,
                },
                now_ms + 5_000,
            )
            .await
            .unwrap(),
        1
    );
    // Retrying cid1 with REVOKED tok_a1 MUST return WriteTokenRejected (NOT Ok(1))!
    assert_eq!(
        store
            .push_v3(
                &bob,
                &tok_a1,
                Bytes::new(),
                Bytes::new(),
                None,
                Some(cid1),
                now_ms + 6_000,
            )
            .await
            .unwrap_err()
            .kind(),
        ErrorKind::WriteTokenRejected
    );
    // Targeted revoke of tok_a5 with min_grant_version = 10 also wipes tok_a3 and tok_a4 (3 total).
    assert_eq!(
        store
            .revoke_write_token_v3(
                RevokeWriteTokenV3Record {
                    target_through_version: None,
                    recipient: bob,
                    peer_slot_id: peer_a,
                    token_hash: Some(tok_a5),
                    min_grant_version: 10,
                },
                now_ms + 7_000,
            )
            .await
            .unwrap(),
        3
    );
    for revoked_tok in [tok_a3, tok_a4, tok_a5] {
        assert_eq!(
            store
                .push_v3(
                    &bob,
                    &revoked_tok,
                    Bytes::new(),
                    Bytes::new(),
                    None,
                    None,
                    now_ms + 8_000,
                )
                .await
                .unwrap_err()
                .kind(),
            ErrorKind::WriteTokenRejected
        );
    }
    // Grant <= min_grant_version (10) rejected with StaleVersion; grant 11 succeeds.
    assert_eq!(
        store
            .register_write_token_v3(
                RegisterWriteTokenV3Record {
                    recipient: bob,
                    peer_slot_id: peer_a,
                    token_hash: tok_a9,
                    grant_version: 10,
                    pin_active: true,
                    timestamp: now_ms + 9_000,
                },
                now_ms + 9_000,
            )
            .await
            .unwrap_err()
            .kind(),
        ErrorKind::StaleVersion
    );
    store
        .register_write_token_v3(
            RegisterWriteTokenV3Record {
                recipient: bob,
                peer_slot_id: peer_a,
                token_hash: tok_a9,
                grant_version: 11,
                pin_active: true,
                timestamp: now_ms + 9_000,
            },
            now_ms + 9_000,
        )
        .await
        .unwrap();
    // Delayed unconditional revoke at min_grant_version = 10 MUST NOT delete grant_version = 11.
    assert_eq!(
        store
            .revoke_write_token_v3(
                RevokeWriteTokenV3Record {
                    target_through_version: None,
                    recipient: bob,
                    peer_slot_id: peer_a,
                    token_hash: None,
                    min_grant_version: 10,
                },
                now_ms + 10_000,
            )
            .await
            .unwrap(),
        0
    );
    assert_eq!(
        store
            .push_v3(
                &bob,
                &tok_a9,
                Bytes::from_static(b"h4"),
                Bytes::from_static(b"c4"),
                None,
                None,
                now_ms + 11_000,
            )
            .await
            .unwrap(),
        4
    );
    assert_eq!(
        store
            .revoke_write_token_v3(
                RevokeWriteTokenV3Record {
                    target_through_version: None,
                    recipient: bob,
                    peer_slot_id: peer_a,
                    token_hash: None,
                    min_grant_version: 12,
                },
                now_ms + 12_000,
            )
            .await
            .unwrap(),
        1
    );
    assert_eq!(
        store
            .push_v3(
                &bob,
                &tok_a9,
                Bytes::new(),
                Bytes::new(),
                None,
                None,
                now_ms + 13_000,
            )
            .await
            .unwrap_err()
            .kind(),
        ErrorKind::WriteTokenRejected
    );

    // 7. Retrying an unversioned targeted revocation (`target_through_version == None`) must
    //    never capture and revoke a newer grant even when `target == slot_floor` or a later
    //    wildcard revocation compacted the hash-specific enforcement floor.
    let peer_c = [0xC0; 32];
    let tok_c1 = hash_write_token(&[0xC1; 32]);
    let ts_c = now_ms + 14_000;
    store
        .register_write_token_v3(
            RegisterWriteTokenV3Record {
                recipient: bob,
                peer_slot_id: peer_c,
                token_hash: tok_c1,
                grant_version: 5,
                pin_active: true,
                timestamp: ts_c,
            },
            ts_c,
        )
        .await
        .unwrap();
    assert_eq!(
        store
            .revoke_write_token_v3(
                RevokeWriteTokenV3Record {
                    recipient: bob,
                    peer_slot_id: peer_c,
                    token_hash: Some(tok_c1),
                    min_grant_version: 5,
                    target_through_version: None,
                },
                ts_c + 1,
            )
            .await
            .unwrap(),
        1
    );
    store
        .register_write_token_v3(
            RegisterWriteTokenV3Record {
                recipient: bob,
                peer_slot_id: peer_c,
                token_hash: tok_c1,
                grant_version: 6,
                pin_active: true,
                timestamp: ts_c + 2,
            },
            ts_c + 2,
        )
        .await
        .unwrap();
    // Retry original unversioned targeted revocation: must NOT revoke grant version 6.
    assert_eq!(
        store
            .revoke_write_token_v3(
                RevokeWriteTokenV3Record {
                    recipient: bob,
                    peer_slot_id: peer_c,
                    token_hash: Some(tok_c1),
                    min_grant_version: 5,
                    target_through_version: None,
                },
                ts_c + 3,
            )
            .await
            .unwrap(),
        0
    );
    assert!(
        store
            .push_v3(
                &bob,
                &tok_c1,
                Bytes::from_static(b"h5"),
                Bytes::from_static(b"c5"),
                None,
                None,
                ts_c + 4,
            )
            .await
            .is_ok()
    );

    // Wildcard-compaction variant: capture v5 with slot floor 3, then advance slot floor to 5
    // via wildcard revocation (compacting hash floor 5), register v6, and retry the original
    // unversioned targeted revocation (`min_grant_version = 3`): v6 MUST survive.
    let peer_d = [0xD0; 32];
    let tok_d1 = hash_write_token(&[0xD1; 32]);
    let ts_d = now_ms + 15_000;
    store
        .register_write_token_v3(
            RegisterWriteTokenV3Record {
                recipient: bob,
                peer_slot_id: peer_d,
                token_hash: tok_d1,
                grant_version: 5,
                pin_active: true,
                timestamp: ts_d,
            },
            ts_d,
        )
        .await
        .unwrap();
    assert_eq!(
        store
            .revoke_write_token_v3(
                RevokeWriteTokenV3Record {
                    recipient: bob,
                    peer_slot_id: peer_d,
                    token_hash: Some(tok_d1),
                    min_grant_version: 3,
                    target_through_version: None,
                },
                ts_d + 1,
            )
            .await
            .unwrap(),
        1
    );
    assert_eq!(
        store
            .revoke_write_token_v3(
                RevokeWriteTokenV3Record {
                    recipient: bob,
                    peer_slot_id: peer_d,
                    token_hash: None,
                    min_grant_version: 5,
                    target_through_version: None,
                },
                ts_d + 2,
            )
            .await
            .unwrap(),
        0
    );
    store
        .register_write_token_v3(
            RegisterWriteTokenV3Record {
                recipient: bob,
                peer_slot_id: peer_d,
                token_hash: tok_d1,
                grant_version: 6,
                pin_active: true,
                timestamp: ts_d + 3,
            },
            ts_d + 3,
        )
        .await
        .unwrap();
    assert_eq!(
        store
            .revoke_write_token_v3(
                RevokeWriteTokenV3Record {
                    recipient: bob,
                    peer_slot_id: peer_d,
                    token_hash: Some(tok_d1),
                    min_grant_version: 3,
                    target_through_version: None,
                },
                ts_d + 4,
            )
            .await
            .unwrap(),
        0
    );
    assert!(
        store
            .push_v3(
                &bob,
                &tok_d1,
                Bytes::from_static(b"h6"),
                Bytes::from_static(b"c6"),
                None,
                None,
                ts_d + 5,
            )
            .await
            .is_ok()
    );

    // 10c. Prior *versioned* revocation must NOT masquerade as an unversioned capture:
    //      versioned revoke through 5 with slot floor 3 -> register v6 -> first unversioned
    //      revoke with min_grant_version = 3 MUST revoke v6, and retrying that unversioned
    //      revoke after registering v7 MUST leave v7 active.
    let peer_e = [0xEE; 32];
    let tok_e1 = hash_write_token(&[0x5E; 32]);
    let ts_e = ts_d + 20;
    store
        .register_write_token_v3(
            RegisterWriteTokenV3Record {
                recipient: bob,
                peer_slot_id: peer_e,
                token_hash: tok_e1,
                grant_version: 5,
                pin_active: true,
                timestamp: ts_e,
            },
            ts_e,
        )
        .await
        .unwrap();
    assert_eq!(
        store
            .revoke_write_token_v3(
                RevokeWriteTokenV3Record {
                    recipient: bob,
                    peer_slot_id: peer_e,
                    token_hash: Some(tok_e1),
                    min_grant_version: 3,
                    target_through_version: Some(5),
                },
                ts_e + 1,
            )
            .await
            .unwrap(),
        1
    );
    store
        .register_write_token_v3(
            RegisterWriteTokenV3Record {
                recipient: bob,
                peer_slot_id: peer_e,
                token_hash: tok_e1,
                grant_version: 6,
                pin_active: true,
                timestamp: ts_e + 2,
            },
            ts_e + 2,
        )
        .await
        .unwrap();
    assert_eq!(
        store
            .revoke_write_token_v3(
                RevokeWriteTokenV3Record {
                    recipient: bob,
                    peer_slot_id: peer_e,
                    token_hash: Some(tok_e1),
                    min_grant_version: 3,
                    target_through_version: None,
                },
                ts_e + 3,
            )
            .await
            .unwrap(),
        1
    );
    assert_eq!(
        store
            .push_v3(
                &bob,
                &tok_e1,
                Bytes::from_static(b"h6-dead"),
                Bytes::from_static(b"c6-dead"),
                None,
                None,
                ts_e + 4,
            )
            .await
            .unwrap_err()
            .kind(),
        ErrorKind::WriteTokenRejected
    );
    store
        .register_write_token_v3(
            RegisterWriteTokenV3Record {
                recipient: bob,
                peer_slot_id: peer_e,
                token_hash: tok_e1,
                grant_version: 7,
                pin_active: true,
                timestamp: ts_e + 5,
            },
            ts_e + 5,
        )
        .await
        .unwrap();
    assert_eq!(
        store
            .revoke_write_token_v3(
                RevokeWriteTokenV3Record {
                    recipient: bob,
                    peer_slot_id: peer_e,
                    token_hash: Some(tok_e1),
                    min_grant_version: 3,
                    target_through_version: None,
                },
                ts_e + 6,
            )
            .await
            .unwrap(),
        0
    );
    assert!(
        store
            .push_v3(
                &bob,
                &tok_e1,
                Bytes::from_static(b"h7"),
                Bytes::from_static(b"c7"),
                None,
                None,
                ts_e + 7,
            )
            .await
            .is_ok()
    );

    // 13. Equal-version grant eviction strictly uses `(grant_version, insert_order)` regardless
    //     of non-monotonic timestamps (using positive relative offsets valid even at `now_ms == 1`):
    //     `ord_a` inserted first at `now_ms + 2`, `ord_b` inserted second at `now_ms + 1`, then
    //     a 5th higher-version grant MUST evict `ord_a` while keeping `ord_b` live, and an
    //     incoming equal-version grant at earlier timestamp `now_ms` MUST evict `ord_b` while
    //     keeping `ord_eq` live.
    let peer_ord = [0xC1; 32];
    let ord_pin = [0xD0; 64];
    let ord_a = [0xD1; 64];
    let ord_b = [0xD2; 64];
    let ord_hi = [0xD3; 64];
    let ord_5 = [0xD4; 64];
    let ord_eq = [0xD5; 64];
    for (token_hash, grant_version, pin_active, ts) in [
        (ord_pin, 1, true, now_ms + 1),
        (ord_a, 2, false, now_ms + 2),
        (ord_b, 2, false, now_ms + 1),
        (ord_hi, 4, false, now_ms + 3),
        (ord_5, 5, false, now_ms + 4),
    ] {
        store
            .register_write_token_v3(
                RegisterWriteTokenV3Record {
                    recipient: bob,
                    peer_slot_id: peer_ord,
                    token_hash,
                    grant_version,
                    pin_active,
                    timestamp: ts,
                },
                ts,
            )
            .await
            .unwrap();
    }
    // `ord_a` (inserted before `ord_b`) was evicted; `ord_b` survives and accepts pushes.
    assert_eq!(
        store
            .push_v3(
                &bob,
                &ord_a,
                Bytes::from_static(b"ha"),
                Bytes::from_static(b"ca"),
                None,
                None,
                now_ms + 5,
            )
            .await
            .unwrap_err()
            .kind(),
        ErrorKind::WriteTokenRejected
    );
    assert!(
        store
            .push_v3(
                &bob,
                &ord_b,
                Bytes::from_static(b"hb"),
                Bytes::from_static(b"cb"),
                None,
                None,
                now_ms + 5,
            )
            .await
            .is_ok()
    );
    // Incoming equal-version grant (`v=2`) at earlier positive timestamp `now_ms` has strictly
    // higher `insert_order` than `ord_b`, so it MUST evict `ord_b` and remain live.
    store
        .register_write_token_v3(
            RegisterWriteTokenV3Record {
                recipient: bob,
                peer_slot_id: peer_ord,
                token_hash: ord_eq,
                grant_version: 2,
                pin_active: false,
                timestamp: now_ms,
            },
            now_ms,
        )
        .await
        .unwrap();
    assert_eq!(
        store
            .push_v3(
                &bob,
                &ord_b,
                Bytes::from_static(b"hb-dead"),
                Bytes::from_static(b"cb-dead"),
                None,
                None,
                now_ms + 6,
            )
            .await
            .unwrap_err()
            .kind(),
        ErrorKind::WriteTokenRejected
    );
    assert!(
        store
            .push_v3(
                &bob,
                &ord_eq,
                Bytes::from_static(b"heq"),
                Bytes::from_static(b"ceq"),
                None,
                None,
                now_ms + 6,
            )
            .await
            .is_ok()
    );
}
