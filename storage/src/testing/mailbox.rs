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
}
