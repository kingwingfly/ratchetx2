//! Conformance suite for [`LocalHandshakeStoreV3`].

use bytes::Bytes;
use pq_identity::{DEFAULT_CERT_TTL_MS, MAX_CLOCK_SKEW_MS, MAX_OPK_BATCH_SIZE, MAX_SAFE_INTEGER};

use crate::{
    ErrorKind, INBOX_TTL_MS, InitialDispositionV3, LocalHandshakeStoreV3, MAX_INITIAL_MESSAGE_SIZE,
    MAX_LIST_INITIAL_BYTES, MAX_OPK_CLAIMS_PER_HOUR, OPK_CLAIM_BUDGET_WINDOW_MS, OpkBatchResignV3,
    PublishV3Record, PublishV3Status, RefillPrekeysV3Record, RefillV3Status,
    SUPERSEDED_CERT_RETENTION_MS, SpkPublishV3,
};

use super::{
    BASE_NOW_MS, test_cert, test_initial_message, test_initial_publish, test_manifest, test_op_sig,
    test_opk_batch, test_root_pk, test_spk,
};

/// Conformance suite for [`LocalHandshakeStoreV3`] at [`BASE_NOW_MS`].
pub async fn handshake_store_v3<S: LocalHandshakeStoreV3>(store: &S) {
    handshake_store_v3_at(store, BASE_NOW_MS).await;
}

/// Conformance suite for [`LocalHandshakeStoreV3`] using an explicit base clock `base_now_ms`.
///
/// `base_now_ms` must leave room for expired-certificate fixtures (`> DEFAULT_CERT_TTL_MS +
/// MAX_CLOCK_SKEW_MS + 1_000`).
pub async fn handshake_store_v3_at<S: LocalHandshakeStoreV3>(store: &S, base_now_ms: u64) {
    let min_base = DEFAULT_CERT_TTL_MS
        .checked_add(MAX_CLOCK_SKEW_MS)
        .and_then(|v| v.checked_add(1_000))
        .expect("base clock lower bound fits u64");
    assert!(
        base_now_ms > min_base,
        "base_now_ms ({base_now_ms}) must exceed {min_base} to avoid timestamp underflow"
    );

    let alice_root = test_root_pk(0x01);
    let bob_root = test_root_pk(0x02);
    let alice = alice_root.account_id();
    let bob = bob_root.account_id();

    let mut now = base_now_ms;

    // 1. Unknown account returns None / empty / 0 / NotFound without allocating.
    assert_eq!(store.get_identity_cert(&bob).await.unwrap(), None);
    assert_eq!(
        store.get_manifest_v3(&bob, None, None, now).await.unwrap(),
        None
    );
    assert_eq!(store.claim_bundle_v3(&bob, None, now).await.unwrap(), None);
    let empty_inbox = store
        .list_initial_messages_v3(&bob, 0, MAX_LIST_INITIAL_BYTES, now)
        .await
        .unwrap();
    assert!(empty_inbox.messages.is_empty() && !empty_inbox.has_more);
    assert_eq!(
        store
            .ack_initial_messages_v3(&bob, &[1], now)
            .await
            .unwrap(),
        0
    );
    assert_eq!(
        store
            .refill_prekeys_v3(
                RefillPrekeysV3Record {
                    mutation: crate::testing::test_mutation(0, 0, 0),
                    cert_seq: 1,
                    account_id: bob,
                    batch: test_opk_batch(1, 1, 2, 0x50, 0x60),
                    max_live_opks: 64,
                    timestamp: now,
                },
                now,
            )
            .await
            .unwrap(),
        RefillV3Status::NotFound
    );
    let unknown_init = test_initial_message(alice, bob, [0x99; 64], 0x10, 128);
    assert_eq!(
        store
            .store_initial_v3(unknown_init, 10, now)
            .await
            .unwrap_err()
            .kind(),
        ErrorKind::NotFound
    );

    // 2. Initial publish rejects KeepAndResign and expired certs.
    let cert1 = test_cert(bob_root, 0x11, 1, now, now + DEFAULT_CERT_TTL_MS);
    let spk1 = test_spk(1, 0x21, 0x31);
    let manifest1 = test_manifest(bob, 1, 1, &spk1, now, 0x41);
    assert_eq!(
        store
            .publish_v3(
                PublishV3Record {
                    mutation: crate::testing::test_mutation(0, 0, 0),
                    cert: cert1.clone(),
                    manifest: manifest1.clone(),
                    spk_update: SpkPublishV3::KeepAndResign {
                        spk_sig: test_op_sig(0x31),
                        batch_resignatures: vec![],
                    },
                    compromise_revoke: false,
                    notify_key: [0xA1; 32].into(),
                    timestamp: now,
                },
                now,
            )
            .await
            .unwrap(),
        PublishV3Status::InvalidSpkTransition
    );
    let expired_cert = test_cert(
        bob_root,
        0x11,
        1,
        now.checked_sub(DEFAULT_CERT_TTL_MS + MAX_CLOCK_SKEW_MS + 1_000)
            .expect("base_now_ms validated above"),
        now.checked_sub(MAX_CLOCK_SKEW_MS + 1_000)
            .expect("base_now_ms validated above"),
    );
    assert_eq!(
        store
            .publish_v3(
                PublishV3Record {
                    mutation: crate::testing::test_mutation(0, 0, 0),
                    cert: expired_cert,
                    manifest: manifest1.clone(),
                    spk_update: SpkPublishV3::Install {
                        spk: spk1.clone(),
                        initial_opk_batch: None,
                    },
                    compromise_revoke: false,
                    notify_key: [0xA1; 32].into(),
                    timestamp: now,
                },
                now,
            )
            .await
            .unwrap(),
        PublishV3Status::CertExpired
    );

    // 3. Valid initial publish with 3-leaf OPK batch (batch_id = 1) succeeds.
    let batch1 = test_opk_batch(1, 1, 3, 0x51, 0x61);
    assert!(matches!(store
            .publish_v3(
                PublishV3Record {
                    mutation:crate::testing::test_mutation(0,0,0),
                    cert: cert1.clone(),
                    manifest: manifest1.clone(),
                    spk_update: SpkPublishV3::Install {
                        spk: spk1.clone(),
                        initial_opk_batch: Some(batch1.clone()),
                    },
                    compromise_revoke: false,
                    notify_key: [0xA1; 32].into(),
                    timestamp: now,
                },
                now,
            )
            .await
            .unwrap(), PublishV3Status::Stored(receipt) if receipt.notify_key_gen == 1 && receipt.cert_digest.as_ref() == cert1.cert_digest()));

    let id_rec = store.get_identity_cert(&bob).await.unwrap().unwrap();
    assert_eq!(id_rec.cert_seq, 1);
    assert_eq!(id_rec.revoked_before_seq, 0);
    assert_eq!(id_rec.notify_key, [0xA1; 32]);
    assert_eq!(id_rec.notify_key_gen, 1);
    assert_eq!(id_rec.max_batch_id, 1);

    // `get_manifest_v3`: includes active cert when unknown, omits when `known_cert_seq == Some(1)`.
    let view_full = store
        .get_manifest_v3(&bob, None, None, now)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(view_full.cert_seq, 1);
    assert_eq!(view_full.revoked_before_seq, 0);
    assert_eq!(view_full.cert, Some(cert1.clone()));
    assert_eq!(view_full.requested_cert, None);

    let view_cached = store
        .get_manifest_v3(&bob, Some(1), Some(1), now)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(view_cached.cert, None);
    let req_active = view_cached.requested_cert.expect("requested active cert");
    assert_eq!(req_active.cert, cert1);
    assert_eq!(req_active.superseded_at, None);

    // 4. Anti-equivocation & stale checks on publish_v3.
    // Same cert_seq=1 with different expires_at (different cert_body_digest) -> CertEquivocation.
    let equiv_cert = test_cert(bob_root, 0x11, 1, now, now + DEFAULT_CERT_TTL_MS - 1_000);
    assert_eq!(
        store
            .publish_v3(
                PublishV3Record {
                    mutation: crate::testing::test_mutation(1, 1, 1),
                    cert: equiv_cert,
                    manifest: test_manifest(bob, 1, 2, &spk1, now, 0x42),
                    spk_update: SpkPublishV3::KeepAndResign {
                        spk_sig: test_op_sig(0x32),
                        batch_resignatures: vec![],
                    },
                    compromise_revoke: false,
                    notify_key: [0xA2; 32].into(),
                    timestamp: now,
                },
                now,
            )
            .await
            .unwrap(),
        PublishV3Status::CertEquivocation
    );
    // Compromise revoke without advancing cert_seq -> InvalidRevocation.
    assert_eq!(
        store
            .publish_v3(
                PublishV3Record {
                    mutation: crate::testing::test_mutation(1, 1, 1),
                    cert: cert1.clone(),
                    manifest: test_manifest(bob, 1, 2, &spk1, now, 0x42),
                    spk_update: SpkPublishV3::KeepAndResign {
                        spk_sig: test_op_sig(0x32),
                        batch_resignatures: vec![],
                    },
                    compromise_revoke: true,
                    notify_key: [0xA2; 32].into(),
                    timestamp: now,
                },
                now,
            )
            .await
            .unwrap(),
        PublishV3Status::InvalidRevocation
    );
    // Stale manifest_seq (1 <= 1) -> StaleManifestSeq.
    assert_eq!(
        store
            .publish_v3(
                PublishV3Record {
                    mutation: crate::testing::test_mutation(1, 1, 1),
                    cert: cert1.clone(),
                    manifest: manifest1.clone(),
                    spk_update: SpkPublishV3::KeepAndResign {
                        spk_sig: test_op_sig(0x32),
                        batch_resignatures: vec![],
                    },
                    compromise_revoke: false,
                    notify_key: [0xA2; 32].into(),
                    timestamp: now,
                },
                now,
            )
            .await
            .unwrap(),
        PublishV3Status::StaleManifestSeq
    );

    // 5. RefillPrekeysV3 validation: stale gen, stale batch_id, empty/oversized/bad root, dup opk_id.
    assert_eq!(
        store
            .refill_prekeys_v3(
                RefillPrekeysV3Record {
                    mutation: crate::testing::test_mutation(1, 1, 1),
                    cert_seq: 1,
                    account_id: bob,
                    batch: test_opk_batch(2, 99, 2, 0x52, 0x62),
                    max_live_opks: 100,
                    timestamp: now,
                },
                now,
            )
            .await
            .unwrap(),
        RefillV3Status::StaleGeneration
    );
    assert_eq!(
        store
            .refill_prekeys_v3(
                RefillPrekeysV3Record {
                    mutation: crate::testing::test_mutation(1, 1, 1),
                    cert_seq: 1,
                    account_id: bob,
                    batch: test_opk_batch(1, 1, 2, 0x52, 0x62),
                    max_live_opks: 100,
                    timestamp: now,
                },
                now,
            )
            .await
            .unwrap(),
        RefillV3Status::StaleBatchId
    );
    let mut bad_root_batch = test_opk_batch(2, 1, 2, 0x52, 0x62);
    bad_root_batch.merkle_root[0] ^= 0xFF;
    assert_eq!(
        store
            .refill_prekeys_v3(
                RefillPrekeysV3Record {
                    mutation: crate::testing::test_mutation(1, 1, 1),
                    cert_seq: 1,
                    account_id: bob,
                    batch: bad_root_batch,
                    max_live_opks: 100,
                    timestamp: now,
                },
                now,
            )
            .await
            .unwrap(),
        RefillV3Status::InvalidBatch
    );
    // Duplicate opk_id against live batch1 -> DuplicatePrekey.
    let mut dup_batch = test_opk_batch(2, 1, 1, 0x52, 0x62);
    dup_batch.leaves[0] = batch1.leaves[0].clone();
    dup_batch.merkle_root =
        pq_identity::OpkMerkleTree::from_opk_eks(&[&dup_batch.leaves[0].opk_ek[..]])
            .unwrap()
            .root();
    assert_eq!(
        store
            .refill_prekeys_v3(
                RefillPrekeysV3Record {
                    mutation: crate::testing::test_mutation(1, 1, 1),
                    cert_seq: 1,
                    account_id: bob,
                    batch: dup_batch,
                    max_live_opks: 100,
                    timestamp: now,
                },
                now,
            )
            .await
            .unwrap(),
        RefillV3Status::DuplicatePrekey
    );
    // Empty batch -> InvalidBatch.
    let mut empty_batch = test_opk_batch(2, 1, 1, 0x52, 0x62);
    empty_batch.leaves.clear();
    assert_eq!(
        store
            .refill_prekeys_v3(
                RefillPrekeysV3Record {
                    mutation: crate::testing::test_mutation(1, 1, 1),
                    cert_seq: 1,
                    account_id: bob,
                    batch: empty_batch,
                    max_live_opks: 100,
                    timestamp: now,
                },
                now,
            )
            .await
            .unwrap(),
        RefillV3Status::InvalidBatch
    );
    // Oversized batch (65 > 64) -> InvalidBatch.
    let mut oversized_batch = test_opk_batch(2, 1, MAX_OPK_BATCH_SIZE, 0x52, 0x62);
    oversized_batch.leaves.push(batch1.leaves[0].clone());
    assert_eq!(
        store
            .refill_prekeys_v3(
                RefillPrekeysV3Record {
                    mutation: crate::testing::test_mutation(1, 1, 1),
                    cert_seq: 1,
                    account_id: bob,
                    batch: oversized_batch,
                    max_live_opks: 200,
                    timestamp: now,
                },
                now,
            )
            .await
            .unwrap(),
        RefillV3Status::InvalidBatch
    );

    // Valid refill batch 2 (5 leaves) and cap check.
    let batch2 = test_opk_batch(2, 1, 5, 0x52, 0x62);
    assert_eq!(
        store
            .refill_prekeys_v3(
                RefillPrekeysV3Record {
                    mutation: crate::testing::test_mutation(1, 1, 1),
                    cert_seq: 1,
                    account_id: bob,
                    batch: batch2.clone(),
                    max_live_opks: 7, // 3 + 5 = 8 > 7
                    timestamp: now,
                },
                now,
            )
            .await
            .unwrap(),
        RefillV3Status::LimitExceeded
    );
    assert!(matches!(store
            .refill_prekeys_v3(
                RefillPrekeysV3Record {
                    mutation:crate::testing::test_mutation(1,1,1),
                    cert_seq: 1,
                    account_id: bob,
                    batch: batch2.clone(),
                    max_live_opks: 64,
                    timestamp: now,
                },
                now,
            )
            .await
            .unwrap(), RefillV3Status::Stored(receipt) if receipt.remaining_opks == 8 && receipt.live_batches == 2));

    // 6. Claim all 3 leaves of batch 1 (exhausting & deleting batch 1) while checking exact RFC 9162
    //    Merkle proofs for every leaf AND `known_cert_seq` cert omission.
    for expected_idx in 0u32..3 {
        let known = if expected_idx == 0 { None } else { Some(1) };
        let bundle = store
            .claim_bundle_v3(&bob, known, now)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(bundle.cert_seq, 1);
        assert_eq!(bundle.cert.is_some(), known.is_none());
        let opk = bundle.opk.expect("batch 1 opk");
        assert_eq!(opk.batch_id, 1);
        assert_eq!(opk.merkle_proof.leaf_index, expected_idx);
        assert_eq!(opk.merkle_proof.leaf_count, 3);
        assert_eq!(opk.merkle_root, batch1.merkle_root);
        let verified_id = opk
            .merkle_proof
            .verify_opk(&opk.opk_ek, Some(&opk.opk_id), &opk.merkle_root)
            .expect("valid RFC 9162 proof");
        assert_eq!(verified_id, opk.opk_id);
    }
    // Batch 1 is now exhausted & deleted, while batch 2 remains live and max_batch_id == 2.
    let snap = store.handshake_snapshot_v3(&bob, now).await.unwrap();
    assert_eq!(snap.live_batch_count, 1);
    assert_eq!(snap.remaining_opk_count, 5);
    assert_eq!(snap.max_batch_id, 2);

    // 7. Graceful DelegationCert rotation (cert_seq 1 -> 2, compromise_revoke = false) keeping
    //    SPK generation = 1 and atomically re-signing SPK + live batch 2!
    let rot1_at = now + 10_000;
    let cert2 = test_cert(bob_root, 0x12, 2, rot1_at, rot1_at + DEFAULT_CERT_TTL_MS);
    let manifest2 = test_manifest(bob, 2, 2, &spk1, rot1_at, 0x42);

    // Missing live batch 2 in batch_resignatures -> MissingBatchResign (zero mutation).
    assert_eq!(
        store
            .publish_v3(
                PublishV3Record {
                    mutation: crate::testing::test_mutation(1, 1, 2),
                    cert: cert2.clone(),
                    manifest: manifest2.clone(),
                    spk_update: SpkPublishV3::KeepAndResign {
                        spk_sig: test_op_sig(0x72),
                        batch_resignatures: vec![],
                    },
                    compromise_revoke: false,
                    notify_key: [0xA2; 32].into(),
                    timestamp: rot1_at,
                },
                rot1_at,
            )
            .await
            .unwrap(),
        PublishV3Status::MissingBatchResign
    );
    // Mismatched merkle_root for live batch 2 -> BatchResignMismatch (zero mutation).
    let mut wrong_root = batch2.merkle_root;
    wrong_root[63] ^= 0x01;
    assert_eq!(
        store
            .publish_v3(
                PublishV3Record {
                    mutation: crate::testing::test_mutation(1, 1, 2),
                    cert: cert2.clone(),
                    manifest: manifest2.clone(),
                    spk_update: SpkPublishV3::KeepAndResign {
                        spk_sig: test_op_sig(0x72),
                        batch_resignatures: vec![OpkBatchResignV3 {
                            generation: 1,
                            leaf_count: batch2.leaves.len() as u32,
                            batch_id: 2,
                            merkle_root: wrong_root,
                            batch_sig: test_op_sig(0x82),
                        }],
                    },
                    compromise_revoke: false,
                    notify_key: [0xA2; 32].into(),
                    timestamp: rot1_at,
                },
                rot1_at,
            )
            .await
            .unwrap(),
        PublishV3Status::BatchResignMismatch
    );
    // Future unknown batch_id (3 > max_batch_id=2) -> BatchResignMismatch.
    assert_eq!(
        store
            .publish_v3(
                PublishV3Record {
                    mutation: crate::testing::test_mutation(1, 1, 2),
                    cert: cert2.clone(),
                    manifest: manifest2.clone(),
                    spk_update: SpkPublishV3::KeepAndResign {
                        spk_sig: test_op_sig(0x72),
                        batch_resignatures: vec![
                            OpkBatchResignV3 {
                                generation: 1,
                                leaf_count: batch2.leaves.len() as u32,
                                batch_id: 2,
                                merkle_root: batch2.merkle_root,
                                batch_sig: test_op_sig(0x82),
                            },
                            OpkBatchResignV3 {
                                generation: 1,
                                leaf_count: 1,
                                batch_id: 3,
                                merkle_root: [0xEE; 64],
                                batch_sig: test_op_sig(0x83),
                            },
                        ],
                    },
                    compromise_revoke: false,
                    notify_key: [0xA2; 32].into(),
                    timestamp: rot1_at,
                },
                rot1_at,
            )
            .await
            .unwrap(),
        PublishV3Status::BatchResignMismatch
    );

    // Valid graceful cert rotation keeping SPK gen 1, re-signing live batch 2 AND tolerating
    // concurrently-exhausted batch 1 in batch_resignatures!
    assert!(matches!(store
            .publish_v3(
                PublishV3Record {
                    mutation:crate::testing::test_mutation(1,1,2),
                    cert: cert2.clone(),
                    manifest: manifest2.clone(),
                    spk_update: SpkPublishV3::KeepAndResign {
                        spk_sig: test_op_sig(0x72),
                        batch_resignatures: vec![
                            OpkBatchResignV3 {
                                generation: 1,
                                leaf_count: batch1.leaves.len() as u32,
                                batch_id: 1,
                                merkle_root: batch1.merkle_root,
                                batch_sig: test_op_sig(0x81),
                            },
                            OpkBatchResignV3 {
                                generation: 1,
                                leaf_count: batch2.leaves.len() as u32,
                                batch_id: 2,
                                merkle_root: batch2.merkle_root,
                                batch_sig: test_op_sig(0x82),
                            },
                        ],
                    },
                    compromise_revoke: false,
                    notify_key: [0xA2; 32].into(),
                    timestamp: rot1_at,
                },
                rot1_at,
            )
            .await
            .unwrap(), PublishV3Status::Stored(receipt) if receipt.notify_key_gen == 2 && receipt.cert_digest.as_ref() == cert2.cert_digest()));

    // Claiming all 5 leaves of batch 2 returns the NEW re-signed spk_sig & batch_sig and valid proofs!
    for expected_idx in 0u32..5 {
        let bundle = store
            .claim_bundle_v3(&bob, Some(2), rot1_at)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(bundle.cert, None);
        assert_eq!(bundle.spk.generation, 1);
        assert_eq!(bundle.spk.spk_id, spk1.spk_id);
        assert_eq!(bundle.spk.spk_sig, test_op_sig(0x72));
        let opk = bundle.opk.expect("batch 2 opk");
        assert_eq!(opk.batch_id, 2);
        assert_eq!(opk.batch_sig, test_op_sig(0x82));
        assert_eq!(opk.merkle_proof.leaf_index, expected_idx);
        assert_eq!(opk.merkle_proof.leaf_count, 5);
        opk.merkle_proof
            .verify_opk(&opk.opk_ek, Some(&opk.opk_id), &opk.merkle_root)
            .expect("valid RFC 9162 proof for unbalanced 5-leaf tree");
    }
    // Now ALL batches are deleted (`live_batch_count == 0`), yet `max_batch_id == 2` MUST survive!
    let exhausted_snap = store.handshake_snapshot_v3(&bob, rot1_at).await.unwrap();
    assert_eq!(exhausted_snap.live_batch_count, 0);
    assert_eq!(exhausted_snap.remaining_opk_count, 0);
    assert_eq!(exhausted_snap.max_batch_id, 2);
    assert_eq!(
        store
            .refill_prekeys_v3(
                RefillPrekeysV3Record {
                    mutation: crate::testing::test_mutation(2, 2, 2),
                    cert_seq: 2,
                    account_id: bob,
                    batch: test_opk_batch(2, 1, 1, 0x59, 0x69),
                    max_live_opks: 64,
                    timestamp: rot1_at,
                },
                rot1_at,
            )
            .await
            .unwrap(),
        RefillV3Status::StaleBatchId
    );
    // Claiming when pool is empty succeeds with opk = None and does NOT waste hourly budget.
    let empty_pool_claim = store
        .claim_bundle_v3(&bob, Some(1), rot1_at)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(empty_pool_claim.cert, Some(cert2.clone()));
    assert_eq!(empty_pool_claim.opk, None);

    // 8. Verify superseded cert retention (35 days) and rollback rejection (`cert_seq = 1 < 2`).
    let sup_view = store
        .get_manifest_v3(
            &bob,
            Some(2),
            Some(1),
            rot1_at + SUPERSEDED_CERT_RETENTION_MS - 1,
        )
        .await
        .unwrap()
        .unwrap();
    assert_eq!(sup_view.cert, None);
    let sup_req = sup_view.requested_cert.expect("superseded cert 1 retained");
    assert_eq!(sup_req.cert, cert1);
    assert_eq!(sup_req.superseded_at, Some(rot1_at));

    let after_35d = rot1_at + SUPERSEDED_CERT_RETENTION_MS;
    let expired_sup_view = store
        .get_manifest_v3(&bob, Some(2), Some(1), after_35d)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(expired_sup_view.requested_cert, None);

    // Rollback to cert_seq 1 rejected.
    assert_eq!(
        store
            .publish_v3(
                PublishV3Record {
                    mutation: crate::testing::test_mutation(2, 2, 2),
                    cert: cert1.clone(),
                    manifest: test_manifest(bob, 1, 3, &spk1, rot1_at + 1, 0x43),
                    spk_update: SpkPublishV3::KeepAndResign {
                        spk_sig: test_op_sig(0x73),
                        batch_resignatures: vec![],
                    },
                    compromise_revoke: false,
                    notify_key: [0xA3; 32].into(),
                    timestamp: rot1_at + 1,
                },
                rot1_at + 1,
            )
            .await
            .unwrap(),
        PublishV3Status::CertRollback
    );

    // 9. Compromise revocation (`compromise_revoke = true`) advances `revoked_before_seq` and
    //    immediately drops ALL prior `superseded_certs`, then subsequent graceful rotation keeps
    //    the revocation floor monotonic!
    let rot2_at = rot1_at + 20_000;
    let cert3 = test_cert(bob_root, 0x13, 3, rot2_at, rot2_at + DEFAULT_CERT_TTL_MS);
    assert!(matches!(store
            .publish_v3(
                PublishV3Record {
                    mutation:crate::testing::test_mutation(2,2,2),
                    cert: cert3.clone(),
                    manifest: test_manifest(bob, 3, 3, &spk1, rot2_at, 0x43),
                    spk_update: SpkPublishV3::KeepAndResign {
                        spk_sig: test_op_sig(0x73),
                        batch_resignatures: vec![],
                    },
                    compromise_revoke: false,
                    notify_key: [0xA3; 32].into(),
                    timestamp: rot2_at,
                },
                rot2_at,
            )
            .await
            .unwrap(), PublishV3Status::Stored(receipt) if receipt.notify_key_gen == 3 && receipt.cert_digest.as_ref() == cert3.cert_digest()));
    // cert 2 is currently in superseded_certs.
    assert!(
        store
            .get_manifest_v3(&bob, Some(3), Some(2), rot2_at)
            .await
            .unwrap()
            .unwrap()
            .requested_cert
            .is_some()
    );

    let revoke_at = rot2_at + 10_000;
    let cert4 = test_cert(
        bob_root,
        0x14,
        4,
        revoke_at,
        revoke_at + DEFAULT_CERT_TTL_MS,
    );
    assert!(matches!(store
            .publish_v3(
                PublishV3Record {
                    mutation:crate::testing::test_mutation(3,3,2),
                    cert: cert4.clone(),
                    manifest: test_manifest(bob, 4, 4, &spk1, revoke_at, 0x44),
                    spk_update: SpkPublishV3::KeepAndResign {
                        spk_sig: test_op_sig(0x74),
                        batch_resignatures: vec![],
                    },
                    compromise_revoke: true,
                    notify_key: [0xA4; 32].into(),
                    timestamp: revoke_at,
                },
                revoke_at,
            )
            .await
            .unwrap(), PublishV3Status::Stored(receipt) if receipt.notify_key_gen == 4 && receipt.cert_digest.as_ref() == cert4.cert_digest()));
    let rev_view = store
        .get_manifest_v3(&bob, Some(4), Some(3), revoke_at)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(rev_view.revoked_before_seq, 4);
    assert_eq!(rev_view.requested_cert, None);
    assert_eq!(
        store
            .get_manifest_v3(&bob, Some(4), Some(2), revoke_at)
            .await
            .unwrap()
            .unwrap()
            .requested_cert,
        None
    );

    // Graceful rotation 4 -> 5 preserves `revoked_before_seq == 4` and moves cert 4 to superseded.
    let rot4_at = revoke_at + 10_000;
    let cert5 = test_cert(bob_root, 0x15, 5, rot4_at, rot4_at + DEFAULT_CERT_TTL_MS);
    assert!(matches!(store
            .publish_v3(
                PublishV3Record {
                    mutation:crate::testing::test_mutation(4,4,2),
                    cert: cert5.clone(),
                    manifest: test_manifest(bob, 5, 5, &spk1, rot4_at, 0x45),
                    spk_update: SpkPublishV3::KeepAndResign {
                        spk_sig: test_op_sig(0x75),
                        batch_resignatures: vec![],
                    },
                    compromise_revoke: false,
                    notify_key: [0xA5; 32].into(),
                    timestamp: rot4_at,
                },
                rot4_at,
            )
            .await
            .unwrap(), PublishV3Status::Stored(receipt) if receipt.notify_key_gen == 5 && receipt.cert_digest.as_ref() == cert5.cert_digest()));
    let post_rev_view = store
        .get_manifest_v3(&bob, Some(5), Some(4), rot4_at)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(post_rev_view.revoked_before_seq, 4);
    let sup4 = post_rev_view.requested_cert.expect("cert 4 superseded");
    assert_eq!(sup4.cert, cert4);
    assert_eq!(sup4.superseded_at, Some(rot4_at));

    // 10. 32/hr OPK claim budget enforcement & window reset.
    let budget_start = rot4_at + 2 * OPK_CLAIM_BUDGET_WINDOW_MS;
    let batch3 = test_opk_batch(3, 1, 40, 0x53, 0x63);
    assert!(matches!(store
            .refill_prekeys_v3(
                RefillPrekeysV3Record {
                    mutation:crate::testing::test_mutation(5,5,2),
                    cert_seq: 5,
                    account_id: bob,
                    batch: batch3,
                    max_live_opks: 64,
                    timestamp: budget_start,
                },
                budget_start,
            )
            .await
            .unwrap(), RefillV3Status::Stored(receipt) if receipt.remaining_opks == 40 && receipt.live_batches == 1));
    for i in 0..MAX_OPK_CLAIMS_PER_HOUR {
        let claimed = store
            .claim_bundle_v3(&bob, Some(5), budget_start + i)
            .await
            .unwrap()
            .unwrap();
        let opk = claimed.opk.expect("within 32/hr budget");
        assert_eq!(opk.merkle_proof.leaf_index, i as u32);
        opk.merkle_proof
            .verify_opk(&opk.opk_ek, Some(&opk.opk_id), &opk.merkle_root)
            .expect("valid proof");
    }
    // 33rd claim within the same 1-hour window -> budget exhausted (`opk == None`), 8 leaves kept!
    let throttled = store
        .claim_bundle_v3(&bob, Some(5), budget_start + OPK_CLAIM_BUDGET_WINDOW_MS - 1)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(throttled.opk, None);
    assert_eq!(
        store
            .handshake_snapshot_v3(&bob, budget_start + OPK_CLAIM_BUDGET_WINDOW_MS - 1)
            .await
            .unwrap()
            .remaining_opk_count,
        8
    );
    // Once 1-hour window rolls over, leaf #32 is claimed cleanly!
    let unthrottled = store
        .claim_bundle_v3(&bob, Some(5), budget_start + OPK_CLAIM_BUDGET_WINDOW_MS)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        unthrottled
            .opk
            .expect("budget reset")
            .merkle_proof
            .leaf_index,
        32
    );

    // 11. Inbox v3: <= 24 KiB cap, server enqueued_at, idempotency, byte-budgeted listing
    //     BEFORE marking listed, 30-day TTL, 2-generation SPK retention, and explicit ACK.
    now = budget_start + OPK_CLAIM_BUDGET_WINDOW_MS + 1_000;
    // Oversized initial (> 24 KiB) rejected with InvalidArgument.
    let oversized_init =
        test_initial_message(alice, bob, spk1.spk_id, 0x70, MAX_INITIAL_MESSAGE_SIZE);
    assert_eq!(
        store
            .store_initial_v3(oversized_init, 10, now)
            .await
            .unwrap_err()
            .kind(),
        ErrorKind::InvalidArgument
    );
    // Tampered handshake_id rejected with InvalidArgument.
    let mut bad_hid = test_initial_message(alice, bob, spk1.spk_id, 0x71, 64);
    bad_hid.handshake_id[0] ^= 0xFF;
    assert_eq!(
        store
            .store_initial_v3(bad_hid, 10, now)
            .await
            .unwrap_err()
            .kind(),
        ErrorKind::InvalidArgument
    );
    // Unpaired opk_id without ct_opk rejected with InvalidArgument.
    let mut unpaired_opk = test_initial_message(alice, bob, spk1.spk_id, 0x72, 64);
    unpaired_opk.opk_id = Some([0xCC; 64]);
    assert_eq!(
        store
            .store_initial_v3(unpaired_opk, 10, now)
            .await
            .unwrap_err()
            .kind(),
        ErrorKind::InvalidArgument
    );
    // Under-reported byte_len (`raw_byte_len() - 1`) rejected with InvalidArgument.
    let mut underreported = test_initial_message(alice, bob, spk1.spk_id, 0x73, 64);
    underreported.byte_len = (underreported.raw_byte_len() - 1) as u32;
    assert_eq!(
        store
            .store_initial_v3(underreported, 10, now)
            .await
            .unwrap_err()
            .kind(),
        ErrorKind::InvalidArgument
    );
    // Realistic protobuf-encoded `InitialMessageV3` byte_len without OPK (`raw_byte_len() + 23`)
    // is accepted cleanly.
    let mut proto_no_opk = test_initial_message(alice, bob, spk1.spk_id, 0x73, 64);
    assert_eq!(
        proto_no_opk.raw_byte_len(),
        32 + 64 + 64 + 1568 + 1568 + 64 + 64
    );
    proto_no_opk.byte_len = proto_no_opk.validate_and_resolve_byte_len().unwrap();
    let InitialDispositionV3::Added {
        id: proto_no_opk_id,
        ..
    } = store.store_initial_v3(proto_no_opk, 10, now).await.unwrap()
    else {
        panic!("expected proto_no_opk initial added");
    };
    assert_eq!(
        store
            .ack_initial_messages_v3(&bob, &[proto_no_opk_id], now)
            .await
            .unwrap(),
        1
    );
    // Valid initial WITH OPK (`opk_id` + `ct_opk` paired) and realistic protobuf-encoded
    // `byte_len` (`raw_byte_len() + 28`) stores and ACKs cleanly, while `raw_byte_len() - 1` fails.
    let mut with_opk = test_initial_message(alice, bob, spk1.spk_id, 0x74, 128);
    let ct_opk = Bytes::from(vec![0x75u8; crate::ML_KEM_1024_CT_LENGTH]);
    with_opk.opk_id = Some([0x76u8; 64]);
    with_opk.ct_opk = Some(ct_opk.clone());
    with_opk.handshake_id = crate::compute_handshake_id(&with_opk.ct_spk, Some(&ct_opk)).unwrap();
    let mut underreported_with_opk = with_opk.clone();
    underreported_with_opk.byte_len = (with_opk.raw_byte_len() - 1) as u32;
    assert_eq!(
        store
            .store_initial_v3(underreported_with_opk, 10, now)
            .await
            .unwrap_err()
            .kind(),
        ErrorKind::InvalidArgument
    );
    with_opk.byte_len = with_opk.validate_and_resolve_byte_len().unwrap();
    let InitialDispositionV3::Added {
        id: opk_init_id, ..
    } = store.store_initial_v3(with_opk, 10, now).await.unwrap()
    else {
        panic!("expected with_opk initial added");
    };
    assert_eq!(
        store
            .ack_initial_messages_v3(&bob, &[opk_init_id], now)
            .await
            .unwrap(),
        1
    );

    let mut msg1 = test_initial_message(alice, bob, spk1.spk_id, 0x81, 20_000);
    let extra = MAX_INITIAL_MESSAGE_SIZE - msg1.validate_and_resolve_byte_len().unwrap() as usize;
    msg1.first_content = Bytes::from(vec![0x81; 20_000 + extra]);
    assert_eq!(
        msg1.validate_and_resolve_byte_len().unwrap() as usize,
        MAX_INITIAL_MESSAGE_SIZE
    );
    let InitialDispositionV3::Added {
        id: id1,
        enqueued_at: enq1,
    } = store.store_initial_v3(msg1.clone(), 2, now).await.unwrap()
    else {
        panic!("expected msg1 added");
    };
    assert!(id1 > opk_init_id);
    assert_eq!(enq1, now);
    let msg1_len = msg1.listed_len(id1, enq1) as usize;

    // Idempotent retry at a later timestamp preserves original id and enqueued_at!
    assert_eq!(
        store
            .store_initial_v3(msg1.clone(), 2, now + 5_000)
            .await
            .unwrap(),
        InitialDispositionV3::Added {
            id: id1,
            enqueued_at: enq1,
        }
    );
    // Mismatched payload for same `(sender, handshake_id)` -> InvalidArgument.
    let mut tampered = msg1.clone();
    tampered.first_content = Bytes::from_static(b"tampered");
    assert_eq!(
        store
            .store_initial_v3(tampered, 2, now + 6_000)
            .await
            .unwrap_err()
            .kind(),
        ErrorKind::InvalidArgument
    );

    let msg2 = test_initial_message(alice, bob, spk1.spk_id, 0x82, 4_000);
    let InitialDispositionV3::Added {
        id: id2,
        enqueued_at: enq2,
    } = store
        .store_initial_v3(msg2.clone(), 2, now + 10_000)
        .await
        .unwrap()
    else {
        panic!("expected msg2 added");
    };
    assert!(id2 > id1);
    assert_eq!(enq2, now + 10_000);
    // Idempotent retry STILL succeeds at inbox cap limit=2.
    assert_eq!(
        store
            .store_initial_v3(msg2.clone(), 2, now + 11_000)
            .await
            .unwrap(),
        InitialDispositionV3::Added {
            id: id2,
            enqueued_at: enq2,
        }
    );
    // Distinct 3rd message hits inbox capacity limit=2 -> InboxFull.
    let msg3 = test_initial_message(alice, bob, spk1.spk_id, 0x83, 4_000);
    assert_eq!(
        store
            .store_initial_v3(msg3.clone(), 2, now + 12_000)
            .await
            .unwrap(),
        InitialDispositionV3::InboxFull
    );

    // Byte-budgeted `list_initial_messages_v3`:
    // - Budget smaller than msg1 returns 0 rows, `has_more = true`, marks 0 rows `listed`.
    let tiny_page = store
        .list_initial_messages_v3(&bob, 0, msg1_len - 1, now + 15_000)
        .await
        .unwrap();
    assert!(tiny_page.messages.is_empty());
    assert!(tiny_page.has_more);
    assert_eq!(tiny_page.required_bytes as usize, msg1_len + 2);

    // - Budget fitting strictly 1 message returns ONLY msg1 (`has_more = true`), leaving msg2 unlisted!
    let one_page = store
        .list_initial_messages_v3(&bob, 0, msg1_len + 2, now + 15_000)
        .await
        .unwrap();
    assert_eq!(one_page.messages.len(), 1);
    assert!(one_page.has_more);
    assert_eq!(one_page.messages[0].id, id1);
    assert_eq!(one_page.messages[0].enqueued_at, enq1);
    assert_eq!(one_page.messages[0].byte_len as usize, msg1_len);

    // Rotate SPK twice (`spk1 -> spk2 -> spk3`) keeping same `cert5`:
    // `msg1` (listed = true) MUST survive for explicit ACK, while `msg2` (listed = false) is purged!
    let spk2 = test_spk(2, 0x22, 0x32);
    let spk3 = test_spk(3, 0x23, 0x33);
    assert!(matches!(store
            .publish_v3(
                PublishV3Record {
                    mutation:crate::testing::test_mutation(5,5,3),
                    cert: cert5.clone(),
                    manifest: test_manifest(bob, 5, 6, &spk2, now + 20_000, 0x46),
                    spk_update: SpkPublishV3::Install {
                        spk: spk2,
                        initial_opk_batch: None,
                    },
                    compromise_revoke: false,
                    notify_key: [0xA6; 32].into(),
                    timestamp: now + 20_000,
                },
                now + 20_000,
            )
            .await
            .unwrap(), PublishV3Status::Stored(receipt) if receipt.notify_key_gen == 6 && receipt.cert_digest.as_ref() == cert5.cert_digest()));
    assert!(matches!(store
            .publish_v3(
                PublishV3Record {
                    mutation:crate::testing::test_mutation(5,6,3),
                    cert: cert5.clone(),
                    manifest: test_manifest(bob, 5, 7, &spk3, now + 21_000, 0x47),
                    spk_update: SpkPublishV3::Install {
                        spk: spk3.clone(),
                        initial_opk_batch: None,
                    },
                    compromise_revoke: false,
                    notify_key: [0xA7; 32].into(),
                    timestamp: now + 21_000,
                },
                now + 21_000,
            )
            .await
            .unwrap(), PublishV3Status::Stored(receipt) if receipt.notify_key_gen == 7 && receipt.cert_digest.as_ref() == cert5.cert_digest()));
    // `msg2` was purged -> retry returns StaleVersion (retired spk1).
    assert_eq!(
        store
            .store_initial_v3(msg2, 10, now + 22_000)
            .await
            .unwrap_err()
            .kind(),
        ErrorKind::StaleVersion
    );
    // `msg1` survived because it was already listed -> explicit ACK succeeds and creates tombstone!
    assert_eq!(
        store
            .ack_initial_messages_v3(&bob, &[id1], now + 23_000)
            .await
            .unwrap(),
        1
    );
    // Retrying ACKed `msg1` still hits ACK tombstone idempotently!
    assert_eq!(
        store
            .store_initial_v3(msg1, 10, now + 24_000)
            .await
            .unwrap(),
        InitialDispositionV3::Added {
            id: id1,
            enqueued_at: enq1,
        }
    );

    // 12. 30-day inbox TTL expiry + invalid after_id bound.
    let ttl_msg = test_initial_message(alice, bob, spk3.spk_id, 0x89, 128);
    let ttl_enq = now + 25_000;
    let InitialDispositionV3::Added { id: ttl_id, .. } =
        store.store_initial_v3(ttl_msg, 10, ttl_enq).await.unwrap()
    else {
        panic!("expected ttl_msg added");
    };
    assert_eq!(
        store
            .list_initial_messages_v3(&bob, 0, MAX_LIST_INITIAL_BYTES, ttl_enq + INBOX_TTL_MS - 1)
            .await
            .unwrap()
            .messages
            .len(),
        1
    );
    assert!(
        store
            .list_initial_messages_v3(&bob, 0, MAX_LIST_INITIAL_BYTES, ttl_enq + INBOX_TTL_MS)
            .await
            .unwrap()
            .messages
            .is_empty()
    );
    assert!(ttl_id > id2);
    assert_eq!(
        store
            .list_initial_messages_v3(&bob, MAX_SAFE_INTEGER + 1, MAX_LIST_INITIAL_BYTES, ttl_enq)
            .await
            .unwrap_err()
            .kind(),
        ErrorKind::InvalidArgument
    );

    // 13. Reusable owner-recovery, receipt-replay/conflict, 128-receipt eviction, 64-leaf bit 63,
    //     and omitted-watermark conformance suite.
    owner_recovery_conformance(store, base_now_ms).await;

    // Suppress unused helper warning if needed in non-mailbox builds.
    let _ = test_initial_publish;
}

/// Reusable conformance scenario verifying `get_own_state_v3`, idempotent mutation retries,
/// conflicting operation-ID reuse, 128-receipt eviction, 64-leaf bit-63 live masks,
/// `max_batch_id = None` vs `Some(0)`, omitted-watermark cert-advancing empty installs, and
/// stale-predecessor rejection leaving state unchanged.
async fn owner_recovery_conformance<S: LocalHandshakeStoreV3>(store: &S, base_now_ms: u64) {
    let owner_root = test_root_pk(0x55);
    let owner = owner_root.account_id();
    let now = base_now_ms;

    // Unknown account returns NotFound.
    assert_eq!(
        store
            .get_own_state_v3(&owner, 1, None)
            .await
            .unwrap_err()
            .kind(),
        ErrorKind::NotFound
    );

    // 1. Genesis with empty OPK install (`max_batch_id == 0`), retrying the exact same mutation
    //    idempotently and rejecting conflicting effect_digest reuse of the same operation_id.
    let cert1 = test_cert(owner_root, 0x71, 1, now, now + DEFAULT_CERT_TTL_MS);
    let spk1 = test_spk(1, 0x72, 0x73);
    let manifest1 = test_manifest(owner, 1, 1, &spk1, now, 0x74);
    let genesis_op = [0x11; 16];
    let genesis_stamp = crate::owner::MutationStamp {
        operation_id: genesis_op,
        effect_digest: [0x21; 64],
        expected_base: crate::owner::OwnerBase::genesis(),
    };
    let genesis_record = || PublishV3Record {
        mutation: genesis_stamp.clone(),
        cert: cert1.clone(),
        manifest: manifest1.clone(),
        spk_update: SpkPublishV3::Install {
            spk: spk1.clone(),
            initial_opk_batch: None,
        },
        compromise_revoke: false,
        notify_key: [0x81; 32].into(),
        timestamp: now,
    };
    let PublishV3Status::Stored(r1) = store.publish_v3(genesis_record(), now).await.unwrap() else {
        panic!("expected genesis publish stored");
    };
    // Exact retry returns identical receipt without advancing manifest_seq or notify_key_gen.
    let PublishV3Status::Stored(r1_retry) = store.publish_v3(genesis_record(), now).await.unwrap()
    else {
        panic!("expected idempotent genesis retry");
    };
    assert_eq!(r1, r1_retry);
    // Conflicting reuse of `genesis_op` with different `effect_digest` is rejected.
    let mut conflicting = genesis_record();
    conflicting.mutation.effect_digest = [0x22; 64];
    assert_eq!(
        store.publish_v3(conflicting, now).await.unwrap_err().kind(),
        ErrorKind::InvalidArgument
    );

    // `get_own_state_v3` reports active snapshot, receipt lookup, and rejects stale `cert_seq`.
    assert_eq!(
        store
            .get_own_state_v3(&owner, 2, Some(genesis_op))
            .await
            .unwrap_err()
            .kind(),
        ErrorKind::StaleCertSeq
    );
    let snap1 = store
        .get_own_state_v3(&owner, 1, Some(genesis_op))
        .await
        .unwrap();
    assert_eq!(snap1.cert_seq, 1);
    assert_eq!(snap1.manifest_seq, 1);
    assert_eq!(snap1.max_batch_id, 0);
    assert_eq!(snap1.receipt.as_ref(), Some(&*r1));
    assert!(snap1.batches.is_empty());

    // 2. Refill a full 64-leaf batch (exercises bit 63 in `remaining_leaves`) and check
    //    `max_batch_id = Some(0)` vs `None` (refill requires exact watermark `Some(0)`).
    let full_batch = test_opk_batch(1, 1, MAX_OPK_BATCH_SIZE, 0x82, 0x83);
    assert_eq!(
        store
            .refill_prekeys_v3(
                RefillPrekeysV3Record {
                    mutation: crate::owner::MutationStamp {
                        operation_id: [0x12; 16],
                        effect_digest: [0x23; 64],
                        expected_base: crate::owner::OwnerBase {
                            cert_seq: 1,
                            manifest_seq: 1,
                            max_batch_id: None,
                        },
                    },
                    cert_seq: 1,
                    account_id: owner,
                    batch: full_batch.clone(),
                    max_live_opks: 1024,
                    timestamp: now,
                },
                now,
            )
            .await
            .unwrap(),
        RefillV3Status::StaleBatchId
    );
    let refill_op = [0x13; 16];
    let refill_rec = RefillPrekeysV3Record {
        mutation: crate::owner::MutationStamp {
            operation_id: refill_op,
            effect_digest: [0x24; 64],
            expected_base: crate::owner::OwnerBase::active(1, 1, 0),
        },
        cert_seq: 1,
        account_id: owner,
        batch: full_batch,
        max_live_opks: 1024,
        timestamp: now,
    };
    let RefillV3Status::Stored(refill_r) = store
        .refill_prekeys_v3(refill_rec.clone(), now)
        .await
        .unwrap()
    else {
        panic!("expected 64-leaf batch refill stored");
    };
    // Exact retry returns identical receipt.
    assert_eq!(
        store.refill_prekeys_v3(refill_rec, now).await.unwrap(),
        RefillV3Status::Stored(refill_r)
    );
    let snap2 = store
        .get_own_state_v3(&owner, 1, Some(refill_op))
        .await
        .unwrap();
    assert_eq!(snap2.max_batch_id, 1);
    assert_eq!(snap2.batches.len(), 1);
    assert_eq!(snap2.batches[0].remaining_leaves, u64::MAX);
    // Claiming leaf 0 clears bit 0 while keeping bit 63 set!
    let claimed = store
        .claim_bundle_v3(&owner, Some(1), now)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(claimed.opk.as_ref().unwrap().merkle_proof.leaf_index, 0);
    let snap3 = store.get_own_state_v3(&owner, 1, None).await.unwrap();
    assert_eq!(snap3.batches[0].remaining_leaves, u64::MAX ^ 1);
    assert_ne!(snap3.batches[0].remaining_leaves & (1u64 << 63), 0);

    // 3. Recovery with omitted watermark (`max_batch_id: None`) and an empty cert-advancing
    //    installation succeeds while stale predecessor leaves committed state unchanged.
    let cert2 = test_cert(owner_root, 0x75, 2, now, now + DEFAULT_CERT_TTL_MS);
    let spk2 = test_spk(2, 0x76, 0x77);
    let manifest2 = test_manifest(owner, 2, 2, &spk2, now, 0x78);
    // Stale predecessor (manifest_seq = 0 instead of 1) rejected without mutating state.
    assert_eq!(
        store
            .publish_v3(
                PublishV3Record {
                    mutation: crate::owner::MutationStamp {
                        operation_id: [0x14; 16],
                        effect_digest: [0x25; 64],
                        expected_base: crate::owner::OwnerBase {
                            cert_seq: 1,
                            manifest_seq: 0,
                            max_batch_id: None,
                        },
                    },
                    cert: cert2.clone(),
                    manifest: manifest2.clone(),
                    spk_update: SpkPublishV3::Install {
                        spk: spk2.clone(),
                        initial_opk_batch: None,
                    },
                    compromise_revoke: false,
                    notify_key: [0x82; 32].into(),
                    timestamp: now,
                },
                now,
            )
            .await
            .unwrap(),
        PublishV3Status::StaleManifestSeq
    );
    assert_eq!(
        store
            .get_own_state_v3(&owner, 1, None)
            .await
            .unwrap()
            .cert_seq,
        1
    );
    // Valid omitted-watermark cert-advancing empty installation succeeds.
    assert!(matches!(
        store
            .publish_v3(
                PublishV3Record {
                    mutation: crate::owner::MutationStamp {
                        operation_id: [0x15; 16],
                        effect_digest: [0x26; 64],
                        expected_base: crate::owner::OwnerBase {
                            cert_seq: 1,
                            manifest_seq: 1,
                            max_batch_id: None,
                        },
                    },
                    cert: cert2.clone(),
                    manifest: manifest2,
                    spk_update: SpkPublishV3::Install {
                        spk: spk2,
                        initial_opk_batch: None,
                    },
                    compromise_revoke: false,
                    notify_key: [0x82; 32].into(),
                    timestamp: now,
                },
                now,
            )
            .await
            .unwrap(),
        PublishV3Status::Stored(_)
    ));

    // 4. Receipt eviction after 128 subsequent mutations evicts `genesis_op` while preserving
    //    the active certificate and monotonic state.
    let mut cur_manifest_seq = 2u64;
    let mut cur_gen = 2u64;
    for i in 0..128u64 {
        cur_manifest_seq += 1;
        cur_gen += 1;
        let spk = test_spk(cur_gen, ((i + 3) & 0xFF) as u8, ((i + 9) & 0xFF) as u8);
        let manifest = test_manifest(
            owner,
            2,
            cur_manifest_seq,
            &spk,
            now,
            ((i + 17) & 0xFF) as u8,
        );
        let mut op_id = [0u8; 16];
        op_id[0] = 0xEE;
        op_id[8..16].copy_from_slice(&i.to_be_bytes());
        let mut notify = [0x90; 32];
        notify[0..8].copy_from_slice(&cur_manifest_seq.to_be_bytes());
        assert!(matches!(
            store
                .publish_v3(
                    PublishV3Record {
                        mutation: crate::owner::MutationStamp {
                            operation_id: op_id,
                            effect_digest: [((i + 1) & 0xFF) as u8; 64],
                            expected_base: crate::owner::OwnerBase::active(
                                2,
                                cur_manifest_seq - 1,
                                1,
                            ),
                        },
                        cert: cert2.clone(),
                        manifest,
                        spk_update: SpkPublishV3::Install {
                            spk,
                            initial_opk_batch: None,
                        },
                        compromise_revoke: false,
                        notify_key: notify.into(),
                        timestamp: now,
                    },
                    now,
                )
                .await
                .unwrap(),
            PublishV3Status::Stored(_)
        ));
    }
    let final_snap = store
        .get_own_state_v3(&owner, 2, Some(genesis_op))
        .await
        .unwrap();
    assert_eq!(final_snap.cert_seq, 2);
    assert_eq!(final_snap.manifest_seq, cur_manifest_seq);
    assert_eq!(final_snap.receipt, None);
    let mut newest_op = [0u8; 16];
    newest_op[0] = 0xEE;
    newest_op[8..16].copy_from_slice(&127u64.to_be_bytes());
    assert!(
        store
            .get_own_state_v3(&owner, 2, Some(newest_op))
            .await
            .unwrap()
            .receipt
            .is_some()
    );
}
