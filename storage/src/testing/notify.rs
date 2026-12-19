//! Conformance suite for [`LocalNotifyStoreV3`].

use crate::{
    ErrorKind, LocalHandshakeStoreV3, LocalNotifyStoreV3, MAX_CLOCK_SKEW_MS, NotifyAuthRecord,
    PublishV3Record, PublishV3Status, SpkPublishV3, WS_REPLAY_CAPACITY, WsNonceOutcome,
    ws_replay_key,
};

use super::{
    BASE_NOW_MS, test_cert, test_initial_publish, test_manifest, test_op_sig, test_root_pk,
    test_spk,
};

/// Conformance suite for [`LocalNotifyStoreV3`] at [`BASE_NOW_MS`].
pub async fn notify_store_v3<S: LocalHandshakeStoreV3 + LocalNotifyStoreV3>(store: &S) {
    notify_store_v3_at(store, BASE_NOW_MS).await;
}

/// Conformance suite for [`LocalNotifyStoreV3`] using an explicit base clock `base_now_ms`.
pub async fn notify_store_v3_at<S: LocalHandshakeStoreV3 + LocalNotifyStoreV3>(
    store: &S,
    base_now_ms: u64,
) {
    let bob_root = test_root_pk(0x33);
    let bob = bob_root.account_id();
    let skew = MAX_CLOCK_SKEW_MS;
    let now = base_now_ms;

    // 1. Unknown account returns None / UnknownAccount without allocating state.
    assert_eq!(store.get_notify_auth(&bob).await.unwrap(), None);
    let key0 = ws_replay_key(&bob, "chat.example", 1, now, &[0x00; 16]).unwrap();
    assert_eq!(
        store
            .check_and_record_ws_nonce(&bob, &key0, now, skew, now)
            .await
            .unwrap(),
        WsNonceOutcome::UnknownAccount
    );

    // 2. PublishV3 initializes private `(notify_key, notify_key_gen = 1)` and rotates it on republish.
    let key_1 = [0x11; 32];
    assert!(matches!(store
            .publish_v3(test_initial_publish(bob_root, now, None, key_1), now)
            .await
            .unwrap(), PublishV3Status::Stored(receipt) if receipt.notify_key_gen == 1 && receipt.cert_digest.as_ref() == test_initial_publish(bob_root, now, None, key_1)
                .cert
                .cert_digest()));
    assert_eq!(
        store.get_notify_auth(&bob).await.unwrap(),
        Some(NotifyAuthRecord {
            notify_key: key_1,
            notify_key_gen: 1,
        })
    );

    // Rotate notify_key on next publish_v3.
    let key_2 = [0x22; 32];
    let spk1 = test_spk(1, 0x21, 0x31);
    let cert1 = test_cert(
        bob_root,
        0x11,
        1,
        now,
        now + pq_identity::DEFAULT_CERT_TTL_MS,
    );
    assert!(matches!(store
            .publish_v3(
                PublishV3Record {
                    mutation:crate::testing::test_mutation(1,1,0),
                    cert: cert1.clone(),
                    manifest: test_manifest(bob, 1, 2, &spk1, now + 1_000, 0x42),
                    spk_update: SpkPublishV3::KeepAndResign {
                        spk_sig: test_op_sig(0x32),
                        batch_resignatures: vec![],
                    },
                    compromise_revoke: false,
                    notify_key: key_2.into(),
                    timestamp: now + 1_000,
                },
                now + 1_000,
            )
            .await
            .unwrap(), PublishV3Status::Stored(receipt) if receipt.notify_key_gen == 2 && receipt.cert_digest.as_ref() == cert1.cert_digest()));
    assert_eq!(
        store.get_notify_auth(&bob).await.unwrap(),
        Some(NotifyAuthRecord {
            notify_key: key_2,
            notify_key_gen: 2,
        })
    );

    // 3. Stale or far-future timestamps outside `now ± skew` are rejected with StaleTimestamp.
    let min_base = skew.checked_add(1).expect("skew fits u64");
    assert!(
        now > min_base,
        "base_now_ms ({now}) must exceed {min_base} to test stale past timestamps without underflow"
    );
    for bad_ts in [
        now.checked_sub(skew + 1).expect("checked above"),
        now.checked_add(skew + 1).expect("checked above"),
    ] {
        let bad_key = ws_replay_key(&bob, "chat.example", 2, bad_ts, &[0xFF; 16]).unwrap();
        assert_eq!(
            store
                .check_and_record_ws_nonce(&bob, &bad_key, bad_ts, skew, now)
                .await
                .unwrap_err()
                .kind(),
            ErrorKind::StaleTimestamp
        );
    }

    // 4. Future-dated timestamp within skew (`timestamp = now + skew`) persists all the way
    //    through `timestamp + skew = now + 2 * skew`!
    let future_ts = now + skew;
    let future_key = ws_replay_key(&bob, "chat.example", 2, future_ts, &[0xF1; 16]).unwrap();
    assert_eq!(
        store
            .check_and_record_ws_nonce(&bob, &future_key, future_ts, skew, now)
            .await
            .unwrap(),
        WsNonceOutcome::Accepted
    );
    // Still replayed at `now + skew` AND at the exact final valid millisecond `future_ts + skew`.
    assert_eq!(
        store
            .check_and_record_ws_nonce(&bob, &future_key, future_ts, skew, now + skew)
            .await
            .unwrap(),
        WsNonceOutcome::Replayed
    );
    assert_eq!(
        store
            .check_and_record_ws_nonce(&bob, &future_key, future_ts, skew, future_ts + skew)
            .await
            .unwrap(),
        WsNonceOutcome::Replayed
    );

    // 5. 256-entry capacity (`WS_REPLAY_CAPACITY`) rejects overflow WITHOUT evicting live entries!
    //    Advance past `future_ts + skew` so the table starts empty for the capacity check.
    let cap_now = future_ts + skew + 1_000;
    let mut keys = Vec::with_capacity(WS_REPLAY_CAPACITY + 1);
    for i in 0..=WS_REPLAY_CAPACITY {
        let mut nonce = [0u8; 16];
        nonce[0..2].copy_from_slice(&(i as u16).to_be_bytes());
        keys.push(ws_replay_key(&bob, "chat.example", 2, cap_now, &nonce).unwrap());
    }
    for key in &keys[..WS_REPLAY_CAPACITY] {
        assert_eq!(
            store
                .check_and_record_ws_nonce(&bob, key, cap_now, skew, cap_now)
                .await
                .unwrap(),
            WsNonceOutcome::Accepted
        );
    }
    // 257th live nonce is rejected with CapacityExceeded.
    assert_eq!(
        store
            .check_and_record_ws_nonce(&bob, &keys[WS_REPLAY_CAPACITY], cap_now, skew, cap_now)
            .await
            .unwrap(),
        WsNonceOutcome::CapacityExceeded
    );
    // Live entry #0 was NOT evicted — replaying it MUST still return Replayed!
    assert_eq!(
        store
            .check_and_record_ws_nonce(&bob, &keys[0], cap_now, skew, cap_now + skew)
            .await
            .unwrap(),
        WsNonceOutcome::Replayed
    );
    // Once all 256 entries expire (`cap_now + skew + 1`), fresh nonces are accepted again!
    let after_expiry = cap_now + skew + 1;
    let fresh_key = ws_replay_key(&bob, "chat.example", 2, after_expiry, &[0xEE; 16]).unwrap();
    assert_eq!(
        store
            .check_and_record_ws_nonce(&bob, &fresh_key, after_expiry, skew, after_expiry)
            .await
            .unwrap(),
        WsNonceOutcome::Accepted
    );
}
