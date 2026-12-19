#![allow(deprecated)]

mod common;

#[cfg(feature = "prost")]
use common::carol_root;
use common::{AUDIENCE, TestEnv, alice_root, bob_root};
#[cfg(feature = "prost")]
use session::ErrorKind;
#[cfg(feature = "serde")]
use session::PendingGrant;
#[cfg(any(feature = "serde", feature = "prost"))]
use session::{Client, Session};

#[cfg(feature = "serde")]
#[tokio::test]
async fn client_and_session_state_roundtrip_serde_postcard_and_json() {
    let env = TestEnv::new();
    let mut alice = env.published_client(alice_root(), 8).await;
    let mut bob = env.published_client(bob_root(), 8).await;

    let (mut alice_sess, mut bob_sess, first) = env
        .establish_session(&mut alice, &mut bob, b"before-serde")
        .await;
    assert_eq!(first, b"before-serde");

    // Exchange one message to populate mailbox cursor, and stage a pending cert rotation on Alice
    // so `{active, pending}` certs, keys, notify_key, prekeys, peer_pins, and
    // processed_initial_digests are ALL exercised in serialization!
    let _ = env
        .send_and_receive(&mut alice_sess, &mut bob, &mut bob_sess, b"msg-before-save")
        .await;

    // Queue a pending grant and create an earlier session via rekeying so `earlier` + `pending_grants`
    // are both populated in `SessionState`.
    let old_hash = alice_sess.active_inbound_token_hash().unwrap();
    alice_sess
        .queue_pending_grant(PendingGrant {
            token_hash: old_hash,
            grant_version: 42,
            pin_active: true,
        })
        .unwrap();

    let prepared = alice.prepare_cert_rotation(None).unwrap();
    let signed = prepared.sign_with_root(alice_root()).unwrap();
    let _staged = alice.stage_pending_cert(AUDIENCE, signed, false).unwrap();
    assert!(alice.has_pending_cert());

    // 1. Postcard round-trip of ClientState (Alice with pending cert, Bob with processed_initial_digests & pin).
    let alice_pc = postcard::to_allocvec(alice.state()).expect("postcard encode alice");
    let alice_restored_state: session::ClientState =
        postcard::from_bytes(&alice_pc).expect("postcard decode alice");
    let alice_restored = Client::restore(env.handshake.clone(), alice_restored_state)
        .with_clock(env.clock.server_clock());
    assert_eq!(alice_restored.account_id(), alice.account_id());
    assert_eq!(alice_restored.active_cert_seq(), alice.active_cert_seq());
    assert!(alice_restored.has_pending_cert());
    assert_eq!(
        alice_restored.pending_cert().unwrap().cert_seq(),
        alice.pending_cert().unwrap().cert_seq()
    );
    assert_eq!(
        alice_restored.peer_slot_id(&bob.account_id()),
        alice.peer_slot_id(&bob.account_id())
    );
    assert_eq!(
        alice_restored
            .peer_pin(&bob.account_id())
            .unwrap()
            .highest_cert_seq,
        1
    );

    // 2. JSON round-trip of Bob's ClientState + both SessionStates!
    let bob_json = serde_json::to_string(bob.state()).expect("json encode bob");
    let bob_restored_state: session::ClientState =
        serde_json::from_str(&bob_json).expect("json decode bob");
    let mut bob_restored = Client::restore(env.handshake.clone(), bob_restored_state)
        .with_clock(env.clock.server_clock());
    assert_eq!(bob_restored.current_opk_count(), bob.current_opk_count());
    assert_eq!(
        bob_restored
            .peer_pin(&alice.account_id())
            .unwrap()
            .highest_cert_seq,
        1
    );

    let alice_sess_pc = postcard::to_allocvec(alice_sess.state()).expect("postcard encode sess");
    let alice_sess_state: session::SessionState =
        postcard::from_bytes(&alice_sess_pc).expect("postcard decode sess");
    let mut alice_sess_restored = Session::restore(env.mailbox.clone(), alice_sess_state);
    assert_eq!(alice_sess_restored.pending_register_grants().len(), 1);

    let bob_sess_json = serde_json::to_string(bob_sess.state()).expect("json encode bob sess");
    let bob_sess_state: session::SessionState =
        serde_json::from_str(&bob_sess_json).expect("json decode bob sess");
    let mut bob_sess_restored = Session::restore(env.mailbox.clone(), bob_sess_state);

    // Restored sessions continue chatting seamlessly across turns!
    let d1 = env
        .send_and_receive(
            &mut bob_sess_restored,
            &mut alice,
            &mut alice_sess_restored,
            b"bob-after-json-restore",
        )
        .await;
    assert_eq!(d1.content, b"bob-after-json-restore");

    let d2 = env
        .send_and_receive(
            &mut alice_sess_restored,
            &mut bob_restored,
            &mut bob_sess_restored,
            b"alice-after-postcard-restore",
        )
        .await;
    assert_eq!(d2.content, b"alice-after-postcard-restore");
}

#[cfg(feature = "prost")]
#[tokio::test]
async fn client_and_session_state_roundtrip_prost_and_strict_ad_validation() {
    use prost::Message as _;
    use session::proto;

    let env = TestEnv::new();
    let mut alice = env.published_client(alice_root(), 8).await;
    let mut bob = env.published_client(bob_root(), 8).await;

    let (alice_sess, bob_sess, _) = env
        .establish_session(&mut alice, &mut bob, b"before-prost")
        .await;

    // Stage pending rotation on Alice so `{active, pending}` + `pending_notify_key` round-trip.
    let prepared = alice.prepare_cert_rotation(None).unwrap();
    let signed = prepared.sign_with_root(alice_root()).unwrap();
    let _ = alice.stage_pending_cert(AUDIENCE, signed, false).unwrap();

    // ClientState prost round-trip.
    let alice_pb = proto::ClientState::from(alice.state());
    let alice_bytes = alice_pb.encode_to_vec();
    let alice_pb_dec = proto::ClientState::decode(alice_bytes.as_slice()).expect("decode pb");
    let alice_restored_state =
        session::ClientState::try_from(&alice_pb_dec).expect("restore client prost");
    let alice_restored = Client::restore(env.handshake.clone(), alice_restored_state)
        .with_clock(env.clock.server_clock());
    assert_eq!(alice_restored.account_id(), alice.account_id());
    assert!(alice_restored.has_pending_cert());
    assert_eq!(
        alice_restored.peer_slot_id(&bob.account_id()),
        alice.peer_slot_id(&bob.account_id())
    );

    // SessionState prost round-trip (initiator AND responder).
    let alice_sess_pb = proto::SessionState::from(alice_sess.state());
    let alice_sess_bytes = alice_sess_pb.encode_to_vec();
    let alice_sess_pb_dec = proto::SessionState::decode(alice_sess_bytes.as_slice()).unwrap();
    let mut alice_sess_restored = Session::restore(
        env.mailbox.clone(),
        session::SessionState::try_from(&alice_sess_pb_dec).expect("restore alice sess prost"),
    );

    let bob_sess_pb = proto::SessionState::from(bob_sess.state());
    let bob_sess_bytes = bob_sess_pb.encode_to_vec();
    let bob_sess_pb_dec = proto::SessionState::decode(bob_sess_bytes.as_slice()).unwrap();
    let mut bob_sess_restored = Session::restore(
        env.mailbox.clone(),
        session::SessionState::try_from(&bob_sess_pb_dec).expect("restore bob sess prost"),
    );

    let dec = env
        .send_and_receive(
            &mut alice_sess_restored,
            &mut bob,
            &mut bob_sess_restored,
            b"prost-roundtrip-works",
        )
        .await;
    assert_eq!(dec.content, b"prost-roundtrip-works");

    // -------------------------------------------------------------------------
    // Strict `AD == 128 B` role-ordered validation on SessionState restore!
    // -------------------------------------------------------------------------
    // 1. Flip `initiated_by_me` without changing AD (swaps initiator/responder roles) -> REJECTED!
    let mut swapped_role = proto::SessionState::from(alice_sess.state());
    swapped_role.role = 3 - swapped_role.role;
    let err = session::SessionState::try_from(&swapped_role)
        .expect_err("swapped initiated_by_me role vs AD must be rejected");
    assert_eq!(err.kind(), ErrorKind::MalformedState);

    let mut retired = Session::restore(
        env.mailbox.clone(),
        session::SessionState::try_from(&proto::SessionState::from(alice_sess.state())).unwrap(),
    );
    retired.retire();
    let archived = proto::SessionState::from(retired.state());
    assert_eq!(archived.others[0].role, session::Role::Initiator as i32);
    for invalid in [0, session::Role::Responder as i32] {
        let mut bad = archived.clone();
        bad.others[0].role = invalid;
        assert_eq!(
            session::SessionState::try_from(&bad).unwrap_err().kind(),
            ErrorKind::MalformedState
        );
    }
    let mut missing = proto::ClientState::from(alice.state());
    missing.manifest_bindings[0].spk_id.clear();
    assert_eq!(
        session::ClientState::try_from(&missing).unwrap_err().kind(),
        ErrorKind::MalformedState
    );

    // 2. Truncate `Party.associated_data` (len != 128) -> REJECTED!
    let mut bad_ad_len = proto::SessionState::from(alice_sess.state());
    bad_ad_len
        .party
        .as_mut()
        .unwrap()
        .associated_data
        .truncate(64);
    let err =
        session::SessionState::try_from(&bad_ad_len).expect_err("non-128-byte AD must be rejected");
    assert_eq!(err.kind(), ErrorKind::MalformedState);

    // 3. Swap `peer_root_pk` to Carol's root key (AD responder_account_id mismatch) -> REJECTED!
    let mut wrong_peer = proto::SessionState::from(alice_sess.state());
    wrong_peer.peer_root_pk = carol_root().public_key().as_bytes().to_vec();
    let err = session::SessionState::try_from(&wrong_peer)
        .expect_err("mismatched peer_root_pk vs AD must be rejected");
    assert_eq!(err.kind(), ErrorKind::MalformedState);

    // 4. Tamper `AD` header bytes -> REJECTED!
    let mut bad_ad_bytes = proto::SessionState::from(alice_sess.state());
    bad_ad_bytes.party.as_mut().unwrap().associated_data[0] ^= 0xFF;
    let err =
        session::SessionState::try_from(&bad_ad_bytes).expect_err("corrupted AD must be rejected");
    assert_eq!(err.kind(), ErrorKind::MalformedState);

    // 5. Duplicate peer pins in ClientState -> REJECTED!
    let mut dup_pins = proto::ClientState::from(alice.state());
    let first_pin = dup_pins.peer_pins[0].clone();
    dup_pins.peer_pins.push(first_pin);
    let err = session::ClientState::try_from(&dup_pins)
        .expect_err("duplicate peer_pins must be rejected");
    assert_eq!(err.kind(), ErrorKind::MalformedState);

    // 6. Out-of-range safe integer counter -> REJECTED!
    let mut bad_counter = proto::ClientState::from(alice.state());
    bad_counter.manifest_seq = protocol::MAX_SAFE_INTEGER + 1;
    let err = session::ClientState::try_from(&bad_counter)
        .expect_err("counter > MAX_SAFE_INTEGER must be rejected");
    assert_eq!(err.kind(), ErrorKind::MalformedState);
}

#[cfg(feature = "serde")]
#[tokio::test]
async fn serde_rejects_malformed_ad_and_oversized_collections() {
    let env = TestEnv::new();
    let mut alice = env.published_client(alice_root(), 4).await;
    let mut bob = env.published_client(bob_root(), 4).await;
    let (alice_sess, _, _) = env
        .establish_session(&mut alice, &mut bob, b"ad-test")
        .await;

    // Flip `initiated_by_me` inside JSON SessionState -> must fail `try_from` AD role check!
    let mut val: serde_json::Value = serde_json::to_value(alice_sess.state()).expect("to_value");
    let active = val.get_mut("active").unwrap().as_object_mut().unwrap();
    active.insert("role".into(), serde_json::Value::String("Responder".into()));
    let json = serde_json::to_string(&val).unwrap();
    let res: Result<session::SessionState, _> = serde_json::from_str(&json);
    assert!(
        res.is_err(),
        "serde SessionState must reject flipped initiated_by_me vs 128B AD"
    );

    // Oversized `processed_initial_digests` (> MAX_PROCESSED_INITIAL_DIGESTS) rejected by bounded deserializer!
    let mut cval: serde_json::Value = serde_json::to_value(alice.state()).expect("to_value client");
    let oversized: Vec<Vec<u8>> = (0..=session::MAX_PROCESSED_INITIAL_DIGESTS)
        .map(|i| vec![(i & 0xFF) as u8; 64])
        .collect();
    cval.as_object_mut().unwrap().insert(
        "processed_initial_digests".into(),
        serde_json::to_value(oversized).unwrap(),
    );
    let bad_client_json = serde_json::to_string(&cval).unwrap();
    let bad_client: Result<session::ClientState, _> = serde_json::from_str(&bad_client_json);
    assert!(
        bad_client.is_err(),
        "serde ClientState must reject oversized processed_initial_digests"
    );
}

#[tokio::test]
async fn debug_redacts_all_secret_material_and_plaintexts() {
    let env = TestEnv::new();
    let mut alice = env.published_client(alice_root(), 4).await;
    let mut bob = env.published_client(bob_root(), 4).await;

    let (mut alice_sess, mut bob_sess, _) = env
        .establish_session(&mut alice, &mut bob, b"TOP_SECRET_INIT_PLAINTEXT")
        .await;

    let secret_plaintext = b"SUPER_SECRET_CHAT_MESSAGE_9911";
    let sealed = alice_sess.encrypt(secret_plaintext).unwrap();
    alice_sess.push_v3(&sealed).await.unwrap();
    let envs = env.fetch_all_and_ack(&mut bob).await;
    let dec = bob_sess
        .decrypt_envelope(envs[0].message.as_ref().unwrap())
        .unwrap();

    let prepared = alice.prepare_cert_rotation(None).unwrap();
    let prepared_dbg = format!("{prepared:?}");
    let signed = prepared.sign_with_root(alice_root()).unwrap();
    let signed_dbg = format!("{signed:?}");
    let _ = alice.stage_pending_cert(AUDIENCE, signed, false).unwrap();

    let client_dbg = format!("{alice:?}");
    let state_dbg = format!("{:?}", alice.state());
    let sess_dbg = format!("{alice_sess:?}");
    let sess_state_dbg = format!("{:?}", alice_sess.state());
    let sealed_dbg = format!("{sealed:?}");
    let dec_dbg = format!("{dec:?}");

    // Ensure decrypted plaintext NEVER appears in Debug output!
    assert!(!dec_dbg.contains("SUPER_SECRET"));
    assert!(!dec_dbg.contains(&format!("{secret_plaintext:?}")));
    assert!(!sealed_dbg.contains("SUPER_SECRET"));

    // Ensure secret fields are redacted across Client / Session / Rotation Debug impls.
    assert!(!client_dbg.contains("active_op_key"));
    assert!(!state_dbg.contains("peer_slot_key"));
    assert!(!state_dbg.contains(" notify_key:"));
    assert!(state_dbg.contains("has_pending_notify_key: true"));
    assert!(!prepared_dbg.contains("op_key"));
    assert!(!signed_dbg.contains("op_key"));
    assert!(!sess_dbg.contains("send_write_token"));
    assert!(!sess_state_dbg.contains("send_write_token"));

    #[cfg(feature = "prost")]
    {
        let pb_c = session::proto::ClientState::from(alice.state());
        let pb_s = session::proto::SessionState::from(alice_sess.state());
        let pb_c_dbg = format!("{pb_c:?}");
        let pb_s_dbg = format!("{pb_s:?}");
        assert!(!pb_c_dbg.contains("active_op_key_seed"));
        assert!(!pb_c_dbg.contains("peer_slot_key"));
        assert!(!pb_s_dbg.contains("send_write_token"));
    }
}

#[cfg(all(feature = "prost", feature = "serde"))]
#[tokio::test]
async fn persistence_parity_duplicate_replacement_sequence_and_grant_lifecycle() {
    use prost::Message as _;
    use protocol::content::Hello;
    use session::{PendingGrant, Sealed, proto};

    let env = TestEnv::new();
    let mut alice = env.published_client(alice_root(), 2).await;
    let mut bob = env.published_client(bob_root(), 2).await;

    // 1. Protobuf vs serde parity: missing prekeys rejected, legacy relay_cert_seq == 0
    //    normalized identically, and max_batch_id >= prekeys.next_batch_id() rejected.
    let mut no_prekeys = proto::ClientState::from(alice.state());
    no_prekeys.prekeys = None;
    assert_eq!(
        session::ClientState::try_from(&no_prekeys)
            .unwrap_err()
            .kind(),
        ErrorKind::MalformedState
    );

    let mut legacy_pb = proto::ClientState::from(alice.state());
    legacy_pb.relay_cert_seq = 0;
    let from_pb = session::ClientState::try_from(&legacy_pb).expect("legacy prost restore");

    let mut legacy_json: serde_json::Value = serde_json::to_value(alice.state()).unwrap();
    legacy_json["relay_cert_seq"] = serde_json::json!(0);
    let from_json: session::ClientState =
        serde_json::from_value(legacy_json.clone()).expect("legacy json restore");

    let mut missing_field_json = legacy_json;
    missing_field_json
        .as_object_mut()
        .unwrap()
        .remove("relay_cert_seq");
    let from_missing_json: session::ClientState =
        serde_json::from_value(missing_field_json).expect("legacy json missing relay_cert_seq");

    let expected_seq = alice.active_cert_seq();
    assert!(expected_seq > 0);
    assert_eq!(
        proto::ClientState::from(&from_pb).relay_cert_seq,
        expected_seq
    );
    assert_eq!(
        proto::ClientState::from(&from_json).relay_cert_seq,
        expected_seq
    );
    assert_eq!(
        proto::ClientState::from(&from_missing_json).relay_cert_seq,
        expected_seq
    );

    let mut bad_wm_pb = proto::ClientState::from(alice.state());
    bad_wm_pb.max_batch_id = Some(999);
    assert_eq!(
        session::ClientState::try_from(&bad_wm_pb)
            .unwrap_err()
            .kind(),
        ErrorKind::MalformedState
    );
    let mut bad_wm_json: serde_json::Value = serde_json::to_value(alice.state()).unwrap();
    bad_wm_json["max_batch_id"] = serde_json::json!(999);
    assert!(serde_json::from_value::<session::ClientState>(bad_wm_json).is_err());

    // 2. Pending initiator (`pending_outbound.is_some()`) with empty initial_message rejected in
    //    BOTH prost and serde, and `Sealed::try_push_v3_request` / `Sealed::from_persisted_parts`
    //    reject corrupt carried initials.
    let pending_alice = alice
        .prepare_initiate_v3(AUDIENCE, &bob.root_pk(), b"pending-hi", env.mailbox.clone())
        .await
        .unwrap()
        .session;
    let mut empty_init_pb = proto::SessionState::from(pending_alice.state());
    assert!(!empty_init_pb.known_by_peer);
    assert!(empty_init_pb.pending_outbound_handshake.is_some());
    empty_init_pb.initial_message.clear();
    assert_eq!(
        session::SessionState::try_from(&empty_init_pb)
            .unwrap_err()
            .kind(),
        ErrorKind::MalformedState
    );
    let mut empty_init_json: serde_json::Value =
        serde_json::to_value(pending_alice.state()).unwrap();
    empty_init_json["active"]["initial_message"] = serde_json::json!([]);
    assert!(serde_json::from_value::<session::SessionState>(empty_init_json).is_err());

    let (mut alice_sess, mut bob_sess, _) =
        env.establish_session(&mut alice, &mut bob, b"hi").await;

    let sealed_ok = alice_sess.encrypt(b"hello-world").unwrap();
    assert!(sealed_ok.try_push_v3_request(&bob.account_id()).is_ok());
    let mut corrupt_sealed = sealed_ok.clone();
    corrupt_sealed.initial_message = Some(bytes::Bytes::from_static(b"not-valid-initial"));
    assert_eq!(
        corrupt_sealed
            .try_push_v3_request(&bob.account_id())
            .unwrap_err()
            .kind(),
        ErrorKind::MalformedState
    );
    assert_eq!(
        Sealed::from_persisted_parts(
            corrupt_sealed.message.clone(),
            corrupt_sealed.write_token.clone(),
            corrupt_sealed.initial_message.clone(),
        )
        .unwrap_err()
        .kind(),
        ErrorKind::MalformedState
    );

    // 3. Duplicate active session replacement is a no-op that preserves ratchet progress,
    //    and reactivating an archived session returns StaleSession.
    let stale_copy = Session::restore(
        env.mailbox.clone(),
        session::SessionState::try_from(&proto::SessionState::from(alice_sess.state())).unwrap(),
    );
    // Advance Alice's ratchet by receiving a reply from Bob.
    let dec_a = env
        .send_and_receive(&mut bob_sess, &mut alice, &mut alice_sess, b"bob-reply")
        .await;
    assert_eq!(dec_a.content, b"bob-reply");
    assert!(alice_sess.is_known_by_peer());

    let stale_copy_for_keep = Session::restore(
        env.mailbox.clone(),
        session::SessionState::try_from(&proto::SessionState::from(stale_copy.state())).unwrap(),
    );
    // Re-merging `stale_copy` of the SAME active session MUST NOT rewind `known_by_peer` or archive a duplicate!
    assert!(!alice_sess.accept_replacement(stale_copy).unwrap());
    assert!(alice_sess.is_known_by_peer());
    assert_eq!(alice_sess.earlier_inbound_token_hashes().count(), 0);
    // And `newer.keep(older_copy)` of the SAME active session MUST fail with StaleSession without
    // replacing `alice_sess`'s progressed ratchet!
    assert_eq!(
        alice_sess.keep(stale_copy_for_keep).unwrap_err().kind(),
        ErrorKind::StaleSession
    );
    assert!(alice_sess.is_known_by_peer());
    assert_eq!(alice_sess.earlier_inbound_token_hashes().count(), 0);

    // After retiring `alice_sess` (archiving it), passing a copy of that archived session returns StaleSession.
    let archived_copy = Session::restore(
        env.mailbox.clone(),
        session::SessionState::try_from(&proto::SessionState::from(alice_sess.state())).unwrap(),
    );
    let active_hash = alice_sess.active_inbound_token_hash().unwrap();
    alice_sess
        .queue_pending_grant(PendingGrant {
            token_hash: active_hash,
            grant_version: 1,
            pin_active: true,
        })
        .unwrap();
    alice_sess.retire();
    // `retire()` demotes `pin_active = false` on the archived session's pending grant!
    assert_eq!(alice_sess.pending_register_grants().len(), 1);
    assert!(!alice_sess.pending_register_grants()[0].pin_active);
    assert_eq!(
        alice_sess
            .accept_replacement(archived_copy)
            .unwrap_err()
            .kind(),
        ErrorKind::StaleSession
    );

    // 4. `discard_active()` drops pending grants targeting the discarded unarchived session.
    let mut fresh_sess = alice
        .initiate_v3(AUDIENCE, &bob.root_pk(), b"fresh", env.mailbox.clone())
        .await
        .unwrap();
    let fresh_hash = fresh_sess.active_inbound_token_hash().unwrap();
    fresh_sess
        .queue_pending_grant(PendingGrant {
            token_hash: fresh_hash,
            grant_version: 2,
            pin_active: true,
        })
        .unwrap();
    fresh_sess.discard_active();
    assert!(fresh_sess.pending_register_grants().is_empty());
    // Drain the unused `fresh` initial from Bob's inbox before section 5.
    let drain = bob.list_initial_messages_v3(AUDIENCE, 0, 0).await.unwrap();
    let drain_ids: Vec<u64> = drain.messages.iter().map(|m| m.id).collect();
    if !drain_ids.is_empty() {
        bob.ack_initial_messages_v3(AUDIENCE, drain_ids)
            .await
            .unwrap();
    }

    // 5. `try_allocate_session_seq` fails with `CounterExhausted` at `MAX_SAFE_INTEGER`,
    //    and responder `check_peer_hello` accepts its own initial Hello only once.
    let mut seq_pb = proto::SessionState::from(bob_sess.state());
    seq_pb.next_session_seq = protocol::MAX_SAFE_INTEGER;
    let mut max_seq_sess = Session::restore(
        env.mailbox.clone(),
        session::SessionState::try_from(&seq_pb).unwrap(),
    );
    assert_eq!(
        max_seq_sess.try_allocate_session_seq().unwrap_err().kind(),
        ErrorKind::CounterExhausted
    );
    assert_eq!(
        max_seq_sess.try_make_hello("Bob").unwrap_err().kind(),
        ErrorKind::CounterExhausted
    );

    let hello_seq_1 = Hello {
        name: "Alice".into(),
        pq_capable: true,
        max_version: protocol::PROTOCOL_VERSION,
        session_seq: 1,
        offered_suites: vec![protocol::PROTOCOL_VERSION],
        pq_ratchet_capable: true,
    };
    let hello_bytes = protocol::content::Content {
        kind: Some(protocol::content::Kind::Hello(hello_seq_1.clone())),
        ..Default::default()
    }
    .encode_to_vec();
    let (mut alice_h, mut bob_h, _) = env
        .establish_session(&mut alice, &mut bob, &hello_bytes)
        .await;
    // First check accepts the responder's own initial Hello; second check with equal seq rejects!
    assert!(bob_h.check_peer_hello(&hello_seq_1));
    assert!(!bob_h.check_peer_hello(&hello_seq_1));
    assert_eq!(bob_h.active_peer_session_seq(), 1);

    // Checking a fresh replacement responder session's Hello BEFORE `accept_replacement()` must
    // preserve `active_peer_session_seq()` so replacement still succeeds (not `StaleSession`),
    // and must NOT allow the same Hello to be accepted a second time after the merge.
    let hello_seq_2 = Hello {
        name: "Alice".into(),
        pq_capable: true,
        max_version: protocol::PROTOCOL_VERSION,
        session_seq: 2,
        offered_suites: vec![protocol::PROTOCOL_VERSION],
        pq_ratchet_capable: true,
    };
    let hello2_bytes = protocol::content::Content {
        kind: Some(protocol::content::Kind::Hello(hello_seq_2.clone())),
        ..Default::default()
    }
    .encode_to_vec();
    let (_alice_h2, mut bob_h2, _) = env
        .establish_session(&mut alice, &mut bob, &hello2_bytes)
        .await;
    assert!(bob_h2.check_peer_hello(&hello_seq_2));
    assert!(!bob_h2.check_peer_hello(&hello_seq_2));
    assert_eq!(bob_h2.active_peer_session_seq(), 2);
    assert!(bob_h.accept_replacement(bob_h2).unwrap());
    assert_eq!(bob_h.peer_session_seq(), 2);
    assert_eq!(bob_h.active_peer_session_seq(), 2);
    assert!(!bob_h.check_peer_hello(&hello_seq_2));

    // 6. Restarting a responder session (via either prost or serde) MUST NOT re-open the
    //    one-time equal-sequence exception for `check_peer_hello`, even if `check_peer_hello`
    //    was never called before persistence!
    let hello_seq_3 = Hello {
        name: "Alice".into(),
        pq_capable: true,
        max_version: protocol::PROTOCOL_VERSION,
        session_seq: 3,
        offered_suites: vec![protocol::PROTOCOL_VERSION],
        pq_ratchet_capable: true,
    };
    let hello3_bytes = protocol::content::Content {
        kind: Some(protocol::content::Kind::Hello(hello_seq_3.clone())),
        ..Default::default()
    }
    .encode_to_vec();
    let (_alice_h3, bob_h3_unchecked, _) = env
        .establish_session(&mut alice, &mut bob, &hello3_bytes)
        .await;
    // Restore via prost WITHOUT calling `check_peer_hello` first: equal seq 3 MUST be rejected,
    // while strictly newer seq 4 is accepted.
    let pb_h3 = proto::SessionState::from(bob_h3_unchecked.state());
    let mut bob_h3_prost = Session::restore(
        env.mailbox.clone(),
        session::SessionState::try_from(&pb_h3).unwrap(),
    );
    assert!(!bob_h3_prost.check_peer_hello(&hello_seq_3));
    let mut hello_seq_4 = hello_seq_3.clone();
    hello_seq_4.session_seq = 4;
    assert!(bob_h3_prost.check_peer_hello(&hello_seq_4));

    // Also restore AFTER `check_peer_hello` was called once: equal seq 3 remains rejected.
    let mut bob_h3_checked = bob_h3_unchecked;
    assert!(bob_h3_checked.check_peer_hello(&hello_seq_3));
    assert!(!bob_h3_checked.check_peer_hello(&hello_seq_3));
    let pb_h3_after = proto::SessionState::from(bob_h3_checked.state());
    let mut bob_h3_prost_after = Session::restore(
        env.mailbox.clone(),
        session::SessionState::try_from(&pb_h3_after).unwrap(),
    );
    assert!(!bob_h3_prost_after.check_peer_hello(&hello_seq_3));

    // Persisted responder with `active.peer_session_seq > peer_session_seq` MUST fail restore.
    let mut bad_responder_pb = pb_h3_after.clone();
    bad_responder_pb.peer_session_seq = 2;
    assert_eq!(
        session::SessionState::try_from(&bad_responder_pb)
            .unwrap_err()
            .kind(),
        ErrorKind::MalformedState
    );

    #[cfg(feature = "serde")]
    {
        let pc_h3 = postcard::to_allocvec(bob_h3_checked.state()).unwrap();
        let restored_state: session::SessionState = postcard::from_bytes(&pc_h3).unwrap();
        let mut bob_h3_serde = Session::restore(env.mailbox.clone(), restored_state);
        assert!(!bob_h3_serde.check_peer_hello(&hello_seq_3));
        assert!(bob_h3_serde.check_peer_hello(&hello_seq_4));
    }
    let _ = &mut alice_h;
}

#[cfg(feature = "prost")]
#[tokio::test]
async fn pending_mutation_validation_and_x3dh_persistence_errors() {
    use session::proto;

    let env = TestEnv::new();
    let mut alice = env.client_from_root(alice_root());

    // 1. Stage a pending PublishSpk (gen 1 + 2 OPKs) and verify valid prost/serde roundtrip,
    //    then tamper local prekeys & manifest bindings and assert BOTH codecs reject restore!
    let _prepared = alice.prepare_publish_v3(AUDIENCE, 2).unwrap();
    assert!(alice.pending_request().unwrap().is_some());

    let valid_pb = proto::ClientState::from(alice.state());
    assert!(session::ClientState::try_from(&valid_pb).is_ok());

    // 1a. Dropping the local prekey generation MUST fail prost restore with MalformedState.
    let mut missing_spk_pb = valid_pb.clone();
    missing_spk_pb.prekeys.as_mut().unwrap().generations.clear();
    assert_eq!(
        session::ClientState::try_from(&missing_spk_pb)
            .unwrap_err()
            .kind(),
        ErrorKind::MalformedState
    );

    // 1b. Dropping the staged manifest binding MUST fail prost restore with MalformedState.
    let mut missing_binding_pb = valid_pb.clone();
    missing_binding_pb.manifest_bindings.clear();
    assert_eq!(
        session::ClientState::try_from(&missing_binding_pb)
            .unwrap_err()
            .kind(),
        ErrorKind::MalformedState
    );

    // 1c. Dropping the staged initial OPK batch (when no OPKs were consumed) MUST fail prost restore.
    let mut missing_batch_pb = valid_pb.clone();
    missing_batch_pb.prekeys.as_mut().unwrap().generations[0]
        .opk_batches
        .clear();
    assert_eq!(
        session::ClientState::try_from(&missing_batch_pb)
            .unwrap_err()
            .kind(),
        ErrorKind::MalformedState
    );

    // 1d. Serde restore (JSON) MUST enforce the exact same pending-mutation cross-checks!
    #[cfg(feature = "serde")]
    {
        let mut json_val: serde_json::Value = serde_json::to_value(alice.state()).unwrap();
        assert!(serde_json::from_value::<session::ClientState>(json_val.clone()).is_ok());

        let mut no_bindings = json_val.clone();
        no_bindings["manifest_bindings"] = serde_json::json!([]);
        assert!(serde_json::from_value::<session::ClientState>(no_bindings).is_err());

        let mut no_prekeys = json_val.clone();
        no_prekeys["prekeys"]["generations"] = serde_json::json!([]);
        assert!(serde_json::from_value::<session::ClientState>(no_prekeys).is_err());

        json_val["prekeys"]["generations"][0]["opk_batches"] = serde_json::json!([]);
        assert!(serde_json::from_value::<session::ClientState>(json_val).is_err());
    }

    // 2. Malformed persisted x3dh account_id, signer key, and batch_sig lengths inside
    //    `session::proto::ClientState` MUST map to `ErrorKind::MalformedState` (not `InvalidKeys`).
    let mut bad_account = valid_pb.clone();
    bad_account.prekeys.as_mut().unwrap().generations[0].account_id = vec![0x11; 5];
    assert_eq!(
        session::ClientState::try_from(&bad_account)
            .unwrap_err()
            .kind(),
        ErrorKind::MalformedState
    );

    let mut bad_signer = valid_pb.clone();
    bad_signer.prekeys.as_mut().unwrap().generations[0].opk_batches[0].signer = vec![0x22; 5];
    assert_eq!(
        session::ClientState::try_from(&bad_signer)
            .unwrap_err()
            .kind(),
        ErrorKind::MalformedState
    );

    let mut bad_sig = valid_pb.clone();
    bad_sig.prekeys.as_mut().unwrap().generations[0].opk_batches[0].batch_sig = vec![0x33; 5];
    assert_eq!(
        session::ClientState::try_from(&bad_sig).unwrap_err().kind(),
        ErrorKind::MalformedState
    );

    // 3. Pending Refill cross-checks against local OPK batch inventory on restore.
    let mut published = env.published_client(bob_root(), 2).await;
    let _refill = published.prepare_refill_v3(AUDIENCE, 2).unwrap();
    let refill_pb = proto::ClientState::from(published.state());
    assert!(session::ClientState::try_from(&refill_pb).is_ok());

    let mut missing_refill_batch = refill_pb.clone();
    missing_refill_batch.prekeys.as_mut().unwrap().generations[0]
        .opk_batches
        .pop();
    assert_eq!(
        session::ClientState::try_from(&missing_refill_batch)
            .unwrap_err()
            .kind(),
        ErrorKind::MalformedState
    );

    // 3b. Generation-wide `any_opk_consumed == true` (e.g. from batch 1) MUST NOT excuse a
    //     missing newly staged refill batch 2!
    let mut consumed_missing_batch = missing_refill_batch.clone();
    consumed_missing_batch.prekeys.as_mut().unwrap().generations[0].any_opk_consumed = Some(true);
    assert_eq!(
        session::ClientState::try_from(&consumed_missing_batch)
            .unwrap_err()
            .kind(),
        ErrorKind::MalformedState
    );

    // 3c. Altering a leaf inside the pending refill request while preserving leaf_count and
    //     declared merkle_root (so `effect_digest` is unchanged) MUST fail restore.
    let mut tampered_leaf_pb = refill_pb.clone();
    {
        use prost::Message as _;
        let pending_proto = tampered_leaf_pb.pending_mutation.as_mut().unwrap();
        let mut req = protocol::handshake_v3::RefillPrekeysV3Request::decode(
            pending_proto.request.as_slice(),
        )
        .unwrap();
        req.batch.as_mut().unwrap().leaves[0].opk_ek = bytes::Bytes::from(vec![0x77; 1568]);
        pending_proto.request = req.encode_to_vec();
    }
    assert_eq!(
        session::ClientState::try_from(&tampered_leaf_pb)
            .unwrap_err()
            .kind(),
        ErrorKind::MalformedState
    );

    // 4. Foreign-account local prekey generation MUST fail ClientState restore.
    let mut foreign_acct_pb = valid_pb.clone();
    foreign_acct_pb.prekeys.as_mut().unwrap().generations[0].account_id =
        bob_root().public_key().account_id().as_bytes().to_vec();
    assert_eq!(
        session::ClientState::try_from(&foreign_acct_pb)
            .unwrap_err()
            .kind(),
        ErrorKind::MalformedState
    );

    // 5. Recovery-tombstone compatibility: a persisted expired pending Rotate whose unpublished
    //    generation and manifest binding were already popped (with `relay_cert_seq != 0` and
    //    `max_batch_id == None`) MUST remain readable on restore (both prost & serde), while
    //    `pending_request()` MUST refuse retransmission!
    let mut rot_client = env.published_client(carol_root(), 2).await;
    let rot_prep = rot_client.prepare_cert_rotation(None).unwrap();
    let rot_signed = rot_prep.sign_with_root(carol_root()).unwrap();
    let _rot_staged = rot_client
        .stage_pending_cert_with_new_generation(AUDIENCE, rot_signed, 0, true)
        .unwrap();
    let mut tombstone_pb = proto::ClientState::from(rot_client.state());
    tombstone_pb.max_batch_id = None; // recovery mode (`relay_cert_seq == 1`)
    tombstone_pb.prekeys.as_mut().unwrap().generations.pop(); // unpublished gen 2 popped
    tombstone_pb.manifest_bindings.pop(); // staged gen 2 manifest binding popped
    let restored_tombstone = session::ClientState::try_from(&tombstone_pb)
        .expect("historical recovery tombstone snapshot must remain readable");
    let tombstone_client = Client::restore(env.handshake.clone(), restored_tombstone)
        .with_clock(env.clock.server_clock());
    assert!(tombstone_client.has_pending_cert());
    assert_eq!(
        tombstone_client.pending_request().unwrap_err().kind(),
        ErrorKind::MalformedState
    );

    // 6. Refill receipt reporting a changed `notify_key_gen` MUST be rejected as InvalidResponse.
    let mut bad_notify_receipt = published
        .transmit_refill_v3(&_refill.request)
        .await
        .unwrap();
    bad_notify_receipt.notify_key_gen += 1;
    assert_eq!(
        published
            .apply_mutation_receipt(&bad_notify_receipt)
            .unwrap_err()
            .kind(),
        ErrorKind::InvalidResponse
    );

    // 7. At the 145-entry `MAX_STORED_MANIFEST_DIGESTS` cap, inserting a newly discovered
    //    confirmed manifest during reconciliation MUST NOT evict the active pending mutation's
    //    staged manifest binding!
    let mut full_pb = valid_pb.clone();
    let live_spk_id = full_pb.manifest_bindings[0].spk_id.clone();
    for idx in 1..session::MAX_STORED_MANIFEST_DIGESTS {
        let mut digest = [0u8; 64];
        digest[0] = (idx & 0xff) as u8;
        digest[1] = ((idx >> 8) & 0xff) as u8;
        digest[63] = 0xAA;
        full_pb.manifest_bindings.push(proto::ManifestBinding {
            digest: digest.to_vec(),
            spk_id: live_spk_id.clone(),
            confirmed: true,
        });
    }
    assert_eq!(
        full_pb.manifest_bindings.len(),
        session::MAX_STORED_MANIFEST_DIGESTS
    );
    // Keep the pending binding at index 0 (oldest!) with `confirmed = false`, so an unprotected
    // evictor would pick index 0 (`(retained=true, Staged)` priority 2) ahead of all 144 confirmed
    // entries (priority 3). Reconciling a newly discovered confirmed manifest from a competing
    // rotation MUST preserve the pending binding so `ClientState::validate()` and `pending_request()`
    // remain valid.
    let mut full_client = Client::restore(
        env.handshake.clone(),
        session::ClientState::try_from(&full_pb).unwrap(),
    )
    .with_clock(env.clock.server_clock());
    let competing_cert = pq_identity::DelegationCert::sign_with_default_ttl(
        alice_root(),
        &pq_identity::OpSecretKey::from_seed(&[0x99; 32]).public_key(),
        &pq_identity::IkKemSecretKey::from_seed(&[0x88; 64]).public_key(),
        5,
        env.clock.now(),
    )
    .unwrap();
    let competing_op = pq_identity::OpSecretKey::from_seed(&[0x99; 32]);
    let mut competing_manifest = protocol::handshake_v3::CapabilityManifestV3 {
        version: protocol::PROTOCOL_VERSION,
        audience: AUDIENCE.to_string(),
        account_id: bytes::Bytes::copy_from_slice(alice.account_id().as_bytes()),
        cert_seq: 5,
        manifest_seq: 10,
        generation: 1,
        issued_at: env.clock.now(),
        expires_at: env.clock.now() + session::DEFAULT_MANIFEST_TTL_MS,
        spk_id: bytes::Bytes::copy_from_slice(&live_spk_id),
        signature: bytes::Bytes::new(),
    };
    competing_manifest.sign(&competing_op).unwrap();
    let public_resp = protocol::handshake_v3::GetManifestV3Response {
        cert_seq: 5,
        revoked_before_seq: 0,
        cert: Some((&competing_cert).into()),
        manifest: Some(competing_manifest),
        requested_cert: None,
    };
    let _ = full_client
        .reconcile_with_manifest_v3(&public_resp, AUDIENCE)
        .unwrap();
    assert!(full_client.state().validate().is_ok());
    assert!(full_client.pending_request().unwrap().is_some());
}
