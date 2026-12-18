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

    // 2. Unconfirmed initiator with empty initial_message rejected in BOTH prost and serde,
    //    and `Sealed::try_push_v3_request` / `Sealed::from_persisted_parts` reject corrupt carried initials.
    let (mut alice_sess, mut bob_sess, _) =
        env.establish_session(&mut alice, &mut bob, b"hi").await;
    let mut empty_init_pb = proto::SessionState::from(alice_sess.state());
    assert!(!empty_init_pb.known_by_peer);
    empty_init_pb.initial_message.clear();
    assert_eq!(
        session::SessionState::try_from(&empty_init_pb)
            .unwrap_err()
            .kind(),
        ErrorKind::MalformedState
    );
    let mut empty_init_json: serde_json::Value = serde_json::to_value(alice_sess.state()).unwrap();
    empty_init_json["active"]["initial_message"] = serde_json::json!([]);
    assert!(serde_json::from_value::<session::SessionState>(empty_init_json).is_err());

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
    let _ = &mut alice_h;
}
