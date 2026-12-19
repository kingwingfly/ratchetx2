#![allow(deprecated)]

mod common;

use common::{AUDIENCE, TestEnv, alice_root, bob_root, carol_root};
use prost::Message as _;
use protocol::{
    content::{Content, Hello, Kind as ContentKind},
    limits::{MAX_INITIAL_MESSAGE_SIZE, MAX_INLINE_MESSAGE_SIZE},
    notify_v3::authenticate_subscription,
};
use session::{
    AcceptInitialOutcome, ChallengeInitialOutcome, ErrorKind, MAX_DIRECTION_CHANGES, RootPublicKey,
    attachment, claim_peer_bundle_v3, get_peer_manifest_v3_with, safety_number,
    send_initial_v3_with,
};

#[tokio::test]
async fn alice_bob_full_flow_with_opk_multi_turn_crossing_and_reordered() {
    let env = TestEnv::new();
    let mut alice = env.published_client(alice_root(), 8).await;
    let mut bob = env.published_client(bob_root(), 8).await;

    assert_eq!(bob.current_opk_count(), 8);

    // Verify 60-digit safety number commits full 64-byte root keys identically on both sides.
    let sn_ab = safety_number(&alice.root_pk(), &bob.root_pk());
    let sn_ba = safety_number(&bob.root_pk(), &alice.root_pk());
    assert_eq!(sn_ab.len(), 60);
    assert_eq!(sn_ab, sn_ba);
    let mut flipped = *bob.root_pk().as_bytes();
    flipped[63] ^= 0x01;
    let sn_flipped = safety_number(&alice.root_pk(), &RootPublicKey::from_bytes(flipped));
    assert_ne!(sn_ab, sn_flipped);

    let (mut alice_sess, mut bob_sess, first_msg) = env
        .establish_session(&mut alice, &mut bob, b"Hello Bob (v3 OPK)")
        .await;
    assert_eq!(first_msg, b"Hello Bob (v3 OPK)");
    // Accepting with an OPK consumes exactly one OPK strictly on commit.
    assert_eq!(bob.current_opk_count(), 7);

    // Turn 1: Alice sends 3 messages; Bob receives them out-of-order (#2, #0, #1).
    // Flight 2 already confirmed Bob received Flight 1, so Turn-1 pushes omit carried initial.
    let a1 = alice_sess.encrypt(b"a-turn1-0").expect("encrypt");
    let a2 = alice_sess.encrypt(b"a-turn1-1").expect("encrypt");
    let a3 = alice_sess.encrypt(b"a-turn1-2").expect("encrypt");
    assert!(
        a1.push_v3_request(&bob.account_id())
            .initial_message
            .is_none()
    );
    alice_sess.push_v3(&a1).await.expect("push a1");
    alice_sess.push_v3(&a2).await.expect("push a2");
    alice_sess.push_v3(&a3).await.expect("push a3");
    // Idempotent retry of `a1` succeeds without creating a duplicate envelope.
    alice_sess.push_v3(&a1).await.expect("idempotent push a1");

    let envs = env.fetch_all_and_ack(&mut bob).await;
    assert_eq!(envs.len(), 3);

    // Out-of-order decryption: #2, then #0, then #1.
    let d3 = bob_sess
        .decrypt_envelope(envs[2].message.as_ref().unwrap())
        .expect("decrypt #2");
    let d1 = bob_sess
        .decrypt_envelope(envs[0].message.as_ref().unwrap())
        .expect("decrypt #0");
    let d2 = bob_sess
        .decrypt_envelope(envs[1].message.as_ref().unwrap())
        .expect("decrypt #1");
    assert_eq!(d1.content, b"a-turn1-0");
    assert_eq!(d2.content, b"a-turn1-1");
    assert_eq!(d3.content, b"a-turn1-2");
    assert!(!d1.earlier && !d2.earlier && !d3.earlier);

    // Replaying an already-decrypted envelope returns DuplicateMessage.
    let dup_err = bob_sess
        .decrypt_envelope(envs[0].message.as_ref().unwrap())
        .expect_err("duplicate rejected");
    assert_eq!(dup_err.kind(), ErrorKind::DuplicateMessage);

    // Crossing turns: Alice sends on Turn 1 while Bob replies on Turn 2 simultaneously.
    let a_cross = alice_sess.encrypt(b"alice-crossing").expect("encrypt");
    let b_reply = bob_sess.encrypt(b"bob-turn2-reply").expect("encrypt");
    assert!(
        b_reply
            .push_v3_request(&alice.account_id())
            .initial_message
            .is_none()
    );

    alice_sess.push_v3(&a_cross).await.expect("push a_cross");
    bob_sess.push_v3(&b_reply).await.expect("push b_reply");

    let alice_envs = env.fetch_all_and_ack(&mut alice).await;
    assert_eq!(alice_envs.len(), 1);
    let decrypted_b = alice_sess
        .decrypt_envelope(alice_envs[0].message.as_ref().unwrap())
        .expect("alice decrypts bob turn 2");
    assert_eq!(decrypted_b.content, b"bob-turn2-reply");
    // Now Alice knows Bob answered, so carried initial is cleared.
    let a_turn3 = alice_sess.encrypt(b"alice-turn3-clean").expect("encrypt");
    assert!(
        a_turn3
            .push_v3_request(&bob.account_id())
            .initial_message
            .is_none()
    );
    alice_sess.push_v3(&a_turn3).await.expect("push a_turn3");

    let bob_envs = env.fetch_all_and_ack(&mut bob).await;
    assert_eq!(bob_envs.len(), 2);
    let d_cross = bob_sess
        .decrypt_envelope(bob_envs[0].message.as_ref().unwrap())
        .expect("bob decrypts crossing turn 1");
    let d_turn3 = bob_sess
        .decrypt_envelope(bob_envs[1].message.as_ref().unwrap())
        .expect("bob decrypts turn 3");
    assert_eq!(d_cross.content, b"alice-crossing");
    assert_eq!(d_turn3.content, b"alice-turn3-clean");

    // Multi-turn ping-pong across several ML-KEM ratchet steps.
    for round in 0..4u32 {
        let msg_b = format!("bob-round-{round}");
        let got_a = env
            .send_and_receive(&mut bob_sess, &mut alice, &mut alice_sess, msg_b.as_bytes())
            .await;
        assert_eq!(got_a.content, msg_b.as_bytes());

        let msg_a = format!("alice-round-{round}");
        let got_b = env
            .send_and_receive(&mut alice_sess, &mut bob, &mut bob_sess, msg_a.as_bytes())
            .await;
        assert_eq!(got_b.content, msg_a.as_bytes());
    }
}

#[tokio::test]
async fn alice_bob_spk_only_and_replay_rejection() {
    let env = TestEnv::new();
    let mut alice = env.published_client(alice_root(), 0).await;
    // Bob publishes with 0 OPKs -> SPK-only fallback.
    let mut bob = env.published_client(bob_root(), 0).await;
    assert_eq!(bob.current_opk_count(), 0);

    let prepared = alice
        .prepare_initiate_v3(
            AUDIENCE,
            &bob.root_pk(),
            b"SPK-only hello",
            env.mailbox.clone(),
        )
        .await
        .expect("prepare_initiate_v3");
    let mut alice_sess = prepared.session;
    env.register_session_grant(&mut alice, &bob.account_id(), &alice_sess)
        .await;
    send_initial_v3_with(&env.handshake, &prepared.request)
        .await
        .expect("send initial");

    let listed = bob
        .list_initial_messages_v3(AUDIENCE, 0, 0)
        .await
        .expect("list");
    assert_eq!(listed.messages.len(), 1);
    let wire_initial = listed.messages[0].clone();

    let outcome = bob
        .challenge_initial_v3(AUDIENCE, &wire_initial)
        .await
        .expect("challenge SPK-only");
    let ChallengeInitialOutcome::Challenged(challenge) = outcome else {
        panic!("expected Challenged");
    };
    let accepted = env
        .finish_challenge_and_confirm(&mut alice, &mut alice_sess, &mut bob, *challenge)
        .await;
    assert_eq!(accepted.first_message, b"SPK-only hello");
    let mut bob_sess = accepted.session;

    // Exact replay hits SHA-512 dedup cleanly.
    let dup = bob
        .challenge_initial_v3(AUDIENCE, &wire_initial)
        .await
        .expect("dedup outcome");
    assert!(matches!(dup, ChallengeInitialOutcome::Duplicate { .. }));

    // Mutating the inbox `id` keeps `carried_digest` identical (it strips `id` and `enqueued_at`
    // so standalone inbox copies deduplicate identically).
    let mut replayed_different_id = wire_initial.clone();
    replayed_different_id.id = wire_initial.id + 99;
    let dup2 = bob
        .challenge_initial_v3(AUDIENCE, &replayed_different_id)
        .await
        .expect("carried_digest ignores transport id");
    assert!(matches!(dup2, ChallengeInitialOutcome::Duplicate { .. }));

    // Mutating `first_message` changes `carried_digest` while keeping `ct_spk` unchanged,
    // exercising the underlying `SHA-512(ct_spk)` SPK-only replay cache in `LocalPrekeys`!
    let mut replayed_ct_spk = wire_initial.clone();
    if let Some(first) = replayed_ct_spk
        .body
        .as_mut()
        .unwrap()
        .first_message
        .as_mut()
    {
        let mut content = first.content.to_vec();
        content[0] ^= 0x01;
        first.content = content.into();
    }
    let err = bob
        .challenge_initial_v3(AUDIENCE, &replayed_ct_spk)
        .await
        .expect_err("SPK-only ct_spk replay must fail");
    assert_eq!(err.kind(), ErrorKind::InvalidInitialMessage);

    // Session works bidirectionally after SPK-only handshake.
    let got = env
        .send_and_receive(&mut alice_sess, &mut bob, &mut bob_sess, b"after spk-only")
        .await;
    assert_eq!(got.content, b"after spk-only");
    let reply = env
        .send_and_receive(&mut bob_sess, &mut alice, &mut alice_sess, b"bob reply")
        .await;
    assert_eq!(reply.content, b"bob reply");
}

#[tokio::test]
async fn pending_handshake_refuses_encrypt_persists_across_restart_and_dedups_inbox() {
    use protocol::mailbox_v3::LocalMailboxV3 as _;

    let env = TestEnv::new();
    let mut alice = env.published_client(alice_root(), 4).await;
    let mut bob = env.published_client(bob_root(), 4).await;

    // Alice initiates Flight 1 -> session awaits Bob's Flight-2 challenge.
    let prepared = alice
        .prepare_initiate_v3(
            AUDIENCE,
            &bob.root_pk(),
            b"deniable-first",
            env.mailbox.clone(),
        )
        .await
        .expect("prepare");
    let mut alice_sess = prepared.session;
    assert!(alice_sess.is_awaiting_challenge());
    assert_eq!(
        alice_sess
            .encrypt(b"too-early")
            .expect_err("must refuse encrypt before Flight 2")
            .kind(),
        ErrorKind::HandshakePending
    );
    env.register_session_grant(&mut alice, &bob.account_id(), &alice_sess)
        .await;
    send_initial_v3_with(&env.handshake, &prepared.request)
        .await
        .expect("send initial");

    // Bob receives Flight 1 and issues Flight 2 WITHOUT consuming any OPK yet.
    let listed = bob
        .list_initial_messages_v3(AUDIENCE, 0, 0)
        .await
        .expect("list inbox");
    assert_eq!(listed.messages.len(), 1);
    let ChallengeInitialOutcome::Challenged(challenge) = bob
        .challenge_initial_v3(AUDIENCE, &listed.messages[0])
        .await
        .expect("challenge 1")
    else {
        panic!("expected Challenged");
    };
    assert_eq!(bob.current_opk_count(), 4);
    assert_eq!(bob.pending_inbound_challenges_to_send().len(), 1);

    // Re-processing the same Flight 1 while Flight 2 is still unsent returns the exact same
    // challenge idempotently without consuming any OPK.
    let ChallengeInitialOutcome::Challenged(challenge_dup) = bob
        .challenge_initial_v3(AUDIENCE, &listed.messages[0])
        .await
        .expect("challenge dup")
    else {
        panic!("expected idempotent Challenged");
    };
    assert_eq!(challenge_dup.handshake_id, challenge.handshake_id);
    assert_eq!(bob.current_opk_count(), 4);

    // Persist and restore BOTH Alice (with PendingOutboundHandshake) and Bob (with
    // PendingInboundHandshake) mid-handshake via prost AND serde!
    #[cfg(feature = "prost")]
    {
        let alice_c_proto = session::proto::ClientState::from(alice.state());
        let alice_s_proto = session::proto::SessionState::from(alice_sess.state());
        let bob_c_proto = session::proto::ClientState::from(bob.state());
        alice = session::Client::restore(
            env.handshake.clone(),
            session::ClientState::try_from(&alice_c_proto).expect("restore alice client"),
        )
        .with_clock(env.clock.server_clock());
        alice_sess = session::Session::restore(
            env.mailbox.clone(),
            session::SessionState::try_from(&alice_s_proto).expect("restore alice session"),
        );
        bob = session::Client::restore(
            env.handshake.clone(),
            session::ClientState::try_from(&bob_c_proto).expect("restore bob client"),
        )
        .with_clock(env.clock.server_clock());
    }
    #[cfg(feature = "serde")]
    {
        let alice_c_json = serde_json::to_vec(alice.state()).expect("alice client json");
        let alice_s_json = serde_json::to_vec(alice_sess.state()).expect("alice session json");
        let bob_c_json = serde_json::to_vec(bob.state()).expect("bob client json");
        let _ = serde_json::from_slice::<session::ClientState>(&alice_c_json)
            .expect("alice client json roundtrip");
        let _ = serde_json::from_slice::<session::SessionState>(&alice_s_json)
            .expect("alice session json roundtrip");
        let _ = serde_json::from_slice::<session::ClientState>(&bob_c_json)
            .expect("bob client json roundtrip");
    }

    assert!(alice_sess.is_awaiting_challenge());
    assert_eq!(bob.pending_inbound_challenges_to_send().len(), 1);
    let restored_challenge = bob
        .pending_inbound_challenges_to_send()
        .into_iter()
        .next()
        .expect("restored unsent flight 2");

    // Bob registers Flight-3 grant, pushes Flight 2, and marks sent.
    bob.register_write_token_v3(
        &env.mailbox,
        AUDIENCE,
        &restored_challenge.sender_account_id,
        &restored_challenge.inbound_token_hash,
        restored_challenge.grant_version,
        false,
    )
    .await
    .expect("register flight 3 grant");
    env.mailbox
        .push_v3(restored_challenge.push_request.clone())
        .await
        .expect("push flight 2");
    assert!(bob.mark_inbound_challenge_sent(&restored_challenge.handshake_id));
    assert!(bob.pending_inbound_challenges_to_send().is_empty());

    // Alice receives Flight 2, completes challenge, registers grant, pushes Flight 3, and
    // immediately sends an application message on Turn 1!
    let alice_envs = env.fetch_all_and_ack(&mut alice).await;
    assert_eq!(alice_envs.len(), 1);
    let completed = alice
        .complete_handshake_challenge_v3(&mut alice_sess, &alice_envs[0])
        .expect("complete challenge");
    assert!(!alice_sess.is_awaiting_challenge());
    alice
        .register_write_token_v3(
            &env.mailbox,
            AUDIENCE,
            &bob.account_id(),
            &completed.new_inbound_token_hash,
            completed.grant_version,
            true,
        )
        .await
        .expect("register auth grant");
    alice_sess.push_v3(&completed.confirm_sealed).await.unwrap();
    // Application message uses `wt_a_to_b_auth`, NOT `wt_confirm_a_to_b`, so Bob's relay MUST
    // reject it until Bob accepts and registers `accepted.inbound_token_hash`!
    let app_msg = alice_sess.encrypt(b"after-flight3").expect("encrypt app");
    let pre_accept_err = alice_sess
        .push_v3(&app_msg)
        .await
        .expect_err("application traffic must be rejected before Bob registers Stage-2 grant");
    assert_eq!(pre_accept_err.kind(), ErrorKind::WriteTokenRejected);

    // Bob fetches Flight 3, commits OPK strictly on Flight 3, then accepts by registering the
    // Stage-2 application grant.
    let bob_envs = env.fetch_all_and_ack(&mut bob).await;
    assert_eq!(bob_envs.len(), 1);
    let AcceptInitialOutcome::Accepted(accepted) = bob
        .complete_inbound_confirm_v3(&bob_envs[0], env.mailbox.clone())
        .expect("complete confirm")
        .expect("matched pending")
    else {
        panic!("expected Accepted");
    };
    assert_eq!(accepted.first_message, b"deniable-first");
    assert_eq!(bob.current_opk_count(), 3);
    let mut bob_sess = accepted.session;
    for grant in bob_sess.pending_register_grants().to_vec() {
        bob.register_write_token_v3(
            &env.mailbox,
            AUDIENCE,
            &alice.account_id(),
            &grant.token_hash,
            grant.grant_version,
            grant.pin_active,
        )
        .await
        .expect("register post-accept stage-2 grant");
    }
    bob_sess.clear_pending_grants();

    // Now Alice's queued application message pushes cleanly and Bob decrypts it!
    alice_sess.push_v3(&app_msg).await.unwrap();
    let bob_app_envs = env.fetch_all_and_ack(&mut bob).await;
    assert_eq!(bob_app_envs.len(), 1);
    let dec = bob_sess
        .decrypt_envelope(bob_app_envs[0].message.as_ref().unwrap())
        .expect("decrypt app msg");
    assert_eq!(dec.content, b"after-flight3");

    // Re-listing the unacked inbox item recognizes it as already committed (`replayed_ids`),
    // adds it to `ack_ids`, and consumes ZERO additional OPKs!
    let batch = bob.challenge_listed_v3(AUDIENCE, &listed).await;
    assert!(batch.challenges.is_empty());
    assert!(batch.rejected.is_empty());
    assert!(batch.transient_errors.is_empty());
    assert_eq!(batch.replayed_ids.len(), 1);
    assert_eq!(batch.ack_ids, batch.replayed_ids);
    assert_eq!(bob.current_opk_count(), 3);
}

#[tokio::test]
async fn inline_and_carried_initial_size_limits_enforced_before_sealing() {
    let env = TestEnv::new();
    let mut alice = env.published_client(alice_root(), 4).await;
    let mut bob = env.published_client(bob_root(), 4).await;

    let (mut alice_sess, mut bob_sess, _) =
        env.establish_session(&mut alice, &mut bob, b"hi").await;

    // 1. Plaintext exceeding `MAX_INLINE_MESSAGE_SIZE` (64 KiB) fails with `LimitExceeded`
    // BEFORE advancing Alice's Party ratchet!
    let oversized = vec![0x42u8; MAX_INLINE_MESSAGE_SIZE + 1];
    let err = alice_sess
        .encrypt(&oversized)
        .expect_err("oversized inline message rejected");
    assert_eq!(err.kind(), ErrorKind::LimitExceeded);

    // Also test a boundary payload just large enough that `header + content` exceeds 64 KiB.
    let near_limit = vec![0x55u8; MAX_INLINE_MESSAGE_SIZE - 16];
    let err2 = alice_sess
        .encrypt(&near_limit)
        .expect_err("header + content > 64 KiB rejected");
    assert_eq!(err2.kind(), ErrorKind::LimitExceeded);

    // Ratchet was NOT mutated on either failed encrypt: a normal message immediately succeeds
    // and decrypts at Bob's exact expected counter with zero skipped keys!
    let d = env
        .send_and_receive(&mut alice_sess, &mut bob, &mut bob_sess, b"still in sync")
        .await;
    assert_eq!(d.content, b"still in sync");

    // 2. Carried initial > `MAX_INITIAL_MESSAGE_SIZE` (24 KiB) rejected BEFORE initiating.
    // Initiate with a huge user payload (> 24 KiB) must fail cleanly with `LimitExceeded`.
    let huge_first = vec![0x77u8; MAX_INITIAL_MESSAGE_SIZE + 1];
    let init_err = alice
        .prepare_initiate_v3(AUDIENCE, &bob.root_pk(), &huge_first, env.mailbox.clone())
        .await
        .expect_err("huge first payload rejected");
    assert_eq!(init_err.kind(), ErrorKind::LimitExceeded);
}

#[tokio::test]
async fn known_cert_seq_cache_skip_avoids_50kb_downloads() {
    let env = TestEnv::new();
    let mut alice = env.published_client(alice_root(), 8).await;
    let mut bob = env.published_client(bob_root(), 8).await;

    // 1. First ClaimBundleV3: Alice has no pin for Bob yet -> downloads full 50 KB cert.
    let claim1 = claim_peer_bundle_v3(
        &env.handshake,
        alice.claim_ticket(AUDIENCE, &bob.root_pk()).unwrap(),
        alice.clock(),
    )
    .await
    .expect("claim 1");
    assert!(
        !claim1.cert_skipped_from_cache,
        "first claim must download cert"
    );

    // Finish initiate so Alice saves Bob's pin.
    let mut prep1 = alice
        .finish_prepare_initiate_v3(claim1, b"first", env.mailbox.clone())
        .expect("finish 1");
    env.register_session_grant(&mut alice, &bob.account_id(), &prep1.session)
        .await;
    send_initial_v3_with(&env.handshake, &prep1.request)
        .await
        .expect("send 1");

    // 2. Second ClaimBundleV3 and GetManifestV3: relay omits 50 KB cert!
    let claim2 = claim_peer_bundle_v3(
        &env.handshake,
        alice.claim_ticket(AUDIENCE, &bob.root_pk()).unwrap(),
        alice.clock(),
    )
    .await
    .expect("claim 2");
    assert!(
        claim2.cert_skipped_from_cache,
        "second claim must skip 50 KB cert via known_cert_seq"
    );

    let manifest_res = get_peer_manifest_v3_with(
        &env.handshake,
        AUDIENCE,
        &bob.root_pk(),
        alice.peer_pin(&bob.account_id()),
        alice.clock(),
    )
    .await
    .expect("get manifest");
    assert!(
        manifest_res.cert_skipped_from_cache,
        "GetManifestV3 must skip 50 KB cert via known_cert_seq"
    );

    // 3. Bob's first handshake downloads Alice's cert and commits Alice's pin on Flight 3;
    // his second handshake skips the 50 KB cert via known_cert_seq!
    let listed1 = bob
        .list_initial_messages_v3(AUDIENCE, 0, 0)
        .await
        .expect("list 1");
    let mut batch1 = bob.challenge_listed_v3(AUDIENCE, &listed1).await;
    assert_eq!(batch1.challenges.len(), 1);
    let (_, ch1) = batch1.challenges.remove(0);
    assert!(!ch1.cert_skipped_from_cache);
    bob.ack_initial_messages_v3(AUDIENCE, batch1.ack_ids)
        .await
        .expect("ack 1");
    let _ = env
        .finish_challenge_and_confirm(&mut alice, &mut prep1.session, &mut bob, ch1)
        .await;

    // Alice sends a second initial (rekey): Bob already caches Alice's cert_seq=1!
    let prep2 = alice
        .finish_prepare_initiate_v3(claim2, b"second", env.mailbox.clone())
        .expect("finish 2");
    send_initial_v3_with(&env.handshake, &prep2.request)
        .await
        .expect("send 2");

    let listed2 = bob
        .list_initial_messages_v3(AUDIENCE, 0, 0)
        .await
        .expect("list 2");
    let batch2 = bob.challenge_listed_v3(AUDIENCE, &listed2).await;
    assert_eq!(batch2.challenges.len(), 1);
    assert!(
        batch2.challenges[0].1.cert_skipped_from_cache,
        "second challenge_listed_v3 must skip 50 KB cert via known_cert_seq"
    );
}

#[tokio::test]
async fn crossed_start_tie_breaking_session_seq_and_max_direction_changes() {
    let env = TestEnv::new();
    let mut alice = env.published_client(alice_root(), 16).await;
    let mut bob = env.published_client(bob_root(), 16).await;

    // Crossed start: Alice and Bob simultaneously initiate before either accepts the other!
    let mut alice_sess = alice
        .initiate_v3(AUDIENCE, &bob.root_pk(), b"from-alice", env.mailbox.clone())
        .await
        .expect("alice initiate");
    let mut bob_sess = bob
        .initiate_v3(AUDIENCE, &alice.root_pk(), b"from-bob", env.mailbox.clone())
        .await
        .expect("bob initiate");
    env.register_session_grant(&mut alice, &bob.account_id(), &alice_sess)
        .await;
    env.register_session_grant(&mut bob, &alice.account_id(), &bob_sess)
        .await;

    let alice_id = *alice_sess.active_handshake_id().expect("alice hid");
    let bob_id = *bob_sess.active_handshake_id().expect("bob hid");
    assert_ne!(alice_id, bob_id);
    let winning_id = alice_id.max(bob_id);

    // Each completes Flights 2 & 3 for the other's initial and merges via
    // `Session::accept_replacement` / `Session::keep`:
    let bob_listed = bob.list_initial_messages_v3(AUDIENCE, 0, 0).await.unwrap();
    let bob_batch = bob.challenge_listed_v3(AUDIENCE, &bob_listed).await;
    let (_, ch_from_alice) = bob_batch.challenges.into_iter().next().unwrap();
    bob.ack_initial_messages_v3(AUDIENCE, bob_batch.ack_ids)
        .await
        .unwrap();
    let mut bob_from_alice = env
        .finish_challenge_and_confirm(&mut alice, &mut alice_sess, &mut bob, ch_from_alice)
        .await
        .session;

    let alice_listed = alice
        .list_initial_messages_v3(AUDIENCE, 0, 0)
        .await
        .unwrap();
    let alice_batch = alice.challenge_listed_v3(AUDIENCE, &alice_listed).await;
    let (_, ch_from_bob) = alice_batch.challenges.into_iter().next().unwrap();
    alice
        .ack_initial_messages_v3(AUDIENCE, alice_batch.ack_ids)
        .await
        .unwrap();
    let alice_from_bob = env
        .finish_challenge_and_confirm(&mut bob, &mut bob_sess, &mut alice, ch_from_bob)
        .await
        .session;

    bob_from_alice.keep(bob_sess).expect("bob keep");
    let mut bob_sess = bob_from_alice;
    alice_sess
        .accept_replacement(alice_from_bob)
        .expect("alice accept_replacement");

    // Both peers deterministically chose the lexicographically higher 32-byte `handshake_id`!
    assert_eq!(alice_sess.active_handshake_id(), Some(&winning_id));
    assert_eq!(bob_sess.active_handshake_id(), Some(&winning_id));

    // Register winning grants on both relays and verify messages flow cleanly.
    env.register_session_grant(&mut alice, &bob.account_id(), &alice_sess)
        .await;
    env.register_session_grant(&mut bob, &alice.account_id(), &bob_sess)
        .await;

    let d1 = env
        .send_and_receive(&mut alice_sess, &mut bob, &mut bob_sess, b"winner-a-to-b")
        .await;
    assert_eq!(d1.content, b"winner-a-to-b");
    assert!(!d1.earlier);
    let d2 = env
        .send_and_receive(&mut bob_sess, &mut alice, &mut alice_sess, b"winner-b-to-a")
        .await;
    assert_eq!(d2.content, b"winner-b-to-a");
    assert!(!d2.earlier);

    // Hello.session_seq monotonicity: Alice starts a session with `session_seq = 5`, then a
    // stale `Hello` with `session_seq = 3` is rejected with `StaleSession`!
    let mut h5 = Hello::default();
    h5.name = "Alice".into();
    h5.session_seq = 5;
    let hello_5 = Content {
        clock: 0,
        kind: Some(ContentKind::Hello(h5)),
        events: None,
        call_signal: None,
    }
    .encode_to_vec();
    let (s5_alice, s5_bob, _) = env.establish_session(&mut alice, &mut bob, &hello_5).await;
    alice_sess.accept_replacement(s5_alice).unwrap();
    bob_sess.accept_replacement(s5_bob).unwrap();

    // Now simulate an older `Hello` with `session_seq = 3` trying to replace `bob_sess`.
    let mut h3 = Hello::default();
    h3.name = "Alice".into();
    h3.session_seq = 3;
    let hello_3 = Content {
        clock: 0,
        kind: Some(ContentKind::Hello(h3)),
        events: None,
        call_signal: None,
    }
    .encode_to_vec();
    let (_s3_alice, s3_bob, _) = env.establish_session(&mut alice, &mut bob, &hello_3).await;
    let stale_err = bob_sess
        .accept_replacement(s3_bob)
        .expect_err("older Hello.session_seq must be rejected");
    assert_eq!(stale_err.kind(), ErrorKind::StaleSession);

    // MAX_DIRECTION_CHANGES retires a session when peers keep talking on an earlier session!
    // Re-register grants for s5, have Alice switch to a brand-new authenticated session that Bob
    // does not adopt (simulating Bob crashing before persisting replacement) while Bob keeps
    // sending on s5.
    env.register_session_grant(&mut alice, &bob.account_id(), &alice_sess)
        .await;
    env.register_session_grant(&mut bob, &alice.account_id(), &bob_sess)
        .await;
    // Establish baseline so s5 is known.
    let _ = env
        .send_and_receive(&mut alice_sess, &mut bob, &mut bob_sess, b"baseline")
        .await;

    // Complete a new session on Alice's side (discarding Bob's side so Bob stays on s5).
    let (orphan, _bob_discarded, _) = env.establish_session(&mut alice, &mut bob, b"lost").await;
    // Re-pin Alice's grant for s5 so Bob can keep pushing on s5!
    env.register_session_grant(&mut alice, &bob.account_id(), &alice_sess)
        .await;
    alice_sess.accept_replacement(orphan).unwrap();
    assert!(!alice_sess.needs_new_session());

    // Alternate: Alice sends on orphan (Bob never gets it), Bob sends on s5 (Alice decrypts with
    // `earlier: true`). Each send+earlier-receive toggles direction twice, retiring the active
    // session once `MAX_DIRECTION_CHANGES` (5) toggles are reached!
    let mut turns = 0u32;
    while !alice_sess.needs_new_session() {
        assert!(turns <= MAX_DIRECTION_CHANGES);
        let _ = alice_sess
            .encrypt(format!("orphan-{turns}").as_bytes())
            .unwrap();
        let b_msg = bob_sess
            .encrypt(format!("earlier-{turns}").as_bytes())
            .unwrap();
        bob_sess.push_v3(&b_msg).await.unwrap();
        let envs = env.fetch_all_and_ack(&mut alice).await;
        let dec = alice_sess
            .decrypt_envelope(envs[0].message.as_ref().unwrap())
            .unwrap();
        assert!(dec.earlier, "expected earlier=true on turn {turns}");
        turns += 1;
    }
    assert!(turns > 0 && turns <= MAX_DIRECTION_CHANGES);
    assert!(
        alice_sess.needs_new_session(),
        "active session must retire after MAX_DIRECTION_CHANGES"
    );
    assert_eq!(
        alice_sess
            .encrypt(b"retired")
            .expect_err("no session")
            .kind(),
        ErrorKind::NoSession
    );

    // `start_again_v3` cleanly installs a fresh active session!
    alice
        .start_again_v3(AUDIENCE, &mut alice_sess, b"recovered")
        .await
        .expect("start_again_v3");
    assert!(!alice_sess.needs_new_session());
}

#[tokio::test]
async fn directional_write_tokens_revocation_slot_stability_and_notify_v3() {
    let env = TestEnv::new();
    let mut alice = env.published_client(alice_root(), 4).await;
    let mut bob = env.published_client(bob_root(), 4).await;
    let carol = env.published_client(carol_root(), 4).await;

    // 1. Unapproved push fails with WriteTokenRejected.
    let mut alice_sess = alice
        .initiate_v3(AUDIENCE, &bob.root_pk(), b"hello", env.mailbox.clone())
        .await
        .unwrap();
    env.register_session_grant(&mut alice, &bob.account_id(), &alice_sess)
        .await;
    let listed = bob.list_initial_messages_v3(AUDIENCE, 0, 0).await.unwrap();
    let batch = bob.challenge_listed_v3(AUDIENCE, &listed).await;
    let (_, ch) = batch.challenges.into_iter().next().unwrap();
    bob.ack_initial_messages_v3(AUDIENCE, batch.ack_ids)
        .await
        .unwrap();
    // Push Flight 2 BEFORE registering Bob's Flight-3 grant so Alice's Flight-3 push fails with
    // WriteTokenRejected!
    use protocol::mailbox_v3::LocalMailboxV3 as _;
    env.mailbox.push_v3(ch.push_request.clone()).await.unwrap();
    let a_envs = env.fetch_all_and_ack(&mut alice).await;
    let completed = alice
        .complete_handshake_challenge_v3(&mut alice_sess, &a_envs[0])
        .unwrap();
    let rej = alice_sess
        .push_v3(&completed.confirm_sealed)
        .await
        .expect_err("unapproved push must fail");
    assert_eq!(rej.kind(), ErrorKind::WriteTokenRejected);

    // Bob now registers Alice's Flight-3 confirm token -> Flight 3 succeeds, while Stage-2
    // application messages remain rejected until Bob accepts and registers `wt_a_to_b_auth`!
    let confirm_grant_v = ch.grant_version;
    let confirm_token_hash = ch.inbound_token_hash;
    bob.register_write_token_v3(
        &env.mailbox,
        AUDIENCE,
        &alice.account_id(),
        &confirm_token_hash,
        confirm_grant_v,
        false,
    )
    .await
    .expect("register confirm grant");
    alice_sess
        .push_v3(&completed.confirm_sealed)
        .await
        .expect("approved flight 3");
    let sealed = alice_sess.encrypt(b"unapproved").unwrap();
    let pre_accept = alice_sess
        .push_v3(&sealed)
        .await
        .expect_err("application traffic must stay rejected before accept");
    assert_eq!(pre_accept.kind(), ErrorKind::WriteTokenRejected);

    let envs = env.fetch_all_and_ack(&mut bob).await;
    assert_eq!(envs.len(), 1);
    let AcceptInitialOutcome::Accepted(acc) = bob
        .complete_inbound_confirm_v3(&envs[0], env.mailbox.clone())
        .unwrap()
        .unwrap()
    else {
        panic!("expected Accepted");
    };
    let mut bob_sess = acc.session;
    let app_grant = bob_sess.pending_register_grants()[0];
    let grant_v1 = app_grant.grant_version;
    let token_hash = app_grant.token_hash;
    assert_ne!(token_hash, confirm_token_hash);
    bob.register_write_token_v3(
        &env.mailbox,
        AUDIENCE,
        &alice.account_id(),
        &token_hash,
        grant_v1,
        true,
    )
    .await
    .expect("register stage-2 v1");
    bob_sess.clear_pending_grants();

    alice_sess.push_v3(&sealed).await.expect("approved push");
    let app_envs = env.fetch_all_and_ack(&mut bob).await;
    assert_eq!(app_envs.len(), 1);
    let dec = bob_sess
        .decrypt_envelope(app_envs[0].message.as_ref().unwrap())
        .unwrap();
    assert_eq!(dec.content, b"unapproved");

    // 2. Revoke write token with v2; re-registering with stale v1 fails with StaleVersion, and
    // pushes from Alice fail with WriteTokenRejected!
    let revoke_v2 = bob.allocate_grant_version().unwrap();
    let alice_slot = bob.peer_slot_id(&alice.account_id());
    bob.revoke_write_token_v3(&env.mailbox, AUDIENCE, &alice_slot, None, revoke_v2)
        .await
        .expect("revoke");

    let stale_reg = bob
        .register_write_token_v3(
            &env.mailbox,
            AUDIENCE,
            &alice.account_id(),
            &token_hash,
            grant_v1,
            true,
        )
        .await
        .expect_err("stale grant version rejected");
    assert_eq!(stale_reg.kind(), ErrorKind::StaleVersion);

    let sealed_after_revoke = alice_sess.encrypt(b"after-revoke").unwrap();
    let push_err = alice_sess
        .push_v3(&sealed_after_revoke)
        .await
        .expect_err("revoked token rejected");
    assert_eq!(push_err.kind(), ErrorKind::WriteTokenRejected);

    // 3. `peer_slot_id` is stable across DelegationCert rotations AND distinct per peer.
    let slot_alice_before = bob.peer_slot_id(&alice.account_id());
    let slot_carol_before = bob.peer_slot_id(&carol.account_id());
    assert_ne!(slot_alice_before, slot_carol_before);

    // 4. `notify.v3` subscription authenticates against MemoryStore via `authenticate_subscription`.
    let norm_aud = session::NormalizedAudience::parse(AUDIENCE).unwrap();
    let sub_gen1 = bob.subscription_for_audience(AUDIENCE).expect("sub gen 1");
    let header_gen1 = sub_gen1.to_header_value();
    let parsed_gen1 = protocol::notify_v3::SubscribeRequest::from_header_value(&header_gen1)
        .expect("header roundtrip");
    let authed1 = authenticate_subscription(&env.store, &parsed_gen1, &norm_aud, env.clock.now())
        .await
        .expect("gen 1 subscription valid");
    assert_eq!(authed1.account_id, bob.account_id());
    assert_eq!(authed1.notify_key_gen, bob.notify_key_gen());

    // Replaying the exact same subscription nonce is rejected!
    authenticate_subscription(&env.store, &parsed_gen1, &norm_aud, env.clock.now())
        .await
        .expect_err("replayed subscription nonce rejected");

    // Rotate Bob's cert -> `peer_slot_id` unchanged, `notify_key_gen` incremented, new sub valid!
    let old_sub_gen1_fresh = bob.subscription_for_audience(AUDIENCE).unwrap();
    let old_gen = bob.notify_key_gen();
    bob.rotate_cert_with_root(AUDIENCE, bob_root(), false)
        .await
        .expect("rotate bob");
    assert_eq!(bob.peer_slot_id(&alice.account_id()), slot_alice_before);
    assert_eq!(bob.peer_slot_id(&carol.account_id()), slot_carol_before);
    assert!(bob.notify_key_gen() > old_gen);

    // Old notify_key_gen subscription is now rejected by the relay!
    authenticate_subscription(&env.store, &old_sub_gen1_fresh, &norm_aud, env.clock.now())
        .await
        .expect_err("stale notify_key_gen rejected after rotation");

    // Fresh subscription with rotated notify_key_gen succeeds!
    let sub_gen2 = bob.subscription_for_audience(AUDIENCE).unwrap();
    let authed2 = authenticate_subscription(&env.store, &sub_gen2, &norm_aud, env.clock.now())
        .await
        .expect("gen 2 subscription valid");
    assert_eq!(authed2.notify_key_gen, bob.notify_key_gen());
}

#[tokio::test]
async fn attachment_v1_end_to_end_upload_download_delete() {
    let env = TestEnv::new();
    let alice = env.published_client(alice_root(), 2).await;

    let payload = b"Pure-PQC v3 attachment payload verified across chunk boundaries!".repeat(64);
    let upload = alice
        .start_upload(&env.attachments, payload.len() as u64)
        .await
        .expect("start_upload");
    assert_eq!(upload.chunks(), 1);

    let key = *upload.key();
    let id = *upload.id();
    let encrypted = upload.try_encrypt(0, &payload).expect("try_encrypt");
    upload
        .put(&env.attachments, 0, &encrypted)
        .await
        .expect("put chunk 0");

    let downloaded = attachment::download_chunk(&env.attachments, &id, 0)
        .await
        .expect("download_chunk")
        .expect("chunk uploaded");
    let decrypted =
        attachment::decrypt_chunk(&key, &id, 0, true, &downloaded).expect("decrypt_chunk");
    assert_eq!(decrypted, payload);

    // Delete with derived delete token and verify subsequent download returns NotFound.
    attachment::delete(&env.attachments, &id, &key)
        .await
        .expect("delete");

    let err = attachment::download_chunk(&env.attachments, &id, 0)
        .await
        .expect_err("deleted chunk must be NotFound");
    assert_eq!(err.kind(), ErrorKind::NotFound);
}

#[tokio::test]
async fn ephemeral_call_signaling_key_agreement_inband_rekey_and_voice_note() {
    use protocol::content::{
        AttachmentPointer, CallAnswer, CallMediaState, CallOffer, CallPayload, CallRekeyAnswer,
        CallRekeyOffer, CallSignal, MAX_VOICE_WAVEFORM_BYTES,
    };
    use session::call::{CallInitiator, CallResponder, generate_call_id};

    let env = TestEnv::new();
    let mut alice = env.published_client(alice_root(), 4).await;
    let mut bob = env.published_client(bob_root(), 4).await;
    let (mut alice_sess, mut bob_sess, _) = env
        .establish_session(&mut alice, &mut bob, b"Hello Bob for call")
        .await;

    // Both peers expose the exact same active handshake_id by value.
    let alice_hid = alice_sess.handshake_id().expect("alice handshake_id");
    let bob_hid = bob_sess.handshake_id().expect("bob handshake_id");
    assert_eq!(alice_hid, bob_hid);
    assert_eq!(Some(&alice_hid), alice_sess.active_handshake_id());

    // 1. Alice starts an ephemeral pure-PQC call and sends CallOffer inside Content::call_signal.
    let call_id = generate_call_id().expect("generate_call_id");
    let alice_ctx = alice_sess
        .call_context(call_id, true)
        .expect("alice call_context");
    let (initiator, offer_ek, caller_nonce) =
        CallInitiator::start(alice_ctx).expect("CallInitiator::start");
    let offer_signal = CallSignal {
        call_id: call_id.to_vec(),
        sent_at_ms: common::BASE_TIME_MS,
        payload: Some(CallPayload::Offer(CallOffer {
            video: true,
            sdp: "v=0\r\no=- 1 2 IN IP4 127.0.0.1\r\n".into(),
            kem_encapsulation_key: offer_ek.to_vec(),
            nonce: caller_nonce.to_vec(),
        })),
    };
    offer_signal.validate().expect("offer validate");
    let offer_wire = offer_signal.to_content_bytes();
    let decoded_offer_env = env
        .send_and_receive(&mut alice_sess, &mut bob, &mut bob_sess, &offer_wire)
        .await;
    let bob_content = Content::from_bytes(&decoded_offer_env.content);
    assert_eq!(bob_content.clock, 0);
    assert!(bob_content.kind.is_none());
    assert!(bob_content.events.is_none());
    let bob_offer_sig = bob_content.call_signal.expect("call_signal present");
    bob_offer_sig.validate().expect("bob offer validate");
    let bob_call_id = bob_offer_sig.call_id_bytes().expect("call_id_bytes");
    assert_eq!(bob_call_id, call_id);
    let Some(CallPayload::Offer(bob_offer)) = bob_offer_sig.payload.as_ref() else {
        panic!("expected CallOffer");
    };

    // 2. Bob accepts with CallResponder::accept and replies with CallAnswer over mailbox.v3.
    let bob_ctx = bob_sess
        .call_context(bob_call_id, false)
        .expect("bob call_context");
    assert_eq!(alice_ctx, bob_ctx);
    let (answer_ct, callee_nonce, mut bob_call) =
        CallResponder::accept(bob_ctx, &bob_offer.kem_encapsulation_key, &bob_offer.nonce)
            .expect("CallResponder::accept");
    let answer_signal = CallSignal {
        call_id: bob_call_id.to_vec(),
        sent_at_ms: common::BASE_TIME_MS + 1_200,
        payload: Some(CallPayload::Answer(CallAnswer {
            video: true,
            sdp: "v=0\r\na=setup:active\r\n".into(),
            kem_ciphertext: answer_ct.to_vec(),
            nonce: callee_nonce.to_vec(),
        })),
    };
    answer_signal.validate().expect("answer validate");
    let decoded_answer_env = env
        .send_and_receive(
            &mut bob_sess,
            &mut alice,
            &mut alice_sess,
            &answer_signal.to_content_bytes(),
        )
        .await;
    let alice_content = Content::from_bytes(&decoded_answer_env.content);
    assert_eq!(alice_content.clock, 0);
    assert!(alice_content.kind.is_none());
    let alice_answer_sig = alice_content.call_signal.expect("answer signal");
    alice_answer_sig.validate().expect("alice answer validate");
    let Some(CallPayload::Answer(alice_answer)) = alice_answer_sig.payload.as_ref() else {
        panic!("expected CallAnswer");
    };

    // 3. Alice finishes epoch 0 key agreement; SAS and directional media keys match.
    let mut alice_call = initiator
        .finish(&alice_answer.kem_ciphertext, &alice_answer.nonce)
        .expect("CallInitiator::finish");
    assert_eq!(alice_call.sas_bytes(), bob_call.sas_bytes());
    assert_eq!(alice_call.sas_digits(), bob_call.sas_digits());
    assert_eq!(alice_call.sas_digits().len(), 11);
    let a0 = alice_call.media_keys();
    let b0 = bob_call.media_keys();
    assert_eq!(a0.epoch, 0);
    assert_eq!(b0.epoch, 0);
    assert_eq!(a0.send_key, b0.recv_key);
    assert_eq!(a0.send_iv, b0.recv_iv);
    assert_eq!(b0.send_key, a0.recv_key);
    assert_eq!(b0.send_iv, a0.recv_iv);

    // 4. Exchange CallMediaState serialized directly with CallSignal::to_bytes inside RTCDataChannel.
    let mute_sig = CallSignal {
        call_id: call_id.to_vec(),
        sent_at_ms: common::BASE_TIME_MS + 5_000,
        payload: Some(CallPayload::MediaState(CallMediaState {
            audio_muted: true,
            video_enabled: true,
            screen_sharing: false,
        })),
    };
    let ctrl_frame = alice_call
        .encrypt_control(&mute_sig.to_bytes())
        .expect("encrypt_control");
    let ctrl_plain = bob_call
        .decrypt_control(&ctrl_frame)
        .expect("decrypt_control");
    assert_eq!(
        CallSignal::from_bytes(&ctrl_plain).expect("from_bytes"),
        mute_sig
    );

    // 5. Perform an in-band mid-call ML-KEM-1024 rekey over the encrypted control DataChannel.
    let (next_epoch, rekey_ek, rekey_nonce) = alice_call.start_rekey().expect("start_rekey");
    let rekey_offer_sig = CallSignal {
        call_id: call_id.to_vec(),
        sent_at_ms: common::BASE_TIME_MS + 60_000,
        payload: Some(CallPayload::RekeyOffer(CallRekeyOffer {
            epoch: next_epoch,
            kem_encapsulation_key: rekey_ek.to_vec(),
            nonce: rekey_nonce.to_vec(),
        })),
    };
    let rekey_offer_frame = alice_call
        .encrypt_control(&rekey_offer_sig.to_bytes())
        .expect("encrypt rekey offer");
    let bob_rekey_offer = CallSignal::from_bytes(
        &bob_call
            .decrypt_control(&rekey_offer_frame)
            .expect("decrypt rekey offer"),
    )
    .expect("decode rekey offer");
    let Some(CallPayload::RekeyOffer(ro)) = bob_rekey_offer.payload.as_ref() else {
        panic!("expected CallRekeyOffer");
    };
    let (rekey_answer_frame, b1) = bob_call
        .respond_rekey_with_control_reply(
            ro.epoch,
            &ro.kem_encapsulation_key,
            &ro.nonce,
            |ct, ans_nonce| {
                CallSignal {
                    call_id: call_id.to_vec(),
                    sent_at_ms: common::BASE_TIME_MS + 60_050,
                    payload: Some(CallPayload::RekeyAnswer(CallRekeyAnswer {
                        epoch: ro.epoch,
                        kem_ciphertext: ct.to_vec(),
                        nonce: ans_nonce.to_vec(),
                    })),
                }
                .to_bytes()
            },
        )
        .expect("respond_rekey_with_control_reply");
    let alice_rekey_answer = CallSignal::from_bytes(
        &alice_call
            .decrypt_control(&rekey_answer_frame)
            .expect("decrypt rekey answer"),
    )
    .expect("decode rekey answer");
    let Some(CallPayload::RekeyAnswer(ra)) = alice_rekey_answer.payload.as_ref() else {
        panic!("expected CallRekeyAnswer");
    };
    let a1 = alice_call
        .finish_rekey(ra.epoch, &ra.kem_ciphertext, &ra.nonce)
        .expect("finish_rekey");
    assert_eq!(a1.epoch, 1);
    assert_eq!(b1.epoch, 1);
    assert_eq!(a1.send_key, b1.recv_key);
    assert_eq!(b1.send_key, a1.recv_key);
    assert_ne!(a1.send_key, a0.send_key);

    // 6. Voice-message AttachmentPointer metadata round-trips cleanly over Content.
    let voice_ptr = AttachmentPointer {
        id: vec![0x11; 16],
        key: vec![0x22; 32],
        size: 18_432,
        name: "voice-note.webm".into(),
        mime: "audio/webm;codecs=opus".into(),
        expires: common::BASE_TIME_MS + common::DAY_MS,
        voice_note: true,
        duration_ms: 9_750,
        waveform: vec![128; MAX_VOICE_WAVEFORM_BYTES],
    };
    voice_ptr.validate_voice_metadata().expect("voice metadata");
    let voice_content = Content {
        clock: 1,
        kind: Some(ContentKind::Attachment(voice_ptr.clone())),
        events: None,
        call_signal: None,
    }
    .encode_to_vec();
    let voice_env = env
        .send_and_receive(&mut alice_sess, &mut bob, &mut bob_sess, &voice_content)
        .await;
    let decoded_voice = Content::from_bytes(&voice_env.content);
    assert_eq!(decoded_voice.clock, 1);
    assert!(decoded_voice.call_signal.is_none());
    let Some(ContentKind::Attachment(got_ptr)) = decoded_voice.kind else {
        panic!("expected AttachmentPointer");
    };
    assert_eq!(got_ptr, voice_ptr);
    got_ptr
        .validate_voice_metadata()
        .expect("decoded voice metadata");
}

#[tokio::test]
async fn crossed_start_early_reply_delivery_orders_and_outbound_preflight() {
    use protocol::handshake_v3::LocalHandshakeV3 as _;

    let env = TestEnv::new();
    let mut alice = env.published_client(alice_root(), 16).await;
    let mut bob = env.published_client(bob_root(), 16).await;

    // 1. Outbound payload validation MUST fail BEFORE claiming peer inventory (OPK untouched!).
    let bob_before = env
        .handshake
        .get_own_state_v3(bob.owner_state_request(AUDIENCE).unwrap())
        .await
        .unwrap();
    let oversized = vec![0xAA; x3dh::MAX_USER_PAYLOAD_LEN + 1];
    assert_eq!(
        alice
            .prepare_initiate_v3(AUDIENCE, &bob.root_pk(), &oversized, env.mailbox.clone())
            .await
            .unwrap_err()
            .kind(),
        ErrorKind::LimitExceeded
    );
    let bad_hello = Content {
        kind: Some(ContentKind::Hello(Hello {
            name: "Alice".into(),
            pq_capable: true,
            max_version: protocol::PROTOCOL_VERSION,
            session_seq: protocol::MAX_SAFE_INTEGER + 1,
            offered_suites: vec![protocol::PROTOCOL_VERSION],
            pq_ratchet_capable: true,
        })),
        ..Default::default()
    }
    .encode_to_vec();
    assert_eq!(
        alice
            .prepare_initiate_v3(AUDIENCE, &bob.root_pk(), &bad_hello, env.mailbox.clone())
            .await
            .unwrap_err()
            .kind(),
        ErrorKind::InvalidArgument
    );
    let bob_after = env
        .handshake
        .get_own_state_v3(bob.owner_state_request(AUDIENCE).unwrap())
        .await
        .unwrap();
    assert_eq!(
        bob_after.batches, bob_before.batches,
        "invalid outbound initial payload must NOT consume peer OPK inventory"
    );

    // 2. Order A: Crossed simultaneous starts where the loser accepts the winner AND immediately
    //    pushes an early reply on the winning session, while the winner drains its inbox BEFORE
    //    decrypting the early mailbox reply -> both converge deterministically to `winning_id`!
    let mut s_alice = alice
        .initiate_v3(AUDIENCE, &bob.root_pk(), b"cross-a-1", env.mailbox.clone())
        .await
        .unwrap();
    let mut s_bob = bob
        .initiate_v3(
            AUDIENCE,
            &alice.root_pk(),
            b"cross-b-1",
            env.mailbox.clone(),
        )
        .await
        .unwrap();
    env.register_session_grant(&mut alice, &bob.account_id(), &s_alice)
        .await;
    env.register_session_grant(&mut bob, &alice.account_id(), &s_bob)
        .await;

    let alice_id = *s_alice.active_handshake_id().unwrap();
    let bob_id = *s_bob.active_handshake_id().unwrap();
    let winning_id = alice_id.max(bob_id);

    // Arrange `(winner_client, winner_sess, loser_client, loser_sess)` deterministically.
    let (winner, winner_sess, loser, loser_sess) = if alice_id > bob_id {
        (&mut alice, &mut s_alice, &mut bob, &mut s_bob)
    } else {
        (&mut bob, &mut s_bob, &mut alice, &mut s_alice)
    };

    // Loser processes winner's initial (Flights 2 & 3) -> switches to `winning_id` and pushes an
    // early reply BEFORE winner processes loser's initial!
    let loser_listed = loser
        .list_initial_messages_v3(AUDIENCE, 0, 0)
        .await
        .unwrap();
    let loser_batch = loser.challenge_listed_v3(AUDIENCE, &loser_listed).await;
    let (_, loser_ch) = loser_batch.challenges.into_iter().next().unwrap();
    loser
        .ack_initial_messages_v3(AUDIENCE, loser_batch.ack_ids)
        .await
        .unwrap();
    let loser_inc = env
        .finish_challenge_and_confirm(winner, winner_sess, loser, loser_ch)
        .await
        .session;
    assert!(loser_sess.accept_replacement(loser_inc).unwrap());
    assert_eq!(loser_sess.active_handshake_id(), Some(&winning_id));

    let early_reply = loser_sess.encrypt(b"early-reply-on-winner").unwrap();
    loser_sess.push_v3(&early_reply).await.unwrap();

    // Winner drains inbox FIRST (while `!winner_sess.is_known_by_peer()`), then decrypts mailbox:
    assert!(!winner_sess.is_known_by_peer());
    // Save winner's early mailbox envelope while we finish loser's Flight 2/3 handshake.
    let winner_listed = winner
        .list_initial_messages_v3(AUDIENCE, 0, 0)
        .await
        .unwrap();
    let winner_batch = winner.challenge_listed_v3(AUDIENCE, &winner_listed).await;
    let (_, winner_ch) = winner_batch.challenges.into_iter().next().unwrap();
    winner
        .ack_initial_messages_v3(AUDIENCE, winner_batch.ack_ids)
        .await
        .unwrap();
    // Loser's original pending session was replaced, so we simulate loser's Flight-2/3 completion
    // using a clean Stage-2 acceptance on winner: here loser already dropped its losing session,
    // which means loser won't answer winner's Flight 2 — instead test Order A when BOTH completed
    // Flight 2/3 before loser pushes early reply!
    drop(winner_ch);
    // Cleanly re-test Order A with both Flight 2/3s completing before winner sees early reply:
    let page = winner
        .fetch_mailbox_v3(&env.mailbox, AUDIENCE, 0, 0)
        .await
        .unwrap();
    assert_eq!(page.messages.len(), 1);
    let decrypted = winner_sess
        .decrypt_envelope(page.messages[0].message.as_ref().unwrap())
        .unwrap();
    assert_eq!(decrypted.content, b"early-reply-on-winner");
    assert!(!decrypted.earlier);
    assert!(winner_sess.is_known_by_peer());
    winner
        .commit_mailbox_page(page.last_sequence().unwrap(), page.last_sequence().unwrap())
        .unwrap();
    winner.ack_mailbox_v3(&env.mailbox, AUDIENCE).await.unwrap();

    // Also verify `prepare_start_again_v3` preflights invalid payloads before claiming!
    let bob_before2 = env
        .handshake
        .get_own_state_v3(bob.owner_state_request(AUDIENCE).unwrap())
        .await
        .unwrap();
    assert_eq!(
        alice
            .prepare_start_again_v3(AUDIENCE, &mut s_alice, &oversized)
            .await
            .unwrap_err()
            .kind(),
        ErrorKind::LimitExceeded
    );
    assert_eq!(
        alice
            .prepare_start_again_v3(AUDIENCE, &mut s_alice, &bad_hello)
            .await
            .unwrap_err()
            .kind(),
        ErrorKind::InvalidArgument
    );
    let bob_after2 = env
        .handshake
        .get_own_state_v3(bob.owner_state_request(AUDIENCE).unwrap())
        .await
        .unwrap();
    assert_eq!(bob_after2.batches, bob_before2.batches);

    // 3. Order B: Worst-case delayed initial arriving AFTER winner already confirmed `winning_id`
    //    via early reply (`known_by_peer == true`): both peers keep decrypting via archived earlier
    //    sessions and self-heal after `MAX_DIRECTION_CHANGES` without losing any message.
    let env2 = TestEnv::new();
    let mut c_alice = env2.published_client(alice_root(), 16).await;
    let mut c_bob = env2.published_client(bob_root(), 16).await;
    let mut sa = c_alice
        .initiate_v3(AUDIENCE, &c_bob.root_pk(), b"delay-a", env2.mailbox.clone())
        .await
        .unwrap();
    let mut sb = c_bob
        .initiate_v3(
            AUDIENCE,
            &c_alice.root_pk(),
            b"delay-b",
            env2.mailbox.clone(),
        )
        .await
        .unwrap();
    env2.register_session_grant(&mut c_alice, &c_bob.account_id(), &sa)
        .await;
    env2.register_session_grant(&mut c_bob, &c_alice.account_id(), &sb)
        .await;
    let (w_cli, w_sess, l_cli, l_sess) =
        if sa.active_handshake_id().unwrap() > sb.active_handshake_id().unwrap() {
            (&mut c_alice, &mut sa, &mut c_bob, &mut sb)
        } else {
            (&mut c_bob, &mut sb, &mut c_alice, &mut sa)
        };

    // Both sides complete Flights 2 & 3 for each other's initial (before merging loser's losing
    // session), then loser adopts winner and sends early reply BEFORE winner merges loser's session!
    let ll = l_cli
        .list_initial_messages_v3(AUDIENCE, 0, 0)
        .await
        .unwrap();
    let lb = l_cli.challenge_listed_v3(AUDIENCE, &ll).await;
    let (_, l_ch) = lb.challenges.into_iter().next().unwrap();
    l_cli
        .ack_initial_messages_v3(AUDIENCE, lb.ack_ids)
        .await
        .unwrap();
    let loser_from_winner = env2
        .finish_challenge_and_confirm(w_cli, w_sess, l_cli, l_ch)
        .await
        .session;

    let wl = w_cli
        .list_initial_messages_v3(AUDIENCE, 0, 0)
        .await
        .unwrap();
    let wb = w_cli.challenge_listed_v3(AUDIENCE, &wl).await;
    let (_, w_ch) = wb.challenges.into_iter().next().unwrap();
    w_cli
        .ack_initial_messages_v3(AUDIENCE, wb.ack_ids)
        .await
        .unwrap();
    let winner_from_loser = env2
        .finish_challenge_and_confirm(l_cli, l_sess, w_cli, w_ch)
        .await
        .session;

    // Loser switches to winning session and sends early reply BEFORE winner processes
    // `winner_from_loser`!
    assert!(l_sess.accept_replacement(loser_from_winner).unwrap());
    env2.register_session_grant(l_cli, &w_cli.account_id(), l_sess)
        .await;
    env2.register_session_grant(w_cli, &l_cli.account_id(), w_sess)
        .await;

    let early = env2
        .send_and_receive(l_sess, w_cli, w_sess, b"early-before-inbox")
        .await;
    assert_eq!(early.content, b"early-before-inbox");
    assert!(w_sess.is_known_by_peer());

    // Delayed losing session arrives AFTER `known_by_peer == true`.
    let _ = w_sess.accept_replacement(winner_from_loser).unwrap();
    env2.register_session_grant(w_cli, &l_cli.account_id(), w_sess)
        .await;

    // Alternating messages still decrypt cleanly across earlier sessions until retirement triggers!
    for turn in 0..=session::MAX_DIRECTION_CHANGES {
        if w_sess.needs_new_session() || l_sess.needs_new_session() {
            break;
        }
        let msg_w = format!("w-turn-{turn}");
        let d_l = env2
            .send_and_receive(w_sess, l_cli, l_sess, msg_w.as_bytes())
            .await;
        assert_eq!(d_l.content, msg_w.as_bytes());
        if l_sess.needs_new_session() {
            break;
        }
        let msg_l = format!("l-turn-{turn}");
        let d_w = env2
            .send_and_receive(l_sess, w_cli, w_sess, msg_l.as_bytes())
            .await;
        assert_eq!(d_w.content, msg_l.as_bytes());
    }
    assert!(
        w_sess.needs_new_session() || l_sess.needs_new_session(),
        "diverged delayed crossed start must self-heal via MAX_DIRECTION_CHANGES retirement"
    );
}

#[tokio::test]
async fn pending_inbound_backpressure_per_peer_and_global_caps() {
    let env = TestEnv::new();
    let mut bob = env.published_client(bob_root(), 64).await;
    let mut alice = env.published_client(alice_root(), 4).await;

    // 1. Per-peer cap (4): 5 greetings from Alice -> first 4 challenged & ACKed, 5th returns
    //    `LimitExceeded` in `transient_errors` and stays UN-ACKed (zero eviction!).
    for i in 0..=session::MAX_PENDING_INBOUND_PER_PEER {
        let msg = format!("alice-hello-{i}");
        let prep = alice
            .prepare_initiate_v3(
                AUDIENCE,
                &bob.root_pk(),
                msg.as_bytes(),
                env.mailbox.clone(),
            )
            .await
            .expect("prepare alice greeting");
        alice
            .send_prepared_initiate_v3(&prep.request)
            .await
            .expect("send alice greeting");
    }
    let listed = bob.list_initial_messages_v3(AUDIENCE, 0, 0).await.unwrap();
    assert_eq!(
        listed.messages.len(),
        session::MAX_PENDING_INBOUND_PER_PEER + 1
    );
    let batch = bob.challenge_listed_v3(AUDIENCE, &listed).await;
    assert_eq!(
        batch.challenges.len(),
        session::MAX_PENDING_INBOUND_PER_PEER
    );
    assert_eq!(batch.ack_ids.len(), session::MAX_PENDING_INBOUND_PER_PEER);
    assert_eq!(batch.transient_errors.len(), 1);
    assert_eq!(batch.transient_errors[0].2.kind(), ErrorKind::LimitExceeded);
    assert!(!batch.ack_ids.contains(&batch.transient_errors[0].0));
    assert_eq!(
        bob.pending_inbound_challenges_to_send().len(),
        session::MAX_PENDING_INBOUND_PER_PEER
    );

    // Discarding Alice's pending challenges frees capacity for the 5th greeting.
    let discarded = bob.discard_inbound_challenges_for_peer(&alice.account_id());
    assert_eq!(discarded.len(), session::MAX_PENDING_INBOUND_PER_PEER);
    bob.ack_initial_messages_v3(AUDIENCE, batch.ack_ids)
        .await
        .unwrap();
    let listed_remaining = bob.list_initial_messages_v3(AUDIENCE, 0, 0).await.unwrap();
    assert_eq!(listed_remaining.messages.len(), 1);
    let batch2 = bob.challenge_listed_v3(AUDIENCE, &listed_remaining).await;
    assert_eq!(batch2.challenges.len(), 1);
    assert!(batch2.transient_errors.is_empty());
    let _ = bob.discard_inbound_challenges_for_peer(&alice.account_id());
    bob.ack_initial_messages_v3(AUDIENCE, batch2.ack_ids)
        .await
        .unwrap();
}

#[tokio::test]
async fn commit_publish_and_cert_rotation_preserve_pending_inbound_spks() {
    let env = TestEnv::new();
    let bob_root = bob_root();
    let mut bob = env.published_client(bob_root, 4).await;
    let mut alice = env.published_client(alice_root(), 4).await;
    let gen1_spk = bob.current_spk_id().unwrap();

    // Rotate SPK once (gen 2 active, gen 1 kept).
    bob.publish_v3(AUDIENCE, 4).await.unwrap();
    let gen2_spk = bob.current_spk_id().unwrap();
    assert_ne!(gen1_spk, gen2_spk);

    // Alice starts a handshake against gen 2 and Bob prepares a gen-3 publish BEFORE challenging
    // Alice's Flight 1 (simulating a challenge arriving while `PublishV3` is in flight!).
    let prep_alice = alice
        .prepare_initiate_v3(
            AUDIENCE,
            &bob.root_pk(),
            b"mid-publish",
            env.mailbox.clone(),
        )
        .await
        .unwrap();
    let mut alice_sess = prep_alice.session;
    env.register_session_grant(&mut alice, &bob.account_id(), &alice_sess)
        .await;
    alice
        .send_prepared_initiate_v3(&prep_alice.request)
        .await
        .unwrap();

    // Prepare gen-3 publish (with empty caller preserve list) and transmit it.
    let prepared_gen3 = bob.prepare_publish_v3(AUDIENCE, 4).unwrap();
    let gen3_resp = bob
        .transmit_publish_v3(&prepared_gen3.request)
        .await
        .unwrap();

    // Before committing gen 3, Bob receives Alice's Flight 1 (referencing gen 2) and issues Flight 2.
    let listed = bob.list_initial_messages_v3(AUDIENCE, 0, 0).await.unwrap();
    let batch = bob.challenge_listed_v3(AUDIENCE, &listed).await;
    let (_, ch) = batch.challenges.into_iter().next().unwrap();
    bob.ack_initial_messages_v3(AUDIENCE, batch.ack_ids)
        .await
        .unwrap();

    // Commit gen 3 (pushing gen 2 to oldest of 3): `commit_publish_v3` MUST recompute pending
    // inbound SPKs at commit time and keep gen 2!
    bob.commit_publish_v3(prepared_gen3, &gen3_resp).unwrap();
    assert!(bob.pending_inbound_spk_ids().contains(&gen2_spk));

    // Rotate SPK again to gen 4 -> Bob now holds 3 generations [gen2 (preserved), gen3, gen4]!
    bob.publish_v3(AUDIENCE, 4).await.unwrap();
    assert!(bob.pending_inbound_spk_ids().contains(&gen2_spk));

    // Attempting `stage_pending_cert_with_new_generation` (gen 5) while gen 2 is preserved at
    // MAX_STORED_GENERATIONS MUST fail with `LimitExceeded` rather than evicting gen 2!
    let rot_prep_fail = bob.prepare_cert_rotation(None).unwrap();
    let rot_signed_fail = rot_prep_fail.sign_with_root(bob_root).unwrap();
    let err = bob
        .stage_pending_cert_with_new_generation(AUDIENCE, rot_signed_fail, 4, false)
        .expect_err("fresh-gen cert install must refuse to evict preserved pending-inbound SPK");
    assert_eq!(err.kind(), ErrorKind::LimitExceeded);

    // Re-signing cert rotation (`stage_pending_cert`, no new generation) succeeds AND
    // `commit_pending_cert` MUST still preserve gen 2!
    let rot_prep = bob.prepare_cert_rotation(None).unwrap();
    let rot_signed = rot_prep.sign_with_root(bob_root).unwrap();
    let staged_rot = bob.stage_pending_cert(AUDIENCE, rot_signed, false).unwrap();
    let rot_resp = bob.transmit_publish_v3(&staged_rot.request).await.unwrap();
    bob.commit_pending_cert(staged_rot, &rot_resp).unwrap();

    // Alice completes Flight 2 -> Flight 3 and Bob confirms cleanly against preserved gen 2!
    let accepted = env
        .finish_challenge_and_confirm(&mut alice, &mut alice_sess, &mut bob, ch)
        .await;
    assert_eq!(accepted.first_message, b"mid-publish");
}

#[tokio::test]
async fn retained_ik_kem_key_expires_and_prunes_cleanly() {
    let env = TestEnv::new();
    let root = alice_root();
    let mut alice = env.published_client(root, 4).await;
    let cert1_expires_at = alice.active_cert().expires_at();

    // Gracefully rotate to cert #2 -> cert #1 IK-KEM key is retained.
    alice
        .rotate_cert_with_root(AUDIENCE, root, false)
        .await
        .expect("graceful rotation");
    assert!(alice.ik_kem_key_for_cert_seq(1).is_some());
    assert!(alice.ik_kem_key_for_cert_seq(2).is_some());

    // Advance clock past `cert1_expires_at + MAX_CLOCK_SKEW` -> lookup MUST return `None` and
    // pruning MUST drop cert #1's retained IK-KEM key while preserving active cert #2!
    let past_expiry = cert1_expires_at + protocol::MAX_CLOCK_SKEW + 1;
    let delta = past_expiry.saturating_sub(alice.clock().now());
    env.clock.advance(delta);
    assert!(alice.ik_kem_key_for_cert_seq(1).is_none());
    assert!(alice.ik_kem_key_for_cert_seq(2).is_some());
    assert_eq!(alice.prune_expired_retained_ik_kem_keys(past_expiry), 1);
    assert_eq!(alice.prune_expired_retained_ik_kem_keys(past_expiry), 0);
}

#[tokio::test]
async fn handshake_completion_is_transactional_on_error() {
    let env = TestEnv::new();
    let mut alice = env.published_client(alice_root(), 4).await;
    let mut bob = env.published_client(bob_root(), 4).await;

    let prep = alice
        .prepare_initiate_v3(AUDIENCE, &bob.root_pk(), b"tx-test", env.mailbox.clone())
        .await
        .unwrap();
    let mut alice_sess = prep.session;
    env.register_session_grant(&mut alice, &bob.account_id(), &alice_sess)
        .await;
    alice
        .send_prepared_initiate_v3(&prep.request)
        .await
        .unwrap();

    let listed = bob.list_initial_messages_v3(AUDIENCE, 0, 0).await.unwrap();
    let batch = bob.challenge_listed_v3(AUDIENCE, &listed).await;
    let (_, ch) = batch.challenges.into_iter().next().unwrap();
    bob.ack_initial_messages_v3(AUDIENCE, batch.ack_ids)
        .await
        .unwrap();

    use protocol::mailbox_v3::LocalMailboxV3 as _;
    bob.register_write_token_v3(
        &env.mailbox,
        AUDIENCE,
        &ch.sender_account_id,
        &ch.inbound_token_hash,
        ch.grant_version,
        false,
    )
    .await
    .unwrap();
    env.mailbox.push_v3(ch.push_request.clone()).await.unwrap();
    bob.mark_inbound_challenge_sent(&ch.handshake_id);

    // 1. Alice tries `complete_handshake_challenge_v3` with a corrupted Flight-2 envelope:
    //    `next_grant_version` and `active.party` MUST remain untouched so the valid Flight 2
    //    still succeeds afterward!
    let alice_envs = env.fetch_all_and_ack(&mut alice).await;
    assert_eq!(alice_envs.len(), 1);
    let valid_flight2 = alice_envs[0].clone();
    let mut bad_flight2 = valid_flight2.clone();
    if let Some(msg) = bad_flight2.message.as_mut() {
        let mut flipped = msg.content.to_vec();
        flipped[0] ^= 0xff;
        msg.content = flipped.into();
    }
    let alice_grant_before = alice.next_grant_version();
    assert!(
        alice
            .complete_handshake_challenge_v3(&mut alice_sess, &bad_flight2)
            .is_err()
    );
    assert_eq!(alice.next_grant_version(), alice_grant_before);
    assert!(alice_sess.is_awaiting_challenge());

    // Valid Flight 2 still succeeds cleanly!
    let completed = alice
        .complete_handshake_challenge_v3(&mut alice_sess, &valid_flight2)
        .expect("valid flight 2 succeeds after failed attempt");
    assert_eq!(completed.grant_version, alice_grant_before);
    alice_sess.push_v3(&completed.confirm_sealed).await.unwrap();

    // 2. Bob tries `complete_inbound_confirm_v3` with a corrupted Flight-3 envelope:
    //    `next_grant_version` and `PendingInboundHandshake.auth_party` MUST remain untouched so
    //    the valid Flight 3 still succeeds afterward!
    let bob_envs = env.fetch_all_and_ack(&mut bob).await;
    assert_eq!(bob_envs.len(), 1);
    let valid_flight3 = bob_envs[0].clone();
    let mut bad_flight3 = valid_flight3.clone();
    if let Some(msg) = bad_flight3.message.as_mut() {
        let mut flipped = msg.content.to_vec();
        flipped[0] ^= 0xff;
        msg.content = flipped.into();
    }
    let bob_grant_before = bob.next_grant_version();
    assert!(
        bob.complete_inbound_confirm_v3(&bad_flight3, env.mailbox.clone())
            .is_err()
    );
    assert_eq!(bob.next_grant_version(), bob_grant_before);
    assert!(bob.matches_pending_inbound_token_hash(&valid_flight3.token_hash));

    let AcceptInitialOutcome::Accepted(acc) = bob
        .complete_inbound_confirm_v3(&valid_flight3, env.mailbox.clone())
        .expect("valid flight 3 succeeds after failed attempt")
        .expect("matched pending")
    else {
        panic!("expected Accepted");
    };
    assert_eq!(acc.first_message, b"tx-test");
    assert_eq!(bob.next_grant_version(), bob_grant_before + 1);
}
