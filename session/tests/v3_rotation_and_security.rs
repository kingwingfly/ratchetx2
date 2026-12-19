mod common;

use std::sync::atomic::{AtomicBool, Ordering};

use common::{AUDIENCE, DAY_MS, MINUTE_MS, TestEnv, alice_root, bob_root, carol_root, dave_root};
use pq_identity::{DELEGATION_CERT_CONTEXT, DelegationCert, DelegationCertBody, OpSecretKey};
use protocol::{
    MAX_CLOCK_SKEW,
    handshake_v3::{
        AckInitialMessagesV3Request, AckInitialMessagesV3Response, ClaimBundleV3Request,
        ClaimBundleV3Response, GetManifestV3Request, GetManifestV3Response, GetServerInfoV3Request,
        GetServerInfoV3Response, ListInitialMessagesV3Request, ListInitialMessagesV3Response,
        LocalHandshakeV3, PublishV3Request, PublishV3Response, RefillPrekeysV3Request,
        RefillPrekeysV3Response, SendInitialV3Request, SendInitialV3Response,
    },
};
use session::{
    AcceptInitialOutcome, Client, ErrorKind, PeerCertPin, ProvisionalInitialOutcome,
    ReconcileOutcome, check_server_info_v3_with, get_peer_manifest_v3_with,
    transmit_publish_v3_with, verify_sender_cert_offline,
};

/// Wrapper around `TestHandshake` that injects transient `Server` errors on `GetManifestV3` when
/// `fail_manifest` is toggled on.
#[derive(Clone)]
struct FlakyHandshake {
    inner: common::TestHandshake,
    fail_manifest: std::sync::Arc<AtomicBool>,
}

impl LocalHandshakeV3 for FlakyHandshake {
    async fn get_server_info_v3(
        &self,
        request: GetServerInfoV3Request,
    ) -> protocol::Result<GetServerInfoV3Response> {
        self.inner.get_server_info_v3(request).await
    }

    async fn publish_v3(&self, request: PublishV3Request) -> protocol::Result<PublishV3Response> {
        self.inner.publish_v3(request).await
    }

    async fn refill_prekeys_v3(
        &self,
        request: RefillPrekeysV3Request,
    ) -> protocol::Result<RefillPrekeysV3Response> {
        self.inner.refill_prekeys_v3(request).await
    }

    async fn claim_bundle_v3(
        &self,
        request: ClaimBundleV3Request,
    ) -> protocol::Result<ClaimBundleV3Response> {
        self.inner.claim_bundle_v3(request).await
    }

    async fn get_own_state_v3(
        &self,
        request: protocol::handshake_v3::GetOwnStateV3Request,
    ) -> protocol::Result<protocol::handshake_v3::OwnerSnapshot> {
        self.inner.get_own_state_v3(request).await
    }
    async fn get_manifest_v3(
        &self,
        request: GetManifestV3Request,
    ) -> protocol::Result<GetManifestV3Response> {
        if self.fail_manifest.load(Ordering::SeqCst) {
            return Err(protocol::Error::from(protocol::ErrorKind::Server));
        }
        self.inner.get_manifest_v3(request).await
    }

    async fn send_initial_v3(
        &self,
        request: SendInitialV3Request,
    ) -> protocol::Result<SendInitialV3Response> {
        self.inner.send_initial_v3(request).await
    }

    async fn list_initial_messages_v3(
        &self,
        request: ListInitialMessagesV3Request,
    ) -> protocol::Result<ListInitialMessagesV3Response> {
        self.inner.list_initial_messages_v3(request).await
    }

    async fn ack_initial_messages_v3(
        &self,
        request: AckInitialMessagesV3Request,
    ) -> protocol::Result<AckInitialMessagesV3Response> {
        self.inner.ack_initial_messages_v3(request).await
    }
}

#[tokio::test]
async fn provisional_receive_consumes_nothing_on_every_failure_mode() {
    let env = TestEnv::new();
    let mut alice = env.published_client(alice_root(), 4).await;
    let fail_manifest = std::sync::Arc::new(AtomicBool::new(false));
    let flaky = FlakyHandshake {
        inner: env.handshake.clone(),
        fail_manifest: std::sync::Arc::clone(&fail_manifest),
    };
    let mut bob = Client::from_root_key(flaky, bob_root(), env.clock.server_clock()).unwrap();
    bob.clock().observe(env.clock.now());
    bob.publish_v3(AUDIENCE, 4).await.unwrap();
    assert_eq!(bob.current_opk_count(), 4);

    // Alice sends a valid initial to Bob.
    let _alice_sess = alice
        .initiate_v3(
            AUDIENCE,
            &bob.root_pk(),
            b"real-initial",
            env.mailbox.clone(),
        )
        .await
        .unwrap();
    let listed = bob.list_initial_messages_v3(AUDIENCE, 0, 0).await.unwrap();
    assert_eq!(listed.messages.len(), 1);
    let wire = listed.messages[0].clone();

    // 1. Transient relay failure during `accept_listed_v3` puts item in `transient_errors`,
    // EXCLUDES it from `ack_ids`, and consumes ZERO OPKs!
    fail_manifest.store(true, Ordering::SeqCst);
    let transient_batch = bob
        .accept_listed_v3(AUDIENCE, &listed, env.mailbox.clone())
        .await;
    assert!(transient_batch.accepted.is_empty());
    assert!(transient_batch.rejected.is_empty());
    assert!(transient_batch.ack_ids.is_empty());
    assert_eq!(transient_batch.transient_errors.len(), 1);
    assert_eq!(bob.current_opk_count(), 4);
    fail_manifest.store(false, Ordering::SeqCst);

    // 2. Step 1 (`begin_accept_initial_v3`) is read-only and leaves OPK unconsumed.
    let provisional = || {
        let ProvisionalInitialOutcome::Provisional(provisional) = bob
            .begin_accept_initial_v3(AUDIENCE, &wire)
            .expect("step 1 provisional")
        else {
            panic!("expected Provisional");
        };
        *provisional
    };
    assert_eq!(bob.current_opk_count(), 4);

    // 2a. Check 1 failure: pinned wrong root_pk (Carol's root_pk for Alice's AccountId).
    let wrong_pin = PeerCertPin::from_root_pk(carol_root().public_key());
    let err = verify_sender_cert_offline(
        provisional(),
        alice.active_cert().clone(),
        Some(&wrong_pin),
        0,
        None,
    )
    .expect_err("mismatched pinned root_pk rejected");
    assert_eq!(err.kind(), ErrorKind::UnexpectedPeer);
    assert_eq!(bob.current_opk_count(), 4);

    // 2b. Check 2 failure: equivocating cert at same cert_seq=1 with a DIFFERENT op_pk!
    let alt_op = OpSecretKey::try_generate().unwrap();
    let alt_body = DelegationCertBody::new_with_default_ttl(
        alice.root_pk(),
        &alt_op.public_key(),
        1,
        env.clock.now(),
    )
    .unwrap();
    let alt_sig = alice_root()
        .try_sign(DELEGATION_CERT_CONTEXT, alt_body.to_body_bytes().as_slice())
        .unwrap();
    let alt_cert = DelegationCert::from_body_and_signature(alt_body, alt_sig);
    let err = verify_sender_cert_offline(provisional(), alt_cert, None, 0, None)
        .expect_err("unauthenticated cert digest mismatch");
    assert_eq!(err.kind(), ErrorKind::InvalidInitialMessage);
    assert_eq!(bob.current_opk_count(), 4);

    // 2c. Check 4 failure: revoked cert (`revoked_before_seq = 2` for `cert_seq = 1`).
    let err = verify_sender_cert_offline(provisional(), alice.active_cert().clone(), None, 2, None)
        .expect_err("revoked cert rejected");
    assert_eq!(err.kind(), ErrorKind::CertRevoked);
    assert_eq!(bob.current_opk_count(), 4);

    // 2d. Check 4 failure: superseded cert past cutoff (`enqueued_at > superseded_at + MAX_CLOCK_SKEW`).
    let early_superseded = wire.enqueued_at.saturating_sub(MAX_CLOCK_SKEW + 1_000);
    let err = verify_sender_cert_offline(
        provisional(),
        alice.active_cert().clone(),
        None,
        0,
        Some(early_superseded),
    )
    .expect_err("post-cutoff superseded cert rejected");
    assert_eq!(err.kind(), ErrorKind::CertSuperseded);
    assert_eq!(bob.current_opk_count(), 4);

    // 2e. Check 4 failure: cert expired at `enqueued_at`!
    let mut expired_wire = wire.clone();
    expired_wire.enqueued_at = alice.active_cert().expires_at() + MAX_CLOCK_SKEW + 1_000;
    let ProvisionalInitialOutcome::Provisional(expired_prov) = bob
        .begin_accept_initial_v3(AUDIENCE, &expired_wire)
        .unwrap()
    else {
        panic!("expected Provisional");
    };
    let err = verify_sender_cert_offline(*expired_prov, alice.active_cert().clone(), None, 0, None)
        .expect_err("expired cert at enqueue rejected");
    assert_eq!(err.kind(), ErrorKind::PeerCertExpired);
    assert!(!err.needs_cert_renewal());
    assert_eq!(bob.current_opk_count(), 4);

    // 3. After ALL those failed provisional attempts, the genuine initial STILL commits cleanly
    // because the OPK was NEVER consumed before all 6 checks passed!
    let retry_batch = bob
        .accept_listed_v3(AUDIENCE, &listed, env.mailbox.clone())
        .await;
    assert_eq!(retry_batch.accepted.len(), 1);
    assert_eq!(retry_batch.accepted[0].first_message, b"real-initial");
    assert_eq!(bob.current_opk_count(), 3);
}

#[tokio::test]
async fn graceful_cert_rotation_split_worker_preserves_in_flight_initials_and_resigns_prekeys() {
    let env = TestEnv::new();
    let mut alice = env.published_client(alice_root(), 8).await;
    let mut bob = env.published_client(bob_root(), 8).await;
    let mut carol = env.published_client(carol_root(), 8).await;

    let initial_spk_gen = alice.prekey_generation();
    let initial_spk_id = alice.current_spk_id().expect("alice spk");
    let slot_for_bob_before = alice.peer_slot_id(&bob.account_id());

    // Alice initiates TWO initials to Bob at T0 (`cert_seq = 1`):
    // - #1 is enqueued now (BEFORE rotation -> valid pre-superseded in-flight initial).
    // - #2 is prepared under `cert_seq = 1` now, but delayed until AFTER `superseded_at + skew`
    //   to simulate a post-cutoff stale-cert initial!
    let _alice_to_bob = alice
        .initiate_v3(
            AUDIENCE,
            &bob.root_pk(),
            b"in-flight-before-rotation",
            env.mailbox.clone(),
        )
        .await
        .unwrap();
    let delayed_old_cert_prep = alice
        .prepare_initiate_v3(
            AUDIENCE,
            &bob.root_pk(),
            b"delayed-past-superseded-cutoff",
            env.mailbox.clone(),
        )
        .await
        .unwrap();

    // Advance clock 10 minutes, then Alice performs the split browser `slh_signer` Web Worker
    // graceful rotation (`compromise_revoke = false`)!
    env.clock.advance(10 * MINUTE_MS);

    // Step 1 (Prepare): generates fresh `op_sk_pending` + canonical 2,684-byte `cert_body_bytes`.
    let prepared = alice.prepare_cert_rotation(None).expect("prepare rotation");
    assert_eq!(prepared.cert_seq(), 2);

    // Step 2 (Off-thread SLH-DSA-SHA2-256f sign outside locks):
    let root_sig = alice_root()
        .try_sign(
            DELEGATION_CERT_CONTEXT,
            prepared.cert_body_bytes().as_slice(),
        )
        .expect("worker SLH-DSA sign");
    let signed = prepared
        .finish_with_signature(root_sig)
        .expect("finish_with_signature");

    // Step 3 (Stage): re-signs active SPK + every outstanding OPK batch Merkle root, generates
    // fresh `notify_key`, builds `PublishV3Request`, and leaves routine RPCs signing with
    // `active_op_key` (`cert_seq = 1`)!
    let staged = alice
        .stage_pending_cert(AUDIENCE, signed, false)
        .expect("stage_pending_cert");
    assert!(alice.has_pending_cert());
    assert_eq!(alice.active_cert_seq(), 1);
    assert_eq!(
        alice.prekey_generation(),
        initial_spk_gen,
        "graceful cert rotation MUST NOT increment SPK generation"
    );
    assert_eq!(alice.current_spk_id(), Some(initial_spk_id));

    // Routine signed RPC WHILE pending is staged STILL signs with `active_op_key` (`cert_seq = 1`)
    // and succeeds on the relay!
    let _ = alice
        .list_initial_messages_v3(AUDIENCE, 0, 0)
        .await
        .expect("routine RPC during pending rotation signs with active_op_key");

    // Step 4 & 5 (Transmit `PublishV3` + commit):
    let resp = transmit_publish_v3_with(&env.handshake, &staged.request)
        .await
        .expect("transmit PublishV3");
    assert_eq!(resp.cert_seq, 2);
    alice.commit_pending_cert(staged, &resp).expect("commit");
    assert!(!alice.has_pending_cert());
    assert_eq!(alice.active_cert_seq(), 2);
    assert_eq!(
        alice.peer_slot_id(&bob.account_id()),
        slot_for_bob_before,
        "peer_slot_id must be invariant across cert rotations"
    );

    // Bob fetches Alice's latest manifest FIRST so Bob's pin is ALREADY at `highest_cert_seq = 2`!
    let manifest_res = get_peer_manifest_v3_with(
        &env.handshake,
        AUDIENCE,
        &alice.root_pk(),
        bob.peer_pin(&alice.account_id()),
        bob.clock(),
    )
    .await
    .expect("bob fetches alice cert_seq=2");
    bob.upsert_peer_pin(manifest_res.updated_pin).unwrap();
    assert_eq!(
        bob.peer_pin(&alice.account_id()).unwrap().highest_cert_seq,
        2
    );

    // Now Bob accepts Alice's pre-`superseded_at` in-flight initial (`cert_seq = 1`)!
    // Must SUCCEED AND must NOT downgrade Bob's pin below `highest_cert_seq = 2`!
    let listed = bob.list_initial_messages_v3(AUDIENCE, 0, 0).await.unwrap();
    assert_eq!(listed.messages.len(), 1);
    let in_flight_wire = listed.messages[0].clone();
    let outcome = bob
        .accept_initial_v3(AUDIENCE, &in_flight_wire, env.mailbox.clone())
        .await
        .expect("pre-superseded in-flight initial must be accepted");
    let AcceptInitialOutcome::Accepted(acc) = outcome else {
        panic!("expected Accepted");
    };
    assert_eq!(acc.cert_seq, 1);
    assert_eq!(acc.first_message, b"in-flight-before-rotation");
    assert_eq!(
        bob.peer_pin(&alice.account_id()).unwrap().highest_cert_seq,
        2,
        "accepting superseded in-flight initial MUST NOT downgrade PeerCertPin!"
    );

    // Meanwhile, a distinct initial prepared under superseded `cert_seq = 1` that is enqueued
    // AFTER `superseded_at + MAX_CLOCK_SKEW` is REJECTED with `CertSuperseded`!
    env.clock.advance(MAX_CLOCK_SKEW + 10_000);
    alice.clock().observe(env.clock.now());
    bob.clock().observe(env.clock.now());
    carol.clock().observe(env.clock.now());
    session::send_initial_v3_with(&env.handshake, &delayed_old_cert_prep.request)
        .await
        .expect("relay enqueues delayed initial with post-cutoff enqueued_at");
    let late_listed = bob
        .list_initial_messages_v3(AUDIENCE, in_flight_wire.id, 0)
        .await
        .unwrap();
    assert_eq!(late_listed.messages.len(), 1);
    let sup_err = bob
        .accept_initial_v3(AUDIENCE, &late_listed.messages[0], env.mailbox.clone())
        .await
        .expect_err("post-superseded cutoff initial must fail");
    assert_eq!(sup_err.kind(), ErrorKind::CertSuperseded);

    // Carol claims Alice's bundle AFTER Alice's rotation — verifying Alice's re-signed SPK and
    // re-signed OPK batch Merkle root verify under `cert_seq = 2` and establish a live session!
    let (mut carol_sess, mut alice_sess, hi) = env
        .establish_session(&mut carol, &mut alice, b"carol-uses-resigned-prekeys")
        .await;
    assert_eq!(hi, b"carol-uses-resigned-prekeys");
    let dec = env
        .send_and_receive(
            &mut alice_sess,
            &mut carol,
            &mut carol_sess,
            b"alice-replies-on-cert2",
        )
        .await;
    assert_eq!(dec.content, b"alice-replies-on-cert2");
}

#[tokio::test]
async fn compromise_revocation_immediately_rejects_in_flight_initials_even_when_cached() {
    let env = TestEnv::new();
    let mut alice = env.published_client(alice_root(), 8).await;
    let mut bob = env.published_client(bob_root(), 8).await;
    let mut carol = env.published_client(carol_root(), 8).await;

    // Bob caches Alice's `cert_seq = 1` in his `PeerCertPin` beforehand!
    let pinned = get_peer_manifest_v3_with(
        &env.handshake,
        AUDIENCE,
        &alice.root_pk(),
        None,
        bob.clock(),
    )
    .await
    .unwrap();
    bob.upsert_peer_pin(pinned.updated_pin).unwrap();
    assert_eq!(
        bob.peer_pin(&alice.account_id()).unwrap().known_cert_seq(),
        1
    );

    // Alice sends in-flight initials to BOTH Bob (cached) and Carol (uncached) at T0 (`cert_seq = 1`).
    let _ = alice
        .initiate_v3(
            AUDIENCE,
            &bob.root_pk(),
            b"compromised-to-bob",
            env.mailbox.clone(),
        )
        .await
        .unwrap();
    let _ = alice
        .initiate_v3(
            AUDIENCE,
            &carol.root_pk(),
            b"compromised-to-carol",
            env.mailbox.clone(),
        )
        .await
        .unwrap();

    // Advance 1 minute; Alice triggers COMPROMISE REVOCATION (`compromise_revoke = true`)!
    env.clock.advance(MINUTE_MS);
    alice
        .rotate_cert_with_root(AUDIENCE, alice_root(), true)
        .await
        .expect("compromise revoke rotation");
    assert_eq!(alice.active_cert_seq(), 2);

    // Bob (who cached `cert_seq = 1`!) lists and attempts to accept -> REJECTED with `CertRevoked`
    // and ZERO OPKs consumed!
    let bob_listed = bob.list_initial_messages_v3(AUDIENCE, 0, 0).await.unwrap();
    assert_eq!(bob_listed.messages.len(), 1);
    let bob_err = bob
        .accept_initial_v3(AUDIENCE, &bob_listed.messages[0], env.mailbox.clone())
        .await
        .expect_err("compromised in-flight initial must be rejected even with cached cert");
    assert_eq!(bob_err.kind(), ErrorKind::CertRevoked);
    assert_eq!(bob.current_opk_count(), 8);
    // Also verify `accept_listed_v3` classifies `CertRevoked` as permanent rejection and adds it to `ack_ids`.
    let bob_batch = bob
        .accept_listed_v3(AUDIENCE, &bob_listed, env.mailbox.clone())
        .await;
    assert_eq!(bob_batch.rejected.len(), 1);
    assert_eq!(bob_batch.rejected[0].2.kind(), ErrorKind::CertRevoked);
    assert_eq!(bob_batch.ack_ids.len(), 1);
    bob.ack_initial_messages_v3(AUDIENCE, bob_batch.ack_ids)
        .await
        .unwrap();
    assert_eq!(bob.current_opk_count(), 8);

    // Carol (uncached) also gets `CertRevoked` and consumes ZERO OPKs!
    let carol_listed = carol
        .list_initial_messages_v3(AUDIENCE, 0, 0)
        .await
        .unwrap();
    assert_eq!(carol_listed.messages.len(), 1);
    let carol_err = carol
        .accept_initial_v3(AUDIENCE, &carol_listed.messages[0], env.mailbox.clone())
        .await
        .expect_err("compromised in-flight initial rejected for uncached peer");
    assert_eq!(carol_err.kind(), ErrorKind::CertRevoked);
    assert_eq!(carol.current_opk_count(), 8);

    // A fresh session initiated AFTER revocation under `cert_seq = 2` succeeds!
    let (_, _, hi) = env
        .establish_session(&mut alice, &mut bob, b"fresh-cert2-after-revoke")
        .await;
    assert_eq!(hi, b"fresh-cert2-after-revoke");
}

#[tokio::test]
async fn runway_50d_renewal_trigger_and_31d_initiation_refusal() {
    let env = TestEnv::new();
    let mut alice = env.published_client(alice_root(), 4).await;
    let mut bob = env.published_client(bob_root(), 4).await;

    // Day 0: neither renewal needed nor runway blocked.
    assert!(!alice.needs_cert_renewal());
    assert!(alice.has_initial_runway());

    // Day 49: still below 50-day renewal threshold.
    env.clock.advance(49 * DAY_MS);
    alice.clock().observe(env.clock.now());
    bob.clock().observe(env.clock.now());
    assert!(!alice.needs_cert_renewal());
    assert!(alice.has_initial_runway());

    // Day 50: `needs_cert_renewal()` triggers true; `has_initial_runway()` is still true (40d left >= 31d).
    env.clock.advance(DAY_MS);
    alice.clock().observe(env.clock.now());
    bob.clock().observe(env.clock.now());
    // Re-publish Bob's manifest so Bob's 30-day CapabilityManifestV3 is fresh at day 50.
    bob.publish_v3(AUDIENCE, 4).await.unwrap();
    assert!(alice.needs_cert_renewal());
    assert!(alice.has_initial_runway());
    let _ = alice
        .initiate_v3(AUDIENCE, &bob.root_pk(), b"day-50-ok", env.mailbox.clone())
        .await
        .expect("day 50 still has 40 days runway >= 31d");

    // Day 59 + 1 second: 30.9999 days remaining (< 31 days) -> MUST refuse new InitialBodyV3!
    env.clock.advance(9 * DAY_MS + 1_000);
    alice.clock().observe(env.clock.now());
    bob.clock().observe(env.clock.now());
    assert!(alice.needs_cert_renewal());
    assert!(!alice.has_initial_runway());
    let err = alice
        .initiate_v3(
            AUDIENCE,
            &bob.root_pk(),
            b"too-close-to-expiry",
            env.mailbox.clone(),
        )
        .await
        .expect_err("must refuse initiation when < 31 days cert runway left");
    assert_eq!(err.kind(), ErrorKind::CertRenewalRequired);
    assert!(err.needs_cert_renewal());

    // After rotating Alice's cert, runway is reset to 90 days and initiation succeeds!
    alice
        .rotate_cert_with_root(AUDIENCE, alice_root(), false)
        .await
        .expect("renew alice cert");
    assert!(!alice.needs_cert_renewal());
    assert!(alice.has_initial_runway());
    let _ = alice
        .initiate_v3(AUDIENCE, &bob.root_pk(), b"renewed-ok", env.mailbox.clone())
        .await
        .expect("initiation succeeds after renewal");
}

#[tokio::test]
async fn cert_expired_stale_cert_seq_recovery_and_vault_rollback() {
    let env = TestEnv::new();
    let mut alice = env.published_client(alice_root(), 4).await;
    let mut bob = env.published_client(bob_root(), 4).await;

    // -------------------------------------------------------------------------
    // Part A: Lost PublishV3 response -> StaleCertSeq recovery preserving exact operation identity!
    // -------------------------------------------------------------------------
    let prepared = alice.prepare_cert_rotation(None).unwrap();
    let signed = prepared.sign_with_root(alice_root()).unwrap();
    let staged = alice.stage_pending_cert(AUDIENCE, signed, false).unwrap();

    // Server commits cert_seq = 2, but simulate lost network response: DO NOT call commit_pending_cert!
    let _server_committed = transmit_publish_v3_with(&env.handshake, &staged.request)
        .await
        .expect("server committed cert_seq=2");
    assert_eq!(alice.active_cert_seq(), 1);
    assert!(alice.has_pending_cert());

    // Alice calls `refill_prekeys_v3`: first attempt signs with `cert_seq = 1`, server returns
    // `StaleCertSeq`, Client automatically reconciles via `GetManifestV3`, promotes `pending_cert`
    // to `cert_seq = 2`, re-signs the EXACT SAME `batch_id` & leaves, and succeeds!
    let before_opks = alice.current_opk_count();
    let before_batches = alice.current_opk_batch_count();
    let refill_resp = alice
        .refill_prekeys_v3(AUDIENCE, 4)
        .await
        .expect("refill recovers transparently from StaleCertSeq");
    assert_eq!(alice.active_cert_seq(), 2);
    assert!(!alice.has_pending_cert());
    assert_eq!(alice.current_opk_count(), before_opks + 4);
    assert_eq!(alice.current_opk_batch_count(), before_batches + 1);
    assert_eq!(refill_resp.remaining_opks as usize, before_opks + 4);
    assert_eq!(refill_resp.live_batches as usize, before_batches + 1);

    // Also test manual low-level `StaleCertSeq` on `AckInitialMessagesV3` preserving exact `ids`!
    let _ = bob
        .initiate_v3(AUDIENCE, &alice.root_pk(), b"hi-alice", env.mailbox.clone())
        .await
        .unwrap();
    let listed = alice
        .list_initial_messages_v3(AUDIENCE, 0, 0)
        .await
        .unwrap();
    let inbox_ids: Vec<u64> = listed.messages.iter().map(|m| m.id).collect();
    assert_eq!(inbox_ids.len(), 1);

    // Stage cert_seq = 3 and transmit without committing locally.
    let prep3 = alice.prepare_cert_rotation(None).unwrap();
    let signed3 = prep3.sign_with_root(alice_root()).unwrap();
    let staged3 = alice.stage_pending_cert(AUDIENCE, signed3, false).unwrap();
    let _ = transmit_publish_v3_with(&env.handshake, &staged3.request)
        .await
        .unwrap();

    // Manually sign ack with stale `cert_seq = 2` -> server returns `StaleCertSeq` (`needs_resign()`).
    let stale_ack_req = alice
        .sign_ack_initial_messages_v3(AUDIENCE, &inbox_ids)
        .unwrap()
        .pop()
        .expect("one ack batch");
    assert_eq!(stale_ack_req.cert_seq, 2);
    let err: session::Error = env
        .handshake
        .ack_initial_messages_v3(stale_ack_req.clone())
        .await
        .expect_err("stale ack rejected")
        .into();
    assert_eq!(err.kind(), ErrorKind::StaleCertSeq);
    assert!(err.needs_resign());

    // Reconcile promotes `pending_cert` (seq=3), and `resign_ack_initial_messages_v3` preserves exact IDs!
    let outcome = alice.reconcile_with_server(AUDIENCE).await.unwrap();
    assert_eq!(
        outcome,
        ReconcileOutcome::PendingCertPromoted { cert_seq: 3 }
    );
    let resigned_ack = alice
        .resign_ack_initial_messages_v3(&stale_ack_req)
        .unwrap();
    assert_eq!(resigned_ack.cert_seq, 3);
    assert_eq!(resigned_ack.ids, inbox_ids);
    env.handshake
        .ack_initial_messages_v3(resigned_ack)
        .await
        .expect("resigned ack succeeds");

    // -------------------------------------------------------------------------
    // Part B: Vault rollback (`server_cert_seq > local_cert_seq` without pending_cert)!
    // -------------------------------------------------------------------------
    let mut dave_v1 = env.client_from_root(dave_root());
    // Simulate another device / newer vault advancing the relay to `cert_seq = 2` (with
    // `manifest_seq = 2, generation = 2`) while `dave_v1` stays rolled back at `cert_seq = 1`.
    let mut dave_other = env.published_client(dave_root(), 4).await;
    let dave_prep2 = dave_other.prepare_cert_rotation(Some(1)).unwrap();
    let dave_signed2 = dave_prep2.sign_with_root(dave_root()).unwrap();
    let dave_staged2 = dave_other
        .stage_pending_cert_with_new_generation(AUDIENCE, dave_signed2, 4, false)
        .unwrap();
    let resp2 = transmit_publish_v3_with(&env.handshake, &dave_staged2.request)
        .await
        .unwrap();
    dave_other
        .commit_pending_cert(dave_staged2, &resp2)
        .unwrap();
    assert_eq!(dave_other.active_cert_seq(), 2);

    // Now `dave_v1` still has `cert_seq = 1` (rolled-back vault). `reconcile_with_server` MUST
    // report `RotationRequired { server_cert_seq: 2, next_cert_seq: 3, needs_new_spk_generation: true }`!
    let rollback = dave_v1.reconcile_with_server(AUDIENCE).await.unwrap();
    assert_eq!(
        rollback,
        ReconcileOutcome::RotationRequired {
            server_cert_seq: 2,
            next_cert_seq: 3,
            needs_new_spk_generation: true,
        }
    );
    assert_eq!(dave_v1.next_cert_seq_for_server(2).unwrap(), 3);

    // Dave prepares rotation with `server_cert_seq = Some(2)` -> mints `cert_seq = 3`, avoiding
    // `CertEquivocation` lockout. Since the relay moved past `dave_v1`'s SPK generation, plain
    // `stage_pending_cert` rejects with `StaleVersion` and `stage_pending_cert_with_new_generation`
    // (with `opk_count = 0` so no stale `batch_id` can collide) recovers cleanly!
    let dave_prep3 = dave_v1.prepare_cert_rotation(Some(2)).unwrap();
    assert_eq!(dave_prep3.cert_seq(), 3);
    let dave_signed3 = dave_prep3.sign_with_root(dave_root()).unwrap();
    let dave_staged3 = dave_v1
        .stage_pending_cert_with_new_generation(AUDIENCE, dave_signed3, 0, false)
        .unwrap();
    #[cfg(feature = "prost")]
    let before_ack = session::proto::ClientState::from(dave_v1.state());
    let resp3 = transmit_publish_v3_with(&env.handshake, &dave_staged3.request)
        .await
        .unwrap();
    dave_v1.commit_pending_cert(dave_staged3, &resp3).unwrap();
    assert_eq!(dave_v1.active_cert_seq(), 3);
    assert_eq!(resp3.max_batch_id, 2);
    #[cfg(feature = "prost")]
    {
        let mut lost = restore_client(&env, &before_ack);
        assert!(matches!(
            lost.reconcile_with_server(AUDIENCE).await.unwrap(),
            ReconcileOutcome::PendingCertPromoted { cert_seq: 3 }
        ));
        let session::OwnerRequest::Refill(next) = lost.pending_request().unwrap().unwrap() else {
            panic!()
        };
        assert_eq!(next.cert_seq, 3);
        assert_eq!(next.expected_base.unwrap().max_batch_id, Some(2));
        assert_eq!(next.batch.unwrap().batch_id, 3);
    }
    let dave_refill = dave_v1.refill_prekeys_v3(AUDIENCE, 4).await.unwrap();
    assert_eq!(dave_refill.remaining_opks, 4);
    let _ = dave_v1
        .list_initial_messages_v3(AUDIENCE, 0, 0)
        .await
        .expect("dave recovered cleanly at cert_seq=3");

    // -------------------------------------------------------------------------
    // Part C: Typed `CertExpired` on routine RPC after 90-day TTL + recovery!
    // -------------------------------------------------------------------------
    env.clock.advance(91 * DAY_MS);
    alice.clock().observe(env.clock.now());
    let exp_err = alice
        .list_initial_messages_v3(AUDIENCE, 0, 0)
        .await
        .expect_err("expired cert must return typed CertExpired");
    assert_eq!(exp_err.kind(), ErrorKind::CertExpired);
    assert!(exp_err.needs_cert_renewal());

    // Alice renews her expired cert (seq = 4) and routine RPCs immediately succeed again!
    alice
        .rotate_cert_with_root(AUDIENCE, alice_root(), false)
        .await
        .expect("renew expired cert");
    assert_eq!(alice.active_cert_seq(), 4);
    let _ = alice
        .list_initial_messages_v3(AUDIENCE, 0, 0)
        .await
        .expect("routine RPC succeeds after renewing expired cert");

    // Check ServerInfoV3 compatibility helper while we're here.
    let info = check_server_info_v3_with(&env.handshake, AUDIENCE)
        .await
        .expect("server info v3");
    assert_eq!(info.protocol_version, protocol::PROTOCOL_VERSION);
}

#[tokio::test]
async fn reconcile_rejects_rollback_and_equivocation_without_mutating_manifest_digests() {
    use bytes::Bytes;
    use protocol::{
        PROTOCOL_VERSION,
        handshake_v3::{CapabilityManifestV3, DelegationCert as WireCert},
    };

    let env = TestEnv::new();
    let mut alice = env.published_client(alice_root(), 4).await;
    let retained_spk_id = alice.current_spk_id().expect("alice spk");

    // Capture a valid old cert_seq = 1 with a different keypair/manifest to test rollback after
    // Alice rotates to cert_seq = 2, AND an equivocating cert at cert_seq = 2.
    alice
        .rotate_cert_with_root(AUDIENCE, alice_root(), false)
        .await
        .expect("rotate alice to seq=2");
    assert_eq!(alice.active_cert_seq(), 2);

    let before_dbg = format!("{:?}", alice.state());

    // 1. Rolled-back server response (`cert_seq = 1 < active_cert_seq = 2`) carrying a freshly
    //    signed manifest referencing Alice's retained `spk_id`.
    let old_op = OpSecretKey::try_generate().unwrap();
    let old_body = DelegationCertBody::new_with_default_ttl(
        alice.root_pk(),
        &old_op.public_key(),
        1,
        env.clock.now(),
    )
    .unwrap();
    let old_sig = alice_root()
        .try_sign(DELEGATION_CERT_CONTEXT, old_body.to_body_bytes().as_slice())
        .unwrap();
    let old_cert = DelegationCert::from_body_and_signature(old_body, old_sig);
    let mut forged_manifest_1 = CapabilityManifestV3 {
        version: PROTOCOL_VERSION,
        audience: AUDIENCE.to_owned(),
        account_id: Bytes::copy_from_slice(alice.account_id().as_bytes()),
        cert_seq: 1,
        manifest_seq: 99,
        generation: alice.prekey_generation(),
        issued_at: env.clock.now(),
        expires_at: env.clock.now() + 30 * DAY_MS,
        spk_id: Bytes::copy_from_slice(&retained_spk_id),
        signature: Bytes::new(),
    };
    forged_manifest_1.sign(&old_op).unwrap();

    let rollback_resp = GetManifestV3Response {
        manifest: Some(forged_manifest_1),
        cert_seq: 1,
        revoked_before_seq: 0,
        cert: Some(WireCert::from(&old_cert)),
        requested_cert: None,
    };
    let err = alice
        .reconcile_with_manifest_v3(&rollback_resp, AUDIENCE)
        .expect_err("rolled-back cert_seq must fail with CertEquivocation");
    assert_eq!(err.kind(), ErrorKind::CertEquivocation);
    assert_eq!(
        format!("{:?}", alice.state()),
        before_dbg,
        "rolled-back reconcile MUST NOT mutate recent_manifest_digests or client state"
    );

    // 2. Equivocating server response at `cert_seq = 2` (same seq as active_cert, different op_pk)
    //    carrying a freshly signed manifest referencing Alice's retained `spk_id`.
    let equiv_op = OpSecretKey::try_generate().unwrap();
    let equiv_body = DelegationCertBody::new_with_default_ttl(
        alice.root_pk(),
        &equiv_op.public_key(),
        2,
        env.clock.now(),
    )
    .unwrap();
    let equiv_sig = alice_root()
        .try_sign(
            DELEGATION_CERT_CONTEXT,
            equiv_body.to_body_bytes().as_slice(),
        )
        .unwrap();
    let equiv_cert = DelegationCert::from_body_and_signature(equiv_body, equiv_sig);
    let mut forged_manifest_2 = CapabilityManifestV3 {
        version: PROTOCOL_VERSION,
        audience: AUDIENCE.to_owned(),
        account_id: Bytes::copy_from_slice(alice.account_id().as_bytes()),
        cert_seq: 2,
        manifest_seq: 100,
        generation: alice.prekey_generation(),
        issued_at: env.clock.now(),
        expires_at: env.clock.now() + 30 * DAY_MS,
        spk_id: Bytes::copy_from_slice(&retained_spk_id),
        signature: Bytes::new(),
    };
    forged_manifest_2.sign(&equiv_op).unwrap();

    let equiv_resp = GetManifestV3Response {
        manifest: Some(forged_manifest_2),
        cert_seq: 2,
        revoked_before_seq: 0,
        cert: Some(WireCert::from(&equiv_cert)),
        requested_cert: None,
    };
    let err2 = alice
        .reconcile_with_manifest_v3(&equiv_resp, AUDIENCE)
        .expect_err("equivocating cert_seq=2 must fail with CertEquivocation");
    assert_eq!(err2.kind(), ErrorKind::CertEquivocation);
    assert_eq!(
        format!("{:?}", alice.state()),
        before_dbg,
        "equivocating reconcile MUST NOT mutate recent_manifest_digests or client state"
    );
}

#[tokio::test]
async fn fetch_and_verify_sender_cert_runs_cheap_checks_before_slh_dsa_and_propagates_followup_revocation()
 {
    use std::collections::VecDeque;
    use std::sync::{Arc, Mutex};

    use bytes::Bytes;
    use protocol::{
        MAX_SAFE_INTEGER,
        handshake_v3::{DelegationCert as WireCert, RequestedCertV3},
    };
    use session::fetch_and_verify_sender_cert_v3;

    #[derive(Clone)]
    struct ScriptedManifestHandshake {
        responses: Arc<Mutex<VecDeque<GetManifestV3Response>>>,
    }

    impl LocalHandshakeV3 for ScriptedManifestHandshake {
        async fn get_server_info_v3(
            &self,
            _: GetServerInfoV3Request,
        ) -> protocol::Result<GetServerInfoV3Response> {
            unreachable!()
        }
        async fn publish_v3(&self, _: PublishV3Request) -> protocol::Result<PublishV3Response> {
            unreachable!()
        }
        async fn refill_prekeys_v3(
            &self,
            _: RefillPrekeysV3Request,
        ) -> protocol::Result<RefillPrekeysV3Response> {
            unreachable!()
        }
        async fn claim_bundle_v3(
            &self,
            _: ClaimBundleV3Request,
        ) -> protocol::Result<ClaimBundleV3Response> {
            unreachable!()
        }
        async fn get_own_state_v3(
            &self,
            _: protocol::handshake_v3::GetOwnStateV3Request,
        ) -> protocol::Result<protocol::handshake_v3::OwnerSnapshot> {
            unreachable!()
        }
        async fn get_manifest_v3(
            &self,
            _: GetManifestV3Request,
        ) -> protocol::Result<GetManifestV3Response> {
            Ok(self
                .responses
                .lock()
                .unwrap()
                .pop_front()
                .expect("scripted GetManifestV3Response"))
        }
        async fn send_initial_v3(
            &self,
            _: SendInitialV3Request,
        ) -> protocol::Result<SendInitialV3Response> {
            unreachable!()
        }
        async fn list_initial_messages_v3(
            &self,
            _: ListInitialMessagesV3Request,
        ) -> protocol::Result<ListInitialMessagesV3Response> {
            unreachable!()
        }
        async fn ack_initial_messages_v3(
            &self,
            _: AckInitialMessagesV3Request,
        ) -> protocol::Result<AckInitialMessagesV3Response> {
            unreachable!()
        }
    }

    fn corrupt_sig(cert: &DelegationCert) -> WireCert {
        let mut wire = WireCert::from(cert);
        let mut sig = wire.signature.to_vec();
        sig[0] ^= 0xFF;
        wire.signature = Bytes::from(sig);
        wire
    }

    let env = TestEnv::new();
    let mut alice = env.published_client(alice_root(), 4).await;
    let mut bob = env.published_client(bob_root(), 4).await;

    let alice_cert_1 = alice.active_cert().clone();
    let _ = alice
        .initiate_v3(
            AUDIENCE,
            &bob.root_pk(),
            b"cheap-before-slh",
            env.mailbox.clone(),
        )
        .await
        .unwrap();
    let listed = bob.list_initial_messages_v3(AUDIENCE, 0, 0).await.unwrap();
    let wire = listed.messages[0].clone();

    // 1a. Uncached peer + corrupted SLH-DSA signature on active cert:
    //     MUST fail cheap Check 2 (`CertEquivocation` on `cert_digest_a`) strictly BEFORE
    //     expensive `SLH-DSA-SHA2-256f` verification (which would return `InvalidKeys`)!
    let ProvisionalInitialOutcome::Provisional(prov_fresh) =
        bob.begin_accept_initial_v3(AUDIENCE, &wire).unwrap()
    else {
        panic!("expected Provisional");
    };
    let scripted_corrupt = ScriptedManifestHandshake {
        responses: Arc::new(Mutex::new(VecDeque::from([GetManifestV3Response {
            manifest: None,
            cert_seq: 1,
            revoked_before_seq: 0,
            cert: Some(corrupt_sig(&alice_cert_1)),
            requested_cert: None,
        }]))),
    };
    let err = fetch_and_verify_sender_cert_v3(&scripted_corrupt, *prov_fresh, None, bob.clock())
        .await
        .expect_err("cheap Check 2 must run before SLH-DSA verify");
    assert_eq!(err.kind(), ErrorKind::InvalidInitialMessage);

    // An authentic initial with a matching certificate digest reports enqueue-time expiry.
    let mut expired_wire = wire.clone();
    expired_wire.enqueued_at = alice_cert_1.expires_at() + MAX_CLOCK_SKEW + 5_000;
    let ProvisionalInitialOutcome::Provisional(expired_prov) = bob
        .begin_accept_initial_v3(AUDIENCE, &expired_wire)
        .unwrap()
    else {
        panic!("expected Provisional");
    };
    let scripted_expired = ScriptedManifestHandshake {
        responses: Arc::new(Mutex::new(VecDeque::from([GetManifestV3Response {
            manifest: None,
            cert_seq: 1,
            revoked_before_seq: 0,
            cert: Some(WireCert::from(&alice_cert_1)),
            requested_cert: None,
        }]))),
    };
    let err = fetch_and_verify_sender_cert_v3(&scripted_expired, *expired_prov, None, bob.clock())
        .await
        .expect_err("authenticated initial expired at enqueue");
    assert_eq!(err.kind(), ErrorKind::PeerCertExpired);
    assert!(!err.needs_cert_renewal());

    // 2. Rotated peer (`resp.cert_seq = 2 > cert_seq_a = 1`) where BOTH active cert AND requested
    //    cert have corrupted SLH-DSA signatures AND requested cert has wrong digest -> MUST fail
    //    cheap Check 2 (`CertEquivocation`) BEFORE running SLH-DSA on either cert!
    env.clock.advance(MINUTE_MS);
    alice.clock().observe(env.clock.now());
    bob.clock().observe(env.clock.now());
    alice
        .rotate_cert_with_root(AUDIENCE, alice_root(), false)
        .await
        .unwrap();
    let alice_cert_2 = alice.active_cert().clone();

    let alt_op = OpSecretKey::try_generate().unwrap();
    let alt_body = DelegationCertBody::new_with_default_ttl(
        alice.root_pk(),
        &alt_op.public_key(),
        1,
        env.clock.now(),
    )
    .unwrap();
    let alt_cert =
        DelegationCert::from_body_and_signature(alt_body, alice_cert_1.signature().clone());
    let prov = || {
        let ProvisionalInitialOutcome::Provisional(prov) =
            bob.begin_accept_initial_v3(AUDIENCE, &wire).unwrap()
        else {
            panic!("expected Provisional");
        };
        *prov
    };
    let scripted_rot = ScriptedManifestHandshake {
        responses: Arc::new(Mutex::new(VecDeque::from([GetManifestV3Response {
            manifest: None,
            cert_seq: 2,
            revoked_before_seq: 0,
            cert: Some(corrupt_sig(&alice_cert_2)),
            requested_cert: Some(RequestedCertV3 {
                cert: Some(corrupt_sig(&alt_cert)),
                superseded_at: env.clock.now(),
            }),
        }]))),
    };
    let err = fetch_and_verify_sender_cert_v3(&scripted_rot, prov(), None, bob.clock())
        .await
        .expect_err("cheap Check 2 must run before SLH-DSA verify on both certs");
    assert_eq!(err.kind(), ErrorKind::InvalidInitialMessage);

    // 3. Follow-up `revoked_before_seq` validation & propagation when `cache_matches_seq == true`
    //    and Alice rotated (`resp.cert_seq = 2 > cert_seq_a = 1`):
    let cached_pin_1 = PeerCertPin::from_verified_cert(alice_cert_1.clone(), 0).unwrap();

    // 3a. Out-of-range `follow_up.revoked_before_seq > MAX_SAFE_INTEGER` rejected as InvalidResponse!
    let scripted_bad_followup = ScriptedManifestHandshake {
        responses: Arc::new(Mutex::new(VecDeque::from([
            GetManifestV3Response {
                manifest: None,
                cert_seq: 2,
                revoked_before_seq: 0,
                cert: Some(WireCert::from(&alice_cert_2)),
                requested_cert: None,
            },
            GetManifestV3Response {
                manifest: None,
                cert_seq: 2,
                revoked_before_seq: MAX_SAFE_INTEGER + 1,
                cert: None,
                requested_cert: Some(RequestedCertV3 {
                    cert: Some(WireCert::from(&alice_cert_1)),
                    superseded_at: env.clock.now(),
                }),
            },
        ]))),
    };
    let err = fetch_and_verify_sender_cert_v3(
        &scripted_bad_followup,
        prov(),
        Some(&cached_pin_1),
        bob.clock(),
    )
    .await
    .expect_err("follow_up.revoked_before_seq > MAX_SAFE_INTEGER rejected");
    assert_eq!(err.kind(), ErrorKind::InvalidResponse);

    // 3b. Valid updated `follow_up.revoked_before_seq = 1` propagates into BOTH
    //     `VerifiedSenderCert.revoked_before_seq` AND `updated_pin.revoked_before_seq`!
    let scripted_good_followup = ScriptedManifestHandshake {
        responses: Arc::new(Mutex::new(VecDeque::from([
            GetManifestV3Response {
                manifest: None,
                cert_seq: 2,
                revoked_before_seq: 0,
                cert: Some(WireCert::from(&alice_cert_2)),
                requested_cert: None,
            },
            GetManifestV3Response {
                manifest: None,
                cert_seq: 2,
                revoked_before_seq: 1,
                cert: None,
                requested_cert: Some(RequestedCertV3 {
                    cert: Some(WireCert::from(&alice_cert_1)),
                    superseded_at: env.clock.now(),
                }),
            },
        ]))),
    };
    let verified = fetch_and_verify_sender_cert_v3(
        &scripted_good_followup,
        prov(),
        Some(&cached_pin_1),
        bob.clock(),
    )
    .await
    .expect("valid follow_up succeeds and propagates revoked_before_seq");
    assert_eq!(verified.revoked_before_seq(), 1);
    assert_eq!(verified.updated_pin().revoked_before_seq, 1);
    assert_eq!(verified.updated_pin().highest_cert_seq, 2);
}

#[cfg(feature = "prost")]
#[tokio::test]
async fn begin_accept_initial_rejects_manifest_digest_spk_id_mismatch() {
    use party::Party;
    use protocol::handshake_v3::InitialBodyV3;
    use ratchetx2::KemSeed;
    use session::claim_peer_bundle_v3;

    let env = TestEnv::new();
    let alice = env.published_client(alice_root(), 4).await;
    let mut bob = env.published_client(bob_root(), 4).await;

    // Claim Bob's SPK #1 bundle, then rotate Bob to SPK #2 (so Bob retains SPK #1 AND holds
    // both manifest #1 and manifest #2 in `recent_manifest_digests` with `manifest_digest_spks`).
    let claim_1 = claim_peer_bundle_v3(
        &env.handshake,
        alice.claim_ticket(AUDIENCE, &bob.root_pk()).unwrap(),
        alice.clock(),
    )
    .await
    .unwrap();
    bob.publish_v3(AUDIENCE, 4).await.unwrap();
    let claim_2 = claim_peer_bundle_v3(
        &env.handshake,
        alice.claim_ticket(AUDIENCE, &bob.root_pk()).unwrap(),
        alice.clock(),
    )
    .await
    .unwrap();
    let cross_bundle = claim_1.bundle();
    let mut stored = session::proto::ClientState::from(bob.state());
    let binding = stored
        .manifest_bindings
        .iter_mut()
        .find(|b| b.digest == cross_bundle.raw().manifest_digest)
        .unwrap();
    binding.spk_id = claim_2.bundle().raw().spk.spk_id.to_vec();
    let bob = session::Client::restore(
        env.handshake.clone(),
        session::ClientState::try_from(&stored).unwrap(),
    );

    // Sign with a fresh Alice client's active key via `x3dh` directly.
    let op_sk = OpSecretKey::try_generate().unwrap();
    let body = DelegationCertBody::new_with_default_ttl(
        alice.root_pk(),
        &op_sk.public_key(),
        1,
        env.clock.now(),
    )
    .unwrap();
    let sig = alice_root()
        .try_sign(DELEGATION_CERT_CONTEXT, body.to_body_bytes().as_slice())
        .unwrap();
    let cert_a = DelegationCert::from_body_and_signature(body, sig);

    let init = cross_bundle
        .initiate(&cert_a, &op_sk, &bob.root_pk(), AUDIENCE, b"cross-spk")
        .unwrap();
    let mut party = Party::init_initiator(
        (*init.agreement.rk_0).into(),
        (*init.agreement.ck_a1).into(),
        (*init.agreement.hk_a1).into(),
        (*init.agreement.nhk_b1).into(),
        KemSeed::from_bytes(*init.local_dk_a1_seed),
        init.agreement.associated_data,
    )
    .unwrap();
    let inner_bytes = init.inner_payload.encode().unwrap();
    let first_message = party.encrypt(&inner_bytes).unwrap();
    let wire = InitialBodyV3::new(&init.message, first_message).delivered(0, env.clock.now());

    let err = bob
        .begin_accept_initial_v3(AUDIENCE, &wire)
        .expect_err("manifest_digest bound to SPK #2 must not accept decapsulation under SPK #1");
    assert_eq!(err.kind(), ErrorKind::DowngradeDetected);
}

#[tokio::test]
async fn claim_ticket_preserves_inventory_on_runway_refusal_and_rechecks_live_pin() {
    let env = TestEnv::new();
    let mut alice = env.published_client(alice_root(), 2).await;
    let mut bob = env.published_client(bob_root(), 2).await;
    let ticket = alice.claim_ticket(AUDIENCE, &bob.root_pk()).unwrap();
    let claimed = session::claim_peer_bundle_v3(&env.handshake, ticket, alice.clock())
        .await
        .unwrap();
    let mut advanced = claimed.updated_pin().clone();
    let revoke = bob
        .rotate_cert_with_root(AUDIENCE, bob_root(), true)
        .await
        .unwrap();
    advanced
        .apply_live_cert(bob.active_cert(), revoke.revoked_before_seq)
        .unwrap();
    alice.upsert_peer_pin(advanced).unwrap();
    let e = alice
        .finish_prepare_initiate_v3(claimed, b"", env.mailbox.clone())
        .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::CertRevoked);
    env.clock.advance(60 * DAY_MS);
    alice.clock().observe(env.clock.now());
    bob.clock().observe(env.clock.now());
    let inventory = || bob.owner_state_request(AUDIENCE).unwrap();
    let before = env.handshake.get_own_state_v3(inventory()).await.unwrap();
    assert_eq!(
        alice
            .prepare_initiate_v3(AUDIENCE, &bob.root_pk(), b"", env.mailbox.clone())
            .await
            .unwrap_err()
            .kind(),
        ErrorKind::CertRenewalRequired
    );
    assert_eq!(
        env.handshake.get_own_state_v3(inventory()).await.unwrap(),
        before
    );
}

#[tokio::test]
async fn pin_limit_preserves_opk_and_spk_replay_and_keeps_greetings_unacknowledged() {
    let env = TestEnv::new();
    let mut alice = env.published_client(alice_root(), 0).await;
    let mut bob = env.published_client(bob_root(), 1).await;
    for i in 0..session::MAX_PEER_PINS {
        let mut pk = [0; 64];
        pk[..8].copy_from_slice(&(i as u64).to_be_bytes());
        bob.pin_peer_root_pk(pq_identity::RootPublicKey::from_bytes(pk))
            .unwrap();
    }
    for payload in [b"opk".as_slice(), b"spk"] {
        alice
            .initiate_v3(AUDIENCE, &bob.root_pk(), payload, env.mailbox.clone())
            .await
            .unwrap();
    }
    let page = bob.list_initial_messages_v3(AUDIENCE, 0, 0).await.unwrap();
    assert_eq!(page.messages.len(), 2);
    for _ in 0..2 {
        let batch = bob
            .accept_listed_v3(AUDIENCE, &page, env.mailbox.clone())
            .await;
        assert!(batch.ack_ids.is_empty());
        assert!(batch.accepted.is_empty());
        assert_eq!(batch.transient_errors.len(), 2);
        assert!(
            batch
                .transient_errors
                .iter()
                .all(|(_, _, e)| e.kind() == ErrorKind::LimitExceeded)
        );
        assert_eq!(bob.current_opk_count(), 1);
    }
}

#[cfg(feature = "prost")]
fn restore_client(env: &TestEnv, state: &session::proto::ClientState) -> common::TestClient {
    Client::restore(
        env.handshake.clone(),
        session::ClientState::try_from(state).unwrap(),
    )
    .with_clock(env.clock.server_clock())
}

#[cfg(feature = "prost")]
#[tokio::test]
async fn restored_compromise_prepare_send_ack_and_websocket_hint_are_idempotent() {
    let env = TestEnv::new();
    let mut owner = env.published_client(alice_root(), 2).await;
    let candidate = owner
        .prepare_cert_rotation(None)
        .unwrap()
        .sign_with_root(alice_root())
        .unwrap();
    let prepared = owner.stage_pending_cert(AUDIENCE, candidate, true).unwrap();
    let disk = session::proto::ClientState::from(owner.state());
    let mut restored = restore_client(&env, &disk);
    let session::OwnerRequest::Publish(retry) = restored.pending_request().unwrap().unwrap() else {
        panic!()
    };
    assert!(retry.compromise_revoke);
    assert_eq!(retry.operation_id, prepared.request.operation_id);
    let receipt = env.handshake.publish_v3(*retry).await.unwrap();
    let mut wrong = receipt.clone();
    wrong.revoked_before_seq = 0;
    assert_eq!(
        restored.apply_mutation_receipt(&wrong).unwrap_err().kind(),
        ErrorKind::InvalidResponse
    );
    assert!(restored.has_pending_cert());
    assert_eq!(restored.active_cert_seq(), 1);
    let mut lost = restore_client(&env, &disk);
    assert!(matches!(
        lost.reconcile_with_server(AUDIENCE).await.unwrap(),
        ReconcileOutcome::PendingCertPromoted { cert_seq: 2 }
    ));
    assert!(!lost.apply_mutation_receipt(&receipt).unwrap());
    assert!(!lost.expiry_requires_rotation(1));
    assert!(lost.expiry_requires_rotation(2));
    assert_eq!(lost.notify_key_gen(), receipt.notify_key_gen);
    assert!(restored.apply_mutation_receipt(&receipt).unwrap());
    let after = restore_client(&env, &session::proto::ClientState::from(restored.state()));
    assert!(after.pending_mutation().is_none());
    assert_eq!(after.active_cert_seq(), 2);
    let state = env
        .handshake
        .get_own_state_v3(after.owner_state_request(AUDIENCE).unwrap())
        .await
        .unwrap();
    assert_eq!(state.revoked_before_seq, 2);
}

#[cfg(feature = "prost")]
#[tokio::test]
async fn restored_refill_receipt_survives_exhaustion_and_preserves_delayed_private_leaves() {
    let env = TestEnv::new();
    let mut owner = env.published_client(alice_root(), 0).await;
    let prepared = owner.prepare_refill_v3(AUDIENCE, 2).unwrap();
    let disk = session::proto::ClientState::from(owner.state());
    let receipt = owner.transmit_refill_v3(&prepared.request).await.unwrap();
    for _ in 0..2 {
        env.handshake
            .claim_bundle_v3(ClaimBundleV3Request {
                account_id: owner.account_id().as_bytes().to_vec().into(),
                known_cert_seq: 1,
            })
            .await
            .unwrap();
    }
    let mut restored = restore_client(&env, &disk);
    let snapshot = env
        .handshake
        .get_own_state_v3(restored.owner_state_request(AUDIENCE).unwrap())
        .await
        .unwrap();
    assert!(snapshot.batches.is_empty());
    assert_eq!(snapshot.receipt.as_ref(), Some(&receipt));
    restored
        .apply_owner_snapshot(&restored.owner_state_request(AUDIENCE).unwrap(), &snapshot)
        .unwrap();
    assert_eq!(restored.current_opk_count(), 2);
    assert!(restored.pending_mutation().is_none());
    assert!(!restored.apply_mutation_receipt(&receipt).unwrap());
    let next = restored.refill_prekeys_v3(AUDIENCE, 1).await.unwrap();
    assert_eq!(next.max_batch_id, receipt.max_batch_id + 1);
}

#[cfg(feature = "prost")]
#[tokio::test]
async fn idle_rollback_and_missing_claimable_seed_require_empty_fresh_generation() {
    let env = TestEnv::new();
    let mut newer = env.published_client(alice_root(), 3).await;
    let disk = session::proto::ClientState::from(newer.state());
    newer.refill_prekeys_v3(AUDIENCE, 2).await.unwrap();
    let mut rollback = restore_client(&env, &disk);
    assert!(rollback.pending_mutation().is_none());
    // A competing write moved the batch watermark without changing the cert or SPK.
    rollback.reconcile_with_server(AUDIENCE).await.unwrap();
    let Some(session::OwnerRequest::Publish(install)) = rollback.pending_request().unwrap() else {
        panic!()
    };
    assert_eq!(install.expected_base.unwrap().max_batch_id, Some(2));
    assert_eq!(install.manifest.as_ref().unwrap().generation, 2);
    assert!(
        matches!(&install.spk_update,Some(protocol::handshake_v3::SpkUpdate::Install(i)) if i.initial_opk_batch.is_none())
    );
    let old_key = newer.state().notify_key_gen();
    let recovery = rollback.resume_mutation().await.unwrap().unwrap();
    assert!(recovery.notify_key_gen > old_key);
    assert_eq!(recovery.max_batch_id, 2);
    assert_eq!(
        rollback
            .refill_prekeys_v3(AUDIENCE, 2)
            .await
            .unwrap()
            .max_batch_id,
        3
    );
    let mut partial = session::proto::ClientState::from(rollback.state());
    let generation = partial
        .prekeys
        .as_mut()
        .unwrap()
        .generations
        .last_mut()
        .unwrap();
    generation.any_opk_consumed = Some(true);
    generation.opk_batches[0].remaining_opks.pop();
    let mut missing = restore_client(&env, &partial);
    missing.reconcile_with_server(AUDIENCE).await.unwrap();
    assert!(
        matches!(missing.pending_request().unwrap(),Some(session::OwnerRequest::Publish(r)) if r.manifest.as_ref().unwrap().generation==3)
    );
}

#[cfg(feature = "prost")]
#[tokio::test]
async fn fenced_publish_restores_the_live_spk_before_checking_coverage() {
    let env = TestEnv::new();
    let mut owner = env.published_client(alice_root(), 0).await;
    let mut writer = restore_client(&env, &session::proto::ClientState::from(owner.state()));
    let live = owner.current_spk_id();
    owner.prepare_publish_v3(AUDIENCE, 2).unwrap();
    let pending = session::proto::ClientState::from(owner.state());
    assert_ne!(owner.current_spk_id(), live);
    writer.refill_prekeys_v3(AUDIENCE, 1).await.unwrap();

    // A live batch from the other writer requires a replacement. It must be
    // staged directly above the relay's SPK, which still serves delayed initials.
    let mut reopened = restore_client(&env, &pending);
    reopened.reconcile_with_server(AUDIENCE).await.unwrap();
    let state = session::proto::ClientState::from(reopened.state());
    let generations = &state.prekeys.as_ref().unwrap().generations;
    assert_eq!(
        generations.iter().map(|g| g.generation).collect::<Vec<_>>(),
        [1, 2]
    );
    assert_eq!(
        generations[0].signed_prekey.as_ref().unwrap().id,
        live.unwrap()
    );

    // Once that batch is exhausted the original generation covers the full snapshot.
    env.handshake
        .claim_bundle_v3(ClaimBundleV3Request {
            account_id: owner.account_id().as_bytes().to_vec().into(),
            known_cert_seq: 1,
        })
        .await
        .unwrap();
    let mut reopened = restore_client(&env, &pending);
    assert!(matches!(
        reopened.reconcile_with_server(AUDIENCE).await.unwrap(),
        ReconcileOutcome::ActiveMatchesServer {
            publish_landed: false,
            ..
        }
    ));
    assert_eq!(reopened.current_spk_id(), live);
    assert!(reopened.pending_mutation().is_none());
}

#[cfg(feature = "prost")]
#[tokio::test]
async fn fenced_refill_reclaims_the_batch_slot_even_when_the_id_was_reused() {
    let env = TestEnv::new();
    let mut owner = env.published_client(alice_root(), 0).await;
    let mut writer = restore_client(&env, &session::proto::ClientState::from(owner.state()));
    let prepared = owner.prepare_refill_v3(AUDIENCE, 1).unwrap();
    let pending = session::proto::ClientState::from(owner.state());
    let local = prepared.request.batch.as_ref().unwrap();
    let competing = writer
        .refill_prekeys_v3(AUDIENCE, 1)
        .await
        .unwrap()
        .batch
        .unwrap();
    assert_eq!(
        (local.generation, local.batch_id),
        (competing.generation, competing.batch_id)
    );
    assert_ne!(local.merkle_root, competing.merkle_root);
    let mut reopened = restore_client(&env, &pending);
    reopened.reconcile_with_server(AUDIENCE).await.unwrap();
    let state = session::proto::ClientState::from(reopened.state());
    let old = &state.prekeys.as_ref().unwrap().generations[0];
    assert_eq!(old.generation, 1);
    assert!(old.opk_batches.is_empty());

    env.handshake
        .claim_bundle_v3(ClaimBundleV3Request {
            account_id: owner.account_id().as_bytes().to_vec().into(),
            known_cert_seq: 1,
        })
        .await
        .unwrap();
    let mut reopened = restore_client(&env, &pending);
    reopened.reconcile_with_server(AUDIENCE).await.unwrap();
    assert_eq!(reopened.current_opk_batch_count(), 0);
    assert!(reopened.pending_mutation().is_none());
    let replacement = reopened
        .refill_prekeys_v3(AUDIENCE, 1)
        .await
        .unwrap()
        .batch
        .unwrap();
    assert_eq!((replacement.generation, replacement.batch_id), (1, 2));
}

#[cfg(feature = "prost")]
#[tokio::test]
async fn displaced_compromise_intent_rebases_the_candidate_after_a_competing_refill() {
    let env = TestEnv::new();
    let mut owner = env.published_client(alice_root(), 1).await;
    let mut writer = restore_client(&env, &session::proto::ClientState::from(owner.state()));
    let candidate = owner
        .prepare_cert_rotation(None)
        .unwrap()
        .sign_with_root(alice_root())
        .unwrap();
    let cert_digest = candidate.cert().cert_digest();
    let original = owner.stage_pending_cert(AUDIENCE, candidate, true).unwrap();
    writer.refill_prekeys_v3(AUDIENCE, 1).await.unwrap();
    assert_eq!(
        owner
            .transmit_publish_v3(&original.request)
            .await
            .unwrap_err()
            .kind(),
        ErrorKind::StaleVersion
    );
    let mut recovered = restore_client(&env, &session::proto::ClientState::from(owner.state()));
    recovered.reconcile_with_server(AUDIENCE).await.unwrap();
    let session::OwnerRequest::Publish(rebased) = recovered.pending_request().unwrap().unwrap()
    else {
        panic!()
    };
    assert!(rebased.compromise_revoke);
    assert_ne!(rebased.operation_id, original.request.operation_id);
    assert_eq!(rebased.expected_base.unwrap().max_batch_id, Some(2));
    assert_eq!(recovered.pending_cert().unwrap().cert_digest(), cert_digest);
    assert!(
        matches!(&rebased.spk_update, Some(protocol::handshake_v3::SpkUpdate::Install(i)) if i.initial_opk_batch.is_none())
    );
    let mut reopened = restore_client(&env, &session::proto::ClientState::from(recovered.state()));
    let receipt = reopened.resume_mutation().await.unwrap().unwrap();
    assert_eq!(receipt.revoked_before_seq, 2);
}

#[cfg(feature = "prost")]
#[tokio::test]
async fn notify_rollback_repairs_the_credential_without_replacing_covered_inventory() {
    use protocol::handshake_v3::{SpkUpdate, notify_key_commitment};
    let env = TestEnv::new();
    let owner = env.published_client(alice_root(), 2).await;
    let mut disk = session::proto::ClientState::from(owner.state());
    disk.notify_key[0] ^= 1;
    disk.notify_key_gen = 0;
    let mut rollback = restore_client(&env, &disk);
    rollback.reconcile_with_server(AUDIENCE).await.unwrap();
    let session::OwnerRequest::Publish(update) = rollback.pending_request().unwrap().unwrap()
    else {
        panic!()
    };
    assert!(matches!(update.spk_update, Some(SpkUpdate::Resign(_))));
    let fresh = notify_key_commitment(&update.notify_key);
    let receipt = rollback.resume_mutation().await.unwrap().unwrap();
    let snapshot = env
        .handshake
        .get_own_state_v3(rollback.owner_state_request(AUDIENCE).unwrap())
        .await
        .unwrap();
    assert_eq!(receipt.notify_key_gen, 2);
    assert_eq!(snapshot.notify_key_commitment.as_ref(), fresh);
    assert_eq!(snapshot.spk_id.as_ref(), owner.current_spk_id().unwrap());
    assert_eq!(snapshot.batches[0].remaining_leaves, 3);
}

#[cfg(feature = "prost")]
#[tokio::test]
async fn idle_refill_stale_version_repairs_and_refills_at_the_authoritative_watermark() {
    let env = TestEnv::new();
    let mut writer = env.published_client(alice_root(), 2).await;
    let mut older = restore_client(&env, &session::proto::ClientState::from(writer.state()));
    writer.refill_prekeys_v3(AUDIENCE, 1).await.unwrap();
    let receipt = older.refill_prekeys_v3(AUDIENCE, 2).await.unwrap();
    assert_eq!(receipt.max_batch_id, 3);
    assert_eq!(receipt.batch.unwrap().generation, 2);
    assert!(older.pending_mutation().is_none());
}

#[cfg(feature = "prost")]
#[tokio::test]
async fn expired_pending_publish_rebuilds_snapshot_validation_is_atomic_and_ambiguous_refill_retained()
 {
    let env = TestEnv::new();
    let mut owner = env.published_client(alice_root(), 1).await;

    // 1. Expired pending CompromiseRevoke rotation at the SAME base is automatically rebuilt
    //    under a fresh manifest and operation ID while preserving CompromiseRevoke intent.
    let candidate = owner
        .prepare_cert_rotation(None)
        .unwrap()
        .sign_with_root(alice_root())
        .unwrap();
    let candidate_digest = candidate.cert().cert_digest();
    let staged = owner.stage_pending_cert(AUDIENCE, candidate, true).unwrap();
    let old_op_id = staged.request.operation_id.clone();

    // Advance clock 31 days: manifest (30d TTL) is expired, while cert2 (90d TTL) is still live!
    env.clock.advance(31 * 86_400_000);
    let own_req = owner.owner_state_request(AUDIENCE).unwrap();
    let snapshot = env
        .handshake
        .get_own_state_v3(own_req.clone())
        .await
        .unwrap();
    assert!(snapshot.receipt.is_none());
    owner.apply_owner_snapshot(&own_req, &snapshot).unwrap();
    let session::OwnerRequest::Publish(rebuilt) = owner.pending_request().unwrap().unwrap() else {
        panic!("expected rebuilt rotation publish");
    };
    assert_ne!(rebuilt.operation_id, old_op_id);
    assert!(rebuilt.compromise_revoke);
    assert_eq!(
        owner.pending_cert().unwrap().cert_digest(),
        candidate_digest
    );
    let receipt = owner.resume_mutation().await.unwrap().unwrap();
    assert_eq!(receipt.cert_seq, 2);
    assert_eq!(receipt.revoked_before_seq, 2);

    // 2. Owner snapshot rejects regressed generation/notify_key_gen and invalid/duplicate batches
    //    without mutating client state.
    let mut bad_gen = env
        .handshake
        .get_own_state_v3(owner.owner_state_request(AUDIENCE).unwrap())
        .await
        .unwrap();
    bad_gen.generation = 0;
    assert_eq!(
        owner
            .apply_owner_snapshot(&owner.owner_state_request(AUDIENCE).unwrap(), &bad_gen)
            .unwrap_err()
            .kind(),
        ErrorKind::InvalidResponse
    );
    let mut regressed_notify = env
        .handshake
        .get_own_state_v3(owner.owner_state_request(AUDIENCE).unwrap())
        .await
        .unwrap();
    regressed_notify.notify_key_gen = owner.notify_key_gen() - 1;
    assert_eq!(
        owner
            .apply_owner_snapshot(
                &owner.owner_state_request(AUDIENCE).unwrap(),
                &regressed_notify
            )
            .unwrap_err()
            .kind(),
        ErrorKind::StaleVersion
    );
    let mut dup_batch = env
        .handshake
        .get_own_state_v3(owner.owner_state_request(AUDIENCE).unwrap())
        .await
        .unwrap();
    let b0 = dup_batch.batches[0].clone();
    dup_batch.batches.push(b0);
    assert_eq!(
        owner
            .apply_owner_snapshot(&owner.owner_state_request(AUDIENCE).unwrap(), &dup_batch)
            .unwrap_err()
            .kind(),
        ErrorKind::InvalidResponse
    );

    // 3. Ambiguous refill after >= 128 mutations (receipt window overflowed) retains locally
    //    generated private OPK leaves instead of retracting them.
    let mut owner2 = env.published_client(bob_root(), 0).await;
    let _refill = owner2.prepare_refill_v3(AUDIENCE, 2).unwrap();
    assert_eq!(owner2.current_opk_count(), 2);
    let req2 = owner2.owner_state_request(AUDIENCE).unwrap();
    let mut advanced_snapshot = env.handshake.get_own_state_v3(req2.clone()).await.unwrap();
    assert!(advanced_snapshot.receipt.is_none());
    // Simulate > 128 subsequent mutations having evicted the receipt table and exhausted the batch.
    advanced_snapshot.max_batch_id = 135;
    advanced_snapshot.batches.clear();
    owner2
        .apply_owner_snapshot(&req2, &advanced_snapshot)
        .unwrap();
    // Private OPK leaves from batch 1 MUST still be retained for delayed inbound handshakes!
    assert_eq!(owner2.current_opk_count(), 2);

    // 4. Snapshot rollback is atomic across prekeys, allocator floor, pending_mutation, and
    //    manifest bindings when a follow-up step fails (e.g. untrusted clock on notify repair).
    let mut owner3 = env.published_client(carol_root(), 1).await;
    let _staged_refill = owner3.prepare_refill_v3(AUDIENCE, 2).unwrap();
    let op_id_before = owner3.pending_mutation().unwrap().operation_id;
    let opk_count_before = owner3.current_opk_count();
    let spk_before = owner3.current_spk_id();
    let req3 = owner3.owner_state_request(AUDIENCE).unwrap();
    let mut mismatch_snap = env.handshake.get_own_state_v3(req3.clone()).await.unwrap();
    mismatch_snap.max_batch_id += 1; // Displaces staged refill at older base
    mismatch_snap.notify_key_commitment = bytes::Bytes::from(vec![0xAB; 64]); // Forces notify repair
    // Give owner3 an untrusted clock (local vs server drift > 24h) so `stage_notify_repair` fails.
    let skewed_clock = session::ServerClock::with_local_clock({
        let now = env.clock.now();
        move || now + 48 * 60 * 60 * 1000
    });
    skewed_clock.observe(env.clock.now());
    let mut owner3_skewed = owner3.with_clock(skewed_clock);
    assert_eq!(
        owner3_skewed
            .apply_owner_snapshot(&req3, &mismatch_snap)
            .unwrap_err()
            .kind(),
        ErrorKind::ClockSkew
    );
    // Displaced refill, its local private OPKs, and active SPK must ALL still be intact!
    assert_eq!(
        owner3_skewed.pending_mutation().unwrap().operation_id,
        op_id_before
    );
    assert_eq!(owner3_skewed.current_opk_count(), opk_count_before);
    assert_eq!(owner3_skewed.current_spk_id(), spk_before);

    // 5. Contradictory snapshot receipt (same manifest_seq, different manifest_digest) is
    //    rejected with InvalidResponse before mutating state.
    let mut owner4 = env.published_client(dave_root(), 1).await;
    let prepared_pub = owner4.prepare_publish_v3(AUDIENCE, 1).unwrap();
    let receipt4 = owner4
        .transmit_publish_v3(&prepared_pub.request)
        .await
        .unwrap();
    let req4 = owner4.owner_state_request(AUDIENCE).unwrap();
    let mut snap4 = env.handshake.get_own_state_v3(req4.clone()).await.unwrap();
    assert!(snap4.receipt.is_some());
    assert_eq!(snap4.manifest_seq, receipt4.manifest_seq);
    snap4.manifest_digest = bytes::Bytes::from(vec![0xEE; 64]);
    assert_eq!(
        owner4
            .apply_owner_snapshot(&req4, &snap4)
            .unwrap_err()
            .kind(),
        ErrorKind::InvalidResponse
    );
    assert!(owner4.pending_mutation().is_some());

    // 6. Expired candidate rotation (seq 2) reports next_cert_seq = 3 (accounting for the
    //    expired local candidate) rather than 2, avoiding CertEquivocation on recovery.
    let env_exp = TestEnv::new();
    let mut owner5 = env_exp.published_client(alice_root(), 1).await;
    let cand2 = owner5
        .prepare_cert_rotation(None)
        .unwrap()
        .sign_with_root(alice_root())
        .unwrap();
    assert_eq!(cand2.cert_seq(), 2);
    let _staged2 = owner5.stage_pending_cert(AUDIENCE, cand2, false).unwrap();
    // Advance clock 95 days so candidate cert 2 (90d TTL) is expired!
    env_exp.clock.advance(95 * 86_400_000);
    let req5 = owner5.owner_state_request(AUDIENCE).unwrap();
    let snap5 = protocol::handshake_v3::OwnerSnapshot {
        cert_seq: 1,
        cert_body_digest: bytes::Bytes::copy_from_slice(&owner5.active_cert().cert_body_digest()),
        cert_digest: bytes::Bytes::copy_from_slice(&owner5.active_cert().cert_digest()),
        revoked_before_seq: 0,
        manifest_seq: 1,
        manifest_digest: bytes::Bytes::copy_from_slice(
            &env_exp
                .handshake
                .get_manifest_v3(protocol::handshake_v3::GetManifestV3Request {
                    account_id: bytes::Bytes::copy_from_slice(owner5.account_id().as_bytes()),
                    known_cert_seq: 0,
                    requested_cert_seq: 0,
                })
                .await
                .unwrap()
                .manifest
                .unwrap()
                .digest()
                .unwrap(),
        ),
        generation: 1,
        spk_id: bytes::Bytes::copy_from_slice(&owner5.current_spk_id().unwrap()),
        max_batch_id: 1,
        notify_key_gen: 1,
        notify_key_commitment: bytes::Bytes::from(vec![0u8; 64]),
        batches: Vec::new(),
        receipt: None,
    };
    let outcome = owner5.apply_owner_snapshot(&req5, &snap5).unwrap();
    assert_eq!(
        outcome,
        ReconcileOutcome::RotationRequired {
            server_cert_seq: 1,
            next_cert_seq: 3,
            needs_new_spk_generation: true,
        }
    );
    // Preparing & staging the recovery cert at `next_cert_seq = 3` succeeds without CertEquivocation!
    let cand3 = owner5
        .prepare_cert_rotation(Some(1))
        .unwrap()
        .sign_with_root(alice_root())
        .unwrap();
    assert_eq!(cand3.cert_seq(), 3);
    assert!(
        owner5
            .stage_pending_cert_with_new_generation(AUDIENCE, cand3, 0, false)
            .is_ok()
    );
}

#[cfg(feature = "prost")]
// Helper transport that forwards everything to a real MemoryStore handshake server, with
// optional fault injection on `refill_prekeys_v3` or `get_manifest_v3` / scripted manifests.
#[derive(Clone)]
struct FaultHandshake {
    inner: common::TestHandshake,
    fail_refill_once: std::sync::Arc<std::sync::atomic::AtomicBool>,
    fail_manifest_transient: std::sync::Arc<std::sync::atomic::AtomicBool>,
    scripted_manifests: std::sync::Arc<
        std::sync::Mutex<std::collections::VecDeque<protocol::handshake_v3::GetManifestV3Response>>,
    >,
}

#[cfg(feature = "prost")]
impl FaultHandshake {
    fn new(inner: common::TestHandshake) -> Self {
        Self {
            inner,
            fail_refill_once: std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false)),
            fail_manifest_transient: std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false)),
            scripted_manifests: std::sync::Arc::new(std::sync::Mutex::new(
                std::collections::VecDeque::new(),
            )),
        }
    }
}

#[cfg(feature = "prost")]
impl protocol::handshake_v3::LocalHandshakeV3 for FaultHandshake {
    async fn get_server_info_v3(
        &self,
        req: protocol::handshake_v3::GetServerInfoV3Request,
    ) -> protocol::Result<protocol::handshake_v3::GetServerInfoV3Response> {
        self.inner.get_server_info_v3(req).await
    }
    async fn publish_v3(
        &self,
        req: protocol::handshake_v3::PublishV3Request,
    ) -> protocol::Result<protocol::handshake_v3::PublishV3Response> {
        self.inner.publish_v3(req).await
    }
    async fn refill_prekeys_v3(
        &self,
        req: protocol::handshake_v3::RefillPrekeysV3Request,
    ) -> protocol::Result<protocol::handshake_v3::RefillPrekeysV3Response> {
        if self
            .fail_refill_once
            .swap(false, std::sync::atomic::Ordering::SeqCst)
        {
            return Err(protocol::ErrorKind::Server.into());
        }
        self.inner.refill_prekeys_v3(req).await
    }
    async fn get_manifest_v3(
        &self,
        req: protocol::handshake_v3::GetManifestV3Request,
    ) -> protocol::Result<protocol::handshake_v3::GetManifestV3Response> {
        if let Some(scripted) = self.scripted_manifests.lock().unwrap().pop_front() {
            return Ok(scripted);
        }
        if self
            .fail_manifest_transient
            .load(std::sync::atomic::Ordering::SeqCst)
        {
            return Err(protocol::ErrorKind::Server.into());
        }
        self.inner.get_manifest_v3(req).await
    }
    async fn get_own_state_v3(
        &self,
        req: protocol::handshake_v3::GetOwnStateV3Request,
    ) -> protocol::Result<protocol::handshake_v3::GetOwnStateV3Response> {
        self.inner.get_own_state_v3(req).await
    }
    async fn claim_bundle_v3(
        &self,
        req: protocol::handshake_v3::ClaimBundleV3Request,
    ) -> protocol::Result<protocol::handshake_v3::ClaimBundleV3Response> {
        self.inner.claim_bundle_v3(req).await
    }
    async fn send_initial_v3(
        &self,
        req: protocol::handshake_v3::SendInitialV3Request,
    ) -> protocol::Result<protocol::handshake_v3::SendInitialV3Response> {
        self.inner.send_initial_v3(req).await
    }
    async fn list_initial_messages_v3(
        &self,
        req: protocol::handshake_v3::ListInitialMessagesV3Request,
    ) -> protocol::Result<protocol::handshake_v3::ListInitialMessagesV3Response> {
        self.inner.list_initial_messages_v3(req).await
    }
    async fn ack_initial_messages_v3(
        &self,
        req: protocol::handshake_v3::AckInitialMessagesV3Request,
    ) -> protocol::Result<protocol::handshake_v3::AckInitialMessagesV3Response> {
        self.inner.ack_initial_messages_v3(req).await
    }
}

#[cfg(feature = "prost")]
#[tokio::test]
async fn round3b3_rotation_recovery_and_genesis_hardening() {
    use protocol::handshake_v3::{GetManifestV3Request, LocalHandshakeV3};

    // -----------------------------------------------------------------------------------------
    // Finding #2: Expired uncommitted PublishV3 (genesis AND post-genesis) unblocks cleanly.
    let env = TestEnv::new();
    let mut genesis = env.client_from_root(alice_root());
    let _expired_genesis = genesis.prepare_publish_v3(AUDIENCE, 2).unwrap();
    env.clock.advance(31 * DAY_MS);
    genesis.clock().observe(env.clock.now());
    let receipt = genesis
        .publish_v3(AUDIENCE, 2)
        .await
        .expect("expired unlanded genesis publish must rebuild cleanly");
    assert_eq!(receipt.manifest_seq, 1);
    assert!(genesis.pending_mutation().is_none());

    // Post-genesis expired pending PublishV3 at the same base also unblocks via publish_v3:
    let _expired_spk = genesis.prepare_publish_v3(AUDIENCE, 2).unwrap();
    env.clock.advance(31 * DAY_MS);
    genesis.clock().observe(env.clock.now());
    let receipt2 = genesis
        .publish_v3(AUDIENCE, 2)
        .await
        .expect("expired post-genesis publish must reconcile and rebuild cleanly");
    assert_eq!(receipt2.manifest_seq, 2);

    // Diff-review #3: Expired genesis OwnerMutation::Rotate (with compromise_revoke = true) MUST
    // NOT be discarded by NotFound genesis cleanup; its candidate cert and revocation intent are
    // preserved and rebuilt cleanly!
    let env_gen_rot = TestEnv::new();
    let mut gen_rot = env_gen_rot.client_from_root(dave_root());
    let gen_cand2 = gen_rot
        .prepare_cert_rotation(None)
        .unwrap()
        .sign_with_root(dave_root())
        .unwrap();
    let staged_gen_rot = gen_rot
        .stage_pending_cert_with_new_generation(AUDIENCE, gen_cand2, 2, true)
        .unwrap();
    assert!(staged_gen_rot.compromise_revoke);
    env_gen_rot.clock.advance(31 * DAY_MS);
    gen_rot.clock().observe(env_gen_rot.clock.now());
    assert!(gen_rot.has_expired_pending_publish());
    let gen_rot_receipt = gen_rot
        .publish_v3(AUDIENCE, 2)
        .await
        .expect("expired genesis rotation must rebuild preserving candidate & compromise_revoke");
    assert_eq!(gen_rot_receipt.cert_seq, 2);
    assert_eq!(gen_rot_receipt.revoked_before_seq, 2);
    assert_eq!(gen_rot.active_cert_seq(), 2);

    // -----------------------------------------------------------------------------------------
    // Finding #3 & Diff-review #6: Explicitly preserved SPK is never evicted at
    // MAX_STORED_GENERATIONS capacity, AND cancelling a non-preserving prepare at 3 generations
    // restores the oldest retained generation losslessly!
    let env3 = TestEnv::new();
    let mut spk_owner = env3.published_client(bob_root(), 1).await;
    let spk1 = spk_owner.current_spk_id().unwrap();
    let p2 = spk_owner
        .prepare_publish_v3_preserving(AUDIENCE, 1, &[spk1], &[])
        .unwrap();
    let r2 = spk_owner.transmit_publish_v3(&p2.request).await.unwrap();
    spk_owner.commit_publish_v3(p2, &r2).unwrap();
    let p3 = spk_owner
        .prepare_publish_v3_preserving(AUDIENCE, 1, &[spk1], &[])
        .unwrap();
    let r3 = spk_owner.transmit_publish_v3(&p3.request).await.unwrap();
    spk_owner.commit_publish_v3(p3, &r3).unwrap();
    // Now 3 generations (MAX_STORED_GENERATIONS) are retained with spk1 preserved at the front.
    assert_eq!(
        spk_owner
            .prepare_publish_v3_preserving(AUDIENCE, 1, &[spk1], &[])
            .unwrap_err()
            .kind(),
        ErrorKind::LimitExceeded
    );
    assert!(spk_owner.pending_mutation().is_none());
    // Preparing without preserving spk1 and then cancelling before send MUST restore spk1!
    let p4_cancelled = spk_owner
        .prepare_publish_v3_preserving(AUDIENCE, 1, &[], &[])
        .unwrap();
    spk_owner.cancel_publish_before_send(p4_cancelled);
    assert_eq!(
        spk_owner
            .prepare_publish_v3_preserving(AUDIENCE, 1, &[spk1], &[])
            .unwrap_err()
            .kind(),
        ErrorKind::LimitExceeded,
        "cancel_publish_before_send must restore evicted oldest generation at capacity 3"
    );

    // -----------------------------------------------------------------------------------------
    // Finding #4 & Diff-review #5: Cancelling a recovery rotation restores the displaced prior
    // PendingMutation, AND staging an off-thread candidate behind discovered `relay_cert_seq`
    // rejects with CertEquivocation.
    let env4 = TestEnv::new();
    let mut writer = env4.published_client(carol_root(), 2).await;
    let mut recovered = restore_client(&env4, &session::proto::ClientState::from(writer.state()));
    // Stage a CompromiseRevoke rotation on `recovered` (cert_seq = 2).
    let cand2 = recovered
        .prepare_cert_rotation(None)
        .unwrap()
        .sign_with_root(carol_root())
        .unwrap();
    let _staged2 = recovered.stage_pending_cert(AUDIENCE, cand2, true).unwrap();
    let orig_op_id = recovered.pending_mutation().unwrap().operation_id;
    // Meanwhile `writer` rotates to cert_seq = 2 and then cert_seq = 3 on the relay.
    writer
        .rotate_cert_with_root(AUDIENCE, carol_root(), false)
        .await
        .unwrap();
    writer
        .rotate_cert_with_root(AUDIENCE, carol_root(), false)
        .await
        .unwrap();
    let pub3 = env4
        .handshake
        .get_manifest_v3(GetManifestV3Request {
            account_id: bytes::Bytes::copy_from_slice(writer.account_id().as_bytes()),
            known_cert_seq: 0,
            requested_cert_seq: 0,
        })
        .await
        .unwrap();
    // Prepare an off-thread candidate at cert_seq = 3 BEFORE reconciling `pub3` (which discovers
    // relay_cert_seq = 3). Staging that obsolete seq = 3 candidate after discovery MUST fail!
    let stale_cand3 = recovered
        .prepare_cert_rotation(Some(2))
        .unwrap()
        .sign_with_root(carol_root())
        .unwrap();
    assert_eq!(stale_cand3.cert().cert_seq(), 3);
    let rec_out = recovered
        .reconcile_with_manifest_v3(&pub3, AUDIENCE)
        .unwrap();
    assert!(matches!(
        rec_out,
        ReconcileOutcome::RotationRequired {
            server_cert_seq: 3,
            next_cert_seq: 4,
            ..
        }
    ));
    assert_eq!(
        recovered
            .stage_pending_cert_with_new_generation(AUDIENCE, stale_cand3, 0, false)
            .unwrap_err()
            .kind(),
        ErrorKind::CertEquivocation
    );
    let cand4 = recovered
        .prepare_cert_rotation(Some(3))
        .unwrap()
        .sign_with_root(carol_root())
        .unwrap();
    let staged4 = recovered
        .stage_pending_cert_with_new_generation(AUDIENCE, cand4, 0, false)
        .unwrap();
    assert!(staged4.compromise_revoke, "inherited compromise intent");
    // Now cancel `staged4` before send -> MUST restore original `orig_op_id` mutation!
    recovered.cancel_pending_cert_before_send(staged4);
    assert_eq!(
        recovered.pending_mutation().unwrap().operation_id,
        orig_op_id
    );
    assert_eq!(recovered.pending_cert().unwrap().cert_seq(), 2);

    // -----------------------------------------------------------------------------------------
    // Finding #7 & #8: Owner reconciliation rejects regression below discovered `relay_cert_seq`,
    // and rotation paths enforce trusted-clock ClockSkew policy while `prepare_cert_rotation_at`
    // stays explicit.
    let env7 = TestEnv::new();
    let mut writer7 = env7.published_client(alice_root(), 2).await;
    let saved7 = session::proto::ClientState::from(writer7.state());
    writer7
        .rotate_cert_with_root(AUDIENCE, alice_root(), false)
        .await
        .unwrap();
    let pub2 = env7
        .handshake
        .get_manifest_v3(GetManifestV3Request {
            account_id: bytes::Bytes::copy_from_slice(writer7.account_id().as_bytes()),
            known_cert_seq: 0,
            requested_cert_seq: 0,
        })
        .await
        .unwrap();
    writer7
        .rotate_cert_with_root(AUDIENCE, alice_root(), false)
        .await
        .unwrap();
    let pub3 = env7
        .handshake
        .get_manifest_v3(GetManifestV3Request {
            account_id: bytes::Bytes::copy_from_slice(writer7.account_id().as_bytes()),
            known_cert_seq: 0,
            requested_cert_seq: 0,
        })
        .await
        .unwrap();
    let mut lagged7 = restore_client(&env7, &saved7);
    let out3 = lagged7.reconcile_with_manifest_v3(&pub3, AUDIENCE).unwrap();
    assert!(matches!(
        out3,
        ReconcileOutcome::RotationRequired {
            server_cert_seq: 3,
            next_cert_seq: 4,
            ..
        }
    ));
    assert_eq!(
        lagged7
            .reconcile_with_manifest_v3(&pub2, AUDIENCE)
            .unwrap_err()
            .kind(),
        ErrorKind::CertEquivocation
    );
    assert_eq!(lagged7.next_cert_seq_for_server(1).unwrap(), 4);

    let skewed_clock = session::ServerClock::with_local_clock({
        let now = env7.clock.now();
        move || now + 48 * 60 * 60 * 1000
    });
    skewed_clock.observe(env7.clock.now());
    let skewed_client = restore_client(&env7, &saved7).with_clock(skewed_clock);
    assert_eq!(
        skewed_client
            .prepare_cert_rotation(None)
            .unwrap_err()
            .kind(),
        ErrorKind::ClockSkew
    );
    assert!(
        skewed_client
            .prepare_cert_rotation_at(env7.clock.now(), None)
            .is_ok()
    );
}

#[cfg(feature = "prost")]
#[tokio::test]
async fn round3b3_post_rotation_refill_and_recovered_receipt_hardening() {
    use protocol::handshake_v3::{GetManifestV3Request, LocalHandshakeV3};
    use std::sync::atomic::Ordering;

    // -----------------------------------------------------------------------------------------
    // Finding #6: Committed empty-install rotation followed by failed refill is retry-idempotent
    // (does NOT rotate again on retry!).
    let env6 = TestEnv::new();
    let mut writer6 = env6.published_client(dave_root(), 2).await;
    let saved6 = session::proto::ClientState::from(writer6.state());
    writer6
        .rotate_cert_with_root(AUDIENCE, dave_root(), false)
        .await
        .unwrap();
    let fault_hs = FaultHandshake::new(env6.handshake.clone());
    fault_hs.fail_refill_once.store(true, Ordering::SeqCst);
    let mut lagged6 = Client::restore(fault_hs, session::ClientState::try_from(&saved6).unwrap())
        .with_clock(env6.clock.server_clock());
    // First attempt: empty-install rotation commits cert_seq = 3, then refill fails transiently!
    let err6 = lagged6
        .rotate_cert_with_root(AUDIENCE, dave_root(), false)
        .await
        .unwrap_err();
    assert_eq!(err6.kind(), ErrorKind::Server);
    assert_eq!(lagged6.active_cert_seq(), 3);
    assert!(lagged6.has_pending_post_rotation_refill());
    // Retry `rotate_cert_with_root` MUST resume ONLY the refill and return cert_seq = 3 (NOT 4)!
    let receipt6 = lagged6
        .rotate_cert_with_root(AUDIENCE, dave_root(), false)
        .await
        .unwrap();
    assert_eq!(receipt6.cert_seq, 3);
    assert_eq!(lagged6.active_cert_seq(), 3);
    assert!(!lagged6.has_pending_post_rotation_refill());
    assert_eq!(lagged6.current_opk_count(), pq_identity::MAX_OPK_BATCH_SIZE);

    // -----------------------------------------------------------------------------------------
    // Diff-review #1: Lost ACK on an empty recovery install recovered via `apply_owner_snapshot`
    // (`view.receipt`) MUST return the refill error inside `CompletedCertRotation.refill`, keep
    // `pending_post_rotation_refill`, and succeed on retry without minting a second cert!
    let env_rec = TestEnv::new();
    let mut writer_rec = env_rec.published_client(alice_root(), 2).await;
    let saved_rec = session::proto::ClientState::from(writer_rec.state());
    writer_rec
        .rotate_cert_with_root(AUDIENCE, alice_root(), false)
        .await
        .unwrap();
    let pub_rec = env_rec
        .handshake
        .get_manifest_v3(GetManifestV3Request {
            account_id: bytes::Bytes::copy_from_slice(writer_rec.account_id().as_bytes()),
            known_cert_seq: 0,
            requested_cert_seq: 0,
        })
        .await
        .unwrap();
    let fault_rec = FaultHandshake::new(env_rec.handshake.clone());
    let mut lagged_rec = Client::restore(
        fault_rec.clone(),
        session::ClientState::try_from(&saved_rec).unwrap(),
    )
    .with_clock(env_rec.clock.server_clock());
    let _ = lagged_rec
        .reconcile_with_manifest_v3(&pub_rec, AUDIENCE)
        .unwrap();
    let cand3 = lagged_rec
        .prepare_cert_rotation(Some(2))
        .unwrap()
        .sign_with_root(alice_root())
        .unwrap();
    let staged3 = lagged_rec
        .stage_pending_cert_with_new_generation(AUDIENCE, cand3, 0, false)
        .unwrap();
    // Transmit directly to relay and DROP the ACK so `lagged_rec` still has staged3 pending, then
    // expire the staged manifest so `rotate_cert_with_root_separated` takes the snapshot recovery
    // path (`apply_owner_snapshot` -> stages Refill)!
    let _lost_ack = env_rec
        .handshake
        .publish_v3(staged3.request.clone())
        .await
        .unwrap();
    env_rec.clock.advance(31 * DAY_MS);
    lagged_rec.clock().observe(env_rec.clock.now());
    fault_rec.fail_refill_once.store(true, Ordering::SeqCst);
    let completed1 = lagged_rec
        .rotate_cert_with_root_separated(AUDIENCE, alice_root(), false)
        .await
        .expect(
            "recovered rotation receipt must surface refill error via CompletedCertRotation.refill",
        );
    assert_eq!(completed1.receipt.cert_seq, 3);
    assert_eq!(lagged_rec.active_cert_seq(), 3);
    assert!(matches!(completed1.refill, Some(Err(ref e)) if e.kind() == ErrorKind::Server));
    assert!(lagged_rec.has_pending_post_rotation_refill());
    // Retry resumes ONLY the refill and returns `CompletedCertRotation.refill == Some(Ok(_))`!
    let completed2 = lagged_rec
        .rotate_cert_with_root_separated(AUDIENCE, alice_root(), false)
        .await
        .unwrap();
    assert_eq!(completed2.receipt.cert_seq, 3);
    assert!(matches!(completed2.refill, Some(Ok(_))));
    assert_eq!(lagged_rec.active_cert_seq(), 3);
    assert!(!lagged_rec.has_pending_post_rotation_refill());

    // -----------------------------------------------------------------------------------------
    // Diff-review #2: If another writer rotates ahead while `pending_post_rotation_refill` is set,
    // retrying `rotate_cert_with_root_separated` invalidates the stale marker and recovers via
    // normal rotation rather than getting stuck on credential refusals!
    let env_stale = TestEnv::new();
    let mut writer_stale = env_stale.published_client(bob_root(), 2).await;
    let saved_stale = session::proto::ClientState::from(writer_stale.state());
    writer_stale
        .rotate_cert_with_root(AUDIENCE, bob_root(), false)
        .await
        .unwrap();
    let fault_stale = FaultHandshake::new(env_stale.handshake.clone());
    fault_stale.fail_refill_once.store(true, Ordering::SeqCst);
    let mut lagged_stale = Client::restore(
        fault_stale,
        session::ClientState::try_from(&saved_stale).unwrap(),
    )
    .with_clock(env_stale.clock.server_clock());
    let first_stale = lagged_stale
        .rotate_cert_with_root_separated(AUDIENCE, bob_root(), false)
        .await
        .unwrap();
    assert_eq!(first_stale.receipt.cert_seq, 3);
    assert!(first_stale.refill.unwrap().is_err());
    assert!(lagged_stale.has_pending_post_rotation_refill());
    // Meanwhile `writer_stale` rotates the relay ahead to cert_seq = 4!
    writer_stale
        .rotate_cert_with_root(AUDIENCE, bob_root(), false)
        .await
        .unwrap();
    assert_eq!(writer_stale.active_cert_seq(), 4);
    // Retrying `lagged_stale` MUST clear the stale refill marker and recover cleanly to cert_seq 5!
    let recovered_stale = lagged_stale
        .rotate_cert_with_root_separated(AUDIENCE, bob_root(), false)
        .await
        .unwrap();
    assert_eq!(recovered_stale.receipt.cert_seq, 5);
    assert!(matches!(recovered_stale.refill, Some(Ok(_))));
    assert_eq!(lagged_stale.active_cert_seq(), 5);
    assert!(!lagged_stale.has_pending_post_rotation_refill());
}

#[cfg(feature = "prost")]
#[tokio::test]
async fn round3b3_receive_and_pin_hardening() {
    use protocol::handshake_v3::{
        DelegationCert as WireCert, GetManifestV3Response, RequestedCertV3,
    };
    use session::fetch_and_verify_sender_cert_v3;
    use std::sync::atomic::Ordering;

    // -----------------------------------------------------------------------------------------
    // Finding #5: Graceful rotation during split provisional receive returns transient StaleVersion
    // without consuming OPK, and retry against updated live pin succeeds; compromise revoke stays
    // terminal CertRevoked.
    let env5 = TestEnv::new();
    let mut alice5 = env5.published_client(alice_root(), 4).await;
    let mut bob5 = env5.published_client(bob_root(), 4).await;
    alice5
        .initiate_v3(
            AUDIENCE,
            &bob5.root_pk(),
            b"in-flight-graceful",
            env5.mailbox.clone(),
        )
        .await
        .unwrap();
    let listed5 = bob5.list_initial_messages_v3(AUDIENCE, 0, 0).await.unwrap();
    // Step 1 & Step 2 while Alice's cert_seq = 1 is still active (so verified.superseded_at = None).
    let ProvisionalInitialOutcome::Provisional(prov5) = bob5
        .begin_accept_initial_v3(AUDIENCE, &listed5.messages[0])
        .unwrap()
    else {
        panic!("expected Provisional");
    };
    let verified5 = fetch_and_verify_sender_cert_v3(&env5.handshake, *prov5, None, bob5.clock())
        .await
        .unwrap();
    // Concurrently, Alice performs a graceful rotation to cert_seq = 2 and Bob's live pin advances!
    env5.clock.advance(MINUTE_MS);
    alice5.clock().observe(env5.clock.now());
    bob5.clock().observe(env5.clock.now());
    alice5
        .rotate_cert_with_root(AUDIENCE, alice_root(), false)
        .await
        .unwrap();
    bob5.get_peer_manifest_v3(AUDIENCE, &alice5.root_pk())
        .await
        .unwrap();
    assert_eq!(
        bob5.peer_pin(&alice5.account_id())
            .unwrap()
            .highest_cert_seq,
        2
    );
    // Step 3 detects the graceful rotation race -> transient StaleVersion, OPK preserved!
    let race_err = bob5
        .commit_accept_initial_v3(verified5, env5.mailbox.clone())
        .unwrap_err();
    assert_eq!(race_err.kind(), ErrorKind::StaleVersion);
    assert!(race_err.is_transient_inbox_error());
    assert_eq!(bob5.current_opk_count(), 4);
    // Retrying with latest pin fetches `superseded_at` and commits cleanly!
    let retry_ok = bob5
        .accept_initial_v3(AUDIENCE, &listed5.messages[0], env5.mailbox.clone())
        .await
        .unwrap();
    assert!(matches!(retry_ok, AcceptInitialOutcome::Accepted(_)));
    assert_eq!(bob5.current_opk_count(), 3);

    // Compromise revocation during the same window MUST stay terminal CertRevoked!
    alice5
        .initiate_v3(
            AUDIENCE,
            &bob5.root_pk(),
            b"in-flight-revoked",
            env5.mailbox.clone(),
        )
        .await
        .unwrap();
    let listed5b = bob5
        .list_initial_messages_v3(AUDIENCE, listed5.next_after_id.unwrap(), 0)
        .await
        .unwrap();
    let ProvisionalInitialOutcome::Provisional(prov5b) = bob5
        .begin_accept_initial_v3(AUDIENCE, &listed5b.messages[0])
        .unwrap()
    else {
        panic!("expected Provisional");
    };
    let pin5b = bob5.peer_pin(&alice5.account_id()).cloned();
    let verified5b =
        fetch_and_verify_sender_cert_v3(&env5.handshake, *prov5b, pin5b.as_ref(), bob5.clock())
            .await
            .unwrap();
    alice5
        .rotate_cert_with_root(AUDIENCE, alice_root(), true)
        .await
        .unwrap();
    bob5.get_peer_manifest_v3(AUDIENCE, &alice5.root_pk())
        .await
        .unwrap();
    let rev_err = bob5
        .commit_accept_initial_v3(verified5b, env5.mailbox.clone())
        .unwrap_err();
    assert_eq!(rev_err.kind(), ErrorKind::CertRevoked);
    assert!(!rev_err.is_transient_inbox_error());
    assert_eq!(bob5.current_opk_count(), 3);

    // -----------------------------------------------------------------------------------------
    // Finding #10: Sender cert reconciliation adopts newest cert_seq = 3 returned on follow-up
    // GetManifestV3 instead of pinning outdated intermediate cert_seq = 2.
    let env10 = TestEnv::new();
    let mut alice10 = env10.published_client(alice_root(), 2).await;
    let mut bob10 = env10.published_client(bob_root(), 2).await;
    let cert1 = alice10.active_cert().clone();
    bob10
        .upsert_peer_pin(PeerCertPin::from_verified_cert(cert1.clone(), 0).unwrap())
        .unwrap();
    alice10
        .initiate_v3(
            AUDIENCE,
            &bob10.root_pk(),
            b"double-rot",
            env10.mailbox.clone(),
        )
        .await
        .unwrap();
    let listed10 = bob10
        .list_initial_messages_v3(AUDIENCE, 0, 0)
        .await
        .unwrap();
    env10.clock.advance(MINUTE_MS);
    alice10.clock().observe(env10.clock.now());
    bob10.clock().observe(env10.clock.now());
    alice10
        .rotate_cert_with_root(AUDIENCE, alice_root(), false)
        .await
        .unwrap();
    let cert2 = alice10.active_cert().clone();
    env10.clock.advance(MINUTE_MS);
    alice10.clock().observe(env10.clock.now());
    bob10.clock().observe(env10.clock.now());
    alice10
        .rotate_cert_with_root(AUDIENCE, alice_root(), false)
        .await
        .unwrap();
    let cert3 = alice10.active_cert().clone();

    let scripted10 = FaultHandshake::new(env10.handshake.clone());
    scripted10.scripted_manifests.lock().unwrap().extend([
        // First response: relay at cert_seq = 2, no requested_cert because Bob sent requested_cert_seq = 0.
        GetManifestV3Response {
            manifest: None,
            cert_seq: 2,
            revoked_before_seq: 0,
            cert: Some(WireCert::from(&cert2)),
            requested_cert: None,
        },
        // Follow-up response: relay rotated AGAIN to cert_seq = 3, returning cert3 + superseded cert1!
        GetManifestV3Response {
            manifest: None,
            cert_seq: 3,
            revoked_before_seq: 0,
            cert: Some(WireCert::from(&cert3)),
            requested_cert: Some(RequestedCertV3 {
                cert: Some(WireCert::from(&cert1)),
                superseded_at: env10.clock.now(),
            }),
        },
    ]);
    let ProvisionalInitialOutcome::Provisional(prov10) = bob10
        .begin_accept_initial_v3(AUDIENCE, &listed10.messages[0])
        .unwrap()
    else {
        panic!("expected Provisional");
    };
    let verified10 = fetch_and_verify_sender_cert_v3(
        &scripted10,
        *prov10,
        bob10.peer_pin(&alice10.account_id()),
        bob10.clock(),
    )
    .await
    .unwrap();
    assert_eq!(
        verified10.updated_pin().highest_cert_seq,
        3,
        "must pin newest active cert_seq = 3 from follow-up response rather than intermediate cert_seq = 2"
    );

    // -----------------------------------------------------------------------------------------
    // Finding #11: Peer cert expiry during claim/initiate maps to PeerCertExpired (never signaling
    // local renewal!), and manifest digest conflict maps to DowngradeDetected.
    let env11 = TestEnv::new();
    let mut alice11 = env11.published_client(alice_root(), 2).await;
    let mut bob11 = env11.published_client(bob_root(), 2).await;
    // Advance to day 80: Alice rotates her cert (new 90d TTL -> expires day 170) while Bob only
    // publishes a fresh 30d manifest (expires day 110) under his day-0 cert (expires day 90).
    env11.clock.advance(80 * DAY_MS);
    alice11.clock().observe(env11.clock.now());
    bob11.clock().observe(env11.clock.now());
    alice11
        .rotate_cert_with_root(AUDIENCE, alice_root(), false)
        .await
        .unwrap();
    bob11.publish_v3(AUDIENCE, 2).await.unwrap();
    let ticket11 = alice11.claim_ticket(AUDIENCE, &bob11.root_pk()).unwrap();
    let claimed11 = session::claim_peer_bundle_v3(&env11.handshake, ticket11, alice11.clock())
        .await
        .unwrap();
    // Advance 11 more days (day 91): Alice's cert has 79d left, Bob's manifest still has 19d left,
    // while Bob's cert expired on day 90 -> BOTH Phase 2 and a fresh claim return PeerCertExpired!
    env11.clock.advance(11 * DAY_MS);
    alice11.clock().observe(env11.clock.now());
    let peer_exp_err = alice11
        .finish_prepare_initiate_v3(claimed11, b"hi", env11.mailbox.clone())
        .unwrap_err();
    assert_eq!(peer_exp_err.kind(), ErrorKind::PeerCertExpired);
    assert!(!peer_exp_err.needs_cert_renewal());
    let ticket11_claim = alice11.claim_ticket(AUDIENCE, &bob11.root_pk()).unwrap();
    let claim_exp_err =
        session::claim_peer_bundle_v3(&env11.handshake, ticket11_claim, alice11.clock())
            .await
            .unwrap_err();
    assert_eq!(claim_exp_err.kind(), ErrorKind::PeerCertExpired);
    assert!(!claim_exp_err.needs_cert_renewal());

    // Manifest digest conflict at equal manifest_seq reports DowngradeDetected (not CertEquivocation).
    let env11b = TestEnv::new();
    let mut alice11b = env11b.published_client(alice_root(), 2).await;
    let bob11b = env11b.published_client(bob_root(), 2).await;
    let ticket11b = alice11b.claim_ticket(AUDIENCE, &bob11b.root_pk()).unwrap();
    let claimed11b = session::claim_peer_bundle_v3(&env11b.handshake, ticket11b, alice11b.clock())
        .await
        .unwrap();
    let mut conflicting_pin = claimed11b.updated_pin().clone();
    conflicting_pin.manifest_digest = Some([0xFF; 64]);
    alice11b.upsert_peer_pin(conflicting_pin).unwrap();
    assert_eq!(
        alice11b
            .finish_prepare_initiate_v3(claimed11b, b"hi", env11b.mailbox.clone())
            .unwrap_err()
            .kind(),
        ErrorKind::DowngradeDetected
    );

    // -----------------------------------------------------------------------------------------
    // Finding #12: Batch deduplication does NOT mark duplicates as replayed/acked after a
    // transient failure!
    let env12 = TestEnv::new();
    let mut alice12 = env12.published_client(alice_root(), 2).await;
    let bob12 = env12.published_client(bob_root(), 2).await;
    alice12
        .initiate_v3(
            AUDIENCE,
            &bob12.root_pk(),
            b"dup-transient",
            env12.mailbox.clone(),
        )
        .await
        .unwrap();
    let mut listed12 = {
        let mut bob_tmp = restore_client(&env12, &session::proto::ClientState::from(bob12.state()));
        bob_tmp
            .list_initial_messages_v3(AUDIENCE, 0, 0)
            .await
            .unwrap()
    };
    assert_eq!(listed12.messages.len(), 1);
    let mut dup_row = listed12.messages[0].clone();
    dup_row.id += 1;
    listed12.messages.push(dup_row);

    let fault_hs12 = FaultHandshake::new(env12.handshake.clone());
    fault_hs12
        .fail_manifest_transient
        .store(true, Ordering::SeqCst);
    let mut bob12_fault = Client::restore(
        fault_hs12.clone(),
        session::ClientState::try_from(&session::proto::ClientState::from(bob12.state())).unwrap(),
    )
    .with_clock(env12.clock.server_clock());

    let batch_transient = bob12_fault
        .accept_listed_v3(AUDIENCE, &listed12, env12.mailbox.clone())
        .await;
    assert!(batch_transient.accepted.is_empty());
    assert!(batch_transient.replayed_ids.is_empty());
    assert!(batch_transient.ack_ids.is_empty());
    assert_eq!(batch_transient.transient_errors.len(), 2);

    // Once the relay recovers, the first row accepts and the second row is classified as replayed!
    fault_hs12
        .fail_manifest_transient
        .store(false, Ordering::SeqCst);
    let batch_ok = bob12_fault
        .accept_listed_v3(AUDIENCE, &listed12, env12.mailbox.clone())
        .await;
    assert_eq!(batch_ok.accepted.len(), 1);
    assert_eq!(batch_ok.replayed_ids.len(), 1);
    assert_eq!(batch_ok.ack_ids.len(), 2);
    assert!(batch_ok.transient_errors.is_empty());
}

#[cfg(feature = "prost")]
#[tokio::test]
async fn round7c2_transport_errors_push_v3_resume_mailbox_pagination_and_zero_copy_cert() {
    use std::sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering as AtomicOrd},
    };

    use bytes::Bytes;
    use prost::Message as _;
    use protocol::{
        connect::{ConnectClient, LocalPost, ObservedHeader, PostResponse},
        mailbox_v3::{
            AckMessagesV3Request, AckMessagesV3Response, EnvelopeV3, FetchSignedV3Request,
            FetchSignedV3Response, LocalMailboxV3, PushV3Request, PushV3Response,
            RegisterWriteTokenV3Request, RegisterWriteTokenV3Response, RevokeWriteTokenV3Request,
            RevokeWriteTokenV3Response, WRITE_TOKEN_HASH_LENGTH,
        },
    };
    use zeroize::Zeroizing;

    // -----------------------------------------------------------------------------------------
    // 1. P1-1: Bare HTTP 401 and bare HTTP 404 on BOTH initial and follow-up `GetManifestV3`
    //    lookups are classified as transient and EXCLUDED from `ack_ids`, whereas a structured
    //    Connect JSON `not_found` is permanently rejected and included in `ack_ids`.
    #[derive(Clone)]
    struct ScriptedPost {
        responses: Arc<Mutex<std::collections::VecDeque<PostResponse>>>,
    }
    impl LocalPost for ScriptedPost {
        async fn post(&self, _path: &str, _body: Vec<u8>) -> protocol::Result<(u16, Vec<u8>)> {
            let resp = self
                .responses
                .lock()
                .unwrap()
                .pop_front()
                .expect("scripted HTTP response");
            Ok((resp.status, resp.body))
        }
        async fn post_with_meta(
            &self,
            _path: &str,
            _body: Vec<u8>,
        ) -> protocol::Result<PostResponse> {
            Ok(self
                .responses
                .lock()
                .unwrap()
                .pop_front()
                .expect("scripted HTTP response"))
        }
    }

    let env1 = TestEnv::new();
    let mut alice1 = env1.published_client(alice_root(), 4).await;
    let mut bob1 = env1.published_client(bob_root(), 4).await;

    // First establish one session so Bob caches Alice's cert_seq=1 in `peer_pins`.
    let (_a1_s1, _b1_s1, _) = env1
        .establish_session(&mut alice1, &mut bob1, b"warm-cache")
        .await;
    let cached_before = bob1
        .peer_pin(&alice1.account_id())
        .unwrap()
        .cached_cert
        .as_ref()
        .unwrap();
    let cached_sig_ptr = cached_before.signature().as_bytes().as_ptr();
    let cached_op_ptr = cached_before.op_pk_bytes().as_ptr();

    // P3-2: A second cached-cert initial (`cert_skipped_from_cache == true`) MUST reuse the exact
    // same backing signature and operational public key heap allocations on `PeerCertPin`.
    alice1
        .initiate_v3(
            AUDIENCE,
            &bob1.root_pk(),
            b"second-cached",
            env1.mailbox.clone(),
        )
        .await
        .unwrap();
    let listed_cached = bob1.list_initial_messages_v3(AUDIENCE, 0, 0).await.unwrap();
    assert_eq!(listed_cached.messages.len(), 1);
    let batch_cached = bob1
        .accept_listed_v3(AUDIENCE, &listed_cached, env1.mailbox.clone())
        .await;
    assert_eq!(batch_cached.accepted.len(), 1);
    assert!(batch_cached.accepted[0].cert_skipped_from_cache);
    let cached_after = bob1
        .peer_pin(&alice1.account_id())
        .unwrap()
        .cached_cert
        .as_ref()
        .unwrap();
    assert!(core::ptr::eq(
        cached_sig_ptr,
        cached_after.signature().as_bytes().as_ptr(),
    ));
    assert!(core::ptr::eq(
        cached_op_ptr,
        cached_after.op_pk_bytes().as_ptr(),
    ));
    bob1.ack_initial_messages_v3(AUDIENCE, batch_cached.ack_ids)
        .await
        .unwrap();

    // Now Alice sends an initial under cert_seq=1, then gracefully rotates to cert_seq=2 so
    // Bob (who has cert_seq=1 cached!) triggers the follow-up `GetManifestV3` lookup path.
    alice1
        .initiate_v3(
            AUDIENCE,
            &bob1.root_pk(),
            b"in-flight-p1",
            env1.mailbox.clone(),
        )
        .await
        .unwrap();
    let listed_p1 = bob1.list_initial_messages_v3(AUDIENCE, 0, 0).await.unwrap();
    assert_eq!(listed_p1.messages.len(), 1);

    // P3-1: Blocked inbox page preserves `required_bytes` on `ListedInitialPage` (source-compatible
    // with `ListedInitialMessages`) so caller can retry without advancing cursor.
    let blocked_page = bob1
        .list_initial_messages_page_v3(AUDIENCE, 0, 32)
        .await
        .unwrap();
    assert!(blocked_page.listed.messages.is_empty());
    assert!(blocked_page.listed.malformed_ids.is_empty());
    assert!(blocked_page.listed.next_after_id.is_none());
    assert!(blocked_page.listed.has_more);
    let required = blocked_page.required_budget().expect("blocked page budget");
    assert!(required > 32);
    let recovered_page = bob1
        .list_initial_messages_page_v3(AUDIENCE, 0, required)
        .await
        .unwrap();
    assert_eq!(recovered_page.listed.messages.len(), 1);
    assert_eq!(
        recovered_page.listed.messages[0].id,
        listed_p1.messages[0].id
    );
    assert_eq!(recovered_page.required_bytes, 0);
    assert!(recovered_page.required_budget().is_none());

    // Rotate Alice to cert_seq=2 and capture the real first `GetManifestV3Response` (which reports
    // `cert_seq = 2` while Bob cached `cert_seq = 1` and asked `requested_cert_seq = 0`).
    env1.clock.advance(5 * MINUTE_MS);
    alice1
        .rotate_cert_with_root(AUDIENCE, alice_root(), false)
        .await
        .unwrap();
    let first_manifest_resp = env1
        .handshake
        .get_manifest_v3(GetManifestV3Request {
            account_id: Bytes::copy_from_slice(alice1.account_id().as_bytes()),
            known_cert_seq: 1,
            requested_cert_seq: 0,
        })
        .await
        .unwrap();
    assert_eq!(first_manifest_resp.cert_seq, 2);

    let bare_http = |status: u16| PostResponse {
        status,
        body: b"<html>gateway error</html>".to_vec(),
        content_type: ObservedHeader::Observed(Some("text/html".into())),
        retry_after_ms: None,
        transport_tag: 0,
    };
    let proto_ok = |bytes: Vec<u8>| PostResponse {
        status: 200,
        body: bytes,
        content_type: ObservedHeader::Observed(Some("application/proto".into())),
        retry_after_ms: None,
        transport_tag: 0,
    };
    let connect_not_found = PostResponse {
        status: 404,
        body: br#"{"code":"not_found","message":"unknown account"}"#.to_vec(),
        content_type: ObservedHeader::Observed(Some("application/json".into())),
        retry_after_ms: None,
        transport_tag: 0,
    };

    let mut malformed_cert_resp = first_manifest_resp.clone();
    malformed_cert_resp.cert.as_mut().unwrap().op_pk = Bytes::from_static(&[0x11; 7]);
    let mut malformed_followup_resp = first_manifest_resp.clone();
    malformed_followup_resp.requested_cert = Some(protocol::handshake_v3::RequestedCertV3 {
        cert: Some(protocol::handshake_v3::DelegationCert {
            version: 3,
            cert_seq: 1,
            op_pk: Bytes::from_static(&[0x22; 5]),
            ..Default::default()
        }),
        superseded_at: 1_700_000_000_000,
    });

    // Exercise bare HTTP 401 & 404 and malformed HTTP 200 certs on BOTH initial and follow-up
    // lookups, plus genuine Connect `not_found`.
    for (label, queue, expect_transient) in [
        ("initial-401", vec![bare_http(401)], true),
        ("initial-404", vec![bare_http(404)], true),
        (
            "initial-malformed-cert-200",
            vec![proto_ok(malformed_cert_resp.encode_to_vec())],
            true,
        ),
        (
            "followup-401",
            vec![
                proto_ok(first_manifest_resp.encode_to_vec()),
                bare_http(401),
            ],
            true,
        ),
        (
            "followup-404",
            vec![
                proto_ok(first_manifest_resp.encode_to_vec()),
                bare_http(404),
            ],
            true,
        ),
        (
            "followup-malformed-cert-200",
            vec![
                proto_ok(first_manifest_resp.encode_to_vec()),
                proto_ok(malformed_followup_resp.encode_to_vec()),
            ],
            true,
        ),
        ("connect-not-found", vec![connect_not_found], false),
    ] {
        let post = ScriptedPost {
            responses: Arc::new(Mutex::new(queue.into())),
        };
        let connect_hs = ConnectClient::new(post);
        let cloned_state =
            session::ClientState::try_from(&session::proto::ClientState::from(bob1.state()))
                .unwrap();
        let mut bob_conn =
            Client::restore(connect_hs, cloned_state).with_clock(env1.clock.server_clock());
        let res = bob_conn
            .accept_listed_v3(AUDIENCE, &listed_p1, env1.mailbox.clone())
            .await;
        if expect_transient {
            assert!(res.ack_ids.is_empty(), "{label} must NOT ack inbox item");
            assert!(
                res.rejected.is_empty(),
                "{label} must NOT permanently reject"
            );
            assert_eq!(res.transient_errors.len(), 1, "{label} must be transient");
        } else {
            assert_eq!(
                res.ack_ids,
                vec![listed_p1.messages[0].id],
                "{label} must ack"
            );
            assert_eq!(res.rejected.len(), 1, "{label} must permanently reject");
            assert!(
                res.transient_errors.is_empty(),
                "{label} must not be transient"
            );
        }
    }

    // -----------------------------------------------------------------------------------------
    // 2. P2-2: `Session::push_v3` fails with `MalformedState` on undecodable carried initial
    //    WITHOUT invoking `LocalMailboxV3::push_v3`.
    #[derive(Clone)]
    struct CountingMailbox {
        push_calls: Arc<AtomicUsize>,
        next_fetch: Arc<Mutex<Option<FetchSignedV3Response>>>,
    }
    impl LocalMailboxV3 for CountingMailbox {
        async fn push_v3(&self, _request: PushV3Request) -> protocol::Result<PushV3Response> {
            self.push_calls.fetch_add(1, AtomicOrd::SeqCst);
            Ok(PushV3Response { sequence: 1 })
        }
        async fn fetch_signed_v3(
            &self,
            _request: FetchSignedV3Request,
        ) -> protocol::Result<FetchSignedV3Response> {
            Ok(self.next_fetch.lock().unwrap().take().unwrap_or_default())
        }
        async fn ack_messages_v3(
            &self,
            _request: AckMessagesV3Request,
        ) -> protocol::Result<AckMessagesV3Response> {
            Ok(AckMessagesV3Response { deleted: 0 })
        }
        async fn register_write_token_v3(
            &self,
            _request: RegisterWriteTokenV3Request,
        ) -> protocol::Result<RegisterWriteTokenV3Response> {
            Ok(RegisterWriteTokenV3Response {})
        }
        async fn revoke_write_token_v3(
            &self,
            _request: RevokeWriteTokenV3Request,
        ) -> protocol::Result<RevokeWriteTokenV3Response> {
            Ok(RevokeWriteTokenV3Response { revoked: 0 })
        }
    }

    let counting_mb = CountingMailbox {
        push_calls: Arc::new(AtomicUsize::new(0)),
        next_fetch: Arc::new(Mutex::new(None)),
    };
    let alice_state =
        session::SessionState::try_from(&session::proto::SessionState::from(_a1_s1.state()))
            .unwrap();
    let alice_counting = session::Session::restore(counting_mb.clone(), alice_state);
    let malformed_sealed = session::Sealed {
        message: party::EncryptedMessage {
            header: Bytes::from_static(b"hdr"),
            content: Bytes::from_static(b"ct"),
        },
        write_token: Zeroizing::new([0x55; 32]),
        initial_message: Some(Bytes::from_static(b"\xff\xff\xff\xff")),
    };
    assert_eq!(
        alice_counting
            .push_v3(&malformed_sealed)
            .await
            .unwrap_err()
            .kind(),
        ErrorKind::MalformedState
    );
    assert_eq!(counting_mb.push_calls.load(AtomicOrd::SeqCst), 0);

    // -----------------------------------------------------------------------------------------
    // 3. P2-4: `Client::fetch_mailbox_v3` enforces `max_bytes == 0` (1 MiB ceiling), exact
    //    budget, oversized header/inline/carried-initial, malformed carried initial, and
    //    piggybacked `ack_up_to_sequence` sequence floor even over raw `LocalMailboxV3`.
    let make_env = |seq: u64| EnvelopeV3 {
        sequence: seq,
        enqueued_at: 1_700_000_000_000,
        token_hash: Bytes::from_static(&[0xAA; WRITE_TOKEN_HASH_LENGTH]),
        message: Some(party::EncryptedMessage {
            header: Bytes::from_static(b"h"),
            content: Bytes::from_static(b"c"),
        }),
        initial_message: None,
    };
    let exact_page = FetchSignedV3Response {
        messages: vec![make_env(1)],
        has_more: false,
    };
    let exact_len = exact_page.encoded_len() as u32;

    *counting_mb.next_fetch.lock().unwrap() = Some(exact_page.clone());
    assert!(
        bob1.fetch_mailbox_v3(&counting_mb, AUDIENCE, 10, exact_len)
            .await
            .is_ok()
    );
    *counting_mb.next_fetch.lock().unwrap() = Some(exact_page);
    assert_eq!(
        bob1.fetch_mailbox_v3(&counting_mb, AUDIENCE, 10, exact_len - 1)
            .await
            .unwrap_err()
            .kind(),
        ErrorKind::InvalidResponse
    );
    let mut over_mib_msgs = Vec::new();
    for seq in 1..=20u64 {
        let mut e = make_env(seq);
        e.message.as_mut().unwrap().content =
            Bytes::from(vec![0x44; protocol::limits::MAX_INLINE_MESSAGE_SIZE - 1]);
        over_mib_msgs.push(e);
    }
    *counting_mb.next_fetch.lock().unwrap() = Some(FetchSignedV3Response {
        messages: over_mib_msgs,
        has_more: false,
    });
    assert_eq!(
        bob1.fetch_mailbox_v3(&counting_mb, AUDIENCE, 100, 0)
            .await
            .unwrap_err()
            .kind(),
        ErrorKind::InvalidResponse
    );
    let mut bad_initial_env = make_env(1);
    bad_initial_env.initial_message = Some(protocol::handshake_v3::InitialBodyV3::default());
    *counting_mb.next_fetch.lock().unwrap() = Some(FetchSignedV3Response {
        messages: vec![bad_initial_env],
        has_more: false,
    });
    assert_eq!(
        bob1.fetch_mailbox_v3(&counting_mb, AUDIENCE, 10, 0)
            .await
            .unwrap_err()
            .kind(),
        ErrorKind::InvalidResponse
    );
    // Piggybacked ack watermark raises sequence lower bound above `mailbox_cursor`.
    assert_eq!(
        bob1.validate_mailbox_page_with_budget(
            10,
            0,
            5,
            FetchSignedV3Response {
                messages: vec![make_env(5)],
                has_more: false,
            },
        )
        .unwrap_err()
        .kind(),
        ErrorKind::InvalidResponse
    );

    // -----------------------------------------------------------------------------------------
    // 4. P2-3: `resume_mutation` validates receipt `operation_id` BEFORE `reconcile_canonical_cert`
    //    and returns `InvalidResponse` on mismatch while retaining the pending mutation.
    #[derive(Clone)]
    struct WrongOpIdHandshake {
        inner: common::TestHandshake,
        manifest_calls: Arc<AtomicUsize>,
    }
    impl LocalHandshakeV3 for WrongOpIdHandshake {
        async fn get_server_info_v3(
            &self,
            request: GetServerInfoV3Request,
        ) -> protocol::Result<GetServerInfoV3Response> {
            self.inner.get_server_info_v3(request).await
        }
        async fn publish_v3(
            &self,
            request: PublishV3Request,
        ) -> protocol::Result<PublishV3Response> {
            let mut resp = self.inner.publish_v3(request).await?;
            resp.operation_id = Bytes::from_static(&[0xEE; 16]);
            Ok(resp)
        }
        async fn refill_prekeys_v3(
            &self,
            request: RefillPrekeysV3Request,
        ) -> protocol::Result<RefillPrekeysV3Response> {
            let mut resp = self.inner.refill_prekeys_v3(request).await?;
            resp.operation_id = Bytes::from_static(&[0xEE; 16]);
            Ok(resp)
        }
        async fn claim_bundle_v3(
            &self,
            request: ClaimBundleV3Request,
        ) -> protocol::Result<ClaimBundleV3Response> {
            self.inner.claim_bundle_v3(request).await
        }
        async fn get_own_state_v3(
            &self,
            request: protocol::handshake_v3::GetOwnStateV3Request,
        ) -> protocol::Result<protocol::handshake_v3::OwnerSnapshot> {
            self.inner.get_own_state_v3(request).await
        }
        async fn get_manifest_v3(
            &self,
            request: GetManifestV3Request,
        ) -> protocol::Result<GetManifestV3Response> {
            self.manifest_calls.fetch_add(1, AtomicOrd::SeqCst);
            self.inner.get_manifest_v3(request).await
        }
        async fn send_initial_v3(
            &self,
            request: SendInitialV3Request,
        ) -> protocol::Result<SendInitialV3Response> {
            self.inner.send_initial_v3(request).await
        }
        async fn list_initial_messages_v3(
            &self,
            request: ListInitialMessagesV3Request,
        ) -> protocol::Result<ListInitialMessagesV3Response> {
            self.inner.list_initial_messages_v3(request).await
        }
        async fn ack_initial_messages_v3(
            &self,
            request: AckInitialMessagesV3Request,
        ) -> protocol::Result<AckInitialMessagesV3Response> {
            self.inner.ack_initial_messages_v3(request).await
        }
    }

    let env4 = TestEnv::new();
    let wrong_hs = WrongOpIdHandshake {
        inner: env4.handshake.clone(),
        manifest_calls: Arc::new(AtomicUsize::new(0)),
    };
    let carol_base = env4.client_from_root(carol_root());
    let mut carol = Client::restore(
        wrong_hs.clone(),
        session::ClientState::try_from(&session::proto::ClientState::from(carol_base.state()))
            .unwrap(),
    )
    .with_clock(env4.clock.server_clock());
    let _staged = carol.prepare_publish_v3(AUDIENCE, 2).unwrap();
    let original_op_id = carol.pending_mutation().unwrap().operation_id;
    assert_eq!(
        carol.resume_mutation().await.unwrap_err().kind(),
        ErrorKind::InvalidResponse
    );
    assert_eq!(wrong_hs.manifest_calls.load(AtomicOrd::SeqCst), 0);
    assert_eq!(
        carol.pending_mutation().unwrap().operation_id,
        original_op_id
    );
}

#[tokio::test]
async fn round8c2_session_invariants_and_cancellation_safety() {
    use bytes::Bytes;
    use std::error::Error as _;
    use std::future::Future as _;
    use std::sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering as AtomicOrd},
    };
    use std::task::{Context, Poll, Waker};

    // -----------------------------------------------------------------------------------------
    // 1. Round 8c #1: Pending OPK batch referenced by an unrecovered owner mutation MUST NOT be
    //    exhausted by inbound initial messages before owner reconciliation; 1-leaf defers the
    //    only item, while 2-leaf accepts the 1st and defers the 2nd, keeping ClientState valid
    //    and restorable via both prost and serde.
    {
        let env = TestEnv::new();
        let mut alice = env.published_client(alice_root(), 2).await;
        let mut carol = env.published_client(carol_root(), 2).await;
        let mut bob = env.published_client(bob_root(), 0).await;
        assert_eq!(bob.current_opk_count(), 0);

        // Stage a 1-leaf refill, deliver directly to relay (simulating lost HTTP receipt).
        let prepared1 = bob.prepare_refill_v3(AUDIENCE, 1).unwrap();
        let _lost_receipt1 = env
            .handshake
            .refill_prekeys_v3(prepared1.request.clone())
            .await
            .unwrap();
        assert!(bob.pending_mutation().is_some());

        // Alice claims Bob's single OPK leaf from the pending batch and sends an initial.
        let _alice_sess = alice
            .initiate_v3(
                AUDIENCE,
                &bob.root_pk(),
                b"pending-1leaf",
                env.mailbox.clone(),
            )
            .await
            .unwrap();
        let listed1 = bob.list_initial_messages_v3(AUDIENCE, 0, 0).await.unwrap();
        assert_eq!(listed1.messages.len(), 1);

        let batch1 = bob
            .accept_listed_v3(AUDIENCE, &listed1, env.mailbox.clone())
            .await;
        assert!(batch1.accepted.is_empty());
        assert!(batch1.ack_ids.is_empty());
        assert_eq!(batch1.transient_errors.len(), 1);
        assert_eq!(batch1.transient_errors[0].2.kind(), ErrorKind::StaleVersion);

        // ClientState remains restorable via prost AND serde, with pending_mutation intact.
        #[cfg(feature = "prost")]
        {
            let proto_state = session::proto::ClientState::from(bob.state());
            let _ = session::ClientState::try_from(&proto_state).unwrap();
        }
        #[cfg(feature = "serde")]
        {
            let json_state = serde_json::to_vec(bob.state()).unwrap();
            let _ = serde_json::from_slice::<session::ClientState>(&json_state).unwrap();
        }
        assert!(bob.pending_mutation().is_some());

        // Reconcile/resume pending refill -> clears journal -> retry accepts Alice's initial once!
        let _ = bob.resume_mutation().await.unwrap();
        assert!(bob.pending_mutation().is_none());
        let retry1 = bob
            .accept_listed_v3(AUDIENCE, &listed1, env.mailbox.clone())
            .await;
        assert_eq!(retry1.accepted.len(), 1);
        assert_eq!(retry1.accepted[0].first_message, b"pending-1leaf");
        assert_eq!(retry1.ack_ids, vec![listed1.messages[0].id]);
        assert!(retry1.transient_errors.is_empty());
        bob.ack_initial_messages_v3(AUDIENCE, retry1.ack_ids)
            .await
            .unwrap();

        // 2-leaf pending refill: 2 initials in the SAME page -> 1st accepted, 2nd deferred!
        let prepared2 = bob.prepare_refill_v3(AUDIENCE, 2).unwrap();
        let _lost_receipt2 = env
            .handshake
            .refill_prekeys_v3(prepared2.request.clone())
            .await
            .unwrap();
        let _alice_sess2 = alice
            .initiate_v3(
                AUDIENCE,
                &bob.root_pk(),
                b"two-leaf-first",
                env.mailbox.clone(),
            )
            .await
            .unwrap();
        let _carol_sess2 = carol
            .initiate_v3(
                AUDIENCE,
                &bob.root_pk(),
                b"two-leaf-second",
                env.mailbox.clone(),
            )
            .await
            .unwrap();
        let listed2 = bob.list_initial_messages_v3(AUDIENCE, 0, 0).await.unwrap();
        assert_eq!(listed2.messages.len(), 2);

        let batch2 = bob
            .accept_listed_v3(AUDIENCE, &listed2, env.mailbox.clone())
            .await;
        assert_eq!(batch2.accepted.len(), 1);
        assert_eq!(batch2.accepted[0].first_message, b"two-leaf-first");
        assert_eq!(batch2.ack_ids, vec![listed2.messages[0].id]);
        assert_eq!(batch2.transient_errors.len(), 1);
        assert_eq!(batch2.transient_errors[0].0, listed2.messages[1].id);
        assert_eq!(batch2.transient_errors[0].2.kind(), ErrorKind::StaleVersion);

        // ClientState still valid across prost and serde with 1 leaf remaining in pending batch!
        #[cfg(feature = "prost")]
        {
            let proto2 = session::proto::ClientState::from(bob.state());
            let _ = session::ClientState::try_from(&proto2).unwrap();
        }
        #[cfg(feature = "serde")]
        {
            let json2 = serde_json::to_vec(bob.state()).unwrap();
            let _ = serde_json::from_slice::<session::ClientState>(&json2).unwrap();
        }

        let _ = bob.resume_mutation().await.unwrap();
        assert!(bob.pending_mutation().is_none());
        let retry2 = bob
            .accept_listed_v3(AUDIENCE, &listed2, env.mailbox.clone())
            .await;
        assert_eq!(retry2.accepted.len(), 1);
        assert_eq!(retry2.accepted[0].first_message, b"two-leaf-second");
        assert_eq!(retry2.replayed_ids, vec![listed2.messages[0].id]);
        assert!(retry2.transient_errors.is_empty());
    }

    // -----------------------------------------------------------------------------------------
    // 2. Round 8c #2: `accept_listed_v3` is cancellation-safe when dropped mid-page while
    //    awaiting a later sender's `GetManifestV3`.
    {
        #[derive(Clone)]
        struct PauseSecondManifestHandshake {
            inner: common::TestHandshake,
            manifest_calls: Arc<AtomicUsize>,
            pause_second: Arc<AtomicBool>,
        }
        impl LocalHandshakeV3 for PauseSecondManifestHandshake {
            async fn get_server_info_v3(
                &self,
                request: GetServerInfoV3Request,
            ) -> protocol::Result<GetServerInfoV3Response> {
                self.inner.get_server_info_v3(request).await
            }
            async fn publish_v3(
                &self,
                request: PublishV3Request,
            ) -> protocol::Result<PublishV3Response> {
                self.inner.publish_v3(request).await
            }
            async fn refill_prekeys_v3(
                &self,
                request: RefillPrekeysV3Request,
            ) -> protocol::Result<RefillPrekeysV3Response> {
                self.inner.refill_prekeys_v3(request).await
            }
            async fn claim_bundle_v3(
                &self,
                request: ClaimBundleV3Request,
            ) -> protocol::Result<ClaimBundleV3Response> {
                self.inner.claim_bundle_v3(request).await
            }
            async fn get_own_state_v3(
                &self,
                request: protocol::handshake_v3::GetOwnStateV3Request,
            ) -> protocol::Result<protocol::handshake_v3::OwnerSnapshot> {
                self.inner.get_own_state_v3(request).await
            }
            async fn get_manifest_v3(
                &self,
                request: GetManifestV3Request,
            ) -> protocol::Result<GetManifestV3Response> {
                let n = self.manifest_calls.fetch_add(1, AtomicOrd::SeqCst);
                if n == 1 && self.pause_second.load(AtomicOrd::SeqCst) {
                    std::future::pending::<()>().await;
                }
                self.inner.get_manifest_v3(request).await
            }
            async fn send_initial_v3(
                &self,
                request: SendInitialV3Request,
            ) -> protocol::Result<SendInitialV3Response> {
                self.inner.send_initial_v3(request).await
            }
            async fn list_initial_messages_v3(
                &self,
                request: ListInitialMessagesV3Request,
            ) -> protocol::Result<ListInitialMessagesV3Response> {
                self.inner.list_initial_messages_v3(request).await
            }
            async fn ack_initial_messages_v3(
                &self,
                request: AckInitialMessagesV3Request,
            ) -> protocol::Result<AckInitialMessagesV3Response> {
                self.inner.ack_initial_messages_v3(request).await
            }
        }

        let env = TestEnv::new();
        let mut alice = env.published_client(alice_root(), 2).await;
        let mut carol = env.published_client(carol_root(), 2).await;
        let pause_second = Arc::new(AtomicBool::new(true));
        let hs = PauseSecondManifestHandshake {
            inner: env.handshake.clone(),
            manifest_calls: Arc::new(AtomicUsize::new(0)),
            pause_second: Arc::clone(&pause_second),
        };
        let mut bob =
            Client::from_root_key(hs.clone(), bob_root(), env.clock.server_clock()).unwrap();
        bob.clock().observe(env.clock.now());
        bob.publish_v3(AUDIENCE, 4).await.unwrap();

        let _a = alice
            .initiate_v3(
                AUDIENCE,
                &bob.root_pk(),
                b"cancel-alice",
                env.mailbox.clone(),
            )
            .await
            .unwrap();
        let _c = carol
            .initiate_v3(
                AUDIENCE,
                &bob.root_pk(),
                b"cancel-carol",
                env.mailbox.clone(),
            )
            .await
            .unwrap();
        let listed = bob.list_initial_messages_v3(AUDIENCE, 0, 0).await.unwrap();
        assert_eq!(listed.messages.len(), 2);

        let before_opks = bob.current_opk_count();
        #[cfg(feature = "serde")]
        let before_state = serde_json::to_vec(bob.state()).unwrap();

        // Start `accept_listed_v3`, let 1st sender's `GetManifestV3` finish and 2nd suspend, then cancel!
        {
            let fut = bob.accept_listed_v3(AUDIENCE, &listed, env.mailbox.clone());
            tokio::pin!(fut);
            let waker = Waker::noop();
            let mut cx = Context::from_waker(waker);
            assert!(matches!(fut.as_mut().poll(&mut cx), Poll::Pending));
        }
        assert_eq!(hs.manifest_calls.load(AtomicOrd::SeqCst), 2);
        assert_eq!(bob.current_opk_count(), before_opks);
        assert!(bob.peer_pin(&alice.account_id()).is_none());
        assert!(bob.peer_pin(&carol.account_id()).is_none());
        #[cfg(feature = "serde")]
        assert_eq!(serde_json::to_vec(bob.state()).unwrap(), before_state);

        // Diff-review #4: panic during `M::clone()` in Phase 2 leaves `bob` completely untouched.
        struct PanicOnSecondCloneMailbox {
            clones: Arc<AtomicUsize>,
            fail_on: usize,
        }
        impl Clone for PanicOnSecondCloneMailbox {
            fn clone(&self) -> Self {
                let n = self.clones.fetch_add(1, AtomicOrd::SeqCst);
                if n == self.fail_on {
                    panic!("simulated mailbox clone panic on second item");
                }
                Self {
                    clones: Arc::clone(&self.clones),
                    fail_on: self.fail_on,
                }
            }
        }
        pause_second.store(false, AtomicOrd::SeqCst);
        let panicking_mb = PanicOnSecondCloneMailbox {
            clones: Arc::new(AtomicUsize::new(0)),
            fail_on: 1,
        };
        let panic_res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let fut = bob.accept_listed_v3(AUDIENCE, &listed, panicking_mb);
            tokio::pin!(fut);
            let waker = Waker::noop();
            let mut cx = Context::from_waker(waker);
            let _ = fut.as_mut().poll(&mut cx);
        }));
        assert!(panic_res.is_err(), "expected panic on second mailbox clone");
        assert_eq!(bob.current_opk_count(), before_opks);
        assert!(bob.peer_pin(&alice.account_id()).is_none());
        assert!(bob.peer_pin(&carol.account_id()).is_none());
        #[cfg(feature = "serde")]
        assert_eq!(serde_json::to_vec(bob.state()).unwrap(), before_state);

        // Retry with healthy mailbox: BOTH sessions and BOTH initial messages are returned!
        let batch = bob
            .accept_listed_v3(AUDIENCE, &listed, env.mailbox.clone())
            .await;
        assert_eq!(batch.accepted.len(), 2);
        assert_eq!(batch.accepted[0].first_message, b"cancel-alice");
        assert_eq!(batch.accepted[1].first_message, b"cancel-carol");
        assert_eq!(batch.ack_ids.len(), 2);
        assert!(batch.transient_errors.is_empty());
    }

    // -----------------------------------------------------------------------------------------
    // 3. Round 8c #3: `apply_owner_snapshot` rejects mismatched and unsolicited `view.receipt`
    //    with `InvalidResponse` before mutating client state.
    {
        #[derive(Clone)]
        struct TamperedReceiptHandshake {
            inner: common::TestHandshake,
            forced_receipt: Arc<Mutex<Option<protocol::handshake_v3::MutationReceipt>>>,
        }
        impl LocalHandshakeV3 for TamperedReceiptHandshake {
            async fn get_server_info_v3(
                &self,
                request: GetServerInfoV3Request,
            ) -> protocol::Result<GetServerInfoV3Response> {
                self.inner.get_server_info_v3(request).await
            }
            async fn publish_v3(
                &self,
                request: PublishV3Request,
            ) -> protocol::Result<PublishV3Response> {
                self.inner.publish_v3(request).await
            }
            async fn refill_prekeys_v3(
                &self,
                request: RefillPrekeysV3Request,
            ) -> protocol::Result<RefillPrekeysV3Response> {
                self.inner.refill_prekeys_v3(request).await
            }
            async fn claim_bundle_v3(
                &self,
                request: ClaimBundleV3Request,
            ) -> protocol::Result<ClaimBundleV3Response> {
                self.inner.claim_bundle_v3(request).await
            }
            async fn get_own_state_v3(
                &self,
                request: protocol::handshake_v3::GetOwnStateV3Request,
            ) -> protocol::Result<protocol::handshake_v3::OwnerSnapshot> {
                let mut snap = self.inner.get_own_state_v3(request).await?;
                if let Some(receipt) = self.forced_receipt.lock().unwrap().clone() {
                    snap.receipt = Some(receipt);
                }
                Ok(snap)
            }
            async fn get_manifest_v3(
                &self,
                request: GetManifestV3Request,
            ) -> protocol::Result<GetManifestV3Response> {
                self.inner.get_manifest_v3(request).await
            }
            async fn send_initial_v3(
                &self,
                request: SendInitialV3Request,
            ) -> protocol::Result<SendInitialV3Response> {
                self.inner.send_initial_v3(request).await
            }
            async fn list_initial_messages_v3(
                &self,
                request: ListInitialMessagesV3Request,
            ) -> protocol::Result<ListInitialMessagesV3Response> {
                self.inner.list_initial_messages_v3(request).await
            }
            async fn ack_initial_messages_v3(
                &self,
                request: AckInitialMessagesV3Request,
            ) -> protocol::Result<AckInitialMessagesV3Response> {
                self.inner.ack_initial_messages_v3(request).await
            }
        }

        let env = TestEnv::new();
        let forced = Arc::new(Mutex::new(None));
        let hs = TamperedReceiptHandshake {
            inner: env.handshake.clone(),
            forced_receipt: Arc::clone(&forced),
        };
        let mut bob = Client::from_root_key(hs, bob_root(), env.clock.server_clock()).unwrap();
        bob.clock().observe(env.clock.now());
        bob.publish_v3(AUDIENCE, 2).await.unwrap();

        // 3a: Unsolicited receipt when no pending mutation exists.
        let bogus_receipt = protocol::handshake_v3::MutationReceipt {
            operation_id: Bytes::from_static(&[0xAB; 16]),
            effect_digest: Bytes::from_static(&[0xCD; 64]),
            cert_seq: 1,
            manifest_seq: 1,
            max_batch_id: 2,
            notify_key_gen: 1,
            revoked_before_seq: 0,
            cert_digest: Bytes::from_static(&[0x11; 64]),
            manifest_digest: Bytes::from_static(&[0x22; 64]),
            ..Default::default()
        };
        *forced.lock().unwrap() = Some(bogus_receipt.clone());
        #[cfg(feature = "serde")]
        let snap_before_unsolicited = serde_json::to_vec(bob.state()).unwrap();
        let opks_before_unsolicited = bob.current_opk_count();
        assert_eq!(
            bob.reconcile_with_server(AUDIENCE)
                .await
                .unwrap_err()
                .kind(),
            ErrorKind::InvalidResponse
        );
        assert_eq!(bob.current_opk_count(), opks_before_unsolicited);
        #[cfg(feature = "serde")]
        assert_eq!(
            serde_json::to_vec(bob.state()).unwrap(),
            snap_before_unsolicited
        );

        // 3b: Mismatched receipt operation_id when a pending refill exists.
        let _prepared = bob.prepare_refill_v3(AUDIENCE, 2).unwrap();
        #[cfg(feature = "serde")]
        let snap_before_mismatch = serde_json::to_vec(bob.state()).unwrap();
        let pending_id_before = bob.pending_mutation().unwrap().operation_id;
        assert_eq!(
            bob.reconcile_with_server(AUDIENCE)
                .await
                .unwrap_err()
                .kind(),
            ErrorKind::InvalidResponse
        );
        assert_eq!(
            bob.pending_mutation().unwrap().operation_id,
            pending_id_before
        );
        #[cfg(feature = "serde")]
        assert_eq!(
            serde_json::to_vec(bob.state()).unwrap(),
            snap_before_mismatch
        );
    }

    // -----------------------------------------------------------------------------------------
    // 4. Round 8c #6 & diff-review #9: `claim_ticket` enforces `MAX_PEER_PINS` BEFORE calling
    //    `ClaimBundleV3` for unpinned peers while allowing pinned peers; and with 1 slot left,
    //    two concurrent unknown-peer split tickets let the 1st succeed and reject the 2nd cleanly
    //    at `finish_prepare_initiate_v3` before expensive handshake crypto.
    {
        #[derive(Clone)]
        struct CountingClaimHandshake {
            inner: common::TestHandshake,
            claim_calls: Arc<AtomicUsize>,
        }
        impl LocalHandshakeV3 for CountingClaimHandshake {
            async fn get_server_info_v3(
                &self,
                request: GetServerInfoV3Request,
            ) -> protocol::Result<GetServerInfoV3Response> {
                self.inner.get_server_info_v3(request).await
            }
            async fn publish_v3(
                &self,
                request: PublishV3Request,
            ) -> protocol::Result<PublishV3Response> {
                self.inner.publish_v3(request).await
            }
            async fn refill_prekeys_v3(
                &self,
                request: RefillPrekeysV3Request,
            ) -> protocol::Result<RefillPrekeysV3Response> {
                self.inner.refill_prekeys_v3(request).await
            }
            async fn claim_bundle_v3(
                &self,
                request: ClaimBundleV3Request,
            ) -> protocol::Result<ClaimBundleV3Response> {
                self.claim_calls.fetch_add(1, AtomicOrd::SeqCst);
                self.inner.claim_bundle_v3(request).await
            }
            async fn get_own_state_v3(
                &self,
                request: protocol::handshake_v3::GetOwnStateV3Request,
            ) -> protocol::Result<protocol::handshake_v3::OwnerSnapshot> {
                self.inner.get_own_state_v3(request).await
            }
            async fn get_manifest_v3(
                &self,
                request: GetManifestV3Request,
            ) -> protocol::Result<GetManifestV3Response> {
                self.inner.get_manifest_v3(request).await
            }
            async fn send_initial_v3(
                &self,
                request: SendInitialV3Request,
            ) -> protocol::Result<SendInitialV3Response> {
                self.inner.send_initial_v3(request).await
            }
            async fn list_initial_messages_v3(
                &self,
                request: ListInitialMessagesV3Request,
            ) -> protocol::Result<ListInitialMessagesV3Response> {
                self.inner.list_initial_messages_v3(request).await
            }
            async fn ack_initial_messages_v3(
                &self,
                request: AckInitialMessagesV3Request,
            ) -> protocol::Result<AckInitialMessagesV3Response> {
                self.inner.ack_initial_messages_v3(request).await
            }
        }

        let env = TestEnv::new();
        let claim_calls = Arc::new(AtomicUsize::new(0));
        let counting = CountingClaimHandshake {
            inner: env.handshake.clone(),
            claim_calls: Arc::clone(&claim_calls),
        };
        let bob = env.published_client(bob_root(), 2).await;
        let carol = env.published_client(carol_root(), 2).await;
        let mut alice =
            Client::from_root_key(counting, alice_root(), env.clock.server_clock()).unwrap();
        alice.clock().observe(env.clock.now());
        alice.publish_v3(AUDIENCE, 2).await.unwrap();

        // Pin Carol, then pad peer_pins to MAX_PEER_PINS with synthetic peer root keys.
        alice
            .upsert_peer_pin(PeerCertPin::from_root_pk(carol.root_pk()))
            .unwrap();
        for idx in 1..session::MAX_PEER_PINS {
            let mut raw = [0u8; pq_identity::ROOT_PUBLIC_KEY_LENGTH];
            raw[..8].copy_from_slice(&(idx as u64).to_le_bytes());
            raw[8] = 0x5A;
            let pk = pq_identity::RootPublicKey::from_bytes(raw);
            alice
                .upsert_peer_pin(PeerCertPin::from_root_pk(pk))
                .unwrap();
        }
        assert_eq!(alice.state().peer_pins().len(), session::MAX_PEER_PINS);

        // Unpinned Bob MUST fail locally with LimitExceeded and ZERO ClaimBundleV3 RPCs!
        let err = alice
            .prepare_initiate_v3(AUDIENCE, &bob.root_pk(), b"blocked", env.mailbox.clone())
            .await
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::LimitExceeded);
        assert_eq!(claim_calls.load(AtomicOrd::SeqCst), 0);

        // Already-pinned Carol MUST succeed with 1 ClaimBundleV3 RPC!
        let prepared = alice
            .prepare_initiate_v3(AUDIENCE, &carol.root_pk(), b"allowed", env.mailbox.clone())
            .await
            .unwrap();
        assert_eq!(claim_calls.load(AtomicOrd::SeqCst), 1);
        assert!(prepared.session.active_inbound_token_hash().is_some());

        // Diff-review #9: with 1 remaining pin slot, two unknown-peer split tickets can both be
        // claimed concurrently; the first `finish_prepare_initiate_v3` installs the final pin, and
        // the second fails closed with `LimitExceeded` before expensive handshake crypto.
        let env_split = TestEnv::new();
        let bob_s = env_split.published_client(bob_root(), 2).await;
        let carol_s = env_split.published_client(carol_root(), 2).await;
        let mut alice_s = env_split.published_client(alice_root(), 2).await;
        for idx in 1..session::MAX_PEER_PINS {
            let mut raw = [0u8; pq_identity::ROOT_PUBLIC_KEY_LENGTH];
            raw[..8].copy_from_slice(&(idx as u64).to_le_bytes());
            raw[8] = 0x7B;
            alice_s
                .upsert_peer_pin(PeerCertPin::from_root_pk(
                    pq_identity::RootPublicKey::from_bytes(raw),
                ))
                .unwrap();
        }
        assert_eq!(
            alice_s.state().peer_pins().len(),
            session::MAX_PEER_PINS - 1
        );
        let t_bob = alice_s.claim_ticket(AUDIENCE, &bob_s.root_pk()).unwrap();
        let t_carol = alice_s.claim_ticket(AUDIENCE, &carol_s.root_pk()).unwrap();
        let c_bob = session::claim_peer_bundle_v3(&env_split.handshake, t_bob, alice_s.clock())
            .await
            .unwrap();
        let c_carol = session::claim_peer_bundle_v3(&env_split.handshake, t_carol, alice_s.clock())
            .await
            .unwrap();
        let _ = alice_s
            .finish_prepare_initiate_v3(c_bob, b"fits-last-slot", env_split.mailbox.clone())
            .unwrap();
        assert_eq!(alice_s.state().peer_pins().len(), session::MAX_PEER_PINS);
        assert_eq!(
            alice_s
                .finish_prepare_initiate_v3(c_carol, b"over-cap", env_split.mailbox.clone())
                .unwrap_err()
                .kind(),
            ErrorKind::LimitExceeded
        );
    }

    // -----------------------------------------------------------------------------------------
    // 6. Round 8c #10 & #12:
    //    - `SessionState::validate` rejects duplicate `inbound_token_hash` across `active` and
    //      `others` in both prost and serde deserialization.
    //    - `Session::decrypt_envelope` preserves specific non-`Undecryptable` errors (such as
    //      `TooManySkipped` with `source()`) from archived sessions.
    {
        let env = TestEnv::new();
        let mut alice = env.published_client(alice_root(), 4).await;
        let mut bob = env.published_client(bob_root(), 4).await;

        let mut alice_s1 = alice
            .initiate_v3(AUDIENCE, &bob.root_pk(), b"sess-1", env.mailbox.clone())
            .await
            .unwrap();
        let listed1 = bob.list_initial_messages_v3(AUDIENCE, 0, 0).await.unwrap();
        let mut batch1 = bob
            .accept_listed_v3(AUDIENCE, &listed1, env.mailbox.clone())
            .await;
        bob.ack_initial_messages_v3(AUDIENCE, batch1.ack_ids)
            .await
            .unwrap();
        let mut bob_sess = batch1.accepted.remove(0).session;

        // Replace twice so `bob_sess` has 1 active session + 2 archived earlier sessions.
        let mut alice_s2 = alice
            .initiate_v3(AUDIENCE, &bob.root_pk(), b"sess-2", env.mailbox.clone())
            .await
            .unwrap();
        let listed2 = bob.list_initial_messages_v3(AUDIENCE, 0, 0).await.unwrap();
        let mut batch2 = bob
            .accept_listed_v3(AUDIENCE, &listed2, env.mailbox.clone())
            .await;
        bob.ack_initial_messages_v3(AUDIENCE, batch2.ack_ids)
            .await
            .unwrap();
        bob_sess
            .accept_replacement(batch2.accepted.remove(0).session)
            .unwrap();

        let _alice_s3 = alice
            .initiate_v3(AUDIENCE, &bob.root_pk(), b"sess-3", env.mailbox.clone())
            .await
            .unwrap();
        let listed3 = bob.list_initial_messages_v3(AUDIENCE, 0, 0).await.unwrap();
        let mut batch3 = bob
            .accept_listed_v3(AUDIENCE, &listed3, env.mailbox.clone())
            .await;
        bob.ack_initial_messages_v3(AUDIENCE, batch3.ack_ids)
            .await
            .unwrap();
        bob_sess
            .accept_replacement(batch3.accepted.remove(0).session)
            .unwrap();

        // Round 8c #10: prost duplicate active/other and other/other inbound_token_hash rejected.
        #[cfg(feature = "prost")]
        {
            let valid_proto = session::proto::SessionState::from(bob_sess.state());
            assert_eq!(valid_proto.others.len(), 2);
            let mut dup_active_proto = valid_proto.clone();
            dup_active_proto.others[0].inbound_token_hash =
                dup_active_proto.inbound_token_hash.clone();
            assert_eq!(
                session::SessionState::try_from(&dup_active_proto)
                    .unwrap_err()
                    .kind(),
                ErrorKind::MalformedState
            );
            let mut dup_others_proto = valid_proto.clone();
            dup_others_proto.others[1].inbound_token_hash =
                dup_others_proto.others[0].inbound_token_hash.clone();
            assert_eq!(
                session::SessionState::try_from(&dup_others_proto)
                    .unwrap_err()
                    .kind(),
                ErrorKind::MalformedState
            );
        }

        // Round 8c #10: serde duplicate active/other and other/other inbound_token_hash rejected.
        #[cfg(feature = "serde")]
        {
            let valid_json = serde_json::to_value(bob_sess.state()).unwrap();
            let mut dup_active_json = valid_json.clone();
            dup_active_json["others"][0]["inbound_token_hash"] =
                dup_active_json["active"]["inbound_token_hash"].clone();
            assert!(serde_json::from_value::<session::SessionState>(dup_active_json).is_err());
            let mut dup_others_json = valid_json;
            dup_others_json["others"][1]["inbound_token_hash"] =
                dup_others_json["others"][0]["inbound_token_hash"].clone();
            assert!(serde_json::from_value::<session::SessionState>(dup_others_json).is_err());
        }

        // Round 8c #12: Archived-only session skipping > MAX_SKIP returns `InvalidMessage` with
        // `party::error::ErrorKind::TooManySkipped` in its `source()` chain (not `Undecryptable`).
        let mut last_sealed = alice_s1.encrypt(b"msg-0").unwrap();
        for _ in 0..=party::MAX_SKIP {
            last_sealed = alice_s1.encrypt(b"skip").unwrap();
        }
        let err = bob_sess.decrypt_envelope(&last_sealed.message).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidMessage);
        let party_err = err
            .source()
            .and_then(|s| s.downcast_ref::<party::error::Error>())
            .expect("expected party::error::Error source");
        assert_eq!(party_err.kind(), party::error::ErrorKind::TooManySkipped);

        // Sanity check: archived session s2 still decrypts normally.
        let s2_msg = alice_s2.encrypt(b"still-valid-earlier").unwrap();
        let dec = bob_sess.decrypt_envelope(&s2_msg.message).unwrap();
        assert!(dec.earlier);
        assert_eq!(dec.content, b"still-valid-earlier");
    }

    // -----------------------------------------------------------------------------------------
    // 7. Round 8c #11: `list_initial_messages_v3` / `list_initial_messages_page_v3` reject
    //    non-monotonic/duplicate/below-cursor IDs, and `accept_listed_v3` never acknowledges
    //    an ID with a transient error and deduplicates `ack_ids`.
    {
        #[derive(Clone)]
        struct BadListHandshake {
            inner: common::TestHandshake,
            scripted_list: Arc<Mutex<Option<ListInitialMessagesV3Response>>>,
            fail_manifest: Arc<AtomicBool>,
        }
        impl LocalHandshakeV3 for BadListHandshake {
            async fn get_server_info_v3(
                &self,
                request: GetServerInfoV3Request,
            ) -> protocol::Result<GetServerInfoV3Response> {
                self.inner.get_server_info_v3(request).await
            }
            async fn publish_v3(
                &self,
                request: PublishV3Request,
            ) -> protocol::Result<PublishV3Response> {
                self.inner.publish_v3(request).await
            }
            async fn refill_prekeys_v3(
                &self,
                request: RefillPrekeysV3Request,
            ) -> protocol::Result<RefillPrekeysV3Response> {
                self.inner.refill_prekeys_v3(request).await
            }
            async fn claim_bundle_v3(
                &self,
                request: ClaimBundleV3Request,
            ) -> protocol::Result<ClaimBundleV3Response> {
                self.inner.claim_bundle_v3(request).await
            }
            async fn get_own_state_v3(
                &self,
                request: protocol::handshake_v3::GetOwnStateV3Request,
            ) -> protocol::Result<protocol::handshake_v3::OwnerSnapshot> {
                self.inner.get_own_state_v3(request).await
            }
            async fn get_manifest_v3(
                &self,
                request: GetManifestV3Request,
            ) -> protocol::Result<GetManifestV3Response> {
                if self.fail_manifest.load(AtomicOrd::SeqCst) {
                    return Err(protocol::Error::from(protocol::ErrorKind::Server));
                }
                self.inner.get_manifest_v3(request).await
            }
            async fn send_initial_v3(
                &self,
                request: SendInitialV3Request,
            ) -> protocol::Result<SendInitialV3Response> {
                self.inner.send_initial_v3(request).await
            }
            async fn list_initial_messages_v3(
                &self,
                request: ListInitialMessagesV3Request,
            ) -> protocol::Result<ListInitialMessagesV3Response> {
                if let Some(resp) = self.scripted_list.lock().unwrap().clone() {
                    return Ok(resp);
                }
                self.inner.list_initial_messages_v3(request).await
            }
            async fn ack_initial_messages_v3(
                &self,
                request: AckInitialMessagesV3Request,
            ) -> protocol::Result<AckInitialMessagesV3Response> {
                self.inner.ack_initial_messages_v3(request).await
            }
        }

        let env = TestEnv::new();
        let scripted_list = Arc::new(Mutex::new(None));
        let fail_manifest = Arc::new(AtomicBool::new(false));
        let hs = BadListHandshake {
            inner: env.handshake.clone(),
            scripted_list: Arc::clone(&scripted_list),
            fail_manifest: Arc::clone(&fail_manifest),
        };
        let mut alice = env.published_client(alice_root(), 2).await;
        let mut bob = Client::from_root_key(hs, bob_root(), env.clock.server_clock()).unwrap();
        bob.clock().observe(env.clock.now());
        bob.publish_v3(AUDIENCE, 2).await.unwrap();

        let _a = alice
            .initiate_v3(AUDIENCE, &bob.root_pk(), b"valid-msg", env.mailbox.clone())
            .await
            .unwrap();
        let real_listed = bob.list_initial_messages_v3(AUDIENCE, 0, 0).await.unwrap();
        assert_eq!(real_listed.messages.len(), 1);
        let template = real_listed.messages[0].clone();

        // Duplicate, descending, and below-cursor IDs are rejected by BOTH list methods.
        for (after_id, ids) in [
            (0u64, vec![5, 5]),
            (0, vec![5, 4]),
            (3, vec![3]),
            (0, vec![0]),
        ] {
            let msgs = ids
                .into_iter()
                .map(|id| {
                    let mut m = template.clone();
                    m.id = id;
                    m
                })
                .collect();
            *scripted_list.lock().unwrap() = Some(ListInitialMessagesV3Response {
                messages: msgs,
                has_more: false,
                required_bytes: 0,
            });
            assert_eq!(
                bob.list_initial_messages_v3(AUDIENCE, after_id, 0)
                    .await
                    .unwrap_err()
                    .kind(),
                ErrorKind::InvalidResponse
            );
            assert_eq!(
                bob.list_initial_messages_page_v3(AUDIENCE, after_id, 0)
                    .await
                    .unwrap_err()
                    .kind(),
                ErrorKind::InvalidResponse
            );
        }
        *scripted_list.lock().unwrap() = None;

        // Manually constructed ListedInitialMessages with duplicate malformed/valid ID (42)
        // where valid fails transiently: ID 42 MUST NOT appear in `ack_ids`, and duplicate
        // malformed IDs (7, 7) MUST be deduplicated to a single 7.
        let mut dup_valid = template;
        dup_valid.id = 42;
        let manual = session::ListedInitialMessages {
            messages: vec![dup_valid],
            malformed_ids: vec![7, 42, 7],
            next_after_id: Some(42),
            has_more: false,
        };
        fail_manifest.store(true, AtomicOrd::SeqCst);
        let batch = bob
            .accept_listed_v3(AUDIENCE, &manual, env.mailbox.clone())
            .await;
        assert_eq!(batch.transient_errors.len(), 1);
        assert_eq!(batch.transient_errors[0].0, 42);
        assert_eq!(batch.ack_ids, vec![7]);
    }
}

#[cfg(feature = "prost")]
#[tokio::test]
async fn round8c2_diff_review_recovery_replay_and_clock_invariants() {
    use bytes::Bytes;
    use std::sync::{
        Arc, Mutex,
        atomic::{AtomicU64, AtomicUsize, Ordering as AtomicOrd},
    };

    // -----------------------------------------------------------------------------------------
    // 1. Diff-review #5 (extending Round 8c #4): BOTH a zero local clock AND a positive backward
    //    clock jump making the newly committed cert appear `CertNotYetValid` preserve
    //    `pending_post_rotation_refill` and return `ClockSkew`; restoring valid time completes
    //    the refill with the original rotation `cert_seq`.
    {
        let env = TestEnv::new();
        let mut writer = env.published_client(dave_root(), 2).await;
        let saved = session::proto::ClientState::from(writer.state());
        writer
            .rotate_cert_with_root(AUDIENCE, dave_root(), false)
            .await
            .unwrap();

        let local_now = Arc::new(AtomicU64::new(env.clock.now()));
        let local_now_ref = Arc::clone(&local_now);
        let switchable_clock =
            session::ServerClock::with_local_clock(move || local_now_ref.load(AtomicOrd::SeqCst));
        switchable_clock.observe(env.clock.now());

        let fault_hs = FaultHandshake::new(env.handshake.clone());
        fault_hs.fail_refill_once.store(true, AtomicOrd::SeqCst);
        let mut lagged = Client::restore(fault_hs, session::ClientState::try_from(&saved).unwrap())
            .with_clock(switchable_clock);

        let err = lagged
            .rotate_cert_with_root(AUDIENCE, dave_root(), false)
            .await
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::Server);
        assert_eq!(lagged.active_cert_seq(), 3);
        assert!(lagged.has_pending_post_rotation_refill());

        // 1a. Zero timestamp -> ClockSkew, marker preserved.
        local_now.store(0, AtomicOrd::SeqCst);
        assert_eq!(
            lagged
                .rotate_cert_with_root(AUDIENCE, dave_root(), false)
                .await
                .unwrap_err()
                .kind(),
            ErrorKind::ClockSkew
        );
        assert!(lagged.has_pending_post_rotation_refill());
        assert_eq!(lagged.active_cert_seq(), 3);

        // 1b. Positive backward clock jump beyond MAX_CLOCK_SKEW (within 24h trusted drift so
        //     `trusted_timestamp()` succeeds and `check_freshness_live` returns `CertNotYetValid`)
        //     -> ClockSkew, marker preserved!
        let jumped_back = env.clock.now() - (MAX_CLOCK_SKEW + 2 * MINUTE_MS);
        local_now.store(jumped_back, AtomicOrd::SeqCst);
        lagged.clock().observe(jumped_back);
        assert_eq!(
            lagged
                .rotate_cert_with_root(AUDIENCE, dave_root(), false)
                .await
                .unwrap_err()
                .kind(),
            ErrorKind::ClockSkew
        );
        assert!(lagged.has_pending_post_rotation_refill());
        assert_eq!(lagged.active_cert_seq(), 3);

        // Restore valid clock -> completes post-rotation refill with original cert_seq 3!
        local_now.store(env.clock.now(), AtomicOrd::SeqCst);
        lagged.clock().observe(env.clock.now());
        let receipt = lagged
            .rotate_cert_with_root(AUDIENCE, dave_root(), false)
            .await
            .unwrap();
        assert_eq!(receipt.cert_seq, 3);
        assert_eq!(lagged.active_cert_seq(), 3);
        assert!(!lagged.has_pending_post_rotation_refill());
        assert_eq!(lagged.current_opk_count(), pq_identity::MAX_OPK_BATCH_SIZE);
    }

    // -----------------------------------------------------------------------------------------
    // 2. Diff-review #2: Displacing a pending 1-leaf refill during recovery staging MUST keep
    //    that displaced OPK batch protected from exhaustion across the split receive path until
    //    the recovery publish commits or is cancelled, so `cancel_pending_cert_before_send`
    //    always restores a valid, restorable `ClientState`.
    {
        let env = TestEnv::new();
        let mut alice = env.published_client(alice_root(), 2).await;
        let mut writer = env.published_client(bob_root(), 0).await;
        let saved_lagged = session::proto::ClientState::from(writer.state());
        let mut bob = Client::restore(
            env.handshake.clone(),
            session::ClientState::try_from(&saved_lagged).unwrap(),
        )
        .with_clock(env.clock.server_clock());

        // Stage 1-leaf refill on `bob`, deliver to relay (lost receipt), let Alice claim it.
        let prepared_refill = bob.prepare_refill_v3(AUDIENCE, 1).unwrap();
        let _lost_refill = env
            .handshake
            .refill_prekeys_v3(prepared_refill.request.clone())
            .await
            .unwrap();
        let _alice_sess = alice
            .initiate_v3(
                AUDIENCE,
                &bob.root_pk(),
                b"displaced-1leaf",
                env.mailbox.clone(),
            )
            .await
            .unwrap();
        let listed = bob.list_initial_messages_v3(AUDIENCE, 0, 0).await.unwrap();
        assert_eq!(listed.messages.len(), 1);

        // Run split receive Steps 1 & 2 before recovery staging.
        let ProvisionalInitialOutcome::Provisional(prov) = bob
            .begin_accept_initial_v3(AUDIENCE, &listed.messages[0])
            .unwrap()
        else {
            panic!("expected Provisional");
        };
        let verified = session::fetch_and_verify_sender_cert_v3(
            &env.handshake,
            *prov,
            bob.peer_pin(&alice.account_id()),
            bob.clock(),
        )
        .await
        .unwrap();

        // Another device (`writer`) rotates ahead to cert_seq 2; `bob` reconciles public manifest
        // and stages an empty recovery install displacing the pending 1-leaf refill!
        writer
            .rotate_cert_with_root(AUDIENCE, bob_root(), false)
            .await
            .unwrap();
        let pub_manifest = env
            .handshake
            .get_manifest_v3(GetManifestV3Request {
                account_id: Bytes::copy_from_slice(bob.account_id().as_bytes()),
                known_cert_seq: 0,
                requested_cert_seq: 0,
            })
            .await
            .unwrap();
        let _ = bob
            .reconcile_with_manifest_v3(&pub_manifest, AUDIENCE)
            .unwrap();
        let cand3 = bob
            .prepare_cert_rotation(Some(2))
            .unwrap()
            .sign_with_root(bob_root())
            .unwrap();
        let staged_recovery = bob
            .stage_pending_cert_with_new_generation(AUDIENCE, cand3, 0, false)
            .unwrap();

        // While recovery is uncommitted, committing the verified initial against the displaced
        // 1-leaf batch MUST return transient `StaleVersion` instead of exhausting the batch!
        assert_eq!(
            bob.commit_accept_initial_v3(verified, env.mailbox.clone())
                .unwrap_err()
                .kind(),
            ErrorKind::StaleVersion
        );

        // Simulate failed durable save -> cancel recovery -> displaced refill restored intact!
        bob.cancel_pending_cert_before_send(staged_recovery);
        assert!(bob.pending_mutation().is_some());
        let proto_after = session::proto::ClientState::from(bob.state());
        let _ = session::ClientState::try_from(&proto_after).unwrap();
        #[cfg(feature = "serde")]
        {
            let json_after = serde_json::to_vec(bob.state()).unwrap();
            let _ = serde_json::from_slice::<session::ClientState>(&json_after).unwrap();
        }
    }

    // -----------------------------------------------------------------------------------------
    // 3. Diff-review #3: Near-full SPK-only replay cache (`4095 / 4096`) in `accept_listed_v3`
    //    must reject the 2nd SPK-only greeting BEFORE `GetManifestV3` without reserving a peer
    //    pin slot or carried digest, so a subsequent OPK greeting from a new peer succeeds at
    //    `MAX_PEER_PINS - 2` and a duplicate of the failed SPK-only greeting is NOT `Replayed`.
    {
        #[derive(Clone)]
        struct CountingManifestHandshake {
            inner: common::TestHandshake,
            manifest_calls: Arc<AtomicUsize>,
        }
        impl LocalHandshakeV3 for CountingManifestHandshake {
            async fn get_server_info_v3(
                &self,
                request: GetServerInfoV3Request,
            ) -> protocol::Result<GetServerInfoV3Response> {
                self.inner.get_server_info_v3(request).await
            }
            async fn publish_v3(
                &self,
                request: PublishV3Request,
            ) -> protocol::Result<PublishV3Response> {
                self.inner.publish_v3(request).await
            }
            async fn refill_prekeys_v3(
                &self,
                request: RefillPrekeysV3Request,
            ) -> protocol::Result<RefillPrekeysV3Response> {
                self.inner.refill_prekeys_v3(request).await
            }
            async fn claim_bundle_v3(
                &self,
                request: ClaimBundleV3Request,
            ) -> protocol::Result<ClaimBundleV3Response> {
                self.inner.claim_bundle_v3(request).await
            }
            async fn get_own_state_v3(
                &self,
                request: protocol::handshake_v3::GetOwnStateV3Request,
            ) -> protocol::Result<protocol::handshake_v3::OwnerSnapshot> {
                self.inner.get_own_state_v3(request).await
            }
            async fn get_manifest_v3(
                &self,
                request: GetManifestV3Request,
            ) -> protocol::Result<GetManifestV3Response> {
                self.manifest_calls.fetch_add(1, AtomicOrd::SeqCst);
                self.inner.get_manifest_v3(request).await
            }
            async fn send_initial_v3(
                &self,
                request: SendInitialV3Request,
            ) -> protocol::Result<SendInitialV3Response> {
                self.inner.send_initial_v3(request).await
            }
            async fn list_initial_messages_v3(
                &self,
                request: ListInitialMessagesV3Request,
            ) -> protocol::Result<ListInitialMessagesV3Response> {
                self.inner.list_initial_messages_v3(request).await
            }
            async fn ack_initial_messages_v3(
                &self,
                request: AckInitialMessagesV3Request,
            ) -> protocol::Result<AckInitialMessagesV3Response> {
                self.inner.ack_initial_messages_v3(request).await
            }
        }

        let env = TestEnv::new();
        let mut alice = env.published_client(alice_root(), 2).await;
        let mut carol = env.published_client(carol_root(), 2).await;
        let mut dave = env.published_client(dave_root(), 2).await;
        let mut bob = env.published_client(bob_root(), 0).await;

        // Alice and Carol send SPK-only initials (Bob has 0 OPKs).
        let _a = alice
            .initiate_v3(AUDIENCE, &bob.root_pk(), b"spk-alice", env.mailbox.clone())
            .await
            .unwrap();
        let _c = carol
            .initiate_v3(AUDIENCE, &bob.root_pk(), b"spk-carol", env.mailbox.clone())
            .await
            .unwrap();

        // Bob refills 1 OPK; Dave sends an OPK initial.
        bob.refill_prekeys_v3(AUDIENCE, 1).await.unwrap();
        let _d = dave
            .initiate_v3(AUDIENCE, &bob.root_pk(), b"opk-dave", env.mailbox.clone())
            .await
            .unwrap();

        let real_listed = bob.list_initial_messages_v3(AUDIENCE, 0, 0).await.unwrap();
        assert_eq!(real_listed.messages.len(), 3);

        // Append a second copy of Carol's SPK-only greeting at the end of the same page.
        let mut carol_dup = real_listed.messages[1].clone();
        carol_dup.id = real_listed.messages[2].id + 1;
        let mut page_msgs = real_listed.messages.clone();
        page_msgs.push(carol_dup.clone());
        let page = session::ListedInitialMessages {
            messages: page_msgs,
            malformed_ids: Vec::new(),
            next_after_id: Some(carol_dup.id),
            has_more: false,
        };

        // Pre-fill Bob's generation 1 `spk_only_replay_digests` to `MAX_CONFIRMED_PER_GENERATION - 1`
        // (4095) and pad `peer_pins` to `MAX_PEER_PINS - 2` (2 slots left: Alice + Dave).
        let mut proto_bob = session::proto::ClientState::from(bob.state());
        let replay_list =
            &mut proto_bob.prekeys.as_mut().unwrap().generations[0].spk_only_replay_digests;
        for i in 0..(x3dh::MAX_CONFIRMED_PER_GENERATION - 1) {
            let mut d = [0u8; 64];
            d[..8].copy_from_slice(&(i as u64).to_le_bytes());
            d[8] = 0xE1;
            replay_list.push(d.to_vec());
        }
        let manifest_calls = Arc::new(AtomicUsize::new(0));
        let counting_hs = CountingManifestHandshake {
            inner: env.handshake.clone(),
            manifest_calls: Arc::clone(&manifest_calls),
        };
        let mut bob_near_full = Client::restore(
            counting_hs,
            session::ClientState::try_from(&proto_bob).unwrap(),
        )
        .with_clock(env.clock.server_clock());
        for idx in 0..(session::MAX_PEER_PINS - 2) {
            let mut raw = [0u8; pq_identity::ROOT_PUBLIC_KEY_LENGTH];
            raw[..8].copy_from_slice(&(idx as u64).to_le_bytes());
            raw[8] = 0xC3;
            bob_near_full
                .upsert_peer_pin(PeerCertPin::from_root_pk(
                    pq_identity::RootPublicKey::from_bytes(raw),
                ))
                .unwrap();
        }
        assert_eq!(
            bob_near_full.state().peer_pins().len(),
            session::MAX_PEER_PINS - 2
        );

        let batch = bob_near_full
            .accept_listed_v3(AUDIENCE, &page, env.mailbox.clone())
            .await;
        // Alice (SPK-only, fills 4096th replay slot) and Dave (OPK) BOTH commit;
        // Carol + Carol's duplicate are rejected BEFORE `GetManifestV3` (only 2 manifest RPCs!)
        // and Carol's duplicate is rejected (NOT misclassified as `Replayed`).
        assert_eq!(manifest_calls.load(AtomicOrd::SeqCst), 2);
        assert_eq!(batch.accepted.len(), 2);
        assert_eq!(batch.accepted[0].first_message, b"spk-alice");
        assert_eq!(batch.accepted[1].first_message, b"opk-dave");
        assert!(batch.replayed_ids.is_empty());
        assert!(batch.transient_errors.is_empty());
        assert_eq!(batch.rejected.len(), 2);
        assert_eq!(batch.rejected[0].0, real_listed.messages[1].id);
        assert_eq!(batch.rejected[1].0, carol_dup.id);
        assert_eq!(
            bob_near_full.state().peer_pins().len(),
            session::MAX_PEER_PINS
        );
    }

    // -----------------------------------------------------------------------------------------
    // 4. Diff-review #6: Matching receipt `operation_id` with contradictory `revoked_before_seq`
    //    between `OwnerSnapshot` and `MutationReceipt` is rejected with `InvalidResponse`
    //    leaving `ClientState` completely unchanged.
    {
        #[derive(Clone)]
        struct BadFloorSnapshotHandshake {
            inner: common::TestHandshake,
            corrupt_floor: Arc<Mutex<bool>>,
        }
        impl LocalHandshakeV3 for BadFloorSnapshotHandshake {
            async fn get_server_info_v3(
                &self,
                request: GetServerInfoV3Request,
            ) -> protocol::Result<GetServerInfoV3Response> {
                self.inner.get_server_info_v3(request).await
            }
            async fn publish_v3(
                &self,
                request: PublishV3Request,
            ) -> protocol::Result<PublishV3Response> {
                self.inner.publish_v3(request).await
            }
            async fn refill_prekeys_v3(
                &self,
                request: RefillPrekeysV3Request,
            ) -> protocol::Result<RefillPrekeysV3Response> {
                self.inner.refill_prekeys_v3(request).await
            }
            async fn claim_bundle_v3(
                &self,
                request: ClaimBundleV3Request,
            ) -> protocol::Result<ClaimBundleV3Response> {
                self.inner.claim_bundle_v3(request).await
            }
            async fn get_own_state_v3(
                &self,
                request: protocol::handshake_v3::GetOwnStateV3Request,
            ) -> protocol::Result<protocol::handshake_v3::OwnerSnapshot> {
                let mut snap = self.inner.get_own_state_v3(request).await?;
                if *self.corrupt_floor.lock().unwrap() {
                    // Snapshot claims `revoked_before_seq = 0` while matching compromise receipt
                    // carries `revoked_before_seq = 2` for the same `cert_seq = 2`.
                    snap.revoked_before_seq = 0;
                }
                Ok(snap)
            }
            async fn get_manifest_v3(
                &self,
                request: GetManifestV3Request,
            ) -> protocol::Result<GetManifestV3Response> {
                self.inner.get_manifest_v3(request).await
            }
            async fn send_initial_v3(
                &self,
                request: SendInitialV3Request,
            ) -> protocol::Result<SendInitialV3Response> {
                self.inner.send_initial_v3(request).await
            }
            async fn list_initial_messages_v3(
                &self,
                request: ListInitialMessagesV3Request,
            ) -> protocol::Result<ListInitialMessagesV3Response> {
                self.inner.list_initial_messages_v3(request).await
            }
            async fn ack_initial_messages_v3(
                &self,
                request: AckInitialMessagesV3Request,
            ) -> protocol::Result<AckInitialMessagesV3Response> {
                self.inner.ack_initial_messages_v3(request).await
            }
        }

        let env = TestEnv::new();
        let corrupt_floor = Arc::new(Mutex::new(false));
        let hs = BadFloorSnapshotHandshake {
            inner: env.handshake.clone(),
            corrupt_floor: Arc::clone(&corrupt_floor),
        };
        let mut bob = Client::from_root_key(hs, bob_root(), env.clock.server_clock()).unwrap();
        bob.clock().observe(env.clock.now());
        bob.publish_v3(AUDIENCE, 2).await.unwrap();

        // Stage a compromise rotation to cert_seq = 2 (`revoked_before_seq = 2`), deliver to relay
        // dropping the receipt, then tamper `OwnerSnapshot.revoked_before_seq` to 0!
        let cand2 = bob
            .prepare_cert_rotation(None)
            .unwrap()
            .sign_with_root(bob_root())
            .unwrap();
        let staged2 = bob.stage_pending_cert(AUDIENCE, cand2, true).unwrap();
        let _lost = env
            .handshake
            .publish_v3(staged2.request.clone())
            .await
            .unwrap();

        *corrupt_floor.lock().unwrap() = true;
        let before_proto = session::proto::ClientState::from(bob.state());
        assert_eq!(
            bob.reconcile_with_server(AUDIENCE)
                .await
                .unwrap_err()
                .kind(),
            ErrorKind::InvalidResponse
        );
        assert_eq!(bob.active_cert_seq(), 1);
        assert!(bob.pending_mutation().is_some());
        assert_eq!(session::proto::ClientState::from(bob.state()), before_proto);
    }
}
