//! Comprehensive Pure-PQC v3 handshake, RFC 9162 Merkle OPK batch, provisional responder safety,
//! SPK-only replay cache bounds, DelegationCert rotation re-signing, and `serde`/`prost` tests.

#[cfg(feature = "serde")]
use pq_identity::OpkMerkleProof;
use pq_identity::{
    DEFAULT_CERT_TTL_MS, DelegationCert, IkKemSecretKey, MAX_OPK_BATCH_SIZE, MAX_SAFE_INTEGER,
    OpSecretKey, OpkMerkleTree, RootSecretKey, opk_id,
};
#[cfg(feature = "serde")]
use x3dh::HANDSHAKE_VERSION;
#[cfg(feature = "serde")]
use x3dh::InitialMessage;
use x3dh::{
    CHALLENGE_ENCODED_LENGTH, CONFIRM_ENCODED_LENGTH, ClaimedOpk, ErrorKind, HandshakeChallenge,
    HandshakeConfirm, INITIAL_INNER_HEADER_LENGTH, InitialInnerPayload, KEPT_GENERATIONS,
    LocalPrekeys, MAX_AUDIENCE_LENGTH, MAX_OPK_BATCHES_PER_GENERATION, MAX_STORED_GENERATIONS,
    MAX_USER_PAYLOAD_LEN, PublishedOpkBatch, RawPrekeyBundle,
};

struct PeerIdentity {
    root_sk: RootSecretKey,
    op_sk: OpSecretKey,
    ik_kem_sk: IkKemSecretKey,
    cert: DelegationCert,
}

impl PeerIdentity {
    fn deterministic(tag: u8) -> Self {
        let root_sk = RootSecretKey::from_seeds(
            &[tag; 32],
            &[tag.wrapping_add(1); 32],
            &[tag.wrapping_add(2); 32],
        );
        let op_sk = OpSecretKey::from_seed(&[tag.wrapping_add(3); 32]);
        let ik_kem_sk = IkKemSecretKey::from_seed(&[tag.wrapping_add(5); 64]);
        let issued_at = 1_760_000_000_000u64;
        let cert = DelegationCert::sign_with_opt_rand(
            &root_sk,
            &op_sk.public_key(),
            &ik_kem_sk.public_key(),
            1,
            issued_at,
            issued_at + DEFAULT_CERT_TTL_MS,
            Some(&[tag.wrapping_add(4); 32]),
        )
        .unwrap();
        Self {
            root_sk,
            op_sk,
            ik_kem_sk,
            cert,
        }
    }

    fn rotate_op_key(&mut self, next_seed_tag: u8) {
        let next_seq = self.cert.cert_seq() + 1;
        let issued_at = self.cert.issued_at() + 50 * 86_400_000;
        let new_op_sk = OpSecretKey::from_seed(&[next_seed_tag; 32]);
        let new_ik_kem_sk = IkKemSecretKey::from_seed(&[next_seed_tag.wrapping_add(2); 64]);
        let new_cert = DelegationCert::sign_with_opt_rand(
            &self.root_sk,
            &new_op_sk.public_key(),
            &new_ik_kem_sk.public_key(),
            next_seq,
            issued_at,
            issued_at + DEFAULT_CERT_TTL_MS,
            Some(&[next_seed_tag.wrapping_add(1); 32]),
        )
        .unwrap();
        self.op_sk = new_op_sk;
        self.ik_kem_sk = new_ik_kem_sk;
        self.cert = new_cert;
    }
}

fn finish_3flight(
    alice: &PeerIdentity,
    init: &x3dh::InitiationOutput,
    provisional: x3dh::ProvisionalAccept,
    inner: InitialInnerPayload,
) -> x3dh::Result<(x3dh::AuthenticatedAgreement, x3dh::AuthenticatedAccept)> {
    let bob_ch = provisional.issue_challenge(inner, &at_enqueue(&alice.cert))?;
    let wire_ch = bob_ch.challenge.encode();
    assert_eq!(wire_ch.len(), CHALLENGE_ENCODED_LENGTH);
    let decoded_ch = HandshakeChallenge::decode(&wire_ch)?;
    let alice_done = init
        .pending
        .complete_challenge(&alice.ik_kem_sk, &decoded_ch)?;
    assert_eq!(*alice_done.agreement.rk_0, *bob_ch.agreement.rk_0);
    assert_eq!(*alice_done.agreement.wt_a_to_b, *bob_ch.agreement.wt_a_to_b);
    assert_eq!(*alice_done.agreement.wt_b_to_a, *bob_ch.agreement.wt_b_to_a);
    assert_eq!(
        alice_done.agreement.associated_data,
        bob_ch.agreement.associated_data
    );
    let wire_cf = alice_done.confirm.encode();
    assert_eq!(wire_cf.len(), CONFIRM_ENCODED_LENGTH);
    let decoded_cf = HandshakeConfirm::decode(&wire_cf)?;
    let accepted = bob_ch.pending.verify_confirm(&decoded_cf)?;
    Ok((bob_ch.agreement, accepted))
}

fn verify_claim(
    bob: &PeerIdentity,
    audience: &str,
    mut raw: RawPrekeyBundle,
) -> x3dh::Result<x3dh::VerifiedBundle> {
    use pq_identity::manifest::{MANIFEST_CONTEXT, ManifestBody, SignedManifest, VerifiedLiveCert};
    let cert = &bob.cert;
    let live = VerifiedLiveCert::verify(
        cert,
        &cert.root_pk(),
        &cert.account_id(),
        None,
        cert.issued_at(),
    )?;
    let body = ManifestBody {
        version: 3,
        audience,
        account_id: cert.account_id(),
        cert_seq: cert.cert_seq(),
        manifest_seq: 1,
        generation: raw.generation,
        issued_at: cert.issued_at(),
        expires_at: cert.expires_at(),
        spk_id: raw.spk.spk_id,
    };
    let sig = bob
        .op_sk
        .try_sign(MANIFEST_CONTEXT, &body.signing_input()?)?;
    let manifest = SignedManifest {
        body,
        signature: sig.as_slice(),
    }
    .verify(&live, audience)?;
    raw.manifest_digest = *manifest.digest();
    raw.verify(&manifest)
}

fn at_enqueue(cert: &DelegationCert) -> x3dh::CertAtEnqueue<'_> {
    x3dh::CertAtEnqueue::verify(
        cert,
        &cert.account_id(),
        None,
        None,
        cert.issued_at(),
        0,
        None,
    )
    .unwrap()
}

fn claim_from_published(batch: &PublishedOpkBatch, leaf_index: u32) -> ClaimedOpk {
    let tree = OpkMerkleTree::from_leaf_hashes(batch.leaf_hashes.clone()).unwrap();
    let leaf = &batch.opks[leaf_index as usize];
    ClaimedOpk {
        batch_id: batch.batch_id,
        opk_id: leaf.opk_id,
        opk_ek: leaf.opk_ek.clone(),
        proof: tree.proof(leaf_index).unwrap(),
        batch_signature: batch.batch_signature.clone(),
    }
}

#[test]
fn end_to_end_handshake_with_n1_n5_n64_merkle_batches_and_spk_only() {
    let alice = PeerIdentity::deterministic(0x10);
    let bob = PeerIdentity::deterministic(0x20);
    let bob_aid = bob.root_sk.account_id();
    let bob_root_pk = bob.root_sk.public_key();
    let manifest_digest = [0xCDu8; 64];
    let audience = "chat.example.com";

    // N = 1 (empty RFC 9162 proof), N = 5 (unbalanced), N = 64 (full depth 6).
    for &batch_size in &[1usize, 5, MAX_OPK_BATCH_SIZE] {
        let mut bob_prekeys = LocalPrekeys::new();
        let published = bob_prekeys
            .generate(&bob_aid, &bob.op_sk, batch_size)
            .expect("generate batch");
        published
            .spk
            .verify(&bob.op_sk.public_key(), &bob_aid)
            .expect("SPK verifies");
        let batch = published.opk_batch.expect("batch minted");
        batch
            .verify(&bob.op_sk.public_key(), &bob_aid)
            .expect("OPK batch verifies");
        assert_eq!(batch.leaf_count as usize, batch_size);

        let indices: Vec<u32> = match batch_size {
            1 => vec![0],
            5 => vec![0, 4],
            64 => vec![0, 37, 63],
            _ => unreachable!(),
        };
        for leaf_index in indices {
            let claimed = claim_from_published(&batch, leaf_index);
            if batch_size == 1 {
                assert!(claimed.proof.siblings.is_empty());
            } else if batch_size == 64 {
                assert_eq!(claimed.proof.siblings.len(), 6);
            }
            let bundle = RawPrekeyBundle {
                root_pk: bob_root_pk,

                generation: published.spk.generation,
                manifest_digest,
                spk: published.spk.clone(),
                opk: Some(claimed),
            };
            let init = verify_claim(&bob, audience, bundle.clone())
                .unwrap()
                .initiate(
                    &alice.cert,
                    &bob_root_pk,
                    audience,
                    b"first message payload",
                )
                .expect("Alice initiate");
            assert!(init.message.uses_opk());

            let provisional = bob_prekeys
                .accept_provisional(&bob_root_pk, audience, &init.message)
                .expect("Bob accept_provisional");
            assert_eq!(*init.agreement.rk_0, *provisional.agreement().rk_0);
            assert_eq!(*init.agreement.ck_a1, *provisional.agreement().ck_a1);
            assert_eq!(*init.agreement.hk_a1, *provisional.agreement().hk_a1);
            assert_eq!(*init.agreement.nhk_b1, *provisional.agreement().nhk_b1);
            assert_eq!(
                *init.agreement.wt_a_to_b,
                *provisional.agreement().wt_a_to_b
            );
            assert_eq!(
                *init.agreement.wt_b_to_a,
                *provisional.agreement().wt_b_to_a
            );
            assert_eq!(
                init.agreement.associated_data,
                provisional.agreement().associated_data
            );
            assert_eq!(
                init.agreement.handshake_id,
                provisional.agreement().handshake_id
            );

            let inner_bytes = init.inner_payload.encode().unwrap();
            let decoded = InitialInnerPayload::decode(&inner_bytes).unwrap();
            let (_auth_agr, accepted) = finish_3flight(&alice, &init, provisional, decoded)
                .expect("3-flight deniable implicit-KEM handshake succeeds");

            // Confirm consumes the OPK and does NOT populate SPK-only replay cache.
            bob_prekeys.confirm(accepted).unwrap();
            assert_eq!(bob_prekeys.spk_only_replay_count(1), Some(0));

            // Replaying the same OPK initial now fails with OneTimePrekeyNotFound.
            assert_eq!(
                bob_prekeys
                    .accept_provisional(&bob_root_pk, audience, &init.message)
                    .unwrap_err()
                    .kind(),
                ErrorKind::OneTimePrekeyNotFound
            );
        }

        // For N = 1, consuming leaf 0 pruned the exhausted batch completely.
        if batch_size == 1 {
            assert_eq!(bob_prekeys.current_opk_count(), 0);
            assert_eq!(bob_prekeys.current_opk_batch_count(), 0);
            #[cfg(feature = "serde")]
            {
                let mut restored: LocalPrekeys =
                    postcard::from_bytes(&postcard::to_allocvec(&bob_prekeys).unwrap()).unwrap();
                assert!(!restored.rollback_generation(&published.spk.spk_id, None));
            }
            #[cfg(any(feature = "prost", feature = "prost-protoc"))]
            {
                let mut restored =
                    LocalPrekeys::try_from(&x3dh::proto::LocalPrekeys::from(&bob_prekeys)).unwrap();
                assert!(!restored.pop_unconfirmed_latest_if_not(&[0; 64]));
            }
        }
    }

    // SPK-only handshake (`opk = None`).
    let mut bob_prekeys = LocalPrekeys::new();
    let published = bob_prekeys.generate(&bob_aid, &bob.op_sk, 0).unwrap();
    assert!(published.opk_batch.is_none());
    let spk_only_bundle = RawPrekeyBundle {
        root_pk: bob_root_pk,

        generation: published.spk.generation,
        manifest_digest,
        spk: published.spk,
        opk: None,
    };
    let init = verify_claim(&bob, audience, spk_only_bundle.clone())
        .unwrap()
        .initiate(&alice.cert, &bob_root_pk, audience, b"")
        .unwrap();
    assert!(!init.message.uses_opk());
    let provisional = bob_prekeys
        .accept_provisional(&bob_root_pk, audience, &init.message)
        .unwrap();
    assert_eq!(*init.agreement.rk_0, *provisional.agreement().rk_0);
    let (_auth_agr, accepted) =
        finish_3flight(&alice, &init, provisional, init.inner_payload.clone()).unwrap();
    bob_prekeys.confirm(accepted).unwrap();
    assert_eq!(bob_prekeys.spk_only_replay_count(1), Some(1));
    assert_eq!(
        bob_prekeys
            .accept_provisional(&bob_root_pk, audience, &init.message)
            .unwrap_err()
            .kind(),
        ErrorKind::Replayed
    );
}

#[test]
fn tampered_merkle_proofs_and_bundle_fields_are_rejected() {
    let alice = PeerIdentity::deterministic(0x11);
    let bob = PeerIdentity::deterministic(0x21);
    let bob_aid = bob.root_sk.account_id();
    let bob_root_pk = bob.root_sk.public_key();

    let mut bob_prekeys = LocalPrekeys::new();
    let published = bob_prekeys.generate(&bob_aid, &bob.op_sk, 5).unwrap();
    let batch = published.opk_batch.unwrap();
    let good_claimed = claim_from_published(&batch, 1);

    let make_bundle = |opk: ClaimedOpk| RawPrekeyBundle {
        root_pk: bob_root_pk,

        generation: published.spk.generation,
        manifest_digest: [0x11; 64],
        spk: published.spk.clone(),
        opk: Some(opk),
    };

    // 1. Tampered sibling hash.
    let mut bad = good_claimed.clone();
    bad.proof.siblings[0][0] ^= 0x01;
    assert_eq!(
        verify_claim(&bob, "relay.example", make_bundle(bad))
            .unwrap_err()
            .kind(),
        ErrorKind::InvalidSignature
    );

    // 2. Truncated proof.
    let mut bad = good_claimed.clone();
    bad.proof.siblings.pop();
    assert_eq!(
        verify_claim(&bob, "relay.example", make_bundle(bad))
            .unwrap_err()
            .kind(),
        ErrorKind::InvalidMerkleProof
    );

    // 3. Extra sibling on N=1 batch.
    let mut bob1 = LocalPrekeys::new();
    let pub1 = bob1.generate(&bob_aid, &bob.op_sk, 1).unwrap();
    let mut bad_n1 = claim_from_published(&pub1.opk_batch.unwrap(), 0);
    bad_n1.proof.siblings.push([0u8; 64]);
    let b1 = RawPrekeyBundle {
        root_pk: bob_root_pk,

        generation: 1,
        manifest_digest: [0x11; 64],
        spk: pub1.spk,
        opk: Some(bad_n1),
    };
    assert_eq!(
        verify_claim(&bob, "relay.example", b1).unwrap_err().kind(),
        ErrorKind::InvalidMerkleProof
    );

    // 4. Declared opk_id mismatch.
    let mut bad = good_claimed.clone();
    bad.opk_id[0] ^= 0xFF;
    assert_eq!(
        verify_claim(&bob, "relay.example", make_bundle(bad))
            .unwrap_err()
            .kind(),
        ErrorKind::InvalidMerkleProof
    );

    // 5. Wrong leaf_index (leaf 4 has depth 1, leaf 1 has depth 3).
    let mut bad = good_claimed.clone();
    bad.proof.leaf_index = 4;
    assert_eq!(
        verify_claim(&bob, "relay.example", make_bundle(bad))
            .unwrap_err()
            .kind(),
        ErrorKind::InvalidMerkleProof
    );

    // 6. Wrong batch_id fails ML-DSA-87 signature.
    let mut bad = good_claimed.clone();
    bad.batch_id += 1;
    assert_eq!(
        verify_claim(&bob, "relay.example", make_bundle(bad))
            .unwrap_err()
            .kind(),
        ErrorKind::InvalidSignature
    );

    // 7. Invalid FIPS 203 modulus in opk_ek.
    let mut bad = good_claimed.clone();
    bad.opk_ek[0] = 0xFF;
    bad.opk_ek[1] = 0xFF;
    bad.opk_id = opk_id(bad.opk_ek.as_slice()).unwrap();
    assert_eq!(
        verify_claim(&bob, "relay.example", make_bundle(bad))
            .unwrap_err()
            .kind(),
        ErrorKind::InvalidPublicKey
    );

    // A valid signature made by a different operational key for Bob's account is insufficient.
    let other_sk = OpSecretKey::from_seed(&[0x93; 32]);
    let other = LocalPrekeys::new()
        .generate(&bob_aid, &other_sk, 0)
        .unwrap();
    let mut foreign = make_bundle(good_claimed.clone());
    foreign.spk = other.spk;
    assert_eq!(
        verify_claim(&bob, "relay.example", foreign)
            .unwrap_err()
            .kind(),
        ErrorKind::InvalidSignature
    );

    let mut alias = good_claimed.clone();
    alias.opk_ek = published.spk.spk_ek.clone();
    assert_eq!(
        verify_claim(&bob, "relay.example", make_bundle(alias))
            .unwrap_err()
            .kind(),
        ErrorKind::InvalidPublicKey
    );

    // 8. Wrong pinned Bob root_pk.
    let wrong = PeerIdentity::deterministic(0x99);
    assert_eq!(
        verify_claim(&wrong, "relay.example", make_bundle(good_claimed.clone()))
            .unwrap_err()
            .kind(),
        ErrorKind::UnexpectedIdentity
    );

    // 9. Wrong expected Bob root_pk fails initiate.
    assert_eq!(
        verify_claim(&bob, "relay.example", make_bundle(good_claimed))
            .unwrap()
            .initiate(
                &alice.cert,
                &wrong.root_sk.public_key(),
                "relay.example",
                b"hi",
            )
            .unwrap_err()
            .kind(),
        ErrorKind::UnexpectedIdentity
    );
}

#[test]
fn provisional_failure_leaves_opk_unconsumed_and_replay_cache_untouched() {
    let alice = PeerIdentity::deterministic(0x30);
    let mallory = PeerIdentity::deterministic(0x35);
    let bob = PeerIdentity::deterministic(0x40);
    let bob_aid = bob.root_sk.account_id();
    let bob_root_pk = bob.root_sk.public_key();
    let audience = "relay.example";

    let mut bob_prekeys = LocalPrekeys::new();
    let published = bob_prekeys.generate(&bob_aid, &bob.op_sk, 2).unwrap();
    let batch = published.opk_batch.unwrap();
    let claimed = claim_from_published(&batch, 0);

    // 1. OPK-based provisional failure: drop without confirm -> OPK stays untouched.
    let bundle_opk = RawPrekeyBundle {
        root_pk: bob_root_pk,

        generation: 1,
        manifest_digest: [0x22; 64],
        spk: published.spk.clone(),
        opk: Some(claimed),
    };
    let init_opk = verify_claim(&bob, audience, bundle_opk.clone())
        .unwrap()
        .initiate(&alice.cert, &bob_root_pk, audience, b"hello")
        .unwrap();

    let provisional = bob_prekeys
        .accept_provisional(&bob_root_pk, audience, &init_opk.message)
        .unwrap();
    // Tampered user_payload diverges TH_auth so Flight-2 confirm_tag_b fails on Alice.
    let mut tampered_inner = init_opk.inner_payload.clone();
    tampered_inner.user_payload[0] ^= 0x01;
    let tampered_ch = provisional
        .issue_challenge(tampered_inner, &at_enqueue(&alice.cert))
        .unwrap();
    assert_eq!(
        init_opk
            .pending
            .complete_challenge(&alice.ik_kem_sk, &tampered_ch.challenge)
            .unwrap_err()
            .kind(),
        ErrorKind::AuthenticationFailed
    );

    let provisional = bob_prekeys
        .accept_provisional(&bob_root_pk, audience, &init_opk.message)
        .unwrap();
    // Wrong sender cert (Mallory) fails Stage-2 issue_challenge immediately.
    assert_eq!(
        provisional
            .issue_challenge(init_opk.inner_payload.clone(), &at_enqueue(&mallory.cert))
            .unwrap_err()
            .kind(),
        ErrorKind::UnexpectedIdentity
    );
    // Drop provisional without confirming: OPK count is STILL 2!
    assert_eq!(bob_prekeys.current_opk_count(), 2);
    assert_eq!(bob_prekeys.spk_only_replay_count(1), Some(0));

    // Stripping OPK to attempt SPK-only downgrade changes TH_pre so Flight-2 confirm_tag_b fails.
    let mut stripped = init_opk.message.clone();
    stripped.opk_id = None;
    stripped.ct_opk = None;
    let stripped_prov = bob_prekeys
        .accept_provisional(&bob_root_pk, audience, &stripped)
        .unwrap();
    assert_ne!(
        stripped_prov.agreement().transcript_hash_pre,
        init_opk.agreement.transcript_hash_pre
    );
    let stripped_ch = stripped_prov
        .issue_challenge(init_opk.inner_payload.clone(), &at_enqueue(&alice.cert))
        .unwrap();
    assert_eq!(
        init_opk
            .pending
            .complete_challenge(&alice.ik_kem_sk, &stripped_ch.challenge)
            .unwrap_err()
            .kind(),
        ErrorKind::AuthenticationFailed
    );
    assert_eq!(bob_prekeys.spk_only_replay_count(1), Some(0));

    // Cross-session inner payload fails Flight-2 confirm_tag_b (bound to TH_pre & handshake_id).
    let other = verify_claim(&bob, audience, bundle_opk)
        .unwrap()
        .initiate(&alice.cert, &bob_root_pk, audience, b"hello")
        .unwrap();
    let p = bob_prekeys
        .accept_provisional(&bob_root_pk, audience, &other.message)
        .unwrap();
    let cross_ch = p
        .issue_challenge(init_opk.inner_payload.clone(), &at_enqueue(&alice.cert))
        .unwrap();
    assert_eq!(
        init_opk
            .pending
            .complete_challenge(&alice.ik_kem_sk, &cross_ch.challenge)
            .unwrap_err()
            .kind(),
        ErrorKind::AuthenticationFailed
    );
    assert_eq!(bob_prekeys.current_opk_count(), 2);

    // Wrong ik_kem_sk (attacker impersonating Alice) fails Flight-2 confirm_tag_b AND cannot
    // forge Flight-3 confirm_tag_a.
    let provisional = bob_prekeys
        .accept_provisional(&bob_root_pk, audience, &init_opk.message)
        .unwrap();
    let bob_ch = provisional
        .issue_challenge(init_opk.inner_payload.clone(), &at_enqueue(&alice.cert))
        .unwrap();
    assert_eq!(
        init_opk
            .pending
            .complete_challenge(&mallory.ik_kem_sk, &bob_ch.challenge)
            .unwrap_err()
            .kind(),
        ErrorKind::AuthenticationFailed
    );
    let forged_confirm = HandshakeConfirm {
        handshake_id: init_opk.agreement.handshake_id,
        confirm_tag_a: [0xAA; 32],
    };
    assert_eq!(
        bob_ch
            .pending
            .verify_confirm(&forged_confirm)
            .unwrap_err()
            .kind(),
        ErrorKind::AuthenticationFailed
    );
    assert_eq!(bob_prekeys.current_opk_count(), 2);

    // Legitimate message now succeeds and commits cleanly.
    let provisional = bob_prekeys
        .accept_provisional(&bob_root_pk, audience, &init_opk.message)
        .unwrap();
    let (_auth, accepted) = finish_3flight(
        &alice,
        &init_opk,
        provisional,
        init_opk.inner_payload.clone(),
    )
    .unwrap();
    bob_prekeys.confirm(accepted).unwrap();
    assert_eq!(bob_prekeys.current_opk_count(), 1);

    // 2. SPK-only provisional failure: drop without confirm -> replay cache stays empty!
    let bundle_spk = RawPrekeyBundle {
        root_pk: bob_root_pk,

        generation: 1,
        manifest_digest: [0x22; 64],
        spk: published.spk,
        opk: None,
    };
    let init_spk = verify_claim(&bob, audience, bundle_spk.clone())
        .unwrap()
        .initiate(&alice.cert, &bob_root_pk, audience, b"spk")
        .unwrap();
    // Wrong audience changes TH_pre and fails Flight-2 confirmation on Alice.
    let bad_aud_prov = bob_prekeys
        .accept_provisional(&bob_root_pk, "other.example", &init_spk.message)
        .unwrap();
    let bad_aud_ch = bad_aud_prov
        .issue_challenge(init_spk.inner_payload.clone(), &at_enqueue(&alice.cert))
        .unwrap();
    assert_eq!(
        init_spk
            .pending
            .complete_challenge(&alice.ik_kem_sk, &bad_aud_ch.challenge)
            .unwrap_err()
            .kind(),
        ErrorKind::AuthenticationFailed
    );
    assert_eq!(bob_prekeys.spk_only_replay_count(1), Some(0));

    // Legitimate SPK-only accept + confirm succeeds and populates replay cache.
    let good_spk_prov = bob_prekeys
        .accept_provisional(&bob_root_pk, audience, &init_spk.message)
        .unwrap();
    let (_auth, accepted) = finish_3flight(
        &alice,
        &init_spk,
        good_spk_prov,
        init_spk.inner_payload.clone(),
    )
    .unwrap();
    bob_prekeys.confirm(accepted).unwrap();
    assert_eq!(bob_prekeys.spk_only_replay_count(1), Some(1));
}

#[cfg(any(feature = "prost", feature = "prost-protoc"))]
#[test]
fn spk_only_replay_cache_enforces_max_confirmed_per_generation() {
    let alice = PeerIdentity::deterministic(0x41);
    let bob = PeerIdentity::deterministic(0x42);
    let bob_aid = bob.root_sk.account_id();
    let bob_root_pk = bob.root_sk.public_key();
    let audience = "relay.example";

    let mut bob_prekeys = LocalPrekeys::new();
    let published = bob_prekeys.generate(&bob_aid, &bob.op_sk, 0).unwrap();
    let bundle = RawPrekeyBundle {
        root_pk: bob_root_pk,

        generation: 1,
        manifest_digest: [0x33; 64],
        spk: published.spk,
        opk: None,
    };

    let init = verify_claim(&bob, audience, bundle)
        .unwrap()
        .initiate(&alice.cert, &bob_root_pk, audience, b"x")
        .unwrap();
    let prov = bob_prekeys
        .accept_provisional(&bob_root_pk, audience, &init.message)
        .unwrap();
    let (_auth, accepted) =
        finish_3flight(&alice, &init, prov, init.inner_payload.clone()).unwrap();
    // Restore a full replay cache to exercise the race between authentication and confirmation.
    let mut wire = x3dh::proto::LocalPrekeys::from(&bob_prekeys);
    wire.generations[0].spk_only_replay_digests = (0..x3dh::MAX_CONFIRMED_PER_GENERATION)
        .map(|i| {
            let mut d = vec![0; 64];
            d[..4].copy_from_slice(&(i as u32).to_be_bytes());
            d
        })
        .collect();
    let mut full = LocalPrekeys::try_from(&wire).unwrap();
    assert_eq!(
        full.accept_provisional(&bob_root_pk, audience, &init.message)
            .unwrap_err()
            .kind(),
        ErrorKind::ReplayCacheFull
    );
    assert_eq!(
        full.confirm(accepted).err().unwrap().kind(),
        ErrorKind::ReplayCacheFull
    );
}

#[test]
fn resigning_requires_the_account_that_owns_the_generation() {
    let owner = pq_identity::AccountId::from_bytes([1; 32]);
    let other = pq_identity::AccountId::from_bytes([2; 32]);
    let key = OpSecretKey::from_seed(&[3; 32]);
    let mut prekeys = LocalPrekeys::new();
    prekeys.generate(&owner, &key, 0).unwrap();
    assert_eq!(
        prekeys.resign_active_spk(&other, &key).unwrap_err().kind(),
        ErrorKind::UnexpectedIdentity
    );
    assert_eq!(
        prekeys
            .resign_opk_batches(&other, &key.public_key(), &key)
            .unwrap_err()
            .kind(),
        ErrorKind::UnexpectedIdentity
    );
    assert!(
        prekeys
            .resign_opk_batches(&owner, &key.public_key(), &key)
            .unwrap()
            .is_empty()
    );
}

#[test]
fn delegation_cert_rotation_resigns_spk_and_outstanding_batches_without_evicting_keys() {
    let alice = PeerIdentity::deterministic(0x50);
    let mut bob = PeerIdentity::deterministic(0x60);
    let bob_aid = bob.root_sk.account_id();
    let bob_root_pk = bob.root_sk.public_key();
    let old_op_pk = bob.op_sk.public_key();
    let audience = "relay.example";

    // Bob generates generation 1 with batch 1 (5 OPKs) + adds batch 2 (7 OPKs).
    let mut bob_prekeys = LocalPrekeys::new();
    let published = bob_prekeys.generate(&bob_aid, &bob.op_sk, 5).unwrap();
    let batch1 = published.opk_batch.unwrap();
    let batch2 = bob_prekeys.add_opk_batch(&bob_aid, &bob.op_sk, 7).unwrap();
    assert_eq!(batch1.batch_id, 1);
    assert_eq!(batch2.batch_id, 2);
    assert_eq!(bob_prekeys.current_generation(), Some(1));
    assert_eq!(bob_prekeys.current_opk_count(), 12);

    // Consume leaf 0 of batch 1 BEFORE rotation, and prepare an in-flight initial using leaf 1
    // that arrives AFTER rotation.
    let bundle_pre_0 = RawPrekeyBundle {
        root_pk: bob_root_pk,

        generation: 1,
        manifest_digest: [0x44; 64],
        spk: published.spk.clone(),
        opk: Some(claim_from_published(&batch1, 0)),
    };
    let init_0 = verify_claim(&bob, audience, bundle_pre_0.clone())
        .unwrap()
        .initiate(&alice.cert, &bob_root_pk, audience, b"pre-0")
        .unwrap();
    let prov_0 = bob_prekeys
        .accept_provisional(&bob_root_pk, audience, &init_0.message)
        .unwrap();
    let (_auth, accepted_0) =
        finish_3flight(&alice, &init_0, prov_0, init_0.inner_payload.clone()).unwrap();
    bob_prekeys.confirm(accepted_0).unwrap();
    assert_eq!(bob_prekeys.current_opk_count(), 11);

    let bundle_inflight = RawPrekeyBundle {
        root_pk: bob_root_pk,

        generation: 1,
        manifest_digest: [0x44; 64],
        spk: published.spk.clone(),
        opk: Some(claim_from_published(&batch1, 1)),
    };
    let init_inflight = verify_claim(&bob, audience, bundle_inflight.clone())
        .unwrap()
        .initiate(&alice.cert, &bob_root_pk, audience, b"inflight")
        .unwrap();

    // Rotate Bob's operational signing key (`cert_seq` 1 -> 2).
    bob.rotate_op_key(0x77);
    let new_op_pk = bob.op_sk.public_key();
    assert_ne!(new_op_pk, old_op_pk);

    let resigned = bob_prekeys
        .resign_for_rotation(&bob_aid, &old_op_pk, &bob.op_sk)
        .expect("resign_for_rotation");

    // Generation counter MUST stay 1, and SPK/OPK keys MUST remain intact.
    assert_eq!(bob_prekeys.current_generation(), Some(1));
    assert_eq!(resigned.spk.generation, 1);
    assert_eq!(resigned.spk.spk_id, published.spk.spk_id);
    assert_eq!(resigned.spk.spk_ek, published.spk.spk_ek);
    resigned
        .spk
        .verify(&new_op_pk, &bob_aid)
        .expect("re-signed SPK verifies under new op_pk");
    assert_eq!(
        resigned
            .spk
            .verify(&old_op_pk, &bob_aid)
            .unwrap_err()
            .kind(),
        ErrorKind::InvalidSignature
    );

    // Both outstanding batches MUST be re-signed with unchanged batch_id, leaf_count, merkle_root.
    assert_eq!(resigned.opk_batches.len(), 2);
    assert_eq!(resigned.opk_batches[0].batch_id, 1);
    assert_eq!(resigned.opk_batches[0].leaf_count, 5);
    assert_eq!(resigned.opk_batches[0].merkle_root, batch1.merkle_root);
    assert_eq!(resigned.opk_batches[1].batch_id, 2);
    assert_eq!(resigned.opk_batches[1].leaf_count, 7);
    assert_eq!(resigned.opk_batches[1].merkle_root, batch2.merkle_root);
    for rb in &resigned.opk_batches {
        rb.verify(&new_op_pk, &bob_aid)
            .expect("re-signed batch verifies under new op_pk");
        assert_eq!(
            rb.verify(&old_op_pk, &bob_aid).unwrap_err().kind(),
            ErrorKind::InvalidSignature
        );
    }

    // 1. In-flight initial created BEFORE rotation STILL succeeds after rotation!
    let prov_inflight = bob_prekeys
        .accept_provisional(&bob_root_pk, audience, &init_inflight.message)
        .expect("in-flight initial still decapsulates after rotation");
    let (_auth, accepted) = finish_3flight(
        &alice,
        &init_inflight,
        prov_inflight,
        init_inflight.inner_payload.clone(),
    )
    .unwrap();
    bob_prekeys.confirm(accepted).unwrap();

    // 2. New claim from partially-consumed batch 1 (leaf 4) using original Merkle proof + NEW
    //    re-signed batch signature + NEW op_pk succeeds end-to-end!
    let mut claimed_post = claim_from_published(&batch1, 4);
    claimed_post.batch_signature = resigned.opk_batches[0].batch_signature.clone();
    let bundle_post = RawPrekeyBundle {
        root_pk: bob_root_pk,

        generation: 1,
        manifest_digest: [0x55; 64],
        spk: resigned.spk,
        opk: Some(claimed_post),
    };
    let init_post = verify_claim(&bob, audience, bundle_post.clone())
        .unwrap()
        .initiate(&alice.cert, &bob_root_pk, audience, b"post-rot")
        .unwrap();
    let prov_post = bob_prekeys
        .accept_provisional(&bob_root_pk, audience, &init_post.message)
        .unwrap();
    assert_eq!(*init_post.agreement.rk_0, *prov_post.agreement().rk_0);
    let (_auth, accepted) = finish_3flight(
        &alice,
        &init_post,
        prov_post,
        init_post.inner_payload.clone(),
    )
    .unwrap();
    bob_prekeys.confirm(accepted).unwrap();
    assert_eq!(bob_prekeys.current_opk_count(), 9);
}

#[test]
fn generation_lifecycle_rollback_prune_retract_and_limits() {
    let bob = PeerIdentity::deterministic(0x61);
    let bob_aid = bob.root_sk.account_id();

    let mut prekeys = LocalPrekeys::new();
    // Batch size > 64 rejected; 0 rejected by add_opk_batch.
    assert_eq!(
        prekeys
            .generate(&bob_aid, &bob.op_sk, MAX_OPK_BATCH_SIZE + 1)
            .unwrap_err()
            .kind(),
        ErrorKind::InvalidBatchSize
    );
    assert_eq!(
        prekeys
            .add_opk_batch(&bob_aid, &bob.op_sk, 0)
            .unwrap_err()
            .kind(),
        ErrorKind::InvalidBatchSize
    );
    assert_eq!(
        prekeys
            .add_opk_batch(&bob_aid, &bob.op_sk, 1)
            .unwrap_err()
            .kind(),
        ErrorKind::PrekeyNotFound
    );

    // Mint gens 1, 2, then pending gen 3 (`MAX_STORED_GENERATIONS = 3`).
    let g1 = prekeys.generate(&bob_aid, &bob.op_sk, 1).unwrap();
    let g2 = prekeys.generate(&bob_aid, &bob.op_sk, 1).unwrap();
    assert_eq!(prekeys.generation_count(), KEPT_GENERATIONS);
    assert_eq!(prekeys.oldest_evictable_spk_id(), Some(g1.spk.spk_id));

    let (g3, evicted) = prekeys.generate_pending(&bob_aid, &bob.op_sk, 1).unwrap();
    assert!(evicted.is_none());
    assert_eq!(prekeys.generation_count(), MAX_STORED_GENERATIONS);

    // Rollback unpublished g3 restores steady state [g1, g2].
    assert!(prekeys.rollback_generation(&g3.spk.spk_id, None));
    assert_eq!(prekeys.generation_count(), KEPT_GENERATIONS);
    assert_eq!(prekeys.current_generation(), Some(2));

    // Re-mint g3 pending, then prune preserving g1 -> stays 3; prune without preserving -> drops g1.
    let (g3_again, _) = prekeys.generate_pending(&bob_aid, &bob.op_sk, 1).unwrap();
    assert_eq!(
        prekeys.retained_spk_ids_after_prune(&[g1.spk.spk_id]),
        vec![g1.spk.spk_id, g2.spk.spk_id, g3_again.spk.spk_id]
    );
    prekeys.prune_to_kept(&[g1.spk.spk_id]);
    assert_eq!(prekeys.generation_count(), 3);
    prekeys.prune_to_kept(&[]);
    assert_eq!(prekeys.generation_count(), KEPT_GENERATIONS);
    assert!(!prekeys.contains_spk_id(&g1.spk.spk_id));
    assert!(prekeys.contains_spk_id(&g2.spk.spk_id));
    assert!(prekeys.contains_spk_id(&g3_again.spk.spk_id));

    // Retract an unpublished OPK batch & advance batch_id watermark.
    let b_refill = prekeys.add_opk_batch(&bob_aid, &bob.op_sk, 2).unwrap();
    assert_eq!(prekeys.current_opk_batch_count(), 2);
    assert!(prekeys.retract_opk_batch(g3_again.spk.generation, b_refill.batch_id));
    assert_eq!(prekeys.current_opk_batch_count(), 1);
    prekeys.advance_batch_id_floor(500).unwrap();
    let b_after = prekeys.add_opk_batch(&bob_aid, &bob.op_sk, 1).unwrap();
    assert_eq!(b_after.batch_id, 501);

    // Enforcing MAX_OPK_BATCHES_PER_GENERATION (16).
    while prekeys.current_opk_batch_count() < MAX_OPK_BATCHES_PER_GENERATION {
        prekeys.add_opk_batch(&bob_aid, &bob.op_sk, 1).unwrap();
    }
    assert_eq!(
        prekeys
            .add_opk_batch(&bob_aid, &bob.op_sk, 1)
            .unwrap_err()
            .kind(),
        ErrorKind::BatchLimitReached
    );
}

#[test]
fn inner_payload_encoding_bounds_and_audience_validation() {
    let alice = PeerIdentity::deterministic(0x80);

    // Empty and exact 8,192-byte user_payload succeed.
    for len in [0usize, 13, MAX_USER_PAYLOAD_LEN] {
        let payload = vec![0x5Au8; len];
        let inner =
            InitialInnerPayload::new(alice.cert.cert_seq(), alice.cert.cert_digest(), &payload)
                .unwrap();
        let encoded = inner.encode().unwrap();
        assert_eq!(encoded.len(), INITIAL_INNER_HEADER_LENGTH + len);
        let decoded = InitialInnerPayload::decode(&encoded).unwrap();
        assert_eq!(decoded, inner);
        decoded.matches_cert(&alice.cert).unwrap();
    }

    // 8,193-byte payload MUST fail.
    let oversized = vec![0u8; MAX_USER_PAYLOAD_LEN + 1];
    assert_eq!(
        InitialInnerPayload::new(1, alice.cert.cert_digest(), &oversized)
            .unwrap_err()
            .kind(),
        ErrorKind::InvalidPayload
    );

    // Truncated, trailing garbage, cert_seq == 0, cert_seq > MAX_SAFE_INTEGER all fail decode.
    let mut good = InitialInnerPayload::new(1, alice.cert.cert_digest(), b"abc")
        .unwrap()
        .encode()
        .unwrap();
    assert_eq!(
        InitialInnerPayload::decode(&good[..INITIAL_INNER_HEADER_LENGTH - 1])
            .unwrap_err()
            .kind(),
        ErrorKind::InvalidPayload
    );
    let mut with_trailing = good.clone();
    with_trailing.push(0x00);
    assert_eq!(
        InitialInnerPayload::decode(&with_trailing)
            .unwrap_err()
            .kind(),
        ErrorKind::InvalidPayload
    );
    good[0..8].copy_from_slice(&0u64.to_be_bytes());
    assert_eq!(
        InitialInnerPayload::decode(&good).unwrap_err().kind(),
        ErrorKind::InvalidPayload
    );
    good[0..8].copy_from_slice(&(MAX_SAFE_INTEGER + 1).to_be_bytes());
    assert_eq!(
        InitialInnerPayload::decode(&good).unwrap_err().kind(),
        ErrorKind::InvalidPayload
    );

    // Audience bounds (empty and > MAX_AUDIENCE_LENGTH rejected).
    let long_aud = "a".repeat(MAX_AUDIENCE_LENGTH + 1);
    let aid = alice.root_sk.account_id();
    let rpk = alice.root_sk.public_key();
    assert_eq!(
        x3dh::compute_th_pre(
            "", &aid, &aid, &rpk, &[0; 64], &[0; 64], &[0; 1568], None, &[0; 1568],
        )
        .unwrap_err()
        .kind(),
        ErrorKind::InvalidAudience
    );
    assert_eq!(
        x3dh::compute_th_pre(
            &long_aud, &aid, &aid, &rpk, &[0; 64], &[0; 64], &[0; 1568], None, &[0; 1568],
        )
        .unwrap_err()
        .kind(),
        ErrorKind::InvalidAudience
    );
}

#[cfg(feature = "serde")]
#[test]
fn serde_roundtrips_and_malformed_rejection() {
    let alice = PeerIdentity::deterministic(0x90);
    let bob = PeerIdentity::deterministic(0x91);
    let bob_aid = bob.root_sk.account_id();
    let bob_root_pk = bob.root_sk.public_key();

    let mut prekeys = LocalPrekeys::new();
    let g1 = prekeys.generate(&bob_aid, &bob.op_sk, 3).unwrap();
    let b1 = g1.opk_batch.unwrap();
    let bundle = RawPrekeyBundle {
        root_pk: bob_root_pk,

        generation: 1,
        manifest_digest: [0x77; 64],
        spk: g1.spk,
        opk: Some(claim_from_published(&b1, 0)),
    };
    let init = verify_claim(&bob, "relay.example", bundle.clone())
        .unwrap()
        .initiate(&alice.cert, &bob_root_pk, "relay.example", b"hi")
        .unwrap();
    let prov = prekeys
        .accept_provisional(&bob_root_pk, "relay.example", &init.message)
        .unwrap();
    let (_auth, accepted) =
        finish_3flight(&alice, &init, prov, init.inner_payload.clone()).unwrap();
    prekeys.confirm(accepted).unwrap();
    // Also record one SPK-only replay digest.
    let spk_bundle = RawPrekeyBundle {
        opk: None,
        ..bundle.clone()
    };
    let spk_init = verify_claim(&bob, "relay.example", spk_bundle)
        .unwrap()
        .initiate(&alice.cert, &bob_root_pk, "relay.example", b"spk")
        .unwrap();
    let p = prekeys
        .accept_provisional(&bob_root_pk, "relay.example", &spk_init.message)
        .unwrap();
    let (_auth, spk_accepted) =
        finish_3flight(&alice, &spk_init, p, spk_init.inner_payload.clone()).unwrap();
    prekeys.confirm(spk_accepted).unwrap();

    // Postcard binary roundtrips.
    let restored: LocalPrekeys =
        postcard::from_bytes(&postcard::to_allocvec(&prekeys).unwrap()).unwrap();
    assert_eq!(restored.current_generation(), Some(1));
    assert_eq!(restored.current_opk_count(), 2);
    assert_eq!(restored.spk_only_replay_count(1), Some(1));
    assert_eq!(restored.next_batch_id(), prekeys.next_batch_id());

    // Exact maximum-length `InitialInnerPayload` (8,192-byte user payload -> 8,268-byte encoded
    // inner payload) round-trips cleanly while 8,193 bytes is rejected.
    let max_user_payload = vec![0x5Au8; x3dh::MAX_USER_PAYLOAD_LEN];
    let max_init = verify_claim(&bob, "relay.example", bundle.clone())
        .unwrap()
        .initiate(
            &alice.cert,
            &bob_root_pk,
            "relay.example",
            &max_user_payload,
        )
        .unwrap();
    let encoded_max = max_init.inner_payload.encode().unwrap();
    assert_eq!(encoded_max.len(), x3dh::MAX_INITIAL_INNER_ENCODED_LEN);
    assert_eq!(
        x3dh::InitialInnerPayload::decode(&encoded_max).unwrap(),
        max_init.inner_payload
    );
    let oversized_user_payload = vec![0x5Au8; x3dh::MAX_USER_PAYLOAD_LEN + 1];
    assert_eq!(
        verify_claim(&bob, "relay.example", bundle.clone())
            .unwrap()
            .initiate(
                &alice.cert,
                &bob_root_pk,
                "relay.example",
                &oversized_user_payload,
            )
            .unwrap_err()
            .kind(),
        ErrorKind::InvalidPayload
    );

    assert_eq!(
        postcard::from_bytes::<RawPrekeyBundle>(&postcard::to_allocvec(&bundle).unwrap()).unwrap(),
        bundle
    );
    assert_eq!(
        postcard::from_bytes::<InitialMessage>(&postcard::to_allocvec(&init.message).unwrap())
            .unwrap(),
        init.message
    );
    assert_eq!(
        postcard::from_bytes::<InitialInnerPayload>(
            &postcard::to_allocvec(&init.inner_payload).unwrap()
        )
        .unwrap(),
        init.inner_payload
    );

    // JSON roundtrip on LocalPrekeys & InitialInnerPayload.
    let json = serde_json::to_string(&prekeys).unwrap();
    let restored_json: LocalPrekeys = serde_json::from_str(&json).unwrap();
    assert_eq!(restored_json.current_opk_count(), 2);
    assert_eq!(restored_json.spk_only_replay_count(1), Some(1));

    let json_state = serde_json::to_value(&prekeys).unwrap();
    for bad_seed in [
        serde_json::json!([1, 2]),
        serde_json::json!([1, 2, "x"]),
        serde_json::json!(vec![0; 65]),
        serde_json::json!("secret"),
    ] {
        let mut bad = json_state.clone();
        bad["generations"][0]["signed_prekey"]["seed"] = bad_seed;
        assert!(serde_json::from_value::<LocalPrekeys>(bad).is_err());
    }
    let mut extra = json_state.clone();
    extra["generations"][0]["opk_batches"][0]["remaining_opks"][0]["unknown"] = true.into();
    assert!(serde_json::from_value::<LocalPrekeys>(extra).is_err());
    let mut forged = serde_json::to_value(&bundle).unwrap();
    forged["op_pk"] = serde_json::to_value(bob.op_sk.public_key()).unwrap();
    assert!(serde_json::from_value::<RawPrekeyBundle>(forged).is_err());

    // Reject half-present OPK fields in InitialMessage on deserialize.
    let mut bad_msg = init.message.clone();
    bad_msg.ct_opk = None;
    let bad_bytes = postcard::to_allocvec(&bad_msg).unwrap();
    assert!(postcard::from_bytes::<InitialMessage>(&bad_bytes).is_err());

    // Reject wrong version in InitialMessage on deserialize.
    let mut bad_ver = init.message.clone();
    bad_ver.version = HANDSHAKE_VERSION + 1;
    let bad_ver_bytes = postcard::to_allocvec(&bad_ver).unwrap();
    assert!(postcard::from_bytes::<InitialMessage>(&bad_ver_bytes).is_err());

    // Reject > 8192 B user_payload in InitialInnerPayload on deserialize.
    let mut bad_inner = init.inner_payload.clone();
    bad_inner.user_payload = vec![0u8; MAX_USER_PAYLOAD_LEN + 1];
    let bad_inner_bytes = postcard::to_allocvec(&bad_inner).unwrap();
    assert!(postcard::from_bytes::<InitialInnerPayload>(&bad_inner_bytes).is_err());

    // Debug output MUST redact private material.
    let dbg = format!("{prekeys:?} {:?}", init.agreement);
    assert!(!dbg.contains("seed"));
    assert!(dbg.contains("LocalPrekeys"));
    let _ = OpkMerkleProof {
        leaf_index: 0,
        leaf_count: 1,
        siblings: vec![],
    };
}

#[cfg(any(feature = "prost", feature = "prost-protoc"))]
#[test]
fn prost_roundtrip_at_full_prekey_and_replay_capacity() {
    use prost::Message;
    let account = pq_identity::AccountId::from_bytes([1; 32]);
    let key = OpSecretKey::from_seed(&[2; 32]);
    let mut prekeys = LocalPrekeys::new();
    for _ in 0..MAX_STORED_GENERATIONS {
        prekeys
            .generate_pending(&account, &key, MAX_OPK_BATCH_SIZE)
            .unwrap();
        for _ in 1..MAX_OPK_BATCHES_PER_GENERATION {
            prekeys
                .add_opk_batch(&account, &key, MAX_OPK_BATCH_SIZE)
                .unwrap();
        }
    }
    let mut state = x3dh::proto::LocalPrekeys::from(&prekeys);
    assert_eq!(state.generations.len(), MAX_STORED_GENERATIONS);
    for g in &mut state.generations {
        g.spk_only_replay_digests = (0..x3dh::MAX_CONFIRMED_PER_GENERATION)
            .map(|i| {
                let mut digest = vec![0; x3dh::REPLAY_DIGEST_LENGTH];
                digest[..8].copy_from_slice(&g.generation.to_be_bytes());
                digest[8..16].copy_from_slice(&(i as u64).to_be_bytes());
                digest
            })
            .collect();
    }
    let encoded = state.encode_to_vec();
    let decoded = x3dh::proto::LocalPrekeys::decode(encoded.as_slice()).unwrap();
    let restored = LocalPrekeys::try_from(&decoded).unwrap();
    assert_eq!(x3dh::proto::LocalPrekeys::from(&restored), state);
}

#[cfg(any(feature = "prost", feature = "prost-protoc"))]
#[test]
fn prost_roundtrip_validation_and_secret_redaction() {
    use prost::Message;

    let alice = PeerIdentity::deterministic(0xA0);
    let bob = PeerIdentity::deterministic(0xA1);
    let bob_aid = bob.root_sk.account_id();
    let bob_root_pk = bob.root_sk.public_key();

    let mut prekeys = LocalPrekeys::new();
    let g1 = prekeys.generate(&bob_aid, &bob.op_sk, 4).unwrap();
    let b1 = g1.opk_batch.unwrap();
    let bundle = RawPrekeyBundle {
        root_pk: bob_root_pk,

        generation: 1,
        manifest_digest: [0x88; 64],
        spk: g1.spk,
        opk: Some(claim_from_published(&b1, 2)),
    };
    let init = verify_claim(&bob, "relay.example", bundle.clone())
        .unwrap()
        .initiate(&alice.cert, &bob_root_pk, "relay.example", b"p")
        .unwrap();
    let prov = prekeys
        .accept_provisional(&bob_root_pk, "relay.example", &init.message)
        .unwrap();
    let (_auth, accepted) =
        finish_3flight(&alice, &init, prov, init.inner_payload.clone()).unwrap();
    prekeys.confirm(accepted).unwrap();
    let spk_bundle = RawPrekeyBundle {
        opk: None,
        ..bundle.clone()
    };
    let spk_init = verify_claim(&bob, "relay.example", spk_bundle)
        .unwrap()
        .initiate(&alice.cert, &bob_root_pk, "relay.example", b"spk")
        .unwrap();
    let p = prekeys
        .accept_provisional(&bob_root_pk, "relay.example", &spk_init.message)
        .unwrap();
    let (_auth, spk_accepted) =
        finish_3flight(&alice, &spk_init, p, spk_init.inner_payload.clone()).unwrap();
    prekeys.confirm(spk_accepted).unwrap();

    // Encode -> decode -> convert back to LocalPrekeys.
    let proto_msg = x3dh::proto::LocalPrekeys::from(&prekeys);
    let encoded = proto_msg.encode_to_vec();
    let decoded_proto = x3dh::proto::LocalPrekeys::decode(encoded.as_slice()).unwrap();
    let restored = LocalPrekeys::try_from(&decoded_proto).unwrap();
    assert_eq!(restored.current_generation(), Some(1));
    assert_eq!(restored.current_opk_count(), 3);
    assert_eq!(restored.spk_only_replay_count(1), Some(1));

    // Confirm remaining OPK (leaf 0) still decapsulates identically after prost restore!
    let bundle_leaf0 = RawPrekeyBundle {
        opk: Some(claim_from_published(&b1, 0)),
        ..bundle
    };
    let init_0 = verify_claim(&bob, "relay.example", bundle_leaf0.clone())
        .unwrap()
        .initiate(&alice.cert, &bob_root_pk, "relay.example", b"ok")
        .unwrap();
    let prov_0 = restored
        .accept_provisional(&bob_root_pk, "relay.example", &init_0.message)
        .unwrap();
    assert_eq!(*init_0.agreement.rk_0, *prov_0.agreement().rk_0);

    let old_key = bob.op_sk.public_key();
    assert!(
        restored
            .resign_for_rotation(&bob_aid, &old_key, &alice.op_sk)
            .is_ok()
    );
    assert!(
        restored
            .resign_for_rotation(&bob_aid, &alice.op_sk.public_key(), &alice.op_sk)
            .is_err()
    );
    for tamper in 0..4 {
        let mut bad = decoded_proto.clone();
        let batch = &mut bad.generations[0].opk_batches[0];
        match tamper {
            0 => batch.merkle_root[0] ^= 1,
            1 => {
                batch.leaf_hashes[2][0] ^= 1;
                let hashes = batch
                    .leaf_hashes
                    .iter()
                    .map(|h| h.as_slice().try_into().unwrap())
                    .collect::<Vec<_>>();
                batch.merkle_root = pq_identity::mth_from_leaf_hashes(&hashes).unwrap().to_vec();
            }
            2 => batch.remaining_opks[0].leaf_index = Some(2),
            _ => batch.batch_sig[0] ^= 1,
        }
        assert!(LocalPrekeys::try_from(&bad).is_err());
    }
    let mut alias = decoded_proto.clone();
    let mut second = alias.generations[0].clone();
    second.generation = 2;
    second.opk_batches.clear();
    let mut spk = alias.generations[0].opk_batches[0].remaining_opks[0].clone();
    spk.id = pq_identity::spk_id(&spk.encapsulation_key)
        .unwrap()
        .to_vec();
    spk.leaf_index = None;
    second.signed_prekey = Some(spk);
    alias.generations.push(second);
    assert!(LocalPrekeys::try_from(&alias).is_err());
    let mut oversized = vec![0x3a];
    prost::encode_length_delimiter(x3dh::proto::MAX_STATE_BYTES, &mut oversized).unwrap();
    oversized.resize(oversized.len() + x3dh::proto::MAX_STATE_BYTES, 0);
    assert!(x3dh::proto::LocalPrekeys::decode(oversized.as_slice()).is_err());

    #[derive(prost::Message)]
    struct Envelope {
        #[prost(message, optional, tag = "1")]
        state: Option<x3dh::proto::LocalPrekeys>,
        #[prost(bytes, tag = "2")]
        sibling: Vec<u8>,
    }
    let mut embedded = vec![0x0a];
    prost::encode_length_delimiter(oversized.len(), &mut embedded).unwrap();
    embedded.extend_from_slice(&oversized);
    assert!(Envelope::decode(embedded.as_slice()).is_err());
    let envelope = Envelope {
        state: Some(decoded_proto.clone()),
        sibling: vec![0; x3dh::proto::MAX_STATE_BYTES],
    };
    assert_eq!(
        Envelope::decode(envelope.encode_to_vec().as_slice())
            .unwrap()
            .state,
        envelope.state
    );

    // Corrupted seed (no longer derives ek) MUST fail TryFrom.
    let mut bad_seed = decoded_proto.clone();
    bad_seed.generations[0].signed_prekey.as_mut().unwrap().seed[0] ^= 0xFF;
    assert_eq!(
        LocalPrekeys::try_from(&bad_seed).unwrap_err().kind(),
        ErrorKind::MalformedState
    );

    // Corrupted OPK seed MUST fail TryFrom.
    let mut bad_opk_seed = decoded_proto.clone();
    bad_opk_seed.generations[0].opk_batches[0].remaining_opks[0].seed[0] ^= 0xFF;
    assert_eq!(
        LocalPrekeys::try_from(&bad_opk_seed).unwrap_err().kind(),
        ErrorKind::MalformedState
    );

    // Empty remaining_opks in an OpkBatch MUST fail TryFrom.
    let mut empty_batch = decoded_proto.clone();
    empty_batch.generations[0].opk_batches[0]
        .remaining_opks
        .clear();
    assert_eq!(
        LocalPrekeys::try_from(&empty_batch).unwrap_err().kind(),
        ErrorKind::MalformedState
    );

    // Duplicate replay digest MUST fail TryFrom.
    let mut dup_replay = decoded_proto.clone();
    let first = dup_replay.generations[0].spk_only_replay_digests[0].clone();
    dup_replay.generations[0]
        .spk_only_replay_digests
        .push(first);
    assert_eq!(
        LocalPrekeys::try_from(&dup_replay).unwrap_err().kind(),
        ErrorKind::MalformedState
    );

    // next_batch_id <= max_seen_batch_id MUST fail TryFrom.
    let mut bad_next = decoded_proto.clone();
    bad_next.next_batch_id = 1;
    assert_eq!(
        LocalPrekeys::try_from(&bad_next).unwrap_err().kind(),
        ErrorKind::MalformedState
    );

    // Manual Debug redacts all seeds and keys.
    let proto_dbg = format!(
        "{:?} {:?} {:?} {:?}",
        decoded_proto,
        decoded_proto.generations[0],
        decoded_proto.generations[0].signed_prekey.as_ref().unwrap(),
        decoded_proto.generations[0].opk_batches[0],
    );
    assert!(proto_dbg.contains("LocalPrekeys"));
    assert!(proto_dbg.contains("PrekeySecret"));
    assert!(!proto_dbg.contains("seed:"));

    // Malformed persisted account_id, signer key, and batch_sig lengths MUST map to
    // `ErrorKind::MalformedState` (not `InvalidPublicKey`/`InvalidSignature`) while preserving source.
    let mut bad_account = decoded_proto.clone();
    bad_account.generations[0].account_id = vec![0x11; 5];
    let err = LocalPrekeys::try_from(&bad_account).unwrap_err();
    assert_eq!(err.kind(), ErrorKind::MalformedState);
    assert!(std::error::Error::source(&err).is_some());

    let mut bad_signer = decoded_proto.clone();
    bad_signer.generations[0].opk_batches[0].signer = vec![0x22; 5];
    let err = LocalPrekeys::try_from(&bad_signer).unwrap_err();
    assert_eq!(err.kind(), ErrorKind::MalformedState);
    assert!(std::error::Error::source(&err).is_some());

    let mut bad_sig = decoded_proto.clone();
    bad_sig.generations[0].opk_batches[0].batch_sig = vec![0x33; 5];
    let err = LocalPrekeys::try_from(&bad_sig).unwrap_err();
    assert_eq!(err.kind(), ErrorKind::MalformedState);
    assert!(std::error::Error::source(&err).is_some());

    // Repeated `merge` and `merge_length_delimited` enforce the cumulative 8 MiB budget.
    let mut big_entry = x3dh::proto::Generation::default();
    big_entry.generation = 1;
    big_entry
        .spk_only_replay_digests
        .resize(70_000, vec![0xAB; 64]);
    let big_gen = x3dh::proto::LocalPrekeys::new(vec![big_entry], 0);
    let big_bytes = big_gen.encode_to_vec();
    assert!(big_bytes.len() > x3dh::proto::MAX_STATE_BYTES / 2);
    assert!(big_bytes.len() <= x3dh::proto::MAX_STATE_BYTES);
    let mut acc = x3dh::proto::LocalPrekeys::default();
    acc.merge(big_bytes.as_slice()).unwrap();
    assert!(acc.merge(big_bytes.as_slice()).is_err());

    let delimited = big_gen.encode_length_delimited_to_vec();
    let mut acc2 = x3dh::proto::LocalPrekeys::default();
    acc2.merge_length_delimited(delimited.as_slice()).unwrap();
    assert!(acc2.merge_length_delimited(delimited.as_slice()).is_err());

    // Discarded unknown wire bytes also count toward the cumulative 8 MiB budget across repeated
    // `merge` calls and embedded `merge_field` decoding.
    let mut unknown_chunk = Vec::new();
    prost::encoding::bytes::encode(999, &vec![0xCD; 5 * 1024 * 1024], &mut unknown_chunk);
    let mut acc3 = x3dh::proto::LocalPrekeys::default();
    acc3.merge(unknown_chunk.as_slice()).unwrap();
    assert_eq!(acc3.encoded_len(), 0);
    assert!(acc3.merge(unknown_chunk.as_slice()).is_err());

    let mut embedded = Vec::new();
    let mut payload = unknown_chunk.clone();
    payload.extend_from_slice(&unknown_chunk);
    prost::encoding::bytes::encode(1, &payload, &mut embedded);
    assert!(Envelope::decode(embedded.as_slice()).is_err());
}

#[test]
fn rollback_generation_atomically_rejects_incompatible_evictions() {
    let bob = PeerIdentity::deterministic(10);
    let alice = PeerIdentity::deterministic(20);
    let bob_aid = bob.root_sk.public_key().account_id();
    let alice_aid = alice.root_sk.public_key().account_id();

    let mut prekeys = LocalPrekeys::new();
    let (pub1, _) = prekeys.generate_pending(&bob_aid, &bob.op_sk, 2).unwrap();
    let (pub2, _) = prekeys.generate_pending(&bob_aid, &bob.op_sk, 2).unwrap();
    assert_eq!(pub1.spk.generation, 1);
    assert_eq!(pub2.spk.generation, 2);

    // 1. Out-of-order evicted generation (gen 5 >= remaining front gen 1) MUST be rejected atomically.
    let mut higher = LocalPrekeys::new();
    let (pub_hi, _) = higher
        .generate_pending_with_generation(&bob_aid, &bob.op_sk, 5, 1)
        .unwrap();
    let incompatible_higher = higher
        .pop_unconfirmed_latest_if_not_with_rollback(&[0xFF; 64])
        .unwrap();
    assert_eq!(pub_hi.spk.generation, 5);
    assert!(!prekeys.rollback_generation(&pub2.spk.spk_id, Some(incompatible_higher)));
    // Inventory MUST remain untouched (still [gen1, gen2]).
    assert_eq!(prekeys.current_generation(), Some(2));
    assert_eq!(prekeys.generation_count(), 2);

    // 2. Evicted generation from a different account MUST be rejected atomically.
    let mut other_acct = LocalPrekeys::new();
    let _ = other_acct
        .generate_pending_with_generation(&alice_aid, &alice.op_sk, 1, 1)
        .unwrap();
    let mut prekeys_gen2 = LocalPrekeys::new();
    let _ = prekeys_gen2
        .generate_pending_with_generation(&bob_aid, &bob.op_sk, 2, 1)
        .unwrap();
    let (pub3, _) = prekeys_gen2
        .generate_pending_with_generation(&bob_aid, &bob.op_sk, 3, 1)
        .unwrap();
    let foreign_evicted = other_acct
        .pop_unconfirmed_latest_if_not_with_rollback(&[0xEE; 64])
        .unwrap();
    assert!(!prekeys_gen2.rollback_generation(&pub3.spk.spk_id, Some(foreign_evicted)));
    assert_eq!(prekeys_gen2.current_generation(), Some(3));
    assert_eq!(prekeys_gen2.generation_count(), 2);

    // 3. Evicted generation with colliding batch_id MUST be rejected atomically.
    let mut colliding = LocalPrekeys::new();
    let _ = colliding
        .generate_pending_with_generation(&bob_aid, &bob.op_sk, 1, 1)
        .unwrap(); // batch_id = 1 (collides with prekeys_gen2's gen 2 batch_id = 1!)
    let colliding_evicted = colliding
        .pop_unconfirmed_latest_if_not_with_rollback(&[0xDD; 64])
        .unwrap();
    assert!(!prekeys_gen2.rollback_generation(&pub3.spk.spk_id, Some(colliding_evicted)));
    assert_eq!(prekeys_gen2.current_generation(), Some(3));
    assert_eq!(prekeys_gen2.generation_count(), 2);

    // 4. Single-generation rollback still validates account identity and generation ordering
    //    against the removed generation, and rejects restoring batches when `next_batch_id == 0`.
    let mut single_no_batches = LocalPrekeys::new();
    let (single_pub, _) = single_no_batches
        .generate_pending_with_generation(&bob_aid, &bob.op_sk, 2, 0)
        .unwrap();
    assert_eq!(single_no_batches.next_batch_id(), 1);

    // 4a. Foreign account evicted generation (0 batches) rejected on single-gen rollback.
    let mut foreign_no_batch = LocalPrekeys::new();
    let _ = foreign_no_batch
        .generate_pending_with_generation(&alice_aid, &alice.op_sk, 1, 0)
        .unwrap();
    let foreign_ev = foreign_no_batch
        .pop_unconfirmed_latest_if_not_with_rollback(&[0xCC; 64])
        .unwrap();
    assert!(!single_no_batches.rollback_generation(&single_pub.spk.spk_id, Some(foreign_ev)));
    assert_eq!(single_no_batches.current_generation(), Some(2));

    // 4b. Newer evicted generation (gen 3 > removed gen 2) rejected on single-gen rollback.
    let mut newer_no_batch = LocalPrekeys::new();
    let _ = newer_no_batch
        .generate_pending_with_generation(&bob_aid, &bob.op_sk, 3, 0)
        .unwrap();
    let newer_ev = newer_no_batch
        .pop_unconfirmed_latest_if_not_with_rollback(&[0xBB; 64])
        .unwrap();
    assert!(!single_no_batches.rollback_generation(&single_pub.spk.spk_id, Some(newer_ev)));
    assert_eq!(single_no_batches.current_generation(), Some(2));

    // 4c. Evicted generation carrying batch_id=1 rejected when `next_batch_id == 0` (both
    //     `rollback_generation` and `restore_unconfirmed_latest`), preventing duplicate batch IDs.
    let mut with_batch = LocalPrekeys::new();
    let _ = with_batch
        .generate_pending_with_generation(&bob_aid, &bob.op_sk, 1, 1)
        .unwrap();
    let batch_ev = with_batch
        .pop_unconfirmed_latest_if_not_with_rollback(&[0xAA; 64])
        .unwrap();
    assert!(!single_no_batches.rollback_generation(&single_pub.spk.spk_id, Some(batch_ev)));
    assert_eq!(single_no_batches.current_generation(), Some(2));

    let mut empty_unset = LocalPrekeys::new();
    let mut with_batch2 = LocalPrekeys::new();
    let _ = with_batch2
        .generate_pending_with_generation(&bob_aid, &bob.op_sk, 1, 1)
        .unwrap();
    let batch_ev2 = with_batch2
        .pop_unconfirmed_latest_if_not_with_rollback(&[0x99; 64])
        .unwrap();
    empty_unset.restore_unconfirmed_latest(batch_ev2);
    assert_eq!(empty_unset.generation_count(), 0);
}

#[test]
fn deniability_offline_simulation_and_flight2_flight3_tampering() {
    let alice = PeerIdentity::deterministic(0xB1);
    let bob = PeerIdentity::deterministic(0xB2);
    let mallory = PeerIdentity::deterministic(0xB3);
    let bob_aid = bob.root_sk.account_id();
    let bob_root_pk = bob.root_sk.public_key();
    let audience = "relay.example";

    let mut bob_prekeys = LocalPrekeys::new();
    let published = bob_prekeys.generate(&bob_aid, &bob.op_sk, 2).unwrap();
    let batch = published.opk_batch.unwrap();
    let bundle = RawPrekeyBundle {
        root_pk: bob_root_pk,
        generation: 1,
        manifest_digest: [0x66; 64],
        spk: published.spk.clone(),
        opk: Some(claim_from_published(&batch, 0)),
    };

    // 1. Offline deniability (Bob simulating a complete Alice<->Bob transcript WITHOUT ANY of
    //    Alice's secret keys — using ONLY Alice's public `cert`!):
    let bob_sim_init = verify_claim(&bob, audience, bundle.clone())
        .unwrap()
        .initiate(&alice.cert, &bob_root_pk, audience, b"forged by bob")
        .unwrap();
    let bob_sim_prov = bob_prekeys
        .accept_provisional(&bob_root_pk, audience, &bob_sim_init.message)
        .unwrap();
    let bob_sim_ch = bob_sim_prov
        .issue_challenge(bob_sim_init.inner_payload.clone(), &at_enqueue(&alice.cert))
        .unwrap();
    // Notice Bob's pending state ALREADY holds the exact `confirm_tag_a` Alice would send!
    let bob_forged_confirm = HandshakeConfirm {
        handshake_id: *bob_sim_ch.pending.handshake_id(),
        confirm_tag_a: *bob_sim_ch.pending.expected_confirm_tag_a(),
    };
    let bob_sim_accepted = bob_sim_ch
        .pending
        .verify_confirm(&bob_forged_confirm)
        .expect("Bob alone can simulate an identical 3-flight transcript without Alice's secrets");
    assert_eq!(bob_sim_accepted.transcript_hash_auth().len(), 64);

    // 2. Tampering every single field of Flight 2 (`HandshakeChallenge`) fails Alice's verification.
    let init = verify_claim(&bob, audience, bundle)
        .unwrap()
        .initiate(&alice.cert, &bob_root_pk, audience, b"real hello")
        .unwrap();
    let prov = bob_prekeys
        .accept_provisional(&bob_root_pk, audience, &init.message)
        .unwrap();
    let ch = prov
        .issue_challenge(init.inner_payload.clone(), &at_enqueue(&alice.cert))
        .unwrap();

    // Tampered ct_ik_a -> implicit rejection changes ss_ik_a -> confirm_tag_b fails!
    let mut bad = ch.challenge.clone();
    bad.ct_ik_a[0] ^= 0x01;
    assert_eq!(
        init.pending
            .complete_challenge(&alice.ik_kem_sk, &bad)
            .unwrap_err()
            .kind(),
        ErrorKind::AuthenticationFailed
    );

    // Tampered ct_eph -> implicit rejection changes ss_eph -> confirm_tag_b fails!
    let mut bad = ch.challenge.clone();
    bad.ct_eph[0] ^= 0x01;
    assert_eq!(
        init.pending
            .complete_challenge(&alice.ik_kem_sk, &bad)
            .unwrap_err()
            .kind(),
        ErrorKind::AuthenticationFailed
    );

    // Tampered ek_b2 (still valid modulus) -> changes TH_auth -> confirm_tag_b fails!
    let mut bad = ch.challenge.clone();
    bad.ek_b2[1567] ^= 0x01;
    assert_eq!(
        init.pending
            .complete_challenge(&alice.ik_kem_sk, &bad)
            .unwrap_err()
            .kind(),
        ErrorKind::AuthenticationFailed
    );

    // Tampered confirm_tag_b -> confirm_tag_b fails!
    let mut bad = ch.challenge.clone();
    bad.confirm_tag_b[0] ^= 0x80;
    assert_eq!(
        init.pending
            .complete_challenge(&alice.ik_kem_sk, &bad)
            .unwrap_err()
            .kind(),
        ErrorKind::AuthenticationFailed
    );

    // Wrong handshake_id -> fails!
    let mut bad = ch.challenge.clone();
    bad.handshake_id[0] ^= 0x01;
    assert_eq!(
        init.pending
            .complete_challenge(&alice.ik_kem_sk, &bad)
            .unwrap_err()
            .kind(),
        ErrorKind::AuthenticationFailed
    );

    // Wrong ik_kem_sk (Mallory) -> fails!
    assert_eq!(
        init.pending
            .complete_challenge(&mallory.ik_kem_sk, &ch.challenge)
            .unwrap_err()
            .kind(),
        ErrorKind::AuthenticationFailed
    );

    // Roundtrip InitiatorPending & PendingResponderChallenge through from_parts (persistence check).
    let restored_init_pending = x3dh::InitiatorPending::from_parts(
        init.pending.account_id_a(),
        init.pending.account_id_b(),
        *init.pending.handshake_id(),
        init.pending.cert_seq_a(),
        *init.pending.cert_digest_a(),
        *init.pending.user_payload_hash(),
        *init.pending.th_pre(),
        zeroize::Zeroizing::new(*init.pending.pre_master_secret()),
        zeroize::Zeroizing::new(*init.pending.dk_a1_seed()),
    )
    .unwrap();
    let alice_done = restored_init_pending
        .complete_challenge(&alice.ik_kem_sk, &ch.challenge)
        .unwrap();

    let restored_resp_pending = x3dh::PendingResponderChallenge::from_parts(
        *ch.pending.handshake_id(),
        ch.pending.sender_account_id(),
        *ch.pending.transcript_hash_auth(),
        zeroize::Zeroizing::new(*ch.pending.expected_confirm_tag_a()),
        ch.pending.user_payload().to_vec(),
        ch.pending.prekey_record().clone(),
    )
    .unwrap();
    let accepted = restored_resp_pending
        .verify_confirm(&alice_done.confirm)
        .unwrap();
    let confirmed = bob_prekeys.confirm(accepted).unwrap();
    assert_eq!(confirmed.into_user_payload(), b"real hello");
}
