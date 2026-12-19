//! Deterministic KATs, delegation-certificate anti-equivocation tests, and RFC 9162 `SHA-512`
//! Merkle tree edge-case tests for `pq_identity`.

use pq_identity::{
    ACCOUNT_ID_DOMAIN, AccountId, CERT_BODY_LENGTH, CERT_DIGEST_DOMAIN, CERT_RENEWAL_AGE_MS,
    CertPinOutcome, DEFAULT_CERT_TTL_MS, DELEGATION_CERT_CONTEXT, DELEGATION_CERT_VERSION,
    DelegationCert, DelegationCertBody, Error, IK_KEM_PUBLIC_KEY_LENGTH,
    IK_KEM_SECRET_KEY_SEED_LENGTH, IkKemSecretKey, MAX_CERT_TTL_MS, MAX_CLOCK_SKEW_MS,
    MAX_CONTEXT_LENGTH, MAX_OPK_BATCH_SIZE, MAX_SAFE_INTEGER, MERKLE_HASH_LENGTH,
    MERKLE_LEAF_PREFIX, MERKLE_NODE_PREFIX, MIN_INITIAL_RUNWAY_MS, ML_KEM_1024_EK_LENGTH,
    OP_PUBLIC_KEY_LENGTH, OP_SECRET_KEY_SEED_LENGTH, OP_SIGNATURE_LENGTH, OPK_BATCH_SIGN_CONTEXT,
    OPK_ID_DOMAIN, OpPublicKey, OpSecretKey, OpkMerkleProof, OpkMerkleTree, PEER_SLOT_KEY_INFO,
    ROOT_SECRET_KEY_LENGTH, ROOT_SIGNATURE_LENGTH, RootSecretKey, SPK_ID_DOMAIN, SPK_SIGN_CONTEXT,
    derive_peer_slot_key, expected_proof_len, merkle_node_hash, mth_from_leaf_hashes,
    opk_batch_signing_bytes, opk_id, opk_leaf_hash, opk_leaf_hash_from_ek, spk_id,
    spk_signing_bytes, validate_cert_body_bytes, validate_cert_body_bytes_for_root,
    verify_opk_batch_claim,
};
#[cfg(feature = "serde")]
use pq_identity::{CertPin, IkKemPublicKey, RootPublicKey, RootSignature};
use sha2::{Digest, Sha512};

fn deterministic_root_key(tag: u8) -> RootSecretKey {
    let sk_seed = [tag; 32];
    let sk_prf = [tag.wrapping_add(1); 32];
    let pk_seed = [tag.wrapping_add(2); 32];
    RootSecretKey::from_seeds(&sk_seed, &sk_prf, &pk_seed)
}

fn deterministic_op_key(tag: u8) -> OpSecretKey {
    OpSecretKey::from_seed(&[tag; OP_SECRET_KEY_SEED_LENGTH])
}

fn deterministic_ik_kem_key(tag: u8) -> IkKemSecretKey {
    IkKemSecretKey::from_seed(&[tag; IK_KEM_SECRET_KEY_SEED_LENGTH])
}

fn fake_kem_ek(tag: u8) -> [u8; ML_KEM_1024_EK_LENGTH] {
    let mut ek = [0u8; ML_KEM_1024_EK_LENGTH];
    for (i, b) in ek.iter_mut().enumerate() {
        *b = tag.wrapping_mul(31).wrapping_add((i % 251) as u8);
    }
    ek
}

/// Independent RFC 9162 §2.1.3.2 iterative inclusion-proof verifier using the standard `(fn, sn)`
/// bit algorithm, used to cross-check our recursive implementation across all `N in 1..=64`.
fn rfc9162_iterative_root(
    leaf_hash: &[u8; MERKLE_HASH_LENGTH],
    leaf_index: u32,
    leaf_count: u32,
    siblings: &[[u8; MERKLE_HASH_LENGTH]],
) -> Option<[u8; MERKLE_HASH_LENGTH]> {
    if leaf_count == 0 || leaf_index >= leaf_count {
        return None;
    }
    let mut fn_idx = leaf_index;
    let mut sn = leaf_count - 1;
    let mut r = *leaf_hash;
    for p in siblings {
        if sn == 0 {
            return None;
        }
        if (fn_idx & 1) == 1 || fn_idx == sn {
            r = merkle_node_hash(p, &r);
            while fn_idx != 0 && (fn_idx & 1) == 0 {
                fn_idx >>= 1;
                sn >>= 1;
            }
        } else {
            r = merkle_node_hash(&r, p);
        }
        fn_idx >>= 1;
        sn >>= 1;
    }
    if sn == 0 { Some(r) } else { None }
}

#[test]
fn root_key_kat_hedged_signing_and_validation() {
    let sk_seed = [0x11u8; 32];
    let sk_prf = [0x22u8; 32];
    let pk_seed = [0x33u8; 32];
    let root_sk = RootSecretKey::from_seeds(&sk_seed, &sk_prf, &pk_seed);
    let root_pk = root_sk.public_key();

    // Verify exact key lengths and secret-key roundtrip.
    let sk_bytes = root_sk.to_bytes();
    assert_eq!(sk_bytes.len(), ROOT_SECRET_KEY_LENGTH);
    assert_eq!(&sk_bytes[..32], &sk_seed);
    assert_eq!(&sk_bytes[32..64], &sk_prf);
    assert_eq!(&sk_bytes[64..96], &pk_seed);
    assert_eq!(&sk_bytes[64..128], root_pk.as_bytes());
    let restored = RootSecretKey::from_bytes(sk_bytes.as_slice()).expect("valid root_sk bytes");
    assert_eq!(restored, root_sk);
    assert_eq!(restored.public_key(), root_pk);

    // Corrupted `pk_root` inside 128-byte secret key MUST be rejected.
    let mut corrupted = *sk_bytes;
    corrupted[127] ^= 0x01;
    assert_eq!(
        RootSecretKey::from_bytes(&corrupted).unwrap_err(),
        Error::InvalidRootSecretKey
    );
    assert_eq!(
        RootSecretKey::from_bytes(&sk_bytes[..127]).unwrap_err(),
        Error::InvalidRootSecretKey
    );

    // Independent `AccountId` check against spec equation and pinned golden vector.
    let expected_aid_full = Sha512::new()
        .chain_update(ACCOUNT_ID_DOMAIN)
        .chain_update(root_pk.as_bytes())
        .finalize();
    assert_eq!(root_pk.account_id().as_bytes(), &expected_aid_full[..32]);
    assert_eq!(root_sk.account_id(), root_pk.account_id());
    assert_eq!(
        const_hex::encode(root_pk.as_bytes()),
        "3333333333333333333333333333333333333333333333333333333333333333f2d27d3d1b8de2b9e5499b41674d290731fa04a94b38260b1e90eeecd06b67d9"
    );
    assert_eq!(
        root_pk.account_id().to_string(),
        "b88d3248c7a0561feb119a4b870abf1d46922b5423514e633dd8ef97d6ea74ca"
    );

    // Deterministic KAT signing with fixed randomizer vs deterministic mode (`None`).
    let msg = b"ratchetx2 v3 slh-dsa kat message";
    let ctx = DELEGATION_CERT_CONTEXT;
    let fixed_rand = [0xA5u8; 32];
    let sig_det_1 = root_sk
        .sign_with_opt_rand(ctx, msg, None)
        .expect("deterministic slh sign");
    let sig_det_2 = root_sk
        .sign_with_opt_rand(ctx, msg, None)
        .expect("deterministic slh sign repeat");
    assert_eq!(sig_det_1, sig_det_2);
    assert_eq!(sig_det_1.as_slice().len(), ROOT_SIGNATURE_LENGTH);
    root_pk
        .verify(ctx, msg, sig_det_1.as_slice())
        .expect("deterministic sig verifies");

    let sig_fixed_1 = root_sk
        .sign_with_opt_rand(ctx, msg, Some(&fixed_rand))
        .expect("fixed-rand slh sign");
    let sig_fixed_2 = root_sk
        .sign_with_opt_rand(ctx, msg, Some(&fixed_rand))
        .expect("fixed-rand slh sign repeat");
    assert_eq!(sig_fixed_1, sig_fixed_2);
    assert_ne!(sig_fixed_1, sig_det_1);
    root_pk
        .verify(ctx, msg, sig_fixed_1.as_slice())
        .expect("fixed-rand sig verifies");

    // Hedged signing MUST produce distinct valid signatures over identical `(ctx, msg)`.
    let hedged_1 = root_sk.try_sign(ctx, msg).expect("hedged slh sign 1");
    let hedged_2 = root_sk.try_sign(ctx, msg).expect("hedged slh sign 2");
    assert_ne!(hedged_1, hedged_2);
    root_pk
        .verify(ctx, msg, hedged_1.as_slice())
        .expect("hedged sig 1 verifies");
    root_pk
        .verify(ctx, msg, hedged_2.as_slice())
        .expect("hedged sig 2 verifies");

    // FIPS 205 context domain separation and 255-byte limit.
    assert_eq!(
        root_pk
            .verify(b"ratchetx2.delegation.v2", msg, hedged_1.as_slice())
            .unwrap_err(),
        Error::Signature
    );
    assert_eq!(
        root_pk.verify(b"", msg, hedged_1.as_slice()).unwrap_err(),
        Error::Signature
    );
    let max_ctx = [b'c'; MAX_CONTEXT_LENGTH];
    let max_ctx_sig = root_sk
        .sign_with_opt_rand(&max_ctx, msg, None)
        .expect("255-byte ctx succeeds");
    root_pk
        .verify(&max_ctx, msg, max_ctx_sig.as_slice())
        .expect("255-byte ctx verifies");
    let over_ctx = [b'c'; MAX_CONTEXT_LENGTH + 1];
    assert_eq!(
        root_sk.try_sign(&over_ctx, msg).unwrap_err(),
        Error::ContextTooLong
    );
    assert_eq!(
        root_pk
            .verify(&over_ctx, msg, hedged_1.as_slice())
            .unwrap_err(),
        Error::ContextTooLong
    );

    // Tampered signature, tampered message, wrong key, wrong signature length.
    let mut bad_sig = hedged_1.to_vec();
    bad_sig[1234] ^= 0x80;
    assert_eq!(
        root_pk.verify(ctx, msg, &bad_sig).unwrap_err(),
        Error::Signature
    );
    assert_eq!(
        root_pk
            .verify(ctx, b"tampered", hedged_1.as_slice())
            .unwrap_err(),
        Error::Signature
    );
    assert_eq!(
        root_pk
            .verify(ctx, msg, &bad_sig[..ROOT_SIGNATURE_LENGTH - 1])
            .unwrap_err(),
        Error::InvalidSignature
    );
    let other_pk = deterministic_root_key(0x77).public_key();
    assert_eq!(
        other_pk.verify(ctx, msg, hedged_1.as_slice()).unwrap_err(),
        Error::Signature
    );

    // Debug impl MUST redact secret key material.
    let debug_str = format!("{root_sk:?}");
    assert!(!debug_str.contains("1111"));
    assert!(debug_str.contains("RootSecretKey"));
}

#[test]
fn op_key_kat_hedged_signing_and_context_separation() {
    let seed = [0x42u8; OP_SECRET_KEY_SEED_LENGTH];
    let op_sk = OpSecretKey::from_seed(&seed);
    assert_eq!(*op_sk.to_seed(), seed);
    let op_pk = op_sk.public_key();
    assert_eq!(op_pk.as_slice().len(), OP_PUBLIC_KEY_LENGTH);

    // Reconstructed from raw bytes matches precomputed public key.
    let restored_pk = OpPublicKey::from_slice(op_pk.as_slice()).expect("valid op_pk");
    assert_eq!(restored_pk, op_pk);
    assert_eq!(
        OpPublicKey::from_slice(&op_pk.as_slice()[..OP_PUBLIC_KEY_LENGTH - 1]).unwrap_err(),
        Error::InvalidOpPublicKey
    );
    assert_eq!(
        OpSecretKey::from_seed_slice(&[0u8; 31]).unwrap_err(),
        Error::InvalidOpSecretKey
    );

    let msg = b"pqake v3 operational signing kat";
    let ctx = SPK_SIGN_CONTEXT;

    // Deterministic & fixed-randomizer repeatability.
    let det_1 = op_sk
        .sign_with_randomizer(ctx, msg, None)
        .expect("det ml-dsa");
    let det_2 = op_sk
        .sign_with_randomizer(ctx, msg, None)
        .expect("det ml-dsa repeat");
    assert_eq!(det_1, det_2);
    assert_eq!(det_1.as_slice().len(), OP_SIGNATURE_LENGTH);
    restored_pk
        .verify(ctx, msg, det_1.as_slice())
        .expect("det ml-dsa verifies");

    let fixed_rnd = [0x99u8; 32];
    let fix_1 = op_sk
        .sign_with_randomizer(ctx, msg, Some(&fixed_rnd))
        .expect("fixed rnd ml-dsa");
    let fix_2 = op_sk
        .sign_with_randomizer(ctx, msg, Some(&fixed_rnd))
        .expect("fixed rnd ml-dsa repeat");
    assert_eq!(fix_1, fix_2);
    assert_ne!(fix_1, det_1);
    restored_pk
        .verify(ctx, msg, fix_1.as_slice())
        .expect("fixed rnd verifies");

    // Hedged signing produces distinct valid signatures.
    let h1 = op_sk.try_sign(ctx, msg).expect("hedged ml-dsa 1");
    let h2 = op_sk.try_sign(ctx, msg).expect("hedged ml-dsa 2");
    assert_ne!(h1, h2);
    restored_pk
        .verify(ctx, msg, h1.as_slice())
        .expect("hedged 1 verifies");
    restored_pk
        .verify(ctx, msg, h2.as_slice())
        .expect("hedged 2 verifies");

    // Context domain separation and bounds.
    assert_eq!(
        restored_pk
            .verify(OPK_BATCH_SIGN_CONTEXT, msg, h1.as_slice())
            .unwrap_err(),
        Error::Signature
    );
    assert_eq!(
        restored_pk.verify(b"", msg, h1.as_slice()).unwrap_err(),
        Error::Signature
    );
    let max_ctx = [b'x'; MAX_CONTEXT_LENGTH];
    let max_sig = op_sk.try_sign(&max_ctx, msg).expect("255-byte ctx ok");
    restored_pk
        .verify(&max_ctx, msg, max_sig.as_slice())
        .expect("255-byte ctx verifies");
    let over_ctx = [b'x'; MAX_CONTEXT_LENGTH + 1];
    assert_eq!(
        op_sk.try_sign(&over_ctx, msg).unwrap_err(),
        Error::ContextTooLong
    );
    assert_eq!(
        restored_pk
            .verify(&over_ctx, msg, h1.as_slice())
            .unwrap_err(),
        Error::ContextTooLong
    );

    // Tampering and wrong key.
    let mut bad_sig = h1.to_vec();
    bad_sig[0] ^= 0x01;
    assert!(restored_pk.verify(ctx, msg, &bad_sig).is_err());
    assert_eq!(
        restored_pk
            .verify(ctx, msg, &bad_sig[..OP_SIGNATURE_LENGTH - 1])
            .unwrap_err(),
        Error::InvalidSignature
    );
    let other_pk = deterministic_op_key(0x99).public_key();
    assert_eq!(
        other_pk.verify(ctx, msg, h1.as_slice()).unwrap_err(),
        Error::Signature
    );

    // Debug redacts seed.
    let dbg = format!("{op_sk:?}");
    assert!(!dbg.contains("4242"));
    assert!(dbg.contains("OpSecretKey"));
}

#[test]
fn peer_slot_key_derivation_and_domain_binding() {
    assert_eq!(derive_peer_slot_key(&[]).unwrap_err(), Error::EmptySecret);

    let secret_a = [0x5Au8; 32];
    let secret_b = [0x5Bu8; 32];
    let k1 = derive_peer_slot_key(&secret_a).expect("derive peer slot key");
    let k2 = derive_peer_slot_key(&secret_a).expect("deterministic");
    let k_other = derive_peer_slot_key(&secret_b).expect("other secret");
    assert_eq!(*k1, *k2);
    assert_ne!(*k1, *k_other);
    assert_ne!(*k1, [0u8; 32]);

    // Cross-check directly against HKDF-SHA512.
    let hk = hkdf::Hkdf::<Sha512>::new(None, &secret_a);
    let mut expected = [0u8; 32];
    hk.expand(PEER_SLOT_KEY_INFO, &mut expected)
        .expect("expand");
    assert_eq!(*k1, expected);
}

#[test]
fn delegation_cert_canonical_layout_and_cheap_checks_precede_slh_verify() {
    let root_sk = deterministic_root_key(0x10);
    let root_pk = root_sk.public_key();
    let account_id = root_pk.account_id();
    let op_pk = deterministic_op_key(0x20).public_key();
    let ik_kem_sk = deterministic_ik_kem_key(0x21);
    let ik_kem_pk = ik_kem_sk.public_key();

    // Verify IkKemSecretKey / IkKemPublicKey roundtrip.
    let (ct, ss_enc) = ik_kem_pk.encapsulate().expect("ik kem encapsulate");
    let ss_dec = ik_kem_sk
        .decapsulate(ct.as_slice())
        .expect("ik kem decapsulate");
    assert_eq!(ss_enc.as_slice(), ss_dec.as_slice());

    let issued_at: u64 = 1_750_000_000_000;
    let expires_at = issued_at + DEFAULT_CERT_TTL_MS;
    let cert_seq = 7u64;

    let body =
        DelegationCertBody::new(root_pk, &op_pk, &ik_kem_pk, cert_seq, issued_at, expires_at)
            .expect("valid cert body");
    let body_bytes = body.to_body_bytes();
    assert_eq!(body_bytes.len(), CERT_BODY_LENGTH);
    assert_eq!(&body_bytes[0..4], &DELEGATION_CERT_VERSION.to_be_bytes());
    assert_eq!(&body_bytes[4..68], root_pk.as_bytes());
    assert_eq!(&body_bytes[68..2660], op_pk.as_slice());
    assert_eq!(&body_bytes[2660..4228], ik_kem_pk.as_slice());
    assert_eq!(&body_bytes[4228..4236], &cert_seq.to_be_bytes());
    assert_eq!(&body_bytes[4236..4244], &issued_at.to_be_bytes());
    assert_eq!(&body_bytes[4244..4252], &expires_at.to_be_bytes());

    // Malformed ML-KEM-1024 modulus in cert_body_bytes rejected cheaply.
    let mut bad_body_bytes = *body_bytes;
    bad_body_bytes[2660..2663].copy_from_slice(&[0xFF, 0xFF, 0xFF]);
    assert_eq!(
        validate_cert_body_bytes(bad_body_bytes.as_slice()).unwrap_err(),
        Error::InvalidKemPublicKey
    );

    let reparsed = validate_cert_body_bytes(body_bytes.as_slice()).expect("reparse body");
    assert_eq!(reparsed, body);
    validate_cert_body_bytes_for_root(body_bytes.as_slice(), &root_pk).expect("root matches");
    let other_root = deterministic_root_key(0x99).public_key();
    assert_eq!(
        validate_cert_body_bytes_for_root(body_bytes.as_slice(), &other_root).unwrap_err(),
        Error::RootKeyMismatch
    );

    // Build a cert with a GARBAGE signature (`[0u8; 49856]`) so ANY call that reaches SLH-DSA
    // verification returns `Error::Signature`; therefore every cheap error returned proves the
    // cheap check ran BEFORE `SLH-DSA` verify!
    let zero_sig = vec![0u8; ROOT_SIGNATURE_LENGTH];

    // 1. Unsupported version.
    for bad_ver in [0u32, 1, 2, 4, u32::MAX] {
        let cert = DelegationCert::from_raw_parts(
            bad_ver,
            root_pk.as_bytes(),
            op_pk.as_slice(),
            ik_kem_pk.as_slice(),
            cert_seq,
            issued_at,
            expires_at,
            &zero_sig,
        )
        .expect("raw parts");
        assert_eq!(
            cert.verify_signature(),
            Err(Error::UnsupportedCertVersion(bad_ver))
        );
        assert_eq!(
            cert.verify_live(
                &account_id,
                Some(&root_pk),
                None,
                issued_at,
                MAX_CLOCK_SKEW_MS
            )
            .unwrap_err(),
            Error::UnsupportedCertVersion(bad_ver)
        );
    }

    // 2. Out-of-range `cert_seq`.
    for bad_seq in [0u64, MAX_SAFE_INTEGER + 1, u64::MAX] {
        let cert = DelegationCert::from_raw_parts(
            DELEGATION_CERT_VERSION,
            root_pk.as_bytes(),
            op_pk.as_slice(),
            ik_kem_pk.as_slice(),
            bad_seq,
            issued_at,
            expires_at,
            &zero_sig,
        )
        .expect("raw parts");
        assert_eq!(cert.verify_signature(), Err(Error::InvalidCertSeq));
        assert_eq!(
            cert.verify_live(&account_id, None, None, issued_at, MAX_CLOCK_SKEW_MS)
                .unwrap_err(),
            Error::InvalidCertSeq
        );
    }

    // 3. Invalid `issued_at` / `expires_at` bounds.
    let bad_times = [
        (0, expires_at),
        (issued_at, issued_at),
        (issued_at, issued_at - 1),
        (MAX_SAFE_INTEGER, MAX_SAFE_INTEGER + 1),
        (MAX_SAFE_INTEGER + 1, MAX_SAFE_INTEGER + 2),
    ];
    for (bad_iss, bad_exp) in bad_times {
        let cert = DelegationCert::from_raw_parts(
            DELEGATION_CERT_VERSION,
            root_pk.as_bytes(),
            op_pk.as_slice(),
            ik_kem_pk.as_slice(),
            cert_seq,
            bad_iss,
            bad_exp,
            &zero_sig,
        )
        .expect("raw parts");
        assert_eq!(cert.verify_signature(), Err(Error::InvalidCertValidity));
        assert_eq!(
            cert.verify_live(&account_id, None, None, issued_at, MAX_CLOCK_SKEW_MS)
                .unwrap_err(),
            Error::InvalidCertValidity
        );
    }

    // 4. TTL > 95 days rejected cheaply; exact 95 days passes cheap checks and hits SLH verify.
    let too_long_cert = DelegationCert::from_raw_parts(
        DELEGATION_CERT_VERSION,
        root_pk.as_bytes(),
        op_pk.as_slice(),
        ik_kem_pk.as_slice(),
        cert_seq,
        issued_at,
        issued_at + MAX_CERT_TTL_MS + 1,
        &zero_sig,
    )
    .expect("raw parts");
    assert_eq!(too_long_cert.verify_signature(), Err(Error::CertTtlTooLong));
    assert_eq!(
        too_long_cert
            .verify_live(&account_id, None, None, issued_at, MAX_CLOCK_SKEW_MS)
            .unwrap_err(),
        Error::CertTtlTooLong
    );

    let exact_95d = DelegationCert::from_raw_parts(
        DELEGATION_CERT_VERSION,
        root_pk.as_bytes(),
        op_pk.as_slice(),
        ik_kem_pk.as_slice(),
        cert_seq,
        issued_at,
        issued_at + MAX_CERT_TTL_MS,
        &zero_sig,
    )
    .expect("raw parts");
    assert_eq!(
        exact_95d
            .verify_live(&account_id, None, None, issued_at, MAX_CLOCK_SKEW_MS)
            .unwrap_err(),
        Error::Signature
    );

    // 4b. Invalid ML-KEM-1024 modulus in `ik_kem_pk` rejected cheaply before SLH verify.
    let bad_ik_kem = [0xFFu8; IK_KEM_PUBLIC_KEY_LENGTH];
    let bad_kem_cert = DelegationCert::from_raw_parts(
        DELEGATION_CERT_VERSION,
        root_pk.as_bytes(),
        op_pk.as_slice(),
        &bad_ik_kem,
        cert_seq,
        issued_at,
        expires_at,
        &zero_sig,
    )
    .expect("raw parts");
    assert_eq!(
        bad_kem_cert.verify_signature(),
        Err(Error::InvalidKemPublicKey)
    );

    // 5. AccountId / RootPublicKey mismatch rejected cheaply.
    let valid_shape_bad_sig = DelegationCert::from_raw_parts(
        DELEGATION_CERT_VERSION,
        root_pk.as_bytes(),
        op_pk.as_slice(),
        ik_kem_pk.as_slice(),
        cert_seq,
        issued_at,
        expires_at,
        &zero_sig,
    )
    .expect("raw parts");
    let wrong_aid = other_root.account_id();
    assert_eq!(
        valid_shape_bad_sig
            .verify_live(&wrong_aid, None, None, issued_at, MAX_CLOCK_SKEW_MS)
            .unwrap_err(),
        Error::AccountIdMismatch
    );
    assert_eq!(
        valid_shape_bad_sig
            .verify_live(
                &account_id,
                Some(&other_root),
                None,
                issued_at,
                MAX_CLOCK_SKEW_MS
            )
            .unwrap_err(),
        Error::RootKeyMismatch
    );

    // 6. Live freshness exact boundaries (all rejected cheaply before SLH verify).
    // Not yet valid: `issued_at > server_now + skew`.
    assert_eq!(
        valid_shape_bad_sig
            .verify_live(
                &account_id,
                None,
                None,
                issued_at - MAX_CLOCK_SKEW_MS - 1,
                MAX_CLOCK_SKEW_MS
            )
            .unwrap_err(),
        Error::CertNotYetValid
    );
    // Exact boundary `issued_at == server_now + skew` passes freshness -> hits SLH verify.
    assert_eq!(
        valid_shape_bad_sig
            .verify_live(
                &account_id,
                None,
                None,
                issued_at - MAX_CLOCK_SKEW_MS,
                MAX_CLOCK_SKEW_MS
            )
            .unwrap_err(),
        Error::Signature
    );
    // Live expired: `server_now - skew < expires_at` => expired at `server_now == expires_at + skew`.
    assert_eq!(
        valid_shape_bad_sig
            .verify_live(
                &account_id,
                None,
                None,
                expires_at + MAX_CLOCK_SKEW_MS,
                MAX_CLOCK_SKEW_MS
            )
            .unwrap_err(),
        Error::CertExpired
    );
    // One ms earlier (`expires_at + skew - 1`) passes freshness -> hits SLH verify.
    assert_eq!(
        valid_shape_bad_sig
            .verify_live(
                &account_id,
                None,
                None,
                expires_at + MAX_CLOCK_SKEW_MS - 1,
                MAX_CLOCK_SKEW_MS
            )
            .unwrap_err(),
        Error::Signature
    );

    // 7. Enqueue freshness exact boundaries (`enqueued_at <= expires_at + skew` is inclusive).
    assert_eq!(
        valid_shape_bad_sig
            .verify_for_initial(
                &account_id,
                None,
                None,
                expires_at + MAX_CLOCK_SKEW_MS,
                0,
                None,
                MAX_CLOCK_SKEW_MS
            )
            .unwrap_err(),
        Error::Signature
    );
    assert_eq!(
        valid_shape_bad_sig
            .verify_for_initial(
                &account_id,
                None,
                None,
                expires_at + MAX_CLOCK_SKEW_MS + 1,
                0,
                None,
                MAX_CLOCK_SKEW_MS
            )
            .unwrap_err(),
        Error::CertExpired
    );

    // 8. Renewal and initial-runway helpers.
    assert!(!valid_shape_bad_sig.needs_renewal(issued_at + CERT_RENEWAL_AGE_MS - 1));
    assert!(valid_shape_bad_sig.needs_renewal(issued_at + CERT_RENEWAL_AGE_MS));
    assert!(valid_shape_bad_sig.has_initial_runway(expires_at - MIN_INITIAL_RUNWAY_MS));
    assert!(!valid_shape_bad_sig.has_initial_runway(expires_at - MIN_INITIAL_RUNWAY_MS + 1));
}

#[test]
fn delegation_cert_full_crypto_lifecycle_anti_equivocation_and_revocation() {
    let root_sk = deterministic_root_key(0x31);
    let root_pk = root_sk.public_key();
    let account_id = root_pk.account_id();

    let op1 = deterministic_op_key(0x01).public_key();
    let op2 = deterministic_op_key(0x02).public_key();
    let ik1 = deterministic_ik_kem_key(0x03).public_key();
    let ik2 = deterministic_ik_kem_key(0x04).public_key();

    let t0: u64 = 1_760_000_000_000;
    let cert1 =
        DelegationCert::sign_with_default_ttl(&root_sk, &op1, &ik1, 1, t0).expect("sign cert1");

    // Verify independent digest formulas match spec §3.2 verbatim.
    let expected_body_digest = Sha512::digest(cert1.cert_body_bytes().as_slice());
    assert_eq!(cert1.cert_body_digest(), expected_body_digest.as_slice());

    let expected_cert_digest = Sha512::new()
        .chain_update(CERT_DIGEST_DOMAIN)
        .chain_update(cert1.cert_body_bytes().as_slice())
        .chain_update(cert1.signature().as_slice())
        .finalize();
    assert_eq!(cert1.cert_digest(), expected_cert_digest.as_slice());

    // First live verification establishes pin1.
    let pin1 = match cert1
        .verify_live(
            &account_id,
            Some(&root_pk),
            None,
            t0 + 1_000,
            MAX_CLOCK_SKEW_MS,
        )
        .expect("cert1 verifies")
    {
        CertPinOutcome::Advance(pin) => pin,
        other => panic!("expected Advance, got {other:?}"),
    };
    assert_eq!(pin1.highest_cert_seq, 1);
    assert_eq!(pin1.cert_body_digest, cert1.cert_body_digest());

    // Idempotent retry with identical cert returns Unchanged.
    assert_eq!(
        cert1
            .verify_live(
                &account_id,
                Some(&root_pk),
                Some(&pin1),
                t0 + 2_000,
                MAX_CLOCK_SKEW_MS
            )
            .expect("idempotent cert1"),
        CertPinOutcome::Unchanged
    );

    // Equivocation A: same `cert_seq = 1` with DIFFERENT `op_pk` (validly signed by `root_sk`!).
    let equiv_op =
        DelegationCert::sign_with_default_ttl(&root_sk, &op2, &ik1, 1, t0).expect("sign equiv op");
    assert_eq!(
        equiv_op
            .verify_live(
                &account_id,
                Some(&root_pk),
                Some(&pin1),
                t0 + 2_000,
                MAX_CLOCK_SKEW_MS
            )
            .unwrap_err(),
        Error::CertEquivocation { cert_seq: 1 }
    );

    // Equivocation A2: same `cert_seq = 1`, SAME `op_pk`, DIFFERENT `ik_kem_pk`.
    let equiv_ik =
        DelegationCert::sign_with_default_ttl(&root_sk, &op1, &ik2, 1, t0).expect("sign equiv ik");
    assert_eq!(
        equiv_ik
            .verify_live(
                &account_id,
                Some(&root_pk),
                Some(&pin1),
                t0 + 2_000,
                MAX_CLOCK_SKEW_MS
            )
            .unwrap_err(),
        Error::CertEquivocation { cert_seq: 1 }
    );

    // Equivocation B (silent validity-date equivocation): same `cert_seq = 1`, SAME `op_pk` &
    // `ik_kem_pk`, `expires_at` shifted by +1 ms (validly signed by `root_sk`!).
    let equiv_date =
        DelegationCert::sign(&root_sk, &op1, &ik1, 1, t0, t0 + DEFAULT_CERT_TTL_MS + 1)
            .expect("sign equiv date");
    assert_eq!(
        equiv_date
            .verify_live(
                &account_id,
                Some(&root_pk),
                Some(&pin1),
                t0 + 2_000,
                MAX_CLOCK_SKEW_MS
            )
            .unwrap_err(),
        Error::CertEquivocation { cert_seq: 1 }
    );

    // Graceful rotation to `cert_seq = 2` at `t1`.
    let t1 = t0 + 50 * 86_400_000;
    let cert2 =
        DelegationCert::sign_with_default_ttl(&root_sk, &op2, &ik2, 2, t1).expect("sign cert2");
    let pin2 = match cert2
        .verify_live(
            &account_id,
            Some(&root_pk),
            Some(&pin1),
            t1 + 1_000,
            MAX_CLOCK_SKEW_MS,
        )
        .expect("cert2 advances pin")
    {
        CertPinOutcome::Advance(pin) => pin,
        other => panic!("expected Advance, got {other:?}"),
    };
    assert_eq!(pin2.highest_cert_seq, 2);

    // Rollback to `cert1` on live RPC MUST be rejected.
    assert_eq!(
        cert1
            .verify_live(
                &account_id,
                Some(&root_pk),
                Some(&pin2),
                t1 + 1_000,
                MAX_CLOCK_SKEW_MS
            )
            .unwrap_err(),
        Error::CertRollback { seen: 1, pinned: 2 }
    );

    // Rollback to `cert1` on InitialMessageV3 WITHOUT `superseded_at` MUST be rejected.
    assert_eq!(
        cert1
            .verify_for_initial(
                &account_id,
                Some(&root_pk),
                Some(&pin2),
                t1 - 10_000,
                0,
                None,
                MAX_CLOCK_SKEW_MS,
            )
            .unwrap_err(),
        Error::CertRollback { seen: 1, pinned: 2 }
    );

    // Verified pre-`superseded_at` in-flight initial using `cert1` IS accepted without downgrading pin2.
    assert_eq!(
        cert1
            .verify_for_initial(
                &account_id,
                Some(&root_pk),
                Some(&pin2),
                t1 - 10_000,
                0,
                Some(t1),
                MAX_CLOCK_SKEW_MS,
            )
            .expect("in-flight pre-superseded initial accepted"),
        CertPinOutcome::SupersededAccepted
    );
    // Exact boundary `enqueued_at == superseded_at + skew` is accepted; `+ 1` is rejected.
    assert_eq!(
        cert1
            .verify_for_initial(
                &account_id,
                Some(&root_pk),
                Some(&pin2),
                t1 + MAX_CLOCK_SKEW_MS,
                0,
                Some(t1),
                MAX_CLOCK_SKEW_MS,
            )
            .expect("boundary superseded initial accepted"),
        CertPinOutcome::SupersededAccepted
    );
    assert_eq!(
        cert1
            .verify_for_initial(
                &account_id,
                Some(&root_pk),
                Some(&pin2),
                t1 + MAX_CLOCK_SKEW_MS + 1,
                0,
                Some(t1),
                MAX_CLOCK_SKEW_MS,
            )
            .unwrap_err(),
        Error::CertSuperseded
    );

    // Compromise revocation (`revoked_before_seq = 2`) rejects `cert1` EVEN for pre-`superseded_at`
    // in-flight initials!
    assert_eq!(
        cert1
            .verify_for_initial(
                &account_id,
                Some(&root_pk),
                Some(&pin2),
                t1 - 10_000,
                2,
                Some(t1),
                MAX_CLOCK_SKEW_MS,
            )
            .unwrap_err(),
        Error::CertRevoked
    );
}

#[test]
fn rfc9162_merkle_tree_edge_cases_and_exhaustive_crosscheck() {
    // 1. `spk_id` vs `opk_id` domain separation and length validation.
    let ek0 = fake_kem_ek(1);
    let sid = spk_id(&ek0).expect("spk_id");
    let oid = opk_id(&ek0).expect("opk_id");
    assert_ne!(sid, oid);
    assert_eq!(
        sid,
        Sha512::new()
            .chain_update(SPK_ID_DOMAIN)
            .chain_update(ek0)
            .finalize()
            .as_slice()
    );
    assert_eq!(
        oid,
        Sha512::new()
            .chain_update(OPK_ID_DOMAIN)
            .chain_update(ek0)
            .finalize()
            .as_slice()
    );
    assert_eq!(
        spk_id(&ek0[..1567]).unwrap_err(),
        Error::InvalidKemPublicKey
    );
    assert_eq!(
        opk_id(&ek0[..1567]).unwrap_err(),
        Error::InvalidKemPublicKey
    );

    // 2. Batch size bounds (`0` and `65` rejected).
    let empty: &[[u8; ML_KEM_1024_EK_LENGTH]] = &[];
    assert_eq!(
        OpkMerkleTree::from_opk_eks(empty).unwrap_err(),
        Error::InvalidMerkleBatchSize(0)
    );
    let too_many: Vec<_> = (0..=MAX_OPK_BATCH_SIZE)
        .map(|i| fake_kem_ek(i as u8))
        .collect();
    assert_eq!(
        OpkMerkleTree::from_opk_eks(&too_many).unwrap_err(),
        Error::InvalidMerkleBatchSize(65)
    );

    // 3. Explicit RFC 9162 hand-derived formulas for N = 1, 2, 3, 4, 5, 7, 64.
    let all_eks: Vec<_> = (0..MAX_OPK_BATCH_SIZE)
        .map(|i| fake_kem_ek(i as u8 + 1))
        .collect();
    let leaf = |i: usize| -> [u8; MERKLE_HASH_LENGTH] {
        let id = opk_id(&all_eks[i]).unwrap();
        let digest = Sha512::new()
            .chain_update([MERKLE_LEAF_PREFIX])
            .chain_update((i as u32).to_be_bytes())
            .chain_update(id)
            .chain_update(all_eks[i])
            .finalize();
        let mut out = [0u8; 64];
        out.copy_from_slice(digest.as_slice());
        out
    };
    let node = |l: &[u8; 64], r: &[u8; 64]| -> [u8; 64] {
        let digest = Sha512::new()
            .chain_update([MERKLE_NODE_PREFIX])
            .chain_update(l)
            .chain_update(r)
            .finalize();
        let mut out = [0u8; 64];
        out.copy_from_slice(digest.as_slice());
        out
    };

    // N = 1: root == leaf[0], empty proof.
    let t1 = OpkMerkleTree::from_opk_eks(&all_eks[..1]).unwrap();
    assert_eq!(t1.root(), leaf(0));
    let p1 = t1.proof(0).unwrap();
    assert!(p1.siblings.is_empty());
    p1.verify_opk(&all_eks[0], None, &t1.root()).unwrap();
    assert_eq!(
        t1.proof(1).unwrap_err(),
        Error::InvalidMerkleLeafIndex {
            leaf_index: 1,
            leaf_count: 1
        }
    );

    // N = 2: H(0, 1).
    let t2 = OpkMerkleTree::from_opk_eks(&all_eks[..2]).unwrap();
    let h01 = node(&leaf(0), &leaf(1));
    assert_eq!(t2.root(), h01);

    // N = 3 (unbalanced, k = 2): H(H(0, 1), 2).
    let t3 = OpkMerkleTree::from_opk_eks(&all_eks[..3]).unwrap();
    assert_eq!(t3.root(), node(&h01, &leaf(2)));
    assert_eq!(t3.proof(0).unwrap().siblings.len(), 2);
    assert_eq!(t3.proof(1).unwrap().siblings.len(), 2);
    assert_eq!(t3.proof(2).unwrap().siblings.len(), 1);
    assert_eq!(t3.proof(2).unwrap().siblings, vec![h01]);

    // N = 4: H(H(0, 1), H(2, 3)).
    let t4 = OpkMerkleTree::from_opk_eks(&all_eks[..4]).unwrap();
    let h23 = node(&leaf(2), &leaf(3));
    let h03 = node(&h01, &h23);
    assert_eq!(t4.root(), h03);

    // N = 5 (unbalanced, k = 4): H(H(0..4), 4).
    let t5 = OpkMerkleTree::from_opk_eks(&all_eks[..5]).unwrap();
    assert_eq!(t5.root(), node(&h03, &leaf(4)));
    assert_eq!(t5.proof(0).unwrap().siblings, vec![leaf(1), h23, leaf(4)]);
    assert_eq!(t5.proof(4).unwrap().siblings, vec![h03]);

    // N = 7 (unbalanced, k = 4, right subtree n = 3 -> k = 2): H(H(0..4), H(H(4, 5), 6)).
    let t7 = OpkMerkleTree::from_opk_eks(&all_eks[..7]).unwrap();
    let h45 = node(&leaf(4), &leaf(5));
    let h46 = node(&h45, &leaf(6));
    assert_eq!(t7.root(), node(&h03, &h46));
    assert_eq!(t7.proof(6).unwrap().siblings, vec![h45, h03]);

    // 4. Exhaustive check across ALL `N in 1..=64` and ALL `leaf_index in 0..N` (2,080 proofs!):
    //    - Verify `OpkMerkleTree::from_leaf_hashes` matches `from_opk_eks`.
    //    - Verify proof passes `verify_opk`.
    //    - Cross-check root against independent RFC 9162 §2.1.3.2 iterative `(fn, sn)` algorithm.
    for n in 1..=MAX_OPK_BATCH_SIZE {
        let tree = OpkMerkleTree::from_opk_eks(&all_eks[..n]).unwrap();
        let rebuilt = OpkMerkleTree::from_leaf_hashes(tree.leaf_hashes().to_vec()).unwrap();
        assert_eq!(rebuilt.root(), tree.root());
        assert_eq!(
            mth_from_leaf_hashes(tree.leaf_hashes()).unwrap(),
            tree.root()
        );
        for (m, ek) in all_eks.iter().enumerate().take(n) {
            let idx = m as u32;
            let proof = tree.proof(idx).unwrap();
            assert_eq!(
                proof.siblings.len(),
                expected_proof_len(idx, n as u32).unwrap()
            );
            assert!(proof.siblings.len() <= 6);
            let (oid_m, leaf_m) = opk_leaf_hash_from_ek(idx, ek).unwrap();
            let verified_id = proof.verify_opk(ek, Some(&oid_m), &tree.root()).unwrap();
            assert_eq!(verified_id, oid_m);

            let iter_root = rfc9162_iterative_root(&leaf_m, idx, n as u32, &proof.siblings)
                .expect("iterative RFC 9162 verifier accepts valid proof");
            assert_eq!(iter_root, tree.root());
        }
    }

    // 5. Negative / adversarial Merkle proof tests.
    let t64 = OpkMerkleTree::from_opk_eks(&all_eks).unwrap();
    let p_good = t64.proof(37).unwrap();
    assert_eq!(p_good.siblings.len(), 6);

    // Tampered sibling hash.
    let mut p_tampered = p_good.clone();
    p_tampered.siblings[3][0] ^= 0x01;
    assert_eq!(
        p_tampered
            .verify_opk(&all_eks[37], None, &t64.root())
            .unwrap_err(),
        Error::InvalidMerkleProof
    );

    // Wrong leaf key for this proof.
    assert_eq!(
        p_good
            .verify_opk(&all_eks[38], None, &t64.root())
            .unwrap_err(),
        Error::InvalidMerkleProof
    );

    // Wrong `expected_opk_id`.
    let mut bad_oid = opk_id(&all_eks[37]).unwrap();
    bad_oid[0] ^= 0xFF;
    assert_eq!(
        p_good
            .verify_opk(&all_eks[37], Some(&bad_oid), &t64.root())
            .unwrap_err(),
        Error::OpkIdMismatch
    );

    // Truncated proof & overlong proof (including N = 1 with extra sibling).
    let mut p_short = p_good.clone();
    p_short.siblings.pop();
    assert_eq!(
        p_short
            .verify_opk(&all_eks[37], None, &t64.root())
            .unwrap_err(),
        Error::InvalidMerkleProofLength {
            expected: 6,
            actual: 5
        }
    );
    let mut p_long = p_good.clone();
    p_long.siblings.push([0u8; 64]);
    assert_eq!(
        p_long
            .verify_opk(&all_eks[37], None, &t64.root())
            .unwrap_err(),
        Error::InvalidMerkleProofLength {
            expected: 6,
            actual: 7
        }
    );
    let p1_extra = OpkMerkleProof {
        leaf_index: 0,
        leaf_count: 1,
        siblings: vec![[0u8; 64]],
    };
    assert_eq!(
        p1_extra
            .verify_opk(&all_eks[0], None, &t1.root())
            .unwrap_err(),
        Error::InvalidMerkleProofLength {
            expected: 0,
            actual: 1
        }
    );

    // Out-of-bounds leaf index & wrong leaf_count.
    let p_oob = OpkMerkleProof {
        leaf_index: 64,
        leaf_count: 64,
        siblings: vec![[0u8; 64]; 6],
    };
    assert_eq!(
        p_oob.validate_shape().unwrap_err(),
        Error::InvalidMerkleLeafIndex {
            leaf_index: 64,
            leaf_count: 64
        }
    );
    let p_zero_count = OpkMerkleProof {
        leaf_index: 0,
        leaf_count: 0,
        siblings: vec![],
    };
    assert_eq!(
        p_zero_count.validate_shape().unwrap_err(),
        Error::InvalidMerkleBatchSize(0)
    );
    // Unbalanced N = 5: claiming leaf_index = 4 with leaf 0's 3-element proof fails shape check.
    let p5_wrong_depth = OpkMerkleProof {
        leaf_index: 4,
        leaf_count: 5,
        siblings: t5.proof(0).unwrap().siblings,
    };
    assert_eq!(
        p5_wrong_depth.validate_shape().unwrap_err(),
        Error::InvalidMerkleProofLength {
            expected: 1,
            actual: 3
        }
    );

    // Second-preimage check: `0x00` leaf hash != `0x01` internal node hash even on same payload.
    let fake_node_as_leaf = opk_leaf_hash(0, &oid, &ek0).unwrap();
    assert_ne!(fake_node_as_leaf, merkle_node_hash(&oid, &oid));
}

#[test]
fn signed_prekey_and_opk_batch_claim_verification() {
    let root_sk = deterministic_root_key(0x55);
    let account_id = root_sk.account_id();
    let op_sk = deterministic_op_key(0x66);
    let op_pk = op_sk.public_key();

    // SPK signing & verification.
    let generation = 3u64;
    let spk_ek = fake_kem_ek(0xAA);
    let sid = spk_id(&spk_ek).unwrap();
    let spk_msg = spk_signing_bytes(&account_id, generation, &sid, &spk_ek).unwrap();
    assert_eq!(spk_msg.len(), 32 + 8 + 64 + 1568);
    let spk_sig = op_sk.try_sign(SPK_SIGN_CONTEXT, &spk_msg).unwrap();
    op_pk
        .verify(SPK_SIGN_CONTEXT, &spk_msg, spk_sig.as_slice())
        .expect("SPK signature verifies");
    // Context confusion with OPK batch fails.
    assert_eq!(
        op_pk
            .verify(OPK_BATCH_SIGN_CONTEXT, &spk_msg, spk_sig.as_slice())
            .unwrap_err(),
        Error::Signature
    );

    // OPK batch signing & full ClaimBundleV3 verification.
    let opk_eks: Vec<_> = (0..7).map(|i| fake_kem_ek(i + 10)).collect();
    let tree = OpkMerkleTree::from_opk_eks(&opk_eks).unwrap();
    let batch_id = 42u64;
    let batch_msg = opk_batch_signing_bytes(
        &account_id,
        generation,
        batch_id,
        tree.leaf_count(),
        &tree.root(),
    );
    let batch_sig = op_sk.try_sign(OPK_BATCH_SIGN_CONTEXT, &batch_msg).unwrap();

    for (idx, ek) in opk_eks.iter().enumerate() {
        let proof = tree.proof(idx as u32).unwrap();
        let expected_oid = opk_id(ek).unwrap();
        let (verified_oid, verified_root) = verify_opk_batch_claim(
            &op_pk,
            &account_id,
            generation,
            batch_id,
            ek,
            Some(&expected_oid),
            &proof,
            batch_sig.as_slice(),
        )
        .expect("valid OPK batch claim");
        assert_eq!(verified_oid, expected_oid);
        assert_eq!(verified_root, tree.root());
    }

    // Wrong generation, batch_id, or account_id MUST fail signature verification.
    let p2 = tree.proof(2).unwrap();
    assert_eq!(
        verify_opk_batch_claim(
            &op_pk,
            &account_id,
            generation + 1,
            batch_id,
            &opk_eks[2],
            None,
            &p2,
            batch_sig.as_slice(),
        )
        .unwrap_err(),
        Error::Signature
    );
    assert_eq!(
        verify_opk_batch_claim(
            &op_pk,
            &account_id,
            generation,
            batch_id + 1,
            &opk_eks[2],
            None,
            &p2,
            batch_sig.as_slice(),
        )
        .unwrap_err(),
        Error::Signature
    );
    let other_account = AccountId::from_bytes([0xEE; 32]);
    assert_eq!(
        verify_opk_batch_claim(
            &op_pk,
            &other_account,
            generation,
            batch_id,
            &opk_eks[2],
            None,
            &p2,
            batch_sig.as_slice(),
        )
        .unwrap_err(),
        Error::Signature
    );
}

#[cfg(feature = "serde")]
#[test]
fn serde_roundtrips_and_deserialization_validation() {
    let root_sk = deterministic_root_key(0x71);
    let root_pk = root_sk.public_key();
    let aid = root_pk.account_id();
    let op_sk = deterministic_op_key(0x72);
    let op_pk = op_sk.public_key();
    let ik_kem_sk = deterministic_ik_kem_key(0x73);
    let ik_kem_pk = ik_kem_sk.public_key();
    let t0 = 1_760_000_000_000u64;
    let cert = DelegationCert::sign_with_default_ttl(&root_sk, &op_pk, &ik_kem_pk, 1, t0).unwrap();
    let pin = CertPin::from_cert(&cert);
    let tree =
        OpkMerkleTree::from_opk_eks(&[fake_kem_ek(1), fake_kem_ek(2), fake_kem_ek(3)]).unwrap();
    let proof = tree.proof(1).unwrap();

    // Postcard binary roundtrips.
    assert_eq!(
        postcard::from_bytes::<AccountId>(&postcard::to_allocvec(&aid).unwrap()).unwrap(),
        aid
    );
    assert_eq!(
        postcard::from_bytes::<RootPublicKey>(&postcard::to_allocvec(&root_pk).unwrap()).unwrap(),
        root_pk
    );
    assert_eq!(
        postcard::from_bytes::<OpPublicKey>(&postcard::to_allocvec(&op_pk).unwrap()).unwrap(),
        op_pk
    );
    assert_eq!(
        postcard::from_bytes::<IkKemPublicKey>(&postcard::to_allocvec(&ik_kem_pk).unwrap())
            .unwrap(),
        ik_kem_pk
    );
    assert_eq!(
        postcard::from_bytes::<DelegationCert>(&postcard::to_allocvec(&cert).unwrap()).unwrap(),
        cert
    );
    assert_eq!(
        postcard::from_bytes::<CertPin>(&postcard::to_allocvec(&pin).unwrap()).unwrap(),
        pin
    );
    assert_eq!(
        postcard::from_bytes::<OpkMerkleProof>(&postcard::to_allocvec(&proof).unwrap()).unwrap(),
        proof
    );

    // JSON text roundtrips (exercises `visit_seq`).
    assert_eq!(
        serde_json::from_str::<AccountId>(&serde_json::to_string(&aid).unwrap()).unwrap(),
        aid
    );
    assert_eq!(
        serde_json::from_str::<RootPublicKey>(&serde_json::to_string(&root_pk).unwrap()).unwrap(),
        root_pk
    );
    assert_eq!(
        serde_json::from_str::<CertPin>(&serde_json::to_string(&pin).unwrap()).unwrap(),
        pin
    );
    assert_eq!(
        serde_json::from_str::<OpkMerkleProof>(&serde_json::to_string(&proof).unwrap()).unwrap(),
        proof
    );
    assert_eq!(
        serde_json::from_str::<DelegationCert>(&serde_json::to_string(&cert).unwrap()).unwrap(),
        cert
    );

    // Invalid lengths / shapes rejected on deserialize.
    assert!(serde_json::from_str::<AccountId>("[1,2,3]").is_err());
    assert!(serde_json::from_str::<RootPublicKey>("[0]").is_err());
    assert!(
        serde_json::from_str::<OpkMerkleProof>(
            r#"{"leaf_index":0,"leaf_count":1,"siblings":[[0]]}"#
        )
        .is_err()
    );
    // Reject > 6 siblings in bounded deserialization before shape checks (JSON and postcard).
    let seven_siblings: Vec<Vec<u8>> = vec![vec![0xAAu8; 64]; 7];
    let overlong_json = serde_json::json!({
        "leaf_index": 0u32,
        "leaf_count": 64u32,
        "siblings": seven_siblings,
    });
    assert!(serde_json::from_value::<OpkMerkleProof>(overlong_json).is_err());

    let overlong_proof = OpkMerkleProof {
        leaf_index: 0,
        leaf_count: 64,
        siblings: vec![[0xAAu8; 64]; 7],
    };
    let overlong_postcard = postcard::to_allocvec(&overlong_proof).unwrap();
    assert!(postcard::from_bytes::<OpkMerkleProof>(&overlong_postcard).is_err());

    assert!(
        serde_json::from_str::<RootSignature>(&serde_json::to_string(&vec![0u8; 10]).unwrap())
            .is_err()
    );
}

#[test]
fn shared_inventory_primitives_match_wire_commitments() {
    use pq_identity::{BatchDescriptor, KemFingerprint};
    let ek = [17; pq_identity::ML_KEM_1024_EK_LENGTH];
    assert_eq!(
        KemFingerprint::from_ek(&ek).as_bytes().as_slice(),
        Sha512::digest(ek).as_slice()
    );
    assert_ne!(
        KemFingerprint::from_ek(&ek).as_bytes(),
        &pq_identity::spk_id(&ek).unwrap()
    );
    assert_ne!(
        KemFingerprint::from_ek(&ek).as_bytes(),
        &pq_identity::opk_id(&ek).unwrap()
    );
    let batch = BatchDescriptor {
        generation: 1,
        batch_id: 2,
        leaf_count: 3,
        merkle_root: [4; 64],
    };
    let account = AccountId::from_bytes([5; 32]);
    assert_eq!(
        batch.signing_bytes(&account),
        pq_identity::opk_batch_signing_bytes(&account, 1, 2, 3, &[4; 64])
    );
}

#[cfg(feature = "serde")]
#[test]
fn secret_lengths_and_json_merkle_tokens_are_checked() {
    use pq_identity::SecretBytes;
    let secret = SecretBytes::from([173; 32]);
    assert!(!format!("{secret:?}").contains("173"));
    let encoded = postcard::to_allocvec(&secret).unwrap();
    assert_eq!(
        postcard::from_bytes::<SecretBytes<32>>(&encoded)
            .unwrap()
            .as_bytes(),
        secret.as_bytes()
    );
    assert!(postcard::from_bytes::<SecretBytes<31>>(&encoded).is_err());
    assert!(serde_json::from_str::<SecretBytes<32>>("[1,2]").is_err());
    let escaped = r"\u0041".repeat(16_384);
    let proof = format!(r#"{{"leaf_index":0,"leaf_count":2,"siblings":["{escaped}"]}}"#);
    let err = serde_json::from_str::<OpkMerkleProof>(&proof)
        .unwrap_err()
        .to_string();
    assert!(err.contains("numeric array"));
    assert!(err.len() < 128);
    assert!(
        serde_json::from_str::<OpkMerkleProof>(
            r#"{"leaf_index":0,"leaf_count":1,"siblings":[],"extra":1}"#
        )
        .is_err()
    );
}
