//! Native deterministic KAT verification and release timing benchmark for `SLH-DSA-SHA2-256f`
//! and `ML-DSA-87`.

#![cfg(not(target_arch = "wasm32"))]

use std::time::Instant;

use pq_identity::{
    DELEGATION_CERT_CONTEXT, DelegationCert, DelegationCertBody, IkKemSecretKey, MAX_CLOCK_SKEW_MS,
    OpSecretKey, OpkMerkleTree, RootSecretKey, SPK_SIGN_CONTEXT,
};
use sha2::{Digest, Sha512};

const KAT_SK_SEED: [u8; 32] = [0x11; 32];
const KAT_SK_PRF: [u8; 32] = [0x22; 32];
const KAT_PK_SEED: [u8; 32] = [0x33; 32];
const KAT_OP_SEED: [u8; 32] = [0x44; 32];
const KAT_IK_KEM_SEED: [u8; 64] = [0x77; 64];
const KAT_SLH_RAND: [u8; 32] = [0x55; 32];
const KAT_MLDSA_RAND: [u8; 32] = [0x66; 32];
const KAT_ISSUED_AT: u64 = 1_760_000_000_000;

const EXPECTED_ROOT_PK: &str = "3333333333333333333333333333333333333333333333333333333333333333f2d27d3d1b8de2b9e5499b41674d290731fa04a94b38260b1e90eeecd06b67d9";
const EXPECTED_ACCOUNT_ID: &str =
    "b88d3248c7a0561feb119a4b870abf1d46922b5423514e633dd8ef97d6ea74ca";
const EXPECTED_OP_PK_SHA512: &str = "3f3e284d6ad02de7b5b61192bb6a6cc6edab1b9bed1041500722fc2ca4c42955b9e1c7e2fef5c653a1db6fc06d815c8468f4a0d5374e2c99ebaf272e9075132c";
const EXPECTED_CERT_DIGEST: &str = "04898cf6e14bd66ccb5eca0b261c54cd533e6b25ee9b61a19e5b661309e774e4ae4a6c2a4ed38ed860ca1eec8b953439804782541c97d13e4c8c660624a210e9";
const EXPECTED_OP_SIG_SHA512: &str = "e093a090a36f26b72838608e2c8ef6cf73283f442df443960ac5c48ce3a394271435cba5993e83749993c9c651047d0c0b50e97f26cce882da1bee81716b9c58";
const EXPECTED_MERKLE_ROOT_5: &str = "c13ab2227db3a275fd89555af95119360277a452e30ff4e93d1e047e4b98b0ded6ff9c342cfae181f6fddb76521903f98d381ae8174939449e04ffae31dfa18b";

#[test]
fn deterministic_kat_vectors_match_golden_hashes() {
    let root_sk = RootSecretKey::from_seeds(&KAT_SK_SEED, &KAT_SK_PRF, &KAT_PK_SEED);
    let root_pk = root_sk.public_key();
    let op_sk = OpSecretKey::from_seed(&KAT_OP_SEED);
    let op_pk = op_sk.public_key();
    let ik_kem_sk = IkKemSecretKey::from_seed(&KAT_IK_KEM_SEED);
    let ik_kem_pk = ik_kem_sk.public_key();

    let cert = DelegationCert::sign_with_opt_rand(
        &root_sk,
        &op_pk,
        &ik_kem_pk,
        1,
        KAT_ISSUED_AT,
        KAT_ISSUED_AT + pq_identity::DEFAULT_CERT_TTL_MS,
        Some(&KAT_SLH_RAND),
    )
    .expect("KAT cert sign");
    cert.verify_live(
        &root_pk.account_id(),
        Some(&root_pk),
        None,
        KAT_ISSUED_AT + 1_000,
        MAX_CLOCK_SKEW_MS,
    )
    .expect("KAT cert verifies");

    let op_sig = op_sk
        .sign_with_randomizer(
            SPK_SIGN_CONTEXT,
            b"ratchetx2.v3/kat-msg",
            Some(&KAT_MLDSA_RAND),
        )
        .expect("KAT ml-dsa sign");
    op_pk
        .verify(SPK_SIGN_CONTEXT, b"ratchetx2.v3/kat-msg", op_sig.as_slice())
        .expect("KAT ml-dsa verifies");

    let eks: Vec<[u8; 1568]> = (0u8..5).map(|i| [i.wrapping_add(1); 1568]).collect();
    let tree = OpkMerkleTree::from_opk_eks(&eks).expect("KAT merkle tree");

    assert_eq!(const_hex::encode(root_pk.as_bytes()), EXPECTED_ROOT_PK);
    assert_eq!(
        const_hex::encode(root_pk.account_id().as_bytes()),
        EXPECTED_ACCOUNT_ID
    );
    assert_eq!(
        const_hex::encode(Sha512::digest(op_pk.as_slice())),
        EXPECTED_OP_PK_SHA512
    );
    assert_eq!(const_hex::encode(cert.cert_digest()), EXPECTED_CERT_DIGEST);
    assert_eq!(
        const_hex::encode(Sha512::digest(op_sig.as_slice())),
        EXPECTED_OP_SIG_SHA512
    );
    assert_eq!(const_hex::encode(tree.root()), EXPECTED_MERKLE_ROOT_5);
}

#[test]
fn native_pqc_timing_benchmark() {
    let iters = if cfg!(debug_assertions) { 1 } else { 5 };

    let t0 = Instant::now();
    let mut last_root_sk = None;
    for _ in 0..iters {
        last_root_sk = Some(RootSecretKey::try_generate().expect("slh keygen"));
    }
    let slh_keygen_ms = t0.elapsed().as_secs_f64() * 1_000.0 / f64::from(iters);
    let root_sk = last_root_sk.expect("generated root key");
    let root_pk = root_sk.public_key();

    let t0 = Instant::now();
    let mut last_op_sk = None;
    for _ in 0..iters {
        last_op_sk = Some(OpSecretKey::try_generate().expect("mldsa keygen"));
    }
    let mldsa_keygen_ms = t0.elapsed().as_secs_f64() * 1_000.0 / f64::from(iters);
    let op_sk = last_op_sk.expect("generated op key");
    let op_pk = op_sk.public_key();
    let ik_kem_pk = IkKemSecretKey::try_generate()
        .expect("ik kem keygen")
        .public_key();

    let body =
        DelegationCertBody::new_with_default_ttl(root_pk, &op_pk, &ik_kem_pk, 1, KAT_ISSUED_AT)
            .expect("cert body");
    let body_bytes = body.to_body_bytes();

    let t0 = Instant::now();
    let mut last_slh_sig = None;
    for _ in 0..iters {
        last_slh_sig = Some(
            root_sk
                .try_sign(DELEGATION_CERT_CONTEXT, body_bytes.as_slice())
                .expect("slh sign"),
        );
    }
    let slh_sign_ms = t0.elapsed().as_secs_f64() * 1_000.0 / f64::from(iters);
    let slh_sig = last_slh_sig.expect("slh sig");

    let t0 = Instant::now();
    for _ in 0..iters {
        root_pk
            .verify(
                DELEGATION_CERT_CONTEXT,
                body_bytes.as_slice(),
                slh_sig.as_slice(),
            )
            .expect("slh verify");
    }
    let slh_verify_ms = t0.elapsed().as_secs_f64() * 1_000.0 / f64::from(iters);

    let msg = [0xABu8; 256];
    let mldsa_iters = if cfg!(debug_assertions) { 3 } else { 20 };
    let t0 = Instant::now();
    let mut last_op_sig = None;
    for _ in 0..mldsa_iters {
        last_op_sig = Some(op_sk.try_sign(SPK_SIGN_CONTEXT, &msg).expect("mldsa sign"));
    }
    let mldsa_sign_ms = t0.elapsed().as_secs_f64() * 1_000.0 / f64::from(mldsa_iters);
    let op_sig = last_op_sig.expect("op sig");

    let t0 = Instant::now();
    for _ in 0..mldsa_iters {
        op_pk
            .verify(SPK_SIGN_CONTEXT, &msg, op_sig.as_slice())
            .expect("mldsa verify");
    }
    let mldsa_verify_ms = t0.elapsed().as_secs_f64() * 1_000.0 / f64::from(mldsa_iters);

    let mode = if cfg!(debug_assertions) {
        "debug"
    } else {
        "release"
    };
    println!(
        "[native-{mode}] SLH-DSA-SHA2-256f: keygen={slh_keygen_ms:.2}ms sign={slh_sign_ms:.2}ms verify={slh_verify_ms:.2}ms"
    );
    println!(
        "[native-{mode}] ML-DSA-87:         keygen={mldsa_keygen_ms:.2}ms sign={mldsa_sign_ms:.2}ms verify={mldsa_verify_ms:.2}ms"
    );
}
