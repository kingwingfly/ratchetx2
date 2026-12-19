//! Known-answer tests for FIPS 203 `ML-KEM-1024` (including official NIST ACVP vectors) and the
//! complete Pure-PQC v3 deniable implicit-KEM 3-flight handshake (`TH_pre`, `TH_auth`,
//! `HKDF-SHA512`, `HMAC-SHA512`, `AD`), both with an OPK and SPK-only.

use std::collections::{BTreeMap, BTreeSet};

use hkdf::Hkdf;
use hmac::{Hmac, KeyInit, Mac};
use ml_kem::kem::Decapsulate;
use pq_identity::{
    DEFAULT_CERT_TTL_MS, DelegationCert, IkKemSecretKey, OPK_BATCH_SIGN_CONTEXT, OpSecretKey,
    OpkMerkleTree, RootSecretKey, SPK_SIGN_CONTEXT, opk_batch_signing_bytes, opk_id, spk_id,
    spk_signing_bytes,
};
use sha2::{Digest, Sha256, Sha512};
use zeroize::Zeroizing;

use crate::{
    CONFIRM_TAG_A_DOMAIN, CONFIRM_TAG_B_DOMAIN, ClaimedOpk, Generation, HANDSHAKE_ID_DOMAIN,
    HKDF_INFO_AUTH_CK, HKDF_INFO_AUTH_HK, HKDF_INFO_AUTH_NHK, HKDF_INFO_AUTH_RK0,
    HKDF_INFO_AUTH_WT_CONFIRM, HKDF_INFO_AUTH_WT_INIT, HKDF_INFO_AUTH_WT_RESP, HKDF_INFO_CK_A1,
    HKDF_INFO_CONFIRM_KEY_A, HKDF_INFO_CONFIRM_KEY_B, HKDF_INFO_HK_A1, HKDF_INFO_NHK_B1,
    HKDF_INFO_PMS, HKDF_INFO_RK0, HKDF_INFO_WT_INIT, HKDF_INFO_WT_RESP, LocalPrekeys,
    OpkBatchState, PrekeySecret, PublishedSpk, RawPrekeyBundle, TH_AUTH_DOMAIN, TH_PRE_DOMAIN, kem,
};

fn hex<const N: usize>(input: &str) -> [u8; N] {
    assert_eq!(input.len(), 2 * N);
    core::array::from_fn(|i| u8::from_str_radix(&input[2 * i..2 * i + 2], 16).unwrap())
}

fn sequential_seed(offset: u8) -> [u8; 64] {
    core::array::from_fn(|i| offset.wrapping_add(i as u8))
}

#[test]
fn fips203_kat_ml_kem_1024() {
    // OpenSSL 3.6 independently generated FIPS 203 ML-KEM-1024 vectors for sequential seed 0..64.
    let seed = sequential_seed(0);
    let m = [0x42u8; 32];
    let mut ek = kem::derive_ek(&seed);
    assert_eq!(ek.len(), 1_568);
    assert_eq!(ek[..16], hex::<16>("4b94c29450111191823b3514c9ac1ea3"));
    assert_eq!(
        ek[ek.len() - 16..],
        hex::<16>("eb0c8701ed58dc628776b983882e1175")
    );
    assert_eq!(
        Sha256::digest(ek.as_slice()).as_slice(),
        hex::<32>("c7b8fa0aa471d5ae18922d6ccad5b31e1d84f92ae723abfd13747018740a8530")
    );

    let (mut ct, ss) = kem::encapsulate_deterministic(ek.as_slice(), &m).unwrap();
    assert_eq!(ct.len(), 1_568);
    assert_eq!(ct[..16], hex::<16>("9d30c0211a6f4b42f09bd865aa3f377f"));
    assert_eq!(
        ct[ct.len() - 16..],
        hex::<16>("152c35fffe529dc2ac15aa7af619b9b7")
    );
    assert_eq!(
        Sha256::digest(ct.as_slice()).as_slice(),
        hex::<32>("a92b6445ec6e627beec79dac695e8cc172bdb8560d3508cf31e638456849b449")
    );
    assert_eq!(
        *ss,
        hex::<32>("dde5bda1124813a06cdcc735df4926b412e014ec3271a3a2fb0340e667183279")
    );
    assert_eq!(
        *kem::decapsulate(&seed, ct.as_slice()).unwrap(),
        hex::<32>("dde5bda1124813a06cdcc735df4926b412e014ec3271a3a2fb0340e667183279")
    );

    // Implicit rejection KAT on 1-bit flipped ciphertext.
    ct[0] ^= 1;
    assert_eq!(
        *kem::decapsulate(&seed, ct.as_slice()).unwrap(),
        hex::<32>("3cf76b5d88b6b780cb21a8724e3cdc32c1a79c23fb59f401f80f13cedb19fd1a")
    );

    // Non-canonical FIPS 203 encapsulation key (coefficient 4095 >= q = 3329) MUST be rejected.
    ek[..2].fill(0xff);
    assert_eq!(
        kem::encapsulate_deterministic(ek.as_slice(), &m)
            .unwrap_err()
            .kind(),
        crate::ErrorKind::InvalidPublicKey
    );
}

// NIST ACVP-Server, commit 65370b861b96efd30dfe0daae607bde26a78a5c8:
// ACVP keyGen tcId 51, encapsulation tcId 51, decapsulation tcId 96.
#[test]
#[allow(
    deprecated,
    reason = "ACVP supplies and checks expanded decapsulation keys"
)]
fn nist_acvp_ml_kem_1024() {
    use ml_kem::{DecapsulationKey1024 as Dk, ExpandedKeyEncoding};
    let seed = hex::<64>(concat!(
        "49ac8b99bb1e6a8ea818261f8be68bdeaa52897e7ec6c40b530bc760ab77dce3",
        "99e3246884181f8e1dd44e0c7629093330221fd67d9b7d6e1510b2dbad8762f7"
    ));
    let ek = kem::derive_ek(&seed);
    assert_eq!(
        Sha256::digest(ek.as_slice()).as_slice(),
        hex::<32>("62fccf5fdf805b110670b39cd5e25b1811172961ea4047bfbd589e323ce7cfbc")
    );
    let dk = Dk::from_seed(seed.into());
    assert_eq!(
        Sha256::digest(dk.to_expanded_bytes()).as_slice(),
        hex::<32>("2f8af73000bd5247a74312ac70386444290bc4b80da6fae05aeb1196dbd8912e")
    );

    let (ct, ss) = kem::encapsulate_deterministic(
        include_bytes!("../tests/fixtures/acvp-ml-kem-1024-encap.ek"),
        &hex("59c5154c04ae43aaff32700f081700389d54bec4c37c088b1c53f66212b12c72"),
    )
    .unwrap();
    assert_eq!(
        Sha256::digest(ct.as_slice()).as_slice(),
        hex::<32>("50ee6d865a34afb897c2d77dcf7744d8c91ce9318947beeb8d3e4578f10e95c4")
    );
    assert_eq!(
        *ss,
        hex::<32>("7264bde5c6cec14849693e2c3c86e48f80958a4f6186fc69333a4148e6e497f3")
    );

    let dk =
        Dk::from_expanded(include_bytes!("../tests/fixtures/acvp-ml-kem-1024-decap.dk").into())
            .unwrap();
    let k = dk
        .decapsulate_slice(include_bytes!(
            "../tests/fixtures/acvp-ml-kem-1024-decap.ct"
        ))
        .unwrap();
    assert_eq!(
        k.as_slice(),
        hex::<32>("8f336e9c28df349e03220af01c42832fefab1f2a74c16faf6f64ad071c1a3394")
    );
}

fn run_v3_handshake_kat(with_opk: bool) {
    let alice_root_sk = RootSecretKey::from_seeds(&[0x11; 32], &[0x12; 32], &[0x13; 32]);
    let alice_op_sk = OpSecretKey::from_seed(&[0x14; 32]);
    let alice_op_pk = alice_op_sk.public_key();
    let alice_ik_kem_sk = IkKemSecretKey::from_seed(&sequential_seed(0x16));
    let alice_ik_kem_pk = alice_ik_kem_sk.public_key();
    let alice_aid = alice_root_sk.account_id();

    let bob_root_sk = RootSecretKey::from_seeds(&[0x21; 32], &[0x22; 32], &[0x23; 32]);
    let bob_root_pk = bob_root_sk.public_key();
    let bob_op_sk = OpSecretKey::from_seed(&[0x24; 32]);
    let bob_op_pk = bob_op_sk.public_key();
    let bob_aid = bob_root_pk.account_id();

    let issued_at: u64 = 1_760_000_000_000;
    let alice_cert = DelegationCert::sign_with_opt_rand(
        &alice_root_sk,
        &alice_op_pk,
        &alice_ik_kem_pk,
        1,
        issued_at,
        issued_at + DEFAULT_CERT_TTL_MS,
        Some(&[0x15; 32]),
    )
    .unwrap();

    // Bob's deterministic generation 1: SPK + 3-leaf OPK batch (claim leaf 2).
    let generation = 1u64;
    let spk_seed = sequential_seed(0x00);
    let spk_ek = kem::derive_ek(&spk_seed);
    let spk_id_b = spk_id(spk_ek.as_slice()).unwrap();
    let spk_msg = spk_signing_bytes(&bob_aid, generation, &spk_id_b, spk_ek.as_slice()).unwrap();
    let spk_sig = bob_op_sk
        .sign_with_randomizer(SPK_SIGN_CONTEXT, &spk_msg, Some(&[0x31; 32]))
        .unwrap();

    let opk_seeds = [
        sequential_seed(0x40),
        sequential_seed(0x80),
        sequential_seed(0xC0),
    ];
    let opk_eks: Vec<_> = opk_seeds.iter().map(kem::derive_ek).collect();
    let ek_slices: Vec<&[u8]> = opk_eks.iter().map(|e| e.as_slice()).collect();
    let tree = OpkMerkleTree::from_opk_eks(&ek_slices).unwrap();
    let batch_id = 7u64;
    let batch_msg = opk_batch_signing_bytes(
        &bob_aid,
        generation,
        batch_id,
        tree.leaf_count(),
        &tree.root(),
    );
    let batch_sig = bob_op_sk
        .sign_with_randomizer(OPK_BATCH_SIGN_CONTEXT, &batch_msg, Some(&[0x32; 32]))
        .unwrap();

    let mut remaining_opks = BTreeMap::new();
    for (index, (seed, ek)) in opk_seeds.iter().zip(opk_eks.iter()).enumerate() {
        let id = opk_id(ek.as_slice()).unwrap();
        remaining_opks.insert(
            id,
            (
                index as u32,
                PrekeySecret {
                    id,
                    ek: ek.clone(),
                    seed: Zeroizing::new(*seed),
                },
            ),
        );
    }

    let mut bob_prekeys = LocalPrekeys::new();
    bob_prekeys.next_batch_id = batch_id + 1;
    bob_prekeys.generations.push_back(Generation {
        account_id: bob_aid,
        generation,
        signed_prekey: PrekeySecret {
            id: spk_id_b,
            ek: spk_ek.clone(),
            seed: Zeroizing::new(spk_seed),
        },
        opk_batches: vec![OpkBatchState {
            signer: bob_op_pk,
            signature: batch_sig.clone(),
            leaf_hashes: tree.leaf_hashes().to_vec(),
            descriptor: pq_identity::BatchDescriptor {
                generation,
                batch_id,
                leaf_count: tree.leaf_count(),
                merkle_root: tree.root(),
            },
            remaining_opks,
        }],
        spk_only_replay: BTreeSet::new(),
        any_opk_consumed: false,
    });

    let claimed_opk = with_opk.then(|| {
        let leaf_index = 2u32;
        let ek = opk_eks[leaf_index as usize].clone();
        let id = opk_id(ek.as_slice()).unwrap();
        ClaimedOpk {
            batch_id,
            opk_id: id,
            opk_ek: ek,
            proof: tree.proof(leaf_index).unwrap(),
            batch_signature: batch_sig.clone(),
        }
    });

    let manifest_digest = [0xABu8; 64];
    let audience = "relay.example.com";
    let user_payload = b"hello pure-pqc v3";
    let m_spk = [0x51u8; 32];
    let m_opk = [0x52u8; 32];
    let dk_a1_seed = sequential_seed(0x90);
    let m_ik_a = [0x54u8; 32];
    let m_eph = [0x55u8; 32];
    let dk_b2_seed = sequential_seed(0xA0);

    let bundle = RawPrekeyBundle {
        root_pk: bob_root_pk,
        generation,
        manifest_digest,
        spk: PublishedSpk {
            generation,
            spk_id: spk_id_b,
            spk_ek: spk_ek.clone(),
            signature: spk_sig,
        },
        opk: claimed_opk.clone(),
    };

    // The frozen transcript vector predates signed manifests and fixes the digest to 0xAB.
    let bundle = crate::handshake::kat_vector_bundle(bundle, audience);
    let init = bundle
        .initiate_deterministic_for_kat(
            &alice_cert,
            &bob_root_pk,
            audience,
            user_payload,
            &m_spk,
            with_opk.then_some(&m_opk),
            &dk_a1_seed,
        )
        .unwrap();

    // Independently recompute EVERY equation from Spec §5.2 verbatim.
    let (exp_ct_spk, exp_ss_spk) =
        kem::encapsulate_deterministic(spk_ek.as_slice(), &m_spk).unwrap();
    let exp_opk = claimed_opk.as_ref().map(|c| {
        let (ct, ss) = kem::encapsulate_deterministic(c.opk_ek.as_slice(), &m_opk).unwrap();
        (c.opk_id, ct, ss)
    });
    let exp_ek_a1 = kem::derive_ek(&dk_a1_seed);

    let mut hid_hash = Sha512::new();
    hid_hash.update(HANDSHAKE_ID_DOMAIN);
    hid_hash.update(exp_ct_spk.as_slice());
    if let Some((_, ref ct, _)) = exp_opk {
        hid_hash.update([1u8]);
        hid_hash.update(ct.as_slice());
    } else {
        hid_hash.update([0u8]);
    }
    let exp_hid_full = hid_hash.finalize();
    let mut exp_hid = [0u8; 32];
    exp_hid.copy_from_slice(&exp_hid_full[..32]);

    let mut th_pre_hash = Sha512::new();
    th_pre_hash.update(TH_PRE_DOMAIN);
    th_pre_hash.update((audience.len() as u32).to_be_bytes());
    th_pre_hash.update(audience.as_bytes());
    th_pre_hash.update(alice_aid.as_bytes());
    th_pre_hash.update(bob_aid.as_bytes());
    th_pre_hash.update(bob_root_pk.as_bytes());
    th_pre_hash.update(manifest_digest);
    th_pre_hash.update(spk_id_b);
    th_pre_hash.update(exp_ct_spk.as_slice());
    if let Some((ref id, ref ct, _)) = exp_opk {
        th_pre_hash.update([1u8]);
        th_pre_hash.update(id);
        th_pre_hash.update(ct.as_slice());
    } else {
        th_pre_hash.update([0u8]);
    }
    th_pre_hash.update(exp_ek_a1.as_slice());
    let exp_th_pre: [u8; 64] = th_pre_hash.finalize().into();

    let mut ikm = Vec::new();
    ikm.extend_from_slice(exp_ss_spk.as_slice());
    if let Some((_, _, ref ss)) = exp_opk {
        ikm.extend_from_slice(ss.as_slice());
    }
    let hk = Hkdf::<Sha512>::new(Some(&exp_th_pre), &ikm);
    let expand = |info: &[u8]| -> [u8; 32] {
        let mut out = [0u8; 32];
        hk.expand(info, &mut out).unwrap();
        out
    };
    let exp_rk0 = expand(HKDF_INFO_RK0);
    let exp_ck_a1 = expand(HKDF_INFO_CK_A1);
    let exp_hk_a1 = expand(HKDF_INFO_HK_A1);
    let exp_nhk_b1 = expand(HKDF_INFO_NHK_B1);
    let exp_wt_init = expand(HKDF_INFO_WT_INIT);
    let exp_wt_resp = expand(HKDF_INFO_WT_RESP);
    let exp_pms = expand(HKDF_INFO_PMS);
    let mut exp_ad = [0u8; 128];
    exp_ad[0..32].copy_from_slice(alice_aid.as_bytes());
    exp_ad[32..64].copy_from_slice(bob_aid.as_bytes());
    exp_ad[64..128].copy_from_slice(&exp_th_pre);

    // Check Alice's Stage-1 outputs against independent recomputation.
    assert_eq!(init.agreement.handshake_id, exp_hid);
    assert_eq!(init.agreement.transcript_hash_pre, exp_th_pre);
    assert_eq!(init.agreement.associated_data, exp_ad);
    assert_eq!(*init.agreement.rk_0, exp_rk0);
    assert_eq!(*init.agreement.ck_a1, exp_ck_a1);
    assert_eq!(*init.agreement.hk_a1, exp_hk_a1);
    assert_eq!(*init.agreement.nhk_b1, exp_nhk_b1);
    assert_eq!(*init.agreement.wt_a_to_b, exp_wt_init);
    assert_eq!(*init.agreement.wt_b_to_a, exp_wt_resp);
    assert_eq!(*init.agreement.pre_master_secret, exp_pms);

    // Check Bob's Stage-1 provisional accept agrees bit-for-bit.
    let provisional = bob_prekeys
        .accept_provisional(&bob_root_pk, audience, &init.message)
        .unwrap();
    assert_eq!(provisional.agreement.handshake_id, exp_hid);
    assert_eq!(provisional.agreement.transcript_hash_pre, exp_th_pre);
    assert_eq!(provisional.agreement.associated_data, exp_ad);
    assert_eq!(*provisional.agreement.rk_0, exp_rk0);
    assert_eq!(*provisional.agreement.ck_a1, exp_ck_a1);
    assert_eq!(*provisional.agreement.hk_a1, exp_hk_a1);
    assert_eq!(*provisional.agreement.nhk_b1, exp_nhk_b1);
    assert_eq!(*provisional.agreement.wt_a_to_b, exp_wt_init);
    assert_eq!(*provisional.agreement.wt_b_to_a, exp_wt_resp);
    assert_eq!(*provisional.agreement.pre_master_secret, exp_pms);
    assert_eq!(provisional.peer_ek_a1, exp_ek_a1);

    // Stage 2: Bob issues Flight-2 implicit-KEM challenge; independently recompute TH_auth & keys.
    let encoded_inner = init.inner_payload.encode().unwrap();
    let decoded_inner = crate::InitialInnerPayload::decode(&encoded_inner).unwrap();
    assert_eq!(decoded_inner, init.inner_payload);
    let cert =
        crate::CertAtEnqueue::verify(&alice_cert, &alice_aid, None, None, issued_at, 0, None)
            .unwrap();
    let bob_challenge = provisional
        .issue_challenge_deterministic_for_kat(decoded_inner, &cert, &m_ik_a, &m_eph, &dk_b2_seed)
        .unwrap();

    let (exp_ct_ik_a, exp_ss_ik_a) =
        kem::encapsulate_deterministic(alice_ik_kem_pk.as_slice(), &m_ik_a).unwrap();
    let (exp_ct_eph, exp_ss_eph) =
        kem::encapsulate_deterministic(exp_ek_a1.as_slice(), &m_eph).unwrap();
    let exp_ek_b2 = kem::derive_ek(&dk_b2_seed);
    let mut th_auth_hash = Sha512::new();
    th_auth_hash.update(TH_AUTH_DOMAIN);
    th_auth_hash.update(exp_th_pre);
    th_auth_hash.update(alice_cert.cert_seq().to_be_bytes());
    th_auth_hash.update(alice_cert.cert_digest());
    th_auth_hash.update(Sha512::digest(user_payload));
    th_auth_hash.update(exp_ct_ik_a.as_slice());
    th_auth_hash.update(exp_ct_eph.as_slice());
    th_auth_hash.update(exp_ek_b2.as_slice());
    let exp_th_auth: [u8; 64] = th_auth_hash.finalize().into();

    let mut ikm_auth = Vec::with_capacity(96);
    ikm_auth.extend_from_slice(&exp_pms);
    ikm_auth.extend_from_slice(exp_ss_eph.as_slice());
    ikm_auth.extend_from_slice(exp_ss_ik_a.as_slice());
    let hk_auth = Hkdf::<Sha512>::new(Some(&exp_th_auth), &ikm_auth);
    let expand_auth = |info: &[u8]| -> [u8; 32] {
        let mut out = [0u8; 32];
        hk_auth.expand(info, &mut out).unwrap();
        out
    };
    let exp_auth_rk0 = expand_auth(HKDF_INFO_AUTH_RK0);
    let exp_auth_ck = expand_auth(HKDF_INFO_AUTH_CK);
    let exp_auth_hk = expand_auth(HKDF_INFO_AUTH_HK);
    let exp_auth_nhk = expand_auth(HKDF_INFO_AUTH_NHK);
    let exp_auth_wt_init = expand_auth(HKDF_INFO_AUTH_WT_INIT);
    let exp_auth_wt_confirm = expand_auth(HKDF_INFO_AUTH_WT_CONFIRM);
    let exp_auth_wt_resp = expand_auth(HKDF_INFO_AUTH_WT_RESP);
    let exp_confirm_key_b = expand_auth(HKDF_INFO_CONFIRM_KEY_B);
    let exp_confirm_key_a = expand_auth(HKDF_INFO_CONFIRM_KEY_A);
    let mac_tag = |key: &[u8; 32], domain: &[u8]| -> [u8; 32] {
        let mut m = <Hmac<Sha512> as KeyInit>::new_from_slice(key).unwrap();
        m.update(domain);
        m.update(&exp_th_auth);
        let bytes = m.finalize().into_bytes();
        let mut out = [0u8; 32];
        out.copy_from_slice(&bytes[..32]);
        out
    };
    let exp_tag_b = mac_tag(&exp_confirm_key_b, CONFIRM_TAG_B_DOMAIN);
    let exp_tag_a = mac_tag(&exp_confirm_key_a, CONFIRM_TAG_A_DOMAIN);

    // Stage 3: Alice decodes Flight 2, verifies confirm_tag_b, derives identical Stage-2 keys,
    // and produces Flight-3 confirm_tag_a.
    let decoded_challenge =
        crate::HandshakeChallenge::decode(&bob_challenge.challenge.encode()).unwrap();
    let alice_done = init
        .pending
        .complete_challenge(&alice_ik_kem_sk, &decoded_challenge)
        .unwrap();

    assert_eq!(bob_challenge.agreement.transcript_hash_auth, exp_th_auth);
    assert_eq!(alice_done.agreement.transcript_hash_auth, exp_th_auth);
    assert_eq!(*bob_challenge.agreement.rk_0, exp_auth_rk0);
    assert_eq!(*alice_done.agreement.rk_0, exp_auth_rk0);
    assert_eq!(*alice_done.agreement.ck_b1, exp_auth_ck);
    assert_eq!(*alice_done.agreement.hk_b1, exp_auth_hk);
    assert_eq!(*alice_done.agreement.nhk_a2, exp_auth_nhk);
    assert_eq!(*alice_done.agreement.wt_a_to_b, exp_auth_wt_init);
    assert_eq!(*alice_done.agreement.wt_confirm_a_to_b, exp_auth_wt_confirm);
    assert_eq!(
        *bob_challenge.agreement.wt_confirm_a_to_b,
        exp_auth_wt_confirm
    );
    assert_ne!(exp_auth_wt_confirm, exp_auth_wt_init);
    assert_eq!(*alice_done.agreement.wt_b_to_a, exp_auth_wt_resp);
    assert_eq!(bob_challenge.challenge.confirm_tag_b, exp_tag_b);
    assert_eq!(alice_done.confirm.confirm_tag_a, exp_tag_a);

    // Stage 4: Bob verifies Flight 3 and confirms OPK / SPK-only replay state.
    let decoded_confirm = crate::HandshakeConfirm::decode(&alice_done.confirm.encode()).unwrap();
    let accepted = bob_challenge
        .pending
        .verify_confirm(&decoded_confirm)
        .unwrap();
    let confirmed = bob_prekeys.confirm(accepted).unwrap();
    assert_eq!(confirmed.transcript_hash_auth(), &exp_th_auth);
    assert_eq!(confirmed.into_user_payload(), user_payload);

    // Pin every independently-derived Stage-1 golden vector (both with-OPK and SPK-only).
    if with_opk {
        assert_eq!(
            const_hex::encode(exp_hid),
            "8e3d51a16c59098a81910111aa385d1d61d89e91f40999e2bdceb45b72f22040"
        );
        assert_eq!(
            const_hex::encode(exp_th_pre),
            "740720bc4be104d0b1b7e008035113ccef94dd5338407996dfd498b6b0c772ac51b9880e4f12d81c886c7f20fbe451831f642418e6007ef0e157e1581b7f5f91"
        );
        assert_eq!(
            const_hex::encode(exp_rk0),
            "a39d46201f40257d9a100462336b921b0e339e6b616c0fad54df0589813b1516"
        );
        assert_eq!(
            const_hex::encode(exp_ck_a1),
            "e520a4f25c77d4e6cdc5ad88d30a6b577f3efc0b521f604c32046f35b026761d"
        );
        assert_eq!(
            const_hex::encode(exp_hk_a1),
            "5c1afa7ad91d674d60e93308e6fdd8f051fa1a070c5c5aa9bb07072e0677bab3"
        );
        assert_eq!(
            const_hex::encode(exp_nhk_b1),
            "86836356556dfd6422128ce333dc9a911ea97493d37a89420a27b531178ca3f4"
        );
        assert_eq!(
            const_hex::encode(exp_wt_init),
            "f580228b19d028b3643f0dc04f48e3c5a8173c2ebc5e5e7d848c76578c6f7687"
        );
        assert_eq!(
            const_hex::encode(exp_wt_resp),
            "a0b7e972887868a4de0136bf9e51917a1d1e94a512bfd79c7b59e36001399b88"
        );
    } else {
        assert_eq!(
            const_hex::encode(exp_hid),
            "3c29a3a458e7222c3b890829e6ce8a751c1e6c5f57a776bc3b4d74d8766bd776"
        );
        assert_eq!(
            const_hex::encode(exp_th_pre),
            "34e55cebef194102eae23a593d3650da411e243c47f201fdecf8e3d3f37f80f17f8bb824cf810452067a3ee5681a2653b8fa511e53ef7b7e4ef02821b10981ab"
        );
        assert_eq!(
            const_hex::encode(exp_rk0),
            "5abee8c8b5a5dbc745047ebd45d7eb68972b91fa398a9cea55b53991021f48da"
        );
        assert_eq!(
            const_hex::encode(exp_ck_a1),
            "c6cfe62c6b0fa5abc27475459a09b44a5218ca19f4cc3d9997f3386f36ba6d70"
        );
        assert_eq!(
            const_hex::encode(exp_hk_a1),
            "65e3b2d80ccbe68a8d0adddb22343213d283da6a28b56aa95374135597a7fbd3"
        );
        assert_eq!(
            const_hex::encode(exp_nhk_b1),
            "2f156544a85272aab9d0c40bfc15fb8fcd2970721141be094c4e1cadab32cd08"
        );
        assert_eq!(
            const_hex::encode(exp_wt_init),
            "cfd4767ce4118a6654288fea18f6e548e9eb3beff726c20c8f82257a4653b0b1"
        );
        assert_eq!(
            const_hex::encode(exp_wt_resp),
            "4cf4bd6c8bbd633044b1cdb7edcd6daef74cfe81b162918e94316afd35107711"
        );
    }
}

#[test]
fn pure_pqc_v3_handshake_kat_with_opk() {
    run_v3_handshake_kat(true);
}

#[test]
fn pure_pqc_v3_handshake_kat_spk_only() {
    run_v3_handshake_kat(false);
}
