use super::{OwnerBase, new_operation_id};
use std::collections::HashSet;
use std::sync::OnceLock;

use bytes::Bytes;
use party::EncryptedMessage;
use pq_identity::{
    AccountId, DEFAULT_CERT_TTL_MS, DelegationCert as IdentityCert, IkKemSecretKey, OpPublicKey,
    OpSecretKey, RootSecretKey,
};
use x3dh::LocalPrekeys;

use super::*;
use crate::{
    MAX_CLOCK_SKEW, MAX_SAFE_INTEGER, NormalizedAudience,
    auth::{ActiveCert, AuthContext, verify_signed},
    limits::{MAX_ACK_INITIAL_IDS, MAX_HEADER_SIZE, MAX_INITIAL_MESSAGE_SIZE},
};

const NOW: u64 = 1_700_000_000_000;

struct Fixture {
    root_sk: RootSecretKey,
    op_sk: OpSecretKey,
    op_pk: OpPublicKey,
    cert: IdentityCert,
    account_id: AccountId,
    prekeys: LocalPrekeys,
    published: x3dh::PublishedGeneration,
    resigned: x3dh::RotationResignature,
    refill_batch: x3dh::PublishedOpkBatch,
}

fn fixture() -> &'static Fixture {
    static FIXTURE: OnceLock<Fixture> = OnceLock::new();
    FIXTURE.get_or_init(|| {
        let root_sk = RootSecretKey::from_seeds(&[0x11; 32], &[0x22; 32], &[0x33; 32]);
        let op_sk = OpSecretKey::from_seed(&[0x44; 32]);
        let op_pk = op_sk.public_key();
        let ik_kem_pk = IkKemSecretKey::from_seed(&[0x55; 64]).public_key();
        let cert = IdentityCert::sign_with_opt_rand(
            &root_sk,
            &op_pk,
            &ik_kem_pk,
            1,
            NOW,
            NOW + DEFAULT_CERT_TTL_MS,
            None,
        )
        .unwrap();
        let account_id = cert.account_id();
        let mut prekeys = LocalPrekeys::new();
        let published = prekeys.generate(&account_id, &op_sk, 4).unwrap();
        let refill_batch = prekeys.add_opk_batch(&account_id, &op_sk, 3).unwrap();
        let resigned = prekeys
            .resign_for_rotation(&account_id, &op_sk.public_key(), &op_sk)
            .unwrap();
        Fixture {
            root_sk,
            op_sk,
            op_pk,
            cert,
            account_id,
            prekeys,
            published,
            resigned,
            refill_batch,
        }
    })
}

fn audience() -> NormalizedAudience {
    NormalizedAudience::parse("https://relay.example:443/").unwrap()
}

fn auth(f: &Fixture) -> AuthContext {
    AuthContext::new(&audience(), f.account_id, f.cert.cert_seq(), NOW)
}

fn signed_manifest(f: &Fixture, manifest_seq: u64) -> CapabilityManifestV3 {
    let mut manifest = CapabilityManifestV3 {
        version: PROTOCOL_VERSION,
        audience: audience().into_string(),
        account_id: Bytes::copy_from_slice(f.account_id.as_bytes()),
        cert_seq: f.cert.cert_seq(),
        manifest_seq,
        generation: f.published.spk.generation,
        issued_at: NOW,
        expires_at: NOW + 3_600_000,
        spk_id: Bytes::copy_from_slice(&f.published.spk.spk_id),
        signature: Bytes::new(),
    };
    manifest.sign(&f.op_sk).unwrap();
    manifest
}

#[test]
fn every_rpc_and_prekey_context_string_is_distinct_and_valid() {
    let contexts: &[&[u8]] = &[
        pq_identity::DELEGATION_CERT_CONTEXT,
        pq_identity::SPK_SIGN_CONTEXT,
        pq_identity::OPK_BATCH_SIGN_CONTEXT,
        MANIFEST_CONTEXT,
        LIST_INITIAL_MESSAGES_CONTEXT,
        ACK_INITIAL_MESSAGES_CONTEXT,
        PUBLISH_CONTEXT,
        REFILL_PREKEYS_CONTEXT,
        crate::mailbox_v3::FETCH_SIGNED_CONTEXT,
        crate::mailbox_v3::ACK_MESSAGES_CONTEXT,
        crate::mailbox_v3::REGISTER_WRITE_TOKEN_CONTEXT,
        crate::mailbox_v3::REVOKE_WRITE_TOKEN_CONTEXT,
    ];
    let mut seen = HashSet::new();
    for &ctx in contexts {
        assert!(!ctx.is_empty());
        assert!(ctx.len() <= pq_identity::MAX_CONTEXT_LENGTH);
        assert!(seen.insert(ctx), "duplicate context: {ctx:?}");
    }
}

#[test]
fn manifest_signing_verifies_and_rejects_every_tampered_field() {
    let f = fixture();
    let manifest = signed_manifest(f, 1);
    manifest
        .verify(&f.op_pk, "relay.example", &f.account_id)
        .unwrap();
    manifest.check_window(NOW).unwrap();

    // Tampering any signed field fails signature verification (or cheap bounds check).
    type ManifestCase = (&'static str, fn(&mut CapabilityManifestV3), ErrorKind);
    let cases: [ManifestCase; 10] = [
        ("version", |m| m.version = 2, ErrorKind::Malformed),
        (
            "audience",
            |m| m.audience = "other.example".into(),
            ErrorKind::InvalidSignature,
        ),
        (
            "account_id",
            |m| {
                let mut id = m.account_id.to_vec();
                id[0] ^= 1;
                m.account_id = id.into();
            },
            ErrorKind::Malformed,
        ),
        ("cert_seq", |m| m.cert_seq += 1, ErrorKind::InvalidSignature),
        (
            "manifest_seq",
            |m| m.manifest_seq += 1,
            ErrorKind::InvalidSignature,
        ),
        (
            "generation",
            |m| m.generation += 1,
            ErrorKind::InvalidSignature,
        ),
        (
            "issued_at",
            |m| m.issued_at += 1,
            ErrorKind::InvalidSignature,
        ),
        (
            "expires_at",
            |m| m.expires_at += 1,
            ErrorKind::InvalidSignature,
        ),
        (
            "spk_id",
            |m| {
                let mut id = m.spk_id.to_vec();
                id[63] ^= 1;
                m.spk_id = id.into();
            },
            ErrorKind::InvalidSignature,
        ),
        (
            "signature",
            |m| {
                let mut sig = m.signature.to_vec();
                sig[0] ^= 1;
                m.signature = sig.into();
            },
            ErrorKind::InvalidSignature,
        ),
    ];
    for (name, mutate, expected_kind) in cases {
        let mut tampered = manifest.clone();
        mutate(&mut tampered);
        assert_eq!(
            tampered
                .verify(&f.op_pk, "relay.example", &f.account_id)
                .unwrap_err()
                .kind(),
            expected_kind,
            "field {name}"
        );
    }

    // Wrong operational key fails verification.
    let other_op_pk = OpSecretKey::from_seed(&[0x99; 32]).public_key();
    assert_eq!(
        manifest
            .verify(&other_op_pk, "relay.example", &f.account_id)
            .unwrap_err()
            .kind(),
        ErrorKind::InvalidSignature
    );
    // Window checks.
    assert_eq!(
        manifest
            .check_window(manifest.expires_at)
            .unwrap_err()
            .kind(),
        ErrorKind::StaleTimestamp
    );
    assert_eq!(
        manifest
            .check_window(manifest.issued_at - MAX_CLOCK_SKEW - 1)
            .unwrap_err()
            .kind(),
        ErrorKind::StaleTimestamp
    );
}

#[test]
fn wire_certificate_rejects_intrinsic_errors_before_use_as_an_operational_identity() {
    let mut wire = DelegationCert::from(&fixture().cert);
    wire.version = 2;
    assert_eq!(
        IdentityCert::try_from(&wire).unwrap_err().kind(),
        ErrorKind::Malformed
    );
    wire.version = 3;
    wire.cert_seq = 0;
    assert_eq!(
        IdentityCert::try_from(&wire).unwrap_err().kind(),
        ErrorKind::Malformed
    );
    wire.cert_seq = 1;
    wire.expires_at = wire.issued_at + pq_identity::MAX_CERT_TTL_MS + 1;
    assert_eq!(
        IdentityCert::try_from(&wire).unwrap_err().kind(),
        ErrorKind::Malformed
    );
}

#[test]
fn verified_manifest_carries_the_live_identity_and_exact_transcript_fields() {
    use pq_identity::manifest::{SignedManifest, VerifiedLiveCert};
    let f = fixture();
    let root = f.cert.root_pk();
    let cert = VerifiedLiveCert::verify(&f.cert, &root, &f.account_id, None, NOW).unwrap();
    let mut wire = signed_manifest(f, 1);
    let signed = SignedManifest::try_from(&wire).unwrap();
    let verified = signed.verify(&cert, "relay.example").unwrap();
    assert_eq!(verified.cert().root_pk(), &root);
    assert_eq!(verified.cert().op_pk(), &f.op_pk);
    assert_eq!(verified.cert().account_id(), &f.account_id);
    assert_eq!(verified.body().generation, f.published.spk.generation);
    assert_eq!(verified.body().spk_id, f.published.spk.spk_id);
    assert_eq!(verified.digest(), &wire.digest().unwrap());
    assert!(signed.verify(&cert, "other.example").is_err());
    wire.cert_seq += 1;
    wire.sign(&f.op_sk).unwrap();
    assert!(
        SignedManifest::try_from(&wire)
            .unwrap()
            .verify(&cert, "relay.example")
            .is_err()
    );
    wire.cert_seq -= 1;
    wire.sign(&OpSecretKey::from_seed(&[0x99; 32])).unwrap();
    assert!(
        SignedManifest::try_from(&wire)
            .unwrap()
            .verify(&cert, "relay.example")
            .is_err()
    );
}

#[test]
fn list_ack_and_refill_requests_bind_every_field() {
    let f = fixture();
    let active = ActiveCert::new(&f.cert, &f.op_pk);

    // ListInitialMessagesV3Request
    let list_req = ListInitialMessagesV3Request::sign(&f.op_sk, &auth(f), 42, 65_536).unwrap();
    assert_eq!(
        verify_signed(&list_req, "relay.example", &active, NOW).unwrap(),
        f.account_id
    );
    for (name, mutate, expected) in [
        (
            "after_id",
            (|r: &mut ListInitialMessagesV3Request| r.after_id += 1)
                as fn(&mut ListInitialMessagesV3Request),
            ErrorKind::InvalidSignature,
        ),
        (
            "max_bytes",
            |r| r.max_bytes += 1,
            ErrorKind::InvalidSignature,
        ),
        (
            "timestamp",
            |r| r.timestamp += 1,
            ErrorKind::InvalidSignature,
        ),
        (
            "audience",
            |r| r.audience = "other.example".into(),
            ErrorKind::InvalidSignature,
        ),
        ("cert_seq", |r| r.cert_seq += 1, ErrorKind::StaleCertSeq),
        (
            "signature",
            |r| {
                let mut sig = r.signature.to_vec();
                sig[10] ^= 1;
                r.signature = sig.into();
            },
            ErrorKind::InvalidSignature,
        ),
    ] {
        let mut tampered = list_req.clone();
        mutate(&mut tampered);
        assert_eq!(
            verify_signed(&tampered, "relay.example", &active, NOW)
                .unwrap_err()
                .kind(),
            expected,
            "list {name}"
        );
    }

    // AckInitialMessagesV3Request
    let ack_req = AckInitialMessagesV3Request::sign(&f.op_sk, &auth(f), vec![1, 5, 9]).unwrap();
    assert_eq!(
        verify_signed(&ack_req, "relay.example", &active, NOW).unwrap(),
        f.account_id
    );
    for (name, mutate) in [
        (
            "mutate_id",
            (|r: &mut AckInitialMessagesV3Request| r.ids[1] = 6)
                as fn(&mut AckInitialMessagesV3Request),
        ),
        ("reorder", |r| r.ids.swap(0, 2)),
        ("append_id", |r| r.ids.push(10)),
        ("truncate_id", |r| {
            r.ids.pop();
        }),
        ("timestamp", |r| r.timestamp -= 1),
    ] {
        let mut tampered = ack_req.clone();
        mutate(&mut tampered);
        assert_eq!(
            verify_signed(&tampered, "relay.example", &active, NOW)
                .unwrap_err()
                .kind(),
            ErrorKind::InvalidSignature,
            "ack {name}"
        );
    }
    assert_eq!(
        AckInitialMessagesV3Request::sign(&f.op_sk, &auth(f), vec![1; MAX_ACK_INITIAL_IDS + 1])
            .unwrap_err()
            .kind(),
        ErrorKind::LimitExceeded
    );
    assert_eq!(
        AckInitialMessagesV3Request::sign(&f.op_sk, &auth(f), vec![0])
            .unwrap_err()
            .kind(),
        ErrorKind::Malformed
    );

    // RefillPrekeysV3Request
    let refill_req = RefillPrekeysV3Request::sign(
        &f.op_sk,
        &auth(f),
        (&f.refill_batch).into(),
        new_operation_id().unwrap(),
        OwnerBase::genesis(),
    )
    .unwrap();
    assert_eq!(
        verify_signed(&refill_req, "relay.example", &active, NOW).unwrap(),
        f.account_id
    );
    for (name, mutate) in [
        (
            "batch_id",
            (|r: &mut RefillPrekeysV3Request| r.batch.as_mut().unwrap().batch_id += 1)
                as fn(&mut RefillPrekeysV3Request),
        ),
        ("generation", |r| {
            r.batch.as_mut().unwrap().generation += 1;
        }),
        ("leaf_count", |r| {
            r.batch.as_mut().unwrap().leaves.pop();
        }),
        ("merkle_root", |r| {
            let b = r.batch.as_mut().unwrap();
            let mut root = b.merkle_root.to_vec();
            root[0] ^= 1;
            b.merkle_root = root.into();
        }),
        ("timestamp", |r| r.timestamp += 1),
    ] {
        let mut tampered = refill_req.clone();
        mutate(&mut tampered);
        assert_eq!(
            verify_signed(&tampered, "relay.example", &active, NOW)
                .unwrap_err()
                .kind(),
            ErrorKind::InvalidSignature,
            "refill {name}"
        );
    }
}

#[test]
fn publish_request_binds_every_field_redacts_and_zeroizes_notify_key() {
    let f = fixture();
    let active = ActiveCert::new(&f.cert, &f.op_pk);
    let manifest = signed_manifest(f, 1);
    let notify_key = *b"SECRET_NOTIFY_KEY_DO_NOT_LEAK_32";

    // Install variant
    let req_install = PublishV3Request::sign(
        &f.op_sk,
        &audience(),
        NOW,
        &f.cert,
        manifest.clone(),
        SpkUpdate::Install((&f.published).into()),
        false,
        &notify_key,
        new_operation_id().unwrap(),
        OwnerBase::genesis(),
    )
    .unwrap();
    assert_eq!(
        verify_signed(&req_install, "relay.example", &active, NOW).unwrap(),
        f.account_id
    );
    let dbg = format!("{req_install:?}");
    assert!(dbg.contains("[REDACTED]"));
    assert!(!dbg.contains("SECRET_NOTIFY_KEY"));

    for (name, mutate) in [
        (
            "compromise_revoke",
            (|r: &mut PublishV3Request| r.compromise_revoke = true) as fn(&mut PublishV3Request),
        ),
        ("notify_key", |r| {
            r.notify_key = Bytes::copy_from_slice(&[0xA6; NOTIFY_KEY_LENGTH]);
        }),
        ("manifest_seq", |r| {
            r.manifest.as_mut().unwrap().manifest_seq += 1;
        }),
        ("cert_sig", |r| {
            let c = r.cert.as_mut().unwrap();
            let mut sig = c.signature.to_vec();
            sig[0] ^= 1;
            c.signature = sig.into();
        }),
        ("spk_generation", |r| {
            if let Some(SpkUpdate::Install(i)) = r.spk_update.as_mut() {
                i.spk.as_mut().unwrap().generation += 1;
            }
        }),
        ("spk_id", |r| {
            if let Some(SpkUpdate::Install(i)) = r.spk_update.as_mut() {
                let spk = i.spk.as_mut().unwrap();
                let mut id = spk.spk_id.to_vec();
                id[0] ^= 1;
                spk.spk_id = id.into();
            }
        }),
        ("drop_initial_batch", |r| {
            if let Some(SpkUpdate::Install(i)) = r.spk_update.as_mut() {
                i.initial_opk_batch = None;
            }
        }),
        ("initial_batch_id", |r| {
            if let Some(SpkUpdate::Install(i)) = r.spk_update.as_mut() {
                i.initial_opk_batch.as_mut().unwrap().batch_id += 1;
            }
        }),
        ("initial_batch_root", |r| {
            if let Some(SpkUpdate::Install(i)) = r.spk_update.as_mut() {
                let b = i.initial_opk_batch.as_mut().unwrap();
                let mut root = b.merkle_root.to_vec();
                root[63] ^= 1;
                b.merkle_root = root.into();
            }
        }),
    ] {
        let mut tampered = req_install.clone();
        mutate(&mut tampered);
        assert_eq!(
            verify_signed(&tampered, "relay.example", &active, NOW)
                .unwrap_err()
                .kind(),
            ErrorKind::InvalidSignature,
            "publish install {name}"
        );
    }

    // Resign variant
    let req_resign = PublishV3Request::sign(
        &f.op_sk,
        &audience(),
        NOW,
        &f.cert,
        manifest,
        SpkUpdate::Resign((&f.resigned).into()),
        false,
        &notify_key,
        new_operation_id().unwrap(),
        OwnerBase::genesis(),
    )
    .unwrap();
    assert_eq!(
        verify_signed(&req_resign, "relay.example", &active, NOW).unwrap(),
        f.account_id
    );
    for (name, mutate) in [
        (
            "spk_ek",
            (|r: &mut PublishV3Request| {
                if let Some(SpkUpdate::Resign(res)) = r.spk_update.as_mut() {
                    let mut ek = res.spk_ek.to_vec();
                    ek[0] ^= 1;
                    res.spk_ek = ek.into();
                }
            }) as fn(&mut PublishV3Request),
        ),
        ("resign_batch_id", |r| {
            if let Some(SpkUpdate::Resign(res)) = r.spk_update.as_mut() {
                res.batch_resignatures[0].batch_id += 1;
            }
        }),
        ("resign_leaf_count", |r| {
            if let Some(SpkUpdate::Resign(res)) = r.spk_update.as_mut() {
                res.batch_resignatures[0].leaf_count += 1;
            }
        }),
        ("resign_merkle_root", |r| {
            if let Some(SpkUpdate::Resign(res)) = r.spk_update.as_mut() {
                let mut root = res.batch_resignatures[0].merkle_root.to_vec();
                root[0] ^= 1;
                res.batch_resignatures[0].merkle_root = root.into();
            }
        }),
        ("drop_resign_batch", |r| {
            if let Some(SpkUpdate::Resign(res)) = r.spk_update.as_mut() {
                res.batch_resignatures.pop();
            }
        }),
    ] {
        let mut tampered = req_resign.clone();
        mutate(&mut tampered);
        assert_eq!(
            verify_signed(&tampered, "relay.example", &active, NOW)
                .unwrap_err()
                .kind(),
            ErrorKind::InvalidSignature,
            "publish resign {name}"
        );
    }

    // Wrong signer for cert is rejected at sign time.
    let wrong_op = OpSecretKey::from_seed(&[0x77; 32]);
    assert_eq!(
        PublishV3Request::sign(
            &wrong_op,
            &audience(),
            NOW,
            &f.cert,
            signed_manifest(f, 2),
            SpkUpdate::Install((&f.published).into()),
            false,
            &notify_key,
            new_operation_id().unwrap(),
            OwnerBase::genesis()
        )
        .unwrap_err()
        .kind(),
        ErrorKind::Malformed
    );

    // Zero-copy prost decode from owned `Bytes` still drops cleanly with zeroization.
    let encoded = req_install.encode_to_vec();
    let decoded = PublishV3Request::decode(Bytes::from(encoded)).unwrap();
    assert_eq!(decoded.notify_key.as_ref(), &notify_key);
    drop(decoded);
    let _ = (&f.root_sk, &f.prekeys);
}

#[test]
fn initial_message_validation_and_carried_digest_invariants() {
    let base = InitialBodyV3 {
        version: PROTOCOL_VERSION,
        sender_account_id: Bytes::from_static(&[1; 32]),
        manifest_digest: Bytes::from_static(&[2; 64]),
        spk_id: Bytes::from_static(&[3; 64]),
        ct_spk: Bytes::from(vec![4; ML_KEM_1024_CT_LENGTH]),
        opk_id: Bytes::from_static(&[5; 64]),
        ct_opk: Bytes::from(vec![6; ML_KEM_1024_CT_LENGTH]),
        ek_a1: Bytes::from(vec![7; ML_KEM_1024_EK_LENGTH]),
        first_message: Some(EncryptedMessage {
            header: Bytes::from(vec![8; 64]),
            content: Bytes::from(vec![9; 128]),
        }),
    };
    base.validate().unwrap();
    assert_eq!(base.handshake_id().unwrap().len(), 32);

    // Relay-stamped `id` and `enqueued_at` do not alter `carried_digest`.
    let stamped = base.clone().delivered(77, NOW);
    assert_eq!(
        base.carried_digest(),
        stamped.checked_body().unwrap().carried_digest()
    );

    // Maximum application bytes plus the unsigned inner header fit in the independent outer cap.
    assert_eq!(x3dh::MAX_USER_PAYLOAD_LEN, 8192);
    assert_eq!(
        x3dh::INITIAL_INNER_HEADER_LENGTH + x3dh::MAX_USER_PAYLOAD_LEN,
        8_268
    );
    let mut boundary = base.clone();
    let content_len = |b: &InitialBodyV3| b.first_message.as_ref().unwrap().content.len();
    boundary.first_message.as_mut().unwrap().content =
        Bytes::from(vec![0; x3dh::MAX_INITIAL_INNER_ENCODED_LEN + 16]);
    assert!(boundary.encoded_len() < MAX_INITIAL_MESSAGE_SIZE);
    // Both the content and its enclosing message acquire one more varint length byte.
    let max_content =
        content_len(&boundary) + MAX_INITIAL_MESSAGE_SIZE - boundary.encoded_len() - 2;
    boundary.first_message.as_mut().unwrap().content = Bytes::from(vec![0; max_content]);
    assert_eq!(boundary.encoded_len(), 24_576);
    boundary.validate().unwrap();
    let delivery = boundary.clone().delivered(128, NOW);
    let page = ListInitialMessagesV3Response {
        messages: vec![delivery.clone()],
        has_more: true,
        required_bytes: 0,
    };
    assert_eq!(
        page.encoded_len(),
        prost::encoding::message::encoded_len(1, &delivery) + 2
    );
    assert!(delivery.checked_body().is_ok());
    boundary.first_message.as_mut().unwrap().content = Bytes::from(vec![0; max_content + 1]);
    assert_eq!(
        boundary.validate().unwrap_err().kind(),
        ErrorKind::LimitExceeded
    );
    // Half-present OPK (only opk_id or only ct_opk) is Malformed.
    let mut half = base.clone();
    half.ct_opk = Bytes::new();
    assert_eq!(half.validate().unwrap_err().kind(), ErrorKind::Malformed);
    let mut half2 = base.clone();
    half2.opk_id = Bytes::new();
    assert_eq!(half2.validate().unwrap_err().kind(), ErrorKind::Malformed);

    // Version != 3 or id > MAX_SAFE_INTEGER is Malformed.
    let mut bad_ver = base.clone();
    bad_ver.version = 2;
    assert_eq!(bad_ver.validate().unwrap_err().kind(), ErrorKind::Malformed);
    let mut bad_id = stamped;
    bad_id.id = MAX_SAFE_INTEGER + 1;
    assert_eq!(
        bad_id.checked_body().unwrap_err().kind(),
        ErrorKind::Malformed
    );

    // Oversized header or oversized total encoded InitialBodyV3 is LimitExceeded.
    let mut big_hdr = base.clone();
    big_hdr.first_message.as_mut().unwrap().header = Bytes::from(vec![0; MAX_HEADER_SIZE + 1]);
    assert_eq!(
        big_hdr.validate().unwrap_err().kind(),
        ErrorKind::LimitExceeded
    );
    let mut big_total = base.clone();
    big_total.first_message.as_mut().unwrap().content =
        Bytes::from(vec![0; MAX_INITIAL_MESSAGE_SIZE]);
    assert_eq!(
        big_total.validate().unwrap_err().kind(),
        ErrorKind::LimitExceeded
    );
}

#[cfg(feature = "serde")]
#[test]
fn v3_proto_messages_roundtrip_serde() {
    let f = fixture();
    let manifest = signed_manifest(f, 1);
    let cert_proto = DelegationCert::from(&f.cert);
    let manifest_json = serde_json::to_string(&manifest).unwrap();
    assert_eq!(
        serde_json::from_str::<CapabilityManifestV3>(&manifest_json).unwrap(),
        manifest
    );
    let cert_json = serde_json::to_string(&cert_proto).unwrap();
    assert_eq!(
        serde_json::from_str::<DelegationCert>(&cert_json).unwrap(),
        cert_proto
    );
    let note = crate::notify_v3::Notification::notify_key_rotated(4);
    let note_json = serde_json::to_string(&note).unwrap();
    assert_eq!(
        serde_json::from_str::<crate::notify_v3::Notification>(&note_json).unwrap(),
        note
    );
}
