//! Conformance suites every storage backend should pass.
//!
//! Each suite takes a fresh, empty store and panics on the first failure.

mod attachment;
mod handshake;
mod mailbox;
mod notify;

pub use attachment::attachment_store;
pub use handshake::{handshake_store_v3, handshake_store_v3_at};
pub use mailbox::{mailbox_store_v3, mailbox_store_v3_at};
pub use notify::{notify_store_v3, notify_store_v3_at};

use bytes::Bytes;
use pq_identity::{
    AccountId, DEFAULT_CERT_TTL_MS, DelegationCert, ML_KEM_1024_EK_LENGTH, OP_PUBLIC_KEY_LENGTH,
    OP_SIGNATURE_LENGTH, OpSignature, OpkMerkleTree, ROOT_PUBLIC_KEY_LENGTH, ROOT_SIGNATURE_LENGTH,
    RootPublicKey, opk_id, spk_id,
};

use crate::{
    ML_KEM_1024_CT_LENGTH, OpkBatchInputV3, OpkLeafInputV3, PublishV3Record, SpkPublishV3,
    StoredCapabilityManifestV3, StoredInitialMessageV3, StoredSpkV3, V3_PROTOCOL_VERSION,
    compute_handshake_id,
};

/// Default deterministic base wall-clock timestamp (ms since Unix epoch) used by convenience
/// conformance entrypoints.
pub const BASE_NOW_MS: u64 = 1_750_000_000_000;

pub(crate) fn test_root_pk(seed: u8) -> RootPublicKey {
    let mut bytes = [seed; ROOT_PUBLIC_KEY_LENGTH];
    bytes[0] = seed;
    bytes[63] = seed.wrapping_mul(3).wrapping_add(1);
    RootPublicKey::from_bytes(bytes)
}

pub(crate) fn test_cert(
    root_pk: RootPublicKey,
    op_tag: u8,
    cert_seq: u64,
    issued_at: u64,
    expires_at: u64,
) -> DelegationCert {
    let mut op_pk = vec![op_tag; OP_PUBLIC_KEY_LENGTH];
    op_pk[0] = op_tag;
    op_pk[1] = (cert_seq & 0xFF) as u8;
    let mut ik_kem_pk = vec![op_tag & 0x0F; pq_identity::IK_KEM_PUBLIC_KEY_LENGTH];
    ik_kem_pk[0] = op_tag & 0x0F;
    ik_kem_pk[1] = (cert_seq & 0x0F) as u8;
    let sig = vec![op_tag.wrapping_add(0x40); ROOT_SIGNATURE_LENGTH];
    DelegationCert::from_raw_parts(
        V3_PROTOCOL_VERSION,
        root_pk.as_bytes(),
        &op_pk,
        &ik_kem_pk,
        cert_seq,
        issued_at,
        expires_at,
        &sig,
    )
    .expect("valid test cert")
}

pub(crate) fn test_op_sig(tag: u8) -> OpSignature {
    OpSignature::from_slice(&vec![tag; OP_SIGNATURE_LENGTH]).expect("valid test op sig")
}

pub(crate) fn test_spk(generation: u64, tag: u8, sig_tag: u8) -> StoredSpkV3 {
    let mut ek = vec![tag; ML_KEM_1024_EK_LENGTH];
    ek[0] = tag;
    ek[1] = (generation & 0xFF) as u8;
    let ek = Bytes::from(ek);
    let id = spk_id(&ek).expect("valid spk ek");
    StoredSpkV3 {
        generation,
        spk_id: id,
        spk_ek: ek,
        spk_sig: test_op_sig(sig_tag),
    }
}

pub(crate) fn test_opk_batch(
    batch_id: u64,
    generation: u64,
    count: usize,
    seed: u8,
    sig_tag: u8,
) -> OpkBatchInputV3 {
    let mut leaves = Vec::with_capacity(count);
    let mut eks = Vec::with_capacity(count);
    for idx in 0..count {
        let mut ek = vec![seed; ML_KEM_1024_EK_LENGTH];
        ek[0] = seed;
        ek[1] = (batch_id & 0xFF) as u8;
        ek[2] = ((batch_id >> 8) & 0xFF) as u8;
        ek[3] = idx as u8;
        let ek_bytes = Bytes::from(ek);
        let id = opk_id(&ek_bytes).expect("valid opk ek");
        eks.push(ek_bytes.clone());
        leaves.push(OpkLeafInputV3 {
            opk_id: id,
            opk_ek: ek_bytes,
        });
    }
    let tree = OpkMerkleTree::from_opk_eks(&eks).expect("valid merkle tree");
    OpkBatchInputV3 {
        batch_id,
        generation,
        merkle_root: tree.root(),
        batch_sig: test_op_sig(sig_tag),
        leaves,
    }
}

pub(crate) fn test_manifest(
    account_id: AccountId,
    cert_seq: u64,
    manifest_seq: u64,
    spk: &StoredSpkV3,
    now_ms: u64,
    sig_tag: u8,
) -> StoredCapabilityManifestV3 {
    StoredCapabilityManifestV3 {
        version: V3_PROTOCOL_VERSION,
        audience: "chat.example".to_string(),
        account_id,
        cert_seq,
        manifest_seq,
        generation: spk.generation,
        issued_at: now_ms,
        expires_at: now_ms + DEFAULT_CERT_TTL_MS,
        spk_id: spk.spk_id,
        signature: test_op_sig(sig_tag),
        manifest_blob: Bytes::from(format!("manifest-{cert_seq}-{manifest_seq}")),
    }
}

pub(crate) fn test_initial_publish(
    root_pk: RootPublicKey,
    now_ms: u64,
    initial_opk_batch: Option<OpkBatchInputV3>,
    notify_key: [u8; 32],
) -> PublishV3Record {
    let account_id = root_pk.account_id();
    let cert = test_cert(root_pk, 0x11, 1, now_ms, now_ms + DEFAULT_CERT_TTL_MS);
    let spk = test_spk(1, 0x21, 0x31);
    let manifest = test_manifest(account_id, 1, 1, &spk, now_ms, 0x41);
    PublishV3Record {
        mutation: crate::testing::test_mutation(0, 0, 0),
        cert,
        manifest,
        spk_update: SpkPublishV3::Install {
            spk,
            initial_opk_batch,
        },
        compromise_revoke: false,
        notify_key: notify_key.into(),
        timestamp: now_ms,
    }
}

pub(crate) fn test_initial_message(
    sender_account_id: AccountId,
    recipient_account_id: AccountId,
    spk_id: [u8; 64],
    tag: u8,
    content_len: usize,
) -> StoredInitialMessageV3 {
    let mut ct_spk = vec![tag; ML_KEM_1024_CT_LENGTH];
    ct_spk[0] = tag;
    ct_spk[1] = 0xAA;
    let ct_spk = Bytes::from(ct_spk);
    let handshake_id = compute_handshake_id(&ct_spk, None).expect("valid hid");
    StoredInitialMessageV3 {
        id: 0,
        enqueued_at: 0,
        version: V3_PROTOCOL_VERSION,
        sender_account_id,
        recipient_account_id,
        handshake_id,
        manifest_digest: [tag.wrapping_add(1); 64],
        spk_id,
        ct_spk,
        opk_id: None,
        ct_opk: None,
        ek_a1: Bytes::from(vec![tag.wrapping_add(2); ML_KEM_1024_EK_LENGTH]),
        first_header: Bytes::from(vec![tag.wrapping_add(3); 64]),
        first_content: Bytes::from(vec![tag.wrapping_add(4); content_len]),
        byte_len: 0,
    }
}

/// Construct a distinct logical operation for a storage conformance command.
pub fn test_mutation(
    cert_seq: u64,
    manifest_seq: u64,
    max_batch_id: u64,
) -> crate::owner::MutationStamp {
    use std::sync::atomic::{AtomicU32, Ordering};
    static NEXT: AtomicU32 = AtomicU32::new(1);
    let n = NEXT.fetch_add(1, Ordering::Relaxed);
    crate::owner::MutationStamp {
        operation_id: u128::from(n).to_be_bytes(),
        effect_digest: [n as u8; 64],
        expected_base: if cert_seq == 0 {
            crate::owner::OwnerBase::genesis()
        } else {
            crate::owner::OwnerBase::active(cert_seq, manifest_seq, max_batch_id)
        },
    }
}
