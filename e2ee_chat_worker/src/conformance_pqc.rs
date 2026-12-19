//! Conformance-only Pure-PQC v3 test fixture signer and verifier (`POST /conformance/pqc`).
//!
//! Strictly compiled behind `#[cfg(feature = "conformance")]` and gated by `CONFORMANCE_TOKEN` in
//! `fetch`; zero bytes of this module exist in production Worker builds. Lets the offline
//! `workerd` integration suite generate and verify genuine `SLH-DSA-SHA2-256f` delegation
//! certificates, `ML-DSA-87` signed requests/manifests/prekeys, `ML-KEM-1024` SPK/OPK Merkle
//! batches, and `HMAC-SHA512` WebSocket subscriptions without any TypeScript crypto or ECC code.

use protocol::handshake_v3::{OwnerBase, new_operation_id};
use std::{cell::RefCell, collections::HashMap};

use base64::{Engine, prelude::BASE64_STANDARD};
use party::EncryptedMessage;
use pq_identity::{
    AccountId, DelegationCert, ML_KEM_1024_EK_LENGTH, OPK_BATCH_SIGN_CONTEXT, OpSecretKey,
    RootSecretKey, SPK_SIGN_CONTEXT, opk_batch_signing_bytes, spk_id, spk_signing_bytes,
};
use prost::{Message as _, bytes::Bytes};
use protocol::{
    NormalizedAudience, PROTOCOL_VERSION,
    auth::AuthContext,
    handshake_v3::{
        AckInitialMessagesV3Request, CapabilityManifestV3, ClaimBundleV3Response,
        DelegationCert as ProtoDelegationCert, GetManifestV3Response, InitialBodyV3,
        ListInitialMessagesV3Request, OpkBatchResignatureV3, PublishV3Request,
        RefillPrekeysV3Request, SendInitialV3Request, SpkInstallV3, SpkResignV3,
        publish_v3_request::SpkUpdate,
    },
    mailbox_v3::{
        AckMessagesV3Request, FetchSignedV3Request, RegisterWriteTokenV3Request,
        RevokeWriteTokenV3Request, hash_write_token,
    },
    notify_v3::SubscribeRequest,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha512};
use worker::{Request, Response, Result};
use x3dh::LocalPrekeys;

type CertCacheKey = (u32, u32, u64, u64, u64);

/// Maximum body size accepted by the conformance-only `POST /conformance/pqc` helper (2 MiB).
const MAX_CONFORMANCE_PQC_BODY_BYTES: usize = 2 * 1024 * 1024;
/// Maximum `pad_content_bytes` accepted for oversized negative-test fixtures (256 KiB).
const MAX_CONFORMANCE_PAD_CONTENT_BYTES: usize = 256 * 1024;
/// Maximum number of OPK batch resignatures accepted in one conformance `PublishV3` call
/// (matches `protocol::limits::MAX_BATCH_RESIGNATURES`).
const MAX_CONFORMANCE_RESIGN_BATCHES: usize = protocol::limits::MAX_BATCH_RESIGNATURES;
/// Maximum entries retained in each isolate-local conformance fixture cache before eviction.
const MAX_CONFORMANCE_CACHE_ENTRIES: usize = 128;

thread_local! {
    static ROOT_KEYS: RefCell<HashMap<u32, RootSecretKey>> = RefCell::new(HashMap::new());
    static OP_KEYS: RefCell<HashMap<u32, OpSecretKey>> = RefCell::new(HashMap::new());
    static CERTS: RefCell<HashMap<CertCacheKey, DelegationCert>> = RefCell::new(HashMap::new());
}

fn sha512_32(domain: &[u8], seed: u32, extra: u8) -> [u8; 32] {
    let digest = Sha512::new()
        .chain_update(domain)
        .chain_update(seed.to_be_bytes())
        .chain_update([extra])
        .finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest[..32]);
    out
}

fn root_key(seed: u32) -> RootSecretKey {
    ROOT_KEYS.with(|cache| {
        if let Some(existing) = cache.borrow().get(&seed) {
            return existing.clone();
        }
        let sk_seed = sha512_32(b"conformance/slh-sk-seed\0", seed, 0);
        let sk_prf = sha512_32(b"conformance/slh-sk-prf\0", seed, 1);
        let pk_seed = sha512_32(b"conformance/slh-pk-seed\0", seed, 2);
        let key = RootSecretKey::from_seeds(&sk_seed, &sk_prf, &pk_seed);
        let mut map = cache.borrow_mut();
        if map.len() >= MAX_CONFORMANCE_CACHE_ENTRIES {
            map.clear();
        }
        map.insert(seed, key.clone());
        key
    })
}

fn op_key(seed: u32) -> OpSecretKey {
    OP_KEYS.with(|cache| {
        if let Some(existing) = cache.borrow().get(&seed) {
            return existing.clone();
        }
        let raw = sha512_32(b"conformance/mldsa-seed\0", seed, 0);
        let key = OpSecretKey::from_seed(&raw);
        let cloned = OpSecretKey::from_seed(&raw);
        let mut map = cache.borrow_mut();
        if map.len() >= MAX_CONFORMANCE_CACHE_ENTRIES {
            map.clear();
        }
        map.insert(seed, cloned);
        key
    })
}

fn signed_cert(
    root_seed: u32,
    op_seed: u32,
    cert_seq: u64,
    issued_at: u64,
    expires_at: u64,
) -> std::result::Result<DelegationCert, String> {
    let key = (root_seed, op_seed, cert_seq, issued_at, expires_at);
    if let Some(cached) = CERTS.with(|cache| cache.borrow().get(&key).cloned()) {
        return Ok(cached);
    }
    let root = root_key(root_seed);
    let op_pk = op_key(op_seed).public_key();
    let mut ik_seed = [0u8; pq_identity::IK_KEM_SECRET_KEY_SEED_LENGTH];
    ik_seed[..4].copy_from_slice(&op_seed.to_be_bytes());
    ik_seed[4..12].copy_from_slice(&cert_seq.to_be_bytes());
    let ik_kem_pk = pq_identity::IkKemSecretKey::from_seed(&ik_seed).public_key();
    let cert = DelegationCert::sign(&root, &op_pk, &ik_kem_pk, cert_seq, issued_at, expires_at)
        .map_err(|e| format!("DelegationCert::sign failed: {e}"))?;
    CERTS.with(|cache| {
        let mut map = cache.borrow_mut();
        if map.len() >= MAX_CONFORMANCE_CACHE_ENTRIES {
            map.clear();
        }
        map.insert(key, cert.clone());
    });
    Ok(cert)
}

fn b64_encode(bytes: &[u8]) -> String {
    BASE64_STANDARD.encode(bytes)
}

fn b64_decode(raw: &str) -> std::result::Result<Vec<u8>, String> {
    BASE64_STANDARD
        .decode(raw.as_bytes())
        .map_err(|e| format!("invalid base64: {e}"))
}

fn decode_hex_arr<const N: usize>(raw: &str) -> std::result::Result<[u8; N], String> {
    crate::decode_hex_fixed::<N>(raw).ok_or_else(|| format!("expected {}-byte hex string", N))
}

#[derive(Deserialize)]
struct ResignBatchInput {
    batch_id: u64,
    leaf_count: u32,
    merkle_root_hex: String,
}

#[derive(Deserialize)]
#[serde(tag = "action", rename_all = "snake_case")]
enum PqcAction {
    Identity {
        root_seed: u32,
    },
    HashWriteToken {
        token_hex: String,
    },
    SignPublishV3 {
        expected_base: OwnerBase,
        root_seed: u32,
        op_seed: u32,
        cert_seq: u64,
        cert_issued_at: u64,
        cert_expires_at: u64,
        audience: String,
        timestamp: u64,
        manifest_seq: u64,
        manifest_issued_at: u64,
        manifest_expires_at: u64,
        generation: u64,
        #[serde(default)]
        compromise_revoke: bool,
        notify_key_hex: String,
        /// `"install"` (default) or `"resign"`.
        #[serde(default = "default_install_mode")]
        mode: String,
        #[serde(default)]
        opk_count: usize,
        #[serde(default = "default_one")]
        batch_id: u64,
        /// Required for `mode == "resign"`.
        spk_ek_b64: Option<String>,
        #[serde(default)]
        batches: Vec<ResignBatchInput>,
        /// Optional override to test mismatched `cert_seq` or `op_seed` signing faults.
        sign_with_op_seed: Option<u32>,
        /// Optional explicit 16-byte operation ID (hex) for replay/conflict conformance tests.
        #[serde(default)]
        operation_id_hex: Option<String>,
    },
    SignRefillPrekeysV3 {
        expected_base: OwnerBase,
        root_seed: u32,
        op_seed: u32,
        cert_seq: u64,
        audience: String,
        timestamp: u64,
        generation: u64,
        batch_id: u64,
        opk_count: usize,
        /// Optional explicit 16-byte operation ID (hex) for replay/conflict conformance tests.
        #[serde(default)]
        operation_id_hex: Option<String>,
    },
    SignGetOwnStateV3 {
        root_seed: u32,
        op_seed: u32,
        cert_seq: u64,
        audience: String,
        timestamp: u64,
        operation_id: Option<String>,
    },
    SignListInitialV3 {
        root_seed: u32,
        op_seed: u32,
        cert_seq: u64,
        audience: String,
        timestamp: u64,
        #[serde(default)]
        after_id: u64,
        #[serde(default)]
        max_bytes: u32,
    },
    SignAckInitialV3 {
        root_seed: u32,
        op_seed: u32,
        cert_seq: u64,
        audience: String,
        timestamp: u64,
        ids: Vec<u64>,
    },
    SignFetchSignedV3 {
        root_seed: u32,
        op_seed: u32,
        cert_seq: u64,
        audience: String,
        timestamp: u64,
        #[serde(default)]
        after_sequence: u64,
        #[serde(default)]
        limit: u32,
        #[serde(default)]
        max_bytes: u32,
        #[serde(default)]
        ack_up_to_sequence: u64,
    },
    SignAckMessagesV3 {
        root_seed: u32,
        op_seed: u32,
        cert_seq: u64,
        audience: String,
        timestamp: u64,
        up_to_sequence: u64,
    },
    SignRegisterWriteTokenV3 {
        root_seed: u32,
        op_seed: u32,
        cert_seq: u64,
        audience: String,
        timestamp: u64,
        peer_slot_id_hex: String,
        token_hash_hex: String,
        grant_version: u64,
        #[serde(default)]
        pin_active: bool,
    },
    SignRevokeWriteTokenV3 {
        root_seed: u32,
        op_seed: u32,
        cert_seq: u64,
        audience: String,
        timestamp: u64,
        peer_slot_id_hex: String,
        token_hash_hex: Option<String>,
        min_grant_version: u64,
        /// Optional version-bounded targeted revocation ceiling (`target_through_version`).
        #[serde(default)]
        target_through_version: Option<u64>,
    },
    BuildInitialV3 {
        sender_root_seed: u32,
        recipient_account_id_hex: String,
        manifest_digest_hex: String,
        spk_id_hex: String,
        opk_id_hex: Option<String>,
        #[serde(default = "default_seed_byte")]
        seed_byte: u8,
        first_header_b64: Option<String>,
        first_content_b64: Option<String>,
        #[serde(default)]
        pad_content_bytes: usize,
    },
    SignSubscribeV3 {
        root_seed: Option<u32>,
        account_id_hex: Option<String>,
        notify_key_hex: String,
        notify_key_gen: u64,
        audience: String,
        timestamp: u64,
        nonce_hex: Option<String>,
    },
    VerifyClaimedBundleV3 {
        response_b64: String,
        pinned_cert_b64: Option<String>,
        audience: String,
        now_ms: u64,
        #[serde(default)]
        expected_account_id_hex: Option<String>,
        #[serde(default)]
        known_cert_seq: Option<u64>,
    },
    VerifyManifestV3 {
        response_b64: String,
        pinned_cert_b64: Option<String>,
        audience: String,
        now_ms: u64,
        #[serde(default)]
        expected_account_id_hex: Option<String>,
        #[serde(default)]
        known_cert_seq: Option<u64>,
        #[serde(default)]
        requested_cert_seq: Option<u64>,
    },
}

fn default_install_mode() -> String {
    "install".to_owned()
}

const fn default_one() -> u64 {
    1
}

const fn default_seed_byte() -> u8 {
    0x33
}

#[derive(Serialize)]
struct BatchSummary {
    batch_id: u64,
    leaf_count: u32,
    merkle_root_hex: String,
}

fn make_auth(
    root_seed: u32,
    cert_seq: u64,
    audience: &str,
    timestamp: u64,
) -> std::result::Result<(AccountId, AuthContext), String> {
    let account_id = root_key(root_seed).account_id();
    let aud = NormalizedAudience::parse(audience).map_err(|e| format!("invalid audience: {e}"))?;
    let auth = AuthContext::new(&aud, account_id, cert_seq, timestamp);
    Ok((account_id, auth))
}

fn dispatch_action(action: PqcAction) -> std::result::Result<serde_json::Value, String> {
    match action {
        PqcAction::Identity { root_seed } => {
            let root = root_key(root_seed);
            let root_pk = root.public_key();
            let account_id = root_pk.account_id();
            Ok(serde_json::json!({
                "account_id_hex": crate::hex(account_id.as_bytes()),
                "root_pk_b64": b64_encode(root_pk.as_bytes()),
            }))
        }
        PqcAction::HashWriteToken { token_hex } => {
            let token = decode_hex_arr::<32>(&token_hex)?;
            let hash = hash_write_token(&token);
            Ok(serde_json::json!({
                "token_hash_hex": crate::hex(&hash),
            }))
        }
        PqcAction::SignPublishV3 {
            expected_base,
            root_seed,
            op_seed,
            cert_seq,
            cert_issued_at,
            cert_expires_at,
            audience,
            timestamp,
            manifest_seq,
            manifest_issued_at,
            manifest_expires_at,
            generation,
            compromise_revoke,
            notify_key_hex,
            mode,
            opk_count,
            batch_id,
            spk_ek_b64,
            batches,
            sign_with_op_seed,
            operation_id_hex,
        } => {
            let aud = NormalizedAudience::parse(&audience)
                .map_err(|e| format!("invalid audience: {e}"))?;
            let cert = signed_cert(
                root_seed,
                op_seed,
                cert_seq,
                cert_issued_at,
                cert_expires_at,
            )?;
            let account_id = cert.account_id();
            let signer = op_key(sign_with_op_seed.unwrap_or(op_seed));
            let notify_key = decode_hex_arr::<32>(&notify_key_hex)?;

            let (spk_id_bytes, spk_ek_bytes, spk_update, initial_batch): (
                [u8; 64],
                Vec<u8>,
                SpkUpdate,
                Option<BatchSummary>,
            ) = if mode == "install" {
                let mut prekeys = LocalPrekeys::new();
                if batch_id > 1 {
                    prekeys
                        .advance_batch_id_floor(batch_id - 1)
                        .map_err(|e| format!("advance_batch_id_floor: {e}"))?;
                }
                let (published, _) = prekeys
                    .generate_pending_with_generation(&account_id, &signer, generation, opk_count)
                    .map_err(|e| format!("generate_pending_with_generation: {e}"))?;
                let summary = published.opk_batch.as_ref().map(|b| BatchSummary {
                    batch_id: b.batch_id,
                    leaf_count: b.leaf_count,
                    merkle_root_hex: crate::hex(&b.merkle_root),
                });
                let spk_id_out = published.spk.spk_id;
                let spk_ek_out = published.spk.spk_ek.as_slice().to_vec();
                let install: SpkInstallV3 = (&published).into();
                (spk_id_out, spk_ek_out, SpkUpdate::Install(install), summary)
            } else if mode == "resign" {
                let spk_ek_raw = b64_decode(
                    spk_ek_b64
                        .as_deref()
                        .ok_or("spk_ek_b64 required for resign mode")?,
                )?;
                if spk_ek_raw.len() != ML_KEM_1024_EK_LENGTH {
                    return Err("spk_ek_b64 must decode to 1,568 bytes".into());
                }
                let computed_spk_id = spk_id(&spk_ek_raw).map_err(|e| format!("spk_id: {e}"))?;
                let spk_msg =
                    spk_signing_bytes(&account_id, generation, &computed_spk_id, &spk_ek_raw)
                        .map_err(|e| format!("spk_signing_bytes: {e}"))?;
                let spk_sig = signer
                    .try_sign(SPK_SIGN_CONTEXT, &spk_msg)
                    .map_err(|e| format!("sign spk: {e}"))?;
                if batches.len() > MAX_CONFORMANCE_RESIGN_BATCHES {
                    return Err(format!(
                        "too many resign batches ({} > {MAX_CONFORMANCE_RESIGN_BATCHES})",
                        batches.len()
                    ));
                }
                let mut resigns = Vec::with_capacity(batches.len());
                for batch in batches {
                    let root = decode_hex_arr::<64>(&batch.merkle_root_hex)?;
                    let msg = opk_batch_signing_bytes(
                        &account_id,
                        generation,
                        batch.batch_id,
                        batch.leaf_count,
                        &root,
                    );
                    let sig = signer
                        .try_sign(OPK_BATCH_SIGN_CONTEXT, &msg)
                        .map_err(|e| format!("sign opk batch: {e}"))?;
                    resigns.push(OpkBatchResignatureV3 {
                        batch_id: batch.batch_id,
                        leaf_count: batch.leaf_count,
                        merkle_root: Bytes::copy_from_slice(&root),
                        batch_sig: Bytes::copy_from_slice(sig.as_slice()),
                    });
                }
                let resign = SpkResignV3 {
                    spk_ek: Bytes::copy_from_slice(&spk_ek_raw),
                    spk_sig: Bytes::copy_from_slice(spk_sig.as_slice()),
                    batch_resignatures: resigns,
                };
                (computed_spk_id, spk_ek_raw, SpkUpdate::Resign(resign), None)
            } else {
                return Err(format!("unknown publish mode: {mode}"));
            };

            let mut manifest = CapabilityManifestV3 {
                version: PROTOCOL_VERSION,
                audience: aud.as_str().to_owned(),
                account_id: Bytes::copy_from_slice(account_id.as_bytes()),
                cert_seq,
                manifest_seq,
                generation,
                issued_at: manifest_issued_at,
                expires_at: manifest_expires_at,
                spk_id: Bytes::copy_from_slice(&spk_id_bytes),
                signature: Bytes::new(),
            };
            manifest
                .sign(&signer)
                .map_err(|e| format!("manifest.sign: {e}"))?;
            let manifest_digest = manifest
                .digest()
                .map_err(|e| format!("manifest.digest: {e}"))?;

            let op_id = match operation_id_hex.as_deref() {
                Some(raw) => decode_hex_arr::<16>(raw)?,
                None => new_operation_id().map_err(|e| e.to_string())?,
            };
            let request = PublishV3Request::sign(
                &signer,
                &aud,
                timestamp,
                &cert,
                manifest,
                spk_update,
                compromise_revoke,
                &notify_key,
                op_id,
                expected_base,
            )
            .map_err(|e| format!("PublishV3Request::sign: {e}"))?;
            let proto_cert: ProtoDelegationCert = (&cert).into();

            Ok(serde_json::json!({
                "request_b64": b64_encode(&request.encode_to_vec()),
                "cert_b64": b64_encode(&proto_cert.encode_to_vec()),
                "account_id_hex": crate::hex(account_id.as_bytes()),
                "spk_id_hex": crate::hex(&spk_id_bytes),
                "spk_ek_b64": b64_encode(&spk_ek_bytes),
                "manifest_digest_hex": crate::hex(&manifest_digest),
                "initial_batch": initial_batch,
                "operation_id_hex": crate::hex(&op_id),
            }))
        }
        PqcAction::SignRefillPrekeysV3 {
            expected_base,
            root_seed,
            op_seed,
            cert_seq,
            audience,
            timestamp,
            generation,
            batch_id,
            opk_count,
            operation_id_hex,
        } => {
            let (account_id, auth) = make_auth(root_seed, cert_seq, &audience, timestamp)?;
            let signer = op_key(op_seed);
            let mut prekeys = LocalPrekeys::new();
            let _ = prekeys
                .generate_pending_with_generation(&account_id, &signer, generation, 0)
                .map_err(|e| format!("generate_pending_with_generation: {e}"))?;
            if batch_id > 1 {
                prekeys
                    .advance_batch_id_floor(batch_id - 1)
                    .map_err(|e| format!("advance_batch_id_floor: {e}"))?;
            }
            let batch = prekeys
                .add_opk_batch(&account_id, &signer, opk_count)
                .map_err(|e| format!("add_opk_batch: {e}"))?;
            let op_id = match operation_id_hex.as_deref() {
                Some(raw) => decode_hex_arr::<16>(raw)?,
                None => new_operation_id().map_err(|e| e.to_string())?,
            };
            let request =
                RefillPrekeysV3Request::sign(&signer, &auth, (&batch).into(), op_id, expected_base)
                    .map_err(|e| format!("RefillPrekeysV3Request::sign: {e}"))?;
            Ok(serde_json::json!({
                "request_b64": b64_encode(&request.encode_to_vec()),
                "batch_id": batch.batch_id,
                "leaf_count": batch.leaf_count,
                "merkle_root_hex": crate::hex(&batch.merkle_root),
                "operation_id_hex": crate::hex(&op_id),
            }))
        }
        PqcAction::SignGetOwnStateV3 {
            root_seed,
            op_seed,
            cert_seq,
            audience,
            timestamp,
            operation_id,
        } => {
            let (_, auth) = make_auth(root_seed, cert_seq, &audience, timestamp)?;
            let id = operation_id
                .as_deref()
                .map(decode_hex_arr::<16>)
                .transpose()?;
            let req =
                protocol::handshake_v3::GetOwnStateV3Request::sign(&op_key(op_seed), &auth, id)
                    .map_err(|e| e.to_string())?;
            Ok(serde_json::json!({"request_b64":b64_encode(&req.encode_to_vec())}))
        }
        PqcAction::SignListInitialV3 {
            root_seed,
            op_seed,
            cert_seq,
            audience,
            timestamp,
            after_id,
            max_bytes,
        } => {
            let (_, auth) = make_auth(root_seed, cert_seq, &audience, timestamp)?;
            let signer = op_key(op_seed);
            let request = ListInitialMessagesV3Request::sign(&signer, &auth, after_id, max_bytes)
                .map_err(|e| format!("ListInitialMessagesV3Request::sign: {e}"))?;
            Ok(serde_json::json!({
                "request_b64": b64_encode(&request.encode_to_vec()),
            }))
        }
        PqcAction::SignAckInitialV3 {
            root_seed,
            op_seed,
            cert_seq,
            audience,
            timestamp,
            ids,
        } => {
            let (_, auth) = make_auth(root_seed, cert_seq, &audience, timestamp)?;
            let signer = op_key(op_seed);
            let request = AckInitialMessagesV3Request::sign(&signer, &auth, ids)
                .map_err(|e| format!("AckInitialMessagesV3Request::sign: {e}"))?;
            Ok(serde_json::json!({
                "request_b64": b64_encode(&request.encode_to_vec()),
            }))
        }
        PqcAction::SignFetchSignedV3 {
            root_seed,
            op_seed,
            cert_seq,
            audience,
            timestamp,
            after_sequence,
            limit,
            max_bytes,
            ack_up_to_sequence,
        } => {
            let (_, auth) = make_auth(root_seed, cert_seq, &audience, timestamp)?;
            let signer = op_key(op_seed);
            let request = FetchSignedV3Request::sign(
                &signer,
                &auth,
                after_sequence,
                limit,
                max_bytes,
                ack_up_to_sequence,
            )
            .map_err(|e| format!("FetchSignedV3Request::sign: {e}"))?;
            Ok(serde_json::json!({
                "request_b64": b64_encode(&request.encode_to_vec()),
            }))
        }
        PqcAction::SignAckMessagesV3 {
            root_seed,
            op_seed,
            cert_seq,
            audience,
            timestamp,
            up_to_sequence,
        } => {
            let (_, auth) = make_auth(root_seed, cert_seq, &audience, timestamp)?;
            let signer = op_key(op_seed);
            let request = AckMessagesV3Request::sign(&signer, &auth, up_to_sequence)
                .map_err(|e| format!("AckMessagesV3Request::sign: {e}"))?;
            Ok(serde_json::json!({
                "request_b64": b64_encode(&request.encode_to_vec()),
            }))
        }
        PqcAction::SignRegisterWriteTokenV3 {
            root_seed,
            op_seed,
            cert_seq,
            audience,
            timestamp,
            peer_slot_id_hex,
            token_hash_hex,
            grant_version,
            pin_active,
        } => {
            let (_, auth) = make_auth(root_seed, cert_seq, &audience, timestamp)?;
            let signer = op_key(op_seed);
            let peer_slot_id = decode_hex_arr::<32>(&peer_slot_id_hex)?;
            let token_hash = decode_hex_arr::<64>(&token_hash_hex)?;
            let request = RegisterWriteTokenV3Request::sign(
                &signer,
                &auth,
                &peer_slot_id,
                &token_hash,
                grant_version,
                pin_active,
            )
            .map_err(|e| format!("RegisterWriteTokenV3Request::sign: {e}"))?;
            Ok(serde_json::json!({
                "request_b64": b64_encode(&request.encode_to_vec()),
            }))
        }
        PqcAction::SignRevokeWriteTokenV3 {
            root_seed,
            op_seed,
            cert_seq,
            audience,
            timestamp,
            peer_slot_id_hex,
            token_hash_hex,
            min_grant_version,
            target_through_version,
        } => {
            let (_, auth) = make_auth(root_seed, cert_seq, &audience, timestamp)?;
            let signer = op_key(op_seed);
            let peer_slot_id = decode_hex_arr::<32>(&peer_slot_id_hex)?;
            let token_hash = token_hash_hex
                .as_deref()
                .map(decode_hex_arr::<64>)
                .transpose()?;
            let request = RevokeWriteTokenV3Request::sign_with_target_floor(
                &signer,
                &auth,
                &peer_slot_id,
                token_hash.as_ref(),
                min_grant_version,
                target_through_version,
            )
            .map_err(|e| format!("RevokeWriteTokenV3Request::sign_with_target_floor: {e}"))?;
            Ok(serde_json::json!({
                "request_b64": b64_encode(&request.encode_to_vec()),
            }))
        }
        PqcAction::BuildInitialV3 {
            sender_root_seed,
            recipient_account_id_hex,
            manifest_digest_hex,
            spk_id_hex,
            opk_id_hex,
            seed_byte,
            first_header_b64,
            first_content_b64,
            pad_content_bytes,
        } => {
            let sender_id = root_key(sender_root_seed).account_id();
            let recipient_id = decode_hex_arr::<32>(&recipient_account_id_hex)?;
            let manifest_digest = decode_hex_arr::<64>(&manifest_digest_hex)?;
            let spk_id = decode_hex_arr::<64>(&spk_id_hex)?;
            let ct_spk = vec![seed_byte; protocol::handshake_v3::ML_KEM_1024_CT_LENGTH];
            let (opk_id_bytes, ct_opk_bytes) = match opk_id_hex {
                Some(raw) => {
                    let id = decode_hex_arr::<64>(&raw)?;
                    (
                        Bytes::copy_from_slice(&id),
                        Bytes::from(vec![
                            seed_byte.wrapping_add(1);
                            protocol::handshake_v3::ML_KEM_1024_CT_LENGTH
                        ]),
                    )
                }
                None => (Bytes::new(), Bytes::new()),
            };
            let ek_a1 = vec![seed_byte.wrapping_add(2); ML_KEM_1024_EK_LENGTH];
            let first_header = match first_header_b64 {
                Some(raw) => b64_decode(&raw)?,
                None => vec![seed_byte.wrapping_add(3); 64],
            };
            let mut first_content = match first_content_b64 {
                Some(raw) => b64_decode(&raw)?,
                None => vec![seed_byte.wrapping_add(4); 128],
            };
            if pad_content_bytes > MAX_CONFORMANCE_PAD_CONTENT_BYTES {
                return Err(format!(
                    "pad_content_bytes ({pad_content_bytes}) exceeds conformance ceiling ({MAX_CONFORMANCE_PAD_CONTENT_BYTES})"
                ));
            }
            if pad_content_bytes > first_content.len() {
                first_content.resize(pad_content_bytes, seed_byte.wrapping_add(5));
            }
            let initial = InitialBodyV3 {
                version: PROTOCOL_VERSION,
                sender_account_id: Bytes::copy_from_slice(sender_id.as_bytes()),
                manifest_digest: Bytes::copy_from_slice(&manifest_digest),
                spk_id: Bytes::copy_from_slice(&spk_id),
                ct_spk: Bytes::from(ct_spk),
                opk_id: opk_id_bytes,
                ct_opk: ct_opk_bytes,
                ek_a1: Bytes::from(ek_a1),
                first_message: Some(EncryptedMessage {
                    header: Bytes::from(first_header),
                    content: Bytes::from(first_content),
                }),
            };
            let hid = initial
                .handshake_id()
                .map_err(|e| format!("handshake_id: {e}"))?;
            let initial_raw = initial.encode_to_vec();
            let request = SendInitialV3Request {
                recipient_account_id: Bytes::copy_from_slice(&recipient_id),
                message: Some(initial),
            };
            Ok(serde_json::json!({
                "initial_b64": b64_encode(&initial_raw),
                "request_b64": b64_encode(&request.encode_to_vec()),
                "handshake_id_hex": crate::hex(&hid),
                "raw_byte_len": initial_raw.len(),
            }))
        }
        PqcAction::SignSubscribeV3 {
            root_seed,
            account_id_hex,
            notify_key_hex,
            notify_key_gen,
            audience,
            timestamp,
            nonce_hex,
        } => {
            let account_id = match (root_seed, account_id_hex) {
                (Some(seed), _) => root_key(seed).account_id(),
                (None, Some(hex)) => AccountId::from_bytes(decode_hex_arr::<32>(&hex)?),
                (None, None) => return Err("root_seed or account_id_hex required".into()),
            };
            let notify_key = decode_hex_arr::<32>(&notify_key_hex)?;
            let aud = NormalizedAudience::parse(&audience)
                .map_err(|e| format!("invalid audience: {e}"))?;
            let sub = match nonce_hex {
                Some(raw) => {
                    let nonce = decode_hex_arr::<16>(&raw)?;
                    SubscribeRequest::sign_with_nonce(
                        &notify_key,
                        notify_key_gen,
                        &account_id,
                        &aud,
                        timestamp,
                        nonce,
                    )
                }
                None => SubscribeRequest::sign(
                    &notify_key,
                    notify_key_gen,
                    &account_id,
                    &aud,
                    timestamp,
                ),
            }
            .map_err(|e| format!("SubscribeRequest::sign: {e}"))?;
            Ok(serde_json::json!({
                "header_value": sub.to_header_value(),
                "sub_b64": b64_encode(&sub.encode_to_vec()),
                "nonce_hex": crate::hex(&sub.nonce),
                "mac_hex": crate::hex(&sub.mac),
            }))
        }
        PqcAction::VerifyClaimedBundleV3 {
            response_b64,
            pinned_cert_b64,
            audience,
            now_ms,
            expected_account_id_hex,
            known_cert_seq,
        } => {
            let raw = b64_decode(&response_b64)?;
            let response = ClaimBundleV3Response::decode(raw.as_slice())
                .map_err(|e| format!("decode ClaimBundleV3Response: {e}"))?;
            if response.cert_seq == 0
                || response.cert_seq > pq_identity::MAX_SAFE_INTEGER
                || response.revoked_before_seq > response.cert_seq
            {
                return Err("ClaimBundleV3Response cert_seq/revoked_before_seq invalid".into());
            }
            if let Some(known) = known_cert_seq
                && (known == 0 || response.cert_seq != known)
                && response.cert.is_none()
            {
                return Err("ClaimBundleV3Response omitted uncached active cert".into());
            }
            let has_cert = response.cert.is_some();
            let cert = match response
                .active_cert()
                .map_err(|e| format!("active_cert: {e}"))?
            {
                Some(cert) => cert,
                None => {
                    let raw_cert = b64_decode(
                        pinned_cert_b64
                            .as_deref()
                            .ok_or("pinned_cert_b64 required when response omits cert")?,
                    )?;
                    let proto_cert = ProtoDelegationCert::decode(raw_cert.as_slice())
                        .map_err(|e| format!("decode pinned cert: {e}"))?;
                    DelegationCert::try_from(&proto_cert)
                        .map_err(|e| format!("pinned cert parse: {e}"))?
                }
            };
            if cert.cert_seq() != response.cert_seq {
                return Err("ClaimBundleV3Response active cert_seq mismatch".into());
            }
            let expected_account = match expected_account_id_hex.as_deref() {
                Some(hex) => AccountId::from_bytes(decode_hex_arr::<32>(hex)?),
                None => cert.account_id(),
            };
            let aud = NormalizedAudience::parse(&audience)
                .map_err(|e| format!("invalid audience: {e}"))?;
            let live = pq_identity::manifest::VerifiedLiveCert::verify(
                &cert,
                &cert.root_pk(),
                &expected_account,
                None,
                now_ms,
            )
            .map_err(|e| format!("cert: {e}"))?;
            let verified = response
                .verify_bundle(&live, aud.as_str())
                .map_err(|e| format!("verify_bundle failed: {e}"))?;
            if let Some(manifest) = response.manifest.as_ref() {
                if manifest.cert_seq != response.cert_seq {
                    return Err("ClaimBundleV3Response manifest cert_seq mismatch".into());
                }
                manifest
                    .check_window(now_ms)
                    .map_err(|e| format!("manifest.check_window failed: {e}"))?;
            }
            let bundle = verified.raw();
            let (has_opk, opk_batch_id, opk_leaf_index, opk_leaf_count, opk_id_hex) =
                match &bundle.opk {
                    Some(opk) => (
                        true,
                        Some(opk.batch_id),
                        Some(opk.proof.leaf_index),
                        Some(opk.proof.leaf_count),
                        Some(crate::hex(&opk.opk_id)),
                    ),
                    None => (false, None, None, None, None),
                };
            Ok(serde_json::json!({
                "ok": true,
                "cert_seq": response.cert_seq,
                "revoked_before_seq": response.revoked_before_seq,
                "has_cert": has_cert,
                "generation": bundle.generation,
                "spk_id_hex": crate::hex(&bundle.spk.spk_id),
                "manifest_digest_hex": crate::hex(&bundle.manifest_digest),
                "has_opk": has_opk,
                "opk_batch_id": opk_batch_id,
                "opk_leaf_index": opk_leaf_index,
                "opk_leaf_count": opk_leaf_count,
                "opk_id_hex": opk_id_hex,
            }))
        }
        PqcAction::VerifyManifestV3 {
            response_b64,
            pinned_cert_b64,
            audience,
            now_ms,
            expected_account_id_hex,
            known_cert_seq,
            requested_cert_seq,
        } => {
            let raw = b64_decode(&response_b64)?;
            let response = GetManifestV3Response::decode(raw.as_slice())
                .map_err(|e| format!("decode GetManifestV3Response: {e}"))?;
            if response.cert_seq == 0
                || response.cert_seq > pq_identity::MAX_SAFE_INTEGER
                || response.revoked_before_seq > response.cert_seq
            {
                return Err("GetManifestV3Response cert_seq/revoked_before_seq invalid".into());
            }
            if let Some(known) = known_cert_seq
                && (known == 0 || response.cert_seq != known)
                && response.cert.is_none()
            {
                return Err("GetManifestV3Response omitted uncached active cert".into());
            }
            let has_cert = response.cert.is_some();
            let cert = match response
                .active_cert()
                .map_err(|e| format!("active_cert: {e}"))?
            {
                Some(cert) => cert,
                None => {
                    let raw_cert = b64_decode(
                        pinned_cert_b64
                            .as_deref()
                            .ok_or("pinned_cert_b64 required when response omits cert")?,
                    )?;
                    let proto_cert = ProtoDelegationCert::decode(raw_cert.as_slice())
                        .map_err(|e| format!("decode pinned cert: {e}"))?;
                    DelegationCert::try_from(&proto_cert)
                        .map_err(|e| format!("pinned cert parse: {e}"))?
                }
            };
            if cert.cert_seq() != response.cert_seq {
                return Err("GetManifestV3Response active cert_seq mismatch".into());
            }
            let expected_account = match expected_account_id_hex.as_deref() {
                Some(hex) => AccountId::from_bytes(decode_hex_arr::<32>(hex)?),
                None => cert.account_id(),
            };
            cert.verify_live(
                &expected_account,
                None,
                None,
                now_ms,
                pq_identity::MAX_CLOCK_SKEW_MS,
            )
            .map_err(|e| format!("SLH-DSA cert verify_live failed: {e}"))?;
            let aud = NormalizedAudience::parse(&audience)
                .map_err(|e| format!("invalid audience: {e}"))?;
            let manifest = response
                .manifest
                .as_ref()
                .ok_or("missing manifest in GetManifestV3Response")?;
            if manifest.cert_seq != response.cert_seq {
                return Err("GetManifestV3Response manifest cert_seq mismatch".into());
            }
            manifest
                .verify(&cert.op_public_key(), aud.as_str(), &expected_account)
                .map_err(|e| format!("manifest.verify failed: {e}"))?;
            manifest
                .check_window(now_ms)
                .map_err(|e| format!("manifest.check_window failed: {e}"))?;
            let manifest_digest = manifest
                .digest()
                .map_err(|e| format!("manifest.digest: {e}"))?;
            let (requested_cert_seq_out, requested_superseded_at) = match response
                .requested()
                .map_err(|e| format!("requested(): {e}"))?
            {
                Some((req_cert, superseded_at)) => {
                    let req_seq = req_cert.cert_seq();
                    if let Some(expected_req) = requested_cert_seq
                        && (expected_req == 0 || req_seq != expected_req)
                    {
                        return Err("GetManifestV3Response requested_cert cert_seq mismatch".into());
                    }
                    if req_seq > response.cert_seq {
                        return Err(
                            "GetManifestV3Response returned requested_cert newer than active cert_seq"
                                .into(),
                        );
                    }
                    if req_seq < response.revoked_before_seq {
                        return Err("GetManifestV3Response returned revoked requested_cert".into());
                    }
                    if superseded_at.is_some_and(|ts| ts == 0 || ts > pq_identity::MAX_SAFE_INTEGER)
                    {
                        return Err("GetManifestV3Response invalid requested_superseded_at".into());
                    }
                    if req_seq == response.cert_seq {
                        if superseded_at.is_some() {
                            return Err(
                                "GetManifestV3Response active requested_cert unexpectedly had superseded_at"
                                    .into(),
                            );
                        }
                        if req_cert.cert_body_bytes() != cert.cert_body_bytes() {
                            return Err(
                                "GetManifestV3Response active requested_cert body differs from active cert"
                                    .into(),
                            );
                        }
                    } else if superseded_at.is_none() {
                        return Err(
                            "GetManifestV3Response superseded requested_cert missing superseded_at"
                                .into(),
                        );
                    }
                    req_cert
                        .validate_cheap(Some(&expected_account), Some(&cert.root_pk()))
                        .and_then(|()| req_cert.verify_signature())
                        .map_err(|e| format!("requested cert SLH-DSA verify failed: {e}"))?;
                    (Some(req_seq), superseded_at)
                }
                None => {
                    if let Some(expected_req) = requested_cert_seq
                        && expected_req == response.cert_seq
                    {
                        return Err(
                            "GetManifestV3Response omitted explicitly requested active cert".into(),
                        );
                    }
                    (None, None)
                }
            };
            Ok(serde_json::json!({
                "ok": true,
                "cert_seq": response.cert_seq,
                "revoked_before_seq": response.revoked_before_seq,
                "has_cert": has_cert,
                "manifest_seq": manifest.manifest_seq,
                "generation": manifest.generation,
                "spk_id_hex": crate::hex(&manifest.spk_id),
                "manifest_digest_hex": crate::hex(&manifest_digest),
                "requested_cert_seq": requested_cert_seq_out,
                "requested_superseded_at": requested_superseded_at,
            }))
        }
    }
}

pub(crate) async fn handle(mut request: Request) -> Result<Response> {
    let body = match crate::read_body(&mut request, MAX_CONFORMANCE_PQC_BODY_BYTES).await {
        Ok(body) => body,
        Err(crate::BodyReadError::TooLarge) => {
            return Response::error("conformance PQC payload too large", 413);
        }
        Err(crate::BodyReadError::InvalidContentLength | crate::BodyReadError::Incomplete) => {
            return Response::error("malformed conformance PQC body", 400);
        }
        Err(crate::BodyReadError::Transport(err)) => {
            return Response::error(format!("failed reading conformance PQC body: {err}"), 503);
        }
    };
    let action: PqcAction = match serde_json::from_slice(&body) {
        Ok(action) => action,
        Err(err) => return Response::error(format!("invalid conformance PQC payload: {err}"), 400),
    };
    match dispatch_action(action) {
        Ok(value) => Response::from_json(&value),
        Err(err) => Response::from_json(&serde_json::json!({
            "ok": false,
            "error": err,
        }))
        .map(|resp| resp.with_status(422)),
    }
}
