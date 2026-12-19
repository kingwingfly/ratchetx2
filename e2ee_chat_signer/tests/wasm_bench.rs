//! Browser `wasm-bindgen-test` suite verifying:
//! 1. `slh_signer` wire protocol (`"slh_keygen"`, `"slh_sign_cert"`, malformed frames) and immediate
//!    JS `Uint8Array` / `ArrayBuffer` / `DataView` buffer zeroing.
//! 2. Zero WASM stack overflow on `wasm32-unknown-unknown` for real `SLH-DSA-SHA2-256f` keygen /
//!    hedged sign / verify and `ML-DSA-87` keygen / hedged sign / verify.
//! 3. Real WASM execution timings and deterministic KAT cross-platform parity with native.

#![cfg(target_arch = "wasm32")]

use e2ee_chat_signer::{
    CERT_BODY_LENGTH, OP_SLH_KEYGEN, OP_SLH_SIGN_CERT, ROOT_PUBLIC_KEY_LENGTH,
    ROOT_SECRET_KEY_LENGTH, ROOT_SIGNATURE_LENGTH, wire,
};
use js_sys::{Array, ArrayBuffer, DataView, Date, Uint8Array};
use pq_identity::{
    DELEGATION_CERT_CONTEXT, DelegationCert, DelegationCertBody, IkKemSecretKey, MAX_CLOCK_SKEW_MS,
    OpSecretKey, OpkMerkleTree, RootPublicKey, RootSecretKey, RootSignature, SPK_SIGN_CONTEXT,
};
use sha2::{Digest, Sha512};
use wasm_bindgen::{JsCast, JsValue};
use wasm_bindgen_test::{console_log, wasm_bindgen_test, wasm_bindgen_test_configure};

wasm_bindgen_test_configure!(run_in_browser);

fn now_ms() -> f64 {
    Date::now()
}

fn is_all_zero(view: &Uint8Array) -> bool {
    let mut buf = vec![0u8; view.length() as usize];
    view.copy_to(&mut buf);
    buf.iter().all(|&b| b == 0)
}

#[wasm_bindgen_test]
fn wire_keygen_sign_cert_and_buffer_zeroing_hygiene() {
    // 1. `"slh_keygen"` returns `[id, true, root_sk[128], root_pk[64]]` + 2 transfer buffers.
    let keygen_req = Array::of2(&JsValue::from(1u32), &JsValue::from_str(OP_SLH_KEYGEN));
    let (keygen_frame, keygen_transfer) = wire::process_request(keygen_req.into()).into_parts();
    assert_eq!(keygen_frame.length(), 4);
    assert_eq!(keygen_frame.get(0).as_f64(), Some(1.0));
    assert_eq!(keygen_frame.get(1).as_bool(), Some(true));
    let sk_u8 = keygen_frame
        .get(2)
        .dyn_into::<Uint8Array>()
        .expect("root_sk Uint8Array");
    let pk_u8 = keygen_frame
        .get(3)
        .dyn_into::<Uint8Array>()
        .expect("root_pk Uint8Array");
    assert_eq!(sk_u8.length() as usize, ROOT_SECRET_KEY_LENGTH);
    assert_eq!(pk_u8.length() as usize, ROOT_PUBLIC_KEY_LENGTH);
    let transfer = keygen_transfer.expect("keygen transfer list");
    assert_eq!(transfer.length(), 2);

    let mut pk_bytes = [0u8; ROOT_PUBLIC_KEY_LENGTH];
    pk_u8.copy_to(&mut pk_bytes);
    let root_pk = RootPublicKey::from_bytes(pk_bytes);

    for corrupt in [false, true] {
        let candidate = sk_u8.slice(0, sk_u8.length());
        if corrupt {
            candidate.set_index(0, candidate.get_index(0) ^ 1);
        }
        let request = Array::of3(
            &7.into(),
            &e2ee_chat_signer::OP_SLH_VALIDATE_ROOT.into(),
            &candidate,
        );
        let (reply_frame, _) = wire::process_request(request.into()).into_parts();
        assert!(is_all_zero(&candidate));
        assert_eq!(reply_frame.get(1).as_bool(), Some(!corrupt));
        if !corrupt {
            assert_eq!(
                reply_frame
                    .get(2)
                    .dyn_into::<Uint8Array>()
                    .unwrap()
                    .to_vec(),
                pk_bytes
            );
        }
    }

    let op_pk = OpSecretKey::try_generate().expect("op keygen").public_key();
    let ik_kem_pk = IkKemSecretKey::try_generate()
        .expect("ik kem keygen")
        .public_key();
    let issued_at: u64 = 1_760_000_000_000;
    let body = DelegationCertBody::new_with_default_ttl(root_pk, &op_pk, &ik_kem_pk, 1, issued_at)
        .expect("valid cert body");
    let body_bytes = body.to_body_bytes();
    let body_u8 = Uint8Array::new_with_length(CERT_BODY_LENGTH as u32);
    body_u8.copy_from(body_bytes.as_slice());

    // 2. `"slh_sign_cert"` zeroes BOTH input views and returns `[id, true, sig[49856]]`.
    let sign_req = Array::of4(
        &JsValue::from(2u32),
        &JsValue::from_str(OP_SLH_SIGN_CERT),
        &sk_u8,
        &body_u8,
    );
    let (sign_frame, sign_transfer) = wire::process_request(sign_req.into()).into_parts();
    // Both transferred JS input buffers MUST be wiped immediately.
    assert!(is_all_zero(&sk_u8), "root_sk JS view was not zeroed");
    assert!(is_all_zero(&body_u8), "cert_body JS view was not zeroed");

    assert_eq!(sign_frame.length(), 3);
    assert_eq!(sign_frame.get(0).as_f64(), Some(2.0));
    assert_eq!(sign_frame.get(1).as_bool(), Some(true));
    let sig_u8 = sign_frame
        .get(2)
        .dyn_into::<Uint8Array>()
        .expect("sig Uint8Array");
    assert_eq!(sig_u8.length() as usize, ROOT_SIGNATURE_LENGTH);
    let sig_transfer = sign_transfer.expect("sign transfer list");
    assert_eq!(sig_transfer.length(), 1);

    let mut sig_vec = vec![0u8; ROOT_SIGNATURE_LENGTH];
    sig_u8.copy_to(&mut sig_vec);
    let sig = RootSignature::from_vec(sig_vec).expect("valid sig vec");
    let cert = DelegationCert::from_body_and_signature(body, sig);
    cert.verify_live(
        &root_pk.account_id(),
        Some(&root_pk),
        None,
        issued_at + 1_000,
        MAX_CLOCK_SKEW_MS,
    )
    .expect("worker-signed delegation cert verifies in WASM");

    // 3. Malformed frames MUST wipe secret buffers (Uint8Array, ArrayBuffer, DataView) before error.
    let bad_op_secret = Uint8Array::new_with_length(ROOT_SECRET_KEY_LENGTH as u32);
    bad_op_secret.fill(0xA5, 0, bad_op_secret.length());
    let bad_op_req = Array::of3(
        &JsValue::from(3u32),
        &JsValue::from_str("sign_arbitrary"),
        &bad_op_secret,
    );
    let (bad_op_frame, _) = wire::process_request(bad_op_req.into()).into_parts();
    assert_eq!(bad_op_frame.get(1).as_bool(), Some(false));
    assert!(
        is_all_zero(&bad_op_secret),
        "secret buffer was not zeroed on unknown op"
    );

    // DataView + ArrayBuffer passed to wrong-type slots MUST still be wiped!
    let ab = ArrayBuffer::new(ROOT_SECRET_KEY_LENGTH as u32);
    let ab_view = Uint8Array::new(&ab);
    ab_view.fill(0xCC, 0, ab_view.length());

    let dv_backing = ArrayBuffer::new(64);
    let dv_all = Uint8Array::new(&dv_backing);
    dv_all.fill(0xDD, 0, 64);
    let dv = DataView::new(&dv_backing, 16, 32);

    let bad_type_req = Array::of4(
        &JsValue::from(4u32),
        &JsValue::from_str(OP_SLH_SIGN_CERT),
        &ab,
        &dv,
    );
    let (bad_type_frame, _) = wire::process_request(bad_type_req.into()).into_parts();
    assert_eq!(bad_type_frame.get(1).as_bool(), Some(false));
    assert!(is_all_zero(&ab_view), "ArrayBuffer was not zeroed");
    assert!(
        is_all_zero(&dv_all),
        "entire DataView backing must be wiped"
    );

    let backing = Uint8Array::new_with_length(256);
    let slice = backing.subarray(8, 8 + ROOT_SECRET_KEY_LENGTH as u32);
    backing.fill(0xAB, 0, 256);
    let req = Array::of4(&7.into(), &OP_SLH_SIGN_CERT.into(), &slice, &body_u8);
    let (rejected_frame, _) = wire::process_request(req.into()).into_parts();
    assert_eq!(rejected_frame.get(0).as_f64(), Some(7.0));
    assert_eq!(rejected_frame.get(1).as_bool(), Some(false));
    assert!(
        rejected_frame
            .get(2)
            .as_string()
            .unwrap()
            .contains("dedicated")
    );
    assert!(is_all_zero(&backing));

    for bad_id in [
        slice.into(),
        "7".into(),
        (-1).into(),
        2.5.into(),
        f64::NAN.into(),
        4_294_967_296_f64.into(),
    ] {
        backing.fill(0xAB, 0, 256);
        let req = Array::of4(&bad_id, &OP_SLH_KEYGEN.into(), &backing.buffer(), &dv);
        let (reply_frame, _) = wire::process_request(req.into()).into_parts();
        assert_eq!(
            reply_frame.get(0).as_f64(),
            Some(f64::from(wire::INVALID_REQUEST_ID))
        );
        assert_eq!(reply_frame.get(1).as_bool(), Some(false));
        assert!(is_all_zero(&backing));
    }

    if js_sys::Reflect::get(&js_sys::global(), &"SharedArrayBuffer".into())
        .unwrap()
        .is_function()
    {
        // Full shared view is rejected and wiped across its range.
        let shared = js_sys::SharedArrayBuffer::new(ROOT_SECRET_KEY_LENGTH as u32);
        let shared_view = Uint8Array::new(&shared);
        shared_view.fill(0x55, 0, shared_view.length());
        let req = Array::of4(&9.into(), &OP_SLH_SIGN_CERT.into(), &shared_view, &body_u8);
        let (reply_frame, _) = wire::process_request(req.into()).into_parts();
        assert!(
            reply_frame
                .get(2)
                .as_string()
                .unwrap()
                .contains("dedicated")
        );
        assert!(is_all_zero(&shared_view));

        // Shared subview with sentinel bytes before and after MUST wipe only the supplied subview
        // range and never disturb unrelated caller-owned shared memory outside the subview.
        let padded = js_sys::SharedArrayBuffer::new(ROOT_SECRET_KEY_LENGTH as u32 + 32);
        let padded_all = Uint8Array::new(&padded);
        padded_all.fill(0x7E, 0, 16);
        padded_all.fill(0x55, 16, 16 + ROOT_SECRET_KEY_LENGTH as u32);
        padded_all.fill(
            0xE7,
            16 + ROOT_SECRET_KEY_LENGTH as u32,
            padded_all.length(),
        );
        let shared_sub =
            Uint8Array::new_with_byte_offset_and_length(&padded, 16, ROOT_SECRET_KEY_LENGTH as u32);
        let sub_req = Array::of4(&10.into(), &OP_SLH_SIGN_CERT.into(), &shared_sub, &body_u8);
        let (sub_reply, _) = wire::process_request(sub_req.into()).into_parts();
        assert_eq!(sub_reply.get(1).as_bool(), Some(false));
        assert!(is_all_zero(&shared_sub), "shared subview must be wiped");
        assert!(
            padded_all
                .subarray(0, 16)
                .to_vec()
                .iter()
                .all(|&b| b == 0x7E),
            "leading shared sentinel bytes outside subview must stay intact"
        );
        assert!(
            padded_all
                .subarray(16 + ROOT_SECRET_KEY_LENGTH as u32, padded_all.length())
                .to_vec()
                .iter()
                .all(|&b| b == 0xE7),
            "trailing shared sentinel bytes outside subview must stay intact"
        );
    }

    // 4. Dropping an unsent `WireReply` (or failing `post_to`) must wipe its secret JS buffers.
    let drop_req = Array::of2(&JsValue::from(11u32), &JsValue::from_str(OP_SLH_KEYGEN));
    let unsent = wire::process_request(drop_req.into());
    assert_eq!(unsent.id().as_f64(), Some(11.0));
    drop(unsent);

    // Failed `post_to` against a throwing mock scope drops `WireReply` and wipes attached buffers.
    let fail_req = Array::of2(&JsValue::from(12u32), &JsValue::from_str(OP_SLH_KEYGEN));
    let failing_reply = wire::process_request(fail_req.into());
    let captured_sk = std::rc::Rc::new(std::cell::RefCell::new(None::<Uint8Array>));
    let captured_ref = captured_sk.clone();
    let throwing_post = wasm_bindgen::closure::Closure::<
        dyn FnMut(JsValue, JsValue) -> Result<(), JsValue>,
    >::new(move |frame: JsValue, _transfer: JsValue| {
        if let Some(arr) = frame.dyn_ref::<Array>()
            && let Ok(sk_view) = arr.get(2).dyn_into::<Uint8Array>()
        {
            *captured_ref.borrow_mut() = Some(sk_view);
        }
        Err(JsValue::from_str("simulated transfer failure"))
    });
    let fake_scope = js_sys::Object::new();
    let _ = js_sys::Reflect::set(
        &fake_scope,
        &JsValue::from_str("postMessage"),
        throwing_post.as_ref(),
    );
    let fake_worker_scope: web_sys::DedicatedWorkerGlobalScope = fake_scope.unchecked_into();
    assert!(failing_reply.post_to(&fake_worker_scope).is_err());
    let leaked_sk = captured_sk
        .borrow_mut()
        .take()
        .expect("throwing mock must have captured sk view");
    assert!(
        is_all_zero(&leaked_sk),
        "failed post_to must wipe secret reply buffers via WireReply::drop"
    );
}

#[wasm_bindgen_test]
fn wasm_pqc_stack_safety_and_timing_benchmark() {
    let t0 = now_ms();
    let root_sk = RootSecretKey::try_generate().expect("wasm slh keygen");
    let slh_keygen_ms = now_ms() - t0;
    let root_pk = root_sk.public_key();

    let t0 = now_ms();
    let op_sk = OpSecretKey::try_generate().expect("wasm mldsa keygen");
    let mldsa_keygen_ms = now_ms() - t0;
    let op_pk = op_sk.public_key();
    let ik_kem_pk = IkKemSecretKey::try_generate()
        .expect("wasm ik kem keygen")
        .public_key();

    let body =
        DelegationCertBody::new_with_default_ttl(root_pk, &op_pk, &ik_kem_pk, 1, 1_760_000_000_000)
            .expect("cert body");
    let body_bytes = body.to_body_bytes();

    let t0 = now_ms();
    let slh_sig = root_sk
        .try_sign(DELEGATION_CERT_CONTEXT, body_bytes.as_slice())
        .expect("wasm slh sign");
    let slh_sign_ms = now_ms() - t0;

    let t0 = now_ms();
    root_pk
        .verify(
            DELEGATION_CERT_CONTEXT,
            body_bytes.as_slice(),
            slh_sig.as_slice(),
        )
        .expect("wasm slh verify");
    let slh_verify_ms = now_ms() - t0;

    let msg = [0xABu8; 256];
    let t0 = now_ms();
    let op_sig = op_sk
        .try_sign(SPK_SIGN_CONTEXT, &msg)
        .expect("wasm mldsa sign");
    let mldsa_sign_ms = now_ms() - t0;

    let t0 = now_ms();
    op_pk
        .verify(SPK_SIGN_CONTEXT, &msg, op_sig.as_slice())
        .expect("wasm mldsa verify");
    let mldsa_verify_ms = now_ms() - t0;

    let mode = if cfg!(debug_assertions) {
        "debug"
    } else {
        "release"
    };
    console_log!(
        "[wasm32-{mode}] SLH-DSA-SHA2-256f: keygen={slh_keygen_ms:.1}ms sign={slh_sign_ms:.1}ms verify={slh_verify_ms:.1}ms"
    );
    console_log!(
        "[wasm32-{mode}] ML-DSA-87:         keygen={mldsa_keygen_ms:.1}ms sign={mldsa_sign_ms:.1}ms verify={mldsa_verify_ms:.1}ms"
    );
}

#[wasm_bindgen_test]
fn wasm_deterministic_kat_matches_native() {
    let root_sk = RootSecretKey::from_seeds(&[0x11; 32], &[0x22; 32], &[0x33; 32]);
    let root_pk = root_sk.public_key();
    let op_sk = OpSecretKey::from_seed(&[0x44; 32]);
    let op_pk = op_sk.public_key();
    let ik_kem_sk = IkKemSecretKey::from_seed(&[0x77; 64]);
    let ik_kem_pk = ik_kem_sk.public_key();

    let issued_at: u64 = 1_760_000_000_000;
    let cert = DelegationCert::sign_with_opt_rand(
        &root_sk,
        &op_pk,
        &ik_kem_pk,
        1,
        issued_at,
        issued_at + pq_identity::DEFAULT_CERT_TTL_MS,
        Some(&[0x55; 32]),
    )
    .expect("wasm KAT cert sign");
    cert.verify_live(
        &root_pk.account_id(),
        Some(&root_pk),
        None,
        issued_at + 1_000,
        MAX_CLOCK_SKEW_MS,
    )
    .expect("wasm KAT cert verifies");

    let op_sig = op_sk
        .sign_with_randomizer(SPK_SIGN_CONTEXT, b"ratchetx2.v3/kat-msg", Some(&[0x66; 32]))
        .expect("wasm KAT ml-dsa sign");
    op_pk
        .verify(SPK_SIGN_CONTEXT, b"ratchetx2.v3/kat-msg", op_sig.as_slice())
        .expect("wasm KAT ml-dsa verifies");

    let eks: Vec<[u8; 1568]> = (0u8..5).map(|i| [i.wrapping_add(1); 1568]).collect();
    let tree = OpkMerkleTree::from_opk_eks(&eks).expect("wasm KAT merkle");

    assert_eq!(
        const_hex::encode(root_pk.as_bytes()),
        "3333333333333333333333333333333333333333333333333333333333333333f2d27d3d1b8de2b9e5499b41674d290731fa04a94b38260b1e90eeecd06b67d9"
    );
    assert_eq!(
        const_hex::encode(root_pk.account_id().as_bytes()),
        "b88d3248c7a0561feb119a4b870abf1d46922b5423514e633dd8ef97d6ea74ca"
    );
    assert_eq!(
        const_hex::encode(Sha512::digest(op_pk.as_slice())),
        "3f3e284d6ad02de7b5b61192bb6a6cc6edab1b9bed1041500722fc2ca4c42955b9e1c7e2fef5c653a1db6fc06d815c8468f4a0d5374e2c99ebaf272e9075132c"
    );
    assert_eq!(
        const_hex::encode(cert.cert_digest()),
        "04898cf6e14bd66ccb5eca0b261c54cd533e6b25ee9b61a19e5b661309e774e4ae4a6c2a4ed38ed860ca1eec8b953439804782541c97d13e4c8c660624a210e9"
    );
    assert_eq!(
        const_hex::encode(Sha512::digest(op_sig.as_slice())),
        "e093a090a36f26b72838608e2c8ef6cf73283f442df443960ac5c48ce3a394271435cba5993e83749993c9c651047d0c0b50e97f26cce882da1bee81716b9c58"
    );
    assert_eq!(
        const_hex::encode(tree.root()),
        "c13ab2227db3a275fd89555af95119360277a452e30ff4e93d1e047e4b98b0ded6ff9c342cfae181f6fddb76521903f98d381ae8174939449e04ffae31dfa18b"
    );
}

#[wasm_bindgen_test]
fn wire_deliver_reply_wipes_outputs_and_reports_double_delivery_failure() {
    use std::{cell::RefCell, rc::Rc};
    use wasm_bindgen::closure::Closure;

    // 1. First transfer fails, second fallback succeeds: root_sk is wiped, fallback frame carries
    //    exact request ID, ok=false, sanitized error string, and no transfer list.
    {
        let keygen_req = Array::of2(&JsValue::from(98u32), &JsValue::from_str(OP_SLH_KEYGEN));
        let reply = wire::process_request(keygen_req.into());

        let captured_sk = Rc::new(RefCell::new(None::<Uint8Array>));
        let captured_sk_ref = captured_sk.clone();
        let fallback_seen = Rc::new(RefCell::new(None::<(Array, JsValue)>));
        let fallback_ref = fallback_seen.clone();
        let calls = Rc::new(RefCell::new(0u32));
        let calls_ref = calls.clone();
        let mock = Closure::<dyn FnMut(JsValue, JsValue) -> Result<(), JsValue>>::new(
            move |f: JsValue, t: JsValue| {
                let n = {
                    let mut c = calls_ref.borrow_mut();
                    *c += 1;
                    *c
                };
                if n == 1 {
                    if let Some(arr) = f.dyn_ref::<Array>()
                        && let Ok(sk) = arr.get(2).dyn_into::<Uint8Array>()
                    {
                        *captured_sk_ref.borrow_mut() = Some(sk);
                    }
                    Err(JsValue::from_str("transfer failed"))
                } else {
                    let arr = f.dyn_into::<Array>().expect("fallback error array");
                    *fallback_ref.borrow_mut() = Some((arr, t));
                    Ok(())
                }
            },
        );
        let scope_obj = js_sys::Object::new();
        let _ = js_sys::Reflect::set(&scope_obj, &"postMessage".into(), mock.as_ref());
        let scope: web_sys::DedicatedWorkerGlobalScope = scope_obj.unchecked_into();
        let fallback_msg = "failed to transfer signer output";
        assert!(wire::deliver_reply(&scope, reply, fallback_msg).is_ok());
        assert_eq!(*calls.borrow(), 2);
        let sk_view = captured_sk.borrow_mut().take().expect("captured root_sk");
        assert!(is_all_zero(&sk_view));
        let (fb_frame, fb_transfer) = fallback_seen
            .borrow_mut()
            .take()
            .expect("captured fallback frame");
        assert_eq!(fb_frame.get(0).as_f64(), Some(98.0));
        assert_eq!(fb_frame.get(1).as_bool(), Some(false));
        assert_eq!(fb_frame.get(2).as_string().as_deref(), Some(fallback_msg));
        assert!(fb_transfer.is_undefined());
    }

    // 2. Both primary transfer and fallback postMessage fail: root_sk is wiped and Err returned.
    {
        let keygen_req = Array::of2(&JsValue::from(99u32), &JsValue::from_str(OP_SLH_KEYGEN));
        let reply = wire::process_request(keygen_req.into());

        let captured_sk = Rc::new(RefCell::new(None::<Uint8Array>));
        let captured_sk_ref = captured_sk.clone();
        let calls = Rc::new(RefCell::new(0u32));
        let calls_ref = calls.clone();
        let throwing = Closure::<dyn FnMut(JsValue, JsValue) -> Result<(), JsValue>>::new(
            move |f: JsValue, _t: JsValue| {
                *calls_ref.borrow_mut() += 1;
                if let Some(arr) = f.dyn_ref::<Array>()
                    && let Ok(sk) = arr.get(2).dyn_into::<Uint8Array>()
                {
                    *captured_sk_ref.borrow_mut() = Some(sk);
                }
                Err(JsValue::from_str("postMessage failed"))
            },
        );
        let scope_obj = js_sys::Object::new();
        let _ = js_sys::Reflect::set(&scope_obj, &"postMessage".into(), throwing.as_ref());
        let scope: web_sys::DedicatedWorkerGlobalScope = scope_obj.unchecked_into();
        assert!(wire::deliver_reply(&scope, reply, "failed to transfer signer output").is_err());
        assert_eq!(*calls.borrow(), 2);
        let sk_view = captured_sk.borrow_mut().take().expect("captured root_sk");
        assert!(is_all_zero(&sk_view));
    }
}
