//! Browser `wasm-bindgen-test` suite verifying `vault_kdf` wire framing, KAT byte-for-byte
//! parity, dedicated vs aliased buffer enforcement, `SharedArrayBuffer` range-bounded cleanup,
//! and failed transfer / fallback delivery cleanup (`Round 8d M11, L8`).

#![cfg(target_arch = "wasm32")]

use std::{cell::RefCell, rc::Rc};

use e2ee_chat_kdf::{
    ARGON2_MEMORY_MIN, ARGON2_PARALLELISM_MAX, ARGON2_SALT_MAX, ARGON2_SALT_MIN, KEK_LEN, wire,
};
use js_sys::{Array, ArrayBuffer, Object, Reflect, Uint8Array};
use wasm_bindgen::{JsCast, JsValue, closure::Closure};
use wasm_bindgen_test::{console_log, wasm_bindgen_test, wasm_bindgen_test_configure};

wasm_bindgen_test_configure!(run_in_browser);

#[wasm_bindgen_test]
fn wire_kdf_kat_buffers_shared_views_and_delivery_cleanup() {
    const KAT_SINGLE_LANE: [u8; KEK_LEN] = [
        0xC2, 0xFB, 0x45, 0xD7, 0xA5, 0xD4, 0x46, 0x8F, 0x72, 0x6D, 0xE3, 0x2C, 0x24, 0x7D, 0x06,
        0xC7, 0x54, 0x59, 0x0F, 0xC5, 0x1F, 0xFF, 0x4C, 0x2E, 0x6E, 0x74, 0xB2, 0x0B, 0xD1, 0x27,
        0xB4, 0x4C,
    ];
    const KAT_FOUR_LANE: [u8; KEK_LEN] = [
        0x96, 0x2D, 0x40, 0xB6, 0xFC, 0xC6, 0x1F, 0x3E, 0x94, 0xAB, 0xDA, 0x18, 0xF6, 0xF8, 0xB2,
        0x93, 0x63, 0xBE, 0xC9, 0x67, 0x5B, 0xAB, 0x54, 0x8F, 0x78, 0x21, 0xFA, 0x10, 0xBC, 0xC2,
        0x80, 0xA4,
    ];

    // 1. Both single-lane and four-lane KAT vectors wipe inputs and match expected output.
    for (id, pass_bytes, salt_bytes, iters, lanes, expected) in [
        (
            5u32,
            b"correct horse battery".as_slice(),
            [0x11u8; ARGON2_SALT_MIN].as_slice(),
            1u32,
            1u32,
            &KAT_SINGLE_LANE,
        ),
        (
            6u32,
            b"multi-lane-boundary-vector".as_slice(),
            [0x5Au8; ARGON2_SALT_MAX].as_slice(),
            2u32,
            ARGON2_PARALLELISM_MAX,
            &KAT_FOUR_LANE,
        ),
    ] {
        let pass = Uint8Array::from(pass_bytes);
        let salt = Uint8Array::from(salt_bytes);
        let req = Array::new();
        req.push(&JsValue::from(id));
        req.push(&pass);
        req.push(&salt);
        req.push(&JsValue::from(ARGON2_MEMORY_MIN));
        req.push(&JsValue::from(iters));
        req.push(&JsValue::from(lanes));
        let (frame, transfer) = wire::process_request(req.into()).into_parts();
        assert_eq!(frame.get(0).as_f64(), Some(f64::from(id)));
        assert_eq!(frame.get(1).as_bool(), Some(true));
        let derived_out = frame
            .get(2)
            .dyn_into::<Uint8Array>()
            .expect("derived KEK Uint8Array");
        assert_eq!(derived_out.to_vec(), *expected);
        assert!(transfer.is_some());
        assert!(pass.to_vec().iter().all(|&b| b == 0));
        assert!(salt.to_vec().iter().all(|&b| b == 0));
    }

    // 2. Aliased passphrase and salt backed by the same ArrayBuffer are rejected and wiped.
    {
        let shared_buf = ArrayBuffer::new(ARGON2_SALT_MIN as u32);
        let view_a = Uint8Array::new(&shared_buf);
        let view_b = Uint8Array::new(&shared_buf);
        view_a.fill(0xAB, 0, ARGON2_SALT_MIN as u32);
        let req = Array::new();
        req.push(&JsValue::from(7u32));
        req.push(&view_a);
        req.push(&view_b);
        req.push(&JsValue::from(ARGON2_MEMORY_MIN));
        req.push(&JsValue::from(1u32));
        req.push(&JsValue::from(1u32));
        let (frame, transfer) = wire::process_request(req.into()).into_parts();
        assert_eq!(frame.get(0).as_f64(), Some(7.0));
        assert_eq!(frame.get(1).as_bool(), Some(false));
        assert!(transfer.is_none());
        assert!(view_a.to_vec().iter().all(|&b| b == 0));
    }

    // 3. Malformed scalar parameter wipes inputs without running KDF.
    {
        let bad_pass = Uint8Array::from(b"secret".as_slice());
        let bad_salt = Uint8Array::from([0x33u8; ARGON2_SALT_MIN].as_slice());
        let bad_scalar = Array::new();
        bad_scalar.push(&JsValue::from(8u32));
        bad_scalar.push(&bad_pass);
        bad_scalar.push(&bad_salt);
        bad_scalar.push(&JsValue::from_str("not-a-number"));
        bad_scalar.push(&JsValue::from(1u32));
        bad_scalar.push(&JsValue::from(1u32));
        let (bad_scalar_frame, bad_scalar_transfer) =
            wire::process_request(bad_scalar.into()).into_parts();
        assert_eq!(bad_scalar_frame.get(0).as_f64(), Some(8.0));
        assert_eq!(bad_scalar_frame.get(1).as_bool(), Some(false));
        assert!(bad_scalar_transfer.is_none());
        assert!(bad_pass.to_vec().iter().all(|&b| b == 0));
        assert!(bad_salt.to_vec().iter().all(|&b| b == 0));
    }

    // 4. SharedArrayBuffer subview wipes only supplied range (report availability in logs).
    let has_sab = Reflect::get(&js_sys::global(), &"SharedArrayBuffer".into())
        .ok()
        .is_some_and(|v| v.is_function());
    console_log!("e2ee_chat_kdf SharedArrayBuffer available: {has_sab}");
    if has_sab {
        let shared = js_sys::SharedArrayBuffer::new(48);
        let all = Uint8Array::new(&shared);
        all.fill(0x7E, 0, 16);
        all.fill(0x55, 16, 32);
        all.fill(0xE7, 32, 48);
        let sub = Uint8Array::new_with_byte_offset_and_length(&shared, 16, 16);
        let salt_ok = Uint8Array::from([0x22u8; ARGON2_SALT_MIN].as_slice());
        let bad_req = Array::new();
        bad_req.push(&JsValue::from(9u32));
        bad_req.push(&sub);
        bad_req.push(&salt_ok);
        bad_req.push(&JsValue::from(ARGON2_MEMORY_MIN));
        bad_req.push(&JsValue::from(1u32));
        bad_req.push(&JsValue::from(1u32));
        let (err_frame, _) = wire::process_request(bad_req.into()).into_parts();
        assert_eq!(err_frame.get(1).as_bool(), Some(false));
        assert!(sub.to_vec().iter().all(|&b| b == 0));
        assert!(all.subarray(0, 16).to_vec().iter().all(|&b| b == 0x7E));
        assert!(all.subarray(32, 48).to_vec().iter().all(|&b| b == 0xE7));
        assert!(salt_ok.to_vec().iter().all(|&b| b == 0));
    }

    // 5a. First transfer fails, second fallback succeeds: prior output is wiped and the fallback
    //     error frame preserves the exact request ID, sanitized message, and absent transfer list.
    {
        let pass_fb = Uint8Array::from(b"correct horse battery".as_slice());
        let salt_fb = Uint8Array::from([0x11u8; ARGON2_SALT_MIN].as_slice());
        let req_fb = Array::new();
        req_fb.push(&JsValue::from(10u32));
        req_fb.push(&pass_fb);
        req_fb.push(&salt_fb);
        req_fb.push(&JsValue::from(ARGON2_MEMORY_MIN));
        req_fb.push(&JsValue::from(1u32));
        req_fb.push(&JsValue::from(1u32));
        let reply = wire::process_request(req_fb.into());

        let captured = Rc::new(RefCell::new(None::<Uint8Array>));
        let captured_ref = captured.clone();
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
                        && let Ok(out) = arr.get(2).dyn_into::<Uint8Array>()
                    {
                        *captured_ref.borrow_mut() = Some(out);
                    }
                    Err(JsValue::from_str("transfer failed"))
                } else {
                    let arr = f.dyn_into::<Array>().expect("fallback error array");
                    *fallback_ref.borrow_mut() = Some((arr, t));
                    Ok(())
                }
            },
        );
        let scope_obj = Object::new();
        let _ = Reflect::set(&scope_obj, &"postMessage".into(), mock.as_ref());
        let scope: web_sys::DedicatedWorkerGlobalScope = scope_obj.unchecked_into();
        let fallback_msg = "failed to transfer derived KEK";
        assert!(wire::deliver_reply(&scope, reply, fallback_msg).is_ok());
        assert_eq!(*calls.borrow(), 2);
        let out_view = captured.borrow_mut().take().expect("captured KEK view");
        assert!(out_view.to_vec().iter().all(|&b| b == 0));
        let (fb_frame, fb_transfer) = fallback_seen
            .borrow_mut()
            .take()
            .expect("captured fallback frame");
        assert_eq!(fb_frame.get(0).as_f64(), Some(10.0));
        assert_eq!(fb_frame.get(1).as_bool(), Some(false));
        assert_eq!(fb_frame.get(2).as_string().as_deref(), Some(fallback_msg));
        assert!(fb_transfer.is_undefined());
    }

    // 5b. Failed transfer + failed fallback delivery wipes derived KEK and returns terminal Err.
    {
        let pass2 = Uint8Array::from(b"correct horse battery".as_slice());
        let salt2 = Uint8Array::from([0x11u8; ARGON2_SALT_MIN].as_slice());
        let req2 = Array::new();
        req2.push(&JsValue::from(11u32));
        req2.push(&pass2);
        req2.push(&salt2);
        req2.push(&JsValue::from(ARGON2_MEMORY_MIN));
        req2.push(&JsValue::from(1u32));
        req2.push(&JsValue::from(1u32));
        let reply = wire::process_request(req2.into());

        let captured = Rc::new(RefCell::new(None::<Uint8Array>));
        let captured_ref = captured.clone();
        let calls = Rc::new(RefCell::new(0u32));
        let calls_ref = calls.clone();
        let throwing = Closure::<dyn FnMut(JsValue, JsValue) -> Result<(), JsValue>>::new(
            move |f: JsValue, _t: JsValue| {
                *calls_ref.borrow_mut() += 1;
                if let Some(arr) = f.dyn_ref::<Array>()
                    && let Ok(out) = arr.get(2).dyn_into::<Uint8Array>()
                {
                    *captured_ref.borrow_mut() = Some(out);
                }
                Err(JsValue::from_str("postMessage failed"))
            },
        );
        let scope_obj = Object::new();
        let _ = Reflect::set(&scope_obj, &"postMessage".into(), throwing.as_ref());
        let scope: web_sys::DedicatedWorkerGlobalScope = scope_obj.unchecked_into();
        assert!(wire::deliver_reply(&scope, reply, "failed to transfer derived KEK").is_err());
        assert_eq!(*calls.borrow(), 2);
        let out_view = captured.borrow_mut().take().expect("captured KEK view");
        assert!(out_view.to_vec().iter().all(|&b| b == 0));
    }
}
