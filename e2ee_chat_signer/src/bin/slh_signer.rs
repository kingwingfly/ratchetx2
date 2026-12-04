//! Ephemeral `O3`-compiled dedicated Web Worker binary (`slh_signer`) running `SLH-DSA-SHA2-256f`
//! root key generation and v3 `DelegationCert` signing off the main UI thread.
//!
//! Wire protocol:
//! - On boot, posts `"ready"`.
//! - Request `"slh_keygen"`: `[id, "slh_keygen"]`
//!   - Success: `[id, true, root_sk_u8, root_pk_u8]` transferring both `ArrayBuffer`s (128 B + 64 B).
//! - Request `"slh_sign_cert"`: `[id, "slh_sign_cert", root_sk_u8, cert_body_u8]` with both
//!   `Uint8Array` buffers transferred from the caller.
//!   - Immediately copies both views into `Zeroizing<Vec<u8>>` and zeroes the transferred JS views.
//!   - Strictly validates exact v3 `cert_body_bytes` structure (`2,684 B`, `version == 3`,
//!     `MAX_SAFE_INTEGER` & `<= 95`-day TTL bounds, and `root_pk` matching `root_sk`) before signing
//!     with hedged FIPS 205 `SLH-DSA-SHA2-256f` (`ctx = b"ratchetx2.delegation.v3"`).
//!   - Success: `[id, true, sig_u8]` transferring `sig_u8.buffer()` (49,856 B).
//! - On error: `[id, false, error_message]`.

#![forbid(unsafe_code)]

#[cfg(not(target_arch = "wasm32"))]
fn main() {}

#[cfg(target_arch = "wasm32")]
fn main() {
    worker::run();
}

#[cfg(target_arch = "wasm32")]
mod worker {
    use e2ee_chat_signer::{READY, wire};
    use js_sys::Array;
    use wasm_bindgen::{JsCast, JsValue, closure::Closure};
    use web_sys::{DedicatedWorkerGlobalScope, MessageEvent};

    fn handle_message(scope: &DedicatedWorkerGlobalScope, data: JsValue) {
        let reply = wire::process_request(data);
        let send_res = match &reply.transfer {
            Some(transfer) => scope.post_message_with_transfer(&reply.frame, transfer),
            None => scope.post_message(&reply.frame),
        };
        if send_res.is_err() {
            for view in &reply.sensitive_views {
                view.fill(0, 0, view.length());
            }
            let id = reply.frame.get(0);
            let err = Array::of3(
                &id,
                &JsValue::FALSE,
                &JsValue::from_str("failed to transfer signer output"),
            );
            let _ = scope.post_message(&err);
        }
    }

    pub fn run() {
        console_error_panic_hook::set_once();
        let scope: DedicatedWorkerGlobalScope = js_sys::global()
            .dyn_into()
            .expect("slh_signer runs in a dedicated worker scope");
        let answer = scope.clone();
        let on_message = Closure::<dyn FnMut(MessageEvent)>::new(move |event: MessageEvent| {
            handle_message(&answer, event.data());
        });
        scope.set_onmessage(Some(on_message.as_ref().unchecked_ref()));
        on_message.forget();
        let _ = scope.post_message(&JsValue::from_str(READY));
    }
}
