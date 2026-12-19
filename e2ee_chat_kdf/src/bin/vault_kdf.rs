//! Ephemeral dedicated Web Worker binary (`vault_kdf`) running Argon2id off the main UI thread.
//!
//! Wire protocol:
//! - On boot, posts `"ready"`.
//! - Request: `[id, passphrase_u8, salt_u8, memory_kib, iterations, parallelism]` with both
//!   `Uint8Array` buffers transferred from the caller.
//! - Validates scalar parameters and dedicated buffer bounds first, copies `passphrase_u8` and
//!   `salt_u8` into `Zeroizing<Vec<u8>>`, wipes the transferred JS `Uint8Array` views once before
//!   running [`e2ee_chat_kdf::derive_kek`], and posts:
//!   - On success: `[id, true, out_u8]` transferring `out_u8.buffer()` (32 bytes).
//!   - On error: `[id, false, error_message]`.

#[cfg(not(target_arch = "wasm32"))]
fn main() {}

#[cfg(target_arch = "wasm32")]
fn main() {
    worker::run();
}

#[cfg(target_arch = "wasm32")]
mod worker {
    use e2ee_chat_kdf::{READY, wire};
    use js_sys::Array;
    use wasm_bindgen::{JsCast, JsValue, closure::Closure};
    use web_sys::{DedicatedWorkerGlobalScope, MessageEvent};

    fn handle_message(scope: &DedicatedWorkerGlobalScope, data: JsValue) {
        let reply = wire::process_request(data);
        let id = reply.id();
        if reply.post_to(scope).is_err() {
            let err = Array::of3(
                &id,
                &JsValue::FALSE,
                &JsValue::from_str("failed to transfer derived KEK"),
            );
            let _ = scope.post_message(&err);
        }
    }

    pub fn run() {
        console_error_panic_hook::set_once();
        let scope: DedicatedWorkerGlobalScope = js_sys::global()
            .dyn_into()
            .expect("vault_kdf runs in a dedicated worker scope");
        let answer = scope.clone();
        let on_message = Closure::<dyn FnMut(MessageEvent)>::new(move |event: MessageEvent| {
            handle_message(&answer, event.data());
        });
        scope.set_onmessage(Some(on_message.as_ref().unchecked_ref()));
        on_message.forget();
        let _ = scope.post_message(&JsValue::from_str(READY));
    }
}
