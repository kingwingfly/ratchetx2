//! Ephemeral dedicated Web Worker binary (`vault_kdf`) running Argon2id off the main UI thread.
//!
//! Wire protocol:
//! - On boot, posts `"ready"`.
//! - Request: `[id, passphrase_u8, salt_u8, memory_kib, iterations, parallelism]` with both
//!   `Uint8Array` buffers transferred from the caller.
//! - Immediately copies `passphrase_u8` and `salt_u8` into `Zeroizing<Vec<u8>>` and zeroes the
//!   transferred JS `Uint8Array` views, runs [`e2ee_chat_kdf::derive_kek`], and posts:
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
    use e2ee_chat_kdf::{ARGON2_SALT_MAX, KEK_LEN, MAX_PASSPHRASE_BYTES, derive_kek};
    use js_sys::{Array, Object, Uint8Array};
    use wasm_bindgen::{JsCast, JsValue, closure::Closure};
    use web_sys::{DedicatedWorkerGlobalScope, MessageEvent};
    use zeroize::Zeroizing;

    const READY: &str = "ready";
    const INVALID_REQUEST_ID: u32 = 0;
    const MAX_WIPE_SLOTS: u32 = 16;

    fn parse_u32(value: &JsValue, field: &str) -> Result<u32, String> {
        let number = value
            .as_f64()
            .ok_or_else(|| format!("invalid {field} in KDF request"))?;
        if !number.is_finite()
            || number.fract() != 0.0
            || number < 0.0
            || number > f64::from(u32::MAX)
        {
            return Err(format!("out-of-range {field} in KDF request"));
        }
        Ok(number as u32)
    }

    fn is_shared_array_buffer(value: &JsValue) -> bool {
        js_sys::Reflect::get(&js_sys::global(), &JsValue::from_str("SharedArrayBuffer"))
            .ok()
            .filter(JsValue::is_function)
            .is_some()
            && value.is_instance_of::<js_sys::SharedArrayBuffer>()
    }

    fn wipe_js_buffer(value: JsValue) {
        let backing = if js_sys::ArrayBuffer::is_view(&value) {
            let Ok(buf) = js_sys::Reflect::get(&value, &JsValue::from_str("buffer")) else {
                return;
            };
            buf
        } else {
            value
        };
        if let Some(buf) = backing.dyn_ref::<js_sys::ArrayBuffer>()
            && buf.byte_length() == 0
        {
            return;
        }
        if backing.is_instance_of::<js_sys::ArrayBuffer>() || is_shared_array_buffer(&backing) {
            let all = Uint8Array::new(&backing);
            all.fill(0, 0, all.length());
        }
    }

    fn wipe_frame(value: &JsValue) {
        if let Some(array) = value.dyn_ref::<Array>() {
            let count = array.length().min(MAX_WIPE_SLOTS);
            for idx in 0..count {
                wipe_js_buffer(array.get(idx));
            }
        } else {
            wipe_js_buffer(value.clone());
        }
    }

    struct KdfFrame {
        id: u32,
        slots: Array,
    }

    impl KdfFrame {
        fn parse(value: JsValue) -> Result<Self, String> {
            let Some(array) = value.dyn_ref::<Array>() else {
                wipe_frame(&value);
                return Err("malformed KDF request frame".to_string());
            };
            let id = parse_u32(&array.get(0), "request id").inspect_err(|_| wipe_frame(&value))?;
            Ok(Self {
                id,
                slots: array.clone(),
            })
        }
    }

    impl Drop for KdfFrame {
        fn drop(&mut self) {
            wipe_frame(self.slots.as_ref());
        }
    }

    fn dedicated_bounded_view(
        value: JsValue,
        max_len: usize,
        field: &str,
    ) -> Result<Uint8Array, String> {
        let view = value
            .dyn_into::<Uint8Array>()
            .map_err(|_| format!("missing {field} buffer in KDF request"))?;
        let buffer = view.buffer();
        if !buffer.is_instance_of::<js_sys::ArrayBuffer>()
            || view.byte_offset() != 0
            || view.byte_length() != buffer.byte_length()
        {
            return Err(format!("expected a dedicated {field} buffer"));
        }
        if view.length() as usize > max_len {
            return Err(format!("{field} exceeds maximum allowed length"));
        }
        Ok(view)
    }

    fn copy_view(view: &Uint8Array) -> Zeroizing<Vec<u8>> {
        let mut out = Zeroizing::new(vec![0u8; view.length() as usize]);
        view.copy_to(&mut out);
        out
    }

    fn post_error(scope: &DedicatedWorkerGlobalScope, id: u32, message: &str) {
        let reply = Array::of3(
            &JsValue::from(id),
            &JsValue::FALSE,
            &JsValue::from_str(message),
        );
        let _ = scope.post_message(&reply);
    }

    fn handle_message(scope: &DedicatedWorkerGlobalScope, data: JsValue) {
        let frame = match KdfFrame::parse(data) {
            Ok(frame) => frame,
            Err(err) => {
                post_error(scope, INVALID_REQUEST_ID, &err);
                return;
            }
        };
        let id = frame.id;
        let array = &frame.slots;
        if array.length() != 6 {
            post_error(scope, id, "malformed KDF request frame");
            return;
        }

        // Validate both dedicated buffers BEFORE wiping so aliased/overlapping buffers cannot
        // silently corrupt one another, and `KdfFrame::drop` guarantees unconditional wiping on
        // every exit path.
        let pass_view =
            match dedicated_bounded_view(array.get(1), MAX_PASSPHRASE_BYTES, "passphrase") {
                Ok(view) => view,
                Err(err) => {
                    post_error(scope, id, &err);
                    return;
                }
            };
        let salt_view = match dedicated_bounded_view(array.get(2), ARGON2_SALT_MAX, "salt") {
            Ok(view) => view,
            Err(err) => {
                post_error(scope, id, &err);
                return;
            }
        };
        if Object::is(&pass_view.buffer(), &salt_view.buffer()) {
            post_error(scope, id, "passphrase and salt must use distinct buffers");
            return;
        }
        let passphrase = copy_view(&pass_view);
        let salt = copy_view(&salt_view);
        pass_view.fill(0, 0, pass_view.length());
        salt_view.fill(0, 0, salt_view.length());

        let memory_kib = match parse_u32(&array.get(3), "memory_kib") {
            Ok(v) => v,
            Err(err) => {
                post_error(scope, id, &err);
                return;
            }
        };
        let iterations = match parse_u32(&array.get(4), "iterations") {
            Ok(v) => v,
            Err(err) => {
                post_error(scope, id, &err);
                return;
            }
        };
        let parallelism = match parse_u32(&array.get(5), "parallelism") {
            Ok(v) => v,
            Err(err) => {
                post_error(scope, id, &err);
                return;
            }
        };
        drop(frame);

        let derived = derive_kek(&passphrase, &salt, memory_kib, iterations, parallelism);
        drop(passphrase);
        drop(salt);

        match derived {
            Ok(kek) => {
                let out = Uint8Array::new_with_length(KEK_LEN as u32);
                out.copy_from(kek.as_slice());
                drop(kek);
                let transfer = Array::of1(&out.buffer());
                let reply = Array::of3(&JsValue::from(id), &JsValue::TRUE, &out);
                if scope.post_message_with_transfer(&reply, &transfer).is_err() {
                    out.fill(0, 0, out.length());
                    post_error(scope, id, "failed to transfer derived KEK");
                }
            }
            Err(err) => post_error(scope, id, &err.to_string()),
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
