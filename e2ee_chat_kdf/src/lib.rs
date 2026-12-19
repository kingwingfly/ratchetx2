//! Shared Argon2id KEK derivation with strict parameter bounds for the web client's ephemeral
//! `vault_kdf` Web Worker and native host tests.

use core::fmt;

use argon2::{Algorithm, Argon2, Block, Params, Version};
use zeroize::Zeroizing;

/// Allowed Argon2id memory bounds in KiB (16 MiB ..= 256 MiB).
pub const ARGON2_MEMORY_MIN: u32 = 16 * 1024;
pub const ARGON2_MEMORY_MAX: u32 = 256 * 1024;
/// Default Argon2id memory for new vaults: 64 MiB.
pub const ARGON2_DEFAULT_MEMORY: u32 = 64 * 1024;

/// Allowed Argon2id iteration bounds.
pub const ARGON2_ITERATIONS_MIN: u32 = 1;
pub const ARGON2_ITERATIONS_MAX: u32 = 10;
pub const ARGON2_DEFAULT_ITERATIONS: u32 = 2;

/// Allowed Argon2id parallelism bounds.
pub const ARGON2_PARALLELISM_MIN: u32 = 1;
pub const ARGON2_PARALLELISM_MAX: u32 = 4;
pub const ARGON2_DEFAULT_PARALLELISM: u32 = 1;

/// Allowed Argon2id salt length bounds in bytes.
pub const ARGON2_SALT_MIN: usize = 16;
pub const ARGON2_SALT_MAX: usize = 64;

/// Output KEK length in bytes (256-bit XChaCha20-Poly1305 key).
pub const KEK_LEN: usize = 32;

/// Maximum accepted passphrase length in bytes (1 MiB) to bound memory allocation in the worker.
pub const MAX_PASSPHRASE_BYTES: usize = 1 << 20;

/// Startup readiness beacon posted by the `vault_kdf` Web Worker.
pub const READY: &str = "ready";

/// Typed errors returned by [`validate_params`] and [`derive_kek`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KdfError {
    /// Passphrase length exceeded [`MAX_PASSPHRASE_BYTES`].
    PassphraseTooLong,
    /// Salt length was outside [`ARGON2_SALT_MIN`]..=[`ARGON2_SALT_MAX`].
    InvalidSaltLength(usize),
    /// Requested memory in KiB was outside [`ARGON2_MEMORY_MIN`]..=[`ARGON2_MEMORY_MAX`].
    InvalidMemoryKib(u32),
    /// Requested iterations were outside [`ARGON2_ITERATIONS_MIN`]..=[`ARGON2_ITERATIONS_MAX`].
    InvalidIterations(u32),
    /// Requested parallelism was outside [`ARGON2_PARALLELISM_MIN`]..=[`ARGON2_PARALLELISM_MAX`].
    InvalidParallelism(u32),
    /// Fallible allocation of the Argon2id working memory matrix failed.
    OutOfMemory,
    /// Underlying Argon2id parameter construction or hashing returned an error.
    DerivationFailed(String),
}

impl KdfError {
    /// Whether this error indicates invalid caller/header parameters rather than runtime failure.
    #[must_use]
    pub const fn is_invalid_params(&self) -> bool {
        matches!(
            self,
            Self::PassphraseTooLong
                | Self::InvalidSaltLength(_)
                | Self::InvalidMemoryKib(_)
                | Self::InvalidIterations(_)
                | Self::InvalidParallelism(_)
        )
    }
}

impl fmt::Display for KdfError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::PassphraseTooLong => write!(f, "passphrase exceeds maximum allowed length"),
            Self::InvalidSaltLength(len) => write!(f, "invalid vault salt length {len}"),
            Self::InvalidMemoryKib(memory_kib) => write!(
                f,
                "Argon2 memory {memory_kib} KiB outside allowed range [{ARGON2_MEMORY_MIN}..={ARGON2_MEMORY_MAX}]"
            ),
            Self::InvalidIterations(iterations) => write!(
                f,
                "Argon2 iterations {iterations} outside allowed range [{ARGON2_ITERATIONS_MIN}..={ARGON2_ITERATIONS_MAX}]"
            ),
            Self::InvalidParallelism(parallelism) => write!(
                f,
                "Argon2 parallelism {parallelism} outside allowed range [{ARGON2_PARALLELISM_MIN}..={ARGON2_PARALLELISM_MAX}]"
            ),
            Self::OutOfMemory => write!(f, "out of memory allocating Argon2 working buffer"),
            Self::DerivationFailed(msg) => f.write_str(msg),
        }
    }
}

impl std::error::Error for KdfError {}

/// Validate Argon2id KDF parameters BEFORE allocating Argon2id memory.
pub fn validate_params(
    salt_len: usize,
    memory_kib: u32,
    iterations: u32,
    parallelism: u32,
) -> Result<(), KdfError> {
    if !(ARGON2_SALT_MIN..=ARGON2_SALT_MAX).contains(&salt_len) {
        return Err(KdfError::InvalidSaltLength(salt_len));
    }
    if !(ARGON2_MEMORY_MIN..=ARGON2_MEMORY_MAX).contains(&memory_kib) {
        return Err(KdfError::InvalidMemoryKib(memory_kib));
    }
    if !(ARGON2_ITERATIONS_MIN..=ARGON2_ITERATIONS_MAX).contains(&iterations) {
        return Err(KdfError::InvalidIterations(iterations));
    }
    if !(ARGON2_PARALLELISM_MIN..=ARGON2_PARALLELISM_MAX).contains(&parallelism) {
        return Err(KdfError::InvalidParallelism(parallelism));
    }
    Ok(())
}

/// Derive a temporary 32-byte Argon2id v0x13 KEK from `passphrase` and `salt`, enforcing strict
/// parameter bounds matching `e2ee_chat_web::vault`.
///
/// Note: this function borrows `passphrase` and never copies it into long-lived storage; the
/// caller retains responsibility for wiping the passphrase buffer after use.
pub fn derive_kek(
    passphrase: &[u8],
    salt: &[u8],
    memory_kib: u32,
    iterations: u32,
    parallelism: u32,
) -> Result<Zeroizing<[u8; KEK_LEN]>, KdfError> {
    if passphrase.len() > MAX_PASSPHRASE_BYTES {
        return Err(KdfError::PassphraseTooLong);
    }
    validate_params(salt.len(), memory_kib, iterations, parallelism)?;
    let params = Params::new(memory_kib, iterations, parallelism, Some(KEK_LEN))
        .map_err(|e| KdfError::DerivationFailed(e.to_string()))?;
    let mut kek = Zeroizing::new([0u8; KEK_LEN]);
    // R45-P3-6: Allocate Argon2's working block matrix in a caller-owned `Zeroizing<Vec<Block>>`
    // fallibly via `try_reserve_exact` and pass it to `hash_password_into_with_memory` so the
    // password-derived working memory (default 64 MiB) is always wiped on drop instead of being
    // deallocated unwiped by `argon2::block::Blocks::drop`.
    let block_count = params.block_count();
    let mut memory = Zeroizing::new(Vec::<Block>::new());
    memory
        .try_reserve_exact(block_count)
        .map_err(|_| KdfError::OutOfMemory)?;
    memory.resize(block_count, Block::new());
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
        .hash_password_into_with_memory(passphrase, salt, kek.as_mut_slice(), memory.as_mut_slice())
        .map_err(|e| KdfError::DerivationFailed(e.to_string()))?;
    Ok(kek)
}

/// Web Worker wire-frame parsing, immediate JS buffer-zeroing hygiene, and reply construction.
#[cfg(target_arch = "wasm32")]
pub mod wire {
    use js_sys::{Array, Object, Uint8Array};
    use wasm_bindgen::{JsCast, JsValue};
    use zeroize::Zeroizing;

    use crate::{ARGON2_SALT_MAX, KEK_LEN, MAX_PASSPHRASE_BYTES, derive_kek, validate_params};

    /// Request ID for malformed frames whose first slot is not a scalar `u32`.
    pub const INVALID_REQUEST_ID: u32 = 0;

    /// Maximum number of top-level frame slots scanned by [`wipe_frame`].
    const MAX_WIPE_SLOTS: u32 = 16;

    /// Encoded KDF worker reply frame ready for `DedicatedWorkerGlobalScope::post_message[_with_transfer]`.
    ///
    /// Owns any derived JS KEK buffer until [`Self::post_to`] succeeds or [`Self::into_parts`]
    /// transfers ownership explicitly; dropping an unsent or failed reply runs detached-buffer-safe
    /// [`wipe_frame`] over its slots.
    pub struct WireReply {
        frame: Array,
        transfer: Option<Array>,
        disarmed: bool,
    }

    impl WireReply {
        fn new(frame: Array, transfer: Option<Array>) -> Self {
            Self {
                frame,
                transfer,
                disarmed: false,
            }
        }

        /// Request identifier stored in slot 0 of the reply frame.
        #[must_use]
        pub fn id(&self) -> JsValue {
            self.frame.get(0)
        }

        /// Post this reply to `scope`, transferring ownership of any `ArrayBuffer`s.
        ///
        /// If posting fails, `Drop` immediately wipes every still-attached buffer in the frame.
        pub fn post_to(
            mut self,
            scope: &web_sys::DedicatedWorkerGlobalScope,
        ) -> Result<(), JsValue> {
            let res = match &self.transfer {
                Some(transfer) => scope.post_message_with_transfer(&self.frame, transfer),
                None => scope.post_message(&self.frame),
            };
            if res.is_ok() {
                self.disarmed = true;
            }
            res
        }

        /// Consume this reply and take ownership of `(frame, transfer)` without wiping on drop.
        #[must_use]
        pub fn into_parts(mut self) -> (Array, Option<Array>) {
            self.disarmed = true;
            (self.frame.clone(), self.transfer.clone())
        }
    }

    impl Drop for WireReply {
        fn drop(&mut self) {
            if !self.disarmed {
                wipe_frame(self.frame.as_ref());
            }
        }
    }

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

    /// Best-effort, detached-buffer-safe wipe of any JS buffer or `ArrayBufferView`.
    ///
    /// Exclusively owned `ArrayBuffer`s (including views over them) are wiped in full; views over a
    /// `SharedArrayBuffer` wipe strictly their supplied `[byteOffset, byteOffset + byteLength)`
    /// range so unrelated caller-owned shared memory outside the subview is never modified.
    pub fn wipe_js_buffer(value: JsValue) {
        if js_sys::ArrayBuffer::is_view(&value) {
            let Ok(backing) = js_sys::Reflect::get(&value, &JsValue::from_str("buffer")) else {
                return;
            };
            if let Some(buf) = backing.dyn_ref::<js_sys::ArrayBuffer>() {
                if buf.byte_length() > 0 {
                    let all = Uint8Array::new(&backing);
                    all.fill(0, 0, all.length());
                }
            } else if is_shared_array_buffer(&backing) {
                let offset = js_sys::Reflect::get(&value, &JsValue::from_str("byteOffset"))
                    .ok()
                    .and_then(|v| v.as_f64())
                    .filter(|n| n.is_finite() && *n >= 0.0 && *n <= f64::from(u32::MAX))
                    .map(|n| n as u32);
                let len = js_sys::Reflect::get(&value, &JsValue::from_str("byteLength"))
                    .ok()
                    .and_then(|v| v.as_f64())
                    .filter(|n| n.is_finite() && *n >= 0.0 && *n <= f64::from(u32::MAX))
                    .map(|n| n as u32);
                if let (Some(offset), Some(len)) = (offset, len)
                    && len > 0
                {
                    let subview =
                        Uint8Array::new_with_byte_offset_and_length(&backing, offset, len);
                    subview.fill(0, 0, subview.length());
                }
            }
            return;
        }
        if let Some(buf) = value.dyn_ref::<js_sys::ArrayBuffer>() {
            if buf.byte_length() > 0 {
                let all = Uint8Array::new(&value);
                all.fill(0, 0, all.length());
            }
        } else if is_shared_array_buffer(&value) {
            let all = Uint8Array::new(&value);
            all.fill(0, 0, all.length());
        }
    }

    /// Scrub a raw top-level buffer or up to 16 slots in a frame.
    pub fn wipe_frame(value: &JsValue) {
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

    fn error_reply(id: u32, message: &str) -> WireReply {
        WireReply::new(
            Array::of3(
                &JsValue::from(id),
                &JsValue::FALSE,
                &JsValue::from_str(message),
            ),
            None,
        )
    }

    /// Process a single `vault_kdf` Web Worker request frame, validating all scalar parameters and
    /// dedicated buffer bounds BEFORE copying passphrase/salt bytes, and wiping all JS input
    /// buffers once before returning either a reply or error frame.
    pub fn process_request(data: JsValue) -> WireReply {
        let frame = match KdfFrame::parse(data) {
            Ok(frame) => frame,
            Err(err) => return error_reply(INVALID_REQUEST_ID, &err),
        };
        let id = frame.id;
        let array = &frame.slots;
        if array.length() != 6 {
            drop(frame);
            return error_reply(id, "malformed KDF request frame");
        }

        // Validate scalar parameters and dedicated views BEFORE copying passphrase or salt bytes.
        let memory_kib = match parse_u32(&array.get(3), "memory_kib") {
            Ok(v) => v,
            Err(err) => {
                drop(frame);
                return error_reply(id, &err);
            }
        };
        let iterations = match parse_u32(&array.get(4), "iterations") {
            Ok(v) => v,
            Err(err) => {
                drop(frame);
                return error_reply(id, &err);
            }
        };
        let parallelism = match parse_u32(&array.get(5), "parallelism") {
            Ok(v) => v,
            Err(err) => {
                drop(frame);
                return error_reply(id, &err);
            }
        };
        let pass_view =
            match dedicated_bounded_view(array.get(1), MAX_PASSPHRASE_BYTES, "passphrase") {
                Ok(view) => view,
                Err(err) => {
                    drop(frame);
                    return error_reply(id, &err);
                }
            };
        let salt_view = match dedicated_bounded_view(array.get(2), ARGON2_SALT_MAX, "salt") {
            Ok(view) => view,
            Err(err) => {
                drop(frame);
                return error_reply(id, &err);
            }
        };
        if Object::is(&pass_view.buffer(), &salt_view.buffer()) {
            drop(frame);
            return error_reply(id, "passphrase and salt must use distinct buffers");
        }
        if let Err(err) = validate_params(
            salt_view.length() as usize,
            memory_kib,
            iterations,
            parallelism,
        ) {
            drop(frame);
            return error_reply(id, &err.to_string());
        }

        let passphrase = copy_view(&pass_view);
        let salt = copy_view(&salt_view);
        // Drop `frame` once right after copying so JS inputs are wiped before Argon2id runs (and
        // without double-wiping).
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
                WireReply::new(reply, Some(transfer))
            }
            Err(err) => error_reply(id, &err.to_string()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn derive_kek_is_deterministic_and_sensitive_to_inputs() {
        let salt_a = [0x11u8; 16];
        let salt_b = [0x22u8; 16];
        let k1 = derive_kek(b"correct horse battery", &salt_a, ARGON2_MEMORY_MIN, 1, 1)
            .expect("valid derivation");
        let k2 = derive_kek(b"correct horse battery", &salt_a, ARGON2_MEMORY_MIN, 1, 1)
            .expect("deterministic derivation");
        assert_eq!(*k1, *k2);
        assert_ne!(*k1, [0u8; KEK_LEN]);

        let k_other_pass =
            derive_kek(b"other passphrase", &salt_a, ARGON2_MEMORY_MIN, 1, 1).expect("other pass");
        assert_ne!(*k1, *k_other_pass);

        let k_other_salt = derive_kek(b"correct horse battery", &salt_b, ARGON2_MEMORY_MIN, 1, 1)
            .expect("other salt");
        assert_ne!(*k1, *k_other_salt);

        let k_other_iter = derive_kek(b"correct horse battery", &salt_a, ARGON2_MEMORY_MIN, 2, 1)
            .expect("other iterations");
        assert_ne!(*k1, *k_other_iter);
    }

    #[test]
    fn derive_kek_enforces_strict_parameter_bounds() {
        let valid_salt = [0xAAu8; 16];

        // Salt length bounds.
        assert_eq!(
            derive_kek(b"pass", &[], ARGON2_MEMORY_MIN, 1, 1).unwrap_err(),
            KdfError::InvalidSaltLength(0)
        );
        assert_eq!(
            derive_kek(b"pass", &[0u8; 15], ARGON2_MEMORY_MIN, 1, 1).unwrap_err(),
            KdfError::InvalidSaltLength(15)
        );
        assert_eq!(
            derive_kek(b"pass", &[0u8; 65], ARGON2_MEMORY_MIN, 1, 1).unwrap_err(),
            KdfError::InvalidSaltLength(65)
        );
        assert!(derive_kek(b"pass", &[0u8; 64], ARGON2_MEMORY_MIN, 1, 1).is_ok());

        // Memory bounds.
        assert_eq!(
            derive_kek(b"pass", &valid_salt, ARGON2_MEMORY_MIN - 1, 1, 1).unwrap_err(),
            KdfError::InvalidMemoryKib(ARGON2_MEMORY_MIN - 1)
        );
        assert_eq!(
            derive_kek(b"pass", &valid_salt, ARGON2_MEMORY_MAX + 1, 1, 1).unwrap_err(),
            KdfError::InvalidMemoryKib(ARGON2_MEMORY_MAX + 1)
        );
        assert_eq!(
            derive_kek(b"pass", &valid_salt, u32::MAX, 1, 1).unwrap_err(),
            KdfError::InvalidMemoryKib(u32::MAX)
        );

        // Iteration bounds.
        assert_eq!(
            derive_kek(b"pass", &valid_salt, ARGON2_MEMORY_MIN, 0, 1).unwrap_err(),
            KdfError::InvalidIterations(0)
        );
        assert_eq!(
            derive_kek(b"pass", &valid_salt, ARGON2_MEMORY_MIN, 11, 1).unwrap_err(),
            KdfError::InvalidIterations(11)
        );

        // Parallelism bounds.
        assert_eq!(
            derive_kek(b"pass", &valid_salt, ARGON2_MEMORY_MIN, 1, 0).unwrap_err(),
            KdfError::InvalidParallelism(0)
        );
        assert_eq!(
            derive_kek(b"pass", &valid_salt, ARGON2_MEMORY_MIN, 1, 5).unwrap_err(),
            KdfError::InvalidParallelism(5)
        );

        // Passphrase upper cap.
        let huge = vec![b'a'; MAX_PASSPHRASE_BYTES + 1];
        assert_eq!(
            derive_kek(&huge, &valid_salt, ARGON2_MEMORY_MIN, 1, 1).unwrap_err(),
            KdfError::PassphraseTooLong
        );
    }

    #[test]
    fn derive_kek_matches_independent_argon2id_kat_vectors() {
        // Independently verified with OpenSSL 3 `openssl kdf ARGON2ID` (v0x13, 32-byte keylen)
        // across both single-lane minimum-salt and 4-lane maximum-salt boundary parameters so any
        // shared Argon2id output-format regression is caught on both native and wasm32.
        const KAT_SINGLE_LANE: [u8; KEK_LEN] = [
            0xC2, 0xFB, 0x45, 0xD7, 0xA5, 0xD4, 0x46, 0x8F, 0x72, 0x6D, 0xE3, 0x2C, 0x24, 0x7D,
            0x06, 0xC7, 0x54, 0x59, 0x0F, 0xC5, 0x1F, 0xFF, 0x4C, 0x2E, 0x6E, 0x74, 0xB2, 0x0B,
            0xD1, 0x27, 0xB4, 0x4C,
        ];
        const KAT_FOUR_LANE: [u8; KEK_LEN] = [
            0x96, 0x2D, 0x40, 0xB6, 0xFC, 0xC6, 0x1F, 0x3E, 0x94, 0xAB, 0xDA, 0x18, 0xF6, 0xF8,
            0xB2, 0x93, 0x63, 0xBE, 0xC9, 0x67, 0x5B, 0xAB, 0x54, 0x8F, 0x78, 0x21, 0xFA, 0x10,
            0xBC, 0xC2, 0x80, 0xA4,
        ];

        for (pass, salt, memory_kib, iterations, parallelism, expected) in [
            (
                b"correct horse battery".as_slice(),
                [0x11u8; ARGON2_SALT_MIN].as_slice(),
                ARGON2_MEMORY_MIN,
                1u32,
                1u32,
                &KAT_SINGLE_LANE,
            ),
            (
                b"multi-lane-boundary-vector".as_slice(),
                [0x5Au8; ARGON2_SALT_MAX].as_slice(),
                ARGON2_MEMORY_MIN,
                2u32,
                ARGON2_PARALLELISM_MAX,
                &KAT_FOUR_LANE,
            ),
        ] {
            let derived = derive_kek(pass, salt, memory_kib, iterations, parallelism)
                .expect("derive_kek must succeed for boundary vectors");
            assert_eq!(*derived, *expected);
        }
    }

    #[cfg(target_arch = "wasm32")]
    #[test]
    fn wire_kdf_frames_shared_subviews_and_failed_transfer_cleanup() {
        use js_sys::{Array, Uint8Array};
        use wasm_bindgen::{JsCast, JsValue};

        // Valid request wipes both inputs and matches KAT_SINGLE_LANE byte-for-byte.
        const KAT_SINGLE_LANE: [u8; KEK_LEN] = [
            0xC2, 0xFB, 0x45, 0xD7, 0xA5, 0xD4, 0x46, 0x8F, 0x72, 0x6D, 0xE3, 0x2C, 0x24, 0x7D,
            0x06, 0xC7, 0x54, 0x59, 0x0F, 0xC5, 0x1F, 0xFF, 0x4C, 0x2E, 0x6E, 0x74, 0xB2, 0x0B,
            0xD1, 0x27, 0xB4, 0x4C,
        ];
        let pass = Uint8Array::from(b"correct horse battery".as_slice());
        let salt = Uint8Array::from([0x11u8; ARGON2_SALT_MIN].as_slice());
        let req = Array::new();
        req.push(&JsValue::from(5u32));
        req.push(&pass);
        req.push(&salt);
        req.push(&JsValue::from(ARGON2_MEMORY_MIN));
        req.push(&JsValue::from(1u32));
        req.push(&JsValue::from(1u32));
        let (frame, transfer) = wire::process_request(req.into()).into_parts();
        assert_eq!(frame.get(0).as_f64(), Some(5.0));
        assert_eq!(frame.get(1).as_bool(), Some(true));
        let derived_out = frame
            .get(2)
            .dyn_into::<Uint8Array>()
            .expect("derived KEK Uint8Array");
        assert_eq!(derived_out.to_vec(), KAT_SINGLE_LANE);
        assert!(transfer.is_some());
        assert!(pass.to_vec().iter().all(|&b| b == 0));
        assert!(salt.to_vec().iter().all(|&b| b == 0));

        // Malformed scalar parameter wipes inputs without running KDF.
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

        // Shared subview wipes only supplied range and leaves surrounding sentinel bytes intact.
        if js_sys::Reflect::get(&js_sys::global(), &"SharedArrayBuffer".into())
            .ok()
            .is_some_and(|v| v.is_function())
        {
            let shared = js_sys::SharedArrayBuffer::new(48);
            let all = Uint8Array::new(&shared);
            all.fill(0x7E, 0, 16);
            all.fill(0x55, 16, 32);
            all.fill(0xE7, 32, 48);
            let sub = Uint8Array::new_with_byte_offset_and_length(&shared, 16, 16);
            let salt_ok = Uint8Array::from([0x22u8; ARGON2_SALT_MIN].as_slice());
            let bad_req = Array::new();
            bad_req.push(&JsValue::from(6u32));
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

        // Dropping an unsent WireReply / failed `post_to` wipes the derived KEK view.
        let pass2 = Uint8Array::from(b"correct horse battery".as_slice());
        let salt2 = Uint8Array::from([0x11u8; ARGON2_SALT_MIN].as_slice());
        let req2 = Array::new();
        req2.push(&JsValue::from(7u32));
        req2.push(&pass2);
        req2.push(&salt2);
        req2.push(&JsValue::from(ARGON2_MEMORY_MIN));
        req2.push(&JsValue::from(1u32));
        req2.push(&JsValue::from(1u32));
        let reply = wire::process_request(req2.into());
        let captured = std::rc::Rc::new(std::cell::RefCell::new(None::<Uint8Array>));
        let captured_ref = captured.clone();
        let throwing = wasm_bindgen::closure::Closure::<
            dyn FnMut(JsValue, JsValue) -> Result<(), JsValue>,
        >::new(move |f: JsValue, _t: JsValue| {
            if let Some(arr) = f.dyn_ref::<Array>()
                && let Ok(out) = arr.get(2).dyn_into::<Uint8Array>()
            {
                *captured_ref.borrow_mut() = Some(out);
            }
            Err(JsValue::from_str("transfer failed"))
        });
        let scope_obj = js_sys::Object::new();
        let _ = js_sys::Reflect::set(&scope_obj, &"postMessage".into(), throwing.as_ref());
        let scope: web_sys::DedicatedWorkerGlobalScope = scope_obj.unchecked_into();
        assert!(reply.post_to(&scope).is_err());
        let out_view = captured.borrow_mut().take().expect("captured KEK view");
        assert!(out_view.to_vec().iter().all(|&b| b == 0));
    }
}
