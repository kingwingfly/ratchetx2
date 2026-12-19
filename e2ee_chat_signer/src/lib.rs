//! Shared `SLH-DSA-SHA2-256f` keygen and strictly-scoped `DelegationCert` signing logic for the
//! web client's ephemeral `O3`-compiled `slh_signer` Web Worker and native/WASM tests.
//!
//! # Security Scope
//!
//! This crate intentionally exposes three operations:
//! - [`OP_SLH_KEYGEN`] (`"slh_keygen"`): generate a fresh `SLH-DSA-SHA2-256f` root keypair.
//! - [`OP_SLH_VALIDATE_ROOT`] recovers the public key after full seed-to-root validation.
//! - [`OP_SLH_SIGN_CERT`] (`"slh_sign_cert"`): validate exact v3 `DelegationCert` `cert_body_bytes`
//!   (`4,252 B`, `version == 3`, `MAX_SAFE_INTEGER` & `<= 95`-day TTL bounds, and `root_pk`
//!   matching the supplied `root_sk`) before running hedged FIPS 205 `SLH-DSA-SHA2-256f` signing
//!   with `ctx = b"ratchetx2.delegation.v3"`.
//!
//! It NEVER acts as an arbitrary-message signing oracle.

#![forbid(unsafe_code)]
#![deny(
    missing_docs,
    rustdoc::broken_intra_doc_links,
    elided_lifetimes_in_paths
)]

use pq_identity::{
    DELEGATION_CERT_CONTEXT, DelegationCertBody, RootSecretKey, RootSignature, SecretBytes,
    validate_cert_body_bytes,
};

pub use pq_identity::{
    CERT_BODY_LENGTH, ROOT_PUBLIC_KEY_LENGTH, ROOT_SECRET_KEY_LENGTH, ROOT_SIGNATURE_LENGTH,
};

/// Startup readiness beacon posted by the `slh_signer` Web Worker.
pub const READY: &str = "ready";

/// Worker op-code to generate a new `SLH-DSA-SHA2-256f` root keypair.
pub const OP_SLH_KEYGEN: &str = "slh_keygen";

/// Worker op-code to verify a serialized root and return its public key.
pub const OP_SLH_VALIDATE_ROOT: &str = "slh_validate_root";

/// Recompute the public root from the secret seeds and check the embedded root.
pub fn slh_validate_root(bytes: &[u8]) -> Result<[u8; ROOT_PUBLIC_KEY_LENGTH], String> {
    RootSecretKey::from_bytes(bytes)
        .map(|sk| sk.public_key().to_bytes())
        .map_err(|e| e.to_string())
}

/// Worker op-code to validate and sign a canonical v3 `DelegationCert` body.
pub const OP_SLH_SIGN_CERT: &str = "slh_sign_cert";

/// Generate a fresh `SLH-DSA-SHA2-256f` root keypair, returning `(root_sk[128], root_pk[64])`.
pub fn slh_keygen() -> Result<
    (
        SecretBytes<ROOT_SECRET_KEY_LENGTH>,
        [u8; ROOT_PUBLIC_KEY_LENGTH],
    ),
    String,
> {
    let sk = RootSecretKey::try_generate().map_err(|e| e.to_string())?;
    let pk = sk.public_key().to_bytes();
    let sk_bytes = sk.to_bytes();
    Ok((SecretBytes::new(sk_bytes), pk))
}

/// Strictly validate an `slh_sign_cert` request BEFORE running `SLH-DSA-SHA2-256f` signing:
///
/// 1. Validates exact `cert_body_bytes` length (`4,252 B`), `version == 3`, `1 <= cert_seq <= 2^53 - 1`,
///    `1 <= issued_at < expires_at <= 2^53 - 1`, and `expires_at - issued_at <= 95 days`.
/// 2. Validates `root_sk_bytes` length (`128 B`) and constant-time `pk_root` consistency.
/// 3. Asserts the `root_pk` embedded in `cert_body_bytes` matches `root_sk.public_key()`.
pub fn validate_sign_cert_request(
    root_sk_bytes: &[u8],
    cert_body_bytes: &[u8],
) -> Result<(RootSecretKey, DelegationCertBody), String> {
    // Cheap body validation first before touching SLH-DSA key derivation.
    let body = validate_cert_body_bytes(cert_body_bytes).map_err(|e| e.to_string())?;
    let root_sk = RootSecretKey::from_bytes(root_sk_bytes).map_err(|e| e.to_string())?;
    if body.root_pk() != root_sk.public_key() {
        return Err("delegation certificate root_pk does not match root_sk".to_string());
    }
    Ok((root_sk, body))
}

/// Validate `root_sk_bytes` and `cert_body_bytes`, then produce a hedged FIPS 205
/// `SLH-DSA-SHA2-256f` signature over `cert_body_bytes` with `ctx = b"ratchetx2.delegation.v3"`.
pub fn slh_sign_cert(
    root_sk_bytes: &[u8],
    cert_body_bytes: &[u8],
) -> Result<RootSignature, String> {
    let (root_sk, _body) = validate_sign_cert_request(root_sk_bytes, cert_body_bytes)?;
    root_sk
        .try_sign(DELEGATION_CERT_CONTEXT, cert_body_bytes)
        .map_err(|e| e.to_string())
}

/// Web Worker wire-frame parsing, immediate JS buffer-zeroing hygiene, and reply construction.
#[cfg(target_arch = "wasm32")]
pub mod wire {
    use js_sys::{Array, Uint8Array};
    use wasm_bindgen::{JsCast, JsValue};
    use zeroize::Zeroizing;

    use crate::{
        CERT_BODY_LENGTH, OP_SLH_KEYGEN, OP_SLH_SIGN_CERT, OP_SLH_VALIDATE_ROOT,
        ROOT_PUBLIC_KEY_LENGTH, ROOT_SECRET_KEY_LENGTH, ROOT_SIGNATURE_LENGTH, slh_keygen,
        slh_sign_cert, slh_validate_root,
    };

    /// Encoded worker reply frame ready for `DedicatedWorkerGlobalScope::post_message[_with_transfer]`.
    ///
    /// Owns any generated secret JS buffers until [`Self::post_to`] succeeds or
    /// [`Self::into_parts`] transfers ownership explicitly; dropping an unsent reply wipes every
    /// attached buffer in the frame.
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

    /// Deliver `reply` to `scope`, falling back to a sanitized error frame if transfer fails, and
    /// returning `Err` if both primary and fallback `postMessage` calls fail so the worker can
    /// surface a terminal error immediately instead of forcing caller timeout (`Round 8d L8`).
    pub fn deliver_reply(
        scope: &web_sys::DedicatedWorkerGlobalScope,
        reply: WireReply,
        fallback_error: &str,
    ) -> Result<(), &'static str> {
        let id = reply.id();
        if reply.post_to(scope).is_ok() {
            return Ok(());
        }
        let err = Array::of3(&id, &JsValue::FALSE, &JsValue::from_str(fallback_error));
        scope
            .post_message(&err)
            .map_err(|_| "failed to deliver signer worker reply")
    }

    impl Drop for WireReply {
        fn drop(&mut self) {
            if !self.disarmed {
                wipe_frame(self.frame.as_ref());
            }
        }
    }

    /// Maximum number of top-level frame slots scanned by [`wipe_frame`].
    const MAX_WIPE_SLOTS: u32 = 16;

    /// Request ID for malformed frames whose first slot is not a scalar u32.
    pub const INVALID_REQUEST_ID: u32 = 0;

    fn parse_u32(value: &JsValue, field: &str) -> Result<u32, String> {
        let number = value
            .as_f64()
            .ok_or_else(|| format!("invalid {field} in signer request"))?;
        if !number.is_finite()
            || number.fract() != 0.0
            || number < 0.0
            || number > f64::from(u32::MAX)
        {
            return Err(format!("out-of-range {field} in signer request"));
        }
        Ok(number as u32)
    }

    /// Read an exact, independently transferable byte slot. Subviews and shared memory are invalid.
    pub fn exact_view(value: JsValue, expected_len: usize) -> Result<Uint8Array, String> {
        let view = value
            .dyn_into::<Uint8Array>()
            .map_err(|_| "expected Uint8Array")?;
        let buffer = view.buffer();
        if !buffer.is_instance_of::<js_sys::ArrayBuffer>()
            || view.byte_offset() != 0
            || view.byte_length() != buffer.byte_length()
            || view.length() as usize != expected_len
        {
            return Err(format!("expected a dedicated {expected_len}-byte buffer"));
        }
        Ok(view)
    }

    fn copy_exact_bytes(value: JsValue, len: usize) -> Result<Zeroizing<Vec<u8>>, String> {
        let view = exact_view(value, len)?;
        let mut bytes = Zeroizing::new(vec![0; len]);
        view.copy_to(&mut bytes);
        Ok(bytes)
    }

    fn is_shared_array_buffer(value: &JsValue) -> bool {
        js_sys::Reflect::get(&js_sys::global(), &JsValue::from_str("SharedArrayBuffer"))
            .ok()
            .filter(JsValue::is_function)
            .is_some()
            && value.is_instance_of::<js_sys::SharedArrayBuffer>()
    }

    /// Best-effort wipe of any JS buffer or `ArrayBufferView` (`Uint8Array`, `ArrayBuffer`,
    /// `SharedArrayBuffer`, `DataView`, `Int8Array`, etc.) before rejecting malformed frames.
    ///
    /// For exclusively owned `ArrayBuffer`s (including views over them), wipes the full backing
    /// buffer. For views over a `SharedArrayBuffer`, restricts wiping strictly to the supplied
    /// `[byteOffset, byteOffset + byteLength)` range so unrelated caller-owned memory outside the
    /// view is never modified.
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

    /// Scrub a raw top-level buffer or up to 16 slots in a frame, including its ID and status.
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

    /// A parsed signer frame owns its JS buffers until its synchronous handler returns.
    pub struct Frame {
        /// Validated scalar request or reply identifier.
        pub id: u32,
        /// Slots borrowed for this handler only.
        pub slots: Array,
    }

    impl Frame {
        /// Reject and scrub malformed frames before exposing their slots.
        pub fn parse(value: JsValue) -> Result<Self, String> {
            let Some(array) = value.dyn_ref::<Array>() else {
                wipe_frame(&value);
                return Err("malformed signer frame".into());
            };
            let id = parse_u32(&array.get(0), "id").inspect_err(|_| wipe_frame(&value))?;
            Ok(Self {
                id,
                slots: array.clone(),
            })
        }
    }

    impl Drop for Frame {
        fn drop(&mut self) {
            wipe_frame(self.slots.as_ref());
        }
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

    enum SignerOp {
        Keygen,
        ValidateRoot,
        SignCert,
    }

    fn parse_op(value: &JsValue) -> Result<SignerOp, &'static str> {
        if !value.is_string() {
            return Err("missing op-code in signer request");
        }
        // Compare against static known op-codes without copying arbitrarily large JS strings into
        // WASM linear memory.
        if *value == JsValue::from_str(OP_SLH_KEYGEN) {
            Ok(SignerOp::Keygen)
        } else if *value == JsValue::from_str(OP_SLH_VALIDATE_ROOT) {
            Ok(SignerOp::ValidateRoot)
        } else if *value == JsValue::from_str(OP_SLH_SIGN_CERT) {
            Ok(SignerOp::SignCert)
        } else {
            Err("unsupported signer op-code")
        }
    }

    /// Process a single `slh_signer` Web Worker request frame, unconditionally wiping any
    /// transferred JS buffer arguments on both success and error paths.
    ///
    /// Supported request frames:
    /// - `[id, "slh_keygen"]` -> `[id, true, root_sk[128], root_pk[64]]`
    /// - `[id, "slh_sign_cert", root_sk[128], cert_body_bytes[4252]]` -> `[id, true, sig[49856]]`
    pub fn process_request(data: JsValue) -> WireReply {
        let frame = match Frame::parse(data) {
            Ok(frame) => frame,
            Err(e) => return error_reply(INVALID_REQUEST_ID, &e),
        };
        let id = frame.id;
        let array = &frame.slots;
        let op = match parse_op(&array.get(1)) {
            Ok(op) => op,
            Err(msg) => return error_reply(id, msg),
        };

        match op {
            SignerOp::Keygen => {
                if array.length() != 2 {
                    return error_reply(id, "malformed slh_keygen request frame");
                }
                match slh_keygen() {
                    Ok((sk, pk)) => {
                        let sk_out = Uint8Array::new_with_length(ROOT_SECRET_KEY_LENGTH as u32);
                        sk_out.copy_from(sk.as_bytes());
                        drop(sk);

                        let pk_out = Uint8Array::new_with_length(ROOT_PUBLIC_KEY_LENGTH as u32);
                        pk_out.copy_from(pk.as_slice());

                        let transfer = Array::of2(&sk_out.buffer(), &pk_out.buffer());
                        let frame =
                            Array::of4(&JsValue::from(id), &JsValue::TRUE, &sk_out, &pk_out);
                        WireReply::new(frame, Some(transfer))
                    }
                    Err(err) => error_reply(id, &err),
                }
            }
            SignerOp::ValidateRoot => {
                if array.length() != 3 {
                    return error_reply(id, "malformed slh_validate_root request frame");
                }
                let root_bytes = match copy_exact_bytes(array.get(2), ROOT_SECRET_KEY_LENGTH) {
                    Ok(bytes) => bytes,
                    Err(err) => return error_reply(id, &err),
                };
                // Drop `frame` immediately so JS input buffers are wiped once before computation.
                drop(frame);
                match slh_validate_root(&root_bytes) {
                    Ok(pk) => {
                        let out = Uint8Array::from(pk.as_slice());
                        WireReply::new(
                            Array::of3(&JsValue::from(id), &JsValue::TRUE, &out),
                            Some(Array::of1(&out.buffer())),
                        )
                    }
                    Err(err) => error_reply(id, &err),
                }
            }
            SignerOp::SignCert => {
                if array.length() != 4 {
                    return error_reply(id, "malformed slh_sign_cert request frame");
                }
                let root_sk = match copy_exact_bytes(array.get(2), ROOT_SECRET_KEY_LENGTH) {
                    Ok(bytes) => bytes,
                    Err(err) => return error_reply(id, &err),
                };
                let cert_body = match copy_exact_bytes(array.get(3), CERT_BODY_LENGTH) {
                    Ok(bytes) => bytes,
                    Err(err) => return error_reply(id, &err),
                };
                // Drop `frame` before signing so JS inputs are wiped once before the ~150 ms sign.
                drop(frame);
                let signed = slh_sign_cert(&root_sk, &cert_body);
                drop(root_sk);
                drop(cert_body);

                match signed {
                    Ok(sig) => {
                        let sig_out = Uint8Array::new_with_length(ROOT_SIGNATURE_LENGTH as u32);
                        sig_out.copy_from(sig.as_slice());
                        drop(sig);

                        let transfer = Array::of1(&sig_out.buffer());
                        let frame = Array::of3(&JsValue::from(id), &JsValue::TRUE, &sig_out);
                        WireReply::new(frame, Some(transfer))
                    }
                    Err(err) => error_reply(id, &err),
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use pq_identity::{
        DEFAULT_CERT_TTL_MS, DelegationCert, DelegationCertBody, IkKemSecretKey, MAX_CERT_TTL_MS,
        MAX_CLOCK_SKEW_MS, MAX_SAFE_INTEGER, OpSecretKey, RootPublicKey, RootSecretKey,
    };

    use super::*;

    #[test]
    fn slh_keygen_and_slh_sign_cert_roundtrip() {
        let (root_sk_bytes, root_pk_bytes) = slh_keygen().expect("slh_keygen");
        let root_pk = RootPublicKey::from_bytes(root_pk_bytes);
        let op_pk = OpSecretKey::try_generate().expect("op keygen").public_key();
        let ik_kem_pk = IkKemSecretKey::try_generate()
            .expect("ik kem keygen")
            .public_key();
        let issued_at: u64 = 1_760_000_000_000;
        let body =
            DelegationCertBody::new_with_default_ttl(root_pk, &op_pk, &ik_kem_pk, 1, issued_at)
                .expect("valid body");
        let body_bytes = body.to_body_bytes();

        let sig =
            slh_sign_cert(root_sk_bytes.as_bytes(), body_bytes.as_slice()).expect("slh_sign_cert");
        let cert = DelegationCert::from_body_and_signature(body, sig);
        cert.verify_live(
            &root_pk.account_id(),
            Some(&root_pk),
            None,
            issued_at + 1_000,
            MAX_CLOCK_SKEW_MS,
        )
        .expect("signed delegation cert verifies");
    }

    #[test]
    fn slh_sign_cert_rejects_arbitrary_messages_and_mismatched_keys() {
        let root_sk = RootSecretKey::from_seeds(&[0x11; 32], &[0x22; 32], &[0x33; 32]);
        let root_sk_bytes = root_sk.to_bytes();
        let root_pk = root_sk.public_key();
        let op_pk = OpSecretKey::from_seed(&[0x44; 32]).public_key();
        let ik_kem_pk = IkKemSecretKey::from_seed(&[0x77; 64]).public_key();
        let issued_at = 1_760_000_000_000u64;
        let valid_body =
            DelegationCertBody::new_with_default_ttl(root_pk, &op_pk, &ik_kem_pk, 1, issued_at)
                .unwrap();
        let valid_bytes = valid_body.to_body_bytes();

        // Arbitrary short message (oracle rejection).
        assert!(slh_sign_cert(root_sk_bytes.as_slice(), b"arbitrary message").is_err());

        // Wrong version (v2).
        let mut bad_ver = *valid_bytes;
        bad_ver[0..4].copy_from_slice(&2u32.to_be_bytes());
        assert!(validate_sign_cert_request(root_sk_bytes.as_slice(), &bad_ver).is_err());

        // `cert_seq == 0` and `cert_seq > MAX_SAFE_INTEGER`.
        let mut bad_seq = *valid_bytes;
        bad_seq[4228..4236].copy_from_slice(&0u64.to_be_bytes());
        assert!(validate_sign_cert_request(root_sk_bytes.as_slice(), &bad_seq).is_err());
        bad_seq[4228..4236].copy_from_slice(&(MAX_SAFE_INTEGER + 1).to_be_bytes());
        assert!(validate_sign_cert_request(root_sk_bytes.as_slice(), &bad_seq).is_err());

        // TTL > 95 days.
        let mut bad_ttl = *valid_bytes;
        bad_ttl[4244..4252].copy_from_slice(&(issued_at + MAX_CERT_TTL_MS + 1).to_be_bytes());
        assert!(validate_sign_cert_request(root_sk_bytes.as_slice(), &bad_ttl).is_err());

        // Mismatched `root_pk` embedded in body vs `root_sk`.
        let other_root = RootSecretKey::from_seeds(&[0x99; 32], &[0x88; 32], &[0x77; 32]);
        let other_body = DelegationCertBody::new_with_default_ttl(
            other_root.public_key(),
            &op_pk,
            &ik_kem_pk,
            1,
            issued_at,
        )
        .unwrap();
        assert!(
            validate_sign_cert_request(
                root_sk_bytes.as_slice(),
                other_body.to_body_bytes().as_slice()
            )
            .is_err()
        );

        // Corrupted `root_sk` bytes (flipped `pk_root` bit).
        let mut bad_sk = *root_sk_bytes;
        bad_sk[127] ^= 0x01;
        assert!(validate_sign_cert_request(&bad_sk, valid_bytes.as_slice()).is_err());

        // Exact 90-day body validates cleanly.
        assert!(
            validate_sign_cert_request(root_sk_bytes.as_slice(), valid_bytes.as_slice()).is_ok()
        );
        let _ = DEFAULT_CERT_TTL_MS;
    }
}
