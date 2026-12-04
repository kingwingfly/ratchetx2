//! Ephemeral `O3` `SLH-DSA-SHA2-256f` root signer worker client (`slh_signer`).
//!
//! Spawns a fresh dedicated Web Worker loaded from `<meta name="e2ee-worker-manifest">` under
//! key `"slh_signer"`, strictly serialized via [`crate::kdf_worker::heavy_worker_lock`] so
//! `slh_signer` never runs concurrently with another signer call or with Argon2id `vault_kdf`.
//!
//! Supported operations are strictly scoped to:
//! - `"slh_keygen"` — generate a 128-byte `SLH-DSA-SHA2-256f` [`RootSecretKey`] and 64-byte
//!   [`RootPublicKey`].
//! - `"slh_sign_cert"` — sign a validated 2,684-byte v3 `DelegationCertBody` under FIPS 205
//!   context `b"ratchetx2.delegation.v3"`, returning a heap-boxed 49,856-byte [`RootSignature`].
//!
//! On `wasm32`, all request/response `Uint8Array` buffers transfer their backing `ArrayBuffer`s
//! and every JS view is zeroed immediately on all exit paths. A 60-second timeout is enforced and
//! `worker.terminate()` is called unconditionally on finish, error, timeout, cancellation, future
//! drop, or `pagehide`.

#[cfg(target_arch = "wasm32")]
use std::rc::Rc;
use std::{
    cell::{Cell, RefCell},
    collections::HashMap,
    fmt,
};

#[cfg(not(target_arch = "wasm32"))]
use pq_identity::DELEGATION_CERT_CONTEXT;
use pq_identity::{
    CERT_BODY_LENGTH, RootPublicKey, RootSecretKey, RootSignature,
    validate_cert_body_bytes_for_root,
};
#[cfg(target_arch = "wasm32")]
use pq_identity::{ROOT_PUBLIC_KEY_LENGTH, ROOT_SECRET_KEY_LENGTH, ROOT_SIGNATURE_LENGTH};
#[cfg(target_arch = "wasm32")]
use zeroize::Zeroizing;

#[cfg(target_arch = "wasm32")]
use futures_channel::oneshot;
#[cfg(target_arch = "wasm32")]
use js_sys::{Array, Uint8Array};
#[cfg(target_arch = "wasm32")]
use wasm_bindgen::{JsCast, JsValue, closure::Closure};
#[cfg(target_arch = "wasm32")]
use web_sys::{Event, MessageEvent};

use crate::kdf_worker::{KdfCancelToken, heavy_worker_lock, lock_heavy_worker_cancellable};
#[cfg(target_arch = "wasm32")]
use crate::util::js_error;

/// Worker manifest key injected by `scripts/post_build.sh` for `e2ee_chat_signer`'s `slh_signer`.
#[cfg_attr(not(target_arch = "wasm32"), allow(dead_code))]
pub const SIGNER_WORKER_KEY: &str = "slh_signer";
/// Hard deadline covering worker startup (`"ready"`) plus `SLH-DSA-SHA2-256f` keygen/signing (60 s).
#[cfg(target_arch = "wasm32")]
const SIGNER_TIMEOUT_MS: i32 = 60_000;
/// Actionable deploy-skew notice when `slh_signer` fails before `"ready"` while online.
#[cfg(target_arch = "wasm32")]
const DEPLOY_SKEW_NOTICE: &str =
    "A newer version of this app was deployed — reload the page and try again";

/// Errors produced by the ephemeral `slh_signer` worker bridge.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SignerError {
    /// Cancelled explicitly by the user, vault-generation change, or synchronously on `pagehide`.
    Cancelled,
    /// Exceeded the 60-second worker startup/signing deadline.
    #[cfg_attr(not(target_arch = "wasm32"), allow(dead_code))]
    Timeout,
    /// Rejected request parameters before spawning the worker.
    InvalidRequest(String),
    /// Worker load, protocol, or cryptographic failure.
    Worker(String),
}

impl fmt::Display for SignerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Cancelled => write!(f, "root key signing was cancelled"),
            Self::Timeout => write!(f, "root key signing timed out; try again"),
            Self::InvalidRequest(msg) | Self::Worker(msg) => f.write_str(msg),
        }
    }
}

impl std::error::Error for SignerError {}

thread_local! {
    /// Active signer termination hooks so `pagehide` (`cancel_active()`) synchronously terminates
    /// every live `slh_signer` worker and wakes any queued signer waiter.
    static ACTIVE_SIGNER: RefCell<HashMap<u64, Box<dyn FnOnce()>>> = RefCell::new(HashMap::new());
    static NEXT_ACTIVE_ID: Cell<u64> = const { Cell::new(0) };
    #[cfg(target_arch = "wasm32")]
    static NEXT_REQ_ID: Cell<u32> = const { Cell::new(0) };
    #[cfg(all(test, target_arch = "wasm32"))]
    static TEST_SIGNER_SCRIPT: RefCell<Option<String>> = const { RefCell::new(None) };
    #[cfg(all(test, target_arch = "wasm32"))]
    static TEST_TIMEOUT_MS: Cell<Option<i32>> = const { Cell::new(None) };
    #[cfg(all(test, target_arch = "wasm32"))]
    static TEST_ONLINE: Cell<Option<bool>> = const { Cell::new(None) };
}

fn next_active_id() -> u64 {
    NEXT_ACTIVE_ID.with(|cell| {
        let next = cell.get().wrapping_add(1).max(1);
        cell.set(next);
        next
    })
}

/// Synchronously cancel and terminate every active `slh_signer` operation (invoked on `pagehide`
/// and manual vault lock).
pub fn cancel_active() {
    let callbacks: Vec<_> =
        ACTIVE_SIGNER.with(|map| map.borrow_mut().drain().map(|(_, cb)| cb).collect());
    for cb in callbacks {
        cb();
    }
}

#[cfg(test)]
pub(crate) fn active_signer_count() -> usize {
    ACTIVE_SIGNER.with(|map| map.borrow().len())
}

/// Generate a fresh `SLH-DSA-SHA2-256f` root keypair asynchronously.
///
/// - On `wasm32`, runs inside a freshly spawned ephemeral `O3` `slh_signer` dedicated Web Worker,
///   serialized behind [`heavy_worker_lock`] so it never overlaps Argon2id `vault_kdf`, and
///   unconditionally terminates the worker on finish/error/cancel/timeout/drop/`pagehide`.
/// - On host targets, runs [`RootSecretKey::try_generate`] directly via `pq_identity`.
pub async fn slh_keygen_async(
    cancel: Option<&KdfCancelToken>,
) -> Result<(RootSecretKey, RootPublicKey), SignerError> {
    if cancel.is_some_and(KdfCancelToken::is_cancelled) || crate::glue::lock_released() {
        return Err(SignerError::Cancelled);
    }

    let heavy_lock = heavy_worker_lock();
    let Some(_heavy_guard) = lock_heavy_worker_cancellable(
        &heavy_lock,
        cancel,
        |cb| {
            let id = next_active_id();
            ACTIVE_SIGNER.with(|map| {
                map.borrow_mut().insert(id, cb);
            });
            id
        },
        |id| {
            ACTIVE_SIGNER.with(|map| {
                map.borrow_mut().remove(&id);
            });
        },
    )
    .await
    else {
        return Err(SignerError::Cancelled);
    };
    if cancel.is_some_and(KdfCancelToken::is_cancelled) || crate::glue::lock_released() {
        return Err(SignerError::Cancelled);
    }

    #[cfg(not(target_arch = "wasm32"))]
    {
        let active_id = next_active_id();
        let aborted = std::rc::Rc::new(Cell::new(false));
        let aborted_cb = aborted.clone();
        let token_clone = cancel.cloned();
        ACTIVE_SIGNER.with(|map| {
            map.borrow_mut().insert(
                active_id,
                Box::new(move || {
                    aborted_cb.set(true);
                    if let Some(t) = token_clone {
                        t.cancel();
                    }
                }),
            );
        });
        let _cleanup = scopeguard::guard(active_id, |id| {
            ACTIVE_SIGNER.with(|map| {
                map.borrow_mut().remove(&id);
            });
        });
        if aborted.get()
            || cancel.is_some_and(KdfCancelToken::is_cancelled)
            || crate::glue::lock_released()
        {
            return Err(SignerError::Cancelled);
        }
        let sk = RootSecretKey::try_generate()
            .map_err(|e| SignerError::Worker(format!("root key generation failed: {e}")))?;
        let pk = sk.public_key();
        if aborted.get()
            || cancel.is_some_and(KdfCancelToken::is_cancelled)
            || crate::glue::lock_released()
        {
            return Err(SignerError::Cancelled);
        }
        Ok((sk, pk))
    }

    #[cfg(target_arch = "wasm32")]
    {
        wasm_impl::keygen_in_worker(cancel).await
    }
}

/// Sign a validated 2,684-byte v3 `DelegationCertBody` using `root_sk` asynchronously.
///
/// Validates exact v3 certificate body invariants and root-key binding BEFORE spawning the worker.
/// On `wasm32`, transfers both `ArrayBuffer`s to a freshly spawned ephemeral `O3` `slh_signer`
/// Web Worker, zeroes JS views on all paths, enforces a 60-second timeout, and unconditionally
/// terminates the worker on finish/error/cancel/timeout/drop/`pagehide`.
pub async fn slh_sign_cert_async(
    root_sk: &RootSecretKey,
    cert_body_bytes: &[u8; CERT_BODY_LENGTH],
    cancel: Option<&KdfCancelToken>,
) -> Result<RootSignature, SignerError> {
    let expected_pk = root_sk.public_key();
    validate_cert_body_bytes_for_root(cert_body_bytes, &expected_pk).map_err(|e| {
        SignerError::InvalidRequest(format!("invalid delegation certificate body: {e}"))
    })?;

    if cancel.is_some_and(KdfCancelToken::is_cancelled) || crate::glue::lock_released() {
        return Err(SignerError::Cancelled);
    }

    let heavy_lock = heavy_worker_lock();
    let Some(_heavy_guard) = lock_heavy_worker_cancellable(
        &heavy_lock,
        cancel,
        |cb| {
            let id = next_active_id();
            ACTIVE_SIGNER.with(|map| {
                map.borrow_mut().insert(id, cb);
            });
            id
        },
        |id| {
            ACTIVE_SIGNER.with(|map| {
                map.borrow_mut().remove(&id);
            });
        },
    )
    .await
    else {
        return Err(SignerError::Cancelled);
    };
    if cancel.is_some_and(KdfCancelToken::is_cancelled) || crate::glue::lock_released() {
        return Err(SignerError::Cancelled);
    }

    #[cfg(not(target_arch = "wasm32"))]
    {
        let active_id = next_active_id();
        let aborted = std::rc::Rc::new(Cell::new(false));
        let aborted_cb = aborted.clone();
        let token_clone = cancel.cloned();
        ACTIVE_SIGNER.with(|map| {
            map.borrow_mut().insert(
                active_id,
                Box::new(move || {
                    aborted_cb.set(true);
                    if let Some(t) = token_clone {
                        t.cancel();
                    }
                }),
            );
        });
        let _cleanup = scopeguard::guard(active_id, |id| {
            ACTIVE_SIGNER.with(|map| {
                map.borrow_mut().remove(&id);
            });
        });
        if aborted.get()
            || cancel.is_some_and(KdfCancelToken::is_cancelled)
            || crate::glue::lock_released()
        {
            return Err(SignerError::Cancelled);
        }
        let sig = root_sk
            .try_sign(DELEGATION_CERT_CONTEXT, cert_body_bytes)
            .map_err(|e| SignerError::Worker(format!("root certificate signing failed: {e}")))?;
        if aborted.get()
            || cancel.is_some_and(KdfCancelToken::is_cancelled)
            || crate::glue::lock_released()
        {
            return Err(SignerError::Cancelled);
        }
        Ok(sig)
    }

    #[cfg(target_arch = "wasm32")]
    {
        let sk_bytes = root_sk.to_bytes();
        wasm_impl::sign_cert_in_worker(&sk_bytes, cert_body_bytes, cancel).await
    }
}

#[cfg(target_arch = "wasm32")]
mod wasm_impl {
    use super::*;

    fn next_req_id() -> u32 {
        NEXT_REQ_ID.with(|cell| {
            let next = cell.get().wrapping_add(1).max(1);
            cell.set(next);
            next
        })
    }

    fn timeout_ms() -> i32 {
        #[cfg(test)]
        if let Some(ms) = TEST_TIMEOUT_MS.with(Cell::get) {
            return ms;
        }
        SIGNER_TIMEOUT_MS
    }

    fn is_online() -> bool {
        #[cfg(test)]
        if let Some(online) = TEST_ONLINE.with(Cell::get) {
            return online;
        }
        web_sys::window().is_none_or(|w| w.navigator().on_line())
    }

    fn resolve_signer_script() -> Result<String, SignerError> {
        #[cfg(test)]
        if let Some(url) = TEST_SIGNER_SCRIPT.with(|slot| slot.borrow().clone()) {
            return Ok(url);
        }
        crate::workers::resolve_worker_script(SIGNER_WORKER_KEY).map_err(SignerError::Worker)
    }

    /// Best-effort zeroing of any JS `Uint8Array` value carried in a worker frame.
    fn wipe_js_u8(val: &JsValue) {
        if let Ok(u8_arr) = val.clone().dyn_into::<Uint8Array>() {
            u8_arr.fill(0, 0, u8_arr.length());
        }
    }

    struct WorkerCleanup<T> {
        worker: web_sys::Worker,
        active_id: u64,
        timer_handle: Cell<Option<i32>>,
        ready: Cell<bool>,
        terminated: Cell<bool>,
        ready_tx: RefCell<Option<oneshot::Sender<()>>>,
        result_tx: RefCell<Option<oneshot::Sender<Result<T, SignerError>>>>,
    }

    impl<T> WorkerCleanup<T> {
        fn is_terminated(&self) -> bool {
            self.terminated.get()
        }

        fn mark_ready(&self) {
            if self.terminated.get() {
                return;
            }
            self.ready.set(true);
            if let Some(tx) = self.ready_tx.borrow_mut().take() {
                let _ = tx.send(());
            }
        }

        /// Unconditionally detach handlers, clear timeout, unregister from `ACTIVE_SIGNER`,
        /// terminate the worker, and settle the waiter.
        fn finish(&self, outcome: Result<T, SignerError>) {
            if !self.terminated.replace(true) {
                if let Some(handle) = self.timer_handle.take()
                    && let Some(window) = web_sys::window()
                {
                    window.clear_timeout_with_handle(handle);
                }
                ACTIVE_SIGNER.with(|map| {
                    map.borrow_mut().remove(&self.active_id);
                });
                self.worker.set_onmessage(None);
                self.worker.set_onmessageerror(None);
                self.worker.set_onerror(None);
                self.worker.terminate();
            }
            let _ = self.ready_tx.borrow_mut().take();
            if let Some(tx) = self.result_tx.borrow_mut().take() {
                let _ = tx.send(outcome);
            }
        }
    }

    async fn run_ephemeral<T: 'static>(
        cancel: Option<&KdfCancelToken>,
        build_request: impl FnOnce(u32) -> (Array, Option<Array>, Vec<Uint8Array>),
        parse_success: impl Fn(&Array) -> Result<T, SignerError> + 'static,
    ) -> Result<T, SignerError> {
        let script = resolve_signer_script()?;
        if cancel.is_some_and(KdfCancelToken::is_cancelled) || crate::glue::lock_released() {
            return Err(SignerError::Cancelled);
        }
        let worker = web_sys::Worker::new(&script).map_err(|e| SignerError::Worker(js_error(e)))?;
        let req_id = next_req_id();
        let active_id = next_active_id();
        let (ready_tx, ready_rx) = oneshot::channel::<()>();
        let (result_tx, result_rx) = oneshot::channel::<Result<T, SignerError>>();

        let cleanup = Rc::new(WorkerCleanup {
            worker: worker.clone(),
            active_id,
            timer_handle: Cell::new(None),
            ready: Cell::new(false),
            terminated: Cell::new(false),
            ready_tx: RefCell::new(Some(ready_tx)),
            result_tx: RefCell::new(Some(result_tx)),
        });

        let _drop_guard = scopeguard::guard(cleanup.clone(), |c| {
            c.finish(Err(SignerError::Cancelled));
        });

        {
            let c = cleanup.clone();
            ACTIVE_SIGNER.with(|map| {
                map.borrow_mut().insert(
                    active_id,
                    Box::new(move || c.finish(Err(SignerError::Cancelled))),
                );
            });
        }
        if let Some(token) = cancel {
            let c = cleanup.clone();
            token.register_on_cancel(move || c.finish(Err(SignerError::Cancelled)));
        }
        if cleanup.is_terminated() || crate::glue::lock_released() {
            cleanup.finish(Err(SignerError::Cancelled));
            return result_rx.await.unwrap_or(Err(SignerError::Cancelled));
        }

        let on_timeout = {
            let c = cleanup.clone();
            Closure::<dyn FnMut()>::new(move || {
                c.timer_handle.set(None);
                c.finish(Err(SignerError::Timeout));
            })
        };
        if let Some(window) = web_sys::window()
            && let Ok(handle) = window.set_timeout_with_callback_and_timeout_and_arguments_0(
                on_timeout.as_ref().unchecked_ref(),
                timeout_ms(),
            )
        {
            cleanup.timer_handle.set(Some(handle));
        }

        let on_message = {
            let c = cleanup.clone();
            Closure::<dyn FnMut(MessageEvent)>::new(move |event: MessageEvent| {
                let data = event.data();
                if c.is_terminated() {
                    if let Ok(arr) = data.dyn_into::<Array>() {
                        for i in 2..arr.length() {
                            wipe_js_u8(&arr.get(i));
                        }
                    }
                    return;
                }
                if data.as_string().as_deref() == Some("ready") {
                    c.mark_ready();
                    return;
                }
                let Ok(arr) = data.dyn_into::<Array>() else {
                    c.finish(Err(SignerError::Worker(
                        "malformed reply from root signer worker".to_string(),
                    )));
                    return;
                };
                if arr.length() < 3 {
                    for i in 0..arr.length() {
                        wipe_js_u8(&arr.get(i));
                    }
                    c.finish(Err(SignerError::Worker(
                        "malformed reply from root signer worker".to_string(),
                    )));
                    return;
                }
                let reply_id = arr.get(0).as_f64();
                if reply_id != Some(f64::from(req_id)) {
                    for i in 2..arr.length() {
                        wipe_js_u8(&arr.get(i));
                    }
                    return;
                }
                match arr.get(1).as_bool() {
                    Some(true) => {
                        let parsed = parse_success(&arr);
                        for i in 2..arr.length() {
                            wipe_js_u8(&arr.get(i));
                        }
                        c.finish(parsed);
                    }
                    Some(false) => {
                        let msg = arr
                            .get(2)
                            .as_string()
                            .unwrap_or_else(|| "root signer operation failed".to_string());
                        for i in 2..arr.length() {
                            wipe_js_u8(&arr.get(i));
                        }
                        c.finish(Err(SignerError::Worker(msg)));
                    }
                    None => {
                        for i in 2..arr.length() {
                            wipe_js_u8(&arr.get(i));
                        }
                        c.finish(Err(SignerError::Worker(
                            "malformed status from root signer worker".to_string(),
                        )));
                    }
                }
            })
        };

        let on_message_error = {
            let c = cleanup.clone();
            Closure::<dyn FnMut(MessageEvent)>::new(move |_event: MessageEvent| {
                c.finish(Err(SignerError::Worker(
                    "root signer reply could not be decoded".to_string(),
                )));
            })
        };

        let on_error = {
            let c = cleanup.clone();
            Closure::<dyn FnMut(Event)>::new(move |event: Event| {
                event.prevent_default();
                let reason = if !c.ready.get() && is_online() {
                    DEPLOY_SKEW_NOTICE
                } else {
                    "root signer worker failed"
                };
                c.finish(Err(SignerError::Worker(reason.to_string())));
            })
        };

        worker.set_onmessage(Some(on_message.as_ref().unchecked_ref()));
        worker.set_onmessageerror(Some(on_message_error.as_ref().unchecked_ref()));
        worker.set_onerror(Some(on_error.as_ref().unchecked_ref()));

        // Wait for the worker's `"ready"` handshake before copying secret key bytes into JS buffers.
        if ready_rx.await.is_err()
            || cancel.is_some_and(KdfCancelToken::is_cancelled)
            || cleanup.is_terminated()
            || crate::glue::lock_released()
        {
            cleanup.finish(Err(SignerError::Cancelled));
            return result_rx.await.unwrap_or(Err(SignerError::Cancelled));
        }

        let (msg, transfer, sensitive_views) = build_request(req_id);
        let send_res = match &transfer {
            Some(list) => worker.post_message_with_transfer(&msg, list),
            None => worker.post_message(&msg),
        };
        if let Err(err) = send_res {
            for view in &sensitive_views {
                view.fill(0, 0, view.length());
            }
            cleanup.finish(Err(SignerError::Worker(js_error(err))));
            return result_rx.await.unwrap_or(Err(SignerError::Cancelled));
        }

        let outcome = result_rx.await.unwrap_or(Err(SignerError::Cancelled));
        cleanup.finish(Err(SignerError::Cancelled));
        drop(on_message);
        drop(on_message_error);
        drop(on_error);
        drop(on_timeout);
        outcome
    }

    pub(super) async fn keygen_in_worker(
        cancel: Option<&KdfCancelToken>,
    ) -> Result<(RootSecretKey, RootPublicKey), SignerError> {
        run_ephemeral(
            cancel,
            |req_id| {
                let msg = Array::of2(&JsValue::from(req_id), &JsValue::from_str("slh_keygen"));
                (msg, None, Vec::new())
            },
            |arr| {
                if arr.length() != 4 {
                    return Err(SignerError::Worker(
                        "root signer worker returned wrong keygen reply arity".to_string(),
                    ));
                }
                let sk_u8 = arr.get(2).dyn_into::<Uint8Array>().map_err(|_| {
                    SignerError::Worker(
                        "root signer worker returned invalid secret key buffer".to_string(),
                    )
                })?;
                let pk_u8 = arr.get(3).dyn_into::<Uint8Array>().map_err(|_| {
                    SignerError::Worker(
                        "root signer worker returned invalid public key buffer".to_string(),
                    )
                })?;
                if sk_u8.length() as usize != ROOT_SECRET_KEY_LENGTH
                    || pk_u8.length() as usize != ROOT_PUBLIC_KEY_LENGTH
                {
                    return Err(SignerError::Worker(
                        "root signer worker returned wrong key lengths".to_string(),
                    ));
                }
                let mut sk_raw = Zeroizing::new([0u8; ROOT_SECRET_KEY_LENGTH]);
                let mut pk_raw = [0u8; ROOT_PUBLIC_KEY_LENGTH];
                sk_u8.copy_to(sk_raw.as_mut_slice());
                pk_u8.copy_to(&mut pk_raw);
                // Zero transferred JS buffers immediately (also wiped defensively by outer handler).
                sk_u8.fill(0, 0, sk_u8.length());
                pk_u8.fill(0, 0, pk_u8.length());

                let sk = RootSecretKey::from_bytes(sk_raw.as_slice()).map_err(|e| {
                    SignerError::Worker(format!("root signer returned invalid secret key: {e}"))
                })?;
                let pk = RootPublicKey::from_bytes(pk_raw);
                if sk.public_key() != pk {
                    return Err(SignerError::Worker(
                        "root signer returned mismatched root keypair".to_string(),
                    ));
                }
                Ok((sk, pk))
            },
        )
        .await
    }

    pub(super) async fn sign_cert_in_worker(
        root_sk: &[u8; ROOT_SECRET_KEY_LENGTH],
        cert_body_bytes: &[u8; CERT_BODY_LENGTH],
        cancel: Option<&KdfCancelToken>,
    ) -> Result<RootSignature, SignerError> {
        run_ephemeral(
            cancel,
            |req_id| {
                let sk_u8 = Uint8Array::from(root_sk.as_slice());
                let body_u8 = Uint8Array::from(cert_body_bytes.as_slice());
                let msg = Array::new_with_length(4);
                msg.set(0, JsValue::from(req_id));
                msg.set(1, JsValue::from_str("slh_sign_cert"));
                msg.set(2, sk_u8.clone().into());
                msg.set(3, body_u8.clone().into());
                let transfer = Array::of2(&sk_u8.buffer(), &body_u8.buffer());
                (msg, Some(transfer), vec![sk_u8, body_u8])
            },
            |arr| {
                if arr.length() != 3 {
                    return Err(SignerError::Worker(
                        "root signer worker returned wrong sign reply arity".to_string(),
                    ));
                }
                let sig_u8 = arr.get(2).dyn_into::<Uint8Array>().map_err(|_| {
                    SignerError::Worker(
                        "root signer worker returned invalid signature buffer".to_string(),
                    )
                })?;
                if sig_u8.length() as usize != ROOT_SIGNATURE_LENGTH {
                    return Err(SignerError::Worker(
                        "root signer worker returned wrong signature length".to_string(),
                    ));
                }
                // Copy directly into heap Vec to avoid placing 49,856 bytes on the WASM stack.
                let mut sig_vec = vec![0u8; ROOT_SIGNATURE_LENGTH];
                sig_u8.copy_to(&mut sig_vec);
                sig_u8.fill(0, 0, sig_u8.length());
                RootSignature::from_vec(sig_vec).map_err(|e| {
                    SignerError::Worker(format!("root signer returned invalid signature: {e}"))
                })
            },
        )
        .await
    }
}

/// Deterministic test signer worker implementing the exact `slh_signer` wire protocol for browser
/// `wasm-bindgen-test` harnesses running without `dist/`.
#[cfg(all(test, target_arch = "wasm32"))]
pub(crate) struct TestSignerWorkerGuard {
    url: String,
    previous: Option<String>,
}

#[cfg(all(test, target_arch = "wasm32"))]
impl Drop for TestSignerWorkerGuard {
    fn drop(&mut self) {
        TEST_SIGNER_SCRIPT.with(|slot| {
            *slot.borrow_mut() = self.previous.take();
        });
        let _ = web_sys::Url::revoke_object_url(&self.url);
    }
}

#[cfg(all(test, target_arch = "wasm32"))]
fn install_custom_test_signer_worker(source: &str) -> TestSignerWorkerGuard {
    use web_sys::{Blob, BlobPropertyBag, Url};
    let parts = Array::of1(&JsValue::from_str(source));
    let opts = BlobPropertyBag::new();
    opts.set_type("application/javascript");
    let blob = Blob::new_with_str_sequence_and_options(&parts, &opts).expect("signer test blob");
    let url = Url::create_object_url_with_blob(&blob).expect("signer test blob URL");
    let previous = TEST_SIGNER_SCRIPT.with(|slot| slot.borrow_mut().replace(url.clone()));
    TestSignerWorkerGuard { url, previous }
}

#[cfg(all(test, not(target_arch = "wasm32")))]
mod tests {
    use super::*;
    use pq_identity::{DelegationCertBody, OpSecretKey};

    #[test]
    fn host_signer_keygen_and_sign_cert_roundtrip_and_cancel() {
        let token = KdfCancelToken::new();
        let (root_sk, root_pk) =
            futures::executor::block_on(slh_keygen_async(Some(&token))).expect("keygen");
        assert_eq!(root_sk.public_key(), root_pk);
        assert_eq!(active_signer_count(), 0);

        let op_sk = OpSecretKey::try_generate().expect("op key");
        let body = DelegationCertBody::new_with_default_ttl(
            root_pk,
            &op_sk.public_key(),
            1,
            1_700_000_000_000,
        )
        .expect("cert body");
        let body_bytes = body.to_body_bytes();
        let sig =
            futures::executor::block_on(slh_sign_cert_async(&root_sk, &body_bytes, Some(&token)))
                .expect("sign cert");
        root_pk
            .verify(
                DELEGATION_CERT_CONTEXT,
                body_bytes.as_slice(),
                sig.as_slice(),
            )
            .expect("root signature verifies");
        assert_eq!(active_signer_count(), 0);

        // Pre-cancelled token aborts immediately without running SLH-DSA.
        let cancelled = KdfCancelToken::new();
        cancelled.cancel();
        assert_eq!(
            futures::executor::block_on(slh_keygen_async(Some(&cancelled))).unwrap_err(),
            SignerError::Cancelled
        );
        assert_eq!(
            futures::executor::block_on(slh_sign_cert_async(
                &root_sk,
                &body_bytes,
                Some(&cancelled)
            ))
            .unwrap_err(),
            SignerError::Cancelled
        );

        // Mismatched root_pk in cert_body_bytes is rejected upfront.
        let (other_sk, _) =
            futures::executor::block_on(slh_keygen_async(None)).expect("second keygen");
        assert!(matches!(
            futures::executor::block_on(slh_sign_cert_async(&other_sk, &body_bytes, None)),
            Err(SignerError::InvalidRequest(_))
        ));
    }
}

#[cfg(all(test, target_arch = "wasm32"))]
mod wasm_tests {
    use super::*;
    use pq_identity::{DelegationCertBody, OpSecretKey};
    use wasm_bindgen_test::*;

    #[wasm_bindgen_test]
    async fn slh_signer_worker_transfers_buffers_enforces_timeout_and_cancel() {
        // Test worker implementing `slh_sign_cert` protocol (zeroing transferred views and
        // returning a 49,856-byte buffer).
        let _guard = install_custom_test_signer_worker(
            r#"
            self.onmessage = (event) => {
                const [id, op, sk, body] = event.data;
                if (op === "slh_sign_cert") {
                    if (!(sk instanceof Uint8Array) || sk.length !== 128 || !(body instanceof Uint8Array) || body.length !== 2684) {
                        self.postMessage([id, false, "invalid sign args"]);
                        return;
                    }
                    const marker = sk[0] ^ body[0];
                    sk.fill(0);
                    body.fill(0);
                    const sig = new Uint8Array(49856);
                    sig.fill(marker);
                    self.postMessage([id, true, sig], [sig.buffer]);
                    return;
                }
                self.postMessage([id, false, "unknown op"]);
            };
            self.postMessage("ready");
            "#,
        );
        let root_sk = RootSecretKey::from_seeds(&[0x11; 32], &[0x22; 32], &[0x33; 32]);
        let op_sk = OpSecretKey::from_seed(&[0x44; 32]);
        let body = DelegationCertBody::new_with_default_ttl(
            root_sk.public_key(),
            &op_sk.public_key(),
            1,
            1_700_000_000_000,
        )
        .expect("cert body");
        let body_bytes = body.to_body_bytes();
        let sig = slh_sign_cert_async(&root_sk, &body_bytes, None)
            .await
            .expect("sign_cert worker roundtrip");
        assert_eq!(sig.as_slice().len(), ROOT_SIGNATURE_LENGTH);
        assert_eq!(sig.as_slice()[0], root_sk.to_bytes()[0] ^ body_bytes[0]);
        assert_eq!(active_signer_count(), 0);
        drop(_guard);

        // Timeout terminates a hung worker cleanly.
        let _hung = install_custom_test_signer_worker(
            r#"
            self.onmessage = () => {};
            self.postMessage("ready");
            "#,
        );
        let prev_timeout = TEST_TIMEOUT_MS.with(|c| c.replace(Some(50)));
        let err = slh_sign_cert_async(&root_sk, &body_bytes, None)
            .await
            .unwrap_err();
        TEST_TIMEOUT_MS.with(|c| c.set(prev_timeout));
        assert_eq!(err, SignerError::Timeout);
        assert_eq!(active_signer_count(), 0);

        // Synchronous `cancel_active()` terminates an in-flight worker.
        let token = KdfCancelToken::new();
        let fut = slh_sign_cert_async(&root_sk, &body_bytes, Some(&token));
        let cancel_task = async {
            crate::util::sleep(15).await;
            cancel_active();
        };
        let (res, ()) = futures_util::future::join(fut, cancel_task).await;
        assert_eq!(res.unwrap_err(), SignerError::Cancelled);
        assert_eq!(active_signer_count(), 0);
    }
}
