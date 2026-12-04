//! Ephemeral `O3` `SLH-DSA-SHA2-256f` root signer worker client (`slh_signer`).
//!
//! Spawns a fresh dedicated Web Worker loaded from `<meta name="e2ee-worker-manifest">` under
//! key `"slh_signer"`, strictly serialized via [`crate::kdf_worker::heavy_worker_lock`] so
//! `slh_signer` never runs concurrently with another signer call or with Argon2id `vault_kdf`.
//!
//! Supported operations are strictly scoped to:
//! - `"slh_keygen"` — generate a 128-byte `SLH-DSA-SHA2-256f` root key and 64-byte
//!   [`RootPublicKey`].
//! - `"slh_validate_root"` — verify the serialized root and return its public key.
//! - `"slh_sign_cert"` — sign a validated 2,684-byte v3 `DelegationCertBody` under FIPS 205
//!   context `b"ratchetx2.delegation.v3"`, returning a heap-boxed 49,856-byte [`RootSignature`].
//!
//! On `wasm32`, all request/response `Uint8Array` buffers transfer their backing `ArrayBuffer`s
//! and every JS view is zeroed immediately on all exit paths. A 60-second timeout is enforced and
//! `worker.terminate()` is called unconditionally on finish, error, timeout, cancellation, future
//! drop, or `pagehide`.

use std::rc::Rc;
use std::{
    cell::{Cell, RefCell},
    collections::HashMap,
    fmt,
};

#[cfg(test)]
use pq_identity::RootSecretKey;
use pq_identity::{
    CERT_BODY_LENGTH, ROOT_SECRET_KEY_LENGTH, RootPublicKey, RootSignature, SecretBytes,
    validate_cert_body_bytes_for_root,
};
#[cfg(target_arch = "wasm32")]
use pq_identity::{ROOT_PUBLIC_KEY_LENGTH, ROOT_SIGNATURE_LENGTH};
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

/// The only owner of the encoded signing root, including while unlock verification is pending.
#[derive(Default)]
pub(crate) struct RootCell {
    generation: Cell<u64>,
    bytes: RefCell<Option<SecretBytes<ROOT_SECRET_KEY_LENGTH>>>,
    verified: Cell<Option<RootPublicKey>>,
}

impl RootCell {
    pub fn reset(&self, generation: u64) {
        self.generation.set(generation);
        self.verified.set(None);
        self.bytes.borrow_mut().take();
    }

    pub fn handle(self: &Rc<Self>, generation: u64) -> RootHandle {
        RootHandle {
            cell: self.clone(),
            generation,
        }
    }
}

/// Queued operations hold only a generation-bound handle. Bytes enter JS synchronously when
/// the signer is ready to receive its transfer.
#[derive(Clone)]
pub(crate) struct RootHandle {
    cell: Rc<RootCell>,
    generation: u64,
}

impl RootHandle {
    fn check(&self) -> Result<(), SignerError> {
        if self.cell.generation.get() != self.generation || crate::glue::lock_released() {
            return Err(SignerError::Cancelled);
        }
        Ok(())
    }

    pub fn stage(&self, bytes: SecretBytes<ROOT_SECRET_KEY_LENGTH>) -> Result<(), SignerError> {
        self.check()?;
        let mut slot = self.cell.bytes.borrow_mut();
        if slot.is_some() {
            return Err(SignerError::InvalidRequest("root already installed".into()));
        }
        *slot = Some(bytes);
        Ok(())
    }

    pub fn clear(&self) {
        if self.cell.generation.get() == self.generation {
            self.cell.reset(self.generation);
        }
    }

    pub fn public_key(&self) -> Result<RootPublicKey, SignerError> {
        self.check()?;
        self.cell.verified.get().ok_or(SignerError::Cancelled)
    }

    pub fn with_bytes<T>(
        &self,
        f: impl FnOnce(&[u8; ROOT_SECRET_KEY_LENGTH]) -> T,
    ) -> Result<T, SignerError> {
        self.check()?;
        self.cell
            .bytes
            .borrow()
            .as_ref()
            .map(|sk| f(sk.as_bytes()))
            .ok_or(SignerError::Cancelled)
    }

    fn install_verified(
        &self,
        expected: RootPublicKey,
        verified: RootPublicKey,
    ) -> Result<(), SignerError> {
        self.check()?;
        if verified != expected {
            return Err(SignerError::Worker(
                "root signing key does not match the account".into(),
            ));
        }
        self.cell.verified.set(Some(verified));
        Ok(())
    }

    #[cfg(test)]
    pub fn install_test_key(&self, sk: &RootSecretKey) {
        self.stage(SecretBytes::new(sk.to_bytes())).unwrap();
        self.install_verified(sk.public_key(), sk.public_key())
            .unwrap();
    }
}

async fn signer_lock<'a>(
    lock: &'a futures_util::lock::Mutex<()>,
    cancel: Option<&KdfCancelToken>,
) -> Result<futures_util::lock::MutexGuard<'a, ()>, SignerError> {
    let guard = lock_heavy_worker_cancellable(
        lock,
        cancel,
        |cb| {
            let id = next_active_id();
            ACTIVE_SIGNER.with(|map| map.borrow_mut().insert(id, cb));
            id
        },
        |id| {
            ACTIVE_SIGNER.with(|map| map.borrow_mut().remove(&id));
        },
    )
    .await;
    if cancel.is_some_and(KdfCancelToken::is_cancelled) || crate::glue::lock_released() {
        return Err(SignerError::Cancelled);
    }
    guard.ok_or(SignerError::Cancelled)
}

pub(crate) async fn slh_keygen_async(
    root: &RootHandle,
    cancel: Option<&KdfCancelToken>,
) -> Result<RootPublicKey, SignerError> {
    let lock = heavy_worker_lock();
    let pk = {
        let _guard = signer_lock(&lock, cancel).await?;
        root.check()?;
        #[cfg(target_arch = "wasm32")]
        {
            wasm_impl::keygen_in_worker(root.clone(), cancel).await?
        }
        #[cfg(not(target_arch = "wasm32"))]
        {
            let (sk, pk) = e2ee_chat_signer::slh_keygen().map_err(SignerError::Worker)?;
            root.stage(sk)?;
            RootPublicKey::from_bytes(pk)
        }
    };
    slh_validate_root_async(root, pk, cancel).await?;
    Ok(pk)
}

pub(crate) async fn slh_validate_root_async(
    root: &RootHandle,
    expected: RootPublicKey,
    cancel: Option<&KdfCancelToken>,
) -> Result<(), SignerError> {
    let lock = heavy_worker_lock();
    let _guard = signer_lock(&lock, cancel).await?;
    #[cfg(target_arch = "wasm32")]
    let verified = wasm_impl::validate_in_worker(root, cancel).await?;
    #[cfg(not(target_arch = "wasm32"))]
    let verified = RootPublicKey::from_bytes(
        root.with_bytes(|sk| e2ee_chat_signer::slh_validate_root(sk))?
            .map_err(SignerError::Worker)?,
    );
    root.install_verified(expected, verified)
}

pub(crate) async fn slh_sign_cert_async(
    root: &RootHandle,
    cert_body_bytes: &[u8; CERT_BODY_LENGTH],
    cancel: Option<&KdfCancelToken>,
) -> Result<RootSignature, SignerError> {
    validate_cert_body_bytes_for_root(cert_body_bytes, &root.public_key()?).map_err(|e| {
        SignerError::InvalidRequest(format!("invalid delegation certificate body: {e}"))
    })?;
    let lock = heavy_worker_lock();
    let _guard = signer_lock(&lock, cancel).await?;
    #[cfg(not(target_arch = "wasm32"))]
    {
        root.with_bytes(|sk| e2ee_chat_signer::slh_sign_cert(sk, cert_body_bytes))?
            .map_err(SignerError::Worker)
    }
    #[cfg(target_arch = "wasm32")]
    {
        wasm_impl::sign_cert_in_worker(root, cert_body_bytes, cancel).await
    }
}

#[cfg(target_arch = "wasm32")]
mod wasm_impl {
    use super::*;

    use e2ee_chat_signer::wire::{Frame, exact_view, wipe_frame};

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

    thread_local! {
        // A transferred reply can already be queued on the main thread when a worker terminates.
        static SCRUB_LATE: Closure<dyn FnMut(MessageEvent)> =
            Closure::new(|event: MessageEvent| wipe_frame(&event.data()));
    }

    pub(super) fn parse_reply<T>(
        data: JsValue,
        expected_id: u32,
        ready: bool,
        parse_success: &impl Fn(&Array) -> Result<T, SignerError>,
    ) -> Option<Result<T, SignerError>> {
        let frame = match Frame::parse(data) {
            Ok(frame) => frame,
            Err(e) => return Some(Err(SignerError::Worker(e))),
        };
        if frame.id != expected_id {
            return None;
        }
        Some(match frame.slots.get(1).as_bool() {
            Some(true) if ready => parse_success(&frame.slots),
            Some(false) if frame.slots.length() == 3 => Err(SignerError::Worker(
                frame
                    .slots
                    .get(2)
                    .as_string()
                    .unwrap_or_else(|| "root signer operation failed".into()),
            )),
            _ => Err(SignerError::Worker("malformed signer reply".into())),
        })
    }

    struct WorkerCleanup<T> {
        worker: web_sys::Worker,
        active_id: u64,
        timer_handle: Cell<Option<i32>>,
        ready: Cell<bool>,
        posted: Cell<bool>,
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
                SCRUB_LATE.with(|scrub| {
                    self.worker
                        .set_onmessage(Some(scrub.as_ref().unchecked_ref()));
                    self.worker
                        .set_onmessageerror(Some(scrub.as_ref().unchecked_ref()));
                });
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
        build_request: impl FnOnce(u32) -> Result<(Array, Option<Array>), SignerError>,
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
            posted: Cell::new(false),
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
        let handle = web_sys::window()
            .ok_or(SignerError::Cancelled)?
            .set_timeout_with_callback_and_timeout_and_arguments_0(
                on_timeout.as_ref().unchecked_ref(),
                timeout_ms(),
            )
            .map_err(|e| SignerError::Worker(js_error(e)))?;
        cleanup.timer_handle.set(Some(handle));

        let on_message = {
            let c = cleanup.clone();
            Closure::<dyn FnMut(MessageEvent)>::new(move |event: MessageEvent| {
                let data = event.data();
                if c.is_terminated() {
                    wipe_frame(&data);
                    return;
                }
                if data.as_string().as_deref() == Some("ready") {
                    c.mark_ready();
                    return;
                }
                if let Some(result) = parse_reply(data, req_id, c.posted.get(), &parse_success) {
                    c.finish(result);
                }
            })
        };

        let on_message_error = {
            let c = cleanup.clone();
            Closure::<dyn FnMut(MessageEvent)>::new(move |event: MessageEvent| {
                wipe_frame(&event.data());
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

        let (msg, transfer) = build_request(req_id)?;
        cleanup.posted.set(true);
        let send_res = match &transfer {
            Some(list) => worker.post_message_with_transfer(&msg, list),
            None => worker.post_message(&msg),
        };
        if let Err(err) = send_res {
            wipe_frame(msg.as_ref());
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

    fn public_key(slot: JsValue) -> Result<RootPublicKey, SignerError> {
        let mut pk = [0; ROOT_PUBLIC_KEY_LENGTH];
        exact_view(slot, pk.len())
            .map_err(SignerError::Worker)?
            .copy_to(&mut pk);
        Ok(RootPublicKey::from_bytes(pk))
    }

    pub(super) async fn keygen_in_worker(
        root: RootHandle,
        cancel: Option<&KdfCancelToken>,
    ) -> Result<RootPublicKey, SignerError> {
        run_ephemeral(
            cancel,
            |id| {
                Ok((
                    Array::of2(&id.into(), &e2ee_chat_signer::OP_SLH_KEYGEN.into()),
                    None,
                ))
            },
            move |arr| {
                if arr.length() != 4 {
                    return Err(SignerError::Worker("malformed keygen reply".into()));
                }
                let pk = public_key(arr.get(3))?;
                let mut sk = Zeroizing::new([0; ROOT_SECRET_KEY_LENGTH]);
                exact_view(arr.get(2), sk.len())
                    .map_err(SignerError::Worker)?
                    .copy_to(sk.as_mut_slice());
                root.stage(SecretBytes::new(sk))?;
                Ok(pk)
            },
        )
        .await
    }

    pub(super) async fn validate_in_worker(
        root: &RootHandle,
        cancel: Option<&KdfCancelToken>,
    ) -> Result<RootPublicKey, SignerError> {
        run_ephemeral(
            cancel,
            |id| {
                let sk = root.with_bytes(|sk| Uint8Array::from(sk.as_slice()))?;
                Ok((
                    Array::of3(
                        &id.into(),
                        &e2ee_chat_signer::OP_SLH_VALIDATE_ROOT.into(),
                        &sk,
                    ),
                    Some(Array::of1(&sk.buffer())),
                ))
            },
            |arr| {
                if arr.length() != 3 {
                    return Err(SignerError::Worker(
                        "malformed root validation reply".into(),
                    ));
                }
                public_key(arr.get(2))
            },
        )
        .await
    }

    pub(super) async fn sign_cert_in_worker(
        root: &RootHandle,
        cert_body_bytes: &[u8; CERT_BODY_LENGTH],
        cancel: Option<&KdfCancelToken>,
    ) -> Result<RootSignature, SignerError> {
        run_ephemeral(
            cancel,
            |id| {
                let sk = root.with_bytes(|sk| Uint8Array::from(sk.as_slice()))?;
                let body = Uint8Array::from(cert_body_bytes.as_slice());
                Ok((
                    Array::of4(
                        &id.into(),
                        &e2ee_chat_signer::OP_SLH_SIGN_CERT.into(),
                        &sk,
                        &body,
                    ),
                    Some(Array::of2(&sk.buffer(), &body.buffer())),
                ))
            },
            |arr| {
                if arr.length() != 3 {
                    return Err(SignerError::Worker("malformed signing reply".into()));
                }
                let sig =
                    exact_view(arr.get(2), ROOT_SIGNATURE_LENGTH).map_err(SignerError::Worker)?;
                RootSignature::from_vec(sig.to_vec())
                    .map_err(|e| SignerError::Worker(e.to_string()))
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
        let root_sk = Rc::new(RootCell::default()).handle(0);
        let root_pk =
            futures::executor::block_on(slh_keygen_async(&root_sk, Some(&token))).expect("keygen");
        assert_eq!(root_sk.public_key().unwrap(), root_pk);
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
                pq_identity::DELEGATION_CERT_CONTEXT,
                body_bytes.as_slice(),
                sig.as_slice(),
            )
            .expect("root signature verifies");
        assert_eq!(active_signer_count(), 0);

        // Pre-cancelled token aborts immediately without running SLH-DSA.
        let cancelled = KdfCancelToken::new();
        cancelled.cancel();
        assert_eq!(
            futures::executor::block_on(slh_keygen_async(&root_sk, Some(&cancelled))).unwrap_err(),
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
        let other_sk = Rc::new(RootCell::default()).handle(0);
        futures::executor::block_on(slh_keygen_async(&other_sk, None)).unwrap();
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
    fn malformed_and_stray_replies_scrub_entire_backing_store() {
        use js_sys::DataView;
        let bytes = Uint8Array::new_with_length(128);
        let parse =
            |_: &Array| -> Result<(), SignerError> { panic!("malformed reply parsed as success") };
        bytes.fill(91, 0, 128);
        assert!(
            wasm_impl::parse_reply(bytes.buffer().into(), 1, true, &parse)
                .unwrap()
                .is_err()
        );
        assert!(bytes.to_vec().iter().all(|&n| n == 0));
        bytes.fill(92, 0, 128);
        let slot_zero = Array::of3(
            &DataView::new(&bytes.buffer(), 8, 10),
            &JsValue::TRUE,
            &0.into(),
        );
        assert!(
            wasm_impl::parse_reply(slot_zero.into(), 1, true, &parse)
                .unwrap()
                .is_err()
        );
        assert!(bytes.to_vec().iter().all(|&n| n == 0));
        bytes.fill(93, 0, 128);
        let late = Array::of3(&2.into(), &JsValue::TRUE, &bytes.subarray(1, 4));
        assert!(wasm_impl::parse_reply(late.into(), 1, true, &parse).is_none());
        assert!(bytes.to_vec().iter().all(|&n| n == 0));
    }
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
        let marker = root_sk.to_bytes()[0] ^ body_bytes[0];
        let handle = Rc::new(RootCell::default()).handle(0);
        handle.install_test_key(&root_sk);
        let sig = slh_sign_cert_async(&handle, &body_bytes, None)
            .await
            .expect("sign_cert worker roundtrip");
        assert_eq!(sig.as_slice().len(), ROOT_SIGNATURE_LENGTH);
        assert_eq!(sig.as_slice()[0], marker);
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
        let err = slh_sign_cert_async(&handle, &body_bytes, None)
            .await
            .unwrap_err();
        TEST_TIMEOUT_MS.with(|c| c.set(prev_timeout));
        assert_eq!(err, SignerError::Timeout);
        assert_eq!(active_signer_count(), 0);

        // Synchronous `cancel_active()` terminates an in-flight worker.
        let token = KdfCancelToken::new();
        let fut = slh_sign_cert_async(&handle, &body_bytes, Some(&token));
        let cancel_task = async {
            crate::util::sleep(15).await;
            cancel_active();
        };
        let (res, ()) = futures_util::future::join(fut, cancel_task).await;
        assert_eq!(res.unwrap_err(), SignerError::Cancelled);
        assert_eq!(active_signer_count(), 0);
    }
}
