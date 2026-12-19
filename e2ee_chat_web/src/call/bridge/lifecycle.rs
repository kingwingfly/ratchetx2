//! Construction, reentrancy-safe controller access, hangup flush, and disposal lifecycle for
//! [`super::CallBridge`].

use super::CallBridge;
use super::types::CallBridgeCallbacks;
#[cfg(target_arch = "wasm32")]
use super::{CALL_CRYPTO_WORKER_KEY, JsCallController, callbacks};
#[cfg(target_arch = "wasm32")]
use crate::{util::js_error, workers::resolve_worker_script};
#[cfg(target_arch = "wasm32")]
use std::cell::{Cell, RefCell};
#[cfg(target_arch = "wasm32")]
use std::rc::Rc;
#[cfg(target_arch = "wasm32")]
use wasm_bindgen_futures::{JsFuture, spawn_local};

#[cfg(target_arch = "wasm32")]
pub(super) struct ActiveBridge {
    pub(super) controller: Rc<JsCallController>,
    pub(super) closures: callbacks::ClosureBag,
}

impl CallBridge {
    /// Create a new fail-closed WebRTC call controller backed by `call-crypto-worker.js`.
    pub fn new(
        ice_servers_json: &str,
        relay_only: bool,
        callbacks: CallBridgeCallbacks,
    ) -> Result<Self, String> {
        #[cfg(target_arch = "wasm32")]
        {
            let worker_url = resolve_worker_script(CALL_CRYPTO_WORKER_KEY)?;
            let (cb_obj, closures) = callbacks::build_callbacks(callbacks)?;
            let controller =
                JsCallController::new(&worker_url, ice_servers_json, relay_only, cb_obj.as_ref())
                    .map_err(js_error)?;

            Ok(Self {
                disposed: Cell::new(false),
                inner: RefCell::new(Some(ActiveBridge {
                    controller: Rc::new(controller),
                    closures,
                })),
            })
        }
        #[cfg(not(target_arch = "wasm32"))]
        {
            #[cfg(test)]
            if let Some(mock) = super::mock::take_next_test_mock() {
                let _ = (ice_servers_json, relay_only, callbacks);
                return Ok(Self {
                    test_mock: Some(mock),
                });
            }
            let _ = (ice_servers_json, relay_only, callbacks);
            Err("WebRTC call bridge is only available on wasm32.".to_string())
        }
    }

    #[cfg(target_arch = "wasm32")]
    pub(super) fn with_controller<T>(
        &self,
        f: impl FnOnce(&JsCallController) -> T,
    ) -> Result<T, String> {
        if self.disposed.get() {
            return Err("call bridge is disposed".to_string());
        }
        // P2.14: Clone `Rc<JsCallController>` and release the `RefCell` borrow BEFORE invoking
        // JavaScript so any synchronous callback that calls `dispose()` cannot panic.
        let controller = {
            let guard = self.inner.borrow();
            let active = guard
                .as_ref()
                .ok_or_else(|| "call bridge is disposed".to_string())?;
            Rc::clone(&active.controller)
        };
        Ok(f(&controller))
    }

    /// Synchronously stop local/remote media tracks, analysers, this bridge's ringtone, callbacks,
    /// and media encryption worker keys while keeping the `RTCDataChannel` and `RTCPeerConnection`
    /// open briefly so a queued `CallHangup` control frame can flush before [`Self::dispose`].
    pub fn stop_media_and_keys(&self) {
        #[cfg(target_arch = "wasm32")]
        {
            let _ = self.with_controller(JsCallController::stop_media_and_keys);
        }
    }

    /// Wait up to `timeout_ms` for the remote peer to close the control `RTCDataChannel` after
    /// receiving a queued `CallHangup` frame. Returns `true` if the peer closed cleanly, or
    /// `false` on timeout/disposal (signaling the caller to send a `mailbox.v3` hangup backup).
    pub async fn wait_control_flush(&self, timeout_ms: u32) -> bool {
        #[cfg(target_arch = "wasm32")]
        {
            let Ok(promise) = self.with_controller(|c| c.wait_control_flush(timeout_ms)) else {
                return false;
            };
            JsFuture::from(promise)
                .await
                .ok()
                .and_then(|v| v.as_bool())
                .unwrap_or(false)
        }
        #[cfg(not(target_arch = "wasm32"))]
        {
            let _ = timeout_ms;
            false
        }
    }

    /// Synchronously tear down all browser call resources (safe to invoke from `pagehide`, vault
    /// lock, hangup, or inside a bridge callback). Idempotent.
    pub fn dispose(&self) {
        #[cfg(target_arch = "wasm32")]
        {
            if self.disposed.replace(true) {
                return;
            }
            if let Some(active) = self.inner.borrow_mut().take() {
                let _ = active.controller.dispose();
                // Defer dropping JS-bound Rust closures until the next microtask so calling
                // `dispose()` from inside a bridge callback never triggers a recursive borrow.
                let closures = active.closures;
                spawn_local(async move {
                    drop(closures);
                });
            }
        }
        #[cfg(not(target_arch = "wasm32"))]
        {
            #[cfg(test)]
            if let Some(ref mock) = self.test_mock {
                mock.disposed.set(true);
            }
        }
    }
}

impl Drop for CallBridge {
    fn drop(&mut self) {
        self.dispose();
    }
}
