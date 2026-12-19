//! Media encryption key installation, deferred send-epoch activation, and key clearing on
//! [`super::CallBridge`].

use super::CallBridge;
#[cfg(target_arch = "wasm32")]
use super::JsCallController;
#[cfg(target_arch = "wasm32")]
use crate::util::js_error;
#[cfg(target_arch = "wasm32")]
use wasm_bindgen_futures::JsFuture;

impl CallBridge {
    /// Install directional AES-256-GCM media keys for `epoch` into `call-crypto-worker.js`,
    /// immediately activating outbound encryption under `epoch`.
    pub async fn install_keys(
        &self,
        epoch: u32,
        send_key: &[u8; 32],
        send_iv: &[u8; 12],
        recv_key: &[u8; 32],
        recv_iv: &[u8; 12],
    ) -> Result<(), String> {
        self.install_keys_with_options(epoch, send_key, send_iv, recv_key, recv_iv, false)
            .await
    }

    /// Install directional AES-256-GCM media keys for `epoch` into `call-crypto-worker.js`,
    /// waiting for the worker's non-extractable `CryptoKey` installation confirmation.
    ///
    /// When `defer_send_activation` is `true`, inbound decryption for `epoch` activates
    /// immediately while outbound encryption stays on the previous epoch until the first
    /// authenticated inbound frame of `epoch` arrives or [`Self::activate_send_epoch`] runs.
    pub async fn install_keys_with_options(
        &self,
        epoch: u32,
        send_key: &[u8; 32],
        send_iv: &[u8; 12],
        recv_key: &[u8; 32],
        recv_iv: &[u8; 12],
        defer_send_activation: bool,
    ) -> Result<(), String> {
        #[cfg(target_arch = "wasm32")]
        {
            let promise = self.with_controller(|c| {
                c.install_keys(
                    epoch,
                    send_key,
                    send_iv,
                    recv_key,
                    recv_iv,
                    defer_send_activation,
                )
            })?;
            JsFuture::from(promise).await.map_err(js_error)?;
            Ok(())
        }
        #[cfg(not(target_arch = "wasm32"))]
        {
            #[cfg(test)]
            if let Some(ref mock) = self.test_mock {
                mock.installed_keys
                    .borrow_mut()
                    .push((epoch, defer_send_activation));
                let gate = mock.install_keys_gate.borrow_mut().take();
                if let Some(rx) = gate {
                    return rx
                        .await
                        .unwrap_or_else(|_| Err("mock install_keys gate dropped".to_string()));
                }
                if mock.install_keys_ok.get() {
                    return Ok(());
                }
                return Err("mock worker key install failed".to_string());
            }
            let _ = (
                epoch,
                send_key,
                send_iv,
                recv_key,
                recv_iv,
                defer_send_activation,
            );
            Err("WebRTC call bridge is only available on wasm32.".to_string())
        }
    }

    /// Promote a staged deferred send epoch in `call-crypto-worker.js` to active outbound
    /// encryption (e.g. fallback timer when the peer is muted during a rekey).
    pub fn activate_send_epoch(&self, epoch: u32) {
        #[cfg(target_arch = "wasm32")]
        {
            let _ = self.with_controller(|c| c.activate_send_epoch(epoch));
        }
        #[cfg(not(target_arch = "wasm32"))]
        {
            #[cfg(test)]
            if let Some(ref mock) = self.test_mock {
                mock.activated_send_epochs.borrow_mut().push(epoch);
                return;
            }
            let _ = epoch;
        }
    }

    /// Immediately wipe all media encryption/decryption keys in the worker.
    pub fn clear_keys(&self) {
        #[cfg(target_arch = "wasm32")]
        {
            let _ = self.with_controller(JsCallController::clear_keys);
        }
    }
}
