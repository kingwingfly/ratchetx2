//! Combined E2EE worker and WebRTC transport telemetry on [`super::CallBridge`].

use super::CallBridge;
#[cfg(target_arch = "wasm32")]
use super::JsCallController;
use super::types::CallStats;
#[cfg(target_arch = "wasm32")]
use super::wire::parse_stats_json;
#[cfg(target_arch = "wasm32")]
use crate::util::js_error;
#[cfg(target_arch = "wasm32")]
use wasm_bindgen_futures::JsFuture;

impl CallBridge {
    /// Query combined E2EE frame transform counters and WebRTC `RTCPeerConnection.getStats()`.
    pub async fn get_stats(&self) -> Result<CallStats, String> {
        #[cfg(target_arch = "wasm32")]
        {
            let promise = self.with_controller(JsCallController::get_stats)?;
            let raw = JsFuture::from(promise)
                .await
                .map_err(js_error)?
                .as_string()
                .ok_or_else(|| "getStats returned non-string JSON".to_string())?;
            parse_stats_json(&raw)
        }
        #[cfg(not(target_arch = "wasm32"))]
        {
            Err("WebRTC call bridge is only available on wasm32.".to_string())
        }
    }
}
