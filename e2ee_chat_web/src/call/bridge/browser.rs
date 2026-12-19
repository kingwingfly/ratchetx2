//! Free-standing browser capability detection, audio context, ringtone, and device enumeration
//! helpers.

#[cfg(not(target_arch = "wasm32"))]
use super::types::TransformMode;
use super::types::{CallCapabilities, MediaDeviceInfo};
#[cfg(target_arch = "wasm32")]
use super::wire::{parse_capabilities_json, parse_devices_json};
#[cfg(target_arch = "wasm32")]
use super::{
    js_check_capabilities, js_enumerate_devices, js_is_pip_supported, js_play_ringtone,
    js_resume_audio_context, js_stop_all_ringtones, js_unlock_audio_context,
};
#[cfg(target_arch = "wasm32")]
use crate::util::js_error;
#[cfg(target_arch = "wasm32")]
use wasm_bindgen_futures::JsFuture;

/// Detect whether this browser supports fail-closed E2EE WebRTC calling.
pub fn check_capabilities() -> CallCapabilities {
    #[cfg(target_arch = "wasm32")]
    {
        parse_capabilities_json(&js_check_capabilities())
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        CallCapabilities {
            supported: false,
            transform_mode: TransformMode::Unsupported,
            screen_share_supported: false,
            can_set_audio_output: false,
            reason: Some("WebRTC is only available in a browser environment.".to_string()),
        }
    }
}

/// Detect whether this browser supports Picture-in-Picture (`document.pictureInPictureEnabled`
/// or Safari `HTMLVideoElement.prototype.webkitSetPresentationMode`).
pub fn is_pip_supported() -> bool {
    #[cfg(target_arch = "wasm32")]
    {
        js_is_pip_supported()
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        false
    }
}

/// Synchronously unlock/resume the shared Web Audio context inside a user gesture (for iOS Safari
/// ringtones, speaking levels, and voice recording waveform analysers).
pub fn unlock_audio_context() {
    #[cfg(target_arch = "wasm32")]
    js_unlock_audio_context();
}

/// Best-effort resume of an existing shared Web Audio context (e.g. after returning to foreground
/// from iOS Safari `'interrupted'` or `'suspended'` state).
pub fn resume_audio_context() {
    #[cfg(target_arch = "wasm32")]
    js_resume_audio_context();
}

/// Enumerate available microphones, cameras, and audio output devices.
pub async fn enumerate_devices() -> Result<Vec<MediaDeviceInfo>, String> {
    #[cfg(target_arch = "wasm32")]
    {
        let raw = JsFuture::from(js_enumerate_devices())
            .await
            .map_err(js_error)?
            .as_string()
            .ok_or_else(|| "enumerateDevices returned non-string JSON".to_string())?;
        parse_devices_json(&raw)
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        Ok(Vec::new())
    }
}

/// Start playing the synthesized incoming-call chime (usable before a [`super::CallBridge`] is
/// created).
pub fn play_incoming_ringtone() {
    #[cfg(target_arch = "wasm32")]
    {
        let _ = js_play_ringtone(true);
    }
}

/// Start playing the synthesized outgoing ringback tone.
pub fn play_outgoing_ringback() {
    #[cfg(target_arch = "wasm32")]
    {
        let _ = js_play_ringtone(false);
    }
}

/// Synchronously stop any active incoming ringtone or outgoing ringback tone.
pub fn stop_all_ringtones() {
    #[cfg(target_arch = "wasm32")]
    js_stop_all_ringtones();
}
