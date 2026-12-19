//! Local capture, microphone/camera/screen toggles, device switching, and camera inspection on
//! [`super::CallBridge`].

use super::CallBridge;
#[cfg(target_arch = "wasm32")]
use super::JsCallController;
use super::browser::enumerate_devices;
use super::types::{CameraInfo, MediaDeviceInfo, ScreenShareStartResult};
#[cfg(target_arch = "wasm32")]
use super::wire::parse_camera_info_json;
#[cfg(target_arch = "wasm32")]
use crate::util::js_error;
#[cfg(target_arch = "wasm32")]
use js_sys::Reflect;
#[cfg(target_arch = "wasm32")]
use wasm_bindgen::JsValue;
#[cfg(target_arch = "wasm32")]
use wasm_bindgen_futures::JsFuture;

impl CallBridge {
    /// Capture local microphone and/or camera tracks (using `ideal` constraints for preferred
    /// devices), add them to `RTCPeerConnection`, attach outbound E2EE transforms, and best-effort
    /// apply `audio_output_device_id` when supported.
    pub async fn start_local_media(
        &self,
        audio: bool,
        video: bool,
        audio_device_id: Option<&str>,
        video_device_id: Option<&str>,
        audio_output_device_id: Option<&str>,
    ) -> Result<(), String> {
        #[cfg(target_arch = "wasm32")]
        {
            let promise = self.with_controller(|c| {
                c.start_local_media(
                    audio,
                    video,
                    audio_device_id,
                    video_device_id,
                    audio_output_device_id,
                )
            })?;
            JsFuture::from(promise).await.map_err(js_error)?;
            Ok(())
        }
        #[cfg(not(target_arch = "wasm32"))]
        {
            #[cfg(test)]
            if let Some(ref mock) = self.test_mock {
                mock.start_local_media_calls.borrow_mut().push((
                    audio,
                    video,
                    audio_device_id.map(str::to_string),
                    video_device_id.map(str::to_string),
                    audio_output_device_id.map(str::to_string),
                ));
                return mock.start_local_media_result.borrow().clone();
            }
            let _ = (
                audio,
                video,
                audio_device_id,
                video_device_id,
                audio_output_device_id,
            );
            Err("WebRTC call bridge is only available on wasm32.".to_string())
        }
    }

    /// Mute or unmute the local microphone track without renegotiation.
    pub fn set_audio_muted(&self, muted: bool) -> Result<(), String> {
        #[cfg(target_arch = "wasm32")]
        {
            self.with_controller(|c| c.set_audio_muted(muted))?
                .map_err(js_error)
        }
        #[cfg(not(target_arch = "wasm32"))]
        {
            #[cfg(test)]
            if let Some(ref mock) = self.test_mock {
                mock.set_audio_muted_calls.borrow_mut().push(muted);
                return Ok(());
            }
            let _ = muted;
            Err("WebRTC call bridge is only available on wasm32.".to_string())
        }
    }

    /// Enable or disable local camera video.
    ///
    /// Returns `Ok(true)` if a brand-new video sender was added (caller should run SDP
    /// renegotiation via [`CallBridge::create_offer`]), or `Ok(false)` when toggling/replacing on
    /// an existing video sender.
    pub async fn set_video_enabled(&self, enabled: bool) -> Result<bool, String> {
        #[cfg(target_arch = "wasm32")]
        {
            let promise = self.with_controller(|c| c.set_video_enabled(enabled))?;
            let value = JsFuture::from(promise).await.map_err(js_error)?;
            value
                .as_bool()
                .ok_or_else(|| "setVideoEnabled returned non-boolean result".to_string())
        }
        #[cfg(not(target_arch = "wasm32"))]
        {
            #[cfg(test)]
            if let Some(ref mock) = self.test_mock {
                mock.set_video_enabled_calls.borrow_mut().push(enabled);
                return mock.set_video_enabled_result.borrow().clone();
            }
            let _ = enabled;
            Err("WebRTC call bridge is only available on wasm32.".to_string())
        }
    }

    /// Start screen sharing via `getDisplayMedia` on dedicated Slot 1 (`STREAM_SCREEN = 3`)
    /// without disturbing camera Slot 0 (`STREAM_VIDEO = 2`), optionally mixing captured
    /// tab/system audio with local microphone audio.
    pub async fn start_screen_share(&self) -> Result<ScreenShareStartResult, String> {
        #[cfg(target_arch = "wasm32")]
        {
            let promise = self.with_controller(JsCallController::start_screen_share)?;
            let value = JsFuture::from(promise).await.map_err(js_error)?;
            let needs_reneg = Reflect::get(&value, &JsValue::from_str("needsReneg"))
                .map_err(js_error)?
                .as_bool()
                .ok_or_else(|| {
                    "startScreenShare result missing boolean 'needsReneg'".to_string()
                })?;
            let has_audio = Reflect::get(&value, &JsValue::from_str("hasAudio"))
                .map_err(js_error)?
                .as_bool()
                .ok_or_else(|| "startScreenShare result missing boolean 'hasAudio'".to_string())?;
            Ok(ScreenShareStartResult {
                needs_reneg,
                has_audio,
            })
        }
        #[cfg(not(target_arch = "wasm32"))]
        {
            #[cfg(test)]
            if let Some(ref mock) = self.test_mock {
                return mock.start_screen_share_result.borrow().clone();
            }
            Err("WebRTC call bridge is only available on wasm32.".to_string())
        }
    }

    /// Stop an active screen share on Slot 1, tear down any screen-audio mixer, and set Slot 1
    /// back to `recvonly` while leaving camera Slot 0 completely untouched.
    pub async fn stop_screen_share(&self) -> Result<(), String> {
        #[cfg(target_arch = "wasm32")]
        {
            let promise = self.with_controller(JsCallController::stop_screen_share)?;
            JsFuture::from(promise).await.map_err(js_error)?;
            Ok(())
        }
        #[cfg(not(target_arch = "wasm32"))]
        {
            #[cfg(test)]
            if let Some(ref mock) = self.test_mock {
                mock.stop_screen_share_calls
                    .set(mock.stop_screen_share_calls.get() + 1);
                return mock.stop_screen_share_result.borrow().clone();
            }
            Err("WebRTC call bridge is only available on wasm32.".to_string())
        }
    }

    /// Enumerate available audio/video input and output devices.
    pub async fn enumerate_devices(&self) -> Result<Vec<MediaDeviceInfo>, String> {
        enumerate_devices().await
    }

    /// Switch the active microphone to `device_id` using `replaceTrack` (transform stays intact).
    pub async fn switch_audio_device(&self, device_id: &str) -> Result<(), String> {
        #[cfg(target_arch = "wasm32")]
        {
            let promise = self.with_controller(|c| c.switch_audio_device(device_id))?;
            JsFuture::from(promise).await.map_err(js_error)?;
            Ok(())
        }
        #[cfg(not(target_arch = "wasm32"))]
        {
            #[cfg(test)]
            if let Some(ref mock) = self.test_mock {
                let _ = device_id;
                return mock.switch_audio_device_result.borrow().clone();
            }
            let _ = device_id;
            Err("WebRTC call bridge is only available on wasm32.".to_string())
        }
    }

    /// Switch the active camera to `device_id` using `replaceTrack` (transform stays intact).
    pub async fn switch_video_device(&self, device_id: &str) -> Result<(), String> {
        #[cfg(target_arch = "wasm32")]
        {
            let promise = self.with_controller(|c| c.switch_video_device(device_id))?;
            JsFuture::from(promise).await.map_err(js_error)?;
            Ok(())
        }
        #[cfg(not(target_arch = "wasm32"))]
        {
            #[cfg(test)]
            if let Some(ref mock) = self.test_mock {
                let _ = device_id;
                return mock.switch_video_device_result.borrow().clone();
            }
            let _ = device_id;
            Err("WebRTC call bridge is only available on wasm32.".to_string())
        }
    }

    /// Flip between front (`"user"`) and rear (`"environment"`) cameras (releasing active camera
    /// hardware first for iOS/Android single-camera locks, falling back to alternate desktop
    /// cameras, and restoring the previous camera on failure).
    pub async fn flip_camera(&self) -> Result<CameraInfo, String> {
        #[cfg(target_arch = "wasm32")]
        {
            let promise = self.with_controller(JsCallController::flip_camera)?;
            let raw = JsFuture::from(promise)
                .await
                .map_err(js_error)?
                .as_string()
                .ok_or_else(|| "flipCamera returned non-string camera metadata".to_string())?;
            parse_camera_info_json(&raw)
        }
        #[cfg(not(target_arch = "wasm32"))]
        {
            #[cfg(test)]
            if let Some(ref mock) = self.test_mock {
                return mock.flip_camera_result.borrow().clone();
            }
            Err("WebRTC call bridge is only available on wasm32.".to_string())
        }
    }

    /// Inspect the currently active local camera's detected `facing_mode`, `device_id`, and
    /// `mirrored` preference.
    pub fn camera_info(&self) -> CameraInfo {
        #[cfg(target_arch = "wasm32")]
        {
            self.with_controller(JsCallController::get_camera_info)
                .ok()
                .and_then(|raw| parse_camera_info_json(&raw).ok())
                .unwrap_or_default()
        }
        #[cfg(not(target_arch = "wasm32"))]
        {
            CameraInfo::default()
        }
    }

    /// Inspect the currently active microphone's reported `deviceId`, if known.
    pub fn selected_audio_device_id(&self) -> Option<String> {
        #[cfg(target_arch = "wasm32")]
        {
            self.with_controller(JsCallController::get_selected_audio_device_id)
                .ok()
                .filter(|s| !s.is_empty())
        }
        #[cfg(not(target_arch = "wasm32"))]
        {
            None
        }
    }

    /// Inspect the currently confirmed audio output (speaker) `deviceId`: `None` when no output
    /// route has been confirmed (or routing failed), `Some("")` when System default is confirmed,
    /// or `Some(id)` when a specific output device is confirmed (`Round 8h DR #5`).
    pub fn selected_audio_output_device_id(&self) -> Option<String> {
        #[cfg(target_arch = "wasm32")]
        {
            self.with_controller(JsCallController::get_confirmed_audio_output_device_id)
                .ok()
                .flatten()
        }
        #[cfg(not(target_arch = "wasm32"))]
        {
            #[cfg(test)]
            if let Some(ref mock) = self.test_mock {
                return mock.confirmed_audio_output_device_id.borrow().clone();
            }
            None
        }
    }

    /// Synchronously unlock the shared `AudioContext`, re-acquire Screen Wake Lock, and re-trigger
    /// `.play()` on attached local/remote media elements (called from a user tap when Safari/iOS
    /// blocked audio autoplay).
    pub fn resume_media(&self) {
        #[cfg(target_arch = "wasm32")]
        {
            let _ = self.with_controller(JsCallController::resume_media);
        }
        #[cfg(all(test, not(target_arch = "wasm32")))]
        if let Some(ref mock) = self.test_mock {
            mock.resume_media_calls
                .set(mock.resume_media_calls.get() + 1);
        }
    }
}
