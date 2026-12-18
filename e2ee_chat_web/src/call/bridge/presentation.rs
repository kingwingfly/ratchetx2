//! Picture-in-Picture, MediaSession, DOM media element attachment, speaker routing, foreground
//! recovery, and bridge-owned ringtones on [`super::CallBridge`].

use super::CallBridge;
#[cfg(target_arch = "wasm32")]
use super::JsCallController;
use super::browser::{play_incoming_ringtone, play_outgoing_ringback};
#[cfg(target_arch = "wasm32")]
use crate::util::js_error;
#[cfg(target_arch = "wasm32")]
use wasm_bindgen_futures::JsFuture;

impl CallBridge {
    /// Toggle browser Picture-in-Picture on `<video id=video_el_id>` through this call controller
    /// so manual toggles coordinate cleanly with Auto-PiP and `pip_active` notifications.
    pub async fn toggle_picture_in_picture(&self, video_el_id: &str) -> Result<bool, String> {
        #[cfg(target_arch = "wasm32")]
        {
            let promise = self.with_controller(|c| c.toggle_picture_in_picture(video_el_id))?;
            let value = JsFuture::from(promise).await.map_err(js_error)?;
            value
                .as_bool()
                .ok_or_else(|| "togglePictureInPicture returned non-boolean result".to_string())
        }
        #[cfg(not(target_arch = "wasm32"))]
        {
            #[cfg(test)]
            if let Some(ref mock) = self.test_mock {
                mock.toggle_pip_calls
                    .borrow_mut()
                    .push(video_el_id.to_string());
                return mock.toggle_pip_result.borrow().clone();
            }
            let _ = video_el_id;
            Err("Picture-in-Picture is only available in a browser environment.".to_string())
        }
    }

    /// Exit any active browser Picture-in-Picture session whose `<video>` element is detached
    /// or about to unmount (e.g. minimizing `#call-remote-video` or expanding `#call-mini-video`).
    pub fn exit_pip_if_detached(&self, unmounting_el_id: Option<&str>) {
        #[cfg(target_arch = "wasm32")]
        {
            let _ = self.with_controller(|c| c.exit_pip_if_detached(unmounting_el_id));
        }
        #[cfg(not(target_arch = "wasm32"))]
        {
            #[cfg(test)]
            if let Some(ref mock) = self.test_mock {
                mock.exit_pip_if_detached_calls
                    .borrow_mut()
                    .push(unmounting_el_id.map(str::to_string));
                return;
            }
            let _ = unmounting_el_id;
        }
    }

    /// Re-synchronize `navigator.mediaSession` microphone/camera active states with authoritative
    /// Rust call state (e.g. after rollback or failed mid-call camera toggle).
    pub fn sync_media_session_state(&self, audio_muted: bool, video_enabled: bool) {
        #[cfg(target_arch = "wasm32")]
        {
            let _ =
                self.with_controller(|c| c.sync_media_session_state(audio_muted, video_enabled));
        }
        #[cfg(not(target_arch = "wasm32"))]
        {
            #[cfg(test)]
            if let Some(ref mock) = self.test_mock {
                mock.media_session_sync_calls
                    .borrow_mut()
                    .push((audio_muted, video_enabled));
                return;
            }
            let _ = (audio_muted, video_enabled);
        }
    }

    /// Recover browser media resources after returning to the foreground (`visibilitychange`):
    /// resumes suspended/interrupted `AudioContext`, re-acquires Screen Wake Lock, replays paused
    /// Safari `<video>`/`<audio>`, and returns `true` if ICE needs restart.
    pub fn on_foreground_return(&self) -> bool {
        #[cfg(target_arch = "wasm32")]
        {
            self.with_controller(JsCallController::on_foreground_return)
                .unwrap_or(false)
        }
        #[cfg(not(target_arch = "wasm32"))]
        {
            false
        }
    }

    /// Bind all simultaneous call media streams (remote camera, remote screen, local camera,
    /// local screen, and remote audio) to DOM elements by `id`. `None` or `Some("")` detaches that
    /// stream without resetting unrelated elements.
    pub fn attach_media_streams(
        &self,
        remote_camera_el: Option<&str>,
        remote_screen_el: Option<&str>,
        local_camera_el: Option<&str>,
        local_screen_el: Option<&str>,
        remote_audio_el: Option<&str>,
    ) -> Result<(), String> {
        #[cfg(target_arch = "wasm32")]
        {
            self.with_controller(|c| {
                c.attach_media_streams(
                    remote_camera_el,
                    remote_screen_el,
                    local_camera_el,
                    local_screen_el,
                    remote_audio_el,
                )
            })?
            .map_err(js_error)
        }
        #[cfg(not(target_arch = "wasm32"))]
        {
            #[cfg(test)]
            if let Some(ref mock) = self.test_mock {
                let norm = |v: Option<&str>| v.filter(|s| !s.is_empty()).map(str::to_string);
                mock.attached_media_streams.borrow_mut().push((
                    norm(remote_camera_el),
                    norm(remote_screen_el),
                    norm(local_camera_el),
                    norm(local_screen_el),
                    norm(remote_audio_el),
                ));
                return Ok(());
            }
            let _ = (
                remote_camera_el,
                remote_screen_el,
                local_camera_el,
                local_screen_el,
                remote_audio_el,
            );
            Err("WebRTC call bridge is only available on wasm32.".to_string())
        }
    }

    /// Bind the active local video (camera or screen share) stream to `<video id=element_id>`.
    pub fn attach_local_video(&self, element_id: &str) -> Result<(), String> {
        #[cfg(target_arch = "wasm32")]
        {
            self.with_controller(|c| c.attach_local_video(element_id))?
                .map_err(js_error)
        }
        #[cfg(not(target_arch = "wasm32"))]
        {
            let _ = element_id;
            Err("WebRTC call bridge is only available on wasm32.".to_string())
        }
    }

    /// Bind the remote `MediaStream` to `<video>` and/or `<audio>` elements by DOM `id`.
    pub fn attach_remote_media(
        &self,
        video_element_id: Option<&str>,
        audio_element_id: Option<&str>,
    ) -> Result<(), String> {
        #[cfg(target_arch = "wasm32")]
        {
            self.with_controller(|c| c.attach_remote_media(video_element_id, audio_element_id))?
                .map_err(js_error)
        }
        #[cfg(not(target_arch = "wasm32"))]
        {
            let _ = (video_element_id, audio_element_id);
            Err("WebRTC call bridge is only available on wasm32.".to_string())
        }
    }

    /// Route remote call audio output to `device_id` on browsers supporting `HTMLMediaElement.setSinkId`.
    pub async fn set_audio_output_device(&self, device_id: &str) -> Result<(), String> {
        #[cfg(target_arch = "wasm32")]
        {
            let promise = self.with_controller(|c| c.set_audio_output_device(device_id))?;
            JsFuture::from(promise).await.map_err(js_error)?;
            Ok(())
        }
        #[cfg(not(target_arch = "wasm32"))]
        {
            #[cfg(test)]
            if let Some(ref mock) = self.test_mock {
                let res = mock.set_audio_output_device_result.borrow().clone();
                if res.is_ok() {
                    *mock.confirmed_audio_output_device_id.borrow_mut() =
                        (!device_id.is_empty()).then(|| device_id.to_string());
                }
                return res;
            }
            let _ = device_id;
            Err("WebRTC call bridge is only available on wasm32.".to_string())
        }
    }

    /// Play the synthesized incoming ringtone (`incoming == true`) or outgoing ringback tone,
    /// bound to this bridge's ringtone ownership token so delayed disposal of an older bridge
    /// never silences a newer call's ringtone (`P3-1`).
    pub fn play_ringtone(&self, incoming: bool) {
        #[cfg(target_arch = "wasm32")]
        {
            if self
                .with_controller(|c| c.play_ringtone(incoming))
                .and_then(|res| res.map_err(js_error))
                .is_err()
            {
                if incoming {
                    play_incoming_ringtone();
                } else {
                    play_outgoing_ringback();
                }
            }
        }
        #[cfg(not(target_arch = "wasm32"))]
        {
            if incoming {
                play_incoming_ringtone();
            } else {
                play_outgoing_ringback();
            }
        }
    }

    /// Stop the ringtone owned by this bridge (without silencing an unrelated replacement call's
    /// ringtone).
    pub fn stop_ringtone(&self) {
        #[cfg(target_arch = "wasm32")]
        {
            let _ = self.with_controller(JsCallController::stop_ringtone);
        }
    }
}
