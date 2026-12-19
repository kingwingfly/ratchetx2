//! Wasm closure bag construction and JS callback object binding for [`super::CallBridge`].

use super::types::{
    CallBridgeCallbacks, ConnectionState, IceConnectionState, RemoteMediaState, SpeakingLevels,
};
use super::wire::parse_ice_candidate_json;
use crate::util::js_error;
use js_sys::{Function, Object, Reflect, Uint8Array};
use wasm_bindgen::{JsCast, JsValue, closure::Closure};

pub(super) struct ClosureBag {
    _on_ice_candidate: Closure<dyn FnMut(String)>,
    _on_connection_state: Closure<dyn FnMut(String)>,
    _on_ice_connection_state: Closure<dyn FnMut(String)>,
    _on_remote_track: Closure<dyn FnMut(bool, bool, bool)>,
    _on_control_open: Closure<dyn FnMut()>,
    _on_control_close: Closure<dyn FnMut()>,
    _on_control_message: Closure<dyn FnMut(Uint8Array)>,
    _on_screen_share_ended: Closure<dyn FnMut()>,
    _on_screen_audio_ended: Closure<dyn FnMut()>,
    _on_local_audio_ended: Closure<dyn FnMut()>,
    _on_local_video_ended: Closure<dyn FnMut()>,
    _on_autoplay_blocked: Closure<dyn FnMut(bool)>,
    _on_speaking_levels: Closure<dyn FnMut(f32, f32, bool, bool)>,
    _on_media_session_action: Closure<dyn FnMut(String)>,
    _on_pip_state_changed: Closure<dyn FnMut(bool)>,
    _on_audio_output_confirmed: Closure<dyn FnMut(String)>,
    _on_audio_output_error: Closure<dyn FnMut(String)>,
    _on_error: Closure<dyn FnMut(String)>,
}

pub(super) fn build_callbacks(
    callbacks: CallBridgeCallbacks,
) -> Result<(Object, ClosureBag), String> {
    let on_ice_candidate = {
        let cb = callbacks.on_ice_candidate;
        Closure::<dyn FnMut(String)>::new(move |json: String| {
            // P3.7: Never turn malformed candidate JSON into a false EOC (`None`).
            if let Ok(parsed) = parse_ice_candidate_json(&json) {
                cb(parsed);
            }
        })
    };
    let on_connection_state = {
        let cb = callbacks.on_connection_state;
        Closure::<dyn FnMut(String)>::new(move |state: String| {
            cb(ConnectionState::from_wire(&state));
        })
    };
    let on_ice_connection_state = {
        let cb = callbacks.on_ice_connection_state;
        Closure::<dyn FnMut(String)>::new(move |state: String| {
            cb(IceConnectionState::from_wire(&state));
        })
    };
    let on_remote_track = {
        let cb = callbacks.on_remote_track;
        Closure::<dyn FnMut(bool, bool, bool)>::new(
            move |has_audio: bool, has_video: bool, has_screen: bool| {
                cb(RemoteMediaState {
                    has_audio,
                    has_video,
                    has_screen,
                });
            },
        )
    };
    let on_control_open = {
        let cb = callbacks.on_control_open;
        Closure::<dyn FnMut()>::new(move || cb())
    };
    let on_control_close = {
        let cb = callbacks.on_control_close;
        Closure::<dyn FnMut()>::new(move || cb())
    };
    let on_control_message = {
        let cb = callbacks.on_control_message;
        Closure::<dyn FnMut(Uint8Array)>::new(move |bytes: Uint8Array| {
            cb(bytes.to_vec());
        })
    };
    let on_screen_share_ended = {
        let cb = callbacks.on_screen_share_ended;
        Closure::<dyn FnMut()>::new(move || cb())
    };
    let on_screen_audio_ended = {
        let cb = callbacks.on_screen_audio_ended;
        Closure::<dyn FnMut()>::new(move || cb())
    };
    let on_local_audio_ended = {
        let cb = callbacks.on_local_audio_ended;
        Closure::<dyn FnMut()>::new(move || cb())
    };
    let on_local_video_ended = {
        let cb = callbacks.on_local_video_ended;
        Closure::<dyn FnMut()>::new(move || cb())
    };
    let on_autoplay_blocked = {
        let cb = callbacks.on_autoplay_blocked;
        Closure::<dyn FnMut(bool)>::new(move |blocked: bool| cb(blocked))
    };
    let on_speaking_levels = {
        let cb = callbacks.on_speaking_levels;
        Closure::<dyn FnMut(f32, f32, bool, bool)>::new(
            move |local_level: f32,
                  remote_level: f32,
                  local_speaking: bool,
                  remote_speaking: bool| {
                cb(SpeakingLevels {
                    local_level,
                    remote_level,
                    local_speaking,
                    remote_speaking,
                });
            },
        )
    };
    let on_media_session_action = {
        let cb = callbacks.on_media_session_action;
        Closure::<dyn FnMut(String)>::new(move |action: String| cb(action))
    };
    let on_pip_state_changed = {
        let cb = callbacks.on_pip_state_changed;
        Closure::<dyn FnMut(bool)>::new(move |active: bool| cb(active))
    };
    let on_audio_output_confirmed = {
        let cb = callbacks.on_audio_output_confirmed;
        Closure::<dyn FnMut(String)>::new(move |device_id: String| cb(device_id))
    };
    let on_audio_output_error = {
        let cb = callbacks.on_audio_output_error;
        Closure::<dyn FnMut(String)>::new(move |err: String| cb(err))
    };
    let on_error = {
        let cb = callbacks.on_error;
        Closure::<dyn FnMut(String)>::new(move |err: String| cb(err))
    };

    let cb_obj = Object::new();
    let set_cb = |name: &str, f: &Function| -> Result<(), String> {
        match Reflect::set(&cb_obj, &JsValue::from_str(name), f) {
            Ok(true) => Ok(()),
            Ok(false) => Err(format!("failed to register bridge callback '{name}'")),
            Err(e) => Err(js_error(e)),
        }
    };
    set_cb("onIceCandidate", on_ice_candidate.as_ref().unchecked_ref())?;
    set_cb(
        "onConnectionState",
        on_connection_state.as_ref().unchecked_ref(),
    )?;
    set_cb(
        "onIceConnectionState",
        on_ice_connection_state.as_ref().unchecked_ref(),
    )?;
    set_cb("onRemoteTrack", on_remote_track.as_ref().unchecked_ref())?;
    set_cb("onControlOpen", on_control_open.as_ref().unchecked_ref())?;
    set_cb("onControlClose", on_control_close.as_ref().unchecked_ref())?;
    set_cb(
        "onControlMessage",
        on_control_message.as_ref().unchecked_ref(),
    )?;
    set_cb(
        "onScreenShareEnded",
        on_screen_share_ended.as_ref().unchecked_ref(),
    )?;
    set_cb(
        "onScreenAudioEnded",
        on_screen_audio_ended.as_ref().unchecked_ref(),
    )?;
    set_cb(
        "onLocalAudioEnded",
        on_local_audio_ended.as_ref().unchecked_ref(),
    )?;
    set_cb(
        "onLocalVideoEnded",
        on_local_video_ended.as_ref().unchecked_ref(),
    )?;
    set_cb(
        "onAutoplayBlocked",
        on_autoplay_blocked.as_ref().unchecked_ref(),
    )?;
    set_cb(
        "onSpeakingLevels",
        on_speaking_levels.as_ref().unchecked_ref(),
    )?;
    set_cb(
        "onMediaSessionAction",
        on_media_session_action.as_ref().unchecked_ref(),
    )?;
    set_cb(
        "onPipStateChanged",
        on_pip_state_changed.as_ref().unchecked_ref(),
    )?;
    set_cb(
        "onAudioOutputConfirmed",
        on_audio_output_confirmed.as_ref().unchecked_ref(),
    )?;
    set_cb(
        "onAudioOutputError",
        on_audio_output_error.as_ref().unchecked_ref(),
    )?;
    set_cb("onError", on_error.as_ref().unchecked_ref())?;

    let bag = ClosureBag {
        _on_ice_candidate: on_ice_candidate,
        _on_connection_state: on_connection_state,
        _on_ice_connection_state: on_ice_connection_state,
        _on_remote_track: on_remote_track,
        _on_control_open: on_control_open,
        _on_control_close: on_control_close,
        _on_control_message: on_control_message,
        _on_screen_share_ended: on_screen_share_ended,
        _on_screen_audio_ended: on_screen_audio_ended,
        _on_local_audio_ended: on_local_audio_ended,
        _on_local_video_ended: on_local_video_ended,
        _on_autoplay_blocked: on_autoplay_blocked,
        _on_speaking_levels: on_speaking_levels,
        _on_media_session_action: on_media_session_action,
        _on_pip_state_changed: on_pip_state_changed,
        _on_audio_output_confirmed: on_audio_output_confirmed,
        _on_audio_output_error: on_audio_output_error,
        _on_error: on_error,
    };
    Ok((cb_obj, bag))
}
