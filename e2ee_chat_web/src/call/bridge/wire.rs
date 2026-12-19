//! Strict JSON wire payload parsers for the Rust↔JS call bridge boundary.

use super::types::{
    CallCapabilities, CallStats, CameraInfo, IceCandidateInfo, MediaDeviceInfo, MediaDeviceKind,
    TransformMode,
};

pub(super) fn parse_camera_info_json(json: &str) -> Result<CameraInfo, String> {
    let val = serde_json::from_str::<serde_json::Value>(json)
        .map_err(|e| format!("invalid camera info payload: {e}"))?;
    let facing_raw = val
        .get("facingMode")
        .and_then(serde_json::Value::as_str)
        .unwrap_or("user");
    let facing_mode = if facing_raw.eq_ignore_ascii_case("environment") {
        "environment".to_string()
    } else {
        "user".to_string()
    };
    let device_id = val
        .get("deviceId")
        .and_then(serde_json::Value::as_str)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    let mirrored = val
        .get("mirrored")
        .and_then(serde_json::Value::as_bool)
        .unwrap_or(facing_mode != "environment");
    Ok(CameraInfo {
        facing_mode,
        device_id,
        mirrored,
    })
}

pub(super) fn parse_capabilities_json(json: &str) -> CallCapabilities {
    let Ok(val) = serde_json::from_str::<serde_json::Value>(json) else {
        return CallCapabilities {
            supported: false,
            transform_mode: TransformMode::Unsupported,
            screen_share_supported: false,
            can_set_audio_output: false,
            reason: Some("Could not inspect browser WebRTC capabilities.".to_string()),
        };
    };
    let transform_mode = val
        .get("transformMode")
        .and_then(serde_json::Value::as_str)
        .map(TransformMode::from_wire)
        .unwrap_or(TransformMode::Unsupported);
    let supported = val
        .get("supported")
        .and_then(serde_json::Value::as_bool)
        .unwrap_or(false)
        && transform_mode != TransformMode::Unsupported;
    let screen_share_supported = val
        .get("screenShareSupported")
        .and_then(serde_json::Value::as_bool)
        .unwrap_or(false);
    let can_set_audio_output = val
        .get("canSetAudioOutput")
        .and_then(serde_json::Value::as_bool)
        .unwrap_or(false);
    let reason = val
        .get("reason")
        .and_then(serde_json::Value::as_str)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    CallCapabilities {
        supported,
        transform_mode,
        screen_share_supported,
        can_set_audio_output,
        reason,
    }
}

pub(super) fn parse_ice_candidate_json(json: &str) -> Result<Option<IceCandidateInfo>, String> {
    if json.is_empty() {
        return Ok(None);
    }
    let val = serde_json::from_str::<serde_json::Value>(json)
        .map_err(|e| format!("malformed ICE candidate payload: {e}"))?;
    let candidate = val
        .get("candidate")
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| "ICE candidate payload missing string 'candidate' field".to_string())?
        .to_string();
    let username_fragment = val
        .get("usernameFragment")
        .and_then(serde_json::Value::as_str)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    if candidate.is_empty() {
        // Round 8f H4: Preserve generation-specific end-of-candidates usernameFragment when
        // supplied; untagged empty candidate payloads retain the legacy `Ok(None)` shape.
        return Ok(username_fragment.map(|ufrag| IceCandidateInfo {
            candidate: String::new(),
            sdp_mid: None,
            sdp_mline_index: None,
            username_fragment: Some(ufrag),
        }));
    }
    let sdp_mid = val
        .get("sdpMid")
        .and_then(serde_json::Value::as_str)
        .map(str::to_string);
    let sdp_mline_index = val
        .get("sdpMLineIndex")
        .and_then(serde_json::Value::as_u64)
        .and_then(|v| u32::try_from(v).ok());
    Ok(Some(IceCandidateInfo {
        candidate,
        sdp_mid,
        sdp_mline_index,
        username_fragment,
    }))
}

pub(super) fn parse_devices_json(json: &str) -> Result<Vec<MediaDeviceInfo>, String> {
    let val = serde_json::from_str::<serde_json::Value>(json)
        .map_err(|e| format!("invalid media devices payload: {e}"))?;
    let arr = val
        .as_array()
        .ok_or_else(|| "media devices payload is not an array".to_string())?;
    let mut devices = Vec::with_capacity(arr.len());
    for item in arr {
        let Some(kind_str) = item.get("kind").and_then(serde_json::Value::as_str) else {
            continue;
        };
        let Some(kind) = MediaDeviceKind::from_wire(kind_str) else {
            continue;
        };
        let device_id = item
            .get("deviceId")
            .and_then(serde_json::Value::as_str)
            .unwrap_or_default()
            .to_string();
        let label = item
            .get("label")
            .and_then(serde_json::Value::as_str)
            .unwrap_or_default()
            .to_string();
        devices.push(MediaDeviceInfo {
            device_id,
            kind,
            label,
        });
    }
    Ok(devices)
}

pub(super) fn parse_stats_json(json: &str) -> Result<CallStats, String> {
    let val = serde_json::from_str::<serde_json::Value>(json)
        .map_err(|e| format!("invalid call stats payload: {e}"))?;
    let u64_field = |key: &str| {
        val.get(key)
            .and_then(serde_json::Value::as_u64)
            .unwrap_or(0)
    };
    let active_send_epoch = val
        .get("activeSendEpoch")
        .and_then(serde_json::Value::as_u64)
        .and_then(|v| u32::try_from(v).ok());
    let round_trip_time_ms = val
        .get("roundTripTimeMs")
        .and_then(serde_json::Value::as_f64)
        .filter(|v| v.is_finite() && *v >= 0.0);
    let candidate_pair_type = val
        .get("candidatePairType")
        .and_then(serde_json::Value::as_str)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    Ok(CallStats {
        encrypted_frames: u64_field("encryptedFrames"),
        decrypted_frames: u64_field("decryptedFrames"),
        dropped_frames: u64_field("droppedFrames"),
        active_send_epoch,
        audio_bytes_sent: u64_field("audioBytesSent"),
        audio_bytes_received: u64_field("audioBytesReceived"),
        video_bytes_sent: u64_field("videoBytesSent"),
        video_bytes_received: u64_field("videoBytesReceived"),
        video_frames_decoded: u64_field("videoFramesDecoded"),
        video_frames_encoded: u64_field("videoFramesEncoded"),
        round_trip_time_ms,
        candidate_pair_type,
    })
}
