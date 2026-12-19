//! Native unit tests and Node.js browser/worker harnesses for [`crate::call::bridge`].

use super::*;
use crate::call::bridge::wire::{
    parse_camera_info_json, parse_capabilities_json, parse_devices_json, parse_ice_candidate_json,
    parse_stats_json,
};

#[test]
fn capabilities_json_enforces_fail_closed_transform_requirement() {
    let supported = parse_capabilities_json(
        r#"{"supported":true,"transformMode":"script_transform","screenShareSupported":true,"canSetAudioOutput":true,"reason":null}"#,
    );
    assert!(supported.supported);
    assert_eq!(supported.transform_mode, TransformMode::ScriptTransform);
    assert!(supported.screen_share_supported);
    assert!(supported.can_set_audio_output);
    assert_eq!(supported.reason, None);

    let legacy = parse_capabilities_json(
        r#"{"supported":true,"transformMode":"legacy_encoded_streams","screenShareSupported":false,"canSetAudioOutput":false,"reason":null}"#,
    );
    assert!(legacy.supported);
    assert_eq!(legacy.transform_mode, TransformMode::LegacyEncodedStreams);
    assert!(!legacy.screen_share_supported);
    assert!(!legacy.can_set_audio_output);

    // Even if `supported: true` were somehow set, `unsupported` transform forces fail-closed.
    let unsupported = parse_capabilities_json(
        r#"{"supported":true,"transformMode":"unsupported","screenShareSupported":true,"reason":"no transform"}"#,
    );
    assert!(!unsupported.supported);
    assert_eq!(unsupported.transform_mode, TransformMode::Unsupported);
    assert!(!unsupported.can_set_audio_output);
    assert_eq!(unsupported.reason.as_deref(), Some("no transform"));

    let malformed = parse_capabilities_json("{not-json");
    assert!(!malformed.supported);
    assert_eq!(malformed.transform_mode, TransformMode::Unsupported);
    assert!(!malformed.can_set_audio_output);
}

#[test]
fn camera_facing_and_info_parsers_disable_mirroring_for_rear_camera() {
    assert_eq!(
        infer_camera_facing(Some("environment"), "Front Camera", "user"),
        ("environment".to_string(), false)
    );
    assert_eq!(
        infer_camera_facing(Some("user"), "Back Camera", "environment"),
        ("user".to_string(), true)
    );
    assert_eq!(
        infer_camera_facing(None, "Back Triple Camera", "user"),
        ("environment".to_string(), false)
    );
    assert_eq!(
        infer_camera_facing(None, "camera2 0, facing back", "user"),
        ("environment".to_string(), false)
    );
    assert_eq!(
        infer_camera_facing(None, "Rear Camera", "user"),
        ("environment".to_string(), false)
    );
    assert_eq!(
        infer_camera_facing(None, "FaceTime HD Camera", "environment"),
        ("user".to_string(), true)
    );
    // Unknown label falls back to `fallback_facing`.
    assert_eq!(
        infer_camera_facing(None, "USB Webcam", "user"),
        ("user".to_string(), true)
    );
    assert_eq!(
        infer_camera_facing(None, "USB Webcam", "environment"),
        ("environment".to_string(), false)
    );

    let rear = parse_camera_info_json(
        r#"{"facingMode":"environment","deviceId":"cam-rear-1","mirrored":false}"#,
    )
    .expect("rear camera json");
    assert_eq!(rear.facing_mode, "environment");
    assert_eq!(rear.device_id.as_deref(), Some("cam-rear-1"));
    assert!(!rear.mirrored);

    let front = parse_camera_info_json(r#"{"facingMode":"user","deviceId":""}"#)
        .expect("front camera json");
    assert_eq!(front.facing_mode, "user");
    assert_eq!(front.device_id, None);
    assert!(front.mirrored);

    assert!(parse_camera_info_json("bad-json").is_err());
}

#[test]
fn ice_candidate_devices_and_stats_json_parsers_handle_valid_and_empty_inputs() {
    let cand = parse_ice_candidate_json(
        r#"{"candidate":"candidate:1 1 UDP 2122252543 127.0.0.1 54321 typ host","sdpMid":"0","sdpMLineIndex":0,"usernameFragment":"abcd"}"#,
    )
    .expect("valid candidate json")
    .expect("non-empty candidate");
    assert_eq!(cand.sdp_mid.as_deref(), Some("0"));
    assert_eq!(cand.sdp_mline_index, Some(0));
    assert_eq!(cand.username_fragment.as_deref(), Some("abcd"));
    assert!(cand.candidate.contains("typ host"));

    assert_eq!(parse_ice_candidate_json(""), Ok(None));
    assert_eq!(parse_ice_candidate_json(r#"{"candidate":""}"#), Ok(None));
    assert_eq!(
        parse_ice_candidate_json(r#"{"candidate":"","usernameFragment":"ufrag-eoc"}"#),
        Ok(Some(IceCandidateInfo {
            candidate: String::new(),
            sdp_mid: None,
            sdp_mline_index: None,
            username_fragment: Some("ufrag-eoc".to_string()),
        })),
        "Round 8f H4: generation-scoped EOC usernameFragment must be preserved"
    );
    assert!(
        parse_ice_candidate_json("invalid").is_err(),
        "P3.7: malformed ICE JSON must return Err instead of false EOC None"
    );
    assert!(
        parse_ice_candidate_json(r#"{"sdpMid":"0"}"#).is_err(),
        "P3.7: missing candidate field must return Err instead of false EOC None"
    );

    let devices = parse_devices_json(
        r#"[
            {"deviceId":"mic-1","kind":"audioinput","label":"USB Mic"},
            {"deviceId":"cam-1","kind":"videoinput","label":"Webcam"},
            {"deviceId":"spk-1","kind":"audiooutput","label":"Headphones"},
            {"deviceId":"ign-1","kind":"unknown","label":"Ignored"}
        ]"#,
    )
    .expect("valid devices");
    assert_eq!(devices.len(), 3);
    assert_eq!(devices[0].kind, MediaDeviceKind::AudioInput);
    assert_eq!(devices[1].kind, MediaDeviceKind::VideoInput);
    assert_eq!(devices[2].kind, MediaDeviceKind::AudioOutput);

    let stats = parse_stats_json(
        r#"{
            "encryptedFrames": 42,
            "decryptedFrames": 40,
            "droppedFrames": 2,
            "activeSendEpoch": 1,
            "audioBytesSent": 1000,
            "audioBytesReceived": 900,
            "videoBytesSent": 50000,
            "videoBytesReceived": 48000,
            "videoFramesDecoded": 120,
            "videoFramesEncoded": 125,
            "roundTripTimeMs": 14.5,
            "candidatePairType": "host/host"
        }"#,
    )
    .expect("valid stats");
    assert_eq!(stats.encrypted_frames, 42);
    assert_eq!(stats.decrypted_frames, 40);
    assert_eq!(stats.dropped_frames, 2);
    assert_eq!(stats.active_send_epoch, Some(1));
    assert_eq!(stats.video_frames_decoded, 120);
    assert_eq!(stats.round_trip_time_ms, Some(14.5));
    assert_eq!(stats.candidate_pair_type.as_deref(), Some("host/host"));
}

#[test]
fn connection_state_enums_normalize_strings() {
    assert_eq!(
        ConnectionState::from_wire("connected"),
        ConnectionState::Connected
    );
    assert_eq!(
        ConnectionState::from_wire("failed"),
        ConnectionState::Failed
    );
    assert_eq!(ConnectionState::from_wire("unknown"), ConnectionState::New);

    assert_eq!(
        IceConnectionState::from_wire("completed"),
        IceConnectionState::Completed
    );
    assert_eq!(
        IceConnectionState::from_wire("checking"),
        IceConnectionState::Checking
    );
    assert_eq!(
        IceConnectionState::from_wire("disconnected"),
        IceConnectionState::Disconnected
    );
}

#[cfg(not(target_arch = "wasm32"))]
fn extract_single_inline_js() -> &'static str {
    const SRC: &str = include_str!("../../bridge.rs");
    const START_MARKER: &str = concat!("#[wasm_bindgen(", "inline_js = r#\"\n");
    const END_MARKER: &str = concat!("\n\"#", ")]");

    // Invariant: strictly ONE `inline_js` block so `wasm-bindgen` emits a single `inline0.js`
    // snippet for `APP_SHELL_ASSETS` and `scripts/post_build.sh`.
    assert_eq!(
        SRC.matches(START_MARKER).count(),
        1,
        "bridge.rs must contain strictly ONE #[wasm_bindgen(inline_js = ...)] block"
    );

    let start = SRC
        .find(START_MARKER)
        .expect("bridge.rs must contain inline_js start marker")
        + START_MARKER.len();
    let rest = &SRC[start..];
    let end = rest
        .find(END_MARKER)
        .expect("bridge.rs must contain inline_js end marker");
    &rest[..end]
}

#[cfg(not(target_arch = "wasm32"))]
fn run_node_harness(name: &str, harness: &str, expected_sentinel: &str, env_vars: &[(&str, &str)]) {
    use std::io::Write;
    use std::process::{Command, Stdio};

    let inline_js = extract_single_inline_js();
    let mut cmd = Command::new("node");
    cmd.args(["--unhandled-rejections=strict", "--input-type=module", "-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    for (k, v) in env_vars {
        cmd.env(k, v);
    }

    let mut child = cmd
        .spawn()
        .expect("node must be available to run bridge.rs JS harness tests");
    {
        let stdin = child.stdin.as_mut().expect("child stdin");
        stdin
            .write_all(inline_js.as_bytes())
            .expect("write inline_js to node");
        stdin.write_all(b"\n").expect("write newline to node");
        stdin
            .write_all(harness.as_bytes())
            .expect("write harness to node");
    }
    let output = child.wait_with_output().expect("wait for node harness");
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        output.status.success() && stdout.contains(expected_sentinel),
        "bridge.rs Node.js harness '{name}' failed (status {:?})\nstdout:\n{}\nstderr:\n{}",
        output.status,
        stdout,
        stderr
    );
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn js_call_controller_audio_mixer_glare_and_rollback_harness() {
    run_node_harness(
        "audio_glare",
        include_str!("audio_glare.mjs"),
        "ALL_BRIDGE_JS_TESTS_PASSED",
        &[],
    );
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn js_call_controller_mediasession_and_pip_cross_platform_harness() {
    run_node_harness(
        "mediasession_pip",
        include_str!("mediasession_pip.mjs"),
        "ALL_MEDIASESSION_PIP_CROSS_PLATFORM_TESTS_PASSED",
        &[],
    );
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn js_call_controller_lifecycle_capture_and_signaling_harness() {
    run_node_harness(
        "lifecycle_capture",
        include_str!("lifecycle_capture.mjs"),
        "ALL_LIFECYCLE_CAPTURE_TESTS_PASSED",
        &[],
    );
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn js_call_controller_real_crypto_worker_rpc_harness() {
    let worker_path = format!("{}/call-crypto-worker.js", env!("CARGO_MANIFEST_DIR"));
    run_node_harness(
        "worker_rpc",
        include_str!("worker_rpc.mjs"),
        "ALL_WORKER_RPC_TESTS_PASSED",
        &[("CALL_CRYPTO_WORKER_PATH", &worker_path)],
    );
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn js_voice_recorder_lifecycle_and_fallback_harness() {
    run_node_harness(
        "voice_recorder",
        include_str!("voice_recorder.mjs"),
        "ALL_VOICE_RECORDER_TESTS_PASSED",
        &[],
    );
}
