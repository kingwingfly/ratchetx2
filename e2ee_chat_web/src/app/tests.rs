use e2ee_chat_preview::{
    rpc::{DIAGRAM_SOURCE_MAX, HIGHLIGHT_MAX},
    validate_highlight_html,
};
use pq_identity::{AccountId, RootPublicKey};

use crate::{
    call::bridge::{CallCapabilities, MediaDeviceInfo, MediaDeviceKind, TransformMode},
    icon::Icon,
    state::{CallPhase, LastMessage, LastMessageKind, SecurityAlert},
    util::{root_pk_to_text, root_pk_to_url, sanitize_filename, sanitize_shared_name},
};

use super::{
    call::{
        CallShortcutAction, CallVideoInputs, CallVideoSlot, IncomingCallLayer,
        PIP_DRAG_THRESHOLD_PX, PIP_GRID_STEPS, PipBounds, PipDragAction, PipDragState, PipSize,
        active_incoming_call_layer, call_disabled_reason, call_phase_label,
        can_auto_hide_call_chrome, can_toggle_call_media, candidate_pair_label,
        device_display_label, flip_camera_label, in_call_chat_unread_count, is_camera_busy,
        is_camera_control_disabled, is_device_picker_disabled, is_flip_camera_disabled,
        is_fullscreen_supported, is_rekey_button_disabled, is_screen_share_disabled,
        local_share_pill_label, map_call_shortcut_key, parse_css_px, quantize_pip_step,
        resolve_call_video_layout, resolve_minimized_video_slot, resolve_video_fit_contain,
        resolved_device_selection, should_ignore_call_shortcut, should_mirror_slot,
        should_show_flip_camera, should_show_speaker_picker,
    },
    chat::{security_badge_parts, upload_percent},
    common::{
        avatar_letters, extension, initials, invited_server_from_hash, make_contact,
        validate_invited_server,
    },
    composer::{composer_enterkeyhint, should_autofocus_composer},
    dialogs::effective_invite_server,
    files::file_status_suffix,
    media::duration,
    pdf::{MAX_PDF_PAGES, cap_pdf_pages, pdf_aspect_ratio},
    sidebar::{ChatItemMeta, ChatItemSubtitle, KindBadge, chat_item_meta, last_message_badge},
    viewer::{
        EnhancePlan, MAX_ENHANCE_BLOCKS, plan_enhance_block, preview_fragment_candidates,
        sanitize_archive_path,
    },
    voice::{
        TOUCH_SCRUB_THRESHOLD_PX, WaveformPointerAction, WaveformPointerState,
        can_seek_audio_ready_state, effective_voice_duration_secs, format_playback_speed,
        is_touch_like_pointer_type, next_playback_speed, normalize_declared_voice_mime,
        push_live_level, voice_play_rejection_message, voice_time_label, waveform_bar_rects,
    },
};

#[test]
fn security_badges_reflect_pure_pqc_and_alerts() {
    let active = make_contact(7, "Alice");
    let (class, compact, title) = security_badge_parts(&active, false);
    assert_eq!(class, "sec-badge pq");
    assert_eq!(compact, "Pure PQC · Cat-5");
    assert!(title.contains("SLH-DSA-SHA2-256f"));
    assert!(title.contains("ML-DSA-87"));
    assert!(title.contains("ML-KEM-1024"));
    assert!(!title.contains("CNSA"));

    let (class, detailed, _) = security_badge_parts(&active, true);
    assert_eq!(class, "sec-badge pq");
    assert!(detailed.contains("NIST Cat-5 Pure-PQC"));

    let mut retired = make_contact(7, "Alice");
    retired.has_active_session = false;
    let (class, compact, _) = security_badge_parts(&retired, false);
    assert_eq!(class, "sec-badge neutral");
    assert_eq!(compact, "Session ended");

    let mut revoked = make_contact(7, "Alice");
    revoked.alert = SecurityAlert::CertRevoked;
    let (class, label, _) = security_badge_parts(&revoked, false);
    assert_eq!(class, "sec-badge danger");
    assert_eq!(label, "Certificate revoked");

    let mut equiv = make_contact(7, "Alice");
    equiv.alert = SecurityAlert::CertEquivocation;
    let (class, label, _) = security_badge_parts(&equiv, false);
    assert_eq!(class, "sec-badge danger");
    assert_eq!(label, "Cert equivocation");

    let mut expired = make_contact(7, "Alice");
    expired.alert = SecurityAlert::ManifestExpired;
    let (class, label, _) = security_badge_parts(&expired, false);
    assert_eq!(class, "sec-badge warn");
    assert_eq!(label, "Manifest expired");

    let mut downgrade = make_contact(7, "Alice");
    downgrade.alert = SecurityAlert::DowngradeDetected;
    let (class, label, _) = security_badge_parts(&downgrade, false);
    assert_eq!(class, "sec-badge danger");
    assert_eq!(label, "Downgrade detected");
}

#[test]
fn chat_item_meta_distinguishes_requests_and_security_alerts() {
    let status = |request_accent, warn, downgrade, text: &str| ChatItemMeta {
        request_accent,
        warn,
        downgrade,
        subtitle: ChatItemSubtitle::Status(text.to_string()),
    };

    let mut revoked = make_contact(7, "Alice");
    revoked.alert = SecurityAlert::CertRevoked;
    assert_eq!(
        chat_item_meta(&revoked),
        status(false, false, true, "signing certificate revoked")
    );

    let mut equiv = make_contact(7, "Alice");
    equiv.alert = SecurityAlert::CertEquivocation;
    assert_eq!(
        chat_item_meta(&equiv),
        status(false, false, true, "certificate equivocation detected")
    );

    let mut downgrade = make_contact(7, "Alice");
    downgrade.alert = SecurityAlert::DowngradeDetected;
    assert_eq!(
        chat_item_meta(&downgrade),
        status(false, false, true, "protocol downgrade detected")
    );

    let mut expired = make_contact(7, "Alice");
    expired.alert = SecurityAlert::ManifestExpired;
    assert_eq!(
        chat_item_meta(&expired),
        status(false, true, false, "peer manifest expired")
    );
}

#[test]
fn chat_item_meta_shows_typed_last_message_and_prevents_text_spoofing() {
    let mut chat = make_contact(7, "Alice");
    assert_eq!(
        chat_item_meta(&chat).subtitle,
        ChatItemSubtitle::Status(crate::util::short(&chat.peer))
    );

    // Plain text that mimics a photo label renders as plain text with NO badge.
    let spoofed_text = LastMessage {
        kind: LastMessageKind::Text,
        outgoing: false,
        text: "Photo - super girl.jpeg".to_string(),
    };
    assert_eq!(last_message_badge(&spoofed_text), None);
    chat.last_message = Some(spoofed_text.clone());
    assert_eq!(
        chat_item_meta(&chat).subtitle,
        ChatItemSubtitle::Message(spoofed_text)
    );

    // A real image/video/audio/file/contact/system event carries a typed badge the sender cannot forge.
    let real_photo = LastMessage {
        kind: LastMessageKind::Image,
        outgoing: false,
        text: "super girl.jpeg".to_string(),
    };
    assert_eq!(
        last_message_badge(&real_photo),
        Some(KindBadge {
            icon: Some(Icon::Photo),
            label: "Photo",
            class: "chat-kind-badge",
        })
    );
    assert_eq!(
        last_message_badge(&LastMessage {
            kind: LastMessageKind::Video,
            outgoing: true,
            text: "clip.mp4".to_string(),
        }),
        Some(KindBadge {
            icon: Some(Icon::Video),
            label: "Video",
            class: "chat-kind-badge",
        })
    );
    assert_eq!(
        last_message_badge(&LastMessage {
            kind: LastMessageKind::Deleted,
            outgoing: false,
            text: String::new(),
        }),
        Some(KindBadge {
            icon: Some(Icon::Delete),
            label: "Deleted chat",
            class: "chat-kind-badge warn",
        })
    );

    // Requests and security alerts still take precedence over last_message.
    chat.last_message = Some(real_photo);
    let mut request = chat.clone();
    request.request = true;
    assert_eq!(
        chat_item_meta(&request),
        ChatItemMeta {
            request_accent: true,
            warn: false,
            downgrade: false,
            subtitle: ChatItemSubtitle::Status("wants to chat".to_string()),
        }
    );

    let mut expired = chat.clone();
    expired.alert = SecurityAlert::ManifestExpired;
    assert_eq!(
        chat_item_meta(&expired).subtitle,
        ChatItemSubtitle::Status("peer manifest expired".to_string())
    );

    let mut downgrade = chat.clone();
    downgrade.alert = SecurityAlert::DowngradeDetected;
    assert_eq!(
        chat_item_meta(&downgrade),
        ChatItemMeta {
            request_accent: false,
            warn: false,
            downgrade: true,
            subtitle: ChatItemSubtitle::Status("protocol downgrade detected".to_string()),
        }
    );

    // Unsent outbound chat request shows "sending request…" distinctly from "waiting for acceptance".
    let mut unsent = chat.clone();
    unsent.greeting_unsent = true;
    assert_eq!(
        chat_item_meta(&unsent),
        ChatItemMeta {
            request_accent: false,
            warn: false,
            downgrade: false,
            subtitle: ChatItemSubtitle::Status("sending request…".to_string()),
        }
    );

    let mut awaiting = chat.clone();
    awaiting.awaiting_acceptance = true;
    assert_eq!(
        chat_item_meta(&awaiting),
        ChatItemMeta {
            request_accent: false,
            warn: false,
            downgrade: false,
            subtitle: ChatItemSubtitle::Status("waiting for acceptance".to_string()),
        }
    );
    let mut awaiting_and_request = awaiting.clone();
    awaiting_and_request.request = true;
    assert_eq!(
        chat_item_meta(&awaiting_and_request).subtitle,
        ChatItemSubtitle::Status("wants to chat".to_string())
    );
}

#[test]
fn file_status_suffix_distinguishes_local_cancelled_waiting_and_malformed() {
    assert_eq!(
        file_status_suffix(true, false, false, false, true),
        Some("stored locally")
    );
    assert_eq!(
        file_status_suffix(true, false, true, false, true),
        Some("not sent")
    );
    assert_eq!(
        file_status_suffix(false, true, false, false, true),
        Some("no longer on the server")
    );
    assert_eq!(
        file_status_suffix(false, false, true, false, true),
        Some("upload cancelled")
    );
    assert_eq!(
        file_status_suffix(false, false, false, true, true),
        Some("on server")
    );
    assert_eq!(
        file_status_suffix(false, false, false, false, true),
        Some("waiting to upload")
    );
    assert_eq!(file_status_suffix(false, false, false, false, false), None);
}

#[test]
fn preview_fragment_candidates_decodes_percent_encoded_ids() {
    assert_eq!(preview_fragment_candidates("https://example.com/#a"), None);
    assert_eq!(
        preview_fragment_candidates("#"),
        Some((String::new(), None))
    );
    assert_eq!(
        preview_fragment_candidates("#fn-1"),
        Some(("fn-1".to_string(), None))
    );
    assert_eq!(
        preview_fragment_candidates("#fn-n%6Fte"),
        Some(("fn-n%6Fte".to_string(), Some("fn-note".to_string())))
    );
    assert_eq!(
        preview_fragment_candidates("#fn-bad%ZZ"),
        Some(("fn-bad%ZZ".to_string(), None))
    );
}

#[test]
fn sanitize_filename_strips_bidi_controls_separators_reserved_names_and_caps_length() {
    assert_eq!(
        sanitize_filename("invoice_\u{202E}fdp.exe"),
        "invoice_fdp.exe"
    );
    assert_eq!(
        sanitize_filename("\u{FEFF}a\u{2066}\u{200D}b\x00\n\r\tc\x07.txt"),
        "abc.txt"
    );
    assert_eq!(sanitize_filename("a   b\u{00A0}\u{00A0}c.txt"), "a b c.txt");
    assert_eq!(
        sanitize_filename("../../etc/passwd:evil*?\"<>|\\x"),
        "_.._etc_passwd_evil_______x"
    );
    assert_eq!(sanitize_filename("  ...report.pdf...  "), "report.pdf");
    assert_eq!(sanitize_filename("...   ..."), "file");
    assert_eq!(sanitize_filename("\u{202E}\x00"), "file");
    assert_eq!(sanitize_filename("CON"), "_CON");
    assert_eq!(sanitize_filename("nul.txt"), "_nul.txt");
    assert_eq!(sanitize_filename("com1.pdf"), "_com1.pdf");
    assert_eq!(sanitize_filename("LPT9"), "_LPT9");
    assert_eq!(sanitize_filename("console.txt"), "console.txt");
    let long = format!("{}.tar.gz", "a".repeat(250));
    let capped = sanitize_filename(&long);
    assert!(capped.chars().count() <= 200);
    assert!(capped.ends_with(".gz"));
    assert_eq!(sanitize_shared_name("Alice\u{202E}\x07  Bob"), "Alice Bob");
}

#[test]
fn invited_server_validates_relay_urls_and_rejects_unsafe_schemes() {
    let root_pk = RootPublicKey::from_bytes([0xAB; 64]);
    let key = root_pk_to_url(&root_pk);
    assert_eq!(key.len(), 86);
    assert_eq!(
        validate_invited_server(Some("https://relay.example.com:443/")),
        Some("https://relay.example.com".to_string())
    );
    assert_eq!(
        validate_invited_server(Some("https://relay.example.com:8443")),
        Some("https://relay.example.com:8443".to_string())
    );
    assert_eq!(
        validate_invited_server(Some("http://localhost:8787")),
        Some("http://localhost:8787".to_string())
    );
    assert_eq!(
        validate_invited_server(Some("http://127.0.0.1:8787/")),
        Some("http://127.0.0.1:8787".to_string())
    );
    assert_eq!(
        validate_invited_server(Some("http://[::1]:8787")),
        Some("http://[::1]:8787".to_string())
    );
    for bad in [
        "",
        "   ",
        "http://evil.example",
        "http://localhost.evil.example",
        "ws://relay.example",
        "wss://relay.example",
        "javascript:alert(1)",
        "data:text/html,hi",
        "relay.example",
        "https://user:pass@relay.example",
        "https://relay.example/api",
        "https://relay.example/?x=1",
        "https://relay.example/#frag",
    ] {
        assert_eq!(
            validate_invited_server(Some(bad)),
            None,
            "expected {bad:?} to be rejected"
        );
    }
    let valid_hash = format!("#chat={key}&server=https%3A%2F%2Fother.example%3A443%2F");
    assert_eq!(
        invited_server_from_hash(&valid_hash),
        Some("https://other.example".to_string())
    );
    let bad_hash = format!("#chat={key}&server=http%3A%2F%2Fattacker.example");
    assert_eq!(invited_server_from_hash(&bad_hash), None);
}

#[test]
fn pdf_aspect_ratio_clamps_extremes_and_pages_cap_truncates_safely() {
    assert_eq!(pdf_aspect_ratio(595.5, 842.0), "595.5 / 842");
    assert_eq!(pdf_aspect_ratio(10.0, 100.0), "10 / 100");
    assert_eq!(pdf_aspect_ratio(100.0, 10.0), "100 / 10");
    assert_eq!(pdf_aspect_ratio(1.0, 1e7), "1 / 10");
    assert_eq!(pdf_aspect_ratio(1e7, 1.0), "10 / 1");
    for (w, h) in [
        (0.0, 842.0),
        (595.0, 0.0),
        (-10.0, 842.0),
        (f64::NAN, 842.0),
        (f64::INFINITY, 842.0),
        (1e308, 1e-308),
        (1e-308, 1e308),
    ] {
        assert_eq!(
            pdf_aspect_ratio(w, h),
            "612 / 792",
            "expected fallback for ({w}, {h})"
        );
    }
    let small = vec![(612.0, 792.0); 5];
    let (kept, total) = cap_pdf_pages(small);
    assert_eq!(kept.len(), 5);
    assert_eq!(total, 5);

    let bomb = vec![(612.0, 792.0); MAX_PDF_PAGES + 123];
    let (kept, total) = cap_pdf_pages(bomb);
    assert_eq!(kept.len(), MAX_PDF_PAGES);
    assert_eq!(total, MAX_PDF_PAGES + 123);
}

#[test]
fn new_chat_key_edit_clears_invited_server() {
    let alice = RootPublicKey::from_bytes([0x11; 64]);
    let bob = RootPublicKey::from_bytes([0x22; 64]);
    let alice_url = root_pk_to_url(&alice);
    let alice_std = root_pk_to_text(&alice);
    let bob_std = root_pk_to_text(&bob);

    assert_eq!(
        effective_invite_server(&alice_url, &alice_url, Some("https://other.example")),
        Some("https://other.example".to_string())
    );
    assert_eq!(
        effective_invite_server(
            &alice_url,
            &format!("  {alice_std}  "),
            Some("https://other.example"),
        ),
        Some("https://other.example".to_string())
    );
    assert_eq!(
        effective_invite_server(&alice_url, &bob_std, Some("https://other.example")),
        None
    );
    assert_eq!(
        effective_invite_server(&alice_url, "", Some("https://other.example")),
        None
    );
    assert_eq!(
        effective_invite_server(&alice_url, "not-a-key", Some("https://other.example")),
        None
    );
    assert_eq!(
        effective_invite_server("", &alice_std, Some("https://other.example")),
        None
    );
}

#[test]
fn common_avatar_letters_initials_and_extension_edge_cases() {
    let peer = AccountId::from_bytes([0xA1; 32]);
    assert_eq!(initials(""), "");
    assert_eq!(initials("   "), "");
    assert_eq!(initials("Alice"), "A");
    assert_eq!(initials("Alice Bob Carol"), "AB");
    assert_eq!(initials("Élodie 张"), "É张");

    assert_eq!(avatar_letters("", &peer), "a1");
    assert_eq!(avatar_letters("   ", &peer), "a1");
    assert_eq!(avatar_letters("Alice Smith", &peer), "AS");

    assert_eq!(extension("README"), "file");
    assert_eq!(extension("trailing."), "file");
    assert_eq!(extension(".gitignore"), "gitignore");
    assert_eq!(extension("ARCHIVE.TAR.GZ"), "gz");
    assert_eq!(extension("photo.JPEG"), "jpeg");
}

#[test]
fn media_duration_handles_edge_cases() {
    assert_eq!(duration(0.0), "0:00");
    assert_eq!(duration(-5.0), "0:00");
    assert_eq!(duration(f64::NAN), "0:00");
    assert_eq!(duration(f64::INFINITY), "0:00");
    assert_eq!(duration(f64::NEG_INFINITY), "0:00");
    assert_eq!(duration(5.4), "0:05");
    assert_eq!(duration(59.6), "1:00");
    assert_eq!(duration(60.0), "1:00");
    assert_eq!(duration(3599.6), "1:00:00");
    assert_eq!(duration(3661.0), "1:01:01");
    assert!(duration(1e30).contains(':'));
}

#[test]
fn viewer_enhance_budget_and_highlight_validation_work() {
    assert_eq!(plan_enhance_block("unknown-lang-xyz", 10, 0), None);
    assert_eq!(
        plan_enhance_block("mermaid", DIAGRAM_SOURCE_MAX, 0),
        Some(EnhancePlan::Diagram)
    );
    assert_eq!(
        plan_enhance_block("MERMAID", DIAGRAM_SOURCE_MAX + 1, 0),
        Some(EnhancePlan::Skip("diagram source is too large"))
    );
    assert!(matches!(
        plan_enhance_block("rust", HIGHLIGHT_MAX, 0),
        Some(EnhancePlan::Highlight(_))
    ));
    assert_eq!(
        plan_enhance_block("rust", HIGHLIGHT_MAX + 1, 0),
        Some(EnhancePlan::Skip("code block is too large to highlight"))
    );
    assert_eq!(
        plan_enhance_block("rust", 16, MAX_ENHANCE_BLOCKS),
        Some(EnhancePlan::Skip("too many enhanced blocks in document"))
    );
    assert_eq!(
        plan_enhance_block("mermaid", 16, MAX_ENHANCE_BLOCKS),
        Some(EnhancePlan::Skip("too many enhanced blocks in document"))
    );

    assert!(validate_highlight_html("<span class=\"hl-keyword\">fn</span> main() &amp;").is_ok());
    assert!(validate_highlight_html("<img src=x onerror=alert(1)>").is_err());
    assert!(validate_highlight_html("<span class=\"hl-keyword\" onclick=\"x\">a</span>").is_err());
    assert!(validate_highlight_html("<span class=\"hl-keyword\">unclosed").is_err());

    assert_eq!(
        sanitize_archive_path("dir/\u{202E}file\x00.txt"),
        "dir/file.txt"
    );
}

#[test]
fn upload_percent_clamps_and_avoids_overflow() {
    assert_eq!(upload_percent(0, 0), 0);
    assert_eq!(upload_percent(50, 100), 50);
    assert_eq!(upload_percent(120, 100), 100);
    assert_eq!(upload_percent(u64::MAX, u64::MAX), 100);
    assert_eq!(upload_percent((u64::MAX - 1) / 2, u64::MAX - 1), 50);
}

#[test]
fn sidebar_badges_use_mic_and_phone_icons_for_voice_and_call() {
    assert_eq!(
        last_message_badge(&LastMessage {
            kind: LastMessageKind::Voice,
            outgoing: true,
            text: "0:14".to_string(),
        }),
        Some(KindBadge {
            icon: Some(Icon::Mic),
            label: "Voice message",
            class: "chat-kind-badge",
        })
    );
    assert_eq!(
        last_message_badge(&LastMessage {
            kind: LastMessageKind::Call,
            outgoing: false,
            text: "Video call · 4:12".to_string(),
        }),
        Some(KindBadge {
            icon: Some(Icon::Phone),
            label: "Call",
            class: "chat-kind-badge neutral",
        })
    );
}

#[test]
fn call_disabled_reason_gates_all_ineligible_states() {
    let supported = CallCapabilities {
        supported: true,
        transform_mode: TransformMode::ScriptTransform,
        screen_share_supported: true,
        can_set_audio_output: true,
        reason: None,
    };
    let unsupported = CallCapabilities {
        supported: false,
        transform_mode: TransformMode::Unsupported,
        screen_share_supported: false,
        can_set_audio_output: false,
        reason: Some("Missing RTCRtpScriptTransform".to_string()),
    };

    let ready = make_contact(9, "Alice");
    assert_eq!(call_disabled_reason(Some(&ready), false, &supported), None);
    assert_eq!(
        call_disabled_reason(Some(&ready), false, &unsupported),
        Some("Missing RTCRtpScriptTransform".to_string())
    );
    assert!(call_disabled_reason(Some(&ready), true, &supported).is_some());
    assert!(call_disabled_reason(None, false, &supported).is_some());

    let mut req = ready.clone();
    req.request = true;
    assert!(call_disabled_reason(Some(&req), false, &supported).is_some());

    let mut unsent = ready.clone();
    unsent.greeting_unsent = true;
    assert!(call_disabled_reason(Some(&unsent), false, &supported).is_some());

    let mut uncertain = ready.clone();
    uncertain.greeting_uncertain = true;
    assert!(call_disabled_reason(Some(&uncertain), false, &supported).is_some());

    let mut awaiting = ready.clone();
    awaiting.awaiting_acceptance = true;
    assert!(call_disabled_reason(Some(&awaiting), false, &supported).is_some());

    let mut alert = ready.clone();
    alert.alert = SecurityAlert::CertRevoked;
    assert!(call_disabled_reason(Some(&alert), false, &supported).is_some());

    let mut ended = ready.clone();
    ended.has_active_session = false;
    assert!(call_disabled_reason(Some(&ended), false, &supported).is_some());

    // Non-critical ManifestExpired does not disable calls.
    let mut expired = ready;
    expired.alert = SecurityAlert::ManifestExpired;
    assert_eq!(
        call_disabled_reason(Some(&expired), false, &supported),
        None
    );
}

#[test]
fn call_ui_labels_format_phases_devices_and_ice_types() {
    assert_eq!(call_phase_label(CallPhase::Calling, 0), "Calling…");
    assert_eq!(call_phase_label(CallPhase::Ringing, 0), "Ringing…");
    assert_eq!(call_phase_label(CallPhase::Connecting, 0), "Connecting…");
    assert_eq!(call_phase_label(CallPhase::Connected, 75), "1:15");
    assert_eq!(
        call_phase_label(CallPhase::Reconnecting, 75),
        "Reconnecting…"
    );
    assert_eq!(call_phase_label(CallPhase::Ended, 75), "Ended");

    assert_eq!(
        device_display_label(MediaDeviceKind::AudioInput, "  Built-in Mic ", 0),
        "Built-in Mic"
    );
    assert_eq!(
        device_display_label(MediaDeviceKind::AudioInput, "", 1),
        "Microphone 2"
    );
    assert_eq!(
        device_display_label(MediaDeviceKind::VideoInput, "   ", 0),
        "Camera 1"
    );
    assert_eq!(
        device_display_label(MediaDeviceKind::AudioOutput, "", 2),
        "Speaker 3"
    );

    assert_eq!(candidate_pair_label(""), "Negotiating…");
    assert_eq!(candidate_pair_label("relay/relay"), "relay/relay");

    // Incoming call popover mounts in strictly one active topmost layer (Viewer > Dialog > Root).
    assert_eq!(active_incoming_call_layer(false, false, false), None);
    assert_eq!(active_incoming_call_layer(false, true, true), None);
    assert_eq!(
        active_incoming_call_layer(true, false, false),
        Some(IncomingCallLayer::Root)
    );
    assert_eq!(
        active_incoming_call_layer(true, false, true),
        Some(IncomingCallLayer::Dialog)
    );
    assert_eq!(
        active_incoming_call_layer(true, true, false),
        Some(IncomingCallLayer::Viewer)
    );
    assert_eq!(
        active_incoming_call_layer(true, true, true),
        Some(IncomingCallLayer::Viewer)
    );

    // Device picker never defaults to blank when devices exist and falls back on unmatched IDs.
    let mics = vec![
        MediaDeviceInfo {
            device_id: "mic-1".to_string(),
            kind: MediaDeviceKind::AudioInput,
            label: "Built-in".to_string(),
        },
        MediaDeviceInfo {
            device_id: "mic-2".to_string(),
            kind: MediaDeviceKind::AudioInput,
            label: "USB".to_string(),
        },
    ];
    assert_eq!(resolved_device_selection(&[], None), "");
    assert_eq!(resolved_device_selection(&mics, None), "mic-1");
    assert_eq!(resolved_device_selection(&mics, Some("")), "mic-1");
    assert_eq!(resolved_device_selection(&mics, Some("missing")), "mic-1");
    assert_eq!(resolved_device_selection(&mics, Some("mic-2")), "mic-2");
}

#[test]
fn voice_helpers_handle_speeds_non_finite_durations_and_waveforms() {
    assert_eq!(next_playback_speed(1.0), 1.5);
    assert_eq!(next_playback_speed(1.5), 2.0);
    assert_eq!(next_playback_speed(2.0), 1.0);
    assert_eq!(format_playback_speed(1.0), "1×");
    assert_eq!(format_playback_speed(1.5), "1.5×");
    assert_eq!(format_playback_speed(2.0), "2×");

    // Chromium WebM blobs often report NaN/Infinity for audio.duration; fall back to duration_ms.
    assert!((effective_voice_duration_secs(f64::NAN, 14_200) - 14.2).abs() < 1e-6);
    assert!((effective_voice_duration_secs(f64::INFINITY, 8_000) - 8.0).abs() < 1e-6);
    assert!((effective_voice_duration_secs(12.5, 14_200) - 12.5).abs() < 1e-6);
    assert_eq!(effective_voice_duration_secs(f64::NAN, 0), 0.0);

    assert_eq!(voice_time_label(0.0, 14.0, false), "0:14");
    assert_eq!(voice_time_label(4.2, 14.0, true), "0:04 / 0:14");
    assert_eq!(voice_time_label(4.2, 14.0, false), "0:04 / 0:14");

    let mut live = vec![0u8; 4];
    push_live_level(&mut live, 80, 4);
    push_live_level(&mut live, 200, 4);
    assert_eq!(live, vec![0, 0, 80, 200]);

    let empty_rects = waveform_bar_rects(&[], 200.0, 32.0);
    assert_eq!(empty_rects.len(), 32);
    assert!(
        empty_rects
            .iter()
            .all(|b| b.height >= 3.0 && b.height <= 28.0)
    );

    let rects = waveform_bar_rects(&[0, 128, 255], 200.0, 32.0);
    assert_eq!(rects.len(), 3);
    assert!(rects[0].height < rects[1].height && rects[1].height < rects[2].height);
    assert!(rects[0].x < rects[1].x && rects[1].x < rects[2].x);
}

#[test]
fn call_flip_camera_visibility_mirroring_and_capability_gating() {
    // Flip camera requires active local video (including while simultaneously screen sharing)
    // plus either >=2 cameras or a touch device (iOS Safari may not enumerate multiple cameras
    // before permission).
    assert!(!should_show_flip_camera(false, false, 2, true));
    assert!(!should_show_flip_camera(false, true, 2, true));
    assert!(should_show_flip_camera(true, true, 2, true));
    assert!(should_show_flip_camera(true, true, 2, false));
    assert!(!should_show_flip_camera(true, false, 0, false));
    assert!(!should_show_flip_camera(true, false, 1, false));
    assert!(should_show_flip_camera(true, false, 2, false));
    assert!(should_show_flip_camera(true, false, 0, true));
    assert!(should_show_flip_camera(true, false, 1, true));

    // Accessible label tracks front <-> rear facing mode.
    assert_eq!(flip_camera_label("user", true), "Switch to rear camera");
    assert_eq!(
        flip_camera_label("environment", false),
        "Switch to front camera"
    );
    assert_eq!(
        flip_camera_label("ENVIRONMENT", true),
        "Switch to front camera"
    );
    assert_eq!(flip_camera_label("", false), "Switch to front camera");

    // Mirroring invariant: ONLY LocalCamera with local_video_mirrored == true gets mirrored.
    assert!(should_mirror_slot(Some(CallVideoSlot::LocalCamera), true));
    assert!(!should_mirror_slot(Some(CallVideoSlot::LocalCamera), false));
    assert!(!should_mirror_slot(Some(CallVideoSlot::LocalScreen), true));
    assert!(!should_mirror_slot(Some(CallVideoSlot::RemoteCamera), true));
    assert!(!should_mirror_slot(Some(CallVideoSlot::RemoteScreen), true));
    assert!(!should_mirror_slot(None, true));

    // Speaker selector is hidden whenever setSinkId is unsupported or no outputs exist.
    assert!(!should_show_speaker_picker(false, 2));
    assert!(!should_show_speaker_picker(true, 0));
    assert!(should_show_speaker_picker(true, 1));

    // Fullscreen toggle supports standard and Safari <16.4 webkit prefixes, and hides on iPhone.
    assert!(is_fullscreen_supported(true, false, true));
    assert!(is_fullscreen_supported(false, true, true));
    assert!(!is_fullscreen_supported(false, false, true));
    assert!(!is_fullscreen_supported(true, true, false));
}

#[test]
fn voice_mime_normalization_seek_readiness_and_autoplay_rejection() {
    assert_eq!(
        normalize_declared_voice_mime("audio/mp4; codecs=mp4a.40.2"),
        "audio/mp4"
    );
    assert_eq!(
        normalize_declared_voice_mime("audio/mp4; codecs=\"mp4a.40.2\""),
        "audio/mp4"
    );
    assert_eq!(normalize_declared_voice_mime("AUDIO/MP4"), "audio/mp4");
    assert_eq!(normalize_declared_voice_mime("audio/x-m4a"), "audio/mp4");
    assert_eq!(normalize_declared_voice_mime("video/mp4"), "audio/mp4");
    assert_eq!(
        normalize_declared_voice_mime("VIDEO/MP4; codecs=mp4a.40.2"),
        "audio/mp4"
    );
    assert_eq!(
        normalize_declared_voice_mime("audio/ogg; codecs=opus"),
        "audio/ogg"
    );
    assert_eq!(
        normalize_declared_voice_mime("audio/webm; codecs=opus"),
        "audio/webm"
    );
    assert_eq!(normalize_declared_voice_mime("audio/mpeg"), "audio/mpeg");
    assert_eq!(
        normalize_declared_voice_mime("audio/wav; charset=binary"),
        "audio/wav"
    );
    assert_eq!(normalize_declared_voice_mime(""), "audio/webm");
    assert_eq!(
        normalize_declared_voice_mime("application/octet-stream"),
        "audio/webm"
    );

    assert!(!can_seek_audio_ready_state(0));
    assert!(can_seek_audio_ready_state(1));
    assert!(can_seek_audio_ready_state(4));

    assert_eq!(voice_play_rejection_message("AbortError"), None);
    assert_eq!(
        voice_play_rejection_message("NotAllowedError"),
        Some("Tap again to play")
    );
    assert_eq!(
        voice_play_rejection_message("NotSupportedError"),
        Some("Could not play voice message.")
    );
    assert_eq!(
        voice_play_rejection_message(""),
        Some("Could not play voice message.")
    );
}

#[test]
fn composer_touch_enter_gating_and_enterkeyhint() {
    assert!(should_autofocus_composer(false, false));
    assert_eq!(composer_enterkeyhint(false, false), "send");

    assert!(!should_autofocus_composer(true, false));
    assert_eq!(composer_enterkeyhint(true, false), "enter");

    assert!(!should_autofocus_composer(false, true));
    assert_eq!(composer_enterkeyhint(false, true), "enter");

    assert!(!should_autofocus_composer(true, true));
    assert_eq!(composer_enterkeyhint(true, true), "enter");
}

#[test]
fn call_media_controls_gate_pre_connect_and_cross_disable_camera_busy() {
    for pre_or_non_connected in [
        CallPhase::Calling,
        CallPhase::Ringing,
        CallPhase::Connecting,
        CallPhase::Reconnecting,
        CallPhase::Ended,
    ] {
        assert!(!can_toggle_call_media(pre_or_non_connected));
        // Turning camera ON (`video_enabled == false`) is strictly gated on Connected.
        assert!(is_camera_control_disabled(
            pre_or_non_connected,
            false,
            true,
            false,
            false,
            false
        ));
        assert!(is_flip_camera_disabled(
            pre_or_non_connected,
            true,
            false,
            false,
            false
        ));
        assert!(is_screen_share_disabled(pre_or_non_connected, true, false));
        assert!(is_rekey_button_disabled(pre_or_non_connected, false, false));
    }

    // Turning camera OFF (`video_enabled == true`) needs no renegotiation and is permitted during
    // Calling/Ringing/Connecting/Connected/Reconnecting once `media_ready == true`, never when
    // `!media_ready` or `Ended`.
    for active_phase in [
        CallPhase::Calling,
        CallPhase::Ringing,
        CallPhase::Connecting,
        CallPhase::Connected,
        CallPhase::Reconnecting,
    ] {
        assert!(
            !is_camera_control_disabled(active_phase, true, true, false, false, false),
            "turning camera OFF should be allowed in {active_phase:?} once media_ready"
        );
        assert!(
            is_camera_control_disabled(active_phase, true, false, false, false, false),
            "turning camera OFF must stay disabled while !media_ready in {active_phase:?}"
        );
    }
    assert!(is_camera_control_disabled(
        CallPhase::Ended,
        true,
        true,
        false,
        false,
        false
    ));

    // Device pickers stay disabled until initial `start_local_media` completes (`media_ready`).
    assert!(is_device_picker_disabled(false, false));
    assert!(is_device_picker_disabled(false, true));
    assert!(is_device_picker_disabled(true, true));
    assert!(!is_device_picker_disabled(true, false));

    // Rekey button stays disabled while `rekey_in_flight` even after `rekey_busy` clears.
    assert!(!is_rekey_button_disabled(
        CallPhase::Connected,
        false,
        false
    ));
    assert!(is_rekey_button_disabled(CallPhase::Connected, true, false));
    assert!(is_rekey_button_disabled(CallPhase::Connected, false, true));
    assert!(is_rekey_button_disabled(CallPhase::Connected, true, true));

    assert!(can_toggle_call_media(CallPhase::Connected));
    assert!(!is_screen_share_disabled(CallPhase::Connected, true, false));
    assert!(is_screen_share_disabled(CallPhase::Connected, false, false));
    assert!(is_screen_share_disabled(CallPhase::Connected, true, true));

    // Shared `camera_busy` cross-disables camera toggle, flip button, and camera picker whenever
    // any camera transition (`video_busy`, `flip_busy`, or `device_busy`) is in flight.
    for v in [false, true] {
        for f in [false, true] {
            for d in [false, true] {
                let expected = v || f || d;
                assert_eq!(is_camera_busy(v, f, d), expected);
                assert_eq!(
                    is_camera_control_disabled(CallPhase::Connected, false, true, v, f, d),
                    expected
                );
                assert_eq!(
                    is_camera_control_disabled(CallPhase::Connected, true, true, v, f, d),
                    expected
                );
                assert_eq!(
                    is_flip_camera_disabled(CallPhase::Connected, true, v, f, d),
                    expected
                );
            }
        }
    }
}

#[test]
fn voice_waveform_pointer_state_separates_mouse_scrub_touch_scroll_and_clean_tap() {
    assert_eq!(TOUCH_SCRUB_THRESHOLD_PX, 8.0);

    // Stylus (`"pen"`) and `"touch"` (anything non-`"mouse"`) use the touch-like scroll/tap state
    // machine so vertical `pan-y` pen scrolls never jump the playhead.
    assert!(!is_touch_like_pointer_type("mouse"));
    assert!(!is_touch_like_pointer_type("MOUSE"));
    assert!(is_touch_like_pointer_type("touch"));
    assert!(is_touch_like_pointer_type("TOUCH"));
    assert!(is_touch_like_pointer_type("pen"));
    assert!(is_touch_like_pointer_type("PEN"));
    assert!(is_touch_like_pointer_type(""));

    // Pen vertical scroll does not seek on pointerdown and aborts cleanly on vertical drag.
    let mut pen = WaveformPointerState::Idle;
    let pen_is_touch = is_touch_like_pointer_type("pen");
    assert_eq!(
        pen.on_pointerdown(30, pen_is_touch, true, 100.0, 40.0),
        WaveformPointerAction::None
    );
    assert_eq!(
        pen.on_pointermove(30, 101.0, 52.0),
        WaveformPointerAction::None
    );
    assert_eq!(pen, WaveformPointerState::Idle);
    assert_eq!(
        pen.on_pointerup(30, 101.0, 52.0),
        WaveformPointerAction::None
    );
    // Pen clean tap (< 8 px) seeks once on pointerup.
    assert_eq!(
        pen.on_pointerdown(31, pen_is_touch, true, 100.0, 40.0),
        WaveformPointerAction::None
    );
    assert_eq!(
        pen.on_pointerup(31, 102.0, 41.0),
        WaveformPointerAction::TapSeek
    );

    // Mouse: immediate click-and-drag seek with capture on pointerdown.
    let mut mouse = WaveformPointerState::Idle;
    assert_eq!(
        mouse.on_pointerdown(1, false, true, 50.0, 20.0),
        WaveformPointerAction::BeginScrubAndSeek
    );
    assert!(mouse.is_scrubbing());
    assert_eq!(
        mouse.on_pointermove(1, 80.0, 20.0),
        WaveformPointerAction::Seek
    );
    // Captured pointer keeps scrubbing across pointerleave.
    mouse.on_pointerleave(1, true);
    assert!(mouse.is_scrubbing());
    assert_eq!(
        mouse.on_pointerup(1, 80.0, 20.0),
        WaveformPointerAction::ReleaseCapture
    );
    assert!(!mouse.is_scrubbing());

    // Uncaptured pointerleave clears active state.
    assert_eq!(
        mouse.on_pointerdown(2, false, true, 40.0, 10.0),
        WaveformPointerAction::BeginScrubAndSeek
    );
    mouse.on_pointerleave(2, false);
    assert!(!mouse.is_scrubbing());

    // Touch clean tap (< 8 px): no seek on pointerdown, seeks once on pointerup.
    let mut tap = WaveformPointerState::Idle;
    assert_eq!(
        tap.on_pointerdown(10, true, true, 100.0, 40.0),
        WaveformPointerAction::None
    );
    assert!(!tap.is_scrubbing());
    assert_eq!(
        tap.on_pointermove(10, 104.0, 43.0),
        WaveformPointerAction::None
    );
    assert!(!tap.is_scrubbing());
    assert_eq!(
        tap.on_pointerup(10, 104.0, 43.0),
        WaveformPointerAction::TapSeek
    );
    assert_eq!(tap, WaveformPointerState::Idle);

    // Touch horizontal scrub: waits until |dx| > 8.0 && |dx| >= |dy|, then captures & seeks.
    let mut scrub = WaveformPointerState::Idle;
    assert_eq!(
        scrub.on_pointerdown(11, true, true, 100.0, 40.0),
        WaveformPointerAction::None
    );
    // Exactly 8.0 px does not commit yet.
    assert_eq!(
        scrub.on_pointermove(11, 108.0, 40.0),
        WaveformPointerAction::None
    );
    assert!(!scrub.is_scrubbing());
    // Diagonal with |dx| > 8.0 and |dx| == |dy| commits to horizontal scrub.
    assert_eq!(
        scrub.on_pointermove(11, 91.0, 49.0),
        WaveformPointerAction::BeginScrubAndSeek
    );
    assert!(scrub.is_scrubbing());
    assert_eq!(
        scrub.on_pointermove(11, 70.0, 50.0),
        WaveformPointerAction::Seek
    );
    // Secondary touch finger is ignored while primary finger scrubs.
    assert_eq!(
        scrub.on_pointerdown(12, true, false, 200.0, 40.0),
        WaveformPointerAction::None
    );
    assert_eq!(
        scrub.on_pointermove(12, 220.0, 40.0),
        WaveformPointerAction::None
    );
    assert_eq!(
        scrub.on_pointerup(12, 220.0, 40.0),
        WaveformPointerAction::None
    );
    assert!(scrub.is_scrubbing());
    assert_eq!(
        scrub.on_pointerup(11, 70.0, 50.0),
        WaveformPointerAction::ReleaseCapture
    );
    assert_eq!(scrub, WaveformPointerState::Idle);

    // Touch vertical scroll cancelled by browser (`pointercancel`): aborts cleanly without seeking.
    let mut scroll_cancel = WaveformPointerState::Idle;
    assert_eq!(
        scroll_cancel.on_pointerdown(20, true, true, 100.0, 40.0),
        WaveformPointerAction::None
    );
    assert_eq!(
        scroll_cancel.on_pointermove(20, 102.0, 46.0),
        WaveformPointerAction::None
    );
    assert_eq!(
        scroll_cancel.on_pointercancel(20),
        WaveformPointerAction::None
    );
    assert_eq!(scroll_cancel, WaveformPointerState::Idle);
    assert_eq!(
        scroll_cancel.on_pointerup(20, 102.0, 46.0),
        WaveformPointerAction::None
    );

    // Touch vertical drag at scroll boundary (no `pointercancel` from browser): aborts on vertical
    // move so lifting the finger never triggers a spurious tap seek.
    let mut scroll_boundary = WaveformPointerState::Idle;
    assert_eq!(
        scroll_boundary.on_pointerdown(21, true, true, 100.0, 40.0),
        WaveformPointerAction::None
    );
    assert_eq!(
        scroll_boundary.on_pointermove(21, 102.0, 50.0),
        WaveformPointerAction::None
    );
    assert_eq!(scroll_boundary, WaveformPointerState::Idle);
    assert_eq!(
        scroll_boundary.on_pointerup(21, 100.0, 40.0),
        WaveformPointerAction::None
    );

    // Direct pointerup >= 8 px away without intermediate move is not a clean tap.
    let mut flick = WaveformPointerState::Idle;
    assert_eq!(
        flick.on_pointerdown(22, true, true, 100.0, 40.0),
        WaveformPointerAction::None
    );
    assert_eq!(
        flick.on_pointerup(22, 100.0, 48.0),
        WaveformPointerAction::None
    );
    assert_eq!(flick, WaveformPointerState::Idle);

    // Pointercancel during an active scrub releases capture cleanly without seeking.
    let mut scrub_cancel = WaveformPointerState::Idle;
    assert_eq!(
        scrub_cancel.on_pointerdown(23, false, true, 50.0, 20.0),
        WaveformPointerAction::BeginScrubAndSeek
    );
    assert_eq!(
        scrub_cancel.on_pointercancel(23),
        WaveformPointerAction::ReleaseCapture
    );
    assert_eq!(scrub_cancel, WaveformPointerState::Idle);
}

#[test]
fn call_video_layout_routes_dual_streams_swaps_and_enforces_disjointness() {
    // 1. Remote camera + local camera (standard 1:1 video call).
    let cam_only = resolve_call_video_layout(CallVideoInputs {
        has_remote_video: true,
        remote_video_enabled: true,
        local_video_enabled: true,
        ..Default::default()
    });
    assert_eq!(cam_only.main, Some(CallVideoSlot::RemoteCamera));
    assert_eq!(cam_only.remote_secondary, None);
    assert_eq!(cam_only.local_pip, Some(CallVideoSlot::LocalCamera));
    assert_eq!(cam_only.local_screen_pip, None);
    assert_eq!(cam_only.effective_focus, None);
    assert_eq!(
        cam_only.element_for(CallVideoSlot::RemoteCamera),
        Some("call-remote-video")
    );
    assert_eq!(
        cam_only.element_for(CallVideoSlot::LocalCamera),
        Some("call-local-video")
    );

    // 2. Remote screen + remote camera simultaneous: screen defaults to main, camera to secondary.
    let dual_remote = resolve_call_video_layout(CallVideoInputs {
        has_remote_video: true,
        remote_video_enabled: true,
        has_remote_screen: true,
        remote_screen_sharing: true,
        local_video_enabled: true,
        ..Default::default()
    });
    assert_eq!(dual_remote.main, Some(CallVideoSlot::RemoteScreen));
    assert_eq!(
        dual_remote.remote_secondary,
        Some(CallVideoSlot::RemoteCamera)
    );
    assert_eq!(dual_remote.local_pip, Some(CallVideoSlot::LocalCamera));
    assert_eq!(dual_remote.local_screen_pip, None);
    assert_eq!(
        dual_remote.element_for(CallVideoSlot::RemoteScreen),
        Some("call-remote-video")
    );
    assert_eq!(
        dual_remote.element_for(CallVideoSlot::RemoteCamera),
        Some("call-remote-secondary-video")
    );

    // 3. User tap-to-swap puts RemoteCamera on main and moves RemoteScreen to secondary tile.
    let swapped_remote = resolve_call_video_layout(CallVideoInputs {
        has_remote_video: true,
        remote_video_enabled: true,
        has_remote_screen: true,
        remote_screen_sharing: true,
        local_video_enabled: true,
        focused_slot: Some(CallVideoSlot::RemoteCamera),
        ..Default::default()
    });
    assert_eq!(swapped_remote.main, Some(CallVideoSlot::RemoteCamera));
    assert_eq!(
        swapped_remote.remote_secondary,
        Some(CallVideoSlot::RemoteScreen)
    );
    assert_eq!(
        swapped_remote.effective_focus,
        Some(CallVideoSlot::RemoteCamera)
    );

    // 4. User tap-to-swap puts LocalCamera on main (mirrored) and moves RemoteCamera to secondary.
    let swapped_local = resolve_call_video_layout(CallVideoInputs {
        has_remote_video: true,
        remote_video_enabled: true,
        local_video_enabled: true,
        focused_slot: Some(CallVideoSlot::LocalCamera),
        ..Default::default()
    });
    assert_eq!(swapped_local.main, Some(CallVideoSlot::LocalCamera));
    assert_eq!(
        swapped_local.remote_secondary,
        Some(CallVideoSlot::RemoteCamera)
    );
    assert_eq!(swapped_local.local_pip, None);
    assert!(should_mirror_slot(swapped_local.main, true));
    assert!(!should_mirror_slot(swapped_local.remote_secondary, true));

    // 5. Auto fallback when swapped stream stops: focused LocalCamera turned off -> RemoteCamera.
    let fallback = resolve_call_video_layout(CallVideoInputs {
        has_remote_video: true,
        remote_video_enabled: true,
        local_video_enabled: false,
        focused_slot: Some(CallVideoSlot::LocalCamera),
        ..Default::default()
    });
    assert_eq!(fallback.main, Some(CallVideoSlot::RemoteCamera));
    assert_eq!(fallback.remote_secondary, None);
    assert_eq!(fallback.effective_focus, None);

    // 6. Local camera + local screen simultaneous (with remote camera): sharer sees both own tiles.
    let local_dual = resolve_call_video_layout(CallVideoInputs {
        has_remote_video: true,
        remote_video_enabled: true,
        local_video_enabled: true,
        local_screen_sharing: true,
        ..Default::default()
    });
    assert_eq!(local_dual.main, Some(CallVideoSlot::RemoteCamera));
    assert_eq!(local_dual.local_pip, Some(CallVideoSlot::LocalCamera));
    assert_eq!(
        local_dual.local_screen_pip,
        Some(CallVideoSlot::LocalScreen)
    );
    assert!(should_mirror_slot(local_dual.local_pip, true));
    assert!(!should_mirror_slot(local_dual.local_screen_pip, true));

    // 7. Local camera + local screen when remote has NO video: LocalScreen takes main stage.
    let local_screen_main = resolve_call_video_layout(CallVideoInputs {
        local_video_enabled: true,
        local_screen_sharing: true,
        ..Default::default()
    });
    assert_eq!(local_screen_main.main, Some(CallVideoSlot::LocalScreen));
    assert_eq!(
        local_screen_main.local_pip,
        Some(CallVideoSlot::LocalCamera)
    );
    assert_eq!(local_screen_main.local_screen_pip, None);

    // 8. Local screen only (camera off) with remote video: LocalScreen uses local_pip slot.
    let local_screen_pip_only = resolve_call_video_layout(CallVideoInputs {
        has_remote_video: true,
        remote_video_enabled: true,
        local_video_enabled: false,
        local_screen_sharing: true,
        ..Default::default()
    });
    assert_eq!(
        local_screen_pip_only.local_pip,
        Some(CallVideoSlot::LocalScreen)
    );
    assert_eq!(local_screen_pip_only.local_screen_pip, None);
    assert!(!should_mirror_slot(local_screen_pip_only.local_pip, true));

    // 9. All 4 streams simultaneously map to 4 distinct DOM `<video>` elements.
    let all_four = resolve_call_video_layout(CallVideoInputs {
        has_remote_video: true,
        remote_video_enabled: true,
        has_remote_screen: true,
        remote_screen_sharing: true,
        local_video_enabled: true,
        local_screen_sharing: true,
        focused_slot: None,
    });
    assert_eq!(
        all_four.element_for(CallVideoSlot::RemoteScreen),
        Some("call-remote-video")
    );
    assert_eq!(
        all_four.element_for(CallVideoSlot::RemoteCamera),
        Some("call-remote-secondary-video")
    );
    assert_eq!(
        all_four.element_for(CallVideoSlot::LocalCamera),
        Some("call-local-video")
    );
    assert_eq!(
        all_four.element_for(CallVideoSlot::LocalScreen),
        Some("call-local-screen-video")
    );

    // 10. Exhaustive disjointness invariant across all 80 stream + focus combinations.
    for rem_cam in [false, true] {
        for rem_scr in [false, true] {
            for loc_cam in [false, true] {
                for loc_scr in [false, true] {
                    for focus in [
                        None,
                        Some(CallVideoSlot::RemoteCamera),
                        Some(CallVideoSlot::RemoteScreen),
                        Some(CallVideoSlot::LocalCamera),
                        Some(CallVideoSlot::LocalScreen),
                    ] {
                        let l = resolve_call_video_layout(CallVideoInputs {
                            has_remote_video: rem_cam,
                            remote_video_enabled: rem_cam,
                            has_remote_screen: rem_scr,
                            remote_screen_sharing: rem_scr,
                            local_video_enabled: loc_cam,
                            local_screen_sharing: loc_scr,
                            focused_slot: focus,
                        });
                        let slots: Vec<_> =
                            [l.main, l.remote_secondary, l.local_pip, l.local_screen_pip]
                                .into_iter()
                                .flatten()
                                .collect();
                        for (i, a) in slots.iter().enumerate() {
                            for b in &slots[i + 1..] {
                                assert_ne!(a, b, "duplicate slot {a:?} in {l:?}");
                            }
                        }
                    }
                }
            }
        }
    }

    // Minimized PiP prefers RemoteScreen over RemoteCamera.
    assert_eq!(
        resolve_minimized_video_slot(false, false, false, false),
        None
    );
    assert_eq!(
        resolve_minimized_video_slot(true, true, false, false),
        Some(CallVideoSlot::RemoteCamera)
    );
    assert_eq!(
        resolve_minimized_video_slot(true, true, true, true),
        Some(CallVideoSlot::RemoteScreen)
    );
    assert_eq!(resolve_minimized_video_slot(true, false, true, false), None);

    // Local screen-share audio pill text.
    assert_eq!(local_share_pill_label(false, false), None);
    assert_eq!(local_share_pill_label(false, true), None);
    assert_eq!(local_share_pill_label(true, false), Some("Sharing screen"));
    assert_eq!(
        local_share_pill_label(true, true),
        Some("Sharing screen + audio")
    );
}

#[test]
fn pip_drag_state_quantization_threshold_and_size_cycling() {
    assert_eq!(PIP_GRID_STEPS, 50);
    assert_eq!(PIP_DRAG_THRESHOLD_PX, 8.0);

    // Quantization bounds `0..=50`, clamping, midpoint, degenerate span, and non-finite guards.
    assert_eq!(quantize_pip_step(0.0, 10.0, 110.0), 0);
    assert_eq!(quantize_pip_step(10.0, 10.0, 110.0), 0);
    assert_eq!(quantize_pip_step(60.0, 10.0, 110.0), 25);
    assert_eq!(quantize_pip_step(110.0, 10.0, 110.0), 50);
    assert_eq!(quantize_pip_step(500.0, 10.0, 110.0), 50);
    assert_eq!(quantize_pip_step(50.0, 100.0, 100.0), 25);
    assert_eq!(quantize_pip_step(50.0, 120.0, 80.0), 25);
    assert_eq!(quantize_pip_step(f64::NAN, 0.0, 100.0), 50);

    // Size cycling: md -> lg -> sm -> md.
    assert_eq!(PipSize::default(), PipSize::Md);
    assert_eq!(PipSize::Md.as_attr(), "md");
    assert_eq!(PipSize::Md.next(), PipSize::Lg);
    assert_eq!(PipSize::Lg.as_attr(), "lg");
    assert_eq!(PipSize::Lg.next(), PipSize::Sm);
    assert_eq!(PipSize::Sm.as_attr(), "sm");
    assert_eq!(PipSize::Sm.next(), PipSize::Md);

    let bounds = PipBounds {
        min_x: 0.0,
        max_x: 1000.0,
        min_y: 0.0,
        max_y: 500.0,
    };

    // Clean click (movement <= 8 px) never enters Dragging and returns Click on pointerup.
    let mut click = PipDragState::Idle;
    assert_eq!(
        click.on_pointerdown(1, true, 0, 500.0, 250.0, 500.0, 250.0, bounds),
        PipDragAction::None
    );
    assert_eq!(click.active_pointer_id(), Some(1));
    // Exactly 8.0 px horizontally stays Pending.
    assert_eq!(
        click.on_pointermove(1, 1, 508.0, 250.0),
        PipDragAction::None
    );
    assert!(!click.is_dragging());
    assert_eq!(click.on_pointerup(1, 505.0, 252.0), PipDragAction::Click);
    assert_eq!(click, PipDragState::Idle);

    // Drag (> 8 px) transitions to Dragging with quantized coordinates and ends cleanly.
    let mut drag = PipDragState::Idle;
    // Non-primary pointer and non-left mouse button are ignored.
    assert_eq!(
        drag.on_pointerdown(2, false, 0, 100.0, 100.0, 100.0, 100.0, bounds),
        PipDragAction::None
    );
    assert_eq!(
        drag.on_pointerdown(2, true, 2, 100.0, 100.0, 100.0, 100.0, bounds),
        PipDragAction::None
    );
    assert_eq!(
        drag.on_pointerdown(3, true, 0, 100.0, 100.0, 100.0, 100.0, bounds),
        PipDragAction::None
    );
    // Move +100 px right, +150 px down -> target (200, 250) -> (10, 25).
    assert_eq!(
        drag.on_pointermove(3, 1, 200.0, 250.0),
        PipDragAction::StartDrag { x: 10, y: 25 }
    );
    assert!(drag.is_dragging());
    // Secondary pointer ignored while active drag runs.
    assert_eq!(drag.on_pointermove(4, 1, 900.0, 400.0), PipDragAction::None);
    assert_eq!(drag.on_pointerup(4, 900.0, 400.0), PipDragAction::None);
    // Continue moving past top-right edge clamps cleanly to (50, 0).
    assert_eq!(
        drag.on_pointermove(3, 1, 1500.0, -50.0),
        PipDragAction::Move { x: 50, y: 0 }
    );
    assert_eq!(drag.on_pointerup(3, 1500.0, -50.0), PipDragAction::EndDrag);
    assert!(!drag.is_dragging());

    // Pointercancel during active drag ends cleanly.
    let mut cancel = PipDragState::Idle;
    assert_eq!(
        cancel.on_pointerdown(5, true, 0, 500.0, 250.0, 500.0, 250.0, bounds),
        PipDragAction::None
    );
    assert_eq!(
        cancel.on_pointermove(5, 1, 520.0, 250.0),
        PipDragAction::StartDrag { x: 26, y: 25 }
    );
    assert_eq!(cancel.on_pointercancel(5), PipDragAction::EndDrag);
    assert_eq!(cancel, PipDragState::Idle);

    // `lostpointercapture` cancels both Pending and Dragging states cleanly.
    let mut lost_pending = PipDragState::Idle;
    assert_eq!(
        lost_pending.on_pointerdown(6, true, 0, 100.0, 100.0, 100.0, 100.0, bounds),
        PipDragAction::None
    );
    assert_eq!(lost_pending.on_lostpointercapture(6), PipDragAction::None);
    assert_eq!(lost_pending, PipDragState::Idle);

    let mut lost_drag = PipDragState::Idle;
    assert_eq!(
        lost_drag.on_pointerdown(7, true, 0, 100.0, 100.0, 100.0, 100.0, bounds),
        PipDragAction::None
    );
    assert_eq!(
        lost_drag.on_pointermove(7, 1, 140.0, 100.0),
        PipDragAction::StartDrag { x: 7, y: 10 }
    );
    assert_eq!(lost_drag.on_lostpointercapture(7), PipDragAction::EndDrag);
    assert_eq!(lost_drag, PipDragState::Idle);

    // Mouse released outside viewport (`buttons == 0` on subsequent pointermove) cancels immediately
    // from both Pending and Dragging so hovering later never sticks the PiP to the cursor.
    let mut stuck_pending = PipDragState::Idle;
    assert_eq!(
        stuck_pending.on_pointerdown(8, true, 0, 100.0, 100.0, 100.0, 100.0, bounds),
        PipDragAction::None
    );
    assert_eq!(
        stuck_pending.on_pointermove(8, 0, 250.0, 250.0),
        PipDragAction::None
    );
    assert_eq!(stuck_pending, PipDragState::Idle);

    let mut stuck_drag = PipDragState::Idle;
    assert_eq!(
        stuck_drag.on_pointerdown(9, true, 0, 100.0, 100.0, 100.0, 100.0, bounds),
        PipDragAction::None
    );
    assert_eq!(
        stuck_drag.on_pointermove(9, 1, 130.0, 100.0),
        PipDragAction::StartDrag { x: 7, y: 10 }
    );
    assert_eq!(
        stuck_drag.on_pointermove(9, 0, 250.0, 250.0),
        PipDragAction::EndDrag
    );
    assert_eq!(stuck_drag, PipDragState::Idle);

    // Tile-hide `reset()` clears Pending (returns false) and Dragging (returns true).
    let mut hidden_pending = PipDragState::Idle;
    hidden_pending.on_pointerdown(10, true, 0, 100.0, 100.0, 100.0, 100.0, bounds);
    assert!(!hidden_pending.reset());
    assert_eq!(hidden_pending, PipDragState::Idle);

    let mut hidden_drag = PipDragState::Idle;
    hidden_drag.on_pointerdown(11, true, 0, 100.0, 100.0, 100.0, 100.0, bounds);
    assert!(matches!(
        hidden_drag.on_pointermove(11, 1, 140.0, 100.0),
        PipDragAction::StartDrag { .. }
    ));
    assert!(hidden_drag.reset());
    assert_eq!(hidden_drag, PipDragState::Idle);

    // Resolved CSS pixel parser accepts finite non-negative px lengths and rejects uncomputed calc().
    assert_eq!(parse_css_px("16px"), Some(16.0));
    assert_eq!(parse_css_px(" 63.5px "), Some(63.5));
    assert_eq!(parse_css_px("0px"), Some(0.0));
    assert_eq!(parse_css_px("calc(16px + env(safe-area-inset-left))"), None);
    assert_eq!(parse_css_px("-4px"), None);
    assert_eq!(parse_css_px(""), None);
}

#[test]
fn call_shortcuts_auto_hide_fit_and_unread_badge_helpers() {
    // Shortcut key mapping (M/V/S/F/Space/Escape) ignores key repeats for toggles and PTT.
    assert_eq!(
        map_call_shortcut_key("Escape", false),
        Some(CallShortcutAction::CloseDrawer)
    );
    assert_eq!(
        map_call_shortcut_key("m", false),
        Some(CallShortcutAction::ToggleMute)
    );
    assert_eq!(
        map_call_shortcut_key("M", false),
        Some(CallShortcutAction::ToggleMute)
    );
    assert_eq!(map_call_shortcut_key("m", true), None);
    assert_eq!(
        map_call_shortcut_key("v", false),
        Some(CallShortcutAction::ToggleCamera)
    );
    assert_eq!(
        map_call_shortcut_key("V", false),
        Some(CallShortcutAction::ToggleCamera)
    );
    assert_eq!(
        map_call_shortcut_key("s", false),
        Some(CallShortcutAction::ToggleScreenShare)
    );
    assert_eq!(
        map_call_shortcut_key("S", false),
        Some(CallShortcutAction::ToggleScreenShare)
    );
    assert_eq!(
        map_call_shortcut_key("f", false),
        Some(CallShortcutAction::ToggleFullscreen)
    );
    assert_eq!(
        map_call_shortcut_key("F", false),
        Some(CallShortcutAction::ToggleFullscreen)
    );
    assert_eq!(
        map_call_shortcut_key(" ", false),
        Some(CallShortcutAction::PushToTalkDown)
    );
    assert_eq!(map_call_shortcut_key(" ", true), None);
    assert_eq!(map_call_shortcut_key("x", false), None);

    // Shortcut ignore rules: modals, modifiers, form inputs, contenteditable, and Space on buttons.
    assert!(!should_ignore_call_shortcut(
        "m",
        false,
        false,
        false,
        false,
        Some("DIV"),
        false,
        true,
        false
    ));
    assert!(should_ignore_call_shortcut(
        "m",
        true,
        false,
        false,
        false,
        Some("DIV"),
        false,
        true,
        false
    ));
    assert!(should_ignore_call_shortcut(
        "m",
        false,
        true,
        false,
        false,
        Some("DIV"),
        false,
        true,
        false
    ));
    assert!(should_ignore_call_shortcut(
        "m",
        false,
        false,
        true,
        false,
        Some("DIV"),
        false,
        true,
        false
    ));
    assert!(should_ignore_call_shortcut(
        "m",
        false,
        false,
        false,
        true,
        Some("DIV"),
        false,
        true,
        false
    ));
    for editable_tag in ["INPUT", "TEXTAREA", "SELECT", "input"] {
        assert!(should_ignore_call_shortcut(
            "m",
            false,
            false,
            false,
            false,
            Some(editable_tag),
            false,
            true,
            true
        ));
        assert!(should_ignore_call_shortcut(
            " ",
            false,
            false,
            false,
            false,
            Some(editable_tag),
            false,
            true,
            true
        ));
    }
    assert!(should_ignore_call_shortcut(
        "v",
        false,
        false,
        false,
        false,
        Some("DIV"),
        true,
        true,
        true
    ));
    assert!(should_ignore_call_shortcut(
        " ",
        false,
        false,
        false,
        false,
        Some("DIV"),
        true,
        true,
        true
    ));
    // Space on focused `<button>` inside `.call-overlay` triggers PTT when muted (or PTT active),
    // preventing sticky unmute / accidental hangup on keyup; when unmuted or outside `.call-overlay`,
    // normal button activation is preserved.
    assert!(!should_ignore_call_shortcut(
        " ",
        false,
        false,
        false,
        false,
        Some("BUTTON"),
        false,
        true,
        true
    ));
    assert!(should_ignore_call_shortcut(
        " ",
        false,
        false,
        false,
        false,
        Some("BUTTON"),
        false,
        true,
        false
    ));
    assert!(should_ignore_call_shortcut(
        " ",
        false,
        false,
        false,
        false,
        Some("BUTTON"),
        false,
        false,
        true
    ));
    assert!(should_ignore_call_shortcut(
        " ",
        false,
        false,
        false,
        false,
        Some("A"),
        false,
        true,
        true
    ));
    assert!(should_ignore_call_shortcut(
        " ",
        false,
        false,
        false,
        false,
        Some("SUMMARY"),
        false,
        true,
        true
    ));
    assert!(!should_ignore_call_shortcut(
        "m",
        false,
        false,
        false,
        false,
        Some("BUTTON"),
        false,
        true,
        false
    ));

    // Video fit auto-default: contain for screen shares, cover for camera, override honored.
    assert!(resolve_video_fit_contain(
        Some(CallVideoSlot::RemoteScreen),
        None
    ));
    assert!(resolve_video_fit_contain(
        Some(CallVideoSlot::LocalScreen),
        None
    ));
    assert!(!resolve_video_fit_contain(
        Some(CallVideoSlot::RemoteCamera),
        None
    ));
    assert!(!resolve_video_fit_contain(
        Some(CallVideoSlot::LocalCamera),
        None
    ));
    assert!(!resolve_video_fit_contain(None, None));
    assert!(resolve_video_fit_contain(
        Some(CallVideoSlot::RemoteCamera),
        Some(true)
    ));
    assert!(!resolve_video_fit_contain(
        Some(CallVideoSlot::RemoteScreen),
        Some(false)
    ));

    // Auto-hide chrome eligibility gates.
    assert!(can_auto_hide_call_chrome(
        CallPhase::Connected,
        true,
        false,
        false,
        false,
        false,
        false,
        false
    ));
    assert!(!can_auto_hide_call_chrome(
        CallPhase::Connecting,
        true,
        false,
        false,
        false,
        false,
        false,
        false
    ));
    assert!(!can_auto_hide_call_chrome(
        CallPhase::Connected,
        false,
        false,
        false,
        false,
        false,
        false,
        false
    ));
    assert!(!can_auto_hide_call_chrome(
        CallPhase::Connected,
        true,
        true,
        false,
        false,
        false,
        false,
        false
    ));
    assert!(!can_auto_hide_call_chrome(
        CallPhase::Connected,
        true,
        false,
        true,
        false,
        false,
        false,
        false
    ));
    assert!(!can_auto_hide_call_chrome(
        CallPhase::Connected,
        true,
        false,
        false,
        true,
        false,
        false,
        false
    ));
    assert!(!can_auto_hide_call_chrome(
        CallPhase::Connected,
        true,
        false,
        false,
        false,
        true,
        false,
        false
    ));
    assert!(!can_auto_hide_call_chrome(
        CallPhase::Connected,
        true,
        false,
        false,
        false,
        false,
        true,
        false
    ));
    assert!(!can_auto_hide_call_chrome(
        CallPhase::Connected,
        true,
        false,
        false,
        false,
        false,
        false,
        true
    ));

    // In-call chat unread badge prefers call peer unread count, falling back to total unread.
    assert_eq!(in_call_chat_unread_count(0, 0), 0);
    assert_eq!(in_call_chat_unread_count(3, 7), 3);
    assert_eq!(in_call_chat_unread_count(0, 4), 4);
}
