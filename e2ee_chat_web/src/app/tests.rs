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
        AvailableVideoSources, CALL_CHROME_AUTO_HIDE_MS, CallCompositorState, CallShortcutAction,
        CallVideoSource, ClientPoint, DEFAULT_PIP_W_STEP, IncomingCallLayer, MAIN_VIDEO_ELEMENT_ID,
        MiniPipGeometry, PIP_DRAG_THRESHOLD_PX, PIP_GRID_STEPS, PIP_W_STEPS,
        PREVIEW_VIDEO_ELEMENT_IDS, PREVIEW_WINDOW_COUNT, PipBounds, PipDragAction, PipDragState,
        PipResizeAction, PipResizeCorner, PipResizeState, RESIZE_STEP_TOLERANCE_PX,
        ScreenShareUiState, StageRect, StreamElementIds, active_incoming_call_layer,
        active_selected_device_id, browser_pip_label, call_disabled_reason, call_phase_label,
        can_auto_hide_call_chrome, can_toggle_call_media, candidate_pair_label,
        compute_corner_resize, connection_quality_label, default_main_source,
        default_preview_corner, device_display_label, device_trigger_display_label,
        effective_pip_width_bounds, flip_camera_label, in_call_chat_unread_count,
        is_call_mute_button_testid, is_camera_busy, is_camera_control_disabled,
        is_device_picker_disabled, is_flip_camera_disabled, is_fullscreen_supported,
        is_rekey_button_disabled, is_screen_share_disabled, local_share_pill_label,
        map_call_shortcut_key, next_device_option_index, next_escape_panel_state, parse_css_px,
        quantize_pip_step, reconcile_highlighted_device_id, resolve_minimized_video_source,
        resolve_video_fit_contain, resolved_device_display_label, resolved_device_selection,
        should_dispatch_device_switch, should_ignore_call_shortcut,
        should_ignore_call_shortcut_event, should_mirror_source, should_show_flip_camera,
        should_show_speaker_picker, speaker_picker_devices, sync_call_compositor_state,
    },
    chat::{security_badge_parts, upload_percent},
    common::{
        ConfirmPolicy, avatar_letters, extension, initials, invited_server_from_hash, make_contact,
        validate_invited_server, writable_share_recipients,
    },
    composer::{
        RecorderPhase, composer_enterkeyhint, merge_restored_draft, should_autofocus_composer,
        should_submit_composer_keydown, voice_recorder_status_announcement,
    },
    dialogs::{effective_invite_server, is_point_outside_rect, next_listbox_index},
    files::file_status_suffix,
    media::duration,
    pdf::{MAX_PDF_PAGES, cap_pdf_pages, pdf_aspect_ratio},
    settings::should_notify_theme_save_error,
    sidebar::{
        ChatItemMeta, ChatItemSubtitle, KindBadge, chat_item_meta, format_unread_label,
        last_message_badge,
    },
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

    assert_eq!(resolved_device_display_label(&[], None), "");
    assert_eq!(resolved_device_display_label(&mics, None), "Built-in");
    assert_eq!(resolved_device_display_label(&mics, Some("mic-2")), "USB");
    assert_eq!(
        resolved_device_display_label(&mics, Some("missing")),
        "Built-in"
    );
    let unlabeled = vec![MediaDeviceInfo {
        device_id: "spk-0".to_string(),
        kind: MediaDeviceKind::AudioOutput,
        label: "  ".to_string(),
    }];
    assert_eq!(
        resolved_device_display_label(&unlabeled, Some("spk-0")),
        "Speaker 1"
    );

    assert_eq!(next_device_option_index(0, 0, 1), None);
    assert_eq!(next_device_option_index(0, 3, 1), Some(1));
    assert_eq!(next_device_option_index(2, 3, 1), Some(0));
    assert_eq!(next_device_option_index(0, 3, -1), Some(2));
    assert_eq!(next_device_option_index(1, 1, -1), Some(0));

    // Escape closes stats drawer first, then an open device dropdown, then the devices panel.
    assert_eq!(
        next_escape_panel_state(true, true, Some(MediaDeviceKind::AudioInput)),
        (false, true, Some(MediaDeviceKind::AudioInput))
    );
    assert_eq!(
        next_escape_panel_state(false, true, Some(MediaDeviceKind::AudioInput)),
        (false, true, None)
    );
    assert_eq!(
        next_escape_panel_state(false, true, None),
        (false, false, None)
    );
    assert_eq!(
        next_escape_panel_state(false, false, None),
        (false, false, None)
    );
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
    assert!(should_mirror_source(
        Some(CallVideoSource::LocalCamera),
        true
    ));
    assert!(!should_mirror_source(
        Some(CallVideoSource::LocalCamera),
        false
    ));
    assert!(!should_mirror_source(
        Some(CallVideoSource::LocalScreen),
        true
    ));
    assert!(!should_mirror_source(
        Some(CallVideoSource::RemoteCamera),
        true
    ));
    assert!(!should_mirror_source(
        Some(CallVideoSource::RemoteScreen),
        true
    ));
    assert!(!should_mirror_source(None, true));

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
        assert!(is_screen_share_disabled(
            pre_or_non_connected,
            false,
            true,
            false
        ));
        assert!(is_rekey_button_disabled(pre_or_non_connected, false, false));
    }

    // Turning camera OFF (`video_enabled == true`) and stopping screen share (`screen_sharing == true`)
    // take priority independent of connection phase and pending start renegotiation (`P2-11`),
    // permitted during Calling/Ringing/Connecting/Connected/Reconnecting once `media_ready == true`,
    // never when `!media_ready` or `Ended`.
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
            !is_camera_control_disabled(active_phase, true, true, true, false, false),
            "turning camera OFF must stay enabled during pending start renegotiation (`video_busy`) in {active_phase:?}"
        );
        assert!(
            is_camera_control_disabled(active_phase, true, false, false, false, false),
            "turning camera OFF must stay disabled while !media_ready in {active_phase:?}"
        );
        assert!(
            !is_screen_share_disabled(active_phase, true, true, false),
            "stopping screen share should be allowed in {active_phase:?} once media_ready"
        );
        assert!(
            !is_screen_share_disabled(active_phase, true, true, true),
            "stopping screen share must stay enabled during pending start renegotiation (`share_busy`) in {active_phase:?}"
        );
        assert!(
            is_screen_share_disabled(active_phase, true, false, false),
            "stopping screen share must stay disabled while !media_ready in {active_phase:?}"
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
    assert!(is_screen_share_disabled(
        CallPhase::Ended,
        true,
        true,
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
    assert!(!is_screen_share_disabled(
        CallPhase::Connected,
        false,
        true,
        false
    ));
    assert!(is_screen_share_disabled(
        CallPhase::Connected,
        false,
        false,
        false
    ));
    assert!(is_screen_share_disabled(
        CallPhase::Connected,
        false,
        true,
        true
    ));

    // Shared `camera_busy` cross-disables starting camera, flip button, and camera picker whenever
    // any camera transition (`video_busy`, `flip_busy`, or `device_busy`) is in flight, while
    // turning an already-on camera OFF stays available even during `video_busy`, `flip_busy`, or
    // `device_busy` (Round 8f H1 privacy priority).
    for v in [false, true] {
        for f in [false, true] {
            for d in [false, true] {
                let expected = v || f || d;
                assert_eq!(is_camera_busy(v, f, d), expected);
                assert_eq!(
                    is_camera_control_disabled(CallPhase::Connected, false, true, v, f, d),
                    expected
                );
                assert!(
                    !is_camera_control_disabled(CallPhase::Connected, true, true, v, f, d),
                    "Camera Off must remain enabled during flip/device/video busy"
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
fn call_compositor_1_2_3_and_4_sources_disjoint_corners_and_metadata() {
    // Source predicates, attribute names, and display labels.
    assert!(CallVideoSource::RemoteScreen.is_screen());
    assert!(CallVideoSource::RemoteScreen.is_remote());
    assert!(!CallVideoSource::RemoteScreen.is_local());
    assert_eq!(CallVideoSource::RemoteScreen.as_attr(), "remote-screen");
    assert_eq!(
        CallVideoSource::RemoteScreen.display_label("Alice", false),
        "Alice's screen"
    );
    assert_eq!(
        CallVideoSource::RemoteScreen.display_label("  ", false),
        "Shared screen"
    );

    assert!(!CallVideoSource::RemoteCamera.is_screen());
    assert!(CallVideoSource::RemoteCamera.is_remote());
    assert!(!CallVideoSource::RemoteCamera.is_local());
    assert_eq!(CallVideoSource::RemoteCamera.as_attr(), "remote-camera");
    assert_eq!(
        CallVideoSource::RemoteCamera.display_label("Alice", false),
        "Alice"
    );
    assert_eq!(
        CallVideoSource::RemoteCamera.display_label("", false),
        "Peer"
    );

    assert!(!CallVideoSource::LocalCamera.is_screen());
    assert!(CallVideoSource::LocalCamera.is_local());
    assert!(!CallVideoSource::LocalCamera.is_remote());
    assert_eq!(CallVideoSource::LocalCamera.as_attr(), "local-camera");
    assert_eq!(
        CallVideoSource::LocalCamera.display_label("Alice", false),
        "You"
    );

    assert!(CallVideoSource::LocalScreen.is_screen());
    assert!(CallVideoSource::LocalScreen.is_local());
    assert!(!CallVideoSource::LocalScreen.is_remote());
    assert_eq!(CallVideoSource::LocalScreen.as_attr(), "local-screen");
    assert_eq!(
        CallVideoSource::LocalScreen.display_label("Alice", false),
        "Your screen"
    );
    assert_eq!(
        CallVideoSource::LocalScreen.display_label("Alice", true),
        "Your screen · audio"
    );

    // Default preview window corners are strictly disjoint (`(50,50)`, `(50,0)`, `(0,50)`).
    let fresh = CallCompositorState::default();
    assert_eq!(PREVIEW_WINDOW_COUNT, 3);
    assert_eq!(PIP_W_STEPS, 24);
    assert_eq!(DEFAULT_PIP_W_STEP, 7);
    assert_eq!(default_preview_corner(0), (50, 50));
    assert_eq!(default_preview_corner(1), (50, 0));
    assert_eq!(default_preview_corner(2), (0, 50));
    assert_eq!(fresh.main, None);
    assert!(!fresh.custom_focus);
    assert_eq!(
        (
            fresh.previews[0].x,
            fresh.previews[0].y,
            fresh.previews[0].w_step,
            fresh.previews[0].z_rank
        ),
        (50, 50, DEFAULT_PIP_W_STEP, 1)
    );
    assert_eq!(
        (
            fresh.previews[1].x,
            fresh.previews[1].y,
            fresh.previews[1].w_step,
            fresh.previews[1].z_rank
        ),
        (50, 0, DEFAULT_PIP_W_STEP, 2)
    );
    assert_eq!(
        (
            fresh.previews[2].x,
            fresh.previews[2].y,
            fresh.previews[2].w_step,
            fresh.previews[2].z_rank
        ),
        (0, 50, DEFAULT_PIP_W_STEP, 3)
    );

    // 1 source: LocalCamera only -> avatar main, bottom-right preview 0.
    let mut one_local = CallCompositorState::default();
    let avail_one_local = AvailableVideoSources {
        local_camera: true,
        ..Default::default()
    };
    one_local.reconcile(avail_one_local);
    assert_eq!(one_local.main, None);
    assert_eq!(
        one_local.previews[0].source,
        Some(CallVideoSource::LocalCamera)
    );
    assert_eq!(one_local.previews[1].source, None);
    assert_eq!(one_local.previews[2].source, None);
    assert_eq!(
        one_local.stream_element_ids(),
        StreamElementIds {
            local_camera: Some("call-preview-video-0"),
            ..Default::default()
        }
    );

    // 2 sources: RemoteCamera + LocalCamera (standard 1:1 video call).
    let mut two_cams = CallCompositorState::default();
    two_cams.reconcile(AvailableVideoSources {
        remote_camera: true,
        local_camera: true,
        ..Default::default()
    });
    assert_eq!(two_cams.main, Some(CallVideoSource::RemoteCamera));
    assert_eq!(
        two_cams.previews[0].source,
        Some(CallVideoSource::LocalCamera)
    );
    assert_eq!(two_cams.previews[1].source, None);
    assert_eq!(two_cams.previews[2].source, None);
    assert_eq!(
        two_cams.stream_element_ids(),
        StreamElementIds {
            remote_camera: Some(MAIN_VIDEO_ELEMENT_ID),
            local_camera: Some(PREVIEW_VIDEO_ELEMENT_IDS[0]),
            ..Default::default()
        }
    );

    // 2 sources: LocalCamera + LocalScreen (remote audio-only) -> LocalScreen on main.
    let mut two_local = CallCompositorState::default();
    two_local.reconcile(AvailableVideoSources {
        local_camera: true,
        local_screen: true,
        ..Default::default()
    });
    assert_eq!(two_local.main, Some(CallVideoSource::LocalScreen));
    assert_eq!(
        two_local.previews[0].source,
        Some(CallVideoSource::LocalCamera)
    );
    assert_eq!(two_local.previews[1].source, None);
    assert_eq!(two_local.previews[2].source, None);

    // 3 sources: RemoteScreen + RemoteCamera + LocalCamera -> RemoteScreen main, disjoint previews.
    let mut three_remote_dual = CallCompositorState::default();
    three_remote_dual.reconcile(AvailableVideoSources {
        remote_screen: true,
        remote_camera: true,
        local_camera: true,
        local_screen: false,
    });
    assert_eq!(three_remote_dual.main, Some(CallVideoSource::RemoteScreen));
    assert_eq!(
        three_remote_dual.previews[0].source,
        Some(CallVideoSource::LocalCamera)
    );
    assert_eq!(
        three_remote_dual.previews[1].source,
        Some(CallVideoSource::RemoteCamera)
    );
    assert_eq!(three_remote_dual.previews[2].source, None);

    // 3 sources: RemoteCamera + LocalCamera + LocalScreen -> LocalScreen at bottom-left preview 2.
    let mut three_local_dual = CallCompositorState::default();
    three_local_dual.reconcile(AvailableVideoSources {
        remote_screen: false,
        remote_camera: true,
        local_camera: true,
        local_screen: true,
    });
    assert_eq!(three_local_dual.main, Some(CallVideoSource::RemoteCamera));
    assert_eq!(
        three_local_dual.previews[0].source,
        Some(CallVideoSource::LocalCamera)
    );
    assert_eq!(three_local_dual.previews[1].source, None);
    assert_eq!(
        three_local_dual.previews[2].source,
        Some(CallVideoSource::LocalScreen)
    );

    // All 4 simultaneous live sources map to Main + 3 disjoint corner previews with 0 duplicates.
    let all_four = AvailableVideoSources {
        remote_screen: true,
        remote_camera: true,
        local_camera: true,
        local_screen: true,
    };
    let mut state = CallCompositorState::default();
    state.reconcile(all_four);
    assert_eq!(state.main, Some(CallVideoSource::RemoteScreen));
    assert_eq!(state.previews[0].source, Some(CallVideoSource::LocalCamera));
    assert_eq!(
        state.previews[1].source,
        Some(CallVideoSource::RemoteCamera)
    );
    assert_eq!(state.previews[2].source, Some(CallVideoSource::LocalScreen));
    assert!(!state.is_customized(all_four));
    assert_eq!(
        state.stream_element_ids(),
        StreamElementIds {
            remote_screen: Some("call-remote-video"),
            local_camera: Some("call-preview-video-0"),
            remote_camera: Some("call-preview-video-1"),
            local_screen: Some("call-preview-video-2"),
        }
    );

    // Exhaustive invariant check across all 16 stream combinations and swaps: zero duplicates, every
    // live source assigned a distinct element ID.
    for remote_screen in [false, true] {
        for remote_camera in [false, true] {
            for local_camera in [false, true] {
                for local_screen in [false, true] {
                    let avail = AvailableVideoSources {
                        remote_screen,
                        remote_camera,
                        local_camera,
                        local_screen,
                    };
                    let expected_live = usize::from(remote_screen)
                        + usize::from(remote_camera)
                        + usize::from(local_camera)
                        + usize::from(local_screen);
                    let mut c = CallCompositorState::default();
                    c.reconcile(avail);
                    assert_eq!(c.main, default_main_source(avail));
                    for slot_action in [None, Some(0), Some(1), Some(2)] {
                        let mut variant = c.clone();
                        if let Some(slot) = slot_action {
                            variant.swap_with_main(slot);
                            variant.reconcile(avail);
                        }
                        let placed: Vec<_> = [
                            variant.main,
                            variant.previews[0].source,
                            variant.previews[1].source,
                            variant.previews[2].source,
                        ]
                        .into_iter()
                        .flatten()
                        .collect();
                        assert_eq!(
                            placed.len(),
                            expected_live,
                            "avail={avail:?} variant={variant:?}"
                        );
                        for (i, a) in placed.iter().enumerate() {
                            assert!(avail.contains(*a));
                            for b in &placed[i + 1..] {
                                assert_ne!(a, b, "duplicate source {a:?} in {variant:?}");
                            }
                        }
                        let ids = variant.stream_element_ids();
                        let assigned_ids: Vec<_> = [
                            ids.remote_camera,
                            ids.remote_screen,
                            ids.local_camera,
                            ids.local_screen,
                        ]
                        .into_iter()
                        .flatten()
                        .collect();
                        assert_eq!(assigned_ids.len(), expected_live);
                        for (i, a) in assigned_ids.iter().enumerate() {
                            for b in &assigned_ids[i + 1..] {
                                assert_ne!(a, b, "duplicate element id {a} in {ids:?}");
                            }
                        }
                    }
                }
            }
        }
    }

    // Minimized PiP prefers RemoteScreen over RemoteCamera.
    assert_eq!(
        resolve_minimized_video_source(false, false, false, false),
        None
    );
    assert_eq!(
        resolve_minimized_video_source(true, true, false, false),
        Some(CallVideoSource::RemoteCamera)
    );
    assert_eq!(
        resolve_minimized_video_source(true, true, true, true),
        Some(CallVideoSource::RemoteScreen)
    );
    assert_eq!(
        resolve_minimized_video_source(true, false, true, false),
        None
    );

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
fn call_compositor_swap_preserves_window_geometry_and_is_customized_reset_all() {
    let all_four = AvailableVideoSources {
        remote_screen: true,
        remote_camera: true,
        local_camera: true,
        local_screen: true,
    };
    let mut state = CallCompositorState::default();
    state.reconcile(all_four);
    assert!(!state.is_customized(all_four));

    // Drag Preview 2 (`LocalScreen`) to `(14, 22)` and resize to `w_step = 18`.
    state.resize_preview(2, 18, 14, 22);
    assert_eq!(state.previews[2].source, Some(CallVideoSource::LocalScreen));
    assert_eq!((state.previews[2].x, state.previews[2].y), (14, 22));
    assert_eq!(state.previews[2].w_step, 18);
    assert!(state.is_customized(all_four));

    // Swap Preview 2 with Main: ONLY content swaps, Preview 2 stays fixed at `(14, 22)` & `w_step = 18`.
    state.swap_with_main(2);
    assert_eq!(state.main, Some(CallVideoSource::LocalScreen));
    assert_eq!(
        state.previews[2].source,
        Some(CallVideoSource::RemoteScreen)
    );
    assert_eq!((state.previews[2].x, state.previews[2].y), (14, 22));
    assert_eq!(state.previews[2].w_step, 18);
    assert!(!state.previews[2].hidden);
    assert_eq!(state.previews[2].z_rank, 3);
    assert!(state.custom_focus);
    assert!(state.is_customized(all_four));
    assert_eq!(
        state.stream_element_ids(),
        StreamElementIds {
            local_screen: Some("call-remote-video"),
            local_camera: Some("call-preview-video-0"),
            remote_camera: Some("call-preview-video-1"),
            remote_screen: Some("call-preview-video-2"),
        }
    );

    // Swap Preview 2 back: original content returns AND Preview 2 is still at `(14, 22)` & `w_step = 18`.
    state.swap_with_main(2);
    assert_eq!(state.main, Some(CallVideoSource::RemoteScreen));
    assert_eq!(state.previews[2].source, Some(CallVideoSource::LocalScreen));
    assert_eq!((state.previews[2].x, state.previews[2].y), (14, 22));
    assert_eq!(state.previews[2].w_step, 18);
    // Still customized because Preview 2 has custom coordinates and width!
    assert!(state.is_customized(all_four));
    state.reconcile(all_four);
    assert!(!state.custom_focus);

    // Customize all 3 preview window geometries & visibility, then do a 3-hop swap (0 -> 1 -> 2).
    state.resize_preview(0, 2, 40, 38);
    state.resize_preview(1, 20, 32, 6);

    state.swap_with_main(0);
    assert_eq!(state.main, Some(CallVideoSource::LocalCamera));
    assert_eq!(
        state.previews[0].source,
        Some(CallVideoSource::RemoteScreen)
    );

    state.swap_with_main(1);
    assert_eq!(state.main, Some(CallVideoSource::RemoteCamera));
    assert_eq!(state.previews[1].source, Some(CallVideoSource::LocalCamera));

    state.swap_with_main(2);
    assert_eq!(state.main, Some(CallVideoSource::LocalScreen));
    assert_eq!(
        state.previews[2].source,
        Some(CallVideoSource::RemoteCamera)
    );
    state.set_preview_hidden(1, true);

    // All 3 preview window coordinates & widths remained untouched across all 3 hops.
    assert_eq!(
        (
            state.previews[0].x,
            state.previews[0].y,
            state.previews[0].w_step
        ),
        (40, 38, 2)
    );
    assert_eq!(
        (
            state.previews[1].x,
            state.previews[1].y,
            state.previews[1].w_step,
            state.previews[1].hidden
        ),
        (32, 6, 20, true)
    );
    assert_eq!(
        (
            state.previews[2].x,
            state.previews[2].y,
            state.previews[2].w_step
        ),
        (14, 22, 18)
    );
    assert!(state.is_customized(all_four));

    // One-click `reset_all` resets focus, all positions, widths, visibility, and z-order to defaults.
    state.reset_all(all_four);
    assert_eq!(state.main, Some(CallVideoSource::RemoteScreen));
    assert!(!state.custom_focus);
    assert!(!state.is_customized(all_four));
    assert_eq!(state.previews[0].source, Some(CallVideoSource::LocalCamera));
    assert_eq!(
        state.previews[1].source,
        Some(CallVideoSource::RemoteCamera)
    );
    assert_eq!(state.previews[2].source, Some(CallVideoSource::LocalScreen));
    assert_eq!(
        (
            state.previews[0].x,
            state.previews[0].y,
            state.previews[0].w_step,
            state.previews[0].hidden,
            state.previews[0].z_rank
        ),
        (50, 50, DEFAULT_PIP_W_STEP, false, 1)
    );
    assert_eq!(
        (
            state.previews[1].x,
            state.previews[1].y,
            state.previews[1].w_step,
            state.previews[1].hidden,
            state.previews[1].z_rank
        ),
        (50, 0, DEFAULT_PIP_W_STEP, false, 2)
    );
    assert_eq!(
        (
            state.previews[2].x,
            state.previews[2].y,
            state.previews[2].w_step,
            state.previews[2].hidden,
            state.previews[2].z_rank
        ),
        (0, 50, DEFAULT_PIP_W_STEP, false, 3)
    );

    // Individual `is_customized` triggers on clean default state:
    // 1) Swap only -> true, swap same slot back -> false.
    state.swap_with_main(0);
    assert!(state.is_customized(all_four));
    state.swap_with_main(0);
    assert!(!state.is_customized(all_four));
    // 2) Move occupied preview -> true; reset_all -> false.
    state.move_preview(1, 25, 25);
    assert!(state.is_customized(all_four));
    state.reset_all(all_four);
    assert!(!state.is_customized(all_four));
    // 3) Resize occupied preview (keeping default corner) -> true; reset_all -> false.
    state.resize_preview(0, 12, 50, 50);
    assert!(state.is_customized(all_four));
    state.reset_all(all_four);
    assert!(!state.is_customized(all_four));
    // 4) Hide occupied preview -> true; unhide -> false.
    state.set_preview_hidden(2, true);
    assert!(state.is_customized(all_four));
    state.set_preview_hidden(2, false);
    assert!(!state.is_customized(all_four));

    // Moving even an unoccupied/vacated preview slot triggers `is_customized` so "Reset layout"
    // stays available to restore default corners; `LocalCamera`-only swap onto empty Main also
    // triggers `is_customized`, and `reset_all` restores the default avatar stage and corners.
    let local_only = AvailableVideoSources {
        local_camera: true,
        ..Default::default()
    };
    let mut solo = CallCompositorState::default();
    solo.reconcile(local_only);
    solo.move_preview(2, 10, 10); // slot 2 is unoccupied but retains custom geometry
    assert!(solo.is_customized(local_only));
    solo.reset_all(local_only);
    assert!(!solo.is_customized(local_only));
    solo.resize_preview(0, 16, 12, 34);
    solo.swap_with_main(0);
    assert_eq!(solo.main, Some(CallVideoSource::LocalCamera));
    assert_eq!(solo.previews[0].source, None);
    assert_eq!(
        (
            solo.previews[0].x,
            solo.previews[0].y,
            solo.previews[0].w_step
        ),
        (12, 34, 16)
    );
    assert!(solo.is_customized(local_only));

    solo.reset_all(local_only);
    assert_eq!(solo.main, None);
    assert!(!solo.custom_focus);
    assert!(!solo.is_customized(local_only));
    assert_eq!(solo.previews[0].source, Some(CallVideoSource::LocalCamera));
    assert_eq!(
        (
            solo.previews[0].x,
            solo.previews[0].y,
            solo.previews[0].w_step
        ),
        (50, 50, DEFAULT_PIP_W_STEP)
    );
}

#[test]
fn call_compositor_is_customized_detects_multi_hop_permutation_and_vacated_slots() {
    let all_four = AvailableVideoSources {
        remote_screen: true,
        remote_camera: true,
        local_camera: true,
        local_screen: true,
    };
    let mut state = CallCompositorState::default();
    state.reconcile(all_four);
    assert!(!state.is_customized(all_four));

    // Z-order raise alone does NOT count as layout customization.
    state.raise_preview(0);
    assert!(!state.is_customized(all_four));

    // Multi-hop permutation: `swap p0 -> swap p1 -> swap p0` returns `RemoteScreen` to Main
    // while leaving `RemoteCamera` in slot 0 and `LocalCamera` in slot 1 (all coordinates and
    // widths still at defaults). `is_customized` MUST stay true so "Reset layout" restores slots.
    state.swap_with_main(0);
    state.swap_with_main(1);
    state.swap_with_main(0);
    state.reconcile(all_four);
    assert_eq!(state.main, Some(CallVideoSource::RemoteScreen));
    assert_eq!(
        state.previews[0].source,
        Some(CallVideoSource::RemoteCamera)
    );
    assert_eq!(state.previews[1].source, Some(CallVideoSource::LocalCamera));
    assert_eq!(state.previews[2].source, Some(CallVideoSource::LocalScreen));
    assert!(state.is_customized(all_four));

    state.reset_all(all_four);
    assert!(!state.is_customized(all_four));
    assert_eq!(state.previews[0].source, Some(CallVideoSource::LocalCamera));
    assert_eq!(
        state.previews[1].source,
        Some(CallVideoSource::RemoteCamera)
    );
    assert_eq!(state.previews[2].source, Some(CallVideoSource::LocalScreen));

    // Moving an occupied slot whose stream then stops (vacating the slot while retaining its
    // saved custom coordinates) still reports `is_customized == true` until `reset_all`.
    state.move_preview(2, 15, 25);
    assert!(state.is_customized(all_four));
    let without_local_screen = AvailableVideoSources {
        local_screen: false,
        ..all_four
    };
    state.reconcile(without_local_screen);
    assert_eq!(state.previews[2].source, None);
    assert_eq!((state.previews[2].x, state.previews[2].y), (15, 25));
    assert!(state.is_customized(without_local_screen));

    state.reset_all(without_local_screen);
    assert!(!state.is_customized(without_local_screen));
    assert_eq!((state.previews[2].x, state.previews[2].y), (0, 50));
}

#[test]
fn call_compositor_uniform_hide_show_and_stream_detachment() {
    let all_four = AvailableVideoSources {
        remote_screen: true,
        remote_camera: true,
        local_camera: true,
        local_screen: true,
    };
    let mut state = CallCompositorState::default();
    state.reconcile(all_four);
    state.resize_preview(0, 16, 42, 44);
    state.resize_preview(1, 2, 36, 4);
    state.move_preview(2, 8, 40);

    // Hide all 3 preview slots uniformly; each detaches only its own video element ID and keeps
    // its saved `(x, y, w_step, source)`.
    state.set_preview_hidden(0, true);
    assert!(state.previews[0].hidden);
    assert!(!state.previews[0].is_visible());
    assert_eq!(state.previews[0].source, Some(CallVideoSource::LocalCamera));
    assert_eq!(
        state.stream_element_ids(),
        StreamElementIds {
            remote_screen: Some("call-remote-video"),
            local_camera: None,
            remote_camera: Some("call-preview-video-1"),
            local_screen: Some("call-preview-video-2"),
        }
    );

    state.set_preview_hidden(1, true);
    state.set_preview_hidden(2, true);
    assert_eq!(
        state.stream_element_ids(),
        StreamElementIds {
            remote_screen: Some("call-remote-video"),
            local_camera: None,
            remote_camera: None,
            local_screen: None,
        }
    );

    // Restoring each slot preserves exact `(x, y, w_step)`, raises it to top z_rank, and re-attaches.
    state.set_preview_hidden(1, false);
    assert!(state.previews[1].is_visible());
    assert_eq!(
        (
            state.previews[1].x,
            state.previews[1].y,
            state.previews[1].w_step,
            state.previews[1].z_rank
        ),
        (36, 4, 2, 3)
    );
    assert_eq!(
        state.stream_element_ids().remote_camera,
        Some("call-preview-video-1")
    );

    state.set_preview_hidden(2, false);
    state.set_preview_hidden(0, false);
    assert_eq!(
        (
            state.previews[0].x,
            state.previews[0].y,
            state.previews[0].w_step,
            state.previews[0].z_rank
        ),
        (42, 44, 16, 3)
    );
    assert_eq!(
        (
            state.previews[2].x,
            state.previews[2].y,
            state.previews[2].w_step
        ),
        (8, 40, DEFAULT_PIP_W_STEP)
    );
    assert_eq!(
        state.stream_element_ids(),
        StreamElementIds {
            remote_screen: Some("call-remote-video"),
            local_camera: Some("call-preview-video-0"),
            remote_camera: Some("call-preview-video-1"),
            local_screen: Some("call-preview-video-2"),
        }
    );

    // Hiding a preview after a swap and calling `reset_all` restores default visibility & geometry.
    state.swap_with_main(2);
    state.set_preview_hidden(2, true);
    assert_eq!(
        state.previews[2].source,
        Some(CallVideoSource::RemoteScreen)
    );
    assert!(state.previews[2].hidden);
    state.reset_all(all_four);
    assert_eq!(state.main, Some(CallVideoSource::RemoteScreen));
    assert_eq!(state.previews[2].source, Some(CallVideoSource::LocalScreen));
    assert!(!state.previews[2].hidden);
    assert_eq!(
        (
            state.previews[2].x,
            state.previews[2].y,
            state.previews[2].w_step
        ),
        (0, 50, DEFAULT_PIP_W_STEP)
    );
}

#[test]
fn call_compositor_live_stream_lifecycle_custom_focus_and_z_order() {
    let mut state = CallCompositorState::default();

    // 1. Audio-only call.
    state.reconcile(AvailableVideoSources::default());
    assert_eq!(state.main, None);
    assert!(state.previews.iter().all(|p| p.source.is_none()));

    // 2. Local camera ON -> Preview 0; drag and resize Preview 0.
    let loc_cam = AvailableVideoSources {
        local_camera: true,
        ..Default::default()
    };
    state.reconcile(loc_cam);
    assert_eq!(state.main, None);
    assert_eq!(state.previews[0].source, Some(CallVideoSource::LocalCamera));
    state.resize_preview(0, 15, 44, 42);

    // 3. Local screen ON -> auto-promotes to Main while Preview 0 keeps `(44, 42)` & `w_step = 15`.
    let loc_both = AvailableVideoSources {
        local_camera: true,
        local_screen: true,
        ..Default::default()
    };
    state.reconcile(loc_both);
    assert_eq!(state.main, Some(CallVideoSource::LocalScreen));
    assert_eq!(state.previews[0].source, Some(CallVideoSource::LocalCamera));
    assert_eq!(
        (
            state.previews[0].x,
            state.previews[0].y,
            state.previews[0].w_step
        ),
        (44, 42, 15)
    );

    // 4. Remote screen ON while `!custom_focus` -> auto-promotes to Main, displaces LocalScreen to
    //    Preview 2, leaving Preview 0 completely untouched.
    let with_rem_scr = AvailableVideoSources {
        remote_screen: true,
        local_camera: true,
        local_screen: true,
        ..Default::default()
    };
    state.reconcile(with_rem_scr);
    assert_eq!(state.main, Some(CallVideoSource::RemoteScreen));
    assert_eq!(state.previews[0].source, Some(CallVideoSource::LocalCamera));
    assert_eq!(state.previews[2].source, Some(CallVideoSource::LocalScreen));
    assert_eq!(
        (
            state.previews[0].x,
            state.previews[0].y,
            state.previews[0].w_step
        ),
        (44, 42, 15)
    );

    // 5. Remote screen OFF -> Main falls back to LocalScreen (vacating Preview 2 while preserving
    //    Preview 2's saved coordinates).
    state.move_preview(2, 6, 44);
    state.reconcile(loc_both);
    assert_eq!(state.main, Some(CallVideoSource::LocalScreen));
    assert_eq!(state.previews[2].source, None);
    assert_eq!((state.previews[2].x, state.previews[2].y), (6, 44));

    // 6. User explicitly swaps LocalCamera onto Main (`custom_focus = true`), then RemoteScreen
    //    turns ON again -> RemoteScreen MUST stay in a preview instead of hijacking Main.
    state.swap_with_main(0);
    assert_eq!(state.main, Some(CallVideoSource::LocalCamera));
    assert_eq!(state.previews[0].source, Some(CallVideoSource::LocalScreen));
    assert!(state.custom_focus);

    state.reconcile(with_rem_scr);
    assert_eq!(state.main, Some(CallVideoSource::LocalCamera));
    assert_eq!(state.previews[0].source, Some(CallVideoSource::LocalScreen));
    assert_eq!(
        state.previews[1].source,
        Some(CallVideoSource::RemoteScreen)
    );
    assert!(state.custom_focus);

    // 7. Stream on Main (`LocalCamera`) dies while other streams remain live -> auto-recovers to
    //    default main (`RemoteScreen`) and clears `custom_focus`.
    let no_loc_cam = AvailableVideoSources {
        remote_screen: true,
        local_screen: true,
        ..Default::default()
    };
    state.reconcile(no_loc_cam);
    assert_eq!(state.main, Some(CallVideoSource::RemoteScreen));
    assert_eq!(state.previews[0].source, Some(CallVideoSource::LocalScreen));
    assert_eq!(state.previews[1].source, None);
    assert!(!state.custom_focus);

    // 8. Remote screen OFF, then Local screen OFF -> clean return to audio-only while keeping
    //    previously saved preview coordinates and resetting `hidden = false`.
    state.set_preview_hidden(0, true);
    state.reconcile(AvailableVideoSources {
        local_screen: true,
        ..Default::default()
    });
    assert_eq!(state.main, Some(CallVideoSource::LocalScreen));
    assert_eq!(state.previews[0].source, None);
    assert!(!state.previews[0].hidden);
    assert_eq!((state.previews[0].x, state.previews[0].y), (44, 42));

    state.reconcile(AvailableVideoSources::default());
    assert_eq!(state.main, None);
    assert!(
        state
            .previews
            .iter()
            .all(|p| p.source.is_none() && !p.hidden)
    );

    // 9. `z_rank` raising preserves a strict permutation of `{1, 2, 3}` and relative order, and
    //    `move_preview`/`resize_preview` clamp to `0..=50` / `0..=24`.
    let mut z = CallCompositorState::default();
    assert_eq!(
        [
            z.previews[0].z_rank,
            z.previews[1].z_rank,
            z.previews[2].z_rank
        ],
        [1, 2, 3]
    );
    z.raise_preview(0);
    assert_eq!(
        [
            z.previews[0].z_rank,
            z.previews[1].z_rank,
            z.previews[2].z_rank
        ],
        [3, 1, 2]
    );
    z.move_preview(1, 200, 99);
    assert_eq!((z.previews[1].x, z.previews[1].y), (50, 50));
    assert_eq!(
        [
            z.previews[0].z_rank,
            z.previews[1].z_rank,
            z.previews[2].z_rank
        ],
        [2, 3, 1]
    );
    z.resize_preview(2, 200, 200, 200);
    assert_eq!(
        (z.previews[2].w_step, z.previews[2].x, z.previews[2].y),
        (PIP_W_STEPS, PIP_GRID_STEPS, PIP_GRID_STEPS)
    );
    assert_eq!(
        [
            z.previews[0].z_rank,
            z.previews[1].z_rank,
            z.previews[2].z_rank
        ],
        [1, 2, 3]
    );
    // Out-of-bounds slots and empty swaps are safe no-ops.
    let snap = z.clone();
    z.swap_with_main(0);
    z.swap_with_main(99);
    z.move_preview(99, 10, 10);
    z.resize_preview(99, 12, 10, 10);
    z.raise_preview(99);
    z.set_preview_hidden(99, true);
    assert_eq!(z, snap);

    // Defensive deduplication removes duplicate sources cleanly.
    let mut dup = CallCompositorState {
        main: Some(CallVideoSource::RemoteCamera),
        ..Default::default()
    };
    dup.previews[0].source = Some(CallVideoSource::RemoteCamera);
    dup.previews[1].source = Some(CallVideoSource::LocalCamera);
    dup.previews[2].source = Some(CallVideoSource::LocalCamera);
    dup.reconcile(AvailableVideoSources {
        remote_camera: true,
        local_camera: true,
        ..Default::default()
    });
    assert_eq!(dup.main, Some(CallVideoSource::RemoteCamera));
    assert_eq!(dup.previews[0].source, None);
    assert_eq!(dup.previews[1].source, Some(CallVideoSource::LocalCamera));
    assert_eq!(dup.previews[2].source, None);
}

#[test]
fn call_compositor_mirroring_strictly_follows_local_camera() {
    // Only `LocalCamera` mirrors, and only when front-facing (`local_video_mirrored == true`).
    assert!(should_mirror_source(
        Some(CallVideoSource::LocalCamera),
        true
    ));
    assert!(!should_mirror_source(
        Some(CallVideoSource::LocalCamera),
        false
    ));
    assert!(!should_mirror_source(
        Some(CallVideoSource::LocalScreen),
        true
    ));
    assert!(!should_mirror_source(
        Some(CallVideoSource::RemoteCamera),
        true
    ));
    assert!(!should_mirror_source(
        Some(CallVideoSource::RemoteScreen),
        true
    ));
    assert!(!should_mirror_source(None, true));

    let all_four = AvailableVideoSources {
        remote_screen: true,
        remote_camera: true,
        local_camera: true,
        local_screen: true,
    };
    let mut state = CallCompositorState::default();
    state.reconcile(all_four);

    let assert_mirror_only_at = |c: &CallCompositorState, expected_loc: &str| {
        let slots = [
            ("main", c.main),
            ("preview-0", c.previews[0].source),
            ("preview-1", c.previews[1].source),
            ("preview-2", c.previews[2].source),
        ];
        for (name, src) in slots {
            assert_eq!(
                should_mirror_source(src, true),
                name == expected_loc,
                "expected mirroring only on {expected_loc}, checked {name} ({src:?})"
            );
            assert!(!should_mirror_source(src, false));
        }
    };

    // Initially LocalCamera is in Preview 0.
    assert_mirror_only_at(&state, "preview-0");
    // Swap Preview 0 -> LocalCamera moves to Main.
    state.swap_with_main(0);
    assert_mirror_only_at(&state, "main");
    // Swap Preview 1 -> LocalCamera moves to Preview 1.
    state.swap_with_main(1);
    assert_mirror_only_at(&state, "preview-1");
    // Swap Preview 1 back to Main, then swap Preview 2 -> LocalCamera moves to Preview 2.
    state.swap_with_main(1);
    assert_mirror_only_at(&state, "main");
    state.swap_with_main(2);
    assert_mirror_only_at(&state, "preview-2");
}

#[test]
fn pip_corner_resize_anchors_opposite_corner_preserves_aspect_and_clamps_stage() {
    let stage = StageRect {
        left: 0.0,
        top: 0.0,
        right: 1000.0,
        bottom: 600.0,
    };
    let min_w = 120.0;
    let max_w = 460.0;
    let aspect = 16.0 / 9.0;

    // 1. NW corner drag on bottom-right slot `(50, 50)`: bottom-right anchor `(1000, 600)` stays
    //    rock-solid pinned at `(50, 50)` as width grows to ~340 px (`step = 16`).
    let (w_nw, x_nw, y_nw) = compute_corner_resize(
        PipResizeCorner::Nw,
        1000.0 - 340.0,
        600.0 - 340.0 / aspect,
        ClientPoint {
            x: 1000.0,
            y: 600.0,
        },
        aspect,
        stage,
        min_w,
        max_w,
    );
    assert_eq!((w_nw, x_nw, y_nw), (16, 50, 50));

    // 2. SW corner drag on top-right slot `(50, 0)`: top-right anchor `(1000, 0)` stays pinned.
    let (w_sw, x_sw, y_sw) = compute_corner_resize(
        PipResizeCorner::Sw,
        1000.0 - 340.0,
        340.0 / aspect,
        ClientPoint { x: 1000.0, y: 0.0 },
        aspect,
        stage,
        min_w,
        max_w,
    );
    assert_eq!((w_sw, x_sw, y_sw), (16, 50, 0));

    // 3. NE corner drag on bottom-left slot `(0, 50)`: bottom-left anchor `(0, 600)` stays pinned.
    let (w_ne, x_ne, y_ne) = compute_corner_resize(
        PipResizeCorner::Ne,
        340.0,
        600.0 - 340.0 / aspect,
        ClientPoint { x: 0.0, y: 600.0 },
        aspect,
        stage,
        min_w,
        max_w,
    );
    assert_eq!((w_ne, x_ne, y_ne), (16, 0, 50));

    // 4. SE corner drag on a mid-stage tile anchored at `(300, 200)`: recomputed CSS top-left
    //    stays tightly anchored to `(300, 200)` within one 2% grid step while growing & shrinking.
    let anchor_se = ClientPoint { x: 300.0, y: 200.0 };
    let (w_se, x_se, y_se) = compute_corner_resize(
        PipResizeCorner::Se,
        300.0 + 340.0,
        200.0 + 340.0 / aspect,
        anchor_se,
        aspect,
        stage,
        min_w,
        max_w,
    );
    assert_eq!(w_se, 16);
    let snapped_w = min_w + (f64::from(w_se) / f64::from(PIP_W_STEPS)) * (max_w - min_w);
    let snapped_h = snapped_w / aspect;
    let resolved_left =
        stage.left + (f64::from(x_se) / f64::from(PIP_GRID_STEPS)) * (1000.0 - snapped_w);
    let resolved_top =
        stage.top + (f64::from(y_se) / f64::from(PIP_GRID_STEPS)) * (600.0 - snapped_h);
    assert!((resolved_left - 300.0).abs() <= 8.0);
    assert!((resolved_top - 200.0).abs() <= 5.0);

    // 5. Shrinking purely horizontally from `(340, 340/aspect)` shrinks smoothly (no max() stall),
    //    and dragging past the anchor clamps cleanly to `w_step = 0`.
    let (w_shrink_h, _, _) = compute_corner_resize(
        PipResizeCorner::Se,
        300.0 + 140.0,
        200.0 + 340.0 / aspect,
        anchor_se,
        aspect,
        stage,
        min_w,
        max_w,
    );
    assert!(w_shrink_h < w_se);
    let (w_floor, _, _) = compute_corner_resize(
        PipResizeCorner::Se,
        100.0,
        50.0,
        anchor_se,
        aspect,
        stage,
        min_w,
        max_w,
    );
    assert_eq!(w_floor, 0);

    // 6. Stage-bound clamping: height-constrained SE drag (`avail_h = 150 px`, `150 * 16/9 = 266.67`)
    //    never rounds past available height or overflows `stage.bottom`.
    let (w_hcap, _, y_hcap) = compute_corner_resize(
        PipResizeCorner::Se,
        1500.0,
        1200.0,
        ClientPoint { x: 100.0, y: 450.0 },
        aspect,
        stage,
        min_w,
        max_w,
    );
    let capped_w = min_w + (f64::from(w_hcap) / f64::from(PIP_W_STEPS)) * (max_w - min_w);
    let capped_h = capped_w / aspect;
    assert!(
        capped_h <= 150.0 + 1e-6,
        "height {capped_h} exceeded 150 px"
    );
    assert!(capped_w < max_w);
    assert_eq!(y_hcap, 50);

    // 7. Width-constrained NW drag (`avail_w = 240 px`) caps cleanly within `avail_w`.
    let (w_wcap, x_wcap, _) = compute_corner_resize(
        PipResizeCorner::Nw,
        -200.0,
        -200.0,
        ClientPoint { x: 240.0, y: 500.0 },
        aspect,
        stage,
        min_w,
        max_w,
    );
    let capped_w2 = min_w + (f64::from(w_wcap) / f64::from(PIP_W_STEPS)) * (max_w - min_w);
    assert!(
        capped_w2 <= 240.0 + 1e-6,
        "width {capped_w2} exceeded 240 px"
    );
    assert!(x_wcap <= 2);

    // 8. Generic portrait aspect ratio (`3:4`) clamps height properly (`w / 0.75`).
    let portrait_aspect = 0.75;
    let (w_port, _, _) = compute_corner_resize(
        PipResizeCorner::Nw,
        0.0,
        0.0,
        ClientPoint { x: 350.0, y: 200.0 },
        portrait_aspect,
        StageRect {
            left: 0.0,
            top: 0.0,
            right: 360.0,
            bottom: 640.0,
        },
        76.0,
        204.0,
    );
    let port_w = 76.0 + (f64::from(w_port) / f64::from(PIP_W_STEPS)) * (204.0 - 76.0);
    let port_h = port_w / portrait_aspect;
    assert!(
        port_h <= 200.0 + 1e-6,
        "portrait height {port_h} exceeded 200 px"
    );

    // 9. Non-finite inputs and degenerate `[min_w, max_w]` never panic or produce out-of-range steps.
    let (w_nan, x_nan, y_nan) = compute_corner_resize(
        PipResizeCorner::Se,
        f64::NAN,
        f64::INFINITY,
        ClientPoint { x: 100.0, y: 100.0 },
        f64::NAN,
        stage,
        200.0,
        200.0,
    );
    assert_eq!(w_nan, 0);
    assert!(x_nan <= PIP_GRID_STEPS);
    assert!(y_nan <= PIP_GRID_STEPS);

    // 10. `PipResizeState` pointer lifecycle: non-primary/non-left ignored, grab offset prevents
    //     initial jump, secondary pointer ignored, `buttons == 0` / `lostpointercapture` / `reset`.
    let mut rs = PipResizeState::Idle;
    assert!(!rs.on_pointerdown(
        PipResizeCorner::Nw,
        1,
        false,
        0,
        785.0,
        480.0,
        780.0,
        476.25,
        220.0,
        123.75,
        stage,
        min_w,
        max_w
    ));
    assert!(!rs.on_pointerdown(
        PipResizeCorner::Nw,
        1,
        true,
        2,
        785.0,
        480.0,
        780.0,
        476.25,
        220.0,
        123.75,
        stage,
        min_w,
        max_w
    ));
    // Grab 5px inside NW corner (`(785, 480)` for corner `(780, 476.25)`): initial move at grab
    // point preserves current width (`w_step = 7`) and corner `(50, 50)` without jumping!
    assert!(rs.on_pointerdown(
        PipResizeCorner::Nw,
        7,
        true,
        0,
        785.0,
        480.0,
        780.0,
        476.25,
        220.0,
        123.75,
        stage,
        min_w,
        max_w
    ));
    assert!(rs.is_resizing());
    assert_eq!(
        rs.active_corner_and_pointer(),
        Some((PipResizeCorner::Nw, 7))
    );
    assert_eq!(
        rs.on_pointermove(7, 1, 785.0, 480.0),
        PipResizeAction::Resize {
            w_step: DEFAULT_PIP_W_STEP,
            x: 50,
            y: 50
        }
    );
    // Secondary pointer ignored while pointer 7 owns resize.
    assert_eq!(rs.on_pointermove(8, 1, 500.0, 300.0), PipResizeAction::None);
    assert_eq!(rs.on_pointerup(8, 500.0, 300.0), PipResizeAction::None);
    // Drag up-left by 120 px along diagonal -> grows cleanly while keeping bottom-right pinned.
    assert_eq!(
        rs.on_pointermove(7, 1, 785.0 - 120.0, 480.0 - 120.0 / aspect),
        PipResizeAction::Resize {
            w_step: 16,
            x: 50,
            y: 50
        }
    );
    // Mouse released outside viewport (`buttons == 0`) cancels immediately.
    assert_eq!(
        rs.on_pointermove(7, 0, 500.0, 300.0),
        PipResizeAction::EndResize
    );
    assert!(!rs.is_resizing());

    // `lostpointercapture` and `reset()` cleanly clear active resize.
    assert!(rs.on_pointerdown(
        PipResizeCorner::Se,
        9,
        true,
        0,
        300.0,
        200.0,
        80.0,
        76.25,
        220.0,
        123.75,
        stage,
        min_w,
        max_w
    ));
    assert_eq!(rs.on_lostpointercapture(9), PipResizeAction::EndResize);
    assert_eq!(rs, PipResizeState::Idle);

    assert!(rs.on_pointerdown(
        PipResizeCorner::Ne,
        10,
        true,
        0,
        220.0,
        476.25,
        0.0,
        476.25,
        220.0,
        123.75,
        stage,
        min_w,
        max_w
    ));
    assert!(rs.reset());
    assert!(!rs.reset());
    assert_eq!(rs, PipResizeState::Idle);
}

#[test]
fn pip_drag_state_quantization_and_threshold() {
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
    assert_eq!(
        drag.on_pointerup(3, 1500.0, -50.0),
        PipDragAction::EndDragAt { x: 50, y: 0 }
    );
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
    // Space on focused `<button>` triggers PTT ONLY when focused on `call-mute-btn` while muted
    // (or PTT active), preventing sticky unmute on keyup; when unmuted or focused on any other
    // call button (`call-hangup-btn`, `call-preview-hide-btn-0`, `call-reset-layout-btn`, etc.),
    // normal accessible button activation is preserved.
    assert!(is_call_mute_button_testid(Some("call-mute-btn")));
    assert!(!should_ignore_call_shortcut(
        " ",
        false,
        false,
        false,
        false,
        Some("BUTTON"),
        false,
        is_call_mute_button_testid(Some("call-mute-btn")),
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
        is_call_mute_button_testid(Some("call-mute-btn")),
        false
    ));
    for unrelated_btn in [
        Some("call-hangup-btn"),
        Some("call-preview-hide-btn-0"),
        Some("call-reset-layout-btn"),
        Some("call-camera-btn"),
        Some("call-screen-share-btn"),
        Some("call-minimize-btn"),
        Some("call-chat-btn"),
        Some("call-devices-btn"),
        Some("call-rekey-btn"),
        Some("call-fit-btn"),
        Some("call-mini-mute-btn"),
        None,
    ] {
        assert!(!is_call_mute_button_testid(unrelated_btn));
        assert!(
            should_ignore_call_shortcut(
                " ",
                false,
                false,
                false,
                false,
                Some("BUTTON"),
                false,
                is_call_mute_button_testid(unrelated_btn),
                true,
            ),
            "Space on unrelated focused button {unrelated_btn:?} must be ignored by global PTT handler"
        );
    }
    // Non-button focus still allows Space PTT when muted even though `target_is_mute_button` is false.
    assert!(!should_ignore_call_shortcut(
        " ",
        false,
        false,
        false,
        false,
        Some("DIV"),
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
        false,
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
        false,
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
        false,
        false
    ));

    // Video fit auto-default: contain for screen shares and orientation-mismatched cameras
    // (portrait phone on landscape laptop, or landscape laptop on portrait phone), cover for
    // same-orientation cameras or pre-metadata camera feeds, and explicit user override wins.
    assert!(resolve_video_fit_contain(
        Some(CallVideoSource::RemoteScreen),
        None,
        Some(false),
        false
    ));
    assert!(resolve_video_fit_contain(
        Some(CallVideoSource::LocalScreen),
        None,
        Some(true),
        true
    ));
    assert!(!resolve_video_fit_contain(
        Some(CallVideoSource::RemoteCamera),
        None,
        Some(false),
        false
    ));
    assert!(!resolve_video_fit_contain(
        Some(CallVideoSource::LocalCamera),
        None,
        Some(true),
        true
    ));
    assert!(!resolve_video_fit_contain(
        Some(CallVideoSource::RemoteCamera),
        None,
        None,
        false
    ));
    assert!(resolve_video_fit_contain(
        Some(CallVideoSource::RemoteCamera),
        None,
        Some(true),
        false
    ));
    assert!(resolve_video_fit_contain(
        Some(CallVideoSource::RemoteCamera),
        None,
        Some(false),
        true
    ));
    assert!(resolve_video_fit_contain(
        Some(CallVideoSource::LocalCamera),
        None,
        Some(true),
        false
    ));
    assert!(!resolve_video_fit_contain(None, None, Some(true), false));
    assert!(resolve_video_fit_contain(
        Some(CallVideoSource::RemoteCamera),
        Some(true),
        Some(false),
        false
    ));
    assert!(!resolve_video_fit_contain(
        Some(CallVideoSource::RemoteCamera),
        Some(false),
        Some(true),
        false
    ));
    assert!(!resolve_video_fit_contain(
        Some(CallVideoSource::RemoteScreen),
        Some(false),
        Some(false),
        false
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

#[test]
fn call_preview_css_keeps_uniform_16_9_aspect_ratio_across_viewports() {
    let css = include_str!("../../style.css");
    assert!(
        css.contains(".call-stage-pip {") && css.contains("aspect-ratio: 16 / 9;"),
        "base .call-stage-pip must enforce 16 / 9 aspect ratio"
    );
    assert!(
        !css.contains(".call-stage-pip.is-local-camera"),
        "source-specific .call-stage-pip.is-local-camera CSS rule would break mobile swap invariance"
    );
    // Viewport media queries must never force a hardcoded aspect-ratio override onto preview slots
    // independent of the decoded video's intrinsic `data-pip-orient` / `data-pip-aspect` attributes.
    let mobile_start = css
        .find("@media (max-width: 720px)")
        .expect("mobile 720px media query");
    let mobile_section = &css[mobile_start..];
    assert!(
        !mobile_section.contains("aspect-ratio:"),
        "mobile viewport media queries must never hardcode aspect-ratio overrides on preview slots"
    );
}

#[test]
fn voice_css_defines_seven_theme_waveform_tokens_and_respects_paused_indicator() {
    let css = include_str!("../../style.css");
    assert!(
        css.contains(".voice-bar { fill: var(--voice-wave-unplayed);"),
        "unplayed voice waveform bars must use dedicated --voice-wave-unplayed contrast token"
    );
    assert!(
        css.matches("--voice-wave-unplayed:").count() >= 8,
        "all 7 theme palettes + system-dark fallback must define --voice-wave-unplayed"
    );
    assert!(
        !css.contains(".call-live-dot, .voice-rec-dot"),
        "paused recording indicator must not be animated by a broad .voice-rec-dot selector"
    );
    assert!(
        css.contains(".voice-recorder-bar:not(.paused) .voice-rec-dot { animation:"),
        "active unpaused recording dot must keep reduced-motion-gated pulse animation"
    );
    assert!(
        css.contains(".voice-waveform[aria-disabled=\"true\"]"),
        "disabled waveform slider must expose visual disabled styling"
    );
}

#[test]
fn pdf_and_viewer_enforce_zero_inline_styles_strict_csp_contract() {
    let sources = [
        ("pdf.rs", include_str!("pdf.rs")),
        ("viewer.rs", include_str!("viewer.rs")),
        ("viewer/diff.rs", include_str!("viewer/diff.rs")),
        ("viewer/download.rs", include_str!("viewer/download.rs")),
        ("viewer/markdown.rs", include_str!("viewer/markdown.rs")),
        ("viewer/media.rs", include_str!("viewer/media.rs")),
        ("viewer/slides.rs", include_str!("viewer/slides.rs")),
        ("viewer/structured.rs", include_str!("viewer/structured.rs")),
    ];
    for (name, src) in sources {
        assert!(
            !src.contains("style:") && !src.contains("style="),
            "{name} must not emit inline style bindings or style= attributes under strict CSP"
        );
    }
}

#[test]
fn composer_voice_status_announcements_fire_only_on_meaningful_transitions() {
    assert_eq!(
        voice_recorder_status_announcement(RecorderPhase::Idle, RecorderPhase::Starting, false),
        None
    );
    assert_eq!(
        voice_recorder_status_announcement(RecorderPhase::Starting, RecorderPhase::Idle, false),
        None
    );
    assert_eq!(
        voice_recorder_status_announcement(
            RecorderPhase::Starting,
            RecorderPhase::Recording,
            false
        ),
        Some("Recording voice message.")
    );
    assert_eq!(
        voice_recorder_status_announcement(
            RecorderPhase::Recording,
            RecorderPhase::Recording,
            false
        ),
        None
    );
    assert_eq!(
        voice_recorder_status_announcement(RecorderPhase::Recording, RecorderPhase::Paused, false),
        Some("Voice recording paused.")
    );
    assert_eq!(
        voice_recorder_status_announcement(RecorderPhase::Paused, RecorderPhase::Recording, false),
        Some("Voice recording resumed.")
    );
    assert_eq!(
        voice_recorder_status_announcement(RecorderPhase::Stopping, RecorderPhase::Preview, false),
        Some("Voice message preview ready.")
    );
    assert_eq!(
        voice_recorder_status_announcement(RecorderPhase::Preview, RecorderPhase::Idle, false),
        Some("Voice recording discarded.")
    );
    assert_eq!(
        voice_recorder_status_announcement(RecorderPhase::Preview, RecorderPhase::Idle, true),
        Some("Voice message sent.")
    );
    assert_eq!(
        voice_recorder_status_announcement(RecorderPhase::Finishing, RecorderPhase::Idle, true),
        Some("Voice message sent.")
    );
}

#[test]
fn sync_call_compositor_state_preserves_layout_within_call_and_resets_on_call_change() {
    let mut state = CallCompositorState::default();
    let mut tracked_id = None;
    let four_streams = AvailableVideoSources {
        remote_screen: true,
        remote_camera: true,
        local_camera: true,
        local_screen: true,
    };

    // 1. New call starts -> reconciles all active sources into default slots.
    assert!(sync_call_compositor_state(
        &mut state,
        &mut tracked_id,
        Some("call-a"),
        four_streams,
    ));
    assert_eq!(tracked_id.as_deref(), Some("call-a"));
    assert_eq!(state.main, Some(CallVideoSource::RemoteScreen));
    assert_eq!(state.previews[0].source, Some(CallVideoSource::LocalCamera));

    // 2. User customizes positions, sizes, hidden flag, and main stage swap.
    state.move_preview(0, 14, 22);
    state.resize_preview(2, 17, 6, 31);
    state.set_preview_hidden(1, true);
    state.swap_with_main(0);
    let customized = state.clone();

    // 3. Same call re-sync (minimize -> expand with unchanged streams) is a no-op and keeps layout.
    assert!(!sync_call_compositor_state(
        &mut state,
        &mut tracked_id,
        Some("call-a"),
        four_streams,
    ));
    assert_eq!(state, customized);

    // 4. Same call re-sync after remote screen stops while minimized keeps custom slot geometry
    //    and hidden flag while reconciling the departed source cleanly.
    let no_remote_screen = AvailableVideoSources {
        remote_screen: false,
        ..four_streams
    };
    assert!(sync_call_compositor_state(
        &mut state,
        &mut tracked_id,
        Some("call-a"),
        no_remote_screen,
    ));
    assert_eq!(state.main, Some(CallVideoSource::LocalCamera));
    assert_eq!(state.previews[0].x, 14);
    assert_eq!(state.previews[0].y, 22);
    assert!(state.previews[1].hidden);
    assert_eq!(state.previews[2].w_step, 17);
    assert_eq!(state.previews[2].x, 6);
    assert_eq!(state.previews[2].y, 31);

    // 5. Direct replacement by a different call ID (e.g. glare) resets all customizations.
    let cam_only = AvailableVideoSources {
        remote_screen: false,
        remote_camera: true,
        local_camera: true,
        local_screen: false,
    };
    assert!(sync_call_compositor_state(
        &mut state,
        &mut tracked_id,
        Some("call-b"),
        cam_only,
    ));
    assert_eq!(tracked_id.as_deref(), Some("call-b"));
    assert_eq!(state.main, Some(CallVideoSource::RemoteCamera));
    assert_eq!(state.previews[0].source, Some(CallVideoSource::LocalCamera));
    assert_eq!(state.previews[0].x, PIP_GRID_STEPS);
    assert_eq!(state.previews[0].y, PIP_GRID_STEPS);
    assert_eq!(state.previews[0].w_step, DEFAULT_PIP_W_STEP);
    assert!(!state.previews[1].hidden);
    assert_eq!(state.previews[2].w_step, DEFAULT_PIP_W_STEP);
    assert!(!state.is_customized(cam_only));

    // 6. Call ends (`None`) -> resets to clean default and clears tracked call ID.
    assert!(sync_call_compositor_state(
        &mut state,
        &mut tracked_id,
        None,
        AvailableVideoSources::default(),
    ));
    assert_eq!(tracked_id, None);
    assert_eq!(state, CallCompositorState::default());
    assert!(!sync_call_compositor_state(
        &mut state,
        &mut tracked_id,
        None,
        AvailableVideoSources::default(),
    ));
}

#[test]
fn browser_pip_button_labels_and_preview_disable_pip_invariants() {
    assert_eq!(browser_pip_label(false), "Picture-in-Picture");
    assert_eq!(browser_pip_label(true), "Exit Picture-in-Picture");

    let call_src = include_str!("call.rs");
    // Only the 3 preview `<video>` tiles carry `disablepictureinpicture=""` (so Firefox's hover
    // toggle never obscures the Hide preview button); `#call-remote-video` and `#call-mini-video`
    // do not. Also guard that the redundant Swap overlay button stays removed from previews.
    assert!(
        !call_src.contains("call-preview-swap-btn-"),
        "PreviewWindowTile must not render redundant swap overlay button"
    );
    assert!(
        !call_src.contains("call-pip-swap-btn"),
        "PreviewWindowTile must not render redundant swap overlay button class"
    );
    assert!(
        call_src.contains("call-preview-hide-btn-"),
        "PreviewWindowTile must retain the Hide preview button"
    );
    assert_eq!(
        call_src.matches("disablepictureinpicture=\"\"").count(),
        1,
        "disablepictureinpicture must appear strictly once (inside PreviewWindowTile)"
    );
    let mini_video_start = call_src
        .find("id=\"call-mini-video\"")
        .expect("call-mini-video video tag");
    let mini_video_end = call_src[mini_video_start..]
        .find("</video>")
        .expect("call-mini-video closing tag");
    assert!(
        !call_src[mini_video_start..mini_video_start + mini_video_end]
            .contains("disablepictureinpicture"),
        "#call-mini-video must remain eligible for Picture-in-Picture"
    );

    let main_video_start = call_src
        .find("id=\"call-remote-video\"")
        .expect("call-remote-video video tag");
    let main_video_end = call_src[main_video_start..]
        .find("</video>")
        .expect("call-remote-video closing tag");
    assert!(
        !call_src[main_video_start..main_video_start + main_video_end]
            .contains("disablepictureinpicture"),
        "#call-remote-video must remain eligible for Picture-in-Picture"
    );

    // PreviewWindowTile keeps outer `role="group"` non-focusable and renders a sibling full-tile
    // accessible `<div class="call-pip-swap-hit" role="button" tabindex="0">` strictly between
    // `<video>` and the resize handles / `.call-pip-controls` so Enter and Space activate preview
    // swapping cleanly without accidentally routing Space to Push-to-Talk (`Round 8a #1`).
    let tile_start = call_src
        .find("fn PreviewWindowTile<")
        .expect("PreviewWindowTile definition");
    let tile_end = call_src[tile_start..]
        .find("fn ActiveCallOverlay()")
        .expect("ActiveCallOverlay after PreviewWindowTile");
    let tile_src = &call_src[tile_start..tile_start + tile_end];
    let video_close = tile_src
        .find("</video>")
        .expect("preview video closing tag");
    let outer_open = tile_src
        .find("class=\"call-stage-pip call-preview-window call-pip-draggable\"")
        .expect("PreviewWindowTile outer div");
    let outer_header = &tile_src[outer_open..video_close];
    assert!(
        outer_header.contains("role=\"group\""),
        "PreviewWindowTile outer container must keep role=\"group\""
    );
    assert!(
        !outer_header.contains("tabindex=\"0\""),
        "PreviewWindowTile outer group must not carry tabindex=\"0\""
    );
    assert!(
        !outer_header.contains("on:keydown="),
        "PreviewWindowTile outer group must not handle on:keydown directly"
    );
    let swap_hit_pos = tile_src
        .find("class=\"call-pip-swap-hit\"")
        .expect("sibling call-pip-swap-hit overlay");
    let resize_pos = tile_src
        .find("render_resize_handles(")
        .expect("preview resize handles");
    let controls_pos = tile_src
        .find("class=\"call-pip-controls\"")
        .expect("preview controls container");
    assert!(
        video_close < swap_hit_pos && swap_hit_pos < resize_pos && resize_pos < controls_pos,
        "call-pip-swap-hit must mount immediately after </video> and before resize handles and controls"
    );
    let swap_hit_src = &tile_src[swap_hit_pos..resize_pos];
    assert!(swap_hit_src.contains("data-testid=format!(\"call-preview-swap-hit-{slot}\")"));
    assert!(swap_hit_src.contains("role=\"button\""));
    assert!(swap_hit_src.contains("tabindex=\"0\""));
    assert!(swap_hit_src.contains("aria-keyshortcuts=\"Enter Space\""));
    assert!(
        swap_hit_src.contains(
            "title=\"Click to swap to main stage · Drag to move · Drag corners to resize\""
        )
    );
    assert!(swap_hit_src.contains("classify_swap_key("));
}

#[test]
fn settings_theme_toast_suppression_aria_and_submit_invariants() {
    // Error toasts fire only for genuine storage failures while unlocked and live.
    assert!(should_notify_theme_save_error(
        "storage quota exceeded",
        false,
        false
    ));
    assert!(!should_notify_theme_save_error("locked", false, false));
    assert!(!should_notify_theme_save_error(
        "storage failed",
        true,
        false
    ));
    assert!(!should_notify_theme_save_error(
        "storage failed",
        false,
        true
    ));
    assert!(!should_notify_theme_save_error("locked", true, true));

    let settings_src = include_str!("settings.rs");
    // `aria-controls="theme-picker-panel"` always targets a mounted DOM container toggled via `hidden`.
    let panel_pos = settings_src
        .find("id=\"theme-picker-panel\"")
        .expect("theme-picker-panel container");
    let inner_show_pos = settings_src[panel_pos..]
        .find("<Show when=move || picker_open.get()>")
        .expect("inner <Show> inside theme-picker-panel");
    assert!(
        settings_src[panel_pos..panel_pos + inner_show_pos]
            .contains("hidden=move || !picker_open.get()"),
        "theme-picker-panel must stay mounted and toggle via hidden attribute"
    );
    assert!(
        !settings_src.contains("role=\"radiogroup\"")
            && !settings_src.contains("role=\"radio\"")
            && !settings_src.contains("aria-checked="),
        "theme mode toggle must use role=\"group\" + aria-pressed instead of radiogroup/radio"
    );
    assert!(
        settings_src
            .contains("<div class=\"theme-mode-toggle\" role=\"group\" aria-label=\"Theme mode\">"),
        "theme mode toggle must declare role=\"group\""
    );
    assert_eq!(
        settings_src.matches("aria-label=\"Close\"").count(),
        1,
        "Settings must render strictly one accessible Close button"
    );
    assert_eq!(
        settings_src.matches("class=\"switch-row\"").count(),
        1,
        "Settings must render strictly one label.switch-row"
    );
    assert!(
        !settings_src.contains("style=") && !settings_src.contains("style:"),
        "Settings must emit zero inline styles"
    );
    let submit_start = settings_src
        .find("let submit = move |event: ev::SubmitEvent|")
        .expect("Settings submit handler");
    let submit_end = settings_src[submit_start..]
        .find("};")
        .expect("end of submit handler");
    assert!(
        settings_src[submit_start..submit_start + submit_end]
            .contains("!actions_disabled.get_untracked()"),
        "Settings submit handler must guard close_dialog() with !actions_disabled.get_untracked()"
    );
}

#[test]
fn round6a_confirm_policy_draft_recovery_composer_listbox_and_visibility_contracts() {
    use crate::state::is_chat_pane_unobscured;

    // 1. Fail-closed ConfirmPolicy (`P1 #1`).
    let mut confirm = ConfirmPolicy::default();
    assert!(!confirm.is_armed());
    assert!(!confirm.consume());
    assert!(
        !confirm.arm(false),
        "must fail closed when auto-disarm timeout cannot be installed"
    );
    assert!(!confirm.is_armed());
    assert!(confirm.arm(true));
    assert!(confirm.is_armed());
    confirm.disarm();
    assert!(!confirm.is_armed());
    assert!(confirm.arm(true));
    assert!(confirm.consume());
    assert!(!confirm.is_armed());
    assert!(
        !confirm.consume(),
        "second repeated activation must never re-confirm"
    );

    // 2. Non-destructive draft merge (`P2 #3`).
    assert_eq!(merge_restored_draft("first try", ""), "first try");
    assert_eq!(merge_restored_draft("first try", "   "), "first try");
    assert_eq!(
        merge_restored_draft("first try", "typed after"),
        "first try\n\ntyped after"
    );

    // 3. Bare-Enter composer submission checks (`P2 #9`).
    assert!(should_submit_composer_keydown(
        true, "Enter", false, false, false, false, false, false, false
    ));
    assert!(!should_submit_composer_keydown(
        false, "Enter", false, false, false, false, false, false, false
    ));
    assert!(!should_submit_composer_keydown(
        true, "Enter", true, false, false, false, false, false, false
    ));
    assert!(!should_submit_composer_keydown(
        true, "Enter", false, true, false, false, false, false, false
    ));
    assert!(!should_submit_composer_keydown(
        true, "Enter", false, false, true, false, false, false, false
    ));
    assert!(!should_submit_composer_keydown(
        true, "Enter", false, false, false, true, false, false, false
    ));
    assert!(!should_submit_composer_keydown(
        true, "Enter", false, false, false, false, true, false, false
    ));
    assert!(!should_submit_composer_keydown(
        true, "Enter", false, false, false, false, false, true, false
    ));
    assert!(!should_submit_composer_keydown(
        true, "Enter", false, false, false, false, false, false, true
    ));

    // 4. Share-contact listbox keyboard navigation & lightweight candidates (`P2 #10`).
    assert_eq!(next_listbox_index(0, None, "ArrowDown"), None);
    assert_eq!(next_listbox_index(3, None, "ArrowDown"), Some(0));
    assert_eq!(next_listbox_index(3, Some(0), "ArrowDown"), Some(1));
    assert_eq!(next_listbox_index(3, Some(2), "ArrowDown"), Some(2));
    assert_eq!(next_listbox_index(3, Some(2), "ArrowUp"), Some(1));
    assert_eq!(next_listbox_index(3, Some(0), "ArrowUp"), Some(0));
    assert_eq!(next_listbox_index(3, Some(1), "Home"), Some(0));
    assert_eq!(next_listbox_index(3, Some(0), "End"), Some(2));
    assert_eq!(next_listbox_index(3, Some(1), "Escape"), None);

    let alice = make_contact(1, "Alice");
    let bob = make_contact(2, "Bob");
    let mut req = make_contact(3, "Carol");
    req.request = true;
    let recipients = writable_share_recipients(&[alice.clone(), bob.clone(), req], alice.peer);
    assert_eq!(recipients.len(), 1);
    assert_eq!(recipients[0].peer, bob.peer);
    assert_eq!(recipients[0].label_lower, "bob");

    // 5. Modal backdrop hit-testing (`P2 #8`) and unread label (`P2 #9`).
    assert!(is_point_outside_rect(5.0, 50.0, 10.0, 100.0, 10.0, 100.0));
    assert!(is_point_outside_rect(105.0, 50.0, 10.0, 100.0, 10.0, 100.0));
    assert!(!is_point_outside_rect(50.0, 50.0, 10.0, 100.0, 10.0, 100.0));
    assert_eq!(format_unread_label(1), "1 unread message");
    assert_eq!(format_unread_label(4), "4 unread messages");

    // 6. Shared chat-pane visibility guard (`P2 #4`).
    assert!(is_chat_pane_unobscured(
        true, true, false, false, false, false, false
    ));
    assert!(!is_chat_pane_unobscured(
        false, true, false, false, false, false, false
    ));
    assert!(!is_chat_pane_unobscured(
        true, false, false, false, false, false, false
    ));
    assert!(!is_chat_pane_unobscured(
        true, true, true, false, false, false, false
    ));
    assert!(!is_chat_pane_unobscured(
        true, true, false, true, false, false, false
    ));
    assert!(!is_chat_pane_unobscured(
        true, true, false, false, false, false, true
    ));

    // 7. Invalidated file drag gesture cannot acquire a new destination mid-drag (`P1 #2`).
    let target_a = crate::engine::AttachmentTarget {
        vault_gen: 1,
        peer: alice.peer,
        conversation_gen: 1,
    };
    let target_b = crate::engine::AttachmentTarget {
        vault_gen: 1,
        peer: bob.peer,
        conversation_gen: 1,
    };
    let mut drag = super::DragGestureState::default();
    drag.on_dragenter(Some((target_a, "Alice".into())));
    assert_eq!(drag.captured(), Some((target_a, "Alice")));
    // Chat switches to B mid-drag -> invalidate without resetting depth.
    drag.invalidate_active();
    assert_eq!(drag.captured(), None);
    // Nested dragenter over an element in B MUST NOT re-capture B.
    drag.on_dragenter(Some((target_b, "Bob".into())));
    assert_eq!(drag.captured(), None);
    assert!(!drag.on_dragover(Some(target_b)));
    assert_eq!(drag.on_drop(Some(target_b)), None);
    // After drop (or dragleave back to depth 0), a fresh drag over B captures cleanly.
    drag.on_dragenter(Some((target_b, "Bob".into())));
    assert_eq!(drag.captured(), Some((target_b, "Bob")));
    assert_eq!(drag.on_drop(Some(target_b)), Some(target_b));

    // 8. IntersectionObserver batch collapsing prevents enter-then-exit desync (`P2 #4`).
    let mut visible = std::collections::BTreeSet::new();
    let (added, removed) = super::chat::collapse_visibility_batch(
        &mut visible,
        [(5, true), (5, false), (6, true), (7, false)],
    );
    assert_eq!(added, vec![6]);
    assert!(removed.is_empty());
    assert!(!visible.contains(&5));
    assert!(visible.contains(&6));

    // 9. Incoming batch announcement covers multi-message bursts cleanly (`P3`).
    let m1 = crate::state::Body::Text("hello".into());
    let m2 = crate::state::Body::Text("are you there?".into());
    assert_eq!(
        super::chat::format_incoming_batch_announcement("Alice", &[&m1]),
        Some("Alice: hello".into())
    );
    assert_eq!(
        super::chat::format_incoming_batch_announcement("Alice", &[&m1, &m2]),
        Some("2 new messages from Alice. Latest: Alice: are you there?".into())
    );
}

#[test]
fn round6b_call_ui_invariants() {
    // 1. Unified screen-share presentation state (`P1.4`).
    assert_eq!(
        ScreenShareUiState::from_flags(false, false, false),
        ScreenShareUiState::Inactive
    );
    assert!(!ScreenShareUiState::Inactive.is_active_or_starting());
    assert_eq!(ScreenShareUiState::Inactive.pill_label(), None);
    assert_eq!(
        ScreenShareUiState::Inactive.dock_aria_label(),
        "Share screen"
    );
    assert_eq!(ScreenShareUiState::Inactive.dock_icon(), Icon::ScreenShare);

    let starting = ScreenShareUiState::from_flags(false, true, false);
    assert_eq!(starting, ScreenShareUiState::Starting);
    assert!(starting.is_active_or_starting());
    assert_eq!(starting.pill_label(), Some("Starting screen share…"));
    assert_eq!(starting.dock_aria_label(), "Stop screen sharing");
    assert_eq!(starting.dock_icon(), Icon::ScreenShareOff);

    let sharing = ScreenShareUiState::from_flags(true, false, false);
    assert_eq!(sharing, ScreenShareUiState::Sharing);
    assert_eq!(sharing.pill_label(), Some("Sharing screen"));
    assert_eq!(
        ScreenShareUiState::from_flags(true, false, true).pill_label(),
        Some("Sharing screen + audio")
    );

    // 2. Height-aware PiP width bounds in compact landscape (`600 x 256`, `P2.1`) and
    //    sub-pixel edge tolerance (`RESIZE_STEP_TOLERANCE_PX`, `P2.4`).
    const { assert!(RESIZE_STEP_TOLERANCE_PX > 0.0 && RESIZE_STEP_TOLERANCE_PX < 2.0) };
    let landscape_stage = StageRect {
        left: 12.0,
        top: 8.0,
        right: 588.0,
        bottom: 246.0,
    };
    let (eff_min, eff_max) = effective_pip_width_bounds(landscape_stage, 16.0 / 9.0, 88.0, 460.0);
    assert!(eff_min >= 88.0);
    assert!(
        eff_max <= (238.0 * 16.0 / 9.0) + 1e-6,
        "landscape height must cap max preview width: got {eff_max}"
    );
    let edge_stage = StageRect {
        left: 0.0,
        top: 0.0,
        right: 260.0 - 0.02,
        bottom: 200.0,
    };
    let (w_step, _, _) = compute_corner_resize(
        PipResizeCorner::Se,
        260.0,
        260.0 * 9.0 / 16.0,
        ClientPoint { x: 0.0, y: 0.0 },
        16.0 / 9.0,
        edge_stage,
        120.0,
        260.0,
    );
    assert_eq!(
        w_step, PIP_W_STEPS,
        "sub-pixel rounding noise must not drop max width step"
    );

    // 3. Primary-button-bit `(buttons & 1) == 0` cancels drag & resize even if right button (`2`) is held (`P2.2`).
    let mut drag = PipDragState::Idle;
    drag.on_pointerdown(
        1,
        true,
        0,
        100.0,
        100.0,
        50.0,
        50.0,
        PipBounds {
            min_x: 0.0,
            max_x: 500.0,
            min_y: 0.0,
            max_y: 500.0,
        },
    );
    assert!(matches!(
        drag.on_pointermove(1, 1, 130.0, 100.0),
        PipDragAction::StartDrag { .. }
    ));
    assert_eq!(
        drag.on_pointermove(1, 2, 150.0, 100.0),
        PipDragAction::EndDrag
    );

    let mut resize = PipResizeState::Idle;
    assert!(resize.on_pointerdown(
        PipResizeCorner::Se,
        2,
        true,
        0,
        200.0,
        112.5,
        0.0,
        0.0,
        200.0,
        112.5,
        StageRect {
            left: 0.0,
            top: 0.0,
            right: 800.0,
            bottom: 600.0,
        },
        120.0,
        460.0,
    ));
    assert_eq!(
        resize.on_pointermove(2, 2, 240.0, 135.0),
        PipResizeAction::EndResize
    );

    // 4. Event-level shortcut guard (`default_prevented`, IME `is_composing`, non-repeating Escape, `P1.5`, `P2.10`).
    assert!(should_ignore_call_shortcut_event(
        "m", false, true, false, false, false, false, None, false, false, false
    ));
    assert!(should_ignore_call_shortcut_event(
        "m", false, false, true, false, false, false, None, false, false, false
    ));
    assert!(should_ignore_call_shortcut_event(
        "m", true, false, false, false, false, false, None, false, false, false
    ));
    assert!(!should_ignore_call_shortcut_event(
        "m", false, false, false, false, false, false, None, false, false, false
    ));
    assert_eq!(map_call_shortcut_key("Escape", true), None);
    assert_eq!(
        map_call_shortcut_key("Escape", false),
        Some(CallShortcutAction::CloseDrawer)
    );

    // 5. Atomic MiniPipGeometry & keyboard nudge/resize on compositor slots (`P2.11`, `P3`).
    let mini = MiniPipGeometry::default();
    assert_eq!(mini.x, PIP_GRID_STEPS);
    assert_eq!(mini.y, PIP_GRID_STEPS);
    assert_eq!(mini.w_step, DEFAULT_PIP_W_STEP);
    let nudged = mini.nudge(-4, -6).step_width(3);
    assert_eq!(nudged.x, PIP_GRID_STEPS - 4);
    assert_eq!(nudged.y, PIP_GRID_STEPS - 6);
    assert_eq!(nudged.w_step, DEFAULT_PIP_W_STEP + 3);
    assert_eq!(nudged.nudge(-200, 200).x, 0);
    assert_eq!(nudged.nudge(-200, 200).y, PIP_GRID_STEPS);
    assert_eq!(nudged.step_width(100).w_step, PIP_W_STEPS);

    let avail = AvailableVideoSources::from_call_flags(true, true, false, false, true, false);
    let def = CallCompositorState::default_for(avail);
    let mut comp = def.clone();
    assert!(!comp.is_customized_against(&def));
    comp.nudge_preview(0, -4, 0);
    assert!(comp.is_customized_against(&def));
    comp.step_preview_width(0, 4);
    assert_eq!(comp.previews[0].w_step, DEFAULT_PIP_W_STEP + 4);

    // 6. Device combobox highlight reconciliation & confirmed-selection dispatch (`P1.3`, `P2.8`).
    let dev_a = MediaDeviceInfo {
        device_id: "spk-a".into(),
        kind: MediaDeviceKind::AudioOutput,
        label: "Built-in".into(),
    };
    let dev_b = MediaDeviceInfo {
        device_id: "spk-b".into(),
        kind: MediaDeviceKind::AudioOutput,
        label: "USB DAC".into(),
    };
    assert_eq!(
        reconcile_highlighted_device_id(
            &[dev_a.clone(), dev_b.clone()],
            Some("spk-b"),
            Some("spk-a")
        ),
        Some("spk-b".into())
    );
    // Unplug spk-b -> falls back to selected (spk-a).
    assert_eq!(
        reconcile_highlighted_device_id(std::slice::from_ref(&dev_a), Some("spk-b"), Some("spk-a")),
        Some("spk-a".into())
    );
    // Unconfirmed backend selection (`None`) MUST still dispatch when user picks first option
    // AND speaker picker (`require_confirmed = true`) must display "System default" without
    // falsely marking the first device as selected (`P1.3`, Diff Review #7)!
    assert!(should_dispatch_device_switch(None, "spk-a"));
    assert!(!should_dispatch_device_switch(Some("spk-a"), "spk-a"));
    assert!(should_dispatch_device_switch(Some("spk-b"), "spk-a"));
    assert_eq!(
        active_selected_device_id(&[dev_a.clone(), dev_b.clone()], None, true),
        None
    );
    assert_eq!(
        device_trigger_display_label(&[dev_a.clone(), dev_b.clone()], None, true),
        "System default"
    );
    assert_eq!(
        active_selected_device_id(&[dev_a.clone(), dev_b.clone()], Some("spk-b"), true),
        Some("spk-b".into())
    );
    assert_eq!(
        device_trigger_display_label(&[dev_a.clone(), dev_b.clone()], Some("spk-b"), true),
        "USB DAC"
    );
    assert_eq!(
        active_selected_device_id(&[dev_a, dev_b], None, false),
        Some("spk-a".into())
    );

    // 7. Connection quality telemetry tiers & stale-stats indicator (`P2.5`, `P3`).
    assert_eq!(
        connection_quality_label(Some(42), false),
        ("Excellent", "good")
    );
    assert_eq!(connection_quality_label(Some(140), false), ("Good", "good"));
    assert_eq!(connection_quality_label(Some(280), false), ("Fair", "fair"));
    assert_eq!(connection_quality_label(Some(500), false), ("Poor", "poor"));
    assert_eq!(
        connection_quality_label(None, false),
        ("Measuring…", "neutral")
    );
    assert_eq!(
        connection_quality_label(Some(35), true),
        ("Telemetry delayed", "stale")
    );
    assert_eq!(CALL_CHROME_AUTO_HIDE_MS, 4_000);
}

#[test]
fn round7d2_drag_blur_and_voice_draft_invariants() {
    use super::composer::{
        ComposerContextAction, MAX_PENDING_VOICE_COMMITS, VaultVoiceCommitPool,
        VoiceCapacityStatus, VoiceIdleReason, composer_context_action,
        voice_recorder_transition_announcement,
    };

    let target_a = crate::engine::AttachmentTarget {
        vault_gen: 1,
        peer: pq_identity::AccountId::from_bytes([0x11; 32]),
        conversation_gen: 1,
    };
    let target_b = crate::engine::AttachmentTarget {
        vault_gen: 1,
        peer: pq_identity::AccountId::from_bytes([0x22; 32]),
        conversation_gen: 1,
    };

    // 1. Round 7d #1: Window blur mid-drag MUST preserve invalidation and depth so nested
    //    `dragenter` over conversation B cannot acquire B and drop into it.
    let mut drag = super::DragGestureState::default();
    assert!(drag.is_idle());
    drag.on_dragenter(Some((target_a, "Alice".into())));
    assert!(!drag.is_idle());
    assert_eq!(drag.captured(), Some((target_a, "Alice")));
    drag.invalidate_active();
    drag.on_blur();
    assert!(!drag.is_idle());
    drag.on_dragenter(Some((target_b, "Bob".into())));
    assert_eq!(drag.captured(), None);
    assert!(!drag.on_dragover(Some(target_b)));
    assert_eq!(drag.on_drop(Some(target_b)), None);
    assert!(drag.is_idle());

    // Blur during an active (not yet invalidated) drag also invalidates it.
    drag.on_dragenter(Some((target_a, "Alice".into())));
    drag.on_blur();
    assert_eq!(drag.captured(), None);
    drag.on_dragenter(Some((target_b, "Bob".into())));
    assert_eq!(drag.captured(), None);
    assert_eq!(drag.on_drop(Some(target_b)), None);

    // Unmatched dragleave from idle never goes negative; next dragenter immediately captures.
    drag.on_dragleave();
    drag.on_dragleave();
    assert!(drag.is_idle());
    drag.on_dragenter(Some((target_a, "Alice".into())));
    assert_eq!(drag.captured(), Some((target_a, "Alice")));

    // Abandoned drag after blur recovers cleanly at definitive boundary (`reset`).
    drag.on_blur();
    assert!(!drag.is_idle());
    drag.reset();
    assert!(drag.is_idle());
    drag.on_dragenter(Some((target_b, "Bob".into())));
    assert_eq!(drag.captured(), Some((target_b, "Bob")));
    assert_eq!(drag.on_drop(Some(target_b)), Some(target_b));

    // 2. Round 7d #2: Queued local persistence announces saving (not sent or discarded).
    assert_eq!(
        voice_recorder_transition_announcement(
            RecorderPhase::Preview,
            RecorderPhase::Idle,
            VoiceIdleReason::Queued
        ),
        Some("Saving voice message…")
    );
    assert_eq!(
        voice_recorder_transition_announcement(
            RecorderPhase::Finishing,
            RecorderPhase::Idle,
            VoiceIdleReason::Queued
        ),
        Some("Saving voice message…")
    );
    assert_eq!(
        voice_recorder_transition_announcement(
            RecorderPhase::Preview,
            RecorderPhase::Idle,
            VoiceIdleReason::Discarded
        ),
        Some("Voice recording discarded.")
    );
    assert_eq!(
        voice_recorder_transition_announcement(
            RecorderPhase::Starting,
            RecorderPhase::Idle,
            VoiceIdleReason::Queued
        ),
        None
    );

    // 3. Round 7d #4 + Round 8d diff P2: Calls preserve completed previews (pausing playback only),
    //    adopt already-finalizing JS recordings (`voice_finalizing=true`), let in-flight
    //    `Stopping` / `Finishing` finalizations settle safely into preview, cancel only live mic
    //    capture (`Starting | Recording | Paused` when not finalizing), and hard-clear on lock /
    //    chat switch / disabled.
    assert_eq!(
        composer_context_action(true, true, false, true, false, RecorderPhase::Preview, true),
        ComposerContextAction::PausePreviewOnly
    );
    assert_eq!(
        composer_context_action(
            true,
            true,
            false,
            true,
            false,
            RecorderPhase::Starting,
            false
        ),
        ComposerContextAction::CancelActiveCapture
    );
    assert_eq!(
        composer_context_action(
            true,
            true,
            false,
            true,
            false,
            RecorderPhase::Recording,
            false
        ),
        ComposerContextAction::CancelActiveCapture
    );
    assert_eq!(
        composer_context_action(
            true,
            true,
            false,
            true,
            true,
            RecorderPhase::Recording,
            false
        ),
        ComposerContextAction::AdoptFinalizing
    );
    assert_eq!(
        composer_context_action(true, true, false, true, true, RecorderPhase::Paused, false),
        ComposerContextAction::AdoptFinalizing
    );
    assert_eq!(
        composer_context_action(true, true, false, true, false, RecorderPhase::Paused, false),
        ComposerContextAction::CancelActiveCapture
    );
    assert_eq!(
        composer_context_action(
            true,
            true,
            false,
            true,
            false,
            RecorderPhase::Stopping,
            false
        ),
        ComposerContextAction::Keep
    );
    assert_eq!(
        composer_context_action(
            true,
            true,
            false,
            true,
            false,
            RecorderPhase::Finishing,
            false
        ),
        ComposerContextAction::Keep
    );
    assert_eq!(
        composer_context_action(true, true, false, true, false, RecorderPhase::Idle, false),
        ComposerContextAction::Keep
    );
    assert_eq!(
        composer_context_action(
            false,
            true,
            false,
            false,
            false,
            RecorderPhase::Preview,
            true
        ),
        ComposerContextAction::CancelAll
    );
    assert_eq!(
        composer_context_action(
            true,
            false,
            false,
            false,
            false,
            RecorderPhase::Preview,
            true
        ),
        ComposerContextAction::CancelAll
    );
    assert_eq!(
        composer_context_action(true, true, true, false, false, RecorderPhase::Preview, true),
        ComposerContextAction::CancelAll
    );
    assert_eq!(
        composer_context_action(
            true,
            true,
            false,
            false,
            false,
            RecorderPhase::Preview,
            true
        ),
        ComposerContextAction::Keep
    );

    // 4. Round 7d #2 + Round 8d diff P3: Production `VaultVoiceCommitPool` applies strict per-chat
    //    capacity backpressure across mixed pending + failed entries (never silently evicting older
    //    recordings) and retains failed saves until explicitly discarded or successfully sent.
    assert_eq!(MAX_PENDING_VOICE_COMMITS, 2);
    let mut pool = VaultVoiceCommitPool::<&'static str>::default();
    assert_eq!(
        pool.capacity_status(1, target_a.peer, 7),
        VoiceCapacityStatus::Available
    );
    assert_eq!(pool.reserve(1, target_a.peer, 7, 1, 1500, "clip-a"), Ok(()));
    assert_eq!(pool.reserve(1, target_a.peer, 7, 2, 2500, "clip-b"), Ok(()));
    assert_eq!(
        pool.capacity_status(1, target_a.peer, 7),
        VoiceCapacityStatus::ChatFull
    );
    assert_eq!(
        pool.reserve(1, target_a.peer, 7, 3, 3500, "clip-c"),
        Err("clip-c")
    );

    // Clip A fails while Clip B is still pending -> mixed 1 failed + 1 pending still rejects 3rd!
    assert!(pool.mark_failed(1, true, "quota exceeded".into()));
    let summaries = pool.failed_summaries();
    assert_eq!(summaries.len(), 1);
    assert_eq!(summaries[0].token, 1);
    assert_eq!(summaries[0].peer, target_a.peer);
    assert_eq!(summaries[0].conversation_gen, 7);
    assert_eq!(summaries[0].duration_ms, 1500);
    assert_eq!(summaries[0].error, "quota exceeded");
    assert_eq!(
        pool.capacity_status(1, target_a.peer, 7),
        VoiceCapacityStatus::ChatFull
    );
    assert_eq!(
        pool.reserve(1, target_a.peer, 7, 3, 3500, "clip-c"),
        Err("clip-c")
    );

    // Explicitly discarding/consuming Clip A frees its slot while Clip B completes.
    assert_eq!(pool.take(1), Some((1, target_a.peer, 7, "clip-a")));
    assert!(pool.failed_summaries().is_empty());
    assert_eq!(
        pool.capacity_status(1, target_a.peer, 7),
        VoiceCapacityStatus::Available
    );
    assert_eq!(pool.reserve(1, target_a.peer, 7, 3, 3500, "clip-c"), Ok(()));

    // Failing after conversation deletion drops the stale entry cleanly.
    assert!(!pool.mark_failed(3, false, "gone".into()));
    assert!(pool.failed_summaries().is_empty());
}

#[test]
fn round7d3_preview_lanes_diagrams_keyboard_and_topbar_status_invariants() {
    use super::{
        TopBarHealth, topbar_health_announcement, topbar_sync_chip_label,
        viewer::{
            EnhanceLane, EnhancePlan, SlideKeyAction, enhance_lane, mermaid_diagram_caption,
            slide_keydown_action,
        },
        voice::{VoiceWaveformKeyAction, voice_waveform_key_action},
    };
    use crate::state::Link;
    use e2ee_chat_preview::language;

    // 1. Round 7d #9: Diagrams and independent code language groups map to distinct worker lanes.
    let rust_lang = language::of_block("rust").unwrap();
    let js_lang = language::of_block("js").unwrap();
    let py_lang = language::of_block("python").unwrap();
    assert_eq!(
        enhance_lane(EnhancePlan::Diagram),
        Some(EnhanceLane::Diagram)
    );
    assert_eq!(
        enhance_lane(EnhancePlan::Highlight(rust_lang)),
        Some(EnhanceLane::Code(rust_lang.group))
    );
    assert_ne!(
        enhance_lane(EnhancePlan::Diagram),
        enhance_lane(EnhancePlan::Highlight(rust_lang))
    );
    assert_ne!(
        enhance_lane(EnhancePlan::Highlight(rust_lang)),
        enhance_lane(EnhancePlan::Highlight(js_lang))
    );
    assert_ne!(
        enhance_lane(EnhancePlan::Highlight(js_lang)),
        enhance_lane(EnhancePlan::Highlight(py_lang))
    );
    assert_eq!(enhance_lane(EnhancePlan::Skip("too large")), None);

    // 2. Round 7d #14: Mermaid diagram captions skip comments and identify diagram kinds.
    assert_eq!(
        mermaid_diagram_caption("%% comment\nflowchart TD\nA --> B"),
        "Mermaid flowchart diagram"
    );
    assert_eq!(
        mermaid_diagram_caption("sequenceDiagram\nAlice->>Bob: Hi"),
        "Mermaid sequence diagram"
    );
    assert_eq!(
        mermaid_diagram_caption("stateDiagram-v2\n[*] --> Active"),
        "Mermaid state diagram"
    );
    assert_eq!(mermaid_diagram_caption("unknownKind\nx"), "Mermaid diagram");

    // 3. Round 7d #20: Slide keyboard navigation ignores composition, typing, modified chords
    //    (including Shift), and repeated fullscreen toggle keys.
    assert_eq!(
        slide_keydown_action("ArrowRight", false, false, false, false, false, false),
        SlideKeyAction::Move(1, 0)
    );
    assert_eq!(
        slide_keydown_action("ArrowLeft", false, false, false, true, false, false),
        SlideKeyAction::None
    );
    assert_eq!(
        slide_keydown_action("PageDown", false, false, false, true, false, false),
        SlideKeyAction::None
    );
    assert_eq!(
        slide_keydown_action("ArrowRight", false, true, false, false, false, false),
        SlideKeyAction::None
    );
    assert_eq!(
        slide_keydown_action("f", false, false, false, false, false, false),
        SlideKeyAction::ToggleFullScreen
    );
    assert_eq!(
        slide_keydown_action("f", false, false, false, false, true, false),
        SlideKeyAction::None
    );
    assert_eq!(
        slide_keydown_action("Escape", false, false, false, false, false, true),
        SlideKeyAction::ExitFullScreen
    );
    assert_eq!(
        slide_keydown_action("Escape", false, false, false, false, true, true),
        SlideKeyAction::None
    );
    assert_eq!(
        slide_keydown_action("Escape", false, false, false, false, false, false),
        SlideKeyAction::None
    );

    // 4. Round 7d #20: Voice waveform consumes repeated Space/Enter without toggling playback
    //    (so holding Space never scrolls the page), while preserving repeated Arrow seeking.
    assert_eq!(
        voice_waveform_key_action(" ", false, false, false, false, false, true, true),
        VoiceWaveformKeyAction::TogglePlay {
            stop_propagation: false
        }
    );
    assert_eq!(
        voice_waveform_key_action(" ", false, false, false, true, false, true, true),
        VoiceWaveformKeyAction::ConsumeOnly {
            stop_propagation: false
        }
    );
    assert_eq!(
        voice_waveform_key_action(" ", false, false, false, true, false, true, false),
        VoiceWaveformKeyAction::ConsumeOnly {
            stop_propagation: true
        }
    );
    assert_eq!(
        voice_waveform_key_action("Enter", false, false, false, true, false, true, true),
        VoiceWaveformKeyAction::ConsumeOnly {
            stop_propagation: false
        }
    );
    assert_eq!(
        voice_waveform_key_action("ArrowRight", false, false, false, true, false, true, true),
        VoiceWaveformKeyAction::SeekDelta(5.0)
    );
    assert_eq!(
        voice_waveform_key_action("ArrowLeft", false, false, true, false, false, true, true),
        VoiceWaveformKeyAction::None
    );

    // 5. Round 7d #25: TopBar shows concise non-color status text when connecting/syncing/offline
    //    and emits restrained live announcements strictly on meaningful transitions.
    assert_eq!(
        topbar_sync_chip_label(true, false, &Link::Synced(10)),
        Some("Update")
    );
    assert_eq!(
        topbar_sync_chip_label(false, true, &Link::Offline("net".into())),
        Some("Offline")
    );
    assert_eq!(
        topbar_sync_chip_label(false, false, &Link::Connecting),
        Some("Connecting…")
    );
    assert_eq!(
        topbar_sync_chip_label(false, true, &Link::Synced(10)),
        Some("Syncing…")
    );
    assert_eq!(
        topbar_sync_chip_label(false, false, &Link::Synced(10)),
        None
    );
    assert_eq!(
        topbar_health_announcement(TopBarHealth::Synced, TopBarHealth::Offline),
        Some("Offline, retrying.")
    );
    assert_eq!(
        topbar_health_announcement(TopBarHealth::Offline, TopBarHealth::Synced),
        Some("Back online and synced.")
    );
    assert_eq!(
        topbar_health_announcement(TopBarHealth::Connecting, TopBarHealth::Synced),
        None
    );
    assert_eq!(
        topbar_health_announcement(TopBarHealth::Synced, TopBarHealth::UpdateRequired),
        Some("App update required.")
    );
}

#[test]
fn round7d4_chunked_structured_media_retention_and_observer_fallback_invariants() {
    use super::{
        chat::rect_positively_intersects_viewport,
        media::{FallbackMediaZone, classify_fallback_media_zone, should_evict_offscreen_media},
        viewer::{
            ARCHIVE_CHUNK_ENTRIES, ARCHIVE_INITIAL_ENTRIES, TABLE_CHUNK_ROWS, TABLE_INITIAL_ROWS,
            next_structured_chunk_end, table_rows_per_chunk,
        },
    };

    // 1. Round 7d #11: Structured table/archive chunk cursor advances monotonically & clamps,
    //    and wide tables bound per-frame cell counts cleanly.
    const {
        assert!(TABLE_INITIAL_ROWS > 0 && TABLE_CHUNK_ROWS > 0);
        assert!(ARCHIVE_INITIAL_ENTRIES > 0 && ARCHIVE_CHUNK_ENTRIES > 0);
    }
    assert_eq!(next_structured_chunk_end(120, 1000, 150), 270);
    assert_eq!(next_structured_chunk_end(950, 1000, 150), 1000);
    assert_eq!(next_structured_chunk_end(1000, 1000, 150), 1000);
    assert_eq!(next_structured_chunk_end(0, 10, 0), 1);
    assert_eq!(table_rows_per_chunk(4, 1_600, 120), 120);
    assert_eq!(table_rows_per_chunk(100, 1_600, 120), 16);
    assert_eq!(table_rows_per_chunk(10_000, 1_600, 120), 1);

    // 2. Round 7d #12: Offscreen media eviction releases idle buffers while preserving playing,
    //    focused, loading, and viewer-open media; dual-threshold fallback zones classify cleanly.
    assert!(should_evict_offscreen_media(
        true, false, false, false, false
    ));
    assert!(!should_evict_offscreen_media(
        false, false, false, false, false
    ));
    assert!(!should_evict_offscreen_media(
        true, true, false, false, false
    ));
    assert!(!should_evict_offscreen_media(
        true, false, true, false, false
    ));
    assert!(!should_evict_offscreen_media(
        true, false, false, true, false
    ));
    assert!(!should_evict_offscreen_media(
        true, false, false, false, true
    ));
    assert_eq!(
        classify_fallback_media_zone(150.0, 250.0, 200.0, 100.0, 100.0, 600.0),
        FallbackMediaZone::Near
    );
    assert_eq!(
        classify_fallback_media_zone(750.0, 850.0, 200.0, 100.0, 100.0, 600.0),
        FallbackMediaZone::Near
    );
    assert_eq!(
        classify_fallback_media_zone(900.0, 1000.0, 200.0, 100.0, 100.0, 600.0),
        FallbackMediaZone::Retained
    );
    assert_eq!(
        classify_fallback_media_zone(1550.0, 1650.0, 200.0, 100.0, 100.0, 600.0),
        FallbackMediaZone::Far
    );
    assert_eq!(
        classify_fallback_media_zone(100.0, 200.0, 0.0, 100.0, 100.0, 600.0),
        FallbackMediaZone::UnlaidOut
    );

    // 3. Round 7d #23: Transcript fallback geometry check requires strictly positive overlap area.
    let viewport = (100.0, 600.0, 0.0, 400.0);
    assert!(rect_positively_intersects_viewport(
        (150.0, 200.0, 10.0, 300.0),
        viewport
    ));
    // Edge-touching zero-area intersection is NOT positively visible.
    assert!(!rect_positively_intersects_viewport(
        (600.0, 650.0, 10.0, 300.0),
        viewport
    ));
    assert!(!rect_positively_intersects_viewport(
        (50.0, 100.0, 10.0, 300.0),
        viewport
    ));
    // Zero-size or non-finite rect fails closed.
    assert!(!rect_positively_intersects_viewport(
        (200.0, 200.0, 10.0, 300.0),
        viewport
    ));
    assert!(!rect_positively_intersects_viewport(
        (f64::NAN, 200.0, 10.0, 300.0),
        viewport
    ));
}

#[test]
fn round8a1_call_safety_focus_pip_devices_fullscreen_and_reduced_motion_invariants() {
    use super::call::{
        DevicePickerKeyAction, FullscreenInFlight, PreviewSwapKeyAction,
        classify_device_picker_key, classify_preview_swap_key,
        should_settle_fullscreen_error_event, should_transfer_call_focus,
    };

    // 1. Round 8a #1 (P1): Preview swap hit-target supports both Enter & Space (consuming repeats)
    //    and shortcut target classification treats `[role="button"]` like native `<button>` so
    //    Space on previews never activates push-to-talk while preserving mute-button PTT.
    assert_eq!(
        classify_preview_swap_key("Enter", false, false, 2, 2),
        Some(PreviewSwapKeyAction::Swap)
    );
    assert_eq!(
        classify_preview_swap_key(" ", false, false, 2, 2),
        Some(PreviewSwapKeyAction::Swap)
    );
    assert_eq!(
        classify_preview_swap_key(" ", false, true, 2, 2),
        Some(PreviewSwapKeyAction::ConsumeOnly)
    );
    assert_eq!(
        classify_preview_swap_key("Enter", false, true, 2, 2),
        Some(PreviewSwapKeyAction::ConsumeOnly)
    );
    assert_eq!(
        classify_preview_swap_key("ArrowRight", true, true, 2, 2),
        Some(PreviewSwapKeyAction::ResizeWidth(2))
    );
    assert_eq!(
        classify_preview_swap_key("ArrowLeft", false, true, 2, 2),
        Some(PreviewSwapKeyAction::Nudge(-2, 0))
    );
    let shortcuts_src = include_str!("call/shortcuts.rs");
    assert!(
        shortcuts_src.contains("closest(\"button, [role=\\\"button\\\"]\")"),
        "global call shortcut guard must classify [role=\"button\"] as BUTTON to block preview Space PTT"
    );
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

    // 2. Round 8a #8 (P2): Minimized & stage PiP CSS width bounds respect usable viewport/stage height.
    let short_landscape = StageRect {
        left: 16.0,
        right: 784.0,
        top: 64.0,
        bottom: 162.0,
    };
    let (eff_min, eff_max) = effective_pip_width_bounds(short_landscape, 16.0 / 9.0, 112.0, 360.0);
    assert!((eff_min - 112.0).abs() < 1e-6);
    assert!((eff_max - (98.0 * 16.0 / 9.0)).abs() < 1e-6);
    let css = include_str!("../../style.css");
    assert!(
        css.contains("--pip-cap-w: max(0px, min(calc(100vw - var(--pip-pad-l) - var(--pip-pad-r)), calc((100dvh - var(--pip-pad-t) - var(--pip-pad-b)) * 16 / 9)))"),
        ".call-mini-pip must cap CSS width bounds against usable viewport width and 16:9 usable height"
    );
    assert!(
        css.contains("container-type: size;")
            && css.contains("--pip-cap-w: max(0px, min(100cqw, calc(100cqh * 16 / 9)))"),
        ".call-stage-pip must cap CSS width bounds against content-box cqw/cqh without double-subtracting padding"
    );

    // 3. Round 8a #9 (P2): Keyboard focus transfers only when focus was stranded/hidden/retiring.
    assert!(should_transfer_call_focus(true, false, false, false));
    assert!(should_transfer_call_focus(false, true, false, false));
    assert!(should_transfer_call_focus(false, false, true, false));
    assert!(should_transfer_call_focus(false, false, false, true));
    assert!(!should_transfer_call_focus(false, false, false, false));

    // 4. Round 8a #10 (P2): Holding Enter/Space on a closed or open device picker never auto-commits.
    assert_eq!(
        classify_device_picker_key(false, "Enter", false),
        Some(DevicePickerKeyAction::Open { prefer_last: false })
    );
    assert_eq!(
        classify_device_picker_key(false, " ", false),
        Some(DevicePickerKeyAction::Open { prefer_last: false })
    );
    assert_eq!(
        classify_device_picker_key(true, "Enter", true),
        Some(DevicePickerKeyAction::ConsumeOnly)
    );
    assert_eq!(
        classify_device_picker_key(true, " ", true),
        Some(DevicePickerKeyAction::ConsumeOnly)
    );
    assert_eq!(
        classify_device_picker_key(false, "Enter", true),
        Some(DevicePickerKeyAction::ConsumeOnly)
    );
    assert_eq!(
        classify_device_picker_key(true, "ArrowDown", true),
        Some(DevicePickerKeyAction::MoveHighlight(1))
    );
    assert_eq!(
        classify_device_picker_key(true, "Enter", false),
        Some(DevicePickerKeyAction::CommitHighlighted)
    );

    // 5. Round 8a #11 (P2 call) & #21 (P3): Inset forced-colors preview focus + reduced-motion gating.
    assert!(css.contains(
        ".call-pip-swap-hit:focus-visible { outline: 3px solid Highlight; outline-offset: -3px; }"
    ));
    assert!(css.contains(
        "@media (hover: hover) and (prefers-reduced-motion: no-preference) {\n  .theme-card:hover { transform: translateY(-1px); }\n}"
    ));
    assert!(css.contains(
        "@media (prefers-reduced-motion: no-preference) {\n  .btn:not(:disabled):active { transform: scale(.98); }\n}"
    ));
    assert!(css.contains(
        "@media (prefers-reduced-motion: no-preference) {\n  .btn.icon.call-ctrl:not(:disabled):active { transform: scale(.95); }\n}"
    ));

    // 6. Round 8a #13 & diff #7: Fullscreen error events never release Promise-backed or unrelated
    //    operations, while EventOnly accepts overlay or document targets for both enter and exit.
    assert_eq!(
        should_settle_fullscreen_error_event(
            FullscreenInFlight::Promise {
                gen_id: 1,
                entering: true,
            },
            true,
            false
        ),
        None
    );
    assert_eq!(
        should_settle_fullscreen_error_event(
            FullscreenInFlight::EventOnly {
                gen_id: 2,
                entering: true,
            },
            false,
            false
        ),
        None
    );
    assert_eq!(
        should_settle_fullscreen_error_event(
            FullscreenInFlight::EventOnly {
                gen_id: 2,
                entering: true,
            },
            false,
            true
        ),
        Some(true)
    );
    assert_eq!(
        should_settle_fullscreen_error_event(
            FullscreenInFlight::EventOnly {
                gen_id: 2,
                entering: true,
            },
            true,
            false
        ),
        Some(true)
    );
    assert_eq!(
        should_settle_fullscreen_error_event(
            FullscreenInFlight::EventOnly {
                gen_id: 3,
                entering: false,
            },
            false,
            true
        ),
        Some(false)
    );

    // 7. Round 8a #14 (P3): Drag and corner resize consume final pointer-up coordinates.
    let drag_bounds = PipBounds {
        min_x: 0.0,
        max_x: 1000.0,
        min_y: 0.0,
        max_y: 500.0,
    };
    let mut drag = PipDragState::Idle;
    drag.on_pointerdown(1, true, 0, 100.0, 100.0, 100.0, 100.0, drag_bounds);
    assert_eq!(
        drag.on_pointermove(1, 1, 120.0, 100.0),
        PipDragAction::StartDrag { x: 6, y: 10 }
    );
    // Final pointerup jumps to x=200 without an extra pointermove -> release position wins.
    assert_eq!(
        drag.on_pointerup(1, 200.0, 100.0),
        PipDragAction::EndDragAt { x: 10, y: 10 }
    );

    let stage = StageRect {
        left: 0.0,
        right: 1000.0,
        top: 0.0,
        bottom: 600.0,
    };
    let mut rs = PipResizeState::Idle;
    assert!(rs.on_pointerdown(
        PipResizeCorner::Se,
        2,
        true,
        0,
        320.0,
        223.75,
        100.0,
        100.0,
        220.0,
        123.75,
        stage,
        120.0,
        460.0
    ));
    let moved = rs.on_pointermove(2, 1, 340.0, 235.0);
    let released = rs.on_pointerup(2, 460.0, 302.5);
    match (moved, released) {
        (
            PipResizeAction::Resize { w_step: w1, .. },
            PipResizeAction::EndResizeAt { w_step: w2, .. },
        ) => assert!(
            w2 > w1,
            "pointerup resize width {w2} must advance past move {w1}"
        ),
        other => panic!("unexpected resize transition: {other:?}"),
    }
    assert!(!rs.is_resizing());

    // Round 8a diff #9: A stationary corner press/release or collapsed width range (`max_w <= min_w`)
    // must return `EndResize` without overwriting saved PiP geometry.
    assert!(rs.on_pointerdown(
        PipResizeCorner::Nw,
        3,
        true,
        0,
        100.0,
        100.0,
        100.0,
        100.0,
        103.0,
        58.0,
        stage,
        103.0,
        103.0
    ));
    assert_eq!(rs.on_pointerup(3, 100.0, 100.0), PipResizeAction::EndResize);
    assert!(!rs.is_resizing());
}

#[test]
fn round8a2_dialogs_files_sidebar_contrast_and_sw_invariants() {
    use super::dialogs::{
        ModalScreen, should_apply_qr_copy_completion, should_auto_close_after_name_save,
        should_reopen_disarmed_confirm_close,
    };

    // 1. Round 8a #5: Name-saving dialogs auto-close only when the submitted draft & input remain
    //    unchanged while persistence was in flight.
    assert!(should_auto_close_after_name_save(
        false,
        true,
        Some(1),
        Some(1),
        "Alice",
        "Alice"
    ));
    assert!(!should_auto_close_after_name_save(
        false,
        true,
        Some(1),
        Some(2),
        "Alice",
        "Alice B"
    ));
    assert!(!should_auto_close_after_name_save(
        false, true, None, None, "Alice", "Alice B"
    ));
    assert!(!should_auto_close_after_name_save(
        true,
        true,
        Some(1),
        Some(1),
        "Alice",
        "Alice"
    ));
    assert!(!should_auto_close_after_name_save(
        false,
        false,
        Some(1),
        Some(1),
        "Alice",
        "Alice"
    ));

    // 2. Round 8a #16: Non-cancelable native close reopens only the exact screen whose destructive
    //    confirmation was just disarmed.
    let peer = AccountId::from_bytes([0x42; 32]);
    assert!(should_reopen_disarmed_confirm_close(
        Some(ModalScreen::Contact(peer)),
        ModalScreen::Contact(peer)
    ));
    assert!(!should_reopen_disarmed_confirm_close(
        Some(ModalScreen::Contact(peer)),
        ModalScreen::Settings
    ));
    assert!(!should_reopen_disarmed_confirm_close(
        Some(ModalScreen::None),
        ModalScreen::None
    ));
    assert!(!should_reopen_disarmed_confirm_close(
        None,
        ModalScreen::Contact(peer)
    ));

    // 3. Round 8a #19: QR image clipboard completion ignores stale generations, changed links,
    //    and disposed dialogs.
    assert!(should_apply_qr_copy_completion(
        false,
        2,
        2,
        "https://chat.example/#key-a",
        "https://chat.example/#key-a"
    ));
    assert!(!should_apply_qr_copy_completion(
        true,
        2,
        2,
        "https://chat.example/#key-a",
        "https://chat.example/#key-a"
    ));
    assert!(!should_apply_qr_copy_completion(
        false,
        1,
        2,
        "https://chat.example/#key-a",
        "https://chat.example/#key-a"
    ));
    assert!(!should_apply_qr_copy_completion(
        false,
        2,
        2,
        "https://chat.example/#key-a",
        "https://chat.example/#key-b"
    ));

    // 4. Round 8a #6, #11 (files), #12, #20: Memoized per-item `gone`, shared `deleting` ownership,
    //    inset `.tile-open` focus ring, high-contrast Sakura Aqua Neko selection + checkmark, and
    //    independent unread badge alongside call indicators in sidebar.
    let files_src = include_str!("files.rs");
    assert!(files_src.contains("let gone = Memo::new("));
    assert!(files_src.contains("<Show when=move || !gone.get()>"));
    let sidebar_src = include_str!("sidebar.rs");
    assert!(sidebar_src.contains("class=\"chat-trail\""));
    let dialogs_src = include_str!("dialogs.rs");
    assert!(dialogs_src.contains("class=\"share-option-check\""));

    let css = include_str!("../../style.css");
    assert!(css.contains(".tile:has(.tile-open:focus-visible)::after {"));
    assert!(css.contains("--accent-line: #c84b7d;"));
    assert!(css.contains(".share-option.selected { border-color: var(--accent);"));
    assert!(css.contains(
        ".theme-mode-btn.active { background: var(--raised-strong); border-color: var(--accent);"
    ));
    assert!(css.contains(".chat-trail { flex: none; display: inline-flex;"));

    // 5. Round 8a #2, #18 & diff #1, #2: Service worker tracks exact prior-generation cache names
    //    at activation, never deletes newer installs or evicts another open tab's cache, and
    //    re-verifies shell completeness on online fetches.
    let sw_src = include_str!("../../media-worker.js");
    assert!(sw_src.contains("preserveForOpenClients: true"));
    assert!(sw_src.contains("prunableOldCaches"));
    assert!(sw_src.contains("remainingOtherWindows"));
    assert!(sw_src.contains("maybePruneDeferredShellCaches"));
    assert!(sw_src.contains("verifyCurrentShellComplete"));
    // Round 8f M10, L1, L2, L3 invariants in `media-worker.js` and `post_build.sh`.
    assert!(sw_src.contains("APP_SHELL_ASSET_META"));
    assert!(sw_src.contains("unsupportedMultiRange"));
    assert!(sw_src.contains("onmessageerror"));
    assert!(sw_src.contains("replacesClientId"));
}

#[test]
fn round8f3_media_worker_integrity_ranges_streaming_and_pruning_harness() {
    use std::process::Command;

    let sw_path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("media-worker.js");
    let script = r#"
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const fs = require('node:fs');
const vm = require('node:vm');

const rawSw = fs.readFileSync(process.argv[1], 'utf8');
const wasmBytes = Buffer.from([0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00]);
const indexBytes = Buffer.from('<!doctype html><html></html>', 'utf8');
const manifestBytes = Buffer.from('{"name":"ratchetx2"}', 'utf8');
const sha256 = (b) => crypto.createHash('sha256').update(b).digest('hex');

const stamped = rawSw
  .replace("const APP_SHELL_VERSION = '__APP_SHELL_VERSION__';", "const APP_SHELL_VERSION = 'abcdef1234567890';")
  .replace("const APP_SHELL_ASSETS = [];", 'const APP_SHELL_ASSETS = ["/assets/app-12345678_bg.wasm"];')
  .replace("const APP_SHELL_ENTRYPOINT_HASHES = {};", `const APP_SHELL_ENTRYPOINT_HASHES = ${JSON.stringify({ '/': sha256(indexBytes), '/manifest.webmanifest': sha256(manifestBytes) })};`)
  .replace("const APP_SHELL_ASSET_META = {};", `const APP_SHELL_ASSET_META = ${JSON.stringify({ '/assets/app-12345678_bg.wasm': { sha256: sha256(wasmBytes), kind: 'wasm' } })};`);

class FakeCache {
  constructor() { this.map = new Map(); }
  async match(key) {
    const k = typeof key === 'string' ? key : key.url;
    const v = this.map.get(k);
    return v ? v.clone() : undefined;
  }
  async put(key, res) {
    const k = typeof key === 'string' ? key : key.url;
    this.map.set(k, res.clone());
  }
  async delete(key) {
    const k = typeof key === 'string' ? key : key.url;
    return this.map.delete(k);
  }
}

class FakeCacheStorage {
  constructor() { this.caches = new Map(); }
  async has(name) { return this.caches.has(name); }
  async keys() { return Array.from(this.caches.keys()); }
  async open(name) {
    if (!this.caches.has(name)) this.caches.set(name, new FakeCache());
    return this.caches.get(name);
  }
  async delete(name) { return this.caches.delete(name); }
}

function markBasic(res) {
  Object.defineProperty(res, 'type', { value: 'basic' });
  Object.defineProperty(res, 'redirected', { value: false });
  const origClone = res.clone.bind(res);
  res.clone = () => markBasic(origClone());
  return res;
}

function makeBasicResponse(body, contentType) {
  return markBasic(new Response(body, { status: 200, headers: { 'Content-Type': contentType } }));
}

(async () => {
  const cacheStorage = new FakeCacheStorage();
  let currentWindows = [{ id: 'tab-old' }];
  let pageHandler = null;
  const listeners = new Map();

  class SwRequest extends Request {
    constructor(input, init) {
      const resolved = typeof input === 'string' && input.startsWith('/')
        ? `https://chat.example${input}`
        : input;
      super(resolved, init);
    }
  }

  const sandbox = {
    URL, Request: SwRequest, Response, Headers, ReadableStream, AbortController, DOMException,
    Uint8Array, ArrayBuffer, DataView, MessageChannel, Promise, Map, Set, Number, BigInt,
    String, Object, Array, JSON, Math, Boolean, Error, setTimeout, clearTimeout,
    crypto: globalThis.crypto,
    fetch: async (req) => {
      const raw = typeof req === 'string' ? req : req.url;
      const pathname = raw.startsWith('http') ? new URL(raw).pathname : raw;
      if (pathname === '/') return makeBasicResponse(indexBytes, 'text/html');
      if (pathname === '/manifest.webmanifest') return makeBasicResponse(manifestBytes, 'application/manifest+json');
      if (pathname === '/assets/app-12345678_bg.wasm') return makeBasicResponse(wasmBytes, 'application/wasm');
      return new Response(null, { status: 404 });
    },
    self: {
      location: { origin: 'https://chat.example' },
      caches: cacheStorage,
      registration: { active: null, installing: null, waiting: null },
      clients: {
        matchAll: async () => currentWindows,
        claim: async () => {},
        get: async () => ({
          postMessage(msg, ports) { pageHandler(msg, ports[0]); },
        }),
      },
      skipWaiting: async () => {},
      addEventListener(type, fn) { listeners.set(type, fn); },
    },
  };
  vm.runInNewContext(stamped, sandbox);

  // 1. M10: Corrupt cached text/html at a WASM URL is detected and repaired.
  const shellCache = await cacheStorage.open('e2ee-shell-abcdef1234567890');
  await shellCache.put('/', makeBasicResponse(indexBytes, 'text/html'));
  await shellCache.put('/manifest.webmanifest', makeBasicResponse(manifestBytes, 'application/manifest+json'));
  await shellCache.put('/assets/app-12345678_bg.wasm', makeBasicResponse('<html>SPA fallback</html>', 'text/html'));
  await sandbox.precacheAppShell({ isRepair: true });
  const repaired = await shellCache.match('/assets/app-12345678_bg.wasm');
  assert.equal(repaired.headers.get('content-type'), 'application/wasm', 'M10: corrupt text/html WASM entry repaired');
  assert.deepEqual(Buffer.from(await repaired.arrayBuffer()), wasmBytes);

  // 2. L1: Multi-range is ignored (returns unsupportedMultiRange -> 200 OK) and huge end clamps safely.
  assert.deepEqual({ ...sandbox.parseRange('bytes=0-1,4-5') }, { unsupportedMultiRange: true });
  assert.deepEqual({ ...sandbox.parseRange('bytes=0-99999999999999999999') }, {
    start: 0,
    end: Number.MAX_SAFE_INTEGER,
  });
  assert.deepEqual({ ...sandbox.parseRange('bytes=99999999999999999999-99999999999999999999') }, {
    unsatisfiable: true,
  });

  // 3. L2: Inconsistent continuation chunk offset errors the stream instead of splicing corrupt bytes.
  let calls = 0;
  pageHandler = (msg, port) => {
    calls += 1;
    if (calls === 1) {
      port.postMessage({ start: 0, size: 4, mime: 'audio/ogg', bytes: new Uint8Array([1, 2]).buffer });
    } else {
      // Malicious/buggy reply repeating start: 0 instead of start: 2!
      port.postMessage({ start: 0, size: 4, mime: 'audio/ogg', bytes: new Uint8Array([1, 2]).buffer });
    }
  };
  const rangeReq = new Request('https://chat.example/media/tok', {
    method: 'GET',
    headers: { Range: 'bytes=0-3' },
  });
  Object.defineProperty(rangeReq, 'destination', { value: 'audio' });
  const resp = await sandbox.serve(rangeReq, 'client-1', 'tok');
  assert.equal(resp.status, 206);
  await assert.rejects(
    async () => new Uint8Array(await resp.arrayBuffer()),
    /inconsistent-chunk/,
    'L2: inconsistent continuation offset must abort the stream',
  );

  // 4. L3: Deferred pruning uses `replacesClientId` and survives a genuine SW idle restart
  //    (brand-new VM context sharing only `cacheStorage`).
  await cacheStorage.open('e2ee-shell-0000000000000001');
  await sandbox.pruneOldShellCaches({ preserveForOpenClients: true });
  assert.equal(await cacheStorage.has('e2ee-shell-0000000000000001'), true, 'L3: old cache retained while client open');
  const restartedSandbox = { ...sandbox, self: { ...sandbox.self, addEventListener() {} } };
  vm.runInNewContext(stamped, restartedSandbox);
  await restartedSandbox.maybePruneDeferredShellCaches({ replacesClientId: 'tab-old', clientId: '' });
  assert.equal(
    await cacheStorage.has('e2ee-shell-0000000000000001'),
    false,
    'L3: old cache pruned after SW restart using replacesClientId',
  );

  // 5. Diff-Review P2-12: Corrupt current cache entry at WASM URL invalidates verification
  //    marker and falls back cleanly to a valid older shell cache entry!
  const oldCache = await cacheStorage.open('e2ee-shell-1111111111111111');
  await oldCache.put('/assets/app-12345678_bg.wasm', makeBasicResponse(wasmBytes, 'application/wasm'));
  await shellCache.put('/assets/app-12345678_bg.wasm', makeBasicResponse('<html>corrupt</html>', 'text/html'));
  const fallbackHit = await sandbox.matchAnyShellAsset('/assets/app-12345678_bg.wasm');
  assert.ok(fallbackHit, 'P2-12: matchAnyShellAsset must fall through corrupt current entry to older valid cache');
  assert.equal(fallbackHit.headers.get('content-type'), 'application/wasm');
  assert.deepEqual(Buffer.from(await fallbackHit.arrayBuffer()), wasmBytes);
  // Also verify same-MIME digest-corrupted WASM is repaired by `precacheAppShell({ isRepair: true, forceRehash: true })` (P3-5).
  await shellCache.put('/assets/app-12345678_bg.wasm', makeBasicResponse(Buffer.from([0x00, 0x61, 0x73, 0x6d, 0xff, 0xff]), 'application/wasm'));
  await sandbox.precacheAppShell({ isRepair: true, forceRehash: true });
  const digestRepaired = await shellCache.match('/assets/app-12345678_bg.wasm');
  assert.deepEqual(Buffer.from(await digestRepaired.arrayBuffer()), wasmBytes, 'P3-5: digest-corrupted WASM repaired');

  // 6. Diff-Review P3-2: Cold SW restart with already-verified current shell cache does NOT re-hash
  //    WASM/JS assets on first check (`crypto.subtle.digest` call count == 0).
  let digestCalls = 0;
  const countingCrypto = {
    subtle: {
      digest: async (...args) => {
        digestCalls += 1;
        return await globalThis.crypto.subtle.digest(...args);
      },
    },
  };
  const coldSandbox = {
    ...sandbox,
    crypto: countingCrypto,
    self: { ...sandbox.self, addEventListener() {} },
  };
  vm.runInNewContext(stamped, coldSandbox);
  const waitPromises = [];
  coldSandbox.scheduleShellRepair(
    { waitUntil(p) { waitPromises.push(p); } },
    { checkPath: '/assets/app-12345678_bg.wasm' },
  );
  await Promise.all(waitPromises);
  assert.equal(digestCalls, 0, 'P3-2: verified cold-start SW must not re-hash entire shell');

  // 7. Diff-Review P3-3: Buggy initial Range reply (`start: 0` for `Range: bytes=10-`) fails with
  //    502 instead of splicing wrong bytes; `null` continuation errors cleanly without TypeError.
  pageHandler = (_msg, port) => {
    port.postMessage({ start: 0, size: 20, mime: 'audio/ogg', bytes: new Uint8Array([1, 2]).buffer });
  };
  const badStartReq = new Request('https://chat.example/media/tok-bad-start', {
    method: 'GET',
    headers: { Range: 'bytes=10-' },
  });
  Object.defineProperty(badStartReq, 'destination', { value: 'audio' });
  const badStartResp = await sandbox.serve(badStartReq, 'client-1', 'tok-bad-start');
  assert.equal(badStartResp.status, 502, 'P3-3: mismatched initial Range reply start must return 502');

  let nullContCalls = 0;
  pageHandler = (_msg, port) => {
    nullContCalls += 1;
    if (nullContCalls === 1) {
      port.postMessage({ start: 0, size: 4, mime: 'audio/ogg', bytes: new Uint8Array([1, 2]).buffer });
    } else {
      port.postMessage(null);
    }
  };
  const nullContReq = new Request('https://chat.example/media/tok-null-cont', {
    method: 'GET',
    headers: { Range: 'bytes=0-3' },
  });
  Object.defineProperty(nullContReq, 'destination', { value: 'audio' });
  const nullContResp = await sandbox.serve(nullContReq, 'client-1', 'tok-null-cont');
  assert.equal(nullContResp.status, 206);
  await assert.rejects(
    async () => new Uint8Array(await nullContResp.arrayBuffer()),
    /inconsistent-chunk/,
    'P3-3: null continuation must cleanly error stream without uncaught TypeError',
  );

  // 8. Round 8h L2: Concurrent cold-start full completeness probes share one in-flight scan
  //    instead of multiplying CacheStorage lookups by request concurrency.
  let matchCalls = 0;
  const origOpen = cacheStorage.open.bind(cacheStorage);
  const countingCacheStorage = {
    has: (n) => cacheStorage.has(n),
    keys: () => cacheStorage.keys(),
    delete: (n) => cacheStorage.delete(n),
    open: async (n) => {
      const c = await origOpen(n);
      return {
        put: (k, v) => c.put(k, v),
        delete: (k) => c.delete(k),
        match: async (k) => {
          matchCalls += 1;
          return await c.match(k);
        },
      };
    },
  };
  const dedupSandbox = {
    ...sandbox,
    self: { ...sandbox.self, caches: countingCacheStorage, addEventListener() {} },
  };
  vm.runInNewContext(stamped, dedupSandbox);
  await Promise.all(
    Array.from({ length: 8 }, () => dedupSandbox.verifyCurrentShellComplete(null, null)),
  );
  // 1 marker lookup + 3 shell assets = 4 matches total (vs 32 without deduplication!).
  assert.equal(matchCalls, 4, 'Round 8h L2: 8 concurrent probes share a single completeness scan');

  console.log('ALL_MEDIA_WORKER_TESTS_PASSED');
})().catch((e) => { console.error(e); process.exit(1); });
"#;
    let out = Command::new("node")
        .arg("-e")
        .arg(script)
        .arg(&sw_path)
        .output()
        .expect("node must be available to test media-worker.js");
    assert!(
        out.status.success(),
        "media-worker.js Node harness failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );
    assert!(
        String::from_utf8_lossy(&out.stdout).contains("ALL_MEDIA_WORKER_TESTS_PASSED"),
        "expected ALL_MEDIA_WORKER_TESTS_PASSED marker"
    );
}

#[test]
fn round8d1_css_accessibility_sidebar_and_composer_invariants() {
    use super::composer::should_consume_repeated_composer_enter;
    use super::sidebar::{format_unread_badge, format_unread_label};

    // Unread visual badge caps at `99+` while accessible label keeps exact count (`Round 8d M10`).
    assert_eq!(format_unread_badge(1), "1");
    assert_eq!(format_unread_badge(99), "99");
    assert_eq!(format_unread_badge(100), "99+");
    assert_eq!(format_unread_badge(1_234), "99+");
    assert_eq!(format_unread_label(1), "1 unread message");
    assert_eq!(format_unread_label(100), "100 unread messages");

    // Repeated plain desktop Enter is consumed without inserting blank lines (`Round 8d L3`).
    assert!(should_consume_repeated_composer_enter(
        true, "Enter", false, true, false, false, false, false, false
    ));
    assert!(!should_consume_repeated_composer_enter(
        true, "Enter", false, false, false, false, false, false, false
    ));
    assert!(!should_consume_repeated_composer_enter(
        true, "Enter", false, true, false, true, false, false, false
    ));
    assert!(!should_consume_repeated_composer_enter(
        false, "Enter", false, true, false, false, false, false, false
    ));
    assert!(!should_consume_repeated_composer_enter(
        true, "Enter", false, true, true, false, false, false, false
    ));

    // CSS polish & accessibility invariants (`Round 8d M2, M3, M4, M10`).
    let css = include_str!("../../style.css");
    assert!(css.contains(".kdf-spinner.voice-spinner {"));
    assert!(css.contains(".voice-playhead {"));
    assert!(css.contains(".call-stage-pip:has(:focus-visible) { z-index: 86; }"));
    assert!(css.contains(".search input:focus-visible { outline: 2px solid var(--accent);"));
    assert!(
        css.contains(".search.invalid input:focus-visible { outline: 2px solid var(--danger);")
    );
    assert!(css.contains(".search input:focus-visible { outline: 2px solid Highlight;"));
    assert!(css.contains(
        ".banner span { flex: 1; min-width: min(220px, 100%); overflow-wrap: anywhere; }"
    ));
    assert!(css.contains("--voice-preview-play-size:"));

    // Settings server-status checking state + retry button (`Round 8d M8`).
    let settings_src = include_str!("settings.rs");
    assert!(settings_src.contains("server_sign_in_checking"));
    assert!(settings_src.contains("settings-server-retry"));
    assert!(settings_src.contains("Refreshing sign-in status…"));

    // Sign-in dismissal consistency (`Round 8d M7`) and ShareContact active-query preservation (`L5`).
    let dialogs_src = include_str!("dialogs.rs");
    assert!(dialogs_src.contains("ui.sign_in_busy.get_untracked()"));
    assert!(dialogs_src.contains("!query.with(String::is_empty)"));

    // Passphrase hint & dynamic third-party warning (`Round 8d L4`).
    let auth_src = include_str!("auth.rs");
    assert!(auth_src.contains("create-passphrase-hint"));
    assert!(auth_src.contains("minlength=\"8\""));
}

#[test]
fn round8d2_voice_finalizing_recovery_pool_and_buffering_invariants() {
    use super::composer::{MAX_TOTAL_VOICE_COMMITS, VaultVoiceCommitPool, VoiceCapacityStatus};
    use super::voice::{
        VoicePlaybackPhase, should_clear_buffering_on_timeupdate, should_enter_buffering,
    };

    // 1. H1 + diff P2: Call setup uses `cancel_active_unless_finalizing` (which respects both
    //    Rust `FinalizingGuard` and JS `js_voice_is_finalizing`) and validates contact/session
    //    BEFORE interrupting voice recording/playback.
    let call_src = include_str!("../engine/call.rs");
    assert!(call_src.contains("crate::voice::cancel_active_unless_finalizing()"));
    let voice_src = include_str!("../voice.rs");
    assert!(voice_src.contains("js_voice_is_finalizing()"));
    let setup_src = include_str!("../engine/call/setup.rs");
    let validate_pos = setup_src
        .find("if contact.session.has_pending_active_grant()")
        .expect("outgoing call validation");
    let clear_pos = setup_src
        .find("self.clear_voice_playback_for_call();")
        .expect("outgoing clear_voice_playback_for_call");
    assert!(
        clear_pos > validate_pos,
        "outgoing call setup must validate contact & session before clearing voice playback/recording"
    );
    assert!(!crate::voice::is_finalizing());

    // 2. H2 + diff P2: VaultVoiceCommitPool retains failed entries even while previewing so
    //    navigating away after auto-previewing preserves recovery identically to failing while
    //    away, supports in-place retry re-arming at full capacity, and lets users dismiss failed
    //    entries in other chats without leaving the active chat.
    let peer_a = AccountId::from_bytes([0xA1; 32]);
    let peer_b = AccountId::from_bytes([0xB2; 32]);
    let mut pool = VaultVoiceCommitPool::<&'static str>::default();
    pool.reserve(1, peer_a, 10, 101, 4_200, "audio-a1").unwrap();
    assert!(pool.mark_failed(101, true, "quota exceeded".into()));
    let summaries = pool.failed_summaries();
    assert_eq!(summaries.len(), 1);
    assert_eq!(summaries[0].peer, peer_a);
    assert_eq!(summaries[0].conversation_gen, 10);

    // Failed blob-URL preparation leaves the entry intact.
    assert!(
        pool.try_prepare_preview::<String>(101, 1, peer_a, 10, |_| None)
            .is_none()
    );
    assert_eq!(pool.failed_summaries().len(), 1);

    // Wrong vault_gen or conversation_gen cannot access the entry.
    assert!(
        pool.try_prepare_preview(101, 2, peer_a, 10, |_| Some("blob:ok"))
            .is_none()
    );
    assert!(
        pool.try_prepare_preview(101, 1, peer_a, 11, |_| Some("blob:ok"))
            .is_none()
    );

    // Succeeding preview preparation returns `(recorded, blob_url)` WHILE RETAINING the backup in
    // the pool so navigating away before explicit discard/send preserves it!
    assert_eq!(
        pool.try_prepare_preview(101, 1, peer_a, 10, |_| Some("blob:ok")),
        Some(("audio-a1", "blob:ok"))
    );
    assert_eq!(pool.failed_summaries().len(), 1);

    // Global cap (`MAX_TOTAL_VOICE_COMMITS`) reports `GlobalFull`, yet re-arming an existing
    // failed entry in place STILL succeeds without needing an extra slot!
    for i in 1..MAX_TOTAL_VOICE_COMMITS {
        let p = AccountId::from_bytes([0x10 + (i as u8); 32]);
        pool.reserve(1, p, 1, 200 + i as u64, 1_000, "clip")
            .unwrap();
        assert!(pool.mark_failed(200 + i as u64, true, "disk full".into()));
    }
    assert_eq!(
        pool.capacity_status(1, peer_b, 1),
        VoiceCapacityStatus::GlobalFull
    );
    assert_eq!(
        pool.reserve(1, peer_b, 1, 999, 1_000, "overflow"),
        Err("overflow")
    );
    assert!(pool.rearm_failed_as_pending(101, 1, peer_a, 10));
    assert_eq!(pool.failed_summaries().len(), MAX_TOTAL_VOICE_COMMITS - 1);

    // Dismissing failed entries in other chats frees global capacity while preserving peer_a's
    // pending entry in the current chat!
    assert_eq!(
        pool.dismiss_failed_other_chats(1, peer_a, 10),
        MAX_TOTAL_VOICE_COMMITS - 1
    );
    assert_eq!(
        pool.capacity_status(1, peer_b, 1),
        VoiceCapacityStatus::Available
    );
    assert!(pool.take(101).is_some());

    pool.reserve(1, peer_b, 5, 300, 1_500, "b-clip").unwrap();
    assert!(pool.prune_peer_except_gen(1, peer_b, 6));
    assert!(pool.take(300).is_none());
    pool.clear_all();
    assert!(pool.failed_summaries().is_empty());

    // 3. M5 + diff P2/P3: VoicePlaybackPhase loading states, cancel-loading stream detachment,
    //    and stalled/timeupdate buffering guards prevent permanent buffering spinners.
    assert!(VoicePlaybackPhase::Preparing.is_loading());
    assert!(VoicePlaybackPhase::PreparingFallback.is_loading());
    assert!(VoicePlaybackPhase::Streaming.is_loading());
    assert!(VoicePlaybackPhase::Buffering.is_loading());
    assert!(!VoicePlaybackPhase::Playing.is_loading());
    assert!(!VoicePlaybackPhase::Paused.is_loading());
    assert!(!VoicePlaybackPhase::Idle.is_loading());
    assert!(VoicePlaybackPhase::Playing.is_playing());
    assert!(!VoicePlaybackPhase::Buffering.is_playing());
    assert!(!VoicePlaybackPhase::Streaming.is_playing());

    assert!(should_enter_buffering(0, false));
    assert!(should_enter_buffering(2, false));
    assert!(!should_enter_buffering(3, false));
    assert!(!should_enter_buffering(4, false));
    assert!(!should_enter_buffering(2, true));

    assert!(should_clear_buffering_on_timeupdate(
        VoicePlaybackPhase::Buffering,
        false,
        1.0,
        1.25
    ));
    assert!(!should_clear_buffering_on_timeupdate(
        VoicePlaybackPhase::Buffering,
        false,
        1.0,
        1.0
    ));
    assert!(!should_clear_buffering_on_timeupdate(
        VoicePlaybackPhase::Buffering,
        true,
        1.0,
        1.25
    ));

    // 4. Diff P2: SignInDialog non-cancelable native close reopens when busy, and scoped
    //    `begin_sign_in_busy`/`end_sign_in_busy` tokens prevent stale submissions from clearing a
    //    newer dialog's busy flag.
    let dialogs_src = include_str!("dialogs.rs");
    assert!(
        dialogs_src.contains("matches!(current, Some(Dialog::SignIn))")
            && dialogs_src.contains("ui.sign_in_busy.get_untracked()"),
        "dialogs.rs on_close must reopen busy SignInDialog on non-cancelable close"
    );
    use leptos::prelude::{GetUntracked, Owner};
    let owner = Owner::new();
    owner.with(|| {
        let ui = crate::state::Ui::new();
        let tok1 = ui.begin_sign_in_busy();
        assert!(ui.sign_in_busy.get_untracked());
        let tok2 = ui.begin_sign_in_busy();
        assert_ne!(tok1, tok2);
        // Stale token from previous dialog cannot clear newer dialog's busy flag.
        ui.end_sign_in_busy(tok1);
        assert!(ui.sign_in_busy.get_untracked());
        // Active token clears it cleanly.
        ui.end_sign_in_busy(tok2);
        assert!(!ui.sign_in_busy.get_untracked());
    });
}

#[test]
fn round8g1_bootstrap_pip_insets_device_scroll_files_and_forced_colors() {
    use super::call::{
        MINI_PIP_PAD_STEP_PX, compute_mini_pip_inset_steps, compute_nearest_scroll_top,
    };

    // 1. M2: Quantized mini-PiP insets clear wrapped upper call bar + expanded 168px composer.
    let (top_s, bot_s) = compute_mini_pip_inset_steps(844.0, 148.0, Some(640.0), 8.0);
    assert!(
        f64::from(top_s) * MINI_PIP_PAD_STEP_PX >= 156.0,
        "top inset must clear upper chrome + margin"
    );
    assert!(
        f64::from(bot_s) * MINI_PIP_PAD_STEP_PX >= 212.0,
        "bottom inset must clear expanded composer + margin"
    );
    // Ultra-short landscape preserves upper call controls first and guarantees >= 56px free height.
    let (short_t, short_b) = compute_mini_pip_inset_steps(320.0, 120.0, Some(150.0), 8.0);
    assert!(
        f64::from(short_t + short_b) * MINI_PIP_PAD_STEP_PX <= 320.0 - 56.0 + 0.1,
        "short viewport must preserve free PiP space"
    );
    assert!(
        f64::from(short_t) * MINI_PIP_PAD_STEP_PX >= 128.0,
        "upper call controls take priority over bottom composer inset on short viewports"
    );
    // Diff-Review P2-7: Optional margin steps are shed BEFORE cutting into either chrome clearance
    // so `(320, 174, 240, 8)` returns `(176px, 80px)` with zero overlap on either side!
    let (tight_t, tight_b) = compute_mini_pip_inset_steps(320.0, 174.0, Some(240.0), 8.0);
    assert_eq!((tight_t, tight_b), (11, 5));
    assert!(f64::from(tight_t) * MINI_PIP_PAD_STEP_PX >= 174.0);
    assert!(f64::from(tight_b) * MINI_PIP_PAD_STEP_PX >= 80.0);
    // No composer mounted -> minimal bottom inset.
    let (_, no_comp_b) = compute_mini_pip_inset_steps(800.0, 110.0, None, 12.0);
    assert_eq!(no_comp_b, 1);

    // 2. M4: Nearest-edge scroll adjustment keeps highlighted option visible without moving outer panel.
    assert_eq!(
        compute_nearest_scroll_top(40.0, 120.0, 156.0, 100.0, 292.0, 4.0),
        None,
        "already visible option must not scroll"
    );
    assert_eq!(
        compute_nearest_scroll_top(60.0, 84.0, 120.0, 100.0, 292.0, 4.0),
        Some(40),
        "option clipped above top edge scrolls up to top + pad"
    );
    assert_eq!(
        compute_nearest_scroll_top(0.0, 270.0, 314.0, 100.0, 292.0, 4.0),
        Some(26),
        "option clipped below bottom edge scrolls down to bottom - pad"
    );

    // 3. M1, M3, M4, M5, M6, L1 static asset invariants.
    let index_html = include_str!("../../index.html");
    assert!(
        index_html.contains("<script src=\"/init.js\"></script>"),
        "M1: init.js must load parser-blocking without type=module"
    );
    let init_js = include_str!("../../init.js");
    assert!(init_js.contains("function domReady()"));
    assert!(init_js.contains("applyBootTheme();"));

    let css = include_str!("../../style.css");
    assert!(css.contains("@container call-pip (max-width: 120px)"));
    assert!(css.contains(".call-mini-pip[data-pip-pad-t=\"24\"]"));
    assert!(css.contains(".call-device-option { flex: none;"));
    assert!(css.contains(
        ".call-device-menu { position: absolute; left: 0; right: 0; top: auto; bottom: calc(100% + 6px);"
    ));
    assert!(css.contains("dialog.modal.wide[open]"));
    assert!(css.contains("scroll-padding-block-start: 34px;"));
    assert!(css.contains("@media (hover: hover) and (forced-colors: none)"));
    assert!(
        css.contains(".switch-row:not(.disabled):hover .switch-track { border-color: Highlight; }")
    );
    assert!(css.contains(".voice-preview-player .voice-waveform { min-height: 44px;"));
    assert!(css.contains(".voice-speed { min-height: 44px;"));
}

#[test]
fn round8h_speaker_picker_normalization_highlight_and_confirmed_default_behavior() {
    let mic = MediaDeviceInfo {
        device_id: "mic-1".into(),
        kind: MediaDeviceKind::AudioInput,
        label: "Built-in Mic".into(),
    };
    let redacted_out = MediaDeviceInfo {
        device_id: String::new(),
        kind: MediaDeviceKind::AudioOutput,
        label: String::new(),
    };
    let spk_a = MediaDeviceInfo {
        device_id: "spk-a".into(),
        kind: MediaDeviceKind::AudioOutput,
        label: "Built-in Speakers".into(),
    };
    let spk_b = MediaDeviceInfo {
        device_id: "spk-b".into(),
        kind: MediaDeviceKind::AudioOutput,
        label: "USB DAC".into(),
    };

    // 1. Unsupported `setSinkId` or genuine empty speaker list yields empty (allowing the
    //    dedicated `"Use system default"` fallback button when `can_set_audio_output` is true).
    assert!(speaker_picker_devices(std::slice::from_ref(&spk_a), false).is_empty());
    assert!(speaker_picker_devices(std::slice::from_ref(&mic), true).is_empty());

    // 2. Redacted empty-ID browser output entries normalize into ONE explicitly labelled
    //    "System default" (`""`) option instead of rendering "Speaker 1" while clearing prefs.
    let redacted_only = speaker_picker_devices(&[redacted_out.clone(), redacted_out.clone()], true);
    assert_eq!(redacted_only.len(), 1);
    assert_eq!(redacted_only[0].device_id, "");
    assert_eq!(redacted_only[0].label, "System default");

    // 3. Mixed redacted + concrete speakers prepend ONE "System default" and deduplicate IDs.
    let normalized = speaker_picker_devices(
        &[redacted_out, spk_a.clone(), spk_b.clone(), spk_a.clone()],
        true,
    );
    assert_eq!(
        normalized
            .iter()
            .map(|d| (d.device_id.as_str(), d.label.as_str()))
            .collect::<Vec<_>>(),
        vec![
            ("", "System default"),
            ("spk-a", "Built-in Speakers"),
            ("spk-b", "USB DAC"),
        ]
    );

    // 4. Keyboard highlight reconciliation preserves System default (`Some("")`) across inventory
    //    refreshes and never conflates `None` (unconfirmed) with `Some("")` (confirmed default).
    assert_eq!(
        reconcile_highlighted_device_id(&normalized, Some(""), Some("spk-a")),
        Some(String::new())
    );
    assert_eq!(
        reconcile_highlighted_device_id(&normalized, Some("unplugged"), Some("")),
        Some(String::new())
    );

    // 5. Confirmed System default (`Some("")`) vs unknown/failed route (`None`):
    //    - `None` leaves NO option `aria-selected="true"`, displays "System default", and still
    //      dispatches `setSinkId("")` when the user clicks "System default".
    //    - `Some("")` marks "System default" `aria-selected="true"`, displays "System default",
    //      and treats re-selecting `""` as a no-op.
    assert_eq!(active_selected_device_id(&normalized, None, true), None);
    assert_eq!(
        device_trigger_display_label(&normalized, None, true),
        "System default"
    );
    assert!(should_dispatch_device_switch(None, ""));

    assert_eq!(
        active_selected_device_id(&normalized, Some(""), true),
        Some(String::new())
    );
    assert_eq!(
        device_trigger_display_label(&normalized, Some(""), true),
        "System default"
    );
    assert!(!should_dispatch_device_switch(Some(""), ""));
    assert!(should_dispatch_device_switch(Some("spk-a"), ""));
    assert_eq!(
        active_selected_device_id(&normalized, Some("spk-b"), true),
        Some("spk-b".into())
    );
    assert_eq!(
        device_trigger_display_label(&normalized, Some("spk-b"), true),
        "USB DAC"
    );
}

#[test]
fn relay_only_mode_grays_out_and_deactivates_direct_p2p_option() {
    let settings_src = include_str!("settings.rs");
    assert!(settings_src.contains("class:disabled=move || call_transport_disabled.get()"));
    assert!(
        settings_src.contains("aria-disabled=move || call_transport_disabled.get().to_string()")
    );
    assert!(settings_src.contains("!ui.relay_only.get() && ui.allow_direct_p2p.get()"));
    assert!(settings_src.contains("ui.relay_only.get() || !ui.allow_direct_p2p.get()"));

    let css = include_str!("../../style.css");
    assert!(css.contains(".theme-mode-toggle.disabled { filter: grayscale(1); }"));
    assert!(css.contains(".theme-mode-btn:hover:not(.active):not(:disabled)"));
    assert!(css.contains(".theme-mode-btn:not(:disabled):active"));
    assert!(css.contains(
        ".theme-mode-btn:disabled { cursor: not-allowed; color: var(--faint); opacity: .45; }"
    ));
    assert!(css.contains(".theme-mode-btn.active:disabled { background: var(--raised); border-color: var(--line-strong); color: var(--muted); box-shadow: none; opacity: .72; }"));
    assert!(css.contains(".theme-mode-btn:disabled { border-color: transparent; background: Canvas; color: GrayText; opacity: 1; }"));
}

#[test]
fn preview_pip_tracks_portrait_and_landscape_video_orientations() {
    use super::call::{
        StageRect, classify_video_portrait, effective_pip_width_bounds,
        is_portrait_stage_dimensions, is_portrait_video_dimensions, pip_aspect_for_orient,
    };

    assert_eq!(classify_video_portrait(720, 1280), Some(true));
    assert_eq!(classify_video_portrait(480, 640), Some(true));
    assert_eq!(classify_video_portrait(1280, 720), Some(false));
    assert_eq!(classify_video_portrait(720, 720), Some(false));
    assert_eq!(classify_video_portrait(0, 1280), None);
    assert_eq!(classify_video_portrait(720, 0), None);

    assert_eq!(is_portrait_stage_dimensions(390.0, 700.0), Some(true));
    assert_eq!(is_portrait_stage_dimensions(1440.0, 800.0), Some(false));
    assert_eq!(is_portrait_stage_dimensions(800.0, 800.0), Some(false));
    assert_eq!(is_portrait_stage_dimensions(0.0, 800.0), None);
    assert_eq!(is_portrait_stage_dimensions(f64::NAN, 800.0), None);

    assert!(is_portrait_video_dimensions(720, 1280));
    assert!(is_portrait_video_dimensions(480, 640));
    assert!(!is_portrait_video_dimensions(1280, 720));
    assert!(!is_portrait_video_dimensions(720, 720));
    assert!(!is_portrait_video_dimensions(0, 1280));
    assert!(!is_portrait_video_dimensions(0, 0));

    assert!((pip_aspect_for_orient(Some("portrait")) - (9.0 / 16.0)).abs() < 1e-9);
    assert!((pip_aspect_for_orient(Some("landscape")) - (16.0 / 9.0)).abs() < 1e-9);
    assert!((pip_aspect_for_orient(None) - (16.0 / 9.0)).abs() < 1e-9);

    // Constrained landscape stage (820 x 240) with a portrait 9:16 preview caps width by height * 9/16.
    let short_stage = StageRect {
        left: 0.0,
        top: 0.0,
        right: 820.0,
        bottom: 240.0,
    };
    let (min_w, max_w) = effective_pip_width_bounds(short_stage, 9.0 / 16.0, 64.0, 260.0);
    assert!((min_w - 64.0).abs() < 1e-6);
    assert!((max_w - 135.0).abs() < 1e-6);

    let css = include_str!("../../style.css");
    assert!(css.contains(".call-stage-pip[data-pip-orient=\"portrait\"]"));
    assert!(css.contains(".call-mini-pip[data-pip-orient=\"portrait\"]"));
    assert!(css.contains("aspect-ratio: 9 / 16;"));

    let call_src = include_str!("call.rs");
    let main_video_start = call_src
        .find("id=\"call-remote-video\"")
        .expect("call-remote-video video tag");
    let main_video_end = call_src[main_video_start..]
        .find("</video>")
        .expect("call-remote-video closing tag");
    let main_video_tag = &call_src[main_video_start..main_video_start + main_video_end];
    assert!(main_video_tag.contains("on:loadedmetadata=move |_| sync_main_video_orient()"));
    assert!(main_video_tag.contains("on:resize=move |_| sync_main_video_orient()"));
    assert!(main_video_tag.contains("on:playing=move |_| sync_main_video_orient()"));
    assert!(main_video_tag.contains("data-video-orient="));
    assert!(main_video_tag.contains("data-video-aspect="));
}

#[test]
fn video_aspect_presets_auto_contain_and_full_bleed_overlay_invariants() {
    use super::call::{
        CallVideoSource, VideoAspectPreset, classify_video_aspect_preset, pip_aspect_for_attrs,
        resolve_video_fit_contain_dims,
    };

    assert_eq!(
        classify_video_aspect_preset(720, 1280),
        Some(VideoAspectPreset::Portrait9x16)
    );
    assert_eq!(
        classify_video_aspect_preset(480, 640),
        Some(VideoAspectPreset::Portrait3x4)
    );
    assert_eq!(
        classify_video_aspect_preset(720, 720),
        Some(VideoAspectPreset::Square1x1)
    );
    assert_eq!(
        classify_video_aspect_preset(640, 480),
        Some(VideoAspectPreset::Landscape4x3)
    );
    assert_eq!(
        classify_video_aspect_preset(1280, 720),
        Some(VideoAspectPreset::Landscape16x9)
    );
    assert_eq!(classify_video_aspect_preset(0, 720), None);
    assert!((pip_aspect_for_attrs(Some("portrait"), Some("3-4")) - 0.75).abs() < 1e-9);
    assert!((pip_aspect_for_attrs(Some("landscape"), Some("1-1")) - 1.0).abs() < 1e-9);
    assert!((pip_aspect_for_attrs(Some("landscape"), Some("4-3")) - (4.0 / 3.0)).abs() < 1e-9);

    // Opposing orientations always auto-contain.
    assert!(resolve_video_fit_contain_dims(
        Some(CallVideoSource::RemoteCamera),
        None,
        Some((720, 1280)),
        Some((1440.0, 900.0)),
        false,
    ));
    assert!(resolve_video_fit_contain_dims(
        Some(CallVideoSource::RemoteCamera),
        None,
        Some((1280, 720)),
        Some((390.0, 844.0)),
        true,
    ));
    // Extreme same-orientation aspect divergence (3:4 camera on 9:20 tall phone) auto-contains.
    assert!(resolve_video_fit_contain_dims(
        Some(CallVideoSource::RemoteCamera),
        None,
        Some((480, 640)),
        Some((390.0, 844.0)),
        true,
    ));
    // Matching desktop 16:9 camera on 16:9 / 16:10 landscape stage defaults to cover.
    assert!(!resolve_video_fit_contain_dims(
        Some(CallVideoSource::RemoteCamera),
        None,
        Some((1280, 720)),
        Some((1440.0, 900.0)),
        false,
    ));
    // Explicit override always wins.
    assert!(!resolve_video_fit_contain_dims(
        Some(CallVideoSource::RemoteCamera),
        Some(false),
        Some((720, 1280)),
        Some((1440.0, 900.0)),
        false,
    ));

    let css = include_str!("../../style.css");
    assert!(css.contains(
        ".call-overlay.has-video .call-stage { position: absolute; inset: 0; padding: 0; }"
    ));
    assert!(css.contains(".call-overlay.has-video .call-topbar { position: absolute;"));
    assert!(css.contains(".call-overlay.has-video .call-dock-wrap { position: absolute;"));
    assert!(css.contains(".call-mini-pip[data-pip-aspect=\"3-4\"]"));
    assert!(css.contains(".call-stage-pip[data-pip-aspect=\"3-4\"]"));

    let call_src = include_str!("call.rs");
    assert!(call_src.contains("VIDEO_DIM_POLL_MS"));
    assert!(call_src.contains("Interval::new("));
    assert!(call_src.contains("class:has-video="));
    assert!(call_src.contains("data-pip-aspect="));
}

#[test]
fn mobile_composer_gap_attachment_picker_contact_info_and_pinned_modals_invariants() {
    // 1. Mobile viewport + zero root overflow so `.sr-only` inside messages cannot inflate
    //    document scrollHeight and open a growing gap beneath `.composer`.
    let index_html = include_str!("../../index.html");
    assert!(
        index_html.contains("interactive-widget=resizes-content"),
        "viewport meta must request interactive-widget=resizes-content for mobile keyboards"
    );

    let css = include_str!("../../style.css");
    assert!(css.contains(
        "html:has(> body > .app), body:has(> .app) { overflow: hidden; overscroll-behavior: none; }"
    ));
    assert!(css.contains(".app { position: relative; height: 100%; overflow: hidden;"));
    assert!(css.contains("grid-template-rows: minmax(0, 1fr); overflow: hidden;"));
    assert!(
        css.contains(".pane { position: relative; min-height: 0; min-width: 0; overflow: hidden;")
    );
    assert!(css.contains(".pane-head { flex: none;"));
    assert!(css.contains(".messages { position: relative; flex: 1; min-height: 0;"));
    assert!(css.contains(".message { position: relative;"));
    assert!(css.contains(".uploads { flex: none;"));
    assert!(css.contains(".composer { position: relative; flex: none;"));
    assert!(css.contains(".chats { position: relative;"));
    assert!(css.contains(".chat-item { position: relative;"));

    let mod_src = include_str!("mod.rs");
    assert!(mod_src.contains("install_viewport_scroll_guard()"));

    // 2. Touch attachment picker prefers `showOpenFilePicker` (Android ACTION_OPEN_DOCUMENT, zero
    //    camera/mic permissions) with hidden `<input type="file">` fallback and never sets capture.
    let composer_src = include_str!("composer.rs");
    assert!(composer_src.contains("start_open_file_picker(is_touch_device(), true)"));
    assert!(composer_src.contains("collect_open_file_picker(promise)"));
    assert!(!composer_src.contains("capture="));

    let chat_src = include_str!("chat.rs");
    assert!(chat_src.contains("start_open_file_picker(is_touch_device(), false)"));

    // 3. Peer detail (`ContactInfo`): compact 4-column safety number on mobile, no redundant
    //    `"Their account ID"` field, and truthful ML-DSA-87 badge preserved.
    assert!(css.contains(
        ".key.safety { grid-template-columns: repeat(4, minmax(0, 1fr)); justify-content: normal;"
    ));
    assert!(!css.contains(".key.safety { grid-template-columns: repeat(2, max-content);"));

    let dialogs_src = include_str!("dialogs.rs");
    assert!(
        !dialogs_src.contains("Their account ID"),
        "ContactInfo must not display redundant relay account ID"
    );
    assert!(
        dialogs_src.contains("Account ID (relay routing handle)"),
        "Identity dialog keeps own relay account ID for diagnostics & E2E"
    );

    // 4. Unified pinned modal headers (with easy Close button), scrollable bodies, and pinned
    //    footers across dialogs, Files, call drawers, and fullscreen slides with zero inline styles.
    assert!(css.contains("dialog.modal[open] { display: flex; flex-direction: column;"));
    assert!(css.contains(".modal form.modal-shell, .modal > div.modal-shell {"));
    assert!(css.contains(".modal-header { flex: none;"));
    assert!(css.contains(".modal-body { flex: 1 1 auto; min-height: 0; overflow-y: auto;"));
    assert!(css.contains(".modal-footer { flex: none;"));
    assert!(css.contains(".files-body { flex: 1 1 auto; min-height: 0;"));
    assert!(css.contains(".call-stats-body { flex: 1 1 auto; min-height: 0; overflow-y: auto;"));
    assert!(css.contains(".call-devices-panel > .call-panel-head { position: sticky; top: 0;"));
    assert!(css.contains(".slides-bar { flex: none;"));

    let auth_src = include_str!("auth.rs");
    let files_src = include_str!("files.rs");
    let stats_src = include_str!("call/stats.rs");

    assert!(dialogs_src.contains("query_selector(\".modal-body\")"));
    assert!(dialogs_src.matches("class=\"modal-header\"").count() >= 6);
    assert!(dialogs_src.matches("class=\"modal-footer\"").count() >= 6);
    assert!(dialogs_src.matches("modal-close").count() >= 6);
    assert!(auth_src.matches("class=\"modal-header\"").count() >= 6);
    assert!(auth_src.matches("class=\"modal-footer\"").count() >= 6);
    assert!(auth_src.contains("modal-close"));
    assert!(files_src.contains("class=\"files modal-shell\""));
    assert!(files_src.contains("class=\"modal-header\""));
    assert!(files_src.contains("modal-close"));
    assert!(files_src.contains("class=\"files-body\""));
    assert!(stats_src.contains("class=\"call-stats-body\""));

    for (name, src) in [
        ("dialogs.rs", dialogs_src),
        ("auth.rs", auth_src),
        ("files.rs", files_src),
        ("call/stats.rs", stats_src),
    ] {
        assert!(
            !src.contains("style=") && !src.contains("style:"),
            "{name} must emit zero inline styles under strict CSP"
        );
    }
}
