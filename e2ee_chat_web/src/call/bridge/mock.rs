//! Native in-memory [`TestCallBridgeMock`] and thread-local test factory for unit tests.

use super::CallBridge;
use super::types::{CameraInfo, ScreenShareStartResult};
use std::cell::{Cell, RefCell};
use std::rc::Rc;

#[allow(clippy::type_complexity)]
pub(crate) struct TestCallBridgeMock {
    pub(crate) needs_ice_restart: Cell<bool>,
    pub(crate) needs_ice_restart_supersede: Cell<bool>,
    pub(crate) needs_ice_restart_calls: RefCell<Vec<bool>>,
    pub(crate) install_keys_ok: Cell<bool>,
    pub(crate) install_keys_gate:
        RefCell<Option<futures_channel::oneshot::Receiver<Result<(), String>>>>,
    pub(crate) installed_keys: RefCell<Vec<(u32, bool)>>,
    pub(crate) activated_send_epochs: RefCell<Vec<u32>>,
    pub(crate) start_local_media_calls:
        RefCell<Vec<(bool, bool, Option<String>, Option<String>, Option<String>)>>,
    pub(crate) start_local_media_result: RefCell<Result<(), String>>,
    pub(crate) offer_result: RefCell<Result<String, String>>,
    pub(crate) create_offer_gate:
        RefCell<Option<futures_channel::oneshot::Receiver<Result<String, String>>>>,
    pub(crate) rollback_local_offer_calls: Cell<usize>,
    pub(crate) rollback_local_offer_result: RefCell<Result<(), String>>,
    pub(crate) set_audio_muted_calls: RefCell<Vec<bool>>,
    pub(crate) answer_result: RefCell<Result<String, String>>,
    pub(crate) handle_answer_result: RefCell<Result<(), String>>,
    pub(crate) handle_answer_calls: RefCell<Vec<String>>,
    pub(crate) added_ice_candidates:
        RefCell<Vec<(String, Option<String>, Option<u32>, Option<String>)>>,
    pub(crate) updated_ice_servers: RefCell<Vec<(String, bool)>>,
    pub(crate) update_ice_servers_result: RefCell<Result<(), String>>,
    pub(crate) send_control_ok: Cell<bool>,
    pub(crate) offers_created: RefCell<Vec<(bool, bool)>>,
    pub(crate) glare_offers_handled: RefCell<Vec<(String, bool)>>,
    pub(crate) recover_rolled_back_video_result: Cell<bool>,
    pub(crate) recover_rolled_back_video_calls: Cell<usize>,
    pub(crate) set_video_enabled_result: RefCell<Result<bool, String>>,
    pub(crate) set_video_enabled_calls: RefCell<Vec<bool>>,
    pub(crate) toggle_pip_calls: RefCell<Vec<String>>,
    pub(crate) toggle_pip_result: RefCell<Result<bool, String>>,
    pub(crate) exit_pip_if_detached_calls: RefCell<Vec<Option<String>>>,
    pub(crate) media_session_sync_calls: RefCell<Vec<(bool, bool)>>,
    pub(crate) start_screen_share_result: RefCell<Result<ScreenShareStartResult, String>>,
    pub(crate) stop_screen_share_result: RefCell<Result<(), String>>,
    pub(crate) stop_screen_share_calls: Cell<usize>,
    pub(crate) switch_audio_device_result: RefCell<Result<(), String>>,
    pub(crate) switch_video_device_result: RefCell<Result<(), String>>,
    pub(crate) set_audio_output_device_result: RefCell<Result<(), String>>,
    pub(crate) confirmed_audio_output_device_id: RefCell<Option<String>>,
    pub(crate) flip_camera_result: RefCell<Result<CameraInfo, String>>,
    pub(crate) attached_media_streams: RefCell<
        Vec<(
            Option<String>,
            Option<String>,
            Option<String>,
            Option<String>,
            Option<String>,
        )>,
    >,
    pub(crate) control_frames_sent: RefCell<Vec<Vec<u8>>>,
    pub(crate) resume_media_calls: Cell<usize>,
    pub(crate) disposed: Cell<bool>,
}

impl Default for TestCallBridgeMock {
    fn default() -> Self {
        Self {
            needs_ice_restart: Cell::new(false),
            needs_ice_restart_supersede: Cell::new(false),
            needs_ice_restart_calls: RefCell::new(Vec::new()),
            install_keys_ok: Cell::new(true),
            install_keys_gate: RefCell::new(None),
            installed_keys: RefCell::new(Vec::new()),
            activated_send_epochs: RefCell::new(Vec::new()),
            start_local_media_calls: RefCell::new(Vec::new()),
            start_local_media_result: RefCell::new(Ok(())),
            offer_result: RefCell::new(Ok("v=0\r\nm=audio 9 UDP/TLS/RTP/SAVPF 111\r\n".into())),
            create_offer_gate: RefCell::new(None),
            rollback_local_offer_calls: Cell::new(0),
            rollback_local_offer_result: RefCell::new(Ok(())),
            set_audio_muted_calls: RefCell::new(Vec::new()),
            answer_result: RefCell::new(Ok("v=0\r\nm=audio 9 UDP/TLS/RTP/SAVPF 111\r\n".into())),
            handle_answer_result: RefCell::new(Ok(())),
            handle_answer_calls: RefCell::new(Vec::new()),
            added_ice_candidates: RefCell::new(Vec::new()),
            updated_ice_servers: RefCell::new(Vec::new()),
            update_ice_servers_result: RefCell::new(Ok(())),
            send_control_ok: Cell::new(true),
            offers_created: RefCell::new(Vec::new()),
            glare_offers_handled: RefCell::new(Vec::new()),
            recover_rolled_back_video_result: Cell::new(false),
            recover_rolled_back_video_calls: Cell::new(0),
            set_video_enabled_result: RefCell::new(Ok(false)),
            set_video_enabled_calls: RefCell::new(Vec::new()),
            toggle_pip_calls: RefCell::new(Vec::new()),
            toggle_pip_result: RefCell::new(Ok(true)),
            exit_pip_if_detached_calls: RefCell::new(Vec::new()),
            media_session_sync_calls: RefCell::new(Vec::new()),
            start_screen_share_result: RefCell::new(Ok(ScreenShareStartResult::default())),
            stop_screen_share_result: RefCell::new(Ok(())),
            stop_screen_share_calls: Cell::new(0),
            switch_audio_device_result: RefCell::new(Ok(())),
            switch_video_device_result: RefCell::new(Ok(())),
            set_audio_output_device_result: RefCell::new(Ok(())),
            confirmed_audio_output_device_id: RefCell::new(None),
            flip_camera_result: RefCell::new(Ok(CameraInfo::default())),
            attached_media_streams: RefCell::new(Vec::new()),
            control_frames_sent: RefCell::new(Vec::new()),
            resume_media_calls: Cell::new(0),
            disposed: Cell::new(false),
        }
    }
}

thread_local! {
    static NEXT_TEST_BRIDGE_MOCK: RefCell<Option<Rc<TestCallBridgeMock>>> = const { RefCell::new(None) };
}

pub(super) fn take_next_test_mock() -> Option<Rc<TestCallBridgeMock>> {
    NEXT_TEST_BRIDGE_MOCK.with(|slot| slot.borrow_mut().take())
}

impl CallBridge {
    /// Construct an in-memory mock [`CallBridge`] for native unit tests.
    pub(crate) fn new_test_mock() -> (Rc<Self>, Rc<TestCallBridgeMock>) {
        let mock = Rc::new(TestCallBridgeMock::default());
        let bridge = Rc::new(Self {
            test_mock: Some(Rc::clone(&mock)),
        });
        (bridge, mock)
    }

    /// Stage `mock` so the next [`CallBridge::new`] call on this thread returns a mock bridge
    /// instead of failing with a non-wasm32 error (for testing full async setup paths natively).
    pub(crate) fn set_next_test_mock(mock: Option<Rc<TestCallBridgeMock>>) {
        NEXT_TEST_BRIDGE_MOCK.with(|slot| {
            *slot.borrow_mut() = mock;
        });
    }
}
