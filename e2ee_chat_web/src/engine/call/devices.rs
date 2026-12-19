//! Call audio/video device enumeration, switching, camera flip, and preference persistence.

use super::*;

impl<V: VaultStore> Engine<V> {
    /// Read non-empty persisted call device preferences from Vault state.
    pub(in crate::engine) fn read_preferred_call_devices(
        state: &crate::vault::AppState,
    ) -> (Option<String>, Option<String>, Option<String>) {
        let non_empty = |s: &str| (!s.is_empty()).then(|| s.to_string());
        (
            non_empty(&state.preferred_audio_in),
            non_empty(&state.preferred_video_in),
            non_empty(&state.preferred_audio_out),
        )
    }

    /// Best-effort persistence of a newly selected non-empty call device ID into Vault v4.
    /// Never fails an active device switch if Vault persistence returns an error.
    pub(super) async fn persist_preferred_device(
        &self,
        vgen: u64,
        audio_in: Option<&str>,
        video_in: Option<&str>,
        audio_out: Option<&str>,
    ) {
        let mut guard = self.lock_inner().await;
        if !self.is_live(vgen) {
            return;
        }
        let Some(inner) = guard.as_mut() else {
            return;
        };
        let prev_in = Zeroizing::new(inner.state.preferred_audio_in.clone());
        let prev_vid = Zeroizing::new(inner.state.preferred_video_in.clone());
        let prev_out = Zeroizing::new(inner.state.preferred_audio_out.clone());
        let mut changed = false;
        if let Some(id) = audio_in
            && !id.is_empty()
            && inner.state.preferred_audio_in != id
        {
            inner.state.preferred_audio_in = id.to_string();
            changed = true;
        }
        if let Some(id) = video_in
            && !id.is_empty()
            && inner.state.preferred_video_in != id
        {
            inner.state.preferred_video_in = id.to_string();
            changed = true;
        }
        if let Some(id) = audio_out
            && inner.state.preferred_audio_out != id
        {
            inner.state.preferred_audio_out = id.to_string();
            changed = true;
        }
        if !changed {
            return;
        }
        if let Err(err) = inner.save(&[]).await {
            inner.state.preferred_audio_in = (*prev_in).clone();
            inner.state.preferred_video_in = (*prev_vid).clone();
            inner.state.preferred_audio_out = (*prev_out).clone();
            self.log_if_live(
                vgen,
                format!(
                    "could not persist preferred call device: {}",
                    describe(&err)
                ),
            );
        }
    }

    /// Enumerate available microphones, cameras, and speakers and update `ui.call.devices`, gated
    /// by `(active.seq, device_enum_req_id)` so out-of-order or cross-call refreshes cannot
    /// overwrite a newer call's device list (`P3-4`).
    #[allow(dead_code)] // Consumed by Phase 2b call UI.
    pub async fn refresh_call_devices(&self) -> Result<Vec<MediaDeviceInfo>, String> {
        let vgen = self.vault_gen();
        let target = {
            let mut state = self.call.inner.borrow_mut();
            state.active.as_mut().map(|active| {
                active.coord.device_enum_req_id =
                    active.coord.device_enum_req_id.wrapping_add(1).max(1);
                (active.seq, active.coord.device_enum_req_id)
            })
        };
        let devices = match bridge::enumerate_devices().await {
            Ok(devices) => devices,
            Err(err) => {
                if !self.is_live(vgen) {
                    return Ok(Vec::new());
                }
                if let Some((expected_seq, req_id)) = target {
                    let still_current = self.call.inner.borrow().active.as_ref().is_some_and(|a| {
                        a.seq == expected_seq && a.coord.device_enum_req_id == req_id
                    });
                    if !still_current {
                        return Ok(Vec::new());
                    }
                }
                return Err(err);
            }
        };
        if !self.is_live(vgen) {
            return Err("locked".into());
        }
        let Some((expected_seq, req_id)) = target else {
            return Ok(devices);
        };
        let changed = {
            let mut state = self.call.inner.borrow_mut();
            if let Some(active) = state
                .active
                .as_mut()
                .filter(|a| a.seq == expected_seq && a.coord.device_enum_req_id == req_id)
            {
                active.devices = devices.clone();
                true
            } else {
                false
            }
        };
        if changed {
            self.call.sync_active_ui(&self.ui);
        }
        Ok(devices)
    }

    /// Sequence-scoped, cooperatively cancellable device refresh (`P3-4` / `P3 #17`).
    pub(super) async fn refresh_call_devices_for_seq(&self, vgen: u64, seq: u64) {
        let Some((req_id, cancel)) = ({
            let mut state = self.call.inner.borrow_mut();
            state
                .active
                .as_mut()
                .filter(|a| a.seq == seq)
                .map(|active| {
                    active.coord.device_enum_req_id =
                        active.coord.device_enum_req_id.wrapping_add(1).max(1);
                    (active.coord.device_enum_req_id, active.coord.cancel.clone())
                })
        }) else {
            return;
        };
        let Some(Ok(devices)) = race_cancel(&cancel, bridge::enumerate_devices()).await else {
            return;
        };
        if !self.is_live(vgen) {
            return;
        }
        let changed = {
            let mut state = self.call.inner.borrow_mut();
            if let Some(active) = state
                .active
                .as_mut()
                .filter(|a| a.seq == seq && a.coord.device_enum_req_id == req_id)
            {
                active.devices = devices;
                true
            } else {
                false
            }
        };
        if changed {
            self.call.sync_active_ui(&self.ui);
        }
    }

    /// Spawn a background, sequence-scoped device enumeration refresh off the critical SDP setup
    /// path so a suspended `enumerateDevices()` promise never blocks SDP creation or ring timers
    /// (`P3 #17`).
    pub(super) fn spawn_refresh_call_devices_for_seq(&self, vgen: u64, seq: u64) {
        #[cfg(any(target_arch = "wasm32", not(test)))]
        {
            if let Some(engine) = self.handle.upgrade() {
                spawn_local(async move {
                    engine.refresh_call_devices_for_seq(vgen, seq).await;
                });
            }
        }
        #[cfg(all(test, not(target_arch = "wasm32")))]
        {
            let _ = (vgen, seq);
        }
    }

    /// Persist preferred device selections off the critical hardware-switch path on wasm32 so
    /// slow IndexedDB writes never pin hardware operation locks open (`P2` diff review #5), while
    /// executing synchronously in host unit tests.
    pub(super) fn spawn_persist_preferred_device(
        &self,
        vgen: u64,
        audio_in: Option<String>,
        video_in: Option<String>,
        audio_out: Option<String>,
    ) {
        #[cfg(any(target_arch = "wasm32", not(test)))]
        {
            if let Some(engine) = self.handle.upgrade() {
                spawn_local(async move {
                    engine
                        .persist_preferred_device(
                            vgen,
                            audio_in.as_deref(),
                            video_in.as_deref(),
                            audio_out.as_deref(),
                        )
                        .await;
                });
            }
        }
        #[cfg(all(test, not(target_arch = "wasm32")))]
        {
            let _ = (vgen, audio_in, video_in, audio_out);
        }
    }

    async fn persist_preferred_device_for_switch(
        &self,
        vgen: u64,
        audio_in: Option<String>,
        video_in: Option<String>,
        audio_out: Option<String>,
    ) {
        #[cfg(any(target_arch = "wasm32", not(test)))]
        {
            self.spawn_persist_preferred_device(vgen, audio_in, video_in, audio_out);
        }
        #[cfg(all(test, not(target_arch = "wasm32")))]
        {
            self.persist_preferred_device(
                vgen,
                audio_in.as_deref(),
                video_in.as_deref(),
                audio_out.as_deref(),
            )
            .await;
        }
    }

    /// Switch the active microphone during a call and best-effort persist it to Vault v4.
    #[allow(dead_code)] // Consumed by Phase 2b call UI.
    pub async fn switch_call_audio_input(&self, device_id: String) -> Result<(), String> {
        let vgen = self.vault_gen();
        let (seq, bridge) = self.active_seq_and_bridge()?;
        if let Err(err) = bridge.switch_audio_device(&device_id).await {
            if !self.is_live(vgen) || !self.call.is_active_seq(seq) || is_superseded_error(&err) {
                return Ok(());
            }
            return Err(err);
        }
        if !self.is_live(vgen) || !self.call.is_active_seq(seq) {
            return Ok(());
        }
        if let Some(active) = self.call.inner.borrow_mut().active.as_mut()
            && active.seq == seq
        {
            active.selected_audio_in = Some(device_id.clone());
        }
        self.call.sync_active_ui(&self.ui);
        if !device_id.is_empty() {
            self.persist_preferred_device_for_switch(vgen, Some(device_id), None, None)
                .await;
        }
        Ok(())
    }

    /// Switch the active camera during a call and best-effort persist it to Vault v4.
    #[allow(dead_code)] // Consumed by Phase 2b call UI.
    pub async fn switch_call_video_input(&self, device_id: String) -> Result<(), String> {
        let vgen = self.vault_gen();
        let (seq, bridge) = self.active_seq_and_bridge()?;
        if let Err(err) = bridge.switch_video_device(&device_id).await {
            if !self.is_live(vgen) || !self.call.is_active_seq(seq) || is_superseded_error(&err) {
                return Ok(());
            }
            return Err(err);
        }
        if !self.is_live(vgen) || !self.call.is_active_seq(seq) {
            return Ok(());
        }
        let info = bridge.camera_info();
        self.call
            .apply_camera_info(seq, &info, Some(device_id.clone()), &self.ui);
        if !device_id.is_empty() {
            self.persist_preferred_device_for_switch(vgen, None, Some(device_id), None)
                .await;
        }
        Ok(())
    }

    /// Flip between front (`"user"`) and rear (`"environment"`) cameras during an active video
    /// call (with desktop multi-cam fallback), updating `ActiveCallUi` mirroring/facing state and
    /// refreshing enumerated devices. Returns the new `local_video_mirrored` value.
    #[allow(dead_code)] // Consumed by Wave 2 mobile call UI.
    pub async fn flip_call_camera(&self) -> Result<bool, String> {
        let vgen = self.vault_gen();
        let (seq, bridge, current_mirrored) = {
            let state = self.call.inner.borrow();
            let active = state
                .active
                .as_ref()
                .ok_or_else(|| "No active call.".to_string())?;
            if !active.video_enabled {
                return Err("Enable your camera before flipping cameras.".to_string());
            }
            if !active.media_ready {
                return Err("Call media is still initializing.".to_string());
            }
            let bridge = active
                .bridge
                .clone()
                .ok_or_else(|| "Call media is still initializing.".to_string())?;
            (active.seq, bridge, active.local_video_mirrored)
        };
        let info = match bridge.flip_camera().await {
            Ok(info) => info,
            Err(err) => {
                if !self.is_live(vgen) || !self.call.is_active_seq(seq) {
                    return Ok(current_mirrored);
                }
                if is_superseded_error(&err) {
                    let mirrored = self
                        .call
                        .inner
                        .borrow()
                        .active
                        .as_ref()
                        .filter(|a| a.seq == seq)
                        .map_or(current_mirrored, |a| a.local_video_mirrored);
                    return Ok(mirrored);
                }
                return Err(err);
            }
        };
        if !self.is_live(vgen) || !self.call.is_active_seq(seq) {
            return Ok(info.mirrored);
        }
        let mirrored = info.mirrored;
        self.call.apply_camera_info(seq, &info, None, &self.ui);
        // Refresh device inventory asynchronously off the hardware lock path so a slow
        // `enumerateDevices()` never pins Camera Off disabled after flip completes (`P2` #5).
        self.spawn_refresh_call_devices_for_seq(vgen, seq);
        Ok(mirrored)
    }

    /// Route remote call audio output to `device_id` on browsers supporting `setSinkId` and
    /// best-effort persist it to Vault v4.
    #[allow(dead_code)] // Consumed by Phase 2b call UI.
    pub async fn switch_call_audio_output(&self, device_id: String) -> Result<(), String> {
        let vgen = self.vault_gen();
        let (seq, bridge) = self.active_seq_and_bridge()?;
        if let Err(err) = bridge.set_audio_output_device(&device_id).await {
            if !self.is_live(vgen) || !self.call.is_active_seq(seq) {
                return Ok(());
            }
            return Err(err);
        }
        if !self.is_live(vgen) || !self.call.is_active_seq(seq) {
            return Ok(());
        }
        let confirmed_out = bridge.selected_audio_output_device_id();
        if let Some(active) = self.call.inner.borrow_mut().active.as_mut()
            && active.seq == seq
        {
            active.selected_audio_out = confirmed_out.clone();
        }
        self.call.sync_active_ui(&self.ui);
        // Round 8h P2-3: Allow explicitly resetting to system default (`device_id == ""`) to
        // clear any stale unavailable saved speaker preference in Vault v4 so future calls do not
        // get stuck muted on a disconnected device.
        if device_id.is_empty() {
            self.persist_preferred_device_for_switch(vgen, None, None, Some(String::new()))
                .await;
        } else if let Some(confirmed) = confirmed_out.filter(|id| !id.is_empty()) {
            self.persist_preferred_device_for_switch(vgen, None, None, Some(confirmed))
                .await;
        }
        Ok(())
    }

    pub(in crate::engine) fn sync_selected_devices_from_bridge(
        &self,
        seq: u64,
        bridge: &CallBridge,
        video: bool,
        pref_audio_in: Option<String>,
        pref_video_in: Option<String>,
        _pref_audio_out: Option<String>,
    ) {
        let actual_audio_in = bridge.selected_audio_device_id().or(pref_audio_in);
        // P2-12: Only reflect speaker output that the bridge actually confirmed via `setSinkId`;
        // never fall back to an unverified saved preference when preferred speaker routing failed.
        let actual_audio_out = bridge.selected_audio_output_device_id();
        let cam_info = video.then(|| bridge.camera_info());
        {
            let mut state = self.call.inner.borrow_mut();
            if let Some(active) = state.active.as_mut().filter(|a| a.seq == seq) {
                if let Some(id) = actual_audio_in {
                    active.selected_audio_in = Some(id);
                }
                if active.can_set_audio_output {
                    active.selected_audio_out = actual_audio_out;
                }
                if let Some(info) = cam_info {
                    active.camera_facing = info.facing_mode;
                    active.local_video_mirrored = info.mirrored;
                    if let Some(id) = info.device_id.or(pref_video_in) {
                        active.selected_video_in = Some(id);
                    }
                } else if let Some(id) = pref_video_in {
                    active.selected_video_in = Some(id);
                }
            }
        }
        self.call.sync_active_ui(&self.ui);
    }
}
