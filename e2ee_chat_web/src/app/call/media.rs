//! Persistent remote audio sink and single coordinated stream-attachment lifecycle for both
//! minimized and expanded call presentations (`P2.6`).

use leptos::prelude::*;

use crate::state::{Phase, Ui};

use crate::app::{common::RafSlot, engine, ui};

use super::compositor::{CallVideoSource, StreamElementIds, resolve_minimized_video_source};

const REMOTE_AUDIO_ELEMENT_ID: &str = "call-remote-audio";

fn has_missing_expected_elements(ids: StreamElementIds) -> bool {
    let doc = document();
    if doc.get_element_by_id(REMOTE_AUDIO_ELEMENT_ID).is_none() {
        return true;
    }
    [
        ids.remote_camera,
        ids.remote_screen,
        ids.local_camera,
        ids.local_screen,
    ]
    .into_iter()
    .flatten()
    .any(|el_id| doc.get_element_by_id(el_id).is_none())
}

fn is_still_expected_call(ui: Ui, expected_call_id: &str, expected_minimized: bool) -> bool {
    ui.phase.try_get_untracked() == Some(Phase::Unlocked)
        && ui.call.try_with_untracked(|c| {
            c.as_ref().is_some_and(|c| {
                c.call_id_hex == expected_call_id && c.minimized == expected_minimized
            })
        }) == Some(true)
}

/// Attach `ids` + `#call-remote-audio` for `(call_id, minimized)` via a single generation-tagged
/// `RafSlot` coordinator (`P2.6`):
/// - Retries on the next animation frame ONLY when one or more expected DOM elements are not yet
///   mounted in the current reactive flush.
/// - Cancels any superseded retry immediately via `attach_raf`.
/// - Verifies `call_id`, `minimized`, and `Phase::Unlocked` before re-attaching or surfacing errors.
pub(super) fn attach_streams_coordinated(
    ui: Ui,
    attach_gen: StoredValue<u64>,
    attach_raf: RafSlot,
    call_id: String,
    minimized: bool,
    ids: StreamElementIds,
) {
    attach_raf.cancel();
    let req_gen = attach_gen
        .try_update_value(|g| {
            *g = g.wrapping_add(1).max(1);
            *g
        })
        .unwrap_or(1);

    let missing_now = has_missing_expected_elements(ids);
    let first_result = engine().attach_call_streams(
        ids.remote_camera,
        ids.remote_screen,
        ids.local_camera,
        ids.local_screen,
        Some(REMOTE_AUDIO_ELEMENT_ID),
    );
    if !missing_now {
        if let Err(err) = first_result
            && is_still_expected_call(ui, &call_id, minimized)
        {
            ui.notify(err);
        }
        return;
    }

    attach_raf.schedule(move || {
        if attach_gen.try_get_value() != Some(req_gen)
            || !is_still_expected_call(ui, &call_id, minimized)
        {
            return;
        }
        if let Err(err) = engine().attach_call_streams(
            ids.remote_camera,
            ids.remote_screen,
            ids.local_camera,
            ids.local_screen,
            Some(REMOTE_AUDIO_ELEMENT_ID),
        ) && is_still_expected_call(ui, &call_id, minimized)
        {
            ui.notify(err);
        }
    });
}

/// Persistent remote audio sink mounted at root level whenever a call is active so audio never
/// drops across minimize/expand or chat navigation transitions, plus the minimized-mode media
/// attachment `Effect` for `#call-remote-audio` and `#call-mini-video`. When expanded,
/// [`ActiveCallOverlayBody`](super::ActiveCallOverlayBody) owns multi-stream attachment so the two
/// effects never fight.
#[component]
pub(in crate::app) fn CallMediaSink() -> impl IntoView {
    let ui = ui();
    let attach_gen = StoredValue::new(0u64);
    let attach_raf = RafSlot::new();
    let media_key = Memo::new(move |_| {
        if ui.phase.get() != Phase::Unlocked {
            return None;
        }
        ui.call.with(|call| {
            call.as_ref().map(|c| {
                (
                    c.call_id_hex.clone(),
                    c.minimized,
                    c.has_remote_video,
                    c.remote_video_enabled,
                    c.has_remote_screen,
                    c.remote_screen_sharing,
                )
            })
        })
    });

    Effect::new(move || {
        let current = media_key.get();
        let Some((
            call_id,
            minimized,
            has_remote_video,
            remote_video_enabled,
            has_remote_screen,
            remote_screen_sharing,
        )) = current
        else {
            attach_raf.cancel();
            return;
        };
        if !minimized {
            attach_raf.cancel();
            return;
        }
        let mini_source = resolve_minimized_video_source(
            has_remote_video,
            remote_video_enabled,
            has_remote_screen,
            remote_screen_sharing,
        );
        let ids = StreamElementIds {
            remote_camera: (mini_source == Some(CallVideoSource::RemoteCamera))
                .then_some("call-mini-video"),
            remote_screen: (mini_source == Some(CallVideoSource::RemoteScreen))
                .then_some("call-mini-video"),
            local_camera: None,
            local_screen: None,
        };
        attach_streams_coordinated(ui, attach_gen, attach_raf, call_id, true, ids);
    });

    view! {
        <Show when=move || ui.phase.get() == Phase::Unlocked && ui.call.with(Option::is_some)>
            // Round 8f M9: Start muted without `autoplay` so the JS call bridge can finish
            // preferred `setSinkId()` routing on this specific element before unmuting and calling
            // `play()`.
            <audio
                id=REMOTE_AUDIO_ELEMENT_ID
                class="call-audio-sink"
                muted
            ></audio>
        </Show>
    }
}
