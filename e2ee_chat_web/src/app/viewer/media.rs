//! Viewer media surfaces: image, video, streamed video/audio, and tag-enriched audio player
//! with cooperative cancellation (`P2-05`) and decode-error fallback.

use std::sync::Arc;

use base64::{Engine as _, prelude::BASE64_STANDARD};
use leptos::{ev, html, prelude::*, task::spawn_local};

use crate::{
    preview,
    state::Streamed,
    util::{CancelSignal, sanitize_filename},
    workers,
};

use super::{
    super::{
        common::act,
        engine,
        media::{begin_preview_request, release, stop_media, stop_media_on_cleanup},
        ui,
    },
    no_preview,
};

/// An image shown in the viewer, revoking its blob URL on cleanup (`data:` URLs are ignored) and
/// falling back cleanly if browser decoding fails.
#[component]
pub(super) fn ImageView(url: String, alt: String) -> impl IntoView {
    let failed = RwSignal::new(false);
    let owned = StoredValue::new(Some(url.clone()));
    let release_owned = move || {
        if let Some(Some(url)) = owned.try_update_value(Option::take) {
            release(&url);
        }
    };
    on_cleanup(release_owned);
    view! {
        {move || {
            if failed.get() {
                no_preview()
            } else {
                view! {
                    <div class="media">
                        <img
                            src=url.clone()
                            alt=alt.clone()
                            on:error=move |_| {
                                release_owned();
                                let _ = failed.try_set(true);
                            }
                        />
                    </div>
                }
                .into_any()
            }
        }}
    }
}

/// A video shown in the viewer, stopping playback via its own `NodeRef` before revoking its blob URL.
#[component]
pub(super) fn VideoView(url: String) -> impl IntoView {
    let video_ref = NodeRef::<html::Video>::new();
    let owned = url.clone();
    on_cleanup(move || {
        if let Some(video) = video_ref.try_get_untracked().flatten() {
            stop_media(&video);
        }
        release(&owned);
    });
    view! {
        <div class="media">
            <video node_ref=video_ref src=url controls playsinline webkit-playsinline=""></video>
        </div>
    }
}

/// A video or audio attachment playing as it is fetched, see [`Streamed`]. One that turns out
/// not to play, e.g. as its name said video but no browser plays it, is fetched whole, to show
/// as its bytes say, as one that does not stream.
#[component]
pub(super) fn StreamedView(streamed: Streamed) -> impl IntoView {
    let video_ref = NodeRef::<html::Video>::new();
    stop_media_on_cleanup(video_ref);
    let unplayable = {
        let (url, remote) = (streamed.url.clone(), streamed.remote.clone());
        move |_: ev::ErrorEvent| {
            // Unless the viewer went on or the chat closed meanwhile.
            let shown = ui()
                .streaming
                .with_untracked(|shown| shown.as_ref().is_some_and(|shown| shown.url == url));
            if shown && ui().open.get_untracked() == Some(remote.peer) {
                let remote = remote.clone();
                let token = begin_preview_request();
                act(async move {
                    engine()
                        .open_attachment_for_gen(
                            token,
                            remote.peer,
                            remote.conversation_gen,
                            remote.index,
                            remote.pointer,
                            remote.clock,
                        )
                        .await
                });
            }
        }
    };
    if streamed.video {
        view! {
            <div class="media">
                <video
                    node_ref=video_ref
                    src=streamed.url
                    controls
                    playsinline
                    webkit-playsinline=""
                    on:error=unplayable
                ></video>
            </div>
        }
        .into_any()
    } else {
        let name = sanitize_filename(&streamed.remote.pointer.name);
        let on_error = UnsyncCallback::new(unplayable);
        view! { <AudioView url=streamed.url name on_error /> }.into_any()
    }
}

/// Audio, named `name`, playing from `url` at once, and, once a worker read them from `data`,
/// what its tags say of it, if anything: its cover, title, artist, album and year. Without
/// `data`, as it plays as it is fetched, its tags are read from the start of its stream, where
/// they are in most files. Cancels tag extraction synchronously on cleanup (`P2-05`).
#[component]
pub(super) fn AudioView(
    url: String,
    name: String,
    #[prop(optional)] data: Option<Arc<session::protocol::Zeroizing<Vec<u8>>>>,
    /// What to do if it does not play.
    #[prop(optional)]
    on_error: Option<UnsyncCallback<ev::ErrorEvent>>,
    /// Revoke `url` on cleanup after stopping playback (true for blob URLs owned by this view).
    #[prop(default = false)]
    own_url: bool,
) -> impl IntoView {
    let audio_ref = NodeRef::<html::Audio>::new();
    let cancel = StoredValue::new_local(CancelSignal::default());
    let owned = url.clone();
    on_cleanup(move || {
        if let Some(sig) = cancel.try_get_value() {
            sig.cancel();
        }
        if let Some(audio) = audio_ref.try_get_untracked().flatten() {
            stop_media(&audio);
        }
        if own_url {
            release(&owned);
        }
    });
    let tags = RwSignal::new(None::<preview::Tags>);
    let stream = url.clone();
    let tag_cancel = cancel.get_value();
    spawn_local(async move {
        let found = match data {
            Some(data) => workers::audio_tags_cancellable(&data, &tag_cancel).await,
            None => match engine().stream_head(&stream).await {
                Some(head) if !tag_cancel.is_cancelled() => {
                    workers::audio_tags_cancellable(&head, &tag_cancel).await
                }
                _ => Ok(None),
            },
        };
        if !tag_cancel.is_cancelled()
            && let Ok(Some(Some(found))) = found
        {
            let _ = tags.try_set(Some(found));
        }
    });
    let shown = move || {
        let found = tags.get()?;
        // A data: URL, which needs no revoking; the worker made sure it is an image.
        let cover = found
            .cover
            .map(|(mime, data)| format!("data:{mime};base64,{}", BASE64_STANDARD.encode(data)));
        let album = match (found.album, found.year) {
            (Some(album), Some(year)) => Some(format!("{album} · {year}")),
            (album, year) => album.or(year.map(|year| year.to_string())),
        };
        let title = found.title.unwrap_or_else(|| name.clone());
        Some(view! {
            {cover.map(|cover| view! { <img class="cover" src=cover alt="cover" /> })}
            <div class="track-text">
                <strong>{title}</strong>
                {found.artist.map(|artist| view! { <span class="artist">{artist}</span> })}
                {album.map(|album| view! { <span>{album}</span> })}
            </div>
        })
    };
    view! {
        <div class="media">
            <div class="track">
                {shown}
                <audio
                    node_ref=audio_ref
                    src=url
                    controls
                    on:error=move |event| {
                        if let Some(on_error) = on_error {
                            on_error.run(event);
                        }
                    }
                ></audio>
            </div>
        </div>
    }
}
