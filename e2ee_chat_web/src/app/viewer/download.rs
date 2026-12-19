//! Attachment download ownership and cancellable full-file fetch for streamed previews.

use std::collections::HashMap;

use leptos::{html, prelude::*};
use pq_identity::AccountId;

use crate::{
    state::{Attachment, RemoteFile},
    util::{CancelSignal, sanitize_filename},
};

use super::super::{
    common::{act, download_blob},
    engine, ui,
};

/// Download the attachment `remote` whole, as a stream plays only what it needs of it, unless
/// it is among those `downloading` already. Cancels cleanly if the viewer closes, switches streams,
/// or the contact is deleted.
pub(super) fn download_whole(
    remote: RemoteFile,
    downloading: RwSignal<HashMap<(AccountId, Vec<u8>), u64>>,
    download_cancels: StoredValue<HashMap<u64, CancelSignal>, LocalStorage>,
    next_download_id: StoredValue<u64>,
    download_anchor: NodeRef<html::A>,
) {
    let key = (remote.peer, remote.pointer.id.clone());
    if downloading.with_untracked(|downloading| downloading.contains_key(&key)) {
        return;
    }
    let dl_id = next_download_id.get_value().wrapping_add(1).max(1);
    next_download_id.set_value(dl_id);
    let cancel = CancelSignal::default();
    download_cancels.update_value(|map| {
        map.insert(dl_id, cancel.clone());
    });
    downloading.update(|downloading| {
        downloading.insert(key.clone(), dl_id);
    });
    let ui = ui();
    let display_name = sanitize_filename(&remote.pointer.name);
    act(async move {
        ui.notify(format!("Downloading {display_name}…"));
        let peer = remote.peer;
        let id = remote.pointer.id.clone();
        let conv_gen = remote.conversation_gen;
        let still_active = {
            let key = key.clone();
            let cancel = cancel.clone();
            move || {
                !cancel.is_cancelled()
                    && downloading
                        .try_with_untracked(|map| map.get(&key) == Some(&dl_id))
                        .unwrap_or(false)
                    && ui
                        .contacts
                        .with_untracked(|contacts| contacts.iter().any(|c| c.peer == peer))
                    && ui.streaming.with_untracked(|streamed| {
                        streamed.as_ref().is_some_and(|streamed| {
                            streamed.remote.peer == peer
                                && streamed.remote.conversation_gen == conv_gen
                                && streamed.remote.pointer.id == id
                        })
                    })
            }
        };
        let fetched = engine()
            .media_for_gen(
                remote.peer,
                remote.conversation_gen,
                remote.index,
                remote.pointer,
                remote.clock,
                &still_active,
                Some(&cancel),
            )
            .await;
        let should_save = still_active();
        let _ = download_cancels.try_update_value(|map| {
            map.remove(&dl_id);
        });
        let _ = downloading.try_update(|downloading| {
            if downloading.get(&key) == Some(&dl_id) {
                downloading.remove(&key);
            }
        });
        if should_save
            && let Some(attachment) = fetched?
            && !download(&attachment, download_anchor)
        {
            ui.notify(format!("Could not save {display_name}; please try again."));
        }
        Ok(())
    });
}

/// Save `attachment` as a file. Its blob is typeless, so the browser saves it rather than
/// opening it in this origin, and its filename is sanitized against BiDi/path spoofing.
/// Returns `false` if saving could not start so callers surface a retryable notice (`P3-8`).
#[must_use]
pub(super) fn download(attachment: &Attachment, download_anchor: NodeRef<html::A>) -> bool {
    download_blob(
        &attachment.data,
        "application/octet-stream",
        &attachment.name,
        download_anchor,
    )
}
