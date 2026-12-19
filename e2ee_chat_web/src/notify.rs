//! Notifications over the server's WebSocket: the server says at once when something arrives,
//! so the client need not poll for it.
//!
//! Connects to `/notifications` (with zero identity key in the URL) and presents pre-upgrade
//! authentication via `Sec-WebSocket-Protocol: e2ee-notify.v3, notify.v3.<b64url_nopad(SubscribeRequest)>`.
//! Verifies `socket.protocol() == "e2ee-notify.v3"` on `on_open`, enforces open and pong liveness
//! deadlines through a shared idempotent shutdown path, caps incoming frame sizes before copying
//! into WASM memory, and coalesces duplicate notification hints in O(1) memory while prioritizing
//! key rotations and terminal close events.

use std::{
    cell::{Cell, RefCell},
    future::poll_fn,
    rc::Rc,
    task::{Poll, Waker},
};

use futures_channel::oneshot;
use futures_util::future::{Either, select};
use js_sys::{Array, ArrayBuffer, JsString, Uint8Array};
use pq_identity::ACCOUNT_ID_LENGTH;
use prost::Message;
use session::protocol::{
    Zeroizing,
    notify_v3::{self, Notification, SubscribeRequest},
};
use wasm_bindgen::{JsCast, JsValue, closure::Closure};
use web_sys::{BinaryType, CloseEvent, MessageEvent, WebSocket};

use crate::util::{RelayOrigin, js_error, sleep};

/// Where the Worker takes subscriptions (zero query parameters).
const PATH: &str = "/notifications";
/// Negotiated WebSocket subprotocol echoed by the Worker upon pre-auth acceptance.
pub const SUBPROTOCOL_V3: &str = "e2ee-notify.v3";
/// What keeps the socket open through idle proxies, answered by the Worker without waking it,
/// and shows the Worker it is open still.
const PING: &str = "ping";
/// Text frame sent by the Worker in reply to [`PING`].
const PONG: &str = "pong";
/// Milliseconds allowed for the pre-authenticated WebSocket handshake to reach `on_open`.
const OPEN_TIMEOUT_MS: i32 = 15_000;
/// Milliseconds between pings, often enough for proxies that close idle connections.
const PING_EVERY: i32 = 60_000;
/// Milliseconds allowed for `"pong"` after sending [`PING`] before declaring the socket dead.
const PONG_TIMEOUT_MS: i32 = 15_000;
/// Maximum accepted binary notification frame size in bytes (a `Notification` is tiny).
const MAX_NOTIFICATION_BYTES: usize = 1024;
/// Maximum accepted text frame length in UTF-16 code units (valid frames are `"pong"`).
const MAX_TEXT_FRAME_UNITS: usize = 64;

/// What happens on a subscription's socket.
#[derive(Debug, PartialEq)]
pub enum Event {
    /// The socket opened and negotiated [`SUBPROTOCOL_V3`].
    Open,
    /// A coalesced notification hint (mailbox message, initial message, or highest observed
    /// `notify_key_rotated` generation).
    Notification(Notification),
    /// The socket closed, timed out, or never opened.
    Closed,
}

/// Outcome of processing a control text frame (`"pong"`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TextOutcome {
    Pong,
    Ignored,
}

/// Process a text WebSocket frame against `opened` and `awaiting_pong`, enforcing
/// [`MAX_TEXT_FRAME_UNITS`] before decoding.
fn handle_text_frame(
    opened: &Cell<bool>,
    awaiting_pong: &Cell<bool>,
    len_units: usize,
    text: impl FnOnce() -> String,
) -> TextOutcome {
    if !opened.get() || len_units > MAX_TEXT_FRAME_UNITS {
        return TextOutcome::Ignored;
    }
    if text() == PONG {
        awaiting_pong.set(false);
        TextOutcome::Pong
    } else {
        TextOutcome::Ignored
    }
}

/// Coalesced O(1) notification queue & liveness state for a single WebSocket subscription.
///
/// Repeated `Message` and `InitialMessage` hints coalesce into single flags instead of queueing
/// unbounded duplicate fetches; the highest advertised `NotifyKeyRotated` generation is tracked
/// separately; and terminal closure preempts lower-priority hints so disconnects and key
/// rotations are never delayed behind message floods.
#[derive(Default)]
struct FrameState {
    opened: Cell<bool>,
    awaiting_pong: Cell<bool>,
    pending_open: Cell<bool>,
    pending_message: Cell<bool>,
    pending_initial: Cell<bool>,
    /// Alternates between `pending_message` and `pending_initial` when both are pending so
    /// sustained mailbox traffic cannot starve initial-message delivery.
    last_served_message: Cell<bool>,
    pending_key_rotated: Cell<Option<u64>>,
    closed: Cell<bool>,
    waker: RefCell<Option<Waker>>,
}

impl FrameState {
    fn wake(&self) {
        if let Some(waker) = self.waker.borrow_mut().take() {
            waker.wake();
        }
    }

    /// Verify the negotiated subprotocol upon `on_open`; returns `true` when accepted.
    fn open(&self, negotiated_protocol: &str) -> bool {
        if self.closed.get() || negotiated_protocol != SUBPROTOCOL_V3 {
            return false;
        }
        if !self.opened.replace(true) {
            self.pending_open.set(true);
            self.wake();
        }
        true
    }

    fn text(&self, len_units: usize, text: impl FnOnce() -> String) -> TextOutcome {
        if self.closed.get() {
            return TextOutcome::Ignored;
        }
        handle_text_frame(&self.opened, &self.awaiting_pong, len_units, text)
    }

    fn binary(&self, len: usize, bytes: impl FnOnce() -> Vec<u8>) {
        if self.closed.get() || !self.opened.get() || len > MAX_NOTIFICATION_BYTES {
            return;
        }
        let Ok(notification) = Notification::decode(bytes().as_slice()) else {
            return;
        };
        match notification.event {
            Some(notify_v3::Event::Message(true)) => {
                self.pending_message.set(true);
                self.wake();
            }
            Some(notify_v3::Event::InitialMessage(true)) => {
                self.pending_initial.set(true);
                self.wake();
            }
            Some(notify_v3::Event::NotifyKeyRotated(generation)) if generation > 0 => {
                let next = self
                    .pending_key_rotated
                    .get()
                    .map_or(generation, |prev| prev.max(generation));
                self.pending_key_rotated.set(Some(next));
                self.wake();
            }
            _ => {}
        }
    }

    fn mark_closed(&self) {
        if !self.closed.replace(true) {
            // Terminal closure supersedes unconsumed lower-priority hints; preserve any final
            // `pending_key_rotated` frame sent right before the server closed the socket.
            self.pending_open.set(false);
            self.pending_message.set(false);
            self.pending_initial.set(false);
            self.wake();
        }
    }

    fn take_ready(&self) -> Option<Event> {
        if self.closed.get() {
            if let Some(generation) = self.pending_key_rotated.take() {
                return Some(Event::Notification(Notification::notify_key_rotated(
                    generation,
                )));
            }
            return Some(Event::Closed);
        }
        if self.pending_open.replace(false) {
            return Some(Event::Open);
        }
        if let Some(generation) = self.pending_key_rotated.take() {
            return Some(Event::Notification(Notification::notify_key_rotated(
                generation,
            )));
        }
        let has_message = self.pending_message.get();
        let has_initial = self.pending_initial.get();
        match (has_message, has_initial) {
            (true, true) => {
                if self.last_served_message.get() {
                    self.pending_initial.set(false);
                    self.last_served_message.set(false);
                    return Some(Event::Notification(Notification::initial_message()));
                }
                self.pending_message.set(false);
                self.last_served_message.set(true);
                return Some(Event::Notification(Notification::message()));
            }
            (true, false) => {
                self.pending_message.set(false);
                self.last_served_message.set(true);
                return Some(Event::Notification(Notification::message()));
            }
            (false, true) => {
                self.pending_initial.set(false);
                self.last_served_message.set(false);
                return Some(Event::Notification(Notification::initial_message()));
            }
            (false, false) => {}
        }
        None
    }

    async fn next(&self) -> Event {
        poll_fn(|cx| {
            if let Some(event) = self.take_ready() {
                Poll::Ready(event)
            } else {
                *self.waker.borrow_mut() = Some(cx.waker().clone());
                Poll::Pending
            }
        })
        .await
    }
}

/// Synchronous handle that closes a live [`Subscription`]'s WebSocket immediately without
/// awaiting the task that owns the [`Subscription`] (used by `pagehide` teardown, sign-out, and
/// internal handshake/keep-alive deadlines).
#[derive(Clone)]
pub struct CloseHandle {
    inner: Rc<CloseInner>,
}

struct CloseInner {
    closed: Cell<bool>,
    socket: Option<WebSocket>,
    cancel: RefCell<Option<oneshot::Sender<()>>>,
    frames: Rc<FrameState>,
}

impl CloseHandle {
    /// Synchronously detach WebSocket handlers, close the socket, cancel its keep-alive task, and
    /// terminate the event stream so any reader immediately sees [`Event::Closed`]. Idempotent.
    pub fn close(&self) {
        if self.inner.closed.replace(true) {
            return;
        }
        if let Some(cancel) = self.inner.cancel.borrow_mut().take() {
            let _ = cancel.send(());
        }
        if let Some(ref socket) = self.inner.socket {
            socket.set_onopen(None);
            socket.set_onmessage(None);
            socket.set_onclose(None);
            let _ = socket.close();
        }
        self.inner.frames.mark_closed();
    }

    #[cfg(test)]
    fn for_test() -> (Self, Rc<FrameState>) {
        let frames = Rc::new(FrameState::default());
        let (cancel_tx, _cancel_rx) = oneshot::channel();
        let handle = Self {
            inner: Rc::new(CloseInner {
                closed: Cell::new(false),
                socket: None,
                cancel: RefCell::new(Some(cancel_tx)),
                frames: frames.clone(),
            }),
        };
        (handle, frames)
    }

    #[cfg(all(test, not(target_arch = "wasm32")))]
    pub(crate) fn test_handle() -> Self {
        let (handle, _frames) = Self::for_test();
        handle
    }

    #[cfg(test)]
    pub(crate) fn is_closed(&self) -> bool {
        self.inner.closed.get()
    }
}

/// A WebSocket subscribed to a client's notifications. Closed when dropped.
pub struct Subscription {
    close_handle: CloseHandle,
    frames: Rc<FrameState>,
    _on_open: Closure<dyn FnMut()>,
    _on_message: Closure<dyn FnMut(MessageEvent)>,
    _on_close: Closure<dyn FnMut(CloseEvent)>,
}

/// Build the pre-auth WebSocket URL (`/notifications`, with zero query parameters) from a
/// validated [`RelayOrigin`].
fn subscription_url(origin: &RelayOrigin) -> String {
    format!("{}{PATH}", origin.ws_origin())
}

/// Build the `Sec-WebSocket-Protocol` offer tokens:
/// `("e2ee-notify.v3", Zeroizing("notify.v3.<b64url_nopad(SubscribeRequest)>"))`.
fn subscription_protocols(
    request: &SubscribeRequest,
) -> Result<(String, Zeroizing<String>), String> {
    if request.account_id.len() != ACCOUNT_ID_LENGTH {
        return Err("invalid account_id length for notifications".to_string());
    }
    if request.notify_key_gen == 0 {
        return Err("notify_key_gen must be positive for notifications".to_string());
    }
    Ok((
        SUBPROTOCOL_V3.to_string(),
        request.to_header_value_zeroizing(),
    ))
}

impl Subscription {
    /// Open a pre-authenticated WebSocket to `server` (e.g. `https://chat.example.com`) carrying
    /// `request` in `Sec-WebSocket-Protocol` without any identity query parameter.
    pub fn open(server: &str, request: &SubscribeRequest) -> Result<Self, String> {
        let origin = RelayOrigin::parse(server)?;
        let url = subscription_url(&origin);
        let (proto_v3, proto_sub) = subscription_protocols(request)?;
        let protocols = Array::of2(
            &JsValue::from_str(&proto_v3),
            &JsValue::from_str(&proto_sub),
        );
        // Zeroize all Rust-owned intermediate and final MAC-bearing subscription buffers
        // immediately after JS handoff. Note: the JS `JsValue`/`Array` strings handed to
        // `WebSocket::new_with_str_sequence` live on the browser's GC heap until collected.
        drop(proto_sub);
        let socket = WebSocket::new_with_str_sequence(&url, &protocols).map_err(js_error)?;
        socket.set_binary_type(BinaryType::Arraybuffer);
        let frames = Rc::new(FrameState::default());
        let (cancel_tx, cancel_rx) = oneshot::channel::<()>();
        let (open_tx, open_rx) = oneshot::channel::<()>();
        let open_tx = Rc::new(Cell::new(Some(open_tx)));
        let pong_tx: Rc<Cell<Option<oneshot::Sender<()>>>> = Rc::new(Cell::new(None));

        // Construct the shared idempotent shutdown handle BEFORE wiring handlers and keep-alive so
        // every terminal condition (bad subprotocol, handshake deadline, ping failure, pong
        // timeout, onclose, sign-out, or pagehide) immediately closes both socket and Rust stream.
        let close_handle = CloseHandle {
            inner: Rc::new(CloseInner {
                closed: Cell::new(false),
                socket: Some(socket.clone()),
                cancel: RefCell::new(Some(cancel_tx)),
                frames: frames.clone(),
            }),
        };

        let on_open = {
            let frames = frames.clone();
            let socket = socket.clone();
            let open_tx = open_tx.clone();
            let close_handle = close_handle.clone();
            Closure::<dyn FnMut()>::new(move || {
                let negotiated = socket.protocol();
                if frames.open(&negotiated) {
                    if let Some(done) = open_tx.take() {
                        let _ = done.send(());
                    }
                } else {
                    close_handle.close();
                }
            })
        };
        let on_message = {
            let frames = frames.clone();
            let pong_tx = pong_tx.clone();
            Closure::<dyn FnMut(MessageEvent)>::new(move |event: MessageEvent| {
                let data = event.data();
                if let Some(js_str) = data.dyn_ref::<JsString>() {
                    // Check UTF-16 length in JS BEFORE allocating a Rust `String`.
                    let len = js_str.length() as usize;
                    if frames.text(len, || String::from(js_str)) == TextOutcome::Pong
                        && let Some(done) = pong_tx.take()
                    {
                        let _ = done.send(());
                    }
                } else if let Ok(buffer) = data.dyn_into::<ArrayBuffer>() {
                    frames.binary(buffer.byte_length() as usize, || {
                        Uint8Array::new(&buffer).to_vec()
                    });
                }
            })
        };
        let on_close = {
            let close_handle = close_handle.clone();
            Closure::<dyn FnMut(CloseEvent)>::new(move |_event: CloseEvent| {
                close_handle.close();
            })
        };
        socket.set_onopen(Some(on_open.as_ref().unchecked_ref()));
        socket.set_onmessage(Some(on_message.as_ref().unchecked_ref()));
        socket.set_onclose(Some(on_close.as_ref().unchecked_ref()));
        keep_alive(
            socket,
            frames.clone(),
            close_handle.clone(),
            cancel_rx,
            open_rx,
            pong_tx,
        );
        Ok(Self {
            close_handle,
            frames,
            _on_open: on_open,
            _on_message: on_message,
            _on_close: on_close,
        })
    }

    /// Return a synchronous [`CloseHandle`] that closes this subscription's WebSocket immediately
    /// without awaiting the listener task.
    pub fn close_handle(&self) -> CloseHandle {
        self.close_handle.clone()
    }

    /// The next event; [`Event::Closed`] is the last.
    pub async fn next(&mut self) -> Event {
        self.frames.next().await
    }
}

impl Drop for Subscription {
    fn drop(&mut self) {
        self.close_handle.close();
    }
}

/// Enforce the initial `on_open` handshake deadline and, once open, ping periodically with a pong
/// timeout until the socket closes or `cancel` fires (cancelling all browser timers on drop).
/// Every deadline/send failure routes through `close_handle.close()` so the Rust event stream
/// terminates immediately without waiting on a delayed browser `onclose` event.
fn keep_alive(
    socket: WebSocket,
    frames: Rc<FrameState>,
    close_handle: CloseHandle,
    mut cancel: oneshot::Receiver<()>,
    opened: oneshot::Receiver<()>,
    pong_slot: Rc<Cell<Option<oneshot::Sender<()>>>>,
) {
    wasm_bindgen_futures::spawn_local(async move {
        // Phase 1: Require `on_open` with negotiated `e2ee-notify.v3` within `OPEN_TIMEOUT_MS`.
        let wait_open = select(opened, Box::pin(sleep(OPEN_TIMEOUT_MS)));
        match select(cancel, wait_open).await {
            Either::Left(_) => return,
            Either::Right((Either::Left((Ok(()), _)), next_cancel)) => cancel = next_cancel,
            Either::Right(_) => {
                if !frames.opened.get() {
                    close_handle.close();
                }
                return;
            }
        }
        // Phase 2: Keep-alive pings with pong liveness checks.
        loop {
            match select(cancel, Box::pin(sleep(PING_EVERY))).await {
                Either::Left(_) => return,
                Either::Right((_, next_cancel)) => cancel = next_cancel,
            }
            if socket.ready_state() != WebSocket::OPEN {
                close_handle.close();
                return;
            }
            let (tx, rx) = oneshot::channel::<()>();
            pong_slot.set(Some(tx));
            frames.awaiting_pong.set(true);
            if socket.send_with_str(PING).is_err() {
                pong_slot.set(None);
                close_handle.close();
                return;
            }
            let wait_pong = select(rx, Box::pin(sleep(PONG_TIMEOUT_MS)));
            match select(cancel, wait_pong).await {
                Either::Left(_) => {
                    pong_slot.set(None);
                    return;
                }
                Either::Right((Either::Left((Ok(()), _)), next_cancel)) => {
                    cancel = next_cancel;
                }
                Either::Right((_, _)) => {
                    pong_slot.set(None);
                    if frames.awaiting_pong.get() {
                        close_handle.close();
                    }
                    return;
                }
            }
        }
    });
}

#[cfg(test)]
mod tests {
    use bytes::Bytes;

    use super::*;

    #[test]
    fn pre_auth_ws_url_validates_origin_has_no_query_and_subprotocols_encode_request() {
        let origin = RelayOrigin::parse("HTTPS://Chat.Example.COM:443/").unwrap();
        let url = subscription_url(&origin);
        assert_eq!(url, "wss://chat.example.com/notifications");
        assert!(!url.contains('?'));
        assert!(!url.contains("identity"));

        let local = RelayOrigin::parse("HTTP://localhost:8787/").unwrap();
        assert_eq!(
            subscription_url(&local),
            "ws://localhost:8787/notifications"
        );
        assert!(RelayOrigin::parse("https://chat.example.com/extra/path").is_err());

        let req = SubscribeRequest {
            audience: "chat.example.com".to_string(),
            account_id: Bytes::from_static(&[0xABu8; 32]),
            notify_key_gen: 1,
            timestamp: 1_700_000_000_000,
            nonce: Bytes::from_static(&[0xEFu8; 16]),
            mac: Bytes::from_static(&[0xCDu8; 64]),
        };
        let (p0, p1) = subscription_protocols(&req).unwrap();
        assert_eq!(p0, "e2ee-notify.v3");
        let b64 = p1
            .strip_prefix(session::protocol::notify_v3::SUBSCRIBE_PROTOCOL_PREFIX)
            .expect("notify.v3. prefix");
        assert!(!b64.contains('='));
        assert!(!b64.contains('+'));
        assert!(!b64.contains('/'));
        let decoded = SubscribeRequest::from_header_value(&p1).expect("decode roundtrip");
        assert_eq!(decoded, req);

        let bad_acct = SubscribeRequest {
            account_id: Bytes::from_static(&[0u8; 31]),
            ..req.clone()
        };
        assert!(subscription_protocols(&bad_acct).is_err());

        let bad_gen = SubscribeRequest {
            notify_key_gen: 0,
            ..req
        };
        assert!(subscription_protocols(&bad_gen).is_err());
    }

    #[test]
    fn open_verifies_subprotocol_and_pong_respects_state_and_size_cap() {
        let state = FrameState::default();

        // Wrong or empty negotiated subprotocol is rejected.
        assert!(!state.open(""));
        assert!(!state.open("e2ee-notify.v2"));
        assert!(!state.opened.get());
        assert_eq!(state.take_ready(), None);

        // Pre-open text/binary frames are ignored.
        state.awaiting_pong.set(true);
        assert_eq!(state.text(4, || "pong".into()), TextOutcome::Ignored);
        assert!(state.awaiting_pong.get());
        state.binary(0, || panic!("pre-open frame read"));

        // Matching subprotocol opens the socket and emits Event::Open.
        assert!(state.open(SUBPROTOCOL_V3));
        assert!(state.opened.get());
        assert_eq!(state.take_ready(), Some(Event::Open));

        // Oversized text frame dropped BEFORE invoking allocator closure.
        assert_eq!(
            state.text(MAX_TEXT_FRAME_UNITS + 1, || {
                panic!("oversized text frame must not allocate")
            }),
            TextOutcome::Ignored
        );
        // Legacy "ok" is ignored; "pong" clears awaiting_pong.
        assert_eq!(state.text(2, || "ok".into()), TextOutcome::Ignored);
        assert_eq!(state.text(4, || "pong".into()), TextOutcome::Pong);
        assert!(!state.awaiting_pong.get());
    }

    #[test]
    fn coalesces_floods_tracks_max_rotation_gen_and_prioritizes_terminal_events() {
        let state = FrameState::default();
        assert!(state.open(SUBPROTOCOL_V3));
        assert_eq!(state.take_ready(), Some(Event::Open));

        let msg_bytes = Notification::message().encode_to_vec();
        let init_bytes = Notification::initial_message().encode_to_vec();
        let rot2 = Notification::notify_key_rotated(2).encode_to_vec();
        let rot5 = Notification::notify_key_rotated(5).encode_to_vec();
        let rot3 = Notification::notify_key_rotated(3).encode_to_vec();

        // Flood 200 duplicate message hints + initial hints + out-of-order key rotations.
        for _ in 0..200 {
            state.binary(msg_bytes.len(), || msg_bytes.clone());
        }
        state.binary(init_bytes.len(), || init_bytes.clone());
        state.binary(rot2.len(), || rot2.clone());
        state.binary(rot5.len(), || rot5.clone());
        state.binary(rot3.len(), || rot3.clone());

        // Highest NotifyKeyRotated generation (5) preempts coalesced message/initial hints.
        assert_eq!(
            futures::executor::block_on(state.next()),
            Event::Notification(Notification::notify_key_rotated(5))
        );
        // All 200 duplicate mailbox notifications coalesced into ONE delivery.
        assert_eq!(
            futures::executor::block_on(state.next()),
            Event::Notification(Notification::message())
        );
        assert_eq!(
            futures::executor::block_on(state.next()),
            Event::Notification(Notification::initial_message())
        );
        assert_eq!(state.take_ready(), None);

        // Terminal close preempts queued mailbox/initial hints immediately, while preserving a
        // final key-rotation notice if one arrived right before close.
        state.binary(msg_bytes.len(), || msg_bytes.clone());
        state.binary(init_bytes.len(), || init_bytes.clone());
        state.binary(rot5.len(), || rot5.clone());
        state.mark_closed();
        assert_eq!(
            futures::executor::block_on(state.next()),
            Event::Notification(Notification::notify_key_rotated(5))
        );
        assert_eq!(futures::executor::block_on(state.next()), Event::Closed);
        assert_eq!(futures::executor::block_on(state.next()), Event::Closed);
    }

    #[test]
    fn close_handle_synchronously_closes_stream_and_preempts_pending_hints() {
        let (handle, frames) = CloseHandle::for_test();
        assert!(frames.open(SUBPROTOCOL_V3));
        assert_eq!(frames.take_ready(), Some(Event::Open));
        let msg_bytes = Notification::message().encode_to_vec();
        frames.binary(msg_bytes.len(), || msg_bytes.clone());

        assert!(!handle.is_closed());
        handle.close();
        assert!(handle.is_closed());
        // Second close is a clean no-op.
        handle.close();
        // Close immediately preempts the queued mailbox hint.
        assert_eq!(futures::executor::block_on(frames.next()), Event::Closed);
    }

    #[test]
    fn frame_state_alternates_fairly_between_messages_and_initials() {
        let state = FrameState::default();
        assert!(state.open(SUBPROTOCOL_V3));
        assert_eq!(state.take_ready(), Some(Event::Open));

        let msg_bytes = Notification::message().encode_to_vec();
        let init_bytes = Notification::initial_message().encode_to_vec();

        // Repeatedly arrive both hints together; delivery must alternate rather than starving
        // `InitialMessage` behind sustained `Message` traffic.
        let mut delivered = Vec::new();
        for _ in 0..4 {
            state.binary(msg_bytes.len(), || msg_bytes.clone());
            state.binary(init_bytes.len(), || init_bytes.clone());
            delivered.push(futures::executor::block_on(state.next()));
        }
        assert_eq!(
            delivered,
            vec![
                Event::Notification(Notification::message()),
                Event::Notification(Notification::initial_message()),
                Event::Notification(Notification::message()),
                Event::Notification(Notification::initial_message()),
            ]
        );
    }
}
