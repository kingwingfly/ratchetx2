//! Serving preview requests in a dedicated web worker.

use wasm_bindgen::prelude::*;
use web_sys::{DedicatedWorkerGlobalScope, MessageEvent};

use crate::READY;
use crate::rpc::{RequestFrame, Response, encode_reply_frame};

pub use crate::rpc::{WirePayload as Reply, WorkerService};

fn dispatch_with_status<S: WorkerService>(
    service: &mut S,
    data: JsValue,
) -> (JsValue, Reply, bool) {
    let (reply_id, result) = match RequestFrame::decode(data) {
        Ok(frame) => {
            let id = JsValue::from(frame.id);
            let handled = frame.method().and_then(|method| {
                if !service.accepts(method) {
                    return Err(format!("no method {}", method.as_str()));
                }
                service
                    .handle(frame.request_for(method)?)
                    .map(Response::encode)
            });
            (id, handled)
        }
        Err(error) => (JsValue::UNDEFINED, Err(error)),
    };
    let succeeded = result.is_ok();
    let reply = encode_reply_frame(&reply_id, result);
    (reply_id, reply, succeeded)
}

/// Decode an incoming request frame, check [`WorkerService::accepts`], dispatch to
/// [`WorkerService::handle`], and wrap the encoded reply (with any transferable buffers) alongside
/// the reply ID to echo.
pub fn dispatch<S: WorkerService>(service: &mut S, data: JsValue) -> (JsValue, Reply) {
    let (reply_id, reply, _) = dispatch_with_status(service, data);
    (reply_id, reply)
}

/// Dispatch one message and deliver its reply via `post_with_transfer` / `post_plain`, invoking
/// [`WorkerService::on_reply_posted`] exclusively for successful service responses.
pub fn dispatch_and_post<S, FTransfer, FPlain>(
    service: &mut S,
    data: JsValue,
    mut post_with_transfer: FTransfer,
    mut post_plain: FPlain,
) -> Result<(), JsValue>
where
    S: WorkerService,
    FTransfer: FnMut(&JsValue, &js_sys::Array) -> Result<(), JsValue>,
    FPlain: FnMut(&JsValue) -> Result<(), JsValue>,
{
    let (reply_id, reply, succeeded) = dispatch_with_status(service, data);
    match reply.transfer {
        Some(transfer) => match post_with_transfer(&reply.value, &transfer) {
            Ok(()) => {
                if succeeded {
                    service.on_reply_posted(true);
                }
                Ok(())
            }
            Err(error) => {
                if succeeded {
                    service.on_reply_posted(false);
                }
                web_sys::console::error_1(&error);
                let fallback =
                    encode_reply_frame(&reply_id, Err("reply transfer failed".to_string()));
                post_plain(&fallback.value)
            }
        },
        None => {
            let res = post_plain(&reply.value);
            if succeeded {
                service.on_reply_posted(res.is_ok());
            }
            res
        }
    }
}

/// Run `service` inside the current dedicated web worker scope, announcing [`READY`] once its
/// message handler is installed.
pub fn run<S: WorkerService + 'static>(mut service: S) {
    console_error_panic_hook::set_once();
    let scope: DedicatedWorkerGlobalScope = js_sys::global()
        .dyn_into()
        .expect("preview workers run in a dedicated worker scope");
    let answer = scope.clone();
    let on_message = Closure::<dyn FnMut(MessageEvent)>::new(move |event: MessageEvent| {
        let sent = dispatch_and_post(
            &mut service,
            event.data(),
            |value, transfer| answer.post_message_with_transfer(value, transfer),
            |value| answer.post_message(value),
        );
        if let Err(error) = sent {
            web_sys::console::error_1(&error);
        }
    });
    scope.set_onmessage(on_message.as_ref().dyn_ref());
    on_message.forget();
    if let Err(error) = scope.post_message(&READY.into()) {
        web_sys::console::error_1(&error);
    }
}
