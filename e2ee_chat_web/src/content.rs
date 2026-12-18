//! What a message carries, encrypted: `protocol::content`, which the TUI client reads too, and
//! which drops the kinds it does not know.

pub use session::protocol::content::{
    AttachmentPointer, CALL_ID_LENGTH, CallAnswer, CallEndReason, CallHangup, CallIce,
    CallIceCandidate, CallMediaState, CallOffer, CallPayload, CallReject, CallRekeyAnswer,
    CallRekeyOffer, CallRenegotiate, CallRinging, CallSignal, Contact, Content, Deleted, Events,
    Kind, MAX_CALL_ICE_CANDIDATE_BYTES, MAX_CALL_ICE_UFRAG_BYTES, MAX_CALL_SDP_MID_BYTES,
    MAX_VOICE_WAVEFORM_BYTES, place, stamp,
};
