//! What a chat message carries, defined in `proto/content.proto` (package `content.v1`): a
//! [`Content`], which a session encrypts, so the server never sees it. The web and TUI clients
//! both read it, and drop the kinds they do not show.

use core::fmt;

use prost::Message as _;

use crate::{Error, ErrorKind, Result, check_safe_integer, fixed};

#[allow(missing_docs)]
mod proto {
    include!(concat!(env!("OUT_DIR"), "/content.v1.rs"));
}

pub use proto::{call_signal::Payload as CallPayload, content::Kind, *};

/// Required byte length of [`CallSignal::call_id`].
pub const CALL_ID_LENGTH: usize = 16;
/// Required byte length of per-call and per-rekey CSPRNG nonces (`nonce`).
pub const CALL_NONCE_LENGTH: usize = 32;
/// Required byte length of an ephemeral `ML-KEM-1024` encapsulation key (`kem_encapsulation_key`).
pub const CALL_KEM_EK_LENGTH: usize = x3dh::ML_KEM_1024_EK_LENGTH;
/// Required byte length of an ephemeral `ML-KEM-1024` ciphertext (`kem_ciphertext`).
pub const CALL_KEM_CT_LENGTH: usize = x3dh::ML_KEM_1024_CT_LENGTH;
/// Maximum UTF-8 byte length of a WebRTC SDP offer, answer, or renegotiation payload (32 KiB).
pub const MAX_CALL_SDP_BYTES: usize = 32_768;
/// Maximum number of ICE candidates in a single [`CallIce`] batch.
pub const MAX_CALL_ICE_CANDIDATES: usize = 64;
/// Maximum UTF-8 byte length of a single [`CallIceCandidate::candidate`] string.
pub const MAX_CALL_ICE_CANDIDATE_BYTES: usize = 1_024;
/// Maximum UTF-8 byte length of a single [`CallIceCandidate::sdp_mid`] tag.
pub const MAX_CALL_SDP_MID_BYTES: usize = 128;
/// Maximum UTF-8 byte length of a [`CallIceCandidate::username_fragment`] or
/// [`CallIce::username_fragment`] ICE generation tag.
pub const MAX_CALL_ICE_UFRAG_BYTES: usize = 128;
/// Maximum encoded protobuf byte length accepted by [`CallSignal::from_bytes`] (128 KiB).
pub const MAX_CALL_SIGNAL_ENCODED_BYTES: usize = 128 * 1024;
/// Maximum byte length of quantized peak bars in [`AttachmentPointer::waveform`].
pub const MAX_VOICE_WAVEFORM_BYTES: usize = 128;

impl Content {
    /// The content `bytes` encode; empty if they do not parse, as a kind this version does not
    /// know.
    pub fn from_bytes(bytes: &[u8]) -> Self {
        Self::decode(bytes).unwrap_or_default()
    }

    /// Build an ephemeral call-signaling [`Content`] (`clock = 0`, `kind = None`, `events = None`).
    pub fn call_signal(signal: CallSignal) -> Self {
        Self {
            clock: 0,
            kind: None,
            events: None,
            call_signal: Some(signal),
        }
    }
}

/// Give `content`, the bytes of a [`Content`], the clock `clock`, replacing any it had: the field
/// goes last, and a field that comes again replaces the one before when the message decodes.
pub fn stamp(content: &mut Vec<u8>, clock: u64) {
    prost::encoding::uint64::encode(7, &clock, content);
}

/// How far past a chat's highest place a peer's clock may go. An honest peer is ahead only by
/// the messages of its that have not come yet, never this many; so a lying one cannot pin the
/// chat's clock at its end, where every message would tie.
pub const MAX_AHEAD: u64 = 1 << 20;

/// The place in a chat of the peer's message whose clock is `clock`, which both clients show it
/// by: its clock, unless that would put it at or before `floor`, the later of the places of the
/// peer's previous message and of the last message the peer said it read, which an honest
/// peer's clock is past already; so the peer cannot slip a message far up the history, nor start
/// over below it, e.g. after deleting the chat. Nor can it go more than [`MAX_AHEAD`] past
/// `highest`, the chat's highest place. A message without a clock, of a client that gives none,
/// goes right after `highest`, where it came.
pub fn place(clock: u64, floor: u64, highest: u64) -> u64 {
    if clock == 0 {
        return highest.saturating_add(1);
    }
    clock
        .min(highest.saturating_add(MAX_AHEAD))
        .max(floor.saturating_add(1))
}

impl Events {
    /// Whether there is nothing to tell.
    pub fn is_empty(&self) -> bool {
        self.read.is_empty() && self.downloaded.is_empty() && !self.accepted
    }

    /// The bytes of a message telling these events only.
    pub fn to_bytes(&self) -> Vec<u8> {
        Content {
            events: Some(self.clone()),
            ..Content::default()
        }
        .encode_to_vec()
    }
}

impl fmt::Debug for AttachmentPointer {
    /// Shows size and name only; redacts encryption key, ID, and voice waveform/metadata.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AttachmentPointer")
            .field("size", &self.size)
            .field("name", &self.name)
            .finish_non_exhaustive()
    }
}

impl AttachmentPointer {
    /// Validates optional encrypted voice-message metadata bounds (`waveform.len() <= 128`),
    /// returning [`ErrorKind::LimitExceeded`] if exceeded.
    pub fn validate_voice_metadata(&self) -> Result<()> {
        if self.waveform.len() > MAX_VOICE_WAVEFORM_BYTES {
            return Err(ErrorKind::LimitExceeded.into());
        }
        Ok(())
    }
}

impl fmt::Debug for CallSignal {
    /// Redacts raw call ID, SDP, ICE candidates, KEM keys/ciphertexts, and nonces.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CallSignal")
            .field("call_id_len", &self.call_id.len())
            .field("sent_at_ms", &self.sent_at_ms)
            .field("payload", &self.payload)
            .finish_non_exhaustive()
    }
}

impl fmt::Debug for CallPayload {
    /// Delegates to each payload variant's redacted `Debug` implementation.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Offer(v) => f.debug_tuple("Offer").field(v).finish(),
            Self::Answer(v) => f.debug_tuple("Answer").field(v).finish(),
            Self::Ice(v) => f.debug_tuple("Ice").field(v).finish(),
            Self::Ringing(v) => f.debug_tuple("Ringing").field(v).finish(),
            Self::Reject(v) => f.debug_tuple("Reject").field(v).finish(),
            Self::Hangup(v) => f.debug_tuple("Hangup").field(v).finish(),
            Self::RekeyOffer(v) => f.debug_tuple("RekeyOffer").field(v).finish(),
            Self::RekeyAnswer(v) => f.debug_tuple("RekeyAnswer").field(v).finish(),
            Self::Renegotiate(v) => f.debug_tuple("Renegotiate").field(v).finish(),
            Self::MediaState(v) => f.debug_tuple("MediaState").field(v).finish(),
        }
    }
}

impl fmt::Debug for CallOffer {
    /// Redacts SDP, `ML-KEM-1024` encapsulation key, and nonce bytes.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CallOffer")
            .field("video", &self.video)
            .field("sdp_len", &self.sdp.len())
            .field(
                "kem_encapsulation_key_len",
                &self.kem_encapsulation_key.len(),
            )
            .field("nonce_len", &self.nonce.len())
            .finish_non_exhaustive()
    }
}

impl fmt::Debug for CallAnswer {
    /// Redacts SDP, `ML-KEM-1024` ciphertext, and nonce bytes.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CallAnswer")
            .field("video", &self.video)
            .field("sdp_len", &self.sdp.len())
            .field("kem_ciphertext_len", &self.kem_ciphertext.len())
            .field("nonce_len", &self.nonce.len())
            .finish_non_exhaustive()
    }
}

impl fmt::Debug for CallIceCandidate {
    /// Redacts ICE candidate, media identification, and username fragment strings.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CallIceCandidate")
            .field("candidate_len", &self.candidate.len())
            .field("sdp_mid_len", &self.sdp_mid.len())
            .field("sdp_mline_index", &self.sdp_mline_index)
            .field(
                "username_fragment_len",
                &self.username_fragment.as_ref().map(String::len),
            )
            .finish_non_exhaustive()
    }
}

impl fmt::Debug for CallIce {
    /// Redacts ICE candidate payloads and username fragment strings.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CallIce")
            .field("candidates_count", &self.candidates.len())
            .field("end_of_candidates", &self.end_of_candidates)
            .field(
                "username_fragment_len",
                &self.username_fragment.as_ref().map(String::len),
            )
            .finish_non_exhaustive()
    }
}

impl fmt::Debug for CallRekeyOffer {
    /// Redacts `ML-KEM-1024` encapsulation key and nonce bytes.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CallRekeyOffer")
            .field("epoch", &self.epoch)
            .field(
                "kem_encapsulation_key_len",
                &self.kem_encapsulation_key.len(),
            )
            .field("nonce_len", &self.nonce.len())
            .finish_non_exhaustive()
    }
}

impl fmt::Debug for CallRekeyAnswer {
    /// Redacts `ML-KEM-1024` ciphertext and nonce bytes.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CallRekeyAnswer")
            .field("epoch", &self.epoch)
            .field("kem_ciphertext_len", &self.kem_ciphertext.len())
            .field("nonce_len", &self.nonce.len())
            .finish_non_exhaustive()
    }
}

impl fmt::Debug for CallRenegotiate {
    /// Redacts SDP payload bytes.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CallRenegotiate")
            .field("is_answer", &self.is_answer)
            .field("video", &self.video)
            .field("screen_sharing", &self.screen_sharing)
            .field("offer_gen", &self.offer_gen)
            .field("sdp_len", &self.sdp.len())
            .finish_non_exhaustive()
    }
}

fn validate_sdp(sdp: &str) -> Result<()> {
    if sdp.is_empty() {
        return Err(ErrorKind::Malformed.into());
    }
    if sdp.len() > MAX_CALL_SDP_BYTES {
        return Err(ErrorKind::LimitExceeded.into());
    }
    Ok(())
}

impl CallSignal {
    /// Extract the 16-byte [`call_id`](Self::call_id), failing with [`ErrorKind::Malformed`] if
    /// its length is not [`CALL_ID_LENGTH`].
    pub fn call_id_bytes(&self) -> Result<[u8; CALL_ID_LENGTH]> {
        fixed(&self.call_id)
    }

    /// Enforce strict structural and size bounds on this call signaling message:
    ///
    /// - `call_id` must be exactly 16 bytes ([`CALL_ID_LENGTH`]);
    /// - `sent_at_ms` must be within `0..=MAX_SAFE_INTEGER`;
    /// - `payload` must be present;
    /// - `Offer`/`Answer`: non-empty `sdp <= 32,768 B`, `kem_* == 1,568 B`, `nonce == 32 B`;
    /// - `Ice`: at most 64 candidates, each `candidate <= 1,024 B` and `sdp_mid <= 128 B`;
    /// - `Reject`/`Hangup`: known [`CallEndReason`] discriminant;
    /// - `RekeyOffer`/`RekeyAnswer`: `epoch >= 1`, `kem_* == 1,568 B`, `nonce == 32 B`;
    /// - `Renegotiate`: non-empty `sdp <= 32,768 B`.
    pub fn validate(&self) -> Result<()> {
        let _: [u8; CALL_ID_LENGTH] = fixed(&self.call_id)?;
        check_safe_integer(self.sent_at_ms)?;
        let payload = self.payload.as_ref().ok_or(ErrorKind::Malformed)?;
        match payload {
            CallPayload::Offer(offer) => {
                validate_sdp(&offer.sdp)?;
                let _: [u8; CALL_KEM_EK_LENGTH] = fixed(&offer.kem_encapsulation_key)?;
                let _: [u8; CALL_NONCE_LENGTH] = fixed(&offer.nonce)?;
            }
            CallPayload::Answer(answer) => {
                validate_sdp(&answer.sdp)?;
                let _: [u8; CALL_KEM_CT_LENGTH] = fixed(&answer.kem_ciphertext)?;
                let _: [u8; CALL_NONCE_LENGTH] = fixed(&answer.nonce)?;
            }
            CallPayload::Ice(ice) => {
                if ice.candidates.len() > MAX_CALL_ICE_CANDIDATES {
                    return Err(ErrorKind::LimitExceeded.into());
                }
                if ice
                    .username_fragment
                    .as_ref()
                    .is_some_and(|u| u.len() > MAX_CALL_ICE_UFRAG_BYTES)
                {
                    return Err(ErrorKind::LimitExceeded.into());
                }
                for candidate in &ice.candidates {
                    if candidate.candidate.len() > MAX_CALL_ICE_CANDIDATE_BYTES
                        || candidate.sdp_mid.len() > MAX_CALL_SDP_MID_BYTES
                        || candidate
                            .username_fragment
                            .as_ref()
                            .is_some_and(|u| u.len() > MAX_CALL_ICE_UFRAG_BYTES)
                    {
                        return Err(ErrorKind::LimitExceeded.into());
                    }
                }
            }
            CallPayload::Ringing(_) | CallPayload::MediaState(_) => {}
            CallPayload::Reject(reject) => {
                CallEndReason::try_from(reject.reason).map_err(|_| ErrorKind::Malformed)?;
            }
            CallPayload::Hangup(hangup) => {
                CallEndReason::try_from(hangup.reason).map_err(|_| ErrorKind::Malformed)?;
            }
            CallPayload::RekeyOffer(rekey) => {
                if rekey.epoch == 0 {
                    return Err(ErrorKind::Malformed.into());
                }
                let _: [u8; CALL_KEM_EK_LENGTH] = fixed(&rekey.kem_encapsulation_key)?;
                let _: [u8; CALL_NONCE_LENGTH] = fixed(&rekey.nonce)?;
            }
            CallPayload::RekeyAnswer(rekey) => {
                if rekey.epoch == 0 {
                    return Err(ErrorKind::Malformed.into());
                }
                let _: [u8; CALL_KEM_CT_LENGTH] = fixed(&rekey.kem_ciphertext)?;
                let _: [u8; CALL_NONCE_LENGTH] = fixed(&rekey.nonce)?;
            }
            CallPayload::Renegotiate(reneg) => {
                validate_sdp(&reneg.sdp)?;
            }
        }
        Ok(())
    }

    /// Encode this signal directly as standalone protobuf bytes (e.g. for transmission inside an
    /// encrypted in-call `RTCDataChannel`).
    pub fn to_bytes(&self) -> Vec<u8> {
        self.encode_to_vec()
    }

    /// Decode and strictly [`validate`](Self::validate) a standalone protobuf-encoded
    /// [`CallSignal`] (rejecting inputs over [`MAX_CALL_SIGNAL_ENCODED_BYTES`] before decoding).
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() > MAX_CALL_SIGNAL_ENCODED_BYTES {
            return Err(ErrorKind::LimitExceeded.into());
        }
        let signal = Self::decode(bytes).map_err(|e| Error::new(ErrorKind::Malformed, e))?;
        signal.validate()?;
        Ok(signal)
    }

    /// Encode this signal wrapped inside an ephemeral [`Content`] (`clock = 0`, `kind = None`)
    /// for transmission over `mailbox.v3`.
    pub fn to_content_bytes(&self) -> Vec<u8> {
        Content::call_signal(self.clone()).encode_to_vec()
    }
}

impl Hello {
    /// A classical greeting carrying only `name`, with all v2 capability fields defaulted so its
    /// protobuf encoding is wire-identical to legacy v1 clients.
    pub fn classical(name: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            pq_capable: false,
            max_version: 0,
            session_seq: 0,
            offered_suites: Vec::new(),
            pq_ratchet_capable: false,
        }
    }
}

impl Kind {
    /// Same bytes as encoding `Content { kind: Some(self), .. }`, without cloning `self`, which
    /// may be a file of megabytes.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut buf = Vec::with_capacity(self.encoded_len());
        self.encode(&mut buf);
        buf
    }

    /// `None` if the bytes do not parse, or carry a kind this version does not know.
    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        Content::decode(bytes).ok()?.kind
    }

    /// Whether it is something to read, which its sender waits to hear was read: not a greeting,
    /// nor that the sender deleted the chat.
    pub fn is_readable(&self) -> bool {
        matches!(
            self,
            Self::Text(_) | Self::Image(_) | Self::File(_) | Self::Attachment(_) | Self::Contact(_)
        )
    }
}

#[cfg(test)]
mod test {
    use super::*;

    #[test]
    fn content_goes_without_its_wrapper() {
        let text = Kind::Text("hi".to_string());
        let wrapped = Content {
            kind: Some(text.clone()),
            ..Content::default()
        };
        assert_eq!(text.to_bytes(), wrapped.encode_to_vec());
        assert_eq!(Kind::from_bytes(&text.to_bytes()), Some(text.clone()));
        // With its clock, given again.
        let mut bytes = text.to_bytes();
        stamp(&mut bytes, 3);
        stamp(&mut bytes, 4);
        let content = Content::decode(bytes.as_slice()).unwrap();
        assert_eq!(
            content,
            Content {
                clock: 4,
                ..wrapped
            }
        );
        // Events alone.
        let events = Events {
            read: vec![4],
            downloaded: vec![],
            accepted: true,
        };
        assert!(!events.is_empty());
        assert!(
            !Events {
                read: vec![],
                downloaded: vec![],
                accepted: true,
            }
            .is_empty()
        );
        assert!(Events::default().is_empty());
        let content = Content::decode(events.to_bytes().as_slice()).unwrap();
        assert_eq!((content.kind, content.events), (None, Some(events)));
        // A kind of a later version, field 15, is dropped.
        assert_eq!(Kind::from_bytes(&[0x7a, 0]), None);
    }

    #[test]
    fn classical_hello_wire_compat_and_v2_fields() {
        // Default v2 fields serialize identically to legacy v1 Hello(name).
        let legacy = Hello::classical("alice");
        assert_eq!(legacy.encode_to_vec(), b"\x0a\x05alice");
        // Decoded from legacy v1 bytes, v2 capability fields default to false/0/empty.
        let decoded = Hello::decode(&b"\x0a\x05alice"[..]).unwrap();
        assert_eq!(decoded, legacy);
        assert!(!decoded.pq_capable);
        assert_eq!(decoded.max_version, 0);
        assert_eq!(decoded.session_seq, 0);
        assert!(decoded.offered_suites.is_empty());
        assert!(!decoded.pq_ratchet_capable);

        // V2 capability fields round-trip cleanly.
        let pq_hello = Hello {
            name: "bob".into(),
            pq_capable: true,
            max_version: 2,
            session_seq: 7,
            offered_suites: vec![1, 2],
            pq_ratchet_capable: true,
        };
        let encoded = Kind::Hello(pq_hello.clone()).to_bytes();
        assert_eq!(Kind::from_bytes(&encoded), Some(Kind::Hello(pq_hello)));
    }

    #[test]
    fn shared_contact_round_trips_and_is_readable() {
        let contact = Contact {
            key: vec![0x42; 32],
            name: "Alice".into(),
            pq_pinned: true,
        };
        let kind = Kind::Contact(contact);
        assert!(kind.is_readable());
        let encoded = kind.to_bytes();
        assert_eq!(Kind::from_bytes(&encoded), Some(kind));
    }

    #[test]
    fn attachment_pointer_zeroizes_and_implements_zeroize_on_drop() {
        use zeroize::{Zeroize, ZeroizeOnDrop};

        fn assert_zeroize_on_drop<T: ZeroizeOnDrop>() {}
        assert_zeroize_on_drop::<AttachmentPointer>();

        let mut ptr = AttachmentPointer {
            id: vec![0x11; 16],
            key: vec![0x22; 32],
            size: 1234,
            name: "secret.pdf".into(),
            mime: "application/pdf".into(),
            expires: 9999,
            voice_note: true,
            duration_ms: 42_500,
            waveform: vec![0xAA; MAX_VOICE_WAVEFORM_BYTES],
        };
        assert!(ptr.validate_voice_metadata().is_ok());

        // Redacted Debug must not leak key, voice metadata, or waveform bytes.
        let dbg = format!("{ptr:?}");
        assert!(dbg.contains("secret.pdf"));
        assert!(dbg.contains("1234"));
        assert!(!dbg.contains("34, 34"));
        assert!(!dbg.contains("170, 170"));
        assert!(!dbg.contains("42500"));
        assert!(!dbg.contains("waveform"));

        // Oversized waveform (> 128 bytes) is rejected.
        let mut oversized = ptr.clone();
        oversized.waveform = vec![0x55; MAX_VOICE_WAVEFORM_BYTES + 1];
        assert_eq!(
            oversized.validate_voice_metadata().unwrap_err().kind(),
            ErrorKind::LimitExceeded
        );

        ptr.zeroize();
        assert!(ptr.id.is_empty());
        assert!(ptr.key.is_empty());
        assert_eq!(ptr.size, 0);
        assert!(ptr.name.is_empty());
        assert!(ptr.mime.is_empty());
        assert_eq!(ptr.expires, 0);
        assert!(!ptr.voice_note);
        assert_eq!(ptr.duration_ms, 0);
        assert!(ptr.waveform.is_empty());
    }

    #[test]
    fn call_signal_round_trips_validates_redacts_and_zeroizes() {
        use zeroize::{Zeroize, ZeroizeOnDrop};

        fn assert_zeroize_on_drop<T: ZeroizeOnDrop>() {}
        assert_zeroize_on_drop::<CallSignal>();
        assert_zeroize_on_drop::<CallOffer>();
        assert_zeroize_on_drop::<CallAnswer>();
        assert_zeroize_on_drop::<CallIce>();
        assert_zeroize_on_drop::<CallIceCandidate>();
        assert_zeroize_on_drop::<CallRekeyOffer>();
        assert_zeroize_on_drop::<CallRekeyAnswer>();
        assert_zeroize_on_drop::<CallRenegotiate>();

        let call_id = vec![0xAB; CALL_ID_LENGTH];
        let ek = vec![0xCD; CALL_KEM_EK_LENGTH];
        let ct = vec![0xEF; CALL_KEM_CT_LENGTH];
        let nonce = vec![0x5A; CALL_NONCE_LENGTH];

        let payloads = vec![
            CallPayload::Offer(CallOffer {
                video: true,
                sdp: "v=0\r\no=- 1 2 IN IP4 127.0.0.1\r\n".into(),
                kem_encapsulation_key: ek.clone(),
                nonce: nonce.clone(),
            }),
            CallPayload::Answer(CallAnswer {
                video: true,
                sdp: "v=0\r\na=setup:active\r\n".into(),
                kem_ciphertext: ct.clone(),
                nonce: nonce.clone(),
            }),
            CallPayload::Ice(CallIce {
                candidates: vec![CallIceCandidate {
                    candidate: "candidate:1 1 UDP 2122252543 192.0.2.1 54400 typ host".into(),
                    sdp_mid: "0".into(),
                    sdp_mline_index: Some(0),
                    username_fragment: Some("ufrag1".into()),
                }],
                end_of_candidates: false,
                username_fragment: None,
            }),
            CallPayload::Ice(CallIce {
                candidates: vec![],
                end_of_candidates: true,
                username_fragment: Some("ufrag1".into()),
            }),
            CallPayload::Ringing(CallRinging { video: false }),
            CallPayload::Reject(CallReject {
                reason: CallEndReason::Declined.into(),
            }),
            CallPayload::Hangup(CallHangup {
                reason: CallEndReason::Normal.into(),
            }),
            CallPayload::RekeyOffer(CallRekeyOffer {
                epoch: 1,
                kem_encapsulation_key: ek.clone(),
                nonce: nonce.clone(),
            }),
            CallPayload::RekeyAnswer(CallRekeyAnswer {
                epoch: 1,
                kem_ciphertext: ct.clone(),
                nonce: nonce.clone(),
            }),
            CallPayload::Renegotiate(CallRenegotiate {
                sdp: "v=0\r\na=msid-semantic: WMS\r\n".into(),
                is_answer: false,
                video: true,
                screen_sharing: true,
                offer_gen: Some(7),
            }),
            CallPayload::MediaState(CallMediaState {
                audio_muted: true,
                video_enabled: false,
                screen_sharing: true,
            }),
        ];

        for payload in payloads {
            let signal = CallSignal {
                call_id: call_id.clone(),
                sent_at_ms: 1_700_000_000_000,
                payload: Some(payload),
            };
            signal.validate().unwrap();

            // Standalone DataChannel wire round-trip.
            let raw = signal.to_bytes();
            let decoded = CallSignal::from_bytes(&raw).unwrap();
            assert_eq!(decoded, signal);
            assert_eq!(decoded.call_id_bytes().unwrap(), [0xAB; CALL_ID_LENGTH]);

            // Content wrapper round-trip keeps clock=0, kind=None, events=None.
            let wrapped = Content::call_signal(signal.clone());
            assert_eq!(wrapped.clock, 0);
            assert_eq!(wrapped.kind, None);
            assert_eq!(wrapped.events, None);
            let content_bytes = signal.to_content_bytes();
            assert_eq!(Content::from_bytes(&content_bytes), wrapped);
            assert_eq!(Kind::from_bytes(&content_bytes), None);
        }

        // Redacted Debug never leaks SDP, candidate, call_id, KEM, or nonce bytes.
        let mut offer_sig = CallSignal {
            call_id: b"SECRET_CALL_ID16".to_vec(),
            sent_at_ms: 1_700_000_000_000,
            payload: Some(CallPayload::Offer(CallOffer {
                video: true,
                sdp: "SECRET_SDP_FINGERPRINT_LINE".into(),
                kem_encapsulation_key: vec![0x77; CALL_KEM_EK_LENGTH],
                nonce: vec![0x88; CALL_NONCE_LENGTH],
            })),
        };
        let dbg = format!("{offer_sig:?}");
        assert!(!dbg.contains("SECRET_CALL_ID"));
        assert!(!dbg.contains("SECRET_SDP"));
        assert!(!dbg.contains("119, 119"));
        assert!(!dbg.contains("136, 136"));
        offer_sig.zeroize();
        assert!(offer_sig.call_id.is_empty());
        assert_eq!(offer_sig.sent_at_ms, 0);
        assert!(offer_sig.payload.is_none());

        // Validation error bounds.
        let base_offer = CallSignal {
            call_id: call_id.clone(),
            sent_at_ms: 1_700_000_000_000,
            payload: Some(CallPayload::Offer(CallOffer {
                video: false,
                sdp: "v=0\r\n".into(),
                kem_encapsulation_key: ek.clone(),
                nonce: nonce.clone(),
            })),
        };

        // Bad call_id length.
        let mut bad = base_offer.clone();
        bad.call_id = vec![1; CALL_ID_LENGTH - 1];
        assert_eq!(bad.validate().unwrap_err().kind(), ErrorKind::Malformed);

        // Missing payload.
        let mut bad = base_offer.clone();
        bad.payload = None;
        assert_eq!(bad.validate().unwrap_err().kind(), ErrorKind::Malformed);

        // Unsafe sent_at_ms.
        let mut bad = base_offer.clone();
        bad.sent_at_ms = crate::MAX_SAFE_INTEGER + 1;
        assert_eq!(bad.validate().unwrap_err().kind(), ErrorKind::Malformed);

        // Oversized SDP (> 32,768 B) and empty SDP.
        let oversized_sdp = CallSignal {
            call_id: call_id.clone(),
            sent_at_ms: 1,
            payload: Some(CallPayload::Offer(CallOffer {
                video: true,
                sdp: "x".repeat(MAX_CALL_SDP_BYTES + 1),
                kem_encapsulation_key: ek.clone(),
                nonce: nonce.clone(),
            })),
        };
        assert_eq!(
            oversized_sdp.validate().unwrap_err().kind(),
            ErrorKind::LimitExceeded
        );
        let empty_sdp = CallSignal {
            call_id: call_id.clone(),
            sent_at_ms: 1,
            payload: Some(CallPayload::Renegotiate(CallRenegotiate {
                sdp: String::new(),
                is_answer: false,
                video: false,
                screen_sharing: false,
                offer_gen: None,
            })),
        };
        assert_eq!(
            empty_sdp.validate().unwrap_err().kind(),
            ErrorKind::Malformed
        );

        // Bad EK / CT / nonce lengths.
        let bad_ek = CallSignal {
            call_id: call_id.clone(),
            sent_at_ms: 1,
            payload: Some(CallPayload::Offer(CallOffer {
                video: false,
                sdp: "v=0".into(),
                kem_encapsulation_key: vec![0; CALL_KEM_EK_LENGTH - 1],
                nonce: nonce.clone(),
            })),
        };
        assert_eq!(bad_ek.validate().unwrap_err().kind(), ErrorKind::Malformed);

        let bad_ct = CallSignal {
            call_id: call_id.clone(),
            sent_at_ms: 1,
            payload: Some(CallPayload::Answer(CallAnswer {
                video: false,
                sdp: "v=0".into(),
                kem_ciphertext: vec![0; CALL_KEM_CT_LENGTH + 1],
                nonce: nonce.clone(),
            })),
        };
        assert_eq!(bad_ct.validate().unwrap_err().kind(), ErrorKind::Malformed);

        let bad_nonce = CallSignal {
            call_id: call_id.clone(),
            sent_at_ms: 1,
            payload: Some(CallPayload::Answer(CallAnswer {
                video: false,
                sdp: "v=0".into(),
                kem_ciphertext: ct.clone(),
                nonce: vec![0; CALL_NONCE_LENGTH - 1],
            })),
        };
        assert_eq!(
            bad_nonce.validate().unwrap_err().kind(),
            ErrorKind::Malformed
        );

        // ICE candidate count, candidate length, sdp_mid length, and username_fragment limits.
        let too_many_ice = CallSignal {
            call_id: call_id.clone(),
            sent_at_ms: 1,
            payload: Some(CallPayload::Ice(CallIce {
                candidates: vec![
                    CallIceCandidate {
                        candidate: "candidate:1".into(),
                        sdp_mid: "0".into(),
                        sdp_mline_index: Some(0),
                        username_fragment: None,
                    };
                    MAX_CALL_ICE_CANDIDATES + 1
                ],
                end_of_candidates: false,
                username_fragment: None,
            })),
        };
        assert_eq!(
            too_many_ice.validate().unwrap_err().kind(),
            ErrorKind::LimitExceeded
        );

        let long_candidate = CallSignal {
            call_id: call_id.clone(),
            sent_at_ms: 1,
            payload: Some(CallPayload::Ice(CallIce {
                candidates: vec![CallIceCandidate {
                    candidate: "c".repeat(MAX_CALL_ICE_CANDIDATE_BYTES + 1),
                    sdp_mid: "0".into(),
                    sdp_mline_index: Some(0),
                    username_fragment: None,
                }],
                end_of_candidates: false,
                username_fragment: None,
            })),
        };
        assert_eq!(
            long_candidate.validate().unwrap_err().kind(),
            ErrorKind::LimitExceeded
        );

        let long_mid = CallSignal {
            call_id: call_id.clone(),
            sent_at_ms: 1,
            payload: Some(CallPayload::Ice(CallIce {
                candidates: vec![CallIceCandidate {
                    candidate: "candidate:1".into(),
                    sdp_mid: "m".repeat(MAX_CALL_SDP_MID_BYTES + 1),
                    sdp_mline_index: None,
                    username_fragment: None,
                }],
                end_of_candidates: false,
                username_fragment: None,
            })),
        };
        assert_eq!(
            long_mid.validate().unwrap_err().kind(),
            ErrorKind::LimitExceeded
        );

        let long_ufrag = CallSignal {
            call_id: call_id.clone(),
            sent_at_ms: 1,
            payload: Some(CallPayload::Ice(CallIce {
                candidates: vec![CallIceCandidate {
                    candidate: "candidate:1".into(),
                    sdp_mid: "0".into(),
                    sdp_mline_index: Some(0),
                    username_fragment: Some("u".repeat(MAX_CALL_ICE_UFRAG_BYTES + 1)),
                }],
                end_of_candidates: false,
                username_fragment: None,
            })),
        };
        assert_eq!(
            long_ufrag.validate().unwrap_err().kind(),
            ErrorKind::LimitExceeded
        );

        let long_batch_ufrag = CallSignal {
            call_id: call_id.clone(),
            sent_at_ms: 1,
            payload: Some(CallPayload::Ice(CallIce {
                candidates: vec![],
                end_of_candidates: true,
                username_fragment: Some("u".repeat(MAX_CALL_ICE_UFRAG_BYTES + 1)),
            })),
        };
        assert_eq!(
            long_batch_ufrag.validate().unwrap_err().kind(),
            ErrorKind::LimitExceeded
        );

        // Rekey epoch == 0 rejected.
        let zero_epoch_offer = CallSignal {
            call_id: call_id.clone(),
            sent_at_ms: 1,
            payload: Some(CallPayload::RekeyOffer(CallRekeyOffer {
                epoch: 0,
                kem_encapsulation_key: ek,
                nonce: nonce.clone(),
            })),
        };
        assert_eq!(
            zero_epoch_offer.validate().unwrap_err().kind(),
            ErrorKind::Malformed
        );

        let zero_epoch_answer = CallSignal {
            call_id: call_id.clone(),
            sent_at_ms: 1,
            payload: Some(CallPayload::RekeyAnswer(CallRekeyAnswer {
                epoch: 0,
                kem_ciphertext: ct,
                nonce,
            })),
        };
        assert_eq!(
            zero_epoch_answer.validate().unwrap_err().kind(),
            ErrorKind::Malformed
        );

        // Unknown CallEndReason discriminant rejected.
        let unknown_reason = CallSignal {
            call_id,
            sent_at_ms: 1,
            payload: Some(CallPayload::Hangup(CallHangup { reason: 999 })),
        };
        assert_eq!(
            unknown_reason.validate().unwrap_err().kind(),
            ErrorKind::Malformed
        );

        // Oversized raw bytes rejected before decoding.
        assert_eq!(
            CallSignal::from_bytes(&vec![0u8; MAX_CALL_SIGNAL_ENCODED_BYTES + 1])
                .unwrap_err()
                .kind(),
            ErrorKind::LimitExceeded
        );
    }
}
