//! Notifications (`proto/notify_v3.proto`, package `notify.v3`): a client learns at once that
//! something arrived for it, instead of polling.
//!
//! They are only hints, carrying nothing secret and zero sender metadata: what arrived is still
//! fetched with the [handshake](crate::handshake_v3) and [mailbox](crate::mailbox_v3) services,
//! so a lost notification only delays it. The Worker sends each [`Notification`] as a binary
//! WebSocket frame to the sockets a [`SubscribeRequest`] opened.
//!
//! A subscription authenticates 0-RTT with `HMAC-SHA512` under the account's private 32-byte
//! `notify_key` (registered with `PublishV3`, rotated with `notify_key_gen` on every publish):
//!
//! ```text
//! mac = HMAC-SHA512(notify_key, "notify.v3/subscribe\0" || len_u32be(audience) || audience
//!       || "/notifications\0" || account_id[32] || u64be(notify_key_gen) || u64be(timestamp)
//!       || nonce[16])
//! ```
//!
//! verified in constant time, within [`MAX_CLOCK_SKEW`](crate::MAX_CLOCK_SKEW) of the relay's
//! clock, and recorded against replay. The request travels base64url-encoded in the
//! `Sec-WebSocket-Protocol` header ([`SubscribeRequest::to_header_value`]), within
//! [`NOTIFICATIONS_MAX_HEADER_BYTES`] encoded and [`NOTIFICATIONS_MAX_DECODED_BYTES`] decoded.

use bytes::Bytes;
use hmac::{Hmac, KeyInit, Mac};
use pq_identity::AccountId;
use prost::Message as _;
use sha2::Sha512;
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use crate::{
    ErrorKind, NormalizedAudience, Result, SigningBuf, b64, check_recent, fixed,
    limits::{NOTIFICATIONS_MAX_DECODED_BYTES, NOTIFICATIONS_MAX_HEADER_BYTES},
    try_random,
};

#[allow(missing_docs)]
mod proto {
    include!(concat!(env!("OUT_DIR"), "/notify.v3.rs"));
}

pub use proto::{notification::Event, *};

/// Required length of a [`SubscribeRequest::nonce`].
pub const SUBSCRIBE_NONCE_LENGTH: usize = 16;
/// Length of a [`SubscribeRequest::mac`] (`HMAC-SHA512`).
pub const SUBSCRIBE_MAC_LENGTH: usize = 64;
/// Length of an account's private notify key.
pub const NOTIFY_KEY_LENGTH: usize = 32;
/// Domain separator opening the subscription MAC input.
pub const SUBSCRIBE_DOMAIN: &[u8] = b"notify.v3/subscribe\0";
/// Route label bound into the subscription MAC input after the audience.
pub const SUBSCRIBE_ROUTE: &[u8] = b"/notifications\0";
/// The prefix of a subscription's `Sec-WebSocket-Protocol` value, before the base64url request.
pub const SUBSCRIBE_PROTOCOL_PREFIX: &str = "notify.v3.";

/// The canonical `HMAC-SHA512` input of a subscription.
pub fn subscribe_mac_input(
    audience: &str,
    account_id: &AccountId,
    notify_key_gen: u64,
    timestamp: u64,
    nonce: &[u8; SUBSCRIBE_NONCE_LENGTH],
) -> Result<Vec<u8>> {
    let mut out = SigningBuf::with_domain(
        SUBSCRIBE_DOMAIN,
        4 + audience.len() + SUBSCRIBE_ROUTE.len() + 32 + 16 + SUBSCRIBE_NONCE_LENGTH,
    );
    out.push_audience_be(audience)?;
    out.push_bytes(SUBSCRIBE_ROUTE);
    out.push_bytes(account_id.as_bytes());
    out.push_u64_be(notify_key_gen);
    out.push_u64_be(timestamp);
    out.push_bytes(nonce);
    Ok(out.as_slice().to_vec())
}

/// `HMAC-SHA512(notify_key, input)`.
fn mac(notify_key: &[u8; NOTIFY_KEY_LENGTH], input: &[u8]) -> [u8; SUBSCRIBE_MAC_LENGTH] {
    let mut mac = <Hmac<Sha512> as KeyInit>::new_from_slice(notify_key)
        .expect("HMAC accepts keys of any length");
    mac.update(input);
    mac.finalize().into_bytes().into()
}

impl SubscribeRequest {
    /// A subscription of `account_id` for `audience` at `timestamp` (relay clock), authenticated
    /// with its notify key `notify_key` of generation `notify_key_gen` and a fresh 16-byte
    /// CSPRNG nonce.
    pub fn sign(
        notify_key: &[u8; NOTIFY_KEY_LENGTH],
        notify_key_gen: u64,
        account_id: &AccountId,
        audience: &NormalizedAudience,
        timestamp: u64,
    ) -> Result<Self> {
        let nonce = try_random::<SUBSCRIBE_NONCE_LENGTH>()?;
        Self::sign_with_nonce(
            notify_key,
            notify_key_gen,
            account_id,
            audience,
            timestamp,
            nonce,
        )
    }

    /// Like [`sign`](Self::sign) with an explicit nonce, for deterministic tests.
    pub fn sign_with_nonce(
        notify_key: &[u8; NOTIFY_KEY_LENGTH],
        notify_key_gen: u64,
        account_id: &AccountId,
        audience: &NormalizedAudience,
        timestamp: u64,
        nonce: [u8; SUBSCRIBE_NONCE_LENGTH],
    ) -> Result<Self> {
        crate::check_positive_safe_integer(notify_key_gen)?;
        crate::check_positive_safe_integer(timestamp)?;
        let input = subscribe_mac_input(
            audience.as_str(),
            account_id,
            notify_key_gen,
            timestamp,
            &nonce,
        )?;
        let tag = Zeroizing::new(mac(notify_key, &input));
        Ok(Self {
            account_id: Bytes::copy_from_slice(account_id.as_bytes()),
            notify_key_gen,
            timestamp,
            audience: audience.as_str().to_owned(),
            nonce: Bytes::copy_from_slice(&nonce),
            mac: crate::zeroizing_bytes(tag.to_vec()),
        })
    }

    /// The subscribing account, with its length checked.
    pub fn account(&self) -> Result<AccountId> {
        crate::account_id(&self.account_id)
    }

    /// Verifies the subscription against the account's stored `notify_key` of generation
    /// `notify_key_gen`, for `expected_audience` at `now` (relay clock):
    ///
    /// - a malformed field is [`ErrorKind::Malformed`];
    /// - another relay's audience, another key generation, or a MAC that does not verify (in
    ///   constant time) is [`ErrorKind::InvalidSignature`];
    /// - a timestamp beyond [`MAX_CLOCK_SKEW`](crate::MAX_CLOCK_SKEW) is
    ///   [`ErrorKind::StaleTimestamp`].
    ///
    /// Replay is the caller's to check, with the nonce, once this verifies.
    pub fn verify(
        &self,
        notify_key: &[u8; NOTIFY_KEY_LENGTH],
        notify_key_gen: u64,
        expected_audience: &NormalizedAudience,
        now: u64,
    ) -> Result<AccountId> {
        let account_id = self.account()?;
        crate::check_positive_safe_integer(self.notify_key_gen)?;
        crate::check_positive_safe_integer(self.timestamp)?;
        let nonce: [u8; SUBSCRIBE_NONCE_LENGTH] = fixed(&self.nonce)?;
        let tag: [u8; SUBSCRIBE_MAC_LENGTH] = fixed(&self.mac)?;
        if self.audience.is_empty() || self.audience.len() > crate::MAX_AUDIENCE_LENGTH {
            return Err(ErrorKind::Malformed.into());
        }
        let input = subscribe_mac_input(
            &self.audience,
            &account_id,
            self.notify_key_gen,
            self.timestamp,
            &nonce,
        )?;
        let expected = Zeroizing::new(mac(notify_key, &input));
        let mac_ok = bool::from(expected.as_slice().ct_eq(&tag));
        if !mac_ok
            || self.audience != expected_audience.as_str()
            || self.notify_key_gen != notify_key_gen
        {
            return Err(ErrorKind::InvalidSignature.into());
        }
        check_recent(self.timestamp, now)?;
        Ok(account_id)
    }

    /// The `Sec-WebSocket-Protocol` value carrying this subscription:
    /// [`SUBSCRIBE_PROTOCOL_PREFIX`] followed by the unpadded base64url encoding, wrapped in a
    /// [`Zeroizing`] buffer with all intermediate protobuf buffers wiped before returning.
    pub fn to_header_value_zeroizing(&self) -> Zeroizing<String> {
        let mut encoded = Zeroizing::new(Vec::with_capacity(self.encoded_len()));
        // `encode` into a `Vec<u8>` is infallible.
        let _ = self.encode(&mut *encoded);
        let mut out = Zeroizing::new(String::with_capacity(
            SUBSCRIBE_PROTOCOL_PREFIX.len() + encoded.len().div_ceil(3) * 4,
        ));
        out.push_str(SUBSCRIBE_PROTOCOL_PREFIX);
        b64::encode_url_into(&encoded, &mut out);
        out
    }

    /// The `Sec-WebSocket-Protocol` value carrying this subscription:
    /// [`SUBSCRIBE_PROTOCOL_PREFIX`] followed by the unpadded base64url encoding.
    pub fn to_header_value(&self) -> String {
        let mut encoded = Zeroizing::new(Vec::with_capacity(self.encoded_len()));
        let _ = self.encode(&mut *encoded);
        let mut out =
            String::with_capacity(SUBSCRIBE_PROTOCOL_PREFIX.len() + encoded.len().div_ceil(3) * 4);
        out.push_str(SUBSCRIBE_PROTOCOL_PREFIX);
        b64::encode_url_into(&encoded, &mut out);
        out
    }

    /// Parses a `Sec-WebSocket-Protocol` value from [`to_header_value`](Self::to_header_value),
    /// rejecting values above [`NOTIFICATIONS_MAX_HEADER_BYTES`] or decoding to more than
    /// [`NOTIFICATIONS_MAX_DECODED_BYTES`] with [`ErrorKind::LimitExceeded`].
    pub fn from_header_value(value: &str) -> Result<Self> {
        if value.len() > NOTIFICATIONS_MAX_HEADER_BYTES {
            return Err(ErrorKind::LimitExceeded.into());
        }
        let encoded = value
            .trim()
            .strip_prefix(SUBSCRIBE_PROTOCOL_PREFIX)
            .ok_or(ErrorKind::Malformed)?;
        let decoded = b64::decode_url(encoded)?;
        if decoded.len() > NOTIFICATIONS_MAX_DECODED_BYTES {
            return Err(ErrorKind::LimitExceeded.into());
        }
        Self::decode(decoded.as_slice()).map_err(|e| crate::Error::new(ErrorKind::Malformed, e))
    }
}

impl Notification {
    /// A message arrived in the subscriber's unified mailbox (zero sender metadata).
    pub fn message() -> Self {
        Self {
            event: Some(Event::Message(true)),
        }
    }

    /// An initial message arrived in the subscriber's inbox.
    pub fn initial_message() -> Self {
        Self {
            event: Some(Event::InitialMessage(true)),
        }
    }

    /// The notify key was rotated to `notify_key_gen`: the socket closes, and the client
    /// resubscribes with the key of that generation.
    pub fn notify_key_rotated(notify_key_gen: u64) -> Self {
        Self {
            event: Some(Event::NotifyKeyRotated(notify_key_gen)),
        }
    }
}

/// A verified, replay-checked subscription.
#[cfg(feature = "server")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Subscription {
    /// The subscribed account.
    pub account_id: AccountId,
    /// The notify key generation it authenticated with; sockets of older generations close when
    /// a publish rotates the key.
    pub notify_key_gen: u64,
}

/// Authenticates a subscription as the `IdentityV3` Durable Object does: looks up the account's
/// private notify key (an unknown account is [`ErrorKind::InvalidSignature`], without allocating
/// any state), verifies the MAC ([`SubscribeRequest::verify`]), records the nonce against replay
/// through `timestamp + MAX_CLOCK_SKEW` (a replay is [`ErrorKind::InvalidSignature`], a full
/// replay table [`ErrorKind::LimitExceeded`]), and rechecks the current notify key generation so
/// a concurrent rotation cannot leave a superseded subscription accepted.
#[cfg(feature = "server")]
pub async fn authenticate_subscription<S: storage::LocalNotifyStoreV3>(
    store: &S,
    request: &SubscribeRequest,
    expected_audience: &NormalizedAudience,
    now: u64,
) -> Result<Subscription> {
    authenticate_subscription_inner(store, request, expected_audience, now).await
}

/// Like [`authenticate_subscription`], serialized per account under a shared
/// [`AccountGate`](crate::auth::AccountGate) coordinated with
/// [`HandshakeV3Server`](crate::handshake_v3::HandshakeV3Server) rotations.
///
/// `clock` is sampled *after* acquiring the per-account gate so a request queued behind a slow
/// rotation is checked against the post-wait timestamp rather than a stale pre-wait timestamp.
#[cfg(feature = "server")]
pub async fn authenticate_subscription_serialized<S: storage::LocalNotifyStoreV3>(
    store: &S,
    gate: &crate::auth::AccountGate,
    request: &SubscribeRequest,
    expected_audience: &NormalizedAudience,
    clock: &crate::Clock,
) -> Result<Subscription> {
    let account_id = request.account()?;
    let _guard = gate.lock(account_id).await;
    let now = clock.now();
    authenticate_subscription_inner(store, request, expected_audience, now).await
}

#[cfg(feature = "server")]
async fn authenticate_subscription_inner<S: storage::LocalNotifyStoreV3>(
    store: &S,
    request: &SubscribeRequest,
    expected_audience: &NormalizedAudience,
    now: u64,
) -> Result<Subscription> {
    use storage::WsNonceOutcome;

    let account_id = request.account()?;
    let auth = store
        .get_notify_auth(&account_id)
        .await?
        .ok_or(ErrorKind::InvalidSignature)?;
    request.verify(
        &auth.notify_key,
        auth.notify_key_gen,
        expected_audience,
        now,
    )?;
    let notify_key_gen = auth.notify_key_gen;
    drop(auth);
    let nonce: [u8; SUBSCRIBE_NONCE_LENGTH] = fixed(&request.nonce)?;
    let replay_key = storage::ws_replay_key(
        &account_id,
        &request.audience,
        request.notify_key_gen,
        request.timestamp,
        &nonce,
    )?;
    match store
        .check_and_record_ws_nonce(
            &account_id,
            &replay_key,
            request.timestamp,
            crate::MAX_CLOCK_SKEW,
            now,
        )
        .await?
    {
        WsNonceOutcome::Accepted => {
            // Re-verify notify_key_gen after recording the nonce so a concurrent rotation
            // between `get_notify_auth` and `check_and_record_ws_nonce` cannot accept a stale
            // generation on unserialized backends.
            let current = store
                .get_notify_auth(&account_id)
                .await?
                .ok_or(ErrorKind::InvalidSignature)?;
            if current.notify_key_gen != notify_key_gen {
                return Err(ErrorKind::InvalidSignature.into());
            }
            Ok(Subscription {
                account_id,
                notify_key_gen,
            })
        }
        WsNonceOutcome::UnknownAccount | WsNonceOutcome::Replayed => {
            Err(ErrorKind::InvalidSignature.into())
        }
        WsNonceOutcome::CapacityExceeded => Err(ErrorKind::LimitExceeded.into()),
    }
}

#[cfg(test)]
mod tests {
    use hmac::{Hmac, KeyInit, Mac};

    use super::*;
    use crate::MAX_CLOCK_SKEW;

    const KEY: [u8; NOTIFY_KEY_LENGTH] = [0x5a; NOTIFY_KEY_LENGTH];
    const NOW: u64 = 1_700_000_000_000;

    fn audience() -> NormalizedAudience {
        NormalizedAudience::parse("https://Relay.Example:443/").unwrap()
    }

    #[test]
    fn mac_matches_the_documented_transcript() {
        let account = AccountId::from_bytes([0x11; 32]);
        let nonce = [0x42; SUBSCRIBE_NONCE_LENGTH];
        let request =
            SubscribeRequest::sign_with_nonce(&KEY, 7, &account, &audience(), NOW, nonce).unwrap();
        let transcript = [
            b"notify.v3/subscribe\0".as_slice(),
            &(b"relay.example".len() as u32).to_be_bytes(),
            b"relay.example",
            b"/notifications\0",
            &[0x11; 32],
            &7u64.to_be_bytes(),
            &NOW.to_be_bytes(),
            &nonce,
        ]
        .concat();
        let mut independent = <Hmac<Sha512> as KeyInit>::new_from_slice(&KEY).unwrap();
        independent.update(&transcript);
        independent.verify_slice(&request.mac).unwrap();
        assert_eq!(request.mac.len(), SUBSCRIBE_MAC_LENGTH);
        assert_eq!(request.audience, "relay.example");
        assert_eq!(request.verify(&KEY, 7, &audience(), NOW).unwrap(), account);
    }

    #[test]
    fn every_bound_field_and_the_key_are_checked() {
        let account = AccountId::from_bytes([0x22; 32]);
        let request = SubscribeRequest::sign(&KEY, 3, &account, &audience(), NOW).unwrap();
        let other = SubscribeRequest::sign(&KEY, 3, &account, &audience(), NOW).unwrap();
        assert_ne!(request.nonce, other.nonce);
        assert!(request.verify(&KEY, 3, &audience(), NOW).is_ok());

        let invalid = |request: &SubscribeRequest, key: &[u8; 32], generation: u64| {
            request
                .verify(key, generation, &audience(), NOW)
                .unwrap_err()
                .kind()
        };
        assert_eq!(
            invalid(&request, &[0x5b; 32], 3),
            ErrorKind::InvalidSignature
        );
        // A rotated key generation on the relay rejects the old one.
        assert_eq!(invalid(&request, &KEY, 4), ErrorKind::InvalidSignature);
        let mut tampered = request.clone();
        tampered.account_id = Bytes::copy_from_slice(&[0x23; 32]);
        assert_eq!(invalid(&tampered, &KEY, 3), ErrorKind::InvalidSignature);
        let mut tampered = request.clone();
        tampered.notify_key_gen = 4;
        assert_eq!(invalid(&tampered, &KEY, 4), ErrorKind::InvalidSignature);
        let mut tampered = request.clone();
        tampered.timestamp += 1;
        assert_eq!(invalid(&tampered, &KEY, 3), ErrorKind::InvalidSignature);
        let mut tampered = request.clone();
        tampered.audience = "relay-b.example".into();
        assert_eq!(invalid(&tampered, &KEY, 3), ErrorKind::InvalidSignature);
        let mut tampered = request.clone();
        tampered.nonce = Bytes::copy_from_slice(&[0; SUBSCRIBE_NONCE_LENGTH]);
        assert_eq!(invalid(&tampered, &KEY, 3), ErrorKind::InvalidSignature);
        let mut tampered = request.clone();
        let mut mac = tampered.mac.to_vec();
        mac[63] ^= 1;
        tampered.mac = mac.into();
        assert_eq!(invalid(&tampered, &KEY, 3), ErrorKind::InvalidSignature);
        // A correctly signed request for another relay is still refused here.
        let elsewhere = SubscribeRequest::sign(
            &KEY,
            3,
            &account,
            &NormalizedAudience::parse("relay-b.example").unwrap(),
            NOW,
        )
        .unwrap();
        assert_eq!(invalid(&elsewhere, &KEY, 3), ErrorKind::InvalidSignature);

        for (field, len) in [("nonce", 15), ("mac", 63), ("account", 31)] {
            let mut short = request.clone();
            match field {
                "nonce" => short.nonce = Bytes::from(vec![0; len]),
                "mac" => short.mac = Bytes::from(vec![0; len]),
                _ => short.account_id = Bytes::from(vec![0; len]),
            }
            assert_eq!(invalid(&short, &KEY, 3), ErrorKind::Malformed, "{field}");
        }
        assert_eq!(
            request
                .verify(&KEY, 3, &audience(), NOW + MAX_CLOCK_SKEW + 1)
                .unwrap_err()
                .kind(),
            ErrorKind::StaleTimestamp
        );
        assert_eq!(
            SubscribeRequest::sign(&KEY, 0, &account, &audience(), NOW)
                .unwrap_err()
                .kind(),
            ErrorKind::Malformed
        );
    }

    #[test]
    fn header_values_roundtrip_within_the_edge_caps() {
        let account = AccountId::from_bytes([0x33; 32]);
        let request = SubscribeRequest::sign(&KEY, 1, &account, &audience(), NOW).unwrap();
        let header = request.to_header_value();
        let zeroizing_header = request.to_header_value_zeroizing();
        assert_eq!(*zeroizing_header, header);
        assert!(header.starts_with(SUBSCRIBE_PROTOCOL_PREFIX));
        assert!(header.len() <= 260, "{}", header.len());
        assert!(
            header
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
        );
        assert_eq!(
            SubscribeRequest::from_header_value(&header).unwrap(),
            request
        );
        assert_eq!(
            SubscribeRequest::from_header_value("notify.v2.AAAA")
                .unwrap_err()
                .kind(),
            ErrorKind::Malformed
        );
        let oversized = format!(
            "{SUBSCRIBE_PROTOCOL_PREFIX}{}",
            "A".repeat(NOTIFICATIONS_MAX_HEADER_BYTES)
        );
        assert_eq!(
            SubscribeRequest::from_header_value(&oversized)
                .unwrap_err()
                .kind(),
            ErrorKind::LimitExceeded
        );
        let big = SubscribeRequest {
            audience: "a".repeat(NOTIFICATIONS_MAX_DECODED_BYTES),
            ..request
        };
        let encoded = format!(
            "{SUBSCRIBE_PROTOCOL_PREFIX}{}",
            b64::encode_url(&big.encode_to_vec())
        );
        assert!(encoded.len() <= NOTIFICATIONS_MAX_HEADER_BYTES);
        assert_eq!(
            SubscribeRequest::from_header_value(&encoded)
                .unwrap_err()
                .kind(),
            ErrorKind::LimitExceeded
        );
    }

    #[test]
    fn notifications_carry_no_metadata() {
        for note in [
            Notification::message(),
            Notification::initial_message(),
            Notification::notify_key_rotated(9),
        ] {
            assert_eq!(
                Notification::decode(note.encode_to_vec().as_slice()).unwrap(),
                note
            );
        }
        assert_eq!(
            Notification::notify_key_rotated(9).event,
            Some(Event::NotifyKeyRotated(9))
        );
    }
}
