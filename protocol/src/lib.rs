#![doc = include_str!("../README.md")]
#![deny(
    missing_docs,
    rustdoc::broken_intra_doc_links,
    elided_lifetimes_in_paths
)]

pub mod attachment;
pub mod auth;
#[cfg(feature = "connect")]
pub mod connect;
pub mod content;
pub mod error;
pub mod handshake_v3;
pub mod limits;
pub mod mailbox_v3;
pub mod notify_v3;

mod b64;

pub use error::{Error, ErrorKind, Result};
pub use pq_identity::{self, AccountId};
pub use zeroize::Zeroizing;

/// Prost's generated `mailbox.v3` code references `super::super::handshake::v3::InitialBodyV3`.
mod owner {
    pub(crate) mod v3 {
        pub use storage::owner::OwnerBase;
    }
}
mod handshake {
    pub(crate) mod v3 {
        pub use crate::handshake_v3::proto::*;
    }
}

/// The wire protocol version of every v3 service, schema and signed record.
pub const PROTOCOL_VERSION: u32 = 3;

/// How far, in milliseconds, the timestamp of a signed request or subscription may be from the
/// server's clock, as a signature would otherwise stay good forever or lock out an account.
/// Clients sign them with the server's time, as its responses tell it, since a device's clock
/// may be off.
pub const MAX_CLOCK_SKEW: u64 = pq_identity::MAX_CLOCK_SKEW_MS;

/// JavaScript's largest exact integer (`2^53 - 1`); timestamps, sequences, and IDs above this
/// are rejected rather than clamped.
pub const MAX_SAFE_INTEGER: u64 = (1 << 53) - 1;

/// Maximum length in bytes of a canonical relay audience string (`host[:port]`).
pub const MAX_AUDIENCE_LENGTH: usize = pq_identity::manifest::MAX_AUDIENCE_LENGTH;

const _: () = assert!(MAX_SAFE_INTEGER == pq_identity::MAX_SAFE_INTEGER);

/// A canonical relay host and optional port, normalized with the original URL's scheme.
/// Keep this value when signing or verifying multiple requests for the same relay. For
/// example, `http://relay.example:443` retains its port after the scheme is removed.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[cfg_attr(
    any(feature = "serde", feature = "connect"),
    derive(serde::Serialize, serde::Deserialize),
    serde(try_from = "String", into = "String")
)]
pub struct NormalizedAudience(String);

impl NormalizedAudience {
    /// Parse a configured host or HTTP(S) / WS(S) URL using [`normalize_audience`].
    pub fn parse(raw: &str) -> Result<Self> {
        normalize_audience(raw).map(Self)
    }

    /// Decode an already canonical `host[:port]`. An explicit port is part of the identity.
    pub fn from_authority(raw: &str) -> Result<Self> {
        if raw.is_empty() || raw.contains(['/', '?', '#', '@']) || raw.trim() != raw {
            return Err(ErrorKind::Malformed.into());
        }
        let normalized = canonical_authority(raw, Some(0), true)?;
        if normalized != raw {
            return Err(ErrorKind::Malformed.into());
        }
        Ok(Self(normalized))
    }

    /// Borrow the canonical audience used in signed requests.
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Take ownership of the canonical audience string.
    pub fn into_string(self) -> String {
        self.0
    }
}

impl AsRef<str> for NormalizedAudience {
    fn as_ref(&self) -> &str {
        self.as_str()
    }
}

impl std::fmt::Display for NormalizedAudience {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

impl std::str::FromStr for NormalizedAudience {
    type Err = Error;

    fn from_str(raw: &str) -> Result<Self> {
        Self::parse(raw)
    }
}

impl TryFrom<&str> for NormalizedAudience {
    type Error = Error;

    fn try_from(raw: &str) -> Result<Self> {
        Self::parse(raw)
    }
}

impl TryFrom<String> for NormalizedAudience {
    type Error = Error;

    fn try_from(raw: String) -> Result<Self> {
        Self::from_authority(&raw)
    }
}

impl From<NormalizedAudience> for String {
    fn from(audience: NormalizedAudience) -> Self {
        audience.into_string()
    }
}

/// Canonical relay audience (`host[:port]`) for a configured host or HTTP(S) / WS(S) URL.
/// Hosts use URL-standard IDNA and IP address serialization. Paths, queries, fragments and
/// default ports are omitted. With no scheme, both 80 and 443 are considered default ports.
/// Invalid authorities, userinfo, internal whitespace and control characters are malformed.
pub fn normalize_audience(raw: &str) -> Result<String> {
    let trimmed = raw.trim();
    if raw.bytes().any(|b| b.is_ascii_control()) || trimmed.chars().any(char::is_whitespace) {
        return Err(ErrorKind::Malformed.into());
    }
    let (rest, default_port) = match trimmed
        .split_once("://")
        .filter(|(scheme, _)| !scheme.contains(['/', '?', '#']))
    {
        Some((scheme, rest))
            if scheme.eq_ignore_ascii_case("https") || scheme.eq_ignore_ascii_case("wss") =>
        {
            (rest, Some(443))
        }
        Some((scheme, rest))
            if scheme.eq_ignore_ascii_case("http") || scheme.eq_ignore_ascii_case("ws") =>
        {
            (rest, Some(80))
        }
        Some(_) => return Err(ErrorKind::Malformed.into()),
        None => (trimmed, None),
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
    canonical_authority(authority, default_port, false)
}
fn canonical_authority(
    authority: &str,
    default_port: Option<u16>,
    preserve_port: bool,
) -> Result<String> {
    // A bracketed IPv6 host ends in ']' unless a port follows it.
    let (host, port) = match authority.rsplit_once(':') {
        Some((host, port)) if !authority.ends_with(']') => (host, port),
        _ => (authority, ""),
    };
    let host = url::Host::parse(host).map_err(|_| ErrorKind::Malformed)?;
    let normalized = if port.is_empty() {
        host.to_string()
    } else {
        if !port.bytes().all(|b| b.is_ascii_digit()) {
            return Err(ErrorKind::Malformed.into());
        }
        let port: u16 = port.parse().map_err(|_| ErrorKind::Malformed)?;
        if !preserve_port
            && (Some(port) == default_port || (default_port.is_none() && matches!(port, 80 | 443)))
        {
            host.to_string()
        } else {
            format!("{host}:{port}")
        }
    };
    if normalized.len() > MAX_AUDIENCE_LENGTH {
        return Err(ErrorKind::Malformed.into());
    }
    Ok(normalized)
}

/// Read a fixed-size bytes field, such as a 32-byte account ID.
///
/// Fails with [`ErrorKind::Malformed`] if it has another length.
pub fn fixed<const N: usize>(bytes: &[u8]) -> Result<[u8; N]> {
    bytes.try_into().map_err(|_| ErrorKind::Malformed.into())
}

/// Read a 32-byte [`AccountId`] field, failing with [`ErrorKind::Malformed`] on another length.
pub fn account_id(bytes: &[u8]) -> Result<AccountId> {
    fixed(bytes).map(AccountId::from_bytes)
}

/// Owned byte buffer whose entire backing allocation is zeroized when the final [`bytes::Bytes`]
/// handle sharing it drops (`R40-P2-11`).
struct ZeroizingBuffer(Vec<u8>);

impl AsRef<[u8]> for ZeroizingBuffer {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

impl Drop for ZeroizingBuffer {
    fn drop(&mut self) {
        zeroize::Zeroize::zeroize(&mut self.0);
    }
}

/// Wrap an owned `Vec<u8>` in a zero-copy [`bytes::Bytes`] whose entire backing buffer is
/// automatically zeroized when the final handle or decoded slice drops.
pub fn zeroizing_bytes(buf: Vec<u8>) -> bytes::Bytes {
    bytes::Bytes::from_owner(ZeroizingBuffer(buf))
}

/// Zeroizes the backing buffer of `bytes` in place when uniquely owned (including prost-decoded
/// and [`bytes::Bytes::copy_from_slice`] allocations). Static or still-shared handles are detached
/// without panicking.
pub(crate) fn zeroize_bytes(bytes: &mut bytes::Bytes) {
    let owned = core::mem::take(bytes);
    if let Ok(mut buf) = owned.try_into_mut() {
        zeroize::Zeroize::zeroize(buf.as_mut());
    }
}

/// `N` cryptographically random bytes, failing with [`ErrorKind::Server`] if the OS RNG fails.
pub(crate) fn try_random<const N: usize>() -> Result<[u8; N]> {
    let mut bytes = [0; N];
    getrandom::fill(&mut bytes).map_err(|_| ErrorKind::Server)?;
    Ok(bytes)
}

/// Verifies that an incoming `actual` audience string is non-empty, within
/// [`MAX_AUDIENCE_LENGTH`], and matches the canonicalized `expected_audience`.
pub(crate) fn verify_audience(actual: &str, expected_audience: &str) -> Result<()> {
    let expected = NormalizedAudience::from_authority(expected_audience)?;
    if actual.is_empty() || actual.len() > MAX_AUDIENCE_LENGTH {
        return Err(ErrorKind::Malformed.into());
    }
    if actual != expected.as_str() {
        return Err(ErrorKind::InvalidSignature.into());
    }
    Ok(())
}

/// Small checked cursor for building canonical big-endian signing transcripts across
/// `handshake_v3`, `mailbox_v3`, and `notify_v3`. Its buffer is zeroized on drop, as some
/// transcripts (the `PublishV3` one) bind secret material.
pub(crate) struct SigningBuf(Zeroizing<Vec<u8>>);

impl SigningBuf {
    pub(crate) fn with_capacity(capacity: usize) -> Self {
        Self(Zeroizing::new(Vec::with_capacity(capacity)))
    }

    pub(crate) fn with_domain(domain: &[u8], extra_capacity: usize) -> Self {
        let mut buf = Self::with_capacity(domain.len().saturating_add(extra_capacity));
        buf.push_bytes(domain);
        buf
    }

    pub(crate) fn push_u8(&mut self, value: u8) {
        self.0.push(value);
    }

    pub(crate) fn push_u32_be(&mut self, value: u32) {
        self.0.extend_from_slice(&value.to_be_bytes());
    }

    pub(crate) fn push_u64_be(&mut self, value: u64) {
        self.0.extend_from_slice(&value.to_be_bytes());
    }

    pub(crate) fn push_bytes(&mut self, bytes: &[u8]) {
        self.0.extend_from_slice(bytes);
    }

    pub(crate) fn push_len_bytes_be(&mut self, bytes: &[u8]) -> Result<()> {
        let len = u32::try_from(bytes.len()).map_err(|_| ErrorKind::Malformed)?;
        self.0.extend_from_slice(&len.to_be_bytes());
        self.0.extend_from_slice(bytes);
        Ok(())
    }

    pub(crate) fn push_audience_be(&mut self, audience: &str) -> Result<()> {
        if audience.is_empty() || audience.len() > MAX_AUDIENCE_LENGTH {
            return Err(ErrorKind::Malformed.into());
        }
        self.push_len_bytes_be(audience.as_bytes())
    }

    pub(crate) fn push_count_be(&mut self, count: usize) -> Result<()> {
        let count = u32::try_from(count).map_err(|_| ErrorKind::Malformed)?;
        self.0.extend_from_slice(&count.to_be_bytes());
        Ok(())
    }

    pub(crate) fn as_slice(&self) -> &[u8] {
        &self.0
    }

    pub(crate) fn into_vec(self) -> Zeroizing<Vec<u8>> {
        self.0
    }
}

/// Validates that `value` does not exceed [`MAX_SAFE_INTEGER`].
pub(crate) fn check_safe_integer(value: u64) -> Result<()> {
    if value > MAX_SAFE_INTEGER {
        return Err(ErrorKind::Malformed.into());
    }
    Ok(())
}

/// Validates that `value` is in `1..=MAX_SAFE_INTEGER`.
pub(crate) fn check_positive_safe_integer(value: u64) -> Result<()> {
    if value == 0 || value > MAX_SAFE_INTEGER {
        return Err(ErrorKind::Malformed.into());
    }
    Ok(())
}

/// Validates that a signed request's `timestamp` is a safe integer within [`MAX_CLOCK_SKEW`] of
/// `now` (milliseconds since the Unix epoch).
pub(crate) fn check_recent(timestamp: u64, now: u64) -> Result<()> {
    check_positive_safe_integer(timestamp)?;
    if timestamp.abs_diff(now) > MAX_CLOCK_SKEW {
        return Err(ErrorKind::StaleTimestamp.into());
    }
    Ok(())
}

/// Current wall-clock time in milliseconds since the Unix epoch.
#[cfg(feature = "server")]
pub(crate) fn now_millis() -> u64 {
    web_time::SystemTime::now()
        .duration_since(web_time::UNIX_EPOCH)
        .map_or(0, |elapsed| {
            u64::try_from(elapsed.as_millis()).unwrap_or(MAX_SAFE_INTEGER)
        })
}

/// A server's clock: milliseconds since the Unix epoch. The default reads the system clock;
/// tests and Durable Objects may substitute their own.
#[cfg(feature = "server")]
#[derive(Clone)]
pub struct Clock(std::sync::Arc<dyn Fn() -> u64 + Send + Sync>);

#[cfg(feature = "server")]
impl Clock {
    /// A clock reading `now`.
    pub fn new(now: impl Fn() -> u64 + Send + Sync + 'static) -> Self {
        Self(std::sync::Arc::new(now))
    }

    /// The system clock.
    pub fn system() -> Self {
        Self::new(now_millis)
    }

    /// The current time in milliseconds since the Unix epoch.
    pub fn now(&self) -> u64 {
        (self.0)()
    }
}

#[cfg(feature = "server")]
impl Default for Clock {
    fn default() -> Self {
        Self::system()
    }
}

#[cfg(feature = "server")]
impl std::fmt::Debug for Clock {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Clock").finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canonical_audiences_match_url_hosts_and_ports() {
        for (input, expected) in [
            ("https://München.example:443/api", "xn--mnchen-3ya.example"),
            ("http://BÜCHER.example:80", "xn--bcher-kva.example"),
            ("wss://example。com:08080", "example.com:8080"),
            ("http://[::ffff:192.0.2.1]:", "[::ffff:c000:201]"),
            ("http://127.1:80", "127.0.0.1"),
            ("http://relay.example:443", "relay.example:443"),
            ("https://relay.example:80", "relay.example:80"),
        ] {
            let url = url::Url::parse(input).unwrap();
            assert_eq!(
                &url[url::Position::BeforeHost..url::Position::AfterPort],
                expected
            );
            assert_eq!(normalize_audience(input).unwrap(), expected);
            assert_eq!(NormalizedAudience::parse(input).unwrap().as_str(), expected);
        }
        for (input, expected) in [
            ("chat.example.com", "chat.example.com"),
            ("  Chat.Example.COM  ", "chat.example.com"),
            ("chat.example.com:8787", "chat.example.com:8787"),
            ("chat.example.com:08787", "chat.example.com:8787"),
            ("chat.example.com:443", "chat.example.com"),
            ("chat.example.com:80", "chat.example.com"),
            ("chat.example.com:0443", "chat.example.com"),
            ("chat.example.com:0080", "chat.example.com"),
            ("chat.example.com:", "chat.example.com"),
            ("chat.example.com/some/path?q=1#frag", "chat.example.com"),
            ("https://chat.example.com", "chat.example.com"),
            ("HTTPS://CHAT.EXAMPLE.COM:443/", "chat.example.com"),
            ("HTTPS://Chat.Example.com:0443/api", "chat.example.com"),
            ("HTTP://localhost:80/", "localhost"),
            ("HTTP://localhost:0080/path", "localhost"),
            ("http://localhost:8787/", "localhost:8787"),
            (
                "WSS://Chat.Example.com:443/notifications",
                "chat.example.com",
            ),
            ("WS://localhost:80/notifications", "localhost"),
            ("http://[0:0::1]:8787", "[::1]:8787"),
            ("https://[0:0::1]:0443/", "[::1]"),
            ("[0:0::1]:443", "[::1]"),
            ("[0:0::1]:80", "[::1]"),
            ("[2001:0DB8:0000::1]:08443", "[2001:db8::1]:8443"),
            ("[::1]:", "[::1]"),
            ("münchen.example:8443", "xn--mnchen-3ya.example:8443"),
            ("example.com/path?to=https://example.org", "example.com"),
        ] {
            assert_eq!(
                normalize_audience(input).unwrap(),
                expected,
                "input: {input:?}"
            );
        }
        let oversized = format!("{}.example", "a".repeat(MAX_AUDIENCE_LENGTH));
        for bad in [
            "",
            "   ",
            "xn--.example",
            "https://example.com/a\0b",
            "example.com\u{7f}",
            "ex%00ample.com",
            "https://user@example.com",
            "https://user:pass@chat.example.com",
            "user@chat.example.com",
            "ftp://example.com",
            "chat.example.com:99999",
            "chat.example.com:-1",
            "chat.example.com:+443",
            "chat.example.com:abc",
            ":8787",
            "http://",
            "[::1",
            "example.com]",
            "[::1]x",
            "::1",
            "chat example.com",
            oversized.as_str(),
        ] {
            assert_eq!(
                normalize_audience(bad).unwrap_err().kind(),
                ErrorKind::Malformed,
                "expected error for {bad:?}"
            );
        }
    }

    #[test]
    fn recent_timestamps_and_safe_integers() {
        assert!(check_recent(1_000, 1_000 + MAX_CLOCK_SKEW).is_ok());
        assert_eq!(
            check_recent(1_000, 1_001 + MAX_CLOCK_SKEW)
                .unwrap_err()
                .kind(),
            ErrorKind::StaleTimestamp
        );
        assert_eq!(check_recent(0, 0).unwrap_err().kind(), ErrorKind::Malformed);
        assert_eq!(
            check_recent(MAX_SAFE_INTEGER + 1, MAX_SAFE_INTEGER)
                .unwrap_err()
                .kind(),
            ErrorKind::Malformed
        );
        assert!(check_safe_integer(MAX_SAFE_INTEGER).is_ok());
        assert!(check_positive_safe_integer(0).is_err());
        assert_eq!(account_id(&[7; 32]).unwrap().as_bytes(), &[7; 32]);
        assert_eq!(
            account_id(&[7; 31]).unwrap_err().kind(),
            ErrorKind::Malformed
        );
    }
}
