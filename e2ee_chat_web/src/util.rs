//! Small helpers: keys as text, time, sizes, errors and waiting.

use std::{
    cell::{Cell, RefCell},
    fmt,
    ops::Deref,
    rc::Rc,
};

use base64::prelude::*;
use futures_channel::oneshot;
use js_sys::Intl::{DateTimeFormatOptions, DayFormat, MonthFormat, YearFormat};
use pq_identity::{AccountId, RootPublicKey};
use unicode_general_category::{GeneralCategory, get_general_category};
use url::{Host, Url};
use wasm_bindgen::JsCast;

/// The most characters in this client's name. It goes in the greeting, the first message of each
/// chat it starts, which admits up to 8,192 application bytes (`x3dh::MAX_USER_PAYLOAD_LEN`);
/// at 4 bytes a character at most, this leaves the greeting far below that.
pub const NAME_MAX: usize = 64;

/// Normalize a suggested contact or peer name for sharing/display: strip Unicode format (`Cf`,
/// including all bidirectional overrides/isolates, ZWJ/ZWNJ, BOM, and tag characters) and control
/// (`Cc`) characters, collapse whitespace runs into single spaces, trim, and cap at [`NAME_MAX`]
/// characters.
pub fn sanitize_shared_name(name: &str) -> String {
    collapse_inline_text(name, NAME_MAX, false, false)
}

/// Normalize untrusted message text into a safe, single-line sidebar preview capped at `max_chars`
/// Unicode scalar values (appending `…` when truncated). Strips Unicode control (`Cc`) and format
/// (`Cf`, including BiDi overrides/isolates, BOM, and tag characters) while preserving ZWJ (`U+200D`)
/// so multi-codepoint emoji render intact, and collapses whitespace runs into single ASCII spaces.
pub fn sanitize_preview_text(text: &str, max_chars: usize) -> String {
    collapse_inline_text(text, max_chars, true, true)
}

fn collapse_inline_text(
    input: &str,
    max_chars: usize,
    preserve_zwj: bool,
    ellipsis: bool,
) -> String {
    if max_chars == 0 {
        return String::new();
    }
    let mut out = String::with_capacity(input.len().min(max_chars.saturating_mul(4)));
    let mut count = 0usize;
    let mut pending_space = false;
    let mut truncated = false;
    for ch in input.chars() {
        let cat = get_general_category(ch);
        if cat == GeneralCategory::Format && !(preserve_zwj && ch == '\u{200D}') {
            continue;
        }
        if ch.is_whitespace() {
            if count > 0 {
                pending_space = true;
            }
            continue;
        }
        if cat == GeneralCategory::Control {
            continue;
        }
        if pending_space {
            if count + 2 > max_chars {
                truncated = true;
                break;
            }
            out.push(' ');
            count += 1;
            pending_space = false;
        }
        if count >= max_chars {
            truncated = true;
            break;
        }
        out.push(ch);
        count += 1;
    }
    if ellipsis && truncated {
        if count >= max_chars {
            out.pop();
        }
        while out.ends_with(' ') {
            out.pop();
        }
        out.push('…');
    }
    out
}

/// Sanitize an untrusted peer-supplied filename for UI display and `<a download>`: strips Unicode
/// format/BiDi (`Cf`) and control (`Cc`) characters, replaces path separators and filesystem-unsafe
/// characters, strips leading/trailing dots and whitespace, guards Windows reserved device names,
/// and caps length (falling back to `"file"` if empty).
pub fn sanitize_filename(name: &str) -> String {
    const MAX_FILENAME_CHARS: usize = 200;
    let mut cleaned = String::with_capacity(name.len().min(MAX_FILENAME_CHARS * 4));
    let mut prev_space = false;
    for ch in name.chars() {
        let cat = get_general_category(ch);
        if matches!(cat, GeneralCategory::Control | GeneralCategory::Format) {
            continue;
        }
        let mapped = match ch {
            '/' | '\\' | ':' | '*' | '?' | '"' | '<' | '>' | '|' => '_',
            c if c.is_whitespace() => ' ',
            c => c,
        };
        if mapped == ' ' {
            if !prev_space && !cleaned.is_empty() {
                cleaned.push(' ');
                prev_space = true;
            }
        } else {
            cleaned.push(mapped);
            prev_space = false;
        }
    }
    let trimmed = cleaned.trim_matches(|c: char| c == ' ' || c == '.');
    if trimmed.is_empty() {
        return "file".to_string();
    }
    let mut safe = if is_windows_reserved_filename(trimmed) {
        format!("_{trimmed}")
    } else {
        trimmed.to_string()
    };
    if safe.chars().count() > MAX_FILENAME_CHARS {
        let ext = safe
            .rsplit_once('.')
            .map(|(_, e)| e)
            .filter(|e| !e.is_empty() && e.chars().count() <= 32)
            .map(|e| format!(".{e}"));
        if let Some(ext) = ext {
            let ext_chars = ext.chars().count();
            let keep = MAX_FILENAME_CHARS.saturating_sub(ext_chars);
            let stem: String = safe.chars().take(keep).collect();
            let stem = stem.trim_end_matches([' ', '.']);
            safe = if stem.is_empty() {
                format!("file{ext}")
            } else {
                format!("{stem}{ext}")
            };
        } else {
            safe = safe.chars().take(MAX_FILENAME_CHARS).collect();
            safe = safe.trim_end_matches([' ', '.']).to_string();
        }
    }
    if safe.is_empty() {
        "file".to_string()
    } else {
        safe
    }
}

fn is_windows_reserved_filename(name: &str) -> bool {
    let stem = name.split('.').next().unwrap_or(name).trim_end();
    matches!(
        stem.to_ascii_uppercase().as_str(),
        "CON"
            | "PRN"
            | "AUX"
            | "NUL"
            | "COM1"
            | "COM2"
            | "COM3"
            | "COM4"
            | "COM5"
            | "COM6"
            | "COM7"
            | "COM8"
            | "COM9"
            | "LPT1"
            | "LPT2"
            | "LPT3"
            | "LPT4"
            | "LPT5"
            | "LPT6"
            | "LPT7"
            | "LPT8"
            | "LPT9"
    )
}

/// Validate and canonicalize a relay server URL: must be `https://` (or `http://` on localhost /
/// loopback for local development), with no credentials, query, fragment, or non-root path.
/// Returns the canonical origin (e.g. `https://chat.example.com`), stripping default ports.
pub fn validate_relay_url(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("server address is empty".to_string());
    }
    let parsed = Url::parse(trimmed)
        .map_err(|_| "server address must be a valid https:// URL".to_string())?;
    let is_local_http = parsed.scheme() == "http"
        && matches!(
            parsed.host(),
            Some(Host::Domain(h)) if h.eq_ignore_ascii_case("localhost")
        )
        || (parsed.scheme() == "http"
            && matches!(
                parsed.host(),
                Some(Host::Ipv4(ip)) if ip.is_loopback()
            ))
        || (parsed.scheme() == "http"
            && matches!(
                parsed.host(),
                Some(Host::Ipv6(ip)) if ip.is_loopback()
            ));
    if parsed.scheme() != "https" && !is_local_http {
        return Err("server address must use https:// (or http://localhost)".to_string());
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err("server address must not include credentials".to_string());
    }
    if parsed.query().is_some() || parsed.fragment().is_some() {
        return Err("server address must not include a query or fragment".to_string());
    }
    if !matches!(parsed.path(), "" | "/") {
        return Err("server address must be an origin without a path".to_string());
    }
    let origin = parsed.origin().ascii_serialization();
    if origin == "null" {
        return Err("server address must have a valid host".to_string());
    }
    Ok(origin)
}

/// A validated, canonical relay origin (`https://...` or loopback `http://localhost:...`, with no
/// credentials, path, query, or fragment). Shared by both HTTP Connect and WebSocket notification
/// transports so restored vaults cannot construct malformed endpoints from legacy noncanonical URLs.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct RelayOrigin(String);

impl RelayOrigin {
    /// Validate and canonicalize `raw` via [`validate_relay_url`].
    pub fn parse(raw: &str) -> Result<Self, String> {
        validate_relay_url(raw).map(Self)
    }

    /// Borrow the canonical HTTP(S) origin without a trailing slash.
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Convert this validated HTTP(S) origin to its canonical WebSocket origin (`ws://` or `wss://`).
    pub fn ws_origin(&self) -> String {
        if let Some(rest) = self.0.strip_prefix("https://") {
            format!("wss://{rest}")
        } else if let Some(rest) = self.0.strip_prefix("http://") {
            format!("ws://{rest}")
        } else {
            self.0.clone()
        }
    }
}

impl Deref for RelayOrigin {
    type Target = str;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl AsRef<str> for RelayOrigin {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for RelayOrigin {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// A 64-byte root public key in unpadded URL-safe base64 (exact 86 chars), matching `#chat=...`.
pub fn root_pk_to_text(key: &RootPublicKey) -> String {
    BASE64_URL_SAFE_NO_PAD.encode(key.as_bytes())
}

/// Parse a 64-byte root public key from standard padded (88-char) or unpadded URL-safe (86-char)
/// base64 using a fixed-size stack decode buffer after bounding the input length.
/// Legacy hex-key parsing is deliberately NOT supported in Pure-PQC v3.
pub fn root_pk_from_text(text: &str) -> Option<RootPublicKey> {
    let text = text.trim();
    let mut buf = [0u8; pq_identity::ROOT_PUBLIC_KEY_LENGTH];
    let decoded_len = match text.len() {
        86 => BASE64_URL_SAFE_NO_PAD
            .decode_slice(text.as_bytes(), &mut buf)
            .ok()?,
        88 => BASE64_STANDARD
            .decode_slice(text.as_bytes(), &mut buf)
            .ok()?,
        _ => return None,
    };
    if decoded_len != buf.len() {
        return None;
    }
    Some(RootPublicKey::from_bytes(buf))
}

/// Decode the literal, canonical fragment value before any URL unescaping.
pub fn root_pk_from_invite(value: &str) -> Option<RootPublicKey> {
    if value.len() != 86 {
        return None;
    }
    let key = RootPublicKey::from_slice(&BASE64_URL_SAFE_NO_PAD.decode(value).ok()?).ok()?;
    (root_pk_to_url(&key) == value).then_some(key)
}

/// A 64-byte root public key in unpadded URL-safe base64 (exact 86 chars), for invitation links.
pub fn root_pk_to_url(key: &RootPublicKey) -> String {
    BASE64_URL_SAFE_NO_PAD.encode(key.as_bytes())
}

pub fn hex(bytes: &[u8]) -> String {
    const_hex::encode(bytes)
}

#[cfg_attr(not(test), allow(dead_code))]
pub fn from_hex(text: &str) -> Option<Vec<u8>> {
    if text.starts_with("0x") || text.starts_with("0X") {
        return None;
    }
    const_hex::decode(text).ok()
}

/// Percent-decode a URI component or fragment, pure Rust for native tests.
#[cfg_attr(not(test), allow(dead_code))]
pub fn percent_decode(input: &str) -> Option<String> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            let pair = bytes.get(i + 1..i + 3)?;
            let [byte] = const_hex::decode_to_array::<_, 1>(pair).ok()?;
            out.push(byte);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).ok()
}

/// The first 4 bytes of an [`AccountId`], to tell accounts apart at a glance; not enough to verify
/// an identity (compare the 60-digit safety number or full 64-byte root key).
pub fn short(account_id: &AccountId) -> String {
    let hex = hex(&account_id.as_bytes()[..4]);
    format!("{} {}", &hex[..4], &hex[4..])
}

/// Full 64-character lowercase hex encoding of an [`AccountId`] routing handle.
pub fn account_id_hex(account_id: &AccountId) -> String {
    hex(account_id.as_bytes())
}

/// Milliseconds since the Unix epoch.
#[cfg(target_arch = "wasm32")]
pub fn now() -> u64 {
    js_sys::Date::now() as u64
}

#[cfg(not(target_arch = "wasm32"))]
pub fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_millis() as u64)
}

/// Saturating conversion from non-negative floating-point milliseconds to `u64`.
#[allow(dead_code)] // Used by `monotonic_now_ms` on wasm32 and unit tests on native.
fn saturating_f64_to_u64(value: f64) -> u64 {
    if !value.is_finite() || value <= 0.0 {
        0
    } else if value >= u64::MAX as f64 {
        u64::MAX
    } else {
        value as u64
    }
}

/// Single-timeline monotonic clock state that keeps `performance.now()` and `Date.now()` fallback
/// on the same elapsed-ms origin so a transient fallback never injects Unix-epoch timestamps into
/// the high-water mark, and rebases recovered `performance.now()` readings so time never freezes
/// after a forward wall-clock jump during fallback.
#[cfg_attr(not(any(target_arch = "wasm32", test)), allow(dead_code))]
#[derive(Debug, Default)]
struct MonotonicClockState {
    high_water_ms: u64,
    /// Additive rebase offset applied to `performance.now()` after recovering from a fallback
    /// interval whose high-water mark advanced past raw `performance.now()`.
    perf_rebase_add: u64,
    /// `(anchor_date_ms, anchor_mono_ms)` captured when entering `Date.now()` fallback.
    fallback_anchor: Option<(u64, u64)>,
}

#[cfg_attr(not(any(target_arch = "wasm32", test)), allow(dead_code))]
impl MonotonicClockState {
    fn sample(&mut self, perf_ms: Option<f64>, date_ms: f64) -> u64 {
        let valid_perf = perf_ms.filter(|ms| ms.is_finite() && *ms >= 0.0);
        let raw = match valid_perf {
            Some(ms) => {
                let raw_perf = saturating_f64_to_u64(ms);
                if self.fallback_anchor.take().is_some()
                    && raw_perf.saturating_add(self.perf_rebase_add) < self.high_water_ms
                {
                    self.perf_rebase_add = self.high_water_ms.saturating_sub(raw_perf);
                }
                raw_perf.saturating_add(self.perf_rebase_add)
            }
            None => {
                if !date_ms.is_finite() || date_ms <= 0.0 {
                    return self.high_water_ms;
                }
                let date_raw = saturating_f64_to_u64(date_ms);
                let (anchor_date, anchor_mono) = *self
                    .fallback_anchor
                    .get_or_insert((date_raw, self.high_water_ms));
                anchor_mono.saturating_add(date_raw.saturating_sub(anchor_date))
            }
        };
        let next = raw.max(self.high_water_ms);
        self.high_water_ms = next;
        next
    }
}

/// Monotonic milliseconds for elapsed-time checks (grace windows, timeouts), immune to wall-clock
/// rollbacks. Uses `performance.now()` on `wasm32` (rebasing any transient `Date.now()` fallback
/// onto the same elapsed timeline) and `std::time::Instant` on native targets.
#[cfg(target_arch = "wasm32")]
pub fn monotonic_now_ms() -> u64 {
    thread_local! {
        static CLOCK: RefCell<MonotonicClockState> = RefCell::new(MonotonicClockState::default());
    }

    let perf_ms = web_sys::window()
        .and_then(|w| w.performance())
        .map(|p| p.now());

    CLOCK.with_borrow_mut(|state| state.sample(perf_ms, js_sys::Date::now()))
}

/// Apply bounded symmetric jitter (`±20%`, clamped to `min_ms..=max_ms`) to a retry/reconnect
/// backoff delay using CSPRNG bytes so retrying clients do not synchronize into thundering herds.
pub fn jittered_delay_ms(base_ms: u64, min_ms: u64, max_ms: u64) -> u64 {
    let clamped = base_ms.clamp(min_ms, max_ms);
    let spread = clamped / 5;
    if spread == 0 {
        return clamped;
    }
    let mut rand_bytes = [0u8; 4];
    let sample = if getrandom::fill(&mut rand_bytes).is_ok() {
        u32::from_le_bytes(rand_bytes)
    } else {
        0x8000_0000
    };
    let span = spread.saturating_mul(2).saturating_add(1);
    let offset = u64::from(sample) % span;
    clamped
        .saturating_sub(spread)
        .saturating_add(offset)
        .clamp(min_ms, max_ms)
}

/// Single-threaded wakeable cancellation signal for immediately aborting in-flight async work
/// (such as active chunk upload XHRs and retry sleeps).
#[derive(Clone, Default)]
pub struct CancelSignal {
    cancelled: Rc<Cell<bool>>,
    waiters: Rc<RefCell<Vec<oneshot::Sender<()>>>>,
}

impl CancelSignal {
    /// Mark this signal cancelled and wake every pending waiter immediately. Idempotent.
    pub fn cancel(&self) {
        if !self.cancelled.replace(true) {
            for tx in self.waiters.borrow_mut().drain(..) {
                let _ = tx.send(());
            }
        }
    }

    /// Whether [`Self::cancel`] has already been called.
    pub fn is_cancelled(&self) -> bool {
        self.cancelled.get()
    }

    /// Return a future that resolves immediately once cancelled.
    pub async fn cancelled(&self) {
        if self.cancelled.get() {
            return;
        }
        let rx = {
            let (tx, rx) = oneshot::channel();
            let mut waiters = self.waiters.borrow_mut();
            waiters.retain(|sender| !sender.is_canceled());
            waiters.push(tx);
            rx
        };
        let _ = rx.await;
    }
}

/// Monotonic milliseconds for elapsed-time checks (grace windows, timeouts), immune to wall-clock
/// rollbacks.
#[cfg(not(target_arch = "wasm32"))]
pub fn monotonic_now_ms() -> u64 {
    use std::{sync::OnceLock, time::Instant};

    static ORIGIN: OnceLock<Instant> = OnceLock::new();
    let elapsed = ORIGIN.get_or_init(Instant::now).elapsed().as_millis();
    elapsed.min(u128::from(u64::MAX)) as u64
}

/// A time as `HH:MM`, with the date unless it is today.
pub fn clock(millis: u64) -> String {
    let date = js_sys::Date::new(&(millis as f64).into());
    let today = js_sys::Date::new_0();
    let time = format!("{:02}:{:02}", date.get_hours(), date.get_minutes());
    if date.to_date_string() == today.to_date_string() {
        time
    } else {
        format!("{:02}-{:02} {time}", date.get_month() + 1, date.get_date())
    }
}

/// The month of a time, as the reader's language writes it, e.g. "October 2026".
pub fn month(millis: u64) -> String {
    let options = DateTimeFormatOptions::new();
    options.set_month(MonthFormat::Long);
    options.set_year(YearFormat::Numeric);
    local_date(millis, &options)
}

/// The day of a time, as the reader's language writes it, e.g. "27 Oct".
pub fn day(millis: u64) -> String {
    let options = DateTimeFormatOptions::new();
    options.set_day(DayFormat::Numeric);
    options.set_month(MonthFormat::Short);
    local_date(millis, &options)
}

/// The full date of a time including year, e.g. "27 Oct 2026" (used for delegation cert expiry).
pub fn full_date(millis: u64) -> String {
    let options = DateTimeFormatOptions::new();
    options.set_day(DayFormat::Numeric);
    options.set_month(MonthFormat::Short);
    options.set_year(YearFormat::Numeric);
    local_date(millis, &options)
}

/// Format a date in the reader's language.
fn local_date(millis: u64, options: &DateTimeFormatOptions) -> String {
    let date = js_sys::Date::new(&(millis as f64).into());
    let language = web_sys::window()
        .and_then(|window| window.navigator().language())
        .unwrap_or_else(|| "en".to_string());
    date.to_locale_date_string(&language, options.as_ref())
        .into()
}

/// A size in bytes, for people.
pub fn size_u64(bytes: u64) -> String {
    match bytes {
        0..1_000 => format!("{bytes} B"),
        1_000..1_000_000 => format!("{:.0} KB", bytes as f64 / 1e3),
        1_000_000..1_000_000_000 => format!("{:.1} MB", bytes as f64 / 1e6),
        1_000_000_000..1_000_000_000_000 => format!("{:.1} GB", bytes as f64 / 1e9),
        _ => format!("{:.1} TB", bytes as f64 / 1e12),
    }
}

/// An error and its causes, e.g. "protocol error: malformed message: ...", as
/// an error's kind alone rarely says what to do.
///
/// Consecutive layers that repeat the previous message (e.g. `session::Error` wrapping
/// `protocol::Error` with the same `SignInRequired`, `LimitExceeded`, or `Server` kind) are
/// collapsed so prefixes are never duplicated.
pub fn describe(error: &dyn std::error::Error) -> String {
    let mut description = error.to_string();
    let mut last = description.clone();
    let mut source = error.source();
    while let Some(error) = source {
        let next = error.to_string();
        let trimmed = next.trim();
        if trimmed.is_empty()
            || trimmed == last
            || description == trimmed
            || description.ends_with(&format!(": {trimmed}"))
        {
            source = error.source();
            continue;
        }
        let piece = if !last.is_empty() {
            trimmed
                .strip_prefix(&last)
                .and_then(|rest| rest.strip_prefix(": "))
                .unwrap_or(trimmed)
        } else {
            trimmed
        };
        if !piece.is_empty() {
            if !description.is_empty() {
                description.push_str(": ");
            }
            description.push_str(piece);
            last = piece.to_string();
        }
        source = error.source();
    }
    description
}

/// Clamp a signed millisecond timeout to a non-negative `u32` so negative delays never wrap to
/// `u32::MAX` when passed to `gloo-timers`.
#[cfg(any(target_arch = "wasm32", test))]
pub(crate) fn clamp_timeout_ms(millis: i32) -> u32 {
    u32::try_from(millis.max(0)).unwrap_or(0)
}

/// RAII browser timer backed by `gloo_timers::callback::Timeout` on `wasm32` (no-op stub on
/// native targets so host tests compile cleanly without target-only dependencies).
pub(crate) struct Timeout {
    #[cfg(target_arch = "wasm32")]
    _inner: gloo_timers::callback::Timeout,
}

#[cfg(not(target_arch = "wasm32"))]
impl Drop for Timeout {
    fn drop(&mut self) {}
}

impl Timeout {
    pub(crate) fn new(millis: i32, callback: impl FnOnce() + 'static) -> Self {
        #[cfg(target_arch = "wasm32")]
        {
            Self {
                _inner: gloo_timers::callback::Timeout::new(clamp_timeout_ms(millis), callback),
            }
        }
        #[cfg(not(target_arch = "wasm32"))]
        {
            let _ = (millis, callback);
            Self {}
        }
    }
}

/// RAII repeating browser timer backed by `gloo_timers::callback::Interval` on `wasm32` (no-op
/// stub on native targets so host tests compile cleanly without target-only dependencies).
pub(crate) struct Interval {
    #[cfg(target_arch = "wasm32")]
    _inner: gloo_timers::callback::Interval,
}

#[cfg(not(target_arch = "wasm32"))]
impl Drop for Interval {
    fn drop(&mut self) {}
}

impl Interval {
    pub(crate) fn new(millis: i32, callback: impl FnMut() + 'static) -> Self {
        #[cfg(target_arch = "wasm32")]
        {
            Self {
                _inner: gloo_timers::callback::Interval::new(
                    clamp_timeout_ms(millis).max(1),
                    callback,
                ),
            }
        }
        #[cfg(not(target_arch = "wasm32"))]
        {
            let _ = (millis, callback);
            Self {}
        }
    }
}

/// RAII DOM event listener backed by `gloo_events::EventListener` on `wasm32` (no-op stub on
/// native targets so host tests compile cleanly without target-only dependencies).
pub(crate) struct EventListener {
    #[cfg(target_arch = "wasm32")]
    inner: gloo_events::EventListener,
}

#[cfg(not(target_arch = "wasm32"))]
impl Drop for EventListener {
    fn drop(&mut self) {}
}

impl EventListener {
    pub(crate) fn new(
        target: &web_sys::EventTarget,
        event_type: &'static str,
        callback: impl FnMut(&web_sys::Event) + 'static,
    ) -> Self {
        #[cfg(target_arch = "wasm32")]
        {
            Self {
                inner: gloo_events::EventListener::new(target, event_type, callback),
            }
        }
        #[cfg(not(target_arch = "wasm32"))]
        {
            let _ = (target, event_type, callback);
            Self {}
        }
    }

    pub(crate) fn new_cancellable(
        target: &web_sys::EventTarget,
        event_type: &'static str,
        callback: impl FnMut(&web_sys::Event) + 'static,
    ) -> Self {
        #[cfg(target_arch = "wasm32")]
        {
            Self {
                inner: gloo_events::EventListener::new_with_options(
                    target,
                    event_type,
                    gloo_events::EventListenerOptions::enable_prevent_default(),
                    callback,
                ),
            }
        }
        #[cfg(not(target_arch = "wasm32"))]
        {
            let _ = (target, event_type, callback);
            Self {}
        }
    }

    pub(crate) fn forget(self) {
        #[cfg(target_arch = "wasm32")]
        self.inner.forget();
    }
}

/// Wait `millis` milliseconds. Cancels the underlying browser timer via `clearTimeout` if the
/// returned future is dropped early (e.g. inside `futures_util::future::select`).
#[cfg(target_arch = "wasm32")]
pub async fn sleep(millis: i32) {
    gloo_timers::future::TimeoutFuture::new(clamp_timeout_ms(millis)).await;
}

/// Instant async yield on non-wasm32 targets so native tests run deterministically without real
/// wall-clock sleeps, with an optional test gate hook so concurrency tests can suspend a task
/// inside retry backoff until another task finishes (`R36-P3-6`).
#[cfg(not(target_arch = "wasm32"))]
pub async fn sleep(_millis: i32) {
    struct YieldOnce(bool);

    impl std::future::Future for YieldOnce {
        type Output = ();

        fn poll(
            mut self: std::pin::Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<()> {
            if self.0 {
                std::task::Poll::Ready(())
            } else {
                self.0 = true;
                cx.waker().wake_by_ref();
                std::task::Poll::Pending
            }
        }
    }

    YieldOnce(false).await;
}

/// Sleep until [`monotonic_now_ms`] reaches `deadline_ms` (cancels cleanly when dropped).
///
/// On `wasm32`, loops `sleep` until `monotonic_now_ms() >= deadline_ms` so early browser timer
/// wakeups or durations beyond `i32::MAX` never fire prematurely. On non-`wasm32` hosts, returns
/// immediately once `deadline_ms` has passed and otherwise stays pending so deterministic host
/// tests using `sleep()` yields do not spuriously time out async mocks.
#[cfg(target_arch = "wasm32")]
pub async fn sleep_until(deadline_ms: u64) {
    loop {
        let now = monotonic_now_ms();
        if now >= deadline_ms {
            return;
        }
        let rem = deadline_ms.saturating_sub(now).min(i32::MAX as u64) as i32;
        sleep(rem).await;
    }
}

/// Host counterpart to [`sleep_until`] for native unit tests.
#[cfg(not(target_arch = "wasm32"))]
pub async fn sleep_until(deadline_ms: u64) {
    if monotonic_now_ms() >= deadline_ms {
        return;
    }
    std::future::pending::<()>().await;
}

/// A JavaScript error as text.
pub fn js_error(error: wasm_bindgen::JsValue) -> String {
    match error.dyn_ref::<js_sys::Error>() {
        Some(error) => String::from(error.message()),
        None => format!("{error:?}"),
    }
}

#[cfg(test)]
mod test {
    use super::*;

    #[test]
    fn size_u64_formats_bytes_through_terabytes_without_32bit_truncation() {
        assert_eq!(size_u64(0), "0 B");
        assert_eq!(size_u64(999), "999 B");
        assert_eq!(size_u64(1_000), "1 KB");
        assert_eq!(size_u64(999_999), "1000 KB");
        assert_eq!(size_u64(1_000_000), "1.0 MB");
        assert_eq!(size_u64(500_000_000), "500.0 MB");
        assert_eq!(size_u64(1_000_000_000), "1.0 GB");
        // Strictly above 4 GiB (u32::MAX + 1): would wrap to 0 B if truncated via `as usize` on wasm32.
        let four_gib = u64::from(u32::MAX) + 1;
        assert_eq!(size_u64(four_gib), "4.3 GB");
        assert_eq!(size_u64(four_gib + 500_000_000), "4.8 GB");
        // TiB / TB scale and extreme values.
        assert_eq!(size_u64(1_000_000_000_000), "1.0 TB");
        assert_eq!(size_u64(1_u64 << 40), "1.1 TB");
        assert_eq!(size_u64(5 * (1_u64 << 40)), "5.5 TB");
        assert!(size_u64(u64::MAX).ends_with(" TB"));
    }

    #[test]
    fn saturating_f64_conversion_handles_edge_values() {
        assert_eq!(saturating_f64_to_u64(f64::NAN), 0);
        assert_eq!(saturating_f64_to_u64(f64::NEG_INFINITY), 0);
        assert_eq!(saturating_f64_to_u64(-10.0), 0);
        assert_eq!(saturating_f64_to_u64(0.0), 0);
        assert_eq!(saturating_f64_to_u64(1234.9), 1234);
        assert_eq!(saturating_f64_to_u64(f64::INFINITY), 0);
        assert_eq!(saturating_f64_to_u64(1e30), u64::MAX);
    }

    #[test]
    fn monotonic_clock_is_non_decreasing() {
        let first = monotonic_now_ms();
        let second = monotonic_now_ms();
        assert!(second >= first);
    }

    #[test]
    fn describe_deduplicates_repeated_sign_in_and_kind_prefixes() {
        // Exact error chain seen when a Connect 403 permission_denied travels through
        // `protocol::Error(SignInRequired)` -> `session::Error(SignInRequired)`.
        let proto_err = session::protocol::Error::new(
            session::protocol::ErrorKind::SignInRequired,
            "permission_denied: sign in to this server to use it",
        );
        let session_err = session::Error::from(proto_err);
        let formatted = describe(&session_err);
        assert_eq!(
            formatted,
            "sign-in required: permission_denied: sign in to this server to use it"
        );
        assert_eq!(
            formatted.matches("sign-in required").count(),
            1,
            "sign-in required prefix must never be duplicated: {formatted}"
        );

        // Bare `SignInRequired` without an inner server detail still formats once.
        let bare = session::Error::from(session::protocol::Error::from(
            session::protocol::ErrorKind::SignInRequired,
        ));
        assert_eq!(describe(&bare), "sign-in required");

        // Other matching kind pairs (`LimitExceeded`, `Server`) also collapse duplicates.
        let limit_err = session::Error::from(session::protocol::Error::new(
            session::protocol::ErrorKind::LimitExceeded,
            "resource_exhausted: inbox full",
        ));
        assert_eq!(
            describe(&limit_err),
            "limit exceeded: resource_exhausted: inbox full"
        );

        let server_err = session::Error::from(session::protocol::Error::new(
            session::protocol::ErrorKind::Server,
            "internal: upstream failed",
        ));
        assert_eq!(
            describe(&server_err),
            "server error: internal: upstream failed"
        );

        // Distinct layers stay preserved in full.
        let proto_malformed = session::Error::from(session::protocol::Error::new(
            session::protocol::ErrorKind::Malformed,
            "invalid key length",
        ));
        assert_eq!(
            describe(&proto_malformed),
            "protocol error: malformed message: invalid key length"
        );

        // Lower-layer error that already includes the outer prefix does not duplicate it.
        let prefixed = session::Error::new(
            session::ErrorKind::SignInRequired,
            "sign-in required: session expired",
        );
        assert_eq!(describe(&prefixed), "sign-in required: session expired");

        // Party error with identical message collapses to a single string.
        let party_err = session::Error::from(party::error::Error::from(
            party::error::ErrorKind::Undecryptable,
        ));
        assert_eq!(describe(&party_err), "cannot decrypt the message");
    }

    #[test]
    fn hex_and_percent_decode_reject_plus_signs() {
        assert_eq!(hex(&[]), "");
        assert_eq!(hex(&[0x0a, 0x1f, 0xff]), "0a1fff");
        assert_eq!(from_hex(""), Some(vec![]));
        assert_eq!(from_hex("0a1f"), Some(vec![0x0a, 0x1f]));
        assert_eq!(from_hex("0A1F"), Some(vec![0x0a, 0x1f]));
        assert_eq!(from_hex("0x0a1f"), None);
        assert_eq!(from_hex("0X0a1f"), None);
        assert_eq!(from_hex("0a1"), None);
        assert_eq!(from_hex("+a"), None);
        assert_eq!(from_hex("+a+b"), None);
        assert_eq!(percent_decode("foo%20bar"), Some("foo bar".into()));
        assert_eq!(percent_decode("foo%+a"), None);
    }

    #[test]
    fn clamp_timeout_ms_clamps_negative_values_without_wrapping() {
        assert_eq!(clamp_timeout_ms(i32::MIN), 0);
        assert_eq!(clamp_timeout_ms(-1), 0);
        assert_eq!(clamp_timeout_ms(0), 0);
        assert_eq!(clamp_timeout_ms(250), 250);
        assert_eq!(clamp_timeout_ms(i32::MAX), i32::MAX as u32);
    }

    #[test]
    fn sanitize_shared_name_strips_unicode_format_and_controls() {
        // BiDi RLO, ZWJ/ZWNJ, BOM, tag chars, and C0/C1 controls are removed; whitespace collapses.
        assert_eq!(
            sanitize_shared_name("  \u{FEFF}Ali\u{202E}ce\u{200D}\u{200C}\t\nBob\x07\x7F  "),
            "Alice Bob"
        );
        assert_eq!(sanitize_shared_name("\u{E0041}\u{E0042}Eve"), "Eve");
        let long = "a".repeat(NAME_MAX + 20);
        assert_eq!(sanitize_shared_name(&long).chars().count(), NAME_MAX);
    }

    #[test]
    fn sanitize_filename_blocks_bidi_separators_and_reserved_names() {
        assert_eq!(
            sanitize_filename("invoice_\u{202E}fdp.exe"),
            "invoice_fdp.exe"
        );
        assert_eq!(sanitize_filename("../../etc/passwd"), "_.._etc_passwd");
        assert_eq!(sanitize_filename("..\\..\\evil.bat"), "_.._evil.bat");
        assert_eq!(sanitize_filename("CON.txt"), "_CON.txt");
        assert_eq!(sanitize_filename("nul"), "_nul");
        assert_eq!(sanitize_filename("lpt9.pdf"), "_lpt9.pdf");
        assert_eq!(sanitize_filename("...   \u{202E}\x00 ..."), "file");
        let long = format!("{}.pdf", "x".repeat(250));
        let sanitized = sanitize_filename(&long);
        assert!(sanitized.chars().count() <= 200);
        assert!(sanitized.ends_with(".pdf"));
    }

    #[test]
    fn root_pk_encoding_is_86_char_base64url_and_rejects_legacy_hex() {
        let pk = RootPublicKey::from_bytes([0x5Au8; 64]);
        let url = root_pk_to_url(&pk);
        assert_eq!(url.len(), 86);
        assert!(!url.contains('='));
        assert!(!url.contains('+'));
        assert!(!url.contains('/'));
        assert_eq!(root_pk_to_text(&pk), url);
        assert_eq!(root_pk_from_text(&url), Some(pk));
        // Standard padded base64 also decodes cleanly.
        let std_b64 = BASE64_STANDARD.encode(pk.as_bytes());
        assert_eq!(root_pk_from_text(&std_b64), Some(pk));
        // Legacy 64-char hex (32B) and 128-char hex (64B) are strictly rejected.
        assert_eq!(root_pk_from_text(&hex(&[0x5Au8; 32])), None);
        assert_eq!(root_pk_from_text(&hex(pk.as_bytes())), None);
        // 32-byte base64 key is rejected (must be exact 64B root_pk).
        assert_eq!(
            root_pk_from_text(&BASE64_URL_SAFE_NO_PAD.encode([0x5Au8; 32])),
            None
        );
        assert_eq!(root_pk_from_text(""), None);
        // AccountId hex is distinct from root_pk.
        let acct = pk.account_id();
        assert_eq!(account_id_hex(&acct).len(), 64);
        assert_eq!(short(&acct).len(), 9);
    }

    #[test]
    fn validate_relay_url_enforces_https_or_local_http_origin() {
        assert_eq!(
            validate_relay_url("https://Chat.Example.COM:443/").unwrap(),
            "https://chat.example.com"
        );
        assert_eq!(
            validate_relay_url("https://relay.example.com:8443").unwrap(),
            "https://relay.example.com:8443"
        );
        assert_eq!(
            validate_relay_url("http://localhost:8787/").unwrap(),
            "http://localhost:8787"
        );
        assert_eq!(
            validate_relay_url("http://127.0.0.1:8787").unwrap(),
            "http://127.0.0.1:8787"
        );
        assert_eq!(
            validate_relay_url("http://[::1]:8787").unwrap(),
            "http://[::1]:8787"
        );
        for bad in [
            "",
            "chat.example.com",
            "http://chat.example.com",
            "ws://localhost:8787",
            "wss://chat.example.com",
            "javascript:alert(1)",
            "https://user:pass@chat.example.com",
            "https://chat.example.com?x=1",
            "https://chat.example.com#frag",
            "https://chat.example.com/subpath",
        ] {
            assert!(validate_relay_url(bad).is_err(), "should reject {bad:?}");
        }
    }

    #[test]
    fn monotonic_clock_rebases_transient_date_fallback_without_freezing_perf_timeline() {
        let mut clock = MonotonicClockState::default();
        assert_eq!(clock.sample(Some(100.0), 1_700_000_000_000.0), 100);
        assert_eq!(clock.sample(Some(250.0), 1_700_000_000_150.0), 250);
        // Invalid `Date.now()` samples during fallback do NOT poison the fallback anchor.
        assert_eq!(clock.sample(None, f64::NAN), 250);
        assert_eq!(clock.sample(None, 0.0), 250);
        assert_eq!(clock.sample(None, -10.0), 250);
        // Transient `performance.now()` outage falls back to rebased Date.now(), NOT 1.7e12.
        assert_eq!(clock.sample(None, 1_700_000_000_500.0), 250);
        // Substantial forward wall-clock adjustment (+500s) advances high-water mark cleanly.
        assert_eq!(clock.sample(None, 1_700_000_500_500.0), 500_250);
        // Wall-clock rollback during fallback stays monotonic.
        assert_eq!(clock.sample(None, 1_699_999_999_000.0), 500_250);
        // When `performance.now()` returns below the high-water mark, it is rebased immediately
        // so subsequent ticks advance without freezing for 500s!
        assert_eq!(clock.sample(Some(400.0), 1_700_000_501_000.0), 500_250);
        assert_eq!(clock.sample(Some(600.0), 1_700_000_501_200.0), 500_450);
        assert_eq!(clock.sample(Some(900.0), 1_700_000_501_500.0), 500_750);
    }

    #[test]
    fn relay_origin_canonicalizes_and_converts_ws_scheme() {
        let https = RelayOrigin::parse("HTTPS://Chat.Example.COM:443/").unwrap();
        assert_eq!(https.as_str(), "https://chat.example.com");
        assert_eq!(https.ws_origin(), "wss://chat.example.com");

        let local = RelayOrigin::parse("http://localhost:8787/").unwrap();
        assert_eq!(local.as_str(), "http://localhost:8787");
        assert_eq!(local.ws_origin(), "ws://localhost:8787");

        assert!(RelayOrigin::parse("https://chat.example.com/subpath").is_err());
        assert!(RelayOrigin::parse("https://chat.example.com?q=1").is_err());
    }

    #[test]
    fn root_pk_from_text_bounds_length_and_decodes_valid_keys() {
        let pk = RootPublicKey::from_bytes([0xA5u8; 64]);
        let url_86 = root_pk_to_text(&pk);
        let std_88 = BASE64_STANDARD.encode(pk.as_bytes());
        assert_eq!(url_86.len(), 86);
        assert_eq!(std_88.len(), 88);
        assert_eq!(root_pk_from_text(&url_86), Some(pk));
        assert_eq!(root_pk_from_text(&std_88), Some(pk));
        assert_eq!(root_pk_from_text(&format!("  {url_86}\n")), Some(pk));
        // Oversized or wrong-length strings are rejected immediately before base64 decoding.
        assert_eq!(root_pk_from_text(&"A".repeat(10_000)), None);
        assert_eq!(root_pk_from_text(&format!("{url_86}A")), None);
        assert_eq!(root_pk_from_text(&std_88[..87]), None);
    }

    #[test]
    fn jittered_delay_stays_within_bounds() {
        for _ in 0..64 {
            let d = jittered_delay_ms(10_000, 1_000, 60_000);
            assert!((8_000..=12_000).contains(&d), "unexpected jitter: {d}");
            let low = jittered_delay_ms(500, 1_000, 60_000);
            assert!(
                (1_000..=1_200).contains(&low),
                "unexpected low jitter: {low}"
            );
            let high = jittered_delay_ms(100_000, 1_000, 60_000);
            assert!(
                (48_000..=60_000).contains(&high),
                "unexpected high jitter: {high}"
            );
        }
    }

    #[test]
    fn cancel_signal_wakes_waiters_immediately_and_is_idempotent() {
        let sig = CancelSignal::default();
        assert!(!sig.is_cancelled());
        let sig2 = sig.clone();
        sig.cancel();
        assert!(sig2.is_cancelled());
        sig.cancel(); // idempotent
        futures::executor::block_on(sig2.cancelled());
    }
}
