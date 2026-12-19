//! Unified magic-byte content sniffing and RFC 9110 MIME parsing shared across `e2ee_chat_preview`
//! and `e2ee_chat_web`.
//!
//! Uses individual [`infer`] format matchers on a bounded header prefix (avoiding `infer::get`'s
//! global matcher shadowing and `infer::archive::{is_zst,is_lz4}`'s unchecked 32-bit `8 + data_len`
//! wrap on `wasm32`) together with strict structural guards for formats whose short magic prefixes
//! would otherwise false-positive on plain text or malformed headers (BMP, ID3v2, Ogg, FLAC, GIF,
//! WebP, ICO, ISOBMFF `ftyp` / HEIF, and SVG), plus [`mime::Mime`] for canonical MIME parsing and
//! parameter validation.

/// Raster image MIME types accepted for audio cover art and RPC wire decoding.
///
/// Explicitly excludes SVG (`image/svg+xml`) and ICO.
pub const RASTER_IMAGE_MIMES: &[&str] = &[
    "image/png",
    "image/jpeg",
    "image/gif",
    "image/webp",
    "image/avif",
    "image/bmp",
];

/// Prefix length passed to [`infer`] matchers, keeping header inspection strictly O(1).
const INFER_PREFIX_MAX: usize = 512;

/// Prefix length inspected for UTF-8 text classification and `<svg` tag sniffing.
const SNIFF_PREFIX_MAX: usize = 8 * 1024;

/// Classified media format from magic-byte sniffing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MediaKind {
    Image(&'static str),
    Video(&'static str),
    Audio(&'static str),
    /// Recognized media container/format that browsers here cannot display (e.g. HEIF/HEIC).
    Unsupported,
}

/// Classified archive container from magic-byte sniffing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ArchiveKind {
    Zip,
    Gzip,
    Tar,
    Other,
}

fn infer_prefix(data: &[u8]) -> &[u8] {
    &data[..data.len().min(INFER_PREFIX_MAX)]
}

/// Whether `mime` is in the strict raster cover-art MIME allowlist [`RASTER_IMAGE_MIMES`].
pub fn is_raster_image_mime(mime: &str) -> bool {
    RASTER_IMAGE_MIMES.contains(&mime)
}

/// Whether `b` is an RFC 9110 §5.6.2 HTTP token character (`tchar`).
fn is_http_tchar(b: u8) -> bool {
    b.is_ascii_alphanumeric()
        || matches!(
            b,
            b'!' | b'#'
                | b'$'
                | b'%'
                | b'&'
                | b'\''
                | b'*'
                | b'+'
                | b'-'
                | b'.'
                | b'^'
                | b'_'
                | b'`'
                | b'|'
                | b'~'
        )
}

/// Validate an RFC 9110 §5.6.4 `quoted-string` (`"..."` with `\`-escaped `quoted-pair` octets).
fn is_valid_quoted_string(value: &str) -> bool {
    let bytes = value.as_bytes();
    if bytes.len() < 2 || bytes[0] != b'"' || bytes[bytes.len() - 1] != b'"' {
        return false;
    }
    let mut i = 1usize;
    let end = bytes.len() - 1;
    while i < end {
        match bytes[i] {
            b'\\' => {
                i += 1;
                if i >= end {
                    return false;
                }
                let b = bytes[i];
                // RFC 9110 §5.6.4 quoted-pair: HTAB / SP / VCHAR / obs-text.
                if !(b == b'\t' || (0x20..=0x7E).contains(&b) || b >= 0x80) {
                    return false;
                }
                i += 1;
            }
            b'"' => return false,
            b if b == b'\t' || (0x20..=0x7E).contains(&b) || b >= 0x80 => i += 1,
            _ => return false,
        }
    }
    true
}

/// Unescape a validated RFC 9110 §5.6.4 `quoted-string` into a form that pinned `mime 0.3` can
/// parse verbatim, returning `None` if the unescaped value is empty or contains `"` or HTAB
/// (`0x09`) — all of which `mime 0.3` cannot represent.
fn unescape_quoted_string_for_mime(value: &str) -> Option<String> {
    let bytes = value.as_bytes();
    if bytes.len() < 3 {
        return None;
    }
    let inner = &bytes[1..bytes.len() - 1];
    let mut unescaped = Vec::with_capacity(inner.len());
    let mut i = 0usize;
    while i < inner.len() {
        let b = if inner[i] == b'\\' {
            i += 1;
            *inner.get(i)?
        } else {
            inner[i]
        };
        if b == b'"' || b == b'\t' {
            return None;
        }
        unescaped.push(b);
        i += 1;
    }
    if unescaped.is_empty() {
        return None;
    }
    String::from_utf8(unescaped).ok()
}

/// Normalize and validate an RFC 9110 §5.6.6 media type (`type/subtype *( OWS ";" OWS [ parameter ] )`),
/// stripping OWS before `;` (which pinned `mime` rejects), unescaping representable RFC 9110 §5.6.4
/// quoted-pairs (so `p="a\;b"` exposes `a;b`), and rejecting empty unquoted parameter values such
/// as `audio/mp4; codecs=` (which pinned `mime` erroneously accepts). Strictly valid RFC 9110
/// quoted-string parameters that `mime 0.3` cannot represent (`""`, unescaped `"`, or embedded
/// HTAB) are validated and omitted from the string handed to `mime::Mime::from_str`.
fn normalize_rfc9110_mime(raw: &str) -> Option<String> {
    if raw.bytes().any(|b| (b < 0x20 && b != b'\t') || b == 0x7F) {
        return None;
    }
    let trimmed = raw.trim_matches([' ', '\t']);
    if trimmed.is_empty() {
        return None;
    }
    let (essence_raw, params_rest) = match trimmed.split_once(';') {
        Some((head, tail)) => (head, Some(tail)),
        None => (trimmed, None),
    };
    let essence = essence_raw.trim_end_matches([' ', '\t']);
    let (ty, sub) = essence.split_once('/')?;
    if ty.is_empty()
        || sub.is_empty()
        || !ty.bytes().all(is_http_tchar)
        || !sub.bytes().all(is_http_tchar)
    {
        return None;
    }
    let Some(params_rest) = params_rest else {
        return Some(essence.to_string());
    };
    let mut out = String::with_capacity(trimmed.len());
    out.push_str(essence);
    let bytes = params_rest.as_bytes();
    let mut seg_start = 0usize;
    let mut i = 0usize;
    let mut in_quotes = false;
    let mut escaped = false;
    loop {
        let at_end = i == bytes.len();
        let at_sep = !at_end && !in_quotes && bytes[i] == b';';
        if at_end || at_sep {
            let seg = params_rest[seg_start..i].trim_matches([' ', '\t']);
            if !seg.is_empty() {
                let (name, value) = seg.split_once('=')?;
                if name.is_empty() || !name.bytes().all(is_http_tchar) || value.is_empty() {
                    return None;
                }
                if value.starts_with('"') {
                    if !is_valid_quoted_string(value) {
                        return None;
                    }
                    if let Some(unescaped) = unescape_quoted_string_for_mime(value) {
                        out.push_str("; ");
                        out.push_str(name);
                        out.push_str("=\"");
                        out.push_str(&unescaped);
                        out.push('"');
                    }
                } else {
                    if !value.bytes().all(is_http_tchar) {
                        return None;
                    }
                    out.push_str("; ");
                    out.push_str(name);
                    out.push('=');
                    out.push_str(value);
                }
            }
            if at_end {
                break;
            }
            seg_start = i + 1;
        } else if in_quotes {
            if escaped {
                escaped = false;
            } else if bytes[i] == b'\\' {
                escaped = true;
            } else if bytes[i] == b'"' {
                in_quotes = false;
            }
        } else if bytes[i] == b'"' {
            in_quotes = true;
        }
        i += 1;
    }
    if in_quotes {
        return None;
    }
    Some(out)
}

/// Parse an RFC 9110 media type string with [`mime::Mime`], rejecting any ASCII control characters
/// (such as CR/LF/NUL header-injection attempts), empty type/subtype (e.g. `"video/"`), empty
/// unquoted parameter values (e.g. `"audio/mp4; codecs="`), and malformed parameter syntax while
/// normalizing valid RFC 9110 §5.6.6 whitespace around `;` without panicking.
///
/// Representable RFC 9110 §5.6.4 quoted-pairs (such as `p="a\;b"`) are unescaped for `mime`'s
/// parameter accessors. Because pinned `mime 0.3` cannot represent empty quoted values (`""`),
/// unescaped `"` inside quotes, or embedded HTAB, parameters with those valid RFC 9110 values are
/// still syntax-checked and then omitted from the returned [`mime::Mime`]'s parameter list while
/// preserving its exact `type_()`, `subtype()`, and `essence_str()`.
pub fn parse_mime(raw: &str) -> Option<mime::Mime> {
    let normalized = normalize_rfc9110_mime(raw)?;
    let parsed = normalized.parse::<mime::Mime>().ok()?;
    if parsed.type_().as_str().is_empty() || parsed.subtype().as_str().is_empty() {
        return None;
    }
    Some(parsed)
}

/// Extract the canonical lowercase MIME essence (`type/subtype`) from `raw`, stripping valid
/// parameters and returning `None` if `raw` is empty or malformed.
pub fn mime_essence(raw: &str) -> Option<String> {
    parse_mime(raw).map(|parsed| parsed.essence_str().to_string())
}

/// Validate a streaming media MIME type for same-origin service-worker responses: accepts only
/// valid `video/*` or `audio/*` types (with optional RFC 9110 parameters such as `; codecs=...`)
/// whose subtype uses only ASCII alphanumeric, `+`, `-`, or `.` characters, returning the bare
/// lowercase essence; otherwise falls back to `"application/octet-stream"`.
pub fn stream_media_mime(raw: &str) -> String {
    if let Some(parsed) = parse_mime(raw)
        && matches!(parsed.type_(), mime::VIDEO | mime::AUDIO)
        && let Some((_, full_subtype)) = parsed.essence_str().split_once('/')
        && !full_subtype.is_empty()
        && full_subtype
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"+-.".contains(&byte))
    {
        parsed.essence_str().to_string()
    } else {
        "application/octet-stream".to_string()
    }
}

/// Check whether `data` starts with valid NUL-free UTF-8 text within its first 8 KiB, tolerating
/// a multi-byte character split cleanly across the prefix boundary.
pub fn is_utf8_text_prefix(data: &[u8]) -> bool {
    utf8_prefix(data).is_some()
}

/// Decode the valid UTF-8 prefix of `data` (up to 8 KiB), returning `None` if `data` is empty,
/// contains NUL bytes, or has invalid UTF-8 within that prefix.
pub fn utf8_prefix(data: &[u8]) -> Option<&str> {
    if data.is_empty() {
        return None;
    }
    let sample = &data[..data.len().min(SNIFF_PREFIX_MAX)];
    if sample.contains(&0) {
        return None;
    }
    match std::str::from_utf8(sample) {
        Ok(text) => Some(text),
        Err(err) if sample.len() < data.len() && err.error_len().is_none() => {
            std::str::from_utf8(&sample[..err.valid_up_to()]).ok()
        }
        Err(_) => None,
    }
}

/// Validate a Windows/OS2 BMP header (14-byte file header + recognized DIB header size, zeroed
/// reserved fields, valid non-zero dimensions, single color plane, valid bits-per-pixel, and
/// consistent file size / pixel data offset) so plain text starting with `"BM"` or malformed
/// headers are never misclassified as BMP images.
pub fn is_valid_bmp(data: &[u8]) -> bool {
    if data.len() < 26 || !infer::image::is_bmp(data) {
        return false;
    }
    let file_size = u32::from_le_bytes([data[2], data[3], data[4], data[5]]);
    let reserved = &data[6..10];
    let pixel_offset = u32::from_le_bytes([data[10], data[11], data[12], data[13]]);
    let dib_size = u32::from_le_bytes([data[14], data[15], data[16], data[17]]);
    if reserved != [0, 0, 0, 0] {
        return false;
    }
    if !matches!(dib_size, 12 | 40 | 52 | 56 | 64 | 108 | 124) {
        return false;
    }
    let header_end = 14u32.saturating_add(dib_size);
    if data.len() < header_end as usize || file_size < header_end || pixel_offset < header_end {
        return false;
    }
    if pixel_offset > file_size {
        return false;
    }
    if dib_size == 12 {
        let width = u16::from_le_bytes([data[18], data[19]]);
        let height = u16::from_le_bytes([data[20], data[21]]);
        let planes = u16::from_le_bytes([data[22], data[23]]);
        let bpp = u16::from_le_bytes([data[24], data[25]]);
        width > 0 && height > 0 && planes == 1 && matches!(bpp, 1 | 2 | 4 | 8 | 16 | 24 | 32)
    } else {
        let width = i32::from_le_bytes([data[18], data[19], data[20], data[21]]);
        let height = i32::from_le_bytes([data[22], data[23], data[24], data[25]]);
        let planes = u16::from_le_bytes([data[26], data[27]]);
        let bpp = u16::from_le_bytes([data[28], data[29]]);
        width > 0
            && height != 0
            && height != i32::MIN
            && planes == 1
            && matches!(bpp, 1 | 2 | 4 | 8 | 16 | 24 | 32)
    }
}

/// Validate an ID3v2 header (10 bytes: `"ID3"`, version `2..=4`, non-0xFF revision, valid
/// version-specific flags, and 4 synchsafe size bytes `< 0x80`) so text starting with `"ID3"` is
/// never misclassified as MP3 audio.
pub fn is_valid_id3v2(data: &[u8]) -> bool {
    if data.len() < 10 || !data.starts_with(b"ID3") {
        return false;
    }
    let version = data[3];
    let revision = data[4];
    let flags = data[5];
    let valid_flags = match version {
        2 => flags & 0x3F == 0,
        3 => flags & 0x1F == 0,
        4 => flags & 0x0F == 0,
        _ => return false,
    };
    revision != 0xFF && valid_flags && data[6..10].iter().all(|&b| b < 0x80)
}

/// Validate an Ogg BOS page header (version `0`, valid `header_type` with BOS flag set on page 0,
/// and complete segment lacing table) so text starting with `"OggS"` is never misclassified.
pub fn is_valid_ogg(data: &[u8]) -> bool {
    if data.len() < 28 || !infer::audio::is_ogg(data) {
        return false;
    }
    let version = data[4];
    let header_type = data[5];
    let page_segments = usize::from(data[26]);
    version == 0
        && header_type & !0x07 == 0
        && header_type & 0x02 != 0
        && page_segments > 0
        && data.len() >= 27 + page_segments
}

/// Validate a FLAC stream marker followed by the mandatory 34-byte STREAMINFO metadata block so
/// text starting with `"fLaC"` is never misclassified.
pub fn is_valid_flac(data: &[u8]) -> bool {
    if data.len() < 42 || !infer::audio::is_flac(data) {
        return false;
    }
    let block_type = data[4] & 0x7F;
    let block_len =
        (usize::from(data[5]) << 16) | (usize::from(data[6]) << 8) | usize::from(data[7]);
    block_type == 0 && block_len == 34
}

/// Whether `data` begins with a PDF header (`"%PDF-"`).
pub fn is_pdf(data: &[u8]) -> bool {
    infer::archive::is_pdf(infer_prefix(data)) && data.starts_with(b"%PDF-")
}

/// Brand-level classification of a structurally valid ISO Base Media File Format (`ftyp`) header
/// without walking `moov` track boxes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum IsobmffBrand {
    Avif,
    QuickTime,
    Heif,
    AudioBrand,
    Generic,
}

fn parse_isobmff_brand(data: &[u8]) -> Option<IsobmffBrand> {
    // R41-P3-5: Require at least 16 actual bytes (8B header + 4B major + 4B minor version).
    if data.len() < 16 || &data[4..8] != b"ftyp" {
        return None;
    }
    let box_size = u32::from_be_bytes([data[0], data[1], data[2], data[3]]);
    let (major, compat) = if box_size == 1 {
        // R40-P3-2 + R41-P3-5: A valid 64-bit `ftyp` box requires at least 24 actual and declared
        // bytes (16B extended header + 4B major + 4B minor version).
        if data.len() < 24 {
            return None;
        }
        let large_size = u64::from_be_bytes([
            data[8], data[9], data[10], data[11], data[12], data[13], data[14], data[15],
        ]);
        // R42-P3-8: Compatible brands are 4-byte entries, so declared `ftyp` size minus the
        // 24-byte extended header+major+minor prefix must be 4-byte aligned.
        if large_size < 24 || !(large_size - 24).is_multiple_of(4) {
            return None;
        }
        let ftyp_end = usize::try_from(large_size)
            .unwrap_or(usize::MAX)
            .min(data.len())
            .min(4096);
        let compat = if ftyp_end >= 24 {
            &data[24..ftyp_end]
        } else {
            &[]
        };
        (&data[16..20], compat)
    } else {
        // R40-P3-2 + R42-P3-8: A valid 32-bit `ftyp` box (size != 0) requires at least 16 bytes
        // (8B header + 4B major + 4B minor) and a 4-byte-aligned compatible-brand payload.
        if box_size != 0 && (box_size < 16 || !(box_size - 16).is_multiple_of(4)) {
            return None;
        }
        let ftyp_end = if box_size == 0 {
            data.len()
        } else {
            (box_size as usize).min(data.len())
        }
        .min(4096);
        let compat = if ftyp_end >= 16 {
            &data[16..ftyp_end]
        } else {
            &[]
        };
        (&data[8..12], compat)
    };
    let prefix = infer_prefix(data);
    if matches!(major, b"avif" | b"avis")
        || compat
            .as_chunks::<4>()
            .0
            .iter()
            .any(|brand| matches!(brand, b"avif" | b"avis"))
        || infer::image::is_avif(prefix)
    {
        return Some(IsobmffBrand::Avif);
    }
    if major == b"qt  " {
        return Some(IsobmffBrand::QuickTime);
    }
    if matches!(major, b"M4A " | b"M4B " | b"M4P ") {
        return Some(IsobmffBrand::AudioBrand);
    }
    // R45-P3-7: Classify HEIC/HEIF still images as `Unsupported` whether the HEIF brand appears as
    // the major brand OR in the parsed `ftyp` compatible-brand list (e.g. `isom` major brand with
    // `mif1`/`heic`/`miaf` compatible brands), checked after AVIF above and before the generic
    // `video/mp4` fallback.
    let is_heif_brand = |brand: &[u8]| {
        matches!(
            brand,
            b"heic"
                | b"heix"
                | b"hevc"
                | b"hevx"
                | b"heim"
                | b"heis"
                | b"hevm"
                | b"hevs"
                | b"mif1"
                | b"msf1"
        )
    };
    if is_heif_brand(major)
        || compat
            .as_chunks::<4>()
            .0
            .iter()
            .any(|brand| is_heif_brand(brand.as_slice()))
        || infer::image::is_heif(prefix)
    {
        return Some(IsobmffBrand::Heif);
    }
    // R39-P3-4: Audio-only AAC/ALAC containers often use `isom`/`mp42` as the major brand with
    // `M4A `/`M4B `/`M4P ` listed among compatible brands inside the declared `ftyp` box.
    if compat
        .as_chunks::<4>()
        .0
        .iter()
        .any(|brand| matches!(brand, b"M4A " | b"M4B " | b"M4P "))
    {
        return Some(IsobmffBrand::AudioBrand);
    }
    Some(IsobmffBrand::Generic)
}

/// Discriminate ISO Base Media File Format (`ftyp`) containers by major/compatible brands and
/// bounded `moov` track-handler inspection, separating AVIF (`image/avif`), QuickTime
/// (`video/quicktime`), M4A/M4B/M4P (`audio/mp4`, unless track handlers reveal an actual `vide`
/// or `pict` track), unsupported HEIF/HEIC (`MediaKind::Unsupported`), and generic MP4
/// (`video/mp4` or audio-only `audio/mp4`).
pub fn sniff_isobmff(data: &[u8]) -> Option<MediaKind> {
    match parse_isobmff_brand(data)? {
        IsobmffBrand::Avif => Some(MediaKind::Image("image/avif")),
        IsobmffBrand::QuickTime => Some(MediaKind::Video("video/quicktime")),
        IsobmffBrand::Heif => Some(MediaKind::Unsupported),
        IsobmffBrand::AudioBrand => match inspect_isobmff_tracks(data) {
            IsobmffTracks::HasVideo => Some(MediaKind::Video("video/mp4")),
            IsobmffTracks::AudioOnly | IsobmffTracks::Indeterminate => {
                Some(MediaKind::Audio("audio/mp4"))
            }
        },
        IsobmffBrand::Generic => match inspect_isobmff_tracks(data) {
            IsobmffTracks::AudioOnly => Some(MediaKind::Audio("audio/mp4")),
            IsobmffTracks::HasVideo | IsobmffTracks::Indeterminate => {
                Some(MediaKind::Video("video/mp4"))
            }
        },
    }
}

/// Checked header of one ISO BMFF box shared between [`sniff`](crate::sniff) and `audio`.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Mp4BoxHeader {
    pub box_type: [u8; 4],
    #[cfg(feature = "audio")]
    pub len_raw: u32,
    pub payload_start: usize,
    /// Declared end of this box (`None` on `usize` overflow for 64-bit `largesize`).
    pub box_end: Option<usize>,
}

/// Parse one ISO BMFF box header at `offset` within `buf` bounded by `parent_end`, handling
/// 32-bit sizes, 64-bit `largesize` (`size == 1`), and to-parent-end boxes (`size == 0`) with
/// checked arithmetic. Returns `None` on invalid or truncated headers (`size < 8`, `largesize < 16`,
/// or header extending past `parent_end.min(buf.len())`).
pub(crate) fn parse_mp4_box_header(
    buf: &[u8],
    offset: usize,
    parent_end: usize,
) -> Option<Mp4BoxHeader> {
    let limit = parent_end.min(buf.len());
    let header_end = offset.checked_add(8)?;
    if header_end > limit {
        return None;
    }
    let header = &buf[offset..header_end];
    let len_raw = u32::from_be_bytes([header[0], header[1], header[2], header[3]]);
    let box_type = [header[4], header[5], header[6], header[7]];
    let (payload_start, box_end) = match len_raw {
        0 => (header_end, Some(parent_end)),
        1 => {
            let ext_end = offset.checked_add(16)?;
            if ext_end > limit {
                return None;
            }
            let ext = &buf[header_end..ext_end];
            let largesize = u64::from_be_bytes([
                ext[0], ext[1], ext[2], ext[3], ext[4], ext[5], ext[6], ext[7],
            ]);
            if largesize < 16 {
                return None;
            }
            let end = usize::try_from(largesize)
                .ok()
                .and_then(|size| offset.checked_add(size));
            (ext_end, end)
        }
        n if n < 8 => return None,
        n => (header_end, offset.checked_add(n as usize)),
    };
    Some(Mp4BoxHeader {
        box_type,
        #[cfg(feature = "audio")]
        len_raw,
        payload_start,
        box_end,
    })
}

/// Step outcome when parsing one ISO BMFF box header at `offset` within `buf` (`R48-P3-4`).
enum Mp4BoxStep {
    Box {
        box_type: [u8; 4],
        payload_start: usize,
        box_end: usize,
    },
    /// Clean end-of-buffer (`offset == buf.len()`).
    Eof,
    /// Valid header of a media or fragment box (`mdat`, `moof`, `styp`, `sidx`, `mfra`) whose
    /// declared size extends past `buf.len()` (supported for fast-start MP4 and fMP4 chunk-0
    /// prefixes where a complete `moov` precedes truncated media/fragment data).
    TruncatedMediaOrFragment,
    /// Malformed header, invalid box size, truncated non-media box, or trailing garbage bytes.
    Malformed,
}

fn is_mp4_media_or_fragment_box(box_type: &[u8; 4]) -> bool {
    matches!(box_type, b"moof" | b"mdat" | b"styp" | b"sidx" | b"mfra")
}

/// Parse one ISO BMFF box header at `offset` within `buf`.
fn next_mp4_box_step(buf: &[u8], offset: usize) -> Mp4BoxStep {
    if offset == buf.len() {
        return Mp4BoxStep::Eof;
    }
    let Some(hdr) = parse_mp4_box_header(buf, offset, buf.len()) else {
        return Mp4BoxStep::Malformed;
    };
    let Some(box_end) = hdr.box_end else {
        return if is_mp4_media_or_fragment_box(&hdr.box_type) {
            Mp4BoxStep::TruncatedMediaOrFragment
        } else {
            Mp4BoxStep::Malformed
        };
    };
    if box_end > buf.len() {
        return if is_mp4_media_or_fragment_box(&hdr.box_type) {
            Mp4BoxStep::TruncatedMediaOrFragment
        } else {
            Mp4BoxStep::Malformed
        };
    }
    if box_end <= offset || hdr.payload_start > box_end {
        return Mp4BoxStep::Malformed;
    }
    Mp4BoxStep::Box {
        box_type: hdr.box_type,
        payload_start: hdr.payload_start,
        box_end,
    }
}

/// Track-level classification returned by [`inspect_isobmff_tracks`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum IsobmffTracks {
    /// Complete validated `moov` with at least one `soun` track and zero `vide`/`pict` tracks.
    AudioOnly,
    /// Explicit `vide` or `pict` track handler discovered inside a `moov` box.
    HasVideo,
    /// No conclusive track table (e.g. header-only prefix without `moov`, or malformed/over-budget).
    Indeterminate,
}

/// Inspect bounded `moov` -> `trak` -> `mdia` -> `hdlr` track handlers in an ISO BMFF buffer:
/// returns [`IsobmffTracks::HasVideo`] on any `vide`/`pict` handler, [`IsobmffTracks::AudioOnly`]
/// when at least one `soun` track and zero `vide`/`pict` tracks are confirmed with a clean top-level
/// walk, and [`IsobmffTracks::Indeterminate`] when track metadata is absent, truncated, malformed,
/// or hits a traversal cap (`R46-P3-7`, `R47-P3-4`, `R48-P3-4`).
fn inspect_isobmff_tracks(data: &[u8]) -> IsobmffTracks {
    const MAX_TOP_BOXES: usize = 64;
    const MAX_MOOV_BOXES: usize = 128;
    const MAX_TRAK_BOXES: usize = 64;
    const MAX_MDIA_BOXES: usize = 64;

    let mut saw_ftyp = false;
    let mut has_audio = false;
    let mut in_media_or_fragment = false;
    let mut non_media_after_media = false;
    let mut top_off = 0usize;
    for _ in 0..MAX_TOP_BOXES {
        let (box_type, payload_start, box_end) = match next_mp4_box_step(data, top_off) {
            Mp4BoxStep::Box {
                box_type,
                payload_start,
                box_end,
            } => (box_type, payload_start, box_end),
            Mp4BoxStep::Eof => break,
            Mp4BoxStep::TruncatedMediaOrFragment => {
                return if has_audio {
                    IsobmffTracks::AudioOnly
                } else {
                    IsobmffTracks::Indeterminate
                };
            }
            Mp4BoxStep::Malformed => return IsobmffTracks::Indeterminate,
        };
        top_off = box_end;
        if &box_type == b"ftyp" {
            if saw_ftyp {
                return IsobmffTracks::Indeterminate;
            }
            saw_ftyp = true;
            if in_media_or_fragment {
                non_media_after_media = true;
            }
            in_media_or_fragment = false;
            continue;
        }
        if is_mp4_media_or_fragment_box(&box_type) {
            if has_audio {
                in_media_or_fragment = true;
            }
            continue;
        }
        if in_media_or_fragment {
            non_media_after_media = true;
        }
        in_media_or_fragment = false;
        if &box_type != b"moov" {
            continue;
        }
        let moov = &data[payload_start..box_end];
        let mut moov_off = 0usize;
        let mut moov_has_audio = false;
        for _ in 0..MAX_MOOV_BOXES {
            let (m_type, m_start, m_end) = match next_mp4_box_step(moov, moov_off) {
                Mp4BoxStep::Box {
                    box_type,
                    payload_start,
                    box_end,
                } => (box_type, payload_start, box_end),
                Mp4BoxStep::Eof => break,
                Mp4BoxStep::TruncatedMediaOrFragment | Mp4BoxStep::Malformed => {
                    return IsobmffTracks::Indeterminate;
                }
            };
            moov_off = m_end;
            if &m_type != b"trak" {
                continue;
            }
            let trak = &moov[m_start..m_end];
            let mut trak_off = 0usize;
            for _ in 0..MAX_TRAK_BOXES {
                let (t_type, t_start, t_end) = match next_mp4_box_step(trak, trak_off) {
                    Mp4BoxStep::Box {
                        box_type,
                        payload_start,
                        box_end,
                    } => (box_type, payload_start, box_end),
                    Mp4BoxStep::Eof => break,
                    Mp4BoxStep::TruncatedMediaOrFragment | Mp4BoxStep::Malformed => {
                        return IsobmffTracks::Indeterminate;
                    }
                };
                trak_off = t_end;
                if &t_type != b"mdia" {
                    continue;
                }
                let mdia = &trak[t_start..t_end];
                let mut mdia_off = 0usize;
                for _ in 0..MAX_MDIA_BOXES {
                    let (d_type, d_start, d_end) = match next_mp4_box_step(mdia, mdia_off) {
                        Mp4BoxStep::Box {
                            box_type,
                            payload_start,
                            box_end,
                        } => (box_type, payload_start, box_end),
                        Mp4BoxStep::Eof => break,
                        Mp4BoxStep::TruncatedMediaOrFragment | Mp4BoxStep::Malformed => {
                            return IsobmffTracks::Indeterminate;
                        }
                    };
                    mdia_off = d_end;
                    if &d_type != b"hdlr" {
                        continue;
                    }
                    let hdlr = &mdia[d_start..d_end];
                    // ISO/IEC 14496-12 HandlerBox: 4B version+flags, 4B pre_defined,
                    // 4B handler_type, 12B reserved[3] (= 24B fixed payload before name).
                    if hdlr.len() < 24 {
                        return IsobmffTracks::Indeterminate;
                    }
                    match &hdlr[8..12] {
                        b"soun" => moov_has_audio = true,
                        b"vide" | b"pict" => return IsobmffTracks::HasVideo,
                        _ => {}
                    }
                }
                if mdia_off != mdia.len() {
                    return IsobmffTracks::Indeterminate;
                }
            }
            if trak_off != trak.len() {
                return IsobmffTracks::Indeterminate;
            }
        }
        if moov_off != moov.len() {
            return IsobmffTracks::Indeterminate;
        }
        has_audio |= moov_has_audio;
    }
    if top_off != data.len() {
        if !(has_audio && in_media_or_fragment && !non_media_after_media) {
            return IsobmffTracks::Indeterminate;
        }
        return match next_mp4_box_step(data, top_off) {
            Mp4BoxStep::Box { box_type, .. } if is_mp4_media_or_fragment_box(&box_type) => {
                IsobmffTracks::AudioOnly
            }
            Mp4BoxStep::TruncatedMediaOrFragment | Mp4BoxStep::Eof => IsobmffTracks::AudioOnly,
            _ => IsobmffTracks::Indeterminate,
        };
    }
    if has_audio {
        IsobmffTracks::AudioOnly
    } else {
        IsobmffTracks::Indeterminate
    }
}

/// Checked header of one Ogg page shared between [`sniff`](crate::sniff) and `audio`.
#[derive(Debug, Clone, Copy)]
pub(crate) struct OggPageHeader<'a> {
    pub header_type: u8,
    #[cfg(feature = "audio")]
    pub serial: u32,
    #[cfg_attr(not(feature = "audio"), expect(dead_code))]
    pub lacing: &'a [u8],
    pub body_start: usize,
    pub body_len: usize,
    pub page_end: Option<usize>,
}

/// Parse one Ogg page capture header and segment lacing table at `offset` within `buf`, validating
/// `"OggS"` magic and version `0` with checked arithmetic. Returns `None` if the 27-byte header or
/// lacing table is truncated or has invalid magic/version.
pub(crate) fn parse_ogg_page_header(buf: &[u8], offset: usize) -> Option<OggPageHeader<'_>> {
    let table_start = offset.checked_add(27)?;
    let header = buf.get(offset..table_start)?;
    if &header[0..4] != b"OggS" || header[4] != 0 {
        return None;
    }
    let header_type = header[5];
    #[cfg(feature = "audio")]
    let serial = u32::from_le_bytes([header[14], header[15], header[16], header[17]]);
    let page_segments = usize::from(header[26]);
    let body_start = table_start.checked_add(page_segments)?;
    let lacing = buf.get(table_start..body_start)?;
    let body_len: usize = lacing.iter().map(|&b| usize::from(b)).sum();
    let page_end = body_start.checked_add(body_len);
    Some(OggPageHeader {
        header_type,
        #[cfg(feature = "audio")]
        serial,
        lacing,
        body_start,
        body_len,
        page_end,
    })
}

/// Walk bounded Ogg beginning-of-stream (`BOS`, `header_type & 0x02 != 0`) pages strictly within
/// the 64 KiB decision budget and return `true` if any BOS identification packet identifies a
/// video codec OR if the bounded scan cannot confirm within 64 KiB and 16 BOS pages that all BOS
/// pages ended cleanly (`R46-P3-8`, `R47-P3-5`, `R48-P3-5`).
fn ogg_has_video_bos(data: &[u8]) -> bool {
    const MAX_OGG_BOS_PAGES: usize = 16;
    const MAX_OGG_SCAN_BYTES: usize = 65_536;

    let is_non_bos_page_prefix = |slice: &[u8]| -> bool {
        slice.len() >= 6
            && &slice[0..4] == b"OggS"
            && slice[4] == 0
            && slice[5] & !0x07 == 0
            && slice[5] & 0x02 == 0
    };

    let truncated = data.len() > MAX_OGG_SCAN_BYTES;
    let bounded = &data[..data.len().min(MAX_OGG_SCAN_BYTES)];
    let mut offset = 0usize;
    for _ in 0..MAX_OGG_BOS_PAGES {
        if offset == bounded.len() {
            return truncated;
        }
        if is_non_bos_page_prefix(&bounded[offset..]) {
            return false;
        }
        let Some(page) = parse_ogg_page_header(bounded, offset) else {
            return true;
        };
        if page.header_type & !0x07 != 0 {
            return true;
        }
        if page.header_type & 0x02 == 0 {
            return false;
        }
        let body_end = page
            .body_start
            .saturating_add(page.body_len)
            .min(bounded.len());
        let payload = &bounded[page.body_start..body_end];
        if payload.starts_with(b"\x80theora")
            || payload.starts_with(b"BBCD")
            || payload.starts_with(b"KW-DIRAC")
            || payload.starts_with(b"\x01video\0\0\0")
            || payload.starts_with(b"OVP80")
            || payload.starts_with(b"\x80daala")
            || payload.starts_with(b"YUV4MPEG2")
        {
            return true;
        }
        let Some(next_offset) = page.page_end else {
            return true;
        };
        if next_offset > bounded.len() || next_offset <= offset {
            return true;
        }
        offset = next_offset;
    }
    !((!truncated && offset == bounded.len()) || is_non_bos_page_prefix(&bounded[offset..]))
}

/// Maximum WebM/EBML prefix inspected for `EBML` `DocType` and `Segment` -> `Tracks` metadata.
const MAX_WEBM_SCAN_BYTES: usize = 65_536;
/// Maximum child elements inspected inside the `EBML` header.
const MAX_EBML_HEADER_ELEMENTS: usize = 32;
/// Maximum top-level elements inspected while locating the `Segment` after the `EBML` header.
const MAX_WEBM_TOP_ELEMENTS: usize = 16;
/// Maximum child elements inspected inside `Segment` before `Cluster` or segment end.
const MAX_WEBM_SEGMENT_ELEMENTS: usize = 128;
/// Maximum child elements inspected inside `Tracks`.
const MAX_WEBM_TRACKS_ELEMENTS: usize = 64;
/// Maximum child elements inspected inside a single `TrackEntry`.
const MAX_WEBM_TRACK_ENTRY_ELEMENTS: usize = 128;

const EBML_ID_HEADER: u32 = 0x1A45_DFA3;
const EBML_ID_DOCTYPE: u32 = 0x4282;
const EBML_ID_SEGMENT: u32 = 0x1853_8067;
const EBML_ID_TRACKS: u32 = 0x1654_AE6B;
const EBML_ID_TRACK_ENTRY: u32 = 0xAE;
const EBML_ID_TRACK_TYPE: u32 = 0x83;
const EBML_ID_CODEC_ID: u32 = 0x86;
const EBML_ID_VIDEO: u32 = 0xE0;
const EBML_ID_CLUSTER: u32 = 0x1F43_B675;
const EBML_ID_VOID: u32 = 0xEC;
const EBML_ID_CRC32: u32 = 0xBF;

/// Decoded EBML element data size (RFC 8794 §6).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum EbmlSize {
    Known(u64),
    /// All `VINT_DATA` bits are `1` (used for live-streamed `Segment` and `Cluster` elements).
    Unknown,
}

/// Decoded EBML element header (Element ID, Element Data Size, and payload start offset).
#[derive(Debug, Clone, Copy)]
struct EbmlElement {
    id: u32,
    size: EbmlSize,
    payload_start: usize,
}

/// Read a 1..=4 byte EBML Element ID (RFC 8794 §5, preserving the leading marker bit) at `offset`,
/// rejecting zero leading bytes and reserved all-zero / all-one `VINT_DATA` values.
fn read_ebml_id(buf: &[u8], offset: usize) -> Option<(u32, usize)> {
    let first = *buf.get(offset)?;
    if first == 0 {
        return None;
    }
    let width = (first.leading_zeros() as usize) + 1;
    if width > 4 {
        return None;
    }
    let end = offset.checked_add(width)?;
    let bytes = buf.get(offset..end)?;
    let mut id = 0u32;
    for &byte in bytes {
        id = (id << 8) | u32::from(byte);
    }
    let data_mask = (1u32 << (7 * width)) - 1;
    let id_data = id & data_mask;
    if id_data == 0 || id_data == data_mask {
        return None;
    }
    Some((id, end))
}

/// Read a 1..=8 byte EBML Element Data Size VINT (RFC 8794 §6) at `offset`, distinguishing
/// unknown-size (`VINT_DATA` all ones) from finite sizes.
fn read_ebml_size(buf: &[u8], offset: usize) -> Option<(EbmlSize, usize)> {
    let first = *buf.get(offset)?;
    if first == 0 {
        return None;
    }
    let leading_zeros = first.leading_zeros() as usize;
    let width = leading_zeros + 1;
    let end = offset.checked_add(width)?;
    let bytes = buf.get(offset..end)?;
    let marker_mask = 0x80u8 >> leading_zeros;
    let mut value = u64::from(first & !marker_mask);
    for &byte in &bytes[1..] {
        value = (value << 8) | u64::from(byte);
    }
    let all_ones = (1u64 << (7 * width)) - 1;
    let size = if value == all_ones {
        EbmlSize::Unknown
    } else {
        EbmlSize::Known(value)
    };
    Some((size, end))
}

/// Read one EBML element header (ID + size) at `offset`.
fn read_ebml_element(buf: &[u8], offset: usize) -> Option<EbmlElement> {
    let (id, size_off) = read_ebml_id(buf, offset)?;
    let (size, payload_start) = read_ebml_size(buf, size_off)?;
    Some(EbmlElement {
        id,
        size,
        payload_start,
    })
}

/// Compute the finite end offset of `elem` strictly within `limit`, returning `None` if the size
/// is unknown, overflows `usize`, or extends past `limit`.
fn finite_ebml_end(elem: EbmlElement, limit: usize) -> Option<usize> {
    let EbmlSize::Known(len) = elem.size else {
        return None;
    };
    let len = usize::try_from(len).ok()?;
    let end = elem.payload_start.checked_add(len)?;
    (end <= limit).then_some(end)
}

/// Decode a big-endian EBML unsigned integer payload (RFC 8794 §7.2, 0..=8 bytes).
fn read_ebml_uint(payload: &[u8]) -> Option<u64> {
    if payload.len() > 8 {
        return None;
    }
    let mut value = 0u64;
    for &byte in payload {
        value = (value << 8) | u64::from(byte);
    }
    Some(value)
}

/// Parsed top-level `EBML` header summary.
struct EbmlHeader {
    is_webm: bool,
    next_offset: usize,
}

/// Parse the leading `EBML` header (`0x1A45DFA3`) at offset 0 within `buf` to extract `DocType`
/// (`0x4282`) and the offset immediately following the header.
fn parse_ebml_header(buf: &[u8]) -> Option<EbmlHeader> {
    let hdr = read_ebml_element(buf, 0)?;
    if hdr.id != EBML_ID_HEADER {
        return None;
    }
    let hdr_end = finite_ebml_end(hdr, buf.len())?;
    let payload = &buf[hdr.payload_start..hdr_end];
    let mut offset = 0usize;
    let mut doc_type: Option<&[u8]> = None;
    for _ in 0..MAX_EBML_HEADER_ELEMENTS {
        if offset == payload.len() {
            return Some(EbmlHeader {
                is_webm: doc_type == Some(b"webm"),
                next_offset: hdr_end,
            });
        }
        let child = read_ebml_element(payload, offset)?;
        let child_end = finite_ebml_end(child, payload.len())?;
        if child.id == EBML_ID_DOCTYPE {
            if doc_type.is_some() {
                return None;
            }
            let raw = &payload[child.payload_start..child_end];
            // RFC 8794 §7.4 permits trailing NUL padding octets on EBML ASCII string elements.
            let end = raw
                .iter()
                .rposition(|&byte| byte != 0)
                .map_or(0, |idx| idx + 1);
            doc_type = Some(&raw[..end]);
        }
        offset = child_end;
    }
    (offset == payload.len()).then_some(EbmlHeader {
        is_webm: doc_type == Some(b"webm"),
        next_offset: hdr_end,
    })
}

/// Inspect a single complete `TrackEntry` (`0xAE`) payload and return `Some(is_audio)` when valid,
/// or `None` to fail closed to `video/webm` (video/complex/logo/unknown track, `Video` settings
/// element, duplicate or video `CodecID`, missing/duplicate/invalid `TrackType`, or
/// malformed/over-budget children).
fn inspect_webm_track_entry(entry: &[u8]) -> Option<bool> {
    let mut offset = 0usize;
    let mut track_type: Option<u64> = None;
    let mut codec_id: Option<&[u8]> = None;
    for _ in 0..MAX_WEBM_TRACK_ENTRY_ELEMENTS {
        if offset == entry.len() {
            break;
        }
        let child = read_ebml_element(entry, offset)?;
        let child_end = finite_ebml_end(child, entry.len())?;
        if child.id == EBML_ID_VIDEO {
            return None;
        }
        if child.id == EBML_ID_TRACK_TYPE {
            if track_type.is_some() {
                return None;
            }
            track_type = Some(read_ebml_uint(&entry[child.payload_start..child_end])?);
        } else if child.id == EBML_ID_CODEC_ID {
            if codec_id.is_some() {
                return None;
            }
            let raw = &entry[child.payload_start..child_end];
            // RFC 8794 §7.4 permits trailing NUL padding octets on EBML ASCII string elements.
            let end = raw
                .iter()
                .rposition(|&byte| byte != 0)
                .map_or(0, |idx| idx + 1);
            let trimmed = &raw[..end];
            if !trimmed.iter().all(|b| (0x20..=0x7E).contains(b))
                || trimmed
                    .trim_ascii_start()
                    .get(..2)
                    .is_some_and(|prefix| prefix.eq_ignore_ascii_case(b"V_"))
            {
                return None;
            }
            codec_id = Some(trimmed);
        }
        offset = child_end;
    }
    if offset != entry.len() {
        return None;
    }
    // RFC 9559 §5.1.4.1.21: `CodecID` is mandatory and non-empty on every `TrackEntry`.
    let id = codec_id?.trim_ascii();
    if id.is_empty() {
        return None;
    }
    match track_type? {
        2 => (id.len() > 2 && id[..2].eq_ignore_ascii_case(b"A_")).then_some(true),
        17 | 33 => Some(false),
        _ => None,
    }
}

/// Inspect a complete `Tracks` (`0x1654AE6B`) payload and return `true` iff every `TrackEntry` is
/// well-formed with zero video/complex/logo tracks and at least one audio track (`TrackType == 2`).
fn inspect_webm_tracks(tracks: &[u8]) -> bool {
    let mut offset = 0usize;
    let mut has_audio = false;
    for _ in 0..MAX_WEBM_TRACKS_ELEMENTS {
        if offset == tracks.len() {
            return has_audio;
        }
        let Some(elem) = read_ebml_element(tracks, offset) else {
            return false;
        };
        let Some(child_end) = finite_ebml_end(elem, tracks.len()) else {
            return false;
        };
        if elem.id == EBML_ID_TRACK_ENTRY {
            match inspect_webm_track_entry(&tracks[elem.payload_start..child_end]) {
                Some(is_audio) => has_audio |= is_audio,
                None => return false,
            }
        }
        offset = child_end;
    }
    offset == tracks.len() && has_audio
}

/// Walk the bounded `Segment` (`0x18538067`) following the `EBML` header at `offset` within
/// `bounded` (a prefix of the full `total_len`-byte input), returning `true` iff a complete
/// `Tracks` element confirms audio-only WebM without hitting malformed elements, scan caps,
/// duplicate `Tracks`, 64 KiB boundary truncation before `Cluster`, or chained EBML documents.
fn webm_segment_audio_only(bounded: &[u8], total_len: usize, mut offset: usize) -> bool {
    let mut segment: Option<(usize, usize, bool, bool)> = None;
    for _ in 0..MAX_WEBM_TOP_ELEMENTS {
        if offset == bounded.len() {
            break;
        }
        let Some(elem) = read_ebml_element(bounded, offset) else {
            return false;
        };
        if elem.id == EBML_ID_SEGMENT {
            let (seg_end, ends_before_eof, segment_complete_at_end) = match elem.size {
                EbmlSize::Unknown => (bounded.len(), false, false),
                EbmlSize::Known(len) => match usize::try_from(len)
                    .ok()
                    .and_then(|n| elem.payload_start.checked_add(n))
                {
                    Some(declared_end) if declared_end < total_len => {
                        (declared_end.min(bounded.len()), true, false)
                    }
                    Some(declared_end)
                        if declared_end == total_len && total_len <= bounded.len() =>
                    {
                        (declared_end, false, true)
                    }
                    _ => (bounded.len(), false, false),
                },
            };
            segment = Some((
                elem.payload_start,
                seg_end,
                ends_before_eof,
                segment_complete_at_end,
            ));
            break;
        }
        if elem.id == EBML_ID_VOID || elem.id == EBML_ID_CRC32 {
            let Some(child_end) = finite_ebml_end(elem, bounded.len()) else {
                return false;
            };
            offset = child_end;
        } else {
            return false;
        }
    }
    let Some((mut pos, seg_end, ends_before_eof, segment_complete_at_end)) = segment else {
        return false;
    };
    // Reject trailing bytes after a finite `Segment` (e.g. a chained second WebM stream that
    // could carry video), including when the finite `Segment` ends at or beyond 64 KiB.
    if ends_before_eof {
        return false;
    }

    let mut saw_tracks = false;
    let mut has_audio = false;
    for _ in 0..MAX_WEBM_SEGMENT_ELEMENTS {
        if pos == seg_end {
            return segment_complete_at_end && saw_tracks && has_audio;
        }
        let Some(elem) = read_ebml_element(bounded, pos) else {
            return false;
        };
        if elem.id == EBML_ID_HEADER {
            return false;
        }
        if elem.id == EBML_ID_CLUSTER {
            if saw_tracks {
                return has_audio;
            }
            let Some(cluster_end) = finite_ebml_end(elem, seg_end) else {
                return false;
            };
            pos = cluster_end;
            continue;
        }
        let Some(child_end) = finite_ebml_end(elem, seg_end) else {
            return false;
        };
        if elem.id == EBML_ID_TRACKS {
            if saw_tracks {
                return false;
            }
            if !inspect_webm_tracks(&bounded[elem.payload_start..child_end]) {
                return false;
            }
            saw_tracks = true;
            has_audio = true;
        }
        pos = child_end;
    }
    pos == seg_end && segment_complete_at_end && saw_tracks && has_audio
}

/// Classify an EBML container (`0x1A 0x45 0xDF 0xA3`) as `audio/webm`, `video/webm`, or
/// `video/x-matroska`.
///
/// Audio-only WebM is returned strictly when a valid `EBML` header declares `DocType == "webm"`
/// and a complete `Tracks` element within the first 64 KiB proves at least one audio `TrackEntry`
/// (`TrackType == 2`) and zero video/complex/logo tracks; truncated, missing-`Tracks`,
/// over-budget, or malformed WebM inputs safely fall back to `video/webm`.
fn sniff_ebml(data: &[u8]) -> Option<MediaKind> {
    if !infer::video::is_webm(infer_prefix(data)) {
        return None;
    }
    let bounded = &data[..data.len().min(MAX_WEBM_SCAN_BYTES)];
    match parse_ebml_header(bounded) {
        Some(EbmlHeader {
            is_webm: true,
            next_offset,
        }) => Some(
            if webm_segment_audio_only(bounded, data.len(), next_offset) {
                MediaKind::Audio("audio/webm")
            } else {
                MediaKind::Video("video/webm")
            },
        ),
        Some(EbmlHeader { is_webm: false, .. }) => Some(MediaKind::Video("video/x-matroska")),
        None => {
            let window = &data[..data.len().min(64)];
            Some(if window.windows(4).any(|bytes| bytes == b"webm") {
                MediaKind::Video("video/webm")
            } else {
                MediaKind::Video("video/x-matroska")
            })
        }
    }
}

/// Prefix-safe validation of a Windows ICO container header and bounded directory entries
/// (`ICONDIR` + `ICONDIRENTRY`), rejecting short prefixes, directory-only stubs without image
/// payload, and 256-byte ISOBMFF `ftyp` boxes whose size bytes `[0, 0, 1, 0]` collide with ICO
/// magic. Like [`is_valid_bmp`], entry byte ranges are checked for structural consistency and
/// overflow rather than requiring the complete trailing image payload so bounded file prefixes
/// remain sniffable.
fn is_valid_ico(data: &[u8]) -> bool {
    const MAX_CHECKED_ENTRIES: usize = 64;
    if data.len() < 22 || !data.starts_with(&[0x00, 0x00, 0x01, 0x00]) {
        return false;
    }
    let count = usize::from(u16::from_le_bytes([data[4], data[5]]));
    if count == 0 {
        return false;
    }
    let Some(dir_end) = count.checked_mul(16).and_then(|n| n.checked_add(6)) else {
        return false;
    };
    if data.len() <= dir_end {
        return false;
    }
    for idx in 0..count.min(MAX_CHECKED_ENTRIES) {
        let base = 6 + idx * 16;
        let entry = &data[base..base + 16];
        if entry[3] != 0 {
            return false;
        }
        let bytes_in_res = u32::from_le_bytes([entry[8], entry[9], entry[10], entry[11]]);
        let image_offset = u32::from_le_bytes([entry[12], entry[13], entry[14], entry[15]]);
        if bytes_in_res == 0
            || (image_offset as usize) < dir_end
            || image_offset.checked_add(bytes_in_res).is_none()
        {
            return false;
        }
    }
    true
}

/// Sniff a basic web raster image (PNG, JPEG, GIF, WebP) from complete magic signatures. Never
/// classifies SVG.
pub fn sniff_basic_image(data: &[u8]) -> Option<&'static str> {
    let prefix = infer_prefix(data);
    if data.starts_with(b"\x89PNG\r\n\x1a\n") {
        Some("image/png")
    } else if infer::image::is_jpeg(prefix) {
        Some("image/jpeg")
    } else if data.starts_with(b"GIF87a") || data.starts_with(b"GIF89a") {
        Some("image/gif")
    } else if infer::image::is_webp(prefix) && data.starts_with(b"RIFF") {
        // Guard `infer`'s offset-8 `"WEBP"` check so non-RIFF buffers are rejected.
        Some("image/webp")
    } else {
        None
    }
}

/// Sniff a safe raster image suitable for embedded audio cover art (PNG, JPEG, GIF, WebP, AVIF,
/// strict BMP). Never classifies SVG or ICO, and uses O(1) `ftyp` brand recognition rather than
/// walking MP4 `moov` track boxes.
pub fn sniff_cover_image(data: &[u8]) -> Option<&'static str> {
    if let Some(mime) = sniff_basic_image(data) {
        return Some(mime);
    }
    if matches!(parse_isobmff_brand(data), Some(IsobmffBrand::Avif)) {
        return Some("image/avif");
    }
    if is_valid_bmp(data) {
        return Some("image/bmp");
    }
    None
}

/// Sniff any safe raster image displayed by browsers (PNG, JPEG, GIF, WebP, AVIF, strict BMP, or
/// structurally validated ICO). Structurally recognized ISOBMFF containers take precedence over
/// ambiguous ICO matches. Never classifies SVG.
pub fn sniff_raster_image(data: &[u8]) -> Option<&'static str> {
    if let Some(mime) = sniff_cover_image(data) {
        return Some(mime);
    }
    if parse_isobmff_brand(data).is_none() && is_valid_ico(data) {
        return Some("image/x-icon");
    }
    None
}

/// Sniff a browser-displayable preview image: any safe raster image from [`sniff_raster_image`],
/// or a bounded `.svg` file (<= `svg_max` bytes) whose valid UTF-8 8 KiB prefix contains `"<svg"`.
///
/// Callers displaying `"image/svg+xml"` MUST render it strictly inside an `<img>` element where
/// scripts cannot execute.
pub fn sniff_preview_image(name: &str, data: &[u8], svg_max: usize) -> Option<&'static str> {
    if let Some(mime) = sniff_raster_image(data) {
        return Some(mime);
    }
    if data.len() <= svg_max
        && name.to_ascii_lowercase().ends_with(".svg")
        && utf8_prefix(data).is_some_and(|prefix| prefix.contains("<svg"))
    {
        return Some("image/svg+xml");
    }
    None
}

/// Sniff a media file (image, video, audio, or recognized unsupported media such as HEIF) from its
/// magic bytes and (for bounded SVG only) filename `name`.
pub fn sniff_media(name: &str, data: &[u8], svg_max: usize) -> Option<MediaKind> {
    if let Some(mime) = sniff_preview_image(name, data, svg_max) {
        return Some(MediaKind::Image(mime));
    }
    if let Some(iso) = sniff_isobmff(data) {
        return Some(iso);
    }
    if let Some(ebml) = sniff_ebml(data) {
        return Some(ebml);
    }
    let prefix = infer_prefix(data);
    if is_valid_ogg(data) {
        return Some(if ogg_has_video_bos(data) {
            MediaKind::Video("video/ogg")
        } else {
            MediaKind::Audio("audio/ogg")
        });
    }
    if is_valid_flac(data) {
        return Some(MediaKind::Audio("audio/flac"));
    }
    if infer::audio::is_wav(prefix) {
        return Some(MediaKind::Audio("audio/wav"));
    }
    if is_valid_id3v2(data) {
        if let Some(after) = after_id3v2_tag(data) {
            if is_valid_flac(after) {
                return Some(MediaKind::Audio("audio/flac"));
            }
            if is_valid_adts_frame(after) {
                return Some(MediaKind::Audio("audio/aac"));
            }
        }
        return Some(MediaKind::Audio("audio/mpeg"));
    }
    // UTF-16BE BOM (`FE FF`) is never a raw audio sync. Note `FF FE` (UTF-16LE BOM) also collides
    // with MPEG-1 Layer I with CRC, so `is_valid_mpeg_audio_frame` disambiguates `FF FE` by
    // requiring a consistent second MPEG-1 Layer I frame sync at the computed frame boundary.
    if data.starts_with(&[0xFE, 0xFF]) {
        return None;
    }
    if is_valid_adts_frame(data) {
        return Some(MediaKind::Audio("audio/aac"));
    }
    if is_valid_mpeg_audio_frame(data) {
        return Some(MediaKind::Audio("audio/mpeg"));
    }
    None
}

/// Return the slice immediately following a validated ID3v2 header + body (+ optional v2.4 footer)
/// when the complete tag lies within `data`.
fn after_id3v2_tag(data: &[u8]) -> Option<&[u8]> {
    if !is_valid_id3v2(data) {
        return None;
    }
    let version = data[3];
    let flags = data[5];
    let body_size = (usize::from(data[6]) << 21)
        | (usize::from(data[7]) << 14)
        | (usize::from(data[8]) << 7)
        | usize::from(data[9]);
    let footer = if version == 4 && (flags & 0x10) != 0 {
        10usize
    } else {
        0usize
    };
    let end = 10usize.checked_add(body_size)?.checked_add(footer)?;
    data.get(end..)
}

/// Validate an ADTS AAC frame header (12-bit sync, layer `00`, valid sampling-frequency
/// index `0..=12`, and frame length covering at least the 7-byte or 9-byte CRC header).
fn is_valid_adts_frame(data: &[u8]) -> bool {
    if data.len() < 7 {
        return false;
    }
    let b0 = data[0];
    let b1 = data[1];
    let b2 = data[2];
    let b3 = data[3];
    let b4 = data[4];
    let b5 = data[5];
    if b0 != 0xFF || (b1 & 0xF6) != 0xF0 {
        return false;
    }
    let min_header_len: u16 = if (b1 & 0x01) == 0 { 9 } else { 7 };
    if data.len() < usize::from(min_header_len) {
        return false;
    }
    let sampling_freq_index = (b2 >> 2) & 0x0F;
    if sampling_freq_index > 12 {
        return false;
    }
    let frame_len = ((u16::from(b3 & 0x03)) << 11) | (u16::from(b4) << 3) | (u16::from(b5) >> 5);
    frame_len >= min_header_len
}

/// Validate a 4-byte MPEG audio frame header (11-bit sync, non-reserved MPEG version, non-reserved
/// layer, non-0xF bitrate index, and non-0x3 sample-rate index).
///
/// For the ambiguous `FF FE` prefix shared by UTF-16LE BOMs and MPEG-1 Layer I with CRC, require a
/// valid non-free bitrate and a consistent second MPEG-1 Layer I header at the exact computed
/// frame boundary so UTF-16LE text is never misclassified while valid Layer I streams still match.
fn is_valid_mpeg_audio_frame(data: &[u8]) -> bool {
    if !is_valid_mpeg_header_bytes(data) {
        return false;
    }
    if data[0] == 0xFF && data[1] == 0xFE {
        return has_consistent_mpeg1_layer1_second_frame(data);
    }
    true
}

fn is_valid_mpeg_header_bytes(data: &[u8]) -> bool {
    if data.len() < 4 {
        return false;
    }
    let b0 = data[0];
    let b1 = data[1];
    let b2 = data[2];
    let version = (b1 >> 3) & 0x03;
    let layer = (b1 >> 1) & 0x03;
    let bitrate_index = (b2 >> 4) & 0x0F;
    let sample_rate_index = (b2 >> 2) & 0x03;
    b0 == 0xFF
        && (b1 & 0xE0) == 0xE0
        && version != 0x01
        && layer != 0x00
        && bitrate_index != 0x0F
        && sample_rate_index != 0x03
}

fn has_consistent_mpeg1_layer1_second_frame(data: &[u8]) -> bool {
    const LAYER1_BITRATES_KBPS: [usize; 14] = [
        32, 64, 96, 128, 160, 192, 224, 256, 288, 320, 352, 384, 416, 448,
    ];
    const MPEG1_SAMPLE_RATES: [usize; 3] = [44_100, 48_000, 32_000];
    let b2 = data[2];
    let bitrate_index = usize::from((b2 >> 4) & 0x0F);
    let sample_rate_index = usize::from((b2 >> 2) & 0x03);
    let padding = usize::from((b2 >> 1) & 0x01);
    if !(1..=14).contains(&bitrate_index) || sample_rate_index >= MPEG1_SAMPLE_RATES.len() {
        return false;
    }
    let bitrate_bps = LAYER1_BITRATES_KBPS[bitrate_index - 1] * 1_000;
    let sample_rate = MPEG1_SAMPLE_RATES[sample_rate_index];
    let frame_bytes = (12 * bitrate_bps / sample_rate + padding) * 4;
    let Some(next_frame) = data.get(frame_bytes..) else {
        return false;
    };
    is_valid_mpeg_header_bytes(next_frame)
        && ((next_frame[1] >> 3) & 0x03) == 0x03
        && ((next_frame[1] >> 1) & 0x03) == 0x03
}

/// Iterative Zstandard frame detector (standard magic `0xFD2FB528` plus bounded skippable-frame
/// walking with overflow-checked `usize` arithmetic, avoiding `infer::archive::is_zst`'s unchecked
/// `8 + data_len` wrap and recursion on 32-bit `wasm32`).
fn is_valid_zstd(mut buf: &[u8]) -> bool {
    const ZSTD_MAGIC: &[u8; 4] = &[0x28, 0xB5, 0x2F, 0xFD];
    const ZSTD_SKIP_START: u32 = 0x184D_2A50;
    const ZSTD_SKIP_MASK: u32 = 0xFFFF_FFF0;
    const MAX_SKIPPABLE_FRAMES: usize = 64;

    for _ in 0..=MAX_SKIPPABLE_FRAMES {
        if buf.starts_with(ZSTD_MAGIC) {
            return true;
        }
        if buf.len() < 8 {
            return false;
        }
        let magic = u32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]);
        if (magic & ZSTD_SKIP_MASK) != ZSTD_SKIP_START {
            return false;
        }
        let Ok(data_len) = usize::try_from(u32::from_le_bytes([buf[4], buf[5], buf[6], buf[7]]))
        else {
            return false;
        };
        let Some(next_offset) = 8usize.checked_add(data_len) else {
            return false;
        };
        let Some(rest) = buf.get(next_offset..) else {
            return false;
        };
        buf = rest;
    }
    false
}

/// Sniff an archive container from its magic bytes using targeted [`infer::archive`] matchers
/// (avoiding global matcher shadowing and unsafe recursive Zstd/LZ4 matchers).
pub fn sniff_archive(data: &[u8]) -> Option<ArchiveKind> {
    if data.starts_with(b"PK\x03\x04") || data.starts_with(b"PK\x05\x06") {
        return Some(ArchiveKind::Zip);
    }
    let prefix = infer_prefix(data);
    if infer::archive::is_gz(prefix) || data.starts_with(&[0x1F, 0x8B]) {
        return Some(ArchiveKind::Gzip);
    }
    if infer::archive::is_tar(prefix) {
        return Some(ArchiveKind::Tar);
    }
    if infer::archive::is_7z(prefix)
        || infer::archive::is_rar(prefix)
        || data.starts_with(b"Rar!\x1A\x07")
        || infer::archive::is_xz(prefix)
        || infer::archive::is_bz2(prefix)
        // Pass the full borrowed slice to `is_valid_zstd` (independently bounded to 64 skippable
        // frames with checked offsets) so skippable-frame chains ending at or past byte 512 are
        // still detected cleanly (`Round 8b #16`).
        || is_valid_zstd(data)
    {
        return Some(ArchiveKind::Other);
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    const TEST_SVG_MAX: usize = 2 << 20;

    fn valid_bmp_info(width: i32, height: i32, planes: u16, bpp: u16) -> Vec<u8> {
        let mut bmp = vec![0u8; 58];
        bmp[0..2].copy_from_slice(b"BM");
        bmp[2..6].copy_from_slice(&58u32.to_le_bytes());
        bmp[10..14].copy_from_slice(&54u32.to_le_bytes());
        bmp[14..18].copy_from_slice(&40u32.to_le_bytes());
        bmp[18..22].copy_from_slice(&width.to_le_bytes());
        bmp[22..26].copy_from_slice(&height.to_le_bytes());
        bmp[26..28].copy_from_slice(&planes.to_le_bytes());
        bmp[28..30].copy_from_slice(&bpp.to_le_bytes());
        bmp
    }

    fn valid_bmp_core(width: u16, height: u16, planes: u16, bpp: u16) -> Vec<u8> {
        let mut bmp = vec![0u8; 30];
        bmp[0..2].copy_from_slice(b"BM");
        bmp[2..6].copy_from_slice(&30u32.to_le_bytes());
        bmp[10..14].copy_from_slice(&26u32.to_le_bytes());
        bmp[14..18].copy_from_slice(&12u32.to_le_bytes());
        bmp[18..20].copy_from_slice(&width.to_le_bytes());
        bmp[20..22].copy_from_slice(&height.to_le_bytes());
        bmp[22..24].copy_from_slice(&planes.to_le_bytes());
        bmp[24..26].copy_from_slice(&bpp.to_le_bytes());
        bmp
    }

    fn minimal_ogg(payload: &[u8]) -> Vec<u8> {
        let mut ogg = Vec::with_capacity(28 + payload.len());
        ogg.extend_from_slice(b"OggS");
        ogg.push(0); // version
        ogg.push(0x02); // BOS
        ogg.extend_from_slice(&[0u8; 8]); // granule
        ogg.extend_from_slice(&1u32.to_le_bytes()); // serial
        ogg.extend_from_slice(&0u32.to_le_bytes()); // sequence
        ogg.extend_from_slice(&0u32.to_le_bytes()); // crc
        ogg.push(1); // 1 segment
        ogg.push(payload.len() as u8);
        ogg.extend_from_slice(payload);
        ogg
    }

    fn minimal_flac() -> Vec<u8> {
        let mut flac = vec![0u8; 42];
        flac[0..4].copy_from_slice(b"fLaC");
        flac[4] = 0x80; // last metadata block, type 0 = STREAMINFO
        flac[5..8].copy_from_slice(&[0, 0, 34]);
        flac
    }

    #[test]
    fn sniffs_supported_raster_images_and_rejects_svg_and_false_positives() {
        assert_eq!(
            sniff_basic_image(b"\x89PNG\r\n\x1a\n...."),
            Some("image/png")
        );
        assert_eq!(
            sniff_basic_image(b"\xFF\xD8\xFF\xE0...."),
            Some("image/jpeg")
        );
        assert_eq!(sniff_basic_image(b"GIF89a...."), Some("image/gif"));
        assert_eq!(sniff_basic_image(b"GIF87a...."), Some("image/gif"));
        assert_eq!(sniff_basic_image(b"RIFF\x24\0\0\0WEBP"), Some("image/webp"));

        // Plain-text / forged / truncated prefixes must NOT false-positive.
        assert_eq!(sniff_basic_image(b"GIF image documentation"), None);
        assert_eq!(sniff_basic_image(b"GIF8 plain text note"), None);
        assert_eq!(sniff_basic_image(b"\x89PNG"), None);
        assert_eq!(sniff_basic_image(b"\x89PNGxxxx"), None);
        assert_eq!(sniff_basic_image(b"12345678WEBP trailing"), None);

        // Cover & raster image sniffing include AVIF & strict BMP (and ICO for raster only).
        let avif = b"\0\0\0\x1cftypavif\0\0\0\0";
        assert_eq!(sniff_basic_image(avif), None);
        assert_eq!(sniff_cover_image(avif), Some("image/avif"));
        assert_eq!(sniff_raster_image(avif), Some("image/avif"));

        // `mif1` with `avif` compatible brand is AVIF.
        let mut mif1_avif = Vec::new();
        mif1_avif.extend_from_slice(&24u32.to_be_bytes());
        mif1_avif.extend_from_slice(b"ftypmif1\0\0\0\0avif\0\0\0\0");
        assert_eq!(sniff_cover_image(&mif1_avif), Some("image/avif"));

        let build_ico = |count: u16| -> Vec<u8> {
            let dir_end = 6u32 + u32::from(count) * 16;
            let payload_len = usize::from(count) * 4;
            let mut out = Vec::with_capacity(dir_end as usize + payload_len);
            out.extend_from_slice(&[0x00, 0x00, 0x01, 0x00]);
            out.extend_from_slice(&count.to_le_bytes());
            for i in 0..count {
                out.extend_from_slice(&[16, 16, 0, 0]); // w, h, colors, reserved=0
                out.extend_from_slice(&1u16.to_le_bytes()); // planes
                out.extend_from_slice(&32u16.to_le_bytes()); // bpp
                out.extend_from_slice(&4u32.to_le_bytes()); // bytes_in_res
                out.extend_from_slice(&(dir_end + u32::from(i) * 4).to_le_bytes());
            }
            out.resize(dir_end as usize + payload_len, 0);
            out
        };
        let ico = build_ico(1);
        assert_eq!(sniff_cover_image(&ico), None);
        assert_eq!(sniff_raster_image(&ico), Some("image/x-icon"));
        // Directory-only stub (zero payload bytes after directory) is rejected.
        assert_eq!(sniff_raster_image(&ico[..22]), None);
        // R35-P3-6: 256-image ICO has little-endian count `0x0100` (low byte 0, high byte 1).
        let ico_256 = build_ico(256);
        assert_eq!(sniff_cover_image(&ico_256), None);
        assert_eq!(sniff_raster_image(&ico_256), Some("image/x-icon"));
        // Prefix containing the full directory + partial payload stays sniffable.
        assert_eq!(
            sniff_raster_image(&ico_256[..6 + 256 * 16 + 4]),
            Some("image/x-icon")
        );
        // Truncated 8-byte stub and zero-count ICO are rejected.
        assert_eq!(
            sniff_raster_image(b"\x00\x00\x01\x00\x01\x00\x10\x10"),
            None
        );
        assert_eq!(
            sniff_raster_image(b"\x00\x00\x01\x00\x00\x00\x10\x10"),
            None
        );
        assert_eq!(sniff_raster_image(b"\x00\x00\x01\x00\x00\x00"), None);
        assert_eq!(sniff_raster_image(b"\x00\x00\x01\x00\x01"), None);

        // A 256-byte ISOBMFF `ftyp` box starts with `[0, 0, 1, 0, 'f', 't']` (same 4-byte prefix
        // as ICO); ISOBMFF precedence + ICO directory validation must classify it as MP4, not ICO.
        let mut mp4_256_ftyp = Vec::with_capacity(256);
        mp4_256_ftyp.extend_from_slice(&256u32.to_be_bytes());
        mp4_256_ftyp.extend_from_slice(b"ftypisom\0\0\0\0");
        while mp4_256_ftyp.len() < 256 {
            mp4_256_ftyp.extend_from_slice(b"isom");
        }
        assert_eq!(sniff_raster_image(&mp4_256_ftyp), None);
        assert_eq!(
            sniff_media("video.mp4", &mp4_256_ftyp, TEST_SVG_MAX),
            Some(MediaKind::Video("video/mp4"))
        );

        // SVG MUST NEVER be classified as a raster/basic/cover image.
        let svg = b"<?xml version=\"1.0\"?><svg xmlns=\"http://www.w3.org/2000/svg\"></svg>";
        assert_eq!(sniff_basic_image(svg), None);
        assert_eq!(sniff_cover_image(svg), None);
        assert_eq!(sniff_raster_image(svg), None);
        assert_eq!(sniff_preview_image("icon.txt", svg, TEST_SVG_MAX), None);
        assert_eq!(
            sniff_preview_image("icon.SVG", svg, TEST_SVG_MAX),
            Some("image/svg+xml")
        );
        assert_eq!(sniff_preview_image("icon.svg", svg, svg.len() - 1), None);
    }

    #[test]
    fn bmp_strict_validation_checks_dib_dimensions_planes_bpp_and_bounds() {
        // Valid bottom-up and top-down BITMAPINFOHEADER and OS/2 BITMAPCOREHEADER.
        assert!(is_valid_bmp(&valid_bmp_info(1, 1, 1, 24)));
        assert!(is_valid_bmp(&valid_bmp_info(16, -16, 1, 32)));
        assert!(is_valid_bmp(&valid_bmp_core(4, 4, 1, 8)));

        // Short / plain text / malformed headers rejected.
        assert!(!is_valid_bmp(b"BM"));
        assert!(!is_valid_bmp(
            b"BM is an abbreviation in a plain text file exceeding 54 bytes."
        ));
        assert!(!is_valid_bmp(&valid_bmp_info(0, 1, 1, 24)));
        assert!(!is_valid_bmp(&valid_bmp_info(-1, 1, 1, 24)));
        assert!(!is_valid_bmp(&valid_bmp_info(1, 0, 1, 24)));
        assert!(!is_valid_bmp(&valid_bmp_info(1, i32::MIN, 1, 24)));
        assert!(!is_valid_bmp(&valid_bmp_info(1, 1, 0, 24)));
        assert!(!is_valid_bmp(&valid_bmp_info(1, 1, 2, 24)));
        assert!(!is_valid_bmp(&valid_bmp_info(1, 1, 1, 0)));
        assert!(!is_valid_bmp(&valid_bmp_info(1, 1, 1, 15)));
        assert!(!is_valid_bmp(&valid_bmp_core(0, 4, 1, 8)));
        assert!(!is_valid_bmp(&valid_bmp_core(4, 0, 1, 8)));
        assert!(!is_valid_bmp(&valid_bmp_core(4, 4, 0, 8)));

        // Non-zero reserved bytes, bad DIB size, and out-of-range pixel offset rejected.
        let mut bad_reserved = valid_bmp_info(1, 1, 1, 24);
        bad_reserved[6] = 1;
        assert!(!is_valid_bmp(&bad_reserved));

        let mut bad_dib = valid_bmp_info(1, 1, 1, 24);
        bad_dib[14..18].copy_from_slice(&99u32.to_le_bytes());
        assert!(!is_valid_bmp(&bad_dib));

        let mut bad_offset = valid_bmp_info(1, 1, 1, 24);
        bad_offset[10..14].copy_from_slice(&20u32.to_le_bytes());
        assert!(!is_valid_bmp(&bad_offset));

        let mut offset_gt_size = valid_bmp_info(1, 1, 1, 24);
        offset_gt_size[10..14].copy_from_slice(&100u32.to_le_bytes());
        assert!(!is_valid_bmp(&offset_gt_size));
    }

    #[test]
    fn isobmff_discriminates_mp4_mov_m4a_avif_and_heif() {
        assert_eq!(
            sniff_media("a", b"\0\0\0\x1cftypavif\0\0\0\0", TEST_SVG_MAX),
            Some(MediaKind::Image("image/avif"))
        );
        assert_eq!(
            sniff_media("a", b"\0\0\0\x1cftypavis\0\0\0\0", TEST_SVG_MAX),
            Some(MediaKind::Image("image/avif"))
        );
        assert_eq!(
            sniff_media("clip", b"\0\0\0\x14ftypqt  \0\0\0\0", TEST_SVG_MAX),
            Some(MediaKind::Video("video/quicktime"))
        );
        for brand in [b"M4A ", b"M4B ", b"M4P "] {
            let mut buf = b"\0\0\0\x14ftyp".to_vec();
            buf.extend_from_slice(brand);
            buf.extend_from_slice(&[0; 4]);
            assert_eq!(
                sniff_media("voice", &buf, TEST_SVG_MAX),
                Some(MediaKind::Audio("audio/mp4"))
            );
        }
        for brand in [
            b"heic", b"heix", b"hevc", b"hevx", b"heim", b"heis", b"hevm", b"hevs", b"mif1",
            b"msf1",
        ] {
            let mut buf = b"\0\0\0\x18ftyp".to_vec();
            buf.extend_from_slice(brand);
            buf.extend_from_slice(&[0; 4]);
            assert_eq!(
                sniff_media("photo.heic", &buf, TEST_SVG_MAX),
                Some(MediaKind::Unsupported),
                "HEIF brand {brand:?} must be Unsupported"
            );
        }
        assert_eq!(
            sniff_media("v.mp4", b"\0\0\0\x18ftypisom\0\0\0\0", TEST_SVG_MAX),
            Some(MediaKind::Video("video/mp4"))
        );
        assert_eq!(
            sniff_media("v.mp4", b"\0\0\0\x18ftypmp42\0\0\0\0", TEST_SVG_MAX),
            Some(MediaKind::Video("video/mp4"))
        );
        // R39-P3-4: Audio-only M4A/M4B/M4P using `isom` major brand + compatible audio brand.
        for compat_brand in [b"M4A ", b"M4B ", b"M4P "] {
            let mut buf = b"\0\0\0\x1cftypisom\0\0\x02\0isomiso2".to_vec();
            buf.extend_from_slice(compat_brand);
            assert_eq!(
                sniff_media("track.m4a", &buf, TEST_SVG_MAX),
                Some(MediaKind::Audio("audio/mp4")),
                "compatible brand {compat_brand:?} inside ftyp must classify as audio/mp4"
            );
        }
        // Extended 64-bit `ftyp` box (`size == 1`) with `isom` major + `M4A ` compatible brand.
        let mut ext_ftyp = Vec::new();
        ext_ftyp.extend_from_slice(&1u32.to_be_bytes());
        ext_ftyp.extend_from_slice(b"ftyp");
        ext_ftyp.extend_from_slice(&32u64.to_be_bytes());
        ext_ftyp.extend_from_slice(b"isom");
        ext_ftyp.extend_from_slice(&0u32.to_be_bytes());
        ext_ftyp.extend_from_slice(b"iso2M4A ");
        assert_eq!(
            sniff_media("track_ext.m4a", &ext_ftyp, TEST_SVG_MAX),
            Some(MediaKind::Audio("audio/mp4"))
        );
        // `M4A ` appearing AFTER the declared `ftyp` box boundary must NOT affect classification.
        let mut past_ftyp = b"\0\0\0\x14ftypisom\0\0\x02\0isom".to_vec();
        past_ftyp.extend_from_slice(b"\0\0\0\x10mdatM4A ");
        assert_eq!(
            sniff_media("video.mp4", &past_ftyp, TEST_SVG_MAX),
            Some(MediaKind::Video("video/mp4"))
        );
        // R40-P3-2: Declared `ftyp` box sizes smaller than minimum header + major + minor must be
        // rejected instead of reading major brand bytes past the declared box boundary.
        assert_eq!(
            sniff_media("short8.m4a", b"\0\0\0\x08ftypM4A \0\0\0\0", TEST_SVG_MAX),
            None
        );
        assert_eq!(
            sniff_media("short12.mp4", b"\0\0\0\x0cftypisom\0\0\0\0", TEST_SVG_MAX),
            None
        );
        let mut short_ext = Vec::new();
        short_ext.extend_from_slice(&1u32.to_be_bytes());
        short_ext.extend_from_slice(b"ftyp");
        short_ext.extend_from_slice(&16u64.to_be_bytes());
        short_ext.extend_from_slice(b"M4A \0\0\0\0");
        assert_eq!(sniff_media("short_ext.m4a", &short_ext, TEST_SVG_MAX), None);
        // R41-P3-5: Complete `ftyp` boxes missing the 4-byte minor version must be rejected.
        assert_eq!(
            sniff_media("missing_minor.m4a", b"\0\0\0\0ftypM4A ", TEST_SVG_MAX),
            None
        );
        let mut ext_missing_minor = Vec::new();
        ext_missing_minor.extend_from_slice(&1u32.to_be_bytes());
        ext_missing_minor.extend_from_slice(b"ftyp");
        ext_missing_minor.extend_from_slice(&24u64.to_be_bytes());
        ext_missing_minor.extend_from_slice(b"M4A ");
        assert_eq!(
            sniff_media("ext_missing_minor.m4a", &ext_missing_minor, TEST_SVG_MAX),
            None
        );
        // R42-P3-8: Compatible brands are 4-byte entries; unaligned declared `ftyp` sizes must be
        // rejected while truncated prefixes with a valid 4-byte-aligned declared size still match.
        assert_eq!(
            sniff_media(
                "odd_size_17.m4a",
                b"\0\0\0\x11ftypM4A \0\0\0\0x",
                TEST_SVG_MAX
            ),
            None
        );
        assert_eq!(
            sniff_media(
                "odd_size_18.mp4",
                b"\0\0\0\x12ftypisom\0\0\0\0xx",
                TEST_SVG_MAX
            ),
            None
        );
        let mut ext_odd = Vec::new();
        ext_odd.extend_from_slice(&1u32.to_be_bytes());
        ext_odd.extend_from_slice(b"ftyp");
        ext_odd.extend_from_slice(&25u64.to_be_bytes());
        ext_odd.extend_from_slice(b"M4A \0\0\0\0x");
        assert_eq!(sniff_media("ext_odd.m4a", &ext_odd, TEST_SVG_MAX), None);
        assert_eq!(
            sniff_media(
                "partial_aligned.m4a",
                b"\0\0\0\x1cftypM4A \0\0\0\0is",
                TEST_SVG_MAX
            ),
            Some(MediaKind::Audio("audio/mp4"))
        );
        // R45-P3-7: HEIC still images with `isom` major brand and `mif1`/`heic`/`miaf` compatible
        // brands must classify as `Unsupported` instead of falling through to `video/mp4`, while
        // AVIF with `isom` + `mif1` + `avif` still classifies as `image/avif`.
        let mut isom_heic = Vec::new();
        isom_heic.extend_from_slice(&28u32.to_be_bytes());
        isom_heic.extend_from_slice(b"ftypisom\0\0\0\0mif1heicmiaf");
        assert_eq!(
            sniff_media("photo.heic", &isom_heic, TEST_SVG_MAX),
            Some(MediaKind::Unsupported)
        );
        let mut isom_avif = Vec::new();
        isom_avif.extend_from_slice(&28u32.to_be_bytes());
        isom_avif.extend_from_slice(b"ftypisom\0\0\0\0mif1avifmiaf");
        assert_eq!(
            sniff_media("photo.avif", &isom_avif, TEST_SVG_MAX),
            Some(MediaKind::Image("image/avif"))
        );
        // Plain text starting with "M4A " or containing "moov"/"mdat" must not false-positive.
        assert_eq!(
            sniff_media("notes.txt", b"M4A audio format description", TEST_SVG_MAX),
            None
        );
        assert_eq!(
            sniff_media("notes.txt", b"xxxxmoovyyyyyyyyyyyyyyyy", TEST_SVG_MAX),
            None
        );
    }

    #[test]
    fn sniffs_audio_video_pdf_and_archives_without_text_false_positives() {
        assert_eq!(
            sniff_media("clip", b"\x1a\x45\xdf\xa3....webm", TEST_SVG_MAX),
            Some(MediaKind::Video("video/webm"))
        );
        assert_eq!(
            sniff_media("clip", b"\x1a\x45\xdf\xa3....matroska", TEST_SVG_MAX),
            Some(MediaKind::Video("video/x-matroska"))
        );
        assert_eq!(
            sniff_media("a.opus", &minimal_ogg(b"OpusHead"), TEST_SVG_MAX),
            Some(MediaKind::Audio("audio/ogg"))
        );
        assert_eq!(
            sniff_media("v.ogv", &minimal_ogg(b"\x80theora"), TEST_SVG_MAX),
            Some(MediaKind::Video("video/ogg"))
        );
        assert_eq!(
            sniff_media("track", &minimal_flac(), TEST_SVG_MAX),
            Some(MediaKind::Audio("audio/flac"))
        );
        assert_eq!(
            sniff_media("sound", b"RIFF\x24\0\0\0WAVEfmt ", TEST_SVG_MAX),
            Some(MediaKind::Audio("audio/wav"))
        );
        assert_eq!(
            sniff_media("song", b"ID3\x04\0\0\0\0\0\x10", TEST_SVG_MAX),
            Some(MediaKind::Audio("audio/mpeg"))
        );
        assert_eq!(
            sniff_media(
                "raw.aac",
                &[0xFF, 0xF1, 0x50, 0x80, 0x00, 0xFF, 0xFC],
                TEST_SVG_MAX
            ),
            Some(MediaKind::Audio("audio/aac"))
        );
        // Truncated 4-byte ADTS stub lacks frame length fields and is rejected.
        assert_eq!(
            sniff_media("raw.aac", &[0xFF, 0xF1, 0x50, 0x80], TEST_SVG_MAX),
            None
        );
        assert_eq!(
            sniff_media("raw.mp3", &[0xFF, 0xFB, 0x90, 0x00], TEST_SVG_MAX),
            Some(MediaKind::Audio("audio/mpeg"))
        );

        // Plain-text false positives rejected for ID3, Ogg, FLAC.
        assert_eq!(
            sniff_media("t.txt", b"ID3 tags store audio metadata.", TEST_SVG_MAX),
            None
        );
        assert_eq!(
            sniff_media(
                "t.txt",
                b"OggS is the page capture pattern of Ogg.",
                TEST_SVG_MAX
            ),
            None
        );
        assert_eq!(
            sniff_media(
                "t.txt",
                b"fLaC is a lossless audio codec with 34-byte STREAMINFO headers.",
                TEST_SVG_MAX
            ),
            None
        );
        assert!(!is_valid_id3v2(b"ID3\x04\0\x01\0\0\0\x10"));
        assert!(!is_valid_id3v2(b"ID3\x04\0\0\x80\0\0\x10"));

        // PDF requires "%PDF-".
        assert!(is_pdf(b"%PDF-1.7\n"));
        assert!(!is_pdf(b"%PDF without dash"));

        // Archives.
        assert_eq!(sniff_archive(b"PK\x03\x04...."), Some(ArchiveKind::Zip));
        assert_eq!(sniff_archive(b"PK\x05\x06...."), Some(ArchiveKind::Zip));
        assert_eq!(sniff_archive(b"\x1F\x8B\x08\0"), Some(ArchiveKind::Gzip));
        let mut tar = vec![0u8; 300];
        tar[257..262].copy_from_slice(b"ustar");
        assert_eq!(sniff_archive(&tar), Some(ArchiveKind::Tar));
        assert_eq!(
            sniff_archive(b"7z\xBC\xAF\x27\x1C...."),
            Some(ArchiveKind::Other)
        );
        assert_eq!(
            sniff_archive(b"Rar!\x1A\x07\x01\x00"),
            Some(ArchiveKind::Other)
        );
        assert_eq!(sniff_archive(b"\xFD7zXZ\x00...."), Some(ArchiveKind::Other));
        assert_eq!(sniff_archive(b"BZh91AY&SY"), Some(ArchiveKind::Other));
        assert_eq!(
            sniff_archive(b"\x28\xB5\x2F\xFD...."),
            Some(ArchiveKind::Other)
        );
        // Non-archive infer MatcherType::Archive entries (RTF, PostScript, SQLite) are not archives.
        assert_eq!(sniff_archive(b"{\\rtf1\\ansi hello}"), None);
        assert_eq!(sniff_archive(b"%!PS-Adobe-3.0"), None);
        assert_eq!(sniff_archive(b"SQLite format 3\0"), None);

        // Deeply chained Zstd skippable frames and 32-bit `8 + data_len` overflow payloads must
        // never panic or recurse unboundedly, while valid skippable + Zstd frames still match.
        let zstd_skip_bomb = b"\x50\x2A\x4D\x18\x00\x00\x00\x00".repeat(4096);
        assert_eq!(sniff_archive(&zstd_skip_bomb), None);
        for overflow_payload in [
            b"\x50\x2A\x4D\x18\xF8\xFF\xFF\xFF".as_slice(),
            b"\x50\x2A\x4D\x18\xFF\xFF\xFF\xFF".as_slice(),
        ] {
            assert_eq!(sniff_basic_image(overflow_payload), None);
            assert_eq!(
                sniff_media("probe.bin", overflow_payload, TEST_SVG_MAX),
                None
            );
            assert_eq!(sniff_archive(overflow_payload), None);
        }
        assert_eq!(
            sniff_archive(b"\x50\x2A\x4D\x18\x02\x00\x00\x00ab\x28\xB5\x2F\xFD"),
            Some(ArchiveKind::Other)
        );

        // Archive headers whose bytes 8..12 contain "WEBP" or 12..16 contain "mdat" must not be
        // shadowed by image/video matchers.
        for magic in [
            b"7z\xBC\xAF\x27\x1C\x00\x04".as_slice(),
            b"BZh91AY&".as_slice(),
            b"\xFD7zXZ\x00\x00\x04".as_slice(),
            b"\x28\xB5\x2F\xFD\x00\x00\x00\x00".as_slice(),
            b"Rar!\x1A\x07\x01\x00".as_slice(),
        ] {
            let mut shadowed = magic.to_vec();
            shadowed.extend_from_slice(b"WEBPmdat");
            assert_eq!(
                sniff_archive(&shadowed),
                Some(ArchiveKind::Other),
                "archive with embedded WEBP/mdat must not be shadowed: {magic:?}"
            );
        }
    }

    #[test]
    fn mime_parsing_and_stream_validation_handle_params_case_and_malformed_inputs() {
        assert_eq!(
            mime_essence("  TEXT/PLAIN; charset=UTF-8  ").as_deref(),
            Some("text/plain")
        );
        assert_eq!(
            mime_essence("application/pdf; name=report.pdf").as_deref(),
            Some("application/pdf")
        );
        assert_eq!(
            mime_essence(r#"video/mp4; codecs="avc1.42E01E""#).as_deref(),
            Some("video/mp4")
        );
        // RFC 9110 §5.6.6: OWS before `;` and quoted empty values are accepted; empty unquoted
        // terminal parameter values and whitespace around `=` are rejected.
        assert_eq!(
            mime_essence("audio/mp4 ; codecs=mp4a.40.2").as_deref(),
            Some("audio/mp4")
        );
        assert_eq!(
            mime_essence(r#"audio/mp4 ; codecs="a ; b" ; profile=2"#).as_deref(),
            Some("audio/mp4")
        );
        assert_eq!(
            mime_essence(r#"audio/mp4; codecs="""#).as_deref(),
            Some("audio/mp4")
        );
        assert_eq!(
            mime_essence(r#"audio/mp4; codecs="a\"b"; profile=2"#).as_deref(),
            Some("audio/mp4")
        );
        assert_eq!(
            parse_mime(r#"audio/mp4; codecs="a\"b"; profile=2"#)
                .and_then(|m| m.get_param("profile").map(|v| v.as_str().to_string()))
                .as_deref(),
            Some("2")
        );
        // Representable RFC 9110 §5.6.4 quoted-pairs are unescaped for `mime` accessors.
        let unescaped = parse_mime(r#"audio/mp4; p="a\;b"; q="a\\b""#).expect("valid quoted-pair");
        assert_eq!(unescaped.get_param("p").map(|v| v.as_str()), Some("a;b"));
        assert_eq!(unescaped.get_param("q").map(|v| v.as_str()), Some(r"a\b"));
        assert_eq!(
            mime_essence("audio/mp4; codecs=\"a\tb\"; ; ").as_deref(),
            Some("audio/mp4")
        );
        assert_eq!(mime_essence(r#"audio/mp4; codecs="a;b"extra"#), None);
        assert_eq!(mime_essence(r#"audio/mp4; codecs="unterminated\"#), None);
        assert_eq!(mime_essence("audio/mp4; codecs="), None);
        assert_eq!(mime_essence("audio/mp4; codecs= ; profile=2"), None);
        assert_eq!(mime_essence("audio/mp4; codecs = mp4a"), None);
        assert_eq!(
            stream_media_mime("audio/mp4 ; codecs=mp4a.40.2"),
            "audio/mp4"
        );
        assert_eq!(
            stream_media_mime("audio/mp4; codecs="),
            "application/octet-stream"
        );

        assert_eq!(mime_essence(""), None);
        assert_eq!(mime_essence("not-a-mime"), None);
        assert_eq!(mime_essence("video/mp4; badparam"), None);
        assert_eq!(mime_essence("video/mp4\r\nX-Injected: 1"), None);
        assert_eq!(mime_essence("video/mp4; codecs=\"a\r\nX-Bad: 1\""), None);

        assert_eq!(stream_media_mime("VIDEO/MP4"), "video/mp4");
        assert_eq!(stream_media_mime("audio/x-matroska"), "audio/x-matroska");
        assert_eq!(
            stream_media_mime("audio/vnd.wave+pcm"),
            "audio/vnd.wave+pcm"
        );
        assert_eq!(stream_media_mime("video/mp4; codecs=avc1"), "video/mp4");
        assert_eq!(stream_media_mime("audio/webm; codecs=opus"), "audio/webm");
        assert_eq!(
            stream_media_mime(r#"video/mp4; codecs="avc1.42E01E, mp4a.40.2""#),
            "video/mp4"
        );
        for rejected in [
            "",
            "video/",
            "audio/",
            "video/a/b",
            "video/mp4!bad",
            "audio/demo+x_y",
            "video/mp4+bad_suffix",
            "audio/demo+bad!suffix",
            "audio/x_custom",
            "text/html",
            "text/html; codecs=avc1",
            "image/svg+xml",
            "application/javascript",
            "video/mp4; badparam",
            "video/mp4; codecs=\"unterminated",
            "video/mp4; codecs=\"a\r\nX-Bad: 1\"",
            "video/mp4\0",
        ] {
            assert_eq!(
                stream_media_mime(rejected),
                "application/octet-stream",
                "expected fallback for {rejected:?}"
            );
        }
    }

    #[test]
    fn r46_mp4_track_handlers_and_multiplexed_ogg_bos_classification() {
        fn mp4_box(box_type: &[u8; 4], payload: &[u8]) -> Vec<u8> {
            let mut out = Vec::with_capacity(8 + payload.len());
            out.extend_from_slice(&((8 + payload.len()) as u32).to_be_bytes());
            out.extend_from_slice(box_type);
            out.extend_from_slice(payload);
            out
        }
        fn hdlr_box(handler_type: &[u8; 4]) -> Vec<u8> {
            let mut payload = Vec::with_capacity(25);
            payload.extend_from_slice(&[0u8; 4]); // version + flags
            payload.extend_from_slice(&[0u8; 4]); // pre_defined
            payload.extend_from_slice(handler_type);
            payload.extend_from_slice(&[0u8; 12]); // reserved
            payload.push(0); // null-terminated name
            mp4_box(b"hdlr", &payload)
        }
        fn trak_box(handler_type: &[u8; 4]) -> Vec<u8> {
            let mdia = mp4_box(b"mdia", &hdlr_box(handler_type));
            mp4_box(b"trak", &mdia)
        }

        // 1. R46-P3-7: FFmpeg-style AAC-only MP4 with generic `isom`/`iso6`/`iso2`/`mp41` brands
        //    and `moov/trak/mdia/hdlr("soun")` after `mdat` MUST classify as `audio/mp4`.
        let mut ftyp_payload = Vec::new();
        ftyp_payload.extend_from_slice(b"isom");
        ftyp_payload.extend_from_slice(&512u32.to_be_bytes());
        ftyp_payload.extend_from_slice(b"isomiso6iso2mp41");
        let ftyp = mp4_box(b"ftyp", &ftyp_payload);
        let mdat = mp4_box(b"mdat", &[0xAAu8; 32]);

        let mut audio_only_mp4 = ftyp.clone();
        audio_only_mp4.extend_from_slice(&mdat);
        audio_only_mp4.extend_from_slice(&mp4_box(b"moov", &trak_box(b"soun")));
        assert_eq!(
            sniff_media("voice.mp4", &audio_only_mp4, TEST_SVG_MAX),
            Some(MediaKind::Audio("audio/mp4"))
        );

        // Mixed `soun` + `vide` tracks MUST still classify as `video/mp4`.
        let mut moov_mixed = trak_box(b"soun");
        moov_mixed.extend_from_slice(&trak_box(b"vide"));
        let mut av_mp4 = ftyp;
        av_mp4.extend_from_slice(&mdat);
        av_mp4.extend_from_slice(&mp4_box(b"moov", &moov_mixed));
        assert_eq!(
            sniff_media("clip.mp4", &av_mp4, TEST_SVG_MAX),
            Some(MediaKind::Video("video/mp4"))
        );

        // 2. R46-P3-8: Vorbis-first multiplexed Ogg Theora where `\x80theora` starts past byte 64
        //    MUST classify as `video/ogg`, while a non-BOS comment packet containing `"theora"`
        //    after an audio BOS page MUST remain `audio/ogg`.
        let mut vorbis_id = Vec::from(b"\x01vorbis".as_slice());
        vorbis_id.resize(30, 0);
        let mut theora_id = Vec::from(b"\x80theora".as_slice());
        theora_id.resize(42, 0);
        let mut vorbis_then_theora = minimal_ogg(&vorbis_id);
        let theora_page_offset = vorbis_then_theora.len();
        assert!(
            theora_page_offset + 28 > 64,
            "second BOS packet payload must start past the old 64-byte window"
        );
        vorbis_then_theora.extend_from_slice(&minimal_ogg(&theora_id));
        assert_eq!(
            sniff_media("mux.ogv", &vorbis_then_theora, TEST_SVG_MAX),
            Some(MediaKind::Video("video/ogg"))
        );

        let mut vorbis_with_non_bos_comment = minimal_ogg(&vorbis_id);
        let mut comment_page = minimal_ogg(b"\x80theora-mentioned-in-comment");
        comment_page[5] = 0x00; // non-BOS continuation/comment page
        vorbis_with_non_bos_comment.extend_from_slice(&comment_page);
        assert_eq!(
            sniff_media("song.ogg", &vorbis_with_non_bos_comment, TEST_SVG_MAX),
            Some(MediaKind::Audio("audio/ogg"))
        );
    }

    #[test]
    fn r47_mp4_and_ogg_scan_budget_exhaustion_fails_safe_to_video() {
        fn mp4_box(box_type: &[u8; 4], payload: &[u8]) -> Vec<u8> {
            let mut out = Vec::with_capacity(8 + payload.len());
            out.extend_from_slice(&((8 + payload.len()) as u32).to_be_bytes());
            out.extend_from_slice(box_type);
            out.extend_from_slice(payload);
            out
        }
        fn hdlr_box(handler_type: &[u8; 4]) -> Vec<u8> {
            let mut payload = Vec::with_capacity(25);
            payload.extend_from_slice(&[0u8; 4]);
            payload.extend_from_slice(&[0u8; 4]);
            payload.extend_from_slice(handler_type);
            payload.extend_from_slice(&[0u8; 12]);
            payload.push(0);
            mp4_box(b"hdlr", &payload)
        }
        fn trak_box(handler_type: &[u8; 4]) -> Vec<u8> {
            let mdia = mp4_box(b"mdia", &hdlr_box(handler_type));
            mp4_box(b"trak", &mdia)
        }

        let mut ftyp_payload = Vec::new();
        ftyp_payload.extend_from_slice(b"isom");
        ftyp_payload.extend_from_slice(&512u32.to_be_bytes());
        ftyp_payload.extend_from_slice(b"isomiso6iso2mp41");
        let ftyp = mp4_box(b"ftyp", &ftyp_payload);

        // 1. R47-P3-4: MP4 with audio track + 128 `free` boxes + video track in `moov` hits
        //    `MAX_MOOV_BOXES` before reaching `vide` and MUST fail closed to `video/mp4`.
        let mut moov_padded = trak_box(b"soun");
        for _ in 0..128 {
            moov_padded.extend_from_slice(&mp4_box(b"free", &[]));
        }
        moov_padded.extend_from_slice(&trak_box(b"vide"));
        let mut padded_mp4 = ftyp.clone();
        padded_mp4.extend_from_slice(&mp4_box(b"moov", &moov_padded));
        assert_eq!(
            sniff_media("padded.mp4", &padded_mp4, TEST_SVG_MAX),
            Some(MediaKind::Video("video/mp4"))
        );

        // Malformed trailing child inside `moov` after `soun` MUST also fail closed to `video/mp4`.
        let mut moov_malformed = trak_box(b"soun");
        moov_malformed.extend_from_slice(&[0x00, 0x00, 0x00, 0x04, b'j', b'u', b'n', b'k']); // invalid size 4
        let mut malformed_mp4 = ftyp.clone();
        malformed_mp4.extend_from_slice(&mp4_box(b"moov", &moov_malformed));
        assert_eq!(
            sniff_media("malformed.mp4", &malformed_mp4, TEST_SVG_MAX),
            Some(MediaKind::Video("video/mp4"))
        );

        // Fast-start audio-only MP4 with complete `moov(soun)` followed by a truncated `mdat`
        // prefix MUST still classify as `audio/mp4`.
        let mut fast_start_audio = ftyp;
        fast_start_audio.extend_from_slice(&mp4_box(b"moov", &trak_box(b"soun")));
        fast_start_audio.extend_from_slice(&1_000_000u32.to_be_bytes());
        fast_start_audio.extend_from_slice(b"mdat");
        fast_start_audio.extend_from_slice(&[0x55u8; 32]);
        assert_eq!(
            sniff_media("faststart.mp4", &fast_start_audio, TEST_SVG_MAX),
            Some(MediaKind::Audio("audio/mp4"))
        );

        // 2. R47-P3-5: 16 Vorbis BOS pages followed by a 17th Theora BOS page hits
        //    `MAX_OGG_BOS_PAGES` and MUST fail safe to `video/ogg`, while 16 Vorbis BOS pages
        //    followed cleanly by a non-BOS page MUST remain `audio/ogg`.
        let mut vorbis_id = Vec::from(b"\x01vorbis".as_slice());
        vorbis_id.resize(30, 0);
        let mut theora_id = Vec::from(b"\x80theora".as_slice());
        theora_id.resize(42, 0);
        let mut ogg_16_bos = Vec::new();
        for _ in 0..16 {
            ogg_16_bos.extend_from_slice(&minimal_ogg(&vorbis_id));
        }
        let mut ogg_17_theora = ogg_16_bos.clone();
        ogg_17_theora.extend_from_slice(&minimal_ogg(&theora_id));
        assert_eq!(
            sniff_media("many_bos.ogv", &ogg_17_theora, TEST_SVG_MAX),
            Some(MediaKind::Video("video/ogg"))
        );

        let mut ogg_16_then_non_bos = ogg_16_bos;
        let mut non_bos = minimal_ogg(b"comment");
        non_bos[5] = 0x00;
        ogg_16_then_non_bos.extend_from_slice(&non_bos);
        assert_eq!(
            sniff_media("many_audio.ogg", &ogg_16_then_non_bos, TEST_SVG_MAX),
            Some(MediaKind::Audio("audio/ogg"))
        );
    }

    #[test]
    fn r48_mp4_malformed_top_box_and_ogg_64kib_budget() {
        fn mp4_box(box_type: &[u8; 4], payload: &[u8]) -> Vec<u8> {
            let mut out = Vec::with_capacity(8 + payload.len());
            out.extend_from_slice(&((8 + payload.len()) as u32).to_be_bytes());
            out.extend_from_slice(box_type);
            out.extend_from_slice(payload);
            out
        }
        fn hdlr_box(handler_type: &[u8; 4]) -> Vec<u8> {
            let mut payload = Vec::with_capacity(25);
            payload.extend_from_slice(&[0u8; 4]);
            payload.extend_from_slice(&[0u8; 4]);
            payload.extend_from_slice(handler_type);
            payload.extend_from_slice(&[0u8; 12]);
            payload.push(0);
            mp4_box(b"hdlr", &payload)
        }
        fn trak_box(handler_type: &[u8; 4]) -> Vec<u8> {
            let mdia = mp4_box(b"mdia", &hdlr_box(handler_type));
            mp4_box(b"trak", &mdia)
        }
        fn large_ogg_bos_page(payload_len: usize) -> Vec<u8> {
            let mut lacing = Vec::new();
            let mut rem = payload_len;
            while rem >= 255 {
                lacing.push(255u8);
                rem -= 255;
            }
            lacing.push(rem as u8);
            let mut page = Vec::with_capacity(27 + lacing.len() + payload_len);
            page.extend_from_slice(b"OggS");
            page.push(0); // version
            page.push(0x02); // BOS
            page.extend_from_slice(&[0u8; 20]); // granule/serial/seq/crc
            page.push(lacing.len() as u8);
            page.extend_from_slice(&lacing);
            let mut payload = vec![0u8; payload_len];
            payload[..7].copy_from_slice(b"\x01vorbis");
            page.extend_from_slice(&payload);
            page
        }

        let mut ftyp_payload = Vec::new();
        ftyp_payload.extend_from_slice(b"isom");
        ftyp_payload.extend_from_slice(&512u32.to_be_bytes());
        ftyp_payload.extend_from_slice(b"isomiso6iso2mp41");
        let ftyp = mp4_box(b"ftyp", &ftyp_payload);

        // 1. R48-P3-4: Generic `isom` MP4 with complete `moov(soun)` followed by a malformed
        //    top-level box (`free` declaring size 4) MUST fail closed to `video/mp4`.
        let mut malformed_top = ftyp.clone();
        malformed_top.extend_from_slice(&mp4_box(b"moov", &trak_box(b"soun")));
        malformed_top.extend_from_slice(&[0x00, 0x00, 0x00, 0x04, b'f', b'r', b'e', b'e']);
        assert_eq!(
            sniff_media("malformed_top.mp4", &malformed_top, TEST_SVG_MAX),
            Some(MediaKind::Video("video/mp4"))
        );

        // Truncated non-`mdat` trailing box MUST also fail closed to `video/mp4`.
        let mut truncated_free = ftyp.clone();
        truncated_free.extend_from_slice(&mp4_box(b"moov", &trak_box(b"soun")));
        truncated_free.extend_from_slice(&500u32.to_be_bytes());
        truncated_free.extend_from_slice(b"free");
        truncated_free.extend_from_slice(&[0u8; 16]);
        assert_eq!(
            sniff_media("truncated_free.mp4", &truncated_free, TEST_SVG_MAX),
            Some(MediaKind::Video("video/mp4"))
        );

        // Valid fast-start audio-only MP4 with 64-bit `largesize` truncated `mdat` MUST remain
        // `audio/mp4`.
        let mut fast_start_64 = ftyp;
        fast_start_64.extend_from_slice(&mp4_box(b"moov", &trak_box(b"soun")));
        fast_start_64.extend_from_slice(&1u32.to_be_bytes());
        fast_start_64.extend_from_slice(b"mdat");
        fast_start_64.extend_from_slice(&1_000_000u64.to_be_bytes());
        fast_start_64.extend_from_slice(&[0xAAu8; 32]);
        assert_eq!(
            sniff_media("faststart64.mp4", &fast_start_64, TEST_SVG_MAX),
            Some(MediaKind::Audio("audio/mp4"))
        );

        // 2. R48-P3-5: Two BOS pages with 33,000-byte payloads place the next Ogg page header at
        //    byte 66,314 (> 65,536). Changing the header beyond byte 65,536 MUST NOT change the
        //    result — both non-BOS and BOS variants MUST fail safe to `video/ogg`.
        let mut ogg_past_budget_non_bos = large_ogg_bos_page(33_000);
        ogg_past_budget_non_bos.extend_from_slice(&large_ogg_bos_page(33_000));
        assert!(ogg_past_budget_non_bos.len() > 65_536);
        let mut ogg_past_budget_bos = ogg_past_budget_non_bos.clone();
        let mut non_bos = minimal_ogg(b"comment");
        non_bos[5] = 0x00;
        ogg_past_budget_non_bos.extend_from_slice(&non_bos);
        let mut bos = minimal_ogg(b"\x01vorbis");
        bos[5] = 0x02;
        ogg_past_budget_bos.extend_from_slice(&bos);
        assert_eq!(
            &ogg_past_budget_non_bos[..65_536],
            &ogg_past_budget_bos[..65_536]
        );
        assert_eq!(
            sniff_media("past_budget.ogg", &ogg_past_budget_non_bos, TEST_SVG_MAX),
            Some(MediaKind::Video("video/ogg"))
        );
        assert_eq!(
            sniff_media("past_budget_bos.ogg", &ogg_past_budget_bos, TEST_SVG_MAX),
            Some(MediaKind::Video("video/ogg"))
        );

        // 3. R49-P3-4: Generic `isom` MP4 with one valid `soun` track and a second track whose
        //    `hdlr` payload is truncated to 8 bytes (missing `handler_type` bytes `8..12`) MUST
        //    fail closed to `video/mp4`.
        let mut ftyp_r49 = Vec::new();
        ftyp_r49.extend_from_slice(b"isom");
        ftyp_r49.extend_from_slice(&512u32.to_be_bytes());
        ftyp_r49.extend_from_slice(b"isomiso6iso2mp41");
        let truncated_hdlr_trak = mp4_box(b"trak", &mp4_box(b"mdia", &mp4_box(b"hdlr", &[0u8; 8])));
        let mut moov_payload = trak_box(b"soun");
        moov_payload.extend_from_slice(&truncated_hdlr_trak);
        let mut truncated_hdlr_mp4 = mp4_box(b"ftyp", &ftyp_r49);
        truncated_hdlr_mp4.extend_from_slice(&mp4_box(b"moov", &moov_payload));
        assert_eq!(
            sniff_media("truncated_hdlr.mp4", &truncated_hdlr_mp4, TEST_SVG_MAX),
            Some(MediaKind::Video("video/mp4"))
        );

        // 4. R50-P3-2: A 16-byte truncated `hdlr` carrying `soun` at bytes `8..12` (missing part
        //    of the 12-byte reserved[3] words required by the 24-byte HandlerBox fixed payload)
        //    MUST also fail closed to `video/mp4`.
        let mut short_soun_hdlr = vec![0u8; 16];
        short_soun_hdlr[8..12].copy_from_slice(b"soun");
        let short_soun_trak = mp4_box(
            b"trak",
            &mp4_box(b"mdia", &mp4_box(b"hdlr", &short_soun_hdlr)),
        );
        let mut short_soun_mp4 = mp4_box(b"ftyp", &ftyp_r49);
        short_soun_mp4.extend_from_slice(&mp4_box(b"moov", &short_soun_trak));
        assert_eq!(
            sniff_media("short_soun_hdlr.mp4", &short_soun_mp4, TEST_SVG_MAX),
            Some(MediaKind::Video("video/mp4"))
        );
    }

    #[test]
    fn webm_discriminates_audio_only_from_video_and_fails_safe_on_truncated_or_malformed() {
        fn ebml_vint_size(len: usize) -> Vec<u8> {
            let len = len as u64;
            if len < (1 << 7) - 1 {
                vec![0x80 | (len as u8)]
            } else if len < (1 << 14) - 1 {
                let v = 0x4000u16 | (len as u16);
                v.to_be_bytes().to_vec()
            } else if len < (1 << 21) - 1 {
                let v = 0x20_0000u32 | (len as u32);
                v.to_be_bytes()[1..].to_vec()
            } else {
                let v = 0x1000_0000u32 | (len as u32);
                v.to_be_bytes().to_vec()
            }
        }

        fn ebml_id_bytes(id: u32) -> Vec<u8> {
            if id <= 0xFF {
                vec![id as u8]
            } else if id <= 0xFFFF {
                (id as u16).to_be_bytes().to_vec()
            } else if id <= 0x00FF_FFFF {
                id.to_be_bytes()[1..].to_vec()
            } else {
                id.to_be_bytes().to_vec()
            }
        }

        fn ebml_elem(id: u32, payload: &[u8]) -> Vec<u8> {
            let mut out = ebml_id_bytes(id);
            out.extend_from_slice(&ebml_vint_size(payload.len()));
            out.extend_from_slice(payload);
            out
        }

        fn ebml_header(doc_type: &[u8]) -> Vec<u8> {
            let mut body = Vec::new();
            body.extend_from_slice(&ebml_elem(0x4286, &[1])); // EBMLVersion
            body.extend_from_slice(&ebml_elem(0x42F7, &[1])); // EBMLReadVersion
            body.extend_from_slice(&ebml_elem(0x42F2, &[4])); // EBMLMaxIDLength
            body.extend_from_slice(&ebml_elem(0x42F3, &[8])); // EBMLMaxSizeLength
            body.extend_from_slice(&ebml_elem(EBML_ID_DOCTYPE, doc_type));
            body.extend_from_slice(&ebml_elem(0x4287, &[4])); // DocTypeVersion
            body.extend_from_slice(&ebml_elem(0x4285, &[2])); // DocTypeReadVersion
            ebml_elem(EBML_ID_HEADER, &body)
        }

        fn webm_info() -> Vec<u8> {
            let mut body = Vec::new();
            // TimestampScale = 1_000_000 ns
            body.extend_from_slice(&ebml_elem(0x2A_D7B1, &1_000_000u32.to_be_bytes()));
            // MuxingApp
            body.extend_from_slice(&ebml_elem(0x4D80, b"Chrome"));
            ebml_elem(0x1549_A966, &body)
        }

        fn track_entry(track_number: u8, track_type: u8, codec_id: &[u8]) -> Vec<u8> {
            let mut body = Vec::new();
            body.extend_from_slice(&ebml_elem(0xD7, &[track_number])); // TrackNumber
            body.extend_from_slice(&ebml_elem(0x73C5, &[track_number])); // TrackUID
            body.extend_from_slice(&ebml_elem(EBML_ID_TRACK_TYPE, &[track_type]));
            body.extend_from_slice(&ebml_elem(0x86, codec_id)); // CodecID
            ebml_elem(EBML_ID_TRACK_ENTRY, &body)
        }

        fn build_webm(unknown_segment: bool, seg_children: &[u8]) -> Vec<u8> {
            let mut out = ebml_header(b"webm");
            out.extend_from_slice(&ebml_id_bytes(EBML_ID_SEGMENT));
            if unknown_segment {
                out.extend_from_slice(&[0x01, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF]);
            } else {
                out.extend_from_slice(&ebml_vint_size(seg_children.len()));
            }
            out.extend_from_slice(seg_children);
            out
        }

        // 1. Audio-only WebM (Chromium MediaRecorder live layout: unknown-size Segment, Info,
        //    Tracks with single Opus TrackEntry (TrackType = 2, CodecID = "A_OPUS"), and
        //    unknown-size Cluster) -> `MediaKind::Audio("audio/webm")`.
        let opus_track = track_entry(1, 2, b"A_OPUS");
        let mut live_seg = webm_info();
        live_seg.extend_from_slice(&ebml_elem(EBML_ID_TRACKS, &opus_track));
        live_seg.extend_from_slice(&ebml_id_bytes(EBML_ID_CLUSTER));
        live_seg.extend_from_slice(&[0x01, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF]);
        live_seg.extend_from_slice(&ebml_elem(0xE7, &[0])); // Cluster Timestamp = 0
        let live_opus_webm = build_webm(true, &live_seg);
        assert_eq!(
            sniff_media("voice.weba", &live_opus_webm, TEST_SVG_MAX),
            Some(MediaKind::Audio("audio/webm"))
        );

        // Known-size Segment with NUL-padded DocType `"webm\0"` and truncated known-size Cluster
        // (simulating chunk-0 streaming of a multi-megabyte WebM audio file).
        let mut known_seg_body = webm_info();
        known_seg_body.extend_from_slice(&ebml_elem(EBML_ID_TRACKS, &opus_track));
        known_seg_body.extend_from_slice(&ebml_id_bytes(EBML_ID_CLUSTER));
        known_seg_body.extend_from_slice(&ebml_vint_size(1_000_000));
        known_seg_body.extend_from_slice(&[0xAAu8; 32]);
        let mut streamed_opus = ebml_header(b"webm\0");
        streamed_opus.extend_from_slice(&ebml_id_bytes(EBML_ID_SEGMENT));
        streamed_opus.extend_from_slice(&ebml_vint_size(2_000_000));
        streamed_opus.extend_from_slice(&known_seg_body);
        assert_eq!(
            sniff_media("stream.webm", &streamed_opus, TEST_SVG_MAX),
            Some(MediaKind::Audio("audio/webm"))
        );

        // Minimal finite WebM with no Cluster at all (EBML + Segment + Info + Tracks).
        let mut minimal_seg = webm_info();
        minimal_seg.extend_from_slice(&ebml_elem(EBML_ID_TRACKS, &opus_track));
        let minimal_audio = build_webm(false, &minimal_seg);
        assert_eq!(
            sniff_media("minimal.weba", &minimal_audio, TEST_SVG_MAX),
            Some(MediaKind::Audio("audio/webm"))
        );

        // 2. WebM with both VP8 video (TrackType = 1) and Opus audio (TrackType = 2) ->
        //    `MediaKind::Video("video/webm")` regardless of track ordering.
        let vp8_track = track_entry(2, 1, b"V_VP8");
        let mut av_tracks = vp8_track.clone();
        av_tracks.extend_from_slice(&opus_track);
        let mut av_seg = webm_info();
        av_seg.extend_from_slice(&ebml_elem(EBML_ID_TRACKS, &av_tracks));
        assert_eq!(
            sniff_media("clip.webm", &build_webm(false, &av_seg), TEST_SVG_MAX),
            Some(MediaKind::Video("video/webm"))
        );

        let mut audio_then_video = opus_track.clone();
        audio_then_video.extend_from_slice(&vp8_track);
        let mut av_seg_rev = webm_info();
        av_seg_rev.extend_from_slice(&ebml_elem(EBML_ID_TRACKS, &audio_then_video));
        assert_eq!(
            sniff_media(
                "clip_rev.webm",
                &build_webm(true, &av_seg_rev),
                TEST_SVG_MAX
            ),
            Some(MediaKind::Video("video/webm"))
        );

        // Contradictory TrackEntry claiming TrackType = 2 while carrying a Video (0xE0) element
        // must fail closed to `video/webm`.
        let mut fake_audio_body = Vec::new();
        fake_audio_body.extend_from_slice(&ebml_elem(EBML_ID_TRACK_TYPE, &[2]));
        fake_audio_body.extend_from_slice(&ebml_elem(EBML_ID_VIDEO, &ebml_elem(0xB0, &[1])));
        let fake_audio_tracks = ebml_elem(
            EBML_ID_TRACKS,
            &ebml_elem(EBML_ID_TRACK_ENTRY, &fake_audio_body),
        );
        assert_eq!(
            sniff_media(
                "contradict.webm",
                &build_webm(false, &fake_audio_tracks),
                TEST_SVG_MAX
            ),
            Some(MediaKind::Video("video/webm"))
        );

        // Matroska DocType with audio-only Tracks remains `video/x-matroska`.
        let mut mkv_audio = ebml_header(b"matroska");
        mkv_audio.extend_from_slice(&ebml_elem(EBML_ID_SEGMENT, &minimal_seg));
        assert_eq!(
            sniff_media("audio.mka", &mkv_audio, TEST_SVG_MAX),
            Some(MediaKind::Video("video/x-matroska"))
        );

        // 3. Truncated / header-only WebM without `Tracks` (or with truncated `Tracks` / empty
        //    `Tracks` / missing `TrackType`) safely falls back to `MediaKind::Video("video/webm")`.
        let header_only = ebml_header(b"webm");
        assert_eq!(
            sniff_media("header_only.webm", &header_only, TEST_SVG_MAX),
            Some(MediaKind::Video("video/webm"))
        );
        let info_only = build_webm(false, &webm_info());
        assert_eq!(
            sniff_media("info_only.webm", &info_only, TEST_SVG_MAX),
            Some(MediaKind::Video("video/webm"))
        );
        // Truncate right in the middle of `Tracks` payload.
        let truncated_tracks = &minimal_audio[..minimal_audio.len() - 4];
        assert_eq!(
            sniff_media("trunc_tracks.webm", truncated_tracks, TEST_SVG_MAX),
            Some(MediaKind::Video("video/webm"))
        );
        // Empty `Tracks` element.
        assert_eq!(
            sniff_media(
                "empty_tracks.webm",
                &build_webm(false, &ebml_elem(EBML_ID_TRACKS, &[])),
                TEST_SVG_MAX
            ),
            Some(MediaKind::Video("video/webm"))
        );
        // `TrackEntry` missing mandatory `TrackType`.
        let missing_type = ebml_elem(EBML_ID_TRACK_ENTRY, &ebml_elem(0x86, b"A_OPUS"));
        assert_eq!(
            sniff_media(
                "no_type.webm",
                &build_webm(false, &ebml_elem(EBML_ID_TRACKS, &missing_type)),
                TEST_SVG_MAX
            ),
            Some(MediaKind::Video("video/webm"))
        );
        // Duplicate `Tracks` (audio then video) fails closed to `video/webm`.
        let mut dup_tracks = ebml_elem(EBML_ID_TRACKS, &opus_track);
        dup_tracks.extend_from_slice(&ebml_elem(EBML_ID_TRACKS, &vp8_track));
        assert_eq!(
            sniff_media(
                "dup_tracks.webm",
                &build_webm(false, &dup_tracks),
                TEST_SVG_MAX
            ),
            Some(MediaKind::Video("video/webm"))
        );
        // Chained second WebM document after a finite audio-only Segment fails closed.
        let mut chained = minimal_audio.clone();
        chained.extend_from_slice(&build_webm(false, &av_seg));
        assert_eq!(
            sniff_media("chained.webm", &chained, TEST_SVG_MAX),
            Some(MediaKind::Video("video/webm"))
        );

        // 5. Exact-64 KiB boundary truncation and exact-64 KiB chained WebM regression tests.
        //    Pad a finite audio-only Segment with `Void` so the entire first WebM document ends at
        //    exact byte 65,536 (`MAX_WEBM_SCAN_BYTES`).
        let header_bytes = ebml_header(b"webm");
        let seg_prefix = minimal_seg.clone();
        // Segment header: 4-byte ID (`18 53 80 67`) + 3-byte VINT size (for payloads ~65 KiB).
        let target_seg_payload = MAX_WEBM_SCAN_BYTES - header_bytes.len() - 4 - 3;
        // Void header: 1-byte ID (`EC`) + 3-byte VINT size (for payloads >= 16,383 bytes).
        let void_payload_len = target_seg_payload - seg_prefix.len() - 1 - 3;
        let mut exact_64k_seg = seg_prefix.clone();
        exact_64k_seg.extend_from_slice(&ebml_elem(EBML_ID_VOID, &vec![0u8; void_payload_len]));
        let exact_64k_audio = build_webm(false, &exact_64k_seg);
        assert_eq!(exact_64k_audio.len(), MAX_WEBM_SCAN_BYTES);
        // Standalone finite audio-only WebM ending cleanly at exact 64 KiB -> `audio/webm`.
        assert_eq!(
            sniff_media("exact_64k.weba", &exact_64k_audio, TEST_SVG_MAX),
            Some(MediaKind::Audio("audio/webm"))
        );

        // Chained video WebM appended immediately at byte 65,536 -> MUST fail closed to
        // `video/webm` (even when the first Segment also contained a Cluster before 64 KiB).
        let mut chained_at_64k = exact_64k_audio.clone();
        chained_at_64k.extend_from_slice(&build_webm(false, &av_seg));
        assert!(chained_at_64k.len() > MAX_WEBM_SCAN_BYTES);
        assert_eq!(
            sniff_media("chained_at_64k.webm", &chained_at_64k, TEST_SVG_MAX),
            Some(MediaKind::Video("video/webm"))
        );

        let cluster_elem = ebml_elem(EBML_ID_CLUSTER, &ebml_elem(0xE7, &[0]));
        let mut exact_64k_with_cluster_seg = seg_prefix.clone();
        exact_64k_with_cluster_seg.extend_from_slice(&cluster_elem);
        let void_after_cluster = target_seg_payload - exact_64k_with_cluster_seg.len() - 1 - 3;
        exact_64k_with_cluster_seg
            .extend_from_slice(&ebml_elem(EBML_ID_VOID, &vec![0u8; void_after_cluster]));
        let mut chained_cluster_at_64k = build_webm(false, &exact_64k_with_cluster_seg);
        assert_eq!(chained_cluster_at_64k.len(), MAX_WEBM_SCAN_BYTES);
        chained_cluster_at_64k.extend_from_slice(&build_webm(false, &av_seg));
        assert_eq!(
            sniff_media(
                "chained_cluster_at_64k.webm",
                &chained_cluster_at_64k,
                TEST_SVG_MAX
            ),
            Some(MediaKind::Video("video/webm"))
        );

        // Exact-64 KiB boundary truncation before `Cluster`:
        // (a) Unknown-size Segment whose `Tracks + Void` lands at exact byte 65,536, followed by a
        //     second `Tracks` with video past 64 KiB -> MUST fail closed to `video/webm`.
        let unknown_void_len =
            MAX_WEBM_SCAN_BYTES - header_bytes.len() - 4 - 8 - seg_prefix.len() - 1 - 3;
        let mut unknown_trunc_seg = seg_prefix.clone();
        unknown_trunc_seg.extend_from_slice(&ebml_elem(EBML_ID_VOID, &vec![0u8; unknown_void_len]));
        let mut unknown_trunc_64k = build_webm(true, &unknown_trunc_seg);
        assert_eq!(unknown_trunc_64k.len(), MAX_WEBM_SCAN_BYTES);
        assert_eq!(
            sniff_media(
                "unknown_no_cluster_64k.webm",
                &unknown_trunc_64k,
                TEST_SVG_MAX
            ),
            Some(MediaKind::Video("video/webm"))
        );
        unknown_trunc_64k.extend_from_slice(&ebml_elem(EBML_ID_TRACKS, &vp8_track));
        assert_eq!(
            sniff_media("unknown_trunc_64k.webm", &unknown_trunc_64k, TEST_SVG_MAX),
            Some(MediaKind::Video("video/webm"))
        );

        // (b) Finite Segment > 64 KiB whose `Tracks + Void` lands at exact byte 65,536 without a
        //     `Cluster`, followed by a duplicate `Tracks` carrying video past byte 65,536 -> MUST
        //     fail closed to `video/webm`.
        let mut finite_past_64k_seg = exact_64k_seg;
        finite_past_64k_seg.extend_from_slice(&ebml_elem(EBML_ID_TRACKS, &vp8_track));
        let finite_past_64k = build_webm(false, &finite_past_64k_seg);
        assert!(finite_past_64k.len() > MAX_WEBM_SCAN_BYTES);
        assert_eq!(
            sniff_media("finite_trunc_64k.webm", &finite_past_64k, TEST_SVG_MAX),
            Some(MediaKind::Video("video/webm"))
        );

        // (c) Finite Segment truncated mid-Segment before `Cluster` (`declared_end > data.len()`)
        //     -> MUST fail closed to `video/webm`.
        let mut trunc_before_cluster = ebml_header(b"webm");
        trunc_before_cluster.extend_from_slice(&ebml_id_bytes(EBML_ID_SEGMENT));
        trunc_before_cluster.extend_from_slice(&ebml_vint_size(2_000_000));
        trunc_before_cluster.extend_from_slice(&minimal_seg);
        assert_eq!(
            sniff_media(
                "trunc_before_cluster.webm",
                &trunc_before_cluster,
                TEST_SVG_MAX
            ),
            Some(MediaKind::Video("video/webm"))
        );

        // 6. CodecID (`0x86`) video-codec spoofing and `TrackType` allowlist regression tests.
        //    `TrackType = 2` (audio) carrying a `V_*` CodecID (any case, or NUL-prefixed) without
        //    a `Video (0xE0)` element MUST fail closed to `video/webm`.
        for spoofed_codec in [
            b"V_VP8".as_slice(),
            b"v_vp9".as_slice(),
            b"V_AV1\0".as_slice(),
            b"\0V_VP8".as_slice(),
        ] {
            let spoofed_track = track_entry(1, 2, spoofed_codec);
            let mut seg = webm_info();
            seg.extend_from_slice(&ebml_elem(EBML_ID_TRACKS, &spoofed_track));
            assert_eq!(
                sniff_media("spoofed_codec.webm", &build_webm(false, &seg), TEST_SVG_MAX),
                Some(MediaKind::Video("video/webm")),
                "CodecID {spoofed_codec:?} on TrackType=2 must fail closed"
            );
        }

        // Duplicate `CodecID` inside a single `TrackEntry` MUST fail closed to `video/webm`.
        let mut dup_codec_body = Vec::new();
        dup_codec_body.extend_from_slice(&ebml_elem(EBML_ID_TRACK_TYPE, &[2]));
        dup_codec_body.extend_from_slice(&ebml_elem(EBML_ID_CODEC_ID, b"A_OPUS"));
        dup_codec_body.extend_from_slice(&ebml_elem(EBML_ID_CODEC_ID, b"A_VORBIS"));
        let dup_codec_tracks = ebml_elem(
            EBML_ID_TRACKS,
            &ebml_elem(EBML_ID_TRACK_ENTRY, &dup_codec_body),
        );
        assert_eq!(
            sniff_media(
                "dup_codec.webm",
                &build_webm(false, &dup_codec_tracks),
                TEST_SVG_MAX
            ),
            Some(MediaKind::Video("video/webm"))
        );

        // Unknown / non-allowlisted `TrackType` values (e.g., 18 buttons, 32 control, 99 unknown)
        // MUST fail closed to `video/webm`, even alongside a valid audio track.
        for bad_track_type in [0u8, 1, 3, 16, 18, 32, 99] {
            let mut tracks = opus_track.clone();
            tracks.extend_from_slice(&track_entry(2, bad_track_type, b"S_TEXT/WEBVTT"));
            let mut seg = webm_info();
            seg.extend_from_slice(&ebml_elem(EBML_ID_TRACKS, &tracks));
            assert_eq!(
                sniff_media(
                    "bad_track_type.webm",
                    &build_webm(false, &seg),
                    TEST_SVG_MAX
                ),
                Some(MediaKind::Video("video/webm")),
                "TrackType={bad_track_type} must fail closed"
            );
        }

        // Allowlisted non-visual `TrackType` values (`17` subtitle, `33` metadata) alongside an
        // audio track classify as `audio/webm`, while without an audio track they stay `video/webm`.
        for (non_visual_type, codec) in [
            (17u8, b"S_TEXT/WEBVTT".as_slice()),
            (33u8, b"D_WEBVTT/METADATA".as_slice()),
        ] {
            let non_visual = track_entry(2, non_visual_type, codec);
            let mut audio_plus = opus_track.clone();
            audio_plus.extend_from_slice(&non_visual);
            let mut seg_with_audio = webm_info();
            seg_with_audio.extend_from_slice(&ebml_elem(EBML_ID_TRACKS, &audio_plus));
            assert_eq!(
                sniff_media(
                    "audio_plus_non_visual.weba",
                    &build_webm(false, &seg_with_audio),
                    TEST_SVG_MAX
                ),
                Some(MediaKind::Audio("audio/webm"))
            );

            let mut seg_only_non_visual = webm_info();
            seg_only_non_visual.extend_from_slice(&ebml_elem(EBML_ID_TRACKS, &non_visual));
            assert_eq!(
                sniff_media(
                    "only_non_visual.webm",
                    &build_webm(false, &seg_only_non_visual),
                    TEST_SVG_MAX
                ),
                Some(MediaKind::Video("video/webm"))
            );
        }
        // Tracks padded with > MAX_WEBM_TRACKS_ELEMENTS `Void` elements before a video track
        // exhausts scan budget and fails closed to `video/webm`.
        let mut padded_tracks = opus_track.clone();
        for _ in 0..MAX_WEBM_TRACKS_ELEMENTS {
            padded_tracks.extend_from_slice(&ebml_elem(EBML_ID_VOID, &[]));
        }
        padded_tracks.extend_from_slice(&vp8_track);
        assert_eq!(
            sniff_media(
                "padded_tracks.webm",
                &build_webm(false, &ebml_elem(EBML_ID_TRACKS, &padded_tracks)),
                TEST_SVG_MAX
            ),
            Some(MediaKind::Video("video/webm"))
        );

        // 4. Malformed VINTs, reserved IDs, zero-length floods, and oversized 8-byte EBML lengths:
        //    never panic, never infinite-loop, always fail safe to `video/webm`.
        let mut zero_vint_id = ebml_header(b"webm");
        zero_vint_id.extend_from_slice(&[0x00, 0x00, 0x00, 0x00]);
        assert_eq!(
            sniff_media("zero_id.webm", &zero_vint_id, TEST_SVG_MAX),
            Some(MediaKind::Video("video/webm"))
        );

        let mut zero_vint_size = ebml_header(b"webm");
        zero_vint_size.extend_from_slice(&ebml_id_bytes(EBML_ID_SEGMENT));
        zero_vint_size.push(0x00);
        assert_eq!(
            sniff_media("zero_size.webm", &zero_vint_size, TEST_SVG_MAX),
            Some(MediaKind::Video("video/webm"))
        );

        let mut reserved_id_ff = ebml_header(b"webm");
        reserved_id_ff.extend_from_slice(&ebml_id_bytes(EBML_ID_SEGMENT));
        reserved_id_ff.extend_from_slice(&[0x01, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF]);
        reserved_id_ff.extend_from_slice(&[0xFF, 0x80]); // reserved 1-byte ID 0xFF
        assert_eq!(
            sniff_media("reserved_ff.webm", &reserved_id_ff, TEST_SVG_MAX),
            Some(MediaKind::Video("video/webm"))
        );

        // Oversized 8-byte finite VINT length (0x00FF_FFFF_FFFF_FFFE -> overflows 32-bit usize).
        let mut oversized_tracks = ebml_header(b"webm");
        oversized_tracks.extend_from_slice(&ebml_id_bytes(EBML_ID_SEGMENT));
        oversized_tracks.extend_from_slice(&[0x01, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF]);
        oversized_tracks.extend_from_slice(&ebml_id_bytes(EBML_ID_TRACKS));
        oversized_tracks.extend_from_slice(&[0x01, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFE]);
        oversized_tracks.extend_from_slice(&opus_track);
        assert_eq!(
            sniff_media("oversized.webm", &oversized_tracks, TEST_SVG_MAX),
            Some(MediaKind::Video("video/webm"))
        );

        // Repeated zero-length Void elements (0xEC 0x80) inside Segment must terminate cleanly.
        let mut zero_len_flood = Vec::with_capacity(2048);
        for _ in 0..1024 {
            zero_len_flood.extend_from_slice(&[0xEC, 0x80]);
        }
        zero_len_flood.extend_from_slice(&ebml_elem(EBML_ID_TRACKS, &opus_track));
        assert_eq!(
            sniff_media(
                "void_flood.webm",
                &build_webm(true, &zero_len_flood),
                TEST_SVG_MAX
            ),
            Some(MediaKind::Video("video/webm"))
        );

        // Direct unit coverage for malformed EBML primitives.
        assert_eq!(read_ebml_id(&[], 0), None);
        assert_eq!(read_ebml_id(&[0x00], 0), None);
        assert_eq!(read_ebml_id(&[0x0F, 0x01, 0x02, 0x03, 0x04], 0), None); // 5-byte ID rejected
        assert_eq!(read_ebml_id(&[0x80], 0), None); // all-zero VINT_DATA
        assert_eq!(read_ebml_id(&[0xFF], 0), None); // all-one VINT_DATA
        assert_eq!(read_ebml_id(&[0x40, 0x00], 0), None);
        assert_eq!(read_ebml_id(&[0x7F, 0xFF], 0), None);
        assert_eq!(read_ebml_size(&[], 0), None);
        assert_eq!(read_ebml_size(&[0x00], 0), None);
        assert_eq!(read_ebml_size(&[0x01, 0xFF], 0), None); // truncated 8-byte VINT
        assert_eq!(read_ebml_size(&[0xFF], 0), Some((EbmlSize::Unknown, 1)));
        assert_eq!(read_ebml_size(&[0x80], 0), Some((EbmlSize::Known(0), 1)));
        assert_eq!(read_ebml_uint(&[0u8; 9]), None);
        assert_eq!(read_ebml_uint(&[]), Some(0));
        assert_eq!(read_ebml_uint(&[0x00, 0x02]), Some(2));
    }

    #[test]
    fn safari_fmp4_audio_only_and_fail_closed_edge_cases() {
        fn mp4_box(box_type: &[u8; 4], payload: &[u8]) -> Vec<u8> {
            let mut out = Vec::with_capacity(8 + payload.len());
            out.extend_from_slice(&((8 + payload.len()) as u32).to_be_bytes());
            out.extend_from_slice(box_type);
            out.extend_from_slice(payload);
            out
        }
        fn hdlr_box(handler_type: &[u8; 4]) -> Vec<u8> {
            let mut payload = Vec::with_capacity(25);
            payload.extend_from_slice(&[0u8; 4]); // version + flags
            payload.extend_from_slice(&[0u8; 4]); // pre_defined
            payload.extend_from_slice(handler_type);
            payload.extend_from_slice(&[0u8; 12]); // reserved
            payload.push(0); // name
            mp4_box(b"hdlr", &payload)
        }
        fn trak_box(handler_type: &[u8; 4]) -> Vec<u8> {
            let mdia = mp4_box(b"mdia", &hdlr_box(handler_type));
            mp4_box(b"trak", &mdia)
        }

        // Safari MediaRecorder audio/mp4 emits generic `iso5`/`mp41`/`isom` ftyp (no `M4A ` brand).
        let mut ftyp_payload = Vec::new();
        ftyp_payload.extend_from_slice(b"iso5");
        ftyp_payload.extend_from_slice(&1u32.to_be_bytes());
        ftyp_payload.extend_from_slice(b"iso5iso6mp41");
        let ftyp = mp4_box(b"ftyp", &ftyp_payload);
        let audio_moov = mp4_box(b"moov", &trak_box(b"soun"));

        // 1. Safari 100-fragment audio-only fMP4 (> 64 top-level boxes: 1 ftyp + 1 moov + 200
        //    moof/mdat boxes = 202 boxes) MUST classify as `Audio("audio/mp4")`.
        let mut safari_100_frags = ftyp.clone();
        safari_100_frags.extend_from_slice(&audio_moov);
        for _ in 0..100 {
            safari_100_frags.extend_from_slice(&mp4_box(b"moof", &[0u8; 16]));
            safari_100_frags.extend_from_slice(&mp4_box(b"mdat", &[0xAAu8; 32]));
        }
        assert_eq!(
            sniff_media("voice.mp4", &safari_100_frags, TEST_SVG_MAX),
            Some(MediaKind::Audio("audio/mp4"))
        );

        // Also confirm `styp`, `sidx`, and `mfra` fragment boxes after `moov(soun)` classify as
        // `Audio("audio/mp4")`.
        for frag_type in [b"styp", b"sidx", b"mfra"] {
            let mut buf = ftyp.clone();
            buf.extend_from_slice(&audio_moov);
            buf.extend_from_slice(&mp4_box(frag_type, &[0u8; 12]));
            for _ in 0..70 {
                buf.extend_from_slice(&mp4_box(b"moof", &[0u8; 8]));
                buf.extend_from_slice(&mp4_box(b"mdat", &[0u8; 8]));
            }
            assert_eq!(
                sniff_media("voice_frag.mp4", &buf, TEST_SVG_MAX),
                Some(MediaKind::Audio("audio/mp4")),
                "fragment box {frag_type:?} after audio moov must classify as audio/mp4"
            );
        }

        // 2. Chunk-0 truncated mid-`moof` audio fMP4 (both immediately after `moov` with 32-bit
        //    or 64-bit largesize header, and mid-fragment stream) MUST classify as `Audio("audio/mp4")`.
        let mut trunc_first_moof = ftyp.clone();
        trunc_first_moof.extend_from_slice(&audio_moov);
        trunc_first_moof.extend_from_slice(&4096u32.to_be_bytes());
        trunc_first_moof.extend_from_slice(b"moof");
        trunc_first_moof.extend_from_slice(&[0x11u8; 24]);
        assert_eq!(
            sniff_media("chunk0_mid_moof.mp4", &trunc_first_moof, TEST_SVG_MAX),
            Some(MediaKind::Audio("audio/mp4"))
        );

        let mut trunc_first_moof_64 = ftyp.clone();
        trunc_first_moof_64.extend_from_slice(&audio_moov);
        trunc_first_moof_64.extend_from_slice(&1u32.to_be_bytes());
        trunc_first_moof_64.extend_from_slice(b"moof");
        trunc_first_moof_64.extend_from_slice(&8192u64.to_be_bytes());
        trunc_first_moof_64.extend_from_slice(&[0x22u8; 16]);
        assert_eq!(
            sniff_media("chunk0_mid_moof64.mp4", &trunc_first_moof_64, TEST_SVG_MAX),
            Some(MediaKind::Audio("audio/mp4"))
        );

        // Truncated `styp`/`sidx` after `moov(soun)` MUST also classify as `Audio("audio/mp4")`.
        let mut trunc_sidx = ftyp.clone();
        trunc_sidx.extend_from_slice(&audio_moov);
        trunc_sidx.extend_from_slice(&512u32.to_be_bytes());
        trunc_sidx.extend_from_slice(b"sidx");
        trunc_sidx.extend_from_slice(&[0u8; 12]);
        assert_eq!(
            sniff_media("chunk0_mid_sidx.mp4", &trunc_sidx, TEST_SVG_MAX),
            Some(MediaKind::Audio("audio/mp4"))
        );

        // 3. Fragmented video+audio MP4 MUST classify as `Video("video/mp4")`.
        let mut av_moov_payload = trak_box(b"soun");
        av_moov_payload.extend_from_slice(&trak_box(b"vide"));
        let mut fragmented_av = ftyp.clone();
        fragmented_av.extend_from_slice(&mp4_box(b"moov", &av_moov_payload));
        for _ in 0..100 {
            fragmented_av.extend_from_slice(&mp4_box(b"moof", &[0u8; 16]));
            fragmented_av.extend_from_slice(&mp4_box(b"mdat", &[0xBBu8; 32]));
        }
        assert_eq!(
            sniff_media("clip_fmp4.mp4", &fragmented_av, TEST_SVG_MAX),
            Some(MediaKind::Video("video/mp4"))
        );

        // Fragmented `soun` + `pict` MP4 MUST classify as `Video("video/mp4")`.
        let mut pict_moov_payload = trak_box(b"soun");
        pict_moov_payload.extend_from_slice(&trak_box(b"pict"));
        let mut fragmented_pict = ftyp.clone();
        fragmented_pict.extend_from_slice(&mp4_box(b"moov", &pict_moov_payload));
        fragmented_pict.extend_from_slice(&mp4_box(b"moof", &[0u8; 16]));
        assert_eq!(
            sniff_media("pict_fmp4.mp4", &fragmented_pict, TEST_SVG_MAX),
            Some(MediaKind::Video("video/mp4"))
        );

        // 4. `moof`-before-`moov` truncated MP4 (moov not yet seen) MUST fail safe to `Video("video/mp4")`.
        let mut moof_before_moov_trunc = ftyp.clone();
        moof_before_moov_trunc.extend_from_slice(&4096u32.to_be_bytes());
        moof_before_moov_trunc.extend_from_slice(b"moof");
        moof_before_moov_trunc.extend_from_slice(&[0x33u8; 24]);
        assert_eq!(
            sniff_media(
                "moof_before_moov.mp4",
                &moof_before_moov_trunc,
                TEST_SVG_MAX
            ),
            Some(MediaKind::Video("video/mp4"))
        );

        // Empty `moov` (no `soun` track) followed by `moof` MUST fail safe to `Video("video/mp4")`.
        let mut empty_moov_fmp4 = ftyp.clone();
        empty_moov_fmp4.extend_from_slice(&mp4_box(b"moov", &[]));
        empty_moov_fmp4.extend_from_slice(&mp4_box(b"moof", &[0u8; 16]));
        assert_eq!(
            sniff_media("empty_moov.mp4", &empty_moov_fmp4, TEST_SVG_MAX),
            Some(MediaKind::Video("video/mp4"))
        );

        // 5. Chained `ftyp` appearing after `moov(soun)` before media/fragment boxes MUST fail
        //    closed to `Video("video/mp4")`.
        let mut chained_ftyp = ftyp.clone();
        chained_ftyp.extend_from_slice(&audio_moov);
        chained_ftyp.extend_from_slice(&ftyp);
        chained_ftyp.extend_from_slice(&mp4_box(b"moof", &[0u8; 16]));
        assert_eq!(
            sniff_media("chained_ftyp.mp4", &chained_ftyp, TEST_SVG_MAX),
            Some(MediaKind::Video("video/mp4"))
        );

        // Malformed `moof` header (declared size 4 < 8) after `moov(soun)` MUST fail closed.
        let mut bad_moof = ftyp.clone();
        bad_moof.extend_from_slice(&audio_moov);
        bad_moof.extend_from_slice(&[0x00, 0x00, 0x00, 0x04, b'm', b'o', b'o', b'f']);
        assert_eq!(
            sniff_media("bad_moof.mp4", &bad_moof, TEST_SVG_MAX),
            Some(MediaKind::Video("video/mp4"))
        );

        // 6. Concatenated MP4 (`[ftyp|moov(soun)|mdat] || [ftyp|moov(vide)|mdat]`), dual-`moov`
        //    polyglot (`ftyp|moov(soun)|mdat|moov(vide)`), trailing malformed box after `mdat`,
        //    non-media padding after `mdat` pushing `moov(vide)` past `MAX_TOP_BOXES`, and a
        //    chained `ftyp` sitting exactly at box index 64 MUST all fail closed to `video/mp4`.
        let video_moov = mp4_box(b"moov", &trak_box(b"vide"));
        let mut concat_mp4 = ftyp.clone();
        concat_mp4.extend_from_slice(&audio_moov);
        concat_mp4.extend_from_slice(&mp4_box(b"mdat", &[0xAAu8; 16]));
        concat_mp4.extend_from_slice(&ftyp);
        concat_mp4.extend_from_slice(&video_moov);
        concat_mp4.extend_from_slice(&mp4_box(b"mdat", &[0xBBu8; 16]));
        assert_eq!(
            sniff_media("concat_av.mp4", &concat_mp4, TEST_SVG_MAX),
            Some(MediaKind::Video("video/mp4"))
        );

        let mut dual_moov_polyglot = ftyp.clone();
        dual_moov_polyglot.extend_from_slice(&audio_moov);
        dual_moov_polyglot.extend_from_slice(&mp4_box(b"mdat", &[0xAAu8; 16]));
        dual_moov_polyglot.extend_from_slice(&video_moov);
        assert_eq!(
            sniff_media("dual_moov_video.mp4", &dual_moov_polyglot, TEST_SVG_MAX),
            Some(MediaKind::Video("video/mp4"))
        );

        let mut dual_moov_pict = ftyp.clone();
        dual_moov_pict.extend_from_slice(&audio_moov);
        dual_moov_pict.extend_from_slice(&mp4_box(b"moof", &[0u8; 16]));
        dual_moov_pict.extend_from_slice(&mp4_box(b"mdat", &[0xAAu8; 16]));
        dual_moov_pict.extend_from_slice(&mp4_box(b"moov", &trak_box(b"pict")));
        assert_eq!(
            sniff_media("dual_moov_pict.mp4", &dual_moov_pict, TEST_SVG_MAX),
            Some(MediaKind::Video("video/mp4"))
        );

        let mut mdat_then_malformed = ftyp.clone();
        mdat_then_malformed.extend_from_slice(&audio_moov);
        mdat_then_malformed.extend_from_slice(&mp4_box(b"mdat", &[0xAAu8; 16]));
        mdat_then_malformed.extend_from_slice(&[0x00, 0x00, 0x00, 0x04, b'f', b'r', b'e', b'e']);
        assert_eq!(
            sniff_media("mdat_malformed.mp4", &mdat_then_malformed, TEST_SVG_MAX),
            Some(MediaKind::Video("video/mp4"))
        );

        let mut mdat_then_truncated_free = ftyp.clone();
        mdat_then_truncated_free.extend_from_slice(&audio_moov);
        mdat_then_truncated_free.extend_from_slice(&mp4_box(b"mdat", &[0xAAu8; 16]));
        mdat_then_truncated_free.extend_from_slice(&256u32.to_be_bytes());
        mdat_then_truncated_free.extend_from_slice(b"free");
        mdat_then_truncated_free.extend_from_slice(&[0u8; 8]);
        assert_eq!(
            sniff_media(
                "mdat_trunc_free.mp4",
                &mdat_then_truncated_free,
                TEST_SVG_MAX
            ),
            Some(MediaKind::Video("video/mp4"))
        );

        let mut padded_after_mdat = ftyp.clone();
        padded_after_mdat.extend_from_slice(&audio_moov);
        padded_after_mdat.extend_from_slice(&mp4_box(b"mdat", &[0xAAu8; 8]));
        for _ in 0..64 {
            padded_after_mdat.extend_from_slice(&mp4_box(b"free", &[]));
        }
        padded_after_mdat.extend_from_slice(&mp4_box(b"mdat", &[0xAAu8; 8]));
        padded_after_mdat.extend_from_slice(&video_moov);
        assert_eq!(
            sniff_media("padded_after_mdat.mp4", &padded_after_mdat, TEST_SVG_MAX),
            Some(MediaKind::Video("video/mp4"))
        );

        // Chained `ftyp` sitting right at box index 64 (after `ftyp` + `moov` + 62 `moof`/`mdat`
        // boxes) MUST also fail closed.
        let mut ftyp_at_cap = ftyp.clone();
        ftyp_at_cap.extend_from_slice(&audio_moov);
        for _ in 0..31 {
            ftyp_at_cap.extend_from_slice(&mp4_box(b"moof", &[0u8; 8]));
            ftyp_at_cap.extend_from_slice(&mp4_box(b"mdat", &[0u8; 8]));
        }
        ftyp_at_cap.extend_from_slice(&ftyp);
        ftyp_at_cap.extend_from_slice(&video_moov);
        assert_eq!(
            sniff_media("ftyp_at_cap.mp4", &ftyp_at_cap, TEST_SVG_MAX),
            Some(MediaKind::Video("video/mp4"))
        );
    }

    #[test]
    fn utf16_bom_is_not_audio_and_id3_prefixed_flac_and_aac_sniff_accurately() {
        // UTF-16LE BOM (`FF FE`) + "Hello" in UTF-16LE must NOT be classified as `audio/mpeg`.
        let utf16le = [
            0xFF, 0xFE, b'H', 0x00, b'e', 0x00, b'l', 0x00, b'l', 0x00, b'o', 0x00,
        ];
        assert_eq!(sniff_media("notes.txt", &utf16le, TEST_SVG_MAX), None);

        // ID3v2.3 empty tag (10-byte header, body size 0) followed by a valid FLAC stream.
        let mut id3_flac = b"ID3\x03\x00\x00\x00\x00\x00\x00".to_vec();
        id3_flac.extend_from_slice(b"fLaC");
        id3_flac.extend_from_slice(&[0x00, 0x00, 0x00, 34]); // STREAMINFO block (34 bytes)
        id3_flac.extend_from_slice(&[0u8; 34]);
        assert_eq!(
            sniff_media("track.flac", &id3_flac, TEST_SVG_MAX),
            Some(MediaKind::Audio("audio/flac"))
        );

        // ID3v2.3 empty tag followed by a valid 7-byte ADTS AAC frame (44.1 kHz, frame_len = 7).
        let mut id3_aac = b"ID3\x03\x00\x00\x00\x00\x00\x00".to_vec();
        id3_aac.extend_from_slice(&[0xFF, 0xF1, 0x50, 0x80, 0x00, 0xFF, 0xFC]);
        assert_eq!(
            sniff_media("track.aac", &id3_aac, TEST_SVG_MAX),
            Some(MediaKind::Audio("audio/aac"))
        );

        // Raw valid MPEG-1 Layer III frame (128 kbps, 44.1 kHz).
        assert_eq!(
            sniff_media("clip.mp3", &[0xFF, 0xFB, 0x90, 0x00], TEST_SVG_MAX),
            Some(MediaKind::Audio("audio/mpeg"))
        );

        // Ambiguous `FF FE` prefix: genuine MPEG-1 Layer I with CRC (128 kbps @ 44.1 kHz,
        // frame_bytes = 136) with a consistent second frame sync IS classified as `audio/mpeg`.
        let mut layer1_crc = vec![0u8; 140];
        layer1_crc[0..4].copy_from_slice(&[0xFF, 0xFE, 0x40, 0x00]);
        layer1_crc[136..140].copy_from_slice(&[0xFF, 0xFE, 0x40, 0x00]);
        assert_eq!(
            sniff_media("clip.mp1", &layer1_crc, TEST_SVG_MAX),
            Some(MediaKind::Audio("audio/mpeg"))
        );
        // Long UTF-16LE text starting with `FF FE` still has no matching second frame sync.
        let mut long_utf16le = vec![0xFF, 0xFE];
        for ch in "Hello, this is a long UTF-16LE text document!"
            .repeat(4)
            .chars()
        {
            long_utf16le.extend_from_slice(&(ch as u16).to_le_bytes());
        }
        assert_eq!(sniff_media("doc.txt", &long_utf16le, TEST_SVG_MAX), None);
    }

    #[test]
    fn m4a_brand_with_video_track_classifies_as_video_and_webm_requires_audio_codec_id() {
        fn mp4_box(box_type: &[u8; 4], payload: &[u8]) -> Vec<u8> {
            let mut out = Vec::with_capacity(8 + payload.len());
            out.extend_from_slice(&((8 + payload.len()) as u32).to_be_bytes());
            out.extend_from_slice(box_type);
            out.extend_from_slice(payload);
            out
        }
        fn hdlr_box(handler_type: &[u8; 4]) -> Vec<u8> {
            let mut payload = Vec::with_capacity(25);
            payload.extend_from_slice(&[0u8; 4]);
            payload.extend_from_slice(&[0u8; 4]);
            payload.extend_from_slice(handler_type);
            payload.extend_from_slice(&[0u8; 12]);
            payload.push(0);
            mp4_box(b"hdlr", &payload)
        }
        fn trak_box(handler_type: &[u8; 4]) -> Vec<u8> {
            mp4_box(b"trak", &mp4_box(b"mdia", &hdlr_box(handler_type)))
        }

        // MP4 branded `M4A ` (major or compatible) that actually contains a `vide` + `soun` track
        // MUST classify as `video/mp4`, while header-only `M4A ` retains `audio/mp4`.
        for ftyp_payload in [
            b"M4A \0\0\0\0isomM4A ".as_slice(),
            b"isom\0\0\0\0iso2M4A ".as_slice(),
        ] {
            let ftyp = mp4_box(b"ftyp", ftyp_payload);
            assert_eq!(
                sniff_media("header_only.m4a", &ftyp, TEST_SVG_MAX),
                Some(MediaKind::Audio("audio/mp4"))
            );
            let mut tracks = trak_box(b"soun");
            tracks.extend_from_slice(&trak_box(b"vide"));
            let mut with_video = ftyp.clone();
            with_video.extend_from_slice(&mp4_box(b"moov", &tracks));
            assert_eq!(
                sniff_media("actually_video.m4a", &with_video, TEST_SVG_MAX),
                Some(MediaKind::Video("video/mp4"))
            );
            let mut audio_only = ftyp;
            audio_only.extend_from_slice(&mp4_box(b"moov", &trak_box(b"soun")));
            assert_eq!(
                sniff_media("audio_only.m4a", &audio_only, TEST_SVG_MAX),
                Some(MediaKind::Audio("audio/mp4"))
            );
        }

        // WebM audio TrackEntry missing `CodecID` or with empty/non-audio `CodecID` fails closed
        // to `video/webm`.
        fn ebml_elem(id: u32, payload: &[u8]) -> Vec<u8> {
            let mut out = Vec::new();
            let id_bytes = id.to_be_bytes();
            let start = id_bytes.iter().position(|&b| b != 0).unwrap_or(3);
            out.extend_from_slice(&id_bytes[start..]);
            assert!(payload.len() < 127);
            out.push(0x80 | (payload.len() as u8));
            out.extend_from_slice(payload);
            out
        }
        let header = ebml_elem(EBML_ID_HEADER, &ebml_elem(EBML_ID_DOCTYPE, b"webm"));
        for bad_entry in [
            // Missing CodecID
            ebml_elem(EBML_ID_TRACK_TYPE, &[2]),
            // Empty CodecID
            [
                ebml_elem(EBML_ID_TRACK_TYPE, &[2]),
                ebml_elem(EBML_ID_CODEC_ID, b""),
            ]
            .concat(),
            // Non-audio CodecID on TrackType=2
            [
                ebml_elem(EBML_ID_TRACK_TYPE, &[2]),
                ebml_elem(EBML_ID_CODEC_ID, b"S_TEXT/UTF8"),
            ]
            .concat(),
        ] {
            let tracks = ebml_elem(EBML_ID_TRACKS, &ebml_elem(EBML_ID_TRACK_ENTRY, &bad_entry));
            let mut webm = header.clone();
            webm.extend_from_slice(&ebml_elem(EBML_ID_SEGMENT, &tracks));
            assert_eq!(
                sniff_media("bad_codec.webm", &webm, TEST_SVG_MAX),
                Some(MediaKind::Video("video/webm"))
            );
        }
        // Subtitle/metadata tracks alongside valid audio also require a non-empty `CodecID`.
        let valid_audio_entry = ebml_elem(
            EBML_ID_TRACK_ENTRY,
            &[
                ebml_elem(EBML_ID_TRACK_TYPE, &[2]),
                ebml_elem(EBML_ID_CODEC_ID, b"A_OPUS"),
            ]
            .concat(),
        );
        for bad_aux in [
            ebml_elem(EBML_ID_TRACK_TYPE, &[17]),
            [
                ebml_elem(EBML_ID_TRACK_TYPE, &[33]),
                ebml_elem(EBML_ID_CODEC_ID, b"   "),
            ]
            .concat(),
        ] {
            let mut entries = valid_audio_entry.clone();
            entries.extend_from_slice(&ebml_elem(EBML_ID_TRACK_ENTRY, &bad_aux));
            let tracks = ebml_elem(EBML_ID_TRACKS, &entries);
            let mut webm = header.clone();
            webm.extend_from_slice(&ebml_elem(EBML_ID_SEGMENT, &tracks));
            assert_eq!(
                sniff_media("bad_aux_codec.webm", &webm, TEST_SVG_MAX),
                Some(MediaKind::Video("video/webm"))
            );
        }
    }

    #[test]
    fn round8b_zstd_skippable_frame_chains_past_512_bytes() {
        fn zstd_with_skip(skip_payload_len: usize) -> Vec<u8> {
            let mut out = Vec::with_capacity(8 + skip_payload_len + 4);
            out.extend_from_slice(&0x184D_2A50u32.to_le_bytes());
            out.extend_from_slice(&(skip_payload_len as u32).to_le_bytes());
            out.resize(out.len() + skip_payload_len, 0xAA);
            out.extend_from_slice(&[0x28, 0xB5, 0x2F, 0xFD]);
            out
        }

        // Standard magic at offsets 508, 512, and 516 must all be detected as Zstd archives.
        for offset in [508usize, 512, 516] {
            let buf = zstd_with_skip(offset - 8);
            assert_eq!(
                sniff_archive(&buf),
                Some(ArchiveKind::Other),
                "expected zstd archive with standard magic at offset {offset}"
            );
        }

        // Exactly 64 consecutive skippable frames accepted; 65 rejected.
        fn zstd_with_skip_count(count: usize) -> Vec<u8> {
            let mut out = Vec::with_capacity(count * 8 + 4);
            for _ in 0..count {
                out.extend_from_slice(&0x184D_2A50u32.to_le_bytes());
                out.extend_from_slice(&0u32.to_le_bytes());
            }
            out.extend_from_slice(&[0x28, 0xB5, 0x2F, 0xFD]);
            out
        }
        assert_eq!(
            sniff_archive(&zstd_with_skip_count(64)),
            Some(ArchiveKind::Other)
        );
        assert_eq!(sniff_archive(&zstd_with_skip_count(65)), None);
    }
}
