//! What an audio file's tags say of it, as lofty reads them: its title, artist, album and year,
//! and its cover.

/// What an audio file's tags say of it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Tags {
    pub title: Option<String>,
    pub artist: Option<String>,
    pub album: Option<String>,
    pub year: Option<u16>,
    /// The cover's MIME type and bytes.
    pub cover: Option<(String, Vec<u8>)>,
}

/// Maximum cover art payload kept from an audio tag (4 MiB).
pub const COVER_MAX: usize = 4 << 20;
/// Maximum audio input byte length accepted for tag extraction (64 MiB).
pub const MAX_AUDIO_BYTES: usize = 64 << 20;
/// Raster image MIME types accepted for audio cover art and RPC wire decoding.
pub const IMAGE_MIMES: &[&str] = crate::sniff::RASTER_IMAGE_MIMES;

/// Whether `mime` is in the raster image MIME allowlist [`IMAGE_MIMES`].
pub fn is_image_mime(mime: &str) -> bool {
    crate::sniff::is_raster_image_mime(mime)
}

/// Maximum byte length kept for a single audio text tag (title, artist, album), shared with
/// `rpc::wire::decode_audio_tags` (`Round 8b #9`).
pub const TAG_TEXT_MAX: usize = 1024;
/// Maximum encoded metadata container / single-item allocation limit passed to `lofty` (8 MiB),
/// separated from [`COVER_MAX`] (4 MiB) so Base64-encoded Vorbis `METADATA_BLOCK_PICTURE` comments
/// (~5.33 MiB for a 4 MiB cover) and rich metadata blocks do not discard otherwise valid tags.
#[cfg(feature = "audio")]
const ENCODED_METADATA_LIMIT: usize = 8 << 20;
/// Maximum bytes scanned in an ID3v2 `APIC`/`PIC` description field during incremental cover
/// recovery.
#[cfg(feature = "audio")]
const ID3V2_PIC_DESC_MAX: usize = 64 * 1024;
/// Maximum leading-junk prefix scanned for fallback/polyglot ID3v2 discovery when a file does not
/// begin with `ID3`, `RIFF..WAVE`, or `FORM..AIFF`/`AIFC`.
#[cfg(feature = "audio")]
const ID3V2_PREFIX_SCAN_MAX: usize = 4096;
/// Maximum nested `CHAP`/`CTOC` recursion depth allowed in an ID3v2 tag before rejecting.
#[cfg(feature = "audio")]
const ID3V2_MAX_DEPTH: usize = 4;
/// Maximum cumulative ID3v2 frames permitted across all discovered tags (including nested
/// `CHAP`/`CTOC` sub-frames) before rejecting metadata prior to invoking `lofty`, preventing
/// quadratic `TXXX` frame insertion work (`Round 8b #2`).
#[cfg(feature = "audio")]
const ID3V2_MAX_FRAMES: usize = 2_048;
/// Maximum Vorbis comment items allowed in a FLAC or Ogg comment block before rejecting
/// (`lofty 0.25.5` calls infallible `Vec::with_capacity(number_of_items)`).
#[cfg(feature = "audio")]
const VORBIS_COMMENTS_MAX: u32 = 4096;
/// Maximum Ogg pages inspected while locating the identification and comment header packets.
#[cfg(feature = "audio")]
const OGG_MAX_HEADER_PAGES: usize = 4096;
/// Maximum MP4 atoms visited during container-boundary preflight.
#[cfg(feature = "audio")]
const MP4_MAX_ATOMS: usize = 16_384;

/// Decode a 4-byte ID3v2 synchsafe integer (matching `lofty`'s `SynchsafeInteger::unsynch`).
#[cfg(feature = "audio")]
fn unsynch_u32(bytes: &[u8]) -> u32 {
    let raw = u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
    ((raw & 0x7F00_0000) >> 3)
        | ((raw & 0x007F_0000) >> 2)
        | ((raw & 0x0000_7F00) >> 1)
        | (raw & 0x0000_007F)
}

/// Remove ID3v2 unsynchronisation (`0xFF 0x00` -> `0xFF`) from `input`.
#[cfg(feature = "audio")]
fn unsynchronise(input: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(input.len());
    let mut i = 0;
    while i < input.len() {
        let byte = input[i];
        out.push(byte);
        if byte == 0xFF && input.get(i + 1) == Some(&0x00) {
            i += 2;
        } else {
            i += 1;
        }
    }
    out
}

/// Whether `bytes` is a valid 4-byte ID3v2.3/2.4 frame ID or a 3-byte ID padded with a trailing
/// NUL (which `lofty 0.25.5` accepts as `FrameId::Outdated` via `utf8_decode_str` in both ID3v2.3
/// and ID3v2.4).
#[cfg(feature = "audio")]
fn is_id3v2_frame_id(bytes: &[u8]) -> bool {
    let valid_char = |b: u8| b.is_ascii_uppercase() || b.is_ascii_digit();
    if bytes[3] == 0 {
        bytes[..3].iter().copied().all(valid_char)
    } else {
        bytes.iter().copied().all(valid_char)
    }
}

#[cfg(feature = "audio")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Id3v2ScanResult {
    Clean,
    /// Padding (`0x00`) ended frame parsing early while non-zero bytes remained in the slice.
    EarlyPaddingWithTrailingData,
    /// Compressed frame, excessive `CHAP`/`CTOC` recursion, or parser-desync hazard detected.
    Unsafe,
}

#[cfg(feature = "audio")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Id3v2ExtHeader {
    /// Truncated or invalid size that `lofty 0.25.5` rejects directly.
    Invalid,
    /// Valid to the spec or `lofty`, but `lofty 0.25.5`'s reader cursor would desync from the
    /// actual frame start (e.g., ID3v2.4 `0x40` update flag, ID3v2.3 4-byte `padding_size` /
    /// `0x80` CRC, or extra extended-header bytes).
    Desync,
    /// Extended header whose spec frame start matches `lofty 0.25.5`'s reader cursor.
    Valid { frame_start: usize, ext_size: u32 },
}

/// Parse an ID3v2.3 or ID3v2.4 extended header at `pos + 10`, checking both the ID3v2 spec
/// layout (v2.4 `0x40`/`0x20`/`0x10`, v2.3 `padding_size` + `ext_hdr[0] & 0x80` CRC) and
/// `lofty 0.25.5`'s actual cursor advancement.
#[cfg(feature = "audio")]
fn parse_id3v2_ext_header(data: &[u8], pos: usize, major: u8, tag_size: u32) -> Id3v2ExtHeader {
    let Some(size_bytes) = data.get(pos + 10..pos + 14) else {
        return Id3v2ExtHeader::Invalid;
    };
    let ext_size = if major == 4 {
        unsynch_u32(size_bytes)
    } else {
        u32::from_be_bytes([size_bytes[0], size_bytes[1], size_bytes[2], size_bytes[3]])
    };
    if ext_size < 6 || ext_size >= tag_size {
        return Id3v2ExtHeader::Invalid;
    }
    let Some(ext_hdr) = data.get(pos + 14..pos + 16) else {
        return Id3v2ExtHeader::Invalid;
    };
    let lofty_len = 6usize
        + if ext_hdr[1] & 0x20 != 0 { 6 } else { 0 }
        + if ext_hdr[1] & 0x10 != 0 { 2 } else { 0 };
    if pos + 10 + lofty_len > data.len() {
        return Id3v2ExtHeader::Invalid;
    }

    if major == 3 {
        // ID3v2.3 §3.2: 4-byte size (excluding itself, 6 or 10), 2-byte flags (`ext_hdr[0] & 0x80`
        // indicates 4-byte CRC), 4-byte `padding_size`, optional 4-byte CRC. `lofty 0.25.5`
        // runs its v2.4 extended-header parser on v2.3 and never skips `padding_size` or the v2.3
        // CRC, so any v2.3 extended header that passes `lofty`'s size check desyncs the reader.
        return Id3v2ExtHeader::Desync;
    }

    // ID3v2.4 §3.2: 4-byte synchsafe `ext_size` (including itself), 1-byte `num_flag_bytes` (1),
    // 1-byte flags: 0x40 ("Tag is an update", 1-byte 0x00 length), 0x20 (CRC, 6 B), 0x10
    // (restrictions, 2 B). `lofty 0.25.5` omits 0x40 and never skips to `pos + 10 + ext_size`.
    let num_flag_bytes = ext_hdr[0];
    let ext_flags = ext_hdr[1];
    let spec_len = 6usize
        + if ext_flags & 0x40 != 0 { 1 } else { 0 }
        + if ext_flags & 0x20 != 0 { 6 } else { 0 }
        + if ext_flags & 0x10 != 0 { 2 } else { 0 };
    if num_flag_bytes != 1
        || (ext_flags & !0x70) != 0
        || spec_len > ext_size as usize
        || lofty_len != ext_size as usize
    {
        return Id3v2ExtHeader::Desync;
    }
    let Some(frame_start) = (pos + 10).checked_add(ext_size as usize) else {
        return Id3v2ExtHeader::Invalid;
    };
    if frame_start > data.len() {
        return Id3v2ExtHeader::Invalid;
    }
    Id3v2ExtHeader::Valid {
        frame_start,
        ext_size,
    }
}

/// Returns `true` if `id` is one of the ID3v2.3/2.4 frame types inspected for nested chapters or
/// `lofty 0.25.5` partial-read desynchronisation hazards. Frames outside this set (such as `APIC`)
/// never need unsynchronisation during preflight.
#[cfg(feature = "audio")]
fn is_inspected_id3v2_frame(id: &[u8; 4], major: u8) -> bool {
    id == b"CHAP"
        || id == b"CTOC"
        || (id[0] == b'W' && id != b"WXXX" && !(major == 3 && id == b"WXX\0"))
        || id == b"TIPL"
        || id == b"TMCL"
        || (major == 3 && id == b"IPL\0")
        || id == b"COMM"
        || id == b"USLT"
        || (major == 3 && (id == b"COM\0" || id == b"ULT\0"))
}

/// Zero-allocation streaming cursor over an optional ID3v2 unsynchronised byte stream.
#[cfg(feature = "audio")]
struct UnsynchCursor<'a> {
    bytes: &'a [u8],
    pos: usize,
    unsynch: bool,
    prev_ff: bool,
}

#[cfg(feature = "audio")]
impl<'a> UnsynchCursor<'a> {
    fn new(bytes: &'a [u8], unsynch: bool) -> Self {
        Self {
            bytes,
            pos: 0,
            unsynch,
            prev_ff: false,
        }
    }

    fn next_byte(&mut self) -> Option<u8> {
        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            self.pos += 1;
            if self.unsynch && self.prev_ff && b == 0x00 {
                self.prev_ff = false;
                continue;
            }
            self.prev_ff = self.unsynch && b == 0xFF;
            return Some(b);
        }
        None
    }

    fn read_exact<const N: usize>(&mut self) -> Option<[u8; N]> {
        let mut out = [0u8; N];
        for slot in &mut out {
            *slot = self.next_byte()?;
        }
        Some(out)
    }

    fn skip(&mut self, len: usize) -> bool {
        if !self.unsynch {
            let remaining = self.bytes.len().saturating_sub(self.pos);
            if len > remaining {
                self.pos = self.bytes.len();
                return false;
            }
            self.pos += len;
            return true;
        }
        for _ in 0..len {
            if self.next_byte().is_none() {
                return false;
            }
        }
        true
    }
}

/// Decoded ID3v2.3 / ID3v2.4 10-byte frame header shared between preflight scanning and bounded
/// picture recovery.
#[cfg(feature = "audio")]
#[derive(Debug, Clone, Copy)]
struct Id3v2FrameHeader {
    id: [u8; 4],
    size: usize,
    compressed: bool,
    encrypted: bool,
    frame_unsynch: bool,
    payload_skip: usize,
}

#[cfg(feature = "audio")]
fn parse_id3v2_frame_header(hdr: &[u8; 10], major: u8) -> Id3v2FrameHeader {
    let id = [hdr[0], hdr[1], hdr[2], hdr[3]];
    let size = if major == 4 {
        unsynch_u32(&hdr[4..8]) as usize
    } else {
        u32::from_be_bytes([hdr[4], hdr[5], hdr[6], hdr[7]]) as usize
    };
    let flags = u16::from_be_bytes([hdr[8], hdr[9]]);
    let (compressed, encrypted, frame_unsynch, payload_skip) = if major == 4 {
        (
            (flags & 0x0008) != 0,
            (flags & 0x0004) != 0,
            (flags & 0x0002) != 0,
            usize::from((flags & 0x0040) != 0) + if (flags & 0x0001) != 0 { 4 } else { 0 },
        )
    } else {
        (
            (flags & 0x0080) != 0,
            (flags & 0x0040) != 0,
            false,
            usize::from((flags & 0x0020) != 0),
        )
    };
    Id3v2FrameHeader {
        id,
        size,
        compressed,
        encrypted,
        frame_unsynch,
        payload_skip,
    }
}

/// Scan an ID3v2.2 tag body (6-byte frame headers: 3-byte ID + 3-byte big-endian size) with zero
/// allocation to enforce [`ID3V2_MAX_FRAMES`] and flag picture frames that exceed [`COVER_MAX`].
#[cfg(feature = "audio")]
fn scan_id3v2_2_frames(
    raw_body: &[u8],
    tag_unsynch: bool,
    frame_count: &mut usize,
    oversized_picture: &mut bool,
) -> Id3v2ScanResult {
    let mut cursor = UnsynchCursor::new(raw_body, tag_unsynch);
    while let Some(hdr) = cursor.read_exact::<6>() {
        if hdr[0] == 0 {
            break;
        }
        *frame_count = frame_count.saturating_add(1);
        if *frame_count > ID3V2_MAX_FRAMES {
            return Id3v2ScanResult::Unsafe;
        }
        let valid_id = hdr[..3]
            .iter()
            .all(|&b| b.is_ascii_uppercase() || b.is_ascii_digit());
        let frame_size = ((hdr[3] as usize) << 16) | ((hdr[4] as usize) << 8) | (hdr[5] as usize);
        if valid_id && &hdr[..3] == b"PIC" && frame_size > COVER_MAX {
            *oversized_picture = true;
        }
        if !cursor.skip(frame_size) {
            break;
        }
    }
    Id3v2ScanResult::Clean
}

/// Inspect the decoded payload of a single ID3v2.3/2.4 frame that is susceptible to recursion
/// or `lofty 0.25.5` partial-read `Take` desynchronisation.
#[cfg(feature = "audio")]
fn inspect_id3v2_frame_content(
    id: &[u8; 4],
    content: &[u8],
    major: u8,
    depth: usize,
    frame_count: &mut usize,
    oversized_picture: &mut bool,
) -> Id3v2ScanResult {
    if id == b"CHAP" {
        let Some(nul) = content.iter().position(|&b| b == 0) else {
            return Id3v2ScanResult::Unsafe;
        };
        let Some(sub_start) = nul.checked_add(17) else {
            return Id3v2ScanResult::Unsafe;
        };
        if sub_start > content.len() {
            return Id3v2ScanResult::Unsafe;
        }
        if scan_id3v2_frames(
            &content[sub_start..],
            major,
            false,
            depth + 1,
            frame_count,
            oversized_picture,
        ) != Id3v2ScanResult::Clean
        {
            return Id3v2ScanResult::Unsafe;
        }
    } else if id == b"CTOC" {
        let Some(nul) = content.iter().position(|&b| b == 0) else {
            return Id3v2ScanResult::Unsafe;
        };
        let Some(&entry_count) = content.get(nul + 2) else {
            return Id3v2ScanResult::Unsafe;
        };
        let mut pos = nul + 3;
        for _ in 0..entry_count {
            let Some(rel) = content
                .get(pos..)
                .and_then(|s| s.iter().position(|&b| b == 0))
            else {
                return Id3v2ScanResult::Unsafe;
            };
            pos += rel + 1;
        }
        if scan_id3v2_frames(
            &content[pos..],
            major,
            false,
            depth + 1,
            frame_count,
            oversized_picture,
        ) != Id3v2ScanResult::Clean
        {
            return Id3v2ScanResult::Unsafe;
        }
    } else if id[0] == b'W' && id != b"WXXX" && !(major == 3 && id == b"WXX\0") {
        // `UrlLinkFrame::parse` stops at the first NUL without draining `Take`.
        // At top level, trailing non-zero bytes would be reparsed as a frame; inside
        // `CHAP`/`CTOC` (`depth > 0`), even a single trailing `0x00` exits the child
        // loop early without draining `CHAP`/`CTOC`'s `Take`.
        if let Some(nul) = content.iter().position(|&b| b == 0)
            && ((depth > 0 && nul + 1 < content.len())
                || content[nul + 1..].iter().any(|&b| b != 0))
        {
            return Id3v2ScanResult::Unsafe;
        }
    } else if id == b"TIPL" || id == b"TMCL" || (major == 3 && id == b"IPL\0") {
        // `KeyValueFrame::parse` returns `Ok(None)` immediately on an empty first key
        // without draining `Take`.
        let empty_tail = match content.first() {
            Some(0 | 3) if content.get(1) == Some(&0) => Some(&content[2..]),
            Some(1 | 2) if content.get(1..3) == Some(&[0, 0]) => Some(&content[3..]),
            _ => None,
        };
        if let Some(tail) = empty_tail
            && ((depth > 0 && !tail.is_empty()) || tail.iter().any(|&b| b != 0))
        {
            return Id3v2ScanResult::Unsafe;
        }
    } else if id == b"COMM" || id == b"USLT" || (major == 3 && (id == b"COM\0" || id == b"ULT\0")) {
        // `LanguageFrame::parse` uses terminated UTF-16 decoding on encodings 1/2,
        // which can stop early at an aligned `[0, 0]` without draining `Take`.
        if matches!(content.first(), Some(1 | 2)) && content.len() > 4 {
            let rest = &content[4..];
            if let Some(desc_end) = rest.as_chunks::<2>().0.iter().position(|c| *c == [0, 0]) {
                let text = &rest[(desc_end + 1) * 2..];
                if let Some(text_end) = text.as_chunks::<2>().0.iter().position(|c| *c == [0, 0]) {
                    let tail = &text[(text_end + 1) * 2..];
                    if (depth > 0 && !tail.is_empty()) || tail.iter().any(|&b| b != 0) {
                        return Id3v2ScanResult::Unsafe;
                    }
                }
            }
        }
    }
    Id3v2ScanResult::Clean
}

/// Inspect a slice of ID3v2.3/2.4 frames (at `depth`) for compressed frames, deep `CHAP`/`CTOC`
/// recursion, `lofty 0.25.5` partial-read `Take` desynchronisation vectors, or picture frames
/// larger than [`COVER_MAX`] (routed through incremental bounded recovery so valid unsynchronised
/// or long-description covers `<= COVER_MAX` still survive while oversized images do not force
/// unbounded allocations).
#[cfg(feature = "audio")]
fn scan_id3v2_frames(
    frames: &[u8],
    major: u8,
    tag_unsynch: bool,
    depth: usize,
    frame_count: &mut usize,
    oversized_picture: &mut bool,
) -> Id3v2ScanResult {
    if depth > ID3V2_MAX_DEPTH {
        return Id3v2ScanResult::Unsafe;
    }
    let mut offset = 0usize;
    while frames.len().saturating_sub(offset) >= 10 {
        let hdr: [u8; 10] = frames[offset..offset + 10]
            .try_into()
            .expect("slice has at least 10 bytes");
        if hdr[0] == 0 {
            return if (depth > 0 && frames.len().saturating_sub(offset) > 10)
                || frames[offset + 1..].iter().any(|&b| b != 0)
            {
                Id3v2ScanResult::EarlyPaddingWithTrailingData
            } else {
                Id3v2ScanResult::Clean
            };
        }
        *frame_count = frame_count.saturating_add(1);
        if *frame_count > ID3V2_MAX_FRAMES {
            return Id3v2ScanResult::Unsafe;
        }
        let fh = parse_id3v2_frame_header(&hdr, major);
        let id = fh.id;
        let valid_id = is_id3v2_frame_id(&id);
        if fh.compressed && fh.size > 0 && valid_id {
            return Id3v2ScanResult::Unsafe;
        }
        if valid_id && (&id == b"APIC" || (major == 3 && &id == b"PIC\0")) && fh.size > COVER_MAX {
            *oversized_picture = true;
        }
        let body_start = offset + 10;
        let next = body_start.checked_add(fh.size);
        let truncated = next.is_none_or(|n| n > frames.len());
        let body_end = next.unwrap_or(frames.len()).min(frames.len());
        let body = &frames[body_start..body_end];

        if valid_id
            && !fh.encrypted
            && !body.is_empty()
            && is_inspected_id3v2_frame(&id, major)
            && fh.payload_skip <= body.len()
        {
            let raw_content = &body[fh.payload_skip..];
            let decoded_content;
            let content: &[u8] = if major == 4 && (tag_unsynch || fh.frame_unsynch) {
                if raw_content.len() > ENCODED_METADATA_LIMIT {
                    return Id3v2ScanResult::Unsafe;
                }
                decoded_content = unsynchronise(raw_content);
                &decoded_content
            } else {
                raw_content
            };
            let res = inspect_id3v2_frame_content(
                &id,
                content,
                major,
                depth,
                frame_count,
                oversized_picture,
            );
            if res != Id3v2ScanResult::Clean {
                return res;
            }
        }
        if truncated {
            break;
        }
        offset = next.unwrap();
    }
    Id3v2ScanResult::Clean
}

/// Stream-scan a tag-unsynchronised ID3v2.3 tag body in O(1) memory for uninspected and `APIC`
/// frames (avoiding allocating the entire unsynchronised tag during preflight), allocating only
/// bounded buffers (`<= ENCODED_METADATA_LIMIT`) for inspected frames (`CHAP`/`CTOC`/`W*`/`TIPL`/
/// `COMM`/etc.).
#[cfg(feature = "audio")]
fn scan_id3v2_3_unsynch_frames(
    raw_body: &[u8],
    frame_count: &mut usize,
    oversized_picture: &mut bool,
) -> Id3v2ScanResult {
    let mut cursor = UnsynchCursor::new(raw_body, true);
    while let Some(hdr) = cursor.read_exact::<10>() {
        if hdr[0] == 0 {
            if hdr[1..].iter().any(|&b| b != 0) {
                return Id3v2ScanResult::EarlyPaddingWithTrailingData;
            }
            while let Some(b) = cursor.next_byte() {
                if b != 0 {
                    return Id3v2ScanResult::EarlyPaddingWithTrailingData;
                }
            }
            return Id3v2ScanResult::Clean;
        }
        *frame_count = frame_count.saturating_add(1);
        if *frame_count > ID3V2_MAX_FRAMES {
            return Id3v2ScanResult::Unsafe;
        }
        let fh = parse_id3v2_frame_header(&hdr, 3);
        let id = fh.id;
        let valid_id = is_id3v2_frame_id(&id);
        if fh.compressed && fh.size > 0 && valid_id {
            return Id3v2ScanResult::Unsafe;
        }
        if valid_id && (&id == b"APIC" || &id == b"PIC\0") && fh.size > COVER_MAX {
            *oversized_picture = true;
        }
        if valid_id && !fh.encrypted && fh.size > 0 && is_inspected_id3v2_frame(&id, 3) {
            if fh.size > ENCODED_METADATA_LIMIT {
                return Id3v2ScanResult::Unsafe;
            }
            let mut body = Vec::with_capacity(fh.size.min(64 * 1024));
            let mut truncated = false;
            for _ in 0..fh.size {
                if let Some(b) = cursor.next_byte() {
                    body.push(b);
                } else {
                    truncated = true;
                    break;
                }
            }
            if fh.payload_skip <= body.len() {
                let res = inspect_id3v2_frame_content(
                    &id,
                    &body[fh.payload_skip..],
                    3,
                    0,
                    frame_count,
                    oversized_picture,
                );
                if res != Id3v2ScanResult::Clean {
                    return res;
                }
            }
            if truncated {
                break;
            }
        } else if !cursor.skip(fh.size) {
            break;
        }
    }
    Id3v2ScanResult::Clean
}

#[cfg(feature = "audio")]
#[derive(Debug, Clone, Copy)]
struct Id3v2Span {
    start: usize,
    /// Enclosing container limit (`chunk_end` for RIFF/AIFF `ID3 ` chunks, `body_end` for leading
    /// ID3v2 chains, `data.len()` for speculative prefix scans) so a truncated chunk can never
    /// bleed into subsequent chunks.
    limit: usize,
    /// `true` for container-validated tag locations (RIFF/AIFF `ID3 `/`id3 ` chunks and leading
    /// `ID3` chains at offset 0); `false` for speculative prefix scans on raw streams.
    validated: bool,
}

#[cfg(feature = "audio")]
#[derive(Debug, Default)]
struct Id3v2Preflight {
    unsafe_tag: bool,
    oversized_picture: bool,
    /// Discovered ID3v2 spans from preflight (both speculative and validated); cover recovery only
    /// uses `span.validated` spans bounded by `span.limit`.
    spans: Vec<Id3v2Span>,
}

/// Container-aware discovery of ID3v2 tag spans:
/// - RIFF/WAVE: walks top-level RIFF chunks and collects `ID3 `/`id3 ` chunks with exact chunk
///   boundaries (skipping `data` PCM); fails closed if `MAX_RIFF_CHUNKS` is exhausted with
///   remaining chunks.
/// - FORM/AIFF/AIFC: walks top-level IFF chunks and collects `ID3 `/`id3 ` chunks with exact chunk
///   boundaries (skipping `SSND`); fails closed if `MAX_RIFF_CHUNKS` is exhausted with remaining
///   chunks.
/// - Leading `ID3`: walks consecutive leading ID3v2 tags (rejecting truncated headers or >
///   `MAX_CHAINED_TAGS` chained tags), skipping tag bodies and trailing audio frames.
/// - Other containers/polyglots: inspects only a bounded [`ID3V2_PREFIX_SCAN_MAX`] leading window
///   as speculative (`validated: false`) preflight candidates, failing closed if more than
///   `MAX_CHAINED_TAGS` markers appear within the prefix.
#[cfg(feature = "audio")]
fn discover_id3v2_spans(data: &[u8]) -> Result<Vec<Id3v2Span>, ()> {
    const MAX_RIFF_CHUNKS: usize = 4096;
    const MAX_CHAINED_TAGS: usize = 64;

    if matches!(
        lofty::file::FileType::from_buffer(&data[..data.len().min(36)]),
        Some(
            lofty::file::FileType::Mp4
                | lofty::file::FileType::Vorbis
                | lofty::file::FileType::Opus
                | lofty::file::FileType::Speex
                | lofty::file::FileType::WavPack
        )
    ) {
        return Ok(Vec::new());
    }

    let mut spans = Vec::new();
    let is_riff_wav = data.starts_with(b"RIFF") && data.get(8..12) == Some(b"WAVE");
    let is_aiff = data.starts_with(b"FORM") && matches!(data.get(8..12), Some(b"AIFF" | b"AIFC"));
    if is_riff_wav || is_aiff {
        let mut pos = 12usize;
        for _ in 0..MAX_RIFF_CHUNKS {
            let Some(hdr) = data.get(pos..pos.saturating_add(8)) else {
                return Ok(spans);
            };
            let chunk_id = &hdr[0..4];
            let chunk_size = if is_riff_wav {
                u32::from_le_bytes([hdr[4], hdr[5], hdr[6], hdr[7]]) as usize
            } else {
                u32::from_be_bytes([hdr[4], hdr[5], hdr[6], hdr[7]]) as usize
            };
            let payload_start = pos + 8;
            let Some(raw_chunk_end) = payload_start.checked_add(chunk_size) else {
                return Err(());
            };
            let chunk_end = raw_chunk_end.min(data.len());
            if (chunk_id == b"ID3 " || chunk_id == b"id3 ")
                && data.get(payload_start..payload_start.saturating_add(3)) == Some(b"ID3")
            {
                // Discover every consecutive chained ID3v2 tag inside the RIFF/AIFF chunk so
                // preflight accounts for all tags that an isolated MPEG fallback could read, and
                // each validated span bounds only its exact preflighted tag extent.
                let mut tag_pos = payload_start;
                while tag_pos < chunk_end {
                    let Some(tag_hdr) = data.get(tag_pos..tag_pos.saturating_add(10)) else {
                        break;
                    };
                    if tag_pos.saturating_add(10) > chunk_end || &tag_hdr[0..3] != b"ID3" {
                        break;
                    }
                    if spans.len() >= MAX_CHAINED_TAGS {
                        return Err(());
                    }
                    let major = tag_hdr[3];
                    let flags = tag_hdr[5];
                    let tag_size = unsynch_u32(&tag_hdr[6..10]) as usize;
                    let footer = if major == 4 && (flags & 0x10) != 0 {
                        10usize
                    } else {
                        0usize
                    };
                    let Some(raw_body_end) = tag_pos
                        .checked_add(10)
                        .and_then(|v| v.checked_add(tag_size))
                    else {
                        return Err(());
                    };
                    let span_limit = raw_body_end.min(chunk_end);
                    spans.push(Id3v2Span {
                        start: tag_pos,
                        limit: span_limit,
                        validated: true,
                    });
                    if raw_body_end >= chunk_end {
                        break;
                    }
                    let Some(next_tag) = raw_body_end.checked_add(footer) else {
                        return Err(());
                    };
                    if next_tag <= tag_pos || next_tag >= chunk_end {
                        break;
                    }
                    tag_pos = next_tag;
                }
            }
            let Some(padded) = chunk_size.checked_add(chunk_size & 1) else {
                return Err(());
            };
            let Some(next) = payload_start.checked_add(padded) else {
                return Err(());
            };
            if next <= pos || next > data.len() {
                return Ok(spans);
            }
            pos = next;
        }
        if pos.saturating_add(8) <= data.len() {
            return Err(());
        }
        return Ok(spans);
    }

    if data.starts_with(b"ID3") {
        let mut pos = 0usize;
        for _ in 0..MAX_CHAINED_TAGS {
            let Some(hdr) = data.get(pos..pos.saturating_add(10)) else {
                return Ok(spans);
            };
            if &hdr[0..3] != b"ID3" {
                return Ok(spans);
            }
            let major = hdr[3];
            let flags = hdr[5];
            let tag_size = unsynch_u32(&hdr[6..10]) as usize;
            let footer = if major == 4 && (flags & 0x10) != 0 {
                10usize
            } else {
                0usize
            };
            let Some(body_end) = pos.checked_add(10).and_then(|v| v.checked_add(tag_size)) else {
                return Err(());
            };
            if body_end > data.len() {
                return Err(());
            }
            spans.push(Id3v2Span {
                start: pos,
                limit: body_end,
                validated: true,
            });
            let Some(next) = body_end.checked_add(footer) else {
                return Err(());
            };
            if next <= pos {
                return Ok(spans);
            }
            pos = next;
        }
        if data.get(pos..pos.saturating_add(3)) == Some(b"ID3") {
            return Err(());
        }
        return Ok(spans);
    }

    // Fallback/polyglot prefix check bounded to `ID3V2_PREFIX_SCAN_MAX` bytes so leading-junk
    // polyglots cannot bypass preflight while audio samples past the prefix are never inspected.
    // Marked `validated: false` so speculative hits are preflight-checked but never used to
    // synthesize cover art from raw payload bytes.
    let prefix_limit = data.len().min(ID3V2_PREFIX_SCAN_MAX);
    let mut start = 0usize;
    while prefix_limit.saturating_sub(start) >= 3 {
        let Some(rel) = data[start..prefix_limit]
            .windows(3)
            .position(|w| w == b"ID3")
        else {
            break;
        };
        let pos = start + rel;
        if data.len().saturating_sub(pos) < 10 {
            break;
        }
        if spans.len() >= MAX_CHAINED_TAGS {
            return Err(());
        }
        spans.push(Id3v2Span {
            start: pos,
            limit: data.len(),
            validated: false,
        });
        let major = data[pos + 3];
        let flags = data[pos + 5];
        if matches!(major, 2..=4) {
            let tag_size = unsynch_u32(&data[pos + 6..pos + 10]) as usize;
            let footer = if major == 4 && (flags & 0x10) != 0 {
                10usize
            } else {
                0usize
            };
            if let Some(next) = pos
                .checked_add(10)
                .and_then(|v| v.checked_add(tag_size))
                .and_then(|v| v.checked_add(footer))
                && next > pos
                && next <= data.len()
            {
                start = next;
                continue;
            }
        }
        start = pos + 3;
    }
    Ok(spans)
}

/// Preflight check inspecting container-discovered ID3v2 tags for compressed frames, deeply nested
/// `CHAP`/`CTOC` frames, parser-desynchronisation hazards, and picture frames larger than
/// [`COVER_MAX`].
#[cfg(feature = "audio")]
fn preflight_id3v2(data: &[u8]) -> Id3v2Preflight {
    let Ok(spans) = discover_id3v2_spans(data) else {
        return Id3v2Preflight {
            unsafe_tag: true,
            oversized_picture: false,
            spans: Vec::new(),
        };
    };
    let max_work = data.len().saturating_mul(2).max(64 * 1024);
    let mut scanned = 0usize;
    let mut frame_count = 0usize;
    let mut oversized_picture = false;
    for &span in &spans {
        let scope = &data[..span.limit.min(data.len())];
        let pos = span.start;
        if scope.len().saturating_sub(pos) < 10 {
            continue;
        }
        let major = scope[pos + 3];
        if major == 2 {
            let tag_flags = scope[pos + 5];
            let unsynch = (tag_flags & 0x80) != 0;
            let compressed = (tag_flags & 0x40) != 0;
            if compressed {
                return Id3v2Preflight {
                    unsafe_tag: true,
                    oversized_picture,
                    spans,
                };
            }
            let tag_size = unsynch_u32(&scope[pos + 6..pos + 10]) as usize;
            let body_start = pos + 10;
            let body_end = body_start.saturating_add(tag_size).min(scope.len());
            let raw_body = &scope[body_start..body_end];
            scanned = scanned.saturating_add(raw_body.len().max(1));
            if scanned > max_work {
                return Id3v2Preflight {
                    unsafe_tag: true,
                    oversized_picture,
                    spans,
                };
            }
            if scan_id3v2_2_frames(raw_body, unsynch, &mut frame_count, &mut oversized_picture)
                != Id3v2ScanResult::Clean
            {
                return Id3v2Preflight {
                    unsafe_tag: true,
                    oversized_picture,
                    spans,
                };
            }
            continue;
        }
        if major != 3 && major != 4 {
            continue;
        }
        let tag_flags = scope[pos + 5];
        let unsynch = (tag_flags & 0x80) != 0;
        let has_ext = (tag_flags & 0x40) != 0;
        if major == 3 && unsynch && has_ext {
            return Id3v2Preflight {
                unsafe_tag: true,
                oversized_picture,
                spans,
            };
        }
        let tag_size = unsynch_u32(&scope[pos + 6..pos + 10]);

        let (cursor, ext_size) = if has_ext {
            match parse_id3v2_ext_header(scope, pos, major, tag_size) {
                Id3v2ExtHeader::Invalid => continue,
                Id3v2ExtHeader::Desync => {
                    return Id3v2Preflight {
                        unsafe_tag: true,
                        oversized_picture,
                        spans,
                    };
                }
                Id3v2ExtHeader::Valid {
                    frame_start,
                    ext_size,
                } => (frame_start, ext_size),
            }
        } else {
            (pos + 10, 0u32)
        };

        let body_len = (tag_size - ext_size) as usize;
        let body_end = cursor.saturating_add(body_len).min(scope.len());
        let raw_body = &scope[cursor..body_end];
        scanned = scanned.saturating_add(raw_body.len().max(1));
        if scanned > max_work {
            return Id3v2Preflight {
                unsafe_tag: true,
                oversized_picture,
                spans,
            };
        }

        let scan_res = if major == 3 && unsynch {
            scan_id3v2_3_unsynch_frames(raw_body, &mut frame_count, &mut oversized_picture)
        } else {
            scan_id3v2_frames(
                raw_body,
                major,
                unsynch,
                0,
                &mut frame_count,
                &mut oversized_picture,
            )
        };
        if scan_res != Id3v2ScanResult::Clean {
            return Id3v2Preflight {
                unsafe_tag: true,
                oversized_picture,
                spans,
            };
        }
    }
    Id3v2Preflight {
        unsafe_tag: false,
        oversized_picture,
        spans,
    }
}

#[cfg(feature = "audio")]
type DecodedId3v2Picture = (bool, &'static str, Vec<u8>);

/// Incrementally decode an ID3v2 `APIC` or `PIC` frame payload from a bounded byte stream,
/// rejecting incomplete reads and enforcing [`COVER_MAX`] strictly against the decoded image bytes
/// (so ID3v2.4 unsynchronisation expansion and long descriptions never discard valid covers
/// `<= COVER_MAX`, while oversized covers abort without allocating > `COVER_MAX`).
#[cfg(feature = "audio")]
fn decode_bounded_id3v2_picture(
    cursor: &mut UnsynchCursor<'_>,
    max_frame_bytes: Option<usize>,
    is_pic_v2: bool,
) -> (Option<DecodedId3v2Picture>, bool) {
    struct FrameReader<'a, 'b> {
        cursor: &'a mut UnsynchCursor<'b>,
        limit: Option<usize>,
        consumed: usize,
        hit_eof: bool,
    }

    impl FrameReader<'_, '_> {
        fn next_byte(&mut self) -> Option<u8> {
            if self.limit.is_some_and(|limit| self.consumed >= limit) {
                return None;
            }
            match self.cursor.next_byte() {
                Some(b) => {
                    self.consumed += 1;
                    Some(b)
                }
                None => {
                    self.hit_eof = true;
                    None
                }
            }
        }

        fn remaining_hint(&self) -> usize {
            self.limit.map_or(
                self.cursor.bytes.len().saturating_sub(self.cursor.pos),
                |limit| limit.saturating_sub(self.consumed),
            )
        }

        fn finish(self, res: Option<DecodedId3v2Picture>) -> (Option<DecodedId3v2Picture>, bool) {
            let mut ok = !self.hit_eof;
            if let Some(limit) = self.limit
                && self.consumed < limit
                && !self.cursor.skip(limit - self.consumed)
            {
                ok = false;
            }
            (if ok { res } else { None }, ok)
        }
    }

    let mut reader = FrameReader {
        cursor,
        limit: max_frame_bytes,
        consumed: 0,
        hit_eof: false,
    };

    let Some(encoding) = reader.next_byte() else {
        return reader.finish(None);
    };
    let pic_type = if is_pic_v2 {
        for _ in 0..3 {
            if reader.next_byte().is_none() {
                return reader.finish(None);
            }
        }
        let Some(pt) = reader.next_byte() else {
            return reader.finish(None);
        };
        pt
    } else {
        let mut mime_len = 0usize;
        let mut found_nul = false;
        while mime_len <= 256 {
            let Some(b) = reader.next_byte() else {
                return reader.finish(None);
            };
            if b == 0 {
                found_nul = true;
                break;
            }
            mime_len += 1;
        }
        if !found_nul {
            return reader.finish(None);
        }
        let Some(pt) = reader.next_byte() else {
            return reader.finish(None);
        };
        pt
    };

    // Consume NUL-terminated description (bounded to `ID3V2_PIC_DESC_MAX`).
    match encoding {
        0 | 3 => {
            let mut desc_len = 0usize;
            let mut found = false;
            while desc_len <= ID3V2_PIC_DESC_MAX {
                let Some(b) = reader.next_byte() else {
                    return reader.finish(None);
                };
                if b == 0 {
                    found = true;
                    break;
                }
                desc_len += 1;
            }
            if !found {
                return reader.finish(None);
            }
        }
        1 | 2 => {
            let mut desc_len = 0usize;
            let mut found = false;
            while desc_len <= ID3V2_PIC_DESC_MAX {
                let Some(b0) = reader.next_byte() else {
                    return reader.finish(None);
                };
                let Some(b1) = reader.next_byte() else {
                    return reader.finish(None);
                };
                if b0 == 0 && b1 == 0 {
                    found = true;
                    break;
                }
                desc_len += 2;
            }
            if !found {
                return reader.finish(None);
            }
        }
        _ => return reader.finish(None),
    }

    let cap_hint = reader.remaining_hint().min(COVER_MAX);
    let mut image = Vec::with_capacity(cap_hint);
    while let Some(b) = reader.next_byte() {
        if image.len() >= COVER_MAX {
            return reader.finish(None);
        }
        image.push(b);
    }
    if reader.hit_eof && reader.limit.is_some_and(|limit| reader.consumed < limit) {
        return (None, false);
    }
    let res = picture_type(&image).map(|mime| (pic_type == 0x03, mime, image));
    (res, true)
}

/// Extract the best bounded cover (`<= COVER_MAX`, preferring `CoverFront`) directly from the
/// already-validated ID3v2 spans (enforcing enclosing chunk limits) when `read_cover_art(false)`
/// was used to avoid allocating an oversized picture frame in `lofty`.
#[cfg(feature = "audio")]
fn extract_bounded_id3v2_cover(data: &[u8], spans: &[Id3v2Span]) -> Option<(String, Vec<u8>)> {
    let mut fallback: Option<(String, Vec<u8>)> = None;
    for span in spans.iter().filter(|span| span.validated) {
        let scope = &data[..span.limit.min(data.len())];
        let pos = span.start;
        if scope.len().saturating_sub(pos) < 10 {
            continue;
        }
        let major = scope[pos + 3];
        let tag_flags = scope[pos + 5];
        let tag_unsynch = (tag_flags & 0x80) != 0;
        let tag_size = unsynch_u32(&scope[pos + 6..pos + 10]);

        if major == 2 {
            let body_start = pos + 10;
            let body_end = body_start
                .saturating_add(tag_size as usize)
                .min(scope.len());
            let mut cursor = UnsynchCursor::new(&scope[body_start..body_end], tag_unsynch);
            while let Some(hdr) = cursor.read_exact::<6>() {
                if hdr[0] == 0 {
                    break;
                }
                let frame_size =
                    ((hdr[3] as usize) << 16) | ((hdr[4] as usize) << 8) | (hdr[5] as usize);
                if &hdr[..3] == b"PIC" {
                    let (decoded, intact) =
                        decode_bounded_id3v2_picture(&mut cursor, Some(frame_size), true);
                    if let Some((is_front, mime, bytes)) = decoded {
                        if is_front {
                            return Some((mime.to_string(), bytes));
                        }
                        if fallback.is_none() {
                            fallback = Some((mime.to_string(), bytes));
                        }
                    }
                    if !intact {
                        break;
                    }
                } else if !cursor.skip(frame_size) {
                    break;
                }
            }
            continue;
        }
        if major != 3 && major != 4 {
            continue;
        }
        let has_ext = (tag_flags & 0x40) != 0;
        let (cursor_start, ext_size) = if has_ext {
            match parse_id3v2_ext_header(scope, pos, major, tag_size) {
                Id3v2ExtHeader::Valid {
                    frame_start,
                    ext_size,
                } => (frame_start, ext_size),
                _ => continue,
            }
        } else {
            (pos + 10, 0)
        };
        let body_len = (tag_size.saturating_sub(ext_size)) as usize;
        let body_end = cursor_start.saturating_add(body_len).min(scope.len());
        let raw_body = &scope[cursor_start..body_end];

        if major == 4 {
            // ID3v2.4 applies unsynchronisation per-frame (`tag_unsynch || fh.frame_unsynch`), so
            // frame headers sit directly on `raw_body` and `fh.size` is exact raw frame length.
            let mut offset = 0usize;
            while raw_body.len().saturating_sub(offset) >= 10 {
                let hdr: [u8; 10] = raw_body[offset..offset + 10]
                    .try_into()
                    .expect("slice has at least 10 bytes");
                if hdr[0] == 0 {
                    break;
                }
                let fh = parse_id3v2_frame_header(&hdr, 4);
                let frame_start = offset + 10;
                let Some(frame_end) = frame_start.checked_add(fh.size) else {
                    break;
                };
                if frame_end > raw_body.len() {
                    break;
                }
                if &fh.id == b"APIC"
                    && !fh.encrypted
                    && !fh.compressed
                    && let Some(raw_content) =
                        raw_body[frame_start..frame_end].get(fh.payload_skip..)
                {
                    let mut frame_cursor =
                        UnsynchCursor::new(raw_content, tag_unsynch || fh.frame_unsynch);
                    let (decoded, _) = decode_bounded_id3v2_picture(&mut frame_cursor, None, false);
                    if let Some((is_front, mime, bytes)) = decoded {
                        if is_front {
                            return Some((mime.to_string(), bytes));
                        }
                        if fallback.is_none() {
                            fallback = Some((mime.to_string(), bytes));
                        }
                    }
                }
                offset = frame_end;
            }
        } else {
            let mut cursor = UnsynchCursor::new(raw_body, tag_unsynch);
            while let Some(hdr) = cursor.read_exact::<10>() {
                if hdr[0] == 0 {
                    break;
                }
                let fh = parse_id3v2_frame_header(&hdr, 3);
                let is_apic = &fh.id == b"APIC";
                let is_pic = &fh.id == b"PIC\0";
                if (is_apic || is_pic) && !fh.encrypted && !fh.compressed {
                    if fh.payload_skip > fh.size {
                        if !cursor.skip(fh.size) {
                            break;
                        }
                        continue;
                    }
                    if !cursor.skip(fh.payload_skip) {
                        break;
                    }
                    let (decoded, intact) = decode_bounded_id3v2_picture(
                        &mut cursor,
                        Some(fh.size - fh.payload_skip),
                        is_pic,
                    );
                    if let Some((is_front, mime, bytes)) = decoded {
                        if is_front {
                            return Some((mime.to_string(), bytes));
                        }
                        if fallback.is_none() {
                            fallback = Some((mime.to_string(), bytes));
                        }
                    }
                    if !intact {
                        break;
                    }
                } else if !cursor.skip(fh.size) {
                    break;
                }
            }
        }
    }
    fallback
}

#[cfg(all(test, feature = "audio"))]
fn has_compressed_id3v2(data: &[u8]) -> bool {
    preflight_id3v2(data).unsafe_tag
}

#[cfg(feature = "audio")]
#[derive(Debug, Clone, Copy)]
struct Mp4Atom {
    fourcc: [u8; 4],
    len_raw: u32,
    payload_start: usize,
    /// Declared end of this atom (may exceed `data.len()` if truncated).
    end: usize,
}

/// Read one MP4 atom header at exact offset `pos` within `parent_end`, delegating checked
/// 32-bit/64-bit/size-0 parsing to [`crate::sniff::parse_mp4_box_header`] while rejecting `lofty
/// 0.25.5` underflow vectors (`----`/`mean`/`name`/`data` extended, EOF-extending, or undersized).
#[cfg(feature = "audio")]
fn read_mp4_atom(data: &[u8], pos: usize, parent_end: usize) -> Result<Option<Mp4Atom>, ()> {
    let Some(header_end) = pos.checked_add(8) else {
        return Ok(None);
    };
    if header_end > parent_end || header_end > data.len() {
        return Ok(None);
    }
    let header = &data[pos..header_end];
    let len_raw = u32::from_be_bytes([header[0], header[1], header[2], header[3]]);
    let fourcc = [header[4], header[5], header[6], header[7]];

    // Reject extended (`len_raw == 1`), EOF-extending (`len_raw == 0`), or undersized freeform /
    // data atoms at actual container boundaries (prevents `lofty 0.25.5` underflows).
    if &fourcc == b"----" && (len_raw == 0 || len_raw == 1 || len_raw < 16) {
        return Err(());
    }
    if (&fourcc == b"mean" || &fourcc == b"name") && (len_raw == 0 || len_raw == 1 || len_raw < 12)
    {
        return Err(());
    }
    if &fourcc == b"data" && (len_raw == 0 || len_raw == 1 || len_raw < 16) {
        return Err(());
    }

    let Some(parsed) = crate::sniff::parse_mp4_box_header(data, pos, parent_end) else {
        return Ok(None);
    };
    let Some(end) = parsed.box_end else {
        return Ok(None);
    };
    Ok(Some(Mp4Atom {
        fourcc: parsed.box_type,
        len_raw: parsed.len_raw,
        payload_start: parsed.payload_start,
        end,
    }))
}

#[cfg(feature = "audio")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Mp4Context {
    TopLevel,
    Moov,
    Udta,
    Meta,
    Ilst,
    IlstItem,
    Freeform,
}

#[cfg(feature = "audio")]
fn scan_mp4_children(
    data: &[u8],
    mut pos: usize,
    end: usize,
    ctx: Mp4Context,
    visited: &mut usize,
) -> bool {
    let limit = end.min(data.len());
    while limit.saturating_sub(pos) >= 8 {
        *visited += 1;
        if *visited > MP4_MAX_ATOMS {
            return true;
        }
        let atom = match read_mp4_atom(data, pos, limit) {
            Ok(Some(atom)) => atom,
            Ok(None) => break,
            Err(()) => return true,
        };
        if ctx == Mp4Context::Meta && atom.len_raw == 0 {
            return true;
        }

        let child_limit = atom.end.min(data.len());
        let unsafe_child = match (ctx, &atom.fourcc) {
            (Mp4Context::TopLevel, b"moov") => scan_mp4_children(
                data,
                atom.payload_start,
                child_limit,
                Mp4Context::Moov,
                visited,
            ),
            (Mp4Context::TopLevel | Mp4Context::Moov | Mp4Context::Udta, b"meta") => {
                scan_mp4_meta(data, atom.payload_start, atom.end, visited)
            }
            (Mp4Context::Moov, b"udta") => scan_mp4_children(
                data,
                atom.payload_start,
                child_limit,
                Mp4Context::Udta,
                visited,
            ),
            (Mp4Context::Meta, b"ilst") => scan_mp4_children(
                data,
                atom.payload_start,
                child_limit,
                Mp4Context::Ilst,
                visited,
            ),
            (Mp4Context::Ilst, b"----") => scan_mp4_children(
                data,
                atom.payload_start,
                child_limit,
                Mp4Context::Freeform,
                visited,
            ),
            (Mp4Context::Ilst, fourcc) if fourcc != b"free" && fourcc != b"skip" => {
                scan_mp4_children(
                    data,
                    atom.payload_start,
                    child_limit,
                    Mp4Context::IlstItem,
                    visited,
                )
            }
            _ => {
                // Skip payloads of non-container atoms (`mdat`, `ftyp`, `free`, `data`, `mean`,
                // `name`, `trak`, etc.) so audio samples and cover artwork never cause false
                // positives.
                false
            }
        };
        if unsafe_child {
            return true;
        }

        // Stop advancing once an atom reaches or overshoots the parent's available data so `pos`
        // can never exceed `limit` or wrap unchecked arithmetic on 32-bit targets.
        if atom.end <= pos || atom.end >= limit {
            break;
        }
        pos = atom.end;
    }
    false
}

/// Inspect a `meta` atom matching `lofty 0.25.5`'s `meta_is_full` heuristic and catching
/// EOF-extending (`len_raw == 0`) children even when `meta`'s declared end overshoots `moov`.
#[cfg(feature = "audio")]
fn scan_mp4_meta(data: &[u8], payload_start: usize, meta_end: usize, visited: &mut usize) -> bool {
    let is_meta_child_ident =
        |ident: &[u8]| matches!(ident, b"hdlr" | b"ilst" | b"mhdr" | b"ctry" | b"lang");
    let Some(ident_start) = payload_start.checked_add(4) else {
        return false;
    };
    let Some(ident_end) = payload_start.checked_add(8) else {
        return false;
    };
    let children_start = match data.get(ident_start..ident_end) {
        Some(ident) if is_meta_child_ident(ident) => payload_start,
        Some(_) => ident_start,
        None => return false,
    };
    // Check the first child against `data.len()` directly in case `meta` overshot `moov`'s end
    // (the exact condition that triggers `end - pos` underflow in `lofty 0.25.5`).
    if let Some(first_hdr_end) = children_start.checked_add(8)
        && let Some(first_hdr) = data.get(children_start..first_hdr_end)
        && &first_hdr[0..4] == b"\x00\x00\x00\x00"
        && is_meta_child_ident(&first_hdr[4..8])
    {
        return true;
    }
    scan_mp4_children(
        data,
        children_start,
        meta_end.min(data.len()),
        Mp4Context::Meta,
        visited,
    )
}

/// Reject MP4 extended-size or undersized freeform/data atoms (`----`, `mean`, `name`, `data`)
/// and EOF-extending `meta` child atoms by traversing actual MP4 atom boundaries rather than
/// raw byte windows over media/artwork payloads.
#[cfg(feature = "audio")]
fn has_mp4_extended_freeform_atom(data: &[u8]) -> bool {
    if lofty::file::FileType::from_buffer(&data[..data.len().min(36)])
        != Some(lofty::file::FileType::Mp4)
    {
        return false;
    }
    let mut visited = 0usize;
    scan_mp4_children(data, 0, data.len(), Mp4Context::TopLevel, &mut visited)
}

/// Mirror `lofty 0.25.5` `Id3v2Header::parse` + `full_tag_size()` for a leading ID3v2 tag at
/// offset 0, returning `None` if `lofty` would reject or ignore the header.
#[cfg(feature = "audio")]
fn leading_id3v2_full_tag_size(data: &[u8]) -> Option<u64> {
    if !data.starts_with(b"ID3") || data.len() < 10 {
        return None;
    }
    let major = data[3];
    if !matches!(major, 2..=4) {
        return None;
    }
    let flags = data[5];
    if major == 2 && (flags & 0x40) != 0 {
        return None;
    }
    let size = unsynch_u32(&data[6..10]);
    let has_footer = (major == 3 || major == 4) && (flags & 0x10) != 0;
    let has_ext = (major == 3 || major == 4) && (flags & 0x40) != 0;
    let mut ext_size = 0u32;
    if has_ext {
        if major == 3 && (flags & 0x80) != 0 {
            return None;
        }
        match parse_id3v2_ext_header(data, 0, major, size) {
            Id3v2ExtHeader::Valid {
                ext_size: parsed_ext,
                ..
            } => ext_size = parsed_ext,
            Id3v2ExtHeader::Invalid | Id3v2ExtHeader::Desync => return None,
        }
    }
    let footer_len = if has_footer { 10u64 } else { 0u64 };
    Some(u64::from(size) + 10 + u64::from(ext_size) + footer_len)
}

/// Reject WavPack/APE files whose trailing `APETAGEX` footer declares a total tag size larger than
/// the bytes remaining after subtracting an optional trailing 128-byte ID3v1 tag and (for APE
/// streams containing `MAC `) an optional leading ID3v2 tag (`lofty 0.25.5` `wavpack/read.rs:63`
/// and `ape/read.rs:48,157` perform unchecked `stream_length -= header.size`).
#[cfg(feature = "audio")]
fn has_oversized_ape_footer(data: &[u8]) -> bool {
    let tail_end = if data.len() >= 128 && &data[data.len() - 128..data.len() - 125] == b"TAG" {
        data.len() - 128
    } else {
        data.len()
    };
    if tail_end < 32 {
        return false;
    }
    let footer = &data[tail_end - 32..tail_end];
    if &footer[0..8] != b"APETAGEX" {
        return false;
    }
    let version = u32::from_le_bytes([footer[8], footer[9], footer[10], footer[11]]);
    let size = u32::from_le_bytes([footer[12], footer[13], footer[14], footer[15]]);
    if size < 32 {
        return false;
    }
    let total = if version == 2000 {
        u64::from(size) + 32
    } else {
        u64::from(size)
    };
    let mut remaining = tail_end as u64;
    if data.starts_with(b"ID3")
        && data.windows(4).any(|w| w == b"MAC ")
        && let Some(id3v2_full) = leading_id3v2_full_tag_size(data)
    {
        remaining = remaining.saturating_sub(id3v2_full);
    }
    total > remaining
}

/// Check whether a raw VorbisComment payload (`vendor_len || vendor || item_count || ...`) declares
/// more than [`VORBIS_COMMENTS_MAX`] items (`lofty 0.25.5` does an infallible `Vec::with_capacity`)
/// OR contains a deprecated `COVERART=` entry decoding to `< 8` bytes (which panics
/// `Picture::mimetype_from_bin` on `&bytes[..8]` in `lofty 0.25.5`).
#[cfg(feature = "audio")]
fn vorbis_comment_is_unsafe(payload: &[u8]) -> bool {
    if payload.len() < 4 {
        return false;
    }
    let vendor_len = u32::from_le_bytes([payload[0], payload[1], payload[2], payload[3]]) as usize;
    let Some(count_off) = 4usize.checked_add(vendor_len) else {
        return true;
    };
    let Some(count_end) = count_off.checked_add(4) else {
        return false;
    };
    let Some(count_bytes) = payload.get(count_off..count_end) else {
        return false;
    };
    let count = u32::from_le_bytes([
        count_bytes[0],
        count_bytes[1],
        count_bytes[2],
        count_bytes[3],
    ]);
    if count > VORBIS_COMMENTS_MAX {
        return true;
    }
    let mut cursor = count_end;
    for _ in 0..count {
        let Some(len_end) = cursor.checked_add(4) else {
            break;
        };
        let Some(len_bytes) = payload.get(cursor..len_end) else {
            break;
        };
        let item_len =
            u32::from_le_bytes([len_bytes[0], len_bytes[1], len_bytes[2], len_bytes[3]]) as usize;
        let Some(item_end) = len_end.checked_add(item_len) else {
            break;
        };
        let Some(item) = payload.get(len_end..item_end) else {
            break;
        };
        if item.len() >= 9 && item[..9].eq_ignore_ascii_case(b"COVERART=") && item.len() - 9 < 16 {
            return true;
        }
        cursor = item_end;
    }
    false
}

/// O(1)-memory streaming scanner for an Ogg Vorbis/Opus/Speex comment packet (packet #1).
#[cfg(feature = "audio")]
#[derive(Default)]
struct OggCommentScanner {
    magic: [u8; 8],
    magic_len: usize,
    prefix_stripped: bool,
    vendor_len_buf: [u8; 4],
    vendor_len_have: usize,
    vendor_remaining: usize,
    count_buf: [u8; 4],
    count_have: usize,
    items_remaining: u32,
    item_len_buf: [u8; 4],
    item_len_have: usize,
    item_total_len: usize,
    item_remaining: usize,
    item_prefix: [u8; 9],
    item_prefix_have: usize,
}

#[cfg(feature = "audio")]
impl OggCommentScanner {
    fn feed_body(&mut self, mut bytes: &[u8]) -> Option<bool> {
        while !bytes.is_empty() {
            if self.vendor_len_have < 4 {
                let take = (4 - self.vendor_len_have).min(bytes.len());
                self.vendor_len_buf[self.vendor_len_have..self.vendor_len_have + take]
                    .copy_from_slice(&bytes[..take]);
                self.vendor_len_have += take;
                bytes = &bytes[take..];
                if self.vendor_len_have == 4 {
                    self.vendor_remaining = u32::from_le_bytes(self.vendor_len_buf) as usize;
                }
            } else if self.vendor_remaining > 0 {
                let skip = self.vendor_remaining.min(bytes.len());
                self.vendor_remaining -= skip;
                bytes = &bytes[skip..];
            } else if self.count_have < 4 {
                let take = (4 - self.count_have).min(bytes.len());
                self.count_buf[self.count_have..self.count_have + take]
                    .copy_from_slice(&bytes[..take]);
                self.count_have += take;
                bytes = &bytes[take..];
                if self.count_have == 4 {
                    let count = u32::from_le_bytes(self.count_buf);
                    if count > VORBIS_COMMENTS_MAX {
                        return Some(true);
                    }
                    self.items_remaining = count;
                    if self.items_remaining == 0 {
                        return Some(false);
                    }
                }
            } else if self.items_remaining > 0 {
                if self.item_len_have < 4 {
                    let take = (4 - self.item_len_have).min(bytes.len());
                    self.item_len_buf[self.item_len_have..self.item_len_have + take]
                        .copy_from_slice(&bytes[..take]);
                    self.item_len_have += take;
                    bytes = &bytes[take..];
                    if self.item_len_have == 4 {
                        self.item_total_len = u32::from_le_bytes(self.item_len_buf) as usize;
                        self.item_remaining = self.item_total_len;
                        self.item_prefix_have = 0;
                        if self.item_remaining == 0 {
                            self.items_remaining -= 1;
                            self.item_len_have = 0;
                            if self.items_remaining == 0 {
                                return Some(false);
                            }
                        }
                    }
                } else {
                    if self.item_prefix_have < 9 {
                        let need = (9 - self.item_prefix_have).min(self.item_remaining);
                        let take = need.min(bytes.len());
                        self.item_prefix[self.item_prefix_have..self.item_prefix_have + take]
                            .copy_from_slice(&bytes[..take]);
                        self.item_prefix_have += take;
                        self.item_remaining -= take;
                        bytes = &bytes[take..];
                        if self.item_prefix_have == 9
                            && self.item_prefix.eq_ignore_ascii_case(b"COVERART=")
                            && self.item_total_len < 25
                        {
                            return Some(true);
                        }
                    } else {
                        let skip = self.item_remaining.min(bytes.len());
                        self.item_remaining -= skip;
                        bytes = &bytes[skip..];
                    }
                    if self.item_remaining == 0 {
                        self.items_remaining -= 1;
                        self.item_len_have = 0;
                        if self.items_remaining == 0 {
                            return Some(false);
                        }
                    }
                }
            } else {
                return Some(false);
            }
        }
        None
    }

    fn feed_packet(&mut self, mut bytes: &[u8]) -> Option<bool> {
        // Buffer up to 8 bytes first to detect `\x03vorbis` (7 B) or `OpusTags` (8 B) magic
        // (Speex comment packets have no magic prefix).
        if !self.prefix_stripped {
            while self.magic_len < 8 && !bytes.is_empty() {
                self.magic[self.magic_len] = bytes[0];
                self.magic_len += 1;
                bytes = &bytes[1..];
            }
            if self.magic_len < 8 {
                return None;
            }
            self.prefix_stripped = true;
            let magic = self.magic;
            let leftover: &[u8] = if &magic[..7] == b"\x03vorbis" {
                &magic[7..8]
            } else if &magic == b"OpusTags" {
                &[]
            } else {
                &magic[..]
            };
            if let Some(res) = self.feed_body(leftover) {
                return Some(res);
            }
        }
        self.feed_body(bytes)
    }
}

/// Scan an Ogg container's header packets in O(1) memory (first 2 packets for Opus/Speex, first 3
/// packets for Vorbis where `lofty` also reads the setup header packet).
///
/// Counts the complete buffered bytes of every header packet `lofty` reads against
/// [`ENCODED_METADATA_LIMIT`] even after the Vorbis comment scanner finishes, so trailing padding
/// in the comment packet or an oversized third Vorbis setup packet cannot bypass the budget.
///
/// When `track_serial` is `true`, tracks the primary logical stream's `serial_number` from page 0,
/// skips pages belonging to interleaved foreign serials, and resyncs forward on `b"OggS"` within
/// a bounded work budget. When `track_serial` is `false`, mirrors `ogg_pager 0.8.0`'s contiguous
/// serial-blind `Packets::read_count` so a malicious comment packet placed on a foreign serial
/// page immediately after BOS cannot slip through either.
#[cfg(feature = "audio")]
fn scan_ogg_comments(data: &[u8], track_serial: bool) -> bool {
    if data.len() < 27 || !data.starts_with(b"OggS") {
        return false;
    }
    let primary_serial = u32::from_le_bytes([data[14], data[15], data[16], data[17]]);
    let max_resync_bytes = data.len().min(64 * 1024);
    let mut resync_bytes = 0usize;
    let mut pages_seen = 0usize;
    let mut header_bytes = 0usize;
    let mut packet_index = 0usize;
    let mut packets_to_count = 2usize;
    let mut ident_magic = [0u8; 7];
    let mut ident_len = 0usize;
    let mut comment_done = false;
    let mut scanner = OggCommentScanner::default();
    let mut pos = 0usize;

    while pos + 27 <= data.len() {
        if &data[pos..pos + 4] != b"OggS" {
            if !track_serial {
                break;
            }
            // Bound the resynchronisation search itself to the remaining 64 KiB budget so a file
            // without another `"OggS"` marker does not scan up to 64 MiB before tripping the cap.
            let budget_left = max_resync_bytes.saturating_sub(resync_bytes);
            let search_end = pos
                .saturating_add(budget_left)
                .saturating_add(4)
                .min(data.len());
            let Some(rel) = data[pos..search_end].windows(4).position(|w| w == b"OggS") else {
                return search_end < data.len();
            };
            resync_bytes = resync_bytes.saturating_add(rel);
            if resync_bytes > max_resync_bytes {
                return true;
            }
            pos += rel;
            if pos + 27 > data.len() {
                break;
            }
        }

        pages_seen += 1;
        if pages_seen > OGG_MAX_HEADER_PAGES {
            return true;
        }

        let Some(page) = crate::sniff::parse_ogg_page_header(data, pos) else {
            if !track_serial {
                break;
            }
            pos += 4;
            continue;
        };
        if page.lacing.is_empty() {
            if !track_serial {
                break;
            }
            pos += 4;
            continue;
        }
        let Some(page_end) = page.page_end else {
            return false;
        };
        if page_end > data.len() {
            return false;
        }

        if track_serial && page.serial != primary_serial {
            pos = page_end;
            continue;
        }

        let mut seg_cursor = page.body_start;
        for &seg_len in page.lacing {
            let len = usize::from(seg_len);
            let seg_end = seg_cursor + len;
            header_bytes = header_bytes.saturating_add(len);
            if header_bytes > ENCODED_METADATA_LIMIT {
                return true;
            }
            let seg = &data[seg_cursor..seg_end];
            if packet_index == 0 && ident_len < ident_magic.len() {
                let take = (ident_magic.len() - ident_len).min(seg.len());
                ident_magic[ident_len..ident_len + take].copy_from_slice(&seg[..take]);
                ident_len += take;
                if ident_len == ident_magic.len() && &ident_magic == b"\x01vorbis" {
                    packets_to_count = 3;
                }
            } else if packet_index == 1 && !comment_done {
                match scanner.feed_packet(seg) {
                    Some(true) => return true,
                    Some(false) => comment_done = true,
                    None => {}
                }
            }
            seg_cursor = seg_end;
            if seg_len < 255 {
                packet_index += 1;
                if packet_index >= packets_to_count {
                    return false;
                }
            }
        }
        pos = page_end;
    }
    false
}

/// Inspect FLAC `VORBIS_COMMENT` metadata blocks and Ogg comment packets (Vorbis, Opus, Speex)
/// without allocating, rejecting oversized `number_of_items` counts and `< 8`-byte `COVERART=`
/// entries before `lofty` reads them.
///
/// Uses container-aware FLAC discovery: offset `0` for raw `fLaC` streams, or a bounded 4 KiB
/// window immediately following any leading ID3v2 tag chain, avoiding scanning artwork or PCM
/// payloads for accidental `"fLaC"` byte sequences.
#[cfg(feature = "audio")]
fn has_oversized_vorbis_comments(data: &[u8]) -> bool {
    let inspect_flac_at = |flac_pos: usize, total_blocks: &mut usize| -> bool {
        let mut cursor = flac_pos + 4;
        let Some(first_hdr) = data.get(cursor..cursor + 4) else {
            return false;
        };
        let first_type = first_hdr[0] & 0x7F;
        let first_len = u32::from_be_bytes([0, first_hdr[1], first_hdr[2], first_hdr[3]]) as usize;
        if first_type != 0 || first_len < 14 {
            return false;
        }
        while cursor + 4 <= data.len() {
            *total_blocks += 1;
            if *total_blocks > 4096 {
                return true;
            }
            let hdr = &data[cursor..cursor + 4];
            let is_last = (hdr[0] & 0x80) != 0;
            let block_type = hdr[0] & 0x7F;
            let block_len = u32::from_be_bytes([0, hdr[1], hdr[2], hdr[3]]) as usize;
            cursor += 4;
            let Some(end) = cursor.checked_add(block_len) else {
                break;
            };
            if end > data.len() {
                break;
            }
            if block_type == 4 && vorbis_comment_is_unsafe(&data[cursor..end]) {
                return true;
            }
            cursor = end;
            if is_last {
                break;
            }
        }
        false
    };

    if data.starts_with(b"fLaC") {
        let mut total_blocks = 0usize;
        if inspect_flac_at(0, &mut total_blocks) {
            return true;
        }
    } else if data.starts_with(b"ID3") {
        // Advance past consecutive leading ID3v2 tags (never scanning tag bodies/artwork), then
        // search only a bounded 4 KiB window right after the leading tag chain for `"fLaC"`.
        let mut pos = 0usize;
        for _ in 0..64 {
            let Some(hdr) = data.get(pos..pos.saturating_add(10)) else {
                break;
            };
            if &hdr[0..3] != b"ID3" {
                break;
            }
            let major = hdr[3];
            let flags = hdr[5];
            let tag_size = unsynch_u32(&hdr[6..10]) as usize;
            let footer = if major == 4 && (flags & 0x10) != 0 {
                10usize
            } else {
                0usize
            };
            let Some(next) = pos
                .checked_add(10)
                .and_then(|v| v.checked_add(tag_size))
                .and_then(|v| v.checked_add(footer))
            else {
                break;
            };
            if next <= pos || next > data.len() {
                break;
            }
            pos = next;
        }
        if data.get(pos..pos.saturating_add(3)) == Some(b"ID3") {
            return true;
        }
        let scan_end = pos.saturating_add(ID3V2_PREFIX_SCAN_MAX).min(data.len());
        let mut total_blocks = 0usize;
        for rel in data[pos..scan_end]
            .windows(4)
            .enumerate()
            .filter_map(|(i, w)| (w == b"fLaC").then_some(i))
        {
            if inspect_flac_at(pos + rel, &mut total_blocks) {
                return true;
            }
        }
    }

    data.starts_with(b"OggS") && (scan_ogg_comments(data, true) || scan_ogg_comments(data, false))
}

/// Zero-copy `Read + Seek` view that normalizes a 64-bit extended-size MP4 `ftyp` header
/// (`size == 1`, `24 <= largesize <= 4096`) into an equivalent 32-bit `ftyp` header so pinned
/// `lofty 0.25.5` (`mp4/read/mod.rs:40`, which seeks `atom.len - 12` instead of `atom.len - 20`
/// after an extended `ftyp` header) lands on the exact start of `moov`.
#[cfg(feature = "audio")]
struct ExtendedFtypReader<'a> {
    header: [u8; 8],
    rest: &'a [u8],
    pos: usize,
}

#[cfg(feature = "audio")]
impl<'a> ExtendedFtypReader<'a> {
    fn try_new(data: &'a [u8]) -> Option<Self> {
        if data.len() < 24 || &data[0..8] != b"\x00\x00\x00\x01ftyp" {
            return None;
        }
        let large_size = u64::from_be_bytes([
            data[8], data[9], data[10], data[11], data[12], data[13], data[14], data[15],
        ]);
        if !(24..=4096).contains(&large_size) || (large_size as usize) > data.len() {
            return None;
        }
        let compact_size = (large_size - 8) as u32;
        let mut header = [0u8; 8];
        header[0..4].copy_from_slice(&compact_size.to_be_bytes());
        header[4..8].copy_from_slice(b"ftyp");
        Some(Self {
            header,
            rest: &data[16..],
            pos: 0,
        })
    }

    fn total_len(&self) -> usize {
        self.header.len() + self.rest.len()
    }
}

#[cfg(feature = "audio")]
impl std::io::Read for ExtendedFtypReader<'_> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let mut written = 0usize;
        if self.pos < self.header.len() && !buf.is_empty() {
            let n = (self.header.len() - self.pos).min(buf.len());
            buf[..n].copy_from_slice(&self.header[self.pos..self.pos + n]);
            self.pos += n;
            written += n;
        }
        if written < buf.len() && self.pos >= self.header.len() {
            let rest_off = self.pos - self.header.len();
            if rest_off < self.rest.len() {
                let n = (self.rest.len() - rest_off).min(buf.len() - written);
                buf[written..written + n].copy_from_slice(&self.rest[rest_off..rest_off + n]);
                self.pos += n;
                written += n;
            }
        }
        Ok(written)
    }
}

#[cfg(feature = "audio")]
impl std::io::Seek for ExtendedFtypReader<'_> {
    fn seek(&mut self, style: std::io::SeekFrom) -> std::io::Result<u64> {
        let len = self.total_len() as i128;
        let target: i128 = match style {
            std::io::SeekFrom::Start(n) => i128::from(n),
            std::io::SeekFrom::End(n) => len + i128::from(n),
            std::io::SeekFrom::Current(n) => (self.pos as i128) + i128::from(n),
        };
        let pos = usize::try_from(target).map_err(|_| {
            std::io::Error::new(std::io::ErrorKind::InvalidInput, "invalid seek position")
        })?;
        self.pos = pos;
        Ok(pos as u64)
    }
}

#[cfg(feature = "audio")]
fn probe_audio_file(data: &[u8], read_cover_art: bool) -> Option<lofty::file::TaggedFile> {
    use lofty::{
        config::{ParseOptions, ParsingMode},
        probe::Probe,
    };
    let parse_options = ParseOptions::new()
        .read_properties(false)
        .read_cover_art(read_cover_art)
        .parsing_mode(ParsingMode::Strict);
    if let Some(reader) = ExtendedFtypReader::try_new(data) {
        return Probe::new(reader)
            .options(parse_options)
            .guess_file_type()
            .ok()?
            .read()
            .ok();
    }
    Probe::new(std::io::Cursor::new(data))
        .options(parse_options)
        .guess_file_type()
        .ok()?
        .read()
        .ok()
}

/// Truncate `text` to at most `max_bytes` bytes on a UTF-8 character boundary.
#[cfg(feature = "audio")]
fn bound_text(text: &str, max_bytes: usize) -> String {
    text[..text.floor_char_boundary(max_bytes)].to_string()
}

/// Decode a bounded MP4 `ilst` `data` text atom (`type_indicator == 1` UTF-8 or `2` UTF-16BE).
#[cfg(feature = "audio")]
fn decode_mp4_text_data(data_payload: &[u8]) -> Option<String> {
    const MAX_MP4_TEXT_ATOM_BYTES: usize = 64 * 1024;
    if data_payload.len() < 8 {
        return None;
    }
    let type_indicator = u32::from_be_bytes([
        data_payload[0],
        data_payload[1],
        data_payload[2],
        data_payload[3],
    ]) & 0x00FF_FFFF;
    let raw = &data_payload[8..];
    if raw.is_empty() || raw.len() > MAX_MP4_TEXT_ATOM_BYTES {
        return None;
    }
    let decoded = match type_indicator {
        1 => std::str::from_utf8(raw).ok()?.to_string(),
        2 => {
            if !raw.len().is_multiple_of(2) {
                return None;
            }
            let units = raw
                .as_chunks::<2>()
                .0
                .iter()
                .map(|pair| u16::from_be_bytes(*pair));
            char::decode_utf16(units)
                .collect::<Result<String, _>>()
                .ok()?
        }
        _ => return None,
    };
    let trimmed = decoded.trim();
    (!trimmed.is_empty()).then(|| bound_text(trimmed, TAG_TEXT_MAX))
}

/// Bounded, zero-allocation-for-oversized-artwork fallback for MP4 containers whose `ilst` box
/// exceeds [`ENCODED_METADATA_LIMIT`] due to an oversized `covr` atom (since `lofty 0.25.5`
/// allocates the entire `ilst` box before checking `read_cover_art`). Walks `moov -> [udta ->]
/// meta -> ilst` reusing [`crate::sniff::parse_mp4_box_header`], recovering `©nam`/`©ART`/`©alb`/
/// `©day` text tags and any valid `<= COVER_MAX` `covr` image.
#[cfg(feature = "audio")]
fn extract_mp4_ilst_fallback(data: &[u8]) -> Option<Tags> {
    use lofty::{config::ParsingMode, tag::items::Timestamp};

    if data.len() < 16 || &data[4..8] != b"ftyp" {
        return None;
    }
    let mut atoms_seen = 0usize;
    let mut find_child = |start: usize, end: usize, target: &[u8; 4]| -> Option<(usize, usize)> {
        let mut pos = start;
        while pos < end {
            atoms_seen += 1;
            if atoms_seen > MP4_MAX_ATOMS {
                return None;
            }
            let atom = crate::sniff::parse_mp4_box_header(data, pos, end)?;
            let next = atom.box_end?.min(end);
            if next <= pos || atom.payload_start > next {
                return None;
            }
            if &atom.box_type == target {
                return Some((atom.payload_start, next));
            }
            pos = next;
        }
        None
    };

    let (moov_start, moov_end) = find_child(0, data.len(), b"moov")?;
    let (meta_start, meta_end) = find_child(moov_start, moov_end, b"meta").or_else(|| {
        let (udta_start, udta_end) = find_child(moov_start, moov_end, b"udta")?;
        find_child(udta_start, udta_end, b"meta")
    })?;
    // Match `lofty`'s `meta` full-box heuristic: if bytes +4..+8 name a direct child (`hdlr`/
    // `ilst`/`mhdr`/`ctry`/`lang`), this is a non-full QuickTime `meta` atom; otherwise skip the
    // 4-byte FullBox version/flags field.
    let meta_children_start = match data.get(meta_start + 4..meta_start + 8) {
        Some(b"hdlr" | b"ilst" | b"mhdr" | b"ctry" | b"lang") => meta_start,
        _ => meta_start.checked_add(4)?,
    };
    if meta_children_start >= meta_end {
        return None;
    }
    let (ilst_start, ilst_end) = find_child(meta_children_start, meta_end, b"ilst")?;
    // Only engage this fallback when `ilst` itself exceeded `lofty`'s allocation limit so small
    // malformed MP4s rejected by `lofty`'s strict parser are never silently bypassed.
    if ilst_end.saturating_sub(ilst_start) <= ENCODED_METADATA_LIMIT {
        return None;
    }

    let mut tags = Tags::default();
    let mut pos = ilst_start;
    while pos < ilst_end {
        atoms_seen += 1;
        if atoms_seen > MP4_MAX_ATOMS {
            break;
        }
        let Some(item) = crate::sniff::parse_mp4_box_header(data, pos, ilst_end) else {
            break;
        };
        let Some(item_end) = item.box_end.map(|e| e.min(ilst_end)) else {
            break;
        };
        if item_end <= pos || item.payload_start > item_end {
            break;
        }
        if matches!(
            &item.box_type,
            b"\xa9nam" | b"\xa9ART" | b"\xa9alb" | b"\xa9day" | b"covr"
        ) {
            let mut sub_pos = item.payload_start;
            while sub_pos < item_end {
                atoms_seen += 1;
                if atoms_seen > MP4_MAX_ATOMS {
                    break;
                }
                let Some(sub) = crate::sniff::parse_mp4_box_header(data, sub_pos, item_end) else {
                    break;
                };
                let Some(sub_end) = sub.box_end.map(|e| e.min(item_end)) else {
                    break;
                };
                if sub_end <= sub_pos || sub.payload_start > sub_end {
                    break;
                }
                if &sub.box_type == b"data" {
                    let payload = &data[sub.payload_start..sub_end];
                    match &item.box_type {
                        b"\xa9nam" if tags.title.is_none() => {
                            tags.title = decode_mp4_text_data(payload);
                        }
                        b"\xa9ART" if tags.artist.is_none() => {
                            tags.artist = decode_mp4_text_data(payload);
                        }
                        b"\xa9alb" if tags.album.is_none() => {
                            tags.album = decode_mp4_text_data(payload);
                        }
                        b"\xa9day" if tags.year.is_none() => {
                            if let Some(raw_date) = decode_mp4_text_data(payload) {
                                tags.year = Timestamp::parse(
                                    &mut raw_date.as_bytes(),
                                    ParsingMode::Relaxed,
                                )
                                .ok()
                                .flatten()
                                .map(|ts| ts.year);
                            }
                        }
                        b"covr" if tags.cover.is_none() => {
                            if let Some(img) = payload.get(8..)
                                && img.len() <= COVER_MAX
                                && let Some(mime) = picture_type(img)
                            {
                                tags.cover = Some((mime.to_string(), img.to_vec()));
                            }
                        }
                        _ => {}
                    }
                }
                sub_pos = sub_end;
            }
        }
        pos = item_end;
    }

    (tags != Tags::default()).then_some(tags)
}

/// Parse an isolated RIFF/AIFF `ID3 ` chunk directly through `lofty`'s streaming ID3v2 parser
/// (`FileType::Mpeg` with `read_cover_art(false)`) when the container's chunk size exceeded
/// [`ENCODED_METADATA_LIMIT`] and prevented `lofty`'s `chunk.content()` from buffering the whole
/// chunk up front.
#[cfg(feature = "audio")]
fn probe_isolated_id3_chunk(data: &[u8], spans: &[Id3v2Span]) -> Option<lofty::file::TaggedFile> {
    use lofty::{
        config::{ParseOptions, ParsingMode},
        file::FileType,
        probe::Probe,
    };

    let is_riff_or_aiff = (data.starts_with(b"RIFF") && data.get(8..12) == Some(b"WAVE"))
        || (data.starts_with(b"FORM") && matches!(data.get(8..12), Some(b"AIFF" | b"AIFC")));
    if !is_riff_or_aiff {
        return None;
    }
    let parse_options = ParseOptions::new()
        .read_properties(false)
        .read_cover_art(false)
        .parsing_mode(ParsingMode::Strict);
    for span in spans.iter().filter(|s| s.validated) {
        let slice = data.get(span.start..span.limit.min(data.len()))?;
        // Only bypass `lofty`'s whole-chunk read when the ID3 chunk itself exceeded
        // `ENCODED_METADATA_LIMIT` (so strict rejection of malformed small WAV/AIFF files stays).
        if slice.len() <= ENCODED_METADATA_LIMIT {
            continue;
        }
        if let Ok(tagged) = Probe::with_file_type(std::io::Cursor::new(slice), FileType::Mpeg)
            .options(parse_options)
            .read()
        {
            return Some(tagged);
        }
    }
    None
}

/// The tags of the audio file `data`, if it has any: ID3, MP4, FLAC or Vorbis comments. Its
/// main tag first, then the others, as an MP3's ID3v1 after its ID3v2; the front cover, or else
/// its first picture, only if it is an image a page shows, whatever its tag calls it.
#[cfg(feature = "audio")]
pub fn tags(data: &[u8]) -> Option<Tags> {
    use lofty::{
        config::{GlobalOptions, ParsingMode, apply_global_options},
        picture::PictureType,
        prelude::TaggedFileExt,
        tag::{ItemKey, Tag, TagType, items::Timestamp},
    };

    if data.len() > MAX_AUDIO_BYTES {
        return None;
    }

    let id3_preflight = preflight_id3v2(data);
    if id3_preflight.unsafe_tag
        || has_mp4_extended_freeform_atom(data)
        || has_oversized_ape_footer(data)
        || has_oversized_vorbis_comments(data)
    {
        return None;
    }

    apply_global_options(
        GlobalOptions::new()
            .allocation_limit(ENCODED_METADATA_LIMIT)
            .preserve_format_specific_items(false),
    );

    let mut used_cover_art = !id3_preflight.oversized_picture;
    let file_opt = probe_audio_file(data, used_cover_art)
        .or_else(|| {
            // If cover-art allocation exceeded `ENCODED_METADATA_LIMIT` (e.g. a >8 MiB FLAC
            // picture block), fall back to a bounded text-only pass so text tags still recover.
            if used_cover_art {
                used_cover_art = false;
                probe_audio_file(data, false)
            } else {
                None
            }
        })
        .or_else(|| {
            // WAV/AIFF `ID3 ` chunks buffer the entire chunk in `lofty` before checking
            // `read_cover_art`; parse validated ID3 chunks via streaming `read_cover_art(false)`.
            used_cover_art = false;
            probe_isolated_id3_chunk(data, &id3_preflight.spans)
        });
    let Some(mut file) = file_opt else {
        // MP4 `ilst` allocates the entire `ilst` box in `lofty` before checking `read_cover_art`;
        // fall back to bounded direct `ilst` reading when an oversized `covr` atom tripped the cap.
        return extract_mp4_ilst_fallback(data);
    };
    let primary = file.primary_tag();
    let all: Vec<&Tag> = primary
        .into_iter()
        .chain(
            file.tags()
                .iter()
                .filter(|tag| primary.is_none_or(|p| !std::ptr::eq(*tag, p))),
        )
        .collect();
    let text = |key: ItemKey| {
        all.iter().find_map(|tag| {
            tag.get_strings(key).find_map(|value| {
                let trimmed = value.trim();
                (!trimmed.is_empty()).then(|| bound_text(trimmed, TAG_TEXT_MAX))
            })
        })
    };
    let title = text(ItemKey::TrackTitle);
    let artist = text(ItemKey::TrackArtist);
    let album = text(ItemKey::AlbumTitle);
    let year = all.iter().find_map(|tag| {
        tag.get_strings(ItemKey::RecordingDate)
            .chain(tag.get_strings(ItemKey::Year))
            .find_map(|value| {
                let trimmed = value.trim();
                (!trimmed.is_empty())
                    .then(|| {
                        Timestamp::parse(&mut trimmed.as_bytes(), ParsingMode::Relaxed)
                            .ok()
                            .flatten()
                            .map(|ts| ts.year)
                    })
                    .flatten()
            })
    });

    let mut chosen_cover: Option<(TagType, usize, &'static str)> = None;
    'select_cover: for tag in &all {
        for (pic_idx, picture) in tag.pictures().iter().enumerate() {
            let bytes = picture.data();
            if bytes.len() > COVER_MAX {
                continue;
            }
            let Some(mime) = picture_type(bytes) else {
                continue;
            };
            if picture.pic_type() == PictureType::CoverFront {
                chosen_cover = Some((tag.tag_type(), pic_idx, mime));
                break 'select_cover;
            }
            if chosen_cover.is_none() {
                chosen_cover = Some((tag.tag_type(), pic_idx, mime));
            }
        }
    }
    let has_parsed_id3v2 = file.tag(TagType::Id3v2).is_some();
    let cover = chosen_cover
        .and_then(|(tag_type, pic_idx, mime)| {
            let tag = file.tag_mut(tag_type)?;
            Some((mime.to_string(), tag.remove_picture(pic_idx).into_data()))
        })
        .or_else(|| {
            (!used_cover_art && has_parsed_id3v2)
                .then(|| extract_bounded_id3v2_cover(data, &id3_preflight.spans))
                .flatten()
        });

    let tags = Tags {
        title,
        artist,
        album,
        year,
        cover,
    };
    (tags != Tags::default()).then_some(tags)
}

/// Stateless [`WorkerService`](crate::rpc::WorkerService) for audio tag extraction.
#[cfg(feature = "audio")]
#[derive(Debug, Default, Clone, Copy)]
pub struct AudioService;

#[cfg(feature = "audio")]
impl crate::rpc::WorkerService for AudioService {
    fn accepts(&self, method: crate::rpc::Method) -> bool {
        method.is_served_by(crate::Worker::Audio)
    }

    fn handle(&mut self, req: crate::rpc::Request) -> Result<crate::rpc::Response, String> {
        match req {
            crate::rpc::Request::Tags(bytes) => Ok(crate::rpc::Response::Tags(tags(&bytes))),
            other => Err(format!("no method {}", other.method().as_str())),
        }
    }
}

/// The MIME type of the picture `data`, by its first bytes, if a page shows it as an image:
/// PNG, JPEG, GIF, WebP, AVIF or BMP.
#[cfg(feature = "audio")]
fn picture_type(data: &[u8]) -> Option<&'static str> {
    crate::sniff::sniff_cover_image(data)
}

#[cfg(all(test, feature = "audio"))]
mod tests {
    use lofty::{
        config::WriteOptions,
        id3::v2::Id3v2Tag,
        picture::{MimeType, Picture, PictureType},
        prelude::{Accessor, TagExt},
    };

    use super::*;
    use crate::rpc::{Method, Request, Response, WorkerService};

    /// A one-pixel PNG.
    const PNG: &[u8] = b"\x89PNG\r\n\x1a\n\0\0\0\rIHDR\0\0\0\x01\0\0\0\x01\x08\x06\0\0\0\x1f\x15\xc4\x89\0\0\0\rIDATx\x9cc\xf8\x0f\0\x01\x01\x01\0\x18\xdd\x8d\xb0\0\0\0\0IEND\xaeB`\x82";

    fn mp3(tag: &Id3v2Tag) -> Vec<u8> {
        let mut mp3 = vec![];
        tag.dump_to(&mut mp3, WriteOptions::default()).unwrap();
        for _ in 0..4 {
            mp3.extend_from_slice(&[0xFF, 0xFB, 0x90, 0x00]);
            mp3.extend_from_slice(&[0; 413]);
        }
        mp3
    }

    fn cover(data: &[u8]) -> Picture {
        Picture::unchecked(data.to_vec())
            .pic_type(PictureType::CoverFront)
            .mime_type(MimeType::Png)
            .build()
    }

    fn synchsafe(v: u32) -> [u8; 4] {
        [
            ((v >> 21) & 0x7F) as u8,
            ((v >> 14) & 0x7F) as u8,
            ((v >> 7) & 0x7F) as u8,
            (v & 0x7F) as u8,
        ]
    }

    fn append_mp3_silence(out: &mut Vec<u8>) {
        for _ in 0..4 {
            out.extend_from_slice(&[0xFF, 0xFB, 0x90, 0x00]);
            out.extend_from_slice(&[0; 413]);
        }
    }

    fn wrap_id3v24(body: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(b"ID3");
        out.extend_from_slice(&[4, 0, 0]);
        out.extend_from_slice(&synchsafe(body.len() as u32));
        out.extend_from_slice(body);
        append_mp3_silence(&mut out);
        out
    }

    fn v24_frame(id: &[u8; 4], flags: u16, body: &[u8]) -> Vec<u8> {
        let mut f = Vec::new();
        f.extend_from_slice(id);
        f.extend_from_slice(&synchsafe(body.len() as u32));
        f.extend_from_slice(&flags.to_be_bytes());
        f.extend_from_slice(body);
        f
    }

    fn compressed_apic() -> Vec<u8> {
        v24_frame(
            b"APIC",
            0x0009,
            &[0, 0, 0, 16, 0x78, 0x9c, 0x03, 0, 0, 0, 0, 1],
        )
    }

    fn mp4_atom(ident: &[u8; 4], payload: &[u8]) -> Vec<u8> {
        let mut out = ((8 + payload.len()) as u32).to_be_bytes().to_vec();
        out.extend_from_slice(ident);
        out.extend_from_slice(payload);
        out
    }

    fn wrap_m4a_with_ilst(ilst_payload: &[u8], extra_top_level: &[u8]) -> Vec<u8> {
        let ilst = mp4_atom(b"ilst", ilst_payload);
        let mut hdlr_payload = vec![0u8; 25];
        hdlr_payload[8..12].copy_from_slice(b"mdir");
        let hdlr = mp4_atom(b"hdlr", &hdlr_payload);
        let mut meta_payload = vec![0u8; 4]; // full meta version/flags
        meta_payload.extend_from_slice(&hdlr);
        meta_payload.extend_from_slice(&ilst);
        let meta = mp4_atom(b"meta", &meta_payload);
        let udta = mp4_atom(b"udta", &meta);
        let moov = mp4_atom(b"moov", &udta);
        let mut m4a = mp4_atom(b"ftyp", b"M4A \x00\x00\x00\x00M4A ");
        m4a.extend_from_slice(&moov);
        m4a.extend_from_slice(extra_top_level);
        m4a
    }

    fn ogg_page(header_type: u8, serial: u32, seq: u32, payload: &[u8]) -> Vec<u8> {
        assert!(payload.len() < 255);
        let mut page = Vec::with_capacity(28 + payload.len());
        page.extend_from_slice(b"OggS");
        page.push(0); // version
        page.push(header_type);
        page.extend_from_slice(&0u64.to_le_bytes()); // granule position
        page.extend_from_slice(&serial.to_le_bytes());
        page.extend_from_slice(&seq.to_le_bytes());
        page.extend_from_slice(&0u32.to_le_bytes()); // checksum (ignored by preflight)
        page.push(1); // 1 segment
        page.push(payload.len() as u8);
        page.extend_from_slice(payload);
        page
    }

    fn oversized_flac_stream() -> Vec<u8> {
        let mut flac = b"fLaC".to_vec();
        flac.extend_from_slice(&[0x00, 0x00, 0x00, 34]); // STREAMINFO (non-last, 34 B)
        flac.extend_from_slice(&[0u8; 34]);
        flac.extend_from_slice(&[0x7F, 0x00, 0x00, 0x00]); // block_type 127 (non-last, 0 B)
        let mut vc = Vec::new();
        vc.extend_from_slice(&0u32.to_le_bytes());
        vc.extend_from_slice(&(VORBIS_COMMENTS_MAX + 1).to_le_bytes());
        let vc_len = vc.len() as u32;
        flac.push(0x80 | 4);
        flac.extend_from_slice(&vc_len.to_be_bytes()[1..]);
        flac.extend_from_slice(&vc);
        flac
    }

    #[test]
    fn titles_artists_albums_and_covers() {
        let mut tag = Id3v2Tag::new();
        tag.set_title("Song".into());
        tag.set_artist("Singer".into());
        tag.set_album("Album".into());
        tag.insert_picture(cover(PNG));
        let read = tags(&mp3(&tag)).expect("tags");
        assert_eq!(read.title.as_deref(), Some("Song"));
        assert_eq!(read.artist.as_deref(), Some("Singer"));
        assert_eq!(read.album.as_deref(), Some("Album"));
        assert_eq!(read.cover, Some(("image/png".to_string(), PNG.to_vec())));
    }

    #[test]
    fn a_cover_that_is_no_image_is_left_out() {
        let mut tag = Id3v2Tag::new();
        tag.set_title("Song".into());
        tag.insert_picture(cover(b"<svg onload=alert(1)>"));
        assert_eq!(tags(&mp3(&tag)).expect("tags").cover, None);
    }

    #[test]
    fn bmp_sniff_rejects_short_and_malformed_headers_and_accepts_valid_bmp() {
        assert_eq!(picture_type(b"BM"), None);
        assert_eq!(picture_type(b"BMnot_a_real_bmp_header_123456"), None);
        let mut incomplete_bmp = vec![0u8; 58];
        incomplete_bmp[0..2].copy_from_slice(b"BM");
        incomplete_bmp[2..6].copy_from_slice(&58u32.to_le_bytes());
        incomplete_bmp[10..14].copy_from_slice(&54u32.to_le_bytes());
        incomplete_bmp[14..18].copy_from_slice(&40u32.to_le_bytes()); // zero dims/planes/bpp
        assert_eq!(picture_type(&incomplete_bmp), None);

        let mut valid_bmp = incomplete_bmp;
        valid_bmp[18..22].copy_from_slice(&1i32.to_le_bytes()); // width
        valid_bmp[22..26].copy_from_slice(&1i32.to_le_bytes()); // height
        valid_bmp[26..28].copy_from_slice(&1u16.to_le_bytes()); // planes
        valid_bmp[28..30].copy_from_slice(&24u16.to_le_bytes()); // bpp
        assert_eq!(picture_type(&valid_bmp), Some("image/bmp"));
        assert!(is_image_mime("image/bmp"));
        assert!(!is_image_mime("image/svg+xml"));
        assert!(!is_image_mime("text/html"));
    }

    #[test]
    fn no_tags_say_nothing() {
        assert_eq!(tags(b"RIFF....WAVEfmt "), None);
    }

    #[test]
    fn oversized_cover_and_text_tags_are_bounded() {
        let mut huge_png = PNG.to_vec();
        huge_png.resize(COVER_MAX + 1, 0);
        let mut tag = Id3v2Tag::new();
        tag.set_title("A".repeat(TAG_TEXT_MAX + 200));
        tag.insert_picture(cover(&huge_png));
        let read = tags(&mp3(&tag)).expect("tags");
        assert_eq!(read.cover, None);
        assert_eq!(read.title.as_deref().map(str::len), Some(TAG_TEXT_MAX));
    }

    #[test]
    fn compressed_id3v2_frames_are_rejected_before_decompression() {
        let apic = compressed_apic();
        let v24 = wrap_id3v24(&apic);
        assert!(has_compressed_id3v2(&v24));
        assert_eq!(tags(&v24), None);

        // Synthetic ID3v2.3 tag with a compressed APIC frame (flag bit 0x0080 set).
        let mut v23 = v24.clone();
        let fsize = (apic.len() - 10) as u32;
        v23[3] = 3;
        v23[14..18].copy_from_slice(&fsize.to_be_bytes());
        v23[18..20].copy_from_slice(&0x0080u16.to_be_bytes());
        assert!(has_compressed_id3v2(&v23));
        assert_eq!(tags(&v23), None);
    }

    #[test]
    fn id3v2_woaf_and_wxx_nul_desync_is_rejected() {
        let mut woaf_smuggle_body = b"https://example.test\0".to_vec();
        woaf_smuggle_body.extend_from_slice(&compressed_apic());
        let woaf_smuggle = wrap_id3v24(&v24_frame(b"WOAF", 0, &woaf_smuggle_body));
        assert!(has_compressed_id3v2(&woaf_smuggle));
        assert_eq!(tags(&woaf_smuggle), None);

        let clean_woaf = wrap_id3v24(&v24_frame(b"WOAF", 0, b"https://example.test\0\0"));
        assert!(!has_compressed_id3v2(&clean_woaf));

        let v24_outdated_compressed = wrap_id3v24(&v24_frame(
            b"PIC\0",
            0x0009,
            &[0, 0, 0, 16, 0x78, 0x9c, 0x03, 0, 0, 0, 0, 1],
        ));
        assert!(has_compressed_id3v2(&v24_outdated_compressed));

        let mut wxx_desync_body = b"https://example.test\0".to_vec();
        wxx_desync_body.extend_from_slice(&compressed_apic());
        let v24_wxx_desync = wrap_id3v24(&v24_frame(b"WXX\0", 0, &wxx_desync_body));
        assert!(has_compressed_id3v2(&v24_wxx_desync));
    }

    #[test]
    fn id3v2_chap_compression_desync_and_recursion_are_rejected() {
        let apic = compressed_apic();

        // Compressed frame inside CHAP child.
        let mut chap_body = b"ch1\0".to_vec();
        chap_body.extend_from_slice(&[0u8; 16]);
        chap_body.extend_from_slice(&apic);
        let chap_compressed = wrap_id3v24(&v24_frame(b"CHAP", 0, &chap_body));
        assert!(has_compressed_id3v2(&chap_compressed));
        assert_eq!(tags(&chap_compressed), None);

        // CHAP with early NUL padding + trailing non-zero bytes.
        let mut chap_desync_body = b"ch1\0".to_vec();
        chap_desync_body.extend_from_slice(&[0u8; 16]);
        chap_desync_body.push(0x00);
        chap_desync_body.extend_from_slice(&apic);
        assert!(has_compressed_id3v2(&wrap_id3v24(&v24_frame(
            b"CHAP",
            0,
            &chap_desync_body
        ))));

        // Deeply nested CHAP recursion (> ID3V2_MAX_DEPTH).
        let mut nested = Vec::new();
        for _ in 0..=ID3V2_MAX_DEPTH + 1 {
            let mut inner = b"c\0".to_vec();
            inner.extend_from_slice(&[0u8; 16]);
            inner.extend_from_slice(&nested);
            nested = v24_frame(b"CHAP", 0, &inner);
        }
        assert!(has_compressed_id3v2(&wrap_id3v24(&nested)));

        // Child WOAF with trailing NUL inside CHAP.
        let mut chap_woaf_pad = b"ch1\0".to_vec();
        chap_woaf_pad.extend_from_slice(&[0u8; 16]);
        chap_woaf_pad.extend_from_slice(&v24_frame(b"WOAF", 0, b"x\0\0"));
        assert!(has_compressed_id3v2(&wrap_id3v24(&v24_frame(
            b"CHAP",
            0,
            &chap_woaf_pad
        ))));

        // Nested CHAP with >= 11 bytes of zero padding.
        let mut inner_chap_body = b"c2\0".to_vec();
        inner_chap_body.extend_from_slice(&[0u8; 16]);
        inner_chap_body.extend_from_slice(&[0u8; 11]);
        let mut outer_chap_body = b"c1\0".to_vec();
        outer_chap_body.extend_from_slice(&[0u8; 16]);
        outer_chap_body.extend_from_slice(&v24_frame(b"CHAP", 0, &inner_chap_body));
        assert!(has_compressed_id3v2(&wrap_id3v24(&v24_frame(
            b"CHAP",
            0,
            &outer_chap_body
        ))));
    }

    #[test]
    fn id3v2_extended_header_desync_and_early_padding_are_rejected() {
        let apic = compressed_apic();

        // 1. ID3v2.3 with BOTH unsynchronisation (0x80) and extended header (0x40).
        let mut v23_ext_unsynch = b"ID3\x03\x00\xC0".to_vec();
        v23_ext_unsynch.extend_from_slice(&synchsafe(100));
        v23_ext_unsynch.extend_from_slice(&[0u8; 100]);
        assert!(has_compressed_id3v2(&v23_ext_unsynch));

        // 2. ID3v2.4 extended header with flag 0x40 ("Tag is an update", 1-byte 0x00 payload)
        //    followed by a compressed APIC frame. Previously `cursor` stayed on `0x00`, returning
        //    `EarlyPaddingWithTrailingData` which bypassed the preflight!
        let mut v24_update_ext = b"ID3\x04\x00\x40".to_vec();
        let body_len = 7 + apic.len();
        v24_update_ext.extend_from_slice(&synchsafe(body_len as u32));
        v24_update_ext.extend_from_slice(&synchsafe(7)); // ext_size = 7
        v24_update_ext.extend_from_slice(&[0x01, 0x40, 0x00]); // num_flag_bytes=1, update flag, 0x00 len
        v24_update_ext.extend_from_slice(&apic);
        append_mp3_silence(&mut v24_update_ext);
        assert!(has_compressed_id3v2(&v24_update_ext));
        assert_eq!(tags(&v24_update_ext), None);

        // 3. ID3v2.3 extended header (4-byte padding_size + CRC flag 0x80) followed by compressed APIC.
        let mut v23_ext = b"ID3\x03\x00\x40".to_vec();
        let v23_body_len = 14 + apic.len();
        v23_ext.extend_from_slice(&synchsafe(v23_body_len as u32));
        v23_ext.extend_from_slice(&10u32.to_be_bytes()); // ext_size = 10 (excludes 4-byte size)
        v23_ext.extend_from_slice(&[0x80, 0x00]); // CRC present
        v23_ext.extend_from_slice(&0u32.to_be_bytes()); // padding_size
        v23_ext.extend_from_slice(&[0x11, 0x22, 0x33, 0x44]); // 4-byte CRC
        v23_ext.extend_from_slice(&apic);
        append_mp3_silence(&mut v23_ext);
        assert!(has_compressed_id3v2(&v23_ext));
        assert_eq!(tags(&v23_ext), None);

        // 4. Top-level early 0x00 padding followed by non-zero trailing data is rejected (`!= Clean`).
        let mut early_pad = vec![0x00; 10];
        early_pad.extend_from_slice(&apic);
        let early_pad_tag = wrap_id3v24(&early_pad);
        assert!(has_compressed_id3v2(&early_pad_tag));
        assert_eq!(tags(&early_pad_tag), None);

        // 5. Clean ID3v2.4 extended header (`ext_size = 6`, no flags) with clean TIT2 passes preflight.
        let tit2 = v24_frame(b"TIT2", 0, b"\x03Clean");
        let mut clean_ext = b"ID3\x04\x00\x40".to_vec();
        clean_ext.extend_from_slice(&synchsafe((6 + tit2.len()) as u32));
        clean_ext.extend_from_slice(&synchsafe(6));
        clean_ext.extend_from_slice(&[0x01, 0x00]);
        clean_ext.extend_from_slice(&tit2);
        append_mp3_silence(&mut clean_ext);
        assert!(!has_compressed_id3v2(&clean_ext));
    }

    #[test]
    fn id3v2_overlapping_headers_trip_work_budget() {
        let mut id3_dos = Vec::with_capacity(20_000 * 10);
        for _ in 0..20_000 {
            id3_dos.extend_from_slice(b"ID3\x03\x00\x80\x7F\x7F\x7F\x7F");
        }
        assert!(has_compressed_id3v2(&id3_dos));
        assert_eq!(tags(&id3_dos), None);
    }

    #[test]
    fn id3v2_polyglot_prefixes_do_not_bypass_preflight() {
        let apic = compressed_apic();
        let mut compressed_id3_tag = b"ID3\x04\x00\x00".to_vec();
        compressed_id3_tag.extend_from_slice(&synchsafe(apic.len() as u32));
        compressed_id3_tag.extend_from_slice(&apic);

        let mut wav_ftyp = b"RIFFftypWAVEID3 ".to_vec();
        wav_ftyp.extend_from_slice(&(compressed_id3_tag.len() as u32).to_le_bytes());
        wav_ftyp.extend_from_slice(&compressed_id3_tag);
        assert!(has_compressed_id3v2(&wav_ftyp));
        assert_eq!(tags(&wav_ftyp), None);

        let mut aiff_ftyp = b"FORMftypAIFFID3 ".to_vec();
        aiff_ftyp.extend_from_slice(&(compressed_id3_tag.len() as u32).to_be_bytes());
        aiff_ftyp.extend_from_slice(&compressed_id3_tag);
        assert!(has_compressed_id3v2(&aiff_ftyp));
        assert_eq!(tags(&aiff_ftyp), None);

        let mut ogg_fake_mpeg = b"OggS".to_vec();
        ogg_fake_mpeg.extend_from_slice(&compressed_id3_tag);
        append_mp3_silence(&mut ogg_fake_mpeg);
        assert!(has_compressed_id3v2(&ogg_fake_mpeg));
        assert_eq!(tags(&ogg_fake_mpeg), None);

        let mut mpeg_ftyp = b"\xFF\xFB\x0C\x00ftyp".to_vec();
        mpeg_ftyp.extend_from_slice(&compressed_id3_tag);
        append_mp3_silence(&mut mpeg_ftyp);
        assert!(has_compressed_id3v2(&mpeg_ftyp));
        assert_eq!(tags(&mpeg_ftyp), None);
    }

    #[test]
    fn flac_vorbis_comment_caps_and_short_coverart_are_rejected() {
        let flac = oversized_flac_stream();
        assert!(has_oversized_vorbis_comments(&flac));
        assert_eq!(tags(&flac), None);

        // Short `COVERART=` VorbisComment with minimal 14-byte STREAMINFO.
        let mut coverart_flac = b"fLaC".to_vec();
        coverart_flac.extend_from_slice(&[0x00, 0x00, 0x00, 14]);
        coverart_flac.extend_from_slice(&[0u8; 14]);
        let mut short_vc = Vec::new();
        short_vc.extend_from_slice(&0u32.to_le_bytes());
        short_vc.extend_from_slice(&1u32.to_le_bytes());
        short_vc.extend_from_slice(&9u32.to_le_bytes());
        short_vc.extend_from_slice(b"COVERART=");
        let short_vc_len = short_vc.len() as u32;
        coverart_flac.push(0x80 | 4);
        coverart_flac.extend_from_slice(&short_vc_len.to_be_bytes()[1..]);
        coverart_flac.extend_from_slice(&short_vc);
        assert!(has_oversized_vorbis_comments(&coverart_flac));
        assert_eq!(tags(&coverart_flac), None);

        // Literal `"fLaC"` inside MP3 ID3v2 padding must NOT false-positive.
        let mut mp3_with_flac_text = b"ID3\x04\x00\x00".to_vec();
        let mut body = b"fLaC".to_vec();
        body.extend_from_slice(&[0u8; 20_000]);
        mp3_with_flac_text.extend_from_slice(&synchsafe(body.len() as u32));
        mp3_with_flac_text.extend_from_slice(&body);
        assert!(!has_oversized_vorbis_comments(&mp3_with_flac_text));

        // ID3v2.2 with footer flag 0x10 followed immediately by FLAC.
        let mut v22_flac = b"ID3\x02\x00\x10\x00\x00\x00\x00".to_vec();
        v22_flac.extend_from_slice(&flac);
        assert!(has_oversized_vorbis_comments(&v22_flac));
        assert_eq!(tags(&v22_flac), None);

        // ID3v2.4 with extended header + decoy `fLaC` + real `fLaC`.
        let mut v24_split_flac = b"ID3\x04\x00\x40\x00\x00\x00\x10".to_vec();
        v24_split_flac.extend_from_slice(&[0u8; 16]);
        v24_split_flac.extend_from_slice(b"fLaC\x80\x00\x00\x00");
        v24_split_flac.extend_from_slice(&[0u8; 6]);
        v24_split_flac.extend_from_slice(&flac);
        assert!(has_oversized_vorbis_comments(&v24_split_flac));
        assert_eq!(tags(&v24_split_flac), None);
    }

    #[test]
    fn ogg_multi_serial_interleaved_bos_and_resync_junk_are_rejected() {
        let mut opus_ident = b"OpusHead".to_vec();
        opus_ident.extend_from_slice(&[1, 2, 0, 0, 0x80, 0xBB, 0, 0, 0, 0, 0]);

        let mut evil_tags = b"OpusTags".to_vec();
        evil_tags.extend_from_slice(&0u32.to_le_bytes()); // vendor len = 0
        evil_tags.extend_from_slice(&(VORBIS_COMMENTS_MAX + 1).to_le_bytes());

        // 1. Interleaved foreign-serial BOS page before stream 1's malicious comment packet.
        let mut interleaved = ogg_page(0x02, 1, 0, &opus_ident);
        interleaved.extend_from_slice(&ogg_page(0x02, 2, 0, b"decoy-bos"));
        interleaved.extend_from_slice(&ogg_page(0x00, 1, 1, &evil_tags));
        assert!(has_oversized_vorbis_comments(&interleaved));
        assert_eq!(tags(&interleaved), None);

        // 2. Non-`OggS` resync junk inserted between page 0 and page 1.
        let mut resynced = ogg_page(0x02, 1, 0, &opus_ident);
        resynced.extend_from_slice(b"JUNK_BYTES_BETWEEN_PAGES");
        resynced.extend_from_slice(&ogg_page(0x00, 1, 1, &evil_tags));
        assert!(has_oversized_vorbis_comments(&resynced));
        assert_eq!(tags(&resynced), None);

        // 3. Malicious comment packet placed on a foreign serial right after BOS (targets
        //    serial-blind `ogg_pager 0.8.0`).
        let mut foreign_evil = ogg_page(0x02, 1, 0, &opus_ident);
        foreign_evil.extend_from_slice(&ogg_page(0x00, 99, 1, &evil_tags));
        assert!(has_oversized_vorbis_comments(&foreign_evil));
        assert_eq!(tags(&foreign_evil), None);

        // 4. Clean Opus stream passes preflight.
        let mut clean_tags = b"OpusTags".to_vec();
        clean_tags.extend_from_slice(&0u32.to_le_bytes());
        clean_tags.extend_from_slice(&1u32.to_le_bytes());
        let comment = b"TITLE=Clean";
        clean_tags.extend_from_slice(&(comment.len() as u32).to_le_bytes());
        clean_tags.extend_from_slice(comment);
        let mut clean_ogg = ogg_page(0x02, 1, 0, &opus_ident);
        clean_ogg.extend_from_slice(&ogg_page(0x00, 1, 1, &clean_tags));
        assert!(!has_oversized_vorbis_comments(&clean_ogg));
    }

    #[test]
    fn mp4_atom_boundary_rejects_malformed_atoms_without_payload_false_positives() {
        // 1. Extended / undersized freeform `----` at top level and inside `ilst`.
        for bad_freeform in [
            b"\x00\x00\x00\x01----".as_slice(),
            b"\x00\x00\x00\x08----".as_slice(),
        ] {
            let mut top = mp4_atom(b"ftyp", b"M4A \x00\x00\x00\x00M4A ");
            top.extend_from_slice(bad_freeform);
            assert!(has_mp4_extended_freeform_atom(&top));
            assert_eq!(tags(&top), None);
        }

        // 2. Extended and undersized (2..12) `mean` / `name` and (2..16) `data` inside `ilst -> ----`.
        let good_mean = mp4_atom(b"mean", b"\0\0\0\0com.apple.iTunes");
        let good_name = mp4_atom(b"name", b"\0\0\0\0CUSTOM");
        for bad_inner in [
            // Extended `mean`
            b"\x00\x00\x00\x01mean\x00\x00\x00\x00\x00\x00\x00\x14\0\0\0\0".to_vec(),
            // Undersized `mean` (len = 8, in 2..12)
            b"\x00\x00\x00\x08mean".to_vec(),
            // Undersized `name` (len = 10, in 2..12)
            [good_mean.as_slice(), b"\x00\x00\x00\x0aname\0\0"].concat(),
            // Extended `name`
            [
                good_mean.as_slice(),
                b"\x00\x00\x00\x01name\x00\x00\x00\x00\x00\x00\x00\x14\0\0\0\0",
            ]
            .concat(),
            // Undersized `data` (len = 12, in 2..16)
            [
                good_mean.as_slice(),
                good_name.as_slice(),
                b"\x00\x00\x00\x0cdata\0\0\0\0",
            ]
            .concat(),
            // Extended `data`
            [
                good_mean.as_slice(),
                good_name.as_slice(),
                b"\x00\x00\x00\x01data\x00\x00\x00\x00\x00\x00\x00\x18\0\0\0\x01\0\0\0\0",
            ]
            .concat(),
        ] {
            let freeform = mp4_atom(b"----", &bad_inner);
            let m4a = wrap_m4a_with_ilst(&freeform, &[]);
            assert!(has_mp4_extended_freeform_atom(&m4a));
            assert_eq!(tags(&m4a), None);
        }

        // 3. 44-byte MP4 `meta` `end - pos` underflow (`len_raw == 0` `hdlr` inside `meta`).
        let mut mp4_meta_eof = Vec::new();
        mp4_meta_eof.extend_from_slice(b"\x00\x00\x00\x0cftypM4A ");
        mp4_meta_eof.extend_from_slice(b"\x00\x00\x00\x1dmoov");
        mp4_meta_eof.extend_from_slice(b"\x00\x00\x00\x15udta");
        mp4_meta_eof.extend_from_slice(b"\x00\x00\x00\x15meta");
        mp4_meta_eof.extend_from_slice(b"\x00\x00\x00\x00hdlr");
        assert!(has_mp4_extended_freeform_atom(&mp4_meta_eof));
        assert_eq!(tags(&mp4_meta_eof), None);

        // 4. Legitimate M4A whose `mdat` media bytes AND `data` tag payload contain raw marker
        //    sequences (`\0\0\0\x01----`, `\0\0\0\x01data`, `meta\0\0\0\0hdlr`, `\0\0\0\0lang`)
        //    must NOT be false-positive rejected!
        let mut title_data = vec![0, 0, 0, 1, 0, 0, 0, 0];
        title_data.extend_from_slice(b"language");
        let nam = mp4_atom(b"\xA9nam", &mp4_atom(b"data", &title_data));
        let mut fake_media = b"\x00\x00\x00\x01----\x00\x00\x00\x01data".to_vec();
        fake_media.extend_from_slice(b"meta\x00\x00\x00\x00hdlr\x00\x00\x00\x08mean");
        let mdat = mp4_atom(b"mdat", &fake_media);
        let valid_m4a = wrap_m4a_with_ilst(&nam, &mdat);
        assert!(!has_mp4_extended_freeform_atom(&valid_m4a));
        assert_eq!(
            tags(&valid_m4a).and_then(|t| t.title),
            Some("language".to_string())
        );

        let mut aiff_with_dashes = b"FORM\x00\x00\x00\x20AIFF".to_vec();
        aiff_with_dashes.extend_from_slice(b"NAME\x00\x00\x00\x08\x00\x00\x00\x08----");
        assert!(!has_mp4_extended_freeform_atom(&aiff_with_dashes));
    }

    #[test]
    fn ape_and_wavpack_oversized_footer_and_u32_max_are_rejected() {
        for magic in [b"wvpk", b"MAC "] {
            let mut ape_underflow = Vec::new();
            ape_underflow.extend_from_slice(magic);
            ape_underflow.extend_from_slice(b"APETAGEX");
            ape_underflow.extend_from_slice(&2000u32.to_le_bytes());
            ape_underflow.extend_from_slice(&32u32.to_le_bytes());
            ape_underflow.extend_from_slice(&0u32.to_le_bytes());
            ape_underflow.extend_from_slice(&[0u8; 12]);
            ape_underflow.extend_from_slice(b"TAG");
            ape_underflow.extend_from_slice(&[0u8; 125]);
            assert!(has_oversized_ape_footer(&ape_underflow));
            assert_eq!(tags(&ape_underflow), None);
        }

        // 78-byte APE `ID3 + MAC + APETAGEX` underflow after subtracting leading ID3v2 size.
        let mut ape_id3_underflow = b"ID3\x04\x00\x00\x00\x00\x00\x20".to_vec();
        ape_id3_underflow.extend_from_slice(&[0u8; 32]);
        ape_id3_underflow.extend_from_slice(b"MAC ");
        ape_id3_underflow.extend_from_slice(b"APETAGEX");
        ape_id3_underflow.extend_from_slice(&2000u32.to_le_bytes());
        ape_id3_underflow.extend_from_slice(&32u32.to_le_bytes());
        ape_id3_underflow.extend_from_slice(&0u32.to_le_bytes());
        ape_id3_underflow.extend_from_slice(&[0u8; 12]);
        assert_eq!(ape_id3_underflow.len(), 78);
        assert!(has_oversized_ape_footer(&ape_id3_underflow));
        assert_eq!(tags(&ape_id3_underflow), None);

        // Version 2000 with `size == u32::MAX` must widen to u64 before `+ 32`.
        let mut ape_max = b"MAC APETAGEX".to_vec();
        ape_max.extend_from_slice(&2000u32.to_le_bytes());
        ape_max.extend_from_slice(&u32::MAX.to_le_bytes());
        ape_max.extend_from_slice(&0u32.to_le_bytes());
        ape_max.extend_from_slice(&[0u8; 12]);
        assert!(has_oversized_ape_footer(&ape_max));
    }

    #[test]
    fn audio_service_dispatches_and_rejects_other_methods() {
        let mut service = AudioService;
        assert!(service.accepts(Method::Tags));
        assert!(!service.accepts(Method::Find));

        let mut tag = Id3v2Tag::new();
        tag.set_title("Hello".into());
        let Response::Tags(Some(read)) = service.handle(Request::Tags(mp3(&tag))).unwrap() else {
            panic!("expected Tags");
        };
        assert_eq!(read.title.as_deref(), Some("Hello"));
        assert!(service.handle(Request::Close { doc_id: 1 }).is_err());
    }

    #[test]
    fn deterministic_adversarial_audio_fuzz_never_panics() {
        let mut seed = 0x9E37_79B9_7F4A_7C15u64;
        let mut next_u64 = || {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed
        };
        let chunks: &[&[u8]] = &[
            b"ID3\x02\x00\x00\x00\x00\x00\x20",
            b"ID3\x02\x00\x10\x00\x00\x00\x00",
            b"ID3\x03\x00\x40\x00\x00\x00\x40",
            b"ID3\x03\x00\xC0\x00\x00\x00\x40",
            b"ID3\x04\x00\x40\x00\x00\x00\x40",
            b"ID3\x04\x00\x80\x00\x00\x00\x40",
            b"CHAP\x00\x00\x00\x20\x00\x00ch1\0",
            b"CTOC\x00\x00\x00\x20\x00\x00toc\0\x03\x01c\0",
            b"WOAF\x00\x00\x00\x10\x00\x00http\0",
            b"WXX\0\x00\x00\x00\x10\x00\x00http\0",
            b"PIC\0\x00\x00\x00\x10\x00\x09",
            b"APIC\x00\x00\x00\x10\x00\x09",
            b"TIPL\x00\x00\x00\x10\x00\x00\x01\xFF\xFEa\0\0\0",
            b"COMM\x00\x00\x00\x10\x00\x00\x01eng\xFF\xFE\0\0",
            b"\x00\x00\x00\x14ftypM4A \x00\x00\x00\x00M4A ",
            b"\x00\x00\x00\x40moov\x00\x00\x00\x38udta\x00\x00\x00\x30meta\x00\x00\x00\x00\x00\x00\x00\x24ilst",
            b"\x00\x00\x00\x28----\x00\x00\x00\x10mean\x00\x00\x00\x00aaaa",
            b"\x00\x00\x00\x01----\x00\x00\x00\x00\x00\x00\x00\x10",
            b"\x00\x00\x00\x08----",
            b"\x00\x00\x00\x01mean\x00\x00\x00\x00\x00\x00\x00\x10",
            b"\x00\x00\x00\x01name\x00\x00\x00\x00\x00\x00\x00\x10",
            b"\x00\x00\x00\x01data\x00\x00\x00\x00\x00\x00\x00\x10",
            b"\x00\x00\x00\x00\xA9nam\x00\x00\x00\x14data\x00\x00\x00\x01\x00\x00\x00\x00hi",
            b"fLaC\x00\x00\x00\x22",
            b"\x84\x00\x00\x08\x00\x00\x00\x00\xFF\xFF\x00\x00",
            b"OggS\x00\x02\x00\x00\x00\x00\x00\x00\x00\x00\x01\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x01\x1E\x01vorbis",
            b"OggS\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x01\x00\x00\x00\x01\x00\x00\x00\x00\x00\x00\x00\x01\x10\x03vorbis\x00\x00\x00\x00\xFF\xFF\x00\x00",
            b"OggS\x00\x02\x00\x00\x00\x00\x00\x00\x00\x00\x01\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x01\x13OpusHead",
            b"OpusTags\x00\x00\x00\x00\xFF\xFF\x00\x00",
            b"RIFF\x24\x00\x00\x00WAVEfmt ",
            b"FORM\x00\x00\x00\x20AIFF",
            b"APETAGEX\xD0\x07\x00\x00\x20\x00\x00\x00\x01\x00\x00\x00",
            b"\xFF\xFB\x90\x00",
            b"\x00\x00\x00\x00\x00\x00\x00\x00",
        ];
        let mut buf = Vec::with_capacity(512);
        for _ in 0..1_200 {
            buf.clear();
            let pieces = 1 + (next_u64() as usize % 8);
            for _ in 0..pieces {
                let piece = chunks[next_u64() as usize % chunks.len()];
                buf.extend_from_slice(piece);
                let pad = (next_u64() as usize) % 16;
                for _ in 0..pad {
                    buf.push((next_u64() & 0xFF) as u8);
                }
            }
            if !buf.is_empty() && (next_u64() & 1) == 0 {
                let idx = next_u64() as usize % buf.len();
                buf[idx] ^= (1u8) << (next_u64() as u8 & 7);
            }
            let _ = tags(&buf);
        }
    }

    #[test]
    fn mp4_atom_scanner_handles_max_boundary_declared_end_without_overflow() {
        // Declared atom length puts `end` right near `u32::MAX` (would wrap `pos + 8` on wasm32
        // if `scan_mp4_children` assigned `pos = atom.end` past `limit`).
        let mut data = Vec::new();
        data.extend_from_slice(&0xFFFF_FFF8u32.to_be_bytes());
        data.extend_from_slice(b"free");
        data.extend_from_slice(&[0u8; 16]);
        let mut visited = 0;
        assert!(!scan_mp4_children(
            &data,
            0,
            data.len(),
            Mp4Context::TopLevel,
            &mut visited
        ));
    }

    #[test]
    fn oversized_id3v2_picture_is_flagged_so_text_tags_parse_without_allocating_cover() {
        let mut id3 = b"ID3\x04\x00\x00".to_vec();
        // Synchsafe total size placeholder (patched below).
        id3.extend_from_slice(&[0u8; 4]);
        // TIT2 text frame: "Song"
        let tit2_body = b"\x03Song";
        id3.extend_from_slice(b"TIT2");
        id3.extend_from_slice(&(tit2_body.len() as u32).to_be_bytes());
        id3.extend_from_slice(&[0, 0]);
        id3.extend_from_slice(tit2_body);
        // APIC frame declaring > COVER_MAX + 1024 bytes (truncated body so test stays tiny).
        let huge_apic: u32 = (COVER_MAX as u32) + 4096;
        let synchsafe = [
            ((huge_apic >> 21) & 0x7F) as u8,
            ((huge_apic >> 14) & 0x7F) as u8,
            ((huge_apic >> 7) & 0x7F) as u8,
            (huge_apic & 0x7F) as u8,
        ];
        id3.extend_from_slice(b"APIC");
        id3.extend_from_slice(&synchsafe);
        id3.extend_from_slice(&[0, 0, 0, b'i', b'm', b'g', 0]);
        let body_len = (id3.len() - 10) as u32;
        id3[6] = ((body_len >> 21) & 0x7F) as u8;
        id3[7] = ((body_len >> 14) & 0x7F) as u8;
        id3[8] = ((body_len >> 7) & 0x7F) as u8;
        id3[9] = (body_len & 0x7F) as u8;

        let preflight = preflight_id3v2(&id3);
        assert!(!preflight.unsafe_tag);
        assert!(preflight.oversized_picture);

        // Genuine ID3v2.2 `PIC` (6-byte frame header) exceeding COVER_MAX is also flagged.
        let mut v22 = b"ID3\x02\x00\x00".to_vec();
        v22.extend_from_slice(&[0u8; 4]);
        let huge_pic: u32 = (COVER_MAX as u32) + 4096;
        v22.extend_from_slice(b"PIC");
        v22.extend_from_slice(&[
            ((huge_pic >> 16) & 0xFF) as u8,
            ((huge_pic >> 8) & 0xFF) as u8,
            (huge_pic & 0xFF) as u8,
        ]);
        v22.extend_from_slice(&[0, b'P', b'N', b'G', 3, 0]);
        let v22_body = (v22.len() - 10) as u32;
        v22[6] = ((v22_body >> 21) & 0x7F) as u8;
        v22[7] = ((v22_body >> 14) & 0x7F) as u8;
        v22[8] = ((v22_body >> 7) & 0x7F) as u8;
        v22[9] = (v22_body & 0x7F) as u8;
        let v22_preflight = preflight_id3v2(&v22);
        assert!(!v22_preflight.unsafe_tag);
        assert!(v22_preflight.oversized_picture);

        // An MP3 containing BOTH a small valid front cover and an oversized back cover retains
        // both text tags and the small valid cover without allocating the oversized picture.
        let mut mixed = b"ID3\x04\x00\x00".to_vec();
        mixed.extend_from_slice(&[0u8; 4]);
        // TIT2: "Mixed"
        let tit2 = b"\x03Mixed";
        mixed.extend_from_slice(b"TIT2");
        mixed.extend_from_slice(&[0, 0, 0, tit2.len() as u8]);
        mixed.extend_from_slice(&[0, 0]);
        mixed.extend_from_slice(tit2);
        // Small valid front PNG APIC.
        let small_png = b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR";
        let mut small_apic = Vec::new();
        small_apic.push(0); // latin-1
        small_apic.extend_from_slice(b"image/png\0");
        small_apic.push(3); // CoverFront
        small_apic.push(0); // empty description
        small_apic.extend_from_slice(small_png);
        mixed.extend_from_slice(b"APIC");
        mixed.extend_from_slice(&[
            ((small_apic.len() >> 21) & 0x7F) as u8,
            ((small_apic.len() >> 14) & 0x7F) as u8,
            ((small_apic.len() >> 7) & 0x7F) as u8,
            (small_apic.len() & 0x7F) as u8,
        ]);
        mixed.extend_from_slice(&[0, 0]);
        mixed.extend_from_slice(&small_apic);
        // Oversized back APIC (actual bytes > COVER_MAX + 1024 so lofty's strict frame reader
        // sees a well-formed tag and skips cover art via `read_cover_art(false)`).
        let big_apic_len = COVER_MAX + 2048;
        mixed.extend_from_slice(b"APIC");
        mixed.extend_from_slice(&[
            ((big_apic_len >> 21) & 0x7F) as u8,
            ((big_apic_len >> 14) & 0x7F) as u8,
            ((big_apic_len >> 7) & 0x7F) as u8,
            (big_apic_len & 0x7F) as u8,
        ]);
        mixed.extend_from_slice(&[0, 0]);
        mixed.extend_from_slice(b"\x00image/jpeg\x00\x04\x00");
        mixed.resize(mixed.len() + big_apic_len - 14, 0xAB);
        let mixed_body = mixed.len() - 10;
        mixed[6] = ((mixed_body >> 21) & 0x7F) as u8;
        mixed[7] = ((mixed_body >> 14) & 0x7F) as u8;
        mixed[8] = ((mixed_body >> 7) & 0x7F) as u8;
        mixed[9] = (mixed_body & 0x7F) as u8;
        // Append two minimal MPEG-1 Layer III frames so lofty recognizes the file as MPEG.
        let mut frame = vec![0u8; 417];
        frame[0..4].copy_from_slice(&[0xFF, 0xFB, 0x90, 0x00]);
        mixed.extend_from_slice(&frame);
        mixed.extend_from_slice(&frame);

        let parsed = tags(&mixed).expect("mixed MP3 should parse tags and small front cover");
        assert_eq!(parsed.title.as_deref(), Some("Mixed"));
        assert_eq!(
            parsed
                .cover
                .as_ref()
                .map(|(mime, data)| (mime.as_str(), data.as_slice())),
            Some(("image/png", small_png.as_slice()))
        );
    }

    #[test]
    fn extended_ftyp_mp4_recovers_metadata_end_to_end() {
        fn mp4_box(fourcc: &[u8; 4], payload: &[u8]) -> Vec<u8> {
            let mut out = Vec::with_capacity(8 + payload.len());
            out.extend_from_slice(&((8 + payload.len()) as u32).to_be_bytes());
            out.extend_from_slice(fourcc);
            out.extend_from_slice(payload);
            out
        }
        fn ilst_text_item(fourcc: &[u8; 4], text: &str) -> Vec<u8> {
            let mut data_payload = Vec::with_capacity(8 + text.len());
            data_payload.extend_from_slice(&1u32.to_be_bytes()); // UTF-8 type
            data_payload.extend_from_slice(&0u32.to_be_bytes()); // locale
            data_payload.extend_from_slice(text.as_bytes());
            mp4_box(fourcc, &mp4_box(b"data", &data_payload))
        }
        let mut ilst_body = Vec::new();
        ilst_body.extend_from_slice(&ilst_text_item(b"\xA9nam", "Extended Title"));
        ilst_body.extend_from_slice(&ilst_text_item(b"\xA9ART", "Extended Artist"));
        let mut meta_body = vec![0u8; 4]; // FullBox version+flags
        meta_body.extend_from_slice(&mp4_box(b"ilst", &ilst_body));
        let moov = mp4_box(b"moov", &mp4_box(b"udta", &mp4_box(b"meta", &meta_body)));

        // Standard 32-bit `ftyp`.
        let mut standard = mp4_box(b"ftyp", b"M4A \0\0\0\0M4A isom");
        standard.extend_from_slice(&moov);

        // Equivalent 64-bit extended-size `ftyp` (`size == 1`, `largesize == 32`).
        let mut extended = Vec::new();
        extended.extend_from_slice(&1u32.to_be_bytes());
        extended.extend_from_slice(b"ftyp");
        extended.extend_from_slice(&32u64.to_be_bytes());
        extended.extend_from_slice(b"M4A \0\0\0\0M4A isom");
        extended.extend_from_slice(&moov);

        let std_tags = tags(&standard).expect("standard M4A should parse");
        let ext_tags = tags(&extended).expect("extended-ftyp M4A should parse identically");
        assert_eq!(ext_tags, std_tags);
        assert_eq!(ext_tags.title.as_deref(), Some("Extended Title"));
        assert_eq!(ext_tags.artist.as_deref(), Some("Extended Artist"));
    }

    #[test]
    fn id3v24_unsynchronised_cover_and_pcm_payload_markers_do_not_false_reject() {
        // 1. Valid ID3v2.4 unsynchronised APIC frame whose raw frame exceeds `COVER_MAX + 1024`
        //    because of `0xFF 0x00` unsynchronisation expansion and a 2 KiB description, while the
        //    decoded PNG image itself is strictly `<= COVER_MAX`, MUST recover cleanly!
        let mut decoded_png = PNG.to_vec();
        decoded_png.resize(COVER_MAX - 512, 0xFF);
        let mut raw_apic_payload = Vec::new();
        raw_apic_payload.extend_from_slice(b"\x03image/png\x00\x03");
        raw_apic_payload.extend_from_slice(&vec![b'd'; 2048]);
        raw_apic_payload.push(0x00);
        raw_apic_payload.extend_from_slice(&decoded_png);
        // Apply ID3v2.4 unsynchronisation (`0xFF` -> `0xFF 0x00`) to the payload.
        let mut unsynched = Vec::with_capacity(raw_apic_payload.len() + 200_000);
        for &b in &raw_apic_payload {
            unsynched.push(b);
            if b == 0xFF {
                unsynched.push(0x00);
            }
        }
        assert!(unsynched.len() > COVER_MAX + 1024);

        let mut tag_body = v24_frame(b"TIT2", 0, b"\x03Unsynch Cover");
        tag_body.extend_from_slice(&v24_frame(b"APIC", 0x0002, &unsynched));
        let mut mp3_bytes = wrap_id3v24(&tag_body);
        append_mp3_silence(&mut mp3_bytes);
        let parsed =
            tags(&mp3_bytes).expect("unsynchronised valid cover <= COVER_MAX should parse");
        assert_eq!(parsed.title.as_deref(), Some("Unsynch Cover"));
        assert_eq!(
            parsed.cover.as_ref().map(|(m, b)| (m.as_str(), b.len())),
            Some(("image/png", decoded_png.len()))
        );

        // 2. Accidental `ID3` + compressed-frame bytes inside a WAV `data` PCM chunk must NOT
        //    trigger false rejection; the valid `ID3 ` chunk's tags still recover.
        let tit2 = v24_frame(b"TIT2", 0, b"\x03Clean WAV");
        let valid_id3 = wrap_id3v24(&tit2);
        let mut wav = b"RIFF\0\0\0\0WAVE".to_vec();
        // Minimal `fmt ` chunk (16 bytes PCM).
        wav.extend_from_slice(b"fmt ");
        wav.extend_from_slice(&16u32.to_le_bytes());
        wav.extend_from_slice(&[1, 0, 1, 0, 0x44, 0xAC, 0, 0, 0x88, 0x58, 1, 0, 2, 0, 16, 0]);
        // `data` PCM chunk containing bytes that resemble a compressed ID3v2 tag.
        let fake_pcm = wrap_id3v24(&compressed_apic());
        wav.extend_from_slice(b"data");
        wav.extend_from_slice(&(fake_pcm.len() as u32).to_le_bytes());
        wav.extend_from_slice(&fake_pcm);
        if fake_pcm.len() % 2 == 1 {
            wav.push(0);
        }
        // Genuine `ID3 ` chunk after `data`.
        wav.extend_from_slice(b"ID3 ");
        wav.extend_from_slice(&(valid_id3.len() as u32).to_le_bytes());
        wav.extend_from_slice(&valid_id3);
        if valid_id3.len() % 2 == 1 {
            wav.push(0);
        }
        let riff_size = (wav.len() - 8) as u32;
        wav[4..8].copy_from_slice(&riff_size.to_le_bytes());

        assert!(!has_compressed_id3v2(&wav));
        let wav_tags = tags(&wav).expect("WAV with ID3 bytes inside PCM data chunk should parse");
        assert_eq!(wav_tags.title.as_deref(), Some("Clean WAV"));
    }

    #[test]
    fn text_encodings_multibyte_truncation_repeated_vorbis_and_id3v1_fallback() {
        // 1. ID3v2 Latin-1, UTF-16LE BOM, UTF-16BE BOM, and surrogate pairs (`😀`).
        let mut frames = Vec::new();
        // Encoding 0 (Latin-1): "Café" (`Caf\xE9`)
        frames.extend_from_slice(&v24_frame(b"TIT2", 0, b"\x00Caf\xE9"));
        // Encoding 1 (UTF-16LE with BOM): "日本語😀"
        let mut utf16le = vec![0x01, 0xFF, 0xFE];
        for unit in "日本語😀".encode_utf16() {
            utf16le.extend_from_slice(&unit.to_le_bytes());
        }
        frames.extend_from_slice(&v24_frame(b"TPE1", 0, &utf16le));
        // Encoding 1 (UTF-16BE with BOM): "Álbum 🎵"
        let mut utf16be = vec![0x01, 0xFE, 0xFF];
        for unit in "Álbum 🎵".encode_utf16() {
            utf16be.extend_from_slice(&unit.to_be_bytes());
        }
        frames.extend_from_slice(&v24_frame(b"TALB", 0, &utf16be));
        let mut mp3_enc = wrap_id3v24(&frames);
        append_mp3_silence(&mut mp3_enc);
        let read_enc = tags(&mp3_enc).expect("multi-encoding ID3v2 should parse");
        assert_eq!(read_enc.title.as_deref(), Some("Café"));
        assert_eq!(read_enc.artist.as_deref(), Some("日本語😀"));
        assert_eq!(read_enc.album.as_deref(), Some("Álbum 🎵"));

        // 2. Multibyte UTF-8 characters crossing `TAG_TEXT_MAX` (1024 bytes) truncate cleanly on a
        //    UTF-8 character boundary.
        let long_utf8 = "😀".repeat(300); // 1200 bytes (4 bytes each -> 1024 exact)
        let long_utf8_offset = format!("x{}", "漢".repeat(400)); // 1 + 1200 bytes (3 bytes each)
        assert_eq!(bound_text(&long_utf8, TAG_TEXT_MAX).len(), 1024);
        let bounded_offset = bound_text(&long_utf8_offset, TAG_TEXT_MAX);
        assert!(bounded_offset.len() <= TAG_TEXT_MAX);
        assert_eq!(bounded_offset.len(), 1 + 341 * 3); // 1024 bytes

        // 3. Repeated Vorbis fields where the first `TITLE=` is empty must fall through to the
        //    next non-empty `TITLE=` value, AND oversized FLAC picture blocks (>8 MiB) must fall
        //    back to text-only recovery instead of discarding title/artist!
        let mut vc = Vec::new();
        vc.extend_from_slice(&0u32.to_le_bytes()); // vendor len
        vc.extend_from_slice(&5u32.to_le_bytes()); // 5 comments
        for comment in [
            b"TITLE=   ".as_slice(),
            b"TITLE=Second Title".as_slice(),
            b"ARTIST=Vorbis Artist".as_slice(),
            b"DATE=   ".as_slice(),
            b"DATE=2025".as_slice(),
        ] {
            vc.extend_from_slice(&(comment.len() as u32).to_le_bytes());
            vc.extend_from_slice(comment);
        }
        let mut flac = b"fLaC".to_vec();
        flac.extend_from_slice(&[0x00, 0x00, 0x00, 34]); // STREAMINFO (non-last)
        flac.extend_from_slice(&[0u8; 34]);
        let vc_len = vc.len() as u32;
        flac.push(4); // VORBIS_COMMENT (non-last)
        flac.extend_from_slice(&vc_len.to_be_bytes()[1..]);
        flac.extend_from_slice(&vc);
        // Append an oversized 9 MiB PICTURE block (> ENCODED_METADATA_LIMIT = 8 MiB).
        let huge_pic_len = (9usize << 20) as u32;
        flac.push(0x80 | 6); // last block, type 6 = PICTURE
        flac.extend_from_slice(&huge_pic_len.to_be_bytes()[1..]);
        flac.resize(flac.len() + huge_pic_len as usize, 0);

        let flac_tags =
            tags(&flac).expect("FLAC with empty-first TITLE/DATE and 9 MiB cover should recover");
        assert_eq!(flac_tags.title.as_deref(), Some("Second Title"));
        assert_eq!(flac_tags.artist.as_deref(), Some("Vorbis Artist"));
        assert_eq!(flac_tags.year, Some(2025));
        assert_eq!(flac_tags.cover, None);

        // 4. ID3v1 fallback when no ID3v2 tag is present.
        let mut mp3_v1 = Vec::new();
        append_mp3_silence(&mut mp3_v1);
        let mut id3v1 = [0u8; 128];
        id3v1[0..3].copy_from_slice(b"TAG");
        id3v1[3..15].copy_from_slice(b"V1 Track    ");
        id3v1[33..42].copy_from_slice(b"V1 Artist");
        id3v1[63..71].copy_from_slice(b"V1 Album");
        id3v1[93..97].copy_from_slice(b"1999");
        mp3_v1.extend_from_slice(&id3v1);
        let v1_tags = tags(&mp3_v1).expect("ID3v1 fallback should parse");
        assert_eq!(v1_tags.title.as_deref(), Some("V1 Track"));
        assert_eq!(v1_tags.artist.as_deref(), Some("V1 Artist"));
        assert_eq!(v1_tags.album.as_deref(), Some("V1 Album"));
        assert_eq!(v1_tags.year, Some(1999));
    }

    #[test]
    fn id3_caps_chunk_bounds_oversized_mp4_wav_and_ogg_budget() {
        let valid_png: &[u8] = b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR";

        // 1. Exceeding MAX_CHAINED_TAGS (65 leading ID3v2 tags) fails closed.
        let mut chained = Vec::new();
        for _ in 0..65 {
            chained.extend_from_slice(b"ID3\x04\x00\x00\x00\x00\x00\x00");
        }
        assert!(preflight_id3v2(&chained).unsafe_tag);
        assert_eq!(tags(&chained), None);

        // 2. Exceeding MAX_RIFF_CHUNKS (>4096 chunks) fails closed.
        let mut many_chunks = b"RIFF\x00\x00\x00\x00WAVE".to_vec();
        for _ in 0..4097 {
            many_chunks.extend_from_slice(b"JUNK\x00\x00\x00\x00");
        }
        let riff_len = (many_chunks.len() - 8) as u32;
        many_chunks[4..8].copy_from_slice(&riff_len.to_le_bytes());
        assert!(preflight_id3v2(&many_chunks).unsafe_tag);
        assert_eq!(tags(&many_chunks), None);

        // 3. Truncated WAV `ID3 ` chunk does NOT bleed into a following chunk carrying a fake APIC.
        let mut apic_payload = vec![0x03];
        apic_payload.extend_from_slice(b"image/png\0");
        apic_payload.push(0x03); // CoverFront
        apic_payload.push(0x00);
        apic_payload.extend_from_slice(valid_png);
        let fake_apic_frame = v24_frame(b"APIC", 0, &apic_payload);
        // ID3 header declares tag_size large enough to cover the following chunk, but the RIFF
        // `ID3 ` chunk ends right after the 10-byte ID3 header!
        let mut truncated_id3_hdr = b"ID3\x04\x00\x00".to_vec();
        truncated_id3_hdr.extend_from_slice(&synchsafe(fake_apic_frame.len() as u32));
        let mut wav_trunc = b"RIFF\x00\x00\x00\x00WAVE".to_vec();
        wav_trunc.extend_from_slice(b"ID3 ");
        wav_trunc.extend_from_slice(&(truncated_id3_hdr.len() as u32).to_le_bytes());
        wav_trunc.extend_from_slice(&truncated_id3_hdr);
        wav_trunc.extend_from_slice(b"JUNK");
        wav_trunc.extend_from_slice(&(fake_apic_frame.len() as u32).to_le_bytes());
        wav_trunc.extend_from_slice(&fake_apic_frame);
        let pre = preflight_id3v2(&wav_trunc);
        assert!(!pre.unsafe_tag);
        assert_eq!(extract_bounded_id3v2_cover(&wav_trunc, &pre.spans), None);

        // 4. Speculative `ID3` + `APIC` bytes inside a raw FLAC payload within 4 KiB never produce
        //    a spurious cover.
        let fake_id3_with_apic = wrap_id3v24(&fake_apic_frame);
        let mut vc = Vec::new();
        vc.extend_from_slice(&0u32.to_le_bytes());
        vc.extend_from_slice(&1u32.to_le_bytes());
        let title_comment = b"TITLE=Raw FLAC";
        vc.extend_from_slice(&(title_comment.len() as u32).to_le_bytes());
        vc.extend_from_slice(title_comment);
        let mut flac_spurious = b"fLaC".to_vec();
        flac_spurious.extend_from_slice(&[0x00, 0x00, 0x00, 34]);
        flac_spurious.extend_from_slice(&[0u8; 34]);
        flac_spurious.push(0x80 | 4); // last block, VORBIS_COMMENT
        flac_spurious.extend_from_slice(&(vc.len() as u32).to_be_bytes()[1..]);
        flac_spurious.extend_from_slice(&vc);
        flac_spurious.extend_from_slice(&fake_id3_with_apic);
        let flac_res = tags(&flac_spurious).expect("FLAC text should parse");
        assert_eq!(flac_res.title.as_deref(), Some("Raw FLAC"));
        assert_eq!(flac_res.cover, None);

        // 5. Oversized 9 MiB MP4 `covr` atom still recovers text tags + a second small valid `covr`.
        fn mp4_box(fourcc: &[u8; 4], payload: &[u8]) -> Vec<u8> {
            let mut out = Vec::with_capacity(8 + payload.len());
            out.extend_from_slice(&((8 + payload.len()) as u32).to_be_bytes());
            out.extend_from_slice(fourcc);
            out.extend_from_slice(payload);
            out
        }
        fn mp4_data(kind: u32, val: &[u8]) -> Vec<u8> {
            let mut p = Vec::with_capacity(8 + val.len());
            p.extend_from_slice(&kind.to_be_bytes());
            p.extend_from_slice(&0u32.to_be_bytes());
            p.extend_from_slice(val);
            mp4_box(b"data", &p)
        }
        let mut ilst_body = Vec::new();
        ilst_body.extend_from_slice(&mp4_box(b"\xa9nam", &mp4_data(1, b"Huge Cover MP4")));
        ilst_body.extend_from_slice(&mp4_box(b"\xa9ART", &mp4_data(1, b"MP4 Artist")));
        ilst_body.extend_from_slice(&mp4_box(b"\xa9alb", &mp4_data(1, b"MP4 Album")));
        ilst_body.extend_from_slice(&mp4_box(b"\xa9day", &mp4_data(1, b"2024-05-01")));
        let huge_covr_img = vec![0xFFu8; 9 << 20];
        let mut covr_children = mp4_data(13, &huge_covr_img);
        covr_children.extend_from_slice(&mp4_data(14, valid_png));
        ilst_body.extend_from_slice(&mp4_box(b"covr", &covr_children));
        let mut meta_body = vec![0u8; 4]; // FullBox version/flags
        meta_body.extend_from_slice(&mp4_box(b"ilst", &ilst_body));
        let mut mp4_huge = mp4_box(b"ftyp", b"M4A \x00\x00\x00\x00isomM4A ");
        mp4_huge.extend_from_slice(&mp4_box(
            b"moov",
            &mp4_box(b"udta", &mp4_box(b"meta", &meta_body)),
        ));
        let mp4_tags = tags(&mp4_huge).expect("MP4 with 9 MiB covr should recover text and cover");
        assert_eq!(mp4_tags.title.as_deref(), Some("Huge Cover MP4"));
        assert_eq!(mp4_tags.artist.as_deref(), Some("MP4 Artist"));
        assert_eq!(mp4_tags.album.as_deref(), Some("MP4 Album"));
        assert_eq!(mp4_tags.year, Some(2024));
        assert_eq!(
            mp4_tags
                .cover
                .as_ref()
                .map(|(m, b)| (m.as_str(), b.as_slice())),
            Some(("image/png", valid_png))
        );

        // 6. Oversized 9 MiB WAV `ID3 ` chunk recovers ID3v2 text + bounded cover via streaming
        //    ID3v2 fallback.
        let mut big_apic_payload = vec![0x03];
        big_apic_payload.extend_from_slice(b"image/png\0");
        big_apic_payload.push(0x03);
        big_apic_payload.push(0x00);
        big_apic_payload.resize(big_apic_payload.len() + (9 << 20), 0xAB);
        let mut wav_id3_frames = Vec::new();
        wav_id3_frames.extend_from_slice(&v24_frame(b"TIT2", 0, b"\x03Huge WAV Title"));
        wav_id3_frames.extend_from_slice(&v24_frame(b"APIC", 0, &big_apic_payload));
        wav_id3_frames.extend_from_slice(&fake_apic_frame);
        let wav_id3_tag = wrap_id3v24(&wav_id3_frames);
        let mut wav_huge = b"RIFF\x00\x00\x00\x00WAVE".to_vec();
        wav_huge.extend_from_slice(b"fmt ");
        wav_huge.extend_from_slice(&16u32.to_le_bytes());
        wav_huge.extend_from_slice(&[1, 0, 1, 0, 0x44, 0xAC, 0, 0, 0x88, 0x58, 1, 0, 2, 0, 16, 0]);
        wav_huge.extend_from_slice(b"data");
        wav_huge.extend_from_slice(&4u32.to_le_bytes());
        wav_huge.extend_from_slice(&[0u8; 4]);
        wav_huge.extend_from_slice(b"ID3 ");
        wav_huge.extend_from_slice(&(wav_id3_tag.len() as u32).to_le_bytes());
        wav_huge.extend_from_slice(&wav_id3_tag);
        if wav_id3_tag.len() % 2 == 1 {
            wav_huge.push(0);
        }
        let wav_riff_len = (wav_huge.len() - 8) as u32;
        wav_huge[4..8].copy_from_slice(&wav_riff_len.to_le_bytes());
        let wav_huge_tags =
            tags(&wav_huge).expect("WAV with 9 MiB ID3 chunk should recover text and small cover");
        assert_eq!(wav_huge_tags.title.as_deref(), Some("Huge WAV Title"));
        assert_eq!(
            wav_huge_tags
                .cover
                .as_ref()
                .map(|(m, b)| (m.as_str(), b.as_slice())),
            Some(("image/png", valid_png))
        );

        // 7. Ogg Vorbis trailing comment padding OR oversized 3rd setup packet trips the 8 MiB
        //    header allocation budget even after `OggCommentScanner` finishes parsing comments.
        fn build_ogg_pages(serial: u32, packets: &[Vec<u8>]) -> Vec<u8> {
            let mut out = Vec::new();
            let mut seq = 0u32;
            for (pidx, pkt) in packets.iter().enumerate() {
                // Split packet into chunks of at most 255 * 250 bytes per page.
                let mut segs = Vec::new();
                let mut rem = pkt.len();
                while rem >= 255 {
                    segs.push(255u8);
                    rem -= 255;
                }
                segs.push(rem as u8);
                let mut seg_idx = 0usize;
                let mut byte_idx = 0usize;
                let mut continued = false;
                while seg_idx < segs.len() {
                    let take_segs = (segs.len() - seg_idx).min(255);
                    let lacing = &segs[seg_idx..seg_idx + take_segs];
                    let body_len: usize = lacing.iter().map(|&b| usize::from(b)).sum();
                    out.extend_from_slice(b"OggS");
                    out.push(0); // version
                    let mut flags = 0u8;
                    if pidx == 0 && !continued {
                        flags |= 0x02; // BOS
                    }
                    if continued {
                        flags |= 0x01;
                    }
                    out.push(flags);
                    out.extend_from_slice(&0u64.to_le_bytes());
                    out.extend_from_slice(&serial.to_le_bytes());
                    out.extend_from_slice(&seq.to_le_bytes());
                    out.extend_from_slice(&0u32.to_le_bytes()); // crc
                    out.push(lacing.len() as u8);
                    out.extend_from_slice(lacing);
                    out.extend_from_slice(&pkt[byte_idx..byte_idx + body_len]);
                    seq += 1;
                    seg_idx += take_segs;
                    byte_idx += body_len;
                    continued = true;
                }
            }
            out
        }
        let mut vorbis_ident = b"\x01vorbis".to_vec();
        vorbis_ident.resize(30, 0);
        // Case A: 0-comment packet followed by 9 MiB of trailing padding inside packet 1.
        let mut padded_comment = b"\x03vorbis".to_vec();
        padded_comment.extend_from_slice(&0u32.to_le_bytes()); // vendor len
        padded_comment.extend_from_slice(&0u32.to_le_bytes()); // 0 comments
        padded_comment.resize(padded_comment.len() + (9 << 20), 0x01);
        let ogg_padded =
            build_ogg_pages(1, &[vorbis_ident.clone(), padded_comment, vec![0x05; 16]]);
        assert!(has_oversized_vorbis_comments(&ogg_padded));
        // Case B: tiny comment packet followed by a 9 MiB 3rd Vorbis setup packet.
        let mut tiny_comment = b"\x03vorbis".to_vec();
        tiny_comment.extend_from_slice(&0u32.to_le_bytes());
        tiny_comment.extend_from_slice(&0u32.to_le_bytes());
        tiny_comment.push(1);
        let mut huge_setup = b"\x05vorbis".to_vec();
        huge_setup.resize(9 << 20, 0);
        let ogg_huge_setup = build_ogg_pages(1, &[vorbis_ident, tiny_comment, huge_setup]);
        assert!(has_oversized_vorbis_comments(&ogg_huge_setup));
    }

    #[test]
    fn round8b_id3v2_preflight_enforces_cumulative_frame_budget() {
        fn build_id3v2_3_txxx_tag(count: usize, start_idx: usize) -> Vec<u8> {
            let mut body = Vec::new();
            for i in 0..count {
                let desc = format!("d{}", start_idx + i);
                let mut payload = Vec::with_capacity(desc.len() + 3);
                payload.push(0); // ISO-8859-1
                payload.extend_from_slice(desc.as_bytes());
                payload.push(0);
                payload.push(b'v');
                body.extend_from_slice(b"TXXX");
                body.extend_from_slice(&(payload.len() as u32).to_be_bytes());
                body.extend_from_slice(&[0, 0]);
                body.extend_from_slice(&payload);
            }
            let sz = body.len() as u32;
            let synchsafe = [
                ((sz >> 21) & 0x7F) as u8,
                ((sz >> 14) & 0x7F) as u8,
                ((sz >> 7) & 0x7F) as u8,
                (sz & 0x7F) as u8,
            ];
            let mut tag = Vec::with_capacity(10 + body.len());
            tag.extend_from_slice(b"ID3");
            tag.push(3);
            tag.push(0);
            tag.push(0);
            tag.extend_from_slice(&synchsafe);
            tag.extend_from_slice(&body);
            tag
        }

        // Exactly at `ID3V2_MAX_FRAMES`: accepted by preflight.
        let at_cap = build_id3v2_3_txxx_tag(ID3V2_MAX_FRAMES, 0);
        assert!(!preflight_id3v2(&at_cap).unsafe_tag);

        // One frame over `ID3V2_MAX_FRAMES`: rejected during preflight before invoking `lofty`.
        let over_cap = build_id3v2_3_txxx_tag(ID3V2_MAX_FRAMES + 1, 0);
        assert!(preflight_id3v2(&over_cap).unsafe_tag);

        // Frames split across two consecutive ID3v2 tags share the cumulative budget.
        let half = ID3V2_MAX_FRAMES / 2;
        let mut split = build_id3v2_3_txxx_tag(half, 0);
        split.extend_from_slice(&build_id3v2_3_txxx_tag(ID3V2_MAX_FRAMES - half + 1, half));
        assert!(preflight_id3v2(&split).unsafe_tag);

        // Chained ID3v2 tags inside a RIFF `ID3 ` chunk (including oversized >8 MiB chunks) also
        // share the cumulative frame budget so the oversized-chunk MPEG fallback cannot see an
        // unpreflighted second tag.
        let mut riff_payload = build_id3v2_3_txxx_tag(half, 0);
        riff_payload.extend_from_slice(&build_id3v2_3_txxx_tag(ID3V2_MAX_FRAMES - half + 1, half));
        let mut wav_chained = b"RIFF\x00\x00\x00\x00WAVE".to_vec();
        wav_chained.extend_from_slice(b"ID3 ");
        wav_chained.extend_from_slice(&(riff_payload.len() as u32).to_le_bytes());
        wav_chained.extend_from_slice(&riff_payload);
        if riff_payload.len() & 1 == 1 {
            wav_chained.push(0);
        }
        let riff_len = (wav_chained.len() - 8) as u32;
        wav_chained[4..8].copy_from_slice(&riff_len.to_le_bytes());
        assert!(preflight_id3v2(&wav_chained).unsafe_tag);
        assert_eq!(tags(&wav_chained), None);
    }
}
