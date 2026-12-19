//! What the viewer shows of a file. Its kind comes from its content first, as the sender's name
//! and type are only hints, then from its name; for some kinds, Rust prepares what shows:
//! tables, listings of archives, diffs, and cards of contacts and events on the page, while
//! Markdown/MathML/slides, PDF pages, Mermaid diagrams, audio tags, and syntax highlighting run
//! in dedicated web workers (`e2ee_chat_preview`).

mod archive;
mod structured;
#[cfg(test)]
mod tests;

pub use archive::{Entry, Listing};
pub use e2ee_chat_preview::audio::Tags;
use e2ee_chat_preview::{
    language::{self, Language},
    sniff,
};
use flate2::read::MultiGzDecoder;
#[allow(unused_imports)] // `Card` is part of the public `Cards` preview API.
pub use structured::{Card, Cards, Diff, DiffLine, Table};

/// The most bytes of text shown, ...
pub const TEXT_MAX: usize = 5_000_000;
/// ... and highlighted, which takes a while.
pub const HIGHLIGHT_MAX: usize = 1_000_000;
/// The most bytes of SVG rendered as an image preview.
pub const SVG_MAX: usize = 2 << 20;
/// The most rows of a table shown, ...
pub const ROWS_MAX: usize = 1_000;
/// ... the most columns per row of a table shown, ...
pub const COLS_MAX: usize = 100;
/// ... the most cells of a table shown in total, ...
pub const CELLS_MAX: usize = 20_000;
/// ... the most lines of a unified diff shown, ...
pub const DIFF_LINES_MAX: usize = 20_000;
/// ... the most contact or calendar cards shown, ...
pub const CARDS_MAX: usize = 500;
/// ... the most fields shown per contact or calendar card, ...
pub const CARD_FIELDS_MAX: usize = 64;
/// ... and entries of an archive.
pub const ENTRIES_MAX: usize = 10_000;
/// The most bytes a gzipped tar archive is unpacked to, to list it: listing reads through every
/// file in it, on the page's thread, and a small file can unpack to gigabytes.
pub const UNPACKED_MAX: u64 = 64 << 20;
/// The most bytes of ZIP central directory metadata indexed for a listing.
pub const ZIP_CENTRAL_DIR_MAX: u64 = 8 << 20;

/// Shared bounded counter used across preview parsers to cap items, fields, cells, or bytes.
#[derive(Debug, Clone, Copy)]
pub(super) struct PreviewBudget {
    used: usize,
    limit: usize,
    truncated: bool,
}

impl PreviewBudget {
    pub(super) const fn new(limit: usize) -> Self {
        Self {
            used: 0,
            limit,
            truncated: false,
        }
    }

    pub(super) fn take(&mut self, amount: usize) -> bool {
        match self.used.checked_add(amount) {
            Some(next) if next <= self.limit => {
                self.used = next;
                true
            }
            _ => {
                self.truncated = true;
                false
            }
        }
    }

    pub(super) fn try_push(&mut self) -> bool {
        self.take(1)
    }

    pub(super) const fn is_truncated(&self) -> bool {
        self.truncated
    }
}

/// Office documents, which show no preview, not even as the archives some of them are.
const OFFICE: [&str; 13] = [
    "doc", "docx", "xls", "xlsx", "ppt", "pptx", "odt", "ods", "odp", "odg", "pages", "numbers",
    "key",
];

/// Documents by their extension, which may be archives by content, as office documents are.
const DOCUMENTS: [&str; 17] = [
    "pdf", "txt", "text", "md", "markdown", "rtf", "epub", "csv", "tsv", "vcf", "vcard", "ics",
    "ical", "log", "tex", "djvu", "xps",
];

/// Archives by their extension, for an attachment, whose content is not here.
const ARCHIVES: [&str; 12] = [
    "zip", "tar", "gz", "tgz", "bz2", "xz", "zst", "7z", "rar", "jar", "apk", "dmg",
];

/// Media by their extension, for an attachment, whose content is not here.
const IMAGES: [&str; 13] = [
    "png", "jpg", "jpeg", "gif", "webp", "avif", "bmp", "ico", "svg", "heic", "heif", "tif", "tiff",
];
const VIDEOS: [&str; 8] = ["mp4", "m4v", "mov", "webm", "mkv", "avi", "ogv", "3gp"];
const AUDIO: [&str; 9] = [
    "mp3", "m4a", "aac", "ogg", "oga", "opus", "flac", "wav", "weba",
];

/// What sort of file it is, which a chat's file browser groups it by. Kept in the history as a
/// number.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, prost::Enumeration)]
#[repr(i32)]
pub enum Sort {
    /// Not known yet, as it was not sorted when it came.
    Unknown = 0,
    Image = 1,
    Video = 2,
    Audio = 3,
    /// PDF, office documents, text, and other documents to read.
    Document = 4,
    /// Source code and data in a language, e.g. Rust or JSON.
    Code = 5,
    Archive = 6,
    Other = 7,
}

/// The sort of `data`, the file `name` of the MIME type `mime` by its sender: by its content
/// first, for the formats with a signature known here, as the sender's name and type are only
/// hints; then by its name, then by its type. `data` is empty if its bytes are not here, as for
/// an attachment.
pub fn sort(name: &str, mime: &str, data: &[u8]) -> Sort {
    let lower = name.to_lowercase();
    let extension = lower
        .rsplit_once('.')
        .map_or("", |(_, extension)| extension);
    if let Some(media) = media_mime(&lower, mime, data) {
        return media_sort(media);
    }
    if sniff::is_pdf(data) {
        return Sort::Document;
    }
    // Before archives by content, as office documents are ZIP archives.
    if OFFICE.contains(&extension) || DOCUMENTS.contains(&extension) {
        return Sort::Document;
    }
    if sniff::sniff_archive(data).is_some() || ARCHIVES.contains(&extension) {
        return Sort::Archive;
    }
    if IMAGES.contains(&extension) {
        return Sort::Image;
    }
    if VIDEOS.contains(&extension) {
        return Sort::Video;
    }
    if AUDIO.contains(&extension) {
        return Sort::Audio;
    }
    if language::of_file(&lower).is_some() {
        return Sort::Code;
    }
    if let Some(parsed) = sniff::parse_mime(mime) {
        let essence = parsed.essence_str();
        match parsed.type_().as_str() {
            "image" => return Sort::Image,
            "video" => return Sort::Video,
            "audio" => return Sort::Audio,
            "text" => return Sort::Document,
            _ if essence == "application/pdf" => return Sort::Document,
            _ if essence.contains("zip")
                || essence.contains("compressed")
                || essence.ends_with("x-tar") =>
            {
                return Sort::Archive;
            }
            _ => {}
        }
    }
    // Any other text is a document, as its sender wrote it.
    if sniff::is_utf8_text_prefix(data) {
        Sort::Document
    } else {
        Sort::Other
    }
}

/// The sort of media of the MIME type `mime`.
fn media_sort(mime: &str) -> Sort {
    if mime.starts_with("image/") {
        Sort::Image
    } else if mime.starts_with("video/") {
        Sort::Video
    } else {
        Sort::Audio
    }
}

/// The MIME type of `data`, the file `name` of the MIME type `mime` by its sender, if it is an
/// image, a video or audio the browser shows: by its first bytes, or, for media without a
/// signature known here, by the type its sender gave, as [`kind`] has it.
pub fn media_mime(name: &str, mime: &str, data: &[u8]) -> Option<&'static str> {
    match sniff_media(&name.to_lowercase(), data) {
        Some(Kind::Image(mime) | Kind::Video(mime) | Kind::Audio(mime)) => Some(mime),
        // Media no browser here shows, as HEIF images.
        Some(_) => None,
        None => match hinted_media(mime) {
            Some(Kind::Video(mime) | Kind::Audio(mime)) => Some(mime),
            _ => None,
        },
    }
}

/// Media without a signature known here, as the sender's browser named them.
fn hinted_media(mime: &str) -> Option<Kind> {
    Some(match sniff::mime_essence(mime)?.as_str() {
        "video/mp4" => Kind::Video("video/mp4"),
        "video/webm" => Kind::Video("video/webm"),
        "audio/mpeg" => Kind::Audio("audio/mpeg"),
        "audio/aac" => Kind::Audio("audio/aac"),
        _ => return None,
    })
}

/// What a file shows as.
#[derive(Debug, Clone, PartialEq)]
pub enum Kind {
    /// An image, a video or audio, shown by the browser from a blob of this MIME type.
    Image(&'static str),
    Video(&'static str),
    Audio(&'static str),
    Pdf,
    /// Markdown source, rendered asynchronously in `preview_markdown` as HTML or reveal.js slides.
    Markdown {
        source: String,
    },
    /// Text, highlighted as the language of this name in
    /// [`LANGUAGES`](e2ee_chat_preview::language::LANGUAGES), if any, unless too long.
    /// When JSON was pretty-printed for display, `original` retains the verbatim source bytes.
    Code {
        text: String,
        language: Option<&'static str>,
        original: Option<String>,
    },
    Table(Table),
    Archive(Listing),
    /// Contacts or events.
    Cards(Cards),
    Diff(Diff),
    None,
}

/// What `data`, the file `name` of the MIME type `mime` by its sender, shows as.
pub fn kind(name: &str, mime: &str, data: &[u8]) -> Kind {
    let lower = name.to_lowercase();
    let extension = lower
        .rsplit_once('.')
        .map_or("", |(_, extension)| extension);
    if OFFICE.contains(&extension) {
        return Kind::None;
    }
    if let Some(kind) = sniff(&lower, data).or_else(|| hinted_media(mime)) {
        return kind;
    }
    if data.len() > TEXT_MAX || data.contains(&0) {
        return Kind::None;
    }
    let Ok(text) = std::str::from_utf8(data) else {
        return Kind::None;
    };
    match extension {
        "md" | "markdown" | "mdown" | "mkd" => Kind::Markdown {
            source: text.to_string(),
        },
        "csv" => Kind::Table(structured::table(text, b',')),
        "tsv" => Kind::Table(structured::table(text, b'\t')),
        "json" => {
            let (display, original) = match pretty_json_bounded(text) {
                Some(pretty) if pretty != text => (pretty, Some(text.to_string())),
                Some(pretty) => (pretty, None),
                None => (text.to_string(), None),
            };
            code_with_original(display, language::named("json"), original)
        }
        "diff" | "patch" => Kind::Diff(structured::diff(text)),
        "vcf" | "vcard" => Kind::Cards(structured::contacts(text)),
        "ics" | "ical" => Kind::Cards(structured::events(text)),
        // An SVG image showed already, as `sniff` found it; any other `.svg` shows as XML.
        _ => code(text.to_string(), language::of_file(name)),
    }
}

/// Maximum raw JSON input size pretty-printed on the main thread (keeps both the parsed DOM tree
/// and indented output strictly bounded).
const JSON_PRETTY_INPUT_MAX: usize = 256 * 1024;

/// Pretty-print `text` as JSON when small enough and when the indented output stays within
/// [`TEXT_MAX`], using token-aware indentation after syntactic validation so duplicate object
/// members, key ordering, escape sequences, and exact numeric spelling are preserved verbatim.
fn pretty_json_bounded(text: &str) -> Option<String> {
    if text.len() > JSON_PRETTY_INPUT_MAX {
        return None;
    }
    let _validated: serde_json::Value = serde_json::from_str(text).ok()?;
    format_json_tokens(text, TEXT_MAX)
}

fn format_json_tokens(text: &str, max_len: usize) -> Option<String> {
    fn push_str(out: &mut String, s: &str, max_len: usize) -> Option<()> {
        if out.len().saturating_add(s.len()) > max_len {
            return None;
        }
        out.push_str(s);
        Some(())
    }

    fn push_indent(out: &mut String, depth: usize, max_len: usize) -> Option<()> {
        let spaces = depth.checked_mul(2)?;
        if out.len().saturating_add(spaces) > max_len {
            return None;
        }
        for _ in 0..spaces {
            out.push(' ');
        }
        Some(())
    }

    let bytes = text.as_bytes();
    let mut out = String::with_capacity(text.len().min(64 * 1024));
    let mut depth = 0usize;
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        match b {
            b' ' | b'\t' | b'\r' | b'\n' => {
                i += 1;
            }
            b'"' => {
                let start = i;
                i += 1;
                while i < bytes.len() {
                    if bytes[i] == b'\\' {
                        i += 2;
                    } else if bytes[i] == b'"' {
                        i += 1;
                        break;
                    } else {
                        i += 1;
                    }
                }
                push_str(&mut out, &text[start..i], max_len)?;
            }
            b'{' | b'[' => {
                let closer = if b == b'{' { b'}' } else { b']' };
                let mut next = i + 1;
                while next < bytes.len() && matches!(bytes[next], b' ' | b'\t' | b'\r' | b'\n') {
                    next += 1;
                }
                if next < bytes.len() && bytes[next] == closer {
                    push_str(&mut out, if b == b'{' { "{}" } else { "[]" }, max_len)?;
                    i = next + 1;
                } else {
                    push_str(&mut out, if b == b'{' { "{\n" } else { "[\n" }, max_len)?;
                    depth += 1;
                    push_indent(&mut out, depth, max_len)?;
                    i += 1;
                }
            }
            b'}' | b']' => {
                depth = depth.saturating_sub(1);
                push_str(&mut out, "\n", max_len)?;
                push_indent(&mut out, depth, max_len)?;
                push_str(&mut out, if b == b'}' { "}" } else { "]" }, max_len)?;
                i += 1;
            }
            b':' => {
                push_str(&mut out, ": ", max_len)?;
                i += 1;
            }
            b',' => {
                push_str(&mut out, ",\n", max_len)?;
                push_indent(&mut out, depth, max_len)?;
                i += 1;
            }
            _ => {
                let start = i;
                while i < bytes.len()
                    && !matches!(
                        bytes[i],
                        b' ' | b'\t' | b'\r' | b'\n' | b'{' | b'}' | b'[' | b']' | b':' | b','
                    )
                {
                    i += 1;
                }
                push_str(&mut out, &text[start..i], max_len)?;
            }
        }
    }
    Some(out)
}

/// `text`, highlighted as `language`, unless it is too long for that.
fn code(text: String, language: Option<&'static Language>) -> Kind {
    code_with_original(text, language, None)
}

fn code_with_original(
    text: String,
    language: Option<&'static Language>,
    original: Option<String>,
) -> Kind {
    let language = language
        .filter(|_| text.len() <= HIGHLIGHT_MAX)
        .map(|language| language.name);
    Kind::Code {
        text,
        language,
        original,
    }
}

/// The MIME type of the image `data`, the file `name`, if the browser shows it: PNG, JPEG, GIF,
/// WebP, AVIF, BMP and ICO by their first bytes, and bounded SVG by its name and prefix tag. An
/// SVG shows as an image only, where its scripts do not run.
#[cfg(test)]
pub fn image_mime(name: &str, data: &[u8]) -> Option<&'static str> {
    sniff::sniff_preview_image(name, data, SVG_MAX)
}

/// The kind of the file `name`, lowercase, by its first bytes, for the formats that have them.
fn sniff(name: &str, data: &[u8]) -> Option<Kind> {
    if sniff::is_pdf(data) {
        return Some(Kind::Pdf);
    }
    if let Some(media) = sniff_media(name, data) {
        return Some(media);
    }
    Some(match sniff::sniff_archive(data)? {
        sniff::ArchiveKind::Zip => Kind::Archive(archive::zip(data)?),
        sniff::ArchiveKind::Gzip => {
            Kind::Archive(archive::tar(MultiGzDecoder::new(data), UNPACKED_MAX)?)
        }
        // Uncompressed tar: seek over entry payloads in O(1).
        sniff::ArchiveKind::Tar => Kind::Archive(archive::tar_slice(data)?),
        sniff::ArchiveKind::Other => return None,
    })
}

/// The kind of the media file `name`, lowercase, by its first bytes, if it is media: an image,
/// a video or audio, or [`Kind::None`] for media no browser here shows.
fn sniff_media(name: &str, data: &[u8]) -> Option<Kind> {
    match sniff::sniff_media(name, data, SVG_MAX)? {
        sniff::MediaKind::Image(mime) => Some(Kind::Image(mime)),
        sniff::MediaKind::Video(mime) => Some(Kind::Video(mime)),
        sniff::MediaKind::Audio(mime) => Some(Kind::Audio(mime)),
        sniff::MediaKind::Unsupported => Some(Kind::None),
    }
}

#[cfg(all(test, target_arch = "wasm32"))]
mod wasm_tests {
    use e2ee_chat_preview::sniff;
    use wasm_bindgen_test::*;

    use super::{SVG_MAX, Sort, sort};

    #[wasm_bindgen_test]
    fn sniff_handles_zstd_skippable_32bit_overflow_payload_without_panic() {
        for payload in [
            b"\x50\x2A\x4D\x18\xF8\xFF\xFF\xFF".as_slice(),
            b"\x50\x2A\x4D\x18\xFF\xFF\xFF\xFF".as_slice(),
        ] {
            assert_eq!(sniff::sniff_basic_image(payload), None);
            assert_eq!(sniff::sniff_media("probe.bin", payload, SVG_MAX), None);
            assert_eq!(sniff::sniff_archive(payload), None);
            assert_eq!(sort("probe.bin", "", payload), Sort::Other);
        }
    }
}
