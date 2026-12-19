use js_sys::{
    Array, ArrayBuffer, Float64Array, JsString, Uint8Array, Uint8ClampedArray, Uint32Array,
};
use wasm_bindgen::{JsCast, JsValue};

use super::{
    DIAGRAM_SOURCE_MAX, DIAGRAM_SVG_MAX, HIGHLIGHT_HTML_MAX, HIGHLIGHT_MAX, LANGUAGE_NAME_MAX,
    MARKDOWN_HTML_MAX, MARKDOWN_SOURCE_MAX, MATCHES_MAX, MAX_PAGES, MAX_PDF_BYTES, MAX_PDF_PIXELS,
    MAX_PDF_SIDE, Method, PATTERN_MAX_BYTES, PdfOpened, RenderedPage, Request, Response,
    SEARCH_TEXT_MAX_BYTES, SLIDES_HTML_MAX, SLIDES_MAX, SearchFound, Tags, pack_pairs,
    unpack_pairs, whole_u16, whole_u32,
};
use crate::READY;
use crate::audio::{COVER_MAX, MAX_AUDIO_BYTES, is_image_mime};

/// A `postMessage` value and the backing buffers whose ownership moves with it.
pub struct WirePayload {
    pub value: JsValue,
    pub transfer: Option<Array>,
}

/// Maximum UTF-16 code unit length accepted for a worker error string before replacing with a
/// bounded diagnostic so malformed/oversized worker errors cannot force large host copies.
pub const MAX_WORKER_ERROR_CHARS: usize = 4 * 1024;

impl WirePayload {
    pub fn new(value: impl Into<JsValue>) -> Self {
        Self {
            value: value.into(),
            transfer: None,
        }
    }

    fn with_buffer(value: impl Into<JsValue>, buffer: ArrayBuffer) -> Self {
        Self {
            value: value.into(),
            transfer: Some(Array::of1(&buffer)),
        }
    }
}

/// Encode `[id, method, ...arguments]`. Borrowed file bytes go straight into a transferable
/// `Uint8Array`.
pub fn encode_request_frame(id: u32, request: Request<&[u8], &str>) -> WirePayload {
    let frame = Array::of2(&id.into(), &request.method().as_str().into());
    match request {
        Request::Open(data) | Request::Tags(data) => {
            let bytes = Uint8Array::from(data);
            frame.push(&bytes);
            return WirePayload::with_buffer(frame, bytes.buffer());
        }
        Request::Render {
            doc_id,
            page,
            width,
        } => {
            frame.push_many(&[doc_id.into(), page.into(), width.into()]);
        }
        Request::Close { doc_id } => {
            frame.push(&doc_id.into());
        }
        Request::Find {
            text,
            pattern,
            case,
            regex,
        } => {
            frame.push_many(&[text.into(), pattern.into(), case.into(), regex.into()]);
        }
        Request::Svg(source) | Request::Markdown { source } | Request::Slides { source } => {
            frame.push(&source.into());
        }
        Request::Highlight { language, text } => {
            frame.push_many(&[language.into(), text.into()]);
        }
    }
    WirePayload::new(frame)
}

// js-sys uses Array::is_array for the checked cast to Array, including across JS realms.
fn array(value: JsValue) -> Result<Array, String> {
    value
        .dyn_into()
        .map_err(|_| "expected an array".to_string())
}

fn fields<const N: usize>(array: &Array, offset: u32) -> Result<[JsValue; N], String> {
    let expected = offset + N as u32;
    let actual = array.length();
    if actual != expected {
        return Err(format!("expected {expected} array elements, got {actual}"));
    }
    Ok(std::array::from_fn(|i| array.get(offset + i as u32)))
}

fn tuple<const N: usize>(value: JsValue) -> Result<[JsValue; N], String> {
    fields(&array(value)?, 0)
}

/// Maximum byte length of an RPC method name before copying out of JS (`Round 8b #9`).
const MAX_METHOD_NAME_BYTES: usize = 64;
/// Maximum byte length of an audio cover MIME type before copying out of JS (`Round 8b #9`).
const MAX_COVER_MIME_BYTES: usize = 128;

fn string_capped(value: JsValue, max_bytes: usize, err_msg: &str) -> Result<String, String> {
    let js_str = value
        .dyn_into::<JsString>()
        .map_err(|_| "expected a string".to_string())?;
    // Every UTF-16 code unit encodes to at least 1 UTF-8 byte, so `length() > max_bytes` rejects
    // oversized JS strings before copying them into WASM linear memory.
    if js_str.length() as usize > max_bytes {
        return Err(err_msg.to_string());
    }
    let text = String::from(js_str);
    if text.len() > max_bytes {
        return Err(err_msg.to_string());
    }
    Ok(text)
}

fn boolean(value: JsValue) -> Result<bool, String> {
    value
        .as_bool()
        .ok_or_else(|| "expected a boolean".to_string())
}

fn number(value: JsValue) -> Result<u32, String> {
    value
        .as_f64()
        .and_then(whole_u32)
        .ok_or_else(|| "expected a whole u32".to_string())
}

fn bytes_capped(value: JsValue, max_len: usize) -> Result<Vec<u8>, String> {
    let array = value
        .dyn_into::<Uint8Array>()
        .map_err(|_| "expected a Uint8Array")?;
    if array.length() as usize > max_len {
        return Err(format!("byte array exceeds limit of {max_len} bytes"));
    }
    Ok(array.to_vec())
}

/// An incoming request envelope. Validate the `u32` ID first so even an unknown method or
/// malformed argument can receive an error reply with its original ID.
pub struct RequestFrame {
    /// Echo this value in the reply.
    pub id: u32,
    frame: Array,
}

impl RequestFrame {
    pub fn decode(data: JsValue) -> Result<Self, String> {
        let frame = array(data)?;
        if frame.length() < 1 {
            return Err("missing request ID or method".into());
        }
        let id = number(frame.get(0))?;
        Ok(Self { id, frame })
    }

    /// Decode only the method tag, allowing callers to reject unsupported, oversized, or missing
    /// methods before copying any large byte arguments out of JavaScript while preserving `self.id`
    /// (`Round 8b #9`).
    pub fn method(&self) -> Result<Method, String> {
        if self.frame.length() < 2 {
            return Err("missing request method".into());
        }
        let name = string_capped(self.frame.get(1), MAX_METHOD_NAME_BYTES, "unknown method")?;
        Method::parse(&name).ok_or_else(|| format!("no method {name}"))
    }

    /// Decode the method and its positional arguments into owned Rust values.
    pub fn request(&self) -> Result<Request, String> {
        self.request_for(self.method()?)
    }

    /// Decode positional arguments for an already-decoded [`Method`], avoiding redundant JS
    /// string extraction in [`crate::worker::dispatch`].
    pub(crate) fn request_for(&self, method: Method) -> Result<Request, String> {
        Ok(match method {
            Method::Open => {
                let [data] = fields(&self.frame, 2)?;
                Request::Open(bytes_capped(data, MAX_PDF_BYTES)?)
            }
            Method::Render => {
                let [doc_id, page, width] = fields(&self.frame, 2)?;
                Request::Render {
                    doc_id: number(doc_id)?,
                    page: number(page)?,
                    width: number(width)?,
                }
            }
            Method::Close => {
                let [doc_id] = fields(&self.frame, 2)?;
                Request::Close {
                    doc_id: number(doc_id)?,
                }
            }
            Method::Tags => {
                let [data] = fields(&self.frame, 2)?;
                Request::Tags(bytes_capped(data, MAX_AUDIO_BYTES)?)
            }
            Method::Find => {
                let [text, pattern, case, regex] = fields(&self.frame, 2)?;
                // Validate small metadata arguments before copying potentially large search text.
                let pattern =
                    string_capped(pattern, PATTERN_MAX_BYTES, "the search pattern is too long")?;
                let case = boolean(case)?;
                let regex = boolean(regex)?;
                Request::Find {
                    text: string_capped(
                        text,
                        SEARCH_TEXT_MAX_BYTES,
                        "the text is too large to search",
                    )?,
                    pattern,
                    case,
                    regex,
                }
            }
            Method::Svg => {
                let [source] = fields(&self.frame, 2)?;
                Request::Svg(string_capped(
                    source,
                    DIAGRAM_SOURCE_MAX,
                    "the diagram is too large",
                )?)
            }
            Method::Markdown => {
                let [source] = fields(&self.frame, 2)?;
                Request::Markdown {
                    source: string_capped(
                        source,
                        MARKDOWN_SOURCE_MAX,
                        "the document is too large",
                    )?,
                }
            }
            Method::Slides => {
                let [source] = fields(&self.frame, 2)?;
                Request::Slides {
                    source: string_capped(
                        source,
                        MARKDOWN_SOURCE_MAX,
                        "the document is too large",
                    )?,
                }
            }
            Method::Highlight => {
                let [language, text] = fields(&self.frame, 2)?;
                let language = string_capped(language, LANGUAGE_NAME_MAX, "unsupported language")?;
                let text =
                    string_capped(text, HIGHLIGHT_MAX, "the file is too large to highlight")?;
                Request::Highlight { language, text }
            }
        })
    }
}

impl Response {
    /// Encode a success value, including the transfer list for any typed array.
    pub fn encode(self) -> WirePayload {
        match self {
            Self::Opened(PdfOpened { doc_id, sizes }) => {
                let sizes = Float64Array::from(pack_pairs(&sizes).as_slice());
                WirePayload::with_buffer(Array::of2(&doc_id.into(), &sizes), sizes.buffer())
            }
            Self::Rendered(page) => {
                let pixels = Uint8ClampedArray::from(page.pixels.as_slice());
                WirePayload::with_buffer(
                    Array::of3(&page.width.into(), &page.height.into(), &pixels),
                    pixels.buffer(),
                )
            }
            Self::Closed => WirePayload::new(JsValue::UNDEFINED),
            Self::Tags(None) => WirePayload::new(JsValue::NULL),
            Self::Tags(Some(tags)) => encode_tags(tags),
            Self::Found(found) => {
                let matches = Uint32Array::from(pack_pairs(&found.matches).as_slice());
                WirePayload::with_buffer(Array::of2(&matches, &found.more.into()), matches.buffer())
            }
            Self::Svg(text) | Self::Markdown(text) | Self::Highlighted(text) => {
                WirePayload::new(text)
            }
            Self::Slides(columns) => {
                let outer = Array::new_with_length(columns.len() as u32);
                for (col_idx, col) in columns.into_iter().enumerate() {
                    let inner = Array::new_with_length(col.len() as u32);
                    for (row_idx, slide) in col.into_iter().enumerate() {
                        inner.set(row_idx as u32, slide.into());
                    }
                    outer.set(col_idx as u32, inner.into());
                }
                WirePayload::new(outer)
            }
        }
    }
}

fn encode_tags(tags: Tags) -> WirePayload {
    let fields = Array::of4(
        &tags.title.map_or(JsValue::NULL, JsValue::from),
        &tags.artist.map_or(JsValue::NULL, JsValue::from),
        &tags.album.map_or(JsValue::NULL, JsValue::from),
        &tags.year.map_or(JsValue::NULL, JsValue::from),
    );
    match tags.cover {
        Some((mime, data)) => {
            let cover = Uint8Array::from(data.as_slice());
            fields.push(&mime.into());
            fields.push(&cover);
            WirePayload::with_buffer(fields, cover.buffer())
        }
        None => {
            fields.push_many(&[JsValue::NULL, JsValue::NULL]);
            WirePayload::new(fields)
        }
    }
}

/// Wrap a method result in `[id, true, value]` or `[id, false, error_string]`.
pub fn encode_reply_frame(id: &JsValue, result: Result<WirePayload, String>) -> WirePayload {
    match result {
        Ok(payload) => WirePayload {
            value: Array::of3(id, &JsValue::TRUE, &payload.value).into(),
            transfer: payload.transfer,
        },
        Err(error) => WirePayload::new(Array::of3(id, &JsValue::FALSE, &error.into())),
    }
}

/// A worker notification or a reply to a numbered client call.
#[derive(Debug)]
pub enum WorkerEvent {
    Ready,
    Reply {
        id: u32,
        result: Result<JsValue, JsValue>,
    },
}

impl WorkerEvent {
    /// Decode `MessageEvent.data()` from a worker, validating the call ID and status without
    /// copying arbitrary-length scalar strings when checking for [`READY`] (`Round 8b #9`).
    pub fn decode(data: JsValue) -> Result<Self, String> {
        if let Some(js_str) = data.dyn_ref::<JsString>() {
            if js_str.length() as usize == READY.len() && js_str == READY {
                return Ok(Self::Ready);
            }
            return Err("expected an array".into());
        }
        let [id, ok, value] = tuple(data)?;
        let id = number(id)?;
        let result = if boolean(ok)? {
            Ok(value)
        } else if let Some(js_str) = value.dyn_ref::<JsString>() {
            if js_str.length() as usize > MAX_WORKER_ERROR_CHARS {
                Err(JsValue::from_str("worker returned an oversized error"))
            } else {
                Err(value)
            }
        } else {
            return Err("expected a worker error string".into());
        };
        Ok(Self::Reply { id, result })
    }
}

/// Decode `[doc_id, Float64Array]` into an ID and width/height pairs in points.
pub fn decode_pdf_open(value: JsValue) -> Result<PdfOpened, String> {
    let [id, sizes] = tuple(value)?;
    let doc_id = number(id)?;
    let sizes = sizes
        .dyn_into::<Float64Array>()
        .map_err(|_| "expected a Float64Array of page sizes")?;
    let len = sizes.length() as usize;
    if len > MAX_PAGES * 2 {
        return Err(format!("PDF exceeds maximum page count of {MAX_PAGES}"));
    }
    if !len.is_multiple_of(2) {
        return Err("expected an even number of page size coordinates".into());
    }
    Ok(PdfOpened {
        doc_id,
        sizes: unpack_pairs(&sizes.to_vec())?,
    })
}

/// Keep the transferred pixel array in JavaScript for use with `ImageData`.
pub fn decode_pdf_render(value: JsValue) -> Result<RenderedPage<Uint8ClampedArray>, String> {
    let [width, height, pixels] = tuple(value)?;
    let (width, height) = (number(width)?, number(height)?);
    let pixels = pixels
        .dyn_into::<Uint8ClampedArray>()
        .map_err(|_| "expected Uint8ClampedArray pixels")?;
    let area = u64::from(width) * u64::from(height);
    let byte_len = width.checked_mul(height).and_then(|px| px.checked_mul(4));
    if width == 0
        || height == 0
        || width > MAX_PDF_SIDE
        || height > MAX_PDF_SIDE
        || area > u64::from(MAX_PDF_PIXELS)
        || byte_len != Some(pixels.length())
    {
        return Err("pixel buffer does not match the page dimensions".into());
    }
    Ok(RenderedPage {
        width,
        height,
        pixels,
    })
}

/// A successful close returns `undefined`.
pub fn decode_pdf_close(value: JsValue) -> Result<(), String> {
    value
        .is_undefined()
        .then_some(())
        .ok_or_else(|| "expected undefined".into())
}

fn nullable<T>(
    value: JsValue,
    decode: impl FnOnce(JsValue) -> Result<T, String>,
) -> Result<Option<T>, String> {
    if value.is_null() {
        Ok(None)
    } else {
        decode(value).map(Some)
    }
}

/// Decode nullable tags and their optional cover MIME type and bytes, enforcing pre-copy string
/// caps matching [`crate::audio::TAG_TEXT_MAX`] and [`MAX_COVER_MIME_BYTES`] (`Round 8b #9`).
pub fn decode_audio_tags(value: JsValue) -> Result<Option<Tags>, String> {
    nullable(value, |value| {
        let [title, artist, album, year, mime, cover] = tuple(value)?;
        let cover = if mime.is_null() && cover.is_null() {
            None
        } else {
            let mime = string_capped(
                mime,
                MAX_COVER_MIME_BYTES,
                "unsupported cover image MIME type",
            )?;
            if !is_image_mime(&mime) {
                return Err("unsupported cover image MIME type".into());
            }
            Some((mime, bytes_capped(cover, COVER_MAX)?))
        };
        let tag_text = |v| {
            string_capped(
                v,
                crate::audio::TAG_TEXT_MAX,
                "audio tag text exceeds limit",
            )
        };
        Ok(Tags {
            title: nullable(title, tag_text)?,
            artist: nullable(artist, tag_text)?,
            album: nullable(album, tag_text)?,
            year: nullable(year, |v| {
                v.as_f64()
                    .and_then(whole_u16)
                    .ok_or_else(|| "expected a whole u16 year".into())
            })?,
            cover,
        })
    })
}

/// Decode `[Uint32Array, more]` into UTF-16 start/end pairs and whether more matches were found.
pub fn decode_search_find(value: JsValue) -> Result<SearchFound, String> {
    let [matches, more] = tuple(value)?;
    let matches = matches
        .dyn_into::<Uint32Array>()
        .map_err(|_| "expected a Uint32Array of search offsets")?;
    let len = matches.length() as usize;
    if len > MATCHES_MAX * 2 {
        return Err(format!("search reply exceeds {MATCHES_MAX} matches"));
    }
    if !len.is_multiple_of(2) {
        return Err("expected an even number of search offsets".into());
    }
    Ok(SearchFound {
        matches: unpack_pairs(&matches.to_vec())?,
        more: boolean(more)?,
    })
}

/// Read the SVG returned by the diagram worker, rejecting oversized strings before copying.
pub fn decode_diagram_svg(value: JsValue) -> Result<String, String> {
    string_capped(value, DIAGRAM_SVG_MAX, "the rendered diagram is too large")
}

/// Read the sanitized Markdown HTML returned by the Markdown worker, enforcing [`MARKDOWN_HTML_MAX`].
pub fn decode_markdown(value: JsValue) -> Result<String, String> {
    string_capped(
        value,
        MARKDOWN_HTML_MAX,
        "the rendered document is too large",
    )
}

/// Read the reveal.js slide deck returned by the Markdown worker, enforcing [`SLIDES_MAX`],
/// [`MARKDOWN_HTML_MAX`] per slide, and [`SLIDES_HTML_MAX`] cumulative HTML bytes.
pub fn decode_slides(value: JsValue) -> Result<Vec<Vec<String>>, String> {
    let outer = array(value)?;
    let col_count = outer.length() as usize;
    if col_count == 0 {
        return Err("expected at least one slide column".into());
    }
    if col_count > SLIDES_MAX {
        return Err(format!("slide deck exceeds {SLIDES_MAX} slides"));
    }
    let mut columns = Vec::with_capacity(col_count);
    let mut total_slides = 0usize;
    let mut total_bytes = 0usize;
    for col_idx in 0..outer.length() {
        let inner = array(outer.get(col_idx))?;
        let row_count = inner.length() as usize;
        if row_count == 0 {
            return Err("expected non-empty slide column".into());
        }
        total_slides = total_slides.saturating_add(row_count);
        if total_slides > SLIDES_MAX {
            return Err(format!("slide deck exceeds {SLIDES_MAX} slides"));
        }
        let mut column = Vec::with_capacity(row_count);
        for row_idx in 0..inner.length() {
            let remaining = SLIDES_HTML_MAX.saturating_sub(total_bytes);
            let slide_cap = remaining.min(MARKDOWN_HTML_MAX);
            let html = string_capped(
                inner.get(row_idx),
                slide_cap,
                "the rendered slides are too large",
            )?;
            total_bytes = total_bytes.saturating_add(html.len());
            column.push(html);
        }
        columns.push(column);
    }
    Ok(columns)
}

/// Read the highlighted HTML returned by a code worker, enforcing [`HIGHLIGHT_HTML_MAX`].
pub fn decode_code_highlight(value: JsValue) -> Result<String, String> {
    string_capped(
        value,
        HIGHLIGHT_HTML_MAX,
        "the highlighted output is too large",
    )
}
