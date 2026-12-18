//! Markdown and reveal.js slides rendered as sanitized HTML with MathML, bounded in input size,
//! event count, inline images, math expressions, and output bytes.
//!
//! Raw HTML in Markdown source is escaped as text (comments stripped) before `pulldown-cmark`
//! emits HTML, and the rendered HTML passes through an `ammonia`-backed allowlist sanitizer with
//! strict MathML namespace/text-integration isolation as defense-in-depth.

mod mathml;
mod sanitize;
#[cfg(test)]
mod tests;

use std::{
    collections::{HashSet, VecDeque},
    fmt,
    ops::Range,
};

use pulldown_cmark::{
    Alignment, CodeBlockKind, CowStr, Event, HeadingLevel, LinkType, Options, Parser, Tag, TagEnd,
};
use pulldown_latex::config::DisplayMode;

use crate::Worker;
use crate::rpc::{DIAGRAM_SOURCE_MAX, HIGHLIGHT_MAX, Method, Request, Response, WorkerService};
pub use crate::rpc::{MARKDOWN_HTML_MAX, MARKDOWN_SOURCE_MAX, SLIDES_HTML_MAX, SLIDES_MAX};

use self::{
    mathml::mathml,
    sanitize::{
        escape, is_safe_footnote_id, is_safe_image_src, normalize_safe_href, sanitize_html,
    },
};

/// Maximum Markdown parser events processed per document.
const MARKDOWN_EVENTS_MAX: usize = 100_000;
/// Maximum source lines parsed in `Parser::new_ext` before truncating at a line boundary.
/// Bounds `pulldown-cmark`'s eager first-pass tree memory on pathological multi-megabyte lists.
const MARKDOWN_PREFLIGHT_LINES_MAX: usize = 25_000;
/// Maximum `[` / `]` bracket tokens scanned in `Parser::new_ext` before truncating on a boundary.
const MARKDOWN_PREFLIGHT_BRACKETS_MAX: usize = 50_000;
/// Maximum byte length allowed for a single Markdown link destination URL.
const LINK_URL_MAX: usize = 4 * 1024;
/// Maximum byte length allowed for a link/image title attribute.
const LINK_TITLE_MAX: usize = 1024;
/// Maximum math expressions rendered per Markdown document before falling back to escaped TeX.
const MARKDOWN_MATH_MAX: usize = 500;
/// Maximum cumulative rendered MathML bytes per Markdown document.
const MARKDOWN_MATH_BYTES_MAX: usize = 512 * 1024;
/// Maximum inline data-URL images admitted per Markdown document.
const MARKDOWN_IMAGES_MAX: usize = 64;
/// Maximum cumulative bytes across inline data-URL images per Markdown document.
const MARKDOWN_IMAGE_BYTES_MAX: usize = 2 * 1024 * 1024;
/// Chunk size used when splitting unusually large single `Event::Text` items so bounded writes
/// retain the prefix up to `MARKDOWN_HTML_MAX` instead of dropping the whole paragraph.
const TEXT_CHUNK_MAX: usize = 64 * 1024;
/// Reserved byte budget for the final slide-count truncation banner so both each individual slide
/// and the cumulative deck strictly stay within [`MARKDOWN_HTML_MAX`] and [`SLIDES_HTML_MAX`].
const SLIDES_COUNT_NOTE_BUDGET: usize = 128;

const MARKDOWN_TRUNCATION_NOTE: &str =
    "<p class=\"preview-note\">Preview truncated because this document is too large.</p>";

/// Bounded counter used to cap events, math expressions, images, slides, and byte budgets.
#[derive(Debug, Clone, Copy)]
struct PreviewBudget {
    used: usize,
    limit: usize,
}

impl PreviewBudget {
    const fn new(limit: usize) -> Self {
        Self { used: 0, limit }
    }

    fn take(&mut self, amount: usize) -> bool {
        match self.used.checked_add(amount) {
            Some(next) if next <= self.limit => {
                self.used = next;
                true
            }
            _ => false,
        }
    }

    fn try_push(&mut self) -> bool {
        self.take(1)
    }
}

/// Stateless Markdown & reveal.js slides renderer implementing [`WorkerService`].
#[derive(Debug, Default, Clone, Copy)]
pub struct Service;

impl WorkerService for Service {
    fn accepts(&self, method: Method) -> bool {
        method.is_served_by(Worker::Markdown)
    }

    fn handle(&mut self, req: Request) -> Result<Response, String> {
        match req {
            Request::Markdown { source } => render_markdown(&source).map(Response::Markdown),
            Request::Slides { source } => render_slides(&source).map(Response::Slides),
            other => Err(format!("no method {}", other.method().as_str())),
        }
    }
}

/// Render Markdown `source` as sanitized HTML, enforcing [`MARKDOWN_SOURCE_MAX`].
pub fn render_markdown(source: &str) -> Result<String, String> {
    if source.len() > MARKDOWN_SOURCE_MAX {
        return Err("the document is too large".to_string());
    }
    Ok(markdown(source))
}

/// Render reveal.js Markdown `source` as sanitized HTML slides, enforcing [`MARKDOWN_SOURCE_MAX`].
pub fn render_slides(source: &str) -> Result<Vec<Vec<String>>, String> {
    if source.len() > MARKDOWN_SOURCE_MAX {
        return Err("the document is too large".to_string());
    }
    Ok(slides(source))
}

struct BoundedHtmlWriter {
    out: String,
    max: usize,
    truncated: bool,
}

impl BoundedHtmlWriter {
    fn new(max: usize) -> Self {
        Self {
            out: String::new(),
            max,
            truncated: false,
        }
    }
}

impl fmt::Write for BoundedHtmlWriter {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        if self.out.len().saturating_add(s.len()) > self.max {
            self.truncated = true;
            return Err(fmt::Error);
        }
        self.out.push_str(s);
        Ok(())
    }
}

/// Find the byte offset right after the closing delimiter of an HTML5 comment (`<!-->`, `<!--->`,
/// `-->`, or `--!>`), where `after_open` starts immediately after `"<!--"`.
fn find_html_comment_end(after_open: &str) -> Option<usize> {
    if after_open.starts_with('>') {
        return Some(1);
    }
    if after_open.starts_with("->") {
        return Some(2);
    }
    find_continued_comment_end(after_open)
}

/// Find the byte offset right after `-->` or `--!>` in an already-open HTML5 comment.
fn find_continued_comment_end(s: &str) -> Option<usize> {
    let bytes = s.as_bytes();
    let mut i = 0;
    while i + 2 < bytes.len() {
        if bytes[i] == b'-' && bytes[i + 1] == b'-' {
            if bytes[i + 2] == b'>' {
                return Some(i + 3);
            }
            if bytes[i + 2] == b'!' && bytes.get(i + 3) == Some(&b'>') {
                return Some(i + 4);
            }
        }
        i += 1;
    }
    None
}

/// Strip HTML5 comments from `html` while tracking multi-line `in_comment` state across lines of
/// a single HTML block, preserving any non-comment text before or after `-->` / `--!>`.
///
/// When `allow_unclosed` is `false` (for `Event::InlineHtml`), an unclosed `<!--` without a
/// matching closer in `html` is kept as literal text rather than swallowing subsequent content.
fn strip_html_comments(html: &str, in_comment: &mut bool, allow_unclosed: bool) -> (String, bool) {
    let mut out = String::with_capacity(html.len());
    let mut rest = html;
    let mut stripped_any = false;

    while !rest.is_empty() {
        if *in_comment {
            stripped_any = true;
            if let Some(end) = find_continued_comment_end(rest) {
                *in_comment = false;
                rest = &rest[end..];
            } else {
                rest = "";
            }
            continue;
        }
        let Some(open) = rest.find("<!--") else {
            out.push_str(rest);
            break;
        };
        let after = &rest[open + 4..];
        if let Some(end) = find_html_comment_end(after) {
            out.push_str(&rest[..open]);
            stripped_any = true;
            rest = &after[end..];
        } else if allow_unclosed {
            out.push_str(&rest[..open]);
            stripped_any = true;
            *in_comment = true;
            rest = "";
        } else {
            // Unclosed `<!--` in inline HTML: keep verbatim so it renders as escaped text.
            out.push_str(rest);
            break;
        }
    }

    (out, stripped_any)
}

/// Split `text` into valid UTF-8 chunks of at most [`TEXT_CHUNK_MAX`] bytes.
fn push_chunked_text<'a>(pending: &mut VecDeque<Event<'a>>, text: CowStr<'a>) {
    if text.len() <= TEXT_CHUNK_MAX {
        pending.push_back(Event::Text(text));
        return;
    }
    let mut start = 0;
    let s = text.as_ref();
    while start < s.len() {
        let end = s.floor_char_boundary((start + TEXT_CHUNK_MAX).min(s.len()));
        pending.push_back(Event::Text(s[start..end].to_string().into()));
        start = end;
    }
}

/// Bound pathological Markdown sources (e.g. millions of tiny list items or bracket runs) BEFORE
/// `pulldown_cmark::Parser::new_ext` allocates its eager first-pass syntax tree.
fn preflight_markdown_source(source: &str) -> (&str, bool) {
    let bytes = source.as_bytes();
    let mut lines = 0usize;
    let mut brackets = 0usize;
    let mut last_line_end = 0usize;
    for (i, &b) in bytes.iter().enumerate() {
        let is_line_end = b == b'\n' || (b == b'\r' && bytes.get(i + 1) != Some(&b'\n'));
        if is_line_end {
            lines += 1;
            last_line_end = i + 1;
            if lines >= MARKDOWN_PREFLIGHT_LINES_MAX {
                if last_line_end < source.len() {
                    return (&source[..last_line_end], true);
                }
                return (source, false);
            }
        } else if b == b'[' || b == b']' {
            brackets += 1;
            if brackets > MARKDOWN_PREFLIGHT_BRACKETS_MAX {
                let cut = if last_line_end > 0 {
                    last_line_end
                } else {
                    source.floor_char_boundary(i)
                };
                return (&source[..cut], true);
            }
        }
    }
    (source, false)
}

fn markdown_options() -> Options {
    Options::ENABLE_TABLES
        | Options::ENABLE_FOOTNOTES
        | Options::ENABLE_STRIKETHROUGH
        | Options::ENABLE_TASKLISTS
        | Options::ENABLE_MATH
        | Options::ENABLE_GFM
}

/// Normalize a heading title into a lowercase GitHub-style slug matching common Markdown TOC links.
fn heading_slug(text: &str) -> String {
    let mut slug = String::new();
    let mut chars = 0usize;
    let mut prev_dash = false;
    for ch in text.chars() {
        if ch.is_alphanumeric() {
            for lower in ch.to_lowercase() {
                slug.push(lower);
                chars += 1;
            }
            prev_dash = false;
        } else if ch == '_' {
            slug.push('_');
            chars += 1;
            prev_dash = false;
        } else if (ch == '-' || ch.is_whitespace()) && !slug.is_empty() && !prev_dash {
            slug.push('-');
            chars += 1;
            prev_dash = true;
        }
        if chars >= 60 {
            break;
        }
    }
    while slug.ends_with('-') {
        slug.pop();
    }
    slug
}

fn heading_tag_name(level: HeadingLevel) -> &'static str {
    match level {
        HeadingLevel::H1 => "h1",
        HeadingLevel::H2 => "h2",
        HeadingLevel::H3 => "h3",
        HeadingLevel::H4 => "h4",
        HeadingLevel::H5 => "h5",
        HeadingLevel::H6 => "h6",
    }
}

fn table_align_class(alignment: Alignment) -> Option<&'static str> {
    match alignment {
        Alignment::None => None,
        Alignment::Left => Some("align-left"),
        Alignment::Center => Some("align-center"),
        Alignment::Right => Some("align-right"),
    }
}

/// Allocate a globally unique slug so headings like `Foo`, `Foo`, `Foo-1` yield distinct IDs
/// (`foo`, `foo-1`, `foo-1-1`) with zero collisions.
fn allocate_heading_slug(allocated: &mut HashSet<String>, base: &str) -> String {
    if allocated.insert(base.to_string()) {
        return base.to_string();
    }
    let mut suffix = 1usize;
    loop {
        let candidate = format!("{base}-{suffix}");
        if allocated.insert(candidate.clone()) {
            return candidate;
        }
        suffix += 1;
    }
}

/// Percent-decode a URL fragment (`%XX` UTF-8 escapes) when valid UTF-8, else return `raw`.
fn percent_decode_fragment(raw: &str) -> String {
    if !raw.contains('%') {
        return raw.to_string();
    }
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let (Some(hi), Some(lo)) = (hex_nibble(bytes[i + 1]), hex_nibble(bytes[i + 2]))
        {
            out.push((hi << 4) | lo);
            i += 3;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8(out).unwrap_or_else(|_| raw.to_string())
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Collect internal `#fragment` targets that actually match a heading slug in `source`, so
/// heading IDs are emitted only when referenced and non-heading fragments (such as manual footnote
/// references) are never rewritten to nonexistent `#hd-...` anchors.
fn referenced_heading_targets(source: &str) -> HashSet<String> {
    if !source.contains('#') {
        return HashSet::new();
    }
    let mut heading_slugs = HashSet::new();
    let mut fragment_links = HashSet::new();
    let mut in_heading = false;
    let mut heading_text = String::new();

    for (seen, event) in Parser::new_ext(source, markdown_options()).enumerate() {
        if seen >= MARKDOWN_EVENTS_MAX {
            break;
        }
        match event {
            Event::Start(Tag::Heading { .. }) => {
                in_heading = true;
                heading_text.clear();
            }
            Event::End(TagEnd::Heading(_)) if in_heading => {
                in_heading = false;
                let base = heading_slug(&heading_text);
                if !base.is_empty() && is_safe_footnote_id(&base) {
                    allocate_heading_slug(&mut heading_slugs, &base);
                }
            }
            Event::Start(Tag::Link { dest_url, .. }) => {
                if let Some(frag) = dest_url.strip_prefix('#')
                    && !frag.is_empty()
                    && !frag.starts_with("fn-")
                    && !frag.starts_with("hd-")
                {
                    let lower = percent_decode_fragment(frag).to_lowercase();
                    if is_safe_footnote_id(&lower) {
                        fragment_links.insert(lower);
                    }
                }
            }
            Event::Text(t) | Event::Code(t) | Event::InlineMath(t) | Event::DisplayMath(t)
                if in_heading && heading_text.len() < 256 =>
            {
                heading_text.push_str(&t);
            }
            Event::SoftBreak | Event::HardBreak if in_heading && heading_text.len() < 256 => {
                heading_text.push(' ');
            }
            _ => {}
        }
    }

    heading_slugs
        .intersection(&fragment_links)
        .cloned()
        .collect()
}

enum QueuedEvent<'a> {
    /// Raw parser event buffered ahead (e.g. heading child) that must pass through normal
    /// `MarkdownEvents` sanitization and transformation.
    Raw(Event<'a>),
    /// Already-transformed event ready to yield verbatim.
    Ready(Event<'a>),
}

struct MarkdownEvents<'a, 'b> {
    inner: Parser<'a>,
    ready: VecDeque<Event<'a>>,
    lookahead: VecDeque<QueuedEvent<'a>>,
    in_block_comment: bool,
    in_image_depth: usize,
    table_alignments: Vec<Alignment>,
    in_table_head: bool,
    table_col: usize,
    active_cell_tag: Option<&'static str>,
    referenced_headings: HashSet<String>,
    allocated_heading_slugs: HashSet<String>,
    events_budget: PreviewBudget,
    math_count: PreviewBudget,
    math_bytes: PreviewBudget,
    image_count: PreviewBudget,
    image_bytes: PreviewBudget,
    truncated: &'b mut bool,
}

impl<'a, 'b> MarkdownEvents<'a, 'b> {
    fn new(
        inner: Parser<'a>,
        referenced_headings: HashSet<String>,
        truncated: &'b mut bool,
    ) -> Self {
        Self {
            inner,
            ready: VecDeque::new(),
            lookahead: VecDeque::new(),
            in_block_comment: false,
            in_image_depth: 0,
            table_alignments: Vec::new(),
            in_table_head: false,
            table_col: 0,
            active_cell_tag: None,
            referenced_headings,
            allocated_heading_slugs: HashSet::new(),
            events_budget: PreviewBudget::new(MARKDOWN_EVENTS_MAX),
            math_count: PreviewBudget::new(MARKDOWN_MATH_MAX),
            math_bytes: PreviewBudget::new(MARKDOWN_MATH_BYTES_MAX),
            image_count: PreviewBudget::new(MARKDOWN_IMAGES_MAX),
            image_bytes: PreviewBudget::new(MARKDOWN_IMAGE_BYTES_MAX),
            truncated,
        }
    }

    fn pull_raw(&mut self) -> Option<Event<'a>> {
        let event = self.inner.next()?;
        if !self.events_budget.try_push() {
            *self.truncated = true;
            return None;
        }
        Some(event)
    }

    /// Buffer a heading's inline events when the document contains `#fragment` links targeting
    /// headings, derive a globally unique `id="hd-<slug>"`, and enqueue all children as
    /// `QueuedEvent::Raw` so they still pass through the full inline sanitization pipeline.
    fn buffer_heading(&mut self, level: HeadingLevel) -> Event<'a> {
        let mut buffered: Vec<Event<'a>> = Vec::new();
        let mut plain_text = String::new();
        while let Some(next) = self.pull_raw() {
            match &next {
                Event::Text(t) | Event::Code(t) | Event::InlineMath(t) | Event::DisplayMath(t) => {
                    if plain_text.len() < 256 {
                        plain_text.push_str(t);
                    }
                }
                Event::SoftBreak | Event::HardBreak => {
                    if plain_text.len() < 256 {
                        plain_text.push(' ');
                    }
                }
                Event::End(TagEnd::Heading(_)) => {
                    let tag = heading_tag_name(level);
                    let base = heading_slug(&plain_text);
                    let id_attr = if !base.is_empty() && is_safe_footnote_id(&base) {
                        let unique =
                            allocate_heading_slug(&mut self.allocated_heading_slugs, &base);
                        self.referenced_headings
                            .contains(&unique)
                            .then(|| format!(" id=\"hd-{unique}\""))
                    } else {
                        None
                    };
                    for ev in buffered {
                        self.lookahead.push_back(QueuedEvent::Raw(ev));
                    }
                    self.lookahead.push_back(QueuedEvent::Ready(Event::Html(
                        format!("</{tag}>\n").into(),
                    )));
                    return match id_attr {
                        Some(attr) => Event::Html(format!("<{tag}{attr}>").into()),
                        None => Event::Html(format!("<{tag}>").into()),
                    };
                }
                _ => {}
            }
            buffered.push(next);
        }
        // Truncated before heading end: emit un-ID'd heading and flush buffered events through
        // the normal raw-event pipeline.
        let tag = heading_tag_name(level);
        for ev in buffered {
            self.lookahead.push_back(QueuedEvent::Raw(ev));
        }
        Event::Html(format!("<{tag}>").into())
    }

    fn buffer_code_block(&mut self, kind: CodeBlockKind<'a>) -> Event<'a> {
        let lang = match &kind {
            CodeBlockKind::Fenced(info) => info.split_whitespace().next().unwrap_or(""),
            CodeBlockKind::Indented => "",
        };
        if lang.is_empty() {
            return Event::Html("<pre><code>".into());
        }
        let max_bytes = if lang.eq_ignore_ascii_case("mermaid") {
            DIAGRAM_SOURCE_MAX
        } else {
            HIGHLIGHT_MAX
        };
        let mut buffered: Vec<Event<'a>> = Vec::new();
        let mut total_bytes = 0usize;
        let mut oversized = false;
        while let Some(next) = self.pull_raw() {
            match next {
                Event::Text(text) => {
                    total_bytes = total_bytes.saturating_add(text.len());
                    buffered.push(Event::Text(text));
                    if total_bytes > max_bytes {
                        oversized = true;
                        break;
                    }
                }
                Event::End(TagEnd::CodeBlock) => {
                    buffered.push(Event::Html("</code></pre>\n".into()));
                    break;
                }
                other => {
                    buffered.push(other);
                }
            }
        }
        for ev in buffered {
            if let Event::Text(text) = ev {
                push_chunked_text(&mut self.ready, text);
            } else {
                self.ready.push_back(ev);
            }
        }
        if oversized {
            Event::Html("<pre><code>".into())
        } else {
            Event::Html(format!("<pre><code data-lang=\"{}\">", escape(lang)).into())
        }
    }

    fn render_math(&mut self, tex: &str, mode: DisplayMode) -> String {
        if !self.math_count.try_push() {
            return escape(tex);
        }
        let rendered = mathml(tex, mode);
        if !self.math_bytes.take(rendered.len()) {
            return escape(tex);
        }
        rendered
    }

    fn safe_image_url(&mut self, url: CowStr<'_>) -> CowStr<'a> {
        let trimmed = url.trim_matches(|c: char| c.is_ascii_whitespace());
        if !is_safe_image_src(trimmed) {
            return "".into();
        }
        if !self.image_count.try_push() || !self.image_bytes.take(trimmed.len()) {
            return "".into();
        }
        trimmed.to_string().into()
    }
}

impl<'a> Iterator for MarkdownEvents<'a, '_> {
    type Item = Event<'a>;

    fn next(&mut self) -> Option<Self::Item> {
        loop {
            if let Some(ev) = self.ready.pop_front() {
                return Some(ev);
            }
            let event = match self.lookahead.pop_front() {
                Some(QueuedEvent::Ready(ev)) => return Some(ev),
                Some(QueuedEvent::Raw(ev)) => ev,
                None => self.pull_raw()?,
            };
            match event {
                Event::Start(Tag::HtmlBlock) => {
                    self.in_block_comment = false;
                    return Some(Event::Start(Tag::HtmlBlock));
                }
                Event::End(TagEnd::HtmlBlock) => {
                    self.in_block_comment = false;
                    return Some(Event::End(TagEnd::HtmlBlock));
                }
                Event::Html(html) => {
                    let (kept, stripped) =
                        strip_html_comments(&html, &mut self.in_block_comment, true);
                    if stripped && kept.trim().is_empty() {
                        continue;
                    }
                    push_chunked_text(&mut self.ready, kept.into());
                }
                Event::InlineHtml(html) => {
                    let mut local_comment = false;
                    let (kept, stripped) = strip_html_comments(&html, &mut local_comment, false);
                    if stripped && kept.is_empty() {
                        continue;
                    }
                    push_chunked_text(&mut self.ready, kept.into());
                }
                Event::Start(Tag::Heading { level, .. })
                    if !self.referenced_headings.is_empty() =>
                {
                    return Some(self.buffer_heading(level));
                }
                Event::Start(Tag::FootnoteDefinition(label)) => {
                    // Always prepend `fn-` unconditionally so `[^a]` (`fn-a`) and `[^fn-a]`
                    // (`fn-fn-a`) stay distinct while preserving DOM-clobbering isolation.
                    return Some(Event::Start(Tag::FootnoteDefinition(
                        format!("fn-{label}").into(),
                    )));
                }
                Event::FootnoteReference(label) => {
                    return Some(Event::FootnoteReference(format!("fn-{label}").into()));
                }
                Event::Start(Tag::Table(alignments)) => {
                    let count = alignments.len();
                    self.table_alignments = alignments;
                    self.in_table_head = false;
                    self.table_col = 0;
                    // Pass `Alignment::None` to `pulldown-cmark` so no inline `style="..."`
                    // attributes are emitted; alignment travels via allowlisted CSS classes below.
                    return Some(Event::Start(Tag::Table(vec![Alignment::None; count])));
                }
                Event::End(TagEnd::Table) => {
                    self.table_alignments.clear();
                    self.in_table_head = false;
                    self.table_col = 0;
                    return Some(Event::End(TagEnd::Table));
                }
                Event::Start(Tag::TableHead) => {
                    self.in_table_head = true;
                    self.table_col = 0;
                    return Some(Event::Start(Tag::TableHead));
                }
                Event::End(TagEnd::TableHead) => {
                    self.in_table_head = false;
                    return Some(Event::End(TagEnd::TableHead));
                }
                Event::Start(Tag::TableRow) => {
                    self.table_col = 0;
                    return Some(Event::Start(Tag::TableRow));
                }
                Event::Start(Tag::TableCell) => {
                    let align = self
                        .table_alignments
                        .get(self.table_col)
                        .copied()
                        .unwrap_or(Alignment::None);
                    self.table_col += 1;
                    if let Some(class) = table_align_class(align) {
                        let tag = if self.in_table_head { "th" } else { "td" };
                        self.active_cell_tag = Some(tag);
                        return Some(Event::Html(format!("<{tag} class=\"{class}\">").into()));
                    }
                    self.active_cell_tag = None;
                    return Some(Event::Start(Tag::TableCell));
                }
                Event::End(TagEnd::TableCell) => {
                    if let Some(tag) = self.active_cell_tag.take() {
                        return Some(Event::Html(format!("</{tag}>").into()));
                    }
                    return Some(Event::End(TagEnd::TableCell));
                }
                Event::Start(Tag::Link {
                    link_type,
                    dest_url,
                    title,
                    id,
                }) => {
                    let (link_type, dest_url) =
                        safe_link(link_type, dest_url, &self.referenced_headings);
                    let title = clamp_title(title);
                    return Some(Event::Start(Tag::Link {
                        link_type,
                        dest_url,
                        title,
                        id,
                    }));
                }
                Event::Start(Tag::Image {
                    link_type,
                    dest_url,
                    title,
                    id,
                }) => {
                    self.in_image_depth += 1;
                    let dest_url = self.safe_image_url(dest_url);
                    let title = clamp_title(title);
                    return Some(Event::Start(Tag::Image {
                        link_type,
                        dest_url,
                        title,
                        id,
                    }));
                }
                Event::End(TagEnd::Image) => {
                    self.in_image_depth = self.in_image_depth.saturating_sub(1);
                    return Some(Event::End(TagEnd::Image));
                }
                Event::Start(Tag::CodeBlock(kind)) => {
                    return Some(self.buffer_code_block(kind));
                }
                Event::End(TagEnd::CodeBlock) => {
                    return Some(Event::Html("</code></pre>\n".into()));
                }
                Event::InlineMath(tex) => {
                    if self.in_image_depth > 0 {
                        return Some(Event::Text(tex));
                    }
                    let rendered = self.render_math(&tex, DisplayMode::Inline);
                    return Some(Event::InlineHtml(rendered.into()));
                }
                Event::DisplayMath(tex) => {
                    if self.in_image_depth > 0 {
                        return Some(Event::Text(tex));
                    }
                    let rendered = self.render_math(&tex, DisplayMode::Block);
                    return Some(Event::Html(rendered.into()));
                }
                Event::Text(text) if text.len() > TEXT_CHUNK_MAX => {
                    push_chunked_text(&mut self.ready, text);
                }
                other => return Some(other),
            }
        }
    }
}

fn clamp_title(title: CowStr<'_>) -> CowStr<'_> {
    if title.len() <= LINK_TITLE_MAX {
        return title;
    }
    let end = title.floor_char_boundary(LINK_TITLE_MAX);
    title[..end].to_string().into()
}

/// Markdown `source` as HTML: GitHub's flavour, with maths, as MathML. Raw HTML shows as
/// written, and HTML comments not at all, such as reveal.js's slide attributes. Code blocks are
/// `<pre><code data-lang="…">`, for the page to highlight, or to draw if Mermaid, unless too
/// large. Output is strictly bounded to [`MARKDOWN_HTML_MAX`] (including any truncation note)
/// to prevent reference-link/image amplification.
pub fn markdown(source: &str) -> String {
    markdown_with_budget(source, MARKDOWN_HTML_MAX)
}

fn render_raw_markdown(source: &str, max_raw: usize) -> (String, bool) {
    let (bounded_source, preflight_truncated) = preflight_markdown_source(source);
    let referenced_headings = referenced_heading_targets(bounded_source);
    let mut events_truncated = false;
    let mut writer = BoundedHtmlWriter::new(max_raw);
    {
        let events = MarkdownEvents::new(
            Parser::new_ext(bounded_source, markdown_options()),
            referenced_headings,
            &mut events_truncated,
        );
        let _ = pulldown_cmark::html::write_html_fmt(&mut writer, events);
    }
    (
        writer.out,
        preflight_truncated || events_truncated || writer.truncated,
    )
}

fn markdown_with_budget(source: &str, max_html: usize) -> String {
    // Reserve closing-tag headroom so truncated raw HTML closed by `ammonia` fits on the first pass.
    const CLOSE_TAG_HEADROOM: usize = 256;
    let note_len = MARKDOWN_TRUNCATION_NOTE.len();
    let body_limit = max_html.saturating_sub(note_len);
    let mut raw_limit = body_limit.saturating_sub(CLOSE_TAG_HEADROOM);
    let (mut sanitized, mut truncated) = {
        let (raw, raw_trunc) = render_raw_markdown(source, raw_limit);
        (sanitize_html(&raw), raw_trunc)
    };
    // Defense against post-sanitization expansion (e.g. tens of thousands of tiny external links
    // gaining `target="_blank" rel="noopener noreferrer"`): tighten the raw budget so the final
    // sanitized output + truncation note strictly fits inside `max_html`.
    while sanitized.len() > body_limit && raw_limit > 0 {
        truncated = true;
        raw_limit /= 3;
        let (raw, _) = render_raw_markdown(source, raw_limit);
        sanitized = sanitize_html(&raw);
    }
    if sanitized.len() > body_limit {
        truncated = true;
        sanitized.clear();
    }
    if truncated && sanitized.len().saturating_add(note_len) <= max_html {
        sanitized.push_str(MARKDOWN_TRUNCATION_NOTE);
    }
    sanitized
}

/// A link to the web, to mail, or within the document; any other or oversized link goes nowhere.
fn safe_link<'a>(
    link_type: LinkType,
    url: CowStr<'a>,
    referenced_headings: &HashSet<String>,
) -> (LinkType, CowStr<'a>) {
    if url.len() > LINK_URL_MAX {
        return (LinkType::Inline, "#".into());
    }
    if link_type == LinkType::Email {
        if let Some(normalized) = normalize_safe_href(&format!("mailto:{url}"))
            && normalized.len() <= LINK_URL_MAX
            && let Some(address) = normalized.strip_prefix("mailto:")
            && !address.is_empty()
        {
            return (LinkType::Email, address.to_string().into());
        }
        return (LinkType::Inline, "#".into());
    }
    if let Some(frag) = url.strip_prefix('#')
        && !frag.is_empty()
        && !frag.starts_with("fn-")
        && !frag.starts_with("hd-")
    {
        let lower = percent_decode_fragment(frag).to_lowercase();
        if referenced_headings.contains(&lower) {
            return (link_type, format!("#hd-{lower}").into());
        }
    }
    (
        link_type,
        normalize_safe_href(&url)
            .filter(|normalized| normalized.len() <= LINK_URL_MAX)
            .map(CowStr::from)
            .unwrap_or_else(|| "#".into()),
    )
}

/// Collect byte ranges of all CommonMark code blocks (fenced, list/blockquote-nested fenced, and
/// 4-space indented) via `pulldown-cmark`, together with the exact covered prefix byte length and
/// whether scanning truncated early. Callers must not split slides or notes past `covered_end`, so
/// a fenced block beyond the preflight or event budget can never be misread as a slide separator.
fn code_block_ranges(source: &str) -> (Vec<Range<usize>>, usize, bool) {
    let (bounded, mut truncated) = preflight_markdown_source(source);
    let mut ranges = Vec::new();
    let mut last_covered_end = 0usize;
    let mut hit_event_cap = false;
    for (seen, (event, range)) in Parser::new_ext(bounded, markdown_options())
        .into_offset_iter()
        .enumerate()
    {
        if seen >= MARKDOWN_EVENTS_MAX {
            truncated = true;
            hit_event_cap = true;
            break;
        }
        last_covered_end = last_covered_end.max(range.end);
        if matches!(event, Event::Start(Tag::CodeBlock(_))) {
            ranges.push(range);
        }
    }
    let covered_end = if hit_event_cap {
        let clamped = bounded.floor_char_boundary(last_covered_end.min(bounded.len()));
        bounded[..clamped]
            .rfind(['\n', '\r'])
            .map_or(clamped, |pos| pos + 1)
    } else {
        bounded.len()
    };
    (ranges, covered_end, truncated)
}

fn is_inside_code_block(ranges: &[Range<usize>], offset: usize) -> bool {
    let idx = ranges.partition_point(|r| r.end <= offset);
    ranges
        .get(idx)
        .is_some_and(|r| r.start <= offset && offset < r.end)
}

/// The slides of the reveal.js Markdown `source`, as HTML, in columns: a `---` line starts the
/// next column, and a `--` line the next slide in it. Separators and `Note:`/`Notes:` speaker
/// notes inside any CommonMark code block (including list-nested and indented blocks) are
/// preserved verbatim. Bounded to at most [`SLIDES_MAX`] slides and [`SLIDES_HTML_MAX`]
/// cumulative HTML bytes.
pub fn slides(source: &str) -> Vec<Vec<String>> {
    let mut columns: Vec<Vec<String>> = vec![Vec::new()];
    let mut current = String::new();
    let (code_ranges, covered_end, scan_truncated) = code_block_ranges(source);
    let covered = &source[..covered_end];
    let mut slide_budget = PreviewBudget::new(SLIDES_MAX);
    let _ = slide_budget.try_push(); // Count the first slide.
    let single_slide_max = MARKDOWN_HTML_MAX.saturating_sub(SLIDES_COUNT_NOTE_BUDGET);
    let mut html_remaining = SLIDES_HTML_MAX.saturating_sub(SLIDES_COUNT_NOTE_BUDGET);
    let mut slide_count_truncated = false;

    let render_slide = |raw: &str, remaining: &mut usize| -> String {
        let cap = (*remaining).min(single_slide_max);
        let html = if cap >= MARKDOWN_TRUNCATION_NOTE.len() {
            markdown_with_budget(without_notes(raw), cap)
        } else {
            String::new()
        };
        *remaining = remaining.saturating_sub(html.len());
        html
    };

    let mut line_start = 0usize;
    for line_with_ending in covered.split_inclusive('\n') {
        let line = line_with_ending.trim_end_matches(['\r', '\n']);
        let trimmed_end = line.trim_end();
        if !is_inside_code_block(&code_ranges, line_start)
            && (trimmed_end == "---" || trimmed_end == "--")
        {
            let rendered = render_slide(&current, &mut html_remaining);
            columns.last_mut().expect("never empty").push(rendered);
            current.clear();

            if !slide_budget.try_push() {
                slide_count_truncated = true;
                break;
            }
            if trimmed_end == "---" {
                columns.push(Vec::new());
            }
            line_start += line_with_ending.len();
            continue;
        }
        current.push_str(line);
        current.push('\n');
        line_start += line_with_ending.len();
    }

    if !slide_count_truncated {
        let rendered = render_slide(&current, &mut html_remaining);
        columns.last_mut().expect("never empty").push(rendered);
        if scan_truncated
            && let Some(last_slide) = columns.last_mut().and_then(|col| col.last_mut())
            && !last_slide.ends_with(MARKDOWN_TRUNCATION_NOTE)
        {
            last_slide.push_str(MARKDOWN_TRUNCATION_NOTE);
        }
    } else if let Some(last_slide) = columns.last_mut().and_then(|col| col.last_mut()) {
        last_slide.push_str(&format!(
            "<p class=\"preview-note\">Only the first {SLIDES_MAX} slides show.</p>"
        ));
    }

    columns
}

/// `slide` without its speaker notes (ignoring `Note:`/`Notes:` lines inside any CommonMark code
/// block, including list-nested fenced blocks and 4-space indented code blocks).
fn without_notes(slide: &str) -> &str {
    let (code_ranges, covered_end, _) = code_block_ranges(slide);
    let covered = &slide[..covered_end];
    let mut start = 0usize;
    for line in covered.split_inclusive('\n') {
        let trimmed = line.trim_start();
        let content_start = start + (line.len() - trimmed.len());
        if !is_inside_code_block(&code_ranges, content_start) {
            let trimmed = trimmed.as_bytes();
            if trimmed
                .get(..5)
                .is_some_and(|prefix| prefix.eq_ignore_ascii_case(b"note:"))
                || trimmed
                    .get(..6)
                    .is_some_and(|prefix| prefix.eq_ignore_ascii_case(b"notes:"))
            {
                return &covered[..start];
            }
        }
        start += line.len();
    }
    covered
}
