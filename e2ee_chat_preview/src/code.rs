//! Code highlighted by tree-sitter, with arborium's grammars and highlight queries, as HTML:
//! escaped text in spans whose classes name what it is, e.g. `hl-keyword` or `hl-string`.
//!
//! `web`, `systems`, `apps` and `scripts` each highlight a [`Group`] of languages, and
//! link only their grammars, so that each worker takes only its own.

use std::sync::Arc;

use arborium::advanced::{
    CompiledGrammar, GrammarConfig, Injection, ParseContext, Span, spans_to_html,
};
use arborium::{GrammarStore, HtmlFormat};

use crate::Worker;
use crate::rpc::{Method, Request, Response, WorkerService};
pub use crate::validate_highlight_html;

#[cfg(doc)]
use crate::language::Group;

/// Maximum rendered highlighted HTML bytes returned by [`Code::highlight`] (4 MiB).
pub use crate::rpc::HIGHLIGHT_HTML_MAX;
/// Maximum input byte length highlighted by [`Code::highlight`] (1,000,000 bytes).
pub use crate::rpc::HIGHLIGHT_MAX;

/// Maximum estimated lexical tokens admitted before tree-sitter parsing, preventing dense minified
/// inputs (such as a 1 MB JSON array of digits) from allocating hundreds of MiB in WASM.
const HIGHLIGHT_TOKENS_PREFLIGHT_MAX: usize = 150_000;
/// Maximum tree-sitter highlight spans emitted for a single file.
const HIGHLIGHT_SPANS_MAX: usize = 80_000;
/// Maximum nested injection depth (matches arborium's default).
const MAX_INJECTION_DEPTH: u32 = 3;

/// The grammar of a language, by its name, if one of a group's.
type Grammars = fn(&str) -> Option<GrammarConfig<'static>>;
/// Embedded languages within the same group that `name` may inject during highlighting.
type Embeds = fn(&str) -> &'static [&'static str];

/// A highlighter of a group of languages whose grammars are compiled lazily on demand.
pub struct Code {
    names: &'static [&'static str],
    grammars: Grammars,
    embeds: Embeds,
    store: Arc<GrammarStore>,
    ctx: Option<ParseContext>,
    html_format: HtmlFormat,
}

impl Code {
    fn new(names: &'static [&'static str], grammars: Grammars, embeds: Embeds) -> Self {
        Self {
            names,
            grammars,
            embeds,
            store: Arc::new(GrammarStore::new()),
            ctx: None,
            html_format: HtmlFormat::ClassNamesWithPrefix("hl".to_string()),
        }
    }

    /// Resolve a primary or dynamically injected language tag to a canonical name in this group.
    fn resolve_group_language(&self, raw: &str) -> Option<&'static str> {
        let trimmed = raw.trim();
        if let Some(&exact) = self
            .names
            .iter()
            .find(|&&n| n == trimmed || n.eq_ignore_ascii_case(trimmed))
        {
            return Some(exact);
        }
        if let Some(lang) = crate::language::of_block(trimmed)
            && let Some(&matched) = self.names.iter().find(|&&n| n == lang.name)
        {
            return Some(matched);
        }
        None
    }

    /// Lazily compile `name` and any static embedded target grammars belonging to this group,
    /// propagating query compilation errors rather than silently ignoring them.
    fn ensure_compiled(&self, name: &str, visiting: &mut Vec<&'static str>) -> Result<(), String> {
        let Some(&canonical) = self.names.iter().find(|&&n| n == name) else {
            return Err(format!("unsupported language: {name}"));
        };
        if visiting.contains(&canonical) {
            return Ok(());
        }
        visiting.push(canonical);
        if self.store.get(canonical).is_none() {
            let config = (self.grammars)(canonical)
                .ok_or_else(|| format!("unsupported language: {canonical}"))?;
            let grammar = CompiledGrammar::new(config)
                .map_err(|e| format!("failed to compile {canonical} grammar: {e}"))?;
            self.store.insert(canonical, Arc::new(grammar));
        }
        for &dep in (self.embeds)(canonical) {
            if self.names.contains(&dep) {
                self.ensure_compiled(dep, visiting)?;
            }
        }
        Ok(())
    }

    fn ensure_context(&mut self, grammar: &CompiledGrammar) -> Result<(), String> {
        if self.ctx.is_none() {
            let ctx = ParseContext::for_grammar(grammar)
                .map_err(|e| format!("failed to initialize parser: {e}"))?;
            self.ctx = Some(ctx);
        }
        Ok(())
    }

    fn collect_injections(
        &mut self,
        source: &str,
        injections: Vec<Injection>,
        base_offset: u32,
        remaining_depth: u32,
        all_spans: &mut Vec<Span>,
    ) -> Result<(), String> {
        if remaining_depth == 0 {
            return Ok(());
        }
        for injection in injections {
            let start = injection.start as usize;
            let end = injection.end as usize;
            if start >= source.len()
                || end > source.len()
                || start >= end
                || !source.is_char_boundary(start)
                || !source.is_char_boundary(end)
            {
                continue;
            }
            let Some(lang) = self.resolve_group_language(&injection.language) else {
                continue;
            };
            // Deterministically compile dynamically injected languages in this group on demand so
            // highlighted output never depends on which files were opened earlier in the worker.
            self.ensure_compiled(lang, &mut Vec::new())?;
            let Some(grammar) = self.store.get(lang) else {
                continue;
            };
            let ctx = self.ctx.as_mut().expect("parser context initialized");
            if ctx.set_language(grammar.language()).is_err() {
                continue;
            }
            let injected_source = &source[start..end];
            if exceeds_token_budget(lang, injected_source, HIGHLIGHT_TOKENS_PREFLIGHT_MAX) {
                return Err("the file has too many syntax tokens to highlight".to_string());
            }
            let result = grammar.parse(ctx, injected_source);
            let new_total = all_spans.len().saturating_add(result.spans.len());
            if new_total > HIGHLIGHT_SPANS_MAX {
                return Err("the file has too many syntax tokens to highlight".to_string());
            }
            let offset = base_offset.saturating_add(injection.start);
            for mut span in result.spans {
                span.start = span.start.saturating_add(offset);
                span.end = span.end.saturating_add(offset);
                all_spans.push(span);
            }
            self.collect_injections(
                injected_source,
                result.injections,
                offset,
                remaining_depth - 1,
                all_spans,
            )?;
        }
        Ok(())
    }

    /// `text`, highlighted as the language `name`, bounded by [`HIGHLIGHT_MAX`], token/span
    /// budgets, and [`HIGHLIGHT_HTML_MAX`], strictly validated to contain only
    /// `<span class="hl-[a-z0-9_-]+">`, `</span>`, and escaped text, while preserving exact
    /// trailing newlines.
    pub fn highlight(&mut self, name: &str, text: &str) -> Result<String, String> {
        if text.len() > HIGHLIGHT_MAX {
            return Err("the file is too large to highlight".to_string());
        }
        if exceeds_token_budget(name, text, HIGHLIGHT_TOKENS_PREFLIGHT_MAX) {
            return Err("the file has too many syntax tokens to highlight".to_string());
        }
        self.ensure_compiled(name, &mut Vec::new())?;
        let grammar = self
            .store
            .get(name)
            .ok_or_else(|| format!("unsupported language: {name}"))?;
        self.ensure_context(&grammar)?;
        let ctx = self.ctx.as_mut().expect("parser context initialized");
        ctx.set_language(grammar.language())
            .map_err(|_| format!("failed to set parser language for {name}"))?;
        let result = grammar.parse(ctx, text);
        if result.spans.len() > HIGHLIGHT_SPANS_MAX {
            return Err("the file has too many syntax tokens to highlight".to_string());
        }
        let mut all_spans = result.spans;
        self.collect_injections(
            text,
            result.injections,
            0,
            MAX_INJECTION_DEPTH,
            &mut all_spans,
        )?;

        let mut html = spans_to_html(text, all_spans, &self.html_format);
        // `arborium_highlight::spans_to_html` trims trailing `\n` bytes from its input; restore
        // the exact omitted suffix so displayed and copied code matches the source verbatim.
        let trailing_lfs = text.len() - text.trim_end_matches('\n').len();
        if trailing_lfs > 0 {
            html.reserve(trailing_lfs);
            for _ in 0..trailing_lfs {
                html.push('\n');
            }
        }
        // Encode carriage returns as numeric character references so HTML5 input-stream
        // preprocessing never converts an isolated `\r` before `</span>\n` into an extra newline.
        if html.contains('\r') {
            html = html.replace('\r', "&#13;");
        }
        if html.len() > HIGHLIGHT_HTML_MAX {
            return Err("the highlighted output is too large".to_string());
        }
        validate_highlight_html(&html)?;
        Ok(html)
    }
}

/// Fast O(N) lexical token estimate rejecting ultra-dense minified/machine-generated files before
/// tree-sitter allocates large syntax trees and span vectors.
fn exceeds_token_budget(language: &str, text: &str, max_tokens: usize) -> bool {
    let split_leading_zeros = language.eq_ignore_ascii_case("json");
    let mut tokens = 0usize;
    let mut in_word = false;
    let mut prev_leading_zero = false;
    for &b in text.as_bytes() {
        if b.is_ascii_whitespace() {
            in_word = false;
            prev_leading_zero = false;
        } else if b.is_ascii_alphanumeric() || b == b'_' || b >= 0x80 {
            if !in_word || (split_leading_zeros && prev_leading_zero && b.is_ascii_digit()) {
                tokens += 1;
                if tokens > max_tokens {
                    return true;
                }
                in_word = true;
                prev_leading_zero = split_leading_zeros && b == b'0';
            } else {
                prev_leading_zero = false;
            }
        } else {
            in_word = false;
            prev_leading_zero = false;
            tokens += 1;
            if tokens > max_tokens {
                return true;
            }
        }
    }
    false
}

impl WorkerService for Code {
    fn accepts(&self, method: Method) -> bool {
        method.is_served_by(Worker::Code(crate::language::Group::Web))
    }

    fn handle(&mut self, req: Request) -> Result<Response, String> {
        match req {
            Request::Highlight { language, text } => {
                self.highlight(&language, &text).map(Response::Highlighted)
            }
            other => Err(format!("no method {}", other.method().as_str())),
        }
    }
}

/// A function returning the [`Code`] of the languages it lists, by name and arborium's crate,
/// which links only their grammars.
macro_rules! group {
    (
        $(#[$meta:meta])*
        $group:ident:
        grammars { $($name:literal => $krate:ident),+ $(,)? }
        embeds { $($emb_from:literal => [$($emb_to:literal),* $(,)?]),* $(,)? }
    ) => {
        $(#[$meta])*
        pub fn $group() -> Code {
            Code::new(
                &[$($name),+],
                |name| match name {
                    $($name => Some(GrammarConfig {
                        language: $krate::language().into(),
                        highlights_query: &$krate::HIGHLIGHTS_QUERY,
                        injections_query: $krate::INJECTIONS_QUERY,
                        locals_query: $krate::LOCALS_QUERY,
                    }),)+
                    _ => None,
                },
                |name| match name {
                    $($emb_from => &[$($emb_to),*],)*
                    _ => &[],
                },
            )
        }
    };
}

group!(
    #[cfg(feature = "code-web")]
    /// [`Group::Web`]'s languages, with JSDoc, which JavaScript's comments embed.
    web:
    grammars {
        "javascript" => arborium_javascript,
        "jsdoc" => arborium_jsdoc,
        "typescript" => arborium_typescript,
        "tsx" => arborium_tsx,
        "json" => arborium_json,
        "html" => arborium_html,
        "css" => arborium_css,
        "scss" => arborium_scss,
        "vue" => arborium_vue,
        "xml" => arborium_xml,
        "markdown" => arborium_markdown,
        "yaml" => arborium_yaml,
        "toml" => arborium_toml,
        "php" => arborium_php,
        "sql" => arborium_sql,
    }
    embeds {
        "html" => ["css", "javascript"],
        "javascript" => ["jsdoc"],
        "typescript" => ["jsdoc"],
        "tsx" => ["jsdoc"],
        "vue" => ["css", "scss", "javascript", "typescript", "tsx"],
        "markdown" => ["yaml", "toml", "html"],
        "php" => ["html"],
    }
);

group!(
    #[cfg(feature = "code-systems")]
    /// [`Group::Systems`]' languages.
    systems:
    grammars {
        "rust" => arborium_rust,
        "c" => arborium_c,
        "cpp" => arborium_cpp,
        "go" => arborium_go,
        "zig" => arborium_zig,
        "bash" => arborium_bash,
        "make" => arborium_make,
        "dockerfile" => arborium_dockerfile,
        "nix" => arborium_nix,
        "diff" => arborium_diff,
        "proto" => arborium_proto,
        "lua" => arborium_lua,
        "ini" => arborium_ini,
    }
    embeds {
        "make" => ["bash"],
        "nix" => ["bash"],
        "lua" => ["c"],
    }
);

group!(
    #[cfg(feature = "code-apps")]
    /// [`Group::Apps`]' languages.
    apps:
    grammars {
        "java" => arborium_java,
        "kotlin" => arborium_kotlin,
        "scala" => arborium_scala,
        "c-sharp" => arborium_c_sharp,
        "swift" => arborium_swift,
        "dart" => arborium_dart,
    }
    embeds {}
);

group!(
    #[cfg(feature = "code-scripts")]
    /// [`Group::Scripts`]' languages.
    scripts:
    grammars {
        "python" => arborium_python,
        "ruby" => arborium_ruby,
        "elixir" => arborium_elixir,
        "haskell" => arborium_haskell,
        "ocaml" => arborium_ocaml,
        "julia" => arborium_julia,
    }
    embeds {
        "elixir" => ["python"],
        "haskell" => ["python"],
    }
);

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(all(
        feature = "code-web",
        feature = "code-systems",
        feature = "code-apps",
        feature = "code-scripts"
    ))]
    #[test]
    fn every_language_highlights_in_its_group() {
        use crate::language::{Group, LANGUAGES};

        fn code(group: Group) -> Code {
            match group {
                Group::Web => web(),
                Group::Systems => systems(),
                Group::Apps => apps(),
                Group::Scripts => scripts(),
            }
        }

        for group in Group::ALL {
            let mut code = code(group);
            for language in LANGUAGES.iter().filter(|l| l.group == group) {
                assert!(
                    code.highlight(language.name, "x").is_ok(),
                    "{} in {group:?}",
                    language.name
                );
            }
            // Every grammar's queries compile when its group's languages are highlighted.
            for name in code.names {
                assert!(code.store.get(name).is_some(), "{name}'s queries");
            }
        }
    }

    #[cfg(feature = "code-systems")]
    #[test]
    fn spans_line_up_after_wide_characters() {
        let html = systems()
            .highlight("rust", "// héllo 世界 😀\nfn main() { let s = \"wörld\"; }")
            .unwrap();
        assert!(
            html.contains(r#"<span class="hl-keyword">fn</span>"#),
            "{html}"
        );
        assert!(
            html.contains(r#"<span class="hl-string">&quot;wörld&quot;</span>"#),
            "{html}"
        );
    }

    #[cfg(feature = "code-web")]
    #[test]
    fn text_is_escaped() {
        let html = web()
            .highlight("html", "<script>alert(1)</script> &amp;")
            .unwrap();
        assert!(!html.contains("<script>"), "{html}");
        assert!(html.contains("&lt;"), "{html}");
    }

    #[cfg(feature = "code-web")]
    #[test]
    fn embedded_languages_highlight() {
        let html = web()
            .highlight("html", "<script>const x = 1;</script>")
            .unwrap();
        assert!(
            html.contains(r#"<span class="hl-keyword">const</span>"#),
            "{html}"
        );
    }

    #[cfg(feature = "code-web")]
    #[test]
    fn lazy_compilation_loads_only_requested_grammar_and_its_embeds() {
        let mut code = web();
        assert!(code.highlight("json", r#"{"a": 1}"#).is_ok());
        assert!(code.store.get("json").is_some());
        assert!(code.store.get("typescript").is_none());
        assert!(code.store.get("html").is_none());
        assert!(code.store.get("vue").is_none());

        assert!(
            code.highlight("html", "<script>const x = 1;</script>")
                .is_ok()
        );
        assert!(code.store.get("html").is_some());
        assert!(code.store.get("css").is_some());
        assert!(code.store.get("javascript").is_some());
        assert!(code.store.get("jsdoc").is_some());
        assert!(code.store.get("vue").is_none());
        assert!(code.store.get("php").is_none());
    }

    #[cfg(feature = "code-apps")]
    #[test]
    fn other_groups_languages_do_not() {
        assert!(apps().highlight("rust", "fn main() {}").is_err());
    }

    #[cfg(feature = "code-systems")]
    #[test]
    fn highlight_enforces_input_size_cap() {
        let huge = "x".repeat(HIGHLIGHT_MAX + 1);
        assert!(systems().highlight("rust", &huge).is_err());
    }

    #[cfg(feature = "code-systems")]
    #[test]
    fn query_compile_errors_are_surfaced() {
        let mut broken = Code::new(
            &["broken"],
            |name| {
                (name == "broken").then(|| GrammarConfig {
                    language: arborium_rust::language().into(),
                    highlights_query: "(not_a_real_node_type_xyz) @keyword",
                    injections_query: "",
                    locals_query: "",
                })
            },
            |_| &[],
        );
        assert!(broken.highlight("broken", "fn main() {}").is_err());
        assert!(broken.store.get("broken").is_none());
    }

    #[cfg(feature = "code-web")]
    #[test]
    fn dynamic_injections_are_deterministic_between_cold_and_warm_stores() {
        let md_with_json = "```json\n{\"key\": 42}\n```\n";
        let cold_md = web().highlight("markdown", md_with_json).unwrap();
        let mut warm = web();
        warm.highlight("json", "{\"a\": 1}").unwrap();
        let warm_md = warm.highlight("markdown", md_with_json).unwrap();
        assert_eq!(cold_md, warm_md);
        assert!(
            cold_md.contains("hl-number") || cold_md.contains("hl-string"),
            "expected highlighted JSON inside cold Markdown: {cold_md}"
        );

        let js_with_html = "const tpl = html`<div class=\"a\">hi</div>`;\n";
        let cold_js = web().highlight("javascript", js_with_html).unwrap();
        let mut warm_js_store = web();
        warm_js_store.highlight("html", "<div></div>").unwrap();
        let warm_js = warm_js_store.highlight("javascript", js_with_html).unwrap();
        assert_eq!(cold_js, warm_js);
        // Markdown fence aliases like `htm` resolve via `language::of_block`.
        let md_with_htm = "```htm\n<div class=\"a\">hi</div>\n```\n";
        let htm_md = web().highlight("markdown", md_with_htm).unwrap();
        assert!(
            htm_md.contains("hl-tag") || htm_md.contains("hl-attribute"),
            "expected `htm` alias to highlight HTML inside Markdown: {htm_md}"
        );
    }

    #[cfg(feature = "code-web")]
    #[test]
    fn dense_minified_json_is_rejected_by_token_budget() {
        let mut dense = String::with_capacity(400_005);
        dense.push('[');
        for i in 0..200_000 {
            if i > 0 {
                dense.push(',');
            }
            dense.push('1');
        }
        dense.push(']');
        assert!(dense.len() < HIGHLIGHT_MAX);
        assert!(web().highlight("json", &dense).is_err());

        // Repeated leading zeros tokenize individually in JSON and must be caught before parsing.
        let zeros = "0".repeat(200_000);
        assert!(web().highlight("json", &zeros).is_err());
        let md_zeros = format!("```json\n{zeros}\n```\n");
        assert!(web().highlight("markdown", &md_zeros).is_err());
    }

    #[cfg(feature = "code-systems")]
    #[test]
    fn highlight_preserves_exact_text_including_trailing_newlines_and_crlf() {
        fn decode_highlight_text(html: &str) -> String {
            assert!(
                !html.contains('\r'),
                "raw CR in highlighted HTML would be normalized to LF by HTML5 parsers: {html:?}"
            );
            let mut out = String::new();
            let bytes = html.as_bytes();
            let mut i = 0;
            while i < bytes.len() {
                if bytes[i] == b'<' {
                    i += html[i..].find('>').unwrap() + 1;
                } else if bytes[i] == b'&' {
                    let semi = html[i..].find(';').unwrap();
                    match &html[i + 1..i + semi] {
                        "amp" => out.push('&'),
                        "lt" => out.push('<'),
                        "gt" => out.push('>'),
                        "quot" => out.push('"'),
                        "apos" | "#39" | "#x27" => out.push('\''),
                        "#13" => out.push('\r'),
                        other => panic!("unexpected entity: &{other};"),
                    }
                    i += semi + 1;
                } else {
                    let ch = html[i..].chars().next().unwrap();
                    out.push(ch);
                    i += ch.len_utf8();
                }
            }
            out
        }

        let mut code = systems();
        for sample in [
            "fn main() {}\n",
            "fn main() {}\n\n\n",
            "fn main() {}\r\n",
            "// comment with crlf\r\nlet x = 1;\r\n",
            "// café 世界 😀\nlet x = \"a < b & c\";\n",
            "",
        ] {
            let html = code.highlight("rust", sample).unwrap();
            assert_eq!(
                decode_highlight_text(&html),
                sample,
                "for sample {sample:?}"
            );
        }
    }

    #[cfg(feature = "code-systems")]
    #[test]
    fn code_worker_service_dispatches_and_rejects_other_methods() {
        let mut code = systems();
        assert!(code.accepts(Method::Highlight));
        assert!(!code.accepts(Method::Svg));
        let Response::Highlighted(html) = code
            .handle(Request::Highlight {
                language: "rust".into(),
                text: "let x = 1;".into(),
            })
            .unwrap()
        else {
            panic!("expected Highlighted");
        };
        assert!(html.contains(r#"<span class="hl-keyword">let</span>"#));
        assert!(code.handle(Request::Close { doc_id: 1 }).is_err());
    }

    #[cfg(feature = "code-scripts")]
    #[test]
    fn scripts_group_highlights_python_and_rejects_other_groups() {
        let mut code = scripts();
        let html = code
            .highlight("python", "def greet():\n    return 1\n")
            .unwrap();
        assert!(
            html.contains(r#"<span class="hl-keyword">def</span>"#),
            "{html}"
        );
        assert!(crate::validate_highlight_html(&html).is_ok());
        assert!(code.highlight("rust", "fn main() {}").is_err());
    }
}
