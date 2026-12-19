//! Searching text with finite-automaton regular expressions under match and time budgets so no
//! search keeps a page waiting: the matches, as offsets in UTF-16 code units, as a page counts
//! the text of its nodes.
//!
//! Individual `regex` matches run in linear time, while `find_iter` can repeatedly scan ahead on
//! alternation patterns like `.*[^A-Z]|[A-Z]`; both [`MATCHES_MAX`] and an elapsed-time budget
//! cap total worker latency and report incomplete scans via [`Found::more`].

use std::borrow::Cow;

use regex::RegexBuilder;

use crate::Worker;
use crate::rpc::{Method, Request, Response, WorkerService};

/// The most matches examined and returned: the first are the ones to go through.
pub use crate::rpc::{MATCHES_MAX, PATTERN_MAX_BYTES, SEARCH_TEXT_MAX_BYTES};
/// The most memory a pattern's compiled form may take, in bytes (1 MiB).
const PATTERN_SIZE_MAX: usize = 1 << 20;
/// Maximum memory used by the lazy DFA cache (2 MiB).
const DFA_SIZE_MAX: usize = 2 << 20;
/// Maximum regex AST nesting depth.
const NEST_LIMIT: u32 = 128;
/// Maximum wall-clock budget for a single search scan before stopping with `more = true`.
#[cfg(any(not(target_arch = "wasm32"), feature = "rpc"))]
const SEARCH_TIME_BUDGET_MS: u64 = 250;

pub use crate::rpc::SearchFound as Found;

struct SearchDeadline {
    #[cfg(not(target_arch = "wasm32"))]
    started: std::time::Instant,
    #[cfg(all(target_arch = "wasm32", feature = "rpc"))]
    started_ms: f64,
    #[cfg(all(target_arch = "wasm32", feature = "rpc"))]
    perf: Option<(wasm_bindgen::JsValue, js_sys::Function)>,
}

impl SearchDeadline {
    fn start() -> Self {
        #[cfg(not(target_arch = "wasm32"))]
        {
            Self {
                started: std::time::Instant::now(),
            }
        }
        #[cfg(all(target_arch = "wasm32", feature = "rpc"))]
        {
            use wasm_bindgen::{JsCast, JsValue};
            let perf = js_sys::Reflect::get(&js_sys::global(), &JsValue::from_str("performance"))
                .ok()
                .filter(|v| !v.is_undefined() && !v.is_null())
                .and_then(|perf_obj| {
                    let now_fn = js_sys::Reflect::get(&perf_obj, &JsValue::from_str("now")).ok()?;
                    let func = now_fn.dyn_into::<js_sys::Function>().ok()?;
                    Some((perf_obj, func))
                });
            let started_ms = Self::now_ms(&perf);
            Self { started_ms, perf }
        }
        #[cfg(all(target_arch = "wasm32", not(feature = "rpc")))]
        {
            Self {}
        }
    }

    #[cfg(all(target_arch = "wasm32", feature = "rpc"))]
    fn now_ms(perf: &Option<(wasm_bindgen::JsValue, js_sys::Function)>) -> f64 {
        if let Some((obj, func)) = perf
            && let Ok(val) = func.call0(obj)
            && let Some(ms) = val.as_f64()
            && ms.is_finite()
        {
            return ms;
        }
        js_sys::Date::now()
    }

    fn expired(&self) -> bool {
        #[cfg(not(target_arch = "wasm32"))]
        {
            self.started.elapsed().as_millis() >= u128::from(SEARCH_TIME_BUDGET_MS)
        }
        #[cfg(all(target_arch = "wasm32", feature = "rpc"))]
        {
            Self::now_ms(&self.perf) - self.started_ms >= SEARCH_TIME_BUDGET_MS as f64
        }
        #[cfg(all(target_arch = "wasm32", not(feature = "rpc")))]
        {
            false
        }
    }
}

/// The matches of `pattern` in `text`: a regular expression, or else the text as written, in
/// either case ignoring case unless `case` says otherwise. An invalid or oversized pattern says
/// why.
///
/// Native targets and `wasm32` builds with the `rpc` feature enforce a 250 ms monotonic wall-clock
/// budget between iterator advances in addition to [`MATCHES_MAX`]; standalone `wasm32` builds
/// without `rpc` enforce [`MATCHES_MAX`].
pub fn find(text: &str, pattern: &str, case: bool, regex: bool) -> Result<Found, String> {
    if pattern.len() > PATTERN_MAX_BYTES {
        return Err("the search pattern is too long".to_string());
    }
    if text.len() > SEARCH_TEXT_MAX_BYTES {
        return Err("the text is too large to search".to_string());
    }
    u32::try_from(text.len()).map_err(|_| "the text is too large to search".to_string())?;
    if pattern.is_empty() {
        return Ok(Found {
            matches: Vec::new(),
            more: false,
        });
    }
    let pattern = if regex {
        Cow::Borrowed(pattern)
    } else {
        Cow::Owned(regex::escape(pattern))
    };
    let regex = RegexBuilder::new(&pattern)
        .case_insensitive(!case)
        .multi_line(true)
        .crlf(true)
        .size_limit(PATTERN_SIZE_MAX)
        .dfa_size_limit(DFA_SIZE_MAX)
        .nest_limit(NEST_LIMIT)
        .build()
        .map_err(|e| e.to_string())?;
    let mut matches = Vec::new();
    let mut more = false;
    // Where the last match ended, in bytes and in UTF-16 code units.
    let (mut bytes, mut units) = (0, 0u32);
    let mut last_end = 0usize;
    let mut advance = |to: usize| {
        units += text[bytes..to].encode_utf16().count() as u32;
        bytes = to;
        units
    };
    let deadline = SearchDeadline::start();
    let mut iter = regex.find_iter(text);
    let mut examined = 0usize;
    loop {
        if examined >= MATCHES_MAX {
            more = last_end < text.len();
            break;
        }
        if examined > 0 && deadline.expired() {
            more = true;
            break;
        }
        let Some(found) = iter.next() else {
            break;
        };
        examined += 1;
        last_end = found.end();
        if found.is_empty() {
            continue;
        }
        let start = advance(found.start());
        let end = advance(found.end());
        matches.push((start, end));
    }
    Ok(Found { matches, more })
}

/// Stateless [`WorkerService`] for text/regex search requests.
#[derive(Debug, Default, Clone, Copy)]
pub struct SearchService;

impl WorkerService for SearchService {
    fn accepts(&self, method: Method) -> bool {
        method.is_served_by(Worker::Search)
    }

    fn handle(&mut self, req: Request) -> Result<Response, String> {
        match req {
            Request::Find {
                text,
                pattern,
                case,
                regex,
            } => find(&text, &pattern, case, regex).map(Response::Found),
            other => Err(format!("no method {}", other.method().as_str())),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn regular_expressions() {
        let found = find("fn main() {}\nfn other() {}", r"fn \w+", true, true).unwrap();
        assert_eq!(found.matches, [(0, 7), (13, 21)]);
        assert!(!found.more);
    }

    #[test]
    fn plain_text_and_case() {
        // A pattern's special characters are only text when it is not a regular expression.
        assert_eq!(
            find("a.b axb", "a.b", true, false).unwrap().matches,
            [(0, 3)]
        );
        assert_eq!(
            find("a.b axb", "a.b", true, true).unwrap().matches,
            [(0, 3), (4, 7)]
        );
        assert_eq!(
            find("Fn fn", "fn", false, false).unwrap().matches,
            [(0, 2), (3, 5)]
        );
        assert_eq!(find("Fn fn", "fn", true, false).unwrap().matches, [(3, 5)]);
    }

    #[test]
    fn offsets_count_utf16_code_units() {
        // é is one code unit, 世 one, 😀 two, as a page counts them.
        let found = find("é世😀x", "x", true, true).unwrap();
        assert_eq!(found.matches, [(4, 5)]);
        let found = find("a😀b😀", "😀", true, true).unwrap();
        assert_eq!(found.matches, [(1, 3), (4, 6)]);
    }

    #[test]
    fn lines_start_and_end_anywhere() {
        let found = find("one\ntwo", "^t", true, true).unwrap();
        assert_eq!(found.matches, [(4, 5)]);

        // CRLF and mixed line endings match `^...$` with exact UTF-16 code-unit offsets.
        let crlf = find("foo\r\né😀\r\nbar", "^(foo|bar)$", true, true).unwrap();
        assert_eq!(crlf.matches, [(0, 3), (10, 13)]);
        let mixed = find(
            "one\r\ntwo\nthree\rfour",
            "^(one|two|three|four)$",
            true,
            true,
        )
        .unwrap();
        assert_eq!(mixed.matches, [(0, 3), (5, 8), (9, 14), (15, 19)]);
    }

    #[test]
    fn empty_pattern_returns_empty_without_scanning() {
        for regex in [false, true] {
            let found = find("abcdef", "", true, regex).unwrap();
            assert!(found.matches.is_empty());
            assert!(!found.more);
        }
    }

    #[test]
    fn empty_matches_are_skipped_and_capped() {
        let small = find("abc", "x*", true, true).unwrap();
        assert!(small.matches.is_empty());
        assert!(!small.more);

        // Zero-width matches must still trip the MATCHES_MAX work cap rather than scanning
        // arbitrarily long inputs unchecked.
        let large = "b".repeat(MATCHES_MAX + 500) + "a";
        let found = find(&large, "a*", true, true).unwrap();
        assert!(found.matches.is_empty());
        assert!(found.more);
    }

    #[test]
    fn rejects_oversized_and_deeply_nested_patterns() {
        let too_long = "a".repeat(PATTERN_MAX_BYTES + 1);
        assert!(find("aaa", &too_long, true, false).is_err());
        assert!(find("aaa", &too_long, true, true).is_err());

        let exact = "a".repeat(PATTERN_MAX_BYTES);
        assert!(find("aaa", &exact, true, false).is_ok());

        let deep = format!("{}a{}", "(".repeat(200), ")".repeat(200));
        assert!(find("a", &deep, true, true).is_err());
    }

    #[test]
    fn invalid_patterns_say_why() {
        assert!(find("abc", "(", true, true).is_err());
        // As text, it is fine.
        assert!(find("a(b", "(", true, false).unwrap().matches == [(1, 2)]);
    }

    #[test]
    fn matches_stop_at_the_most() {
        let exact = "a".repeat(MATCHES_MAX);
        let found_exact = find(&exact, "a", true, true).unwrap();
        assert_eq!(found_exact.matches.len(), MATCHES_MAX);
        assert!(!found_exact.more);

        let text = "a".repeat(MATCHES_MAX + 5);
        let found = find(&text, "a", true, true).unwrap();
        assert_eq!(found.matches.len(), MATCHES_MAX);
        assert!(found.more);
    }

    #[test]
    fn rejects_oversized_search_text_before_scanning() {
        let oversized = "a".repeat(SEARCH_TEXT_MAX_BYTES + 1);
        assert!(find(&oversized, "a", true, false).is_err());
        assert!(find(&oversized, "", true, false).is_err());

        // Exact-limit multibyte UTF-8 text (4-byte scalar values) is accepted and yields exact
        // UTF-16 offsets, while +1 byte past the ceiling is rejected.
        let mut exact_multibyte = "😀".repeat(SEARCH_TEXT_MAX_BYTES / 4);
        assert_eq!(exact_multibyte.len(), SEARCH_TEXT_MAX_BYTES);
        let ok = find(&exact_multibyte, "x", true, false).unwrap();
        assert!(ok.matches.is_empty());
        assert!(!ok.more);
        exact_multibyte.push('a');
        assert_eq!(exact_multibyte.len(), SEARCH_TEXT_MAX_BYTES + 1);
        assert!(find(&exact_multibyte, "a", true, false).is_err());
    }

    #[test]
    fn no_pattern_backtracks_for_long() {
        // Exponential for a backtracking engine; linear here.
        let text = format!("{}!", "a".repeat(100_000));
        let started = std::time::Instant::now();
        assert!(
            find(&text, "(a+)+$", true, true)
                .unwrap()
                .matches
                .is_empty()
        );
        assert!(started.elapsed().as_secs() < 5);
    }

    #[test]
    fn repeated_lookahead_alternation_respects_time_budget() {
        // `find_iter` on `.*[^A-Z]|[A-Z]` scans ahead repeatedly on uppercase text; our work/time
        // budget caps total runtime promptly.
        let text = "A".repeat(200_000);
        let started = std::time::Instant::now();
        let found = find(&text, ".*[^A-Z]|[A-Z]", true, true).unwrap();
        assert!(started.elapsed().as_secs() < 3);
        assert!(found.more);
    }

    #[test]
    fn search_service_dispatches_and_rejects_other_methods() {
        let mut service = SearchService;
        assert!(service.accepts(Method::Find));
        assert!(!service.accepts(Method::Open));
        let reply = service
            .handle(Request::Find {
                text: "hello world".into(),
                pattern: "world".into(),
                case: true,
                regex: false,
            })
            .unwrap();
        assert_eq!(
            reply,
            Response::Found(Found {
                matches: vec![(6, 11)],
                more: false,
            })
        );
        assert!(service.handle(Request::Close { doc_id: 1 }).is_err());
    }
}
