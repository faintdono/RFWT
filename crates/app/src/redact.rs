//! The redaction engine: finds the spans to hide in captured text and builds
//! the redacted copy. Pure functions with no storage, so the browser can
//! preview exactly what the server will store (the server always recomputes
//! from the original; it never trusts a preview).
//!
//! Matching is plain string work, no regular expressions. Offsets are byte
//! offsets into the original text, always on character boundaries, because
//! every needle and delimiter is ASCII and ASCII case folding never changes
//! a length.

use serde::{Deserialize, Serialize};

/// What replaces a hidden span, so a reader sees that something was removed.
pub const MARKER: &str = "[REDACTED]";

/// Most find strings, and longest one, a single redaction accepts.
pub const MAX_EXACT: usize = 50;
pub const MAX_EXACT_LEN: usize = 10_000;
/// Most spans one redaction may produce; beyond this the find strings are
/// too broad to be useful and the page would be unreadable.
pub const MAX_SPANS: usize = 5_000;

/// How a built-in pattern finds its values.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Shape {
    /// `Name: value` header lines; the value runs to the end of the line.
    Header(&'static [&'static str]),
    /// `name=value` pairs (forms, query strings) and `"name": "value"` (JSON).
    Param(&'static [&'static str]),
}

/// Built-in patterns: key, label shown in the dialog, shape.
const PATTERNS: [(&str, &str, Shape); 6] = [
    (
        "authorization",
        "Authorization header values",
        Shape::Header(&["Authorization"]),
    ),
    (
        "proxy-authorization",
        "Proxy-Authorization header values",
        Shape::Header(&["Proxy-Authorization"]),
    ),
    (
        "cookie",
        "Cookie and Set-Cookie header values",
        Shape::Header(&["Cookie", "Set-Cookie"]),
    ),
    (
        "api-key-header",
        "X-API-Key and X-Auth-Token header values",
        Shape::Header(&["X-API-Key", "X-Auth-Token"]),
    ),
    (
        "password",
        "Values of password=, passwd= and pwd= (forms, queries, JSON)",
        Shape::Param(&["password", "passwd", "pwd"]),
    ),
    (
        "token",
        "Values of token=, access_token=, api_key=, apikey= and secret=",
        Shape::Param(&["token", "api_key", "apikey", "secret"]),
    ),
];

/// The built-in patterns as (key, label), for the dialog.
pub fn patterns() -> Vec<(&'static str, &'static str)> {
    PATTERNS.iter().map(|(k, l, _)| (*k, *l)).collect()
}

/// What to hide.
#[derive(Clone, Default, PartialEq, Eq, Debug)]
pub struct Rules {
    /// Strings to hide wherever they occur (case sensitive).
    pub exact: Vec<String>,
    /// Keys of built-in patterns.
    pub patterns: Vec<String>,
}

impl Rules {
    /// Builds rules from the dialog's fields: find strings one per line,
    /// pattern keys separated by commas. Blank lines are ignored.
    pub fn parse(exact: &str, patterns: &str) -> Result<Self, String> {
        let exact: Vec<String> = exact
            .lines()
            .map(|l| l.trim_end_matches('\r'))
            .filter(|l| !l.trim().is_empty())
            .map(str::to_owned)
            .collect();
        if exact.len() > MAX_EXACT {
            return Err(format!("Use at most {MAX_EXACT} find strings."));
        }
        if exact.iter().any(|e| e.len() > MAX_EXACT_LEN) {
            return Err(format!(
                "A find string can be at most {MAX_EXACT_LEN} characters."
            ));
        }
        let mut keys: Vec<String> = Vec::new();
        for key in patterns.split(',').map(str::trim).filter(|k| !k.is_empty()) {
            if !PATTERNS.iter().any(|(k, ..)| *k == key) {
                return Err(format!("Unknown pattern \"{key}\"."));
            }
            if !keys.iter().any(|k| k == key) {
                keys.push(key.to_owned());
            }
        }
        if exact.is_empty() && keys.is_empty() {
            return Err("Choose something to redact: a string to find, or a pattern.".into());
        }
        Ok(Self {
            exact,
            patterns: keys,
        })
    }
}

/// One hidden region of the original text. Never holds the hidden text.
#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct Span {
    /// `body` (request or tool output) or `body2` (response).
    pub part: String,
    /// Byte range in the original text.
    pub start: usize,
    pub end: usize,
    /// What found it: `text` for a find string, otherwise the pattern key.
    pub rule: String,
}

/// The redacted copy of both parts, and what was hidden.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Redacted {
    pub body: String,
    pub body2: String,
    pub spans: Vec<Span>,
}

/// Applies `rules` to the original text.
pub fn apply(body: &str, body2: &str, rules: &Rules) -> Result<Redacted, String> {
    let mut spans = Vec::new();
    let (out_body, mut s1) = redact_part("body", body, rules);
    let (out_body2, mut s2) = redact_part("body2", body2, rules);
    spans.append(&mut s1);
    spans.append(&mut s2);
    if spans.len() > MAX_SPANS {
        return Err(format!(
            "That would hide {} places. Narrow the find strings (limit {MAX_SPANS}).",
            spans.len()
        ));
    }
    Ok(Redacted {
        body: out_body,
        body2: out_body2,
        spans,
    })
}

fn redact_part(part: &str, text: &str, rules: &Rules) -> (String, Vec<Span>) {
    // (start, end, rule)
    let mut found: Vec<(usize, usize, String)> = Vec::new();
    for needle in &rules.exact {
        if needle.is_empty() {
            continue;
        }
        for (start, m) in text.match_indices(needle.as_str()) {
            found.push((start, start + m.len(), "text".to_owned()));
        }
    }
    for key in &rules.patterns {
        let Some((_, _, shape)) = PATTERNS.iter().find(|(k, ..)| k == key) else {
            continue;
        };
        match shape {
            Shape::Header(names) => {
                for name in *names {
                    header_values(text, name, key, &mut found);
                }
            }
            Shape::Param(names) => {
                for name in *names {
                    param_values(text, name, key, &mut found);
                }
            }
        }
    }
    found.retain(|(s, e, _)| s < e);
    found.sort_by(|a, b| a.0.cmp(&b.0).then(b.1.cmp(&a.1)));
    // Merge overlaps; the first rule to reach a region names it.
    let mut merged: Vec<(usize, usize, String)> = Vec::new();
    for (s, e, rule) in found {
        match merged.last_mut() {
            Some(last) if s <= last.1 => last.1 = last.1.max(e),
            _ => merged.push((s, e, rule)),
        }
    }
    let mut out = String::with_capacity(text.len());
    let mut at = 0;
    for (s, e, _) in &merged {
        out.push_str(&text[at..*s]);
        out.push_str(MARKER);
        at = *e;
    }
    out.push_str(&text[at..]);
    let spans = merged
        .into_iter()
        .map(|(start, end, rule)| Span {
            part: part.to_owned(),
            start,
            end,
            rule,
        })
        .collect();
    (out, spans)
}

/// Positions where `needle` occurs in `hay`, ignoring ASCII case.
fn find_all_ci(hay: &[u8], needle: &str) -> Vec<usize> {
    let n = needle.as_bytes();
    if n.is_empty() || hay.len() < n.len() {
        return Vec::new();
    }
    (0..=hay.len() - n.len())
        .filter(|&i| hay[i..i + n.len()].eq_ignore_ascii_case(n))
        .collect()
}

/// End of the line that holds `from`, before a `\r\n` or `\n`.
fn line_end(bytes: &[u8], from: usize) -> usize {
    let mut end = bytes[from..]
        .iter()
        .position(|&b| b == b'\n')
        .map_or(bytes.len(), |p| from + p);
    if end > from && bytes[end - 1] == b'\r' {
        end -= 1;
    }
    end
}

/// Values of `Name: value`. The name may start a line or follow a quote or
/// other punctuation (a header written inside `curl -H "..."`); a value
/// inside quotes stops at the closing quote.
fn header_values(text: &str, name: &str, key: &str, out: &mut Vec<(usize, usize, String)>) {
    let bytes = text.as_bytes();
    for i in find_all_ci(bytes, name) {
        let prev = i.checked_sub(1).map(|p| bytes[p]);
        // `X-Authorization` or `MyCookie` is another header.
        if prev.is_some_and(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_') {
            continue;
        }
        let mut at = i + name.len();
        while at < bytes.len() && matches!(bytes[at], b' ' | b'\t') {
            at += 1;
        }
        if bytes.get(at) != Some(&b':') {
            continue;
        }
        at += 1;
        while at < bytes.len() && matches!(bytes[at], b' ' | b'\t') {
            at += 1;
        }
        let mut end = line_end(bytes, at.min(bytes.len()));
        if let Some(q @ (b'"' | b'\'')) = prev
            && let Some(p) = bytes[at..end].iter().position(|&b| b == q)
        {
            end = at + p;
        }
        if at < end {
            out.push((at, end, key.to_owned()));
        }
    }
}

/// Values of `name=value` and `"name": "value"`.
fn param_values(text: &str, name: &str, key: &str, out: &mut Vec<(usize, usize, String)>) {
    let bytes = text.as_bytes();
    for i in find_all_ci(bytes, name) {
        let prev = i.checked_sub(1).map(|p| bytes[p]);
        let after = i + name.len();
        match bytes.get(after) {
            Some(b'=') => {
                // `mypassword=` is another parameter; `user_password=` counts.
                if prev.is_some_and(|b| b.is_ascii_alphanumeric()) {
                    continue;
                }
                let start = after + 1;
                let (start, end) = match bytes.get(start) {
                    Some(&q @ (b'"' | b'\'')) => {
                        let inner = start + 1;
                        let close = bytes[inner..]
                            .iter()
                            .position(|&b| b == q || b == b'\n')
                            .map_or(bytes.len(), |p| inner + p);
                        (inner, close)
                    }
                    _ => {
                        let stop = bytes[start..]
                            .iter()
                            .position(|&b| {
                                matches!(
                                    b,
                                    b'&' | b' '
                                        | b'\t'
                                        | b'\r'
                                        | b'\n'
                                        | b'"'
                                        | b'\''
                                        | b';'
                                        | b'<'
                                        | b'>'
                                )
                            })
                            .map_or(bytes.len(), |p| start + p);
                        (start, stop)
                    }
                };
                if start < end {
                    out.push((start, end, key.to_owned()));
                }
            }
            Some(b'"') if prev == Some(b'"') => {
                let mut at = after + 1;
                while at < bytes.len() && matches!(bytes[at], b' ' | b'\t') {
                    at += 1;
                }
                if bytes.get(at) != Some(&b':') {
                    continue;
                }
                at += 1;
                while at < bytes.len() && matches!(bytes[at], b' ' | b'\t' | b'\r' | b'\n') {
                    at += 1;
                }
                if bytes.get(at) != Some(&b'"') {
                    continue;
                }
                let start = at + 1;
                let mut end = start;
                while end < bytes.len() && bytes[end] != b'"' {
                    if bytes[end] == b'\\' {
                        end += 1;
                    }
                    end += 1;
                }
                let end = end.min(bytes.len());
                if start < end {
                    out.push((start, end, key.to_owned()));
                }
            }
            _ => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rules(exact: &[&str], patterns: &[&str]) -> Rules {
        Rules {
            exact: exact.iter().map(|s| (*s).to_owned()).collect(),
            patterns: patterns.iter().map(|s| (*s).to_owned()).collect(),
        }
    }

    #[test]
    fn exact_strings_are_replaced_everywhere() {
        let r = apply(
            "a hunter2 b hunter2",
            "x hunter2",
            &rules(&["hunter2"], &[]),
        )
        .unwrap();
        assert_eq!(r.body, "a [REDACTED] b [REDACTED]");
        assert_eq!(r.body2, "x [REDACTED]");
        assert_eq!(r.spans.len(), 3);
        assert_eq!(r.spans[0].part, "body");
        assert_eq!((r.spans[0].start, r.spans[0].end), (2, 9));
        assert_eq!(r.spans[0].rule, "text");
        assert_eq!(r.spans[2].part, "body2");
    }

    #[test]
    fn spans_never_hold_the_hidden_text() {
        let r = apply("pw=hunter2", "", &rules(&["hunter2"], &[])).unwrap();
        assert!(!format!("{:?}", r.spans).contains("hunter2"));
    }

    #[test]
    fn overlapping_matches_merge_into_one_span() {
        let r = apply("abcdef", "", &rules(&["abcd", "cdef"], &[])).unwrap();
        assert_eq!(r.body, "[REDACTED]");
        assert_eq!(r.spans.len(), 1);
        assert_eq!((r.spans[0].start, r.spans[0].end), (0, 6));
    }

    #[test]
    fn authorization_values_end_at_the_line_and_keep_the_name() {
        let req =
            "GET / HTTP/1.1\r\nHost: a\r\nAuthorization: Bearer abc.def\r\nAccept: */*\r\n\r\n";
        let r = apply(req, "", &rules(&[], &["authorization"])).unwrap();
        assert_eq!(
            r.body,
            "GET / HTTP/1.1\r\nHost: a\r\nAuthorization: [REDACTED]\r\nAccept: */*\r\n\r\n"
        );
        assert_eq!(r.spans[0].rule, "authorization");
    }

    #[test]
    fn header_names_match_whole_names_only() {
        let r = apply(
            "X-Authorization: keep\nauthorization: lower",
            "",
            &rules(&[], &["authorization"]),
        )
        .unwrap();
        assert_eq!(r.body, "X-Authorization: keep\nauthorization: [REDACTED]");
    }

    #[test]
    fn quoted_headers_stop_at_the_closing_quote() {
        let r = apply(
            "curl -H \"Authorization: Bearer abc\" https://x",
            "",
            &rules(&[], &["authorization"]),
        )
        .unwrap();
        assert_eq!(r.body, "curl -H \"Authorization: [REDACTED]\" https://x");
    }

    #[test]
    fn cookie_pattern_covers_both_headers() {
        let r = apply(
            "Cookie: a=1; b=2\nSet-Cookie: sid=9; Path=/",
            "",
            &rules(&[], &["cookie"]),
        )
        .unwrap();
        assert_eq!(r.body, "Cookie: [REDACTED]\nSet-Cookie: [REDACTED]");
    }

    #[test]
    fn password_values_in_forms_queries_and_json() {
        let r = apply(
            "user=ann&password=s3cret&x=1\n{\"password\": \"p\\\"w\", \"ok\": 1}\nmypassword=keep",
            "",
            &rules(&[], &["password"]),
        )
        .unwrap();
        assert_eq!(
            r.body,
            "user=ann&password=[REDACTED]&x=1\n{\"password\": \"[REDACTED]\", \"ok\": 1}\nmypassword=keep"
        );
    }

    #[test]
    fn quoted_param_values_may_hold_spaces() {
        let r = apply(
            "password=\"two words\" next",
            "",
            &rules(&[], &["password"]),
        )
        .unwrap();
        assert_eq!(r.body, "password=\"[REDACTED]\" next");
    }

    #[test]
    fn empty_values_are_left_alone() {
        let r = apply(
            "password=&a=1\nAuthorization:\n",
            "",
            &rules(&[], &["password", "authorization"]),
        )
        .unwrap();
        assert!(r.spans.is_empty());
        assert_eq!(r.body, "password=&a=1\nAuthorization:\n");
    }

    #[test]
    fn non_ascii_text_keeps_offsets_on_boundaries() {
        let text = "Grüße: Passwort=Fuß&ok=ß";
        let r = apply(text, "", &rules(&["Grüße"], &["password"])).unwrap();
        assert_eq!(r.body, "[REDACTED]: Passwort=Fuß&ok=ß");
        for s in &r.spans {
            assert!(text.is_char_boundary(s.start) && text.is_char_boundary(s.end));
        }
        let r = apply("Ünï password=Fuß&", "", &rules(&[], &["password"])).unwrap();
        assert_eq!(r.body, "Ünï password=[REDACTED]&");
    }

    #[test]
    fn rules_parse_lines_and_reject_nonsense() {
        let r = Rules::parse("a b\n\n  \nc\r\n", "password, cookie,password").unwrap();
        assert_eq!(r.exact, ["a b", "c"]);
        assert_eq!(r.patterns, ["password", "cookie"]);
        assert!(Rules::parse("", "").is_err());
        assert!(Rules::parse("x", "nope").is_err());
        assert!(Rules::parse(&"x\n".repeat(MAX_EXACT + 1), "").is_err());
    }

    #[test]
    fn too_many_spans_are_refused() {
        let text = "a ".repeat(MAX_SPANS + 1);
        assert!(apply(&text, "", &rules(&["a"], &[])).is_err());
    }
}
