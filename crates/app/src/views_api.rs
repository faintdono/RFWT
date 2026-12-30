//! Saved views: the filters of a page, kept under a name by the person
//! signed in. Any signed-in user manages their own and nobody else's.
//!
//! A view stores the query part of the page's address as text. It is only
//! ever put after the `?` of a link to the same page (see [`clean_query`]),
//! never used as a whole address.

use leptos::prelude::*;
use serde::{Deserialize, Serialize};

#[cfg(feature = "ssr")]
use crate::backend::{self, auth};

/// The pages that can have saved views, by key.
pub const VIEW_PAGES: [&str; 4] = ["findings", "oplog", "activity", "timeline"];
/// Longest name of a view, in bytes.
pub const MAX_VIEW_NAME: usize = 60;
/// Longest stored query, in bytes.
pub const MAX_VIEW_QUERY: usize = 1_000;

#[derive(Clone, PartialEq, Debug, Serialize, Deserialize)]
pub struct SavedView {
    pub id: i64,
    pub name: String,
    /// The query part of the page's address, without the `?`.
    pub query: String,
}

/// The views the person signed in saved for one page, by name.
#[server]
pub async fn list_saved_views(page: String) -> Result<Vec<SavedView>, ServerFnError> {
    let (state, user) = auth::require_user().await?;
    Ok(backend::views::list(&state.pool, user.id, &page).await?)
}

/// Saves the filters in `query` under `name` for the person signed in.
#[server]
pub async fn save_view(
    page: String,
    name: String,
    #[server(default)] query: String,
) -> Result<(), ServerFnError> {
    let (state, user) = auth::require_user().await?;
    backend::views::save(&state.pool, user.id, &page, &name, &query).await?;
    Ok(())
}

/// Deletes one of the views of the person signed in.
#[server]
pub async fn delete_saved_view(view_id: i64) -> Result<(), ServerFnError> {
    let (state, user) = auth::require_user().await?;
    Ok(backend::views::delete(&state.pool, user.id, view_id).await?)
}

fn unreserved(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~')
}

/// Percent-encodes one name or value of a query string.
pub fn encode_component(text: &str) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(text.len());
    for b in text.bytes() {
        if unreserved(b) {
            out.push(b as char);
        } else {
            out.push('%');
            out.push(HEX[usize::from(b >> 4)] as char);
            out.push(HEX[usize::from(b & 15)] as char);
        }
    }
    out
}

/// Reads one name or value of a query string: `+` is a space and `%XX` a
/// byte. Bytes that are not text are replaced.
pub fn decode_component(text: &str) -> String {
    let bytes = text.as_bytes();
    let hex = |at: usize| bytes.get(at).and_then(|b| (*b as char).to_digit(16));
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match (bytes[i], hex(i + 1).zip(hex(i + 2))) {
            (b'+', _) => out.push(b' '),
            (b'%', Some((hi, lo))) => {
                out.push((hi * 16 + lo) as u8);
                i += 2;
            }
            (b, _) => out.push(b),
        }
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// The names and values in a query string, decoded. A leading `?` and empty
/// parts are ignored.
pub fn query_pairs(query: &str) -> Vec<(String, String)> {
    query
        .trim()
        .trim_start_matches('?')
        .split('&')
        .filter(|part| !part.is_empty())
        .map(|part| {
            let (name, value) = part.split_once('=').unwrap_or((part, ""));
            (decode_component(name), decode_component(value))
        })
        .filter(|(name, _)| !name.is_empty())
        .collect()
}

/// A query string built from names and values, each percent-encoded. Pairs
/// with an empty value are left out.
pub fn build_query<'a>(pairs: impl IntoIterator<Item = (&'a str, &'a str)>) -> String {
    pairs
        .into_iter()
        .filter(|(name, value)| !name.is_empty() && !value.is_empty())
        .map(|(name, value)| format!("{}={}", encode_component(name), encode_component(value)))
        .collect::<Vec<_>>()
        .join("&")
}

/// A stored or typed query string made safe to put after the `?` of a link:
/// every name and value is decoded and encoded again, so the result holds
/// nothing but `name=value` pairs joined with `&`. Whatever the text was, it
/// cannot end the query, start a fragment or name another address.
pub fn clean_query(query: &str) -> String {
    let pairs = query_pairs(query);
    build_query(pairs.iter().map(|(n, v)| (n.as_str(), v.as_str())))
}

/// The address of a page with a query: `path` alone when the query is empty.
pub fn with_query(path: &str, query: &str) -> String {
    let query = clean_query(query);
    if query.is_empty() {
        path.to_owned()
    } else {
        format!("{path}?{query}")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_query_is_only_ever_pairs() {
        assert_eq!(
            clean_query("?q=dc01&from=2026-01-05"),
            "q=dc01&from=2026-01-05"
        );
        assert_eq!(
            clean_query("q=a+b&person=Ann%20Lee"),
            "q=a%20b&person=Ann%20Lee"
        );
        // Empty values and names are dropped.
        assert_eq!(clean_query("q=&&=x&show=Findings"), "show=Findings");
        // Nothing can leave the query: no fragment, no second `?`, no markup.
        assert_eq!(
            clean_query("q=1#top&x=//evil.example/?a=\"><script>"),
            "q=1%23top&x=%2F%2Fevil.example%2F%3Fa%3D%22%3E%3Cscript%3E"
        );
        assert_eq!(clean_query("javascript:alert(1)"), "");
    }

    #[test]
    fn values_survive_a_round_trip() {
        for value in ["a b&c=d", "ünï/cödé?", "100%", "%zz", "x+y"] {
            let query = build_query([("q", value)]);
            assert_eq!(
                query_pairs(&query),
                vec![("q".to_owned(), value.to_owned())]
            );
        }
        assert_eq!(decode_component("%"), "%");
        assert_eq!(decode_component("%4"), "%4");
        assert_eq!(decode_component("%41"), "A");
    }

    #[test]
    fn a_link_stays_on_its_page() {
        assert_eq!(
            with_query("/engagements/3/oplog", ""),
            "/engagements/3/oplog"
        );
        assert_eq!(
            with_query("/engagements/3/oplog", "?q=//other"),
            "/engagements/3/oplog?q=%2F%2Fother"
        );
    }
}
