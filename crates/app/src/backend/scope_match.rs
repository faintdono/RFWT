//! Decides whether a free-text target or destination falls inside the scope.
//! Nothing is resolved: a host name never matches an address, and the reverse.
//!
//! * Out of scope wins over in scope.
//! * `*.example.com` covers every subdomain, but not `example.com` itself.
//! * An entry without a port covers every port. A target that states no port
//!   is given the benefit of the doubt by an in-scope entry that has one, and
//!   is not called out of scope by an entry with an explicit one.
//! * An entry with a path covers that path and what is under it.
//! * With no in-scope entries, nothing is reported as unlisted.

use std::net::IpAddr;

use crate::model::ScopeVerdict;

#[derive(Debug, Clone, PartialEq)]
enum Host {
    /// An address or a block of them, with its prefix length.
    Net(IpAddr, u8),
    Name(String),
    /// The part after `*.`.
    Wildcard(String),
}

#[derive(Debug, Clone, PartialEq)]
pub struct Pattern {
    host: Host,
    port: Option<u16>,
    /// Whether the port was written out, not implied by a URL scheme.
    explicit_port: bool,
    path: Option<String>,
}

/// The one host a pattern names: a single address or a name.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum HostKey {
    Address(IpAddr),
    Name(String),
}

impl Pattern {
    /// The host, when the pattern names exactly one. `None` for a block of
    /// addresses and for a wildcard.
    ///
    /// [`covered_by`] holds between two patterns only if the entry is a
    /// block or a wildcard, or if both name this same host, so a list of
    /// entries can be looked up by it instead of tried one by one.
    pub fn single_host(&self) -> Option<HostKey> {
        match &self.host {
            Host::Net(ip, bits) if *bits == full(*ip) => Some(HostKey::Address(*ip)),
            Host::Name(name) => Some(HostKey::Name(name.clone())),
            Host::Net(..) | Host::Wildcard(_) => None,
        }
    }
}

fn full(ip: IpAddr) -> u8 {
    if ip.is_ipv4() { 32 } else { 128 }
}

fn address(text: &str) -> Option<IpAddr> {
    let text = text.split('%').next().unwrap_or_default();
    text.parse::<IpAddr>().ok().map(|ip| ip.to_canonical())
}

fn host_of(text: &str) -> Option<Host> {
    if let Some(ip) = address(text) {
        return Some(Host::Net(ip, full(ip)));
    }
    let name = text.trim_end_matches('.').to_lowercase();
    let (wild, name) = match name.strip_prefix("*.") {
        Some(rest) => (true, rest),
        None => (false, name.as_str()),
    };
    let valid = name.split('.').all(|label| {
        !label.is_empty()
            && label
                .chars()
                .all(|c| c.is_alphanumeric() || c == '-' || c == '_')
    });
    // A name never ends in a number: this is a mistyped address.
    let numeric = name
        .rsplit('.')
        .next()
        .is_some_and(|l| l.bytes().all(|b| b.is_ascii_digit()));
    if !valid || numeric {
        return None;
    }
    Some(if wild {
        Host::Wildcard(name.to_owned())
    } else {
        Host::Name(name.to_owned())
    })
}

/// `host`, `host:port`, `[v6]` or `[v6]:port`.
fn authority(text: &str) -> Option<(Host, Option<u16>)> {
    if let Some(rest) = text.strip_prefix('[') {
        let (ip, after) = rest.split_once(']')?;
        let ip = address(ip)?;
        let port = match after.strip_prefix(':') {
            Some(p) => Some(p.parse().ok()?),
            None if after.is_empty() => None,
            None => return None,
        };
        return Some((Host::Net(ip, full(ip)), port));
    }
    if address(text).is_some() {
        return Some((host_of(text)?, None));
    }
    match text.rsplit_once(':') {
        Some((host, port)) if !host.contains(':') => {
            Some((host_of(host)?, Some(port.parse().ok()?)))
        }
        Some(_) => None,
        None => Some((host_of(text)?, None)),
    }
}

/// The path without query, fragment, `.` and `..` segments.
fn clean_path(path: &str) -> String {
    let mut out: Vec<&str> = Vec::new();
    for part in path.split(['?', '#']).next().unwrap_or_default().split('/') {
        match part {
            "" | "." => {}
            ".." => {
                out.pop();
            }
            p => out.push(p),
        }
    }
    format!("/{}", out.join("/"))
}

/// Reads one scope entry or one word of a target.
pub fn parse(text: &str) -> Option<Pattern> {
    let text = text.trim();
    if text.is_empty() || text.contains(char::is_whitespace) {
        return None;
    }
    let plain = |host, port: Option<u16>, path| Pattern {
        host,
        port,
        explicit_port: port.is_some(),
        path,
    };
    if let Some(unc) = text.strip_prefix(r"\\") {
        let host = host_of(unc.split('\\').next()?)?;
        return Some(plain(host, None, None));
    }
    if let Some((scheme, rest)) = text.split_once("://") {
        let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
        let (auth, path) = rest.split_at(end);
        // Whatever precedes `@` is a user name, not the host.
        let auth = auth.rsplit('@').next()?;
        let (host, port) = authority(auth)?;
        let implied = match scheme.to_ascii_lowercase().as_str() {
            "http" | "ws" => Some(80),
            "https" | "wss" => Some(443),
            "ftp" => Some(21),
            "ssh" => Some(22),
            "ldap" => Some(389),
            "ldaps" => Some(636),
            "smb" => Some(445),
            "rdp" => Some(3389),
            _ => None,
        };
        return Some(Pattern {
            host,
            port: port.or(implied),
            explicit_port: port.is_some(),
            path: Some(clean_path(path)),
        });
    }
    let text = text.rsplit('@').next()?;
    let (head, tail) = match text.split_once('/') {
        Some((h, t)) => (h, Some(t)),
        None => (text, None),
    };
    if let (Some(ip), Some(bits)) = (
        address(head.trim_start_matches('[').trim_end_matches(']')),
        tail.filter(|t| !t.is_empty() && t.bytes().all(|b| b.is_ascii_digit())),
    ) {
        let bits: u8 = bits.parse().ok().filter(|b| *b <= full(ip))?;
        return Some(plain(Host::Net(ip, bits), None, None));
    }
    let (host, port) = authority(head)?;
    Some(plain(host, port, tail.map(clean_path)))
}

/// Whether two addresses share their first `bits` bits.
fn same_prefix(a: IpAddr, b: IpAddr, bits: u8) -> bool {
    let number = |ip: IpAddr| match ip {
        IpAddr::V4(v) => u128::from(u32::from(v)),
        IpAddr::V6(v) => u128::from(v),
    };
    a.is_ipv4() == b.is_ipv4()
        && (number(a) ^ number(b))
            .checked_shr(u32::from(full(a) - bits))
            .unwrap_or(0)
            == 0
}

/// `exclusion` is true for out-of-scope entries: a block that only overlaps
/// one is caught, while an in-scope block must contain the whole target.
fn covers(entry: &Pattern, target: &Pattern, exclusion: bool) -> bool {
    let under = |name: &str, suffix: &str| {
        name.strip_suffix(suffix)
            .is_some_and(|rest| rest.ends_with('.'))
    };
    let host = match (&entry.host, &target.host) {
        (Host::Net(a, bits), Host::Net(b, other)) => {
            if exclusion {
                same_prefix(*a, *b, *bits.min(other))
            } else {
                other >= bits && same_prefix(*a, *b, *bits)
            }
        }
        (Host::Name(a), Host::Name(b)) => a == b,
        (Host::Wildcard(suffix), Host::Name(name)) => under(name, suffix),
        (Host::Wildcard(suffix), Host::Wildcard(other)) => other == suffix || under(other, suffix),
        _ => false,
    };
    let port = match (entry.port, target.port) {
        (None, _) => true,
        (Some(a), Some(b)) => a == b,
        (Some(_), None) => !exclusion || !entry.explicit_port,
    };
    let path = match entry.path.as_deref() {
        None | Some("/") => true,
        Some(prefix) => target.path.as_deref().is_some_and(|p| {
            p.strip_prefix(prefix)
                .is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
        }),
    };
    host && port && path
}

/// A word of a target that clearly names a machine, not a word of prose.
fn is_specific(word: &str, p: &Pattern) -> bool {
    match &p.host {
        Host::Net(..) => true,
        Host::Name(n) | Host::Wildcard(n) => {
            n.contains('.') || p.port.is_some() || word.contains("://")
        }
    }
}

/// A word of prose without the brackets, quotes and full stop around it.
fn clean_word(raw: &str) -> &str {
    let wrapper = |c| "()<>{}\"'`".contains(c);
    let word = raw
        .trim_start_matches(wrapper)
        .trim_end_matches(|c| wrapper(c) || c == '.');
    // A trailing `::` belongs to an IPv6 address.
    let word = match word.strip_suffix(':') {
        Some(rest) if !rest.ends_with(':') => rest,
        _ => word,
    };
    // `[::1]` alone; `[::1]:443` keeps its brackets.
    word.strip_prefix('[')
        .and_then(|w| w.strip_suffix(']'))
        .unwrap_or(word)
}

/// The targets in a field: commas, semicolons and line breaks separate them.
pub fn parts(text: &str) -> impl Iterator<Item = &str> {
    text.split([',', ';', '\n'])
        .map(str::trim)
        .filter(|p| !p.is_empty())
}

/// A word of a target that can be read as a host, address or URL.
#[derive(Debug, Clone)]
pub struct Word {
    /// As written, without the punctuation around it.
    pub text: String,
    pub pattern: Pattern,
    /// Clearly names a machine, as opposed to a word of prose that happens
    /// to be a valid host name.
    pub specific: bool,
}

/// The readable words of one target (see [`parts`]).
pub fn words(part: &str) -> Vec<Word> {
    part.split_whitespace()
        .map(clean_word)
        .filter_map(|word| {
            let pattern = parse(word)?;
            Some(Word {
                specific: is_specific(word, &pattern),
                text: word.to_owned(),
                pattern,
            })
        })
        .collect()
}

/// Whether `entry` covers `target` the way an in-scope entry does: a block
/// covers addresses inside it, `*.example.com` covers its subdomains.
pub fn covered_by(entry: &Pattern, target: &Pattern) -> bool {
    covers(entry, target, false)
}

#[derive(Debug, Default)]
pub struct Scope {
    pub included: Vec<Pattern>,
    pub excluded: Vec<Pattern>,
}

impl Scope {
    /// The warning for a target or destination, if it deserves one. Commas,
    /// semicolons and line breaks separate targets; a part in parentheses is
    /// another name for the same one, as in `dc01 (10.0.0.5)`.
    pub fn check(&self, text: &str) -> Option<ScopeVerdict> {
        let mut unlisted = false;
        for part in text.split([',', ';', '\n']) {
            let mut depth = 0_usize;
            // (pattern, names a machine, written in parentheses)
            let mut found: Vec<(Pattern, bool, bool)> = Vec::new();
            for raw in part.split_whitespace() {
                depth += raw.matches('(').count();
                let word = clean_word(raw);
                if let Some(p) = parse(word) {
                    let specific = is_specific(word, &p);
                    found.push((p, specific, depth > 0));
                }
                depth = depth.saturating_sub(raw.matches(')').count());
            }
            if found
                .iter()
                .any(|(t, ..)| self.excluded.iter().any(|e| covers(e, t, true)))
            {
                return Some(ScopeVerdict::Out);
            }
            if self.included.is_empty() || part.trim().is_empty() {
                continue;
            }
            let listed = |t: &Pattern| self.included.iter().any(|e| covers(e, t, false));
            let alias_listed = found.iter().any(|(t, _, alias)| *alias && listed(t));
            let mut main = found
                .iter()
                .filter(|(_, specific, alias)| *specific && !alias)
                .peekable();
            let ok = alias_listed
                || if main.peek().is_some() {
                    main.all(|(t, ..)| listed(t))
                } else {
                    found.iter().any(|(t, ..)| listed(t))
                };
            unlisted |= !ok;
        }
        unlisted.then_some(ScopeVerdict::Unlisted)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ScopeVerdict::{Out, Unlisted};

    fn scope(included: &[&str], excluded: &[&str]) -> Scope {
        let all = |list: &[&str]| list.iter().map(|e| parse(e).expect(e)).collect();
        Scope {
            included: all(included),
            excluded: all(excluded),
        }
    }

    #[track_caller]
    fn expect(s: &Scope, cases: &[(&str, Option<ScopeVerdict>)]) {
        for (target, want) in cases {
            assert_eq!(s.check(target), *want, "{target:?}");
        }
    }

    #[test]
    fn rejects_what_cannot_be_matched() {
        for bad in [
            "",
            "the web app",
            "10.0.0.0/33",
            "2001:db8::/129",
            "10.0.0.300",
            "10.0.0",
            "a..b",
            "host:99999",
            "*",
            "*.*.example.com",
            "[10.0.0.1",
        ] {
            assert_eq!(parse(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn cidr_and_addresses() {
        let s = scope(&["10.0.0.0/24", "2001:db8::/32"], &["10.0.0.128/25"]);
        expect(
            &s,
            &[
                ("10.0.0.5", None),
                ("10.0.0.5:445", None),
                ("::ffff:10.0.0.5", None),
                ("2001:db8::1", None),
                ("[2001:db8::1]", None),
                ("[2001:db8::1]:8443", None),
                ("10.0.0.0/25", None),
                ("10.0.0.200", Some(Out)),
                // A block that reaches into an excluded one.
                ("10.0.0.0/24", Some(Out)),
                ("10.0.0.0/16", Some(Out)),
                ("10.0.1.1", Some(Unlisted)),
                ("2001:db9::1", Some(Unlisted)),
                // Names are never resolved.
                ("dc01.corp.example", Some(Unlisted)),
            ],
        );
        let all = scope(&["0.0.0.0/0"], &[]);
        expect(
            &all,
            &[("203.0.113.9", None), ("2001:db8::1", Some(Unlisted))],
        );
    }

    #[test]
    fn wildcards_and_hosts() {
        let s = scope(
            &["*.example.com", "corp.test", "dc01"],
            &["vpn.example.com"],
        );
        expect(
            &s,
            &[
                ("app.example.com", None),
                ("A.B.Example.COM.", None),
                ("example.com", Some(Unlisted)),
                ("badexample.com", Some(Unlisted)),
                ("example.com.evil.test", Some(Unlisted)),
                ("vpn.example.com", Some(Out)),
                ("corp.test", None),
                ("www.corp.test", Some(Unlisted)),
                ("dc01", None),
                (r"\\dc01\C$", None),
                ("admin@dc01", None),
            ],
        );
    }

    #[test]
    fn urls_ports_and_paths() {
        let s = scope(
            &["https://shop.example.com", "api.example.com/v2", "db:5432"],
            &["https://shop.example.com/payments", "10.9.9.9:22"],
        );
        expect(
            &s,
            &[
                ("https://shop.example.com/cart?x=1", None),
                ("shop.example.com", None),
                ("shop.example.com:443", None),
                ("shop.example.com:8080", Some(Unlisted)),
                ("http://shop.example.com/", Some(Unlisted)),
                ("https://shop.example.com/payments/card", Some(Out)),
                ("https://shop.example.com/a/../payments", Some(Out)),
                ("https://shop.example.com/paymentsx", None),
                ("https://api.example.com/v2/users", None),
                ("https://api.example.com/v1", Some(Unlisted)),
                ("api.example.com", Some(Unlisted)),
                ("db", None),
                ("db:5432", None),
                ("db:22", Some(Unlisted)),
                ("10.9.9.9:22", Some(Out)),
                ("10.9.9.9", Some(Unlisted)),
                ("https://shop.example.com@evil.test/login", Some(Unlisted)),
            ],
        );
        // A URL exclusion without a written port also catches the bare host.
        let s = scope(&["*.example.com"], &["https://legacy.example.com"]);
        expect(
            &s,
            &[
                ("legacy.example.com", Some(Out)),
                ("legacy.example.com:22", None),
            ],
        );
    }

    #[test]
    fn several_targets_in_one_field() {
        let s = scope(&["10.0.0.0/24"], &["10.0.0.9"]);
        expect(
            &s,
            &[
                ("", None),
                ("   ", None),
                ("dc01.corp (10.0.0.5)", None),
                ("10.0.0.5 (dc01)", None),
                ("10.0.0.5, 10.0.0.6", None),
                ("10.0.0.5, 192.0.2.1", Some(Unlisted)),
                ("10.0.0.5 192.0.2.1", Some(Unlisted)),
                ("10.0.0.5; 10.0.0.9", Some(Out)),
                ("web server (10.0.0.9).", Some(Out)),
                ("the login page", Some(Unlisted)),
            ],
        );
    }

    #[test]
    fn without_in_scope_entries_only_exclusions_warn() {
        expect(&Scope::default(), &[("anything.example", None)]);
        let s = scope(&[], &["*.prod.example"]);
        expect(
            &s,
            &[("db.prod.example", Some(Out)), ("db.test.example", None)],
        );
    }
}
