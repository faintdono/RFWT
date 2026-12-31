//! The bundled CWE and MITRE ATT&CK reference lists, compiled into the
//! application (see `crates/app/data` and its NOTICE-mitre.md). Nothing is
//! fetched at runtime. Shared by the server (validation, exports) and the
//! browser (the searchable picker and the names shown on chips).

use std::sync::OnceLock;

/// Which list an id belongs to.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Kind {
    Cwe,
    Attack,
    /// An OWASP category: the Top 10 of 2021 or 2025, or the API Security
    /// Top 10 of 2023.
    Owasp,
}

impl Kind {
    pub fn key(self) -> &'static str {
        match self {
            Kind::Cwe => "cwe",
            Kind::Attack => "attack",
            Kind::Owasp => "owasp",
        }
    }

    pub fn from_key(key: &str) -> Option<Kind> {
        match key {
            "cwe" => Some(Kind::Cwe),
            "attack" => Some(Kind::Attack),
            "owasp" => Some(Kind::Owasp),
            _ => None,
        }
    }
}

/// One entry of a list.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Entry {
    /// `CWE-79`, `T1059.001` or `A01:2021`.
    pub id: String,
    pub name: &'static str,
    /// ATT&CK tactics (comma separated short names); empty for CWE.
    pub tactics: &'static str,
}

/// The ATT&CK tactics in the order of the Enterprise matrix, left to right
/// (the order an intrusion usually runs in): short name as in `attack.tsv`,
/// then the name shown. Kept here because the bundled list gives each
/// technique its tactics but not their order. Order and names were checked
/// against MITRE's Enterprise matrix for ATT&CK v20
/// (attack.mitre.org/versions/v20/matrices/enterprise/, read 2026-12-31).
pub const ATTACK_TACTICS: [(&str, &str); 15] = [
    ("reconnaissance", "Reconnaissance"),
    ("resource-development", "Resource Development"),
    ("initial-access", "Initial Access"),
    ("execution", "Execution"),
    ("persistence", "Persistence"),
    ("privilege-escalation", "Privilege Escalation"),
    ("stealth", "Stealth"),
    ("defense-impairment", "Defense Impairment"),
    ("credential-access", "Credential Access"),
    ("discovery", "Discovery"),
    ("lateral-movement", "Lateral Movement"),
    ("collection", "Collection"),
    ("command-and-control", "Command and Control"),
    ("exfiltration", "Exfiltration"),
    ("impact", "Impact"),
];

/// The tactics of a technique, as short names. Empty when the bundled list
/// does not have the id.
pub fn tactics_of(technique: &str) -> Vec<&'static str> {
    find(Kind::Attack, technique)
        .map(|e| e.tactics.split(',').filter(|t| !t.is_empty()).collect())
        .unwrap_or_default()
}

static CWE_TSV: &str = include_str!("../data/cwe.tsv");
static ATTACK_TSV: &str = include_str!("../data/attack.tsv");
static OWASP_TSV: &str = include_str!("../data/owasp.tsv");

/// The OWASP categories, in the file's order: each list in turn, by number.
fn owasp_list() -> &'static [Entry] {
    static LIST: OnceLock<Vec<Entry>> = OnceLock::new();
    LIST.get_or_init(|| {
        OWASP_TSV
            .lines()
            .filter_map(|l| {
                let (id, name) = l.split_once('\t')?;
                Some(Entry {
                    id: id.to_owned(),
                    name,
                    tactics: "",
                })
            })
            .collect()
    })
}

fn cwe_list() -> &'static [Entry] {
    static LIST: OnceLock<Vec<Entry>> = OnceLock::new();
    LIST.get_or_init(|| {
        CWE_TSV
            .lines()
            .filter_map(|l| {
                let (num, name) = l.split_once('\t')?;
                // The file stores the bare number.
                Some(Entry {
                    id: format!("CWE-{num}"),
                    name,
                    tactics: "",
                })
            })
            .collect()
    })
}

fn attack_list() -> &'static [Entry] {
    static LIST: OnceLock<Vec<Entry>> = OnceLock::new();
    LIST.get_or_init(|| {
        ATTACK_TSV
            .lines()
            .filter_map(|l| {
                let mut p = l.split('\t');
                Some(Entry {
                    id: p.next()?.to_owned(),
                    name: p.next()?,
                    tactics: p.next().unwrap_or(""),
                })
            })
            .collect()
    })
}

/// The whole list, in id order.
pub fn list(kind: Kind) -> &'static [Entry] {
    match kind {
        Kind::Cwe => cwe_list(),
        Kind::Attack => attack_list(),
        Kind::Owasp => owasp_list(),
    }
}

/// The canonical form of an id typed by a person: `cwe-79`, `CWE 79` and `79`
/// become `CWE-79`; `t1059.001` becomes `T1059.001`. `None` when it is not
/// written like an id of that list (it may still be absent from the list).
pub fn canonical(kind: Kind, text: &str) -> Option<String> {
    let t = text.trim();
    match kind {
        Kind::Cwe => {
            let digits = t
                .strip_prefix("CWE")
                .or_else(|| t.strip_prefix("cwe"))
                .or_else(|| t.strip_prefix("Cwe"))
                .map_or(t, |r| r.trim_start_matches(['-', ' ', '_']));
            if digits.is_empty() || digits.len() > 6 || !digits.bytes().all(|b| b.is_ascii_digit())
            {
                return None;
            }
            let n: u32 = digits.parse().ok()?;
            (n > 0).then(|| format!("CWE-{n}"))
        }
        Kind::Attack => {
            let up = t.to_ascii_uppercase();
            let rest = up.strip_prefix('T')?;
            let (main, sub) = match rest.split_once('.') {
                Some((m, s)) => (m, Some(s)),
                None => (rest, None),
            };
            let digits = |s: &str, n: usize| s.len() == n && s.bytes().all(|b| b.is_ascii_digit());
            (digits(main, 4) && sub.is_none_or(|s| digits(s, 3))).then_some(up)
        }
        // `a1:2021` and `A01:2021` become `A01:2021`; `api3:2023` becomes
        // `API3:2023` (the API list writes its numbers without a zero).
        Kind::Owasp => {
            let up = t.to_ascii_uppercase();
            let (head, year) = up.split_once(':')?;
            if year.len() != 4 || !year.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            let (prefix, num) = match head.strip_prefix("API") {
                Some(n) => ("API", n),
                None => ("A", head.strip_prefix('A')?),
            };
            if num.is_empty() || num.len() > 2 || !num.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            let n: u32 = num.parse().ok()?;
            if n == 0 {
                return None;
            }
            Some(if prefix == "A" {
                format!("A{n:02}:{year}")
            } else {
                format!("API{n}:{year}")
            })
        }
    }
}

/// The entry for a canonical id, if the bundled list has it.
pub fn find(kind: Kind, id: &str) -> Option<&'static Entry> {
    let list = list(kind);
    match kind {
        // Sorted by number, not by text.
        Kind::Cwe => {
            let n: u32 = id.strip_prefix("CWE-")?.parse().ok()?;
            list.binary_search_by_key(&n, |e| {
                e.id.strip_prefix("CWE-")
                    .and_then(|d| d.parse().ok())
                    .unwrap_or(0)
            })
            .ok()
            .map(|i| &list[i])
        }
        Kind::Attack => list
            .binary_search_by(|e| e.id.as_str().cmp(id))
            .ok()
            .map(|i| &list[i]),
        // Thirty entries, in list order rather than text order.
        Kind::Owasp => list.iter().find(|e| e.id == id),
    }
}

/// The name of an id, empty when the list does not have it.
pub fn name_of(kind: Kind, id: &str) -> &'static str {
    find(kind, id).map_or("", |e| e.name)
}

/// Entries that match every word of `query` in the id or the name (and, for
/// ATT&CK, the tactic), best matches first, at most `max`. An id typed
/// exactly sorts first.
pub fn search(kind: Kind, query: &str, max: usize) -> Vec<&'static Entry> {
    let q = query.trim().to_lowercase();
    if q.is_empty() {
        return Vec::new();
    }
    let exact = canonical(kind, &q);
    let words: Vec<&str> = q.split_whitespace().collect();
    let mut hits: Vec<(u8, &'static Entry)> = list(kind)
        .iter()
        .filter_map(|e| {
            if exact.as_deref() == Some(e.id.as_str()) {
                return Some((0, e));
            }
            let id = e.id.to_lowercase();
            let name = e.name.to_lowercase();
            let hay_ok = |w: &str| id.contains(w) || name.contains(w) || e.tactics.contains(w);
            if !words.iter().all(|w| hay_ok(w)) {
                return None;
            }
            let rank = if id.starts_with(&q) {
                1
            } else if name.starts_with(&q) {
                2
            } else {
                3
            };
            Some((rank, e))
        })
        .collect();
    hits.sort_by_key(|(rank, _)| *rank);
    hits.into_iter().take(max).map(|(_, e)| e).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_tactic_of_the_list_has_a_place_in_the_order() {
        for e in list(Kind::Attack) {
            let tactics = tactics_of(&e.id);
            assert!(!tactics.is_empty(), "{} has no tactic", e.id);
            for t in tactics {
                assert!(
                    ATTACK_TACTICS.iter().any(|(key, _)| *key == t),
                    "{t} of {} is not in ATTACK_TACTICS",
                    e.id
                );
            }
        }
        assert!(tactics_of("T9999").is_empty());
    }

    #[test]
    fn lists_are_loaded_and_sorted() {
        assert!(list(Kind::Cwe).len() > 500);
        assert!(list(Kind::Attack).len() > 500);
        let mut prev = 0;
        for e in list(Kind::Cwe) {
            let n: u32 = e.id[4..].parse().unwrap();
            assert!(n > prev, "{} out of order", e.id);
            prev = n;
            assert!(!e.name.is_empty());
        }
        let ids: Vec<_> = list(Kind::Attack).iter().map(|e| e.id.clone()).collect();
        let mut sorted = ids.clone();
        sorted.sort_unstable();
        assert_eq!(ids, sorted);
        for e in list(Kind::Attack) {
            assert_eq!(
                canonical(Kind::Attack, &e.id).as_deref(),
                Some(e.id.as_str())
            );
        }
    }

    #[test]
    fn writes_ids_in_one_form() {
        assert_eq!(canonical(Kind::Cwe, "cwe-79").as_deref(), Some("CWE-79"));
        assert_eq!(canonical(Kind::Cwe, " CWE 079 ").as_deref(), Some("CWE-79"));
        assert_eq!(canonical(Kind::Cwe, "89").as_deref(), Some("CWE-89"));
        for bad in ["", "CWE-", "CWE-x", "0", "-5", "1234567", "T1059"] {
            assert_eq!(canonical(Kind::Cwe, bad), None, "{bad}");
        }
        assert_eq!(
            canonical(Kind::Attack, "t1059.001").as_deref(),
            Some("T1059.001")
        );
        assert_eq!(canonical(Kind::Attack, "T1059").as_deref(), Some("T1059"));
        for bad in [
            "",
            "1059",
            "T105",
            "T1059.1",
            "T1059.0011",
            "TXXXX",
            "CWE-79",
        ] {
            assert_eq!(canonical(Kind::Attack, bad), None, "{bad}");
        }
    }

    #[test]
    fn owasp_categories_are_loaded_and_written_in_one_form() {
        let list = list(Kind::Owasp);
        assert_eq!(list.len(), 30);
        for e in list {
            assert_eq!(
                canonical(Kind::Owasp, &e.id).as_deref(),
                Some(e.id.as_str())
            );
            assert!(find(Kind::Owasp, &e.id).is_some());
            assert!(!e.name.is_empty());
        }
        assert_eq!(
            canonical(Kind::Owasp, "a1:2021").as_deref(),
            Some("A01:2021")
        );
        assert_eq!(
            canonical(Kind::Owasp, " api03:2023 ").as_deref(),
            Some("API3:2023")
        );
        for bad in [
            "", "A01", "A0:2021", "A01:21", "B01:2021", "API:2023", "CWE-79",
        ] {
            assert_eq!(canonical(Kind::Owasp, bad), None, "{bad}");
        }
        assert_eq!(name_of(Kind::Owasp, "A03:2021"), "Injection");
        assert_eq!(name_of(Kind::Owasp, "A05:2025"), "Injection");
        // Written like an id, but not in a list that ships.
        assert!(find(Kind::Owasp, "A11:2021").is_none());
        assert!(
            search(Kind::Owasp, "injection", 5)
                .iter()
                .any(|e| e.id == "A03:2021")
        );
    }

    #[test]
    fn finds_and_searches() {
        assert!(name_of(Kind::Cwe, "CWE-79").contains("Web Page Generation"));
        assert_eq!(name_of(Kind::Cwe, "CWE-99999"), "");
        assert!(find(Kind::Attack, "T1059.001").is_some());
        assert!(find(Kind::Attack, "T9999").is_none());
        let hits = search(Kind::Cwe, "sql", 5);
        assert!(hits.iter().any(|e| e.id == "CWE-89"));
        assert_eq!(search(Kind::Cwe, "cwe-79", 5)[0].id, "CWE-79");
        assert_eq!(search(Kind::Attack, "t1059.001", 3)[0].id, "T1059.001");
        assert!(
            search(Kind::Attack, "powershell", 5)
                .iter()
                .any(|e| e.id == "T1059.001")
        );
        assert!(search(Kind::Attack, "  ", 5).is_empty());
    }
}
