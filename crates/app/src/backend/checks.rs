//! Checks to work through: things in an engagement that usually mean work is
//! left. Each is worked out when read, so a list empties as the work is done
//! and nothing is stored.
//!
//! * evidence linked to no finding and no checklist item;
//! * findings with no evidence;
//! * findings with no CVSS vector;
//! * findings that may be the same one written twice;
//! * findings and log entries outside the scope (the same matching the Scope
//!   page uses, see [`scope_match`]).
//!
//! Callers authorize the user for the engagement first.

use std::collections::HashMap;

use sqlx::SqlitePool;

use super::{AppError, scope_match};
use crate::{
    checks_api::{
        CheckEvidence, CheckFinding, CheckList, CheckScopeFinding, CheckScopeLog, Checks,
    },
    model::{EvidenceKind, ScopeSection, Severity},
};

/// Items sent per list. The count beside a list is always the whole number.
const MAX_ITEMS: usize = 200;

/// A finding with what the checks need to know about it.
struct Row {
    finding: CheckFinding,
    no_cvss: bool,
    no_evidence: bool,
}

async fn findings(pool: &SqlitePool, engagement_id: i64) -> Result<Vec<Row>, AppError> {
    let rows: Vec<(i64, String, String, String, bool, bool)> = sqlx::query_as(
        "SELECT f.id, f.title, f.severity, f.target, trim(f.cvss_vector) = '',
                NOT EXISTS (SELECT 1 FROM evidence_links l WHERE l.finding_id = f.id)
         FROM findings f WHERE f.engagement_id = ? ORDER BY f.id",
    )
    .bind(engagement_id)
    .fetch_all(pool)
    .await?;
    let mut out = rows
        .into_iter()
        .map(|(id, title, severity, target, no_cvss, no_evidence)| {
            Ok(Row {
                finding: CheckFinding {
                    id,
                    title,
                    severity: Severity::from_key(&severity).ok_or(AppError::Internal)?,
                    target,
                },
                no_cvss,
                no_evidence,
            })
        })
        .collect::<Result<Vec<Row>, AppError>>()?;
    // Most severe first, then oldest first.
    let rank = |s: Severity| Severity::ALL.iter().position(|x| *x == s);
    out.sort_by_key(|r| (rank(r.finding.severity), r.finding.id));
    Ok(out)
}

fn capped<T>(mut items: Vec<T>) -> CheckList<T> {
    let count = items.len() as i64;
    items.truncate(MAX_ITEMS);
    CheckList { count, items }
}

/// A target for comparing: lower case, one space between words, no slash at
/// the end.
fn normal_target(target: &str) -> String {
    target
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .to_lowercase()
        .trim_end_matches('/')
        .to_owned()
}

/// A title for comparing: lower case letters and digits, one space where
/// anything else stood.
fn normal_title(title: &str) -> String {
    let spaced: String = title
        .chars()
        .map(|c| if c.is_alphanumeric() { c } else { ' ' })
        .collect();
    spaced
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .to_lowercase()
}

/// Whether two normalised titles read as the same finding: equal, or one
/// inside the other. Very short titles only match when equal, so "XSS" is not
/// found inside every longer title by accident.
fn similar(a: &str, b: &str) -> bool {
    if a.is_empty() || b.is_empty() {
        return false;
    }
    if a == b {
        return true;
    }
    let (short, long) = if a.len() <= b.len() { (a, b) } else { (b, a) };
    short.chars().count() >= 4 && long.contains(short)
}

/// Groups of findings with the same target and similar titles. Findings are
/// compared in memory, within one target at a time.
fn duplicates(findings: &[Row]) -> Vec<Vec<CheckFinding>> {
    let mut by_target: HashMap<String, Vec<usize>> = HashMap::new();
    for (i, row) in findings.iter().enumerate() {
        by_target
            .entry(normal_target(&row.finding.target))
            .or_default()
            .push(i);
    }
    let titles: Vec<String> = findings
        .iter()
        .map(|r| normal_title(&r.finding.title))
        .collect();
    let mut groups: Vec<Vec<usize>> = Vec::new();
    for members in by_target.values().filter(|m| m.len() > 1) {
        // Findings joined through a chain of similar titles form one group.
        let mut group_of: Vec<usize> = (0..members.len()).collect();
        for a in 0..members.len() {
            for b in a + 1..members.len() {
                if similar(&titles[members[a]], &titles[members[b]]) {
                    let (from, to) = (group_of[b], group_of[a]);
                    if from != to {
                        for g in &mut group_of {
                            if *g == from {
                                *g = to;
                            }
                        }
                    }
                }
            }
        }
        let mut found: HashMap<usize, Vec<usize>> = HashMap::new();
        for (member, group) in members.iter().zip(&group_of) {
            found.entry(*group).or_default().push(*member);
        }
        groups.extend(found.into_values().filter(|g| g.len() > 1));
    }
    let mut out: Vec<Vec<CheckFinding>> = groups
        .into_iter()
        .map(|mut group| {
            group.sort_by_key(|i| findings[*i].finding.id);
            group
                .into_iter()
                .map(|i| findings[i].finding.clone())
                .collect()
        })
        .collect();
    out.sort_by_key(|g: &Vec<CheckFinding>| g[0].id);
    out
}

async fn scope(pool: &SqlitePool, engagement_id: i64) -> Result<scope_match::Scope, AppError> {
    let entries: Vec<(String, String)> = sqlx::query_as(
        "SELECT section, value FROM scope_entries
         WHERE engagement_id = ? AND section IN ('in', 'out') ORDER BY id",
    )
    .bind(engagement_id)
    .fetch_all(pool)
    .await?;
    let mut scope = scope_match::Scope::default();
    for (section, value) in entries {
        let Some(pattern) = scope_match::parse(&value) else {
            continue;
        };
        match ScopeSection::from_key(&section) {
            Some(ScopeSection::In) => scope.included.push(pattern),
            Some(ScopeSection::Out) => scope.excluded.push(pattern),
            _ => {}
        }
    }
    Ok(scope)
}

async fn unlinked_evidence(
    pool: &SqlitePool,
    engagement_id: i64,
) -> Result<CheckList<CheckEvidence>, AppError> {
    let (count,): (i64,) = sqlx::query_as(
        "SELECT COUNT(*) FROM evidence e WHERE e.engagement_id = ?
         AND NOT EXISTS (SELECT 1 FROM evidence_links l WHERE l.evidence_id = e.id)",
    )
    .bind(engagement_id)
    .fetch_one(pool)
    .await?;
    if count == 0 {
        return Ok(CheckList::default());
    }
    let rows: Vec<(i64, String, String, String, String)> = sqlx::query_as(
        "SELECT e.id, e.kind, e.title, e.created_at,
                COALESCE((SELECT u.display_name FROM users u WHERE u.id = e.created_by), '')
         FROM evidence e WHERE e.engagement_id = ?
         AND NOT EXISTS (SELECT 1 FROM evidence_links l WHERE l.evidence_id = e.id)
         ORDER BY e.id DESC LIMIT ?",
    )
    .bind(engagement_id)
    .bind(MAX_ITEMS as i64)
    .fetch_all(pool)
    .await?;
    let items = rows
        .into_iter()
        .map(|(id, kind, title, added_at, added_by)| {
            let kind = EvidenceKind::from_key(&kind).ok_or(AppError::Internal)?;
            Ok(CheckEvidence {
                id,
                kind: kind.label().to_owned(),
                title,
                added_by,
                added_at,
                is_file: matches!(kind, EvidenceKind::Screenshot | EvidenceKind::File),
            })
        })
        .collect::<Result<Vec<_>, AppError>>()?;
    Ok(CheckList { count, items })
}

/// Destinations outside the scope. Only the distinct destinations are read
/// and matched, however many entries name each.
async fn scope_log(
    pool: &SqlitePool,
    engagement_id: i64,
    scope: &scope_match::Scope,
) -> Result<CheckList<CheckScopeLog>, AppError> {
    let rows: Vec<(String, i64, String)> = sqlx::query_as(
        "SELECT destination, COUNT(*), MAX(at) FROM oplog_entries
         WHERE engagement_id = ? AND destination <> '' GROUP BY destination",
    )
    .bind(engagement_id)
    .fetch_all(pool)
    .await?;
    let mut flagged: Vec<CheckScopeLog> = rows
        .into_iter()
        .filter_map(|(destination, entries, last_at)| {
            scope.check(&destination).map(|verdict| CheckScopeLog {
                destination,
                entries,
                last_at,
                verdict,
            })
        })
        .collect();
    // Latest first.
    flagged.sort_by(|a, b| b.last_at.cmp(&a.last_at));
    let count = flagged.iter().map(|f| f.entries).sum();
    flagged.truncate(MAX_ITEMS);
    Ok(CheckList {
        count,
        items: flagged,
    })
}

/// Every list on the Checks page.
pub async fn get(pool: &SqlitePool, engagement_id: i64) -> Result<Checks, AppError> {
    let findings = findings(pool, engagement_id).await?;
    let scope = scope(pool, engagement_id).await?;
    let has_scope = !scope.included.is_empty() || !scope.excluded.is_empty();
    let pick = |want: fn(&Row) -> bool| {
        capped(
            findings
                .iter()
                .filter(|r| want(r))
                .map(|r| r.finding.clone())
                .collect(),
        )
    };
    let scope_findings = capped(
        findings
            .iter()
            .filter_map(|r| {
                scope
                    .check(&r.finding.target)
                    .map(|verdict| CheckScopeFinding {
                        finding: r.finding.clone(),
                        verdict,
                    })
            })
            .collect(),
    );
    Ok(Checks {
        unlinked_evidence: unlinked_evidence(pool, engagement_id).await?,
        no_evidence: pick(|r| r.no_evidence),
        no_cvss: pick(|r| r.no_cvss),
        duplicates: capped(duplicates(&findings)),
        scope_findings,
        scope_log: if has_scope {
            scope_log(pool, engagement_id, &scope).await?
        } else {
            CheckList::default()
        },
        // Filled by the server function, which knows where the files are.
        old_copies: CheckList::default(),
        unchecked_copies: 0,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn pool() -> SqlitePool {
        let pool = SqlitePool::connect("sqlite::memory:").await.unwrap();
        sqlx::migrate!("./migrations").run(&pool).await.unwrap();
        for sql in [
            "INSERT INTO users (username, display_name, password_hash) VALUES ('a', 'Ann', 'x')",
            "INSERT INTO engagements (name, client, kind, starts_on, ends_on, status)
             VALUES ('E', 'C', 'K', '2026-01-01', '2026-01-02', 'active'),
                    ('Other', 'C', 'K', '2026-01-01', '2026-01-02', 'active')",
        ] {
            sqlx::query(sql).execute(&pool).await.unwrap();
        }
        pool
    }

    async fn finding(pool: &SqlitePool, engagement: i64, title: &str, target: &str) -> i64 {
        let (id,): (i64,) = sqlx::query_as(
            "INSERT INTO findings (engagement_id, title, severity, target, created_by)
             VALUES (?, ?, 'medium', ?, 1) RETURNING id",
        )
        .bind(engagement)
        .bind(title)
        .bind(target)
        .fetch_one(pool)
        .await
        .unwrap();
        id
    }

    async fn evidence(pool: &SqlitePool, engagement: i64, title: &str) -> i64 {
        let (id,): (i64,) = sqlx::query_as(
            "INSERT INTO evidence (engagement_id, kind, title, body, sha256, created_by)
             VALUES (?, 'output', ?, 'out', 'h', 1) RETURNING id",
        )
        .bind(engagement)
        .bind(title)
        .fetch_one(pool)
        .await
        .unwrap();
        id
    }

    fn ids(list: &CheckList<CheckFinding>) -> Vec<i64> {
        list.items.iter().map(|f| f.id).collect()
    }

    #[tokio::test]
    async fn an_empty_engagement_has_nothing_to_check() {
        let pool = pool().await;
        let checks = get(&pool, 1).await.unwrap();
        assert_eq!(checks, Checks::default());
        assert_eq!(checks.total(), 0);
    }

    #[tokio::test]
    async fn evidence_with_no_link_is_listed() {
        let pool = pool().await;
        let f = finding(&pool, 1, "SQL injection", "app.example").await;
        let linked = evidence(&pool, 1, "linked").await;
        let loose = evidence(&pool, 1, "loose").await;
        evidence(&pool, 2, "other engagement").await;
        sqlx::query("INSERT INTO evidence_links (evidence_id, finding_id) VALUES (?, ?)")
            .bind(linked)
            .bind(f)
            .execute(&pool)
            .await
            .unwrap();
        let checks = get(&pool, 1).await.unwrap();
        assert_eq!(checks.unlinked_evidence.count, 1);
        let item = &checks.unlinked_evidence.items[0];
        assert_eq!((item.id, item.title.as_str()), (loose, "loose"));
        assert_eq!(
            (item.kind.as_str(), item.added_by.as_str(), item.is_file),
            ("Tool output", "Ann", false)
        );
    }

    #[tokio::test]
    async fn findings_without_evidence_or_a_score_are_listed() {
        let pool = pool().await;
        let bare = finding(&pool, 1, "Bare", "a.example").await;
        let proven = finding(&pool, 1, "Proven", "b.example").await;
        let scored = finding(&pool, 1, "Scored", "c.example").await;
        finding(&pool, 2, "Other engagement", "d.example").await;
        let e = evidence(&pool, 1, "proof").await;
        sqlx::query("INSERT INTO evidence_links (evidence_id, finding_id) VALUES (?, ?)")
            .bind(e)
            .bind(proven)
            .execute(&pool)
            .await
            .unwrap();
        sqlx::query("UPDATE findings SET cvss_vector = 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H' WHERE id = ?")
            .bind(scored)
            .execute(&pool)
            .await
            .unwrap();
        // The most severe comes first.
        sqlx::query("UPDATE findings SET severity = 'critical' WHERE id = ?")
            .bind(scored)
            .execute(&pool)
            .await
            .unwrap();
        let checks = get(&pool, 1).await.unwrap();
        assert_eq!(ids(&checks.no_evidence), vec![scored, bare]);
        assert_eq!(checks.no_evidence.count, 2);
        assert_eq!(ids(&checks.no_cvss), vec![bare, proven]);
    }

    #[tokio::test]
    async fn possible_duplicates_share_a_target_and_a_similar_title() {
        let pool = pool().await;
        let a = finding(&pool, 1, "SQL injection in login", "https://app.example/").await;
        // Same title but for case and punctuation; the target differs only
        // in case, spaces and the last slash.
        let b = finding(
            &pool,
            1,
            "sql-injection (in LOGIN)!",
            " HTTPS://app.example ",
        )
        .await;
        // One title inside the other.
        let c = finding(&pool, 1, "SQL injection", "https://app.example").await;
        // Same title, other target: not a duplicate.
        finding(&pool, 1, "SQL injection in login", "https://other.example").await;
        // Same target, unrelated title.
        finding(&pool, 1, "Missing security headers", "https://app.example").await;
        // A second group, with no target at all.
        let d = finding(&pool, 1, "Weak password policy", "").await;
        let e = finding(&pool, 1, "Weak password policy", "").await;
        // Too short to be found inside another title.
        finding(&pool, 1, "SQL", "https://app.example").await;
        // Another engagement is never compared.
        finding(&pool, 2, "SQL injection in login", "https://app.example").await;

        let checks = get(&pool, 1).await.unwrap();
        let groups: Vec<Vec<i64>> = checks
            .duplicates
            .items
            .iter()
            .map(|g| g.iter().map(|f| f.id).collect())
            .collect();
        assert_eq!(groups, vec![vec![a, b, c], vec![d, e]]);
        assert_eq!(checks.duplicates.count, 2);
    }

    #[test]
    fn titles_are_compared_without_case_and_punctuation() {
        assert_eq!(
            normal_title("  Stored XSS: (profile)  "),
            "stored xss profile"
        );
        assert!(similar("stored xss profile", "stored xss profile"));
        assert!(similar("stored xss", "stored xss in profile"));
        assert!(!similar("xss", "stored xss in profile"));
        assert!(similar("xss", "xss"));
        assert!(!similar("", ""));
        assert!(!similar("idor", "csrf"));
        assert_eq!(normal_target(" Host  A/ "), "host a");
    }

    #[tokio::test]
    async fn findings_and_log_entries_out_of_scope_are_listed() {
        let pool = pool().await;
        // Without a scope nothing is flagged.
        let inside = finding(&pool, 1, "Inside", "app.example.com").await;
        let outside = finding(&pool, 1, "Outside", "10.9.9.9").await;
        let unlisted = finding(&pool, 1, "Unlisted", "other.test").await;
        for (at, destination) in [
            ("2026-01-01T09:00:00Z", "10.9.9.9"),
            ("2026-01-01T10:00:00Z", "10.9.9.9"),
            ("2026-01-01T11:00:00Z", "app.example.com"),
            ("2026-01-01T12:00:00Z", "other.test"),
            ("2026-01-01T13:00:00Z", ""),
        ] {
            sqlx::query(
                "INSERT INTO oplog_entries (engagement_id, at, operator, destination, command)
                 VALUES (1, ?, 'Ann', ?, 'id')",
            )
            .bind(at)
            .bind(destination)
            .execute(&pool)
            .await
            .unwrap();
        }
        let none = get(&pool, 1).await.unwrap();
        assert_eq!(none.scope_findings.count + none.scope_log.count, 0);

        for (section, value) in [("in", "*.example.com"), ("out", "10.9.9.0/24")] {
            sqlx::query(
                "INSERT INTO scope_entries (engagement_id, section, value, added_by)
                 VALUES (1, ?, ?, 'Ann')",
            )
            .bind(section)
            .bind(value)
            .execute(&pool)
            .await
            .unwrap();
        }
        let checks = get(&pool, 1).await.unwrap();
        let flagged: Vec<(i64, ScopeVerdict)> = checks
            .scope_findings
            .items
            .iter()
            .map(|f| (f.finding.id, f.verdict))
            .collect();
        assert_eq!(
            flagged,
            vec![
                (outside, ScopeVerdict::Out),
                (unlisted, ScopeVerdict::Unlisted)
            ]
        );
        assert!(!flagged.iter().any(|(id, _)| *id == inside));
        // Three entries, two destinations, latest first.
        assert_eq!(checks.scope_log.count, 3);
        let log: Vec<(&str, i64, ScopeVerdict)> = checks
            .scope_log
            .items
            .iter()
            .map(|l| (l.destination.as_str(), l.entries, l.verdict))
            .collect();
        assert_eq!(
            log,
            vec![
                ("other.test", 1, ScopeVerdict::Unlisted),
                ("10.9.9.9", 2, ScopeVerdict::Out)
            ]
        );
        assert_eq!(checks.scope_log.items[1].last_at, "2026-01-01T10:00:00Z");
    }

    use crate::model::ScopeVerdict;
}
