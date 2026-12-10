//! Engagement exports for reporting: a JSON bundle other tools can import, and
//! a Markdown report draft. Both are read-only views over the stored data;
//! screenshots are referenced by download path and SHA-256, not embedded.

use serde::Serialize;
use sqlx::SqlitePool;

use super::AppError;
use crate::model::{FixStatus, ItemStatus, Severity};
use crate::taxonomy_data::Kind;

#[derive(Serialize)]
pub struct Export {
    /// Format version, bumped when fields change meaning.
    pub format: &'static str,
    pub exported_at: String,
    pub engagement: Engagement,
    pub findings: Vec<Finding>,
    pub checklist: Vec<ChecklistItem>,
    pub oplog: Vec<OplogEntry>,
    pub cleanup: Vec<Cleanup>,
    /* assets */
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub assets: Vec<ExportAsset>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rules_of_engagement: Option<crate::model::RulesOfEngagement>,
}

#[derive(Serialize)]
pub struct Cleanup {
    pub kind: String,
    pub location: String,
    pub detail: String,
    pub status: String,
    pub note: String,
}

/// An asset, with the findings a person linked to it (by id).
#[derive(Serialize)]
pub struct ExportAsset {
    pub name: String,
    pub kind: String,
    pub addresses: Vec<String>,
    pub notes: String,
    /// `in`, `out`, `unlisted` or `unknown`, against the scope rules.
    pub scope: String,
    pub findings: Vec<i64>,
}

#[derive(Serialize)]
pub struct Engagement {
    pub id: i64,
    pub name: String,
    pub client: String,
    pub kind: String,
    pub starts_on: String,
    pub ends_on: String,
    pub status: String,
    pub scope: Vec<String>,
}

#[derive(Serialize)]
pub struct Finding {
    pub id: i64,
    pub title: String,
    #[serde(serialize_with = "severity_key")]
    pub severity: Severity,
    pub fix_status: String,
    pub retest_note: String,
    pub retested_on: Option<String>,
    pub cvss_vector: String,
    pub cvss_score: Option<f64>,
    pub target: String,
    pub description: String,
    pub impact: String,
    pub remediation: String,
    pub references: Vec<String>,
    pub checklist_ref: Option<String>,
    pub reported_by: String,
    pub created_at: String,
    pub updated_at: String,
    /// Who the finding is assigned to; left out when nobody.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub assignee: Option<AssigneeRef>,
    /// Structured CWE ids with their names (`references` stays free text).
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub cwe: Vec<Tag>,
    /// MITRE ATT&CK technique ids with their names.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub attack: Vec<Tag>,
    pub evidence: Vec<Evidence>,
}

pub use super::taxonomy::Ref as Tag;

#[derive(Serialize)]
pub struct AssigneeRef {
    pub username: String,
    pub display_name: String,
}

#[derive(Serialize)]
pub struct Evidence {
    pub id: i64,
    pub kind: String,
    pub title: String,
    /// Request (HTTP) or tool output; empty for screenshots.
    pub body: String,
    /// Response (HTTP only).
    pub body2: String,
    pub file_name: Option<String>,
    /// Path to fetch a screenshot with the same session.
    pub download: Option<String>,
    /// SHA-256 of the original, also when a redacted copy is exported.
    pub sha256: String,
    pub added_by: String,
    pub added_at: String,
    /// A redacted copy exists, and `body`/`body2` are that copy.
    #[serde(skip_serializing_if = "is_false")]
    pub redacted: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub redacted_sha256: Option<String>,
}

fn is_false(v: &bool) -> bool {
    !*v
}

#[derive(Serialize)]
pub struct ChecklistItem {
    pub item_ref: String,
    pub category: String,
    pub title: String,
    #[serde(serialize_with = "status_key")]
    pub status: ItemStatus,
    pub note: String,
    pub evidence: Vec<Evidence>,
}

#[derive(Serialize)]
pub struct OplogEntry {
    pub at: String,
    pub operator: String,
    pub source: String,
    pub destination: String,
    pub user_context: String,
    pub tool: String,
    pub command: String,
    pub output: String,
    pub note: String,
    pub finding_id: Option<i64>,
    /// MITRE ATT&CK techniques of the action.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub attack: Vec<Tag>,
}

/// id, kind, title, body, body2, original_name, sha256, added_by, created_at, finding_id, item_id
type EvidenceRow = (
    i64,
    String,
    String,
    String,
    String,
    Option<String>,
    String,
    String,
    String,
    Option<i64>,
    Option<i64>,
);

/// Everything on one engagement that a report is written from.
pub async fn collect(pool: &SqlitePool, engagement_id: i64) -> Result<Export, AppError> {
    let (id, name, client, kind, starts_on, ends_on, status, scope): (
        i64,
        String,
        String,
        String,
        String,
        String,
        String,
        String,
    ) = sqlx::query_as(
        "SELECT id, name, client, kind, starts_on, ends_on, status, scope FROM engagements WHERE id = ?",
    )
    .bind(engagement_id)
    .fetch_one(pool)
    .await?;
    let (exported_at,): (String,) = sqlx::query_as("SELECT strftime('%Y-%m-%dT%H:%M:%SZ', 'now')")
        .fetch_one(pool)
        .await?;

    let evidence: Vec<EvidenceRow> = sqlx::query_as(
        "SELECT v.id, v.kind, v.title, v.body, v.body2, v.original_name, v.sha256, u.display_name,
                v.created_at, l.finding_id, l.checklist_item_id
         FROM evidence_links l
         JOIN evidence v ON v.id = l.evidence_id
         JOIN users u ON u.id = v.created_by
         WHERE v.engagement_id = ?1
         ORDER BY l.id",
    )
    .bind(engagement_id)
    .fetch_all(pool)
    .await?;
    // Exports carry the redacted text wherever a redaction exists, for every
    // caller; the original stays out of reports, JSON and the API.
    let redactions = super::redaction::for_engagement(pool, engagement_id).await?;
    let evidence_for = |owner: &dyn Fn(Option<i64>, Option<i64>) -> bool| -> Vec<Evidence> {
        evidence
            .iter()
            .filter(|r| owner(r.9, r.10))
            .map(|r| {
                let red = redactions.get(&r.0);
                Evidence {
                    id: r.0,
                    kind: r.1.clone(),
                    title: r.2.clone(),
                    body: red.map_or_else(|| r.3.clone(), |x| x.body.clone()),
                    body2: red.map_or_else(|| r.4.clone(), |x| x.body2.clone()),
                    file_name: r.5.clone(),
                    download: matches!(r.1.as_str(), "screenshot" | "file")
                        .then(|| format!("/files/{}/download", r.0)),
                    sha256: r.6.clone(),
                    added_by: r.7.clone(),
                    added_at: r.8.clone(),
                    redacted: red.is_some(),
                    redacted_sha256: red.map(|x| x.redacted_sha256.clone()),
                }
            })
            .collect()
    };

    #[allow(clippy::type_complexity)]
    let rows: Vec<(
        i64,
        String,
        String,
        String,
        String,
        Option<String>,
        String,
        String,
        String,
        String,
        String,
        String,
        Option<String>,
        String,
        String,
        String,
    )> = sqlx::query_as(
        "SELECT f.id, f.title, f.severity, f.fix_status, f.retest_note, f.retested_on,
                f.cvss_vector, f.target, f.description, f.impact,
                f.remediation, f.refs, f.checklist_ref, u.display_name, f.created_at, f.updated_at
         FROM findings f JOIN users u ON u.id = f.created_by
         WHERE f.engagement_id = ? ORDER BY f.id",
    )
    .bind(engagement_id)
    .fetch_all(pool)
    .await?;
    let assignees = super::assignee::by_finding(pool, engagement_id).await?;
    let mut finding_tags = super::taxonomy::finding_map(pool, engagement_id).await?;
    let mut findings = Vec::with_capacity(rows.len());
    for r in rows {
        let fid = r.0;
        let tags = finding_tags.remove(&fid).unwrap_or_default();
        let fix_status = FixStatus::from_key(&r.3).ok_or(AppError::Internal)?;
        findings.push(Finding {
            id: fid,
            title: r.1,
            severity: Severity::from_key(&r.2).ok_or(AppError::Internal)?,
            fix_status: fix_status.key().to_owned(),
            retest_note: r.4,
            retested_on: r.5,
            cvss_score: (!r.6.is_empty())
                .then(|| crate::cvss::parse(&r.6).ok().map(|c| c.score))
                .flatten(),
            cvss_vector: r.6,
            target: r.7,
            description: r.8,
            impact: r.9,
            remediation: r.10,
            references: lines(&r.11),
            checklist_ref: r.12,
            reported_by: r.13,
            created_at: r.14,
            updated_at: r.15,
            assignee: assignees.get(&fid).map(|a| AssigneeRef {
                username: a.username.clone(),
                display_name: a.display_name.clone(),
            }),
            cwe: super::taxonomy::refs(Kind::Cwe, &tags.cwe),
            attack: super::taxonomy::refs(Kind::Attack, &tags.attack),
            evidence: evidence_for(&|f, _| f == Some(fid)),
        });
    }
    // Most severe first, as a report lists them (Severity::ALL runs critical to info).
    let rank = |s: Severity| Severity::ALL.iter().position(|x| *x == s);
    findings.sort_by(|a, b| {
        rank(a.severity)
            .cmp(&rank(b.severity))
            .then(a.id.cmp(&b.id))
    });

    let items: Vec<(i64, String, String, String, String, String)> = sqlx::query_as(
        "SELECT id, ref, category, title, status, note FROM checklist_items
         WHERE engagement_id = ? ORDER BY position",
    )
    .bind(engagement_id)
    .fetch_all(pool)
    .await?;
    let mut checklist = Vec::with_capacity(items.len());
    for (iid, item_ref, category, title, status, note) in items {
        checklist.push(ChecklistItem {
            item_ref,
            category,
            title,
            status: ItemStatus::from_key(&status).ok_or(AppError::Internal)?,
            note,
            evidence: evidence_for(&|_, i| i == Some(iid)),
        });
    }

    let mut oplog_tags = super::taxonomy::oplog_map(pool, engagement_id).await?;
    let oplog = super::oplog::list(pool, engagement_id)
        .await?
        .into_iter()
        .map(|e| OplogEntry {
            attack: super::taxonomy::refs(
                Kind::Attack,
                &oplog_tags.remove(&e.id).unwrap_or_default().attack,
            ),
            at: e.at,
            operator: e.operator,
            source: e.source,
            destination: e.destination,
            user_context: e.user_context,
            tool: e.tool,
            command: e.command,
            output: e.output,
            note: e.note,
            finding_id: e.finding.map(|(id, _)| id),
        })
        .collect();

    let cleanup = super::cleanup::list(pool, engagement_id)
        .await?
        .into_iter()
        .map(|c| Cleanup {
            kind: c.kind.key().to_owned(),
            location: c.location,
            detail: c.detail,
            status: c.status.key().to_owned(),
            note: c.note,
        })
        .collect();

    let assets = super::assets::list(pool, engagement_id)
        .await?
        .into_iter()
        .map(|a| ExportAsset {
            name: a.name,
            kind: a.kind.key().to_owned(),
            addresses: a.addresses,
            notes: a.notes,
            scope: a.scope.key().to_owned(),
            findings: a.findings.iter().map(|f| f.id).collect(),
        })
        .collect();

    let roe = super::scope::get(pool, engagement_id).await?;
    let rules_of_engagement = (!roe.rules.is_empty() || !roe.entries.is_empty()).then_some(roe);

    Ok(Export {
        rules_of_engagement,
        cleanup,
        assets,
        format: "rfwt-engagement/1",
        exported_at,
        engagement: Engagement {
            id,
            name,
            client,
            kind,
            starts_on,
            ends_on,
            status,
            scope: lines(&scope),
        },
        findings,
        checklist,
        oplog,
    })
}

// Enums are exported by their storage keys ("high", "no-issue").
fn severity_key<S: serde::Serializer>(v: &Severity, s: S) -> Result<S::Ok, S::Error> {
    s.serialize_str(v.key())
}

fn status_key<S: serde::Serializer>(v: &ItemStatus, s: S) -> Result<S::Ok, S::Error> {
    s.serialize_str(v.key())
}

fn lines(text: &str) -> Vec<String> {
    text.lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .map(str::to_owned)
        .collect()
}

/// The JSON bundle.
pub fn json(export: &Export) -> Result<String, AppError> {
    serde_json::to_string_pretty(export).map_err(|e| {
        eprintln!("export error: {e}");
        AppError::Internal
    })
}

/// A Markdown report draft: summary, findings with their write-ups and
/// evidence, and checklist coverage. Meant to be pasted into a report
/// template and edited, not delivered as is.
pub fn markdown(export: &Export) -> String {
    let e = &export.engagement;
    let mut md = String::new();
    let mut line = |s: &str| {
        md.push_str(s);
        md.push('\n');
    };
    line(&format!("# {}", e.name));
    line("");
    line(&format!(
        "{} · {} · {} to {} · exported {}",
        e.client, e.kind, e.starts_on, e.ends_on, export.exported_at
    ));
    line("");
    line("> Draft generated by RFWT. Review every section before delivery.");
    line("");
    if !e.scope.is_empty() {
        line("## Scope");
        line("");
        for s in &e.scope {
            line(&format!("- `{}`", s.replace('`', "'")));
        }
        line("");
    }

    line("## Summary of findings");
    line("");
    if export.findings.is_empty() {
        line("No findings were recorded.");
    } else {
        line("| # | Finding | Severity | Status | Score |");
        line("|---|---|---|---|---|");
        for (n, f) in export.findings.iter().enumerate() {
            let status_label = match FixStatus::from_key(&f.fix_status) {
                Some(s) => s.label(),
                None => f.fix_status.as_str(),
            };
            let score_cell = match (f.cvss_score, crate::cvss::parse(&f.cvss_vector).ok()) {
                (Some(s), Some(p)) => format!("{s:.1} ({})", p.short_label()),
                (Some(s), None) => format!("{s:.1}"),
                (None, _) => "–".to_owned(),
            };
            line(&format!(
                "| {} | {} | {} | {} | {} |",
                n + 1,
                cell(&f.title),
                f.severity.label(),
                status_label,
                score_cell
            ));
        }
    }
    line("");

    for (n, f) in export.findings.iter().enumerate() {
        line(&format!("## {}. {}", n + 1, f.title));
        line("");
        line(&format!("- **Severity:** {}", f.severity.label()));
        let status_label = match FixStatus::from_key(&f.fix_status) {
            Some(s) => s.label(),
            None => f.fix_status.as_str(),
        };
        match &f.retested_on {
            Some(d) => line(&format!("- **Fix status:** {status_label} (retested {d})")),
            None => line(&format!("- **Fix status:** {status_label}")),
        }
        if let Some(a) = &f.assignee {
            line(&format!("- **Assignee:** {}", cell(&a.display_name)));
        }
        if !f.retest_note.trim().is_empty() {
            line(&format!(
                "- **Retest note:** {}",
                cell(f.retest_note.trim())
            ));
        }
        if let Some(score) = f.cvss_score {
            match crate::cvss::parse(&f.cvss_vector) {
                Ok(p) if p.owasp.is_some() => {
                    let o = p.owasp.unwrap();
                    line(&format!(
                        "- **{}:** {} — Likelihood {:.3} ({}), Impact {:.3} ({}) (`{}`)",
                        p.label(),
                        o.overall.label(),
                        o.likelihood,
                        o.likelihood_band.label(),
                        o.impact,
                        o.impact_band.label(),
                        f.cvss_vector
                    ));
                }
                Ok(p) => line(&format!(
                    "- **{}:** {score:.1} (`{}`)",
                    p.label(),
                    f.cvss_vector
                )),
                Err(_) => line(&format!("- **Score:** {score:.1} (`{}`)", f.cvss_vector)),
            }
        }
        if !f.target.is_empty() {
            line(&format!("- **Affected:** `{}`", f.target.replace('`', "'")));
        }
        if let Some(r) = &f.checklist_ref {
            line(&format!("- **Checklist:** {r}"));
        }
        for (label, tags) in [("CWE", &f.cwe), ("ATT&CK", &f.attack)] {
            if !tags.is_empty() {
                let list: Vec<String> = tags.iter().map(tag_text).collect();
                line(&format!("- **{label}:** {}", list.join("; ")));
            }
        }
        line("");
        for (heading, text) in [
            ("Description", &f.description),
            ("Impact", &f.impact),
            ("Remediation", &f.remediation),
        ] {
            line(&format!("### {heading}"));
            line("");
            line(if text.trim().is_empty() {
                "_Not written yet._"
            } else {
                text.trim()
            });
            line("");
        }
        if !f.references.is_empty() {
            line("### References");
            line("");
            for r in &f.references {
                line(&format!("- {r}"));
            }
            line("");
        }
        if !f.evidence.is_empty() {
            line("### Evidence");
            line("");
            for v in &f.evidence {
                let short = v.sha256.get(..12).unwrap_or(&v.sha256);
                match v.kind.as_str() {
                    "screenshot" => line(&format!(
                        "- Screenshot: {} (`{}`, sha256 `{short}…`)",
                        v.title,
                        v.file_name.as_deref().unwrap_or("image")
                    )),
                    "file" => line(&format!(
                        "- File: {} (`{}`, sha256 `{short}…`)",
                        v.title,
                        v.file_name.as_deref().unwrap_or("file")
                    )),
                    "http" => {
                        line(&format!("**{}** ({})", v.title, hashes(v)));
                        line("");
                        line(&fenced("http", &v.body));
                        if !v.body2.trim().is_empty() {
                            line(&fenced("http", &v.body2));
                        }
                    }
                    _ => {
                        line(&format!("**{}** ({})", v.title, hashes(v)));
                        line("");
                        line(&fenced("text", &v.body));
                    }
                }
                line("");
            }
        }
    }

    if !export.checklist.is_empty() {
        line("## Test coverage");
        line("");
        line("| Ref | Check | Result |");
        line("|---|---|---|");
        for i in &export.checklist {
            line(&format!(
                "| {} | {} | {} |",
                cell(&i.item_ref),
                cell(&i.title),
                i.status.label()
            ));
        }
        line("");
    }
    if !export.cleanup.is_empty() {
        md.push_str("\n## Cleanup\n\n| Status | Kind | Where | What |\n|---|---|---|---|\n");
        for c in &export.cleanup {
            let status = crate::model::CleanupStatus::from_key(&c.status).map_or("", |s| s.label());
            md.push_str(&format!(
                "| {status} | {} | {} | {} |\n",
                c.kind,
                cell(&c.location),
                cell(&c.detail)
            ));
        }
    }
    if !export.assets.is_empty() {
        md.push_str("\n## Assets\n\n| Name | Kind | Addresses | Scope | Findings |\n|---|---|---|---|---|\n");
        for a in &export.assets {
            let kind = crate::model::AssetKind::from_key(&a.kind).map_or("", |k| k.label());
            let scope = crate::model::AssetScope::from_key(&a.scope).map_or("", |s| s.label());
            // The numbers of the findings in this report.
            let findings: Vec<String> = a
                .findings
                .iter()
                .filter_map(|id| export.findings.iter().position(|f| f.id == *id))
                .map(|n| (n + 1).to_string())
                .collect();
            md.push_str(&format!(
                "| {} | {kind} | {} | {scope} | {} |\n",
                cell(&a.name),
                cell(&a.addresses.join(", ")),
                findings.join(", ")
            ));
        }
    }
    if let Some(roe) = &export.rules_of_engagement {
        md.push_str(&super::scope::markdown(roe));
    }
    md
}

/// Table cell text: no pipes or line breaks.
/// `CWE-79 Improper Neutralization of Input ...`, or just the id.
fn tag_text(tag: &Tag) -> String {
    if tag.name.is_empty() {
        tag.id.clone()
    } else {
        cell(&format!("{} {}", tag.id, tag.name))
    }
}

fn cell(text: &str) -> String {
    text.replace('|', "\\|").replace(['\r', '\n'], " ")
}

/// The hashes of an evidence item for a report line. A redacted copy says so
/// and gives both, so a reader can tell it is not the captured original.
fn hashes(v: &Evidence) -> String {
    let short = |h: &str| h.get(..12).unwrap_or(h).to_owned();
    match &v.redacted_sha256 {
        Some(red) => format!(
            "redacted copy, sha256 `{}…`; original sha256 `{}…`",
            short(red),
            short(&v.sha256)
        ),
        None => format!("sha256 `{}…`", short(&v.sha256)),
    }
}

/// A code block whose fence is longer than any backtick run inside it.
fn fenced(lang: &str, body: &str) -> String {
    let mut longest = 0;
    let mut run = 0;
    for c in body.chars() {
        run = if c == '`' { run + 1 } else { 0 };
        longest = longest.max(run);
    }
    let fence = "`".repeat((longest + 1).max(3));
    format!("{fence}{lang}\n{}\n{fence}", body.trim_end())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fences_outlast_backticks_in_the_body() {
        assert_eq!(fenced("text", "a ``` b"), "````text\na ``` b\n````");
        assert_eq!(fenced("http", "GET /"), "```http\nGET /\n```");
    }

    #[test]
    fn table_cells_stay_on_one_row() {
        assert_eq!(cell("a|b\nc"), "a\\|b c");
    }

    #[test]
    fn export_includes_fix_status_in_json_and_markdown() {
        let export = Export {
            format: "rfwt.export/v1",
            exported_at: "2026-12-05 00:00".into(),
            engagement: Engagement {
                id: 1,
                name: "Test".into(),
                client: "Acme".into(),
                kind: "Web".into(),
                starts_on: "2026-12-01".into(),
                ends_on: "2026-12-05".into(),
                status: "active".into(),
                scope: vec![],
            },
            findings: vec![Finding {
                id: 1,
                title: "XSS".into(),
                severity: Severity::Medium,
                fix_status: FixStatus::PendingFix.key().to_owned(),
                retest_note: String::new(),
                retested_on: None,
                cvss_vector: String::new(),
                cvss_score: None,
                target: "app.example.test".into(),
                description: String::new(),
                impact: String::new(),
                remediation: String::new(),
                references: vec![],
                checklist_ref: None,
                reported_by: "Tester".into(),
                created_at: "2026-12-01 10:00".into(),
                updated_at: "2026-12-01 10:00".into(),
                assignee: Some(AssigneeRef {
                    username: "tess".into(),
                    display_name: "Tess".into(),
                }),
                cwe: super::super::taxonomy::refs(Kind::Cwe, &["CWE-79".to_owned()]),
                attack: vec![],
                evidence: vec![],
            }],
            checklist: vec![],
            oplog: vec![],
            cleanup: vec![],
            assets: vec![],
            rules_of_engagement: None,
        };
        let j = json(&export).unwrap();
        assert!(j.contains("\"fix_status\": \"pending_fix\""), "{j}");
        let md = markdown(&export);
        assert!(
            md.contains("| # | Finding | Severity | Status | Score |"),
            "{md}"
        );
        assert!(md.contains("| 1 | XSS | Medium | Pending fix |"), "{md}");
        assert!(md.contains("- **Fix status:** Pending fix"), "{md}");
        assert!(md.contains("- **Assignee:** Tess"), "{md}");
        assert!(j.contains("\"assignee\""), "{j}");
        assert!(j.contains("\"username\": \"tess\""), "{j}");
        assert!(
            md.contains("- **CWE:** CWE-79 Improper Neutralization"),
            "{md}"
        );
        assert!(j.contains("\"id\": \"CWE-79\""), "{j}");
        assert!(!j.contains("\"attack\""), "empty lists are left out: {j}");
    }
}
