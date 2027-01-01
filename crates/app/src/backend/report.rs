//! Engagement exports for reporting: a JSON bundle other tools can import, and
//! a Markdown report draft. Both are read-only views over the stored data;
//! screenshots are referenced by download path and SHA-256, not embedded.
//!
//! Two shorter exports are cut from the same data for other readers: a
//! summary of the findings ([`summary_markdown`]), and the time line and
//! targets for the client's defenders ([`defenders_markdown`],
//! [`defenders_csv`]). Neither carries evidence, so neither can carry the
//! original of a redacted item.
//!
//! The time line by ATT&CK technique and the path through the assets
//! (`backend::attack`) are part of the JSON bundle and of the defenders'
//! list.

use serde::Serialize;
use sqlx::SqlitePool;

use super::AppError;
use crate::model::{FixStatus, ItemStatus, ScopeSection, Severity, csv_row};
use crate::taxonomy_data::Kind;
use crate::timeline_api::{AttackPath, ByTechnique, PathStep, TimelineKind};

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
    /// The team's own infrastructure. Only [`json`] writes it: the Markdown
    /// report, the SysReptor export, the summary and the list for the
    /// client's defenders leave it out.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub infrastructure: Vec<ExportInfrastructure>,
    /// The stored credentials, without their secret values: the type has no
    /// field for one. Only [`json`] writes the list; everything written for
    /// the client leaves it out.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub credentials: Vec<ExportCredential>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rules_of_engagement: Option<crate::model::RulesOfEngagement>,
    /// Log entries, evidence and findings by ATT&CK tactic and technique.
    /// Left out when the engagement has no such entry.
    #[serde(skip_serializing_if = "no_activity")]
    pub by_technique: ByTechnique,
    /// The assets in the order they were first touched. Left out when the
    /// engagement has no asset.
    #[serde(skip_serializing_if = "no_path")]
    pub attack_path: AttackPath,
}

fn no_activity(v: &ByTechnique) -> bool {
    v.tactics.is_empty() && v.untagged.count == 0
}

fn no_path(v: &AttackPath) -> bool {
    v.steps.is_empty() && v.untouched.is_empty()
}

#[derive(Serialize)]
pub struct Cleanup {
    pub kind: String,
    pub location: String,
    pub detail: String,
    pub status: String,
    pub note: String,
}

/// A stored credential as the export has it: what it is for and whether it
/// works. The secret value stays in the credential store.
#[derive(Serialize)]
pub struct ExportCredential {
    /// `password`, `hash`, `token`, `key` or `other`.
    pub kind: String,
    pub system: String,
    pub account: String,
    /// The name of the asset it is for.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub asset: Option<String>,
    /// Where it was found.
    pub found: String,
    /// `unknown`, `valid`, `invalid` or `changed`.
    pub status: String,
    pub notes: String,
    pub added_by: String,
    pub created_at: String,
    pub updated_at: String,
}

/// A redirector, domain, C2 server, implant or other piece of the team's
/// own infrastructure.
#[derive(Serialize)]
pub struct ExportInfrastructure {
    pub kind: String,
    pub name: String,
    pub address: String,
    /// `planned`, `active`, `burned` or `retired`.
    pub status: String,
    pub notes: String,
    /// The name of the asset an implant runs on.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub asset: Option<String>,
    pub added_by: String,
    pub created_at: String,
    pub updated_at: String,
}

/// An asset, with the findings and evidence a person linked to it (by id).
#[derive(Serialize)]
pub struct ExportAsset {
    pub name: String,
    pub kind: String,
    pub addresses: Vec<String>,
    pub notes: String,
    /// `in`, `out`, `unlisted` or `unknown`, against the scope rules.
    pub scope: String,
    pub findings: Vec<i64>,
    /// Evidence a person linked to the asset.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub evidence: Vec<i64>,
    /// How many log entries a person linked to the asset.
    #[serde(skip_serializing_if = "is_zero")]
    pub linked_log_entries: i64,
}

fn is_zero(n: &i64) -> bool {
    *n == 0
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
    /// OWASP categories with their names.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub owasp: Vec<Tag>,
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
                // Redacted text for text evidence, a redacted copy for a
                // screenshot; a redaction of the other shape is not applied.
                let red = redactions.get(&r.0).filter(|x| match r.1.as_str() {
                    "screenshot" => x.file_name.is_some(),
                    "file" => false,
                    _ => x.file_name.is_none(),
                });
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
            owasp: super::taxonomy::refs(Kind::Owasp, &tags.owasp),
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
            evidence: a.evidence.iter().map(|v| v.id).collect(),
            linked_log_entries: a.linked_log,
        })
        .collect();

    let infrastructure = super::infrastructure::list(pool, engagement_id)
        .await?
        .into_iter()
        .map(|i| ExportInfrastructure {
            kind: i.kind.key().to_owned(),
            name: i.name,
            address: i.address,
            status: i.status.key().to_owned(),
            notes: i.notes,
            asset: i.asset.map(|a| a.name),
            added_by: i.added_by,
            created_at: i.created_at,
            updated_at: i.updated_at,
        })
        .collect();

    // There is a store only where this RFWT seals its secrets.
    let credentials = if super::credentials::available(pool).await? {
        super::credentials::list(pool, engagement_id)
            .await?
            .into_iter()
            .map(|c| ExportCredential {
                kind: c.kind.key().to_owned(),
                system: c.system,
                account: c.account,
                asset: c.asset.map(|a| a.name),
                found: c.found,
                status: c.status.key().to_owned(),
                notes: c.notes,
                added_by: c.added_by,
                created_at: c.created_at,
                updated_at: c.updated_at,
            })
            .collect()
    } else {
        Vec::new()
    };

    let roe = super::scope::get(pool, engagement_id).await?;
    let rules_of_engagement = (!roe.rules.is_empty() || !roe.entries.is_empty()).then_some(roe);
    let attack =
        super::attack::views(pool, engagement_id, &super::attack::Filter::default()).await?;

    Ok(Export {
        by_technique: attack.by_technique,
        attack_path: attack.path,
        rules_of_engagement,
        cleanup,
        assets,
        infrastructure,
        credentials,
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
        for (label, tags) in [("CWE", &f.cwe), ("ATT&CK", &f.attack), ("OWASP", &f.owasp)] {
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
    // The same two tables the defenders' list has: counts and times only.
    md.push_str(&attack_sections(export));
    if let Some(roe) = &export.rules_of_engagement {
        md.push_str(&super::scope::markdown(roe));
    }
    md
}

/// The label of a stored fix status, or the key itself if it is not known.
fn fix_label(key: &str) -> &str {
    match FixStatus::from_key(key) {
        Some(s) => s.label(),
        None => key,
    }
}

/// Text on one line with nothing Markdown reads as markup at its start.
fn inline(text: &str) -> String {
    text.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// Text on one line with the characters Markdown and HTML act on escaped.
fn plain(text: &str) -> String {
    let mut out = String::new();
    for c in inline(text).chars() {
        if matches!(
            c,
            '\\' | '`' | '*' | '_' | '[' | ']' | '<' | '>' | '#' | '|' | '!' | '&'
        ) {
            out.push('\\');
        }
        out.push(c);
    }
    out
}

/// Text as inline code. A backtick inside would end the code span.
fn code(text: &str) -> String {
    format!("`{}`", inline(text).replace('`', "'"))
}

/// The findings in the form SysReptor's `reptor finding` command reads: a JSON
/// list of `{"status", "data"}` objects, one per finding, with the field
/// names of SysReptor's predefined finding fields (docs/sysreptor.md).
///
/// SysReptor has a summary and a technical description where RFWT has one
/// description and the evidence, so the description goes to `summary` and the
/// text evidence, as fenced blocks, to `description`. Screenshots and files
/// cannot travel in this file; they are named with their SHA-256 so they can
/// be found and uploaded by hand.
pub fn sysreptor_json(export: &Export) -> Result<String, AppError> {
    let findings: Vec<serde_json::Value> = export
        .findings
        .iter()
        .map(|f| {
            let mut details = String::new();
            for e in &f.evidence {
                if !details.is_empty() {
                    details.push_str("\n\n");
                }
                // Titles and file names are typed by people: kept from
                // acting as Markdown in the report field they land in.
                details.push_str(&format!(
                    "**{}**{}\n\n",
                    plain(&e.title),
                    if e.redacted { " (redacted copy)" } else { "" }
                ));
                match e.kind.as_str() {
                    "http" => {
                        details.push_str(&fenced("http", &e.body));
                        if !e.body2.trim().is_empty() {
                            details.push_str("\n\n");
                            details.push_str(&fenced("http", &e.body2));
                        }
                    }
                    "output" => details.push_str(&fenced("text", &e.body)),
                    _ => details.push_str(&format!(
                        "File {}, SHA-256 `{}` (not included; add it in SysReptor).",
                        code(e.file_name.as_deref().unwrap_or("screenshot")),
                        e.sha256
                    )),
                }
            }
            let components: Vec<&str> = f
                .target
                .split(['\n', ','])
                .map(str::trim)
                .filter(|t| !t.is_empty())
                .collect();
            let retest_status = match f.fix_status.as_str() {
                "fixed" => "resolved",
                "partially_fixed" => "partial",
                "risk_accepted" => "accepted",
                _ => "open",
            };
            let mut data = serde_json::json!({
                "title": f.title,
                "cvss": if f.cvss_vector.is_empty() { "n/a" } else { f.cvss_vector.as_str() },
                "severity": f.severity.key(),
                "summary": f.description,
                "description": details,
                "impact": f.impact,
                "recommendation": f.remediation,
                "references": f.references,
                "affected_components": components,
                "retest_notes": f.retest_note,
                "retest_status": retest_status,
            });
            // SysReptor's predefined field is for the 2021 list only.
            if let Some(tag) = f
                .owasp
                .iter()
                .find(|t| t.id.ends_with(":2021") && t.id.starts_with('A'))
                && !tag.id.starts_with("API")
            {
                data["owasp_top10_2021"] = tag.id.replace(':', "_").into();
            }
            serde_json::json!({ "status": "in-progress", "data": data })
        })
        .collect();
    serde_json::to_string_pretty(&findings).map_err(|e| {
        eprintln!("export error: {e}");
        AppError::Internal
    })
}

/// A short summary for someone who will not read the write-ups: the
/// engagement, its dates and scope, the findings counted by severity and by
/// fix status, then one line per finding. No descriptions, notes or evidence.
pub fn summary_markdown(export: &Export) -> String {
    let e = &export.engagement;
    let mut md = String::new();
    let mut line = |s: &str| {
        md.push_str(s);
        md.push('\n');
    };
    line(&format!("# {}: summary of findings", inline(&e.name)));
    line("");
    line(&format!(
        "{} · {} · {} to {} · exported {}",
        inline(&e.client),
        inline(&e.kind),
        e.starts_on,
        e.ends_on,
        export.exported_at
    ));
    line("");

    line("## Scope");
    line("");
    let entries = export
        .rules_of_engagement
        .as_ref()
        .map(|r| r.entries.as_slice())
        .unwrap_or_default();
    let listed = |section: ScopeSection| -> Vec<String> {
        entries
            .iter()
            .filter(|x| x.section == section)
            .map(|x| code(&x.value))
            .collect()
    };
    let (inside, outside) = (listed(ScopeSection::In), listed(ScopeSection::Out));
    if inside.is_empty() && outside.is_empty() && e.scope.is_empty() {
        line("No scope was recorded.");
    }
    if !inside.is_empty() {
        line(&format!("- In scope: {}", inside.join(", ")));
    }
    if !outside.is_empty() {
        line(&format!("- Out of scope: {}", outside.join(", ")));
    }
    // The engagement's own scope lines, from before the Scope page.
    for s in &e.scope {
        line(&format!("- {}", code(s)));
    }
    line("");

    line("## Findings");
    line("");
    if export.findings.is_empty() {
        line("No findings were recorded.");
        return md;
    }
    line(&format!("{} in total.", export.findings.len()));
    line("");
    line("| Severity | Findings |");
    line("|---|---|");
    for s in Severity::ALL {
        let n = export.findings.iter().filter(|f| f.severity == *s).count();
        line(&format!("| {} | {n} |", s.label()));
    }
    line("");
    line("| Fix status | Findings |");
    line("|---|---|");
    for s in FixStatus::ALL {
        let n = export
            .findings
            .iter()
            .filter(|f| f.fix_status == s.key())
            .count();
        line(&format!("| {} | {n} |", s.label()));
    }
    line("");
    line("| # | Severity | Finding | Target | Fix status |");
    line("|---|---|---|---|---|");
    // Most severe first, as `collect` sorted them.
    for (n, f) in export.findings.iter().enumerate() {
        line(&format!(
            "| {} | {} | {} | {} | {} |",
            n + 1,
            f.severity.label(),
            cell(&f.title),
            if f.target.trim().is_empty() {
                "–".to_owned()
            } else {
                cell(&code(&f.target))
            },
            fix_label(&f.fix_status)
        ));
    }
    md
}

/// One thing testing touched, and where RFWT knows it from.
struct Touched {
    target: String,
    /// "Asset web01 (Host)", "Operation log" and so on, joined by "; ".
    from: Vec<String>,
}

/// The targets and addresses testing touched, for the defenders' list: the
/// assets with their addresses, the destinations in the operation log and the
/// targets of findings. Each once, in that order, compared without case.
/// From a finding only its target is used, never its title or text.
fn touched(export: &Export) -> Vec<Touched> {
    let mut out: Vec<Touched> = Vec::new();
    let mut add = |target: &str, from: String| {
        let target = inline(target);
        if target.is_empty() {
            return;
        }
        match out
            .iter_mut()
            .find(|t| t.target.eq_ignore_ascii_case(&target))
        {
            Some(t) if t.from.contains(&from) => {}
            Some(t) => t.from.push(from),
            None => out.push(Touched {
                target,
                from: vec![from],
            }),
        }
    };
    for a in &export.assets {
        let kind = crate::model::AssetKind::from_key(&a.kind).map_or("Asset", |k| k.label());
        let from = format!("Asset {} ({kind})", inline(&a.name));
        if a.addresses.is_empty() {
            add(&a.name, from.clone());
        }
        for address in &a.addresses {
            add(address, from.clone());
        }
    }
    for o in &export.oplog {
        add(&o.destination, "Operation log".to_owned());
    }
    for f in &export.findings {
        add(&f.target, "Finding target".to_owned());
    }
    out
}

/// For the client's defenders: when the testers did what, from where and
/// against what, so alerts can be matched to the test, then every target and
/// address touched. Only the time, source, destination, tool and command of
/// a log entry are given: not its output or note, who ran it, or anything
/// written on a finding.
pub fn defenders_markdown(export: &Export) -> String {
    let e = &export.engagement;
    let mut md = String::new();
    let mut line = |s: &str| {
        md.push_str(s);
        md.push('\n');
    };
    line(&format!("# {}: testing activity", inline(&e.name)));
    line("");
    line(&format!(
        "{} · {} to {} · exported {} · times in UTC",
        inline(&e.client),
        e.starts_on,
        e.ends_on,
        export.exported_at
    ));
    line("");
    line("## Time line");
    line("");
    if export.oplog.is_empty() {
        line("No actions were logged.");
    } else {
        line("| Time (UTC) | Source | Destination | Tool | Command |");
        line("|---|---|---|---|---|");
        for o in &export.oplog {
            line(&format!(
                "| {} | {} | {} | {} | {} |",
                cell(&o.at),
                cell(&o.source),
                cell(&o.destination),
                cell(&o.tool),
                if o.command.trim().is_empty() {
                    String::new()
                } else {
                    cell(&code(&o.command))
                }
            ));
        }
    }
    line("");
    line("## Targets and addresses touched");
    line("");
    let targets = touched(export);
    if targets.is_empty() {
        line("None recorded.");
    } else {
        line("| Target or address | Known from |");
        line("|---|---|");
        for t in &targets {
            line(&format!(
                "| {} | {} |",
                cell(&code(&t.target)),
                cell(&t.from.join("; "))
            ));
        }
    }

    md.push_str(&attack_sections(export));
    md
}

/// The activity by ATT&CK technique and the path through the assets as two
/// Markdown tables, for the defenders' list and the report draft. Each is
/// left out when there is nothing in it. They hold times, counts, technique
/// and asset names and the kind of entry a step is known from: no title, no
/// text and no name of a person.
fn attack_sections(export: &Export) -> String {
    let mut md = String::new();
    let mut line = |s: &str| {
        md.push_str(s);
        md.push('\n');
    };
    let activity = &export.by_technique;
    if !no_activity(activity) {
        line("");
        line("## Activity by ATT&CK technique");
        line("");
        line(
            "Log entries, evidence and findings, counted under the technique recorded on them or \
             on the finding they are linked to. A technique that ATT&CK lists under several \
             tactics appears under each.",
        );
        line("");
        line("| Tactic | Technique | First seen (UTC) | Last seen (UTC) | Entries |");
        line("|---|---|---|---|---|");
        for tactic in &activity.tactics {
            for t in &tactic.techniques {
                line(&format!(
                    "| {} | {} | {} | {} | {} |",
                    cell(&tactic.label),
                    cell(&technique_text(&t.id, &t.name)),
                    cell(&t.first),
                    cell(&t.last),
                    t.count
                ));
            }
        }
        if activity.untagged.count > 0 {
            line(&format!(
                "| – | No technique recorded | {} | {} | {} |",
                cell(&activity.untagged.first),
                cell(&activity.untagged.last),
                activity.untagged.count
            ));
        }
    }

    let path = &export.attack_path;
    if !path.steps.is_empty() {
        line("");
        line("## Path through the assets");
        line("");
        line(
            "The assets in the order they were first touched. This is an order in time: it was \
             not recorded that one asset was used to reach another. \"Ran from\" is inferred \
             from the source of a logged action against the asset, where that source is an \
             address of another asset.",
        );
        line("");
        line("| # | Asset | First touched (UTC) | Known from | Techniques | Ran from (inferred) |");
        line("|---|---|---|---|---|---|");
        for (n, step) in path.steps.iter().enumerate() {
            let techniques: Vec<String> = step
                .techniques
                .iter()
                .map(|t| technique_text(&t.id, &t.name))
                .collect();
            line(&format!(
                "| {} | {} | {} | {} | {} | {} |",
                n + 1,
                cell(&plain(&step.name)),
                cell(&step.first),
                cell(&known_from(step)),
                cell(&techniques.join("; ")),
                cell(&ran_from(step))
            ));
        }
    }
    md
}

/// `T1059.001 PowerShell`, or just the id.
fn technique_text(id: &str, name: &str) -> String {
    if name.is_empty() {
        id.to_owned()
    } else {
        format!("{id} {name}")
    }
}

/// Where the first touch of an asset is known from, for the defenders: the
/// kind of entry and why it counts, never its title, text or author.
fn known_from(step: &PathStep) -> String {
    let what = match step.known_from.kind {
        TimelineKind::Log => "Operation log entry",
        TimelineKind::Evidence => "Evidence",
        TimelineKind::Finding => "Finding",
    };
    format!("{what}: {}", step.basis.sentence(step.known_from.kind))
}

/// The assets that logged actions against this one ran from, with the time
/// of the first such action.
fn ran_from(step: &PathStep) -> String {
    step.from
        .iter()
        .map(|f| format!("{} (log entry at {})", inline(&f.name), f.at))
        .collect::<Vec<_>>()
        .join("; ")
}

/// The defenders' list as CSV: one `Action` row per log entry in time order
/// (with its techniques), one `Target` row per target or address touched,
/// one `Technique` row per tactic and technique, then one `Path` row per
/// asset in the order they were first touched. Cells are written by
/// [`csv_row`], which keeps a spreadsheet from reading one as a formula.
///
/// On a `Technique` row the time is the first use and `Entries` the number
/// of log entries, evidence items and findings under it. On a `Path` row the
/// time is the first touch, `Destination` the asset, and `Source` the assets
/// that logged actions against it ran from, which is inferred.
pub fn defenders_csv(export: &Export) -> String {
    let mut out = csv_row([
        "Record",
        "Time (UTC)",
        "Source",
        "Destination",
        "Tool",
        "Command",
        "Known from",
        "Tactic",
        "Technique",
        "Last seen (UTC)",
        "Entries",
    ]);
    for o in &export.oplog {
        let techniques: Vec<&str> = o.attack.iter().map(|t| t.id.as_str()).collect();
        out.push_str(&csv_row([
            "Action",
            o.at.as_str(),
            &o.source,
            &o.destination,
            &o.tool,
            &o.command,
            "Operation log",
            "",
            &techniques.join("; "),
            "",
            "",
        ]));
    }
    for t in touched(export) {
        out.push_str(&csv_row([
            "Target",
            "",
            "",
            &t.target,
            "",
            "",
            &t.from.join("; "),
            "",
            "",
            "",
            "",
        ]));
    }
    for tactic in &export.by_technique.tactics {
        for t in &tactic.techniques {
            out.push_str(&csv_row([
                "Technique",
                t.first.as_str(),
                "",
                "",
                "",
                "",
                "Log entries, evidence and findings",
                &tactic.label,
                &technique_text(&t.id, &t.name),
                &t.last,
                &t.count.to_string(),
            ]));
        }
    }
    let untagged = &export.by_technique.untagged;
    if untagged.count > 0 {
        out.push_str(&csv_row([
            "Technique",
            untagged.first.as_str(),
            "",
            "",
            "",
            "",
            "Log entries, evidence and findings",
            "",
            "No technique recorded",
            &untagged.last,
            &untagged.count.to_string(),
        ]));
    }
    for step in &export.attack_path.steps {
        let techniques: Vec<String> = step
            .techniques
            .iter()
            .map(|t| technique_text(&t.id, &t.name))
            .collect();
        let from = match ran_from(step) {
            from if from.is_empty() => from,
            from => format!("Inferred: {from}"),
        };
        out.push_str(&csv_row([
            "Path",
            step.first.as_str(),
            &from,
            &inline(&step.name),
            "",
            "",
            &known_from(step),
            "",
            &techniques.join("; "),
            &step.last,
            &step.count.to_string(),
        ]));
    }
    out
}

/// `CWE-79 Improper Neutralization of Input ...`, or just the id.
fn tag_text(tag: &Tag) -> String {
    if tag.name.is_empty() {
        tag.id.clone()
    } else {
        cell(&format!("{} {}", tag.id, tag.name))
    }
}

/// Table cell text: no pipes or line breaks.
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
                owasp: vec![],
                evidence: vec![],
            }],
            checklist: vec![],
            oplog: vec![],
            cleanup: vec![],
            assets: vec![],
            infrastructure: vec![],
            credentials: vec![],
            rules_of_engagement: None,
            by_technique: ByTechnique::default(),
            attack_path: AttackPath::default(),
        };
        let j = json(&export).unwrap();
        assert!(j.contains("\"fix_status\": \"pending_fix\""), "{j}");
        // The same finding as SysReptor's `reptor finding` reads it.
        let s: serde_json::Value = serde_json::from_str(&sysreptor_json(&export).unwrap()).unwrap();
        assert_eq!(s[0]["status"], "in-progress");
        assert_eq!(s[0]["data"]["title"], "XSS");
        assert_eq!(s[0]["data"]["cvss"], "n/a");
        assert_eq!(s[0]["data"]["severity"], "medium");
        assert_eq!(s[0]["data"]["retest_status"], "open");
        assert_eq!(s[0]["data"]["affected_components"][0], "app.example.test");
        assert!(s[0]["data"].get("owasp_top10_2021").is_none());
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

    /// Two findings, two log entries and an asset, with text in every field
    /// the short exports must leave out.
    fn sample() -> Export {
        let finding =
            |id: i64, title: &str, severity: Severity, fix: FixStatus, target: &str| Finding {
                id,
                title: title.into(),
                severity,
                fix_status: fix.key().to_owned(),
                retest_note: "SECRET retest note".into(),
                retested_on: None,
                cvss_vector: String::new(),
                cvss_score: None,
                target: target.into(),
                description: "SECRET description".into(),
                impact: "SECRET impact".into(),
                remediation: "SECRET remediation".into(),
                references: vec!["SECRET reference".into()],
                checklist_ref: None,
                reported_by: "SECRET reporter".into(),
                created_at: "2026-12-01 10:00".into(),
                updated_at: "2026-12-01 10:00".into(),
                assignee: None,
                cwe: vec![],
                attack: vec![],
                owasp: vec![],
                evidence: vec![Evidence {
                    id: 1,
                    kind: "tool".into(),
                    title: "SECRET evidence title".into(),
                    body: "SECRET evidence body".into(),
                    body2: String::new(),
                    file_name: None,
                    download: None,
                    sha256: "ab".repeat(32),
                    added_by: "Tess".into(),
                    added_at: "2026-12-01 10:00".into(),
                    redacted: false,
                    redacted_sha256: None,
                }],
            };
        let entry = |at: &str, destination: &str, command: &str| OplogEntry {
            at: at.into(),
            operator: "SECRET operator".into(),
            source: "10.0.0.5".into(),
            destination: destination.into(),
            user_context: "SECRET context".into(),
            tool: "nmap".into(),
            command: command.into(),
            output: "SECRET output".into(),
            note: "SECRET log note".into(),
            finding_id: Some(1),
            attack: vec![],
        };
        Export {
            format: "rfwt-engagement/1",
            exported_at: "2026-12-05T00:00:00Z".into(),
            engagement: Engagement {
                id: 1,
                name: "Acme web".into(),
                client: "Acme".into(),
                kind: "Web".into(),
                starts_on: "2026-12-01".into(),
                ends_on: "2026-12-05".into(),
                status: "active".into(),
                scope: vec!["*.acme.test".into()],
            },
            findings: vec![
                finding(
                    1,
                    "SQL injection",
                    Severity::High,
                    FixStatus::PendingFix,
                    "app.acme.test",
                ),
                finding(
                    2,
                    "Verbose | errors",
                    Severity::Low,
                    FixStatus::Fixed,
                    "APP.acme.test",
                ),
                finding(3, "Old TLS", Severity::Low, FixStatus::PendingFix, ""),
            ],
            checklist: vec![],
            oplog: vec![
                entry("2026-12-01T09:00:00Z", "10.0.0.9", "=cmd|' /C calc'!A0"),
                entry(
                    "2026-12-01T09:30:00Z",
                    "app.acme.test",
                    "nmap -sV app.acme.test",
                ),
            ],
            cleanup: vec![],
            assets: vec![ExportAsset {
                name: "web01".into(),
                kind: "host".into(),
                addresses: vec!["10.0.0.9".into(), "web01.acme.test".into()],
                notes: "SECRET asset notes".into(),
                scope: "in".into(),
                findings: vec![1],
                evidence: vec![],
                linked_log_entries: 0,
            }],
            infrastructure: vec![ExportInfrastructure {
                kind: "redirector".into(),
                name: "SECRET edge".into(),
                address: "203.0.113.77".into(),
                status: "burned".into(),
                notes: "SECRET infrastructure notes".into(),
                asset: Some("web01".into()),
                added_by: "Tester".into(),
                created_at: "2026-12-01T08:00:00Z".into(),
                updated_at: "2026-12-01T08:30:00Z".into(),
            }],
            credentials: vec![ExportCredential {
                kind: "password".into(),
                system: "SECRET dc01.acme.test".into(),
                account: "SECRET svc_backup".into(),
                asset: Some("web01".into()),
                found: "SECRET file share".into(),
                status: "valid".into(),
                notes: "SECRET credential notes".into(),
                added_by: "Tester".into(),
                created_at: "2026-12-01T09:00:00Z".into(),
                updated_at: "2026-12-01T09:30:00Z".into(),
            }],
            rules_of_engagement: None,
            by_technique: ByTechnique::default(),
            attack_path: AttackPath::default(),
        }
    }

    #[test]
    fn credentials_are_in_the_json_without_a_secret_and_in_nothing_written_for_the_client() {
        let export = sample();
        let j: serde_json::Value = serde_json::from_str(&json(&export).unwrap()).unwrap();
        let entry = &j["credentials"][0];
        assert_eq!(entry["system"], "SECRET dc01.acme.test");
        assert_eq!(entry["account"], "SECRET svc_backup");
        assert_eq!(entry["status"], "valid");
        assert_eq!(entry["asset"], "web01");
        // An entry has exactly these fields; none can hold a secret value.
        let mut fields: Vec<&str> = entry
            .as_object()
            .unwrap()
            .keys()
            .map(String::as_str)
            .collect();
        fields.sort_unstable();
        assert_eq!(
            fields,
            [
                "account",
                "added_by",
                "asset",
                "created_at",
                "found",
                "kind",
                "notes",
                "status",
                "system",
                "updated_at"
            ]
        );

        for (what, text) in [
            ("Markdown report", markdown(&export)),
            ("SysReptor export", sysreptor_json(&export).unwrap()),
            ("summary", summary_markdown(&export)),
            ("defenders list", defenders_markdown(&export)),
            ("defenders CSV", defenders_csv(&export)),
        ] {
            for own in [
                "dc01.acme.test",
                "svc_backup",
                "file share",
                "credential notes",
            ] {
                assert!(!text.contains(own), "{own} is in the {what}:\n{text}");
            }
        }

        // Without any, the key is left out, as before.
        let mut none = sample();
        none.credentials.clear();
        assert!(!json(&none).unwrap().contains("\"credentials\""));
    }

    #[test]
    fn infrastructure_is_in_the_json_and_in_nothing_written_for_the_client() {
        let export = sample();
        let j: serde_json::Value = serde_json::from_str(&json(&export).unwrap()).unwrap();
        assert_eq!(j["infrastructure"][0]["name"], "SECRET edge");
        assert_eq!(j["infrastructure"][0]["address"], "203.0.113.77");
        assert_eq!(j["infrastructure"][0]["status"], "burned");
        assert_eq!(j["infrastructure"][0]["asset"], "web01");

        for (what, text) in [
            ("Markdown report", markdown(&export)),
            ("SysReptor export", sysreptor_json(&export).unwrap()),
            ("summary", summary_markdown(&export)),
            ("defenders list", defenders_markdown(&export)),
            ("defenders CSV", defenders_csv(&export)),
        ] {
            for own in ["203.0.113.77", "SECRET edge", "infrastructure notes"] {
                assert!(!text.contains(own), "{own} is in the {what}:\n{text}");
            }
        }

        // Without any, the key is left out, as before.
        let mut none = sample();
        none.infrastructure.clear();
        assert!(!json(&none).unwrap().contains("\"infrastructure\""));
    }

    #[test]
    fn summary_counts_and_lists_findings_without_their_text() {
        let md = summary_markdown(&sample());
        assert!(md.starts_with("# Acme web: summary of findings\n"), "{md}");
        assert!(md.contains("Acme · Web · 2026-12-01 to 2026-12-05"), "{md}");
        assert!(md.contains("- `*.acme.test`"), "{md}");
        assert!(md.contains("3 in total."), "{md}");
        for row in [
            "| Critical | 0 |",
            "| High | 1 |",
            "| Low | 2 |",
            "| Pending fix | 2 |",
            "| Fixed | 1 |",
            "| Risk accepted | 0 |",
            "| 1 | High | SQL injection | `app.acme.test` | Pending fix |",
            "| 2 | Low | Verbose \\| errors | `APP.acme.test` | Fixed |",
            "| 3 | Low | Old TLS | – | Pending fix |",
        ] {
            assert!(md.contains(row), "{row} missing from:\n{md}");
        }
        assert!(!md.contains("SECRET"), "{md}");

        let mut none = sample();
        none.findings.clear();
        none.engagement.scope.clear();
        let md = summary_markdown(&none);
        assert!(md.contains("No scope was recorded."), "{md}");
        assert!(md.contains("No findings were recorded."), "{md}");
    }

    #[test]
    fn defenders_list_has_the_time_line_and_targets_and_nothing_internal() {
        let export = sample();
        let md = defenders_markdown(&export);
        assert!(md.starts_with("# Acme web: testing activity\n"), "{md}");
        for row in [
            "| Time (UTC) | Source | Destination | Tool | Command |",
            "| 2026-12-01T09:30:00Z | 10.0.0.5 | app.acme.test | nmap | `nmap -sV app.acme.test` |",
            // The asset's address and the log's destination are one target.
            "| `10.0.0.9` | Asset web01 (Host); Operation log |",
            "| `web01.acme.test` | Asset web01 (Host) |",
            // Two findings on the same host, written in different case.
            "| `app.acme.test` | Operation log; Finding target |",
        ] {
            assert!(md.contains(row), "{row} missing from:\n{md}");
        }
        assert_eq!(md.matches("app.acme.test` |").count(), 2, "{md}");

        let csv = defenders_csv(&export);
        let rows: Vec<&str> = csv.split("\r\n").collect();
        assert_eq!(
            rows[0],
            "Record,Time (UTC),Source,Destination,Tool,Command,Known from,Tactic,Technique,Last seen (UTC),Entries"
        );
        // A command that a spreadsheet would run is kept as text.
        assert_eq!(
            rows[1],
            "Action,2026-12-01T09:00:00Z,10.0.0.5,10.0.0.9,nmap,'=cmd|' /C calc'!A0,Operation log,,,,"
        );
        assert_eq!(
            rows[3],
            "Target,,,10.0.0.9,,,Asset web01 (Host); Operation log,,,,"
        );
        assert_eq!(rows.len(), 1 + 2 + 3 + 1, "{csv}");

        for text in [&md, &csv] {
            assert!(!text.contains("SECRET"), "{text}");
            assert!(
                !text.contains("SQL injection"),
                "finding titles stay out: {text}"
            );
        }
    }
}
