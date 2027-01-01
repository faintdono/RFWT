//! Domain operations backing both the REST API (`/api/v1/*`) and the MCP
//! server (`/mcp`). Every function enforces token engagement scoping and
//! read/write permissions before touching SQLite.

use serde::{Deserialize, Serialize};
use sqlx::SqlitePool;

use super::{
    AppError, activity, files, limit, oplog, report, required, tokens::AuthenticatedToken,
};
use crate::model::{
    ActivityEntry, ChecklistEntry, ChecklistTemplate, CredentialSourceKind, EngagementStatus,
    Evidence, EvidenceKind, EvidenceOwner, Finding, FindingSummary, FindingTemplate, FixStatus,
    ItemStatus, OplogEntry, Severity,
};

#[derive(Debug, Serialize)]
pub struct TokenInfo {
    pub ok: bool,
    pub token_name: String,
    pub scope: &'static str,
    pub engagement_id: Option<i64>,
}

#[derive(Debug, Serialize)]
pub struct ApiEngagementSummary {
    pub id: i64,
    pub name: String,
    pub client: String,
    pub kind: String,
    pub starts_on: String,
    pub ends_on: String,
    pub status: String,
    pub finding_count: i64,
}

#[derive(Debug, Serialize)]
pub struct ApiEngagementDetail {
    pub id: i64,
    pub name: String,
    pub client: String,
    pub kind: String,
    pub starts_on: String,
    pub ends_on: String,
    pub status: String,
    pub scope: Vec<String>,
    pub finding_count: i64,
    pub checklist_total: i64,
    pub checklist_tested: i64,
}

#[derive(Deserialize)]
pub struct CreateFindingInput {
    pub title: String,
    pub severity: String,
    #[serde(default)]
    pub target: String,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub impact: String,
    #[serde(default)]
    pub remediation: String,
    #[serde(default)]
    pub refs: String,
    #[serde(default)]
    pub cvss_vector: String,
    #[serde(default)]
    pub checklist_ref: String,
    /// CWE ids, for example `CWE-79`.
    #[serde(default)]
    pub cwe: Vec<String>,
    /// MITRE ATT&CK technique ids, for example `T1059.001`.
    #[serde(default)]
    pub attack: Vec<String>,
    /// OWASP categories, for example `A01:2021` or `API1:2023`.
    #[serde(default)]
    pub owasp: Vec<String>,
}

#[derive(Deserialize, Default)]
pub struct UpdateFindingInput {
    pub title: Option<String>,
    pub severity: Option<String>,
    pub target: Option<String>,
    pub description: Option<String>,
    pub impact: Option<String>,
    pub remediation: Option<String>,
    pub refs: Option<String>,
    pub cvss_vector: Option<String>,
    pub checklist_ref: Option<String>,
    /// Replaces the finding's CWE ids when present.
    pub cwe: Option<Vec<String>>,
    /// Replaces the finding's ATT&CK technique ids when present.
    pub attack: Option<Vec<String>>,
    /// Replaces the finding's OWASP categories when present.
    pub owasp: Option<Vec<String>>,
    /// The `revision` the caller last read. When present, the update is
    /// refused if the finding's text or its CWE, ATT&CK or OWASP ids changed
    /// since, so nobody's edit is overwritten unseen. Without it the update
    /// is applied as before.
    pub revision: Option<String>,
}

#[derive(Deserialize)]
pub struct AddEvidenceInput {
    pub kind: String,
    pub title: String,
    pub body: String,
    #[serde(default)]
    pub body2: String,
}

#[derive(Deserialize, Default)]
pub struct UpdateChecklistItemInput {
    pub status: Option<String>,
    pub note: Option<String>,
}

#[derive(Deserialize)]
pub struct AddCleanupInput {
    pub kind: String,
    pub location: String,
    pub detail: String,
    #[serde(default)]
    pub note: String,
}

#[derive(Deserialize)]
pub struct UpdateCleanupInput {
    pub status: String,
    #[serde(default)]
    pub note: String,
}

#[derive(Deserialize)]
pub struct AddOplogInput {
    #[serde(default)]
    pub at: String,
    #[serde(default)]
    pub source: String,
    #[serde(default)]
    pub destination: String,
    #[serde(default)]
    pub user_context: String,
    #[serde(default)]
    pub tool: String,
    pub command: String,
    #[serde(default)]
    pub output: String,
    #[serde(default)]
    pub note: String,
    pub finding_id: Option<i64>,
    /// MITRE ATT&CK technique ids, for example `T1059.001`.
    #[serde(default)]
    pub attack: Vec<String>,
}

/// A finding with its CWE and ATT&CK ids, as the API returns it.
#[derive(Debug, Serialize)]
pub struct ApiFinding {
    #[serde(flatten)]
    pub finding: Finding,
    pub cwe: Vec<super::taxonomy::Ref>,
    pub attack: Vec<super::taxonomy::Ref>,
    /// OWASP categories; left out when the finding has none.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub owasp: Vec<super::taxonomy::Ref>,
}

/// An operation log entry with its ATT&CK techniques, as the API returns it.
#[derive(Debug, Serialize)]
pub struct ApiOplogEntry {
    #[serde(flatten)]
    pub entry: OplogEntry,
    pub attack: Vec<super::taxonomy::Ref>,
}

pub fn token_info(token: &AuthenticatedToken) -> TokenInfo {
    TokenInfo {
        ok: true,
        token_name: token.name.clone(),
        scope: token.scope.key(),
        engagement_id: token.engagement_id,
    }
}

pub async fn list_engagements(
    pool: &SqlitePool,
    token: &AuthenticatedToken,
) -> Result<Vec<ApiEngagementSummary>, AppError> {
    #[allow(clippy::type_complexity)]
    let rows: Vec<(i64, String, String, String, String, String, String, i64)> = if let Some(eid) =
        token.engagement_id
    {
        sqlx::query_as(
            "SELECT e.id, e.name, e.client, e.kind, e.starts_on, e.ends_on, e.status,
                        (SELECT COUNT(*) FROM findings f WHERE f.engagement_id = e.id)
                 FROM engagements e
                 WHERE e.id = ? AND e.deleted_at IS NULL
                 ORDER BY e.id DESC",
        )
        .bind(eid)
        .fetch_all(pool)
        .await?
    } else {
        sqlx::query_as(
                "SELECT e.id, e.name, e.client, e.kind, e.starts_on, e.ends_on, e.status,
                        (SELECT COUNT(*) FROM findings f WHERE f.engagement_id = e.id)
                 FROM engagements e
                 WHERE e.deleted_at IS NULL
                 ORDER BY CASE e.status WHEN 'active' THEN 0 WHEN 'reporting' THEN 1 ELSE 2 END, e.id DESC",
            )
            .fetch_all(pool)
            .await?
    };

    Ok(rows
        .into_iter()
        .map(
            |(id, name, client, kind, starts_on, ends_on, status, finding_count)| {
                ApiEngagementSummary {
                    id,
                    name,
                    client,
                    kind,
                    starts_on,
                    ends_on,
                    status: EngagementStatus::from_key(&status)
                        .map_or(status, |s| s.key().to_owned()),
                    finding_count,
                }
            },
        )
        .collect())
}

pub async fn get_engagement(
    pool: &SqlitePool,
    token: &AuthenticatedToken,
    engagement_id: i64,
) -> Result<ApiEngagementDetail, AppError> {
    token.require_engagement(engagement_id)?;
    #[allow(clippy::type_complexity)]
    let (id, name, client, kind, starts_on, ends_on, status, scope, finding_count, checklist_total, checklist_tested): (
        i64,
        String,
        String,
        String,
        String,
        String,
        String,
        String,
        i64,
        i64,
        i64,
    ) = sqlx::query_as(
        "SELECT e.id, e.name, e.client, e.kind, e.starts_on, e.ends_on, e.status, e.scope,
                (SELECT COUNT(*) FROM findings f WHERE f.engagement_id = e.id),
                (SELECT COUNT(*) FROM checklist_items c WHERE c.engagement_id = e.id),
                (SELECT COUNT(*) FROM checklist_items c WHERE c.engagement_id = e.id AND c.status != 'not-started')
         FROM engagements e
         WHERE e.id = ? AND e.deleted_at IS NULL",
    )
    .bind(engagement_id)
    .fetch_one(pool)
    .await?;

    let scope = scope
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .map(str::to_owned)
        .collect();

    Ok(ApiEngagementDetail {
        id,
        name,
        client,
        kind,
        starts_on,
        ends_on,
        status,
        scope,
        finding_count,
        checklist_total,
        checklist_tested,
    })
}

pub async fn list_findings(
    pool: &SqlitePool,
    token: &AuthenticatedToken,
    engagement_id: i64,
    query: Option<&str>,
    severity: Option<&str>,
) -> Result<Vec<FindingSummary>, AppError> {
    token.require_engagement(engagement_id)?;
    ensure_engagement_exists(pool, engagement_id).await?;

    let severity_filter = match severity.map(str::trim).filter(|s| !s.is_empty()) {
        Some(s) => Some(
            Severity::from_key(&s.to_ascii_lowercase())
                .ok_or_else(|| AppError::invalid("Unknown severity."))?
                .key(),
        ),
        None => None,
    };

    #[allow(clippy::type_complexity)]
    let rows: Vec<(
        i64,
        String,
        String,
        String,
        String,
        Option<String>,
        i64,
        String,
        String,
        String,
    )> = sqlx::query_as(
        "SELECT f.id, f.title, f.severity, f.fix_status, f.target, f.checklist_ref,
                (SELECT COUNT(*) FROM evidence_links l WHERE l.finding_id = f.id),
                f.updated_at, f.cvss_vector, f.description
         FROM findings f
         WHERE f.engagement_id = ?
         ORDER BY f.id DESC",
    )
    .bind(engagement_id)
    .fetch_all(pool)
    .await?;

    let q = query
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty());

    let mut out = Vec::new();
    for (
        id,
        title,
        sev_key,
        fix_key,
        target,
        checklist_ref,
        evidence_count,
        updated_at,
        cvss_vector,
        description,
    ) in rows
    {
        let sev = Severity::from_key(&sev_key).ok_or(AppError::Internal)?;
        let fix_status = FixStatus::from_key(&fix_key).ok_or(AppError::Internal)?;
        if let Some(want) = severity_filter
            && sev.key() != want
        {
            continue;
        }
        if let Some(ref needle) = q {
            let hay_hit = title.to_ascii_lowercase().contains(needle)
                || target.to_ascii_lowercase().contains(needle)
                || description.to_ascii_lowercase().contains(needle)
                || checklist_ref
                    .as_deref()
                    .is_some_and(|r| r.to_ascii_lowercase().contains(needle));
            if !hay_hit {
                continue;
            }
        }
        out.push(FindingSummary {
            id,
            title,
            severity: sev,
            fix_status,
            target,
            checklist_ref,
            evidence_count,
            updated_at,
            cvss_vector,
        });
    }
    Ok(out)
}

pub async fn get_finding(
    pool: &SqlitePool,
    token: &AuthenticatedToken,
    engagement_id: i64,
    finding_id: i64,
) -> Result<ApiFinding, AppError> {
    use crate::taxonomy_data::Kind;
    let finding = load_finding(pool, token, engagement_id, finding_id).await?;
    let tags = super::taxonomy::finding_tags(pool, finding_id).await?;
    Ok(ApiFinding {
        finding,
        cwe: super::taxonomy::refs(Kind::Cwe, &tags.cwe),
        attack: super::taxonomy::refs(Kind::Attack, &tags.attack),
        owasp: super::taxonomy::refs(Kind::Owasp, &tags.owasp),
    })
}

async fn load_finding(
    pool: &SqlitePool,
    token: &AuthenticatedToken,
    engagement_id: i64,
    finding_id: i64,
) -> Result<Finding, AppError> {
    token.require_engagement(engagement_id)?;
    #[allow(clippy::type_complexity)]
    let (
        id,
        title,
        severity,
        target,
        description,
        impact,
        remediation,
        refs,
        cvss_vector,
        checklist_ref,
        checklist_title,
        created_by,
        created_at,
        updated_at,
    ): (
        i64,
        String,
        String,
        String,
        String,
        String,
        String,
        String,
        String,
        Option<String>,
        Option<String>,
        String,
        String,
        String,
    ) = sqlx::query_as(
        "SELECT f.id, f.title, f.severity, f.target, f.description, f.impact, f.remediation,
                f.refs, f.cvss_vector, f.checklist_ref, c.title, u.display_name, f.created_at, f.updated_at
         FROM findings f
         JOIN users u ON u.id = f.created_by
         LEFT JOIN checklist_items c ON c.engagement_id = f.engagement_id AND c.ref = f.checklist_ref
         WHERE f.id = ? AND f.engagement_id = ?",
    )
    .bind(finding_id)
    .bind(engagement_id)
    .fetch_one(pool)
    .await?;

    let (fix_status, retest_note, retested_on): (String, String, Option<String>) =
        sqlx::query_as("SELECT fix_status, retest_note, retested_on FROM findings WHERE id = ?")
            .bind(finding_id)
            .fetch_one(pool)
            .await?;

    #[allow(clippy::type_complexity)]
    let ev_rows: Vec<(
        i64,
        String,
        String,
        String,
        String,
        Option<String>,
        String,
        String,
        String,
    )> = sqlx::query_as(
        "SELECT v.id, v.kind, v.title, v.body, v.body2, v.original_name, v.sha256, u.display_name, v.created_at
         FROM evidence v JOIN users u ON u.id = v.created_by
         JOIN evidence_links l ON l.evidence_id = v.id
         WHERE l.finding_id = ?
         ORDER BY l.id",
    )
    .bind(finding_id)
    .fetch_all(pool)
    .await?;

    let mut evidence = Vec::with_capacity(ev_rows.len());
    for (eid, kind, etitle, body, body2, original_name, sha256, e_by, e_at) in ev_rows {
        evidence.push(Evidence {
            id: eid,
            kind: EvidenceKind::from_key(&kind).ok_or(AppError::Internal)?,
            title: etitle,
            body,
            body2,
            original_name,
            sha256,
            created_by: e_by,
            created_at: e_at,
            links: Vec::new(),
            redacted: false,
            redaction: None,
        });
    }
    let ids: Vec<i64> = evidence.iter().map(|e| e.id).collect();
    let mut links = super::evidence::links_of(pool, &ids).await?;
    for e in &mut evidence {
        e.links = links.remove(&e.id).unwrap_or_default();
    }
    super::redaction::overlay(pool, &mut evidence).await?;

    let revision = super::findings::revision(pool, id).await?;
    Ok(Finding {
        revision,
        id,
        title,
        severity: Severity::from_key(&severity).ok_or(AppError::Internal)?,
        fix_status: FixStatus::from_key(&fix_status).ok_or(AppError::Internal)?,
        retest_note,
        retested_on,
        target,
        description,
        impact,
        remediation,
        refs,
        cvss_vector,
        checklist_ref,
        checklist_title,
        created_by,
        created_at,
        updated_at,
        evidence,
        handoff: None,
    })
}

pub async fn create_finding(
    pool: &SqlitePool,
    token: &AuthenticatedToken,
    engagement_id: i64,
    input: CreateFindingInput,
) -> Result<ApiFinding, AppError> {
    token.require_engagement(engagement_id)?;
    token.require_write()?;
    super::auth::ensure_open(pool, engagement_id).await?;
    ensure_engagement_exists(pool, engagement_id).await?;

    let title = required("Title", &input.title, 300)?;
    let severity =
        Severity::from_key(&input.severity.trim().to_ascii_lowercase()).ok_or_else(|| {
            AppError::invalid("Unknown severity (use critical, high, medium, low, or info).")
        })?;
    let target = limit("Target", input.target.trim(), 2_000)?;
    let description = limit("Description", &input.description, 100_000)?;
    let impact = limit("Impact", &input.impact, 50_000)?;
    let remediation = limit("Remediation", &input.remediation, 50_000)?;
    let refs = limit("References", input.refs.trim(), 10_000)?;
    let cvss_vector = normalize_cvss(&input.cvss_vector)?;
    let checklist_ref = resolve_checklist_ref(pool, engagement_id, &input.checklist_ref).await?;
    let tags = crate::model::Taxonomy {
        cwe: super::taxonomy::clean(crate::taxonomy_data::Kind::Cwe, &input.cwe)?,
        attack: super::taxonomy::clean(crate::taxonomy_data::Kind::Attack, &input.attack)?,
        owasp: super::taxonomy::clean(crate::taxonomy_data::Kind::Owasp, &input.owasp)?,
    };

    let (finding_id,): (i64,) = sqlx::query_as(
        "INSERT INTO findings (engagement_id, title, severity, target, description, impact, remediation,
                               refs, cvss_vector, checklist_ref, created_by)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) RETURNING id",
    )
    .bind(engagement_id)
    .bind(&title)
    .bind(severity.key())
    .bind(&target)
    .bind(&description)
    .bind(&impact)
    .bind(&remediation)
    .bind(&refs)
    .bind(&cvss_vector)
    .bind(&checklist_ref)
    .bind(token.creator_user_id)
    .fetch_one(pool)
    .await?;

    let actor = token.actor_user();
    activity::record(
        pool,
        engagement_id,
        &actor,
        "finding.created",
        format!("Created finding \"{title}\""),
    )
    .await?;
    super::taxonomy::set_finding(pool, engagement_id, finding_id, &actor, &tags).await?;

    get_finding(pool, token, engagement_id, finding_id).await
}

pub async fn update_finding(
    pool: &SqlitePool,
    token: &AuthenticatedToken,
    engagement_id: i64,
    finding_id: i64,
    input: UpdateFindingInput,
) -> Result<ApiFinding, AppError> {
    token.require_engagement(engagement_id)?;
    token.require_write()?;
    super::auth::ensure_open(pool, engagement_id).await?;
    let existing = load_finding(pool, token, engagement_id, finding_id).await?;
    super::auth::ensure_local(pool, super::auth::Owned::Finding, finding_id).await?;
    let new_tags = match (&input.cwe, &input.attack, &input.owasp) {
        (None, None, None) => None,
        (cwe, attack, owasp) => {
            let have = super::taxonomy::finding_tags(pool, finding_id).await?;
            Some(crate::model::Taxonomy {
                cwe: match cwe {
                    Some(ids) => super::taxonomy::clean(crate::taxonomy_data::Kind::Cwe, ids)?,
                    None => have.cwe,
                },
                attack: match attack {
                    Some(ids) => super::taxonomy::clean(crate::taxonomy_data::Kind::Attack, ids)?,
                    None => have.attack,
                },
                owasp: match owasp {
                    Some(ids) => super::taxonomy::clean(crate::taxonomy_data::Kind::Owasp, ids)?,
                    None => have.owasp,
                },
            })
        }
    };

    let title = match input.title {
        Some(v) => required("Title", &v, 300)?,
        None => existing.title,
    };
    let severity = match input.severity {
        Some(v) => Severity::from_key(&v.trim().to_ascii_lowercase())
            .ok_or_else(|| AppError::invalid("Unknown severity."))?,
        None => existing.severity,
    };
    let target = match input.target {
        Some(v) => limit("Target", v.trim(), 2_000)?,
        None => existing.target,
    };
    let description = match input.description {
        Some(v) => limit("Description", &v, 100_000)?,
        None => existing.description,
    };
    let impact = match input.impact {
        Some(v) => limit("Impact", &v, 50_000)?,
        None => existing.impact,
    };
    let remediation = match input.remediation {
        Some(v) => limit("Remediation", &v, 50_000)?,
        None => existing.remediation,
    };
    let refs = match input.refs {
        Some(v) => limit("References", v.trim(), 10_000)?,
        None => existing.refs,
    };
    let cvss_vector = match input.cvss_vector {
        Some(v) => normalize_cvss(&v)?,
        None => existing.cvss_vector,
    };
    let checklist_ref = match input.checklist_ref {
        Some(v) => resolve_checklist_ref(pool, engagement_id, &v).await?,
        None => existing.checklist_ref,
    };

    // IMMEDIATE: nobody can save between the comparison and the update.
    let mut tx = pool.begin_with("BEGIN IMMEDIATE").await?;
    if let Some(expected) = &input.revision
        && super::findings::revision(&mut *tx, finding_id).await? != *expected
    {
        return Err(AppError::invalid(
            "Someone else changed this finding since you read it. Read it again, then send \
             your change with the new revision.",
        ));
    }
    sqlx::query(
        "UPDATE findings SET title = ?, severity = ?, target = ?, description = ?, impact = ?,
                remediation = ?, refs = ?, cvss_vector = ?, checklist_ref = ?,
                updated_at = strftime('%Y-%m-%d %H:%M', 'now')
         WHERE id = ? AND engagement_id = ?",
    )
    .bind(&title)
    .bind(severity.key())
    .bind(&target)
    .bind(&description)
    .bind(&impact)
    .bind(&remediation)
    .bind(&refs)
    .bind(&cvss_vector)
    .bind(&checklist_ref)
    .bind(finding_id)
    .bind(engagement_id)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;

    let actor = token.actor_user();
    activity::record(
        pool,
        engagement_id,
        &actor,
        "finding.updated",
        format!("Updated finding \"{title}\""),
    )
    .await?;
    if let Some(tags) = new_tags {
        super::taxonomy::set_finding(pool, engagement_id, finding_id, &actor, &tags).await?;
    }

    get_finding(pool, token, engagement_id, finding_id).await
}

pub async fn add_text_evidence(
    pool: &SqlitePool,
    token: &AuthenticatedToken,
    engagement_id: i64,
    owner: EvidenceOwner,
    input: AddEvidenceInput,
) -> Result<Evidence, AppError> {
    token.require_engagement(engagement_id)?;
    token.require_write()?;
    super::auth::ensure_open(pool, engagement_id).await?;

    if files::owner_engagement(pool, owner).await? != engagement_id {
        return Err(AppError::NotFound);
    }

    let kind = EvidenceKind::from_key(&input.kind.trim().to_ascii_lowercase())
        .ok_or_else(|| AppError::invalid("Unknown evidence kind (use http or output)."))?;
    if kind.has_file() {
        return Err(AppError::invalid(
            "Upload screenshots and files with POST /api/v1/engagements/{id}/findings/{finding_id}/files.",
        ));
    }
    let title = required("Title", &input.title, 300)?;
    let body = limit("Content", &input.body, 1_000_000)?;
    let body2 = match kind {
        EvidenceKind::Http => limit("Response", &input.body2, 1_000_000)?,
        _ => String::new(),
    };
    if body.trim().is_empty() {
        return Err(AppError::invalid("Content is required."));
    }

    // Same rules as the web forms: identical content is linked, not stored twice.
    let saved = super::evidence::add_text(
        pool,
        engagement_id,
        owner,
        kind,
        &title,
        &body,
        &body2,
        token.creator_user_id,
    )
    .await?;
    let owner_label = activity::owner_label(pool, owner).await?;
    let summary = activity::describe_evidence(kind.key(), &title, &owner_label, &saved.sha256);
    let (action, verb) = if saved.reused {
        ("evidence.linked", "Linked existing")
    } else {
        ("evidence.added", "Added")
    };

    let actor = token.actor_user();
    activity::record(
        pool,
        engagement_id,
        &actor,
        action,
        format!("{verb} {summary}"),
    )
    .await?;

    let links = super::evidence::links_of(pool, &[saved.id])
        .await?
        .remove(&saved.id)
        .unwrap_or_default();
    Ok(Evidence {
        id: saved.id,
        kind,
        title,
        body,
        body2,
        original_name: None,
        sha256: saved.sha256,
        created_by: actor.display_name,
        created_at: saved.created_at,
        links,
        redacted: false,
        redaction: None,
    })
}

/// Stores an uploaded file as evidence on a finding, with the same rules as
/// the web upload form.
#[allow(clippy::too_many_arguments)]
pub async fn add_file_evidence(
    pool: &SqlitePool,
    files_dir: &std::path::Path,
    token: &AuthenticatedToken,
    engagement_id: i64,
    owner: EvidenceOwner,
    title: &str,
    original_name: &str,
    bytes: &[u8],
) -> Result<serde_json::Value, AppError> {
    token.require_engagement(engagement_id)?;
    token.require_write()?;
    super::auth::ensure_open(pool, engagement_id).await?;
    if files::owner_engagement(pool, owner).await? != engagement_id {
        return Err(AppError::NotFound);
    }
    let (kind, saved) = files::store_upload(
        pool,
        files_dir,
        engagement_id,
        owner,
        token.creator_user_id,
        title,
        original_name,
        bytes,
    )
    .await?;
    let owner_label = activity::owner_label(pool, owner).await?;
    let summary =
        activity::describe_evidence(kind.key(), title.trim(), &owner_label, &saved.sha256);
    let (action, verb) = if saved.reused {
        ("evidence.linked", "Linked existing")
    } else {
        ("evidence.added", "Uploaded")
    };
    activity::record(
        pool,
        engagement_id,
        &token.actor_user(),
        action,
        format!("{verb} {summary}"),
    )
    .await?;
    Ok(serde_json::json!({
        "id": saved.id,
        "kind": kind.key(),
        "sha256": saved.sha256,
        "reused": saved.reused,
    }))
}

pub async fn get_checklist(
    pool: &SqlitePool,
    token: &AuthenticatedToken,
    engagement_id: i64,
) -> Result<Vec<ChecklistEntry>, AppError> {
    token.require_engagement(engagement_id)?;
    ensure_engagement_exists(pool, engagement_id).await?;

    #[allow(clippy::type_complexity)]
    let rows: Vec<(
        i64,
        String,
        String,
        String,
        String,
        String,
        String,
        Option<String>,
        Option<String>,
        i64,
        i64,
        i64,
    )> = sqlx::query_as(
        "SELECT i.id, i.source, i.ref, i.category, i.title, i.status, i.note,
                u.display_name, i.updated_at,
                (SELECT COUNT(*) FROM findings f WHERE f.engagement_id = i.engagement_id AND f.checklist_ref = i.ref),
                (SELECT COUNT(*) FROM checklist_comments c WHERE c.item_id = i.id),
                (SELECT COUNT(DISTINCT l.evidence_id) FROM evidence_links l WHERE l.checklist_item_id = i.id
                    OR l.finding_id IN (SELECT f.id FROM findings f WHERE f.engagement_id = i.engagement_id AND f.checklist_ref = i.ref))
         FROM checklist_items i
         LEFT JOIN users u ON u.id = i.updated_by
         WHERE i.engagement_id = ?
         ORDER BY i.position, i.id",
    )
    .bind(engagement_id)
    .fetch_all(pool)
    .await?;

    let mut out = Vec::with_capacity(rows.len());
    for (
        id,
        source,
        item_ref,
        category,
        title,
        status,
        note,
        updated_by,
        updated_at,
        finding_count,
        comment_count,
        evidence_count,
    ) in rows
    {
        out.push(ChecklistEntry {
            id,
            source,
            item_ref,
            category,
            title,
            status: ItemStatus::from_key(&status).ok_or(AppError::Internal)?,
            note,
            updated_by,
            updated_at,
            finding_count,
            comment_count,
            evidence_count,
        });
    }
    Ok(out)
}

pub async fn update_checklist_item(
    pool: &SqlitePool,
    token: &AuthenticatedToken,
    engagement_id: i64,
    item_id: i64,
    input: UpdateChecklistItemInput,
) -> Result<(), AppError> {
    token.require_engagement(engagement_id)?;
    token.require_write()?;
    super::auth::ensure_open(pool, engagement_id).await?;

    let (item_ref, current_status, current_note): (String, String, String) = sqlx::query_as(
        "SELECT ref, status, note FROM checklist_items WHERE id = ? AND engagement_id = ?",
    )
    .bind(item_id)
    .bind(engagement_id)
    .fetch_one(pool)
    .await?;

    let new_status = match input.status {
        Some(s) => ItemStatus::from_key(&s.trim().to_ascii_lowercase()).ok_or_else(|| {
            AppError::invalid("Unknown status (use not-started, no-issue, finding, or n-a).")
        })?,
        None => ItemStatus::from_key(&current_status).ok_or(AppError::Internal)?,
    };
    let new_note = match input.note {
        Some(n) => limit("Note", n.trim(), 10_000)?,
        None => current_note,
    };

    sqlx::query(
        "UPDATE checklist_items
         SET status = ?, note = ?, updated_by = ?, updated_at = strftime('%Y-%m-%d %H:%M', 'now')
         WHERE id = ? AND engagement_id = ?",
    )
    .bind(new_status.key())
    .bind(&new_note)
    .bind(token.creator_user_id)
    .bind(item_id)
    .bind(engagement_id)
    .execute(pool)
    .await?;

    let actor = token.actor_user();
    activity::record(
        pool,
        engagement_id,
        &actor,
        "checklist.updated",
        format!("Updated checklist item {item_ref} ({})", new_status.label()),
    )
    .await?;
    Ok(())
}

pub async fn list_oplog(
    pool: &SqlitePool,
    token: &AuthenticatedToken,
    engagement_id: i64,
) -> Result<Vec<ApiOplogEntry>, AppError> {
    token.require_engagement(engagement_id)?;
    ensure_engagement_exists(pool, engagement_id).await?;
    let mut tags = super::taxonomy::oplog_map(pool, engagement_id).await?;
    Ok(oplog::list(pool, engagement_id)
        .await?
        .into_iter()
        .map(|entry| {
            let ids = tags.remove(&entry.id).unwrap_or_default();
            ApiOplogEntry {
                attack: super::taxonomy::refs(crate::taxonomy_data::Kind::Attack, &ids.attack),
                entry,
            }
        })
        .collect())
}

pub async fn list_cleanup(
    pool: &SqlitePool,
    token: &AuthenticatedToken,
    engagement_id: i64,
) -> Result<Vec<crate::model::CleanupItem>, AppError> {
    token.require_engagement(engagement_id)?;
    ensure_engagement_exists(pool, engagement_id).await?;
    super::cleanup::list(pool, engagement_id).await
}

// Scope ----------------------------------------------------------------

pub async fn get_scope(
    pool: &SqlitePool,
    token: &AuthenticatedToken,
    engagement_id: i64,
) -> Result<crate::model::RulesOfEngagement, AppError> {
    token.require_engagement(engagement_id)?;
    ensure_engagement_exists(pool, engagement_id).await?;
    super::scope::get(pool, engagement_id).await
}

async fn writable(
    pool: &SqlitePool,
    token: &AuthenticatedToken,
    engagement_id: i64,
) -> Result<(), AppError> {
    token.require_engagement(engagement_id)?;
    token.require_write()?;
    super::auth::ensure_open(pool, engagement_id).await?;
    ensure_engagement_exists(pool, engagement_id).await
}

pub async fn add_cleanup(
    pool: &SqlitePool,
    token: &AuthenticatedToken,
    engagement_id: i64,
    input: AddCleanupInput,
) -> Result<i64, AppError> {
    writable(pool, token, engagement_id).await?;
    super::cleanup::add(
        pool,
        engagement_id,
        &token.actor_user(),
        &input.kind,
        &input.location,
        &input.detail,
        &input.note,
    )
    .await
}

pub async fn update_cleanup(
    pool: &SqlitePool,
    token: &AuthenticatedToken,
    engagement_id: i64,
    item_id: i64,
    input: UpdateCleanupInput,
) -> Result<(), AppError> {
    writable(pool, token, engagement_id).await?;
    super::cleanup::set_status(
        pool,
        engagement_id,
        &token.actor_user(),
        item_id,
        &input.status,
        &input.note,
    )
    .await
}

pub async fn add_oplog_entry(
    pool: &SqlitePool,
    token: &AuthenticatedToken,
    engagement_id: i64,
    input: AddOplogInput,
) -> Result<i64, AppError> {
    token.require_engagement(engagement_id)?;
    token.require_write()?;
    super::auth::ensure_open(pool, engagement_id).await?;
    ensure_engagement_exists(pool, engagement_id).await?;

    let at = oplog::utc_time(&input.at)?;
    let tags = crate::model::Taxonomy {
        attack: super::taxonomy::clean(crate::taxonomy_data::Kind::Attack, &input.attack)?,
        ..Default::default()
    };
    if let Some(fid) = input.finding_id {
        let found: Option<(i64,)> =
            sqlx::query_as("SELECT id FROM findings WHERE id = ? AND engagement_id = ?")
                .bind(fid)
                .bind(engagement_id)
                .fetch_optional(pool)
                .await?;
        if found.is_none() {
            return Err(AppError::invalid("That finding is not on this engagement."));
        }
    }
    let destination = limit("Destination", input.destination.trim(), 500)?;
    let actor = token.actor_user();

    let (id,): (i64,) = sqlx::query_as(
        "INSERT INTO oplog_entries (engagement_id, at, operator_id, operator, source, destination,
                                    user_context, tool, command, output, note, finding_id)
         VALUES (?, COALESCE(?, strftime('%Y-%m-%dT%H:%M:%SZ', 'now')), ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
         RETURNING id",
    )
    .bind(engagement_id)
    .bind(at)
    .bind(actor.id)
    .bind(&actor.display_name)
    .bind(limit("Source", input.source.trim(), 500)?)
    .bind(&destination)
    .bind(limit("User context", input.user_context.trim(), 200)?)
    .bind(limit("Tool", input.tool.trim(), 100)?)
    .bind(required("Command", &input.command, 20_000)?)
    .bind(limit("Output", &input.output, 500_000)?)
    .bind(limit("Note", input.note.trim(), 5_000)?)
    .bind(input.finding_id)
    .fetch_one(pool)
    .await?;

    let target = if destination.is_empty() {
        String::new()
    } else {
        format!(" against {destination}")
    };
    activity::record(
        pool,
        engagement_id,
        &actor,
        "oplog.added",
        format!("Logged an action{target}"),
    )
    .await?;
    super::taxonomy::set_oplog(pool, engagement_id, id, &actor, &tags).await?;
    Ok(id)
}

/// A C2 log to read into the operation log (see `docs/c2-import.md`).
#[derive(Deserialize)]
pub struct ImportC2Input {
    /// `cobalt-strike`, `sliver` or `mythic`.
    pub tool: String,
    #[serde(default)]
    pub file_name: String,
    /// The log file's text.
    pub content: String,
    /// The year of a Cobalt Strike log, whose lines carry none.
    pub year: Option<i32>,
    /// False (the default) only says what would be added.
    #[serde(default)]
    pub apply: bool,
}

/// Previews or imports a C2 log, with the rights adding a log entry needs.
pub async fn import_c2(
    pool: &SqlitePool,
    token: &AuthenticatedToken,
    engagement_id: i64,
    input: ImportC2Input,
) -> Result<crate::model::C2Summary, AppError> {
    writable(pool, token, engagement_id).await?;
    let upload = super::c2::Upload {
        tool: &input.tool,
        file_name: &input.file_name,
        content: input.content.as_bytes(),
        year: input.year,
    };
    super::c2::import(
        pool,
        engagement_id,
        &token.actor_user(),
        upload,
        input.apply,
    )
    .await
}

pub async fn list_activity(
    pool: &SqlitePool,
    token: &AuthenticatedToken,
    engagement_id: i64,
    limit_count: Option<i64>,
) -> Result<Vec<ActivityEntry>, AppError> {
    token.require_engagement(engagement_id)?;
    ensure_engagement_exists(pool, engagement_id).await?;
    let lim = limit_count.unwrap_or(50).clamp(1, 500);
    activity::list(pool, engagement_id, None, lim).await
}

/// Where a token fetches an evidence file.
fn api_file_path(engagement_id: i64, evidence_id: &str) -> String {
    format!("/api/v1/engagements/{engagement_id}/evidence/{evidence_id}/file")
}

/// (stored name, type, original name) of one evidence file, for the server to
/// send. Logged like a download from the web interface.
pub async fn evidence_file(
    pool: &SqlitePool,
    token: &AuthenticatedToken,
    engagement_id: i64,
    evidence_id: i64,
) -> Result<(String, String, Option<String>), AppError> {
    token.require_engagement(engagement_id)?;
    ensure_engagement_exists(pool, engagement_id).await?;
    let row: Option<(Option<String>, Option<String>, Option<String>)> = sqlx::query_as(
        "SELECT file_name, mime, original_name FROM evidence WHERE id = ? AND engagement_id = ?",
    )
    .bind(evidence_id)
    .bind(engagement_id)
    .fetch_optional(pool)
    .await?;
    let Some((Some(mut file_name), Some(mut mime), mut original)) = row else {
        return Err(AppError::NotFound);
    };
    // A token always gets the redacted copy of a screenshot that has one.
    if let Some((copy, copy_mime)) = super::redaction::shown_file(pool, evidence_id).await? {
        file_name = copy;
        mime = copy_mime;
        original = original.map(|name| format!("{name}.redacted.png"));
    }
    let label = activity::evidence_label(pool, evidence_id).await?;
    activity::record(
        pool,
        engagement_id,
        &token.actor_user(),
        "evidence.downloaded",
        format!("Downloaded {label}"),
    )
    .await?;
    Ok((file_name, mime, original))
}

pub async fn export_engagement_json(
    pool: &SqlitePool,
    token: &AuthenticatedToken,
    engagement_id: i64,
) -> Result<report::Export, AppError> {
    token.require_engagement(engagement_id)?;
    let mut data = report::collect(pool, engagement_id).await?;
    // The web paths need a signed-in browser; point a token at its own.
    let findings = data.findings.iter_mut().flat_map(|f| &mut f.evidence);
    let checklist = data.checklist.iter_mut().flat_map(|c| &mut c.evidence);
    for e in findings.chain(checklist) {
        if let Some(path) = &e.download {
            let id = path.split('/').nth(2).unwrap_or_default();
            e.download = Some(api_file_path(engagement_id, id));
        }
    }
    let actor = token.actor_user();
    activity::record(
        pool,
        engagement_id,
        &actor,
        "export.json",
        "Exported the engagement via API (JSON)",
    )
    .await?;
    Ok(data)
}

/// The findings for SysReptor's `reptor finding` (see `report::sysreptor_json`).
pub async fn export_engagement_sysreptor(
    pool: &SqlitePool,
    token: &AuthenticatedToken,
    engagement_id: i64,
) -> Result<String, AppError> {
    token.require_engagement(engagement_id)?;
    let data = report::collect(pool, engagement_id).await?;
    activity::record(
        pool,
        engagement_id,
        &token.actor_user(),
        "export.sysreptor",
        "Exported the findings for SysReptor via API (JSON)",
    )
    .await?;
    report::sysreptor_json(&data)
}

pub async fn export_engagement_markdown(
    pool: &SqlitePool,
    token: &AuthenticatedToken,
    engagement_id: i64,
) -> Result<String, AppError> {
    token.require_engagement(engagement_id)?;
    let data = report::collect(pool, engagement_id).await?;
    let actor = token.actor_user();
    activity::record(
        pool,
        engagement_id,
        &actor,
        "export.report",
        "Exported a report draft via API (Markdown)",
    )
    .await?;
    Ok(report::markdown(&data))
}

pub async fn list_finding_library(pool: &SqlitePool) -> Result<Vec<FindingTemplate>, AppError> {
    #[allow(clippy::type_complexity)]
    let rows: Vec<(i64, String, String, String, String, String, String, String)> = sqlx::query_as(
        "SELECT id, title, severity, cvss_vector, description, impact, remediation, refs
         FROM finding_templates ORDER BY title",
    )
    .fetch_all(pool)
    .await?;
    let mut out = Vec::with_capacity(rows.len());
    for (id, title, sev, cvss_vector, description, impact, remediation, refs) in rows {
        out.push(FindingTemplate {
            id,
            title,
            severity: Severity::from_key(&sev).ok_or(AppError::Internal)?,
            cvss_vector,
            description,
            impact,
            remediation,
            refs,
        });
    }
    Ok(out)
}

pub async fn list_checklist_templates(
    pool: &SqlitePool,
) -> Result<Vec<ChecklistTemplate>, AppError> {
    let rows: Vec<(i64, String, String, i64)> = sqlx::query_as(
        "SELECT t.id, t.name, t.engagement_type,
                (SELECT COUNT(*) FROM checklist_template_items i WHERE i.template_id = t.id)
         FROM checklist_templates t
         ORDER BY t.name",
    )
    .fetch_all(pool)
    .await?;
    Ok(rows
        .into_iter()
        .map(
            |(id, name, engagement_type, item_count)| ChecklistTemplate {
                id,
                name,
                engagement_type,
                item_count,
            },
        )
        .collect())
}

/// The checklists and the finding library as the text of a template bundle
/// (`template_bundle`, docs/templates.md). `only` is `checklists` or
/// `library` for those alone. Any token may read it, as it may list them;
/// the export is recorded in the server log under the token's name. Bundles
/// are imported in the pages and on the command line only: the API cannot
/// edit checklists or the library.
pub async fn export_templates(
    pool: &SqlitePool,
    token: &AuthenticatedToken,
    only: Option<&str>,
) -> Result<String, AppError> {
    use super::template_bundle::{self, Pick};
    let (checklists, library) = match only {
        None | Some("") => (Pick::All, Pick::All),
        Some("checklists") => (Pick::All, Pick::None),
        Some("library") => (Pick::None, Pick::All),
        Some(_) => {
            return Err(AppError::invalid(
                "\"only\" must be \"checklists\" or \"library\".",
            ));
        }
    };
    let actor = token.actor_user();
    template_bundle::export(
        pool,
        &checklists,
        &library,
        super::server_log::Actor::Person(&actor),
    )
    .await
}

// Assets ----------------------------------------------------------------

#[derive(Deserialize)]
pub struct AddAssetInput {
    pub name: String,
    #[serde(default = "default_asset_kind")]
    pub kind: String,
    /// IPs, host names and URLs.
    #[serde(default)]
    pub addresses: Vec<String>,
    #[serde(default)]
    pub notes: String,
}

fn default_asset_kind() -> String {
    "host".to_owned()
}

pub async fn list_assets(
    pool: &SqlitePool,
    token: &AuthenticatedToken,
    engagement_id: i64,
) -> Result<Vec<crate::model::Asset>, AppError> {
    token.require_engagement(engagement_id)?;
    ensure_engagement_exists(pool, engagement_id).await?;
    super::assets::list(pool, engagement_id).await
}

pub async fn add_asset(
    pool: &SqlitePool,
    token: &AuthenticatedToken,
    engagement_id: i64,
    input: AddAssetInput,
) -> Result<i64, AppError> {
    writable(pool, token, engagement_id).await?;
    super::assets::add(
        pool,
        engagement_id,
        &token.actor_user(),
        &input.kind,
        &input.name,
        &input.addresses.join("\n"),
        &input.notes,
    )
    .await
}

/// What to link an asset to, or to unlink it from: exactly one of the three.
#[derive(Deserialize, Default)]
pub struct AssetLinkInput {
    pub finding_id: Option<i64>,
    pub evidence_id: Option<i64>,
    /// An operation log entry.
    pub oplog_id: Option<i64>,
}

/// Links `asset_id` to a finding, a piece of evidence or a log entry, or
/// takes the link away. Doing either twice changes nothing.
pub async fn set_asset_link(
    pool: &SqlitePool,
    token: &AuthenticatedToken,
    engagement_id: i64,
    asset_id: i64,
    input: AssetLinkInput,
    linked: bool,
) -> Result<(), AppError> {
    use super::assets::{self, Linked};
    writable(pool, token, engagement_id).await?;
    let actor = token.actor_user();
    let row = match (input.finding_id, input.evidence_id, input.oplog_id) {
        (Some(finding), None, None) => {
            return if linked {
                assets::link(pool, engagement_id, &actor, finding, asset_id).await
            } else {
                assets::unlink(pool, engagement_id, &actor, finding, asset_id).await
            };
        }
        (None, Some(evidence), None) => Linked::Evidence(evidence),
        (None, None, Some(entry)) => Linked::Oplog(entry),
        _ => {
            return Err(AppError::invalid(
                "Give exactly one of finding_id, evidence_id and oplog_id.",
            ));
        }
    };
    if linked {
        assets::link_row(pool, engagement_id, &actor, row, asset_id).await
    } else {
        assets::unlink_row(pool, engagement_id, &actor, row, asset_id).await
    }
}

// Infrastructure ---------------------------------------------------------

#[derive(Deserialize)]
pub struct AddInfrastructureInput {
    /// `redirector`, `domain`, `c2_server`, `implant` or `other`.
    pub kind: String,
    pub name: String,
    /// Host, IP address, domain or implant id.
    #[serde(default)]
    pub address: String,
    /// `planned` (the default), `active`, `burned` or `retired`.
    #[serde(default)]
    pub status: String,
    #[serde(default)]
    pub notes: String,
    /// The asset an implant runs on.
    #[serde(default)]
    pub asset_id: Option<i64>,
}

/// What to change; a field that is left out stays as it is.
#[derive(Deserialize, Default)]
pub struct UpdateInfrastructureInput {
    pub kind: Option<String>,
    pub name: Option<String>,
    pub address: Option<String>,
    pub status: Option<String>,
    pub notes: Option<String>,
    /// The asset an implant runs on; 0 takes it off.
    pub asset_id: Option<i64>,
}

pub async fn list_infrastructure(
    pool: &SqlitePool,
    token: &AuthenticatedToken,
    engagement_id: i64,
) -> Result<Vec<crate::model::InfraItem>, AppError> {
    token.require_engagement(engagement_id)?;
    ensure_engagement_exists(pool, engagement_id).await?;
    super::infrastructure::list(pool, engagement_id).await
}

pub async fn add_infrastructure(
    pool: &SqlitePool,
    token: &AuthenticatedToken,
    engagement_id: i64,
    input: AddInfrastructureInput,
) -> Result<i64, AppError> {
    writable(pool, token, engagement_id).await?;
    super::infrastructure::add(
        pool,
        engagement_id,
        &token.actor_user(),
        super::infrastructure::NewItem {
            kind: &input.kind,
            name: &input.name,
            address: &input.address,
            status: &input.status,
            notes: &input.notes,
            asset_id: input.asset_id,
        },
    )
    .await
}

/// Changes an item, most often its status. Every change is written to the
/// activity log, a new status with the one before it.
pub async fn update_infrastructure(
    pool: &SqlitePool,
    token: &AuthenticatedToken,
    engagement_id: i64,
    item_id: i64,
    input: UpdateInfrastructureInput,
) -> Result<(), AppError> {
    writable(pool, token, engagement_id).await?;
    super::infrastructure::update(
        pool,
        engagement_id,
        &token.actor_user(),
        item_id,
        super::infrastructure::Change {
            kind: input.kind.as_deref(),
            name: input.name.as_deref(),
            address: input.address.as_deref(),
            status: input.status.as_deref(),
            notes: input.notes.as_deref(),
            asset_id: input.asset_id.map(|id| (id != 0).then_some(id)),
        },
    )
    .await
}

// Credentials --------------------------------------------------------------

/// Why a token that was not given the permission cannot read a secret.
pub const MSG_TOKEN_SECRETS: &str = "This API token cannot read the secrets of stored \
    credentials. That permission is off unless an administrator chose it when the token was \
    made (Administration > API); it cannot be added to a token afterwards.";

/// The body of a credential request that could not be read. Says what is
/// expected and repeats nothing that was sent, since that holds a secret.
const MSG_CREDENTIAL_INPUT: &str = "The request could not be read. kind, system, account, \
    secret, found, status and notes are text; asset_id, found_evidence_id and found_log_id \
    are numbers.";

/// The evidence or the log entry a request names as the place a credential
/// was found. Left out: `None`. 0 for either takes the link off.
fn credential_source(
    evidence_id: Option<i64>,
    log_id: Option<i64>,
) -> Result<Option<Option<(CredentialSourceKind, i64)>>, AppError> {
    match (
        evidence_id.filter(|id| *id != 0),
        log_id.filter(|id| *id != 0),
    ) {
        (Some(_), Some(_)) => Err(AppError::invalid(
            "A credential is linked to one piece of evidence or one log entry, not both.",
        )),
        (Some(id), None) => Ok(Some(Some((CredentialSourceKind::Evidence, id)))),
        (None, Some(id)) => Ok(Some(Some((CredentialSourceKind::Oplog, id)))),
        (None, None) if evidence_id.is_some() || log_id.is_some() => Ok(Some(None)),
        (None, None) => Ok(None),
    }
}

/// Not `Debug`, so the secret cannot be printed by accident.
#[derive(Deserialize)]
pub struct AddCredentialInput {
    /// `password`, `hash`, `token`, `key` or `other`.
    pub kind: String,
    /// The system or service it is for.
    pub system: String,
    #[serde(default)]
    pub account: String,
    pub secret: String,
    /// Where it was found.
    #[serde(default)]
    pub found: String,
    /// `unknown` (the default), `valid`, `invalid` or `changed`.
    #[serde(default)]
    pub status: String,
    #[serde(default)]
    pub notes: String,
    /// The asset it is for.
    #[serde(default)]
    pub asset_id: Option<i64>,
    /// The piece of evidence it was found in.
    #[serde(default)]
    pub found_evidence_id: Option<i64>,
    /// The operation log entry it was found in. One of the two at most.
    #[serde(default)]
    pub found_log_id: Option<i64>,
}

/// What to change; a field that is left out stays as it is. Not `Debug`.
#[derive(Deserialize, Default)]
pub struct UpdateCredentialInput {
    pub kind: Option<String>,
    pub system: Option<String>,
    pub account: Option<String>,
    /// A new secret value.
    pub secret: Option<String>,
    pub found: Option<String>,
    pub status: Option<String>,
    pub notes: Option<String>,
    /// The asset it is for; 0 takes it off.
    pub asset_id: Option<i64>,
    /// The piece of evidence it was found in; 0 takes the link off.
    pub found_evidence_id: Option<i64>,
    /// The operation log entry it was found in; 0 takes the link off.
    pub found_log_id: Option<i64>,
}

/// Reads the body of a credential request. A body that does not fit is
/// refused with a fixed message: the parser's own message can quote a value.
pub fn credential_input<T: for<'de> Deserialize<'de>>(
    body: serde_json::Value,
) -> Result<T, AppError> {
    serde_json::from_value(body).map_err(|_| AppError::invalid(MSG_CREDENTIAL_INPUT))
}

/// The stored credentials without their secrets. Refused where this RFWT
/// does not seal its secrets, since there is no store then.
pub async fn list_credentials(
    pool: &SqlitePool,
    token: &AuthenticatedToken,
    engagement_id: i64,
) -> Result<Vec<crate::model::Credential>, AppError> {
    token.require_engagement(engagement_id)?;
    ensure_engagement_exists(pool, engagement_id).await?;
    super::credentials::list(pool, engagement_id).await
}

pub async fn add_credential(
    pool: &SqlitePool,
    token: &AuthenticatedToken,
    engagement_id: i64,
    input: AddCredentialInput,
) -> Result<i64, AppError> {
    writable(pool, token, engagement_id).await?;
    let source = credential_source(input.found_evidence_id, input.found_log_id)?.flatten();
    super::credentials::add(
        pool,
        engagement_id,
        &token.actor_user(),
        super::credentials::NewEntry {
            kind: &input.kind,
            system: &input.system,
            account: &input.account,
            secret: &input.secret,
            found: &input.found,
            status: &input.status,
            notes: &input.notes,
            asset_id: input.asset_id,
            source,
        },
    )
    .await
}

/// Changes an entry, most often its status. Every change is written to the
/// activity log, never with the secret.
pub async fn update_credential(
    pool: &SqlitePool,
    token: &AuthenticatedToken,
    engagement_id: i64,
    entry_id: i64,
    input: UpdateCredentialInput,
) -> Result<(), AppError> {
    writable(pool, token, engagement_id).await?;
    let source = credential_source(input.found_evidence_id, input.found_log_id)?;
    super::credentials::update(
        pool,
        engagement_id,
        &token.actor_user(),
        entry_id,
        super::credentials::Change {
            kind: input.kind.as_deref(),
            system: input.system.as_deref(),
            account: input.account.as_deref(),
            secret: input.secret.as_deref(),
            found: input.found.as_deref(),
            status: input.status.as_deref(),
            notes: input.notes.as_deref(),
            asset_id: input.asset_id.map(|id| (id != 0).then_some(id)),
            source,
        },
    )
    .await
}

/// The secret of one entry, for a token that was given the permission to
/// read secrets when it was made; any other token gets
/// [`AppError::Forbidden`], whatever its scope. The read is written to the
/// activity log under the token's name. Reading changes nothing, so a
/// read-only token with the permission can do it, also on a closed
/// engagement.
///
/// A refused attempt is written to the activity log of the engagement that
/// was asked for, under the token's name: a token without the permission,
/// and a token that is for another engagement. The answer to the token is
/// the same as before, whether or not the entry is there.
pub async fn reveal_credential(
    pool: &SqlitePool,
    token: &AuthenticatedToken,
    engagement_id: i64,
    entry_id: i64,
) -> Result<zeroize::Zeroizing<String>, AppError> {
    use super::credentials::Refusal;
    // The refusals stand whether or not they could be written down.
    if let Err(refused) = token.require_engagement(engagement_id) {
        if ensure_engagement_exists(pool, engagement_id).await.is_ok() {
            let _ = super::credentials::note_refused(
                pool,
                engagement_id,
                &token.actor_user(),
                entry_id,
                Refusal::TokenOfAnotherEngagement,
            )
            .await;
        }
        return Err(refused);
    }
    ensure_engagement_exists(pool, engagement_id).await?;
    if !super::tokens::may_read_secrets(pool, token.id).await? {
        let _ = super::credentials::note_refused(
            pool,
            engagement_id,
            &token.actor_user(),
            entry_id,
            Refusal::TokenWithoutPermission,
        )
        .await;
        return Err(AppError::Forbidden);
    }
    super::credentials::reveal(
        pool,
        engagement_id,
        &token.actor_user(),
        entry_id,
        super::credentials::Via::Api,
    )
    .await
}

// Helpers --------------------------------------------------------------------

pub(super) async fn ensure_engagement_exists(
    pool: &SqlitePool,
    engagement_id: i64,
) -> Result<(), AppError> {
    let exists: Option<(i64,)> =
        sqlx::query_as("SELECT id FROM engagements WHERE id = ? AND deleted_at IS NULL")
            .bind(engagement_id)
            .fetch_optional(pool)
            .await?;
    if exists.is_none() {
        return Err(AppError::NotFound);
    }
    Ok(())
}

fn normalize_cvss(value: &str) -> Result<String, AppError> {
    crate::cvss::normalize(value).map_err(|e| AppError::invalid(format!("Score vector: {e}")))
}

async fn resolve_checklist_ref(
    pool: &SqlitePool,
    engagement_id: i64,
    value: &str,
) -> Result<Option<String>, AppError> {
    let v = value.trim();
    if v.is_empty() {
        return Ok(None);
    }
    let found: Option<(String,)> =
        sqlx::query_as("SELECT ref FROM checklist_items WHERE engagement_id = ? AND ref = ?")
            .bind(engagement_id)
            .bind(v)
            .fetch_optional(pool)
            .await?;
    found
        .map(|(r,)| Some(r))
        .ok_or_else(|| AppError::invalid("That checklist item is not on this engagement."))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::TokenScope;

    async fn pool() -> SqlitePool {
        let pool = SqlitePool::connect("sqlite::memory:").await.unwrap();
        sqlx::migrate!("./migrations").run(&pool).await.unwrap();
        sqlx::query(
            "INSERT INTO users (username, display_name, password_hash, is_admin) VALUES ('admin', 'Admin', 'x', 1)",
        )
        .execute(&pool)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO engagements (name, client, kind, starts_on, ends_on, status)
             VALUES ('E1', 'Acme', 'Web', '2026-01-01', '2026-01-31', 'active'),
                    ('E2', 'Beta', 'API', '2026-02-01', '2026-02-28', 'active')",
        )
        .execute(&pool)
        .await
        .unwrap();
        pool
    }

    #[tokio::test]
    async fn rest_api_enforces_scope_and_logs_activity() {
        let pool = pool().await;
        let scoped_rw = AuthenticatedToken {
            id: 1,
            name: "CI Bot".into(),
            scope: TokenScope::ReadWrite,
            engagement_id: Some(1),
            creator_user_id: 1,
        };
        let all_ro = AuthenticatedToken {
            id: 2,
            name: "Reader".into(),
            scope: TokenScope::Read,
            engagement_id: None,
            creator_user_id: 1,
        };

        // Scoped token only lists its own engagement and gets NotFound on E2.
        assert_eq!(list_engagements(&pool, &scoped_rw).await.unwrap().len(), 1);
        assert_eq!(
            get_engagement(&pool, &scoped_rw, 2).await.unwrap_err(),
            AppError::NotFound
        );
        assert_eq!(list_engagements(&pool, &all_ro).await.unwrap().len(), 2);

        // Read-only token cannot create findings.
        let err = create_finding(
            &pool,
            &all_ro,
            1,
            CreateFindingInput {
                title: "XSS".into(),
                severity: "medium".into(),
                target: String::new(),
                description: String::new(),
                impact: String::new(),
                remediation: String::new(),
                refs: String::new(),
                cvss_vector: String::new(),
                checklist_ref: String::new(),
                cwe: vec![],
                attack: vec![],
                owasp: Vec::new(),
            },
        )
        .await
        .unwrap_err();
        assert_eq!(err, AppError::Forbidden);

        // Read-write token creates finding, adds evidence, adds oplog, and records activity.
        let f = create_finding(
            &pool,
            &scoped_rw,
            1,
            CreateFindingInput {
                title: "Invoice IDOR".into(),
                severity: "high".into(),
                target: "/api/invoices/42".into(),
                description: "Missing ownership check".into(),
                impact: String::new(),
                remediation: String::new(),
                refs: String::new(),
                cvss_vector: "AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N".into(),
                checklist_ref: String::new(),
                cwe: vec![],
                attack: vec![],
                owasp: Vec::new(),
            },
        )
        .await
        .unwrap();
        assert_eq!(
            f.finding.cvss_vector,
            "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N"
        );

        let ev = add_text_evidence(
            &pool,
            &scoped_rw,
            1,
            EvidenceOwner::Finding(f.finding.id),
            AddEvidenceInput {
                kind: "http".into(),
                title: "GET other user invoice".into(),
                body: "GET /api/invoices/42 HTTP/1.1".into(),
                body2: "HTTP/1.1 200 OK".into(),
            },
        )
        .await
        .unwrap();
        assert_eq!(ev.sha256.len(), 64);

        let oplog_id = add_oplog_entry(
            &pool,
            &scoped_rw,
            1,
            AddOplogInput {
                at: String::new(),
                source: "10.0.0.5".into(),
                destination: "app.acme.test".into(),
                user_context: "bob".into(),
                tool: "curl".into(),
                command: "curl https://app.acme.test/api/invoices/42".into(),
                output: "200 OK".into(),
                note: String::new(),
                finding_id: Some(f.finding.id),
                attack: vec![],
            },
        )
        .await
        .unwrap();
        assert!(oplog_id > 0);

        // Search filter works
        let hits = list_findings(&pool, &all_ro, 1, Some("idor"), Some("high"))
            .await
            .unwrap();
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].evidence_count, 1);

        // Activity log attributed to API token
        let act = list_activity(&pool, &all_ro, 1, Some(10)).await.unwrap();
        assert_eq!(act.len(), 3);
        assert!(act.iter().all(|a| a.actor == "CI Bot (API)"));
    }
}
