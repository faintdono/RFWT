//! Checklist queries shared by server functions and the CSV export routes.

use sqlx::{SqliteConnection, SqlitePool};

use super::AppError;
use crate::model::{
    ChecklistEntry, EvidenceKind, ItemStatus, Severity, TemplateItem, checklist_to_csv, csv_row,
};

/// id, source, ref, category, title, status, note, updated_by, updated_at, findings, comments, evidence
type EntryRow = (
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
);

pub async fn entries(
    pool: &SqlitePool,
    engagement_id: i64,
) -> Result<Vec<ChecklistEntry>, AppError> {
    let rows: Vec<EntryRow> = sqlx::query_as(
        "SELECT i.id, i.source, i.ref, i.category, i.title, i.status, i.note, u.display_name, i.updated_at,
                (SELECT COUNT(*) FROM findings f WHERE f.engagement_id = i.engagement_id AND f.checklist_ref = i.ref),
                (SELECT COUNT(*) FROM checklist_comments c WHERE c.item_id = i.id),
                (SELECT COUNT(DISTINCT l.evidence_id) FROM evidence_links l
                  LEFT JOIN findings f ON f.id = l.finding_id
                  WHERE l.checklist_item_id = i.id
                     OR (f.engagement_id = i.engagement_id AND f.checklist_ref = i.ref))
         FROM checklist_items i LEFT JOIN users u ON u.id = i.updated_by
         WHERE i.engagement_id = ? ORDER BY i.position, i.id",
    )
    .bind(engagement_id)
    .fetch_all(pool)
    .await?;
    rows.into_iter()
        .map(
            |(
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
            )| {
                Ok(ChecklistEntry {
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
                })
            },
        )
        .collect()
}

pub async fn template_items(
    pool: &SqlitePool,
    template_id: i64,
) -> Result<Vec<TemplateItem>, AppError> {
    let (_,): (i64,) = sqlx::query_as("SELECT id FROM checklist_templates WHERE id = ?")
        .bind(template_id)
        .fetch_one(pool)
        .await?;
    let rows: Vec<(String, String, String)> = sqlx::query_as(
        "SELECT ref, category, title FROM checklist_template_items WHERE template_id = ? ORDER BY position",
    )
    .bind(template_id)
    .fetch_all(pool)
    .await?;
    Ok(rows
        .into_iter()
        .map(|(item_ref, category, title)| TemplateItem {
            item_ref,
            category,
            title,
        })
        .collect())
}

/// What [`copy_template`] would add to an engagement: the template's items
/// whose refs are not on it yet, in template order, and how many it would
/// skip because their refs are. Reads only.
pub async fn template_preview(
    pool: &SqlitePool,
    engagement_id: i64,
    template_id: i64,
) -> Result<(Vec<TemplateItem>, i64), AppError> {
    let template: Option<(i64,)> =
        sqlx::query_as("SELECT id FROM checklist_templates WHERE id = ?")
            .bind(template_id)
            .fetch_optional(pool)
            .await?;
    if template.is_none() {
        return Err(AppError::invalid(
            "That checklist no longer exists. Close this dialog and open it again to see the current list.",
        ));
    }
    let rows: Vec<(String, String, String, bool)> = sqlx::query_as(
        "SELECT t.ref, t.category, t.title,
                EXISTS (SELECT 1 FROM checklist_items i
                        WHERE i.engagement_id = ?1 AND i.ref = t.ref)
         FROM checklist_template_items t WHERE t.template_id = ?2 ORDER BY t.position",
    )
    .bind(engagement_id)
    .bind(template_id)
    .fetch_all(pool)
    .await?;
    let skipped = rows.iter().filter(|r| r.3).count() as i64;
    let items = rows
        .into_iter()
        .filter(|r| !r.3)
        .map(|(item_ref, category, title, _)| TemplateItem {
            item_ref,
            category,
            title,
        })
        .collect();
    Ok((items, skipped))
}

/// Copies a template's items to the end of an engagement's checklist,
/// skipping refs it already has. Returns how many were added.
pub async fn copy_template(
    tx: &mut SqliteConnection,
    engagement_id: i64,
    template_id: i64,
) -> Result<i64, AppError> {
    let template: Option<(String,)> =
        sqlx::query_as("SELECT name FROM checklist_templates WHERE id = ?")
            .bind(template_id)
            .fetch_optional(&mut *tx)
            .await?;
    let (name,) = template.ok_or_else(|| {
        AppError::invalid(
            "That checklist no longer exists. Close this dialog and open it again to see the current list.",
        )
    })?;
    let added = sqlx::query(
        "INSERT OR IGNORE INTO checklist_items (engagement_id, position, source, ref, category, title)
         SELECT ?1, (SELECT COALESCE(MAX(position), 0) FROM checklist_items WHERE engagement_id = ?1) + t.position,
                ?2, t.ref, t.category, t.title
         FROM checklist_template_items t WHERE t.template_id = ?3",
    )
    .bind(engagement_id)
    .bind(name)
    .bind(template_id)
    .execute(&mut *tx)
    .await?
    .rows_affected();
    Ok(added as i64)
}

/// A template as checklist CSV, with its name for the download file name.
pub async fn template_csv(
    pool: &SqlitePool,
    template_id: i64,
) -> Result<(String, String), AppError> {
    let (name,): (String,) = sqlx::query_as("SELECT name FROM checklist_templates WHERE id = ?")
        .bind(template_id)
        .fetch_one(pool)
        .await?;
    Ok((
        name,
        checklist_to_csv(&template_items(pool, template_id).await?),
    ))
}

/// The engagement's checklist results as CSV: one row per item with its
/// status, note, linked findings and comments.
pub async fn engagement_csv(pool: &SqlitePool, engagement_id: i64) -> Result<String, AppError> {
    let items = entries(pool, engagement_id).await?;
    let findings: Vec<(String, String, String)> = sqlx::query_as(
        "SELECT checklist_ref, severity, title FROM findings
         WHERE engagement_id = ? AND checklist_ref IS NOT NULL ORDER BY id",
    )
    .bind(engagement_id)
    .fetch_all(pool)
    .await?;
    let comments: Vec<(i64, String, String, String)> = sqlx::query_as(
        "SELECT c.item_id, u.display_name, c.created_at, c.body
         FROM checklist_comments c
         JOIN checklist_items i ON i.id = c.item_id
         JOIN users u ON u.id = c.user_id
         WHERE i.engagement_id = ? ORDER BY c.id",
    )
    .bind(engagement_id)
    .fetch_all(pool)
    .await?;

    // Evidence on each item directly, or on a finding linked to it.
    let evidence: Vec<ProofRow> = sqlx::query_as(
        "SELECT l.checklist_item_id, f.checklist_ref, v.id, v.kind, v.title
         FROM evidence_links l
         JOIN evidence v ON v.id = l.evidence_id
         LEFT JOIN findings f ON f.id = l.finding_id
         WHERE v.engagement_id = ?1
         ORDER BY l.id",
    )
    .bind(engagement_id)
    .fetch_all(pool)
    .await?;

    let mut out = csv_row([
        "Checklist",
        "Ref",
        "Category",
        "Title",
        "Status",
        "Note",
        "Findings",
        "Evidence",
        "Comments",
        "Updated by",
        "Updated at",
    ]);
    for item in items {
        let linked: Vec<String> = findings
            .iter()
            .filter(|(r, ..)| *r == item.item_ref)
            .map(|(_, severity, title)| match Severity::from_key(severity) {
                Some(s) => format!("{}: {title}", s.label()),
                None => format!("{severity}: {title}"),
            })
            .collect();
        // Evidence linked to both the item and its finding is listed once.
        let mut seen = std::collections::HashSet::new();
        let proof: Vec<String> = evidence
            .iter()
            .filter(|(item_id, r, ..)| {
                *item_id == Some(item.id) || r.as_deref() == Some(item.item_ref.as_str())
            })
            .filter(|(_, _, id, ..)| seen.insert(*id))
            .map(|(.., kind, title)| {
                let kind = EvidenceKind::from_key(kind).map_or("Evidence", EvidenceKind::label);
                format!("{kind}: {title}")
            })
            .collect();
        let thread: Vec<String> = comments
            .iter()
            .filter(|(i, ..)| *i == item.id)
            .map(|(_, who, when, body)| format!("{who} ({when}): {body}"))
            .collect();
        out.push_str(&csv_row([
            item.source.as_str(),
            &item.item_ref,
            &item.category,
            &item.title,
            item.status.label(),
            &item.note,
            &linked.join("\n"),
            &proof.join("\n"),
            &thread.join("\n"),
            item.updated_by.as_deref().unwrap_or_default(),
            item.updated_at.as_deref().unwrap_or_default(),
        ]));
    }
    Ok(out)
}

/// checklist_item_id, finding's checklist_ref, evidence id, kind, title
type ProofRow = (Option<i64>, Option<String>, i64, String, String);

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn a_preview_lists_what_copying_then_adds() {
        let pool = SqlitePool::connect("sqlite::memory:").await.unwrap();
        sqlx::migrate!("./migrations").run(&pool).await.unwrap();
        for sql in [
            "INSERT INTO users (username, display_name, password_hash) VALUES ('a', 'Ann', 'x')",
            "INSERT INTO engagements (name, client, kind, starts_on, ends_on, status)
             VALUES ('E', 'C', 'K', '2026-01-01', '2026-01-02', 'active')",
            "INSERT INTO checklist_templates (id, name, engagement_type) VALUES (900, 'Mine', 'Web')",
            "INSERT INTO checklist_template_items (template_id, position, ref, category, title)
             VALUES (900, 1, 'M-1', 'Auth', 'Login'), (900, 2, 'M-2', 'Auth', 'Logout'),
                    (900, 3, 'M-3', 'Input', 'Injection')",
            "INSERT INTO checklist_items (engagement_id, position, source, ref, category, title)
             VALUES (1, 1, 'Other', 'M-2', 'Auth', 'Logout')",
        ] {
            sqlx::query(sql).execute(&pool).await.unwrap();
        }
        let (items, skipped) = template_preview(&pool, 1, 900).await.unwrap();
        let refs: Vec<&str> = items.iter().map(|i| i.item_ref.as_str()).collect();
        assert_eq!(refs, ["M-1", "M-3"]);
        assert_eq!(skipped, 1);
        // The preview wrote nothing, and the copy adds exactly what it listed.
        let mut conn = pool.acquire().await.unwrap();
        assert_eq!(copy_template(&mut conn, 1, 900).await.unwrap(), 2);
        drop(conn);
        let (items, skipped) = template_preview(&pool, 1, 900).await.unwrap();
        assert!(items.is_empty());
        assert_eq!(skipped, 3);
        assert!(template_preview(&pool, 1, 901).await.is_err());
    }
}
