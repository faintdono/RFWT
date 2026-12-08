//! Evidence storage and links. Evidence belongs to an engagement and is
//! linked to the findings and checklist items it proves (migration 0011).
//!
//! Rules owned here, so every entry point (forms, uploads, REST, MCP) follows them:
//! - Identical content (same kind and SHA-256) is stored once per engagement;
//!   adding it again links the existing copy instead.
//! - Evidence always has at least one link. Removing its last link, or the
//!   finding or checklist item behind it, deletes it ([`prune`]).

use std::collections::HashMap;

use sqlx::{Sqlite, SqlitePool};

use super::{AppError, files};
use crate::model::{EvidenceKind, EvidenceLink, EvidenceOwner, OplogEntry};

/// The result of adding evidence.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Saved {
    pub id: i64,
    pub sha256: String,
    pub created_at: String,
    /// The same content was already on the engagement and was linked instead.
    pub reused: bool,
}

/// Evidence on the engagement with this kind and content, if any.
pub async fn find_same(
    pool: &SqlitePool,
    engagement_id: i64,
    kind: EvidenceKind,
    sha256: &str,
) -> Result<Option<(i64, String)>, AppError> {
    Ok(sqlx::query_as(
        "SELECT id, created_at FROM evidence
         WHERE engagement_id = ? AND kind = ? AND sha256 = ? ORDER BY id LIMIT 1",
    )
    .bind(engagement_id)
    .bind(kind.key())
    .bind(sha256)
    .fetch_optional(pool)
    .await?)
}

/// The SHA-256 recorded for text evidence.
pub fn text_digest(body: &str, body2: &str) -> String {
    files::sha256_hex(format!("{body}\n{body2}").as_bytes())
}

/// Adds HTTP or tool-output evidence to `owner`, or links an identical copy
/// already on the engagement. The caller authorizes the user and checks that
/// `owner` is on `engagement_id`.
#[allow(clippy::too_many_arguments)]
pub async fn add_text(
    pool: &SqlitePool,
    engagement_id: i64,
    owner: EvidenceOwner,
    kind: EvidenceKind,
    title: &str,
    body: &str,
    body2: &str,
    user_id: i64,
) -> Result<Saved, AppError> {
    let sha256 = text_digest(body, body2);
    if let Some((id, created_at)) = find_same(pool, engagement_id, kind, &sha256).await? {
        link(pool, id, owner, user_id).await?;
        return Ok(Saved {
            id,
            sha256,
            created_at,
            reused: true,
        });
    }
    let mut tx = pool.begin().await?;
    let (id, created_at): (i64, String) = sqlx::query_as(
        "INSERT INTO evidence (engagement_id, kind, title, body, body2, sha256, created_by)
         VALUES (?, ?, ?, ?, ?, ?, ?) RETURNING id, created_at",
    )
    .bind(engagement_id)
    .bind(kind.key())
    .bind(title)
    .bind(body)
    .bind(body2)
    .bind(&sha256)
    .bind(user_id)
    .fetch_one(&mut *tx)
    .await?;
    insert_link(&mut *tx, id, owner, user_id).await?;
    tx.commit().await?;
    Ok(Saved {
        id,
        sha256,
        created_at,
        reused: false,
    })
}

/// Records a stored file and links it to `owner`.
#[allow(clippy::too_many_arguments)]
pub async fn add_file(
    pool: &SqlitePool,
    engagement_id: i64,
    owner: EvidenceOwner,
    kind: EvidenceKind,
    title: &str,
    file_name: &str,
    original_name: &str,
    mime: &str,
    sha256: &str,
    user_id: i64,
) -> Result<Saved, AppError> {
    let mut tx = pool.begin().await?;
    let (id, created_at): (i64, String) = sqlx::query_as(
        "INSERT INTO evidence (engagement_id, kind, title, file_name, original_name, mime, sha256, created_by)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?) RETURNING id, created_at",
    )
    .bind(engagement_id)
    .bind(kind.key())
    .bind(title)
    .bind(file_name)
    .bind(original_name)
    .bind(mime)
    .bind(sha256)
    .bind(user_id)
    .fetch_one(&mut *tx)
    .await?;
    insert_link(&mut *tx, id, owner, user_id).await?;
    tx.commit().await?;
    Ok(Saved {
        id,
        sha256: sha256.to_owned(),
        created_at,
        reused: false,
    })
}

async fn insert_link<'e>(
    db: impl sqlx::Executor<'e, Database = Sqlite>,
    evidence_id: i64,
    owner: EvidenceOwner,
    user_id: i64,
) -> Result<bool, AppError> {
    let (finding_id, item_id) = files::owner_columns(owner);
    let done = sqlx::query(
        "INSERT OR IGNORE INTO evidence_links (evidence_id, finding_id, checklist_item_id, created_by)
         VALUES (?, ?, ?, ?)",
    )
    .bind(evidence_id)
    .bind(finding_id)
    .bind(item_id)
    .bind(user_id)
    .execute(db)
    .await?;
    Ok(done.rows_affected() > 0)
}

/// Links existing evidence to `owner`. Returns false when it was already linked.
pub async fn link(
    pool: &SqlitePool,
    evidence_id: i64,
    owner: EvidenceOwner,
    user_id: i64,
) -> Result<bool, AppError> {
    insert_link(pool, evidence_id, owner, user_id).await
}

/// The engagement a piece of evidence belongs to; `NotFound` if it doesn't exist.
pub async fn engagement_of(pool: &SqlitePool, evidence_id: i64) -> Result<i64, AppError> {
    let (engagement_id,): (i64,) =
        sqlx::query_as("SELECT engagement_id FROM evidence WHERE id = ?")
            .bind(evidence_id)
            .fetch_one(pool)
            .await?;
    Ok(engagement_id)
}

/// How many findings and checklist items the evidence is linked to.
pub async fn link_count(pool: &SqlitePool, evidence_id: i64) -> Result<i64, AppError> {
    let (n,): (i64,) = sqlx::query_as("SELECT COUNT(*) FROM evidence_links WHERE evidence_id = ?")
        .bind(evidence_id)
        .fetch_one(pool)
        .await?;
    Ok(n)
}

/// Removes one link. Never removes the last one: the caller deletes the
/// evidence instead ([`delete`]). Returns false when there was no such link.
pub async fn unlink(
    pool: &SqlitePool,
    evidence_id: i64,
    owner: EvidenceOwner,
) -> Result<bool, AppError> {
    let (finding_id, item_id) = files::owner_columns(owner);
    let foreign: Option<(bool,)> = sqlx::query_as(
        "SELECT origin_instance IS NOT NULL FROM evidence_links
         WHERE evidence_id = ? AND finding_id IS ? AND checklist_item_id IS ?",
    )
    .bind(evidence_id)
    .bind(finding_id)
    .bind(item_id)
    .fetch_optional(pool)
    .await?;
    if let Some((true,)) = foreign {
        return Err(AppError::invalid(super::auth::MSG_FOREIGN));
    }
    let done = sqlx::query(
        "DELETE FROM evidence_links
         WHERE evidence_id = ?1 AND finding_id IS ?2 AND checklist_item_id IS ?3
           AND (SELECT COUNT(*) FROM evidence_links WHERE evidence_id = ?1) > 1",
    )
    .bind(evidence_id)
    .bind(finding_id)
    .bind(item_id)
    .execute(pool)
    .await?;
    Ok(done.rows_affected() > 0)
}

/// Deletes evidence from the engagement, with all of its links. Returns the
/// stored file name, for the caller to remove after this succeeds.
pub async fn delete(
    pool: &SqlitePool,
    engagement_id: i64,
    evidence_id: i64,
) -> Result<Option<String>, AppError> {
    super::auth::ensure_local(pool, super::auth::Owned::Evidence, evidence_id).await?;
    let row: Option<(Option<String>,)> = sqlx::query_as(
        "DELETE FROM evidence WHERE id = ? AND engagement_id = ? RETURNING file_name",
    )
    .bind(evidence_id)
    .bind(engagement_id)
    .fetch_optional(pool)
    .await?;
    row.map(|(f,)| f).ok_or(AppError::NotFound)
}

/// Deletes the engagement's evidence that has no links left, for example
/// after its finding or checklist item was deleted. Returns the stored file
/// names, for the caller to remove once the transaction commits.
pub async fn prune<'e>(
    db: impl sqlx::Executor<'e, Database = Sqlite>,
    engagement_id: i64,
) -> Result<Vec<String>, AppError> {
    let rows: Vec<(Option<String>,)> = sqlx::query_as(
        "DELETE FROM evidence
         WHERE engagement_id = ?
           AND NOT EXISTS (SELECT 1 FROM evidence_links l WHERE l.evidence_id = evidence.id)
         RETURNING file_name",
    )
    .bind(engagement_id)
    .fetch_all(db)
    .await?;
    Ok(rows.into_iter().filter_map(|(f,)| f).collect())
}

/// Every link of the given evidence, labelled for display:
/// `finding "Title"` or `AD-03 Title`.
pub async fn links_of(
    pool: &SqlitePool,
    evidence_ids: &[i64],
) -> Result<HashMap<i64, Vec<EvidenceLink>>, AppError> {
    let mut out: HashMap<i64, Vec<EvidenceLink>> = HashMap::new();
    if evidence_ids.is_empty() {
        return Ok(out);
    }
    // One JSON array parameter instead of building SQL per call.
    let ids = format!(
        "[{}]",
        evidence_ids
            .iter()
            .map(i64::to_string)
            .collect::<Vec<_>>()
            .join(",")
    );
    let rows: Vec<LinkRow> = sqlx::query_as(
        "SELECT l.evidence_id, l.finding_id, f.title, l.checklist_item_id, i.ref, i.title
         FROM evidence_links l
         LEFT JOIN findings f ON f.id = l.finding_id
         LEFT JOIN checklist_items i ON i.id = l.checklist_item_id
         WHERE l.evidence_id IN (SELECT value FROM json_each(?))
         ORDER BY l.finding_id IS NULL, i.position, l.id",
    )
    .bind(ids)
    .fetch_all(pool)
    .await?;
    for (evidence_id, finding_id, finding_title, item_id, item_ref, item_title) in rows {
        let link = match (finding_id, item_id) {
            (Some(id), _) => EvidenceLink {
                owner_finding: Some(id),
                owner_item: None,
                label: format!("finding \"{}\"", finding_title.unwrap_or_default()),
            },
            (_, Some(id)) => EvidenceLink {
                owner_finding: None,
                owner_item: Some(id),
                label: format!(
                    "{} {}",
                    item_ref.unwrap_or_default(),
                    item_title.unwrap_or_default()
                ),
            },
            _ => continue,
        };
        out.entry(evidence_id).or_default().push(link);
    }
    Ok(out)
}

/// evidence_id, finding_id, finding title, checklist_item_id, item ref, item title
type LinkRow = (
    i64,
    Option<i64>,
    Option<String>,
    Option<i64>,
    Option<String>,
    Option<String>,
);

/// The tool-output text recorded when an operation log entry becomes evidence.
pub fn oplog_body(entry: &OplogEntry) -> String {
    let mut lines = vec![format!("Time (UTC): {}", entry.at)];
    for (label, value) in [
        ("Operator", &entry.operator),
        ("Source", &entry.source),
        ("Destination", &entry.destination),
        ("User context", &entry.user_context),
        ("Tool", &entry.tool),
    ] {
        if !value.trim().is_empty() {
            lines.push(format!("{label}: {}", value.trim()));
        }
    }
    lines.push(String::new());
    lines.push(format!("$ {}", entry.command.trim()));
    if !entry.output.trim().is_empty() {
        lines.push(String::new());
        lines.push(entry.output.trim_end().to_owned());
    }
    lines.join("\n")
}

/// A title for evidence made from an operation log entry, at most 300 characters.
pub fn oplog_title(entry: &OplogEntry) -> String {
    let command = entry.command.trim();
    let base = if entry.tool.trim().is_empty() {
        command.to_owned()
    } else {
        format!("{}: {command}", entry.tool.trim())
    };
    let mut title: String = base.chars().take(300).collect();
    if title.chars().count() < base.chars().count() {
        title.pop();
        title.push('…');
    }
    title
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn setup() -> (SqlitePool, i64, i64, i64, i64) {
        let pool = SqlitePool::connect("sqlite::memory:").await.unwrap();
        sqlx::migrate!("./migrations").run(&pool).await.unwrap();
        let (user,): (i64,) = sqlx::query_as(
            "INSERT INTO users (username, display_name, password_hash) VALUES ('t', 'T', 'x') RETURNING id",
        )
        .fetch_one(&pool)
        .await
        .unwrap();
        let (engagement,): (i64,) = sqlx::query_as(
            "INSERT INTO engagements (name, client, kind, starts_on, ends_on, status)
             VALUES ('E', 'C', 'AD', '2026-01-01', '2026-01-31', 'active') RETURNING id",
        )
        .fetch_one(&pool)
        .await
        .unwrap();
        let (finding,): (i64,) = sqlx::query_as(
            "INSERT INTO findings (engagement_id, title, severity, created_by) VALUES (?, 'F', 'high', ?) RETURNING id",
        )
        .bind(engagement)
        .bind(user)
        .fetch_one(&pool)
        .await
        .unwrap();
        let (item,): (i64,) = sqlx::query_as(
            "INSERT INTO checklist_items (engagement_id, position, source, ref, category, title)
             VALUES (?, 1, 'AD', 'AD-03', 'Credentials', 'Kerberoasting') RETURNING id",
        )
        .bind(engagement)
        .fetch_one(&pool)
        .await
        .unwrap();
        (pool, user, engagement, finding, item)
    }

    #[tokio::test]
    async fn deleting_a_file_hands_back_its_name_for_removal() {
        let (pool, user, e, finding, _) = setup().await;
        let owner = EvidenceOwner::Finding(finding);
        let kind = EvidenceKind::File;
        let a = add_file(&pool, e, owner, kind, "A", "aa", "a.pcap", "x", "1", user)
            .await
            .unwrap();
        add_file(&pool, e, owner, kind, "B", "bb", "b.pcap", "x", "2", user)
            .await
            .unwrap();
        assert_eq!(delete(&pool, e, a.id).await.unwrap().as_deref(), Some("aa"));
        sqlx::query("DELETE FROM evidence_links")
            .execute(&pool)
            .await
            .unwrap();
        assert_eq!(prune(&pool, e).await.unwrap(), ["bb"]);
    }

    #[tokio::test]
    async fn same_content_is_stored_once_and_linked() {
        let (pool, user, e, finding, item) = setup().await;
        let item_owner = EvidenceOwner::ChecklistItem(item);
        let first = add_text(
            &pool,
            e,
            item_owner,
            EvidenceKind::Output,
            "SPNs",
            "out",
            "",
            user,
        )
        .await
        .unwrap();
        assert!(!first.reused);
        let again = add_text(
            &pool,
            e,
            EvidenceOwner::Finding(finding),
            EvidenceKind::Output,
            "Different title",
            "out",
            "",
            user,
        )
        .await
        .unwrap();
        assert!(again.reused);
        assert_eq!(again.id, first.id);
        assert_eq!(link_count(&pool, first.id).await.unwrap(), 2);
        // Adding it to the same place twice changes nothing.
        add_text(
            &pool,
            e,
            item_owner,
            EvidenceKind::Output,
            "SPNs",
            "out",
            "",
            user,
        )
        .await
        .unwrap();
        assert_eq!(link_count(&pool, first.id).await.unwrap(), 2);
        let links = links_of(&pool, &[first.id]).await.unwrap();
        let labels: Vec<_> = links[&first.id].iter().map(|l| l.label.as_str()).collect();
        assert_eq!(labels, ["finding \"F\"", "AD-03 Kerberoasting"]);
    }

    #[tokio::test]
    async fn last_link_is_never_removed_and_orphans_are_pruned() {
        let (pool, user, e, finding, item) = setup().await;
        let saved = add_text(
            &pool,
            e,
            EvidenceOwner::Finding(finding),
            EvidenceKind::Output,
            "x",
            "body",
            "",
            user,
        )
        .await
        .unwrap();
        link(&pool, saved.id, EvidenceOwner::ChecklistItem(item), user)
            .await
            .unwrap();
        assert!(
            unlink(&pool, saved.id, EvidenceOwner::Finding(finding))
                .await
                .unwrap()
        );
        assert!(
            !unlink(&pool, saved.id, EvidenceOwner::ChecklistItem(item))
                .await
                .unwrap(),
            "the last link stays"
        );
        // Deleting the checklist item leaves the evidence unlinked; prune removes it.
        sqlx::query("DELETE FROM checklist_items WHERE id = ?")
            .bind(item)
            .execute(&pool)
            .await
            .unwrap();
        prune(&pool, e).await.unwrap();
        assert!(matches!(
            engagement_of(&pool, saved.id).await,
            Err(AppError::NotFound)
        ));
    }

    #[test]
    fn oplog_entries_read_as_tool_output() {
        let entry = OplogEntry {
            id: 1,
            at: "2026-11-28T09:14:00Z".into(),
            operator_id: None,
            operator: "Theo".into(),
            source: "kali01".into(),
            destination: "dc01".into(),
            user_context: String::new(),
            tool: "impacket".into(),
            command: "GetUserSPNs.py corp/jdoe -request".into(),
            output: "$krb5tgs$23$*svc_sql$...\n".into(),
            note: String::new(),
            finding: None,
        };
        assert_eq!(
            oplog_body(&entry),
            "Time (UTC): 2026-11-28T09:14:00Z\nOperator: Theo\nSource: kali01\nDestination: dc01\nTool: impacket\n\n$ GetUserSPNs.py corp/jdoe -request\n\n$krb5tgs$23$*svc_sql$..."
        );
        assert_eq!(
            oplog_title(&entry),
            "impacket: GetUserSPNs.py corp/jdoe -request"
        );
    }
}
