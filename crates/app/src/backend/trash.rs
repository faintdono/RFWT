//! Deleted findings and evidence: listing, restoring and removing for good.
//! The copies are taken by database triggers (migration 0020).

use std::path::Path;

use sqlx::{SqliteConnection, SqlitePool};

use super::{AppError, files};
use crate::model::DeletedItem;

/// Newest first.
pub async fn list(pool: &SqlitePool, engagement_id: i64) -> Result<Vec<DeletedItem>, AppError> {
    let rows: Vec<(i64, String, String, String)> = sqlx::query_as(
        "SELECT id, kind, title, deleted_at FROM deleted_items
         WHERE engagement_id = ? ORDER BY id DESC",
    )
    .bind(engagement_id)
    .fetch_all(pool)
    .await?;
    Ok(rows
        .into_iter()
        .map(|(id, kind, title, deleted_at)| DeletedItem {
            id,
            kind,
            title,
            deleted_at,
        })
        .collect())
}

async fn item(
    conn: &mut SqliteConnection,
    engagement_id: i64,
    id: i64,
) -> Result<(String, String, String, Option<String>), AppError> {
    sqlx::query_as(
        "SELECT kind, uuid, title, file_name FROM deleted_items
         WHERE id = ? AND engagement_id = ?",
    )
    .bind(id)
    .bind(engagement_id)
    .fetch_optional(&mut *conn)
    .await?
    .ok_or(AppError::NotFound)
}

/// Brings a finding (with the evidence that was on it) or a piece of evidence
/// back. Returns its kind and title.
pub async fn restore(
    pool: &SqlitePool,
    engagement_id: i64,
    id: i64,
) -> Result<(String, String), AppError> {
    let mut tx = pool.begin_with("BEGIN IMMEDIATE").await?;
    let (kind, uuid, title, _) = item(&mut tx, engagement_id, id).await?;
    if kind == "finding" {
        restore_finding(&mut tx, engagement_id, id).await?;
    } else {
        let evidence = revive_evidence(&mut tx, engagement_id, &uuid).await?;
        // Back to where it was when deleted, as far as those places still
        // exist. With none left (its finding or checklist is gone, or it was
        // deleted from the Unsorted list) it comes back unsorted, and a
        // finding restored later takes it again.
        sqlx::query(
            "INSERT OR IGNORE INTO evidence_links (evidence_id, finding_id, checklist_item_id)
             SELECT ?1, f.id, i.id
             FROM deleted_items d, json_each(d.data, '$.links') l
             LEFT JOIN findings f
               ON f.uuid = l.value->>'finding' AND f.engagement_id = d.engagement_id
             LEFT JOIN checklist_items i
               ON i.uuid = l.value->>'item' AND i.engagement_id = d.engagement_id
             WHERE d.id = ?2 AND (f.id IS NULL) <> (i.id IS NULL)",
        )
        .bind(evidence)
        .bind(id)
        .execute(&mut *tx)
        .await?;
        forget(&mut tx, id).await?;
    }
    tx.commit().await?;
    Ok((kind, title))
}

async fn restore_finding(
    conn: &mut SqliteConnection,
    engagement_id: i64,
    id: i64,
) -> Result<(), AppError> {
    let (finding,): (i64,) = sqlx::query_as(
        "INSERT INTO findings (engagement_id, uuid, title, severity, target, description,
             checklist_ref, created_by, created_at, updated_at, impact, remediation, refs,
             cvss_vector, review_state, review_note, fix_status, retest_note, retested_on)
         SELECT engagement_id, uuid,
             data->>'title', data->>'severity', data->>'target', data->>'description',
             data->>'checklist_ref', data->>'created_by', data->>'created_at',
             data->>'updated_at', data->>'impact', data->>'remediation', data->>'refs',
             data->>'cvss_vector', data->>'review_state', data->>'review_note',
             data->>'fix_status', data->>'retest_note', data->>'retested_on'
         FROM deleted_items WHERE id = ? RETURNING id",
    )
    .bind(id)
    .fetch_one(&mut *conn)
    .await?;
    // The assignee comes back too, if they are still on the team.
    super::assignee::restore(conn, finding, id).await?;
    let evidence: Vec<(String,)> = sqlx::query_as(
        "SELECT e.value FROM deleted_items d, json_each(d.data, '$.evidence') e WHERE d.id = ?",
    )
    .bind(id)
    .fetch_all(&mut *conn)
    .await?;
    for (evidence_uuid,) in evidence {
        let live: Option<(i64,)> =
            sqlx::query_as("SELECT id FROM evidence WHERE uuid = ? AND engagement_id = ?")
                .bind(&evidence_uuid)
                .bind(engagement_id)
                .fetch_optional(&mut *conn)
                .await?;
        let evidence_id = match live {
            Some((evidence_id,)) => evidence_id,
            None => {
                let kept: Option<(i64,)> = sqlx::query_as(
                    "SELECT id FROM deleted_items WHERE uuid = ? AND engagement_id = ?",
                )
                .bind(&evidence_uuid)
                .bind(engagement_id)
                .fetch_optional(&mut *conn)
                .await?;
                // Removed for good since: the finding comes back without it.
                let Some((kept,)) = kept else { continue };
                let evidence_id = revive_evidence(conn, engagement_id, &evidence_uuid).await?;
                forget(conn, kept).await?;
                evidence_id
            }
        };
        sqlx::query("INSERT OR IGNORE INTO evidence_links (evidence_id, finding_id) VALUES (?, ?)")
            .bind(evidence_id)
            .bind(finding)
            .execute(&mut *conn)
            .await?;
    }
    // Linked to the same assets again, as far as they still exist.
    super::assets::relink_restored(conn, engagement_id, finding, id).await?;
    // Its CWE and ATT&CK ids, kept by a trigger (migration 0024).
    super::taxonomy::restore_finding(conn, id, finding).await?;
    forget(conn, id).await
}

/// Re-inserts the evidence row under its original uuid, without links, and
/// its redaction if it had one (kept by a trigger, migration 0034): what was
/// hidden before the delete is hidden again as soon as the evidence is back.
async fn revive_evidence(
    conn: &mut SqliteConnection,
    engagement_id: i64,
    uuid: &str,
) -> Result<i64, AppError> {
    let (id,): (i64,) = sqlx::query_as(
        "INSERT INTO evidence (engagement_id, uuid, kind, title, body, body2, file_name,
             original_name, mime, sha256, created_by, created_at)
         SELECT engagement_id, uuid,
             data->>'kind', data->>'title', data->>'body', data->>'body2', data->>'file_name',
             data->>'original_name', data->>'mime', data->>'sha256', data->>'created_by',
             data->>'created_at'
         FROM deleted_items WHERE uuid = ? AND engagement_id = ? AND kind = 'evidence'
         ORDER BY id DESC LIMIT 1 RETURNING id",
    )
    .bind(uuid)
    .bind(engagement_id)
    .fetch_one(&mut *conn)
    .await?;
    // Not `OR IGNORE`: if the redaction cannot be put back the restore fails,
    // so the original never shows where the redacted copy did.
    sqlx::query(
        "INSERT INTO evidence_redactions (evidence_id, uuid, body, body2, original_sha256,
             redacted_sha256, spans, created_by, created_at, origin_instance, file_name, mime,
             regions)
         SELECT ?1, r->>'uuid', r->>'body', r->>'body2', r->>'original_sha256',
             r->>'redacted_sha256', r->>'spans', r->>'created_by', r->>'created_at',
             r->>'origin_instance', r->>'file_name', r->>'mime', r->>'regions'
         FROM (SELECT data->'$.redaction' AS r FROM deleted_items
               WHERE uuid = ?2 AND engagement_id = ?3 AND kind = 'evidence'
               ORDER BY id DESC LIMIT 1)
         WHERE r IS NOT NULL",
    )
    .bind(id)
    .bind(uuid)
    .bind(engagement_id)
    .execute(&mut *conn)
    .await?;
    Ok(id)
}

async fn forget(conn: &mut SqliteConnection, id: i64) -> Result<(), AppError> {
    sqlx::query("DELETE FROM deleted_items WHERE id = ?")
        .bind(id)
        .execute(&mut *conn)
        .await?;
    Ok(())
}

/// Removes a deleted item for good, with its file and the redacted copy of
/// a screenshot kept with it. Returns kind and title.
pub async fn purge(
    pool: &SqlitePool,
    files_dir: &Path,
    engagement_id: i64,
    id: i64,
) -> Result<(String, String), AppError> {
    let mut tx = pool.begin_with("BEGIN IMMEDIATE").await?;
    let (kind, _, title, file) = item(&mut tx, engagement_id, id).await?;
    forget(&mut tx, id).await?;
    tx.commit().await?;
    remove_unkept(pool, files_dir, file).await?;
    Ok((kind, title))
}

/// Removes stored files that neither live nor deleted evidence refers to.
/// Call after a delete instead of removing the files outright.
pub async fn remove_unkept(
    pool: &SqlitePool,
    files_dir: &Path,
    names: impl IntoIterator<Item = String>,
) -> Result<(), AppError> {
    for name in names {
        let (kept,): (bool,) = sqlx::query_as(
            "SELECT EXISTS (SELECT 1 FROM deleted_items WHERE file_name = ?1)
                 OR EXISTS (SELECT 1 FROM evidence WHERE file_name = ?1)",
        )
        .bind(&name)
        .fetch_one(pool)
        .await?;
        if !kept {
            files::remove(files_dir, [name]).await;
        }
    }
    // The redacted copies of screenshots that went with the deleted evidence.
    super::redaction::sweep(pool, files_dir).await
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn count(pool: &SqlitePool, sql: &'static str) -> i64 {
        sqlx::query_as::<_, (i64,)>(sql)
            .fetch_one(pool)
            .await
            .unwrap()
            .0
    }

    #[tokio::test]
    async fn deleted_work_can_be_restored_or_purged() {
        let pool = SqlitePool::connect("sqlite::memory:").await.unwrap();
        sqlx::migrate!("./migrations").run(&pool).await.unwrap();
        for sql in [
            "INSERT INTO users (username, display_name, password_hash) VALUES ('a', 'A', 'x')",
            "INSERT INTO engagements (name, client, kind, starts_on, ends_on, status)
             VALUES ('E', 'C', 'K', '2026-01-01', '2026-01-02', 'active')",
            "INSERT INTO findings (engagement_id, title, severity, created_by, fix_status)
             VALUES (1, 'XSS', 'high', 1, 'not_fixed')",
            "INSERT INTO evidence (engagement_id, kind, title, file_name, sha256, created_by)
             VALUES (1, 'file', 'Capture', 'ab', '1', 1)",
            "INSERT INTO evidence_links (evidence_id, finding_id) VALUES (1, 1)",
        ] {
            sqlx::query(sql).execute(&pool).await.unwrap();
        }
        let delete_finding = async || {
            let linked =
                super::super::evidence::linked_to(&pool, crate::model::EvidenceOwner::Finding(1))
                    .await
                    .unwrap();
            sqlx::query("DELETE FROM findings")
                .execute(&pool)
                .await
                .unwrap();
            super::super::evidence::prune(&pool, 1, &linked)
                .await
                .unwrap()
        };

        assert_eq!(delete_finding().await, ["ab"]);
        let kept = list(&pool, 1).await.unwrap();
        assert_eq!(kept.len(), 2);
        // Evidence alone comes back unsorted while its finding is deleted;
        // the finding takes it again when it is restored.
        let evidence = kept.iter().find(|k| k.kind == "evidence").unwrap().id;
        restore(&pool, 1, evidence).await.unwrap();
        assert_eq!(count(&pool, "SELECT COUNT(*) FROM evidence").await, 1);
        assert_eq!(count(&pool, "SELECT COUNT(*) FROM evidence_links").await, 0);
        let finding = kept.iter().find(|k| k.kind == "finding").unwrap().id;
        assert!(
            restore(&pool, 2, finding).await.is_err(),
            "other engagement"
        );
        restore(&pool, 1, finding).await.unwrap();
        assert!(list(&pool, 1).await.unwrap().is_empty());
        assert_eq!(
            count(
                &pool,
                "SELECT COUNT(*) FROM evidence_links l JOIN findings f ON f.id = l.finding_id
                 JOIN evidence v ON v.id = l.evidence_id
                 WHERE f.fix_status = 'not_fixed' AND v.file_name = 'ab'"
            )
            .await,
            1
        );

        // An unlink the user made stays undone after delete and restore.
        for sql in [
            "INSERT INTO findings (engagement_id, title, severity, created_by)
             VALUES (1, 'Other', 'low', 1)",
            "INSERT INTO evidence_links (evidence_id, finding_id)
             SELECT v.id, f.id FROM evidence v, findings f WHERE f.title = 'Other'",
            "DELETE FROM evidence_links
             WHERE finding_id = (SELECT id FROM findings WHERE title = 'XSS')",
            "DELETE FROM evidence",
        ] {
            sqlx::query(sql).execute(&pool).await.unwrap();
        }
        let id = list(&pool, 1).await.unwrap()[0].id;
        restore(&pool, 1, id).await.unwrap();
        assert_eq!(
            count(
                &pool,
                "SELECT COUNT(*) FROM evidence_links l JOIN findings f ON f.id = l.finding_id
                 WHERE f.title = 'Other'"
            )
            .await,
            1
        );
        assert_eq!(count(&pool, "SELECT COUNT(*) FROM evidence_links").await, 1);

        let dir = std::env::temp_dir().join(format!("rfwt-trash-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("ab"), b"x").unwrap();
        sqlx::query("DELETE FROM evidence")
            .execute(&pool)
            .await
            .unwrap();
        remove_unkept(&pool, &dir, ["ab".to_owned()]).await.unwrap();
        assert!(dir.join("ab").exists(), "kept while it can be restored");
        let id = list(&pool, 1).await.unwrap()[0].id;
        purge(&pool, &dir, 1, id).await.unwrap();
        assert!(!dir.join("ab").exists());
        assert!(list(&pool, 1).await.unwrap().is_empty());
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
