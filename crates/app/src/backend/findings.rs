//! Guard against one person's edit silently overwriting another's.

use sha2::{Digest, Sha256};
use sqlx::SqliteExecutor;

use super::{AppError, hex};

/// A fingerprint of everything the edit form saves. The form sends back the one
/// it was opened with; a different one means the finding changed meanwhile.
/// Fix status and review are saved by their own forms and are left out.
/// The CWE, ATT&CK and OWASP ids are part of it: the form, the REST API and
/// MCP all replace them as a list, so a change to them by someone else must
/// refuse a stale save as a change to the text does.
pub async fn revision<'e>(
    db: impl SqliteExecutor<'e>,
    finding_id: i64,
) -> Result<String, AppError> {
    type Fields = (
        String,
        String,
        String,
        String,
        String,
        String,
        String,
        String,
        Option<String>,
        String,
    );
    let f: Fields = sqlx::query_as(
        "SELECT title, severity, target, description, impact, remediation, refs, cvss_vector,
                checklist_ref,
                (SELECT COALESCE(group_concat(tag, char(10)), '')
                 FROM (SELECT kind || ':' || ref_id AS tag FROM finding_weaknesses
                       WHERE finding_id = findings.id ORDER BY kind, ref_id))
         FROM findings WHERE id = ?",
    )
    .bind(finding_id)
    .fetch_one(db)
    .await?;
    let mut h = Sha256::new();
    for field in [
        &f.0,
        &f.1,
        &f.2,
        &f.3,
        &f.4,
        &f.5,
        &f.6,
        &f.7,
        &f.8.unwrap_or_default(),
        &f.9,
    ] {
        h.update((field.len() as u64).to_be_bytes());
        h.update(field.as_bytes());
    }
    Ok(hex(&h.finalize()))
}

#[cfg(test)]
mod tests {
    use sqlx::SqlitePool;

    use super::*;

    #[tokio::test]
    async fn revision_follows_edited_fields_only() {
        let pool = SqlitePool::connect("sqlite::memory:").await.unwrap();
        sqlx::migrate!("./migrations").run(&pool).await.unwrap();
        for sql in [
            "INSERT INTO users (username, display_name, password_hash) VALUES ('a', 'A', 'x')",
            "INSERT INTO engagements (name, client, kind, starts_on, ends_on, status)
             VALUES ('E', 'C', 'K', '2026-01-01', '2026-01-02', 'active')",
            "INSERT INTO findings (engagement_id, title, severity, created_by)
             VALUES (1, 'XSS', 'high', 1)",
        ] {
            sqlx::query(sql).execute(&pool).await.unwrap();
        }
        let first = revision(&pool, 1).await.unwrap();
        sqlx::query("UPDATE findings SET fix_status = 'fixed'")
            .execute(&pool)
            .await
            .unwrap();
        assert_eq!(revision(&pool, 1).await.unwrap(), first);
        sqlx::query("UPDATE findings SET description = 'changed'")
            .execute(&pool)
            .await
            .unwrap();
        assert_ne!(revision(&pool, 1).await.unwrap(), first);
    }

    #[tokio::test]
    async fn revision_follows_taxonomy_ids() {
        let pool = SqlitePool::connect("sqlite::memory:").await.unwrap();
        sqlx::migrate!("./migrations").run(&pool).await.unwrap();
        for sql in [
            "INSERT INTO users (username, display_name, password_hash) VALUES ('a', 'A', 'x')",
            "INSERT INTO engagements (name, client, kind, starts_on, ends_on, status)
             VALUES ('E', 'C', 'K', '2026-01-01', '2026-01-02', 'active')",
            "INSERT INTO findings (engagement_id, title, severity, created_by)
             VALUES (1, 'XSS', 'high', 1)",
        ] {
            sqlx::query(sql).execute(&pool).await.unwrap();
        }
        let run = async |sql: &'static str| {
            sqlx::query(sql).execute(&pool).await.unwrap();
            revision(&pool, 1).await.unwrap()
        };
        let none = revision(&pool, 1).await.unwrap();
        let one = run("INSERT INTO finding_weaknesses (finding_id, kind, ref_id)
                       VALUES (1, 'cwe', 'CWE-79')")
        .await;
        assert_ne!(one, none, "an id added");
        let two = run("INSERT INTO finding_weaknesses (finding_id, kind, ref_id)
                       VALUES (1, 'attack', 'T1059')")
        .await;
        assert_ne!(two, one);
        // The same ids give the same revision, in whatever order they were saved.
        run("DELETE FROM finding_weaknesses").await;
        run("INSERT INTO finding_weaknesses (finding_id, kind, ref_id)
             VALUES (1, 'attack', 'T1059')")
        .await;
        let again = run("INSERT INTO finding_weaknesses (finding_id, kind, ref_id)
                         VALUES (1, 'cwe', 'CWE-79')")
        .await;
        assert_eq!(again, two);
        assert_eq!(run("DELETE FROM finding_weaknesses").await, none);
    }
}
