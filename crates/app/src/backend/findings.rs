//! Guard against one person's edit silently overwriting another's.

use sha2::{Digest, Sha256};
use sqlx::SqliteExecutor;

use super::{AppError, hex};

/// A fingerprint of everything the edit form saves. The form sends back the one
/// it was opened with; a different one means the finding changed meanwhile.
/// Fix status and review are saved by their own forms and are left out.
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
    );
    let f: Fields = sqlx::query_as(
        "SELECT title, severity, target, description, impact, remediation, refs, cvss_vector,
                checklist_ref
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
}
