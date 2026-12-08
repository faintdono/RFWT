//! The cleanup list: what testing left on targets and whether it is gone.
//! Callers authorize the user or token for the engagement first.

use sqlx::SqlitePool;

use super::{AppError, activity, limit, required};
use crate::model::{CleanupItem, CleanupKind, CleanupStatus, CurrentUser};

/// Items still on targets first, then by when they were added.
pub async fn list(pool: &SqlitePool, engagement_id: i64) -> Result<Vec<CleanupItem>, AppError> {
    type Row = (
        i64,
        String,
        String,
        String,
        String,
        String,
        String,
        String,
        bool,
    );
    let rows: Vec<Row> = sqlx::query_as(
        "SELECT id, kind, location, detail, status, note, added_by, created_at,
                origin_instance IS NOT NULL
         FROM cleanup_items WHERE engagement_id = ?
         ORDER BY status <> 'present', id",
    )
    .bind(engagement_id)
    .fetch_all(pool)
    .await?;
    rows.into_iter()
        .map(|r| {
            Ok(CleanupItem {
                id: r.0,
                kind: CleanupKind::from_key(&r.1).ok_or(AppError::Internal)?,
                location: r.2,
                detail: r.3,
                status: CleanupStatus::from_key(&r.4).ok_or(AppError::Internal)?,
                note: r.5,
                added_by: r.6,
                created_at: r.7,
                foreign: r.8,
            })
        })
        .collect()
}

pub async fn add(
    pool: &SqlitePool,
    engagement_id: i64,
    user: &CurrentUser,
    kind: &str,
    location: &str,
    detail: &str,
    note: &str,
) -> Result<i64, AppError> {
    let kind = CleanupKind::from_key(kind.trim())
        .ok_or_else(|| AppError::invalid("Kind is account, file, persistence or other."))?;
    let location = required("Where", location, 500)?;
    let detail = required("What", detail, 2_000)?;
    let (id,): (i64,) = sqlx::query_as(
        "INSERT INTO cleanup_items (engagement_id, kind, location, detail, note, added_by)
         VALUES (?, ?, ?, ?, ?, ?) RETURNING id",
    )
    .bind(engagement_id)
    .bind(kind.key())
    .bind(&location)
    .bind(&detail)
    .bind(limit("Note", note.trim(), 5_000)?)
    .bind(&user.display_name)
    .fetch_one(pool)
    .await?;
    activity::record(
        pool,
        engagement_id,
        user,
        "cleanup.added",
        format!(
            "Added to the cleanup list: {} \"{detail}\" on {location}",
            kind.label()
        ),
    )
    .await?;
    Ok(id)
}

/// (detail, location) of an item on this engagement that this RFWT owns.
async fn own(
    pool: &SqlitePool,
    engagement_id: i64,
    item_id: i64,
) -> Result<(String, String), AppError> {
    let row: Option<(String, String, bool)> = sqlx::query_as(
        "SELECT detail, location, origin_instance IS NOT NULL FROM cleanup_items
         WHERE id = ? AND engagement_id = ?",
    )
    .bind(item_id)
    .bind(engagement_id)
    .fetch_optional(pool)
    .await?;
    match row {
        None => Err(AppError::NotFound),
        Some((_, _, true)) => Err(AppError::invalid(super::auth::MSG_FOREIGN)),
        Some((detail, location, false)) => Ok((detail, location)),
    }
}

/// Sets whether it is still there; a blank note keeps the existing one.
pub async fn set_status(
    pool: &SqlitePool,
    engagement_id: i64,
    user: &CurrentUser,
    item_id: i64,
    status: &str,
    note: &str,
) -> Result<(), AppError> {
    let status = CleanupStatus::from_key(status.trim())
        .ok_or_else(|| AppError::invalid("Status is present, removed or left."))?;
    let note = limit("Note", note.trim(), 5_000)?;
    let (detail, location) = own(pool, engagement_id, item_id).await?;
    sqlx::query(
        "UPDATE cleanup_items SET status = ?1, note = CASE WHEN ?2 = '' THEN note ELSE ?2 END,
                updated_at = strftime('%Y-%m-%dT%H:%M:%SZ', 'now')
         WHERE id = ?3",
    )
    .bind(status.key())
    .bind(note)
    .bind(item_id)
    .execute(pool)
    .await?;
    activity::record(
        pool,
        engagement_id,
        user,
        "cleanup.updated",
        format!("Marked \"{detail}\" on {location}: {}", status.label()),
    )
    .await
}

/// Removes an entry made by mistake; the log keeps what it said.
pub async fn delete(
    pool: &SqlitePool,
    engagement_id: i64,
    user: &CurrentUser,
    item_id: i64,
) -> Result<(), AppError> {
    let (detail, location) = own(pool, engagement_id, item_id).await?;
    sqlx::query("DELETE FROM cleanup_items WHERE id = ?")
        .bind(item_id)
        .execute(pool)
        .await?;
    activity::record(
        pool,
        engagement_id,
        user,
        "cleanup.deleted",
        format!("Deleted the cleanup entry \"{detail}\" on {location}"),
    )
    .await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn items_move_from_present_to_removed() {
        let pool = SqlitePool::connect("sqlite::memory:").await.unwrap();
        sqlx::migrate!("./migrations").run(&pool).await.unwrap();
        for sql in [
            "INSERT INTO users (username, display_name, password_hash) VALUES ('a', 'Ann', 'x')",
            "INSERT INTO engagements (name, client, kind, starts_on, ends_on, status)
             VALUES ('E', 'C', 'K', '2026-01-01', '2026-01-02', 'active')",
        ] {
            sqlx::query(sql).execute(&pool).await.unwrap();
        }
        let user = CurrentUser {
            id: 1,
            username: "a".into(),
            display_name: "Ann".into(),
            is_admin: false,
        };
        assert!(
            add(&pool, 1, &user, "virus", "dc01", "x", "")
                .await
                .is_err()
        );
        let id = add(
            &pool,
            1,
            &user,
            "account",
            "dc01",
            "svc_test",
            "made for PtH",
        )
        .await
        .unwrap();
        assert!(
            set_status(&pool, 2, &user, id, "removed", "")
                .await
                .is_err()
        );
        set_status(&pool, 1, &user, id, "removed", "")
            .await
            .unwrap();
        let items = list(&pool, 1).await.unwrap();
        assert_eq!(items[0].status, CleanupStatus::Removed);
        assert_eq!(items[0].note, "made for PtH");
        delete(&pool, 1, &user, id).await.unwrap();
        assert!(list(&pool, 1).await.unwrap().is_empty());
    }
}
