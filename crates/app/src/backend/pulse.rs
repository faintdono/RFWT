//! A cheap change marker for one engagement, polled by open pages so they can
//! reload what other people changed. Every change writes an entry to the
//! append-only activity log, so the newest entry and the number of entries say
//! whether anything happened. The marker is a hash of those two numbers and the
//! engagement's uuid: it can be compared for equality and tells a reader
//! nothing else (not how busy the engagement is, nor what changed).

use sha2::{Digest, Sha256};
use sqlx::SqlitePool;

use super::{
    AppError,
    auth::{self, Need},
    hex,
};
use crate::model::CurrentUser;

/// The marker for the engagement, for a user who may read it.
pub async fn pulse(
    pool: &SqlitePool,
    user: &CurrentUser,
    engagement_id: i64,
) -> Result<String, AppError> {
    auth::authorize(pool, user, engagement_id, Need::Read).await?;
    marker(pool, engagement_id).await
}

/// The marker of an engagement, without checking who asks.
async fn marker(pool: &SqlitePool, engagement_id: i64) -> Result<String, AppError> {
    let (uuid, newest, count): (String, i64, i64) = sqlx::query_as(
        "SELECT e.uuid, COALESCE(MAX(a.id), 0), COUNT(a.id)
         FROM engagements e LEFT JOIN activity a ON a.engagement_id = e.id
         WHERE e.id = ?",
    )
    .bind(engagement_id)
    .fetch_optional(pool)
    .await?
    .ok_or(AppError::NotFound)?;
    let mut h = Sha256::new();
    h.update(b"rfwt-pulse-v1\0");
    for part in [uuid, newest.to_string(), count.to_string()] {
        h.update((part.len() as u64).to_be_bytes());
        h.update(part.as_bytes());
    }
    Ok(hex(&h.finalize()[..12]))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::backend::activity;

    fn user(id: i64) -> CurrentUser {
        CurrentUser {
            id,
            username: format!("u{id}"),
            display_name: format!("User {id}"),
            is_admin: false,
        }
    }

    async fn setup() -> SqlitePool {
        let pool = SqlitePool::connect("sqlite::memory:").await.unwrap();
        sqlx::migrate!("./migrations").run(&pool).await.unwrap();
        for sql in [
            "INSERT INTO users (username, display_name, password_hash) VALUES ('pm', 'Pia', 'x')",
            "INSERT INTO users (username, display_name, password_hash) VALUES ('vera', 'Vera', 'x')",
            "INSERT INTO users (username, display_name, password_hash) VALUES ('out', 'Out', 'x')",
            "INSERT INTO engagements (name, client, kind, starts_on, ends_on, status)
             VALUES ('E', 'C', 'K', '2026-01-01', '2026-01-02', 'active')",
            "INSERT INTO engagements (name, client, kind, starts_on, ends_on, status)
             VALUES ('Other', 'C', 'K', '2026-01-01', '2026-01-02', 'active')",
            "INSERT INTO members (engagement_id, user_id, role) VALUES (1, 1, 'pm')",
            "INSERT INTO members (engagement_id, user_id, role) VALUES (1, 2, 'viewer')",
            "INSERT INTO members (engagement_id, user_id, role) VALUES (2, 3, 'pm')",
        ] {
            sqlx::query(sql).execute(&pool).await.unwrap();
        }
        pool
    }

    #[tokio::test]
    async fn only_members_can_read_the_marker() {
        let pool = setup().await;
        // A viewer reads; polling needs nothing more.
        assert!(pulse(&pool, &user(2), 1).await.is_ok());
        assert!(pulse(&pool, &user(1), 1).await.is_ok());
        // Not a member of engagement 1: the same answer as for one that does
        // not exist.
        assert_eq!(pulse(&pool, &user(3), 1).await, Err(AppError::NotFound));
        assert_eq!(pulse(&pool, &user(1), 99).await, Err(AppError::NotFound));
        assert_eq!(pulse(&pool, &user(1), 2).await, Err(AppError::NotFound));
    }

    #[tokio::test]
    async fn the_marker_changes_with_activity_on_that_engagement_only() {
        let pool = setup().await;
        let first = pulse(&pool, &user(1), 1).await.unwrap();
        assert_eq!(pulse(&pool, &user(2), 1).await.unwrap(), first, "stable");
        assert!(first.chars().all(|c| c.is_ascii_hexdigit()));

        activity::record(&pool, 2, &user(3), "finding.created", "Created finding")
            .await
            .unwrap();
        assert_eq!(
            pulse(&pool, &user(1), 1).await.unwrap(),
            first,
            "another engagement's activity does not count"
        );

        activity::record(&pool, 1, &user(1), "finding.created", "Created finding")
            .await
            .unwrap();
        let second = pulse(&pool, &user(2), 1).await.unwrap();
        assert_ne!(second, first);
        activity::record(&pool, 1, &user(1), "finding.updated", "Updated finding")
            .await
            .unwrap();
        let third = pulse(&pool, &user(2), 1).await.unwrap();
        assert!(third != second && third != first);
        // A fixed-size hash, not the counters themselves.
        assert_eq!(third.len(), 24);
    }
}
