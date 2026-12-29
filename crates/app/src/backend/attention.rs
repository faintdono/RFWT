//! Counts of what waits for one person on an engagement (see
//! [`Attention`]). Callers authorize the user for the engagement first and
//! pass the role that came back.

use sqlx::SqlitePool;

use super::AppError;
use crate::{attention_api::Attention, model::Role};

/// The review list on the Handoff page shows at most this many findings
/// (`api::review_queue`), so its count stops here too.
const REVIEW_LIST_MAX: i64 = 200;

pub async fn counts(
    pool: &SqlitePool,
    engagement_id: i64,
    role: Role,
) -> Result<Attention, AppError> {
    let (field, handed_off): (bool, bool) = sqlx::query_as(
        "SELECT managed_by IS NOT NULL, handoff_state IS NOT NULL
         FROM engagements WHERE id = ? AND deleted_at IS NULL",
    )
    .bind(engagement_id)
    .fetch_optional(pool)
    .await?
    .ok_or(AppError::NotFound)?;

    // Who reviews: a PM on the PM's RFWT. Who is asked to change a finding:
    // the pentester on a field copy. The same people use the Handoff page.
    let reviews = if field {
        role.can_contribute()
    } else {
        role.can_manage()
    };
    let waiting = if !reviews {
        0
    } else if field {
        count(
            pool,
            "SELECT COUNT(*) FROM findings
             WHERE engagement_id = ? AND origin_instance IS NULL
               AND review_state = 'changes_requested'",
            engagement_id,
        )
        .await?
    } else {
        count(
            pool,
            "SELECT COUNT(*) FROM findings
             WHERE engagement_id = ? AND origin_instance IS NOT NULL
               AND review_state = 'pending'",
            engagement_id,
        )
        .await?
    };
    // The review list has the same rows, except that the PM's RFWT shows
    // none before the engagement was handed off (keep in step with
    // `api::review_queue`).
    let handoff = if field || handed_off {
        waiting.min(REVIEW_LIST_MAX)
    } else {
        0
    };
    let unsorted = if role.can_contribute() {
        count(
            pool,
            "SELECT COUNT(*) FROM evidence v
             WHERE v.engagement_id = ?
               AND NOT EXISTS (SELECT 1 FROM evidence_links l WHERE l.evidence_id = v.id)",
            engagement_id,
        )
        .await?
    } else {
        0
    };
    Ok(Attention {
        findings: waiting,
        unsorted,
        handoff,
    })
}

async fn count(pool: &SqlitePool, sql: &'static str, engagement_id: i64) -> Result<i64, AppError> {
    let (n,): (i64,) = sqlx::query_as(sql)
        .bind(engagement_id)
        .fetch_one(pool)
        .await?;
    Ok(n)
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn pool() -> SqlitePool {
        let pool = SqlitePool::connect("sqlite::memory:").await.unwrap();
        sqlx::migrate!("./migrations").run(&pool).await.unwrap();
        for sql in [
            "INSERT INTO users (username, display_name, password_hash) VALUES ('a', 'Ann', 'x')",
            "INSERT INTO engagements (name, client, kind, starts_on, ends_on, status, scope)
             VALUES ('E', 'C', 'K', '2026-01-01', '2026-01-02', 'active', '')",
            "INSERT INTO engagements (name, client, kind, starts_on, ends_on, status, scope)
             VALUES ('Other', 'C', 'K', '2026-01-01', '2026-01-02', 'active', '')",
            // One written here, two from a field copy (one already approved),
            // and one from a field copy on another engagement.
            "INSERT INTO findings (engagement_id, title, severity, created_by)
             VALUES (1, 'Local', 'low', 1)",
            "INSERT INTO findings (engagement_id, title, severity, created_by, origin_instance)
             VALUES (1, 'From the field', 'high', 1, 'peer')",
            "INSERT INTO findings (engagement_id, title, severity, created_by, origin_instance,
                                   review_state)
             VALUES (1, 'Approved', 'high', 1, 'peer', 'approved')",
            "INSERT INTO findings (engagement_id, title, severity, created_by, origin_instance)
             VALUES (2, 'Elsewhere', 'high', 1, 'peer')",
            // Two pieces of evidence, one linked to a finding.
            "INSERT INTO evidence (engagement_id, kind, title, sha256, created_by)
             VALUES (1, 'output', 'linked', 'x', 1)",
            "INSERT INTO evidence (engagement_id, kind, title, sha256, created_by)
             VALUES (1, 'output', 'loose', 'x', 1)",
            "INSERT INTO evidence (engagement_id, kind, title, sha256, created_by)
             VALUES (2, 'output', 'loose elsewhere', 'x', 1)",
            "INSERT INTO evidence_links (evidence_id, finding_id, created_by) VALUES (1, 1, 1)",
        ] {
            sqlx::query(sql).execute(&pool).await.unwrap();
        }
        pool
    }

    #[tokio::test]
    async fn the_pms_rfwt_counts_what_the_pm_has_to_review() {
        let pool = pool().await;
        // Not handed off: the Handoff page lists nothing yet.
        assert_eq!(
            counts(&pool, 1, Role::Pm).await.unwrap(),
            Attention {
                findings: 1,
                unsorted: 1,
                handoff: 0
            }
        );
        sqlx::query("UPDATE engagements SET handoff_state = 'issued' WHERE id = 1")
            .execute(&pool)
            .await
            .unwrap();
        assert_eq!(
            counts(&pool, 1, Role::Pm).await.unwrap(),
            Attention {
                findings: 1,
                unsorted: 1,
                handoff: 1
            }
        );
        // A pentester does not review, but can sort evidence; a viewer has
        // nothing waiting.
        assert_eq!(
            counts(&pool, 1, Role::Pentester).await.unwrap(),
            Attention {
                findings: 0,
                unsorted: 1,
                handoff: 0
            }
        );
        assert_eq!(
            counts(&pool, 1, Role::Viewer).await.unwrap(),
            Attention::default()
        );
        assert!(counts(&pool, 99, Role::Pm).await.is_err());
    }

    #[tokio::test]
    async fn a_field_copy_counts_the_changes_the_pm_asked_for() {
        let pool = pool().await;
        sqlx::query(
            "UPDATE engagements SET managed_by = 'hub', handoff_state = 'issued' WHERE id = 1",
        )
        .execute(&pool)
        .await
        .unwrap();
        assert_eq!(counts(&pool, 1, Role::Pentester).await.unwrap().findings, 0);
        // Only findings written on this copy count, not the PM's own.
        sqlx::query(
            "UPDATE findings SET review_state = 'changes_requested' WHERE engagement_id = 1",
        )
        .execute(&pool)
        .await
        .unwrap();
        assert_eq!(
            counts(&pool, 1, Role::Pentester).await.unwrap(),
            Attention {
                findings: 1,
                unsorted: 1,
                handoff: 1
            }
        );
        assert_eq!(
            counts(&pool, 1, Role::Viewer).await.unwrap(),
            Attention::default()
        );
    }
}
