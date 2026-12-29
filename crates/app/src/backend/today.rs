//! Queries for "Today" on the engagement Overview (see `today_api`). Every
//! query is bound to one engagement and one user; which lists are run
//! depends on the user's role there.

use sqlx::SqlitePool;

use super::{
    AppError, activity,
    auth::{self, Need},
};
use crate::{
    model::{CurrentUser, EngagementStatus, Role, Severity},
    today_api::{
        MemberProgress, PentesterToday, PmToday, ReviewGroup, TODAY_ROWS, Today,
        TodayChecklistItem, TodayFinding, TodayList, TodayLists, TodayState, ViewerToday,
    },
};

/// The row limit as SQLite binds it.
const ROWS: i64 = TODAY_ROWS as i64;

/// The most findings read for the PM's review list before grouping.
const REVIEW_LIMIT: i64 = 200;

/// id, title, severity, note
type FindingRow = (i64, String, String, String);

/// Most severe first, then newest.
const BY_SEVERITY: &str = "CASE f.severity WHEN 'critical' THEN 0 WHEN 'high' THEN 1
     WHEN 'medium' THEN 2 WHEN 'low' THEN 3 ELSE 4 END, f.updated_at DESC, f.id DESC";

/// Today for `user` on the engagement. Non-members get
/// [`AppError::NotFound`] and nothing else; the role is read here, never
/// taken from the caller.
pub async fn load_for(
    pool: &SqlitePool,
    user: &CurrentUser,
    engagement_id: i64,
) -> Result<Today, AppError> {
    let role = auth::authorize(pool, user, engagement_id, Need::Read).await?;
    load(pool, engagement_id, user.id, role).await
}

/// Today for a member with `role` on the engagement.
async fn load(
    pool: &SqlitePool,
    engagement_id: i64,
    user_id: i64,
    role: Role,
) -> Result<Today, AppError> {
    let (status, managed_by, handoff): (String, Option<String>, Option<String>) =
        sqlx::query_as("SELECT status, managed_by, handoff_state FROM engagements WHERE id = ?")
            .bind(engagement_id)
            .fetch_optional(pool)
            .await?
            .ok_or(AppError::NotFound)?;
    let status = EngagementStatus::from_key(&status).ok_or(AppError::Internal)?;
    let field_copy = managed_by.is_some();

    // On a field copy everyone who can contribute is a tester: the PM's
    // duties (review, assignment, import) live on the PM's RFWT.
    let lists = if role.can_manage() && !field_copy {
        TodayLists::Pm(pm(pool, engagement_id, handoff.is_some()).await?)
    } else if role.can_contribute() {
        TodayLists::Pentester(pentester(pool, engagement_id, user_id, field_copy).await?)
    } else {
        TodayLists::Viewer(viewer(pool, engagement_id).await?)
    };

    Ok(Today {
        state: TodayState {
            status,
            next_step: next_step(status, handoff.as_deref(), field_copy).to_owned(),
            handoff,
            field_copy,
        },
        lists,
    })
}

/// One sentence on what comes next, from the engagement's status and where
/// its handoff stands.
fn next_step(status: EngagementStatus, handoff: Option<&str>, field_copy: bool) -> &'static str {
    if status == EngagementStatus::Closed {
        return "The engagement is closed. A PM can reopen it to make changes.";
    }
    if field_copy {
        return match handoff {
            Some("returned") => {
                "The final return was sent, so this field copy is read-only until the PM issues the engagement again."
            }
            _ => "Record your work here, then send a return to the PM.",
        };
    }
    match (status, handoff) {
        (_, Some("issued")) => {
            "The engagement was handed off. Next: import a return when one arrives from the field."
        }
        (_, Some("in_review")) => {
            "A return was imported. Next: review the findings that came with it."
        }
        (EngagementStatus::Reporting, _) => {
            "Reporting is under way. Next: finish the review, export the report, then close the engagement."
        }
        (_, Some("returned")) => {
            "The final return was imported. Next: finish the review and move the engagement to Reporting."
        }
        _ => {
            "Testing is under way. Next: move the engagement to Reporting when testing is finished."
        }
    }
}

fn finding(row: FindingRow) -> TodayFinding {
    let (id, title, severity, note) = row;
    TodayFinding {
        id,
        title,
        // The column has a CHECK, so an unknown key cannot be stored.
        severity: Severity::from_key(&severity).unwrap_or(Severity::Info),
        note,
    }
}

/// The first rows of a finding list and its full count. `note` and `filter`
/// are fixed SQL from this file, with `?1` the engagement and `?2` the user;
/// nothing from a request is ever put into them.
async fn finding_list(
    pool: &SqlitePool,
    engagement_id: i64,
    user_id: i64,
    note: &'static str,
    filter: &'static str,
) -> Result<TodayList<TodayFinding>, AppError> {
    let sql = format!(
        "SELECT f.id, f.title, f.severity, {note}, COUNT(*) OVER ()
         FROM findings f JOIN engagements e ON e.id = f.engagement_id
         WHERE f.engagement_id = ?1 AND {filter}
         ORDER BY {BY_SEVERITY} LIMIT ?3"
    );
    let rows: Vec<(i64, String, String, String, i64)> = sqlx::query_as(sqlx::AssertSqlSafe(sql))
        .bind(engagement_id)
        .bind(user_id)
        .bind(ROWS)
        .fetch_all(pool)
        .await?;
    Ok(TodayList {
        total: rows.first().map_or(0, |row| row.4),
        rows: rows
            .into_iter()
            .map(|(id, title, severity, note, _)| finding((id, title, severity, note)))
            .collect(),
    })
}

async fn pentester(
    pool: &SqlitePool,
    engagement_id: i64,
    user_id: i64,
    field_copy: bool,
) -> Result<PentesterToday, AppError> {
    let assigned = finding_list(
        pool,
        engagement_id,
        user_id,
        "''",
        "EXISTS (SELECT 1 FROM finding_assignees a
                 WHERE a.finding_id = f.id AND a.assignee_user_id = ?2)",
    )
    .await?;
    // A field copy owns the findings written on it; on a shared server the
    // person who created the finding makes the change.
    let changes_requested = finding_list(
        pool,
        engagement_id,
        user_id,
        "f.review_note",
        "f.review_state = 'changes_requested'
         AND ((e.managed_by IS NOT NULL AND f.origin_instance IS NULL)
           OR (e.managed_by IS NULL AND f.created_by = ?2))",
    )
    .await?;
    let no_evidence = finding_list(
        pool,
        engagement_id,
        user_id,
        "''",
        "f.created_by = ?2
         AND NOT EXISTS (SELECT 1 FROM evidence_links l WHERE l.finding_id = f.id)",
    )
    .await?;

    // Items the person touched (a note, or a status put back) that still
    // have no result.
    let rows: Vec<(i64, String, String)> = sqlx::query_as(
        "SELECT id, ref, title FROM checklist_items
         WHERE engagement_id = ? AND updated_by = ? AND status = 'not-started'
         ORDER BY updated_at DESC, position LIMIT ?",
    )
    .bind(engagement_id)
    .bind(user_id)
    .bind(ROWS)
    .fetch_all(pool)
    .await?;
    let total: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM checklist_items
         WHERE engagement_id = ? AND updated_by = ? AND status = 'not-started'",
    )
    .bind(engagement_id)
    .bind(user_id)
    .fetch_one(pool)
    .await?;
    let checklist = TodayList {
        rows: rows
            .into_iter()
            .map(|(id, item_ref, title)| TodayChecklistItem {
                id,
                item_ref,
                title,
            })
            .collect(),
        total,
    };

    let last_return: Option<String> = if field_copy {
        sqlx::query_scalar(
            "SELECT MAX(at) FROM packages WHERE engagement_id = ? AND direction = 'out'",
        )
        .bind(engagement_id)
        .fetch_one(pool)
        .await?
    } else {
        None
    };

    Ok(PentesterToday {
        assigned,
        changes_requested,
        no_evidence,
        checklist,
        can_send: field_copy,
        last_return,
    })
}

async fn pm(pool: &SqlitePool, engagement_id: i64, can_import: bool) -> Result<PmToday, AppError> {
    // Newest first; the name is the person the handoff was made for.
    let rows: Vec<(i64, String, String, String)> = sqlx::query_as(
        "SELECT f.id, f.title, f.severity,
                COALESCE((SELECT u.display_name FROM handoff_pairings h
                          JOIN users u ON u.id = h.user_id
                          WHERE h.engagement_id = f.engagement_id
                            AND h.peer_instance_id = f.origin_instance
                          ORDER BY h.id DESC LIMIT 1),
                         'a field copy')
         FROM findings f
         WHERE f.engagement_id = ? AND f.review_state = 'pending'
           AND f.origin_instance IS NOT NULL
         ORDER BY f.updated_at DESC, f.id DESC LIMIT ?",
    )
    .bind(engagement_id)
    .bind(REVIEW_LIMIT)
    .fetch_all(pool)
    .await?;
    let mut review: Vec<ReviewGroup> = Vec::new();
    for (id, title, severity, from) in rows {
        let at = match review.iter().position(|g| g.from == from) {
            Some(at) => at,
            None => {
                review.push(ReviewGroup {
                    from,
                    findings: TodayList::default(),
                });
                review.len() - 1
            }
        };
        let group = &mut review[at];
        group.findings.total += 1;
        if group.findings.rows.len() < TODAY_ROWS {
            group
                .findings
                .rows
                .push(finding((id, title, severity, String::new())));
        }
    }
    review.sort_by_key(|g| g.from.to_lowercase());

    let unassigned = finding_list(
        pool,
        engagement_id,
        0,
        "''",
        "NOT EXISTS (SELECT 1 FROM finding_assignees a WHERE a.finding_id = f.id)",
    )
    .await?;

    let rows: Vec<(i64, String, String, i64, i64)> = sqlx::query_as(
        "SELECT u.id, u.display_name, m.role,
                (SELECT COUNT(*) FROM findings f
                 WHERE f.engagement_id = m.engagement_id AND f.created_by = u.id),
                (SELECT COUNT(*) FROM checklist_items c
                 WHERE c.engagement_id = m.engagement_id AND c.updated_by = u.id)
         FROM members m JOIN users u ON u.id = m.user_id
         WHERE m.engagement_id = ? AND m.role IN ('pm', 'pentester')
         ORDER BY u.display_name COLLATE NOCASE, u.id",
    )
    .bind(engagement_id)
    .fetch_all(pool)
    .await?;
    let progress = rows
        .into_iter()
        .filter_map(|(user_id, name, role, findings, checklist_items)| {
            Some(MemberProgress {
                user_id,
                name,
                role: Role::from_key(&role)?,
                findings,
                checklist_items,
            })
        })
        .collect();

    Ok(PmToday {
        review,
        unassigned,
        progress,
        can_import,
    })
}

async fn viewer(pool: &SqlitePool, engagement_id: i64) -> Result<ViewerToday, AppError> {
    let rows: Vec<(String, i64)> = sqlx::query_as(
        "SELECT severity, COUNT(*) FROM findings WHERE engagement_id = ? GROUP BY severity",
    )
    .bind(engagement_id)
    .fetch_all(pool)
    .await?;
    let severity = Severity::ALL
        .iter()
        .map(|s| {
            let n = rows
                .iter()
                .find(|(key, _)| key == s.key())
                .map_or(0, |(_, n)| *n);
            (*s, n)
        })
        .collect();
    let recent = activity::list(pool, engagement_id, None, ROWS).await?;
    Ok(ViewerToday { severity, recent })
}

#[cfg(test)]
mod tests {
    use sqlx::AssertSqlSafe;

    use super::*;

    async fn run(pool: &SqlitePool, sql: &str) {
        sqlx::raw_sql(AssertSqlSafe(sql.to_owned()))
            .execute(pool)
            .await
            .unwrap();
    }

    fn user(id: i64) -> CurrentUser {
        CurrentUser {
            id,
            username: format!("u{id}"),
            display_name: format!("U{id}"),
            is_admin: false,
        }
    }

    /// Engagement 1 with Pat (2, PM), Tess (3, pentester), Tom (4,
    /// pentester) and Vic (5, viewer). Olga (6) is on engagement 2 only.
    ///
    /// Findings on engagement 1:
    /// 10 Tess's, high, assigned to Tess, changes requested, has evidence;
    /// 11 Tess's, low, unassigned, no evidence;
    /// 12 Tom's, critical, assigned to Tess, no evidence;
    /// 13 and 14 from Tess's field copy, pending review, unassigned;
    /// 15 from an unknown field copy, pending review, unassigned.
    async fn pool() -> SqlitePool {
        let pool = SqlitePool::connect("sqlite::memory:").await.unwrap();
        sqlx::migrate!("./migrations").run(&pool).await.unwrap();
        run(
            &pool,
            "INSERT INTO users (id, username, display_name, password_hash, is_admin)
               VALUES (1, 'admin', 'Admin', 'x', 1), (2, 'pat', 'Pat', 'x', 0),
                      (3, 'tess', 'Tess', 'x', 0), (4, 'tom', 'Tom', 'x', 0),
                      (5, 'vic', 'Vic', 'x', 0), (6, 'olga', 'Olga', 'x', 0);
             INSERT INTO engagements (id, name, client, kind, starts_on, ends_on, status)
               VALUES (1, 'E1', 'C', 'Web', '2026-01-01', '2026-01-31', 'active'),
                      (2, 'E2', 'C', 'Web', '2026-01-01', '2026-01-31', 'active');
             INSERT INTO members (engagement_id, user_id, role)
               VALUES (1, 2, 'pm'), (1, 3, 'pentester'), (1, 4, 'pentester'),
                      (1, 5, 'viewer'), (2, 6, 'pm');
             INSERT INTO handoff_pairings (engagement_id, user_id, secret, peer_instance_id)
               VALUES (1, 3, 's', 'field-tess');
             INSERT INTO findings (id, engagement_id, title, severity, created_by,
                                   review_state, review_note, origin_instance)
               VALUES (10, 1, 'Tess high', 'high', 3, 'changes_requested', 'Add the request', NULL),
                      (11, 1, 'Tess low', 'low', 3, 'pending', '', NULL),
                      (12, 1, 'Tom critical', 'critical', 4, 'approved', '', NULL),
                      (13, 1, 'Field one', 'medium', 3, 'pending', '', 'field-tess'),
                      (14, 1, 'Field two', 'info', 3, 'pending', '', 'field-tess'),
                      (15, 1, 'Field stray', 'low', 4, 'pending', '', 'field-other'),
                      (20, 2, 'Other engagement', 'high', 3, 'changes_requested', 'x', NULL);
             INSERT INTO finding_assignees (finding_id, assignee_user_id)
               VALUES (10, 3), (12, 3), (20, 3);
             INSERT INTO evidence (id, engagement_id, kind, title, body, sha256, created_by)
               VALUES (1, 1, 'output', 'scan', 'out', 'x', 3);
             INSERT INTO evidence_links (evidence_id, finding_id) VALUES (1, 10);
             INSERT INTO checklist_items
               (id, engagement_id, position, source, ref, category, title, status, updated_by,
                updated_at)
               VALUES (1, 1, 1, 'L', 'A-1', 'c', 'Started by Tess', 'not-started', 3, '2026-01-02 10:00'),
                      (2, 1, 2, 'L', 'A-2', 'c', 'Done by Tess', 'no-issue', 3, '2026-01-02 11:00'),
                      (3, 1, 3, 'L', 'A-3', 'c', 'Started by Tom', 'not-started', 4, '2026-01-02 12:00'),
                      (4, 1, 4, 'L', 'A-4', 'c', 'Untouched', 'not-started', NULL, NULL);
             INSERT INTO activity (engagement_id, user_id, actor, action, summary)
               VALUES (1, 3, 'Tess', 'finding.created', 'created a finding'),
                      (2, 6, 'Olga', 'finding.created', 'secret of engagement 2');",
        )
        .await;
        pool
    }

    fn ids(list: &TodayList<TodayFinding>) -> Vec<i64> {
        list.rows.iter().map(|f| f.id).collect()
    }

    #[tokio::test]
    async fn pentester_sees_their_own_work() {
        let pool = pool().await;
        let today = load_for(&pool, &user(3), 1).await.unwrap();
        assert!(!today.state.field_copy);
        let TodayLists::Pentester(p) = today.lists else {
            panic!("a pentester gets the pentester lists");
        };
        // Most severe first; finding 20 is on another engagement.
        assert_eq!(ids(&p.assigned), [12, 10]);
        assert_eq!(p.assigned.total, 2);
        assert_eq!(ids(&p.changes_requested), [10]);
        assert_eq!(p.changes_requested.rows[0].note, "Add the request");
        // Created by Tess, nothing linked: 11 and the two from her field copy.
        assert_eq!(ids(&p.no_evidence), [13, 11, 14]);
        assert_eq!(
            p.checklist.rows.iter().map(|i| i.id).collect::<Vec<_>>(),
            [1]
        );
        assert_eq!(p.checklist.total, 1);
        // Not a field copy: nothing to send.
        assert!(!p.can_send);
        assert_eq!(p.last_return, None);
    }

    #[tokio::test]
    async fn another_pentester_does_not_see_those_rows() {
        let pool = pool().await;
        let TodayLists::Pentester(p) = load_for(&pool, &user(4), 1).await.unwrap().lists else {
            panic!("a pentester gets the pentester lists");
        };
        assert!(p.assigned.is_empty());
        // Finding 10 was created by Tess, so the request is hers.
        assert!(p.changes_requested.is_empty());
        assert_eq!(ids(&p.no_evidence), [12, 15]);
        assert_eq!(
            p.checklist.rows.iter().map(|i| i.id).collect::<Vec<_>>(),
            [3]
        );
    }

    #[tokio::test]
    async fn lists_stop_at_seven_rows_and_keep_the_count() {
        let pool = pool().await;
        for n in 100..110 {
            run(
                &pool,
                &format!(
                    "INSERT INTO findings (id, engagement_id, title, severity, created_by)
                       VALUES ({n}, 1, 'More {n}', 'low', 3)"
                ),
            )
            .await;
        }
        let TodayLists::Pentester(p) = load_for(&pool, &user(3), 1).await.unwrap().lists else {
            panic!("a pentester gets the pentester lists");
        };
        assert_eq!(p.no_evidence.rows.len(), TODAY_ROWS);
        assert_eq!(p.no_evidence.total, 13);
    }

    #[tokio::test]
    async fn field_copy_owns_change_requests_and_shows_the_last_return() {
        let pool = pool().await;
        run(
            &pool,
            "UPDATE engagements SET managed_by = 'pm-rfwt', handoff_state = 'issued' WHERE id = 1;
             UPDATE findings SET review_state = 'changes_requested', review_note = 'Fix it'
               WHERE id IN (12, 13);
             INSERT INTO packages (id, engagement_id, direction, kind, signer_instance_id, seq, at)
               VALUES ('a', 1, 'in', 'issue', 'pm-rfwt', 1, '2026-01-01T08:00:00Z'),
                      ('b', 1, 'out', 'return', 'me', 1, '2026-01-02T17:00:00Z'),
                      ('c', 1, 'out', 'return', 'me', 2, '2026-01-03T17:00:00Z');",
        )
        .await;
        let today = load_for(&pool, &user(4), 1).await.unwrap();
        assert!(today.state.field_copy);
        let TodayLists::Pentester(p) = today.lists else {
            panic!("a pentester gets the pentester lists");
        };
        // Written here (no origin), whoever created them; 13 came from elsewhere.
        assert_eq!(ids(&p.changes_requested), [12, 10]);
        assert!(p.can_send);
        assert_eq!(p.last_return.as_deref(), Some("2026-01-03T17:00:00Z"));

        // A PM on a field copy tests too: the PM's lists live on the PM's RFWT.
        let today = load_for(&pool, &user(2), 1).await.unwrap();
        assert!(matches!(today.lists, TodayLists::Pentester(_)));
    }

    #[tokio::test]
    async fn pm_sees_review_groups_unassigned_and_progress() {
        let pool = pool().await;
        let today = load_for(&pool, &user(2), 1).await.unwrap();
        assert_eq!(today.state.status, EngagementStatus::Active);
        let TodayLists::Pm(pm) = today.lists else {
            panic!("a PM gets the PM lists");
        };
        let groups: Vec<(&str, Vec<i64>)> = pm
            .review
            .iter()
            .map(|g| (g.from.as_str(), ids(&g.findings)))
            .collect();
        assert_eq!(groups, [("a field copy", vec![15]), ("Tess", vec![14, 13])]);
        assert_eq!(ids(&pm.unassigned), [13, 15, 11, 14]);
        assert_eq!(pm.unassigned.total, 4);
        let progress: Vec<(&str, i64, i64)> = pm
            .progress
            .iter()
            .map(|m| (m.name.as_str(), m.findings, m.checklist_items))
            .collect();
        // The viewer is not listed.
        assert_eq!(progress, [("Pat", 0, 0), ("Tess", 4, 2), ("Tom", 2, 1)]);
        // Never handed off: nothing to import.
        assert!(!pm.can_import);

        run(
            &pool,
            "UPDATE engagements SET handoff_state = 'in_review' WHERE id = 1",
        )
        .await;
        let today = load_for(&pool, &user(2), 1).await.unwrap();
        assert!(today.state.next_step.contains("review"));
        let TodayLists::Pm(pm) = today.lists else {
            panic!("a PM gets the PM lists");
        };
        assert!(pm.can_import);
    }

    #[tokio::test]
    async fn viewer_gets_state_counts_and_recent_changes_only() {
        let pool = pool().await;
        let today = load_for(&pool, &user(5), 1).await.unwrap();
        assert_eq!(today.state.handoff, None);
        let TodayLists::Viewer(v) = today.lists else {
            panic!("a viewer gets the viewer lists");
        };
        assert_eq!(
            v.severity,
            [
                (Severity::Critical, 1),
                (Severity::High, 1),
                (Severity::Medium, 1),
                (Severity::Low, 2),
                (Severity::Info, 1),
            ]
        );
        // Engagement 2's entry is not here.
        assert_eq!(v.recent.len(), 1);
        assert_eq!(v.recent[0].actor, "Tess");
    }

    #[tokio::test]
    async fn non_member_gets_nothing() {
        let pool = pool().await;
        // Olga is on engagement 2 only; the administrator is on neither.
        assert!(matches!(
            load_for(&pool, &user(6), 1).await,
            Err(AppError::NotFound)
        ));
        assert!(matches!(
            load_for(&pool, &user(1), 1).await,
            Err(AppError::NotFound)
        ));
        assert!(matches!(
            load_for(&pool, &user(6), 99).await,
            Err(AppError::NotFound)
        ));
    }

    #[test]
    fn next_step_follows_status_and_handoff() {
        use EngagementStatus::{Active, Closed, Reporting};
        assert!(next_step(Closed, Some("issued"), false).contains("closed"));
        assert!(next_step(Active, None, false).contains("Testing"));
        assert!(next_step(Active, Some("issued"), false).contains("import a return"));
        assert!(next_step(Reporting, None, false).contains("export the report"));
        assert!(next_step(Active, Some("issued"), true).contains("send a return"));
        assert!(next_step(Active, Some("returned"), true).contains("read-only"));
    }
}
