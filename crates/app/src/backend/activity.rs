//! Engagement activity log: the chain-of-custody record. Rows are append-only
//! (enforced by database triggers); each records the actor, a machine-readable
//! action and a sentence a client or reviewer can read.
//!
//! Entries are also hash-chained: each instance keeps one chain per
//! engagement, numbered by `lseq`, where every entry's hash covers its content
//! and the previous entry's hash. [`verify`] recomputes the chains. On its own
//! a chain only shows that the log is internally consistent; it becomes
//! tamper-evident once a chain head is recorded somewhere else (engagement
//! packages carry it, see docs/offline-field-mode-design.md).

use sha2::{Digest, Sha256};
use sqlx::{SqliteConnection, SqlitePool};

use super::{AppError, hex, identity};
use crate::model::{ActivityEntry, CurrentUser, EvidenceKind, EvidenceOwner, csv_row};

/// Records one action on an engagement.
pub async fn record(
    pool: &SqlitePool,
    engagement_id: i64,
    user: &CurrentUser,
    action: &str,
    summary: impl Into<String>,
) -> Result<(), AppError> {
    // IMMEDIATE: take the write lock before reading the chain head, so two
    // concurrent entries can never both claim the same `lseq`.
    let mut tx = pool.begin_with("BEGIN IMMEDIATE").await?;
    append(
        &mut tx,
        engagement_id,
        Some(user.id),
        &user.display_name,
        action,
        &summary.into(),
    )
    .await?;
    tx.commit().await?;
    Ok(())
}

/// The content an entry's hash covers.
pub struct ChainFields<'a> {
    pub engagement_uuid: &'a str,
    pub uuid: &'a str,
    pub instance_id: &'a str,
    pub lseq: i64,
    pub at: &'a str,
    pub actor: &'a str,
    pub action: &'a str,
    pub summary: &'a str,
    pub prev_hash: &'a str,
}

/// SHA-256 over a versioned, length-prefixed encoding of the fields, so no
/// two different entries can encode to the same bytes. Hex.
pub fn entry_hash(f: &ChainFields<'_>) -> String {
    let lseq = f.lseq.to_string();
    let mut h = Sha256::new();
    h.update(b"rfwt-activity-v1\0");
    for field in [
        f.engagement_uuid,
        f.uuid,
        f.instance_id,
        &lseq,
        f.at,
        f.actor,
        f.action,
        f.summary,
        f.prev_hash,
    ] {
        h.update((field.len() as u64).to_be_bytes());
        h.update(field.as_bytes());
    }
    hex(&h.finalize())
}

/// The last (lseq, hash) of this instance's chain on an engagement.
async fn chain_head(
    conn: &mut SqliteConnection,
    engagement_id: i64,
    instance_id: &str,
) -> Result<(i64, String), AppError> {
    let head: Option<(i64, String)> = sqlx::query_as(
        "SELECT lseq, hash FROM activity
         WHERE engagement_id = ? AND instance_id = ? AND lseq IS NOT NULL
         ORDER BY lseq DESC LIMIT 1",
    )
    .bind(engagement_id)
    .bind(instance_id)
    .fetch_optional(&mut *conn)
    .await?;
    Ok(head.unwrap_or((0, String::new())))
}

async fn engagement_uuid(
    conn: &mut SqliteConnection,
    engagement_id: i64,
) -> Result<String, AppError> {
    let (uuid,): (String,) = sqlx::query_as("SELECT uuid FROM engagements WHERE id = ?")
        .bind(engagement_id)
        .fetch_one(&mut *conn)
        .await?;
    Ok(uuid)
}

/// Appends one chained entry. Must run inside a write transaction.
pub async fn append(
    conn: &mut SqliteConnection,
    engagement_id: i64,
    user_id: Option<i64>,
    actor: &str,
    action: &str,
    summary: &str,
) -> Result<(), AppError> {
    let instance_id = identity::ensure(conn).await?;
    let engagement_uuid = engagement_uuid(conn, engagement_id).await?;
    let (last, prev_hash) = chain_head(conn, engagement_id, &instance_id).await?;
    let (at,): (String,) = sqlx::query_as("SELECT strftime('%Y-%m-%dT%H:%M:%SZ', 'now')")
        .fetch_one(&mut *conn)
        .await?;
    let uuid = identity::new_uuid()?;
    let lseq = last + 1;
    let hash = entry_hash(&ChainFields {
        engagement_uuid: &engagement_uuid,
        uuid: &uuid,
        instance_id: &instance_id,
        lseq,
        at: &at,
        actor,
        action,
        summary,
        prev_hash: &prev_hash,
    });
    sqlx::query(
        "INSERT INTO activity
           (engagement_id, user_id, actor, action, summary, at,
            uuid, instance_id, lseq, prev_hash, hash)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
    )
    .bind(engagement_id)
    .bind(user_id)
    .bind(actor)
    .bind(action)
    .bind(summary)
    .bind(&at)
    .bind(&uuid)
    .bind(&instance_id)
    .bind(lseq)
    .bind(&prev_hash)
    .bind(&hash)
    .execute(&mut *conn)
    .await?;
    Ok(())
}

/// Adds entries written before the log was chained (no hash yet) to this
/// instance's chains, oldest first. Runs on every start; usually a no-op.
/// Returns how many entries were sealed.
pub async fn seal_legacy(pool: &SqlitePool) -> Result<u64, AppError> {
    let mut tx = pool.begin_with("BEGIN IMMEDIATE").await?;
    let rows: Vec<(i64, i64, String, String, String, String, String)> = sqlx::query_as(
        "SELECT id, engagement_id, uuid, at, actor, action, summary FROM activity
         WHERE hash IS NULL ORDER BY engagement_id, id",
    )
    .fetch_all(&mut *tx)
    .await?;
    if rows.is_empty() {
        return Ok(0);
    }
    let instance_id = identity::ensure(&mut tx).await?;
    let mut current: Option<(i64, String, i64, String)> = None; // engagement, uuid, lseq, hash
    for (id, engagement_id, uuid, at, actor, action, summary) in &rows {
        let (eng_uuid, last, prev) = match &current {
            Some((e, u, l, h)) if e == engagement_id => (u.clone(), *l, h.clone()),
            _ => {
                let u = engagement_uuid(&mut tx, *engagement_id).await?;
                let (l, h) = chain_head(&mut tx, *engagement_id, &instance_id).await?;
                (u, l, h)
            }
        };
        let lseq = last + 1;
        let hash = entry_hash(&ChainFields {
            engagement_uuid: &eng_uuid,
            uuid,
            instance_id: &instance_id,
            lseq,
            at,
            actor,
            action,
            summary,
            prev_hash: &prev,
        });
        sqlx::query(
            "UPDATE activity SET instance_id = ?, lseq = ?, prev_hash = ?, hash = ? WHERE id = ?",
        )
        .bind(&instance_id)
        .bind(lseq)
        .bind(&prev)
        .bind(&hash)
        .bind(id)
        .execute(&mut *tx)
        .await?;
        current = Some((*engagement_id, eng_uuid, lseq, hash));
    }
    tx.commit().await?;
    Ok(rows.len() as u64)
}

/// What is wrong with an entry as the next link of a chain whose last checked
/// entry is `head` (its `lseq` and hash; `None` at the start of the chain), or
/// `None` when it follows on and its stored `hash` is the hash of its fields.
/// The server log is checked with this too (see `backend::server_log`).
pub fn link_problem(
    head: Option<&(i64, String)>,
    entry: &ChainFields<'_>,
    hash: &str,
) -> Option<String> {
    let lseq = entry.lseq;
    let (expected_lseq, expected_prev) = head.map_or((1, ""), |(l, h)| (l + 1, h.as_str()));
    if lseq != expected_lseq {
        Some(format!(
            "entry {lseq} found where {expected_lseq} was expected (missing or reordered entries)"
        ))
    } else if entry.prev_hash != expected_prev {
        Some(format!("entry {lseq} does not link to entry {}", lseq - 1))
    } else if entry_hash(entry) != hash {
        Some(format!("entry {lseq} was changed after it was written"))
    } else {
        None
    }
}

/// The result of checking one chain (one instance on one engagement).
#[derive(Debug, PartialEq, Eq)]
pub struct ChainReport {
    pub engagement_id: i64,
    pub engagement_name: String,
    pub instance_id: String,
    pub entries: i64,
    /// Last (lseq, hash) checked.
    pub head: Option<(i64, String)>,
    /// The first problem found, if any.
    pub problem: Option<String>,
}

/// Recomputes every chain in the database. Entries not yet sealed into a
/// chain are reported as a problem of their own (instance id empty).
pub async fn verify(pool: &SqlitePool) -> Result<Vec<ChainReport>, AppError> {
    type Row = (
        i64,
        String,
        String,
        String,
        Option<String>,
        Option<i64>,
        String,
        String,
        String,
        String,
        Option<String>,
        Option<String>,
        i64,
    );
    let rows: Vec<Row> = sqlx::query_as(
        "SELECT a.engagement_id, e.name, e.uuid, a.uuid, a.instance_id, a.lseq, a.at,
                a.actor, a.action, a.summary, a.prev_hash, a.hash, a.id
         FROM activity a JOIN engagements e ON e.id = a.engagement_id
         ORDER BY a.engagement_id, a.instance_id, a.lseq, a.id",
    )
    .fetch_all(pool)
    .await?;

    let mut reports: Vec<ChainReport> = Vec::new();
    for (eid, name, eng_uuid, uuid, instance, lseq, at, actor, action, summary, prev, hash, id) in
        rows
    {
        let instance_key = instance.clone().unwrap_or_default();
        let same = reports
            .last()
            .is_some_and(|r| r.engagement_id == eid && r.instance_id == instance_key);
        if !same {
            reports.push(ChainReport {
                engagement_id: eid,
                engagement_name: name,
                instance_id: instance_key,
                entries: 0,
                head: None,
                problem: None,
            });
        }
        let report = reports.last_mut().expect("pushed above");
        report.entries += 1;
        if report.problem.is_some() {
            continue;
        }
        let (Some(instance), Some(lseq), Some(prev), Some(hash)) = (instance, lseq, prev, hash)
        else {
            report.problem = Some(format!("entry {id} is not sealed into a chain"));
            continue;
        };
        report.problem = link_problem(
            report.head.as_ref(),
            &ChainFields {
                engagement_uuid: &eng_uuid,
                uuid: &uuid,
                instance_id: &instance,
                lseq,
                at: &at,
                actor: &actor,
                action: &action,
                summary: &summary,
                prev_hash: &prev,
            },
            &hash,
        );
        report.head = Some((lseq, hash));
    }
    Ok(reports)
}

/// Newest first; `before` pages to older entries.
pub async fn list(
    pool: &SqlitePool,
    engagement_id: i64,
    before: Option<i64>,
    limit: i64,
) -> Result<Vec<ActivityEntry>, AppError> {
    let rows: Vec<(i64, String, String, String, String)> = sqlx::query_as(
        "SELECT id, at, actor, action, summary FROM activity
         WHERE engagement_id = ? AND id < ? ORDER BY id DESC LIMIT ?",
    )
    .bind(engagement_id)
    .bind(before.unwrap_or(i64::MAX))
    .bind(limit)
    .fetch_all(pool)
    .await?;
    Ok(rows
        .into_iter()
        .map(|(id, at, actor, action, summary)| ActivityEntry {
            id,
            at,
            actor,
            action,
            summary,
        })
        .collect())
}

/// The whole log as CSV, oldest first, for handing to a client or reviewer.
/// The chain columns come last so existing spreadsheets keep their layout.
pub async fn csv(pool: &SqlitePool, engagement_id: i64) -> Result<String, AppError> {
    let rows: Vec<CsvRow> = sqlx::query_as(
        "SELECT at, actor, action, summary, COALESCE(instance_id, ''), lseq, hash
             FROM activity WHERE engagement_id = ? ORDER BY id",
    )
    .bind(engagement_id)
    .fetch_all(pool)
    .await?;
    Ok(chain_csv(rows))
}

/// at, actor, action, summary, instance, lseq, hash
pub type CsvRow = (
    String,
    String,
    String,
    String,
    String,
    Option<i64>,
    Option<String>,
);

/// A log as CSV, in the order given. The chain columns come last. The server
/// log is written with this too.
pub fn chain_csv(rows: Vec<CsvRow>) -> String {
    let mut out = csv_row([
        "Time (UTC)",
        "Actor",
        "Action",
        "Summary",
        "Instance",
        "Sequence",
        "Hash",
    ]);
    for (at, actor, action, summary, instance, lseq, hash) in rows {
        out.push_str(&csv_row([
            at,
            actor,
            action,
            summary,
            instance,
            lseq.map(|l| l.to_string()).unwrap_or_default(),
            hash.unwrap_or_default(),
        ]));
    }
    out
}

// Labels for summaries ------------------------------------------------------

async fn one(pool: &SqlitePool, sql: &'static str, id: i64) -> Result<String, AppError> {
    let row: Option<(String,)> = sqlx::query_as(sql).bind(id).fetch_optional(pool).await?;
    Ok(row.map(|(s,)| s).unwrap_or_else(|| format!("#{id}")))
}

pub async fn user_name(pool: &SqlitePool, user_id: i64) -> Result<String, AppError> {
    one(pool, "SELECT display_name FROM users WHERE id = ?", user_id).await
}

pub async fn finding_title(pool: &SqlitePool, finding_id: i64) -> Result<String, AppError> {
    one(
        pool,
        "SELECT '\"' || title || '\"' FROM findings WHERE id = ?",
        finding_id,
    )
    .await
}

pub async fn item_ref(pool: &SqlitePool, item_id: i64) -> Result<String, AppError> {
    one(
        pool,
        "SELECT ref FROM checklist_items WHERE id = ?",
        item_id,
    )
    .await
}

pub async fn group_name(pool: &SqlitePool, group_id: i64) -> Result<String, AppError> {
    one(pool, "SELECT name FROM user_groups WHERE id = ?", group_id).await
}

pub async fn template_name(pool: &SqlitePool, template_id: i64) -> Result<String, AppError> {
    one(
        pool,
        "SELECT name FROM checklist_templates WHERE id = ?",
        template_id,
    )
    .await
}

/// "finding \"Title\"" or "checklist item AD-01".
pub async fn owner_label(pool: &SqlitePool, owner: EvidenceOwner) -> Result<String, AppError> {
    Ok(match owner {
        EvidenceOwner::Finding(id) => format!("finding {}", finding_title(pool, id).await?),
        EvidenceOwner::ChecklistItem(id) => format!("checklist item {}", item_ref(pool, id).await?),
    })
}

/// "HTTP evidence \"Title\" on finding \"X\" and AD-03 … (sha256 3f2a1c9e…)",
/// naming every place the evidence is linked to.
pub async fn evidence_label(pool: &SqlitePool, evidence_id: i64) -> Result<String, AppError> {
    let row: Option<(String, String, String)> =
        sqlx::query_as("SELECT kind, title, sha256 FROM evidence WHERE id = ?")
            .bind(evidence_id)
            .fetch_optional(pool)
            .await?;
    let Some((kind, title, sha)) = row else {
        return Ok(format!("evidence #{evidence_id}"));
    };
    let links = super::evidence::links_of(pool, &[evidence_id]).await?;
    let labels: Vec<String> = links
        .get(&evidence_id)
        .map(|l| l.iter().map(|l| l.label.clone()).collect())
        .unwrap_or_default();
    let owners = match labels.as_slice() {
        [] => "nothing".to_owned(),
        [one] => one.clone(),
        [rest @ .., last] => format!("{} and {last}", rest.join(", ")),
    };
    Ok(describe_evidence(&kind, &title, &owners, &sha))
}

/// Shared wording so "added" and "deleted" entries match.
pub fn describe_evidence(kind: &str, title: &str, owner: &str, sha256: &str) -> String {
    let kind = EvidenceKind::from_key(kind).map_or("Evidence", EvidenceKind::label);
    let short: String = sha256.chars().take(12).collect();
    format!("{kind} evidence \"{title}\" on {owner} (sha256 {short}…)")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn log_is_append_only() {
        let pool = SqlitePool::connect("sqlite::memory:").await.unwrap();
        sqlx::migrate!("./migrations").run(&pool).await.unwrap();
        sqlx::query(
            "INSERT INTO users (username, display_name, password_hash) VALUES ('a', 'Ann', 'x')",
        )
        .execute(&pool)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO engagements (name, client, kind, starts_on, ends_on, status) VALUES ('E', 'C', 'K', '2026-01-01', '2026-01-02', 'active')",
        )
        .execute(&pool)
        .await
        .unwrap();
        let user = CurrentUser {
            id: 1,
            username: "a".into(),
            display_name: "Ann".into(),
            is_admin: false,
        };
        record(&pool, 1, &user, "finding.created", "Created finding \"X\"")
            .await
            .unwrap();
        let entries = list(&pool, 1, None, 10).await.unwrap();
        assert_eq!(entries.len(), 1);
        assert!(
            entries[0].at.ends_with('Z'),
            "UTC ISO 8601: {}",
            entries[0].at
        );
        assert!(
            sqlx::query("UPDATE activity SET summary = 'edited'")
                .execute(&pool)
                .await
                .is_err()
        );
        assert!(
            sqlx::query("DELETE FROM activity")
                .execute(&pool)
                .await
                .is_err()
        );
        assert_eq!(
            list(&pool, 1, None, 10).await.unwrap()[0].summary,
            "Created finding \"X\""
        );
    }

    async fn setup() -> (SqlitePool, CurrentUser) {
        let pool = SqlitePool::connect("sqlite::memory:").await.unwrap();
        sqlx::migrate!("./migrations").run(&pool).await.unwrap();
        sqlx::query(
            "INSERT INTO users (username, display_name, password_hash) VALUES ('a', 'Ann', 'x')",
        )
        .execute(&pool)
        .await
        .unwrap();
        for name in ["E1", "E2"] {
            sqlx::query(
                "INSERT INTO engagements (name, client, kind, starts_on, ends_on, status)
                 VALUES (?, 'C', 'K', '2026-01-01', '2026-01-02', 'active')",
            )
            .bind(name)
            .execute(&pool)
            .await
            .unwrap();
        }
        let user = CurrentUser {
            id: 1,
            username: "a".into(),
            display_name: "Ann".into(),
            is_admin: false,
        };
        (pool, user)
    }

    /// Stands in for someone editing the database file directly.
    async fn tamper(pool: &SqlitePool, sql: &'static str) {
        sqlx::query("DROP TRIGGER activity_is_append_only_update")
            .execute(pool)
            .await
            .unwrap();
        sqlx::query("DROP TRIGGER activity_is_append_only_delete")
            .execute(pool)
            .await
            .unwrap();
        sqlx::query(sql).execute(pool).await.unwrap();
    }

    fn problems(reports: &[ChainReport]) -> Vec<String> {
        reports.iter().filter_map(|r| r.problem.clone()).collect()
    }

    #[tokio::test]
    async fn chains_per_engagement_and_verify() {
        let (pool, user) = setup().await;
        for i in 0..3 {
            record(&pool, 1, &user, "x", format!("one {i}"))
                .await
                .unwrap();
        }
        record(&pool, 2, &user, "x", "two").await.unwrap();
        let reports = verify(&pool).await.unwrap();
        assert_eq!(reports.len(), 2);
        assert_eq!(problems(&reports), Vec::<String>::new());
        assert_eq!(reports[0].entries, 3);
        assert_eq!(reports[0].head.as_ref().unwrap().0, 3);
        assert_eq!(reports[1].head.as_ref().unwrap().0, 1);
        // The CSV keeps its first four columns and adds the chain.
        let csv = csv(&pool, 1).await.unwrap();
        assert!(csv.starts_with("Time (UTC),Actor,Action,Summary,Instance,Sequence,Hash"));
    }

    #[tokio::test]
    async fn concurrent_entries_get_distinct_sequence_numbers() {
        let (pool, user) = setup().await;
        let mut tasks = Vec::new();
        for i in 0..20 {
            let (pool, user) = (pool.clone(), user.clone());
            tasks.push(tokio::spawn(async move {
                record(&pool, 1, &user, "x", format!("{i}")).await.unwrap();
            }));
        }
        for t in tasks {
            t.await.unwrap();
        }
        let reports = verify(&pool).await.unwrap();
        assert_eq!(problems(&reports), Vec::<String>::new());
        assert_eq!(reports[0].head.as_ref().unwrap().0, 20);
    }

    #[tokio::test]
    async fn edits_deletions_and_relinks_are_detected() {
        for (sql, expect) in [
            (
                "UPDATE activity SET summary = 'nothing happened' WHERE lseq = 2",
                "entry 2 was changed",
            ),
            (
                "DELETE FROM activity WHERE lseq = 2",
                "entry 3 found where 2",
            ),
            (
                "UPDATE activity SET prev_hash = 'x' WHERE lseq = 3",
                "entry 3 does not link",
            ),
        ] {
            let (pool, user) = setup().await;
            for i in 0..3 {
                record(&pool, 1, &user, "x", format!("{i}")).await.unwrap();
            }
            tamper(&pool, sql).await;
            let found = problems(&verify(&pool).await.unwrap());
            assert!(found.iter().any(|p| p.contains(expect)), "{sql}: {found:?}");
        }
    }

    #[tokio::test]
    async fn legacy_entries_are_sealed_once() {
        let (pool, user) = setup().await;
        // As written before chaining existed.
        sqlx::query(
            "INSERT INTO activity (engagement_id, user_id, actor, action, summary, uuid)
             VALUES (1, 1, 'Ann', 'old', 'before 1', 'u-1'), (1, 1, 'Ann', 'old', 'before 2', 'u-2')",
        )
        .execute(&pool)
        .await
        .unwrap();
        assert!(
            problems(&verify(&pool).await.unwrap())[0].contains("not sealed"),
            "unsealed entries are reported"
        );
        assert_eq!(seal_legacy(&pool).await.unwrap(), 2);
        assert_eq!(seal_legacy(&pool).await.unwrap(), 0);
        record(&pool, 1, &user, "new", "after").await.unwrap();
        let reports = verify(&pool).await.unwrap();
        assert_eq!(problems(&reports), Vec::<String>::new());
        assert_eq!(reports[0].head.as_ref().unwrap().0, 3);
        // Sealed entries are as frozen as new ones.
        assert!(
            sqlx::query("UPDATE activity SET hash = 'x' WHERE lseq = 1")
                .execute(&pool)
                .await
                .is_err()
        );
    }
}
