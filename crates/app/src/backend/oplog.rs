//! Operation log storage, time parsing and CSV export.

use sqlx::SqlitePool;

use super::{AppError, activity};
use crate::model::{CurrentUser, OplogEntry, csv_row};

/// Parses an operator-entered UTC time into ISO 8601 (`YYYY-MM-DDTHH:MM:SSZ`).
/// Accepts `T` or a space between date and time, optional seconds and an
/// optional trailing `Z`. Blank means "now" (`None`).
pub fn utc_time(value: &str) -> Result<Option<String>, AppError> {
    let v = value.trim().trim_end_matches(['Z', 'z']);
    if v.is_empty() {
        return Ok(None);
    }
    let bad = || {
        AppError::invalid("Enter the time as YYYY-MM-DD HH:MM in UTC, or leave it blank for now.")
    };
    let (date, time) = v.split_once(['T', ' ']).ok_or_else(bad)?;
    let num = |s: &str, len: usize, max: u32| -> Result<u32, AppError> {
        if s.len() != len || !s.bytes().all(|b| b.is_ascii_digit()) {
            return Err(bad());
        }
        let n: u32 = s.parse().map_err(|_| bad())?;
        if n > max { Err(bad()) } else { Ok(n) }
    };
    let d: Vec<&str> = date.split('-').collect();
    let t: Vec<&str> = time.split(':').collect();
    if d.len() != 3 || !(2..=3).contains(&t.len()) {
        return Err(bad());
    }
    let (y, mo, da) = (num(d[0], 4, 9999)?, num(d[1], 2, 12)?, num(d[2], 2, 31)?);
    let (h, mi) = (num(t[0], 2, 23)?, num(t[1], 2, 59)?);
    let s = if t.len() == 3 { num(t[2], 2, 59)? } else { 0 };
    if mo == 0 || da == 0 {
        return Err(bad());
    }
    Ok(Some(format!(
        "{y:04}-{mo:02}-{da:02}T{h:02}:{mi:02}:{s:02}Z"
    )))
}

/// id, at, operator_id, operator, source, destination, user_context, tool,
/// command, output, note, finding_id, finding title
type Row = (
    i64,
    String,
    Option<i64>,
    String,
    String,
    String,
    String,
    String,
    String,
    String,
    String,
    Option<i64>,
    Option<String>,
);

/// Entries in time order (oldest first), the order a timeline is read in.
pub async fn list(pool: &SqlitePool, engagement_id: i64) -> Result<Vec<OplogEntry>, AppError> {
    let rows: Vec<Row> = sqlx::query_as(
        "SELECT o.id, o.at, o.operator_id, o.operator, o.source, o.destination, o.user_context,
                o.tool, o.command, o.output, o.note, o.finding_id, f.title
         FROM oplog_entries o LEFT JOIN findings f ON f.id = o.finding_id
         WHERE o.engagement_id = ? ORDER BY o.at, o.id",
    )
    .bind(engagement_id)
    .fetch_all(pool)
    .await?;
    Ok(rows
        .into_iter()
        .map(
            |(
                id,
                at,
                operator_id,
                operator,
                source,
                destination,
                user_context,
                tool,
                command,
                output,
                note,
                finding_id,
                finding_title,
            )| {
                OplogEntry {
                    id,
                    at,
                    operator_id,
                    operator,
                    source,
                    destination,
                    user_context,
                    tool,
                    command,
                    output,
                    note,
                    finding: finding_id.zip(finding_title),
                }
            },
        )
        .collect())
}

/// Deletes an entry and writes everything it held to the append-only activity
/// log, in one transaction: either both happen or neither does. The first line
/// of the summary is the sentence; the rest is the removed record.
/// The caller must already have authorized the removal.
pub async fn remove(
    pool: &SqlitePool,
    engagement_id: i64,
    entry_id: i64,
    user: &CurrentUser,
) -> Result<(), AppError> {
    let mut tx = pool.begin_with("BEGIN IMMEDIATE").await?;
    let (at, operator, source, destination, user_context, tool, command, output, note, finding): (
        String,
        String,
        String,
        String,
        String,
        String,
        String,
        String,
        String,
        Option<String>,
    ) = sqlx::query_as(
        "SELECT o.at, o.operator, o.source, o.destination, o.user_context, o.tool, o.command,
                o.output, o.note, f.title
         FROM oplog_entries o LEFT JOIN findings f ON f.id = o.finding_id
         WHERE o.id = ? AND o.engagement_id = ?",
    )
    .bind(entry_id)
    .bind(engagement_id)
    .fetch_one(&mut *tx)
    .await?;
    let finding = finding.unwrap_or_default();
    let mut summary = format!("Deleted the operation log entry from {at}");
    for (label, value) in [
        ("Time (UTC)", &at),
        ("Operator", &operator),
        ("Source", &source),
        ("Destination", &destination),
        ("User context", &user_context),
        ("Tool", &tool),
        ("Finding", &finding),
        ("Command", &command),
        ("Output", &output),
        ("Note", &note),
    ] {
        if !value.is_empty() {
            summary.push_str(&format!("\n{label}: {value}"));
        }
    }
    sqlx::query("DELETE FROM oplog_entries WHERE id = ?")
        .bind(entry_id)
        .execute(&mut *tx)
        .await?;
    activity::append(
        &mut tx,
        engagement_id,
        Some(user.id),
        &user.display_name,
        "oplog.deleted",
        &summary,
    )
    .await?;
    tx.commit().await?;
    Ok(())
}

pub async fn csv(pool: &SqlitePool, engagement_id: i64) -> Result<String, AppError> {
    let mut out = csv_row([
        "Time (UTC)",
        "Operator",
        "Source",
        "Destination",
        "User context",
        "Tool",
        "Command",
        "Output",
        "Note",
        "Finding",
    ]);
    for e in list(pool, engagement_id).await? {
        let finding = e.finding.map(|(_, t)| t).unwrap_or_default();
        out.push_str(&csv_row([
            e.at,
            e.operator,
            e.source,
            e.destination,
            e.user_context,
            e.tool,
            e.command,
            e.output,
            e.note,
            finding,
        ]));
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn removed_entry_survives_in_the_activity_log() {
        let pool = SqlitePool::connect("sqlite::memory:").await.unwrap();
        sqlx::migrate!("./migrations").run(&pool).await.unwrap();
        for sql in [
            "INSERT INTO users (username, display_name, password_hash) VALUES ('a', 'Ann', 'x')",
            "INSERT INTO engagements (name, client, kind, starts_on, ends_on, status)
             VALUES ('E', 'C', 'K', '2026-01-01', '2026-01-02', 'active')",
            "INSERT INTO oplog_entries (engagement_id, at, operator, destination, command, output)
             VALUES (1, '2026-01-01T09:00:00Z', 'Ann', 'dc01', 'whoami', 'corp\\svc\nline two')",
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
            remove(&pool, 2, 1, &user).await.is_err(),
            "other engagement"
        );
        remove(&pool, 1, 1, &user).await.unwrap();
        assert!(list(&pool, 1).await.unwrap().is_empty());
        let log = activity::list(&pool, 1, None, 10).await.unwrap();
        assert_eq!(log.len(), 1);
        for kept in [
            "Destination: dc01",
            "Command: whoami",
            "corp\\svc\nline two",
        ] {
            assert!(log[0].summary.contains(kept), "{}", log[0].summary);
        }
    }

    #[test]
    fn parses_utc_times() {
        assert_eq!(utc_time(" ").unwrap(), None);
        assert_eq!(
            utc_time("2026-11-28 09:14").unwrap().unwrap(),
            "2026-11-28T09:14:00Z"
        );
        assert_eq!(
            utc_time("2026-11-28T09:14:05Z").unwrap().unwrap(),
            "2026-11-28T09:14:05Z"
        );
        for bad in [
            "yesterday",
            "2026-13-01 10:00",
            "2026-11-28 24:00",
            "2026-11-28",
            "26-11-28 10:00",
            "2026-11-28 9:14",
        ] {
            assert!(utc_time(bad).is_err(), "{bad}");
        }
    }
}
