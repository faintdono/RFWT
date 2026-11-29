//! Operation log storage, time parsing and CSV export.

use sqlx::SqlitePool;

use super::AppError;
use crate::model::{OplogEntry, csv_row};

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
