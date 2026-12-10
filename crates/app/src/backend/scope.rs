//! Structured scope and rules of engagement, and the warnings for findings and
//! log entries outside them. Warnings are worked out when read, so nothing is
//! ever refused and they follow the scope as it changes.
//! Callers authorize the user or token for the engagement first.

use sqlx::SqlitePool;

use super::{AppError, activity, limit, required, scope_match};
use crate::model::{CurrentUser, RulesOfEngagement, ScopeEntry, ScopeFlag, ScopeSection};

const MAX_ENTRIES: i64 = 1_000;

async fn entries(pool: &SqlitePool, engagement_id: i64) -> Result<Vec<ScopeEntry>, AppError> {
    type Row = (i64, String, String, String, String, String);
    let rows: Vec<Row> = sqlx::query_as(
        "SELECT id, section, value, detail, note, added_by FROM scope_entries
         WHERE engagement_id = ? ORDER BY id",
    )
    .bind(engagement_id)
    .fetch_all(pool)
    .await?;
    rows.into_iter()
        .map(|(id, section, value, detail, note, added_by)| {
            Ok(ScopeEntry {
                id,
                section: ScopeSection::from_key(&section).ok_or(AppError::Internal)?,
                value,
                detail,
                note,
                added_by,
            })
        })
        .collect()
}

/// Everything on the Scope page, including what falls outside it.
pub async fn get(pool: &SqlitePool, engagement_id: i64) -> Result<RulesOfEngagement, AppError> {
    let entries = entries(pool, engagement_id).await?;
    let rules: Option<(String,)> =
        sqlx::query_as("SELECT rules FROM scope_rules WHERE engagement_id = ?")
            .bind(engagement_id)
            .fetch_optional(pool)
            .await?;
    let patterns = |section| {
        entries
            .iter()
            .filter(|e| e.section == section)
            .filter_map(|e| scope_match::parse(&e.value))
            .collect()
    };
    let matcher = scope_match::Scope {
        included: patterns(ScopeSection::In),
        excluded: patterns(ScopeSection::Out),
    };
    let flags = |rows: Vec<(i64, String, String)>| -> Vec<ScopeFlag> {
        rows.into_iter()
            .filter_map(|(id, label, target)| {
                matcher.check(&target).map(|verdict| ScopeFlag {
                    id,
                    label,
                    target,
                    verdict,
                })
            })
            .collect()
    };
    let findings = flags(
        sqlx::query_as(
            "SELECT id, title, target FROM findings WHERE engagement_id = ? ORDER BY id",
        )
        .bind(engagement_id)
        .fetch_all(pool)
        .await?,
    );
    let oplog = flags(
        sqlx::query_as(
            "SELECT id, at, destination FROM oplog_entries WHERE engagement_id = ?
             ORDER BY at, id",
        )
        .bind(engagement_id)
        .fetch_all(pool)
        .await?,
    );
    Ok(RulesOfEngagement {
        rules: rules.map(|(r,)| r).unwrap_or_default(),
        entries,
        findings,
        oplog,
    })
}

pub async fn add(
    pool: &SqlitePool,
    engagement_id: i64,
    user: &CurrentUser,
    section: &str,
    value: &str,
    detail: &str,
    note: &str,
) -> Result<i64, AppError> {
    let section = ScopeSection::from_key(section.trim())
        .ok_or_else(|| AppError::invalid("Section is in, out, window or contact."))?;
    let value = required(section.value_label(), value, 500)?;
    let detail = limit("Detail", detail.trim(), 500)?;
    let note = limit("Note", note.trim(), 2_000)?;
    if matches!(section, ScopeSection::In | ScopeSection::Out)
        && scope_match::parse(&value).is_none()
    {
        return Err(AppError::invalid(
            "Enter one target: a host name, *.domain, IP address, CIDR block or URL. \
             Put anything else in the rules.",
        ));
    }
    let (count,): (i64,) =
        sqlx::query_as("SELECT COUNT(*) FROM scope_entries WHERE engagement_id = ?")
            .bind(engagement_id)
            .fetch_one(pool)
            .await?;
    if count >= MAX_ENTRIES {
        return Err(AppError::invalid("The scope list is full."));
    }
    let (id,): (i64,) = sqlx::query_as(
        "INSERT INTO scope_entries (engagement_id, section, value, detail, note, added_by)
         VALUES (?, ?, ?, ?, ?, ?) RETURNING id",
    )
    .bind(engagement_id)
    .bind(section.key())
    .bind(&value)
    .bind(detail)
    .bind(note)
    .bind(&user.display_name)
    .fetch_one(pool)
    .await?;
    activity::record(
        pool,
        engagement_id,
        user,
        "scope.added",
        format!("Added to {}: {value}", section.label()),
    )
    .await?;
    Ok(id)
}

pub async fn remove(
    pool: &SqlitePool,
    engagement_id: i64,
    user: &CurrentUser,
    entry_id: i64,
) -> Result<(), AppError> {
    let row: Option<(String, String)> = sqlx::query_as(
        "DELETE FROM scope_entries WHERE id = ? AND engagement_id = ? RETURNING section, value",
    )
    .bind(entry_id)
    .bind(engagement_id)
    .fetch_optional(pool)
    .await?;
    let (section, value) = row.ok_or(AppError::NotFound)?;
    let section = ScopeSection::from_key(&section).ok_or(AppError::Internal)?;
    activity::record(
        pool,
        engagement_id,
        user,
        "scope.removed",
        format!("Removed from {}: {value}", section.label()),
    )
    .await
}

pub async fn set_rules(
    pool: &SqlitePool,
    engagement_id: i64,
    user: &CurrentUser,
    rules: &str,
) -> Result<(), AppError> {
    // Browsers submit text areas with CRLF line ends.
    let rules = limit("Rules", rules.replace("\r\n", "\n").trim(), 20_000)?;
    let sql = if rules.is_empty() {
        "DELETE FROM scope_rules WHERE engagement_id = ?1 AND ?2 = ''"
    } else {
        "INSERT INTO scope_rules (engagement_id, rules) VALUES (?1, ?2)
         ON CONFLICT (engagement_id) DO UPDATE SET rules = ?2 WHERE rules IS NOT ?2"
    };
    let changed = sqlx::query(sql)
        .bind(engagement_id)
        .bind(&rules)
        .execute(pool)
        .await?
        .rows_affected();
    if changed == 0 {
        return Ok(());
    }
    let summary = if rules.is_empty() {
        "Cleared the rules of engagement"
    } else {
        "Updated the rules of engagement"
    };
    activity::record(
        pool,
        engagement_id,
        user,
        "scope.rules_updated",
        summary.to_owned(),
    )
    .await
}

/// The "Rules of engagement" part of the Markdown export.
pub fn markdown(roe: &RulesOfEngagement) -> String {
    let cell = |t: &str| t.replace('|', "\\|").replace(['\r', '\n'], " ");
    let mut md = String::from("\n## Rules of engagement\n");
    for section in ScopeSection::ALL {
        let mut rows = roe
            .entries
            .iter()
            .filter(|e| e.section == *section)
            .peekable();
        if rows.peek().is_none() {
            continue;
        }
        md.push_str(&format!(
            "\n### {}\n\n| {} | {} | {} |\n|---|---|---|\n",
            section.label(),
            section.value_label(),
            section.detail_label().unwrap_or("Detail"),
            section.note_label(),
        ));
        for e in rows {
            md.push_str(&format!(
                "| {} | {} | {} |\n",
                cell(&e.value),
                cell(&e.detail),
                cell(&e.note)
            ));
        }
    }
    if !roe.rules.is_empty() {
        md.push_str(&format!("\n### Rules\n\n{}\n", roe.rules));
    }
    if !roe.findings.is_empty() || !roe.oplog.is_empty() {
        md.push_str("\n### Scope warnings\n\n| Warning | What | Target |\n|---|---|---|\n");
        let findings = roe.findings.iter().map(|f| ("Finding", f));
        let oplog = roe.oplog.iter().map(|f| ("Log entry", f));
        for (kind, f) in findings.chain(oplog) {
            md.push_str(&format!(
                "| {} | {kind}: {} | {} |\n",
                f.verdict.label(),
                cell(&f.label),
                cell(&f.target)
            ));
        }
    }
    md
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::ScopeVerdict;

    #[tokio::test]
    async fn changes_are_logged_and_outside_work_is_flagged() {
        let pool = SqlitePool::connect("sqlite::memory:").await.unwrap();
        sqlx::migrate!("./migrations").run(&pool).await.unwrap();
        for sql in [
            "INSERT INTO users (username, display_name, password_hash) VALUES ('a', 'Ann', 'x')",
            "INSERT INTO engagements (name, client, kind, starts_on, ends_on, status, scope)
             VALUES ('E', 'C', 'K', '2026-01-01', '2026-01-02', 'active', 'old notes')",
        ] {
            sqlx::query(sql).execute(&pool).await.unwrap();
        }
        let user = CurrentUser {
            id: 1,
            username: "a".into(),
            display_name: "Ann".into(),
            is_admin: false,
        };
        sqlx::query(
            "INSERT INTO oplog_entries (engagement_id, at, operator_id, operator, destination,
                                        command)
             VALUES (1, '2026-01-01T10:00:00Z', 1, 'Ann', '192.0.2.7', 'nmap')",
        )
        .execute(&pool)
        .await
        .unwrap();
        assert!(
            add(&pool, 1, &user, "in", "the intranet", "", "")
                .await
                .is_err()
        );
        add(&pool, 1, &user, "contact", "Sam Client", "+44 1", "CISO")
            .await
            .unwrap();
        assert!(get(&pool, 1).await.unwrap().oplog.is_empty());
        let id = add(&pool, 1, &user, "out", "192.0.2.0/24", "", "")
            .await
            .unwrap();
        set_rules(&pool, 1, &user, "No DoS.\r\nNo phishing.")
            .await
            .unwrap();
        set_rules(&pool, 1, &user, "No DoS.\nNo phishing.")
            .await
            .unwrap();
        let roe = get(&pool, 1).await.unwrap();
        assert_eq!(roe.oplog[0].verdict, ScopeVerdict::Out);
        assert_eq!(roe.rules, "No DoS.\nNo phishing.");
        let md = markdown(&roe);
        assert!(md.contains("| Out of scope | Log entry: "), "{md}");
        assert!(md.contains("Sam Client"), "{md}");

        assert!(remove(&pool, 2, &user, id).await.is_err());
        remove(&pool, 1, &user, id).await.unwrap();
        set_rules(&pool, 1, &user, "").await.unwrap();
        assert!(get(&pool, 1).await.unwrap().rules.is_empty());
        let (logged,): (i64,) =
            sqlx::query_as("SELECT COUNT(*) FROM activity WHERE action LIKE 'scope.%'")
                .fetch_one(&pool)
                .await
                .unwrap();
        // Two entries added, rules set once and cleared, one entry removed.
        assert_eq!(logged, 5);
        let (notes,): (String,) = sqlx::query_as("SELECT scope FROM engagements")
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(notes, "old notes");
    }
}
