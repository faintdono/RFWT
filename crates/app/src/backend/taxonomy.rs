//! CWE ids on findings and MITRE ATT&CK technique ids on findings and
//! operation log entries: validation against the bundled lists, storage in
//! `finding_weaknesses` and `oplog_techniques` (migration 0024), and the
//! lookups the exports and the API use. The free-text `refs` of a finding are
//! not touched.

use std::collections::{BTreeSet, HashMap};

use sqlx::{SqliteConnection, SqlitePool};

use super::{AppError, activity};
use crate::model::{CurrentUser, EngagementTaxonomy, Taxonomy};
use crate::taxonomy_data::{self as data, Kind};

/// Most ids of one kind on one row.
pub const MAX_IDS: usize = 50;

/// An id with its name, as the exports and the API show it.
#[derive(Clone, PartialEq, Eq, Debug, serde::Serialize)]
pub struct Ref {
    pub id: String,
    /// Empty when the bundled list does not have the id (it came in a package
    /// from an RFWT with a newer list).
    pub name: String,
    /// ATT&CK tactics the technique belongs to.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub tactics: Vec<String>,
}

/// Names for stored ids.
pub fn refs(kind: Kind, ids: &[String]) -> Vec<Ref> {
    ids.iter()
        .map(|id| {
            let entry = data::find(kind, id);
            Ref {
                id: id.clone(),
                name: entry.map_or("", |e| e.name).to_owned(),
                tactics: entry
                    .map(|e| {
                        e.tactics
                            .split(',')
                            .filter(|t| !t.is_empty())
                            .map(str::to_owned)
                            .collect()
                    })
                    .unwrap_or_default(),
            }
        })
        .collect()
}

/// Splits a list typed or submitted as text: commas, semicolons and white
/// space all separate ids.
pub fn split(text: &str) -> Vec<&str> {
    text.split(|c: char| c == ',' || c == ';' || c.is_whitespace())
        .filter(|s| !s.is_empty())
        .collect()
}

/// Checks ids against the bundled list and returns them in canonical form,
/// without repeats, in the order given.
pub fn clean<S: AsRef<str>>(kind: Kind, ids: &[S]) -> Result<Vec<String>, AppError> {
    let label = match kind {
        Kind::Cwe => "CWE",
        Kind::Attack => "ATT&CK technique",
        Kind::Owasp => "OWASP category",
    };
    let mut out: Vec<String> = Vec::new();
    for raw in ids {
        let raw = raw.as_ref();
        let id = data::canonical(kind, raw)
            .ok_or_else(|| AppError::invalid(format!("\"{raw}\" is not a {label} id.")))?;
        if data::find(kind, &id).is_none() {
            return Err(AppError::invalid(format!(
                "{id} is not in the bundled {label} list."
            )));
        }
        if !out.contains(&id) {
            out.push(id);
        }
    }
    if out.len() > MAX_IDS {
        return Err(AppError::invalid(format!(
            "Choose at most {MAX_IDS} {label} ids."
        )));
    }
    Ok(out)
}

/// The three lists from form text (see [`split`]).
pub fn parse(cwe: &str, attack: &str, owasp: &str) -> Result<Taxonomy, AppError> {
    Ok(Taxonomy {
        cwe: clean(Kind::Cwe, &split(cwe))?,
        attack: clean(Kind::Attack, &split(attack))?,
        owasp: clean(Kind::Owasp, &split(owasp))?,
    })
}

fn pairs(tags: &Taxonomy) -> BTreeSet<(&'static str, String)> {
    let cwe = tags.cwe.iter().map(|id| (Kind::Cwe.key(), id.clone()));
    let attack = tags
        .attack
        .iter()
        .map(|id| (Kind::Attack.key(), id.clone()));
    let owasp = tags.owasp.iter().map(|id| (Kind::Owasp.key(), id.clone()));
    cwe.chain(attack).chain(owasp).collect()
}

fn describe(tags: &Taxonomy) -> String {
    let all: Vec<&str> = tags
        .cwe
        .iter()
        .chain(&tags.attack)
        .chain(&tags.owasp)
        .map(String::as_str)
        .collect();
    if all.is_empty() {
        "none".into()
    } else {
        all.join(", ")
    }
}

fn collect(rows: impl IntoIterator<Item = (String, String)>) -> Taxonomy {
    let mut tags = Taxonomy::default();
    for (kind, id) in rows {
        match Kind::from_key(&kind) {
            Some(Kind::Cwe) => tags.cwe.push(id),
            Some(Kind::Attack) => tags.attack.push(id),
            Some(Kind::Owasp) => tags.owasp.push(id),
            None => {}
        }
    }
    tags
}

/// The ids of one finding.
pub async fn finding_tags(pool: &SqlitePool, finding_id: i64) -> Result<Taxonomy, AppError> {
    let rows: Vec<(String, String)> = sqlx::query_as(
        "SELECT kind, ref_id FROM finding_weaknesses WHERE finding_id = ? ORDER BY id",
    )
    .bind(finding_id)
    .fetch_all(pool)
    .await?;
    Ok(collect(rows))
}

/// The ids of every finding on an engagement, by finding id.
pub async fn finding_map(
    pool: &SqlitePool,
    engagement_id: i64,
) -> Result<HashMap<i64, Taxonomy>, AppError> {
    let rows: Vec<(i64, String, String)> = sqlx::query_as(
        "SELECT w.finding_id, w.kind, w.ref_id
         FROM finding_weaknesses w JOIN findings f ON f.id = w.finding_id
         WHERE f.engagement_id = ? ORDER BY w.id",
    )
    .bind(engagement_id)
    .fetch_all(pool)
    .await?;
    let mut map: HashMap<i64, Taxonomy> = HashMap::new();
    for (id, kind, ref_id) in rows {
        let tags = map.entry(id).or_default();
        match Kind::from_key(&kind) {
            Some(Kind::Cwe) => tags.cwe.push(ref_id),
            Some(Kind::Attack) => tags.attack.push(ref_id),
            Some(Kind::Owasp) => tags.owasp.push(ref_id),
            None => {}
        }
    }
    Ok(map)
}

/// The technique ids of every log entry on an engagement, by entry id.
pub async fn oplog_map(
    pool: &SqlitePool,
    engagement_id: i64,
) -> Result<HashMap<i64, Taxonomy>, AppError> {
    let rows: Vec<(i64, String)> = sqlx::query_as(
        "SELECT t.oplog_id, t.technique
         FROM oplog_techniques t JOIN oplog_entries o ON o.id = t.oplog_id
         WHERE o.engagement_id = ? ORDER BY t.id",
    )
    .bind(engagement_id)
    .fetch_all(pool)
    .await?;
    let mut map: HashMap<i64, Taxonomy> = HashMap::new();
    for (id, technique) in rows {
        map.entry(id).or_default().attack.push(technique);
    }
    Ok(map)
}

/// Everything on an engagement, for the pages.
pub async fn engagement(
    pool: &SqlitePool,
    engagement_id: i64,
) -> Result<EngagementTaxonomy, AppError> {
    let sorted = |m: HashMap<i64, Taxonomy>| {
        let mut v: Vec<_> = m.into_iter().collect();
        v.sort_by_key(|(id, _)| *id);
        v
    };
    Ok(EngagementTaxonomy {
        findings: sorted(finding_map(pool, engagement_id).await?),
        oplog: sorted(oplog_map(pool, engagement_id).await?),
    })
}

/// Makes the finding's ids exactly `tags`, apart from ids that came from
/// another RFWT (those are theirs to change). Writes an activity entry when
/// something changed. The caller authorized the change and checked that the
/// finding is local. Returns whether anything changed.
pub async fn set_finding(
    pool: &SqlitePool,
    engagement_id: i64,
    finding_id: i64,
    user: &CurrentUser,
    tags: &Taxonomy,
) -> Result<bool, AppError> {
    let mut tx = pool.begin_with("BEGIN IMMEDIATE").await?;
    let (title,): (String,) =
        sqlx::query_as("SELECT title FROM findings WHERE id = ? AND engagement_id = ?")
            .bind(finding_id)
            .bind(engagement_id)
            .fetch_one(&mut *tx)
            .await?;
    let rows: Vec<(String, String, bool)> = sqlx::query_as(
        "SELECT kind, ref_id, origin_instance IS NULL FROM finding_weaknesses
         WHERE finding_id = ? ORDER BY id",
    )
    .bind(finding_id)
    .fetch_all(&mut *tx)
    .await?;
    let before = collect(rows.iter().map(|(k, i, _)| (k.clone(), i.clone())));
    let want = pairs(tags);
    let mut changed = false;
    for (kind, id, mine) in &rows {
        if *mine && !want.contains(&(Kind::from_key(kind).map_or("", Kind::key), id.clone())) {
            sqlx::query(
                "DELETE FROM finding_weaknesses WHERE finding_id = ? AND kind = ? AND ref_id = ?",
            )
            .bind(finding_id)
            .bind(kind)
            .bind(id)
            .execute(&mut *tx)
            .await?;
            changed = true;
        }
    }
    for (kind, id) in &want {
        let added = sqlx::query(
            "INSERT OR IGNORE INTO finding_weaknesses (finding_id, kind, ref_id) VALUES (?, ?, ?)",
        )
        .bind(finding_id)
        .bind(kind)
        .bind(id)
        .execute(&mut *tx)
        .await?;
        changed |= added.rows_affected() > 0;
    }
    if changed {
        let after_rows: Vec<(String, String)> = sqlx::query_as(
            "SELECT kind, ref_id FROM finding_weaknesses WHERE finding_id = ? ORDER BY id",
        )
        .bind(finding_id)
        .fetch_all(&mut *tx)
        .await?;
        let after = collect(after_rows);
        activity::append(
            &mut tx,
            engagement_id,
            Some(user.id),
            &user.display_name,
            "taxonomy.finding",
            &format!(
                "Set the CWE, ATT&CK and OWASP ids of finding \"{title}\": {} (was {})",
                describe(&after),
                describe(&before)
            ),
        )
        .await?;
    }
    tx.commit().await?;
    Ok(changed)
}

/// [`set_finding`] for the technique ids of a log entry (`tags.cwe` is not
/// used).
pub async fn set_oplog(
    pool: &SqlitePool,
    engagement_id: i64,
    entry_id: i64,
    user: &CurrentUser,
    tags: &Taxonomy,
) -> Result<bool, AppError> {
    let mut tx = pool.begin_with("BEGIN IMMEDIATE").await?;
    let (at,): (String,) =
        sqlx::query_as("SELECT at FROM oplog_entries WHERE id = ? AND engagement_id = ?")
            .bind(entry_id)
            .bind(engagement_id)
            .fetch_one(&mut *tx)
            .await?;
    let rows: Vec<(String, bool)> = sqlx::query_as(
        "SELECT technique, origin_instance IS NULL FROM oplog_techniques
         WHERE oplog_id = ? ORDER BY id",
    )
    .bind(entry_id)
    .fetch_all(&mut *tx)
    .await?;
    let before = Taxonomy {
        attack: rows.iter().map(|(t, _)| t.clone()).collect(),
        ..Taxonomy::default()
    };
    let mut changed = false;
    for (technique, mine) in &rows {
        if *mine && !tags.attack.contains(technique) {
            sqlx::query("DELETE FROM oplog_techniques WHERE oplog_id = ? AND technique = ?")
                .bind(entry_id)
                .bind(technique)
                .execute(&mut *tx)
                .await?;
            changed = true;
        }
    }
    for technique in &tags.attack {
        let added = sqlx::query(
            "INSERT OR IGNORE INTO oplog_techniques (oplog_id, technique) VALUES (?, ?)",
        )
        .bind(entry_id)
        .bind(technique)
        .execute(&mut *tx)
        .await?;
        changed |= added.rows_affected() > 0;
    }
    if changed {
        let now: Vec<(String,)> =
            sqlx::query_as("SELECT technique FROM oplog_techniques WHERE oplog_id = ? ORDER BY id")
                .bind(entry_id)
                .fetch_all(&mut *tx)
                .await?;
        let after = Taxonomy {
            attack: now.into_iter().map(|(t,)| t).collect(),
            ..Taxonomy::default()
        };
        activity::append(
            &mut tx,
            engagement_id,
            Some(user.id),
            &user.display_name,
            "taxonomy.oplog",
            &format!(
                "Set the ATT&CK techniques of the log entry from {at}: {} (was {})",
                describe(&after),
                describe(&before)
            ),
        )
        .await?;
    }
    tx.commit().await?;
    Ok(changed)
}

/// Gives a restored finding the ids it had when it was deleted (the copy the
/// trigger of migration 0024 took). `deleted_item` is the `deleted_items` row
/// being restored; call this before that row is removed.
pub async fn restore_finding(
    conn: &mut SqliteConnection,
    deleted_item: i64,
    finding_id: i64,
) -> Result<(), AppError> {
    sqlx::query(
        "INSERT OR IGNORE INTO finding_weaknesses (finding_id, kind, ref_id, origin_instance)
         SELECT ?2, w.kind, w.ref_id, w.origin_instance
         FROM deleted_items d
         JOIN deleted_finding_weaknesses w
           ON w.finding_uuid = d.uuid AND w.engagement_id = d.engagement_id
         WHERE d.id = ?1 ORDER BY w.id",
    )
    .bind(deleted_item)
    .bind(finding_id)
    .execute(&mut *conn)
    .await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn pool() -> SqlitePool {
        let pool = SqlitePool::connect("sqlite::memory:").await.unwrap();
        sqlx::migrate!("./migrations").run(&pool).await.unwrap();
        for sql in [
            "INSERT INTO users (username, display_name, password_hash) VALUES ('a', 'Ann', 'x')",
            "INSERT INTO engagements (name, client, kind, starts_on, ends_on, status)
             VALUES ('E', 'C', 'K', '2026-01-01', '2026-01-02', 'active')",
            "INSERT INTO findings (engagement_id, title, severity, created_by)
             VALUES (1, 'XSS', 'high', 1)",
            "INSERT INTO oplog_entries (engagement_id, at, operator, command)
             VALUES (1, '2026-01-01T09:00:00Z', 'Ann', 'whoami')",
        ] {
            sqlx::query(sql).execute(&pool).await.unwrap();
        }
        pool
    }

    fn user() -> CurrentUser {
        CurrentUser {
            id: 1,
            username: "a".into(),
            display_name: "Ann".into(),
            is_admin: false,
        }
    }

    async fn count(pool: &SqlitePool, sql: &'static str) -> i64 {
        sqlx::query_as::<_, (i64,)>(sql)
            .fetch_one(pool)
            .await
            .unwrap()
            .0
    }

    #[test]
    fn validates_against_the_bundled_lists() {
        let t = parse("cwe-79, 89 CWE-79", "t1059.001;T1566", "").unwrap();
        assert_eq!(t.cwe, ["CWE-79", "CWE-89"]);
        assert_eq!(t.attack, ["T1059.001", "T1566"]);
        assert!(parse("", "", "").unwrap().is_empty());
        for (cwe, attack) in [
            ("CWE-99999", ""),
            ("banana", ""),
            ("", "T9999"),
            ("", "CWE-79"),
            ("", "T1059.999"),
        ] {
            assert!(parse(cwe, attack, "").is_err(), "{cwe} {attack}");
        }
        let many: Vec<String> = data::list(Kind::Cwe)
            .iter()
            .take(MAX_IDS + 1)
            .map(|e| e.id.clone())
            .collect();
        assert!(clean(Kind::Cwe, &many).is_err());
    }

    #[tokio::test]
    async fn stores_changes_and_logs_them() {
        let pool = pool().await;
        let tags = parse("CWE-79", "T1059.001", "").unwrap();
        assert!(set_finding(&pool, 1, 1, &user(), &tags).await.unwrap());
        assert!(!set_finding(&pool, 1, 1, &user(), &tags).await.unwrap());
        assert_eq!(finding_tags(&pool, 1).await.unwrap(), tags);
        assert!(
            set_finding(&pool, 2, 1, &user(), &tags).await.is_err(),
            "other engagement"
        );

        let more = parse("CWE-89", "", "").unwrap();
        assert!(set_finding(&pool, 1, 1, &user(), &more).await.unwrap());
        assert_eq!(finding_tags(&pool, 1).await.unwrap(), more);

        let ops = parse("", "T1087, T1059", "").unwrap();
        assert!(set_oplog(&pool, 1, 1, &user(), &ops).await.unwrap());
        assert_eq!(oplog_map(&pool, 1).await.unwrap()[&1].attack, ops.attack);
        let all = engagement(&pool, 1).await.unwrap();
        assert_eq!(all.findings.len(), 1);
        assert_eq!(all.oplog.len(), 1);

        let log = activity::list(&pool, 1, None, 10).await.unwrap();
        assert!(log.iter().all(|a| a.action.starts_with("taxonomy.")));
        assert_eq!(log.len(), 3);
        assert!(log.iter().any(|a| a.summary.contains("CWE-89 (was CWE-79")));
    }

    #[tokio::test]
    async fn rows_follow_their_parent_and_the_trash() {
        let pool = pool().await;
        set_finding(&pool, 1, 1, &user(), &parse("CWE-79", "T1190", "").unwrap())
            .await
            .unwrap();
        set_oplog(&pool, 1, 1, &user(), &parse("", "T1087", "").unwrap())
            .await
            .unwrap();

        // Deleting a log entry takes its techniques with it.
        sqlx::query("DELETE FROM oplog_entries")
            .execute(&pool)
            .await
            .unwrap();
        assert_eq!(
            count(&pool, "SELECT COUNT(*) FROM oplog_techniques").await,
            0
        );

        // A deleted finding keeps its ids beside the trash copy ...
        sqlx::query("DELETE FROM findings")
            .execute(&pool)
            .await
            .unwrap();
        assert_eq!(
            count(&pool, "SELECT COUNT(*) FROM finding_weaknesses").await,
            0
        );
        assert_eq!(
            count(&pool, "SELECT COUNT(*) FROM deleted_finding_weaknesses").await,
            2
        );
        // ... and gets them back when restored.
        let kept = crate::backend::trash::list(&pool, 1).await.unwrap();
        crate::backend::trash::restore(&pool, 1, kept[0].id)
            .await
            .unwrap();
        let (id,): (i64,) = sqlx::query_as("SELECT id FROM findings")
            .fetch_one(&pool)
            .await
            .unwrap();
        let back = finding_tags(&pool, id).await.unwrap();
        assert_eq!(back.cwe, ["CWE-79"]);
        assert_eq!(back.attack, ["T1190"]);
        assert_eq!(
            count(&pool, "SELECT COUNT(*) FROM deleted_finding_weaknesses").await,
            0
        );

        // Removing a deleted finding for good leaves nothing behind.
        sqlx::query("DELETE FROM findings")
            .execute(&pool)
            .await
            .unwrap();
        let dir = std::env::temp_dir();
        let kept = crate::backend::trash::list(&pool, 1).await.unwrap();
        crate::backend::trash::purge(&pool, &dir, 1, kept[0].id)
            .await
            .unwrap();
        assert_eq!(
            count(&pool, "SELECT COUNT(*) FROM deleted_finding_weaknesses").await,
            0
        );

        // Deleting an engagement's content, as the engagement delete does.
        sqlx::query("INSERT INTO findings (engagement_id, title, severity, created_by) VALUES (1, 'B', 'low', 1)")
            .execute(&pool)
            .await
            .unwrap();
        let (id,): (i64,) = sqlx::query_as("SELECT id FROM findings")
            .fetch_one(&pool)
            .await
            .unwrap();
        set_finding(&pool, 1, id, &user(), &parse("CWE-22", "", "").unwrap())
            .await
            .unwrap();
        for sql in [
            "DELETE FROM findings WHERE engagement_id = 1",
            "DELETE FROM deleted_items WHERE engagement_id = 1",
        ] {
            sqlx::query(sql).execute(&pool).await.unwrap();
        }
        for table in [
            "finding_weaknesses",
            "oplog_techniques",
            "deleted_finding_weaknesses",
        ] {
            let sql: &'static str =
                Box::leak(format!("SELECT COUNT(*) FROM {table}").into_boxed_str());
            assert_eq!(count(&pool, sql).await, 0);
        }
    }

    #[tokio::test]
    async fn foreign_findings_are_not_kept() {
        let pool = pool().await;
        sqlx::query("UPDATE findings SET origin_instance = 'other'")
            .execute(&pool)
            .await
            .unwrap();
        set_finding(&pool, 1, 1, &user(), &parse("CWE-79", "", "").unwrap())
            .await
            .unwrap();
        sqlx::query("DELETE FROM findings")
            .execute(&pool)
            .await
            .unwrap();
        assert_eq!(
            count(&pool, "SELECT COUNT(*) FROM deleted_finding_weaknesses").await,
            0
        );
    }

    #[tokio::test]
    async fn the_api_reads_and_writes_ids() {
        use crate::backend::{rest_api, tokens::AuthenticatedToken};
        use crate::model::TokenScope;

        let pool = pool().await;
        let token = AuthenticatedToken {
            id: 1,
            name: "CI".into(),
            scope: TokenScope::ReadWrite,
            engagement_id: Some(1),
            creator_user_id: 1,
        };
        let input = |cwe: &[&str], attack: &[&str]| rest_api::CreateFindingInput {
            title: "SSRF".into(),
            severity: "high".into(),
            target: String::new(),
            description: String::new(),
            impact: String::new(),
            remediation: String::new(),
            refs: "CWE-918 in free text stays".into(),
            cvss_vector: String::new(),
            checklist_ref: String::new(),
            cwe: cwe.iter().map(|s| s.to_string()).collect(),
            attack: attack.iter().map(|s| s.to_string()).collect(),
            owasp: vec!["a3:2021".into(), "API1:2023".into()],
        };
        // An unknown id refuses the whole request: no finding is created.
        assert!(
            rest_api::create_finding(&pool, &token, 1, input(&["CWE-99999"], &[]))
                .await
                .is_err()
        );
        assert_eq!(count(&pool, "SELECT COUNT(*) FROM findings").await, 1);

        let f = rest_api::create_finding(&pool, &token, 1, input(&["cwe-918"], &["T1190"]))
            .await
            .unwrap();
        assert_eq!(f.cwe[0].id, "CWE-918");
        assert!(f.cwe[0].name.contains("Server-Side Request Forgery"));
        assert_eq!(f.attack[0].tactics, ["initial-access"]);
        // OWASP categories are checked against the bundled lists, written in
        // one form, and come back with their names.
        assert_eq!(
            f.owasp.iter().map(|r| r.id.as_str()).collect::<Vec<_>>(),
            ["A03:2021", "API1:2023"]
        );
        assert_eq!(f.owasp[0].name, "Injection");
        assert_eq!(f.finding.refs, "CWE-918 in free text stays");
        let json = serde_json::to_value(&f).unwrap();
        assert_eq!(json["cwe"][0]["id"], "CWE-918");
        assert_eq!(json["title"], "SSRF", "the finding's own fields stay flat");

        // Leaving the lists out keeps them; giving them replaces them.
        let fid = f.finding.id;
        let keep = rest_api::UpdateFindingInput {
            title: Some("SSRF v2".into()),
            ..Default::default()
        };
        let f = rest_api::update_finding(&pool, &token, 1, fid, keep)
            .await
            .unwrap();
        assert_eq!((f.cwe.len(), f.attack.len()), (1, 1));
        let swap = rest_api::UpdateFindingInput {
            cwe: Some(vec!["CWE-79".into()]),
            attack: Some(vec![]),
            ..Default::default()
        };
        let f = rest_api::update_finding(&pool, &token, 1, fid, swap)
            .await
            .unwrap();
        assert_eq!(f.cwe[0].id, "CWE-79");
        assert!(f.attack.is_empty());
        let bad = rest_api::UpdateFindingInput {
            attack: Some(vec!["T0".into()]),
            ..Default::default()
        };
        assert!(
            rest_api::update_finding(&pool, &token, 1, fid, bad)
                .await
                .is_err()
        );

        // A revision read before someone else's edit refuses the update;
        // the current one lets it through, and no revision behaves as before.
        let read = f.finding.revision.clone();
        let other = rest_api::UpdateFindingInput {
            description: Some("Written by someone else".into()),
            ..Default::default()
        };
        let now = rest_api::update_finding(&pool, &token, 1, fid, other)
            .await
            .unwrap();
        let stale = rest_api::UpdateFindingInput {
            description: Some("Mine, on top of the old text".into()),
            revision: Some(read),
            ..Default::default()
        };
        assert!(
            rest_api::update_finding(&pool, &token, 1, fid, stale)
                .await
                .is_err()
        );
        let fresh = rest_api::UpdateFindingInput {
            description: Some("Mine, after reading theirs".into()),
            revision: Some(now.finding.revision.clone()),
            ..Default::default()
        };
        let saved = rest_api::update_finding(&pool, &token, 1, fid, fresh)
            .await
            .unwrap();
        assert_eq!(saved.finding.description, "Mine, after reading theirs");

        // Someone else changing only the ids counts as a change too: a caller
        // that read before it would replace their ids unseen.
        let read = saved.finding.revision.clone();
        let other = rest_api::UpdateFindingInput {
            cwe: Some(vec!["CWE-918".into()]),
            ..Default::default()
        };
        let now = rest_api::update_finding(&pool, &token, 1, fid, other)
            .await
            .unwrap();
        assert_ne!(now.finding.revision, read);
        let stale = rest_api::UpdateFindingInput {
            cwe: Some(vec![]),
            revision: Some(read),
            ..Default::default()
        };
        assert!(
            rest_api::update_finding(&pool, &token, 1, fid, stale)
                .await
                .is_err()
        );
        let kept = rest_api::get_finding(&pool, &token, 1, fid).await.unwrap();
        assert_eq!(kept.cwe[0].id, "CWE-918", "their ids are still there");
        let fresh = rest_api::UpdateFindingInput {
            cwe: Some(vec!["CWE-79".into()]),
            revision: Some(now.finding.revision.clone()),
            ..Default::default()
        };
        let saved = rest_api::update_finding(&pool, &token, 1, fid, fresh)
            .await
            .unwrap();
        assert_eq!(saved.cwe[0].id, "CWE-79");

        let entry = rest_api::add_oplog_entry(
            &pool,
            &token,
            1,
            rest_api::AddOplogInput {
                at: String::new(),
                source: String::new(),
                destination: String::new(),
                user_context: String::new(),
                tool: String::new(),
                command: "net user".into(),
                output: String::new(),
                note: String::new(),
                finding_id: None,
                attack: vec!["t1087.001".into()],
            },
        )
        .await
        .unwrap();
        let log = rest_api::list_oplog(&pool, &token, 1).await.unwrap();
        let logged = log.iter().find(|e| e.entry.id == entry).unwrap();
        assert_eq!(logged.attack[0].id, "T1087.001");
        assert!(!logged.attack[0].name.is_empty());

        let export = crate::backend::report::collect(&pool, 1).await.unwrap();
        let exported = export.findings.iter().find(|x| x.id == fid).unwrap();
        assert_eq!(exported.cwe[0].id, "CWE-79");
        assert_eq!(
            export.oplog.iter().filter(|o| !o.attack.is_empty()).count(),
            1
        );
    }
}
