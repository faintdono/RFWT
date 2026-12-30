//! The asset inventory: hosts, services and applications the team touches.
//!
//! Findings and log entries are matched to assets by comparing their
//! target or destination text with the assets' addresses, with the same
//! matching the scope rules use (see [`scope_match`]). Nothing is resolved
//! and nothing is stored for these matches. The links a person makes are
//! kept: between a finding and an asset, and between a piece of evidence or
//! a log entry and an asset.
//! Callers authorize the user or token for the engagement first.

use std::collections::{BTreeMap, HashSet};

use sqlx::{SqliteConnection, SqlitePool};

use super::{
    AppError, activity,
    auth::{self, Owned},
    limit, required,
    scope_match::{self, Pattern, Scope, Word},
};
use crate::model::{
    Asset, AssetCandidate, AssetEvidence, AssetFinding, AssetKind, AssetMatches, AssetRef,
    AssetScope, CurrentUser, FindingAssets, ScopeSection, ScopeVerdict, Severity,
};

const MAX_ASSETS: i64 = 2_000;
const MAX_ADDRESSES: usize = 50;

/// id, kind, name, addresses, notes, added_by, created_at, updated_at, foreign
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

async fn rows(pool: &SqlitePool, engagement_id: i64) -> Result<Vec<Row>, AppError> {
    Ok(sqlx::query_as(
        "SELECT id, kind, name, addresses, notes, added_by, created_at, updated_at,
                origin_instance IS NOT NULL
         FROM assets WHERE engagement_id = ? ORDER BY name COLLATE NOCASE, id",
    )
    .bind(engagement_id)
    .fetch_all(pool)
    .await?)
}

fn lines(addresses: &str) -> Vec<String> {
    addresses.lines().map(str::to_owned).collect()
}

/// An asset's addresses as patterns. Lines that are not a host, address or
/// URL cannot be matched and are left out.
fn patterns(addresses: &str) -> Vec<Pattern> {
    addresses.lines().filter_map(scope_match::parse).collect()
}

/// The assets that can be matched, by id and name.
struct Known {
    id: i64,
    name: String,
    patterns: Vec<Pattern>,
}

fn known(rows: &[Row]) -> Vec<Known> {
    rows.iter()
        .map(|r| Known {
            id: r.0,
            name: r.2.clone(),
            patterns: patterns(&r.3),
        })
        .filter(|k| !k.patterns.is_empty())
        .collect()
}

/// Every readable word of a target or destination.
fn words(text: &str) -> Vec<Word> {
    scope_match::parts(text)
        .flat_map(scope_match::words)
        .collect()
}

impl Known {
    fn names(&self, words: &[Word]) -> bool {
        self.patterns.iter().any(|entry| {
            words
                .iter()
                .any(|w| scope_match::covered_by(entry, &w.pattern))
        })
    }
}

fn refs(known: &[Known], words: &[Word]) -> Vec<AssetRef> {
    known
        .iter()
        .filter(|k| k.names(words))
        .map(|k| AssetRef {
            id: k.id,
            name: k.name.clone(),
        })
        .collect()
}

async fn scope_matcher(pool: &SqlitePool, engagement_id: i64) -> Result<Scope, AppError> {
    let entries: Vec<(String, String)> = sqlx::query_as(
        "SELECT section, value FROM scope_entries
         WHERE engagement_id = ? AND section IN ('in', 'out') ORDER BY id",
    )
    .bind(engagement_id)
    .fetch_all(pool)
    .await?;
    let mut scope = Scope::default();
    for (section, value) in entries {
        let Some(pattern) = scope_match::parse(&value) else {
            continue;
        };
        match ScopeSection::from_key(&section) {
            Some(ScopeSection::In) => scope.included.push(pattern),
            Some(ScopeSection::Out) => scope.excluded.push(pattern),
            _ => {}
        }
    }
    Ok(scope)
}

/// Where the addresses of an asset stand against the scope: out if any is,
/// else not listed if any is, else in scope. Nothing is said without scope
/// rules or addresses.
fn scope_status(scope: &Scope, addresses: &[String]) -> AssetScope {
    let addresses: Vec<&String> = addresses.iter().filter(|a| !a.trim().is_empty()).collect();
    if addresses.is_empty() || (scope.included.is_empty() && scope.excluded.is_empty()) {
        return AssetScope::Unknown;
    }
    let verdicts: Vec<Option<ScopeVerdict>> = addresses.iter().map(|a| scope.check(a)).collect();
    if verdicts.contains(&Some(ScopeVerdict::Out)) {
        AssetScope::Out
    } else if scope.included.is_empty() {
        AssetScope::Unknown
    } else if verdicts.contains(&Some(ScopeVerdict::Unlisted)) {
        AssetScope::Unlisted
    } else {
        AssetScope::InScope
    }
}

type FindingRow = (i64, String, String, String);

async fn finding_rows(pool: &SqlitePool, engagement_id: i64) -> Result<Vec<FindingRow>, AppError> {
    Ok(sqlx::query_as(
        "SELECT id, title, severity, target FROM findings WHERE engagement_id = ? ORDER BY id",
    )
    .bind(engagement_id)
    .fetch_all(pool)
    .await?)
}

async fn destinations(
    pool: &SqlitePool,
    engagement_id: i64,
) -> Result<Vec<(i64, String)>, AppError> {
    Ok(sqlx::query_as(
        "SELECT id, destination FROM oplog_entries WHERE engagement_id = ? ORDER BY at, id",
    )
    .bind(engagement_id)
    .fetch_all(pool)
    .await?)
}

fn finding(row: &FindingRow) -> Result<AssetFinding, AppError> {
    Ok(AssetFinding {
        id: row.0,
        title: row.1.clone(),
        severity: Severity::from_key(&row.2).ok_or(AppError::Internal)?,
    })
}

/// Every asset with its scope status, linked findings and what mentions it.
pub async fn list(pool: &SqlitePool, engagement_id: i64) -> Result<Vec<Asset>, AppError> {
    let rows = rows(pool, engagement_id).await?;
    let scope = scope_matcher(pool, engagement_id).await?;
    let known = known(&rows);
    let findings = finding_rows(pool, engagement_id).await?;
    let targets: Vec<Vec<Word>> = findings.iter().map(|f| words(&f.3)).collect();
    let log: Vec<Vec<Word>> = destinations(pool, engagement_id)
        .await?
        .iter()
        .map(|(_, d)| words(d))
        .collect();
    let links: Vec<(i64, i64)> = sqlx::query_as(
        "SELECT l.asset_id, l.finding_id FROM finding_assets l
         JOIN assets a ON a.id = l.asset_id WHERE a.engagement_id = ?",
    )
    .bind(engagement_id)
    .fetch_all(pool)
    .await?;
    let evidence: Vec<(i64, i64, String, Option<i64>)> = sqlx::query_as(
        "SELECT l.asset_id, v.id, v.title,
                (SELECT k.finding_id FROM evidence_links k
                 WHERE k.evidence_id = v.id AND k.finding_id IS NOT NULL
                 ORDER BY k.id LIMIT 1)
         FROM evidence_assets l
         JOIN assets a ON a.id = l.asset_id
         JOIN evidence v ON v.id = l.evidence_id
         WHERE a.engagement_id = ? ORDER BY v.id",
    )
    .bind(engagement_id)
    .fetch_all(pool)
    .await?;
    let linked_log: Vec<(i64, i64)> = sqlx::query_as(
        "SELECT l.asset_id, COUNT(*) FROM oplog_assets l
         JOIN assets a ON a.id = l.asset_id WHERE a.engagement_id = ? GROUP BY l.asset_id",
    )
    .bind(engagement_id)
    .fetch_all(pool)
    .await?;

    rows.into_iter()
        .map(|r| {
            let matcher = known.iter().find(|k| k.id == r.0);
            let linked: HashSet<i64> = links
                .iter()
                .filter(|(a, _)| *a == r.0)
                .map(|(_, f)| *f)
                .collect();
            let mut linked_findings = Vec::new();
            let mut mentions = Vec::new();
            for (row, words) in findings.iter().zip(&targets) {
                if linked.contains(&row.0) {
                    linked_findings.push(finding(row)?);
                } else if matcher.is_some_and(|k| k.names(words)) {
                    mentions.push(finding(row)?);
                }
            }
            let log_entries = log
                .iter()
                .filter(|w| matcher.is_some_and(|k| k.names(w)))
                .count() as i64;
            let addresses = lines(&r.3);
            Ok(Asset {
                id: r.0,
                kind: AssetKind::from_key(&r.1).ok_or(AppError::Internal)?,
                scope: scope_status(&scope, &addresses),
                name: r.2,
                addresses,
                notes: r.4,
                added_by: r.5,
                created_at: r.6,
                updated_at: r.7,
                foreign: r.8,
                findings: linked_findings,
                mentions,
                log_entries,
                evidence: evidence
                    .iter()
                    .filter(|(a, ..)| *a == r.0)
                    .map(|(_, id, title, finding_id)| AssetEvidence {
                        id: *id,
                        title: title.clone(),
                        finding_id: *finding_id,
                    })
                    .collect(),
                linked_log: linked_log
                    .iter()
                    .find(|(a, _)| *a == r.0)
                    .map_or(0, |(_, n)| *n),
            })
        })
        .collect()
}

/// The assets named by each finding's target and each log entry's
/// destination, and the assets a person linked each log entry and each piece
/// of evidence to, for the chips beside them.
pub async fn matches(pool: &SqlitePool, engagement_id: i64) -> Result<AssetMatches, AppError> {
    let rows = rows(pool, engagement_id).await?;
    let known = known(&rows);
    if known.is_empty() {
        return Ok(AssetMatches::default());
    }
    let named = |id: i64, text: &str| {
        let found = refs(&known, &words(text));
        (!found.is_empty()).then_some((id, found))
    };
    Ok(AssetMatches {
        findings: finding_rows(pool, engagement_id)
            .await?
            .iter()
            .filter_map(|f| named(f.0, &f.3))
            .collect(),
        oplog: destinations(pool, engagement_id)
            .await?
            .iter()
            .filter_map(|(id, d)| named(*id, d))
            .collect(),
        oplog_links: linked(pool, engagement_id, Linked::Oplog(0)).await?,
        evidence_links: linked(pool, engagement_id, Linked::Evidence(0)).await?,
        all: rows
            .iter()
            .map(|r| AssetRef {
                id: r.0,
                name: r.2.clone(),
            })
            .collect(),
    })
}

/// The links of one kind on an engagement, grouped by the linked row.
async fn linked(
    pool: &SqlitePool,
    engagement_id: i64,
    kind: Linked,
) -> Result<Vec<(i64, Vec<AssetRef>)>, AppError> {
    let sql = match kind {
        Linked::Evidence(_) => {
            "SELECT l.evidence_id, a.id, a.name FROM evidence_assets l
             JOIN assets a ON a.id = l.asset_id
             WHERE a.engagement_id = ? ORDER BY l.evidence_id, a.name, a.id"
        }
        Linked::Oplog(_) => {
            "SELECT l.oplog_id, a.id, a.name FROM oplog_assets l
             JOIN assets a ON a.id = l.asset_id
             WHERE a.engagement_id = ? ORDER BY l.oplog_id, a.name, a.id"
        }
    };
    let rows: Vec<(i64, i64, String)> = sqlx::query_as(sql)
        .bind(engagement_id)
        .fetch_all(pool)
        .await?;
    let mut out: Vec<(i64, Vec<AssetRef>)> = Vec::new();
    for (row, id, name) in rows {
        match out.last_mut() {
            Some((last, refs)) if *last == row => refs.push(AssetRef { id, name }),
            _ => out.push((row, vec![AssetRef { id, name }])),
        }
    }
    Ok(out)
}

/// A finding's linked assets, the ones its target names, and the rest.
pub async fn for_finding(
    pool: &SqlitePool,
    engagement_id: i64,
    finding_id: i64,
) -> Result<FindingAssets, AppError> {
    let target: (String,) =
        sqlx::query_as("SELECT target FROM findings WHERE id = ? AND engagement_id = ?")
            .bind(finding_id)
            .bind(engagement_id)
            .fetch_optional(pool)
            .await?
            .ok_or(AppError::NotFound)?;
    let rows = rows(pool, engagement_id).await?;
    let linked_ids: Vec<(i64,)> =
        sqlx::query_as("SELECT asset_id FROM finding_assets WHERE finding_id = ?")
            .bind(finding_id)
            .fetch_all(pool)
            .await?;
    let linked_ids: HashSet<i64> = linked_ids.into_iter().map(|(id,)| id).collect();
    let asset = |r: &Row| AssetRef {
        id: r.0,
        name: r.2.clone(),
    };
    let named = refs(&known(&rows), &words(&target.0));
    Ok(FindingAssets {
        linked: rows
            .iter()
            .filter(|r| linked_ids.contains(&r.0))
            .map(asset)
            .collect(),
        matched: named
            .into_iter()
            .filter(|a| !linked_ids.contains(&a.id))
            .collect(),
        available: rows
            .iter()
            .filter(|r| !linked_ids.contains(&r.0))
            .map(asset)
            .collect(),
    })
}

/// One address per line, without blanks or repeats.
fn clean_addresses(text: &str) -> Result<String, AppError> {
    let mut out: Vec<&str> = Vec::new();
    for line in text.lines().map(str::trim).filter(|l| !l.is_empty()) {
        if line.len() > 500 {
            return Err(AppError::invalid("An address is too long."));
        }
        if !out.iter().any(|o| o.eq_ignore_ascii_case(line)) {
            out.push(line);
        }
    }
    if out.len() > MAX_ADDRESSES {
        return Err(AppError::invalid(format!(
            "An asset can have up to {MAX_ADDRESSES} addresses."
        )));
    }
    Ok(out.join("\n"))
}

struct Fields {
    kind: AssetKind,
    name: String,
    addresses: String,
    notes: String,
}

fn fields(kind: &str, name: &str, addresses: &str, notes: &str) -> Result<Fields, AppError> {
    Ok(Fields {
        kind: AssetKind::from_key(kind.trim()).ok_or_else(|| {
            AppError::invalid("Kind is host, web_app, service, account_domain or other.")
        })?,
        name: required("Name", name, 200)?,
        addresses: clean_addresses(addresses)?,
        notes: limit("Notes", notes.replace("\r\n", "\n").trim(), 5_000)?,
    })
}

async fn insert(
    pool: &SqlitePool,
    engagement_id: i64,
    user: &CurrentUser,
    f: &Fields,
) -> Result<i64, AppError> {
    let (count,): (i64,) = sqlx::query_as("SELECT COUNT(*) FROM assets WHERE engagement_id = ?")
        .bind(engagement_id)
        .fetch_one(pool)
        .await?;
    if count >= MAX_ASSETS {
        return Err(AppError::invalid("The asset list is full."));
    }
    let (id,): (i64,) = sqlx::query_as(
        "INSERT INTO assets (engagement_id, kind, name, addresses, notes, added_by)
         VALUES (?, ?, ?, ?, ?, ?) RETURNING id",
    )
    .bind(engagement_id)
    .bind(f.kind.key())
    .bind(&f.name)
    .bind(&f.addresses)
    .bind(&f.notes)
    .bind(&user.display_name)
    .fetch_one(pool)
    .await?;
    activity::record(
        pool,
        engagement_id,
        user,
        "asset.added",
        format!("Added the asset \"{}\" ({})", f.name, f.kind.label()),
    )
    .await?;
    Ok(id)
}

pub async fn add(
    pool: &SqlitePool,
    engagement_id: i64,
    user: &CurrentUser,
    kind: &str,
    name: &str,
    addresses: &str,
    notes: &str,
) -> Result<i64, AppError> {
    let f = fields(kind, name, addresses, notes)?;
    insert(pool, engagement_id, user, &f).await
}

/// The name of an asset on this engagement that this RFWT owns.
async fn own(pool: &SqlitePool, engagement_id: i64, asset_id: i64) -> Result<String, AppError> {
    let row: Option<(String, bool)> = sqlx::query_as(
        "SELECT name, origin_instance IS NOT NULL FROM assets WHERE id = ? AND engagement_id = ?",
    )
    .bind(asset_id)
    .bind(engagement_id)
    .fetch_optional(pool)
    .await?;
    match row {
        None => Err(AppError::NotFound),
        Some((_, true)) => Err(AppError::invalid(auth::MSG_FOREIGN)),
        Some((name, false)) => Ok(name),
    }
}

#[allow(clippy::too_many_arguments)]
pub async fn update(
    pool: &SqlitePool,
    engagement_id: i64,
    user: &CurrentUser,
    asset_id: i64,
    kind: &str,
    name: &str,
    addresses: &str,
    notes: &str,
) -> Result<(), AppError> {
    let f = fields(kind, name, addresses, notes)?;
    own(pool, engagement_id, asset_id).await?;
    let changed = sqlx::query(
        "UPDATE assets SET kind = ?1, name = ?2, addresses = ?3, notes = ?4,
                updated_at = strftime('%Y-%m-%dT%H:%M:%SZ', 'now')
         WHERE id = ?5 AND (kind IS NOT ?1 OR name IS NOT ?2 OR addresses IS NOT ?3
                            OR notes IS NOT ?4)",
    )
    .bind(f.kind.key())
    .bind(&f.name)
    .bind(&f.addresses)
    .bind(&f.notes)
    .bind(asset_id)
    .execute(pool)
    .await?
    .rows_affected();
    if changed > 0 {
        activity::record(
            pool,
            engagement_id,
            user,
            "asset.updated",
            format!("Changed the asset \"{}\"", f.name),
        )
        .await?;
    }
    Ok(())
}

/// Deletes the asset and its links to findings. Nothing else refers to it.
pub async fn delete(
    pool: &SqlitePool,
    engagement_id: i64,
    user: &CurrentUser,
    asset_id: i64,
) -> Result<(), AppError> {
    let name = own(pool, engagement_id, asset_id).await?;
    sqlx::query("DELETE FROM assets WHERE id = ? AND engagement_id = ?")
        .bind(asset_id)
        .bind(engagement_id)
        .execute(pool)
        .await?;
    activity::record(
        pool,
        engagement_id,
        user,
        "asset.deleted",
        format!("Deleted the asset \"{name}\""),
    )
    .await
}

/// (finding title, asset name) when both belong to the engagement.
async fn pair(
    pool: &SqlitePool,
    engagement_id: i64,
    finding_id: i64,
    asset_id: i64,
) -> Result<(String, String), AppError> {
    let title: Option<(String,)> =
        sqlx::query_as("SELECT title FROM findings WHERE id = ? AND engagement_id = ?")
            .bind(finding_id)
            .bind(engagement_id)
            .fetch_optional(pool)
            .await?;
    let name: Option<(String,)> =
        sqlx::query_as("SELECT name FROM assets WHERE id = ? AND engagement_id = ?")
            .bind(asset_id)
            .bind(engagement_id)
            .fetch_optional(pool)
            .await?;
    match (title, name) {
        (Some((t,)), Some((n,))) => Ok((t, n)),
        _ => Err(AppError::NotFound),
    }
}

/// Links follow the finding: they can be changed where the finding can.
pub async fn link(
    pool: &SqlitePool,
    engagement_id: i64,
    user: &CurrentUser,
    finding_id: i64,
    asset_id: i64,
) -> Result<(), AppError> {
    let (title, name) = pair(pool, engagement_id, finding_id, asset_id).await?;
    auth::ensure_local(pool, Owned::Finding, finding_id).await?;
    let added =
        sqlx::query("INSERT OR IGNORE INTO finding_assets (finding_id, asset_id) VALUES (?, ?)")
            .bind(finding_id)
            .bind(asset_id)
            .execute(pool)
            .await?
            .rows_affected();
    if added > 0 {
        activity::record(
            pool,
            engagement_id,
            user,
            "asset.linked",
            format!("Linked the asset \"{name}\" to the finding \"{title}\""),
        )
        .await?;
    }
    Ok(())
}

pub async fn unlink(
    pool: &SqlitePool,
    engagement_id: i64,
    user: &CurrentUser,
    finding_id: i64,
    asset_id: i64,
) -> Result<(), AppError> {
    let (title, name) = pair(pool, engagement_id, finding_id, asset_id).await?;
    auth::ensure_local(pool, Owned::Finding, finding_id).await?;
    let removed = sqlx::query("DELETE FROM finding_assets WHERE finding_id = ? AND asset_id = ?")
        .bind(finding_id)
        .bind(asset_id)
        .execute(pool)
        .await?
        .rows_affected();
    if removed > 0 {
        activity::record(
            pool,
            engagement_id,
            user,
            "asset.unlinked",
            format!("Unlinked the asset \"{name}\" from the finding \"{title}\""),
        )
        .await?;
    }
    Ok(())
}

/// A piece of evidence or a log entry that a person links to an asset.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Linked {
    Evidence(i64),
    Oplog(i64),
}

impl Linked {
    fn owned(self) -> (Owned, i64) {
        match self {
            Linked::Evidence(id) => (Owned::Evidence, id),
            Linked::Oplog(id) => (Owned::Oplog, id),
        }
    }
}

/// What the row is called in the activity log, and the asset's name, when
/// both belong to the engagement.
async fn linked_pair(
    pool: &SqlitePool,
    engagement_id: i64,
    row: Linked,
    asset_id: i64,
) -> Result<(String, String), AppError> {
    let label: Option<(String,)> = match row {
        Linked::Evidence(id) => {
            sqlx::query_as(
                "SELECT 'the evidence \"' || title || '\"' FROM evidence
                 WHERE id = ? AND engagement_id = ?",
            )
            .bind(id)
            .bind(engagement_id)
            .fetch_optional(pool)
            .await?
        }
        Linked::Oplog(id) => {
            sqlx::query_as(
                "SELECT 'the log entry of ' || at FROM oplog_entries
                 WHERE id = ? AND engagement_id = ?",
            )
            .bind(id)
            .bind(engagement_id)
            .fetch_optional(pool)
            .await?
        }
    };
    let name: Option<(String,)> =
        sqlx::query_as("SELECT name FROM assets WHERE id = ? AND engagement_id = ?")
            .bind(asset_id)
            .bind(engagement_id)
            .fetch_optional(pool)
            .await?;
    match (label, name) {
        (Some((l,)), Some((n,))) => Ok((l, n)),
        _ => Err(AppError::NotFound),
    }
}

/// Links a piece of evidence or a log entry to an asset. Like the links of
/// findings, these follow the row: they can be changed where it can.
pub async fn link_row(
    pool: &SqlitePool,
    engagement_id: i64,
    user: &CurrentUser,
    row: Linked,
    asset_id: i64,
) -> Result<(), AppError> {
    let (label, name) = linked_pair(pool, engagement_id, row, asset_id).await?;
    let (owned, id) = row.owned();
    auth::ensure_local(pool, owned, id).await?;
    let sql = match row {
        Linked::Evidence(_) => {
            "INSERT OR IGNORE INTO evidence_assets (evidence_id, asset_id) VALUES (?, ?)"
        }
        Linked::Oplog(_) => "INSERT OR IGNORE INTO oplog_assets (oplog_id, asset_id) VALUES (?, ?)",
    };
    let added = sqlx::query(sql)
        .bind(id)
        .bind(asset_id)
        .execute(pool)
        .await?
        .rows_affected();
    if added > 0 {
        activity::record(
            pool,
            engagement_id,
            user,
            "asset.linked",
            format!("Linked the asset \"{name}\" to {label}"),
        )
        .await?;
    }
    Ok(())
}

pub async fn unlink_row(
    pool: &SqlitePool,
    engagement_id: i64,
    user: &CurrentUser,
    row: Linked,
    asset_id: i64,
) -> Result<(), AppError> {
    let (label, name) = linked_pair(pool, engagement_id, row, asset_id).await?;
    let (owned, id) = row.owned();
    auth::ensure_local(pool, owned, id).await?;
    let sql = match row {
        Linked::Evidence(_) => "DELETE FROM evidence_assets WHERE evidence_id = ? AND asset_id = ?",
        Linked::Oplog(_) => "DELETE FROM oplog_assets WHERE oplog_id = ? AND asset_id = ?",
    };
    let removed = sqlx::query(sql)
        .bind(id)
        .bind(asset_id)
        .execute(pool)
        .await?
        .rows_affected();
    if removed > 0 {
        activity::record(
            pool,
            engagement_id,
            user,
            "asset.unlinked",
            format!("Unlinked the asset \"{name}\" from {label}"),
        )
        .await?;
    }
    Ok(())
}

/// A guess from how the target is written.
fn kind_of(text: &str) -> AssetKind {
    if text.contains("://") {
        AssetKind::WebApp
    } else {
        AssetKind::Host
    }
}

/// The distinct targets and destinations that no asset covers, most used
/// first. Prose such as "the login page" is not offered: a candidate needs a
/// word that reads as a host, an address or a URL.
pub async fn candidates(
    pool: &SqlitePool,
    engagement_id: i64,
) -> Result<Vec<AssetCandidate>, AppError> {
    let known = known(&rows(pool, engagement_id).await?);
    let findings = finding_rows(pool, engagement_id).await?;
    let log = destinations(pool, engagement_id).await?;
    // Lower-cased text -> candidate, in first-seen order.
    let mut found: BTreeMap<String, (usize, AssetCandidate)> = BTreeMap::new();
    let texts = findings
        .iter()
        .map(|f| f.3.as_str())
        .chain(log.iter().map(|(_, d)| d.as_str()));
    for text in texts {
        for part in scope_match::parts(text) {
            let key = part.to_lowercase();
            if let Some((_, c)) = found.get_mut(&key) {
                c.uses += 1;
                continue;
            }
            let words = scope_match::words(part);
            if words.is_empty() || known.iter().any(|k| k.names(&words)) {
                continue;
            }
            let mut addresses: Vec<String> = words
                .iter()
                .filter(|w| w.specific)
                .map(|w| w.text.clone())
                .collect();
            if addresses.is_empty() && words.len() == 1 {
                addresses.push(words[0].text.clone());
            }
            if addresses.is_empty() {
                continue;
            }
            let order = found.len();
            found.insert(
                key,
                (
                    order,
                    AssetCandidate {
                        text: part.chars().take(200).collect(),
                        kind: kind_of(part),
                        addresses,
                        uses: 1,
                    },
                ),
            );
        }
    }
    let mut list: Vec<(usize, AssetCandidate)> = found.into_values().collect();
    list.sort_by_key(|(order, c)| (std::cmp::Reverse(c.uses), *order));
    Ok(list.into_iter().map(|(_, c)| c).collect())
}

/// Creates an asset for each of the `chosen` candidate texts (one per line)
/// that is still a candidate. Returns how many were created.
pub async fn create_from_targets(
    pool: &SqlitePool,
    engagement_id: i64,
    user: &CurrentUser,
    chosen: &str,
) -> Result<usize, AppError> {
    let wanted: HashSet<String> = chosen
        .lines()
        .map(|l| l.trim().to_lowercase())
        .filter(|l| !l.is_empty())
        .collect();
    let mut created = 0;
    for c in candidates(pool, engagement_id).await? {
        if !wanted.contains(&c.text.to_lowercase()) {
            continue;
        }
        let f = Fields {
            kind: c.kind,
            name: c.text,
            addresses: c.addresses.join("\n"),
            notes: String::new(),
        };
        insert(pool, engagement_id, user, &f).await?;
        created += 1;
    }
    Ok(created)
}

/// Links a restored finding to the assets it had, as far as they still
/// exist. `deleted` is the id of its saved copy; see migration 0027.
pub async fn relink_restored(
    conn: &mut SqliteConnection,
    engagement_id: i64,
    finding_id: i64,
    deleted: i64,
) -> Result<(), AppError> {
    sqlx::query(
        "INSERT OR IGNORE INTO finding_assets (finding_id, asset_id)
         SELECT ?1, a.id
         FROM deleted_items d, json_each(d.data, '$.assets') j
         JOIN assets a ON a.uuid = j.value AND a.engagement_id = d.engagement_id
         WHERE d.id = ?2 AND d.engagement_id = ?3",
    )
    .bind(finding_id)
    .bind(deleted)
    .bind(engagement_id)
    .execute(&mut *conn)
    .await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn setup() -> (SqlitePool, CurrentUser) {
        let pool = SqlitePool::connect("sqlite::memory:").await.unwrap();
        sqlx::migrate!("./migrations").run(&pool).await.unwrap();
        for sql in [
            "INSERT INTO users (username, display_name, password_hash) VALUES ('a', 'A', 'x')",
            "INSERT INTO engagements (name, client, kind, starts_on, ends_on, status)
             VALUES ('E', 'C', 'K', '2026-01-01', '2026-01-02', 'active')",
        ] {
            sqlx::query(sql).execute(&pool).await.unwrap();
        }
        let user = CurrentUser {
            id: 1,
            username: "a".into(),
            display_name: "A".into(),
            is_admin: true,
        };
        (pool, user)
    }

    async fn finding(pool: &SqlitePool, title: &str, target: &str) -> i64 {
        sqlx::query_as::<_, (i64,)>(
            "INSERT INTO findings (engagement_id, title, severity, target, created_by)
             VALUES (1, ?, 'high', ?, 1) RETURNING id",
        )
        .bind(title)
        .bind(target)
        .fetch_one(pool)
        .await
        .unwrap()
        .0
    }

    async fn log(pool: &SqlitePool, destination: &str) {
        sqlx::query(
            "INSERT INTO oplog_entries (engagement_id, at, operator, destination, command)
             VALUES (1, '2026-01-01T00:00:00Z', 'A', ?, 'x')",
        )
        .bind(destination)
        .execute(pool)
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn matches_targets_and_destinations_to_addresses() {
        let (pool, user) = setup().await;
        let dc = add(
            &pool,
            1,
            &user,
            "host",
            "DC01",
            "dc01.corp.example\n10.0.0.5",
            "",
        )
        .await
        .unwrap();
        let net = add(&pool, 1, &user, "service", "Lab", "10.9.0.0/24", "")
            .await
            .unwrap();
        // No address that can be matched: matches nothing, not everything.
        add(&pool, 1, &user, "other", "Paper notes", "see the wiki", "")
            .await
            .unwrap();
        let f1 = finding(&pool, "SMB signing", "dc01 (10.0.0.5), 10.9.0.77").await;
        let f2 = finding(&pool, "XSS", "https://shop.example.test/cart").await;
        let f3 = finding(&pool, "Prose", "the login page").await;
        log(&pool, "10.0.0.5:445").await;
        log(&pool, "10.9.0.200").await;
        log(&pool, "").await;

        let m = matches(&pool, 1).await.unwrap();
        let ids = |refs: &[AssetRef]| refs.iter().map(|a| a.id).collect::<Vec<_>>();
        assert_eq!(m.findings.len(), 1);
        assert_eq!(m.findings[0].0, f1);
        assert_eq!(ids(&m.findings[0].1), [dc, net]);
        assert_eq!(m.oplog.len(), 2);
        assert_eq!(ids(&m.oplog[0].1), [dc]);
        assert_eq!(ids(&m.oplog[1].1), [net]);

        // A person links one; it is shown as linked, not as matched.
        link(&pool, 1, &user, f1, dc).await.unwrap();
        link(&pool, 1, &user, f1, dc).await.unwrap();
        link(&pool, 1, &user, f2, dc).await.unwrap();
        let fa = for_finding(&pool, 1, f1).await.unwrap();
        assert_eq!(ids(&fa.linked), [dc]);
        assert_eq!(ids(&fa.matched), [net]);
        assert_eq!(fa.available.len(), 2);
        assert!(for_finding(&pool, 1, f3).await.unwrap().linked.is_empty());

        let list = list(&pool, 1).await.unwrap();
        let dc_asset = list.iter().find(|a| a.id == dc).unwrap();
        assert_eq!(dc_asset.findings.len(), 2);
        assert!(dc_asset.mentions.is_empty());
        assert_eq!(dc_asset.log_entries, 1);
        let lab = list.iter().find(|a| a.id == net).unwrap();
        assert_eq!(lab.mentions.len(), 1);
        assert_eq!(lab.log_entries, 1);

        unlink(&pool, 1, &user, f2, dc).await.unwrap();
        assert!(
            link(&pool, 2, &user, f1, dc).await.is_err(),
            "other engagement"
        );
        delete(&pool, 1, &user, dc).await.unwrap();
        let left: (i64,) = sqlx::query_as("SELECT COUNT(*) FROM finding_assets")
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(left.0, 0);
        let recorded: (i64,) =
            sqlx::query_as("SELECT COUNT(*) FROM activity WHERE action LIKE 'asset.%'")
                .fetch_one(&pool)
                .await
                .unwrap();
        assert!(recorded.0 >= 6);
    }

    #[tokio::test]
    async fn scope_status_follows_the_scope_rules() {
        let (pool, user) = setup().await;
        let a = |name: &'static str, addr: &'static str| {
            let (pool, user) = (pool.clone(), user.clone());
            async move { add(&pool, 1, &user, "host", name, addr, "").await.unwrap() }
        };
        a("none", "").await;
        a("inside", "10.0.0.5").await;
        a("outside", "10.0.1.5").await;
        a("banned", "10.0.0.200").await;
        let status =
            |list: &[Asset], name: &str| list.iter().find(|a| a.name == name).unwrap().scope;
        let before = list(&pool, 1).await.unwrap();
        assert_eq!(status(&before, "inside"), AssetScope::Unknown);
        for sql in [
            "INSERT INTO scope_entries (engagement_id, section, value, added_by)
             VALUES (1, 'in', '10.0.0.0/24', 'A'), (1, 'out', '10.0.0.128/25', 'A')",
        ] {
            sqlx::query(sql).execute(&pool).await.unwrap();
        }
        let after = list(&pool, 1).await.unwrap();
        assert_eq!(status(&after, "inside"), AssetScope::InScope);
        assert_eq!(status(&after, "outside"), AssetScope::Unlisted);
        assert_eq!(status(&after, "banned"), AssetScope::Out);
        assert_eq!(status(&after, "none"), AssetScope::Unknown);
    }

    #[tokio::test]
    async fn offers_and_creates_assets_for_unmatched_targets() {
        let (pool, user) = setup().await;
        add(&pool, 1, &user, "host", "Known", "10.0.0.5", "")
            .await
            .unwrap();
        finding(&pool, "A", "10.0.0.5, 10.0.0.6").await;
        finding(&pool, "B", "10.0.0.6").await;
        finding(&pool, "C", "https://shop.example.test/cart").await;
        finding(&pool, "D", "dc01").await;
        finding(&pool, "E", "the login page").await;
        log(&pool, "DC01").await;
        let found = candidates(&pool, 1).await.unwrap();
        let texts: Vec<&str> = found.iter().map(|c| c.text.as_str()).collect();
        // Most used first; prose and the covered address are not offered.
        assert_eq!(
            texts,
            ["10.0.0.6", "dc01", "https://shop.example.test/cart"]
        );
        assert_eq!(found[0].uses, 2);
        assert_eq!(found[1].uses, 2);
        assert_eq!(found[2].kind, AssetKind::WebApp);

        let made = create_from_targets(
            &pool,
            1,
            &user,
            "10.0.0.6\nhttps://shop.example.test/cart\nnot offered",
        )
        .await
        .unwrap();
        assert_eq!(made, 2);
        let left = candidates(&pool, 1).await.unwrap();
        assert_eq!(left.len(), 1);
        assert_eq!(left[0].text, "dc01");
    }

    #[tokio::test]
    async fn a_restored_finding_gets_its_assets_back_when_they_exist() {
        let (pool, user) = setup().await;
        let kept = add(&pool, 1, &user, "host", "Kept", "10.0.0.5", "")
            .await
            .unwrap();
        let gone = add(&pool, 1, &user, "host", "Gone", "10.0.0.6", "")
            .await
            .unwrap();
        let f = finding(&pool, "XSS", "").await;
        link(&pool, 1, &user, f, kept).await.unwrap();
        link(&pool, 1, &user, f, gone).await.unwrap();
        sqlx::query("DELETE FROM findings")
            .execute(&pool)
            .await
            .unwrap();
        // Links cannot outlive the finding.
        let (links,): (i64,) = sqlx::query_as("SELECT COUNT(*) FROM finding_assets")
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(links, 0);
        delete(&pool, 1, &user, gone).await.unwrap();

        let item = super::super::trash::list(&pool, 1).await.unwrap()[0].id;
        super::super::trash::restore(&pool, 1, item).await.unwrap();
        let back: Vec<(String,)> = sqlx::query_as(
            "SELECT a.name FROM finding_assets l JOIN assets a ON a.id = l.asset_id",
        )
        .fetch_all(&pool)
        .await
        .unwrap();
        assert_eq!(back, [("Kept".to_owned(),)]);
    }
}
