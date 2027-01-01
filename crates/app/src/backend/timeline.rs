//! The time line: operation log entries, evidence added and changes to
//! findings (from the activity log) in one sequence, newest first.
//!
//! * Order is by the recorded time, then log entries before evidence before
//!   findings, then newest id first. Nothing here changes that order.
//! * Paging happens in the database: each of the three sources is read with
//!   its own `LIMIT`, and the pages are merged. A page never loads a table.
//! * With an asset, entries are matched the way the Assets page matches
//!   mentions: a log entry by its destination, a finding by its target or
//!   by a link a person made (see [`scope_match`]). Evidence follows the
//!   findings it is linked to.
//! * A row that came through a handoff carries the name of the RFWT it came
//!   from (the label given to that RFWT when it was paired, else the start
//!   of its id).
//! * The clock note: every RFWT records its rows in order. When a row was
//!   recorded after another one from the same RFWT but carries a time more
//!   than a few minutes earlier, that RFWT's clock was wrong or was changed
//!   in between. The note only says so.
//!
//! The filters of the Activity page are here too, because they are the same
//! questions asked of the activity log alone.
//!
//! Callers authorize the user for the engagement first.

use sqlx::{QueryBuilder, Sqlite, SqlitePool};

use super::{AppError, date, limit, scope_match};
use crate::{
    model::{ActivityEntry, EvidenceKind},
    timeline_api::{ACTIVITY_KINDS, TimelineEntry, TimelineKind, TimelineOptions, TimelinePage},
};

/// Entries per page, on the time line and on the Activity page.
pub const PAGE: i64 = 100;

/// How far back a row's time may be from the row recorded before it before
/// the clock note is shown, in seconds.
const CLOCK_SLACK: i64 = 300;

/// Longest command or sentence sent for one entry, in characters.
const MAX_WHAT: usize = 300;

/// Evidence stores its time as `YYYY-MM-DD HH:MM`; the other two sources as
/// ISO 8601. This is the evidence time in the same form as the others.
const EVIDENCE_AT: &str = "(CASE WHEN length(e.created_at) = 16
            THEN replace(e.created_at, ' ', 'T') || ':00Z' ELSE e.created_at END)";

/// The name of the RFWT in `column`: its label, else the start of its id.
fn source_name(column: &str) -> String {
    format!(
        "COALESCE((SELECT NULLIF(trim(p.label), '') FROM peers p WHERE p.instance_id = {column}),
                  substr({column}, 1, 8))"
    )
}

/// Whether the row recorded before this one, on the same RFWT, has a time
/// more than [`CLOCK_SLACK`] later. `previous` selects that row's time.
fn clock_note(previous: &str, own: &str) -> String {
    format!(
        "COALESCE((SELECT CAST(strftime('%s', t.at) AS INTEGER)
                         - CAST(strftime('%s', {own}) AS INTEGER) > {CLOCK_SLACK}
                  FROM ({previous}) t), 0)"
    )
}

/// The filters of the time line, checked.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Filter {
    pub asset: Option<i64>,
    /// Display name, exactly; empty for everyone.
    pub person: String,
    pub kind: Option<TimelineKind>,
    /// First and last moment included, as ISO 8601.
    pub from: Option<String>,
    pub to: Option<String>,
}

fn day_start(value: &str) -> Result<Option<String>, AppError> {
    if value.trim().is_empty() {
        return Ok(None);
    }
    Ok(Some(format!("{}T00:00:00Z", date("From", value)?)))
}

fn day_end(value: &str) -> Result<Option<String>, AppError> {
    if value.trim().is_empty() {
        return Ok(None);
    }
    Ok(Some(format!("{}T23:59:59Z", date("To", value)?)))
}

impl Filter {
    pub fn parse(
        asset: Option<i64>,
        person: &str,
        kind: &str,
        from: &str,
        to: &str,
    ) -> Result<Self, AppError> {
        let kind = match kind.trim() {
            "" => None,
            key => Some(
                TimelineKind::from_key(key)
                    .ok_or_else(|| AppError::invalid("Kind is log, evidence or finding."))?,
            ),
        };
        Ok(Self {
            asset,
            person: limit("Person", person.trim(), 200)?,
            kind,
            from: day_start(from)?,
            to: day_end(to)?,
        })
    }

    fn wants(&self, kind: TimelineKind) -> bool {
        self.kind.is_none_or(|k| k == kind)
    }
}

/// Position of a kind among entries with the same time.
pub(super) fn rank(kind: TimelineKind) -> i64 {
    match kind {
        TimelineKind::Log => 0,
        TimelineKind::Evidence => 1,
        TimelineKind::Finding => 2,
    }
}

/// The last entry of the page before: time, kind and id.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Cursor {
    at: String,
    rank: i64,
    id: i64,
}

impl Cursor {
    fn of(entry: &TimelineEntry) -> String {
        format!("{}~{}~{}", entry.at, rank(entry.kind), entry.id)
    }

    fn parse(text: &str) -> Result<Option<Self>, AppError> {
        let text = text.trim();
        if text.is_empty() {
            return Ok(None);
        }
        let bad = || AppError::invalid("This link to older entries is not valid any more.");
        let mut parts = text.split('~');
        let (Some(at), Some(rank), Some(id), None) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            return Err(bad());
        };
        let time_like = !at.is_empty()
            && at.len() <= 32
            && at.bytes().all(|b| {
                b.is_ascii_digit() || matches!(b, b'-' | b':' | b'T' | b'Z' | b'.' | b' ')
            });
        let rank: i64 = rank.parse().map_err(|_| bad())?;
        let id: i64 = id.parse().map_err(|_| bad())?;
        if !time_like || !(0..=2).contains(&rank) {
            return Err(bad());
        }
        Ok(Some(Self {
            at: at.to_owned(),
            rank,
            id,
        }))
    }
}

/// Adds the time filters and the paging position for one source. `at` and
/// `id` are that source's expressions for time and id.
fn bounds(
    q: &mut QueryBuilder<Sqlite>,
    filter: &Filter,
    cursor: Option<&Cursor>,
    kind: TimelineKind,
    at: &str,
    id: &str,
) {
    if let Some(from) = &filter.from {
        q.push(format!(" AND {at} >= ")).push_bind(from.clone());
    }
    if let Some(to) = &filter.to {
        q.push(format!(" AND {at} <= ")).push_bind(to.clone());
    }
    let Some(c) = cursor else { return };
    match rank(kind).cmp(&c.rank) {
        // This source comes earlier at the same time: those were shown.
        std::cmp::Ordering::Less => {
            q.push(format!(" AND {at} < ")).push_bind(c.at.clone());
        }
        std::cmp::Ordering::Equal => {
            q.push(format!(" AND ({at} < "))
                .push_bind(c.at.clone())
                .push(format!(" OR ({at} = "))
                .push_bind(c.at.clone())
                .push(format!(" AND {id} < "))
                .push_bind(c.id)
                .push("))");
        }
        // This source comes later at the same time: those are still to show.
        std::cmp::Ordering::Greater => {
            q.push(format!(" AND {at} <= ")).push_bind(c.at.clone());
        }
    }
}

/// What an asset filter comes down to, as JSON arrays for `json_each`.
struct AssetScope {
    /// The asset itself, for the evidence and log entries linked to it.
    id: i64,
    /// Destinations in the log that name the asset.
    destinations: String,
    /// Findings linked to the asset or whose target names it.
    findings: String,
    /// Titles of those findings, as the activity log quotes them.
    titles: String,
}

fn json<T: serde::Serialize>(value: &T) -> Result<String, AppError> {
    serde_json::to_string(value).map_err(|e| {
        eprintln!("could not encode a filter: {e}");
        AppError::Internal
    })
}

/// Works out what mentions an asset. The asset must belong to the
/// engagement. Only the distinct destinations of the log are read.
async fn asset_scope(
    pool: &SqlitePool,
    engagement_id: i64,
    asset_id: i64,
) -> Result<AssetScope, AppError> {
    let (addresses,): (String,) =
        sqlx::query_as("SELECT addresses FROM assets WHERE id = ? AND engagement_id = ?")
            .bind(asset_id)
            .bind(engagement_id)
            .fetch_optional(pool)
            .await?
            .ok_or(AppError::NotFound)?;
    let patterns: Vec<scope_match::Pattern> =
        addresses.lines().filter_map(scope_match::parse).collect();
    let names = |text: &str| {
        scope_match::parts(text)
            .flat_map(scope_match::words)
            .any(|w| {
                patterns
                    .iter()
                    .any(|p| scope_match::covered_by(p, &w.pattern))
            })
    };
    let findings: Vec<(i64, String, String, bool)> = sqlx::query_as(
        "SELECT f.id, f.title, f.target,
                EXISTS (SELECT 1 FROM finding_assets l
                        WHERE l.finding_id = f.id AND l.asset_id = ?)
         FROM findings f WHERE f.engagement_id = ?",
    )
    .bind(asset_id)
    .bind(engagement_id)
    .fetch_all(pool)
    .await?;
    let (ids, titles): (Vec<i64>, Vec<String>) = findings
        .into_iter()
        .filter(|(_, _, target, linked)| *linked || names(target))
        .map(|(id, title, ..)| (id, title))
        .unzip();
    let destinations: Vec<(String,)> = sqlx::query_as(
        "SELECT DISTINCT destination FROM oplog_entries
         WHERE engagement_id = ? AND destination <> ''",
    )
    .bind(engagement_id)
    .fetch_all(pool)
    .await?;
    let destinations: Vec<String> = destinations
        .into_iter()
        .map(|(d,)| d)
        .filter(|d| names(d))
        .collect();
    Ok(AssetScope {
        id: asset_id,
        destinations: json(&destinations)?,
        findings: json(&ids)?,
        titles: json(&titles)?,
    })
}

/// A long command or sentence, cut at `MAX_WHAT` characters.
pub(super) fn short(text: &str) -> String {
    let line = text.lines().next().unwrap_or_default();
    match line.char_indices().nth(MAX_WHAT) {
        Some((cut, _)) => format!("{}…", &line[..cut]),
        None if line.len() < text.trim_end().len() => format!("{line} …"),
        None => line.to_owned(),
    }
}

async fn log_entries(
    pool: &SqlitePool,
    engagement_id: i64,
    filter: &Filter,
    asset: Option<&AssetScope>,
    cursor: Option<&Cursor>,
    rows: i64,
) -> Result<Vec<TimelineEntry>, AppError> {
    // The row before this one: the nearest lower id of the same engagement
    // and the same RFWT. Read down the table from the row itself, so it
    // stops at the first match however long the log is.
    let previous = "SELECT p.created_at AS at FROM oplog_entries p NOT INDEXED
                    WHERE p.id < o.id AND p.engagement_id = o.engagement_id
                      AND p.origin_instance IS o.origin_instance
                    ORDER BY p.id DESC LIMIT 1";
    let mut q = QueryBuilder::<Sqlite>::new(format!(
        "SELECT o.id, o.at, o.operator, o.tool, o.command, o.destination,
                o.finding_id,
                CASE WHEN o.origin_instance IS NULL THEN NULL ELSE {} END,
                {}
         FROM oplog_entries o WHERE o.engagement_id = ",
        source_name("o.origin_instance"),
        clock_note(previous, "o.created_at"),
    ));
    q.push_bind(engagement_id);
    if !filter.person.is_empty() {
        q.push(" AND o.operator = ")
            .push_bind(filter.person.clone());
    }
    if let Some(a) = asset {
        q.push(" AND (o.destination IN (SELECT value FROM json_each(")
            .push_bind(a.destinations.clone())
            .push(")) OR o.finding_id IN (SELECT value FROM json_each(")
            .push_bind(a.findings.clone())
            .push(
                ")) OR EXISTS (SELECT 1 FROM oplog_assets x
                               WHERE x.oplog_id = o.id AND x.asset_id = ",
            )
            .push_bind(a.id)
            .push("))");
    }
    bounds(&mut q, filter, cursor, TimelineKind::Log, "o.at", "o.id");
    q.push(" ORDER BY o.at DESC, o.id DESC LIMIT ")
        .push_bind(rows);
    type Row = (
        i64,
        String,
        String,
        String,
        String,
        String,
        Option<i64>,
        Option<String>,
        bool,
    );
    let rows: Vec<Row> = q.build_query_as().fetch_all(pool).await?;
    Ok(rows
        .into_iter()
        .map(
            |(id, at, who, tool, command, destination, finding, source, clock_note)| {
                let detail = match (tool.is_empty(), destination.is_empty()) {
                    (true, true) => String::new(),
                    (false, true) => tool,
                    (true, false) => format!("against {destination}"),
                    (false, false) => format!("{tool} against {destination}"),
                };
                TimelineEntry {
                    kind: TimelineKind::Log,
                    id,
                    at,
                    who,
                    what: short(&command),
                    detail,
                    finding,
                    loose: false,
                    source,
                    clock_note,
                }
            },
        )
        .collect())
}

async fn evidence_entries(
    pool: &SqlitePool,
    engagement_id: i64,
    filter: &Filter,
    asset: Option<&AssetScope>,
    cursor: Option<&Cursor>,
    rows: i64,
) -> Result<Vec<TimelineEntry>, AppError> {
    let previous = "SELECT p.created_at AS at FROM evidence p NOT INDEXED
                    WHERE p.id < e.id AND p.engagement_id = e.engagement_id
                      AND p.origin_instance IS e.origin_instance
                    ORDER BY p.id DESC LIMIT 1";
    let mut q = QueryBuilder::<Sqlite>::new(format!(
        "SELECT e.id, {EVIDENCE_AT}, u.display_name, e.kind, e.title,
                (SELECT l.finding_id FROM evidence_links l
                 WHERE l.evidence_id = e.id AND l.finding_id IS NOT NULL
                 ORDER BY l.id LIMIT 1),
                NOT EXISTS (SELECT 1 FROM evidence_links l WHERE l.evidence_id = e.id),
                CASE WHEN e.origin_instance IS NULL THEN NULL ELSE {} END,
                {}
         FROM evidence e JOIN users u ON u.id = e.created_by WHERE e.engagement_id = ",
        source_name("e.origin_instance"),
        clock_note(previous, "e.created_at"),
    ));
    q.push_bind(engagement_id);
    if !filter.person.is_empty() {
        q.push(" AND u.display_name = ")
            .push_bind(filter.person.clone());
    }
    if let Some(a) = asset {
        q.push(
            " AND (EXISTS (SELECT 1 FROM evidence_links l WHERE l.evidence_id = e.id
                           AND l.finding_id IN (SELECT value FROM json_each(",
        )
        .push_bind(a.findings.clone())
        .push(
            "))) OR EXISTS (SELECT 1 FROM evidence_assets x
                            WHERE x.evidence_id = e.id AND x.asset_id = ",
        )
        .push_bind(a.id)
        .push("))");
    }
    bounds(
        &mut q,
        filter,
        cursor,
        TimelineKind::Evidence,
        EVIDENCE_AT,
        "e.id",
    );
    q.push(format!(" ORDER BY {EVIDENCE_AT} DESC, e.id DESC LIMIT "))
        .push_bind(rows);
    type Row = (
        i64,
        String,
        String,
        String,
        String,
        Option<i64>,
        bool,
        Option<String>,
        bool,
    );
    let rows: Vec<Row> = q.build_query_as().fetch_all(pool).await?;
    Ok(rows
        .into_iter()
        .map(
            |(id, at, who, kind, title, finding, loose, source, clock_note)| TimelineEntry {
                kind: TimelineKind::Evidence,
                id,
                at,
                who,
                what: short(&title),
                detail: EvidenceKind::from_key(&kind)
                    .map(|k| k.label().to_owned())
                    .unwrap_or(kind),
                finding,
                loose,
                source,
                clock_note,
            },
        )
        .collect())
}

/// The finding a sentence of the activity log is about: the one whose title
/// it quotes. The longest title wins, so "XSS" does not claim an entry about
/// "XSS in search".
fn finding_named(summary: &str, titles: &[(i64, String)]) -> Option<i64> {
    titles
        .iter()
        .filter(|(_, title)| summary.contains(&format!("\"{title}\"")))
        .max_by_key(|(_, title)| title.len())
        .map(|(id, _)| *id)
}

async fn finding_entries(
    pool: &SqlitePool,
    engagement_id: i64,
    filter: &Filter,
    asset: Option<&AssetScope>,
    cursor: Option<&Cursor>,
    rows: i64,
) -> Result<Vec<TimelineEntry>, AppError> {
    // The entry before this one in the same RFWT's chain.
    let previous = "SELECT p.at AS at FROM activity p
                    WHERE p.engagement_id = a.engagement_id
                      AND p.instance_id = a.instance_id AND p.lseq = a.lseq - 1";
    let mut q = QueryBuilder::<Sqlite>::new(format!(
        "SELECT a.id, a.at, a.actor, a.summary,
                CASE WHEN a.instance_id IS NULL OR a.instance_id = (SELECT id FROM instance)
                     THEN NULL ELSE {} END,
                {}
         FROM activity a WHERE a.action LIKE 'finding.%' AND a.engagement_id = ",
        source_name("a.instance_id"),
        clock_note(previous, "a.at"),
    ));
    q.push_bind(engagement_id);
    if !filter.person.is_empty() {
        q.push(" AND a.actor = ").push_bind(filter.person.clone());
    }
    if let Some(a) = asset {
        q.push(" AND EXISTS (SELECT 1 FROM json_each(")
            .push_bind(a.titles.clone())
            .push(") t WHERE instr(a.summary, '\"' || t.value || '\"') > 0)");
    }
    bounds(
        &mut q,
        filter,
        cursor,
        TimelineKind::Finding,
        "a.at",
        "a.id",
    );
    q.push(" ORDER BY a.at DESC, a.id DESC LIMIT ")
        .push_bind(rows);
    type Row = (i64, String, String, String, Option<String>, bool);
    let rows: Vec<Row> = q.build_query_as().fetch_all(pool).await?;
    if rows.is_empty() {
        return Ok(Vec::new());
    }
    // Findings are hundreds at most; the activity log only keeps titles.
    let titles: Vec<(i64, String)> =
        sqlx::query_as("SELECT id, title FROM findings WHERE engagement_id = ?")
            .bind(engagement_id)
            .fetch_all(pool)
            .await?;
    Ok(rows
        .into_iter()
        .map(|(id, at, who, summary, source, clock_note)| TimelineEntry {
            kind: TimelineKind::Finding,
            id,
            at,
            who,
            finding: finding_named(&summary, &titles),
            what: short(&summary),
            detail: String::new(),
            loose: false,
            source,
            clock_note,
        })
        .collect())
}

/// One page of the time line: up to `rows` entries older than `before`
/// (empty for the newest), and where the next page starts.
pub async fn page(
    pool: &SqlitePool,
    engagement_id: i64,
    filter: &Filter,
    before: &str,
    rows: i64,
) -> Result<TimelinePage, AppError> {
    let cursor = Cursor::parse(before)?;
    let cursor = cursor.as_ref();
    let asset = match filter.asset {
        Some(id) => Some(asset_scope(pool, engagement_id, id).await?),
        None => None,
    };
    let asset = asset.as_ref();
    // One more than a page from each source shows whether older ones exist.
    let fetch = rows + 1;
    let mut entries = Vec::new();
    if filter.wants(TimelineKind::Log) {
        entries.extend(log_entries(pool, engagement_id, filter, asset, cursor, fetch).await?);
    }
    if filter.wants(TimelineKind::Evidence) {
        entries.extend(evidence_entries(pool, engagement_id, filter, asset, cursor, fetch).await?);
    }
    if filter.wants(TimelineKind::Finding) {
        entries.extend(finding_entries(pool, engagement_id, filter, asset, cursor, fetch).await?);
    }
    entries.sort_by(|a, b| {
        b.at.cmp(&a.at)
            .then(rank(a.kind).cmp(&rank(b.kind)))
            .then(b.id.cmp(&a.id))
    });
    let more = entries.len() as i64 > rows;
    entries.truncate(rows.max(0) as usize);
    let older = more.then(|| entries.last().map(Cursor::of)).flatten();
    Ok(TimelinePage { entries, older })
}

/// Everyone who logged an action, added evidence or appears in the activity
/// log of the engagement, by name.
pub async fn people(pool: &SqlitePool, engagement_id: i64) -> Result<Vec<String>, AppError> {
    let rows: Vec<(String,)> = sqlx::query_as(
        "SELECT name FROM (
             SELECT actor AS name FROM activity WHERE engagement_id = ?1
             UNION SELECT operator FROM oplog_entries WHERE engagement_id = ?1
             UNION SELECT u.display_name FROM evidence e JOIN users u ON u.id = e.created_by
                   WHERE e.engagement_id = ?1)
         WHERE name <> '' ORDER BY name COLLATE NOCASE",
    )
    .bind(engagement_id)
    .fetch_all(pool)
    .await?;
    Ok(rows.into_iter().map(|(n,)| n).collect())
}

/// What the time line's filters offer.
pub async fn options(pool: &SqlitePool, engagement_id: i64) -> Result<TimelineOptions, AppError> {
    let assets: Vec<(i64, String)> = sqlx::query_as(
        "SELECT id, name FROM assets WHERE engagement_id = ? ORDER BY name COLLATE NOCASE, id",
    )
    .bind(engagement_id)
    .fetch_all(pool)
    .await?;
    Ok(TimelineOptions {
        people: people(pool, engagement_id).await?,
        assets,
    })
}

// The Activity page ---------------------------------------------------------

/// The filters of the Activity page, checked.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct ActivityFilter {
    /// Prefixes of the actions shown; none for all.
    pub prefixes: &'static [&'static str],
    pub person: String,
    pub from: Option<String>,
    pub to: Option<String>,
}

impl ActivityFilter {
    /// `show` is a label of [`ACTIVITY_KINDS`]; an unknown one shows all, as
    /// the page itself does with an unknown value in the address.
    pub fn parse(show: &str, person: &str, from: &str, to: &str) -> Result<Self, AppError> {
        Self::parse_kinds(&ACTIVITY_KINDS, show, person, from, to)
    }

    /// [`Self::parse`] for another log's kinds (label, action prefixes): the
    /// server log has its own.
    pub fn parse_kinds(
        kinds: &'static [(&'static str, &'static [&'static str])],
        show: &str,
        person: &str,
        from: &str,
        to: &str,
    ) -> Result<Self, AppError> {
        let prefixes = kinds
            .iter()
            .find(|(label, _)| *label == show.trim())
            .map(|(_, prefixes)| *prefixes)
            .unwrap_or_default();
        Ok(Self {
            prefixes,
            person: limit("Person", person.trim(), 200)?,
            from: day_start(from)?,
            to: day_end(to)?,
        })
    }

    /// Adds this filter and the paging to a query that already has a `WHERE`
    /// condition, and reads the entries: newest first, `before` an entry id.
    pub async fn entries(
        &self,
        mut q: QueryBuilder<Sqlite>,
        pool: &SqlitePool,
        before: Option<i64>,
        rows: i64,
    ) -> Result<Vec<ActivityEntry>, AppError> {
        q.push(" AND id < ").push_bind(before.unwrap_or(i64::MAX));
        if !self.prefixes.is_empty() {
            q.push(" AND (");
            for (i, prefix) in self.prefixes.iter().enumerate() {
                if i > 0 {
                    q.push(" OR ");
                }
                q.push("action LIKE ").push_bind(format!("{prefix}%"));
            }
            q.push(")");
        }
        if !self.person.is_empty() {
            q.push(" AND actor = ").push_bind(self.person.clone());
        }
        if let Some(from) = &self.from {
            q.push(" AND at >= ").push_bind(from.clone());
        }
        if let Some(to) = &self.to {
            q.push(" AND at <= ").push_bind(to.clone());
        }
        q.push(" ORDER BY id DESC LIMIT ").push_bind(rows);
        let rows: Vec<(i64, String, String, String, String)> =
            q.build_query_as().fetch_all(pool).await?;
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
}

/// The activity log, newest entry first (by the order it was recorded in),
/// filtered in the database. `before` pages to older entries.
pub async fn activity(
    pool: &SqlitePool,
    engagement_id: i64,
    filter: &ActivityFilter,
    before: Option<i64>,
    rows: i64,
) -> Result<Vec<ActivityEntry>, AppError> {
    let mut q = QueryBuilder::<Sqlite>::new(
        "SELECT id, at, actor, action, summary FROM activity WHERE engagement_id = ",
    );
    q.push_bind(engagement_id);
    filter.entries(q, pool, before, rows).await
}

/// Everyone named in the activity log of the engagement.
pub async fn activity_people(
    pool: &SqlitePool,
    engagement_id: i64,
) -> Result<Vec<String>, AppError> {
    let rows: Vec<(String,)> = sqlx::query_as(
        "SELECT DISTINCT actor FROM activity WHERE engagement_id = ? AND actor <> ''
         ORDER BY actor COLLATE NOCASE",
    )
    .bind(engagement_id)
    .fetch_all(pool)
    .await?;
    Ok(rows.into_iter().map(|(n,)| n).collect())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::backend::identity;

    const OTHER: &str = "0123456789abcdef0123456789abcdef";

    /// Two engagements, two people, and this RFWT's identity.
    async fn pool() -> (SqlitePool, String) {
        let pool = SqlitePool::connect("sqlite::memory:").await.unwrap();
        sqlx::migrate!("./migrations").run(&pool).await.unwrap();
        for sql in [
            "INSERT INTO users (username, display_name, password_hash)
             VALUES ('a', 'Ann', 'x'), ('b', 'Bob', 'x')",
            "INSERT INTO engagements (name, client, kind, starts_on, ends_on, status)
             VALUES ('E', 'C', 'K', '2026-01-01', '2026-01-02', 'active'),
                    ('Other', 'C', 'K', '2026-01-01', '2026-01-02', 'active')",
        ] {
            sqlx::query(sql).execute(&pool).await.unwrap();
        }
        let mut conn = pool.acquire().await.unwrap();
        let me = identity::ensure(&mut conn).await.unwrap();
        drop(conn);
        (pool, me)
    }

    async fn log(
        pool: &SqlitePool,
        engagement: i64,
        at: &str,
        who: &str,
        destination: &str,
    ) -> i64 {
        let (id,): (i64,) = sqlx::query_as(
            "INSERT INTO oplog_entries (engagement_id, at, operator, destination, tool, command,
                                        created_at)
             VALUES (?, ?, ?, ?, 'nxc', 'whoami /all', ?) RETURNING id",
        )
        .bind(engagement)
        .bind(at)
        .bind(who)
        .bind(destination)
        .bind(at)
        .fetch_one(pool)
        .await
        .unwrap();
        id
    }

    /// `at` as evidence stores it: `YYYY-MM-DD HH:MM`.
    async fn evidence(pool: &SqlitePool, engagement: i64, at: &str, user: i64, title: &str) -> i64 {
        let (id,): (i64,) = sqlx::query_as(
            "INSERT INTO evidence (engagement_id, kind, title, body, sha256, created_by, created_at)
             VALUES (?, 'output', ?, 'out', 'h', ?, ?) RETURNING id",
        )
        .bind(engagement)
        .bind(title)
        .bind(user)
        .bind(at)
        .fetch_one(pool)
        .await
        .unwrap();
        id
    }

    async fn finding(pool: &SqlitePool, engagement: i64, title: &str, target: &str) -> i64 {
        let (id,): (i64,) = sqlx::query_as(
            "INSERT INTO findings (engagement_id, title, severity, target, created_by)
             VALUES (?, ?, 'medium', ?, 1) RETURNING id",
        )
        .bind(engagement)
        .bind(title)
        .bind(target)
        .fetch_one(pool)
        .await
        .unwrap();
        id
    }

    /// An activity entry with a chosen time, as entry `lseq` of `instance`.
    #[allow(clippy::too_many_arguments)]
    async fn act(
        pool: &SqlitePool,
        engagement: i64,
        at: &str,
        who: &str,
        action: &str,
        summary: &str,
        instance: &str,
        lseq: i64,
    ) -> i64 {
        let (id,): (i64,) = sqlx::query_as(
            "INSERT INTO activity (engagement_id, actor, action, summary, at, uuid, instance_id,
                                   lseq, prev_hash, hash)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, '', 'h') RETURNING id",
        )
        .bind(engagement)
        .bind(who)
        .bind(action)
        .bind(summary)
        .bind(at)
        .bind(identity::new_uuid().unwrap())
        .bind(instance)
        .bind(lseq)
        .fetch_one(pool)
        .await
        .unwrap();
        id
    }

    async fn link(pool: &SqlitePool, evidence: i64, finding: i64) {
        sqlx::query("INSERT INTO evidence_links (evidence_id, finding_id) VALUES (?, ?)")
            .bind(evidence)
            .bind(finding)
            .execute(pool)
            .await
            .unwrap();
    }

    fn keys(page: &TimelinePage) -> Vec<(TimelineKind, i64)> {
        page.entries.iter().map(|e| (e.kind, e.id)).collect()
    }

    async fn all(pool: &SqlitePool, filter: &Filter) -> TimelinePage {
        page(pool, 1, filter, "", PAGE).await.unwrap()
    }

    use TimelineKind::{Evidence, Finding, Log};

    #[tokio::test]
    async fn entries_are_in_one_sequence_newest_first() {
        let (pool, me) = pool().await;
        let f = finding(&pool, 1, "SQL injection", "app.example").await;
        let l1 = log(&pool, 1, "2026-01-05T09:00:00Z", "Ann", "dc01").await;
        let l2 = log(&pool, 1, "2026-01-05T11:30:00Z", "Bob", "dc01").await;
        // Stored to the minute; shown as 10:15:00.
        let e1 = evidence(&pool, 1, "2026-01-05 10:15", 1, "Proof").await;
        link(&pool, e1, f).await;
        let a1 = act(
            &pool,
            1,
            "2026-01-05T10:00:00Z",
            "Ann",
            "finding.created",
            "Created finding \"SQL injection\"",
            &me,
            1,
        )
        .await;
        // Not about a finding: never on the time line.
        act(
            &pool,
            1,
            "2026-01-05T10:30:00Z",
            "Ann",
            "export.json",
            "Exported",
            &me,
            2,
        )
        .await;
        // The same second from all three sources: log, evidence, finding.
        let l3 = log(&pool, 1, "2026-01-05T12:00:00Z", "Ann", "").await;
        let e2 = evidence(&pool, 1, "2026-01-05 12:00", 2, "Loose").await;
        let a2 = act(
            &pool,
            1,
            "2026-01-05T12:00:00Z",
            "Bob",
            "finding.updated",
            "Updated finding \"SQL injection\"",
            &me,
            3,
        )
        .await;
        // Another engagement never shows.
        log(&pool, 2, "2026-01-05T12:00:00Z", "Ann", "dc01").await;
        evidence(&pool, 2, "2026-01-05 12:00", 1, "Other").await;
        act(
            &pool,
            2,
            "2026-01-05T12:00:00Z",
            "Ann",
            "finding.created",
            "Created finding \"X\"",
            &me,
            1,
        )
        .await;

        let page = all(&pool, &Filter::default()).await;
        assert_eq!(
            keys(&page),
            vec![
                (Log, l3),
                (Evidence, e2),
                (Finding, a2),
                (Log, l2),
                (Evidence, e1),
                (Finding, a1),
                (Log, l1),
            ]
        );
        assert_eq!(page.older, None);

        let first = &page.entries[0];
        assert_eq!(
            (first.who.as_str(), first.what.as_str()),
            ("Ann", "whoami /all")
        );
        assert_eq!(first.detail, "nxc");
        assert_eq!(page.entries[3].detail, "nxc against dc01");
        // Evidence: the time in the same form as the rest, who added it, and
        // the finding it is linked to.
        let proof = &page.entries[4];
        assert_eq!(proof.at, "2026-01-05T10:15:00Z");
        assert_eq!((proof.who.as_str(), proof.what.as_str()), ("Ann", "Proof"));
        assert_eq!(
            (proof.detail.as_str(), proof.finding, proof.loose),
            ("Tool output", Some(f), false)
        );
        let loose = &page.entries[1];
        assert_eq!(
            (loose.who.as_str(), loose.finding, loose.loose),
            ("Bob", None, true)
        );
        // A finding entry links to the finding its sentence names.
        assert_eq!(page.entries[5].finding, Some(f));
        assert_eq!(page.entries[5].what, "Created finding \"SQL injection\"");
        // Nothing here came through a handoff, and the clocks agree.
        assert!(
            page.entries
                .iter()
                .all(|e| e.source.is_none() && !e.clock_note)
        );
    }

    #[tokio::test]
    async fn pages_follow_each_other_without_gaps_or_repeats() {
        let (pool, me) = pool().await;
        let mut expected = Vec::new();
        // Ten minutes, each with one entry of every kind at the same second,
        // and two log entries sharing it.
        for minute in 0..10 {
            let iso = format!("2026-01-05T09:{minute:02}:00Z");
            let stored = format!("2026-01-05 09:{minute:02}");
            let l1 = log(&pool, 1, &iso, "Ann", "dc01").await;
            let l2 = log(&pool, 1, &iso, "Ann", "dc01").await;
            let e = evidence(&pool, 1, &stored, 1, "Proof").await;
            let a = act(
                &pool,
                1,
                &iso,
                "Ann",
                "finding.updated",
                "Updated finding \"X\"",
                &me,
                minute + 1,
            )
            .await;
            expected.push(vec![(Log, l2), (Log, l1), (Evidence, e), (Finding, a)]);
        }
        let expected: Vec<(TimelineKind, i64)> = expected.into_iter().rev().flatten().collect();

        // Page sizes that cut inside a second, between kinds and between ids.
        for size in [1, 3, 4, 7, 39, 40, 41] {
            let mut seen = Vec::new();
            let mut before = String::new();
            let mut pages = 0;
            loop {
                let page = page(&pool, 1, &Filter::default(), &before, size)
                    .await
                    .unwrap();
                assert!(page.entries.len() as i64 <= size);
                seen.extend(keys(&page));
                pages += 1;
                match page.older {
                    Some(next) => before = next,
                    None => break,
                }
                assert!(pages <= 50, "paging does not end (size {size})");
            }
            assert_eq!(seen, expected, "page size {size}");
        }
        // A full last page says so: there is nothing older.
        let last = page(&pool, 1, &Filter::default(), "", 40).await.unwrap();
        assert_eq!((last.entries.len(), last.older), (40, None));
        // Filters and paging together.
        let only_log = Filter {
            kind: Some(Log),
            ..Filter::default()
        };
        let first = page(&pool, 1, &only_log, "", 15).await.unwrap();
        let second = page(&pool, 1, &only_log, first.older.as_deref().unwrap(), 15)
            .await
            .unwrap();
        assert_eq!(
            (
                first.entries.len(),
                second.entries.len(),
                second.older.is_some()
            ),
            (15, 5, false)
        );
        assert!(second.entries.iter().all(|e| e.kind == Log));
    }

    #[tokio::test]
    async fn a_position_that_is_not_one_is_refused() {
        let (pool, _) = pool().await;
        for bad in [
            "x",
            "2026-01-05T09:00:00Z",
            "2026-01-05T09:00:00Z~9~1",
            "a'b~1~1",
            "2026~1~x",
            "2026~1~1~1",
        ] {
            assert!(
                matches!(
                    page(&pool, 1, &Filter::default(), bad, PAGE).await,
                    Err(AppError::Invalid(_))
                ),
                "{bad}"
            );
        }
        assert!(page(&pool, 1, &Filter::default(), " ", PAGE).await.is_ok());
    }

    #[tokio::test]
    async fn person_kind_and_dates_filter_the_sequence() {
        let (pool, me) = pool().await;
        let l1 = log(&pool, 1, "2026-01-04T23:59:59Z", "Ann", "dc01").await;
        let l2 = log(&pool, 1, "2026-01-05T00:00:00Z", "Bob", "dc01").await;
        let l3 = log(&pool, 1, "2026-01-06T23:59:59Z", "Ann", "dc01").await;
        let l4 = log(&pool, 1, "2026-01-07T00:00:00Z", "Ann", "dc01").await;
        let e1 = evidence(&pool, 1, "2026-01-05 08:00", 1, "By Ann").await;
        let e2 = evidence(&pool, 1, "2026-01-06 08:00", 2, "By Bob").await;
        let a1 = act(
            &pool,
            1,
            "2026-01-05T09:00:00Z",
            "Bob",
            "finding.created",
            "Created finding \"X\"",
            &me,
            1,
        )
        .await;

        let parse = |person, kind, from, to| Filter::parse(None, person, kind, from, to).unwrap();
        // One person, across all three sources.
        assert_eq!(
            keys(&all(&pool, &parse("Bob", "", "", "")).await),
            vec![(Evidence, e2), (Finding, a1), (Log, l2)]
        );
        // One kind.
        assert_eq!(
            keys(&all(&pool, &parse("", "evidence", "", "")).await),
            vec![(Evidence, e2), (Evidence, e1)]
        );
        assert_eq!(
            keys(&all(&pool, &parse("", "finding", "", "")).await),
            vec![(Finding, a1)]
        );
        // Both days are included, to their last second.
        assert_eq!(
            keys(&all(&pool, &parse("", "", "2026-01-05", "2026-01-06")).await),
            vec![
                (Log, l3),
                (Evidence, e2),
                (Finding, a1),
                (Evidence, e1),
                (Log, l2)
            ]
        );
        assert_eq!(
            keys(&all(&pool, &parse("", "log", "2026-01-07", "")).await),
            vec![(Log, l4)]
        );
        assert_eq!(
            keys(&all(&pool, &parse("", "log", "", "2026-01-04")).await),
            vec![(Log, l1)]
        );
        // Together.
        assert_eq!(
            keys(&all(&pool, &parse("Ann", "log", "2026-01-05", "2026-01-06")).await),
            vec![(Log, l3)]
        );
        // What is not a filter is refused, not ignored.
        for (kind, from, to) in [
            ("oplog", "", ""),
            ("", "yesterday", ""),
            ("", "", "2026-1-5"),
        ] {
            assert!(
                Filter::parse(None, "", kind, from, to).is_err(),
                "{kind} {from} {to}"
            );
        }
    }

    #[tokio::test]
    async fn an_asset_shows_what_mentions_it() {
        let (pool, me) = pool().await;
        let (asset,): (i64,) = sqlx::query_as(
            "INSERT INTO assets (engagement_id, name, kind, addresses, added_by)
             VALUES (1, 'Domain controller', 'host', 'dc01.corp.example\n10.0.0.5', 'Ann')
             RETURNING id",
        )
        .fetch_one(&pool)
        .await
        .unwrap();
        let (foreign,): (i64,) = sqlx::query_as(
            "INSERT INTO assets (engagement_id, name, kind, addresses, added_by)
             VALUES (2, 'Elsewhere', 'host', 'dc01.corp.example', 'Ann') RETURNING id",
        )
        .fetch_one(&pool)
        .await
        .unwrap();
        // Named by its target, linked by a person, and unrelated.
        let named = finding(&pool, 1, "Kerberoasting", "dc01.corp.example (10.0.0.5)").await;
        let linked = finding(&pool, 1, "Weak password policy", "the domain").await;
        let unrelated = finding(&pool, 1, "Stored XSS", "app.example").await;
        sqlx::query("INSERT INTO finding_assets (finding_id, asset_id) VALUES (?, ?)")
            .bind(linked)
            .bind(asset)
            .execute(&pool)
            .await
            .unwrap();

        let by_host = log(&pool, 1, "2026-01-05T09:00:00Z", "Ann", "dc01.corp.example").await;
        let by_ip = log(
            &pool,
            1,
            "2026-01-05T09:01:00Z",
            "Ann",
            "smb://10.0.0.5:445",
        )
        .await;
        log(&pool, 1, "2026-01-05T09:02:00Z", "Ann", "app.example").await;
        log(&pool, 1, "2026-01-05T09:03:00Z", "Ann", "").await;
        // A log entry about one of the asset's findings, whatever it targeted.
        let by_finding = log(&pool, 1, "2026-01-05T09:04:00Z", "Ann", "").await;
        sqlx::query("UPDATE oplog_entries SET finding_id = ? WHERE id = ?")
            .bind(linked)
            .bind(by_finding)
            .execute(&pool)
            .await
            .unwrap();
        let proof = evidence(&pool, 1, "2026-01-05 09:05", 1, "Tickets").await;
        link(&pool, proof, named).await;
        let other_proof = evidence(&pool, 1, "2026-01-05 09:06", 1, "Alert box").await;
        link(&pool, other_proof, unrelated).await;
        evidence(&pool, 1, "2026-01-05 09:07", 1, "Loose").await;
        let created = act(
            &pool,
            1,
            "2026-01-05T09:08:00Z",
            "Ann",
            "finding.created",
            "Created finding \"Kerberoasting\"",
            &me,
            1,
        )
        .await;
        let reviewed = act(
            &pool,
            1,
            "2026-01-05T09:09:00Z",
            "Ann",
            "finding.reviewed",
            "Review of \"Weak password policy\": Approved",
            &me,
            2,
        )
        .await;
        act(
            &pool,
            1,
            "2026-01-05T09:10:00Z",
            "Ann",
            "finding.created",
            "Created finding \"Stored XSS\"",
            &me,
            3,
        )
        .await;

        let filter = Filter {
            asset: Some(asset),
            ..Filter::default()
        };
        assert_eq!(
            keys(&all(&pool, &filter).await),
            vec![
                (Finding, reviewed),
                (Finding, created),
                (Evidence, proof),
                (Log, by_finding),
                (Log, by_ip),
                (Log, by_host),
            ]
        );
        // With another filter on top.
        let only_log = Filter {
            kind: Some(Log),
            ..filter.clone()
        };
        assert_eq!(all(&pool, &only_log).await.entries.len(), 3);
        // An asset of another engagement, or none at all, is "not found".
        for id in [foreign, 9_999] {
            let filter = Filter {
                asset: Some(id),
                ..Filter::default()
            };
            assert_eq!(
                page(&pool, 1, &filter, "", PAGE).await,
                Err(AppError::NotFound)
            );
        }
        // An asset with no address is matched by links only.
        sqlx::query("UPDATE assets SET addresses = '' WHERE id = ?")
            .bind(asset)
            .execute(&pool)
            .await
            .unwrap();
        assert_eq!(
            keys(&all(&pool, &filter).await),
            vec![(Finding, reviewed), (Log, by_finding)]
        );
    }

    #[tokio::test]
    async fn handoff_rows_name_their_source_and_a_clock_that_went_back() {
        let (pool, me) = pool().await;
        sqlx::query(
            "INSERT INTO peers (instance_id, public_key, label) VALUES (?, x'00', 'Tess laptop')",
        )
        .bind(OTHER)
        .execute(&pool)
        .await
        .unwrap();
        // Local rows, recorded in order.
        let mine = log(&pool, 1, "2026-01-05T09:00:00Z", "Ann", "dc01").await;
        act(
            &pool,
            1,
            "2026-01-05T09:00:00Z",
            "Ann",
            "finding.created",
            "Created finding \"A\"",
            &me,
            1,
        )
        .await;
        // From the field copy. Its second entry was recorded after the first
        // but carries a time an hour earlier: its clock was changed.
        let theirs_1 = act(
            &pool,
            1,
            "2026-01-05T15:00:00Z",
            "Tess",
            "finding.created",
            "Created finding \"B\"",
            OTHER,
            1,
        )
        .await;
        let theirs_2 = act(
            &pool,
            1,
            "2026-01-05T14:00:00Z",
            "Tess",
            "finding.updated",
            "Updated finding \"B\"",
            OTHER,
            2,
        )
        .await;
        // Four minutes back is within what clocks and typing differ by.
        let theirs_3 = act(
            &pool,
            1,
            "2026-01-05T13:56:00Z",
            "Tess",
            "finding.updated",
            "Updated finding \"B\"",
            OTHER,
            3,
        )
        .await;
        let log_1 = log(&pool, 1, "2026-01-05T16:00:00Z", "Tess", "dc01").await;
        let log_2 = log(&pool, 1, "2026-01-05T16:10:00Z", "Tess", "dc01").await;
        // Recorded (created_at) half an hour before the row above it.
        sqlx::query("UPDATE oplog_entries SET created_at = '2026-01-05T15:30:00Z' WHERE id = ?")
            .bind(log_2)
            .execute(&pool)
            .await
            .unwrap();
        let ev_1 = evidence(&pool, 1, "2026-01-05 17:00", 2, "First").await;
        let ev_2 = evidence(&pool, 1, "2026-01-05 16:30", 2, "Second").await;
        for (table, ids) in [
            ("oplog_entries", [log_1, log_2]),
            ("evidence", [ev_1, ev_2]),
        ] {
            for id in ids {
                sqlx::query(AssertSqlSafe(format!(
                    "UPDATE {table} SET origin_instance = ? WHERE id = ?"
                )))
                .bind(OTHER)
                .bind(id)
                .execute(&pool)
                .await
                .unwrap();
            }
        }
        // A local row recorded later with an earlier time than a row of the
        // field copy is not compared with it: sources are separate.
        let mine_later = log(&pool, 1, "2026-01-05T08:00:00Z", "Ann", "dc01").await;
        sqlx::query("UPDATE oplog_entries SET created_at = '2026-01-05T09:02:00Z' WHERE id = ?")
            .bind(mine_later)
            .execute(&pool)
            .await
            .unwrap();

        let page = all(&pool, &Filter::default()).await;
        let entry = |kind, id| {
            page.entries
                .iter()
                .find(|e| e.kind == kind && e.id == id)
                .unwrap_or_else(|| panic!("{kind:?} {id} is missing"))
        };
        let mark = |kind, id| {
            (
                entry(kind, id).source.as_deref(),
                entry(kind, id).clock_note,
            )
        };
        assert_eq!(mark(Log, mine), (None, false));
        assert_eq!(mark(Log, mine_later), (None, false));
        assert_eq!(mark(Finding, theirs_1), (Some("Tess laptop"), false));
        assert_eq!(mark(Finding, theirs_2), (Some("Tess laptop"), true));
        assert_eq!(mark(Finding, theirs_3), (Some("Tess laptop"), false));
        assert_eq!(mark(Log, log_1), (Some("Tess laptop"), false));
        assert_eq!(mark(Log, log_2), (Some("Tess laptop"), true));
        assert_eq!(mark(Evidence, ev_1), (Some("Tess laptop"), false));
        assert_eq!(mark(Evidence, ev_2), (Some("Tess laptop"), true));
        // The note changes nothing about the order: it stays by time.
        let times: Vec<&str> = page.entries.iter().map(|e| e.at.as_str()).collect();
        let mut sorted = times.clone();
        sorted.sort_by(|a, b| b.cmp(a));
        assert_eq!(times, sorted);

        // A source with no label is named by the start of its id.
        sqlx::query("UPDATE peers SET label = '' WHERE instance_id = ?")
            .bind(OTHER)
            .execute(&pool)
            .await
            .unwrap();
        let page = all(&pool, &Filter::default()).await;
        let first = page
            .entries
            .iter()
            .find(|e| e.id == log_1 && e.kind == Log)
            .unwrap();
        assert_eq!(first.source.as_deref(), Some("01234567"));
    }

    #[tokio::test]
    async fn filter_options_list_people_and_assets_of_the_engagement() {
        let (pool, me) = pool().await;
        log(&pool, 1, "2026-01-05T09:00:00Z", "Zed", "dc01").await;
        log(&pool, 2, "2026-01-05T09:00:00Z", "Elsewhere", "dc01").await;
        evidence(&pool, 1, "2026-01-05 09:00", 2, "Proof").await;
        act(
            &pool,
            1,
            "2026-01-05T09:00:00Z",
            "ann",
            "export.json",
            "Exported",
            &me,
            1,
        )
        .await;
        act(
            &pool,
            1,
            "2026-01-05T09:00:00Z",
            "Zed",
            "finding.created",
            "Created",
            &me,
            2,
        )
        .await;
        sqlx::query(
            "INSERT INTO assets (engagement_id, name, kind, added_by)
             VALUES (1, 'web', 'host', 'Ann'), (1, 'DC', 'host', 'Ann'), (2, 'Other', 'host', 'Ann')",
        )
        .execute(&pool)
        .await
        .unwrap();
        let options = options(&pool, 1).await.unwrap();
        assert_eq!(options.people, vec!["ann", "Bob", "Zed"]);
        let names: Vec<&str> = options.assets.iter().map(|(_, n)| n.as_str()).collect();
        assert_eq!(names, vec!["DC", "web"]);
        assert_eq!(activity_people(&pool, 1).await.unwrap(), vec!["ann", "Zed"]);
        assert!(activity_people(&pool, 2).await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn the_activity_log_is_filtered_in_the_database() {
        let (pool, me) = pool().await;
        let rows = [
            ("2026-01-04T10:00:00Z", "Ann", "finding.created"),
            ("2026-01-05T10:00:00Z", "Bob", "evidence.added"),
            ("2026-01-05T11:00:00Z", "Ann", "member.added"),
            ("2026-01-06T10:00:00Z", "Ann", "engagement.updated"),
            ("2026-01-06T11:00:00Z", "Bob", "finding.updated"),
        ];
        let mut ids = Vec::new();
        for (n, (at, who, action)) in rows.into_iter().enumerate() {
            ids.push(act(&pool, 1, at, who, action, "Did it", &me, n as i64 + 1).await);
        }
        act(
            &pool,
            2,
            "2026-01-05T10:00:00Z",
            "Ann",
            "finding.created",
            "Other",
            &me,
            1,
        )
        .await;
        let list = async |show: &str,
                          person: &str,
                          from: &str,
                          to: &str,
                          before: Option<i64>,
                          rows: i64| {
            let filter = ActivityFilter::parse(show, person, from, to).unwrap();
            activity(&pool, 1, &filter, before, rows)
                .await
                .unwrap()
                .into_iter()
                .map(|e| e.id)
                .collect::<Vec<i64>>()
        };
        // Newest first, this engagement only.
        assert_eq!(
            list("", "", "", "", None, PAGE).await,
            vec![ids[4], ids[3], ids[2], ids[1], ids[0]]
        );
        assert_eq!(list("All", "", "", "", None, PAGE).await.len(), 5);
        assert_eq!(
            list("Findings", "", "", "", None, PAGE).await,
            vec![ids[4], ids[0]]
        );
        // A kind made of two prefixes.
        assert_eq!(
            list("Team", "", "", "", None, PAGE).await,
            vec![ids[3], ids[2]]
        );
        assert_eq!(
            list("", "Bob", "", "", None, PAGE).await,
            vec![ids[4], ids[1]]
        );
        assert_eq!(
            list("", "", "2026-01-05", "2026-01-05", None, PAGE).await,
            vec![ids[2], ids[1]]
        );
        assert_eq!(
            list("Findings", "Ann", "", "2026-01-05", None, PAGE).await,
            vec![ids[0]]
        );
        // Paging keeps the filter.
        assert_eq!(list("", "Ann", "", "", None, 2).await, vec![ids[3], ids[2]]);
        assert_eq!(list("", "Ann", "", "", Some(ids[2]), 2).await, vec![ids[0]]);
        assert!(ActivityFilter::parse("", "", "5 Jan", "").is_err());
        // An unknown kind shows everything, as the page does.
        assert_eq!(list("Nonsense", "", "", "", None, PAGE).await.len(), 5);
    }

    #[test]
    fn long_text_is_cut() {
        assert_eq!(short("one line"), "one line");
        assert_eq!(short("first\nsecond"), "first …");
        let long = "é".repeat(MAX_WHAT + 5);
        let cut = short(&long);
        assert_eq!(cut.chars().count(), MAX_WHAT + 1);
        assert!(cut.ends_with('…'));
    }

    #[test]
    fn a_sentence_names_the_longest_title_it_quotes() {
        let titles = vec![(1, "XSS".to_owned()), (2, "XSS in search".to_owned())];
        assert_eq!(
            finding_named("Updated finding \"XSS in search\"", &titles),
            Some(2)
        );
        assert_eq!(finding_named("Updated finding \"XSS\"", &titles), Some(1));
        assert_eq!(finding_named("Updated finding \"Gone\"", &titles), None);
    }

    use sqlx::AssertSqlSafe;
}
