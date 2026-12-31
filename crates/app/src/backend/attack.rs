//! Two views of the time line for red team work, both worked out from what
//! is already stored. Nothing is saved for them and nothing is fetched.
//!
//! What counts as an entry: every operation log entry (at the time of the
//! action), every piece of evidence (when it was added) and every finding
//! (when it was recorded). Changes to findings from the activity log, which
//! the Time line also shows, are not entries here: an edit is not an action
//! against a target.
//!
//! **By technique.**
//! * A log entry carries the techniques a person put on it. A finding
//!   carries its own.
//! * An entry with no technique of its own takes those of the finding it is
//!   linked to (a log entry with a linked finding, evidence linked to
//!   findings), and says so (`through_finding`).
//! * RFWT records the technique, not the tactic it served. A technique that
//!   ATT&CK lists under several tactics is shown under each of them, with
//!   its entries, and names the others.
//! * Tactics are in the order of [`ATTACK_TACTICS`]. A technique that the
//!   bundled list does not have (it came in a package from an RFWT with a
//!   newer list) is kept in a last group of its own.
//! * Entries with no technique at all are counted, with the oldest listed.
//!
//! **The path.** One step per asset, in the order the assets were first
//! touched. An entry is about an asset when
//! * a person linked it to the asset, or
//! * the destination of the log entry, or the target of the finding, names
//!   one of the asset's addresses (the matching of the Assets page; nothing
//!   is resolved), or
//! * it is linked to a finding that is about the asset in one of those two
//!   ways.
//!
//! The step gives the earliest such entry and which of the three made it
//! count. RFWT does not record that one host was used to reach another, so
//! the order is an order in time and nothing more. One link is inferred and
//! marked as such: when a log entry about asset B (linked or by its
//! destination) has a source that names an address of another asset A, the
//! step of B says the action ran from A, and gives the earliest such entry.
//!
//! Evidence appears by its title and kind only, as on the Time line. Its
//! text is never read here, so the original of a redacted item cannot show.
//!
//! Callers authorize the user for the engagement first.

use std::collections::{HashMap, HashSet};

use sqlx::SqlitePool;

use super::{
    AppError,
    scope_match::{self, Pattern},
    taxonomy,
    timeline::{rank, short},
};
use crate::{
    model::EvidenceKind,
    taxonomy_data::{self as data, ATTACK_TACTICS, Kind},
    timeline_api::{
        AttackPath, AttackViews, ByTechnique, PathBasis, PathFrom, PathStep, PathTechnique,
        TacticGroup, TechniqueEntry, TechniqueGroup, TimelineEntry, TimelineKind, Untagged,
    },
};

/// How many of the entries without a technique are listed.
pub const UNTAGGED_SHOWN: usize = 100;

/// The label of the group for techniques the bundled list does not have.
pub const UNLISTED_TACTIC: &str = "Not in the bundled ATT&CK list";

/// A time stored as `YYYY-MM-DD HH:MM` (evidence, findings), as ISO 8601.
fn iso(column: &str) -> String {
    format!(
        "(CASE WHEN length({column}) = 16
               THEN replace({column}, ' ', 'T') || ':00Z' ELSE {column} END)"
    )
}

/// An entry with what the two views need to know about it.
struct Item {
    entry: TimelineEntry,
    techniques: Vec<String>,
    through_finding: bool,
    /// The assets the entry is about, each once, with the strongest reason.
    about: Vec<(i64, PathBasis)>,
    /// Assets named by the source of a log entry.
    ran_from: Vec<i64>,
    /// The source of a log entry, as typed.
    source: String,
}

struct Place {
    id: i64,
    name: String,
    kind: String,
    patterns: Vec<Pattern>,
}

/// The assets whose addresses a text names, looked up once per text.
struct Namer<'a> {
    places: &'a [Place],
    seen: HashMap<String, Vec<i64>>,
}

impl Namer<'_> {
    fn named(&mut self, text: &str) -> Vec<i64> {
        if text.trim().is_empty() {
            return Vec::new();
        }
        if let Some(found) = self.seen.get(text) {
            return found.clone();
        }
        let words: Vec<scope_match::Word> = scope_match::parts(text)
            .flat_map(scope_match::words)
            .collect();
        let found: Vec<i64> = self
            .places
            .iter()
            .filter(|place| {
                place.patterns.iter().any(|entry| {
                    words
                        .iter()
                        .any(|w| scope_match::covered_by(entry, &w.pattern))
                })
            })
            .map(|place| place.id)
            .collect();
        self.seen.insert(text.to_owned(), found.clone());
        found
    }
}

/// Pairs of ids as a map from the first to all its seconds, in row order.
fn grouped(rows: Vec<(i64, i64)>) -> HashMap<i64, Vec<i64>> {
    let mut map: HashMap<i64, Vec<i64>> = HashMap::new();
    for (key, value) in rows {
        map.entry(key).or_default().push(value);
    }
    map
}

fn add(about: &mut Vec<(i64, PathBasis)>, asset: i64, basis: PathBasis) {
    if !about.iter().any(|(a, _)| *a == asset) {
        about.push((asset, basis));
    }
}

/// Reads the engagement's entries, oldest first, and its assets.
async fn load(pool: &SqlitePool, engagement_id: i64) -> Result<(Vec<Item>, Vec<Place>), AppError> {
    let assets: Vec<(i64, String, String, String)> = sqlx::query_as(
        "SELECT id, name, kind, addresses FROM assets
         WHERE engagement_id = ? ORDER BY name COLLATE NOCASE, id",
    )
    .bind(engagement_id)
    .fetch_all(pool)
    .await?;
    let places: Vec<Place> = assets
        .into_iter()
        .map(|(id, name, kind, addresses)| Place {
            id,
            name,
            kind,
            patterns: addresses.lines().filter_map(scope_match::parse).collect(),
        })
        .collect();
    let mut namer = Namer {
        places: &places,
        seen: HashMap::new(),
    };

    let pairs = async |sql: &'static str| -> Result<HashMap<i64, Vec<i64>>, AppError> {
        Ok(grouped(
            sqlx::query_as(sql)
                .bind(engagement_id)
                .fetch_all(pool)
                .await?,
        ))
    };
    let finding_links = pairs(
        "SELECT l.finding_id, l.asset_id FROM finding_assets l
         JOIN assets a ON a.id = l.asset_id WHERE a.engagement_id = ? ORDER BY a.id",
    )
    .await?;
    let log_links = pairs(
        "SELECT l.oplog_id, l.asset_id FROM oplog_assets l
         JOIN assets a ON a.id = l.asset_id WHERE a.engagement_id = ? ORDER BY a.id",
    )
    .await?;
    let evidence_links = pairs(
        "SELECT l.evidence_id, l.asset_id FROM evidence_assets l
         JOIN assets a ON a.id = l.asset_id WHERE a.engagement_id = ? ORDER BY a.id",
    )
    .await?;
    let finding_tags = taxonomy::finding_map(pool, engagement_id).await?;
    let log_tags = taxonomy::oplog_map(pool, engagement_id).await?;
    let techniques_of = |finding: i64| -> Vec<String> {
        finding_tags
            .get(&finding)
            .map(|t| t.attack.clone())
            .unwrap_or_default()
    };

    let mut items = Vec::new();

    // Findings first: the other two lean on what a finding is about.
    let findings: Vec<(i64, String, String, String, String)> =
        sqlx::query_as(sqlx::AssertSqlSafe(format!(
            "SELECT f.id, {}, u.display_name, f.title, f.target
             FROM findings f JOIN users u ON u.id = f.created_by
             WHERE f.engagement_id = ? ORDER BY f.id",
            iso("f.created_at")
        )))
        .bind(engagement_id)
        .fetch_all(pool)
        .await?;
    let mut finding_about: HashMap<i64, Vec<i64>> = HashMap::new();
    for (id, at, who, title, target) in findings {
        let mut about = Vec::new();
        for asset in finding_links.get(&id).into_iter().flatten() {
            add(&mut about, *asset, PathBasis::Linked);
        }
        for asset in namer.named(&target) {
            add(&mut about, asset, PathBasis::Named);
        }
        finding_about.insert(id, about.iter().map(|(a, _)| *a).collect());
        items.push(Item {
            entry: TimelineEntry {
                kind: TimelineKind::Finding,
                id,
                at,
                who,
                what: short(&format!("recorded finding \"{title}\"")),
                detail: String::new(),
                finding: Some(id),
                loose: false,
                source: None,
                clock_note: false,
            },
            techniques: techniques_of(id),
            through_finding: false,
            about,
            ran_from: Vec::new(),
            source: String::new(),
        });
    }

    #[allow(clippy::type_complexity)]
    let logs: Vec<(
        i64,
        String,
        String,
        String,
        String,
        String,
        String,
        Option<i64>,
    )> = sqlx::query_as(
        "SELECT id, at, operator, source, destination, tool, command, finding_id
         FROM oplog_entries WHERE engagement_id = ? ORDER BY id",
    )
    .bind(engagement_id)
    .fetch_all(pool)
    .await?;
    for (id, at, who, source, destination, tool, command, finding) in logs {
        let mut about = Vec::new();
        for asset in log_links.get(&id).into_iter().flatten() {
            add(&mut about, *asset, PathBasis::Linked);
        }
        for asset in namer.named(&destination) {
            add(&mut about, asset, PathBasis::Named);
        }
        let direct: Vec<i64> = about.iter().map(|(a, _)| *a).collect();
        for asset in finding
            .and_then(|f| finding_about.get(&f))
            .into_iter()
            .flatten()
        {
            add(&mut about, *asset, PathBasis::Finding);
        }
        // Only an action that is itself about an asset can have run from
        // another one; a log entry that merely belongs to a finding says
        // nothing about where it went.
        let ran_from = if direct.is_empty() {
            Vec::new()
        } else {
            namer.named(&source)
        };
        let own = log_tags
            .get(&id)
            .map(|t| t.attack.clone())
            .unwrap_or_default();
        let (techniques, through_finding) = match (own.is_empty(), finding) {
            (true, Some(f)) => (techniques_of(f), true),
            _ => (own, false),
        };
        let detail = match (tool.is_empty(), destination.is_empty()) {
            (true, true) => String::new(),
            (false, true) => tool,
            (true, false) => format!("against {destination}"),
            (false, false) => format!("{tool} against {destination}"),
        };
        items.push(Item {
            entry: TimelineEntry {
                kind: TimelineKind::Log,
                id,
                at,
                who,
                what: short(&command),
                detail,
                finding,
                loose: false,
                source: None,
                clock_note: false,
            },
            through_finding: through_finding && !techniques.is_empty(),
            techniques,
            about,
            ran_from,
            source,
        });
    }

    // Title and kind only: the text of evidence is never read here.
    let evidence: Vec<(i64, String, String, String, String)> =
        sqlx::query_as(sqlx::AssertSqlSafe(format!(
            "SELECT e.id, {}, u.display_name, e.kind, e.title
             FROM evidence e JOIN users u ON u.id = e.created_by
             WHERE e.engagement_id = ? ORDER BY e.id",
            iso("e.created_at")
        )))
        .bind(engagement_id)
        .fetch_all(pool)
        .await?;
    let links: Vec<(i64, Option<i64>)> = sqlx::query_as(
        "SELECT l.evidence_id, l.finding_id FROM evidence_links l
         JOIN evidence e ON e.id = l.evidence_id WHERE e.engagement_id = ? ORDER BY l.id",
    )
    .bind(engagement_id)
    .fetch_all(pool)
    .await?;
    let mut linked: HashMap<i64, Vec<Option<i64>>> = HashMap::new();
    for (evidence, finding) in links {
        linked.entry(evidence).or_default().push(finding);
    }
    for (id, at, who, kind, title) in evidence {
        let links = linked.get(&id).map(Vec::as_slice).unwrap_or_default();
        let findings: Vec<i64> = links.iter().flatten().copied().collect();
        let mut about = Vec::new();
        for asset in evidence_links.get(&id).into_iter().flatten() {
            add(&mut about, *asset, PathBasis::Linked);
        }
        let mut techniques: Vec<String> = Vec::new();
        for finding in &findings {
            for asset in finding_about.get(finding).into_iter().flatten() {
                add(&mut about, *asset, PathBasis::Finding);
            }
            for technique in techniques_of(*finding) {
                if !techniques.contains(&technique) {
                    techniques.push(technique);
                }
            }
        }
        items.push(Item {
            entry: TimelineEntry {
                kind: TimelineKind::Evidence,
                id,
                at,
                who,
                what: short(&title),
                detail: EvidenceKind::from_key(&kind)
                    .map(|k| k.label().to_owned())
                    .unwrap_or(kind),
                finding: findings.first().copied(),
                loose: links.is_empty(),
                source: None,
                clock_note: false,
            },
            through_finding: !techniques.is_empty(),
            techniques,
            about,
            ran_from: Vec::new(),
            source: String::new(),
        });
    }

    // Oldest first; at the same time in the order of the Time line.
    items.sort_by(|a, b| {
        a.entry
            .at
            .cmp(&b.entry.at)
            .then(rank(a.entry.kind).cmp(&rank(b.entry.kind)))
            .then(a.entry.id.cmp(&b.entry.id))
    });
    Ok((items, places))
}

fn technique_name(id: &str) -> String {
    data::find(Kind::Attack, id)
        .map_or("", |e| e.name)
        .to_owned()
}

fn tactic_label(key: &str) -> String {
    match ATTACK_TACTICS.iter().find(|(k, _)| *k == key) {
        Some((_, label)) => (*label).to_owned(),
        None if key.is_empty() => UNLISTED_TACTIC.to_owned(),
        // A tactic newer than the order above: its short name, as it is.
        None => key.to_owned(),
    }
}

/// Where a tactic stands: the matrix order, then tactics the order does not
/// know by name, then techniques the list does not have.
fn tactic_place(key: &str) -> (usize, bool, String) {
    let place = ATTACK_TACTICS
        .iter()
        .position(|(k, _)| *k == key)
        .unwrap_or(ATTACK_TACTICS.len());
    (place, key.is_empty(), key.to_owned())
}

fn by_technique(items: &[Item]) -> ByTechnique {
    // Tactic, then technique, in the order first met (entries are sorted).
    let mut tactics: Vec<(String, Vec<TechniqueGroup>)> = Vec::new();
    let mut untagged = Untagged::default();
    let mut tagged = 0;
    for item in items {
        if item.techniques.is_empty() {
            if untagged.count == 0 {
                untagged.first = item.entry.at.clone();
            }
            untagged.count += 1;
            untagged.last = item.entry.at.clone();
            if untagged.entries.len() < UNTAGGED_SHOWN {
                untagged.entries.push(item.entry.clone());
            }
            continue;
        }
        tagged += 1;
        for technique in &item.techniques {
            let listed = data::tactics_of(technique);
            let keys: Vec<&str> = if listed.is_empty() { vec![""] } else { listed };
            for key in &keys {
                let at = match tactics.iter().position(|(k, _)| k == key) {
                    Some(at) => at,
                    None => {
                        tactics.push(((*key).to_owned(), Vec::new()));
                        tactics.len() - 1
                    }
                };
                let groups = &mut tactics[at].1;
                let group = match groups.iter().position(|g| g.id == *technique) {
                    Some(at) => &mut groups[at],
                    None => {
                        groups.push(TechniqueGroup {
                            id: technique.clone(),
                            name: technique_name(technique),
                            also_under: keys
                                .iter()
                                .filter(|other| *other != key)
                                .map(|other| tactic_label(other))
                                .collect(),
                            first: item.entry.at.clone(),
                            last: String::new(),
                            count: 0,
                            entries: Vec::new(),
                        });
                        groups.last_mut().expect("just pushed")
                    }
                };
                group.last = item.entry.at.clone();
                group.count += 1;
                group.entries.push(TechniqueEntry {
                    entry: item.entry.clone(),
                    through_finding: item.through_finding,
                });
            }
        }
    }
    tactics.sort_by_key(|(key, _)| tactic_place(key));
    ByTechnique {
        tactics: tactics
            .into_iter()
            .map(|(key, mut techniques)| {
                techniques.sort_by(|a, b| a.first.cmp(&b.first).then(a.id.cmp(&b.id)));
                TacticGroup {
                    label: tactic_label(&key),
                    key,
                    techniques,
                }
            })
            .collect(),
        tagged,
        untagged,
    }
}

fn path(items: &[Item], places: &[Place]) -> AttackPath {
    let name_of = |id: i64| {
        places
            .iter()
            .find(|p| p.id == id)
            .map(|p| p.name.clone())
            .unwrap_or_default()
    };
    let mut steps: Vec<PathStep> = Vec::new();
    for item in items {
        for (asset, basis) in &item.about {
            let at = match steps.iter().position(|s| s.asset == *asset) {
                Some(at) => at,
                None => {
                    let Some(place) = places.iter().find(|p| p.id == *asset) else {
                        continue;
                    };
                    steps.push(PathStep {
                        asset: place.id,
                        name: place.name.clone(),
                        kind: place.kind.clone(),
                        first: item.entry.at.clone(),
                        last: String::new(),
                        count: 0,
                        known_from: item.entry.clone(),
                        basis: *basis,
                        techniques: Vec::new(),
                        from: Vec::new(),
                    });
                    steps.len() - 1
                }
            };
            let step = &mut steps[at];
            step.last = item.entry.at.clone();
            step.count += 1;
            for technique in &item.techniques {
                if !step.techniques.iter().any(|t| t.id == *technique) {
                    step.techniques.push(PathTechnique {
                        id: technique.clone(),
                        name: technique_name(technique),
                        first: item.entry.at.clone(),
                    });
                }
            }
            if *basis == PathBasis::Finding {
                continue;
            }
            for origin in &item.ran_from {
                if origin != asset && !step.from.iter().any(|f| f.asset == *origin) {
                    step.from.push(PathFrom {
                        asset: *origin,
                        name: name_of(*origin),
                        log: item.entry.id,
                        at: item.entry.at.clone(),
                        source: item.source.clone(),
                    });
                }
            }
        }
    }
    // Entries are oldest first, so the steps already are. Assets first
    // touched by one and the same entry follow each other as it named them.
    let touched: HashSet<i64> = steps.iter().map(|s| s.asset).collect();
    AttackPath {
        steps,
        untouched: places
            .iter()
            .filter(|p| !touched.contains(&p.id))
            .map(|p| (p.id, p.name.clone()))
            .collect(),
    }
}

/// Both views for an engagement.
pub async fn views(pool: &SqlitePool, engagement_id: i64) -> Result<AttackViews, AppError> {
    let (items, places) = load(pool, engagement_id).await?;
    Ok(AttackViews {
        by_technique: by_technique(&items),
        path: path(&items, &places),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::backend::{evidence, redaction, report};
    use crate::model::{CurrentUser, EvidenceOwner};
    use crate::redact::Rules;
    use TimelineKind::{Evidence, Finding, Log};

    /// Two engagements and two people with names nothing else contains.
    async fn pool() -> SqlitePool {
        let pool = SqlitePool::connect("sqlite::memory:").await.unwrap();
        sqlx::migrate!("./migrations").run(&pool).await.unwrap();
        for sql in [
            "INSERT INTO users (username, display_name, password_hash)
             VALUES ('a', 'Zzann', 'x'), ('b', 'Zzbob', 'x')",
            "INSERT INTO engagements (name, client, kind, starts_on, ends_on, status)
             VALUES ('E', 'C', 'K', '2026-01-01', '2026-01-02', 'active'),
                    ('Other', 'C', 'K', '2026-01-01', '2026-01-02', 'active')",
        ] {
            sqlx::query(sql).execute(&pool).await.unwrap();
        }
        pool
    }

    /// A log entry at `time` (HH:MM) on 5 January, with these techniques.
    async fn log(
        pool: &SqlitePool,
        engagement: i64,
        time: &str,
        source: &str,
        destination: &str,
        techniques: &[&str],
    ) -> i64 {
        let at = format!("2026-01-05T{time}:00Z");
        let (id,): (i64,) = sqlx::query_as(
            "INSERT INTO oplog_entries (engagement_id, at, operator, source, destination, tool,
                                        command, output, note, created_at)
             VALUES (?, ?, 'Zzoperator', ?, ?, 'nxc', 'whoami /all', 'zzoutput', 'zznote', ?)
             RETURNING id",
        )
        .bind(engagement)
        .bind(&at)
        .bind(source)
        .bind(destination)
        .bind(&at)
        .fetch_one(pool)
        .await
        .unwrap();
        for technique in techniques {
            sqlx::query("INSERT INTO oplog_techniques (oplog_id, technique) VALUES (?, ?)")
                .bind(id)
                .bind(technique)
                .execute(pool)
                .await
                .unwrap();
        }
        id
    }

    /// A finding recorded at `time`, as findings store it (to the minute).
    async fn finding(
        pool: &SqlitePool,
        time: &str,
        title: &str,
        target: &str,
        techniques: &[&str],
    ) -> i64 {
        let (id,): (i64,) = sqlx::query_as(
            "INSERT INTO findings (engagement_id, title, severity, target, created_by, created_at)
             VALUES (1, ?, 'medium', ?, 1, ?) RETURNING id",
        )
        .bind(title)
        .bind(target)
        .bind(format!("2026-01-05 {time}"))
        .fetch_one(pool)
        .await
        .unwrap();
        for technique in techniques {
            sqlx::query(
                "INSERT INTO finding_weaknesses (finding_id, kind, ref_id) VALUES (?, 'attack', ?)",
            )
            .bind(id)
            .bind(technique)
            .execute(pool)
            .await
            .unwrap();
        }
        id
    }

    /// Evidence added by the second person at `time`, linked to `finding`.
    async fn proof(pool: &SqlitePool, time: &str, title: &str, finding: Option<i64>) -> i64 {
        let (id,): (i64,) = sqlx::query_as(
            "INSERT INTO evidence (engagement_id, kind, title, body, sha256, created_by, created_at)
             VALUES (1, 'output', ?, 'zzbody', 'h', 2, ?) RETURNING id",
        )
        .bind(title)
        .bind(format!("2026-01-05 {time}"))
        .fetch_one(pool)
        .await
        .unwrap();
        if let Some(finding) = finding {
            sqlx::query("INSERT INTO evidence_links (evidence_id, finding_id) VALUES (?, ?)")
                .bind(id)
                .bind(finding)
                .execute(pool)
                .await
                .unwrap();
        }
        id
    }

    async fn asset(pool: &SqlitePool, engagement: i64, name: &str, addresses: &str) -> i64 {
        let (id,): (i64,) = sqlx::query_as(
            "INSERT INTO assets (engagement_id, name, kind, addresses, added_by)
             VALUES (?, ?, 'host', ?, 'Zzann') RETURNING id",
        )
        .bind(engagement)
        .bind(name)
        .bind(addresses)
        .fetch_one(pool)
        .await
        .unwrap();
        id
    }

    /// A link a person made: `table` is one of the three link tables.
    async fn link(pool: &SqlitePool, table: &str, column: &str, row: i64, asset: i64) {
        sqlx::query(sqlx::AssertSqlSafe(format!(
            "INSERT INTO {table} ({column}, asset_id) VALUES (?, ?)"
        )))
        .bind(row)
        .bind(asset)
        .execute(pool)
        .await
        .unwrap();
    }

    fn at(time: &str) -> String {
        format!("2026-01-05T{time}:00Z")
    }

    /// The entries of a group: kind, id and whether the technique is the
    /// finding's.
    fn entries(group: &TechniqueGroup) -> Vec<(TimelineKind, i64, bool)> {
        group
            .entries
            .iter()
            .map(|e| (e.entry.kind, e.entry.id, e.through_finding))
            .collect()
    }

    #[tokio::test]
    async fn activity_is_grouped_by_tactic_in_matrix_order_then_by_technique() {
        let pool = pool().await;
        let scan = log(&pool, 1, "09:00", "", "10.0.0.5", &["T1595"]).await;
        let shell = log(&pool, 1, "09:10", "", "", &["T1059.001"]).await;
        // ATT&CK lists Valid Accounts under four tactics.
        let account = log(&pool, 1, "09:20", "", "", &["T1078"]).await;
        let plain = log(&pool, 1, "09:30", "", "", &[]).await;
        let dump = finding(&pool, "09:40", "Zzdump", "", &["T1003.001"]).await;
        // Evidence and a log entry with no technique, linked to that finding.
        let shot = proof(&pool, "09:45", "Zzshot", Some(dump)).await;
        let follow = log(&pool, 1, "09:50", "", "", &[]).await;
        sqlx::query("UPDATE oplog_entries SET finding_id = ? WHERE id = ?")
            .bind(dump)
            .bind(follow)
            .execute(&pool)
            .await
            .unwrap();
        let loose = proof(&pool, "09:55", "Zzloose", None).await;
        let shell_again = log(&pool, 1, "10:00", "", "", &["T1059.001"]).await;
        // An id the bundled list does not have, as a package can bring.
        let unknown = log(&pool, 1, "10:10", "", "", &["T9999"]).await;
        // Another engagement never shows.
        log(&pool, 2, "08:00", "", "", &["T1595"]).await;

        let view = views(&pool, 1).await.unwrap().by_technique;
        let keys: Vec<&str> = view.tactics.iter().map(|t| t.key.as_str()).collect();
        assert_eq!(
            keys,
            vec![
                "reconnaissance",
                "initial-access",
                "execution",
                "persistence",
                "privilege-escalation",
                "stealth",
                "credential-access",
                "",
            ]
        );
        let labels: Vec<&str> = view.tactics.iter().map(|t| t.label.as_str()).collect();
        assert_eq!(labels[0], "Reconnaissance");
        assert_eq!(labels[6], "Credential Access");
        assert_eq!(labels[7], UNLISTED_TACTIC);
        let group = |tactic: &str, id: &str| {
            view.tactics
                .iter()
                .find(|t| t.key == tactic)
                .and_then(|t| t.techniques.iter().find(|g| g.id == id))
                .unwrap_or_else(|| panic!("{id} is missing under {tactic}"))
        };

        let recon = group("reconnaissance", "T1595");
        assert_eq!(recon.name, "Active Scanning");
        assert_eq!(entries(recon), vec![(Log, scan, false)]);
        assert_eq!((recon.first.clone(), recon.count), (at("09:00"), 1));
        assert!(recon.also_under.is_empty());

        // First seen, last seen and count; entries oldest first.
        let exec = group("execution", "T1059.001");
        assert_eq!(
            (exec.first.clone(), exec.last.clone(), exec.count),
            (at("09:10"), at("10:00"), 2)
        );
        assert_eq!(
            entries(exec),
            vec![(Log, shell, false), (Log, shell_again, false)]
        );

        // The same entry under each of the technique's tactics, which name
        // each other.
        for tactic in [
            "initial-access",
            "persistence",
            "privilege-escalation",
            "stealth",
        ] {
            let valid = group(tactic, "T1078");
            assert_eq!(entries(valid), vec![(Log, account, false)], "{tactic}");
            assert_eq!(valid.also_under.len(), 3, "{tactic}");
        }
        assert_eq!(
            group("initial-access", "T1078").also_under,
            vec!["Stealth", "Persistence", "Privilege Escalation"]
        );

        // The finding with its own technique, then what is linked to it.
        let creds = group("credential-access", "T1003.001");
        assert_eq!(
            entries(creds),
            vec![
                (Finding, dump, false),
                (Evidence, shot, true),
                (Log, follow, true)
            ]
        );
        let recorded = &creds.entries[0].entry;
        assert_eq!(recorded.at, at("09:40"));
        assert_eq!(recorded.finding, Some(dump));
        assert_eq!(recorded.what, "recorded finding \"Zzdump\"");
        // Evidence: its title and kind, and the time in the same form.
        let shown = &creds.entries[1].entry;
        assert_eq!(
            (shown.at.clone(), shown.what.as_str(), shown.detail.as_str()),
            (at("09:45"), "Zzshot", "Tool output")
        );
        assert_eq!((shown.who.as_str(), shown.finding), ("Zzbob", Some(dump)));

        let unlisted = group("", "T9999");
        assert_eq!(unlisted.name, "");
        assert_eq!(entries(unlisted), vec![(Log, unknown, false)]);

        // Nothing is dropped: what has no technique is its own group.
        assert_eq!(view.tagged, 8);
        assert_eq!(view.untagged.count, 2);
        assert_eq!(
            (view.untagged.first.clone(), view.untagged.last.clone()),
            (at("09:30"), at("09:55"))
        );
        let rest: Vec<(TimelineKind, i64)> = view
            .untagged
            .entries
            .iter()
            .map(|e| (e.kind, e.id))
            .collect();
        assert_eq!(rest, vec![(Log, plain), (Evidence, loose)]);
        assert!(view.untagged.entries[1].loose);

        // The other engagement has its own, and only its own.
        let other = views(&pool, 2).await.unwrap().by_technique;
        assert_eq!((other.tactics.len(), other.tagged), (1, 1));
        assert_eq!(views(&pool, 3).await.unwrap(), AttackViews::default());
    }

    #[tokio::test]
    async fn entries_without_a_technique_are_all_counted_and_the_oldest_listed() {
        let pool = pool().await;
        let mut first = 0;
        for n in 0..(UNTAGGED_SHOWN + 5) {
            let id = log(
                &pool,
                1,
                &format!("{:02}:{:02}", 8 + n / 60, n % 60),
                "",
                "",
                &[],
            )
            .await;
            if n == 0 {
                first = id;
            }
        }
        let view = views(&pool, 1).await.unwrap().by_technique;
        assert!(view.tactics.is_empty());
        assert_eq!(view.untagged.count, UNTAGGED_SHOWN + 5);
        assert_eq!(view.untagged.entries.len(), UNTAGGED_SHOWN);
        assert_eq!(view.untagged.entries[0].id, first);
        assert_eq!(view.untagged.first, at("08:00"));
        assert_eq!(view.untagged.last, at("09:44"));
    }

    /// Three assets touched one after the other, one never, and what each
    /// step is known from.
    struct Path {
        pool: SqlitePool,
        web: i64,
        dc: i64,
        share: i64,
        scan: i64,
        dump: i64,
        hop: i64,
        run: i64,
    }

    async fn path_fixture() -> Path {
        let pool = pool().await;
        let web = asset(&pool, 1, "Web server", "10.0.0.5\nweb01.corp.example").await;
        let dc = asset(&pool, 1, "Domain controller", "10.0.0.9").await;
        // No address: only a link can put it on the path.
        let share = asset(&pool, 1, "File share", "").await;
        asset(&pool, 1, "Spare", "10.0.0.77").await;
        asset(&pool, 2, "Elsewhere", "10.0.0.5").await;

        // Named by its destination.
        let scan = log(
            &pool,
            1,
            "09:00",
            "kali",
            "http://10.0.0.5/login",
            &["T1595"],
        )
        .await;
        // A finding a person linked to the domain controller.
        let dump = finding(&pool, "09:30", "Zzdump", "the domain", &["T1003.001"]).await;
        link(&pool, "finding_assets", "finding_id", dump, dc).await;
        // From the web server to the domain controller.
        let hop = log(
            &pool,
            1,
            "10:00",
            "10.0.0.5",
            "smb://10.0.0.9:445",
            &["T1021.002"],
        )
        .await;
        // Linked by a person, run from the domain controller.
        let run = log(&pool, 1, "10:30", "10.0.0.9", "", &["T1059.001"]).await;
        link(&pool, "oplog_assets", "oplog_id", run, share).await;
        // Evidence of the finding, and a log entry that belongs to it.
        proof(&pool, "11:00", "Zzshot", Some(dump)).await;
        let about = log(&pool, 1, "11:30", "10.0.0.5", "", &[]).await;
        sqlx::query("UPDATE oplog_entries SET finding_id = ? WHERE id = ?")
            .bind(dump)
            .bind(about)
            .execute(&pool)
            .await
            .unwrap();
        // From an asset against itself: no link to draw.
        log(&pool, 1, "12:00", "10.0.0.5", "10.0.0.5", &[]).await;
        Path {
            pool,
            web,
            dc,
            share,
            scan,
            dump,
            hop,
            run,
        }
    }

    #[tokio::test]
    async fn the_path_orders_assets_by_first_touch_and_says_how_it_is_known() {
        let f = path_fixture().await;
        let path = views(&f.pool, 1).await.unwrap().path;
        let order: Vec<i64> = path.steps.iter().map(|s| s.asset).collect();
        assert_eq!(order, vec![f.web, f.dc, f.share]);
        let names: Vec<&str> = path.untouched.iter().map(|(_, n)| n.as_str()).collect();
        assert_eq!(names, vec!["Spare"]);
        let techniques = |step: &PathStep| -> Vec<(String, String)> {
            step.techniques
                .iter()
                .map(|t| (t.id.clone(), t.first.clone()))
                .collect()
        };

        let web = &path.steps[0];
        assert_eq!(
            (web.name.as_str(), web.kind.as_str()),
            ("Web server", "host")
        );
        assert_eq!(
            (web.first.clone(), web.last.clone(), web.count),
            (at("09:00"), at("12:00"), 2)
        );
        assert_eq!(
            (web.known_from.kind, web.known_from.id, web.basis),
            (Log, f.scan, PathBasis::Named)
        );
        assert_eq!(techniques(web), vec![("T1595".to_owned(), at("09:00"))]);
        // Nothing says where the first asset was reached from.
        assert!(web.from.is_empty());

        // First known from the finding a person linked; then the log entry
        // against it, the finding's evidence and the finding's log entry.
        let dc = &path.steps[1];
        assert_eq!(
            (dc.first.clone(), dc.last.clone(), dc.count),
            (at("09:30"), at("11:30"), 4)
        );
        assert_eq!(
            (dc.known_from.kind, dc.known_from.id, dc.basis),
            (Finding, f.dump, PathBasis::Linked)
        );
        assert_eq!(
            techniques(dc),
            vec![
                ("T1003.001".to_owned(), at("09:30")),
                ("T1021.002".to_owned(), at("10:00"))
            ]
        );
        assert_eq!(dc.techniques[1].name, "SMB/Windows Admin Shares");
        // The one inferred link: the source of the log entry against the
        // domain controller is an address of the web server. The log entry
        // that only belongs to the finding infers nothing.
        assert_eq!(
            dc.from,
            vec![PathFrom {
                asset: f.web,
                name: "Web server".into(),
                log: f.hop,
                at: at("10:00"),
                source: "10.0.0.5".into(),
            }]
        );

        let share = &path.steps[2];
        assert_eq!(
            (share.known_from.kind, share.known_from.id, share.basis),
            (Log, f.run, PathBasis::Linked)
        );
        assert_eq!(share.from.len(), 1);
        assert_eq!((share.from[0].asset, share.from[0].log), (f.dc, f.run));

        // The other engagement's asset has the same address and no entry.
        let other = views(&f.pool, 2).await.unwrap().path;
        assert!(other.steps.is_empty());
        assert_eq!(other.untouched.len(), 1);
    }

    #[tokio::test]
    async fn the_defenders_list_and_the_json_carry_both_views_and_nothing_internal() {
        let f = path_fixture().await;
        let export = report::collect(&f.pool, 1).await.unwrap();

        let md = report::defenders_markdown(&export);
        for row in [
            "## Activity by ATT&CK technique",
            "| Tactic | Technique | First seen (UTC) | Last seen (UTC) | Entries |",
            "| Reconnaissance | T1595 Active Scanning | 2026-01-05T09:00:00Z | 2026-01-05T09:00:00Z | 1 |",
            // The finding, its evidence and its log entry.
            "| Credential Access | T1003.001 LSASS Memory | 2026-01-05T09:30:00Z | 2026-01-05T11:30:00Z | 3 |",
            "| – | No technique recorded | 2026-01-05T12:00:00Z | 2026-01-05T12:00:00Z | 1 |",
            "## Path through the assets",
            "| 1 | Web server | 2026-01-05T09:00:00Z | Operation log entry: its destination names the asset | T1595 Active Scanning |  |",
            "| 2 | Domain controller | 2026-01-05T09:30:00Z | Finding: a person linked it to the asset | T1003.001 LSASS Memory; T1021.002 SMB/Windows Admin Shares | Web server (log entry at 2026-01-05T10:00:00Z) |",
            "| 3 | File share | 2026-01-05T10:30:00Z | Operation log entry: a person linked it to the asset | T1059.001 PowerShell | Domain controller (log entry at 2026-01-05T10:30:00Z) |",
        ] {
            assert!(md.contains(row), "{row} missing from:\n{md}");
        }
        // The tactics come in the order of the matrix.
        let place = |text: &str| md.find(text).unwrap_or_else(|| panic!("{text} is missing"));
        assert!(place("| Reconnaissance |") < place("| Execution |"));
        assert!(place("| Execution |") < place("| Credential Access |"));
        assert!(place("| Credential Access |") < place("| Lateral Movement |"));

        let csv = report::defenders_csv(&export);
        for row in [
            "Record,Time (UTC),Source,Destination,Tool,Command,Known from,Tactic,Technique,Last seen (UTC),Entries\r\n",
            "Action,2026-01-05T10:00:00Z,10.0.0.5,smb://10.0.0.9:445,nxc,whoami /all,Operation log,,T1021.002,,\r\n",
            "Technique,2026-01-05T10:00:00Z,,,,,\"Log entries, evidence and findings\",Lateral Movement,T1021.002 SMB/Windows Admin Shares,2026-01-05T10:00:00Z,1\r\n",
            "Technique,2026-01-05T12:00:00Z,,,,,\"Log entries, evidence and findings\",,No technique recorded,2026-01-05T12:00:00Z,1\r\n",
            "Path,2026-01-05T09:00:00Z,,Web server,,,Operation log entry: its destination names the asset,,T1595 Active Scanning,2026-01-05T12:00:00Z,2\r\n",
            "Path,2026-01-05T09:30:00Z,Inferred: Web server (log entry at 2026-01-05T10:00:00Z),Domain controller,,,Finding: a person linked it to the asset,,T1003.001 LSASS Memory; T1021.002 SMB/Windows Admin Shares,2026-01-05T11:30:00Z,4\r\n",
        ] {
            assert!(csv.contains(row), "{row} missing from:\n{csv}");
        }

        // As before, the defenders get no title, name, output or note.
        for text in [&md, &csv] {
            for internal in [
                "Zzdump",
                "Zzshot",
                "Zzann",
                "Zzbob",
                "Zzoperator",
                "zzoutput",
                "zznote",
                "zzbody",
            ] {
                assert!(!text.contains(internal), "{internal} is in:\n{text}");
            }
        }

        // The JSON bundle has both, with the entries themselves.
        let json: serde_json::Value =
            serde_json::from_str(&report::json(&export).unwrap()).unwrap();
        let tactics = json["by_technique"]["tactics"].as_array().unwrap();
        assert_eq!(tactics[0]["key"], "reconnaissance");
        assert_eq!(tactics[0]["techniques"][0]["id"], "T1595");
        assert_eq!(
            tactics[0]["techniques"][0]["entries"][0]["entry"]["kind"],
            "log"
        );
        let steps = json["attack_path"]["steps"].as_array().unwrap();
        assert_eq!(steps.len(), 3);
        assert_eq!(steps[1]["name"], "Domain controller");
        assert_eq!(steps[1]["basis"], "linked");
        assert_eq!(steps[1]["from"][0]["name"], "Web server");
        assert_eq!(json["attack_path"]["untouched"][0][1], "Spare");

        // An engagement with no entry and no asset has neither key.
        sqlx::query(
            "INSERT INTO engagements (name, client, kind, starts_on, ends_on, status)
             VALUES ('Empty', 'C', 'K', '2026-01-01', '2026-01-02', 'active')",
        )
        .execute(&f.pool)
        .await
        .unwrap();
        let empty = report::json(&report::collect(&f.pool, 3).await.unwrap()).unwrap();
        assert!(!empty.contains("by_technique") && !empty.contains("attack_path"));
    }

    #[tokio::test]
    async fn redacted_evidence_stays_redacted_in_both_views_and_every_export() {
        let pool = pool().await;
        let user = CurrentUser {
            id: 1,
            username: "a".into(),
            display_name: "Zzann".into(),
            is_admin: false,
        };
        let host = asset(&pool, 1, "Web server", "10.0.0.5").await;
        let dump = finding(&pool, "09:40", "Login", "", &["T1003.001"]).await;
        let saved = evidence::add_text(
            &pool,
            1,
            EvidenceOwner::Finding(dump),
            EvidenceKind::Http,
            "Login request",
            "POST /login HTTP/1.1\r\nAuthorization: Bearer abc.def\r\n\r\nuser=ann&password=hunter2",
            "HTTP/1.1 200 OK\r\n\r\n{\"token\": \"hunter2\"}",
            user.id,
        )
        .await
        .unwrap();
        link(&pool, "evidence_assets", "evidence_id", saved.id, host).await;
        let rules = Rules::parse("hunter2", "authorization").unwrap();
        redaction::save(&pool, 1, &user, false, saved.id, &rules)
            .await
            .unwrap();

        // The evidence is in both views: under the finding's technique, and
        // as what the step of its asset is known from.
        let views = views(&pool, 1).await.unwrap();
        let group = &views.by_technique.tactics[0].techniques[0];
        assert_eq!(group.id, "T1003.001");
        assert!(
            group
                .entries
                .iter()
                .any(|e| e.entry.kind == Evidence && e.entry.id == saved.id)
        );
        let step = &views.path.steps[0];
        assert_eq!(
            (
                step.asset,
                step.known_from.kind,
                step.known_from.id,
                step.basis
            ),
            (host, Evidence, saved.id, PathBasis::Linked)
        );
        assert_eq!(step.known_from.what, "Login request");

        // Neither view, and no export, holds what was removed.
        let export = report::collect(&pool, 1).await.unwrap();
        let json = report::json(&export).unwrap();
        assert!(json.contains("\"by_technique\"") && json.contains("\"attack_path\""));
        assert!(json.contains("[REDACTED]"), "the redacted copy is exported");
        for (name, text) in [
            ("views", serde_json::to_string(&views).unwrap()),
            ("JSON export", json),
            ("defenders' list", report::defenders_markdown(&export)),
            ("defenders' CSV", report::defenders_csv(&export)),
            ("report draft", report::markdown(&export)),
        ] {
            for original in ["hunter2", "abc.def"] {
                assert!(!text.contains(original), "{original} is in the {name}");
            }
        }
    }
}
