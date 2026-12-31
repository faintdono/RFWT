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
//! **Filters.** Both views can be narrowed to one person and to a range of
//! days ([`Filter`]). The filter chooses which entries are counted, after
//! everything above was worked out for the whole engagement: an entry that
//! is kept still takes the techniques and the assets of its finding, also
//! when that finding was recorded by someone else or on another day. First
//! and last times, counts and the order of the path are then those of the
//! entries kept.
//!
//! Callers authorize the user for the engagement first; [`api_by_technique`]
//! and [`api_path`] check an API token themselves.

use std::collections::{HashMap, HashSet};

use serde::Serialize;
use serde_json::{Value, json};
use sqlx::SqlitePool;

use super::{
    AppError, rest_api,
    scope_match::{self, HostKey, Pattern},
    taxonomy,
    timeline::{self, rank, short},
    tokens::AuthenticatedToken,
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

/// How many entries of one technique an API answer lists. The count of the
/// technique still covers all of them, and the filters narrow them down.
pub const API_ENTRIES_SHOWN: usize = 50;

/// What both views are narrowed to. Nothing set means the whole engagement.
#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize)]
pub struct Filter {
    /// Who logged the action, added the evidence or recorded the finding:
    /// the name, exactly. Empty for everyone.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub person: String,
    /// First and last moment included, as ISO 8601.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub from: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub to: Option<String>,
}

impl Filter {
    /// `from` and `to` are days (YYYY-MM-DD, UTC, both included), checked
    /// the way the Time line checks its own. Empty means "not filtered".
    pub fn parse(person: &str, from: &str, to: &str) -> Result<Self, AppError> {
        let checked = timeline::Filter::parse(None, person, "", from, to)?;
        Ok(Self {
            person: checked.person,
            from: checked.from,
            to: checked.to,
        })
    }

    pub fn is_empty(&self) -> bool {
        self.person.is_empty() && self.from.is_none() && self.to.is_none()
    }

    fn keeps(&self, entry: &TimelineEntry) -> bool {
        (self.person.is_empty() || entry.who == self.person)
            && self
                .from
                .as_deref()
                .is_none_or(|from| entry.at.as_str() >= from)
            && self.to.as_deref().is_none_or(|to| entry.at.as_str() <= to)
    }
}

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
///
/// An engagement has thousands of destinations and hundreds of assets, so
/// the addresses are not all tried against every word. An address that is
/// one host (a single address or a name) can only cover a word that is the
/// same host, so those are found by that host; only blocks and wildcards
/// are tried against every word.
struct Namer<'a> {
    places: &'a [Place],
    /// Addresses that are one host: the place and the address, by host.
    exact: HashMap<HostKey, Vec<(usize, usize)>>,
    /// Blocks and wildcards: the place and the address.
    wide: Vec<(usize, usize)>,
    seen: HashMap<String, Vec<i64>>,
}

impl<'a> Namer<'a> {
    fn new(places: &'a [Place]) -> Self {
        let mut exact: HashMap<HostKey, Vec<(usize, usize)>> = HashMap::new();
        let mut wide = Vec::new();
        for (place, entry) in places.iter().enumerate() {
            for (n, pattern) in entry.patterns.iter().enumerate() {
                match pattern.single_host() {
                    Some(host) => exact.entry(host).or_default().push((place, n)),
                    None => wide.push((place, n)),
                }
            }
        }
        Self {
            places,
            exact,
            wide,
            seen: HashMap::new(),
        }
    }

    /// The ids of the assets, in the order of `places`.
    fn named(&mut self, text: &str) -> Vec<i64> {
        if text.trim().is_empty() {
            return Vec::new();
        }
        if let Some(found) = self.seen.get(text) {
            return found.clone();
        }
        let mut hits: Vec<usize> = Vec::new();
        for word in scope_match::parts(text).flat_map(scope_match::words) {
            let same_host = word
                .pattern
                .single_host()
                .and_then(|host| self.exact.get(&host));
            for (place, n) in same_host.into_iter().flatten().chain(&self.wide) {
                if scope_match::covered_by(&self.places[*place].patterns[*n], &word.pattern) {
                    hits.push(*place);
                }
            }
        }
        hits.sort_unstable();
        hits.dedup();
        let found: Vec<i64> = hits
            .into_iter()
            .map(|place| self.places[place].id)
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

/// Reads the engagement's entries, oldest first, and its assets. Only the
/// entries the filter keeps are returned; the findings they lean on are
/// read whole.
async fn load(
    pool: &SqlitePool,
    engagement_id: i64,
    filter: &Filter,
) -> Result<(Vec<Item>, Vec<Place>), AppError> {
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
    let mut namer = Namer::new(&places);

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
         FROM oplog_entries
         WHERE engagement_id = ? AND (? = '' OR operator = ?)
           AND (? IS NULL OR at >= ?) AND (? IS NULL OR at <= ?)
         ORDER BY id",
    )
    .bind(engagement_id)
    .bind(&filter.person)
    .bind(&filter.person)
    .bind(&filter.from)
    .bind(&filter.from)
    .bind(&filter.to)
    .bind(&filter.to)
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
            "SELECT e.id, {at}, u.display_name, e.kind, e.title
             FROM evidence e JOIN users u ON u.id = e.created_by
             WHERE e.engagement_id = ? AND (? = '' OR u.display_name = ?)
               AND (? IS NULL OR {at} >= ?) AND (? IS NULL OR {at} <= ?)
             ORDER BY e.id",
            at = iso("e.created_at")
        )))
        .bind(engagement_id)
        .bind(&filter.person)
        .bind(&filter.person)
        .bind(&filter.from)
        .bind(&filter.from)
        .bind(&filter.to)
        .bind(&filter.to)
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

    // Log entries and evidence were filtered as they were read (nothing
    // leans on them). The findings were read whole, because an entry that
    // stays keeps what it took from a finding that does not; they go now.
    if !filter.is_empty() {
        items.retain(|item| filter.keeps(&item.entry));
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

/// Both views for an engagement, of the entries the filter keeps.
pub async fn views(
    pool: &SqlitePool,
    engagement_id: i64,
    filter: &Filter,
) -> Result<AttackViews, AppError> {
    let (items, places) = load(pool, engagement_id, filter).await?;
    Ok(AttackViews {
        by_technique: by_technique(&items),
        path: path(&items, &places),
    })
}

/// Both views for an API token: any token that reaches the engagement may
/// read them, as it may read the operation log. The filters are those of
/// the page.
async fn for_token(
    pool: &SqlitePool,
    token: &AuthenticatedToken,
    engagement_id: i64,
    person: &str,
    from: &str,
    to: &str,
) -> Result<(Filter, AttackViews), AppError> {
    token.require_engagement(engagement_id)?;
    rest_api::ensure_engagement_exists(pool, engagement_id).await?;
    let filter = Filter::parse(person, from, to)?;
    let views = views(pool, engagement_id, &filter).await?;
    Ok((filter, views))
}

/// The activity by tactic and technique, for an API token. Each technique
/// lists its oldest [`API_ENTRIES_SHOWN`] entries; its count covers all.
pub async fn api_by_technique(
    pool: &SqlitePool,
    token: &AuthenticatedToken,
    engagement_id: i64,
    person: &str,
    from: &str,
    to: &str,
) -> Result<Value, AppError> {
    let (filter, views) = for_token(pool, token, engagement_id, person, from, to).await?;
    let mut activity = views.by_technique;
    for tactic in &mut activity.tactics {
        for technique in &mut tactic.techniques {
            technique.entries.truncate(API_ENTRIES_SHOWN);
        }
    }
    Ok(json!({
        "filter": filter,
        "entries_listed_per_technique": API_ENTRIES_SHOWN,
        "by_technique": activity,
    }))
}

/// The path through the assets, for an API token.
pub async fn api_path(
    pool: &SqlitePool,
    token: &AuthenticatedToken,
    engagement_id: i64,
    person: &str,
    from: &str,
    to: &str,
) -> Result<Value, AppError> {
    let (filter, views) = for_token(pool, token, engagement_id, person, from, to).await?;
    Ok(json!({ "filter": filter, "attack_path": views.path }))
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

        let view = views(&pool, 1, &Filter::default())
            .await
            .unwrap()
            .by_technique;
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
        let other = views(&pool, 2, &Filter::default())
            .await
            .unwrap()
            .by_technique;
        assert_eq!((other.tactics.len(), other.tagged), (1, 1));
        assert_eq!(
            views(&pool, 3, &Filter::default()).await.unwrap(),
            AttackViews::default()
        );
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
        let view = views(&pool, 1, &Filter::default())
            .await
            .unwrap()
            .by_technique;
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
        let path = views(&f.pool, 1, &Filter::default()).await.unwrap().path;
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
        let other = views(&f.pool, 2, &Filter::default()).await.unwrap().path;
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

        // The report draft has the same two tables, after its own sections.
        let draft = report::markdown(&export);
        for row in [
            "## Activity by ATT&CK technique",
            "| Credential Access | T1003.001 LSASS Memory | 2026-01-05T09:30:00Z | 2026-01-05T11:30:00Z | 3 |",
            "## Path through the assets",
            "| 2 | Domain controller | 2026-01-05T09:30:00Z | Finding: a person linked it to the asset | T1003.001 LSASS Memory; T1021.002 SMB/Windows Admin Shares | Web server (log entry at 2026-01-05T10:00:00Z) |",
        ] {
            assert!(draft.contains(row), "{row} missing from:\n{draft}");
        }
        assert!(
            draft.find("## Assets").unwrap()
                < draft.find("## Activity by ATT&CK technique").unwrap()
        );
        // The tables add no operator, output or note to the draft, and the
        // people who added the evidence and the finding are not named by them.
        let tables = &draft[draft.find("## Activity by ATT&CK technique").unwrap()..];
        for internal in [
            "Zzoperator",
            "zzoutput",
            "zznote",
            "Zzann",
            "Zzbob",
            "Zzdump",
            "Zzshot",
        ] {
            assert!(!tables.contains(internal), "{internal} is in:\n{tables}");
        }
        for internal in ["Zzoperator", "zzoutput", "zznote"] {
            assert!(!draft.contains(internal), "{internal} is in:\n{draft}");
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
        let views = views(&pool, 1, &Filter::default()).await.unwrap();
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

    #[tokio::test]
    async fn both_views_can_be_narrowed_to_a_person_and_to_days() {
        let f = path_fixture().await;
        // The action from the domain controller happened a day later.
        sqlx::query("UPDATE oplog_entries SET at = '2026-01-06T08:00:00Z' WHERE id = ?")
            .bind(f.run)
            .execute(&f.pool)
            .await
            .unwrap();
        let narrowed = async |person: &str, from: &str, to: &str| {
            let filter = Filter::parse(person, from, to).unwrap();
            views(&f.pool, 1, &filter).await.unwrap()
        };
        let order =
            |v: &AttackViews| -> Vec<i64> { v.path.steps.iter().map(|s| s.asset).collect() };
        let rest = |v: &AttackViews| -> Vec<String> {
            v.path.untouched.iter().map(|(_, n)| n.clone()).collect()
        };

        // No filter is the whole engagement.
        assert!(Filter::parse(" ", "", "").unwrap().is_empty());
        let all = narrowed("", "", "").await;
        assert_eq!(all, views(&f.pool, 1, &Filter::default()).await.unwrap());
        assert_eq!(order(&all), vec![f.web, f.dc, f.share]);
        assert_eq!(
            (all.by_technique.tagged, all.by_technique.untagged.count),
            (6, 1)
        );

        // One person: only the evidence is Zzbob's. It keeps the technique
        // and the asset of its finding, which someone else recorded.
        let bob = narrowed("Zzbob", "", "").await;
        assert_eq!(
            (bob.by_technique.tagged, bob.by_technique.untagged.count),
            (1, 0)
        );
        assert_eq!(bob.by_technique.tactics.len(), 1);
        let group = &bob.by_technique.tactics[0].techniques[0];
        assert_eq!((group.id.as_str(), group.count), ("T1003.001", 1));
        assert_eq!(
            (group.first.clone(), group.last.clone()),
            (at("11:00"), at("11:00"))
        );
        assert!(group.entries[0].through_finding);
        assert_eq!(group.entries[0].entry.kind, Evidence);
        assert_eq!(order(&bob), vec![f.dc]);
        let step = &bob.path.steps[0];
        assert_eq!(
            (step.known_from.kind, step.basis, step.count),
            (Evidence, PathBasis::Finding, 1)
        );
        assert_eq!(rest(&bob), vec!["File share", "Spare", "Web server"]);

        // The operator's log entries, without the finding and its evidence.
        let operator = narrowed("Zzoperator", "", "").await;
        assert_eq!(
            (
                operator.by_technique.tagged,
                operator.by_technique.untagged.count
            ),
            (4, 1)
        );
        assert_eq!(order(&operator), vec![f.web, f.dc, f.share]);
        // Now first known from the log entry against it, not the finding.
        assert_eq!(
            (
                operator.path.steps[1].known_from.kind,
                operator.path.steps[1].known_from.id
            ),
            (Log, f.hop)
        );
        // A name nobody has gives nothing, and no error.
        let nobody = narrowed("Zznobody", "", "").await;
        assert!(nobody.by_technique.tactics.is_empty() && nobody.path.steps.is_empty());
        assert_eq!(nobody.path.untouched.len(), 4);

        // Days, both included.
        let first_day = narrowed("", "", "2026-01-05").await;
        assert_eq!(order(&first_day), vec![f.web, f.dc]);
        assert_eq!(rest(&first_day), vec!["File share", "Spare"]);
        assert_eq!(first_day.by_technique.tagged, 5);
        assert_eq!(first_day, narrowed("", "2026-01-05", "2026-01-05").await);
        let second_day = narrowed("", "2026-01-06", "").await;
        assert_eq!(order(&second_day), vec![f.share]);
        assert_eq!(second_day.by_technique.tagged, 1);
        assert_eq!(
            second_day.by_technique.tactics[0].techniques[0].id,
            "T1059.001"
        );
        // The asset it ran from is still named, though it is no step here.
        assert_eq!(second_day.path.steps[0].from[0].asset, f.dc);
        assert_eq!(
            second_day,
            narrowed("Zzoperator", "2026-01-06", "2026-01-31").await
        );
        assert_eq!(
            order(&narrowed("", "2026-01-07", "").await),
            Vec::<i64>::new()
        );
        assert_eq!(
            order(&narrowed("Zzbob", "2026-01-06", "").await),
            Vec::<i64>::new()
        );

        // A day that is not one is refused, as on the Time line.
        assert!(Filter::parse("", "yesterday", "").is_err());
        assert!(Filter::parse("", "", "05.01.2026").is_err());
    }

    #[test]
    fn the_lookup_by_host_finds_what_trying_every_address_finds() {
        let places: Vec<Place> = [
            "10.0.0.5\nweb01.corp.example",
            "10.0.0.0/24",
            "*.corp.example",
            "https://app.example.com/admin",
            "10.0.0.9:445\n10.0.0.5",
            "2001:db8::1",
            "corp.example\n172.16.0.0/12",
            "",
        ]
        .iter()
        .enumerate()
        .map(|(n, addresses)| Place {
            id: n as i64 + 1,
            name: String::new(),
            kind: String::new(),
            patterns: addresses.lines().filter_map(scope_match::parse).collect(),
        })
        .collect();
        // Every address against every word, as the matching is defined.
        let plain = |text: &str| -> Vec<i64> {
            let words: Vec<scope_match::Word> = scope_match::parts(text)
                .flat_map(scope_match::words)
                .collect();
            places
                .iter()
                .filter(|place| {
                    place.patterns.iter().any(|entry| {
                        words
                            .iter()
                            .any(|w| scope_match::covered_by(entry, &w.pattern))
                    })
                })
                .map(|place| place.id)
                .collect()
        };
        let mut namer = Namer::new(&places);
        let mut found_any = 0;
        for text in [
            "10.0.0.5",
            "http://10.0.0.5/login",
            "smb://10.0.0.9:445",
            "10.0.0.9",
            "10.0.0.9:80",
            "10.0.1.9",
            "web01.corp.example",
            "WEB01.corp.example.",
            "https://web01.corp.example:8443/x",
            "x.corp.example",
            "corp.example",
            "example",
            "https://app.example.com/admin/users",
            "https://app.example.com/",
            "app.example.com",
            "10.0.0.0/25",
            "10.0.0.0/16",
            "172.20.1.1",
            "*.corp.example",
            "*.a.corp.example",
            "dc01 (10.0.0.5)",
            "2001:db8::1",
            "[2001:db8::1]:443",
            "::ffff:10.0.0.5",
            "10.0.1.1, 10.0.0.77; web01.corp.example",
            "the login form",
            "",
        ] {
            let found = namer.named(text);
            assert_eq!(found, plain(text), "{text}");
            // Asked again, the answer kept is the same.
            assert_eq!(namer.named(text), found, "{text}");
            found_any += usize::from(!found.is_empty());
        }
        assert!(found_any > 15, "the texts must exercise the matching");
        assert_eq!(namer.named("10.0.0.5"), vec![1, 2, 5]);
    }

    #[tokio::test]
    async fn both_views_are_mcp_tools_with_the_filters_of_the_page() {
        use crate::backend::{mcp, tokens::AuthenticatedToken};
        use crate::model::TokenScope;
        let f = path_fixture().await;
        // More entries under one technique than an answer lists.
        for n in 0..(API_ENTRIES_SHOWN + 5) {
            log(&f.pool, 1, &format!("13:{:02}", n), "", "", &["T1046"]).await;
        }
        let token = |engagement| AuthenticatedToken {
            id: 1,
            name: "T".into(),
            scope: TokenScope::Read,
            engagement_id: engagement,
            creator_user_id: 1,
        };
        let call = async |token: &AuthenticatedToken, name: &str, arguments: Value| {
            let body = json!({
                "jsonrpc": "2.0", "id": 1, "method": "tools/call",
                "params": { "name": name, "arguments": arguments }
            });
            let answer = mcp::handle_message(&f.pool, token, &body.to_string())
                .await
                .unwrap()
                .result
                .unwrap();
            let text = answer["content"][0]["text"].as_str().unwrap().to_owned();
            (answer["isError"] == true, text)
        };
        let read = token(None);

        // Both are listed for a token that can only read.
        let listed = mcp::handle_message(
            &f.pool,
            &read,
            r#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#,
        )
        .await
        .unwrap()
        .result
        .unwrap();
        let names: Vec<&str> = listed["tools"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|t| t["name"].as_str())
            .collect();
        assert!(names.contains(&"get_activity_by_technique") && names.contains(&"get_attack_path"));

        let (failed, text) = call(&read, "get_attack_path", json!({ "engagement_id": 1 })).await;
        assert!(!failed, "{text}");
        let path: Value = serde_json::from_str(&text).unwrap();
        assert_eq!(path["filter"], json!({}));
        let steps = path["attack_path"]["steps"].as_array().unwrap();
        assert_eq!(steps.len(), 3);
        assert_eq!(steps[1]["name"], "Domain controller");
        assert_eq!(steps[1]["from"][0]["name"], "Web server");
        assert!(path.get("by_technique").is_none());

        // The same filters as the page, and they are said back.
        let (failed, text) = call(
            &read,
            "get_attack_path",
            json!({ "engagement_id": 1, "person": "Zzbob", "from": "2026-01-05", "to": "2026-01-05" }),
        )
        .await;
        assert!(!failed, "{text}");
        let path: Value = serde_json::from_str(&text).unwrap();
        assert_eq!(
            path["filter"],
            json!({ "person": "Zzbob", "from": "2026-01-05T00:00:00Z", "to": "2026-01-05T23:59:59Z" })
        );
        assert_eq!(path["attack_path"]["steps"].as_array().unwrap().len(), 1);

        let (failed, text) = call(
            &read,
            "get_activity_by_technique",
            json!({ "engagement_id": 1 }),
        )
        .await;
        assert!(!failed, "{text}");
        let activity: Value = serde_json::from_str(&text).unwrap();
        let tactics = activity["by_technique"]["tactics"].as_array().unwrap();
        assert_eq!(tactics[0]["key"], "reconnaissance");
        let scanning = tactics
            .iter()
            .flat_map(|t| t["techniques"].as_array().unwrap())
            .find(|t| t["id"] == "T1046")
            .unwrap();
        // The count is of all entries; the oldest are listed.
        assert_eq!(scanning["count"], API_ENTRIES_SHOWN + 5);
        assert_eq!(
            scanning["entries"].as_array().unwrap().len(),
            API_ENTRIES_SHOWN
        );
        assert_eq!(scanning["entries"][0]["entry"]["at"], at("13:00"));
        assert_eq!(activity["entries_listed_per_technique"], API_ENTRIES_SHOWN);
        assert!(activity.get("attack_path").is_none());
        // Evidence by title and kind; never its text, a log entry's output or note.
        assert!(text.contains("Zzshot"));
        for hidden in ["zzbody", "zzoutput", "zznote"] {
            assert!(!text.contains(hidden), "{hidden} is in the answer");
        }
        let (_, text) = call(
            &read,
            "get_activity_by_technique",
            json!({ "engagement_id": 1, "to": "2026-01-04" }),
        )
        .await;
        let none: Value = serde_json::from_str(&text).unwrap();
        assert_eq!(none["by_technique"]["tactics"], json!([]));
        assert_eq!(none["by_technique"]["tagged"], 0);

        // A day that is not one, an engagement the token does not reach and
        // one that does not exist are errors.
        for (token, arguments) in [
            (token(None), json!({ "engagement_id": 1, "from": "soon" })),
            (token(Some(2)), json!({ "engagement_id": 1 })),
            (token(None), json!({ "engagement_id": 99 })),
        ] {
            for name in ["get_activity_by_technique", "get_attack_path"] {
                let (failed, text) = call(&token, name, arguments.clone()).await;
                assert!(failed, "{name} {arguments}: {text}");
            }
        }
        // A token for the engagement itself may read both.
        let (failed, _) = call(
            &token(Some(1)),
            "get_attack_path",
            json!({ "engagement_id": 1 }),
        )
        .await;
        assert!(!failed);
    }

    /// An engagement of the size of a long red team exercise: about 20,000
    /// log entries, 2,000 pieces of evidence, 500 findings and 200 assets,
    /// with techniques and links on a realistic share of them.
    async fn large_engagement() -> SqlitePool {
        let pool = pool().await;
        let techniques: Vec<&str> = data::list(Kind::Attack)
            .iter()
            .step_by(17)
            .map(|e| e.id.as_str())
            .collect();
        let mut tx = pool.begin().await.unwrap();
        // Each asset has an address and a name; every tenth a block as well.
        for n in 0..200 {
            let mut addresses = format!("10.0.{}.{}\nhost{n}.corp.example", n / 50, n % 50 + 10);
            if n % 10 == 0 {
                addresses.push_str(&format!("\n172.16.{n}.0/24"));
            }
            sqlx::query(
                "INSERT INTO assets (id, engagement_id, name, kind, addresses, added_by)
                 VALUES (?, 1, ?, 'host', ?, 'Zzann')",
            )
            .bind(n + 1)
            .bind(format!("Host {n}"))
            .bind(addresses)
            .execute(&mut *tx)
            .await
            .unwrap();
        }
        let address = |n: i64| format!("10.0.{}.{}", (n % 200) / 50, (n % 200) % 50 + 10);
        for n in 0..500_i64 {
            // Six in ten name an asset in their target.
            let target = match n % 10 {
                0..=3 => format!("https://host{}.corp.example/app/{n}", n % 200),
                4 | 5 => address(n),
                _ => "the login form".to_owned(),
            };
            sqlx::query(
                "INSERT INTO findings (id, engagement_id, title, severity, target, created_by, created_at)
                 VALUES (?, 1, ?, 'medium', ?, 1, ?)",
            )
            .bind(n + 1)
            .bind(format!("Finding {n}"))
            .bind(target)
            .bind(format!("2026-01-{:02} {:02}:{:02}", n % 28 + 1, n % 24, n % 60))
            .execute(&mut *tx)
            .await
            .unwrap();
            if n % 10 < 7 {
                sqlx::query(
                    "INSERT INTO finding_weaknesses (finding_id, kind, ref_id) VALUES (?, 'attack', ?)",
                )
                .bind(n + 1)
                .bind(techniques[n as usize % techniques.len()])
                .execute(&mut *tx)
                .await
                .unwrap();
            }
            if n % 10 < 3 {
                sqlx::query("INSERT INTO finding_assets (finding_id, asset_id) VALUES (?, ?)")
                    .bind(n + 1)
                    .bind(n * 7 % 200 + 1)
                    .execute(&mut *tx)
                    .await
                    .unwrap();
            }
        }
        for n in 0..20_000_i64 {
            let at = format!(
                "2026-01-{:02}T{:02}:{:02}:{:02}Z",
                n / 720 + 1,
                n % 720 / 30,
                n % 30 * 2,
                n % 60
            );
            // Seven in ten go to an asset, most with a path of their own, so
            // few destinations repeat.
            let destination = match n % 10 {
                0..=3 => format!("http://host{}.corp.example/path/{n}", n * 13 % 200),
                4..=6 => format!("smb://{}:445", address(n * 13)),
                7 => format!("192.168.{}.{}", n % 250, n % 199),
                _ => String::new(),
            };
            let source = if n % 10 < 3 {
                address(n * 3)
            } else {
                "kali".to_owned()
            };
            let finding = (n % 20 == 0).then_some(n % 500 + 1);
            sqlx::query(
                "INSERT INTO oplog_entries (id, engagement_id, at, operator, source, destination,
                                            tool, command, output, note, finding_id, created_at)
                 VALUES (?, 1, ?, ?, ?, ?, 'nxc', ?, 'zzoutput', 'zznote', ?, ?)",
            )
            .bind(n + 1)
            .bind(&at)
            .bind(if n % 3 == 0 { "Zzann" } else { "Zzbob" })
            .bind(source)
            .bind(destination)
            .bind(format!("nxc smb --exec whoami {n}"))
            .bind(finding)
            .bind(&at)
            .execute(&mut *tx)
            .await
            .unwrap();
            if n % 10 < 6 {
                sqlx::query("INSERT INTO oplog_techniques (oplog_id, technique) VALUES (?, ?)")
                    .bind(n + 1)
                    .bind(techniques[(n * 7) as usize % techniques.len()])
                    .execute(&mut *tx)
                    .await
                    .unwrap();
            }
            if n % 50 == 0 {
                sqlx::query("INSERT INTO oplog_assets (oplog_id, asset_id) VALUES (?, ?)")
                    .bind(n + 1)
                    .bind(n % 200 + 1)
                    .execute(&mut *tx)
                    .await
                    .unwrap();
            }
        }
        for n in 0..2_000_i64 {
            sqlx::query(
                "INSERT INTO evidence (id, engagement_id, kind, title, body, sha256, created_by, created_at)
                 VALUES (?, 1, 'output', ?, 'zzbody', 'h', ?, ?)",
            )
            .bind(n + 1)
            .bind(format!("Evidence {n}"))
            .bind(n % 2 + 1)
            .bind(format!("2026-01-{:02} {:02}:{:02}", n % 28 + 1, n % 24, n % 60))
            .execute(&mut *tx)
            .await
            .unwrap();
            if n % 10 < 8 {
                sqlx::query("INSERT INTO evidence_links (evidence_id, finding_id) VALUES (?, ?)")
                    .bind(n + 1)
                    .bind(n % 500 + 1)
                    .execute(&mut *tx)
                    .await
                    .unwrap();
            }
            if n % 10 == 9 {
                sqlx::query("INSERT INTO evidence_assets (evidence_id, asset_id) VALUES (?, ?)")
                    .bind(n + 1)
                    .bind(n % 200 + 1)
                    .execute(&mut *tx)
                    .await
                    .unwrap();
            }
        }
        tx.commit().await.unwrap();
        pool
    }

    /// Not a check of behaviour: it prints how long the two views take on a
    /// large engagement. Run it with
    /// `cargo test -p rfwt-app --features ssr --locked large_engagement -- --ignored --nocapture`.
    #[tokio::test]
    #[ignore = "a measurement; it prints timings and takes a few seconds"]
    async fn the_views_of_a_large_engagement_are_timed() {
        use std::time::Instant;
        let pool = large_engagement().await;
        let best = |times: &[f64]| times.iter().copied().fold(f64::INFINITY, f64::min);
        let (mut reading, mut grouping, mut pathing, mut whole) = (vec![], vec![], vec![], vec![]);
        let mut narrowed = vec![];
        let one_person = Filter::parse("Zzann", "2026-01-05", "2026-01-20").unwrap();
        let mut sizes = (0, 0, 0, 0);
        for _ in 0..5 {
            let start = Instant::now();
            let (items, places) = load(&pool, 1, &Filter::default()).await.unwrap();
            reading.push(start.elapsed().as_secs_f64() * 1000.0);
            let start = Instant::now();
            let grouped = by_technique(&items);
            grouping.push(start.elapsed().as_secs_f64() * 1000.0);
            let start = Instant::now();
            let walked = path(&items, &places);
            pathing.push(start.elapsed().as_secs_f64() * 1000.0);
            sizes = (
                items.len(),
                grouped.tagged,
                grouped.untagged.count,
                walked.steps.len(),
            );
            let start = Instant::now();
            views(&pool, 1, &Filter::default()).await.unwrap();
            whole.push(start.elapsed().as_secs_f64() * 1000.0);
            let start = Instant::now();
            views(&pool, 1, &one_person).await.unwrap();
            narrowed.push(start.elapsed().as_secs_f64() * 1000.0);
        }
        println!(
            "{} entries ({} with a technique, {} without), {} assets on the path",
            sizes.0, sizes.1, sizes.2, sizes.3
        );
        println!(
            "best of 5, in ms: read and match {:.1}, by technique {:.1}, path {:.1}, both views {:.1}, both views for one person and 16 days {:.1}",
            best(&reading),
            best(&grouping),
            best(&pathing),
            best(&whole),
            best(&narrowed)
        );
        assert_eq!(sizes.0, 22_500);
        assert_eq!(sizes.3, 200);
    }
}
