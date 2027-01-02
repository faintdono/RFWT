//! Template bundles: checklists and finding library entries as one text file
//! that works with no network, to share between people who each run their own
//! RFWT and to keep a reviewed set under version control. The format and the
//! rules are written up in `docs/templates.md`.
//!
//! A bundle is JSON with a fixed key order and a fixed item order, so two
//! exports of the same content differ only in the line that says when they
//! were made. It holds no user, no engagement and no database id: a checklist
//! is known by its name and an item by its ref, a library entry by its title,
//! the keys the tables are unique on (without regard to ASCII capitals).
//!
//! A bundle comes from outside and is read as untrusted input ([`parse`]):
//! bounded in size, counts and field lengths, with the rules the forms apply.
//! An import ([`apply`]) writes only the checklist templates, the library and
//! one line of the server log. Engagements hold copies of both (see
//! `checklists::copy_template`, and the finding form, which is filled from a
//! library entry), so no import can change what an engagement recorded.

use serde::Deserialize;
use sqlx::{SqliteConnection, SqlitePool};

use super::{
    AppError, limit, required,
    server_log::{self, Actor},
};
use crate::{
    model::{MAX_CHECKLIST_ITEMS, Severity, TemplateItem, validate_checklist},
    templates_api::{BundlePreview, ImportCounts, ImportDone, ItemState, PreviewItem},
};

pub use crate::templates_api::MAX_BUNDLE_BYTES;

/// The `format` of every bundle.
pub const FORMAT: &str = "rfwt-templates";
/// The newest `version` this RFWT writes and reads.
pub const VERSION: u64 = 1;
/// Most checklists in one bundle.
pub const MAX_CHECKLISTS: usize = 200;
/// Most library entries in one bundle.
pub const MAX_LIBRARY: usize = 2000;

// The lengths the forms allow (`api::save_checklist_template`,
// `api::save_finding_template`), in bytes.
const MAX_NAME: usize = 120;
const MAX_TYPE: usize = 100;
const MAX_TITLE: usize = 300;
const MAX_DESCRIPTION: usize = 100_000;
const MAX_IMPACT: usize = 50_000;
const MAX_REMEDIATION: usize = 50_000;
const MAX_REFERENCES: usize = 10_000;
/// `created_at` and `rfwt_version` are shown, never used.
const MAX_STAMP: usize = 40;

/// A checklist as a bundle carries it.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Checklist {
    pub name: String,
    pub engagement_type: String,
    /// In the checklist's own order.
    pub items: Vec<TemplateItem>,
}

/// A finding library entry as a bundle carries it.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Entry {
    pub title: String,
    /// A severity key: `info`, `low`, `medium`, `high` or `critical`.
    pub severity: String,
    /// Empty, or a score vector in its canonical form.
    pub cvss_vector: String,
    pub description: String,
    pub impact: String,
    pub remediation: String,
    /// One reference each, none empty.
    pub references: Vec<String>,
}

#[derive(Clone, PartialEq, Eq, Debug, Default)]
pub struct Bundle {
    /// UTC, `YYYY-MM-DDTHH:MM:SSZ`.
    pub created_at: String,
    pub rfwt_version: String,
    /// By name.
    pub checklists: Vec<Checklist>,
    /// By title.
    pub library: Vec<Entry>,
}

/// Which checklists or library entries an export takes.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum Pick {
    All,
    None,
    /// These, by their ids in this database.
    Ids(Vec<i64>),
}

/// What an import does with the items that differ from what is here.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub enum Choice {
    /// Changes nothing that is here. The default.
    #[default]
    KeepMine,
    /// The file's content replaces what is here.
    TakeFile,
    /// The file's is added next to what is here, under a name with a suffix.
    KeepBoth,
}

impl Choice {
    /// A key of `templates_api::ON_DIFFERENCE`. Empty keeps what is here.
    pub fn from_key(key: &str) -> Result<Self, AppError> {
        match key {
            "" | "keep" => Ok(Self::KeepMine),
            "take" => Ok(Self::TakeFile),
            "both" => Ok(Self::KeepBoth),
            _ => Err(AppError::invalid(
                "Choose what to do with items that differ: keep, take or both.",
            )),
        }
    }

    fn words(self) -> &'static str {
        match self {
            Self::KeepMine => "kept what was here",
            Self::TakeFile => "took the file's",
            Self::KeepBoth => "kept both",
        }
    }
}

// Reading what is here ---------------------------------------------------

/// The key a name is matched on, as the tables' `COLLATE NOCASE` does.
fn same_name(a: &str, b: &str) -> bool {
    a.eq_ignore_ascii_case(b)
}

/// Orders by name without regard to ASCII capitals, then exactly.
fn name_order(a: &str, b: &str) -> std::cmp::Ordering {
    a.to_ascii_lowercase()
        .cmp(&b.to_ascii_lowercase())
        .then_with(|| a.cmp(b))
}

/// The references of a stored entry (one per line), without empty lines.
fn reference_lines(refs: &str) -> Vec<String> {
    refs.lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .map(str::to_owned)
        .collect()
}

/// Every checklist template here, with its id, by name.
async fn stored_checklists(conn: &mut SqliteConnection) -> Result<Vec<(i64, Checklist)>, AppError> {
    let heads: Vec<(i64, String, String)> =
        sqlx::query_as("SELECT id, name, engagement_type FROM checklist_templates")
            .fetch_all(&mut *conn)
            .await?;
    let rows: Vec<(i64, String, String, String)> = sqlx::query_as(
        "SELECT template_id, ref, category, title FROM checklist_template_items
         ORDER BY template_id, position, id",
    )
    .fetch_all(&mut *conn)
    .await?;
    let mut items: std::collections::HashMap<i64, Vec<TemplateItem>> =
        std::collections::HashMap::new();
    for (template_id, item_ref, category, title) in rows {
        items.entry(template_id).or_default().push(TemplateItem {
            item_ref,
            category,
            title,
        });
    }
    let mut out: Vec<(i64, Checklist)> = heads
        .into_iter()
        .map(|(id, name, engagement_type)| {
            let items = items.remove(&id).unwrap_or_default();
            (
                id,
                Checklist {
                    name,
                    engagement_type,
                    items,
                },
            )
        })
        .collect();
    out.sort_by(|a, b| name_order(&a.1.name, &b.1.name));
    Ok(out)
}

/// Every library entry here, with its id, by title. A stored score vector is
/// put in its canonical form where it has one, as a bundle carries it.
async fn stored_library(conn: &mut SqliteConnection) -> Result<Vec<(i64, Entry)>, AppError> {
    type Row = (i64, String, String, String, String, String, String, String);
    let rows: Vec<Row> = sqlx::query_as(
        "SELECT id, title, severity, cvss_vector, description, impact, remediation, refs
         FROM finding_templates",
    )
    .fetch_all(&mut *conn)
    .await?;
    let mut out: Vec<(i64, Entry)> = rows
        .into_iter()
        .map(
            |(id, title, severity, vector, description, impact, remediation, refs)| {
                let cvss_vector = crate::cvss::normalize(&vector).unwrap_or(vector);
                (
                    id,
                    Entry {
                        title,
                        severity,
                        cvss_vector,
                        description,
                        impact,
                        remediation,
                        references: reference_lines(&refs),
                    },
                )
            },
        )
        .collect();
    out.sort_by(|a, b| name_order(&a.1.title, &b.1.title));
    Ok(out)
}

fn picked<T>(all: Vec<(i64, T)>, pick: &Pick, what: &str) -> Result<Vec<T>, AppError> {
    match pick {
        Pick::All => Ok(all.into_iter().map(|(_, t)| t).collect()),
        Pick::None => Ok(Vec::new()),
        Pick::Ids(ids) => {
            if let Some(missing) = ids.iter().find(|id| !all.iter().any(|(i, _)| i == *id)) {
                return Err(AppError::invalid(format!(
                    "{what} {missing} is not here any more. Reload the page and choose again."
                )));
            }
            Ok(all
                .into_iter()
                .filter(|(id, _)| ids.contains(id))
                .map(|(_, t)| t)
                .collect())
        }
    }
}

/// The chosen checklists and library entries as a bundle made now. Reads only.
pub async fn collect(
    conn: &mut SqliteConnection,
    checklists: &Pick,
    library: &Pick,
) -> Result<Bundle, AppError> {
    let (created_at,): (String,) = sqlx::query_as("SELECT strftime('%Y-%m-%dT%H:%M:%SZ', 'now')")
        .fetch_one(&mut *conn)
        .await?;
    let bundle = Bundle {
        created_at,
        rfwt_version: env!("CARGO_PKG_VERSION").to_owned(),
        checklists: picked(stored_checklists(conn).await?, checklists, "Checklist")?,
        library: picked(stored_library(conn).await?, library, "Library entry")?,
    };
    if bundle.checklists.is_empty() && bundle.library.is_empty() {
        return Err(AppError::invalid(
            "There is nothing to export: choose at least one checklist or library entry.",
        ));
    }
    Ok(bundle)
}

/// "3 checklists" or "1 library entry".
fn counted(n: usize, one: &str, many: &str) -> String {
    format!("{n} {}", if n == 1 { one } else { many })
}

/// [`collect`] as the text of the file, recorded in the server log with the
/// counts and nothing of the content.
pub async fn export(
    pool: &SqlitePool,
    checklists: &Pick,
    library: &Pick,
    actor: Actor<'_>,
) -> Result<String, AppError> {
    let mut tx = pool.begin_with("BEGIN IMMEDIATE").await?;
    let bundle = collect(&mut tx, checklists, library).await?;
    server_log::append(
        &mut tx,
        actor,
        "templates.exported",
        &format!(
            "Exported a template bundle: {}, {}",
            counted(bundle.checklists.len(), "checklist", "checklists"),
            counted(bundle.library.len(), "library entry", "library entries"),
        ),
    )
    .await?;
    tx.commit().await?;
    Ok(to_json(&bundle))
}

// Writing the file -------------------------------------------------------

/// A JSON string. Serializing a string cannot fail.
fn quoted(s: &str) -> String {
    serde_json::to_string(s).unwrap_or_else(|_| "\"\"".to_owned())
}

/// The bundle as the text of its file: two spaces of indent, `\n` line ends,
/// keys and items in a fixed order, one checklist item per line and one field
/// of a library entry per line.
pub fn to_json(bundle: &Bundle) -> String {
    let mut out = String::new();
    out.push_str("{\n");
    out.push_str(&format!("  \"format\": {},\n", quoted(FORMAT)));
    out.push_str(&format!("  \"version\": {VERSION},\n"));
    out.push_str(&format!(
        "  \"created_at\": {},\n",
        quoted(&bundle.created_at)
    ));
    out.push_str(&format!(
        "  \"rfwt_version\": {},\n",
        quoted(&bundle.rfwt_version)
    ));

    let checklists: Vec<String> = bundle
        .checklists
        .iter()
        .map(|c| {
            let items: Vec<String> = c
                .items
                .iter()
                .map(|i| {
                    format!(
                        "        {{ \"ref\": {}, \"category\": {}, \"title\": {} }}",
                        quoted(&i.item_ref),
                        quoted(&i.category),
                        quoted(&i.title)
                    )
                })
                .collect();
            format!(
                "    {{\n      \"name\": {},\n      \"engagement_type\": {},\n      \"items\": {}\n    }}",
                quoted(&c.name),
                quoted(&c.engagement_type),
                array(&items, "      "),
            )
        })
        .collect();
    out.push_str(&format!(
        "  \"checklists\": {},\n",
        array(&checklists, "  ")
    ));

    let library: Vec<String> = bundle
        .library
        .iter()
        .map(|e| {
            let references: Vec<String> = e
                .references
                .iter()
                .map(|r| format!("        {}", quoted(r)))
                .collect();
            format!(
                "    {{\n      \"title\": {},\n      \"severity\": {},\n      \"cvss_vector\": {},\n      \"description\": {},\n      \"impact\": {},\n      \"remediation\": {},\n      \"references\": {}\n    }}",
                quoted(&e.title),
                quoted(&e.severity),
                quoted(&e.cvss_vector),
                quoted(&e.description),
                quoted(&e.impact),
                quoted(&e.remediation),
                array(&references, "      "),
            )
        })
        .collect();
    out.push_str(&format!("  \"library\": {}\n", array(&library, "  ")));
    out.push_str("}\n");
    out
}

/// A JSON array of lines that are already indented; `indent` is the indent
/// of the closing bracket.
fn array(lines: &[String], indent: &str) -> String {
    if lines.is_empty() {
        "[]".to_owned()
    } else {
        format!("[\n{}\n{indent}]", lines.join(",\n"))
    }
}

// Reading a file ---------------------------------------------------------

// Every object refuses keys it does not know: a field this RFWT would drop
// without a word is a field the sender believes was imported.

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawBundle {
    #[allow(dead_code)]
    format: String,
    #[allow(dead_code)]
    version: u64,
    #[serde(default)]
    created_at: String,
    #[serde(default)]
    rfwt_version: String,
    #[serde(default)]
    checklists: Vec<RawChecklist>,
    #[serde(default)]
    library: Vec<RawEntry>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawChecklist {
    name: String,
    engagement_type: String,
    items: Vec<RawItem>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawItem {
    #[serde(rename = "ref")]
    item_ref: String,
    category: String,
    title: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawEntry {
    title: String,
    severity: String,
    #[serde(default)]
    cvss_vector: String,
    #[serde(default)]
    description: String,
    #[serde(default)]
    impact: String,
    #[serde(default)]
    remediation: String,
    #[serde(default)]
    references: Vec<String>,
}

/// At most `max` characters of text from a file, for an error message.
fn short(text: &str, max: usize) -> String {
    if text.chars().count() <= max {
        text.to_owned()
    } else {
        let cut: String = text.chars().take(max).collect();
        format!("{cut}…")
    }
}

/// An error about one item: "Checklist 2 (\"Name\"): Ref is empty."
fn at(what: &str, index: usize, name: &str, error: impl std::fmt::Display) -> AppError {
    AppError::invalid(format!(
        "{what} {} (\"{}\"): {error}",
        index + 1,
        short(name.trim(), 60)
    ))
}

/// Reads and checks the text of a bundle file. The result holds only values
/// the forms would accept, trimmed as the forms trim them. Never panics.
pub fn parse(text: &str) -> Result<Bundle, AppError> {
    if text.len() > MAX_BUNDLE_BYTES {
        return Err(AppError::invalid(format!(
            "The file is larger than {} MB, the most a template bundle can be.",
            MAX_BUNDLE_BYTES / (1024 * 1024)
        )));
    }
    let text = text.trim_start_matches('\u{feff}');
    // First as any JSON, to say what the file is before holding it to the
    // fields of one version. serde_json stops at 128 levels of nesting.
    let value: serde_json::Value = serde_json::from_str(text).map_err(|e| {
        AppError::invalid(format!(
            "The file is not a template bundle: it is not JSON (line {}, column {}).",
            e.line(),
            e.column()
        ))
    })?;
    let not_a_bundle = || {
        AppError::invalid(format!(
            "The file is not a template bundle: its \"format\" is not \"{FORMAT}\"."
        ))
    };
    let root = value.as_object().ok_or_else(not_a_bundle)?;
    if root.get("format").and_then(serde_json::Value::as_str) != Some(FORMAT) {
        return Err(not_a_bundle());
    }
    let version = root
        .get("version")
        .and_then(serde_json::Value::as_u64)
        .filter(|v| *v >= 1)
        .ok_or_else(|| {
            AppError::invalid("The bundle does not say its \"version\" as a whole number from 1.")
        })?;
    if version > VERSION {
        return Err(AppError::invalid(format!(
            "This bundle is in format version {version}, made by a newer RFWT. This RFWT reads \
             up to version {VERSION}. Update this RFWT, or ask for the bundle to be exported by \
             an RFWT of this version."
        )));
    }
    let count = |key: &str| {
        root.get(key)
            .and_then(serde_json::Value::as_array)
            .map_or(0, Vec::len)
    };
    if count("checklists") > MAX_CHECKLISTS {
        return Err(AppError::invalid(format!(
            "The bundle has more than {MAX_CHECKLISTS} checklists."
        )));
    }
    if count("library") > MAX_LIBRARY {
        return Err(AppError::invalid(format!(
            "The bundle has more than {MAX_LIBRARY} library entries."
        )));
    }
    let raw: RawBundle = serde_json::from_value(value).map_err(|e| {
        AppError::invalid(format!(
            "The bundle is not in the form of version {VERSION}: {}",
            short(&e.to_string(), 200)
        ))
    })?;

    let mut checklists: Vec<Checklist> = Vec::with_capacity(raw.checklists.len());
    for (n, c) in raw.checklists.into_iter().enumerate() {
        let problem = |e: String| at("Checklist", n, &c.name, e);
        let name =
            required("Checklist name", &c.name, MAX_NAME).map_err(|e| problem(e.to_string()))?;
        let engagement_type = required("Engagement type", &c.engagement_type, MAX_TYPE)
            .map_err(|e| problem(e.to_string()))?;
        if c.items.len() > MAX_CHECKLIST_ITEMS {
            return Err(problem(format!(
                "A checklist can have up to {MAX_CHECKLIST_ITEMS} items."
            )));
        }
        let items: Vec<TemplateItem> = c
            .items
            .iter()
            .map(|i| TemplateItem {
                item_ref: i.item_ref.trim().to_owned(),
                category: i.category.trim().to_owned(),
                title: i.title.trim().to_owned(),
            })
            .collect();
        validate_checklist(&items).map_err(|e| problem(short(&e, 120)))?;
        if checklists.iter().any(|o| same_name(&o.name, &name)) {
            return Err(problem(
                "The bundle has another checklist of this name.".to_owned(),
            ));
        }
        checklists.push(Checklist {
            name,
            engagement_type,
            items,
        });
    }

    let mut library: Vec<Entry> = Vec::with_capacity(raw.library.len());
    for (n, e) in raw.library.into_iter().enumerate() {
        let problem = |msg: String| at("Library entry", n, &e.title, msg);
        let field = |r: Result<String, AppError>| r.map_err(|err| problem(err.to_string()));
        let title = field(required("Title", &e.title, MAX_TITLE))?;
        if Severity::from_key(&e.severity).is_none() {
            return Err(problem(
                "Unknown severity. Use info, low, medium, high or critical.".to_owned(),
            ));
        }
        let cvss_vector = crate::cvss::normalize(&e.cvss_vector)
            .map_err(|err| problem(format!("Score vector: {}", short(&err, 120))))?;
        let description = field(limit("Description", &e.description, MAX_DESCRIPTION))?;
        let impact = field(limit("Impact", &e.impact, MAX_IMPACT))?;
        let remediation = field(limit("Remediation", &e.remediation, MAX_REMEDIATION))?;
        let mut references = Vec::new();
        for r in &e.references {
            let r = r.trim();
            if r.contains(['\n', '\r']) {
                return Err(problem(
                    "A reference is more than one line. Give each its own entry in the list."
                        .to_owned(),
                ));
            }
            if !r.is_empty() {
                references.push(r.to_owned());
            }
        }
        field(limit("References", &references.join("\n"), MAX_REFERENCES))?;
        if library.iter().any(|o| same_name(&o.title, &title)) {
            return Err(problem(
                "The bundle has another library entry of this title.".to_owned(),
            ));
        }
        library.push(Entry {
            title,
            severity: e.severity,
            cvss_vector,
            description,
            impact,
            remediation,
            references,
        });
    }

    checklists.sort_by(|a, b| name_order(&a.name, &b.name));
    library.sort_by(|a, b| name_order(&a.title, &b.title));
    Ok(Bundle {
        created_at: short(raw.created_at.trim(), MAX_STAMP),
        rfwt_version: short(raw.rfwt_version.trim(), MAX_STAMP),
        checklists,
        library,
    })
}

// Comparing --------------------------------------------------------------

/// What can be matched by name and compared field by field.
trait Template: Clone {
    /// Longest name, in bytes.
    const MAX_NAME: usize;
    fn name(&self) -> &str;
    fn renamed(&self, name: String) -> Self;
    /// The fields in which the file's differs from mine, one phrase each,
    /// the name left out.
    fn differs_beside_name(&self, file: &Self) -> Vec<String>;
    /// How the name is called among the fields.
    const NAME_FIELD: &'static str;
}

impl Template for Checklist {
    const MAX_NAME: usize = MAX_NAME;
    const NAME_FIELD: &'static str = "name";

    fn name(&self) -> &str {
        &self.name
    }

    fn renamed(&self, name: String) -> Self {
        Self {
            name,
            ..self.clone()
        }
    }

    fn differs_beside_name(&self, file: &Self) -> Vec<String> {
        let mut out = Vec::new();
        if self.engagement_type != file.engagement_type {
            out.push("engagement type".to_owned());
        }
        if self.items == file.items {
            return out;
        }
        // Items are matched by ref, as a checklist holds each ref once.
        let here = |r: &str| self.items.iter().find(|i| same_name(&i.item_ref, r));
        let there = |r: &str| file.items.iter().any(|i| same_name(&i.item_ref, r));
        let only_file = file
            .items
            .iter()
            .filter(|i| here(&i.item_ref).is_none())
            .count();
        let only_here = self.items.iter().filter(|i| !there(&i.item_ref)).count();
        let other_text = file
            .items
            .iter()
            .filter(|i| here(&i.item_ref).is_some_and(|mine| mine != *i))
            .count();
        let items = |n: usize| if n == 1 { "item" } else { "items" };
        if only_file > 0 {
            out.push(format!("{only_file} {} only in the file", items(only_file)));
        }
        if only_here > 0 {
            out.push(format!("{only_here} {} only here", items(only_here)));
        }
        if other_text > 0 {
            out.push(format!(
                "{other_text} {} with other text",
                items(other_text)
            ));
        }
        let shared_here: Vec<String> = self
            .items
            .iter()
            .filter(|i| there(&i.item_ref))
            .map(|i| i.item_ref.to_ascii_lowercase())
            .collect();
        let shared_there: Vec<String> = file
            .items
            .iter()
            .filter(|i| here(&i.item_ref).is_some())
            .map(|i| i.item_ref.to_ascii_lowercase())
            .collect();
        if shared_here != shared_there {
            out.push("order of the items".to_owned());
        }
        out
    }
}

impl Template for Entry {
    const MAX_NAME: usize = MAX_TITLE;
    const NAME_FIELD: &'static str = "title";

    fn name(&self) -> &str {
        &self.title
    }

    fn renamed(&self, title: String) -> Self {
        Self {
            title,
            ..self.clone()
        }
    }

    fn differs_beside_name(&self, file: &Self) -> Vec<String> {
        [
            ("severity", self.severity != file.severity),
            ("score vector", self.cvss_vector != file.cvss_vector),
            ("description", self.description != file.description),
            ("impact", self.impact != file.impact),
            ("remediation", self.remediation != file.remediation),
            ("references", self.references != file.references),
        ]
        .into_iter()
        .filter(|(_, differs)| *differs)
        .map(|(field, _)| field.to_owned())
        .collect()
    }
}

/// What an import does with one item of the file.
#[derive(Clone, PartialEq, Eq, Debug)]
enum Step {
    /// Nothing here has its name: add it.
    Add,
    /// The same is here.
    Unchanged,
    /// Different from the one here with this id.
    Differs {
        id: i64,
        /// The name its copy gets with [`Choice::KeepBoth`].
        copy_name: String,
        /// That copy is here already, with the file's content.
        copy_exists: bool,
    },
}

/// `name` with the suffix of its `n`th copy, cut to fit `max` bytes.
fn suffixed(name: &str, n: usize, max: usize) -> String {
    let suffix = if n == 1 {
        " (imported)".to_owned()
    } else {
        format!(" (imported {n})")
    };
    let mut end = name.len().min(max.saturating_sub(suffix.len()));
    while !name.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}{suffix}", name[..end].trim_end())
}

/// Compares each item of the file with what is here. The same for a preview
/// and an import, so an import does what its preview said.
///
/// A copy's name is the first of "Name (imported)", "Name (imported 2)", …
/// that is free, or that already holds exactly the file's content (then
/// there is nothing to add: the same file was imported before). Names of
/// other items of the file and of copies planned in this run are not free.
fn plan<T: Template>(mine: &[(i64, T)], file: &[T]) -> Result<Vec<(Step, Vec<String>)>, AppError> {
    let mut taken: Vec<String> = Vec::new();
    let mut out = Vec::with_capacity(file.len());
    for item in file {
        let Some((id, here)) = mine.iter().find(|(_, m)| same_name(m.name(), item.name())) else {
            out.push((Step::Add, Vec::new()));
            continue;
        };
        let mut differs = Vec::new();
        if here.name() != item.name() {
            differs.push(format!("{} (capitals)", T::NAME_FIELD));
        }
        differs.extend(here.differs_beside_name(item));
        if differs.is_empty() {
            out.push((Step::Unchanged, differs));
            continue;
        }
        let mut copy = None;
        for n in 1..=1000 {
            let candidate = suffixed(item.name(), n, T::MAX_NAME);
            if file.iter().any(|f| same_name(f.name(), &candidate))
                || taken.iter().any(|t| same_name(t, &candidate))
            {
                continue;
            }
            match mine.iter().find(|(_, m)| same_name(m.name(), &candidate)) {
                None => {
                    copy = Some((candidate, false));
                    break;
                }
                Some((_, existing)) if existing.differs_beside_name(item).is_empty() => {
                    copy = Some((candidate, true));
                    break;
                }
                Some(_) => {}
            }
        }
        let (copy_name, copy_exists) = copy.ok_or_else(|| {
            AppError::invalid(format!(
                "\"{}\" has too many imported copies here already. Delete some of them first.",
                short(item.name(), 60)
            ))
        })?;
        taken.push(copy_name.clone());
        out.push((
            Step::Differs {
                id: *id,
                copy_name,
                copy_exists,
            },
            differs,
        ));
    }
    Ok(out)
}

fn preview_items<T: Template>(file: &[T], steps: Vec<(Step, Vec<String>)>) -> Vec<PreviewItem> {
    file.iter()
        .zip(steps)
        .map(|(item, (step, differs))| {
            let (state, copy_name, copy_exists) = match step {
                Step::Add => (ItemState::New, String::new(), false),
                Step::Unchanged => (ItemState::Identical, String::new(), false),
                Step::Differs {
                    copy_name,
                    copy_exists,
                    ..
                } => (ItemState::Different, copy_name, copy_exists),
            };
            PreviewItem {
                name: item.name().to_owned(),
                state,
                differs,
                copy_name,
                copy_exists,
            }
        })
        .collect()
}

async fn preview_on(
    conn: &mut SqliteConnection,
    bundle: &Bundle,
) -> Result<BundlePreview, AppError> {
    let checklists = plan(&stored_checklists(conn).await?, &bundle.checklists)?;
    let library = plan(&stored_library(conn).await?, &bundle.library)?;
    Ok(BundlePreview {
        created_at: bundle.created_at.clone(),
        rfwt_version: bundle.rfwt_version.clone(),
        checklists: preview_items(&bundle.checklists, checklists),
        library: preview_items(&bundle.library, library),
    })
}

/// What importing `bundle` would do: per item, whether it is new, the same
/// or different here, and in which fields. Reads only.
pub async fn preview(pool: &SqlitePool, bundle: &Bundle) -> Result<BundlePreview, AppError> {
    let mut conn = pool.acquire().await?;
    preview_on(&mut conn, bundle).await
}

// Importing --------------------------------------------------------------

async fn insert_checklist(conn: &mut SqliteConnection, c: &Checklist) -> Result<(), AppError> {
    let (id,): (i64,) = sqlx::query_as(
        "INSERT INTO checklist_templates (name, engagement_type) VALUES (?, ?) RETURNING id",
    )
    .bind(&c.name)
    .bind(&c.engagement_type)
    .fetch_one(&mut *conn)
    .await?;
    insert_items(conn, id, &c.items).await
}

async fn insert_items(
    conn: &mut SqliteConnection,
    template_id: i64,
    items: &[TemplateItem],
) -> Result<(), AppError> {
    for (position, item) in items.iter().enumerate() {
        sqlx::query(
            "INSERT INTO checklist_template_items (template_id, position, ref, category, title)
             VALUES (?, ?, ?, ?, ?)",
        )
        .bind(template_id)
        .bind(position as i64 + 1)
        .bind(&item.item_ref)
        .bind(&item.category)
        .bind(&item.title)
        .execute(&mut *conn)
        .await?;
    }
    Ok(())
}

/// The template keeps its row and id; its name, type and items become the
/// file's. Only the template's own rows are written: an engagement's
/// checklist is a copy in another table.
async fn replace_checklist(
    conn: &mut SqliteConnection,
    id: i64,
    c: &Checklist,
) -> Result<(), AppError> {
    sqlx::query("UPDATE checklist_templates SET name = ?, engagement_type = ? WHERE id = ?")
        .bind(&c.name)
        .bind(&c.engagement_type)
        .bind(id)
        .execute(&mut *conn)
        .await?;
    sqlx::query("DELETE FROM checklist_template_items WHERE template_id = ?")
        .bind(id)
        .execute(&mut *conn)
        .await?;
    insert_items(conn, id, &c.items).await
}

async fn insert_entry(conn: &mut SqliteConnection, e: &Entry) -> Result<(), AppError> {
    sqlx::query(
        "INSERT INTO finding_templates
           (title, severity, cvss_vector, description, impact, remediation, refs)
         VALUES (?, ?, ?, ?, ?, ?, ?)",
    )
    .bind(&e.title)
    .bind(&e.severity)
    .bind(&e.cvss_vector)
    .bind(&e.description)
    .bind(&e.impact)
    .bind(&e.remediation)
    .bind(e.references.join("\n"))
    .execute(&mut *conn)
    .await?;
    Ok(())
}

async fn replace_entry(conn: &mut SqliteConnection, id: i64, e: &Entry) -> Result<(), AppError> {
    sqlx::query(
        "UPDATE finding_templates SET title = ?, severity = ?, cvss_vector = ?, description = ?,
                impact = ?, remediation = ?, refs = ?,
                updated_at = strftime('%Y-%m-%d %H:%M', 'now')
         WHERE id = ?",
    )
    .bind(&e.title)
    .bind(&e.severity)
    .bind(&e.cvss_vector)
    .bind(&e.description)
    .bind(&e.impact)
    .bind(&e.remediation)
    .bind(e.references.join("\n"))
    .bind(id)
    .execute(&mut *conn)
    .await?;
    Ok(())
}

/// What to write for one item.
enum Write<'a, T: Clone> {
    Insert(std::borrow::Cow<'a, T>),
    Replace(i64, &'a T),
}

/// The writes `choice` makes of a plan, and their counts.
fn writes<'a, T: Template>(
    file: &'a [T],
    steps: Vec<(Step, Vec<String>)>,
    choice: Choice,
) -> (Vec<Write<'a, T>>, ImportCounts) {
    use std::borrow::Cow;
    let mut counts = ImportCounts::default();
    let mut out = Vec::new();
    for (item, (step, _)) in file.iter().zip(steps) {
        match (step, choice) {
            (Step::Add, _) => {
                counts.added += 1;
                out.push(Write::Insert(Cow::Borrowed(item)));
            }
            (Step::Unchanged, _) => counts.unchanged += 1,
            (Step::Differs { .. }, Choice::KeepMine) => counts.kept += 1,
            (Step::Differs { id, .. }, Choice::TakeFile) => {
                counts.replaced += 1;
                out.push(Write::Replace(id, item));
            }
            // The copy of an earlier import is the file's already.
            (
                Step::Differs {
                    copy_exists: true, ..
                },
                Choice::KeepBoth,
            ) => counts.kept += 1,
            (Step::Differs { copy_name, .. }, Choice::KeepBoth) => {
                counts.copied += 1;
                out.push(Write::Insert(Cow::Owned(item.renamed(copy_name))));
            }
        }
    }
    (out, counts)
}

/// Imports `bundle` in one transaction and records it in the server log with
/// its counts. Adds what is new; does to the items that differ what `choice`
/// says; never deletes a checklist or a library entry; writes nothing of an
/// engagement. An import that changes nothing writes nothing but its line in
/// the log.
pub async fn apply(
    pool: &SqlitePool,
    bundle: &Bundle,
    choice: Choice,
    actor: Actor<'_>,
) -> Result<ImportDone, AppError> {
    let mut tx = pool.begin_with("BEGIN IMMEDIATE").await?;
    let steps = plan(&stored_checklists(&mut tx).await?, &bundle.checklists)?;
    let (checklist_writes, checklists) = writes(&bundle.checklists, steps, choice);
    let steps = plan(&stored_library(&mut tx).await?, &bundle.library)?;
    let (library_writes, library) = writes(&bundle.library, steps, choice);
    for w in checklist_writes {
        match w {
            Write::Insert(c) => insert_checklist(&mut tx, &c).await?,
            Write::Replace(id, c) => replace_checklist(&mut tx, id, c).await?,
        }
    }
    for w in library_writes {
        match w {
            Write::Insert(e) => insert_entry(&mut tx, &e).await?,
            Write::Replace(id, e) => replace_entry(&mut tx, id, e).await?,
        }
    }
    let differed = checklists.replaced
        + checklists.copied
        + checklists.kept
        + library.replaced
        + library.copied
        + library.kept;
    server_log::append(
        &mut tx,
        actor,
        "templates.imported",
        &format!(
            "Imported a template bundle. Checklists: {}. Library entries: {}.{}",
            checklists.sentence(),
            library.sentence(),
            if differed > 0 {
                format!(" Where the file differed: {}.", choice.words())
            } else {
                String::new()
            },
        ),
    )
    .await?;
    tx.commit().await?;
    Ok(ImportDone {
        checklists,
        library,
    })
}

#[cfg(test)]
mod tests;
