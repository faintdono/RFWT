//! Credentials and other loot found during an engagement: account names
//! with passwords, hashes, tokens, keys and cookies.
//!
//! The secret value of an entry is stored only sealed with the secrets key
//! (see [`super::seal`]), so the store exists only where sealing is on:
//! without it every function here that reads or writes an entry refuses with
//! [`MSG_NEEDS_SEALING`], and RFWT is otherwise as it was. What the entry is
//! for, the account name, where it was found, the status and the notes are
//! stored plain, so a list needs no secret.
//!
//! Lists never carry a secret. One secret is read with [`reveal`], which
//! writes who read which entry to the engagement's activity log before it
//! returns the value. Every add, change and removal is logged in the same
//! transaction too. The log names an entry by its kind, account and system,
//! never by its secret. A removed entry does not go to the trash.
//!
//! An attempt to read a secret that is refused because of who asks (a
//! viewer, an API token without the permission, a token of another
//! engagement) is logged too, by [`note_refused`], within a bound so that
//! asking again and again does not fill the log.
//!
//! An entry can name the one piece of evidence or the one operation log
//! entry it was found in. That link is kept on this RFWT only: a handoff
//! file does not carry it yet.
//!
//! The store is the team's own: it travels in handoff files, and the full
//! JSON export lists the entries without their secrets. Nothing written for
//! the client has it.
//! Callers authorize the user or token for the engagement first.

use sqlx::{SqliteConnection, SqlitePool};
use zeroize::Zeroizing;

use super::{AppError, activity, auth, evidence::PLACE as EVIDENCE_PLACE, limit, required, seal};
use crate::model::{
    AssetRef, Credential, CredentialKind, CredentialSource, CredentialSourceKind, CredentialStatus,
    CredentialStore, CurrentUser,
};

const MAX_ENTRIES: i64 = 5_000;
/// Room for a private key in PEM form or a long token.
const MAX_SECRET: usize = 16_000;

/// Why the store is not there, for people and for tools.
pub const MSG_NEEDS_SEALING: &str = "The credential store keeps secrets only sealed, and this \
    RFWT does not seal its secrets. Whoever runs it turns sealing on by starting RFWT with \
    RFWT_SECRETS_KEY_FILE or RFWT_SECRETS_PASSPHRASE set (docs/deployment.md, \"Sealing RFWT's \
    secrets\").";

/// How many of the newest evidence and of the newest log entries the page
/// offers to choose from. Older ones are named by their number.
const SOURCE_CHOICES: i64 = 300;

/// At most this many refused attempts of one person or token are written to
/// the activity log of one engagement in an hour.
pub const REFUSED_PER_HOUR: i64 = 20;
/// How far back in the engagement's log the bound looks. Refusals are the
/// only entries someone without the right to change anything can cause, so
/// this many newer entries by others do not come between them cheaply.
const REFUSED_WINDOW: i64 = 2_000;

const MSG_SOURCE: &str = "Choose the evidence or the log entry from the list, or type \
    \"evidence\" or \"log\" and its number, for example \"evidence 12\".";
const MSG_SOURCE_GONE: &str = "That evidence or log entry is not on this engagement.";

const MSG_KIND: &str = "Kind is password, hash, token, key or other.";
const MSG_STATUS: &str = "Status is unknown, valid, invalid or changed.";

/// Whether this RFWT seals its secrets, which is what the store needs.
pub async fn available(pool: &SqlitePool) -> Result<bool, AppError> {
    Ok(seal::status(pool).await?.is_some())
}

async fn require_sealing(conn: &mut SqliteConnection) -> Result<(), AppError> {
    if seal::is_on(conn).await? {
        Ok(())
    } else {
        Err(AppError::invalid(MSG_NEEDS_SEALING))
    }
}

/// The word for an entry of this kind in a sentence.
fn noun(kind: CredentialKind) -> &'static str {
    match kind {
        CredentialKind::Password => "password",
        CredentialKind::Hash => "hash",
        CredentialKind::Token => "token",
        CredentialKind::Key => "key",
        CredentialKind::Other => "secret",
    }
}

/// How the activity log names an entry: its kind, account and system.
pub fn label(kind: CredentialKind, account: &str, system: &str) -> String {
    if account.is_empty() {
        format!("{} for \"{system}\"", noun(kind))
    } else {
        format!("{} of \"{account}\" for \"{system}\"", noun(kind))
    }
}

/// Every entry without its secret, by kind in the order of
/// [`CredentialKind::ALL`], then by system and account. Refused where
/// sealing is off.
pub async fn list(pool: &SqlitePool, engagement_id: i64) -> Result<Vec<Credential>, AppError> {
    let mut conn = pool.acquire().await?;
    require_sealing(&mut conn).await?;
    entries(&mut conn, engagement_id).await
}

async fn entries(
    conn: &mut SqliteConnection,
    engagement_id: i64,
) -> Result<Vec<Credential>, AppError> {
    type Row = (
        i64,
        String,
        String,
        String,
        Option<i64>,
        Option<String>,
        String,
        String,
        String,
        String,
        String,
        String,
        bool,
    );
    // The secret column is not read here.
    let rows: Vec<Row> = sqlx::query_as(
        "SELECT c.id, c.kind, c.system, c.account, a.id, a.name, c.found, c.status, c.notes,
                c.added_by, c.created_at, c.updated_at, c.origin_instance IS NOT NULL
         FROM credentials c LEFT JOIN assets a ON a.id = c.asset_id
         WHERE c.engagement_id = ?
         ORDER BY c.system COLLATE NOCASE, c.account COLLATE NOCASE, c.id",
    )
    .bind(engagement_id)
    .fetch_all(&mut *conn)
    .await?;
    let mut linked = linked_sources(conn, engagement_id).await?;
    let mut entries = rows
        .into_iter()
        .map(|r| {
            Ok(Credential {
                source: linked.remove(&r.0),
                id: r.0,
                kind: CredentialKind::from_key(&r.1).ok_or(AppError::Internal)?,
                system: r.2,
                account: r.3,
                asset: r.4.zip(r.5).map(|(id, name)| AssetRef { id, name }),
                found: r.6,
                status: CredentialStatus::from_key(&r.7).ok_or(AppError::Internal)?,
                notes: r.8,
                added_by: r.9,
                created_at: r.10,
                updated_at: r.11,
                foreign: r.12,
            })
        })
        .collect::<Result<Vec<_>, AppError>>()?;
    // Stable, so the systems stay in order within a kind.
    entries.sort_by_key(|c| CredentialKind::ALL.iter().position(|k| *k == c.kind));
    Ok(entries)
}

/// The time and the start of the command of a log entry `o`, as its label.
const OPLOG_LABEL: &str =
    "replace(substr(o.at, 1, 16), 'T', ' ') || ' ' || substr(o.command, 1, 80)";

/// A key, then what [`source`] is made from: 0 for evidence or 1 for a log
/// entry, its id and label, and for evidence where a link to it goes.
type SourceRow = (
    i64,
    i64,
    i64,
    String,
    Option<i64>,
    Option<i64>,
    Option<String>,
);

/// The evidence or log entry of a [`SourceRow`], with the page that shows
/// it: for evidence see [`super::evidence::place_href`]; the log filtered
/// to the one entry.
fn source(engagement_id: i64, row: SourceRow) -> (i64, CredentialSource) {
    let (key, which, id, label, finding, item, list) = row;
    let (kind, href) = if which == 0 {
        (
            CredentialSourceKind::Evidence,
            super::evidence::place_href(engagement_id, finding, item, list.as_deref()),
        )
    } else {
        (
            CredentialSourceKind::Oplog,
            format!("/engagements/{engagement_id}/oplog?entry={id}"),
        )
    };
    // One line, whatever the command holds.
    let label = label.split_whitespace().collect::<Vec<_>>().join(" ");
    let source = CredentialSource {
        kind,
        id,
        label,
        href,
    };
    (key, source)
}

/// Where the entries of an engagement were found, by entry.
async fn linked_sources(
    conn: &mut SqliteConnection,
    engagement_id: i64,
) -> Result<std::collections::HashMap<i64, CredentialSource>, AppError> {
    let rows: Vec<SourceRow> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "SELECT c.id, 0, v.id, v.title, {EVIDENCE_PLACE}
         FROM credentials c JOIN evidence v
           ON v.id = c.found_evidence_id AND v.engagement_id = c.engagement_id
         WHERE c.engagement_id = ?1
         UNION ALL
         SELECT c.id, 1, o.id, {OPLOG_LABEL}, NULL, NULL, NULL
         FROM credentials c JOIN oplog_entries o
           ON o.id = c.found_oplog_id AND o.engagement_id = c.engagement_id
         WHERE c.engagement_id = ?1"
    )))
    .bind(engagement_id)
    .fetch_all(conn)
    .await?;
    Ok(rows.into_iter().map(|r| source(engagement_id, r)).collect())
}

/// The newest evidence and log entries of the engagement, to choose from.
async fn source_choices(
    conn: &mut SqliteConnection,
    engagement_id: i64,
) -> Result<Vec<CredentialSource>, AppError> {
    let rows: Vec<SourceRow> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "SELECT * FROM (SELECT 0, 0, v.id, v.title, {EVIDENCE_PLACE}
                        FROM evidence v WHERE v.engagement_id = ?1 ORDER BY v.id DESC LIMIT ?2)
         UNION ALL
         SELECT * FROM (SELECT 0, 1, o.id, {OPLOG_LABEL}, NULL, NULL, NULL
                        FROM oplog_entries o WHERE o.engagement_id = ?1
                        ORDER BY o.id DESC LIMIT ?2)"
    )))
    .bind(engagement_id)
    .bind(SOURCE_CHOICES)
    .fetch_all(conn)
    .await?;
    Ok(rows
        .into_iter()
        .map(|r| source(engagement_id, r).1)
        .collect())
}

/// Reads what a person put in the "Found in" field of the form: empty for
/// no link, else the word `evidence` or `log` and the number of the item.
/// The list the page offers writes the title after that, which is not read.
pub fn chosen_source(text: &str) -> Result<Option<(CredentialSourceKind, i64)>, AppError> {
    let text = text.trim();
    if text.is_empty() {
        return Ok(None);
    }
    let bad = || AppError::invalid(MSG_SOURCE);
    let word_end = text
        .find(|c: char| !c.is_ascii_alphabetic())
        .unwrap_or(text.len());
    let kind = match text[..word_end].to_ascii_lowercase().as_str() {
        "evidence" => CredentialSourceKind::Evidence,
        "log" | "oplog" => CredentialSourceKind::Oplog,
        _ => return Err(bad()),
    };
    let rest = text[word_end..].trim_start_matches([' ', ':', '#']);
    let digits_end = rest
        .find(|c: char| !c.is_ascii_digit())
        .unwrap_or(rest.len());
    let id: i64 = rest[..digits_end].parse().map_err(|_| bad())?;
    Ok(Some((kind, id)))
}

/// How the activity log names the evidence or log entry of this engagement
/// that an entry was found in; refused when it is not on the engagement.
async fn source_name(
    conn: &mut SqliteConnection,
    engagement_id: i64,
    source: (CredentialSourceKind, i64),
) -> Result<String, AppError> {
    let (kind, id) = source;
    let row: Option<(String,)> = match kind {
        CredentialSourceKind::Evidence => {
            sqlx::query_as("SELECT title FROM evidence WHERE id = ? AND engagement_id = ?")
        }
        CredentialSourceKind::Oplog => sqlx::query_as(
            "SELECT replace(substr(at, 1, 16), 'T', ' ') FROM oplog_entries
             WHERE id = ? AND engagement_id = ?",
        ),
    }
    .bind(id)
    .bind(engagement_id)
    .fetch_optional(conn)
    .await?;
    let (name,) = row.ok_or_else(|| AppError::invalid(MSG_SOURCE_GONE))?;
    Ok(match kind {
        CredentialSourceKind::Evidence => format!("the evidence \"{name}\""),
        CredentialSourceKind::Oplog => format!("the log entry of {name}"),
    })
}

/// The two columns a link is stored in.
fn source_columns(source: Option<(CredentialSourceKind, i64)>) -> (Option<i64>, Option<i64>) {
    match source {
        Some((CredentialSourceKind::Evidence, id)) => (Some(id), None),
        Some((CredentialSourceKind::Oplog, id)) => (None, Some(id)),
        None => (None, None),
    }
}

/// What the page shows: whether there is a store here, and if so its
/// entries without their secrets and the assets an entry can name.
pub async fn store(pool: &SqlitePool, engagement_id: i64) -> Result<CredentialStore, AppError> {
    let mut conn = pool.acquire().await?;
    if !seal::is_on(&mut conn).await? {
        return Ok(CredentialStore {
            sealed: false,
            entries: Vec::new(),
            assets: Vec::new(),
            sources: Vec::new(),
        });
    }
    let entries = entries(&mut conn, engagement_id).await?;
    let sources = source_choices(&mut conn, engagement_id).await?;
    drop(conn);
    Ok(CredentialStore {
        sealed: true,
        entries,
        sources,
        assets: super::infrastructure::asset_choices(pool, engagement_id).await?,
    })
}

/// What a person or a tool sends to add an entry. Not `Debug`, so the secret
/// cannot be printed by accident.
#[derive(Clone, Default)]
pub struct NewEntry<'a> {
    pub kind: &'a str,
    pub system: &'a str,
    pub account: &'a str,
    pub secret: &'a str,
    pub found: &'a str,
    /// Empty: unknown.
    pub status: &'a str,
    pub notes: &'a str,
    pub asset_id: Option<i64>,
    /// The evidence or the log entry it was found in.
    pub source: Option<(CredentialSourceKind, i64)>,
}

/// What to change on an entry; `None` leaves a field as it is. Not `Debug`.
#[derive(Clone, Default)]
pub struct Change<'a> {
    pub kind: Option<&'a str>,
    pub system: Option<&'a str>,
    pub account: Option<&'a str>,
    /// A new secret value.
    pub secret: Option<&'a str>,
    pub found: Option<&'a str>,
    pub status: Option<&'a str>,
    pub notes: Option<&'a str>,
    /// `Some(None)` takes the asset off.
    pub asset_id: Option<Option<i64>>,
    /// `Some(None)` takes the link to where it was found off.
    pub source: Option<Option<(CredentialSourceKind, i64)>>,
}

fn kind(key: &str) -> Result<CredentialKind, AppError> {
    CredentialKind::from_key(key.trim()).ok_or_else(|| AppError::invalid(MSG_KIND))
}

fn status(key: &str) -> Result<CredentialStatus, AppError> {
    CredentialStatus::from_key(key.trim()).ok_or_else(|| AppError::invalid(MSG_STATUS))
}

fn one_line(field: &str, text: &str, max: usize) -> Result<String, AppError> {
    let text = text.trim();
    if text.contains(['\n', '\r']) {
        return Err(AppError::invalid(format!("{field} is one line.")));
    }
    limit(field, text, max)
}

fn system(text: &str) -> Result<String, AppError> {
    one_line("System", &required("System", text, 300)?, 300)
}

fn account(text: &str) -> Result<String, AppError> {
    one_line("Account", text, 300)
}

fn found(text: &str) -> Result<String, AppError> {
    limit(
        "Where it was found",
        text.replace("\r\n", "\n").trim(),
        1_000,
    )
}

fn notes(text: &str) -> Result<String, AppError> {
    limit("Notes", text.replace("\r\n", "\n").trim(), 5_000)
}

/// A secret is kept exactly as given: a password can begin or end with a
/// space, and a key in PEM form keeps its line endings and its last line
/// break. The messages never repeat it.
fn secret(text: &str) -> Result<&str, AppError> {
    if text.is_empty() {
        return Err(AppError::invalid("The secret value is required."));
    }
    if text.len() > MAX_SECRET {
        return Err(AppError::invalid("The secret value is too long."));
    }
    Ok(text)
}

/// The name of an asset of this engagement.
async fn asset_name(
    conn: &mut SqliteConnection,
    engagement_id: i64,
    asset_id: i64,
) -> Result<String, AppError> {
    let row: Option<(String,)> =
        sqlx::query_as("SELECT name FROM assets WHERE id = ? AND engagement_id = ?")
            .bind(asset_id)
            .bind(engagement_id)
            .fetch_optional(conn)
            .await?;
    row.map(|(n,)| n)
        .ok_or_else(|| AppError::invalid("That asset is not on this engagement."))
}

/// Seals `plain` for the row `id` and stores it there.
async fn store_secret(conn: &mut SqliteConnection, id: i64, plain: &str) -> Result<(), AppError> {
    let sealed = seal::seal_text_only(conn, seal::CREDENTIAL_SECRET.row(id), plain).await?;
    sqlx::query("UPDATE credentials SET secret = ? WHERE id = ?")
        .bind(sealed)
        .bind(id)
        .execute(conn)
        .await?;
    Ok(())
}

pub async fn add(
    pool: &SqlitePool,
    engagement_id: i64,
    user: &CurrentUser,
    new: NewEntry<'_>,
) -> Result<i64, AppError> {
    let kind = kind(new.kind)?;
    let status = if new.status.trim().is_empty() {
        CredentialStatus::Unknown
    } else {
        status(new.status)?
    };
    let system = system(new.system)?;
    let account = account(new.account)?;
    let found = found(new.found)?;
    let notes = notes(new.notes)?;
    let secret = secret(new.secret)?;

    let mut tx = pool.begin_with("BEGIN IMMEDIATE").await?;
    require_sealing(&mut tx).await?;
    let (count,): (i64,) =
        sqlx::query_as("SELECT COUNT(*) FROM credentials WHERE engagement_id = ?")
            .bind(engagement_id)
            .fetch_one(&mut *tx)
            .await?;
    if count >= MAX_ENTRIES {
        return Err(AppError::invalid("The credential store is full."));
    }
    let on = match new.asset_id {
        Some(asset_id) => Some(asset_name(&mut tx, engagement_id, asset_id).await?),
        None => None,
    };
    let found_in = match new.source {
        Some(source) => Some(source_name(&mut tx, engagement_id, source).await?),
        None => None,
    };
    let (found_evidence, found_oplog) = source_columns(new.source);
    // A sealed value is bound to its row, so the row comes first. Both are
    // in this transaction: no row is committed without its secret.
    let (id,): (i64,) = sqlx::query_as(
        "INSERT INTO credentials (engagement_id, kind, system, account, found, status, notes,
                                  asset_id, added_by, found_evidence_id, found_oplog_id)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) RETURNING id",
    )
    .bind(engagement_id)
    .bind(kind.key())
    .bind(&system)
    .bind(&account)
    .bind(&found)
    .bind(status.key())
    .bind(&notes)
    .bind(new.asset_id)
    .bind(&user.display_name)
    .bind(found_evidence)
    .bind(found_oplog)
    .fetch_one(&mut *tx)
    .await?;
    store_secret(&mut tx, id, secret).await?;
    let mut summary = format!(
        "Added the {} to the credentials, {}",
        label(kind, &account, &system),
        status.label()
    );
    if let Some(on) = on {
        summary.push_str(&format!(", on the asset \"{on}\""));
    }
    if let Some(found_in) = found_in {
        summary.push_str(&format!(", found in {found_in}"));
    }
    activity::append(
        &mut tx,
        engagement_id,
        Some(user.id),
        &user.display_name,
        "credential.added",
        &summary,
    )
    .await?;
    tx.commit().await?;
    Ok(id)
}

/// An entry as stored, with its secret still sealed.
struct Stored {
    kind: CredentialKind,
    system: String,
    account: String,
    found: String,
    status: CredentialStatus,
    notes: String,
    asset_id: Option<i64>,
    source: Option<(CredentialSourceKind, i64)>,
    sealed: Option<String>,
    foreign: bool,
}

/// The entry, when it is on this engagement.
async fn stored(
    conn: &mut SqliteConnection,
    engagement_id: i64,
    entry_id: i64,
) -> Result<Stored, AppError> {
    type Row = (
        String,
        String,
        String,
        String,
        String,
        String,
        Option<i64>,
        Option<String>,
        bool,
        Option<i64>,
        Option<i64>,
    );
    let row: Option<Row> = sqlx::query_as(
        "SELECT kind, system, account, found, status, notes, asset_id, secret,
                origin_instance IS NOT NULL, found_evidence_id, found_oplog_id
         FROM credentials WHERE id = ? AND engagement_id = ?",
    )
    .bind(entry_id)
    .bind(engagement_id)
    .fetch_optional(conn)
    .await?;
    let (k, system, account, found, s, notes, asset_id, sealed, foreign, evidence, oplog) =
        row.ok_or(AppError::NotFound)?;
    let source = evidence
        .map(|id| (CredentialSourceKind::Evidence, id))
        .or(oplog.map(|id| (CredentialSourceKind::Oplog, id)));
    Ok(Stored {
        kind: CredentialKind::from_key(&k).ok_or(AppError::Internal)?,
        system,
        account,
        found,
        status: CredentialStatus::from_key(&s).ok_or(AppError::Internal)?,
        notes,
        asset_id,
        source,
        sealed,
        foreign,
    })
}

/// The entry, when it is on this engagement and this RFWT owns it.
async fn own(
    conn: &mut SqliteConnection,
    engagement_id: i64,
    entry_id: i64,
) -> Result<Stored, AppError> {
    let entry = stored(conn, engagement_id, entry_id).await?;
    if entry.foreign {
        return Err(AppError::invalid(auth::MSG_FOREIGN));
    }
    Ok(entry)
}

/// The secret of an entry, opened.
fn opened(entry_id: i64, entry: &Stored) -> Result<Zeroizing<String>, AppError> {
    let sealed = entry.sealed.as_deref().ok_or(AppError::Internal)?;
    // A plain value is never stored here; one that turned up is not served.
    if !seal::is_sealed(sealed.as_bytes()) {
        return Err(AppError::Internal);
    }
    seal::open_text(seal::CREDENTIAL_SECRET.row(entry_id), sealed)
}

/// Changes an entry. A new status is logged on its own, with the old one;
/// the other changes are logged together, naming what changed. A new secret
/// is logged as that, without either value. Sending what is already stored
/// changes nothing and logs nothing.
pub async fn update(
    pool: &SqlitePool,
    engagement_id: i64,
    user: &CurrentUser,
    entry_id: i64,
    change: Change<'_>,
) -> Result<(), AppError> {
    let mut tx = pool.begin_with("BEGIN IMMEDIATE").await?;
    require_sealing(&mut tx).await?;
    let old = own(&mut tx, engagement_id, entry_id).await?;
    let new_kind = change.kind.map(kind).transpose()?.unwrap_or(old.kind);
    let new_system = match change.system {
        Some(s) => system(s)?,
        None => old.system.clone(),
    };
    let new_account = match change.account {
        Some(a) => account(a)?,
        None => old.account.clone(),
    };
    let new_found = match change.found {
        Some(f) => found(f)?,
        None => old.found.clone(),
    };
    let new_status = change.status.map(status).transpose()?.unwrap_or(old.status);
    let new_notes = match change.notes {
        Some(n) => notes(n)?,
        None => old.notes.clone(),
    };
    let new_asset = change.asset_id.unwrap_or(old.asset_id);
    let new_source = change.source.unwrap_or(old.source);
    let new_secret = match change.secret {
        Some(s) => {
            let s = secret(s)?;
            (opened(entry_id, &old)?.as_str() != s).then_some(s)
        }
        None => None,
    };

    let mut parts = Vec::new();
    if new_kind != old.kind {
        parts.push(format!("kind {} to {}", noun(old.kind), noun(new_kind)));
    }
    if new_system != old.system {
        parts.push(format!("system was \"{}\"", old.system));
    }
    if new_account != old.account {
        parts.push(format!("account was \"{}\"", old.account));
    }
    if new_secret.is_some() {
        parts.push("a new secret value".to_owned());
    }
    if new_asset != old.asset_id {
        parts.push(match new_asset {
            Some(asset_id) => format!(
                "now on the asset \"{}\"",
                asset_name(&mut tx, engagement_id, asset_id).await?
            ),
            None => "no longer on an asset".to_owned(),
        });
    }
    if new_found != old.found {
        parts.push("where it was found".to_owned());
    }
    if new_source != old.source {
        parts.push(match new_source {
            Some(source) => format!(
                "now found in {}",
                source_name(&mut tx, engagement_id, source).await?
            ),
            None => "no longer linked to where it was found".to_owned(),
        });
    }
    if new_notes != old.notes {
        parts.push("notes".to_owned());
    }
    let status_changed = new_status != old.status;
    if parts.is_empty() && !status_changed {
        return Ok(());
    }

    sqlx::query(
        "UPDATE credentials SET kind = ?, system = ?, account = ?, found = ?, status = ?,
                notes = ?, asset_id = ?, found_evidence_id = ?, found_oplog_id = ?,
                updated_at = strftime('%Y-%m-%dT%H:%M:%SZ', 'now')
         WHERE id = ?",
    )
    .bind(new_kind.key())
    .bind(&new_system)
    .bind(&new_account)
    .bind(&new_found)
    .bind(new_status.key())
    .bind(&new_notes)
    .bind(new_asset)
    .bind(source_columns(new_source).0)
    .bind(source_columns(new_source).1)
    .bind(entry_id)
    .execute(&mut *tx)
    .await?;
    if let Some(plain) = new_secret {
        store_secret(&mut tx, entry_id, plain).await?;
    }
    let name = label(new_kind, &new_account, &new_system);
    if status_changed {
        activity::append(
            &mut tx,
            engagement_id,
            Some(user.id),
            &user.display_name,
            "credential.status",
            &format!(
                "Marked the {name} {}, was {}",
                new_status.label(),
                old.status.label()
            ),
        )
        .await?;
    }
    if !parts.is_empty() {
        activity::append(
            &mut tx,
            engagement_id,
            Some(user.id),
            &user.display_name,
            "credential.updated",
            &format!("Changed the {name}: {}", parts.join(", ")),
        )
        .await?;
    }
    tx.commit().await?;
    Ok(())
}

/// How a secret was asked for, for the activity log.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Via {
    /// A person pressed Show on the page.
    Page,
    /// A token read it through the REST API or MCP.
    Api,
}

/// The secret of one entry. Who read which entry is written to the activity
/// log first, and the value is returned only once that entry is committed.
/// Reading changes nothing else, so it also works on a closed engagement and
/// for an entry another RFWT owns.
pub async fn reveal(
    pool: &SqlitePool,
    engagement_id: i64,
    user: &CurrentUser,
    entry_id: i64,
    via: Via,
) -> Result<Zeroizing<String>, AppError> {
    let mut tx = pool.begin_with("BEGIN IMMEDIATE").await?;
    require_sealing(&mut tx).await?;
    let entry = stored(&mut tx, engagement_id, entry_id).await?;
    let plain = opened(entry_id, &entry)?;
    let name = label(entry.kind, &entry.account, &entry.system);
    activity::append(
        &mut tx,
        engagement_id,
        Some(user.id),
        &user.display_name,
        "credential.revealed",
        &match via {
            Via::Page => format!("Showed the secret value of the {name}"),
            Via::Api => format!("Read the secret value of the {name} through the API"),
        },
    )
    .await?;
    tx.commit().await?;
    Ok(plain)
}

/// Why a secret was not given to the one who asked.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal {
    /// A member whose role only reads.
    Viewer,
    /// An API token that was not given the permission to read secrets.
    TokenWithoutPermission,
    /// An API token that is for another engagement.
    TokenOfAnotherEngagement,
}

/// Writes to the engagement's activity log that `actor` asked for the
/// secret of an entry and was refused: who, which entry by its label, and
/// why. Never the secret, which is not opened here.
///
/// Nothing is written when the entry is not on this engagement, so the
/// numbers someone tries cannot fill the log; the caller answers the same
/// either way, so this tells the one who asked nothing. Nothing is written
/// where there is no store.
///
/// The bound: the same person or token being refused the same entry for the
/// same reason is written once a minute, and one person or token gets at
/// most [`REFUSED_PER_HOUR`] such entries an hour in one engagement. What
/// is over the bound is dropped, not queued. Returns whether an entry was
/// written.
pub async fn note_refused(
    pool: &SqlitePool,
    engagement_id: i64,
    actor: &CurrentUser,
    entry_id: i64,
    why: Refusal,
) -> Result<bool, AppError> {
    let mut tx = pool.begin_with("BEGIN IMMEDIATE").await?;
    if !seal::is_on(&mut tx).await? {
        return Ok(false);
    }
    let entry = match stored(&mut tx, engagement_id, entry_id).await {
        Ok(entry) => entry,
        Err(AppError::NotFound) => return Ok(false),
        Err(e) => return Err(e),
    };
    let summary = format!(
        "Was refused the secret value of the {}: {}",
        label(entry.kind, &entry.account, &entry.system),
        match why {
            Refusal::Viewer => "a viewer cannot read secrets",
            Refusal::TokenWithoutPermission =>
                "this API token was not given the permission to read secrets",
            Refusal::TokenOfAnotherEngagement => "this API token is for another engagement",
        }
    );
    let (this_hour, this_minute): (i64, i64) = sqlx::query_as(
        "SELECT COUNT(*),
                COALESCE(SUM(summary = ?1
                             AND at >= strftime('%Y-%m-%dT%H:%M:%SZ', 'now', '-1 minute')), 0)
         FROM (SELECT user_id, actor, action, summary, at FROM activity
               WHERE engagement_id = ?2 ORDER BY id DESC LIMIT ?3)
         WHERE action = 'credential.refused' AND user_id IS ?4 AND actor = ?5
           AND at >= strftime('%Y-%m-%dT%H:%M:%SZ', 'now', '-1 hour')",
    )
    .bind(&summary)
    .bind(engagement_id)
    .bind(REFUSED_WINDOW)
    .bind(actor.id)
    .bind(&actor.display_name)
    .fetch_one(&mut *tx)
    .await?;
    if this_minute > 0 || this_hour >= REFUSED_PER_HOUR {
        return Ok(false);
    }
    activity::append(
        &mut tx,
        engagement_id,
        Some(actor.id),
        &actor.display_name,
        "credential.refused",
        &summary,
    )
    .await?;
    tx.commit().await?;
    Ok(true)
}

/// Removes the entry and its secret. Nothing of it goes to the trash; the
/// activity log keeps that it was there, without the secret.
pub async fn delete(
    pool: &SqlitePool,
    engagement_id: i64,
    user: &CurrentUser,
    entry_id: i64,
) -> Result<(), AppError> {
    let mut tx = pool.begin_with("BEGIN IMMEDIATE").await?;
    let old = own(&mut tx, engagement_id, entry_id).await?;
    sqlx::query("DELETE FROM credentials WHERE id = ? AND engagement_id = ?")
        .bind(entry_id)
        .bind(engagement_id)
        .execute(&mut *tx)
        .await?;
    activity::append(
        &mut tx,
        engagement_id,
        Some(user.id),
        &user.display_name,
        "credential.deleted",
        &format!(
            "Removed the {} from the credentials, last {}",
            label(old.kind, &old.account, &old.system),
            old.status.label()
        ),
    )
    .await?;
    tx.commit().await?;
    Ok(())
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::backend::seal::KeySource;

    /// Turns sealing on for `pool` with a key of its own.
    pub(crate) async fn seal_on(pool: &SqlitePool, byte: u8) {
        seal::start(pool, Some(&KeySource::Key(Zeroizing::new([byte; 32]))))
            .await
            .unwrap();
    }

    /// A migrated database with a person, two engagements and an asset on
    /// each. Sealing is off.
    async fn plain() -> (SqlitePool, CurrentUser) {
        let pool = SqlitePool::connect("sqlite::memory:").await.unwrap();
        sqlx::migrate!("./migrations").run(&pool).await.unwrap();
        for sql in [
            "INSERT INTO users (username, display_name, password_hash) VALUES ('a', 'A', 'x')",
            "INSERT INTO engagements (name, client, kind, starts_on, ends_on, status)
             VALUES ('E', 'C', 'K', '2026-01-01', '2026-01-02', 'active')",
            "INSERT INTO engagements (name, client, kind, starts_on, ends_on, status)
             VALUES ('Other', 'C', 'K', '2026-01-01', '2026-01-02', 'active')",
            "INSERT INTO assets (engagement_id, name, kind, added_by) VALUES (1, 'DC01', 'host', 'A')",
            "INSERT INTO assets (engagement_id, name, kind, added_by) VALUES (2, 'Elsewhere', 'host', 'A')",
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

    async fn setup() -> (SqlitePool, CurrentUser) {
        let (pool, user) = plain().await;
        seal_on(&pool, 41).await;
        (pool, user)
    }

    const SECRET: &str = "Zz-Hunter2-!canary";

    fn entry<'a>(kind: &'a str, system: &'a str, account: &'a str) -> NewEntry<'a> {
        NewEntry {
            kind,
            system,
            account,
            secret: SECRET,
            ..NewEntry::default()
        }
    }

    async fn log(pool: &SqlitePool) -> Vec<(String, String)> {
        sqlx::query_as("SELECT action, summary FROM activity WHERE engagement_id = 1 ORDER BY id")
            .fetch_all(pool)
            .await
            .unwrap()
    }

    /// Every text and blob value of every table, as one string: what someone
    /// with a copy of the database reads.
    pub(crate) async fn whole_database(pool: &SqlitePool) -> String {
        let tables: Vec<(String,)> = sqlx::query_as(
            "SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%'",
        )
        .fetch_all(pool)
        .await
        .unwrap();
        let mut all = String::new();
        for (table,) in tables {
            let columns: Vec<(String,)> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
                "SELECT name FROM pragma_table_info('{table}')"
            )))
            .fetch_all(pool)
            .await
            .unwrap();
            for (column,) in columns {
                let values: Vec<(Option<Vec<u8>>,)> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
                    "SELECT CAST(\"{column}\" AS BLOB) FROM \"{table}\""
                )))
                .fetch_all(pool)
                .await
                .unwrap();
                for (value,) in values {
                    all.push_str(&String::from_utf8_lossy(&value.unwrap_or_default()));
                    all.push('\n');
                }
            }
        }
        all
    }

    #[tokio::test]
    async fn without_sealing_there_is_no_store_and_nothing_is_written() {
        let (pool, user) = plain().await;
        let shown = store(&pool, 1).await.unwrap();
        assert!(!shown.sealed && shown.entries.is_empty() && shown.assets.is_empty());
        let needs: Result<(), AppError> = Err(AppError::invalid(MSG_NEEDS_SEALING));
        assert_eq!(list(&pool, 1).await, needs.clone().map(|()| Vec::new()));
        assert_eq!(
            add(&pool, 1, &user, entry("password", "dc01", "svc")).await,
            needs.clone().map(|()| 0)
        );
        let set = Change {
            status: Some("valid"),
            ..Change::default()
        };
        assert_eq!(update(&pool, 1, &user, 1, set).await, needs.clone());
        assert!(reveal(&pool, 1, &user, 1, Via::Page).await.is_err());
        // The message says what to do and where it is written up.
        assert!(MSG_NEEDS_SEALING.contains(seal::KEY_FILE_SETTING));
        assert!(MSG_NEEDS_SEALING.contains("docs/deployment.md"));
        let (rows, logged): (i64, i64) = sqlx::query_as(
            "SELECT (SELECT COUNT(*) FROM credentials), (SELECT COUNT(*) FROM activity)",
        )
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!((rows, logged), (0, 0));
        assert!(!whole_database(&pool).await.contains(SECRET));
    }

    #[tokio::test]
    async fn the_database_refuses_a_plain_secret() {
        let (pool, _) = setup().await;
        let stored = sqlx::query(
            "INSERT INTO credentials (engagement_id, kind, system, secret, added_by)
             VALUES (1, 'password', 'dc01', 'hunter2', 'A')",
        )
        .execute(&pool)
        .await;
        assert!(stored.is_err(), "a plain secret was stored");
        // Sealing with sealing off refuses instead of passing the value on.
        let (off, _) = plain().await;
        let mut conn = off.acquire().await.unwrap();
        assert!(
            seal::seal_text_only(&mut conn, seal::CREDENTIAL_SECRET.row(1), "hunter2")
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn the_secret_is_stored_sealed_and_lists_do_not_have_it() {
        let (pool, user) = setup().await;
        let id = add(
            &pool,
            1,
            &user,
            NewEntry {
                found: "in a script on the file share",
                notes: "domain admin",
                asset_id: Some(1),
                ..entry("password", "dc01.corp.test", "svc_backup")
            },
        )
        .await
        .unwrap();
        add(&pool, 1, &user, entry("token", "jira", ""))
            .await
            .unwrap();
        add(&pool, 1, &user, entry("password", "Alpha", "root"))
            .await
            .unwrap();

        // Nothing in the database holds the secret as it was given.
        let (stored,): (String,) = sqlx::query_as("SELECT secret FROM credentials WHERE id = ?")
            .bind(id)
            .fetch_one(&pool)
            .await
            .unwrap();
        assert!(seal::is_sealed(stored.as_bytes()));
        assert!(!whole_database(&pool).await.contains(SECRET));

        // The list has everything else, by kind, then by system.
        let shown = store(&pool, 1).await.unwrap();
        assert!(shown.sealed);
        assert_eq!(shown.assets.len(), 1);
        let names: Vec<&str> = shown.entries.iter().map(|c| c.system.as_str()).collect();
        assert_eq!(names, ["Alpha", "dc01.corp.test", "jira"]);
        let first = &shown.entries[1];
        assert_eq!(first.account, "svc_backup");
        assert_eq!(first.status, CredentialStatus::Unknown);
        assert_eq!(first.found, "in a script on the file share");
        assert_eq!(first.asset.as_ref().unwrap().name, "DC01");
        assert!(!first.foreign && first.added_by == "A");
        let as_json = serde_json::to_string(&shown).unwrap();
        assert!(!as_json.contains(SECRET) && !as_json.contains("sealed:v1"));
        // Another engagement sees none of it.
        assert!(list(&pool, 2).await.unwrap().is_empty());

        // Shown on request, exactly as it was given.
        let secret = reveal(&pool, 1, &user, id, Via::Page).await.unwrap();
        assert_eq!(secret.as_str(), SECRET);
    }

    #[tokio::test]
    async fn every_add_change_reveal_and_removal_is_logged_without_the_secret() {
        let (pool, user) = setup().await;
        let id = add(&pool, 1, &user, entry("password", "dc01", "svc_backup"))
            .await
            .unwrap();
        reveal(&pool, 1, &user, id, Via::Page).await.unwrap();
        reveal(&pool, 1, &user, id, Via::Api).await.unwrap();
        update(
            &pool,
            1,
            &user,
            id,
            Change {
                status: Some("valid"),
                ..Change::default()
            },
        )
        .await
        .unwrap();
        update(
            &pool,
            1,
            &user,
            id,
            Change {
                secret: Some("Zz-another-!canary"),
                notes: Some("rotated by us"),
                ..Change::default()
            },
        )
        .await
        .unwrap();
        // The same again changes nothing and logs nothing.
        update(
            &pool,
            1,
            &user,
            id,
            Change {
                status: Some("valid"),
                secret: Some("Zz-another-!canary"),
                ..Change::default()
            },
        )
        .await
        .unwrap();
        assert_eq!(
            reveal(&pool, 1, &user, id, Via::Page)
                .await
                .unwrap()
                .as_str(),
            "Zz-another-!canary"
        );
        delete(&pool, 1, &user, id).await.unwrap();

        let log = log(&pool).await;
        let pairs: Vec<(&str, &str)> = log.iter().map(|(a, s)| (a.as_str(), s.as_str())).collect();
        assert_eq!(
            pairs,
            [
                (
                    "credential.added",
                    "Added the password of \"svc_backup\" for \"dc01\" to the credentials, Not tried"
                ),
                (
                    "credential.revealed",
                    "Showed the secret value of the password of \"svc_backup\" for \"dc01\""
                ),
                (
                    "credential.revealed",
                    "Read the secret value of the password of \"svc_backup\" for \"dc01\" through the API"
                ),
                (
                    "credential.status",
                    "Marked the password of \"svc_backup\" for \"dc01\" Valid, was Not tried"
                ),
                (
                    "credential.updated",
                    "Changed the password of \"svc_backup\" for \"dc01\": a new secret value, notes"
                ),
                (
                    "credential.revealed",
                    "Showed the secret value of the password of \"svc_backup\" for \"dc01\""
                ),
                (
                    "credential.deleted",
                    "Removed the password of \"svc_backup\" for \"dc01\" from the credentials, last Valid"
                ),
            ]
        );
        // Gone, with no copy in the trash, and neither secret anywhere.
        assert!(list(&pool, 1).await.unwrap().is_empty());
        let (trash,): (i64,) = sqlx::query_as("SELECT COUNT(*) FROM deleted_items")
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(trash, 0);
        let all = whole_database(&pool).await;
        assert!(!all.contains(SECRET) && !all.contains("Zz-another-!canary"));
    }

    #[tokio::test]
    async fn a_sealed_secret_moved_to_another_entry_does_not_open() {
        let (pool, user) = setup().await;
        let first = add(&pool, 1, &user, entry("password", "dc01", "admin"))
            .await
            .unwrap();
        let second = add(
            &pool,
            1,
            &user,
            NewEntry {
                secret: "Zz-low-value",
                ..entry("password", "wiki", "guest")
            },
        )
        .await
        .unwrap();
        // Someone who can write the database copies the admin's sealed
        // secret onto an entry they are allowed to read.
        sqlx::query(
            "UPDATE credentials SET secret = (SELECT secret FROM credentials WHERE id = ?)
             WHERE id = ?",
        )
        .bind(first)
        .bind(second)
        .execute(&pool)
        .await
        .unwrap();
        assert_eq!(
            reveal(&pool, 1, &user, second, Via::Page).await,
            Err(AppError::Internal)
        );
        // A refused reveal is not logged as one.
        assert_eq!(
            log(&pool)
                .await
                .iter()
                .filter(|(a, _)| a == "credential.revealed")
                .count(),
            0
        );
        assert_eq!(
            reveal(&pool, 1, &user, first, Via::Page)
                .await
                .unwrap()
                .as_str(),
            SECRET
        );
    }

    #[tokio::test]
    async fn bad_input_other_engagements_and_foreign_entries_are_refused() {
        let (pool, user) = setup().await;
        for bad in [
            entry("certificate", "x", ""),
            entry("password", "  ", "a"),
            entry("password", "a\nb", "a"),
            NewEntry {
                secret: "",
                ..entry("password", "x", "a")
            },
            NewEntry {
                status: "maybe",
                ..entry("password", "x", "a")
            },
            // An asset of another engagement.
            NewEntry {
                asset_id: Some(2),
                ..entry("password", "x", "a")
            },
        ] {
            assert!(add(&pool, 1, &user, bad).await.is_err());
        }
        let long = "s".repeat(MAX_SECRET + 1);
        let too_long = add(
            &pool,
            1,
            &user,
            NewEntry {
                secret: &long,
                ..entry("key", "x", "")
            },
        )
        .await
        .unwrap_err();
        // A refusal never repeats the secret.
        assert!(!too_long.to_string().contains("sss"));

        let id = add(&pool, 1, &user, entry("hash", "dc01", "krbtgt"))
            .await
            .unwrap();
        let valid = || Change {
            status: Some("valid"),
            ..Change::default()
        };
        // Through another engagement the entry is not there.
        assert_eq!(
            update(&pool, 2, &user, id, valid()).await,
            Err(AppError::NotFound)
        );
        assert_eq!(
            reveal(&pool, 2, &user, id, Via::Page).await,
            Err(AppError::NotFound)
        );
        assert_eq!(delete(&pool, 2, &user, id).await, Err(AppError::NotFound));

        // An entry of another RFWT is read-only here, and can still be read.
        sqlx::query("UPDATE credentials SET origin_instance = 'another' WHERE id = ?")
            .bind(id)
            .execute(&pool)
            .await
            .unwrap();
        assert!(update(&pool, 1, &user, id, valid()).await.is_err());
        assert!(delete(&pool, 1, &user, id).await.is_err());
        let listed = list(&pool, 1).await.unwrap();
        assert!(listed[0].foreign && listed[0].status == CredentialStatus::Unknown);
        assert_eq!(
            reveal(&pool, 1, &user, id, Via::Page)
                .await
                .unwrap()
                .as_str(),
            SECRET
        );
    }

    /// A private key in PEM form, with the line endings of a file made on
    /// Windows, a blank line and a last line break.
    const PEM: &str = "-----BEGIN OPENSSH PRIVATE KEY-----\r\nb3BlbnNzaC1rZXktdjEA\r\n\r\nZz-canary-line\r\n-----END OPENSSH PRIVATE KEY-----\r\n";

    #[tokio::test]
    async fn a_multi_line_secret_comes_back_byte_for_byte() {
        let (pool, user) = setup().await;
        for given in [
            PEM,
            "one\ntwo\n",
            "one\ntwo\n\n",
            "\n leading line break and spaces \n",
            "mixed\r\nendings\nand a lone\rreturn",
            "tab\there ",
        ] {
            let id = add(
                &pool,
                1,
                &user,
                NewEntry {
                    secret: given,
                    ..entry("key", "bastion", "deploy")
                },
            )
            .await
            .unwrap();
            let back = reveal(&pool, 1, &user, id, Via::Page).await.unwrap();
            assert_eq!(back.as_bytes(), given.as_bytes());
        }
        // Replacing a secret keeps the new one as exactly.
        let id = add(&pool, 1, &user, entry("key", "bastion", "root"))
            .await
            .unwrap();
        update(
            &pool,
            1,
            &user,
            id,
            Change {
                secret: Some(PEM),
                ..Change::default()
            },
        )
        .await
        .unwrap();
        let back = reveal(&pool, 1, &user, id, Via::Page).await.unwrap();
        assert_eq!(back.as_bytes(), PEM.as_bytes());
        // A value that differs only in its last line break is a new value.
        update(
            &pool,
            1,
            &user,
            id,
            Change {
                secret: Some(PEM.trim_end()),
                ..Change::default()
            },
        )
        .await
        .unwrap();
        let back = reveal(&pool, 1, &user, id, Via::Page).await.unwrap();
        assert_eq!(back.as_bytes(), PEM.trim_end().as_bytes());
        let all = whole_database(&pool).await;
        assert!(!all.contains("Zz-canary-line") && !all.contains("b3BlbnNzaC1rZXktdjEA"));
    }

    /// Evidence and a log entry on engagement 1, and one of each on
    /// engagement 2: `(evidence, log, evidence elsewhere, log elsewhere)`.
    async fn places(pool: &SqlitePool) -> (i64, i64, i64, i64) {
        let mut ids = Vec::new();
        for sql in [
            "INSERT INTO evidence (engagement_id, kind, title, body, sha256, created_by)
             VALUES (1, 'output', 'secretsdump of DC01', 'x', 'x', 1) RETURNING id",
            "INSERT INTO oplog_entries (engagement_id, at, operator, command)
             VALUES (1, '2026-03-04T05:06:07Z', 'A', 'cat\n /etc/backup.conf') RETURNING id",
            "INSERT INTO evidence (engagement_id, kind, title, body, sha256, created_by)
             VALUES (2, 'output', 'elsewhere', 'x', 'x', 1) RETURNING id",
            "INSERT INTO oplog_entries (engagement_id, at, operator, command)
             VALUES (2, '2026-03-04T05:06:07Z', 'A', 'id') RETURNING id",
        ] {
            let (id,): (i64,) = sqlx::query_as(sql).fetch_one(pool).await.unwrap();
            ids.push(id);
        }
        (ids[0], ids[1], ids[2], ids[3])
    }

    #[test]
    fn the_found_in_field_reads_a_word_and_a_number() {
        use CredentialSourceKind::{Evidence, Oplog};
        for (text, want) in [
            ("", None),
            ("   ", None),
            ("evidence 12", Some((Evidence, 12))),
            ("Evidence #12", Some((Evidence, 12))),
            ("evidence:12", Some((Evidence, 12))),
            (
                "evidence 12 \u{00b7} secretsdump of DC01",
                Some((Evidence, 12)),
            ),
            (
                "log 7 \u{00b7} 2026-03-04 05:06 cat /etc/backup.conf",
                Some((Oplog, 7)),
            ),
            ("oplog 7", Some((Oplog, 7))),
        ] {
            assert_eq!(chosen_source(text).unwrap(), want, "{text:?}");
        }
        for bad in [
            "12",
            "finding 3",
            "evidence",
            "evidence twelve",
            "log -4",
            "evidence 99999999999999999999",
        ] {
            assert!(chosen_source(bad).is_err(), "{bad:?}");
        }
        // What the list offers is what is read back.
        let offered = CredentialSource {
            kind: Oplog,
            id: 7,
            label: "2026-03-04 05:06 cat /etc/backup.conf".into(),
            href: String::new(),
        };
        assert_eq!(chosen_source(&offered.choice()).unwrap(), Some((Oplog, 7)));
    }

    #[tokio::test]
    async fn an_entry_links_to_the_evidence_or_the_log_entry_it_was_found_in() {
        let (pool, user) = setup().await;
        let (evidence, log, evidence_elsewhere, log_elsewhere) = places(&pool).await;
        let source_of = async |id: i64| {
            list(&pool, 1)
                .await
                .unwrap()
                .into_iter()
                .find(|c| c.id == id)
                .unwrap()
                .source
        };
        // Evidence or a log entry of another engagement, or none at all, is refused.
        for bad in [
            (CredentialSourceKind::Evidence, evidence_elsewhere),
            (CredentialSourceKind::Oplog, log_elsewhere),
            (CredentialSourceKind::Evidence, 999),
        ] {
            let refused = add(
                &pool,
                1,
                &user,
                NewEntry {
                    source: Some(bad),
                    ..entry("password", "dc01", "svc")
                },
            )
            .await;
            assert_eq!(refused, Err(AppError::invalid(MSG_SOURCE_GONE)), "{bad:?}");
        }
        let id = add(
            &pool,
            1,
            &user,
            NewEntry {
                source: Some((CredentialSourceKind::Evidence, evidence)),
                ..entry("hash", "dc01", "krbtgt")
            },
        )
        .await
        .unwrap();
        let shown = source_of(id).await.unwrap();
        assert_eq!(shown.kind, CredentialSourceKind::Evidence);
        assert_eq!(
            (shown.id, shown.label.as_str()),
            (evidence, "secretsdump of DC01")
        );
        // Linked to nothing yet, so it is on the Unsorted page.
        assert_eq!(shown.href, "/engagements/1/unsorted");
        sqlx::query(
            "INSERT INTO findings (id, engagement_id, title, severity, created_by)
             VALUES (5, 1, 'DCSync', 'high', 1)",
        )
        .execute(&pool)
        .await
        .unwrap();
        sqlx::query("INSERT INTO evidence_links (evidence_id, finding_id) VALUES (?, 5)")
            .bind(evidence)
            .execute(&pool)
            .await
            .unwrap();
        assert_eq!(
            source_of(id).await.unwrap().href,
            "/engagements/1/findings/5"
        );
        // The page is offered both to choose from.
        let offered = store(&pool, 1).await.unwrap().sources;
        let kinds: Vec<_> = offered.iter().map(|s| (s.kind, s.id)).collect();
        assert_eq!(
            kinds,
            [
                (CredentialSourceKind::Evidence, evidence),
                (CredentialSourceKind::Oplog, log)
            ]
        );
        assert!(
            store(&pool, 2)
                .await
                .unwrap()
                .sources
                .iter()
                .all(|s| s.id != evidence)
        );

        // Changed to the log entry, to one elsewhere (refused), and taken off.
        let to = |source| Change {
            source: Some(source),
            ..Change::default()
        };
        update(
            &pool,
            1,
            &user,
            id,
            to(Some((CredentialSourceKind::Oplog, log))),
        )
        .await
        .unwrap();
        let shown = source_of(id).await.unwrap();
        assert_eq!(shown.kind, CredentialSourceKind::Oplog);
        assert_eq!(shown.label, "2026-03-04 05:06 cat /etc/backup.conf");
        assert_eq!(shown.href, format!("/engagements/1/oplog?entry={log}"));
        assert_eq!(
            update(
                &pool,
                1,
                &user,
                id,
                to(Some((CredentialSourceKind::Oplog, log_elsewhere)))
            )
            .await,
            Err(AppError::invalid(MSG_SOURCE_GONE))
        );
        assert_eq!(source_of(id).await.unwrap().id, log);
        // A change that does not name the link leaves it.
        update(
            &pool,
            1,
            &user,
            id,
            Change {
                notes: Some("tried"),
                ..Change::default()
            },
        )
        .await
        .unwrap();
        assert_eq!(source_of(id).await.unwrap().id, log);

        // The log entry is deleted: the link goes, the entry stays.
        sqlx::query("DELETE FROM oplog_entries WHERE id = ?")
            .bind(log)
            .execute(&pool)
            .await
            .unwrap();
        assert_eq!(source_of(id).await, None);
        // The same for evidence, which goes to the trash.
        update(
            &pool,
            1,
            &user,
            id,
            to(Some((CredentialSourceKind::Evidence, evidence))),
        )
        .await
        .unwrap();
        assert!(source_of(id).await.is_some());
        sqlx::query("DELETE FROM evidence WHERE id = ?")
            .bind(evidence)
            .execute(&pool)
            .await
            .unwrap();
        assert_eq!(source_of(id).await, None);
        assert_eq!(
            reveal(&pool, 1, &user, id, Via::Page)
                .await
                .unwrap()
                .as_str(),
            SECRET
        );
        update(&pool, 1, &user, id, to(None)).await.unwrap();

        let summaries: Vec<String> = log_of(&pool).await;
        assert_eq!(
            summaries,
            [
                "Added the hash of \"krbtgt\" for \"dc01\" to the credentials, Not tried, found in the evidence \"secretsdump of DC01\"",
                "Changed the hash of \"krbtgt\" for \"dc01\": now found in the log entry of 2026-03-04 05:06",
                "Changed the hash of \"krbtgt\" for \"dc01\": notes",
                "Changed the hash of \"krbtgt\" for \"dc01\": now found in the evidence \"secretsdump of DC01\"",
                "Showed the secret value of the hash of \"krbtgt\" for \"dc01\"",
            ]
        );
    }

    async fn log_of(pool: &SqlitePool) -> Vec<String> {
        log(pool)
            .await
            .into_iter()
            .map(|(_, summary)| summary)
            .collect()
    }

    #[tokio::test]
    async fn a_refused_reveal_is_logged_once_a_minute_and_within_a_bound() {
        let (pool, user) = setup().await;
        let vera = CurrentUser {
            id: 1,
            username: "vera".into(),
            display_name: "Vera".into(),
            is_admin: false,
        };
        let id = add(&pool, 1, &user, entry("password", "dc01", "svc_backup"))
            .await
            .unwrap();
        let refused = async |who: &CurrentUser, entry: i64, why| {
            note_refused(&pool, 1, who, entry, why).await.unwrap()
        };
        assert!(refused(&vera, id, Refusal::Viewer).await);
        // Asking again at once adds nothing.
        for _ in 0..5 {
            assert!(!refused(&vera, id, Refusal::Viewer).await);
        }
        // Someone else, and another reason, are their own entries.
        let token = CurrentUser {
            id: 1,
            username: "api-token-3".into(),
            display_name: "ci (API)".into(),
            is_admin: false,
        };
        assert!(refused(&token, id, Refusal::TokenWithoutPermission).await);
        assert!(refused(&token, id, Refusal::TokenOfAnotherEngagement).await);
        // An entry that is not there, or is on another engagement, writes
        // nothing: the numbers someone tries do not fill the log.
        for missing in 500..600 {
            assert!(!refused(&vera, missing, Refusal::Viewer).await);
        }
        assert!(
            !note_refused(&pool, 2, &vera, id, Refusal::Viewer)
                .await
                .unwrap()
        );
        assert_eq!(
            log(&pool).await[1..],
            [
                (
                    "credential.refused".to_owned(),
                    "Was refused the secret value of the password of \"svc_backup\" for \"dc01\": a viewer cannot read secrets".to_owned()
                ),
                (
                    "credential.refused".to_owned(),
                    "Was refused the secret value of the password of \"svc_backup\" for \"dc01\": this API token was not given the permission to read secrets".to_owned()
                ),
                (
                    "credential.refused".to_owned(),
                    "Was refused the secret value of the password of \"svc_backup\" for \"dc01\": this API token is for another engagement".to_owned()
                ),
            ]
        );
        let actors: Vec<(String,)> = sqlx::query_as(
            "SELECT actor FROM activity WHERE action = 'credential.refused' ORDER BY id",
        )
        .fetch_all(&pool)
        .await
        .unwrap();
        assert_eq!(
            actors.iter().map(|a| a.0.as_str()).collect::<Vec<_>>(),
            ["Vera", "ci (API)", "ci (API)"]
        );

        // Many entries, each asked for once: one person stops at the bound.
        for n in 0..(REFUSED_PER_HOUR + 15) {
            let system = format!("host{n}");
            let other = add(&pool, 1, &user, entry("password", &system, "root"))
                .await
                .unwrap();
            refused(&vera, other, Refusal::Viewer).await;
        }
        let by = async |actor: &str| {
            let (n,): (i64,) = sqlx::query_as(
                "SELECT COUNT(*) FROM activity WHERE action = 'credential.refused' AND actor = ?",
            )
            .bind(actor)
            .fetch_one(&pool)
            .await
            .unwrap();
            n
        };
        assert_eq!(by("Vera").await, REFUSED_PER_HOUR);
        // The bound is each person's own.
        assert_eq!(by("ci (API)").await, 2);
        // An hour later the same refusal is written again.
        sqlx::query("DROP TRIGGER activity_is_append_only_update")
            .execute(&pool)
            .await
            .unwrap();
        sqlx::query("UPDATE activity SET at = '2020-01-01T00:00:00Z'")
            .execute(&pool)
            .await
            .unwrap();
        assert!(refused(&vera, id, Refusal::Viewer).await);
        // Nothing of any of this is a reveal, and no secret is in the log.
        assert!(
            log(&pool)
                .await
                .iter()
                .all(|(a, _)| a != "credential.revealed")
        );
        assert!(!whole_database(&pool).await.contains(SECRET));

        // Where there is no store nothing is written.
        let (off, user) = plain().await;
        assert!(
            !note_refused(&off, 1, &user, 1, Refusal::Viewer)
                .await
                .unwrap()
        );
    }
}
