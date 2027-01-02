//! Writing a verified package into this instance.
//!
//! Three cases, one set of rules:
//!
//! - an issue package creating a new field workspace ([`import_issue`]);
//! - a later issue package updating that field copy ([`apply`]);
//! - a return package from a field copy, into the PM's RFWT ([`apply`]).
//!
//! Rows keep their UUIDs everywhere. Each piece of tester content (findings,
//! evidence, evidence links, checklist comments, operation log) has an owner:
//! the instance that created it, stored as `origin_instance` when it is not
//! this one. A package changes a row only if the package's signer owns it,
//! and a signer leaving out a row it owns deletes it (packages are full
//! snapshots, so no tombstones are needed). Rows this instance owns are never
//! changed by a package. Everything else follows the design doc (5.6):
//! engagement details, team, custom fields, library, checklist structure and
//! the PM's review come only from the PM's RFWT; checklist status and notes
//! go to the most recent change.

use std::{
    borrow::Cow,
    collections::{BTreeSet, HashMap, HashSet},
    fmt,
    path::{Path, PathBuf},
};

use sqlx::{SqliteConnection, SqlitePool};

use super::{Kind, Opened, PackageError, disk, history, pairing};
use crate::backend::{activity, files, identity, server_log};

/// Not a password hash: no password ever verifies against it.
pub const NO_PASSWORD: &str = "!";

/// What [`import_issue`] created.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Imported {
    pub engagement_id: i64,
    /// The pentester this workspace belongs to. Their account has no
    /// password yet; see [`crate::backend::auth::activate_local_account`].
    pub user_id: i64,
    pub username: String,
    pub changes: Changes,
}

/// Why a file from a retired field copy is refused (see [`pairing::retired`]).
pub const MSG_RETIRED: &str = "this file comes from a field copy that was replaced: a newer \
    handoff file was made for the same person, so files from the old copy are no longer \
    accepted. Nothing was imported. If that copy is still in use, import the newest handoff \
    file into it with its code and send the return again";

/// What [`apply`] changed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Applied {
    pub engagement_id: i64,
    pub kind: Kind,
    pub seq: i64,
    pub changes: Changes,
    /// PM's RFWT, after a return that carried evidence files: the person
    /// whose field copy sent it. Until that copy imports a file from here it
    /// does not know these files arrived, and sends them again in every
    /// return; an update made for this person now is the receipt that tells
    /// it. `None` when there is nothing to acknowledge, after a final
    /// return, and for a copy that answered no handoff.
    pub receipt_for: Option<i64>,
}

/// What [`apply`] would change, from [`preview`]. Nothing was written.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Preview {
    pub engagement_id: i64,
    pub kind: Kind,
    pub seq: i64,
    /// The counts [`apply`] reports for the same package, with its warnings.
    pub changes: Changes,
    /// The first [`PREVIEW_TITLES`] findings that would be added or changed,
    /// in package order. `changes.findings` has the full counts.
    pub findings: Vec<FindingChange>,
}

/// A finding a package adds or changes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FindingChange {
    pub title: String,
    /// New here; otherwise an existing finding whose content changes.
    pub added: bool,
}

/// How many finding titles a [`Preview`] lists.
pub const PREVIEW_TITLES: usize = 20;

/// Added, changed and removed rows of one kind.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Count {
    pub added: u32,
    pub changed: u32,
    pub removed: u32,
}

impl Count {
    fn is_empty(&self) -> bool {
        self.added + self.changed + self.removed == 0
    }
}

/// Everything a package changed here, and what it could not apply.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Changes {
    pub findings: Count,
    pub evidence: Count,
    pub redactions: Count,
    pub checklist: Count,
    pub comments: Count,
    pub oplog: Count,
    pub cleanup: Count,
    pub assets: Count,
    pub infrastructure: Count,
    /// Stored credentials.
    pub credentials: Count,
    /// Stored credentials the package carried that were not stored here,
    /// because this RFWT does not seal its secrets.
    pub credentials_left_out: u32,
    pub assignees: Count,
    pub scope: Count,
    /// CWE and ATT&CK ids on findings and log entries.
    pub taxonomy: Count,
    pub activity: u32,
    /// Findings whose PM review changed (issue packages).
    pub reviews: u32,
    pub warnings: Vec<String>,
}

impl fmt::Display for Changes {
    /// One line, for the package record and the activity log.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut parts = Vec::new();
        for (name, c) in [
            ("findings", self.findings),
            ("evidence", self.evidence),
            ("redactions", self.redactions),
            ("checklist items", self.checklist),
            ("checklist comments", self.comments),
            ("log entries", self.oplog),
            ("cleanup items", self.cleanup),
            ("assets", self.assets),
            ("infrastructure items", self.infrastructure),
            ("credentials", self.credentials),
            ("assignees", self.assignees),
            ("scope entries", self.scope),
            ("CWE/ATT&CK ids", self.taxonomy),
        ] {
            if !c.is_empty() {
                parts.push(format!("{name} +{} ~{} -{}", c.added, c.changed, c.removed));
            }
        }
        if self.credentials_left_out > 0 {
            parts.push(format!(
                "{} stored credentials NOT imported (this RFWT does not seal its secrets)",
                self.credentials_left_out
            ));
        }
        if self.reviews > 0 {
            parts.push(format!("{} reviews", self.reviews));
        }
        if self.activity > 0 {
            parts.push(format!("{} activity entries", self.activity));
        }
        if parts.is_empty() {
            parts.push("no changes".into());
        }
        f.write_str(&parts.join(", "))?;
        if !self.warnings.is_empty() {
            write!(f, " ({} warnings)", self.warnings.len())?;
        }
        Ok(())
    }
}

/// The pentesters an issue package can be opened as (usernames).
pub fn pentesters(pkg: &Opened) -> Vec<String> {
    let Some(e) = &pkg.contents.engagement else {
        return Vec::new();
    };
    let mut names: Vec<String> = e
        .members
        .iter()
        .filter(|m| m.role == "pentester")
        .filter_map(|m| e.people.iter().find(|p| p.uuid == m.user_uuid))
        .map(|p| p.username.clone())
        .collect();
    names.sort();
    names
}

/// Creates the engagement of issue package `pkg` in an empty instance, for
/// the pentester `username`. Records the package, pins its signer (as
/// `confirmed` when a person compared the fingerprint) and logs the import.
///
/// Everyone else named in the package gets a disabled account without a
/// password, so their names show on what they wrote.
pub async fn import_issue(
    pool: &SqlitePool,
    files_dir: &Path,
    pkg: &Opened,
    username: &str,
    confirmed: bool,
) -> Result<Imported, PackageError> {
    if pkg.manifest.kind != Kind::Issue {
        return Err(PackageError::Invalid(format!(
            "This is a {} package. A field workspace is created from an issue package.",
            pkg.manifest.kind.key()
        )));
    }
    let engagement = pkg
        .contents
        .engagement
        .as_ref()
        .ok_or_else(|| PackageError::format("no engagement"))?;
    // A one-code handoff is for one person, and opening it with RFWT's
    // generated code is the proof that it comes from the PM who gave out the
    // code. A chosen passphrase never counts, whatever the manifest says.
    let handoff = pkg.handoff();
    if let Some((_, for_user)) = handoff
        && !for_user.eq_ignore_ascii_case(username)
    {
        return Err(PackageError::Invalid(format!(
            "This handoff file is for {for_user}."
        )));
    }
    let by_code = handoff.is_some();
    let confirmed = confirmed || by_code;
    let tester = engagement
        .people
        .iter()
        .find(|p| p.username.eq_ignore_ascii_case(username))
        .filter(|p| {
            engagement
                .members
                .iter()
                .any(|m| m.user_uuid == p.uuid && m.role == "pentester")
        })
        .ok_or_else(|| {
            let choices = pentesters(pkg);
            PackageError::Invalid(if choices.is_empty() {
                "This engagement has no pentester. The PM must add one to the team and issue \
                 the package again."
                    .into()
            } else {
                format!(
                    "{username} is not a pentester on this engagement. Choose one of: {}.",
                    choices.join(", ")
                )
            })
        })?
        .uuid
        .clone();

    let mut files = Files::new(files_dir).await?;
    let result = async {
        let mut tx = pool.begin_with("BEGIN IMMEDIATE").await?;
        let conn: &mut SqliteConnection = &mut tx;
        let (engagements, users): (i64, i64) = sqlx::query_as(
            "SELECT (SELECT COUNT(*) FROM engagements), (SELECT COUNT(*) FROM users)",
        )
        .fetch_one(&mut *conn)
        .await?;
        if engagements > 0 || users > 0 {
            return Err(PackageError::Rejected(
                "a field workspace is created empty from one issue package; this one already \
                 has data"
                    .into(),
            ));
        }
        // Signer, sequence and chains (an empty instance has no history, but
        // this also refuses a package this instance made itself).
        history::check(conn, pkg).await?;

        let users = people(conn, pkg).await?;
        let tester_id = *users.get(&tester).ok_or(PackageError::Internal)?;
        sqlx::query("UPDATE users SET disabled = 0 WHERE id = ?")
            .bind(tester_id)
            .execute(&mut *conn)
            .await?;
        let who = server_log::account_label(conn, tester_id).await?;
        server_log::append(
            conn,
            server_log::Actor::Rfwt,
            "account.enabled",
            &format!(
                "Enabled the account {who}, the pentester this field copy was issued for; it \
                 cannot sign in until its password is set"
            ),
        )
        .await?;
        let (eid,): (i64,) = sqlx::query_as(
            "INSERT INTO engagements (uuid, name, client, kind, starts_on, ends_on, status,
                                      created_at, managed_by, handoff_state)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'issued') RETURNING id",
        )
        .bind(&engagement.uuid)
        .bind(&engagement.name)
        .bind(&engagement.client)
        .bind(&engagement.kind)
        .bind(&engagement.starts_on)
        .bind(&engagement.ends_on)
        .bind(&engagement.status)
        .bind(&engagement.created_at)
        .bind(&pkg.manifest.signer.instance_id)
        .fetch_one(&mut *conn)
        .await?;

        let mut m = Merge::new(conn, pkg, eid, users, true).await?;
        m.managed().await?;
        m.content(&mut files).await?;
        let changes = m.changes;

        history::pin(conn, pkg, "PM", confirmed).await?;
        if by_code {
            pairing::remember(conn, eid, pkg).await?;
        }
        history::record_incoming(conn, pkg, eid).await?;
        note_peer_files(conn, eid, pkg).await?;
        note(conn, pkg, &changes).await?;
        activity::append(
            conn,
            eid,
            None,
            "RFWT",
            "package.imported",
            &format!(
                "Created this field copy from issue package #{} ({}), signed by {}{}",
                pkg.manifest.seq,
                &pkg.id[..16],
                pkg.manifest.signer.instance_id,
                if by_code {
                    ", confirmed by its handoff code"
                } else if confirmed {
                    ", fingerprint confirmed"
                } else {
                    ", fingerprint NOT confirmed"
                }
            ),
        )
        .await?;
        server_log::append(
            conn,
            server_log::Actor::Rfwt,
            "engagement.created",
            &format!(
                "Created the engagement \"{}\" as a field copy, from a handoff file signed by \
                 the RFWT {}",
                engagement.name, pkg.manifest.signer.instance_id
            ),
        )
        .await?;
        let (username,): (String,) = sqlx::query_as("SELECT username FROM users WHERE id = ?")
            .bind(tester_id)
            .fetch_one(&mut *conn)
            .await?;
        tx.commit().await?;
        Ok(Imported {
            engagement_id: eid,
            user_id: tester_id,
            username,
            changes,
        })
    }
    .await;
    files.finish(result.is_ok()).await;
    result
}

/// Applies `pkg` to an engagement this instance already has: a return or
/// final return from a field copy (on the PM's RFWT), or a newer issue
/// package from the PM (on a field copy).
///
/// A signer whose package this engagement has not accepted before is only
/// accepted with `confirmed`, meaning a person compared its fingerprint with
/// the sender, or with the proof of a one-code handoff; until then this
/// returns [`PackageError::Unconfirmed`]. Having been confirmed for another
/// engagement does not count. A field copy that a newer handoff to the same
/// person replaced is refused with [`MSG_RETIRED`], also with `confirmed`.
pub async fn apply(
    pool: &SqlitePool,
    files_dir: &Path,
    pkg: &Opened,
    confirmed: bool,
) -> Result<Applied, PackageError> {
    let mut files = Files::new(files_dir).await?;
    let result = async {
        let mut tx = pool.begin_with("BEGIN IMMEDIATE").await?;
        let (applied, _) = merge_existing(&mut tx, &mut files, pkg, confirmed).await?;
        tx.commit().await?;
        // Files of redacted copies that this package replaced or took away.
        // A failure here leaves a stray file, not a wrong import.
        if let Err(e) = crate::backend::redaction::sweep(pool, files_dir).await {
            eprintln!("could not remove old redacted copies: {e}");
        }
        Ok(applied)
    }
    .await;
    files.finish(result.is_ok()).await;
    result
}

/// What [`apply`] would do with `pkg`, without doing it: the same checks
/// (signer, sequence, ownership) and the same merge run inside a transaction
/// that is always rolled back, and no file is written to or removed from
/// `files_dir`. A package [`apply`] refuses is refused here with the same
/// error, so pass the same `confirmed`.
pub async fn preview(
    pool: &SqlitePool,
    files_dir: &Path,
    pkg: &Opened,
    confirmed: bool,
) -> Result<Preview, PackageError> {
    let mut files = Files::dry(files_dir);
    let mut tx = pool.begin_with("BEGIN IMMEDIATE").await?;
    let result = merge_existing(&mut tx, &mut files, pkg, confirmed).await;
    tx.rollback().await?;
    let (applied, mut findings) = result?;
    findings.truncate(PREVIEW_TITLES);
    Ok(Preview {
        engagement_id: applied.engagement_id,
        kind: applied.kind,
        seq: applied.seq,
        changes: applied.changes,
        findings,
    })
}

/// The whole of [`apply`] but the commit: checks `pkg` against the engagement
/// it names and merges it on `conn`, which must be inside a transaction.
async fn merge_existing(
    conn: &mut SqliteConnection,
    files: &mut Files<'_>,
    pkg: &Opened,
    confirmed: bool,
) -> Result<(Applied, Vec<FindingChange>), PackageError> {
    let local: Option<(i64, String, Option<String>, Option<String>)> = sqlx::query_as(
        "SELECT id, name, managed_by, handoff_state FROM engagements
         WHERE uuid = ? AND deleted_at IS NULL",
    )
    .bind(&pkg.manifest.engagement_uuid)
    .fetch_optional(&mut *conn)
    .await?;
    let Some((eid, name, managed_by, handoff)) = local else {
        return Err(PackageError::Invalid(format!(
            "\"{}\" is not in this RFWT. A pentester creates a field workspace from an \
             issue package with `rfwt-server init <folder> --from <file>`.",
            pkg.manifest.engagement_name
        )));
    };
    let signer = &pkg.manifest.signer.instance_id;
    let from_manager = match (pkg.manifest.kind, managed_by.as_deref()) {
        (Kind::Issue, Some(m)) if m == signer => true,
        (Kind::Issue, Some(_)) => {
            return Err(PackageError::Rejected(
                "this field copy was issued by a different RFWT".into(),
            ));
        }
        (Kind::Issue, None) => {
            return Err(PackageError::Rejected(
                "this RFWT issues this engagement; it does not import issue packages for it".into(),
            ));
        }
        (_, Some(_)) => {
            return Err(PackageError::Rejected(
                "this is a field copy; returns go to the PM's RFWT".into(),
            ));
        }
        (_, None) if handoff.as_deref() == Some("returned") => {
            return Err(PackageError::Rejected(
                "the final return was already imported; issue the engagement again before \
                 importing more work"
                    .into(),
            ));
        }
        (_, None) => false,
    };

    let report = history::check(conn, pkg).await?;
    // A return that proves it holds a handoff's secret needs no
    // fingerprint check; a later handoff file renews the field copy's secret.
    let confirmed = if from_manager {
        // A new handoff file renews this copy's secret, but only if it
        // is for the person this copy belongs to.
        if let Some((_, for_user)) = pkg.handoff() {
            let (here,): (i64,) = sqlx::query_as(
                "SELECT COUNT(*) FROM users
                 WHERE username = ? COLLATE NOCASE AND disabled = 0",
            )
            .bind(for_user)
            .fetch_one(&mut *conn)
            .await?;
            if here == 0 {
                return Err(PackageError::Rejected(format!(
                    "this handoff file is for {for_user}, not for this copy"
                )));
            }
            pairing::remember(conn, eid, pkg).await?;
        }
        confirmed
    } else {
        // Asked first: a retired copy comes back only by answering a newer
        // handoff, which this binds.
        let proved = pairing::accept(conn, eid, pkg).await?;
        // A field copy that a newer handoff to the same person replaced is
        // refused whatever else speaks for it: its earlier packages, or a
        // fingerprint a person confirmed again. It may be a lost laptop.
        if pairing::retired(conn, eid, signer).await? {
            return Err(PackageError::Rejected(MSG_RETIRED.into()));
        }
        confirmed || proved
    };
    // Trust is per engagement. The RFWT that manages this field copy, and a
    // signer whose package was already accepted for this engagement, need no
    // new proof (a retired field copy was refused above). Anyone else does,
    // even a signer whose key is pinned because it was confirmed for another
    // engagement: being trusted with that one says nothing about this one.
    let known_here = from_manager || report.last_seq.is_some();
    if !known_here && !confirmed {
        return Err(PackageError::Unconfirmed(signer.clone()));
    }

    let users = people(conn, pkg).await?;
    let mut m = Merge::new(conn, pkg, eid, users, from_manager).await?;
    m.changes.warnings.extend(report.warnings);
    if from_manager {
        m.managed().await?;
    }
    m.content(files).await?;
    let finding_changes = std::mem::take(&mut m.finding_changes);
    let changes = m.changes;

    let state = match pkg.manifest.kind {
        Kind::Issue => "issued",
        Kind::Return => "in_review",
        Kind::Final => "returned",
    };
    sqlx::query("UPDATE engagements SET handoff_state = ? WHERE id = ?")
        .bind(state)
        .bind(eid)
        .execute(&mut *conn)
        .await?;
    if pkg.manifest.kind == Kind::Final {
        adopt(conn, eid, signer).await?;
    }
    let label = if from_manager {
        "PM".to_owned()
    } else {
        format!("field copy of {name}")
    };
    if report.signer == history::SignerStatus::New || confirmed {
        history::pin(conn, pkg, &label, confirmed).await?;
    }
    history::record_incoming(conn, pkg, eid).await?;
    note_peer_files(conn, eid, pkg).await?;
    note(conn, pkg, &changes).await?;
    let receipt_for = if pkg.manifest.kind == Kind::Return && pkg.contents.file_count() > 0 {
        pairing::person(conn, eid, signer).await?
    } else {
        None
    };
    activity::append(
        conn,
        eid,
        None,
        "RFWT",
        "package.imported",
        &format!(
            "Imported {} package #{} ({}) from {}: {changes}",
            pkg.manifest.kind.key(),
            pkg.manifest.seq,
            &pkg.id[..16],
            signer
        ),
    )
    .await?;
    Ok((
        Applied {
            engagement_id: eid,
            kind: pkg.manifest.kind,
            seq: pkg.manifest.seq,
            changes,
            receipt_for,
        },
        finding_changes,
    ))
}

async fn note(
    conn: &mut SqliteConnection,
    pkg: &Opened,
    changes: &Changes,
) -> Result<(), PackageError> {
    let mut text = changes.to_string();
    for w in &changes.warnings {
        text.push_str("\n- ");
        text.push_str(w);
    }
    sqlx::query("UPDATE packages SET note = ? WHERE id = ? AND direction = 'in'")
        .bind(text)
        .bind(&pkg.id)
        .execute(&mut *conn)
        .await?;
    Ok(())
}

/// After the final return, the PM's RFWT takes over the tester's rows, so
/// the PM can edit them for the report.
async fn adopt(conn: &mut SqliteConnection, eid: i64, signer: &str) -> Result<(), PackageError> {
    for sql in [
        "UPDATE findings SET origin_instance = NULL
         WHERE engagement_id = ?1 AND origin_instance = ?2",
        "UPDATE evidence SET origin_instance = NULL
         WHERE engagement_id = ?1 AND origin_instance = ?2",
        "UPDATE evidence_redactions SET origin_instance = NULL
         WHERE origin_instance = ?2
           AND evidence_id IN (SELECT id FROM evidence WHERE engagement_id = ?1)",
        "UPDATE oplog_entries SET origin_instance = NULL
         WHERE engagement_id = ?1 AND origin_instance = ?2",
        "UPDATE cleanup_items SET origin_instance = NULL
         WHERE engagement_id = ?1 AND origin_instance = ?2",
        "UPDATE assets SET origin_instance = NULL
         WHERE engagement_id = ?1 AND origin_instance = ?2",
        "UPDATE infrastructure SET origin_instance = NULL
         WHERE engagement_id = ?1 AND origin_instance = ?2",
        "UPDATE credentials SET origin_instance = NULL
         WHERE engagement_id = ?1 AND origin_instance = ?2",
        "UPDATE finding_assets SET origin_instance = NULL
         WHERE origin_instance = ?2
           AND finding_id IN (SELECT id FROM findings WHERE engagement_id = ?1)",
        "UPDATE evidence_assets SET origin_instance = NULL
         WHERE origin_instance = ?2
           AND evidence_id IN (SELECT id FROM evidence WHERE engagement_id = ?1)",
        "UPDATE oplog_assets SET origin_instance = NULL
         WHERE origin_instance = ?2
           AND oplog_id IN (SELECT id FROM oplog_entries WHERE engagement_id = ?1)",
        "UPDATE finding_weaknesses SET origin_instance = NULL
         WHERE origin_instance = ?2
           AND finding_id IN (SELECT id FROM findings WHERE engagement_id = ?1)",
        "UPDATE oplog_techniques SET origin_instance = NULL
         WHERE origin_instance = ?2
           AND oplog_id IN (SELECT id FROM oplog_entries WHERE engagement_id = ?1)",
        "UPDATE evidence_links SET origin_instance = NULL
         WHERE origin_instance = ?2
           AND evidence_id IN (SELECT id FROM evidence WHERE engagement_id = ?1)",
        "UPDATE checklist_comments SET origin_instance = NULL
         WHERE origin_instance = ?2
           AND item_id IN (SELECT id FROM checklist_items WHERE engagement_id = ?1)",
    ] {
        sqlx::query(sql)
            .bind(eid)
            .bind(signer)
            .execute(&mut *conn)
            .await?;
    }
    Ok(())
}

/// Every person the package names, as local user ids: existing accounts by
/// UUID, others created disabled and without a password.
async fn people(
    conn: &mut SqliteConnection,
    pkg: &Opened,
) -> Result<HashMap<String, i64>, PackageError> {
    let e = pkg
        .contents
        .engagement
        .as_ref()
        .ok_or(PackageError::Internal)?;
    let mut ids = HashMap::new();
    for p in &e.people {
        let found: Option<(i64,)> = sqlx::query_as("SELECT id FROM users WHERE uuid = ?")
            .bind(&p.uuid)
            .fetch_optional(&mut *conn)
            .await?;
        let id = match found {
            Some((id,)) => id,
            None => {
                let taken: Option<(i64,)> =
                    sqlx::query_as("SELECT id FROM users WHERE username = ?")
                        .bind(&p.username)
                        .fetch_optional(&mut *conn)
                        .await?;
                if taken.is_some() {
                    return Err(PackageError::Rejected(format!(
                        "the username {} belongs to a different person here",
                        p.username
                    )));
                }
                let (id,) = sqlx::query_as::<_, (i64,)>(
                    "INSERT INTO users (uuid, username, display_name, password_hash, is_admin,
                                        disabled)
                     VALUES (?, ?, ?, ?, 0, 1) RETURNING id",
                )
                .bind(&p.uuid)
                .bind(&p.username)
                .bind(&p.display_name)
                .bind(NO_PASSWORD)
                .fetch_one(&mut *conn)
                .await?;
                server_log::append(
                    conn,
                    server_log::Actor::Rfwt,
                    "account.created",
                    &format!(
                        "Created the account {} from a handoff file, to name the person in the \
                         engagement; it is disabled and has no password",
                        server_log::label(&p.username, &p.display_name)
                    ),
                )
                .await?;
                id
            }
        };
        ids.insert(p.uuid.clone(), id);
    }
    Ok(ids)
}

/// Records that the package's signer holds every evidence file the package
/// lists, so files made for it later can leave those out.
async fn note_peer_files(
    conn: &mut SqliteConnection,
    engagement_id: i64,
    pkg: &Opened,
) -> Result<(), PackageError> {
    for v in &pkg.contents.evidence {
        if matches!(v.kind.as_str(), "screenshot" | "file") {
            sqlx::query(
                "INSERT OR IGNORE INTO peer_files (engagement_id, peer_instance_id, sha256)
                 VALUES (?, ?, ?)",
            )
            .bind(engagement_id)
            .bind(&pkg.manifest.signer.instance_id)
            .bind(&v.sha256)
            .execute(&mut *conn)
            .await?;
        }
    }
    Ok(())
}

/// Where the bytes of an evidence file come from during an import.
enum FileSource<'p> {
    /// Held in memory, in the package.
    Bytes(Cow<'p, [u8]>),
    /// Unpacked from the package into its own folder, and checked against
    /// the signed manifest there.
    Unpacked(&'p Path),
    /// This RFWT's own copy of a file the sender left out, checked against
    /// the hash a moment ago.
    Held(PathBuf),
    /// A preview wrote no file for a row it added earlier in the same merge.
    /// That row's file was checked then, and a preview stores nothing.
    Preview,
}

impl FileSource<'_> {
    /// The file in memory, for comparing an image. `None` in a preview that
    /// has nothing to read, and for a file too large to be an image.
    async fn image(&self) -> Result<Option<Cow<'_, [u8]>>, PackageError> {
        let path = match self {
            Self::Bytes(bytes) => return Ok(Some(Cow::Borrowed(bytes))),
            Self::Preview => return Ok(None),
            Self::Unpacked(path) => *path,
            Self::Held(path) => path.as_path(),
        };
        let too_large = || {
            PackageError::Rejected(
                "a file that should be a screenshot is too large to be one".into(),
            )
        };
        let len = tokio::fs::metadata(path)
            .await
            .map_err(|_| PackageError::Internal)?
            .len();
        if len > super::MAX_IMAGE_BYTES {
            return Err(too_large());
        }
        let bytes = tokio::fs::read(path)
            .await
            .map_err(|_| PackageError::Internal)?;
        Ok(Some(Cow::Owned(bytes)))
    }
}

/// Evidence files put into the files folder during an import: removed again
/// if it fails; files of replaced or deleted evidence removed once it
/// succeeds.
///
/// A file is put there under a new random name before the database row that
/// names it is committed, so until the commit nothing refers to it and no
/// page can show it: the commit is the one step that makes an import's
/// files part of the workspace. Every name is first noted in a small list
/// beside the unpacked packages (see [`disk`]); if RFWT stops in the middle,
/// [`recover`] reads the list at the next start and removes the files that
/// no row names.
struct Files<'a> {
    dir: &'a Path,
    written: Vec<String>,
    obsolete: Vec<String>,
    /// A preview: names are handed out but nothing is written or removed.
    dry: bool,
    /// The list of names this import put into the files folder.
    journal: Option<PathBuf>,
    /// Unpacked files already linked into the files folder once: a second
    /// use gets a copy of its own, so no two rows share one file on disk.
    linked: HashSet<PathBuf>,
}

impl<'a> Files<'a> {
    async fn new(dir: &'a Path) -> Result<Self, PackageError> {
        tokio::fs::create_dir_all(dir)
            .await
            .map_err(|e| io_error(dir, e))?;
        Ok(Self {
            dir,
            written: Vec::new(),
            obsolete: Vec::new(),
            dry: false,
            journal: None,
            linked: HashSet::new(),
        })
    }

    /// For a preview: the folder is not created, written to or cleaned.
    fn dry(dir: &'a Path) -> Self {
        Self {
            dir,
            written: Vec::new(),
            obsolete: Vec::new(),
            dry: true,
            journal: None,
            linked: HashSet::new(),
        }
    }

    /// A new name in the files folder, noted in the list before the file
    /// exists.
    fn name(&mut self) -> Result<String, PackageError> {
        use std::io::Write as _;
        let name = files::random_name()?;
        if !self.dry {
            let journal = match &self.journal {
                Some(path) => path.clone(),
                None => {
                    let root = disk::incoming(self.dir);
                    std::fs::create_dir_all(&root).map_err(|e| io_error(self.dir, e))?;
                    let path = root.join(format!("{JOURNAL_PREFIX}{}", files::random_name()?));
                    self.journal.insert(path).clone()
                }
            };
            std::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(&journal)
                .and_then(|mut list| {
                    list.write_all(format!("{name}\n").as_bytes())?;
                    list.sync_data()
                })
                .map_err(|e| io_error(self.dir, e))?;
        }
        self.written.push(name.clone());
        Ok(name)
    }

    async fn write(&mut self, bytes: &[u8]) -> Result<String, PackageError> {
        let name = self.name()?;
        if self.dry {
            return Ok(name);
        }
        tokio::fs::write(self.dir.join(&name), bytes)
            .await
            .map_err(|e| io_error(self.dir, e))?;
        Ok(name)
    }

    /// Puts an evidence file into the files folder under a new name. A file
    /// unpacked from the package is linked in, which takes no time and no
    /// second copy on disk (the folder it was unpacked into is on the same
    /// file system, and is removed afterwards); where the file system has
    /// no links, and for this RFWT's own copy of a file, it is copied.
    async fn store(&mut self, source: &FileSource<'_>) -> Result<String, PackageError> {
        let (from, link) = match source {
            FileSource::Bytes(bytes) => return self.write(bytes).await,
            FileSource::Preview => return self.name(),
            FileSource::Unpacked(path) => (*path, true),
            FileSource::Held(path) => (path.as_path(), false),
        };
        let name = self.name()?;
        if self.dry {
            return Ok(name);
        }
        let to = self.dir.join(&name);
        let linked =
            link && !self.linked.contains(from) && tokio::fs::hard_link(from, &to).await.is_ok();
        if linked {
            self.linked.insert(from.to_owned());
        } else {
            tokio::fs::copy(from, &to).await.map_err(|e| {
                if e.kind() == std::io::ErrorKind::StorageFull {
                    eprintln!("files folder {}: {e}", self.dir.display());
                    PackageError::Invalid(disk::MSG_DISK_FULL.into())
                } else {
                    io_error(self.dir, e)
                }
            })?;
        }
        Ok(name)
    }

    async fn finish(self, committed: bool) {
        if self.dry {
            return;
        }
        let gone = if committed {
            self.obsolete
        } else {
            self.written
        };
        files::remove(self.dir, gone).await;
        if let Some(journal) = self.journal {
            let _ = tokio::fs::remove_file(&journal).await;
            if let Some(root) = journal.parent() {
                disk::tidy(root);
            }
        }
    }
}

/// Start of the name of an import's list of file names in the `incoming`
/// folder.
const JOURNAL_PREFIX: &str = "import-";

/// Cleans up after an RFWT that stopped in the middle of receiving,
/// unpacking or importing a package. Call it once at start, before requests
/// are served.
///
/// An import that did not finish left a list of the file names it put into
/// the files folder. If its transaction was committed, rows name those files
/// and they stay. If not, nothing names them: they are removed, so a package
/// that was not imported leaves nothing behind. Then everything in the
/// `incoming` folder goes: uploads and unpacked packages are only ever
/// temporary.
pub async fn recover(pool: &SqlitePool, files_dir: &Path) -> Result<(), PackageError> {
    let root = disk::incoming(files_dir);
    let lists: Vec<PathBuf> = match std::fs::read_dir(&root) {
        Ok(entries) => entries
            .flatten()
            .filter(|e| e.file_name().to_string_lossy().starts_with(JOURNAL_PREFIX))
            .filter(|e| e.file_type().is_ok_and(|kind| kind.is_file()))
            .map(|e| e.path())
            .collect(),
        Err(_) => Vec::new(),
    };
    for list in lists {
        let names = std::fs::read_to_string(&list).unwrap_or_default();
        for name in names.lines() {
            // Names are server-generated hex; anything else is not ours.
            if name.len() != 32 || !name.bytes().all(|b| b.is_ascii_hexdigit()) {
                continue;
            }
            let (in_use,): (bool,) = sqlx::query_as(
                "SELECT EXISTS (SELECT 1 FROM evidence v WHERE v.file_name = ?1)
                     OR EXISTS (SELECT 1 FROM evidence_redactions r WHERE r.file_name = ?1)
                     OR EXISTS (SELECT 1 FROM deleted_items d WHERE d.file_name = ?1)
                     OR EXISTS (SELECT 1 FROM deleted_items d
                                WHERE d.kind = 'evidence'
                                  AND d.data ->> '$.redaction.file_name' = ?1)
                     OR EXISTS (SELECT 1 FROM redaction_files_to_remove t
                                WHERE t.file_name = ?1)",
            )
            .bind(name)
            .fetch_one(pool)
            .await?;
            if !in_use {
                eprintln!("removing evidence file {name}: left by an import that did not finish");
                files::remove(files_dir, [name.to_owned()]).await;
            }
        }
    }
    disk::clear(files_dir);
    Ok(())
}

fn io_error(dir: &Path, e: std::io::Error) -> PackageError {
    eprintln!("files folder {}: {e}", dir.display());
    PackageError::Invalid(format!(
        "Could not write to the files folder {}.",
        dir.display()
    ))
}

/// What to do with one owned row from the package.
enum Act {
    Insert,
    Update(i64),
    Skip,
}

struct Merge<'c, 'p> {
    conn: &'c mut SqliteConnection,
    pkg: &'p Opened,
    eid: i64,
    me: String,
    signer: String,
    /// The package comes from the RFWT that manages this field copy.
    from_manager: bool,
    users: HashMap<String, i64>,
    changes: Changes,
    /// The findings counted as added or changed, for a preview.
    finding_changes: Vec<FindingChange>,
}

impl<'c, 'p> Merge<'c, 'p> {
    async fn new(
        conn: &'c mut SqliteConnection,
        pkg: &'p Opened,
        eid: i64,
        users: HashMap<String, i64>,
        from_manager: bool,
    ) -> Result<Self, PackageError> {
        let me = identity::ensure(conn).await?;
        Ok(Self {
            conn,
            pkg,
            eid,
            me,
            signer: pkg.manifest.signer.instance_id.clone(),
            from_manager,
            users,
            changes: Changes::default(),
            finding_changes: Vec::new(),
        })
    }

    fn owner<'a>(&'a self, origin: &'a str) -> &'a str {
        if origin.is_empty() {
            &self.signer
        } else {
            origin
        }
    }

    fn person(&self, uuid: &str) -> Result<i64, PackageError> {
        self.users
            .get(uuid)
            .copied()
            .ok_or_else(|| PackageError::format(format!("unknown person {uuid}")))
    }

    fn person_opt(&self, uuid: &Option<String>) -> Result<Option<i64>, PackageError> {
        uuid.as_deref().map(|u| self.person(u)).transpose()
    }

    /// Whether the package may add a row owned by `owner` that is not here
    /// yet. The signer adds its own rows. Rows of other RFWTs are relayed by
    /// the RFWT that manages this field copy, and by nobody else: a field
    /// copy's return cannot put a row here under another RFWT's name, where
    /// neither its signer nor this RFWT could change or remove it afterwards.
    fn may_add(&self, owner: &str) -> bool {
        owner == self.signer || self.from_manager
    }

    /// Says once that rows named another RFWT as their owner and were left out.
    fn warn_foreign(&mut self) {
        const WARNING: &str = "rows that name another RFWT as their owner were not added; only \
                               the PM's RFWT passes on other people's work";
        if !self.changes.warnings.iter().any(|w| w == WARNING) {
            self.changes.warnings.push(WARNING.to_owned());
        }
    }

    /// Insert a row the signer sends for the first time, update one it owns,
    /// leave everything else (this instance's rows, stale relays, and new
    /// rows under another RFWT's name that the signer may not add).
    fn decide(&mut self, what: &str, local: Option<(i64, Option<String>)>, origin: &str) -> Act {
        let owner = self.owner(origin).to_owned();
        if owner == self.me {
            return Act::Skip;
        }
        match local {
            None if self.may_add(&owner) => Act::Insert,
            None => {
                self.warn_foreign();
                Act::Skip
            }
            Some((id, Some(o))) if o == owner && owner == self.signer => Act::Update(id),
            Some((_, None)) => {
                self.changes.warnings.push(format!(
                    "{what} is owned here; the package's copy was not applied"
                ));
                Act::Skip
            }
            Some(_) => Act::Skip,
        }
    }

    /// Engagement details, team, custom fields and library: the PM's.
    async fn managed(&mut self) -> Result<(), PackageError> {
        self.scope().await?;
        let e = self
            .pkg
            .contents
            .engagement
            .as_ref()
            .ok_or(PackageError::Internal)?;
        let conn = &mut *self.conn;
        sqlx::query(
            "UPDATE engagements SET name = ?, client = ?, kind = ?, starts_on = ?, ends_on = ?,
                    status = ?, scope = ?
             WHERE id = ?",
        )
        .bind(&e.name)
        .bind(&e.client)
        .bind(&e.kind)
        .bind(&e.starts_on)
        .bind(&e.ends_on)
        .bind(&e.status)
        .bind(&e.scope)
        .bind(self.eid)
        .execute(&mut *conn)
        .await?;
        sqlx::query("DELETE FROM members WHERE engagement_id = ?")
            .bind(self.eid)
            .execute(&mut *conn)
            .await?;
        for m in &e.members {
            let user =
                self.users.get(&m.user_uuid).copied().ok_or_else(|| {
                    PackageError::format(format!("unknown person {}", m.user_uuid))
                })?;
            sqlx::query("INSERT INTO members (engagement_id, user_id, role) VALUES (?, ?, ?)")
                .bind(self.eid)
                .bind(user)
                .bind(&m.role)
                .execute(&mut *conn)
                .await?;
        }
        sqlx::query("DELETE FROM engagement_field_values WHERE engagement_id = ?")
            .bind(self.eid)
            .execute(&mut *conn)
            .await?;
        for f in &e.custom_fields {
            // Same field by UUID, else by key (the PM's definition wins).
            let existing: Option<(i64,)> = sqlx::query_as(
                "SELECT id FROM engagement_field_defs WHERE uuid = ? OR key = ?
                 ORDER BY uuid = ? DESC LIMIT 1",
            )
            .bind(&f.uuid)
            .bind(&f.key)
            .bind(&f.uuid)
            .fetch_optional(&mut *conn)
            .await?;
            let field_id = match existing {
                Some((id,)) => {
                    sqlx::query(
                        "UPDATE engagement_field_defs SET uuid = ?, key = ?, label = ?,
                                field_type = ?, required = ?, placeholder = ?, help_text = ?,
                                sort_order = ?
                         WHERE id = ?",
                    )
                    .bind(&f.uuid)
                    .bind(&f.key)
                    .bind(&f.label)
                    .bind(&f.field_type)
                    .bind(f.required)
                    .bind(&f.placeholder)
                    .bind(&f.help_text)
                    .bind(f.sort_order)
                    .bind(id)
                    .execute(&mut *conn)
                    .await?;
                    id
                }
                None => {
                    sqlx::query_as::<_, (i64,)>(
                        "INSERT INTO engagement_field_defs (uuid, key, label, field_type,
                                                            required, placeholder, help_text,
                                                            sort_order)
                         VALUES (?, ?, ?, ?, ?, ?, ?, ?) RETURNING id",
                    )
                    .bind(&f.uuid)
                    .bind(&f.key)
                    .bind(&f.label)
                    .bind(&f.field_type)
                    .bind(f.required)
                    .bind(&f.placeholder)
                    .bind(&f.help_text)
                    .bind(f.sort_order)
                    .fetch_one(&mut *conn)
                    .await?
                    .0
                }
            };
            sqlx::query(
                "INSERT INTO engagement_field_values (engagement_id, field_id, value)
                 VALUES (?, ?, ?)",
            )
            .bind(self.eid)
            .bind(field_id)
            .bind(&f.value)
            .execute(&mut *conn)
            .await?;
        }
        // Finding library: the PM's copy replaces templates of the same name.
        for t in &self.pkg.contents.library {
            let existing: Option<(i64,)> = sqlx::query_as(
                "SELECT id FROM finding_templates WHERE uuid = ? OR title = ?
                 ORDER BY uuid = ? DESC LIMIT 1",
            )
            .bind(&t.uuid)
            .bind(&t.title)
            .bind(&t.uuid)
            .fetch_optional(&mut *conn)
            .await?;
            let sql = if existing.is_some() {
                "UPDATE finding_templates SET uuid = ?1, title = ?2, severity = ?3,
                        cvss_vector = ?4, description = ?5, impact = ?6, remediation = ?7,
                        refs = ?8, updated_at = ?9
                 WHERE id = ?10"
            } else {
                "INSERT INTO finding_templates (uuid, title, severity, cvss_vector, description,
                                                impact, remediation, refs, updated_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)"
            };
            let mut q = sqlx::query(sql)
                .bind(&t.uuid)
                .bind(&t.title)
                .bind(&t.severity)
                .bind(&t.cvss_vector)
                .bind(&t.description)
                .bind(&t.impact)
                .bind(&t.remediation)
                .bind(&t.refs)
                .bind(&t.updated_at);
            if let Some((id,)) = existing {
                q = q.bind(id);
            }
            q.execute(&mut *conn).await?;
        }
        Ok(())
    }

    /// Findings, checklist, evidence, operation log and activity.
    async fn content(&mut self, files: &mut Files<'_>) -> Result<(), PackageError> {
        self.findings().await?;
        self.checklist().await?;
        self.evidence(files).await?;
        self.redactions(files).await?;
        self.oplog().await?;
        self.cleanup().await?;
        self.assets().await?;
        self.infrastructure().await?;
        self.credentials().await?;
        self.taxonomy().await?;
        self.deletions(files).await?;
        // After the findings exist (and the removed ones are gone).
        if self.from_manager {
            self.assignees().await?;
        }
        self.activity().await?;
        Ok(())
    }

    async fn local(
        &mut self,
        sql: &'static str,
        uuid: &str,
    ) -> Result<Option<(i64, Option<String>)>, PackageError> {
        Ok(sqlx::query_as(sql)
            .bind(uuid)
            .bind(self.eid)
            .fetch_optional(&mut *self.conn)
            .await?)
    }

    async fn findings(&mut self) -> Result<(), PackageError> {
        let pkg = self.pkg;
        for f in &pkg.contents.findings {
            let fix_status = crate::model::FixStatus::from_key(&f.fix_status).ok_or_else(|| {
                PackageError::Format(format!("Unknown fix status \"{}\"", f.fix_status))
            })?;
            let local = self
                .local(
                    "SELECT id, origin_instance FROM findings WHERE uuid = ? AND engagement_id = ?",
                    &f.uuid,
                )
                .await?;
            let local_id = local.as_ref().map(|(id, _)| *id);
            let owner = self.owner(&f.origin).to_owned();
            match self.decide(&format!("finding \"{}\"", f.title), local, &f.origin) {
                Act::Insert => {
                    sqlx::query(
                        "INSERT INTO findings (uuid, engagement_id, title, severity, target,
                                               description, impact, remediation, refs,
                                               cvss_vector, checklist_ref, created_by,
                                               created_at, updated_at, origin_instance,
                                               review_state, review_note,
                                               fix_status, retest_note, retested_on)
                         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                    )
                    .bind(&f.uuid)
                    .bind(self.eid)
                    .bind(&f.title)
                    .bind(&f.severity)
                    .bind(&f.target)
                    .bind(&f.description)
                    .bind(&f.impact)
                    .bind(&f.remediation)
                    .bind(&f.refs)
                    .bind(&f.cvss_vector)
                    .bind(&f.checklist_ref)
                    .bind(self.person(&f.created_by)?)
                    .bind(&f.created_at)
                    .bind(&f.updated_at)
                    .bind(&owner)
                    .bind(if self.from_manager {
                        f.review_state.as_str()
                    } else {
                        "pending"
                    })
                    .bind(if self.from_manager {
                        f.review_note.as_str()
                    } else {
                        ""
                    })
                    .bind(fix_status.key())
                    .bind(&f.retest_note)
                    .bind(&f.retested_on)
                    .execute(&mut *self.conn)
                    .await?;
                    self.changes.findings.added += 1;
                    self.finding_changes.push(FindingChange {
                        title: f.title.clone(),
                        added: true,
                    });
                }
                Act::Update(id) => {
                    type Content = (
                        String,
                        String,
                        String,
                        String,
                        String,
                        String,
                        String,
                        String,
                        Option<String>,
                    );
                    let before: Content = sqlx::query_as(
                        "SELECT title, severity, target, description, impact, remediation, refs,
                                cvss_vector, checklist_ref
                         FROM findings WHERE id = ?",
                    )
                    .bind(id)
                    .fetch_one(&mut *self.conn)
                    .await?;
                    let after: Content = (
                        f.title.clone(),
                        f.severity.clone(),
                        f.target.clone(),
                        f.description.clone(),
                        f.impact.clone(),
                        f.remediation.clone(),
                        f.refs.clone(),
                        f.cvss_vector.clone(),
                        f.checklist_ref.clone(),
                    );
                    let mut changed = false;
                    if before != after {
                        // A changed finding needs the PM to look again.
                        sqlx::query(
                            "UPDATE findings SET title = ?, severity = ?, target = ?,
                                    description = ?, impact = ?, remediation = ?, refs = ?,
                                    cvss_vector = ?, checklist_ref = ?, updated_at = ?,
                                    review_state = CASE WHEN ? THEN review_state ELSE 'pending' END
                             WHERE id = ?",
                        )
                        .bind(&f.title)
                        .bind(&f.severity)
                        .bind(&f.target)
                        .bind(&f.description)
                        .bind(&f.impact)
                        .bind(&f.remediation)
                        .bind(&f.refs)
                        .bind(&f.cvss_vector)
                        .bind(&f.checklist_ref)
                        .bind(&f.updated_at)
                        .bind(self.from_manager)
                        .bind(id)
                        .execute(&mut *self.conn)
                        .await?;
                        changed = true;
                    }
                    let fix_done = sqlx::query(
                        "UPDATE findings SET fix_status = ?, retest_note = ?, retested_on = ?,
                                updated_at = ?
                         WHERE id = ?
                           AND (fix_status IS NOT ? OR retest_note IS NOT ? OR retested_on IS NOT ?)",
                    )
                    .bind(fix_status.key())
                    .bind(&f.retest_note)
                    .bind(&f.retested_on)
                    .bind(&f.updated_at)
                    .bind(id)
                    .bind(fix_status.key())
                    .bind(&f.retest_note)
                    .bind(&f.retested_on)
                    .execute(&mut *self.conn)
                    .await?;
                    if fix_done.rows_affected() > 0 {
                        changed = true;
                    }
                    if changed {
                        self.changes.findings.changed += 1;
                        self.finding_changes.push(FindingChange {
                            title: f.title.clone(),
                            added: false,
                        });
                    }
                }
                Act::Skip => {}
            }
            // The PM's review travels with every issue package, whoever owns
            // the finding.
            if self.from_manager
                && let Some(id) = local_id
            {
                let done = sqlx::query(
                    "UPDATE findings SET review_state = ?, review_note = ?
                     WHERE id = ? AND (review_state IS NOT ? OR review_note IS NOT ?)",
                )
                .bind(&f.review_state)
                .bind(&f.review_note)
                .bind(id)
                .bind(&f.review_state)
                .bind(&f.review_note)
                .execute(&mut *self.conn)
                .await?;
                self.changes.reviews += done.rows_affected() as u32;
            }
        }
        Ok(())
    }

    async fn checklist(&mut self) -> Result<(), PackageError> {
        let pkg = self.pkg;
        for i in &pkg.contents.checklist {
            let local: Option<(i64, String, String, Option<String>)> = sqlx::query_as(
                "SELECT id, status, note, updated_at FROM checklist_items
                 WHERE uuid = ? AND engagement_id = ?",
            )
            .bind(&i.uuid)
            .bind(self.eid)
            .fetch_optional(&mut *self.conn)
            .await?;
            match local {
                None if self.from_manager => {
                    sqlx::query(
                        "INSERT INTO checklist_items (uuid, engagement_id, position, source, ref,
                                                      category, title, status, note,
                                                      updated_by, updated_at)
                         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                    )
                    .bind(&i.uuid)
                    .bind(self.eid)
                    .bind(i.position)
                    .bind(&i.source)
                    .bind(&i.item_ref)
                    .bind(&i.category)
                    .bind(&i.title)
                    .bind(&i.status)
                    .bind(&i.note)
                    .bind(self.person_opt(&i.updated_by)?)
                    .bind(&i.updated_at)
                    .execute(&mut *self.conn)
                    .await?;
                    self.changes.checklist.added += 1;
                }
                None => self.changes.warnings.push(format!(
                    "checklist item {} is not on this engagement; its result was not applied",
                    i.item_ref
                )),
                Some((id, status, note, updated_at)) => {
                    if self.from_manager {
                        sqlx::query(
                            "UPDATE checklist_items SET position = ?, source = ?, ref = ?,
                                    category = ?, title = ?
                             WHERE id = ?",
                        )
                        .bind(i.position)
                        .bind(&i.source)
                        .bind(&i.item_ref)
                        .bind(&i.category)
                        .bind(&i.title)
                        .bind(id)
                        .execute(&mut *self.conn)
                        .await?;
                    }
                    // Status and note: the most recent change wins; on a tie
                    // the tester's (a return) does.
                    let differs = status != i.status || note != i.note;
                    let newer = match (&i.updated_at, &updated_at) {
                        (Some(theirs), Some(ours)) => {
                            theirs > ours || (theirs == ours && !self.from_manager)
                        }
                        (Some(_), None) => true,
                        (None, _) => false,
                    };
                    if differs && newer {
                        sqlx::query(
                            "UPDATE checklist_items SET status = ?, note = ?, updated_by = ?,
                                    updated_at = ?
                             WHERE id = ?",
                        )
                        .bind(&i.status)
                        .bind(&i.note)
                        .bind(self.person_opt(&i.updated_by)?)
                        .bind(&i.updated_at)
                        .bind(id)
                        .execute(&mut *self.conn)
                        .await?;
                        self.changes.checklist.changed += 1;
                    }
                }
            }
            // Comments on the item.
            let item: Option<(i64,)> = sqlx::query_as(
                "SELECT id FROM checklist_items WHERE uuid = ? AND engagement_id = ?",
            )
            .bind(&i.uuid)
            .bind(self.eid)
            .fetch_optional(&mut *self.conn)
            .await?;
            let Some((item_id,)) = item else { continue };
            for c in &i.comments {
                let local: Option<(i64, Option<String>)> = sqlx::query_as(
                    "SELECT id, origin_instance FROM checklist_comments WHERE uuid = ?",
                )
                .bind(&c.uuid)
                .fetch_optional(&mut *self.conn)
                .await?;
                let owner = self.owner(&c.origin).to_owned();
                match self.decide("a checklist comment", local, &c.origin) {
                    Act::Insert => {
                        sqlx::query(
                            "INSERT INTO checklist_comments (uuid, item_id, user_id, body,
                                                             created_at, origin_instance)
                             VALUES (?, ?, ?, ?, ?, ?)",
                        )
                        .bind(&c.uuid)
                        .bind(item_id)
                        .bind(self.person(&c.user_uuid)?)
                        .bind(&c.body)
                        .bind(&c.created_at)
                        .bind(&owner)
                        .execute(&mut *self.conn)
                        .await?;
                        self.changes.comments.added += 1;
                    }
                    Act::Update(id) => {
                        let done = sqlx::query(
                            "UPDATE checklist_comments SET body = ? WHERE id = ? AND body IS NOT ?",
                        )
                        .bind(&c.body)
                        .bind(id)
                        .bind(&c.body)
                        .execute(&mut *self.conn)
                        .await?;
                        self.changes.comments.changed += done.rows_affected() as u32;
                    }
                    Act::Skip => {}
                }
            }
        }
        Ok(())
    }

    /// Where an evidence file comes from: the package, or, when the sender
    /// left it out because this RFWT already has it, this RFWT's own copy,
    /// checked against the hash. A copy that is missing or changed refuses
    /// the import; nothing is ever taken on trust.
    async fn file_source(
        &mut self,
        files: &Files<'_>,
        sha: &str,
        title: &str,
    ) -> Result<FileSource<'p>, PackageError> {
        let pkg = self.pkg;
        if let Some(bytes) = pkg.contents.blobs.get(sha) {
            return Ok(FileSource::Bytes(Cow::Borrowed(bytes)));
        }
        if let Some(file) = pkg.contents.files.get(sha) {
            return Ok(FileSource::Unpacked(&file.path));
        }
        if !pkg.manifest.omitted.iter().any(|s| s == sha) {
            return Err(PackageError::format(format!("missing file {sha}")));
        }
        let missing = || PackageError::MissingFile(title.to_owned());
        let local: Option<(String,)> = sqlx::query_as(
            "SELECT file_name FROM evidence
             WHERE engagement_id = ? AND sha256 = ? AND file_name IS NOT NULL LIMIT 1",
        )
        .bind(self.eid)
        .bind(sha)
        .fetch_optional(&mut *self.conn)
        .await?;
        let (name,) = local.ok_or_else(missing)?;
        if !name.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(PackageError::Internal);
        }
        // A preview wrote no file for a row it added earlier in this merge.
        // That row's file was checked against `sha` then, and a preview
        // does not store what this returns.
        if files.dry && files.written.contains(&name) {
            return Ok(FileSource::Preview);
        }
        let path = files.dir.join(&name);
        match super::heavy(|| super::hash_file(&path)) {
            Ok((found, _)) if found == sha => Ok(FileSource::Held(path)),
            _ => Err(missing()),
        }
    }

    async fn evidence(&mut self, files: &mut Files<'_>) -> Result<(), PackageError> {
        let pkg = self.pkg;
        for v in &pkg.contents.evidence {
            let local = self
                .local(
                    "SELECT id, origin_instance FROM evidence WHERE uuid = ? AND engagement_id = ?",
                    &v.uuid,
                )
                .await?;
            let owner = self.owner(&v.origin).to_owned();
            match self.decide(&format!("evidence \"{}\"", v.title), local, &v.origin) {
                Act::Insert => {
                    let file_name = if matches!(v.kind.as_str(), "screenshot" | "file") {
                        let source = self.file_source(files, &v.sha256, &v.title).await?;
                        Some(files.store(&source).await?)
                    } else {
                        None
                    };
                    sqlx::query(
                        "INSERT INTO evidence (uuid, engagement_id, kind, title, body, body2,
                                               file_name, original_name, mime, sha256,
                                               created_by, created_at, origin_instance)
                         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                    )
                    .bind(&v.uuid)
                    .bind(self.eid)
                    .bind(&v.kind)
                    .bind(&v.title)
                    .bind(&v.body)
                    .bind(&v.body2)
                    .bind(file_name)
                    .bind(&v.original_name)
                    .bind(&v.mime)
                    .bind(&v.sha256)
                    .bind(self.person(&v.created_by)?)
                    .bind(&v.created_at)
                    .bind(&owner)
                    .execute(&mut *self.conn)
                    .await?;
                    self.changes.evidence.added += 1;
                }
                Act::Update(id) => {
                    let (title, body, body2, sha, file): (
                        String,
                        String,
                        String,
                        String,
                        Option<String>,
                    ) = sqlx::query_as(
                        "SELECT title, body, body2, sha256, file_name FROM evidence WHERE id = ?",
                    )
                    .bind(id)
                    .fetch_one(&mut *self.conn)
                    .await?;
                    if (title.as_str(), body.as_str(), body2.as_str(), sha.as_str())
                        != (
                            v.title.as_str(),
                            v.body.as_str(),
                            v.body2.as_str(),
                            v.sha256.as_str(),
                        )
                    {
                        let file_name = if matches!(v.kind.as_str(), "screenshot" | "file")
                            && sha != v.sha256
                        {
                            let source = self.file_source(files, &v.sha256, &v.title).await?;
                            files.obsolete.extend(file.clone());
                            Some(files.store(&source).await?)
                        } else {
                            file
                        };
                        sqlx::query(
                            "UPDATE evidence SET title = ?, body = ?, body2 = ?, sha256 = ?,
                                    file_name = ?, original_name = ?, mime = ?
                             WHERE id = ?",
                        )
                        .bind(&v.title)
                        .bind(&v.body)
                        .bind(&v.body2)
                        .bind(&v.sha256)
                        .bind(file_name)
                        .bind(&v.original_name)
                        .bind(&v.mime)
                        .bind(id)
                        .execute(&mut *self.conn)
                        .await?;
                        self.changes.evidence.changed += 1;
                    }
                }
                Act::Skip => {}
            }
        }
        // Links, once every finding, item and piece of evidence is in place.
        for v in &pkg.contents.evidence {
            let evidence: Option<(i64,)> =
                sqlx::query_as("SELECT id FROM evidence WHERE uuid = ? AND engagement_id = ?")
                    .bind(&v.uuid)
                    .bind(self.eid)
                    .fetch_optional(&mut *self.conn)
                    .await?;
            let Some((evidence_id,)) = evidence else {
                continue;
            };
            for l in &v.links {
                let local: Option<(i64, Option<String>)> =
                    sqlx::query_as("SELECT id, origin_instance FROM evidence_links WHERE uuid = ?")
                        .bind(&l.uuid)
                        .fetch_optional(&mut *self.conn)
                        .await?;
                let owner = self.owner(&l.origin).to_owned();
                if !matches!(
                    self.decide("an evidence link", local, &l.origin),
                    Act::Insert
                ) {
                    continue;
                }
                let target: Option<(Option<i64>, Option<i64>)> = sqlx::query_as(
                    "SELECT (SELECT id FROM findings WHERE uuid = ?1 AND engagement_id = ?3),
                            (SELECT id FROM checklist_items WHERE uuid = ?2 AND engagement_id = ?3)",
                )
                .bind(&l.finding_uuid)
                .bind(&l.checklist_item_uuid)
                .bind(self.eid)
                .fetch_optional(&mut *self.conn)
                .await?;
                let (finding, item) = target.unwrap_or((None, None));
                if finding.is_none() && item.is_none() {
                    self.changes.warnings.push(format!(
                        "evidence \"{}\" is attached to something that is not here",
                        v.title
                    ));
                    continue;
                }
                sqlx::query(
                    "INSERT OR IGNORE INTO evidence_links (uuid, evidence_id, finding_id,
                                                           checklist_item_id, created_by,
                                                           created_at, origin_instance)
                     VALUES (?, ?, ?, ?, ?, ?, ?)",
                )
                .bind(&l.uuid)
                .bind(evidence_id)
                .bind(finding)
                .bind(item)
                .bind(self.person_opt(&l.created_by)?)
                .bind(&l.created_at)
                .bind(&owner)
                .execute(&mut *self.conn)
                .await?;
            }
        }
        Ok(())
    }

    async fn oplog(&mut self) -> Result<(), PackageError> {
        let pkg = self.pkg;
        for o in &pkg.contents.oplog {
            let local = self
                .local(
                    "SELECT id, origin_instance FROM oplog_entries
                     WHERE uuid = ? AND engagement_id = ?",
                    &o.uuid,
                )
                .await?;
            let owner = self.owner(&o.origin).to_owned();
            let finding: Option<(i64,)> = match &o.finding_uuid {
                Some(u) => {
                    sqlx::query_as("SELECT id FROM findings WHERE uuid = ? AND engagement_id = ?")
                        .bind(u)
                        .bind(self.eid)
                        .fetch_optional(&mut *self.conn)
                        .await?
                }
                None => None,
            };
            let finding = finding.map(|(f,)| f);
            match self.decide("an operation log entry", local, &o.origin) {
                Act::Insert => {
                    sqlx::query(
                        "INSERT INTO oplog_entries (uuid, engagement_id, at, operator_id,
                                                    operator, source, destination, user_context,
                                                    tool, command, output, note, finding_id,
                                                    created_at, origin_instance)
                         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                    )
                    .bind(&o.uuid)
                    .bind(self.eid)
                    .bind(&o.at)
                    .bind(self.person_opt(&o.operator_uuid)?)
                    .bind(&o.operator)
                    .bind(&o.source)
                    .bind(&o.destination)
                    .bind(&o.user_context)
                    .bind(&o.tool)
                    .bind(&o.command)
                    .bind(&o.output)
                    .bind(&o.note)
                    .bind(finding)
                    .bind(&o.created_at)
                    .bind(&owner)
                    .execute(&mut *self.conn)
                    .await?;
                    self.changes.oplog.added += 1;
                }
                Act::Update(id) => {
                    type Entry = (
                        String,
                        String,
                        String,
                        String,
                        String,
                        String,
                        String,
                        String,
                        String,
                        Option<i64>,
                    );
                    let before: Entry = sqlx::query_as(
                        "SELECT at, operator, source, destination, user_context, tool, command,
                                output, note, finding_id
                         FROM oplog_entries WHERE id = ?",
                    )
                    .bind(id)
                    .fetch_one(&mut *self.conn)
                    .await?;
                    let after: Entry = (
                        o.at.clone(),
                        o.operator.clone(),
                        o.source.clone(),
                        o.destination.clone(),
                        o.user_context.clone(),
                        o.tool.clone(),
                        o.command.clone(),
                        o.output.clone(),
                        o.note.clone(),
                        finding,
                    );
                    if before != after {
                        sqlx::query(
                            "UPDATE oplog_entries SET at = ?, operator_id = ?, operator = ?,
                                    source = ?, destination = ?, user_context = ?, tool = ?,
                                    command = ?, output = ?, note = ?, finding_id = ?
                             WHERE id = ?",
                        )
                        .bind(&o.at)
                        .bind(self.person_opt(&o.operator_uuid)?)
                        .bind(&o.operator)
                        .bind(&o.source)
                        .bind(&o.destination)
                        .bind(&o.user_context)
                        .bind(&o.tool)
                        .bind(&o.command)
                        .bind(&o.output)
                        .bind(&o.note)
                        .bind(finding)
                        .bind(id)
                        .execute(&mut *self.conn)
                        .await?;
                        self.changes.oplog.changed += 1;
                    }
                }
                Act::Skip => {}
            }
        }
        Ok(())
    }

    /// Checks the pixels of a screenshot's redacted copy before it is stored:
    /// it must be the screenshot this RFWT holds, with the boxes the package
    /// names painted black and nothing else changed. The copy was made on
    /// another RFWT, so nothing about it is taken on trust; a copy that fails
    /// refuses the whole package, because leaving it out would show the
    /// original here where the sender showed a redacted copy.
    async fn verify_copy(
        &mut self,
        files: &Files<'_>,
        r: &super::RedactionData,
        copy: &[u8],
        evidence_sha256: &str,
        title: &str,
    ) -> Result<(), PackageError> {
        if r.original_sha256 != evidence_sha256 {
            return Err(PackageError::Rejected(format!(
                "the redacted copy of screenshot \"{title}\" was made from a different file than the screenshot"
            )));
        }
        let source = self.file_source(files, evidence_sha256, title).await?;
        // A preview that added the screenshot a moment ago wrote no file to
        // read back; the import itself checks the copy.
        let Some(original) = source.image().await? else {
            return Ok(());
        };
        let boxes = r.image.as_ref().map_or(Vec::new(), |i| i.regions.clone());
        crate::backend::redact_image::verify_copy(original.into_owned(), copy.to_vec(), boxes)
            .await
            .map_err(|why| {
                PackageError::Rejected(format!(
                    "the redacted copy of screenshot \"{title}\" was not accepted. {why} Redact it again on the RFWT that sent this file, then send a new file"
                ))
            })
    }

    /// Redacted copies, once the evidence they belong to is in place. The
    /// original always arrives with the evidence itself.
    async fn redactions(&mut self, files: &mut Files<'_>) -> Result<(), PackageError> {
        let pkg = self.pkg;
        for r in &pkg.contents.redactions {
            // The copy of a screenshot is a file in the package, checked
            // against its name when the package was opened; it must be the
            // one type the pages show as a redacted copy. Its pixels are
            // checked further down, once it is known that it will be stored.
            let not_a_copy = || {
                PackageError::tampered(
                    "the redacted copy of a screenshot is not a PNG image with its boxes inside it",
                )
            };
            let copy: Option<Cow<'p, [u8]>> = match &r.image {
                None => None,
                Some(_) => {
                    // From memory, or from where the package was unpacked: a
                    // copy is an image, so one too large to be an image is
                    // refused without being read.
                    let bytes: Cow<'p, [u8]> = match (
                        pkg.contents.blobs.get(&r.redacted_sha256),
                        pkg.contents.files.get(&r.redacted_sha256),
                    ) {
                        (Some(bytes), _) => Cow::Borrowed(bytes.as_slice()),
                        (None, Some(file)) => {
                            if file.len > super::MAX_IMAGE_BYTES {
                                return Err(not_a_copy());
                            }
                            Cow::Owned(
                                tokio::fs::read(&file.path)
                                    .await
                                    .map_err(|_| PackageError::Internal)?,
                            )
                        }
                        (None, None) => {
                            return Err(PackageError::format(format!(
                                "missing file {}",
                                r.redacted_sha256
                            )));
                        }
                    };
                    let boxes = r.image.as_ref().map_or(&[][..], |i| &i.regions[..]);
                    if !r.body.is_empty()
                        || !r.body2.is_empty()
                        || !r.spans.is_empty()
                        || crate::backend::redact_image::check_copy(&bytes, boxes).is_err()
                    {
                        return Err(not_a_copy());
                    }
                    Some(bytes)
                }
            };
            let copy: Option<&[u8]> = copy.as_deref();
            if copy.is_none()
                && r.redacted_sha256 != crate::backend::evidence::text_digest(&r.body, &r.body2)
            {
                return Err(PackageError::tampered(
                    "a redaction does not match its recorded hash",
                ));
            }
            let regions = match &r.image {
                Some(i) => serde_json::to_string(&i.regions).map_err(|_| PackageError::Internal)?,
                None => "[]".to_owned(),
            };
            let evidence: Option<(i64, String, String, String)> = sqlx::query_as(
                "SELECT id, kind, sha256, title FROM evidence WHERE uuid = ? AND engagement_id = ?",
            )
            .bind(&r.evidence_uuid)
            .bind(self.eid)
            .fetch_optional(&mut *self.conn)
            .await?;
            let Some((evidence_id, kind, evidence_sha256, title)) = evidence else {
                continue;
            };
            // A copy with boxes belongs to a screenshot, redacted text to text
            // evidence, and nothing to an attached file. Anything else would
            // swap what is served for that evidence without the pages saying so.
            let fits = match kind.as_str() {
                "screenshot" => copy.is_some(),
                "file" => false,
                _ => copy.is_none(),
            };
            if !fits {
                return Err(PackageError::tampered(
                    "a redaction does not fit the kind of its evidence",
                ));
            }
            let local = self
                .local(
                    "SELECT r.id, r.origin_instance FROM evidence_redactions r
                     JOIN evidence v ON v.id = r.evidence_id
                     WHERE r.uuid = ? AND v.engagement_id = ?",
                    &r.uuid,
                )
                .await?;
            let owner = self.owner(&r.origin).to_owned();
            let spans = serde_json::to_string(&r.spans).map_err(|_| PackageError::Internal)?;
            match self.decide("a redaction", local, &r.origin) {
                Act::Insert => {
                    // One redaction per piece of evidence: another one here wins.
                    let taken: Option<(i64,)> =
                        sqlx::query_as("SELECT id FROM evidence_redactions WHERE evidence_id = ?")
                            .bind(evidence_id)
                            .fetch_optional(&mut *self.conn)
                            .await?;
                    if taken.is_some() {
                        self.changes.warnings.push(
                            "evidence already has a redaction here; the package's copy was not applied"
                                .into(),
                        );
                        continue;
                    }
                    if let Some(bytes) = copy {
                        self.verify_copy(files, r, bytes, &evidence_sha256, &title)
                            .await?;
                    }
                    let file_name = match copy {
                        Some(bytes) => Some(files.write(bytes).await?),
                        None => None,
                    };
                    sqlx::query(
                        "INSERT INTO evidence_redactions (uuid, evidence_id, body, body2,
                             original_sha256, redacted_sha256, spans, created_by, created_at,
                             origin_instance, file_name, mime, regions)
                         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                    )
                    .bind(&r.uuid)
                    .bind(evidence_id)
                    .bind(&r.body)
                    .bind(&r.body2)
                    .bind(&r.original_sha256)
                    .bind(&r.redacted_sha256)
                    .bind(&spans)
                    .bind(self.person(&r.created_by)?)
                    .bind(&r.created_at)
                    .bind(&owner)
                    .bind(file_name)
                    .bind(copy.map(|_| "image/png"))
                    .bind(&regions)
                    .execute(&mut *self.conn)
                    .await?;
                    self.changes.redactions.added += 1;
                }
                Act::Update(id) => {
                    // Only a changed redaction is written again; for a
                    // screenshot that means a new file, and the old one is
                    // noted for removal by the table's trigger.
                    let (same,): (bool,) = sqlx::query_as(
                        "SELECT redacted_sha256 IS ?1 AND original_sha256 IS ?2
                         FROM evidence_redactions WHERE id = ?3",
                    )
                    .bind(&r.redacted_sha256)
                    .bind(&r.original_sha256)
                    .bind(id)
                    .fetch_one(&mut *self.conn)
                    .await?;
                    if same {
                        continue;
                    }
                    if let Some(bytes) = copy {
                        self.verify_copy(files, r, bytes, &evidence_sha256, &title)
                            .await?;
                    }
                    let file_name = match copy {
                        Some(bytes) => Some(files.write(bytes).await?),
                        None => None,
                    };
                    let changed = sqlx::query(
                        "UPDATE evidence_redactions SET body = ?1, body2 = ?2, original_sha256 = ?3,
                                redacted_sha256 = ?4, spans = ?5, created_by = ?6, created_at = ?7,
                                file_name = ?9, mime = ?10, regions = ?11
                         WHERE id = ?8",
                    )
                    .bind(&r.body)
                    .bind(&r.body2)
                    .bind(&r.original_sha256)
                    .bind(&r.redacted_sha256)
                    .bind(&spans)
                    .bind(self.person(&r.created_by)?)
                    .bind(&r.created_at)
                    .bind(id)
                    .bind(file_name)
                    .bind(copy.map(|_| "image/png"))
                    .bind(&regions)
                    .execute(&mut *self.conn)
                    .await?;
                    self.changes.redactions.changed += changed.rows_affected() as u32;
                }
                Act::Skip => {}
            }
        }
        Ok(())
    }

    async fn cleanup(&mut self) -> Result<(), PackageError> {
        let pkg = self.pkg;
        for c in &pkg.contents.cleanup {
            let local = self
                .local(
                    "SELECT id, origin_instance FROM cleanup_items
                     WHERE uuid = ? AND engagement_id = ?",
                    &c.uuid,
                )
                .await?;
            let owner = self.owner(&c.origin).to_owned();
            match self.decide("a cleanup item", local, &c.origin) {
                Act::Insert => {
                    sqlx::query(
                        "INSERT INTO cleanup_items (uuid, engagement_id, kind, location, detail,
                             status, note, added_by, created_at, updated_at, origin_instance)
                         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                    )
                    .bind(&c.uuid)
                    .bind(self.eid)
                    .bind(&c.kind)
                    .bind(&c.location)
                    .bind(&c.detail)
                    .bind(&c.status)
                    .bind(&c.note)
                    .bind(&c.added_by)
                    .bind(&c.created_at)
                    .bind(&c.updated_at)
                    .bind(&owner)
                    .execute(&mut *self.conn)
                    .await?;
                    self.changes.cleanup.added += 1;
                }
                Act::Update(id) => {
                    let changed = sqlx::query(
                        "UPDATE cleanup_items SET kind = ?1, location = ?2, detail = ?3,
                                status = ?4, note = ?5, updated_at = ?6
                         WHERE id = ?7 AND (kind IS NOT ?1 OR location IS NOT ?2
                             OR detail IS NOT ?3 OR status IS NOT ?4 OR note IS NOT ?5)",
                    )
                    .bind(&c.kind)
                    .bind(&c.location)
                    .bind(&c.detail)
                    .bind(&c.status)
                    .bind(&c.note)
                    .bind(&c.updated_at)
                    .bind(id)
                    .execute(&mut *self.conn)
                    .await?;
                    self.changes.cleanup.changed += changed.rows_affected() as u32;
                }
                Act::Skip => {}
            }
        }
        Ok(())
    }

    // Credentials ------------------------------------------------------------

    /// Stored credentials, after the assets an entry can name. The same
    /// rules as for every owned row: the signer adds and changes its own,
    /// the PM also passes on other people's, and nothing a package says
    /// changes a row this RFWT owns.
    ///
    /// A secret is stored here only sealed, with this RFWT's own key. Where
    /// this RFWT does not seal its secrets, the entries are not stored at
    /// all: they are counted, and the result of the import says so.
    async fn credentials(&mut self) -> Result<(), PackageError> {
        use crate::backend::seal;
        use crate::model::{CredentialKind, CredentialStatus};
        let pkg = self.pkg;
        // Checked before anything is left out or stored, so a package is
        // refused for the same reasons on every RFWT. No message quotes a
        // secret.
        for c in &pkg.contents.credentials {
            if CredentialKind::from_key(&c.kind).is_none() {
                return Err(PackageError::format(format!(
                    "unknown credential kind {}",
                    c.kind
                )));
            }
            if CredentialStatus::from_key(&c.status).is_none() {
                return Err(PackageError::format(format!(
                    "unknown credential status {}",
                    c.status
                )));
            }
            if c.secret.is_empty() {
                return Err(PackageError::format("a credential without a secret"));
            }
        }
        if !seal::is_on(self.conn).await? {
            // Entries of this RFWT's own are never applied from a package,
            // so they are not counted as left out either.
            let left_out = pkg
                .contents
                .credentials
                .iter()
                .filter(|c| self.owner(&c.origin) != self.me)
                .count() as u32;
            if left_out > 0 {
                self.changes.credentials_left_out = left_out;
                self.changes.warnings.push(format!(
                    "{left_out} stored credentials in this file were NOT imported: RFWT keeps \
                     credentials only sealed, and this RFWT does not seal its secrets. Start \
                     it with RFWT_SECRETS_KEY_FILE or RFWT_SECRETS_PASSPHRASE set \
                     (docs/deployment.md), then import the sender's next file: it carries \
                     them again"
                ));
            }
            return Ok(());
        }
        for c in &pkg.contents.credentials {
            let local = self
                .local(
                    "SELECT id, origin_instance FROM credentials
                     WHERE uuid = ? AND engagement_id = ?",
                    &c.uuid,
                )
                .await?;
            let owner = self.owner(&c.origin).to_owned();
            let act = self.decide("a stored credential", local, &c.origin);
            if matches!(act, Act::Skip) {
                continue;
            }
            let asset: Option<(i64,)> = match &c.asset {
                Some(uuid) => {
                    sqlx::query_as("SELECT id FROM assets WHERE uuid = ? AND engagement_id = ?")
                        .bind(uuid)
                        .bind(self.eid)
                        .fetch_optional(&mut *self.conn)
                        .await?
                }
                None => None,
            };
            let asset = asset.map(|(id,)| id);
            match act {
                Act::Insert => {
                    // The row first: a sealed value is bound to its row id.
                    let (id,): (i64,) = sqlx::query_as(
                        "INSERT INTO credentials (uuid, engagement_id, kind, system, account,
                                                  found, status, notes, asset_id, added_by,
                                                  created_at, updated_at, origin_instance)
                         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) RETURNING id",
                    )
                    .bind(&c.uuid)
                    .bind(self.eid)
                    .bind(&c.kind)
                    .bind(&c.system)
                    .bind(&c.account)
                    .bind(&c.found)
                    .bind(&c.status)
                    .bind(&c.notes)
                    .bind(asset)
                    .bind(&c.added_by)
                    .bind(&c.created_at)
                    .bind(&c.updated_at)
                    .bind(&owner)
                    .fetch_one(&mut *self.conn)
                    .await?;
                    self.seal_credential(id, &c.secret).await?;
                    self.changes.credentials.added += 1;
                }
                Act::Update(id) => {
                    let changed = sqlx::query(
                        "UPDATE credentials SET kind = ?1, system = ?2, account = ?3,
                                found = ?4, status = ?5, notes = ?6, asset_id = ?7
                         WHERE id = ?8 AND (kind IS NOT ?1 OR system IS NOT ?2
                             OR account IS NOT ?3 OR found IS NOT ?4 OR status IS NOT ?5
                             OR notes IS NOT ?6 OR asset_id IS NOT ?7)",
                    )
                    .bind(&c.kind)
                    .bind(&c.system)
                    .bind(&c.account)
                    .bind(&c.found)
                    .bind(&c.status)
                    .bind(&c.notes)
                    .bind(asset)
                    .bind(id)
                    .execute(&mut *self.conn)
                    .await?
                    .rows_affected();
                    // The secret is sealed again only when it is another
                    // one: a sealed value differs each time it is made.
                    let stored: (Option<String>,) =
                        sqlx::query_as("SELECT secret FROM credentials WHERE id = ?")
                            .bind(id)
                            .fetch_one(&mut *self.conn)
                            .await?;
                    let same = match stored.0.as_deref() {
                        Some(sealed) if seal::is_sealed(sealed.as_bytes()) => {
                            seal::open_text(seal::CREDENTIAL_SECRET.row(id), sealed)
                                .is_ok_and(|plain| plain.as_str() == c.secret)
                        }
                        _ => false,
                    };
                    if !same {
                        self.seal_credential(id, &c.secret).await?;
                    }
                    if changed > 0 || !same {
                        sqlx::query("UPDATE credentials SET updated_at = ? WHERE id = ?")
                            .bind(&c.updated_at)
                            .bind(id)
                            .execute(&mut *self.conn)
                            .await?;
                        self.changes.credentials.changed += 1;
                    }
                }
                Act::Skip => {}
            }
        }
        Ok(())
    }

    /// Seals `secret` with this RFWT's key for the credential row `id`.
    async fn seal_credential(&mut self, id: i64, secret: &str) -> Result<(), PackageError> {
        use crate::backend::seal;
        let sealed =
            seal::seal_text_only(self.conn, seal::CREDENTIAL_SECRET.row(id), secret).await?;
        sqlx::query("UPDATE credentials SET secret = ? WHERE id = ?")
            .bind(sealed)
            .bind(id)
            .execute(&mut *self.conn)
            .await?;
        Ok(())
    }

    // Infrastructure ---------------------------------------------------------

    /// The team's own infrastructure, after the assets an implant can name.
    /// The same rules as for every owned row: the signer adds and changes
    /// its own, the PM also passes on other people's, and nothing a package
    /// says changes a row this RFWT owns. An asset that is not here, or a
    /// kind other than an implant naming one, leaves the item without it.
    async fn infrastructure(&mut self) -> Result<(), PackageError> {
        use crate::model::{InfraKind, InfraStatus};
        let pkg = self.pkg;
        for i in &pkg.contents.infrastructure {
            let Some(kind) = InfraKind::from_key(&i.kind) else {
                return Err(PackageError::format(format!(
                    "unknown infrastructure kind {}",
                    i.kind
                )));
            };
            if InfraStatus::from_key(&i.status).is_none() {
                return Err(PackageError::format(format!(
                    "unknown infrastructure status {}",
                    i.status
                )));
            }
            let local = self
                .local(
                    "SELECT id, origin_instance FROM infrastructure
                     WHERE uuid = ? AND engagement_id = ?",
                    &i.uuid,
                )
                .await?;
            let owner = self.owner(&i.origin).to_owned();
            let act = self.decide(
                &format!("infrastructure item \"{}\"", i.name),
                local,
                &i.origin,
            );
            if matches!(act, Act::Skip) {
                continue;
            }
            let asset: Option<(i64,)> = match &i.asset {
                Some(uuid) if kind == InfraKind::Implant => {
                    sqlx::query_as("SELECT id FROM assets WHERE uuid = ? AND engagement_id = ?")
                        .bind(uuid)
                        .bind(self.eid)
                        .fetch_optional(&mut *self.conn)
                        .await?
                }
                _ => None,
            };
            let asset = asset.map(|(id,)| id);
            match act {
                Act::Insert => {
                    sqlx::query(
                        "INSERT INTO infrastructure (uuid, engagement_id, kind, name, address,
                                                     status, notes, asset_id, added_by,
                                                     created_at, updated_at, origin_instance)
                         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                    )
                    .bind(&i.uuid)
                    .bind(self.eid)
                    .bind(&i.kind)
                    .bind(&i.name)
                    .bind(&i.address)
                    .bind(&i.status)
                    .bind(&i.notes)
                    .bind(asset)
                    .bind(&i.added_by)
                    .bind(&i.created_at)
                    .bind(&i.updated_at)
                    .bind(&owner)
                    .execute(&mut *self.conn)
                    .await?;
                    self.changes.infrastructure.added += 1;
                }
                Act::Update(id) => {
                    let changed = sqlx::query(
                        "UPDATE infrastructure SET kind = ?1, name = ?2, address = ?3,
                                status = ?4, notes = ?5, asset_id = ?6, updated_at = ?7
                         WHERE id = ?8 AND (kind IS NOT ?1 OR name IS NOT ?2
                             OR address IS NOT ?3 OR status IS NOT ?4 OR notes IS NOT ?5
                             OR asset_id IS NOT ?6)",
                    )
                    .bind(&i.kind)
                    .bind(&i.name)
                    .bind(&i.address)
                    .bind(&i.status)
                    .bind(&i.notes)
                    .bind(asset)
                    .bind(&i.updated_at)
                    .bind(id)
                    .execute(&mut *self.conn)
                    .await?;
                    self.changes.infrastructure.changed += changed.rows_affected() as u32;
                }
                Act::Skip => {}
            }
        }
        Ok(())
    }

    // Assets ----------------------------------------------------------------

    /// Assets and their links to findings, after the findings they refer to.
    async fn assets(&mut self) -> Result<(), PackageError> {
        let pkg = self.pkg;
        for a in &pkg.contents.assets.assets {
            if crate::model::AssetKind::from_key(&a.kind).is_none() {
                return Err(PackageError::format(format!(
                    "unknown asset kind {}",
                    a.kind
                )));
            }
            let local = self
                .local(
                    "SELECT id, origin_instance FROM assets WHERE uuid = ? AND engagement_id = ?",
                    &a.uuid,
                )
                .await?;
            let owner = self.owner(&a.origin).to_owned();
            match self.decide(&format!("asset \"{}\"", a.name), local, &a.origin) {
                Act::Insert => {
                    sqlx::query(
                        "INSERT INTO assets (uuid, engagement_id, name, kind, addresses, notes,
                                             added_by, created_at, updated_at, origin_instance)
                         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                    )
                    .bind(&a.uuid)
                    .bind(self.eid)
                    .bind(&a.name)
                    .bind(&a.kind)
                    .bind(&a.addresses)
                    .bind(&a.notes)
                    .bind(&a.added_by)
                    .bind(&a.created_at)
                    .bind(&a.updated_at)
                    .bind(&owner)
                    .execute(&mut *self.conn)
                    .await?;
                    self.changes.assets.added += 1;
                }
                Act::Update(id) => {
                    let changed = sqlx::query(
                        "UPDATE assets SET name = ?1, kind = ?2, addresses = ?3, notes = ?4,
                                updated_at = ?5
                         WHERE id = ?6 AND (name IS NOT ?1 OR kind IS NOT ?2
                             OR addresses IS NOT ?3 OR notes IS NOT ?4)",
                    )
                    .bind(&a.name)
                    .bind(&a.kind)
                    .bind(&a.addresses)
                    .bind(&a.notes)
                    .bind(&a.updated_at)
                    .bind(id)
                    .execute(&mut *self.conn)
                    .await?;
                    self.changes.assets.changed += changed.rows_affected() as u32;
                }
                Act::Skip => {}
            }
        }
        for l in &pkg.contents.assets.links {
            let owner = self.owner(&l.origin).to_owned();
            // Links made on this RFWT come back as relays and stay as they are.
            if owner == self.me {
                continue;
            }
            if !self.may_add(&owner) {
                self.warn_foreign();
                continue;
            }
            sqlx::query(
                "INSERT OR IGNORE INTO finding_assets (finding_id, asset_id, origin_instance)
                 SELECT f.id, a.id, ?3
                 FROM findings f, assets a
                 WHERE f.uuid = ?1 AND f.engagement_id = ?4
                   AND a.uuid = ?2 AND a.engagement_id = ?4",
            )
            .bind(&l.finding)
            .bind(&l.asset)
            .bind(&owner)
            .bind(self.eid)
            .execute(&mut *self.conn)
            .await?;
        }
        // Evidence and log entries linked to an asset: the same rules as the
        // links of findings. A link whose row or asset is not here is left out.
        for (links, sql) in [
            (
                &pkg.contents.assets.evidence_links,
                "INSERT OR IGNORE INTO evidence_assets (evidence_id, asset_id, origin_instance)
                 SELECT v.id, a.id, ?3
                 FROM evidence v, assets a
                 WHERE v.uuid = ?1 AND v.engagement_id = ?4
                   AND a.uuid = ?2 AND a.engagement_id = ?4",
            ),
            (
                &pkg.contents.assets.oplog_links,
                "INSERT OR IGNORE INTO oplog_assets (oplog_id, asset_id, origin_instance)
                 SELECT o.id, a.id, ?3
                 FROM oplog_entries o, assets a
                 WHERE o.uuid = ?1 AND o.engagement_id = ?4
                   AND a.uuid = ?2 AND a.engagement_id = ?4",
            ),
        ] {
            for l in links {
                let owner = self.owner(&l.origin).to_owned();
                if owner == self.me {
                    continue;
                }
                if !self.may_add(&owner) {
                    self.warn_foreign();
                    continue;
                }
                sqlx::query(sql)
                    .bind(&l.row)
                    .bind(&l.asset)
                    .bind(&owner)
                    .bind(self.eid)
                    .execute(&mut *self.conn)
                    .await?;
            }
        }
        Ok(())
    }

    /// Replaces who findings are assigned to with the PM's. Only called for
    /// packages from the manager; one without `assignees.json` means none.
    /// An assignment for a finding that is not here is skipped with a warning.
    async fn assignees(&mut self) -> Result<(), PackageError> {
        let pkg = self.pkg;
        let old: Vec<(String, String)> = sqlx::query_as(
            "SELECT f.uuid, u.uuid FROM finding_assignees a
             JOIN findings f ON f.id = a.finding_id
             JOIN users u ON u.id = a.assignee_user_id
             WHERE f.engagement_id = ?",
        )
        .bind(self.eid)
        .fetch_all(&mut *self.conn)
        .await?;
        sqlx::query(
            "DELETE FROM finding_assignees
             WHERE finding_id IN (SELECT id FROM findings WHERE engagement_id = ?)",
        )
        .bind(self.eid)
        .execute(&mut *self.conn)
        .await?;
        let mut now = BTreeSet::new();
        for a in &pkg.contents.assignees {
            let user = self.person(&a.user_uuid)?;
            let by = self.person_opt(&a.assigned_by)?;
            let finding: Option<(i64,)> =
                sqlx::query_as("SELECT id FROM findings WHERE uuid = ? AND engagement_id = ?")
                    .bind(&a.finding_uuid)
                    .bind(self.eid)
                    .fetch_optional(&mut *self.conn)
                    .await?;
            let Some((finding,)) = finding else {
                self.changes
                    .warnings
                    .push("an assignment for a finding that is not here was skipped".into());
                continue;
            };
            sqlx::query(
                "INSERT INTO finding_assignees (finding_id, assignee_user_id, assigned_by,
                                                assigned_at)
                 VALUES (?1, ?2, ?3, ?4)
                 ON CONFLICT (finding_id) DO UPDATE SET
                    assignee_user_id = excluded.assignee_user_id,
                    assigned_by = excluded.assigned_by,
                    assigned_at = excluded.assigned_at",
            )
            .bind(finding)
            .bind(user)
            .bind(by)
            .bind(&a.assigned_at)
            .execute(&mut *self.conn)
            .await?;
            now.insert((a.finding_uuid.clone(), a.user_uuid.clone()));
        }
        let old: BTreeSet<_> = old.into_iter().collect();
        self.changes.assignees.added = now.difference(&old).count() as u32;
        self.changes.assignees.removed = old.difference(&now).count() as u32;
        Ok(())
    }

    // Taxonomy -------------------------------------------------------------

    /// CWE and ATT&CK ids the signer put on findings and log entries. They
    /// are added to rows that exist here; an id the signer owns and no longer
    /// sends is removed in [`Self::deletions`]. Ids are checked for form, not
    /// against the bundled list: the sender's list may be newer than this one.
    async fn taxonomy(&mut self) -> Result<(), PackageError> {
        use crate::taxonomy_data::{Kind, canonical};
        let pkg = self.pkg;
        for t in &pkg.contents.taxonomy {
            let bad = |what: &str| PackageError::format(format!("taxonomy.json: bad {what}"));
            let kind = Kind::from_key(&t.kind).ok_or_else(|| bad("kind"))?;
            let id = canonical(kind, &t.id).ok_or_else(|| bad("id"))?;
            let (parent_sql, link_sql, insert_sql) = match (t.parent.as_str(), kind) {
                ("finding", _) => (
                    "SELECT id FROM findings WHERE uuid = ? AND engagement_id = ?",
                    "SELECT 1 FROM finding_weaknesses
                     WHERE finding_id = ?1 AND kind = ?2 AND ref_id = ?3",
                    "INSERT INTO finding_weaknesses (finding_id, kind, ref_id, origin_instance)
                     VALUES (?1, ?2, ?3, ?4)",
                ),
                ("oplog", Kind::Attack) => (
                    "SELECT id FROM oplog_entries WHERE uuid = ? AND engagement_id = ?",
                    "SELECT 1 FROM oplog_techniques
                     WHERE oplog_id = ?1 AND ?2 = 'attack' AND technique = ?3",
                    "INSERT INTO oplog_techniques (oplog_id, technique, origin_instance)
                     VALUES (?1, ?3, ?4)",
                ),
                _ => return Err(bad("parent")),
            };
            let owner = self.owner(&t.origin).to_owned();
            if owner == self.me {
                continue;
            }
            let parent: Option<(i64,)> = sqlx::query_as(parent_sql)
                .bind(&t.uuid)
                .bind(self.eid)
                .fetch_optional(&mut *self.conn)
                .await?;
            let Some((parent,)) = parent else { continue };
            let have = sqlx::query(link_sql)
                .bind(parent)
                .bind(kind.key())
                .bind(&id)
                .fetch_optional(&mut *self.conn)
                .await?;
            if have.is_some() {
                continue;
            }
            if !self.may_add(&owner) {
                self.warn_foreign();
                continue;
            }
            sqlx::query(insert_sql)
                .bind(parent)
                .bind(kind.key())
                .bind(&id)
                .bind(&owner)
                .execute(&mut *self.conn)
                .await?;
            self.changes.taxonomy.added += 1;
        }
        Ok(())
    }

    // Scope ----------------------------------------------------------------

    /// Replaces the rules of engagement with the PM's. Only called for
    /// packages from the manager; one without `scope.json` means none.
    async fn scope(&mut self) -> Result<(), PackageError> {
        let new = &self.pkg.contents.scope;
        let conn = &mut *self.conn;
        let old: Vec<(String, String, String, String)> = sqlx::query_as(
            "SELECT section, value, detail, note FROM scope_entries WHERE engagement_id = ?",
        )
        .bind(self.eid)
        .fetch_all(&mut *conn)
        .await?;
        let old: BTreeSet<_> = old.into_iter().collect();
        let now: BTreeSet<_> = new
            .entries
            .iter()
            .map(|e| {
                (
                    e.section.clone(),
                    e.value.clone(),
                    e.detail.clone(),
                    e.note.clone(),
                )
            })
            .collect();
        self.changes.scope.added = now.difference(&old).count() as u32;
        self.changes.scope.removed = old.difference(&now).count() as u32;
        let rules: Option<(String,)> =
            sqlx::query_as("SELECT rules FROM scope_rules WHERE engagement_id = ?")
                .bind(self.eid)
                .fetch_optional(&mut *conn)
                .await?;
        if rules.map(|(r,)| r).unwrap_or_default() != new.rules {
            self.changes.scope.changed = 1;
        }
        for sql in [
            "DELETE FROM scope_entries WHERE engagement_id = ?",
            "DELETE FROM scope_rules WHERE engagement_id = ?",
        ] {
            sqlx::query(sql).bind(self.eid).execute(&mut *conn).await?;
        }
        for e in &new.entries {
            if crate::model::ScopeSection::from_key(&e.section).is_none() {
                return Err(PackageError::format(format!(
                    "unknown scope section {}",
                    e.section
                )));
            }
            sqlx::query(
                "INSERT INTO scope_entries (engagement_id, section, value, detail, note,
                                            added_by, created_at)
                 VALUES (?, ?, ?, ?, ?, ?, ?)",
            )
            .bind(self.eid)
            .bind(&e.section)
            .bind(&e.value)
            .bind(&e.detail)
            .bind(&e.note)
            .bind(&e.added_by)
            .bind(&e.created_at)
            .execute(&mut *conn)
            .await?;
        }
        if !new.rules.is_empty() {
            sqlx::query("INSERT INTO scope_rules (engagement_id, rules) VALUES (?, ?)")
                .bind(self.eid)
                .bind(&new.rules)
                .execute(&mut *conn)
                .await?;
        }
        Ok(())
    }

    /// Rows the signer owns here that its snapshot no longer has. From the
    /// PM's RFWT this also removes checklist items it took off.
    async fn deletions(&mut self, files: &mut Files<'_>) -> Result<(), PackageError> {
        let c = &self.pkg.contents;
        let keep = |list: Vec<&String>| list.into_iter().cloned().collect::<BTreeSet<String>>();
        let links = keep(
            c.evidence
                .iter()
                .flat_map(|v| v.links.iter().map(|l| &l.uuid))
                .collect(),
        );
        let evidence = keep(c.evidence.iter().map(|v| &v.uuid).collect());
        let oplog = keep(c.oplog.iter().map(|o| &o.uuid).collect());
        let cleanup = keep(c.cleanup.iter().map(|x| &x.uuid).collect());
        let assets = keep(c.assets.assets.iter().map(|x| &x.uuid).collect());
        let infrastructure = keep(c.infrastructure.iter().map(|x| &x.uuid).collect());
        let credentials = keep(c.credentials.iter().map(|x| &x.uuid).collect());
        let asset_links: BTreeSet<String> = c
            .assets
            .links
            .iter()
            .map(|l| format!("{}/{}", l.finding, l.asset))
            .collect();
        let evidence_asset_links: BTreeSet<String> = c
            .assets
            .evidence_links
            .iter()
            .map(|l| format!("{}/{}", l.row, l.asset))
            .collect();
        let oplog_asset_links: BTreeSet<String> = c
            .assets
            .oplog_links
            .iter()
            .map(|l| format!("{}/{}", l.row, l.asset))
            .collect();
        let redactions = keep(c.redactions.iter().map(|x| &x.uuid).collect());
        let comments = keep(
            c.checklist
                .iter()
                .flat_map(|i| i.comments.iter().map(|x| &x.uuid))
                .collect(),
        );
        let findings = keep(c.findings.iter().map(|f| &f.uuid).collect());
        let items = keep(c.checklist.iter().map(|i| &i.uuid).collect());

        // Owned rows of the signer: select, delete, what to keep, counter.
        type Step<'a> = (
            &'static str,
            &'static str,
            &'a BTreeSet<String>,
            Option<fn(&mut Changes) -> &mut u32>,
        );
        let plan: [Step; 13] = [
            (
                "SELECT id, uuid FROM credentials
                 WHERE engagement_id = ?1 AND origin_instance = ?2",
                "DELETE FROM credentials WHERE id = ?",
                &credentials,
                Some(|c| &mut c.credentials.removed),
            ),
            (
                "SELECT id, uuid FROM infrastructure
                 WHERE engagement_id = ?1 AND origin_instance = ?2",
                "DELETE FROM infrastructure WHERE id = ?",
                &infrastructure,
                Some(|c| &mut c.infrastructure.removed),
            ),
            (
                "SELECT l.rowid, v.uuid || '/' || a.uuid FROM evidence_assets l
                 JOIN evidence v ON v.id = l.evidence_id JOIN assets a ON a.id = l.asset_id
                 WHERE a.engagement_id = ?1 AND l.origin_instance = ?2",
                "DELETE FROM evidence_assets WHERE rowid = ?",
                &evidence_asset_links,
                None,
            ),
            (
                "SELECT l.rowid, o.uuid || '/' || a.uuid FROM oplog_assets l
                 JOIN oplog_entries o ON o.id = l.oplog_id JOIN assets a ON a.id = l.asset_id
                 WHERE a.engagement_id = ?1 AND l.origin_instance = ?2",
                "DELETE FROM oplog_assets WHERE rowid = ?",
                &oplog_asset_links,
                None,
            ),
            (
                "SELECT l.rowid, f.uuid || '/' || a.uuid FROM finding_assets l
                 JOIN findings f ON f.id = l.finding_id JOIN assets a ON a.id = l.asset_id
                 WHERE a.engagement_id = ?1 AND l.origin_instance = ?2",
                "DELETE FROM finding_assets WHERE rowid = ?",
                &asset_links,
                None,
            ),
            (
                "SELECT id, uuid FROM assets WHERE engagement_id = ?1 AND origin_instance = ?2",
                "DELETE FROM assets WHERE id = ?",
                &assets,
                Some(|c| &mut c.assets.removed),
            ),
            (
                "SELECT r.id, r.uuid FROM evidence_redactions r
                 JOIN evidence v ON v.id = r.evidence_id
                 WHERE v.engagement_id = ?1 AND r.origin_instance = ?2",
                "DELETE FROM evidence_redactions WHERE id = ?",
                &redactions,
                Some(|c| &mut c.redactions.removed),
            ),
            (
                "SELECT id, uuid FROM cleanup_items
                 WHERE engagement_id = ?1 AND origin_instance = ?2",
                "DELETE FROM cleanup_items WHERE id = ?",
                &cleanup,
                Some(|c| &mut c.cleanup.removed),
            ),
            (
                "SELECT l.id, l.uuid FROM evidence_links l JOIN evidence v ON v.id = l.evidence_id
                 WHERE v.engagement_id = ?1 AND l.origin_instance = ?2",
                "DELETE FROM evidence_links WHERE id = ?",
                &links,
                None,
            ),
            (
                "SELECT id, uuid FROM evidence WHERE engagement_id = ?1 AND origin_instance = ?2",
                "DELETE FROM evidence WHERE id = ?",
                &evidence,
                Some(|c| &mut c.evidence.removed),
            ),
            (
                "SELECT id, uuid FROM oplog_entries
                 WHERE engagement_id = ?1 AND origin_instance = ?2",
                "DELETE FROM oplog_entries WHERE id = ?",
                &oplog,
                Some(|c| &mut c.oplog.removed),
            ),
            (
                "SELECT c.id, c.uuid FROM checklist_comments c
                 JOIN checklist_items i ON i.id = c.item_id
                 WHERE i.engagement_id = ?1 AND c.origin_instance = ?2",
                "DELETE FROM checklist_comments WHERE id = ?",
                &comments,
                Some(|c| &mut c.comments.removed),
            ),
            (
                "SELECT id, uuid FROM findings WHERE engagement_id = ?1 AND origin_instance = ?2",
                "DELETE FROM findings WHERE id = ?",
                &findings,
                Some(|c| &mut c.findings.removed),
            ),
        ];
        for (select, delete, keep, counter) in plan {
            let rows: Vec<(i64, String)> = sqlx::query_as(select)
                .bind(self.eid)
                .bind(&self.signer)
                .fetch_all(&mut *self.conn)
                .await?;
            for (id, uuid) in rows {
                if keep.contains(&uuid) {
                    continue;
                }
                if delete.starts_with("DELETE FROM evidence WHERE") {
                    let (file,): (Option<String>,) =
                        sqlx::query_as("SELECT file_name FROM evidence WHERE id = ?")
                            .bind(id)
                            .fetch_one(&mut *self.conn)
                            .await?;
                    files.obsolete.extend(file);
                }
                sqlx::query(delete)
                    .bind(id)
                    .execute(&mut *self.conn)
                    .await?;
                if let Some(counter) = counter {
                    *counter(&mut self.changes) += 1;
                }
            }
        }
        // Ids the signer owns that its snapshot no longer has.
        // In the form the ids are stored in, so one written another way in a
        // hand-made package is not added and then taken away again.
        let sent: BTreeSet<(&str, &str, &str, String)> = c
            .taxonomy
            .iter()
            .map(|t| {
                let id = crate::taxonomy_data::Kind::from_key(&t.kind)
                    .and_then(|k| crate::taxonomy_data::canonical(k, &t.id))
                    .unwrap_or_else(|| t.id.clone());
                (t.parent.as_str(), t.uuid.as_str(), t.kind.as_str(), id)
            })
            .collect();
        for (parent, select, delete) in [
            (
                "finding",
                "SELECT w.id, f.uuid, w.kind, w.ref_id
                 FROM finding_weaknesses w JOIN findings f ON f.id = w.finding_id
                 WHERE f.engagement_id = ?1 AND w.origin_instance = ?2",
                "DELETE FROM finding_weaknesses WHERE id = ?",
            ),
            (
                "oplog",
                "SELECT t.id, o.uuid, 'attack', t.technique
                 FROM oplog_techniques t JOIN oplog_entries o ON o.id = t.oplog_id
                 WHERE o.engagement_id = ?1 AND t.origin_instance = ?2",
                "DELETE FROM oplog_techniques WHERE id = ?",
            ),
        ] {
            let rows: Vec<(i64, String, String, String)> = sqlx::query_as(select)
                .bind(self.eid)
                .bind(&self.signer)
                .fetch_all(&mut *self.conn)
                .await?;
            for (id, uuid, kind, ref_id) in rows {
                if sent.contains(&(parent, uuid.as_str(), kind.as_str(), ref_id.clone())) {
                    continue;
                }
                sqlx::query(delete)
                    .bind(id)
                    .execute(&mut *self.conn)
                    .await?;
                self.changes.taxonomy.removed += 1;
            }
        }
        if self.from_manager {
            let rows: Vec<(i64, String)> =
                sqlx::query_as("SELECT id, uuid FROM checklist_items WHERE engagement_id = ?")
                    .bind(self.eid)
                    .fetch_all(&mut *self.conn)
                    .await?;
            for (id, uuid) in rows {
                if !items.contains(&uuid) {
                    sqlx::query("DELETE FROM checklist_items WHERE id = ?")
                        .bind(id)
                        .execute(&mut *self.conn)
                        .await?;
                    self.changes.checklist.removed += 1;
                }
            }
        }
        Ok(())
    }

    /// Every chain entry not held here yet, exactly as signed.
    /// Activity entries are added under the same rule as rows: a signer adds
    /// to its own chain, and only the PM's RFWT passes on the chains of
    /// others. Chains are hash chains, not signed per RFWT, so without this a
    /// field copy could write entries into another RFWT's history, and that
    /// RFWT's real packages would then be refused as differing from it.
    async fn activity(&mut self) -> Result<(), PackageError> {
        let pkg = self.pkg;
        for a in &pkg.contents.activity {
            if !self.may_add(&a.instance_id) {
                // Entries this RFWT already holds come back in every package
                // and are not news; one it does not hold is not taken.
                let held: Option<(i64,)> =
                    sqlx::query_as("SELECT 1 FROM activity WHERE uuid = ? AND engagement_id = ?")
                        .bind(&a.uuid)
                        .bind(self.eid)
                        .fetch_optional(&mut *self.conn)
                        .await?;
                if held.is_none() {
                    self.warn_foreign();
                }
                continue;
            }
            let done = sqlx::query(
                "INSERT OR IGNORE INTO activity (uuid, engagement_id, actor, action, summary, at,
                                                 instance_id, lseq, prev_hash, hash)
                 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            )
            .bind(&a.uuid)
            .bind(self.eid)
            .bind(&a.actor)
            .bind(&a.action)
            .bind(&a.summary)
            .bind(&a.at)
            .bind(&a.instance_id)
            .bind(a.lseq)
            .bind(&a.prev_hash)
            .bind(&a.hash)
            .execute(&mut *self.conn)
            .await?;
            self.changes.activity += done.rows_affected() as u32;
        }
        Ok(())
    }
}
