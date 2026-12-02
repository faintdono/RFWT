//! Writing a verified package into this instance.
//!
//! Phase 3 covers one case: an issue package from the PM creating a new field
//! workspace. Everything is written in one transaction, keeping the UUIDs,
//! so later packages in either direction refer to the same rows.

use std::{collections::HashMap, path::Path};

use sqlx::{SqliteConnection, SqlitePool};

use super::{Kind, Opened, PackageError, history};
use crate::backend::{activity, files};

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
        })?;

    // Screenshots first, so the transaction only commits once every file is
    // on disk. Removed again if anything fails.
    tokio::fs::create_dir_all(files_dir)
        .await
        .map_err(|e| io_error(files_dir, e))?;
    let mut written: Vec<String> = Vec::new();
    let mut file_of: HashMap<&str, String> = HashMap::new();
    let result = async {
        for (sha, bytes) in &pkg.contents.blobs {
            let name = files::random_name()?;
            tokio::fs::write(files_dir.join(&name), bytes)
                .await
                .map_err(|e| io_error(files_dir, e))?;
            written.push(name.clone());
            file_of.insert(sha.as_str(), name);
        }
        let mut tx = pool.begin_with("BEGIN IMMEDIATE").await?;
        let imported = write_all(&mut tx, pkg, &tester.uuid, &file_of, confirmed).await?;
        tx.commit().await?;
        Ok(imported)
    }
    .await;
    if result.is_err() {
        files::remove(files_dir, written).await;
    }
    result
}

fn io_error(dir: &Path, e: std::io::Error) -> PackageError {
    eprintln!("files folder {}: {e}", dir.display());
    PackageError::Invalid(format!(
        "Could not write to the files folder {}.",
        dir.display()
    ))
}

async fn write_all(
    conn: &mut SqliteConnection,
    pkg: &Opened,
    tester_uuid: &str,
    file_of: &HashMap<&str, String>,
    confirmed: bool,
) -> Result<Imported, PackageError> {
    let (engagements, users): (i64, i64) =
        sqlx::query_as("SELECT (SELECT COUNT(*) FROM engagements), (SELECT COUNT(*) FROM users)")
            .fetch_one(&mut *conn)
            .await?;
    if engagements > 0 || users > 0 {
        return Err(PackageError::Rejected(
            "a field workspace is created empty from one issue package; this one already has \
             data"
                .into(),
        ));
    }
    // Signer, sequence and chains (an empty instance has no history, but
    // this also refuses a package this instance made itself).
    history::check(conn, pkg).await?;

    let c = &pkg.contents;
    let e = c.engagement.as_ref().ok_or(PackageError::Internal)?;

    // People.
    let mut user_id: HashMap<&str, i64> = HashMap::new();
    let mut tester = None;
    for p in &e.people {
        let is_tester = p.uuid == tester_uuid;
        let (id,): (i64,) = sqlx::query_as(
            "INSERT INTO users (uuid, username, display_name, password_hash, is_admin, disabled)
             VALUES (?, ?, ?, ?, 0, ?) RETURNING id",
        )
        .bind(&p.uuid)
        .bind(&p.username)
        .bind(&p.display_name)
        .bind(NO_PASSWORD)
        .bind(!is_tester)
        .fetch_one(&mut *conn)
        .await?;
        user_id.insert(&p.uuid, id);
        if is_tester {
            tester = Some((id, p.username.clone()));
        }
    }
    let (tester_id, tester_name) = tester.ok_or(PackageError::Internal)?;
    let person = |uuid: &str| {
        user_id
            .get(uuid)
            .copied()
            .ok_or_else(|| PackageError::format(format!("unknown person {uuid}")))
    };
    let person_opt = |uuid: &Option<String>| uuid.as_deref().map(person).transpose();

    // Engagement, team and custom fields.
    let (eid,): (i64,) = sqlx::query_as(
        "INSERT INTO engagements (uuid, name, client, kind, starts_on, ends_on, status, scope,
                                  created_at, managed_by, handoff_state)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'issued') RETURNING id",
    )
    .bind(&e.uuid)
    .bind(&e.name)
    .bind(&e.client)
    .bind(&e.kind)
    .bind(&e.starts_on)
    .bind(&e.ends_on)
    .bind(&e.status)
    .bind(&e.scope)
    .bind(&e.created_at)
    .bind(&pkg.manifest.signer.instance_id)
    .fetch_one(&mut *conn)
    .await?;
    for m in &e.members {
        sqlx::query("INSERT INTO members (engagement_id, user_id, role) VALUES (?, ?, ?)")
            .bind(eid)
            .bind(person(&m.user_uuid)?)
            .bind(&m.role)
            .execute(&mut *conn)
            .await?;
    }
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
                    "UPDATE engagement_field_defs SET uuid = ?, key = ?, label = ?, field_type = ?,
                            required = ?, placeholder = ?, help_text = ?, sort_order = ?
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
                    "INSERT INTO engagement_field_defs (uuid, key, label, field_type, required,
                                                        placeholder, help_text, sort_order)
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
            "INSERT INTO engagement_field_values (engagement_id, field_id, value) VALUES (?, ?, ?)",
        )
        .bind(eid)
        .bind(field_id)
        .bind(&f.value)
        .execute(&mut *conn)
        .await?;
    }

    // Finding library: the PM's copy replaces templates of the same name.
    for t in &c.library {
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
            "UPDATE finding_templates SET uuid = ?1, title = ?2, severity = ?3, cvss_vector = ?4,
                    description = ?5, impact = ?6, remediation = ?7, refs = ?8, updated_at = ?9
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

    // Findings.
    let mut finding_id: HashMap<&str, i64> = HashMap::new();
    for f in &c.findings {
        let (id,): (i64,) = sqlx::query_as(
            "INSERT INTO findings (uuid, engagement_id, title, severity, target, description,
                                   impact, remediation, refs, cvss_vector, checklist_ref,
                                   created_by, created_at, updated_at)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) RETURNING id",
        )
        .bind(&f.uuid)
        .bind(eid)
        .bind(&f.title)
        .bind(&f.severity)
        .bind(&f.target)
        .bind(&f.description)
        .bind(&f.impact)
        .bind(&f.remediation)
        .bind(&f.refs)
        .bind(&f.cvss_vector)
        .bind(&f.checklist_ref)
        .bind(person(&f.created_by)?)
        .bind(&f.created_at)
        .bind(&f.updated_at)
        .fetch_one(&mut *conn)
        .await?;
        finding_id.insert(&f.uuid, id);
    }
    let finding = |uuid: &Option<String>| -> Result<Option<i64>, PackageError> {
        uuid.as_deref()
            .map(|u| {
                finding_id
                    .get(u)
                    .copied()
                    .ok_or_else(|| PackageError::format(format!("unknown finding {u}")))
            })
            .transpose()
    };

    // Checklist.
    let mut item_id: HashMap<&str, i64> = HashMap::new();
    for i in &c.checklist {
        let (id,): (i64,) = sqlx::query_as(
            "INSERT INTO checklist_items (uuid, engagement_id, position, source, ref, category,
                                          title, status, note, updated_by, updated_at)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) RETURNING id",
        )
        .bind(&i.uuid)
        .bind(eid)
        .bind(i.position)
        .bind(&i.source)
        .bind(&i.item_ref)
        .bind(&i.category)
        .bind(&i.title)
        .bind(&i.status)
        .bind(&i.note)
        .bind(person_opt(&i.updated_by)?)
        .bind(&i.updated_at)
        .fetch_one(&mut *conn)
        .await?;
        item_id.insert(&i.uuid, id);
        for cm in &i.comments {
            sqlx::query(
                "INSERT INTO checklist_comments (uuid, item_id, user_id, body, created_at)
                 VALUES (?, ?, ?, ?, ?)",
            )
            .bind(&cm.uuid)
            .bind(id)
            .bind(person(&cm.user_uuid)?)
            .bind(&cm.body)
            .bind(&cm.created_at)
            .execute(&mut *conn)
            .await?;
        }
    }

    // Evidence and its links.
    for v in &c.evidence {
        let file_name = if v.kind == "screenshot" {
            Some(
                file_of
                    .get(v.sha256.as_str())
                    .ok_or(PackageError::Internal)?
                    .clone(),
            )
        } else {
            None
        };
        let (id,): (i64,) = sqlx::query_as(
            "INSERT INTO evidence (uuid, engagement_id, kind, title, body, body2, file_name,
                                   original_name, mime, sha256, created_by, created_at)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) RETURNING id",
        )
        .bind(&v.uuid)
        .bind(eid)
        .bind(&v.kind)
        .bind(&v.title)
        .bind(&v.body)
        .bind(&v.body2)
        .bind(file_name)
        .bind(&v.original_name)
        .bind(&v.mime)
        .bind(&v.sha256)
        .bind(person(&v.created_by)?)
        .bind(&v.created_at)
        .fetch_one(&mut *conn)
        .await?;
        for l in &v.links {
            let item =
                l.checklist_item_uuid
                    .as_deref()
                    .map(|u| {
                        item_id.get(u).copied().ok_or_else(|| {
                            PackageError::format(format!("unknown checklist item {u}"))
                        })
                    })
                    .transpose()?;
            sqlx::query(
                "INSERT INTO evidence_links (uuid, evidence_id, finding_id, checklist_item_id,
                                             created_by, created_at)
                 VALUES (?, ?, ?, ?, ?, ?)",
            )
            .bind(&l.uuid)
            .bind(id)
            .bind(finding(&l.finding_uuid)?)
            .bind(item)
            .bind(person_opt(&l.created_by)?)
            .bind(&l.created_at)
            .execute(&mut *conn)
            .await?;
        }
    }

    // Operation log.
    for o in &c.oplog {
        sqlx::query(
            "INSERT INTO oplog_entries (uuid, engagement_id, at, operator_id, operator, source,
                                        destination, user_context, tool, command, output, note,
                                        finding_id, created_at)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(&o.uuid)
        .bind(eid)
        .bind(&o.at)
        .bind(person_opt(&o.operator_uuid)?)
        .bind(&o.operator)
        .bind(&o.source)
        .bind(&o.destination)
        .bind(&o.user_context)
        .bind(&o.tool)
        .bind(&o.command)
        .bind(&o.output)
        .bind(&o.note)
        .bind(finding(&o.finding_uuid)?)
        .bind(&o.created_at)
        .execute(&mut *conn)
        .await?;
    }

    // Activity: the other instances' chains, exactly as signed.
    for a in &c.activity {
        sqlx::query(
            "INSERT INTO activity (uuid, engagement_id, actor, action, summary, at, instance_id,
                                   lseq, prev_hash, hash)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(&a.uuid)
        .bind(eid)
        .bind(&a.actor)
        .bind(&a.action)
        .bind(&a.summary)
        .bind(&a.at)
        .bind(&a.instance_id)
        .bind(a.lseq)
        .bind(&a.prev_hash)
        .bind(&a.hash)
        .execute(&mut *conn)
        .await?;
    }

    history::pin(conn, pkg, "PM", confirmed).await?;
    history::record_incoming(conn, pkg, eid).await?;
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
            if confirmed {
                ", fingerprint confirmed"
            } else {
                ", fingerprint NOT confirmed"
            }
        ),
    )
    .await?;

    Ok(Imported {
        engagement_id: eid,
        user_id: tester_id,
        username: tester_name,
    })
}
