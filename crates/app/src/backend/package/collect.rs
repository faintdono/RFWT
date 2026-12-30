//! Reading an engagement out of the database into a package, and recording
//! the packages this instance makes.

use std::{
    collections::{BTreeMap, BTreeSet, HashMap},
    path::Path,
};

use ed25519_dalek::SigningKey;
use sqlx::{SqliteConnection, SqlitePool};

use super::{
    ActivityData, Built, ChecklistCommentData, ChecklistItemData, Contents, CustomField,
    EngagementData, EvidenceData, EvidenceLinkData, FindingData, FindingTemplateData, Header,
    KdfParams, Kind, Member, OplogData, PackageError, Person, Randomness, Seal, build_sealed,
    pairing, sha256_hex,
};
use crate::backend::{hex, identity};

/// Kept free in a package for everything that is not an evidence file.
const PACKAGE_HEADROOM: usize = 32 * 1024 * 1024;

/// uuid, name, client, kind, starts_on, ends_on, status, scope, created_at
type EngagementRow = (
    String,
    String,
    String,
    String,
    String,
    String,
    String,
    String,
    String,
);
/// evidence_id, uuid, finding_id, checklist_item_id, created_by, created_at, origin
type LinkRow = (
    i64,
    String,
    Option<i64>,
    Option<i64>,
    Option<i64>,
    String,
    String,
);

/// This instance's signing key.
pub async fn signing_key(conn: &mut SqliteConnection) -> Result<SigningKey, PackageError> {
    identity::ensure(conn).await?;
    let (private,): (Vec<u8>,) = sqlx::query_as("SELECT private_key FROM instance")
        .fetch_one(&mut *conn)
        .await?;
    let bytes: [u8; 32] = private.try_into().map_err(|_| PackageError::Internal)?;
    Ok(SigningKey::from_bytes(&bytes))
}

/// Local user id to package person, filled as rows refer to users.
struct People {
    known: HashMap<i64, Person>,
    used: BTreeSet<i64>,
}

impl People {
    async fn load(conn: &mut SqliteConnection) -> Result<Self, PackageError> {
        let rows: Vec<(i64, String, String, String)> =
            sqlx::query_as("SELECT id, uuid, username, display_name FROM users")
                .fetch_all(&mut *conn)
                .await?;
        Ok(Self {
            known: rows
                .into_iter()
                .map(|(id, uuid, username, display_name)| {
                    (
                        id,
                        Person {
                            uuid,
                            username,
                            display_name,
                        },
                    )
                })
                .collect(),
            used: BTreeSet::new(),
        })
    }

    fn uuid(&mut self, id: i64) -> Result<String, PackageError> {
        let p = self.known.get(&id).ok_or(PackageError::Internal)?;
        self.used.insert(id);
        Ok(p.uuid.clone())
    }

    fn opt(&mut self, id: Option<i64>) -> Result<Option<String>, PackageError> {
        id.map(|i| self.uuid(i)).transpose()
    }

    fn into_list(self) -> Vec<Person> {
        let mut list: Vec<Person> = self
            .used
            .iter()
            .filter_map(|id| self.known.get(id).cloned())
            .collect();
        list.sort_by(|a, b| a.uuid.cmp(&b.uuid));
        list
    }
}

/// Reads one engagement, in a single read transaction so the snapshot is
/// consistent while others keep working. Screenshots are read from
/// `files_dir` and checked against their recorded SHA-256.
pub async fn collect(
    pool: &SqlitePool,
    files_dir: &Path,
    engagement_id: i64,
    kind: Kind,
) -> Result<Contents, PackageError> {
    collect_without(pool, files_dir, engagement_id, kind, &BTreeSet::new()).await
}

/// [`collect`], without carrying the evidence files named in `receiver_has`:
/// the package will list them as left out. They are still read and checked.
pub async fn collect_without(
    pool: &SqlitePool,
    files_dir: &Path,
    engagement_id: i64,
    kind: Kind,
    receiver_has: &BTreeSet<String>,
) -> Result<Contents, PackageError> {
    let mut tx = pool.begin().await?;
    let conn: &mut SqliteConnection = &mut tx;

    let row: Option<EngagementRow> = sqlx::query_as(
        "SELECT uuid, name, client, kind, starts_on, ends_on, status, scope, created_at
             FROM engagements WHERE id = ? AND deleted_at IS NULL",
    )
    .bind(engagement_id)
    .fetch_optional(&mut *conn)
    .await?;
    let Some((uuid, name, client, ekind, starts_on, ends_on, status, scope, created_at)) = row
    else {
        return Err(PackageError::Invalid(
            "That engagement does not exist.".into(),
        ));
    };
    let (unsealed,): (i64,) =
        sqlx::query_as("SELECT COUNT(*) FROM activity WHERE engagement_id = ? AND hash IS NULL")
            .bind(engagement_id)
            .fetch_one(&mut *conn)
            .await?;
    if unsealed > 0 {
        return Err(PackageError::Invalid(
            "The activity log has entries that are not chained yet. Restart RFWT, then try again."
                .into(),
        ));
    }

    let mut people = People::load(conn).await?;

    let member_rows: Vec<(i64, String)> = sqlx::query_as(
        "SELECT user_id, role FROM members WHERE engagement_id = ? ORDER BY user_id",
    )
    .bind(engagement_id)
    .fetch_all(&mut *conn)
    .await?;
    let mut members = Vec::new();
    for (user_id, role) in member_rows {
        members.push(Member {
            user_uuid: people.uuid(user_id)?,
            role,
        });
    }
    members.sort_by(|a, b| a.user_uuid.cmp(&b.user_uuid));

    type FieldRow = (
        String,
        String,
        String,
        String,
        bool,
        String,
        String,
        i64,
        String,
    );
    let fields: Vec<FieldRow> = sqlx::query_as(
        "SELECT d.uuid, d.key, d.label, d.field_type, d.required, d.placeholder, d.help_text,
                d.sort_order, v.value
         FROM engagement_field_values v JOIN engagement_field_defs d ON d.id = v.field_id
         WHERE v.engagement_id = ? ORDER BY d.sort_order, d.id",
    )
    .bind(engagement_id)
    .fetch_all(&mut *conn)
    .await?;
    let custom_fields = fields
        .into_iter()
        .map(
            |(
                uuid,
                key,
                label,
                field_type,
                required,
                placeholder,
                help_text,
                sort_order,
                value,
            )| {
                CustomField {
                    uuid,
                    key,
                    label,
                    field_type,
                    required,
                    placeholder,
                    help_text,
                    sort_order,
                    value,
                }
            },
        )
        .collect();

    // Findings.
    type FindingRow = (
        i64,
        String,
        String,
        String,
        String,
        String,
        String,
        String,
        String,
        String,
        Option<String>,
        i64,
        String,
        String,
    );
    let finding_rows: Vec<FindingRow> = sqlx::query_as(
        "SELECT id, uuid, title, severity, target, description, impact, remediation, refs,
                cvss_vector, checklist_ref, created_by, created_at, updated_at
         FROM findings WHERE engagement_id = ? ORDER BY id",
    )
    .bind(engagement_id)
    .fetch_all(&mut *conn)
    .await?;
    type FindingMeta = (String, String, String, String, String, Option<String>);
    let mut review: HashMap<i64, FindingMeta> =
        sqlx::query_as::<_, (i64, String, String, String, String, String, Option<String>)>(
            "SELECT id, COALESCE(origin_instance, (SELECT id FROM instance)), review_state,
                review_note, fix_status, retest_note, retested_on
         FROM findings WHERE engagement_id = ?",
        )
        .bind(engagement_id)
        .fetch_all(&mut *conn)
        .await?
        .into_iter()
        .map(|(id, o, s, n, fs, rn, rd)| (id, (o, s, n, fs, rn, rd)))
        .collect();
    let mut finding_uuid = HashMap::new();
    let mut findings = Vec::new();
    for r in finding_rows {
        finding_uuid.insert(r.0, r.1.clone());
        let (origin, review_state, review_note, fix_status, retest_note, retested_on) =
            review.remove(&r.0).ok_or(PackageError::Internal)?;
        findings.push(FindingData {
            uuid: r.1,
            title: r.2,
            severity: r.3,
            target: r.4,
            description: r.5,
            impact: r.6,
            remediation: r.7,
            refs: r.8,
            cvss_vector: r.9,
            checklist_ref: r.10,
            created_by: people.uuid(r.11)?,
            created_at: r.12,
            updated_at: r.13,
            origin,
            review_state,
            review_note,
            fix_status,
            retest_note,
            retested_on,
        });
    }

    // Checklist items and comments.
    type ItemRow = (
        i64,
        String,
        i64,
        String,
        String,
        String,
        String,
        String,
        String,
        Option<i64>,
        Option<String>,
    );
    let item_rows: Vec<ItemRow> = sqlx::query_as(
        "SELECT id, uuid, position, source, ref, category, title, status, note, updated_by,
                updated_at
         FROM checklist_items WHERE engagement_id = ? ORDER BY position, id",
    )
    .bind(engagement_id)
    .fetch_all(&mut *conn)
    .await?;
    let comment_rows: Vec<(i64, String, i64, String, String, String)> = sqlx::query_as(
        "SELECT c.item_id, c.uuid, c.user_id, c.body, c.created_at,
                COALESCE(c.origin_instance, (SELECT id FROM instance))
         FROM checklist_comments c JOIN checklist_items i ON i.id = c.item_id
         WHERE i.engagement_id = ? ORDER BY c.id",
    )
    .bind(engagement_id)
    .fetch_all(&mut *conn)
    .await?;
    let mut comments: HashMap<i64, Vec<ChecklistCommentData>> = HashMap::new();
    for (item_id, uuid, user_id, body, created_at, origin) in comment_rows {
        comments
            .entry(item_id)
            .or_default()
            .push(ChecklistCommentData {
                uuid,
                user_uuid: people.uuid(user_id)?,
                body,
                created_at,
                origin,
            });
    }
    let mut item_uuid = HashMap::new();
    let mut checklist = Vec::new();
    for r in item_rows {
        item_uuid.insert(r.0, r.1.clone());
        checklist.push(ChecklistItemData {
            uuid: r.1,
            position: r.2,
            source: r.3,
            item_ref: r.4,
            category: r.5,
            title: r.6,
            status: r.7,
            note: r.8,
            updated_by: people.opt(r.9)?,
            updated_at: r.10,
            comments: comments.remove(&r.0).unwrap_or_default(),
        });
    }

    // Evidence, links and screenshot files.
    type EvidenceRow = (
        i64,
        String,
        String,
        String,
        String,
        String,
        Option<String>,
        Option<String>,
        Option<String>,
        String,
        i64,
        String,
        String,
    );
    let evidence_rows: Vec<EvidenceRow> = sqlx::query_as(
        "SELECT id, uuid, kind, title, body, body2, file_name, original_name, mime, sha256,
                created_by, created_at, COALESCE(origin_instance, (SELECT id FROM instance))
         FROM evidence WHERE engagement_id = ? ORDER BY id",
    )
    .bind(engagement_id)
    .fetch_all(&mut *conn)
    .await?;
    let link_rows: Vec<LinkRow> = sqlx::query_as(
        "SELECT l.evidence_id, l.uuid, l.finding_id, l.checklist_item_id, l.created_by,
                    l.created_at, COALESCE(l.origin_instance, (SELECT id FROM instance))
             FROM evidence_links l JOIN evidence v ON v.id = l.evidence_id
             WHERE v.engagement_id = ? ORDER BY l.id",
    )
    .bind(engagement_id)
    .fetch_all(&mut *conn)
    .await?;
    let mut links: HashMap<i64, Vec<EvidenceLinkData>> = HashMap::new();
    for (evidence_id, uuid, finding_id, item_id, created_by, created_at, origin) in link_rows {
        links
            .entry(evidence_id)
            .or_default()
            .push(EvidenceLinkData {
                uuid,
                finding_uuid: finding_id.and_then(|f| finding_uuid.get(&f).cloned()),
                checklist_item_uuid: item_id.and_then(|i| item_uuid.get(&i).cloned()),
                created_by: people.opt(created_by)?,
                created_at,
                origin,
            });
    }
    let mut evidence = Vec::new();
    let mut blobs = BTreeMap::new();
    let mut checked: BTreeSet<String> = BTreeSet::new();
    for r in evidence_rows {
        // Every evidence file is read and checked against the hash recorded
        // at upload, also one that will be left out: listing evidence in a
        // package is a statement that its file is here and intact, and a
        // lost or changed file must stop the package, not travel as a claim.
        if matches!(r.2.as_str(), "screenshot" | "file")
            && !blobs.contains_key(&r.9)
            && !checked.contains(&r.9)
        {
            let file_name = r.6.as_deref().ok_or(PackageError::Internal)?;
            if !file_name.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Err(PackageError::Internal);
            }
            let bytes = tokio::fs::read(files_dir.join(file_name))
                .await
                .map_err(|e| {
                    eprintln!("evidence file {file_name}: {e}");
                    PackageError::Invalid(format!(
                        "The file of \"{}\" is missing from the files folder.",
                        r.3
                    ))
                })?;
            if sha256_hex(&bytes) != r.9 {
                return Err(PackageError::Invalid(format!(
                    "The file of \"{}\" no longer matches the hash recorded at upload.",
                    r.3
                )));
            }
            if receiver_has.contains(&r.9) {
                // Checked, and left out of the package.
                checked.insert(r.9.clone());
            } else {
                blobs.insert(r.9.clone(), bytes);
                // Leave room for the rest of the content, so the PM can import it.
                let total: usize = blobs.values().map(Vec::len).sum();
                if total > super::MAX_PACKAGE_BYTES - PACKAGE_HEADROOM {
                    return Err(PackageError::Invalid(format!(
                        "Evidence files are too large for one package (limit about {} MB). \
                         \"{}\" is the file that crossed it.",
                        (super::MAX_PACKAGE_BYTES - PACKAGE_HEADROOM) / (1024 * 1024),
                        r.3
                    )));
                }
            }
        }
        evidence.push(EvidenceData {
            uuid: r.1,
            kind: r.2,
            title: r.3,
            body: r.4,
            body2: r.5,
            original_name: r.7,
            mime: r.8,
            sha256: r.9,
            created_by: people.uuid(r.10)?,
            created_at: r.11,
            links: links.remove(&r.0).unwrap_or_default(),
            origin: r.12,
        });
    }

    // Redacted copies of text evidence.
    type RedactionRow = (
        String,
        String,
        String,
        String,
        String,
        String,
        String,
        i64,
        String,
        String,
        // The redacted copy of a screenshot: file, type and boxes.
        Option<String>,
        Option<String>,
        String,
    );
    let redaction_rows: Vec<RedactionRow> = sqlx::query_as(
        "SELECT r.uuid, v.uuid, r.body, r.body2, r.original_sha256, r.redacted_sha256, r.spans,
                r.created_by, r.created_at, COALESCE(r.origin_instance, (SELECT id FROM instance)),
                r.file_name, r.mime, r.regions
         FROM evidence_redactions r JOIN evidence v ON v.id = r.evidence_id
         WHERE v.engagement_id = ? ORDER BY r.id",
    )
    .bind(engagement_id)
    .fetch_all(&mut *conn)
    .await?;
    let mut redactions = Vec::new();
    for r in redaction_rows {
        // The redacted copy of a screenshot always travels: a receiver that
        // had the redaction without the copy would show the original.
        let image = match &r.10 {
            None => None,
            Some(file_name) => {
                if !file_name.bytes().all(|b| b.is_ascii_hexdigit()) {
                    return Err(PackageError::Internal);
                }
                let bytes = tokio::fs::read(files_dir.join(file_name))
                    .await
                    .map_err(|e| {
                        eprintln!("redacted copy {file_name}: {e}");
                        PackageError::Invalid(
                            "The redacted copy of a screenshot is missing from the files folder."
                                .into(),
                        )
                    })?;
                if sha256_hex(&bytes) != r.5 {
                    return Err(PackageError::Invalid(
                        "The redacted copy of a screenshot no longer matches its recorded hash."
                            .into(),
                    ));
                }
                blobs.insert(r.5.clone(), bytes);
                Some(super::RedactionImageData {
                    mime: r.11.clone().unwrap_or_else(|| "image/png".to_owned()),
                    regions: serde_json::from_str(&r.12).map_err(|_| PackageError::Internal)?,
                })
            }
        };
        redactions.push(super::RedactionData {
            uuid: r.0,
            evidence_uuid: r.1,
            body: r.2,
            body2: r.3,
            original_sha256: r.4,
            redacted_sha256: r.5,
            spans: serde_json::from_str(&r.6).map_err(|_| PackageError::Internal)?,
            created_by: people.uuid(r.7)?,
            created_at: r.8,
            origin: r.9,
            image,
        });
    }

    // Operation log.
    type OplogRow = (
        String,
        String,
        Option<i64>,
        String,
        String,
        String,
        String,
        String,
        String,
        String,
        String,
        Option<i64>,
        String,
        String,
    );
    let oplog_rows: Vec<OplogRow> = sqlx::query_as(
        "SELECT uuid, at, operator_id, operator, source, destination, user_context, tool,
                command, output, note, finding_id, created_at, COALESCE(origin_instance, (SELECT id FROM instance))
         FROM oplog_entries WHERE engagement_id = ? ORDER BY id",
    )
    .bind(engagement_id)
    .fetch_all(&mut *conn)
    .await?;
    let mut oplog = Vec::new();
    for r in oplog_rows {
        oplog.push(OplogData {
            uuid: r.0,
            at: r.1,
            operator_uuid: people.opt(r.2)?,
            operator: r.3,
            source: r.4,
            destination: r.5,
            user_context: r.6,
            tool: r.7,
            command: r.8,
            output: r.9,
            note: r.10,
            finding_uuid: r.11.and_then(|f| finding_uuid.get(&f).cloned()),
            created_at: r.12,
            origin: r.13,
        });
    }

    // Activity, every chain on this engagement.
    type ActivityRow = (
        String,
        String,
        i64,
        String,
        String,
        String,
        String,
        String,
        String,
    );
    let activity_rows: Vec<ActivityRow> = sqlx::query_as(
        "SELECT uuid, instance_id, lseq, at, actor, action, summary, prev_hash, hash
         FROM activity WHERE engagement_id = ? ORDER BY instance_id, lseq",
    )
    .bind(engagement_id)
    .fetch_all(&mut *conn)
    .await?;
    let activity = activity_rows
        .into_iter()
        .map(
            |(uuid, instance_id, lseq, at, actor, action, summary, prev_hash, hash)| ActivityData {
                uuid,
                instance_id,
                lseq,
                at,
                actor,
                action,
                summary,
                prev_hash,
                hash,
            },
        )
        .collect();

    // The finding library goes to field instances with the engagement.
    let library = if kind == Kind::Issue {
        type TemplateRow = (
            String,
            String,
            String,
            String,
            String,
            String,
            String,
            String,
            String,
        );
        let rows: Vec<TemplateRow> = sqlx::query_as(
            "SELECT uuid, title, severity, cvss_vector, description, impact, remediation, refs,
                    updated_at
             FROM finding_templates ORDER BY title",
        )
        .fetch_all(&mut *conn)
        .await?;
        rows.into_iter()
            .map(
                |(
                    uuid,
                    title,
                    severity,
                    cvss_vector,
                    description,
                    impact,
                    remediation,
                    refs,
                    updated_at,
                )| {
                    FindingTemplateData {
                        uuid,
                        title,
                        severity,
                        cvss_vector,
                        description,
                        impact,
                        remediation,
                        refs,
                        updated_at,
                    }
                },
            )
            .collect()
    } else {
        Vec::new()
    };

    type CleanupRow = (
        String,
        String,
        String,
        String,
        String,
        String,
        String,
        String,
        String,
        String,
    );
    let cleanup_rows: Vec<CleanupRow> = sqlx::query_as(
        "SELECT uuid, kind, location, detail, status, note, added_by, created_at, updated_at,
                COALESCE(origin_instance, (SELECT id FROM instance))
         FROM cleanup_items WHERE engagement_id = ? ORDER BY id",
    )
    .bind(engagement_id)
    .fetch_all(&mut *conn)
    .await?;
    let cleanup = cleanup_rows
        .into_iter()
        .map(|r| super::CleanupData {
            uuid: r.0,
            kind: r.1,
            location: r.2,
            detail: r.3,
            status: r.4,
            note: r.5,
            added_by: r.6,
            created_at: r.7,
            updated_at: r.8,
            origin: r.9,
        })
        .collect();

    // Assignees belong to the PM's RFWT: only an issue package carries them.
    let mut assignees = Vec::new();
    if kind == Kind::Issue {
        type AssigneeRow = (String, i64, Option<i64>, String, String);
        let rows: Vec<AssigneeRow> = sqlx::query_as(
            "SELECT f.uuid, a.assignee_user_id, a.assigned_by, a.assigned_at,
                    (SELECT id FROM instance)
             FROM finding_assignees a JOIN findings f ON f.id = a.finding_id
             WHERE f.engagement_id = ? ORDER BY a.id",
        )
        .bind(engagement_id)
        .fetch_all(&mut *conn)
        .await?;
        for r in rows {
            assignees.push(super::AssigneeData {
                finding_uuid: r.0,
                user_uuid: people.uuid(r.1)?,
                assigned_by: people.opt(r.2)?,
                assigned_at: r.3,
                origin: r.4,
            });
        }
    }
    // Taxonomy: CWE and ATT&CK ids on findings and log entries.
    let taxonomy_rows: Vec<(String, String, String, String, String)> = sqlx::query_as(
        "SELECT 'finding', f.uuid, w.kind, w.ref_id,
                COALESCE(w.origin_instance, (SELECT id FROM instance))
         FROM finding_weaknesses w JOIN findings f ON f.id = w.finding_id
         WHERE f.engagement_id = ?1
         UNION ALL
         SELECT 'oplog', o.uuid, 'attack', t.technique,
                COALESCE(t.origin_instance, (SELECT id FROM instance))
         FROM oplog_techniques t JOIN oplog_entries o ON o.id = t.oplog_id
         WHERE o.engagement_id = ?1
         ORDER BY 1, 2, 3, 4",
    )
    .bind(engagement_id)
    .fetch_all(&mut *conn)
    .await?;
    let taxonomy = taxonomy_rows
        .into_iter()
        .map(|r| super::TaxonomyData {
            parent: r.0,
            uuid: r.1,
            kind: r.2,
            id: r.3,
            origin: r.4,
        })
        .collect();

    // Scope ----------------------------------------------------------------
    let rules: Option<(String,)> =
        sqlx::query_as("SELECT rules FROM scope_rules WHERE engagement_id = ?")
            .bind(engagement_id)
            .fetch_optional(&mut *conn)
            .await?;
    let scope_rows: Vec<(String, String, String, String, String, String)> = sqlx::query_as(
        "SELECT section, value, detail, note, added_by, created_at FROM scope_entries
         WHERE engagement_id = ? ORDER BY id",
    )
    .bind(engagement_id)
    .fetch_all(&mut *conn)
    .await?;
    let roe = super::ScopeData {
        rules: rules.map(|(r,)| r).unwrap_or_default(),
        entries: scope_rows
            .into_iter()
            .map(|r| super::ScopeEntryData {
                section: r.0,
                value: r.1,
                detail: r.2,
                note: r.3,
                added_by: r.4,
                created_at: r.5,
            })
            .collect(),
    };

    let assets = assets(&mut *conn, engagement_id).await?;
    let infrastructure = infrastructure(&mut *conn, engagement_id).await?;

    tx.commit().await?;
    Ok(Contents {
        assets,
        infrastructure,
        taxonomy,
        scope: roe,
        assignees,
        redactions,
        cleanup,
        engagement: Some(EngagementData {
            uuid,
            name,
            client,
            kind: ekind,
            starts_on,
            ends_on,
            status,
            scope,
            created_at,
            members,
            custom_fields,
            people: people.into_list(),
        }),
        findings,
        evidence,
        checklist,
        oplog,
        activity,
        library,
        blobs,
    })
}

/// Collects, signs and encrypts a package of one engagement, and records it
/// as this instance's next outgoing package for that engagement.
pub async fn make(
    pool: &SqlitePool,
    files_dir: &Path,
    engagement_id: i64,
    kind: Kind,
    passphrase: &str,
    params: KdfParams,
) -> Result<Built, PackageError> {
    make_for(
        pool,
        files_dir,
        engagement_id,
        kind,
        Lock::Passphrase { passphrase, params },
    )
    .await
}

/// The username of `user_id`, who must be a pentester on the engagement.
async fn pentester(
    conn: &mut SqliteConnection,
    engagement_id: i64,
    user_id: i64,
) -> Result<String, PackageError> {
    let row: Option<(String,)> = sqlx::query_as(
        "SELECT u.username FROM members m JOIN users u ON u.id = m.user_id
         WHERE m.engagement_id = ? AND m.user_id = ? AND m.role = 'pentester'",
    )
    .bind(engagement_id)
    .bind(user_id)
    .fetch_optional(&mut *conn)
    .await?;
    row.map(|(username,)| username).ok_or_else(|| {
        PackageError::Invalid("That person is not a pentester on this engagement.".into())
    })
}

/// Why a return cannot be encrypted to the PM's key on this field copy.
pub const MSG_UNCONFIRMED_PM: &str = "This copy never confirmed that its engagement file came \
    from the PM, so it does not encrypt returns to that file's key. Lock the return with a \
    passphrase instead, and compare fingerprints with the PM.";

/// How [`make_for`] locks the package and who it is for.
pub enum Lock<'a> {
    /// A passphrase chosen by a person; the package is for whoever has it.
    Passphrase {
        passphrase: &'a str,
        params: KdfParams,
    },
    /// PM's RFWT, first file for one person: locked with a generated handoff
    /// code, and starts a one-code handoff to that person (see [`pairing`]).
    Handoff {
        code: &'a str,
        params: KdfParams,
        user_id: i64,
    },
    /// PM's RFWT, later files for a person whose field copy has answered:
    /// encrypted to that copy's key.
    Person { user_id: i64 },
    /// Field copy: encrypted to the key of the PM's RFWT.
    Manager,
}

/// Makes a package of `kind` for `engagement_id`, records it and returns the
/// file.
pub async fn make_for(
    pool: &SqlitePool,
    files_dir: &Path,
    engagement_id: i64,
    kind: Kind,
    lock: Lock<'_>,
) -> Result<Built, PackageError> {
    make_with(pool, files_dir, engagement_id, kind, lock, false).await
}

/// [`make_for`]; with `all_files`, every evidence file is included even if
/// the receiver is known to hold it (for a receiver that lost its files).
pub async fn make_with(
    pool: &SqlitePool,
    files_dir: &Path,
    engagement_id: i64,
    kind: Kind,
    lock: Lock<'_>,
    all_files: bool,
) -> Result<Built, PackageError> {
    let passphrase = match &lock {
        Lock::Passphrase { passphrase, .. } => Some(*passphrase),
        Lock::Handoff { code, .. } => Some(*code),
        Lock::Person { .. } | Lock::Manager => None,
    };
    if passphrase.is_some_and(|p| p.chars().count() < super::crypto::MIN_PASSPHRASE) {
        return Err(PackageError::Invalid(format!(
            "Use a passphrase of at least {} characters.",
            super::crypto::MIN_PASSPHRASE
        )));
    }
    // A chosen passphrase must not look like a generated handoff code: a
    // file opened with a code is trusted without a fingerprint check, and
    // only RFWT's own codes may earn that.
    if let Lock::Passphrase { passphrase, .. } = &lock
        && pairing::canonical_code(passphrase).is_some()
    {
        return Err(PackageError::Invalid(
            "That passphrase has the shape of a handoff code. Choose a different one.".into(),
        ));
    }
    if let Lock::Handoff { code, .. } = &lock
        && pairing::canonical_code(code).as_deref() != Some(*code)
    {
        return Err(PackageError::Invalid("That is not a handoff code.".into()));
    }
    if matches!(lock, Lock::Handoff { .. } | Lock::Person { .. }) && kind != Kind::Issue {
        return Err(PackageError::Invalid(
            "Only the PM's RFWT hands an engagement to a person.".into(),
        ));
    }
    if matches!(lock, Lock::Manager) && kind == Kind::Issue {
        return Err(PackageError::Invalid(
            "Only returns are encrypted to the PM's RFWT.".into(),
        ));
    }
    let managed: Option<(Option<String>,)> =
        sqlx::query_as("SELECT managed_by FROM engagements WHERE id = ?")
            .bind(engagement_id)
            .fetch_optional(pool)
            .await?;
    let field_copy = matches!(managed, Some((Some(_),)));
    if kind == Kind::Issue && field_copy {
        return Err(PackageError::Invalid(
            "This is a field copy; only the PM's RFWT issues it.".into(),
        ));
    }
    if kind != Kind::Issue && !field_copy {
        return Err(PackageError::Invalid(
            "Return packages are made on a field copy, for the PM's RFWT.".into(),
        ));
    }
    // Evidence files the receiving RFWT is known to hold stay out of the
    // file: those it listed in a package imported here, and those it wrote.
    // Known only for a named receiver, and skipped when everything is asked for.
    let receiver: Option<String> = match &lock {
        Lock::Manager => sqlx::query_as::<_, (Option<String>,)>(
            "SELECT managed_by FROM engagements WHERE id = ?",
        )
        .bind(engagement_id)
        .fetch_optional(pool)
        .await?
        .and_then(|(m,)| m),
        Lock::Person { user_id } => sqlx::query_as::<_, (String,)>(
            "SELECT peer_instance_id FROM handoff_pairings
             WHERE engagement_id = ? AND user_id = ? AND peer_instance_id IS NOT NULL
               AND retired_at IS NULL
             ORDER BY id DESC LIMIT 1",
        )
        .bind(engagement_id)
        .bind(user_id)
        .fetch_optional(pool)
        .await?
        .map(|(p,)| p),
        Lock::Passphrase { .. } | Lock::Handoff { .. } => None,
    };
    let receiver_has: BTreeSet<String> = match (&receiver, all_files) {
        (Some(peer), false) => sqlx::query_as::<_, (String,)>(
            "SELECT sha256 FROM peer_files WHERE engagement_id = ?1 AND peer_instance_id = ?2
             UNION
             SELECT sha256 FROM evidence
             WHERE engagement_id = ?1 AND origin_instance = ?2 AND kind IN ('screenshot', 'file')",
        )
        .bind(engagement_id)
        .bind(peer)
        .fetch_all(pool)
        .await?
        .into_iter()
        .map(|(sha,)| sha)
        .collect(),
        _ => BTreeSet::new(),
    };
    let contents = collect_without(pool, files_dir, engagement_id, kind, &receiver_has).await?;

    let mut tx = pool.begin_with("BEGIN IMMEDIATE").await?;
    let key = signing_key(&mut tx).await?;
    let instance_id = identity::ensure(&mut tx).await?;
    let last: Option<(i64, String)> = sqlx::query_as(
        "SELECT seq, id FROM packages
         WHERE engagement_id = ? AND signer_instance_id = ? AND direction = 'out'
         ORDER BY seq DESC LIMIT 1",
    )
    .bind(engagement_id)
    .bind(&instance_id)
    .fetch_optional(&mut *tx)
    .await?;
    let (schema_version,): (i64,) =
        sqlx::query_as("SELECT MAX(version) FROM _sqlx_migrations WHERE success = 1")
            .fetch_one(&mut *tx)
            .await?;
    let (created_at,): (String,) = sqlx::query_as("SELECT strftime('%Y-%m-%dT%H:%M:%SZ', 'now')")
        .fetch_one(&mut *tx)
        .await?;
    let header = Header {
        kind,
        seq: last.as_ref().map_or(1, |(s, _)| s + 1),
        parent_id: last.map(|(_, id)| id),
        created_at,
        schema_version,
    };
    // Who the file is for decides how it is locked and what its manifest adds.
    let random = Randomness::fresh()?;
    let public_key = hex(&key.verifying_key().to_bytes());
    let recipient: [u8; 32];
    let (seal, pairing) = match lock {
        Lock::Passphrase { passphrase, params } => (
            Seal::Passphrase {
                passphrase,
                params,
                random: &random,
            },
            None,
        ),
        Lock::Handoff {
            code,
            params,
            user_id,
        } => {
            let username = pentester(&mut tx, engagement_id, user_id).await?;
            let pairing = pairing::start(&mut tx, engagement_id, user_id, &username).await?;
            (
                Seal::Passphrase {
                    passphrase: code,
                    params,
                    random: &random,
                },
                Some(pairing),
            )
        }
        Lock::Person { user_id } => {
            let username = pentester(&mut tx, engagement_id, user_id).await?;
            recipient = pairing::peer_key(&mut tx, engagement_id, user_id)
                .await?
                .ok_or_else(|| {
                    PackageError::Invalid(format!(
                        "{username} has not sent a return yet. Hand the engagement off to \
                         them with a code first."
                    ))
                })?;
            (Seal::Recipient(&recipient), None)
        }
        Lock::Manager => {
            // Only to a key a person or a handoff code vouched for: a field
            // copy created without that check must not send its work to
            // whoever made the file it was created from.
            let manager: Option<(Vec<u8>, bool)> = sqlx::query_as(
                "SELECT p.public_key, p.confirmed_at IS NOT NULL FROM engagements e
                 JOIN peers p ON p.instance_id = e.managed_by WHERE e.id = ?",
            )
            .bind(engagement_id)
            .fetch_optional(&mut *tx)
            .await?;
            recipient = match manager {
                Some((key, true)) => key.try_into().map_err(|_| PackageError::Internal)?,
                Some((_, false)) => return Err(PackageError::Invalid(MSG_UNCONFIRMED_PM.into())),
                None => return Err(PackageError::Internal),
            };
            let uuid = contents.engagement()?.uuid.clone();
            let pairing = pairing::for_return(&mut tx, engagement_id, &uuid, &public_key).await?;
            (Seal::Recipient(&recipient), pairing)
        }
    };
    let built =
        super::heavy(|| build_sealed(&contents, header, &key, seal, pairing, &receiver_has))?;

    sqlx::query(
        "INSERT INTO packages (id, engagement_id, direction, kind, signer_instance_id, seq,
                               parent_id, at)
         VALUES (?, ?, 'out', ?, ?, ?, ?, ?)",
    )
    .bind(&built.id)
    .bind(engagement_id)
    .bind(kind.key())
    .bind(&instance_id)
    .bind(built.manifest.seq)
    .bind(&built.manifest.parent_id)
    .bind(&built.manifest.created_at)
    .execute(&mut *tx)
    .await?;
    for head in &built.manifest.chains {
        sqlx::query(
            "INSERT INTO package_chain_heads (package_id, instance_id, lseq, hash)
             VALUES (?, ?, ?, ?)",
        )
        .bind(&built.id)
        .bind(&head.instance_id)
        .bind(head.lseq)
        .bind(&head.hash)
        .execute(&mut *tx)
        .await?;
    }
    // Issuing opens the handoff; a final return closes the field copy.
    let state = match kind {
        Kind::Issue => Some("issued"),
        Kind::Final => Some("returned"),
        Kind::Return => None,
    };
    if let Some(state) = state {
        sqlx::query("UPDATE engagements SET handoff_state = ? WHERE id = ?")
            .bind(state)
            .bind(engagement_id)
            .execute(&mut *tx)
            .await?;
    }
    crate::backend::activity::append(
        &mut tx,
        engagement_id,
        None,
        "RFWT",
        "package.created",
        &format!(
            "Made {} package #{} ({})",
            kind.key(),
            built.manifest.seq,
            &built.id[..16]
        ),
    )
    .await?;
    tx.commit().await?;
    Ok(built)
}

// Assets ----------------------------------------------------------------

/// The asset inventory with its links to findings. Rows made here are owned
/// by this instance.
async fn assets(
    conn: &mut SqliteConnection,
    engagement_id: i64,
) -> Result<super::AssetsData, PackageError> {
    type Row = (
        String,
        String,
        String,
        String,
        String,
        String,
        String,
        String,
        String,
    );
    let rows: Vec<Row> = sqlx::query_as(
        "SELECT uuid, name, kind, addresses, notes, added_by, created_at, updated_at,
                COALESCE(origin_instance, (SELECT id FROM instance))
         FROM assets WHERE engagement_id = ? ORDER BY id",
    )
    .bind(engagement_id)
    .fetch_all(&mut *conn)
    .await?;
    let links: Vec<(String, String, String)> = sqlx::query_as(
        "SELECT f.uuid, a.uuid, COALESCE(l.origin_instance, (SELECT id FROM instance))
         FROM finding_assets l
         JOIN findings f ON f.id = l.finding_id
         JOIN assets a ON a.id = l.asset_id
         WHERE a.engagement_id = ? ORDER BY f.id, a.id",
    )
    .bind(engagement_id)
    .fetch_all(&mut *conn)
    .await?;
    let mut row_links: Vec<Vec<super::AssetRowLinkData>> = Vec::new();
    for sql in [
        "SELECT v.uuid, a.uuid, COALESCE(l.origin_instance, (SELECT id FROM instance))
         FROM evidence_assets l
         JOIN evidence v ON v.id = l.evidence_id
         JOIN assets a ON a.id = l.asset_id
         WHERE a.engagement_id = ? ORDER BY v.id, a.id",
        "SELECT o.uuid, a.uuid, COALESCE(l.origin_instance, (SELECT id FROM instance))
         FROM oplog_assets l
         JOIN oplog_entries o ON o.id = l.oplog_id
         JOIN assets a ON a.id = l.asset_id
         WHERE a.engagement_id = ? ORDER BY o.id, a.id",
    ] {
        let rows: Vec<(String, String, String)> = sqlx::query_as(sql)
            .bind(engagement_id)
            .fetch_all(&mut *conn)
            .await?;
        row_links.push(
            rows.into_iter()
                .map(|(row, asset, origin)| super::AssetRowLinkData { row, asset, origin })
                .collect(),
        );
    }
    let oplog_links = row_links.pop().unwrap_or_default();
    let evidence_links = row_links.pop().unwrap_or_default();
    Ok(super::AssetsData {
        evidence_links,
        oplog_links,
        assets: rows
            .into_iter()
            .map(|r| super::AssetData {
                uuid: r.0,
                name: r.1,
                kind: r.2,
                addresses: r.3,
                notes: r.4,
                added_by: r.5,
                created_at: r.6,
                updated_at: r.7,
                origin: r.8,
            })
            .collect(),
        links: links
            .into_iter()
            .map(|(finding, asset, origin)| super::AssetLinkData {
                finding,
                asset,
                origin,
            })
            .collect(),
    })
}

// Infrastructure ---------------------------------------------------------

/// The team's own infrastructure. Rows made here are owned by this instance;
/// the asset an implant runs on is named by its uuid.
async fn infrastructure(
    conn: &mut SqliteConnection,
    engagement_id: i64,
) -> Result<Vec<super::InfrastructureData>, PackageError> {
    type Row = (
        String,
        String,
        String,
        String,
        String,
        String,
        Option<String>,
        String,
        String,
        String,
        String,
    );
    let rows: Vec<Row> = sqlx::query_as(
        "SELECT i.uuid, i.kind, i.name, i.address, i.status, i.notes, a.uuid, i.added_by,
                i.created_at, i.updated_at,
                COALESCE(i.origin_instance, (SELECT id FROM instance))
         FROM infrastructure i LEFT JOIN assets a ON a.id = i.asset_id
         WHERE i.engagement_id = ? ORDER BY i.id",
    )
    .bind(engagement_id)
    .fetch_all(&mut *conn)
    .await?;
    Ok(rows
        .into_iter()
        .map(|r| super::InfrastructureData {
            uuid: r.0,
            kind: r.1,
            name: r.2,
            address: r.3,
            status: r.4,
            notes: r.5,
            asset: r.6,
            added_by: r.7,
            created_at: r.8,
            updated_at: r.9,
            origin: r.10,
        })
        .collect())
}
