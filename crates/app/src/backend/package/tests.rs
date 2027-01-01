use std::path::PathBuf;

use sqlx::SqlitePool;

use super::{
    collect::{make, signing_key},
    history::{SignerStatus, check, record_incoming},
    *,
};
use crate::{
    backend::{activity, example, files},
    model::{CurrentUser, EvidenceOwner},
};

/// Cheap key derivation so tests stay fast; real packages use RECOMMENDED.
const FAST: KdfParams = KdfParams {
    m_cost_kib: 8,
    t_cost: 1,
    p_cost: 1,
};
const PASS: &str = "correct horse battery";

struct TempDir(PathBuf);

impl TempDir {
    fn new(label: &str) -> Self {
        use std::sync::atomic::{AtomicU32, Ordering};
        static N: AtomicU32 = AtomicU32::new(0);
        let dir = std::env::temp_dir().join(format!(
            "rfwt-pkg-{label}-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

async fn instance() -> SqlitePool {
    let pool = SqlitePool::connect("sqlite::memory:").await.unwrap();
    sqlx::migrate!("./migrations").run(&pool).await.unwrap();
    sqlx::query(
        "INSERT INTO users (username, display_name, password_hash, is_admin)
         VALUES ('pm', 'Pat PM', '$argon2id$secret-hash', 1)",
    )
    .execute(&pool)
    .await
    .unwrap();
    pool
}

fn pm() -> CurrentUser {
    CurrentUser {
        id: 1,
        username: "pm".into(),
        display_name: "Pat PM".into(),
        is_admin: true,
    }
}

fn png(tag: u8) -> Vec<u8> {
    let mut v = b"\x89PNG\r\n\x1a\n".to_vec();
    v.extend_from_slice(&[tag; 32]);
    v
}

/// The example engagement plus one screenshot.
async fn engagement(pool: &SqlitePool, files_dir: &std::path::Path) -> i64 {
    let id = example::seed_example_engagement(pool, 1)
        .await
        .unwrap()
        .unwrap();
    let (finding,): (i64,) =
        sqlx::query_as("SELECT id FROM findings WHERE engagement_id = ? ORDER BY id LIMIT 1")
            .bind(id)
            .fetch_one(pool)
            .await
            .unwrap();
    files::store_screenshot(
        pool,
        files_dir,
        id,
        EvidenceOwner::Finding(finding),
        1,
        "Login page",
        "login.png",
        &png(1),
    )
    .await
    .unwrap();
    activity::record(pool, id, &pm(), "evidence.added", "Uploaded a screenshot")
        .await
        .unwrap();
    id
}

/// Marks an engagement as a field copy, which is where returns are made.
async fn as_field_copy(pool: &SqlitePool, eid: i64) {
    sqlx::query("UPDATE engagements SET managed_by = 'pm-rfwt' WHERE id = ?")
        .bind(eid)
        .execute(pool)
        .await
        .unwrap();
}

#[tokio::test]
async fn make_and_open_round_trip() {
    let dir = TempDir::new("roundtrip");
    let pool = instance().await;
    let eid = engagement(&pool, &dir.0).await;

    let first = make(&pool, &dir.0, eid, Kind::Issue, PASS, FAST)
        .await
        .unwrap();
    let opened = open(&first.file, PASS).unwrap();
    assert_eq!(opened.id, first.id);
    assert_eq!(opened.manifest, first.manifest);
    assert_eq!(opened.manifest.seq, 1);
    assert_eq!(opened.manifest.parent_id, None);
    assert_eq!(opened.manifest.kind, Kind::Issue);

    let c = &opened.contents;
    let e = c.engagement.as_ref().unwrap();
    assert_eq!(e.name, "OSCP-A (Example)");
    assert_eq!(e.members.len(), 1);
    assert!(!c.findings.is_empty() && !c.checklist.is_empty() && !c.oplog.is_empty());
    assert!(!c.library.is_empty(), "issue packages carry the library");
    assert_eq!(c.blobs.len(), 1);
    assert_eq!(c.blobs.values().next().unwrap(), &png(1));
    let shot = c.evidence.iter().find(|v| v.kind == "screenshot").unwrap();
    assert_eq!(shot.links.len(), 1);
    assert!(shot.links[0].finding_uuid.is_some());

    // Nothing sensitive about accounts leaves the instance.
    let plain =
        archive::write(&archive::read(&crypto::decrypt(&first.file, PASS).unwrap()).unwrap())
            .unwrap();
    assert!(!plain.windows(7).any(|w| w == b"$argon2"));
    assert!(!plain.windows(11).any(|w| w == b"password_hash"));

    // The next package from the same instance follows the first.
    as_field_copy(&pool, eid).await;
    let second = make(&pool, &dir.0, eid, Kind::Return, PASS, FAST)
        .await
        .unwrap();
    assert_eq!(second.manifest.seq, 2);
    assert_eq!(
        second.manifest.parent_id.as_deref(),
        Some(first.id.as_str())
    );
    assert!(
        open(&second.file, PASS)
            .unwrap()
            .contents
            .library
            .is_empty()
    );
    // Making the first package was itself logged, and is in the second.
    let opened2 = open(&second.file, PASS).unwrap();
    assert!(
        opened2
            .contents
            .activity
            .iter()
            .any(|a| a.action == "package.created")
    );
    // The local chain is still valid after both.
    assert!(
        activity::verify(&pool)
            .await
            .unwrap()
            .iter()
            .all(|r| r.problem.is_none())
    );
}

#[tokio::test]
async fn refuses_short_passphrases_and_missing_files() {
    let dir = TempDir::new("refuse");
    let pool = instance().await;
    let eid = engagement(&pool, &dir.0).await;
    assert!(matches!(
        make(&pool, &dir.0, eid, Kind::Issue, "short", FAST).await,
        Err(PackageError::Invalid(_))
    ));
    for f in std::fs::read_dir(&dir.0).unwrap() {
        std::fs::remove_file(f.unwrap().path()).unwrap();
    }
    let err = make(&pool, &dir.0, eid, Kind::Issue, PASS, FAST)
        .await
        .err()
        .unwrap();
    assert!(
        err.to_string().contains("missing from the files folder"),
        "{err}"
    );
}

// Tampering ------------------------------------------------------------------
// The attacker here knows the passphrase (an insider, or a leaked one), so
// encryption alone does not stop them; signatures and chains must.

fn entries_of(file: &[u8]) -> BTreeMap<String, Vec<u8>> {
    // A package written in pieces keeps the same entries in its head.
    if crypto::in_pieces(file) {
        let prelude = stream::read_prelude(&mut &file[..], None).unwrap();
        let (head, _) = stream::open_head(&prelude, &Unlock::Passphrase(PASS)).unwrap();
        return archive::read(&head).unwrap().into_iter().collect();
    }
    archive::read(&crypto::decrypt(file, PASS).unwrap())
        .unwrap()
        .into_iter()
        .collect()
}

fn repack(entries: &BTreeMap<String, Vec<u8>>) -> Vec<u8> {
    let list: Vec<(String, Vec<u8>)> = entries.clone().into_iter().collect();
    crypto::encrypt(
        &archive::write(&list).unwrap(),
        PASS,
        FAST,
        &Randomness::fresh().unwrap(),
    )
    .unwrap()
}

/// Rewrites the manifest's entry hashes to match and signs it with `key`.
fn resign(entries: &mut BTreeMap<String, Vec<u8>>, key: &SigningKey) {
    let mut m: Manifest = serde_json::from_slice(&entries["manifest.json"]).unwrap();
    m.entries = entries
        .iter()
        .filter(|(n, _)| !n.starts_with("manifest."))
        .map(|(n, d)| (n.clone(), sha256_hex(d)))
        .collect();
    let public = key.verifying_key().to_bytes();
    m.signer = Signer {
        instance_id: fingerprint(&public),
        public_key: hex(&public),
    };
    let bytes = serde_json::to_vec_pretty(&m).unwrap();
    entries.insert("manifest.sig".into(), key.sign(&bytes).to_bytes().to_vec());
    entries.insert("manifest.json".into(), bytes);
}

fn edit_json(
    entries: &mut BTreeMap<String, Vec<u8>>,
    name: &str,
    f: impl FnOnce(&mut serde_json::Value),
) {
    let mut v: serde_json::Value = serde_json::from_slice(&entries[name]).unwrap();
    f(&mut v);
    entries.insert(name.into(), serde_json::to_vec_pretty(&v).unwrap());
}

#[tokio::test]
async fn tampering_is_detected() {
    let dir = TempDir::new("tamper");
    let pool = instance().await;
    let eid = engagement(&pool, &dir.0).await;
    as_field_copy(&pool, eid).await;
    let built = make(&pool, &dir.0, eid, Kind::Return, PASS, FAST)
        .await
        .unwrap();
    let original = entries_of(&built.file);
    let attacker = SigningKey::from_bytes(&[9u8; 32]);
    let downgrade_severity = |v: &mut serde_json::Value| v[0]["severity"] = "info".into();

    // Edited content, manifest untouched.
    let mut e = original.clone();
    edit_json(&mut e, "findings.json", downgrade_severity);
    assert_eq!(
        open(&repack(&e), PASS).unwrap_err(),
        PackageError::tampered("entry findings.json was changed")
    );

    // Edited content and manifest hashes, old signature kept.
    let mut e = original.clone();
    edit_json(&mut e, "findings.json", downgrade_severity);
    let sig = e["manifest.sig"].clone();
    resign(&mut e, &attacker);
    e.insert("manifest.sig".into(), sig);
    assert_eq!(
        open(&repack(&e), PASS).unwrap_err(),
        PackageError::tampered("the manifest signature is not valid"),
        "manifest names the attacker's key, signature is the original's"
    );

    // Signer id that is not the fingerprint of the named key.
    let mut e = original.clone();
    let mut m: Manifest = serde_json::from_slice(&e["manifest.json"]).unwrap();
    m.signer.instance_id = "0".repeat(32);
    let bytes = serde_json::to_vec_pretty(&m).unwrap();
    e.insert(
        "manifest.sig".into(),
        attacker.sign(&bytes).to_bytes().to_vec(),
    );
    e.insert("manifest.json".into(), bytes);
    assert_eq!(
        open(&repack(&e), PASS).unwrap_err(),
        PackageError::tampered("signer id does not match its key")
    );

    // Signer swapped: the attacker's own, consistent package opens, but is
    // signed by a different instance (history check reports it as new).
    let mut e = original.clone();
    edit_json(&mut e, "findings.json", downgrade_severity);
    resign(&mut e, &attacker);
    let forged = open(&repack(&e), PASS).unwrap();
    assert_ne!(
        forged.manifest.signer.instance_id,
        built.manifest.signer.instance_id
    );

    // Activity entry removed, everything re-signed: the chain gives it away.
    let mut e = original.clone();
    edit_json(&mut e, "activity.json", |v| {
        v.as_array_mut().unwrap().retain(|a| a["lseq"] != 1);
    });
    resign(&mut e, &attacker);
    let err = open(&repack(&e), PASS).unwrap_err();
    assert!(
        matches!(err, PackageError::Tampered(ref m) if m.contains("entry 2 found where 1")),
        "{err}"
    );

    // Activity summary rewritten.
    let mut e = original.clone();
    edit_json(&mut e, "activity.json", |v| {
        v[0]["summary"] = "nothing".into()
    });
    resign(&mut e, &attacker);
    let err = open(&repack(&e), PASS).unwrap_err();
    assert!(
        matches!(err, PackageError::Tampered(ref m) if m.contains("does not match its hash")),
        "{err}"
    );

    // Screenshot removed, swapped, or an extra file added.
    let blob = original
        .keys()
        .find(|k| k.starts_with("blobs/"))
        .unwrap()
        .clone();
    let mut e = original.clone();
    e.remove(&blob);
    resign(&mut e, &attacker);
    assert!(
        matches!(open(&repack(&e), PASS).unwrap_err(), PackageError::Tampered(m) if m.contains("missing"))
    );
    let mut e = original.clone();
    e.insert(blob.clone(), png(2));
    resign(&mut e, &attacker);
    assert!(
        matches!(open(&repack(&e), PASS).unwrap_err(), PackageError::Tampered(m) if m.contains("does not match its name"))
    );
    let mut e = original.clone();
    e.insert("extra.json".into(), b"{}".to_vec());
    assert_eq!(
        open(&repack(&e), PASS).unwrap_err(),
        PackageError::tampered("unlisted entry extra.json")
    );

    // Chain heads in the manifest must match the chains.
    let mut e = original.clone();
    let mut m: Manifest = serde_json::from_slice(&e["manifest.json"]).unwrap();
    m.chains[0].lseq += 1;
    e.insert(
        "manifest.json".into(),
        serde_json::to_vec_pretty(&m).unwrap(),
    );
    resign(&mut e, &attacker);
    assert_eq!(
        open(&repack(&e), PASS).unwrap_err(),
        PackageError::tampered("activity chain heads do not match the manifest")
    );
}

// History ----------------------------------------------------------------------

/// Stands in for importing (a later phase): gives `field` the engagement
/// and the activity of `pkg`, and records `pkg` as accepted.
async fn accept(field: &SqlitePool, pkg: &Opened) -> i64 {
    let e = pkg.contents.engagement.as_ref().unwrap();
    let existing: Option<(i64,)> = sqlx::query_as("SELECT id FROM engagements WHERE uuid = ?")
        .bind(&e.uuid)
        .fetch_optional(field)
        .await
        .unwrap();
    let eid = match existing {
        Some((id,)) => id,
        None => {
            sqlx::query_as::<_, (i64,)>(
                "INSERT INTO engagements (name, client, kind, starts_on, ends_on, status, uuid)
                 VALUES (?, ?, ?, ?, ?, ?, ?) RETURNING id",
            )
            .bind(&e.name)
            .bind(&e.client)
            .bind(&e.kind)
            .bind(&e.starts_on)
            .bind(&e.ends_on)
            .bind(&e.status)
            .bind(&e.uuid)
            .fetch_one(field)
            .await
            .unwrap()
            .0
        }
    };
    for a in &pkg.contents.activity {
        sqlx::query(
            "INSERT OR IGNORE INTO activity (engagement_id, actor, action, summary, at, uuid,
                                             instance_id, lseq, prev_hash, hash)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(eid)
        .bind(&a.actor)
        .bind(&a.action)
        .bind(&a.summary)
        .bind(&a.at)
        .bind(&a.uuid)
        .bind(&a.instance_id)
        .bind(a.lseq)
        .bind(&a.prev_hash)
        .bind(&a.hash)
        .execute(field)
        .await
        .unwrap();
    }
    let mut conn = field.acquire().await.unwrap();
    record_incoming(&mut conn, pkg, eid).await.unwrap();
    eid
}

/// Re-signs `contents` as `key` with the given sequence, like a signer that
/// rewrote its own history before sending.
fn forge(contents: &Contents, key: &SigningKey, seq: i64, parent: &str) -> Opened {
    let built = build(
        contents,
        Header {
            kind: Kind::Return,
            seq,
            parent_id: Some(parent.into()),
            created_at: "2026-12-02T00:00:00Z".into(),
            schema_version: 15,
        },
        key,
        PASS,
        FAST,
        &Randomness::fresh().unwrap(),
    )
    .unwrap();
    open(&built.file, PASS).unwrap()
}

/// Recomputes every chain hash, as someone rewriting history would.
fn rehash(contents: &mut Contents) {
    let uuid = contents.engagement.as_ref().unwrap().uuid.clone();
    contents
        .activity
        .sort_by(|a, b| (&a.instance_id, a.lseq).cmp(&(&b.instance_id, b.lseq)));
    let mut prev: BTreeMap<String, String> = BTreeMap::new();
    for a in &mut contents.activity {
        a.prev_hash = prev.get(&a.instance_id).cloned().unwrap_or_default();
        a.hash = entry_hash(&ChainFields {
            engagement_uuid: &uuid,
            uuid: &a.uuid,
            instance_id: &a.instance_id,
            lseq: a.lseq,
            at: &a.at,
            actor: &a.actor,
            action: &a.action,
            summary: &a.summary,
            prev_hash: &a.prev_hash,
        });
        prev.insert(a.instance_id.clone(), a.hash.clone());
    }
}

#[tokio::test]
async fn history_rejects_replays_rollbacks_and_rewrites() {
    let dir = TempDir::new("history");
    let tester = instance().await; // the field laptop that makes returns
    let hub = instance().await; // the PM's copy that receives them
    let eid = engagement(&tester, &dir.0).await;
    as_field_copy(&tester, eid).await;

    let p1 = open(
        &make(&tester, &dir.0, eid, Kind::Return, PASS, FAST)
            .await
            .unwrap()
            .file,
        PASS,
    )
    .unwrap();
    let mut conn = hub.acquire().await.unwrap();

    // Unknown engagement, unknown signer: fine, but flagged as new.
    let r = check(&mut conn, &p1).await.unwrap();
    assert_eq!(
        (r.engagement_id, r.signer.clone()),
        (None, SignerStatus::New)
    );
    drop(conn);
    let hub_eid = accept(&hub, &p1).await;
    let mut conn = hub.acquire().await.unwrap();

    // The same package again is a replay.
    let err = check(&mut conn, &p1).await.unwrap_err();
    assert!(err.to_string().contains("not newer"), "{err}");

    // Its own package is never imported back.
    let mut tconn = tester.acquire().await.unwrap();
    assert!(check(&mut tconn, &p1).await.is_err());
    drop(tconn);

    // The next real package is accepted.
    activity::record(&tester, eid, &pm(), "finding.updated", "More work")
        .await
        .unwrap();
    let p2 = open(
        &make(&tester, &dir.0, eid, Kind::Return, PASS, FAST)
            .await
            .unwrap()
            .file,
        PASS,
    )
    .unwrap();
    let r = check(&mut conn, &p2).await.unwrap();
    assert_eq!((r.engagement_id, r.last_seq), (Some(hub_eid), Some(1)));

    // Pinned key: a package claiming the tester's instance id but signed by
    // another key cannot even be built consistently; a different key is a
    // different signer.
    history::pin(&mut conn, &p1, "tester laptop", true)
        .await
        .unwrap();
    assert!(matches!(
        check(&mut conn, &p2).await.unwrap().signer,
        SignerStatus::Known {
            confirmed: true,
            ..
        }
    ));

    // The tester rolls its own log back to before what p1 already had.
    let key = {
        let mut c = tester.acquire().await.unwrap();
        signing_key(&mut c).await.unwrap()
    };
    let mut short = p2.contents.clone();
    short.activity.truncate(1);
    let rolled = forge(&short, &key, 2, &p1.id);
    let err = check(&mut conn, &rolled).await.unwrap_err();
    assert!(err.to_string().contains("ends before entry"), "{err}");

    // The tester rewrites an entry p1 already delivered and rehashes it all.
    let mut rewritten = p2.contents.clone();
    rewritten.activity[0].summary = "Something else happened".into();
    rehash(&mut rewritten);
    let forged = forge(&rewritten, &key, 2, &p1.id);
    let err = check(&mut conn, &forged).await.unwrap_err();
    assert!(
        err.to_string()
            .contains("differs from the copy already held"),
        "{err}"
    );

    // Wrong parent for the next sequence number.
    let orphan = forge(&p2.contents, &key, 2, "0000");
    let err = check(&mut conn, &orphan).await.unwrap_err();
    assert!(err.to_string().contains("does not follow"), "{err}");
}

// Format stability -------------------------------------------------------------

/// A small, fixed package. Changing anything about the format changes these
/// bytes; that must be deliberate (bump [`FORMAT`] if older readers break).
fn golden_contents() -> Contents {
    let engagement_uuid = "11111111-1111-4111-8111-111111111111";
    let mut c = Contents {
        engagement: Some(EngagementData {
            uuid: engagement_uuid.into(),
            name: "Golden".into(),
            client: "Client".into(),
            kind: "Web".into(),
            starts_on: "2026-01-01".into(),
            ends_on: "2026-01-31".into(),
            status: "active".into(),
            scope: "app.example.test".into(),
            created_at: "2026-01-01 09:00".into(),
            members: vec![Member {
                user_uuid: "22222222-2222-4222-8222-222222222222".into(),
                role: "pentester".into(),
            }],
            custom_fields: vec![],
            people: vec![Person {
                uuid: "22222222-2222-4222-8222-222222222222".into(),
                username: "tess".into(),
                display_name: "Tess Tester".into(),
            }],
        }),
        findings: vec![FindingData {
            uuid: "33333333-3333-4333-8333-333333333333".into(),
            title: "Reflected XSS".into(),
            severity: "medium".into(),
            target: "app.example.test".into(),
            description: "d".into(),
            impact: "i".into(),
            remediation: "r".into(),
            refs: String::new(),
            cvss_vector: String::new(),
            checklist_ref: None,
            created_by: "22222222-2222-4222-8222-222222222222".into(),
            created_at: "2026-01-02 10:00".into(),
            updated_at: "2026-01-02 10:00".into(),
            origin: String::new(),
            review_state: "changes_requested".into(),
            review_note: "Add the payload.".into(),
            fix_status: "pending_fix".into(),
            retest_note: String::new(),
            retested_on: None,
        }],
        activity: vec![ActivityData {
            uuid: "44444444-4444-4444-8444-444444444444".into(),
            instance_id: "golden-instance".into(),
            lseq: 1,
            at: "2026-01-02T10:00:00Z".into(),
            actor: "Tess Tester".into(),
            action: "finding.created".into(),
            summary: "Created finding \"Reflected XSS\"".into(),
            prev_hash: String::new(),
            hash: String::new(),
        }],
        ..Contents::default()
    };
    let shot = png(5);
    let sha = sha256_hex(&shot);
    c.evidence.push(EvidenceData {
        uuid: "55555555-5555-4555-8555-555555555555".into(),
        kind: "screenshot".into(),
        title: "Alert box".into(),
        body: String::new(),
        body2: String::new(),
        original_name: Some("alert.png".into()),
        mime: Some("image/png".into()),
        sha256: sha.clone(),
        created_by: "22222222-2222-4222-8222-222222222222".into(),
        created_at: "2026-01-02 10:01".into(),
        links: vec![EvidenceLinkData {
            uuid: "66666666-6666-4666-8666-666666666666".into(),
            finding_uuid: Some("33333333-3333-4333-8333-333333333333".into()),
            checklist_item_uuid: None,
            created_by: Some("22222222-2222-4222-8222-222222222222".into()),
            created_at: "2026-01-02 10:01".into(),
            origin: String::new(),
        }],
        origin: String::new(),
    });
    c.blobs.insert(sha, shot);
    rehash(&mut c);
    c
}

fn golden_build() -> Built {
    build(
        &golden_contents(),
        Header {
            kind: Kind::Return,
            seq: 1,
            parent_id: None,
            created_at: "2026-01-02T18:00:00Z".into(),
            schema_version: 15,
        },
        &SigningKey::from_bytes(&[7u8; 32]),
        PASS,
        FAST,
        &Randomness {
            salt: [1u8; 16],
            nonce: [2u8; 24],
        },
    )
    .unwrap()
}

const GOLDEN_PATH: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/tests/fixtures/golden-v1.rfwtpkg"
);

#[test]
fn golden_package_is_stable() {
    let mut built = golden_build();
    // The app version is in the manifest; pin it so releases don't churn the fixture.
    assert_eq!(built.manifest.app_version, env!("CARGO_PKG_VERSION"));
    if std::env::var_os("RFWT_REGENERATE_GOLDEN").is_some() {
        std::fs::create_dir_all(std::path::Path::new(GOLDEN_PATH).parent().unwrap()).unwrap();
        std::fs::write(GOLDEN_PATH, &built.file).unwrap();
    }
    let golden = std::fs::read(GOLDEN_PATH)
        .expect("missing fixture: run with RFWT_REGENERATE_GOLDEN=1 once");

    // Files written by earlier builds must keep opening.
    let opened = open(&golden, PASS).unwrap();
    assert_eq!(opened.manifest.format, FORMAT);
    assert_eq!(opened.manifest.engagement_name, "Golden");
    assert_eq!(opened.contents.findings[0].title, "Reflected XSS");
    assert_eq!(opened.contents.blobs.len(), 1);

    // And this build must still write exactly the same bytes, unless the
    // app version changed (it is part of the signed manifest).
    if opened.manifest.app_version == built.manifest.app_version {
        assert!(
            golden == built.file,
            "package format changed: if deliberate, bump FORMAT when old readers break, \
             then regenerate with RFWT_REGENERATE_GOLDEN=1"
        );
    }
    built.file.clear();
}

/// Packages written before rows carried owners and reviews still open, with
/// the defaults the importer expects (owner: the signer; review: pending).
#[test]
fn packages_without_owners_still_open() {
    let old = std::fs::read(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/golden-v1-no-owners.rfwtpkg"
    ))
    .unwrap();
    let opened = open(&old, PASS).unwrap();
    let f = &opened.contents.findings[0];
    assert_eq!(
        (f.origin.as_str(), f.review_state.as_str()),
        ("", "pending")
    );
    assert_eq!(opened.contents.evidence[0].origin, "");
}

/// Packages written before findings carried fix status still open with the
/// defaults the importer expects (`pending_fix`, empty note, no retest date).
#[test]
fn packages_without_fix_status_still_open() {
    let old = std::fs::read(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/golden-v1-no-fix-status.rfwtpkg"
    ))
    .unwrap();
    let opened = open(&old, PASS).unwrap();
    let f = &opened.contents.findings[0];
    assert_eq!(
        (
            f.fix_status.as_str(),
            f.retest_note.as_str(),
            f.retested_on.as_deref()
        ),
        ("pending_fix", "", None)
    );
}

// Import (Phase 3) ---------------------------------------------------------------

/// A migrated database with its identity and nothing else: a new field workspace.
async fn empty_instance() -> SqlitePool {
    let pool = SqlitePool::connect("sqlite::memory:").await.unwrap();
    sqlx::migrate!("./migrations").run(&pool).await.unwrap();
    let mut conn = pool.acquire().await.unwrap();
    crate::backend::identity::ensure(&mut conn).await.unwrap();
    drop(conn);
    pool
}

/// The PM's instance with the example engagement and a pentester on it.
async fn hub_with_tester(files_dir: &std::path::Path) -> (SqlitePool, i64) {
    let pool = instance().await;
    let eid = engagement(&pool, files_dir).await;
    sqlx::query(
        "INSERT INTO users (username, display_name, password_hash) VALUES ('tess', 'Tess', 'x')",
    )
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query("INSERT INTO members (engagement_id, user_id, role) VALUES (?, 2, 'pentester')")
        .bind(eid)
        .execute(&pool)
        .await
        .unwrap();
    (pool, eid)
}

fn user(id: i64, username: &str) -> CurrentUser {
    CurrentUser {
        id,
        username: username.into(),
        display_name: username.into(),
        is_admin: false,
    }
}

#[tokio::test]
async fn issue_package_creates_a_field_copy() {
    use crate::backend::auth::{self, Need};
    use import::{import_issue, pentesters};

    let hub_dir = TempDir::new("issue-hub");
    let field_dir = TempDir::new("issue-field");
    let (hub, hub_eid) = hub_with_tester(&hub_dir.0).await;
    let issued = make(&hub, &hub_dir.0, hub_eid, Kind::Issue, PASS, FAST)
        .await
        .unwrap();
    let (state,): (Option<String>,) =
        sqlx::query_as("SELECT handoff_state FROM engagements WHERE id = ?")
            .bind(hub_eid)
            .fetch_one(&hub)
            .await
            .unwrap();
    assert_eq!(state.as_deref(), Some("issued"));
    let pkg = open(&issued.file, PASS).unwrap();
    assert_eq!(pentesters(&pkg), vec!["tess".to_owned()]);

    let field = empty_instance().await;
    // Only a pentester on the engagement can be chosen.
    let err = import_issue(&field, &field_dir.0, &pkg, "pm", true)
        .await
        .unwrap_err();
    assert!(err.to_string().contains("Choose one of: tess"), "{err}");
    let done = import_issue(&field, &field_dir.0, &pkg, "TESS", true)
        .await
        .unwrap();
    assert_eq!(done.username, "tess");

    // Same rows, same UUIDs: collecting the field copy gives the PM's content.
    let copy = collect::collect(&field, &field_dir.0, done.engagement_id, Kind::Return)
        .await
        .unwrap();
    let (a, b) = (&pkg.contents, &copy);
    assert_eq!(a.findings, b.findings);
    assert_eq!(a.evidence, b.evidence);
    assert_eq!(a.checklist, b.checklist);
    assert_eq!(a.oplog, b.oplog);
    assert_eq!(a.blobs, b.blobs);
    let (ea, eb) = (
        a.engagement.as_ref().unwrap(),
        b.engagement.as_ref().unwrap(),
    );
    assert_eq!(
        (&ea.uuid, &ea.scope, &ea.members),
        (&eb.uuid, &eb.scope, &eb.members)
    );
    // The PM's activity is kept as signed, and the import is logged on top.
    assert!(a.activity.iter().all(|x| b.activity.contains(x)));
    assert!(b.activity.iter().any(|x| x.action == "package.imported"));
    assert!(
        activity::verify(&field)
            .await
            .unwrap()
            .iter()
            .all(|r| r.problem.is_none())
    );
    for t in &a.library {
        let (n,): (i64,) = sqlx::query_as("SELECT COUNT(*) FROM finding_templates WHERE uuid = ?")
            .bind(&t.uuid)
            .fetch_one(&field)
            .await
            .unwrap();
        assert_eq!(n, 1, "template {}", t.title);
    }
    let (managed_by,): (Option<String>,) =
        sqlx::query_as("SELECT managed_by FROM engagements WHERE id = ?")
            .bind(done.engagement_id)
            .fetch_one(&field)
            .await
            .unwrap();
    assert_eq!(managed_by.as_ref(), Some(&pkg.manifest.signer.instance_id));

    // The tester's account waits for a password; everyone else is disabled.
    assert_eq!(
        auth::account_without_password(&field).await.unwrap(),
        Some((done.user_id, "tess".into()))
    );
    auth::activate_local_account(&field, done.user_id, "a long enough password".into())
        .await
        .unwrap();
    assert!(
        auth::activate_local_account(&field, done.user_id, "another long password".into())
            .await
            .is_err()
    );
    assert_eq!(auth::account_without_password(&field).await.unwrap(), None);
    let (disabled,): (i64,) =
        sqlx::query_as("SELECT COUNT(*) FROM users WHERE disabled = 1 AND password_hash = '!'")
            .fetch_one(&field)
            .await
            .unwrap();
    assert_eq!(disabled, 1, "the PM's account is a name only");

    // The tester contributes; settings and team stay with the PM, even for
    // someone who is a PM on this copy.
    let tess = user(done.user_id, "tess");
    let eid = done.engagement_id;
    auth::authorize(&field, &tess, eid, Need::Contribute)
        .await
        .unwrap();
    assert_eq!(
        auth::authorize(&field, &tess, eid, Need::ManageEngagement).await,
        Err(crate::backend::AppError::Forbidden)
    );
    sqlx::query(
        "INSERT INTO users (username, display_name, password_hash) VALUES ('boss', 'B', 'x')",
    )
    .execute(&field)
    .await
    .unwrap();
    sqlx::query("INSERT INTO members (engagement_id, user_id, role) SELECT ?, id, 'pm' FROM users WHERE username = 'boss'")
        .bind(eid)
        .execute(&field)
        .await
        .unwrap();
    let (boss_id,): (i64,) = sqlx::query_as("SELECT id FROM users WHERE username = 'boss'")
        .fetch_one(&field)
        .await
        .unwrap();
    for need in [Need::Manage, Need::ManageEngagement] {
        assert_eq!(
            auth::authorize(&field, &user(boss_id, "boss"), eid, need).await,
            Err(crate::backend::AppError::invalid(auth::MSG_MANAGED))
        );
    }

    // A field copy is never issued again from the field.
    assert!(matches!(
        make(&field, &field_dir.0, eid, Kind::Issue, PASS, FAST).await,
        Err(PackageError::Invalid(_))
    ));
    // Importing again, into a workspace that has data, is refused.
    assert!(matches!(
        import_issue(&field, &field_dir.0, &pkg, "tess", true).await,
        Err(PackageError::Rejected(_))
    ));

    // The tester's work goes back, and the PM's RFWT accepts it as the next
    // step of the same history.
    activity::record(&field, eid, &tess, "finding.updated", "Day one")
        .await
        .unwrap();
    let ret = make(&field, &field_dir.0, eid, Kind::Return, PASS, FAST)
        .await
        .unwrap();
    let ret = open(&ret.file, PASS).unwrap();
    let mut conn = hub.acquire().await.unwrap();
    let report = check(&mut conn, &ret).await.unwrap();
    assert_eq!(report.engagement_id, Some(hub_eid));
    assert_eq!(report.signer, SignerStatus::New);
    assert!(report.warnings.is_empty(), "{:?}", report.warnings);
}

#[tokio::test]
async fn only_issue_packages_create_field_copies() {
    let dir = TempDir::new("issue-kind");
    let (hub, eid) = hub_with_tester(&dir.0).await;
    as_field_copy(&hub, eid).await;
    let ret = make(&hub, &dir.0, eid, Kind::Return, PASS, FAST)
        .await
        .unwrap();
    let pkg = open(&ret.file, PASS).unwrap();
    let field = empty_instance().await;
    let field_dir = TempDir::new("issue-kind-field");
    let err = import::import_issue(&field, &field_dir.0, &pkg, "tess", false)
        .await
        .unwrap_err();
    assert!(
        matches!(err, PackageError::Invalid(ref m) if m.contains("issue package")),
        "{err}"
    );
    // Nothing was written.
    let (n,): (i64,) = sqlx::query_as("SELECT COUNT(*) FROM users")
        .fetch_one(&field)
        .await
        .unwrap();
    assert_eq!(n, 0);
    assert_eq!(std::fs::read_dir(&field_dir.0).unwrap().count(), 0);
}

// Returns and review (Phase 4) ----------------------------------------------------

async fn one(pool: &SqlitePool, sql: &'static str, id: i64) -> i64 {
    sqlx::query_as::<_, (i64,)>(sql)
        .bind(id)
        .fetch_one(pool)
        .await
        .unwrap()
        .0
}

async fn text(pool: &SqlitePool, sql: &'static str, id: i64) -> Option<String> {
    sqlx::query_as::<_, (Option<String>,)>(sql)
        .bind(id)
        .fetch_one(pool)
        .await
        .unwrap()
        .0
}

#[tokio::test]
async fn returns_reviews_and_reissues_round_the_loop() {
    use crate::backend::{
        AppError,
        auth::{self, MSG_FINAL, MSG_FOREIGN, Need, Owned},
    };
    use import::{apply, import_issue};

    let hub_dir = TempDir::new("loop-hub");
    let field_dir = TempDir::new("loop-field");
    let (hub, hub_eid) = hub_with_tester(&hub_dir.0).await;
    let field = empty_instance().await;
    let issued = make(&hub, &hub_dir.0, hub_eid, Kind::Issue, PASS, FAST)
        .await
        .unwrap();
    let done = import_issue(
        &field,
        &field_dir.0,
        &open(&issued.file, PASS).unwrap(),
        "tess",
        true,
    )
    .await
    .unwrap();
    let (eid, tess) = (done.engagement_id, user(done.user_id, "tess"));

    // The PM's findings are read-only on the field.
    let pm_finding = one(
        &field,
        "SELECT MIN(id) FROM findings WHERE engagement_id = ?",
        eid,
    )
    .await;
    assert_eq!(
        auth::ensure_local(&field, Owned::Finding, pm_finding).await,
        Err(AppError::invalid(MSG_FOREIGN))
    );

    // Day one on the field: a finding with a screenshot, a log entry, a
    // checklist result and a comment.
    let (finding,): (i64,) = sqlx::query_as(
        "INSERT INTO findings (engagement_id, title, severity, created_by, updated_at)
         VALUES (?, 'Stored XSS', 'high', ?, '2099-01-01 10:00') RETURNING id",
    )
    .bind(eid)
    .bind(tess.id)
    .fetch_one(&field)
    .await
    .unwrap();
    files::store_screenshot(
        &field,
        &field_dir.0,
        eid,
        EvidenceOwner::Finding(finding),
        tess.id,
        "Payload fires",
        "xss.png",
        &png(7),
    )
    .await
    .unwrap();
    let (entry,): (i64,) = sqlx::query_as(
        "INSERT INTO oplog_entries (engagement_id, at, operator_id, operator, command)
         VALUES (?, '2099-01-01T10:05:00Z', ?, 'Tess', 'curl -X POST /comment') RETURNING id",
    )
    .bind(eid)
    .bind(tess.id)
    .fetch_one(&field)
    .await
    .unwrap();
    let item = one(
        &field,
        "SELECT MIN(id) FROM checklist_items WHERE engagement_id = ?",
        eid,
    )
    .await;
    sqlx::query(
        "UPDATE checklist_items SET status = 'finding', note = 'see XSS', updated_by = ?,
                updated_at = '2099-01-01 10:10' WHERE id = ?",
    )
    .bind(tess.id)
    .bind(item)
    .execute(&field)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO checklist_comments (item_id, user_id, body) VALUES (?, ?, 'needs retest')",
    )
    .bind(item)
    .bind(tess.id)
    .execute(&field)
    .await
    .unwrap();
    activity::record(&field, eid, &tess, "finding.created", "Day one")
        .await
        .unwrap();

    // The return reaches the PM. The field copy's key is new: it needs the
    // fingerprint confirmed before anything is written.
    let r1 = make(&field, &field_dir.0, eid, Kind::Return, PASS, FAST)
        .await
        .unwrap();
    let r1 = open(&r1.file, PASS).unwrap();
    let err = apply(&hub, &hub_dir.0, &r1, false).await.unwrap_err();
    assert_eq!(
        err,
        PackageError::Unconfirmed(r1.manifest.signer.instance_id.clone())
    );
    let before = one(
        &hub,
        "SELECT COUNT(*) FROM findings WHERE engagement_id = ?",
        hub_eid,
    )
    .await;
    let a = apply(&hub, &hub_dir.0, &r1, true).await.unwrap();
    let c = &a.changes;
    assert_eq!(a.engagement_id, hub_eid);
    assert_eq!(
        (c.findings.added, c.evidence.added, c.oplog.added),
        (1, 1, 1)
    );
    assert_eq!((c.checklist.changed, c.comments.added), (1, 1));
    assert_eq!(c.findings.changed + c.findings.removed, 0, "{c}");
    assert!(c.warnings.is_empty(), "{:?}", c.warnings);
    assert_eq!(
        one(
            &hub,
            "SELECT COUNT(*) FROM findings WHERE engagement_id = ?",
            hub_eid
        )
        .await,
        before + 1
    );
    let hub_finding = one(
        &hub,
        "SELECT id FROM findings WHERE title = 'Stored XSS' AND ?",
        1,
    )
    .await;
    assert_eq!(
        text(
            &hub,
            "SELECT origin_instance FROM findings WHERE id = ?",
            hub_finding
        )
        .await,
        Some(r1.manifest.signer.instance_id.clone())
    );
    assert_eq!(
        text(
            &hub,
            "SELECT handoff_state FROM engagements WHERE id = ?",
            hub_eid
        )
        .await
        .as_deref(),
        Some("in_review")
    );
    // The screenshot arrived intact, and the PM cannot edit the tester's work.
    let (file, sha): (String, String) =
        sqlx::query_as("SELECT file_name, sha256 FROM evidence WHERE title = 'Payload fires'")
            .fetch_one(&hub)
            .await
            .unwrap();
    assert_eq!(
        sha256_hex(&std::fs::read(hub_dir.0.join(file)).unwrap()),
        sha
    );
    assert_eq!(
        auth::ensure_local(&hub, Owned::Finding, hub_finding).await,
        Err(AppError::invalid(MSG_FOREIGN))
    );
    // A replay changes nothing.
    assert!(matches!(
        apply(&hub, &hub_dir.0, &r1, true).await,
        Err(PackageError::Rejected(_))
    ));

    // The PM approves; day two the tester changes the finding and removes
    // the log entry, and the approval goes back to pending.
    sqlx::query("UPDATE findings SET review_state = 'approved' WHERE id = ?")
        .bind(hub_finding)
        .execute(&hub)
        .await
        .unwrap();
    sqlx::query(
        "UPDATE findings SET description = 'Fires for every visitor', updated_at = '2099-01-02 09:00'
         WHERE id = ?",
    )
    .bind(finding)
    .execute(&field)
    .await
    .unwrap();
    sqlx::query("DELETE FROM oplog_entries WHERE id = ?")
        .bind(entry)
        .execute(&field)
        .await
        .unwrap();
    let r2 = make(&field, &field_dir.0, eid, Kind::Return, PASS, FAST)
        .await
        .unwrap();
    let c = apply(&hub, &hub_dir.0, &open(&r2.file, PASS).unwrap(), false)
        .await
        .unwrap()
        .changes;
    assert_eq!(
        (c.findings.changed, c.oplog.removed, c.evidence.added),
        (1, 1, 0),
        "{c}"
    );
    assert_eq!(
        text(
            &hub,
            "SELECT review_state FROM findings WHERE id = ?",
            hub_finding
        )
        .await
        .as_deref(),
        Some("pending")
    );

    // Day three: the PM approves, then the tester marks the finding fixed with
    // a retest note and date without changing its text; the status syncs and
    // the PM's approval stays intact.
    sqlx::query("UPDATE findings SET review_state = 'approved' WHERE id = ?")
        .bind(hub_finding)
        .execute(&hub)
        .await
        .unwrap();
    sqlx::query(
        "UPDATE findings SET fix_status = 'fixed', retest_note = 'Verified CSP blocks inline script',
                retested_on = '2099-01-03', updated_at = '2099-01-03 09:00'
         WHERE id = ?",
    )
    .bind(finding)
    .execute(&field)
    .await
    .unwrap();
    let r3 = make(&field, &field_dir.0, eid, Kind::Return, PASS, FAST)
        .await
        .unwrap();
    let c3 = apply(&hub, &hub_dir.0, &open(&r3.file, PASS).unwrap(), false)
        .await
        .unwrap()
        .changes;
    assert_eq!(c3.findings.changed, 1, "{c3}");
    let (fs, rn, rd, rs): (String, String, Option<String>, String) = sqlx::query_as(
        "SELECT fix_status, retest_note, retested_on, review_state FROM findings WHERE id = ?",
    )
    .bind(hub_finding)
    .fetch_one(&hub)
    .await
    .unwrap();
    assert_eq!(fs, "fixed");
    assert_eq!(rn, "Verified CSP blocks inline script");
    assert_eq!(rd.as_deref(), Some("2099-01-03"));
    assert_eq!(rs, "approved");

    // The PM asks for changes and widens the scope, then issues again: the
    // field copy gets both, and keeps the tester's own text.
    sqlx::query(
        "UPDATE findings SET review_state = 'changes_requested', review_note = 'Add the payload'
         WHERE id = ?",
    )
    .bind(hub_finding)
    .execute(&hub)
    .await
    .unwrap();
    sqlx::query("UPDATE engagements SET scope = 'app.example.test\napi.example.test' WHERE id = ?")
        .bind(hub_eid)
        .execute(&hub)
        .await
        .unwrap();
    let reissue = make(&hub, &hub_dir.0, hub_eid, Kind::Issue, PASS, FAST)
        .await
        .unwrap();
    let a = apply(
        &field,
        &field_dir.0,
        &open(&reissue.file, PASS).unwrap(),
        false,
    )
    .await
    .unwrap();
    assert_eq!(a.changes.reviews, 1, "{}", a.changes);
    assert_eq!(
        a.changes.findings.added + a.changes.findings.changed,
        0,
        "{}",
        a.changes
    );
    assert_eq!(
        text(
            &field,
            "SELECT review_note FROM findings WHERE id = ?",
            finding
        )
        .await
        .as_deref(),
        Some("Add the payload")
    );
    assert_eq!(
        text(
            &field,
            "SELECT description FROM findings WHERE id = ?",
            finding
        )
        .await
        .as_deref(),
        Some("Fires for every visitor")
    );
    assert!(
        text(&field, "SELECT scope FROM engagements WHERE id = ?", eid)
            .await
            .unwrap()
            .contains("api.example.test")
    );
    // Only the PM's RFWT sends issue packages to this copy, and only returns
    // go to the PM.
    assert!(
        apply(&hub, &hub_dir.0, &open(&reissue.file, PASS).unwrap(), true)
            .await
            .is_err()
    );

    // The cleanup list travels too, and the PM cannot change the tester's items.
    let item = crate::backend::cleanup::add(&field, eid, &tess, "account", "dc01", "svc_tmp", "")
        .await
        .unwrap();
    let r_clean = make(&field, &field_dir.0, eid, Kind::Return, PASS, FAST)
        .await
        .unwrap();
    apply(&hub, &hub_dir.0, &open(&r_clean.file, PASS).unwrap(), false)
        .await
        .unwrap();
    let on_hub = crate::backend::cleanup::list(&hub, hub_eid).await.unwrap();
    assert_eq!(on_hub.len(), 1);
    assert!(on_hub[0].foreign);
    crate::backend::cleanup::set_status(&field, eid, &tess, item, "removed", "")
        .await
        .unwrap();
    let r_done = make(&field, &field_dir.0, eid, Kind::Return, PASS, FAST)
        .await
        .unwrap();
    apply(&hub, &hub_dir.0, &open(&r_done.file, PASS).unwrap(), false)
        .await
        .unwrap();
    assert_eq!(
        crate::backend::cleanup::list(&hub, hub_eid).await.unwrap()[0]
            .status
            .key(),
        "removed"
    );

    // A general file travels with its bytes, like a screenshot does.
    let (kind, _) = files::store_upload(
        &field,
        &field_dir.0,
        eid,
        EvidenceOwner::Finding(finding),
        tess.id,
        "Capture",
        "traffic.pcap",
        b"not an image",
    )
    .await
    .unwrap();
    assert_eq!(kind.key(), "file");
    let r_file = make(&field, &field_dir.0, eid, Kind::Return, PASS, FAST)
        .await
        .unwrap();
    apply(&hub, &hub_dir.0, &open(&r_file.file, PASS).unwrap(), false)
        .await
        .unwrap();
    let stored = text(
        &hub,
        "SELECT file_name FROM evidence WHERE engagement_id = ? AND kind = 'file'",
        hub_eid,
    )
    .await
    .unwrap();
    assert_eq!(
        std::fs::read(hub_dir.0.join(stored)).unwrap(),
        b"not an image"
    );

    // A deleted log entry travels whole in the return, however large.
    let big = "line of output\n".repeat(35_000);
    let (entry,): (i64,) = sqlx::query_as(
        "INSERT INTO oplog_entries (uuid, engagement_id, at, operator, command, output)
         VALUES ('9b0e2c55-0000-4000-8000-000000000001', ?, '2099-01-04T09:00:00Z', 'Tess', 'dir', ?)
         RETURNING id",
    )
    .bind(eid)
    .bind(&big)
    .fetch_one(&field)
    .await
    .unwrap();
    crate::backend::oplog::remove(&field, eid, entry, &tess)
        .await
        .unwrap();
    let r4 = make(&field, &field_dir.0, eid, Kind::Return, PASS, FAST)
        .await
        .unwrap();
    apply(&hub, &hub_dir.0, &open(&r4.file, PASS).unwrap(), false)
        .await
        .unwrap();
    let kept = text(
        &hub,
        "SELECT summary FROM activity WHERE engagement_id = ? AND action = 'oplog.deleted'",
        hub_eid,
    )
    .await
    .unwrap();
    assert!(kept.len() > big.len() && kept.contains("Command: dir"));

    // Final return: the field copy locks, the PM's RFWT takes the work over.
    let fin = make(&field, &field_dir.0, eid, Kind::Final, PASS, FAST)
        .await
        .unwrap();
    assert_eq!(
        auth::authorize(&field, &tess, eid, Need::Contribute).await,
        Err(AppError::invalid(MSG_FINAL))
    );
    auth::authorize(&field, &tess, eid, Need::Read)
        .await
        .unwrap();
    apply(&hub, &hub_dir.0, &open(&fin.file, PASS).unwrap(), false)
        .await
        .unwrap();
    assert_eq!(
        text(
            &hub,
            "SELECT handoff_state FROM engagements WHERE id = ?",
            hub_eid
        )
        .await
        .as_deref(),
        Some("returned")
    );
    auth::ensure_local(&hub, Owned::Finding, hub_finding)
        .await
        .unwrap();
    // Nothing more is accepted until the PM issues again.
    activity::record(&field, eid, &tess, "finding.updated", "After final")
        .await
        .unwrap();
    let late = make(&field, &field_dir.0, eid, Kind::Return, PASS, FAST)
        .await
        .unwrap();
    assert!(matches!(
        apply(&hub, &hub_dir.0, &open(&late.file, PASS).unwrap(), false).await,
        Err(PackageError::Rejected(m)) if m.contains("final return")
    ));

    // Both sides still hold intact activity chains, including each other's.
    for (pool, id) in [(&hub, hub_eid), (&field, eid)] {
        let reports = activity::verify(pool).await.unwrap();
        assert!(reports.iter().all(|r| r.problem.is_none()), "{reports:?}");
        let chains = reports.iter().filter(|r| r.engagement_id == id).count();
        assert_eq!(
            chains, 2,
            "the PM's chain and the field copy's: {reports:?}"
        );
    }
}

// Scope ----------------------------------------------------------------

#[tokio::test]
async fn scope_travels_from_the_pm_only() {
    use crate::backend::scope;
    use import::apply;
    let hub_dir = TempDir::new("scope-hub");
    let field_dir = TempDir::new("scope-field");
    let (hub, hub_eid) = hub_with_tester(&hub_dir.0).await;
    scope::add(&hub, hub_eid, &pm(), "in", "*.example.test", "", "")
        .await
        .unwrap();
    scope::set_rules(&hub, hub_eid, &pm(), "No DoS.")
        .await
        .unwrap();
    let issue = make(&hub, &hub_dir.0, hub_eid, Kind::Issue, PASS, FAST)
        .await
        .unwrap();
    let field = empty_instance().await;
    let opened = open(&issue.file, PASS).unwrap();
    let eid = import::import_issue(&field, &field_dir.0, &opened, "tess", true)
        .await
        .unwrap()
        .engagement_id;
    let got = scope::get(&field, eid).await.unwrap();
    assert_eq!(got.entries[0].value, "*.example.test");
    assert_eq!(got.rules, "No DoS.");

    // A return that carries different rules changes nothing on the PM's side.
    sqlx::query("UPDATE scope_entries SET value = 'evil.test'")
        .execute(&field)
        .await
        .unwrap();
    sqlx::query("UPDATE scope_rules SET rules = 'Anything goes.'")
        .execute(&field)
        .await
        .unwrap();
    let back = make(&field, &field_dir.0, eid, Kind::Return, PASS, FAST)
        .await
        .unwrap();
    apply(&hub, &hub_dir.0, &open(&back.file, PASS).unwrap(), true)
        .await
        .unwrap();
    let kept = scope::get(&hub, hub_eid).await.unwrap();
    assert_eq!(kept.entries[0].value, "*.example.test");
    assert_eq!(kept.rules, "No DoS.");

    // The PM empties the scope: the package has no scope.json, and the field
    // copy follows.
    scope::remove(&hub, hub_eid, &pm(), kept.entries[0].id)
        .await
        .unwrap();
    scope::set_rules(&hub, hub_eid, &pm(), "").await.unwrap();
    let again = make(&hub, &hub_dir.0, hub_eid, Kind::Issue, PASS, FAST)
        .await
        .unwrap();
    assert!(!entries_of(&again.file).contains_key("scope.json"));
    apply(
        &field,
        &field_dir.0,
        &open(&again.file, PASS).unwrap(),
        false,
    )
    .await
    .unwrap();
    let empty = scope::get(&field, eid).await.unwrap();
    assert!(empty.entries.is_empty() && empty.rules.is_empty());
}

// Assets ----------------------------------------------------------------

#[test]
fn assets_survive_build_and_open_and_stay_out_of_empty_packages() {
    let mut c = golden_contents();
    c.assets = AssetsData {
        assets: vec![AssetData {
            uuid: "77777777-7777-4777-8777-777777777777".into(),
            name: "App server".into(),
            kind: "web_app".into(),
            addresses: "https://app.example.test\n10.0.0.5".into(),
            notes: "Staging".into(),
            added_by: "Tess Tester".into(),
            created_at: "2026-01-02T10:02:00Z".into(),
            updated_at: "2026-01-02T10:03:00Z".into(),
            origin: "tester-instance".into(),
        }],
        links: vec![AssetLinkData {
            finding: "33333333-3333-4333-8333-333333333333".into(),
            asset: "77777777-7777-4777-8777-777777777777".into(),
            origin: "tester-instance".into(),
        }],
        evidence_links: Vec::new(),
        oplog_links: Vec::new(),
    };
    let make = |contents: &Contents| {
        build(
            contents,
            Header {
                kind: Kind::Return,
                seq: 1,
                parent_id: None,
                created_at: "2026-01-02T18:00:00Z".into(),
                schema_version: 27,
            },
            &SigningKey::from_bytes(&[7u8; 32]),
            PASS,
            FAST,
            &Randomness {
                salt: [1u8; 16],
                nonce: [2u8; 24],
            },
        )
        .unwrap()
    };
    let built = make(&c);
    assert!(entries_of(&built.file).contains_key("assets.json"));
    let opened = open(&built.file, PASS).unwrap();
    assert_eq!(opened.contents.assets, c.assets);
    assert_eq!(opened.contents, c);

    // Without assets there is no entry, so the bytes of older packages stay.
    c.assets = AssetsData::default();
    let plain = make(&c);
    assert!(!entries_of(&plain.file).contains_key("assets.json"));
    assert_eq!(open(&plain.file, PASS).unwrap().contents.assets, c.assets);
}

#[tokio::test]
async fn assets_and_their_links_travel_with_their_owners() {
    use crate::backend::assets;
    use import::{apply, import_issue};
    let hub_dir = TempDir::new("assets-hub");
    let field_dir = TempDir::new("assets-field");
    let (hub, hub_eid) = hub_with_tester(&hub_dir.0).await;
    let (first,): (i64,) =
        sqlx::query_as("SELECT id FROM findings WHERE engagement_id = ? ORDER BY id LIMIT 1")
            .bind(hub_eid)
            .fetch_one(&hub)
            .await
            .unwrap();
    let dc = assets::add(&hub, hub_eid, &pm(), "host", "DC01", "10.0.0.5", "")
        .await
        .unwrap();
    assets::link(&hub, hub_eid, &pm(), first, dc).await.unwrap();

    let issue = make(&hub, &hub_dir.0, hub_eid, Kind::Issue, PASS, FAST)
        .await
        .unwrap();
    assert!(entries_of(&issue.file).contains_key("assets.json"));
    let opened = open(&issue.file, PASS).unwrap();
    assert_eq!(opened.contents.assets.assets.len(), 1);
    assert_eq!(opened.contents.assets.links.len(), 1);

    let field = empty_instance().await;
    let eid = import_issue(&field, &field_dir.0, &opened, "tess", true)
        .await
        .unwrap()
        .engagement_id;
    let count = async |pool: &SqlitePool, sql: &'static str| {
        sqlx::query_as::<_, (i64,)>(sql)
            .fetch_one(pool)
            .await
            .unwrap()
            .0
    };
    assert_eq!(
        count(
            &field,
            "SELECT COUNT(*) FROM assets WHERE origin_instance IS NOT NULL"
        )
        .await,
        1
    );
    assert_eq!(
        count(
            &field,
            "SELECT COUNT(*) FROM finding_assets WHERE origin_instance IS NOT NULL"
        )
        .await,
        1
    );
    let (tess_id,): (i64,) = sqlx::query_as("SELECT id FROM users WHERE username = 'tess'")
        .fetch_one(&field)
        .await
        .unwrap();
    let tess = user(tess_id, "tess");
    let (foreign_asset,): (i64,) = sqlx::query_as("SELECT id FROM assets")
        .fetch_one(&field)
        .await
        .unwrap();
    assert!(
        assets::delete(&field, eid, &tess, foreign_asset)
            .await
            .is_err()
    );

    // The tester adds an asset, a finding of their own, and links both ways.
    let (mine,): (i64,) = sqlx::query_as(
        "INSERT INTO findings (engagement_id, title, severity, created_by)
         VALUES (?, 'Field finding', 'low', ?) RETURNING id",
    )
    .bind(eid)
    .bind(tess_id)
    .fetch_one(&field)
    .await
    .unwrap();
    let smb = assets::add(&field, eid, &tess, "service", "SMB", "10.0.0.5:445", "")
        .await
        .unwrap();
    assets::link(&field, eid, &tess, mine, smb).await.unwrap();
    assets::link(&field, eid, &tess, mine, foreign_asset)
        .await
        .unwrap();

    let back = make(&field, &field_dir.0, eid, Kind::Return, PASS, FAST)
        .await
        .unwrap();
    apply(&hub, &hub_dir.0, &open(&back.file, PASS).unwrap(), true)
        .await
        .unwrap();
    assert_eq!(count(&hub, "SELECT COUNT(*) FROM assets").await, 2);
    assert_eq!(
        count(
            &hub,
            "SELECT COUNT(*) FROM assets WHERE name = 'SMB' AND origin_instance IS NOT NULL"
        )
        .await,
        1
    );
    assert_eq!(
        count(
            &hub,
            "SELECT COUNT(*) FROM assets WHERE name = 'DC01' AND origin_instance IS NULL"
        )
        .await,
        1,
        "the PM's own asset is not taken over by its relay"
    );
    assert_eq!(count(&hub, "SELECT COUNT(*) FROM finding_assets").await, 3);
    assert_eq!(
        count(
            &hub,
            "SELECT COUNT(*) FROM finding_assets WHERE origin_instance IS NULL"
        )
        .await,
        1
    );

    // The tester deletes theirs: the next return removes it and its links.
    assets::delete(&field, eid, &tess, smb).await.unwrap();
    let back = make(&field, &field_dir.0, eid, Kind::Return, PASS, FAST)
        .await
        .unwrap();
    apply(&hub, &hub_dir.0, &open(&back.file, PASS).unwrap(), true)
        .await
        .unwrap();
    assert_eq!(count(&hub, "SELECT COUNT(*) FROM assets").await, 1);
    assert_eq!(count(&hub, "SELECT COUNT(*) FROM finding_assets").await, 2);

    // The PM deletes theirs: the field copy follows, and the package is
    // back to having no assets entry.
    assets::delete(&hub, hub_eid, &pm(), dc).await.unwrap();
    let again = make(&hub, &hub_dir.0, hub_eid, Kind::Issue, PASS, FAST)
        .await
        .unwrap();
    assert!(!entries_of(&again.file).contains_key("assets.json"));
    apply(
        &field,
        &field_dir.0,
        &open(&again.file, PASS).unwrap(),
        false,
    )
    .await
    .unwrap();
    assert_eq!(count(&field, "SELECT COUNT(*) FROM assets").await, 0);
    assert_eq!(
        count(&field, "SELECT COUNT(*) FROM finding_assets").await,
        0
    );
}

// Infrastructure ---------------------------------------------------------

fn infra_row(uuid: &str, name: &str, origin: &str) -> InfrastructureData {
    InfrastructureData {
        uuid: uuid.into(),
        kind: "redirector".into(),
        name: name.into(),
        address: "203.0.113.7".into(),
        status: "active".into(),
        notes: "Front for the C2".into(),
        asset: None,
        added_by: "Tess Tester".into(),
        created_at: "2026-01-02T10:02:00Z".into(),
        updated_at: "2026-01-02T10:03:00Z".into(),
        origin: origin.into(),
    }
}

#[test]
fn infrastructure_survives_build_and_open_and_stays_out_of_empty_packages() {
    let key = SigningKey::from_bytes(&[7u8; 32]);
    let make = |contents: &Contents| {
        build(
            contents,
            Header {
                kind: Kind::Return,
                seq: 1,
                parent_id: None,
                created_at: "2026-01-02T18:00:00Z".into(),
                schema_version: 36,
            },
            &key,
            PASS,
            FAST,
            &Randomness {
                salt: [1u8; 16],
                nonce: [2u8; 24],
            },
        )
        .unwrap()
    };
    let mut c = golden_contents();
    c.infrastructure = vec![
        infra_row(
            "88888888-8888-4888-8888-888888888888",
            "edge",
            "tester-instance",
        ),
        InfrastructureData {
            kind: "implant".into(),
            asset: Some("77777777-7777-4777-8777-777777777777".into()),
            ..infra_row(
                "99999999-9999-4999-8999-999999999999",
                "beacon",
                "tester-instance",
            )
        },
    ];
    let built = make(&c);
    let entries = entries_of(&built.file);
    assert!(entries.contains_key("infrastructure.json"));
    let opened = open(&built.file, PASS).unwrap();
    assert_eq!(opened.contents.infrastructure, c.infrastructure);
    assert_eq!(opened.contents, c);

    // Without any there is no entry, so a package that carries none is the
    // same bytes as before the list existed, and an older RFWT opens it.
    c.infrastructure.clear();
    let plain = make(&c);
    assert!(!entries_of(&plain.file).contains_key("infrastructure.json"));
    assert_eq!(plain.file, make(&golden_contents()).file);

    // What an RFWT does with an entry it does not know, which is what one
    // from before this list does with `infrastructure.json`: it refuses the
    // package whole, even correctly signed.
    let mut unknown = entries.clone();
    let list = unknown.remove("infrastructure.json").unwrap();
    unknown.insert("from-a-newer-rfwt.json".into(), list);
    resign(&mut unknown, &key);
    assert_eq!(
        open(&repack(&unknown), PASS).unwrap_err(),
        PackageError::format("unknown entry from-a-newer-rfwt.json")
    );

    // A changed list is a changed package: refused before anything is read.
    let mut tampered = entries.clone();
    edit_json(&mut tampered, "infrastructure.json", |v| {
        v[0]["status"] = "retired".into()
    });
    assert_eq!(
        open(&repack(&tampered), PASS).unwrap_err(),
        PackageError::tampered("entry infrastructure.json was changed")
    );
    // So is one with the list taken out.
    let mut removed = entries;
    removed.remove("infrastructure.json");
    assert!(matches!(
        open(&repack(&removed), PASS).unwrap_err(),
        PackageError::Tampered(_)
    ));
}

#[tokio::test]
async fn infrastructure_travels_with_its_owner_both_ways() {
    use crate::backend::{
        assets,
        infrastructure::{self, Change, NewItem},
    };
    use import::{apply, import_issue};
    let hub_dir = TempDir::new("infra-hub");
    let field_dir = TempDir::new("infra-field");
    let (hub, hub_eid) = hub_with_tester(&hub_dir.0).await;
    let count = async |pool: &SqlitePool, sql: &'static str| {
        sqlx::query_as::<_, (i64,)>(sql)
            .fetch_one(pool)
            .await
            .unwrap()
            .0
    };
    let status = |status: &'static str| Change {
        status: Some(status),
        ..Change::default()
    };

    // The PM records a redirector and an asset; both go out with the handoff.
    let ws = assets::add(&hub, hub_eid, &pm(), "host", "WS-07", "10.0.0.7", "")
        .await
        .unwrap();
    let edge = infrastructure::add(
        &hub,
        hub_eid,
        &pm(),
        NewItem {
            kind: "redirector",
            name: "edge",
            address: "203.0.113.7",
            status: "active",
            ..NewItem::default()
        },
    )
    .await
    .unwrap();
    let issue = make(&hub, &hub_dir.0, hub_eid, Kind::Issue, PASS, FAST)
        .await
        .unwrap();
    assert!(entries_of(&issue.file).contains_key("infrastructure.json"));
    let field = empty_instance().await;
    let eid = import_issue(
        &field,
        &field_dir.0,
        &open(&issue.file, PASS).unwrap(),
        "tess",
        true,
    )
    .await
    .unwrap()
    .engagement_id;
    assert_eq!(
        count(
            &field,
            "SELECT COUNT(*) FROM infrastructure
             WHERE name = 'edge' AND status = 'active' AND origin_instance IS NOT NULL"
        )
        .await,
        1
    );
    let (tess_id,): (i64,) = sqlx::query_as("SELECT id FROM users WHERE username = 'tess'")
        .fetch_one(&field)
        .await
        .unwrap();
    let tess = user(tess_id, "tess");
    let (foreign_edge, field_ws): (i64, i64) = sqlx::query_as(
        "SELECT (SELECT id FROM infrastructure WHERE name = 'edge'),
                (SELECT id FROM assets WHERE name = 'WS-07')",
    )
    .fetch_one(&field)
    .await
    .unwrap();
    // The PM's item is read-only on the field copy.
    assert!(
        infrastructure::update(&field, eid, &tess, foreign_edge, status("burned"))
            .await
            .is_err()
    );
    assert!(
        infrastructure::delete(&field, eid, &tess, foreign_edge)
            .await
            .is_err()
    );

    // The tester adds an implant on the PM's asset and sends it back.
    let beacon = infrastructure::add(
        &field,
        eid,
        &tess,
        NewItem {
            kind: "implant",
            name: "beacon",
            address: "a1b2",
            status: "active",
            asset_id: Some(field_ws),
            ..NewItem::default()
        },
    )
    .await
    .unwrap();
    let back = make(&field, &field_dir.0, eid, Kind::Return, PASS, FAST)
        .await
        .unwrap();
    let applied = apply(&hub, &hub_dir.0, &open(&back.file, PASS).unwrap(), true)
        .await
        .unwrap();
    assert_eq!(applied.changes.infrastructure.added, 1);
    assert!(
        applied
            .changes
            .to_string()
            .contains("infrastructure items +1 ~0 -0"),
        "{}",
        applied.changes
    );
    assert_eq!(
        count(
            &hub,
            "SELECT COUNT(*) FROM infrastructure i JOIN assets a ON a.id = i.asset_id
             WHERE i.name = 'beacon' AND i.status = 'active' AND a.name = 'WS-07'
               AND i.origin_instance IS NOT NULL"
        )
        .await,
        1,
        "the implant arrives under the tester's RFWT, on the PM's asset"
    );
    assert_eq!(
        count(
            &hub,
            "SELECT COUNT(*) FROM infrastructure WHERE name = 'edge' AND origin_instance IS NULL"
        )
        .await,
        1,
        "the PM's own item is not taken over by its relay"
    );
    assert_eq!(count(&hub, "SELECT COUNT(*) FROM infrastructure").await, 2);

    // A status changed by its owner follows, with the activity log entry
    // that says what it was; the same package again changes nothing.
    infrastructure::update(&field, eid, &tess, beacon, status("burned"))
        .await
        .unwrap();
    let back = make(&field, &field_dir.0, eid, Kind::Return, PASS, FAST)
        .await
        .unwrap();
    let applied = apply(&hub, &hub_dir.0, &open(&back.file, PASS).unwrap(), true)
        .await
        .unwrap();
    assert_eq!(applied.changes.infrastructure.changed, 1);
    assert_eq!(
        count(
            &hub,
            "SELECT COUNT(*) FROM infrastructure WHERE name = 'beacon' AND status = 'burned'"
        )
        .await,
        1
    );
    assert_eq!(
        count(
            &hub,
            "SELECT COUNT(*) FROM activity WHERE action = 'infrastructure.status'
               AND summary = 'Marked the Implant \"beacon\" Burned, was Active'"
        )
        .await,
        1
    );

    // The PM burns the redirector and takes the asset away: the field copy
    // follows, and the tester's implant stays there without its asset.
    infrastructure::update(&hub, hub_eid, &pm(), edge, status("burned"))
        .await
        .unwrap();
    assets::delete(&hub, hub_eid, &pm(), ws).await.unwrap();
    let again = make(&hub, &hub_dir.0, hub_eid, Kind::Issue, PASS, FAST)
        .await
        .unwrap();
    apply(
        &field,
        &field_dir.0,
        &open(&again.file, PASS).unwrap(),
        false,
    )
    .await
    .unwrap();
    assert_eq!(
        count(
            &field,
            "SELECT COUNT(*) FROM infrastructure WHERE name = 'edge' AND status = 'burned'"
        )
        .await,
        1
    );
    assert_eq!(
        count(
            &field,
            "SELECT COUNT(*) FROM infrastructure
             WHERE name = 'beacon' AND status = 'burned' AND asset_id IS NULL
               AND origin_instance IS NULL"
        )
        .await,
        1,
        "the relay of the tester's own item changed it, or it kept a deleted asset"
    );

    // Removed by its owner, an item is removed on the other side; then the
    // final return hands what is left of the tester's to the PM.
    infrastructure::delete(&hub, hub_eid, &pm(), edge)
        .await
        .unwrap();
    let again = make(&hub, &hub_dir.0, hub_eid, Kind::Issue, PASS, FAST)
        .await
        .unwrap();
    let applied = apply(
        &field,
        &field_dir.0,
        &open(&again.file, PASS).unwrap(),
        false,
    )
    .await
    .unwrap();
    assert_eq!(applied.changes.infrastructure.removed, 1);
    assert_eq!(
        count(&field, "SELECT COUNT(*) FROM infrastructure").await,
        1
    );

    let last = make(&field, &field_dir.0, eid, Kind::Final, PASS, FAST)
        .await
        .unwrap();
    apply(&hub, &hub_dir.0, &open(&last.file, PASS).unwrap(), true)
        .await
        .unwrap();
    let (hub_beacon,): (i64,) = sqlx::query_as(
        "SELECT id FROM infrastructure WHERE name = 'beacon' AND origin_instance IS NULL",
    )
    .fetch_one(&hub)
    .await
    .expect("the PM owns the tester's item after the final return");
    infrastructure::update(&hub, hub_eid, &pm(), hub_beacon, status("retired"))
        .await
        .unwrap();
}

#[tokio::test]
async fn a_return_cannot_plant_or_change_infrastructure_it_does_not_own() {
    use crate::backend::infrastructure::{self, NewItem};
    use import::apply;

    let hub_dir = TempDir::new("infra-foreign-hub");
    let (hub, hub_eid) = hub_with_tester(&hub_dir.0).await;
    let edge = infrastructure::add(
        &hub,
        hub_eid,
        &pm(),
        NewItem {
            kind: "redirector",
            name: "edge",
            address: "203.0.113.7",
            status: "active",
            ..NewItem::default()
        },
    )
    .await
    .unwrap();
    let (edge_uuid,): (String,) = sqlx::query_as("SELECT uuid FROM infrastructure WHERE id = ?")
        .bind(edge)
        .fetch_one(&hub)
        .await
        .unwrap();
    let field_dir = TempDir::new("infra-foreign-field");
    let (_field, _, mut opened) =
        stranger_return(&hub, &hub_dir.0, hub_eid, &field_dir.0, "Honest finding").await;
    let signer = opened.manifest.signer.instance_id.clone();
    let (me,): (String,) = sqlx::query_as("SELECT id FROM instance")
        .fetch_one(&hub)
        .await
        .unwrap();
    // The return already relays the PM's item, as an honest one does.
    assert!(
        opened
            .contents
            .infrastructure
            .iter()
            .any(|i| i.uuid == edge_uuid && i.origin == me)
    );

    // The field copy sends three more: one under a third RFWT's name, which
    // no later import could change or remove; the PM's own item rewritten,
    // once as the PM's and once claimed as the sender's; and an honest one.
    for i in &mut opened.contents.infrastructure {
        if i.uuid == edge_uuid {
            i.status = "retired".into();
            i.address = "198.51.100.1".into();
        }
    }
    opened.contents.infrastructure.extend([
        infra_row(
            "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
            "planted",
            "0123456789abcdef0123456789abcdef",
        ),
        InfrastructureData {
            status: "retired".into(),
            ..infra_row(&edge_uuid, "edge", &signer)
        },
        infra_row("bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb", "honest", &signer),
    ]);

    let applied = apply(&hub, &hub_dir.0, &opened, true).await.unwrap();
    assert_eq!(
        one(
            &hub,
            "SELECT COUNT(*) FROM infrastructure WHERE engagement_id = ? AND name = 'planted'",
            hub_eid
        )
        .await,
        0,
        "an item named as another RFWT's was added"
    );
    assert!(
        applied
            .changes
            .warnings
            .iter()
            .any(|w| w.contains("another RFWT")),
        "{:?}",
        applied.changes.warnings
    );
    assert_eq!(
        one(
            &hub,
            "SELECT COUNT(*) FROM infrastructure
             WHERE engagement_id = ? AND name = 'edge' AND status = 'active'
               AND address = '203.0.113.7' AND origin_instance IS NULL",
            hub_eid
        )
        .await,
        1,
        "a return changed or took over the PM's own item"
    );
    assert_eq!(
        text(
            &hub,
            "SELECT origin_instance FROM infrastructure
             WHERE engagement_id = ? AND name = 'honest'",
            hub_eid
        )
        .await,
        Some(signer),
        "the sender's own item is added under its own name"
    );
    assert_eq!(
        one(
            &hub,
            "SELECT COUNT(*) FROM infrastructure WHERE engagement_id = ?",
            hub_eid
        )
        .await,
        2
    );

    // What is not a kind or a status refuses the package whole.
    let (_field, _, mut bad) = stranger_return(
        &hub,
        &hub_dir.0,
        hub_eid,
        &TempDir::new("infra-foreign-bad").0,
        "Never arrives",
    )
    .await;
    let bad_signer = bad.manifest.signer.instance_id.clone();
    bad.contents.infrastructure.push(InfrastructureData {
        status: "on fire".into(),
        ..infra_row(
            "cccccccc-cccc-4ccc-8ccc-cccccccccccc",
            "broken",
            &bad_signer,
        )
    });
    assert!(matches!(
        apply(&hub, &hub_dir.0, &bad, true).await,
        Err(PackageError::Format(_))
    ));
    assert!(!has_finding(&hub, hub_eid, "Never arrives").await);
}

// Credentials -----------------------------------------------------------

use crate::backend::credentials::tests::{seal_on, whole_database};

fn credential_row(uuid: &str, account: &str, secret: &str, origin: &str) -> CredentialData {
    CredentialData {
        uuid: uuid.into(),
        kind: "password".into(),
        system: "dc01.acme.test".into(),
        account: account.into(),
        secret: secret.into(),
        found: "In a script on the file share".into(),
        status: "valid".into(),
        notes: "Domain admin".into(),
        asset: None,
        added_by: "Tess Tester".into(),
        created_at: "2026-01-02T10:02:00Z".into(),
        updated_at: "2026-01-02T10:03:00Z".into(),
        origin: origin.into(),
    }
}

#[test]
fn credentials_survive_build_and_open_and_stay_out_of_empty_packages() {
    let key = SigningKey::from_bytes(&[7u8; 32]);
    let make = |contents: &Contents| {
        build(
            contents,
            Header {
                kind: Kind::Return,
                seq: 1,
                parent_id: None,
                created_at: "2026-01-02T18:00:00Z".into(),
                schema_version: 38,
            },
            &key,
            PASS,
            FAST,
            &Randomness {
                salt: [1u8; 16],
                nonce: [2u8; 24],
            },
        )
        .unwrap()
    };
    let mut c = golden_contents();
    c.credentials = vec![
        credential_row(
            "88888888-8888-4888-8888-888888888888",
            "svc_backup",
            "Zz-package-canary",
            "tester-instance",
        ),
        CredentialData {
            kind: "token".into(),
            account: String::new(),
            asset: Some("77777777-7777-4777-8777-777777777777".into()),
            ..credential_row(
                "99999999-9999-4999-8999-999999999999",
                "",
                "Zz-package-canary-2",
                "tester-instance",
            )
        },
    ];
    let built = make(&c);
    // The file is encrypted: the secret is not in it as it was given.
    assert!(
        !built
            .file
            .windows("Zz-package-canary".len())
            .any(|w| w == b"Zz-package-canary")
    );
    let entries = entries_of(&built.file);
    assert!(entries.contains_key("credentials.json"));
    let opened = open(&built.file, PASS).unwrap();
    assert_eq!(opened.contents.credentials, c.credentials);
    assert_eq!(opened.contents, c);
    // Printing an opened package does not print a secret.
    let printed = format!("{opened:?}");
    assert!(printed.contains("svc_backup") && !printed.contains("Zz-package-canary"));

    // Without any there is no entry, so a package that carries none is the
    // same bytes as before the store existed, and an older RFWT opens it.
    c.credentials.clear();
    let plain = make(&c);
    assert!(!entries_of(&plain.file).contains_key("credentials.json"));
    assert_eq!(plain.file, make(&golden_contents()).file);

    // What an RFWT does with an entry it does not know, which is what one
    // from before the store does with `credentials.json`: it refuses the
    // package whole, even correctly signed.
    let mut unknown = entries.clone();
    let list = unknown.remove("credentials.json").unwrap();
    unknown.insert("from-a-newer-rfwt.json".into(), list);
    resign(&mut unknown, &key);
    assert_eq!(
        open(&repack(&unknown), PASS).unwrap_err(),
        PackageError::format("unknown entry from-a-newer-rfwt.json")
    );

    // A changed list is a changed package: refused before anything is read.
    let mut tampered = entries.clone();
    edit_json(&mut tampered, "credentials.json", |v| {
        v[0]["status"] = "invalid".into()
    });
    assert_eq!(
        open(&repack(&tampered), PASS).unwrap_err(),
        PackageError::tampered("entry credentials.json was changed")
    );
    // So is one with the list taken out.
    let mut removed = entries.clone();
    removed.remove("credentials.json");
    assert!(matches!(
        open(&repack(&removed), PASS).unwrap_err(),
        PackageError::Tampered(_)
    ));
    // A signed list of the wrong shape is refused without quoting it.
    let mut misshapen = entries;
    edit_json(&mut misshapen, "credentials.json", |v| {
        v[0]["kind"] = serde_json::json!(["Zz-package-canary"])
    });
    resign(&mut misshapen, &key);
    let refused = open(&repack(&misshapen), PASS).unwrap_err().to_string();
    assert!(
        refused.contains("credentials.json") && !refused.contains("Zz-package-canary"),
        "{refused}"
    );
}

#[tokio::test]
async fn credentials_travel_and_are_sealed_again_by_the_receiver() {
    use crate::backend::{
        assets,
        credentials::{self, Change, NewEntry, Via},
        seal,
    };
    use import::{apply, import_issue};
    let hub_dir = TempDir::new("cred-hub");
    let field_dir = TempDir::new("cred-field");
    let (hub, hub_eid) = hub_with_tester(&hub_dir.0).await;
    seal_on(&hub, 61).await;
    let count = async |pool: &SqlitePool, sql: &'static str| {
        sqlx::query_as::<_, (i64,)>(sql)
            .fetch_one(pool)
            .await
            .unwrap()
            .0
    };
    let sealed_secret = async |pool: &SqlitePool, account: &'static str| {
        sqlx::query_as::<_, (String,)>("SELECT secret FROM credentials WHERE account = ?")
            .bind(account)
            .fetch_one(pool)
            .await
            .unwrap()
            .0
    };

    // The PM stores a credential on an asset; both go out with the handoff.
    let dc = assets::add(&hub, hub_eid, &pm(), "host", "DC01", "10.0.0.1", "")
        .await
        .unwrap();
    let pm_entry = credentials::add(
        &hub,
        hub_eid,
        &pm(),
        NewEntry {
            kind: "password",
            system: "dc01",
            account: "pm_found",
            secret: "Zz-from-the-pm",
            asset_id: Some(dc),
            ..NewEntry::default()
        },
    )
    .await
    .unwrap();
    let issue = make(&hub, &hub_dir.0, hub_eid, Kind::Issue, PASS, FAST)
        .await
        .unwrap();
    assert!(entries_of(&issue.file).contains_key("credentials.json"));
    let field = empty_instance().await;
    seal_on(&field, 62).await;
    let eid = import_issue(
        &field,
        &field_dir.0,
        &open(&issue.file, PASS).unwrap(),
        "tess",
        true,
    )
    .await
    .unwrap()
    .engagement_id;
    let (tess_id,): (i64,) = sqlx::query_as("SELECT id FROM users WHERE username = 'tess'")
        .fetch_one(&field)
        .await
        .unwrap();
    let tess = user(tess_id, "tess");
    let (foreign_entry,): (i64,) = sqlx::query_as(
        "SELECT c.id FROM credentials c JOIN assets a ON a.id = c.asset_id
         WHERE c.account = 'pm_found' AND a.name = 'DC01' AND c.origin_instance IS NOT NULL",
    )
    .fetch_one(&field)
    .await
    .expect("the PM's entry arrives on the field copy, on its asset");
    // Sealed there with the field copy's own key, not copied as the PM's
    // RFWT stored it, and nowhere plain.
    let on_field = sealed_secret(&field, "pm_found").await;
    assert!(seal::is_sealed(on_field.as_bytes()));
    assert_ne!(on_field, sealed_secret(&hub, "pm_found").await);
    assert!(!whole_database(&field).await.contains("Zz-from-the-pm"));
    assert_eq!(
        credentials::reveal(&field, eid, &tess, foreign_entry, Via::Page)
            .await
            .unwrap()
            .as_str(),
        "Zz-from-the-pm"
    );
    // The PM's entry is read-only on the field copy.
    let valid = || Change {
        status: Some("valid"),
        ..Change::default()
    };
    assert!(
        credentials::update(&field, eid, &tess, foreign_entry, valid())
            .await
            .is_err()
    );
    assert!(
        credentials::delete(&field, eid, &tess, foreign_entry)
            .await
            .is_err()
    );

    // The tester's find reaches the PM.
    let found = credentials::add(
        &field,
        eid,
        &tess,
        NewEntry {
            kind: "hash",
            system: "dc01",
            account: "krbtgt",
            secret: "Zz-from-the-tester",
            ..NewEntry::default()
        },
    )
    .await
    .unwrap();
    let back = make(&field, &field_dir.0, eid, Kind::Return, PASS, FAST)
        .await
        .unwrap();
    let applied = apply(&hub, &hub_dir.0, &open(&back.file, PASS).unwrap(), true)
        .await
        .unwrap();
    assert_eq!(applied.changes.credentials.added, 1);
    assert_eq!(applied.changes.credentials_left_out, 0);
    assert!(
        applied.changes.to_string().contains("credentials +1 ~0 -0"),
        "{}",
        applied.changes
    );
    let (hub_found,): (i64,) = sqlx::query_as(
        "SELECT id FROM credentials WHERE account = 'krbtgt' AND origin_instance IS NOT NULL",
    )
    .fetch_one(&hub)
    .await
    .expect("the entry arrives under the tester's RFWT");
    assert_eq!(
        credentials::reveal(&hub, hub_eid, &pm(), hub_found, Via::Page)
            .await
            .unwrap()
            .as_str(),
        "Zz-from-the-tester"
    );
    assert!(!whole_database(&hub).await.contains("Zz-from-the-tester"));
    assert_eq!(
        count(
            &hub,
            "SELECT COUNT(*) FROM credentials WHERE account = 'pm_found' AND origin_instance IS NULL"
        )
        .await,
        1,
        "the PM's own entry is not taken over by its relay"
    );
    // The activity log travelled with it, and names no secret.
    assert_eq!(
        count(
            &hub,
            "SELECT COUNT(*) FROM activity WHERE action = 'credential.added'
               AND summary = 'Added the hash of \"krbtgt\" for \"dc01\" to the credentials, Not tried'"
        )
        .await,
        1
    );

    // A new secret and a new status follow from their owner. A return that
    // changes nothing about an entry leaves its sealed value as it is.
    let before = sealed_secret(&hub, "krbtgt").await;
    let again = make(&field, &field_dir.0, eid, Kind::Return, PASS, FAST)
        .await
        .unwrap();
    let applied = apply(&hub, &hub_dir.0, &open(&again.file, PASS).unwrap(), true)
        .await
        .unwrap();
    assert_eq!(applied.changes.credentials, import::Count::default());
    assert_eq!(sealed_secret(&hub, "krbtgt").await, before);
    credentials::update(
        &field,
        eid,
        &tess,
        found,
        Change {
            secret: Some("Zz-rotated-by-tester"),
            status: Some("valid"),
            ..Change::default()
        },
    )
    .await
    .unwrap();
    let back = make(&field, &field_dir.0, eid, Kind::Return, PASS, FAST)
        .await
        .unwrap();
    let applied = apply(&hub, &hub_dir.0, &open(&back.file, PASS).unwrap(), true)
        .await
        .unwrap();
    assert_eq!(applied.changes.credentials.changed, 1);
    assert_eq!(
        credentials::reveal(&hub, hub_eid, &pm(), hub_found, Via::Page)
            .await
            .unwrap()
            .as_str(),
        "Zz-rotated-by-tester"
    );
    assert_eq!(
        count(
            &hub,
            "SELECT COUNT(*) FROM credentials WHERE account = 'krbtgt' AND status = 'valid'"
        )
        .await,
        1
    );

    // Removed by its owner, an entry is removed on the other side; then the
    // final return hands what is left of the tester's to the PM.
    credentials::delete(&hub, hub_eid, &pm(), pm_entry)
        .await
        .unwrap();
    let again = make(&hub, &hub_dir.0, hub_eid, Kind::Issue, PASS, FAST)
        .await
        .unwrap();
    let applied = apply(
        &field,
        &field_dir.0,
        &open(&again.file, PASS).unwrap(),
        false,
    )
    .await
    .unwrap();
    assert_eq!(applied.changes.credentials.removed, 1);
    assert_eq!(
        count(
            &field,
            "SELECT COUNT(*) FROM credentials WHERE account = 'krbtgt' AND origin_instance IS NULL"
        )
        .await,
        1,
        "the relay of the tester's own entry changed it"
    );
    assert_eq!(count(&field, "SELECT COUNT(*) FROM credentials").await, 1);
    let last = make(&field, &field_dir.0, eid, Kind::Final, PASS, FAST)
        .await
        .unwrap();
    apply(&hub, &hub_dir.0, &open(&last.file, PASS).unwrap(), true)
        .await
        .unwrap();
    let (adopted,): (i64,) = sqlx::query_as(
        "SELECT id FROM credentials WHERE account = 'krbtgt' AND origin_instance IS NULL",
    )
    .fetch_one(&hub)
    .await
    .expect("the PM owns the tester's entry after the final return");
    credentials::update(
        &hub,
        hub_eid,
        &pm(),
        adopted,
        Change {
            status: Some("changed"),
            ..Change::default()
        },
    )
    .await
    .unwrap();
    assert_eq!(
        credentials::reveal(&hub, hub_eid, &pm(), adopted, Via::Page)
            .await
            .unwrap()
            .as_str(),
        "Zz-rotated-by-tester"
    );
}

#[tokio::test]
async fn a_receiver_without_sealing_leaves_credentials_out_and_says_so() {
    use crate::backend::credentials::{self, NewEntry, Via};
    use import::{apply, import_issue, preview};
    let hub_dir = TempDir::new("cred-plain-hub");
    let field_dir = TempDir::new("cred-plain-field");
    // The PM's RFWT does no hardening; the tester's seals its secrets.
    let (hub, hub_eid) = hub_with_tester(&hub_dir.0).await;
    let issue = make(&hub, &hub_dir.0, hub_eid, Kind::Issue, PASS, FAST)
        .await
        .unwrap();
    assert!(!entries_of(&issue.file).contains_key("credentials.json"));
    let field = empty_instance().await;
    seal_on(&field, 63).await;
    let done = import_issue(
        &field,
        &field_dir.0,
        &open(&issue.file, PASS).unwrap(),
        "tess",
        true,
    )
    .await
    .unwrap();
    let (eid, tess) = (done.engagement_id, user(done.user_id, "tess"));
    for (account, secret) in [
        ("admin", "Zz-plain-canary-1"),
        ("guest", "Zz-plain-canary-2"),
    ] {
        credentials::add(
            &field,
            eid,
            &tess,
            NewEntry {
                kind: "password",
                system: "portal",
                account,
                secret,
                ..NewEntry::default()
            },
        )
        .await
        .unwrap();
    }
    new_finding(&field, eid, done.user_id, "Arrives with the return").await;
    let back = make(&field, &field_dir.0, eid, Kind::Return, PASS, FAST)
        .await
        .unwrap();
    let opened = open(&back.file, PASS).unwrap();
    assert_eq!(opened.contents.credentials.len(), 2);

    // The preview and the import both say that two were left out, and why;
    // everything else in the return is applied.
    let previewed = preview(&hub, &hub_dir.0, &opened, true).await.unwrap();
    assert_eq!(previewed.changes.credentials_left_out, 2);
    let applied = apply(&hub, &hub_dir.0, &opened, true).await.unwrap();
    assert_eq!(applied.changes.credentials_left_out, 2);
    assert_eq!(applied.changes.credentials, import::Count::default());
    let line = applied.changes.to_string();
    assert!(
        line.contains("2 stored credentials NOT imported (this RFWT does not seal its secrets)"),
        "{line}"
    );
    assert!(
        applied.changes.warnings.iter().any(|w| {
            w.contains("2 stored credentials in this file were NOT imported")
                && w.contains("RFWT_SECRETS_KEY_FILE")
        }),
        "{:?}",
        applied.changes.warnings
    );
    assert!(has_finding(&hub, hub_eid, "Arrives with the return").await);
    // The record of the package and the activity log keep the sentence.
    let (note,): (String,) =
        sqlx::query_as("SELECT note FROM packages WHERE direction = 'in' ORDER BY rowid DESC")
            .fetch_one(&hub)
            .await
            .unwrap();
    assert!(note.contains("2 stored credentials"), "{note}");
    let (logged,): (i64,) = sqlx::query_as(
        "SELECT COUNT(*) FROM activity WHERE action = 'package.imported'
           AND summary LIKE '%2 stored credentials NOT imported%'",
    )
    .fetch_one(&hub)
    .await
    .unwrap();
    assert_eq!(logged, 1);
    // Nothing of them is stored: no row, and neither secret anywhere.
    let (rows,): (i64,) = sqlx::query_as("SELECT COUNT(*) FROM credentials")
        .fetch_one(&hub)
        .await
        .unwrap();
    assert_eq!(rows, 0);
    let all = whole_database(&hub).await;
    assert!(
        !all.contains("Zz-plain-canary"),
        "a secret was stored plain"
    );

    // Once the PM's RFWT seals its secrets, the next return brings them.
    seal_on(&hub, 64).await;
    let back = make(&field, &field_dir.0, eid, Kind::Return, PASS, FAST)
        .await
        .unwrap();
    let applied = apply(&hub, &hub_dir.0, &open(&back.file, PASS).unwrap(), true)
        .await
        .unwrap();
    assert_eq!(applied.changes.credentials.added, 2);
    assert_eq!(applied.changes.credentials_left_out, 0);
    let (entry,): (i64,) = sqlx::query_as("SELECT id FROM credentials WHERE account = 'admin'")
        .fetch_one(&hub)
        .await
        .unwrap();
    assert_eq!(
        credentials::reveal(&hub, hub_eid, &pm(), entry, Via::Page)
            .await
            .unwrap()
            .as_str(),
        "Zz-plain-canary-1"
    );
    assert!(!whole_database(&hub).await.contains("Zz-plain-canary"));
}

#[tokio::test]
async fn a_return_cannot_plant_or_change_credentials_it_does_not_own() {
    use crate::backend::credentials::{self, NewEntry, Via};
    use import::apply;

    let hub_dir = TempDir::new("cred-foreign-hub");
    let (hub, hub_eid) = hub_with_tester(&hub_dir.0).await;
    seal_on(&hub, 65).await;
    let own = credentials::add(
        &hub,
        hub_eid,
        &pm(),
        NewEntry {
            kind: "password",
            system: "dc01.acme.test",
            account: "pm_own",
            secret: "Zz-the-pms-own",
            status: "valid",
            ..NewEntry::default()
        },
    )
    .await
    .unwrap();
    let (own_uuid,): (String,) = sqlx::query_as("SELECT uuid FROM credentials WHERE id = ?")
        .bind(own)
        .fetch_one(&hub)
        .await
        .unwrap();
    let field_dir = TempDir::new("cred-foreign-field");
    let (_field, _, mut opened) =
        stranger_return(&hub, &hub_dir.0, hub_eid, &field_dir.0, "Honest finding").await;
    let signer = opened.manifest.signer.instance_id.clone();
    // That field copy does not seal its secrets, so it stored and relays
    // nothing; what follows is what a dishonest one could send.
    assert!(opened.contents.credentials.is_empty());

    // One under a third RFWT's name, which no later import could change or
    // remove; the PM's own entry rewritten, once as the PM's and once
    // claimed as the sender's; and an honest one.
    let (me,): (String,) = sqlx::query_as("SELECT id FROM instance")
        .fetch_one(&hub)
        .await
        .unwrap();
    opened.contents.credentials.extend([
        credential_row(
            "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
            "planted",
            "Zz-planted",
            "0123456789abcdef0123456789abcdef",
        ),
        CredentialData {
            status: "invalid".into(),
            ..credential_row(&own_uuid, "pm_own", "Zz-overwritten", &me)
        },
        CredentialData {
            status: "invalid".into(),
            ..credential_row(&own_uuid, "pm_own", "Zz-overwritten", &signer)
        },
        credential_row(
            "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb",
            "honest",
            "Zz-honest",
            &signer,
        ),
    ]);

    let applied = apply(&hub, &hub_dir.0, &opened, true).await.unwrap();
    assert_eq!(
        one(
            &hub,
            "SELECT COUNT(*) FROM credentials WHERE engagement_id = ? AND account = 'planted'",
            hub_eid
        )
        .await,
        0,
        "an entry named as another RFWT's was added"
    );
    assert!(
        applied
            .changes
            .warnings
            .iter()
            .any(|w| w.contains("another RFWT")),
        "{:?}",
        applied.changes.warnings
    );
    assert_eq!(
        one(
            &hub,
            "SELECT COUNT(*) FROM credentials
             WHERE engagement_id = ? AND account = 'pm_own' AND status = 'valid'
               AND origin_instance IS NULL",
            hub_eid
        )
        .await,
        1,
        "a return changed or took over the PM's own entry"
    );
    assert_eq!(
        credentials::reveal(&hub, hub_eid, &pm(), own, Via::Page)
            .await
            .unwrap()
            .as_str(),
        "Zz-the-pms-own",
        "a return replaced the secret of the PM's own entry"
    );
    assert_eq!(
        text(
            &hub,
            "SELECT origin_instance FROM credentials
             WHERE engagement_id = ? AND account = 'honest'",
            hub_eid
        )
        .await,
        Some(signer),
        "the sender's own entry is added under its own name"
    );
    assert_eq!(
        one(
            &hub,
            "SELECT COUNT(*) FROM credentials WHERE engagement_id = ?",
            hub_eid
        )
        .await,
        2
    );
    let all = whole_database(&hub).await;
    for secret in ["Zz-planted", "Zz-overwritten", "Zz-honest"] {
        assert!(!all.contains(secret), "{secret} is stored plain");
    }

    // What is not a kind or a status, or has no secret, refuses the package
    // whole, on an RFWT that seals and on one that does not.
    let plain_dir = TempDir::new("cred-foreign-plain-hub");
    let (plain_hub, plain_eid) = hub_with_tester(&plain_dir.0).await;
    for (hub, dir, eid) in [
        (&hub, &hub_dir.0, hub_eid),
        (&plain_hub, &plain_dir.0, plain_eid),
    ] {
        for broken in ["kind", "status", "secret"] {
            let (_field, _, mut bad) = stranger_return(
                hub,
                dir,
                eid,
                &TempDir::new("cred-foreign-bad").0,
                "Never arrives",
            )
            .await;
            let bad_signer = bad.manifest.signer.instance_id.clone();
            let mut row = credential_row(
                "cccccccc-cccc-4ccc-8ccc-cccccccccccc",
                "broken",
                "Zz-broken",
                &bad_signer,
            );
            match broken {
                "kind" => row.kind = "certificate".into(),
                "status" => row.status = "on fire".into(),
                _ => row.secret = String::new(),
            }
            bad.contents.credentials.push(row);
            let refused = apply(hub, dir, &bad, true).await.unwrap_err();
            assert!(matches!(refused, PackageError::Format(_)), "{broken}");
            assert!(!refused.to_string().contains("Zz-broken"));
            assert!(!has_finding(hub, eid, "Never arrives").await);
        }
    }
}

// Live ----------------------------------------------------------------

#[tokio::test]
async fn assignees_travel_from_the_pm_only() {
    use crate::backend::assignee;
    use import::apply;
    let hub_dir = TempDir::new("assign-hub");
    let field_dir = TempDir::new("assign-field");
    let (hub, hub_eid) = hub_with_tester(&hub_dir.0).await;

    // Nothing assigned: no entry, so packages stay as before.
    let plain = make(&hub, &hub_dir.0, hub_eid, Kind::Issue, PASS, FAST)
        .await
        .unwrap();
    assert!(!entries_of(&plain.file).contains_key("assignees.json"));

    let findings: Vec<(i64, String)> =
        sqlx::query_as("SELECT id, uuid FROM findings WHERE engagement_id = ? ORDER BY id")
            .bind(hub_eid)
            .fetch_all(&hub)
            .await
            .unwrap();
    assert!(findings.len() >= 2);
    assignee::set(&hub, hub_eid, &pm(), findings[0].0, Some(2), None)
        .await
        .unwrap();
    assignee::set(&hub, hub_eid, &pm(), findings[1].0, Some(1), None)
        .await
        .unwrap();
    let issue = make(&hub, &hub_dir.0, hub_eid, Kind::Issue, PASS, FAST)
        .await
        .unwrap();
    assert!(entries_of(&issue.file).contains_key("assignees.json"));
    let opened = open(&issue.file, PASS).unwrap();
    assert_eq!(opened.contents.assignees.len(), 2);
    // The same bytes reopen to the same contents (write, read, write again).
    let rebuilt = build(
        &opened.contents,
        Header {
            kind: Kind::Issue,
            seq: 99,
            parent_id: None,
            created_at: opened.manifest.created_at.clone(),
            schema_version: opened.manifest.schema_version,
        },
        &SigningKey::from_bytes(&[9u8; 32]),
        PASS,
        FAST,
        &Randomness::fresh().unwrap(),
    )
    .unwrap();
    assert_eq!(
        open(&rebuilt.file, PASS).unwrap().contents.assignees,
        opened.contents.assignees
    );

    // The field copy has them, and cannot change them.
    let field = empty_instance().await;
    let eid = import::import_issue(&field, &field_dir.0, &opened, "tess", true)
        .await
        .unwrap()
        .engagement_id;
    let assigned = assignee::list(&field, eid).await.unwrap();
    assert_eq!(assigned.len(), 2);
    let tess = user(2, "tess");
    let field_finding: i64 = sqlx::query_as::<_, (i64,)>("SELECT id FROM findings WHERE uuid = ?")
        .bind(&findings[0].1)
        .fetch_one(&field)
        .await
        .unwrap()
        .0;
    assert!(
        assignee::set(&field, eid, &tess, field_finding, None, None)
            .await
            .is_err()
    );

    // A return carries no assignments, and one that was changed behind the
    // PM's back does not reach the PM.
    sqlx::query("DELETE FROM finding_assignees")
        .execute(&field)
        .await
        .unwrap();
    let back = make(&field, &field_dir.0, eid, Kind::Return, PASS, FAST)
        .await
        .unwrap();
    assert!(!entries_of(&back.file).contains_key("assignees.json"));
    apply(&hub, &hub_dir.0, &open(&back.file, PASS).unwrap(), true)
        .await
        .unwrap();
    assert_eq!(assignee::list(&hub, hub_eid).await.unwrap().len(), 2);

    // The PM's next package puts them back, with one changed and one removed.
    assignee::set(&hub, hub_eid, &pm(), findings[0].0, None, None)
        .await
        .unwrap();
    let again = make(&hub, &hub_dir.0, hub_eid, Kind::Issue, PASS, FAST)
        .await
        .unwrap();
    let applied = apply(
        &field,
        &field_dir.0,
        &open(&again.file, PASS).unwrap(),
        false,
    )
    .await
    .unwrap();
    assert_eq!(applied.changes.assignees.added, 1, "{}", applied.changes);
    let now = assignee::list(&field, eid).await.unwrap();
    assert_eq!(now.len(), 1);
    assert_eq!(now[0].assignee.username, "pm");

    // The PM clears the last one: no entry, and the field copy follows.
    assignee::set(&hub, hub_eid, &pm(), findings[1].0, None, None)
        .await
        .unwrap();
    let cleared = make(&hub, &hub_dir.0, hub_eid, Kind::Issue, PASS, FAST)
        .await
        .unwrap();
    assert!(!entries_of(&cleared.file).contains_key("assignees.json"));
    let applied = apply(
        &field,
        &field_dir.0,
        &open(&cleared.file, PASS).unwrap(),
        false,
    )
    .await
    .unwrap();
    assert_eq!(applied.changes.assignees.removed, 1, "{}", applied.changes);
    assert!(assignee::list(&field, eid).await.unwrap().is_empty());
}

// Redaction ----

#[tokio::test]
async fn redactions_travel_with_the_original_and_are_owned_by_their_maker() {
    use crate::{
        backend::{evidence, redaction},
        model::EvidenceKind,
        redact::Rules,
    };
    use import::{apply, import_issue};

    let hub_dir = TempDir::new("redact-hub");
    let field_dir = TempDir::new("redact-field");
    let (hub, hub_eid) = hub_with_tester(&hub_dir.0).await;
    let field = empty_instance().await;
    let issued = make(&hub, &hub_dir.0, hub_eid, Kind::Issue, PASS, FAST)
        .await
        .unwrap();
    // Nothing redacted: no redactions.json, so the file set is what it was.
    assert!(!entries_of(&issued.file).contains_key("redactions.json"));
    let done = import_issue(
        &field,
        &field_dir.0,
        &open(&issued.file, PASS).unwrap(),
        "tess",
        true,
    )
    .await
    .unwrap();
    let (eid, tess) = (done.engagement_id, user(done.user_id, "tess"));

    let (finding,): (i64,) = sqlx::query_as(
        "INSERT INTO findings (engagement_id, title, severity, created_by, updated_at)
         VALUES (?, 'Leaky login', 'high', ?, '2099-01-01 10:00') RETURNING id",
    )
    .bind(eid)
    .bind(tess.id)
    .fetch_one(&field)
    .await
    .unwrap();
    let saved = evidence::add_text(
        &field,
        eid,
        EvidenceOwner::Finding(finding),
        EvidenceKind::Http,
        "Login",
        "POST /login\r\nAuthorization: Bearer abc.def\r\n\r\npassword=hunter2",
        "HTTP/1.1 200 OK",
        tess.id,
    )
    .await
    .unwrap();
    redaction::save(
        &field,
        eid,
        &tess,
        false,
        saved.id,
        &Rules::parse("", "authorization,password").unwrap(),
    )
    .await
    .unwrap();

    let back = make(&field, &field_dir.0, eid, Kind::Return, PASS, FAST)
        .await
        .unwrap();
    let entries = entries_of(&back.file);
    let as_text = |name: &str| String::from_utf8(entries[name].clone()).unwrap();
    // The original still travels in evidence.json; redactions.json holds only the copy.
    assert!(as_text("evidence.json").contains("hunter2"));
    assert!(as_text("redactions.json").contains("[REDACTED]"));
    assert!(!as_text("redactions.json").contains("hunter2"));
    assert!(!as_text("redactions.json").contains("abc.def"));

    let applied = apply(&hub, &hub_dir.0, &open(&back.file, PASS).unwrap(), true)
        .await
        .unwrap();
    assert_eq!(applied.changes.redactions.added, 1, "{}", applied.changes);
    let (hub_ev,): (i64,) = sqlx::query_as("SELECT id FROM evidence WHERE sha256 = ?")
        .bind(&saved.sha256)
        .fetch_one(&hub)
        .await
        .unwrap();
    let on_hub = redaction::get(&hub, hub_ev).await.unwrap().unwrap();
    assert!(
        on_hub.foreign,
        "the tester made it, so the PM cannot change it"
    );
    assert!(on_hub.body.contains("Authorization: [REDACTED]"));
    assert_eq!(on_hub.original_sha256, saved.sha256);
    let (original,): (String,) = sqlx::query_as("SELECT body FROM evidence WHERE id = ?")
        .bind(hub_ev)
        .fetch_one(&hub)
        .await
        .unwrap();
    assert!(
        original.contains("hunter2"),
        "the original arrived untouched"
    );
    let rules = Rules::parse("hunter2", "").unwrap();
    assert!(
        redaction::save(&hub, hub_eid, &pm(), true, hub_ev, &rules)
            .await
            .is_err()
    );

    // The tester removes it; the next return takes it off the PM's side too.
    redaction::remove(&field, eid, &tess, false, saved.id)
        .await
        .unwrap();
    let after = make(&field, &field_dir.0, eid, Kind::Return, PASS, FAST)
        .await
        .unwrap();
    assert!(!entries_of(&after.file).contains_key("redactions.json"));
    let applied = apply(&hub, &hub_dir.0, &open(&after.file, PASS).unwrap(), false)
        .await
        .unwrap();
    assert_eq!(applied.changes.redactions.removed, 1, "{}", applied.changes);
    assert!(redaction::get(&hub, hub_ev).await.unwrap().is_none());
}

// Taxonomy ---------------------------------------------------------------------

#[tokio::test]
async fn cwe_and_attack_ids_travel_with_their_rows() {
    use crate::backend::taxonomy::{finding_tags, parse, set_finding, set_oplog};
    use import::{apply, import_issue};

    // Nothing to carry: no entry in the package.
    assert!(!entries_of(&golden_build().file).contains_key("taxonomy.json"));

    let hub_dir = TempDir::new("tax-hub");
    let field_dir = TempDir::new("tax-field");
    let (hub, hub_eid) = hub_with_tester(&hub_dir.0).await;
    let hub_finding = one(
        &hub,
        "SELECT MIN(id) FROM findings WHERE engagement_id = ?",
        hub_eid,
    )
    .await;
    let hub_entry = one(
        &hub,
        "SELECT MIN(id) FROM oplog_entries WHERE engagement_id = ?",
        hub_eid,
    )
    .await;
    let tags = parse("CWE-79", "T1190", "A03:2021").unwrap();
    set_finding(&hub, hub_eid, hub_finding, &pm(), &tags)
        .await
        .unwrap();
    set_oplog(
        &hub,
        hub_eid,
        hub_entry,
        &pm(),
        &parse("", "T1087", "").unwrap(),
    )
    .await
    .unwrap();

    let issue = make(&hub, &hub_dir.0, hub_eid, Kind::Issue, PASS, FAST)
        .await
        .unwrap();
    assert!(entries_of(&issue.file).contains_key("taxonomy.json"));
    let opened = open(&issue.file, PASS).unwrap();
    assert_eq!(opened.contents.taxonomy.len(), 4);

    let field = empty_instance().await;
    let done = import_issue(&field, &field_dir.0, &opened, "tess", true)
        .await
        .unwrap();
    let eid = done.engagement_id;
    let tess = user(done.user_id, "tess");
    let field_finding = one(
        &field,
        "SELECT MIN(id) FROM findings WHERE engagement_id = ?",
        eid,
    )
    .await;
    assert_eq!(finding_tags(&field, field_finding).await.unwrap(), tags);
    let (foreign,): (i64,) = sqlx::query_as(
        "SELECT (SELECT COUNT(*) FROM finding_weaknesses WHERE origin_instance IS NOT NULL)
              + (SELECT COUNT(*) FROM oplog_techniques WHERE origin_instance IS NOT NULL)",
    )
    .fetch_one(&field)
    .await
    .unwrap();
    assert_eq!(foreign, 4, "the PM's ids are the PM's");

    // The tester adds a finding and a log entry with ids of their own.
    let (finding,): (i64,) = sqlx::query_as(
        "INSERT INTO findings (engagement_id, title, severity, created_by, updated_at)
         VALUES (?, 'SQL injection', 'high', ?, '2099-01-01 10:00') RETURNING id",
    )
    .bind(eid)
    .bind(tess.id)
    .fetch_one(&field)
    .await
    .unwrap();
    let (entry,): (i64,) = sqlx::query_as(
        "INSERT INTO oplog_entries (engagement_id, at, operator_id, operator, command)
         VALUES (?, '2099-01-01T10:05:00Z', ?, 'Tess', 'sqlmap') RETURNING id",
    )
    .bind(eid)
    .bind(tess.id)
    .fetch_one(&field)
    .await
    .unwrap();
    set_finding(
        &field,
        eid,
        finding,
        &tess,
        &parse("CWE-89", "T1566", "").unwrap(),
    )
    .await
    .unwrap();
    set_oplog(&field, eid, entry, &tess, &parse("", "T1087", "").unwrap())
        .await
        .unwrap();
    let (finding_uuid,): (String,) = sqlx::query_as("SELECT uuid FROM findings WHERE id = ?")
        .bind(finding)
        .fetch_one(&field)
        .await
        .unwrap();
    let on_hub = |uuid: String| {
        let hub = hub.clone();
        async move {
            let (id,): (i64,) = sqlx::query_as("SELECT id FROM findings WHERE uuid = ?")
                .bind(uuid)
                .fetch_one(&hub)
                .await
                .unwrap();
            finding_tags(&hub, id).await.unwrap()
        }
    };

    let r1 = make(&field, &field_dir.0, eid, Kind::Return, PASS, FAST)
        .await
        .unwrap();
    let applied = apply(&hub, &hub_dir.0, &open(&r1.file, PASS).unwrap(), true)
        .await
        .unwrap();
    assert_eq!(applied.changes.taxonomy.added, 3, "{}", applied.changes);
    assert_eq!(
        on_hub(finding_uuid.clone()).await,
        parse("CWE-89", "T1566", "").unwrap()
    );
    assert_eq!(
        finding_tags(&hub, hub_finding).await.unwrap(),
        tags,
        "the PM's own ids come back without changes or warnings"
    );
    assert!(applied.changes.warnings.is_empty());
    let (owned,): (i64,) = sqlx::query_as(
        "SELECT COUNT(*) FROM finding_weaknesses w JOIN findings f ON f.id = w.finding_id
         WHERE f.uuid = ? AND w.origin_instance IS NOT NULL",
    )
    .bind(&finding_uuid)
    .fetch_one(&hub)
    .await
    .unwrap();
    assert_eq!(owned, 2, "owned by the field copy");

    // The tester drops an id: the next return removes it on the PM's side.
    set_finding(
        &field,
        eid,
        finding,
        &tess,
        &parse("CWE-89", "", "").unwrap(),
    )
    .await
    .unwrap();
    let r2 = make(&field, &field_dir.0, eid, Kind::Return, PASS, FAST)
        .await
        .unwrap();
    let applied = apply(&hub, &hub_dir.0, &open(&r2.file, PASS).unwrap(), false)
        .await
        .unwrap();
    assert_eq!(applied.changes.taxonomy.removed, 1, "{}", applied.changes);
    assert_eq!(on_hub(finding_uuid).await, parse("CWE-89", "", "").unwrap());

    // The PM drops one of theirs: the next issue removes it on the field copy.
    set_finding(
        &hub,
        hub_eid,
        hub_finding,
        &pm(),
        &parse("", "T1190", "").unwrap(),
    )
    .await
    .unwrap();
    let again = make(&hub, &hub_dir.0, hub_eid, Kind::Issue, PASS, FAST)
        .await
        .unwrap();
    apply(
        &field,
        &field_dir.0,
        &open(&again.file, PASS).unwrap(),
        false,
    )
    .await
    .unwrap();
    assert_eq!(
        finding_tags(&field, field_finding).await.unwrap(),
        parse("", "T1190", "").unwrap()
    );

    // After the final return the PM's RFWT owns what the tester added.
    let fin = make(&field, &field_dir.0, eid, Kind::Final, PASS, FAST)
        .await
        .unwrap();
    apply(&hub, &hub_dir.0, &open(&fin.file, PASS).unwrap(), false)
        .await
        .unwrap();
    let (foreign,): (i64,) = sqlx::query_as(
        "SELECT (SELECT COUNT(*) FROM finding_weaknesses WHERE origin_instance IS NOT NULL)
              + (SELECT COUNT(*) FROM oplog_techniques WHERE origin_instance IS NOT NULL)",
    )
    .fetch_one(&hub)
    .await
    .unwrap();
    assert_eq!(foreign, 0);
}

async fn key_of(pool: &SqlitePool) -> SigningKey {
    let mut conn = pool.acquire().await.unwrap();
    signing_key(&mut conn).await.unwrap()
}

async fn new_finding(pool: &SqlitePool, eid: i64, by: i64, title: &str) {
    sqlx::query(
        "INSERT INTO findings (engagement_id, title, severity, created_by) VALUES (?, ?, 'high', ?)",
    )
    .bind(eid)
    .bind(title)
    .bind(by)
    .execute(pool)
    .await
    .unwrap();
}

#[tokio::test]
async fn one_code_then_no_passphrases_and_no_fingerprints() {
    use collect::{Lock, make_for};
    use crypto::Mode;
    use import::{apply, import_issue};

    let hub_dir = TempDir::new("pair-hub");
    let field_dir = TempDir::new("pair-field");
    let (hub, hub_eid) = hub_with_tester(&hub_dir.0).await;
    let field = empty_instance().await;
    let code = pairing::new_code().unwrap();

    // 1. The PM hands the engagement to tess: one file, one code.
    let handoff = make_for(
        &hub,
        &hub_dir.0,
        hub_eid,
        Kind::Issue,
        Lock::Handoff {
            code: &code,
            params: FAST,
            user_id: 2,
        },
    )
    .await
    .unwrap();
    assert_eq!(crypto::mode(&handoff.file).unwrap(), Mode::Passphrase);
    let pairing_in_file = handoff.manifest.pairing.clone().unwrap();
    assert_eq!(pairing_in_file.for_user.as_deref(), Some("tess"));
    assert_eq!(pairing_in_file.secret.as_ref().unwrap().len(), 64);
    // Without the code the file tells nothing, not even who it is for.
    assert_eq!(
        open(&handoff.file, "AAAA-AAAA-AAAA-AAAA").unwrap_err(),
        PackageError::WrongPassphraseOrDamaged
    );
    assert!(!handoff.file.windows(4).any(|w| w == b"tess"));

    // 2. Tess opens it with the code as she typed it. No fingerprint check
    //    (`confirmed` is false), and the PM's key is pinned as confirmed.
    let typed = code.to_lowercase().replace('-', " ");
    let opened = open(&handoff.file, &pairing::canonical_code(&typed).unwrap()).unwrap();
    assert!(matches!(
        import_issue(&field, &field_dir.0, &opened, "pm", false).await,
        Err(PackageError::Invalid(_))
    ));
    let done = import_issue(&field, &field_dir.0, &opened, "tess", false)
        .await
        .unwrap();
    let eid = done.engagement_id;
    assert_eq!(
        one(
            &field,
            "SELECT COUNT(*) FROM peers WHERE confirmed_at IS NOT NULL AND ?1 = ?1",
            0
        )
        .await,
        1
    );
    assert!(
        text(
            &field,
            "SELECT summary FROM activity WHERE engagement_id = ? AND action = 'package.imported'",
            eid
        )
        .await
        .unwrap()
        .contains("confirmed by its handoff code")
    );

    // 3. End of day: the return needs no passphrase. It is encrypted to the
    //    PM's key, so only the PM's RFWT opens it.
    new_finding(&field, eid, done.user_id, "Stored XSS").await;
    let ret = make_for(&field, &field_dir.0, eid, Kind::Return, Lock::Manager)
        .await
        .unwrap();
    assert_eq!(crypto::mode(&ret.file).unwrap(), Mode::Key);
    assert!(ret.manifest.pairing.as_ref().unwrap().proof.is_some());
    assert!(ret.manifest.pairing.as_ref().unwrap().secret.is_none());
    assert!(matches!(
        open_with(&ret.file, Unlock::Key(&key_of(&field).await)),
        Err(PackageError::Invalid(_))
    ));
    assert!(open(&ret.file, &code).is_err());
    let opened = open_with(&ret.file, Unlock::Key(&key_of(&hub).await)).unwrap();

    // 4. The PM imports it. The proof stands in for the fingerprint check.
    let before = one(
        &hub,
        "SELECT COUNT(*) FROM findings WHERE engagement_id = ?",
        hub_eid,
    )
    .await;
    apply(&hub, &hub_dir.0, &opened, false).await.unwrap();
    assert_eq!(
        one(
            &hub,
            "SELECT COUNT(*) FROM findings WHERE engagement_id = ?",
            hub_eid
        )
        .await,
        before + 1
    );
    assert_eq!(
        one(
            &hub,
            "SELECT COUNT(*) FROM handoff_pairings WHERE engagement_id = ?
             AND user_id = 2 AND peer_instance_id IS NOT NULL",
            hub_eid
        )
        .await,
        1
    );

    // 5. Feedback goes back encrypted to tess's field copy: no code.
    let feedback = make_for(
        &hub,
        &hub_dir.0,
        hub_eid,
        Kind::Issue,
        Lock::Person { user_id: 2 },
    )
    .await
    .unwrap();
    assert_eq!(crypto::mode(&feedback.file).unwrap(), Mode::Key);
    assert!(feedback.manifest.pairing.is_none());
    assert!(open_with(&feedback.file, Unlock::Key(&key_of(&hub).await)).is_err());
    let opened = open_with(&feedback.file, Unlock::Key(&key_of(&field).await)).unwrap();
    apply(&field, &field_dir.0, &opened, false).await.unwrap();

    // 6. And the next day's return still imports with nothing typed.
    new_finding(&field, eid, done.user_id, "IDOR on invoices").await;
    let ret = make_for(&field, &field_dir.0, eid, Kind::Return, Lock::Manager)
        .await
        .unwrap();
    let opened = open_with(&ret.file, Unlock::Key(&key_of(&hub).await)).unwrap();
    apply(&hub, &hub_dir.0, &opened, false).await.unwrap();
    assert_eq!(
        one(
            &hub,
            "SELECT COUNT(*) FROM findings WHERE engagement_id = ?",
            hub_eid
        )
        .await,
        before + 2
    );
}

#[tokio::test]
async fn a_return_without_the_handoff_secret_still_needs_a_fingerprint() {
    use collect::{Lock, make_for};
    use import::{apply, import_issue};

    let hub_dir = TempDir::new("stranger-hub");
    let (hub, hub_eid) = hub_with_tester(&hub_dir.0).await;
    let hub_key = key_of(&hub).await;
    let code = pairing::new_code().unwrap();
    let handoff = make_for(
        &hub,
        &hub_dir.0,
        hub_eid,
        Kind::Issue,
        Lock::Handoff {
            code: &code,
            params: FAST,
            user_id: 2,
        },
    )
    .await
    .unwrap();

    // Someone who got hold of an ordinary passphrase package of the same
    // engagement, but never opened the handoff file, sets up a field copy.
    let old_style = make(&hub, &hub_dir.0, hub_eid, Kind::Issue, PASS, FAST)
        .await
        .unwrap();
    let stranger_dir = TempDir::new("stranger-field");
    let stranger = empty_instance().await;
    let done = import_issue(
        &stranger,
        &stranger_dir.0,
        &open(&old_style.file, PASS).unwrap(),
        "tess",
        true,
    )
    .await
    .unwrap();
    let ret = make_for(
        &stranger,
        &stranger_dir.0,
        done.engagement_id,
        Kind::Return,
        Lock::Manager,
    )
    .await
    .unwrap();
    // No secret, so no proof: the PM's RFWT asks for the fingerprint as before.
    assert!(ret.manifest.pairing.is_none());
    let opened = open_with(&ret.file, Unlock::Key(&hub_key)).unwrap();
    assert!(matches!(
        apply(&hub, &hub_dir.0, &opened, false).await,
        Err(PackageError::Unconfirmed(_))
    ));

    // A made-up proof is no better.
    let mut forged = opened;
    forged.manifest.pairing = Some(Pairing {
        proof: Some(pairing::proof(
            "0000000000000000000000000000000000000000000000000000000000000000",
            &forged.manifest.signer.public_key,
            &forged.manifest.engagement_uuid,
        )),
        ..Pairing::default()
    });
    assert!(matches!(
        apply(&hub, &hub_dir.0, &forged, false).await,
        Err(PackageError::Unconfirmed(_))
    ));
    // The handoff to tess is still open for the real tess.
    assert_eq!(
        one(
            &hub,
            "SELECT COUNT(*) FROM handoff_pairings WHERE engagement_id = ?
             AND peer_instance_id IS NULL",
            hub_eid
        )
        .await,
        1
    );

    // The real tess answers; once her copy is bound, the secret cannot bind
    // a second copy that learned it later.
    let field_dir = TempDir::new("stranger-real");
    let field = empty_instance().await;
    let real = import_issue(
        &field,
        &field_dir.0,
        &open(&handoff.file, &code).unwrap(),
        "tess",
        false,
    )
    .await
    .unwrap();
    let ret = make_for(
        &field,
        &field_dir.0,
        real.engagement_id,
        Kind::Return,
        Lock::Manager,
    )
    .await
    .unwrap();
    let opened = open_with(&ret.file, Unlock::Key(&hub_key)).unwrap();
    apply(&hub, &hub_dir.0, &opened, false).await.unwrap();

    let secret = handoff.manifest.pairing.unwrap().secret.unwrap();
    let late_ret = make_for(
        &stranger,
        &stranger_dir.0,
        done.engagement_id,
        Kind::Return,
        Lock::Manager,
    )
    .await
    .unwrap();
    let mut late = open_with(&late_ret.file, Unlock::Key(&hub_key)).unwrap();
    late.manifest.pairing = Some(Pairing {
        proof: Some(pairing::proof(
            &secret,
            &late.manifest.signer.public_key,
            &late.manifest.engagement_uuid,
        )),
        ..Pairing::default()
    });
    assert!(matches!(
        apply(&hub, &hub_dir.0, &late, false).await,
        Err(PackageError::Unconfirmed(_))
    ));

    // Feedback can only be made for someone whose copy has answered.
    assert!(matches!(
        make_for(
            &hub,
            &hub_dir.0,
            hub_eid,
            Kind::Issue,
            Lock::Person { user_id: 1 }
        )
        .await,
        Err(PackageError::Invalid(_))
    ));
}

#[tokio::test]
async fn only_a_generated_code_stands_in_for_a_fingerprint() {
    use collect::{Lock, collect, make_for};
    use import::import_issue;

    let hub_dir = TempDir::new("m1-hub");
    let (hub, hub_eid) = hub_with_tester(&hub_dir.0).await;

    // A chosen passphrase may not look like a code, and a handoff may not be
    // locked with anything but a code.
    let shaped = "ABCD-EFGH-JKMN-PQRS";
    assert!(pairing::canonical_code(shaped).is_some());
    for passphrase in [shaped, "abcdefghjkmnpqrs"] {
        assert!(matches!(
            make(&hub, &hub_dir.0, hub_eid, Kind::Issue, passphrase, FAST).await,
            Err(PackageError::Invalid(_))
        ));
    }
    assert!(matches!(
        make_for(
            &hub,
            &hub_dir.0,
            hub_eid,
            Kind::Issue,
            Lock::Handoff {
                code: PASS,
                params: FAST,
                user_id: 2
            }
        )
        .await,
        Err(PackageError::Invalid(_))
    ));

    // An attacker who knows a PM's chosen passphrase makes their own file
    // for the same engagement, adds a pairing block, and swaps it in.
    let contents = collect(&hub, &hub_dir.0, hub_eid, Kind::Issue)
        .await
        .unwrap();
    let attacker = SigningKey::from_bytes(&[9u8; 32]);
    let random = Randomness::fresh().unwrap();
    let forged = build_sealed(
        &contents,
        Header {
            kind: Kind::Issue,
            seq: 1,
            parent_id: None,
            created_at: "2099-01-01T00:00:00Z".into(),
            schema_version: 1,
        },
        &attacker,
        Seal::Passphrase {
            passphrase: PASS,
            params: FAST,
            random: &random,
        },
        Some(Pairing {
            secret: Some(pairing::new_secret().unwrap()),
            for_user: Some("tess".into()),
            proof: None,
        }),
        &Default::default(),
    );
    // The file builds and opens: its content is the attacker's to sign.
    let forged = forged.unwrap();
    {
        let opened = open(&forged.file, PASS).unwrap();
        assert!(!opened.opened_with_code);
        assert!(opened.handoff().is_none());
        let field_dir = TempDir::new("m1-field");
        let field = empty_instance().await;
        let done = import_issue(&field, &field_dir.0, &opened, "tess", false)
            .await
            .unwrap();
        // The attacker's key is pinned but NOT confirmed, nothing says "code".
        assert_eq!(
            one(
                &field,
                "SELECT COUNT(*) FROM peers WHERE confirmed_at IS NOT NULL AND ?1 = ?1",
                0
            )
            .await,
            0
        );
        assert!(
            text(
                &field,
                "SELECT summary FROM activity WHERE engagement_id = ? AND action = 'package.imported'",
                done.engagement_id
            )
            .await
            .unwrap()
            .contains("fingerprint NOT confirmed")
        );
        assert_eq!(
            one(
                &field,
                "SELECT COUNT(*) FROM handoff_pairings WHERE ?1 = ?1",
                0
            )
            .await,
            0
        );
        // And this copy will not encrypt its work to that unconfirmed key.
        match make_for(
            &field,
            &field_dir.0,
            done.engagement_id,
            Kind::Return,
            Lock::Manager,
        )
        .await
        {
            Err(PackageError::Invalid(msg)) => assert_eq!(msg, collect::MSG_UNCONFIRMED_PM),
            other => panic!("expected a refusal, got {:?}", other.map(|b| b.id)),
        }
        // A passphrase return still works there.
        make(
            &field,
            &field_dir.0,
            done.engagement_id,
            Kind::Return,
            PASS,
            FAST,
        )
        .await
        .unwrap();
    }

    // A secret without a named person is not a handoff either.
    let code = pairing::new_code().unwrap();
    let real = make_for(
        &hub,
        &hub_dir.0,
        hub_eid,
        Kind::Issue,
        Lock::Handoff {
            code: &code,
            params: FAST,
            user_id: 2,
        },
    )
    .await
    .unwrap();
    let mut opened = open(&real.file, &code).unwrap();
    assert!(opened.handoff().is_some());
    opened.manifest.pairing.as_mut().unwrap().for_user = None;
    assert!(opened.handoff().is_none());
}

#[test]
fn typed_codes_and_code_shaped_passphrases_both_open() {
    let random = Randomness::fresh().unwrap();
    let key = SigningKey::from_bytes(&[5u8; 32]);
    let header = || Header {
        kind: Kind::Issue,
        seq: 1,
        parent_id: None,
        created_at: "2099-01-01T00:00:00Z".into(),
        schema_version: 1,
    };
    // A package made before this rule existed, with a passphrase that
    // happens to have the shape of a code, opens as typed.
    let old = build(
        &golden_contents(),
        header(),
        &key,
        "testtesttesttest",
        FAST,
        &random,
    )
    .unwrap();
    let opened = open_typed(&old.file, "testtesttesttest").unwrap();
    assert!(!opened.opened_with_code);
    // A real code opens however it is typed, and counts as a code.
    let code = pairing::new_code().unwrap();
    let new = build(&golden_contents(), header(), &key, &code, FAST, &random).unwrap();
    let typed = code.to_lowercase().replace('-', "  ");
    assert!(open_typed(&new.file, &typed).unwrap().opened_with_code);
    assert!(open_typed(&new.file, &code).unwrap().opened_with_code);
    assert_eq!(
        open_typed(&new.file, "AAAA-AAAA-AAAA-AAAA").unwrap_err(),
        PackageError::WrongPassphraseOrDamaged
    );
}

#[tokio::test]
async fn a_second_download_keeps_the_first_file_valid_and_pairing_is_recorded() {
    use collect::{Lock, make_for};
    use import::{apply, import_issue};

    let hub_dir = TempDir::new("l4-hub");
    let (hub, hub_eid) = hub_with_tester(&hub_dir.0).await;
    let handoff = |code: String| {
        let (hub, dir) = (hub.clone(), hub_dir.0.clone());
        async move {
            make_for(
                &hub,
                &dir,
                hub_eid,
                Kind::Issue,
                Lock::Handoff {
                    code: &code,
                    params: FAST,
                    user_id: 2,
                },
            )
            .await
            .unwrap()
        }
    };
    let code = pairing::new_code().unwrap();
    let first = handoff(code.clone()).await;
    let _second = handoff(code.clone()).await;

    // Tess set up from the first file; the PM clicked again afterwards.
    let field_dir = TempDir::new("l4-field");
    let field = empty_instance().await;
    let done = import_issue(
        &field,
        &field_dir.0,
        &open(&first.file, &code).unwrap(),
        "tess",
        false,
    )
    .await
    .unwrap();
    let ret = make_for(
        &field,
        &field_dir.0,
        done.engagement_id,
        Kind::Return,
        Lock::Manager,
    )
    .await
    .unwrap();
    let opened = open_with(&ret.file, Unlock::Key(&key_of(&hub).await)).unwrap();
    apply(&hub, &hub_dir.0, &opened, false).await.unwrap();
    // The record says the sender was accepted by proof, not by a person.
    let note = text(
        &hub,
        "SELECT summary FROM activity WHERE engagement_id = ? AND action = 'handoff.paired'",
        hub_eid,
    )
    .await
    .unwrap();
    assert!(
        note.contains("tess") && note.contains("no fingerprint check"),
        "{note}"
    );

    // Unanswered handoffs are kept, but not without limit.
    for _ in 0..8 {
        handoff(pairing::new_code().unwrap()).await;
    }
    assert_eq!(
        one(
            &hub,
            "SELECT COUNT(*) FROM handoff_pairings WHERE engagement_id = ?
             AND peer_instance_id IS NULL",
            hub_eid
        )
        .await,
        5
    );

    // A handoff file for someone else does not rebind this copy.
    sqlx::query(
        "INSERT INTO users (username, display_name, password_hash) VALUES ('bob', 'Bob', 'x')",
    )
    .execute(&hub)
    .await
    .unwrap();
    sqlx::query("INSERT INTO members (engagement_id, user_id, role) VALUES (?, 3, 'pentester')")
        .bind(hub_eid)
        .execute(&hub)
        .await
        .unwrap();
    let bobs_code = pairing::new_code().unwrap();
    let for_bob = make_for(
        &hub,
        &hub_dir.0,
        hub_eid,
        Kind::Issue,
        Lock::Handoff {
            code: &bobs_code,
            params: FAST,
            user_id: 3,
        },
    )
    .await
    .unwrap();
    assert!(matches!(
        apply(
            &field,
            &field_dir.0,
            &open(&for_bob.file, &bobs_code).unwrap(),
            false
        )
        .await,
        Err(PackageError::Rejected(_))
    ));
}

async fn field_finding(pool: &SqlitePool, eid: i64, by: i64, title: &str) -> i64 {
    let (id,): (i64,) = sqlx::query_as(
        "INSERT INTO findings (engagement_id, title, severity, created_by)
         VALUES (?, ?, 'high', ?) RETURNING id",
    )
    .bind(eid)
    .bind(title)
    .bind(by)
    .fetch_one(pool)
    .await
    .unwrap();
    id
}

#[tokio::test]
async fn files_the_receiver_holds_are_left_out_and_never_taken_on_trust() {
    use collect::{Lock, make_for, make_with};
    use import::{apply, import_issue};

    let hub_dir = TempDir::new("files-hub");
    let field_dir = TempDir::new("files-field");
    let (hub, hub_eid) = hub_with_tester(&hub_dir.0).await;
    let hub_key = key_of(&hub).await;
    let field = empty_instance().await;
    let pm_file = sha256_hex(&png(1));

    // The handoff file goes to someone not known yet: it carries everything.
    let code = pairing::new_code().unwrap();
    let handoff = make_for(
        &hub,
        &hub_dir.0,
        hub_eid,
        Kind::Issue,
        Lock::Handoff {
            code: &code,
            params: FAST,
            user_id: 2,
        },
    )
    .await
    .unwrap();
    assert!(handoff.manifest.omitted.is_empty());
    assert_eq!(handoff.manifest.format, FORMAT);
    let opened = open(&handoff.file, &code).unwrap();
    assert!(opened.contents.blobs.contains_key(&pm_file));
    let done = import_issue(&field, &field_dir.0, &opened, "tess", false)
        .await
        .unwrap();
    let (eid, tess) = (done.engagement_id, done.user_id);
    let field_key = key_of(&field).await;

    // Day one: tess adds a screenshot. Her return carries it, and leaves out
    // the PM's own file, which the PM's handoff showed the PM has.
    let finding = field_finding(&field, eid, tess, "Stored XSS").await;
    let day_one = sha256_hex(&png(7));
    files::store_screenshot(
        &field,
        &field_dir.0,
        eid,
        EvidenceOwner::Finding(finding),
        tess,
        "Payload fires",
        "xss.png",
        &png(7),
    )
    .await
    .unwrap();
    let ret = make_for(&field, &field_dir.0, eid, Kind::Return, Lock::Manager)
        .await
        .unwrap();
    assert_eq!(ret.manifest.omitted, vec![pm_file.clone()]);
    // A file that leaves evidence out says so in its format, so an RFWT
    // from before this existed refuses it as "newer", not as "tampered".
    // This one goes to a PM's RFWT that reads packages in pieces, so it is
    // written that way, which such an RFWT refuses as "newer" as well; the
    // older format's own name for it is checked in
    // `the_file_version_follows_what_the_other_side_reads`.
    assert_eq!(ret.manifest.format, FORMAT_PIECES);
    let opened = open_with(&ret.file, Unlock::Key(&hub_key)).unwrap();
    assert_eq!(
        opened.contents.blobs.keys().collect::<Vec<_>>(),
        vec![&day_one]
    );
    apply(&hub, &hub_dir.0, &opened, false).await.unwrap();
    // The PM's RFWT has the new screenshot on disk, intact.
    let stored = text(
        &hub,
        "SELECT file_name FROM evidence WHERE engagement_id = ? AND title = 'Payload fires'",
        hub_eid,
    )
    .await
    .unwrap();
    assert_eq!(std::fs::read(hub_dir.0.join(stored)).unwrap(), png(7));

    // The PM's update leaves out both files: tess's copy listed them.
    let update = make_for(
        &hub,
        &hub_dir.0,
        hub_eid,
        Kind::Issue,
        Lock::Person { user_id: 2 },
    )
    .await
    .unwrap();
    let mut both = vec![pm_file.clone(), day_one.clone()];
    both.sort();
    assert_eq!(update.manifest.omitted, both);
    let opened = open_with(&update.file, Unlock::Key(&field_key)).unwrap();
    assert!(opened.contents.blobs.is_empty());
    apply(&field, &field_dir.0, &opened, false).await.unwrap();

    // Day two: only the new screenshot travels, and the file is smaller for it.
    let day_two = sha256_hex(&png(8));
    files::store_screenshot(
        &field,
        &field_dir.0,
        eid,
        EvidenceOwner::Finding(finding),
        tess,
        "Cookie stolen",
        "cookie.png",
        &png(8),
    )
    .await
    .unwrap();
    let ret = make_for(&field, &field_dir.0, eid, Kind::Return, Lock::Manager)
        .await
        .unwrap();
    assert_eq!(ret.manifest.omitted, both);
    let opened = open_with(&ret.file, Unlock::Key(&hub_key)).unwrap();
    assert_eq!(
        opened.contents.blobs.keys().collect::<Vec<_>>(),
        vec![&day_two]
    );
    apply(&hub, &hub_dir.0, &opened, false).await.unwrap();

    // The PM's RFWT loses a file it was assumed to have (a restored backup,
    // a damaged disk). The next return that needs it is refused whole...
    let lost = text(
        &hub,
        "SELECT file_name FROM evidence WHERE engagement_id = ? AND title = 'Payload fires'",
        hub_eid,
    )
    .await
    .unwrap();
    sqlx::query("DELETE FROM evidence WHERE engagement_id = ? AND title = 'Payload fires'")
        .bind(hub_eid)
        .execute(&hub)
        .await
        .unwrap();
    std::fs::remove_file(hub_dir.0.join(lost)).unwrap();
    let ret = make_for(&field, &field_dir.0, eid, Kind::Return, Lock::Manager)
        .await
        .unwrap();
    let opened = open_with(&ret.file, Unlock::Key(&hub_key)).unwrap();
    match apply(&hub, &hub_dir.0, &opened, false).await {
        Err(PackageError::MissingFile(title)) => assert_eq!(title, "Payload fires"),
        other => panic!("expected a refusal, got {:?}", other.map(|a| a.seq)),
    }
    // ...and a changed local copy is no better than a missing one.
    let kept = text(
        &hub,
        "SELECT file_name FROM evidence WHERE engagement_id = ? AND title = 'Cookie stolen'",
        hub_eid,
    )
    .await
    .unwrap();
    assert_eq!(std::fs::read(hub_dir.0.join(&kept)).unwrap(), png(8));

    // The sender, too, must still have what it leaves out: a file tess's
    // copy lost stops her return, although the PM is known to hold it.
    let (name,): (String,) = sqlx::query_as(
        "SELECT file_name FROM evidence WHERE engagement_id = ? AND title = 'Cookie stolen'",
    )
    .bind(eid)
    .fetch_one(&field)
    .await
    .unwrap();
    let saved = std::fs::read(field_dir.0.join(&name)).unwrap();
    std::fs::write(field_dir.0.join(&name), b"damaged").unwrap();
    match make_for(&field, &field_dir.0, eid, Kind::Return, Lock::Manager).await {
        Err(PackageError::Invalid(msg)) => assert!(
            msg.contains("Cookie stolen") && msg.contains("no longer matches"),
            "{msg}"
        ),
        other => panic!("expected a refusal, got {:?}", other.map(|b| b.id)),
    }
    std::fs::remove_file(field_dir.0.join(&name)).unwrap();
    assert!(matches!(
        make_for(&field, &field_dir.0, eid, Kind::Return, Lock::Manager).await,
        Err(PackageError::Invalid(_))
    ));
    std::fs::write(field_dir.0.join(&name), saved).unwrap();

    // A return with every file puts it right.
    let full = make_with(&field, &field_dir.0, eid, Kind::Return, Lock::Manager, true)
        .await
        .unwrap();
    assert!(full.manifest.omitted.is_empty());
    // Written in pieces, as every file for this PM's RFWT is by now.
    assert_eq!(full.manifest.format, FORMAT_PIECES);
    let opened = open_with(&full.file, Unlock::Key(&hub_key)).unwrap();
    assert_eq!(opened.contents.blobs.len(), 3);
    apply(&hub, &hub_dir.0, &opened, false).await.unwrap();
    let back = text(
        &hub,
        "SELECT file_name FROM evidence WHERE engagement_id = ? AND title = 'Payload fires'",
        hub_eid,
    )
    .await
    .unwrap();
    assert_eq!(std::fs::read(hub_dir.0.join(back)).unwrap(), png(7));
}

#[tokio::test]
async fn a_manifest_cannot_wish_files_away() {
    let dir = TempDir::new("omit-tamper");
    let pool = instance().await;
    let eid = engagement(&pool, &dir.0).await;
    let made = make(&pool, &dir.0, eid, Kind::Issue, PASS, FAST)
        .await
        .unwrap();
    let attacker = SigningKey::from_bytes(&[4u8; 32]);
    let file = sha256_hex(&png(1));
    let with_omitted = |entries: &mut BTreeMap<String, Vec<u8>>, omitted: Vec<&str>| {
        edit_json(entries, "manifest.json", |m| {
            m["omitted"] = serde_json::json!(omitted);
            m["format"] = serde_json::json!(FORMAT_LEFT_OUT);
        });
    };

    // Listed as left out while the file is in the package.
    let mut e = entries_of(&made.file);
    with_omitted(&mut e, vec![&file]);
    resign(&mut e, &attacker);
    assert!(matches!(
        open(&repack(&e), PASS),
        Err(PackageError::Tampered(_))
    ));
    // A left-out file that no evidence refers to.
    let mut e = entries_of(&made.file);
    with_omitted(&mut e, vec![&"0".repeat(64)]);
    resign(&mut e, &attacker);
    assert!(matches!(
        open(&repack(&e), PASS),
        Err(PackageError::Tampered(_))
    ));
    // The file removed without saying so.
    let mut e = entries_of(&made.file);
    e.remove(&format!("blobs/{file}"));
    resign(&mut e, &attacker);
    assert!(matches!(
        open(&repack(&e), PASS),
        Err(PackageError::Tampered(_))
    ));
    // Files left out under the old format name, or the new name with
    // nothing left out: neither is a package this RFWT would make.
    let mut e = entries_of(&made.file);
    e.remove(&format!("blobs/{file}"));
    edit_json(&mut e, "manifest.json", |m| {
        m["omitted"] = serde_json::json!([file]);
    });
    resign(&mut e, &attacker);
    assert!(matches!(
        open(&repack(&e), PASS),
        Err(PackageError::Tampered(_))
    ));
    let mut e = entries_of(&made.file);
    edit_json(&mut e, "manifest.json", |m| {
        m["format"] = serde_json::json!(FORMAT_LEFT_OUT);
    });
    resign(&mut e, &attacker);
    assert!(matches!(
        open(&repack(&e), PASS),
        Err(PackageError::Format(_))
    ));
    // Removed and declared: the package opens, and the receiver then decides
    // from its own files (see the test above).
    let mut e = entries_of(&made.file);
    e.remove(&format!("blobs/{file}"));
    with_omitted(&mut e, vec![&file]);
    resign(&mut e, &attacker);
    let opened = open(&repack(&e), PASS).unwrap();
    assert_eq!(opened.manifest.omitted, vec![file]);
    assert!(opened.contents.blobs.is_empty());
}

// Preview of an import ------------------------------------------------------------

/// The PM's instance like [`hub_with_tester`], but in a database file, so a
/// test can compare the file's bytes.
async fn file_hub(db: &std::path::Path, files_dir: &std::path::Path) -> (SqlitePool, i64) {
    let pool = SqlitePool::connect_with(
        sqlx::sqlite::SqliteConnectOptions::new()
            .filename(db)
            .create_if_missing(true),
    )
    .await
    .unwrap();
    sqlx::migrate!("./migrations").run(&pool).await.unwrap();
    for sql in [
        "INSERT INTO users (username, display_name, password_hash, is_admin)
         VALUES ('pm', 'Pat PM', '$argon2id$secret-hash', 1)",
        "INSERT INTO users (username, display_name, password_hash) VALUES ('tess', 'Tess', 'x')",
    ] {
        sqlx::query(sql).execute(&pool).await.unwrap();
    }
    let eid = engagement(&pool, files_dir).await;
    sqlx::query("INSERT INTO members (engagement_id, user_id, role) VALUES (?, 2, 'pentester')")
        .bind(eid)
        .execute(&pool)
        .await
        .unwrap();
    (pool, eid)
}

/// Every file under `dir` with its bytes, by name.
fn folder(dir: &std::path::Path) -> BTreeMap<String, Vec<u8>> {
    std::fs::read_dir(dir)
        .unwrap()
        .map(|e| {
            let e = e.unwrap();
            (
                e.file_name().to_string_lossy().into_owned(),
                std::fs::read(e.path()).unwrap(),
            )
        })
        .collect()
}

#[tokio::test]
async fn a_preview_reports_what_apply_then_does_and_writes_nothing() {
    use import::{FindingChange, apply, import_issue, preview};

    let state = TempDir::new("preview-db");
    let hub_dir = TempDir::new("preview-hub");
    let field_dir = TempDir::new("preview-field");
    let db = state.0.join("hub.db");
    let (hub, hub_eid) = file_hub(&db, &hub_dir.0).await;
    let field = empty_instance().await;
    let issued = make(&hub, &hub_dir.0, hub_eid, Kind::Issue, PASS, FAST)
        .await
        .unwrap();
    let issued = open(&issued.file, PASS).unwrap();
    let done = import_issue(&field, &field_dir.0, &issued, "tess", true)
        .await
        .unwrap();
    let (eid, tess) = (done.engagement_id, done.user_id);

    // Day one on the field: a finding with a screenshot and a log entry.
    let finding = field_finding(&field, eid, tess, "Stored XSS").await;
    let shot = files::store_screenshot(
        &field,
        &field_dir.0,
        eid,
        EvidenceOwner::Finding(finding),
        tess,
        "Payload fires",
        "xss.png",
        &png(7),
    )
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO oplog_entries (engagement_id, at, operator_id, operator, command)
         VALUES (?, '2099-01-01T10:05:00Z', ?, 'Tess', 'curl -X POST /comment')",
    )
    .bind(eid)
    .bind(tess)
    .execute(&field)
    .await
    .unwrap();
    let r1 = make(&field, &field_dir.0, eid, Kind::Return, PASS, FAST)
        .await
        .unwrap();
    let r1 = open(&r1.file, PASS).unwrap();

    // What a preview must leave alone: the database file and the files folder.
    let snapshot = || (std::fs::read(&db).unwrap(), folder(&hub_dir.0));
    let before = snapshot();

    // Refused the same way as `apply`: a signer nobody confirmed, and a
    // package of the wrong kind for this RFWT.
    assert_eq!(
        preview(&hub, &hub_dir.0, &r1, false).await.unwrap_err(),
        PackageError::Unconfirmed(r1.manifest.signer.instance_id.clone())
    );
    let refused = preview(&hub, &hub_dir.0, &issued, true).await.unwrap_err();
    assert!(matches!(refused, PackageError::Rejected(_)), "{refused}");
    assert_eq!(
        refused,
        apply(&hub, &hub_dir.0, &issued, true).await.unwrap_err()
    );
    assert!(before == snapshot(), "a refused preview wrote something");

    let seen = preview(&hub, &hub_dir.0, &r1, true).await.unwrap();
    assert!(before == snapshot(), "the preview wrote something");
    assert_eq!(
        (seen.engagement_id, seen.kind, seen.seq),
        (hub_eid, Kind::Return, 1)
    );
    assert_eq!(seen.changes.findings.added, 1);
    assert_eq!(seen.changes.evidence.added, 1);
    assert_eq!(seen.changes.oplog.added, 1);
    assert_eq!(
        seen.findings,
        vec![FindingChange {
            title: "Stored XSS".into(),
            added: true
        }]
    );
    // A preview pins nothing: the signer still needs its confirmation.
    assert!(matches!(
        apply(&hub, &hub_dir.0, &r1, false).await.unwrap_err(),
        PackageError::Unconfirmed(_)
    ));
    // Asking twice gives the same answer, and `apply` then reports it.
    assert_eq!(preview(&hub, &hub_dir.0, &r1, true).await.unwrap(), seen);
    let applied = apply(&hub, &hub_dir.0, &r1, true).await.unwrap();
    assert_eq!(applied.changes, seen.changes);
    assert!(before != snapshot());

    // The same package again is a replay, for both.
    let replay = apply(&hub, &hub_dir.0, &r1, true).await.unwrap_err();
    assert_eq!(
        preview(&hub, &hub_dir.0, &r1, true).await.unwrap_err(),
        replay
    );

    // Day two: the finding is rewritten, its screenshot is replaced by another
    // and many findings are added. Applying removes the old file; a preview
    // must not.
    sqlx::query("UPDATE findings SET title = 'Stored XSS in comments' WHERE id = ?")
        .bind(finding)
        .execute(&field)
        .await
        .unwrap();
    sqlx::query("DELETE FROM evidence WHERE id = ?")
        .bind(shot.id)
        .execute(&field)
        .await
        .unwrap();
    files::store_screenshot(
        &field,
        &field_dir.0,
        eid,
        EvidenceOwner::Finding(finding),
        tess,
        "Payload fires again",
        "xss2.png",
        &png(8),
    )
    .await
    .unwrap();
    for n in 0..import::PREVIEW_TITLES + 5 {
        field_finding(&field, eid, tess, &format!("Extra {n}")).await;
    }
    let r2 = make(&field, &field_dir.0, eid, Kind::Return, PASS, FAST)
        .await
        .unwrap();
    let r2 = open(&r2.file, PASS).unwrap();
    let before = snapshot();
    let seen = preview(&hub, &hub_dir.0, &r2, false).await.unwrap();
    assert!(before == snapshot(), "the second preview wrote something");
    assert_eq!(seen.changes.findings.changed, 1);
    assert_eq!(
        seen.changes.findings.added as usize,
        import::PREVIEW_TITLES + 5
    );
    assert_eq!(seen.changes.evidence.added, 1);
    assert_eq!(seen.changes.evidence.removed, 1);
    assert_eq!(
        seen.findings.len(),
        import::PREVIEW_TITLES,
        "titles are capped"
    );
    assert_eq!(
        seen.findings[0],
        FindingChange {
            title: "Stored XSS in comments".into(),
            added: false
        }
    );
    let applied = apply(&hub, &hub_dir.0, &r2, false).await.unwrap();
    assert_eq!(applied.changes, seen.changes);
    let after = folder(&hub_dir.0);
    assert_eq!(after.len(), before.1.len(), "one file in, one file out");
    assert!(after != before.1);
}

/// Unsorted evidence (captured, not attached to anything yet) has no row in
/// `evidence_links`. It travels in a package like any other evidence, stays
/// unsorted on the other side, and a link made later arrives as a change.
#[tokio::test]
async fn unsorted_evidence_travels_without_links() {
    use crate::backend::{capture, evidence};
    use import::import_issue;

    let hub_dir = TempDir::new("unsorted-hub");
    let field_dir = TempDir::new("unsorted-field");
    let (hub, hub_eid) = hub_with_tester(&hub_dir.0).await;
    let (kind, shot) = files::store_unsorted(
        &hub,
        &hub_dir.0,
        hub_eid,
        1,
        "Loose screenshot",
        "loose.png",
        &png(7),
    )
    .await
    .unwrap();
    assert_eq!(kind, crate::model::EvidenceKind::Screenshot);
    let text = evidence::add_text_unsorted(
        &hub,
        hub_eid,
        crate::model::EvidenceKind::Output,
        "Loose output",
        "uid=0(root)",
        "",
        1,
    )
    .await
    .unwrap();
    assert_eq!(
        capture::list_unsorted(&hub, hub_eid).await.unwrap().len(),
        2
    );

    let issued = make(&hub, &hub_dir.0, hub_eid, Kind::Issue, PASS, FAST)
        .await
        .unwrap();
    let pkg = open(&issued.file, PASS).unwrap();
    let carried: Vec<_> = pkg
        .contents
        .evidence
        .iter()
        .filter(|v| v.title.starts_with("Loose"))
        .collect();
    assert_eq!(carried.len(), 2);
    assert!(carried.iter().all(|v| v.links.is_empty()));
    assert!(pkg.contents.blobs.values().any(|b| b == &png(7)));

    let field = empty_instance().await;
    let done = import_issue(&field, &field_dir.0, &pkg, "tess", true)
        .await
        .unwrap();
    assert!(
        done.changes.warnings.is_empty(),
        "{:?}",
        done.changes.warnings
    );
    let unsorted = capture::list_unsorted(&field, done.engagement_id)
        .await
        .unwrap();
    let titles: Vec<&str> = unsorted.iter().map(|i| i.title.as_str()).collect();
    assert_eq!(titles, ["Loose output", "Loose screenshot"]);
    // Written on the PM's RFWT: listed here, and only its author deletes it.
    assert!(unsorted.iter().all(|i| i.foreign));
    assert_eq!(unsorted[1].sha256, shot.sha256);
    assert_eq!(unsorted[0].sha256, text.sha256);
    let (file_name,): (String,) =
        sqlx::query_as("SELECT file_name FROM evidence WHERE engagement_id = ? AND title = ?")
            .bind(done.engagement_id)
            .bind("Loose screenshot")
            .fetch_one(&field)
            .await
            .unwrap();
    assert_eq!(std::fs::read(field_dir.0.join(file_name)).unwrap(), png(7));

    // The pentester attaches one to a finding; the link goes back in the
    // return and the PM's copy leaves Unsorted too.
    let (field_finding, finding_uuid): (i64, String) =
        sqlx::query_as("SELECT id, uuid FROM findings WHERE engagement_id = ? ORDER BY id LIMIT 1")
            .bind(done.engagement_id)
            .fetch_one(&field)
            .await
            .unwrap();
    capture::attach(
        &field,
        done.engagement_id,
        unsorted[0].id,
        field_finding,
        &user(done.user_id, "tess"),
    )
    .await
    .unwrap();
    let back = collect::collect(&field, &field_dir.0, done.engagement_id, Kind::Return)
        .await
        .unwrap();
    let output = back
        .evidence
        .iter()
        .find(|v| v.title == "Loose output")
        .unwrap();
    assert_eq!(output.links.len(), 1);
    assert_eq!(
        output.links[0].finding_uuid.as_deref(),
        Some(finding_uuid.as_str())
    );
    let still_loose = back
        .evidence
        .iter()
        .find(|v| v.title == "Loose screenshot")
        .unwrap();
    assert!(still_loose.links.is_empty());
}

/// A field copy of the example engagement, made from an ordinary passphrase
/// package, with its first return opened on the PM's side.
async fn stranger_return(
    hub: &SqlitePool,
    hub_dir: &std::path::Path,
    hub_eid: i64,
    field_dir: &std::path::Path,
    title: &str,
) -> (SqlitePool, i64, Opened) {
    use collect::{Lock, make_for};
    let hub_key = key_of(hub).await;
    let issue = make(hub, hub_dir, hub_eid, Kind::Issue, PASS, FAST)
        .await
        .unwrap();
    let field = empty_instance().await;
    let done = import::import_issue(
        &field,
        field_dir,
        &open(&issue.file, PASS).unwrap(),
        "tess",
        true,
    )
    .await
    .unwrap();
    new_finding(&field, done.engagement_id, done.user_id, title).await;
    let ret = make_for(
        &field,
        field_dir,
        done.engagement_id,
        Kind::Return,
        Lock::Manager,
    )
    .await
    .unwrap();
    let opened = open_with(&ret.file, Unlock::Key(&hub_key)).unwrap();
    (field, done.engagement_id, opened)
}

#[tokio::test]
async fn a_signer_confirmed_elsewhere_is_not_trusted_for_this_engagement() {
    use collect::{Lock, make_for};
    use import::apply;

    let hub_dir = TempDir::new("elsewhere-hub");
    let (hub, hub_eid) = hub_with_tester(&hub_dir.0).await;
    let hub_key = key_of(&hub).await;
    let field_dir = TempDir::new("elsewhere-field");
    let (field, field_eid, opened) =
        stranger_return(&hub, &hub_dir.0, hub_eid, &field_dir.0, "From the field").await;

    // The PM's RFWT already knows this signer: its fingerprint was confirmed
    // when another engagement's return came in. Nothing of this engagement
    // was ever accepted from it.
    sqlx::query(
        "INSERT INTO peers (instance_id, public_key, label, confirmed_at)
         VALUES (?, ?, 'field copy of another engagement', '2026-01-01T00:00:00Z')",
    )
    .bind(&opened.manifest.signer.instance_id)
    .bind(super::unhex(&opened.manifest.signer.public_key).unwrap())
    .execute(&hub)
    .await
    .unwrap();

    // Known, even confirmed, but not for this engagement: ask again.
    assert!(matches!(
        apply(&hub, &hub_dir.0, &opened, false).await,
        Err(PackageError::Unconfirmed(_))
    ));
    assert_eq!(
        one(
            &hub,
            "SELECT COUNT(*) FROM findings WHERE engagement_id = ? AND title = 'From the field'",
            hub_eid
        )
        .await,
        0
    );

    // Confirmed for this engagement, it is applied, and its next return
    // needs no second confirmation.
    apply(&hub, &hub_dir.0, &opened, true).await.unwrap();
    new_finding(&field, field_eid, 1, "Second day").await;
    let next = make_for(&field, &field_dir.0, field_eid, Kind::Return, Lock::Manager)
        .await
        .unwrap();
    let next = open_with(&next.file, Unlock::Key(&hub_key)).unwrap();
    apply(&hub, &hub_dir.0, &next, false).await.unwrap();
    assert_eq!(
        one(
            &hub,
            "SELECT COUNT(*) FROM findings WHERE engagement_id = ? AND title = 'Second day'",
            hub_eid
        )
        .await,
        1
    );
}

#[tokio::test]
async fn a_return_cannot_add_a_row_under_another_rfwts_name() {
    use import::apply;

    let hub_dir = TempDir::new("foreign-hub");
    let (hub, hub_eid) = hub_with_tester(&hub_dir.0).await;
    let field_dir = TempDir::new("foreign-field");
    let (_field, _, mut opened) =
        stranger_return(&hub, &hub_dir.0, hub_eid, &field_dir.0, "Planted").await;

    // The field copy claims that its new finding belongs to a third RFWT.
    // Owned by an instance that never sends a package here, the row could
    // not be changed or removed by any later import.
    let planted = opened
        .contents
        .findings
        .iter_mut()
        .find(|f| f.title == "Planted")
        .expect("the return carries the new finding");
    planted.origin = "0123456789abcdef0123456789abcdef".into();

    let applied = apply(&hub, &hub_dir.0, &opened, true).await.unwrap();
    assert_eq!(
        one(
            &hub,
            "SELECT COUNT(*) FROM findings WHERE engagement_id = ? AND title = 'Planted'",
            hub_eid
        )
        .await,
        0,
        "a row named as another RFWT's was added"
    );
    assert!(
        applied
            .changes
            .warnings
            .iter()
            .any(|w| w.contains("another RFWT")),
        "{:?}",
        applied.changes.warnings
    );
}

#[tokio::test]
async fn the_pm_still_passes_on_other_peoples_rows() {
    use import::{apply, import_issue};

    // One pentester's finding reaches the PM, and the PM's next package
    // carries it, under that pentester's RFWT, to a second field copy.
    let hub_dir = TempDir::new("relay-hub");
    let (hub, hub_eid) = hub_with_tester(&hub_dir.0).await;
    let first_dir = TempDir::new("relay-first");
    let (_first, _, opened) = stranger_return(
        &hub,
        &hub_dir.0,
        hub_eid,
        &first_dir.0,
        "Found by the first",
    )
    .await;
    apply(&hub, &hub_dir.0, &opened, true).await.unwrap();

    let issue = make(&hub, &hub_dir.0, hub_eid, Kind::Issue, PASS, FAST)
        .await
        .unwrap();
    let second_dir = TempDir::new("relay-second");
    let second = empty_instance().await;
    let done = import_issue(
        &second,
        &second_dir.0,
        &open(&issue.file, PASS).unwrap(),
        "tess",
        true,
    )
    .await
    .unwrap();
    assert_eq!(
        text(
            &second,
            "SELECT origin_instance FROM findings
             WHERE engagement_id = ? AND title = 'Found by the first'",
            done.engagement_id
        )
        .await,
        Some(opened.manifest.signer.instance_id.clone())
    );
}

#[tokio::test]
async fn evidence_and_log_entries_keep_their_asset_links_in_handoff_files() {
    use crate::backend::assets::{self, Linked};
    use import::{apply, import_issue};

    let hub_dir = TempDir::new("rowlinks-hub");
    let field_dir = TempDir::new("rowlinks-field");
    let (hub, hub_eid) = hub_with_tester(&hub_dir.0).await;
    let evidence = one(
        &hub,
        "SELECT MIN(id) FROM evidence WHERE engagement_id = ?",
        hub_eid,
    )
    .await;
    let entry = one(
        &hub,
        "SELECT MIN(id) FROM oplog_entries WHERE engagement_id = ?",
        hub_eid,
    )
    .await;
    let dc = assets::add(&hub, hub_eid, &pm(), "host", "DC01", "10.0.0.5", "")
        .await
        .unwrap();
    assets::link_row(&hub, hub_eid, &pm(), Linked::Evidence(evidence), dc)
        .await
        .unwrap();
    assets::link_row(&hub, hub_eid, &pm(), Linked::Oplog(entry), dc)
        .await
        .unwrap();
    // Linking twice changes nothing, and a row of another engagement is not found.
    assets::link_row(&hub, hub_eid, &pm(), Linked::Oplog(entry), dc)
        .await
        .unwrap();
    assert!(
        assets::link_row(&hub, hub_eid + 1, &pm(), Linked::Oplog(entry), dc)
            .await
            .is_err()
    );

    let issue = make(&hub, &hub_dir.0, hub_eid, Kind::Issue, PASS, FAST)
        .await
        .unwrap();
    let opened = open(&issue.file, PASS).unwrap();
    assert_eq!(opened.contents.assets.evidence_links.len(), 1);
    assert_eq!(opened.contents.assets.oplog_links.len(), 1);

    let field = empty_instance().await;
    let eid = import_issue(&field, &field_dir.0, &opened, "tess", true)
        .await
        .unwrap()
        .engagement_id;
    let links = async |pool: &SqlitePool| {
        sqlx::query_as::<_, (i64, i64)>(
            "SELECT (SELECT COUNT(*) FROM evidence_assets WHERE origin_instance IS NOT NULL),
                    (SELECT COUNT(*) FROM oplog_assets WHERE origin_instance IS NOT NULL)",
        )
        .fetch_one(pool)
        .await
        .unwrap()
    };
    assert_eq!(links(&field).await, (1, 1), "the PM's links are the PM's");
    // The field copy shows them, and cannot change what the PM linked.
    let shown = assets::matches(&field, eid).await.unwrap();
    assert_eq!(shown.evidence_links.len(), 1);
    assert_eq!(shown.oplog_links[0].1[0].name, "DC01");
    let (field_entry, field_asset): (i64, i64) =
        sqlx::query_as("SELECT oplog_id, asset_id FROM oplog_assets LIMIT 1")
            .fetch_one(&field)
            .await
            .unwrap();
    assert!(
        assets::unlink_row(
            &field,
            eid,
            &user(1, "tess"),
            Linked::Oplog(field_entry),
            field_asset
        )
        .await
        .is_err()
    );

    // The PM removes one link; the next file takes it away on the field copy.
    assets::unlink_row(&hub, hub_eid, &pm(), Linked::Evidence(evidence), dc)
        .await
        .unwrap();
    let next = make(&hub, &hub_dir.0, hub_eid, Kind::Issue, PASS, FAST)
        .await
        .unwrap();
    apply(
        &field,
        &field_dir.0,
        &open(&next.file, PASS).unwrap(),
        false,
    )
    .await
    .unwrap();
    assert_eq!(links(&field).await, (0, 1));
}

/// The start of a PNG that says it is `w` by `h` pixels.
#[tokio::test]
async fn a_redacted_screenshot_is_shown_and_sent_as_its_copy() {
    use crate::backend::redact_image::testing::{is_redacted, png as real_png};
    use crate::backend::{AppError, redaction};
    use crate::model::Region;
    use import::{apply, import_issue};

    let hub_dir = TempDir::new("imgred-hub");
    let field_dir = TempDir::new("imgred-field");
    let (hub, hub_eid) = hub_with_tester(&hub_dir.0).await;
    // A screenshot that is a real picture; the example's own is not.
    let original = real_png(100, 50, 3);
    let finding = one(
        &hub,
        "SELECT MIN(id) FROM findings WHERE engagement_id = ?",
        hub_eid,
    )
    .await;
    let shot = files::store_screenshot(
        &hub,
        &hub_dir.0,
        hub_eid,
        EvidenceOwner::Finding(finding),
        1,
        "Admin console",
        "admin.png",
        &original,
    )
    .await
    .unwrap()
    .id;
    let not_a_picture = one(
        &hub,
        "SELECT MIN(id) FROM evidence WHERE engagement_id = ? AND kind = 'screenshot'",
        hub_eid,
    )
    .await;
    assert_ne!(not_a_picture, shot);
    let boxes = [Region {
        x: 10,
        y: 10,
        w: 20,
        h: 20,
    }];
    let tess = user(2, "tess");

    // Refused: no box, a box outside the image, boxes drawn on a picture of
    // another size, and a file that cannot be decoded.
    let outside = [Region {
        x: 90,
        y: 10,
        w: 20,
        h: 20,
    }];
    for (id, regions, seen, why) in [
        (shot, &[][..], Some((100, 50)), "at least one box"),
        (shot, &outside[..], Some((100, 50)), "outside the image"),
        (shot, &boxes[..], Some((50, 100)), "as 50 by 100 pixels"),
        (not_a_picture, &boxes[..], None, "could not be read"),
    ] {
        match redaction::save_image(&hub, &hub_dir.0, hub_eid, &pm(), true, id, regions, seen).await
        {
            Err(AppError::Invalid(message)) => assert!(message.contains(why), "{message}"),
            other => panic!("expected a refusal about {why}, got {other:?}"),
        }
    }
    assert_eq!(redaction::shown_file(&hub, shot).await.unwrap(), None);

    let info = redaction::save_image(
        &hub,
        &hub_dir.0,
        hub_eid,
        &pm(),
        true,
        shot,
        &boxes,
        Some((100, 50)),
    )
    .await
    .unwrap();
    assert_eq!(info.spans, 1);
    let (name, mime) = redaction::shown_file(&hub, shot).await.unwrap().unwrap();
    assert_eq!(mime, "image/png");
    // The copy was made here: the original with that box black, nothing else.
    let copy = std::fs::read(hub_dir.0.join(&name)).unwrap();
    assert!(is_redacted(&original, &copy, &boxes));
    assert_eq!(info.redacted_sha256, files::sha256_hex(&copy));
    // The original file and its hash are as they were.
    let (original_sha, original_name): (String, String) =
        sqlx::query_as("SELECT sha256, file_name FROM evidence WHERE id = ?")
            .bind(shot)
            .fetch_one(&hub)
            .await
            .unwrap();
    assert_eq!(info.original_sha256, original_sha);
    assert_ne!(info.redacted_sha256, original_sha);
    assert_eq!(
        std::fs::read(hub_dir.0.join(&original_name)).unwrap(),
        original
    );
    // Every stored copy holds when checked again, as `rfwt-server verify` does.
    let reports = redaction::verify_copies(&hub, &hub_dir.0).await.unwrap();
    assert_eq!(reports.len(), 1);
    assert_eq!((reports[0].evidence_id, &reports[0].problem), (shot, &None));

    // The original: the PM and the person who made the copy, nobody else.
    redaction::allow_original_file(&hub, hub_eid, &pm(), true, true, shot)
        .await
        .unwrap();
    assert!(matches!(
        redaction::allow_original_file(&hub, hub_eid, &tess, false, true, shot).await,
        Err(AppError::Forbidden)
    ));
    assert_eq!(
        one(
            &hub,
            "SELECT COUNT(*) FROM activity WHERE engagement_id = ?
             AND action = 'redaction.original_viewed'",
            hub_eid
        )
        .await,
        1
    );

    // The copy travels in the handoff file, and the field copy shows it.
    let issue = make(&hub, &hub_dir.0, hub_eid, Kind::Issue, PASS, FAST)
        .await
        .unwrap();
    let opened = open(&issue.file, PASS).unwrap();
    let sent = opened
        .contents
        .redactions
        .iter()
        .find(|r| r.image.is_some())
        .expect("the redaction of the screenshot");
    assert_eq!(sent.image.as_ref().unwrap().regions, boxes);
    assert_eq!(opened.contents.blobs[&sent.redacted_sha256], copy);
    let field = empty_instance().await;
    let eid = import_issue(&field, &field_dir.0, &opened, "tess", true)
        .await
        .unwrap()
        .engagement_id;
    let field_shot = one(
        &field,
        "SELECT id FROM evidence WHERE engagement_id = ? AND title = 'Admin console'",
        eid,
    )
    .await;
    let (field_name, _) = redaction::shown_file(&field, field_shot)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(std::fs::read(field_dir.0.join(&field_name)).unwrap(), copy);

    // A copy with boxes belongs to a screenshot. Pointed at text evidence
    // (or an attached file) it would swap what is served for that evidence
    // without the pages saying so: the whole package is refused.
    let mut wrong = open(&issue.file, PASS).unwrap();
    let text_evidence = wrong
        .contents
        .evidence
        .iter()
        .find(|e| !matches!(e.kind.as_str(), "screenshot" | "file"))
        .expect("the example has text evidence")
        .uuid
        .clone();
    wrong
        .contents
        .redactions
        .iter_mut()
        .find(|r| r.image.is_some())
        .unwrap()
        .evidence_uuid = text_evidence;
    let other_dir = TempDir::new("imgred-wrong");
    let other = empty_instance().await;
    assert!(
        import_issue(&other, &other_dir.0, &wrong, "tess", true)
            .await
            .is_err()
    );
    // So is a copy whose boxes lie outside it.
    let mut outside = open(&issue.file, PASS).unwrap();
    outside
        .contents
        .redactions
        .iter_mut()
        .find(|r| r.image.is_some())
        .unwrap()
        .image
        .as_mut()
        .unwrap()
        .regions[0]
        .w = 5_000;
    let outside_dir = TempDir::new("imgred-outside");
    let fresh = empty_instance().await;
    assert!(
        import_issue(&fresh, &outside_dir.0, &outside, "tess", true)
            .await
            .is_err()
    );

    // A package whose copy was taken out does not open.
    let mut without = entries_of(&issue.file);
    without.remove(&format!("blobs/{}", sent.redacted_sha256));
    assert!(open(&repack(&without), PASS).is_err());

    // Made again, the old copy's file goes; removed, the original shows again
    // and the next file takes the redaction away on the field copy too.
    let more = [
        boxes[0],
        Region {
            x: 60,
            y: 5,
            w: 30,
            h: 8,
        },
    ];
    redaction::save_image(
        &hub,
        &hub_dir.0,
        hub_eid,
        &pm(),
        true,
        shot,
        &more,
        Some((100, 50)),
    )
    .await
    .unwrap();
    assert!(!hub_dir.0.join(&name).exists());
    let (second_name, _) = redaction::shown_file(&hub, shot).await.unwrap().unwrap();
    assert!(is_redacted(
        &original,
        &std::fs::read(hub_dir.0.join(&second_name)).unwrap(),
        &more
    ));
    // The replaced copy reaches the field copy as a change, checked again.
    let replaced = make(&hub, &hub_dir.0, hub_eid, Kind::Issue, PASS, FAST)
        .await
        .unwrap();
    let applied = apply(
        &field,
        &field_dir.0,
        &open(&replaced.file, PASS).unwrap(),
        false,
    )
    .await
    .unwrap();
    assert_eq!(applied.changes.redactions.changed, 1, "{}", applied.changes);
    let (field_second, _) = redaction::shown_file(&field, field_shot)
        .await
        .unwrap()
        .unwrap();
    assert!(is_redacted(
        &original,
        &std::fs::read(field_dir.0.join(&field_second)).unwrap(),
        &more
    ));
    redaction::remove(&hub, hub_eid, &pm(), true, shot)
        .await
        .unwrap();
    redaction::sweep(&hub, &hub_dir.0).await.unwrap();
    assert!(!hub_dir.0.join(&second_name).exists());
    assert_eq!(redaction::shown_file(&hub, shot).await.unwrap(), None);

    let next = make(&hub, &hub_dir.0, hub_eid, Kind::Issue, PASS, FAST)
        .await
        .unwrap();
    apply(
        &field,
        &field_dir.0,
        &open(&next.file, PASS).unwrap(),
        false,
    )
    .await
    .unwrap();
    assert_eq!(
        redaction::shown_file(&field, field_shot).await.unwrap(),
        None
    );
    assert!(!field_dir.0.join(&field_second).exists());
}

/// A handoff file is made on another RFWT, so the redacted copy of a
/// screenshot in it is held against the original and its boxes before it is
/// stored: on a first import, and when it replaces a copy already here.
#[tokio::test]
async fn an_imported_copy_must_be_its_original_with_the_boxes_painted() {
    use crate::backend::redact_image::testing::{
        is_redacted, png as real_png, with_pixel_changed, written_again,
    };
    use crate::backend::redaction;
    use crate::model::Region;
    use import::{apply, import_issue};

    let hub_dir = TempDir::new("imgcheck-hub");
    let (hub, hub_eid) = hub_with_tester(&hub_dir.0).await;
    let original = real_png(100, 50, 3);
    let finding = one(
        &hub,
        "SELECT MIN(id) FROM findings WHERE engagement_id = ?",
        hub_eid,
    )
    .await;
    let shot = files::store_screenshot(
        &hub,
        &hub_dir.0,
        hub_eid,
        EvidenceOwner::Finding(finding),
        1,
        "Admin console",
        "admin.png",
        &original,
    )
    .await
    .unwrap()
    .id;
    let boxes = [Region {
        x: 10,
        y: 10,
        w: 20,
        h: 20,
    }];
    redaction::save_image(&hub, &hub_dir.0, hub_eid, &pm(), true, shot, &boxes, None)
        .await
        .unwrap();
    let issue = make(&hub, &hub_dir.0, hub_eid, Kind::Issue, PASS, FAST)
        .await
        .unwrap();
    let good = open(&issue.file, PASS).unwrap();
    let good_copy = {
        let r = good.contents.redactions.iter().find(|r| r.image.is_some());
        good.contents.blobs[&r.unwrap().redacted_sha256].clone()
    };
    assert!(is_redacted(&original, &good_copy, &boxes));
    let another = real_png(100, 50, 9);

    // The package with its copy swapped for `bytes`, as its maker could.
    let with_copy = |bytes: &[u8]| {
        let mut pkg = open(&issue.file, PASS).unwrap();
        let sha = files::sha256_hex(bytes);
        pkg.contents.blobs.insert(sha.clone(), bytes.to_vec());
        pkg.contents
            .redactions
            .iter_mut()
            .find(|r| r.image.is_some())
            .unwrap()
            .redacted_sha256 = sha;
        pkg
    };
    let cases: Vec<(&str, Vec<u8>, &str)> = vec![
        (
            "hides nothing: the original, written again",
            written_again(&original),
            "inside a box and is not black",
        ),
        (
            "hides nothing: the original's own file",
            original.clone(),
            "inside a box and is not black",
        ),
        (
            "one pixel inside the box left unpainted",
            with_pixel_changed(&good_copy, 29, 29),
            "pixel at 29, 29 is inside a box",
        ),
        (
            "one pixel changed outside the box",
            with_pixel_changed(&good_copy, 30, 29),
            "outside its boxes, first at pixel 30, 29",
        ),
        (
            "another picture under the same title",
            another.clone(),
            "outside its boxes, first at pixel 0, 0",
        ),
        ("another size", real_png(120, 50, 3), "size of the original"),
        (
            "cut short",
            good_copy[..good_copy.len() / 2].to_vec(),
            "could not be read",
        ),
    ];

    // A first import: refused, and nothing of the copy is kept.
    for (what, bytes, why) in &cases {
        let dir = TempDir::new("imgcheck-first");
        let field = empty_instance().await;
        let refused = import_issue(&field, &dir.0, &with_copy(bytes), "tess", true)
            .await
            .expect_err(what);
        let message = refused.to_string();
        assert!(
            message.contains("Admin console") && message.contains(why),
            "{what}: {message}"
        );
        let (stored,): (i64,) = sqlx::query_as("SELECT COUNT(*) FROM evidence_redactions")
            .fetch_one(&field)
            .await
            .unwrap();
        assert_eq!(stored, 0, "{what}");
        let left = std::fs::read_dir(&dir.0).map_or(0, |d| d.count());
        assert_eq!(left, 0, "{what}: no file of a refused import stays");
    }
    // The copy is checked against the screenshot here, not against a file
    // the package points at.
    let mut repointed = open(&issue.file, PASS).unwrap();
    let other_sha = files::sha256_hex(&another);
    repointed.contents.blobs.insert(other_sha.clone(), another);
    repointed
        .contents
        .redactions
        .iter_mut()
        .find(|r| r.image.is_some())
        .unwrap()
        .original_sha256 = other_sha;
    let dir = TempDir::new("imgcheck-repointed");
    let message = import_issue(&empty_instance().await, &dir.0, &repointed, "tess", true)
        .await
        .unwrap_err()
        .to_string();
    assert!(message.contains("made from a different file"), "{message}");

    // A correct copy is accepted; then each bad one, arriving as a change to
    // it, is refused and the copy already here stays.
    let field_dir = TempDir::new("imgcheck-field");
    let field = empty_instance().await;
    let eid = import_issue(&field, &field_dir.0, &good, "tess", true)
        .await
        .unwrap()
        .engagement_id;
    let field_shot = one(
        &field,
        "SELECT id FROM evidence WHERE engagement_id = ? AND title = 'Admin console'",
        eid,
    )
    .await;
    let shown = redaction::shown_file(&field, field_shot).await.unwrap();
    let (kept, _) = shown.clone().unwrap();
    // The hub's next file, which the field copy has not had yet.
    let update = make(&hub, &hub_dir.0, hub_eid, Kind::Issue, PASS, FAST)
        .await
        .unwrap();
    let with_copy = |bytes: &[u8]| {
        let mut pkg = open(&update.file, PASS).unwrap();
        let sha = files::sha256_hex(bytes);
        pkg.contents.blobs.insert(sha.clone(), bytes.to_vec());
        pkg.contents
            .redactions
            .iter_mut()
            .find(|r| r.image.is_some())
            .unwrap()
            .redacted_sha256 = sha;
        pkg
    };
    for (what, bytes, why) in &cases {
        for preview in [true, false] {
            let message = apply(&field, &field_dir.0, &with_copy(bytes), preview)
                .await
                .expect_err(what)
                .to_string();
            assert!(message.contains(why), "{what}: {message}");
        }
        assert_eq!(
            redaction::shown_file(&field, field_shot).await.unwrap(),
            shown,
            "{what}"
        );
        assert_eq!(std::fs::read(field_dir.0.join(&kept)).unwrap(), good_copy);
    }
    // The same file again changes nothing and decodes nothing.
    let again = apply(
        &field,
        &field_dir.0,
        &open(&update.file, PASS).unwrap(),
        false,
    )
    .await
    .unwrap();
    assert_eq!(again.changes.redactions.changed, 0, "{}", again.changes);
    assert_eq!(
        redaction::verify_copies(&field, &field_dir.0)
            .await
            .unwrap()
            .iter()
            .filter(|r| r.problem.is_some())
            .count(),
        0
    );

    // A copy stored before copies were checked is found by the check that
    // `rfwt-server verify` runs, and is left where it is.
    let unpainted = written_again(&original);
    std::fs::write(field_dir.0.join(&kept), &unpainted).unwrap();
    sqlx::query("UPDATE evidence_redactions SET redacted_sha256 = ? WHERE evidence_id = ?")
        .bind(files::sha256_hex(&unpainted))
        .bind(field_shot)
        .execute(&field)
        .await
        .unwrap();
    let reports = redaction::verify_copies(&field, &field_dir.0)
        .await
        .unwrap();
    assert_eq!(reports.len(), 1);
    let problem = reports[0].problem.as_deref().unwrap();
    assert!(
        problem.contains("inside a box and is not black"),
        "{problem}"
    );
    assert_eq!(std::fs::read(field_dir.0.join(&kept)).unwrap(), unpainted);
}

#[tokio::test]
async fn a_return_cannot_write_into_another_rfwts_history() {
    use import::apply;

    let hub_dir = TempDir::new("history-hub");
    let (hub, hub_eid) = hub_with_tester(&hub_dir.0).await;
    let field_dir = TempDir::new("history-field");
    let (_field, _, mut opened) =
        stranger_return(&hub, &hub_dir.0, hub_eid, &field_dir.0, "Real work").await;

    // The field copy adds an entry to a chain that is not its own: here a
    // made-up RFWT, in practice another pentester's. Stored, the real
    // packages of that RFWT would be refused for differing from it.
    let other = "0123456789abcdef0123456789abcdef";
    let own = opened
        .contents
        .activity
        .iter()
        .find(|a| a.instance_id == opened.manifest.signer.instance_id)
        .expect("the field copy has history of its own")
        .clone();
    let mut forged = own.clone();
    forged.uuid = "99999999-9999-4999-8999-999999999999".into();
    forged.instance_id = other.into();
    forged.lseq = 1;
    forged.summary = "Something the other pentester never did".into();
    opened.contents.activity.push(forged);

    let applied = apply(&hub, &hub_dir.0, &opened, true).await.unwrap();
    let (planted,): (i64,) =
        sqlx::query_as("SELECT COUNT(*) FROM activity WHERE engagement_id = ? AND instance_id = ?")
            .bind(hub_eid)
            .bind(other)
            .fetch_one(&hub)
            .await
            .unwrap();
    assert_eq!(
        planted, 0,
        "an entry was written into another RFWT's history"
    );
    assert!(
        applied
            .changes
            .warnings
            .iter()
            .any(|w| w.contains("another RFWT")),
        "{:?}",
        applied.changes.warnings
    );
    // Its own history still arrives.
    let (arrived,): (i64,) =
        sqlx::query_as("SELECT COUNT(*) FROM activity WHERE engagement_id = ? AND uuid = ?")
            .bind(hub_eid)
            .bind(&own.uuid)
            .fetch_one(&hub)
            .await
            .unwrap();
    assert_eq!(arrived, 1);
}

// Retired field copies and receipts ------------------------------------------

/// The PM's RFWT makes a handoff file for `user_id`; returns it with its code.
async fn hand_off(
    hub: &SqlitePool,
    dir: &std::path::Path,
    eid: i64,
    user_id: i64,
) -> (Built, String) {
    let code = pairing::new_code().unwrap();
    let built = collect::make_for(
        hub,
        dir,
        eid,
        Kind::Issue,
        collect::Lock::Handoff {
            code: &code,
            params: FAST,
            user_id,
        },
    )
    .await
    .unwrap();
    (built, code)
}

/// A new field copy made from a handoff file: its database, engagement id
/// and the pentester's user id there.
async fn field_copy_from(
    handoff: &(Built, String),
    dir: &std::path::Path,
    username: &str,
) -> (SqlitePool, i64, i64) {
    let field = empty_instance().await;
    let opened = open(&handoff.0.file, &handoff.1).unwrap();
    let done = import::import_issue(&field, dir, &opened, username, false)
        .await
        .unwrap();
    (field, done.engagement_id, done.user_id)
}

/// A return (or final return) of a field copy, as the PM's RFWT opens it.
async fn return_of(
    field: &SqlitePool,
    dir: &std::path::Path,
    eid: i64,
    kind: Kind,
    hub_key: &SigningKey,
) -> Opened {
    let built = collect::make_for(field, dir, eid, kind, collect::Lock::Manager)
        .await
        .unwrap();
    open_with(&built.file, Unlock::Key(hub_key)).unwrap()
}

async fn has_finding(pool: &SqlitePool, eid: i64, title: &str) -> bool {
    let (n,): (i64,) =
        sqlx::query_as("SELECT COUNT(*) FROM findings WHERE engagement_id = ? AND title = ?")
            .bind(eid)
            .bind(title)
            .fetch_one(pool)
            .await
            .unwrap();
    n > 0
}

#[tokio::test]
async fn a_replaced_field_copy_is_retired_and_other_copies_are_not() {
    use collect::{Lock, make_for};
    use import::{MSG_RETIRED, apply, preview};

    let hub_dir = TempDir::new("retire-hub");
    let (hub, hub_eid) = hub_with_tester(&hub_dir.0).await;
    let hub_key = key_of(&hub).await;
    sqlx::query(
        "INSERT INTO users (username, display_name, password_hash) VALUES ('bob', 'Bob', 'x')",
    )
    .execute(&hub)
    .await
    .unwrap();
    sqlx::query("INSERT INTO members (engagement_id, user_id, role) VALUES (?, 3, 'pentester')")
        .bind(hub_eid)
        .execute(&hub)
        .await
        .unwrap();

    // Tess and Bob each get the engagement and send a first return.
    let old_dir = TempDir::new("retire-old");
    let first = hand_off(&hub, &hub_dir.0, hub_eid, 2).await;
    let (old, old_eid, tess) = field_copy_from(&first, &old_dir.0, "tess").await;
    new_finding(&old, old_eid, tess, "Before the laptop was lost").await;
    let ret = return_of(&old, &old_dir.0, old_eid, Kind::Return, &hub_key).await;
    let old_id = ret.manifest.signer.instance_id.clone();
    apply(&hub, &hub_dir.0, &ret, false).await.unwrap();

    let bob_dir = TempDir::new("retire-bob");
    let for_bob = hand_off(&hub, &hub_dir.0, hub_eid, 3).await;
    let (bobs, bobs_eid, bob) = field_copy_from(&for_bob, &bob_dir.0, "bob").await;
    new_finding(&bobs, bobs_eid, bob, "Bob day one").await;
    let ret = return_of(&bobs, &bob_dir.0, bobs_eid, Kind::Return, &hub_key).await;
    apply(&hub, &hub_dir.0, &ret, false).await.unwrap();

    // Tess's laptop is lost: the PM makes a new handoff file for her. That
    // retires her old copy at once, and the record says so.
    let second = hand_off(&hub, &hub_dir.0, hub_eid, 2).await;
    let note = text(
        &hub,
        "SELECT summary FROM activity WHERE engagement_id = ? AND action = 'handoff.retired'",
        hub_eid,
    )
    .await
    .unwrap();
    assert!(note.contains(&old_id) && note.contains("tess"), "{note}");
    // No update is encrypted to the retired copy's key any more.
    assert!(matches!(
        make_for(
            &hub,
            &hub_dir.0,
            hub_eid,
            Kind::Issue,
            Lock::Person { user_id: 2 }
        )
        .await,
        Err(PackageError::Invalid(_))
    ));

    // Whoever has the old laptop sends a return: refused with a message that
    // says why, in a preview too, and also if a person confirms the
    // fingerprint again. Nothing of it is merged.
    new_finding(&old, old_eid, tess, "From the lost laptop").await;
    let ret = return_of(&old, &old_dir.0, old_eid, Kind::Return, &hub_key).await;
    for confirmed in [false, true] {
        assert_eq!(
            apply(&hub, &hub_dir.0, &ret, confirmed).await.unwrap_err(),
            PackageError::Rejected(MSG_RETIRED.into())
        );
        assert_eq!(
            preview(&hub, &hub_dir.0, &ret, confirmed)
                .await
                .unwrap_err(),
            PackageError::Rejected(MSG_RETIRED.into())
        );
    }
    assert!(!has_finding(&hub, hub_eid, "From the lost laptop").await);
    assert!(
        PackageError::Rejected(MSG_RETIRED.into())
            .to_string()
            .contains("replaced")
    );
    // A final return from it does not close the handoff either.
    let last = return_of(&old, &old_dir.0, old_eid, Kind::Final, &hub_key).await;
    assert_eq!(
        apply(&hub, &hub_dir.0, &last, false).await.unwrap_err(),
        PackageError::Rejected(MSG_RETIRED.into())
    );
    assert_ne!(
        text(
            &hub,
            "SELECT handoff_state FROM engagements WHERE id = ?",
            hub_eid
        )
        .await
        .as_deref(),
        Some("returned")
    );

    // The new copy's return is accepted, and updates for tess go to it.
    let new_dir = TempDir::new("retire-new");
    let (new, new_eid, tess_new) = field_copy_from(&second, &new_dir.0, "tess").await;
    new_finding(&new, new_eid, tess_new, "From the new laptop").await;
    let ret = return_of(&new, &new_dir.0, new_eid, Kind::Return, &hub_key).await;
    let new_id = ret.manifest.signer.instance_id.clone();
    apply(&hub, &hub_dir.0, &ret, false).await.unwrap();
    assert!(has_finding(&hub, hub_eid, "From the new laptop").await);
    let update = make_for(
        &hub,
        &hub_dir.0,
        hub_eid,
        Kind::Issue,
        Lock::Person { user_id: 2 },
    )
    .await
    .unwrap();
    assert!(open_with(&update.file, Unlock::Key(&key_of(&new).await)).is_ok());
    assert!(open_with(&update.file, Unlock::Key(&key_of(&old).await)).is_err());

    // Bob's copy of the same engagement was never touched.
    new_finding(&bobs, bobs_eid, bob, "Bob day two").await;
    let ret = return_of(&bobs, &bob_dir.0, bobs_eid, Kind::Return, &hub_key).await;
    apply(&hub, &hub_dir.0, &ret, false).await.unwrap();
    assert!(has_finding(&hub, hub_eid, "Bob day two").await);

    // The old copy stays refused after the new one has answered.
    let ret = return_of(&old, &old_dir.0, old_eid, Kind::Final, &hub_key).await;
    assert_eq!(
        apply(&hub, &hub_dir.0, &ret, true).await.unwrap_err(),
        PackageError::Rejected(MSG_RETIRED.into())
    );

    // The way back for a copy that is still in use: it imports a newer
    // handoff file with its code, and its next return answers that handoff.
    // The copy the file replaced is retired in turn.
    let third = hand_off(&hub, &hub_dir.0, hub_eid, 2).await;
    apply(
        &old,
        &old_dir.0,
        &open(&third.0.file, &third.1).unwrap(),
        false,
    )
    .await
    .unwrap();
    let ret = return_of(&old, &old_dir.0, old_eid, Kind::Return, &hub_key).await;
    apply(&hub, &hub_dir.0, &ret, false).await.unwrap();
    assert!(has_finding(&hub, hub_eid, "From the lost laptop").await);
    new_finding(&new, new_eid, tess_new, "After being replaced").await;
    let ret = return_of(&new, &new_dir.0, new_eid, Kind::Return, &hub_key).await;
    assert_eq!(ret.manifest.signer.instance_id, new_id);
    assert_eq!(
        apply(&hub, &hub_dir.0, &ret, false).await.unwrap_err(),
        PackageError::Rejected(MSG_RETIRED.into())
    );
    assert!(!has_finding(&hub, hub_eid, "After being replaced").await);
}

#[tokio::test]
async fn a_receipt_after_a_return_keeps_later_returns_small() {
    use collect::{Lock, make_for};
    use import::apply;

    let hub_dir = TempDir::new("receipt-hub");
    let field_dir = TempDir::new("receipt-field");
    let (hub, hub_eid) = hub_with_tester(&hub_dir.0).await;
    let hub_key = key_of(&hub).await;
    let handoff = hand_off(&hub, &hub_dir.0, hub_eid, 2).await;
    let (field, eid, tess) = field_copy_from(&handoff, &field_dir.0, "tess").await;
    let finding = field_finding(&field, eid, tess, "Stored XSS").await;
    let shot = |tag: u8, title: &'static str| {
        let (field, dir) = (field.clone(), field_dir.0.clone());
        async move {
            files::store_screenshot(
                &field,
                &dir,
                eid,
                EvidenceOwner::Finding(finding),
                tess,
                title,
                "shot.png",
                &png(tag),
            )
            .await
            .unwrap();
            sha256_hex(&png(tag))
        }
    };
    let carried = |pkg: &Opened| pkg.contents.blobs.keys().cloned().collect::<Vec<_>>();

    // Day one: the return carries its screenshot, and importing it names
    // tess as the person a receipt can go back to.
    let day_one = shot(7, "Day one").await;
    let ret = return_of(&field, &field_dir.0, eid, Kind::Return, &hub_key).await;
    assert_eq!(carried(&ret), vec![day_one.clone()]);
    let applied = apply(&hub, &hub_dir.0, &ret, false).await.unwrap();
    assert_eq!(applied.receipt_for, Some(2));

    // Without a receipt the field copy does not know that file arrived: day
    // two's return carries day one's screenshot again.
    let day_two = shot(8, "Day two").await;
    let ret = return_of(&field, &field_dir.0, eid, Kind::Return, &hub_key).await;
    let mut both = vec![day_one.clone(), day_two.clone()];
    both.sort();
    assert_eq!(carried(&ret), both);
    let applied = apply(&hub, &hub_dir.0, &ret, false).await.unwrap();
    assert_eq!(applied.receipt_for, Some(2));

    // The receipt is an ordinary update for that person, in the same signed
    // and encrypted format. It carries no evidence file here: everything the
    // PM holds, tess's copy has.
    let receipt = make_for(
        &hub,
        &hub_dir.0,
        hub_eid,
        Kind::Issue,
        Lock::Person { user_id: 2 },
    )
    .await
    .unwrap();
    assert_eq!(receipt.manifest.kind, Kind::Issue);
    assert_eq!(crypto::mode(&receipt.file).unwrap(), crypto::Mode::Key);
    let opened = open_with(&receipt.file, Unlock::Key(&key_of(&field).await)).unwrap();
    assert!(opened.contents.blobs.is_empty());
    apply(&field, &field_dir.0, &opened, false).await.unwrap();

    // After it, a return leaves out what the PM already holds.
    let day_three = shot(9, "Day three").await;
    let ret = return_of(&field, &field_dir.0, eid, Kind::Return, &hub_key).await;
    assert_eq!(carried(&ret), vec![day_three.clone()]);
    for held in [&day_one, &day_two] {
        assert!(ret.manifest.omitted.contains(held));
    }
    let applied = apply(&hub, &hub_dir.0, &ret, false).await.unwrap();
    assert_eq!(applied.receipt_for, Some(2));

    // Nothing to acknowledge, no receipt: a return that carried no file, and
    // a final return, after which an update would hand the engagement back.
    let opened = {
        let receipt = make_for(
            &hub,
            &hub_dir.0,
            hub_eid,
            Kind::Issue,
            Lock::Person { user_id: 2 },
        )
        .await
        .unwrap();
        open_with(&receipt.file, Unlock::Key(&key_of(&field).await)).unwrap()
    };
    apply(&field, &field_dir.0, &opened, false).await.unwrap();
    new_finding(&field, eid, tess, "No screenshot today").await;
    let ret = return_of(&field, &field_dir.0, eid, Kind::Return, &hub_key).await;
    assert!(carried(&ret).is_empty());
    let applied = apply(&hub, &hub_dir.0, &ret, false).await.unwrap();
    assert_eq!(applied.receipt_for, None);
    shot(10, "Last day").await;
    let last = return_of(&field, &field_dir.0, eid, Kind::Final, &hub_key).await;
    assert_eq!(carried(&last).len(), 1);
    let applied = apply(&hub, &hub_dir.0, &last, false).await.unwrap();
    assert_eq!(applied.receipt_for, None);
}

// Sealed secrets (backend::seal) -------------------------------------------

fn secrets_key(byte: u8) -> crate::backend::seal::KeySource {
    crate::backend::seal::KeySource::Key(zeroize::Zeroizing::new([byte; 32]))
}

/// Whether the handoff secrets and the private key of `pool` are stored
/// sealed. Panics if some are and some are not.
async fn stores_sealed_secrets(pool: &SqlitePool) -> bool {
    let rows: Vec<(Vec<u8>,)> = sqlx::query_as(
        "SELECT CAST(secret AS BLOB) FROM handoff_pairings
         UNION ALL SELECT private_key FROM instance",
    )
    .fetch_all(pool)
    .await
    .unwrap();
    assert!(rows.len() >= 2, "a handoff secret and a private key");
    let sealed = rows
        .iter()
        .filter(|(v,)| crate::backend::seal::is_sealed(v))
        .count();
    assert!(sealed == 0 || sealed == rows.len(), "half sealed");
    sealed > 0
}

/// One whole handoff: a file and a code out, a return back, feedback out and
/// a second return back, with nothing typed after the code.
async fn handoff_round(seal_hub: bool, seal_field: bool) {
    use crate::backend::seal;
    use collect::{Lock, make_for};
    use crypto::Mode;
    use import::{apply, import_issue};

    let hub_dir = TempDir::new("seal-hub");
    let field_dir = TempDir::new("seal-field");
    let (hub, hub_eid) = hub_with_tester(&hub_dir.0).await;
    // The PM's RFWT had its key before sealing was turned on; the field copy
    // is new and makes its key already sealed.
    let hub_key = key_of(&hub).await;
    if seal_hub {
        assert!(matches!(
            seal::start(&hub, Some(&secrets_key(21))).await,
            Ok(seal::Started::Sealed {
                turned_on: true,
                sealed_now: 1
            })
        ));
    }
    let field = empty_instance().await;
    if seal_field {
        seal::start(&field, Some(&secrets_key(22))).await.unwrap();
    }
    // Sealing does not change who this RFWT is or how it signs.
    assert_eq!(key_of(&hub).await.to_bytes(), hub_key.to_bytes());

    // 1. The handoff file. What travels is the plain one-time secret, inside
    //    the encrypted and signed file; nothing sealed leaves this RFWT.
    let handoff = hand_off(&hub, &hub_dir.0, hub_eid, 2).await;
    let in_file = handoff.0.manifest.pairing.clone().unwrap();
    let secret = in_file.secret.unwrap();
    assert_eq!(secret.len(), 64);
    assert!(secret.bytes().all(|b| b.is_ascii_hexdigit()));
    assert_eq!(
        handoff.0.manifest.signer.instance_id,
        crate::backend::identity::fingerprint(&hub_key.verifying_key().to_bytes())
    );
    let archive = crypto::decrypt(&handoff.0.file, &handoff.1).unwrap();
    assert!(!archive.windows(7).any(|w| w == b"sealed:"));
    assert_eq!(stores_sealed_secrets(&hub).await, seal_hub);

    // 2. The field copy opens it with the code and keeps the secret.
    let opened = open(&handoff.0.file, &handoff.1).unwrap();
    let done = import_issue(&field, &field_dir.0, &opened, "tess", false)
        .await
        .unwrap();
    let eid = done.engagement_id;
    assert_eq!(stores_sealed_secrets(&field).await, seal_field);

    // 3. A return: encrypted to the PM's key, with the proof made from the
    //    secret. The PM's RFWT accepts it with no fingerprint check.
    new_finding(&field, eid, done.user_id, "Stored XSS").await;
    let ret = make_for(&field, &field_dir.0, eid, Kind::Return, Lock::Manager)
        .await
        .unwrap();
    assert_eq!(crypto::mode(&ret.file).unwrap(), Mode::Key);
    assert_eq!(
        ret.manifest.pairing.as_ref().unwrap().proof.as_deref(),
        Some(
            pairing::proof(
                &secret,
                &ret.manifest.signer.public_key,
                &ret.manifest.engagement_uuid
            )
            .as_str()
        )
    );
    let opened = open_with(&ret.file, Unlock::Key(&key_of(&hub).await)).unwrap();
    apply(&hub, &hub_dir.0, &opened, false).await.unwrap();
    assert!(has_finding(&hub, hub_eid, "Stored XSS").await);

    // 4. Feedback goes back encrypted to the field copy's key.
    let feedback = make_for(
        &hub,
        &hub_dir.0,
        hub_eid,
        Kind::Issue,
        Lock::Person { user_id: 2 },
    )
    .await
    .unwrap();
    assert_eq!(crypto::mode(&feedback.file).unwrap(), Mode::Key);
    let opened = open_with(&feedback.file, Unlock::Key(&key_of(&field).await)).unwrap();
    apply(&field, &field_dir.0, &opened, false).await.unwrap();

    // 5. The next return still imports with nothing typed.
    new_finding(&field, eid, done.user_id, "IDOR on invoices").await;
    let opened = return_of(&field, &field_dir.0, eid, Kind::Return, &hub_key).await;
    apply(&hub, &hub_dir.0, &opened, false).await.unwrap();
    assert!(has_finding(&hub, hub_eid, "IDOR on invoices").await);

    assert_eq!(stores_sealed_secrets(&hub).await, seal_hub);
    assert_eq!(stores_sealed_secrets(&field).await, seal_field);
    for pool in [&hub, &field] {
        let chains = activity::verify(pool).await.unwrap();
        assert!(chains.iter().all(|c| c.problem.is_none()), "{chains:?}");
    }
}

#[tokio::test]
async fn a_whole_handoff_round_works_with_sealed_secrets() {
    handoff_round(true, true).await;
}

#[tokio::test]
async fn a_handoff_round_works_when_only_one_side_seals() {
    handoff_round(true, false).await;
    handoff_round(false, true).await;
}

#[tokio::test]
async fn after_a_lost_key_the_engagement_is_handed_off_again() {
    use crate::backend::seal;
    use import::apply;

    let hub_dir = TempDir::new("lost-hub");
    let old_dir = TempDir::new("lost-old");
    let new_dir = TempDir::new("lost-new");
    let (hub, hub_eid) = hub_with_tester(&hub_dir.0).await;
    seal::start(&hub, Some(&secrets_key(23))).await.unwrap();
    let old_key = key_of(&hub).await;

    // A paired field copy, and a second handoff code not used yet.
    let first = hand_off(&hub, &hub_dir.0, hub_eid, 2).await;
    let (old_field, old_eid, old_user) = field_copy_from(&first, &old_dir.0, "tess").await;
    new_finding(&old_field, old_eid, old_user, "Before the loss").await;
    let opened = return_of(&old_field, &old_dir.0, old_eid, Kind::Return, &old_key).await;
    apply(&hub, &hub_dir.0, &opened, false).await.unwrap();
    let findings = one(
        &hub,
        "SELECT COUNT(*) FROM findings WHERE engagement_id = ?",
        hub_eid,
    )
    .await;

    // The key is lost: the sealed secrets are discarded.
    let discarded = seal::discard(&hub).await.unwrap();
    assert!(discarded.identity && discarded.handoffs >= 1);
    assert_eq!(seal::start(&hub, None).await, Ok(seal::Started::Plain));
    let new_key = key_of(&hub).await;
    assert_ne!(new_key.to_bytes(), old_key.to_bytes());
    // Findings and the record of what happened are untouched.
    assert_eq!(
        one(
            &hub,
            "SELECT COUNT(*) FROM findings WHERE engagement_id = ?",
            hub_eid
        )
        .await,
        findings
    );
    assert!(has_finding(&hub, hub_eid, "Before the loss").await);

    // The old field copy's returns are encrypted to the old key, which is
    // gone: nothing opens them any more.
    new_finding(&old_field, old_eid, old_user, "Sent to the old key").await;
    let stale = collect::make_for(
        &old_field,
        &old_dir.0,
        old_eid,
        Kind::Return,
        collect::Lock::Manager,
    )
    .await
    .unwrap();
    assert!(open_with(&stale.file, Unlock::Key(&new_key)).is_err());

    // A new handoff file pairs a new field copy, and its return comes in.
    let second = hand_off(&hub, &hub_dir.0, hub_eid, 2).await;
    // The old field copy does not take the new file: it was issued by what
    // is, to it, another RFWT. The pentester makes a new copy from the file.
    let opened = open(&second.0.file, &second.1).unwrap();
    assert!(matches!(
        apply(&old_field, &old_dir.0, &opened, false).await,
        Err(PackageError::Rejected(_))
    ));
    let (field, eid, user) = field_copy_from(&second, &new_dir.0, "tess").await;
    assert!(has_finding(&field, eid, "Before the loss").await);
    new_finding(&field, eid, user, "After the loss").await;
    let opened = return_of(&field, &new_dir.0, eid, Kind::Return, &new_key).await;
    apply(&hub, &hub_dir.0, &opened, false).await.unwrap();
    assert!(has_finding(&hub, hub_eid, "After the loss").await);
    let chains = activity::verify(&hub).await.unwrap();
    assert!(chains.iter().all(|c| c.problem.is_none()), "{chains:?}");
}

#[tokio::test]
async fn a_field_copy_that_lost_its_key_comes_back_with_a_new_handoff_file() {
    use crate::backend::seal;
    use import::{apply, import_issue};

    let hub_dir = TempDir::new("lostf-hub");
    let field_dir = TempDir::new("lostf-field");
    let (hub, hub_eid) = hub_with_tester(&hub_dir.0).await;
    let hub_key = key_of(&hub).await;
    let field = empty_instance().await;
    seal::start(&field, Some(&secrets_key(24))).await.unwrap();
    let first = hand_off(&hub, &hub_dir.0, hub_eid, 2).await;
    let opened = open(&first.0.file, &first.1).unwrap();
    let done = import_issue(&field, &field_dir.0, &opened, "tess", false)
        .await
        .unwrap();
    let eid = done.engagement_id;
    let opened = return_of(&field, &field_dir.0, eid, Kind::Return, &hub_key).await;
    apply(&hub, &hub_dir.0, &opened, false).await.unwrap();

    // The field copy loses its key. Its work is still there.
    new_finding(&field, eid, done.user_id, "Found before the loss").await;
    let discarded = seal::discard(&field).await.unwrap();
    assert!(discarded.identity && discarded.handoffs == 1);
    assert_eq!(seal::start(&field, None).await, Ok(seal::Started::Plain));
    assert!(has_finding(&field, eid, "Found before the loss").await);

    // The PM makes a new handoff file for tess; the same field copy takes it
    // with the new code, and its next return brings the work in.
    let second = hand_off(&hub, &hub_dir.0, hub_eid, 2).await;
    let opened = open(&second.0.file, &second.1).unwrap();
    apply(&field, &field_dir.0, &opened, false).await.unwrap();
    let opened = return_of(&field, &field_dir.0, eid, Kind::Return, &hub_key).await;
    apply(&hub, &hub_dir.0, &opened, false).await.unwrap();
    assert!(has_finding(&hub, hub_eid, "Found before the loss").await);
}

// Packages written in pieces ----------------------------------------------------

#[path = "tests_pieces.rs"]
mod pieces;
