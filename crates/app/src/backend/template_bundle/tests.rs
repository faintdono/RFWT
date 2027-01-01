use sqlx::SqlitePool;

use super::*;
use crate::{backend::checklists, model::CurrentUser};

/// The bundle shipped as an example: the checklists and library entries of a
/// new RFWT.
const EXAMPLE: &str = include_str!("../../../../../docs/examples/rfwt-templates.json");

async fn pool() -> SqlitePool {
    let pool = SqlitePool::connect("sqlite::memory:").await.unwrap();
    sqlx::migrate!("./migrations").run(&pool).await.unwrap();
    pool
}

fn ann() -> CurrentUser {
    CurrentUser {
        id: 1,
        username: "ann".into(),
        display_name: "Ann".into(),
        is_admin: true,
    }
}

async fn run(pool: &SqlitePool, sql: &'static str) {
    sqlx::query(sql).execute(pool).await.unwrap();
}

/// Every row of the checklist templates and the library, ids and times
/// included, as text.
async fn templates(pool: &SqlitePool) -> Vec<String> {
    let mut out = Vec::new();
    for sql in [
        "SELECT 'checklist ' || id || '|' || name || '|' || engagement_type || '|' || created_at
         FROM checklist_templates ORDER BY id",
        "SELECT 'item ' || id || '|' || template_id || '|' || position || '|' || ref || '|'
                || category || '|' || title
         FROM checklist_template_items ORDER BY id",
        "SELECT 'entry ' || id || '|' || title || '|' || severity || '|' || cvss_vector || '|'
                || description || '|' || impact || '|' || remediation || '|' || refs || '|'
                || updated_at || '|' || uuid
         FROM finding_templates ORDER BY id",
    ] {
        let rows: Vec<(String,)> = sqlx::query_as(sql).fetch_all(pool).await.unwrap();
        out.extend(rows.into_iter().map(|(r,)| r));
    }
    out
}

/// Everything an engagement holds that came from a checklist or the library.
async fn engagement_rows(pool: &SqlitePool) -> Vec<String> {
    let mut out = Vec::new();
    for sql in [
        "SELECT 'item ' || id || '|' || engagement_id || '|' || position || '|' || source || '|'
                || ref || '|' || category || '|' || title || '|' || status || '|' || note || '|'
                || COALESCE(updated_at, '') || '|' || uuid
         FROM checklist_items ORDER BY id",
        "SELECT 'comment ' || id || '|' || item_id || '|' || body FROM checklist_comments
         ORDER BY id",
        "SELECT 'finding ' || id || '|' || title || '|' || severity || '|' || cvss_vector || '|'
                || description || '|' || impact || '|' || remediation || '|' || refs || '|'
                || COALESCE(checklist_ref, '')
         FROM findings ORDER BY id",
        "SELECT 'activity ' || COUNT(*) FROM activity",
    ] {
        let rows: Vec<(String,)> = sqlx::query_as(sql).fetch_all(pool).await.unwrap();
        out.extend(rows.into_iter().map(|(r,)| r));
    }
    out
}

async fn log(pool: &SqlitePool) -> Vec<(String, String, String)> {
    sqlx::query_as("SELECT actor, action, summary FROM server_log ORDER BY lseq")
        .fetch_all(pool)
        .await
        .unwrap()
}

fn item(item_ref: &str, category: &str, title: &str) -> TemplateItem {
    TemplateItem {
        item_ref: item_ref.into(),
        category: category.into(),
        title: title.into(),
    }
}

fn checklist(name: &str, items: &[TemplateItem]) -> Checklist {
    Checklist {
        name: name.into(),
        engagement_type: "Web application".into(),
        items: items.to_vec(),
    }
}

fn entry(title: &str, description: &str) -> Entry {
    Entry {
        title: title.into(),
        severity: "high".into(),
        cvss_vector: "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N".into(),
        description: description.into(),
        impact: "Impact".into(),
        remediation: "Fix".into(),
        references: vec!["https://example.test/a".into()],
    }
}

fn bundle(checklists: Vec<Checklist>, library: Vec<Entry>) -> Bundle {
    Bundle {
        created_at: "2027-01-01T00:00:00Z".into(),
        rfwt_version: "0.1.0".into(),
        checklists,
        library,
    }
}

/// The text of a bundle with `body` after the version line.
fn file(body: &str) -> String {
    format!("{{\"format\": \"rfwt-templates\", \"version\": 1{body}}}")
}

fn refused(text: &str) -> String {
    match parse(text) {
        Err(AppError::Invalid(msg)) => msg,
        other => panic!("not refused: {other:?}"),
    }
}

fn state_of<'a>(items: &'a [PreviewItem], name: &str) -> &'a PreviewItem {
    items
        .iter()
        .find(|i| i.name == name)
        .unwrap_or_else(|| panic!("{name} is not in the preview"))
}

#[test]
fn a_bundle_file_reads_back_as_written_and_is_plain_text() {
    let b = bundle(
        vec![
            checklist(
                "Empty of items is never written",
                &[item("A-1", "Auth", "Login")],
            ),
            checklist(
                "Web",
                &[
                    item("W-1", "Auth", "Quote \" and backslash \\"),
                    item("W-2", "Input", "Ünïcode and a tab\there"),
                ],
            ),
        ],
        vec![Entry {
            references: vec!["https://example.test/a".into(), "CWE-79".into()],
            ..entry("XSS", "Line one\nline two\r\n<b>bold</b>")
        }],
    );
    let text = to_json(&b);
    assert_eq!(parse(&text).unwrap(), b);
    // One format, said first; line feeds only; a final line end.
    assert!(text.starts_with("{\n  \"format\": \"rfwt-templates\",\n  \"version\": 1,\n"));
    assert!(text.ends_with("}\n"));
    assert!(!text.contains('\r'));
    // One checklist item to a line, so a changed item is a changed line.
    assert!(text.contains(
        "\n        { \"ref\": \"W-2\", \"category\": \"Input\", \"title\": \"Ünïcode and a tab\\there\" }\n"
    ));
    // The same content gives the same bytes.
    assert_eq!(to_json(&parse(&text).unwrap()), text);
    // It is JSON to any reader.
    let value: serde_json::Value = serde_json::from_str(&text).unwrap();
    assert_eq!(value["library"][0]["references"][1], "CWE-79");
    assert_eq!(to_json(&bundle(vec![], vec![])).matches("[]").count(), 2);
}

#[tokio::test]
async fn an_export_holds_the_chosen_items_in_a_fixed_order_and_nothing_of_this_database() {
    let pool = pool().await;
    run(
        &pool,
        "INSERT INTO users (username, display_name, password_hash)
         VALUES ('secret-user', 'Secret Person', 'x')",
    )
    .await;
    run(
        &pool,
        "INSERT INTO engagements (name, client, kind, starts_on, ends_on, status)
         VALUES ('Secret engagement', 'Secret client', 'K', '2026-01-01', '2026-01-02', 'active')",
    )
    .await;
    let mut conn = pool.acquire().await.unwrap();
    let all = collect(&mut conn, &Pick::All, &Pick::All).await.unwrap();
    let names: Vec<&str> = all.checklists.iter().map(|c| c.name.as_str()).collect();
    assert_eq!(
        names,
        [
            "Active Directory",
            "Internal network",
            "OWASP API Security Top 10 (2023)",
            "OWASP MASVS v2",
            "OWASP WSTG"
        ]
    );
    assert_eq!(all.library.len(), 3);
    assert_eq!(all.rfwt_version, env!("CARGO_PKG_VERSION"));
    let text = to_json(&all);
    for private in ["Secret", "secret-user", "\"id\"", "uuid"] {
        assert!(!text.contains(private), "{private} is in the bundle");
    }
    // Two exports differ in nothing but the time they were made.
    let again = collect(&mut conn, &Pick::All, &Pick::All).await.unwrap();
    assert_eq!(all.checklists, again.checklists);
    assert_eq!(all.library, again.library);

    // A selection, by id: checklist 4 is "Internal network".
    let some = collect(&mut conn, &Pick::Ids(vec![4]), &Pick::None)
        .await
        .unwrap();
    assert_eq!(some.checklists.len(), 1);
    assert_eq!(some.checklists[0].name, "Internal network");
    assert!(some.library.is_empty());
    assert!(
        collect(&mut conn, &Pick::Ids(vec![4, 999]), &Pick::None)
            .await
            .is_err()
    );
    assert!(collect(&mut conn, &Pick::None, &Pick::None).await.is_err());
}

#[tokio::test]
async fn the_example_bundle_is_what_a_new_rfwt_exports_and_brings_it_back_into_an_empty_one() {
    let pool = pool().await;
    let mut conn = pool.acquire().await.unwrap();
    let seeded = collect(&mut conn, &Pick::All, &Pick::All).await.unwrap();
    drop(conn);
    let example = parse(EXAMPLE).unwrap();
    assert_eq!(example.checklists, seeded.checklists);
    assert_eq!(example.library, seeded.library);
    // The file is exactly what export writes, but for when and by which version.
    let stamped = Bundle {
        created_at: example.created_at.clone(),
        rfwt_version: example.rfwt_version.clone(),
        ..seeded.clone()
    };
    assert_eq!(to_json(&stamped), EXAMPLE);

    // Here, everything in it is the same already.
    let preview = super::preview(&pool, &example).await.unwrap();
    assert!(
        preview
            .checklists
            .iter()
            .chain(&preview.library)
            .all(|i| i.state == ItemState::Identical)
    );

    // Into an RFWT with no checklist and no library entry.
    run(&pool, "DELETE FROM checklist_templates").await;
    run(&pool, "DELETE FROM finding_templates").await;
    let preview = super::preview(&pool, &example).await.unwrap();
    assert_eq!(preview.checklists.len(), 5);
    assert_eq!(preview.library.len(), 3);
    assert!(
        preview
            .checklists
            .iter()
            .chain(&preview.library)
            .all(|i| i.state == ItemState::New)
    );
    let done = apply(&pool, &example, Choice::KeepMine, Actor::Person(&ann()))
        .await
        .unwrap();
    assert_eq!(done.checklists.added, 5);
    assert_eq!(done.library.added, 3);
    let mut conn = pool.acquire().await.unwrap();
    let back = collect(&mut conn, &Pick::All, &Pick::All).await.unwrap();
    assert_eq!(back.checklists, seeded.checklists);
    assert_eq!(back.library, seeded.library);
}

#[tokio::test]
async fn a_preview_says_new_identical_or_different_and_in_which_fields() {
    let pool = pool().await;
    let mut conn = pool.acquire().await.unwrap();
    let here = collect(&mut conn, &Pick::All, &Pick::All).await.unwrap();
    drop(conn);
    let before = templates(&pool).await;

    let mut internal = here
        .checklists
        .iter()
        .find(|c| c.name == "Internal network")
        .unwrap()
        .clone();
    let moved = internal.items.remove(0);
    internal.items.push(moved);
    internal.items[0].title.push_str(" (reworded)");
    internal.items.remove(1);
    internal.items.push(item("NET-NEW", "Extra", "A new check"));
    internal.engagement_type = "Network".into();
    let mut idor = here
        .library
        .iter()
        .find(|e| e.title == "Insecure direct object reference")
        .unwrap()
        .clone();
    idor.severity = "critical".into();
    idor.references.push("https://example.test/more".into());
    idor.remediation.push_str(" More.");
    // The same name in other capitals is the same item.
    let mut wstg = here
        .checklists
        .iter()
        .find(|c| c.name == "OWASP WSTG")
        .unwrap()
        .clone();
    wstg.name = "owasp wstg".into();

    let file = bundle(
        vec![
            here.checklists[0].clone(),
            internal,
            wstg,
            checklist("Cloud", &[item("C-1", "IAM", "Keys")]),
        ],
        vec![idor, here.library[1].clone(), entry("Brand new", "Text")],
    );
    let p = preview(&pool, &file).await.unwrap();
    assert_eq!(p.created_at, "2027-01-01T00:00:00Z");
    assert_eq!(p.rfwt_version, "0.1.0");
    assert_eq!(
        state_of(&p.checklists, "Active Directory").state,
        ItemState::Identical
    );
    assert_eq!(state_of(&p.checklists, "Cloud").state, ItemState::New);
    let internal = state_of(&p.checklists, "Internal network");
    assert_eq!(internal.state, ItemState::Different);
    assert_eq!(
        internal.differs,
        [
            "engagement type",
            "1 item only in the file",
            "1 item only here",
            "1 item with other text",
            "order of the items"
        ]
    );
    assert_eq!(internal.copy_name, "Internal network (imported)");
    assert!(!internal.copy_exists);
    let wstg = state_of(&p.checklists, "owasp wstg");
    assert_eq!(wstg.state, ItemState::Different);
    assert_eq!(wstg.differs, ["name (capitals)"]);
    let idor = state_of(&p.library, "Insecure direct object reference");
    assert_eq!(idor.state, ItemState::Different);
    assert_eq!(idor.differs, ["severity", "remediation", "references"]);
    assert_eq!(
        state_of(&p.library, here.library[1].title.as_str()).state,
        ItemState::Identical
    );
    assert_eq!(state_of(&p.library, "Brand new").state, ItemState::New);

    // Every field of an entry is compared.
    let base = here.library[0].clone();
    for (field, change) in [
        (
            "severity",
            (|e| e.severity = "info".into()) as fn(&mut Entry),
        ),
        ("score vector", |e| e.cvss_vector.clear()),
        ("description", |e| e.description.push('x')),
        ("impact", |e| e.impact.push('x')),
        ("remediation", |e| e.remediation.push('x')),
        ("references", |e| e.references.clear()),
    ] {
        let mut changed = base.clone();
        change(&mut changed);
        let p = preview(&pool, &bundle(vec![], vec![changed]))
            .await
            .unwrap();
        assert_eq!(p.library[0].differs, [field]);
    }

    // A preview wrote nothing, not even to the log.
    assert_eq!(templates(&pool).await, before);
    assert!(log(&pool).await.is_empty());
}

/// A file with one checklist and one entry that differ from what is here,
/// one of each that is new, and one of each that is the same.
async fn mixed(pool: &SqlitePool) -> Bundle {
    let mut conn = pool.acquire().await.unwrap();
    let here = collect(&mut conn, &Pick::All, &Pick::All).await.unwrap();
    let mut ad = here.checklists[0].clone();
    assert_eq!(ad.name, "Active Directory");
    ad.items.truncate(2);
    ad.items[0].title = "Reworded".into();
    let mut idor = here.library[0].clone();
    idor.description = "The file's description.".into();
    bundle(
        vec![
            ad,
            here.checklists[1].clone(),
            checklist("Cloud", &[item("C-1", "IAM", "Keys")]),
        ],
        vec![idor, here.library[1].clone(), entry("Brand new", "Text")],
    )
}

#[tokio::test]
async fn keeping_mine_is_the_default_and_only_adds_what_is_new() {
    let pool = pool().await;
    let file = mixed(&pool).await;
    let before = templates(&pool).await;
    assert_eq!(Choice::default(), Choice::KeepMine);
    assert_eq!(Choice::from_key("").unwrap(), Choice::KeepMine);
    assert_eq!(Choice::from_key("keep").unwrap(), Choice::KeepMine);
    assert_eq!(Choice::from_key("take").unwrap(), Choice::TakeFile);
    assert_eq!(Choice::from_key("both").unwrap(), Choice::KeepBoth);
    assert!(Choice::from_key("delete").is_err());

    let done = apply(&pool, &file, Choice::KeepMine, Actor::Person(&ann()))
        .await
        .unwrap();
    let counts = ImportCounts {
        added: 1,
        kept: 1,
        unchanged: 1,
        ..ImportCounts::default()
    };
    assert_eq!((done.checklists, done.library), (counts, counts));
    let after = templates(&pool).await;
    // Every row that was here is here unchanged; the new ones came after.
    assert_eq!(
        after.iter().filter(|r| before.contains(r)).count(),
        before.len()
    );
    assert_eq!(after.len(), before.len() + 3);

    // The same file again changes nothing.
    let done = apply(&pool, &file, Choice::KeepMine, Actor::Person(&ann()))
        .await
        .unwrap();
    assert!(!done.checklists.changed() && !done.library.changed());
    assert_eq!(done.checklists.unchanged, 2);
    assert_eq!(templates(&pool).await, after);
}

#[tokio::test]
async fn taking_the_files_replaces_what_differs_and_deletes_no_checklist_or_entry() {
    let pool = pool().await;
    let file = mixed(&pool).await;
    let before = templates(&pool).await;
    let (ad_id,): (i64,) =
        sqlx::query_as("SELECT id FROM checklist_templates WHERE name = 'Active Directory'")
            .fetch_one(&pool)
            .await
            .unwrap();
    let count = |sql: &'static str| {
        let pool = pool.clone();
        async move {
            let (n,): (i64,) = sqlx::query_as(sql).fetch_one(&pool).await.unwrap();
            n
        }
    };

    let done = apply(&pool, &file, Choice::TakeFile, Actor::Person(&ann()))
        .await
        .unwrap();
    let counts = ImportCounts {
        added: 1,
        replaced: 1,
        unchanged: 1,
        ..ImportCounts::default()
    };
    assert_eq!((done.checklists, done.library), (counts, counts));
    // What the file does not mention is here as before: three checklists
    // and one entry.
    assert_eq!(count("SELECT COUNT(*) FROM checklist_templates").await, 6);
    assert_eq!(count("SELECT COUNT(*) FROM finding_templates").await, 4);
    let after = templates(&pool).await;
    let untouched = |prefix: &str| {
        before
            .iter()
            .filter(|r| r.starts_with(prefix) && after.contains(r))
            .count()
    };
    assert_eq!(untouched("checklist "), 5);
    assert_eq!(untouched("entry "), 2);
    // The replaced checklist kept its row, and has the file's items.
    let items: Vec<(String, String)> = sqlx::query_as(
        "SELECT ref, title FROM checklist_template_items WHERE template_id = ? ORDER BY position",
    )
    .bind(ad_id)
    .fetch_all(&pool)
    .await
    .unwrap();
    assert_eq!(items.len(), 2);
    assert_eq!(items[0].1, "Reworded");
    let (description,): (String,) = sqlx::query_as(
        "SELECT description FROM finding_templates WHERE title = 'Insecure direct object reference'",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(description, "The file's description.");

    // Now everything in the file is the same here, and a second import
    // changes nothing, whatever is chosen.
    let p = preview(&pool, &file).await.unwrap();
    assert!(
        p.checklists
            .iter()
            .chain(&p.library)
            .all(|i| i.state == ItemState::Identical)
    );
    for choice in [Choice::TakeFile, Choice::KeepBoth, Choice::KeepMine] {
        let done = apply(&pool, &file, choice, Actor::Person(&ann()))
            .await
            .unwrap();
        assert!(!done.checklists.changed() && !done.library.changed());
        assert_eq!(templates(&pool).await, after);
    }
}

#[tokio::test]
async fn keeping_both_adds_the_files_under_a_suffix_once() {
    let pool = pool().await;
    let file = mixed(&pool).await;
    let before = templates(&pool).await;

    let done = apply(&pool, &file, Choice::KeepBoth, Actor::Person(&ann()))
        .await
        .unwrap();
    let counts = ImportCounts {
        added: 1,
        copied: 1,
        unchanged: 1,
        ..ImportCounts::default()
    };
    assert_eq!((done.checklists, done.library), (counts, counts));
    let after = templates(&pool).await;
    // Mine is untouched, the file's is next to it.
    assert_eq!(
        after.iter().filter(|r| before.contains(r)).count(),
        before.len()
    );
    let mut conn = pool.acquire().await.unwrap();
    let here = collect(&mut conn, &Pick::All, &Pick::All).await.unwrap();
    drop(conn);
    let copy = here
        .checklists
        .iter()
        .find(|c| c.name == "Active Directory (imported)")
        .unwrap();
    assert_eq!(copy.items, file.checklists[0].items);
    let copy = here
        .library
        .iter()
        .find(|e| e.title == "Insecure direct object reference (imported)")
        .unwrap();
    assert_eq!(copy.description, "The file's description.");

    // The preview says the copy is here; the same file again adds nothing.
    let p = preview(&pool, &file).await.unwrap();
    let ad = state_of(&p.checklists, "Active Directory");
    assert_eq!(ad.state, ItemState::Different);
    assert_eq!(ad.copy_name, "Active Directory (imported)");
    assert!(ad.copy_exists);
    let done = apply(&pool, &file, Choice::KeepBoth, Actor::Person(&ann()))
        .await
        .unwrap();
    assert!(!done.checklists.changed() && !done.library.changed());
    assert_eq!(done.checklists.kept, 1);
    assert_eq!(templates(&pool).await, after);

    // Another version of the file's checklist gets the next suffix.
    let mut newer = file.clone();
    newer.checklists[0].items[0].title = "Reworded again".into();
    let done = apply(&pool, &newer, Choice::KeepBoth, Actor::Person(&ann()))
        .await
        .unwrap();
    assert_eq!(done.checklists.copied, 1);
    let (n,): (i64,) = sqlx::query_as(
        "SELECT COUNT(*) FROM checklist_templates WHERE name = 'Active Directory (imported 2)'",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(n, 1);
}

#[tokio::test]
async fn a_copy_never_takes_a_name_that_is_in_use_and_fits_the_longest_name() {
    let pool = pool().await;
    run(&pool, "DELETE FROM checklist_templates").await;
    let long_a = format!("{}a", "é".repeat(59)); // 119 bytes
    let long_b = format!("{}b", "é".repeat(59));
    for name in ["Web", long_a.as_str(), long_b.as_str()] {
        insert_checklist(
            &mut pool.acquire().await.unwrap(),
            &checklist(name, &[item("X-1", "Mine", "Mine")]),
        )
        .await
        .unwrap();
    }
    // The file has its own "Web (imported)", and two long names that are
    // cut to the same text.
    let file = bundle(
        vec![
            checklist("Web", &[item("X-1", "File", "File")]),
            checklist("Web (imported)", &[item("X-1", "Other", "Other")]),
            checklist(&long_a, &[item("X-1", "File", "A")]),
            checklist(&long_b, &[item("X-1", "File", "B")]),
        ],
        vec![],
    );
    let p = preview(&pool, &file).await.unwrap();
    assert_eq!(state_of(&p.checklists, "Web").copy_name, "Web (imported 2)");
    assert_eq!(
        state_of(&p.checklists, "Web (imported)").state,
        ItemState::New
    );
    let (a, b) = (
        state_of(&p.checklists, &long_a).copy_name.clone(),
        state_of(&p.checklists, &long_b).copy_name.clone(),
    );
    assert_ne!(a, b);
    assert!(a.len() <= 120 && b.len() <= 120, "{} {}", a.len(), b.len());
    assert!(a.ends_with(" (imported)") && b.ends_with(" (imported 2)"));

    let done = apply(&pool, &file, Choice::KeepBoth, Actor::Person(&ann()))
        .await
        .unwrap();
    assert_eq!((done.checklists.added, done.checklists.copied), (1, 3));
    let after = templates(&pool).await;
    let done = apply(&pool, &file, Choice::KeepBoth, Actor::Person(&ann()))
        .await
        .unwrap();
    assert!(!done.checklists.changed());
    assert_eq!(templates(&pool).await, after);
}

#[tokio::test]
async fn an_import_never_changes_an_engagement_that_used_the_checklist_or_the_entry() {
    let pool = pool().await;
    run(
        &pool,
        "INSERT INTO users (username, display_name, password_hash) VALUES ('a', 'Ann', 'x')",
    )
    .await;
    run(
        &pool,
        "INSERT INTO engagements (name, client, kind, starts_on, ends_on, status)
         VALUES ('E', 'C', 'K', '2026-01-01', '2026-01-02', 'active')",
    )
    .await;
    // The engagement copies "Active Directory" (template 5), records results
    // on it, and has a finding written from a library entry.
    let mut conn = pool.acquire().await.unwrap();
    let copied = checklists::copy_template(&mut conn, 1, 5).await.unwrap();
    assert!(copied > 2);
    let here = collect(&mut conn, &Pick::All, &Pick::All).await.unwrap();
    drop(conn);
    run(
        &pool,
        "UPDATE checklist_items SET status = 'finding', note = 'Found it', updated_by = 1,
                updated_at = '2026-01-01 10:00'
         WHERE id = (SELECT MIN(id) FROM checklist_items)",
    )
    .await;
    run(
        &pool,
        "INSERT INTO checklist_comments (item_id, user_id, body)
         SELECT MIN(id), 1, 'A comment' FROM checklist_items",
    )
    .await;
    run(
        &pool,
        "INSERT INTO findings (engagement_id, title, severity, target, description, impact,
                               remediation, refs, cvss_vector, created_by, checklist_ref)
         SELECT 1, t.title, t.severity, 'host', t.description, t.impact, t.remediation, t.refs,
                t.cvss_vector, 1, (SELECT ref FROM checklist_items ORDER BY id LIMIT 1)
         FROM finding_templates t WHERE t.title = 'Insecure direct object reference'",
    )
    .await;
    let before = engagement_rows(&pool).await;
    assert!(before.iter().any(|r| r.contains("|finding|Found it|")));
    assert!(before.iter().any(|r| r.starts_with("finding ")));

    // The file rewrites every item of that checklist, drops one, adds one,
    // renames nothing, and rewrites the library entry.
    let mut ad = here.checklists[0].clone();
    assert_eq!(ad.name, "Active Directory");
    for i in &mut ad.items {
        i.title = format!("REWRITTEN {}", i.title);
        i.category = "REWRITTEN".into();
    }
    let dropped = ad.items.remove(0);
    ad.items
        .push(item("AD-NEW", "New", "A check the file adds"));
    let mut idor = here.library[0].clone();
    assert_eq!(idor.title, "Insecure direct object reference");
    idor.description = "REWRITTEN".into();
    idor.severity = "info".into();
    let file = bundle(vec![ad.clone()], vec![idor]);

    for choice in [Choice::KeepMine, Choice::KeepBoth, Choice::TakeFile] {
        apply(&pool, &file, choice, Actor::Person(&ann()))
            .await
            .unwrap();
        assert_eq!(engagement_rows(&pool).await, before, "{choice:?}");
    }
    // The template itself did change.
    let (n,): (i64,) = sqlx::query_as(
        "SELECT COUNT(*) FROM checklist_template_items
         WHERE template_id = 5 AND category = 'REWRITTEN'",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(n as usize, ad.items.len() - 1);

    // What an engagement gets of the updated checklist, and only when
    // someone adds the checklist to it again: the items it does not have.
    // Its own items keep their text and results, the dropped one included.
    let mut conn = pool.acquire().await.unwrap();
    assert_eq!(checklists::copy_template(&mut conn, 1, 5).await.unwrap(), 1);
    drop(conn);
    let after = engagement_rows(&pool).await;
    let items_before: Vec<&String> = before.iter().filter(|r| r.starts_with("item ")).collect();
    assert!(items_before.iter().all(|r| after.contains(r)));
    assert!(after.iter().any(|r| r.contains("|AD-NEW|")));
    assert!(
        after
            .iter()
            .any(|r| r.contains(&format!("|{}|", dropped.item_ref)))
    );
    assert!(!after.iter().any(|r| r.contains("REWRITTEN")));
}

#[tokio::test]
async fn exports_and_imports_are_in_the_server_log_with_counts_and_no_content() {
    let pool = pool().await;
    let file = mixed(&pool).await;
    let text = export(
        &pool,
        &Pick::All,
        &Pick::Ids(vec![1]),
        Actor::Person(&ann()),
    )
    .await
    .unwrap();
    assert_eq!(parse(&text).unwrap().library.len(), 1);
    apply(&pool, &file, Choice::KeepBoth, Actor::CommandLine)
        .await
        .unwrap();
    apply(&pool, &file, Choice::KeepMine, Actor::Person(&ann()))
        .await
        .unwrap();
    let entries = log(&pool).await;
    let told: Vec<(&str, &str, &str)> = entries
        .iter()
        .skip(1) // where the log starts
        .map(|(actor, action, summary)| (actor.as_str(), action.as_str(), summary.as_str()))
        .collect();
    assert_eq!(
        told,
        [
            (
                "Ann",
                "templates.exported",
                "Exported a template bundle: 5 checklists, 1 library entry"
            ),
            (
                "Command line",
                "templates.imported",
                "Imported a template bundle. Checklists: 1 added, 1 added as a copy, 1 unchanged. \
                 Library entries: 1 added, 1 added as a copy, 1 unchanged. Where the file \
                 differed: kept both."
            ),
            (
                "Ann",
                "templates.imported",
                "Imported a template bundle. Checklists: 1 different and left as it is, \
                 2 unchanged. Library entries: 1 different and left as it is, 2 unchanged. \
                 Where the file differed: kept what was here."
            ),
        ]
    );
    // No name or text of any item.
    for (_, _, summary) in &entries {
        for content in ["Cloud", "Active Directory", "Brand new", "description"] {
            assert!(!summary.contains(content), "{summary}");
        }
    }
    assert_eq!(server_log::verify(&pool).await.unwrap().problem, None);
    // An export of nothing is refused and not recorded.
    assert!(
        export(&pool, &Pick::None, &Pick::None, Actor::Person(&ann()))
            .await
            .is_err()
    );
    assert_eq!(log(&pool).await.len(), entries.len());
}

#[test]
fn a_file_that_is_not_a_bundle_of_this_version_is_refused_with_the_reason() {
    assert!(refused("").contains("not JSON"));
    assert!(refused("ref,category,title\r\nA,B,C").contains("not JSON (line 1, column 1)"));
    assert!(refused("[]").contains("\"format\" is not \"rfwt-templates\""));
    assert!(refused("{}").contains("\"format\""));
    assert!(refused("{\"format\": \"rfwt-package\", \"version\": 1}").contains("\"format\""));
    assert!(refused("{\"format\": 7, \"version\": 1}").contains("\"format\""));
    for version in [
        "",
        ", \"version\": \"1\"",
        ", \"version\": 0",
        ", \"version\": -1",
        ", \"version\": 1.5",
    ] {
        let text = format!("{{\"format\": \"rfwt-templates\"{version}}}");
        assert!(refused(&text).contains("\"version\""), "{text}");
    }
    // A newer format is refused whatever else the file holds, and the
    // message says what to do.
    let newer = refused(
        "{\"format\": \"rfwt-templates\", \"version\": 2, \"checklists\": 5, \"new_thing\": {}}",
    );
    assert!(newer.contains("format version 2"), "{newer}");
    assert!(newer.contains("reads up to version 1"), "{newer}");
    assert!(newer.contains("Update this RFWT"), "{newer}");
    assert!(
        refused(&format!(
            "{{\"format\": \"rfwt-templates\", \"version\": {}}}",
            u64::MAX
        ))
        .contains("newer RFWT")
    );

    // The smallest bundle, and a byte-order mark before it.
    assert_eq!(parse(&file("")).unwrap(), Bundle::default());
    assert!(parse(&format!("\u{feff}{}", file(""))).is_ok());
}

#[test]
fn fields_this_version_does_not_know_are_refused_not_dropped() {
    for text in [
        file(", \"engagements\": []"),
        file(
            ", \"checklists\": [{\"name\": \"A\", \"engagement_type\": \"B\", \"id\": 4, \"items\": []}]",
        ),
        file(
            ", \"checklists\": [{\"name\": \"A\", \"engagement_type\": \"B\", \"items\": [{\"ref\": \"R\", \"category\": \"C\", \"title\": \"T\", \"status\": \"finding\"}]}]",
        ),
        file(", \"library\": [{\"title\": \"A\", \"severity\": \"low\", \"cwe\": [79]}]"),
    ] {
        let msg = refused(&text);
        assert!(msg.contains("unknown field"), "{msg}");
    }
    // Wrong types and missing fields too.
    assert!(refused(&file(", \"checklists\": {}")).contains("not in the form"));
    assert!(refused(&file(", \"library\": [{\"title\": \"A\"}]")).contains("severity"));
    assert!(
        refused(&file(
            ", \"library\": [{\"title\": 5, \"severity\": \"low\"}]"
        ))
        .contains("not in the form")
    );
    // A message never repeats a long piece of the file.
    let long = refused(&file(&format!(", \"{}\": 1", "k".repeat(100_000))));
    assert!(long.len() < 400, "{}", long.len());
}

#[test]
fn a_bundle_is_held_to_the_limits_and_the_rules_of_the_forms() {
    let one_checklist = |name: &str, kind: &str, items: &str| {
        file(&format!(
            ", \"checklists\": [{{\"name\": {}, \"engagement_type\": {}, \"items\": [{items}]}}]",
            quoted(name),
            quoted(kind)
        ))
    };
    let row = |r: &str, c: &str, t: &str| {
        format!(
            "{{\"ref\": {}, \"category\": {}, \"title\": {}}}",
            quoted(r),
            quoted(c),
            quoted(t)
        )
    };
    let ok = row("A-1", "Auth", "Login");
    assert!(parse(&one_checklist("Web", "Web application", &ok)).is_ok());
    // Trimmed as the form trims.
    let trimmed = parse(&one_checklist(
        "  Web ",
        " Kind ",
        &row(" A-1 ", " Auth ", " Login "),
    ))
    .unwrap();
    assert_eq!(
        trimmed.checklists[0],
        Checklist {
            name: "Web".into(),
            engagement_type: "Kind".into(),
            items: vec![item("A-1", "Auth", "Login")],
        }
    );
    for (text, reason) in [
        (one_checklist("", "K", &ok), "Checklist name is required"),
        (one_checklist("   ", "K", &ok), "Checklist name is required"),
        (
            one_checklist(&"n".repeat(121), "K", &ok),
            "Checklist name is too long",
        ),
        (one_checklist("Web", "", &ok), "Engagement type is required"),
        (
            one_checklist("Web", &"k".repeat(101), &ok),
            "Engagement type is too long",
        ),
        (one_checklist("Web", "K", ""), "Add at least one item"),
        (
            one_checklist("Web", "K", &row("", "C", "T")),
            "Ref is empty",
        ),
        (
            one_checklist("Web", "K", &row(&"r".repeat(41), "C", "T")),
            "Ref is longer than 40",
        ),
        (
            one_checklist("Web", "K", &row("R", "", "T")),
            "Category is empty",
        ),
        (
            one_checklist("Web", "K", &row("R", &"c".repeat(101), "T")),
            "Category is longer than 100",
        ),
        (
            one_checklist("Web", "K", &row("R", "C", " ")),
            "Title is empty",
        ),
        (
            one_checklist("Web", "K", &row("R", "C", &"t".repeat(301))),
            "Title is longer than 300",
        ),
        (
            one_checklist("Web", "K", &format!("{ok},{}", row("a-1", "C", "T"))),
            "appears more than once",
        ),
        (
            one_checklist(
                "Web",
                "K",
                &vec![ok.clone(); MAX_CHECKLIST_ITEMS + 1].join(","),
            ),
            "up to 500 items",
        ),
    ] {
        let msg = refused(&text);
        assert!(msg.contains(reason), "{msg}");
        assert!(msg.starts_with("Checklist 1 ("), "{msg}");
    }
    let two = file(&format!(
        ", \"checklists\": [{{\"name\": \"Web\", \"engagement_type\": \"K\", \"items\": [{ok}]}}, \
         {{\"name\": \"WEB\", \"engagement_type\": \"K\", \"items\": [{ok}]}}]"
    ));
    assert!(refused(&two).contains("another checklist of this name"));

    let one_entry = |fields: &str| file(&format!(", \"library\": [{{{fields}}}]"));
    let entry_with = |field: &str, value: &str| {
        one_entry(&format!(
            "\"title\": \"T\", \"severity\": \"low\", \"{field}\": {}",
            quoted(value)
        ))
    };
    assert!(parse(&one_entry("\"title\": \"T\", \"severity\": \"low\"")).is_ok());
    for (text, reason) in [
        (
            one_entry("\"title\": \" \", \"severity\": \"low\""),
            "Title is required",
        ),
        (
            one_entry(&format!(
                "\"title\": \"{}\", \"severity\": \"low\"",
                "t".repeat(301)
            )),
            "Title is too long",
        ),
        (
            one_entry("\"title\": \"T\", \"severity\": \"High\""),
            "Unknown severity",
        ),
        (
            one_entry("\"title\": \"T\", \"severity\": \"urgent\""),
            "Unknown severity",
        ),
        (
            one_entry("\"title\": \"T\", \"severity\": \"\""),
            "Unknown severity",
        ),
        (entry_with("cvss_vector", "CVSS:3.1/AV:X"), "Score vector:"),
        (
            entry_with("cvss_vector", "<script>alert(1)</script>"),
            "Score vector:",
        ),
        (
            entry_with("description", &"d".repeat(100_001)),
            "Description is too long",
        ),
        (
            entry_with("impact", &"d".repeat(50_001)),
            "Impact is too long",
        ),
        (
            entry_with("remediation", &"d".repeat(50_001)),
            "Remediation is too long",
        ),
        (
            one_entry(&format!(
                "\"title\": \"T\", \"severity\": \"low\", \"references\": [\"{}\", \"{}\"]",
                "r".repeat(5_000),
                "r".repeat(5_000)
            )),
            "References is too long",
        ),
        (
            one_entry("\"title\": \"T\", \"severity\": \"low\", \"references\": [\"a\\nb\"]"),
            "more than one line",
        ),
    ] {
        let msg = refused(&text);
        assert!(msg.contains(reason), "{msg}");
        assert!(msg.starts_with("Library entry 1 ("), "{msg}");
    }
    // A vector is stored in its canonical form, as the form stores it.
    let v = parse(&entry_with(
        "cvss_vector",
        " CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N ",
    ))
    .unwrap();
    assert_eq!(
        v.library[0].cvss_vector,
        "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N"
    );
    let two = one_entry(
        "\"title\": \"T\", \"severity\": \"low\"}, {\"title\": \"t\", \"severity\": \"low\"",
    );
    assert!(refused(&two).contains("another library entry of this title"));

    // Counts and size.
    let many = file(&format!(
        ", \"checklists\": [{}]",
        vec!["0"; MAX_CHECKLISTS + 1].join(",")
    ));
    assert!(refused(&many).contains("more than 200 checklists"));
    let many = file(&format!(
        ", \"library\": [{}]",
        vec!["0"; MAX_LIBRARY + 1].join(",")
    ));
    assert!(refused(&many).contains("more than 2000 library entries"));
    let big = format!("{}{}", file(""), " ".repeat(MAX_BUNDLE_BYTES));
    assert!(refused(&big).contains("larger than 4 MB"));
}

#[test]
fn no_input_makes_the_reader_panic() {
    // Every prefix of a real bundle, cut anywhere, a byte at a time near
    // the start and in steps after.
    let mut cuts: Vec<usize> = (0..400).collect();
    cuts.extend((400..EXAMPLE.len()).step_by(97));
    for cut in cuts {
        if EXAMPLE.is_char_boundary(cut) {
            assert!(parse(&EXAMPLE[..cut]).is_err(), "cut at {cut}");
        }
    }
    // Nesting far past what a bundle has, in each bracket.
    for (open, close) in [("[", "]"), ("{\"a\":", "}")] {
        let deep = format!("{}1{}", open.repeat(100_000), close.repeat(100_000));
        assert!(parse(&deep).is_err());
        assert!(parse(&file(&format!(", \"checklists\": {deep}"))).is_err());
    }
    for text in [
        "\u{0}",
        "null",
        "1e999",
        "\"rfwt-templates\"",
        "{\"format\": \"rfwt-templates\", \"version\": 1, \"version\": 99}",
        "{\"format\": \"rfwt-templates\", \"version\": 18446744073709551616}",
        "{\"format\": \"rfwt-templates\", \"version\": 1, \"checklists\": null}",
        "{\"format\": \"rfwt-templates\", \"version\": 1, \"library\": [null]}",
        "{\"format\": \"rfwt-templates\", \"version\": 1, \"library\": [{\"title\": \"\\ud800\", \"severity\": \"low\"}]}",
        "{\"format\": \"rfwt-templates\", \"version\": 1, \"created_at\": []}",
    ] {
        assert!(parse(text).is_err(), "{text}");
    }
    // Long stamps are cut, not refused: they are only shown.
    let stamped = parse(&file(&format!(
        ", \"created_at\": \"{}\"",
        "9".repeat(5_000)
    )))
    .unwrap();
    assert!(stamped.created_at.chars().count() <= 41);
    // Names at the cut of a copy's suffix, in bytes of every width.
    for name in ["", "a", "é", "日本語", &"é".repeat(200), &"😀".repeat(100)] {
        for max in [0, 1, 11, 12, 13, 120, 300] {
            for n in [1, 2, 1000] {
                let s = suffixed(name, n, max);
                assert!(s.len() <= max.max(16), "{name} {max} {n}");
            }
        }
    }
}
