//! Template bundles end to end (docs/templates.md): administrators export
//! and import checklists and the finding library through the pages' routes,
//! hostile text from a bundle is shown as text on every page it reaches, the
//! API exports and cannot import, and `rfwt-server templates` does the same
//! from the command line.
//!
//! The router is driven in-process, as in `server_mode.rs`; the command line
//! is run as the real program.

use std::{
    path::{Path, PathBuf},
    sync::atomic::{AtomicU32, Ordering},
};

use axum::{
    Router,
    body::Body,
    http::{Request, Response, StatusCode, header},
};
use http_body_util::BodyExt;
use leptos::{config::LeptosOptions, server_fn::ServerFn};
use rfwt_app::{
    api::{CreateApiToken, CreateEngagement, CreateFinding, CreateUser, Login},
    backend::{AppState, auth::bootstrap_admin, connect},
    server_log_api::ListServerLog,
    templates_api::{ApplyTemplates, PreviewTemplates},
};
use sqlx::SqlitePool;
use tower::ServiceExt;

const ADMIN: &str = "admin";
const PASSWORD: &str = "correct-horse-battery-staple";
const VERA_PASSWORD: &str = "veras-first-long-password";
const EXAMPLE: &str = include_str!("../../../docs/examples/rfwt-templates.json");

/// A fresh, unique directory under the system temp dir, removed on drop.
struct TempDir(PathBuf);

impl TempDir {
    fn new(label: &str) -> Self {
        static N: AtomicU32 = AtomicU32::new(0);
        let dir = std::env::temp_dir().join(format!(
            "rfwt-test-{label}-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }
    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn db_url(dir: &Path) -> String {
    format!("sqlite://{}", dir.join("rfwt.db").display())
}

async fn send(router: &Router, request: Request<Body>) -> Response<Body> {
    router.clone().oneshot(request).await.unwrap()
}

async fn body_string(response: Response<Body>) -> String {
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    String::from_utf8(bytes.to_vec()).unwrap()
}

/// A value of a form, percent-encoded.
fn enc(value: &str) -> String {
    value
        .bytes()
        .map(|b| match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' => (b as char).to_string(),
            _ => format!("%{b:02X}"),
        })
        .collect()
}

async fn get(router: &Router, uri: &str, cookie: Option<&str>) -> (StatusCode, String) {
    let mut request = Request::get(uri);
    if let Some(cookie) = cookie {
        request = request.header(header::COOKIE, cookie);
    }
    let response = send(router, request.body(Body::empty()).unwrap()).await;
    let status = response.status();
    (status, body_string(response).await)
}

/// Posts a form (a server function, or the export form of a page).
async fn post(router: &Router, path: &str, cookie: Option<&str>, body: String) -> Response<Body> {
    let mut request = Request::post(path)
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .header(header::ACCEPT, "application/json");
    if let Some(cookie) = cookie {
        request = request.header(header::COOKIE, cookie);
    }
    send(router, request.body(Body::from(body)).unwrap()).await
}

async fn call<F: ServerFn>(
    router: &Router,
    cookie: Option<&str>,
    body: String,
) -> (StatusCode, String) {
    let response = post(router, F::PATH, cookie, body).await;
    let status = response.status();
    (status, body_string(response).await)
}

/// [`call`] for something that must work.
async fn done<F: ServerFn>(router: &Router, cookie: &str, body: String) -> String {
    let (status, text) = call::<F>(router, Some(cookie), body).await;
    assert!(
        status.is_success() || status.is_redirection(),
        "{}: {status} {text}",
        F::PATH
    );
    text
}

async fn sign_in(router: &Router, username: &str, password: &str) -> String {
    let response = post(
        router,
        Login::PATH,
        None,
        format!("username={username}&password={password}"),
    )
    .await;
    response
        .headers()
        .get_all(header::SET_COOKIE)
        .iter()
        .map(|v| v.to_str().unwrap().to_owned())
        .find(|c| c.contains("Max-Age=") && !c.contains("Max-Age=0"))
        .map(|c| c.split(';').next().unwrap().to_owned())
        .expect("signs in")
}

async fn api(
    router: &Router,
    token: Option<&str>,
    method: &str,
    uri: &str,
    body: &str,
) -> (StatusCode, String) {
    let mut request = Request::builder().method(method).uri(uri);
    if let Some(token) = token {
        request = request.header(header::AUTHORIZATION, format!("Bearer {token}"));
    }
    if !body.is_empty() {
        request = request.header(header::CONTENT_TYPE, "application/json");
    }
    let response = send(router, request.body(Body::from(body.to_owned())).unwrap()).await;
    let status = response.status();
    (status, body_string(response).await)
}

async fn count(pool: &SqlitePool, sql: &'static str) -> i64 {
    let (n,): (i64,) = sqlx::query_as(sql).fetch_one(pool).await.unwrap();
    n
}

/// action and summary of every entry about templates, oldest first.
async fn template_log(pool: &SqlitePool) -> Vec<(String, String, String)> {
    sqlx::query_as(
        "SELECT actor, action, summary FROM server_log WHERE action LIKE 'templates.%'
         ORDER BY lseq",
    )
    .fetch_all(pool)
    .await
    .unwrap()
}

// Text that would run if a page showed it as HTML.
const SCRIPT: &str = "<script>alert(1)</script>";
const IMG: &str = "\"><img src=x onerror=alert(2)>";
const SVG: &str = "<svg/onload=alert(3)>";

/// A bundle whose every text field tries to be HTML.
fn hostile() -> String {
    let q = |s: &str| serde_json::to_string(s).unwrap();
    format!(
        r#"{{
  "format": "rfwt-templates",
  "version": 1,
  "created_at": {svg},
  "rfwt_version": {script},
  "checklists": [
    {{
      "name": {name},
      "engagement_type": {img},
      "items": [
        {{ "ref": "X<b>1</b>", "category": {script}, "title": {img} }},
        {{ "ref": "javascript:alert(4)", "category": {svg}, "title": {script} }}
      ]
    }}
  ],
  "library": [
    {{
      "title": {title},
      "severity": "high",
      "cvss_vector": "",
      "description": {description},
      "impact": {img},
      "remediation": {svg},
      "references": [
        "javascript:alert(5)",
        {script}
      ]
    }}
  ]
}}
"#,
        svg = q(SVG),
        script = q(SCRIPT),
        img = q(IMG),
        name = q(&format!("Hostile list {SCRIPT}")),
        // A finding's title is also written into its page's <title>.
        title = q(&format!("Hostile entry </title>{SCRIPT}")),
        description = q(&format!(
            "[click](javascript:alert(6)) **bold** {SCRIPT} {IMG}"
        )),
    )
}

/// Nothing of the hostile bundle is markup in `html`: each piece is there
/// only with its angle brackets and quotes escaped, as text or inside a
/// script's data.
fn assert_inert(page: &str, html: &str) {
    for raw in [SCRIPT, "<img src=x", "<svg/onload", "X<b>1</b>"] {
        if let Some(at) = html.find(raw) {
            let from = (0..=at.saturating_sub(200))
                .rev()
                .find(|i| html.is_char_boundary(*i))
                .unwrap_or(0);
            let to = (at + raw.len() + 100).min(html.len());
            let to = (to..=html.len())
                .find(|i| html.is_char_boundary(*i))
                .unwrap_or(html.len());
            panic!("{page} has {raw} as markup: …{}…", &html[from..to]);
        }
    }
    // An attribute the text could have closed and followed with its own.
    assert!(
        !html.contains("\"><img"),
        "{page} lets text close an attribute"
    );
    assert!(
        !html.contains("href=\"javascript:"),
        "{page} links to a script"
    );
}

#[tokio::test]
async fn bundles_are_for_administrators_hostile_text_stays_text_and_the_api_only_exports() {
    let dir = TempDir::new("templates");
    let pool = connect(&db_url(dir.path())).await.unwrap();
    assert!(
        bootstrap_admin(&pool, ADMIN, PASSWORD.to_owned())
            .await
            .unwrap()
    );
    let app = AppState {
        pool: pool.clone(),
        files_dir: dir.path().join("files"),
    };
    let options = LeptosOptions::builder().output_name("rfwt").build();
    let router = rfwt_server::router(options, app);
    let admin = sign_in(&router, ADMIN, PASSWORD).await;
    let admin = admin.as_str();
    done::<CreateUser>(
        &router,
        admin,
        format!("username=vera&display_name=Vera+Lim&password={VERA_PASSWORD}"),
    )
    .await;
    let vera = sign_in(&router, "vera", VERA_PASSWORD).await;
    let vera = vera.as_str();
    let content = format!("content={}", enc(EXAMPLE));

    // Administrators only: the pages' import and export refuse everyone else.
    for cookie in [None, Some(vera)] {
        let expected = if cookie.is_some() {
            StatusCode::FORBIDDEN
        } else {
            StatusCode::UNAUTHORIZED
        };
        let (status, _) = call::<PreviewTemplates>(&router, cookie, content.clone()).await;
        assert_eq!(status, expected);
        let (status, _) =
            call::<ApplyTemplates>(&router, cookie, format!("{content}&on_difference=take")).await;
        assert_eq!(status, expected);
        let refused = post(
            &router,
            "/admin/templates/export",
            cookie,
            "kind=checklists&which=all".to_owned(),
        )
        .await;
        assert_eq!(refused.status(), expected);
        let text = body_string(refused).await;
        assert!(!text.contains("rfwt-templates"), "{text}");
    }
    assert!(template_log(&pool).await.is_empty());

    // Export from the Checklists page: everything, with the library.
    let all = post(
        &router,
        "/admin/templates/export",
        Some(admin),
        "kind=checklists&which=all&with_other=1".to_owned(),
    )
    .await;
    assert_eq!(all.status(), StatusCode::OK);
    let disposition = all.headers()[header::CONTENT_DISPOSITION]
        .to_str()
        .unwrap()
        .to_owned();
    assert!(disposition.starts_with("attachment"), "{disposition}");
    assert!(disposition.contains("rfwt-templates-20"), "{disposition}");
    assert!(disposition.contains(".json"), "{disposition}");
    let all = body_string(all).await;
    // What a new RFWT exports is the example file, but for its fourth line.
    let without_time = |text: &str| {
        text.lines()
            .filter(|l| !l.starts_with("  \"created_at\""))
            .collect::<Vec<_>>()
            .join("\n")
    };
    assert_eq!(without_time(&all), without_time(EXAMPLE));
    assert!(!all.contains('\r'));

    // A selection from the Library page: two entries, no checklist.
    let some = post(
        &router,
        "/admin/templates/export",
        Some(admin),
        "kind=library&which=selected&id=1&id=3".to_owned(),
    )
    .await;
    assert_eq!(some.status(), StatusCode::OK);
    let some: serde_json::Value = serde_json::from_str(&body_string(some).await).unwrap();
    assert_eq!(some["library"].as_array().unwrap().len(), 2);
    assert_eq!(some["checklists"].as_array().unwrap().len(), 0);
    for bad in [
        "kind=library&which=selected",
        "kind=library&which=selected&id=999",
        "kind=library&which=selected&id=x",
        "kind=engagements&which=all",
        "which=all",
        "kind=library",
    ] {
        let refused = post(
            &router,
            "/admin/templates/export",
            Some(admin),
            bad.to_owned(),
        )
        .await;
        assert_eq!(refused.status(), StatusCode::BAD_REQUEST, "{bad}");
    }

    // The preview of the example on a new RFWT: all of it is here already.
    let preview = done::<PreviewTemplates>(&router, admin, content.clone()).await;
    let preview: serde_json::Value = serde_json::from_str(&preview).unwrap();
    assert_eq!(preview["checklists"].as_array().unwrap().len(), 5);
    assert_eq!(preview["library"].as_array().unwrap().len(), 3);
    assert!(
        preview["checklists"]
            .as_array()
            .unwrap()
            .iter()
            .all(|i| i["state"] == "Identical"),
        "{preview}"
    );
    // A newer format, a file that is no bundle and an unknown choice are
    // refused with the reason, as a bad request.
    let newer = EXAMPLE.replacen("\"version\": 1", "\"version\": 7", 1);
    for (body, reason) in [
        (format!("content={}", enc(&newer)), "format version 7"),
        ("content=ref%2Ccategory%2Ctitle".to_owned(), "not JSON"),
        (
            format!("{content}&on_difference=delete"),
            "keep, take or both",
        ),
    ] {
        let (status, text) = call::<ApplyTemplates>(&router, Some(admin), body).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{text}");
        assert!(text.contains(reason), "{text}");
    }
    // A bundle near its largest gets through the body limit of the server
    // functions (2 MB for the others) and is read.
    let mut big: serde_json::Value = serde_json::from_str(EXAMPLE).unwrap();
    let entries: Vec<serde_json::Value> = (0..30)
        .map(|n| {
            serde_json::json!({
                "title": format!("Large {n}"),
                "severity": "low",
                "description": "d".repeat(99_000),
            })
        })
        .collect();
    big["library"] = entries.into();
    let big = serde_json::to_string(&big).unwrap();
    assert!(big.len() > 2_900_000 && big.len() < 4 * 1024 * 1024);
    let (status, text) =
        call::<PreviewTemplates>(&router, Some(admin), format!("content={}", enc(&big))).await;
    assert_eq!(status, StatusCode::OK, "{}", &text[..text.len().min(300)]);
    let too_big = format!("{}{}", big, " ".repeat(4 * 1024 * 1024));
    let (status, text) =
        call::<PreviewTemplates>(&router, Some(admin), format!("content={}", enc(&too_big))).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert!(text.contains("larger than 4 MB"), "{text}");

    // A hostile bundle is imported (its values pass the forms' rules)...
    let hostile = hostile();
    let imported =
        done::<ApplyTemplates>(&router, admin, format!("content={}", enc(&hostile))).await;
    let imported: serde_json::Value = serde_json::from_str(&imported).unwrap();
    assert_eq!(imported["checklists"]["added"], 1);
    assert_eq!(imported["library"]["added"], 1);
    // ...and used: an engagement copies the checklist, and a finding is
    // written from the entry, as the finding form fills it.
    let template = count(
        &pool,
        "SELECT id FROM checklist_templates WHERE name LIKE 'Hostile list%'",
    )
    .await;
    done::<CreateEngagement>(
        &router,
        admin,
        format!(
            "name=Hostile&client=Acme&kind=Web&starts_on=2026-01-01&ends_on=2026-01-31\
             &scope=&checklists={template}&custom_fields_json=%7B%7D"
        ),
    )
    .await;
    let engagement = count(&pool, "SELECT id FROM engagements WHERE name = 'Hostile'").await;
    type EntryRow = (String, String, String, String, String);
    let (title, description, impact, remediation, refs): EntryRow = sqlx::query_as(
        "SELECT title, description, impact, remediation, refs FROM finding_templates
         WHERE title LIKE 'Hostile entry%'",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    done::<CreateFinding>(
        &router,
        admin,
        format!(
            "id={engagement}&title={}&severity=high&target=host&description={}&impact={}\
             &remediation={}&refs={}&cvss_vector=&checklist_ref=",
            enc(&title),
            enc(&description),
            enc(&impact),
            enc(&remediation),
            enc(&refs)
        ),
    )
    .await;
    let finding = count(
        &pool,
        "SELECT id FROM findings WHERE title LIKE 'Hostile entry%'",
    )
    .await;
    // Every page the text reaches shows it as text.
    for page in [
        "/admin/checklists".to_owned(),
        "/admin/library".to_owned(),
        "/admin/activity".to_owned(),
        format!("/engagements/{engagement}/checklist"),
        format!("/engagements/{engagement}/findings"),
        format!("/engagements/{engagement}/findings/{finding}"),
    ] {
        let (status, html) = get(&router, &page, Some(admin)).await;
        assert_eq!(status, StatusCode::OK, "{page}");
        assert_inert(&page, &html);
    }
    // An engagement's name is written into the <title> of each of its pages.
    // One that holds `</title>` and a script must stay text there too.
    sqlx::query("UPDATE engagements SET name = ? WHERE id = ?")
        .bind(format!("Acme </title>{SCRIPT}"))
        .bind(engagement)
        .execute(&pool)
        .await
        .unwrap();
    for tail in [
        "",
        "/findings",
        "/unsorted",
        "/checklist",
        "/oplog",
        "/scope",
        "/assets",
        "/infrastructure",
        "/credentials",
        "/members",
        "/handoff",
        "/checks",
        "/export",
        "/cleanup",
        "/activity",
        "/timeline",
    ] {
        let page = format!("/engagements/{engagement}{tail}");
        let (status, html) = get(&router, &page, Some(admin)).await;
        assert_eq!(status, StatusCode::OK, "{page}");
        assert_inert(&page, &html);
        assert!(
            html.contains("Acme &lt;/title>") || html.contains("Acme &lt;/title&gt;"),
            "{page} shows the name in its title, escaped"
        );
    }
    // The text is on the pages, escaped: the checks above did not pass
    // because it was missing.
    let (_, html) = get(&router, "/admin/checklists", Some(admin)).await;
    assert!(
        html.contains("Hostile list &lt;script&gt;alert(1)&lt;/script&gt;"),
        "{html}"
    );
    let (_, html) = get(&router, "/admin/library", Some(admin)).await;
    assert!(
        html.contains("Hostile entry &lt;/title&gt;&lt;script&gt;alert(1)&lt;/script&gt;"),
        "{html}"
    );
    let (_, html) = get(
        &router,
        &format!("/engagements/{engagement}/checklist"),
        Some(admin),
    )
    .await;
    assert!(html.contains("X&lt;b&gt;1&lt;/b&gt;"), "{html}");
    let (_, html) = get(
        &router,
        &format!("/engagements/{engagement}/findings/{finding}"),
        Some(admin),
    )
    .await;
    assert!(
        html.contains("**bold** &lt;script&gt;alert(1)&lt;/script&gt;"),
        "{html}"
    );
    // The finding's title is the page's title: one element, not ended early.
    assert!(
        html.contains(
            "<title>Hostile entry &lt;/title>&lt;script>alert(1)&lt;/script> | RFWT</title>"
        ),
        "{html}"
    );
    assert_eq!(html.matches("</title>").count(), 1);
    // The preview of the same file, which the dialog shows, is data: JSON.
    let preview =
        done::<PreviewTemplates>(&router, admin, format!("content={}", enc(&hostile))).await;
    let preview: serde_json::Value = serde_json::from_str(&preview).unwrap();
    assert_eq!(preview["checklists"][0]["state"], "Identical");
    assert_eq!(preview["rfwt_version"], SCRIPT);

    // An import with "take the file's" that rewrites the checklist the
    // engagement uses leaves the engagement's copy as it was.
    let items = |pool: &SqlitePool| {
        let pool = pool.clone();
        async move {
            sqlx::query_as::<_, (String, String, String, String)>(
                "SELECT ref, category, title, status FROM checklist_items ORDER BY id",
            )
            .fetch_all(&pool)
            .await
            .unwrap()
        }
    };
    let before = items(&pool).await;
    assert_eq!(before.len(), 2);
    let rewritten = hostile.replace("X<b>1</b>", "X-1 rewritten");
    let taken = done::<ApplyTemplates>(
        &router,
        admin,
        format!("content={}&on_difference=take", enc(&rewritten)),
    )
    .await;
    let taken: serde_json::Value = serde_json::from_str(&taken).unwrap();
    assert_eq!(taken["checklists"]["replaced"], 1, "{taken}");
    assert_eq!(items(&pool).await, before);
    assert_eq!(
        count(
            &pool,
            "SELECT COUNT(*) FROM checklist_template_items WHERE ref = 'X-1 rewritten'"
        )
        .await,
        1
    );

    // The API: any token exports, as it lists; nothing imports.
    let created = done::<CreateApiToken>(
        &router,
        admin,
        "name=ci+runner&scope=read&engagement_id=&expires_in_days=30".to_owned(),
    )
    .await;
    let created: serde_json::Value = serde_json::from_str(&created).unwrap();
    let token = created["token"].as_str().unwrap().to_owned();
    let (status, _) = api(&router, None, "GET", "/api/v1/templates/export", "").await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let (status, text) = api(&router, Some(&token), "GET", "/api/v1/templates/export", "").await;
    assert_eq!(status, StatusCode::OK, "{text}");
    let bundle: serde_json::Value = serde_json::from_str(&text).unwrap();
    assert_eq!(bundle["format"], "rfwt-templates");
    assert_eq!(bundle["checklists"].as_array().unwrap().len(), 6);
    assert_eq!(bundle["library"].as_array().unwrap().len(), 4);
    let (status, text) = api(
        &router,
        Some(&token),
        "GET",
        "/api/v1/templates/export?only=library",
        "",
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let bundle: serde_json::Value = serde_json::from_str(&text).unwrap();
    assert_eq!(bundle["checklists"].as_array().unwrap().len(), 0);
    assert_eq!(bundle["library"].as_array().unwrap().len(), 4);
    let (status, _) = api(
        &router,
        Some(&token),
        "GET",
        "/api/v1/templates/export?only=users",
        "",
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    for method in ["POST", "PUT", "PATCH", "DELETE"] {
        let (status, _) = api(
            &router,
            Some(&token),
            method,
            "/api/v1/templates/export",
            "{}",
        )
        .await;
        assert_eq!(status, StatusCode::METHOD_NOT_ALLOWED, "{method}");
    }
    let call_tool = |arguments: &'static str| {
        format!(
            r#"{{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{{"name":"export_templates","arguments":{arguments}}}}}"#
        )
    };
    let (status, text) = api(
        &router,
        Some(&token),
        "POST",
        "/mcp",
        &call_tool(r#"{"only":"checklists"}"#),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{text}");
    let answer: serde_json::Value = serde_json::from_str(&text).unwrap();
    let bundle = answer["result"]["content"][0]["text"]
        .as_str()
        .expect("the bundle");
    let bundle: serde_json::Value = serde_json::from_str(bundle).unwrap();
    assert_eq!(bundle["checklists"].as_array().unwrap().len(), 6);
    assert_eq!(bundle["library"].as_array().unwrap().len(), 0);
    let (_, text) = api(
        &router,
        Some(&token),
        "POST",
        "/mcp",
        r#"{"jsonrpc":"2.0","id":2,"method":"tools/list"}"#,
    )
    .await;
    assert!(text.contains("export_templates"), "{text}");
    assert!(!text.contains("import_templates"), "{text}");

    // The server log has each export and import with counts and who, and no
    // name or text of any item. The refused ones left nothing.
    let log = template_log(&pool).await;
    let told: Vec<(&str, &str, &str)> = log
        .iter()
        .map(|(actor, action, summary)| (actor.as_str(), action.as_str(), summary.as_str()))
        .collect();
    assert_eq!(
        told,
        [
            (
                "admin",
                "templates.exported",
                "Exported a template bundle: 5 checklists, 3 library entries"
            ),
            (
                "admin",
                "templates.exported",
                "Exported a template bundle: 0 checklists, 2 library entries"
            ),
            (
                "admin",
                "templates.imported",
                "Imported a template bundle. Checklists: 1 added. Library entries: 1 added."
            ),
            (
                "admin",
                "templates.imported",
                "Imported a template bundle. Checklists: 1 replaced. Library entries: 1 unchanged. \
                 Where the file differed: took the file's."
            ),
            (
                "ci runner (API)",
                "templates.exported",
                "Exported a template bundle: 6 checklists, 4 library entries"
            ),
            (
                "ci runner (API)",
                "templates.exported",
                "Exported a template bundle: 0 checklists, 4 library entries"
            ),
            (
                "ci runner (API)",
                "templates.exported",
                "Exported a template bundle: 6 checklists, 0 library entries"
            ),
        ],
    );
    // The Server log page filters them, for administrators.
    let listed = done::<ListServerLog>(&router, admin, "show=Templates".to_owned()).await;
    let listed: serde_json::Value = serde_json::from_str(&listed).unwrap();
    assert_eq!(listed.as_array().unwrap().len(), log.len());
}

/// Runs `rfwt-server templates <args>` on the database in `dir`.
fn templates(dir: &Path, args: &[&str]) -> (Option<i32>, String, String) {
    let output = std::process::Command::new(env!("CARGO_BIN_EXE_rfwt-server"))
        .arg("templates")
        .args(args)
        .env("RFWT_DATABASE_URL", db_url(dir))
        .env_remove("RFWT_SECRETS_KEY_FILE")
        .env_remove("RFWT_SECRETS_PASSPHRASE")
        .output()
        .expect("rfwt-server runs");
    (
        output.status.code(),
        String::from_utf8_lossy(&output.stdout).into_owned(),
        String::from_utf8_lossy(&output.stderr).into_owned(),
    )
}

#[tokio::test]
async fn the_command_line_exports_and_imports_bundles() {
    let dir = TempDir::new("templates-cli");
    let pool = connect(&db_url(dir.path())).await.unwrap();
    let file = dir.path().join("bundle.json");
    let file = file.to_str().unwrap();

    // Export: everything, then one kind.
    let (code, out, err) = templates(dir.path(), &["export", file]);
    assert_eq!(code, Some(0), "{out}{err}");
    assert!(out.contains("5 checklists, 3 library entries"), "{out}");
    let exported = std::fs::read_to_string(file).unwrap();
    let without_time = |text: &str| {
        text.lines()
            .filter(|l| !l.starts_with("  \"created_at\""))
            .collect::<Vec<_>>()
            .join("\n")
    };
    assert_eq!(without_time(&exported), without_time(EXAMPLE));
    let only = dir.path().join("library.json");
    let only = only.to_str().unwrap();
    let (code, out, _) = templates(dir.path(), &["export", only, "--library"]);
    assert_eq!(code, Some(0));
    assert!(out.contains("0 checklists, 3 library entries"), "{out}");

    // Import into an RFWT that has neither: a preview first, which changes
    // nothing, then the import, then the same again, which changes nothing.
    sqlx::query("DELETE FROM checklist_templates")
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query("DELETE FROM finding_templates")
        .execute(&pool)
        .await
        .unwrap();
    let (code, out, err) = templates(dir.path(), &["import", file, "--preview"]);
    assert_eq!(code, Some(0), "{out}{err}");
    assert!(out.contains("  OWASP WSTG: new"), "{out}");
    assert!(out.contains("Nothing was changed"), "{out}");
    assert_eq!(
        count(&pool, "SELECT COUNT(*) FROM checklist_templates").await,
        0
    );
    let (code, out, err) = templates(dir.path(), &["import", file]);
    assert_eq!(code, Some(0), "{out}{err}");
    assert!(out.contains("Checklists: 5 added."), "{out}");
    assert!(out.contains("Library entries: 3 added."), "{out}");
    assert_eq!(
        count(&pool, "SELECT COUNT(*) FROM checklist_templates").await,
        5
    );
    assert_eq!(
        count(&pool, "SELECT COUNT(*) FROM finding_templates").await,
        3
    );
    let (code, out, _) = templates(dir.path(), &["import", file]);
    assert_eq!(code, Some(0));
    assert!(out.contains("  OWASP WSTG: the same here"), "{out}");
    assert!(out.contains("Checklists: 5 unchanged."), "{out}");

    // A file that differs: left as it is by default, replaced or copied
    // when asked.
    let changed = exported.replace("Password policy review", "Password policy, reviewed");
    assert_ne!(changed, exported);
    std::fs::write(file, &changed).unwrap();
    let (code, out, _) = templates(dir.path(), &["import", file]);
    assert_eq!(code, Some(0));
    assert!(
        out.contains("Active Directory: different: 1 item with other text"),
        "{out}"
    );
    assert!(out.contains("1 different and left as it is"), "{out}");
    assert!(out.contains("--take-file"), "{out}");
    let reviewed = "SELECT COUNT(*) FROM checklist_template_items WHERE title LIKE 'Password policy, reviewed%'";
    assert_eq!(count(&pool, reviewed).await, 0);
    let (code, out, _) = templates(dir.path(), &["import", file, "--keep-both"]);
    assert_eq!(code, Some(0));
    assert!(out.contains("1 added as a copy"), "{out}");
    assert_eq!(count(&pool, reviewed).await, 1);
    assert_eq!(
        count(&pool, "SELECT COUNT(*) FROM checklist_templates").await,
        6
    );
    let (code, out, _) = templates(dir.path(), &["import", file, "--take-file"]);
    assert_eq!(code, Some(0));
    assert!(out.contains("1 replaced"), "{out}");
    assert_eq!(count(&pool, reviewed).await, 2);
    assert_eq!(
        count(&pool, "SELECT COUNT(*) FROM checklist_templates").await,
        6
    );

    // Refusals end with a status and the reason, and change nothing.
    let newer = exported.replacen("\"version\": 1", "\"version\": 2", 1);
    std::fs::write(file, newer).unwrap();
    let (code, _, err) = templates(dir.path(), &["import", file]);
    assert_eq!(code, Some(1));
    assert!(err.contains("format version 2"), "{err}");
    std::fs::write(file, vec![b' '; 4 * 1024 * 1024 + 1]).unwrap();
    let (code, _, err) = templates(dir.path(), &["import", file]);
    assert_eq!(code, Some(1));
    assert!(err.contains("larger than 4 MB"), "{err}");
    std::fs::write(file, [0xff, 0xfe, 0x00]).unwrap();
    let (code, _, err) = templates(dir.path(), &["import", file]);
    assert_eq!(code, Some(1));
    assert!(err.contains("not UTF-8"), "{err}");
    for bad in [
        &["import"][..],
        &["import", file, "--take-file", "--keep-both"],
        &["import", file, "--force"],
        &["export", file, "--all"],
        &["delete", file],
    ] {
        let (code, _, err) = templates(dir.path(), bad);
        assert_eq!(code, Some(1), "{bad:?}");
        assert!(!err.is_empty());
    }
    assert_eq!(
        count(&pool, "SELECT COUNT(*) FROM checklist_templates").await,
        6
    );

    // The command line is named in the server log.
    let log: Vec<(String, String)> = sqlx::query_as(
        "SELECT actor, action FROM server_log WHERE action LIKE 'templates.%' ORDER BY lseq",
    )
    .fetch_all(&pool)
    .await
    .unwrap();
    assert_eq!(log.len(), 7, "{log:?}");
    assert!(log.iter().all(|(actor, _)| actor == "Command line"));
    assert_eq!(
        log.iter()
            .filter(|(_, a)| a == "templates.exported")
            .count(),
        2
    );
}
