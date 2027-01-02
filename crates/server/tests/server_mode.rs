//! Server-mode compatibility gate.
//!
//! RFWT must keep working as a shared server (cloud or on-premises) exactly
//! as `docs/deployment.md` describes, whatever local/offline modes are added.
//! These tests drive the production router in-process against a file-backed
//! database, the way `rfwt-server` runs with only today's settings, and fail
//! if a change breaks sign-in, pages, uploads, file serving, exports, the
//! REST API, MCP, or the security headers a TLS deployment relies on.

#![recursion_limit = "256"]

use std::{
    borrow::Cow,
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
    api::{CreateEngagementFieldDef, Login, SearchWorkspace},
    backend::{AppState, auth::bootstrap_admin, connect, example, tokens},
    model::TokenScope,
};
use sqlx::{SqlitePool, migrate::Migrator};
use tower::ServiceExt;

const ADMIN: &str = "admin";
const PASSWORD: &str = "correct-horse-battery-staple";

/// Schema version of the last release. Bump it when a release ships so the
/// upgrade test always starts from what deployed servers actually have.
const RELEASED_SCHEMA_VERSION: i64 = 13;

/// Leptos keeps server-function state process-wide, and a real server runs
/// one router per process. Building several routers concurrently in one test
/// binary can race, so these tests run one at a time.
static SERIAL: std::sync::Mutex<()> = std::sync::Mutex::new(());

fn serial() -> std::sync::MutexGuard<'static, ()> {
    SERIAL
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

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

fn options() -> LeptosOptions {
    LeptosOptions::builder().output_name("rfwt").build()
}

async fn body_bytes(response: Response<Body>) -> Vec<u8> {
    response
        .into_body()
        .collect()
        .await
        .unwrap()
        .to_bytes()
        .to_vec()
}

async fn body_string(response: Response<Body>) -> String {
    String::from_utf8(body_bytes(response).await).unwrap()
}

async fn send(router: &Router, request: Request<Body>) -> Response<Body> {
    router.clone().oneshot(request).await.unwrap()
}

fn get(uri: &str, cookie: Option<&str>) -> Request<Body> {
    let mut b = Request::get(uri);
    if let Some(c) = cookie {
        b = b.header(header::COOKIE, c);
    }
    b.body(Body::empty()).unwrap()
}

fn bearer_get(uri: &str, token: &str) -> Request<Body> {
    Request::get(uri)
        .header(header::AUTHORIZATION, format!("Bearer {token}"))
        .body(Body::empty())
        .unwrap()
}

/// A tiny valid-looking PNG: the server sniffs the signature only.
fn png() -> Vec<u8> {
    let mut v = b"\x89PNG\r\n\x1a\n".to_vec();
    v.extend_from_slice(b"\0\0\0\rIHDR\0\0\0\x01\0\0\0\x01\x08\x06\0\0\0server-mode-test");
    v
}

fn multipart(fields: &[(&str, &str)], file: &[u8]) -> (String, Vec<u8>) {
    let boundary = "rfwt-test-boundary";
    let mut body = Vec::new();
    for (name, value) in fields {
        body.extend_from_slice(
            format!(
                "--{boundary}\r\nContent-Disposition: form-data; name=\"{name}\"\r\n\r\n{value}\r\n"
            )
            .as_bytes(),
        );
    }
    body.extend_from_slice(
        format!(
            "--{boundary}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"shot.png\"\r\nContent-Type: image/png\r\n\r\n"
        )
        .as_bytes(),
    );
    body.extend_from_slice(file);
    body.extend_from_slice(format!("\r\n--{boundary}--\r\n").as_bytes());
    (format!("multipart/form-data; boundary={boundary}"), body)
}

/// Starts the app the way `rfwt-server` does with today's environment:
/// a file database (migrations run on connect), the bootstrap administrator
/// and the example engagement.
async fn start(dir: &Path) -> (Router, SqlitePool, i64) {
    let pool = connect(&db_url(dir)).await.unwrap();
    assert!(
        bootstrap_admin(&pool, ADMIN, PASSWORD.to_owned())
            .await
            .unwrap()
    );
    let engagement = example::seed_example_for_first_admin(&pool)
        .await
        .unwrap()
        .expect("example engagement is created");
    let app = AppState {
        pool: pool.clone(),
        files_dir: dir.join("files"),
    };
    (rfwt_server::router(options(), app), pool, engagement)
}

async fn sign_in(router: &Router) -> String {
    let response = send(
        router,
        Request::post(Login::PATH)
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .body(Body::from(format!("username={ADMIN}&password={PASSWORD}")))
            .unwrap(),
    )
    .await;
    assert!(
        response.status().is_success() || response.status().is_redirection(),
        "sign-in failed: {}",
        response.status()
    );
    let set_cookie = response
        .headers()
        .get_all(header::SET_COOKIE)
        .iter()
        .map(|v| v.to_str().unwrap().to_owned())
        .find(|c| c.contains("Max-Age=") && !c.contains("Max-Age=0"))
        .expect("session cookie is set");
    // A server deployment runs behind TLS: the session cookie must stay locked down.
    for attr in ["HttpOnly", "Secure", "SameSite=Strict"] {
        assert!(
            set_cookie.contains(attr),
            "cookie lacks {attr}: {set_cookie}"
        );
    }
    set_cookie.split(';').next().unwrap().to_owned()
}

#[tokio::test]
#[allow(clippy::await_holding_lock)] // each test has its own runtime; see SERIAL
async fn server_mode_end_to_end() {
    let _serial = serial();
    let dir = TempDir::new("server");
    let (router, pool, engagement) = start(dir.path()).await;

    // Unauthenticated: pages render, data does not leak.
    let login_page = send(&router, get("/login", None)).await;
    assert_eq!(login_page.status(), StatusCode::OK);
    let export_anon = send(
        &router,
        get(&format!("/engagements/{engagement}/export.json"), None),
    )
    .await;
    assert_eq!(export_anon.status(), StatusCode::UNAUTHORIZED);

    let cookie = sign_in(&router).await;

    // A signed-in page carries the full set of security headers.
    let page = send(
        &router,
        get(&format!("/engagements/{engagement}"), Some(&cookie)),
    )
    .await;
    assert_eq!(page.status(), StatusCode::OK);
    let h = page.headers();
    assert_eq!(h[header::STRICT_TRANSPORT_SECURITY], "max-age=31536000");
    assert_eq!(h[header::X_FRAME_OPTIONS], "DENY");
    assert_eq!(h[header::X_CONTENT_TYPE_OPTIONS], "nosniff");
    let csp = h[header::CONTENT_SECURITY_POLICY].to_str().unwrap();
    assert!(csp.contains("script-src 'self' 'nonce-"), "{csp}");
    assert!(body_string(page).await.contains("OSCP-A"));

    // Screenshot upload on a finding, then serve it back.
    let (finding,): (i64,) =
        sqlx::query_as("SELECT id FROM findings WHERE engagement_id = ? ORDER BY id LIMIT 1")
            .bind(engagement)
            .fetch_one(&pool)
            .await
            .unwrap();
    let (content_type, body) = multipart(
        &[
            ("finding_id", &finding.to_string()),
            ("title", "Server mode smoke test"),
        ],
        &png(),
    );
    let upload = send(
        &router,
        Request::post("/upload")
            .header(header::COOKIE, &cookie)
            .header(header::CONTENT_TYPE, content_type)
            .body(Body::from(body))
            .unwrap(),
    )
    .await;
    assert!(upload.status().is_redirection(), "{}", upload.status());
    let location = upload.headers()[header::LOCATION].to_str().unwrap();
    assert!(location.ends_with("upload=ok"), "{location}");

    let (evidence,): (i64,) = sqlx::query_as(
        "SELECT id FROM evidence WHERE engagement_id = ? AND title = 'Server mode smoke test'",
    )
    .bind(engagement)
    .fetch_one(&pool)
    .await
    .unwrap();
    let file = send(&router, get(&format!("/files/{evidence}"), Some(&cookie))).await;
    assert_eq!(file.status(), StatusCode::OK);
    assert_eq!(file.headers()[header::CONTENT_TYPE], "image/png");
    assert_eq!(body_bytes(file).await, png());

    // Exports.
    let json = send(
        &router,
        get(
            &format!("/engagements/{engagement}/export.json"),
            Some(&cookie),
        ),
    )
    .await;
    assert_eq!(json.status(), StatusCode::OK);
    let export: serde_json::Value = serde_json::from_str(&body_string(json).await).unwrap();
    assert_eq!(export["engagement"]["id"], engagement);
    let markdown = send(
        &router,
        get(
            &format!("/engagements/{engagement}/report.md"),
            Some(&cookie),
        ),
    )
    .await;
    assert_eq!(markdown.status(), StatusCode::OK);
    for csv in ["activity/csv", "oplog/csv", "checklist/csv"] {
        let r = send(
            &router,
            get(&format!("/engagements/{engagement}/{csv}"), Some(&cookie)),
        )
        .await;
        assert_eq!(r.status(), StatusCode::OK, "{csv}");
    }

    // REST API and MCP with an administrator-issued token.
    let (admin_id,): (i64,) = sqlx::query_as("SELECT id FROM users WHERE username = ?")
        .bind(ADMIN)
        .fetch_one(&pool)
        .await
        .unwrap();
    let token = tokens::create(&pool, admin_id, "ci", TokenScope::ReadWrite, None, None)
        .await
        .unwrap()
        .token;
    let health = send(&router, bearer_get("/api/v1/health", &token)).await;
    assert_eq!(health.status(), StatusCode::OK);
    let list = send(&router, bearer_get("/api/v1/engagements", &token)).await;
    assert_eq!(list.status(), StatusCode::OK);
    assert!(body_string(list).await.contains("OSCP-A"));
    let no_token = send(&router, get("/api/v1/engagements", None)).await;
    assert_eq!(no_token.status(), StatusCode::UNAUTHORIZED);
    let mcp = send(
        &router,
        Request::post("/mcp")
            .header(header::AUTHORIZATION, format!("Bearer {token}"))
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(
                r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26"}}"#,
            ))
            .unwrap(),
    )
    .await;
    assert_eq!(mcp.status(), StatusCode::OK);
    assert!(body_string(mcp).await.contains("\"result\""));
}

/// A database created by the last release upgrades in place: the automatic
/// pre-migration backup is written, every pending migration applies, and the
/// existing data still serves.
#[tokio::test]
#[allow(clippy::await_holding_lock)] // each test has its own runtime; see SERIAL
async fn released_database_upgrades_in_place() {
    let _serial = serial();
    let dir = TempDir::new("upgrade");
    let all = sqlx::migrate!("../app/migrations");
    let latest = all.iter().map(|m| m.version).max().unwrap();
    assert!(
        RELEASED_SCHEMA_VERSION <= latest,
        "RELEASED_SCHEMA_VERSION is ahead of the migrations"
    );

    // Build the database as the released binary would have left it.
    {
        let released = Migrator {
            migrations: Cow::Owned(
                all.iter()
                    .filter(|m| m.version <= RELEASED_SCHEMA_VERSION)
                    .cloned()
                    .collect(),
            ),
            ..Migrator::DEFAULT
        };
        let options = sqlx::sqlite::SqliteConnectOptions::new()
            .filename(dir.path().join("rfwt.db"))
            .create_if_missing(true)
            .foreign_keys(true);
        let pool = SqlitePool::connect_with(options).await.unwrap();
        released.run(&pool).await.unwrap();
        // The account as the released binary made it. Today's
        // `bootstrap_admin` also writes to the server log, which a released
        // database does not have.
        let hash = rfwt_app::backend::auth::hash_password(PASSWORD.to_owned())
            .await
            .unwrap();
        sqlx::query(
            "INSERT INTO users (username, display_name, password_hash, is_admin)
             VALUES (?1, ?1, ?2, 1)",
        )
        .bind(ADMIN)
        .bind(hash)
        .execute(&pool)
        .await
        .unwrap();
        // Plain SQL only: current application code may expect newer columns.
        // This is what the released binary wrote for an engagement in use.
        sqlx::raw_sql(
            "INSERT INTO engagements (name, client, kind, starts_on, ends_on, status)
                 VALUES ('Released', 'Client', 'Web', '2026-01-01', '2026-01-31', 'active');
             INSERT INTO members (engagement_id, user_id, role) VALUES (1, 1, 'pm');
             INSERT INTO findings (engagement_id, title, severity, created_by)
                 VALUES (1, 'Old finding', 'high', 1);
             INSERT INTO activity (engagement_id, user_id, actor, action, summary)
                 VALUES (1, 1, 'admin', 'finding.created', 'Created finding \"Old finding\"'),
                        (1, 1, 'admin', 'export.json', 'Exported the engagement (JSON)');",
        )
        .execute(&pool)
        .await
        .unwrap();
        pool.close().await;
    }

    // Start the current binary on it.
    let pool = connect(&db_url(dir.path())).await.unwrap();
    let (applied,): (i64,) =
        sqlx::query_as("SELECT MAX(version) FROM _sqlx_migrations WHERE success = 1")
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(applied, latest);
    if latest > RELEASED_SCHEMA_VERSION {
        let backup = dir.path().join(format!(
            "rfwt.db.before-{:04}.bak",
            RELEASED_SCHEMA_VERSION + 1
        ));
        assert!(backup.exists(), "missing {}", backup.display());
    }

    // Identity (schema 14): every row has a UUID, the instance has a key,
    // and the released activity entries were sealed into a valid chain.
    for sql in [
        "SELECT COUNT(*) FROM users WHERE uuid IS NULL",
        "SELECT COUNT(*) FROM engagements WHERE uuid IS NULL",
        "SELECT COUNT(*) FROM findings WHERE uuid IS NULL",
        "SELECT COUNT(*) FROM activity WHERE uuid IS NULL",
    ] {
        let (missing,): (i64,) = sqlx::query_as(sql).fetch_one(&pool).await.unwrap();
        assert_eq!(missing, 0, "{sql}");
    }
    let chains = rfwt_app::backend::activity::verify(&pool).await.unwrap();
    assert_eq!(chains.len(), 1);
    assert_eq!(chains[0].problem, None);
    assert_eq!(chains[0].entries, 2);

    // The server log starts at the upgrade and says so: this RFWT had an
    // account and an engagement that it has no entries for.
    let log: Vec<(String, String, String)> =
        sqlx::query_as("SELECT actor, action, summary FROM server_log ORDER BY lseq")
            .fetch_all(&pool)
            .await
            .unwrap();
    assert_eq!(log.len(), 1, "{log:#?}");
    assert_eq!(
        (log[0].0.as_str(), log[0].1.as_str()),
        ("RFWT", "log.started")
    );
    assert!(
        log[0].2.contains("already in use") && log[0].2.contains("was not recorded"),
        "{}",
        log[0].2
    );
    let server_log = rfwt_app::backend::server_log::verify(&pool).await.unwrap();
    assert_eq!(server_log.problem, None);

    let (engagement,): (i64,) = sqlx::query_as("SELECT id FROM engagements LIMIT 1")
        .fetch_one(&pool)
        .await
        .unwrap();
    let app = AppState {
        pool,
        files_dir: dir.path().join("files"),
    };
    let router = rfwt_server::router(options(), app);
    let cookie = sign_in(&router).await;
    let json = send(
        &router,
        get(
            &format!("/engagements/{engagement}/export.json"),
            Some(&cookie),
        ),
    )
    .await;
    assert_eq!(json.status(), StatusCode::OK);
}

/// Closing an engagement freezes its content over every write path, and a PM
/// can still read it and reopen it.
#[tokio::test]
#[allow(clippy::await_holding_lock)] // each test has its own runtime; see SERIAL
async fn closed_engagement_is_read_only_over_http() {
    let _serial = serial();
    let dir = TempDir::new("closed");
    let (router, pool, engagement) = start(dir.path()).await;
    let cookie = sign_in(&router).await;
    sqlx::query("UPDATE engagements SET status = 'closed' WHERE id = ?")
        .bind(engagement)
        .execute(&pool)
        .await
        .unwrap();

    let (finding,): (i64,) =
        sqlx::query_as("SELECT id FROM findings WHERE engagement_id = ? ORDER BY id LIMIT 1")
            .bind(engagement)
            .fetch_one(&pool)
            .await
            .unwrap();
    let (content_type, body) = multipart(
        &[("finding_id", &finding.to_string()), ("title", "Too late")],
        &png(),
    );
    let upload = send(
        &router,
        Request::post("/upload")
            .header(header::COOKIE, &cookie)
            .header(header::CONTENT_TYPE, content_type)
            .body(Body::from(body))
            .unwrap(),
    )
    .await;
    let location = upload.headers()[header::LOCATION].to_str().unwrap();
    assert!(location.ends_with("upload=closed"), "{location}");

    let (admin_id,): (i64,) = sqlx::query_as("SELECT id FROM users WHERE username = ?")
        .bind(ADMIN)
        .fetch_one(&pool)
        .await
        .unwrap();
    let token = tokens::create(&pool, admin_id, "ci", TokenScope::ReadWrite, None, None)
        .await
        .unwrap()
        .token;
    let create = send(
        &router,
        Request::post(format!("/api/v1/engagements/{engagement}/findings"))
            .header(header::AUTHORIZATION, format!("Bearer {token}"))
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(r#"{"title":"Too late","severity":"low"}"#))
            .unwrap(),
    )
    .await;
    assert_eq!(create.status(), StatusCode::BAD_REQUEST);
    assert!(body_string(create).await.contains("closed"));
    let (finding,): (i64,) =
        sqlx::query_as("SELECT id FROM findings WHERE engagement_id = ? LIMIT 1")
            .bind(engagement)
            .fetch_one(&pool)
            .await
            .unwrap();
    let (content_type, body) = multipart(&[("title", "Late")], b"bytes");
    let upload = send(
        &router,
        Request::post(format!(
            "/api/v1/engagements/{engagement}/findings/{finding}/files"
        ))
        .header(header::AUTHORIZATION, format!("Bearer {token}"))
        .header(header::CONTENT_TYPE, content_type)
        .body(Body::from(body))
        .unwrap(),
    )
    .await;
    assert_eq!(upload.status(), StatusCode::BAD_REQUEST);
    assert!(body_string(upload).await.contains("closed"));

    // Reads still work.
    let json = send(
        &router,
        get(
            &format!("/engagements/{engagement}/export.json"),
            Some(&cookie),
        ),
    )
    .await;
    assert_eq!(json.status(), StatusCode::OK);
}

/// A PM on a shared server can hand an engagement to a pentester who works
/// offline: the Handoff page form downloads a signed, encrypted issue package.
#[tokio::test]
#[allow(clippy::await_holding_lock)]
async fn server_issues_packages_for_offline_pentesters() {
    let _serial = serial();
    let dir = TempDir::new("issue");
    let (router, pool, engagement) = start(dir.path()).await;
    let cookie = sign_in(&router).await;
    let post = |body: &'static str| {
        Request::post(format!("/engagements/{engagement}/package"))
            .header(header::COOKIE, &cookie)
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .body(Body::from(body))
            .unwrap()
    };
    let redirect = |r: &Response<Body>| {
        r.headers()[header::LOCATION]
            .to_str()
            .unwrap()
            .rsplit('=')
            .next()
            .unwrap()
            .to_owned()
    };
    const GOOD: &str = "passphrase=offline+handoff+1&repeat=offline+handoff+1";

    // The package is opened as a pentester, so one must be on the team.
    let r = send(&router, post(GOOD)).await;
    assert_eq!(redirect(&r), "no-pentester");
    // The page it redirects to renders the explanation, with its handoff data
    // in the page's own Suspense (nested resources there broke hydration).
    let back = r.headers()[header::LOCATION].to_str().unwrap().to_owned();
    let page = send(&router, get(&back, Some(&cookie))).await;
    assert_eq!(page.status(), StatusCode::OK);
    let html = body_string(page).await;
    assert!(html.contains("Add a pentester to the team first"), "{back}");
    assert!(html.contains("Fingerprint of this RFWT"));
    sqlx::query(
        "INSERT INTO users (username, display_name, password_hash) VALUES ('tess', 'Tess', 'x')",
    )
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO members (engagement_id, user_id, role)
         SELECT ?, id, 'pentester' FROM users WHERE username = 'tess'",
    )
    .bind(engagement)
    .execute(&pool)
    .await
    .unwrap();
    let r = send(&router, post("passphrase=short&repeat=short")).await;
    assert_eq!(redirect(&r), "short");
    let r = send(
        &router,
        post("passphrase=offline+handoff+1&repeat=offline+handoff+2"),
    )
    .await;
    assert_eq!(redirect(&r), "mismatch");

    let r = send(&router, post(GOOD)).await;
    assert_eq!(r.status(), StatusCode::OK);
    assert!(
        r.headers()[header::CONTENT_DISPOSITION]
            .to_str()
            .unwrap()
            .contains(".rfwtpkg")
    );
    let file = body_bytes(r).await;
    let pkg = rfwt_app::backend::package::open(&file, "offline handoff 1").unwrap();
    assert_eq!(pkg.manifest.kind, rfwt_app::backend::package::Kind::Issue);
    assert_eq!(
        rfwt_app::backend::package::import::pentesters(&pkg),
        vec!["tess".to_owned()]
    );
    let (state, logged): (Option<String>, i64) = sqlx::query_as(
        "SELECT handoff_state,
                (SELECT COUNT(*) FROM activity WHERE engagement_id = e.id AND action = 'package.issued')
         FROM engagements e WHERE id = ?",
    )
    .bind(engagement)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!((state.as_deref(), logged), (Some("issued"), 1));

    // Without a session there is no package.
    let r = send(
        &router,
        Request::post(format!("/engagements/{engagement}/package"))
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .body(Body::from(GOOD))
            .unwrap(),
    )
    .await;
    assert_eq!(r.headers()[header::LOCATION], "/login");
}

#[tokio::test]
#[allow(clippy::await_holding_lock)] // each test has its own runtime; see SERIAL
async fn server_imports_returns_from_field_copies() {
    use rfwt_app::backend::package::{self, KdfParams, Kind, collect, import};

    const PASS: &str = "offline handoff 1";
    // Quick key derivation: the route's own packages are covered above.
    const FAST: KdfParams = KdfParams {
        m_cost_kib: 8,
        t_cost: 1,
        p_cost: 1,
    };
    let _serial = serial();
    let hub_dir = TempDir::new("hub");
    let field_dir = TempDir::new("field");
    let (router, pool, engagement) = start(hub_dir.path()).await;
    let cookie = sign_in(&router).await;
    sqlx::query(
        "INSERT INTO users (username, display_name, password_hash) VALUES ('tess', 'Tess', 'x')",
    )
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO members (engagement_id, user_id, role)
         SELECT ?, id, 'pentester' FROM users WHERE username = 'tess'",
    )
    .bind(engagement)
    .execute(&pool)
    .await
    .unwrap();
    let issue = collect::make(
        &pool,
        &hub_dir.path().join("files"),
        engagement,
        Kind::Issue,
        PASS,
        FAST,
    )
    .await
    .unwrap();

    // The pentester's field copy, with one new finding.
    let field = connect(&db_url(field_dir.path())).await.unwrap();
    let field_files = field_dir.path().join("files");
    let opened = package::open(&issue.file, PASS).unwrap();
    let copy = import::import_issue(&field, &field_files, &opened, "tess", true)
        .await
        .unwrap();
    sqlx::query(
        "INSERT INTO findings (engagement_id, title, severity, created_by)
         VALUES (?, 'Stored XSS in search', 'high', ?)",
    )
    .bind(copy.engagement_id)
    .bind(copy.user_id)
    .execute(&field)
    .await
    .unwrap();
    let ret = collect::make(
        &field,
        &field_files,
        copy.engagement_id,
        Kind::Return,
        PASS,
        FAST,
    )
    .await
    .unwrap();
    let field_id = package::open(&ret.file, PASS)
        .unwrap()
        .manifest
        .signer
        .instance_id;

    let upload = |file: &[u8], fields: &[(&str, &str)]| {
        let (content_type, body) = multipart(fields, file);
        Request::post(format!("/engagements/{engagement}/package/import"))
            .header(header::COOKIE, &cookie)
            .header(header::CONTENT_TYPE, content_type)
            .body(Body::from(body))
            .unwrap()
    };
    let location = |r: Response<Body>| {
        let l = r.headers()[header::LOCATION].to_str().unwrap().to_owned();
        l.split_once('?').map(|(_, q)| q.to_owned()).unwrap_or(l)
    };
    let findings = || async {
        let (n,): (i64,) = sqlx::query_as("SELECT COUNT(*) FROM findings WHERE engagement_id = ?")
            .bind(engagement)
            .fetch_one(&pool)
            .await
            .unwrap();
        n
    };
    let before = findings().await;

    // Problems come back as codes, and change nothing.
    let r = send(
        &router,
        upload(&ret.file, &[("passphrase", "not the passphrase")]),
    )
    .await;
    assert_eq!(location(r), "import=passphrase");
    let r = send(
        &router,
        upload(b"not a package at all", &[("passphrase", PASS)]),
    )
    .await;
    assert!(
        ["import=format", "import=passphrase"].contains(&location(r).as_str()),
        "garbage is refused"
    );
    let r = send(&router, upload(&issue.file, &[("passphrase", PASS)])).await;
    assert_eq!(
        location(r),
        "import=rejected",
        "the hub's own issue package"
    );

    // A new sender's fingerprint is confirmed by the user first.
    let r = send(&router, upload(&ret.file, &[("passphrase", PASS)])).await;
    assert_eq!(location(r), format!("import=confirm&fp={field_id}"));
    assert_eq!(findings().await, before);
    let r = send(
        &router,
        upload(
            &ret.file,
            &[("passphrase", PASS), ("fingerprint", &field_id)],
        ),
    )
    .await;
    assert_eq!(location(r), "import=ok");
    assert_eq!(findings().await, before + 1);
    let (state, origin, logged): (Option<String>, Option<String>, i64) = sqlx::query_as(
        "SELECT handoff_state,
                (SELECT origin_instance FROM findings
                 WHERE engagement_id = e.id AND title = 'Stored XSS in search'),
                (SELECT COUNT(*) FROM activity
                 WHERE engagement_id = e.id AND action = 'package.imported')
         FROM engagements e WHERE id = ?",
    )
    .bind(engagement)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(state.as_deref(), Some("in_review"));
    assert_eq!(origin.as_deref(), Some(field_id.as_str()));
    assert!(logged >= 1);

    // The same package twice is a replay.
    let r = send(
        &router,
        upload(
            &ret.file,
            &[("passphrase", PASS), ("fingerprint", &field_id)],
        ),
    )
    .await;
    assert_eq!(location(r), "import=rejected");

    // Without a session nothing is imported.
    let (content_type, body) = multipart(&[("passphrase", PASS)], &ret.file);
    let r = send(
        &router,
        Request::post(format!("/engagements/{engagement}/package/import"))
            .header(header::CONTENT_TYPE, content_type)
            .body(Body::from(body))
            .unwrap(),
    )
    .await;
    assert_eq!(r.headers()[header::LOCATION], "/login");
}

/// Custom engagement field creation handles both checked and unchecked
/// `required_field` checkboxes (HTML omits unchecked checkboxes from URL-encoded
/// form payloads) and rejects unauthenticated callers.
#[tokio::test]
#[allow(clippy::await_holding_lock)] // each test has its own runtime; see SERIAL
async fn create_engagement_field_def_handles_unchecked_and_checked_checkboxes() {
    let _serial = serial();
    let dir = TempDir::new("field-def");
    let (router, pool, _engagement) = start(dir.path()).await;
    let cookie = sign_in(&router).await;

    let post = |cookie: Option<&str>, body: &'static str| {
        let mut req = Request::post(CreateEngagementFieldDef::PATH)
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded");
        if let Some(c) = cookie {
            req = req.header(header::COOKIE, c);
        }
        req.body(Body::from(body)).unwrap()
    };

    // Unchecked checkbox: `required_field` omitted completely -> required == 0.
    let r = send(
        &router,
        post(
            Some(&cookie),
            "label=Jira+ticket&field_type=text&placeholder=PROJ-1&help_text=",
        ),
    )
    .await;
    assert_eq!(r.status(), StatusCode::OK);
    let (required,): (i64,) =
        sqlx::query_as("SELECT required FROM engagement_field_defs WHERE label = 'Jira ticket'")
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(required, 0);

    // Checked checkbox: `required_field=true` -> required == 1.
    let r = send(
        &router,
        post(
            Some(&cookie),
            "label=Engagement+code&field_type=text&required_field=true&placeholder=&help_text=",
        ),
    )
    .await;
    assert_eq!(r.status(), StatusCode::OK);
    let (required,): (i64,) = sqlx::query_as(
        "SELECT required FROM engagement_field_defs WHERE label = 'Engagement code'",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(required, 1);

    // Explicit `required_field=false` -> required == 0.
    let r = send(
        &router,
        post(
            Some(&cookie),
            "label=Slack+channel&field_type=text&required_field=false&placeholder=&help_text=",
        ),
    )
    .await;
    assert_eq!(r.status(), StatusCode::OK);
    let (required,): (i64,) =
        sqlx::query_as("SELECT required FROM engagement_field_defs WHERE label = 'Slack channel'")
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(required, 0);

    let (before_anon,): (i64,) = sqlx::query_as("SELECT COUNT(*) FROM engagement_field_defs")
        .fetch_one(&pool)
        .await
        .unwrap();

    // Unauthenticated request is rejected and creates no rows.
    let r = send(
        &router,
        post(
            None,
            "label=Unauth+field&field_type=text&placeholder=&help_text=",
        ),
    )
    .await;
    assert_ne!(r.status(), StatusCode::OK);
    let (after_anon,): (i64,) = sqlx::query_as("SELECT COUNT(*) FROM engagement_field_defs")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(after_anon, before_anon);
}

#[tokio::test]
#[allow(clippy::await_holding_lock)] // each test has its own runtime; see SERIAL
async fn api_file_upload_is_only_ever_a_download() {
    let _guard = serial();
    let dir = TempDir::new("files");
    let (router, pool, _) = start(dir.path()).await;
    let (engagement, finding): (i64, i64) =
        sqlx::query_as("SELECT engagement_id, id FROM findings ORDER BY id LIMIT 1")
            .fetch_one(&pool)
            .await
            .unwrap();
    let (admin_id,): (i64,) = sqlx::query_as("SELECT id FROM users LIMIT 1")
        .fetch_one(&pool)
        .await
        .unwrap();
    let make = |scope| tokens::create(&pool, admin_id, "ci", scope, None, None);
    let writer = make(TokenScope::ReadWrite).await.unwrap().token;
    let reader = make(TokenScope::Read).await.unwrap().token;

    let html = b"<html><script>alert(1)</script>";
    let upload = |token: &str| {
        let (content_type, body) = multipart(&[("title", "Capture")], html);
        Request::post(format!(
            "/api/v1/engagements/{engagement}/findings/{finding}/files"
        ))
        .header(header::AUTHORIZATION, format!("Bearer {token}"))
        .header(header::CONTENT_TYPE, content_type)
        .body(Body::from(body))
        .unwrap()
    };
    assert_eq!(
        send(&router, upload(&reader)).await.status(),
        StatusCode::FORBIDDEN
    );
    // A token scoped to another engagement is refused.
    let (other,): (i64,) = sqlx::query_as(
        "INSERT INTO engagements (name, client, kind, starts_on, ends_on, status)
         VALUES ('Other', 'C', 'K', '2026-01-01', '2026-01-02', 'active') RETURNING id",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    let scoped = tokens::create(
        &pool,
        admin_id,
        "other",
        TokenScope::ReadWrite,
        Some(other),
        None,
    )
    .await
    .unwrap()
    .token;
    assert!(
        send(&router, upload(&scoped))
            .await
            .status()
            .is_client_error()
    );
    let created = send(&router, upload(&writer)).await;
    assert_eq!(created.status(), StatusCode::CREATED);
    assert!(body_string(created).await.contains("\"kind\":\"file\""));

    let (id,): (i64,) = sqlx::query_as("SELECT id FROM evidence WHERE kind = 'file'")
        .fetch_one(&pool)
        .await
        .unwrap();
    // A token can fetch it too, from the path the export gives, and only on the
    // engagement it belongs to.
    let path = format!("/api/v1/engagements/{engagement}/evidence/{id}/file");
    let export = send(
        &router,
        bearer_get(&format!("/api/v1/engagements/{engagement}/export"), &reader),
    )
    .await;
    assert!(body_string(export).await.contains(&path));
    let fetched = send(&router, bearer_get(&path, &reader)).await;
    assert_eq!(fetched.status(), StatusCode::OK);
    assert_eq!(
        fetched.headers()[header::CONTENT_TYPE],
        "application/octet-stream"
    );
    assert!(
        fetched.headers()[header::CONTENT_DISPOSITION]
            .to_str()
            .unwrap()
            .starts_with("attachment;")
    );
    assert_eq!(body_bytes(fetched).await, html);
    for (uri, token) in [
        (path.clone(), scoped.as_str()),
        (
            format!("/api/v1/engagements/{other}/evidence/{id}/file"),
            writer.as_str(),
        ),
        (path.clone(), "rfwt_wrong"),
    ] {
        let refused = send(&router, bearer_get(&uri, token)).await;
        assert!(refused.status().is_client_error(), "{uri}");
    }

    let cookie = sign_in(&router).await;
    for uri in [format!("/files/{id}"), format!("/files/{id}/download")] {
        let r = send(&router, get(&uri, Some(&cookie))).await;
        assert_eq!(r.status(), StatusCode::OK);
        assert_eq!(
            r.headers()[header::CONTENT_TYPE],
            "application/octet-stream"
        );
        assert!(
            r.headers()[header::CONTENT_DISPOSITION]
                .to_str()
                .unwrap()
                .starts_with("attachment;")
        );
        assert_eq!(body_bytes(r).await, html);
    }
}

#[tokio::test]
#[allow(clippy::await_holding_lock)] // each test has its own runtime; see SERIAL
async fn cleanup_list_over_the_api_and_mcp() {
    let _serial = serial();
    let dir = TempDir::new("cleanup");
    let (router, pool, engagement) = start(dir.path()).await;
    let (admin_id,): (i64,) = sqlx::query_as("SELECT id FROM users LIMIT 1")
        .fetch_one(&pool)
        .await
        .unwrap();
    let make = |scope| tokens::create(&pool, admin_id, "ci", scope, None, None);
    let writer = make(TokenScope::ReadWrite).await.unwrap().token;
    let reader = make(TokenScope::Read).await.unwrap().token;
    let call = |method: &str, uri: String, token: &str, body: String| {
        Request::builder()
            .method(method)
            .uri(uri)
            .header(header::AUTHORIZATION, format!("Bearer {token}"))
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(body))
            .unwrap()
    };
    let base = format!("/api/v1/engagements/{engagement}/cleanup");
    let item = r#"{"kind":"account","location":"dc01","detail":"svc_tmp"}"#.to_owned();

    let refused = send(&router, call("POST", base.clone(), &reader, item.clone())).await;
    assert_eq!(refused.status(), StatusCode::FORBIDDEN);
    let created = send(&router, call("POST", base.clone(), &writer, item)).await;
    assert_eq!(created.status(), StatusCode::CREATED);
    let (id,): (i64,) = sqlx::query_as("SELECT id FROM cleanup_items")
        .fetch_one(&pool)
        .await
        .unwrap();
    let done = send(
        &router,
        call(
            "PATCH",
            format!("{base}/{id}"),
            &writer,
            r#"{"status":"removed"}"#.to_owned(),
        ),
    )
    .await;
    assert_eq!(done.status(), StatusCode::OK);

    let mcp = format!(
        r#"{{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{{"name":"get_cleanup","arguments":{{"engagement_id":{engagement}}}}}}}"#
    );
    let listed = send(&router, call("POST", "/mcp".to_owned(), &reader, mcp)).await;
    assert_eq!(listed.status(), StatusCode::OK);
    let text = body_string(listed).await;
    assert!(
        text.contains("svc_tmp") && text.contains("removed"),
        "{text}"
    );
}

/// A Burp report is far larger than the default server function body limit.
#[tokio::test]
#[allow(clippy::await_holding_lock)] // each test has its own runtime; see SERIAL
async fn large_scan_files_can_be_previewed() {
    let _serial = serial();
    let dir = TempDir::new("scan");
    let (router, _, engagement) = start(dir.path()).await;
    let cookie = sign_in(&router).await;
    let content = format!(
        "%3Cissues%3E%3Cissue%3E%3Cname%3EBig%3C%2Fname%3E%3CissueBackground%3E{}%3C%2FissueBackground%3E%3C%2Fissue%3E%3C%2Fissues%3E",
        "x".repeat(3 * 1024 * 1024)
    );
    let response = send(
        &router,
        Request::post("/api/scan_preview")
            .header(header::COOKIE, cookie)
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .body(Body::from(format!("id={engagement}&content={content}")))
            .unwrap(),
    )
    .await;
    let status = response.status();
    let body = body_string(response).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(body.contains("Big"), "{body}");
}

/// With two-step sign-in on, the password alone no longer gives a session.
#[tokio::test]
#[allow(clippy::await_holding_lock)] // each test has its own runtime; see SERIAL
async fn two_step_sign_in_needs_the_code() {
    let _serial = serial();
    let dir = TempDir::new("mfa");
    let (router, pool, _) = start(dir.path()).await;
    // A recovery code stands in for an authenticator app.
    sqlx::query("UPDATE users SET totp_secret = x'00' WHERE username = ?")
        .bind(ADMIN)
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query(
        "INSERT INTO recovery_codes (user_id, code_hash)
         SELECT id, ? FROM users WHERE username = ?",
    )
    // SHA-256 of "abcde12345".
    .bind(rfwt_app::backend::files::sha256_hex(b"abcde12345"))
    .bind(ADMIN)
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query("UPDATE recovery_codes SET code_hash = unhex(code_hash)")
        .execute(&pool)
        .await
        .unwrap();
    let attempt = |extra: &str| {
        Request::post(Login::PATH)
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .body(Body::from(format!(
                "username={ADMIN}&password={PASSWORD}{extra}"
            )))
            .unwrap()
    };
    let without = send(&router, attempt("")).await;
    assert!(!without.headers().contains_key(header::SET_COOKIE));
    assert!(
        body_string(without)
            .await
            .contains("password or authentication code")
    );
    let wrong = send(&router, attempt("&code=000000x")).await;
    assert!(!wrong.headers().contains_key(header::SET_COOKIE));
    let right = send(&router, attempt("&code=ABCDE-12345")).await;
    assert!(right.headers().contains_key(header::SET_COOKIE));
}

// Search ----------------------------------------------------------------------

#[tokio::test]
#[allow(clippy::await_holding_lock)] // each test has its own runtime; see SERIAL
async fn search_over_the_api_and_page_stays_in_scope() {
    let _serial = serial();
    let dir = TempDir::new("search");
    let (router, pool, engagement) = start(dir.path()).await;
    let (admin_id,): (i64,) = sqlx::query_as("SELECT id FROM users LIMIT 1")
        .fetch_one(&pool)
        .await
        .unwrap();
    // The administrator is not a member of this one.
    let (other,): (i64,) = sqlx::query_as(
        "INSERT INTO engagements (name, client, kind, starts_on, ends_on, status)
         VALUES ('Other', 'C', 'Web', '2026-01-01', '2026-01-31', 'active') RETURNING id",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    for (e, detail) in [(engagement, "zzneedle-own"), (other, "zzneedle-other")] {
        sqlx::query(
            "INSERT INTO cleanup_items (engagement_id, kind, location, detail, added_by)
             VALUES (?, 'file', 'host', ?, 'op')",
        )
        .bind(e)
        .bind(detail)
        .execute(&pool)
        .await
        .unwrap();
    }
    let make = |e| tokens::create(&pool, admin_id, "ci", TokenScope::Read, e, None);
    let scoped = make(Some(engagement)).await.unwrap().token;
    let all = make(None).await.unwrap().token;
    let uri = "/api/v1/search?q=zzneedle";

    let response = send(&router, bearer_get(uri, &scoped)).await;
    assert_eq!(response.status(), StatusCode::OK);
    let text = body_string(response).await;
    assert!(
        text.contains("zzneedle-own") && !text.contains("zzneedle-other"),
        "{text}"
    );
    let text = body_string(send(&router, bearer_get(uri, &all)).await).await;
    assert!(
        text.contains("zzneedle-own") && text.contains("zzneedle-other"),
        "{text}"
    );

    let anonymous = send(&router, get(uri, None)).await;
    assert_eq!(anonymous.status(), StatusCode::UNAUTHORIZED);
    let short = send(&router, bearer_get("/api/v1/search", &all)).await;
    assert_eq!(short.status(), StatusCode::BAD_REQUEST);

    // The signed-in server function: membership decides, even for an admin.
    let cookie = sign_in(&router).await;
    let response = send(
        &router,
        Request::post(SearchWorkspace::PATH)
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .header(header::ACCEPT, "application/json")
            .header(header::COOKIE, &cookie)
            .body(Body::from("query=zzneedle"))
            .unwrap(),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let text = body_string(response).await;
    assert!(
        text.contains("zzneedle-own") && !text.contains("zzneedle-other"),
        "{text}"
    );
    let page = send(&router, get("/search", Some(&cookie))).await;
    assert_eq!(page.status(), StatusCode::OK);
}

// Scope ----------------------------------------------------------------

#[tokio::test]
#[allow(clippy::await_holding_lock)] // each test has its own runtime; see SERIAL
async fn scope_is_read_over_the_api_and_deleted_with_the_engagement() {
    let _serial = serial();
    let dir = TempDir::new("scope");
    let (router, pool, engagement) = start(dir.path()).await;
    let cookie = sign_in(&router).await;
    let post = |path: &str, body: String| {
        Request::post(path)
            .header(header::COOKIE, cookie.clone())
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .body(Body::from(body))
            .unwrap()
    };
    for (path, body) in [
        (
            rfwt_app::scope_api::AddScopeEntry::PATH,
            format!("id={engagement}&section=out&value=legacy.example.test"),
        ),
        (
            rfwt_app::scope_api::SaveScopeRules::PATH,
            format!("id={engagement}&rules=No+denial+of+service"),
        ),
    ] {
        let response = send(&router, post(path, body)).await;
        assert_eq!(response.status(), StatusCode::OK, "{path}");
    }

    let (admin_id,): (i64,) = sqlx::query_as("SELECT id FROM users LIMIT 1")
        .fetch_one(&pool)
        .await
        .unwrap();
    let reader = tokens::create(&pool, admin_id, "ci", TokenScope::Read, None, None)
        .await
        .unwrap()
        .token;
    let call = |method: &str, uri: String, body: String| {
        Request::builder()
            .method(method)
            .uri(uri)
            .header(header::AUTHORIZATION, format!("Bearer {reader}"))
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(body))
            .unwrap()
    };
    let rest = format!("/api/v1/engagements/{engagement}/scope");
    let mcp = format!(
        r#"{{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{{"name":"get_scope","arguments":{{"engagement_id":{engagement}}}}}}}"#
    );
    for request in [
        call("GET", rest, String::new()),
        call("POST", "/mcp".to_owned(), mcp),
    ] {
        let response = send(&router, request).await;
        assert_eq!(response.status(), StatusCode::OK);
        let text = body_string(response).await;
        assert!(
            text.contains("legacy.example.test") && text.contains("No denial of service"),
            "{text}"
        );
    }

    // Deleting needs the name typed back, so give it one that needs no escaping.
    sqlx::query("UPDATE engagements SET name = 'Gone' WHERE id = ?")
        .bind(engagement)
        .execute(&pool)
        .await
        .unwrap();
    send(
        &router,
        post(
            rfwt_app::api::DeleteEngagement::PATH,
            format!("id={engagement}&confirm_name=Gone"),
        ),
    )
    .await;
    let (left, deleted): (i64, bool) = sqlx::query_as(
        "SELECT (SELECT COUNT(*) FROM scope_entries) + (SELECT COUNT(*) FROM scope_rules),
                (SELECT deleted_at IS NOT NULL FROM engagements WHERE id = ?)",
    )
    .bind(engagement)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(deleted);
    assert_eq!(left, 0);
}

#[tokio::test]
#[allow(clippy::await_holding_lock)] // each test has its own runtime; see SERIAL
async fn assets_are_listed_and_created_over_the_api_and_deleted_with_the_engagement() {
    let _serial = serial();
    let dir = TempDir::new("assets");
    let (router, pool, engagement) = start(dir.path()).await;
    let cookie = sign_in(&router).await;
    let post = |path: &str, body: String| {
        Request::post(path)
            .header(header::COOKIE, cookie.clone())
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .body(Body::from(body))
            .unwrap()
    };
    let response = send(
        &router,
        post(
            rfwt_app::assets_api::AddAsset::PATH,
            format!("id={engagement}&kind=host&name=DC01&addresses=10.0.0.5%0Adc01.corp.test"),
        ),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);

    let (admin_id,): (i64,) = sqlx::query_as("SELECT id FROM users LIMIT 1")
        .fetch_one(&pool)
        .await
        .unwrap();
    let reader = tokens::create(&pool, admin_id, "ro", TokenScope::Read, None, None)
        .await
        .unwrap()
        .token;
    let writer = tokens::create(&pool, admin_id, "rw", TokenScope::ReadWrite, None, None)
        .await
        .unwrap()
        .token;
    let call = |token: &str, method: &str, uri: String, body: String| {
        Request::builder()
            .method(method)
            .uri(uri)
            .header(header::AUTHORIZATION, format!("Bearer {token}"))
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(body))
            .unwrap()
    };
    let rest = format!("/api/v1/engagements/{engagement}/assets");

    // A read-only token cannot create; a read-write one can.
    let denied = send(
        &router,
        call(
            &reader,
            "POST",
            rest.clone(),
            r#"{"name":"Intranet","kind":"web_app","addresses":["https://intranet.corp.test"]}"#
                .into(),
        ),
    )
    .await;
    assert_eq!(denied.status(), StatusCode::FORBIDDEN);
    let created = send(
        &router,
        call(
            &writer,
            "POST",
            rest.clone(),
            r#"{"name":"Intranet","kind":"web_app","addresses":["https://intranet.corp.test"]}"#
                .into(),
        ),
    )
    .await;
    assert_eq!(created.status(), StatusCode::CREATED);

    let mcp = format!(
        r#"{{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{{"name":"get_assets","arguments":{{"engagement_id":{engagement}}}}}}}"#
    );
    for request in [
        call(&reader, "GET", rest, String::new()),
        call(&reader, "POST", "/mcp".to_owned(), mcp),
    ] {
        let response = send(&router, request).await;
        assert_eq!(response.status(), StatusCode::OK);
        let text = body_string(response).await;
        assert!(
            text.contains("DC01") && text.contains("Intranet") && text.contains("dc01.corp.test"),
            "{text}"
        );
    }

    sqlx::query("UPDATE engagements SET name = 'Gone' WHERE id = ?")
        .bind(engagement)
        .execute(&pool)
        .await
        .unwrap();
    send(
        &router,
        post(
            rfwt_app::api::DeleteEngagement::PATH,
            format!("id={engagement}&confirm_name=Gone"),
        ),
    )
    .await;
    let (left,): (i64,) = sqlx::query_as("SELECT COUNT(*) FROM assets")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(left, 0);
}

/// The team's own infrastructure: recorded and changed by contributors on
/// the page and over the API and MCP, read by members only, part of the full
/// JSON export and of nothing written for the client.
#[tokio::test]
#[allow(clippy::await_holding_lock)] // each test has its own runtime; see SERIAL
async fn infrastructure_is_for_members_and_stays_out_of_what_the_client_gets() {
    use rfwt_app::infrastructure_api::{
        AddInfrastructure, DeleteInfrastructure, ListInfrastructure, SetInfrastructureStatus,
        UpdateInfrastructure,
    };

    let _serial = serial();
    let dir = TempDir::new("infrastructure");
    let (router, pool, engagement) = start(dir.path()).await;
    // The administrator is not a member of this one.
    let (other,): (i64,) = sqlx::query_as(
        "INSERT INTO engagements (name, client, kind, starts_on, ends_on, status)
         VALUES ('Other', 'C', 'Web', '2026-01-01', '2026-01-31', 'active') RETURNING id",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    let (foreign,): (i64,) = sqlx::query_as(
        "INSERT INTO infrastructure (engagement_id, kind, name, address, added_by)
         VALUES (?, 'domain', 'zzother-domain', 'zzother.example.test', 'op') RETURNING id",
    )
    .bind(other)
    .fetch_one(&pool)
    .await
    .unwrap();
    let hash = rfwt_app::backend::auth::hash_password(PASSWORD.to_owned())
        .await
        .unwrap();
    let (vera_id,): (i64,) = sqlx::query_as(
        "INSERT INTO users (username, display_name, password_hash) VALUES ('vera', 'Vera', ?)
         RETURNING id",
    )
    .bind(&hash)
    .fetch_one(&pool)
    .await
    .unwrap();
    sqlx::query("INSERT INTO members (engagement_id, user_id, role) VALUES (?, ?, 'viewer')")
        .bind(engagement)
        .bind(vera_id)
        .execute(&pool)
        .await
        .unwrap();
    let admin = sign_in(&router).await;
    let vera = sign_in_as(&router, "vera").await;
    let count = async |sql: &'static str| -> i64 {
        sqlx::query_as::<_, (i64,)>(sql)
            .fetch_one(&pool)
            .await
            .unwrap()
            .0
    };

    // A contributor adds a redirector; a viewer, a stranger to the
    // engagement and someone signed out do not.
    let new = |e: i64| {
        format!(
            "id={e}&kind=redirector&name=zzedge&address=203.0.113.77&status=active&notes=zznote"
        )
    };
    let (status, text) = call(
        &router,
        AddInfrastructure::PATH,
        Some(&admin),
        &new(engagement),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{text}");
    let (status, _) = call(
        &router,
        AddInfrastructure::PATH,
        Some(&vera),
        &new(engagement),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, _) = call(&router, AddInfrastructure::PATH, Some(&admin), &new(other)).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (status, _) = call(&router, AddInfrastructure::PATH, None, &new(engagement)).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(count("SELECT COUNT(*) FROM infrastructure").await, 2);
    let (item,): (i64,) = sqlx::query_as("SELECT id FROM infrastructure WHERE name = 'zzedge'")
        .fetch_one(&pool)
        .await
        .unwrap();

    // Reading: members, viewers included; nobody else, and never another
    // engagement's rows.
    for cookie in [&admin, &vera] {
        let (status, text) = call(
            &router,
            ListInfrastructure::PATH,
            Some(cookie),
            &format!("id={engagement}"),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert!(
            text.contains("zzedge") && !text.contains("zzother"),
            "{text}"
        );
    }
    let (status, text) = call(
        &router,
        ListInfrastructure::PATH,
        Some(&admin),
        &format!("id={other}"),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert!(!text.contains("zz"), "{text}");
    let (status, _) = call(
        &router,
        ListInfrastructure::PATH,
        None,
        &format!("id={engagement}"),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    // The page: in the menu, with the item, its status and where the list goes.
    let page = send(
        &router,
        get(
            &format!("/engagements/{engagement}/infrastructure"),
            Some(&admin),
        ),
    )
    .await;
    assert_eq!(page.status(), StatusCode::OK);
    let html = body_string(page).await;
    for text in [
        "Infrastructure",
        "Redirectors",
        "zzedge",
        "203.0.113.77",
        "Active",
        "Save status",
        "left out of the Markdown report, the SysReptor export and the list for the client",
    ] {
        assert!(html.contains(text), "the page lacks {text:?}");
    }
    assert!(
        html.contains(&format!("/engagements/{engagement}/infrastructure\"")),
        "the menu has no link to the page"
    );
    assert!(!html.contains("zzother"));
    // A viewer reads it and gets no controls.
    let page = send(
        &router,
        get(
            &format!("/engagements/{engagement}/infrastructure"),
            Some(&vera),
        ),
    )
    .await;
    let html = body_string(page).await;
    assert!(html.contains("zzedge") && !html.contains("Save status"));
    let page = send(
        &router,
        get(
            &format!("/engagements/{other}/infrastructure"),
            Some(&admin),
        ),
    )
    .await;
    assert_eq!(page.status(), StatusCode::NOT_FOUND);
    assert!(!body_string(page).await.contains("zzother"));

    // Changing: a viewer cannot, and an item cannot be reached through an
    // engagement it is not on.
    let burn = |e: i64, item: i64| format!("id={e}&item_id={item}&status=burned");
    let (status, _) = call(
        &router,
        SetInfrastructureStatus::PATH,
        Some(&vera),
        &burn(engagement, item),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, _) = call(
        &router,
        SetInfrastructureStatus::PATH,
        Some(&admin),
        &burn(engagement, foreign),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (status, _) = call(
        &router,
        DeleteInfrastructure::PATH,
        Some(&vera),
        &format!("id={engagement}&item_id={item}"),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, _) = call(
        &router,
        DeleteInfrastructure::PATH,
        Some(&admin),
        &format!("id={engagement}&item_id={foreign}"),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (status, _) = call(
        &router,
        UpdateInfrastructure::PATH,
        Some(&vera),
        &format!("id={engagement}&item_id={item}&kind=domain&name=x&status=retired"),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(
        count("SELECT COUNT(*) FROM infrastructure WHERE status IN ('active', 'planned')").await,
        2,
        "a refused change was applied"
    );
    let (status, text) = call(
        &router,
        SetInfrastructureStatus::PATH,
        Some(&admin),
        &burn(engagement, item),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{text}");
    let (summary,): (String,) = sqlx::query_as(
        "SELECT summary FROM activity WHERE engagement_id = ? AND action = 'infrastructure.status'",
    )
    .bind(engagement)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(
        summary,
        "Marked the Redirector \"zzedge\" Burned, was Active"
    );

    // Tokens: read-only reads, read-write adds and changes, and a token for
    // another engagement gets nothing.
    let reader = tokens::create(&pool, vera_id, "ro", TokenScope::Read, None, None)
        .await
        .unwrap()
        .token;
    let writer = tokens::create(&pool, vera_id, "rw", TokenScope::ReadWrite, None, None)
        .await
        .unwrap()
        .token;
    let elsewhere = tokens::create(
        &pool,
        vera_id,
        "other",
        TokenScope::ReadWrite,
        Some(other),
        None,
    )
    .await
    .unwrap()
    .token;
    let api = |token: &str, method: &str, uri: String, body: String| {
        Request::builder()
            .method(method)
            .uri(uri)
            .header(header::AUTHORIZATION, format!("Bearer {token}"))
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(body))
            .unwrap()
    };
    let rest = format!("/api/v1/engagements/{engagement}/infrastructure");
    let implant = r#"{"kind":"implant","name":"zzbeacon","address":"zzid-41"}"#;
    let denied = send(&router, api(&reader, "POST", rest.clone(), implant.into())).await;
    assert_eq!(denied.status(), StatusCode::FORBIDDEN);
    let denied = send(
        &router,
        api(
            &reader,
            "PATCH",
            format!("{rest}/{item}"),
            r#"{"status":"retired"}"#.into(),
        ),
    )
    .await;
    assert_eq!(denied.status(), StatusCode::FORBIDDEN);
    for (method, uri, body) in [
        ("GET", rest.clone(), String::new()),
        ("POST", rest.clone(), implant.to_owned()),
        (
            "PATCH",
            format!("{rest}/{item}"),
            r#"{"status":"retired"}"#.to_owned(),
        ),
    ] {
        let denied = send(&router, api(&elsewhere, method, uri, body)).await;
        assert_eq!(denied.status(), StatusCode::NOT_FOUND, "{method}");
    }
    let created = send(&router, api(&writer, "POST", rest.clone(), implant.into())).await;
    assert_eq!(created.status(), StatusCode::CREATED);
    let made: serde_json::Value = serde_json::from_str(&body_string(created).await).unwrap();
    let beacon = made["id"].as_i64().unwrap();
    // An item of another engagement is not there for this one's address.
    let missing = send(
        &router,
        api(
            &writer,
            "PATCH",
            format!("{rest}/{foreign}"),
            r#"{"status":"burned"}"#.into(),
        ),
    )
    .await;
    assert_eq!(missing.status(), StatusCode::NOT_FOUND);
    let changed = send(
        &router,
        api(
            &writer,
            "PATCH",
            format!("{rest}/{beacon}"),
            r#"{"status":"active"}"#.into(),
        ),
    )
    .await;
    assert_eq!(changed.status(), StatusCode::OK);

    let mcp = |tool: &str, arguments: String| {
        format!(
            r#"{{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{{"name":"{tool}","arguments":{arguments}}}}}"#
        )
    };
    let retire = mcp(
        "update_infrastructure",
        format!(r#"{{"engagement_id":{engagement},"item_id":{beacon},"status":"retired"}}"#),
    );
    let refused = send(&router, api(&reader, "POST", "/mcp".into(), retire.clone())).await;
    let text = body_string(refused).await;
    assert!(text.contains("\"isError\":true"), "{text}");
    assert_eq!(
        count("SELECT COUNT(*) FROM infrastructure WHERE name = 'zzbeacon' AND status = 'active'")
            .await,
        1,
        "a read-only token changed a status over MCP"
    );
    let done = send(&router, api(&writer, "POST", "/mcp".into(), retire)).await;
    let text = body_string(done).await;
    assert!(!text.contains("\"isError\":true"), "{text}");
    let list = mcp(
        "get_infrastructure",
        format!(r#"{{"engagement_id":{engagement}}}"#),
    );
    for request in [
        api(&reader, "GET", rest.clone(), String::new()),
        api(&reader, "POST", "/mcp".into(), list.clone()),
    ] {
        let response = send(&router, request).await;
        assert_eq!(response.status(), StatusCode::OK);
        let text = body_string(response).await;
        assert!(
            text.contains("zzedge")
                && text.contains("burned")
                && text.contains("zzbeacon")
                && text.contains("retired")
                && !text.contains("zzother"),
            "{text}"
        );
    }
    let elsewhere_list = send(&router, api(&elsewhere, "POST", "/mcp".into(), list)).await;
    assert!(!body_string(elsewhere_list).await.contains("zzedge"));

    // The full JSON export has the list; nothing written for the client does.
    let export = send(
        &router,
        get(
            &format!("/engagements/{engagement}/export.json"),
            Some(&admin),
        ),
    )
    .await;
    assert_eq!(export.status(), StatusCode::OK);
    let json = body_string(export).await;
    assert!(
        json.contains("\"infrastructure\"") && json.contains("203.0.113.77"),
        "the JSON export lacks the infrastructure"
    );
    for file in [
        "report.md",
        "sysreptor.json",
        "summary.md",
        "defenders.md",
        "defenders.csv",
    ] {
        let response = send(
            &router,
            get(&format!("/engagements/{engagement}/{file}"), Some(&admin)),
        )
        .await;
        assert_eq!(response.status(), StatusCode::OK, "{file}");
        let text = body_string(response).await;
        for own in ["zzedge", "203.0.113.77", "zzbeacon", "zzid-41", "zznote"] {
            assert!(!text.contains(own), "{file} names the team's {own}");
        }
    }

    // A closed engagement is read-only here too.
    sqlx::query("UPDATE engagements SET status = 'closed' WHERE id = ?")
        .bind(engagement)
        .execute(&pool)
        .await
        .unwrap();
    let (status, _) = call(
        &router,
        SetInfrastructureStatus::PATH,
        Some(&admin),
        &format!("id={engagement}&item_id={item}&status=active"),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let closed = send(
        &router,
        api(
            &writer,
            "PATCH",
            format!("{rest}/{item}"),
            r#"{"status":"active"}"#.into(),
        ),
    )
    .await;
    assert_eq!(closed.status(), StatusCode::BAD_REQUEST);
    assert_eq!(
        count("SELECT COUNT(*) FROM infrastructure WHERE name = 'zzedge' AND status = 'burned'")
            .await,
        1
    );

    // Deleting the engagement takes its list with it, and no other.
    sqlx::query("UPDATE engagements SET status = 'active', name = 'Gone' WHERE id = ?")
        .bind(engagement)
        .execute(&pool)
        .await
        .unwrap();
    let (status, text) = call(
        &router,
        rfwt_app::api::DeleteEngagement::PATH,
        Some(&admin),
        &format!("id={engagement}&confirm_name=Gone"),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{text}");
    assert_eq!(
        count("SELECT COUNT(*) FROM infrastructure WHERE name <> 'zzother-domain'").await,
        0
    );
    assert_eq!(count("SELECT COUNT(*) FROM infrastructure").await, 1);
}

/// The credential store: not there without sealing; with it, entries are
/// added by contributors, listed without their secrets, and a secret is
/// read one at a time by a contributor or by a token that was given that
/// permission, each time on the record. Nothing written for the client has
/// an entry, and the JSON export has them without their secrets.
#[tokio::test]
#[allow(clippy::await_holding_lock)] // each test has its own runtime; see SERIAL
async fn credentials_need_sealing_and_secrets_are_read_one_at_a_time_on_the_record() {
    use rfwt_app::backend::{credentials::MSG_NEEDS_SEALING, seal};
    use rfwt_app::credentials_api::{
        AddCredential, DeleteCredential, ListCredentials, RevealCredential, SetCredentialStatus,
    };
    const SECRET: &str = "Zz-canary-41-hunter2";

    let _serial = serial();
    let dir = TempDir::new("credentials");
    let (router, pool, engagement) = start(dir.path()).await;
    let (other,): (i64,) = sqlx::query_as(
        "INSERT INTO engagements (name, client, kind, starts_on, ends_on, status)
         VALUES ('Other', 'C', 'Web', '2026-01-01', '2026-01-31', 'active') RETURNING id",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    let hash = rfwt_app::backend::auth::hash_password(PASSWORD.to_owned())
        .await
        .unwrap();
    let (vera_id,): (i64,) = sqlx::query_as(
        "INSERT INTO users (username, display_name, password_hash) VALUES ('vera', 'Vera', ?)
         RETURNING id",
    )
    .bind(&hash)
    .fetch_one(&pool)
    .await
    .unwrap();
    sqlx::query("INSERT INTO members (engagement_id, user_id, role) VALUES (?, ?, 'viewer')")
        .bind(engagement)
        .bind(vera_id)
        .execute(&pool)
        .await
        .unwrap();
    let admin = sign_in(&router).await;
    let vera = sign_in_as(&router, "vera").await;
    let count = async |sql: &'static str| -> i64 {
        sqlx::query_as::<_, (i64,)>(sql)
            .fetch_one(&pool)
            .await
            .unwrap()
            .0
    };
    let new = |e: i64| {
        format!(
            "id={e}&kind=password&system=zzdc01&account=zzsvc&secret={SECRET}&found=zzshare&status=valid&notes=zznote"
        )
    };
    let api = |token: &str, method: &str, uri: String, body: String| {
        Request::builder()
            .method(method)
            .uri(uri)
            .header(header::AUTHORIZATION, format!("Bearer {token}"))
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(body))
            .unwrap()
    };
    let mcp = |tool: &str, arguments: String| {
        format!(
            r#"{{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{{"name":"{tool}","arguments":{arguments}}}}}"#
        )
    };
    let rest = format!("/api/v1/engagements/{engagement}/credentials");
    let writer = tokens::create(&pool, vera_id, "rw", TokenScope::ReadWrite, None, None)
        .await
        .unwrap()
        .token;
    let page_of = async |cookie: &str| {
        let page = send(
            &router,
            get(
                &format!("/engagements/{engagement}/credentials"),
                Some(cookie),
            ),
        )
        .await;
        assert_eq!(page.status(), StatusCode::OK);
        body_string(page).await
    };

    // Without sealing, which is how RFWT runs unless someone turns it on:
    // the page says what the store needs and offers nothing, and the server
    // functions, the REST API and MCP refuse with the same sentence.
    let html = page_of(&admin).await;
    for text in [
        "The credential store needs sealing",
        "RFWT_SECRETS_KEY_FILE",
        "docs/deployment.md",
    ] {
        assert!(html.contains(text), "the page lacks {text:?}");
    }
    assert!(!html.contains("Add credential") && !html.contains("name=\"secret\""));
    assert!(
        html.contains(&format!("/engagements/{engagement}/credentials\"")),
        "the menu has no link to the page"
    );
    let (status, text) = call(&router, AddCredential::PATH, Some(&admin), &new(engagement)).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert!(text.contains("does not seal its secrets"), "{text}");
    let body = r#"{"kind":"password","system":"zzdc01","secret":"Zz-over-rest"}"#;
    for request in [
        api(&writer, "GET", rest.clone(), String::new()),
        api(&writer, "POST", rest.clone(), body.into()),
    ] {
        let refused = send(&router, request).await;
        assert_eq!(refused.status(), StatusCode::BAD_REQUEST);
        assert!(
            body_string(refused)
                .await
                .contains("does not seal its secrets")
        );
    }
    let listed = mcp(
        "get_credentials",
        format!(r#"{{"engagement_id":{engagement}}}"#),
    );
    let refused = send(&router, api(&writer, "POST", "/mcp".into(), listed.clone())).await;
    let text = body_string(refused).await;
    assert!(
        text.contains("\"isError\":true") && text.contains("does not seal its secrets"),
        "{text}"
    );
    assert!(MSG_NEEDS_SEALING.contains("does not seal its secrets"));
    assert_eq!(count("SELECT COUNT(*) FROM credentials").await, 0);
    assert_eq!(count("SELECT COUNT(*) FROM secrets_sealing").await, 0);

    // Whoever runs this RFWT turns sealing on.
    let key_file = dir.path().join("secrets.key");
    std::fs::write(&key_file, "5a".repeat(32)).unwrap();
    seal::start(
        &pool,
        Some(&seal::KeySource::from_key_file(&key_file).unwrap()),
    )
    .await
    .unwrap();

    // A contributor adds an entry; a viewer, a stranger to the engagement
    // and someone signed out do not.
    let (status, text) = call(&router, AddCredential::PATH, Some(&admin), &new(engagement)).await;
    assert_eq!(status, StatusCode::OK, "{text}");
    let (status, _) = call(&router, AddCredential::PATH, Some(&vera), &new(engagement)).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, _) = call(&router, AddCredential::PATH, Some(&admin), &new(other)).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (status, _) = call(&router, AddCredential::PATH, None, &new(engagement)).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(count("SELECT COUNT(*) FROM credentials").await, 1);
    let (entry, stored): (i64, String) =
        sqlx::query_as("SELECT id, secret FROM credentials WHERE account = 'zzsvc'")
            .fetch_one(&pool)
            .await
            .unwrap();
    assert!(stored.starts_with("sealed:v1:") && !stored.contains(SECRET));

    // Every member sees that the entry exists. The list, as the page asks
    // for it and as the server renders it, has no secret in any form.
    for cookie in [&admin, &vera] {
        let (status, text) = call(
            &router,
            ListCredentials::PATH,
            Some(cookie),
            &format!("id={engagement}"),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert!(text.contains("zzsvc") && text.contains("zzdc01"), "{text}");
        assert!(
            !text.contains(SECRET) && !text.contains("sealed:v1"),
            "{text}"
        );
    }
    let (status, _) = call(
        &router,
        ListCredentials::PATH,
        Some(&admin),
        &format!("id={other}"),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let html = page_of(&admin).await;
    for text in [
        "Passwords",
        "zzsvc",
        "zzdc01",
        "zzshare",
        "Valid",
        "Show secret",
        "Save status",
        "Add credential",
        "written to the activity log",
    ] {
        assert!(html.contains(text), "the page lacks {text:?}");
    }
    assert!(
        !html.contains(SECRET) && !html.contains("sealed:v1"),
        "the rendered page holds the secret"
    );
    // The secret field hides what is typed and is not filled in by the browser.
    let field = opening_tag(&html, "name=\"secret\"");
    assert!(
        field.contains("type=\"password\"") && field.contains("autocomplete=\"off\""),
        "{field}"
    );
    // A viewer reads the list and gets no control, Show included.
    let html = page_of(&vera).await;
    assert!(html.contains("zzsvc"));
    for control in ["Show secret", "Save status", "Add credential"] {
        assert!(!html.contains(control), "a viewer is offered {control:?}");
    }
    assert!(!html.contains(SECRET));

    // Showing: a contributor gets the secret, and it is on the record
    // before they have it. A viewer, a stranger and nobody get nothing.
    let reveal = |e: i64| format!("id={e}&entry_id={entry}");
    let revealed = async || {
        count(
            "SELECT COUNT(*) FROM activity WHERE action = 'credential.revealed'
               AND actor = 'admin'
               AND summary = 'Showed the secret value of the password of \"zzsvc\" for \"zzdc01\"'",
        )
        .await
    };
    for (cookie, refused) in [
        (Some(vera.as_str()), StatusCode::FORBIDDEN),
        (None, StatusCode::UNAUTHORIZED),
    ] {
        let (status, text) =
            call(&router, RevealCredential::PATH, cookie, &reveal(engagement)).await;
        assert_eq!(status, refused);
        assert!(!text.contains(SECRET), "{text}");
    }
    let (status, text) = call(
        &router,
        RevealCredential::PATH,
        Some(&admin),
        &reveal(other),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert!(!text.contains(SECRET));
    assert_eq!(
        count("SELECT COUNT(*) FROM activity WHERE action = 'credential.revealed'").await,
        0,
        "a refused reveal was logged as one"
    );
    let (status, text) = call(
        &router,
        RevealCredential::PATH,
        Some(&admin),
        &reveal(engagement),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{text}");
    assert!(text.contains(SECRET), "{text}");
    assert_eq!(revealed().await, 1);

    // Tokens. None of the scopes reads a secret; only a token that was
    // given the permission when it was made does, and each read is logged
    // under its name.
    let reader = tokens::create(&pool, vera_id, "ro", TokenScope::Read, None, None)
        .await
        .unwrap()
        .token;
    let loot = tokens::create_with(&pool, vera_id, "loot", TokenScope::Read, None, None, true)
        .await
        .unwrap()
        .token;
    let elsewhere = tokens::create_with(
        &pool,
        vera_id,
        "other",
        TokenScope::ReadWrite,
        Some(other),
        None,
        true,
    )
    .await
    .unwrap()
    .token;
    let secret_of = format!("{rest}/{entry}/secret");
    let read_secret = mcp(
        "reveal_credential",
        format!(r#"{{"engagement_id":{engagement},"credential_id":{entry}}}"#),
    );
    for request in [
        api(&reader, "GET", rest.clone(), String::new()),
        api(&reader, "POST", "/mcp".into(), listed.clone()),
        api(&loot, "GET", rest.clone(), String::new()),
    ] {
        let response = send(&router, request).await;
        assert_eq!(response.status(), StatusCode::OK);
        let text = body_string(response).await;
        assert!(text.contains("zzsvc") && text.contains("valid"), "{text}");
        assert!(
            !text.contains(SECRET) && !text.contains("sealed:v1"),
            "{text}"
        );
    }
    for token in [&reader, &writer] {
        let refused = send(&router, api(token, "GET", secret_of.clone(), String::new())).await;
        assert_eq!(refused.status(), StatusCode::FORBIDDEN);
        let text = body_string(refused).await;
        assert!(
            text.contains("cannot read the secrets") && !text.contains(SECRET),
            "{text}"
        );
        let refused = send(
            &router,
            api(token, "POST", "/mcp".into(), read_secret.clone()),
        )
        .await;
        let text = body_string(refused).await;
        assert!(
            text.contains("\"isError\":true")
                && text.contains("cannot read the secrets")
                && !text.contains(SECRET),
            "{text}"
        );
    }
    for request in [
        api(&elsewhere, "GET", secret_of.clone(), String::new()),
        api(&elsewhere, "GET", rest.clone(), String::new()),
    ] {
        let denied = send(&router, request).await;
        assert_eq!(denied.status(), StatusCode::NOT_FOUND);
        assert!(!body_string(denied).await.contains("zz"));
    }
    let denied = send(
        &router,
        api(&elsewhere, "POST", "/mcp".into(), read_secret.clone()),
    )
    .await;
    assert!(!body_string(denied).await.contains(SECRET));
    assert_eq!(
        count("SELECT COUNT(*) FROM activity WHERE summary LIKE '%through the API%'").await,
        0
    );
    // The refusals above are on the record of the engagement that was asked
    // for: the viewer, the two tokens without the permission (each asked
    // twice within a minute, which is written once) and the token of
    // another engagement. None of them holds the secret.
    for (reason, rows) in [
        ("a viewer cannot read secrets", 1),
        (
            "this API token was not given the permission to read secrets",
            2,
        ),
        ("this API token is for another engagement", 1),
    ] {
        let (n,): (i64,) = sqlx::query_as(
            "SELECT COUNT(*) FROM activity WHERE engagement_id = ? AND action = 'credential.refused'
               AND summary = 'Was refused the secret value of the password of \"zzsvc\" for \"zzdc01\": ' || ?",
        )
        .bind(engagement)
        .bind(reason)
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(n, rows, "{reason}");
    }
    assert_eq!(
        count("SELECT COUNT(*) FROM activity WHERE action = 'credential.refused'").await,
        4
    );
    assert_eq!(
        count("SELECT COUNT(*) FROM activity WHERE action = 'credential.refused' AND actor = 'other (API)'").await,
        1
    );
    let given = send(&router, api(&loot, "GET", secret_of.clone(), String::new())).await;
    assert_eq!(given.status(), StatusCode::OK);
    assert_eq!(
        given.headers().get(header::CACHE_CONTROL).unwrap(),
        "private, no-store"
    );
    assert!(body_string(given).await.contains(SECRET));
    let given = send(&router, api(&loot, "POST", "/mcp".into(), read_secret)).await;
    let text = body_string(given).await;
    assert!(
        text.contains(SECRET) && !text.contains("\"isError\":true"),
        "{text}"
    );
    assert_eq!(
        count(
            "SELECT COUNT(*) FROM activity WHERE action = 'credential.revealed'
               AND actor = 'loot (API)'
               AND summary = 'Read the secret value of the password of \"zzsvc\" for \"zzdc01\" through the API'"
        )
        .await,
        2
    );

    // Adding and changing over the API need read-write, as everywhere. A
    // body that cannot be read is refused without repeating it.
    let token_entry = r#"{"kind":"token","system":"zzjira","secret":"Zz-api-canary"}"#;
    let denied = send(
        &router,
        api(&reader, "POST", rest.clone(), token_entry.into()),
    )
    .await;
    assert_eq!(denied.status(), StatusCode::FORBIDDEN);
    let denied = send(
        &router,
        api(&loot, "POST", rest.clone(), token_entry.into()),
    )
    .await;
    assert_eq!(denied.status(), StatusCode::FORBIDDEN);
    let misshapen = send(
        &router,
        api(
            &writer,
            "POST",
            rest.clone(),
            r#"{"kind":"token","system":"zzjira","secret":["Zz-array-canary"]}"#.into(),
        ),
    )
    .await;
    assert_eq!(misshapen.status(), StatusCode::BAD_REQUEST);
    assert!(!body_string(misshapen).await.contains("Zz-array-canary"));
    let created = send(
        &router,
        api(&writer, "POST", rest.clone(), token_entry.into()),
    )
    .await;
    assert_eq!(created.status(), StatusCode::CREATED);
    let text = body_string(created).await;
    assert!(!text.contains("Zz-api-canary"), "{text}");
    let made: serde_json::Value = serde_json::from_str(&text).unwrap();
    let jira = made["id"].as_i64().unwrap();
    let invalid = mcp(
        "update_credential",
        format!(r#"{{"engagement_id":{engagement},"credential_id":{jira},"status":"invalid"}}"#),
    );
    let refused = send(
        &router,
        api(&reader, "POST", "/mcp".into(), invalid.clone()),
    )
    .await;
    assert!(body_string(refused).await.contains("\"isError\":true"));
    let done = send(&router, api(&writer, "POST", "/mcp".into(), invalid)).await;
    let text = body_string(done).await;
    assert!(!text.contains("\"isError\":true"), "{text}");
    let changed = send(
        &router,
        api(
            &writer,
            "PATCH",
            format!("{rest}/{jira}"),
            r#"{"status":"changed"}"#.into(),
        ),
    )
    .await;
    assert_eq!(changed.status(), StatusCode::OK);
    assert_eq!(
        count("SELECT COUNT(*) FROM credentials WHERE system = 'zzjira' AND status = 'changed'")
            .await,
        1
    );

    // The full JSON export lists the entries without their secrets; nothing
    // written for the client names one. The Export page says so.
    let export = send(
        &router,
        get(
            &format!("/engagements/{engagement}/export.json"),
            Some(&admin),
        ),
    )
    .await;
    assert_eq!(export.status(), StatusCode::OK);
    let json = body_string(export).await;
    assert!(
        json.contains("\"credentials\"") && json.contains("zzsvc") && json.contains("zzjira"),
        "the JSON export lacks the credentials"
    );
    for secret in [SECRET, "Zz-api-canary", "sealed:v1"] {
        assert!(!json.contains(secret), "the JSON export holds {secret}");
    }
    for file in [
        "report.md",
        "sysreptor.json",
        "summary.md",
        "defenders.md",
        "defenders.csv",
    ] {
        let response = send(
            &router,
            get(&format!("/engagements/{engagement}/{file}"), Some(&admin)),
        )
        .await;
        assert_eq!(response.status(), StatusCode::OK, "{file}");
        let text = body_string(response).await;
        for own in ["zzsvc", "zzdc01", "zzjira", "zzshare", "zznote", SECRET] {
            assert!(!text.contains(own), "{file} names the stored {own}");
        }
    }
    let page = send(
        &router,
        get(&format!("/engagements/{engagement}/export"), Some(&admin)),
    )
    .await;
    assert!(
        body_string(page)
            .await
            .contains("without their secret values")
    );

    // A closed engagement is read-only, and a secret can still be read by
    // those who could before.
    sqlx::query("UPDATE engagements SET status = 'closed' WHERE id = ?")
        .bind(engagement)
        .execute(&pool)
        .await
        .unwrap();
    let (status, _) = call(&router, AddCredential::PATH, Some(&admin), &new(engagement)).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let (status, _) = call(
        &router,
        SetCredentialStatus::PATH,
        Some(&admin),
        &format!("id={engagement}&entry_id={entry}&status=invalid"),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let (status, _) = call(
        &router,
        DeleteCredential::PATH,
        Some(&admin),
        &reveal(engagement),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let closed = send(
        &router,
        api(&writer, "POST", rest.clone(), token_entry.into()),
    )
    .await;
    assert_eq!(closed.status(), StatusCode::BAD_REQUEST);
    let (status, text) = call(
        &router,
        RevealCredential::PATH,
        Some(&admin),
        &reveal(engagement),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{text}");
    assert!(text.contains(SECRET));
    assert_eq!(revealed().await, 2);
    let (status, _) = call(
        &router,
        RevealCredential::PATH,
        Some(&vera),
        &reveal(engagement),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let html = page_of(&admin).await;
    assert!(html.contains("Show secret") && !html.contains("Save status"));
    let given = send(&router, api(&loot, "GET", secret_of, String::new())).await;
    assert_eq!(given.status(), StatusCode::OK);
    sqlx::query("UPDATE engagements SET status = 'active' WHERE id = ?")
        .bind(engagement)
        .execute(&pool)
        .await
        .unwrap();

    // Removing: gone with its secret, nothing in the trash, and on record.
    let trash = count("SELECT COUNT(*) FROM deleted_items").await;
    let (status, _) = call(
        &router,
        DeleteCredential::PATH,
        Some(&vera),
        &reveal(engagement),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, text) = call(
        &router,
        DeleteCredential::PATH,
        Some(&admin),
        &reveal(engagement),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{text}");
    assert_eq!(
        count("SELECT COUNT(*) FROM credentials WHERE account = 'zzsvc'").await,
        0
    );
    assert_eq!(count("SELECT COUNT(*) FROM deleted_items").await, trash);
    assert_eq!(
        count(
            "SELECT COUNT(*) FROM activity WHERE action = 'credential.deleted'
               AND summary = 'Removed the password of \"zzsvc\" for \"zzdc01\" from the credentials, last Valid'"
        )
        .await,
        1
    );
    // No log entry of any kind ever held a secret.
    for secret in [SECRET, "Zz-api-canary", "Zz-array-canary", "Zz-over-rest"] {
        let (held,): (i64,) = sqlx::query_as(
            "SELECT COUNT(*) FROM activity WHERE instr(summary, ?1) OR instr(actor, ?1)",
        )
        .bind(secret)
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(held, 0, "the activity log holds {secret}");
    }

    // Deleting the engagement takes its credentials with it.
    sqlx::query("UPDATE engagements SET name = 'Gone' WHERE id = ?")
        .bind(engagement)
        .execute(&pool)
        .await
        .unwrap();
    assert_eq!(count("SELECT COUNT(*) FROM credentials").await, 1);
    let (status, text) = call(
        &router,
        rfwt_app::api::DeleteEngagement::PATH,
        Some(&admin),
        &format!("id={engagement}&confirm_name=Gone"),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{text}");
    assert_eq!(count("SELECT COUNT(*) FROM credentials").await, 0);
}

/// A local workspace with no account yet, as `rfwt-server local` starts it:
/// its own folder, an empty database and the first-run pages.
async fn start_unset(
    dir: &Path,
) -> (
    Router,
    SqlitePool,
    std::sync::Arc<rfwt_server::setup::Setup>,
) {
    use rfwt_server::workspace::{Mode, Workspace};
    let ws = Workspace::init(&dir.join("rfwt-data"), Mode::Hub, 3000).unwrap();
    let pool = rfwt_app::backend::connect_file(&ws.database_file())
        .await
        .unwrap();
    let app = AppState {
        pool: pool.clone(),
        files_dir: ws.files_dir(),
    };
    let setup = rfwt_server::setup::Setup::new(ws).unwrap();
    (
        rfwt_server::router_with_setup(options(), app, Some(setup.clone())),
        pool,
        setup,
    )
}

fn form_post(uri: &str, body: String) -> Request<Body> {
    Request::post(uri)
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body(Body::from(body))
        .unwrap()
}

async fn user_count(pool: &SqlitePool) -> i64 {
    let (n,): (i64,) = sqlx::query_as("SELECT COUNT(*) FROM users")
        .fetch_one(pool)
        .await
        .unwrap();
    n
}

#[tokio::test]
#[allow(clippy::await_holding_lock)] // each test has its own runtime; see SERIAL
async fn a_new_local_workspace_is_set_up_in_the_browser() {
    let _serial = serial();
    let dir = TempDir::new("setup");
    let (router, pool, setup) = start_unset(dir.path()).await;
    let code = setup.code();

    // Until an account exists, every page leads to the first-run page.
    for uri in ["/", "/login", "/engagements", "/api/v1/engagements"] {
        let r = send(&router, get(uri, None)).await;
        assert_eq!(r.status(), StatusCode::SEE_OTHER, "{uri}");
        assert_eq!(r.headers()[header::LOCATION], "/setup", "{uri}");
    }
    let r = send(&router, get("/setup", None)).await;
    assert_eq!(r.status(), StatusCode::OK);
    let csp = r.headers()[header::CONTENT_SECURITY_POLICY]
        .to_str()
        .unwrap()
        .to_owned();
    assert!(
        csp.contains("default-src 'none'") && !csp.contains("script"),
        "{csp}"
    );
    assert_eq!(r.headers()[header::CACHE_CONTROL], "no-store");
    let html = body_string(r).await;
    assert!(html.contains("Set up this RFWT"));
    assert!(html.contains("rfwt-data"), "says where the data is kept");
    // The code is never part of the page unless the visitor brought it.
    assert!(!html.contains(&code));

    let account = |code: &str, password: &str, repeat: &str| {
        form_post(
            "/setup/account",
            format!("code={code}&username={ADMIN}&password={password}&repeat={repeat}"),
        )
    };
    // Without the code shown where RFWT was started, nothing is created.
    let r = send(&router, account("AAAAA-AAAAA", PASSWORD, PASSWORD)).await;
    assert_eq!(r.status(), StatusCode::UNPROCESSABLE_ENTITY);
    assert!(body_string(r).await.contains("setup code is not right"));
    let r = send(&router, account("", PASSWORD, PASSWORD)).await;
    assert_eq!(r.status(), StatusCode::UNPROCESSABLE_ENTITY);
    let r = send(&router, account(&code, PASSWORD, "something-else-entirely")).await;
    assert_eq!(r.status(), StatusCode::UNPROCESSABLE_ENTITY);
    let r = send(&router, account(&code, "short", "short")).await;
    assert_eq!(r.status(), StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(user_count(&pool).await, 0);

    let r = send(&router, account(&code, PASSWORD, PASSWORD)).await;
    assert_eq!(r.status(), StatusCode::SEE_OTHER);
    assert_eq!(r.headers()[header::LOCATION], "/login");
    assert_eq!(user_count(&pool).await, 1);

    // Setup is over: its pages are closed, the code is worth nothing, and the
    // new account signs in.
    let r = send(&router, get("/setup", None)).await;
    assert_eq!(r.headers()[header::LOCATION], "/login");
    let r = send(
        &router,
        form_post(
            "/setup/account",
            format!("code={code}&username=second&password={PASSWORD}&repeat={PASSWORD}"),
        ),
    )
    .await;
    assert_eq!(r.headers()[header::LOCATION], "/login");
    assert_eq!(user_count(&pool).await, 1);
    assert_eq!(
        send(&router, get("/login", None)).await.status(),
        StatusCode::OK
    );
    sign_in(&router).await;

    // A local workspace keeps the server log too: where it starts, and the
    // account made on the first-run page. Refused attempts wrote nothing.
    let log: Vec<(String, String)> =
        sqlx::query_as("SELECT action, summary FROM server_log ORDER BY lseq")
            .fetch_all(&pool)
            .await
            .unwrap();
    assert_eq!(
        log.iter().map(|(a, _)| a.as_str()).collect::<Vec<_>>(),
        ["log.started", "account.created"]
    );
    assert!(log[1].1.contains(ADMIN) && !log[1].1.contains(PASSWORD));
}

#[tokio::test]
#[allow(clippy::await_holding_lock)] // each test has its own runtime; see SERIAL
async fn a_server_has_no_first_run_page() {
    let _serial = serial();
    let dir = TempDir::new("no-setup");
    let (router, pool, _) = start(dir.path()).await;
    let before = user_count(&pool).await;
    let r = send(&router, get("/setup", None)).await;
    assert!(!body_string(r).await.contains("Set up this RFWT"));
    let r = send(
        &router,
        form_post(
            "/setup/account",
            format!("code=&username=intruder&password={PASSWORD}&repeat={PASSWORD}"),
        ),
    )
    .await;
    assert!(!r.status().is_success() && !r.status().is_redirection());
    assert_eq!(user_count(&pool).await, before);
}

#[tokio::test]
#[allow(clippy::await_holding_lock)] // each test has its own runtime; see SERIAL
async fn a_handoff_file_opened_in_the_browser_becomes_a_field_copy() {
    use rfwt_app::backend::package::{KdfParams, Kind, collect};
    use rfwt_server::workspace::{Mode, Workspace};

    const PASS: &str = "offline handoff 1";
    const FAST: KdfParams = KdfParams {
        m_cost_kib: 8,
        t_cost: 1,
        p_cost: 1,
    };
    let _serial = serial();
    let hub_dir = TempDir::new("setup-hub");
    let field_dir = TempDir::new("setup-field");
    let (_, hub, engagement) = start(hub_dir.path()).await;
    sqlx::query(
        "INSERT INTO users (username, display_name, password_hash) VALUES ('tess', 'Tess', 'x')",
    )
    .execute(&hub)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO members (engagement_id, user_id, role)
         SELECT ?, id, 'pentester' FROM users WHERE username = 'tess'",
    )
    .bind(engagement)
    .execute(&hub)
    .await
    .unwrap();
    let issue = collect::make(
        &hub,
        &hub_dir.path().join("files"),
        engagement,
        Kind::Issue,
        PASS,
        FAST,
    )
    .await
    .unwrap();
    let pm_fingerprint = rfwt_app::backend::package::open(&issue.file, PASS)
        .unwrap()
        .manifest
        .signer
        .instance_id;

    let (router, pool, setup) = start_unset(field_dir.path()).await;
    let code = setup.code();
    let upload = |code: &str, passphrase: &str, file: &[u8]| {
        let (content_type, body) = multipart(&[("code", code), ("passphrase", passphrase)], file);
        Request::post("/setup/handoff")
            .header(header::CONTENT_TYPE, content_type)
            .body(Body::from(body))
            .unwrap()
    };
    let confirm = |fields: &str| form_post("/setup/handoff/confirm", fields.to_owned());

    // Refusals say why and import nothing.
    let r = send(&router, upload("AAAAA-AAAAA", PASS, &issue.file)).await;
    assert!(body_string(r).await.contains("setup code is not right"));
    let r = send(&router, upload(&code, "not the passphrase", &issue.file)).await;
    assert_eq!(r.status(), StatusCode::UNPROCESSABLE_ENTITY);
    assert!(body_string(r).await.contains("Wrong code or passphrase"));
    let r = send(&router, upload(&code, PASS, b"not a package at all")).await;
    assert_eq!(r.status(), StatusCode::UNPROCESSABLE_ENTITY);
    // Confirming with nothing opened leads back to the start.
    let r = send(
        &router,
        confirm(&format!(
            "code={code}&confirmed=yes&username=tess&password={PASSWORD}&repeat={PASSWORD}"
        )),
    )
    .await;
    assert!(
        body_string(r)
            .await
            .contains("Choose the handoff file again")
    );
    assert_eq!(user_count(&pool).await, 0);

    // The opened file shows who signed it and who may use it.
    let r = send(&router, upload(&code, PASS, &issue.file)).await;
    assert_eq!(r.status(), StatusCode::OK);
    let html = body_string(r).await;
    assert!(html.contains("Check the handoff"));
    assert!(
        html.contains(&pm_fingerprint[..4]),
        "shows the PM's fingerprint"
    );
    assert!(html.contains("<option value=\"tess\">"));
    assert_eq!(user_count(&pool).await, 0, "nothing is imported yet");

    // The fingerprint must be confirmed, and the password must be usable,
    // before anything is imported.
    let r = send(
        &router,
        confirm(&format!(
            "code={code}&username=tess&password={PASSWORD}&repeat={PASSWORD}"
        )),
    )
    .await;
    assert_eq!(r.status(), StatusCode::UNPROCESSABLE_ENTITY);
    let r = send(
        &router,
        confirm(&format!(
            "code={code}&confirmed=yes&username=tess&password=short&repeat=short"
        )),
    )
    .await;
    assert_eq!(r.status(), StatusCode::UNPROCESSABLE_ENTITY);
    let r = send(
        &router,
        confirm(&format!(
            "code=AAAAA-AAAAA&confirmed=yes&username=tess&password={PASSWORD}&repeat={PASSWORD}"
        )),
    )
    .await;
    assert_eq!(r.status(), StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(user_count(&pool).await, 0);

    let r = send(
        &router,
        confirm(&format!(
            "code={code}&confirmed=yes&username=tess&password={PASSWORD}&repeat={PASSWORD}"
        )),
    )
    .await;
    assert_eq!(r.status(), StatusCode::SEE_OTHER);
    assert_eq!(r.headers()[header::LOCATION], "/login");

    // The workspace is now tess's field copy of that engagement.
    let (managed_by,): (Option<String>,) =
        sqlx::query_as("SELECT managed_by FROM engagements LIMIT 1")
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(managed_by.as_deref(), Some(pm_fingerprint.as_str()));
    let (usable,): (i64,) = sqlx::query_as(
        "SELECT COUNT(*) FROM users WHERE username = 'tess' AND disabled = 0
         AND password_hash LIKE '$argon2%'",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(usable, 1);
    let ws = Workspace::load(&field_dir.path().join("rfwt-data")).unwrap();
    assert_eq!(ws.mode, Mode::Field);
    let r = send(&router, get("/setup", None)).await;
    assert_eq!(r.headers()[header::LOCATION], "/login");
    let r = send(
        &router,
        form_post(Login::PATH, format!("username=tess&password={PASSWORD}")),
    )
    .await;
    assert!(r.status().is_success() || r.status().is_redirection());
    assert!(
        r.headers().get_all(header::SET_COOKIE).iter().any(|c| c
            .to_str()
            .unwrap()
            .contains("Max-Age=")
            && !c.to_str().unwrap().contains("Max-Age=0")),
        "tess can sign in"
    );

    // A field copy has one person, who is not an administrator and so has
    // no Administration pages. The server log is written all the same, and
    // she cannot read it.
    let cookie = sign_in_as(&router, "tess").await;
    let log: Vec<(String, String, String)> =
        sqlx::query_as("SELECT actor, action, summary FROM server_log ORDER BY lseq")
            .fetch_all(&pool)
            .await
            .unwrap();
    let actions: Vec<&str> = log.iter().map(|(_, a, _)| a.as_str()).collect();
    assert_eq!(actions[0], "log.started");
    for expect in [
        "account.created",
        "account.enabled",
        "engagement.created",
        "account.password_set",
    ] {
        assert!(actions.contains(&expect), "{expect} is missing: {log:#?}");
    }
    assert_eq!(actions.last(), Some(&"account.password_set"));
    for (actor, _, summary) in &log {
        assert_eq!(actor, "RFWT");
        assert!(!summary.contains(PASSWORD) && !summary.contains(&code));
    }
    for uri in ["/admin/activity", "/admin/activity/csv"] {
        let r = send(&router, get(uri, Some(&cookie))).await;
        assert_eq!(r.status(), StatusCode::FORBIDDEN, "{uri}");
        assert!(!body_string(r).await.contains("account.created"));
    }
    let chain = rfwt_app::backend::server_log::verify(&pool).await.unwrap();
    assert_eq!(chain.problem, None);
}

/// Signs in and returns the session cookie.
async fn sign_in_as(router: &Router, username: &str) -> String {
    let r = send(
        router,
        form_post(
            Login::PATH,
            format!("username={username}&password={PASSWORD}"),
        ),
    )
    .await;
    r.headers()
        .get_all(header::SET_COOKIE)
        .iter()
        .map(|v| v.to_str().unwrap().to_owned())
        .find(|c| c.contains("Max-Age=") && !c.contains("Max-Age=0"))
        .unwrap_or_else(|| panic!("{username} could not sign in"))
        .split(';')
        .next()
        .unwrap()
        .to_owned()
}

#[tokio::test]
#[allow(clippy::await_holding_lock)] // each test has its own runtime; see SERIAL
async fn the_whole_handoff_needs_one_code_and_no_passphrase() {
    use rfwt_app::backend::package::{self, crypto::Mode, pairing};

    let _serial = serial();
    let hub_dir = TempDir::new("code-hub");
    let field_dir = TempDir::new("code-field");
    let (hub, hub_pool, engagement) = start(hub_dir.path()).await;
    let pm = sign_in(&hub).await;
    sqlx::query(
        "INSERT INTO users (username, display_name, password_hash) VALUES ('tess', 'Tess', 'x')",
    )
    .execute(&hub_pool)
    .await
    .unwrap();
    let (tess_id,): (i64,) = sqlx::query_as(
        "INSERT INTO members (engagement_id, user_id, role)
         SELECT ?, id, 'pentester' FROM users WHERE username = 'tess' RETURNING user_id",
    )
    .bind(engagement)
    .fetch_one(&hub_pool)
    .await
    .unwrap();
    let hub_post = |body: String| {
        Request::post(format!("/engagements/{engagement}/package"))
            .header(header::COOKIE, &pm)
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .body(Body::from(body))
            .unwrap()
    };

    // The Handoff page offers tess a handoff with a generated code.
    let page = send(
        &hub,
        get(&format!("/engagements/{engagement}/handoff"), Some(&pm)),
    )
    .await;
    let html = body_string(page).await;
    assert!(html.contains("Hand off to a pentester"));
    assert!(html.contains("Download handoff file"));

    // An update before any handoff is refused, and so is a made-up code.
    let r = send(&hub, hub_post(format!("user_id={tess_id}"))).await;
    assert!(
        r.headers()[header::LOCATION]
            .to_str()
            .unwrap()
            .ends_with("package=person")
    );
    let r = send(
        &hub,
        hub_post(format!("user_id={tess_id}&code=password123")),
    )
    .await;
    assert!(
        r.headers()[header::LOCATION]
            .to_str()
            .unwrap()
            .ends_with("package=code")
    );

    // 1. PM: one click, a file and a code.
    let code = pairing::new_code().unwrap();
    let r = send(&hub, hub_post(format!("user_id={tess_id}&code={code}"))).await;
    assert_eq!(r.status(), StatusCode::OK);
    let name = r.headers()[header::CONTENT_DISPOSITION]
        .to_str()
        .unwrap()
        .to_owned();
    assert!(
        name.contains("-handoff-") && name.contains("-tess."),
        "{name}"
    );
    let handoff = body_bytes(r).await;
    assert_eq!(package::crypto::mode(&handoff).unwrap(), Mode::Passphrase);

    // 2. Tess: the file and the code, then only a password. No fingerprint,
    //    no name to pick.
    let (field, field_pool, setup) = start_unset(field_dir.path()).await;
    let setup_code = setup.code();
    let typed = code.to_lowercase().replace('-', " ");
    let (content_type, body) =
        multipart(&[("code", &setup_code), ("passphrase", &typed)], &handoff);
    let r = send(
        &field,
        Request::post("/setup/handoff")
            .header(header::CONTENT_TYPE, content_type)
            .body(Body::from(body))
            .unwrap(),
    )
    .await;
    assert_eq!(r.status(), StatusCode::OK);
    let html = body_string(r).await;
    assert!(html.contains("The code matched"));
    assert!(
        !html.contains("fingerprint") && !html.contains("<select"),
        "{html}"
    );
    let r = send(
        &field,
        form_post(
            "/setup/handoff/confirm",
            format!("code={setup_code}&password={PASSWORD}&repeat={PASSWORD}"),
        ),
    )
    .await;
    assert_eq!(r.status(), StatusCode::SEE_OTHER);
    assert_eq!(r.headers()[header::LOCATION], "/login");
    let tess = sign_in_as(&field, "tess").await;
    let (field_engagement,): (i64,) = sqlx::query_as("SELECT id FROM engagements")
        .fetch_one(&field_pool)
        .await
        .unwrap();

    // 3. Tess, end of day: one click, nothing typed.
    sqlx::query(
        "INSERT INTO findings (engagement_id, title, severity, created_by)
         SELECT ?, 'Stored XSS in search', 'high', id FROM users WHERE username = 'tess'",
    )
    .bind(field_engagement)
    .execute(&field_pool)
    .await
    .unwrap();
    let page = send(
        &field,
        get(
            &format!("/engagements/{field_engagement}/handoff"),
            Some(&tess),
        ),
    )
    .await;
    let html = body_string(page).await;
    assert!(html.contains("Download my return"));
    // A passphrase is offered only as a folded-away alternative.
    assert!(html.contains("Use a passphrase instead"));
    assert!(!html.contains("name=\"passphrase\" type=\"password\" required"));
    let r = send(
        &field,
        Request::post(format!("/engagements/{field_engagement}/package"))
            .header(header::COOKIE, &tess)
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(r.status(), StatusCode::OK);
    let name = r.headers()[header::CONTENT_DISPOSITION]
        .to_str()
        .unwrap()
        .to_owned();
    assert!(
        name.contains("-return-") && name.contains("-tess."),
        "{name}"
    );
    let ret = body_bytes(r).await;
    assert_eq!(package::crypto::mode(&ret).unwrap(), Mode::Key);

    // 4. PM: drop the file. No passphrase, no fingerprint.
    let findings = || async {
        let (n,): (i64,) = sqlx::query_as("SELECT COUNT(*) FROM findings WHERE engagement_id = ?")
            .bind(engagement)
            .fetch_one(&hub_pool)
            .await
            .unwrap();
        n
    };
    let before = findings().await;
    let import = |router: &Router, id: i64, cookie: &str, file: &[u8]| {
        let (content_type, body) = multipart(&[], file);
        let request = Request::post(format!("/engagements/{id}/package/import"))
            .header(header::COOKIE, cookie)
            .header(header::CONTENT_TYPE, content_type)
            .body(Body::from(body))
            .unwrap();
        let router = router.clone();
        async move { router.oneshot(request).await.unwrap() }
    };
    let r = import(&hub, engagement, &pm, &ret).await;
    assert!(
        r.headers()[header::LOCATION]
            .to_str()
            .unwrap()
            .ends_with("import=ok"),
        "{:?}",
        r.headers()[header::LOCATION]
    );
    assert_eq!(findings().await, before + 1);
    // What came back waits for the PM, on the page the import lands on and
    // one click from the overview.
    let page = send(
        &hub,
        get(&format!("/engagements/{engagement}/handoff"), Some(&pm)),
    )
    .await;
    let html = body_string(page).await;
    assert!(html.contains("Waiting for your review (1)"), "review queue");
    assert!(html.contains("Stored XSS in search"));
    assert!(html.contains("drop the file anywhere in this box"));
    let page = send(&hub, get(&format!("/engagements/{engagement}"), Some(&pm))).await;
    assert!(body_string(page).await.contains("Import a return"));
    let page = send(
        &field,
        get(&format!("/engagements/{field_engagement}"), Some(&tess)),
    )
    .await;
    assert!(body_string(page).await.contains("Send to the PM"));
    // The return is of no use to the field copy that made it, or as a
    // handoff with a code.
    let r = import(&field, field_engagement, &tess, &ret).await;
    assert!(
        r.headers()[header::LOCATION]
            .to_str()
            .unwrap()
            .ends_with("import=not-for-this")
    );
    // A code-locked file without its code says what is missing.
    let r = import(&field, field_engagement, &tess, &handoff).await;
    assert!(
        r.headers()[header::LOCATION]
            .to_str()
            .unwrap()
            .ends_with("import=needs-passphrase")
    );

    // 5. PM: an update for tess, with nothing to type on either side.
    let page = send(
        &hub,
        get(&format!("/engagements/{engagement}/handoff"), Some(&pm)),
    )
    .await;
    assert!(body_string(page).await.contains("Download update for them"));
    let r = send(&hub, hub_post(format!("user_id={tess_id}"))).await;
    assert_eq!(r.status(), StatusCode::OK);
    let update = body_bytes(r).await;
    assert_eq!(package::crypto::mode(&update).unwrap(), Mode::Key);
    let r = import(&field, field_engagement, &tess, &update).await;
    assert!(
        r.headers()[header::LOCATION]
            .to_str()
            .unwrap()
            .ends_with("import=ok"),
        "{:?}",
        r.headers()[header::LOCATION]
    );

    // A return that carries an evidence file: the page the import lands on
    // offers a receipt for tess, which is an ordinary update for her.
    let (tess_field_id, finding): (i64, i64) =
        sqlx::query_as("SELECT created_by, id FROM findings WHERE title = 'Stored XSS in search'")
            .fetch_one(&field_pool)
            .await
            .unwrap();
    rfwt_app::backend::files::store_screenshot(
        &field_pool,
        &field_dir.path().join("rfwt-data").join("files"),
        field_engagement,
        rfwt_app::model::EvidenceOwner::Finding(finding),
        tess_field_id,
        "Payload fires",
        "xss.png",
        &png(),
    )
    .await
    .unwrap();
    let r = send(
        &field,
        Request::post(format!("/engagements/{field_engagement}/package"))
            .header(header::COOKIE, &tess)
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(r.status(), StatusCode::OK);
    let with_file = body_bytes(r).await;
    let r = import(&hub, engagement, &pm, &with_file).await;
    let to = r.headers()[header::LOCATION].to_str().unwrap().to_owned();
    assert!(
        to.ends_with(&format!("import=ok&receipt={tess_id}")),
        "{to}"
    );
    let html = body_string(send(&hub, get(&to, Some(&pm))).await).await;
    assert!(html.contains("Download receipt for"), "receipt offer");
    let r = send(&hub, hub_post(format!("user_id={tess_id}"))).await;
    assert_eq!(r.status(), StatusCode::OK);
    let receipt = body_bytes(r).await;
    let r = import(&field, field_engagement, &tess, &receipt).await;
    assert!(
        r.headers()[header::LOCATION]
            .to_str()
            .unwrap()
            .ends_with("import=ok"),
        "{:?}",
        r.headers()[header::LOCATION]
    );

    // 6. Last day: the final return locks the copy, but can be made again
    //    with every file if the PM's RFWT reports one missing. Nothing else
    //    can be sent from a locked copy.
    let field_post = |body: &'static str| {
        Request::post(format!("/engagements/{field_engagement}/package"))
            .header(header::COOKIE, &tess)
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .body(Body::from(body))
            .unwrap()
    };
    let r = send(&field, field_post("kind=final")).await;
    assert_eq!(r.status(), StatusCode::OK);
    let page = send(
        &field,
        get(
            &format!("/engagements/{field_engagement}/handoff"),
            Some(&tess),
        ),
    )
    .await;
    let html = body_string(page).await;
    assert!(html.contains("Download the final return again"));
    assert!(!html.contains("Download my return"));
    let r = send(&field, field_post("kind=final&all_files=yes")).await;
    assert_eq!(r.status(), StatusCode::OK);
    let again = body_bytes(r).await;
    assert_eq!(package::crypto::mode(&again).unwrap(), Mode::Key);
    let r = send(&field, field_post("")).await;
    assert_ne!(
        r.status(),
        StatusCode::OK,
        "a daily return from a locked copy"
    );

    // 7. Tess's laptop is lost before the PM imported that final return. The
    //    PM makes a new handoff file for her, which retires the old copy: its
    //    final return is refused with a message of its own and does not close
    //    the handoff.
    let new_code = pairing::new_code().unwrap();
    let r = send(&hub, hub_post(format!("user_id={tess_id}&code={new_code}"))).await;
    assert_eq!(r.status(), StatusCode::OK);
    let r = import(&hub, engagement, &pm, &again).await;
    let to = r.headers()[header::LOCATION].to_str().unwrap().to_owned();
    assert!(to.ends_with("import=retired"), "{to}");
    let html = body_string(send(&hub, get(&to, Some(&pm))).await).await;
    assert!(
        html.contains("comes from a field copy that was replaced"),
        "why it was refused"
    );
    assert!(
        html.contains("Their earlier copy is retired"),
        "the person's row says so"
    );
    let (state,): (Option<String>,) =
        sqlx::query_as("SELECT handoff_state FROM engagements WHERE id = ?")
            .bind(engagement)
            .fetch_one(&hub_pool)
            .await
            .unwrap();
    assert_ne!(state.as_deref(), Some("returned"));
}

// Large packages: taken to disk and sent in pieces -------------------------

/// What is in the folder where uploads and unpacked packages wait.
fn incoming(files_dir: &Path) -> Vec<String> {
    match std::fs::read_dir(files_dir.join("incoming")) {
        Ok(entries) => entries
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect(),
        Err(_) => Vec::new(),
    }
}

#[tokio::test]
#[allow(clippy::await_holding_lock)] // each test has its own runtime; see SERIAL
async fn packages_in_pieces_are_uploaded_to_disk_and_downloaded_as_a_stream() {
    use rfwt_app::backend::package::{self, KdfParams, Kind, collect, import, pairing};

    const FAST: KdfParams = KdfParams {
        m_cost_kib: 8,
        t_cost: 1,
        p_cost: 1,
    };
    let _serial = serial();
    let hub_dir = TempDir::new("pieces-hub");
    let field_dir = TempDir::new("pieces-field");
    let hub_files = hub_dir.path().join("files");
    let field_files = field_dir.path().join("files");
    let (hub, hub_pool, engagement) = start(hub_dir.path()).await;
    let pm = sign_in(&hub).await;
    sqlx::query(
        "INSERT INTO users (username, display_name, password_hash) VALUES ('tess', 'Tess', 'x')",
    )
    .execute(&hub_pool)
    .await
    .unwrap();
    let (tess_id,): (i64,) = sqlx::query_as(
        "INSERT INTO members (engagement_id, user_id, role)
         SELECT ?, id, 'pentester' FROM users WHERE username = 'tess' RETURNING user_id",
    )
    .bind(engagement)
    .fetch_one(&hub_pool)
    .await
    .unwrap();
    // Someone with an account here who is not on the engagement.
    let hash: (String,) = sqlx::query_as("SELECT password_hash FROM users WHERE username = ?")
        .bind(ADMIN)
        .fetch_one(&hub_pool)
        .await
        .unwrap();
    sqlx::query(
        "INSERT INTO users (username, display_name, password_hash) VALUES ('olaf', 'Olaf', ?)",
    )
    .bind(&hash.0)
    .execute(&hub_pool)
    .await
    .unwrap();
    let outsider = sign_in_as(&hub, "olaf").await;

    // A field copy made from a handoff with a code, holding a capture of
    // more than two pieces. Its return goes to a PM's RFWT that reads
    // pieces, so it is written in pieces.
    let code = pairing::new_code().unwrap();
    let handoff = collect::make_for(
        &hub_pool,
        &hub_files,
        engagement,
        Kind::Issue,
        collect::Lock::Handoff {
            code: &code,
            params: FAST,
            user_id: tess_id,
        },
    )
    .await
    .unwrap();
    let field = connect(&db_url(field_dir.path())).await.unwrap();
    let opened = package::open(&handoff.file, &code).unwrap();
    let copy = import::import_issue(&field, &field_files, &opened, "tess", false)
        .await
        .unwrap();
    let (finding,): (i64,) = sqlx::query_as(
        "INSERT INTO findings (engagement_id, title, severity, created_by)
         VALUES (?, 'Cleartext protocol', 'high', ?) RETURNING id",
    )
    .bind(copy.engagement_id)
    .bind(copy.user_id)
    .fetch_one(&field)
    .await
    .unwrap();
    let capture: Vec<u8> = (0..2 * 1024 * 1024 + 4321u32)
        .map(|i| i.wrapping_mul(2_654_435_761).to_be_bytes()[0])
        .collect();
    rfwt_app::backend::files::store_upload(
        &field,
        &field_files,
        copy.engagement_id,
        rfwt_app::model::EvidenceOwner::Finding(finding),
        copy.user_id,
        "Capture",
        "capture.pcap",
        &capture,
    )
    .await
    .unwrap();
    let ret = collect::make_for(
        &field,
        &field_files,
        copy.engagement_id,
        Kind::Return,
        collect::Lock::Manager,
    )
    .await
    .unwrap();
    assert_eq!(&ret.file[8..10], &[0, 3], "written in pieces");

    let upload = |cookie: Option<&str>, file: &[u8]| {
        let (content_type, body) = multipart(&[], file);
        let mut request = Request::post(format!("/engagements/{engagement}/package/import"))
            .header(header::CONTENT_TYPE, content_type);
        if let Some(cookie) = cookie {
            request = request.header(header::COOKIE, cookie);
        }
        request.body(Body::from(body)).unwrap()
    };
    let location = |r: Response<Body>| {
        let l = r.headers()[header::LOCATION].to_str().unwrap().to_owned();
        l.split_once('?').map(|(_, q)| q.to_owned()).unwrap_or(l)
    };
    let evidence = || async {
        let (n,): (i64,) = sqlx::query_as("SELECT COUNT(*) FROM evidence WHERE engagement_id = ?")
            .bind(engagement)
            .fetch_one(&hub_pool)
            .await
            .unwrap();
        n
    };
    // Everything in the files folder, the `incoming` folder included.
    let in_files = || std::fs::read_dir(&hub_files).map_or(0, |entries| entries.count());
    let files_before = in_files();
    let before = evidence().await;
    let untouched = |what: &str| {
        assert!(
            incoming(&hub_files).is_empty(),
            "{what}: something was written"
        );
        assert_eq!(in_files(), files_before, "{what}: the files folder changed");
    };

    // Nobody signed in, and someone who is not on the engagement: refused
    // before a byte of the file is taken, whatever its size.
    let r = send(&hub, upload(None, &ret.file)).await;
    assert_eq!(r.headers()[header::LOCATION], "/login");
    untouched("no session");
    let r = send(&hub, upload(Some(&outsider), &ret.file)).await;
    assert!(
        r.status() == StatusCode::FORBIDDEN || r.status() == StatusCode::NOT_FOUND,
        "{}",
        r.status()
    );
    untouched("not a member");

    // A request that says it is larger than the package limit is refused on
    // what it says, before anything is read.
    let mut too_large = upload(Some(&pm), &ret.file);
    too_large
        .headers_mut()
        .insert(header::CONTENT_LENGTH, (65u64 * 1024 * 1024 * 1024).into());
    assert_eq!(location(send(&hub, too_large).await), "import=too-large");
    untouched("too large");

    // Cut short on the way, and changed on the way: refused, and nothing of
    // the upload or of what was unpacked stays.
    let r = send(&hub, upload(Some(&pm), &ret.file[..ret.file.len() - 100])).await;
    assert_eq!(location(r), "import=tampered");
    untouched("cut short");
    let mut changed = ret.file.clone();
    let last = changed.len() - 30;
    changed[last] ^= 1;
    assert_eq!(
        location(send(&hub, upload(Some(&pm), &changed)).await),
        "import=tampered"
    );
    untouched("changed");
    assert_eq!(evidence().await, before);

    // The file as it was made: imported, with no code, no passphrase and no
    // fingerprint, and the capture is evidence on the PM's RFWT.
    let r = send(&hub, upload(Some(&pm), &ret.file)).await;
    assert_eq!(location(r), format!("import=ok&receipt={tess_id}"));
    assert_eq!(evidence().await, before + 1);
    let (stored,): (String,) = sqlx::query_as(
        "SELECT file_name FROM evidence WHERE engagement_id = ? AND title = 'Capture'",
    )
    .bind(engagement)
    .fetch_one(&hub_pool)
    .await
    .unwrap();
    assert_eq!(std::fs::read(hub_files.join(stored)).unwrap(), capture);
    assert!(incoming(&hub_files).is_empty(), "nothing temporary is left");
    assert_eq!(in_files(), files_before + 1);

    // The PM's update for tess is written in pieces too, and sent as a
    // stream whose length is known before the first byte.
    let r = send(
        &hub,
        Request::post(format!("/engagements/{engagement}/package"))
            .header(header::COOKIE, &pm)
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .body(Body::from(format!("user_id={tess_id}&all_files=1")))
            .unwrap(),
    )
    .await;
    assert_eq!(r.status(), StatusCode::OK);
    let said: u64 = r.headers()[header::CONTENT_LENGTH]
        .to_str()
        .unwrap()
        .parse()
        .unwrap();
    let update = body_bytes(r).await;
    assert_eq!(update.len() as u64, said);
    assert_eq!(&update[8..10], &[0, 3]);
    assert!(update.len() > capture.len(), "it carries the capture back");
    let mut conn = field.acquire().await.unwrap();
    let field_key = collect::signing_key(&mut conn).await.unwrap();
    drop(conn);
    let path = field_dir.path().join("update.rfwtpkg");
    std::fs::write(&path, &update).unwrap();
    let opened = package::open_file(&path, package::Unlock::Key(&field_key), &field_files).unwrap();
    assert!(
        opened
            .contents
            .files
            .values()
            .any(|f| f.len == capture.len() as u64)
    );
    import::apply(&field, &field_files, &opened, false)
        .await
        .unwrap();
    drop(opened);
    assert!(incoming(&field_files).is_empty());
}

#[tokio::test]
#[allow(clippy::await_holding_lock)] // each test has its own runtime; see SERIAL
async fn the_first_run_page_takes_a_file_only_after_the_setup_code() {
    use rfwt_app::backend::package::{KdfParams, Kind, collect};

    const PASS: &str = "offline handoff 1";
    const FAST: KdfParams = KdfParams {
        m_cost_kib: 8,
        t_cost: 1,
        p_cost: 1,
    };
    let _serial = serial();
    let hub_dir = TempDir::new("order-hub");
    let field_dir = TempDir::new("order-field");
    let hub = connect(&db_url(hub_dir.path())).await.unwrap();
    bootstrap_admin(&hub, ADMIN, PASSWORD.to_owned())
        .await
        .unwrap();
    let engagement = example::seed_example_for_first_admin(&hub)
        .await
        .unwrap()
        .unwrap();
    sqlx::query(
        "INSERT INTO users (username, display_name, password_hash) VALUES ('tess', 'Tess', 'x')",
    )
    .execute(&hub)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO members (engagement_id, user_id, role)
         SELECT ?, id, 'pentester' FROM users WHERE username = 'tess'",
    )
    .bind(engagement)
    .execute(&hub)
    .await
    .unwrap();
    let issue = collect::make(
        &hub,
        &hub_dir.path().join("files"),
        engagement,
        Kind::Issue,
        PASS,
        FAST,
    )
    .await
    .unwrap();

    let (router, pool, setup) = start_unset(field_dir.path()).await;
    let code = setup.code();
    // Nobody is signed in on this page: the setup code is what allows an
    // upload, so the file is taken only when the right code came before it.
    // The page's own form sends the code first. Here the file comes first.
    let boundary = "rfwt-test-boundary";
    let mut body = Vec::new();
    body.extend_from_slice(
        format!(
            "--{boundary}\r\nContent-Disposition: form-data; name=\"file\"; \
             filename=\"h.rfwtpkg\"\r\nContent-Type: application/octet-stream\r\n\r\n"
        )
        .as_bytes(),
    );
    body.extend_from_slice(&issue.file);
    for (name, value) in [("code", code.as_str()), ("passphrase", PASS)] {
        body.extend_from_slice(
            format!(
                "\r\n--{boundary}\r\nContent-Disposition: form-data; name=\"{name}\"\r\n\r\n{value}"
            )
            .as_bytes(),
        );
    }
    body.extend_from_slice(format!("\r\n--{boundary}--\r\n").as_bytes());
    let r = send(
        &router,
        Request::post("/setup/handoff")
            .header(
                header::CONTENT_TYPE,
                format!("multipart/form-data; boundary={boundary}"),
            )
            .body(Body::from(body))
            .unwrap(),
    )
    .await;
    assert_eq!(r.status(), StatusCode::UNPROCESSABLE_ENTITY);
    assert!(
        body_string(r).await.contains("Choose the handoff file"),
        "the file was not taken"
    );
    assert!(incoming(&field_dir.path().join("files")).is_empty());

    // In the page's order the same file opens, and waits for the person to
    // confirm; what it waits as is removed if the setup ends without it.
    let (content_type, body) = multipart(&[("code", &code), ("passphrase", PASS)], &issue.file);
    let r = send(
        &router,
        Request::post("/setup/handoff")
            .header(header::CONTENT_TYPE, content_type)
            .body(Body::from(body))
            .unwrap(),
    )
    .await;
    assert_eq!(r.status(), StatusCode::OK);
    assert_eq!(user_count(&pool).await, 0, "nothing is imported yet");
}

// Engagement menu and Handoff page ---------------------------------------

#[tokio::test]
#[allow(clippy::await_holding_lock)] // each test has its own runtime; see SERIAL
async fn the_menu_counts_what_waits_and_handoff_has_its_own_page() {
    use rfwt_app::attention_api::AttentionCounts;

    let _serial = serial();
    let dir = TempDir::new("attention");
    let (router, pool, engagement) = start(dir.path()).await;
    let pm = sign_in(&router).await;
    // Vera reads the engagement; Olga is not on it. Both sign in with the
    // administrator's password.
    for (name, member) in [("vera", true), ("olga", false)] {
        sqlx::query(
            "INSERT INTO users (username, display_name, password_hash)
             SELECT ?, ?, password_hash FROM users WHERE username = ?",
        )
        .bind(name)
        .bind(name)
        .bind(ADMIN)
        .execute(&pool)
        .await
        .unwrap();
        if member {
            sqlx::query(
                "INSERT INTO members (engagement_id, user_id, role)
                 SELECT ?, id, 'viewer' FROM users WHERE username = ?",
            )
            .bind(engagement)
            .bind(name)
            .execute(&pool)
            .await
            .unwrap();
        }
    }
    let vera = sign_in_as(&router, "vera").await;
    let olga = sign_in_as(&router, "olga").await;
    let counts = |cookie: Option<String>, id: i64| {
        let mut request = Request::post(AttentionCounts::PATH)
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .header(header::ACCEPT, "application/json");
        if let Some(cookie) = cookie {
            request = request.header(header::COOKIE, cookie);
        }
        let request = request.body(Body::from(format!("id={id}"))).unwrap();
        let router = router.clone();
        async move { router.oneshot(request).await.unwrap() }
    };
    let json = |r: Response<Body>| async {
        assert_eq!(r.status(), StatusCode::OK);
        serde_json::from_str::<serde_json::Value>(&body_string(r).await).unwrap()
    };

    // Nothing waits on a fresh engagement, and the menu shows no count.
    let none = json(counts(Some(pm.clone()), engagement).await).await;
    assert_eq!(
        none,
        serde_json::json!({"findings": 0, "unsorted": 0, "handoff": 0})
    );
    let page = send(
        &router,
        get(&format!("/engagements/{engagement}/handoff"), Some(&pm)),
    )
    .await;
    assert_eq!(page.status(), StatusCode::OK);
    let html = body_string(page).await;
    assert!(html.contains("Offline handoff") && html.contains("Import a return"));
    assert!(!html.contains(" waiting<"), "no count while nothing waits");
    // The menu has the four areas, with the pages that are being built.
    for area in ["Work", "Context", "Deliver", "Record"] {
        assert!(html.contains(&format!(">{area}<")), "{area}");
    }
    for entry in [
        "findings",
        "unsorted",
        "checklist",
        "oplog",
        "scope",
        "assets",
        "members",
        "handoff",
        "checks",
        "export",
        "cleanup",
        "activity",
        "timeline",
    ] {
        assert!(
            html.contains(&format!("href=\"/engagements/{engagement}/{entry}\"")),
            "{entry}"
        );
    }

    // A finding came back from a field copy, and one piece of evidence has
    // no finding or checklist item.
    sqlx::query("UPDATE engagements SET handoff_state = 'issued' WHERE id = ?")
        .bind(engagement)
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query(
        "INSERT INTO findings (engagement_id, title, severity, created_by, origin_instance)
         SELECT ?, 'Came back from the field', 'high', id, 'peer' FROM users WHERE username = ?",
    )
    .bind(engagement)
    .bind(ADMIN)
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO evidence (engagement_id, kind, title, sha256, created_by)
         SELECT ?, 'output', 'loose', 'x', id FROM users WHERE username = ?",
    )
    .bind(engagement)
    .bind(ADMIN)
    .execute(&pool)
    .await
    .unwrap();
    let some = json(counts(Some(pm.clone()), engagement).await).await;
    assert_eq!(
        some,
        serde_json::json!({"findings": 1, "unsorted": 1, "handoff": 1})
    );
    // The count beside Handoff is the length of the list on its page.
    let page = send(
        &router,
        get(&format!("/engagements/{engagement}/handoff"), Some(&pm)),
    )
    .await;
    let html = body_string(page).await;
    assert!(html.contains("Waiting for your review (1)"));
    assert_eq!(html.matches(", 1 waiting<").count(), 3, "{html}");

    // The Team page no longer holds the handoff box; it links to the page.
    let page = send(
        &router,
        get(&format!("/engagements/{engagement}/members"), Some(&pm)),
    )
    .await;
    let html = body_string(page).await;
    assert!(!html.contains("Offline handoff"));
    assert!(html.contains("Handoff page<"));

    // A viewer has nothing waiting, sees no handoff forms and no link.
    let viewer = json(counts(Some(vera.clone()), engagement).await).await;
    assert_eq!(
        viewer,
        serde_json::json!({"findings": 0, "unsorted": 0, "handoff": 0})
    );
    let page = send(
        &router,
        get(&format!("/engagements/{engagement}/handoff"), Some(&vera)),
    )
    .await;
    assert_eq!(page.status(), StatusCode::OK);
    let html = body_string(page).await;
    assert!(html.contains("Only a PM hands this engagement off"));
    assert!(!html.contains("Offline handoff") && !html.contains("id=\"import-file\""));
    let page = send(
        &router,
        get(&format!("/engagements/{engagement}/members"), Some(&vera)),
    )
    .await;
    assert!(!body_string(page).await.contains("Handoff page<"));

    // Membership decides: no session, not a member, no such engagement.
    assert_ne!(counts(None, engagement).await.status(), StatusCode::OK);
    let outsider = counts(Some(olga.clone()), engagement).await;
    assert_eq!(outsider.status(), StatusCode::NOT_FOUND);
    assert!(!body_string(outsider).await.contains("findings"));
    assert_eq!(
        counts(Some(pm.clone()), 9_999).await.status(),
        StatusCode::NOT_FOUND
    );
    let page = send(
        &router,
        get(&format!("/engagements/{engagement}/handoff"), Some(&olga)),
    )
    .await;
    assert_eq!(page.status(), StatusCode::NOT_FOUND);
}

/// The summary and the defenders' list: members download them, nobody else
/// does, each download is logged, and neither carries write-ups or notes.
#[tokio::test]
#[allow(clippy::await_holding_lock)] // each test has its own runtime; see SERIAL
async fn exports_for_an_audience_are_for_members_and_leave_internals_out() {
    let _serial = serial();
    let dir = TempDir::new("audience");
    let (router, pool, engagement) = start(dir.path()).await;
    // The administrator is not a member of this one.
    let (other,): (i64,) = sqlx::query_as(
        "INSERT INTO engagements (name, client, kind, starts_on, ends_on, status)
         VALUES ('Other', 'C', 'Web', '2026-01-01', '2026-01-31', 'active') RETURNING id",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    let (admin_id,): (i64,) = sqlx::query_as("SELECT id FROM users WHERE username = ?")
        .bind(ADMIN)
        .fetch_one(&pool)
        .await
        .unwrap();
    sqlx::query(
        "INSERT INTO findings (engagement_id, title, severity, target, description, review_note,
                               created_by)
         VALUES (?, 'Zzfinding title', 'critical', 'zztarget.example.test',
                 'zzinternal description', 'zzinternal review', ?)",
    )
    .bind(engagement)
    .bind(admin_id)
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO oplog_entries (engagement_id, at, operator, source, destination, tool,
                                    command, output, note)
         VALUES (?, '2026-02-03T04:05:06Z', 'zzoperator', '10.9.8.7', 'zzdest.example.test',
                 'zztool', '=zzcommand --run', 'zzinternal output', 'zzinternal note')",
    )
    .bind(engagement)
    .execute(&pool)
    .await
    .unwrap();

    const PATHS: [&str; 3] = ["summary.md", "defenders.md", "defenders.csv"];
    for path in PATHS {
        let r = send(
            &router,
            get(&format!("/engagements/{engagement}/{path}"), None),
        )
        .await;
        assert_eq!(
            r.status(),
            StatusCode::UNAUTHORIZED,
            "{path} without a session"
        );
    }
    let cookie = sign_in(&router).await;
    for path in PATHS {
        let r = send(
            &router,
            get(&format!("/engagements/{other}/{path}"), Some(&cookie)),
        )
        .await;
        assert_eq!(r.status(), StatusCode::NOT_FOUND, "{path} for a non-member");
        assert!(!body_string(r).await.contains("Other"));
    }

    let fetch = async |path: &str, content_type: &str| -> String {
        let r = send(
            &router,
            get(&format!("/engagements/{engagement}/{path}"), Some(&cookie)),
        )
        .await;
        assert_eq!(r.status(), StatusCode::OK, "{path}");
        let h = r.headers();
        assert_eq!(h[header::CONTENT_TYPE], content_type, "{path}");
        assert_eq!(h[header::CACHE_CONTROL], "private, no-store", "{path}");
        assert_eq!(h[header::X_CONTENT_TYPE_OPTIONS], "nosniff", "{path}");
        let disposition = h[header::CONTENT_DISPOSITION].to_str().unwrap();
        assert!(disposition.starts_with("attachment"), "{disposition}");
        assert!(
            disposition.contains(path.rsplit('.').next().unwrap()),
            "{disposition}"
        );
        body_string(r).await
    };

    let summary = fetch("summary.md", "text/markdown; charset=utf-8").await;
    assert!(summary.contains("summary of findings"), "{summary}");
    assert!(summary.contains(" in total."), "{summary}");
    assert!(summary.contains("| Risk accepted | 0 |"), "{summary}");
    assert!(
        summary.contains("| Critical | Zzfinding title | `zztarget.example.test` | Pending fix |"),
        "{summary}"
    );
    assert!(!summary.contains("zzinternal"), "{summary}");
    assert!(!summary.contains("zzcommand"), "{summary}");

    let defenders = fetch("defenders.md", "text/markdown; charset=utf-8").await;
    assert!(
        defenders.contains(
            "| 2026-02-03T04:05:06Z | 10.9.8.7 | zzdest.example.test | zztool | `=zzcommand --run` |"
        ),
        "{defenders}"
    );
    assert!(
        defenders.contains("| `zztarget.example.test` | Finding target |"),
        "{defenders}"
    );
    assert!(
        defenders.contains("| `zzdest.example.test` | Operation log |"),
        "{defenders}"
    );

    let csv = fetch("defenders.csv", "text/csv; charset=utf-8").await;
    assert!(
        csv.starts_with(
            "\u{feff}Record,Time (UTC),Source,Destination,Tool,Command,Known from,Tactic,Technique,Last seen (UTC),Entries\r\n"
        ),
        "{csv}"
    );
    // A command that starts like a formula is kept as text.
    assert!(
        csv.contains(
            "Action,2026-02-03T04:05:06Z,10.9.8.7,zzdest.example.test,zztool,'=zzcommand --run,Operation log,,,,\r\n"
        ),
        "{csv}"
    );
    assert!(
        csv.contains("Target,,,zztarget.example.test,,,Finding target,,,,\r\n"),
        "{csv}"
    );

    for text in [&defenders, &csv] {
        for internal in [
            "zzinternal",
            "zzoperator",
            "Zzfinding title",
            "password_hash",
            "argon2",
        ] {
            assert!(!text.contains(internal), "{internal} in:\n{text}");
        }
    }

    // Each download is in the activity log; the refused ones are not.
    let logged: Vec<(String, String)> = sqlx::query_as(
        "SELECT action, summary FROM activity WHERE engagement_id = ? AND action LIKE 'export.%'
         ORDER BY id",
    )
    .bind(engagement)
    .fetch_all(&pool)
    .await
    .unwrap();
    let actions: Vec<&str> = logged.iter().map(|(a, _)| a.as_str()).collect();
    assert_eq!(
        actions,
        ["export.summary", "export.defenders", "export.defenders"]
    );
    assert!(logged[2].1.contains("CSV"), "{}", logged[2].1);
    let (elsewhere,): (i64,) =
        sqlx::query_as("SELECT COUNT(*) FROM activity WHERE engagement_id = ?")
            .bind(other)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(elsewhere, 0);
}

/// Help is served from the binary to anyone signed in, and the Export page
/// offers every export to members.
#[tokio::test]
#[allow(clippy::await_holding_lock)] // each test has its own runtime; see SERIAL
async fn help_and_the_export_page_render() {
    let _serial = serial();
    let dir = TempDir::new("help");
    let (router, _pool, engagement) = start(dir.path()).await;

    let anonymous = send(&router, get("/help", None)).await;
    assert!(
        !body_string(anonymous).await.contains("The working loop"),
        "help is for signed-in users"
    );

    let cookie = sign_in(&router).await;
    let help = send(&router, get("/help", Some(&cookie))).await;
    assert_eq!(help.status(), StatusCode::OK);
    let html = body_string(help).await;
    for id in [
        "start", "loop", "menu", "capture", "handoff", "keys", "roles",
    ] {
        assert!(html.contains(&format!("id=\"{id}\"")), "section {id}");
        assert!(
            html.contains(&format!("href=\"#{id}\"")),
            "contents link to {id}"
        );
    }
    for text in [
        "The working loop",
        "Handing off without a shared server",
        "Include every file",
        "Go to Unsorted",
    ] {
        assert!(html.contains(text), "{text}");
    }
    // The account block links to it from every page.
    assert!(html.contains("href=\"/help\""));

    let page = send(
        &router,
        get(&format!("/engagements/{engagement}/export"), Some(&cookie)),
    )
    .await;
    assert_eq!(page.status(), StatusCode::OK);
    let html = body_string(page).await;
    for path in [
        "report.md",
        "export.json",
        "summary.md",
        "defenders.md",
        "defenders.csv",
    ] {
        assert!(
            html.contains(&format!("href=\"/engagements/{engagement}/{path}\"")),
            "{path}"
        );
    }
    assert!(
        html.contains("For the client&#x27;s defenders")
            || html.contains("For the client's defenders")
    );
}

// Finding preview and the sections of the finding page -------------------

/// Calls the preview server function the way the browser does.
async fn finding_preview(
    router: &Router,
    cookie: Option<&str>,
    engagement: i64,
    finding: i64,
) -> (StatusCode, String) {
    let mut request = Request::post(rfwt_app::finding_preview_api::GetFindingPreview::PATH)
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .header(header::ACCEPT, "application/json");
    if let Some(cookie) = cookie {
        request = request.header(header::COOKIE, cookie);
    }
    let response = send(
        router,
        request
            .body(Body::from(format!("id={engagement}&finding_id={finding}")))
            .unwrap(),
    )
    .await;
    let status = response.status();
    (status, body_string(response).await)
}

/// The preview beside the findings list is read by members only, and only
/// for a finding of the engagement it is asked on.
#[tokio::test]
#[allow(clippy::await_holding_lock)] // each test has its own runtime; see SERIAL
async fn finding_preview_needs_membership_and_the_right_engagement() {
    let _serial = serial();
    let dir = TempDir::new("preview");
    let (router, pool, engagement) = start(dir.path()).await;
    let (admin_id,): (i64,) = sqlx::query_as("SELECT id FROM users LIMIT 1")
        .fetch_one(&pool)
        .await
        .unwrap();
    // A finding with a long description and one piece of text evidence that
    // has a redacted copy.
    let long = format!("zzfirst line\n{}zzlast line", "filler line\n".repeat(200));
    let (own,): (i64,) = sqlx::query_as(
        "INSERT INTO findings (engagement_id, title, severity, target, description, created_by)
         VALUES (?, 'zzpreview-own', 'high', 'host.example', ?, ?) RETURNING id",
    )
    .bind(engagement)
    .bind(&long)
    .bind(admin_id)
    .fetch_one(&pool)
    .await
    .unwrap();
    let (evidence,): (i64,) = sqlx::query_as(
        "INSERT INTO evidence (engagement_id, kind, title, body, body2, sha256, created_by)
         VALUES (?, 'output', 'zzevidence', 'password=zzsecret', '', 'aa', ?) RETURNING id",
    )
    .bind(engagement)
    .bind(admin_id)
    .fetch_one(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO evidence_links (evidence_id, finding_id, created_by) VALUES (?, ?, ?)",
    )
    .bind(evidence)
    .bind(own)
    .bind(admin_id)
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO evidence_redactions
             (evidence_id, body, body2, original_sha256, redacted_sha256, spans, created_by)
         VALUES (?, 'password=[redacted]', '', 'aa', 'bb', '[]', ?)",
    )
    .bind(evidence)
    .bind(admin_id)
    .execute(&pool)
    .await
    .unwrap();
    // The administrator is not a member of this one.
    let (other,): (i64,) = sqlx::query_as(
        "INSERT INTO engagements (name, client, kind, starts_on, ends_on, status)
         VALUES ('Other', 'C', 'Web', '2026-01-01', '2026-01-31', 'active') RETURNING id",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    let (foreign,): (i64,) = sqlx::query_as(
        "INSERT INTO findings (engagement_id, title, severity, created_by)
         VALUES (?, 'zzpreview-other', 'high', ?) RETURNING id",
    )
    .bind(other)
    .bind(admin_id)
    .fetch_one(&pool)
    .await
    .unwrap();

    // Not signed in: nothing.
    let (status, text) = finding_preview(&router, None, engagement, own).await;
    assert!(!status.is_success(), "{status}");
    assert!(!text.contains("zzpreview-own"), "{text}");

    let cookie = sign_in(&router).await;
    let (status, text) = finding_preview(&router, Some(&cookie), engagement, own).await;
    assert_eq!(status, StatusCode::OK, "{text}");
    let preview: serde_json::Value = serde_json::from_str(&text).unwrap();
    assert_eq!(preview["title"], "zzpreview-own");
    assert_eq!(preview["target"], "host.example");
    assert_eq!(preview["evidence_count"], 1);
    // Only the first lines of the description are sent.
    assert!(text.contains("zzfirst line") && !text.contains("zzlast line"));
    assert_eq!(preview["description_cut"], true);
    // The evidence text is the redacted copy.
    assert_eq!(preview["first_evidence"]["text"], "password=[redacted]");
    assert!(!text.contains("zzsecret"), "{text}");

    // A finding of another engagement is not found, whichever engagement is
    // named: the one the user is on, or the one the finding is on.
    for e in [engagement, other] {
        let (status, text) = finding_preview(&router, Some(&cookie), e, foreign).await;
        assert!(!status.is_success(), "{status}");
        assert!(!text.contains("zzpreview-other"), "{text}");
    }

    // The list page opened with `?preview=` arrives with the preview in it,
    // and without it has no preview pane.
    let page = send(
        &router,
        get(
            &format!("/engagements/{engagement}/findings?preview={own}"),
            Some(&cookie),
        ),
    )
    .await;
    assert_eq!(page.status(), StatusCode::OK);
    let html = body_string(page).await;
    assert!(
        html.contains(r#"aria-label="Finding preview""#),
        "preview pane"
    );
    assert!(html.contains("Open finding") && html.contains("password=[redacted]"));
    assert!(!html.contains("zzsecret") && !html.contains("zzlast line"));
    let page = send(
        &router,
        get(
            &format!("/engagements/{engagement}/findings"),
            Some(&cookie),
        ),
    )
    .await;
    let html = body_string(page).await;
    assert!(html.contains("zzpreview-own"));
    assert!(!html.contains(r#"aria-label="Finding preview""#));
}

/// The opening tag that carries `attribute`, whatever order its attributes
/// are written in.
fn opening_tag<'a>(html: &'a str, attribute: &str) -> &'a str {
    let at = html
        .find(attribute)
        .unwrap_or_else(|| panic!("no element with {attribute}"));
    let start = html[..at].rfind('<').unwrap();
    let end = at + html[at..].find('>').unwrap();
    &html[start..=end]
}

/// The finding page has four sections; the address says which one shows, and
/// every section is in the page whichever one that is.
#[tokio::test]
#[allow(clippy::await_holding_lock)] // each test has its own runtime; see SERIAL
async fn every_section_of_the_finding_page_renders() {
    let _serial = serial();
    let dir = TempDir::new("sections");
    let (router, pool, engagement) = start(dir.path()).await;
    let cookie = sign_in(&router).await;
    let (finding, title): (i64, String) = sqlx::query_as(
        "SELECT f.id, f.title FROM findings f
         WHERE f.engagement_id = ? AND EXISTS (SELECT 1 FROM evidence_links l WHERE l.finding_id = f.id)
         ORDER BY f.id LIMIT 1",
    )
    .bind(engagement)
    .fetch_one(&pool)
    .await
    .unwrap();
    let sections = ["writeup", "evidence", "review", "history"];
    let page = format!("/engagements/{engagement}/findings/{finding}");
    for (address, shown) in [
        (page.clone(), "writeup"),
        (format!("{page}?tab=writeup"), "writeup"),
        (format!("{page}?tab=evidence"), "evidence"),
        (format!("{page}?tab=review"), "review"),
        (format!("{page}?tab=history"), "history"),
        // An unknown section is the write-up; back from an upload it is the evidence.
        (format!("{page}?tab=nonsense"), "writeup"),
        (format!("{page}?upload=ok"), "evidence"),
    ] {
        let response = send(&router, get(&address, Some(&cookie))).await;
        assert_eq!(response.status(), StatusCode::OK, "{address}");
        let html = body_string(response).await;
        assert!(html.contains(&title), "{address}: title");
        assert!(
            html.contains(r#"aria-label="Finding sections""#),
            "{address}: section bar"
        );
        for section in sections {
            let tag = opening_tag(&html, &format!(r#"id="section-{section}""#));
            assert_eq!(
                tag.contains(" hidden"),
                section != shown,
                "{address}: {section} is {tag}"
            );
        }
        // The links of the bar, and what each section holds.
        for href in [
            format!(r#"href="{page}""#),
            format!(r#"href="{page}?tab=evidence""#),
            format!(r#"href="{page}?tab=review""#),
            format!(r#"href="{page}?tab=history""#),
        ] {
            assert!(html.contains(&href), "{address}: {href}");
        }
        for text in [
            "Description",
            "Risk score",
            "Add evidence",
            "Save fix status",
            "Reported by",
            "Delete finding",
        ] {
            assert!(html.contains(text), "{address}: {text}");
        }
    }
}

/// `POST /capture`, the capture box's file upload: contributors only, the
/// same limits and type rules as `/upload`, and with no finding the file
/// waits in Unsorted, an evidence row with no link.
#[tokio::test]
#[allow(clippy::await_holding_lock)] // each test has its own runtime; see SERIAL
async fn captured_files_land_unsorted_for_contributors_only() {
    use rfwt_app::backend::{auth::hash_password, files::max_attachment_bytes};

    let _serial = serial();
    let dir = TempDir::new("capture");
    let (router, pool, engagement) = start(dir.path()).await;
    let admin = sign_in(&router).await;
    let capture = |cookie: Option<&str>, fields: &[(&str, &str)], file: &[u8]| {
        let (content_type, body) = multipart(fields, file);
        let mut request = Request::post("/capture").header(header::CONTENT_TYPE, content_type);
        if let Some(cookie) = cookie {
            request = request.header(header::COOKIE, cookie);
        }
        request.body(Body::from(body)).unwrap()
    };
    let eid = engagement.to_string();
    let count = async |sql: &'static str| -> i64 {
        sqlx::query_as::<_, (i64,)>(sql)
            .fetch_one(&pool)
            .await
            .unwrap()
            .0
    };
    let seeded = count("SELECT COUNT(*) FROM evidence").await;

    // Signed out: refused, nothing stored.
    let anonymous = send(&router, capture(None, &[("id", &eid)], &png())).await;
    assert_eq!(anonymous.status(), StatusCode::UNAUTHORIZED);

    // No finding: the file lands unsorted, titled after the file.
    let r = send(
        &router,
        capture(Some(&admin), &[("id", &eid), ("title", "")], &png()),
    )
    .await;
    assert_eq!(r.status(), StatusCode::OK);
    let saved: serde_json::Value = serde_json::from_str(&body_string(r).await).unwrap();
    assert_eq!(saved["kind"], "screenshot");
    assert_eq!(saved["reused"], false);
    assert_eq!(saved["place"], "Unsorted");
    let evidence = saved["evidence_id"].as_i64().unwrap();
    let (title, kind, mime, links): (String, String, String, i64) = sqlx::query_as(
        "SELECT title, kind, mime,
                (SELECT COUNT(*) FROM evidence_links l WHERE l.evidence_id = v.id)
         FROM evidence v WHERE id = ? AND engagement_id = ?",
    )
    .bind(evidence)
    .bind(engagement)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(
        (title.as_str(), kind.as_str(), mime.as_str(), links),
        ("shot.png", "screenshot", "image/png", 0)
    );
    let file = send(&router, get(&format!("/files/{evidence}"), Some(&admin))).await;
    assert_eq!(file.status(), StatusCode::OK);
    assert_eq!(body_bytes(file).await, png());
    let (logged,): (String,) = sqlx::query_as(
        "SELECT summary FROM activity WHERE engagement_id = ? AND action = 'evidence.added'
         ORDER BY id DESC LIMIT 1",
    )
    .bind(engagement)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(
        logged.starts_with("Captured Screenshot evidence \"shot.png\" on the Unsorted list"),
        "{logged}"
    );
    // The Unsorted page lists it.
    let page = send(
        &router,
        get(&format!("/engagements/{engagement}/unsorted"), Some(&admin)),
    )
    .await;
    assert_eq!(page.status(), StatusCode::OK);
    let html = body_string(page).await;
    assert!(html.contains("shot.png"), "the item is listed");
    assert!(html.contains("Attach to a finding\u{2026}"));

    // The same file again is not stored twice.
    let r = send(
        &router,
        capture(Some(&admin), &[("id", &eid), ("title", "Again")], &png()),
    )
    .await;
    let again: serde_json::Value = serde_json::from_str(&body_string(r).await).unwrap();
    assert_eq!(again["reused"], true);
    assert_eq!(again["evidence_id"], evidence);
    assert_eq!(count("SELECT COUNT(*) FROM evidence").await, seeded + 1);

    // Markup is never an image: stored as a file, only offered as a download.
    let r = send(
        &router,
        capture(
            Some(&admin),
            &[("id", &eid), ("title", "Page")],
            b"<html><script>alert(1)</script>",
        ),
    )
    .await;
    let page: serde_json::Value = serde_json::from_str(&body_string(r).await).unwrap();
    assert_eq!(page["kind"], "file");
    let shown = send(
        &router,
        get(&format!("/files/{}", page["evidence_id"]), Some(&admin)),
    )
    .await;
    assert_eq!(
        shown.headers()[header::CONTENT_TYPE],
        "application/octet-stream"
    );
    assert!(
        shown.headers()[header::CONTENT_DISPOSITION]
            .to_str()
            .unwrap()
            .starts_with("attachment")
    );

    // With a finding of this engagement it is attached at once.
    let (finding,): (i64,) =
        sqlx::query_as("SELECT id FROM findings WHERE engagement_id = ? ORDER BY id LIMIT 1")
            .bind(engagement)
            .fetch_one(&pool)
            .await
            .unwrap();
    let mut other_png = png();
    other_png.extend_from_slice(b"on a finding");
    let r = send(
        &router,
        capture(
            Some(&admin),
            &[
                ("id", &eid),
                ("title", "On a finding"),
                ("finding_id", &finding.to_string()),
            ],
            &other_png,
        ),
    )
    .await;
    assert_eq!(r.status(), StatusCode::OK);
    let attached: serde_json::Value = serde_json::from_str(&body_string(r).await).unwrap();
    assert_eq!(attached["place"]["Finding"]["id"], finding);
    let (links,): (i64,) = sqlx::query_as(
        "SELECT COUNT(*) FROM evidence_links WHERE evidence_id = ? AND finding_id = ?",
    )
    .bind(attached["evidence_id"].as_i64().unwrap())
    .bind(finding)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(links, 1);
    let stored = count("SELECT COUNT(*) FROM evidence").await;

    // Ids from the client are never trusted: a finding of another engagement,
    // or an engagement the user is not on, is not found.
    let (other,): (i64,) = sqlx::query_as(
        "INSERT INTO engagements (name, client, kind, starts_on, ends_on, status)
         VALUES ('Other', 'C', 'K', '2026-01-01', '2026-01-02', 'active') RETURNING id",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    let (foreign_finding,): (i64,) = sqlx::query_as(
        "INSERT INTO findings (engagement_id, title, severity, created_by)
         VALUES (?, 'Elsewhere', 'low', 1) RETURNING id",
    )
    .bind(other)
    .fetch_one(&pool)
    .await
    .unwrap();
    let mut third = png();
    third.extend_from_slice(b"third");
    for fields in [
        vec![
            ("id", eid.clone()),
            ("finding_id", foreign_finding.to_string()),
        ],
        vec![("id", other.to_string())],
        vec![
            ("id", other.to_string()),
            ("finding_id", foreign_finding.to_string()),
        ],
    ] {
        let fields: Vec<(&str, &str)> = fields.iter().map(|(k, v)| (*k, v.as_str())).collect();
        let r = send(&router, capture(Some(&admin), &fields, &third)).await;
        assert_eq!(r.status(), StatusCode::NOT_FOUND, "{fields:?}");
    }
    // Malformed requests.
    for fields in [
        vec![("title", "No engagement")],
        vec![("id", eid.as_str()), ("finding_id", "1 OR 1=1")],
    ] {
        let r = send(&router, capture(Some(&admin), &fields, &third)).await;
        assert_eq!(r.status(), StatusCode::BAD_REQUEST, "{fields:?}");
    }
    let empty = send(&router, capture(Some(&admin), &[("id", &eid)], b"")).await;
    assert_eq!(empty.status(), StatusCode::BAD_REQUEST);
    assert!(body_string(empty).await.contains("Choose a file"));

    // Limits: an image over the screenshot limit is kept as a plain file,
    // and a body over the attachment limit is refused.
    let mut big_image = png();
    big_image.resize(10 * 1024 * 1024 + 1, 0);
    let r = send(&router, capture(Some(&admin), &[("id", &eid)], &big_image)).await;
    assert_eq!(r.status(), StatusCode::OK);
    let big: serde_json::Value = serde_json::from_str(&body_string(r).await).unwrap();
    assert_eq!(big["kind"], "file");
    drop(big_image);
    let too_big = vec![0u8; max_attachment_bytes() + 128 * 1024];
    let r = send(&router, capture(Some(&admin), &[("id", &eid)], &too_big)).await;
    assert_eq!(r.status(), StatusCode::PAYLOAD_TOO_LARGE);
    drop(too_big);
    assert_eq!(count("SELECT COUNT(*) FROM evidence").await, stored + 1);

    // Roles: a viewer is refused, a pentester captures.
    let hash = hash_password(PASSWORD.to_owned()).await.unwrap();
    for (username, role) in [("vera", "viewer"), ("tess", "pentester")] {
        let (user,): (i64,) = sqlx::query_as(
            "INSERT INTO users (username, display_name, password_hash) VALUES (?, ?, ?)
             RETURNING id",
        )
        .bind(username)
        .bind(username)
        .bind(&hash)
        .fetch_one(&pool)
        .await
        .unwrap();
        sqlx::query("INSERT INTO members (engagement_id, user_id, role) VALUES (?, ?, ?)")
            .bind(engagement)
            .bind(user)
            .bind(role)
            .execute(&pool)
            .await
            .unwrap();
    }
    let vera = sign_in_as(&router, "vera").await;
    let tess = sign_in_as(&router, "tess").await;
    let r = send(&router, capture(Some(&vera), &[("id", &eid)], &third)).await;
    assert_eq!(r.status(), StatusCode::FORBIDDEN);
    assert_eq!(count("SELECT COUNT(*) FROM evidence").await, stored + 1);
    let r = send(&router, capture(Some(&tess), &[("id", &eid)], &third)).await;
    assert_eq!(r.status(), StatusCode::OK);
    assert_eq!(count("SELECT COUNT(*) FROM evidence").await, stored + 2);
    // A viewer reads the list but gets no controls.
    let page = send(
        &router,
        get(&format!("/engagements/{engagement}/unsorted"), Some(&vera)),
    )
    .await;
    let html = body_string(page).await;
    assert!(html.contains("shot.png"));
    assert!(!html.contains("Attach to a finding\u{2026}"));

    // A field copy locked by its final return takes nothing more, and
    // neither does a closed engagement.
    let mut fourth = png();
    fourth.extend_from_slice(b"fourth");
    sqlx::query(
        "UPDATE engagements SET managed_by = 'hub', handoff_state = 'returned' WHERE id = ?",
    )
    .bind(engagement)
    .execute(&pool)
    .await
    .unwrap();
    let r = send(&router, capture(Some(&tess), &[("id", &eid)], &fourth)).await;
    assert_eq!(r.status(), StatusCode::BAD_REQUEST);
    assert!(body_string(r).await.contains("final return"));
    sqlx::query(
        "UPDATE engagements SET managed_by = NULL, handoff_state = NULL, status = 'closed'
         WHERE id = ?",
    )
    .bind(engagement)
    .execute(&pool)
    .await
    .unwrap();
    let r = send(&router, capture(Some(&tess), &[("id", &eid)], &fourth)).await;
    assert_eq!(r.status(), StatusCode::BAD_REQUEST);
    assert!(body_string(r).await.contains("closed"));
    assert_eq!(count("SELECT COUNT(*) FROM evidence").await, stored + 2);
}

// Checks, time line and saved views ------------------------------------------

/// Posts a server function as a form and returns the status and the body.
async fn call(
    router: &Router,
    path: &str,
    cookie: Option<&str>,
    body: &str,
) -> (StatusCode, String) {
    let mut request = Request::post(path)
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .header(header::ACCEPT, "application/json");
    if let Some(cookie) = cookie {
        request = request.header(header::COOKIE, cookie);
    }
    let response = send(router, request.body(Body::from(body.to_owned())).unwrap()).await;
    let status = response.status();
    (status, body_string(response).await)
}

/// The Checks page and the time line render for a member with what the
/// engagement holds, and are "not found" for someone who is not a member,
/// as pages and as server functions.
#[tokio::test]
#[allow(clippy::await_holding_lock)] // each test has its own runtime; see SERIAL
async fn checks_and_time_line_are_for_members_only() {
    use rfwt_app::{
        checks_api::GetChecks,
        timeline_api::{
            GetAttackViews, GetTimeline, GetTimelineOptions, ListActivityFiltered,
            ListActivityPeople,
        },
    };
    let _serial = serial();
    let dir = TempDir::new("checks-timeline");
    let (router, pool, engagement) = start(dir.path()).await;
    // The administrator is not a member of this one.
    let (other,): (i64,) = sqlx::query_as(
        "INSERT INTO engagements (name, client, kind, starts_on, ends_on, status)
         VALUES ('Other', 'C', 'Web', '2026-01-01', '2026-01-31', 'active') RETURNING id",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    for e in [engagement, other] {
        sqlx::query(
            "INSERT INTO findings (engagement_id, title, severity, target, created_by)
             VALUES (?1, 'zzcheck no proof ' || ?1, 'high', 'zz.example', 1)",
        )
        .bind(e)
        .execute(&pool)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO oplog_entries (engagement_id, at, operator, destination, command)
             VALUES (?1, '2026-01-05T09:00:00Z', 'Zed', 'zz.example', 'zztimeline-cmd-' || ?1)",
        )
        .bind(e)
        .execute(&pool)
        .await
        .unwrap();
    }
    let (other_asset,): (i64,) = sqlx::query_as(
        "INSERT INTO assets (engagement_id, name, kind, addresses, added_by)
         VALUES (?, 'Elsewhere', 'host', 'zz.example', 'op') RETURNING id",
    )
    .bind(other)
    .fetch_one(&pool)
    .await
    .unwrap();
    let cookie = sign_in(&router).await;
    let own = format!("zzcheck no proof {engagement}");
    let foreign = format!("zzcheck no proof {other}");

    // The pages, for a member.
    let page = send(
        &router,
        get(&format!("/engagements/{engagement}/checks"), Some(&cookie)),
    )
    .await;
    assert_eq!(page.status(), StatusCode::OK);
    let html = body_string(page).await;
    for text in [
        "Checks",
        "Findings without evidence",
        "Possible duplicates",
        own.as_str(),
    ] {
        assert!(html.contains(text), "the Checks page lacks {text:?}");
    }
    assert!(!html.contains(&foreign));

    let page = send(
        &router,
        get(
            &format!("/engagements/{engagement}/timeline"),
            Some(&cookie),
        ),
    )
    .await;
    assert_eq!(page.status(), StatusCode::OK);
    let html = body_string(page).await;
    let own_cmd = format!("zztimeline-cmd-{engagement}");
    for text in ["Time line", "Saved views", "Load older", own_cmd.as_str()] {
        // "Load older" only shows past one page, which the example has not.
        if text == "Load older" {
            assert!(
                !html.contains(text),
                "one page needs no link to older entries"
            );
        } else {
            assert!(html.contains(text), "the time line lacks {text:?}");
        }
    }
    assert!(!html.contains(&format!("zztimeline-cmd-{other}")));
    // Filters come from the address and are applied on the server.
    let filtered =
        format!("/engagements/{engagement}/timeline?kind=evidence&person=Zed&from=2026-01-01");
    let page = send(&router, get(&filtered, Some(&cookie))).await;
    assert_eq!(page.status(), StatusCode::OK);
    assert!(!body_string(page).await.contains(&own_cmd));
    // The two other views of the time line: by technique, and the path
    // through the assets. Both are drawn on the server from the address.
    sqlx::query(
        "INSERT INTO assets (engagement_id, name, kind, addresses, added_by)
         VALUES (?, 'Zzpath host', 'host', 'zz.example', 'op')",
    )
    .bind(engagement)
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO oplog_techniques (oplog_id, technique)
         SELECT id, 'T1595' FROM oplog_entries WHERE command = ?",
    )
    .bind(&own_cmd)
    .execute(&pool)
    .await
    .unwrap();
    let by_technique = format!("/engagements/{engagement}/timeline?view=technique");
    let page = send(&router, get(&by_technique, Some(&cookie))).await;
    assert_eq!(page.status(), StatusCode::OK);
    let html = body_string(page).await;
    for text in [
        "By technique",
        "Attack path",
        "Reconnaissance",
        "T1595",
        "Active Scanning",
        own_cmd.as_str(),
    ] {
        assert!(html.contains(text), "the technique view lacks {text:?}");
    }
    assert!(!html.contains(&format!("zztimeline-cmd-{other}")));
    let path_view = format!("/engagements/{engagement}/timeline?view=path");
    let page = send(&router, get(&path_view, Some(&cookie))).await;
    assert_eq!(page.status(), StatusCode::OK);
    let html = body_string(page).await;
    for text in [
        "Zzpath host",
        "First touch known from",
        "its destination names the asset",
        "RFWT does not record that one asset was used to reach another",
        own_cmd.as_str(),
    ] {
        assert!(html.contains(text), "the path view lacks {text:?}");
    }
    assert!(!html.contains(&format!("zztimeline-cmd-{other}")) && !html.contains("Elsewhere"));
    // The pages that got the filter bar still render, filtered from the address.
    for path in [
        "oplog?person=Zed&from=2026-01-05&to=2026-01-05",
        "activity?show=Findings&from=2026-01-01",
    ] {
        let page = send(
            &router,
            get(&format!("/engagements/{engagement}/{path}"), Some(&cookie)),
        )
        .await;
        assert_eq!(page.status(), StatusCode::OK, "{path}");
        let html = body_string(page).await;
        assert!(html.contains("Saved views"), "{path} has no filter bar");
    }
    let page = send(
        &router,
        get(
            &format!("/engagements/{engagement}/oplog?person=Nobody"),
            Some(&cookie),
        ),
    )
    .await;
    // The entries travel with the page for the browser, so the filter shows
    // in what is drawn: nobody's entries are none.
    let html = body_string(page).await;
    assert!(
        html.contains("Showing 0 of ") && html.contains("No entries match"),
        "the person filter is applied when the page is first drawn"
    );

    // Not a member, or not signed in: no page.
    for path in [
        "checks",
        "timeline",
        "timeline?view=technique",
        "timeline?view=path",
    ] {
        let uri = format!("/engagements/{other}/{path}");
        let page = send(&router, get(&uri, Some(&cookie))).await;
        assert_eq!(page.status(), StatusCode::NOT_FOUND, "{uri}");
        let html = body_string(page).await;
        assert!(
            !html.contains(&foreign) && !html.contains("zztimeline-cmd"),
            "{uri}"
        );
        let anonymous = send(
            &router,
            get(&format!("/engagements/{engagement}/{path}"), None),
        )
        .await;
        assert!(
            !body_string(anonymous).await.contains("zz"),
            "{path} leaks without a session"
        );
    }

    // The server functions decide for themselves.
    let functions = [
        (GetChecks::PATH, String::new()),
        (GetTimeline::PATH, String::new()),
        (GetTimelineOptions::PATH, String::new()),
        (GetAttackViews::PATH, String::new()),
        (ListActivityPeople::PATH, String::new()),
        (ListActivityFiltered::PATH, "&show=Findings".to_owned()),
    ];
    for (path, extra) in &functions {
        let (status, text) = call(
            &router,
            path,
            Some(&cookie),
            &format!("id={engagement}{extra}"),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{path}: {text}");
        let (status, text) =
            call(&router, path, Some(&cookie), &format!("id={other}{extra}")).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{path}");
        assert!(!text.contains("zz"), "{path}: {text}");
        let (status, _) = call(&router, path, None, &format!("id={engagement}{extra}")).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{path}");
    }
    let (_, text) = call(
        &router,
        GetChecks::PATH,
        Some(&cookie),
        &format!("id={engagement}"),
    )
    .await;
    assert!(text.contains(&own) && !text.contains(&foreign), "{text}");
    let (_, text) = call(
        &router,
        GetTimeline::PATH,
        Some(&cookie),
        &format!("id={engagement}&kind=log"),
    )
    .await;
    assert!(text.contains(&own_cmd), "{text}");
    // An asset of another engagement can't be used to look into it.
    let (status, text) = call(
        &router,
        GetTimeline::PATH,
        Some(&cookie),
        &format!("id={engagement}&asset={other_asset}"),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{text}");
    // What is not a filter is refused.
    let (status, _) = call(
        &router,
        GetTimeline::PATH,
        Some(&cookie),
        &format!("id={engagement}&kind=nonsense"),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let (status, _) = call(
        &router,
        GetTimeline::PATH,
        Some(&cookie),
        &format!("id={engagement}&before=x"),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
}

/// Saved views over HTTP: each person has their own, and the stored query
/// comes back as plain pairs whatever was sent.
#[tokio::test]
#[allow(clippy::await_holding_lock)] // each test has its own runtime; see SERIAL
async fn saved_views_belong_to_the_person_signed_in() {
    use rfwt_app::views_api::{DeleteSavedView, ListSavedViews, SaveView};
    let _serial = serial();
    let dir = TempDir::new("saved-views");
    let (router, pool, _) = start(dir.path()).await;
    let hash = rfwt_app::backend::auth::hash_password(PASSWORD.to_owned())
        .await
        .unwrap();
    sqlx::query(
        "INSERT INTO users (username, display_name, password_hash) VALUES ('bob', 'Bob', ?)",
    )
    .bind(hash)
    .execute(&pool)
    .await
    .unwrap();
    let admin = sign_in(&router).await;
    let bob = sign_in_as(&router, "bob").await;

    // Signed out: nothing.
    for (path, body) in [
        (ListSavedViews::PATH, "page=oplog"),
        (SaveView::PATH, "page=oplog&name=x&query=q%3Da"),
        (DeleteSavedView::PATH, "view_id=1"),
    ] {
        let (status, _) = call(&router, path, None, body).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{path}");
    }

    let (status, text) = call(
        &router,
        SaveView::PATH,
        Some(&admin),
        "page=oplog&name=zzview-admin&query=q%3Ddc01%26next%3Dhttps%3A%2F%2Fevil.example%2F%23x",
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{text}");
    let (status, _) = call(
        &router,
        SaveView::PATH,
        Some(&bob),
        "page=oplog&name=zzview-bob&query=q%3Dweb",
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let (_, mine) = call(&router, ListSavedViews::PATH, Some(&admin), "page=oplog").await;
    assert!(
        mine.contains("zzview-admin") && !mine.contains("zzview-bob"),
        "{mine}"
    );
    // Stored as pairs: the address in it is only a value.
    assert!(
        mine.contains("q=dc01&next=https%3A%2F%2Fevil.example%2F%23x"),
        "{mine}"
    );
    let (_, theirs) = call(&router, ListSavedViews::PATH, Some(&bob), "page=oplog").await;
    assert!(
        theirs.contains("zzview-bob") && !theirs.contains("zzview-admin"),
        "{theirs}"
    );
    // Another page has its own list.
    let (_, elsewhere) = call(&router, ListSavedViews::PATH, Some(&admin), "page=timeline").await;
    assert!(!elsewhere.contains("zzview"), "{elsewhere}");

    // Limits and unknown pages are refused.
    for body in [
        "page=oplog&name=zzview-admin&query=q%3Dagain".to_owned(),
        "page=oplog&name=&query=q%3Da".to_owned(),
        "page=oplog&name=empty&query=".to_owned(),
        "page=members&name=x&query=q%3Da".to_owned(),
        format!("page=oplog&name={}&query=q%3Da", "n".repeat(61)),
        format!("page=oplog&name=long&query=q%3D{}", "a".repeat(1_001)),
    ] {
        let (status, text) = call(&router, SaveView::PATH, Some(&admin), &body).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}: {text}");
    }

    // Bob can't delete the administrator's view; its owner can.
    let (view,): (i64,) = sqlx::query_as("SELECT id FROM saved_views WHERE name = 'zzview-admin'")
        .fetch_one(&pool)
        .await
        .unwrap();
    let (status, _) = call(
        &router,
        DeleteSavedView::PATH,
        Some(&bob),
        &format!("view_id={view}"),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (_, mine) = call(&router, ListSavedViews::PATH, Some(&admin), "page=oplog").await;
    assert!(mine.contains("zzview-admin"));
    let (status, _) = call(
        &router,
        DeleteSavedView::PATH,
        Some(&admin),
        &format!("view_id={view}"),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (_, mine) = call(&router, ListSavedViews::PATH, Some(&admin), "page=oplog").await;
    assert!(!mine.contains("zzview-admin"), "{mine}");

    // A saved view shows in the page's menu as a link to that page only.
    let (engagement,): (i64,) = sqlx::query_as("SELECT engagement_id FROM members LIMIT 1")
        .fetch_one(&pool)
        .await
        .unwrap();
    call(
        &router,
        SaveView::PATH,
        Some(&admin),
        "page=timeline&name=zzview-line&query=kind%3Dlog%26x%3D%2F%2Fevil.example",
    )
    .await;
    let page = send(
        &router,
        get(&format!("/engagements/{engagement}/timeline"), Some(&admin)),
    )
    .await;
    let html = body_string(page).await;
    assert!(
        html.contains("zzview-line"),
        "the saved view is not in the menu"
    );
    assert!(
        html.contains(&format!(
            "/engagements/{engagement}/timeline?kind=log&amp;x=%2F%2Fevil.example"
        )) || html.contains(&format!(
            "/engagements/{engagement}/timeline?kind=log&x=%2F%2Fevil.example"
        )),
        "the saved view is not a link to its own page"
    );
}

#[tokio::test]
#[allow(clippy::await_holding_lock)] // each test has its own runtime; see SERIAL
async fn a_handoff_file_can_be_previewed_before_it_is_imported() {
    use rfwt_app::backend::package::{KdfParams, Kind, collect, import};

    const PASS: &str = "offline handoff 1";
    const FAST: KdfParams = KdfParams {
        m_cost_kib: 8,
        t_cost: 1,
        p_cost: 1,
    };
    let _serial = serial();
    let hub_dir = TempDir::new("pv-hub");
    let field_dir = TempDir::new("pv-field");
    let (router, pool, engagement) = start(hub_dir.path()).await;
    let cookie = sign_in(&router).await;
    sqlx::query(
        "INSERT INTO users (username, display_name, password_hash) VALUES ('tess', 'Tess', 'x')",
    )
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO members (engagement_id, user_id, role)
         SELECT ?, id, 'pentester' FROM users WHERE username = 'tess'",
    )
    .bind(engagement)
    .execute(&pool)
    .await
    .unwrap();
    let issue = collect::make(
        &pool,
        &hub_dir.path().join("files"),
        engagement,
        Kind::Issue,
        PASS,
        FAST,
    )
    .await
    .unwrap();
    let field = connect(&db_url(field_dir.path())).await.unwrap();
    let field_files = field_dir.path().join("files");
    let opened = rfwt_app::backend::package::open(&issue.file, PASS).unwrap();
    let copy = import::import_issue(&field, &field_files, &opened, "tess", true)
        .await
        .unwrap();
    sqlx::query(
        "INSERT INTO findings (engagement_id, title, severity, created_by)
         VALUES (?, 'Stored XSS in search', 'high', ?)",
    )
    .bind(copy.engagement_id)
    .bind(copy.user_id)
    .execute(&field)
    .await
    .unwrap();
    let ret = collect::make(
        &field,
        &field_files,
        copy.engagement_id,
        Kind::Return,
        PASS,
        FAST,
    )
    .await
    .unwrap();
    let field_id = rfwt_app::backend::package::open(&ret.file, PASS)
        .unwrap()
        .manifest
        .signer
        .instance_id;
    let findings = || async {
        let (n,): (i64,) = sqlx::query_as("SELECT COUNT(*) FROM findings WHERE engagement_id = ?")
            .bind(engagement)
            .fetch_one(&pool)
            .await
            .unwrap();
        n
    };
    let before = findings().await;
    let upload = |fields: &[(&str, &str)]| {
        let (content_type, body) = multipart(fields, &ret.file);
        Request::post(format!("/engagements/{engagement}/package/import"))
            .header(header::COOKIE, &cookie)
            .header(header::CONTENT_TYPE, content_type)
            .body(Body::from(body))
            .unwrap()
    };

    // A preview needs the same confirmation as an import, and imports nothing.
    let r = send(&router, upload(&[("passphrase", PASS), ("preview", "yes")])).await;
    let to = r.headers()[header::LOCATION].to_str().unwrap().to_owned();
    assert!(to.contains("/handoff?import=confirm&fp="), "{to}");
    let r = send(
        &router,
        upload(&[
            ("passphrase", PASS),
            ("fingerprint", field_id.as_str()),
            ("preview", "yes"),
        ]),
    )
    .await;
    let to = r.headers()[header::LOCATION].to_str().unwrap().to_owned();
    assert!(to.contains("/handoff?import=preview&what="), "{to}");
    assert_eq!(findings().await, before, "a preview imports nothing");
    // The page says what would change, including the new finding's title.
    let page = send(&router, get(&to, Some(&cookie))).await;
    let html = body_string(page).await;
    assert!(html.contains("Nothing was imported"));
    assert!(html.contains("findings +1"), "{to}");
    assert!(html.contains("Stored XSS in search"));

    // The import itself still works afterwards, and changes what was promised.
    let r = send(
        &router,
        upload(&[("passphrase", PASS), ("fingerprint", field_id.as_str())]),
    )
    .await;
    assert!(
        r.headers()[header::LOCATION]
            .to_str()
            .unwrap()
            .ends_with("import=ok")
    );
    assert_eq!(findings().await, before + 1);
}

#[tokio::test]
#[allow(clippy::await_holding_lock)] // each test has its own runtime; see SERIAL
async fn assets_are_linked_and_unlinked_over_the_api_and_mcp() {
    let _serial = serial();
    let dir = TempDir::new("asset-links");
    let (router, pool, engagement) = start(dir.path()).await;
    let (admin_id,): (i64,) = sqlx::query_as("SELECT id FROM users LIMIT 1")
        .fetch_one(&pool)
        .await
        .unwrap();
    let make = |scope| tokens::create(&pool, admin_id, "ci", scope, None, None);
    let writer = make(TokenScope::ReadWrite).await.unwrap().token;
    let reader = make(TokenScope::Read).await.unwrap().token;
    let call = |method: &str, uri: String, token: &str, body: String| {
        Request::builder()
            .method(method)
            .uri(uri)
            .header(header::AUTHORIZATION, format!("Bearer {token}"))
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(body))
            .unwrap()
    };
    let (finding,): (i64,) = sqlx::query_as(
        "INSERT INTO findings (engagement_id, title, severity, created_by)
         VALUES (?, 'Open share', 'medium', ?) RETURNING id",
    )
    .bind(engagement)
    .bind(admin_id)
    .fetch_one(&pool)
    .await
    .unwrap();
    let (entry,): (i64,) = sqlx::query_as(
        "INSERT INTO oplog_entries (engagement_id, at, operator, command)
         VALUES (?, '2026-01-01T10:00:00Z', 'ci', 'smbclient -L fs01') RETURNING id",
    )
    .bind(engagement)
    .fetch_one(&pool)
    .await
    .unwrap();

    let base = format!("/api/v1/engagements/{engagement}/assets");
    let created = send(
        &router,
        call(
            "POST",
            base.clone(),
            &writer,
            r#"{"name":"fs01","kind":"host","addresses":["10.0.0.9"]}"#.to_owned(),
        ),
    )
    .await;
    assert_eq!(created.status(), StatusCode::CREATED);
    let (asset,): (i64,) = sqlx::query_as("SELECT id FROM assets WHERE name = 'fs01'")
        .fetch_one(&pool)
        .await
        .unwrap();
    let links = format!("{base}/{asset}/links");

    // Reading tokens cannot link, and a link names exactly one thing.
    let refused = send(
        &router,
        call(
            "POST",
            links.clone(),
            &reader,
            format!(r#"{{"oplog_id":{entry}}}"#),
        ),
    )
    .await;
    assert_eq!(refused.status(), StatusCode::FORBIDDEN);
    for bad in [
        "{}".to_owned(),
        format!(r#"{{"oplog_id":{entry},"finding_id":{finding}}}"#),
    ] {
        let res = send(&router, call("POST", links.clone(), &writer, bad)).await;
        assert_eq!(res.status(), StatusCode::BAD_REQUEST);
    }

    for body in [
        format!(r#"{{"oplog_id":{entry}}}"#),
        format!(r#"{{"finding_id":{finding}}}"#),
        // Twice is the same as once.
        format!(r#"{{"finding_id":{finding}}}"#),
    ] {
        let res = send(&router, call("POST", links.clone(), &writer, body)).await;
        assert_eq!(res.status(), StatusCode::OK);
    }
    let listed =
        body_string(send(&router, call("GET", base.clone(), &reader, String::new())).await).await;
    let listed: serde_json::Value = serde_json::from_str(&listed).unwrap();
    assert_eq!(listed[0]["linked_log"], 1, "{listed}");
    assert_eq!(listed[0]["findings"][0]["id"], finding, "{listed}");

    // MCP takes the link away again; the REST DELETE takes the other.
    let mcp = format!(
        r#"{{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{{"name":"link_asset","arguments":{{"engagement_id":{engagement},"asset_id":{asset},"oplog_id":{entry},"linked":false}}}}}}"#
    );
    let done = send(&router, call("POST", "/mcp".to_owned(), &writer, mcp)).await;
    assert_eq!(done.status(), StatusCode::OK);
    let res = send(
        &router,
        call(
            "DELETE",
            links,
            &writer,
            format!(r#"{{"finding_id":{finding}}}"#),
        ),
    )
    .await;
    assert_eq!(res.status(), StatusCode::OK);
    let (left,): (i64,) = sqlx::query_as(
        "SELECT (SELECT COUNT(*) FROM oplog_assets) + (SELECT COUNT(*) FROM finding_assets)",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(left, 0);
}

// C2 log import ----------------------------------------------------------------

/// A value inside a form-encoded body.
fn form_value(text: &str) -> String {
    text.bytes()
        .map(|b| match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' => {
                char::from(b).to_string()
            }
            _ => format!("%{b:02X}"),
        })
        .collect()
}

/// A C2 log becomes operation log entries for whoever may add entries: a
/// contributor on the page, a read-write token over REST and MCP. A viewer, a
/// stranger, someone signed out and a read-only token add nothing, and neither
/// does a preview.
#[tokio::test]
#[allow(clippy::await_holding_lock)] // each test has its own runtime; see SERIAL
async fn c2_logs_are_imported_by_those_who_may_add_log_entries() {
    use rfwt_app::api::{ApplyC2, PreviewC2};

    // A synthetic beacon log, written from the format's layout.
    const BEACON: &str = "\
02/11 14:23:45 UTC [metadata] 198.51.100.20 <- 192.0.2.15; computer: ZZWS01; user: jdoe; process: rundll32.exe; pid: 4321; os: Windows; version: 10.0; beacon arch: x64 (x64)
02/11 14:24:01 UTC [input] <zzneo> shell whoami
02/11 14:24:01 UTC [task] <T1059> Tasked beacon to run: whoami
02/11 14:24:05 UTC [output]
received output:
example\\jdoe & <b>not markup</b>
";

    let _serial = serial();
    let dir = TempDir::new("c2-import");
    let (router, pool, engagement) = start(dir.path()).await;
    // The administrator is not a member of this one.
    let (other,): (i64,) = sqlx::query_as(
        "INSERT INTO engagements (name, client, kind, starts_on, ends_on, status)
         VALUES ('Other', 'C', 'Web', '2026-01-01', '2026-01-31', 'active') RETURNING id",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    let hash = rfwt_app::backend::auth::hash_password(PASSWORD.to_owned())
        .await
        .unwrap();
    let (vera_id,): (i64,) = sqlx::query_as(
        "INSERT INTO users (username, display_name, password_hash) VALUES ('vera', 'Vera', ?)
         RETURNING id",
    )
    .bind(&hash)
    .fetch_one(&pool)
    .await
    .unwrap();
    sqlx::query("INSERT INTO members (engagement_id, user_id, role) VALUES (?, ?, 'viewer')")
        .bind(engagement)
        .bind(vera_id)
        .execute(&pool)
        .await
        .unwrap();
    let admin = sign_in(&router).await;
    let vera = sign_in_as(&router, "vera").await;
    let imported = async || -> i64 {
        sqlx::query_as::<_, (i64,)>(
            "SELECT COUNT(*) FROM oplog_entries WHERE tool = 'Cobalt Strike'",
        )
        .fetch_one(&pool)
        .await
        .unwrap()
        .0
    };
    let form = |e: i64, tool: &str| {
        format!(
            "id={e}&tool={tool}&year=2026&file_name=beacon_77.log&content={}",
            form_value(BEACON)
        )
    };

    // The page: a preview and an import both need the right to contribute.
    for path in [PreviewC2::PATH, ApplyC2::PATH] {
        let (status, _) = call(
            &router,
            path,
            Some(&vera),
            &form(engagement, "cobalt-strike"),
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{path}: a viewer");
        let (status, _) = call(&router, path, Some(&admin), &form(other, "cobalt-strike")).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{path}: not a member");
        let (status, _) = call(&router, path, None, &form(engagement, "cobalt-strike")).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{path}: signed out");
    }
    assert_eq!(imported().await, 0);

    let (status, text) = call(
        &router,
        PreviewC2::PATH,
        Some(&admin),
        &form(engagement, "cobalt-strike"),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{text}");
    let seen: serde_json::Value = serde_json::from_str(&text).unwrap();
    assert_eq!(seen["new"], 1, "{seen}");
    assert_eq!(seen["applied"], false, "{seen}");
    assert_eq!(seen["operators"][0], "zzneo", "{seen}");
    assert_eq!(seen["hosts"][0], "ZZWS01", "{seen}");
    assert_eq!(imported().await, 0, "a preview stores nothing");

    // The wrong tool for the file is refused, by name.
    let (status, text) = call(
        &router,
        ApplyC2::PATH,
        Some(&admin),
        &form(engagement, "sliver"),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{text}");
    assert!(
        text.contains("looks like a Cobalt Strike beacon log"),
        "{text}"
    );
    assert_eq!(imported().await, 0);

    let (status, text) = call(
        &router,
        ApplyC2::PATH,
        Some(&admin),
        &form(engagement, "cobalt-strike"),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{text}");
    assert_eq!(imported().await, 1);

    // The entry is on the page under the operator's name from the log, marked
    // as imported, with its output escaped like any other.
    let page = send(
        &router,
        get(&format!("/engagements/{engagement}/oplog"), Some(&admin)),
    )
    .await;
    assert_eq!(page.status(), StatusCode::OK);
    let html = body_string(page).await;
    for text in [
        "Import C2 log",
        "zzneo",
        "Imported from Cobalt Strike beacon log beacon_77.log",
    ] {
        assert!(html.contains(text), "the operation log lacks {text:?}");
    }
    assert!(!html.contains("<b>not markup</b>"));

    // REST and MCP: a read-only token gets nothing done.
    let make = |scope| tokens::create(&pool, vera_id, "c2", scope, None, None);
    let writer = make(TokenScope::ReadWrite).await.unwrap().token;
    let reader = make(TokenScope::Read).await.unwrap().token;
    let elsewhere = tokens::create(
        &pool,
        vera_id,
        "c2-other",
        TokenScope::ReadWrite,
        Some(other),
        None,
    )
    .await
    .unwrap()
    .token;
    let api = |token: &str, uri: String, body: String| {
        Request::post(uri)
            .header(header::AUTHORIZATION, format!("Bearer {token}"))
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(body))
            .unwrap()
    };
    let rest = format!("/api/v1/engagements/{engagement}/oplog/import");
    // The same log a day later: one more command.
    let longer = format!("{BEACON}\n02/11 15:00:00 UTC [input] <zzneo> ps\n");
    let body = |apply: bool| {
        serde_json::json!({
            "tool": "cobalt-strike", "file_name": "beacon_77.log", "content": longer,
            "year": 2026, "apply": apply,
        })
        .to_string()
    };
    for apply in [false, true] {
        let denied = send(&router, api(&reader, rest.clone(), body(apply))).await;
        assert_eq!(denied.status(), StatusCode::FORBIDDEN);
        let denied = send(&router, api(&elsewhere, rest.clone(), body(apply))).await;
        assert_eq!(denied.status(), StatusCode::NOT_FOUND);
    }
    let mcp = |apply: bool| {
        serde_json::json!({
            "jsonrpc": "2.0", "id": 1, "method": "tools/call",
            "params": { "name": "import_c2_log", "arguments": {
                "engagement_id": engagement, "tool": "cobalt-strike",
                "file_name": "beacon_77.log", "content": longer, "year": 2026, "apply": apply,
            } },
        })
        .to_string()
    };
    let denied = send(&router, api(&reader, "/mcp".to_owned(), mcp(true))).await;
    let text = body_string(denied).await;
    assert!(text.contains("\"isError\":true"), "{text}");
    assert_eq!(imported().await, 1);

    // A read-write token previews, then imports only what is new.
    let seen = send(&router, api(&writer, rest.clone(), body(false))).await;
    assert_eq!(seen.status(), StatusCode::OK);
    let seen: serde_json::Value = serde_json::from_str(&body_string(seen).await).unwrap();
    assert_eq!(
        (&seen["new"], &seen["skipped"]),
        (&1.into(), &1.into()),
        "{seen}"
    );
    assert_eq!(imported().await, 1);
    let done = send(&router, api(&writer, rest.clone(), body(true))).await;
    assert_eq!(done.status(), StatusCode::OK);
    assert_eq!(imported().await, 2);
    let again = send(&router, api(&writer, "/mcp".to_owned(), mcp(true))).await;
    let text = body_string(again).await;
    assert!(!text.contains("\"isError\":true"), "{text}");
    assert!(
        text.contains("\\\"new\\\":0") && text.contains("\\\"skipped\\\":2"),
        "{text}"
    );
    assert_eq!(imported().await, 2);

    // The technique the log names is on the entry; the import is in the
    // activity log once per file that added something.
    let (tagged, logged): (i64, i64) = sqlx::query_as(
        "SELECT (SELECT COUNT(*) FROM oplog_techniques WHERE technique = 'T1059'),
                (SELECT COUNT(*) FROM activity WHERE action = 'import.applied')",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!((tagged, logged), (1, 2));

    // A log larger than the usual body limit is read; one over 20 MB is not.
    let big = format!(
        "{BEACON}02/11 16:00:00 UTC [input] <zzneo> type big.txt\n02/11 16:00:01 UTC [output]\n{}\n",
        "x".repeat(3 * 1024 * 1024)
    );
    let large =
        serde_json::json!({ "tool": "cobalt-strike", "content": big, "year": 2026 }).to_string();
    let seen = send(&router, api(&writer, rest.clone(), large)).await;
    assert_eq!(seen.status(), StatusCode::OK);
    let (status, text) = call(
        &router,
        PreviewC2::PATH,
        Some(&admin),
        &format!(
            "id={engagement}&tool=cobalt-strike&year=2026&file_name=b.log&content={}",
            form_value(&big)
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{text}");
    let huge = serde_json::json!({ "tool": "sliver", "content": "x".repeat(20 * 1024 * 1024 + 1) })
        .to_string();
    let refused = send(&router, api(&writer, rest.clone(), huge)).await;
    assert_eq!(refused.status(), StatusCode::BAD_REQUEST);

    // A closed engagement takes no import.
    sqlx::query("UPDATE engagements SET status = 'closed' WHERE id = ?")
        .bind(engagement)
        .execute(&pool)
        .await
        .unwrap();
    let closed = send(&router, api(&writer, rest, body(true))).await;
    assert_eq!(closed.status(), StatusCode::BAD_REQUEST);
    let (status, _) = call(
        &router,
        ApplyC2::PATH,
        Some(&admin),
        &form(engagement, "cobalt-strike"),
    )
    .await;
    assert_ne!(status, StatusCode::OK);
    assert_eq!(imported().await, 2);
}

// Sealed secrets ---------------------------------------------------------------

/// The code an authenticator app shows for `secret`, `steps_ahead` 30-second
/// steps from now (RFC 6238).
fn authenticator_code(secret: &[u8], steps_ahead: u64) -> String {
    use hmac::{Hmac, KeyInit, Mac};

    let step = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
        / 30
        + steps_ahead;
    let mut mac = Hmac::<sha1::Sha1>::new_from_slice(secret).unwrap();
    mac.update(&step.to_be_bytes());
    let digest = mac.finalize().into_bytes();
    let offset = usize::from(digest[19] & 0x0f);
    let word = u32::from_be_bytes([
        digest[offset] & 0x7f,
        digest[offset + 1],
        digest[offset + 2],
        digest[offset + 3],
    ]);
    format!("{:06}", word % 1_000_000)
}

/// A server that ran without a secrets key is started with one: its secrets
/// are sealed, sign-in with an authenticator code works as before, the Users
/// page says so, and the database no longer opens without the key.
#[tokio::test]
#[allow(clippy::await_holding_lock)] // each test has its own runtime; see SERIAL
async fn a_server_started_with_a_secrets_key_seals_and_still_signs_in() {
    use rfwt_app::backend::{SecretsKey, connect_with, seal, totp};
    use sqlx::sqlite::SqliteConnectOptions;
    use std::str::FromStr;

    let _serial = serial();
    let dir = TempDir::new("sealed");
    let users_page = |router: Router, cookie: String| async move {
        body_string(send(&router, get("/admin/users", Some(&cookie))).await).await
    };

    // Today's server: no key. The administrator turns two-step sign-in on.
    let (router, pool, _) = start(dir.path()).await;
    let cookie = sign_in(&router).await;
    assert!(
        users_page(router.clone(), cookie)
            .await
            .contains("stored secrets are not sealed")
    );
    let (admin,): (i64,) = sqlx::query_as("SELECT id FROM users WHERE username = ?")
        .bind(ADMIN)
        .fetch_one(&pool)
        .await
        .unwrap();
    totp::start(&pool, admin, ADMIN).await.unwrap();
    let (secret,): (Vec<u8>,) = sqlx::query_as("SELECT totp_pending FROM users WHERE id = ?")
        .bind(admin)
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(secret.len(), 20, "stored plain");
    totp::confirm(&pool, admin, &authenticator_code(&secret, 0))
        .await
        .unwrap();
    let (private_key,): (Vec<u8>,) = sqlx::query_as("SELECT private_key FROM instance")
        .fetch_one(&pool)
        .await
        .unwrap();
    drop(router);
    pool.close().await;

    // The same database, started with a key file.
    let key_file = dir.path().join("secrets.key");
    std::fs::write(&key_file, format!("{}\n", "5a".repeat(32))).unwrap();
    let key = seal::KeySource::from_key_file(&key_file).unwrap();
    let options = || SqliteConnectOptions::from_str(&db_url(dir.path())).unwrap();
    let pool = connect_with(options(), SecretsKey::Given(Some(&key)))
        .await
        .unwrap();
    let (sealed_secret, sealed_key): (Vec<u8>, Vec<u8>) = sqlx::query_as(
        "SELECT (SELECT totp_secret FROM users WHERE id = ?), (SELECT private_key FROM instance)",
    )
    .bind(admin)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(seal::is_sealed(&sealed_secret) && seal::is_sealed(&sealed_key));
    for (sealed, plain) in [(&sealed_secret, &secret), (&sealed_key, &private_key)] {
        assert!(!sealed.windows(plain.len()).any(|w| w == plain.as_slice()));
    }
    let app = AppState {
        pool: pool.clone(),
        files_dir: dir.path().join("files"),
    };
    let router = rfwt_server::router(self::options(), app);
    let attempt = |extra: String| {
        Request::post(Login::PATH)
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .body(Body::from(format!(
                "username={ADMIN}&password={PASSWORD}{extra}"
            )))
            .unwrap()
    };
    let without = send(&router, attempt(String::new())).await;
    assert!(!without.headers().contains_key(header::SET_COOKIE));
    let wrong = send(&router, attempt("&code=000000".to_owned())).await;
    assert!(!wrong.headers().contains_key(header::SET_COOKIE));
    let right = send(
        &router,
        attempt(format!("&code={}", authenticator_code(&secret, 1))),
    )
    .await;
    let cookie = right
        .headers()
        .get_all(header::SET_COOKIE)
        .iter()
        .map(|v| v.to_str().unwrap().to_owned())
        .find(|c| c.contains("Max-Age=") && !c.contains("Max-Age=0"))
        .expect("the authenticator code signs in")
        .split(';')
        .next()
        .unwrap()
        .to_owned();
    let page = users_page(router.clone(), cookie).await;
    assert!(page.contains("stored secrets are sealed"), "{page}");
    assert!(page.contains(seal::KEY_FILE_SETTING));
    drop(router);
    pool.close().await;

    // Without the key (no setting, as this test runs) or with another key,
    // the database does not open, and the message names the setting.
    let refused = connect(&db_url(dir.path()))
        .await
        .expect_err("sealed secrets need their key")
        .to_string();
    assert!(refused.contains(seal::KEY_FILE_SETTING), "{refused}");
    std::fs::write(&key_file, "6b".repeat(32)).unwrap();
    let other = seal::KeySource::from_key_file(&key_file).unwrap();
    let refused = connect_with(options(), SecretsKey::Given(Some(&other)))
        .await
        .expect_err("another key is refused")
        .to_string();
    assert!(refused.contains(seal::KEY_FILE_SETTING), "{refused}");

    // The right key still opens it, and nothing was changed in between.
    let pool = connect_with(options(), SecretsKey::Given(Some(&key)))
        .await
        .unwrap();
    let (still,): (Vec<u8>,) = sqlx::query_as("SELECT totp_secret FROM users WHERE id = ?")
        .bind(admin)
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(still, sealed_secret);
    pool.close().await;
}

/// A real RGB PNG of `width` by `height` with a different colour in every
/// pixel, none of them black.
fn real_png(width: u32, height: u32) -> Vec<u8> {
    let mut out = Vec::new();
    let mut encoder = png::Encoder::new(&mut out, width, height);
    encoder.set_color(png::ColorType::Rgb);
    encoder.set_depth(png::BitDepth::Eight);
    let mut writer = encoder.write_header().unwrap();
    let data: Vec<u8> = (0..width * height)
        .flat_map(|i| {
            let (x, y) = (i % width, i / width);
            [(40 + x * 3 % 200) as u8, (40 + y * 5 % 200) as u8, 90]
        })
        .collect();
    writer.write_image_data(&data).unwrap();
    writer.finish().unwrap();
    out
}

/// The pixels of an RGB PNG, row by row.
fn rgb_pixels(bytes: &[u8]) -> (u32, u32, Vec<[u8; 3]>) {
    let mut reader = png::Decoder::new(std::io::Cursor::new(bytes))
        .read_info()
        .unwrap();
    let mut data = vec![0; reader.output_buffer_size().unwrap()];
    let info = reader.next_frame(&mut data).unwrap();
    assert_eq!(info.color_type, png::ColorType::Rgb);
    let pixels = data[..info.buffer_size()].as_chunks::<3>().0.to_vec();
    (info.width, info.height, pixels)
}

/// `POST /redact-image` takes boxes and makes the copy itself: an image sent
/// along is not looked at, the copy is the stored original with exactly
/// those boxes black, and the original stays what it was.
#[tokio::test]
#[allow(clippy::await_holding_lock)] // each test has its own runtime; see SERIAL
async fn a_screenshot_is_redacted_by_the_server_from_the_boxes_alone() {
    let _serial = serial();
    let dir = TempDir::new("redact-image");
    let (router, pool, engagement) = start(&dir.0).await;
    let cookie = sign_in(&router).await;
    let (finding,): (i64,) =
        sqlx::query_as("SELECT id FROM findings WHERE engagement_id = ? ORDER BY id LIMIT 1")
            .bind(engagement)
            .fetch_one(&pool)
            .await
            .unwrap();
    let original = real_png(64, 40);
    let (content_type, body) = multipart(
        &[
            ("finding_id", &finding.to_string()),
            ("title", "Admin console"),
        ],
        &original,
    );
    let upload = send(
        &router,
        Request::post("/upload")
            .header(header::COOKIE, &cookie)
            .header(header::CONTENT_TYPE, content_type)
            .body(Body::from(body))
            .unwrap(),
    )
    .await;
    assert!(upload.status().is_redirection(), "{}", upload.status());
    let (evidence,): (i64,) = sqlx::query_as(
        "SELECT id FROM evidence WHERE engagement_id = ? AND title = 'Admin console'",
    )
    .bind(engagement)
    .fetch_one(&pool)
    .await
    .unwrap();

    let redact = |cookie: Option<String>, fields: Vec<(&'static str, String)>, file: Vec<u8>| {
        let router = router.clone();
        async move {
            let fields: Vec<(&str, &str)> = fields.iter().map(|(k, v)| (*k, v.as_str())).collect();
            let (content_type, body) = multipart(&fields, &file);
            let mut request =
                Request::post("/redact-image").header(header::CONTENT_TYPE, content_type);
            if let Some(cookie) = cookie {
                request = request.header(header::COOKIE, cookie);
            }
            let response = send(&router, request.body(Body::from(body)).unwrap()).await;
            (response.status(), body_string(response).await)
        }
    };
    let fields = |regions: &str, width: u32, height: u32| {
        vec![
            ("id", engagement.to_string()),
            ("evidence_id", evidence.to_string()),
            ("regions", regions.to_owned()),
            ("width", width.to_string()),
            ("height", height.to_string()),
        ]
    };
    let boxes = r#"[{"x":8,"y":4,"w":20,"h":10},{"x":50,"y":30,"w":14,"h":10}]"#;
    let boxed = |x: u32, y: u32| {
        (8..28).contains(&x) && (4..14).contains(&y)
            || (50..64).contains(&x) && (30..40).contains(&y)
    };

    // Refused, with the reason, and nothing stored.
    let (status, _) = redact(None, fields(boxes, 64, 40), Vec::new()).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    for (regions, width, height, why) in [
        ("[]", 64, 40, "at least one box"),
        (
            r#"[{"x":60,"y":4,"w":20,"h":10}]"#,
            64,
            40,
            "outside the image",
        ),
        (boxes, 40, 64, "showed this screenshot as 40 by 64"),
    ] {
        let (status, message) = redact(
            Some(cookie.clone()),
            fields(regions, width, height),
            Vec::new(),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{message}");
        assert!(message.contains(why), "{message}");
    }
    // The size the browser showed is part of the request.
    let mut no_size = fields(boxes, 64, 40);
    no_size.truncate(3);
    let (status, _) = redact(Some(cookie.clone()), no_size, Vec::new()).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    // No image is expected, so a body the size of one is not read.
    let (status, _) = redact(
        Some(cookie.clone()),
        fields(boxes, 64, 40),
        vec![0; 200_000],
    )
    .await;
    assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE);
    let (stored,): (i64,) = sqlx::query_as("SELECT COUNT(*) FROM evidence_redactions")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(stored, 0);

    // Accepted. The request carries an image that hides nothing, as a
    // changed page could send; the server does not use it.
    let (status, body) = redact(
        Some(cookie.clone()),
        fields(boxes, 64, 40),
        original.clone(),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let info: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(info["spans"], 2);

    // Everyone is sent the copy: the original with those boxes black.
    let shown = send(&router, get(&format!("/files/{evidence}"), Some(&cookie))).await;
    assert_eq!(shown.status(), StatusCode::OK);
    assert_eq!(shown.headers()[header::CONTENT_TYPE], "image/png");
    let copy = body_bytes(shown).await;
    assert_ne!(copy, original);
    let (width, height, before) = rgb_pixels(&original);
    let (copy_width, copy_height, after) = rgb_pixels(&copy);
    assert_eq!((copy_width, copy_height), (width, height));
    for y in 0..height {
        for x in 0..width {
            let i = (y * width + x) as usize;
            if boxed(x, y) {
                assert_eq!(after[i], [0, 0, 0], "inside a box at {x}, {y}");
            } else {
                assert_eq!(after[i], before[i], "outside the boxes at {x}, {y}");
            }
        }
    }
    // The original is untouched, and a PM still gets it on request.
    let kept = send(
        &router,
        get(&format!("/files/{evidence}?original=1"), Some(&cookie)),
    )
    .await;
    assert_eq!(kept.status(), StatusCode::OK);
    assert_eq!(body_bytes(kept).await, original);
    let (sha256, redacted): (String, String) = sqlx::query_as(
        "SELECT v.sha256, r.redacted_sha256 FROM evidence v
         JOIN evidence_redactions r ON r.evidence_id = v.id WHERE v.id = ?",
    )
    .bind(evidence)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(sha256, rfwt_app::backend::files::sha256_hex(&original));
    assert_eq!(redacted, rfwt_app::backend::files::sha256_hex(&copy));
    assert_eq!(info["redacted_sha256"], redacted.as_str());

    // A screenshot that is no picture (only its first bytes look like one)
    // cannot be redacted, and says so.
    let (content_type, body) = multipart(
        &[("finding_id", &finding.to_string()), ("title", "Broken")],
        &png(),
    );
    send(
        &router,
        Request::post("/upload")
            .header(header::COOKIE, &cookie)
            .header(header::CONTENT_TYPE, content_type)
            .body(Body::from(body))
            .unwrap(),
    )
    .await;
    let (broken,): (i64,) =
        sqlx::query_as("SELECT id FROM evidence WHERE engagement_id = ? AND title = 'Broken'")
            .bind(engagement)
            .fetch_one(&pool)
            .await
            .unwrap();
    let mut for_broken = fields(r#"[{"x":0,"y":0,"w":1,"h":1}]"#, 1, 1);
    for_broken[1].1 = broken.to_string();
    let (status, message) = redact(Some(cookie.clone()), for_broken, Vec::new()).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert!(
        message.contains("could not be read as an image"),
        "{message}"
    );
    pool.close().await;
}
