//! The server log end to end: what an administrator does on the Users, Groups
//! and API pages, to their own account and to engagements is written down,
//! holds no secret, is read by administrators only, and `rfwt-server verify`
//! fails when an entry was changed.
//!
//! The router is driven in-process, as in `server_mode.rs`; `verify` is run
//! as the real program.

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
    api::{
        AddGroupMember, ChangePassword, ConfirmTotp, CreateApiToken, CreateEngagement, CreateGroup,
        CreateUser, DeleteApiToken, DeleteEngagement, DeleteGroup, DisableTotp, Login,
        RemoveGroupMember, ResetPassword, ResetTotp, RevokeApiToken, SetUserDisabled, StartTotp,
    },
    backend::{AppState, auth::bootstrap_admin, connect, example},
    server_log_api::{ListServerLog, ListServerLogPeople},
};
use sqlx::SqlitePool;
use tower::ServiceExt;

const ADMIN: &str = "admin";
const PASSWORD: &str = "correct-horse-battery-staple";
const NEW_ADMIN_PASSWORD: &str = "a-second-password-for-admin";
const VERA_PASSWORD: &str = "veras-first-long-password";
const VERA_RESET_PASSWORD: &str = "veras-password-after-reset";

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

async fn get(router: &Router, uri: &str, cookie: Option<&str>) -> (StatusCode, String) {
    let mut request = Request::get(uri);
    if let Some(cookie) = cookie {
        request = request.header(header::COOKIE, cookie);
    }
    let response = send(router, request.body(Body::empty()).unwrap()).await;
    let status = response.status();
    (status, body_string(response).await)
}

/// Posts a server function as a form and returns the status and the body.
async fn call<F: ServerFn>(
    router: &Router,
    cookie: Option<&str>,
    body: &str,
) -> (StatusCode, String) {
    let mut request = Request::post(F::PATH)
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .header(header::ACCEPT, "application/json");
    if let Some(cookie) = cookie {
        request = request.header(header::COOKIE, cookie);
    }
    let response = send(router, request.body(Body::from(body.to_owned())).unwrap()).await;
    let status = response.status();
    (status, body_string(response).await)
}

/// [`call`] for something that must work.
async fn done<F: ServerFn>(router: &Router, cookie: &str, body: &str) -> String {
    let (status, text) = call::<F>(router, Some(cookie), body).await;
    assert!(
        status.is_success() || status.is_redirection(),
        "{} {body}: {status} {text}",
        F::PATH
    );
    text
}

/// Signs in and returns the session cookie, if the sign-in worked. A refused
/// sign-in must be a refusal (400), never an internal error: an error would
/// also leave the failure uncounted.
async fn sign_in(router: &Router, username: &str, password: &str) -> Option<String> {
    let response = send(
        router,
        Request::post(Login::PATH)
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .header(header::ACCEPT, "application/json")
            .body(Body::from(format!(
                "username={username}&password={password}"
            )))
            .unwrap(),
    )
    .await;
    let cookie = response
        .headers()
        .get_all(header::SET_COOKIE)
        .iter()
        .map(|v| v.to_str().unwrap().to_owned())
        .find(|c| c.contains("Max-Age=") && !c.contains("Max-Age=0"))
        .map(|c| c.split(';').next().unwrap().to_owned());
    if cookie.is_none() {
        let status = response.status();
        let text = body_string(response).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{username}: {text}");
    }
    cookie
}

/// The code an authenticator app shows for `secret`, `steps_ahead` steps on.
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

/// The database as `rfwt-server` sets it up: migrated, with the first
/// administrator and the sample engagement.
async fn database(dir: &Path) -> SqlitePool {
    let pool = connect(&db_url(dir)).await.unwrap();
    assert!(
        bootstrap_admin(&pool, ADMIN, PASSWORD.to_owned())
            .await
            .unwrap()
    );
    example::seed_example_for_first_admin(&pool)
        .await
        .unwrap()
        .expect("the sample engagement is created");
    pool
}

/// The app on that database. Only one test builds a router: Leptos keeps
/// server-function state for the whole process.
async fn start(dir: &Path) -> (Router, SqlitePool) {
    let pool = database(dir).await;
    let app = AppState {
        pool: pool.clone(),
        files_dir: dir.join("files"),
    };
    let options = LeptosOptions::builder().output_name("rfwt").build();
    (rfwt_server::router(options, app), pool)
}

/// actor, action, summary of every entry, oldest first.
async fn entries(pool: &SqlitePool) -> Vec<(String, String, String)> {
    sqlx::query_as("SELECT actor, action, summary FROM server_log ORDER BY lseq")
        .fetch_all(pool)
        .await
        .unwrap()
}

async fn id_of(pool: &SqlitePool, sql: &'static str) -> i64 {
    let (id,): (i64,) = sqlx::query_as(sql).fetch_one(pool).await.unwrap();
    id
}

#[tokio::test]
async fn administration_is_recorded_without_secrets_and_read_by_administrators_only() {
    let dir = TempDir::new("server-log");
    let (router, pool) = start(dir.path()).await;
    let admin = sign_in(&router, ADMIN, PASSWORD).await.expect("signs in");
    let admin = admin.as_str();
    // Everything that must never be in an entry.
    let mut secrets: Vec<String> = [
        PASSWORD,
        NEW_ADMIN_PASSWORD,
        VERA_PASSWORD,
        VERA_RESET_PASSWORD,
    ]
    .map(str::to_owned)
    .to_vec();

    // Users page.
    done::<CreateUser>(
        &router,
        admin,
        &format!("username=vera&display_name=Vera+Lim&password={VERA_PASSWORD}"),
    )
    .await;
    let vera_id = id_of(&pool, "SELECT id FROM users WHERE username = 'vera'").await;
    let vera = sign_in(&router, "vera", VERA_PASSWORD)
        .await
        .expect("vera signs in");

    // Groups page.
    done::<CreateGroup>(&router, admin, "name=Red+team").await;
    let group = id_of(&pool, "SELECT id FROM user_groups").await;
    done::<AddGroupMember>(&router, admin, &format!("group_id={group}&username=vera")).await;
    done::<RemoveGroupMember>(
        &router,
        admin,
        &format!("group_id={group}&user_id={vera_id}"),
    )
    .await;
    // Removing someone who is not in the group changes nothing and says nothing.
    done::<RemoveGroupMember>(
        &router,
        admin,
        &format!("group_id={group}&user_id={vera_id}"),
    )
    .await;
    done::<DeleteGroup>(&router, admin, &format!("group_id={group}")).await;

    // API page. The token is shown once, in this answer.
    let created = done::<CreateApiToken>(
        &router,
        admin,
        "name=ci+runner&scope=read&engagement_id=&expires_in_days=30",
    )
    .await;
    let created: serde_json::Value = serde_json::from_str(&created).unwrap();
    let token = created["token"].as_str().expect("the token").to_owned();
    assert!(token.len() > 40, "{token}");
    secrets.push(token.clone());
    secrets.push(token[..12].to_owned());
    let token_id = created["id"].as_i64().unwrap();
    let (token_hash,): (Vec<u8>,) = sqlx::query_as("SELECT token_hash FROM api_tokens")
        .fetch_one(&pool)
        .await
        .unwrap();
    secrets.push(token_hash.iter().map(|b| format!("{b:02x}")).collect());
    done::<RevokeApiToken>(&router, admin, &format!("token_id={token_id}")).await;
    done::<DeleteApiToken>(&router, admin, &format!("token_id={token_id}")).await;

    // Back on Users: a reset password, disabled and enabled again.
    done::<ResetPassword>(
        &router,
        admin,
        &format!("user_id={vera_id}&password={VERA_RESET_PASSWORD}"),
    )
    .await;
    done::<SetUserDisabled>(&router, admin, &format!("user_id={vera_id}&disabled=true")).await;
    done::<SetUserDisabled>(&router, admin, &format!("user_id={vera_id}&disabled=false")).await;

    // The administrator's own account: password, then two-step sign-in on
    // and off again.
    done::<ChangePassword>(
        &router,
        admin,
        &format!("current={PASSWORD}&password={NEW_ADMIN_PASSWORD}&confirm={NEW_ADMIN_PASSWORD}"),
    )
    .await;
    let enrollment =
        done::<StartTotp>(&router, admin, &format!("current={NEW_ADMIN_PASSWORD}")).await;
    let enrollment: serde_json::Value = serde_json::from_str(&enrollment).unwrap();
    secrets.push(
        enrollment["secret"]
            .as_str()
            .expect("the secret")
            .to_owned(),
    );
    let (pending,): (Vec<u8>,) =
        sqlx::query_as("SELECT totp_pending FROM users WHERE username = 'admin'")
            .fetch_one(&pool)
            .await
            .unwrap();
    let first_code = authenticator_code(&pending, 0);
    let codes = done::<ConfirmTotp>(&router, admin, &format!("code={first_code}")).await;
    let codes: Vec<String> = serde_json::from_str(&codes).unwrap();
    assert_eq!(codes.len(), 10);
    secrets.extend(codes.iter().cloned());
    secrets.extend(codes.iter().map(|c| c.replace('-', "")));
    let second_code = authenticator_code(&pending, 1);
    done::<DisableTotp>(
        &router,
        admin,
        &format!("current={NEW_ADMIN_PASSWORD}&code={second_code}"),
    )
    .await;
    secrets.extend([first_code, second_code]);
    // An administrator resets someone else's.
    done::<ResetTotp>(&router, admin, &format!("user_id={vera_id}")).await;

    // An engagement is created and deleted.
    done::<CreateEngagement>(
        &router,
        admin,
        "name=Acme+web&client=Acme+Corp&kind=Web&starts_on=2026-01-01&ends_on=2026-01-31\
         &scope=&checklists=&custom_fields_json=%7B%7D",
    )
    .await;
    let acme = id_of(&pool, "SELECT id FROM engagements WHERE name = 'Acme web'").await;
    done::<DeleteEngagement>(&router, admin, &format!("id={acme}&confirm_name=Acme+web")).await;

    // Sign-ins are not written down one by one. Five wrong passwords are:
    // they lock the account. A wrong name is whatever was typed, here a
    // password in the wrong box, and is not written down either.
    let typed = "hunter2-in-the-username-box";
    secrets.push(typed.to_owned());
    for _ in 0..5 {
        assert!(
            sign_in(&router, "Vera", "not-her-password-at-all")
                .await
                .is_none()
        );
        assert!(
            sign_in(&router, typed, "not-her-password-at-all")
                .await
                .is_none()
        );
    }
    secrets.push("not-her-password-at-all".to_owned());
    let (counted,): (i64,) =
        sqlx::query_as("SELECT COUNT(*) FROM login_failures WHERE username = 'vera'")
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(counted, 5, "every wrong password was counted");
    // Still locked with the right password.
    assert!(
        sign_in(&router, "vera", VERA_RESET_PASSWORD)
            .await
            .is_none()
    );

    let all = entries(&pool).await;
    let actions: Vec<&str> = all.iter().map(|(_, action, _)| action.as_str()).collect();
    assert_eq!(
        actions,
        [
            "log.started",
            "account.created",
            "engagement.created",
            "account.created",
            "group.created",
            "group.member_added",
            "group.member_removed",
            "group.deleted",
            "token.created",
            "token.revoked",
            "token.deleted",
            "account.password_reset",
            "account.disabled",
            "account.enabled",
            "account.password_changed",
            "account.two_step_on",
            "account.two_step_off",
            "account.two_step_reset",
            "engagement.created",
            "engagement.deleted",
            "account.locked",
        ],
        "{all:#?}"
    );
    let summary = |n: usize| all[n].2.as_str();
    // Who did it: nobody was signed in for the first three and the lockout.
    for n in [0, 1, 2, 20] {
        assert_eq!(all[n].0, "RFWT", "{}", summary(n));
    }
    for (n, entry) in all.iter().enumerate().take(20).skip(3) {
        assert_eq!(entry.0, ADMIN, "entry {n}: {}", entry.2);
    }
    assert!(summary(0).contains("a new RFWT"), "{}", summary(0));
    assert_eq!(summary(3), "Created the account vera (Vera Lim)");
    assert_eq!(
        summary(5),
        "Added vera (Vera Lim) to the group \"Red team\""
    );
    assert_eq!(summary(7), "Deleted the group \"Red team\"");
    assert!(
        summary(8).starts_with(
            "Created the API token \"ci runner\": scope read, not limited to one engagement, \
             expires 20"
        ),
        "{}",
        summary(8)
    );
    assert_eq!(summary(9), "Revoked the API token \"ci runner\"");
    assert!(summary(11).contains("vera (Vera Lim)"), "{}", summary(11));
    assert!(summary(17).contains("vera (Vera Lim)"), "{}", summary(17));
    assert!(summary(18).contains("\"Acme web\""), "{}", summary(18));
    assert!(summary(19).contains("\"Acme web\""), "{}", summary(19));
    assert!(
        summary(20).contains("vera (Vera Lim)") && summary(20).contains("5 wrong"),
        "{}",
        summary(20)
    );

    // An administrator reads it: the page, the list (newest first, filtered
    // by kind and by person) and the CSV, which is itself written down.
    let (status, log_page) = get(&router, "/admin/activity", Some(admin)).await;
    assert_eq!(status, StatusCode::OK);
    for expect in [
        "<h1>Activity</h1>",
        "href=\"/admin/activity/csv\"",
        "Created the account vera (Vera Lim)",
        "aria-label=\"Filter by person\"",
        "aria-label=\"Kind of entry\"",
        "Person: Anyone",
    ] {
        assert!(log_page.contains(expect), "the page lacks {expect}");
    }
    let (status, page) = get(&router, "/admin/users", Some(admin)).await;
    assert_eq!(status, StatusCode::OK);
    assert!(page.contains("href=\"/admin/activity\""), "the menu has it");

    let listed = done::<ListServerLog>(&router, admin, "show=&person=&from=&to=").await;
    let listed: Vec<serde_json::Value> = serde_json::from_str(&listed).unwrap();
    assert_eq!(listed.len(), 21);
    assert_eq!(listed[0]["action"], "account.locked");
    assert_eq!(listed[20]["action"], "log.started");
    let at = listed[0]["at"].as_str().unwrap();
    assert!(at.len() == 20 && at.ends_with('Z'), "UTC: {at}");
    let tokens = done::<ListServerLog>(&router, admin, "show=API+tokens").await;
    let tokens: Vec<serde_json::Value> = serde_json::from_str(&tokens).unwrap();
    assert_eq!(
        tokens
            .iter()
            .map(|e| e["action"].as_str().unwrap())
            .collect::<Vec<_>>(),
        ["token.deleted", "token.revoked", "token.created"]
    );
    let by_rfwt = done::<ListServerLog>(&router, admin, "show=Accounts&person=RFWT").await;
    let by_rfwt: Vec<serde_json::Value> = serde_json::from_str(&by_rfwt).unwrap();
    assert_eq!(by_rfwt.len(), 2, "the first account and the lockout");
    let older = done::<ListServerLog>(
        &router,
        admin,
        &format!("before={}", listed[18]["id"].as_i64().unwrap()),
    )
    .await;
    let older: Vec<serde_json::Value> = serde_json::from_str(&older).unwrap();
    assert_eq!(older.len(), 2);
    let people = done::<ListServerLogPeople>(&router, admin, "").await;
    assert_eq!(people, "[\"admin\",\"RFWT\"]");

    let (status, csv) = get(&router, "/admin/activity/csv", Some(admin)).await;
    assert_eq!(status, StatusCode::OK);
    assert!(csv.starts_with("\u{feff}Time (UTC),Actor,Action,Summary,Instance,Sequence,Hash\r\n"));
    assert_eq!(csv.matches("\r\n").count(), 23, "the header and 22 entries");
    assert!(csv.contains(",log.exported,Downloaded this log (CSV),"));

    // No password, code, secret or token in anything an entry says, in the
    // list an administrator is sent, or in the page.
    let mut said = String::new();
    for (actor, action, summary) in entries(&pool).await {
        said.push_str(&format!("{actor}\n{action}\n{summary}\n"));
    }
    for e in &listed {
        said.push_str(&format!(
            "{}\n{}\n{}\n",
            e["actor"], e["action"], e["summary"]
        ));
    }
    assert!(secrets.len() >= 30, "{}", secrets.len());
    for secret in &secrets {
        assert!(
            !said.contains(secret.as_str()),
            "{secret} is in the server log"
        );
        // The page holds other numbers (times, ids), so the six-digit codes
        // are looked for in the entries only.
        if secret.len() > 6 {
            assert!(
                !log_page.contains(secret.as_str()),
                "{secret} is in the page"
            );
        }
    }

    // Someone who is not an administrator gets nothing: not the list, not
    // the names, not the CSV, not the page. Nor does someone not signed in.
    let vera = vera.as_str();
    // Her session ended with the password reset; she signs in again once the
    // lock is lifted, as an administrator's reset does.
    assert_eq!(
        call::<ListServerLog>(&router, Some(vera), "show=").await.0,
        StatusCode::UNAUTHORIZED,
        "a session ended by a password reset reads nothing"
    );
    done::<ResetPassword>(
        &router,
        admin,
        &format!("user_id={vera_id}&password={VERA_PASSWORD}"),
    )
    .await;
    let vera = sign_in(&router, "vera", VERA_PASSWORD)
        .await
        .expect("vera signs in again");
    let vera = vera.as_str();
    for (who, expect) in [
        (Some(vera), StatusCode::FORBIDDEN),
        (None, StatusCode::UNAUTHORIZED),
    ] {
        let (status, text) = call::<ListServerLog>(&router, who, "show=").await;
        assert_eq!(status, expect);
        assert!(
            !text.contains("account.") && !text.contains("Vera Lim"),
            "{text}"
        );
        let (status, text) = call::<ListServerLogPeople>(&router, who, "").await;
        assert_eq!(status, expect);
        assert!(!text.contains("RFWT"), "{text}");
        let (status, text) = get(&router, "/admin/activity/csv", who).await;
        assert_eq!(status, expect);
        assert!(!text.contains("account."), "{text}");
    }
    let (status, page) = get(&router, "/admin/activity", Some(vera)).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert!(page.contains("Administrators only"));
    assert!(!page.contains("Created the account") && !page.contains("Download CSV"));
    let (_, page) = get(&router, "/", Some(vera)).await;
    assert!(!page.contains("/admin/activity"), "not in her menu");
    // Being refused wrote nothing; the only new entry is the second reset.
    let after = entries(&pool).await;
    assert_eq!(after.len(), 23);
    assert_eq!(after[22].1, "account.password_reset");

    let report = rfwt_app::backend::server_log::verify(&pool).await.unwrap();
    assert_eq!(report.problem, None);
    assert_eq!(report.entries, 23);
}

/// Runs `rfwt-server verify` on the database in `dir`.
fn verify(dir: &Path) -> (Option<i32>, String) {
    let output = std::process::Command::new(env!("CARGO_BIN_EXE_rfwt-server"))
        .arg("verify")
        .env("RFWT_DATABASE_URL", db_url(dir))
        .env_remove("RFWT_SECRETS_KEY_FILE")
        .env_remove("RFWT_SECRETS_PASSPHRASE")
        .output()
        .expect("rfwt-server runs");
    (
        output.status.code(),
        String::from_utf8_lossy(&output.stdout).into_owned(),
    )
}

#[tokio::test]
async fn verify_fails_when_the_server_log_was_changed() {
    let dir = TempDir::new("server-log-verify");
    database(dir.path()).await.close().await;

    // Untouched: the sample engagement's chain and the server log's.
    let (code, out) = verify(dir.path());
    assert_eq!(code, Some(0), "{out}");
    assert!(
        out.contains("ok      server log: 3 entries, head #3 "),
        "{out}"
    );
    assert!(out.contains("2 chains checked, 0 broken"), "{out}");

    // Someone with the database file edits an entry. The triggers refuse it
    // first; with them out of the way the chain shows it.
    let pool = connect(&db_url(dir.path())).await.unwrap();
    let edit = "UPDATE server_log SET summary = 'Created the first account, mallory' \
                WHERE action = 'account.created'";
    assert!(sqlx::query(edit).execute(&pool).await.is_err());
    sqlx::query("DROP TRIGGER server_log_is_append_only_update")
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query(edit).execute(&pool).await.unwrap();
    pool.close().await;

    let (code, out) = verify(dir.path());
    assert_eq!(code, Some(1), "{out}");
    assert!(
        out.contains("BROKEN  server log")
            && out.contains("entry 2 was changed after it was written"),
        "{out}"
    );
    assert!(out.contains("2 chains checked, 1 broken"), "{out}");
    // The engagement's own chain is still whole and still reported.
    assert!(out.contains("ok      engagement 1 "), "{out}");
}
