//! First run of a local workspace, in the browser.
//!
//! `rfwt-server local` starts a workspace that has no account yet and shows
//! this page instead of asking questions on a terminal (a container and a
//! double-clicked binary have none). The person either creates their account,
//! or opens the handoff file their PM sent, which turns the workspace into
//! their field copy of that engagement.
//!
//! Every request must carry the one-time setup code printed where RFWT was
//! started: inside a container the server cannot tell who is connecting, and
//! on a shared machine other users can reach the loopback port. The pages are
//! gone once setup is done.

use std::{
    collections::HashMap,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
};

use axum::{
    Form, Router,
    extract::{DefaultBodyLimit, Multipart, Query, State},
    http::{HeaderValue, StatusCode, header},
    response::{Html, IntoResponse, Redirect, Response},
    routing::{get, post},
};
use rfwt_app::backend::{
    AppError, AppState,
    auth::{activate_local_account, bootstrap_admin, validate_password},
    package::{self, Opened, PackageError, import},
};
use serde::Deserialize;

use crate::workspace::{Mode, Workspace};

/// Letters and digits that are hard to confuse when read aloud or copied.
const CODE_ALPHABET: &[u8] = b"ABCDEFGHJKMNPQRSTUVWXYZ23456789";
const CODE_LEN: usize = 10;

/// The pending first run of one workspace.
pub struct Setup {
    code: String,
    done: AtomicBool,
    workspace: Workspace,
    /// A handoff file that was opened and waits for the person to confirm the
    /// PM's fingerprint. Also the lock that keeps two setups from running at once.
    pending: tokio::sync::Mutex<Option<Opened>>,
}

impl Setup {
    /// A new pending setup with a fresh random code.
    pub fn new(workspace: Workspace) -> Result<Arc<Self>, String> {
        let mut code = String::with_capacity(CODE_LEN);
        while code.len() < CODE_LEN {
            let mut raw = [0u8; 16];
            getrandom::fill(&mut raw).map_err(|e| format!("no random numbers: {e}"))?;
            // Bytes past the last whole multiple of the alphabet are skipped,
            // so every character is equally likely.
            let limit = (u8::MAX as usize / CODE_ALPHABET.len() * CODE_ALPHABET.len()) as u8;
            for byte in raw {
                if byte < limit && code.len() < CODE_LEN {
                    code.push(CODE_ALPHABET[byte as usize % CODE_ALPHABET.len()] as char);
                }
            }
        }
        Ok(Arc::new(Setup {
            code,
            done: AtomicBool::new(false),
            workspace,
            pending: tokio::sync::Mutex::new(None),
        }))
    }

    /// The code as shown to the person: two groups of five.
    pub fn code(&self) -> String {
        format!(
            "{}-{}",
            &self.code[..CODE_LEN / 2],
            &self.code[CODE_LEN / 2..]
        )
    }

    pub fn is_done(&self) -> bool {
        self.done.load(Ordering::SeqCst)
    }

    /// Whether `given` is the setup code. Case, spaces and dashes are ignored;
    /// the comparison takes the same time wherever the first difference is.
    fn code_matches(&self, given: &str) -> bool {
        let given: Vec<u8> = given
            .bytes()
            .filter(|b| !b.is_ascii_whitespace() && *b != b'-')
            .map(|b| b.to_ascii_uppercase())
            .collect();
        let expected = self.code.as_bytes();
        if given.len() != expected.len() {
            return false;
        }
        given
            .iter()
            .zip(expected)
            .fold(0u8, |diff, (a, b)| diff | (a ^ b))
            == 0
    }
}

#[derive(Clone)]
struct SetupState {
    setup: Arc<Setup>,
    app: AppState,
}

/// The setup pages. Merged into the main router only while a setup is pending
/// at start; [`gate`] closes them once it is done.
pub fn routes(setup: Arc<Setup>, app: AppState) -> Router {
    Router::new()
        .route("/setup", get(page))
        .route("/setup/account", post(create_account))
        .route(
            "/setup/handoff",
            // No fixed limit: the file is taken in pieces to disk, and only
            // after the setup code, which the form sends first (see below).
            post(open_handoff).layer(DefaultBodyLimit::disable()),
        )
        .route("/setup/handoff/confirm", post(confirm_handoff))
        .layer(axum::middleware::from_fn(crate::security_headers))
        .with_state(SetupState { setup, app })
}

/// While setup is pending every page leads to it; afterwards the setup pages
/// lead to sign-in.
pub async fn gate(
    State(setup): State<Arc<Setup>>,
    request: axum::extract::Request,
    next: axum::middleware::Next,
) -> Response {
    let path = request.uri().path();
    let is_setup = path == "/setup" || path.starts_with("/setup/");
    if setup.is_done() {
        return if is_setup {
            Redirect::to("/login").into_response()
        } else {
            next.run(request).await
        };
    }
    if is_setup || path.starts_with("/pkg/") || path.starts_with("/favicon") {
        next.run(request).await
    } else {
        Redirect::to("/setup").into_response()
    }
}

/// `GET /setup[?code=…]`
async fn page(
    State(state): State<SetupState>,
    Query(query): Query<HashMap<String, String>>,
) -> Response {
    let code = query.get("code").map(String::as_str).unwrap_or("");
    render(StatusCode::OK, &start_page(&state.setup, code, None))
}

#[derive(Deserialize)]
struct AccountForm {
    #[serde(default)]
    code: String,
    #[serde(default)]
    username: String,
    #[serde(default)]
    password: String,
    #[serde(default)]
    repeat: String,
}

/// `POST /setup/account`: a new, empty workspace for the person who runs it.
async fn create_account(
    State(state): State<SetupState>,
    Form(form): Form<AccountForm>,
) -> Response {
    let setup = &state.setup;
    let _lock = setup.pending.lock().await;
    if setup.is_done() {
        return Redirect::to("/login").into_response();
    }
    let fail = |msg: &str| {
        render(
            StatusCode::UNPROCESSABLE_ENTITY,
            &start_page(setup, &form.code, Some(msg)),
        )
    };
    if !setup.code_matches(&form.code) {
        return fail("That setup code is not right. It is shown where RFWT was started.");
    }
    if form.password != form.repeat {
        return fail("The two passwords do not match.");
    }
    match bootstrap_admin(&state.app.pool, &form.username, form.password.clone()).await {
        // `false`: an account exists already, so there is nothing left to set up.
        Ok(_) => {
            setup.done.store(true, Ordering::SeqCst);
            Redirect::to("/login").into_response()
        }
        Err(AppError::Invalid(msg)) => fail(&msg),
        Err(e) => {
            eprintln!("setup: {e}");
            fail("The account could not be created. See the RFWT log.")
        }
    }
}

/// `POST /setup/handoff`: opens the PM's file and shows who signed it. Nothing
/// is imported until the person confirms.
///
/// Nobody is signed in yet, so the setup code is what allows the upload: the
/// form sends it before the file, and a file that arrives without the right
/// code before it is not read. The file then goes to disk as it arrives, up
/// to the package limit and only while enough disk is free.
async fn open_handoff(
    State(state): State<SetupState>,
    headers: axum::http::HeaderMap,
    mut form: Multipart,
) -> Response {
    use crate::package_io::{self, Refused};

    let setup = &state.setup;
    let files_dir = &state.app.files_dir;
    let limit = package_io::upload_limit();
    let (mut code, mut passphrase, mut upload) = (String::new(), String::new(), None);
    let mut refused = None;
    loop {
        match form.next_field().await {
            Ok(Some(field)) => match field.name() {
                Some("code") => code = field.text().await.unwrap_or_default(),
                Some("passphrase") => passphrase = field.text().await.unwrap_or_default(),
                Some("file") if setup.code_matches(&code) && !setup.is_done() => {
                    let taken = match package_io::admit(
                        files_dir,
                        package_io::declared_len(&headers),
                        limit,
                    ) {
                        Ok(()) => package_io::receive(field, files_dir, limit).await,
                        Err(why) => Err(why),
                    };
                    match taken {
                        Ok(received) => upload = Some(received),
                        Err(why) => {
                            refused = Some(why);
                            break;
                        }
                    }
                }
                _ => {}
            },
            Ok(None) => break,
            Err(_) => {
                upload = None;
                break;
            }
        }
    }
    let mut pending = setup.pending.lock().await;
    if setup.is_done() {
        return Redirect::to("/login").into_response();
    }
    let fail = |msg: &str| {
        render(
            StatusCode::UNPROCESSABLE_ENTITY,
            &start_page(setup, &code, Some(msg)),
        )
    };
    if !setup.code_matches(&code) {
        return fail("That setup code is not right. It is shown where RFWT was started.");
    }
    match refused {
        Some(Refused::TooLarge) => {
            return fail(
                "That file is larger than the largest package this RFWT takes \
                 (RFWT_MAX_PACKAGE_GB).",
            );
        }
        Some(Refused::DiskFull) => return fail(package::disk::MSG_DISK_FULL),
        Some(Refused::Failed) => {
            return fail("The upload broke off before the whole file arrived. Try again.");
        }
        None => {}
    }
    let Some(upload) = upload.filter(|u| u.len > 0) else {
        return fail("Choose the handoff file your PM sent (it ends in .rfwtpkg).");
    };
    // A handoff code is accepted however it was typed; anything else is a
    // passphrase the PM chose, exactly as typed. The evidence files of a
    // package written in pieces are unpacked beside the upload and checked;
    // they wait there, outside the workspace, until the person confirms.
    let opened = package::open_file_typed(&upload.path(), &passphrase, files_dir);
    drop(upload);
    let opened = match opened {
        Ok(opened) => opened,
        Err(PackageError::WrongPassphraseOrDamaged) => {
            return fail("Wrong code or passphrase, or the file is damaged.");
        }
        Err(PackageError::Invalid(m)) if m == package::disk::MSG_DISK_FULL => {
            return fail(package::disk::MSG_DISK_FULL);
        }
        Err(PackageError::Invalid(_)) => {
            return fail(
                "That file is an update for a copy that already exists. Ask your PM for a \
                 handoff file with a code.",
            );
        }
        Err(PackageError::Format(_)) => {
            return fail("That is not an RFWT handoff file, or a newer RFWT made it.");
        }
        Err(e) => {
            eprintln!("setup: handoff file refused: {e}");
            return fail("The file failed its integrity checks and was not opened.");
        }
    };
    if opened.manifest.kind != package::Kind::Issue {
        return fail("That file is a return for the PM. Ask your PM for the handoff file.");
    }
    let pentesters = import::pentesters(&opened);
    if pentesters.is_empty() {
        return fail(
            "This engagement has no pentester. Ask your PM to add you and send the file again.",
        );
    }
    let html = confirm_page(setup, &opened, &pentesters, None);
    *pending = Some(opened);
    render(StatusCode::OK, &html)
}

#[derive(Deserialize)]
struct ConfirmForm {
    #[serde(default)]
    code: String,
    #[serde(default)]
    username: String,
    #[serde(default)]
    password: String,
    #[serde(default)]
    repeat: String,
    /// Present when the box is ticked.
    confirmed: Option<String>,
}

/// `POST /setup/handoff/confirm`: imports the opened file as this
/// workspace's engagement and sets the pentester's password.
async fn confirm_handoff(
    State(state): State<SetupState>,
    Form(form): Form<ConfirmForm>,
) -> Response {
    let setup = &state.setup;
    let mut pending = setup.pending.lock().await;
    if setup.is_done() {
        return Redirect::to("/login").into_response();
    }
    if !setup.code_matches(&form.code) {
        return render(
            StatusCode::UNPROCESSABLE_ENTITY,
            &start_page(
                setup,
                "",
                Some("That setup code is not right. It is shown where RFWT was started."),
            ),
        );
    }
    let Some(opened) = pending.as_ref() else {
        return render(
            StatusCode::UNPROCESSABLE_ENTITY,
            &start_page(setup, &form.code, Some("Choose the handoff file again.")),
        );
    };
    let pentesters = import::pentesters(opened);
    let again = |msg: &str| {
        render(
            StatusCode::UNPROCESSABLE_ENTITY,
            &confirm_page(setup, opened, &pentesters, Some(msg)),
        )
    };
    // Opened with the PM's code: the code already says who sent it and who
    // it is for. Otherwise the person compares the fingerprint.
    let by_code = handed_to(opened);
    let username = by_code.unwrap_or(form.username.as_str()).to_owned();
    if by_code.is_none() && form.confirmed.is_none() {
        return again("Compare the fingerprint with your PM and tick the box before going on.");
    }
    if form.password != form.repeat {
        return again("The two passwords do not match.");
    }
    // Checked before importing: a refused password afterwards would leave an
    // imported engagement with an account nobody can sign in to.
    if let Err(e) = validate_password(&form.password) {
        return again(&e.to_string());
    }
    let imported = match import::import_issue(
        &state.app.pool,
        &state.app.files_dir,
        opened,
        &username,
        by_code.is_none(),
    )
    .await
    {
        Ok(imported) => imported,
        Err(PackageError::Invalid(msg) | PackageError::Rejected(msg)) => return again(&msg),
        Err(e) => {
            eprintln!("setup: import failed: {e}");
            *pending = None;
            return render(
                StatusCode::UNPROCESSABLE_ENTITY,
                &start_page(
                    setup,
                    &form.code,
                    Some("The file could not be imported. See the RFWT log."),
                ),
            );
        }
    };
    *pending = None;
    // From here the workspace holds the engagement: setup never runs again.
    setup.done.store(true, Ordering::SeqCst);
    if let Err(e) = setup.workspace.set_mode(Mode::Field) {
        eprintln!("setup: {e}");
    }
    if let Err(e) =
        activate_local_account(&state.app.pool, imported.user_id, form.password.clone()).await
    {
        eprintln!("setup: password for {} not set: {e}", imported.username);
        return render(
            StatusCode::INTERNAL_SERVER_ERROR,
            &document(
                "Password not set",
                &format!(
                    "<h1>Imported, but the password was not set</h1>\
                     <p class=\"form-error\" role=\"alert\">The engagement is in this workspace. \
                     Stop RFWT and run <span class=\"mono\">rfwt-server open {}</span> in a \
                     terminal once to set the password.</p>",
                    escape(&setup.workspace.dir.display().to_string())
                ),
            ),
        );
    }
    Redirect::to("/login").into_response()
}

/// The person a handoff file is for, when it was opened with the PM's
/// generated code (see `rfwt_app::backend::package::pairing`).
fn handed_to(opened: &Opened) -> Option<&str> {
    opened.handoff().map(|(_, for_user)| for_user)
}

fn render(status: StatusCode, html: &str) -> Response {
    let mut response = (status, Html(html.to_owned())).into_response();
    let headers = response.headers_mut();
    // No scripts at all; styles and form posts only from this origin.
    headers.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(
            "default-src 'none'; style-src 'self'; img-src 'self'; form-action 'self'; \
             base-uri 'none'; frame-ancestors 'none'",
        ),
    );
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

/// Text placed into HTML, including attribute values.
fn escape(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            c => out.push(c),
        }
    }
    out
}

/// A fingerprint in groups of four, as the Handoff page shows it.
fn group4(text: &str) -> String {
    text.as_bytes()
        .chunks(4)
        .map(|chunk| String::from_utf8_lossy(chunk).into_owned())
        .collect::<Vec<_>>()
        .join(" ")
}

const MAIN: &str =
    "mx-auto flex min-h-dvh w-full max-w-[34rem] flex-col justify-center gap-5 px-4 py-8";
const PANEL: &str = "flex flex-col gap-4 rounded-base border border-rule bg-panel p-6 max-md:p-4";
const FORM: &str = "flex flex-col items-stretch gap-4";
const LEAD: &str = "text-base leading-[20px] text-ink-muted";
const NOTE: &str = "text-sm leading-[1.5] text-ink-muted";
const FINGERPRINT: &str =
    "mono rounded-base border border-rule bg-ground px-3 py-2 text-md break-all";

fn document(title: &str, body: &str) -> String {
    format!(
        "<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"utf-8\">\
         <meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\
         <title>{title} | RFWT</title>\
         <link rel=\"icon\" type=\"image/svg+xml\" href=\"/favicon.svg\">\
         <link rel=\"stylesheet\" href=\"/pkg/rfwt.css\"></head>\
         <body><main id=\"main\" class=\"{MAIN}\">{body}</main></body></html>",
        title = escape(title),
    )
}

fn error_block(error: Option<&str>) -> String {
    error
        .map(|msg| format!("<p class=\"form-error\" role=\"alert\">{}</p>", escape(msg)))
        .unwrap_or_default()
}

fn code_field(id: &str, value: &str) -> String {
    format!(
        "<div class=\"field\"><label for=\"{id}\">Setup code</label>\
         <input id=\"{id}\" name=\"code\" class=\"mono\" value=\"{}\" autocomplete=\"off\" \
         spellcheck=\"false\" autocapitalize=\"characters\" required \
         aria-describedby=\"{id}-help\">\
         <p id=\"{id}-help\" class=\"help\">Shown where RFWT was started: in the terminal, or in \
         the container log.</p></div>",
        escape(value)
    )
}

fn password_fields(prefix: &str) -> String {
    format!(
        "<div class=\"field\"><label for=\"{prefix}-password\">Password</label>\
         <input id=\"{prefix}-password\" name=\"password\" type=\"password\" \
         autocomplete=\"new-password\" required aria-describedby=\"{prefix}-password-help\">\
         <p id=\"{prefix}-password-help\" class=\"help\">12 characters or more.</p></div>\
         <div class=\"field\"><label for=\"{prefix}-repeat\">Repeat password</label>\
         <input id=\"{prefix}-repeat\" name=\"repeat\" type=\"password\" \
         autocomplete=\"new-password\" required></div>"
    )
}

/// The first page: the two ways to start.
fn start_page(setup: &Setup, code: &str, error: Option<&str>) -> String {
    let folder = escape(&setup.workspace.dir.display().to_string());
    let body = format!(
        "<header class=\"flex flex-col gap-2\"><h1>Set up this RFWT</h1>\
         <p class=\"{LEAD}\">This RFWT runs on this machine only. Its data is kept in \
         <span class=\"mono\">{folder}</span>.</p>\
         <p class=\"{NOTE}\">RFWT does not encrypt that folder. Keep it on an encrypted disk or \
         volume, above all on a USB stick.</p></header>\
         {error}\
         <section class=\"{PANEL}\" aria-labelledby=\"handoff-title\">\
         <h2 id=\"handoff-title\">Open a handoff file</h2>\
         <p class=\"{LEAD}\">Your PM sent you an engagement to work on.</p>\
         <form class=\"{FORM}\" method=\"post\" action=\"/setup/handoff\" \
         enctype=\"multipart/form-data\">\
         {code_a}\
         <div class=\"field\"><label for=\"file\">Handoff file</label>\
         <input id=\"file\" name=\"file\" type=\"file\" accept=\".rfwtpkg\" required></div>\
         <div class=\"field\"><label for=\"passphrase\">Handoff code</label>\
         <input id=\"passphrase\" name=\"passphrase\" class=\"mono\" autocomplete=\"off\" \
         spellcheck=\"false\" autocapitalize=\"characters\" required \
         aria-describedby=\"passphrase-help\">\
         <p id=\"passphrase-help\" class=\"help\">Your PM tells you this code. If they gave \
         you a passphrase instead, type that.</p></div>\
         <button type=\"submit\" class=\"btn primary\">Open the file</button></form></section>\
         <section class=\"{PANEL}\" aria-labelledby=\"new-title\">\
         <h2 id=\"new-title\">Start a new workspace</h2>\
         <p class=\"{LEAD}\">You run the engagements here and hand them to others.</p>\
         <form class=\"{FORM}\" method=\"post\" action=\"/setup/account\">\
         {code_b}\
         <div class=\"field\"><label for=\"username\">Username</label>\
         <input id=\"username\" name=\"username\" autocomplete=\"username\" spellcheck=\"false\" \
         autocapitalize=\"none\" required></div>\
         {passwords}\
         <button type=\"submit\" class=\"btn\">Create my account</button></form></section>",
        error = error_block(error),
        code_a = code_field("code-handoff", code),
        code_b = code_field("code-new", code),
        passwords = password_fields("new"),
    );
    document("Set up", &body)
}

/// The second page of a handoff: who signed the file, who you are, your password.
fn confirm_page(
    setup: &Setup,
    opened: &Opened,
    pentesters: &[String],
    error: Option<&str>,
) -> String {
    if let Some(person) = handed_to(opened) {
        let body = format!(
            "<header class=\"flex flex-col gap-2\"><h1>Almost there</h1>\
             <p class=\"{LEAD}\">Engagement: <strong>{engagement}</strong>, handed to \
             <strong>{person}</strong>.</p>\
             <p class=\"{NOTE}\">The code matched, so this file comes from the PM who gave it \
             to you.</p></header>\
             {error}\
             <section class=\"{PANEL}\" aria-labelledby=\"password-title\">\
             <h2 id=\"password-title\">Choose your password for this machine</h2>\
             <form class=\"{FORM}\" method=\"post\" action=\"/setup/handoff/confirm\">\
             <input type=\"hidden\" name=\"code\" value=\"{code}\">\
             {passwords}\
             <button type=\"submit\" class=\"btn primary\">Import and continue</button></form>\
             </section>",
            engagement = escape(&opened.manifest.engagement_name),
            person = escape(person),
            error = error_block(error),
            code = escape(&setup.code()),
            passwords = password_fields("field"),
        );
        return document("Almost there", &body);
    }
    let options: String = pentesters
        .iter()
        .map(|name| format!("<option value=\"{0}\">{0}</option>", escape(name)))
        .collect();
    let body = format!(
        "<header class=\"flex flex-col gap-2\"><h1>Check the handoff</h1>\
         <p class=\"{LEAD}\">Engagement: <strong>{engagement}</strong></p></header>\
         {error}\
         <section class=\"{PANEL}\" aria-labelledby=\"check-title\">\
         <h2 id=\"check-title\">Is it from your PM?</h2>\
         <p class=\"{LEAD}\">Ask your PM to read out the fingerprint of their RFWT (on the \
         engagement's Handoff page). It must be exactly:</p>\
         <p class=\"{FINGERPRINT}\">{fingerprint}</p>\
         <form class=\"{FORM}\" method=\"post\" action=\"/setup/handoff/confirm\">\
         <input type=\"hidden\" name=\"code\" value=\"{code}\">\
         <label class=\"flex items-start gap-2\"><input type=\"checkbox\" name=\"confirmed\" \
         value=\"yes\" required><span>I compared it with my PM and it matches.</span></label>\
         <div class=\"field\"><label for=\"who\">You are</label>\
         <select id=\"who\" name=\"username\" required>{options}</select></div>\
         {passwords}\
         <button type=\"submit\" class=\"btn primary\">Import and continue</button></form>\
         <p class=\"{NOTE}\">If the fingerprint differs, close this page and tell your PM. \
         Nothing has been imported.</p></section>",
        engagement = escape(&opened.manifest.engagement_name),
        error = error_block(error),
        fingerprint = escape(&group4(&opened.manifest.signer.instance_id)),
        code = escape(&setup.code()),
        passwords = password_fields("field"),
    );
    document("Check the handoff", &body)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn setup() -> Arc<Setup> {
        Setup::new(Workspace {
            dir: std::path::PathBuf::from("/tmp/rfwt-data"),
            mode: Mode::Hub,
            port: 3000,
        })
        .unwrap()
    }

    #[test]
    fn the_code_is_random_and_readable() {
        let (a, b) = (setup(), setup());
        assert_ne!(a.code(), b.code());
        let code = a.code();
        assert_eq!(code.len(), CODE_LEN + 1);
        assert_eq!(code.as_bytes()[CODE_LEN / 2], b'-');
        assert!(
            code.bytes()
                .all(|c| c == b'-' || CODE_ALPHABET.contains(&c))
        );
    }

    #[test]
    fn only_the_right_code_is_accepted() {
        let s = setup();
        let code = s.code();
        assert!(s.code_matches(&code));
        // As a person types it: lower case, spaces, no dash.
        assert!(s.code_matches(&format!(" {} ", code.to_lowercase().replace('-', " "))));
        assert!(!s.code_matches(""));
        assert!(!s.code_matches(&code[..code.len() - 1]));
        let mut wrong = code.into_bytes();
        wrong[0] = if wrong[0] == b'A' { b'B' } else { b'A' };
        assert!(!s.code_matches(std::str::from_utf8(&wrong).unwrap()));
    }

    #[test]
    fn text_from_a_package_cannot_become_markup() {
        assert_eq!(
            escape("<script>alert(\"x\")</script> & 'y'"),
            "&lt;script&gt;alert(&quot;x&quot;)&lt;/script&gt; &amp; &#39;y&#39;"
        );
        assert_eq!(group4("b6dccaf109ed"), "b6dc caf1 09ed");
    }
}
