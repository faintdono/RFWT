// The release build of this crate monomorphizes every page's view type together;
// the deepest ones (finding detail, checklist rows) exceed rustc's default limit
// of 128 ("queries overflow the depth limit", E0275).
#![recursion_limit = "256"]

mod api_routes;

use std::path::PathBuf;

use axum::{
    Router,
    body::Body,
    extract::{DefaultBodyLimit, Multipart, Path, State},
    http::{HeaderMap, HeaderValue, StatusCode, header},
    response::{IntoResponse, Redirect, Response},
    routing::{get, post},
};
use leptos::prelude::*;
use leptos_axum::{LeptosRoutes, generate_route_list};
use rfwt_app::{
    App,
    backend::{
        AppError, AppState, activity,
        auth::{Need, authorize, bootstrap_admin, user_from_headers},
        checklists, connect,
        files::{
            MAX_LOGO_BYTES, MAX_UPLOAD_BYTES, owner_engagement, store_brand_logo, store_screenshot,
        },
        report,
    },
    model::EvidenceOwner,
    shell,
};

/// Router state: Leptos options for rendering plus the app's database and file store.
#[derive(Clone)]
pub(crate) struct ServerState {
    leptos: LeptosOptions,
    pub(crate) app: AppState,
}

impl axum::extract::FromRef<ServerState> for LeptosOptions {
    fn from_ref(state: &ServerState) -> Self {
        state.leptos.clone()
    }
}

fn env_or(name: &str, default: &str) -> String {
    std::env::var(name).unwrap_or_else(|_| default.to_owned())
}

const FAVICON_SVG: &str = r##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 32 32"><rect width="32" height="32" rx="6" fill="#0b1120"/><rect x="9" y="9" width="14" height="14" rx="3" fill="#6aa2ff"/></svg>"##;

async fn favicon() -> Response {
    (
        StatusCode::OK,
        [
            (header::CONTENT_TYPE, "image/svg+xml; charset=utf-8"),
            (header::CACHE_CONTROL, "public, max-age=86400"),
        ],
        FAVICON_SVG,
    )
        .into_response()
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    // Reads [[workspace.metadata.leptos]] from Cargo.toml (or LEPTOS_* env vars in production).
    let conf = get_configuration(None)?;
    let leptos_options = conf.leptos_options;
    let addr = leptos_options.site_addr;

    let pool = connect(&env_or("RFWT_DATABASE_URL", "sqlite://rfwt.db")).await?;
    if let (Ok(username), Ok(password)) = (
        std::env::var("RFWT_ADMIN_USERNAME"),
        std::env::var("RFWT_ADMIN_PASSWORD"),
    ) && bootstrap_admin(&pool, &username, password)
        .await
        .map_err(|e| format!("could not create the first administrator: {e}"))?
    {
        println!("created administrator {username}");
    }

    let seed_only = std::env::args().any(|a| a == "--seed-example");
    let seed_on_start = matches!(
        std::env::var("RFWT_SEED_EXAMPLE").ok().as_deref(),
        Some("1" | "true" | "yes")
    );
    if seed_only || seed_on_start {
        match rfwt_app::backend::example::seed_example_for_first_admin(&pool).await {
            Ok(Some(id)) => println!(
                "seeded example engagement '{}' (id {id})",
                rfwt_app::backend::example::EXAMPLE_ENGAGEMENT_NAME
            ),
            Ok(None) => println!(
                "example engagement '{}' already exists",
                rfwt_app::backend::example::EXAMPLE_ENGAGEMENT_NAME
            ),
            Err(e) => return Err(format!("could not seed example engagement: {e:?}").into()),
        }
        if seed_only {
            return Ok(());
        }
    }

    let app = AppState {
        pool,
        files_dir: PathBuf::from(env_or("RFWT_FILES_DIR", "data/files")),
    };

    let routes = generate_route_list(App);
    let state = ServerState {
        leptos: leptos_options.clone(),
        app: app.clone(),
    };

    let fallback_app = app.clone();
    let router = Router::new()
        // Headroom over the file limit for the other form fields and multipart framing.
        .route(
            "/upload",
            post(upload).layer(DefaultBodyLimit::max(MAX_UPLOAD_BYTES + 64 * 1024)),
        )
        .route("/files/{id}", get(evidence_file))
        .route("/files/{id}/download", get(evidence_download))
        .route("/brand/logo", get(brand_logo_file))
        .route("/favicon.ico", get(favicon))
        .route("/favicon.svg", get(favicon))
        .route(
            "/admin/brand/logo",
            post(brand_logo_upload).layer(DefaultBodyLimit::max(MAX_LOGO_BYTES + 64 * 1024)),
        )
        .route(
            "/engagements/{id}/checklist/csv",
            get(engagement_checklist_csv),
        )
        .route("/checklists/{id}/csv", get(template_csv))
        .route("/engagements/{id}/activity/csv", get(activity_csv))
        .route("/engagements/{id}/oplog/csv", get(oplog_csv))
        .route("/engagements/{id}/report.md", get(report_markdown))
        .route("/engagements/{id}/export.json", get(export_json))
        .merge(api_routes::router())
        .leptos_routes_with_context(
            &state,
            routes,
            move || {
                provide_context(app.clone());
                // Per-request nonce for the page CSP (see backend::security).
                leptos::nonce::provide_nonce();
            },
            {
                let leptos_options = leptos_options.clone();
                move || shell(leptos_options.clone())
            },
        )
        // Unknown URLs render the app's not-found page: same context and nonce.
        .fallback(leptos_axum::file_and_error_handler_with_context::<
            ServerState,
            _,
        >(
            {
                let app = fallback_app;
                move || {
                    provide_context(app.clone());
                    leptos::nonce::provide_nonce();
                }
            },
            shell,
        ))
        .layer(axum::middleware::from_fn(security_headers))
        .with_state(state);

    let listener = tokio::net::TcpListener::bind(&addr).await?;
    println!("listening on http://{addr}");
    axum::serve(listener, router.into_make_service()).await?;
    Ok(())
}

/// Baseline security headers on every response. Pages set their own nonce CSP;
/// anything else (server functions, files, CSV) gets a deny-all policy.
async fn security_headers(
    request: axum::extract::Request,
    next: axum::middleware::Next,
) -> Response {
    let mut response = next.run(request).await;
    let h = response.headers_mut();
    for (name, value) in [
        (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
        (header::X_FRAME_OPTIONS, "DENY"),
        (header::REFERRER_POLICY, "no-referrer"),
        (header::STRICT_TRANSPORT_SECURITY, "max-age=31536000"),
        (
            header::HeaderName::from_static("cross-origin-opener-policy"),
            "same-origin",
        ),
        (
            header::HeaderName::from_static("permissions-policy"),
            "camera=(), microphone=(), geolocation=()",
        ),
    ] {
        h.entry(name).or_insert(HeaderValue::from_static(value));
    }
    h.entry(header::CONTENT_SECURITY_POLICY)
        .or_insert(HeaderValue::from_static(
            "default-src 'none'; frame-ancestors 'none'",
        ));
    response
}

/// `POST /upload`: multipart screenshot upload from a finding or a checklist item.
/// Redirects back with `?upload=<code>` so the page can show the outcome.
async fn upload(
    State(state): State<ServerState>,
    headers: HeaderMap,
    mut form: Multipart,
) -> Response {
    let app = &state.app;
    let Ok(Some(user)) = user_from_headers(&app.pool, &headers).await else {
        return Redirect::to("/login").into_response();
    };

    let (mut finding_id, mut item_id, mut title, mut original_name, mut bytes) =
        (None, None, String::new(), String::new(), None);
    loop {
        match form.next_field().await {
            Ok(Some(field)) => match field.name() {
                Some("finding_id") => {
                    finding_id = field.text().await.ok().and_then(|v| v.parse::<i64>().ok())
                }
                Some("checklist_item_id") => {
                    item_id = field.text().await.ok().and_then(|v| v.parse::<i64>().ok())
                }
                Some("title") => title = field.text().await.unwrap_or_default(),
                Some("file") => {
                    original_name = field.file_name().unwrap_or_default().to_owned();
                    match field.bytes().await {
                        Ok(b) => bytes = Some(b),
                        Err(_) => return StatusCode::PAYLOAD_TOO_LARGE.into_response(),
                    }
                }
                // `id` (the engagement) is ignored: it is derived from the owner.
                _ => {}
            },
            Ok(None) => break,
            Err(_) => return StatusCode::BAD_REQUEST.into_response(),
        }
    }
    let owner = match (finding_id, item_id) {
        (Some(f), None) => EvidenceOwner::Finding(f),
        (None, Some(i)) => EvidenceOwner::ChecklistItem(i),
        _ => return StatusCode::BAD_REQUEST.into_response(),
    };

    // Authorize against the owner's real engagement, never a client-supplied ID.
    let engagement_id = match owner_engagement(&app.pool, owner).await {
        Ok(id) => id,
        Err(e) => return (e.status(), e.to_string()).into_response(),
    };
    let back = |code: &str| {
        let page = match owner {
            EvidenceOwner::Finding(f) => {
                format!("/engagements/{engagement_id}/findings/{f}?upload={code}")
            }
            // Reopen the same checklist item on return.
            EvidenceOwner::ChecklistItem(i) => {
                format!("/engagements/{engagement_id}/checklist?item={i}&upload={code}")
            }
        };
        Redirect::to(&page).into_response()
    };
    match authorize(&app.pool, &user, engagement_id, Need::Contribute).await {
        Ok(_) => {}
        Err(AppError::Forbidden) => return back("denied"),
        Err(e) => return (e.status(), e.to_string()).into_response(),
    }

    let bytes = bytes.unwrap_or_default();
    let result = store_screenshot(
        &app.pool,
        &app.files_dir,
        engagement_id,
        owner,
        user.id,
        &title,
        &original_name,
        &bytes,
    )
    .await;
    if let Ok(saved) = &result {
        let owner_label = activity::owner_label(&app.pool, owner)
            .await
            .unwrap_or_default();
        let summary =
            activity::describe_evidence("screenshot", title.trim(), &owner_label, &saved.sha256);
        let (action, verb) = if saved.reused {
            ("evidence.linked", "Linked existing")
        } else {
            ("evidence.added", "Uploaded")
        };
        let _ = activity::record(
            &app.pool,
            engagement_id,
            &user,
            action,
            format!("{verb} {summary}"),
        )
        .await;
    }
    back(match result {
        Ok(saved) if saved.reused => "linked",
        Ok(_) => "ok",
        Err(AppError::Invalid(msg)) => match msg.as_str() {
            m if m.starts_with("Only ") => "type",
            m if m.starts_with("File is larger") => "size",
            m if m.starts_with("Choose a file") => "empty",
            _ => "title",
        },
        Err(_) => "error",
    })
}

/// A CSV download: UTF-8 with a byte order mark so spreadsheets read non-ASCII correctly.
fn csv_download(file_name: &str, csv: String) -> Response {
    // The byte-order mark makes spreadsheet apps read the file as UTF-8.
    download(
        "text/csv; charset=utf-8",
        file_name,
        format!("\u{feff}{csv}"),
    )
}

/// A private, uncached attachment.
fn download(content_type: &'static str, file_name: &str, body: String) -> Response {
    (
        [
            (header::CONTENT_TYPE, HeaderValue::from_static(content_type)),
            (
                header::CONTENT_DISPOSITION,
                HeaderValue::from_str(&attachment_header(0, file_name))
                    .unwrap_or_else(|_| HeaderValue::from_static("attachment")),
            ),
            (
                header::CACHE_CONTROL,
                HeaderValue::from_static("private, no-store"),
            ),
            (
                header::X_CONTENT_TYPE_OPTIONS,
                HeaderValue::from_static("nosniff"),
            ),
        ],
        body,
    )
        .into_response()
}

/// Lowercase file-name slug: letters and digits, words joined by hyphens.
fn slug(name: &str) -> String {
    let s: String = name
        .chars()
        .map(|c| {
            if c.is_alphanumeric() {
                c.to_ascii_lowercase()
            } else {
                ' '
            }
        })
        .collect();
    let s = s.split_whitespace().collect::<Vec<_>>().join("-");
    if s.is_empty() {
        "checklist".to_owned()
    } else {
        s
    }
}

/// `GET /engagements/{id}/checklist/csv`: checklist results, for members only.
async fn engagement_checklist_csv(
    State(state): State<ServerState>,
    headers: HeaderMap,
    Path(id): Path<i64>,
) -> Response {
    let result = async {
        let app = &state.app;
        let user = user_from_headers(&app.pool, &headers)
            .await?
            .ok_or(AppError::Unauthorized)?;
        authorize(&app.pool, &user, id, Need::Read).await?;
        let (name,): (String,) = sqlx::query_as("SELECT name FROM engagements WHERE id = ?")
            .bind(id)
            .fetch_one(&app.pool)
            .await?;
        let csv = checklists::engagement_csv(&app.pool, id).await?;
        activity::record(
            &app.pool,
            id,
            &user,
            "export.checklist",
            "Exported the checklist results (CSV)",
        )
        .await?;
        Ok::<_, AppError>(csv_download(&format!("{}-checklist.csv", slug(&name)), csv))
    }
    .await;
    result.unwrap_or_else(|e| (e.status(), e.to_string()).into_response())
}

/// `GET /engagements/{id}/activity/csv`: the activity log, for members only.
/// The export itself is logged.
async fn activity_csv(
    State(state): State<ServerState>,
    headers: HeaderMap,
    Path(id): Path<i64>,
) -> Response {
    let result = async {
        let app = &state.app;
        let user = user_from_headers(&app.pool, &headers)
            .await?
            .ok_or(AppError::Unauthorized)?;
        authorize(&app.pool, &user, id, Need::Read).await?;
        let (name,): (String,) = sqlx::query_as("SELECT name FROM engagements WHERE id = ?")
            .bind(id)
            .fetch_one(&app.pool)
            .await?;
        activity::record(
            &app.pool,
            id,
            &user,
            "export.activity",
            "Exported the activity log (CSV)",
        )
        .await?;
        let csv = activity::csv(&app.pool, id).await?;
        Ok::<_, AppError>(csv_download(&format!("{}-activity.csv", slug(&name)), csv))
    }
    .await;
    result.unwrap_or_else(|e| (e.status(), e.to_string()).into_response())
}

/// `GET /engagements/{id}/report.md`: a Markdown report draft, for members.
async fn report_markdown(
    State(state): State<ServerState>,
    headers: HeaderMap,
    Path(id): Path<i64>,
) -> Response {
    export(&state, &headers, id, Export::Markdown).await
}

/// `GET /engagements/{id}/export.json`: everything a report is built from.
async fn export_json(
    State(state): State<ServerState>,
    headers: HeaderMap,
    Path(id): Path<i64>,
) -> Response {
    export(&state, &headers, id, Export::Json).await
}

enum Export {
    Json,
    Markdown,
}

/// Engagement exports for members. Both include evidence, so both are logged.
async fn export(state: &ServerState, headers: &HeaderMap, id: i64, format: Export) -> Response {
    let result = async {
        let app = &state.app;
        let user = user_from_headers(&app.pool, headers)
            .await?
            .ok_or(AppError::Unauthorized)?;
        authorize(&app.pool, &user, id, Need::Read).await?;
        let data = report::collect(&app.pool, id).await?;
        let name = slug(&data.engagement.name);
        let (action, summary, response) = match format {
            Export::Json => (
                "export.json",
                "Exported the engagement (JSON)",
                download(
                    "application/json",
                    &format!("{name}-export.json"),
                    report::json(&data)?,
                ),
            ),
            Export::Markdown => (
                "export.report",
                "Exported a report draft (Markdown)",
                download(
                    "text/markdown; charset=utf-8",
                    &format!("{name}-report.md"),
                    report::markdown(&data),
                ),
            ),
        };
        activity::record(&app.pool, id, &user, action, summary).await?;
        Ok::<_, AppError>(response)
    }
    .await;
    result.unwrap_or_else(|e| (e.status(), e.to_string()).into_response())
}

/// `GET /engagements/{id}/oplog/csv`: the operation log, for members only.
async fn oplog_csv(
    State(state): State<ServerState>,
    headers: HeaderMap,
    Path(id): Path<i64>,
) -> Response {
    let result = async {
        let app = &state.app;
        let user = user_from_headers(&app.pool, &headers)
            .await?
            .ok_or(AppError::Unauthorized)?;
        authorize(&app.pool, &user, id, Need::Read).await?;
        let (name,): (String,) = sqlx::query_as("SELECT name FROM engagements WHERE id = ?")
            .bind(id)
            .fetch_one(&app.pool)
            .await?;
        activity::record(
            &app.pool,
            id,
            &user,
            "export.oplog",
            "Exported the operation log (CSV)",
        )
        .await?;
        let csv = rfwt_app::backend::oplog::csv(&app.pool, id).await?;
        Ok::<_, AppError>(csv_download(
            &format!("{}-operation-log.csv", slug(&name)),
            csv,
        ))
    }
    .await;
    result.unwrap_or_else(|e| (e.status(), e.to_string()).into_response())
}

/// `GET /checklists/{id}/csv`: a checklist template, for any signed-in user.
async fn template_csv(
    State(state): State<ServerState>,
    headers: HeaderMap,
    Path(id): Path<i64>,
) -> Response {
    let result = async {
        let app = &state.app;
        user_from_headers(&app.pool, &headers)
            .await?
            .ok_or(AppError::Unauthorized)?;
        let (name, csv) = checklists::template_csv(&app.pool, id).await?;
        Ok::<_, AppError>(csv_download(&format!("{}.csv", slug(&name)), csv))
    }
    .await;
    result.unwrap_or_else(|e| (e.status(), e.to_string()).into_response())
}

/// How a stored file is sent: shown in the browser, or saved under its original name.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Disposition {
    Inline,
    Download,
}

/// `GET /brand/logo`: serves the workspace's uploaded company CI logo (if any).
async fn brand_logo_file(State(state): State<ServerState>) -> Response {
    serve_brand_logo(&state.app)
        .await
        .unwrap_or_else(|e| (e.status(), e.to_string()).into_response())
}

async fn serve_brand_logo(app: &AppState) -> Result<Response, AppError> {
    let row: Option<(Option<String>, Option<String>)> =
        sqlx::query_as("SELECT logo_file_name, logo_mime FROM workspace_settings WHERE id = 1")
            .fetch_optional(&app.pool)
            .await?;
    let (Some(file_name), Some(mime)) = row.unwrap_or((None, None)) else {
        return Err(AppError::NotFound);
    };
    if !file_name.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(AppError::NotFound);
    }
    let bytes = tokio::fs::read(app.files_dir.join(&file_name)).await?;
    let mime = HeaderValue::from_str(&mime).map_err(|_| AppError::Internal)?;
    Ok((
        [
            (header::CONTENT_TYPE, mime),
            (
                header::X_CONTENT_TYPE_OPTIONS,
                HeaderValue::from_static("nosniff"),
            ),
            (
                header::CONTENT_DISPOSITION,
                HeaderValue::from_static("inline; filename=\"brand-logo\""),
            ),
            (
                header::CACHE_CONTROL,
                HeaderValue::from_static("public, max-age=300"),
            ),
        ],
        bytes,
    )
        .into_response())
}

/// `POST /admin/brand/logo`: administrator multipart upload for the company CI logo.
async fn brand_logo_upload(
    State(state): State<ServerState>,
    headers: HeaderMap,
    mut multipart: Multipart,
) -> Response {
    let app = &state.app;
    let user = match user_from_headers(&app.pool, &headers).await {
        Ok(Some(u)) => u,
        Ok(None) => return Redirect::to("/login").into_response(),
        Err(e) => return (e.status(), e.to_string()).into_response(),
    };
    if !user.is_admin {
        return Redirect::to("/admin/customization?logo=denied").into_response();
    }
    let mut bytes = None;
    loop {
        match multipart.next_field().await {
            Ok(Some(field)) if field.name() == Some("file") => {
                let data = match field.bytes().await {
                    Ok(d) => d,
                    Err(_) => {
                        return Redirect::to("/admin/customization?logo=size").into_response();
                    }
                };
                if data.len() > MAX_LOGO_BYTES {
                    return Redirect::to("/admin/customization?logo=size").into_response();
                }
                bytes = Some(data.to_vec());
            }
            Ok(Some(_)) => {}
            Ok(None) => break,
            Err(_) => return Redirect::to("/admin/customization?logo=error").into_response(),
        }
    }
    let data = bytes.unwrap_or_default();
    let code = match store_brand_logo(&app.pool, &app.files_dir, &data).await {
        Ok(()) => "ok",
        Err(AppError::Invalid(msg)) => {
            if msg.starts_with("Only ") {
                "type"
            } else if msg.starts_with("Logo file is larger") {
                "size"
            } else {
                "empty"
            }
        }
        Err(_) => "error",
    };
    Redirect::to(&format!("/admin/customization?logo={code}")).into_response()
}

/// `GET /files/{id}`: a stored screenshot, for members of its engagement only.
async fn evidence_file(
    State(state): State<ServerState>,
    headers: HeaderMap,
    Path(id): Path<i64>,
) -> Response {
    file_response(&state.app, &headers, id, Disposition::Inline).await
}

/// `GET /files/{id}/download`: the same file, saved under the uploader's file name.
async fn evidence_download(
    State(state): State<ServerState>,
    headers: HeaderMap,
    Path(id): Path<i64>,
) -> Response {
    file_response(&state.app, &headers, id, Disposition::Download).await
}

async fn file_response(
    app: &AppState,
    headers: &HeaderMap,
    id: i64,
    disposition: Disposition,
) -> Response {
    match serve_file(app, headers, id, disposition).await {
        Ok(response) => response,
        Err(e) => (e.status(), e.to_string()).into_response(),
    }
}

/// `Content-Disposition` for a download: an ASCII fallback name plus the
/// original (already display-safe) name, percent-encoded per RFC 6266 / 5987.
fn attachment_header(id: i64, original: &str) -> String {
    let fallback: String = original
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_') {
                c
            } else {
                '_'
            }
        })
        .collect();
    let fallback = if fallback.trim_matches('_').is_empty() {
        format!("evidence-{id}")
    } else {
        fallback
    };
    let encoded: String = original
        .bytes()
        .map(|b| {
            if b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_') {
                (b as char).to_string()
            } else {
                format!("%{b:02X}")
            }
        })
        .collect();
    format!("attachment; filename=\"{fallback}\"; filename*=UTF-8''{encoded}")
}

async fn serve_file(
    app: &AppState,
    headers: &HeaderMap,
    id: i64,
    disposition: Disposition,
) -> Result<Response, AppError> {
    let user = user_from_headers(&app.pool, headers)
        .await?
        .ok_or(AppError::Unauthorized)?;
    let (engagement_id, file_name, mime, original): (
        i64,
        Option<String>,
        Option<String>,
        Option<String>,
    ) = sqlx::query_as(
        "SELECT engagement_id, file_name, mime, original_name FROM evidence WHERE id = ?",
    )
    .bind(id)
    .fetch_one(&app.pool)
    .await?;
    authorize(&app.pool, &user, engagement_id, Need::Read).await?;

    let (Some(file_name), Some(mime)) = (file_name, mime) else {
        return Err(AppError::NotFound);
    };
    // Stored names are server-generated hex; anything else is never opened.
    if !file_name.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(AppError::NotFound);
    }
    if disposition == Disposition::Download {
        let label = activity::evidence_label(&app.pool, id).await?;
        activity::record(
            &app.pool,
            engagement_id,
            &user,
            "evidence.downloaded",
            format!("Downloaded {label}"),
        )
        .await?;
    }
    let bytes = tokio::fs::read(app.files_dir.join(&file_name)).await?;
    let mime = HeaderValue::from_str(&mime).map_err(|_| AppError::Internal)?;
    let content_disposition = match disposition {
        Disposition::Inline => format!("inline; filename=\"evidence-{id}\""),
        Disposition::Download => attachment_header(id, original.as_deref().unwrap_or_default()),
    };

    Ok((
        [
            (header::CONTENT_TYPE, mime),
            (
                header::X_CONTENT_TYPE_OPTIONS,
                HeaderValue::from_static("nosniff"),
            ),
            (
                header::CONTENT_DISPOSITION,
                HeaderValue::from_str(&content_disposition).map_err(|_| AppError::Internal)?,
            ),
            (
                header::CONTENT_SECURITY_POLICY,
                HeaderValue::from_static("default-src 'none'; sandbox"),
            ),
            (
                header::CACHE_CONTROL,
                HeaderValue::from_static("private, no-store"),
            ),
        ],
        Body::from(bytes),
    )
        .into_response())
}

#[cfg(test)]
mod tests {
    use super::attachment_header;

    #[test]
    fn download_names_are_header_safe() {
        assert_eq!(
            attachment_header(7, "login page.png"),
            "attachment; filename=\"login_page.png\"; filename*=UTF-8''login%20page.png"
        );
        // Quotes and non-ASCII never reach the plain filename parameter.
        let h = attachment_header(7, "a\"b ภาพ.png");
        assert!(
            h.starts_with("attachment; filename=\"a_b____.png\"; filename*=UTF-8''a%22b%20%E0%B8")
        );
        assert!(axum::http::HeaderValue::from_str(&h).is_ok());
        assert_eq!(
            attachment_header(7, ""),
            "attachment; filename=\"evidence-7\"; filename*=UTF-8''"
        );
    }
}
