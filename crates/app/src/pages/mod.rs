mod admin;
mod checklist;
mod engagements;
mod findings;
mod members;
mod picker;
mod templates;

pub use admin::{GroupsPage, UsersPage};
pub use checklist::ChecklistPage;
pub use engagements::{EngagementsPage, OverviewPage};
pub use findings::{FindingPage, FindingsPage};
pub use members::MembersPage;
pub use templates::ChecklistsPage;

use leptos::prelude::*;
use leptos_meta::Title;
use leptos_router::{components::Redirect, hooks::use_params_map};

use crate::{
    Session,
    model::{EngagementStatus, MSG_NOT_FOUND, MSG_UNAUTHORIZED, Role, Severity},
};

/// The user-facing message inside a server function error.
pub fn err_text(e: &ServerFnError) -> String {
    match e {
        ServerFnError::ServerError(msg) => msg.clone(),
        other => other.to_string(),
    }
}

/// Inline result of the last submission: the error, or `ok` once it succeeded.
pub fn form_status<T: Clone + Send + Sync + 'static>(
    value: impl Get<Value = Option<Result<T, ServerFnError>>> + Send + Sync + 'static,
    ok: Option<&'static str>,
) -> impl IntoView {
    move || match value.get() {
        Some(Err(e)) => {
            Some(view! { <p class="form-error" role="alert">{err_text(&e)}</p> }.into_any())
        }
        Some(Ok(_)) => {
            ok.map(|msg| view! { <p class="form-ok" role="status">{msg}</p> }.into_any())
        }
        None => None,
    }
}

/// What to show when a page's data fails to load.
pub fn error_view(e: ServerFnError) -> AnyView {
    let msg = err_text(&e);
    if msg == MSG_UNAUTHORIZED {
        view! { <Redirect path="/login"/> }.into_any()
    } else if msg == MSG_NOT_FOUND {
        view! { <NotFound/> }.into_any()
    } else {
        view! {
            <div class="empty" role="alert">
                <h2>"This page could not be loaded"</h2>
                <p class="muted">{msg}</p>
            </div>
        }
        .into_any()
    }
}

/// A numeric route parameter, or `None` when it is missing or not a number.
pub fn use_id(name: &'static str) -> Memo<Option<i64>> {
    let params = use_params_map();
    Memo::new(move |_| params.with(|p| p.get(name)).and_then(|v| v.parse().ok()))
}

/// Runs `f` with a route ID, or fails as "not found" when the ID is absent.
pub async fn with_id<T, F>(id: Option<i64>, f: impl FnOnce(i64) -> F) -> Result<T, ServerFnError>
where
    F: Future<Output = Result<T, ServerFnError>>,
{
    match id {
        Some(id) => f(id).await,
        None => Err(ServerFnError::new(MSG_NOT_FOUND)),
    }
}

#[component]
pub fn Loading() -> impl IntoView {
    view! {
        <div class="skeleton" aria-busy="true" aria-label="Loading">
            <span></span>
            <span></span>
            <span></span>
        </div>
    }
}

#[component]
pub fn SeverityTag(severity: Severity) -> impl IntoView {
    view! { <span class="tag" data-severity=severity.key()>{severity.label()}</span> }
}

#[component]
pub fn StatusTag(status: EngagementStatus) -> impl IntoView {
    view! { <span class="tag" data-status=status.key()>{status.label()}</span> }
}

#[component]
pub fn RoleTag(role: Role) -> impl IntoView {
    view! { <span class="tag" data-role=role.key()>{role.label()}</span> }
}

/// Two-step destructive action: the submit button only appears once opened.
#[component]
pub fn ConfirmDelete(label: &'static str, children: Children) -> impl IntoView {
    view! {
        <details class="confirm">
            <summary class="btn danger-quiet">{label}</summary>
            <div class="confirm-body">{children()}</div>
        </details>
    }
}

#[component]
pub fn NotFound() -> impl IntoView {
    #[cfg(feature = "ssr")]
    if let Some(response) = use_context::<leptos_axum::ResponseOptions>() {
        response.set_status(http::StatusCode::NOT_FOUND);
    }

    view! {
        <Title text="Not found | RFWT"/>
        <div class="empty">
            <h1>"Page not found"</h1>
            <p class="muted">"This page doesn't exist, or you are not a member of this engagement."</p>
            <a href="/">"Back to engagements"</a>
        </div>
    }
}

#[component]
pub fn LoginPage() -> impl IntoView {
    let session = expect_context::<Session>();
    let login = session.login;

    view! {
        <Title text="Sign in | RFWT"/>
        <Suspense>
            {move || Suspend::new(async move {
                matches!(session.user.await, Ok(Some(_))).then(|| view! { <Redirect path="/"/> })
            })}
        </Suspense>
        <main id="main" class="login">
            <p class="wordmark">"RFWT"</p>
            <h1>"Sign in"</h1>
            <ActionForm action=login>
                <div class="field">
                    <label for="username">"Username"</label>
                    <input id="username" name="username" autocomplete="username" required/>
                </div>
                <div class="field">
                    <label for="password">"Password"</label>
                    <input
                        id="password"
                        name="password"
                        type="password"
                        autocomplete="current-password"
                        required
                    />
                </div>
                {form_status(login.value(), None)}
                <button class="btn primary" type="submit" disabled=move || login.pending().get()>
                    "Sign in"
                </button>
            </ActionForm>
        </main>
    }
}

#[component]
pub fn AiAccessPage() -> impl IntoView {
    view! {
        <Title text="AI access | RFWT"/>
        <header class="page-header">
            <h1>"AI access"</h1>
        </header>
        <div class="prose">
            <p>
                "Local AI tools such as Ollama or LM Studio will read engagement findings and evidence through a read-only API. Each token will be scoped to one engagement, expire, and be revocable. Evidence never leaves your infrastructure."
            </p>
            <h2>"Planned endpoint"</h2>
            <pre class="code">
                "GET /api/v1/engagements/{id}/findings?q=idor\nAuthorization: Bearer <token>"
            </pre>
        </div>
        <div class="empty">
            <h2>"No API tokens"</h2>
            <p class="muted">"Token management arrives with the API. Tokens you create will be listed here."</p>
        </div>
    }
}
