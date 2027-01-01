mod account;
mod activity;
mod admin;
mod api_access;
mod assets;
mod attack_views;
mod c2;
mod capture;
mod checklist;
mod checks;
mod cleanup;
mod credentials;
mod customization;
mod engagement_menu;
mod engagement_nav;
mod engagements;
mod evidence;
mod export;
pub(crate) mod filter_bar;
mod findings;
mod handoff;
mod help;
mod infrastructure;
mod layouts;
mod library;
mod live;
mod members;
pub(crate) mod modal;
mod oplog;
mod picker;
mod redaction;
mod templates;
mod timeline;
mod unsorted;

pub use account::AccountPage;
pub use activity::ActivityPage;
pub use admin::{GroupsPage, UsersPage};
pub use api_access::ApiPage;
pub use checklist::ChecklistPage;
pub use checks::ChecksPage;
pub use cleanup::CleanupPage;
mod scan;
mod scope;
mod search;
mod server_log;
pub use assets::AssetsPage;
mod taxonomy;
mod template_bundle;
pub use credentials::CredentialsPage;
pub use customization::CustomizationPage;
pub use engagement_nav::{EngagementNav, provide_attention};
pub use engagements::{EngagementsPage, OverviewPage};
pub use export::ExportPage;
pub use findings::{FindingPage, FindingsPage};
pub use handoff::HandoffPage;
pub use help::HelpPage;
pub use infrastructure::InfrastructurePage;
pub use layouts::{AdminLayout, EngagementContext, EngagementLayout, SidebarUser, use_engagement};
pub use library::LibraryPage;
pub use members::MembersPage;
pub use oplog::OplogPage;
pub use scope::ScopePage;
pub use search::SearchPage;
pub use server_log::ServerLogPage;
pub use templates::ChecklistsPage;
pub use timeline::TimelinePage;
pub use unsorted::UnsortedPage;

use leptos::prelude::*;
use leptos_meta::Title;
use leptos_router::{components::Redirect, hooks::use_params_map};

use crate::{
    Session,
    model::{
        CurrentUser, EngagementStatus, ItemStatus, MSG_NOT_FOUND, MSG_UNAUTHORIZED, Role, Severity,
    },
};

/// Text that a person typed, for a page's `<Title>`. leptos_meta writes the
/// title into the page the server renders as it is, so a title holding
/// `</title>` would end the element and the rest would be markup. On the
/// server `&` and `<` are written as character references, which a browser
/// reads back as the same text; in the browser the title is set as text and
/// needs nothing.
pub fn title_text(text: String) -> String {
    if cfg!(feature = "ssr") {
        text.replace('&', "&amp;").replace('<', "&lt;")
    } else {
        text
    }
}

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

// Shared layout, as Tailwind utilities. Use them as `class=PAGE_HEADER` on
// plain elements; Tailwind reads the class names from these strings.

macro_rules! page_header {
    ($space:literal) => {
        concat!(
            "flex flex-col gap-1 with-actions:flex-row with-actions:flex-wrap ",
            "with-actions:items-end with-actions:justify-between with-actions:gap-x-4 ",
            "with-actions:gap-y-3 max-md:with-actions:flex-col max-md:with-actions:items-start ",
            $space
        )
    };
}

/// `<header>` at the top of a page: a `PAGE_TITLE` block at the left and, when
/// there is one, a `PAGE_ACTIONS` block at the right. With actions it is a row
/// that wraps, and a column on narrow screens (`with-actions:` is defined in
/// tailwind.css).
pub const PAGE_HEADER: &str = page_header!("mb-5");
/// `PAGE_HEADER` without the space under it, for a header inside a panel.
pub const PAGE_HEADER_FLUSH: &str = page_header!("mb-0");
/// `<div>` around the `h1` of a page and its `PAGE_META` line.
pub const PAGE_TITLE: &str = "flex min-w-0 flex-col gap-1";
/// `<p>` under a page title. Counts and timestamps in it (`num`, `mono`) never
/// break inside themselves.
pub const PAGE_META: &str = "text-base leading-[20px] text-ink-muted [&_.mono]:whitespace-nowrap [&_.num]:whitespace-nowrap";
/// `<div>` of the buttons in a `PAGE_HEADER`; a full-width row on narrow
/// screens. `page-actions` has no rule of its own: `with-actions:` looks for it.
pub const PAGE_ACTIONS: &str = "page-actions flex flex-wrap items-center gap-2 max-md:w-full";
/// The RFWT wordmark beside its mark or the company logo: the home link in
/// the sidebar and the heading of the sign-in page. Each place adds its own
/// side padding.
pub const WORDMARK: &str = "inline-flex max-w-full min-h-(--control-h) min-w-0 items-center gap-2.5 overflow-hidden py-1 [font:700_15px/1_var(--font-ui)] tracking-[0.12em] text-ink [text-decoration:none] pointer-coarse:min-h-[44px]";

/// One bar of the loading placeholder. It pulses unless motion is reduced;
/// `skeleton-pulse` is a keyframes rule in main.css.
const SKELETON_BAR: &str = "block h-[14px] rounded-base bg-raised motion-safe:[animation:skeleton-pulse_1.4s_ease-in-out_infinite]";

/// Loading placeholder shaped like a short list.
#[component]
pub fn Loading() -> impl IntoView {
    view! {
        <div class="flex flex-col gap-3 px-0 py-2" role="status" aria-busy="true">
            <span class=format!("{SKELETON_BAR} w-[40%]") aria-hidden="true"></span>
            <span class=format!("{SKELETON_BAR} w-[85%]") aria-hidden="true"></span>
            <span class=format!("{SKELETON_BAR} w-[65%]") aria-hidden="true"></span>
            <p class="sr-only">"Loading…"</p>
        </div>
    }
}

/// Severity pill: the word, a dot and its hue (critical is filled).
#[component]
pub fn SeverityTag(severity: Severity) -> impl IntoView {
    view! {
        <span class="sev-pill" data-severity=severity.key()>
            <span class="dot" aria-hidden="true"></span>
            {severity.label()}
        </span>
    }
}

/// One bordered strip of severity counts, in `Severity::ALL` order, plus an
/// optional Total cell. Zero counts recede (`is-zero`).
#[component]
pub fn SeverityStrip(
    counts: Vec<(Severity, i64)>,
    #[prop(optional)] show_total: bool,
) -> impl IntoView {
    let total: i64 = counts.iter().map(|(_, n)| *n).sum();
    view! {
        <ul class="plain summary-strip">
            {counts
                .into_iter()
                .map(|(s, n)| {
                    view! {
                        <li class="summary-cell" data-severity=s.key() class:is-zero=n == 0>
                            <span class="summary-label">
                                <span class="dot" aria-hidden="true"></span>
                                {s.label()}
                            </span>
                            <span class="summary-value num">{n}</span>
                        </li>
                    }
                })
                .collect_view()}
            {show_total
                .then(|| {
                    view! {
                        <li class="summary-cell" data-severity="total" class:is-zero=total == 0>
                            <span class="summary-label">"Total"</span>
                            <span class="summary-value num">{total}</span>
                        </li>
                    }
                })}
        </ul>
    }
}

/// Initials of `name`: the first letter of the first two words, or the first
/// two letters of a one-word name, uppercased.
fn initials(name: &str) -> String {
    let words: Vec<&str> = name.split_whitespace().collect();
    let letters: String = match words.as_slice() {
        [] => String::new(),
        [one] => one.chars().take(2).collect(),
        [first, second, ..] => first
            .chars()
            .take(1)
            .chain(second.chars().take(1))
            .collect(),
    };
    letters.to_uppercase()
}

/// Initials badge: a circle for people, a square for groups. Decorative, so
/// the name must be shown next to it.
#[component]
pub fn Avatar(name: String, #[prop(optional)] group: bool) -> impl IntoView {
    view! {
        <span class="avatar" class:group=group aria-hidden="true">
            {initials(&name)}
        </span>
    }
}

#[component]
pub fn StatusTag(status: EngagementStatus) -> impl IntoView {
    view! { <span class="tag" data-status=status.key()>{status.label()}</span> }
}

#[component]
pub fn RoleTag(role: Role) -> impl IntoView {
    view! { <span class="tag" data-role=role.key()>{role.label()}</span> }
}

/// Tracks successful completions of a [`ServerAction`], returning the action's
/// version only when its latest outcome is `Ok(_)`.
pub fn ok_version<I, T>(action: ServerAction<I>) -> Signal<usize>
where
    I: server_fn::ServerFn<Output = T> + Clone + Send + Sync + 'static,
    T: Send + Sync + 'static,
{
    Signal::derive(move || {
        let v = action.version().get();
        if action.value().with(|val| matches!(val, Some(Ok(_)))) {
            v
        } else {
            0
        }
    })
}

/// Latest error message from a [`ServerAction`], or `None` while pending, idle, or `Ok(_)`.
#[allow(dead_code)] // Consumed by M2/M3 ConfirmDelete callers.
pub fn action_error<I, T>(action: ServerAction<I>) -> Signal<Option<String>>
where
    I: server_fn::ServerFn<Output = T, Error = ServerFnError> + Clone + Send + Sync + 'static,
    T: Send + Sync + 'static,
{
    Signal::derive(move || {
        if action.pending().get() {
            return None;
        }
        action.value().with(|val| {
            val.as_ref()
                .and_then(|res| res.as_ref().err())
                .map(err_text)
        })
    })
}

/// Two-step destructive action: the submit button only appears once opened.
/// `aria_label` names the target ("Delete Invoice IDOR") when the visible label
/// alone is ambiguous; the confirm button is the caller's child, so it goes on
/// the summary only.
#[component]
pub fn ConfirmDelete(
    label: &'static str,
    #[prop(optional, into)] aria_label: Option<String>,
    /// Optional signal from [`ok_version`] so the dialog stays open while busy
    /// or if the server returns an error, and closes once the action succeeds.
    #[prop(optional)]
    close_on: Option<Signal<usize>>,
    /// Optional error signal (e.g. from [`action_error`]) rendered inside the
    /// dialog above the action buttons when a submission from this dialog fails.
    #[prop(optional)]
    error: Option<Signal<Option<String>>>,
    children: Children,
) -> impl IntoView {
    let open = RwSignal::new(false);
    let submitted_here = RwSignal::new(false);
    Effect::new(move |_| {
        if !open.get() {
            submitted_here.set(false);
        }
    });
    if let Some(done) = close_on {
        Effect::new(move |prev: Option<usize>| {
            let v = done.get();
            if prev.is_some_and(|p| v > p) {
                open.set(false);
            }
            v
        });
    }
    // The dialog names the item: "Delete evidence GetUserSPNs output?"
    let title = format!(
        "{}?",
        aria_label.clone().unwrap_or_else(|| label.to_owned())
    );
    view! {
        <button
            type="button"
            class="btn danger-quiet"
            aria-label=aria_label
            aria-haspopup="dialog"
            on:click=move |_| open.set(true)
        >
            {label}
        </button>
        <modal::Modal open=open title=title danger=true>
            // The caller's note and danger button share one wrapping row with
            // Cancel, at the end; main.css places what the caller puts inside
            // (`confirm-dialog`).
            <div
                class="confirm-dialog flex flex-wrap items-center justify-end gap-x-2 gap-y-3 max-sm:mt-auto"
                on:submit=move |_| submitted_here.set(true)
            >
                {children()}
                {error.map(|err| {
                    move || {
                        submitted_here
                            .get()
                            .then(|| err.get())
                            .flatten()
                            .map(|msg| view! { <p class="form-error" role="alert">{msg}</p> })
                    }
                })}
                // Focus starts on the safe choice.
                <button type="button" class="btn" autofocus on:click=move |_| open.set(false)>
                    "Cancel"
                </button>
            </div>
        </modal::Modal>
    }
}

#[component]
pub fn NotFound() -> impl IntoView {
    #[cfg(feature = "ssr")]
    if let Some(response) = use_context::<leptos_axum::ResponseOptions>() {
        response.set_status(http::StatusCode::NOT_FOUND);
    }

    let in_workspace = use_context::<CurrentUser>().is_some();
    let body = || {
        view! {
            <div class="empty">
                <h1>"Page not found"</h1>
                <p class="muted">"This page doesn't exist, or you are not a member of this engagement."</p>
                <a href="/">"Back to engagements"</a>
            </div>
        }
    };

    view! {
        <Title text="Not found | RFWT"/>
        {if in_workspace {
            body().into_any()
        } else {
            view! {
                <main id="main" class="mx-auto w-full max-w-(--content-max) p-8 max-md:p-4" tabindex="-1">
                    {body()}
                </main>
            }
                .into_any()
        }}
    }
}

#[component]
pub fn LoginPage() -> impl IntoView {
    let session = expect_context::<Session>();
    let brand_ctx = expect_context::<crate::BrandContext>();
    let login = session.login;

    view! {
        <Title text="Sign in | RFWT"/>
        <Suspense>
            {move || Suspend::new(async move {
                matches!(session.user.await, Ok(Some(_))).then(|| view! { <Redirect path="/"/> })
            })}
        </Suspense>
        // Outside the workspace layout: the brand header over one panel,
        // centred, clear of the notch and home bar on phones.
        <main
            id="main"
            class="mx-auto flex min-h-dvh w-full max-w-[26rem] flex-col justify-center gap-5 pt-[max(--spacing(6),env(safe-area-inset-top))] pr-[max(--spacing(4),env(safe-area-inset-right))] pb-[clamp(--spacing(8),10dvh,6rem)] pl-[max(--spacing(4),env(safe-area-inset-left))]"
            tabindex="-1"
        >
            <header class="flex flex-col items-start gap-2">
                <div class=format!("{WORDMARK} self-start px-0")>
                    <Suspense fallback=|| view! { <span class="wordmark-mark" aria-hidden="true"></span> <span class="shrink-0">"RFWT"</span> }>
                        {move || Suspend::new(async move {
                            let brand = brand_ctx.brand.await.unwrap_or_default();
                            view! {
                                {if brand.has_logo {
                                    view! {
                                        <img
                                            class="brand-logo"
                                            src=format!("/brand/logo?v={}", brand.logo_version)
                                            alt=""
                                        />
                                    }
                                        .into_any()
                                } else {
                                    view! { <span class="wordmark-mark" aria-hidden="true"></span> }.into_any()
                                }}
                                <span class="shrink-0">"RFWT"</span>
                                {(!brand.company_name.is_empty()).then(|| {
                                    view! { <span class="brand-company">{brand.company_name}</span> }
                                })}
                            }
                        })}
                    </Suspense>
                </div>
                <p class="max-w-[60ch] text-md leading-[1.45] text-ink-muted">
                    "Self-hosted evidence workspace for pentest and red team engagements."
                </p>
            </header>

            <section
                class="flex flex-col gap-5 rounded-base border border-rule bg-panel p-6 max-md:p-4"
                aria-labelledby="login-title"
            >
                <header class=PAGE_HEADER_FLUSH>
                    <div class=PAGE_TITLE>
                        <h1 id="login-title">"Sign in"</h1>
                        <p class=PAGE_META>"Enter your team credentials to continue."</p>
                    </div>
                </header>
                // Every row is as wide as the panel. Inputs are 16px on
                // phones so iOS does not zoom in on focus.
                <ActionForm action=login attr:class="flex flex-col items-stretch gap-4">
                    <div class="field">
                        <label for="username">"Username"</label>
                        <input
                            id="username"
                            name="username"
                            class="max-md:text-[16px]"
                            autocomplete="username"
                            spellcheck="false"
                            autocapitalize="none"
                            required
                        />
                    </div>
                    <div class="field">
                        <label for="password">"Password"</label>
                        <input
                            id="password"
                            name="password"
                            class="max-md:text-[16px]"
                            type="password"
                            autocomplete="current-password"
                            required
                        />
                    </div>
                    <div class="field">
                        <label for="code">"Authentication code"</label>
                        <input
                            id="code"
                            name="code"
                            class="mono max-md:text-[16px]"
                            autocomplete="one-time-code"
                            spellcheck="false"
                            aria-describedby="code-help"
                        />
                        <p id="code-help" class="help">"Only if you turned on two-step sign-in."</p>
                    </div>
                    {form_status(login.value(), None)}
                    <button
                        class="btn primary"
                        type="submit"
                        disabled=move || login.pending().get()
                        aria-busy=move || login.pending().get().to_string()
                    >
                        {move || if login.pending().get() { "Signing in…" } else { "Sign in" }}
                    </button>
                </ActionForm>
            </section>
        </main>
    }
}

/// Checklist progress as a completion percentage, stacked bar, and a 4-part
/// breakdown with counts and percentages so coverage never depends on color alone.
#[component]
pub fn ProgressMeter(statuses: Vec<ItemStatus>) -> impl IntoView {
    let total = statuses.len();
    let count = |s: ItemStatus| statuses.iter().filter(|x| **x == s).count();
    let remaining = count(ItemStatus::NotStarted);
    let parts = [
        ItemStatus::NoIssue,
        ItemStatus::Finding,
        ItemStatus::NotApplicable,
        ItemStatus::NotStarted,
    ]
    .map(|s| (s, count(s)));
    let tested = total - remaining;
    let pct_round = (tested * 100 + total / 2).checked_div(total).unwrap_or(0);
    let summary = format!(
        "{pct_round}% complete ({tested} of {total} tested): {}",
        parts
            .iter()
            .map(|(s, n)| format!("{n} {}", s.label().to_lowercase()))
            .collect::<Vec<_>>()
            .join(", ")
    );
    let percent = |n: usize| {
        if total == 0 {
            0.0
        } else {
            n as f64 * 100.0 / total as f64
        }
    };

    view! {
        <div class="meter-block">
            <div class="meter-top">
                <p class="meter-headline">
                    <span class="stat mono meter-pct">{format!("{pct_round}%")}</span>
                    <span class="muted">
                        " complete · "
                        <span class="mono num">{tested}</span>
                        " of "
                        <span class="mono num">{total}</span>
                        " tested"
                    </span>
                </p>
                {if total > 0 && remaining == 0 {
                    view! { <span class="chip ok">"All items tested"</span> }.into_any()
                } else {
                    view! {
                        <span class="muted meter-remaining">
                            <span class="mono num">{remaining}</span>
                            " remaining"
                        </span>
                    }
                        .into_any()
                }}
            </div>
            <div class="meter" role="img" aria-label=summary>
                {parts
                    .iter()
                    .filter(|(_, n)| *n > 0)
                    .map(|(s, n)| {
                        view! {
                            <span
                                class="meter-seg"
                                data-status=s.key()
                                style=format!("width: {:.3}%", percent(*n))
                            ></span>
                        }
                    })
                    .collect_view()}
            </div>
            <ul class="plain meter-legend" aria-hidden="true">
                {parts
                    .iter()
                    .map(|(s, n)| {
                        let p = (*n * 100 + total / 2).checked_div(total).unwrap_or(0);
                        view! {
                            <li class:is-zero=*n == 0>
                                <span class="meter-legend-label">
                                    <span class="meter-key" data-status=s.key()></span>
                                    <span>{s.label()}</span>
                                </span>
                                <span class="meter-legend-val">
                                    <span class="mono num">{*n}</span>
                                    <span class="muted mono">{format!("{p}%")}</span>
                                </span>
                            </li>
                        }
                    })
                    .collect_view()}
            </ul>
        </div>
    }
}

/// Keeps one filter in the address bar, so Back and shared links keep it.
///
/// The value in the address is applied here, before the first render, on the
/// server and in the browser alike: a page opened from a filtered link arrives
/// filtered, with no flash of the full list. Writing the address back happens
/// in the browser only.
pub(crate) fn url_filter(
    name: &'static str,
    get: impl Fn() -> String + 'static,
    set: impl Fn(String) + 'static,
) {
    if let Some(v) = leptos_router::hooks::use_query_map().with_untracked(|q| q.get(name)) {
        set(v);
    }
    Effect::new(move |ran: Option<()>| {
        let value = get();
        #[cfg(feature = "hydrate")]
        {
            let location = window().location();
            let search = location.search().unwrap_or_default();
            let Ok(params) = leptos::web_sys::UrlSearchParams::new_with_str(&search) else {
                return;
            };
            if ran.is_none() {
                if let Some(v) = params.get(name) {
                    set(v);
                }
                return;
            }
            if value.is_empty() {
                params.delete(name);
            } else {
                params.set(name, &value);
            }
            let query = String::from(params.to_string());
            let mut url = location.pathname().unwrap_or_default();
            if !query.is_empty() {
                url = format!("{url}?{query}");
            }
            if let Ok(history) = window().history() {
                let state = history.state().unwrap_or_default();
                let _ = history.replace_state_with_url(&state, "", Some(&url));
            }
        }
        #[cfg(not(feature = "hydrate"))]
        let _ = (value, ran, name, &set);
    });
}

/// Copies the text of a captured block.
#[component]
pub(crate) fn CopyButton(text: String, #[prop(into)] label: String) -> impl IntoView {
    let copied = RwSignal::new(false);
    let text = StoredValue::new(text);
    view! {
        <button
            type="button"
            class="btn small copy-button"
            aria-label=format!("Copy {label}")
            on:click=move |_| {
                #[cfg(feature = "hydrate")]
                {
                    let _ = window().navigator().clipboard().write_text(&text.get_value());
                    copied.set(true);
                }
                #[cfg(not(feature = "hydrate"))]
                let _ = text;
            }
        >
            <span aria-live="polite">{move || if copied.get() { "Copied" } else { "Copy" }}</span>
        </button>
    }
}
