//! UI shared by the server (SSR) and the browser (WASM hydration), plus the
//! server functions it calls.
#![recursion_limit = "256"]

pub mod api;
pub mod assets_api;
pub mod attention_api;
#[cfg(feature = "ssr")]
pub mod backend;
pub mod capture_api;
pub mod checks_api;
pub mod credentials_api;
pub mod cvss;
pub mod finding_preview_api;
pub mod infrastructure_api;
pub mod live_api;
pub mod model;
mod pages;
pub mod preview_api;
pub mod redact;
pub mod redaction_api;
pub mod scope_api;
pub mod server_log_api;
pub mod taxonomy_api;
pub mod taxonomy_data;
pub mod templates_api;
pub mod timeline_api;
pub mod today_api;
pub mod views_api;

use leptos::prelude::*;
use leptos_meta::{Meta, MetaTags, Stylesheet, Title, provide_meta_context};
use leptos_router::{
    SsrMode,
    components::{A, Outlet, ParentRoute, Redirect, Route, Router, Routes},
    hooks::use_location,
    path,
};

use api::{Login, Logout, get_brand_config, get_current_user};
use model::{BrandConfig, CurrentUser};
use pages::{
    AccountPage, ActivityPage, AdminLayout, ApiPage, ChecklistPage, ChecklistsPage, CleanupPage,
    CustomizationPage, EngagementLayout, EngagementsPage, FindingPage, FindingsPage, GroupsPage,
    LibraryPage, LoginPage, MembersPage, NotFound, OplogPage, OverviewPage, SearchPage,
    ServerLogPage, SidebarUser, UsersPage, WORDMARK,
};

// Layout of the workspace, as Tailwind utilities.

/// The sidebar: a full-height column beside the page, and on phones a bar
/// across the top that opens into the menu. `sidebar` and `menu-open` stay
/// for main.css, which draws the Menu button's icon from them;
/// `group/sidebar` lets the parts inside hide while the phone menu is closed.
const SIDEBAR: &str = "sidebar group/sidebar sticky top-0 flex h-dvh flex-col gap-3 bg-panel max-md:overflow-y-auto px-3 pt-5 pb-4 md:border-r md:border-r-rule max-md:z-30 max-md:h-auto max-md:max-h-dvh max-md:gap-3 max-md:overscroll-contain max-md:border-b max-md:border-b-rule max-md:pt-[max(--spacing(3),env(safe-area-inset-top))] max-md:pr-[max(--spacing(4),env(safe-area-inset-right))] max-md:pb-3 max-md:pl-[max(--spacing(4),env(safe-area-inset-left))] max-md:[&.menu-open]:[box-shadow:var(--shadow-float)]";
/// A link in the sidebar. The page you are on has the action wash and a thin
/// edge, and does not change on hover. Its count is in ink: the count's own
/// wash on top of the link's left blue on blue at 4.22:1 in the dark theme.
const NAV_LINK: &str = "flex min-w-0 items-center gap-2 rounded-base px-2.5 py-1 text-md leading-[20px] text-ink-muted [text-decoration:none] max-md:px-3 max-md:py-2.5 pointer-coarse:min-h-[44px] motion-safe:[transition:background-color_120ms_ease,border-color_120ms_ease,color_120ms_ease,transform_120ms_ease] aria-[current=page]:bg-action-soft aria-[current=page]:text-ink aria-[current=page]:[&_.chip]:text-ink aria-[current=page]:[box-shadow:inset_0_0_0_1px_color-mix(in_srgb,var(--color-action)_45%,transparent)] [&:hover]:text-ink [&:hover:not([aria-current=page])]:bg-raised";
/// A labelled set of links in the sidebar.
const NAV_GROUP: &str =
    "mx-0 mt-2 flex flex-col gap-0.5 border-t border-t-rule pt-2 pointer-coarse:gap-2";
/// The label over a set of links: small, in capitals, cut short with "…".
const NAV_LABEL: &str = "truncate px-2.5 pt-2.5 pb-1 text-xs leading-[16px] font-[600] tracking-[0.08em] text-ink-muted uppercase";

/// The HTML document the server renders around [`App`].
pub fn shell(options: LeptosOptions) -> impl IntoView {
    #[cfg(feature = "ssr")]
    backend::security::set_page_csp();
    view! {
        <!DOCTYPE html>
        <html lang="en">
            <head>
                <meta charset="utf-8"/>
                <meta name="viewport" content="width=device-width, initial-scale=1, viewport-fit=cover"/>
                // Browser chrome matches the page ground in each theme. Plain tags:
                // leptos_meta's <Meta> has no `media` prop.
                <meta name="theme-color" media="(prefers-color-scheme: dark)" content="#0b1120"/>
                <meta name="theme-color" media="(prefers-color-scheme: light)" content="#f5f7fa"/>
                <link rel="icon" type="image/svg+xml" href="/favicon.svg"/>
                <AutoReload options=options.clone()/>
                <HydrationScripts options/>
                <MetaTags/>
            </head>
            <body>
                <App/>
            </body>
        </html>
    }
}

/// Sign-in state shared across the app. The user is refetched after every
/// login or logout so the UI never shows a stale identity.
#[derive(Clone, Copy)]
pub struct Session {
    pub login: ServerAction<Login>,
    pub logout: ServerAction<Logout>,
    pub user: Resource<Result<Option<CurrentUser>, ServerFnError>>,
}

/// Workspace branding (company CI logo + name) shared by the sidebar and sign-in hero.
#[derive(Clone, Copy)]
pub struct BrandContext {
    pub brand: Resource<Result<BrandConfig, ServerFnError>>,
    pub refresh: RwSignal<usize>,
}

#[component]
pub fn App() -> impl IntoView {
    provide_meta_context();
    let login = ServerAction::<Login>::new();
    let logout = ServerAction::<Logout>::new();
    let user = Resource::new(
        move || (login.version().get(), logout.version().get()),
        |_| get_current_user(),
    );
    provide_context(Session {
        login,
        logout,
        user,
    });
    let brand_refresh = RwSignal::new(0usize);
    let brand = Resource::new(move || brand_refresh.get(), |_| get_brand_config());
    provide_context(BrandContext {
        brand,
        refresh: brand_refresh,
    });

    view! {
        <Stylesheet id="leptos" href="/pkg/rfwt.css"/>
        <Meta name="color-scheme" content="dark light"/>
        <Title text="RFWT"/>
        <Router>
            <a class="skip-link" href="#main">"Skip to content"</a>
            <Routes fallback=NotFound>
                <Route path=path!("/login") view=LoginPage/>
                // Async SSR so sign-in redirects and 404s set real HTTP status codes.
                <ParentRoute path=path!("") view=Workspace ssr=SsrMode::Async>
                    <Route path=path!("") view=EngagementsPage/>
                    // Engagement pages share one engagement load and role bar (ADR-0001).
                    <ParentRoute path=path!("engagements/:id") view=EngagementLayout>
                        <Route path=path!("") view=OverviewPage/>
                        <Route path=path!("findings") view=FindingsPage/>
                        <Route path=path!("findings/:fid") view=FindingPage/>
                        <Route path=path!("unsorted") view=pages::UnsortedPage/>
                        <Route path=path!("checklist") view=ChecklistPage/>
                        <Route path=path!("members") view=MembersPage/>
                        <Route path=path!("handoff") view=pages::HandoffPage/>
                        <Route path=path!("oplog") view=OplogPage/>
                        <Route path=path!("cleanup") view=CleanupPage/>
                        <Route path=path!("scope") view=pages::ScopePage/>
                        <Route path=path!("assets") view=pages::AssetsPage/>
                        <Route path=path!("infrastructure") view=pages::InfrastructurePage/>
                        <Route path=path!("credentials") view=pages::CredentialsPage/>
                        <Route path=path!("activity") view=ActivityPage/>
                        <Route path=path!("export") view=pages::ExportPage/>
                        <Route path=path!("checks") view=pages::ChecksPage/>
                        <Route path=path!("timeline") view=pages::TimelinePage/>
                    </ParentRoute>
                    // Admin pages render for administrators only (ADR-0001).
                    <ParentRoute path=path!("admin") view=AdminLayout>
                        <Route path=path!("users") view=UsersPage/>
                        <Route path=path!("groups") view=GroupsPage/>
                        <Route path=path!("checklists") view=ChecklistsPage/>
                        <Route path=path!("library") view=LibraryPage/>
                        <Route path=path!("api") view=ApiPage/>
                        <Route path=path!("customization") view=CustomizationPage/>
                        <Route path=path!("activity") view=ServerLogPage/>
                    </ParentRoute>
                    <Route path=path!("ai-access") view=|| view! { <Redirect path="/admin/api"/> }/>
                    <Route path=path!("account") view=AccountPage/>
                    <Route path=path!("search") view=SearchPage/>
                    <Route path=path!("help") view=pages::HelpPage/>
                </ParentRoute>
            </Routes>
        </Router>
    }
}

/// Signed-in layout. Anyone without a session is sent to the sign-in page.
#[component]
fn Workspace() -> impl IntoView {
    let session = expect_context::<Session>();
    pages::provide_attention();

    view! {
        <Suspense>
            {move || Suspend::new(async move {
                match session.user.await {
                    Ok(Some(user)) => {
                        provide_context(user.clone());
                        view! {
                            // Sidebar and page side by side; the sidebar on top on phones.
                            <div class="grid min-h-dvh grid-cols-[var(--sidebar-w)_minmax(0,1fr)] max-2xl:grid-cols-[204px_minmax(0,1fr)] max-md:grid-cols-[minmax(0,1fr)]">
                                <Sidebar user=user/>
                                // `content` has no padding rule of its own: main.css
                                // uses it to centre the page's children up to a width.
                                <main
                                    id="main"
                                    class="content w-full min-w-0 px-(--content-pad) pt-7 pb-12 max-2xl:px-5 max-2xl:pt-6 max-2xl:pb-8 max-md:pt-5 max-md:pr-[max(--spacing(4),env(safe-area-inset-right))] max-md:pb-[max(40px,env(safe-area-inset-bottom))] max-md:pl-[max(--spacing(4),env(safe-area-inset-left))]"
                                    tabindex="-1"
                                >
                                    <Outlet/>
                                </main>
                            </div>
                        }
                            .into_any()
                    }
                    _ => view! { <Redirect path="/login"/> }.into_any(),
                }
            })}
        </Suspense>
    }
}

#[component]
fn Sidebar(user: CurrentUser) -> impl IntoView {
    let brand_ctx = expect_context::<BrandContext>();
    let location = use_location();
    // Engagement links appear while viewing an engagement.
    let engagement = Memo::new(move |_| {
        location.pathname.with(|path| {
            path.strip_prefix("/engagements/")
                .and_then(|rest| rest.split('/').next())
                .and_then(|id| id.parse::<i64>().ok())
        })
    });

    // Phones: the nav folds behind a Menu button and closes after navigating.
    let menu_open = RwSignal::new(false);
    let toggle_btn = NodeRef::<leptos::html::Button>::new();
    Effect::new(move |_| {
        location.pathname.track();
        menu_open.set(false);
    });

    view! {
        <aside
            class=SIDEBAR
            class:menu-open=move || menu_open.get()
            on:keydown=move |ev: leptos::ev::KeyboardEvent| {
                if ev.key() == "Escape" && menu_open.get() {
                    menu_open.set(false);
                    if let Some(btn) = toggle_btn.get() {
                        let _ = btn.focus();
                    }
                }
            }
        >
            <div class="flex items-center justify-between gap-3">
                <a class=format!("{WORDMARK} px-2.5") href="/" on:click=move |_| menu_open.set(false)>
                    <Suspense fallback=|| view! { <span class="wordmark-mark" aria-hidden="true"></span> "RFWT" }>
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
                </a>
                <button
                    type="button"
                    // Phones only.
                    class="btn hidden shrink-0 max-md:inline-flex"
                    node_ref=toggle_btn
                    aria-controls="workspace-nav"
                    aria-expanded=move || menu_open.get().to_string()
                    on:click=move |_| menu_open.update(|o| *o = !*o)
                >
                    <span class="nav-toggle-icon" aria-hidden="true"></span>
                    "Menu"
                </button>
            </div>
            <nav
                id="workspace-nav"
                // The menu takes the space between the brand and the account
                // block and scrolls inside it, so Sign out never leaves the screen.
                class="-mx-3 flex min-h-0 flex-1 flex-col gap-0.5 overflow-y-auto overscroll-contain px-3 pb-2 [scrollbar-width:thin] pointer-coarse:gap-2 max-md:mx-0 max-md:flex-none max-md:overflow-visible max-md:px-0 max-md:group-[:not(.menu-open)]/sidebar:hidden"
                aria-label="Workspace"
                on:click=move |_| menu_open.set(false)
            >
                <A href="/" exact=true attr:class=NAV_LINK>"Engagements"</A>
                <A href="/search" attr:class=NAV_LINK>"Search"</A>
                {move || {
                    engagement
                        .get()
                        .map(|id| view! { <pages::EngagementNav id=id/> })
                }}
                {user
                    .is_admin
                    .then(|| {
                        // Folded away while working in an engagement, where the
                        // menu is already long; open on the admin pages.
                        let on_admin = move || location.pathname.with(|p| p.starts_with("/admin"));
                        view! {
                            <details class=format!("{NAV_GROUP} group/admin") open=on_admin>
                                <summary class=format!("{NAV_LABEL} flex cursor-pointer list-none items-center justify-between rounded-base [&::-webkit-details-marker]:hidden [&:hover]:text-ink")>
                                    "Administration"
                                    <span class="text-ink-muted motion-safe:[transition:transform_120ms_ease] group-open/admin:rotate-90" aria-hidden="true">"\u{203a}"</span>
                                </summary>
                                <A href="/admin/users" attr:class=NAV_LINK>"Users"</A>
                                <A href="/admin/groups" attr:class=NAV_LINK>"Groups"</A>
                                <A href="/admin/checklists" attr:class=NAV_LINK>"Checklists"</A>
                                <A href="/admin/library" attr:class=NAV_LINK>"Finding library"</A>
                                <A href="/admin/api" attr:class=NAV_LINK>"API"</A>
                                <A href="/admin/customization" attr:class=NAV_LINK>"Customization"</A>
                                <A href="/admin/activity" attr:class=NAV_LINK>"Activity"</A>
                            </details>
                        }
                    })}
            </nav>
            <SidebarUser user=user/>
        </aside>
    }
}
