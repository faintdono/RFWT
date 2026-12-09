//! UI shared by the server (SSR) and the browser (WASM hydration), plus the
//! server functions it calls.
#![recursion_limit = "256"]

pub mod api;
pub mod assets_api;
#[cfg(feature = "ssr")]
pub mod backend;
pub mod cvss;
pub mod live_api;
pub mod model;
mod pages;
pub mod redact;
pub mod redaction_api;
pub mod scope_api;
pub mod taxonomy_api;
pub mod taxonomy_data;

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
    SidebarUser, UsersPage,
};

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
                        <Route path=path!("checklist") view=ChecklistPage/>
                        <Route path=path!("members") view=MembersPage/>
                        <Route path=path!("oplog") view=OplogPage/>
                        <Route path=path!("cleanup") view=CleanupPage/>
                        <Route path=path!("scope") view=pages::ScopePage/>
                        <Route path=path!("assets") view=pages::AssetsPage/>
                        <Route path=path!("activity") view=ActivityPage/>
                    </ParentRoute>
                    // Admin pages render for administrators only (ADR-0001).
                    <ParentRoute path=path!("admin") view=AdminLayout>
                        <Route path=path!("users") view=UsersPage/>
                        <Route path=path!("groups") view=GroupsPage/>
                        <Route path=path!("checklists") view=ChecklistsPage/>
                        <Route path=path!("library") view=LibraryPage/>
                        <Route path=path!("api") view=ApiPage/>
                        <Route path=path!("customization") view=CustomizationPage/>
                    </ParentRoute>
                    <Route path=path!("ai-access") view=|| view! { <Redirect path="/admin/api"/> }/>
                    <Route path=path!("account") view=AccountPage/>
                    <Route path=path!("search") view=SearchPage/>
                </ParentRoute>
            </Routes>
        </Router>
    }
}

/// Signed-in layout. Anyone without a session is sent to the sign-in page.
#[component]
fn Workspace() -> impl IntoView {
    let session = expect_context::<Session>();

    view! {
        <Suspense>
            {move || Suspend::new(async move {
                match session.user.await {
                    Ok(Some(user)) => {
                        provide_context(user.clone());
                        view! {
                            <div class="app">
                                <Sidebar user=user/>
                                <main id="main" class="content" tabindex="-1">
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
            class="sidebar"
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
            <div class="sidebar-top">
                <a class="wordmark" href="/" on:click=move |_| menu_open.set(false)>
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
                                <span class="wordmark-name">"RFWT"</span>
                                {(!brand.company_name.is_empty()).then(|| {
                                    view! { <span class="brand-company">{brand.company_name}</span> }
                                })}
                            }
                        })}
                    </Suspense>
                </a>
                <button
                    type="button"
                    class="btn nav-toggle"
                    node_ref=toggle_btn
                    aria-controls="workspace-nav"
                    aria-expanded=move || menu_open.get().to_string()
                    on:click=move |_| menu_open.update(|o| *o = !*o)
                >
                    <span class="nav-toggle-icon" aria-hidden="true"></span>
                    "Menu"
                </button>
            </div>
            <nav id="workspace-nav" aria-label="Workspace" on:click=move |_| menu_open.set(false)>
                <A href="/" exact=true>"Engagements"</A>
                <A href="/search">"Search"</A>
                {move || {
                    engagement
                        .get()
                        .map(|id| {
                            view! {
                                <div class="nav-group">
                                    <p class="nav-group-label">"This engagement"</p>
                                    <A href=format!("/engagements/{id}") exact=true>"Overview"</A>
                                    <A href=format!("/engagements/{id}/scope")>"Scope"</A>
                                    <A href=format!("/engagements/{id}/assets")>"Assets"</A>
                                    <A href=format!("/engagements/{id}/findings")>"Findings"</A>
                                    <A href=format!("/engagements/{id}/checklist")>"Checklist"</A>
                                    <A href=format!("/engagements/{id}/oplog")>"Operation log"</A>
                                    <A href=format!("/engagements/{id}/cleanup")>"Cleanup"</A>
                                    <A href=format!("/engagements/{id}/members")>"Team"</A>
                                    <A href=format!("/engagements/{id}/activity")>"Activity"</A>
                                </div>
                            }
                        })
                }}
                {user
                    .is_admin
                    .then(|| {
                        view! {
                            <div class="nav-group">
                                <p class="nav-group-label">"Administration"</p>
                                <A href="/admin/users">"Users"</A>
                                <A href="/admin/groups">"Groups"</A>
                                <A href="/admin/checklists">"Checklists"</A>
                                <A href="/admin/library">"Finding library"</A>
                                <A href="/admin/api">"API"</A>
                                <A href="/admin/customization">"Customization"</A>
                            </div>
                        }
                    })}
            </nav>
            <SidebarUser user=user/>
        </aside>
    }
}
