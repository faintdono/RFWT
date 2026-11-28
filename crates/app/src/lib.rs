//! UI shared by the server (SSR) and the browser (WASM hydration), plus the
//! server functions it calls.

pub mod api;
#[cfg(feature = "ssr")]
pub mod backend;
pub mod model;
mod pages;

use leptos::prelude::*;
use leptos_meta::{Meta, MetaTags, Stylesheet, Title, provide_meta_context};
use leptos_router::{
    SsrMode,
    components::{A, Outlet, ParentRoute, Redirect, Route, Router, Routes},
    hooks::use_location,
    path,
};

use api::{Login, Logout, get_current_user};
use model::CurrentUser;
use pages::{
    AiAccessPage, ChecklistPage, ChecklistsPage, EngagementsPage, FindingPage, FindingsPage,
    GroupsPage, LoginPage, MembersPage, NotFound, OverviewPage, UsersPage,
};

/// The HTML document the server renders around [`App`].
pub fn shell(options: LeptosOptions) -> impl IntoView {
    view! {
        <!DOCTYPE html>
        <html lang="en">
            <head>
                <meta charset="utf-8"/>
                <meta name="viewport" content="width=device-width, initial-scale=1"/>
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
                    <Route path=path!("engagements/:id") view=OverviewPage/>
                    <Route path=path!("engagements/:id/findings") view=FindingsPage/>
                    <Route path=path!("engagements/:id/findings/:fid") view=FindingPage/>
                    <Route path=path!("engagements/:id/checklist") view=ChecklistPage/>
                    <Route path=path!("engagements/:id/members") view=MembersPage/>
                    <Route path=path!("admin/users") view=UsersPage/>
                    <Route path=path!("admin/groups") view=GroupsPage/>
                    <Route path=path!("admin/checklists") view=ChecklistsPage/>
                    <Route path=path!("ai-access") view=AiAccessPage/>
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
                                <main id="main" class="content">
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
    let session = expect_context::<Session>();
    let location = use_location();
    // Engagement links appear while viewing an engagement.
    let engagement = Memo::new(move |_| {
        location.pathname.with(|path| {
            path.strip_prefix("/engagements/")
                .and_then(|rest| rest.split('/').next())
                .and_then(|id| id.parse::<i64>().ok())
        })
    });

    view! {
        <aside class="sidebar">
            <a class="wordmark" href="/">"RFWT"</a>
            <nav aria-label="Workspace">
                <A href="/" exact=true>"Engagements"</A>
                {move || {
                    engagement
                        .get()
                        .map(|id| {
                            view! {
                                <div class="nav-group">
                                    <p class="nav-group-label">"This engagement"</p>
                                    <A href=format!("/engagements/{id}") exact=true>"Overview"</A>
                                    <A href=format!("/engagements/{id}/findings")>"Findings"</A>
                                    <A href=format!("/engagements/{id}/checklist")>"Checklist"</A>
                                    <A href=format!("/engagements/{id}/members")>"Team"</A>
                                </div>
                            }
                        })
                }}
                <A href="/ai-access">"AI access"</A>
                {user
                    .is_admin
                    .then(|| {
                        view! {
                            <A href="/admin/users">"Users"</A>
                            <A href="/admin/groups">"Groups"</A>
                            <A href="/admin/checklists">"Checklists"</A>
                        }
                    })}
            </nav>
            <div class="sidebar-user">
                <p>{user.display_name}</p>
                <p class="muted mono">{user.username}</p>
                <ActionForm action=session.logout>
                    <button type="submit" class="btn small">
                        "Sign out"
                    </button>
                </ActionForm>
            </div>
        </aside>
    }
}
