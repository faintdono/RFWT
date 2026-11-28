//! UI shared by the server (SSR) and the browser (WASM hydration).

mod pages;
pub mod sample;

use leptos::prelude::*;
use leptos_meta::{Meta, MetaTags, Stylesheet, Title, provide_meta_context};
use leptos_router::{
    components::{A, Route, Router, Routes},
    hooks::use_location,
    path,
};

use pages::{AiAccessPage, ChecklistPage, EngagementsPage, EvidencePage, NotFound, OverviewPage};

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

#[component]
pub fn App() -> impl IntoView {
    provide_meta_context();

    view! {
        <Stylesheet id="leptos" href="/pkg/rfwt.css"/>
        <Meta name="color-scheme" content="dark light"/>
        <Title text="RFWT"/>
        <Router>
            <a class="skip-link" href="#main">"Skip to content"</a>
            <div class="app">
                <Sidebar/>
                <main id="main" class="content">
                    <Routes fallback=NotFound>
                        <Route path=path!("/") view=EngagementsPage/>
                        <Route path=path!("/engagements/:id") view=OverviewPage/>
                        <Route path=path!("/engagements/:id/evidence") view=EvidencePage/>
                        <Route path=path!("/engagements/:id/checklist") view=ChecklistPage/>
                        <Route path=path!("/ai-access") view=AiAccessPage/>
                    </Routes>
                </main>
            </div>
        </Router>
    }
}

#[component]
fn Sidebar() -> impl IntoView {
    let location = use_location();
    // Engagement-specific links appear while viewing an engagement.
    let current = Memo::new(move |_| {
        location.pathname.with(|path| {
            path.strip_prefix("/engagements/")
                .and_then(|rest| rest.split('/').next())
                .and_then(sample::engagement)
        })
    });

    view! {
        <aside class="sidebar">
            <a class="wordmark" href="/">"RFWT"</a>
            <nav aria-label="Workspace">
                <A href="/" exact=true>"Engagements"</A>
                {move || {
                    current
                        .get()
                        .map(|e| {
                            view! {
                                <div class="nav-group">
                                    <p class="nav-group-label">{e.name}</p>
                                    <A href=format!("/engagements/{}", e.id) exact=true>"Overview"</A>
                                    <A href=format!("/engagements/{}/evidence", e.id)>"Evidence"</A>
                                    <A href=format!("/engagements/{}/checklist", e.id)>"Checklist"</A>
                                </div>
                            }
                        })
                }}
                <A href="/ai-access">"AI access"</A>
            </nav>
            <p class="sidebar-note">"Sample data. Changes are not saved yet."</p>
        </aside>
    }
}
