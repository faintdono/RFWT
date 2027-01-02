//! Search across the engagements you belong to. Matches are rendered as
//! text nodes only, so captured markup stays inert.

use leptos::prelude::*;
use leptos_meta::Title;

use super::err_text;
use super::{PAGE_HEADER, PAGE_META, PAGE_TITLE};
use crate::{
    api::search_workspace,
    model::{SEARCH_MAX_CHARS, SEARCH_MIN_CHARS, SearchKind, SearchResults, WorkspaceHit},
};

#[component]
pub fn SearchPage() -> impl IntoView {
    // What was last searched for, and what is in the box.
    let query = RwSignal::new(String::new());
    let draft = RwSignal::new(String::new());
    super::url_filter(
        "q",
        move || query.get(),
        move |v| {
            draft.set(v.clone());
            query.set(v);
        },
    );
    let results = Resource::new(
        move || query.get(),
        |q| async move {
            if q.trim().chars().count() < SEARCH_MIN_CHARS {
                return Ok(None);
            }
            search_workspace(q).await.map(Some)
        },
    );

    view! {
        <Title text="Search | RFWT"/>
        <header class=PAGE_HEADER>
            <div class=PAGE_TITLE>
                <h1>"Search"</h1>
                <p class=PAGE_META>
                    "Findings, evidence, operation logs, checklist notes, cleanup lists and stored credentials (never their secrets) of your engagements."
                </p>
            </div>
        </header>
        <form
            class="mb-5 flex gap-2"
            role="search"
            on:submit=move |ev: leptos::ev::SubmitEvent| {
                ev.prevent_default();
                query.set(draft.get().trim().to_owned());
            }
        >
            <div class="field min-w-0 flex-1">
            <input
                type="search"
                aria-label="Search text"
                placeholder="Host, account, tool, CVE…"
                autocomplete="off"
                spellcheck="false"
                required
                minlength=SEARCH_MIN_CHARS
                maxlength=SEARCH_MAX_CHARS
                prop:value=move || draft.get()
                on:input=move |ev| draft.set(event_target_value(&ev))
            />
            </div>
            <button type="submit" class="btn primary">"Search"</button>
        </form>
        <div aria-live="polite">
            <Transition fallback=|| view! { <p class="muted">"Searching…"</p> }>
                {move || Suspend::new(async move {
                    match results.await {
                        Ok(None) => {
                            view! { <p class="muted">"Type at least two characters."</p> }.into_any()
                        }
                        Ok(Some(found)) => view! { <Results found=found/> }.into_any(),
                        Err(e) => {
                            view! { <p class="form-error" role="alert">{err_text(&e)}</p> }.into_any()
                        }
                    }
                })}
            </Transition>
        </div>
    }
}

#[component]
fn Results(found: SearchResults) -> impl IntoView {
    if found.hits.is_empty() {
        return view! {
            <div class="empty">
                <h2>"No matches"</h2>
                <p class="muted">
                    "Nothing in your engagements contains " <span class="mono">{found.query}</span> "."
                </p>
            </div>
        }
        .into_any();
    }
    SearchKind::ALL
        .into_iter()
        .filter_map(|kind| {
            let hits: Vec<WorkspaceHit> = found
                .hits
                .iter()
                .filter(|h| h.kind == kind)
                .cloned()
                .collect();
            if hits.is_empty() {
                return None;
            }
            let count = hits.len();
            let more = found.truncated.contains(&kind);
            Some(view! {
                <section class="mb-6">
                    <h2>{kind.label()} " " <span class="muted num">{count}</span></h2>
                    {more.then(|| view! {
                        <p class="help">"Only the newest matches are shown. Use a longer search to narrow them."</p>
                    })}
                    <ul class="plain">
                        {hits
                            .into_iter()
                            .map(|h| view! {
                                <li class="flex flex-col gap-1 border-t border-t-rule py-3">
                                    <a class="min-w-0 wrap-anywhere" href=h.href>{h.title}</a>
                                    <span class="muted">{h.engagement_name} " · " {h.field}</span>
                                    <p class="mono m-0 min-w-0 whitespace-pre-wrap wrap-anywhere">{h.snippet}</p>
                                </li>
                            })
                            .collect_view()}
                    </ul>
                </section>
            })
        })
        .collect_view()
        .into_any()
}
