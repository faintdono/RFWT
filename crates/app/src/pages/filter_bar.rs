//! The filter bar shared by the list pages: the page's own filter controls,
//! a "Saved views" menu and "Clear".
//!
//! A saved view is the query part of the page's address under a name, kept
//! per person (see `views_api`). Applying one is a plain link to the same
//! page with that query, so it also works before the page is interactive
//! and can be opened in a new tab. The link reloads the page
//! (`rel="external"`): pages read their filters from the address when they
//! are first drawn.
//!
//! How to use it on a page:
//!
//! 1. In the page component itself (not inside a `Suspense`), create
//!    `let views = SavedViews::new("oplog");` with the page's key. It holds
//!    the resource and the two actions, so their ids are the same on the
//!    server and in the browser.
//! 2. Build `current`, the filters as a query string, from the page's filter
//!    signals with `views_api::build_query`.
//! 3. Put the controls inside `<FilterBar views=views path=... current=...>`.

use leptos::prelude::*;

use super::form_status;
use crate::views_api::{
    DeleteSavedView, MAX_VIEW_NAME, SaveView, SavedView, list_saved_views, with_query,
};

/// The saved views of one page for the person signed in, and the actions
/// that change them. Create it at page component level.
#[derive(Clone, Copy)]
pub struct SavedViews {
    /// Key of the page, one of `views_api::VIEW_PAGES`.
    pub page: &'static str,
    pub list: Resource<Result<Vec<SavedView>, ServerFnError>>,
    pub save: ServerAction<SaveView>,
    pub remove: ServerAction<DeleteSavedView>,
}

impl SavedViews {
    pub fn new(page: &'static str) -> Self {
        let save = ServerAction::<SaveView>::new();
        let remove = ServerAction::<DeleteSavedView>::new();
        let list = Resource::new(
            move || (save.version().get(), remove.version().get()),
            move |_| list_saved_views(page.to_owned()),
        );
        Self {
            page,
            list,
            save,
            remove,
        }
    }
}

/// The right-hand end of the bar: count, Clear and the menu.
const BAR_END: &str = "ml-auto flex flex-wrap items-center gap-2";
/// The count of shown items, as `toolbar-count` without its own margin.
const BAR_COUNT: &str = "text-sm whitespace-nowrap text-ink-muted tabular-nums";
/// The button that opens the menu: a `summary` without its triangle.
const MENU_BUTTON: &str = "btn small list-none [&::-webkit-details-marker]:hidden";
/// The menu under the button.
const MENU: &str = "absolute top-full right-0 z-20 mt-1 flex w-[20rem] max-w-[calc(100vw-2rem)] flex-col gap-3 rounded-base border border-rule bg-panel p-3 text-left [box-shadow:var(--shadow-float)]";
/// One saved view: its link, then its Delete button.
const MENU_ROW: &str = "flex min-w-0 items-center gap-2 py-1";

/// A bar of filter controls with saved views.
///
/// `children` are the page's controls (`toolbar-search`, `toolbar-select`).
/// `path` is the page's address without a query; `current` is the filters
/// that are set now as a query string, empty when none is.
#[component]
pub fn FilterBar(
    views: SavedViews,
    #[prop(into)] path: Signal<String>,
    #[prop(into)] current: Signal<String>,
    /// Names the bar for assistive technology, e.g. "Filter operation log".
    #[prop(into)]
    label: String,
    /// "Showing 3 of 40", when the page counts what it shows.
    #[prop(optional, into)]
    count: Option<Signal<String>>,
    children: Children,
) -> impl IntoView {
    let menu = NodeRef::<leptos::html::Details>::new();
    let menu_button = NodeRef::<leptos::html::Summary>::new();
    let form = NodeRef::<leptos::html::Form>::new();
    let SavedViews {
        page,
        list,
        save,
        remove,
    } = views;
    // A saved view empties the name field for the next one.
    Effect::new(move |prev: Option<usize>| {
        let v = save.version().get();
        if prev.is_some_and(|p| p != v)
            && matches!(save.value().get_untracked(), Some(Ok(())))
            && let Some(f) = form.get_untracked()
        {
            f.reset();
        }
        v
    });
    let name_id = format!("view-name-{page}");
    let hint_id = format!("view-hint-{page}");

    view! {
        <div class="toolbar" role="search" aria-label=label>
            {children()}
            <div class=BAR_END>
                {count.map(|c| view! { <span class=BAR_COUNT role="status">{move || c.get()}</span> })}
                <Show when=move || !current.with(String::is_empty)>
                    <a class="btn small" href=move || path.get() rel="external">
                        "Clear"
                        <span class="sr-only">" all filters"</span>
                    </a>
                </Show>
                <details
                    class="relative"
                    node_ref=menu
                    on:keydown=move |ev: leptos::ev::KeyboardEvent| {
                        if ev.key() == "Escape"
                            && let Some(d) = menu.get_untracked()
                            && d.open()
                        {
                            // Escape closes the menu and returns to its button.
                            d.set_open(false);
                            ev.stop_propagation();
                            if let Some(button) = menu_button.get_untracked() {
                                let _ = button.focus();
                            }
                        }
                    }
                >
                    <summary class=MENU_BUTTON node_ref=menu_button>"Saved views"</summary>
                    <div class=MENU>
                        <Transition fallback=|| view! { <p class="muted text-sm">"Loading…"</p> }>
                            {move || Suspend::new(async move {
                                let saved = match list.await {
                                    Ok(saved) => saved,
                                    Err(_) => {
                                        return view! {
                                            <p class="form-error" role="alert">"Your saved views could not be loaded."</p>
                                        }
                                            .into_any();
                                    }
                                };
                                if saved.is_empty() {
                                    return view! {
                                        <p class="muted text-sm">
                                            "No saved views yet. Set the filters you use often, then save them here under a name."
                                        </p>
                                    }
                                        .into_any();
                                }
                                view! {
                                    <ul class="plain" aria-label="Your saved views">
                                        {saved
                                            .into_iter()
                                            .map(|v| {
                                                let delete_label = format!("Delete the view {}", v.name);
                                                // The stored text is only ever the query of this page's address.
                                                let query = v.query;
                                                let href = move || with_query(&path.get(), &query);
                                                view! {
                                                    <li class=MENU_ROW>
                                                        <a class="min-w-0 flex-1 wrap-anywhere" href=href rel="external">
                                                            {v.name}
                                                        </a>
                                                        <ActionForm action=remove>
                                                            <input type="hidden" name="view_id" value=v.id/>
                                                            <button class="btn small danger-quiet" type="submit" aria-label=delete_label>
                                                                "Delete"
                                                            </button>
                                                        </ActionForm>
                                                    </li>
                                                }
                                            })
                                            .collect_view()}
                                    </ul>
                                }
                                    .into_any()
                            })}
                        </Transition>
                        {form_status(remove.value(), None)}
                        <ActionForm action=save node_ref=form>
                            <input type="hidden" name="page" value=page/>
                            <input type="hidden" name="query" value=move || current.get()/>
                            <div class="field">
                                <label for=name_id.clone()>"Save the filters set now as"</label>
                                <input
                                    id=name_id
                                    name="name"
                                    maxlength=MAX_VIEW_NAME
                                    autocomplete="off"
                                    placeholder="Name of the view"
                                    required
                                    aria-describedby=hint_id.clone()
                                />
                                <p id=hint_id class="help">
                                    {move || {
                                        if current.with(String::is_empty) {
                                            "Set a filter first: there is nothing to save yet."
                                        } else {
                                            "Only you see your views. They stay on this RFWT."
                                        }
                                    }}
                                </p>
                            </div>
                            {form_status(save.value(), Some("Saved."))}
                            <button
                                class="btn small primary"
                                type="submit"
                                disabled=move || current.with(String::is_empty) || save.pending().get()
                                aria-busy=move || save.pending().get().to_string()
                            >
                                {move || if save.pending().get() { "Saving…" } else { "Save view" }}
                            </button>
                        </ActionForm>
                    </div>
                </details>
            </div>
        </div>
    }
}
