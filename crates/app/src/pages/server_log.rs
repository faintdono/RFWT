//! Administration > Activity: the server log, newest first. What happened to
//! this RFWT itself: accounts, groups, API tokens, the sealing of its secrets,
//! engagements created and deleted. Administrators only.

use leptos::prelude::*;
use leptos_meta::Title;

use super::activity::entry_days;
use super::{Loading, err_text, error_view};
use super::{PAGE_ACTIONS, PAGE_HEADER, PAGE_META, PAGE_TITLE};
use crate::{
    model::ActivityEntry,
    server_log_api::{SERVER_LOG_KINDS, list_server_log, list_server_log_people},
    views_api::build_query,
};

/// Filter chips: label and the action prefixes it covers. The filter itself
/// is applied by the server, over the whole log.
const FILTERS: [(&str, &[&str]); 8] = SERVER_LOG_KINDS;

/// The filters as the server takes them: kind, person, first and last day.
type Filters = (String, String, String, String);

/// A day picker in the filter bar, with its label in front.
const DATE_LABEL: &str =
    "inline-flex items-center gap-1.5 text-sm whitespace-nowrap text-ink-muted";

/// The address of this page, without filters.
const PATH: &str = "/admin/activity";

/// Short category label shown beside each entry (text, not color alone).
fn category(action: &str) -> &'static str {
    match action.split('.').next().unwrap_or_default() {
        "account" => "Account",
        "group" => "Group",
        "token" => "API token",
        "secrets" => "Secrets",
        "engagement" => "Engagement",
        "log" => "This log",
        _ => "Other",
    }
}

const PAGE: usize = 100;

#[component]
pub fn ServerLogPage() -> impl IntoView {
    // The filters, kept in the address. They are read from it here, before
    // the entries are asked for, so a filtered link loads filtered.
    let filter = RwSignal::new(0usize);
    super::url_filter(
        "show",
        move || match filter.get() {
            0 => String::new(),
            i => FILTERS[i].0.to_owned(),
        },
        move |v| filter.set(FILTERS.iter().position(|f| f.0 == v).unwrap_or(0)),
    );
    let person = RwSignal::new(String::new());
    super::url_filter("person", move || person.get(), move |v| person.set(v));
    let from = RwSignal::new(String::new());
    super::url_filter("from", move || from.get(), move |v| from.set(v));
    let to = RwSignal::new(String::new());
    super::url_filter("to", move || to.get(), move |v| to.set(v));
    let show = move || FILTERS[filter.get()].0.to_owned();
    let filters = Memo::new(move |_| (show(), person.get(), from.get(), to.get()));
    let current = Memo::new(move |_| {
        build_query([
            (
                "show",
                if filter.get() == 0 {
                    ""
                } else {
                    FILTERS[filter.get()].0
                },
            ),
            ("person", person.get().as_str()),
            ("from", from.get().as_str()),
            ("to", to.get().as_str()),
        ])
    });
    let filtered = move || !current.with(String::is_empty);
    let first = Resource::new(
        move || filters.get(),
        |(show, person, from, to)| list_server_log(show, person, from, to, None),
    );
    let people = Resource::new(|| (), |()| list_server_log_people());
    // Older pages appended by "Load older".
    let older = RwSignal::new(Vec::<ActivityEntry>::new());
    let more = RwSignal::new(true);
    let loading_more = RwSignal::new(false);
    let load_error = RwSignal::new(None::<String>);
    let load_seq = RwSignal::new(0usize);
    // Other filters: the older pages loaded so far belong to the list
    // before, and a page still on its way is dropped.
    Effect::new(move |prev: Option<Filters>| {
        let now = filters.get();
        if prev.is_some_and(|p| p != now) {
            load_seq.update(|s| *s = s.wrapping_add(1));
            older.set(Vec::new());
            loading_more.set(false);
            load_error.set(None);
        }
        now
    });

    view! {
        <Title text="Activity | Administration | RFWT"/>
        <header class=PAGE_HEADER>
            <div class=PAGE_TITLE>
                <h1>"Activity"</h1>
                <p class=PAGE_META>
                    "Accounts, groups, API tokens, secrets and engagements of this RFWT · times in UTC · append-only: entries can't be edited or deleted"
                </p>
            </div>
            <div class=PAGE_ACTIONS>
                <a class="btn" href="/admin/activity/csv" download="">
                    "Download CSV"
                </a>
            </div>
        </header>
        <p class="help mb-4 max-w-[80ch]">
            "Sign-ins are not listed one by one; an account locked after wrong passwords is. What happens inside an engagement is on that engagement's own Activity page."
        </p>
        // Resources are made above, at page level; this only waits for them.
        <Suspense fallback=Loading>
            {move || Suspend::new(async move {
                // Without the list of people the filter still works from a link.
                let people = people.await.unwrap_or_default();
                view! {
                    <div class="toolbar" role="search" aria-label="Filter the server log">
                        <div class="flex flex-wrap gap-2" role="group" aria-label="Kind of entry">
                            {FILTERS
                                .iter()
                                .enumerate()
                                .map(|(i, (label, _))| {
                                    view! {
                                        <button
                                            type="button"
                                            class="chip"
                                            aria-pressed=move || (filter.get() == i).to_string()
                                            on:click=move |_| filter.set(i)
                                        >
                                            {*label}
                                        </button>
                                    }
                                })
                                .collect_view()}
                        </div>
                        <select
                            class="toolbar-select"
                            aria-label="Filter by person"
                            prop:value=move || person.get()
                            on:change=move |ev| person.set(event_target_value(&ev))
                        >
                            <option value="">"Person: Anyone"</option>
                            {people
                                .into_iter()
                                .map(|name| {
                                    let value = name.clone();
                                    let this = name.clone();
                                    view! {
                                        <option value=value selected=move || person.with(|p| *p == this)>
                                            {name}
                                        </option>
                                    }
                                })
                                .collect_view()}
                        </select>
                        <label class=DATE_LABEL>
                            "From"
                            <input
                                class="toolbar-select"
                                type="date"
                                value=move || from.get()
                                prop:value=move || from.get()
                                on:change=move |ev| from.set(event_target_value(&ev))
                            />
                        </label>
                        <label class=DATE_LABEL>
                            "To"
                            <input
                                class="toolbar-select"
                                type="date"
                                value=move || to.get()
                                prop:value=move || to.get()
                                on:change=move |ev| to.set(event_target_value(&ev))
                            />
                        </label>
                        <Show when=filtered>
                            <a class="btn small ml-auto" href=PATH rel="external">
                                "Clear"
                                <span class="sr-only">" all filters"</span>
                            </a>
                        </Show>
                    </div>
                    <Transition fallback=Loading>
                        {move || Suspend::new(async move {
                            let first = match first.await {
                                Ok(f) => f,
                                Err(err) => return error_view(err),
                            };
                            more.set(first.len() >= PAGE);
                            let first = StoredValue::new(first);
                            let total_loaded = move || first.with_value(Vec::len) + older.with(Vec::len);
                            let all = move || {
                                let mut v = first.get_value();
                                v.extend(older.get());
                                v
                            };
                            let load_older = move |_| {
                                let Some(oldest) = all().last().map(|e| e.id) else { return };
                                let seq = load_seq.get_untracked();
                                let (show, person, from, to) = filters.get_untracked();
                                loading_more.set(true);
                                leptos::task::spawn_local(async move {
                                    let res = list_server_log(show, person, from, to, Some(oldest)).await;
                                    if load_seq.get_untracked() != seq {
                                        return;
                                    }
                                    match res {
                                        Ok(page) => {
                                            if page.len() < PAGE {
                                                more.set(false);
                                            }
                                            older.update(|o| o.extend(page));
                                            load_error.set(None);
                                        }
                                        Err(err) => load_error.set(Some(err_text(&err))),
                                    }
                                    loading_more.set(false);
                                });
                            };
                            view! {
                                <p class="mb-3 text-sm text-ink-muted tabular-nums" role="status">
                                    <span class="num">{total_loaded}</span>
                                    {move || if total_loaded() == 1 { " entry" } else { " entries" }}
                                    {move || if more.get() { " loaded, newest first" } else { ", newest first" }}
                                </p>
                                {move || {
                                    let shown = all();
                                    if shown.is_empty() {
                                        // The log always has its first entry, so an empty
                                        // list means the filters match nothing.
                                        return view! {
                                            <div class="empty">
                                                <h2>"No matching entries"</h2>
                                                <p class="muted">"Nothing in the log matches these filters."</p>
                                                <a class="btn" href=PATH rel="external">"Show all"</a>
                                            </div>
                                        }
                                            .into_any();
                                    }
                                    entry_days(shown, category)
                                }}
                                {move || load_error.get().map(|e| view! { <p class="form-error" role="alert">{e}</p> })}
                                <Show when=move || more.get()>
                                    <button
                                        type="button"
                                        class="btn self-start"
                                        on:click=load_older
                                        disabled=move || loading_more.get()
                                        aria-busy=move || loading_more.get().to_string()
                                    >
                                        {move || if loading_more.get() { "Loading older entries…" } else { "Load older" }}
                                    </button>
                                </Show>
                            }
                                .into_any()
                        })}
                    </Transition>
                }
            })}
        </Suspense>
    }
}
