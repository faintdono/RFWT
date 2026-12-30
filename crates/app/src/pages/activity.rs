//! Engagement activity log: the chain-of-custody record, newest first.

use leptos::prelude::*;
use leptos_meta::Title;

use super::filter_bar::{FilterBar, SavedViews};
use super::{
    Avatar, ConfirmDelete, Loading, action_error, err_text, error_view, form_status, ok_version,
    use_engagement, use_id, with_id,
};
use super::{PAGE_ACTIONS, PAGE_HEADER, PAGE_META, PAGE_TITLE};
use crate::{
    api::{PurgeDeleted, RestoreDeleted, list_deleted},
    model::{ActivityEntry, DeletedItem},
    timeline_api::{ACTIVITY_KINDS, list_activity_filtered, list_activity_people},
    views_api::build_query,
};

/// Filter chips: label and the action prefixes it covers. The filter itself
/// is applied by the server, over the whole log.
const FILTERS: [(&str, &[&str]); 8] = ACTIVITY_KINDS;

/// The filters as the server takes them: kind, person, first and last day.
type Filters = (String, String, String, String);

/// A day picker in the filter bar, with its label in front.
const DATE_LABEL: &str =
    "inline-flex items-center gap-1.5 text-sm whitespace-nowrap text-ink-muted";

/// Short category label shown beside each entry (text, not color alone).
fn category(action: &str) -> &'static str {
    match action.split('.').next().unwrap_or_default() {
        "evidence" => "Evidence",
        "finding" => "Finding",
        "checklist" => "Checklist",
        "member" => "Team",
        "engagement" => "Engagement",
        "export" => "Export",
        "oplog" => "Operation log",
        "cleanup" => "Cleanup",
        "scope" => "Scope",
        "asset" => "Asset",
        "infrastructure" => "Infrastructure",
        "import" => "Import",
        _ => "Other",
    }
}

const PAGE: usize = 100;

#[component]
pub fn ActivityPage() -> impl IntoView {
    let id = use_id("id");
    let engagement = use_engagement();
    let restore = ServerAction::<RestoreDeleted>::new();
    let purge = ServerAction::<PurgeDeleted>::new();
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
    let filtered = move || {
        filters.with(|(show, person, from, to)| {
            show != FILTERS[0].0 || !person.is_empty() || !from.is_empty() || !to.is_empty()
        })
    };
    let views = SavedViews::new("activity");
    let current = Signal::derive(move || {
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
    let first = Resource::new(
        move || {
            (
                id.get(),
                restore.version().get(),
                purge.version().get(),
                filters.get(),
            )
        },
        |(id, _, _, (show, person, from, to))| {
            with_id(id, |id| {
                list_activity_filtered(id, show, person, from, to, None)
            })
        },
    );
    let people = Resource::new(move || id.get(), |id| with_id(id, list_activity_people));
    let deleted = Resource::new(
        move || (id.get(), restore.version().get(), purge.version().get()),
        |(id, ..)| with_id(id, list_deleted),
    );
    // Older pages appended by "Load older".
    let older = RwSignal::new(Vec::<ActivityEntry>::new());
    let more = RwSignal::new(true);
    let loading_more = RwSignal::new(false);
    let load_error = RwSignal::new(None::<String>);
    let load_seq = RwSignal::new(0usize);
    Effect::new(move |prev: Option<Option<i64>>| {
        let now = id.get();
        if prev.is_some_and(|p| p != now) {
            filter.set(0);
            person.set(String::new());
            from.set(String::new());
            to.set(String::new());
        }
        now
    });
    // Another engagement or other filters: the older pages loaded so far
    // belong to the list before, and a page still on its way is dropped.
    Effect::new(move |prev: Option<(Option<i64>, Filters)>| {
        let now = (id.get(), filters.get());
        if prev.is_some_and(|p| p != now) {
            load_seq.update(|s| *s = s.wrapping_add(1));
            older.set(Vec::new());
            loading_more.set(false);
            load_error.set(None);
        }
        now
    });

    view! {
        <Suspense fallback=Loading>
            {move || Suspend::new(async move {
                let e = match engagement.await {
                    Ok(e) => e,
                    Err(err) => return error_view(err),
                };
                // Without the list of people the filter still works from a link.
                let people = people.await.unwrap_or_default();
                let eid = e.id;
                let path = format!("/engagements/{eid}/activity");
                let clear_href = path.clone();
                view! {
                    <Title text=format!("Activity | {} | RFWT", e.name)/>
                    <header class=PAGE_HEADER>
                        <div class=PAGE_TITLE>
                            <h1>"Activity"</h1>
                            <p class=PAGE_META>
                                "Times in UTC · append-only: entries can't be edited or deleted"
                            </p>
                        </div>
                        <div class=PAGE_ACTIONS>
                            <a class="btn" href=format!("/engagements/{eid}/activity/csv") download="">
                                "Download CSV"
                            </a>
                        </div>
                    </header>
                    <DeletedItems items=deleted restore=restore purge=purge/>
                    <FilterBar views=views path=path current=current label="Filter activity">
                        <div class="flex flex-wrap gap-2" role="group" aria-label="Kind of activity">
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
                    </FilterBar>
                    <Transition fallback=Loading>
                        {move || {
                            let clear_href = clear_href.clone();
                            Suspend::new(async move {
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
                                        let res = list_activity_filtered(eid, show, person, from, to, Some(oldest)).await;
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
                                            if filtered() {
                                                return view! {
                                                    <div class="empty">
                                                        <h2>"No matching activity"</h2>
                                                        <p class="muted">"Nothing in the log matches these filters."</p>
                                                        <a class="btn" href=clear_href.clone() rel="external">"Show all"</a>
                                                    </div>
                                                }
                                                    .into_any();
                                            }
                                            return view! {
                                                <div class="empty">
                                                    <h2>"Nothing here yet"</h2>
                                                    <p class="muted">"Changes to this engagement appear here as people work."</p>
                                                </div>
                                            }
                                                .into_any();
                                        }
                                        // Group by UTC day (the first 10 characters of an ISO timestamp).
                                        let mut days: Vec<(String, Vec<ActivityEntry>)> = Vec::new();
                                        for entry in shown {
                                            let day = entry.at.get(..10).unwrap_or_default().to_owned();
                                            match days.last_mut() {
                                                Some((d, list)) if *d == day => list.push(entry),
                                                _ => days.push((day, vec![entry])),
                                            }
                                        }
                                        days.into_iter()
                                            .enumerate()
                                            .map(|(n, (day, entries))| {
                                                // With a date filter off, a day can come back after another
                                                // (entries are in the order they were recorded), so the id
                                                // of its heading carries its position too.
                                                let heading = format!("activity-day-{n}-{day}");
                                                view! {
                                                    <section class="mb-6" aria-labelledby=heading.clone()>
                                                        <h2 class="mono mb-2 text-md font-medium text-ink-muted tabular-nums" id=heading.clone()>
                                                            {day.clone()}
                                                            <span class="sr-only">" UTC"</span>
                                                        </h2>
                                                        <ol class="plain rounded-base border border-rule bg-panel">
                                                            {entries
                                                                .into_iter()
                                                                .map(|e| {
                                                                    let time = e.at.get(11..19).unwrap_or_default().to_owned();
                                                                    // Lines after the first are the kept record of a removed item.
                                                                    let (sentence, record) = match e.summary.split_once('\n') {
                                                                        Some((s, r)) => (s.to_owned(), Some(r.to_owned())),
                                                                        None => (e.summary, None),
                                                                    };
                                                                    view! {
                                                                        // Time, category and sentence in one row with a rule between rows.
                                                                        // On narrow screens the sentence goes under the other two.
                                                                        <li class="grid min-h-(--row-h) grid-cols-[4.5rem_7.5rem_minmax(0,1fr)] items-center gap-x-4 gap-y-1 px-4 py-2 not-first:border-t not-first:border-t-rule max-md:grid-cols-[auto_auto] max-md:[justify-content:start] max-md:gap-x-3 max-md:gap-y-2 max-md:px-3">
                                                                            <time class="mono muted text-sm tabular-nums" datetime=e.at.clone()>{time}</time>
                                                                            <span class="chip neutral [justify-self:start] whitespace-nowrap" data-kind=category(&e.action)>
                                                                                {category(&e.action)}
                                                                            </span>
                                                                            <p class="flex max-w-[80ch] min-w-0 items-center gap-2 wrap-anywhere max-md:col-span-full [&_.avatar]:flex-none">
                                                                                <Avatar name=e.actor.clone()/>
                                                                                <span>
                                                                                    <strong class="font-semibold">{e.actor}</strong>
                                                                                    " "
                                                                                    {sentence}
                                                                                </span>
                                                                            </p>
                                                                            {record.map(|r| {
                                                                                view! {
                                                                                    <details class="oplog-output col-3 min-w-0 max-md:col-span-full">
                                                                                        <summary>"Removed entry"</summary>
                                                                                        <pre class="code">{r}</pre>
                                                                                    </details>
                                                                                }
                                                                            })}
                                                                        </li>
                                                                    }
                                                                })
                                                                .collect_view()}
                                                        </ol>
                                                    </section>
                                                }
                                            })
                                            .collect_view()
                                            .into_any()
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
                            })
                        }}
                    </Transition>
                }
                    .into_any()
            })}
        </Suspense>
    }
}

/// Deleted findings and evidence, for PMs. Absent when there is nothing to restore.
#[component]
fn DeletedItems(
    items: Resource<Result<Vec<DeletedItem>, ServerFnError>>,
    restore: ServerAction<RestoreDeleted>,
    purge: ServerAction<PurgeDeleted>,
) -> impl IntoView {
    let id = use_id("id");
    view! {
        <Transition>
            {move || Suspend::new(async move {
                let (Ok(list), Some(eid)) = (items.await, id.get_untracked()) else {
                    return None;
                };
                (!list.is_empty())
                    .then(|| {
                        view! {
                            <section class="section panel-static" aria-labelledby="deleted-h">
                                <h2 id="deleted-h">"Recently deleted"</h2>
                                {form_status(restore.value(), None)}
                                <ul class="plain">
                                    {list
                                        .into_iter()
                                        .map(|item| {
                                            let label = format!("{} {}", item.kind, item.title);
                                            let restore_label = format!("Restore {label}");
                                            let purge_label = format!("Remove {label} for good");
                                            view! {
                                                <li class="flex flex-wrap items-center gap-x-3 gap-y-2 py-2">
                                                    <span class="chip neutral">{item.kind}</span>
                                                    <span class="min-w-[12rem] flex-1 wrap-anywhere">{item.title}</span>
                                                    <time class="mono muted" datetime=item.deleted_at.clone()>
                                                        {item.deleted_at.get(..16).unwrap_or_default().replace('T', " ")}
                                                    </time>
                                                    <ActionForm action=restore>
                                                        <input type="hidden" name="id" value=eid/>
                                                        <input type="hidden" name="item_id" value=item.id/>
                                                        <button class="btn small" type="submit" aria-label=restore_label>
                                                            "Restore"
                                                        </button>
                                                    </ActionForm>
                                                    <ConfirmDelete
                                                        label="Remove for good"
                                                        aria_label=purge_label
                                                        close_on=ok_version(purge)
                                                        error=action_error(purge)
                                                    >
                                                        <ActionForm action=purge>
                                                            <input type="hidden" name="id" value=eid/>
                                                            <input type="hidden" name="item_id" value=item.id/>
                                                            <p class="help">"This cannot be undone."</p>
                                                            <button class="btn danger small" type="submit">"Remove for good"</button>
                                                        </ActionForm>
                                                    </ConfirmDelete>
                                                </li>
                                            }
                                        })
                                        .collect_view()}
                                </ul>
                            </section>
                        }
                    })
            })}
        </Transition>
    }
}
