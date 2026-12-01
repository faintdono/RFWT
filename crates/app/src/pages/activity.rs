//! Engagement activity log: the chain-of-custody record, newest first.

use leptos::prelude::*;
use leptos_meta::Title;

use super::{Avatar, Loading, err_text, error_view, use_engagement, use_id, with_id};
use crate::{api::list_activity, model::ActivityEntry};

/// Filter chips: label and the action prefixes it covers.
const FILTERS: [(&str, &[&str]); 6] = [
    ("All", &[]),
    ("Evidence", &["evidence."]),
    ("Findings", &["finding."]),
    ("Checklist", &["checklist."]),
    ("Team", &["member.", "engagement."]),
    ("Exports", &["export."]),
];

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
        _ => "Other",
    }
}

const PAGE: usize = 100;

#[component]
pub fn ActivityPage() -> impl IntoView {
    let id = use_id("id");
    let engagement = use_engagement();
    let first = Resource::new(
        move || id.get(),
        |id| with_id(id, |id| list_activity(id, None)),
    );
    // Older pages appended by "Load older".
    let older = RwSignal::new(Vec::<ActivityEntry>::new());
    let more = RwSignal::new(true);
    let loading_more = RwSignal::new(false);
    let load_error = RwSignal::new(None::<String>);
    let filter = RwSignal::new(0usize);

    view! {
        <Suspense fallback=Loading>
            {move || Suspend::new(async move {
                let (e, first) = match (engagement.await, first.await) {
                    (Ok(e), Ok(f)) => (e, f),
                    (Err(err), _) | (_, Err(err)) => return error_view(err),
                };
                let eid = e.id;
                if first.len() < PAGE {
                    more.set(false);
                }
                let first = StoredValue::new(first);
                let all = move || {
                    let mut v = first.get_value();
                    v.extend(older.get());
                    v
                };
                let load_older = move |_| {
                    let Some(oldest) = all().last().map(|e| e.id) else { return };
                    loading_more.set(true);
                    leptos::task::spawn_local(async move {
                        match list_activity(eid, Some(oldest)).await {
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
                    <Title text=format!("Activity | {} | RFWT", e.name)/>
                    <header class="page-header">
                        <div class="page-title">
                            <h1>"Activity"</h1>
                            <p class="page-meta">
                                <span class="num">{move || all().len()}</span>
                                {move || if all().len() == 1 { " entry" } else { " entries" }}
                                {move || if more.get() { " loaded" } else { "" }}
                                " · times in UTC · append-only: entries can't be edited or deleted"
                            </p>
                        </div>
                        <div class="page-actions">
                            <a class="btn" href=format!("/engagements/{eid}/activity/csv") download="">
                                "Download CSV"
                            </a>
                        </div>
                    </header>
                    <div class="activity-filter" role="group" aria-label="Filter activity">
                        {FILTERS
                            .iter()
                            .enumerate()
                            .map(|(i, (label, _))| {
                                view! {
                                    <button
                                        type="button"
                                        class="btn"
                                        aria-pressed=move || (filter.get() == i).to_string()
                                        on:click=move |_| filter.set(i)
                                    >
                                        {*label}
                                    </button>
                                }
                            })
                            .collect_view()}
                    </div>
                    {move || {
                        let prefixes = FILTERS[filter.get()].1;
                        let shown: Vec<ActivityEntry> = all()
                            .into_iter()
                            .filter(|e| prefixes.is_empty() || prefixes.iter().any(|p| e.action.starts_with(p)))
                            .collect();
                        if shown.is_empty() {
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
                            .map(|(day, entries)| {
                                view! {
                                    <section class="activity-day" aria-labelledby=format!("activity-day-{day}")>
                                        <h2 class="activity-date mono" id=format!("activity-day-{day}")>
                                            {day.clone()}
                                            <span class="visually-hidden">" UTC"</span>
                                        </h2>
                                        <ol class="plain activity-list">
                                            {entries
                                                .into_iter()
                                                .map(|e| {
                                                    let time = e.at.get(11..19).unwrap_or_default().to_owned();
                                                    view! {
                                                        <li class="activity-row">
                                                            <time class="mono muted activity-time" datetime=e.at.clone()>{time}</time>
                                                            <span class="chip neutral activity-kind" data-kind=category(&e.action)>
                                                                {category(&e.action)}
                                                            </span>
                                                            <p class="activity-text">
                                                                <Avatar name=e.actor.clone()/>
                                                                <span>
                                                                    <strong>{e.actor}</strong>
                                                                    " "
                                                                    {e.summary}
                                                                </span>
                                                            </p>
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
                            class="btn load-older"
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
        </Suspense>
    }
}
