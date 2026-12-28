//! Live updates and finding assignees in the pages.
//!
//! Live updates: a page that calls [`use_live`] asks the server every few
//! seconds whether anything on the engagement changed (`engagement_pulse`).
//! When it did, [`Live::tick`] advances; the page adds it to the keys of its
//! resources, so they load again, and a small "Updated" note appears
//! ([`LiveNote`]). Nothing is loaded while the tab is hidden, while a dialog is
//! open or while someone is typing in a field, because loading again rebuilds
//! the page and would drop what they typed. The reload waits for the next poll
//! after that.

use std::collections::HashMap;

use leptos::prelude::*;

use super::{form_status, with_id};
use crate::{
    live_api::{SetAssignee, list_assignable, list_assignments},
    model::{Assignee, CurrentUser, FindingAssignment, FindingSummary},
};

/// How often an open page asks whether anything changed.
#[cfg(feature = "hydrate")]
const POLL: std::time::Duration = std::time::Duration::from_secs(10);

/// How long the "Updated" note stays.
#[cfg(feature = "hydrate")]
const NOTE_FOR: std::time::Duration = std::time::Duration::from_secs(4);

/// A page's live-update state.
#[derive(Clone, Copy)]
pub(super) struct Live {
    tick: RwSignal<usize>,
    updated: RwSignal<bool>,
}

impl Live {
    /// Add this to the key of every resource that should load again when
    /// someone else changed something. Starts at 0 and only ever goes up.
    pub(super) fn tick(&self) -> usize {
        self.tick.get()
    }
}

/// Starts polling for changes to engagement `id` while the page is open.
/// The poll starts in the browser only, so server rendering is unaffected.
pub(super) fn use_live(id: Memo<Option<i64>>) -> Live {
    let live = Live {
        tick: RwSignal::new(0),
        updated: RwSignal::new(false),
    };
    #[cfg(feature = "hydrate")]
    poll_while_open(id, live);
    #[cfg(not(feature = "hydrate"))]
    let _ = id;
    live
}

/// The small "Updated" note. Starts empty, so the server and the browser
/// render the same thing.
#[component]
pub(super) fn LiveNote(live: Live) -> impl IntoView {
    view! {
        // A small box fixed to the bottom corner; nothing shows while it is empty.
        <p
            class="pointer-events-none fixed end-4 bottom-4 z-20 m-0 rounded-base border border-rule bg-panel px-3 py-2 text-sm text-ink-muted empty:hidden"
            role="status"
            aria-live="polite"
        >
            {move || live.updated.get().then_some("Updated")}
        </p>
    }
}

/// True while loading again would disturb the user: a dialog is open, or a
/// text field has the focus.
#[cfg(feature = "hydrate")]
fn user_is_busy() -> bool {
    let doc = document();
    if doc.query_selector("dialog[open]").ok().flatten().is_some() {
        return true;
    }
    doc.active_element()
        .is_some_and(|el| match el.tag_name().to_ascii_uppercase().as_str() {
            "TEXTAREA" => true,
            "INPUT" => !matches!(
                el.get_attribute("type").as_deref().unwrap_or("text"),
                "checkbox" | "radio" | "button" | "submit" | "reset" | "file" | "range" | "color"
            ),
            _ => false,
        })
}

#[cfg(feature = "hydrate")]
fn poll_while_open(id: Memo<Option<i64>>, live: Live) {
    use crate::live_api::engagement_pulse;

    // The marker last applied, with the engagement it belongs to.
    let seen = StoredValue::new(None::<(i64, String)>);
    // A newer marker that was held back because the user was busy.
    let held = StoredValue::new(None::<String>);
    let asking = StoredValue::new(false);
    // Set when the server refuses (signed out, removed from the engagement)
    // or cannot be reached: polling stops until the page is opened again.
    let stopped = StoredValue::new(false);

    let poll = move || {
        let Some(eid) = id.get_untracked() else {
            return;
        };
        if document().hidden() || asking.get_value() || stopped.get_value() {
            return;
        }
        asking.set_value(true);
        leptos::task::spawn_local(async move {
            let answer = engagement_pulse(eid).await;
            asking.set_value(false);
            let Ok(marker) = answer else {
                stopped.set_value(true);
                return;
            };
            match seen.get_value() {
                Some((e, m)) if e == eid => {
                    held.set_value((m != marker).then_some(marker));
                }
                _ => {
                    // First answer for this engagement: the page is current.
                    seen.set_value(Some((eid, marker)));
                    held.set_value(None);
                }
            }
            if user_is_busy() {
                return;
            }
            if let Some(marker) = held.get_value() {
                seen.set_value(Some((eid, marker)));
                held.set_value(None);
                live.tick.update(|t| *t += 1);
                live.updated.set(true);
                let shown = live.tick.get_untracked();
                set_timeout(
                    move || {
                        if live.tick.get_untracked() == shown {
                            live.updated.set(false);
                        }
                    },
                    NOTE_FOR,
                );
            }
        });
    };

    Effect::new(move |_| {
        // The first look, so the baseline is the page as loaded.
        poll();
        if let Ok(handle) = set_interval_with_handle(poll, POLL) {
            on_cleanup(move || handle.clear());
        }
    });
}

// Assignees ---------------------------------------------------------------

/// The assignments on the engagement, loaded again when others change things.
pub(super) fn use_assignments(
    id: Memo<Option<i64>>,
    live: Live,
) -> Resource<Result<Vec<FindingAssignment>, ServerFnError>> {
    Resource::new(
        move || (id.get(), live.tick.get()),
        |(id, _)| with_id(id, list_assignments),
    )
}

/// The assignee filter of the findings list, kept in the address bar:
/// `me`, `none` (unassigned) or a user id. Empty shows everything.
pub(super) fn use_assignee_filter() -> RwSignal<String> {
    let filter = RwSignal::new(String::new());
    super::url_filter(
        "assignee",
        move || filter.get(),
        move |v| {
            let known = v == "me" || v == "none" || v.parse::<i64>().is_ok();
            filter.set(if known { v } else { String::new() });
        },
    );
    filter
}

/// Who each finding on the list is assigned to.
#[derive(Clone, Default)]
pub(super) struct Assignments(HashMap<i64, Assignee>);

impl Assignments {
    pub(super) fn new(list: Vec<FindingAssignment>) -> Self {
        Self(
            list.into_iter()
                .map(|a| (a.finding_id, a.assignee))
                .collect(),
        )
    }

    /// The assignee as a small chip next to the finding's title.
    pub(super) fn chip(&self, finding_id: i64) -> Option<AnyView> {
        let me = use_context::<CurrentUser>().map_or(0, |u| u.id);
        self.0.get(&finding_id).map(|a| {
            let class = if a.user_id == me {
                "chip ok ms-2"
            } else {
                "chip neutral ms-2"
            };
            view! {
                <span class=class title=format!("Assigned to {}", a.display_name)>
                    {a.display_name.clone()}
                </span>
            }
            .into_any()
        })
    }

    /// Keeps the findings the filter allows.
    pub(super) fn retain(&self, rows: Vec<FindingSummary>, filter: &str) -> Vec<FindingSummary> {
        if filter.is_empty() {
            return rows;
        }
        let me = use_context::<CurrentUser>().map_or(0, |u| u.id);
        rows.into_iter()
            .filter(|f| {
                let assigned = self.0.get(&f.id).map(|a| a.user_id);
                match filter {
                    "none" => assigned.is_none(),
                    "me" => assigned == Some(me),
                    id => assigned.is_some() && assigned == id.parse().ok(),
                }
            })
            .collect()
    }

    /// The toolbar select: everyone, assigned to me, unassigned, or one of the
    /// people findings are assigned to.
    pub(super) fn filter_select(&self, filter: RwSignal<String>) -> impl IntoView + use<> {
        let mut people: Vec<&Assignee> = self.0.values().collect();
        people.sort_by(|a, b| {
            a.display_name
                .to_lowercase()
                .cmp(&b.display_name.to_lowercase())
                .then(a.user_id.cmp(&b.user_id))
        });
        people.dedup_by_key(|a| a.user_id);
        let options = people
            .into_iter()
            .map(|a| {
                view! {
                    <option value=a.user_id.to_string()>
                        {format!("Assignee: {}", a.display_name)}
                    </option>
                }
            })
            .collect_view();
        view! {
            <select
                class="toolbar-select"
                aria-label="Filter by assignee"
                prop:value=move || filter.get()
                on:change=move |ev| filter.set(event_target_value(&ev))
            >
                <option value="">"Assignee: All"</option>
                <option value="me">"Assigned to me"</option>
                <option value="none">"Unassigned"</option>
                {options}
            </select>
        }
    }
}

/// What [`AssigneeField`] loads and changes.
#[derive(Clone, Copy)]
pub(super) struct AssigneeState {
    set: ServerAction<SetAssignee>,
    assignment: Resource<Result<Vec<FindingAssignment>, ServerFnError>>,
    members: Resource<Result<Vec<Assignee>, ServerFnError>>,
}

/// The assignments of the engagement in the address and the people a finding
/// can be assigned to (anyone who can read the engagement may list them).
///
/// Call it from the page component, not from inside its `Suspend`: a resource
/// made there gets a different id on the server and in the browser, and
/// hydration fails.
pub(super) fn use_assignee(id: Memo<Option<i64>>, live: Live) -> AssigneeState {
    let set = ServerAction::<SetAssignee>::new();
    // Any outcome loads it again: a refused stale save shows the newer value.
    let assignment = Resource::new(
        move || (id.get(), live.tick.get(), set.version().get()),
        |(id, ..)| with_id(id, list_assignments),
    );
    let members = Resource::new(
        move || (id.get(), live.tick.get(), set.version().get()),
        |(id, ..)| with_id(id, list_assignable),
    );
    AssigneeState {
        set,
        assignment,
        members,
    }
}

/// The assignee of a finding, with a form to change it for the PM.
#[component]
pub(super) fn AssigneeField(
    #[prop(into)] engagement: i64,
    finding: i64,
    /// Show the form (PM on the PM's RFWT).
    can_set: bool,
    state: AssigneeState,
) -> impl IntoView {
    let AssigneeState {
        set,
        assignment,
        members,
    } = state;
    view! {
        <section class="section panel-static" aria-labelledby="assignee-h">
            <h2 id="assignee-h">"Assignee"</h2>
            <Suspense fallback=|| view! { <p class="muted">"Loading…"</p> }>
                {move || Suspend::new(async move {
                    let current = assignment
                        .await
                        .ok()
                        .and_then(|list| list.into_iter().find(|a| a.finding_id == finding))
                        .map(|a| a.assignee);
                    let options = members.await.unwrap_or_default();
                    let expected = current
                        .as_ref()
                        .map_or_else(String::new, |a| a.user_id.to_string());
                    let name = current.as_ref().map(|a| a.display_name.clone());
                    view! {
                        <p>
                            {match name {
                                Some(n) => view! { <span>{n}</span> }.into_any(),
                                None => view! { <span class="muted">"Nobody yet"</span> }.into_any(),
                            }}
                        </p>
                        {can_set
                            .then(|| {
                                let selected = expected.clone();
                                view! {
                                    <ActionForm action=set attr:class="flex flex-col gap-3">
                                        <input type="hidden" name="id" value=engagement/>
                                        <input type="hidden" name="finding_id" value=finding/>
                                        <input type="hidden" name="expected" value=expected.clone()/>
                                        <div class="field">
                                            <label for="assignee-select">"Assign to"</label>
                                            <select
                                                id="assignee-select"
                                                name="assignee"
                                                prop:value=selected.clone()
                                            >
                                                <option value="" selected=selected.is_empty()>
                                                    "Nobody"
                                                </option>
                                                {options
                                                    .into_iter()
                                                    .map(|a| {
                                                        let value = a.user_id.to_string();
                                                        view! {
                                                            <option
                                                                value=value.clone()
                                                                selected=value == selected
                                                            >
                                                                {a.display_name}
                                                            </option>
                                                        }
                                                    })
                                                    .collect_view()}
                                            </select>
                                        </div>
                                        {form_status(set.value(), Some("Assignee saved."))}
                                        <button
                                            class="btn"
                                            type="submit"
                                            disabled=move || set.pending().get()
                                            aria-busy=move || set.pending().get().to_string()
                                        >
                                            {move || if set.pending().get() { "Saving…" } else { "Save assignee" }}
                                        </button>
                                    </ActionForm>
                                }
                            })}
                    }
                })}
            </Suspense>
        </section>
    }
}
