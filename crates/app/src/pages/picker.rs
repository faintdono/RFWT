//! Live search for people (and groups) to add, as an accessible combobox:
//! type to search, arrow keys to move, Enter to pick, Escape to close.

use std::time::Duration;

use leptos::{ev::KeyboardEvent, prelude::*};

use super::Avatar;

use crate::{
    api::{search_for_engagement, search_users_for_group},
    model::{SearchHit, people_count},
};

/// Where the picked person or group will be added. Decides what is searched
/// and how "already added" is worded.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum SearchScope {
    /// People and groups, for an engagement's Team page.
    Engagement(i64),
    /// People only, for one group on the Groups page.
    Group(i64),
}

/// Wait after the last keystroke before searching.
const DEBOUNCE: Duration = Duration::from_millis(180);

#[component]
pub fn PeoplePicker(
    scope: SearchScope,
    /// Called with the chosen suggestion. Suggestions marked `already` cannot be chosen.
    #[prop(into)]
    on_pick: Callback<SearchHit>,
    input_id: String,
    label: &'static str,
) -> impl IntoView {
    let list_id = format!("{input_id}-list");
    let status_id = format!("{input_id}-status");
    let option_id = {
        let input_id = input_id.clone();
        move |i: usize| format!("{input_id}-opt-{i}")
    };

    let text = RwSignal::new(String::new());
    // Suggestions and the text they answer. Plain signals, not a resource: a
    // resource read here would put the whole page's <Suspense> back into its
    // loading state on every search and rebuild this input.
    let results = RwSignal::new(None::<Result<Vec<SearchHit>, ServerFnError>>);
    let answered = RwSignal::new(String::new());
    let open = RwSignal::new(false);
    let active = RwSignal::new(0usize);
    let timer = StoredValue::new(None::<TimeoutHandle>);

    let hits = move || results.get().and_then(Result::ok).unwrap_or_default();
    let searching = move || answered.get() != text.get();
    let error = move || results.get().and_then(Result::err);
    let expanded = move || open.get() && !text.get().trim().is_empty();

    let search = move |q: String| {
        leptos::task::spawn_local(async move {
            let found = match scope {
                SearchScope::Engagement(id) => search_for_engagement(id, q.clone()).await,
                SearchScope::Group(id) => search_users_for_group(id, q.clone()).await,
            };
            // Drop answers to text the user has already typed past.
            if text.get_untracked() == q {
                results.set(Some(found));
                answered.set(q);
            }
        });
    };

    let pick = move |hit: SearchHit| {
        if hit.already() {
            return;
        }
        on_pick.run(hit);
        text.set(String::new());
        results.set(None);
        answered.set(String::new());
        open.set(false);
    };

    let on_input = move |ev| {
        let value = event_target_value(&ev);
        text.set(value.clone());
        open.set(true);
        active.set(0);
        if let Some(handle) = timer.get_value() {
            handle.clear();
        }
        if value.trim().is_empty() {
            results.set(None);
            answered.set(value);
            return;
        }
        timer.set_value(set_timeout_with_handle(move || search(value), DEBOUNCE).ok());
    };

    let on_keydown = move |ev: KeyboardEvent| {
        let count = hits().len();
        match ev.key().as_str() {
            "ArrowDown" if count > 0 => {
                ev.prevent_default();
                open.set(true);
                active.update(|i| *i = (*i + 1) % count);
            }
            "ArrowUp" if count > 0 => {
                ev.prevent_default();
                active.update(|i| *i = (*i + count - 1) % count);
            }
            "Enter" => {
                ev.prevent_default();
                if let Some(hit) = hits().into_iter().nth(active.get()) {
                    pick(hit);
                }
            }
            "Escape" => open.set(false),
            _ => {}
        }
    };

    let already_text = match scope {
        SearchScope::Engagement(_) => "Already on this engagement",
        SearchScope::Group(_) => "Already in this group",
    };

    // Search progress and result counts, outside the listbox so screen readers
    // announce them (a listbox may only contain options).
    let status = move || {
        if !expanded() {
            return String::new();
        }
        if let Some(e) = error() {
            return super::err_text(&e);
        }
        let n = hits().len();
        if n == 0 {
            if searching() {
                "Searching\u{2026}".to_owned()
            } else {
                format!("Nothing matches \u{201c}{}\u{201d}", text.get().trim())
            }
        } else if n == 1 {
            "1 result".to_owned()
        } else {
            format!("{n} results")
        }
    };

    view! {
        <div class="picker">
            <label for=input_id.clone()>{label}</label>
            <div class="picker-field">
                <input
                    id=input_id
                    type="text"
                    role="combobox"
                    autocomplete="off"
                    spellcheck="false"
                    aria-autocomplete="list"
                    aria-controls=list_id.clone()
                    aria-describedby=status_id.clone()
                    aria-expanded=move || expanded().to_string()
                    aria-activedescendant={
                        let option_id = option_id.clone();
                        move || (expanded() && !hits().is_empty()).then(|| option_id(active.get()))
                    }
                    placeholder=match scope {
                        SearchScope::Engagement(_) => "Name, username or group\u{2026}",
                        SearchScope::Group(_) => "Name or username\u{2026}",
                    }
                    prop:value=move || text.get()
                    on:input=on_input
                    on:keydown=on_keydown
                    on:focus=move |_| open.set(true)
                    on:blur=move |_| open.set(false)
                />
                <ul
                    id=list_id
                    class="picker-list"
                    role="listbox"
                    aria-label=label
                    hidden=move || !expanded() || error().is_some() || hits().is_empty()
                >
                    {move || {
                        hits()
                            .into_iter()
                            .enumerate()
                            .map(|(i, hit)| {
                                let already = hit.already();
                                let (title, detail) = match &hit {
                                    SearchHit::User { display_name, username, .. } => {
                                        (display_name.clone(), username.clone())
                                    }
                                    SearchHit::Group { name, member_count, .. } => {
                                        (name.clone(), format!("Group, {}", people_count(*member_count)))
                                    }
                                };
                                let is_group = matches!(hit, SearchHit::Group { .. });
                                let avatar_name = title.clone();
                                view! {
                                    <li
                                        id=option_id(i)
                                        role="option"
                                        class="picker-option"
                                        aria-selected=move || (active.get() == i).to_string()
                                        aria-disabled=already.to_string()
                                        on:mouseenter=move |_| active.set(i)
                                        // mousedown, not click: picking before the input loses focus.
                                        on:mousedown=move |ev| {
                                            ev.prevent_default();
                                            pick(hit.clone());
                                        }
                                    >
                                        <Avatar name=avatar_name group=is_group/>
                                        <span class="picker-text">
                                            <span class="picker-title">{title}</span>
                                            <span class=if is_group { "muted" } else { "muted mono" }>{detail}</span>
                                        </span>
                                        {already.then(|| view! { <span class="picker-already muted">{already_text}</span> })}
                                    </li>
                                }
                            })
                            .collect_view()
                    }}
                </ul>
            </div>
            // The live status line. As an error it keeps the plain line's
            // shape and only turns red, without the error box.
            <p
                id=status_id
                class="muted m-0 min-h-[1.25em] text-xs text-ink-muted [&.form-error]:[border:0] [&.form-error]:[background:none] [&.form-error]:p-0 [&.form-error]:text-danger"
                class:form-error=move || error().is_some()
                aria-live="polite"
            >
                {status}
            </p>
        </div>
    }
}
