//! CWE and MITRE ATT&CK ids in the UI: a searchable picker for the forms, chips
//! that show them, and the match used by the findings and log filters. The
//! lists are compiled in (see `taxonomy_data`); the picker searches them in
//! the browser and nothing is fetched.

use leptos::{ev::KeyboardEvent, prelude::*};

use super::{form_status, use_id, with_id};
use crate::{
    model::Taxonomy,
    taxonomy_api::{SetOplogTechniques, get_taxonomy},
    taxonomy_data::{self as data, Kind},
};

/// Suggestions shown at once.
const SUGGESTIONS: usize = 8;

// Layout of the chips, as Tailwind utilities.

/// A wrapping row of id chips.
const CHIPS: &str = "plain mt-2 flex flex-wrap gap-2";
/// One id as a chip; it never grows wider than its row.
const CHIP: &str = "chip neutral max-w-full";
/// The name after an id, cut short with an ellipsis.
const NAME: &str =
    "max-w-[16rem] overflow-hidden font-[400] text-ellipsis whitespace-nowrap text-ink-muted";

fn kind_label(kind: Kind) -> &'static str {
    match kind {
        Kind::Cwe => "CWE",
        Kind::Attack => "ATT&CK technique",
        Kind::Owasp => "OWASP category",
    }
}

/// A combobox that adds ids from the bundled list to `selected`, shown as
/// removable chips. A hidden field named `name` carries them to the server as
/// a comma separated list.
#[component]
pub fn TaxonomyPicker(
    kind: Kind,
    name: &'static str,
    #[prop(into)] input_id: String,
    label: &'static str,
    selected: RwSignal<Vec<String>>,
    #[prop(optional)] help: &'static str,
) -> impl IntoView {
    let list_id = format!("{input_id}-list");
    let help_id = format!("{input_id}-help");
    let prefix = StoredValue::new(input_id.clone());
    let option_id = move |i: usize| prefix.with_value(|p| format!("{p}-opt-{i}"));
    let text = RwSignal::new(String::new());
    let open = RwSignal::new(false);
    let active = RwSignal::new(0usize);

    // (id, name, tactics) of the best matches.
    let hits = Memo::new(move |_| {
        data::search(kind, &text.get(), SUGGESTIONS)
            .into_iter()
            .map(|e| (e.id.clone(), e.name, e.tactics))
            .collect::<Vec<_>>()
    });
    let expanded = move || open.get() && !hits.with(Vec::is_empty);
    let pick = move |id: String| {
        selected.update(|list| {
            if !list.contains(&id) {
                list.push(id);
            }
        });
        text.set(String::new());
        active.set(0);
        open.set(false);
    };
    let on_keydown = move |ev: KeyboardEvent| {
        let count = hits.with(Vec::len);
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
            // Enter inside a form would submit it; here it picks.
            "Enter" => {
                ev.prevent_default();
                if let Some((id, ..)) = hits.with(|h| h.get(active.get()).cloned()) {
                    pick(id);
                }
            }
            "Escape" => open.set(false),
            _ => {}
        }
    };

    view! {
        <div class="picker max-w-none">
            <label for=input_id.clone()>{label}</label>
            <input
                type="hidden"
                name=name
                value=move || selected.with(|l| l.join(","))
            />
            {move || {
                let ids = selected.get();
                (!ids.is_empty())
                    .then(|| {
                        view! {
                            <ul class=CHIPS aria-label=format!("Chosen {}", kind_label(kind))>
                                {ids
                                    .into_iter()
                                    .map(|id| {
                                        let title = data::name_of(kind, &id);
                                        let remove_label = format!("Remove {id}");
                                        let removed = id.clone();
                                        view! {
                                            <li class=CHIP>
                                                <span class="mono">{id}</span>
                                                <span class=NAME>{title}</span>
                                                <button
                                                    type="button"
                                                    class="inline-grid min-h-[1.25rem] min-w-[1.25rem] cursor-pointer place-items-center rounded-base [border:0] [background:none] p-0 [font:inherit] text-ink-muted focus-visible:[outline:2px_solid_var(--color-focus)] focus-visible:outline-offset-1 [&:hover]:text-ink"
                                                    aria-label=remove_label
                                                    on:click=move |_| {
                                                        let gone = removed.clone();
                                                        selected.update(|l| l.retain(|x| *x != gone));
                                                    }
                                                >
                                                    <span aria-hidden="true">"\u{d7}"</span>
                                                </button>
                                            </li>
                                        }
                                    })
                                    .collect_view()}
                            </ul>
                        }
                    })
            }}
            <div class="picker-field">
                <input
                    id=input_id
                    type="text"
                    role="combobox"
                    autocomplete="off"
                    spellcheck="false"
                    aria-autocomplete="list"
                    aria-controls=list_id.clone()
                    aria-describedby=help_id.clone()
                    aria-expanded=move || expanded().to_string()
                    aria-activedescendant=move || expanded().then(|| option_id(active.get()))
                    placeholder=match kind {
                        Kind::Cwe => "Search by id or name, e.g. 79 or injection",
                        Kind::Attack => "Search by id, name or tactic, e.g. T1059 or powershell",
                        Kind::Owasp => "Search by id or name, e.g. A01 or injection",
                    }
                    prop:value=move || text.get()
                    on:input=move |ev| {
                        text.set(event_target_value(&ev));
                        active.set(0);
                        open.set(true);
                    }
                    on:keydown=on_keydown
                    on:focus=move |_| open.set(true)
                    on:blur=move |_| open.set(false)
                />
                <ul
                    id=list_id
                    class="picker-list"
                    role="listbox"
                    aria-label=label
                    hidden=move || !expanded()
                >
                    {move || {
                        hits.get()
                            .into_iter()
                            .enumerate()
                            .map(|(i, (id, title, tactics))| {
                                let chosen = selected.with(|l| l.contains(&id));
                                let pick_id = id.clone();
                                view! {
                                    <li
                                        id=option_id(i)
                                        role="option"
                                        class="picker-option"
                                        aria-selected=move || (active.get() == i).to_string()
                                        aria-disabled=chosen.to_string()
                                        on:mouseenter=move |_| active.set(i)
                                        // mousedown, not click: picking before the input loses focus.
                                        on:mousedown=move |ev| {
                                            ev.prevent_default();
                                            if !chosen {
                                                pick(pick_id.clone());
                                            }
                                        }
                                    >
                                        <span class="mono min-w-[6.5rem] shrink-0 text-sm">{id}</span>
                                        <span class="picker-text">
                                            <span class="picker-title">{title}</span>
                                            {(!tactics.is_empty())
                                                .then(|| view! { <span class="muted">{tactics.replace(',', ", ")}</span> })}
                                        </span>
                                        {chosen.then(|| view! { <span class="picker-already muted">"Chosen"</span> })}
                                    </li>
                                }
                            })
                            .collect_view()
                    }}
                </ul>
            </div>
            <p id=help_id class="help">
                {if help.is_empty() { "Type to search the bundled list; Enter adds the highlighted entry." } else { help }}
            </p>
        </div>
    }
}

/// The CWE and ATT&CK pickers of a finding form. Editing a finding starts from
/// the ids it has. Remount it (as the form is) to start over.
#[component]
pub fn FindingTaxonomyFields(#[prop(optional)] finding_id: Option<i64>) -> impl IntoView {
    // A new finding has no ids to load. Its form is part of the page the
    // server sends, inside a `Suspend`, where a resource must not be made
    // (the server and the browser would give it different ids).
    let Some(fid) = finding_id else {
        return view! { <FindingTaxonomyInner initial=Taxonomy::default() editing=false/> }
            .into_any();
    };
    let id = use_id("id");
    let current = Resource::new(
        move || id.get(),
        move |eid| async move {
            with_id(eid, get_taxonomy).await.map(|all| {
                all.findings
                    .into_iter()
                    .find(|(f, _)| *f == fid)
                    .map(|(_, t)| t)
                    .unwrap_or_default()
            })
        },
    );
    view! {
        <Suspense fallback=|| view! { <p class="muted" role="status">"Loading CWE and ATT&CK ids…"</p> }>
            {move || {
                current
                    .get()
                    .map(|loaded| match loaded {
                        Ok(initial) => {
                            view! { <FindingTaxonomyInner initial=initial editing=true/> }
                                .into_any()
                        }
                        // No pickers and no ids sent: saving leaves the ids as they are.
                        Err(e) => {
                            view! {
                                <p class="form-error" role="alert">
                                    "The CWE and ATT&CK ids could not be loaded, so they stay as they are: "
                                    {super::err_text(&e)}
                                </p>
                            }
                                .into_any()
                        }
                    })
            }}
        </Suspense>
    }
    .into_any()
}

#[component]
fn FindingTaxonomyInner(initial: Taxonomy, editing: bool) -> impl IntoView {
    let cwe = RwSignal::new(initial.cwe);
    let attack = RwSignal::new(initial.attack);
    let owasp = RwSignal::new(initial.owasp);
    view! {
        // Tells the server the ids on this form are the finding's real ones;
        // without it a save leaves them alone.
        {editing.then(|| view! { <input type="hidden" name="taxonomy_loaded" value="1"/> })}
        <div class="form-grid tax-fields">
            <div class="field wide">
                <TaxonomyPicker
                    kind=Kind::Cwe
                    name="cwe"
                    input_id="f-cwe"
                    label="Weaknesses (CWE)"
                    selected=cwe
                />
            </div>
            <div class="field wide">
                <TaxonomyPicker
                    kind=Kind::Attack
                    name="attack"
                    input_id="f-attack"
                    label="ATT&CK techniques"
                    selected=attack
                />
            </div>
            <div class="field wide">
                <TaxonomyPicker
                    kind=Kind::Owasp
                    name="owasp"
                    input_id="f-owasp"
                    label="OWASP categories"
                    selected=owasp
                />
            </div>
        </div>
    }
}

/// Chips for ids already saved. With a non-empty `href`, each chip links to
/// that page filtered to the id (`?tax=`).
#[component]
pub fn TaxonomyChips(
    #[prop(optional)] cwe: Vec<String>,
    #[prop(optional)] attack: Vec<String>,
    #[prop(optional)] owasp: Vec<String>,
    #[prop(optional, into)] href: String,
) -> impl IntoView {
    let chip = |kind: Kind, id: String| {
        let name = data::name_of(kind, &id);
        let title = if name.is_empty() {
            id.clone()
        } else {
            format!("{id} {name}")
        };
        let body = view! {
            <span class="mono">{id.clone()}</span>
            <span class=NAME>{name}</span>
        };
        if href.is_empty() {
            view! { <li class=CHIP title=title>{body}</li> }.into_any()
        } else {
            view! {
                <li class=CHIP>
                    <a
                        class="inline-flex items-center gap-1.5 text-inherit [text-decoration:none] [&:hover]:text-ink [&:hover]:[text-decoration:underline]"
                        href=format!("{href}?tax={id}")
                        title=title
                    >
                        {body}
                    </a>
                </li>
            }
            .into_any()
        }
    };
    let chips: Vec<AnyView> = cwe
        .into_iter()
        .map(|id| chip(Kind::Cwe, id))
        .chain(attack.into_iter().map(|id| chip(Kind::Attack, id)))
        .chain(owasp.into_iter().map(|id| chip(Kind::Owasp, id)))
        .collect();
    (!chips.is_empty()).then(|| {
        view! { <ul class=CHIPS aria-label="CWE, ATT&CK and OWASP ids">{chips}</ul> }
    })
}

/// The ids of the finding in the address, loaded again when `reload` changes.
/// A missing or failed lookup is no ids.
///
/// Call it from the page component, not from inside its `Suspend`: a resource
/// made there gets a different id on the server and in the browser, and
/// hydration fails.
pub fn use_finding_tags<R>(
    id: Memo<Option<i64>>,
    fid: Memo<Option<i64>>,
    reload: impl Fn() -> R + Send + Sync + 'static,
) -> Resource<Taxonomy>
where
    R: PartialEq + Clone + Send + Sync + 'static,
{
    Resource::new(
        move || (id.get(), fid.get(), reload()),
        |(eid, fid, _)| async move {
            with_id(eid, get_taxonomy)
                .await
                .ok()
                .and_then(|all| all.findings.into_iter().find(|(f, _)| Some(*f) == fid))
                .map(|(_, t)| t)
                .unwrap_or_default()
        },
    )
}

/// The ids of one finding as chips, loaded on its own so the finding page
/// shows a missing or failed lookup as nothing.
#[component]
pub fn FindingChips(tags: Resource<Taxonomy>) -> impl IntoView {
    let id = use_id("id");
    view! {
        <Suspense fallback=|| ()>
            {move || {
                tags.get()
                    .map(|t| {
                        let href = id.get().map(|e| format!("/engagements/{e}/findings")).unwrap_or_default();
                        view! { <TaxonomyChips cwe=t.cwe attack=t.attack owasp=t.owasp href=href/> }
                    })
            }}
        </Suspense>
    }
}

/// Whether a row's ids match what was typed into a filter: an id (`CWE-79`,
/// `79`, `T1059`; a technique also matches its sub-techniques) or part of a
/// name. An empty filter matches everything.
pub fn tags_match(tags: Option<&Taxonomy>, filter: &str) -> bool {
    let q = filter.trim().to_lowercase();
    if q.is_empty() {
        return true;
    }
    let Some(tags) = tags else { return false };
    let cwe = data::canonical(Kind::Cwe, &q);
    let attack = data::canonical(Kind::Attack, &q);
    let owasp = data::canonical(Kind::Owasp, &q);
    let by_id = |kind: Kind, ids: &[String], wanted: &Option<String>| {
        wanted.as_ref().is_some_and(|w| {
            ids.iter()
                .any(|id| id == w || (kind == Kind::Attack && id.starts_with(&format!("{w}."))))
        })
    };
    by_id(Kind::Cwe, &tags.cwe, &cwe)
        || by_id(Kind::Attack, &tags.attack, &attack)
        || by_id(Kind::Owasp, &tags.owasp, &owasp)
        || tags
            .cwe
            .iter()
            .map(|id| (Kind::Cwe, id))
            .chain(tags.attack.iter().map(|id| (Kind::Attack, id)))
            .chain(tags.owasp.iter().map(|id| (Kind::Owasp, id)))
            .any(|(kind, id)| {
                id.to_lowercase().starts_with(&q)
                    || data::name_of(kind, id).to_lowercase().contains(&q)
            })
}

/// A toolbar search box for the CWE, ATT&CK or OWASP id (or name) of the rows.
#[component]
pub fn TaxonomyFilter(value: RwSignal<String>, label: &'static str) -> impl IntoView {
    view! {
        <input
            class="toolbar-search max-w-[14rem]"
            type="search"
            aria-label=label
            placeholder=label
            autocomplete="off"
            spellcheck="false"
            prop:value=move || value.get()
            on:input=move |ev| value.set(event_target_value(&ev))
        />
    }
}

/// Changing the ATT&CK techniques of a log entry after it was written.
#[component]
pub fn TechniqueEditor(engagement: i64, entry_id: i64, current: Vec<String>) -> impl IntoView {
    let save = ServerAction::<SetOplogTechniques>::new();
    let selected = RwSignal::new(current);
    view! {
        <details>
            <summary class="cursor-pointer text-sm text-ink-muted">"Edit techniques"</summary>
            <ActionForm action=save>
                <input type="hidden" name="id" value=engagement/>
                <input type="hidden" name="entry_id" value=entry_id/>
                <TaxonomyPicker
                    kind=Kind::Attack
                    name="attack"
                    input_id=format!("op-attack-{entry_id}")
                    label="ATT&CK techniques"
                    selected=selected
                />
                {form_status(save.value(), Some("Saved. Reload the page to see the chips."))}
                <button
                    class="btn small"
                    type="submit"
                    disabled=move || save.pending().get()
                    aria-busy=move || save.pending().get().to_string()
                >
                    {move || if save.pending().get() { "Saving…" } else { "Save techniques" }}
                </button>
            </ActionForm>
        </details>
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tags(cwe: &[&str], attack: &[&str]) -> Taxonomy {
        Taxonomy {
            cwe: cwe.iter().map(|s| s.to_string()).collect(),
            attack: attack.iter().map(|s| s.to_string()).collect(),
            owasp: Vec::new(),
        }
    }

    #[test]
    fn filters_by_id_or_name() {
        let t = tags(&["CWE-79"], &["T1059.001"]);
        assert!(tags_match(None, ""));
        assert!(!tags_match(None, "cwe-79"));
        for hit in [
            "",
            "CWE-79",
            "cwe 79",
            "79",
            "T1059",
            "t1059.001",
            "powershell",
            "web page",
        ] {
            assert!(tags_match(Some(&t), hit), "{hit}");
        }
        for miss in ["CWE-89", "89", "T1190", "T1059.002", "sql"] {
            assert!(!tags_match(Some(&t), miss), "{miss}");
        }
        assert!(
            !tags_match(Some(&tags(&["CWE-179"], &[])), "79"),
            "ids match whole"
        );
    }
}
