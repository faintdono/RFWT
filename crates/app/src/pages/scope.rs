//! Scope and rules of engagement, and what the team recorded outside them.

use leptos::prelude::*;
use leptos_meta::Title;

use super::{
    Loading, error_view, findings::ok_trigger, form_status, use_engagement, use_id, with_id,
};
use super::{PAGE_HEADER, PAGE_META, PAGE_TITLE};
use crate::{
    model::{EngagementStatus, ScopeEntry, ScopeFlag, ScopeSection, ScopeVerdict},
    scope_api::{AddScopeEntry, RemoveScopeEntry, SaveScopeRules, get_scope},
};

// Layout of this page, as Tailwind utilities.

/// A titled box: one part of the scope.
const PANEL: &str =
    "flex min-w-0 flex-col gap-3 rounded-base border border-rule bg-panel p-5 max-md:p-4";
/// The entries of a box, one per row with a rule between rows.
const ROWS: &str = "m-0 list-none divide-y divide-rule p-0";
/// One entry: its value, then details, then the button at the far end.
const ROW: &str = "flex flex-wrap items-center gap-x-3 gap-y-1 py-2";
/// A value as it was typed; a long host or URL breaks rather than overflowing.
const VALUE: &str = "mono wrap-anywhere";
/// Free text as it was typed: line breaks kept, long words broken.
const PROSE: &str = "max-w-[80ch] whitespace-pre-wrap wrap-anywhere";

/// The warning shown beside a finding or log entry.
pub(super) fn chip(verdict: ScopeVerdict) -> impl IntoView {
    let class = match verdict {
        ScopeVerdict::Out => "chip danger scope-flag",
        ScopeVerdict::Unlisted => "chip warn scope-flag",
    };
    view! { <span class=class>{verdict.label()}</span> }
}

/// [`chip`] for the finding or entry `id`, if it is among `flags`.
pub(super) fn chip_for(flags: &[ScopeFlag], id: i64) -> Option<AnyView> {
    flags
        .iter()
        .find(|f| f.id == id)
        .map(|f| chip(f.verdict).into_any())
}

#[component]
pub fn ScopePage() -> impl IntoView {
    let id = use_id("id");
    let engagement = use_engagement();
    let add = ServerAction::<AddScopeEntry>::new();
    let remove = ServerAction::<RemoveScopeEntry>::new();
    let save = ServerAction::<SaveScopeRules>::new();
    // Only successful changes reload the page, so a refused one keeps what was typed.
    let (added, removed, saved) = (ok_trigger(add), ok_trigger(remove), ok_trigger(save));
    let scope = Resource::new(
        move || (id.get(), added.get(), removed.get(), saved.get()),
        |(id, ..)| with_id(id, get_scope),
    );

    // One "add" form per section. They are cleared here, by the page, when an
    // entry is added: the sections are redrawn in place, which keeps what was
    // typed, and a refused entry must keep it.
    let forms: [NodeRef<leptos::html::Form>; 4] = std::array::from_fn(|_| NodeRef::new());
    Effect::new(move |_| {
        if let Some(Ok(_)) = add.value().get() {
            for form in forms {
                if let Some(f) = form.get_untracked() {
                    f.reset();
                }
            }
        }
    });

    // Which section's form was last submitted, to show its error there.
    let submitted = RwSignal::new(String::new());
    Effect::new(move |_| {
        if let Some(section) = add.input().with(|i| i.as_ref().map(|i| i.section.clone())) {
            submitted.set(section);
        }
    });

    view! {
        <Transition fallback=Loading>
            {move || Suspend::new(async move {
                let (e, roe) = match (engagement.await, scope.await) {
                    (Ok(e), Ok(s)) => (e, s),
                    (Err(err), _) | (_, Err(err)) => return error_view(err),
                };
                let eid = e.id;
                let can = e.role.can_manage()
                    && e.managed_by.is_none()
                    && e.status != EngagementStatus::Closed;
                let sections = ScopeSection::ALL
                    .iter()
                    .zip(forms)
                    .map(|(section, form)| {
                        let entries: Vec<ScopeEntry> = roe
                            .entries
                            .iter()
                            .filter(|x| x.section == *section)
                            .cloned()
                            .collect();
                        view! {
                            <Section engagement=eid section=*section entries=entries can=can add=add form=form submitted=submitted remove=remove/>
                        }
                    })
                    .collect_view();
                let flagged = roe.findings.len() + roe.oplog.len();
                let findings = roe
                    .findings
                    .into_iter()
                    .map(|f| {
                        view! {
                            <li class=ROW>
                                {chip(f.verdict)}
                                <a href=format!("/engagements/{eid}/findings/{}", f.id)>{f.label}</a>
                                <span class=format!("{VALUE} muted")>{f.target}</span>
                            </li>
                        }
                    })
                    .collect_view();
                let oplog = roe
                    .oplog
                    .into_iter()
                    .map(|f| {
                        view! {
                            <li class=ROW>
                                {chip(f.verdict)}
                                <a href=format!("/engagements/{eid}/oplog")>
                                    "Logged action, " {f.label.get(..16).unwrap_or_default().replace('T', " ")}
                                </a>
                                <span class=format!("{VALUE} muted")>{f.target}</span>
                            </li>
                        }
                    })
                    .collect_view();
                let rules = roe.rules;
                view! {
                    <Title text=crate::pages::title_text(format!("Scope | {} | RFWT", e.name))/>
                    <header class=PAGE_HEADER>
                        <div class=PAGE_TITLE>
                            <h1>"Scope"</h1>
                            <p class=PAGE_META>"Scope and rules of engagement"</p>
                        </div>
                    </header>
                    {form_status(remove.value(), None)}
                    <div class="flex flex-col gap-6">
                        {(flagged > 0).then(|| view! {
                            <section class=PANEL aria-labelledby="scope-warnings">
                                <h2 id="scope-warnings">"Outside the scope (" {flagged} ")"</h2>
                                <p class="help">"Warnings only. Everything stays recorded, and hosts are matched as written, without DNS lookups."</p>
                                <ul class=ROWS>{findings}{oplog}</ul>
                            </section>
                        })}
                        // In and out of scope side by side, then windows and contacts.
                        <div class="grid items-start gap-6 xl:grid-cols-2">{sections}</div>
                        <section class=PANEL aria-labelledby="scope-rules">
                            <h2 id="scope-rules">"Rules"</h2>
                            {if can {
                                view! {
                                    <ActionForm action=save attr:class="flex flex-col items-start gap-4">
                                        <input type="hidden" name="id" value=eid/>
                                        <div class="field w-full">
                                            <label for="scope-rules-text">"Rules of engagement"</label>
                                            <textarea id="scope-rules-text" name="rules" rows="8" maxlength="20000">{rules}</textarea>
                                        </div>
                                        {form_status(save.value(), Some("Rules saved."))}
                                        <button class="btn primary" type="submit" disabled=move || save.pending().get()>
                                            "Save rules"
                                        </button>
                                    </ActionForm>
                                }
                                    .into_any()
                            } else if rules.is_empty() {
                                view! { <p class="muted">"No rules recorded."</p> }.into_any()
                            } else {
                                view! { <p class=PROSE>{rules}</p> }.into_any()
                            }}
                        </section>
                        {(!e.scope.is_empty()).then(|| view! {
                            <section class=PANEL aria-labelledby="scope-notes">
                                <h2 id="scope-notes">"Scope notes"</h2>
                                <p class="help">"Free text from the engagement settings. It is not used for warnings."</p>
                                <p class=PROSE>{e.scope.clone()}</p>
                            </section>
                        })}
                    </div>
                }
                    .into_any()
            })}
        </Transition>
    }
}

#[component]
fn Section(
    engagement: i64,
    section: ScopeSection,
    entries: Vec<ScopeEntry>,
    can: bool,
    add: ServerAction<AddScopeEntry>,
    form: NodeRef<leptos::html::Form>,
    submitted: RwSignal<String>,
    remove: ServerAction<RemoveScopeEntry>,
) -> impl IntoView {
    let key = section.key();
    let (heading, labelled) = (format!("scope-{key}"), format!("scope-{key}"));
    let (value_id, detail_id, note_id) = (
        format!("scope-{key}-value"),
        format!("scope-{key}-detail"),
        format!("scope-{key}-note"),
    );
    let placeholder = match section {
        ScopeSection::In | ScopeSection::Out => "*.example.com, 10.0.0.0/24 or a URL…",
        ScopeSection::Window => "Mon to Fri…",
        ScopeSection::Contact => "",
    };
    let count = entries.len();
    view! {
        <section class=PANEL aria-labelledby=labelled>
            <h2 id=heading class="flex items-baseline gap-2">
                {section.label()}
                {(count > 0).then(|| view! { <span class="muted num text-sm font-medium">{count}</span> })}
            </h2>
            {(count == 0).then(|| view! { <p class="muted">"Nothing recorded."</p> })}
            <ul class=ROWS>
                {entries
                    .into_iter()
                    .map(|x| {
                        let label = format!("Remove {}", x.value);
                        view! {
                            <li class=ROW>
                                <span class=VALUE>{x.value}</span>
                                {(!x.detail.is_empty()).then(|| view! { <span>{x.detail}</span> })}
                                {(!x.note.is_empty()).then(|| view! { <span class="muted">{x.note}</span> })}
                                {can.then(|| view! {
                                    <ActionForm action=remove attr:class="ml-auto">
                                        <input type="hidden" name="id" value=engagement/>
                                        <input type="hidden" name="entry_id" value=x.id/>
                                        <button class="btn small" type="submit" aria-label=label>"Remove"</button>
                                    </ActionForm>
                                })}
                            </li>
                        }
                    })
                    .collect_view()}
            </ul>
            {can.then(|| view! {
                // One row under a rule: the fields share the width, the value
                // getting the most, and wrap when the box is narrow.
                <ActionForm action=add node_ref=form attr:class="flex flex-wrap items-end gap-2 border-t border-rule pt-3">
                    <input type="hidden" name="id" value=engagement/>
                    <input type="hidden" name="section" value=key/>
                    <div class="field flex-[2_1_14rem]">
                        <label for=value_id.clone()>{section.value_label()}</label>
                        <input id=value_id name="value" required maxlength="500" autocomplete="off" spellcheck="false" placeholder=placeholder/>
                    </div>
                    {section.detail_label().map(|l| view! {
                        <div class="field flex-[1_1_10rem]">
                            <label for=detail_id.clone()>{l}</label>
                            <input id=detail_id name="detail" maxlength="500" autocomplete="off"/>
                        </div>
                    })}
                    <div class="field flex-[1_1_10rem]">
                        <label for=note_id.clone()>{section.note_label()}</label>
                        <input id=note_id name="note" maxlength="2000" autocomplete="off"/>
                    </div>
                    <button class="btn flex-none" type="submit" disabled=move || add.pending().get()>"Add"</button>
                </ActionForm>
                {move || (submitted.get() == key).then(|| form_status(add.value(), None))}
            })}
        </section>
    }
}
