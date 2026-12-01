//! Linking evidence that is already on the engagement, and turning operation
//! log entries into evidence. Shared by the finding page and checklist items.

use leptos::prelude::*;

use super::{Loading, form_status, modal::Modal};
use crate::{
    api::{EvidenceFromOplog, LinkEvidence, UnlinkEvidence, list_engagement_evidence, list_oplog},
    model::{Evidence, EvidenceOwner, OplogEntry},
};

/// Link, unlink and add-from-log actions for a page. Provided as context so
/// evidence components deep in a page share them, and the page's data
/// reloads after any of them.
#[derive(Clone, Copy)]
pub struct LinkActions {
    pub link: ServerAction<LinkEvidence>,
    pub unlink: ServerAction<UnlinkEvidence>,
    pub from_oplog: ServerAction<EvidenceFromOplog>,
}

impl LinkActions {
    /// Creates the actions and provides them to the page.
    pub fn provide() -> Self {
        let actions = Self {
            link: ServerAction::new(),
            unlink: ServerAction::new(),
            from_oplog: ServerAction::new(),
        };
        provide_context(actions);
        actions
    }

    /// Changes whenever one of the actions completes; track it to reload.
    pub fn version(&self) -> usize {
        self.link.version().get() + self.unlink.version().get() + self.from_oplog.version().get()
    }
}

/// "A", "A and B", "A, B and C".
pub fn join_labels(labels: &[String]) -> String {
    match labels {
        [] => String::new(),
        [one] => one.clone(),
        [rest @ .., last] => format!("{} and {last}", rest.join(", ")),
    }
}

/// A "Link existing" button that opens a panel listing the engagement's other
/// evidence and its operation log, each with a one-click action.
#[component]
pub fn LinkExisting(engagement: i64, owner: EvidenceOwner) -> impl IntoView {
    let open = RwSignal::new(false);
    view! {
        <button
            type="button"
            class="btn add-evidence-toggle"
            aria-haspopup="dialog"
            on:click=move |_| open.set(true)
        >
            "Link existing"
        </button>
        <Modal open=open title="Link existing evidence" wide=true>
            // Lists load only while the dialog is open.
            {move || open.get().then(|| view! { <LinkPanel engagement=engagement owner=owner/> })}
        </Modal>
    }
}

#[component]
fn LinkPanel(engagement: i64, owner: EvidenceOwner) -> impl IntoView {
    let panel_id = format!("link-{}-{}", owner.field(), owner.id());
    let actions = expect_context::<LinkActions>();
    let filter = RwSignal::new(String::new());
    let evidence = Resource::new(
        move || actions.version(),
        move |_| list_engagement_evidence(engagement),
    );
    let oplog = Resource::new(move || actions.version(), move |_| list_oplog(engagement));
    let search = format!("{panel_id}-q");
    // Mounted after the dialog opened, so focus the filter here.
    let filter_box = NodeRef::<leptos::html::Input>::new();
    Effect::new(move |_| {
        if let Some(el) = filter_box.get() {
            let _ = el.focus();
        }
    });
    let matches = move |text: &[&str]| {
        let q = filter.get().trim().to_lowercase();
        q.is_empty() || text.iter().any(|t| t.to_lowercase().contains(&q))
    };

    view! {
        <div class="link-panel" id=panel_id>
            <p class="help">
                "Evidence is stored once per engagement. Linking it here keeps one copy, so the checklist and the finding always show the same proof."
            </p>
            <label class="visually-hidden" for=search.clone()>"Filter evidence and log entries"</label>
            <input
                id=search
                node_ref=filter_box
                class="link-filter"
                type="search"
                autocomplete="off"
                placeholder="Filter by title, command or host"
                on:input=move |ev| filter.set(event_target_value(&ev))
            />
            {form_status(actions.link.value(), Some("Linked."))}
            {form_status(actions.from_oplog.value(), Some("Added from the operation log."))}
            <h4 class="link-group">"On this engagement"</h4>
            <Transition fallback=Loading>
                {move || Suspend::new(async move {
                    let list = evidence.await.unwrap_or_default();
                    let rows: Vec<Evidence> = list
                        .into_iter()
                        .filter(|e| !e.links.iter().any(|l| l.is(owner)))
                        .filter(|e| {
                            let places: Vec<&str> = e.links.iter().map(|l| l.label.as_str()).collect();
                            let mut text = vec![e.title.as_str(), e.kind.label()];
                            text.extend(places);
                            matches(&text)
                        })
                        .take(50)
                        .collect();
                    if rows.is_empty() {
                        return view! {
                            <p class="muted">"No other evidence matches."</p>
                        }
                            .into_any();
                    }
                    view! {
                        <ul class="plain link-list">
                            {rows
                                .into_iter()
                                .map(|e| {
                                    let places: Vec<String> = e.links.iter().map(|l| l.label.clone()).collect();
                                    let label = format!("Link {}", e.title);
                                    view! {
                                        <li class="link-row">
                                            <span class="chip neutral">{e.kind.label()}</span>
                                            <span class="link-row-text">
                                                <span class="link-row-title">{e.title.clone()}</span>
                                                <span class="muted link-row-meta">"On " {join_labels(&places)}</span>
                                            </span>
                                            <ActionForm action=actions.link>
                                                <input type="hidden" name="id" value=engagement/>
                                                <input type="hidden" name="evidence_id" value=e.id/>
                                                <input type="hidden" name=owner.field() value=owner.id()/>
                                                <button
                                                    class="btn small"
                                                    type="submit"
                                                    aria-label=label
                                                    disabled=move || actions.link.pending().get()
                                                    aria-busy=move || actions.link.pending().get().to_string()
                                                >
                                                    {move || if actions.link.pending().get() { "Linking…" } else { "Link" }}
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
            <h4 class="link-group">"From the operation log"</h4>
            <Transition fallback=Loading>
                {move || Suspend::new(async move {
                    let list = oplog.await.unwrap_or_default();
                    let rows: Vec<OplogEntry> = list
                        .into_iter()
                        .rev()
                        .filter(|e| {
                            matches(&[
                                e.command.as_str(),
                                e.tool.as_str(),
                                e.destination.as_str(),
                                e.source.as_str(),
                                e.note.as_str(),
                            ])
                        })
                        .take(50)
                        .collect();
                    if rows.is_empty() {
                        return view! {
                            <p class="muted">"No log entries match."</p>
                        }
                            .into_any();
                    }
                    view! {
                        <ul class="plain link-list">
                            {rows
                                .into_iter()
                                .map(|e| {
                                    let label = format!("Add as evidence: {}", e.command);
                                    let place = [e.destination.as_str(), e.tool.as_str()]
                                        .into_iter()
                                        .filter(|s| !s.trim().is_empty())
                                        .collect::<Vec<_>>()
                                        .join(", ");
                                    view! {
                                        <li class="link-row">
                                            <time class="mono muted link-row-time" datetime=e.at.clone()>
                                                {e.at.replace('T', " ").trim_end_matches('Z').to_owned()}
                                            </time>
                                            <span class="link-row-text">
                                                <code class="link-row-title mono">{e.command.clone()}</code>
                                                {(!place.is_empty()).then(|| view! { <span class="muted link-row-meta">{place}</span> })}
                                            </span>
                                            <ActionForm action=actions.from_oplog>
                                                <input type="hidden" name="id" value=engagement/>
                                                <input type="hidden" name="entry_id" value=e.id/>
                                                <input type="hidden" name=owner.field() value=owner.id()/>
                                                <button
                                                    class="btn small"
                                                    type="submit"
                                                    aria-label=label
                                                    disabled=move || actions.from_oplog.pending().get()
                                                    aria-busy=move || actions.from_oplog.pending().get().to_string()
                                                >
                                                    {move || if actions.from_oplog.pending().get() { "Adding…" } else { "Add as evidence" }}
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
        </div>
    }
}
