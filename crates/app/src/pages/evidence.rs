//! Linking evidence that is already on the engagement, and turning operation
//! log entries into evidence. Shared by the finding page and checklist items.

use leptos::prelude::*;

use super::{Loading, findings::ok_trigger, form_status, modal::Modal};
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
    ok_link: Memo<usize>,
    ok_unlink: Memo<usize>,
    ok_from_oplog: Memo<usize>,
    panel_open: RwSignal<usize>,
    committed: RwSignal<usize>,
    /// Bumped when a redaction is made, changed or removed, so pages reload.
    pub redactions: RwSignal<usize>,
}

impl LinkActions {
    /// Creates the actions and provides them to the page.
    pub fn provide() -> Self {
        let link = ServerAction::new();
        let unlink = ServerAction::new();
        let from_oplog = ServerAction::new();
        let ok_link = ok_trigger(link);
        let ok_unlink = ok_trigger(unlink);
        let ok_from_oplog = ok_trigger(from_oplog);
        let panel_open = RwSignal::new(0_usize);
        let committed = RwSignal::new(0_usize);
        Effect::new(move |_| {
            let modal_v = ok_link.get() + ok_from_oplog.get();
            if panel_open.get() == 0 && committed.get_untracked() != modal_v {
                committed.set(modal_v);
            }
        });
        let actions = Self {
            link,
            unlink,
            from_oplog,
            ok_link,
            ok_unlink,
            ok_from_oplog,
            panel_open,
            committed,
            redactions: RwSignal::new(0),
        };
        provide_context(actions);
        actions
    }

    /// Monotonic count of successful link, unlink and from-log completions.
    pub fn version(&self) -> usize {
        self.ok_link.get() + self.ok_unlink.get() + self.ok_from_oplog.get() + self.redactions.get()
    }

    /// Like [`Self::version`], but defers `link` and `from_oplog` updates while
    /// a [`LinkPanel`] dialog is open so outer `<Transition>` blocks do not
    /// remount mid-session.
    pub fn page_version(&self) -> usize {
        self.committed.get() + self.ok_unlink.get() + self.redactions.get()
    }

    pub fn clear_modal_status(&self) {
        self.link.clear();
        self.from_oplog.clear();
    }

    fn enter_panel(&self) {
        self.panel_open.update(|n| *n += 1);
    }

    fn leave_panel(&self) {
        self.panel_open.update(|n| *n = n.saturating_sub(1));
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

/// Modal dialog listing the engagement's other evidence and its operation log
/// for an external `open` signal (mounted outside `<Transition>`/`<Suspense>`).
#[component]
pub fn LinkModal(
    #[prop(into)] engagement: Signal<Option<i64>>,
    #[prop(into)] owner: Signal<Option<EvidenceOwner>>,
    open: RwSignal<bool>,
) -> impl IntoView {
    let actions = expect_context::<LinkActions>();
    Effect::new(move |prev: Option<bool>| {
        let now = open.get();
        if prev == Some(true) && !now {
            actions.clear_modal_status();
        }
        now
    });
    view! {
        <Modal open=open title="Link existing evidence" wide=true>
            // Lists load only while the dialog is open.
            {move || {
                open.get()
                    .then(|| {
                        engagement.get().zip(owner.get()).map(|(eid, o)| {
                            view! {
                                <LinkPanel engagement=eid owner=o/>
                                <div class="modal-actions">
                                    <button type="button" class="btn" on:click=move |_| open.set(false)>
                                        "Done"
                                    </button>
                                </div>
                            }
                        })
                    })
                    .flatten()
            }}
        </Modal>
    }
}

/// A "Link existing" button that opens a panel listing the engagement's other
/// evidence and its operation log, each with a one-click action.
#[component]
pub fn LinkExisting(engagement: i64, owner: EvidenceOwner) -> impl IntoView {
    let open = RwSignal::new(false);
    let actions = expect_context::<LinkActions>();
    view! {
        <button
            type="button"
            class="btn add-evidence-toggle"
            aria-haspopup="dialog"
            on:click=move |_| {
                actions.clear_modal_status();
                open.set(true);
            }
        >
            "Link existing"
        </button>
        <LinkModal
            engagement=Signal::derive(move || Some(engagement))
            owner=Signal::derive(move || Some(owner))
            open=open
        />
    }
}

#[component]
fn LinkPanel(engagement: i64, owner: EvidenceOwner) -> impl IntoView {
    let panel_id = format!("link-{}-{}", owner.field(), owner.id());
    let actions = expect_context::<LinkActions>();
    actions.enter_panel();
    on_cleanup(move || actions.leave_panel());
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
                                                {(!places.is_empty()).then(|| {
                                                    view! { <span class="muted link-row-meta">"On " {join_labels(&places)}</span> }
                                                })}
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
