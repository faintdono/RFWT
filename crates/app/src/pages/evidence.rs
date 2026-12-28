//! Linking evidence that is already on the engagement, and turning operation
//! log entries into evidence. Shared by the finding page and checklist items.

use leptos::prelude::*;

use super::{Loading, findings::ok_trigger, form_status, modal::Modal};
use crate::{
    api::{EvidenceFromOplog, LinkEvidence, UnlinkEvidence, list_engagement_evidence, list_oplog},
    model::{Evidence, EvidenceOwner, OplogEntry},
};

// Layout of the link-existing dialog, as Tailwind utilities.

/// The heading of one list in the dialog, in small capitals.
const GROUP_HEADING: &str =
    "mx-0 mt-2 mb-0 text-xs font-[600] tracking-[0.06em] text-ink-muted uppercase";
/// A bordered list that scrolls when it is long.
const LIST: &str =
    "plain flex max-h-[18rem] flex-col overflow-y-auto rounded-base border border-rule";
/// One thing to link: what it is, its text, then the button. A rule separates
/// the rows, and a row wraps on a phone.
const ROW: &str = "flex min-h-[2.5rem] min-w-0 shrink-0 items-center gap-3 px-3 py-1 text-sm not-first:border-t not-first:border-t-rule max-sm:flex-wrap";
/// A row's title above its detail, taking the free width.
const ROW_TEXT: &str = "flex min-w-0 flex-1 flex-col";
/// A row's title: one line, cut with an ellipsis.
const ROW_TITLE: &str = "truncate font-[500]";
/// A row's detail: one small line, cut with an ellipsis.
const ROW_META: &str = "muted truncate text-xs";
/// The form around a row's button keeps its own size.
const ROW_FORM: &str = "m-0 flex-none";
/// A row's button, a full-size target on touch screens.
const ROW_BUTTON: &str = "btn small pointer-coarse:min-h-[44px]";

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
        <div
            class="mt-4 flex max-w-full min-w-0 flex-col gap-2 rounded-base border border-rule bg-panel px-4 py-3"
            id=panel_id
        >
            <p class="help m-0 max-w-[68ch]">
                "Evidence is stored once per engagement. Linking it here keeps one copy, so the checklist and the finding always show the same proof."
            </p>
            <label class="sr-only" for=search.clone()>"Filter evidence and log entries"</label>
            <input
                id=search
                node_ref=filter_box
                class="w-full max-w-[28rem] rounded-base border border-control-edge bg-ground px-2 py-1 [font:inherit] text-ink focus-visible:[outline:2px_solid_var(--color-focus)] focus-visible:outline-offset-1"
                type="search"
                autocomplete="off"
                placeholder="Filter by title, command or host"
                on:input=move |ev| filter.set(event_target_value(&ev))
            />
            {form_status(actions.link.value(), Some("Linked."))}
            {form_status(actions.from_oplog.value(), Some("Added from the operation log."))}
            <h4 class=GROUP_HEADING>"On this engagement"</h4>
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
                        <ul class=LIST>
                            {rows
                                .into_iter()
                                .map(|e| {
                                    let places: Vec<String> = e.links.iter().map(|l| l.label.clone()).collect();
                                    let label = format!("Link {}", e.title);
                                    view! {
                                        <li class=ROW>
                                            <span class="chip neutral">{e.kind.label()}</span>
                                            <span class=ROW_TEXT>
                                                <span class=ROW_TITLE>{e.title.clone()}</span>
                                                {(!places.is_empty()).then(|| {
                                                    view! { <span class=ROW_META>"On " {join_labels(&places)}</span> }
                                                })}
                                            </span>
                                            <ActionForm action=actions.link attr:class=ROW_FORM>
                                                <input type="hidden" name="id" value=engagement/>
                                                <input type="hidden" name="evidence_id" value=e.id/>
                                                <input type="hidden" name=owner.field() value=owner.id()/>
                                                <button
                                                    class=ROW_BUTTON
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
            <h4 class=GROUP_HEADING>"From the operation log"</h4>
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
                        <ul class=LIST>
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
                                        <li class=ROW>
                                            <time class="mono muted flex-none text-xs max-sm:w-full" datetime=e.at.clone()>
                                                {e.at.replace('T', " ").trim_end_matches('Z').to_owned()}
                                            </time>
                                            <span class=ROW_TEXT>
                                                <code class=format!("{ROW_TITLE} mono")>{e.command.clone()}</code>
                                                {(!place.is_empty()).then(|| view! { <span class=ROW_META>{place}</span> })}
                                            </span>
                                            <ActionForm action=actions.from_oplog attr:class=ROW_FORM>
                                                <input type="hidden" name="id" value=engagement/>
                                                <input type="hidden" name="entry_id" value=e.id/>
                                                <input type="hidden" name=owner.field() value=owner.id()/>
                                                <button
                                                    class=ROW_BUTTON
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
