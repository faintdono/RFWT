//! Unsorted: evidence captured on the engagement that is not attached to a
//! finding yet (docs/adr/0004, part 3). Each item is attached or deleted
//! from here, so the list is meant to be emptied. Captured text is rendered
//! as text nodes inside `<pre>` only, so markup in it stays inert.

use leptos::prelude::*;
use leptos_meta::Title;

use super::{
    ConfirmDelete, Loading, action_error,
    capture::{FindingSelect, use_captured},
    error_view, form_status,
    modal::Modal,
    ok_version, use_engagement, use_id, with_id,
};
use super::{PAGE_HEADER, PAGE_META, PAGE_TITLE};
use crate::{
    capture_api::{
        AttachUnsorted, DeleteUnsorted, FindingOption, UnsortedItem, capture_findings,
        list_unsorted,
    },
    model::EvidenceKind,
};

/// The items, one under the other.
const LIST: &str = "plain m-0 flex flex-col gap-4";
/// The small heading over a part of an HTTP item.
const PART_LABEL: &str =
    "m-0 px-4 pt-3 text-xs leading-[16px] font-[600] tracking-[0.06em] text-ink-muted uppercase";
/// Captured text in an item: a well that scrolls instead of growing.
const TEXT: &str = "code max-h-[16rem] overflow-auto";

#[component]
pub fn UnsortedPage() -> impl IntoView {
    let id = use_id("id");
    let engagement = use_engagement();
    let attach = ServerAction::<AttachUnsorted>::new();
    let delete = ServerAction::<DeleteUnsorted>::new();
    // Something captured from this page shows up without a reload.
    let captured = use_captured();
    let items = Resource::new(
        move || {
            (
                id.get(),
                attach.version().get(),
                delete.version().get(),
                captured.get(),
            )
        },
        |(id, ..)| with_id(id, list_unsorted),
    );

    // One dialog serves every row: which item it is for, and the chosen finding.
    let attaching = RwSignal::new(false);
    // The findings to choose from, loaded when the dialog opens. Plain
    // signals, not a resource: the dialog is outside the async block, and a
    // resource read there would differ between server and browser.
    let options = RwSignal::new(None::<Vec<FindingOption>>);
    Effect::new(move |_| {
        if !attaching.get() {
            return;
        }
        let Some(eid) = id.get() else { return };
        leptos::task::spawn_local(async move {
            if let Ok(list) = capture_findings(eid).await {
                options.set(Some(list));
            }
        });
    });
    let findings = Signal::derive(move || options.get().unwrap_or_default());
    let target = RwSignal::new(None::<(i64, String)>);
    let chosen = RwSignal::new(None::<i64>);
    let submitted = RwSignal::new(false);
    Effect::new(move |prev: Option<usize>| {
        let v = attach.version().get();
        if prev.is_some_and(|p| p != v) && matches!(attach.value().get_untracked(), Some(Ok(()))) {
            attaching.set(false);
        }
        v
    });
    Effect::new(move |_| {
        if !attaching.get() {
            submitted.set(false);
        }
    });
    let attach_status = Signal::derive(move || {
        if submitted.get() {
            attach.value().get()
        } else {
            None
        }
    });
    let dialog_title = Signal::derive(move || match target.get() {
        Some((_, title)) => format!("Attach \u{201c}{title}\u{201d} to a finding"),
        None => "Attach to a finding".to_owned(),
    });

    view! {
        <Transition fallback=Loading>
            {move || Suspend::new(async move {
                let (e, list) = match (engagement.await, items.await) {
                    (Ok(e), Ok(l)) => (e, l),
                    (Err(err), _) | (_, Err(err)) => return error_view(err),
                };
                let eid = e.id;
                // The server decides; this only hides controls that would be refused.
                let can = e.role.can_contribute();
                let count = list.len();
                view! {
                    <Title text=crate::pages::title_text(format!("Unsorted | {} | RFWT", e.name))/>
                    <header class=PAGE_HEADER>
                        <div class=PAGE_TITLE>
                            <h1>"Unsorted"</h1>
                            <p class=PAGE_META>
                                <span class="num">{count}</span>
                                {if count == 1 { " item" } else { " items" }}
                                " captured and not attached to a finding yet. Attach or delete each one."
                            </p>
                        </div>
                    </header>
                    {if list.is_empty() {
                        view! { <p class="muted">"Nothing is waiting here: every captured item is attached to a finding."</p> }
                            .into_any()
                    } else {
                        view! {
                            <ul class=LIST>
                                {list
                                    .into_iter()
                                    .map(|item| {
                                        let (item_id, title) = (item.id, item.title.clone());
                                        let attach_label = format!("Attach {} to a finding", item.title);
                                        let delete_label = format!("Delete unsorted evidence {}", item.title);
                                        let deletable = can && !item.foreign;
                                        view! {
                                            <li>
                                                <Item item=item>
                                                    {can
                                                        .then(|| {
                                                            view! {
                                                                <button
                                                                    type="button"
                                                                    class="btn small"
                                                                    aria-haspopup="dialog"
                                                                    aria-label=attach_label
                                                                    on:click=move |_| {
                                                                        attach.clear();
                                                                        target.set(Some((item_id, title.clone())));
                                                                        attaching.set(true);
                                                                    }
                                                                >
                                                                    "Attach to a finding\u{2026}"
                                                                </button>
                                                            }
                                                        })}
                                                    {deletable
                                                        .then(|| {
                                                            view! {
                                                                <ConfirmDelete
                                                                    label="Delete"
                                                                    aria_label=delete_label
                                                                    close_on=ok_version(delete)
                                                                    error=action_error(delete)
                                                                >
                                                                    <ActionForm action=delete>
                                                                        <input type="hidden" name="id" value=eid/>
                                                                        <input type="hidden" name="evidence_id" value=item_id/>
                                                                        <p class="muted">"A PM can restore it from the deleted items."</p>
                                                                        <button
                                                                            class="btn danger small"
                                                                            type="submit"
                                                                            disabled=move || delete.pending().get()
                                                                            aria-busy=move || delete.pending().get().to_string()
                                                                        >
                                                                            {move || if delete.pending().get() { "Deleting\u{2026}" } else { "Delete evidence" }}
                                                                        </button>
                                                                    </ActionForm>
                                                                </ConfirmDelete>
                                                            }
                                                        })}
                                                </Item>
                                            </li>
                                        }
                                    })
                                    .collect_view()}
                            </ul>
                        }
                            .into_any()
                    }}
                }
                    .into_any()
            })}
        </Transition>
        // Outside the async block, so reloading the list does not rebuild it.
        <Modal open=attaching title=dialog_title>
            <FindingSelect
                id="unsorted-finding"
                label="Finding"
                none="Choose a finding"
                findings=findings
                selected=chosen
            />
            <p class="help" hidden=move || !options.with(|o| o.as_ref().is_some_and(Vec::is_empty))>
                "This engagement has no findings yet. Add one on the Findings page, then attach the item."
            </p>
            {form_status(attach_status, None)}
            <div class="modal-actions">
                <button type="button" class="btn" on:click=move |_| attaching.set(false)>
                    "Cancel"
                </button>
                <button
                    type="button"
                    class="btn primary"
                    disabled=move || chosen.get().is_none() || attach.pending().get()
                    aria-busy=move || attach.pending().get().to_string()
                    on:click=move |_| {
                        let (Some(id), Some((evidence_id, _)), Some(finding_id)) = (
                            id.get_untracked(),
                            target.get_untracked(),
                            chosen.get_untracked(),
                        ) else {
                            return;
                        };
                        submitted.set(true);
                        attach.dispatch(AttachUnsorted { id, evidence_id, finding_id });
                    }
                >
                    {move || if attach.pending().get() { "Attaching\u{2026}" } else { "Attach" }}
                </button>
            </div>
        </Modal>
    }
}

/// One unsorted item: title, kind, who and when, the controls passed in, and
/// a preview of its text or image.
#[component]
fn Item(item: UnsortedItem, children: Children) -> impl IntoView {
    let heading_id = format!("unsorted-{}-h", item.id);
    let labelled_by = heading_id.clone();
    let file_name = item
        .original_name
        .as_deref()
        .map(str::trim)
        .filter(|n| !n.is_empty())
        .map(str::to_owned);
    let more = item.cut.then(
        || view! { <p class="muted m-0 px-4 py-2 text-sm">"Only the beginning is shown here."</p> },
    );
    let body = match item.kind {
        EvidenceKind::Http => view! {
            <h3 class=PART_LABEL>"Request"</h3>
            <pre class=TEXT>{item.text.clone()}</pre>
            {(!item.text2.is_empty())
                .then(|| {
                    view! {
                        <h3 class=PART_LABEL>"Response"</h3>
                        <pre class=TEXT>{item.text2.clone()}</pre>
                    }
                })}
            {more}
        }
        .into_any(),
        EvidenceKind::Output => view! {
            <pre class=TEXT>{item.text.clone()}</pre>
            {more}
        }
        .into_any(),
        EvidenceKind::Screenshot => view! {
            <figure class="screenshot">
                <a href=format!("/files/{}", item.id) target="_blank" rel="noopener">
                    <img class="max-h-[16rem]" src=format!("/files/{}", item.id) alt=item.title.clone() loading="lazy"/>
                </a>
                {file_name.clone().map(|name| view! { <figcaption class="mono muted">{name}</figcaption> })}
            </figure>
        }
        .into_any(),
        EvidenceKind::File => view! {
            <p class="mono m-0 px-4 py-3 text-sm wrap-anywhere">
                <a href=format!("/files/{}/download", item.id) download=file_name.clone().unwrap_or_default()>
                    {file_name.clone().unwrap_or_else(|| "Download".to_owned())}
                </a>
                <span class="muted">" · download to open"</span>
            </p>
        }
        .into_any(),
    };

    view! {
        <section class="viewer" data-kind=item.kind.key() aria-labelledby=labelled_by>
            <header class="viewer-head">
                <div class="viewer-title items-center gap-x-2 gap-y-1">
                    <h2 id=heading_id class="text-md font-[600] wrap-anywhere">{item.title.clone()}</h2>
                    <span class="chip neutral">{item.kind.label()}</span>
                    {item.redacted.then(|| view! { <span class="chip neutral">"Redacted"</span> })}
                    {item.foreign.then(|| view! { <span class="chip neutral">"From another RFWT"</span> })}
                    <span class="muted basis-full text-xs">
                        {item.created_by.clone()} " · "
                        <time class="mono" datetime=item.created_at.clone()>{item.created_at.clone()}</time>
                    </span>
                </div>
                <div class="flex shrink-0 flex-wrap items-start gap-2">{children()}</div>
            </header>
            {body}
            <footer
                class="mono border-t border-t-rule px-4 py-2 text-sm wrap-anywhere text-ink-muted"
                title="SHA-256 recorded when the evidence was captured"
            >
                "sha256 " {item.sha256.clone()}
            </footer>
        </section>
    }
}
