use std::collections::BTreeSet;

use leptos::prelude::*;
use leptos_meta::Title;

use super::{
    ConfirmDelete, Loading, SeverityTag, action_error, error_view,
    findings::{Draft, FindingFields, ok_trigger, score_cell},
    form_status,
    modal::Modal,
    ok_version,
    template_bundle::{ExportBar, ExportTick, ImportTemplates},
};
use super::{PAGE_ACTIONS, PAGE_HEADER, PAGE_META, PAGE_TITLE};
use crate::{api::*, model::FindingTemplate};

/// Administrators keep the approved write-ups that findings start from.
#[component]
pub fn LibraryPage() -> impl IntoView {
    let save = ServerAction::<SaveFindingTemplate>::new();
    let delete = ServerAction::<DeleteFindingTemplate>::new();
    let ok_save = ok_trigger(save);
    let ok_delete = ok_trigger(delete);
    // The "Import bundle" dialog, how many imports it made, and the entries
    // ticked for export.
    let import_open = RwSignal::new(false);
    let imported = RwSignal::new(0_usize);
    let selected = RwSignal::new(BTreeSet::<i64>::new());
    let entries = Resource::new(
        move || (ok_save.get(), ok_delete.get(), imported.get()),
        |_| list_finding_templates(),
    );
    // A deleted entry must not stay counted as selected.
    Effect::new(move |prev: Option<usize>| {
        let v = ok_delete.get();
        if prev.is_some_and(|p| p != v) {
            selected.set(BTreeSet::new());
        }
        v
    });
    let editor_open = RwSignal::new(false);
    let editing = RwSignal::new(None::<FindingTemplate>);
    let editor_gen = RwSignal::new(0_usize);
    Effect::new(move |prev: Option<usize>| {
        let v = save.version().get();
        if prev.is_some_and(|p| p != v) && matches!(save.value().get_untracked(), Some(Ok(()))) {
            editor_open.set(false);
            editing.set(None);
            editor_gen.update(|g| *g += 1);
        }
        v
    });
    Effect::new(move |prev: Option<bool>| {
        let now = editor_open.get();
        if prev == Some(true) && !now {
            editing.set(None);
            editor_gen.update(|g| *g += 1);
            if matches!(save.value().get_untracked(), Some(Err(_))) {
                save.clear();
            }
        }
        now
    });
    let start_new = move || {
        save.clear();
        editing.set(None);
        editor_gen.update(|g| *g += 1);
        editor_open.set(true);
    };
    let start_edit = move |t: FindingTemplate| {
        save.clear();
        editing.set(Some(t));
        editor_gen.update(|g| *g += 1);
        editor_open.set(true);
    };
    let modal_title = Signal::derive(move || match editing.get() {
        Some(t) => format!("Edit \u{201c}{}\u{201d}", t.title),
        None => "New entry".to_owned(),
    });

    view! {
        <Title text="Finding library | RFWT"/>
        <header class=PAGE_HEADER>
            <div class=PAGE_TITLE>
                <h1>"Finding library"</h1>
                <p class=PAGE_META>
                    <Transition fallback=|| ()>
                        {move || Suspend::new(async move {
                            entries
                                .await
                                .ok()
                                .map(|list| {
                                    let n = list.len();
                                    view! {
                                        <span class="num">{n}</span>
                                        {if n == 1 { " entry" } else { " entries" }}
                                        " · copied into findings, never linked"
                                    }
                                })
                        })}
                    </Transition>
                </p>
            </div>
            <div class=PAGE_ACTIONS>
                <button
                    type="button"
                    class="btn"
                    aria-haspopup="dialog"
                    on:click=move |_| import_open.set(true)
                >
                    "Import bundle"
                </button>
                <button
                    type="button"
                    class="btn primary"
                    aria-haspopup="dialog"
                    on:click=move |_| start_new()
                >
                    "New entry"
                </button>
            </div>
        </header>
        <p class="muted measure -mt-2 mx-0 mb-5 text-sm">
            "Approved write-ups that testers start findings from. A finding keeps its own copy, so editing an entry never changes a report already written."
        </p>
        <Transition fallback=Loading>
            {move || Suspend::new(async move {
                match entries.await {
                    Err(e) => error_view(e),
                    Ok(list) if list.is_empty() => view! {
                        <div class="empty">
                            <h2>"The library is empty"</h2>
                            <p class="muted">
                                "Add an entry now, open a finding and choose Save to library, or import a bundle exported from another RFWT."
                            </p>
                            <button
                                type="button"
                                class="btn primary"
                                aria-haspopup="dialog"
                                on:click=move |_| start_new()
                            >
                                "New entry"
                            </button>
                        </div>
                    }
                        .into_any(),
                    Ok(list) => view! {
                        <ExportBar
                            form="export-library"
                            kind="library"
                            ids={list.iter().map(|t| t.id).collect::<Vec<i64>>()}
                            selected=selected
                            include_other="Include all checklists"
                        />
                        <div class="table-wrap" tabindex="0" role="region" aria-label="Finding library">
                            <table class="data-table">
                                <thead>
                                    <tr>
                                        <th scope="col" class="w-[8rem]">"Severity"</th>
                                        <th scope="col" class="num w-[7.5rem]">"Score"</th>
                                        <th scope="col">"Entry"</th>
                                        <th scope="col">
                                            <span class="sr-only">"Actions"</span>
                                        </th>
                                    </tr>
                                </thead>
                                <tbody>
                                    {list
                                        .into_iter()
                                        .map(|t| {
                                            let tid = t.id;
                                            let edit = t.clone();
                                            let delete_label = format!("Delete library entry {}", t.title);
                                            view! {
                                                <tr>
                                                    <td class="cell-severity" data-label="Severity">
                                                        <SeverityTag severity=t.severity/>
                                                    </td>
                                                    <td class="mono num cell-cvss" data-label="Score">
                                                        {score_cell(&t.cvss_vector)}
                                                    </td>
                                                    <th scope="row">
                                                        <ExportTick
                                                            form="export-library"
                                                            id=tid
                                                            name=t.title.clone()
                                                            selected=selected
                                                        />
                                                    </th>
                                                    <td class="row-actions">
                                                        <button
                                                            type="button"
                                                            class="btn small"
                                                            aria-haspopup="dialog"
                                                            on:click=move |_| start_edit(edit.clone())
                                                        >
                                                            "Edit"
                                                        </button>
                                                        <ConfirmDelete
                                                            label="Delete"
                                                            aria_label=delete_label
                                                            close_on=ok_version(delete)
                                                            error=action_error(delete)
                                                        >
                                                            <ActionForm action=delete>
                                                                <input type="hidden" name="template_id" value=tid/>
                                                                <button
                                                                    class="btn danger small"
                                                                    type="submit"
                                                                    disabled=move || delete.pending().get()
                                                                    aria-busy=move || delete.pending().get().to_string()
                                                                >
                                                                    {move || if delete.pending().get() { "Deleting…" } else { "Delete entry" }}
                                                                </button>
                                                            </ActionForm>
                                                        </ConfirmDelete>
                                                    </td>
                                                </tr>
                                            }
                                        })
                                        .collect_view()}
                                </tbody>
                            </table>
                        </div>
                    }
                        .into_any(),
                }
            })}
        </Transition>
        // Outside the list, so reloading the list does not close it.
        <ImportTemplates open=import_open imported=imported/>
        <Modal open=editor_open title=modal_title xl=true>
            {move || {
                editor_open.get().then(|| {
                    let _g = editor_gen.get();
                    let current = editing.get();
                    let id = current.as_ref().map(|t| t.id);
                    let draft = current.map(Draft::from).unwrap_or_default();
                    view! {
                        <ActionForm action=save>
                            {id.map(|id| view! { <input type="hidden" name="template_id" value=id/> })}
                            <FindingFields checklist=None draft=draft/>
                            {form_status(save.value(), None)}
                            <div class="modal-actions">
                                <button
                                    type="button"
                                    class="btn"
                                    on:click=move |_| editor_open.set(false)
                                >
                                    "Cancel"
                                </button>
                                <button
                                    class="btn primary"
                                    type="submit"
                                    disabled=move || save.pending().get()
                                    aria-busy=move || save.pending().get().to_string()
                                >
                                    {move || {
                                        if save.pending().get() {
                                            "Saving…"
                                        } else if id.is_some() {
                                            "Save changes"
                                        } else {
                                            "Add to library"
                                        }
                                    }}
                                </button>
                            </div>
                        </ActionForm>
                    }
                })
            }}
        </Modal>
    }
}
