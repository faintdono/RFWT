use leptos::prelude::*;
use leptos_meta::Title;

use super::{
    ConfirmDelete, Loading, SeverityTag, error_view,
    findings::{Draft, FindingFields, focus_id, score_cell},
    form_status, ok_version,
};
use crate::{api::*, model::FindingTemplate};

/// Administrators keep the approved write-ups that findings start from.
#[component]
pub fn LibraryPage() -> impl IntoView {
    let save = ServerAction::<SaveFindingTemplate>::new();
    let delete = ServerAction::<DeleteFindingTemplate>::new();
    let entries = Resource::new(
        move || (save.version().get(), delete.version().get()),
        |_| list_finding_templates(),
    );
    let editing = RwSignal::new(None::<FindingTemplate>);
    Effect::new(move |_| {
        if let Some(Ok(())) = save.value().get() {
            editing.set(None);
        }
    });
    // The editor remounts when an entry is picked; focus its title once it has.
    let editor = NodeRef::<leptos::html::Form>::new();
    let focus_editor = RwSignal::new(false);
    Effect::new(move |_| {
        if editor.get().is_some() && focus_editor.get_untracked() {
            focus_editor.set(false);
            focus_id("f-title");
        }
    });
    let start_edit = move |t: FindingTemplate| {
        focus_editor.set(true);
        editing.set(Some(t));
        if let Some(el) = document().get_element_by_id("lib-edit-h") {
            el.scroll_into_view();
        }
    };

    view! {
        <Title text="Finding library | RFWT"/>
        <header class="page-header">
            <div class="page-title">
                <h1>"Finding library"</h1>
                <p class="page-meta">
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
            <div class="page-actions">
                <button
                    type="button"
                    class="btn primary"
                    on:click=move |_| {
                        if let Some(el) = document().get_element_by_id("lib-edit-h") {
                            el.scroll_into_view();
                        }
                        if editing.get_untracked().is_some() {
                            focus_editor.set(true);
                            editing.set(None);
                        } else {
                            focus_id("f-title");
                        }
                    }
                >
                    "New entry"
                </button>
            </div>
        </header>
        <p class="muted measure library-intro">
            "Approved write-ups that testers start findings from. A finding keeps its own copy, so editing an entry never changes a report already written."
        </p>
        {form_status(delete.value(), None)}
        <Transition fallback=Loading>
            {move || Suspend::new(async move {
                match entries.await {
                    Err(e) => error_view(e),
                    Ok(list) if list.is_empty() => view! {
                        <div class="empty">
                            <h2>"The library is empty"</h2>
                            <p class="muted">
                                "Write an entry below, or open a finding and choose Save to library."
                            </p>
                        </div>
                    }
                        .into_any(),
                    Ok(list) => view! {
                        <div class="table-wrap" tabindex="0" role="region" aria-label="Finding library">
                            <table class="data-table library-table">
                                <thead>
                                    <tr>
                                        <th scope="col" class="col-severity">"Severity"</th>
                                        <th scope="col" class="num col-cvss">"Score"</th>
                                        <th scope="col">"Entry"</th>
                                        <th scope="col">
                                            <span class="visually-hidden">"Actions"</span>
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
                                                    <th scope="row" class="library-title-cell">{t.title.clone()}</th>
                                                    <td class="row-actions">
                                                        <button
                                                            type="button"
                                                            class="btn small"
                                                            on:click=move |_| start_edit(edit.clone())
                                                        >
                                                            "Edit"
                                                        </button>
                                                        <ConfirmDelete label="Delete" aria_label=delete_label close_on=ok_version(delete)>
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
        <section class="section panel-static library-editor" aria-labelledby="lib-edit-h">
            <h2 id="lib-edit-h">
                {move || match editing.get() {
                    Some(t) => format!("Edit \u{201c}{}\u{201d}", t.title),
                    None => "New entry".to_owned(),
                }}
            </h2>
            {move || {
                let current = editing.get();
                let id = current.as_ref().map(|t| t.id);
                let draft = current.map(Draft::from).unwrap_or_default();
                view! {
                    <ActionForm action=save node_ref=editor>
                        {id.map(|id| view! { <input type="hidden" name="template_id" value=id/> })}
                        <FindingFields checklist=None draft=draft/>
                        {form_status(save.value(), Some("Saved."))}
                        <div class="form-actions">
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
                            {id
                                .is_some()
                                .then(|| {
                                    view! {
                                        <button type="button" class="btn" on:click=move |_| editing.set(None)>
                                            "Cancel"
                                        </button>
                                    }
                                })}
                        </div>
                    </ActionForm>
                }
            }}
        </section>
    }
}
