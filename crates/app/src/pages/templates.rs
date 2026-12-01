//! Administrators' checklist templates: list, build on the page, import CSV, export.

use leptos::{html, prelude::*};
use leptos_meta::Title;

use super::{ConfirmDelete, Loading, err_text, error_view, form_status, ok_version};
use crate::{
    api::*,
    model::{
        ChecklistTemplate, TemplateItem, checklist_to_csv, item_count, parse_checklist_csv,
        validate_checklist,
    },
};

/// Example file offered for download, so the expected columns are obvious.
const CSV_EXAMPLE: &str = "ref,category,title\r\nWEB-01,Authentication,Login form rejects default credentials\r\nWEB-02,Session management,Session cookie has Secure and HttpOnly flags\r\n";

/// Reads the file picked in `input` as text (browser only).
async fn read_picked_file(input: leptos::web_sys::HtmlInputElement) -> Result<String, String> {
    #[cfg(feature = "hydrate")]
    {
        let file = input
            .files()
            .and_then(|files| files.get(0))
            .ok_or("Choose a CSV file.")?;
        if file.size() > 2_000_000.0 {
            return Err("That file is larger than 2 MB.".to_owned());
        }
        let text = wasm_bindgen_futures::JsFuture::from(file.text())
            .await
            .map_err(|_| "The file could not be read.".to_owned())?;
        text.as_string()
            .ok_or_else(|| "The file is not text.".to_owned())
    }
    #[cfg(not(feature = "hydrate"))]
    {
        let _ = input;
        Err("Files can only be read in the browser.".to_owned())
    }
}

#[component]
pub fn ChecklistsPage() -> impl IntoView {
    let save = ServerAction::<SaveChecklistTemplate>::new();
    let delete = ServerAction::<DeleteChecklistTemplate>::new();
    let templates = Resource::new(
        move || (save.version().get(), delete.version().get()),
        |_| list_checklist_templates(),
    );
    // The builder's state lives here so Edit in the list can load into it.
    let editing = RwSignal::new(None::<ChecklistTemplate>);
    let rows = RwSignal::new(vec![TemplateItem::default()]);
    let load_error = RwSignal::new(None::<String>);

    let start_edit = move |t: ChecklistTemplate| {
        load_error.set(None);
        let tid = t.id;
        editing.set(Some(t));
        leptos::task::spawn_local(async move {
            match get_checklist_template(tid).await {
                Ok(items) => rows.set(items),
                Err(e) => load_error.set(Some(err_text(&e))),
            }
        });
        if let Some(el) = document().get_element_by_id("builder-h") {
            el.scroll_into_view();
        }
        // Editing starts in the first field of the builder.
        if let Some(el) = document().get_element_by_id("cl-name") {
            use leptos::wasm_bindgen::JsCast;
            if let Ok(el) = el.dyn_into::<leptos::web_sys::HtmlElement>() {
                let _ = el.focus();
            }
        }
    };

    view! {
        <Title text="Checklists | RFWT"/>
        // Transition, not Suspense: keep the page on screen while it refreshes.
        <Transition fallback=Loading>
            {move || Suspend::new(async move {
                match templates.await {
                    Err(e) => error_view(e),
                    Ok(list) if list.is_empty() => {
                        view! {
                            <header class="page-header">
                                <div class="page-title">
                                    <h1>"Checklists"</h1>
                                    <p class="page-meta">"No checklists yet"</p>
                                </div>
                            </header>
                            <p class="muted templates-intro">
                                "Templates you pick when creating an engagement. An engagement keeps its own copy, so edits here only affect new engagements."
                            </p>
                            {form_status(delete.value(), None)}
                            <div class="empty">
                                <h2>"No checklists yet"</h2>
                                <p class="muted">"Build one below, or import a CSV with ref, category and title columns."</p>
                            </div>
                        }
                            .into_any()
                    }
                    Ok(list) => {
                        let list_total = list.len();
                        let items_total: i64 = list.iter().map(|t| t.item_count).sum();
                        view! {
                            <header class="page-header">
                                <div class="page-title">
                                    <h1>"Checklists"</h1>
                                    <p class="page-meta">
                                        <span class="num">{list_total}</span>
                                        {if list_total == 1 { " checklist · " } else { " checklists · " }}
                                        <span class="num">{items_total}</span>
                                        {if items_total == 1 { " item" } else { " items" }}
                                    </p>
                                </div>
                            </header>
                            <p class="muted templates-intro">
                                "Templates you pick when creating an engagement. An engagement keeps its own copy, so edits here only affect new engagements."
                            </p>
                            {form_status(delete.value(), None)}
                            <div class="table-wrap templates-table" tabindex="0" role="region" aria-label="Checklists">
                                <table class="data-table">
                                    <thead>
                                        <tr>
                                            <th scope="col">"Checklist"</th>
                                            <th scope="col">"Engagement type"</th>
                                            <th scope="col" class="num">"Items"</th>
                                            <th scope="col"><span class="visually-hidden">"Actions"</span></th>
                                        </tr>
                                    </thead>
                                    <tbody>
                                        {list
                                            .into_iter()
                                            .map(|t| {
                                                let tid = t.id;
                                                let for_edit = t.clone();
                                                let delete_label = format!("Delete {}", t.name);
                                                view! {
                                                    <tr>
                                                        <th scope="row" class="template-title-cell">{t.name.clone()}</th>
                                                        <td data-label="Type">{t.engagement_type.clone()}</td>
                                                        <td class="mono num" data-label="Items">{t.item_count}</td>
                                                        <td class="row-actions">
                                                            <button
                                                                type="button"
                                                                class="btn small"
                                                                on:click=move |_| start_edit(for_edit.clone())
                                                            >
                                                                "Edit"
                                                            </button>
                                                            <a class="btn small" href=format!("/checklists/{tid}/csv") download="">
                                                                "Export CSV"
                                                            </a>
                                                            <ConfirmDelete label="Delete" aria_label=delete_label close_on=ok_version(delete)>
                                                                <ActionForm action=delete>
                                                                    <input type="hidden" name="template_id" value=tid/>
                                                                    <p class="help">"Engagements using it keep their items."</p>
                                                                    <button
                                                                        class="btn danger small"
                                                                        type="submit"
                                                                        disabled=move || delete.pending().get()
                                                                        aria-busy=move || delete.pending().get().to_string()
                                                                    >
                                                                        {move || if delete.pending().get() { "Deleting…" } else { "Delete checklist" }}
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
                            .into_any()
                    }
                }
            })}
        </Transition>
        <Builder save=save editing=editing rows=rows load_error=load_error/>
    }
}

#[component]
fn Builder(
    save: ServerAction<SaveChecklistTemplate>,
    editing: RwSignal<Option<ChecklistTemplate>>,
    rows: RwSignal<Vec<TemplateItem>>,
    load_error: RwSignal<Option<String>>,
) -> impl IntoView {
    let name = RwSignal::new(String::new());
    let kind = RwSignal::new(String::new());
    let file_input = NodeRef::<html::Input>::new();
    let import_note = RwSignal::new(None::<Result<String, String>>);
    // True while the picked file is read and parsed.
    let importing = RwSignal::new(false);
    // Validation shows once the user tries to save, not on a fresh form.
    let attempted = RwSignal::new(false);

    // Loading a template for editing fills the name and type too.
    Effect::new(move |_| {
        if let Some(t) = editing.get() {
            name.set(t.name);
            kind.set(t.engagement_type);
            import_note.set(None);
        }
    });

    let reset = move || {
        attempted.set(false);
        editing.set(None);
        name.set(String::new());
        kind.set(String::new());
        rows.set(vec![TemplateItem::default()]);
        import_note.set(None);
        load_error.set(None);
    };
    // After a successful save, start a fresh checklist.
    Effect::new(move |prev: Option<usize>| {
        let v = save.version().get();
        if prev.is_some_and(|p| p != v) && matches!(save.value().get_untracked(), Some(Ok(_))) {
            reset();
        }
        v
    });

    let import = move |_| {
        let Some(input) = file_input.get() else {
            return;
        };
        importing.set(true);
        leptos::task::spawn_local(async move {
            let result = read_picked_file(input.clone()).await.and_then(|text| {
                parse_checklist_csv(&text).map(|items| {
                    let n = items.len();
                    rows.set(items);
                    format!(
                        "Imported {}. Review them below, then save.",
                        item_count(n as i64)
                    )
                })
            });
            input.set_value("");
            import_note.set(Some(result));
            importing.set(false);
        });
    };

    let problem = move || rows.with(|r| validate_checklist(r).err());
    // Rows keyed by position and content, so edits and removals re-render cleanly.
    let indexed_rows = move || rows.get().into_iter().enumerate().collect::<Vec<_>>();
    let submit = move |_| {
        attempted.set(true);
        if problem().is_some() {
            return;
        }
        save.dispatch(SaveChecklistTemplate {
            template_id: editing.get_untracked().map(|t| t.id),
            name: name.get_untracked(),
            engagement_type: kind.get_untracked(),
            csv: rows.with_untracked(|r| checklist_to_csv(r)),
        });
    };

    view! {
        <section class="section panel-static builder" aria-labelledby="builder-h">
            <div class="builder-head">
                <h2 id="builder-h">
                    {move || match editing.get() {
                        Some(t) => format!("Edit {}", t.name),
                        None => "New checklist".to_owned(),
                    }}
                </h2>
                <Show when=move || editing.get().is_some()>
                    <button type="button" class="btn small" on:click=move |_| reset()>
                        "Cancel editing"
                    </button>
                </Show>
            </div>
            {move || load_error.get().map(|e| view! { <p class="form-error" role="alert">{e}</p> })}

            <div class="form-grid">
                <div class="field">
                    <label for="cl-name">"Checklist name"</label>
                    <input
                        id="cl-name"
                        maxlength="120"
                        placeholder="Internal web methodology…"
                        prop:value=move || name.get()
                        on:input=move |ev| name.set(event_target_value(&ev))
                    />
                </div>
                <div class="field">
                    <label for="cl-type">"Engagement type"</label>
                    <input
                        id="cl-type"
                        maxlength="100"
                        placeholder="Web application…"
                        prop:value=move || kind.get()
                        on:input=move |ev| kind.set(event_target_value(&ev))
                    />
                </div>
            </div>

            <div class="import-row">
                <div class="field">
                    <label for="cl-file">"Import from CSV"</label>
                    <input id="cl-file" type="file" accept=".csv,text/csv" node_ref=file_input aria-describedby="cl-file-help"/>
                    <p id="cl-file-help" class="help">
                        "Columns: ref, category, title. Importing replaces the rows below. "
                        <a
                            href=format!("data:text/csv;charset=utf-8,{}", CSV_EXAMPLE.replace(' ', "%20").replace("\r\n", "%0D%0A").replace(',', "%2C"))
                            download="checklist-example.csv"
                        >
                            "Download an example"
                        </a>
                    </p>
                </div>
                <button
                    type="button"
                    class="btn"
                    on:click=import
                    disabled=move || importing.get()
                    aria-busy=move || importing.get().to_string()
                >
                    {move || if importing.get() { "Importing…" } else { "Import" }}
                </button>
            </div>
            {move || {
                import_note
                    .get()
                    .map(|r| match r {
                        Ok(msg) => view! { <p class="form-ok" role="status">{msg}</p> }.into_any(),
                        Err(e) => view! { <p class="form-error" role="alert">{e}</p> }.into_any(),
                    })
            }}

            <div class="table-wrap builder-table" tabindex="0" role="region" aria-label="Checklist items">
                <table class="data-table">
                    <thead>
                        <tr>
                            <th scope="col">"Ref"</th>
                            <th scope="col">"Category"</th>
                            <th scope="col">"Title"</th>
                            <th scope="col"><span class="visually-hidden">"Remove"</span></th>
                        </tr>
                    </thead>
                    <tbody>
                        <For each=indexed_rows key=|(i, row)| (*i, row.clone()) let:entry>
                            {
                                let (i, row) = entry;
                                let set = move |f: fn(&mut TemplateItem, String), v: String| {
                                    rows.update(|r| {
                                        if let Some(item) = r.get_mut(i) {
                                            f(item, v);
                                        }
                                    })
                                };
                                view! {
                                    <tr>
                                        <td class="builder-cell-ref" data-label="Ref">
                                            <input
                                                class="cell-input mono"
                                                aria-label=format!("Ref, row {}", i + 1)
                                                placeholder="WEB-01"
                                                value=row.item_ref.clone()
                                                on:change=move |ev| set(|it, v| it.item_ref = v.trim().to_owned(), event_target_value(&ev))
                                            />
                                        </td>
                                        <td class="builder-cell-cat" data-label="Category">
                                            <input
                                                class="cell-input"
                                                aria-label=format!("Category, row {}", i + 1)
                                                placeholder="Authentication"
                                                value=row.category.clone()
                                                on:change=move |ev| set(|it, v| it.category = v.trim().to_owned(), event_target_value(&ev))
                                            />
                                        </td>
                                        <td class="wide-cell builder-cell-title" data-label="Title">
                                            <input
                                                class="cell-input"
                                                aria-label=format!("Title, row {}", i + 1)
                                                placeholder="What to test"
                                                value=row.title.clone()
                                                on:change=move |ev| set(|it, v| it.title = v.trim().to_owned(), event_target_value(&ev))
                                            />
                                        </td>
                                        <td class="num builder-cell-remove">
                                            <button
                                                type="button"
                                                class="btn small danger-quiet"
                                                aria-label=format!("Remove row {}", i + 1)
                                                on:click=move |_| rows.update(|r| {
                                                    r.remove(i);
                                                    if r.is_empty() {
                                                        r.push(TemplateItem::default());
                                                    }
                                                })
                                            >
                                                "Remove"
                                            </button>
                                        </td>
                                    </tr>
                                }
                            }
                        </For>
                    </tbody>
                </table>
            </div>
            <div class="form-actions">
                <button
                    type="button"
                    class="btn"
                    on:click=move |_| rows.update(|r| {
                        let category = r.last().map(|l| l.category.clone()).unwrap_or_default();
                        r.push(TemplateItem { category, ..Default::default() });
                    })
                >
                    "Add item"
                </button>
                <span class="muted builder-count" aria-live="polite">{move || item_count(rows.with(Vec::len) as i64)}</span>
            </div>
            {move || {
                attempted
                    .get()
                    .then(problem)
                    .flatten()
                    .map(|p| view! { <p class="form-error" role="alert">{p}</p> })
            }}
            {form_status(save.value(), Some("Checklist saved."))}
            <div class="form-actions">
                <button
                    type="button"
                    class="btn primary"
                    on:click=submit
                    disabled=move || save.pending().get()
                    aria-busy=move || save.pending().get().to_string()
                >
                    {move || {
                        if save.pending().get() {
                            "Saving…"
                        } else if editing.get().is_some() {
                            "Save changes"
                        } else {
                            "Create checklist"
                        }
                    }}
                </button>
            </div>
        </section>
    }
}
