//! Administrators' checklist templates: list, build on the page, import CSV, export,
//! and bundles of checklists to carry to another RFWT (`template_bundle`).

use std::{
    collections::BTreeSet,
    sync::atomic::{AtomicUsize, Ordering},
};

use leptos::{html, prelude::*};
use leptos_meta::Title;

use super::{
    ConfirmDelete, Loading, action_error, err_text, error_view, ok_version,
    template_bundle::{ExportBar, ExportTick, ImportTemplates},
};
use super::{PAGE_ACTIONS, PAGE_HEADER, PAGE_META, PAGE_TITLE};
use crate::{
    api::*,
    model::{
        ChecklistTemplate, TemplateItem, checklist_to_csv, item_count, parse_checklist_csv,
        validate_checklist,
    },
};

static NEXT_ROW_UID: AtomicUsize = AtomicUsize::new(1);

#[derive(Clone, PartialEq, Eq)]
struct BuilderRow {
    uid: usize,
    item: TemplateItem,
}

fn mk_row(item: TemplateItem) -> BuilderRow {
    BuilderRow {
        uid: NEXT_ROW_UID.fetch_add(1, Ordering::Relaxed),
        item,
    }
}

/// The line under the page header saying what templates are for.
const INTRO: &str = "muted -mt-2 mx-0 mb-5 max-w-[72ch] text-sm";
/// A cell of the builder's table: just room for its input; no padding once
/// the rows stack on phones.
const CELL: &str = "h-(--row-h) px-2 py-1 max-sm:h-auto max-sm:p-0";
/// The CSV file input of the builder, with its "Choose file" button.
const FILE_INPUT: &str = "max-w-full text-sm text-ink-muted file:mr-3 file:cursor-pointer file:rounded-base file:border file:border-solid file:border-control-edge file:bg-raised file:px-3 file:py-1 file:[font:inherit] file:text-ink max-md:text-[16px]";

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
    let refresh = RwSignal::new(0usize);
    // The "Import bundle" dialog, and the checklists ticked for export.
    let import_open = RwSignal::new(false);
    let selected = RwSignal::new(BTreeSet::<i64>::new());
    let (s_ok, d_ok) = (ok_version(save), ok_version(delete));
    Effect::new(move |prev: Option<(usize, usize)>| {
        let cur = (s_ok.get(), d_ok.get());
        if prev.is_some_and(|p| cur.0 > p.0 || cur.1 > p.1) {
            refresh.update(|n| *n += 1);
            // A deleted checklist must not stay counted as selected.
            selected.set(BTreeSet::new());
        }
        cur
    });
    let templates = Resource::new(move || refresh.get(), |_| list_checklist_templates());

    // The builder's state lives here so header "New checklist" and row "Edit" can swap into it.
    let builder_open = RwSignal::new(false);
    let editing = RwSignal::new(None::<ChecklistTemplate>);
    let rows = RwSignal::new(vec![mk_row(TemplateItem::default())]);
    let load_error = RwSignal::new(None::<String>);
    let loading_template = RwSignal::new(false);
    let load_seq = RwSignal::new(0usize);
    let show_save_ok = RwSignal::new(false);

    let start_new = move || {
        load_seq.update(|s| *s = s.wrapping_add(1));
        loading_template.set(false);
        load_error.set(None);
        show_save_ok.set(false);
        editing.set(None);
        rows.set(vec![mk_row(TemplateItem::default())]);
        builder_open.set(true);
    };

    let start_edit = move |t: ChecklistTemplate| {
        let seq = load_seq.get_untracked().wrapping_add(1);
        load_seq.set(seq);
        load_error.set(None);
        show_save_ok.set(false);
        loading_template.set(true);
        rows.set(Vec::new());
        let tid = t.id;
        editing.set(Some(t));
        builder_open.set(true);
        leptos::task::spawn_local(async move {
            let res = get_checklist_template(tid).await;
            if load_seq.get_untracked() != seq {
                return;
            }
            loading_template.set(false);
            match res {
                Ok(items) => {
                    let loaded = if items.is_empty() {
                        vec![mk_row(TemplateItem::default())]
                    } else {
                        items.into_iter().map(mk_row).collect()
                    };
                    rows.set(loaded);
                }
                Err(e) => load_error.set(Some(err_text(&e))),
            }
        });
    };

    let close_builder = move || {
        load_seq.update(|s| *s = s.wrapping_add(1));
        loading_template.set(false);
        builder_open.set(false);
        editing.set(None);
        load_error.set(None);
        rows.set(vec![mk_row(TemplateItem::default())]);
    };

    Effect::new(move |prev: Option<usize>| {
        let v = s_ok.get();
        if prev.is_some_and(|p| v > p) {
            show_save_ok.set(true);
            close_builder();
        }
        v
    });

    view! {
        <Title text="Checklists | RFWT"/>
        <Show
            when=move || builder_open.get()
            fallback=move || {
                view! {
                    // Transition, not Suspense: keep the page on screen while it refreshes.
                    <Transition fallback=Loading>
                        {move || Suspend::new(async move {
                            match templates.await {
                                Err(e) => error_view(e),
                                Ok(list) if list.is_empty() => {
                                    view! {
                                        <header class=PAGE_HEADER>
                                            <div class=PAGE_TITLE>
                                                <h1>"Checklists"</h1>
                                                <p class=PAGE_META>"No checklists yet"</p>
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
                                                    on:click=move |_| start_new()
                                                >
                                                    "New checklist"
                                                </button>
                                            </div>
                                        </header>
                                        <p class=INTRO>
                                            "Templates you pick when creating an engagement. An engagement keeps its own copy, so edits here only affect new engagements."
                                        </p>
                                        {move || show_save_ok.get().then(|| view! { <p class="form-ok" role="status">"Checklist saved."</p> })}
                                        <div class="empty">
                                            <h2>"No checklists yet"</h2>
                                            <p class="muted">
                                                "Create a checklist in the builder, import a CSV with ref, category and title columns, or import a bundle exported from another RFWT."
                                            </p>
                                            <button
                                                type="button"
                                                class="btn"
                                                on:click=move |_| start_new()
                                            >
                                                "New checklist"
                                            </button>
                                        </div>
                                    }
                                        .into_any()
                                }
                                Ok(list) => {
                                    let list_total = list.len();
                                    let items_total: i64 = list.iter().map(|t| t.item_count).sum();
                                    let ids: Vec<i64> = list.iter().map(|t| t.id).collect();
                                    view! {
                                        <header class=PAGE_HEADER>
                                            <div class=PAGE_TITLE>
                                                <h1>"Checklists"</h1>
                                                <p class=PAGE_META>
                                                    <span class="num">{list_total}</span>
                                                    {if list_total == 1 { " checklist · " } else { " checklists · " }}
                                                    <span class="num">{items_total}</span>
                                                    {if items_total == 1 { " item" } else { " items" }}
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
                                                    on:click=move |_| start_new()
                                                >
                                                    "New checklist"
                                                </button>
                                            </div>
                                        </header>
                                        <p class=INTRO>
                                            "Templates you pick when creating an engagement. An engagement keeps its own copy, so edits here only affect new engagements."
                                        </p>
                                        {move || show_save_ok.get().then(|| view! { <p class="form-ok" role="status">"Checklist saved."</p> })}
                                        <ExportBar
                                            form="export-checklists"
                                            kind="checklists"
                                            ids=ids
                                            selected=selected
                                            include_other="Include the finding library"
                                        />
                                        <div class="table-wrap" tabindex="0" role="region" aria-label="Checklists">
                                            <table class="data-table">
                                                <thead>
                                                    <tr>
                                                        <th scope="col">"Checklist"</th>
                                                        <th scope="col">"Engagement type"</th>
                                                        <th scope="col" class="num">"Items"</th>
                                                        <th scope="col"><span class="sr-only">"Actions"</span></th>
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
                                                                    <th scope="row" class="font-medium">
                                                                        <ExportTick
                                                                            form="export-checklists"
                                                                            id=tid
                                                                            name=t.name.clone()
                                                                            selected=selected
                                                                        />
                                                                    </th>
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
                                                                        <ConfirmDelete
                                                                            label="Delete"
                                                                            aria_label=delete_label
                                                                            close_on=ok_version(delete)
                                                                            error=action_error(delete)
                                                                        >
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
                }
            }
        >
            <header class=PAGE_HEADER>
                <div class=PAGE_TITLE>
                    <h1>"Checklists"</h1>
                    <p class=PAGE_META>
                        {move || match editing.get() {
                            Some(t) => format!("Editing {}", t.name),
                            None => "New checklist".to_owned(),
                        }}
                    </p>
                </div>
            </header>
            <Builder
                save=save
                editing=editing
                rows=rows
                load_error=load_error
                loading=loading_template
                on_cancel=Callback::new(move |_| close_builder())
            />
        </Show>
        // Outside the list, so reloading the list does not close it.
        <ImportTemplates open=import_open imported=refresh/>
    }
}

#[component]
fn Builder(
    save: ServerAction<SaveChecklistTemplate>,
    editing: RwSignal<Option<ChecklistTemplate>>,
    rows: RwSignal<Vec<BuilderRow>>,
    load_error: RwSignal<Option<String>>,
    loading: RwSignal<bool>,
    on_cancel: Callback<()>,
) -> impl IntoView {
    let name = RwSignal::new(String::new());
    let kind = RwSignal::new(String::new());
    let name_input = NodeRef::<html::Input>::new();
    let file_input = NodeRef::<html::Input>::new();
    let import_note = RwSignal::new(None::<Result<String, String>>);
    // True while the picked file is read and parsed.
    let importing = RwSignal::new(false);
    // Validation shows once the user tries to save, not on a fresh form.
    let attempted = RwSignal::new(false);
    let submitted_here = RwSignal::new(false);
    let save_err = action_error(save);

    Effect::new(move |_| {
        if let Some(el) = name_input.get() {
            let _ = el.focus();
        }
    });

    // Loading a template for editing fills the name and type too.
    Effect::new(move |_| {
        if let Some(t) = editing.get() {
            name.set(t.name);
            kind.set(t.engagement_type);
            import_note.set(None);
        }
    });

    let import = move |_| {
        if loading.get_untracked() {
            return;
        }
        let Some(input) = file_input.get() else {
            return;
        };
        importing.set(true);
        leptos::task::spawn_local(async move {
            let result = read_picked_file(input.clone()).await.and_then(|text| {
                parse_checklist_csv(&text).map(|items| {
                    let n = items.len();
                    rows.set(items.into_iter().map(mk_row).collect());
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

    let trimmed_items = move || {
        rows.with(|r| {
            r.iter()
                .map(|entry| TemplateItem {
                    item_ref: entry.item.item_ref.trim().to_owned(),
                    category: entry.item.category.trim().to_owned(),
                    title: entry.item.title.trim().to_owned(),
                })
                .collect::<Vec<_>>()
        })
    };
    let problem = move || validate_checklist(&trimmed_items()).err();
    let on_submit = move |ev: leptos::ev::SubmitEvent| {
        ev.prevent_default();
        if loading.get_untracked() {
            return;
        }
        attempted.set(true);
        let items = trimmed_items();
        if validate_checklist(&items).is_err() {
            return;
        }
        submitted_here.set(true);
        save.dispatch(SaveChecklistTemplate {
            template_id: editing.get_untracked().map(|t| t.id),
            name: name.get_untracked(),
            engagement_type: kind.get_untracked(),
            csv: checklist_to_csv(&items),
        });
    };

    view! {
        <section class="panel-static" aria-labelledby="builder-h">
            <form class="flex flex-col items-stretch gap-4" on:submit=on_submit>
                <div class="flex items-center justify-between gap-4 max-md:flex-col max-md:items-start">
                    <h2 id="builder-h" class="m-0">
                        {move || match editing.get() {
                            Some(t) => format!("Edit {}", t.name),
                            None => "New checklist".to_owned(),
                        }}
                    </h2>
                    <button type="button" class="btn small" on:click=move |_| on_cancel.run(())>
                        "Cancel"
                    </button>
                </div>
                {move || load_error.get().map(|e| view! { <p class="form-error" role="alert">{e}</p> })}

                <div class="form-grid">
                    <div class="field">
                        <label for="cl-name">"Checklist name"</label>
                        <input
                            id="cl-name"
                            node_ref=name_input
                            required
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
                            required
                            maxlength="100"
                            placeholder="Web application…"
                            prop:value=move || kind.get()
                            on:input=move |ev| kind.set(event_target_value(&ev))
                        />
                    </div>
                </div>

                // A dashed box: the file field takes the width, Import sits at its end.
                <div class="flex flex-wrap items-end gap-3 rounded-base border border-dashed border-control-edge bg-ground px-4 py-3">
                    <div class="field m-0 flex-[1_1_20rem]">
                        <label for="cl-file">"Import from CSV"</label>
                        <input id="cl-file" class=FILE_INPUT type="file" accept=".csv,text/csv" node_ref=file_input aria-describedby="cl-file-help"/>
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
                    // Lines up with the file input, above the help line.
                    <button
                        type="button"
                        class="btn mb-[1.6rem] max-md:mb-0"
                        on:click=import
                        disabled=move || importing.get() || loading.get()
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

                <Show
                    when=move || !loading.get()
                    fallback=Loading
                >
                    <div class="table-wrap" tabindex="0" role="region" aria-label="Checklist items">
                        <table class="data-table">
                            <thead>
                                <tr>
                                    <th scope="col">"Ref"</th>
                                    <th scope="col">"Category"</th>
                                    <th scope="col">"Title"</th>
                                    <th scope="col"><span class="sr-only">"Remove"</span></th>
                                </tr>
                            </thead>
                            <tbody>
                                <For each=move || rows.get() key=|r| r.uid let:entry>
                                    {
                                        let uid = entry.uid;
                                        let item = entry.item;
                                        let row_num = move || {
                                            rows.with(|r| r.iter().position(|x| x.uid == uid).map_or(1, |p| p + 1))
                                        };
                                        let set = move |f: fn(&mut TemplateItem, String), v: String| {
                                            rows.update(|r| {
                                                if let Some(row) = r.iter_mut().find(|x| x.uid == uid) {
                                                    f(&mut row.item, v);
                                                }
                                            });
                                        };
                                        view! {
                                            <tr>
                                                <td class=CELL data-label="Ref">
                                                    <input
                                                        class="cell-input mono"
                                                        aria-label=move || format!("Ref, row {}", row_num())
                                                        placeholder="WEB-01"
                                                        value=item.item_ref
                                                        on:input=move |ev| set(|it, v| it.item_ref = v, event_target_value(&ev))
                                                    />
                                                </td>
                                                <td class=CELL data-label="Category">
                                                    <input
                                                        class="cell-input"
                                                        aria-label=move || format!("Category, row {}", row_num())
                                                        placeholder="Authentication"
                                                        value=item.category
                                                        on:input=move |ev| set(|it, v| it.category = v, event_target_value(&ev))
                                                    />
                                                </td>
                                                <td class=format!("{CELL} w-[55%] max-sm:col-span-full max-sm:w-full") data-label="Title">
                                                    <input
                                                        class="cell-input"
                                                        aria-label=move || format!("Title, row {}", row_num())
                                                        placeholder="What to test"
                                                        value=item.title
                                                        on:input=move |ev| set(|it, v| it.title = v, event_target_value(&ev))
                                                    />
                                                </td>
                                                <td class=format!("{CELL} num max-sm:col-span-full")>
                                                    <button
                                                        type="button"
                                                        class="btn small danger-quiet"
                                                        aria-label=move || format!("Remove row {}", row_num())
                                                        on:click=move |_| rows.update(|r| {
                                                            if let Some(pos) = r.iter().position(|x| x.uid == uid) {
                                                                r.remove(pos);
                                                            }
                                                            if r.is_empty() {
                                                                r.push(mk_row(TemplateItem::default()));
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
                </Show>
                <div class="form-actions">
                    <button
                        type="button"
                        class="btn"
                        disabled=move || loading.get()
                        on:click=move |_| rows.update(|r| {
                            let category = r.last().map(|l| l.item.category.clone()).unwrap_or_default();
                            r.push(mk_row(TemplateItem { category, ..Default::default() }));
                        })
                    >
                        "Add item"
                    </button>
                    <span class="muted text-sm [font-variant-numeric:tabular-nums]" aria-live="polite">{move || item_count(rows.with(Vec::len) as i64)}</span>
                </div>
                {move || {
                    attempted
                        .get()
                        .then(problem)
                        .flatten()
                        .map(|p| view! { <p class="form-error" role="alert">{p}</p> })
                }}
                {move || {
                    submitted_here
                        .get()
                        .then(|| save_err.get())
                        .flatten()
                        .map(|msg| view! { <p class="form-error" role="alert">{msg}</p> })
                }}
                <div class="form-actions">
                    <button type="button" class="btn" on:click=move |_| on_cancel.run(())>
                        "Cancel"
                    </button>
                    <button
                        type="submit"
                        class="btn primary"
                        disabled=move || save.pending().get() || loading.get()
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
            </form>
        </section>
    }
}
