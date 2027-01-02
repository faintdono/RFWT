//! Template bundles on the Checklists and Finding library pages: the bar
//! that exports a selection or everything as one file, and the "Import
//! bundle" dialog, which shows what a file would change before it is imported.
//! See `docs/templates.md`.

use std::collections::BTreeSet;

use leptos::prelude::*;

use super::{err_text, modal::Modal};
use crate::templates_api::{
    ApplyTemplates, BundlePreview, ItemState, MAX_BUNDLE_BYTES, ON_DIFFERENCE, PreviewItem,
    PreviewTemplates,
};

/// Where the export form posts; the server answers with the file.
const EXPORT_ACTION: &str = "/admin/templates/export";
/// The export bar: its buttons and checkboxes in a row that wraps.
const EXPORT_BAR: &str = "mb-3 flex flex-wrap items-center gap-x-4 gap-y-2 text-sm";
/// A checkbox with its label, in the bar or in a table row.
const TICK: &str = "inline-flex min-w-0 items-center gap-2 pointer-coarse:min-h-[44px]";
/// A list of the preview: scrolls inside the dialog, long names wrap.
const PREVIEW_LIST: &str = "plain max-h-[14rem] overflow-auto overscroll-contain wrap-anywhere";

/// The checkbox that selects one checklist or library entry for export, with
/// the item's name as its label. It belongs to the form of [`ExportBar`].
#[component]
pub fn ExportTick(
    /// The id of the export form on this page.
    form: &'static str,
    id: i64,
    name: String,
    selected: RwSignal<BTreeSet<i64>>,
) -> impl IntoView {
    view! {
        <label class=TICK>
            <input
                type="checkbox"
                form=form
                name="id"
                value=id
                prop:checked=move || selected.with(|s| s.contains(&id))
                on:change=move |ev| {
                    let on = event_target_checked(&ev);
                    selected.update(|s| {
                        if on {
                            s.insert(id);
                        } else {
                            s.remove(&id);
                        }
                    });
                }
            />
            <span class="min-w-0 wrap-anywhere">
                <span class="sr-only">"Select for export: "</span>
                {name}
            </span>
        </label>
    }
}

/// Exports the ticked items, or all of them, as a bundle file. A plain form,
/// so the download needs no script once the page is loaded.
#[component]
pub fn ExportBar(
    /// The id of this form; the [`ExportTick`]s of the page name it.
    form: &'static str,
    /// `checklists` or `library`: what this page lists.
    kind: &'static str,
    /// Every id the page lists, for "Select all".
    ids: Vec<i64>,
    selected: RwSignal<BTreeSet<i64>>,
    /// The label of the box that adds everything of the other kind.
    include_other: &'static str,
) -> impl IntoView {
    let total = ids.len();
    let all_id = format!("{form}-all");
    let other_id = format!("{form}-other");
    let count = move || selected.with(BTreeSet::len);
    let all_ticked = move || total > 0 && count() == total;
    let tick_all = move |ev| {
        let on = event_target_checked(&ev);
        selected.set(if on {
            ids.iter().copied().collect()
        } else {
            BTreeSet::new()
        });
    };
    view! {
        <form id=form method="post" action=EXPORT_ACTION class=EXPORT_BAR aria-label="Export as a bundle file">
            <input type="hidden" name="kind" value=kind/>
            <span class=TICK>
                <input
                    id=all_id.clone()
                    type="checkbox"
                    prop:checked=all_ticked
                    on:change=tick_all
                />
                <label for=all_id>"Select all"</label>
            </span>
            <button
                type="submit"
                class="btn small"
                name="which"
                value="selected"
                disabled=move || count() == 0
            >
                {move || match count() {
                    0 => "Export selected".to_owned(),
                    n => format!("Export selected ({n})"),
                }}
            </button>
            <button type="submit" class="btn small" name="which" value="all">
                "Export all"
            </button>
            <span class=TICK>
                <input id=other_id.clone() type="checkbox" name="with_other" value="1"/>
                <label for=other_id>{include_other}</label>
            </span>
        </form>
    }
}

/// Reads the file picked in `input` as text (browser only).
async fn read(input: leptos::web_sys::HtmlInputElement) -> Result<String, String> {
    #[cfg(feature = "hydrate")]
    {
        let file = input
            .files()
            .and_then(|files| files.get(0))
            .ok_or("Choose a file.")?;
        if file.size() > MAX_BUNDLE_BYTES as f64 {
            return Err(format!(
                "The file is larger than {} MB, the most a template bundle can be.",
                MAX_BUNDLE_BYTES / (1024 * 1024)
            ));
        }
        wasm_bindgen_futures::JsFuture::from(file.text())
            .await
            .ok()
            .and_then(|t| t.as_string())
            .ok_or_else(|| "The file could not be read.".to_owned())
    }
    #[cfg(not(feature = "hydrate"))]
    {
        let _ = (input, MAX_BUNDLE_BYTES);
        Err("Files can only be read in the browser.".to_owned())
    }
}

/// "3 new, 1 different, 2 the same here".
fn tally(items: &[PreviewItem]) -> String {
    let n = |state| items.iter().filter(|i| i.state == state).count();
    format!(
        "{} new, {} different, {} the same here",
        n(ItemState::New),
        n(ItemState::Different),
        n(ItemState::Identical)
    )
}

/// One kind of item in the preview: a heading with the counts, then each
/// item with what importing it would do.
fn section(heading: &'static str, items: Vec<PreviewItem>) -> impl IntoView + use<> {
    (!items.is_empty()).then(|| {
        let summary = tally(&items);
        view! {
            <h3 class="mt-4">{heading}" · "<span class="muted">{summary}</span></h3>
            <ul class=PREVIEW_LIST aria-label=heading>
                {items
                    .into_iter()
                    .map(|i| {
                        let what = match i.state {
                            ItemState::New => "new".to_owned(),
                            ItemState::Identical => "the same here".to_owned(),
                            ItemState::Different => format!("different: {}", i.differs.join(", ")),
                        };
                        let copy = (i.state == ItemState::Different).then(|| {
                            if i.copy_exists {
                                format!(" · already kept as \u{201c}{}\u{201d}", i.copy_name)
                            } else {
                                format!(" · a copy would be \u{201c}{}\u{201d}", i.copy_name)
                            }
                        });
                        view! {
                            <li>
                                <strong>{i.name}</strong>
                                ": "
                                {what}
                                {copy.map(|c| view! { <span class="muted">{c}</span> })}
                            </li>
                        }
                    })
                    .collect_view()}
            </ul>
        }
    })
}

fn details(p: BundlePreview) -> impl IntoView + use<> {
    let made = match (p.created_at.is_empty(), p.rfwt_version.is_empty()) {
        (true, true) => "The file does not say when or by which RFWT it was made.".to_owned(),
        (false, true) => format!("Made {}.", p.created_at),
        (true, false) => format!("Made by RFWT {}.", p.rfwt_version),
        (false, false) => format!("Made {} by RFWT {}.", p.created_at, p.rfwt_version),
    };
    let empty = p.checklists.is_empty() && p.library.is_empty();
    view! {
        <p class="muted wrap-anywhere">{made}</p>
        {empty.then(|| view! { <p class="form-error" role="status">"The file holds no checklist and no library entry."</p> })}
        {section("Checklists", p.checklists)}
        {section("Library entries", p.library)}
    }
}

/// The "Import bundle" dialog: pick a file, see per item whether it is new,
/// the same or different here, choose what happens to the different ones,
/// import. The file may hold checklists, library entries or both; all of it
/// is imported from either page.
#[component]
pub fn ImportTemplates(
    /// Opened by the page's "Import bundle" button.
    open: RwSignal<bool>,
    /// Bumped after an import, so the page reloads its list.
    imported: RwSignal<usize>,
) -> impl IntoView {
    let content = RwSignal::new(String::new());
    let read_error = RwSignal::new(None::<String>);
    // The safe choice first: nothing that is here changes.
    let choice = RwSignal::new(ON_DIFFERENCE[0].0);
    let preview = ServerAction::<PreviewTemplates>::new();
    let apply = ServerAction::<ApplyTemplates>::new();
    let input = NodeRef::<leptos::html::Input>::new();
    let reset = move || {
        content.set(String::new());
        read_error.set(None);
        choice.set(ON_DIFFERENCE[0].0);
        preview.clear();
        apply.clear();
        if let Some(i) = input.get_untracked() {
            i.set_value("");
        }
    };
    let picked = move |_| {
        let Some(el) = input.get_untracked() else {
            return;
        };
        preview.clear();
        apply.clear();
        read_error.set(None);
        content.set(String::new());
        leptos::task::spawn_local(async move {
            match read(el.clone()).await {
                Ok(text) => {
                    content.set(text.clone());
                    preview.dispatch(PreviewTemplates { content: text });
                }
                Err(e) => read_error.set(Some(e)),
            }
        });
    };
    Effect::new(move |_| {
        if matches!(apply.value().get(), Some(Ok(_))) {
            imported.update(|n| *n += 1);
        }
    });
    // Start clean each time it is opened.
    Effect::new(move |_| {
        if open.get() {
            reset();
        }
    });
    // How many items of the previewed file are new, and how many differ.
    let counts = move || {
        preview.value().with(|v| match v {
            Some(Ok(p)) => {
                let n = |state| {
                    p.checklists
                        .iter()
                        .chain(&p.library)
                        .filter(|i| i.state == state)
                        .count()
                };
                Some((n(ItemState::New), n(ItemState::Different)))
            }
            _ => None,
        })
    };
    let differing = move || counts().is_some_and(|(_, different)| different > 0);
    // Whether the import would write anything, as the choice now is.
    let nothing_to_do = move || match counts() {
        None => true,
        Some((new, different)) => {
            new == 0 && (different == 0 || choice.get() == ON_DIFFERENCE[0].0)
        }
    };

    view! {
        <Modal open=open title="Import bundle" wide=true>
            <div class="field">
                <label for="bundle-file">"Bundle file"</label>
                <input
                    node_ref=input
                    id="bundle-file"
                    type="file"
                    accept=".json,application/json"
                    aria-describedby="bundle-file-help"
                    on:change=picked
                />
                <p id="bundle-file-help" class="help">
                    "A file exported from the Checklists or Finding library page of any RFWT, up to 4 MB. It may hold checklists, library entries or both; all of it is imported. Nothing here is deleted, and engagements keep their own copies unchanged."
                </p>
            </div>
            {move || read_error.get().map(|e| view! { <p class="form-error" role="alert">{e}</p> })}
            {move || preview.pending().get().then(|| view! { <p class="muted" role="status">"Reading the file…"</p> })}
            {move || {
                if apply.value().with(Option::is_some) {
                    return None;
                }
                preview.value().get().map(|result| match result {
                    Err(e) => view! { <p class="form-error" role="alert">{err_text(&e)}</p> }.into_any(),
                    Ok(p) => details(p).into_any(),
                })
            }}
            {move || (differing() && !apply.value().with(Option::is_some)).then(|| view! {
                <fieldset class="segmented mt-4" aria-describedby="bundle-choice-help">
                    <legend>"Items that differ from what is here"</legend>
                    {ON_DIFFERENCE
                        .into_iter()
                        .map(|(key, label, _)| view! {
                            <label>
                                <input
                                    type="radio"
                                    name="bundle-on-difference"
                                    value=key
                                    prop:checked=move || choice.get() == key
                                    on:change=move |_| choice.set(key)
                                />
                                {label}
                            </label>
                        })
                        .collect_view()}
                </fieldset>
                <p id="bundle-choice-help" class="help">
                    {move || {
                        ON_DIFFERENCE
                            .into_iter()
                            .find(|(key, ..)| *key == choice.get())
                            .map(|(.., help)| help)
                    }}
                </p>
            })}
            {move || apply.value().get().map(|result| match result {
                Err(e) => view! { <p class="form-error" role="alert">{err_text(&e)}</p> }.into_any(),
                Ok(done) => view! {
                    <p class="form-ok" role="status">
                        {if done.checklists.changed() || done.library.changed() {
                            "Imported."
                        } else {
                            "Nothing was changed."
                        }}
                    </p>
                    <ul class="plain wrap-anywhere">
                        <li><strong>"Checklists: "</strong>{done.checklists.sentence()}</li>
                        <li><strong>"Library entries: "</strong>{done.library.sentence()}</li>
                    </ul>
                }
                    .into_any(),
            })}
            <div class="modal-actions">
                <button type="button" class="btn" on:click=move |_| open.set(false)>"Close"</button>
                <button
                    type="button"
                    class="btn primary"
                    disabled=move || {
                        apply.pending().get() || apply.value().with(Option::is_some) || nothing_to_do()
                    }
                    on:click=move |_| {
                        apply.dispatch(ApplyTemplates {
                            content: content.get_untracked(),
                            on_difference: choice.get_untracked().to_owned(),
                        });
                    }
                >
                    {move || if apply.pending().get() { "Importing…" } else { "Import" }}
                </button>
            </div>
        </Modal>
    }
}
