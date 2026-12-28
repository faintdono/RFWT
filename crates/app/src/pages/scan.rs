//! The "Import scan" dialog: pick a scanner's output file, see what it
//! would add, add it.

use leptos::prelude::*;

use super::{err_text, modal::Modal};
use crate::api::{ApplyScan, PreviewScan};

/// Reads the file picked in `input` as text (browser only).
async fn read(input: leptos::web_sys::HtmlInputElement) -> Result<String, String> {
    #[cfg(feature = "hydrate")]
    {
        let file = input
            .files()
            .and_then(|files| files.get(0))
            .ok_or("Choose a file.")?;
        if file.size() > 20.0 * 1024.0 * 1024.0 {
            return Err("The scan file is larger than 20 MB.".to_owned());
        }
        wasm_bindgen_futures::JsFuture::from(file.text())
            .await
            .ok()
            .and_then(|t| t.as_string())
            .ok_or_else(|| "The file could not be read.".to_owned())
    }
    #[cfg(not(feature = "hydrate"))]
    {
        let _ = input;
        Err("Files can only be read in the browser.".to_owned())
    }
}

#[component]
pub fn ImportScan(
    engagement: Signal<Option<i64>>,
    /// Opened by the page's "Import scan" button. The dialog lives outside the
    /// page's list, so reloading the list does not close it.
    open: RwSignal<bool>,
    /// Bumped after something was imported, so the page reloads its list.
    imported: RwSignal<usize>,
) -> impl IntoView {
    let content = RwSignal::new(String::new());
    let read_error = RwSignal::new(None::<String>);
    let preview = ServerAction::<PreviewScan>::new();
    let apply = ServerAction::<ApplyScan>::new();
    let input = NodeRef::<leptos::html::Input>::new();
    let reset = move || {
        content.set(String::new());
        read_error.set(None);
        preview.clear();
        apply.clear();
        if let Some(i) = input.get_untracked() {
            i.set_value("");
        }
    };
    let picked = move |_| {
        let (Some(el), Some(id)) = (input.get_untracked(), engagement.get_untracked()) else {
            return;
        };
        preview.clear();
        apply.clear();
        read_error.set(None);
        leptos::task::spawn_local(async move {
            match read(el.clone()).await {
                Ok(text) => {
                    content.set(text.clone());
                    preview.dispatch(PreviewScan { id, content: text });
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

    view! {
        <Modal open=open title="Import scan" wide=true>
            <div class="field">
                <label for="scan-file">"Nmap XML (-oX), Burp XML issue report, Nessus (.nessus) or Nuclei JSON Lines"</label>
                <input node_ref=input id="scan-file" type="file" accept=".xml,.nessus,.jsonl,.ndjson,.json,text/xml,application/xml,application/json" on:change=picked/>
                <p class="help">"Nmap hosts become operation log entries. Burp issues, Nessus plugin results and Nuclei matches become findings with their evidence."</p>
            </div>
            {move || read_error.get().map(|e| view! { <p class="form-error" role="alert">{e}</p> })}
            {move || {
                let done = apply.value().get();
                let shown = done.clone().or_else(|| preview.value().get());
                shown.map(|result| match result {
                    Err(e) => view! { <p class="form-error" role="alert">{err_text(&e)}</p> }.into_any(),
                    Ok(s) => {
                        let verb = if done.is_some() { "Imported" } else { "Will add" };
                        view! {
                            <p class="form-ok" role="status">
                                {format!("{verb} {} {} from {}; {} already here.", s.new.len(), s.kind, s.tool, s.skipped)}
                            </p>
                            // What would be added: a list that scrolls inside the dialog.
                            <ul class="plain max-h-[16rem] overflow-auto overscroll-contain wrap-anywhere">
                                {s.new.into_iter().map(|line| view! { <li class="mono">{line}</li> }).collect_view()}
                            </ul>
                        }
                            .into_any()
                    }
                })
            }}
            <div class="modal-actions">
                <button type="button" class="btn" on:click=move |_| open.set(false)>"Close"</button>
                <button
                    type="button"
                    class="btn primary"
                    disabled=move || {
                        apply.pending().get() || apply.value().with(Option::is_some)
                            || !preview.value().with(|v| matches!(v, Some(Ok(s)) if !s.new.is_empty()))
                    }
                    on:click=move |_| {
                        if let Some(id) = engagement.get_untracked() {
                            apply.dispatch(ApplyScan { id, content: content.get_untracked() });
                        }
                    }
                >
                    {move || if apply.pending().get() { "Importing…" } else { "Import" }}
                </button>
            </div>
        </Modal>
    }
}
