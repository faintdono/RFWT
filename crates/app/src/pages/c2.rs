//! The "Import C2 log" dialog: pick a Cobalt Strike beacon log, a Sliver
//! audit log or a Mythic task export, see what it would add, add it.

use leptos::prelude::*;

use super::{err_text, modal::Modal};
use crate::{
    api::{ApplyC2, PreviewC2},
    model::C2Summary,
};

const COBALT_STRIKE: &str = "cobalt-strike";

/// Reads the file picked in `input` as text, with its name (browser only).
async fn read(input: leptos::web_sys::HtmlInputElement) -> Result<(String, String), String> {
    #[cfg(feature = "hydrate")]
    {
        let file = input
            .files()
            .and_then(|files| files.get(0))
            .ok_or("Choose a file.")?;
        if file.size() > 20.0 * 1024.0 * 1024.0 {
            return Err("The log file is larger than 20 MB.".to_owned());
        }
        let text = wasm_bindgen_futures::JsFuture::from(file.text())
            .await
            .ok()
            .and_then(|t| t.as_string())
            .ok_or_else(|| "The file could not be read.".to_owned())?;
        Ok((file.name(), text))
    }
    #[cfg(not(feature = "hydrate"))]
    {
        let _ = input;
        Err("Files can only be read in the browser.".to_owned())
    }
}

/// What the file holds, under the line that says how much is new.
fn details(s: &C2Summary) -> impl IntoView + use<> {
    let range = (!s.first.is_empty()).then(|| {
        let year = s
            .year
            .map(|y| format!(" (year {y}, as given)"))
            .unwrap_or_default();
        format!("{} to {} UTC{year}", s.first, s.last)
    });
    let list = |items: &[String]| (!items.is_empty()).then(|| items.join(", "));
    let operators = list(&s.operators);
    let hosts = list(&s.hosts);
    let ignored = (s.ignored > 0).then_some(s.ignored);
    let unreadable = (s.unreadable > 0).then_some(s.unreadable);
    let examples = s.examples.clone();
    let sample = s.sample.clone();
    let more = s.new.saturating_sub(sample.len());
    view! {
        <ul class="plain wrap-anywhere">
            {range.map(|r| view! { <li><strong>"Commands from "</strong>{r}</li> })}
            {operators.map(|o| view! { <li><strong>"Operators: "</strong>{o}</li> })}
            {hosts.map(|h| view! { <li><strong>"Hosts: "</strong>{h}</li> })}
            {ignored.map(|n| view! {
                <li><strong>"Not commands: "</strong>{format!("{n} (check-ins, output with no command before it, calls that reach no implant)")}</li>
            })}
        </ul>
        {unreadable.map(|n| view! {
            <p class="form-error" role="status">
                {format!("{n} {} could not be read and will not be imported. The first of them:", if n == 1 { "line or record" } else { "lines or records" })}
            </p>
            <ul class="plain max-h-[8rem] overflow-auto overscroll-contain wrap-anywhere">
                {examples.into_iter().map(|line| view! { <li class="mono">{line}</li> }).collect_view()}
            </ul>
        })}
        // What would be added: a list that scrolls inside the dialog.
        <ul class="plain max-h-[16rem] overflow-auto overscroll-contain wrap-anywhere" aria-label="New entries">
            {sample.into_iter().map(|line| view! { <li class="mono">{line}</li> }).collect_view()}
            {(more > 0).then(|| view! { <li class="muted">{format!("and {more} more")}</li> })}
        </ul>
    }
}

#[component]
pub fn ImportC2(
    engagement: Signal<Option<i64>>,
    /// Opened by the page's "Import C2 log" button. The dialog lives outside
    /// the page's list, so reloading the list does not close it.
    open: RwSignal<bool>,
    /// Bumped after something was imported, so the page reloads its list.
    imported: RwSignal<usize>,
) -> impl IntoView {
    let tool = RwSignal::new(COBALT_STRIKE.to_owned());
    let year = RwSignal::new(String::new());
    let file_name = RwSignal::new(String::new());
    let content = RwSignal::new(String::new());
    let read_error = RwSignal::new(None::<String>);
    let preview = ServerAction::<PreviewC2>::new();
    let apply = ServerAction::<ApplyC2>::new();
    let input = NodeRef::<leptos::html::Input>::new();
    let reset = move || {
        content.set(String::new());
        file_name.set(String::new());
        read_error.set(None);
        preview.clear();
        apply.clear();
        if let Some(i) = input.get_untracked() {
            i.set_value("");
        }
    };
    // Previews the picked file again, as the tool and the year now are.
    let look = move || {
        preview.clear();
        apply.clear();
        let (Some(id), text) = (engagement.get_untracked(), content.get_untracked()) else {
            return;
        };
        if !text.is_empty() {
            preview.dispatch(PreviewC2 {
                id,
                tool: tool.get_untracked(),
                year: year.get_untracked(),
                file_name: file_name.get_untracked(),
                content: text,
            });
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
                Ok((name, text)) => {
                    file_name.set(name);
                    content.set(text);
                    look();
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
        <Modal open=open title="Import C2 log" wide=true>
            <div class="field">
                <label for="c2-tool">"Tool"</label>
                <select
                    id="c2-tool"
                    prop:value=move || tool.get()
                    on:change=move |ev| {
                        tool.set(event_target_value(&ev));
                        look();
                    }
                >
                    <option value=COBALT_STRIKE>"Cobalt Strike beacon log (beacon_<id>.log)"</option>
                    <option value="sliver">"Sliver audit log (audit.json)"</option>
                    <option value="mythic">"Mythic task export (JSON)"</option>
                </select>
            </div>
            {move || (tool.get() == COBALT_STRIKE).then(|| view! {
                <div class="field">
                    <label for="c2-year">"Year of the log"</label>
                    <input
                        id="c2-year"
                        inputmode="numeric"
                        maxlength="4"
                        autocomplete="off"
                        placeholder="2026"
                        aria-describedby="c2-year-help"
                        prop:value=move || year.get()
                        on:change=move |ev| {
                            year.set(event_target_value(&ev));
                            look();
                        }
                    />
                    <p id="c2-year-help" class="help">
                        "Beacon log lines carry the month and day, not the year. Leave blank for the year this engagement starts in."
                    </p>
                </div>
            })}
            <div class="field">
                <label for="c2-file">"Log file"</label>
                <input node_ref=input id="c2-file" type="file" accept=".log,.txt,.json,.jsonl,text/plain,application/json" aria-describedby="c2-file-help" on:change=picked/>
                <p id="c2-file-help" class="help">
                    "Each command given to an implant becomes a log entry under the operator's name from the log, marked as imported. Times must be in UTC. A log imported before adds only what is new."
                </p>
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
                                {format!(
                                    "{verb} {} log {} from {} {}; {} already here.",
                                    s.new,
                                    if s.new == 1 { "entry" } else { "entries" },
                                    s.tool,
                                    s.file,
                                    s.skipped,
                                )}
                            </p>
                            {details(&s)}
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
                            || !preview.value().with(|v| matches!(v, Some(Ok(s)) if s.new > 0))
                    }
                    on:click=move |_| {
                        if let Some(id) = engagement.get_untracked() {
                            apply.dispatch(ApplyC2 {
                                id,
                                tool: tool.get_untracked(),
                                year: year.get_untracked(),
                                file_name: file_name.get_untracked(),
                                content: content.get_untracked(),
                            });
                        }
                    }
                >
                    {move || if apply.pending().get() { "Importing…" } else { "Import" }}
                </button>
            </div>
        </Modal>
    }
}
