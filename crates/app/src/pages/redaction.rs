//! Redacting text evidence: the "Redact" dialog and the bar under an evidence
//! item that says a redacted copy is shown. All captured text is rendered as
//! text nodes inside `<pre>`, so HTML in it stays inert.

use leptos::prelude::*;

use super::{
    ConfirmDelete, action_error, err_text, evidence::LinkActions, modal::Modal, ok_version,
};
use crate::{
    model::{Evidence, EvidenceKind, OriginalText},
    redact::{self, Rules},
    redaction_api::{GetOriginalEvidence, RemoveRedaction, SaveRedaction},
};

// Layout of the panel and its dialog, as Tailwind utilities.

/// One labelled part of an item's text: a small heading over its well.
const PART: &str = "flex flex-col gap-2 bg-panel px-4 py-3";
/// A part that follows another: set off by a rule.
const PART_NEXT: &str = "mt-3 flex flex-col gap-2 border-t border-t-rule bg-panel px-4 py-3";
/// The heading of a part, in small capitals.
const PART_LABEL: &str =
    "mb-1 text-xs leading-[16px] font-[600] tracking-[0.06em] text-ink-muted uppercase";
/// A band across the evidence viewer: the notice of a redacted copy, or the
/// original shown on request. Every paragraph in it, however deep, gets the
/// same spacing and breaks long words.
const BAND: &str = "border-b border-b-rule bg-raised px-4 py-3 text-sm [&_p]:mx-0 [&_p]:mt-0 [&_p]:mb-2 [&_p]:wrap-anywhere";
/// A slim line across the viewer: the Redact button, or the note that files
/// cannot be redacted.
const LINE: &str = "m-0 px-4 py-2 text-sm";
/// A paragraph of the dialog's explanation.
const HELP_TEXT: &str = "m-0 mb-2";
/// A SHA-256 line: small, and broken anywhere to fit.
const HASH: &str = "mono text-sm wrap-anywhere";

/// One text part (request, response or output) as a labelled `<pre>`; `next`
/// when it follows another part.
fn part(label: &'static str, text: String, next: bool) -> impl IntoView {
    view! {
        <div class=if next { PART_NEXT } else { PART }>
            <h4 class=PART_LABEL>{label}</h4>
            {if text.is_empty() {
                view! { <p class="muted text-sm">"Empty."</p> }.into_any()
            } else {
                view! { <pre class="code">{text}</pre> }.into_any()
            }}
        </div>
    }
}

/// The parts of an item's text, by kind.
fn parts(kind: EvidenceKind, body: String, body2: String) -> impl IntoView {
    match kind {
        EvidenceKind::Http => view! {
            {part("Request", body, false)}
            {part("Response", body2, true)}
        }
        .into_any(),
        _ => part("Output", body, false).into_any(),
    }
}

/// The redaction controls of one evidence item: a Redact (or Edit) button and
/// its dialog, the notice that a redacted copy is shown, and for PMs the
/// original on request. Images and files only get a note that they cannot be
/// redacted.
#[component]
pub(super) fn RedactionPanel(
    evidence: Evidence,
    engagement: i64,
    /// Can make and change redactions here (contributors, open engagement).
    can_redact: bool,
    /// PMs may read the original and always change a redaction.
    pm: bool,
) -> impl IntoView {
    if evidence.kind.has_file() {
        return can_redact
            .then(|| {
                view! {
                    <p class=format!("muted {LINE}")>
                        "Images and attached files cannot be redacted, only text evidence."
                    </p>
                }
            })
            .into_any();
    }
    let kind = evidence.kind;
    let eid = evidence.id;
    let info = evidence.redaction.clone();
    let redacted = info.is_some();
    let links = use_context::<LinkActions>();
    let bump = move || {
        if let Some(l) = links {
            l.redactions.update(|n| *n += 1);
        }
    };

    // Show original (PMs).
    let peek = ServerAction::<GetOriginalEvidence>::new();
    let show_original = move |_| {
        peek.dispatch(GetOriginalEvidence {
            id: engagement,
            evidence_id: eid,
            editing: false,
        });
    };

    // The dialog.
    let open = RwSignal::new(false);
    let load = ServerAction::<GetOriginalEvidence>::new();
    let save = ServerAction::<SaveRedaction>::new();
    let remove = ServerAction::<RemoveRedaction>::new();
    let exact = RwSignal::new(String::new());
    let picked = RwSignal::new(Vec::<String>::new());
    // The original is fetched when the dialog opens and dropped when it closes.
    Effect::new(move |_| {
        if open.get() {
            load.dispatch(GetOriginalEvidence {
                id: engagement,
                evidence_id: eid,
                editing: true,
            });
        } else {
            load.clear();
            save.clear();
        }
    });
    let original = Memo::new(move |_| load.value().get().and_then(Result::ok));
    let preview = Memo::new(move |_| {
        let orig = original.get()?;
        let chosen = picked.get().join(",");
        let typed = exact.get();
        if typed.trim().is_empty() && chosen.is_empty() {
            return None;
        }
        Some(Rules::parse(&typed, &chosen).and_then(|r| redact::apply(&orig.body, &orig.body2, &r)))
    });
    let regions = move || match preview.get() {
        Some(Ok(r)) => r.spans.len(),
        _ => 0,
    };
    let saved = ok_version(save);
    Effect::new(move |prev: Option<usize>| {
        let v = saved.get();
        if prev.is_some_and(|p| v > p) {
            open.set(false);
            exact.set(String::new());
            picked.set(Vec::new());
            bump();
        }
        v
    });
    let removed = ok_version(remove);
    Effect::new(move |prev: Option<usize>| {
        let v = removed.get();
        if prev.is_some_and(|p| v > p) {
            bump();
        }
        v
    });
    let on_save = move |_| {
        save.dispatch(SaveRedaction {
            id: engagement,
            evidence_id: eid,
            exact: exact.get_untracked(),
            patterns: picked.get_untracked().join(","),
        });
    };
    let title = evidence.title.clone();
    let open_label = format!(
        "{} evidence {title}",
        if redacted {
            "Edit redaction of"
        } else {
            "Redact"
        }
    );

    let notice = info.map(|r| {
        view! {
            <div class=BAND role="note">
                <p>
                    <span class="chip neutral">"Redacted copy"</span>
                    " Shown here, in reports, exports, the API and MCP instead of the original. "
                    {r.spans} " regions replaced with " <code>{redact::MARKER}</code> ", by "
                    {r.made_by.clone()} " on " <time class="mono">{r.made_at.clone()}</time> "."
                </p>
                {r.stale.then(|| view! {
                    <p class="form-error" role="alert">
                        "The evidence changed after this redaction was made. Check it, or redact again."
                    </p>
                })}
                <p class=HASH>"original sha256 " {r.original_sha256.clone()}</p>
                <p class=HASH>"redacted sha256 " {r.redacted_sha256.clone()}</p>
                <div class="flex flex-wrap gap-2">
                    {pm.then(|| view! {
                        <button
                            type="button"
                            class="btn small"
                            disabled=move || peek.pending().get()
                            on:click=show_original
                        >
                            "Show original"
                        </button>
                    })}
                    {can_redact.then(|| view! {
                        <ConfirmDelete
                            label="Remove redaction"
                            aria_label=format!("Remove the redaction of {title}")
                            close_on=ok_version(remove)
                            error=action_error(remove)
                        >
                            <ActionForm action=remove>
                                <input type="hidden" name="id" value=engagement/>
                                <input type="hidden" name="evidence_id" value=eid/>
                                <p class="muted">
                                    "The original shows again everywhere, including reports and the API. The change is logged."
                                </p>
                                <button class="btn danger small" type="submit" disabled=move || remove.pending().get()>
                                    "Remove redaction"
                                </button>
                            </ActionForm>
                        </ConfirmDelete>
                    })}
                </div>
            </div>
        }
    });

    view! {
        {notice}
        {move || {
            match peek.value().get() {
                Some(Ok(OriginalText { body, body2 })) => {
                    view! {
                        <section class=BAND aria-label="Original, not redacted">
                            <p class="form-error" role="status">
                                "Original text, not redacted. Viewing it is logged. Do not paste it into reports."
                            </p>
                            {parts(kind, body, body2)}
                            <button type="button" class="btn small" on:click=move |_| peek.clear()>
                                "Hide original"
                            </button>
                        </section>
                    }
                        .into_any()
                }
                Some(Err(e)) => view! { <p class="form-error" role="alert">{err_text(&e)}</p> }.into_any(),
                None => ().into_any(),
            }
        }}
        {can_redact
            .then(|| {
                view! {
                    <div class=LINE>
                        <button
                            type="button"
                            class="btn small"
                            aria-haspopup="dialog"
                            aria-label=open_label
                            on:click=move |_| open.set(true)
                        >
                            {if redacted { "Edit redaction" } else { "Redact…" }}
                        </button>
                    </div>
                    <Modal open=open title="Redact evidence" xl=true>
                        <div class="muted">
                            <p class=HELP_TEXT>
                                "Makes a redacted copy for reports. The original text and its SHA-256 are never changed, "
                                "and only PMs can view the original afterwards. Once a copy exists, this page, reports, "
                                "exports, the API and MCP show the copy, with both hashes."
                            </p>
                            <p class=HELP_TEXT>
                                "Not covered: the activity log is append-only and keeps what it recorded, and copies kept "
                                "in Deleted items keep the original text (evidence restored from there comes back without "
                                "its redaction). Titles are not redacted. Images and attached files cannot be redacted."
                            </p>
                        </div>
                        {move || match load.value().get() {
                            Some(Err(e)) => view! { <p class="form-error" role="alert">{err_text(&e)}</p> }.into_any(),
                            _ => ().into_any(),
                        }}
                        <div class="field">
                            <label for=format!("redact-exact-{eid}")>"Text to hide, one string per line"</label>
                            <textarea
                                id=format!("redact-exact-{eid}")
                                rows="4"
                                class="mono"
                                spellcheck="false"
                                autocomplete="off"
                                prop:value=move || exact.get()
                                on:input=move |ev| exact.set(event_target_value(&ev))
                            ></textarea>
                            <p class="muted">
                                "Matches exactly, upper and lower case counted, in the request and the response. "
                                "A string cannot contain a line break."
                            </p>
                        </div>
                        <fieldset class="mx-0 my-3 grid gap-1 border border-rule px-3 py-2">
                            <legend>"Common secrets"</legend>
                            {redact::patterns()
                                .into_iter()
                                .map(|(key, label)| {
                                    view! {
                                        <label class="flex items-center gap-2">
                                            <input
                                                type="checkbox"
                                                prop:checked=move || picked.with(|p| p.iter().any(|k| k == key))
                                                on:change=move |ev| {
                                                    let on = event_target_checked(&ev);
                                                    picked.update(|p| {
                                                        p.retain(|k| k != key);
                                                        if on {
                                                            p.push(key.to_owned());
                                                        }
                                                    });
                                                }
                                            />
                                            " " {label}
                                        </label>
                                    }
                                })
                                .collect_view()}
                        </fieldset>
                        <p class="muted" aria-live="polite">
                            {move || match preview.get() {
                                None => "Choose what to hide to see the preview.".to_owned(),
                                Some(Err(e)) => e,
                                Some(Ok(r)) if r.spans.is_empty() => "Nothing matches yet.".to_owned(),
                                Some(Ok(r)) => format!("{} regions will be replaced.", r.spans.len()),
                            }}
                        </p>
                        // Original and copy side by side, stacked when narrow;
                        // their wells scroll rather than stretch the dialog.
                        <div class="mx-0 my-3 grid grid-cols-[repeat(auto-fit,minmax(18rem,1fr))] gap-3 [&_.code]:max-h-[18rem] [&_.code]:overflow-auto">
                            <section class="min-w-0" aria-label="Original">
                                <h3>"Original"</h3>
                                {move || match original.get() {
                                    Some(o) => parts(kind, o.body, o.body2).into_any(),
                                    None => view! { <p class="muted">"Loading…"</p> }.into_any(),
                                }}
                            </section>
                            <section class="min-w-0" aria-label="Redacted copy">
                                <h3>"Redacted copy"</h3>
                                {move || match preview.get() {
                                    Some(Ok(r)) => parts(kind, r.body, r.body2).into_any(),
                                    _ => view! { <p class="muted">"Nothing to show yet."</p> }.into_any(),
                                }}
                            </section>
                        </div>
                        {move || {
                            save.value()
                                .get()
                                .and_then(|r| r.err())
                                .map(|e| view! { <p class="form-error" role="alert">{err_text(&e)}</p> })
                        }}
                        <div class="modal-actions">
                            <button
                                type="button"
                                class="btn primary"
                                disabled=move || save.pending().get() || regions() == 0
                                aria-busy=move || save.pending().get().to_string()
                                on:click=on_save
                            >
                                {move || if save.pending().get() { "Saving…" } else { "Save redacted copy" }}
                            </button>
                            <button type="button" class="btn" on:click=move |_| open.set(false)>
                                "Cancel"
                            </button>
                        </div>
                    </Modal>
                }
            })}
    }
    .into_any()
}
