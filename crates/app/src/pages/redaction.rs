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

/// One text part (request, response or output) as a labelled `<pre>`.
fn part(label: &'static str, text: String) -> impl IntoView {
    view! {
        <div class="evidence-part">
            <h4 class="evidence-part-label">{label}</h4>
            {if text.is_empty() {
                view! { <p class="muted evidence-part-empty">"Empty."</p> }.into_any()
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
            {part("Request", body)}
            {part("Response", body2)}
        }
        .into_any(),
        _ => part("Output", body).into_any(),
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
                    <p class="muted redaction-note">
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
            <div class="redaction-notice" role="note">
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
                <p class="hash mono">"original sha256 " {r.original_sha256.clone()}</p>
                <p class="hash mono">"redacted sha256 " {r.redacted_sha256.clone()}</p>
                <div class="redaction-actions">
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
                        <section class="redaction-original" aria-label="Original, not redacted">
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
                    <div class="redaction-bar">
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
                        <div class="redaction-help muted">
                            <p>
                                "Makes a redacted copy for reports. The original text and its SHA-256 are never changed, "
                                "and only PMs can view the original afterwards. Once a copy exists, this page, reports, "
                                "exports, the API and MCP show the copy, with both hashes."
                            </p>
                            <p>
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
                        <fieldset class="redaction-patterns">
                            <legend>"Common secrets"</legend>
                            {redact::patterns()
                                .into_iter()
                                .map(|(key, label)| {
                                    view! {
                                        <label class="check">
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
                        <div class="redaction-compare">
                            <section aria-label="Original">
                                <h3>"Original"</h3>
                                {move || match original.get() {
                                    Some(o) => parts(kind, o.body, o.body2).into_any(),
                                    None => view! { <p class="muted">"Loading…"</p> }.into_any(),
                                }}
                            </section>
                            <section aria-label="Redacted copy">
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
