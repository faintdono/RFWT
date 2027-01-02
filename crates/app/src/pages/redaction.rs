//! Redacting evidence: the "Redact" dialog and the bar under an evidence
//! item that says a redacted copy is shown. All captured text is rendered as
//! text nodes inside `<pre>`, so HTML in it stays inert. A screenshot is
//! redacted by drawing boxes over it; the browser paints them onto a copy and
//! sends the copy, and the original stays as it was.

use leptos::prelude::*;

use super::{
    ConfirmDelete, action_error, err_text, evidence::LinkActions, modal::Modal, ok_version,
};
use crate::{
    model::{Evidence, EvidenceKind, OriginalText, Region},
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
    if evidence.kind == EvidenceKind::Screenshot {
        return view! { <ImageRedaction evidence=evidence engagement=engagement can_redact=can_redact pm=pm/> }
            .into_any();
    }
    if evidence.kind.has_file() {
        return can_redact
            .then(|| {
                view! {
                    <p class=format!("muted {LINE}")>
                        "Attached files cannot be redacted, only text evidence and screenshots."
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
                                "in Deleted items keep the original text (evidence restored from there comes back with "
                                "its redaction). Titles are not redacted. Screenshots are redacted with boxes, from their own Redact button; other attached files cannot be redacted."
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

/// The smallest box worth keeping, in image pixels: a click is not a box.
const MIN_BOX: f64 = 3.0;

/// The redaction controls of a screenshot: the notice that a redacted copy is
/// shown, the original for who may see it, and a dialog where boxes are
/// dragged over the image. Saving sends the boxes; the server paints them on
/// a copy of the original.
#[component]
fn ImageRedaction(
    evidence: Evidence,
    engagement: i64,
    can_redact: bool,
    pm: bool,
) -> impl IntoView {
    let eid = evidence.id;
    let info = evidence.redaction.clone();
    let redacted = info.is_some();
    let title = evidence.title.clone();
    let links = use_context::<LinkActions>();
    let bump = move || {
        if let Some(l) = links {
            l.redactions.update(|n| *n += 1);
        }
    };
    let remove = ServerAction::<RemoveRedaction>::new();
    let removed = ok_version(remove);
    Effect::new(move |prev: Option<usize>| {
        let v = removed.get();
        if prev.is_some_and(|p| v > p) {
            bump();
        }
        v
    });

    // The dialog and what is drawn in it.
    let open = RwSignal::new(false);
    let boxes = RwSignal::new(Vec::<Region>::new());
    // The box being dragged: where it started and where the pointer is now.
    let drag = RwSignal::new(None::<(f64, f64, f64, f64)>);
    let loaded = RwSignal::new(false);
    let busy = RwSignal::new(false);
    let error = RwSignal::new(None::<String>);
    let saved = RwSignal::new(0usize);
    let canvas = NodeRef::<leptos::html::Canvas>::new();
    #[cfg(feature = "hydrate")]
    let image = StoredValue::new_local(None::<leptos::web_sys::HtmlImageElement>);
    // The person who made the copy edits from the original, like a PM.
    let source = if redacted {
        format!("/files/{eid}?original=1")
    } else {
        format!("/files/{eid}")
    };

    Effect::new(move |_| {
        if open.get() {
            #[cfg(feature = "hydrate")]
            image_tool::load(canvas, image, &source, loaded, error);
            #[cfg(not(feature = "hydrate"))]
            let _ = &source;
        } else {
            boxes.set(Vec::new());
            drag.set(None);
            loaded.set(false);
            error.set(None);
        }
    });
    // Every change to the boxes is painted at once.
    Effect::new(move |_| {
        let (list, dragging) = (boxes.get(), drag.get());
        if !loaded.get() {
            return;
        }
        #[cfg(feature = "hydrate")]
        image_tool::paint(canvas, image, &list, dragging);
        #[cfg(not(feature = "hydrate"))]
        let _ = (list, dragging);
    });
    Effect::new(move |prev: Option<usize>| {
        let v = saved.get();
        if prev.is_some_and(|p| v > p) {
            open.set(false);
            bump();
        }
        v
    });

    let on_down = move |ev: leptos::ev::PointerEvent| {
        #[cfg(feature = "hydrate")]
        if let Some((x, y)) = image_tool::point(canvas, &ev) {
            image_tool::capture(canvas, &ev);
            drag.set(Some((x, y, x, y)));
        }
        #[cfg(not(feature = "hydrate"))]
        let _ = ev;
    };
    let on_move = move |ev: leptos::ev::PointerEvent| {
        #[cfg(feature = "hydrate")]
        if let Some((x0, y0, ..)) = drag.get_untracked()
            && let Some((x, y)) = image_tool::point(canvas, &ev)
        {
            drag.set(Some((x0, y0, x, y)));
        }
        #[cfg(not(feature = "hydrate"))]
        let _ = ev;
    };
    let on_up = move |_: leptos::ev::PointerEvent| {
        if let Some((x0, y0, x1, y1)) = drag.get_untracked() {
            drag.set(None);
            // Corners are rounded, then the size taken between them, so a
            // box never reaches a pixel past the image.
            let (left, top) = (x0.min(x1).round(), y0.min(y1).round());
            let (right, bottom) = (x0.max(x1).round(), y0.max(y1).round());
            let (w, h) = (right - left, bottom - top);
            if w >= MIN_BOX && h >= MIN_BOX {
                boxes.update(|b| {
                    b.push(Region {
                        x: left as u32,
                        y: top as u32,
                        w: w as u32,
                        h: h as u32,
                    })
                });
            }
        }
    };
    let on_save = move |_| {
        #[cfg(feature = "hydrate")]
        image_tool::save(
            canvas,
            image,
            engagement,
            eid,
            boxes.get_untracked(),
            busy,
            error,
            saved,
        );
    };

    let open_label = format!(
        "{} screenshot {title}",
        if redacted { "Redact again" } else { "Redact" }
    );
    let notice = info.map(|r| {
        view! {
            <div class=BAND role="note">
                <p>
                    <span class="chip neutral">"Redacted copy"</span>
                    " Shown here, in reports, exports, the API and MCP instead of the original. "
                    {r.spans} {if r.spans == 1 { " box" } else { " boxes" }} " drawn over it by "
                    {r.made_by.clone()} " on " <time class="mono">{r.made_at.clone()}</time> "."
                </p>
                {r.stale.then(|| view! {
                    <p class="form-error" role="alert">
                        "The screenshot changed after this copy was made. Check it, or redact again."
                    </p>
                })}
                // Only for those who have the control that renews it.
                {(r.old_copy && can_redact).then(|| view! {
                    <p>
                        <span class="chip warn">"Older copy"</span>
                        " This copy was made by an older version; redact again to replace it with one the server makes."
                    </p>
                })}
                <p class=HASH>"original sha256 " {r.original_sha256.clone()}</p>
                <p class=HASH>"redacted sha256 " {r.redacted_sha256.clone()}</p>
                <div class="flex flex-wrap items-center gap-2">
                    {pm.then(|| view! {
                        // Opening it is written to the activity log by the server.
                        <a class="btn small" href=format!("/files/{eid}?original=1") target="_blank" rel="noopener">
                            "Show original"
                        </a>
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
        {can_redact
            .then(|| {
                view! {
                    <div class=LINE>
                        <button
                            type="button"
                            class="btn small"
                            aria-haspopup="dialog"
                            aria-label=open_label.clone()
                            on:click=move |_| open.set(true)
                        >
                            {if redacted { "Redact again" } else { "Redact" }}
                        </button>
                    </div>
                    <Modal open=open title="Redact screenshot" xl=true>
                        <p class=HELP_TEXT>
                            "Drag over what must not be seen. The server paints the boxes black onto a copy of the image and changes nothing else; the original and its hash stay as they are. Check that the boxes cover everything: that part is yours. On this RFWT everyone is shown the copy; a PM can still open the original, and that is logged. A handoff file carries both, so someone who works from one has the original in their own copy. An animated image cannot be redacted."
                        </p>
                        {redacted.then(|| view! {
                            <p class=format!("muted {HELP_TEXT}")>
                                "This starts again from the original. Saving replaces the copy made before."
                            </p>
                        })}
                        <div class="max-h-[60dvh] overflow-auto rounded-base border border-rule bg-ground">
                            <canvas
                                node_ref=canvas
                                class="block h-auto max-w-full cursor-crosshair touch-none select-none"
                                aria-label="The screenshot. Drag to draw a box over what must be hidden."
                                on:pointerdown=on_down
                                on:pointermove=on_move
                                on:pointerup=on_up
                                on:pointercancel=move |_| drag.set(None)
                            ></canvas>
                        </div>
                        <div class="mt-3 flex flex-wrap items-center gap-2">
                            <span class="muted" role="status">
                                {move || {
                                    if !loaded.get() {
                                        "Loading the image\u{2026}".to_owned()
                                    } else {
                                        match boxes.get().len() {
                                            0 => "No box yet.".to_owned(),
                                            1 => "1 box.".to_owned(),
                                            n => format!("{n} boxes."),
                                        }
                                    }
                                }}
                            </span>
                            <button
                                type="button"
                                class="btn small"
                                disabled=move || boxes.get().is_empty()
                                on:click=move |_| boxes.update(|b| { b.pop(); })
                            >
                                "Undo last box"
                            </button>
                            <button
                                type="button"
                                class="btn small"
                                disabled=move || boxes.get().is_empty()
                                on:click=move |_| boxes.set(Vec::new())
                            >
                                "Clear boxes"
                            </button>
                        </div>
                        {move || error.get().map(|e| view! { <p class="form-error" role="alert">{e}</p> })}
                        <div class="modal-actions">
                            <button type="button" class="btn" on:click=move |_| open.set(false)>
                                "Cancel"
                            </button>
                            <button
                                type="button"
                                class="btn primary"
                                disabled=move || busy.get() || boxes.get().is_empty()
                                aria-busy=move || busy.get().to_string()
                                on:click=on_save
                            >
                                {move || if busy.get() { "Saving\u{2026}" } else { "Save redacted copy" }}
                            </button>
                        </div>
                    </Modal>
                }
            })}
    }
}

/// The browser's part of redacting a screenshot: loading the image into the
/// canvas, painting the boxes as they are drawn, and sending where they are.
/// The redacted copy itself is made by the server.
#[cfg(feature = "hydrate")]
mod image_tool {
    use leptos::{
        prelude::*,
        wasm_bindgen::{JsCast, closure::Closure},
        web_sys,
    };

    use crate::model::Region;

    type Image = StoredValue<Option<web_sys::HtmlImageElement>, LocalStorage>;
    type Canvas = NodeRef<leptos::html::Canvas>;

    const FAILED: &str = "The boxes could not be sent. Check the connection and try again.";

    /// Loads `src` and sizes the canvas to the image, pixel for pixel.
    pub fn load(
        canvas: Canvas,
        image: Image,
        src: &str,
        loaded: RwSignal<bool>,
        error: RwSignal<Option<String>>,
    ) {
        let Ok(img) = web_sys::HtmlImageElement::new() else {
            return;
        };
        let ready = img.clone();
        let onload = Closure::once_into_js(move || {
            if let Some(c) = canvas.get_untracked() {
                c.set_width(ready.natural_width());
                c.set_height(ready.natural_height());
            }
            image.set_value(Some(ready));
            loaded.set(true);
        });
        img.set_onload(Some(onload.unchecked_ref()));
        let onerror = Closure::once_into_js(move || {
            error.set(Some("The image could not be loaded.".to_owned()));
        });
        img.set_onerror(Some(onerror.unchecked_ref()));
        img.set_src(src);
    }

    fn context(canvas: &web_sys::HtmlCanvasElement) -> Option<web_sys::CanvasRenderingContext2d> {
        canvas.get_context("2d").ok()??.dyn_into().ok()
    }

    /// The image, the saved boxes in black, and the box being dragged.
    pub fn paint(
        canvas: Canvas,
        image: Image,
        boxes: &[Region],
        drag: Option<(f64, f64, f64, f64)>,
    ) {
        let Some(c) = canvas.get_untracked() else {
            return;
        };
        let Some(ctx) = context(&c) else { return };
        let drawn = image.with_value(|img| {
            img.as_ref().is_some_and(|img| {
                ctx.draw_image_with_html_image_element(img, 0.0, 0.0)
                    .is_ok()
            })
        });
        if !drawn {
            return;
        }
        ctx.set_fill_style_str("#000");
        for b in boxes {
            ctx.fill_rect(b.x.into(), b.y.into(), b.w.into(), b.h.into());
        }
        if let Some((x0, y0, x1, y1)) = drag {
            ctx.set_fill_style_str("rgba(0, 0, 0, 0.6)");
            ctx.fill_rect(x0.min(x1), y0.min(y1), (x0 - x1).abs(), (y0 - y1).abs());
        }
    }

    /// Where the pointer is, in image pixels, kept inside the image.
    pub fn point(canvas: Canvas, ev: &web_sys::PointerEvent) -> Option<(f64, f64)> {
        let c = canvas.get_untracked()?;
        let rect = c.get_bounding_client_rect();
        if rect.width() <= 0.0 || rect.height() <= 0.0 {
            return None;
        }
        let (w, h) = (f64::from(c.width()), f64::from(c.height()));
        let x = (f64::from(ev.client_x()) - rect.left()) * w / rect.width();
        let y = (f64::from(ev.client_y()) - rect.top()) * h / rect.height();
        Some((x.clamp(0.0, w), y.clamp(0.0, h)))
    }

    /// Keeps the drag going when the pointer leaves the canvas.
    pub fn capture(canvas: Canvas, ev: &web_sys::PointerEvent) {
        if let Some(c) = canvas.get_untracked() {
            let _ = c.set_pointer_capture(ev.pointer_id());
        }
    }

    /// Sends the boxes, and the size the image was shown at, to
    /// `POST /redact-image`. The server makes the copy from the original; the
    /// canvas only shows where the boxes will be.
    #[allow(clippy::too_many_arguments)]
    pub fn save(
        canvas: Canvas,
        image: Image,
        engagement: i64,
        evidence: i64,
        boxes: Vec<Region>,
        busy: RwSignal<bool>,
        error: RwSignal<Option<String>>,
        saved: RwSignal<usize>,
    ) {
        let Some(c) = canvas.get_untracked() else {
            return;
        };
        paint(canvas, image, &boxes, None);
        let size = (c.width(), c.height());
        busy.set(true);
        error.set(None);
        leptos::task::spawn_local(async move {
            let result = send(engagement, evidence, &boxes, size).await;
            busy.set(false);
            match result {
                Ok(()) => saved.update(|n| *n += 1),
                Err(message) => error.set(Some(message)),
            }
        });
    }

    async fn send(
        engagement: i64,
        evidence: i64,
        boxes: &[Region],
        (width, height): (u32, u32),
    ) -> Result<(), String> {
        use wasm_bindgen_futures::JsFuture;
        let failed = |_| FAILED.to_owned();
        let regions = leptos::serde_json::to_string(boxes).map_err(|_| FAILED.to_owned())?;
        let data = web_sys::FormData::new().map_err(failed)?;
        data.append_with_str("id", &engagement.to_string())
            .map_err(failed)?;
        data.append_with_str("evidence_id", &evidence.to_string())
            .map_err(failed)?;
        data.append_with_str("regions", &regions).map_err(failed)?;
        data.append_with_str("width", &width.to_string())
            .map_err(failed)?;
        data.append_with_str("height", &height.to_string())
            .map_err(failed)?;
        let init = web_sys::RequestInit::new();
        init.set_method("POST");
        init.set_body(&data);
        let response = JsFuture::from(window().fetch_with_str_and_init("/redact-image", &init))
            .await
            .map_err(failed)?;
        let response: web_sys::Response = response.dyn_into().map_err(failed)?;
        if response.ok() {
            return Ok(());
        }
        let body = JsFuture::from(response.text().map_err(failed)?)
            .await
            .ok()
            .and_then(|text| text.as_string())
            .unwrap_or_default();
        Err(if body.trim().is_empty() {
            format!(
                "The screenshot was not redacted (the server answered {}).",
                response.status()
            )
        } else {
            body
        })
    }
}
