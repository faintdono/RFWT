//! Capture without leaving the work (docs/adr/0004, part 3), on every
//! engagement page: the capture box, the command box, and the keys that open
//! them with the sheet that lists the keys.
//!
//! [`CaptureTools`] is mounted once in `EngagementLayout`. Its dialogs render
//! closed on the server and in the browser; findings are loaded when a box
//! opens, and everything that touches the browser runs in effects and event
//! handlers. The server checks the role on every capture; hiding the Capture
//! button here is only a courtesy.

use leptos::{ev, prelude::*, wasm_bindgen::JsCast};
use leptos_router::hooks::use_navigate;

use super::{err_text, modal::Modal, use_engagement, use_id};
use crate::{
    capture_api::{CapturePlace, CaptureSaved, FindingOption, capture_findings, capture_text},
    model::{Engagement, EngagementStatus, SEARCH_MIN_CHARS},
};

// Layout, as Tailwind utilities.

/// The row of buttons above the page: at the right, wrapping on phones.
const TOOLS: &str = "mb-4 flex flex-wrap items-center justify-end gap-2";
/// A key cap, in a button or on the key sheet.
const KEY: &str = "mono inline-block min-w-[1.5em] rounded-[4px] border border-control-edge bg-raised px-1 text-center text-xs leading-[18px] text-ink-muted";
/// Where a file is dropped or picked in the capture box: a dashed box, lit
/// while the pointer or a dragged file is over it, outlined while its hidden
/// file input has keyboard focus (as in the evidence dialog of a finding).
const DROPZONE: &str = "field wide min-h-[7rem] cursor-pointer items-center justify-center gap-2 rounded-base border border-dashed border-control-edge bg-ground p-4 text-center has-[input:focus-visible]:[outline:2px_solid_var(--color-focus)] has-[input:focus-visible]:outline-offset-2 [&.dragging]:border-action [&.dragging]:bg-action-soft [&:hover]:border-action [&:hover]:bg-action-soft";
/// The list of the command box: bordered, scrolling when it is long.
/// `relative` makes it the reference for scrolling the chosen row into view.
const COMMANDS: &str = "plain relative m-0 flex max-h-[min(50dvh,24rem)] flex-col overflow-y-auto rounded-base border border-rule";
/// One row of the command box; the chosen row has the action wash.
const COMMAND: &str = "flex min-h-[2.25rem] shrink-0 cursor-pointer items-center gap-3 px-3 py-1 text-base not-first:border-t not-first:border-t-rule aria-selected:bg-action-soft pointer-coarse:min-h-[44px]";
/// The key sheet: keys at the left, what they do at the right.
const SHEET: &str = "m-0 grid grid-cols-[max-content_minmax(0,1fr)] items-baseline gap-x-4 gap-y-2";

// What the boxes offer. The key sheet is drawn from the same tables the key
// handler reads, so the two cannot disagree.

/// The engagement's pages: label, and path under `/engagements/:id/`.
const PAGES: &[(&str, &str)] = &[
    ("Overview", ""),
    ("Findings", "findings"),
    ("Unsorted", "unsorted"),
    ("Checklist", "checklist"),
    ("Operation log", "oplog"),
    ("Scope", "scope"),
    ("Assets", "assets"),
    ("Team", "members"),
    ("Handoff", "handoff"),
    ("Checks", "checks"),
    ("Export", "export"),
    ("Cleanup", "cleanup"),
    ("Activity", "activity"),
    ("Time line", "timeline"),
];
/// `g` then one of these keys goes to a page: key, label, path.
const GO_KEYS: &[(&str, &str, &str)] = &[
    ("f", "Findings", "findings"),
    ("c", "Checklist", "checklist"),
    ("l", "Operation log", "oplog"),
    ("o", "Overview", ""),
    ("h", "Handoff", "handoff"),
    ("u", "Unsorted", "unsorted"),
];
/// How long `g` waits for its second key.
const PREFIX_MS: f64 = 1500.0;
/// Most findings listed in the command box for one search.
const MAX_FINDINGS: usize = 8;
/// A finding select gets a filter box above this many findings.
const FILTER_FROM: usize = 7;
/// Elements a person types in: keys never fire while one has focus.
const TYPING: &str =
    "input, textarea, select, [contenteditable]:not([contenteditable='false']), [role='textbox']";
/// Sent on `window` after a capture is saved, so a list of captured things
/// on the page can reload (see [`use_captured`]).
const CAPTURED_EVENT: &str = "rfwt-captured";

/// A page of the engagement.
fn page_href(engagement: i64, path: &str) -> String {
    if path.is_empty() {
        format!("/engagements/{engagement}")
    } else {
        format!("/engagements/{engagement}/{path}")
    }
}

/// Whether the person can capture here: a role that adds evidence, on an
/// engagement that is open and not a field copy locked by its final return.
fn can_capture(e: &Engagement) -> bool {
    e.role.can_contribute()
        && e.status != EngagementStatus::Closed
        && !(e.managed_by.is_some() && e.handoff.as_deref() == Some("returned"))
}

/// What a key press asks for.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum KeyAction {
    /// Not ours: the browser handles it.
    None,
    Capture,
    Command,
    Keys,
    /// `g`: the next key names a page.
    Prefix,
    /// A page, by its path under the engagement.
    Go(&'static str),
}

/// A key press and where it happened.
#[derive(Clone, Copy, Debug, Default)]
struct KeyPress<'a> {
    key: &'a str,
    ctrl: bool,
    meta: bool,
    alt: bool,
    shift: bool,
    /// Sent again because the key is held down.
    repeat: bool,
    /// Focus is in a field, a select or editable text.
    typing: bool,
    /// A dialog is open.
    dialog: bool,
    /// `g` was pressed just before.
    after_g: bool,
}

/// The one place that decides what a key does. Nothing fires while the
/// person types or a dialog is open, and no single key acts with a modifier
/// held, so browser and screen-reader shortcuts keep working. The only
/// combination is Ctrl+K or Cmd+K.
fn key_action(p: &KeyPress) -> KeyAction {
    if p.typing || p.dialog || p.alt || p.repeat {
        return KeyAction::None;
    }
    if p.ctrl || p.meta {
        let one = p.ctrl != p.meta && !p.shift;
        return if one && p.key.eq_ignore_ascii_case("k") {
            KeyAction::Command
        } else {
            KeyAction::None
        };
    }
    if p.after_g {
        return GO_KEYS
            .iter()
            .find(|(key, ..)| *key == p.key)
            .map_or(KeyAction::None, |(.., path)| KeyAction::Go(path));
    }
    match p.key {
        "c" => KeyAction::Capture,
        "/" => KeyAction::Command,
        "?" => KeyAction::Keys,
        "g" => KeyAction::Prefix,
        _ => KeyAction::None,
    }
}

/// One row of the command box.
#[derive(Clone, PartialEq, Debug)]
enum Command {
    /// Label and path of an engagement page.
    Page(&'static str, &'static str),
    Finding(FindingOption),
    Capture,
    /// The workspace search, for this text.
    Search(String),
}

impl Command {
    fn label(&self) -> String {
        match self {
            Self::Page(label, _) => (*label).to_owned(),
            Self::Finding(f) => f.title.clone(),
            Self::Capture => "New capture".to_owned(),
            Self::Search(q) => format!("Search everything for \u{201c}{q}\u{201d}"),
        }
    }

    /// What kind of row it is, shown beside the label.
    fn hint(&self) -> &'static str {
        match self {
            Self::Page(..) => "Page",
            Self::Finding(_) => "Finding",
            Self::Capture => "Action",
            Self::Search(_) => "Search",
        }
    }

    /// Where the row goes; `None` for an action on this page.
    fn href(&self, engagement: i64) -> Option<String> {
        match self {
            Self::Page(_, path) => Some(page_href(engagement, path)),
            Self::Finding(f) => Some(format!("/engagements/{engagement}/findings/{}", f.id)),
            Self::Capture => None,
            Self::Search(q) => Some(format!("/search?q={}", query_value(q))),
        }
    }
}

/// Text as a URL query value: everything but letters, digits and `-_.~` is
/// percent-encoded.
fn query_value(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for b in text.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

/// The rows of the command box for what was typed: pages, the capture
/// action, findings by title, then the workspace search. With nothing typed,
/// the pages and the action.
fn commands(query: &str, findings: &[FindingOption], can_capture: bool) -> Vec<Command> {
    let q = query.trim().to_lowercase();
    let has = |text: &str| text.to_lowercase().contains(&q);
    let mut out: Vec<Command> = PAGES
        .iter()
        .filter(|(label, _)| has(label))
        .map(|(label, path)| Command::Page(label, path))
        .collect();
    if can_capture && has("New capture") {
        out.push(Command::Capture);
    }
    if !q.is_empty() {
        out.extend(
            findings
                .iter()
                .filter(|f| has(&f.title))
                .take(MAX_FINDINGS)
                .cloned()
                .map(Command::Finding),
        );
    }
    if q.chars().count() >= SEARCH_MIN_CHARS {
        out.push(Command::Search(query.trim().to_owned()));
    }
    out
}

/// The findings whose title contains `filter`, plus the chosen one so a
/// select never loses its value while the person narrows the list.
fn matching(findings: &[FindingOption], filter: &str, keep: Option<i64>) -> Vec<FindingOption> {
    let q = filter.trim().to_lowercase();
    findings
        .iter()
        .filter(|f| q.is_empty() || Some(f.id) == keep || f.title.to_lowercase().contains(&q))
        .cloned()
        .collect()
}

/// What to say after a capture: the words, then a link (address and text) to
/// where the item is now.
fn saved_message(saved: &CaptureSaved, engagement: i64) -> (String, String, String) {
    let lead = if saved.reused {
        "Already on this engagement: it is ".to_owned()
    } else {
        format!("{} saved ", saved.kind.label())
    };
    match &saved.place {
        CapturePlace::Unsorted => (
            lead + if saved.reused { "in " } else { "to " },
            page_href(engagement, "unsorted"),
            "Unsorted".to_owned(),
        ),
        CapturePlace::Finding(f) => (
            lead + if saved.reused {
                "on finding "
            } else {
                "to finding "
            },
            format!("/engagements/{engagement}/findings/{}", f.id),
            f.title.clone(),
        ),
        CapturePlace::Checklist => (
            lead + "on the ",
            page_href(engagement, "checklist"),
            "checklist".to_owned(),
        ),
    }
}

/// Tells the page that something was captured.
fn announce_captured() {
    #[cfg(feature = "hydrate")]
    if let Ok(event) = leptos::web_sys::Event::new(CAPTURED_EVENT) {
        let _ = window().dispatch_event(&event);
    }
}

/// A count that goes up each time something is captured from this page, for
/// a resource that lists captured things to reload on. The capture box is
/// mounted beside the page, not above it, so this travels as a window event
/// and not as context.
pub(super) fn use_captured() -> ReadSignal<usize> {
    let count = RwSignal::new(0usize);
    Effect::new(move |_| {
        let handle = window_event_listener_untyped(CAPTURED_EVENT, move |_| {
            count.update(|n| *n += 1);
        });
        on_cleanup(move || handle.remove());
    });
    count.read_only()
}

/// A select of the engagement's findings, with a filter box above it once
/// the list is long. `none` is the first option, for no finding.
#[component]
pub(super) fn FindingSelect(
    id: &'static str,
    label: &'static str,
    none: &'static str,
    #[prop(into)] findings: Signal<Vec<FindingOption>>,
    selected: RwSignal<Option<i64>>,
) -> impl IntoView {
    let filter = RwSignal::new(String::new());
    let shown = move || findings.with(|all| matching(all, &filter.get(), selected.get()));
    view! {
        <div class="field wide">
            <label for=id>{label}</label>
            <input
                type="search"
                autocomplete="off"
                spellcheck="false"
                placeholder="Filter findings by title"
                aria-label="Filter findings by title"
                aria-controls=id
                hidden=move || findings.with(|all| all.len() < FILTER_FROM)
                prop:value=move || filter.get()
                on:input=move |ev| filter.set(event_target_value(&ev))
            />
            <select
                id=id
                name="finding_id"
                on:change=move |ev| selected.set(event_target_value(&ev).parse().ok())
            >
                <option value="" prop:selected=move || selected.get().is_none()>{none}</option>
                {move || {
                    shown()
                        .into_iter()
                        .map(|f| {
                            let fid = f.id;
                            view! {
                                <option value=fid prop:selected=move || selected.get() == Some(fid)>
                                    {f.title}
                                </option>
                            }
                        })
                        .collect_view()
                }}
            </select>
        </div>
    }
}

/// The Capture, Go to and Keys buttons, the three dialogs they open, and the
/// keys. Mounted once in `EngagementLayout`, above the page. The dialogs are
/// outside the async block, so reloading the engagement does not rebuild them.
#[component]
pub fn CaptureTools() -> impl IntoView {
    let id = use_id("id");
    let engagement = use_engagement();
    let navigate = use_navigate();
    let capture_open = RwSignal::new(false);
    let command_open = RwSignal::new(false);
    let keys_open = RwSignal::new(false);
    // Whether the engagement loaded, and whether this person can capture on
    // it; both false until it is known. The buttons below read the
    // engagement itself, so the server renders them too.
    let known = RwSignal::new(false);
    let can = RwSignal::new(false);
    Effect::new(move |_| {
        let e = engagement.get().and_then(Result::ok);
        known.set(e.is_some());
        can.set(e.is_some_and(|e| can_capture(&e)));
    });

    // Findings for both boxes, loaded when one opens and not with the page.
    let findings = RwSignal::new(Vec::<FindingOption>::new());
    Effect::new(move |_| {
        if !(capture_open.get() || command_open.get()) {
            return;
        }
        let Some(eid) = id.get() else { return };
        leptos::task::spawn_local(async move {
            if let Ok(list) = capture_findings(eid).await
                && id.try_get_untracked().flatten() == Some(eid)
            {
                findings.set(list);
            }
        });
    });
    // Moving to another engagement closes the dialogs and forgets its
    // findings. Only on a real change of engagement: this effect also runs
    // again when nothing it reads changed, and closing then shut a box the
    // moment it was first opened.
    Effect::new(move |before: Option<Option<i64>>| {
        let now = id.get();
        if before.is_some_and(|before| before != now) {
            findings.set(Vec::new());
            capture_open.set(false);
            command_open.set(false);
            keys_open.set(false);
        }
        now
    });

    // Keys (browser only). `g` waits a moment for its second key.
    let prefix_at = StoredValue::new(None::<f64>);
    Effect::new(move |_| {
        let navigate = navigate.clone();
        let handle = window_event_listener(ev::keydown, move |ev| {
            let key = ev.key();
            if matches!(key.as_str(), "Shift" | "Control" | "Alt" | "Meta") {
                return;
            }
            let typing = ev
                .target()
                .and_then(|t| t.dyn_into::<leptos::web_sys::Element>().ok())
                .is_some_and(|el| el.closest(TYPING).ok().flatten().is_some());
            let dialog = document()
                .query_selector("dialog[open]")
                .ok()
                .flatten()
                .is_some();
            let now = ev.time_stamp();
            let after_g = prefix_at
                .get_value()
                .is_some_and(|at| now - at <= PREFIX_MS);
            prefix_at.set_value(None);
            let action = key_action(&KeyPress {
                key: &key,
                ctrl: ev.ctrl_key(),
                meta: ev.meta_key(),
                alt: ev.alt_key(),
                shift: ev.shift_key(),
                repeat: ev.repeat(),
                typing,
                dialog,
                after_g,
            });
            // Nothing to act on while the engagement is unknown or missing.
            if !known.get_untracked() {
                return;
            }
            match action {
                KeyAction::None => return,
                KeyAction::Capture if !can.get_untracked() => return,
                KeyAction::Capture => capture_open.set(true),
                KeyAction::Command => command_open.set(true),
                KeyAction::Keys => keys_open.set(true),
                KeyAction::Prefix => prefix_at.set_value(Some(now)),
                KeyAction::Go(path) => {
                    if let Some(eid) = id.get_untracked() {
                        navigate(&page_href(eid, path), Default::default());
                    }
                }
            }
            // Ours: keep the key out of the field a dialog is about to focus,
            // and out of the browser's own handling.
            ev.prevent_default();
        });
        on_cleanup(move || handle.remove());
    });

    view! {
        // Only on an engagement that loaded; a missing one shows its
        // not-found page with nothing above it.
        <Transition>
            {move || Suspend::new(async move {
                engagement
                    .await
                    .ok()
                    .map(|e| {
                        view! {
                            <div class=TOOLS>
                                {can_capture(&e)
                                    .then(|| {
                                        view! {
                                            <button
                                                type="button"
                                                class="btn small"
                                                aria-haspopup="dialog"
                                                aria-keyshortcuts="c"
                                                on:click=move |_| capture_open.set(true)
                                            >
                                                "Capture "
                                                <kbd class=KEY aria-hidden="true">"c"</kbd>
                                            </button>
                                        }
                                    })}
                                <button
                                    type="button"
                                    class="btn small"
                                    aria-haspopup="dialog"
                                    aria-keyshortcuts="Control+K Meta+K /"
                                    on:click=move |_| command_open.set(true)
                                >
                                    "Go to\u{2026} "
                                    <kbd class=KEY aria-hidden="true">"/"</kbd>
                                </button>
                                <button
                                    type="button"
                                    class="btn small"
                                    aria-haspopup="dialog"
                                    aria-keyshortcuts="?"
                                    on:click=move |_| keys_open.set(true)
                                >
                                    "Keys "
                                    <kbd class=KEY aria-hidden="true">"?"</kbd>
                                </button>
                            </div>
                        }
                    })
            })}
        </Transition>
        <Modal open=capture_open title="Capture" wide=true>
            <CaptureBox open=capture_open findings=findings/>
        </Modal>
        <Modal open=command_open title="Go to">
            <CommandBox open=command_open capture_open=capture_open findings=findings can=can/>
        </Modal>
        <Modal open=keys_open title="Keys">
            <KeySheet open=keys_open/>
        </Modal>
    }
}

/// Sends the capture form, with its file, to `POST /capture`.
#[cfg(feature = "hydrate")]
async fn upload(form: leptos::web_sys::HtmlFormElement) -> Result<CaptureSaved, String> {
    use leptos::web_sys;
    use wasm_bindgen_futures::JsFuture;

    const FAILED: &str = "The file could not be sent. Check the connection and try again.";
    let failed = |_| FAILED.to_owned();
    let data = web_sys::FormData::new_with_form(&form).map_err(failed)?;
    let init = web_sys::RequestInit::new();
    init.set_method("POST");
    init.set_body(&data);
    let response = JsFuture::from(window().fetch_with_str_and_init("/capture", &init))
        .await
        .map_err(failed)?;
    let response: web_sys::Response = response.dyn_into().map_err(failed)?;
    let body = JsFuture::from(response.text().map_err(failed)?)
        .await
        .ok()
        .and_then(|text| text.as_string())
        .unwrap_or_default();
    if response.ok() {
        leptos::serde_json::from_str(&body).map_err(|_| FAILED.to_owned())
    } else if response.status() == 413 {
        Err("The file is larger than the upload limit.".to_owned())
    } else if body.trim().is_empty() {
        Err(format!(
            "The file was not saved (the server answered {}).",
            response.status()
        ))
    } else {
        Err(body)
    }
}

/// The capture form: a title, pasted text or one file, and an optional
/// finding. It stays open after saving, ready for the next item.
#[component]
fn CaptureBox(open: RwSignal<bool>, findings: RwSignal<Vec<FindingOption>>) -> impl IntoView {
    let id = use_id("id");
    let title = RwSignal::new(String::new());
    let text = RwSignal::new(String::new());
    let finding = RwSignal::new(None::<i64>);
    // Name of the file waiting to be sent; with one, the text is not used.
    let chosen = RwSignal::new(None::<String>);
    let dragging = RwSignal::new(false);
    let busy = RwSignal::new(false);
    let outcome = RwSignal::new(None::<Result<CaptureSaved, String>>);
    let form = NodeRef::<leptos::html::Form>::new();
    let file_input = NodeRef::<leptos::html::Input>::new();
    let text_area = NodeRef::<leptos::html::Textarea>::new();

    let drop_file = move || {
        chosen.set(None);
        if let Some(input) = file_input.get_untracked() {
            input.set_value("");
        }
    };
    let clear = move || {
        title.set(String::new());
        text.set(String::new());
        drop_file();
    };
    // The last message belongs to the last visit.
    Effect::new(move |_| {
        if open.get() {
            outcome.set(None);
        }
    });
    // Another engagement: nothing typed for this one carries over.
    Effect::new(move |_| {
        id.track();
        clear();
        finding.set(None);
        outcome.set(None);
    });

    let done = move |result: Result<CaptureSaved, String>| {
        busy.set(false);
        if result.is_ok() {
            clear();
            announce_captured();
            if let Some(area) = text_area.get_untracked() {
                let _ = area.focus();
            }
        }
        outcome.set(Some(result));
    };
    let on_submit = move |ev: ev::SubmitEvent| {
        ev.prevent_default();
        let Some(eid) = id.get_untracked() else {
            return;
        };
        if busy.get_untracked() {
            return;
        }
        if chosen.with_untracked(Option::is_some) {
            // The whole form goes to /capture: id, title, finding and file.
            #[cfg(feature = "hydrate")]
            if let Some(form) = form.get_untracked() {
                busy.set(true);
                leptos::task::spawn_local(async move { done(upload(form).await) });
            }
        } else {
            busy.set(true);
            let (title, text, finding) = (
                title.get_untracked(),
                text.get_untracked(),
                finding.get_untracked(),
            );
            leptos::task::spawn_local(async move {
                done(
                    capture_text(eid, title, text, finding)
                        .await
                        .map_err(|e| err_text(&e)),
                );
            });
        }
    };

    // A pasted or dropped file becomes the file to send.
    #[cfg(feature = "hydrate")]
    let take_file = move |data: Option<leptos::web_sys::DataTransfer>| -> bool {
        let Some(files) = data.and_then(|d| d.files()) else {
            return false;
        };
        let Some(file) = files.get(0) else {
            return false;
        };
        let Some(input) = file_input.get_untracked() else {
            return false;
        };
        input.set_files(Some(&files));
        chosen.set(Some(file.name()));
        true
    };
    let on_paste = move |ev: ev::ClipboardEvent| {
        #[cfg(feature = "hydrate")]
        {
            let data = ev.clipboard_data();
            // Spreadsheets and word processors put a picture next to the text
            // they copy: with text on the clipboard, the paste is text.
            let pasted = data
                .as_ref()
                .and_then(|d| d.get_data("text/plain").ok())
                .filter(|t| !t.is_empty());
            match pasted {
                Some(pasted) => {
                    // Into a field it goes by itself; from anywhere else in
                    // the box it goes to the text.
                    let tag = event_target::<leptos::web_sys::Element>(&ev).tag_name();
                    if !matches!(tag.as_str(), "INPUT" | "TEXTAREA") {
                        ev.prevent_default();
                        drop_file();
                        text.set(pasted);
                    }
                }
                None => {
                    if take_file(data) {
                        ev.prevent_default();
                    }
                }
            }
        }
        #[cfg(not(feature = "hydrate"))]
        let _ = ev;
    };
    let on_drop = move |ev: ev::DragEvent| {
        // Without this the browser would navigate away to a dropped file.
        ev.prevent_default();
        dragging.set(false);
        #[cfg(feature = "hydrate")]
        take_file(ev.data_transfer());
    };
    // Ctrl+Enter or Cmd+Enter saves from anywhere in the box.
    let on_keydown = move |ev: ev::KeyboardEvent| {
        if (ev.ctrl_key() || ev.meta_key())
            && ev.key() == "Enter"
            && let Some(form) = form.get_untracked()
        {
            ev.prevent_default();
            let _ = form.request_submit();
        }
    };
    let nothing = move || chosen.with(Option::is_none) && text.with(|t| t.trim().is_empty());

    view! {
        <form
            node_ref=form
            on:submit=on_submit
            on:paste=on_paste
            on:drop=on_drop
            on:dragover=move |ev: ev::DragEvent| ev.prevent_default()
            on:keydown=on_keydown
        >
            <input type="hidden" name="id" value=move || id.get().map(|id| id.to_string())/>
            <div class="form-grid">
                <div class="field wide">
                    <label for="cap-title">"Title"</label>
                    <input
                        id="cap-title"
                        name="title"
                        maxlength="300"
                        autocomplete="off"
                        aria-describedby="cap-title-help"
                        prop:value=move || title.get()
                        on:input=move |ev| title.set(event_target_value(&ev))
                    />
                    <span id="cap-title-help" class="help">
                        "Optional. Left empty, the first line of the text or the name of the file is used."
                    </span>
                </div>
                <div class="field wide" hidden=move || chosen.with(Option::is_some)>
                    <label for="cap-text">"Text"</label>
                    <textarea
                        node_ref=text_area
                        id="cap-text"
                        rows="8"
                        class="mono"
                        spellcheck="false"
                        autofocus
                        aria-describedby="cap-text-help"
                        prop:value=move || text.get()
                        on:input=move |ev| text.set(event_target_value(&ev))
                    ></textarea>
                    <span id="cap-text-help" class="help">
                        "Paste command output, or an HTTP request followed by its response. Pasting an image or a file takes the file instead."
                    </span>
                </div>
                <label
                    class=DROPZONE
                    class:dragging=move || dragging.get()
                    on:dragover=move |_| dragging.set(true)
                    on:dragleave=move |_| dragging.set(false)
                >
                    <input
                        node_ref=file_input
                        id="cap-file"
                        class="sr-only"
                        name="file"
                        type="file"
                        aria-describedby="cap-file-help"
                        on:change=move |_| {
                            // The browser's value is a fake path ending in the file name.
                            let value = file_input.get_untracked().map(|i| i.value()).unwrap_or_default();
                            let name = value.rsplit(['\\', '/']).next().unwrap_or_default();
                            chosen.set((!name.is_empty()).then(|| name.to_owned()));
                        }
                    />
                    <span>
                        "Drop or paste an image or a file here, or "
                        <span class="text-action [text-decoration:underline]">"select a file"</span>
                        "."
                    </span>
                    {move || chosen.get().map(|name| view! { <span class="mono max-w-full font-[600] wrap-anywhere">{name}</span> })}
                    <span id="cap-file-help" class="help">
                        "An image is kept as a screenshot; any other file is hashed and only offered as a download."
                    </span>
                </label>
                <div class="field wide" hidden=move || chosen.with(Option::is_none)>
                    <button type="button" class="btn small self-start" on:click=move |_| drop_file()>
                        "Remove the file and capture text"
                    </button>
                </div>
                <FindingSelect
                    id="cap-finding"
                    label="Attach to"
                    none="Unsorted: decide later"
                    findings=findings
                    selected=finding
                />
            </div>
            {move || {
                outcome
                    .get()
                    .map(|result| match result {
                        Err(msg) => view! { <p class="form-error" role="alert">{msg}</p> }.into_any(),
                        Ok(saved) => {
                            let (lead, href, name) = saved_message(&saved, id.get().unwrap_or_default());
                            view! {
                                <p class="form-ok" role="status">
                                    {lead}
                                    <a class="wrap-anywhere" href=href>{name}</a>
                                    "."
                                </p>
                            }
                                .into_any()
                        }
                    })
            }}
            <div class="modal-actions">
                <button type="button" class="btn" on:click=move |_| open.set(false)>
                    "Close"
                </button>
                <button
                    class="btn primary"
                    type="submit"
                    disabled=move || busy.get() || nothing()
                    aria-busy=move || busy.get().to_string()
                >
                    {move || if busy.get() { "Saving\u{2026}" } else { "Capture" }}
                </button>
            </div>
        </form>
    }
}

/// The command box: one input, and under it the pages, findings and actions
/// that match. Arrow keys move, Enter goes, Escape closes the dialog.
#[component]
fn CommandBox(
    open: RwSignal<bool>,
    capture_open: RwSignal<bool>,
    findings: RwSignal<Vec<FindingOption>>,
    can: RwSignal<bool>,
) -> impl IntoView {
    let id = use_id("id");
    let navigate = use_navigate();
    let query = RwSignal::new(String::new());
    let active = RwSignal::new(0usize);
    let list = NodeRef::<leptos::html::Ul>::new();
    let rows = Memo::new(move |_| findings.with(|f| commands(&query.get(), f, can.get())));
    let option_id = |i: usize| format!("cmd-opt-{i}");
    // Every visit starts empty.
    Effect::new(move |_| {
        if open.get() {
            query.set(String::new());
            active.set(0);
        }
    });
    // Keep the chosen row in view while the arrow keys move it.
    Effect::new(move |_| {
        let i = active.get();
        let row = document()
            .get_element_by_id(&option_id(i))
            .and_then(|el| el.dyn_into::<leptos::web_sys::HtmlElement>().ok());
        if let (Some(list), Some(row)) = (list.get_untracked(), row) {
            let (top, bottom) = (row.offset_top(), row.offset_top() + row.offset_height());
            if top < list.scroll_top() {
                list.set_scroll_top(top);
            } else if bottom > list.scroll_top() + list.client_height() {
                list.set_scroll_top(bottom - list.client_height());
            }
        }
    });

    let run = move |command: Command| {
        open.set(false);
        let Some(eid) = id.get_untracked() else {
            return;
        };
        match command.href(eid) {
            Some(href) => navigate(&href, Default::default()),
            None => capture_open.set(can.get_untracked()),
        }
    };
    let on_keydown = {
        let run = run.clone();
        move |ev: ev::KeyboardEvent| {
            if ev.is_composing() {
                return;
            }
            let all = rows.get_untracked();
            let n = all.len();
            match ev.key().as_str() {
                "ArrowDown" if n > 0 => {
                    ev.prevent_default();
                    active.update(|i| *i = (*i + 1) % n);
                }
                "ArrowUp" if n > 0 => {
                    ev.prevent_default();
                    active.update(|i| *i = (*i + n - 1) % n);
                }
                "Enter" => {
                    ev.prevent_default();
                    if let Some(command) = all.into_iter().nth(active.get_untracked()) {
                        run(command);
                    }
                }
                _ => {}
            }
        }
    };
    // Outside the listbox, so screen readers announce it (a listbox may only
    // contain options).
    let status = move || match rows.with(Vec::len) {
        0 => "Nothing matches. Type two or more characters to search everything.".to_owned(),
        1 => "1 match".to_owned(),
        n => format!("{n} matches"),
    };

    view! {
        <div class="field">
            <label for="cmd-input">"Page, finding or action"</label>
            <input
                id="cmd-input"
                type="text"
                role="combobox"
                autofocus
                autocomplete="off"
                spellcheck="false"
                aria-autocomplete="list"
                aria-controls="cmd-list"
                aria-describedby="cmd-status"
                aria-expanded="true"
                aria-activedescendant=move || (!rows.with(Vec::is_empty)).then(|| option_id(active.get()))
                prop:value=move || query.get()
                on:input=move |ev| {
                    query.set(event_target_value(&ev));
                    active.set(0);
                }
                on:keydown=on_keydown
            />
        </div>
        <ul id="cmd-list" node_ref=list class=COMMANDS role="listbox" aria-label="Pages, findings and actions">
            {move || {
                rows.get()
                    .into_iter()
                    .enumerate()
                    .map(|(i, command)| {
                        let run = run.clone();
                        let label = command.label();
                        let hint = command.hint();
                        view! {
                            <li
                                id=option_id(i)
                                class=COMMAND
                                role="option"
                                aria-selected=move || (active.get() == i).to_string()
                                on:mousemove=move |_| {
                                    if active.get_untracked() != i {
                                        active.set(i);
                                    }
                                }
                                on:click=move |_| run(command.clone())
                            >
                                <span class="min-w-0 flex-1 truncate">{label}</span>
                                <span class="muted text-xs">{hint}</span>
                            </li>
                        }
                    })
                    .collect_view()
            }}
        </ul>
        <p id="cmd-status" class="help" role="status">{status}</p>
    }
}

/// The sheet that lists the keys. A normal dialog: Escape or Close leaves it.
#[component]
fn KeySheet(open: RwSignal<bool>) -> impl IntoView {
    view! {
        <dl class=SHEET>
            <dt><kbd class=KEY>"c"</kbd></dt>
            <dd class="m-0">"Capture evidence (when you can add evidence here)"</dd>
            <dt>
                <kbd class=KEY>"/"</kbd>
                " or "
                <kbd class=KEY>"Ctrl"</kbd>
                " "
                <kbd class=KEY>"K"</kbd>
                " or "
                <kbd class=KEY>"\u{2318}"</kbd>
                " "
                <kbd class=KEY>"K"</kbd>
            </dt>
            <dd class="m-0">"Go to a page or a finding, start a capture, or search"</dd>
            <dt><kbd class=KEY>"?"</kbd></dt>
            <dd class="m-0">"This list"</dd>
            {GO_KEYS
                .iter()
                .map(|(key, label, _)| {
                    view! {
                        <dt>
                            <kbd class=KEY>"g"</kbd>
                            " then "
                            <kbd class=KEY>{*key}</kbd>
                        </dt>
                        <dd class="m-0">{*label}</dd>
                    }
                })
                .collect_view()}
            <dt>
                <kbd class=KEY>"\u{2191}"</kbd>
                " "
                <kbd class=KEY>"\u{2193}"</kbd>
                " "
                <kbd class=KEY>"Enter"</kbd>
            </dt>
            <dd class="m-0">"In the Go to box: move, then go"</dd>
            <dt>
                <kbd class=KEY>"Ctrl"</kbd>
                " "
                <kbd class=KEY>"Enter"</kbd>
            </dt>
            <dd class="m-0">"In the capture box: save (\u{2318} Enter on a Mac)"</dd>
            <dt><kbd class=KEY>"Esc"</kbd></dt>
            <dd class="m-0">"Close a dialog"</dd>
        </dl>
        <p class="help">
            "Keys do nothing while you type in a field or while a dialog is open. Everything here is also a button or a link on the page."
        </p>
        <div class="modal-actions">
            <button type="button" class="btn" autofocus on:click=move |_| open.set(false)>
                "Close"
            </button>
        </div>
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{EvidenceKind, Role};

    fn press(key: &str) -> KeyPress<'_> {
        KeyPress {
            key,
            ..KeyPress::default()
        }
    }

    #[test]
    fn single_keys_open_the_boxes_and_g_goes_to_pages() {
        assert_eq!(key_action(&press("c")), KeyAction::Capture);
        assert_eq!(key_action(&press("/")), KeyAction::Command);
        assert_eq!(key_action(&press("g")), KeyAction::Prefix);
        assert_eq!(key_action(&press("x")), KeyAction::None);
        // `?` is typed with Shift on most layouts: Shift alone is no modifier here.
        let question = KeyPress {
            shift: true,
            ..press("?")
        };
        assert_eq!(key_action(&question), KeyAction::Keys);
        // Shift+C is another key, not the shortcut.
        assert_eq!(key_action(&press("C")), KeyAction::None);

        for (key, path) in [
            ("f", "findings"),
            ("c", "checklist"),
            ("l", "oplog"),
            ("o", ""),
            ("h", "handoff"),
            ("u", "unsorted"),
        ] {
            let second = KeyPress {
                after_g: true,
                ..press(key)
            };
            assert_eq!(key_action(&second), KeyAction::Go(path), "g {key}");
        }
        // After `g`, any other key does nothing, also one that acts alone.
        for key in ["x", "/", "?", "g"] {
            let second = KeyPress {
                after_g: true,
                ..press(key)
            };
            assert_eq!(key_action(&second), KeyAction::None, "g {key}");
        }
    }

    #[test]
    fn keys_never_fire_while_typing_in_a_dialog_or_with_a_modifier() {
        for key in ["c", "/", "?", "g", "k"] {
            for blocked in [
                KeyPress {
                    typing: true,
                    ..press(key)
                },
                KeyPress {
                    dialog: true,
                    ..press(key)
                },
                KeyPress {
                    alt: true,
                    ..press(key)
                },
                KeyPress {
                    repeat: true,
                    ..press(key)
                },
                KeyPress {
                    typing: true,
                    ctrl: true,
                    ..press(key)
                },
                KeyPress {
                    dialog: true,
                    meta: true,
                    ..press(key)
                },
                KeyPress {
                    typing: true,
                    after_g: true,
                    ..press(key)
                },
            ] {
                assert_eq!(key_action(&blocked), KeyAction::None, "{blocked:?}");
            }
        }
        // No single key acts with Ctrl or Cmd held: copy, find, reload and
        // the rest stay with the browser.
        for key in ["c", "/", "?", "g", "f", "r"] {
            for held in [
                KeyPress {
                    ctrl: true,
                    ..press(key)
                },
                KeyPress {
                    meta: true,
                    ..press(key)
                },
                KeyPress {
                    ctrl: true,
                    after_g: true,
                    ..press(key)
                },
            ] {
                assert_eq!(key_action(&held), KeyAction::None, "{held:?}");
            }
        }
    }

    #[test]
    fn ctrl_or_cmd_k_opens_the_command_box() {
        let ctrl = KeyPress {
            ctrl: true,
            ..press("k")
        };
        let cmd = KeyPress {
            meta: true,
            ..press("K")
        };
        assert_eq!(key_action(&ctrl), KeyAction::Command);
        assert_eq!(key_action(&cmd), KeyAction::Command);
        // Plain k, both modifiers, or with Shift or Alt: not ours.
        for other in [
            press("k"),
            KeyPress {
                ctrl: true,
                meta: true,
                ..press("k")
            },
            KeyPress {
                ctrl: true,
                shift: true,
                ..press("K")
            },
            KeyPress {
                ctrl: true,
                alt: true,
                ..press("k")
            },
        ] {
            assert_eq!(key_action(&other), KeyAction::None, "{other:?}");
        }
    }

    #[test]
    fn the_key_sheet_and_the_command_box_name_real_pages() {
        for (_, label, path) in GO_KEYS {
            assert!(PAGES.contains(&(*label, *path)), "{label}");
        }
        assert_eq!(page_href(7, ""), "/engagements/7");
        assert_eq!(page_href(7, "oplog"), "/engagements/7/oplog");
    }

    fn finding(id: i64, title: &str) -> FindingOption {
        FindingOption {
            id,
            title: title.into(),
        }
    }

    #[test]
    fn the_command_box_lists_pages_findings_actions_and_search() {
        let findings = [finding(1, "SQL injection in login"), finding(2, "Weak TLS")];
        // Nothing typed: every page and the action, no findings, no search.
        let all = commands("", &findings, true);
        assert_eq!(all.len(), PAGES.len() + 1);
        assert_eq!(all[0], Command::Page("Overview", ""));
        assert_eq!(all.last(), Some(&Command::Capture));
        assert!(!commands("", &findings, false).contains(&Command::Capture));

        let found = commands(" LOG ", &findings, true);
        assert_eq!(
            found,
            [
                Command::Page("Operation log", "oplog"),
                Command::Finding(findings[0].clone()),
                Command::Search("LOG".into()),
            ]
        );
        assert_eq!(
            commands("capt", &findings, true),
            [Command::Capture, Command::Search("capt".into())]
        );
        assert_eq!(
            commands("capt", &findings, false),
            [Command::Search("capt".into())]
        );
        // One character is too short for the workspace search.
        assert!(
            !commands("w", &findings, true)
                .iter()
                .any(|c| matches!(c, Command::Search(_)))
        );
        let many: Vec<FindingOption> = (0..20).map(|i| finding(i, "XSS")).collect();
        let listed = commands("xss", &many, true);
        assert_eq!(
            listed
                .iter()
                .filter(|c| matches!(c, Command::Finding(_)))
                .count(),
            MAX_FINDINGS
        );

        assert_eq!(
            Command::Page("Team", "members").href(3).as_deref(),
            Some("/engagements/3/members")
        );
        assert_eq!(
            Command::Finding(finding(9, "x")).href(3).as_deref(),
            Some("/engagements/3/findings/9")
        );
        assert_eq!(Command::Capture.href(3), None);
        assert_eq!(
            Command::Search("a b&c=d/é".into()).href(3).as_deref(),
            Some("/search?q=a%20b%26c%3Dd%2F%C3%A9")
        );
    }

    #[test]
    fn a_filtered_select_keeps_its_chosen_finding() {
        let findings = [finding(1, "SQL injection"), finding(2, "Weak TLS")];
        assert_eq!(matching(&findings, "", None).len(), 2);
        assert_eq!(matching(&findings, "tls", None), [findings[1].clone()]);
        assert_eq!(matching(&findings, "tls", Some(1)).len(), 2);
        assert!(matching(&findings, "nothing", None).is_empty());
    }

    fn engagement(role: Role) -> Engagement {
        Engagement {
            id: 1,
            name: "E".into(),
            client: "C".into(),
            kind: "K".into(),
            starts_on: String::new(),
            ends_on: String::new(),
            status: EngagementStatus::ALL[0],
            scope: String::new(),
            role,
            custom_fields: Vec::new(),
            managed_by: None,
            handoff: None,
        }
    }

    #[test]
    fn capture_is_for_contributors_on_an_open_unlocked_engagement() {
        assert!(can_capture(&engagement(Role::Pm)));
        assert!(can_capture(&engagement(Role::Pentester)));
        assert!(!can_capture(&engagement(Role::Viewer)));
        let closed = Engagement {
            status: EngagementStatus::Closed,
            ..engagement(Role::Pm)
        };
        assert!(!can_capture(&closed));
        // A field copy takes captures until its final return was sent.
        let field = Engagement {
            managed_by: Some("abcd".into()),
            handoff: Some("issued".into()),
            ..engagement(Role::Pentester)
        };
        assert!(can_capture(&field));
        let locked = Engagement {
            handoff: Some("returned".into()),
            ..field
        };
        assert!(!can_capture(&locked));
    }

    #[test]
    fn the_message_says_where_the_item_went() {
        let saved = |reused, place| CaptureSaved {
            evidence_id: 5,
            kind: EvidenceKind::Http,
            reused,
            place,
        };
        assert_eq!(
            saved_message(&saved(false, CapturePlace::Unsorted), 2),
            (
                "HTTP saved to ".to_owned(),
                "/engagements/2/unsorted".to_owned(),
                "Unsorted".to_owned()
            )
        );
        assert_eq!(
            saved_message(&saved(true, CapturePlace::Finding(finding(4, "XSS"))), 2),
            (
                "Already on this engagement: it is on finding ".to_owned(),
                "/engagements/2/findings/4".to_owned(),
                "XSS".to_owned()
            )
        );
        assert_eq!(
            saved_message(&saved(true, CapturePlace::Checklist), 2).1,
            "/engagements/2/checklist"
        );
    }
}
