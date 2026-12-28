//! The PM's kebab menu in the engagement bar: quick edit and delete, each in
//! a modal dialog, on every engagement page.

use leptos::prelude::*;

use super::{engagements::EngagementForm, form_status, modal::Modal};
use crate::{
    api::{DeleteEngagement, UpdateEngagement},
    model::Engagement,
};

// Layout of the menu, as Tailwind utilities. The two items keep `kebab-item`:
// main.css styles them, because their font rule depends on its order.

/// The "⋮" button: a square that lights up on hover and while the menu is
/// open. `kebab-toggle` stays for main.css, which hides the browser's own
/// disclosure marker.
const TOGGLE: &str = "kebab-toggle grid size-(--control-h) cursor-pointer place-items-center rounded-base border border-transparent text-lg leading-[1] text-ink-muted [list-style:none] pointer-coarse:size-[44px] motion-safe:[transition:background-color_120ms_ease,border-color_120ms_ease,color_120ms_ease,transform_120ms_ease] focus-visible:[outline:2px_solid_var(--color-focus)] focus-visible:outline-offset-2 [&:active]:[transform:scale(0.96)] [&:hover]:border-control-edge [&:hover]:bg-raised [&:hover]:text-ink [[open]>&]:border-control-edge [[open]>&]:bg-raised [[open]>&]:text-ink";
/// The list that drops from the button, in line with its right edge.
const MENU: &str = "plain absolute top-[calc(100%+6px)] right-0 z-20 flex max-w-[calc(100vw-32px)] min-w-[200px] flex-col gap-0.5 rounded-base border border-rule bg-panel p-1 [box-shadow:var(--shadow-float)] pointer-coarse:gap-2";

/// Which dialogs the menu has open.
#[derive(Clone, Copy)]
pub struct EngagementDialogs {
    pub edit: RwSignal<bool>,
    pub delete: RwSignal<bool>,
}

impl EngagementDialogs {
    pub fn new() -> Self {
        Self {
            edit: RwSignal::new(false),
            delete: RwSignal::new(false),
        }
    }

    pub fn close(&self) {
        self.edit.set(false);
        self.delete.set(false);
    }
}

/// "⋮" button with Edit details and Delete engagement. Only rendered for PMs;
/// the server checks the role again on every action.
#[component]
pub fn EngagementMenu(dialogs: EngagementDialogs) -> impl IntoView {
    let menu = NodeRef::<leptos::html::Details>::new();
    let close = move || {
        if let Some(d) = menu.get_untracked() {
            d.set_open(false);
        }
    };
    // A click outside the menu, or Escape, closes it (browser only).
    Effect::new(move |_| {
        let click = window_event_listener(leptos::ev::click, move |ev| {
            let target: leptos::web_sys::Node = event_target(&ev);
            if let Some(d) = menu.get_untracked()
                && !d.contains(Some(&target))
            {
                d.set_open(false);
            }
        });
        let key = window_event_listener(leptos::ev::keydown, move |ev| {
            if ev.key() == "Escape"
                && let Some(d) = menu.get_untracked()
                && d.open()
            {
                d.set_open(false);
                if let Some(summary) = d.query_selector("summary").ok().flatten()
                    && let Ok(el) = leptos::wasm_bindgen::JsCast::dyn_into::<
                        leptos::web_sys::HtmlElement,
                    >(summary)
                {
                    let _ = el.focus();
                }
            }
        });
        on_cleanup(move || {
            click.remove();
            key.remove();
        });
    });
    // Focus the ⋮ button before opening, so closing the dialog returns there
    // and not to the hidden menu item.
    let open = move |which: RwSignal<bool>| {
        close();
        if let Some(summary) = menu
            .get_untracked()
            .and_then(|d| d.query_selector("summary").ok().flatten())
            && let Ok(el) =
                leptos::wasm_bindgen::JsCast::dyn_into::<leptos::web_sys::HtmlElement>(summary)
        {
            let _ = el.focus();
        }
        which.set(true);
    };

    view! {
        // Right after the role block, which sits at the far end of the bar. On
        // small phones the bar wraps and the menu goes to the end of its line.
        <details class="relative ml-0 max-sm:ml-auto" node_ref=menu>
            <summary class=TOGGLE aria-label="Engagement actions" title="Engagement actions">
                <span aria-hidden="true">"\u{22EE}"</span>
            </summary>
            <ul class=MENU>
                <li>
                    <button type="button" class="kebab-item" aria-haspopup="dialog" on:click=move |_| open(dialogs.edit)>
                        "Edit details"
                    </button>
                </li>
                <li>
                    <button type="button" class="kebab-item danger" aria-haspopup="dialog" on:click=move |_| open(dialogs.delete)>
                        "Delete engagement"
                    </button>
                </li>
            </ul>
        </details>
    }
}

/// The edit and delete dialogs. Mounted closed, so opening them is instant.
#[component]
pub fn EngagementModals(
    engagement: Engagement,
    dialogs: EngagementDialogs,
    update: ServerAction<UpdateEngagement>,
) -> impl IntoView {
    let delete = ServerAction::<DeleteEngagement>::new();
    let for_edit = engagement.clone();
    view! {
        <Modal open=dialogs.edit title="Edit engagement" wide=true>
            <EngagementForm engagement=for_edit action=update autofocus=true cancel=dialogs.edit/>
        </Modal>
        <Modal open=dialogs.delete title="Delete this engagement?" danger=true>
            <DeleteForm engagement=engagement delete=delete cancel=dialogs.delete/>
        </Modal>
    }
}

#[component]
fn DeleteForm(
    engagement: Engagement,
    delete: ServerAction<DeleteEngagement>,
    cancel: RwSignal<bool>,
) -> impl IntoView {
    let typed = RwSignal::new(String::new());
    let form = NodeRef::<leptos::html::Form>::new();
    let show_status = RwSignal::new(false);
    Effect::new(move |_| {
        if !cancel.get() {
            if let Some(f) = form.get_untracked() {
                f.reset();
            }
            typed.set(String::new());
            show_status.set(false);
        }
    });
    let name = engagement.name.clone();
    let matches = move || typed.with(|t| t.trim() == name.trim());

    view! {
        <p>
            "This permanently removes every finding, piece of evidence and uploaded file, the checklists with their notes and comments, and the operation log. Members lose access and engagement API tokens are revoked. It cannot be undone."
        </p>
        <p class="muted">
            "The activity log is kept as the record that the engagement existed and who deleted it. Need a copy first? Download the "
            <a href=format!("/engagements/{}/export.json", engagement.id) download="">"full export (JSON)"</a>
            "."
        </p>
        <ActionForm action=delete node_ref=form on:submit=move |_| show_status.set(true)>
            <input type="hidden" name="id" value=engagement.id/>
            <div class="field">
                <label for="bar-delete-name">
                    "Type " <strong class="mono">{engagement.name.clone()}</strong> " to confirm"
                </label>
                <input
                    id="bar-delete-name"
                    name="confirm_name"
                    autofocus
                    autocomplete="off"
                    spellcheck="false"
                    required
                    on:input=move |ev| typed.set(event_target_value(&ev))
                />
            </div>
            {move || show_status.get().then(|| form_status(delete.value(), None))}
            <div class="modal-actions">
                <button type="button" class="btn" on:click=move |_| cancel.set(false)>
                    "Keep engagement"
                </button>
                <button
                    class="btn danger"
                    type="submit"
                    disabled=move || !matches() || delete.pending().get()
                    aria-busy=move || delete.pending().get().to_string()
                >
                    {move || if delete.pending().get() { "Deleting…" } else { "Delete engagement" }}
                </button>
            </div>
        </ActionForm>
    }
}
