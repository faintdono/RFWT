//! Modal dialogs on the browser's native `<dialog>`: `showModal()` gives focus
//! moving into the dialog, Escape to close, an inert page behind it and the top
//! layer, and closing returns focus to the control that opened it.

use leptos::prelude::*;

/// A modal dialog, shown while `open` is true. Its content stays mounted while
/// closed, so a half-filled form survives Escape or a click outside. Put
/// `autofocus` on the control that should get focus when it opens; otherwise
/// the first field does.
#[component]
pub fn Modal(
    open: RwSignal<bool>,
    /// Heading, also the dialog's accessible name.
    #[prop(into)]
    title: String,
    /// Destructive confirmation: announced as an alert dialog, red edge.
    #[prop(optional)]
    danger: bool,
    /// Room for longer forms.
    #[prop(optional)]
    wide: bool,
    children: Children,
) -> impl IntoView {
    let dialog = NodeRef::<leptos::html::Dialog>::new();
    let name = title.clone();
    Effect::new(move |_| {
        let want = open.get();
        if let Some(d) = dialog.get() {
            if want && !d.open() {
                let _ = d.show_modal();
            } else if !want && d.open() {
                d.close();
            }
        }
    });

    view! {
        <dialog
            node_ref=dialog
            class="modal"
            class:modal-danger=danger
            class:modal-wide=wide
            role=danger.then_some("alertdialog")
            aria-label=name
            // Escape and close() both end here.
            on:close=move |_| open.set(false)
            // A click on the backdrop lands on the dialog element itself.
            on:click=move |ev| {
                let target: leptos::web_sys::Element = event_target(&ev);
                if target.tag_name().eq_ignore_ascii_case("dialog") {
                    open.set(false);
                }
            }
        >
            <div class="modal-box">
                <h2 class="modal-title">{title}</h2>
                <div class="modal-body">{children()}</div>
                // Last in the DOM so a form's first field gets focus first.
                <button type="button" class="modal-close" aria-label="Close" on:click=move |_| open.set(false)>
                    <span aria-hidden="true">"\u{00D7}"</span>
                </button>
            </div>
        </dialog>
    }
}
