//! Modal dialogs on the browser's native `<dialog>`: `showModal()` gives focus
//! moving into the dialog, Escape to close, an inert page behind it and the top
//! layer, and closing returns focus to the control that opened it.

use std::sync::atomic::{AtomicUsize, Ordering};

use leptos::prelude::*;

static NEXT_MODAL_ID: AtomicUsize = AtomicUsize::new(1);

/// A modal dialog, shown while `open` is true. Its content stays mounted while
/// closed, so a half-filled form survives Escape or a click outside. Put
/// `autofocus` on the control that should get focus when it opens; otherwise
/// the first field does.
#[component]
pub fn Modal(
    open: RwSignal<bool>,
    /// Heading, also the dialog's accessible name.
    #[prop(into)]
    title: Signal<String>,
    /// Destructive confirmation: announced as an alert dialog, red edge.
    #[prop(optional)]
    danger: bool,
    /// Room for longer forms.
    #[prop(optional)]
    wide: bool,
    /// Extra-wide dialog for full write-up forms and calculators.
    #[prop(optional)]
    xl: bool,
    children: Children,
) -> impl IntoView {
    let dialog = NodeRef::<leptos::html::Dialog>::new();
    let title_id = format!(
        "modal-title-{}",
        NEXT_MODAL_ID.fetch_add(1, Ordering::Relaxed)
    );
    let labelled_by = title_id.clone();
    let backdrop_down = RwSignal::new(false);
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
            class:modal-xl=xl
            role=danger.then_some("alertdialog")
            aria-labelledby=labelled_by
            // Escape and close() both end here.
            on:close=move |_| open.set(false)
            // Only close when both mousedown and click land on the backdrop (<dialog>),
            // so dragging text selection out of an input never dismisses the form.
            on:mousedown=move |ev| {
                let target: leptos::web_sys::Element = event_target(&ev);
                backdrop_down.set(target.tag_name().eq_ignore_ascii_case("dialog"));
            }
            on:click=move |ev| {
                let target: leptos::web_sys::Element = event_target(&ev);
                if backdrop_down.get_untracked() && target.tag_name().eq_ignore_ascii_case("dialog")
                {
                    open.set(false);
                }
                backdrop_down.set(false);
            }
        >
            <div class="modal-box">
                <h2 id=title_id class="modal-title">{move || title.get()}</h2>
                <div class="modal-body">{children()}</div>
                // Last in the DOM so a form's first field gets focus first.
                <button type="button" class="modal-close" aria-label="Close" on:click=move |_| open.set(false)>
                    <span aria-hidden="true">"\u{00D7}"</span>
                </button>
            </div>
        </dialog>
    }
}
