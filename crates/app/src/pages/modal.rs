//! Modal dialogs on the browser's native `<dialog>`: `showModal()` gives focus
//! moving into the dialog, Escape to close, an inert page behind it and the top
//! layer, and closing returns focus to the control that opened it.

use std::sync::atomic::{AtomicUsize, Ordering};

use leptos::prelude::*;

static NEXT_MODAL_ID: AtomicUsize = AtomicUsize::new(1);

// Layout of the dialog, as Tailwind utilities.

/// The `<dialog>`: a box in the middle of the screen, a full-screen sheet on
/// phones. `modal` stays for what main.css still owns: the border (red for
/// `modal-danger`), the backdrop and the opening animation.
const DIALOG: &str = "modal max-h-[min(85dvh,860px)] overflow-hidden rounded-base bg-panel p-0 text-left whitespace-normal text-ink [box-shadow:var(--shadow-float)] max-sm:inset-0 max-sm:m-0 max-sm:h-full max-sm:max-h-full max-sm:w-full max-sm:max-w-full max-sm:rounded-none [&[open]]:flex [&[open]]:flex-col";
/// The column inside the dialog: title, then the body, which scrolls.
const BOX: &str = "relative flex min-h-0 flex-auto flex-col gap-0 p-0 max-sm:h-full";
/// The heading, with room at the right for the close button.
const TITLE: &str = "m-0 shrink-0 border-b border-b-rule bg-panel pt-4 pr-[calc(var(--control-h)+var(--space-3)+var(--space-2))] pb-3 pl-5 text-lg leading-[1.3] wrap-anywhere max-sm:pt-3 max-sm:pl-4 pointer-coarse:pr-[calc(44px+var(--space-3)+var(--space-2))]";
/// The scrolling part. With a `modal-actions` row the row sits flush at the
/// bottom, so the body has no padding under it. `modal-body` stays: main.css
/// lays out the forms and paragraphs that callers put inside.
const BODY: &str = "modal-body flex min-h-0 min-w-0 flex-auto flex-col gap-3 overflow-y-auto overscroll-contain px-5 pt-4 pb-5 max-sm:p-4 has-[.modal-actions]:pb-0 has-[.modal-actions]:scroll-pb-[4.5rem] max-sm:has-[.modal-actions]:pb-0";
/// The "×" button in the top right corner.
const CLOSE: &str = "absolute top-3 right-3 grid size-(--control-h) cursor-pointer place-items-center rounded-base border border-transparent [background:none] text-[20px] leading-[1] text-ink-muted pointer-coarse:top-2 pointer-coarse:size-[44px] motion-safe:[transition:background-color_120ms_ease,border-color_120ms_ease,color_120ms_ease,transform_120ms_ease] focus-visible:[outline:2px_solid_var(--color-focus)] focus-visible:outline-offset-2 [&:active]:[transform:scale(0.96)] [&:hover]:border-control-edge [&:hover]:bg-raised [&:hover]:text-ink";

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
    // The widest that applies; never wider than the screen less a margin.
    let width = if xl {
        "w-[min(980px,calc(100vw-32px))]"
    } else if wide {
        "w-[min(720px,calc(100vw-32px))]"
    } else {
        "w-[min(480px,calc(100vw-32px))]"
    };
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
            class=format!("{DIALOG} {width}")
            class:modal-danger=danger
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
            <div class=BOX>
                <h2 id=title_id class=TITLE>{move || title.get()}</h2>
                <div class=BODY>{children()}</div>
                // Last in the DOM so a form's first field gets focus first.
                <button type="button" class=CLOSE aria-label="Close" on:click=move |_| open.set(false)>
                    <span aria-hidden="true">"\u{00D7}"</span>
                </button>
            </div>
        </dialog>
    }
}
