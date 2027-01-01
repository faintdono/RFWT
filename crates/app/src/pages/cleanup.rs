//! Cleanup list: what testing left on targets and whether it is gone.

use leptos::prelude::*;
use leptos_meta::Title;

use super::{
    ConfirmDelete, Loading, action_error, error_view, form_status, modal::Modal, ok_version,
    use_engagement, use_id, with_id,
};
use super::{PAGE_ACTIONS, PAGE_HEADER, PAGE_META, PAGE_TITLE};
use crate::{
    api::{AddCleanupItem, DeleteCleanupItem, SetCleanupStatus, list_cleanup},
    model::{CleanupItem, CleanupKind, CleanupStatus},
};

/// A line of parts that wraps: chips and text, or the fields of a small form.
const LINE: &str = "flex flex-wrap items-center gap-2";

#[component]
pub fn CleanupPage() -> impl IntoView {
    let id = use_id("id");
    let live = super::live::use_live(id);
    let engagement = use_engagement();
    let add = ServerAction::<AddCleanupItem>::new();
    let set = ServerAction::<SetCleanupStatus>::new();
    let remove = ServerAction::<DeleteCleanupItem>::new();
    let items = Resource::new(
        move || {
            (
                id.get(),
                add.version().get(),
                set.version().get(),
                remove.version().get(),
                live.tick(),
            )
        },
        |(id, ..)| with_id(id, list_cleanup),
    );
    let adding = RwSignal::new(false);
    let form = NodeRef::<leptos::html::Form>::new();
    Effect::new(move |prev: Option<usize>| {
        let v = add.version().get();
        if prev.is_some_and(|p| p != v) && matches!(add.value().get_untracked(), Some(Ok(()))) {
            if let Some(f) = form.get_untracked() {
                f.reset();
            }
            adding.set(false);
        }
        v
    });

    view! {
        <super::live::LiveNote live=live/>
        <Transition fallback=Loading>
            {move || Suspend::new(async move {
                let (e, list) = match (engagement.await, items.await) {
                    (Ok(e), Ok(l)) => (e, l),
                    (Err(err), _) | (_, Err(err)) => return error_view(err),
                };
                let eid = e.id;
                let can = e.role.can_contribute();
                let present = list.iter().filter(|i| i.status == CleanupStatus::Present).count();
                view! {
                    <Title text=crate::pages::title_text(format!("Cleanup | {} | RFWT", e.name))/>
                    <header class=PAGE_HEADER>
                        <div class=PAGE_TITLE>
                            <h1>"Cleanup"</h1>
                            <p class=PAGE_META>
                                <span class="num">{present}</span>
                                " still on targets · "
                                <span class="num">{list.len()}</span>
                                " recorded"
                            </p>
                        </div>
                        <div class=PAGE_ACTIONS>
                            {can.then(|| view! {
                                <button type="button" class="btn primary" aria-haspopup="dialog" on:click=move |_| adding.set(true)>
                                    "Add item"
                                </button>
                            })}
                        </div>
                    </header>
                    {form_status(set.value(), None)}
                    {if list.is_empty() {
                        view! {
                            <div class="empty">
                                <h2>"Nothing recorded"</h2>
                                <p class="muted">"Add every account, file or persistence you leave on a target, when you create it."</p>
                            </div>
                        }
                            .into_any()
                    } else {
                        view! {
                            <ul class="plain">
                                {list
                                    .into_iter()
                                    .map(|item| view! { <CleanupRow engagement=eid item=item can=can set=set remove=remove/> })
                                    .collect_view()}
                            </ul>
                        }
                            .into_any()
                    }}
                }
                    .into_any()
            })}
        </Transition>
        <Modal open=adding title="Add cleanup item" wide=true>
            <ActionForm action=add node_ref=form>
                <input type="hidden" name="id" value=move || id.get()/>
                <div class="form-grid">
                    <div class="field">
                        <label for="cl-kind">"Kind"</label>
                        <select id="cl-kind" name="kind">
                            {CleanupKind::ALL
                                .iter()
                                .map(|k| view! { <option value=k.key()>{k.label()}</option> })
                                .collect_view()}
                        </select>
                    </div>
                    <div class="field">
                        <label for="cl-where">"Where"</label>
                        <input id="cl-where" name="location" required maxlength="500" autocomplete="off" placeholder="dc01.corp.example…"/>
                    </div>
                    <div class="field wide">
                        <label for="cl-what">"What"</label>
                        <input id="cl-what" name="detail" class="mono" required maxlength="2000" autocomplete="off" spellcheck="false" placeholder="C:\\Windows\\Temp\\shell.exe…"/>
                    </div>
                    <div class="field wide">
                        <label for="cl-note">"Note"</label>
                        <textarea id="cl-note" name="note" rows="2" maxlength="5000" placeholder="How to remove it…"></textarea>
                    </div>
                </div>
                {form_status(add.value(), None)}
                <div class="modal-actions">
                    <button type="button" class="btn" on:click=move |_| adding.set(false)>"Cancel"</button>
                    <button class="btn primary" type="submit" disabled=move || add.pending().get()>
                        {move || if add.pending().get() { "Adding…" } else { "Add item" }}
                    </button>
                </div>
            </ActionForm>
        </Modal>
    }
}

#[component]
fn CleanupRow(
    engagement: i64,
    item: CleanupItem,
    can: bool,
    set: ServerAction<SetCleanupStatus>,
    remove: ServerAction<DeleteCleanupItem>,
) -> impl IntoView {
    let editable = can && !item.foreign;
    let chip = match item.status {
        CleanupStatus::Present => "chip warn",
        CleanupStatus::Removed => "chip ok",
        CleanupStatus::Left => "chip neutral",
    };
    let status_label = format!("Status of {}", item.detail);
    let delete_label = format!("Delete {}", item.detail);
    view! {
        <li class="flex flex-col gap-2 border-t border-t-rule py-3">
            <div class=LINE>
                <span class=chip>{item.status.label()}</span>
                <span class="chip neutral">{item.kind.label()}</span>
                <span class="mono min-w-0 wrap-anywhere">{item.detail}</span>
                <span class="muted">"on " <span class="mono">{item.location}</span></span>
            </div>
            {(!item.note.is_empty()).then(|| view! { <p class="min-w-0 wrap-anywhere">{item.note}</p> })}
            <div class=format!("{LINE} justify-between")>
                <span class="muted">
                    "Added by " {item.added_by} " · "
                    <time class="mono" datetime=item.created_at.clone()>
                        {item.created_at.get(..16).unwrap_or_default().replace('T', " ")}
                    </time>
                </span>
                {editable.then(|| view! {
                    <ActionForm action=set attr:class=LINE>
                        <input type="hidden" name="id" value=engagement/>
                        <input type="hidden" name="item_id" value=item.id/>
                        <div class="field w-[9.5rem]">
                        <select name="status" aria-label=status_label>
                            {CleanupStatus::ALL
                                .iter()
                                .map(|s| view! { <option value=s.key() selected=*s == item.status>{s.label()}</option> })
                                .collect_view()}
                        </select>
                        </div>
                        <div class="field min-w-[10rem] flex-1">
                        <input name="note" aria-label="Note on this change" placeholder="Note (optional)…" maxlength="5000" autocomplete="off"/>
                        </div>
                        <button class="btn" type="submit">"Save status"</button>
                    </ActionForm>
                    <ConfirmDelete label="Delete" aria_label=delete_label close_on=ok_version(remove) error=action_error(remove)>
                        <ActionForm action=remove attr:class=LINE>
                            <input type="hidden" name="id" value=engagement/>
                            <input type="hidden" name="item_id" value=item.id/>
                            <p class="help">"For entries made by mistake. If it was removed from the target, set the status instead."</p>
                            <button class="btn danger small" type="submit">"Delete entry"</button>
                        </ActionForm>
                    </ConfirmDelete>
                })}
            </div>
        </li>
    }
}
