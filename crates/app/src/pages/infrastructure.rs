//! Infrastructure: the team's own redirectors, domains, C2 servers and
//! implants for the engagement, grouped by kind, each with its status.

use leptos::prelude::*;
use leptos_meta::Title;

use super::{
    ConfirmDelete, Loading, action_error, error_view, findings::ok_trigger, form_status,
    modal::Modal, ok_version, use_engagement, use_id, with_id,
};
use super::{PAGE_ACTIONS, PAGE_HEADER, PAGE_META, PAGE_TITLE};
use crate::{
    infrastructure_api::{
        AddInfrastructure, DeleteInfrastructure, SetInfrastructureStatus, UpdateInfrastructure,
        infrastructure_assets, list_infrastructure,
    },
    model::{AssetRef, EngagementStatus, InfraItem, InfraKind, InfraStatus},
};

/// A line of parts that wraps: chips, links, buttons or the fields of a small form.
const LINE: &str = "flex flex-wrap items-center gap-2";

/// What each status means, under the field that sets it.
const STATUS_HELP: &str = "Planned: set up, not in use yet. Active: in use. Burned: found or blocked by the defenders, not to be used again. Retired: taken down or no longer used, without having been found.";

fn status_chip(status: InfraStatus) -> impl IntoView {
    let class = match status {
        InfraStatus::Planned => "chip neutral",
        InfraStatus::Active => "chip ok",
        InfraStatus::Burned => "chip danger",
        InfraStatus::Retired => "chip",
    };
    view! { <span class=class>{status.label()}</span> }
}

#[component]
pub fn InfrastructurePage() -> impl IntoView {
    let id = use_id("id");
    let engagement = use_engagement();
    let add = ServerAction::<AddInfrastructure>::new();
    let update = ServerAction::<UpdateInfrastructure>::new();
    let set = ServerAction::<SetInfrastructureStatus>::new();
    let remove = ServerAction::<DeleteInfrastructure>::new();
    // Only successful changes reload the list, so a refused one keeps what was typed.
    let (added, updated, marked, removed) = (
        ok_trigger(add),
        ok_trigger(update),
        ok_trigger(set),
        ok_trigger(remove),
    );
    let items = Resource::new(
        move || {
            (
                id.get(),
                added.get(),
                updated.get(),
                marked.get(),
                removed.get(),
            )
        },
        |(id, ..)| with_id(id, list_infrastructure),
    );
    // The assets an implant can run on, for the forms.
    let assets = Resource::new(move || id.get(), |id| with_id(id, infrastructure_assets));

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
        <Transition fallback=Loading>
            {move || Suspend::new(async move {
                let (e, list, choices) = match (engagement.await, items.await, assets.await) {
                    (Ok(e), Ok(l), Ok(a)) => (e, l, a),
                    (Err(err), ..) | (_, Err(err), _) | (.., Err(err)) => return error_view(err),
                };
                let eid = e.id;
                let can = e.role.can_contribute() && e.status != EngagementStatus::Closed;
                let count = |status: InfraStatus| list.iter().filter(|i| i.status == status).count();
                let (active, burned) = (count(InfraStatus::Active), count(InfraStatus::Burned));
                let groups = InfraKind::ALL
                    .iter()
                    .filter_map(|kind| {
                        let rows: Vec<InfraItem> = list.iter().filter(|i| i.kind == *kind).cloned().collect();
                        (!rows.is_empty()).then_some((*kind, rows))
                    })
                    .collect::<Vec<_>>();
                view! {
                    <Title text=crate::pages::title_text(format!("Infrastructure | {} | RFWT", e.name))/>
                    <header class=PAGE_HEADER>
                        <div class=PAGE_TITLE>
                            <h1>"Infrastructure"</h1>
                            <p class=PAGE_META>
                                <span class="num">{list.len()}</span>
                                {if list.len() == 1 { " item" } else { " items" }}
                                " · "
                                <span class="num">{active}</span>
                                " active"
                                {(burned > 0).then(|| view! {
                                    " · "
                                    <span class="num">{burned}</span>
                                    " burned"
                                })}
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
                    <p class="help">
                        "The team's own redirectors, domains, C2 servers and implants. "
                        "The list is part of the full JSON export and of handoff files. "
                        "It is left out of the Markdown report, the SysReptor export and the list for the client's defenders. "
                        "Every change, and each status an item had, stays in the activity log."
                    </p>
                    {form_status(update.value(), Some("Item saved."))}
                    {form_status(set.value(), None)}
                    {form_status(remove.value(), None)}
                    {if list.is_empty() {
                        view! {
                            <div class="empty">
                                <h2>"Nothing recorded"</h2>
                                <p class="muted">
                                    "Add each redirector, domain, C2 server and implant when you set it up, "
                                    "and change its status when it goes into use, is burned or is taken down."
                                </p>
                            </div>
                        }
                            .into_any()
                    } else {
                        view! {
                            <div class="flex flex-col gap-6">
                                {groups
                                    .into_iter()
                                    .map(|(kind, rows)| {
                                        let heading = format!("infra-{}", kind.key());
                                        let choices = choices.clone();
                                        view! {
                                            <section aria-labelledby=heading.clone()>
                                                <h2 id=heading.clone() class="flex items-baseline gap-2">
                                                    {kind.plural()}
                                                    <span class="num text-base font-normal text-ink-muted">{rows.len()}</span>
                                                </h2>
                                                <ul class="plain">
                                                    {rows
                                                        .into_iter()
                                                        .map(|item| view! {
                                                            <InfraRow
                                                                engagement=eid
                                                                item=item
                                                                can=can
                                                                assets=choices.clone()
                                                                update=update
                                                                set=set
                                                                remove=remove
                                                            />
                                                        })
                                                        .collect_view()}
                                                </ul>
                                            </section>
                                        }
                                    })
                                    .collect_view()}
                            </div>
                        }
                            .into_any()
                    }}
                }
                    .into_any()
            })}
        </Transition>
        <Modal open=adding title="Add infrastructure" wide=true>
            <ActionForm action=add node_ref=form>
                <input type="hidden" name="id" value=move || id.get()/>
                <Transition fallback=Loading>
                    {move || Suspend::new(async move {
                        let choices = assets.await.unwrap_or_default();
                        view! {
                            <InfraFields
                                kind=InfraKind::Redirector
                                name=String::new()
                                address=String::new()
                                status=InfraStatus::Planned
                                notes=String::new()
                                asset=None
                                assets=choices
                                prefix="new".to_owned()
                            />
                        }
                    })}
                </Transition>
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

/// The form fields shared by adding and editing. `prefix` keeps the element
/// IDs of each form apart.
#[component]
fn InfraFields(
    kind: InfraKind,
    name: String,
    address: String,
    status: InfraStatus,
    notes: String,
    /// The asset an implant runs on.
    asset: Option<i64>,
    /// The engagement's assets, to choose from.
    assets: Vec<AssetRef>,
    prefix: String,
) -> impl IntoView {
    let (kind_id, status_id, name_id, addr_id, asset_id, notes_id, status_help) = (
        format!("{prefix}-kind"),
        format!("{prefix}-status"),
        format!("{prefix}-name"),
        format!("{prefix}-addr"),
        format!("{prefix}-asset"),
        format!("{prefix}-notes"),
        format!("{prefix}-status-help"),
    );
    view! {
        <div class="form-grid">
            <div class="field">
                <label for=kind_id.clone()>"Kind"</label>
                <select id=kind_id name="kind">
                    {InfraKind::ALL
                        .iter()
                        .map(|k| view! { <option value=k.key() selected=*k == kind>{k.label()}</option> })
                        .collect_view()}
                </select>
            </div>
            <div class="field">
                <label for=status_id.clone()>"Status"</label>
                <select id=status_id name="status" aria-describedby=status_help.clone()>
                    {InfraStatus::ALL
                        .iter()
                        .map(|s| view! { <option value=s.key() selected=*s == status>{s.label()}</option> })
                        .collect_view()}
                </select>
            </div>
            <p class="help col-span-full m-0" id=status_help>{STATUS_HELP}</p>
            <div class="field">
                <label for=name_id.clone()>"Name"</label>
                <input id=name_id name="name" required maxlength="200" autocomplete="off" value=name placeholder="Edge redirector 1…"/>
            </div>
            <div class="field">
                <label for=addr_id.clone()>"Address or id"</label>
                <input id=addr_id name="address" class="mono" maxlength="500" autocomplete="off" spellcheck="false" value=address placeholder="203.0.113.7, cdn.example.net, beacon id…"/>
            </div>
            <div class="field wide">
                <label for=asset_id.clone()>"Runs on (implants only)"</label>
                <select id=asset_id name="asset_id">
                    <option value="" selected=asset.is_none()>"No asset"</option>
                    {assets
                        .into_iter()
                        .map(|a| view! { <option value=a.id selected=asset == Some(a.id)>{a.name}</option> })
                        .collect_view()}
                </select>
                <p class="help">"The asset, from the Assets page, that an implant runs on."</p>
            </div>
            <div class="field wide">
                <label for=notes_id.clone()>"Notes"</label>
                <textarea id=notes_id name="notes" rows="2" maxlength="5000">{notes}</textarea>
            </div>
        </div>
    }
}

#[component]
fn InfraRow(
    engagement: i64,
    item: InfraItem,
    can: bool,
    assets: Vec<AssetRef>,
    update: ServerAction<UpdateInfrastructure>,
    set: ServerAction<SetInfrastructureStatus>,
    remove: ServerAction<DeleteInfrastructure>,
) -> impl IntoView {
    let editable = can && !item.foreign;
    let item_id = item.id;
    let status_label = format!("Status of {}", item.name);
    let edit_label = format!("Edit {}", item.name);
    let remove_label = format!("Remove {}", item.name);
    let prefix = format!("infra-{}", item.id);
    let changed = item.updated_at != item.created_at;
    let minute = |at: &str| at.get(..16).unwrap_or_default().replace('T', " ");
    view! {
        <li class="flex flex-col gap-2 border-t border-t-rule py-3">
            <div class=LINE>
                {status_chip(item.status)}
                <span class="font-semibold wrap-anywhere">{item.name.clone()}</span>
                {(!item.address.is_empty()).then(|| view! {
                    <span class="mono min-w-0 wrap-anywhere">{item.address.clone()}</span>
                })}
                {item.asset.clone().map(|a| view! {
                    <span class="muted">
                        "on "
                        <a href=format!("/engagements/{engagement}/assets")>{a.name}</a>
                    </span>
                })}
                {item.foreign.then(|| view! { <span class="chip neutral">"From another RFWT"</span> })}
            </div>
            {(!item.notes.is_empty()).then(|| view! {
                <p class="m-0 whitespace-pre-wrap wrap-anywhere">{item.notes.clone()}</p>
            })}
            <p class="muted m-0">
                "Added by " {item.added_by.clone()} " · "
                <time class="mono" datetime=item.created_at.clone()>{minute(&item.created_at)}</time>
                {changed.then(|| view! {
                    " · changed "
                    <time class="mono" datetime=item.updated_at.clone()>{minute(&item.updated_at)}</time>
                })}
            </p>
            {editable.then(|| {
                let fields = (
                    item.kind,
                    item.name.clone(),
                    item.address.clone(),
                    item.status,
                    item.notes.clone(),
                    item.asset.as_ref().map(|a| a.id),
                );
                let (kind, name, address, status, notes, asset) = fields;
                view! {
                    <div class=LINE>
                        <ActionForm action=set attr:class=LINE>
                            <input type="hidden" name="id" value=engagement/>
                            <input type="hidden" name="item_id" value=item_id/>
                            <div class="field w-[9.5rem]">
                                <select name="status" aria-label=status_label>
                                    {InfraStatus::ALL
                                        .iter()
                                        .map(|s| view! { <option value=s.key() selected=*s == status>{s.label()}</option> })
                                        .collect_view()}
                                </select>
                            </div>
                            <button class="btn" type="submit" disabled=move || set.pending().get()>"Save status"</button>
                        </ActionForm>
                        // Open, the form takes the whole row and Remove moves under it.
                        <details class="open:w-full">
                            <summary class="btn cursor-pointer list-none [&::-webkit-details-marker]:hidden" aria-label=edit_label>"Edit"</summary>
                            <ActionForm action=update>
                                <input type="hidden" name="id" value=engagement/>
                                <input type="hidden" name="item_id" value=item_id/>
                                <InfraFields kind=kind name=name address=address status=status notes=notes asset=asset assets=assets prefix=prefix/>
                                <button class="btn primary" type="submit" disabled=move || update.pending().get()>
                                    "Save item"
                                </button>
                            </ActionForm>
                        </details>
                        <ConfirmDelete label="Remove" aria_label=remove_label close_on=ok_version(remove) error=action_error(remove)>
                            <ActionForm action=remove>
                                <input type="hidden" name="id" value=engagement/>
                                <input type="hidden" name="item_id" value=item_id/>
                                <p class="help">
                                    "For entries made by mistake. If it was taken down or found, set the status instead. "
                                    "A removed item does not go to the trash; the activity log keeps what it was."
                                </p>
                                <button class="btn danger small" type="submit">"Remove item"</button>
                            </ActionForm>
                        </ConfirmDelete>
                    </div>
                }
            })}
        </li>
    }
}
