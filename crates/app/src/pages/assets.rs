//! Assets: the hosts, services and applications the team touches, where they
//! stand against the scope, and which findings and log entries mention them.

use std::collections::HashSet;

use leptos::prelude::*;
use leptos_meta::Title;

use super::{
    ConfirmDelete, Loading, SeverityTag, action_error, error_view, findings::ok_trigger,
    form_status, modal::Modal, ok_version, use_engagement, use_id, with_id,
};
use super::{PAGE_ACTIONS, PAGE_HEADER, PAGE_META, PAGE_TITLE};
use crate::{
    assets_api::{
        AddAsset, CreateAssetsFromTargets, DeleteAsset, LinkAsset, LinkAssetRow, UnlinkAsset,
        UnlinkAssetRow, UpdateAsset, asset_candidates, get_finding_assets, list_assets,
    },
    model::{Asset, AssetKind, AssetRef, AssetScope, EngagementStatus},
};

/// A line of parts that wraps: chips, links, buttons or the fields of a small form.
const LINE: &str = "flex flex-wrap items-center gap-2";

fn scope_chip(scope: AssetScope) -> impl IntoView {
    let class = match scope {
        AssetScope::InScope => "chip ok",
        AssetScope::Out => "chip danger",
        AssetScope::Unlisted => "chip warn",
        AssetScope::Unknown => "chip neutral",
    };
    view! { <span class=class>{scope.label()}</span> }
}

/// Chips naming the assets a finding or log entry mentions.
#[component]
pub(super) fn AssetChips(engagement: i64, assets: Vec<AssetRef>) -> impl IntoView {
    view! {
        <span class=LINE>
            {assets
                .into_iter()
                .map(|a| {
                    let title = format!("Matches the asset {}", a.name);
                    view! {
                        <a class="chip neutral [text-decoration:none]" href=format!("/engagements/{engagement}/assets") title=title>
                            {a.name}
                        </a>
                    }
                })
                .collect_view()}
        </span>
    }
}

/// What an evidence block needs to show and change its asset links. A page
/// that has loaded the engagement's assets provides it; without it the
/// blocks show no assets.
#[derive(Clone)]
pub(super) struct EvidenceAssets {
    pub links: Vec<(i64, Vec<AssetRef>)>,
    pub all: Vec<AssetRef>,
    pub editable: bool,
}

/// The assets a person linked a log entry (`kind` "oplog") or a piece of
/// evidence ("evidence") to, as chips, and for someone who may change the row
/// a way to link another or take one off. It keeps its own list and changes
/// it when the server confirms, so the page around it is not loaded again.
#[component]
pub(super) fn AssetLinker(
    engagement: i64,
    kind: &'static str,
    row_id: i64,
    linked: Vec<AssetRef>,
    /// Every asset of the engagement, to choose from.
    all: Vec<AssetRef>,
    editable: bool,
) -> impl IntoView {
    let link = ServerAction::<LinkAssetRow>::new();
    let unlink = ServerAction::<UnlinkAssetRow>::new();
    let linked = RwSignal::new(linked);
    let all = StoredValue::new(all);
    // The asset of the request that was sent last.
    let acted = RwSignal::new(None::<i64>);
    let chosen = RwSignal::new(String::new());
    let available = move || {
        let have = linked.get();
        all.with_value(|all| {
            all.iter()
                .filter(|a| !have.iter().any(|l| l.id == a.id))
                .cloned()
                .collect::<Vec<_>>()
        })
    };
    Effect::new(move |_| {
        if let Some(Ok(())) = link.value().get()
            && let Some(id) = acted.get_untracked()
            && let Some(asset) = all.with_value(|all| all.iter().find(|a| a.id == id).cloned())
        {
            linked.update(|l| {
                if !l.iter().any(|x| x.id == id) {
                    l.push(asset);
                }
            });
            chosen.set(String::new());
        }
    });
    Effect::new(move |_| {
        if let Some(Ok(())) = unlink.value().get()
            && let Some(id) = acted.get_untracked()
        {
            linked.update(|l| l.retain(|x| x.id != id));
        }
    });
    let busy = move || link.pending().get() || unlink.pending().get();
    let failed = move || {
        link.value()
            .get()
            .and_then(Result::err)
            .or_else(|| unlink.value().get().and_then(Result::err))
    };
    let select_id = format!("asset-link-{kind}-{row_id}");

    view! {
        <div class=LINE>
            <For each=move || linked.get() key=|a| a.id let:a>
                {
                    let id = a.id;
                    let off = format!("Unlink the asset {}", a.name);
                    view! {
                        <span class="chip neutral gap-1.5">
                            <a
                                class="text-inherit [text-decoration:none] [&:hover]:[text-decoration:underline]"
                                href=format!("/engagements/{engagement}/assets")
                                title="Linked to this asset"
                            >
                                {a.name.clone()}
                            </a>
                            {editable
                                .then(|| {
                                    view! {
                                        <button
                                            type="button"
                                            class="link-btn px-0.5 leading-[1] text-ink-muted [&:hover]:text-ink"
                                            aria-label=off
                                            disabled=busy
                                            on:click=move |_| {
                                                acted.set(Some(id));
                                                unlink
                                                    .dispatch(UnlinkAssetRow {
                                                        id: engagement,
                                                        kind: kind.to_owned(),
                                                        row_id,
                                                        asset_id: id,
                                                    });
                                            }
                                        >
                                            "\u{00d7}"
                                        </button>
                                    }
                                })}
                        </span>
                    }
                }
            </For>
            {editable
                .then(|| {
                    view! {
                        <Show when=move || !available().is_empty()>
                            <details>
                                <summary class="cursor-pointer text-sm text-ink-muted">"Link asset"</summary>
                                <div class=format!("{LINE} mt-2")>
                                    <div class="field min-w-[12rem]">
                                        <label class="sr-only" for=select_id.clone()>"Asset to link"</label>
                                        <select
                                            id=select_id.clone()
                                            prop:value=move || chosen.get()
                                            on:change=move |ev| chosen.set(event_target_value(&ev))
                                        >
                                            <option value="">"Choose an asset\u{2026}"</option>
                                            {move || {
                                                available()
                                                    .into_iter()
                                                    .map(|a| view! { <option value=a.id>{a.name}</option> })
                                                    .collect_view()
                                            }}
                                        </select>
                                    </div>
                                    <button
                                        type="button"
                                        class="btn"
                                        disabled=move || busy() || chosen.get().is_empty()
                                        on:click=move |_| {
                                            let Ok(asset_id) = chosen.get_untracked().parse::<i64>() else {
                                                return;
                                            };
                                            acted.set(Some(asset_id));
                                            link.dispatch(LinkAssetRow {
                                                id: engagement,
                                                kind: kind.to_owned(),
                                                row_id,
                                                asset_id,
                                            });
                                        }
                                    >
                                        "Link asset"
                                    </button>
                                </div>
                            </details>
                        </Show>
                    }
                })}
            {move || failed().map(|e| view! { <p class="form-error m-0" role="alert">{super::err_text(&e)}</p> })}
        </div>
    }
}

#[component]
pub fn AssetsPage() -> impl IntoView {
    let id = use_id("id");
    let engagement = use_engagement();
    let add = ServerAction::<AddAsset>::new();
    let update = ServerAction::<UpdateAsset>::new();
    let remove = ServerAction::<DeleteAsset>::new();
    let create = ServerAction::<CreateAssetsFromTargets>::new();
    // Only successful changes reload the list, so a refused one keeps what was typed.
    let (added, updated, removed, created) = (
        ok_trigger(add),
        ok_trigger(update),
        ok_trigger(remove),
        ok_trigger(create),
    );
    let assets = Resource::new(
        move || {
            (
                id.get(),
                added.get(),
                updated.get(),
                removed.get(),
                created.get(),
            )
        },
        |(id, ..)| with_id(id, list_assets),
    );

    let adding = RwSignal::new(false);
    let picking = RwSignal::new(false);
    let chosen = RwSignal::new(HashSet::<String>::new());
    // Looked up when the dialog opens, not with every visit to the page.
    let candidates = Resource::new(
        move || (id.get(), picking.get(), created.get(), added.get()),
        |(id, open, ..)| async move {
            if open {
                with_id(id, asset_candidates).await
            } else {
                Ok(Vec::new())
            }
        },
    );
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
    Effect::new(move |prev: Option<usize>| {
        let v = create.version().get();
        if prev.is_some_and(|p| p != v) && matches!(create.value().get_untracked(), Some(Ok(_))) {
            chosen.set(HashSet::new());
            picking.set(false);
        }
        v
    });

    view! {
        <Transition fallback=Loading>
            {move || Suspend::new(async move {
                let (e, list) = match (engagement.await, assets.await) {
                    (Ok(e), Ok(l)) => (e, l),
                    (Err(err), _) | (_, Err(err)) => return error_view(err),
                };
                let eid = e.id;
                let can = e.role.can_contribute() && e.status != EngagementStatus::Closed;
                let out = list.iter().filter(|a| a.scope == AssetScope::Out).count();
                view! {
                    <Title text=crate::pages::title_text(format!("Assets | {} | RFWT", e.name))/>
                    <header class=PAGE_HEADER>
                        <div class=PAGE_TITLE>
                            <h1>"Assets"</h1>
                            <p class=PAGE_META>
                                <span class="num">{list.len()}</span>
                                {if list.len() == 1 { " asset" } else { " assets" }}
                                {(out > 0).then(|| view! {
                                    " · "
                                    <span class="num">{out}</span>
                                    " out of scope"
                                })}
                            </p>
                        </div>
                        <div class=PAGE_ACTIONS>
                            {can.then(|| view! {
                                <button type="button" class="btn" aria-haspopup="dialog" on:click=move |_| picking.set(true)>
                                    "Create from targets"
                                </button>
                                <button type="button" class="btn primary" aria-haspopup="dialog" on:click=move |_| adding.set(true)>
                                    "Add asset"
                                </button>
                            })}
                        </div>
                    </header>
                    {form_status(update.value(), Some("Asset saved."))}
                    {form_status(remove.value(), None)}
                    {move || match create.value().get() {
                        Some(Ok(n)) => Some(view! {
                            <p class="form-ok" role="status">
                                {format!("Created {n} {}.", if n == 1 { "asset" } else { "assets" })}
                            </p>
                        }),
                        _ => None,
                    }}
                    {if list.is_empty() {
                        view! {
                            <div class="empty">
                                <h2>"No assets yet"</h2>
                                <p class="muted">
                                    "List the hosts, applications and services in play, with their addresses. "
                                    "Findings and log entries that name those addresses are matched to them."
                                </p>
                            </div>
                        }
                            .into_any()
                    } else {
                        view! {
                            <p class="help">
                                "Matching compares addresses as written: nothing is resolved, so a host name never matches an IP address."
                            </p>
                            <ul class="plain">
                                {list
                                    .into_iter()
                                    .map(|asset| view! { <AssetRow engagement=eid asset=asset can=can update=update remove=remove/> })
                                    .collect_view()}
                            </ul>
                        }
                            .into_any()
                    }}
                }
                    .into_any()
            })}
        </Transition>
        <Modal open=adding title="Add asset" wide=true>
            <ActionForm action=add node_ref=form>
                <input type="hidden" name="id" value=move || id.get()/>
                <AssetFields kind=AssetKind::Host name=String::new() addresses=String::new() notes=String::new() prefix="new".to_owned()/>
                {form_status(add.value(), None)}
                <div class="modal-actions">
                    <button type="button" class="btn" on:click=move |_| adding.set(false)>"Cancel"</button>
                    <button class="btn primary" type="submit" disabled=move || add.pending().get()>
                        {move || if add.pending().get() { "Adding…" } else { "Add asset" }}
                    </button>
                </div>
            </ActionForm>
        </Modal>
        <Modal open=picking title="Create assets from targets" wide=true>
            <p class="help">
                "Targets of findings and destinations of log entries that no asset covers yet. "
                "Each selected one becomes an asset named after it, with its addresses."
            </p>
            <Transition fallback=Loading>
                {move || Suspend::new(async move {
                    let list = match candidates.await {
                        Ok(l) => l,
                        Err(err) => return error_view(err),
                    };
                    if list.is_empty() {
                        return view! { <p class="muted">"Every target and destination is already covered by an asset."</p> }
                            .into_any();
                    }
                    let all: Vec<String> = list.iter().map(|c| c.text.clone()).collect();
                    view! {
                        <div class=LINE>
                            <button type="button" class="btn small" on:click={
                                let all = all.clone();
                                move |_| chosen.set(all.iter().cloned().collect())
                            }>"Select all"</button>
                            <button type="button" class="btn small" on:click=move |_| chosen.set(HashSet::new())>
                                "Select none"
                            </button>
                        </div>
                        <ul class="plain max-h-[22rem] overflow-auto overscroll-contain">
                            {list
                                .into_iter()
                                .enumerate()
                                .map(|(n, c)| {
                                    let text = c.text.clone();
                                    let toggled = text.clone();
                                    let input_id = format!("cand-{n}");
                                    view! {
                                        <li class=format!("{LINE} py-1")>
                                            <input
                                                type="checkbox"
                                                id=input_id.clone()
                                                prop:checked=move || chosen.with(|s| s.contains(&text))
                                                on:change=move |ev| {
                                                    let on = event_target_checked(&ev);
                                                    chosen.update(|s| {
                                                        if on {
                                                            s.insert(toggled.clone());
                                                        } else {
                                                            s.remove(&toggled);
                                                        }
                                                    });
                                                }
                                            />
                                            <label for=input_id class="mono">{c.text.clone()}</label>
                                            <span class="chip neutral">{c.kind.label()}</span>
                                            <span class="muted">
                                                {format!("{} {}", c.uses, if c.uses == 1 { "use" } else { "uses" })}
                                            </span>
                                        </li>
                                    }
                                })
                                .collect_view()}
                        </ul>
                    }
                        .into_any()
                })}
            </Transition>
            {form_status(create.value(), None)}
            <div class="modal-actions">
                <button type="button" class="btn" on:click=move |_| picking.set(false)>"Cancel"</button>
                <button
                    type="button"
                    class="btn primary"
                    disabled=move || create.pending().get() || chosen.with(|s| s.is_empty())
                    on:click=move |_| {
                        if let Some(eid) = id.get_untracked() {
                            let mut texts: Vec<String> = chosen.with_untracked(|s| s.iter().cloned().collect());
                            texts.sort();
                            create.dispatch(CreateAssetsFromTargets { id: eid, chosen: texts.join("\n") });
                        }
                    }
                >
                    {move || {
                        let n = chosen.with(|s| s.len());
                        if create.pending().get() { "Creating…".to_owned() } else { format!("Create {n} selected") }
                    }}
                </button>
            </div>
        </Modal>
    }
}

/// The form fields shared by adding and editing. `prefix` keeps the element
/// IDs of each form apart.
#[component]
fn AssetFields(
    kind: AssetKind,
    name: String,
    addresses: String,
    notes: String,
    prefix: String,
) -> impl IntoView {
    let (kind_id, name_id, addr_id, notes_id) = (
        format!("{prefix}-kind"),
        format!("{prefix}-name"),
        format!("{prefix}-addr"),
        format!("{prefix}-notes"),
    );
    view! {
        <div class="form-grid">
            <div class="field">
                <label for=kind_id.clone()>"Kind"</label>
                <select id=kind_id name="kind">
                    {AssetKind::ALL
                        .iter()
                        .map(|k| view! { <option value=k.key() selected=*k == kind>{k.label()}</option> })
                        .collect_view()}
                </select>
            </div>
            <div class="field">
                <label for=name_id.clone()>"Name"</label>
                <input id=name_id name="name" required maxlength="200" autocomplete="off" value=name placeholder="Domain controller…"/>
            </div>
            <div class="field wide">
                <label for=addr_id.clone()>"Addresses"</label>
                <textarea id=addr_id name="addresses" class="mono" rows="3" spellcheck="false" placeholder="One per line: 10.0.0.5, dc01.corp.example, https://app.example.com…">
                    {addresses}
                </textarea>
                <p class="help">"IP addresses, blocks such as 10.0.0.0/24, host names, *.example.com or URLs."</p>
            </div>
            <div class="field wide">
                <label for=notes_id.clone()>"Notes"</label>
                <textarea id=notes_id name="notes" rows="2" maxlength="5000">{notes}</textarea>
            </div>
        </div>
    }
}

#[component]
fn AssetRow(
    engagement: i64,
    asset: Asset,
    can: bool,
    update: ServerAction<UpdateAsset>,
    remove: ServerAction<DeleteAsset>,
) -> impl IntoView {
    let editable = can && !asset.foreign;
    let delete_label = format!("Delete {}", asset.name);
    let edit_label = format!("Edit {}", asset.name);
    let prefix = format!("asset-{}", asset.id);
    let edit_fields = (
        asset.kind,
        asset.name.clone(),
        asset.addresses.join("\n"),
        asset.notes.clone(),
    );
    view! {
        <li class="flex flex-col gap-2 border-t border-t-rule py-3">
            <div class=LINE>
                <span class="font-semibold wrap-anywhere">{asset.name.clone()}</span>
                <span class="chip neutral">{asset.kind.label()}</span>
                {scope_chip(asset.scope)}
                {asset.foreign.then(|| view! { <span class="chip neutral">"From another RFWT"</span> })}
            </div>
            {(!asset.addresses.is_empty()).then(|| view! {
                <ul class="mono m-0 list-none p-0 wrap-anywhere">
                    {asset.addresses.iter().map(|a| view! { <li>{a.clone()}</li> }).collect_view()}
                </ul>
            })}
            {(!asset.notes.is_empty()).then(|| view! { <p class="m-0 whitespace-pre-wrap wrap-anywhere">{asset.notes.clone()}</p> })}
            {(!asset.findings.is_empty()).then(|| view! {
                <div class=LINE>
                    <span class="muted">"Linked findings"</span>
                    {asset
                        .findings
                        .iter()
                        .map(|f| view! {
                            <a href=format!("/engagements/{engagement}/findings/{}", f.id)>{f.title.clone()}</a>
                            <SeverityTag severity=f.severity/>
                        })
                        .collect_view()}
                </div>
            })}
            {(!asset.evidence.is_empty() || asset.linked_log > 0).then(|| view! {
                <div class=LINE>
                    <span class="muted">"Linked evidence and log"</span>
                    {asset
                        .evidence
                        .iter()
                        .map(|v| match v.finding_id {
                            Some(fid) => view! {
                                <a href=format!("/engagements/{engagement}/findings/{fid}?tab=evidence")>{v.title.clone()}</a>
                            }
                                .into_any(),
                            None => view! { <span>{v.title.clone()}</span> }.into_any(),
                        })
                        .collect_view()}
                    {(asset.linked_log > 0).then(|| view! {
                        <a href=format!("/engagements/{engagement}/oplog")>
                            {format!(
                                "{} log {}",
                                asset.linked_log,
                                if asset.linked_log == 1 { "entry" } else { "entries" }
                            )}
                        </a>
                    })}
                </div>
            })}
            {(!asset.mentions.is_empty() || asset.log_entries > 0).then(|| view! {
                <div class=LINE>
                    <span class="muted">"Also named by"</span>
                    {asset
                        .mentions
                        .iter()
                        .map(|f| view! {
                            <a href=format!("/engagements/{engagement}/findings/{}", f.id)>{f.title.clone()}</a>
                        })
                        .collect_view()}
                    {(asset.log_entries > 0).then(|| view! {
                        <a href=format!("/engagements/{engagement}/oplog")>
                            {format!(
                                "{} log {}",
                                asset.log_entries,
                                if asset.log_entries == 1 { "entry" } else { "entries" }
                            )}
                        </a>
                    })}
                </div>
            })}
            {editable.then(|| {
                let (kind, name, addresses, notes) = edit_fields;
                let asset_id = asset.id;
                view! {
                    <div class=LINE>
                        // Open, the form takes the whole row and Delete moves under it.
                        <details class="open:w-full">
                            <summary class="btn cursor-pointer list-none [&::-webkit-details-marker]:hidden" aria-label=edit_label>"Edit"</summary>
                            <ActionForm action=update>
                                <input type="hidden" name="id" value=engagement/>
                                <input type="hidden" name="asset_id" value=asset_id/>
                                <AssetFields kind=kind name=name addresses=addresses notes=notes prefix=prefix/>
                                <button class="btn primary" type="submit" disabled=move || update.pending().get()>
                                    "Save asset"
                                </button>
                            </ActionForm>
                        </details>
                        <ConfirmDelete label="Delete" aria_label=delete_label close_on=ok_version(remove) error=action_error(remove)>
                            <ActionForm action=remove>
                                <input type="hidden" name="id" value=engagement/>
                                <input type="hidden" name="asset_id" value=asset_id/>
                                <p class="help">"Findings and log entries stay; only the asset and its links to findings are removed. An implant that runs on it stays in the infrastructure list, without the asset."</p>
                                <button class="btn danger small" type="submit">"Delete asset"</button>
                            </ActionForm>
                        </ConfirmDelete>
                    </div>
                }
            })}
        </li>
    }
}

/// What [`FindingAssetsPanel`] loads and changes.
#[derive(Clone, Copy)]
pub(super) struct FindingAssetsState {
    link: ServerAction<LinkAsset>,
    unlink: ServerAction<UnlinkAsset>,
    data: Resource<Result<crate::model::FindingAssets, ServerFnError>>,
}

/// The assets of the finding in the address, loaded again when `reload`
/// changes.
///
/// Call it from the page component, not from inside its `Suspend`: a resource
/// made there gets a different id on the server and in the browser, and
/// hydration fails.
pub(super) fn use_finding_assets<R>(
    id: Memo<Option<i64>>,
    fid: Memo<Option<i64>>,
    reload: impl Fn() -> R + Send + Sync + 'static,
) -> FindingAssetsState
where
    R: PartialEq + Clone + Send + Sync + 'static,
{
    let link = ServerAction::<LinkAsset>::new();
    let unlink = ServerAction::<UnlinkAsset>::new();
    let (linked, unlinked) = (ok_trigger(link), ok_trigger(unlink));
    let data = Resource::new(
        move || (id.get(), fid.get(), linked.get(), unlinked.get(), reload()),
        |(id, fid, ..)| async move {
            with_id(id, |id| {
                with_id(fid, move |fid| get_finding_assets(id, fid))
            })
            .await
        },
    );
    FindingAssetsState { link, unlink, data }
}

/// The assets on a finding's page: the ones linked to it, the ones its
/// target names, and a picker to link more.
#[component]
pub(super) fn FindingAssetsPanel(
    engagement: i64,
    finding: i64,
    can: bool,
    state: FindingAssetsState,
) -> impl IntoView {
    let FindingAssetsState { link, unlink, data } = state;
    view! {
        <section class="section panel-static" aria-labelledby="finding-assets-h">
            <h2 id="finding-assets-h">"Assets"</h2>
            <Transition fallback=|| view! { <p class="muted">"Loading…"</p> }>
                {move || Suspend::new(async move {
                    let a = match data.await {
                        Ok(a) => a,
                        Err(err) => return error_view(err),
                    };
                    let nothing = a.linked.is_empty() && a.matched.is_empty();
                    view! {
                        {nothing.then(|| view! { <p class="muted">"No assets linked."</p> })}
                        {(!a.linked.is_empty()).then(|| view! {
                            <ul class=format!("plain {LINE}")>
                                {a
                                    .linked
                                    .iter()
                                    .map(|x| {
                                        let label = format!("Unlink {}", x.name);
                                        let asset_id = x.id;
                                        view! {
                                            <li>
                                                <span class="chip neutral">{x.name.clone()}</span>
                                                {can.then(|| view! {
                                                    <ActionForm action=unlink attr:class=LINE>
                                                        <input type="hidden" name="id" value=engagement/>
                                                        <input type="hidden" name="finding_id" value=finding/>
                                                        <input type="hidden" name="asset_id" value=asset_id/>
                                                        <button class="btn small" type="submit" aria-label=label>"Unlink"</button>
                                                    </ActionForm>
                                                })}
                                            </li>
                                        }
                                    })
                                    .collect_view()}
                            </ul>
                        })}
                        {(!a.matched.is_empty()).then(|| view! {
                            <p class="help">"Named by the target, not linked:"</p>
                            <AssetChips engagement=engagement assets=a.matched.clone()/>
                        })}
                        {(can && !a.available.is_empty()).then(|| view! {
                            <ActionForm action=link attr:class=LINE>
                                <input type="hidden" name="id" value=engagement/>
                                <input type="hidden" name="finding_id" value=finding/>
                                <div class="field min-w-0 flex-1">
                                <label class="sr-only" for="link-asset">"Asset to link"</label>
                                <select id="link-asset" name="asset_id">
                                    {a
                                        .available
                                        .iter()
                                        .map(|x| view! { <option value=x.id>{x.name.clone()}</option> })
                                        .collect_view()}
                                </select>
                                </div>
                                <button class="btn" type="submit" disabled=move || link.pending().get()>
                                    "Link asset"
                                </button>
                            </ActionForm>
                        })}
                    }
                        .into_any()
                })}
            </Transition>
            {form_status(link.value(), None)}
            {form_status(unlink.value(), None)}
        </section>
    }
}
