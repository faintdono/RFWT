use leptos::prelude::*;
use leptos_meta::Title;

use super::{
    Avatar, ConfirmDelete, Loading, RoleTag, action_error, err_text, error_view, form_status,
    modal::Modal,
    ok_version,
    picker::{PeoplePicker, SearchScope},
    use_engagement, use_id, with_id,
};
use super::{PAGE_ACTIONS, PAGE_HEADER, PAGE_META, PAGE_TITLE};
use crate::{
    api::*,
    model::{CurrentUser, Role, SearchHit, people_count},
};

/// One role in the legend above the table, with a rule between it and the
/// one before: at its left, or above it when the legend is one column.
const LEGEND_ROLE: &str = "px-4 py-3 not-first:border-l not-first:border-l-rule max-lg:not-first:border-t max-lg:not-first:border-t-rule max-lg:not-first:[border-left:0]";
/// The name of a role in the legend.
const LEGEND_NAME: &str = "text-sm font-semibold text-ink";
/// What a role can do, under its name.
const LEGEND_TEXT: &str = "m-0 mt-1 text-sm leading-[1.45] text-ink-muted";

#[component]
pub fn MembersPage() -> impl IntoView {
    let me = expect_context::<CurrentUser>();
    let id = use_id("id");
    let add = ServerAction::<AddMember>::new();
    let set_role = ServerAction::<SetMemberRole>::new();
    let remove = ServerAction::<RemoveMember>::new();
    let add_group = ServerAction::<AddGroupToEngagement>::new();
    let engagement = use_engagement();
    let refresh = RwSignal::new(0usize);
    let (a_ok, g_ok, r_ok) = (ok_version(add), ok_version(add_group), ok_version(remove));
    Effect::new(move |prev: Option<(usize, usize, usize)>| {
        let cur = (a_ok.get(), g_ok.get(), r_ok.get());
        if prev.is_some_and(|p| cur.0 > p.0 || cur.1 > p.1 || cur.2 > p.2) {
            refresh.update(|n| *n += 1);
        }
        cur
    });
    let members = Resource::new(
        move || (id.get(), refresh.get(), set_role.version().get()),
        |(id, ..)| with_id(id, list_members),
    );
    // Outside the list's Suspense: adding someone reloads the list but leaves
    // the dialog open, so several people can be added in a row.
    let add_open = RwSignal::new(false);

    view! {
        <Suspense fallback=Loading>
            {move || {
                let me = me.clone();
                Suspend::new(async move {
                    let (e, members) = match (engagement.await, members.await) {
                        (Ok(e), Ok(m)) => (e, m),
                        (Err(err), _) | (_, Err(err)) => return error_view(err),
                    };
                    let eid = e.id;
                    // A field copy's team is managed on the PM's RFWT.
                    let manage = e.role.can_manage() && e.managed_by.is_none();
                    // Handoff has its own page; the people who may use it
                    // (PMs on the PM's RFWT, the pentester on a field copy)
                    // get a link to it from here.
                    let handoff_link = (manage || (e.managed_by.is_some() && e.role.can_contribute()))
                        .then(|| format!("/engagements/{eid}/handoff"));
                    let member_total = members.len();
                    view! {
                        <Title text=crate::pages::title_text(format!("Team | {} | RFWT", e.name))/>
                        <header class=PAGE_HEADER>
                            <div class=PAGE_TITLE>
                                <h1>"Team and roles"</h1>
                                <p class=PAGE_META>
                                    <span class="num">{member_total}</span>
                                    {if member_total == 1 { " member" } else { " members" }}
                                </p>
                            </div>
                            {manage
                                .then(|| {
                                    view! {
                                        <div class=PAGE_ACTIONS>
                                            <button
                                                type="button"
                                                class="btn primary"
                                                aria-haspopup="dialog"
                                                on:click=move |_| add_open.set(true)
                                            >
                                                "Add people"
                                            </button>
                                        </div>
                                    }
                                })}
                        </header>
                        // Three columns with rules between them; one column with rules
                        // between rows when the page is narrow.
                        <dl class="m-0 mb-6 grid grid-cols-3 rounded-base border border-rule bg-panel max-lg:grid-cols-1">
                            <div class=LEGEND_ROLE>
                                <dt class=LEGEND_NAME>"PM"</dt>
                                <dd class=LEGEND_TEXT>"Edits engagement details, manages members and roles, deletes findings and evidence."</dd>
                            </div>
                            <div class=LEGEND_ROLE>
                                <dt class=LEGEND_NAME>"Pentester"</dt>
                                <dd class=LEGEND_TEXT>"Adds and edits findings, attaches evidence, updates the checklist."</dd>
                            </div>
                            <div class=LEGEND_ROLE>
                                <dt class=LEGEND_NAME>"Viewer"</dt>
                                <dd class=LEGEND_TEXT>"Reads everything, changes nothing."</dd>
                            </div>
                        </dl>
                        {form_status(set_role.value(), None)}
                        <div class="table-wrap" tabindex="0" role="region" aria-label="Team members">
                            <table class="data-table">
                                <thead>
                                    <tr>
                                        <th scope="col">"Name"</th>
                                        <th scope="col">"Username"</th>
                                        <th scope="col">"Role"</th>
                                        {manage.then(|| view! { <th scope="col"><span class="sr-only">"Actions"</span></th> })}
                                    </tr>
                                </thead>
                                <tbody>
                                    {members
                                        .into_iter()
                                        .map(|m| {
                                            let you = m.user_id == me.id;
                                            let select_id = format!("role-{}", m.user_id);
                                            let remove_label = format!("Remove {} from the engagement", m.display_name);
                                            view! {
                                                <tr>
                                                    <th scope="row" class="cell-member">
                                                        <span class="inline-flex min-w-0 items-center gap-3">
                                                            <Avatar name=m.display_name.clone()/>
                                                            <span>
                                                                {m.display_name.clone()}
                                                                {you.then(|| view! { <span class="muted">" (you)"</span> })}
                                                            </span>
                                                        </span>
                                                    </th>
                                                    <td class="mono muted cell-username" data-label="Username">{m.username.clone()}</td>
                                                    <td class="cell-role" data-label="Role">
                                                        {if manage {
                                                            view! {
                                                                <label class="sr-only" for=select_id.clone()>
                                                                    "Role for "
                                                                    {m.display_name.clone()}
                                                                </label>
                                                                <select
                                                                    id=select_id
                                                                    class="status-select w-auto min-w-[8.5rem] max-sm:w-full max-sm:max-w-[12rem]"
                                                                    prop:value=m.role.key()
                                                                    disabled=move || set_role.pending().get()
                                                                    on:change=move |ev| {
                                                                        set_role.dispatch(SetMemberRole {
                                                                            id: eid,
                                                                            user_id: m.user_id,
                                                                            role: event_target_value(&ev),
                                                                        });
                                                                    }
                                                                >
                                                                    {Role::ALL
                                                                        .iter()
                                                                        .map(|r| {
                                                                            view! {
                                                                                <option value=r.key() selected=*r == m.role>
                                                                                    {r.label()}
                                                                                </option>
                                                                            }
                                                                        })
                                                                        .collect_view()}
                                                                </select>
                                                            }
                                                                .into_any()
                                                        } else {
                                                            view! { <RoleTag role=m.role/> }.into_any()
                                                        }}
                                                    </td>
                                                    {manage
                                                        .then(|| {
                                                            view! {
                                                                <td class="row-actions">
                                                                    <ConfirmDelete
                                                                        label="Remove"
                                                                        aria_label=remove_label
                                                                        close_on=ok_version(remove)
                                                                        error=action_error(remove)
                                                                    >
                                                                        <ActionForm action=remove>
                                                                            <input type="hidden" name="id" value=eid/>
                                                                            <input type="hidden" name="user_id" value=m.user_id/>
                                                                            <button
                                                                                class="btn danger small"
                                                                                type="submit"
                                                                                disabled=move || remove.pending().get()
                                                                                aria-busy=move || remove.pending().get().to_string()
                                                                            >
                                                                                {move || if remove.pending().get() { "Removing…" } else { "Remove from engagement" }}
                                                                            </button>
                                                                        </ActionForm>
                                                                    </ConfirmDelete>
                                                                </td>
                                                            }
                                                        })}
                                                </tr>
                                            }
                                        })
                                        .collect_view()}
                                </tbody>
                            </table>
                        </div>
                        {handoff_link
                            .map(|href| {
                                view! {
                                    <p class="muted mt-6">
                                        "Someone works offline, on their own machine? Files are sent and imported on the "
                                        <a href=href>"Handoff page"</a>
                                        "."
                                    </p>
                                }
                            })}
                    }
                        .into_any()
                })
            }}
        </Suspense>
        <Modal open=add_open title="Add people" wide=true>
            <Suspense>
                {move || Suspend::new(async move {
                    engagement
                        .await
                        .ok()
                        .filter(|e| e.role.can_manage())
                        .map(|e| view! { <AddMembers engagement=e.id add=add add_group=add_group open=add_open/> })
                })}
            </Suspense>
            <div class="modal-actions">
                <button type="button" class="btn" on:click=move |_| add_open.set(false)>
                    "Done"
                </button>
            </div>
        </Modal>
    }
}

/// "0a1b2c3d…" as "0a1b 2c3d …", easier to read aloud.
pub fn group4(s: &str) -> String {
    s.as_bytes()
        .chunks(4)
        .map(|c| String::from_utf8_lossy(c).into_owned())
        .collect::<Vec<_>>()
        .join(" ")
}

/// PM-only: search for a person or a group, choose a role, add.
/// Adding a group adds the people in it now; people already here keep their role.
#[component]
fn AddMembers(
    engagement: i64,
    add: ServerAction<AddMember>,
    add_group: ServerAction<AddGroupToEngagement>,
    open: RwSignal<bool>,
) -> impl IntoView {
    let eid = engagement;
    let picked = RwSignal::new(None::<SearchHit>);
    let role = RwSignal::new(Role::Pentester);
    // Which action ran last, so only its outcome is shown.
    let last_was_group = RwSignal::new(None::<bool>);
    Effect::new(move |_| {
        if !open.get() {
            last_was_group.set(None);
            picked.set(None);
        }
    });

    let submit = move |_| {
        let role = role.get_untracked().key().to_owned();
        match picked.get_untracked() {
            Some(SearchHit::User { username, .. }) => {
                last_was_group.set(Some(false));
                add.dispatch(AddMember {
                    id: eid,
                    username,
                    role,
                });
            }
            Some(SearchHit::Group { id, .. }) => {
                last_was_group.set(Some(true));
                add_group.dispatch(AddGroupToEngagement {
                    id: eid,
                    group_id: id,
                    role,
                });
            }
            None => return,
        }
        picked.set(None);
    };

    let outcome = move || match last_was_group.get()? {
        false => match add.value().get()? {
            Ok(()) => Some(view! { <p class="form-ok" role="status">"Added."</p> }.into_any()),
            Err(e) => {
                Some(view! { <p class="form-error" role="alert">{err_text(&e)}</p> }.into_any())
            }
        },
        true => match add_group.value().get()? {
            Ok(r) => {
                let msg = match (r.added, r.already_members) {
                    (0, _) => "Everyone in that group is already on this engagement.".to_owned(),
                    (n, 0) => format!("Added {}.", people_count(n)),
                    (n, k) => format!(
                        "Added {}. {} already here kept their role.",
                        people_count(n),
                        people_count(k)
                    ),
                };
                Some(view! { <p class="form-ok" role="status">{msg}</p> }.into_any())
            }
            Err(e) => {
                Some(view! { <p class="form-error" role="alert">{err_text(&e)}</p> }.into_any())
            }
        },
    };

    view! {
        <div class="mt-0 flex flex-col items-start gap-4">
            <PeoplePicker
                scope=SearchScope::Engagement(eid)
                on_pick=move |hit| picked.set(Some(hit))
                input_id="add-search".to_owned()
                label="Search people and groups"
            />
            {move || {
                picked
                    .get()
                    .map(|hit| {
                        let detail = match &hit {
                            SearchHit::User { username, .. } => username.clone(),
                            SearchHit::Group { member_count, .. } => {
                                format!("Group, {}. Adds who is in it now.", people_count(*member_count))
                            }
                        };
                        let is_group = matches!(hit, SearchHit::Group { .. });
                        view! {
                            // The chosen person or group, with the role and the buttons;
                            // stacked on narrow screens.
                            <div class="flex w-full max-w-[48rem] flex-wrap items-end gap-x-5 gap-y-4 rounded-base border border-action bg-action-soft p-4 max-md:flex-col max-md:items-stretch [&>.avatar]:self-center max-md:[&>.avatar]:self-start">
                                <Avatar name=hit.name().to_owned() group=is_group/>
                                <div class="flex min-w-0 flex-[1_1_14rem] flex-col gap-[0.125rem] self-center text-sm">
                                    <strong class="text-md font-semibold text-ink">{hit.name().to_owned()}</strong>
                                    <span class="muted">{detail}</span>
                                </div>
                                <div class="field w-[10rem] max-md:w-full">
                                    <label for="add-role">"Role"</label>
                                    <select
                                        id="add-role"
                                        class="w-full"
                                        on:change=move |ev| {
                                            if let Some(r) = Role::from_key(&event_target_value(&ev)) {
                                                role.set(r);
                                            }
                                        }
                                    >
                                        {[Role::Pentester, Role::Viewer, Role::Pm]
                                            .into_iter()
                                            .map(|r| view! { <option value=r.key() selected=move || role.get() == r>{r.label()}</option> })
                                            .collect_view()}
                                    </select>
                                </div>
                                <div class="flex gap-2 max-md:flex-wrap">
                                    <button
                                        class="btn primary max-md:flex-auto"
                                        type="button"
                                        on:click=submit
                                        disabled=move || add.pending().get() || add_group.pending().get()
                                        aria-busy=move || (add.pending().get() || add_group.pending().get()).to_string()
                                    >
                                        {move || if add.pending().get() || add_group.pending().get() { "Adding…" } else { "Add to engagement" }}
                                    </button>
                                    <button class="btn max-md:flex-auto" type="button" on:click=move |_| picked.set(None)>
                                        "Cancel"
                                    </button>
                                </div>
                            </div>
                        }
                    })
            }}
            {outcome}
        </div>
    }
}
