use leptos::prelude::*;
use leptos_meta::Title;

use super::{
    Avatar, ConfirmDelete, Loading, action_error, error_view, form_status,
    modal::Modal,
    ok_version,
    picker::{PeoplePicker, SearchScope},
};
use super::{PAGE_ACTIONS, PAGE_HEADER, PAGE_META, PAGE_TITLE};
use crate::{
    api::*,
    model::{CurrentUser, Group, SearchHit, people_count},
};

/// A tag in the action colour: administrator, two-step sign-in.
const TAG_MARKED: &str = "tag border-action text-action";
/// A tag for something switched off: dashed and muted.
const TAG_OFF: &str = "tag border-dashed border-control-edge text-ink-muted";
/// The row of a disabled account: muted text except in its actions.
const ROW_OFF: &str = "*:not-[.row-actions]:text-ink-muted";

/// User accounts. Administrators only; the server rejects everyone else.
#[component]
pub fn UsersPage() -> impl IntoView {
    let me = expect_context::<CurrentUser>().id;
    let create = ServerAction::<CreateUser>::new();
    let reset = ServerAction::<ResetPassword>::new();
    let reset_mfa = ServerAction::<ResetTotp>::new();
    let enable = ServerAction::<SetUserDisabled>::new();
    let disable = ServerAction::<SetUserDisabled>::new();
    let refresh = RwSignal::new(0usize);
    let (c_ok, e_ok, d_ok) = (ok_version(create), ok_version(enable), ok_version(disable));
    Effect::new(move |prev: Option<(usize, usize, usize)>| {
        let cur = (c_ok.get(), e_ok.get(), d_ok.get());
        if prev.is_some_and(|p| cur.0 > p.0 || cur.1 > p.1 || cur.2 > p.2) {
            refresh.update(|n| *n += 1);
        }
        cur
    });
    let users = Resource::new(
        move || (refresh.get(), reset_mfa.version().get()),
        |_| list_users(),
    );
    let sealing = Resource::new(|| (), |()| secrets_state());
    // The dialog lives outside the list's Transition, so a failed create keeps
    // the form and its error; a successful one closes and clears it.
    let new_open = RwSignal::new(false);
    let new_form = NodeRef::<leptos::html::Form>::new();
    Effect::new(move |_| {
        if let Some(Ok(())) = create.value().get() {
            new_open.set(false);
            if let Some(f) = new_form.get_untracked() {
                f.reset();
            }
        }
    });

    view! {
        <Title text="Users | RFWT"/>
        // Transition keeps the header and table on screen while they refresh.
        <Transition fallback=move || {
            view! {
                <header class=PAGE_HEADER>
                    <div class=PAGE_TITLE>
                        <h1>"Users"</h1>
                    </div>
                </header>
                <Loading/>
            }
        }>
            {move || Suspend::new(async move {
                match users.await {
                    Err(e) => error_view(e),
                    Ok(users) => {
                        let total = users.len();
                        let admins = users.iter().filter(|u| u.is_admin).count();
                        let disabled = users.iter().filter(|u| u.disabled).count();
                        // Accounts whose recovery codes are the short ones.
                        let old_codes: Vec<String> = users
                            .iter()
                            .filter(|u| u.old_recovery_codes > 0)
                            .map(|u| format!("{} ({})", u.display_name, u.username))
                            .collect();
                        view! {
                            <header class=PAGE_HEADER>
                                <div class=PAGE_TITLE>
                                    <h1>"Users"</h1>
                                    <p class=PAGE_META>
                                        <span class="num">{total}</span>
                                        {if total == 1 { " user · " } else { " users · " }}
                                        <span class="num">{admins}</span>
                                        {if admins == 1 { " administrator" } else { " administrators" }}
                                        {(disabled > 0)
                                            .then(|| {
                                                view! {
                                                    " · "
                                                    <span class="num">{disabled}</span>
                                                    " disabled"
                                                }
                                            })}
                                    </p>
                                </div>
                                <div class=PAGE_ACTIONS>
                                    <button
                                        type="button"
                                        class="btn primary"
                                        aria-haspopup="dialog"
                                        on:click=move |_| new_open.set(true)
                                    >
                                        "New user"
                                    </button>
                                </div>
                            </header>
                            {move || {
                                matches!(reset.value().get(), Some(Ok(()))).then(|| {
                                    view! { <p class="form-ok" role="status">"Password reset. The user was signed out everywhere."</p> }
                                })
                            }}
                            {form_status(enable.value(), None)}
                            {(!old_codes.is_empty()).then(|| view! {
                                <div class="form-error" role="note">
                                    <p class="m-0">
                                        <span class="num">{old_codes.len()}</span>
                                        {if old_codes.len() == 1 { " account still has" } else { " accounts still have" }}
                                        " recovery codes for two-step sign-in made by an older version of RFWT: "
                                        {old_codes.join(", ")}
                                        ". Those codes are too short: someone with a copy of the database could work them out and use one in place of the authenticator. "
                                        "Each person gets new ones by turning two-step sign-in off and on again on their Account page, which tells them so. "
                                        "\"Reset two-step\" on the row also removes the old codes; the person then sets two-step sign-in up again."
                                    </p>
                                </div>
                            })}
                            <div class="table-wrap" tabindex="0" role="region" aria-label="Users">
                                <table class="data-table">
                                    <thead>
                                        <tr>
                                            <th scope="col">"Name"</th>
                                            <th scope="col">"Username"</th>
                                            <th scope="col">"Access"</th>
                                            <th scope="col">"Status"</th>
                                            <th scope="col">"Created"</th>
                                            <th scope="col">
                                                <span class="sr-only">"Actions"</span>
                                            </th>
                                        </tr>
                                    </thead>
                                    <tbody>
                                        {users
                                            .into_iter()
                                            .map(|u| {
                                                let uid = u.id;
                                                let pw_id = format!("rp-{uid}");
                                                let name = u.display_name.clone();
                                                let reset_label = format!("Reset password for {name}");
                                                let enable_label = format!("Enable {name}");
                                                let disable_label = format!("Disable {name}");
                                                view! {
                                                    <tr class=if u.disabled { ROW_OFF } else { "" }>
                                                        <th scope="row">
                                                            <span class="inline-flex min-w-0 items-center gap-2 whitespace-nowrap max-sm:whitespace-normal max-sm:wrap-anywhere">
                                                                <Avatar name=u.display_name.clone()/>
                                                                <span>
                                                                    {u.display_name}
                                                                    {(uid == me).then(|| view! { <span class="muted">" (you)"</span> })}
                                                                </span>
                                                            </span>
                                                        </th>
                                                        <td class="mono muted cell-username" data-label="Username">{u.username}</td>
                                                        <td data-label="Access">
                                                            {if u.is_admin {
                                                                view! { <span class=TAG_MARKED data-account="admin">"Administrator"</span> }.into_any()
                                                            } else {
                                                                view! { <span class="tag" data-account="user">"User"</span> }.into_any()
                                                            }}
                                                        </td>
                                                        <td data-label="Status">
                                                            {u.mfa.then(|| view! { <span class=TAG_MARKED data-account="admin">"Two-step"</span> })}
                                                            {(u.old_recovery_codes > 0).then(|| view! { <span class="chip warn">"Old recovery codes"</span> })}
                                                            {if u.disabled {
                                                                view! { <span class=TAG_OFF data-account="disabled">"Disabled"</span> }.into_any()
                                                            } else {
                                                                view! { <span class="tag" data-account="active">"Active"</span> }.into_any()
                                                            }}
                                                        </td>
                                                        <td class="mono muted" data-label="Created">{u.created_at}</td>
                                                        <td class="row-actions">
                                                            {(uid != me)
                                                                .then(|| {
                                                                    view! {
                                                                    <ResetPassword
                                                                        user_id=uid
                                                                        name=name.clone()
                                                                        field_id=pw_id
                                                                        label=reset_label
                                                                        action=reset
                                                                    />
                                                                    }
                                                                })}
                                                            {(u.mfa && uid != me)
                                                                .then(|| {
                                                                    view! {
                                                                        <ConfirmDelete
                                                                            label="Reset two-step"
                                                                            aria_label=format!("Reset two-step sign-in of {name}")
                                                                            close_on=ok_version(reset_mfa)
                                                                            error=action_error(reset_mfa)
                                                                        >
                                                                            <ActionForm action=reset_mfa attr:class="m-0">
                                                                                <input type="hidden" name="user_id" value=uid/>
                                                                                <p class="muted">"Their password alone will sign them in until they set it up again. Confirm it is really them asking."</p>
                                                                                <button class="btn danger small" type="submit">"Reset two-step"</button>
                                                                            </ActionForm>
                                                                        </ConfirmDelete>
                                                                    }
                                                                })}
                                                            {match (u.disabled, uid == me) {
                                                                (_, true) => None,
                                                                (true, false) => Some(view! {
                                                                    <ActionForm action=enable attr:class="m-0">
                                                                        <input type="hidden" name="user_id" value=uid/>
                                                                        <input type="hidden" name="disabled" value="false"/>
                                                                        <button
                                                                            class="btn small"
                                                                            type="submit"
                                                                            aria-label=enable_label
                                                                            disabled=move || enable.pending().get()
                                                                            aria-busy=move || enable.pending().get().to_string()
                                                                        >
                                                                            {move || if enable.pending().get() { "Enabling…" } else { "Enable" }}
                                                                        </button>
                                                                    </ActionForm>
                                                                }.into_any()),
                                                                (false, false) => Some(view! {
                                                                    <ConfirmDelete
                                                                        label="Disable"
                                                                        aria_label=disable_label.clone()
                                                                        close_on=ok_version(disable)
                                                                        error=action_error(disable)
                                                                    >
                                                                        <ActionForm action=disable attr:class="m-0">
                                                                            <input type="hidden" name="user_id" value=uid/>
                                                                            <input type="hidden" name="disabled" value="true"/>
                                                                            <p class="muted">"Signs them out now. Their findings and evidence stay."</p>
                                                                            <button
                                                                                class="btn danger small"
                                                                                type="submit"
                                                                                aria-label=format!("Disable the account of {name}")
                                                                                disabled=move || disable.pending().get()
                                                                                aria-busy=move || disable.pending().get().to_string()
                                                                            >
                                                                                {move || if disable.pending().get() { "Disabling…" } else { "Disable account" }}
                                                                            </button>
                                                                        </ActionForm>
                                                                    </ConfirmDelete>
                                                                }.into_any()),
                                                            }}
                                                        </td>
                                                    </tr>
                                                }
                                            })
                                            .collect_view()}
                                    </tbody>
                                </table>
                            </div>
                        }
                            .into_any()
                    }
                }
            })}
        </Transition>
        // Two-step sign-in secrets, this RFWT's key and handoff secrets.
        <Suspense>
            {move || Suspend::new(async move {
                sealing.await.ok().map(|state| view! { <p class="muted text-md">{state}</p> })
            })}
        </Suspense>
        <Modal open=new_open title="New user" wide=true>
            <p class="muted">
                "Engagement roles are set per engagement by its PM. Administrators can also create users and engagements."
            </p>
                                <ActionForm action=create node_ref=new_form>
                                    <div class="form-grid">
                                        <div class="field">
                                            <label for="nu-username">"Username"</label>
                                            <input
                                                id="nu-username"
                                                name="username"
                                                autofocus
                                                required
                                                autocomplete="off"
                                                spellcheck="false"
                                                autocapitalize="none"
                                            />
                                        </div>
                                        <div class="field">
                                            <label for="nu-name">"Display name"</label>
                                            <input id="nu-name" name="display_name" required maxlength="100" autocomplete="off"/>
                                        </div>
                                        <div class="field">
                                            <label for="nu-password">"Initial password"</label>
                                            <input
                                                id="nu-password"
                                                name="password"
                                                type="password"
                                                autocomplete="new-password"
                                                minlength="12"
                                                required
                                                aria-describedby="nu-password-help"
                                            />
                                            <p id="nu-password-help" class="help">"At least 12 characters."</p>
                                        </div>
                                        <div class="field checkbox">
                                            <input id="nu-admin" name="is_admin" type="checkbox"/>
                                            <label for="nu-admin">"Administrator"</label>
                                        </div>
                                    </div>
                                    {form_status(create.value(), None)}
                                    <div class="modal-actions">
                                        <button type="button" class="btn" on:click=move |_| new_open.set(false)>
                                            "Cancel"
                                        </button>
                                        <button
                                            class="btn primary"
                                            type="submit"
                                            disabled=move || create.pending().get()
                                            aria-busy=move || create.pending().get().to_string()
                                        >
                                            {move || if create.pending().get() { "Creating…" } else { "Create user" }}
                                        </button>
                                    </div>
                                </ActionForm>
        </Modal>
    }
}

/// "Reset password" opens a small dialog with the new password field.
#[component]
fn ResetPassword(
    user_id: i64,
    name: String,
    field_id: String,
    label: String,
    action: ServerAction<ResetPassword>,
) -> impl IntoView {
    let open = RwSignal::new(false);
    let form = NodeRef::<leptos::html::Form>::new();
    let submitted_here = RwSignal::new(false);
    let err = action_error(action);
    Effect::new(move |_| {
        if !open.get() {
            submitted_here.set(false);
        }
    });
    let done = ok_version(action);
    Effect::new(move |prev: Option<usize>| {
        let v = done.get();
        if prev.is_some_and(|p| v > p) {
            open.set(false);
            if let Some(f) = form.get_untracked() {
                f.reset();
            }
        }
        v
    });
    view! {
        <button type="button" class="btn small" aria-label=label aria-haspopup="dialog" on:click=move |_| open.set(true)>
            "Reset password"
        </button>
        <Modal open=open title=format!("Reset password for {name}")>
            <ActionForm action=action node_ref=form attr:class="m-0" on:submit=move |_| submitted_here.set(true)>
                <input type="hidden" name="user_id" value=user_id/>
                <div class="field">
                    <label for=field_id.clone()>"New password"</label>
                    <input
                        id=field_id.clone()
                        name="password"
                        type="password"
                        autocomplete="new-password"
                        minlength="12"
                        required
                        autofocus
                        aria-describedby=format!("{field_id}-help")
                    />
                    <p id=format!("{field_id}-help") class="help">
                        "At least 12 characters. They are signed out everywhere."
                    </p>
                </div>
                {move || {
                    submitted_here
                        .get()
                        .then(|| err.get())
                        .flatten()
                        .map(|msg| view! { <p class="form-error" role="alert">{msg}</p> })
                }}
                <div class="modal-actions">
                    <button type="button" class="btn" on:click=move |_| open.set(false)>
                        "Cancel"
                    </button>
                    <button
                        class="btn primary"
                        type="submit"
                        disabled=move || action.pending().get()
                        aria-busy=move || action.pending().get().to_string()
                    >
                        {move || if action.pending().get() { "Setting…" } else { "Set password" }}
                    </button>
                </div>
            </ActionForm>
        </Modal>
    }
}

/// User groups. Administrators create them and choose who is in each; PMs
/// then add a whole group to an engagement from its Team page.
#[component]
pub fn GroupsPage() -> impl IntoView {
    let create = ServerAction::<CreateGroup>::new();
    let delete = ServerAction::<DeleteGroup>::new();
    let add = ServerAction::<AddGroupMember>::new();
    let remove = ServerAction::<RemoveGroupMember>::new();
    let refresh = RwSignal::new(0usize);
    let (c_ok, d_ok, a_ok, r_ok) = (
        ok_version(create),
        ok_version(delete),
        ok_version(add),
        ok_version(remove),
    );
    Effect::new(move |prev: Option<(usize, usize, usize, usize)>| {
        let cur = (c_ok.get(), d_ok.get(), a_ok.get(), r_ok.get());
        if prev.is_some_and(|p| cur.0 > p.0 || cur.1 > p.1 || cur.2 > p.2 || cur.3 > p.3) {
            refresh.update(|n| *n += 1);
        }
        cur
    });
    let groups = Resource::new(move || refresh.get(), |_| list_groups());
    let new_open = RwSignal::new(false);
    let new_form = NodeRef::<leptos::html::Form>::new();
    Effect::new(move |_| {
        if let Some(Ok(())) = create.value().get() {
            new_open.set(false);
            if let Some(f) = new_form.get_untracked() {
                f.reset();
            }
        }
    });

    view! {
        <Title text="Groups | RFWT"/>
        // Transition keeps the groups on screen while they refresh after a change.
        <Transition fallback=move || {
            view! {
                <header class=PAGE_HEADER>
                    <div class=PAGE_TITLE>
                        <h1>"Groups"</h1>
                    </div>
                </header>
                <Loading/>
            }
        }>
            {move || Suspend::new(async move {
                let groups = match groups.await {
                    Err(e) => return error_view(e),
                    Ok(g) => g,
                };
                let total = groups.len();
                view! {
                    <header class=PAGE_HEADER>
                        <div class=PAGE_TITLE>
                            <h1>"Groups"</h1>
                            <p class=PAGE_META>
                                <span class="num">{total}</span>
                                {if total == 1 { " group" } else { " groups" }}
                                " · adding a group to an engagement copies its members at that moment"
                            </p>
                        </div>
                        <div class=PAGE_ACTIONS>
                            <button
                                type="button"
                                class="btn primary"
                                aria-haspopup="dialog"
                                on:click=move |_| new_open.set(true)
                            >
                                "New group"
                            </button>
                        </div>
                    </header>
                    {form_status(add.value(), None)}
                    {form_status(remove.value(), None)}
                    {groups_view(groups, add, remove, delete, new_open)}
                }
                    .into_any()
            })}
        </Transition>
        <Modal open=new_open title="New group">
            <p class="muted">
                "Adding a group to an engagement adds the people in it at that moment. Changing a group later does not change engagement access."
            </p>
            <ActionForm action=create node_ref=new_form>
                <div class="field">
                    <label for="ng-name">"Group name"</label>
                    <input id="ng-name" name="name" required maxlength="100" autocomplete="off" autofocus/>
                </div>
                {form_status(create.value(), None)}
                <div class="modal-actions">
                    <button type="button" class="btn" on:click=move |_| new_open.set(false)>
                        "Cancel"
                    </button>
                    <button
                        class="btn primary"
                        type="submit"
                        disabled=move || create.pending().get()
                        aria-busy=move || create.pending().get().to_string()
                    >
                        {move || if create.pending().get() { "Creating…" } else { "Create group" }}
                    </button>
                </div>
            </ActionForm>
        </Modal>
    }
}

/// The group list, or the empty state when there are none.
fn groups_view(
    groups: Vec<Group>,
    add: ServerAction<AddGroupMember>,
    remove: ServerAction<RemoveGroupMember>,
    delete: ServerAction<DeleteGroup>,
    new_open: RwSignal<bool>,
) -> AnyView {
    if groups.is_empty() {
        return view! {
            <div class="empty">
                <h2>"No groups yet"</h2>
                <p class="muted">
                    "Create a group for a team you staff together, such as the web testing team, then add it to engagements in one step."
                </p>
                <button
                    type="button"
                    class="btn"
                    aria-haspopup="dialog"
                    on:click=move |_| new_open.set(true)
                >
                    "New group"
                </button>
            </div>
        }
            .into_any();
    }
    view! {
        // One column; two side by side on very wide screens.
        <div class="flex flex-col gap-4 min-[1600px]:grid min-[1600px]:grid-cols-2 min-[1600px]:[align-items:start]">
            {groups
                .into_iter()
                .map(|g| view! { <GroupBlock group=g add=add remove=remove delete=delete/> })
                .collect_view()}
        </div>
    }
    .into_any()
}

#[component]
fn GroupBlock(
    group: Group,
    add: ServerAction<AddGroupMember>,
    remove: ServerAction<RemoveGroupMember>,
    delete: ServerAction<DeleteGroup>,
) -> impl IntoView {
    let g = group;
    let gid = g.id;
    let count = people_count(g.members.len() as i64);

    view! {
        <article class="panel-static flex flex-col gap-3" aria-labelledby=format!("group-{gid}-h")>
            <header class="flex flex-wrap items-center gap-3">
                <Avatar name=g.name.clone() group=true/>
                <div class="min-w-0 flex-1">
                    <h2 id=format!("group-{gid}-h") class="m-0 text-lg wrap-anywhere">{g.name.clone()}</h2>
                    <p class="muted text-md">{count}</p>
                </div>
                <ConfirmDelete
                    label="Delete group"
                    aria_label=format!("Delete the group {}", g.name)
                    close_on=ok_version(delete)
                    error=action_error(delete)
                >
                    <ActionForm action=delete>
                        <input type="hidden" name="group_id" value=gid/>
                        <p class="help">"Engagement memberships stay as they are."</p>
                        <button
                            class="btn danger small"
                            type="submit"
                            disabled=move || delete.pending().get()
                            aria-busy=move || delete.pending().get().to_string()
                        >
                            {move || if delete.pending().get() { "Deleting…".to_owned() } else { format!("Delete {}", g.name) }}
                        </button>
                    </ActionForm>
                </ConfirmDelete>
            </header>
            {if g.members.is_empty() {
                view! { <p class="muted text-md">"Nobody in this group yet."</p> }.into_any()
            } else {
                view! {
                    <ul class="plain flex flex-col border-t border-t-rule">
                        {g
                            .members
                            .into_iter()
                            .map(|m| {
                                view! {
                                    // The person, then Remove at the far end.
                                    <li class="flex min-h-(--row-h) items-center justify-between gap-4 px-0 py-1 not-first:border-t not-first:border-t-rule max-md:flex-wrap max-md:gap-x-3 max-md:gap-y-2">
                                        <span class="inline-flex min-w-0 items-center gap-2 max-md:flex-wrap">
                                            <Avatar name=m.display_name.clone()/>
                                            <span>{m.display_name.clone()}</span>
                                            <span class="mono muted text-sm wrap-anywhere">{m.username}</span>
                                        </span>
                                        <ActionForm action=remove attr:class="m-0">
                                            <input type="hidden" name="group_id" value=gid/>
                                            <input type="hidden" name="user_id" value=m.user_id/>
                                            <button
                                                class="btn small"
                                                type="submit"
                                                aria-label=format!("Remove {} from the group", m.display_name)
                                                disabled=move || remove.pending().get()
                                                aria-busy=move || remove.pending().get().to_string()
                                            >
                                                {move || if remove.pending().get() { "Removing…" } else { "Remove" }}
                                            </button>
                                        </ActionForm>
                                    </li>
                                }
                            })
                            .collect_view()}
                    </ul>
                }
                    .into_any()
            }}
            <PeoplePicker
                scope=SearchScope::Group(gid)
                on_pick=move |hit| {
                    if let SearchHit::User { username, .. } = hit {
                        add.dispatch(AddGroupMember { group_id: gid, username });
                    }
                }
                input_id=format!("gm-search-{gid}")
                label="Add people"
            />
        </article>
    }
}
