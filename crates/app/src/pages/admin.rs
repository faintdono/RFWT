use leptos::prelude::*;
use leptos_meta::Title;

use super::{
    Avatar, ConfirmDelete, Loading, error_view, form_status,
    modal::Modal,
    ok_version,
    picker::{PeoplePicker, SearchScope},
};
use crate::{
    api::*,
    model::{CurrentUser, Group, SearchHit, people_count},
};

/// User accounts. Administrators only; the server rejects everyone else.
#[component]
pub fn UsersPage() -> impl IntoView {
    let me = expect_context::<CurrentUser>().id;
    let create = ServerAction::<CreateUser>::new();
    let reset = ServerAction::<ResetPassword>::new();
    let toggle = ServerAction::<SetUserDisabled>::new();
    let users = Resource::new(
        move || (create.version().get(), toggle.version().get()),
        |_| list_users(),
    );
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
                <header class="page-header">
                    <div class="page-title">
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
                        view! {
                            <header class="page-header">
                                <div class="page-title">
                                    <h1>"Users"</h1>
                                    <p class="page-meta">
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
                                <div class="page-actions">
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
                            {form_status(reset.value(), Some("Password reset. The user was signed out everywhere."))}
                            {form_status(toggle.value(), None)}
                            <div class="table-wrap" tabindex="0" role="region" aria-label="Users">
                                <table class="data-table users-table">
                                    <thead>
                                        <tr>
                                            <th scope="col">"Name"</th>
                                            <th scope="col">"Username"</th>
                                            <th scope="col">"Access"</th>
                                            <th scope="col">"Status"</th>
                                            <th scope="col">"Created"</th>
                                            <th scope="col">
                                                <span class="visually-hidden">"Actions"</span>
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
                                                    <tr class:is-disabled=u.disabled>
                                                        <th scope="row" class="cell-user">
                                                            <span class="user-cell">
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
                                                                view! { <span class="tag" data-account="admin">"Administrator"</span> }.into_any()
                                                            } else {
                                                                view! { <span class="tag" data-account="user">"User"</span> }.into_any()
                                                            }}
                                                        </td>
                                                        <td data-label="Status">
                                                            {if u.disabled {
                                                                view! { <span class="tag" data-account="disabled">"Disabled"</span> }.into_any()
                                                            } else {
                                                                view! { <span class="tag" data-account="active">"Active"</span> }.into_any()
                                                            }}
                                                        </td>
                                                        <td class="mono muted" data-label="Created">{u.created_at}</td>
                                                        <td class="row-actions user-actions">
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
                                                            {match (u.disabled, uid == me) {
                                                                (_, true) => None,
                                                                (true, false) => Some(view! {
                                                                    <ActionForm action=toggle>
                                                                        <input type="hidden" name="user_id" value=uid/>
                                                                        <input type="hidden" name="disabled" value="false"/>
                                                                        <button
                                                                            class="btn small"
                                                                            type="submit"
                                                                            aria-label=enable_label
                                                                            disabled=move || toggle.pending().get()
                                                                            aria-busy=move || toggle.pending().get().to_string()
                                                                        >
                                                                            {move || if toggle.pending().get() { "Enabling…" } else { "Enable" }}
                                                                        </button>
                                                                    </ActionForm>
                                                                }.into_any()),
                                                                (false, false) => Some(view! {
                                                                    <ConfirmDelete label="Disable" aria_label=disable_label.clone() close_on=ok_version(toggle)>
                                                                        <ActionForm action=toggle>
                                                                            <input type="hidden" name="user_id" value=uid/>
                                                                            <input type="hidden" name="disabled" value="true"/>
                                                                            <p class="muted">"Signs them out now. Their findings and evidence stay."</p>
                                                                            <button
                                                                                class="btn danger small"
                                                                                type="submit"
                                                                                aria-label=format!("Disable the account of {name}")
                                                                                disabled=move || toggle.pending().get()
                                                                                aria-busy=move || toggle.pending().get().to_string()
                                                                            >
                                                                                {move || if toggle.pending().get() { "Disabling…" } else { "Disable account" }}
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
                                    <button
                                        class="btn primary"
                                        type="submit"
                                        disabled=move || create.pending().get()
                                        aria-busy=move || create.pending().get().to_string()
                                    >
                                        {move || if create.pending().get() { "Creating…" } else { "Create user" }}
                                    </button>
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
    let done = ok_version(action);
    Effect::new(move |prev: Option<usize>| {
        let v = done.get();
        if prev.is_some_and(|p| v > p) {
            open.set(false);
        }
        v
    });
    view! {
        <button type="button" class="btn small" aria-label=label aria-haspopup="dialog" on:click=move |_| open.set(true)>
            "Reset password"
        </button>
        <Modal open=open title=format!("Reset password for {name}")>
            <ActionForm action=action>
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
                {form_status(action.value(), None)}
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
    let groups = Resource::new(
        move || {
            (
                create.version().get(),
                delete.version().get(),
                add.version().get(),
                remove.version().get(),
            )
        },
        |_| list_groups(),
    );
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
                <header class="page-header">
                    <div class="page-title">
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
                    <header class="page-header">
                        <div class="page-title">
                            <h1>"Groups"</h1>
                            <p class="page-meta">
                                <span class="num">{total}</span>
                                {if total == 1 { " group" } else { " groups" }}
                                " · adding a group to an engagement copies its members at that moment"
                            </p>
                        </div>
                        <div class="page-actions">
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
                    {form_status(delete.value(), None)}
                    {form_status(add.value(), None)}
                    {form_status(remove.value(), None)}
                    {groups_view(groups, add, remove, delete)}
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
                <button
                    class="btn primary"
                    type="submit"
                    disabled=move || create.pending().get()
                    aria-busy=move || create.pending().get().to_string()
                >
                    {move || if create.pending().get() { "Creating…" } else { "Create group" }}
                </button>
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
) -> AnyView {
    if groups.is_empty() {
        return view! {
            <div class="empty">
                <h2>"No groups yet"</h2>
                <p class="muted">
                    "Create a group for a team you staff together, such as the web testing team, then add it to engagements in one step."
                </p>
            </div>
        }
            .into_any();
    }
    view! {
        <div class="group-list">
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
        <article class="panel-static group-block" aria-labelledby=format!("group-{gid}-h")>
            <header class="group-head">
                <Avatar name=g.name.clone() group=true/>
                <div class="group-title">
                    <h2 id=format!("group-{gid}-h")>{g.name.clone()}</h2>
                    <p class="muted group-count">{count}</p>
                </div>
                <ConfirmDelete label="Delete group" aria_label=format!("Delete the group {}", g.name) close_on=ok_version(delete)>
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
                view! { <p class="muted group-empty">"Nobody in this group yet."</p> }.into_any()
            } else {
                view! {
                    <ul class="plain people group-people">
                        {g
                            .members
                            .into_iter()
                            .map(|m| {
                                view! {
                                    <li>
                                        <span class="person">
                                            <Avatar name=m.display_name.clone()/>
                                            <span>{m.display_name.clone()}</span>
                                            <span class="mono muted">{m.username}</span>
                                        </span>
                                        <ActionForm action=remove>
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
