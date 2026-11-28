use leptos::prelude::*;
use leptos_meta::Title;

use super::{
    ConfirmDelete, Loading, error_view, form_status,
    picker::{PeoplePicker, SearchScope},
};
use crate::{
    api::*,
    model::{Group, SearchHit, people_count},
};

/// User accounts. Administrators only; the server rejects everyone else.
#[component]
pub fn UsersPage() -> impl IntoView {
    let create = ServerAction::<CreateUser>::new();
    let users = Resource::new(move || create.version().get(), |_| list_users());

    view! {
        <Title text="Users | RFWT"/>
        <header class="page-header">
            <h1>"Users"</h1>
        </header>
        <Suspense fallback=Loading>
            {move || Suspend::new(async move {
                match users.await {
                    Err(e) => error_view(e),
                    Ok(users) => {
                        view! {
                            <div class="table-wrap">
                                <table class="data-table">
                                    <thead>
                                        <tr>
                                            <th scope="col">"Name"</th>
                                            <th scope="col">"Username"</th>
                                            <th scope="col">"Access"</th>
                                            <th scope="col">"Created"</th>
                                        </tr>
                                    </thead>
                                    <tbody>
                                        {users
                                            .into_iter()
                                            .map(|u| {
                                                view! {
                                                    <tr>
                                                        <th scope="row">{u.display_name}</th>
                                                        <td class="mono muted">{u.username}</td>
                                                        <td>{if u.is_admin { "Administrator" } else { "User" }}</td>
                                                        <td class="mono muted">{u.created_at}</td>
                                                    </tr>
                                                }
                                            })
                                            .collect_view()}
                                    </tbody>
                                </table>
                            </div>
                            <section class="section panel-static" aria-labelledby="new-user-h">
                                <h2 id="new-user-h">"New user"</h2>
                                <p class="muted">
                                    "Engagement roles are set per engagement by its PM. Administrators can also create users and engagements."
                                </p>
                                <ActionForm action=create>
                                    <div class="form-grid">
                                        <div class="field">
                                            <label for="nu-username">"Username"</label>
                                            <input id="nu-username" name="username" required autocomplete="off"/>
                                        </div>
                                        <div class="field">
                                            <label for="nu-name">"Display name"</label>
                                            <input id="nu-name" name="display_name" required maxlength="100"/>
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
                                    {form_status(create.value(), Some("User created."))}
                                    <button
                                        class="btn primary"
                                        type="submit"
                                        disabled=move || create.pending().get()
                                    >
                                        "Create user"
                                    </button>
                                </ActionForm>
                            </section>
                        }
                            .into_any()
                    }
                }
            })}
        </Suspense>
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

    view! {
        <Title text="Groups | RFWT"/>
        <header class="page-header">
            <h1>"Groups"</h1>
            <p class="muted">
                "Adding a group to an engagement adds the people in it at that moment. Changing a group later does not change engagement access."
            </p>
        </header>
        {form_status(delete.value(), None)}
        {form_status(add.value(), None)}
        {form_status(remove.value(), None)}
        <Suspense fallback=Loading>
            {move || Suspend::new(async move {
                match groups.await {
                    Err(e) => error_view(e),
                    Ok(groups) if groups.is_empty() => {
                        view! {
                            <div class="empty">
                                <h2>"No groups yet"</h2>
                                <p class="muted">
                                    "Create a group for a team you staff together, such as the web testing team, then add it to engagements in one step."
                                </p>
                            </div>
                        }
                            .into_any()
                    }
                    Ok(groups) => {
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
                }
            })}
        </Suspense>
        <section class="section panel-static" aria-labelledby="new-group-h">
            <h2 id="new-group-h">"New group"</h2>
            <ActionForm action=create>
                <div class="field">
                    <label for="ng-name">"Group name"</label>
                    <input id="ng-name" name="name" required maxlength="100" autocomplete="off"/>
                </div>
                {form_status(create.value(), Some("Group created."))}
                <button class="btn primary" type="submit" disabled=move || create.pending().get()>
                    "Create group"
                </button>
            </ActionForm>
        </section>
    }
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
        <article class="group-block">
            <header class="evidence-head">
                <div>
                    <h2>{g.name.clone()}</h2>
                    <p class="muted evidence-meta">{count}</p>
                </div>
                <ConfirmDelete label="Delete group">
                    <ActionForm action=delete>
                        <input type="hidden" name="group_id" value=gid/>
                        <p class="help">"Engagement memberships stay as they are."</p>
                        <button class="btn danger small" type="submit">
                            "Delete " {g.name.clone()}
                        </button>
                    </ActionForm>
                </ConfirmDelete>
            </header>
            {if g.members.is_empty() {
                view! { <p class="muted">"Nobody in this group yet."</p> }.into_any()
            } else {
                view! {
                    <ul class="plain people">
                        {g
                            .members
                            .into_iter()
                            .map(|m| {
                                view! {
                                    <li>
                                        <span>
                                            {m.display_name.clone()} " "
                                            <span class="mono muted">{m.username}</span>
                                        </span>
                                        <ActionForm action=remove>
                                            <input type="hidden" name="group_id" value=gid/>
                                            <input type="hidden" name="user_id" value=m.user_id/>
                                            <button
                                                class="btn small"
                                                type="submit"
                                                aria-label=format!("Remove {} from the group", m.display_name)
                                            >
                                                "Remove"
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
