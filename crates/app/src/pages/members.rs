use leptos::prelude::*;
use leptos_meta::Title;
use leptos_router::hooks::use_query_map;

use super::{
    Avatar, ConfirmDelete, Loading, RoleTag, err_text, error_view, form_status,
    modal::Modal,
    ok_version,
    picker::{PeoplePicker, SearchScope},
    use_engagement, use_id, with_id,
};
use crate::{
    api::*,
    model::{CurrentUser, Role, SearchHit, people_count},
};

#[component]
pub fn MembersPage() -> impl IntoView {
    let me = expect_context::<CurrentUser>();
    let id = use_id("id");
    let add = ServerAction::<AddMember>::new();
    let set_role = ServerAction::<SetMemberRole>::new();
    let remove = ServerAction::<RemoveMember>::new();
    let add_group = ServerAction::<AddGroupToEngagement>::new();
    let engagement = use_engagement();
    let members = Resource::new(
        move || {
            (
                id.get(),
                add.version().get(),
                add_group.version().get(),
                set_role.version().get(),
                remove.version().get(),
            )
        },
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
                    let member_total = members.len();
                    view! {
                        <Title text=format!("Team | {} | RFWT", e.name)/>
                        <header class="page-header">
                            <div class="page-title">
                                <h1>"Team and roles"</h1>
                                <p class="page-meta">
                                    <span class="num">{member_total}</span>
                                    {if member_total == 1 { " member" } else { " members" }}
                                </p>
                            </div>
                            {manage
                                .then(|| {
                                    view! {
                                        <div class="page-actions">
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
                        <dl class="role-legend">
                            <div>
                                <dt>"PM"</dt>
                                <dd>"Edits engagement details, manages members and roles, deletes findings and evidence."</dd>
                            </div>
                            <div>
                                <dt>"Pentester"</dt>
                                <dd>"Adds and edits findings, attaches evidence, updates the checklist."</dd>
                            </div>
                            <div>
                                <dt>"Viewer"</dt>
                                <dd>"Reads everything, changes nothing."</dd>
                            </div>
                        </dl>
                        {form_status(set_role.value(), None)}
                        {form_status(remove.value(), None)}
                        <div class="table-wrap" tabindex="0" role="region" aria-label="Team members">
                            <table class="data-table team-table">
                                <thead>
                                    <tr>
                                        <th scope="col">"Name"</th>
                                        <th scope="col">"Username"</th>
                                        <th scope="col">"Role"</th>
                                        {manage.then(|| view! { <th scope="col"><span class="visually-hidden">"Actions"</span></th> })}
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
                                                        <span class="member-name">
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
                                                                <label class="visually-hidden" for=select_id.clone()>
                                                                    "Role for "
                                                                    {m.display_name.clone()}
                                                                </label>
                                                                <select
                                                                    id=select_id
                                                                    class="status-select"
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
                                                                    <ConfirmDelete label="Remove" aria_label=remove_label close_on=ok_version(remove)>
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
                        {manage.then(|| view! { <OfflineHandoff engagement=eid/> })}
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
                        .map(|e| view! { <AddMembers engagement=e.id add=add add_group=add_group/> })
                })}
            </Suspense>
        </Modal>
    }
}

/// Outcome of `POST /engagements/{id}/package`, from its `?package=` redirect.
fn package_message(code: &str) -> Option<&'static str> {
    match code {
        "short" => Some("Use a passphrase of at least 12 characters."),
        "mismatch" => Some("The passphrases do not match."),
        "no-pentester" => Some("Add a pentester to the team first: the package is opened as them."),
        "error" => Some("Could not make the package. The server log has details."),
        _ => None,
    }
}

/// PM-only: hand the engagement to a pentester who works offline. The form
/// posts to the server, which answers with the package file.
#[component]
fn OfflineHandoff(engagement: i64) -> impl IntoView {
    let query = use_query_map();
    let fingerprint = Resource::new(|| (), |_| instance_fingerprint());
    let message = move || {
        query
            .with(|q| q.get("package"))
            .and_then(|c| package_message(&c))
    };
    view! {
        <section class="section panel-static handoff" aria-labelledby="handoff-heading">
            <div class="section-head">
                <div>
                    <h2 id="handoff-heading">"Offline handoff"</h2>
                    <p class="muted">
                        "For engagements where testing happens on a machine that cannot reach \
                         this RFWT. The package holds this engagement, its team, checklist, \
                         evidence and the finding library, encrypted with the passphrase. \
                         The pentester opens it with "
                        <code>"rfwt-server init <folder> --from <file>"</code>
                        "."
                    </p>
                </div>
            </div>
            <p class="handoff-fingerprint">
                "Fingerprint of this RFWT, for the pentester to confirm: "
                <Suspense fallback=|| view! { <span class="muted">"…"</span> }>
                    {move || Suspend::new(async move {
                        fingerprint
                            .await
                            .map(|f| view! { <span class="mono">{group4(&f)}</span> }.into_any())
                            .unwrap_or_else(|e| view! { <span class="muted">{err_text(&e)}</span> }.into_any())
                    })}
                </Suspense>
            </p>
            {move || message().map(|m| view! { <p class="form-error" role="alert">{m}</p> })}
            <form method="post" action=format!("/engagements/{engagement}/package") class="handoff-form">
                <div class="form-grid">
                    <div class="field">
                        <label for="handoff-pass">"Passphrase"</label>
                        <input
                            id="handoff-pass"
                            name="passphrase"
                            type="password"
                            required
                            minlength="12"
                            autocomplete="new-password"
                        />
                    </div>
                    <div class="field">
                        <label for="handoff-repeat">"Repeat passphrase"</label>
                        <input
                            id="handoff-repeat"
                            name="repeat"
                            type="password"
                            required
                            minlength="12"
                            autocomplete="new-password"
                        />
                    </div>
                </div>
                <p class="muted">
                    "Send the passphrase by a different channel than the file, and read \
                     the fingerprint to the pentester when they open it."
                </p>
                <div class="form-actions">
                    <button class="btn primary" type="submit">"Download issue package"</button>
                </div>
            </form>
        </section>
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
) -> impl IntoView {
    let eid = engagement;
    let picked = RwSignal::new(None::<SearchHit>);
    let role = RwSignal::new(Role::Pentester);
    // Which action ran last, so only its outcome is shown.
    let last_was_group = RwSignal::new(None::<bool>);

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
        <div class="add-members">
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
                            <div class="picked">
                                <Avatar name=hit.name().to_owned() group=is_group/>
                                <div class="picked-who">
                                    <strong>{hit.name().to_owned()}</strong>
                                    <span class="muted">{detail}</span>
                                </div>
                                <div class="field">
                                    <label for="add-role">"Role"</label>
                                    <select
                                        id="add-role"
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
                                <div class="picked-actions">
                                    <button
                                        class="btn primary"
                                        type="button"
                                        on:click=submit
                                        disabled=move || add.pending().get() || add_group.pending().get()
                                        aria-busy=move || (add.pending().get() || add_group.pending().get()).to_string()
                                    >
                                        {move || if add.pending().get() || add_group.pending().get() { "Adding…" } else { "Add to engagement" }}
                                    </button>
                                    <button class="btn" type="button" on:click=move |_| picked.set(None)>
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
