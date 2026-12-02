//! Route layouts that own "who is this user here" (see docs/adr/0001).
//! Pages still choose controls with `Role::can_*`; the server enforces every action.

use leptos::prelude::*;
use leptos_meta::Title;
use leptos_router::components::{A, Outlet};

use super::{
    Avatar, RoleTag,
    engagement_menu::{EngagementDialogs, EngagementMenu, EngagementModals},
    use_id, with_id,
};
use crate::{
    Session,
    api::{UpdateEngagement, get_engagement},
    model::{CurrentUser, Engagement, Role},
};

/// The engagement for every page under `/engagements/:id`, loaded once.
#[derive(Clone, Copy)]
pub struct EngagementContext {
    pub engagement: Resource<Result<Engagement, ServerFnError>>,
}

/// The engagement resource for the current page. Only valid under `EngagementLayout`.
pub fn use_engagement() -> Resource<Result<Engagement, ServerFnError>> {
    expect_context::<EngagementContext>().engagement
}

/// What the role means here, in a sentence the user can act on.
fn role_summary(role: Role) -> &'static str {
    match role {
        Role::Pm => "You manage this engagement: details, team, checklists, and deleting findings.",
        Role::Pentester => "You can add findings, evidence and checklist results.",
        Role::Viewer => "Read only: you can view and download everything, but not change it.",
    }
}

#[component]
pub fn EngagementLayout() -> impl IntoView {
    let id = use_id("id");
    let version = RwSignal::new(0usize);
    let engagement = Resource::new(
        move || (id.get(), version.get()),
        |(id, _)| with_id(id, get_engagement),
    );
    provide_context(EngagementContext { engagement });
    // PM quick actions from the bar's menu. A saved edit reloads the
    // engagement here and on every page, and closes the panel.
    let dialogs = EngagementDialogs::new();
    let update = ServerAction::<UpdateEngagement>::new();
    Effect::new(move |prev: Option<usize>| {
        let v = update.version().get();
        if prev.is_some_and(|p| p != v) && matches!(update.value().get_untracked(), Some(Ok(()))) {
            version.update(|n| *n += 1);
            dialogs.close();
        }
        v
    });
    // Moving to another engagement closes any open dialog.
    Effect::new(move |_| {
        id.track();
        dialogs.close();
    });

    view! {
        // Only the bar waits on the engagement. The page outlet stays outside the
        // async block (inside it, hydration renders the page twice); pages read
        // the same resource and show the not-found or error view themselves.
        <Transition>
            {move || Suspend::new(async move {
                engagement
                    .await
                    .ok()
                    .map(|e| {
                        // Engagement window, when either date is set.
                        let window = (!e.starts_on.is_empty() || !e.ends_on.is_empty())
                            .then(|| format!("{} to {}", e.starts_on, e.ends_on));
                        view! {
                            <div class="context-bar engagement-bar">
                                <a
                                    class="context-name engagement-name"
                                    href=format!("/engagements/{}", e.id)
                                >
                                    {e.name.clone()}
                                </a>
                                <span class="context-sep" aria-hidden="true"></span>
                                <span class="context-meta">{e.client.clone()} " · " {e.kind.clone()}</span>
                                {window
                                    .map(|w| {
                                        view! {
                                            <span class="context-sep" aria-hidden="true"></span>
                                            <span class="context-window mono">{w}</span>
                                        }
                                    })}
                                <div class="context-role engagement-role" data-role=e.role.key()>
                                    <span class="context-role-summary">{role_summary(e.role)}</span>
                                    <RoleTag role=e.role/>
                                </div>
                                {(e.role.can_manage() && e.managed_by.is_none()).then(|| view! { <EngagementMenu dialogs=dialogs/> })}
                            </div>
                            {e.managed_by
                                .as_deref()
                                .map(|hub| {
                                    let locked = e.handoff.as_deref() == Some("returned");
                                    view! {
                                        <p class="handoff-note" role="note">
                                            {if locked {
                                                "Locked: the final return was sent. Nothing can be changed here unless the PM issues the engagement again (RFWT "
                                            } else {
                                                "Field copy. Details and team come from the PM's RFWT ("
                                            }}
                                            <span class="mono">{super::members::group4(hub)}</span>
                                            {if locked {
                                                "). Once the PM confirms the import, remove this copy with rfwt-server wipe."
                                            } else {
                                                "); your findings, evidence, checklist and log go back in your return package."
                                            }}
                                        </p>
                                    }
                                })}
                            {(e.role.can_manage() && e.managed_by.is_none()).then(|| view! { <EngagementModals engagement=e.clone() dialogs=dialogs update=update/> })}
                        }
                    })
            })}
        </Transition>
        <Outlet/>
    }
}

/// Account block at the foot of the sidebar: initials, name, and "Administrator"
/// (or the username) underneath, then Account and Sign out. Same links and
/// sign-out form as before; lib.rs's `Sidebar` renders it in place of its inline block.
#[component]
pub fn SidebarUser(user: CurrentUser) -> impl IntoView {
    let session = expect_context::<Session>();
    let is_admin = user.is_admin;
    let role_line = if is_admin {
        "Administrator".to_owned()
    } else {
        user.username.clone()
    };

    view! {
        <div class="sidebar-user">
            <div class="sidebar-user-who">
                <Avatar name=user.display_name.clone()/>
                <div class="sidebar-user-text">
                    <p class="sidebar-user-name">{user.display_name.clone()}</p>
                    <p class="sidebar-user-role" class:mono=!is_admin>
                        {role_line}
                    </p>
                </div>
            </div>
            <div class="sidebar-user-actions">
                <A href="/account" attr:class="btn small">
                    "Account"
                </A>
                <ActionForm action=session.logout>
                    <button type="submit" class="btn small">
                        "Sign out"
                    </button>
                </ActionForm>
            </div>
        </div>
    }
}

/// Admin pages render for administrators only; everyone else gets a 403.
#[component]
pub fn AdminLayout() -> impl IntoView {
    let user = expect_context::<CurrentUser>();
    if user.is_admin {
        return view! { <Outlet/> }.into_any();
    }
    #[cfg(feature = "ssr")]
    if let Some(response) = use_context::<leptos_axum::ResponseOptions>() {
        response.set_status(http::StatusCode::FORBIDDEN);
    }
    view! {
        <Title text="Administrators only | RFWT"/>
        <div class="empty" role="alert">
            <h1>"Administrators only"</h1>
            <p class="muted">
                "Users, groups, checklist templates, the finding library and API tokens are managed by administrators. Ask one if you need a change here."
            </p>
            <a href="/">"Back to engagements"</a>
        </div>
    }
    .into_any()
}
