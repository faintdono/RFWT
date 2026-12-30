//! Route layouts that own "who is this user here" (see docs/adr/0001).
//! Pages still choose controls with `Role::can_*`; the server enforces every action.

use leptos::prelude::*;
use leptos_meta::Title;
use leptos_router::components::{A, Outlet};

use super::{
    Avatar, RoleTag,
    capture::CaptureTools,
    engagement_menu::{EngagementDialogs, EngagementMenu, EngagementModals},
    use_id, with_id,
};
use crate::{
    Session,
    api::{UpdateEngagement, get_engagement},
    model::{CurrentUser, Engagement, Role},
};

// Layout of the engagement bar and the account block, as Tailwind utilities.

/// The bar across the top of every engagement page: which engagement, and
/// what your role lets you do on it. Its background runs edge to edge (it
/// undoes the page padding) while its content lines up with the page under
/// it. `context-bar` has no rule of its own: main.css leaves an element with
/// it out of the page's width limit.
const BAR: &str = "context-bar -mx-(--content-pad) -mt-7 mb-7 flex min-h-[56px] flex-wrap items-center gap-x-4 gap-y-2 border-b border-b-rule bg-panel px-[calc(var(--content-pad)+max(0px,(100%-var(--content-max))/2))] py-3 max-2xl:-mx-5 max-2xl:-mt-6 max-2xl:mb-6 max-2xl:px-5 max-md:-mt-5 max-md:-mr-[max(--spacing(4),env(safe-area-inset-right))] max-md:mb-5 max-md:-ml-[max(--spacing(4),env(safe-area-inset-left))] max-md:min-h-0 max-md:gap-x-3 max-md:gap-y-1 max-md:pr-[max(--spacing(4),env(safe-area-inset-right))] max-md:pl-[max(--spacing(4),env(safe-area-inset-left))]";
/// The engagement's name, a link to its overview.
const BAR_NAME: &str = "inline-block py-0.5 font-[600] wrap-anywhere text-ink [text-decoration:none] [&:hover]:text-action [&:hover]:[text-decoration:underline]";
/// A short upright rule between parts of the bar. Gone once the bar may wrap,
/// where it would dangle at the end of a line.
const BAR_SEP: &str = "h-4 w-px bg-control-edge opacity-60 max-2xl:hidden";
/// The role sentence and the role pill, at the far end of the bar. The pill
/// is the shared `tag`, here uppercase with a neutral edge, dashed for the
/// read-only role.
const BAR_ROLE: &str = "flex items-center gap-3 text-sm text-ink-muted [&_.tag]:border-control-edge [&_.tag]:px-2 [&_.tag]:py-0.5 [&_.tag]:text-xs [&_.tag]:leading-[16px] [&_.tag]:font-[600] [&_.tag]:tracking-[0.06em] [&_.tag]:text-ink [&_.tag]:uppercase data-[role=viewer]:[&_.tag]:border-dashed";
/// The role sentence. Below 1900px, where it would push the role onto a
/// second line of the bar, only screen readers get it; the pill carries it
/// visually.
const BAR_ROLE_SUMMARY: &str = "max-w-[44ch] text-right max-[1899px]:absolute max-[1899px]:h-px max-[1899px]:w-px max-[1899px]:overflow-hidden max-[1899px]:whitespace-nowrap max-[1899px]:[clip-path:inset(50%)]";
/// The account block at the foot of the sidebar; a row at the end of the
/// open menu on phones, and hidden there while the menu is closed
/// (`group/sidebar` is the `<aside>` in lib.rs).
const USER: &str = "mt-auto flex shrink-0 flex-col gap-0.5 border-t border-t-rule px-2.5 pt-3 pb-0 text-base max-md:mt-0 max-md:flex-row max-md:flex-wrap max-md:items-center max-md:justify-between max-md:gap-3 max-md:px-2 max-md:pt-3 max-md:group-[:not(.menu-open)]/sidebar:hidden";
/// How Account and Sign out share the block: equal halves in the sidebar,
/// their own width in the phone menu, equal halves again on a small phone.
const USER_ACTION: &str = "flex-[1_1_0] max-md:flex-none max-xs:flex-[1_1_0]";
/// The Account and Sign out buttons: as wide as their half.
const USER_BUTTON: &str = "btn small w-full max-md:w-auto max-xs:w-full";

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
    // Which capture dialog is open: the bar's buttons set it, CaptureTools reads it.
    provide_context(super::capture::CaptureSignals::new());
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
                            <div class=BAR>
                                <a class=BAR_NAME href=format!("/engagements/{}", e.id)>
                                    {e.name.clone()}
                                </a>
                                <span class=BAR_SEP aria-hidden="true"></span>
                                <span class="min-w-0 text-base wrap-anywhere text-ink-muted">{e.client.clone()} " · " {e.kind.clone()}</span>
                                {window
                                    .map(|w| {
                                        view! {
                                            <span class=BAR_SEP aria-hidden="true"></span>
                                            <span class="mono max-w-full text-sm wrap-anywhere whitespace-nowrap text-ink-muted max-md:whitespace-normal">
                                                {w}
                                            </span>
                                        }
                                    })}
                                // Role, capture buttons and menu stay together at the right;
                                // on a narrow bar they move to their own line as one group.
                                <div class="ml-auto flex min-w-0 items-center gap-2 max-md:ml-0 max-md:w-full max-md:flex-wrap">
                                    <div class=BAR_ROLE data-role=e.role.key()>
                                        <span class=BAR_ROLE_SUMMARY>{role_summary(e.role)}</span>
                                        <RoleTag role=e.role/>
                                    </div>
                                    {super::capture::capture_buttons(&e)}
                                    {(e.role.can_manage() && e.managed_by.is_none()).then(|| view! { <EngagementMenu dialogs=dialogs/> })}
                                </div>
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
        <CaptureTools/>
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
        <div class=USER>
            <div class="flex min-w-0 items-center gap-2.5">
                <Avatar name=user.display_name.clone()/>
                <div class="flex min-w-0 flex-col">
                    <p class="truncate">{user.display_name.clone()}</p>
                    <p class="truncate text-sm leading-[16px] text-ink-muted" class:mono=!is_admin>
                        {role_line}
                    </p>
                </div>
            </div>
            <A href="/help" attr:class="mt-2 inline-flex min-h-[24px] items-center self-start text-sm max-md:mt-0 pointer-coarse:min-h-[44px]">"Help"</A>
            <div class="mt-3 flex gap-2 max-md:m-0 max-md:flex-none max-xs:basis-full">
                <A href="/account" attr:class=format!("{USER_BUTTON} {USER_ACTION}")>
                    "Account"
                </A>
                <ActionForm action=session.logout attr:class=format!("m-0 flex {USER_ACTION}")>
                    <button type="submit" class=USER_BUTTON>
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
