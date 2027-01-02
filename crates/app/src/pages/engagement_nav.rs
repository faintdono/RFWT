//! The engagement's part of the sidebar: Overview, then the pages in four
//! areas (Work, Context, Deliver, Record; see docs/adr/0004), with a count
//! beside a page when something there waits for the person signed in.

use leptos::prelude::*;
use leptos_router::{components::A, hooks::use_location};

use crate::{
    NAV_GROUP, NAV_LABEL, NAV_LINK,
    attention_api::{Attention, attention_counts},
};

/// The links of one area, under its label.
const AREA: &str = "flex flex-col gap-0.5 pointer-coarse:gap-2";
/// The count at the right of a link.
const COUNT: &str = "chip action ml-auto shrink-0 py-0";
/// The name of a link that also carries a count: cut short before the count is.
const NAME: &str = "min-w-0 truncate";

/// The counts for the engagement being viewed, loaded by [`provide_attention`].
#[derive(Clone, Copy)]
struct AttentionContext(Resource<Result<Attention, ServerFnError>>);

/// The engagement a path belongs to, when it is one under `/engagements/:id`.
fn engagement_id(path: &str) -> Option<i64> {
    path.strip_prefix("/engagements/")
        .and_then(|rest| rest.split('/').next())
        .and_then(|id| id.parse().ok())
}

/// Loads the menu's counts for the engagement in the address and reloads
/// them on every move to another page, where they may have changed. Called
/// once at the top of the signed-in layout: a resource created inside its
/// suspended view (where the sidebar is) would not hydrate.
pub fn provide_attention() {
    let location = use_location();
    let page = Memo::new(move |_| {
        location
            .pathname
            .with(|path| (engagement_id(path), path.clone()))
    });
    let counts = Resource::new(
        move || page.get(),
        |(id, _)| async move {
            match id {
                Some(id) => attention_counts(id).await,
                // Not on an engagement: nothing to count, nothing to ask.
                None => Ok(Attention::default()),
            }
        },
    );
    provide_context(AttentionContext(counts));
}

/// The engagement menu, for the sidebar. Every member sees every entry, as
/// before; the pages and the server decide what each role may do there.
#[component]
pub fn EngagementNav(id: i64) -> impl IntoView {
    let to = move |page: &str| format!("/engagements/{id}/{page}");
    view! {
        <div class=NAV_GROUP aria-label="This engagement" role="group">
            <A href=format!("/engagements/{id}") exact=true attr:class=NAV_LINK>"Overview"</A>
            <div class=AREA role="group" aria-labelledby="nav-area-work">
                <p class=NAV_LABEL id="nav-area-work">"Work"</p>
                <A href=to("findings") attr:class=NAV_LINK><span class=NAME>"Findings"</span> <Waiting count=|a| a.findings/></A>
                <A href=to("unsorted") attr:class=NAV_LINK><span class=NAME>"Unsorted"</span> <Waiting count=|a| a.unsorted/></A>
                <A href=to("checklist") attr:class=NAV_LINK>"Checklist"</A>
                <A href=to("oplog") attr:class=NAV_LINK>"Operation log"</A>
            </div>
            <div class=AREA role="group" aria-labelledby="nav-area-context">
                <p class=NAV_LABEL id="nav-area-context">"Context"</p>
                <A href=to("scope") attr:class=NAV_LINK>"Scope"</A>
                <A href=to("assets") attr:class=NAV_LINK>"Assets"</A>
                <A href=to("infrastructure") attr:class=NAV_LINK>"Infrastructure"</A>
                <A href=to("credentials") attr:class=NAV_LINK>"Credentials"</A>
                <A href=to("members") attr:class=NAV_LINK>"Team"</A>
            </div>
            <div class=AREA role="group" aria-labelledby="nav-area-deliver">
                <p class=NAV_LABEL id="nav-area-deliver">"Deliver"</p>
                <A href=to("handoff") attr:class=NAV_LINK><span class=NAME>"Handoff"</span> <Waiting count=|a| a.handoff/></A>
                <A href=to("checks") attr:class=NAV_LINK>"Checks"</A>
                <A href=to("export") attr:class=NAV_LINK>"Export"</A>
                <A href=to("cleanup") attr:class=NAV_LINK>"Cleanup"</A>
            </div>
            <div class=AREA role="group" aria-labelledby="nav-area-record">
                <p class=NAV_LABEL id="nav-area-record">"Record"</p>
                <A href=to("activity") attr:class=NAV_LINK>"Activity"</A>
                <A href=to("timeline") attr:class=NAV_LINK>"Time line"</A>
            </div>
        </div>
    }
}

/// One count beside a menu entry: nothing while it is zero or unknown, else
/// the number, read out as "3 waiting".
#[component]
fn Waiting(count: fn(&Attention) -> i64) -> impl IntoView {
    let counts = use_context::<AttentionContext>();
    view! {
        // A Transition keeps the last count on screen while the next loads.
        <Transition>
            {move || Suspend::new(async move {
                let n = match counts {
                    Some(AttentionContext(counts)) => counts.await.map(|a| count(&a)).unwrap_or(0),
                    None => 0,
                };
                (n > 0)
                    .then(|| {
                        view! {
                            <span class=COUNT>
                                <span class="num" aria-hidden="true">{n}</span>
                                <span class="sr-only">{format!(", {n} waiting")}</span>
                            </span>
                        }
                    })
            })}
        </Transition>
    }
}

#[cfg(test)]
mod tests {
    use super::engagement_id;

    #[test]
    fn only_engagement_pages_have_an_engagement() {
        assert_eq!(engagement_id("/engagements/7"), Some(7));
        assert_eq!(engagement_id("/engagements/7/findings/3"), Some(7));
        assert_eq!(engagement_id("/engagements/new"), None);
        assert_eq!(engagement_id("/search"), None);
    }
}
