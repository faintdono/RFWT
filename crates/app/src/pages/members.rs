use leptos::prelude::*;
use leptos_meta::Title;
use leptos_router::hooks::use_query_map;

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
    model::{CurrentUser, HandoffPerson, PackageRecord, ReviewItem, Role, SearchHit, people_count},
};

/// One role in the legend above the table, with a rule between it and the
/// one before: at its left, or above it when the legend is one column.
const LEGEND_ROLE: &str = "px-4 py-3 not-first:border-l not-first:border-l-rule max-lg:not-first:border-t max-lg:not-first:border-t-rule max-lg:not-first:[border-left:0]";
/// The name of a role in the legend.
const LEGEND_NAME: &str = "text-sm font-semibold text-ink";
/// What a role can do, under its name.
const LEGEND_TEXT: &str = "m-0 mt-1 text-sm leading-[1.45] text-ink-muted";
/// A key fingerprint, in groups of four, to be read aloud and compared.
const FINGERPRINT: &str = "mono font-semibold tracking-[0.04em]";
/// The heading of one part of the offline handoff box.
const HANDOFF_TITLE: &str = "mt-5 mb-2 text-lg";
/// One person in the handoff list.
const HANDOFF_PERSON: &str = "mt-3 rounded-base border border-rule p-3";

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
    // The handoff panel's data, created here at the top of the page and read
    // in the same Suspense as the rest: resources created inside an
    // already-suspended view do not hydrate, and crashed the page.
    let fingerprint = Resource::new(|| (), |_| instance_fingerprint());
    let packages = Resource::new(move || id.get(), |id| with_id(id, list_packages));
    let people = Resource::new(move || id.get(), |id| with_id(id, handoff_people));
    let queue = Resource::new(move || id.get(), |id| with_id(id, review_queue));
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
                    // The handoff panel: PMs on the PM's RFWT issue and take
                    // returns; on a field copy the pentester sends returns.
                    let field = e.managed_by.is_some();
                    let handoff_panel = if manage || (field && e.role.can_contribute()) {
                        let fingerprint = fingerprint.await.map_err(|e| err_text(&e));
                        let packages = packages.await.unwrap_or_default();
                        let people = people.await.unwrap_or_default();
                        let queue = queue.await.unwrap_or_default();
                        Some(view! {
                            <OfflineHandoff
                                engagement=eid
                                field=field
                                state=e.handoff.clone()
                                fingerprint=fingerprint
                                packages=packages
                                people=people
                                queue=queue
                            />
                        })
                    } else {
                        None
                    };
                    let member_total = members.len();
                    view! {
                        <Title text=format!("Team | {} | RFWT", e.name)/>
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
                        {handoff_panel}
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

/// Outcome of `POST /engagements/{id}/package`, from its `?package=` redirect.
fn package_message(code: &str) -> Option<&'static str> {
    match code {
        "code" => Some("That is not a handoff code. Reload the page for a new one."),
        "person" => Some(
            "That person has not sent a return yet. Hand the engagement off to them with a code first.",
        ),
        "unconfirmed" => Some(
            "This copy never confirmed that its engagement file came from the PM, so it does not \
             encrypt returns to that file's key. Open \"Use a passphrase instead\", and compare \
             fingerprints with the PM.",
        ),
        "passphrase-shape" => {
            Some("That passphrase has the shape of a handoff code. Choose a different one.")
        }
        "short" => Some("Use a passphrase of at least 12 characters."),
        "mismatch" => Some("The passphrases do not match."),
        "no-pentester" => Some("Add a pentester to the team first: the package is opened as them."),
        "error" => Some("Could not make the package. The server log has details."),
        _ => None,
    }
}

/// Outcome of `POST /engagements/{id}/package/import`, from its `?import=`
/// redirect: `Ok` for success, `Err` for a problem.
fn import_message(code: &str) -> Option<Result<&'static str, &'static str>> {
    Some(match code {
        "ok" => Ok("Package imported. The history below shows what it changed."),
        "confirm" => Err(
            "This is the first package from that RFWT. Check the fingerprint \
                          below with the sender, then choose the file again and import.",
        ),
        "passphrase" => Err("Wrong code or passphrase, or the file is damaged."),
        "needs-passphrase" => Err(
            "This file is locked with a code or a passphrase. Enter it under \"The file has a code or passphrase\".",
        ),
        "not-for-this" => Err("This file was made for another RFWT, not this one."),
        "missing-file" => Err(
            "The sender left out an evidence file that this RFWT does not have. Ask them to tick \"Include every file\" and send again. Nothing was imported.",
        ),
        "format" => Err("This is not an RFWT package, or it comes from a newer RFWT."),
        "tampered" => Err("The package failed its signature or integrity check. \
                           Do not use it; ask the sender for a new one."),
        "other-engagement" => Err("This package belongs to a different engagement."),
        "rejected" => Err(
            "The package was refused: it was imported already, is older than \
                           one imported before, comes from an RFWT this engagement does not \
                           take packages from, or the handoff has finished.",
        ),
        "invalid" => Err("The package contents are not valid. The server log has details."),
        "too-large" => Err("The file is too large to import here."),
        "no-file" => Err("Choose a package file."),
        "error" => Err("Could not import the package. The server log has details."),
        _ => return None,
    })
}

/// A fingerprint from the URL, only if it looks like one.
fn fingerprint_param(fp: &str) -> Option<String> {
    (fp.len() == 64 && fp.bytes().all(|b| b.is_ascii_hexdigit())).then(|| fp.to_ascii_lowercase())
}

/// Offline handoff. On the PM's RFWT (`field` false) a PM issues the
/// engagement to an offline pentester and imports their returns; on a field
/// copy the pentester sends returns and imports the PM's updates. The forms
/// post to the server, which answers with the package file or a redirect.
#[component]
fn OfflineHandoff(
    engagement: i64,
    field: bool,
    state: Option<String>,
    /// This RFWT's fingerprint, or why it could not be read.
    fingerprint: Result<String, String>,
    packages: Vec<PackageRecord>,
    /// PM's RFWT: the pentesters the engagement can be handed to.
    people: Vec<HandoffPerson>,
    /// Findings that wait for this side after the last file came in.
    queue: Vec<ReviewItem>,
) -> impl IntoView {
    let query = use_query_map();
    let package_dismissed = RwSignal::new(false);
    Effect::new(move |_| {
        query.track();
        package_dismissed.set(false);
    });
    let message = move || {
        (!package_dismissed.get())
            .then(|| {
                query
                    .with(|q| q.get("package"))
                    .and_then(|c| package_message(&c))
            })
            .flatten()
    };
    let import_status = move || {
        query
            .with(|q| q.get("import"))
            .and_then(|c| import_message(&c))
            .map(|r| match r {
                Ok(m) => view! { <p class="form-ok" role="status">{m}</p> }.into_any(),
                Err(m) => view! { <p class="form-error" role="alert">{m}</p> }.into_any(),
            })
    };
    // Set after "?import=confirm": the sender's fingerprint, sent back with
    // the next attempt as the user's confirmation.
    let confirm = move || {
        query.with(|q| {
            (q.get("import").as_deref() == Some("confirm"))
                .then(|| q.get("fp").and_then(|f| fingerprint_param(&f)))
                .flatten()
        })
    };
    // Dropping a handoff file anywhere on this box chooses it and imports it.
    let import_input = NodeRef::<leptos::html::Input>::new();
    let dragging = RwSignal::new(false);
    let on_drop = move |ev: leptos::ev::DragEvent| {
        // Without this the browser would navigate away to the dropped file.
        ev.prevent_default();
        dragging.set(false);
        #[cfg(feature = "hydrate")]
        if let Some(files) = ev.data_transfer().and_then(|d| d.files())
            && let Some(file) = files.get(0)
            && let Some(input) = import_input.get_untracked()
        {
            input.set_files(Some(&files));
            // Only an RFWT file is sent off at once; anything else waits for
            // the person to look at what they dropped. Never while a new
            // sender's fingerprint waits to be confirmed: that takes a click
            // on the button that says so.
            if file.name().ends_with(".rfwtpkg")
                && confirm().is_none()
                && let Some(form) = input.form()
            {
                let _ = form.request_submit();
            }
        }
    };
    let returned = state.as_deref() == Some("returned");
    let (intro, send_title, import_title) = if field {
        (
            "This is your copy of an engagement your PM manages. At the end of the day, \
             download your return and send the file to the PM any way you like: only the \
             PM's RFWT can open it. Each return holds everything so far, so a missed day \
             is no problem. When the PM sends a file back, import it here.",
            "Send to the PM",
            "Import a file from the PM",
        )
    } else {
        (
            "For people who work on their own machine, with no shared server. Hand the \
             engagement to a pentester once, with a code; after that, files go back and \
             forth with nothing to type. Each file can only be opened by the RFWT it is for.",
            "Hand off to a pentester",
            "Import a return",
        )
    };
    let can_send = !(field && returned);
    // Always offered: issuing downloads a file without reloading the page, so
    // a form that waited for the handoff state would stay hidden until a
    // refresh. The server refuses packages that do not fit and says why.
    let import_hint = (!field && state.is_none())
        .then_some("Issue the engagement first; the pentester's returns are imported here.");
    view! {
        <section
            class="section panel-static mt-6 [&.dragging]:[outline:2px_dashed_var(--color-action)] [&.dragging]:outline-offset-2"
            class:dragging=move || dragging.get()
            aria-labelledby="handoff-heading"
            on:drop=on_drop
            on:dragover=move |ev: leptos::ev::DragEvent| {
                ev.prevent_default();
                dragging.set(true);
            }
            on:dragleave=move |_| dragging.set(false)
        >
            <div class="section-head">
                <div>
                    <h2 id="handoff-heading">"Offline handoff"</h2>
                    <p class="muted">{intro}</p>
                </div>
            </div>
            <p>
                "Fingerprint of this RFWT, for the other side to confirm: "
                {match fingerprint {
                    Ok(f) => view! { <span class=FINGERPRINT>{group4(&f)}</span> }.into_any(),
                    Err(e) => view! { <span class="muted">{e}</span> }.into_any(),
                }}
            </p>
            {(field && returned)
                .then(|| {
                    view! {
                        <p class="handoff-note handoff-state my-3" role="status">
                            "The final return was sent, so this copy is read-only. If the PM \
                             reopens the engagement, import their update to carry on. When the \
                             PM confirms they imported it, stop RFWT and remove this copy with \
                             rfwt-server wipe <folder>."
                        </p>
                        <form method="post" action=format!("/engagements/{engagement}/package")>
                            <input type="hidden" name="kind" value="final"/>
                            <input type="hidden" name="all_files" value="yes"/>
                            <p class="muted my-2">
                                "If the PM's RFWT reported a missing file, send the final return again with every file in it."
                            </p>
                            <div class="form-actions">
                                <button class="btn" type="submit">"Download the final return again"</button>
                            </div>
                        </form>
                    }
                })}
            {(!field && returned)
                .then(|| {
                    view! {
                        <p class="handoff-note handoff-state my-3" role="status">
                            "The pentester sent their final return, and the findings are now \
                             owned here. Tell them it arrived, so they can wipe their copy. Set \
                             the engagement to closed when reporting is done to make it \
                             read-only, or issue a new package to hand it back."
                        </p>
                    }
                })}
            {can_send
                .then(|| {
                    let action = format!("/engagements/{engagement}/package");
                    let send = if field {
                        view! {
                            <form method="post" action=action.clone() on:submit=move |_| package_dismissed.set(true)>
                                <label class="mb-3 flex items-center gap-2">
                                    <input id="handoff-final" type="checkbox" name="kind" value="final"/>
                                    <span>
                                        "Final return: testing is finished. This copy becomes read-only."
                                    </span>
                                </label>
                                <label class="mb-3 flex items-center gap-2">
                                    <input type="checkbox" name="all_files" value="yes"/>
                                    <span class="muted">
                                        "Include every file (only if the PM's RFWT reports a missing one)."
                                    </span>
                                </label>
                                <details class="mb-3">
                                    <summary>"Use a passphrase instead"</summary>
                                    <p class="muted my-2">
                                        "Only needed if this copy was created without confirming the PM. Give the passphrase to the PM separately from the file."
                                    </p>
                                    <div class="form-grid">
                                        <div class="field">
                                            <label for="handoff-pass">"Passphrase"</label>
                                            <input id="handoff-pass" name="passphrase" type="password" minlength="12" autocomplete="new-password"/>
                                        </div>
                                        <div class="field">
                                            <label for="handoff-repeat">"Repeat passphrase"</label>
                                            <input id="handoff-repeat" name="repeat" type="password" minlength="12" autocomplete="new-password"/>
                                        </div>
                                    </div>
                                </details>
                                <div class="form-actions">
                                    <button class="btn primary" type="submit">"Download my return"</button>
                                </div>
                            </form>
                        }
                            .into_any()
                    } else if people.is_empty() {
                        view! {
                            <p class="muted">
                                "Add a pentester to the team first: an engagement is handed to one person at a time."
                            </p>
                        }
                            .into_any()
                    } else {
                        people
                            .into_iter()
                            .map(|p| {
                                let action = action.clone();
                                let again = action.clone();
                                let status = match (&p.last_return, p.paired) {
                                    (Some(at), _) => {
                                        format!("Last return {}", at.replace('T', " ").replace('Z', ""))
                                    }
                                    (None, true) => "Their copy has answered".to_owned(),
                                    (None, false) => "Not handed off yet, or no return so far".to_owned(),
                                };
                                let code_form = move |action: String, code: String, label: &'static str| {
                                    view! {
                                        <form method="post" action=action on:submit=move |_| package_dismissed.set(true)>
                                            <input type="hidden" name="user_id" value=p.user_id/>
                                            <input type="hidden" name="code" value=code.clone()/>
                                            <p class="my-2">
                                                "Code: " <span class=FINGERPRINT>{code}</span>
                                            </p>
                                            <p class="muted my-2">
                                                "Tell them this code by voice or in person, and send the file any way you like. They type it once."
                                            </p>
                                            <div class="form-actions">
                                                <button class="btn primary" type="submit">{label}</button>
                                            </div>
                                        </form>
                                    }
                                };
                                view! {
                                    <div class=HANDOFF_PERSON>
                                        <p class="m-0">
                                            <strong>{p.name.clone()}</strong>
                                            " "
                                            <span class="muted">{status}</span>
                                        </p>
                                        {if p.paired {
                                            view! {
                                                <form method="post" action=action on:submit=move |_| package_dismissed.set(true)>
                                                    <input type="hidden" name="user_id" value=p.user_id/>
                                                    <div class="form-actions">
                                                        <button class="btn primary" type="submit">"Download update for them"</button>
                                                    </div>
                                                    <label class="mt-2 flex items-center gap-2">
                                                        <input type="checkbox" name="all_files" value="yes"/>
                                                        <span class="muted">
                                                            "Include every file (only if their RFWT reports a missing one)."
                                                        </span>
                                                    </label>
                                                </form>
                                                <details class="mt-2">
                                                    <summary>"They lost their copy or changed machine"</summary>
                                                    {code_form(again, p.code.clone(), "Download new handoff file")}
                                                </details>
                                            }
                                                .into_any()
                                        } else {
                                            code_form(action, p.code.clone(), "Download handoff file").into_any()
                                        }}
                                    </div>
                                }
                            })
                            .collect_view()
                            .into_any()
                    };
                    view! {
                        <h3 class=HANDOFF_TITLE>{send_title}</h3>
                        {move || message().map(|m| view! { <p class="form-error" role="alert">{m}</p> })}
                        {send}
                    }
                })}
            {
                view! {
                    <h3 class=HANDOFF_TITLE>{import_title}</h3>
                    {import_hint.map(|h| view! { <p class="muted">{h}</p> })}
                    {import_status}
                    {move || {
                        confirm()
                            .map(|fp| {
                                view! {
                                    <p>
                                        "This file comes from an RFWT not seen before. Compare its fingerprint with the sender, then choose the file again: "
                                        <span class=FINGERPRINT>{group4(&fp)}</span>
                                    </p>
                                }
                            })
                    }}
                    <form
                        method="post"
                        action=format!("/engagements/{engagement}/package/import")
                        enctype="multipart/form-data"
                    >
                        {move || confirm().map(|fp| view! { <input type="hidden" name="fingerprint" value=fp/> })}
                        <div class="field">
                            <label for="import-file">"File"</label>
                            <input node_ref=import_input id="import-file" name="file" type="file" accept=".rfwtpkg" required aria-describedby="import-file-help"/>
                            <p id="import-file-help" class="help">"Or drop the file anywhere in this box."</p>
                        </div>
                        <details class="my-2">
                            <summary>"The file has a code or passphrase"</summary>
                            <div class="field">
                                <label for="import-pass">"Code or passphrase"</label>
                                <input id="import-pass" name="passphrase" type="password" autocomplete="off"/>
                            </div>
                        </details>
                        <div class="form-actions">
                            <button class="btn" type="submit">
                                {move || if confirm().is_some() { "Confirm fingerprint and import" } else { "Import" }}
                            </button>
                        </div>
                    </form>
                }
            }
            {(!queue.is_empty())
                .then(|| {
                    let count = queue.len();
                    let title = if field {
                        format!("The PM asked for changes ({count})")
                    } else {
                        format!("Waiting for your review ({count})")
                    };
                    view! {
                        <h3 class=HANDOFF_TITLE>{title}</h3>
                        <ul class="m-0 flex list-none flex-col gap-2 p-0">
                            {queue
                                .into_iter()
                                .map(|item| {
                                    view! {
                                        <li class="flex flex-wrap items-baseline gap-x-3 gap-y-1">
                                            <span class="sev-pill" data-severity=item.severity.clone()>{item.severity.clone()}</span>
                                            <a href=format!("/engagements/{engagement}/findings/{}", item.finding_id)>
                                                {item.title}
                                            </a>
                                            <span class="muted">{item.detail}</span>
                                        </li>
                                    }
                                })
                                .collect_view()}
                        </ul>
                    }
                })}
            {
                let rows = packages;
                (!rows.is_empty())
                    .then(|| {
                        view! {
                            <h3 class=HANDOFF_TITLE>"Packages"</h3>
                            <div class="table-wrap" tabindex="0" role="region" aria-label="Packages">
                                <table class="data-table">
                                    <thead>
                                        <tr>
                                            <th scope="col">"When"</th>
                                            <th scope="col">"Package"</th>
                                            <th scope="col">"From"</th>
                                            <th scope="col">"Changes"</th>
                                        </tr>
                                    </thead>
                                    <tbody>
                                        {rows
                                            .into_iter()
                                            .map(|p| {
                                                let what = format!(
                                                    "{} {} #{}",
                                                    if p.direction == "out" { "Sent" } else { "Received" },
                                                    p.kind,
                                                    p.seq,
                                                );
                                                let from = p.signer.chars().take(16).collect::<String>();
                                                view! {
                                                    <tr>
                                                        <td class="mono muted" data-label="When">{p.at.replace('T', " ").replace('Z', "")}</td>
                                                        <td data-label="Package">{what}</td>
                                                        <td class="mono muted" data-label="From">{group4(&from)}</td>
                                                        <td data-label="Changes">{p.note}</td>
                                                    </tr>
                                                }
                                            })
                                            .collect_view()}
                                    </tbody>
                                </table>
                            </div>
                        }
                    })
            }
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
