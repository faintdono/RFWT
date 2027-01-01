//! The Handoff page: sending an engagement to people who work offline and
//! taking their work back. PMs use it on the PM's RFWT, the pentester on a
//! field copy; everyone else is told who does.

use leptos::prelude::*;
use leptos_meta::Title;
use leptos_router::hooks::use_query_map;

use super::{
    Loading, PAGE_HEADER, PAGE_META, PAGE_TITLE, err_text, error_view, members::group4,
    use_engagement, use_id, with_id,
};
use crate::{
    api::{handoff_people, instance_fingerprint, list_packages, review_queue},
    model::{HandoffPerson, PackageRecord, ReviewItem},
};

/// A key fingerprint, in groups of four, to be read aloud and compared.
const FINGERPRINT: &str = "mono font-semibold tracking-[0.04em]";
/// The heading of one part of the offline handoff box.
const HANDOFF_TITLE: &str = "mt-5 mb-2 text-lg";
/// One person in the handoff list.
const HANDOFF_PERSON: &str = "mt-3 rounded-base border border-rule p-3";

#[component]
pub fn HandoffPage() -> impl IntoView {
    let id = use_id("id");
    let engagement = use_engagement();
    // The page's data, created here at the top of the page and read in the
    // one Suspense below: resources created inside an already-suspended view
    // do not hydrate, and crashed the page.
    let fingerprint = Resource::new(|| (), |_| instance_fingerprint());
    let packages = Resource::new(move || id.get(), |id| with_id(id, list_packages));
    let people = Resource::new(move || id.get(), |id| with_id(id, handoff_people));
    let queue = Resource::new(move || id.get(), |id| with_id(id, review_queue));

    view! {
        <Suspense fallback=Loading>
            {move || Suspend::new(async move {
                let e = match engagement.await {
                    Ok(e) => e,
                    Err(err) => return error_view(err),
                };
                // PMs on the PM's RFWT issue and take returns; on a field
                // copy the pentester sends returns. The server checks the
                // same on every package it makes or imports.
                let field = e.managed_by.is_some();
                let allowed = if field { e.role.can_contribute() } else { e.role.can_manage() };
                let meta = if field {
                    "Send your work to the PM, and take in what the PM sends back."
                } else {
                    "Send the engagement to people who work offline, and take their work back in."
                };
                let body = if allowed {
                    let fingerprint = fingerprint.await.map_err(|e| err_text(&e));
                    let packages = packages.await.unwrap_or_default();
                    let people = people.await.unwrap_or_default();
                    let queue = queue.await.unwrap_or_default();
                    view! {
                        <OfflineHandoff
                            engagement=e.id
                            field=field
                            state=e.handoff.clone()
                            fingerprint=fingerprint
                            packages=packages
                            people=people
                            queue=queue
                        />
                    }
                        .into_any()
                } else {
                    view! {
                        <p class="muted">
                            {if field {
                                "Only the pentester this copy was made for sends and imports files here."
                            } else {
                                "Only a PM hands this engagement off and imports what comes back."
                            }}
                        </p>
                    }
                        .into_any()
                };
                view! {
                    <Title text=crate::pages::title_text(format!("Handoff | {} | RFWT", e.name))/>
                    <header class=PAGE_HEADER>
                        <div class=PAGE_TITLE>
                            <h1>"Handoff"</h1>
                            <p class=PAGE_META>{meta}</p>
                        </div>
                    </header>
                    {body}
                }
                    .into_any()
            })}
        </Suspense>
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
        "error" => Some(
            "The file could not be made, and nothing was sent. Try again. If it fails again, an evidence file may be missing or unreadable: tell whoever runs this RFWT.",
        ),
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
        "retired" => Err(
            "This file comes from a field copy that was replaced: a newer handoff file was made for the same person, so files from the old copy are no longer accepted. Nothing was imported. If that copy is still in use, send its owner the newest handoff file and code; they import it into that copy and send the return again.",
        ),
        "rejected" => Err(
            "The package was refused: it was imported already, is older than \
                           one imported before, comes from an RFWT this engagement does not \
                           take packages from, or the handoff has finished.",
        ),
        "invalid" => Err(
            "This file opened, but its contents are not what RFWT expects, so nothing was imported. Ask the sender to make the file again with the same or a newer RFWT release.",
        ),
        "too-large" => Err(
            "The file is larger than the largest package this RFWT takes. Whoever runs this RFWT can raise the limit (RFWT_MAX_PACKAGE_GB). Nothing was imported.",
        ),
        "disk-full" => Err(
            "There is not enough free disk space on this RFWT for that package. Nothing was imported. Free some space, or ask whoever runs this RFWT to, then try again.",
        ),
        "busy" => Err(
            "Another package is being imported into this engagement right now. Wait until it is done, then try again.",
        ),
        "upload" => Err(
            "The upload broke off before the whole file arrived. Nothing was imported. Try again.",
        ),
        "no-file" => Err("Choose a package file."),
        "error" => Err(
            "The file could not be imported, and nothing was changed. Try again. If it fails again, ask the sender for a new file with Include every file ticked.",
        ),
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
    // After "Preview": what the file would change, as the server worked it
    // out. Shown as text; nothing was imported.
    let preview_result = move || {
        query.with(|q| {
            (q.get("import").as_deref() == Some("preview"))
                .then(|| q.get("what").unwrap_or_default())
        })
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
    // After a return with evidence files was imported: the person a receipt
    // can go back to, if their copy still stands.
    let receipt_people: Vec<(i64, String)> = people
        .iter()
        .filter(|p| p.paired)
        .map(|p| (p.user_id, p.name.clone()))
        .collect();
    let receipt = move || {
        query.with(|q| {
            (q.get("import").as_deref() == Some("ok"))
                .then(|| q.get("receipt").and_then(|id| id.parse::<i64>().ok()))
                .flatten()
                .and_then(|id| receipt_people.iter().find(|(user, _)| *user == id).cloned())
        })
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
            class="section panel-static [&.dragging]:[outline:2px_dashed_var(--color-action)] [&.dragging]:outline-offset-2"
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
                                    _ if p.replaced => {
                                        "Their earlier copy is retired; no return from the new copy so far".to_owned()
                                    }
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
                                        <p class="mb-3 flex flex-wrap items-baseline gap-x-2 gap-y-1">
                                            <strong>{p.name.clone()}</strong>
                                            <span class="muted text-sm">{status}</span>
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
                                                    <p class="muted my-2">
                                                        "A new handoff file retires their current copy: files it sends afterwards are refused. If that copy is still in use, they import the new file into it with the code."
                                                    </p>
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
                        receipt()
                            .map(|(user_id, name)| {
                                view! {
                                    <form method="post" action=format!("/engagements/{engagement}/package")>
                                        <input type="hidden" name="user_id" value=user_id/>
                                        <p class="muted my-2">
                                            "Optional: send " {name.clone()}
                                            " a receipt. It is an ordinary update file that tells their RFWT which evidence files arrived, so their next returns carry only new ones. They import it like any file from you."
                                        </p>
                                        <div class="form-actions">
                                            <button class="btn" type="submit">"Download receipt for " {name}</button>
                                        </div>
                                    </form>
                                }
                            })
                    }}
                    {move || {
                        preview_result()
                            .map(|what| {
                                view! {
                                    <div class="form-ok" role="status">
                                        <p class="m-0">
                                            "Nothing was imported. This file would change: "
                                            <span class="mono">{what}</span>
                                        </p>
                                        <p class="m-0 mt-1">"To import it, choose the file again and press Import."</p>
                                    </div>
                                }
                            })
                    }}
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
                            <button class="btn" type="submit" name="preview" value="yes">
                                "Preview what it changes"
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
                                            <span class="sev-pill capitalize" data-severity=item.severity.clone()>{item.severity.clone()}</span>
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
