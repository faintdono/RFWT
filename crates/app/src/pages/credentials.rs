//! Credentials: passwords, hashes, tokens and keys found during the
//! engagement, grouped by kind, each with whether it works.
//!
//! The list never holds a secret. One is fetched when a person presses Show
//! on an entry, which the server writes to the activity log, and it is kept
//! only in this page's memory: it is gone when it is hidden, when another
//! entry is shown and when the page is left.
//!
//! A secret of more than one line (a private key in PEM form) is typed or
//! pasted into a text box. A browser has no text box that hides what is in
//! it the way a password field does, and the property that draws dots
//! (`-webkit-text-security`) is not a standard one, so the page does not
//! rely on it alone: until "Show what I type" is pressed the text is drawn
//! in no colour at all, which every browser does, and the page says how
//! many lines and characters the box holds instead.
//!
//! Where this RFWT does not seal its secrets there is no store: the page
//! says so and how to turn sealing on, and offers nothing else.

use leptos::prelude::*;
use leptos_meta::Title;

use super::{
    ConfirmDelete, CopyButton, Loading, action_error, err_text, error_view, findings::ok_trigger,
    form_status, modal::Modal, ok_version, use_engagement, use_id, with_id,
};
use super::{PAGE_ACTIONS, PAGE_HEADER, PAGE_META, PAGE_TITLE};
use crate::{
    credentials_api::{
        AddCredential, DeleteCredential, RevealCredential, SetCredentialStatus, UpdateCredential,
        list_credentials,
    },
    model::{
        AssetRef, Credential, CredentialKind, CredentialSource, CredentialSourceKind,
        CredentialStatus, EngagementStatus,
    },
};

/// A line of parts that wraps: chips, links, buttons or the fields of a small form.
const LINE: &str = "flex flex-wrap items-center gap-2";

/// The list of evidence and log entries every "Found in" field offers. It
/// is in the page once.
const SOURCES_LIST: &str = "cred-sources";

/// The text box for a secret of several lines, while what is in it shows.
const SECRET_AREA: &str = "mono w-full min-w-0";
/// The same box while it hides what is in it: the text has no colour, also
/// when it is selected, the cursor keeps its own, and where the browser can
/// it draws dots.
const SECRET_AREA_HIDDEN: &str = "mono w-full min-w-0 text-transparent caret-ink selection:text-transparent [-webkit-text-security:disc]";

/// What each status means, under the field that sets it.
const STATUS_HELP: &str = "Not tried: not used yet, or not known to work. Valid: worked when it was last tried. Invalid: did not work. Changed by client: the client changed or disabled it after it was found.";

fn status_chip(status: CredentialStatus) -> impl IntoView {
    let class = match status {
        CredentialStatus::Unknown => "chip neutral",
        CredentialStatus::Valid => "chip ok",
        CredentialStatus::Invalid => "chip danger",
        CredentialStatus::Changed => "chip",
    };
    view! { <span class=class>{status.label()}</span> }
}

/// The secret that is shown now: the entry it belongs to and its value.
type Shown = RwSignal<Option<(i64, String)>>;

#[component]
pub fn CredentialsPage() -> impl IntoView {
    let id = use_id("id");
    let engagement = use_engagement();
    let add = ServerAction::<AddCredential>::new();
    let update = ServerAction::<UpdateCredential>::new();
    let set = ServerAction::<SetCredentialStatus>::new();
    let remove = ServerAction::<DeleteCredential>::new();
    let reveal = ServerAction::<RevealCredential>::new();
    // Only successful changes reload the list, so a refused one keeps what was typed.
    let (added, updated, marked, removed) = (
        ok_trigger(add),
        ok_trigger(update),
        ok_trigger(set),
        ok_trigger(remove),
    );
    let store = Resource::new(
        move || {
            (
                id.get(),
                added.get(),
                updated.get(),
                marked.get(),
                removed.get(),
            )
        },
        |(id, ..)| with_id(id, list_credentials),
    );

    // One secret at a time, held here and nowhere else in the page.
    let shown: Shown = RwSignal::new(None);
    // The entry whose secret was asked for, and why it was refused.
    let asked = RwSignal::new(None::<i64>);
    let refused = RwSignal::new(None::<(i64, String)>);
    Effect::new(move |prev: Option<usize>| {
        let v = reveal.version().get();
        if prev.is_some_and(|p| p != v) {
            // Taken out of the action, so the value is held once.
            let answer = reveal.value().write_untracked().take();
            match (asked.get_untracked(), answer) {
                (Some(entry), Some(Ok(secret))) => {
                    refused.set(None);
                    shown.set(Some((entry, secret)));
                }
                (Some(entry), Some(Err(e))) => {
                    shown.set(None);
                    refused.set(Some((entry, err_text(&e))));
                }
                _ => {}
            }
        }
        v
    });
    // A changed or removed entry is hidden again: what is shown may be stale.
    Effect::new(move |prev: Option<(usize, usize)>| {
        let now = (updated.get(), removed.get());
        if prev.is_some_and(|p| p != now) {
            shown.set(None);
        }
        now
    });
    // Leaving the page forgets the secret.
    on_cleanup(move || {
        shown.try_set(None);
    });

    let adding = RwSignal::new(false);
    // Counts the times the add form was emptied, so its secret field goes
    // back to one hidden line.
    let emptied = RwSignal::new(0_usize);
    let form = NodeRef::<leptos::html::Form>::new();
    Effect::new(move |prev: Option<usize>| {
        let v = add.version().get();
        if prev.is_some_and(|p| p != v) && matches!(add.value().get_untracked(), Some(Ok(()))) {
            if let Some(f) = form.get_untracked() {
                f.reset();
            }
            adding.set(false);
        }
        v
    });
    // The add form is taken down when it closes, so a typed secret does not
    // stay in a hidden field.
    Effect::new(move |_| {
        if !adding.get()
            && let Some(f) = form.get_untracked()
        {
            f.reset();
            emptied.update(|n| *n += 1);
        }
    });

    view! {
        <Transition fallback=Loading>
            {move || Suspend::new(async move {
                let (e, store) = match (engagement.await, store.await) {
                    (Ok(e), Ok(s)) => (e, s),
                    (Err(err), _) | (_, Err(err)) => return error_view(err),
                };
                let eid = e.id;
                if !store.sealed {
                    return view! {
                        <Title text=crate::pages::title_text(format!("Credentials | {} | RFWT", e.name))/>
                        <header class=PAGE_HEADER>
                            <div class=PAGE_TITLE>
                                <h1>"Credentials"</h1>
                            </div>
                        </header>
                        <div class="empty">
                            <h2>"The credential store needs sealing"</h2>
                            <p class="muted">
                                "Passwords, hashes, tokens and keys are kept here only sealed with a secrets key, and this RFWT does not seal its secrets, so nothing can be stored. "
                                "Whoever runs this RFWT turns sealing on by starting it with "
                                <code class="mono">"RFWT_SECRETS_KEY_FILE"</code>
                                " or "
                                <code class="mono">"RFWT_SECRETS_PASSPHRASE"</code>
                                " set: see \"Sealing RFWT's secrets (optional)\" in "
                                <code class="mono">"docs/deployment.md"</code>
                                ", and "
                                <a href="/help#menu">"Help"</a>
                                "."
                            </p>
                        </div>
                    }
                        .into_any();
                }
                let list = store.entries;
                let choices = store.assets;
                let sources = store.sources;
                let can = e.role.can_contribute() && e.status != EngagementStatus::Closed;
                // Reading is not a change: it stays possible on a closed engagement.
                let can_reveal = e.role.can_contribute();
                let valid = list.iter().filter(|c| c.status == CredentialStatus::Valid).count();
                let groups = CredentialKind::ALL
                    .iter()
                    .filter_map(|kind| {
                        let rows: Vec<Credential> = list.iter().filter(|c| c.kind == *kind).cloned().collect();
                        (!rows.is_empty()).then_some((*kind, rows))
                    })
                    .collect::<Vec<_>>();
                view! {
                    <Title text=crate::pages::title_text(format!("Credentials | {} | RFWT", e.name))/>
                    <header class=PAGE_HEADER>
                        <div class=PAGE_TITLE>
                            <h1>"Credentials"</h1>
                            <p class=PAGE_META>
                                <span class="num">{list.len()}</span>
                                {if list.len() == 1 { " entry" } else { " entries" }}
                                " · "
                                <span class="num">{valid}</span>
                                " valid"
                            </p>
                        </div>
                        <div class=PAGE_ACTIONS>
                            {can.then(|| view! {
                                <button type="button" class="btn primary" aria-haspopup="dialog" on:click=move |_| adding.set(true)>
                                    "Add credential"
                                </button>
                            })}
                        </div>
                    </header>
                    <p class="help">
                        "Passwords, hashes, tokens and keys found during the work. "
                        "The secret values are stored sealed and are not in this list: Show fetches one, and each time is written to the activity log with your name. "
                        "The entries travel in handoff files. The full JSON export lists them without their secrets. "
                        "They are left out of the Markdown report, the SysReptor export, the summary and the list for the client's defenders."
                    </p>
                    // What the "Found in" fields offer, for those who can change an entry.
                    {can.then(|| view! {
                        <datalist id=SOURCES_LIST>
                            {sources
                                .iter()
                                .map(|s| view! { <option value=s.choice()></option> })
                                .collect_view()}
                        </datalist>
                    })}
                    {form_status(update.value(), Some("Credential saved."))}
                    {form_status(set.value(), None)}
                    {form_status(remove.value(), None)}
                    {if list.is_empty() {
                        view! {
                            <div class="empty">
                                <h2>"Nothing stored"</h2>
                                <p class="muted">
                                    "Add each password, hash, token or key when you find it, with the system it is for and where it was found, "
                                    "and set its status when you have tried it."
                                </p>
                            </div>
                        }
                            .into_any()
                    } else {
                        view! {
                            <div class="flex flex-col gap-6">
                                {groups
                                    .into_iter()
                                    .map(|(kind, rows)| {
                                        let heading = format!("cred-{}", kind.key());
                                        let choices = choices.clone();
                                        view! {
                                            <section aria-labelledby=heading.clone()>
                                                <h2 id=heading.clone() class="flex items-baseline gap-2">
                                                    {kind.plural()}
                                                    <span class="num text-base font-normal text-ink-muted">{rows.len()}</span>
                                                </h2>
                                                <ul class="plain">
                                                    {rows
                                                        .into_iter()
                                                        .map(|entry| view! {
                                                            <CredentialRow
                                                                engagement=eid
                                                                entry=entry
                                                                can=can
                                                                can_reveal=can_reveal
                                                                assets=choices.clone()
                                                                update=update
                                                                set=set
                                                                remove=remove
                                                                reveal=reveal
                                                                shown=shown
                                                                asked=asked
                                                                refused=refused
                                                            />
                                                        })
                                                        .collect_view()}
                                                </ul>
                                            </section>
                                        }
                                    })
                                    .collect_view()}
                            </div>
                        }
                            .into_any()
                    }}
                    // In the page only for those who can add, and only where
                    // there is a store.
                    {can.then(|| view! {
                        <Modal open=adding title="Add credential" wide=true>
                            <ActionForm action=add node_ref=form>
                                <input type="hidden" name="id" value=eid/>
                                <CredentialFields
                                    kind=CredentialKind::Password
                                    system=String::new()
                                    account=String::new()
                                    found=String::new()
                                    status=CredentialStatus::Unknown
                                    notes=String::new()
                                    asset=None
                                    source=None
                                    assets=choices
                                    prefix="new".to_owned()
                                    new=true
                                    emptied=emptied
                                />
                                {form_status(add.value(), None)}
                                <div class="modal-actions">
                                    <button type="button" class="btn" on:click=move |_| adding.set(false)>"Cancel"</button>
                                    <button class="btn primary" type="submit" disabled=move || add.pending().get()>
                                        {move || if add.pending().get() { "Adding…" } else { "Add credential" }}
                                    </button>
                                </div>
                            </ActionForm>
                        </Modal>
                    })}
                }
                    .into_any()
            })}
        </Transition>
    }
}

/// The form fields shared by adding and editing. `prefix` keeps the element
/// IDs of each form apart. With `new` the secret is required and the first
/// field takes the focus when the dialog opens; otherwise an empty secret
/// field keeps the stored one, which the form never holds.
#[component]
fn CredentialFields(
    kind: CredentialKind,
    system: String,
    account: String,
    found: String,
    status: CredentialStatus,
    notes: String,
    /// The asset the entry is for.
    asset: Option<i64>,
    /// The evidence or the log entry it was found in.
    source: Option<CredentialSource>,
    /// The engagement's assets, to choose from.
    assets: Vec<AssetRef>,
    prefix: String,
    new: bool,
    /// Changes when the form around the fields was emptied.
    #[prop(optional)]
    emptied: Option<RwSignal<usize>>,
) -> impl IntoView {
    let (source_id, source_help, count_id) = (
        format!("{prefix}-source"),
        format!("{prefix}-source-help"),
        format!("{prefix}-secret-count"),
    );
    let (kind_id, status_id, system_id, account_id, secret_id, found_id, asset_id, notes_id) = (
        format!("{prefix}-kind"),
        format!("{prefix}-status"),
        format!("{prefix}-system"),
        format!("{prefix}-account"),
        format!("{prefix}-secret"),
        format!("{prefix}-found"),
        format!("{prefix}-asset"),
        format!("{prefix}-notes"),
    );
    let (status_help, secret_help) = (
        format!("{prefix}-status-help"),
        format!("{prefix}-secret-help"),
    );
    // Whether the secret field shows what is typed.
    let visible = RwSignal::new(false);
    // Whether the secret field is the text box for several lines.
    let lines = RwSignal::new(false);
    // How many lines and characters the text box holds, said while it hides them.
    let held = RwSignal::new((0_usize, 0_usize));
    if let Some(emptied) = emptied {
        Effect::new(move |prev: Option<usize>| {
            let now = emptied.get();
            if prev.is_some_and(|p| p != now) {
                visible.set(false);
                lines.set(false);
                held.set((0, 0));
            }
            now
        });
    }
    let (secret_one, secret_many) = (secret_id.clone(), secret_id.clone());
    let (help_one, help_many) = (secret_help.clone(), format!("{secret_help} {count_id}"));
    view! {
        <div class="form-grid">
            <div class="field">
                <label for=kind_id.clone()>"Kind"</label>
                <select id=kind_id name="kind" autofocus=new>
                    {CredentialKind::ALL
                        .iter()
                        .map(|k| view! { <option value=k.key() selected=*k == kind>{k.label()}</option> })
                        .collect_view()}
                </select>
            </div>
            <div class="field">
                <label for=status_id.clone()>"Status"</label>
                <select id=status_id name="status" aria-describedby=status_help.clone()>
                    {CredentialStatus::ALL
                        .iter()
                        .map(|s| view! { <option value=s.key() selected=*s == status>{s.label()}</option> })
                        .collect_view()}
                </select>
            </div>
            <p class="help col-span-full m-0" id=status_help>{STATUS_HELP}</p>
            <div class="field">
                <label for=system_id.clone()>"System or service"</label>
                <input id=system_id name="system" required maxlength="300" autocomplete="off" spellcheck="false" value=system placeholder="dc01.corp.example, VPN portal, AWS…"/>
            </div>
            <div class="field">
                <label for=account_id.clone()>"Account"</label>
                <input id=account_id name="account" class="mono" maxlength="300" autocomplete="off" spellcheck="false" autocapitalize="none" value=account placeholder="CORP\\svc_backup…"/>
            </div>
            <div class="field wide">
                <label for=secret_id.clone()>{if new { "Secret value" } else { "New secret value" }}</label>
                // One of the two fields is in the form at a time, so what was
                // typed into the other is gone when the kind of field changes.
                {move || {
                    if lines.get() {
                        view! {
                            <textarea
                                id=secret_many.clone()
                                name="secret"
                                class=move || if visible.get() { SECRET_AREA } else { SECRET_AREA_HIDDEN }
                                rows="8"
                                wrap="off"
                                required=new
                                maxlength="16000"
                                autocomplete="off"
                                spellcheck="false"
                                autocapitalize="off"
                                aria-describedby=help_many.clone()
                                on:input=move |ev| {
                                    let text = event_target_value(&ev);
                                    held.set((text.lines().count(), text.chars().count()));
                                }
                            ></textarea>
                        }
                            .into_any()
                    } else {
                        view! {
                            <input
                                id=secret_one.clone()
                                name="secret"
                                class="mono w-full min-w-0"
                                type=move || if visible.get() { "text" } else { "password" }
                                required=new
                                maxlength="16000"
                                autocomplete="off"
                                spellcheck="false"
                                autocapitalize="off"
                                aria-describedby=help_one.clone()
                            />
                        }
                            .into_any()
                    }
                }}
                <p class="muted m-0" id=count_id role="status">
                    {move || {
                        lines
                            .get()
                            .then(|| {
                                let (rows, chars) = held.get();
                                if chars == 0 {
                                    "The box is empty.".to_owned()
                                } else {
                                    format!(
                                        "The box holds {rows} {} and {chars} {}{}",
                                        if rows == 1 { "line" } else { "lines" },
                                        if chars == 1 { "character" } else { "characters" },
                                        if visible.get() { "." } else { ", hidden." },
                                    )
                                }
                            })
                    }}
                </p>
                <div class=LINE>
                    <button
                        type="button"
                        class="btn"
                        aria-pressed=move || visible.get().to_string()
                        on:click=move |_| visible.update(|v| *v = !*v)
                    >
                        {move || if visible.get() { "Hide what I type" } else { "Show what I type" }}
                    </button>
                    <button
                        type="button"
                        class="btn"
                        aria-pressed=move || lines.get().to_string()
                        on:click=move |_| {
                            held.set((0, 0));
                            lines.update(|v| *v = !*v);
                        }
                    >
                        {move || if lines.get() { "Type a one-line secret" } else { "Paste a multi-line secret" }}
                    </button>
                </div>
                <p class="help" id=secret_help>
                    {if new {
                        "The password, hash, token or key, exactly as found. It is stored sealed and is not shown in the list. "
                    } else {
                        "Leave this empty to keep the stored secret. The stored secret is never put in this form. "
                    }}
                    "For a private key or anything else of several lines, use \"Paste a multi-line secret\": the box keeps the line breaks, the last one too, and hides the text until you choose to show it. "
                    "A browser's text box gives every line break as a plain line feed; a secret that must keep other line endings goes in through the API."
                </p>
            </div>
            <div class="field wide">
                <label for=found_id.clone()>"Where it was found"</label>
                <input id=found_id name="found" maxlength="1000" autocomplete="off" value=found placeholder="In a script on the file share, from a memory dump…"/>
            </div>
            <div class="field wide">
                <label for=source_id.clone()>"Found in (evidence or log entry)"</label>
                <input
                    id=source_id
                    name="source"
                    list=SOURCES_LIST
                    maxlength="400"
                    autocomplete="off"
                    spellcheck="false"
                    value=source.map(|s| s.choice()).unwrap_or_default()
                    placeholder="Type part of a title or a command…"
                    aria-describedby=source_help.clone()
                />
                <p class="help" id=source_help>
                    "Optional: the one piece of evidence or the one operation log entry that shows it. Choose from the list, which has the newest of each, or type \"evidence\" or \"log\" and its number, for example \"evidence 12\". Empty for none. The link is kept on this RFWT; a handoff file does not carry it yet."
                </p>
            </div>
            <div class="field wide">
                <label for=asset_id.clone()>"Asset"</label>
                <select id=asset_id name="asset_id">
                    <option value="" selected=asset.is_none()>"No asset"</option>
                    {assets
                        .into_iter()
                        .map(|a| view! { <option value=a.id selected=asset == Some(a.id)>{a.name}</option> })
                        .collect_view()}
                </select>
                <p class="help">"The asset, from the Assets page, that this credential is for."</p>
            </div>
            <div class="field wide">
                <label for=notes_id.clone()>"Notes"</label>
                <textarea id=notes_id name="notes" rows="2" maxlength="5000">{notes}</textarea>
            </div>
        </div>
    }
}

#[component]
fn CredentialRow(
    engagement: i64,
    entry: Credential,
    can: bool,
    can_reveal: bool,
    assets: Vec<AssetRef>,
    update: ServerAction<UpdateCredential>,
    set: ServerAction<SetCredentialStatus>,
    remove: ServerAction<DeleteCredential>,
    reveal: ServerAction<RevealCredential>,
    shown: Shown,
    asked: RwSignal<Option<i64>>,
    refused: RwSignal<Option<(i64, String)>>,
) -> impl IntoView {
    let editable = can && !entry.foreign;
    let entry_id = entry.id;
    // What the entry is called in labels: the account, where there is one.
    let name = if entry.account.is_empty() {
        entry.system.clone()
    } else {
        format!("{} on {}", entry.account, entry.system)
    };
    let status_label = format!("Status of {name}");
    let edit_label = format!("Edit {name}");
    let remove_label = format!("Remove {name}");
    let show_label = format!("Show the secret of {name}");
    let hide_label = format!("Hide the secret of {name}");
    let secret_label = format!("the secret of {name}");
    let prefix = format!("cred-{}", entry.id);
    let changed = entry.updated_at != entry.created_at;
    let minute = |at: &str| at.get(..16).unwrap_or_default().replace('T', " ");
    let is_shown = move || shown.with(|s| s.as_ref().is_some_and(|(id, _)| *id == entry_id));
    let waiting = move || reveal.pending().get() && asked.get() == Some(entry_id) && !is_shown();
    view! {
        <li class="flex flex-col gap-2 border-t border-t-rule py-3">
            <div class=LINE>
                {status_chip(entry.status)}
                <span class="font-semibold wrap-anywhere">{entry.system.clone()}</span>
                {(!entry.account.is_empty()).then(|| view! {
                    <span class="mono min-w-0 wrap-anywhere">{entry.account.clone()}</span>
                })}
                {entry.asset.clone().map(|a| view! {
                    <span class="muted">
                        "on "
                        <a href=format!("/engagements/{engagement}/assets")>{a.name}</a>
                    </span>
                })}
                {entry.foreign.then(|| view! { <span class="chip neutral">"From another RFWT"</span> })}
            </div>
            {(!entry.found.is_empty()).then(|| view! {
                <p class="m-0 wrap-anywhere"><span class="muted">"Found: "</span>{entry.found.clone()}</p>
            })}
            {entry.source.clone().map(|s| view! {
                <p class="m-0 wrap-anywhere">
                    <span class="muted">
                        {match s.kind {
                            CredentialSourceKind::Evidence => "Found in the evidence ",
                            CredentialSourceKind::Oplog => "Found in the log entry ",
                        }}
                    </span>
                    <a href=s.href>{s.label}</a>
                </p>
            })}
            {(!entry.notes.is_empty()).then(|| view! {
                <p class="m-0 whitespace-pre-wrap wrap-anywhere">{entry.notes.clone()}</p>
            })}
            <p class="muted m-0">
                "Added by " {entry.added_by.clone()} " · "
                <time class="mono" datetime=entry.created_at.clone()>{minute(&entry.created_at)}</time>
                {changed.then(|| view! {
                    " · changed "
                    <time class="mono" datetime=entry.updated_at.clone()>{minute(&entry.updated_at)}</time>
                })}
            </p>
            {can_reveal.then(|| view! {
                <div class="flex flex-col gap-2">
                    <div class=LINE>
                        <Show
                            when=is_shown
                            fallback=move || view! {
                                <button
                                    type="button"
                                    class="btn"
                                    aria-label=show_label.clone()
                                    disabled=waiting
                                    on:click=move |_| {
                                        refused.set(None);
                                        asked.set(Some(entry_id));
                                        reveal.dispatch(RevealCredential { id: engagement, entry_id });
                                    }
                                >
                                    {move || if waiting() { "Fetching…" } else { "Show secret" }}
                                </button>
                            }
                        >
                            <button
                                type="button"
                                class="btn"
                                aria-label=hide_label.clone()
                                on:click=move |_| shown.set(None)
                            >
                                "Hide secret"
                            </button>
                        </Show>
                        <span class="muted">"Showing it is written to the activity log."</span>
                    </div>
                    {move || {
                        shown
                            .with(|s| s.as_ref().filter(|(id, _)| *id == entry_id).map(|(_, v)| v.clone()))
                            .map(|value| view! {
                                // Every line break is kept. Copy takes the value
                                // this page already holds, exactly, and asks the
                                // server for nothing: it is not a second reveal.
                                <div class="flex flex-wrap items-start gap-2" role="status">
                                    <pre class="code m-0 min-w-0 flex-1 select-all break-all whitespace-pre-wrap">{value.clone()}</pre>
                                    <CopyButton text=value label=secret_label.clone()/>
                                </div>
                            })
                    }}
                    {move || {
                        refused
                            .with(|r| r.as_ref().filter(|(id, _)| *id == entry_id).map(|(_, m)| m.clone()))
                            .map(|message| view! { <p class="form-error m-0" role="alert">{message}</p> })
                    }}
                </div>
            })}
            {editable.then(|| {
                let fields = (
                    entry.kind,
                    entry.system.clone(),
                    entry.account.clone(),
                    entry.found.clone(),
                    entry.status,
                    entry.notes.clone(),
                    entry.asset.as_ref().map(|a| a.id),
                    entry.source.clone(),
                );
                let (kind, system, account, found, status, notes, asset, source) = fields;
                view! {
                    <div class=LINE>
                        <ActionForm action=set attr:class=LINE>
                            <input type="hidden" name="id" value=engagement/>
                            <input type="hidden" name="entry_id" value=entry_id/>
                            <div class="field w-[11.5rem]">
                                <select name="status" aria-label=status_label>
                                    {CredentialStatus::ALL
                                        .iter()
                                        .map(|s| view! { <option value=s.key() selected=*s == status>{s.label()}</option> })
                                        .collect_view()}
                                </select>
                            </div>
                            <button class="btn" type="submit" disabled=move || set.pending().get()>"Save status"</button>
                        </ActionForm>
                        // Open, the form takes the whole row and Remove moves under it.
                        <details class="open:w-full">
                            <summary class="btn cursor-pointer list-none [&::-webkit-details-marker]:hidden" aria-label=edit_label>"Edit"</summary>
                            <ActionForm action=update>
                                <input type="hidden" name="id" value=engagement/>
                                <input type="hidden" name="entry_id" value=entry_id/>
                                <CredentialFields
                                    kind=kind
                                    system=system
                                    account=account
                                    found=found
                                    status=status
                                    notes=notes
                                    asset=asset
                                    source=source
                                    assets=assets
                                    prefix=prefix
                                    new=false
                                />
                                <button class="btn primary" type="submit" disabled=move || update.pending().get()>
                                    "Save credential"
                                </button>
                            </ActionForm>
                        </details>
                        <ConfirmDelete label="Remove" aria_label=remove_label close_on=ok_version(remove) error=action_error(remove)>
                            <ActionForm action=remove>
                                <input type="hidden" name="id" value=engagement/>
                                <input type="hidden" name="entry_id" value=entry_id/>
                                <p class="help">
                                    "For entries made by mistake. If it stopped working, set the status instead. "
                                    "A removed entry and its secret are deleted, not moved to the trash; the activity log keeps that the entry was there, without the secret."
                                </p>
                                <button class="btn danger small" type="submit">"Remove credential"</button>
                            </ActionForm>
                        </ConfirmDelete>
                    </div>
                }
            })}
        </li>
    }
}
