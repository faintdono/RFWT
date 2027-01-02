use leptos::prelude::*;
use leptos_meta::Title;

use super::{Avatar, form_status};
use super::{PAGE_HEADER, PAGE_META, PAGE_TITLE};
use crate::{
    api::{ChangePassword, ConfirmTotp, DisableTotp, StartTotp, totp_status},
    model::CurrentUser,
};

/// A box of account settings, kept narrow so its fields are not stretched.
const BOX: &str = "section panel-static max-w-[32rem]";
/// The fields of a box, one under another at every width.
const FIELDS: &str = "form-grid grid-cols-[minmax(0,1fr)]";

/// The signed-in user's own account.
#[component]
pub fn AccountPage() -> impl IntoView {
    let me = expect_context::<CurrentUser>();
    let change = ServerAction::<ChangePassword>::new();
    let form = NodeRef::<leptos::html::Form>::new();
    Effect::new(move |_| {
        if let (Some(Ok(())), Some(form)) = (change.value().get(), form.get()) {
            form.reset();
        }
    });

    view! {
        <Title text="Your account | RFWT"/>
        <header class=PAGE_HEADER>
            <div class=PAGE_TITLE>
                <h1>"Your account"</h1>
                <p class=PAGE_META>
                    <span class="mono">{me.username.clone()}</span>
                    " · "
                    {if me.is_admin { "Administrator" } else { "User" }}
                </p>
            </div>
        </header>
        <dl class="meta-list mb-6 max-w-[32rem]">
            <div>
                <dt>"Name"</dt>
                <dd class="inline-flex items-center gap-2">
                    <Avatar name=me.display_name.clone()/>
                    <span>{me.display_name}</span>
                </dd>
            </div>
            <div>
                <dt>"Username"</dt>
                <dd class="mono">{me.username}</dd>
            </div>
            <div>
                <dt>"Access"</dt>
                <dd>{if me.is_admin { "Administrator" } else { "User" }}</dd>
            </div>
        </dl>
        <TwoStep/>
        <section class=BOX aria-labelledby="pw-h">
            <h2 id="pw-h">"Change password"</h2>
            <p class="muted">"Other devices signed in to this account are signed out. This one stays signed in."</p>
            <ActionForm action=change node_ref=form>
                <div class=FIELDS>
                    <div class="field">
                        <label for="pw-current">"Current password"</label>
                        <input id="pw-current" name="current" type="password" autocomplete="current-password" required/>
                    </div>
                    <div class="field">
                        <label for="pw-new">"New password"</label>
                        <input
                            id="pw-new"
                            name="password"
                            type="password"
                            autocomplete="new-password"
                            minlength="12"
                            required
                            aria-describedby="pw-new-help"
                        />
                        <p id="pw-new-help" class="help">"At least 12 characters."</p>
                    </div>
                    <div class="field">
                        <label for="pw-confirm">"Repeat new password"</label>
                        <input
                            id="pw-confirm"
                            name="confirm"
                            type="password"
                            autocomplete="new-password"
                            minlength="12"
                            required
                        />
                    </div>
                </div>
                {form_status(change.value(), Some("Password changed."))}
                <button
                    class="btn primary"
                    type="submit"
                    disabled=move || change.pending().get()
                    aria-busy=move || change.pending().get().to_string()
                >
                    {move || if change.pending().get() { "Changing…" } else { "Change password" }}
                </button>
            </ActionForm>
        </section>
    }
}

/// Turning two-step sign-in on and off.
#[component]
fn TwoStep() -> impl IntoView {
    let start = ServerAction::<StartTotp>::new();
    let confirm = ServerAction::<ConfirmTotp>::new();
    let disable = ServerAction::<DisableTotp>::new();
    let status = Resource::new(
        move || (confirm.version().get(), disable.version().get()),
        |_| totp_status(),
    );
    // Recovery codes stay on screen until the page is left.
    let codes = move || confirm.value().get().and_then(Result::ok);

    view! {
        <section class=BOX aria-labelledby="mfa-h">
            <h2 id="mfa-h">"Two-step sign-in"</h2>
            {move || codes().map(|codes| view! {
                <p class="form-ok" role="status">
                    "Two-step sign-in is on. Save these recovery codes now: each works once, and they are not shown again."
                </p>
                <ul class="plain mono grid grid-cols-[repeat(auto-fill,minmax(15rem,1fr))] gap-2">
                    {codes.into_iter().map(|c| view! { <li class="whitespace-nowrap">{c}</li> }).collect_view()}
                </ul>
            })}
            <Transition>
                {move || Suspend::new(async move {
                    match status.await {
                        Ok(Some(status)) => view! {
                            <p class="muted">"On. Recovery codes left: " <span class="num">{status.left}</span></p>
                            {(status.old > 0).then(|| view! {
                                <div class="form-error" role="note">
                                    <p class="m-0">
                                        "Your recovery codes were made by an older version of RFWT and are too short: someone with a copy of the database could work them out and sign in as you with one. "
                                        "To get new ones, turn two-step sign-in off below and turn it on again, then save the new codes and throw the old ones away."
                                    </p>
                                </div>
                            })}
                            <ActionForm action=disable>
                                <div class=FIELDS>
                                    <div class="field">
                                        <label for="mfa-off-pw">"Current password"</label>
                                        <input id="mfa-off-pw" name="current" type="password" autocomplete="current-password" required/>
                                    </div>
                                    <div class="field">
                                        <label for="mfa-off-code">"Authentication or recovery code"</label>
                                        <input id="mfa-off-code" name="code" class="mono" autocomplete="one-time-code" required/>
                                    </div>
                                </div>
                                {form_status(disable.value(), None)}
                                <button class="btn danger" type="submit">"Turn off"</button>
                            </ActionForm>
                        }
                            .into_any(),
                        Ok(None) => view! {
                            <p class="muted">"Ask for a code from an authenticator app as well as your password. It works offline."</p>
                            {move || match start.value().get() {
                                Some(Ok(e)) => view! {
                                    <p>"Scan this with your authenticator app, or type the key, then enter the code it shows."</p>
                                    // Dark on light in both themes, which scanners need.
                                    <svg class="size-[12rem] rounded-base [background:#fff] fill-[#000] [shape-rendering:crispEdges]" viewBox=format!("-4 -4 {0} {0}", e.qr_size + 8) role="img" aria-label="QR code for your authenticator app">
                                        <path d=e.qr_path/>
                                    </svg>
                                    <p class="mono wrap-anywhere" translate="no">{e.secret}</p>
                                    <ActionForm action=confirm>
                                        <div class="field">
                                            <label for="mfa-code">"Code from the app"</label>
                                            <input id="mfa-code" name="code" class="mono" inputmode="numeric" autocomplete="one-time-code" required/>
                                        </div>
                                        {form_status(confirm.value(), None)}
                                        <button class="btn primary" type="submit">"Turn on"</button>
                                    </ActionForm>
                                }
                                    .into_any(),
                                _ => view! {
                                    <ActionForm action=start>
                                        <div class="field">
                                            <label for="mfa-pw">"Current password"</label>
                                            <input id="mfa-pw" name="current" type="password" autocomplete="current-password" required/>
                                        </div>
                                        {form_status(start.value(), None)}
                                        <button class="btn" type="submit">"Set up"</button>
                                    </ActionForm>
                                }
                                    .into_any(),
                            }}
                        }
                            .into_any(),
                        Err(_) => view! { <p class="form-error" role="alert">"Could not load this setting."</p> }.into_any(),
                    }
                })}
            </Transition>
        </section>
    }
}
