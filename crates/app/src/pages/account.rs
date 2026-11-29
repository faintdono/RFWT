use leptos::prelude::*;
use leptos_meta::Title;

use super::{Avatar, form_status};
use crate::{api::ChangePassword, model::CurrentUser};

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
        <header class="page-header">
            <div class="page-title">
                <h1>"Your account"</h1>
                <p class="page-meta">
                    <span class="mono">{me.username.clone()}</span>
                    " · "
                    {if me.is_admin { "Administrator" } else { "User" }}
                </p>
            </div>
        </header>
        <dl class="meta-list account-facts">
            <div>
                <dt>"Name"</dt>
                <dd class="account-name">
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
        <section class="section panel-static account-password" aria-labelledby="pw-h">
            <h2 id="pw-h">"Change password"</h2>
            <p class="muted">"Other devices signed in to this account are signed out. This one stays signed in."</p>
            <ActionForm action=change node_ref=form>
                <div class="form-grid account-form">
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
