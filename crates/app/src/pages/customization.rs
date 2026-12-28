//! Administrators' workspace customization: Company CI (logo + name)
//! and standard/custom engagement fields.

use leptos::prelude::*;
use leptos_meta::Title;
use leptos_router::hooks::use_query_map;

use super::{
    ConfirmDelete, Loading, action_error, error_view, form_status, modal::Modal, ok_version,
};
use super::{PAGE_HEADER, PAGE_META, PAGE_TITLE};
use crate::{BrandContext, api::*, model::EngagementFieldType};

const STANDARD_FIELDS: &[(&str, &str, &str, &str)] = &[
    ("Name", "name", "Text", "Required · Engagement title"),
    ("Client", "client", "Text", "Required · Client organization"),
    (
        "Type",
        "kind",
        "Text",
        "Required · Links checklist templates",
    ),
    (
        "Status",
        "status",
        "Select",
        "Required on edit · Active, Reporting, Closed",
    ),
    (
        "Start date",
        "starts_on",
        "Date",
        "Required · Testing window start",
    ),
    (
        "End date",
        "ends_on",
        "Date",
        "Required · Testing window end",
    ),
    (
        "Scope",
        "scope",
        "Multi-line text",
        "Optional · One target per line",
    ),
];

fn logo_upload_banner(code: &str) -> Option<(bool, &'static str)> {
    match code {
        "ok" => Some((false, "Company logo updated.")),
        "type" => Some((true, "Only PNG, JPEG, GIF and WebP images are accepted.")),
        "size" => Some((true, "Logo file is larger than 2 MB.")),
        "empty" => Some((true, "Choose a logo image to upload.")),
        "denied" => Some((true, "Only administrators can update the company logo.")),
        "error" => Some((true, "Could not save the logo. Try again.")),
        _ => None,
    }
}

/// Workspace customization: company CI logo/name and engagement fields.
#[component]
pub fn CustomizationPage() -> impl IntoView {
    let brand_ctx = expect_context::<BrandContext>();
    let query = use_query_map();

    let update_name = ServerAction::<UpdateBrandName>::new();
    let remove_logo = ServerAction::<RemoveBrandLogo>::new();
    let create_field = ServerAction::<CreateEngagementFieldDef>::new();
    let delete_field = ServerAction::<DeleteEngagementFieldDef>::new();

    // Refresh the shared BrandContext whenever brand name or logo changes successfully.
    let (un_ok, rl_ok) = (ok_version(update_name), ok_version(remove_logo));
    Effect::new(move |prev: Option<(usize, usize)>| {
        let cur = (un_ok.get(), rl_ok.get());
        if prev.is_some_and(|p| cur.0 > p.0 || cur.1 > p.1) {
            brand_ctx.refresh.update(|n| *n += 1);
        }
        cur
    });

    let fields_refresh = RwSignal::new(0usize);
    let (cf_ok, df_ok) = (ok_version(create_field), ok_version(delete_field));
    Effect::new(move |prev: Option<(usize, usize)>| {
        let cur = (cf_ok.get(), df_ok.get());
        if prev.is_some_and(|p| cur.0 > p.0 || cur.1 > p.1) {
            fields_refresh.update(|n| *n += 1);
        }
        cur
    });
    let fields = Resource::new(
        move || fields_refresh.get(),
        |_| list_engagement_field_defs(),
    );

    let add_open = RwSignal::new(false);
    let uploading_logo = RwSignal::new(false);
    let add_form = NodeRef::<leptos::html::Form>::new();
    Effect::new(move |_| {
        if let Some(Ok(())) = create_field.value().get() {
            add_open.set(false);
            if let Some(f) = add_form.get_untracked() {
                f.reset();
            }
        }
    });

    view! {
        <Title text="Customization | RFWT"/>
        <header class=PAGE_HEADER>
            <div class=PAGE_TITLE>
                <h1>"Customization"</h1>
                <p class=PAGE_META>
                    "Company CI branding and custom fields for engagements."
                </p>
            </div>
        </header>

        <section class="section panel-static" aria-labelledby="ci-heading">
            <div class="section-head">
                <div>
                    <h2 id="ci-heading">"Company CI"</h2>
                    <p class="muted">
                        "Upload your organization logo to sit in front of RFWT in the sidebar and sign-in hero."
                    </p>
                </div>
            </div>

            {move || {
                let code = query.with(|q| q.get("logo").unwrap_or_default());
                if code == "ok" && matches!(remove_logo.value().get(), Some(Ok(()))) {
                    return None;
                }
                logo_upload_banner(&code).map(|(is_err, msg)| {
                    if is_err {
                        view! { <p class="form-error" role="alert">{msg}</p> }.into_any()
                    } else {
                        view! { <p class="form-ok" role="status">{msg}</p> }.into_any()
                    }
                })
            }}

            <Suspense fallback=Loading>
                {move || Suspend::new(async move {
                    let brand = brand_ctx.brand.await.unwrap_or_default();
                    let company_name = brand.company_name.clone();
                    let has_logo = brand.has_logo;
                    let logo_src = format!("/brand/logo?v={}", brand.logo_version);
                    view! {
                        // The preview beside the controls; stacked on narrow screens.
                        <div class="mt-4 grid grid-cols-[minmax(220px,16rem)_minmax(0,1fr)] gap-6 [align-items:start] max-md:grid-cols-[minmax(0,1fr)]">
                            <div class="flex flex-col gap-2 rounded-base border border-rule bg-ground p-4">
                                <span class="text-xs tracking-[0.05em] text-ink-muted uppercase">"Wordmark preview"</span>
                                <div class="inline-flex items-center gap-2.5 text-md font-[700] tracking-[0.12em]">
                                    {if has_logo {
                                        view! {
                                            <img class="brand-logo" src=logo_src alt="Company logo"/>
                                        }
                                            .into_any()
                                    } else {
                                        view! {
                                            <span class="wordmark-mark" aria-hidden="true"></span>
                                        }
                                            .into_any()
                                    }}
                                    <span class="shrink-0">"RFWT"</span>
                                    {(!company_name.is_empty()).then(|| {
                                        view! { <span class="brand-company">{company_name.clone()}</span> }
                                    })}
                                </div>
                            </div>

                            <div class="flex min-w-0 flex-col gap-4">
                                // A form in a panel is a column; this one is a row
                                // that wraps: the file field, then its button.
                                <form
                                    class="flex-row flex-wrap items-end"
                                    method="post"
                                    action="/admin/brand/logo"
                                    enctype="multipart/form-data"
                                    on:submit=move |_| uploading_logo.set(true)
                                >
                                    <div class="field flex-[1_1_16rem]">
                                        <label for="ci-logo-file">"Company logo (PNG, JPEG, GIF, WebP · max 2 MB)"</label>
                                        <input
                                            id="ci-logo-file"
                                            name="file"
                                            type="file"
                                            accept="image/png,image/jpeg,image/gif,image/webp"
                                            required
                                        />
                                    </div>
                                    <div>
                                        <button
                                            type="submit"
                                            class="btn primary"
                                            disabled=move || uploading_logo.get()
                                            aria-busy=move || uploading_logo.get().to_string()
                                        >
                                            {move || if uploading_logo.get() { "Uploading…" } else { "Upload logo" }}
                                        </button>
                                    </div>
                                </form>

                                {has_logo.then(|| {
                                    view! {
                                        <div class="form-actions">
                                            <ConfirmDelete
                                                label="Remove logo"
                                                aria_label="Remove company logo"
                                                close_on=ok_version(remove_logo)
                                                error=action_error(remove_logo)
                                            >
                                                <ActionForm action=remove_logo>
                                                    <p class="muted">
                                                        "Restores the default RFWT mark in the sidebar and sign-in page."
                                                    </p>
                                                    <button
                                                        type="submit"
                                                        class="btn danger"
                                                        disabled=move || remove_logo.pending().get()
                                                        aria-busy=move || remove_logo.pending().get().to_string()
                                                    >
                                                        {move || if remove_logo.pending().get() { "Removing…" } else { "Remove logo" }}
                                                    </button>
                                                </ActionForm>
                                            </ConfirmDelete>
                                        </div>
                                    }
                                })}

                                <ActionForm action=update_name>
                                    // The name field takes the width, its button stays beside it.
                                    <div class="field-row flex flex-wrap items-end gap-3">
                                        <div class="field min-w-0 flex-[1_1_16rem]">
                                            <label for="ci-company-name">"Organization name (optional)"</label>
                                            <input
                                                id="ci-company-name"
                                                name="company_name"
                                                maxlength="100"
                                                placeholder="e.g. Acme Security"
                                                value=company_name
                                            />
                                        </div>
                                        <button
                                            type="submit"
                                            class="btn flex-none"
                                            disabled=move || update_name.pending().get()
                                            aria-busy=move || update_name.pending().get().to_string()
                                        >
                                            {move || if update_name.pending().get() { "Saving…" } else { "Save name" }}
                                        </button>
                                    </div>
                                    {form_status(update_name.value(), Some("Organization name saved."))}
                                </ActionForm>
                                {move || {
                                    matches!(remove_logo.value().get(), Some(Ok(()))).then(|| {
                                        view! { <p class="form-ok" role="status">"Logo removed."</p> }
                                    })
                                }}
                            </div>
                        </div>
                    }
                })}
            </Suspense>
        </section>

        <section class="section" aria-labelledby="std-fields-h">
            <div class="section-head">
                <div>
                    <h2 id="std-fields-h">"Standard engagement fields"</h2>
                    <p class="muted">
                        "Always present on every engagement for scheduling, checklist matching, and exports."
                    </p>
                </div>
            </div>
            <div class="table-wrap" tabindex="0" role="region" aria-label="Standard engagement fields">
                <table class="data-table">
                    <thead>
                        <tr>
                            <th scope="col">"Field"</th>
                            <th scope="col">"Key"</th>
                            <th scope="col">"Type"</th>
                            <th scope="col">"Rule"</th>
                            <th scope="col">"Status"</th>
                        </tr>
                    </thead>
                    <tbody>
                        {STANDARD_FIELDS
                            .iter()
                            .map(|(label, key, kind, rule)| {
                                view! {
                                    <tr>
                                        <th scope="row">{*label}</th>
                                        <td class="mono muted" data-label="Key">{*key}</td>
                                        <td data-label="Type">{*kind}</td>
                                        <td class="muted" data-label="Rule">{*rule}</td>
                                        <td data-label="Status">
                                            <span class="chip neutral">"Standard (locked)"</span>
                                        </td>
                                    </tr>
                                }
                            })
                            .collect_view()}
                    </tbody>
                </table>
            </div>
        </section>

        <section class="section" aria-labelledby="custom-fields-h">
            <div class="section-head">
                <div>
                    <h2 id="custom-fields-h">"Custom engagement fields"</h2>
                    <p class="muted">
                        "Additional fields shown when creating, editing, and viewing an engagement."
                    </p>
                </div>
                <button
                    type="button"
                    class="btn primary"
                    aria-haspopup="dialog"
                    on:click=move |_| add_open.set(true)
                >
                    "Add field"
                </button>
            </div>
            {move || {
                matches!(delete_field.value().get(), Some(Ok(()))).then(|| {
                    view! { <p class="form-ok" role="status">"Field deleted."</p> }
                })
            }}
            <Transition fallback=Loading>
                {move || Suspend::new(async move {
                    match fields.await {
                        Err(e) => error_view(e),
                        Ok(list) if list.is_empty() => view! {
                            <div class="empty">
                                <h2>"No custom fields yet"</h2>
                                <p class="muted">
                                    "Add fields such as engagement code, Jira ticket, Slack channel, or client contact."
                                </p>
                                <button
                                    type="button"
                                    class="btn"
                                    aria-haspopup="dialog"
                                    on:click=move |_| add_open.set(true)
                                >
                                    "Add field"
                                </button>
                            </div>
                        }.into_any(),
                        Ok(list) => view! {
                            <div class="table-wrap" tabindex="0" role="region" aria-label="Custom engagement fields">
                                <table class="data-table">
                                    <thead>
                                        <tr>
                                            <th scope="col">"Label"</th>
                                            <th scope="col">"Key"</th>
                                            <th scope="col">"Type"</th>
                                            <th scope="col">"Required"</th>
                                            <th scope="col"><span class="sr-only">"Actions"</span></th>
                                        </tr>
                                    </thead>
                                    <tbody>
                                        {list
                                            .into_iter()
                                            .map(|f| {
                                                let fid = f.id;
                                                let del_label = format!("Delete field {}", f.label);
                                                view! {
                                                    <tr>
                                                        <th scope="row">
                                                            {f.label.clone()}
                                                            {(!f.help_text.is_empty()).then(|| {
                                                                view! { <div class="muted mt-0.5 text-xs font-[400]">{f.help_text.clone()}</div> }
                                                            })}
                                                        </th>
                                                        <td class="mono muted" data-label="Key">{f.key.clone()}</td>
                                                        <td data-label="Type">{f.field_type.label()}</td>
                                                        <td data-label="Required">
                                                            {if f.required {
                                                                view! { <span class="chip action">"Required"</span> }.into_any()
                                                            } else {
                                                                view! { <span class="chip neutral">"Optional"</span> }.into_any()
                                                            }}
                                                        </td>
                                                        <td class="row-actions">
                                                            <ConfirmDelete
                                                                label="Delete"
                                                                aria_label=del_label
                                                                close_on=ok_version(delete_field)
                                                                error=action_error(delete_field)
                                                            >
                                                                <ActionForm action=delete_field>
                                                                    <input type="hidden" name="field_id" value=fid/>
                                                                    <p class="help">
                                                                        "Removes this field and any saved values from all engagements."
                                                                    </p>
                                                                    <button
                                                                        class="btn danger small"
                                                                        type="submit"
                                                                        disabled=move || delete_field.pending().get()
                                                                        aria-busy=move || delete_field.pending().get().to_string()
                                                                    >
                                                                        {move || if delete_field.pending().get() { "Deleting…" } else { "Delete field" }}
                                                                    </button>
                                                                </ActionForm>
                                                            </ConfirmDelete>
                                                        </td>
                                                    </tr>
                                                }
                                            })
                                            .collect_view()}
                                    </tbody>
                                </table>
                            </div>
                        }.into_any(),
                    }
                })}
            </Transition>
        </section>

        <Modal open=add_open title="Add custom engagement field" wide=true>
            <ActionForm action=create_field node_ref=add_form>
                <div class="form-grid">
                    <div class="field">
                        <label for="cf-label">"Label"</label>
                        <input
                            id="cf-label"
                            name="label"
                            required
                            maxlength="80"
                            autofocus
                            placeholder="e.g. Engagement code"
                        />
                    </div>
                    <div class="field">
                        <label for="cf-type">"Type"</label>
                        <select id="cf-type" name="field_type">
                            {EngagementFieldType::ALL
                                .iter()
                                .map(|t| {
                                    view! { <option value=t.key()>{t.label()}</option> }
                                })
                                .collect_view()}
                        </select>
                    </div>
                    <div class="field">
                        <label for="cf-placeholder">"Placeholder (optional)"</label>
                        <input
                            id="cf-placeholder"
                            name="placeholder"
                            maxlength="120"
                            placeholder="e.g. PT-2026-042"
                        />
                    </div>
                    <div class="field checkbox">
                        <input id="cf-required" name="required_field" type="checkbox" value="true"/>
                        <label for="cf-required">"Required on engagements"</label>
                    </div>
                    <div class="field wide">
                        <label for="cf-help">"Help text (optional)"</label>
                        <input
                            id="cf-help"
                            name="help_text"
                            maxlength="200"
                            placeholder="Shown beneath the input on engagement forms."
                        />
                    </div>
                </div>
                {form_status(create_field.value(), None)}
                <div class="modal-actions">
                    <button type="button" class="btn" on:click=move |_| add_open.set(false)>
                        "Cancel"
                    </button>
                    <button
                        type="submit"
                        class="btn primary"
                        disabled=move || create_field.pending().get()
                        aria-busy=move || create_field.pending().get().to_string()
                    >
                        {move || if create_field.pending().get() { "Adding…" } else { "Add field" }}
                    </button>
                </div>
            </ActionForm>
        </Modal>
    }
}
