//! WASM entry point: hydrates the server-rendered page in the browser.
#![recursion_limit = "256"]

#[allow(unsafe_code)] // wasm-bindgen export glue only
#[wasm_bindgen::prelude::wasm_bindgen]
pub fn hydrate() {
    console_error_panic_hook::set_once();
    leptos::mount::hydrate_body(rfwt_app::App);
}
