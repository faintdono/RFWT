# Third-party open-source software in RFWT

Generated from `Cargo.lock` with `cargo metadata --locked --all-features` at commit `fcc697c 2026-12-10`. RFWT itself is licensed under Apache-2.0.

`cargo deny --locked check licenses bans sources` passes: every crate is under a license allowed by `deny.toml` (MIT, Apache-2.0, BSD-2/3-Clause, BSL-1.0, CC0-1.0, Unicode-3.0, Zlib) and comes from crates.io.

Updated by hand on 2026-12-29: four crates added for compressing the embedded site files (`brotli` at build time, `brotli-decompressor` in the server, and their two allocator helper crates), and `x25519-dalek` for packages encrypted to the receiving RFWT's key. The counts below are from the original generation and do not include them.

Updated by hand on 2027-01-01: `rustix` (`Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT`) added to ask the system how much disk space is free before a large package is received or unpacked, with `errno` (`MIT OR Apache-2.0`) and, on Linux only, `linux-raw-sys` (`Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT`); `libc` went from 0.2.191 to 0.2.192 with it. `futures-core`, already in the tree, is now also named by the server directly. Not in the counts below either.

## Summary

- Third-party Rust crates (normal and build dependencies): **324**
- Bundled C code: SQLite, compiled into the server through `libsqlite3-sys` with the `bundled` feature (SQLite is public domain).
- No third-party JavaScript, CSS framework, font or image files are in the repository, and no CDN is referenced.
- The only crate offering a copyleft option is `r-efi` (`MIT OR Apache-2.0 OR LGPL-2.1-or-later`); MIT or Apache-2.0 applies, and it is only built for UEFI targets.

### Licenses by count

| Crates | License |
|---:|---|
| 156 | `MIT OR Apache-2.0` |
| 73 | `MIT` |
| 27 | `Apache-2.0 OR MIT` |
| 18 | `Unicode-3.0` |
| 10 | `MIT/Apache-2.0` |
| 6 | `Zlib` |
| 4 | `Unlicense OR MIT` |
| 3 | `BSD-3-Clause` |
| 3 | `Zlib OR Apache-2.0 OR MIT` |
| 3 | `Apache-2.0` |
| 3 | `(MIT OR Apache-2.0) AND Unicode-3.0` |
| 3 | `Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT` |
| 2 | `Apache-2.0/MIT` |
| 2 | `MIT OR Apache-2.0 OR LGPL-2.1-or-later` |
| 2 | `Unlicense/MIT` |
| 2 | `BSD-2-Clause OR Apache-2.0 OR MIT` |
| 1 | `CC0-1.0` |
| 1 | `(Apache-2.0 OR MIT) AND BSD-3-Clause` |
| 1 | `MIT OR Apache-2.0 OR BSD-1-Clause` |
| 1 | `MIT AND BSD-3-Clause` |
| 1 | `Apache-2.0 OR BSL-1.0` |
| 1 | `Apache-2.0 OR BSL-1.0 OR MIT` |
| 1 | `BSL-1.0` |

## Other open-source components (not Rust crates)

Licenses of the CI actions and `cargo-leptos` are as GitHub reports them for each repository.

| Component | Where | Shipped | License |
|---|---|---|---|
| SQLite (via `libsqlite3-sys`) | Server binary | Yes | Public domain |
| `rust:1.99-trixie` image | Docker build stage | No | Debian packages (various, including GPL) and Rust (MIT OR Apache-2.0) |
| `debian:trixie-slim` image | Docker runtime stage | Yes, in the image | Debian packages (various, including GPL and LGPL) |
| `cargo-leptos 0.3.14` | Build tool | No | MIT |
| Tailwind CSS 4.2.1 (standalone binary, fetched by `cargo-leptos`) | Build tool; the generated CSS is in `pkg/rfwt.css` | Generated CSS only | MIT |
| `actions/checkout`, `actions/upload-artifact` | CI | No | MIT |
| `Swatinem/rust-cache` | CI | No | LGPL-3.0 |
| `dtolnay/rust-toolchain` | CI | No | MIT |
| `taiki-e/install-action` | CI | No | Apache-2.0 |

## Rust crates

| Crate | Version | License | Repository |
|---|---|---|---|
| `aead` | 0.6.1 | `MIT OR Apache-2.0` | https://github.com/RustCrypto/traits |
| `aho-corasick` | 1.1.5 | `Unlicense OR MIT` | https://github.com/BurntSushi/aho-corasick |
| `allocator-api2` | 0.2.22 | `MIT OR Apache-2.0` | https://github.com/zakarumych/allocator-api2 |
| `any_spawner` | 0.3.0 | `MIT` | https://github.com/leptos-rs/leptos |
| `anyhow` | 1.0.105 | `MIT OR Apache-2.0` | https://github.com/dtolnay/anyhow |
| `alloc-no-stdlib` | 3.0.0 | `BSD-3-Clause` | https://github.com/dropbox/rust-alloc-no-stdlib |
| `alloc-stdlib` | 0.3.0 | `BSD-3-Clause` | https://github.com/dropbox/rust-alloc-no-stdlib |
| `argon2` | 0.6.0 | `MIT OR Apache-2.0` | https://github.com/RustCrypto/password-hashes |
| `async-lock` | 3.5.0 | `Apache-2.0 OR MIT` | https://github.com/smol-rs/async-lock |
| `async-once-cell` | 0.5.4 | `MIT OR Apache-2.0` | https://github.com/danieldg/async-once-cell |
| `async-trait` | 0.1.92 | `MIT OR Apache-2.0` | https://github.com/dtolnay/async-trait |
| `atoi` | 2.0.0 | `MIT` | https://github.com/pacman82/atoi-rs |
| `atomic-waker` | 1.1.2 | `Apache-2.0 OR MIT` | https://github.com/smol-rs/atomic-waker |
| `attribute-derive` | 0.11.0 | `MIT OR Apache-2.0` | https://github.com/ModProg/attribute-derive |
| `attribute-derive-macro` | 0.11.0 | `MIT` | https://github.com/ModProg/attribute-derive |
| `autocfg` | 1.5.1 | `Apache-2.0 OR MIT` | https://github.com/cuviper/autocfg |
| `axum` | 0.8.9 | `MIT` | https://github.com/tokio-rs/axum |
| `axum-core` | 0.5.6 | `MIT` | https://github.com/tokio-rs/axum |
| `base16` | 0.2.1 | `CC0-1.0` | https://github.com/thomcc/rust-base16 |
| `base64` | 0.22.1 | `MIT OR Apache-2.0` | https://github.com/marshallpierce/rust-base64 |
| `base64ct` | 1.8.3 | `Apache-2.0 OR MIT` | https://github.com/RustCrypto/formats |
| `bitflags` | 2.13.2 | `MIT OR Apache-2.0` | https://github.com/bitflags/bitflags |
| `blake2` | 0.11.0 | `MIT OR Apache-2.0` | https://github.com/RustCrypto/hashes |
| `block-buffer` | 0.10.4 | `MIT OR Apache-2.0` | https://github.com/RustCrypto/utils |
| `block-buffer` | 0.12.1 | `MIT OR Apache-2.0` | https://github.com/RustCrypto/utils |
| `brotli` | 9.1.6 | `BSD-3-Clause AND MIT` | https://github.com/dropbox/rust-brotli |
| `brotli-decompressor` | 6.4.2 | `BSD-3-Clause/MIT` | https://github.com/dropbox/rust-brotli-decompressor |
| `bumpalo` | 3.20.4 | `MIT OR Apache-2.0` | https://github.com/fitzgen/bumpalo |
| `byteorder` | 1.5.1 | `Unlicense OR MIT` | https://github.com/BurntSushi/byteorder |
| `bytes` | 1.12.2 | `MIT` | https://github.com/tokio-rs/bytes |
| `camino` | 1.2.6 | `MIT OR Apache-2.0` | https://github.com/camino-rs/camino |
| `cc` | 1.12.0 | `MIT OR Apache-2.0` | https://github.com/rust-lang/cc-rs |
| `cfg-if` | 1.0.5 | `MIT OR Apache-2.0` | https://github.com/rust-lang/cfg-if |
| `chacha20` | 0.10.2 | `MIT OR Apache-2.0` | https://github.com/RustCrypto/stream-ciphers |
| `chacha20poly1305` | 0.11.0 | `Apache-2.0 OR MIT` | https://github.com/RustCrypto/AEADs |
| `cipher` | 0.5.2 | `MIT OR Apache-2.0` | https://github.com/RustCrypto/traits |
| `cmov` | 0.5.4 | `Apache-2.0 OR MIT` | https://github.com/RustCrypto/utils |
| `codee` | 0.3.5 | `MIT OR Apache-2.0` | https://github.com/Synphonyte/codee |
| `collection_literals` | 1.0.3 | `MIT` | https://github.com/staedoix/collection_literals |
| `config` | 0.15.27 | `MIT OR Apache-2.0` | https://github.com/rust-cli/config-rs |
| `console_error_panic_hook` | 0.1.7 | `Apache-2.0/MIT` | https://github.com/rustwasm/console_error_panic_hook |
| `const-oid` | 0.10.3 | `Apache-2.0 OR MIT` | https://github.com/RustCrypto/formats |
| `const-str` | 1.1.0 | `MIT` | https://github.com/Nugine/const-str |
| `const_format` | 0.2.37 | `Zlib` | https://github.com/rodrimati1992/const_format_crates/ |
| `const_format_proc_macros` | 0.2.37 | `Zlib` | https://github.com/rodrimati1992/const_format_crates/ |
| `const_str_slice_concat` | 0.1.0 | `MIT` | https://github.com/leptos-rs/leptos |
| `convert_case` | 0.11.0 | `MIT` | https://github.com/rutrum/convert-case |
| `convert_case` | 0.6.0 | `MIT` | https://github.com/rutrum/convert-case |
| `convert_case_extras` | 0.2.0 | `MIT` | https://github.com/rutrum/convert-case-extras |
| `core_detect` | 1.0.0 | `MIT/Apache-2.0` | https://github.com/thomcc/core_detect |
| `cpufeatures` | 0.2.17 | `MIT OR Apache-2.0` | https://github.com/RustCrypto/utils |
| `cpufeatures` | 0.3.1 | `MIT OR Apache-2.0` | https://github.com/RustCrypto/utils |
| `crc` | 3.4.0 | `MIT OR Apache-2.0` | https://github.com/mrhooray/crc-rs.git |
| `crc-catalog` | 2.5.0 | `MIT OR Apache-2.0` | https://github.com/akhilles/crc-catalog.git |
| `crossbeam-queue` | 0.3.14 | `MIT OR Apache-2.0` | https://github.com/crossbeam-rs/crossbeam |
| `crossbeam-utils` | 0.8.23 | `MIT OR Apache-2.0` | https://github.com/crossbeam-rs/crossbeam |
| `crypto-common` | 0.1.7 | `MIT OR Apache-2.0` | https://github.com/RustCrypto/traits |
| `crypto-common` | 0.2.2 | `MIT OR Apache-2.0` | https://github.com/RustCrypto/traits |
| `ctutils` | 0.4.8 | `Apache-2.0 OR MIT` | https://github.com/RustCrypto/utils |
| `curve25519-dalek` | 5.1.0 | `BSD-3-Clause` | https://github.com/dalek-cryptography/curve25519-dalek/tree/main/curve25519-dalek |
| `curve25519-dalek-derive` | 0.1.1 | `MIT/Apache-2.0` | https://github.com/dalek-cryptography/curve25519-dalek |
| `data-encoding` | 2.11.1 | `MIT` | https://github.com/ia0/data-encoding |
| `derive-where` | 1.7.0 | `MIT OR Apache-2.0` | https://github.com/ModProg/derive-where |
| `digest` | 0.10.7 | `MIT OR Apache-2.0` | https://github.com/RustCrypto/traits |
| `digest` | 0.11.3 | `MIT OR Apache-2.0` | https://github.com/RustCrypto/traits |
| `displaydoc` | 0.2.7 | `MIT OR Apache-2.0` | https://github.com/yaahc/displaydoc |
| `dotenvy` | 0.15.7 | `MIT` | https://github.com/allan2/dotenvy |
| `drain_filter_polyfill` | 0.1.3 | `MIT OR Apache-2.0` | https://github.com/whentze/drain_filter_polyfill.git |
| `ed25519` | 3.0.0 | `Apache-2.0 OR MIT` | https://github.com/RustCrypto/signatures |
| `ed25519-dalek` | 3.0.0 | `BSD-3-Clause` | https://github.com/dalek-cryptography/curve25519-dalek/tree/main/ed25519-dalek |
| `either` | 1.19.0 | `MIT OR Apache-2.0` | https://github.com/rayon-rs/either |
| `either_of` | 0.1.9 | `MIT` | https://github.com/leptos-rs/leptos |
| `encoding_rs` | 0.8.44 | `(Apache-2.0 OR MIT) AND BSD-3-Clause` | https://github.com/hsivonen/encoding_rs |
| `equivalent` | 1.0.3 | `Apache-2.0 OR MIT` | https://github.com/indexmap-rs/equivalent |
| `erased` | 0.1.2 | `MIT` | https://github.com/JonathanBrouwer/erased |
| `etcetera` | 0.11.0 | `MIT OR Apache-2.0` | https://github.com/lunacookies/etcetera |
| `event-listener` | 5.4.2 | `Apache-2.0 OR MIT` | https://github.com/smol-rs/event-listener |
| `event-listener-strategy` | 0.5.4 | `Apache-2.0 OR MIT` | https://github.com/smol-rs/event-listener-strategy |
| `fiat-crypto` | 0.3.0 | `MIT OR Apache-2.0 OR BSD-1-Clause` | https://github.com/mit-plv/fiat-crypto |
| `find-msvc-tools` | 0.1.16 | `MIT OR Apache-2.0` | https://github.com/rust-lang/cc-rs |
| `flume` | 0.12.0 | `Apache-2.0/MIT` | https://github.com/zesterer/flume |
| `foldhash` | 0.2.0 | `Zlib` | https://github.com/orlp/foldhash |
| `form_urlencoded` | 1.2.3 | `MIT OR Apache-2.0` | https://github.com/servo/rust-url |
| `futures` | 0.3.34 | `MIT OR Apache-2.0` | https://github.com/rust-lang/futures-rs |
| `futures-channel` | 0.3.34 | `MIT OR Apache-2.0` | https://github.com/rust-lang/futures-rs |
| `futures-core` | 0.3.34 | `MIT OR Apache-2.0` | https://github.com/rust-lang/futures-rs |
| `futures-executor` | 0.3.34 | `MIT OR Apache-2.0` | https://github.com/rust-lang/futures-rs |
| `futures-intrusive` | 0.5.0 | `MIT OR Apache-2.0` | https://github.com/Matthias247/futures-intrusive |
| `futures-io` | 0.3.34 | `MIT OR Apache-2.0` | https://github.com/rust-lang/futures-rs |
| `futures-macro` | 0.3.34 | `MIT OR Apache-2.0` | https://github.com/rust-lang/futures-rs |
| `futures-sink` | 0.3.34 | `MIT OR Apache-2.0` | https://github.com/rust-lang/futures-rs |
| `futures-task` | 0.3.34 | `MIT OR Apache-2.0` | https://github.com/rust-lang/futures-rs |
| `futures-util` | 0.3.34 | `MIT OR Apache-2.0` | https://github.com/rust-lang/futures-rs |
| `generic-array` | 0.14.7 | `MIT` | https://github.com/fizyk20/generic-array.git |
| `getrandom` | 0.3.4 | `MIT OR Apache-2.0` | https://github.com/rust-random/getrandom |
| `getrandom` | 0.4.3 | `MIT OR Apache-2.0` | https://github.com/rust-random/getrandom |
| `gloo-net` | 0.6.0 | `MIT OR Apache-2.0` | https://github.com/rustwasm/gloo |
| `gloo-utils` | 0.2.0 | `MIT OR Apache-2.0` | https://github.com/rustwasm/gloo/tree/master/crates/utils |
| `guardian` | 1.3.0 | `MIT OR Apache-2.0` | https://github.com/jonhoo/guardian.git |
| `hashbrown` | 0.16.1 | `MIT OR Apache-2.0` | https://github.com/rust-lang/hashbrown |
| `hashbrown` | 0.17.2 | `MIT OR Apache-2.0` | https://github.com/rust-lang/hashbrown |
| `hashlink` | 0.11.1 | `MIT OR Apache-2.0` | https://github.com/djc/hashlink |
| `heck` | 0.5.0 | `MIT OR Apache-2.0` | https://github.com/withoutboats/heck |
| `hex` | 0.4.3 | `MIT OR Apache-2.0` | https://github.com/KokaKiwi/rust-hex |
| `hkdf` | 0.13.0 | `MIT OR Apache-2.0` | https://github.com/RustCrypto/KDFs/ |
| `hmac` | 0.13.0 | `MIT OR Apache-2.0` | https://github.com/RustCrypto/MACs |
| `html-escape` | 0.2.15 | `MIT` | https://github.com/magiclen/html-escape |
| `http` | 1.5.0 | `MIT OR Apache-2.0` | https://github.com/hyperium/http |
| `http-body` | 1.1.0 | `MIT` | https://github.com/hyperium/http-body |
| `http-body-util` | 0.1.5 | `MIT` | https://github.com/hyperium/http-body |
| `http-range-header` | 0.4.2 | `MIT` | https://github.com/MarcusGrass/parse-range-headers |
| `httparse` | 1.10.1 | `MIT OR Apache-2.0` | https://github.com/seanmonstar/httparse |
| `httpdate` | 1.0.3 | `MIT OR Apache-2.0` | https://github.com/pyfisch/httpdate |
| `hybrid-array` | 0.4.15 | `MIT OR Apache-2.0` | https://github.com/RustCrypto/hybrid-array |
| `hydration_context` | 0.3.2 | `MIT` | https://github.com/leptos-rs/leptos |
| `hyper` | 1.13.0 | `MIT` | https://github.com/hyperium/hyper |
| `hyper-util` | 0.1.21 | `MIT` | https://github.com/hyperium/hyper-util |
| `icu_collections` | 2.4.0 | `Unicode-3.0` | https://github.com/unicode-org/icu4x |
| `icu_locale_core` | 2.4.0 | `Unicode-3.0` | https://github.com/unicode-org/icu4x |
| `icu_normalizer` | 2.4.0 | `Unicode-3.0` | https://github.com/unicode-org/icu4x |
| `icu_normalizer_data` | 2.4.0 | `Unicode-3.0` | https://github.com/unicode-org/icu4x |
| `icu_properties` | 2.4.0 | `Unicode-3.0` | https://github.com/unicode-org/icu4x |
| `icu_properties_data` | 2.4.0 | `Unicode-3.0` | https://github.com/unicode-org/icu4x |
| `icu_provider` | 2.4.0 | `Unicode-3.0` | https://github.com/unicode-org/icu4x |
| `idna` | 1.1.0 | `MIT OR Apache-2.0` | https://github.com/servo/rust-url/ |
| `idna_adapter` | 1.2.2 | `Apache-2.0 OR MIT` | https://github.com/hsivonen/idna_adapter |
| `indexmap` | 2.14.2 | `Apache-2.0 OR MIT` | https://github.com/indexmap-rs/indexmap |
| `inout` | 0.2.6 | `MIT OR Apache-2.0` | https://github.com/RustCrypto/utils |
| `interpolator` | 0.5.0 | `MIT OR Apache-2.0` | https://github.com/ModProg/interpolator |
| `inventory` | 0.3.25 | `MIT OR Apache-2.0` | https://github.com/dtolnay/inventory |
| `itertools` | 0.14.0 | `MIT OR Apache-2.0` | https://github.com/rust-itertools/itertools |
| `itoa` | 1.0.19 | `MIT OR Apache-2.0` | https://github.com/dtolnay/itoa |
| `js-sys` | 0.3.107 | `MIT OR Apache-2.0` | https://github.com/wasm-bindgen/wasm-bindgen/tree/master/crates/js-sys |
| `konst` | 0.2.20 | `Zlib` | https://github.com/rodrimati1992/konst/ |
| `konst_macro_rules` | 0.2.19 | `Zlib` | https://github.com/rodrimati1992/konst/ |
| `leptos` | 0.8.23 | `MIT` | https://github.com/leptos-rs/leptos |
| `leptos_axum` | 0.8.10 | `MIT` | https://github.com/leptos-rs/leptos |
| `leptos_config` | 0.8.10 | `MIT` | https://github.com/leptos-rs/leptos |
| `leptos_dom` | 0.8.8 | `MIT` | https://github.com/leptos-rs/leptos |
| `leptos_hot_reload` | 0.8.7 | `MIT` | https://github.com/leptos-rs/leptos |
| `leptos_integration_utils` | 0.8.9 | `MIT` | https://github.com/leptos-rs/leptos |
| `leptos_macro` | 0.8.20 | `MIT` | https://github.com/leptos-rs/leptos |
| `leptos_meta` | 0.8.7 | `MIT` | https://github.com/leptos-rs/leptos |
| `leptos_router` | 0.8.17 | `MIT` | https://github.com/leptos-rs/leptos |
| `leptos_router_macro` | 0.8.7 | `MIT` | https://github.com/leptos-rs/leptos |
| `leptos_server` | 0.8.8 | `MIT` | https://github.com/leptos-rs/leptos |
| `libc` | 0.2.191 | `MIT OR Apache-2.0` | https://github.com/rust-lang/libc |
| `libredox` | 0.1.25 | `MIT` | https://gitlab.redox-os.org/redox-os/libredox.git |
| `libsqlite3-sys` | 0.40.0 | `MIT` | https://github.com/rusqlite/rusqlite |
| `litemap` | 0.8.3 | `Unicode-3.0` | https://github.com/unicode-org/icu4x |
| `lock_api` | 0.4.14 | `MIT OR Apache-2.0` | https://github.com/Amanieu/parking_lot |
| `log` | 0.4.35 | `MIT OR Apache-2.0` | https://github.com/rust-lang/log |
| `manyhow` | 0.14.1 | `MIT OR Apache-2.0` | https://github.com/ModProg/manyhow |
| `manyhow-macros` | 0.14.1 | `MIT OR Apache-2.0` | https://github.com/ModProg/manyhow |
| `matchit` | 0.8.4 | `MIT AND BSD-3-Clause` | https://github.com/ibraheemdev/matchit |
| `md-5` | 0.11.0 | `MIT OR Apache-2.0` | https://github.com/RustCrypto/hashes |
| `memchr` | 2.8.3 | `Unlicense OR MIT` | https://github.com/BurntSushi/memchr |
| `mime` | 0.3.18 | `MIT OR Apache-2.0` | https://github.com/hyperium/mime |
| `mime_guess` | 2.0.5 | `MIT` | https://github.com/abonander/mime_guess |
| `mio` | 1.2.5 | `MIT` | https://github.com/tokio-rs/mio |
| `multer` | 3.1.0 | `MIT` | https://github.com/rwf2/multer |
| `multiversion_no_op` | 1.0.0 | `Apache-2.0 OR MIT` | https://github.com/hsivonen/multiversion_no_op |
| `next_tuple` | 0.1.0 | `MIT` | https://github.com/leptos-rs/leptos |
| `num-traits` | 0.2.19 | `MIT OR Apache-2.0` | https://github.com/rust-num/num-traits |
| `objc2-core-foundation` | 0.3.2 | `Zlib OR Apache-2.0 OR MIT` | https://github.com/madsmtm/objc2 |
| `objc2-system-configuration` | 0.3.2 | `Zlib OR Apache-2.0 OR MIT` | https://github.com/madsmtm/objc2 |
| `oco_ref` | 0.2.1 | `MIT` | https://github.com/leptos-rs/leptos |
| `once_cell` | 1.21.4 | `MIT OR Apache-2.0` | https://github.com/matklad/once_cell |
| `or_poisoned` | 0.1.0 | `MIT` | https://github.com/leptos-rs/leptos |
| `parking` | 2.2.1 | `Apache-2.0 OR MIT` | https://github.com/smol-rs/parking |
| `parking_lot` | 0.12.5 | `MIT OR Apache-2.0` | https://github.com/Amanieu/parking_lot |
| `parking_lot_core` | 0.9.12 | `MIT OR Apache-2.0` | https://github.com/Amanieu/parking_lot |
| `password-hash` | 0.6.1 | `MIT OR Apache-2.0` | https://github.com/RustCrypto/traits |
| `paste` | 1.0.15 | `MIT OR Apache-2.0` | https://github.com/dtolnay/paste |
| `pathdiff` | 0.2.3 | `MIT/Apache-2.0` | https://github.com/Manishearth/pathdiff |
| `percent-encoding` | 2.3.2 | `MIT OR Apache-2.0` | https://github.com/servo/rust-url/ |
| `phc` | 0.6.1 | `Apache-2.0 OR MIT` | https://github.com/RustCrypto/formats |
| `pin-project` | 1.2.0 | `Apache-2.0 OR MIT` | https://github.com/taiki-e/pin-project |
| `pin-project-internal` | 1.2.0 | `Apache-2.0 OR MIT` | https://github.com/taiki-e/pin-project |
| `pin-project-lite` | 0.2.19 | `Apache-2.0 OR MIT` | https://github.com/taiki-e/pin-project-lite |
| `pkg-config` | 0.3.34 | `MIT OR Apache-2.0` | https://github.com/rust-lang/pkg-config-rs |
| `poly1305` | 0.9.1 | `Apache-2.0 OR MIT` | https://github.com/RustCrypto/universal-hashes |
| `potential_utf` | 0.1.6 | `Unicode-3.0` | https://github.com/unicode-org/icu4x |
| `ppv-lite86` | 0.2.21 | `MIT OR Apache-2.0` | https://github.com/cryptocorrosion/cryptocorrosion |
| `prettyplease` | 0.3.0 | `MIT OR Apache-2.0` | https://github.com/dtolnay/prettyplease |
| `proc-macro-utils` | 0.10.0 | `MIT OR Apache-2.0` | https://github.com/ModProg/proc-macro-utils |
| `proc-macro2` | 1.0.107 | `MIT OR Apache-2.0` | https://github.com/dtolnay/proc-macro2 |
| `proc-macro2-diagnostics` | 0.11.0 | `MIT/Apache-2.0` | https://github.com/SergioBenitez/proc-macro2-diagnostics |
| `qrcodegen` | 1.8.0 | `MIT` | https://github.com/nayuki/QR-Code-generator |
| `quote` | 1.0.47 | `MIT OR Apache-2.0` | https://github.com/dtolnay/quote |
| `quote-use` | 0.9.0 | `MIT` | https://github.com/ModProg/quote-use |
| `quote-use-macros` | 0.9.0 | `MIT` | https://github.com/ModProg/quote-use |
| `r-efi` | 5.3.0 | `MIT OR Apache-2.0 OR LGPL-2.1-or-later` | https://github.com/r-efi/r-efi |
| `r-efi` | 6.0.0 | `MIT OR Apache-2.0 OR LGPL-2.1-or-later` | https://github.com/r-efi/r-efi |
| `rand` | 0.10.4 | `MIT OR Apache-2.0` | https://github.com/rust-random/rand |
| `rand` | 0.9.5 | `MIT OR Apache-2.0` | https://github.com/rust-random/rand |
| `rand_chacha` | 0.9.0 | `MIT OR Apache-2.0` | https://github.com/rust-random/rand |
| `rand_core` | 0.10.1 | `MIT OR Apache-2.0` | https://github.com/rust-random/rand_core |
| `rand_core` | 0.9.5 | `MIT OR Apache-2.0` | https://github.com/rust-random/rand |
| `reactive_graph` | 0.2.16 | `MIT` | https://github.com/leptos-rs/leptos |
| `reactive_stores` | 0.4.4 | `MIT` | https://github.com/leptos-rs/leptos |
| `reactive_stores_macro` | 0.4.4 | `MIT` | https://github.com/leptos-rs/leptos |
| `redox_syscall` | 0.5.18 | `MIT` | https://gitlab.redox-os.org/redox-os/syscall |
| `regex` | 1.13.2 | `MIT OR Apache-2.0` | https://github.com/rust-lang/regex |
| `regex-automata` | 0.4.19 | `MIT OR Apache-2.0` | https://github.com/rust-lang/regex |
| `regex-syntax` | 0.8.12 | `MIT OR Apache-2.0` | https://github.com/rust-lang/regex |
| `roxmltree` | 0.21.2 | `MIT OR Apache-2.0` | https://github.com/RazrFalcon/roxmltree |
| `rpassword` | 7.5.5 | `Apache-2.0` | https://github.com/conradkleinespel/rpassword |
| `rstml` | 0.13.1 | `MIT` | https://github.com/rs-tml/rstml |
| `rtoolbox` | 0.0.6 | `Apache-2.0` | https://github.com/conradkleinespel/rtoolbox |
| `rustc-hash` | 2.1.3 | `Apache-2.0 OR MIT` | https://github.com/rust-lang/rustc-hash |
| `rustc_version` | 0.4.1 | `MIT OR Apache-2.0` | https://github.com/djc/rustc-version-rs |
| `rustversion` | 1.0.23 | `MIT OR Apache-2.0` | https://github.com/dtolnay/rustversion |
| `ryu` | 1.0.23 | `Apache-2.0 OR BSL-1.0` | https://github.com/dtolnay/ryu |
| `same-file` | 1.0.6 | `Unlicense/MIT` | https://github.com/BurntSushi/same-file |
| `scopeguard` | 1.2.0 | `MIT OR Apache-2.0` | https://github.com/bluss/scopeguard |
| `semver` | 1.0.28 | `MIT OR Apache-2.0` | https://github.com/dtolnay/semver |
| `send_wrapper` | 0.6.0 | `MIT/Apache-2.0` | https://github.com/thk1/send_wrapper |
| `serde` | 1.0.230 | `MIT OR Apache-2.0` | https://github.com/serde-rs/serde |
| `serde_core` | 1.0.230 | `MIT OR Apache-2.0` | https://github.com/serde-rs/serde |
| `serde_derive` | 1.0.230 | `MIT OR Apache-2.0` | https://github.com/serde-rs/serde |
| `serde_json` | 1.0.157 | `MIT OR Apache-2.0` | https://github.com/serde-rs/json |
| `serde_path_to_error` | 0.1.20 | `MIT OR Apache-2.0` | https://github.com/dtolnay/path-to-error |
| `serde_qs` | 0.15.0 | `MIT/Apache-2.0` | https://github.com/samscott89/serde_qs |
| `serde_spanned` | 1.1.3 | `MIT OR Apache-2.0` | https://github.com/toml-rs/toml |
| `serde_urlencoded` | 0.7.1 | `MIT/Apache-2.0` | https://github.com/nox/serde_urlencoded |
| `server_fn` | 0.8.13 | `MIT` | https://github.com/leptos-rs/leptos |
| `server_fn_macro` | 0.8.12 | `MIT` | https://github.com/leptos-rs/leptos |
| `server_fn_macro_default` | 0.8.6 | `MIT` | https://github.com/leptos-rs/leptos |
| `sha1` | 0.10.7 | `MIT OR Apache-2.0` | https://github.com/RustCrypto/hashes |
| `sha1` | 0.11.0 | `MIT OR Apache-2.0` | https://github.com/RustCrypto/hashes |
| `sha2` | 0.10.9 | `MIT OR Apache-2.0` | https://github.com/RustCrypto/hashes |
| `sha2` | 0.11.3 | `MIT OR Apache-2.0` | https://github.com/RustCrypto/hashes |
| `shlex` | 2.0.1 | `MIT OR Apache-2.0` | https://github.com/comex/rust-shlex |
| `signature` | 3.0.0 | `Apache-2.0 OR MIT` | https://github.com/RustCrypto/traits |
| `simdutf8` | 0.1.5 | `MIT OR Apache-2.0` | https://github.com/rusticstuff/simdutf8 |
| `slab` | 0.4.12 | `MIT` | https://github.com/tokio-rs/slab |
| `slotmap` | 1.1.1 | `Zlib` | https://github.com/orlp/slotmap |
| `smallvec` | 1.16.6 | `MIT OR Apache-2.0` | https://github.com/smallvec/smallvec |
| `socket2` | 0.6.5 | `MIT OR Apache-2.0` | https://github.com/rust-lang/socket2 |
| `spin` | 0.9.9 | `MIT` | https://github.com/mvdnes/spin-rs.git |
| `sqlx` | 0.9.1 | `MIT OR Apache-2.0` | https://github.com/launchbadge/sqlx |
| `sqlx-core` | 0.9.1 | `MIT OR Apache-2.0` | https://github.com/launchbadge/sqlx |
| `sqlx-macros` | 0.9.1 | `MIT OR Apache-2.0` | https://github.com/launchbadge/sqlx |
| `sqlx-macros-core` | 0.9.1 | `MIT OR Apache-2.0` | https://github.com/launchbadge/sqlx |
| `sqlx-mysql` | 0.9.1 | `MIT OR Apache-2.0` | https://github.com/launchbadge/sqlx |
| `sqlx-postgres` | 0.9.1 | `MIT OR Apache-2.0` | https://github.com/launchbadge/sqlx |
| `sqlx-sqlite` | 0.9.1 | `MIT OR Apache-2.0` | https://github.com/launchbadge/sqlx |
| `stable_deref_trait` | 1.2.1 | `MIT OR Apache-2.0` | https://github.com/storyyeller/stable_deref_trait |
| `stringprep` | 0.1.5 | `MIT/Apache-2.0` | https://github.com/sfackler/rust-stringprep |
| `subtle` | 2.6.1 | `BSD-3-Clause` | https://github.com/dalek-cryptography/subtle |
| `syn` | 2.0.119 | `MIT OR Apache-2.0` | https://github.com/dtolnay/syn |
| `syn` | 3.0.10 | `MIT OR Apache-2.0` | https://github.com/dtolnay/syn |
| `sync_wrapper` | 1.0.2 | `Apache-2.0` | https://github.com/Actyx/sync_wrapper |
| `synstructure` | 0.14.0 | `MIT` | https://github.com/mystor/synstructure |
| `tachys` | 0.2.19 | `MIT` | https://github.com/leptos-rs/leptos |
| `thiserror` | 1.0.69 | `MIT OR Apache-2.0` | https://github.com/dtolnay/thiserror |
| `thiserror` | 2.0.21 | `MIT OR Apache-2.0` | https://github.com/dtolnay/thiserror |
| `thiserror-impl` | 1.0.69 | `MIT OR Apache-2.0` | https://github.com/dtolnay/thiserror |
| `thiserror-impl` | 2.0.21 | `MIT OR Apache-2.0` | https://github.com/dtolnay/thiserror |
| `throw_error` | 0.3.1 | `MIT` | https://github.com/leptos-rs/leptos |
| `tinystr` | 0.8.5 | `Unicode-3.0` | https://github.com/unicode-org/icu4x |
| `tinyvec` | 1.13.3 | `Zlib OR Apache-2.0 OR MIT` | https://github.com/Lokathor/tinyvec |
| `tokio` | 1.54.1 | `MIT` | https://github.com/tokio-rs/tokio |
| `tokio-macros` | 2.7.2 | `MIT` | https://github.com/tokio-rs/tokio |
| `tokio-stream` | 0.1.19 | `MIT` | https://github.com/tokio-rs/tokio |
| `tokio-tungstenite` | 0.29.0 | `MIT` | https://github.com/snapview/tokio-tungstenite |
| `tokio-util` | 0.7.20 | `MIT` | https://github.com/tokio-rs/tokio |
| `toml` | 1.2.3+spec-1.1.0 | `MIT OR Apache-2.0` | https://github.com/toml-rs/toml |
| `toml_datetime` | 1.1.3+spec-1.1.0 | `MIT OR Apache-2.0` | https://github.com/toml-rs/toml |
| `toml_parser` | 1.1.7+spec-1.1.0 | `MIT OR Apache-2.0` | https://github.com/toml-rs/toml |
| `toml_writer` | 1.2.0+spec-1.1.0 | `MIT OR Apache-2.0` | https://github.com/toml-rs/toml |
| `tower` | 0.5.3 | `MIT` | https://github.com/tower-rs/tower |
| `tower-http` | 0.6.11 | `MIT` | https://github.com/tower-rs/tower-http |
| `tower-layer` | 0.3.3 | `MIT` | https://github.com/tower-rs/tower |
| `tower-service` | 0.3.3 | `MIT` | https://github.com/tower-rs/tower |
| `tracing` | 0.1.44 | `MIT` | https://github.com/tokio-rs/tracing |
| `tracing-attributes` | 0.1.31 | `MIT` | https://github.com/tokio-rs/tracing |
| `tracing-core` | 0.1.36 | `MIT` | https://github.com/tokio-rs/tracing |
| `tungstenite` | 0.29.0 | `MIT OR Apache-2.0` | https://github.com/snapview/tungstenite-rs |
| `typed-builder` | 0.23.2 | `MIT OR Apache-2.0` | https://github.com/idanarye/rust-typed-builder |
| `typed-builder-macro` | 0.23.2 | `MIT OR Apache-2.0` | https://github.com/idanarye/rust-typed-builder |
| `typenum` | 1.20.1 | `MIT OR Apache-2.0` | https://github.com/paholg/typenum |
| `unicase` | 2.10.0 | `MIT OR Apache-2.0` | https://github.com/seanmonstar/unicase |
| `unicode-bidi` | 0.3.18 | `MIT OR Apache-2.0` | https://github.com/servo/unicode-bidi |
| `unicode-ident` | 1.0.27 | `(MIT OR Apache-2.0) AND Unicode-3.0` | https://github.com/dtolnay/unicode-ident |
| `unicode-normalization` | 0.1.26 | `(MIT OR Apache-2.0) AND Unicode-3.0` | https://github.com/unicode-rs/unicode-normalization |
| `unicode-properties` | 0.1.5 | `(MIT OR Apache-2.0) AND Unicode-3.0` | https://github.com/unicode-rs/unicode-properties |
| `unicode-segmentation` | 1.13.3 | `MIT OR Apache-2.0` | https://github.com/unicode-rs/unicode-segmentation |
| `unicode-xid` | 0.2.6 | `MIT OR Apache-2.0` | https://github.com/unicode-rs/unicode-xid |
| `universal-hash` | 0.6.1 | `MIT OR Apache-2.0` | https://github.com/RustCrypto/traits |
| `url` | 2.5.9 | `MIT OR Apache-2.0` | https://github.com/servo/rust-url |
| `utf8_iter` | 1.1.0 | `Apache-2.0 OR MIT` | https://github.com/hsivonen/utf8_iter |
| `utf_types` | 1.0.0 | `Apache-2.0 OR MIT` | https://github.com/hsivonen/utf_types |
| `uuid` | 1.29.3 | `Apache-2.0 OR MIT` | https://github.com/uuid-rs/uuid |
| `vcpkg` | 0.2.15 | `MIT/Apache-2.0` | https://github.com/mcgoo/vcpkg-rs |
| `version_check` | 0.9.5 | `MIT/Apache-2.0` | https://github.com/SergioBenitez/version_check |
| `walkdir` | 2.5.1 | `Unlicense/MIT` | https://github.com/BurntSushi/walkdir |
| `wasi` | 0.11.1+wasi-snapshot-preview1 | `Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT` | https://github.com/bytecodealliance/wasi |
| `wasip2` | 1.0.4+wasi-0.2.12 | `Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT` | https://github.com/bytecodealliance/wasi-rs |
| `wasm-bindgen` | 0.2.130 | `MIT OR Apache-2.0` | https://github.com/wasm-bindgen/wasm-bindgen |
| `wasm-bindgen-futures` | 0.4.80 | `MIT OR Apache-2.0` | https://github.com/wasm-bindgen/wasm-bindgen/tree/master/crates/futures |
| `wasm-bindgen-macro` | 0.2.130 | `MIT OR Apache-2.0` | https://github.com/wasm-bindgen/wasm-bindgen/tree/master/crates/macro |
| `wasm-bindgen-macro-support` | 0.2.130 | `MIT OR Apache-2.0` | https://github.com/wasm-bindgen/wasm-bindgen/tree/main/crates/macro-support |
| `wasm-bindgen-shared` | 0.2.130 | `MIT OR Apache-2.0` | https://github.com/wasm-bindgen/wasm-bindgen/tree/master/crates/shared |
| `wasm-streams` | 0.5.0 | `MIT OR Apache-2.0` | https://github.com/MattiasBuelens/wasm-streams/ |
| `wasm_split_helpers` | 0.2.3 | `MIT OR Apache-2.0` | https://github.com/WorldSEnder/wasm-split-prototype |
| `wasm_split_macros` | 0.2.2 | `MIT OR Apache-2.0` | https://github.com/WorldSEnder/wasm-split-prototype |
| `web-sys` | 0.3.107 | `MIT OR Apache-2.0` | https://github.com/wasm-bindgen/wasm-bindgen/tree/master/crates/web-sys |
| `whoami` | 2.1.3 | `Apache-2.0 OR BSL-1.0 OR MIT` | https://github.com/ardaku/whoami |
| `winapi-util` | 0.1.11 | `Unlicense OR MIT` | https://github.com/BurntSushi/winapi-util |
| `windows-link` | 0.2.1 | `MIT OR Apache-2.0` | https://github.com/microsoft/windows-rs |
| `windows-sys` | 0.61.2 | `MIT OR Apache-2.0` | https://github.com/microsoft/windows-rs |
| `winnow` | 1.0.5 | `MIT` | https://github.com/winnow-rs/winnow |
| `wit-bindgen` | 0.57.1 | `Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT` | https://github.com/bytecodealliance/wit-bindgen |
| `writeable` | 0.6.4 | `Unicode-3.0` | https://github.com/unicode-org/icu4x |
| `x25519-dalek` | 3.0.0 | `BSD-3-Clause` | https://github.com/dalek-cryptography/curve25519-dalek |
| `xxhash-rust` | 0.8.21 | `BSL-1.0` | https://github.com/DoumanAsh/xxhash-rust |
| `yoke` | 0.8.4 | `Unicode-3.0` | https://github.com/unicode-org/icu4x |
| `yoke-derive` | 0.8.4 | `Unicode-3.0` | https://github.com/unicode-org/icu4x |
| `zerocopy` | 0.8.66 | `BSD-2-Clause OR Apache-2.0 OR MIT` | https://github.com/google/zerocopy |
| `zerocopy-derive` | 0.8.66 | `BSD-2-Clause OR Apache-2.0 OR MIT` | https://github.com/google/zerocopy |
| `zerofrom` | 0.1.8 | `Unicode-3.0` | https://github.com/unicode-org/icu4x |
| `zerofrom-derive` | 0.1.8 | `Unicode-3.0` | https://github.com/unicode-org/icu4x |
| `zeroize` | 1.9.2 | `Apache-2.0 OR MIT` | https://github.com/RustCrypto/utils |
| `zerotrie` | 0.2.5 | `Unicode-3.0` | https://github.com/unicode-org/icu4x |
| `zerovec` | 0.11.9 | `Unicode-3.0` | https://github.com/unicode-org/icu4x |
| `zerovec-derive` | 0.11.7 | `Unicode-3.0` | https://github.com/unicode-org/icu4x |
| `zmij` | 1.0.23 | `MIT` | https://github.com/dtolnay/zmij |

## Obligations when distributing

- MIT, BSD and Apache-2.0 require the copyright notices and license texts of these crates to be included with binaries or images you distribute. RFWT does not yet ship a NOTICE file; tools such as `cargo about` can generate one.
- Distributing the Docker image also distributes the Debian packages in `debian:trixie-slim`, including the source-offer obligations of their GPL and LGPL packages.
