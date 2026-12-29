//! Optionally embeds the built site (`target/site/pkg`: JS, WASM, CSS) into
//! the binary, so a local workspace needs only one file.
//!
//! Each file is embedded brotli-compressed, with the SHA-256 of its original
//! bytes (used as the `ETag`) and its original length.
//!
//! Off by default: unless `RFWT_EMBED_SITE` names a built site root, the
//! generated table is empty and the server serves `LEPTOS_SITE_ROOT` from disk
//! exactly as before. Release packaging sets it after `cargo leptos build`:
//!
//! ```sh
//! cargo leptos build --release
//! RFWT_EMBED_SITE=target/site cargo build -p rfwt-server --release
//! ```

use std::{env, fmt::Write as _, fs, io::Write as _, path::Path};

use sha2::{Digest, Sha256};

/// Only these are served; anything else in the site folder is left out.
const EXTENSIONS: &[&str] = &["js", "wasm", "css"];

fn main() {
    println!("cargo:rerun-if-env-changed=RFWT_EMBED_SITE");
    let out_dir = env::var("OUT_DIR").expect("OUT_DIR");
    let out_dir = Path::new(&out_dir);
    let out = out_dir.join("embedded_site.rs");
    // (name, brotli bytes, SHA-256 of the original bytes, original length)
    let mut code = String::from("pub static FILES: &[(&str, &[u8], &str, usize)] = &[\n");

    if let Ok(root) = env::var("RFWT_EMBED_SITE")
        && !root.is_empty()
    {
        let root = Path::new(&root);
        // Relative paths are relative to the workspace, where cargo-leptos runs.
        let root = if root.is_relative() {
            Path::new(&env::var("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR"))
                .join("../..")
                .join(root)
        } else {
            root.to_path_buf()
        };
        let pkg = root.join("pkg");
        let mut entries: Vec<_> = fs::read_dir(&pkg)
            .unwrap_or_else(|e| panic!("RFWT_EMBED_SITE: cannot read {}: {e}", pkg.display()))
            .filter_map(Result::ok)
            .map(|e| e.path())
            .filter(|p| {
                p.is_file()
                    && p.extension()
                        .and_then(|x| x.to_str())
                        .is_some_and(|x| EXTENSIONS.contains(&x))
            })
            .collect();
        entries.sort();
        assert!(
            !entries.is_empty(),
            "RFWT_EMBED_SITE: no .js/.wasm/.css files in {}",
            pkg.display()
        );
        for path in entries {
            let path = path.canonicalize().expect("canonical path");
            println!("cargo:rerun-if-changed={}", path.display());
            let name = path
                .file_name()
                .and_then(|n| n.to_str())
                .expect("UTF-8 name");
            let raw = fs::read(&path).expect("read site file");
            let digest: String =
                Sha256::digest(&raw)
                    .iter()
                    .fold(String::new(), |mut hex, byte| {
                        write!(hex, "{byte:02x}").expect("write");
                        hex
                    });
            let compressed = out_dir.join(format!("{name}.br"));
            {
                let file = fs::File::create(&compressed).expect("create compressed file");
                // Quality 11 (smallest), window 2^24: the largest every browser accepts.
                let mut writer = brotli::CompressorWriter::new(file, 64 * 1024, 11, 24);
                writer.write_all(&raw).expect("compress site file");
                writer.flush().expect("flush compressed file");
            }
            writeln!(
                code,
                "    ({:?}, include_bytes!({:?}), {:?}, {}),",
                format!("pkg/{name}"),
                compressed.display().to_string(),
                digest,
                raw.len()
            )
            .expect("write");
        }
    }

    code.push_str("];\n");
    fs::write(out, code).expect("write embedded_site.rs");
}
