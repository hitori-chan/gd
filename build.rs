//! Embed the Java bridge (the sources under `bridge/`) in the binary: gd compiles it
//! against the user's Ghidra on first use.

use std::fmt::Write;
use std::path::Path;

fn main() {
    println!("cargo::rerun-if-changed=bridge");
    let dir = Path::new(&std::env::var("CARGO_MANIFEST_DIR").unwrap()).join("bridge");
    let mut names = Vec::new();
    sources(&dir, "", &mut names);
    names.sort();
    // by the crate's own path as it compiles: two checkouts may share a target
    // directory, and with it this file
    let mut out = String::from("pub const BRIDGE_SOURCES: &[(&str, &str)] = &[\n");
    for n in &names {
        let path = format!("/bridge/{n}");
        writeln!(
            out,
            "    ({n:?}, include_str!(concat!(env!(\"CARGO_MANIFEST_DIR\"), {path:?}))),"
        )
        .unwrap();
    }
    out.push_str("];\n");
    let dest = Path::new(&std::env::var("OUT_DIR").unwrap()).join("bridge_sources.rs");
    std::fs::write(dest, out).unwrap();
}

/// The `.java` files under `dir`, by their path in it: `cxx/Vtables.java`.
fn sources(dir: &Path, within: &str, out: &mut Vec<String>) {
    for e in std::fs::read_dir(dir).expect("bridge/ dir").flatten() {
        let name = format!("{within}{}", e.file_name().to_string_lossy());
        if e.path().is_dir() {
            sources(&e.path(), &format!("{name}/"), out);
        } else if name.ends_with(".java") {
            out.push(name);
        }
    }
}
