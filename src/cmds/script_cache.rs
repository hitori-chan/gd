//! GhidraScripts compiled once: the cache of their classes, by content. The
//! bridge compiles (its JVM has javac warm); the files are gd's.

use std::path::{Path, PathBuf};

use anyhow::{Context, Result, anyhow};
use serde_json::json;
use sha2::{Digest, Sha256};

use crate::app::{App, Session};
use crate::bridge::{Scratch, hex_of, private_dir, state_base};
use crate::error::{Code, Error};
use crate::ghidra::Ghidra;

/// The class of a `GhidraScript` (`Foo.java`, default package):
/// `<state>/scripts/<key>/Foo.class`, compiled if it isn't there. The key
/// hashes the source and what it is compiled against, as the bridge says:
/// Ghidra, the JDK, and gd's own classes (it calls `CancelChecks`).
pub fn compiled(app: &App, s: &mut Session, source: &Path) -> Result<PathBuf> {
    let text = std::fs::read(source)
        .with_context(|| format!("cannot read script {}", source.display()))?;
    let stem = source
        .file_stem()
        .map(|s| s.to_string_lossy().into_owned())
        .ok_or_else(|| anyhow!("bad script path {}", source.display()))?;
    let mut h = Sha256::new();
    h.update(&text);
    h.update(stem.as_bytes());
    for part in ["build", "ghidra", "java"] {
        h.update(format!(" {}", s.ping[part]).as_bytes());
    }
    let key = hex_of(h.finalize());
    let cache = state_base()?.join("scripts");
    let dir = cache.join(&key[..16]);
    let class = dir.join(format!("{stem}.class"));
    if class.is_file() {
        return Ok(class);
    }
    private_dir(&cache)?;
    let scratch = Scratch::new(&cache, "build")?;
    let copy = scratch.path().join(format!("{stem}.java"));
    std::fs::write(&copy, &text)?;
    let out = scratch.path().join("classes");
    std::fs::create_dir(&out)?;
    let ghidra = app.ghidra()?;
    // Ghidra's own scripts use helpers beside them (classrecovery/…);
    // they change only with Ghidra, which is in the key.
    let helpers = source
        .parent()
        .filter(|d| d.ends_with("ghidra_scripts") && d.starts_with(&ghidra.dir));
    s.client
        .call(
            "script_compile",
            json!({"source": copy, "out": out, "sourcepath": helpers}),
        )
        .map_err(|e| match e {
            // javac names the copy: point its messages at the user's file.
            Error::Wire(w) if w.code == Code::BadArgs => anyhow!(
                "script compile failed:\n{}",
                w.msg
                    .replace(&copy.display().to_string(), &source.display().to_string())
                    .lines()
                    .take(25)
                    .collect::<Vec<_>>()
                    .join("\n")
            ),
            e => e.into(),
        })?;
    if !out.join(format!("{stem}.class")).is_file() {
        return Err(anyhow!(
            "{} produced no {stem}.class (scripts must be in the default package, class named after the file)",
            source.display()
        ));
    }
    match std::fs::rename(&out, &dir) {
        Ok(()) => Ok(class),
        Err(_) if class.is_file() => Ok(class),
        Err(e) => Err(anyhow!("install {}: {e}", dir.display())),
    }
}

/// Ghidra's bundled script directories: `Ghidra/<area>/<module>/ghidra_scripts`.
#[must_use]
pub fn bundled_dirs(ghidra: &Ghidra) -> Vec<PathBuf> {
    let mut out = Vec::new();
    let subdirs = |d: &Path| -> Vec<PathBuf> {
        std::fs::read_dir(d)
            .map(|rd| {
                rd.flatten()
                    .map(|e| e.path())
                    .filter(|p| p.is_dir())
                    .collect()
            })
            .unwrap_or_default()
    };
    for area in subdirs(&ghidra.dir.join("Ghidra")) {
        for module in subdirs(&area) {
            let s = module.join("ghidra_scripts");
            if s.is_dir() {
                out.push(s);
            }
        }
    }
    out.sort();
    out
}
