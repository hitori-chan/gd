//! The bridge compile cache: the embedded sources, javac.

use std::path::{Path, PathBuf};

use anyhow::{Context, Result, anyhow};
use sha2::{Digest, Sha256};

use super::MAIN_CLASS;
use super::state::{Scratch, private_dir, state_base};
use crate::ghidra::{Ghidra, Jdk};

// The embedded bridge sources, `(path under bridge/, text)`, sorted (build.rs).
include!(concat!(env!("OUT_DIR"), "/bridge_sources.rs"));

/// sha256 over the bridge sources (names and texts).
fn sources_hash() -> Sha256 {
    let mut h = Sha256::new();
    for (name, text) in BRIDGE_SOURCES {
        h.update(name.as_bytes());
        h.update([0]);
        h.update(text.as_bytes());
        h.update([0]);
    }
    h
}

/// Identity of the embedded bridge source (first 16 hex of its sha256).
/// Passed to the JVM as `--build`; a running bridge reporting a different
/// build is stale (this gd was built from other source).
#[must_use]
pub fn source_build_id() -> &'static str {
    static ID: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    ID.get_or_init(|| hex_of(sources_hash().finalize())[..16].to_string())
}

/// The bridge for this Ghidra and JDK is in the cache (else the next start
/// compiles it first).
#[must_use]
pub fn is_compiled(ghidra: &Ghidra, jdk: &Jdk) -> bool {
    state_base().is_ok_and(|b| main_class(&module_dir(&b.join("cache"), ghidra, jdk)).is_file())
}

fn module_dir(cache: &Path, ghidra: &Ghidra, jdk: &Jdk) -> PathBuf {
    cache.join(&compile_key(ghidra, jdk)[..16])
}

fn main_class(module: &Path) -> PathBuf {
    module
        .join("bin/main")
        .join(format!("{}.class", MAIN_CLASS.replace('.', "/")))
}

/// Compile cache key: bridge sources + Ghidra version + JDK major.
#[must_use]
pub fn compile_key(ghidra: &Ghidra, jdk: &Jdk) -> String {
    let mut h = sources_hash();
    h.update(ghidra.version.as_bytes());
    h.update(format!("jdk{}", jdk.major).as_bytes());
    hex_of(h.finalize())
}

/// Ensure the bridge module exists in the shared, content-addressed cache
/// (`<state>/cache/<key>/`: `Module.manifest` + `bin/main/*.class`, a
/// Ghidra module) and return that dir. One compile serves every project; a
/// changed source/Ghidra/JDK gets a new key, so a stale class can never
/// run. Installation is an atomic dir rename — a concurrent `gd` either
/// sees the complete module or compiles its own and loses the race.
pub fn ensure_compiled(ghidra: &Ghidra, jdk: &Jdk) -> Result<PathBuf> {
    let cache = state_base()?.join("cache");
    // one path for it whatever link leads there: what a bridge keeps in the
    // module (Ghidra's class search) is for the class path it was made with
    let real = |dir: &Path| dir.canonicalize().unwrap_or_else(|_| dir.to_path_buf());
    let module = module_dir(&real(&cache), ghidra, jdk);
    if main_class(&module).is_file() {
        return Ok(module);
    }
    private_dir(&cache)?;
    let cache = real(&cache);
    let module = module_dir(&cache, ghidra, jdk);
    let scratch = Scratch::new(&cache, "build")?;
    let out = scratch.path().join("module");
    compile_bridge(ghidra, jdk, scratch.path(), &out.join("bin/main"))?;
    std::fs::write(out.join("Module.manifest"), "")?;
    match std::fs::rename(&out, &module) {
        Ok(()) => {
            prune_cache(&cache, &module);
            Ok(module)
        }
        // Lost the race to a concurrent compile of the same key: use theirs.
        Err(_) if main_class(&module).is_file() => Ok(module),
        Err(e) => Err(anyhow!("install {}: {e}", module.display())),
    }
}

/// Remove compiled modules other than `keep` that no running process
/// names on its command line (a bridge JVM loads classes lazily, so the
/// module of a live bridge must stay).
fn prune_cache(cache: &Path, keep: &Path) {
    let Ok(rd) = std::fs::read_dir(cache) else {
        return;
    };
    let in_use = process_cmdlines();
    for e in rd.flatten() {
        let dir = e.path();
        let name = e.file_name().to_string_lossy().into_owned();
        // Keys only (16 hex digits): never scratch builds in flight.
        if dir == keep || name.len() != 16 || !name.bytes().all(|b| b.is_ascii_hexdigit()) {
            continue;
        }
        let path = dir.to_string_lossy();
        if !in_use.iter().any(|c| c.contains(path.as_ref())) {
            let _ = std::fs::remove_dir_all(&dir);
        }
    }
}

/// Every process's command line (NUL-joined), from /proc.
fn process_cmdlines() -> Vec<String> {
    let Ok(rd) = std::fs::read_dir("/proc") else {
        return Vec::new();
    };
    rd.flatten()
        .filter(|e| {
            e.file_name()
                .to_string_lossy()
                .bytes()
                .all(|b| b.is_ascii_digit())
        })
        .filter_map(|e| std::fs::read(e.path().join("cmdline")).ok())
        .map(|raw| String::from_utf8_lossy(&raw).into_owned())
        .collect()
}

/// `d` in lower-case hex.
pub fn hex_of(d: impl AsRef<[u8]>) -> String {
    d.as_ref().iter().map(|b| format!("{b:02x}")).collect()
}

/// Compile the embedded bridge sources with javac against all Ghidra jars.
/// `work` is a private scratch dir; classes land in `out_dir`.
pub fn compile_bridge(ghidra: &Ghidra, jdk: &Jdk, work: &Path, out_dir: &Path) -> Result<()> {
    let src = work.join("src/bridge");
    let mut files = Vec::new();
    for (name, text) in BRIDGE_SOURCES {
        let f = src.join(name);
        std::fs::create_dir_all(f.parent().unwrap_or(&src))?;
        std::fs::write(&f, text)?;
        files.push(f);
    }
    javac(ghidra, jdk, &files, out_dir).map_err(|e| anyhow!("bridge compile failed:\n{e}"))
}

/// `javac -proc:none -cp <every Ghidra jar> -d out_dir sources…`; the error
/// is javac's first 25 lines of output.
fn javac(ghidra: &Ghidra, jdk: &Jdk, sources: &[PathBuf], out_dir: &Path) -> Result<()> {
    let javac = jdk.home.join("bin").join("javac");
    if !javac.exists() {
        return Err(anyhow!("javac not found at {}", javac.display()));
    }
    let mut jars = Vec::new();
    collect_jars(&ghidra.dir, &mut jars);
    if jars.is_empty() {
        return Err(anyhow!(
            "no Ghidra jars found under {}",
            ghidra.dir.display()
        ));
    }
    let cp = jars.join(":");
    std::fs::create_dir_all(out_dir)?;

    let mut cmd = std::process::Command::new(&javac);
    cmd.args(["-nowarn", "-cp", &cp, "-d"]).arg(out_dir);
    let out = cmd.args(sources).output().context("failed to run javac")?;

    if !out.status.success() {
        let err = String::from_utf8_lossy(&out.stderr).to_string();
        return Err(anyhow!(
            "{}",
            err.lines().take(25).collect::<Vec<_>>().join("\n")
        ));
    }
    Ok(())
}

fn collect_jars(dir: &Path, out: &mut Vec<String>) {
    let mut stack = vec![dir.to_path_buf()];
    while let Some(d) = stack.pop() {
        let Ok(rd) = std::fs::read_dir(&d) else {
            continue;
        };
        for e in rd.flatten() {
            let p = e.path();
            if p.is_dir() {
                stack.push(p);
            } else if p.extension().and_then(|x| x.to_str()) == Some("jar") {
                out.push(p.to_string_lossy().to_string());
            }
        }
    }
    out.sort();
    out.dedup();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prune_keeps_the_new_module_and_scratch() {
        let dir = tempfile::tempdir().unwrap();
        let cache = dir.path();
        for d in ["0123456789abcdef", "fedcba9876543210", "build-1-2"] {
            std::fs::create_dir_all(cache.join(d).join("bin/main")).unwrap();
        }
        let keep = cache.join("fedcba9876543210");
        prune_cache(cache, &keep);
        assert!(
            !cache.join("0123456789abcdef").exists(),
            "an unused old module goes"
        );
        assert!(keep.exists());
        assert!(cache.join("build-1-2").exists(), "builds in flight stay");
    }
}
