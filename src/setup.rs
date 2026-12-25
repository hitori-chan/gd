//! `gd setup`: download and install a Ghidra release (feature `setup`).

use std::io::{Read, Write};
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, anyhow};
use indicatif::{ProgressBar, ProgressStyle};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use zip::ZipArchive;

use crate::app::App;
use crate::cli::SetupArgs;
use crate::ghidra::Ghidra;

fn install_root(dir: Option<&Path>) -> Result<PathBuf> {
    // absolute: a setting's path is relative to the settings file
    if let Some(dir) = dir {
        return Ok(std::path::absolute(dir)?);
    }
    let data = dirs::data_dir().unwrap_or_else(|| PathBuf::from("."));
    Ok(data.join("ghidra"))
}

#[derive(Deserialize)]
struct Release {
    tag_name: String,
    assets: Vec<Asset>,
}

#[derive(Deserialize)]
struct Asset {
    name: String,
    browser_download_url: String,
    size: u64,
    /// `sha256:HEX`.
    digest: String,
}

/// Latest public release info from GitHub.
fn latest_release() -> Result<Release> {
    ureq::get("https://api.github.com/repos/NationalSecurityAgency/ghidra/releases/latest")
        .header("accept", "application/vnd.github+json")
        .header("user-agent", "gd")
        .call()
        .context("failed to reach the GitHub API")?
        .body_mut()
        .read_json::<Release>()
        .context("bad release payload")
}

/// The Ghidra version in a release tag, `Ghidra_12.2_build`.
fn tag_version(tag: &str) -> Option<String> {
    let mut parts = tag.split('_');
    let head = parts.next()?;
    if !head.eq_ignore_ascii_case("ghidra") {
        return None;
    }
    let v = parts.next()?;
    v.starts_with(|c: char| c.is_ascii_digit())
        .then(|| v.to_string())
}

pub fn run(app: &App, a: &SetupArgs) -> Result<String> {
    run_impl(app, a).context("setup failed")?;
    Ok(String::new())
}

/// What is left to do for gd to run the Ghidra in `target`; `found`: the one
/// it finds now.
fn next_step(target: &Path, found: Option<&Ghidra>) -> String {
    let same = |g: &Ghidra| {
        let real = |p: &Path| std::fs::canonicalize(p).unwrap_or_else(|_| p.into());
        real(&g.dir) == real(target)
    };
    let set = format!(
        "gd cfg set install_dir {}",
        crate::cmds::shell_word(&target.to_string_lossy())
    );
    match found {
        Some(g) if same(g) => "gd finds it by itself (check: `gd doctor`)".into(),
        Some(g) => format!(
            "gd runs another, {} ({}, {}): `{set}` has it run this one",
            g.dir.display(),
            g.version,
            g.source
        ),
        None => format!("next: `{set}`"),
    }
}

fn run_impl(app: &App, a: &SetupArgs) -> Result<()> {
    let rel = latest_release()?;
    let version = tag_version(&rel.tag_name)
        .ok_or_else(|| anyhow!("unexpected release tag: {}", rel.tag_name))?;

    let asset = rel
        .assets
        .iter()
        .find(|x| x.name.starts_with(&format!("ghidra_{version}_")) && x.name.ends_with(".zip"))
        .ok_or_else(|| anyhow!("no zip asset in release {}", rel.tag_name))?;

    let root = install_root(a.dir.as_deref())?;
    let target = root.join(format!("ghidra_{version}_PUBLIC"));
    if target.join("support/analyzeHeadless").exists() {
        println!("Ghidra {version} already installed at {}", target.display());
    } else {
        std::fs::create_dir_all(&root)?;
        // Beside the install, so the last step is a rename: a download or an
        // extraction that stops leaves nothing that looks like a Ghidra.
        let work = tempfile::Builder::new()
            .prefix(".gd-setup-")
            .tempdir_in(&root)?;
        let zip = work.path().join("ghidra.zip");
        let pb = ProgressBar::new_spinner();
        download(asset, &zip, &pb)?;
        pb.set_message(format!("extracting {}…", asset.name));
        let unpacked = work.path().join("ghidra");
        extract(&zip, &unpacked)?;
        std::fs::rename(&unpacked, &target)
            .with_context(|| format!("move the install to {}", target.display()))?;
        pb.finish_and_clear();
        println!("installed Ghidra {version} → {}", target.display());
    }

    println!("{}", next_step(&target, app.ghidra().ok().as_ref()));
    let jdk = Ghidra::detect(&target).map(|g| crate::ghidra::resolve_jdk(&g));
    if !matches!(jdk, Some(Ok(_))) {
        println!(
            "no full JDK {} or later found: install one, or set \
             JAVA_HOME_OVERRIDE in {}/support/launch.properties",
            crate::ghidra::JDK_MIN,
            target.display()
        );
    }
    Ok(())
}

/// Fetch `asset` to `to`, checked against the sha256 GitHub gives for it.
fn download(asset: &Asset, to: &Path, pb: &ProgressBar) -> Result<()> {
    let resp = ureq::get(&asset.browser_download_url)
        .header("user-agent", "gd")
        .call()
        .context("download failed")?;
    pb.set_length(asset.size);
    pb.set_style(
        ProgressStyle::with_template("{msg} {bytes}/{total_bytes} ({bytes_per_sec})")
            .expect("valid template"),
    );
    pb.set_message(format!("downloading {}…", asset.name));
    let mut f = std::fs::File::create(to)?;
    let mut body = resp.into_body().into_reader();
    let mut sum = Sha256::new();
    let mut buf = vec![0u8; 1 << 16];
    loop {
        let n = body.read(&mut buf).context("download interrupted")?;
        if n == 0 {
            break;
        }
        f.write_all(&buf[..n])?;
        sum.update(&buf[..n]);
        pb.inc(n as u64);
    }
    let got = format!("sha256:{}", crate::bridge::hex_of(sum.finalize()));
    if got != asset.digest {
        return Err(anyhow!(
            "{} is not what the release names: {got}, not {}",
            asset.name,
            asset.digest
        ));
    }
    Ok(())
}

/// Unpack a release into `to`, without the one folder it holds. The files
/// keep their modes (Ghidra runs its native decompiler), and one that would
/// land outside `to` is an error.
fn extract(zip: &Path, to: &Path) -> Result<()> {
    ZipArchive::new(std::fs::File::open(zip)?)
        .and_then(|mut z| z.extract_unwrapped_root_dir(to, zip::read::root_dir_common_filter))
        .context("bad zip")
}

#[cfg(test)]
mod tests {
    use std::io::Write;
    use std::os::unix::fs::PermissionsExt;
    use std::path::Path;

    use super::{extract, install_root, next_step, tag_version};
    use crate::ghidra::Ghidra;

    /// A zip of `(name, mode)` files in `dir`.
    fn zip(dir: &Path, files: &[(&str, u32)]) -> std::path::PathBuf {
        let path = dir.join("t.zip");
        let mut z = zip::ZipWriter::new(std::fs::File::create(&path).unwrap());
        for (name, mode) in files {
            let o = zip::write::SimpleFileOptions::default().unix_permissions(*mode);
            z.start_file(*name, o).unwrap();
            z.write_all(b"x").unwrap();
        }
        z.finish().unwrap();
        path
    }

    #[test]
    fn a_release_unpacks_without_its_folder_and_keeps_modes() {
        let dir = tempfile::tempdir().unwrap();
        let files = [
            ("ghidra_12.2_PUBLIC/os/decompile", 0o755),
            ("ghidra_12.2_PUBLIC/LICENSE", 0o644),
        ];
        let to = dir.path().join("out");
        extract(&zip(dir.path(), &files), &to).unwrap();
        let mode = |f: &str| std::fs::metadata(to.join(f)).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode("os/decompile") & 0o100, 0o100, "still runs");
        assert_eq!(mode("LICENSE") & 0o111, 0);
    }

    #[test]
    fn a_name_that_leaves_the_folder_writes_nothing_there() {
        let dir = tempfile::tempdir().unwrap();
        let files = [("ghidra/a", 0o644), ("ghidra/../../evil", 0o644)];
        let to = dir.path().join("in/out");
        assert!(extract(&zip(dir.path(), &files), &to).is_err());
        assert!(!dir.path().join("evil").exists() && !dir.path().join("in/evil").exists());
    }

    #[test]
    fn the_last_line_names_the_ghidra_that_runs() {
        let ghidra = |dir: &str| Ghidra {
            dir: dir.into(),
            version: "12.2".into(),
            source: "PATH ghidra".into(),
        };
        let line = |found: Option<Ghidra>| next_step(Path::new("/a b/ghidra"), found.as_ref());
        assert_eq!(
            line(Some(ghidra("/a b/ghidra"))),
            "gd finds it by itself (check: `gd doctor`)"
        );
        assert_eq!(
            line(Some(ghidra("/opt/ghidra"))),
            "gd runs another, /opt/ghidra (12.2, PATH ghidra): \
             `gd cfg set install_dir '/a b/ghidra'` has it run this one"
        );
        assert_eq!(line(None), "next: `gd cfg set install_dir '/a b/ghidra'`");
    }

    #[test]
    fn the_folder_is_named_from_the_root() {
        let to = install_root(Some(Path::new("opt"))).unwrap();
        assert_eq!(to, std::env::current_dir().unwrap().join("opt"));
        assert!(install_root(None).unwrap().ends_with("ghidra"));
    }

    #[test]
    fn release_tags() {
        assert_eq!(tag_version("Ghidra_12.2_build").as_deref(), Some("12.2"));
        assert_eq!(
            tag_version("Ghidra_12.2.1_build").as_deref(),
            Some("12.2.1")
        );
        assert_eq!(tag_version("v1.0"), None);
        assert_eq!(tag_version("Ghidra_latest"), None);
    }
}
