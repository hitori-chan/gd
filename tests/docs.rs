//! The pages against each other and the built `gd`: links, their anchors and
//! pictures, each command and option in Commands or Syntax, each setting's row. No
//! Ghidra.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::process::Command;

use regex::Regex;

const PAGES: &[&str] = &["README.md", "CONTRIBUTING.md", "AGENTS.md", "SECURITY.md"];

fn root() -> &'static Path {
    Path::new(env!("CARGO_MANIFEST_DIR"))
}

fn read(p: impl AsRef<Path>) -> String {
    let p = root().join(p);
    std::fs::read_to_string(&p).unwrap_or_else(|e| panic!("{}: {e}", p.display()))
}

/// Every page, by its path from the root.
fn pages() -> BTreeMap<PathBuf, String> {
    let docs = std::fs::read_dir(root().join("docs")).unwrap();
    let docs = docs
        .map(|e| Path::new("docs").join(e.unwrap().file_name()))
        .filter(|p| p.extension().is_some_and(|x| x == "md"));
    PAGES
        .iter()
        .map(PathBuf::from)
        .chain(docs)
        .map(|p| {
            let t = read(&p);
            (p, t)
        })
        .collect()
}

/// A page without its code blocks.
fn prose(text: &str) -> String {
    let mut inside = false;
    text.lines()
        .filter(|l| {
            let fence = l.trim_start().starts_with("```");
            inside ^= fence;
            !inside && !fence
        })
        .fold(String::new(), |s, l| s + l + "\n")
}

/// The anchors GitHub gives a page's headings.
fn anchors(prose: &str) -> BTreeSet<String> {
    let link = Regex::new(r"\[([^\]]*)\]\([^)]*\)").unwrap();
    let heading = Regex::new(r"(?m)^#{1,6} (.+)$").unwrap();
    let mut seen: BTreeMap<String, usize> = BTreeMap::new();
    heading
        .captures_iter(prose)
        .map(|c| {
            let slug: String = link
                .replace_all(&c[1], "$1")
                .trim()
                .to_lowercase()
                .chars()
                .filter(|c| c.is_alphanumeric() || matches!(c, '-' | '_' | ' '))
                .map(|c| if c == ' ' { '-' } else { c })
                .collect();
            let n = seen.entry(slug.clone()).or_default();
            *n += 1;
            if *n == 1 {
                slug
            } else {
                format!("{slug}-{}", *n - 1)
            }
        })
        .collect()
}

fn gd(args: &[&str]) -> String {
    // no setting and no workspace of whoever runs the test
    let dir = tempfile::tempdir().unwrap();
    let home = dir.path();
    let o = Command::new(env!("CARGO_BIN_EXE_gd"))
        .args(args)
        .current_dir(home)
        .env_clear()
        .env("PATH", std::env::var_os("PATH").unwrap_or_default())
        .env("HOME", home)
        .env("XDG_STATE_HOME", home.join("state"))
        .env("XDG_CACHE_HOME", home.join("cache"))
        .env("XDG_CONFIG_HOME", home.join("config"))
        .env("GD_PROJECTS_DIR", home.join("projects"))
        .output()
        .unwrap();
    assert!(o.status.success(), "gd {args:?}: {o:?}");
    String::from_utf8(o.stdout).unwrap()
}

/// `path` and the commands under it, with their help.
fn helps(path: &str, out: &mut BTreeMap<String, String>) {
    let args: Vec<&str> = path.split_whitespace().chain(["--help"]).collect();
    let help = gd(&args);
    let name = Regex::new(r"^  ([a-z][a-z-]*)(?:  |$)").unwrap();
    let under: Vec<String> = help
        .lines()
        .skip_while(|l| !path.is_empty() && *l != "Commands:") // gd's own are in groups
        .skip(1)
        .take_while(|l| path.is_empty() || l.starts_with("  "))
        .filter_map(|l| name.captures(l).map(|c| c[1].to_string()))
        .filter(|n| n != "help")
        .collect();
    out.insert(path.to_string(), help);
    for n in under {
        helps(format!("{path} {n}").trim(), out);
    }
}

fn options(text: &str) -> BTreeSet<String> {
    let option = Regex::new(r"(?:^|[^\w-])(--[a-z][a-z-]+)").unwrap();
    option
        .captures_iter(text)
        .map(|c| c[1].to_string())
        .collect()
}

#[test]
fn links_lead_somewhere() {
    let pages = pages();
    let anchors: BTreeMap<_, _> = pages
        .iter()
        .map(|(p, t)| (p.clone(), anchors(&prose(t))))
        .collect();
    let code = Regex::new(r"`[^`\n]*`").unwrap();
    let link = Regex::new(r#"(?:\]\(|src=")([^)"]+)[)"]"#).unwrap();
    let mut bad = Vec::new();
    for (page, text) in &pages {
        let text = prose(text);
        for c in link.captures_iter(&code.replace_all(&text, "``")) {
            let to = &c[1];
            if to.starts_with("http") {
                continue;
            }
            let (file, anchor) = to.split_once('#').unwrap_or((to, ""));
            let mut target = page.clone();
            if !file.is_empty() {
                target.pop();
                for part in file.split('/') {
                    if part == ".." {
                        target.pop();
                    } else {
                        target.push(part);
                    }
                }
            }
            let there = root().join(&target).exists()
                && (anchor.is_empty() || anchors.get(&target).is_none_or(|a| a.contains(anchor)));
            if !there {
                bad.push(format!("{}: {to}", page.display()));
            }
        }
    }
    assert!(bad.is_empty(), "links to nothing: {bad:#?}");
}

#[test]
fn commands_and_options_are_documented() {
    let mut all = BTreeMap::new();
    helps("", &mut all);
    assert!(all.len() > 50, "{:?}", all.keys());
    let page = read("docs/COMMANDS.md") + &read("docs/SYNTAX.md");
    let named = options(&page);
    let mut bad = Vec::new();
    let mut real = BTreeSet::new();
    for (path, help) in &all {
        // by its heading, or in its group's text as a whole word
        let whole =
            Regex::new(&format!(r"(?:^|[^\w-]){}(?:[^\w-]|$)", regex::escape(path))).unwrap();
        if !path.is_empty() && !whole.is_match(&page) {
            bad.push(format!("gd {path}"));
        }
        for o in options(help) {
            if !named.contains(&o) {
                bad.push(format!("gd {path}: {o}"));
            }
            real.insert(o);
        }
    }
    assert!(bad.is_empty(), "not in Commands or Syntax: {bad:#?}");
    // and none that isn't there: other programs' and the bridge's are few;
    // `gd setup --dir` is only in a gd built with it
    let others = [
        "--locked",
        "--path",
        "--build",
        "--create",
        "--dir",
        "--strip-components",
    ]
    .map(String::from);
    for p in [
        "README.md",
        "docs/USAGE.md",
        "docs/GUIDE.md",
        "docs/COMMANDS.md",
        "docs/SYNTAX.md",
        "docs/ARCHITECTURE.md",
        "docs/PASSES.md",
    ] {
        let gone: Vec<_> = options(&read(p))
            .into_iter()
            .filter(|o| !real.contains(o) && !others.contains(o))
            .collect();
        assert!(gone.is_empty(), "{p} has options gd doesn't: {gone:?}");
    }
}

#[test]
fn settings_are_documented() {
    let page = read("docs/USAGE.md");
    let rows: serde_json::Value = serde_json::from_str(&gd(&["cfg", "--json"])).unwrap();
    let rows = rows.as_array().unwrap();
    assert!(!rows.is_empty());
    for r in rows {
        let key = r["key"].as_str().unwrap();
        assert!(
            page.contains(&format!("| `{key}` |")),
            "Usage has no row for {key}"
        );
    }
}
