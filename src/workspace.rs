//! The workspace: `.gd.toml`, found in the current directory or a parent,
//! and `.gd.local.toml` beside it, read on top of it. Beside settings they
//! name the workspace's Ghidra project, and their `[db]` table maps aliases to the binaries imported as programs (paths
//! relative to the file; the program is named after its alias), or to the
//! part of one opened by itself:
//!
//! ```toml
//! project = "agx"
//!
//! [db]
//! default = "kext"
//! kext = "kexts/AGXG15C_1483.macho"
//! tool_arm64 = { file = "tool", arch = "arm64" }
//! AGXG15C = { kernelcache = "kc", kext = "com.apple.AGXG15C" }
//! libobjc_A = { dyld_cache = "dsc", image = "/usr/lib/libobjc.A.dylib" }
//! ```
//!
//! What `open` and `use` record goes in one of them (`alias_file`): a
//! `.gd.toml` that git tracks, shared, stays as it is.

use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use crate::error::{Code, Error, Result};

pub const FILE: &str = ".gd.toml";
/// One's own part of it, beside `.gd.toml`: the same keys, read on top.
pub const LOCAL: &str = ".gd.local.toml";

#[derive(Debug, Default)]
pub struct Workspace {
    /// The directory holding its files, if there is one.
    pub dir: Option<PathBuf>,
    /// alias → what it was imported from, in file order; one in
    /// `.gd.local.toml` replaces `.gd.toml`'s of the same name.
    pub dbs: Vec<(String, Entry)>,
    pub default: Option<String>,
}

/// What a program was imported from: a file (absolute), or a part of it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    pub file: PathBuf,
    pub part: Part,
}

/// What of its file a program holds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Part {
    Whole,
    /// A fat Mach-O's slice, by its architecture.
    Arch(String),
    /// A kernelcache's image, by its bundle id.
    Kext(String),
    /// A dyld shared cache's, by its install path.
    Image(String),
}

impl Part {
    /// What `Entry::field` said.
    #[must_use]
    pub fn of(kind: &str, name: &str) -> Option<Self> {
        let part = match kind {
            k if k == ARCH.1 => Self::Arch,
            k if k == KEXT.1 => Self::Kext,
            k if k == IMAGE.1 => Self::Image,
            _ => return None,
        };
        Some(part(name.to_string()))
    }
}

/// Each part's keys in `[db]`: the file's, and the part's own.
const ARCH: (&str, &str) = ("file", "arch");
const KEXT: (&str, &str) = ("kernelcache", "kext");
const IMAGE: (&str, &str) = ("dyld_cache", "image");

impl Entry {
    #[must_use]
    pub fn whole(file: impl Into<PathBuf>) -> Self {
        Self {
            file: file.into(),
            part: Part::Whole,
        }
    }

    /// The part's field and value in a `gd ls` row (`arch`, `arm64`).
    #[must_use]
    pub fn field(&self) -> Option<(&'static str, &str)> {
        match &self.part {
            Part::Whole => None,
            Part::Arch(a) => Some((ARCH.1, a)),
            Part::Kext(k) => Some((KEXT.1, k)),
            Part::Image(i) => Some((IMAGE.1, i)),
        }
    }

    /// The same file, by any path to it, and the same part.
    #[must_use]
    pub fn is(&self, other: &Entry) -> bool {
        self.part == other.part
            && std::fs::canonicalize(&self.file)
                .is_ok_and(|f| std::fs::canonicalize(&other.file).is_ok_and(|g| f == g))
    }

    /// A `[db]` value: a path, or a table of a file and its part.
    fn read(v: &toml::Value, base: &Path) -> Option<Self> {
        if let Some(s) = v.as_str() {
            return Some(Self::whole(base.join(s)));
        }
        let get = |(file, part): (&str, &str)| {
            let get = |k: &str| v.get(k)?.as_str();
            Some((base.join(get(file)?), get(part)?.to_string()))
        };
        let (file, part) = match (get(ARCH), get(KEXT), get(IMAGE)) {
            (Some((file, arch)), None, None) => (file, Part::Arch(arch)),
            (None, Some((file, kext)), None) => (file, Part::Kext(kext)),
            (None, None, Some((file, image))) => (file, Part::Image(image)),
            _ => return None,
        };
        Some(Self { file, part })
    }

    /// As `[db]` holds it, the file as `rel` writes it.
    fn value(&self, rel: String) -> toml_edit::Value {
        let (keys, part) = match &self.part {
            Part::Whole => return rel.into(),
            Part::Arch(a) => (ARCH, a),
            Part::Kext(k) => (KEXT, k),
            Part::Image(i) => (IMAGE, i),
        };
        let mut t = toml_edit::InlineTable::new();
        t.insert(keys.0, rel.into());
        t.insert(keys.1, part.into());
        t.into()
    }
}

/// The nearest directory at or above `dir` with a workspace file. One
/// anyone may write to (`/tmp`) counts only as `dir` itself: a file there
/// isn't what whoever works below it meant, and may be someone else's.
#[must_use]
pub fn find(dir: &Path) -> Option<PathBuf> {
    dir.ancestors()
        .filter(|d| *d == dir || !shared(d))
        .find(|d| !files(d).is_empty())
        .map(Path::to_path_buf)
}

/// The workspace files in `dir`, `.gd.toml` first.
#[must_use]
pub fn files(dir: &Path) -> Vec<PathBuf> {
    [FILE, LOCAL]
        .iter()
        .map(|f| dir.join(f))
        .filter(|f| f.is_file())
        .collect()
}

/// git tracks `file` (false without git, or outside a repository).
fn tracked(file: &Path) -> bool {
    git(file, &["ls-files", "--error-unmatch", "--"])
}

/// git ignores `file` (false without git, or outside a repository).
#[must_use]
pub fn ignored(file: &Path) -> bool {
    git(file, &["check-ignore", "-q", "--"])
}

/// `git -C DIR ARGS NAME` succeeded, for `file` as DIR/NAME.
fn git(file: &Path, args: &[&str]) -> bool {
    let (Some(dir), Some(name)) = (file.parent(), file.file_name()) else {
        return false;
    };
    Command::new("git")
        .arg("-C")
        .arg(dir)
        .args(args)
        .arg(name)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
}

fn shared(dir: &Path) -> bool {
    std::fs::metadata(dir).is_ok_and(|m| m.permissions().mode() & 0o002 != 0)
}

impl Workspace {
    /// The workspace in `dir` (None: none): its files' `[db]` tables.
    pub fn load(dir: Option<&Path>) -> Result<Workspace> {
        let mut ws = Workspace {
            dir: dir.map(Path::to_path_buf),
            ..Workspace::default()
        };
        for f in dir.map(files).unwrap_or_default() {
            ws.read(&f)?;
        }
        Ok(ws)
    }

    /// `f`'s `[db]` on top of what is read already.
    fn read(&mut self, f: &Path) -> Result<()> {
        let t = read_table(f)?;
        let base = f.parent().unwrap_or(Path::new("/"));
        let bad = |k: &str| {
            Error::Config(format!(
                "{}: db.{k} must be a path, {{ file = PATH, arch = ARCH }}, {{ kernelcache = PATH, kext = BUNDLE }} or {{ dyld_cache = PATH, image = PATH }}",
                f.display()
            ))
        };
        if let Some(db) = t.get("db") {
            let table = db
                .as_table()
                .ok_or_else(|| Error::Config(format!("{}: [db] must be a table", f.display())))?;
            for (k, v) in table {
                if k == "default" {
                    let name = v.as_str().ok_or_else(|| {
                        Error::Config(format!("{}: db.default must be an alias", f.display()))
                    })?;
                    self.default = Some(name.to_string());
                    continue;
                }
                let entry = Entry::read(v, base).ok_or_else(|| bad(k))?;
                match self.dbs.iter_mut().find(|(a, _)| a == k) {
                    Some(here) => here.1 = entry,
                    None => self.dbs.push((k.clone(), entry)),
                }
            }
        }
        Ok(())
    }

    /// The file `open`, `use` and `rm` change: `.gd.local.toml` when it
    /// exists or git tracks `.gd.toml` (shared, it stays as it is), else
    /// `.gd.toml`; in `cwd` without a workspace.
    #[must_use]
    pub fn alias_file(&self, cwd: &Path) -> PathBuf {
        let dir = self.dir.as_deref().unwrap_or(cwd);
        let (shared, local) = (dir.join(FILE), dir.join(LOCAL));
        if local.is_file() || shared.is_file() && tracked(&shared) {
            local
        } else {
            shared
        }
    }

    #[must_use]
    pub fn alias(&self, name: &str) -> Option<&Entry> {
        self.dbs.iter().find(|(k, _)| k == name).map(|(_, e)| e)
    }

    /// `p` as the file writes it: relative to the workspace, else with `~`.
    #[must_use]
    pub fn show(&self, p: &Path) -> String {
        match self.dir.as_deref().and_then(|b| p.strip_prefix(b).ok()) {
            Some(rel) => rel.display().to_string(),
            None => crate::config::tilde(p),
        }
    }

    /// `e` as a message names it: its file, then its part in parentheses.
    #[must_use]
    pub fn show_entry(&self, e: &Entry) -> String {
        let file = self.show(&e.file);
        match e.field() {
            Some((_, part)) => format!("{file} ({part})"),
            None => file,
        }
    }

    /// The alias naming `entry` (the same file and part), if any.
    #[must_use]
    pub fn alias_of(&self, entry: &Entry) -> Option<&str> {
        self.dbs
            .iter()
            .find(|(_, e)| e.is(entry))
            .map(|(k, _)| k.as_str())
    }
}

fn read_table(p: &Path) -> Result<toml::Table> {
    match std::fs::read_to_string(p) {
        Ok(s) => s
            .parse::<toml::Table>()
            .map_err(|e| Error::Config(format!("{}: {e}", p.display()))),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(toml::Table::new()),
        Err(e) => Err(Error::Config(format!("{}: {e}", p.display()))),
    }
}

/// Record `alias = entry` in `file` (creating it), and make it the default
/// when the workspace has none.
pub fn add(file: &Path, alias: &str, entry: &Entry) -> Result<()> {
    let base = file.parent().unwrap_or(Path::new("/"));
    let rel = entry.file.strip_prefix(base).unwrap_or(&entry.file);
    edit(file, |doc| {
        // as it is by now, in either file
        let ws = Workspace::load(Some(base))?;
        if ws.default.is_some() && ws.alias(alias).is_some_and(|e| e.is(entry)) {
            return Ok(());
        }
        let db = db_table(file, doc)?;
        // a new file names the default first, as the docs write it
        if ws.default.is_none() {
            set_value(db, "default", alias);
        }
        set_value(db, alias, entry.value(rel.display().to_string()));
        Ok(())
    })
}

/// Make `alias` the default.
pub fn set_default(file: &Path, alias: &str) -> Result<()> {
    edit(file, |doc| {
        set_value(db_table(file, doc)?, "default", alias);
        Ok(())
    })
}

/// Name the workspace's project in `file`.
pub fn set_project(file: &Path, name: &str) -> Result<()> {
    edit(file, |doc| {
        set_value(doc.as_table_mut(), "project", name);
        Ok(())
    })
}

/// Forget `alias` in `file`; the default too when it was that.
pub fn remove(file: &Path, alias: &str) -> Result<()> {
    edit(file, |doc| {
        if let Some(db) = doc
            .get_mut("db")
            .and_then(toml_edit::Item::as_table_like_mut)
        {
            db.remove(alias);
            if db.get("default").and_then(toml_edit::Item::as_str) == Some(alias) {
                db.remove("default");
            }
        }
        Ok(())
    })
}

/// The `[db]` table, made if there is none.
fn db_table<'a>(
    file: &Path,
    doc: &'a mut toml_edit::DocumentMut,
) -> Result<&'a mut dyn toml_edit::TableLike> {
    doc.entry("db")
        .or_insert(toml_edit::table())
        .as_table_like_mut()
        .ok_or_else(|| Error::Config(format!("{}: [db] must be a table", file.display())))
}

/// An alias from a file name (`AGXG15C_1483.macho` → `AGXG15C_1483`), a
/// slice's with its architecture (`tool` → `tool_arm64`), a kext's from its
/// bundle id (`com.apple.AGXG15C` → `AGXG15C`), an image's from its install
/// path (`/usr/lib/libobjc.A.dylib` → `libobjc_A`).
#[must_use]
pub fn alias_for(entry: &Entry) -> String {
    let s = entry
        .file
        .file_stem()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_default();
    let s = s.strip_suffix(".macho").unwrap_or(&s);
    alias_from(s, &entry.part)
}

/// An alias from the whole file name (`tool.so` → `tool_so`), for where
/// another file has the one without its ending.
#[must_use]
pub fn long_alias_for(entry: &Entry) -> String {
    let name = entry.file.file_name().unwrap_or_default();
    alias_from(&name.to_string_lossy(), &entry.part)
}

fn alias_from(s: &str, part: &Part) -> String {
    let s = match part {
        Part::Whole => s.to_string(),
        Part::Arch(a) => format!("{s}_{a}"),
        Part::Kext(k) => k.rsplit('.').next().unwrap_or(k).to_string(),
        Part::Image(i) => {
            let last = i.rsplit('/').next().unwrap_or(i);
            last.strip_suffix(".dylib").unwrap_or(last).to_string()
        }
    };
    let a: String = s
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '_' || c == '-' {
                c
            } else {
                '_'
            }
        })
        .collect();
    // `default` is [db]'s key for the default program
    if a.is_empty() || a == "default" {
        "program".into()
    } else {
        a
    }
}

/// Change a settings file (a missing one is empty): one gd at a time, the
/// rest of it (comments, order) kept, and written whole or not at all. One
/// that already says so is not written.
pub fn edit(
    file: &Path,
    change: impl FnOnce(&mut toml_edit::DocumentMut) -> Result<()>,
) -> Result<()> {
    let bad = |e: &dyn std::fmt::Display| Error::Config(format!("{}: {e}", file.display()));
    // A link stays one (a file kept elsewhere).
    let file = &std::fs::canonicalize(file).unwrap_or_else(|_| file.to_path_buf());
    let dir = file.parent().unwrap_or(Path::new("/"));
    std::fs::create_dir_all(dir).map_err(|e| bad(&e))?;
    // The folder's lock, held until this returns; one that can't be locked
    // (a network mount) is written without.
    let folder = std::fs::File::open(dir).map_err(|e| bad(&e))?;
    let _ = folder.lock();
    let old = match std::fs::read_to_string(file) {
        Ok(s) => Some(s),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
        Err(e) => return Err(bad(&e)),
    };
    let mut doc = old
        .as_deref()
        .unwrap_or_default()
        .parse::<toml_edit::DocumentMut>()
        .map_err(|e| bad(&e))?;
    change(&mut doc)?;
    let new = doc.to_string();
    if old.unwrap_or_default() == new {
        return Ok(());
    }
    crate::files::write_whole(file, new).map_err(|e| bad(&e))
}

/// A program's name in the project, as `--name` gives it: what Ghidra
/// takes, and what `-d` can name. A `/` makes folders.
pub fn check_alias(name: &str) -> Result<()> {
    let bad = |why: String| {
        Error::hinted(
            Code::BadArgs,
            format!("{name:?} can't name a program: {why}"),
            ["--name ALIAS picks another name"],
        )
    };
    if name == "default" {
        return Err(Error::hinted(
            Code::BadArgs,
            "`default` names the default program in [db]",
            ["--name ALIAS picks another alias"],
        ));
    }
    // LocalFileSystem.isValidNameCharacter, but the separator.
    if let Some(c) = name
        .chars()
        .find(|&c| !(' '..='\u{ff}').contains(&c) || "\\'`\"*:<>?|".contains(c))
    {
        return Err(bad(format!("Ghidra refuses {c:?}")));
    }
    if name
        .split('/')
        .any(|part| part.trim().is_empty() || part.starts_with('.'))
    {
        return Err(bad("a part of it is empty or starts with '.'".into()));
    }
    Ok(())
}

/// `t[key] = v`: an existing value replaced where it is, with the comments
/// before and after it.
pub fn set_value(t: &mut dyn toml_edit::TableLike, key: &str, v: impl Into<toml_edit::Value>) {
    let mut v = v.into();
    if let Some(old) = t.get_mut(key).and_then(toml_edit::Item::as_value_mut) {
        *v.decor_mut() = old.decor().clone();
        *old = v;
        return;
    }
    t.insert(key, toml_edit::Item::Value(v));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_shared_directorys_file_is_its_own() {
        let root = tempfile::tempdir().unwrap();
        let (tmp, work) = (root.path().join("tmp"), root.path().join("tmp/work"));
        std::fs::create_dir_all(work.join("deep")).unwrap();
        std::fs::write(tmp.join(FILE), "").unwrap();
        assert_eq!(find(&work), Some(tmp.clone()), "one above");
        std::fs::set_permissions(&tmp, PermissionsExt::from_mode(0o1777)).unwrap();
        assert_eq!(find(&work), None);
        assert_eq!(find(&tmp), Some(tmp.clone()), "in it");
        std::fs::write(work.join(FILE), "").unwrap();
        assert_eq!(find(&work.join("deep")), Some(work.clone()));
    }

    #[test]
    fn ones_own_file_is_read_on_top() {
        let d = tempfile::tempdir().unwrap();
        let (shared, local) = (d.path().join(FILE), d.path().join(LOCAL));
        let at = |name: &str| Entry::whole(d.path().join(name));
        std::fs::write(&shared, "[db]\ndefault = \"a\"\na = \"a1\"\nb = \"b1\"\n").unwrap();
        std::fs::write(&local, "[db]\na = \"a2\"\nc = \"c2\"\n").unwrap();
        let ws = || Workspace::load(find(d.path()).as_deref()).unwrap();
        assert_eq!(
            ws().dbs,
            [("a", "a2"), ("b", "b1"), ("c", "c2")].map(|(k, f)| (k.to_string(), at(f)))
        );
        // there is a default: one more alias doesn't take its place
        add(&local, "d", &at("d2")).unwrap();
        // nor is one written that the other file has
        std::fs::write(d.path().join("b1"), "").unwrap();
        add(&local, "b", &at("b1")).unwrap();
        assert!(!std::fs::read_to_string(&local).unwrap().contains("b1"));
        assert_eq!(ws().default.as_deref(), Some("a"));
        set_default(&local, "d").unwrap();
        assert_eq!(ws().default.as_deref(), Some("d"));
        assert!(!std::fs::read_to_string(&shared).unwrap().contains("d2"));
        // it alone is a workspace, too
        std::fs::remove_file(&shared).unwrap();
        assert_eq!(ws().dbs.len(), 3);
    }

    #[test]
    fn a_file_git_tracks_stays_as_it_is() {
        let d = tempfile::tempdir().unwrap();
        let (shared, local) = (d.path().join(FILE), d.path().join(LOCAL));
        let to = || {
            let ws = Workspace::load(find(d.path()).as_deref()).unwrap();
            ws.alias_file(d.path())
        };
        let git = |args: &[&str]| {
            let git = Command::new("git")
                .arg("-C")
                .arg(d.path())
                .args(args)
                .output();
            assert!(git.unwrap().status.success(), "git {args:?}");
        };
        assert_eq!(to(), shared, "none yet");
        git(&["init", "-q"]);
        std::fs::write(&shared, "").unwrap();
        assert_eq!(to(), shared, "not tracked");
        git(&["add", FILE]);
        assert_eq!(to(), local, "tracked");
        assert!(!ignored(&local));
        std::fs::write(d.path().join(".gitignore"), format!("{LOCAL}\n")).unwrap();
        assert!(ignored(&local));
        git(&["rm", "-q", "--cached", FILE]);
        std::fs::write(&local, "").unwrap();
        assert_eq!(to(), local, "it exists");
    }

    #[test]
    fn edits_keep_the_rest_of_the_file() {
        let d = tempfile::tempdir().unwrap();
        let f = d.path().join(FILE);
        std::fs::write(
            &f,
            "# the AGX work\nproject = \"agx\"   # its Ghidra project\nlimit = 200\n\n[db]\ndefault = \"kext\"   # the one I use\nkext = \"kexts/a.macho\"\n",
        )
        .unwrap();
        add(&f, "fw", &Entry::whole(d.path().join("fw.macho"))).unwrap();
        set_default(&f, "fw").unwrap();
        let got = std::fs::read_to_string(&f).unwrap();
        for kept in [
            "# the AGX work\nproject = \"agx\"   # its Ghidra project\nlimit = 200\n",
            "default = \"fw\"   # the one I use\n",
            "fw = \"fw.macho\"",
        ] {
            assert!(got.contains(kept), "{kept:?} in {got}");
        }
        let ws = Workspace::load(f.parent()).unwrap();
        assert_eq!(ws.default.as_deref(), Some("fw"));
        assert_eq!(
            ws.alias("kext"),
            Some(&Entry::whole(d.path().join("kexts/a.macho")))
        );
        remove(&f, "fw").unwrap();
        let ws = Workspace::load(f.parent()).unwrap();
        assert!(ws.alias("fw").is_none() && ws.default.is_none());
        // a new file: the default first, then the alias
        let g = d.path().join("new").join(FILE);
        add(&g, "x", &Entry::whole(d.path().join("new/x"))).unwrap();
        assert_eq!(
            std::fs::read_to_string(&g).unwrap(),
            "[db]\ndefault = \"x\"\nx = \"x\"\n"
        );
    }

    #[test]
    fn concurrent_edits_all_land() {
        let d = tempfile::tempdir().unwrap();
        let f = &d.path().join(FILE);
        std::thread::scope(|s| {
            for i in 0..8 {
                s.spawn(move || add(f, &format!("p{i}"), &Entry::whole("/x")).unwrap());
            }
        });
        let ws = Workspace::load(f.parent()).unwrap();
        assert_eq!(ws.dbs.len(), 8);
        assert!(ws.default.is_some_and(|d| d.starts_with('p')));
        let left: Vec<_> = std::fs::read_dir(d.path()).unwrap().collect();
        assert_eq!(left.len(), 1, "no temporary file stays: {left:?}");
    }

    #[test]
    fn an_edit_that_changes_nothing_writes_nothing() {
        let d = tempfile::tempdir().unwrap();
        let f = d.path().join(FILE);
        remove(&f, "nope").unwrap();
        assert!(!f.exists());
        // a file kept elsewhere stays there
        let real = d.path().join("elsewhere.toml");
        std::fs::write(&real, "limit = 5 # mine\n").unwrap();
        std::os::unix::fs::symlink(&real, &f).unwrap();
        set_default(&f, "a").unwrap();
        assert!(f.is_symlink());
        assert_eq!(
            std::fs::read_to_string(&real).unwrap(),
            "limit = 5 # mine\n\n[db]\ndefault = \"a\"\n"
        );
    }

    #[test]
    fn aliases_ghidra_and_d_can_take() {
        for ok in ["kext", "lib.so.1", "libs/libc.so", "a b"] {
            assert!(check_alias(ok).is_ok(), "{ok}");
        }
        for bad in [
            "", " ", "default", "p:q", "../z", "/x", "x//y", ".x", "a*", "猫",
        ] {
            assert!(check_alias(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn aliases_from_names() {
        let whole = |f: &str| alias_for(&Entry::whole(f));
        assert_eq!(whole("/x/AGXG15C_1483.macho"), "AGXG15C_1483");
        assert_eq!(whole("lib.so.1"), "lib_so");
        assert_eq!(whole("hello"), "hello");
        let long = |f: &str| long_alias_for(&Entry::whole(f));
        assert_eq!(
            [long("/x/tool.so"), long("lib.so.1"), long("hello")],
            ["tool_so", "lib_so_1", "hello"]
        );
        let slice = Entry {
            file: "/x/tool.bin".into(),
            part: Part::Arch("arm64e".into()),
        };
        assert_eq!(alias_for(&slice), "tool_arm64e");
        let kext = Entry {
            file: "/x/kernelcache".into(),
            part: Part::Kext("com.apple.driver.AppleS5L8960X-watch".into()),
        };
        assert_eq!(alias_for(&kext), "AppleS5L8960X-watch");
        for (path, want) in [
            ("/usr/lib/libobjc.A.dylib", "libobjc_A"),
            (
                "/System/Library/Frameworks/QuartzCore.framework/Versions/A/QuartzCore",
                "QuartzCore",
            ),
        ] {
            let image = Entry {
                file: "/x/dyld_shared_cache_arm64e".into(),
                part: Part::Image(path.into()),
            };
            assert_eq!(alias_for(&image), want);
        }
    }

    #[test]
    fn a_part_of_a_file_is_a_program_of_its_own() {
        let d = tempfile::tempdir().unwrap();
        let f = d.path().join(FILE);
        let tool = d.path().join("tool");
        std::fs::write(&tool, "").unwrap();
        let slice = |arch: &str| Entry {
            file: tool.clone(),
            part: Part::Arch(arch.into()),
        };
        add(&f, "tool", &Entry::whole(&tool)).unwrap();
        add(&f, "tool_arm64", &slice("arm64")).unwrap();
        let text = std::fs::read_to_string(&f).unwrap();
        assert!(
            text.ends_with("tool_arm64 = { file = \"tool\", arch = \"arm64\" }\n"),
            "{text}"
        );
        let ws = Workspace::load(f.parent()).unwrap();
        assert_eq!(ws.alias("tool_arm64"), Some(&slice("arm64")));
        assert_eq!(ws.alias_of(&slice("arm64")), Some("tool_arm64"));
        assert_eq!(ws.alias_of(&Entry::whole(&tool)), Some("tool"));
        assert_eq!(ws.alias_of(&slice("x86_64")), None);
        assert_eq!(ws.show_entry(&slice("arm64")), "tool (arm64)");
        let kext = Entry {
            file: tool.clone(),
            part: Part::Kext("com.test.one".into()),
        };
        add(&f, "one", &kext).unwrap();
        let text = std::fs::read_to_string(&f).unwrap();
        assert!(
            text.ends_with("one = { kernelcache = \"tool\", kext = \"com.test.one\" }\n"),
            "{text}"
        );
        let ws = Workspace::load(f.parent()).unwrap();
        assert_eq!(ws.alias("one"), Some(&kext));
        assert_eq!(kext.field(), Some(("kext", "com.test.one")));
        let image = Entry {
            file: tool.clone(),
            part: Part::Image("/usr/lib/libobjc.A.dylib".into()),
        };
        add(&f, "libobjc_A", &image).unwrap();
        let text = std::fs::read_to_string(&f).unwrap();
        assert!(
            text.ends_with(
                "libobjc_A = { dyld_cache = \"tool\", image = \"/usr/lib/libobjc.A.dylib\" }\n"
            ),
            "{text}"
        );
        let ws = Workspace::load(f.parent()).unwrap();
        assert_eq!(ws.alias("libobjc_A"), Some(&image));
        assert_eq!(image.field(), Some(("image", "/usr/lib/libobjc.A.dylib")));
        std::fs::write(&f, "[db]\nx = { file = \"tool\" }\n").unwrap();
        let e = Workspace::load(f.parent()).unwrap_err().to_string();
        assert!(e.contains("db.x must be a path, {"), "{e}");
    }
}
