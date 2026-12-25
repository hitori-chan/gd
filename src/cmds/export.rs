//! `gd export`: what people and scripts set in a program, as the gd
//! commands `gd batch` runs to set it again on another import of the same
//! binary, or with --for on another build of it. The bridge says what was
//! set, as rows of words; this writes them, and won't write over an export
//! that holds more.

use std::collections::{BTreeMap, HashSet};
use std::path::{Path, PathBuf};

use anyhow::Result;
use serde_json::{Value as Json, json};

use super::tools::batch_tokens;
use super::{carry, matches, note, shell_word};
use crate::app::{App, Session};
use crate::cli::ExportArgs;
use crate::error::{Code, Error};

const HEAD: &str = "# gd export of ";

pub fn export(app: &App, s: &mut Session, a: &ExportArgs) -> Result<String> {
    let Set {
        mut rows,
        program: mut name,
        sha256: mut sha,
        ..
    } = set(s)?;
    let mut from = None;
    if let Some(other) = &a.for_ {
        let p = matches::pair(app, s, other)?;
        let asked = json!({"targets": carry::addresses(&rows)});
        let places = super::rows_of(s.client.call("places", asked)?);
        let c = carry::carried(&p, rows, &places);
        let said = c.said(&p);
        note(app, &said);
        from = Some(format!("# from {name} (sha256 {sha}), {said}\n"));
        (rows, name, sha) = (c.rows, p.there.program, p.there.sha256);
    }
    let name = name.as_str();
    let text = written(&rows, name, &sha, &from.unwrap_or_default());
    let Some(path) = &a.out else {
        return Ok(text);
    };
    if !a.force {
        keeps_all(path, &text, name)?;
    }
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
    }
    crate::files::write_whole(path, &text)
        .map_err(|e| Error::Usage(format!("cannot write {}: {e}", path.display())))?;
    let n = rows.len();
    let doc = json!({"file": path.display().to_string(), "commands": n});
    let said = format!(
        "{n} command{} to {}\n",
        if n == 1 { "" } else { "s" },
        path.display()
    );
    super::mutation_output(app.output_format(None), &doc, &said)
}

/// What was set in a program: commands as words.
struct Set {
    rows: Vec<Vec<String>>,
    program: String,
    /// Of its file.
    sha256: String,
    state: State,
}

/// A program's state when gd looked at it, as the bridge names it: `import`
/// and `delete_program` refuse when it has another by then. Null: whatever
/// state it has.
pub type State = Json;

fn set(s: &mut Session) -> Result<Set> {
    let mut d = s.client.call("annotations", json!({}))?;
    let words = |r: &Json| {
        let words = r.as_array().into_iter().flatten();
        words
            .filter_map(|w| w.as_str().map(str::to_string))
            .collect()
    };
    let rows = d["rows"].as_array().into_iter().flatten().map(words);
    let text = |k: &str| d[k].as_str().unwrap_or("?").to_string();
    Ok(Set {
        rows: rows.collect(),
        program: text("program"),
        sha256: text("sha256"),
        state: d["state"].take(),
    })
}

/// An export's text.
fn written(rows: &[Vec<String>], name: &str, sha: &str, from: &str) -> String {
    let mut text = format!("{HEAD}{name} (sha256 {sha})\n{from}");
    for row in rows {
        text.push_str(&line(row));
        text.push('\n');
    }
    text
}

fn line(row: &[String]) -> String {
    let words: Vec<String> = row.iter().map(|w| quoted(w)).collect();
    words.join(" ")
}

/// The program's state, in which nothing was set by hand. An error when
/// something was, or it can't tell: `rm` (`gd rm kext`) would delete it.
pub fn nothing_set(s: &mut Session, label: &str, rm: &str) -> Result<State> {
    const SHOWN: usize = 3;
    let force = format!("`{rm} --force` deletes it all the same");
    let rows = match set(s) {
        Ok(set) if set.rows.is_empty() => return Ok(set.state),
        Ok(set) => set.rows,
        Err(e) => {
            let why = format!("{label} may hold what you set: {e:#}");
            return Err(Error::hinted(Code::BadState, why, [force]).into());
        }
    };
    let n = rows.len();
    let mut why = format!(
        "{label} holds {n} setting{}:",
        if n == 1 { "" } else { "s" }
    );
    for row in rows.iter().take(SHOWN) {
        let line: String = line(row).chars().take(100).collect();
        why.push_str(&format!("\n  {line}"));
    }
    if n > SHOWN {
        why.push_str("\n  …");
    }
    let keep = format!("`gd -d {} export --out FILE` keeps them", shell_word(label));
    Err(Error::hinted(Code::BadState, why, [keep, force]).into())
}

/// What was set in a program, in a file of the state dir while a fresh
/// import replaces it.
pub struct Aside {
    file: PathBuf,
    rows: Vec<Vec<String>>,
    /// How it comes back.
    back: String,
}

/// And the state it was in. None: nothing was set. What can't be read isn't
/// replaced: an error.
pub fn set_aside(s: &mut Session, alias: &str) -> Result<(Option<Aside>, State)> {
    let word = shell_word(alias);
    let mut set = set(s).map_err(|e| {
        let why = format!("{alias} isn't replaced: what you set in it can't be read: {e:#}");
        let tip = format!(
            "`gd rm {word} --force` deletes it all the same, and `gd open FILE` then imports the file"
        );
        Error::hinted(Code::BadState, why, [tip])
    })?;
    let state = set.state.take();
    let (rows, name) = (&set.rows, &set.program);
    if rows.is_empty() {
        return Ok((None, state));
    }
    let dir = crate::bridge::state_base()?.join("replaced");
    crate::bridge::private_dir(&dir)?;
    let at = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    let file = write_new(
        &dir,
        &format!("{name}-{at}"),
        &written(rows, name, &set.sha256, ""),
    )?;
    let n = rows.len();
    let back = format!(
        "{alias} held {n} setting{}: `gd -d {word} batch {}` sets them again",
        if n == 1 { "" } else { "s" },
        shell_word(&file.to_string_lossy())
    );
    let rows = set.rows;
    Ok((Some(Aside { file, rows, back }), state))
}

impl Aside {
    /// The import is over, and `s` on the program again. The file goes when
    /// the bridge says the import failed and the program still holds it all.
    /// Else it may be the only copy (a reply that didn't come says nothing
    /// of the import, which may go on): where it is, `-q` or not.
    ///
    /// A cancelled job leaves the program as it was, or its error says what
    /// stays; after Ctrl-C there is no asking.
    pub fn end(self, s: &mut Session, imported: &crate::Result<Json>) {
        let holds = match imported {
            Err(Error::Wire(e)) if e.from_bridge => {
                e.code == Code::Cancelled && !e.msg.ends_with(" stays")
                    || set(s).is_ok_and(|now| self.rows.iter().all(|r| now.rows.contains(r)))
            }
            _ => false,
        };
        if holds {
            let _ = std::fs::remove_file(self.file);
        } else {
            crate::notes::note(false, &self.back);
        }
    }
}

/// `text` in `dir/STEM.gd`, or in `STEM-2.gd` and on where there is one: the
/// folder is every project's, and two programs of one name can be replaced
/// in the same second.
fn write_new(dir: &Path, stem: &str, text: &str) -> Result<PathBuf> {
    for n in 1u32.. {
        let file = dir.join(match n {
            1 => format!("{stem}.gd"),
            n => format!("{stem}-{n}.gd"),
        });
        match std::fs::File::create_new(&file) {
            Ok(mut f) => {
                use std::io::Write;
                f.write_all(text.as_bytes())
                    .map_err(|e| Error::Other(format!("cannot write {}: {e}", file.display())))?;
                return Ok(file);
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(e) => {
                return Err(Error::Other(format!("cannot write {}: {e}", file.display())).into());
            }
        }
    }
    unreachable!("a name is free")
}

/// A word as `batch` reads it back: a line break in `$'…'`.
fn quoted(w: &str) -> String {
    if !w.contains(['\n', '\r']) {
        return shell_word(w);
    }
    let mut s = String::from("$'");
    for c in w.chars() {
        match c {
            '\n' => s.push_str("\\n"),
            '\r' => s.push_str("\\r"),
            '\\' | '\'' => s.extend(['\\', c]),
            c => s.push(c),
        }
    }
    s.push('\'');
    s
}

/// An error when `path` holds what writing `new` over it would lose:
/// another binary's export, a setting the program lacks, or no export.
fn keeps_all(path: &Path, new: &str, program: &str) -> Result<()> {
    let Ok(bytes) = std::fs::read(path) else {
        return Ok(());
    };
    let shown = path.display();
    let old = String::from_utf8(bytes).unwrap_or_default();
    let refuse = |why: String, tip: String| {
        Err(Error::hinted(
            crate::error::Code::BadArgs,
            why,
            [tip, "--force writes over it".into()],
        )
        .into())
    };
    let Some((name, sha)) = of(&old) else {
        if old.trim().is_empty() && std::fs::metadata(path).is_ok_and(|m| m.len() == 0) {
            return Ok(());
        }
        return refuse(
            format!("{shown} is not an export"),
            "--out names another file".into(),
        );
    };
    if of(new).is_some_and(|(_, now)| now != sha) {
        return refuse(
            format!("{shown} is the export of {name}, another binary"),
            "--out names another file".into(),
        );
    }
    let lost = lost(&old, new);
    if lost.is_empty() {
        return Ok(());
    }
    let n: usize = lost.values().sum();
    let what: Vec<String> = lost.iter().map(|(k, n)| format!("{n} {k}")).collect();
    refuse(
        format!(
            "{shown} holds {n} setting{} {program} lacks ({})",
            if n == 1 { "" } else { "s" },
            what.join(", ")
        ),
        format!(
            "`gd -d {} batch {}` puts them back first",
            shell_word(program),
            shell_word(&shown.to_string())
        ),
    )
}

/// The program and the hash in an export's first line.
fn of(text: &str) -> Option<(&str, &str)> {
    let (name, rest) = text
        .lines()
        .next()?
        .strip_prefix(HEAD)?
        .rsplit_once(" (sha256 ")?;
    Some((name, rest.strip_suffix(')')?))
}

/// The settings of `old` that `new` lacks, counted by command. A setting
/// is its command and what it is on, not its value: a changed name is no
/// loss.
fn lost(old: &str, new: &str) -> BTreeMap<String, usize> {
    let have: HashSet<String> = settings(new).map(|(k, _)| k).collect();
    let mut by = BTreeMap::new();
    let mut seen = HashSet::new();
    for (key, cmd) in settings(old) {
        if !have.contains(&key) && seen.insert(key) {
            *by.entry(cmd).or_default() += 1;
        }
    }
    by
}

/// Each line's setting, and its command (`sym rename`).
fn settings(text: &str) -> impl Iterator<Item = (String, String)> {
    text.lines()
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .map(|line| {
            let w = batch_tokens(line).unwrap_or_default();
            let [group, verb, on @ ..] = w.as_slice() else {
                return (line.to_string(), "line".into());
            };
            let cmd = format!("{group} {verb}");
            let on = match (cmd.as_str(), on) {
                ("type create", [def, ..]) => type_name(def),
                ("cmt set", [at, _, kind, ..]) => format!("{at} {kind}"),
                ("lvar rename" | "lvar retype" | "lvar cmt", [f, var, ..]) => format!("{f} {var}"),
                (_, [at, ..]) => at.clone(),
                _ => String::new(),
            };
            (format!("{cmd} {on}"), cmd)
        })
}

/// The type a definition of the export's own form makes: `struct
/// __fixed(0x40) Foo { … }`, `typedef int Foo;`, `typedef int Foo(…);`. A
/// name in backquotes (`` `Foo<int, int>` ``) has its marks out of the way of
/// C's.
fn type_name(def: &str) -> String {
    let (mut quoted, mut escaped) = (false, false);
    let def: String = def
        .chars()
        .map(|c| {
            let ends = c == '`' && !escaped;
            escaped = quoted && c == '\\' && !escaped;
            quoted ^= ends;
            if quoted && c.is_ascii() && !ends {
                char::from_u32(0xe000 + u32::from(c)).unwrap_or(c)
            } else {
                c
            }
        })
        .collect();
    let head = def.split(['{', ';']).next().unwrap_or(&def);
    let head = match head.strip_prefix("typedef ") {
        Some(t) => t.split(['(', '[']).next().unwrap_or(t).trim(),
        None => return head.split_once(") ").map_or(head, |(_, n)| n).trim().into(),
    };
    head.rsplit([' ', '*']).next().unwrap_or(head).into()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn words_survive_batch() {
        for w in [
            "0x1000",
            "a b",
            "it's",
            "two\nlines 'and' \\n",
            "word\n",
            "",
            "{ x }",
            "#1",
        ] {
            let line = format!("cmt set {}", quoted(w));
            assert_eq!(batch_tokens(&line).unwrap(), ["cmt", "set", w], "{line}");
        }
    }

    #[test]
    fn a_setting_is_lost_by_what_it_is_on() {
        let old = "# gd export of a (sha256 1)\n\
             sym rename 0x10 old\n\
             sym rename 0x20 gone\n\
             type create 'struct __fixed(0x8) S;'\n\
             type create 'struct __fixed(0x8) S { __at(0x0) int a; };'\n\
             type create 'typedef char *Name;'\n\
             type create 'typedef int /f/cb(char *s);'\n\
             cmt set 0x10 --kind line x\n\
             cmt set 0x10 --kind func y\n\
             lvar rename 0x10 a1 n\n";
        assert!(lost(old, old).is_empty());
        let new = "sym rename 0x10 new\n\
             type create 'struct __fixed(0x10) S { };'\n\
             type create 'typedef uint Name;'\n\
             cmt set 0x10 --kind line z\n\
             lvar rename 0x10 a2 n\n";
        let l: Vec<(String, usize)> = lost(old, new).into_iter().collect();
        let l: Vec<(&str, usize)> = l.iter().map(|(k, n)| (k.as_str(), *n)).collect();
        assert_eq!(
            l,
            [
                ("cmt set", 1),
                ("lvar rename", 1),
                ("sym rename", 1),
                ("type create", 1)
            ]
        );
        assert_eq!(of(old), Some(("a", "1")));
        assert_eq!(of("sym rename 0x10 old"), None);
    }

    #[test]
    fn types_differ_by_name() {
        let names = [
            "struct __fixed(0x8) S { __at(0x0, 0x4) int a; };",
            "union __fixed(0x4) U { int a; };",
            "enum __fixed(0x4) E { A = 0x1 };",
            "typedef int N[4];",
            "typedef struct S *P;",
            "typedef int F(char *s);",
            "struct __fixed(0x8) `Foo<int, int>` { __at(0x0) `Foo<int, char>` a; };",
            "struct __fixed(0x8) `Foo<int, char>` { __at(0x0) int a; };",
            "typedef `Foo<int, char>` `struct { a\\` *b; }`;",
            "typedef `Foo<int, char>` `struct { a\\` *c; }`;",
        ]
        .map(type_name);
        assert_eq!(names[..6], ["S", "U", "E", "N", "P", "F"]);
        let all: std::collections::BTreeSet<&String> = names.iter().collect();
        assert_eq!(all.len(), names.len(), "{names:?}");
        assert_eq!(names[7], type_name("struct __fixed(0x4) `Foo<int, char>`;"));
    }

    #[test]
    fn what_was_set_aside_is_never_written_over() {
        let dir = tempfile::tempdir().unwrap();
        let put = |text| write_new(dir.path(), "a-1", text).unwrap();
        let files = [put("one"), put("two"), put("three")];
        let kept = files.map(|f| std::fs::read_to_string(f).unwrap());
        assert_eq!(kept, ["one", "two", "three"]);
        assert!(dir.path().join("a-1-3.gd").exists());
    }

    #[test]
    fn what_holds_more_is_not_written_over() {
        let dir = tempfile::tempdir().unwrap();
        let f = dir.path().join("x.gd");
        let new = "# gd export of a (sha256 1)\nsym rename 0x10 n\n";
        let check = |old: &str| {
            std::fs::write(&f, old).unwrap();
            keeps_all(&f, new, "a").map_err(|e| e.to_string())
        };
        assert!(check("").is_ok());
        assert!(check("# gd export of a (sha256 1)\nsym rename 0x10 m\n").is_ok());
        assert!(check("notes").unwrap_err().ends_with("is not an export"));
        assert!(
            check("# gd export of b (sha256 2)\n")
                .unwrap_err()
                .contains("another binary")
        );
        let e = check("# gd export of a (sha256 1)\nfn create 0x20\n").unwrap_err();
        assert!(e.contains("holds 1 setting a lacks (1 fn create)"), "{e}");
    }
}
