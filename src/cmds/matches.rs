//! The pair of programs `diff prog`, `diff addr` and `export --for`
//! compare: each one's fingerprints from its bridge, matched here, and the
//! answer kept in gd's state until either program changes.

use std::path::Path;

use anyhow::{Result, anyhow};
use serde_json::{Value as Json, json};

use super::{note, on_other};
use crate::app::{App, Session};
use crate::bridge::{matches_dir, private_dir, project_hash, source_build_id};
use crate::error::Error;
use crate::matching::fingerprint::Program;
use crate::matching::pair::Pair;

/// The answers kept: those asked for last.
const KEPT: usize = 32;

/// This program's functions matched with OTHER's.
pub fn pair(app: &App, s: &mut Session, other: &str) -> Result<Pair> {
    // Which program, and its state. In a copy of a project each has the id
    // it has in the other.
    let revision = |s: &mut Session| {
        let r = s.client.call("revision", json!({}))?;
        let id = r["id"].as_str().unwrap_or("0");
        Ok((
            format!("{}.{id}", project_hash(&s.project)),
            r["state"].clone(),
        ))
    };
    let (this, here) = revision(s)?;
    let (_, (that, there)) = on_other(app, s, Some(other), revision)?;
    if this == that {
        return Err(Error::Usage(format!("{other} is this program (-d picks this side)")).into());
    }
    let file = matches_dir()?.join(format!("{this}-{that}.json"));
    let made = json!([here, there, env!("CARGO_PKG_VERSION"), source_build_id()]);
    if let Some(p) = kept(&file, &made) {
        return Ok(p);
    }
    let read = |s: &mut Session| -> Result<Program> {
        let v = s.client.call("fingerprints", json!({}))?;
        Program::read(&v).ok_or_else(|| anyhow!("the bridge's fingerprints make no sense"))
    };
    let a = read(s)?;
    let (_, b) = on_other(app, s, Some(other), read)?;
    let p = Pair::new(&a, &b);
    // Read again next time, when it can't be kept.
    if let Err(e) = keep(&file, &made, &p) {
        note(app, &format!("the matches are not kept: {e:#}"));
    }
    Ok(p)
}

/// The answer in `file`, if it is of the states `made` names.
fn kept(file: &Path, made: &Json) -> Option<Pair> {
    let (m, p): (Json, Pair) = serde_json::from_slice(&std::fs::read(file).ok()?).ok()?;
    if m != *made {
        return None;
    }
    // asked for last: goes last
    let _ = std::fs::File::open(file).and_then(|f| f.set_modified(std::time::SystemTime::now()));
    Some(p)
}

fn keep(file: &Path, made: &Json, p: &Pair) -> Result<()> {
    let dir = file.parent().ok_or_else(|| anyhow!("no folder"))?;
    private_dir(dir)?;
    let new = file.with_extension(format!("{}.new", std::process::id()));
    std::fs::write(&new, serde_json::to_vec(&(made, p))?)?;
    std::fs::rename(&new, file)?;
    let mut all: Vec<_> = std::fs::read_dir(dir)?
        .flatten()
        .filter_map(|e| Some((e.metadata().ok()?.modified().ok()?, e.path())))
        .collect();
    all.sort_unstable();
    for (_, old) in all.iter().rev().skip(KEPT) {
        let _ = std::fs::remove_file(old);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::matching::pair::Side;

    #[test]
    fn an_answer_is_kept_for_its_states_and_the_oldest_go() {
        let dir = tempfile::tempdir().unwrap();
        let dir = dir.path().join("match");
        let p = Pair {
            here: Side {
                program: "a".into(),
                ..Side::default()
            },
            data: vec![(0xffff_fe00_0000_1000, 0x10, 0.75)],
            ..Pair::default()
        };
        let made = json!(["1", "2"]);
        let file = dir.join("a-b.json");
        keep(&file, &made, &p).unwrap();
        assert_eq!(kept(&file, &made), Some(p.clone()));
        assert_eq!(kept(&file, &json!(["1", "3"])), None);
        assert_eq!(kept(&dir.join("b-a.json"), &made), None);
        for i in 0..KEPT + 3 {
            keep(&dir.join(format!("{i}.json")), &made, &p).unwrap();
        }
        assert_eq!(std::fs::read_dir(&dir).unwrap().count(), KEPT);
        assert!(!file.exists());
    }
}
