//! What a bridge that was killed had not saved: the list it keeps in the
//! project's state (`bridge/Unsaved.java`), which goes when it ends in order.

use std::collections::BTreeMap;
use std::path::Path;

/// As many writes as a message names.
const NAMED: usize = 8;
/// As many as Ghidra's undo history holds: there may have been more.
const HISTORY: usize = 50;

/// `` 2 writes to make again: `Name 00401136 total` … ``, of the bridge gone
/// from `dir`, whose list goes; one longer than what is named stays beside
/// it, as `lost.json`. None: it left none.
pub(super) fn take(dir: &Path) -> Option<String> {
    let (file, kept) = (dir.join("unsaved.json"), dir.join("lost.json"));
    let text = std::fs::read_to_string(&file).ok()?;
    let _ = std::fs::rename(&file, &kept);
    let said = (serde_json::from_str(&text).ok()).and_then(|programs| told(&programs, &kept));
    if said.as_ref().is_none_or(|(_, all)| *all) {
        let _ = std::fs::remove_file(&kept);
    }
    Some(said?.0)
}

/// Forget it: what goes unsaved does so on purpose.
pub(super) fn drop(dir: &Path) {
    let _ = std::fs::remove_file(dir.join("unsaved.json"));
}

/// `programs`: the writes by program, oldest first; whether all are named.
/// `kept`: where the others are.
fn told(programs: &BTreeMap<String, Vec<String>>, kept: &Path) -> Option<(String, bool)> {
    let several = programs.len() > 1;
    let all: Vec<String> = programs
        .iter()
        .flat_map(|(path, writes)| {
            let of = format!(" in {}", path.trim_start_matches('/'));
            let of = if several { of } else { String::new() };
            writes.iter().map(move |w| format!("`{w}`{of}"))
        })
        .collect();
    let s = if all.len() == 1 { "" } else { "s" };
    let least = if programs.values().any(|w| w.len() >= HISTORY) {
        "at least "
    } else {
        ""
    };
    let more = match all.len().saturating_sub(NAMED) {
        0 => String::new(),
        n => format!(" and {n} more, all in {}", crate::config::tilde(kept)),
    };
    let named = &all[..all.len().min(NAMED)];
    (!all.is_empty()).then(|| {
        let named = named.join(", ");
        let said = format!("{least}{} write{s} to make again: {named}{more}", all.len());
        (said, more.is_empty())
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_writes_are_named_once() {
        let dir = tempfile::tempdir().unwrap();
        assert_eq!(take(dir.path()), None);
        let file = dir.path().join("unsaved.json");
        std::fs::write(&file, r#"{"/ls":["Name 1000 a","Set comment at 1000"]}"#).unwrap();
        assert_eq!(
            take(dir.path()).unwrap(),
            "2 writes to make again: `Name 1000 a`, `Set comment at 1000`"
        );
        assert_eq!(take(dir.path()), None);
        // one that can't be read says nothing, and goes too
        std::fs::write(&file, "{\"/ls\":[").unwrap();
        assert_eq!(take(dir.path()), None);
        assert!(!file.exists());
        // more than it names: all of them stay, until the next such
        let writes: Vec<String> = (0..12).map(|i| format!("w{i}")).collect();
        let text = serde_json::json!({ "/ls": writes }).to_string();
        std::fs::write(&file, &text).unwrap();
        let (said, kept) = (take(dir.path()).unwrap(), dir.path().join("lost.json"));
        let end = format!("`w7` and 4 more, all in {}", crate::config::tilde(&kept));
        assert!(said.ends_with(&end), "{said}");
        assert_eq!(std::fs::read_to_string(&kept).unwrap(), text);
        std::fs::write(&file, &text).unwrap();
        drop(dir.path());
        assert_eq!(take(dir.path()), None);
    }

    #[test]
    fn many_writes_in_several_programs() {
        let one = |n: usize| (0..n).map(|i| format!("w{i}")).collect::<Vec<_>>();
        let of = |a, b| BTreeMap::from([("/a".to_string(), one(a)), ("/d/b".to_string(), one(b))]);
        let told = |programs: &BTreeMap<_, _>| Some(told(programs, Path::new("/s/lost.json"))?.0);
        assert_eq!(
            told(&of(1, 1)).unwrap(),
            "2 writes to make again: `w0` in a, `w0` in d/b"
        );
        let many = told(&of(50, 1)).unwrap();
        assert!(many.starts_with("at least 51 writes to make again: `w0` in a, "));
        assert!(
            many.ends_with("`w7` in a and 43 more, all in /s/lost.json"),
            "{many}"
        );
        assert_eq!(told(&BTreeMap::new()), None);
    }
}
