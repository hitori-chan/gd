//! One settings file: read, and changed a key at a time.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use super::keys::{KEYS, check_kind, display_value, parse_value, spec, unknown};
use crate::error::{Code, Error, Result};
use crate::workspace::{FILE, LOCAL};

/// The settings that name what gd runs. A workspace's file may come with an
/// archive, so it can't have them.
const RUNS: [&str; 2] = ["install_dir", "scripts_dir"];

fn of_workspace(path: &Path) -> bool {
    path.file_name().is_some_and(|f| f == FILE || f == LOCAL)
}

/// Why the file `path` can't have `key`.
fn own(path: &Path, key: &str) -> std::result::Result<(), String> {
    if RUNS.contains(&key) && of_workspace(path) {
        return Err(format!(
            "{key} names what gd runs: it is read from the environment and the global file, not from a workspace"
        ));
    }
    Ok(())
}

/// One config file: path + flattened `dotted.key → value` (as written).
#[derive(Clone, Debug, Default)]
pub struct Layer {
    pub path: PathBuf,
    pub(super) values: BTreeMap<String, toml::Value>,
}

impl Layer {
    /// Read `path`; a missing file is an empty layer.
    pub fn read(path: &Path) -> Result<Self> {
        let text = match std::fs::read_to_string(path) {
            Ok(t) => t,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => String::new(),
            Err(e) => return Err(Error::Config(format!("read {}: {e}", path.display()))),
        };
        Self::parse(path, &text)
    }

    fn parse(path: &Path, text: &str) -> Result<Self> {
        let err = |m: String| Error::Config(format!("{}: {m}", path.display()));
        let table: toml::Table = text.parse().map_err(|e| err(format!("{e}")))?;
        let mut table = table;
        // The workspace's programs (crate::workspace).
        table.remove("db");
        let mut flat = Vec::new();
        flatten("", table, &mut flat);
        let mut values = BTreeMap::new();
        for (k, v) in flat {
            let name = k.as_str();
            let refused = |why: String| {
                let local = if of_workspace(path) { " --local" } else { "" };
                let tip = if name.contains('"') {
                    format!("a setting's name has no quotes: {}", name.replace('"', ""))
                } else {
                    format!("`gd cfg unset {name}{local}` takes it out")
                };
                Error::hinted(Code::BadArgs, format!("{}: {why}", path.display()), [tip])
            };
            let key = KEYS.iter().find(|k| k.name == name);
            let key = key.ok_or_else(|| refused(unknown(name)))?;
            own(path, name).map_err(refused)?;
            check_kind(key.kind, &v).map_err(|e| refused(format!("{name}: {e}")))?;
            values.insert(key.name.to_string(), v);
        }
        Ok(Self {
            path: path.to_path_buf(),
            values,
        })
    }

    #[must_use]
    pub fn get(&self, key: &str) -> Option<&toml::Value> {
        self.values.get(key)
    }

    /// Write `key` to the file, and nothing else.
    pub fn set(&self, key: &str, raw: &str) -> Result<()> {
        let k = spec(key)?;
        own(&self.path, key).map_err(Error::Usage)?;
        let value = match parse_value(k.kind, raw) {
            Ok(toml::Value::Integer(n)) => toml_edit::Value::from(n),
            Ok(other) => toml_edit::Value::from(display_value(&other)),
            Err(e) => return Err(Error::Usage(format!("{key}: {e}"))),
        };
        crate::workspace::edit(&self.path, |doc| {
            let (table, leaf) = match k.name.split_once('.') {
                Some((t, leaf)) => (Some(t), leaf),
                None => (None, k.name),
            };
            let t: &mut dyn toml_edit::TableLike = match table {
                Some(t) => doc
                    .entry(t)
                    .or_insert(toml_edit::table())
                    .as_table_like_mut()
                    .ok_or_else(|| {
                        Error::Config(format!("{}: [{t}] must be a table", self.path.display()))
                    })?,
                None => doc.as_table_mut(),
            };
            crate::workspace::set_value(t, leaf, value);
            Ok(())
        })
    }

    /// Take `key` out of the file: one gd doesn't know too, for which every
    /// other command refuses the file. Whether it was there.
    pub fn unset(&self, key: &str) -> Result<bool> {
        let mut had = false;
        // `db` has the workspace's programs: `gd rm`
        if key.split('.').next() != Some("db") {
            crate::workspace::edit(&self.path, |doc| {
                let (tables, leaf) = key.rsplit_once('.').unwrap_or(("", key));
                let mut t: Option<&mut dyn toml_edit::TableLike> = Some(doc.as_table_mut());
                for name in tables.split('.').filter(|n| !n.is_empty()) {
                    t = t
                        .and_then(|t| t.get_mut(name))
                        .and_then(toml_edit::Item::as_table_like_mut);
                }
                // a setting, not a table of them
                if let Some(t) = t.filter(|t| t.get(leaf).is_some_and(toml_edit::Item::is_value)) {
                    had = t.remove(leaf).is_some();
                }
                Ok(())
            })?;
        }
        Ok(had)
    }

    pub(super) fn base(&self) -> &Path {
        self.path.parent().unwrap_or(Path::new("/"))
    }
}

fn flatten(prefix: &str, table: toml::Table, out: &mut Vec<(String, toml::Value)>) {
    for (k, v) in table {
        // `"timeout.call" = …` is one key with a dot in it, not a setting
        let k = if k.contains('.') { format!("{k:?}") } else { k };
        let name = if prefix.is_empty() {
            k
        } else {
            format!("{prefix}.{k}")
        };
        match v {
            toml::Value::Table(t) => flatten(&name, t, out),
            v => out.push((name, v)),
        }
    }
}
