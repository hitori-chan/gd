//! The settings there are: each one's name, kind and default.

use crate::error::{Error, Result};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Path,
    Text,
    /// Non-negative integer.
    Number,
    /// An output format, or `auto`.
    Format,
}

pub struct Key {
    pub name: &'static str,
    pub kind: Kind,
    /// Built-in default ("" = none).
    pub default: &'static str,
    pub doc: &'static str,
}

const fn key(name: &'static str, kind: Kind, default: &'static str, doc: &'static str) -> Key {
    Key {
        name,
        kind,
        default,
        doc,
    }
}

pub const KEYS: &[Key] = &[
    key("install_dir", Kind::Path, "", "Ghidra install dir"),
    key(
        "projects_dir",
        Kind::Path,
        "",
        "dir holding Ghidra projects",
    ),
    key(
        "project",
        Kind::Text,
        "",
        "project name, or path (a .gpr works)",
    ),
    key(
        "scripts_dir",
        Kind::Path,
        "~/ghidra_scripts",
        "user scripts",
    ),
    key("format", Kind::Format, "auto", "output format"),
    key(
        "limit",
        Kind::Number,
        "100",
        "rows per list without --limit (0 = all); unset, a pipe gets all",
    ),
    key(
        "timeout.launch",
        Kind::Number,
        "240",
        "bridge start, secs (0 = none)",
    ),
    key(
        "timeout.read",
        Kind::Number,
        "300",
        "reply wait, secs (0 = none)",
    ),
    key(
        "timeout.shutdown",
        Kind::Number,
        "60",
        "stop grace, secs (0 = none)",
    ),
    key(
        "timeout.connect",
        Kind::Number,
        "60",
        "reconnect to a bridge, secs",
    ),
    key(
        "timeout.decompile",
        Kind::Number,
        "0",
        "per function, secs (0 = none)",
    ),
];

/// The key named `name`.
pub fn spec(name: &str) -> Result<&'static Key> {
    let key = KEYS.iter().find(|k| k.name == name);
    key.ok_or_else(|| Error::Config(unknown(name)))
}

pub(super) fn unknown(name: &str) -> String {
    let names: Vec<&str> = KEYS.iter().map(|k| k.name).collect();
    format!("unknown key {name} (keys: {})", names.join(", "))
}

/// `install_dir` → `GHIDRA_INSTALL_DIR`, `timeout.read` →
/// `GHIDRA_TIMEOUT_READ`.
#[must_use]
pub fn env_name(key: &str) -> String {
    format!("GHIDRA_{}", key.to_ascii_uppercase().replace('.', "_"))
}

/// Parse a command-line or env string as a value of `kind`.
pub(super) fn parse_value(kind: Kind, raw: &str) -> std::result::Result<toml::Value, String> {
    match kind {
        Kind::Path | Kind::Text => Ok(toml::Value::String(raw.to_string())),
        Kind::Number => raw
            .trim()
            .parse::<u32>()
            .map(|n| toml::Value::Integer(i64::from(n)))
            .map_err(|_| format!("expected a number, got {raw:?}")),
        Kind::Format => {
            let name = raw.trim().to_ascii_lowercase();
            if name != "auto" {
                crate::render::Format::parse(&name).map_err(|e| e.to_string())?;
            }
            Ok(toml::Value::String(name))
        }
    }
}

/// Why a file's `v` is not of `kind`.
pub(super) fn check_kind(kind: Kind, v: &toml::Value) -> std::result::Result<(), String> {
    match (kind, v) {
        (Kind::Path | Kind::Text, toml::Value::String(_)) => Ok(()),
        (Kind::Format, toml::Value::String(s)) => parse_value(kind, s).map(|_| ()),
        (Kind::Number, toml::Value::Integer(n)) if u32::try_from(*n).is_ok() => Ok(()),
        (Kind::Number, _) => Err("expected a number".into()),
        _ => Err("expected a string".into()),
    }
}

pub(super) fn display_value(v: &toml::Value) -> String {
    match v {
        toml::Value::String(s) => s.clone(),
        other => other.to_string(),
    }
}
