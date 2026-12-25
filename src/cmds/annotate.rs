//! Annotation: local variables, comments, tags, patches, undo.

use serde_json::{Value as Json, json};

use crate::app::{App, Session};
use crate::cli::{CmtCmd, Commands, LvarCmd, PatchCmd, TagCmd};
use crate::cmds::{list, mutation_output, reply};
use anyhow::Result;

pub fn lvar(app: &App, s: &mut Session, cmd: &LvarCmd, full: &Commands) -> Result<String> {
    let fmt = app.output_format(None);
    match cmd {
        LvarCmd::Ls { target, .. } => {
            let d = s.client.call(
                "variables",
                json!({"target": target, "timeout_secs": app.decompile_timeout()}),
            )?;
            reply(app, full, d, fmt)
        }
        LvarCmd::Rename { target, var, name } => {
            let d = s.client.call(
                "var_rename",
                json!({"target": target, "var": var, "name": name, "timeout_secs": app.decompile_timeout()}),
            )?;
            let was = d.get("var").and_then(Json::as_str).unwrap_or(var);
            mutation_output(fmt, &d, &format!("renamed {was} to {name} in {target}"))
        }
        LvarCmd::Retype { target, var, ty } => {
            let d = s.client.call(
                "var_retype",
                json!({"target": target, "var": var, "type": ty, "timeout_secs": app.decompile_timeout()}),
            )?;
            let t = d.get("type").and_then(Json::as_str).unwrap_or(ty);
            mutation_output(fmt, &d, &format!("{var} in {target} is {t}"))
        }
        LvarCmd::Cmt { target, var, text } => {
            let d = s.client.call(
                "var_comment",
                json!({"target": target, "var": var, "text": text, "timeout_secs": app.decompile_timeout()}),
            )?;
            let name = d.get("var").and_then(Json::as_str).unwrap_or(var);
            let what = if text.is_empty() {
                "no comment"
            } else {
                "comment"
            };
            mutation_output(fmt, &d, &format!("{what} on {name} in {target}"))
        }
    }
}

pub fn cmt(app: &App, s: &mut Session, cmd: &CmtCmd, full: &Commands) -> Result<String> {
    let fmt = app.output_format(None);
    match cmd {
        CmtCmd::Ls { all, .. } => {
            let extra = json!({ "all": all });
            list(
                app,
                s,
                full,
                "comments",
                extra.as_object().cloned().unwrap_or_default(),
            )
        }
        CmtCmd::Set {
            address,
            text,
            kind,
        } => {
            let d = s.client.call(
                "comment_set",
                json!({"address": address, "text": text, "kind": kind}),
            )?;
            let k = d.get("kind").and_then(Json::as_str).unwrap_or("line");
            mutation_output(
                fmt,
                &d,
                &format!("{k} comment at {}", resolved(&d, address)),
            )
        }
        CmtCmd::Rm { address, kind } => {
            let d = s
                .client
                .call("comment_delete", json!({"address": address, "kind": kind}))?;
            let removed: Vec<&str> = d
                .get("removed")
                .and_then(Json::as_array)
                .into_iter()
                .flatten()
                .filter_map(Json::as_str)
                .collect();
            let at = resolved(&d, address);
            let text = if removed.is_empty() {
                format!("no comment at {at}")
            } else {
                format!("removed the {} comment at {at}", removed.join(", "))
            };
            mutation_output(fmt, &d, &text)
        }
    }
}

pub fn tag(app: &App, s: &mut Session, cmd: &TagCmd, full: &Commands) -> Result<String> {
    let fmt = app.output_format(None);
    match cmd {
        TagCmd::Ls { tag, .. } => {
            let extra = json!({ "tag": tag });
            list(
                app,
                s,
                full,
                "tags",
                extra.as_object().cloned().unwrap_or_default(),
            )
        }
        TagCmd::Add { target, tags } => {
            let d = s
                .client
                .call("tag_add", json!({"target": target, "tags": tags}))?;
            let f = d.get("loc").and_then(Json::as_str).unwrap_or(target);
            mutation_output(fmt, &d, &format!("tagged {f}: {}", tags.join(", ")))
        }
        TagCmd::Rm { target, tags } => {
            let d = s
                .client
                .call("tag_remove", json!({"target": target, "tags": tags}))?;
            let gone: Vec<&str> = d
                .get("removed")
                .and_then(Json::as_array)
                .into_iter()
                .flatten()
                .filter_map(Json::as_str)
                .collect();
            let f = d.get("loc").and_then(Json::as_str).unwrap_or(target);
            let text = if gone.is_empty() {
                format!("{f} has none of those tags")
            } else {
                format!("untagged {f}: {}", gone.join(", "))
            };
            mutation_output(fmt, &d, &text)
        }
    }
}

pub fn patch(app: &App, s: &mut Session, cmd: &PatchCmd, full: &Commands) -> Result<String> {
    let fmt = app.output_format(None);
    match cmd {
        PatchCmd::Bytes { address, hex } => {
            let d = s
                .client
                .call("patch_bytes", json!({"address": address, "bytes": hex}))?;
            let n = d.get("written").and_then(Json::as_u64).unwrap_or(0);
            mutation_output(
                fmt,
                &d,
                &format!("patched {} at {}", bytes(n), resolved(&d, address)),
            )
        }
        PatchCmd::Nop { address, num } => {
            let d = s
                .client
                .call("patch_nop", json!({"address": address, "count": num}))?;
            let n = d
                .get("nopped")
                .and_then(Json::as_u64)
                .unwrap_or(*num as u64);
            let s = if n == 1 { "" } else { "s" };
            mutation_output(
                fmt,
                &d,
                &format!("NOPed {n} instruction{s} at {}", resolved(&d, address)),
            )
        }
        PatchCmd::Asm { address, asm } => {
            let d = s
                .client
                .call("patch_asm", json!({"address": address, "asm": asm}))?;
            let bytes = d.get("bytes").and_then(Json::as_str).unwrap_or("");
            mutation_output(
                fmt,
                &d,
                &format!("assembled at {}: {bytes}", resolved(&d, address)),
            )
        }
        PatchCmd::Ls { .. } => list(app, s, full, "patches", serde_json::Map::new()),
        PatchCmd::Rm { address, len } => {
            let d = s
                .client
                .call("patch_revert", json!({"address": address, "len": len}))?;
            let n = d.get("reverted").and_then(Json::as_u64).unwrap_or(0);
            mutation_output(
                fmt,
                &d,
                &format!("reverted {} at {}", bytes(n), resolved(&d, address)),
            )
        }
        PatchCmd::Export { file, force } => {
            let d = s.client.call(
                "patch_export",
                json!({ "output": crate::cmds::abs_path(&file.to_string_lossy()), "force": force }),
            )?;
            let n = d.get("patches").and_then(Json::as_u64).unwrap_or(0);
            let size = d.get("size").and_then(Json::as_u64).unwrap_or(0);
            let path = d.get("path").and_then(Json::as_str).unwrap_or("?");
            let s = if n == 1 { "" } else { "es" };
            mutation_output(
                fmt,
                &d,
                &format!("wrote {path} ({}, {n} patch{s})", bytes(size)),
            )
        }
    }
}

pub fn undo(
    app: &App,
    s: &mut Session,
    n: usize,
    redo: bool,
    list: bool,
    full: &Commands,
) -> Result<String> {
    let d = s
        .client
        .call("undo", json!({"n": n, "redo": redo, "list": list}))?;
    let fmt = app.output_format(None);
    if list {
        return reply(app, full, d, fmt);
    }
    let (key, verb) = if redo {
        ("redone", "redid")
    } else {
        ("undone", "undid")
    };
    let done: Vec<&str> = d
        .get(key)
        .and_then(Json::as_array)
        .into_iter()
        .flatten()
        .filter_map(Json::as_str)
        .collect();
    mutation_output(fmt, &d, &format!("{verb}: {}", done.join("; ")))
}

/// `1 byte`, `16 bytes`.
fn bytes(n: u64) -> String {
    if n == 1 {
        "1 byte".into()
    } else {
        format!("{n} bytes")
    }
}

/// The address the bridge resolved `target` to (names, `name+0x10`).
fn resolved<'a>(d: &'a Json, target: &'a str) -> &'a str {
    d.get("address").and_then(Json::as_str).unwrap_or(target)
}
