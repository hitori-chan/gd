//! References, addresses, classes, memory, symbols, strings, types.

use serde_json::{Value as Json, json};

use crate::app::{App, Session};
use crate::cli::{ClassCmd, Commands, MemCmd, QueryOpts, StrCmd, SymCmd, TypeCmd, XrefCmd};
use crate::cmds::{
    list, mutation_output, object, object_fields, reply, rows_of, sym_copy::sym_copy,
};
use crate::error::{Code, Error};
use crate::render::Format;
use anyhow::Result;

pub fn xref(app: &App, s: &mut Session, cmd: &XrefCmd, full: &Commands) -> Result<String> {
    let (cmd, args) = match cmd {
        XrefCmd::To {
            target,
            in_: Some(other),
            all,
            ..
        } => return xref_in(app, s, target, other, *all, full),
        XrefCmd::To { target, all, .. } => (
            "xrefs_to",
            json!({"target": target, "all": all, "timeout_secs": app.each_timeout()}),
        ),
        XrefCmd::From { target, .. } => ("xrefs_from", json!({ "target": target })),
    };
    let data = s.client.call(cmd, args)?;
    reply(app, full, data, app.output_format(None))
}

/// `xref to ADDR --in OTHER`: the references another image makes to what is
/// at ADDR here: a kext's calls of a kernel function.
fn xref_in(
    app: &App,
    s: &mut Session,
    target: &str,
    other: &str,
    all: bool,
    full: &Commands,
) -> Result<String> {
    let d = s.client.call("addr_info", json!({ "targets": [target] }))?;
    let row = rows_of(d).into_iter().next().unwrap_or_default();
    let Some(at) = row.get("address").and_then(Json::as_str) else {
        let why = row.get("error").and_then(Json::as_str);
        return Err(Error::Usage(why.unwrap_or("--in takes an address or a name").into()).into());
    };
    let ask = json!({"target": at, "all": all, "timeout_secs": app.each_timeout()});
    let (side, d) = crate::cmds::on_other(app, s, Some(other), |o| {
        Ok(o.client.call("xrefs_to", ask)?)
    })?;
    if rows_of(d.clone()).is_empty() {
        crate::cmds::note(app, &format!("{side} doesn't use {at}"));
    }
    reply(app, full, d, app.output_format(None))
}

/// `gd addr`: a block of `key value` lines per address on a terminal;
/// rows in a pipe, or with any list option.
pub fn addr(
    app: &App,
    s: &mut Session,
    targets: &[String],
    q: &QueryOpts,
    full: &Commands,
) -> Result<String> {
    let d = s.client.call("addr_info", json!({ "targets": targets }))?;
    match app.output_format(None) {
        Format::Table if !q.any() => Ok(crate::render::render_addr(&rows_of(d))),
        fmt => reply(app, full, d, fmt),
    }
}

pub fn class(app: &App, s: &mut Session, cmd: &ClassCmd, full: &Commands) -> Result<String> {
    match cmd {
        ClassCmd::Ls { .. } => list(app, s, full, "classes", serde_json::Map::new()),
        ClassCmd::Fields { class, .. } => {
            let d = s.client.call(
                "class_fields",
                json!({"class": class, "timeout_secs": app.each_timeout()}),
            )?;
            reply(app, full, d, app.output_format(None))
        }
        ClassCmd::External { .. } => list(app, s, full, "external_methods", serde_json::Map::new()),
        ClassCmd::Slots { class, .. } => {
            let d = s.client.call("class_slots", json!({ "class": class }))?;
            reply(app, full, d, app.output_format(None))
        }
        // The class's row, and the classes deriving from it.
        ClassCmd::Get { class, fields } => {
            let mut all = rows_of(s.client.call("classes", json!({ "limit": 0 }))?);
            let name = |r: &Json| r.get("class").and_then(Json::as_str).map(str::to_string);
            let Some(at) = all.iter().position(|r| name(r).as_deref() == Some(class)) else {
                let want = class.to_lowercase();
                let close: Vec<String> = all
                    .iter()
                    .filter_map(name)
                    .filter(|n| n.to_lowercase().contains(&want))
                    .take(5)
                    .collect();
                let tip = if close.is_empty() {
                    "`gd class ls PATTERN` lists them".to_string()
                } else {
                    format!("did you mean {}?", close.join(", "))
                };
                return Err(
                    Error::hinted(Code::NotFound, format!("no class {class}"), [tip]).into(),
                );
            };
            // two files' own, in their anonymous namespaces
            let same = all.iter().filter(|r| name(r).as_deref() == Some(class));
            let same = same.count();
            let mut row = all[at].take();
            if same > 1 {
                let table = row.get("vtable").and_then(Json::as_str).unwrap_or("?");
                crate::notes::note(
                    app.cli.quiet,
                    &format!(
                        "{same} classes have the name {class}: this one's vtable is at {table}; \
                         `gd class ls` has them all"
                    ),
                );
            }
            let derived: Vec<String> = all
                .iter()
                .filter(|r| {
                    r.get("bases")
                        .and_then(Json::as_array)
                        .is_some_and(|b| b.iter().any(|x| x.as_str() == Some(class)))
                })
                .filter_map(name)
                .collect();
            if !derived.is_empty() {
                row["derived"] = json!(derived);
            }
            object_fields(app, &row, fields.as_deref())
        }
    }
}

pub fn mem(app: &App, s: &mut Session, cmd: &MemCmd, full: &Commands) -> Result<String> {
    match cmd {
        MemCmd::Map { .. } => {
            let data = s.client.call("memory_map", Json::Null)?;
            reply(app, full, data, app.output_format(None))
        }
        MemCmd::Data { expand, .. } => {
            let extra = json!({ "expand": expand });
            list(
                app,
                s,
                full,
                "defined_data",
                extra.as_object().cloned().unwrap_or_default(),
            )
        }
        MemCmd::Read {
            address,
            size,
            as_,
            num,
            in_,
            file_bytes,
            file_offset,
            ..
        } => {
            // the bridge takes an offset as a number
            let (address, offset) = if *file_offset {
                let n = crate::cli::size(address)
                    .map_err(|_| Error::Usage("--file-offset: ADDR is 0x40, or 64".into()))?;
                (None, Some(n))
            } else {
                (Some(address), None)
            };
            let size = size.or(if as_.is_some() { None } else { Some(64) });
            let mut d = s.client.call(
                "memory_read",
                json!({"address": address, "file_offset": offset, "file_bytes": file_bytes,
                       "size": size, "as": as_, "count": num}),
            )?;
            if as_.is_none() {
                return match app.output_format(None) {
                    Format::Table | Format::Compact => Ok(crate::render::render_hexdump(&d)),
                    _ => object(app, &d),
                };
            }
            if let Some(spec) = in_ {
                resolve_elsewhere(app, s, &mut d, spec)?;
            }
            reply(app, full, d, app.output_format(None))
        }
    }
}

/// Name the pointers that leave this program by asking the other side to
/// describe their addresses: `other!name+0xoff`, in a record's column or as
/// a value's `target`.
fn resolve_elsewhere(app: &App, s: &mut Session, d: &mut Json, spec: &str) -> Result<()> {
    // the fields that are pointers; `--as ptr` has only those
    let pointers: Option<Vec<String>> = d.get("pointers").and_then(Json::as_array).map(|a| {
        a.iter()
            .filter_map(Json::as_str)
            .map(str::to_string)
            .collect()
    });
    let Some(rows) = d.get_mut("rows").and_then(Json::as_array_mut) else {
        return Ok(());
    };
    let wanted: Vec<String> = {
        let mut all: Vec<String> = Vec::new();
        for r in rows.iter() {
            all.extend(unnamed(r, pointers.as_deref()).into_iter().map(|(_, a)| a));
        }
        all.sort_unstable();
        all.dedup();
        all
    };
    if wanted.is_empty() {
        return Ok(());
    }
    let (side, info) = crate::cmds::on_other(app, s, Some(spec), |o| {
        Ok(o.client.call("addr_info", json!({ "targets": wanted }))?)
    })?;
    let names: std::collections::HashMap<String, String> = wanted
        .iter()
        .zip(rows_of(info))
        .filter_map(|(v, r)| {
            let loc = r.get("loc").and_then(Json::as_str)?;
            Some((v.clone(), format!("{side}!{loc}")))
        })
        .collect();
    for r in rows.iter_mut() {
        for (column, at) in unnamed(r, pointers.as_deref()) {
            if let Some(n) = names.get(&at) {
                r[column.as_str()] = Json::String(n.clone());
            }
        }
    }
    Ok(())
}

/// A row's pointers into no place of this program: the column its name goes
/// in, and the address. `pointers`: the fields that are ones (None: every
/// row's `value` is).
fn unnamed(row: &Json, pointers: Option<&[String]>) -> Vec<(String, String)> {
    let address = |column: &str| {
        row.get(column)
            .and_then(Json::as_str)
            .filter(|v| v.len() >= 8 && v.chars().all(|c| c.is_ascii_hexdigit()))
            .filter(|v| v.chars().any(|c| c != '0'))
            .map(str::to_string)
    };
    if row.get("index").is_some() {
        return pointers
            .unwrap_or_default()
            .iter()
            .filter_map(|c| address(c).map(|a| (c.clone(), a)))
            .collect();
    }
    let field = row.get("field").and_then(Json::as_str).unwrap_or("");
    let is_one = pointers.is_none_or(|p| p.iter().any(|x| x == field));
    if !is_one || row.get("target").is_some() {
        return Vec::new();
    }
    address("value")
        .map(|a| ("target".to_string(), a))
        .into_iter()
        .collect()
}

pub fn sym(app: &App, s: &mut Session, cmd: &SymCmd, full: &Commands) -> Result<String> {
    let fmt = app.output_format(None);
    match cmd {
        SymCmd::Ls { all, .. } => {
            let args = serde_json::Map::from_iter([("all".into(), json!(all))]);
            list(app, s, full, "symbols", args)
        }
        SymCmd::Rename { target, name } => {
            let d = s
                .client
                .call("symbol_rename", json!({"target": target, "new_name": name}))?;
            let at = d.get("address").and_then(Json::as_str).unwrap_or(target);
            let text = match d.get("old").and_then(Json::as_str) {
                Some(old) => format!("renamed {old} to {name} at {at}"),
                None => format!("named {at} {name}"),
            };
            mutation_output(fmt, &d, &text)
        }
        SymCmd::Rm { target } => {
            let d = s
                .client
                .call("symbol_delete", json!({ "target": target }))?;
            let what = d.get("deleted").and_then(Json::as_str).unwrap_or(target);
            mutation_output(fmt, &d, &format!("removed {what}"))
        }
        SymCmd::Copy { other } => sym_copy(app, s, other),
    }
}

pub fn str_(app: &App, s: &mut Session, cmd: &StrCmd, full: &Commands) -> Result<String> {
    let StrCmd::Ls { all, refs, .. } = cmd;
    let extra = json!({ "all": all, "refs": refs });
    list(
        app,
        s,
        full,
        "strings",
        extra.as_object().cloned().unwrap_or_default(),
    )
}

pub fn type_(app: &App, s: &mut Session, cmd: &TypeCmd, full: &Commands) -> Result<String> {
    let fmt = app.output_format(None);
    match cmd {
        TypeCmd::Ls { all, .. } => {
            let extra = json!({ "all": all });
            list(
                app,
                s,
                full,
                "types",
                extra.as_object().cloned().unwrap_or_default(),
            )
        }
        TypeCmd::Get { names } => {
            let mut got = Vec::new();
            for n in names {
                got.push(s.client.call("type_get", json!({ "name": n }))?);
            }
            if !fmt.is_human() {
                return match got.as_slice() {
                    [one] => object(app, one),
                    _ => crate::cmds::rows(app, full, got, fmt),
                };
            }
            let c: Vec<&str> = got
                .iter()
                .filter_map(|t| t.get("c").and_then(Json::as_str))
                .collect();
            Ok(crate::render::printable(&c.join("\n\n")).into_owned() + "\n")
        }
        TypeCmd::Create { definition, file } => {
            let c = match (definition.as_deref(), file) {
                (Some(d), _) if d != "-" => d.to_string(),
                (_, Some(f)) => crate::cmds::input_text(Some(f), "type create -F")?,
                _ => crate::cmds::input_text(None, "type create reads C from stdin")?,
            };
            let d = s.client.call("type_create", json!({ "definition": c }))?;
            // `/name` is a type of the root category: its name says it
            let short = |p: &str| -> String {
                p.strip_prefix('/')
                    .filter(|n| !n.contains('/'))
                    .unwrap_or(p)
                    .to_string()
            };
            let made = match d.get("created") {
                Some(Json::Array(a)) => {
                    let some: Vec<_> = a
                        .iter()
                        .filter_map(Json::as_str)
                        .take(8)
                        .map(short)
                        .collect();
                    let more = if a.len() > some.len() { ", …" } else { "" };
                    format!("{} types: {}{more}", a.len(), some.join(", "))
                }
                Some(Json::String(n)) => short(n),
                _ => "?".into(),
            };
            mutation_output(fmt, &d, &format!("created {made}"))
        }
        TypeCmd::Rm { names } => {
            let mut gone = Vec::new();
            for n in names {
                s.client.call("type_delete", json!({ "name": n }))?;
                gone.push(n.as_str());
            }
            let d = json!({ "deleted": gone });
            mutation_output(fmt, &d, &format!("deleted {}", gone.join(", ")))
        }
        TypeCmd::Field {
            ty,
            offset,
            name,
            field_type,
            rm,
        } => {
            let d = s.client.call(
                "type_field",
                json!({"type": ty, "offset": offset, "name": name, "field_type": field_type, "rm": rm}),
            )?;
            let at = d.get("offset").and_then(Json::as_str).unwrap_or("?");
            let text = if *rm {
                let was = d
                    .get("removed")
                    .and_then(Json::as_str)
                    .unwrap_or("the member");
                format!("removed {was} at {ty}+{at}")
            } else {
                let mt = d.get("member_type").and_then(Json::as_str).unwrap_or("?");
                format!("{ty}+{at}: {mt} {}", name.as_deref().unwrap_or("?"))
            };
            mutation_output(fmt, &d, &text)
        }
        // A prototype goes on the function; anything else is data there.
        TypeCmd::Apply { address, ty } => {
            if ty.contains('(') {
                let d = s.client.call(
                    "function_set_signature",
                    json!({"target": address, "signature": ty}),
                )?;
                let sig = d.get("signature").and_then(Json::as_str).unwrap_or(ty);
                return mutation_output(fmt, &d, sig);
            }
            let d = s
                .client
                .call("type_apply", json!({"address": address, "type": ty}))?;
            let at = d.get("address").and_then(Json::as_str).unwrap_or(address);
            mutation_output(fmt, &d, &format!("{ty} at {at}"))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pointers_to_name_elsewhere() {
        let p = |r: Json, fields: Option<&[&str]>| {
            let fields: Option<Vec<String>> =
                fields.map(|f| f.iter().map(ToString::to_string).collect());
            unnamed(&r, fields.as_deref())
                .into_iter()
                .map(|(c, a)| format!("{c}={a}"))
                .collect::<Vec<_>>()
                .join(" ")
        };
        let at = "fffffe0007004000";
        assert_eq!(p(json!({"value": at}), None), format!("target={at}"));
        assert_eq!(p(json!({"value": at, "target": "main"}), None), "");
        assert_eq!(p(json!({"value": "0000000000000000"}), None), "");
        // one value's fields: the pointers alone
        assert_eq!(
            p(json!({"field": "fn", "value": at}), Some(&["fn"])),
            format!("target={at}")
        );
        assert_eq!(p(json!({"field": "n", "value": "0x10"}), Some(&["fn"])), "");
        // a record's columns
        assert_eq!(
            p(
                json!({"index": 0, "address": at, "op.fn": at, "op.name": "read", "id": "cafecafe"}),
                Some(&["op.fn", "op.name"])
            ),
            format!("op.fn={at}")
        );
    }
}
