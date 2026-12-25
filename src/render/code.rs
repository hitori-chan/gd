//! Code and memory: C, disassembly, hex dumps, `gd addr`.

use serde_json::Value as Json;

use super::text::{display, escape_controls, printable};

/// Render decompiled C: each item's `code` without its blank edges, under
/// a `// name @ entry` line when it has them, one blank line between
/// items; `error` items render as a comment.
pub(super) fn render_c(rows: &[Json]) -> String {
    let mut out = String::new();
    for r in rows {
        if !out.is_empty() {
            out.push('\n');
        }
        if let Json::Object(map) = r {
            let name = map.get("name").and_then(Json::as_str);
            if let Some(err) = map.get("error").and_then(|e| e.as_str()) {
                match name {
                    Some(n) => out.push_str(&format!("// {n}: error: {err}\n")),
                    None => out.push_str(&format!("// error: {err}\n")),
                }
                continue;
            }
            if let Some(code) = map.get("code").and_then(|c| c.as_str()) {
                if let (Some(name), Some(addr)) = (name, map.get("address").and_then(Json::as_str))
                {
                    out.push_str(&format!("// {name} @ {addr}\n"));
                }
                out.push_str(code.trim_matches('\n'));
                out.push('\n');
            } else {
                out.push_str(&serde_json::to_string_pretty(r).unwrap_or_default());
                out.push('\n');
            }
        } else {
            out.push_str(&serde_json::to_string_pretty(r).unwrap_or_default());
            out.push('\n');
        }
    }
    printable(&out).into_owned()
}

/// Render disassembly: a `label:` line where a symbol starts, then
/// `address  bytes  mnemonic operands  ; what the operands don't show`;
/// `>` marks the address `dis -C` was asked about.
pub(super) fn render_asm(rows: &[Json]) -> String {
    use std::fmt::Write;
    let mut out = String::new();
    // As wide as the longest encoding here (x86: up to 30 hex digits).
    let bw = rows
        .iter()
        .filter_map(|r| r.get("bytes").and_then(Json::as_str))
        .map(|b| b.chars().count())
        .max()
        .unwrap_or(0);
    let marks = rows.iter().any(|r| r.get("at").is_some());
    for r in rows {
        let Some(mnemonic) = r.get("mnemonic").and_then(Json::as_str) else {
            out.push_str(&serde_json::to_string_pretty(r).unwrap_or_default());
            out.push('\n');
            continue;
        };
        let field = |k: &str| r.get(k).and_then(Json::as_str).unwrap_or("");
        if let Some(label) = r.get("label").and_then(Json::as_str) {
            let _ = writeln!(out, "{}:", escape_controls(label.to_string()));
        }
        let ops = r
            .get("operands")
            .and_then(Json::as_array)
            .map(|ops| ops.iter().map(display).collect::<Vec<_>>().join(", "))
            .unwrap_or_default();
        let mut notes: Vec<String> = r
            .get("refs")
            .and_then(Json::as_array)
            .map(|refs| {
                refs.iter()
                    .filter_map(|x| x.get("name").and_then(Json::as_str))
                    // Names the operands already show add nothing.
                    .filter(|n| !ops.contains(n))
                    .map(str::to_string)
                    .collect()
            })
            .unwrap_or_default();
        if let Some(c) = r.get("comment").and_then(Json::as_str) {
            notes.push(c.to_string());
        }
        if let Some(x) = r.get("relocation").and_then(Json::as_str) {
            notes.push(format!("not applied: {x}"));
        }
        let tail = if notes.is_empty() {
            String::new()
        } else {
            // a long name or comment, clipped: the text is for reading (-o json has it whole)
            let t = escape_controls(notes.join(", "));
            if t.chars().count() > 120 {
                format!("  ; {}…", t.chars().take(119).collect::<String>())
            } else {
                format!("  ; {t}")
            }
        };
        let mark = if !marks {
            ""
        } else if r.get("at").is_some() {
            "> "
        } else {
            "  "
        };
        let body = format!("{mnemonic:<7} {ops}");
        let _ = writeln!(
            out,
            "{mark}{}  {:<bw$}  {}{tail}",
            field("address"),
            field("bytes"),
            body.trim_end()
        );
    }
    out
}

/// Classic hexdump of a `memory_read` reply (`address`, `hex`): 16 bytes
/// per line, `address  hex bytes  |ascii|`.
#[must_use]
pub fn render_hexdump(d: &Json) -> String {
    use std::fmt::Write;
    let hex = d.get("hex").and_then(Json::as_str).unwrap_or("");
    let bytes: Vec<u8> = (0..hex.len() / 2)
        .filter_map(|i| u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).ok())
        .collect();
    let addr = d.get("address").and_then(Json::as_str).unwrap_or("0");
    // Keep the address column as wide as the bridge prints it.
    let (prefix, digits) = match addr.rsplit_once(':') {
        Some((space, off)) => (format!("{space}:"), off),
        None => (String::new(), addr),
    };
    let width = digits.len().max(8);
    let base = u64::from_str_radix(digits, 16).unwrap_or(0);
    let mut out = String::new();
    for (i, line) in bytes.chunks(16).enumerate() {
        let mut hexcol = String::with_capacity(49);
        for (j, b) in line.iter().enumerate() {
            let _ = write!(hexcol, "{b:02x} ");
            if j == 7 {
                hexcol.push(' ');
            }
        }
        let ascii: String = line
            .iter()
            .map(|&b| {
                if (0x20..0x7f).contains(&b) {
                    b as char
                } else {
                    '.'
                }
            })
            .collect();
        let _ = writeln!(
            out,
            "{prefix}{:0width$x}  {hexcol:<49} |{ascii}|",
            base.wrapping_add(16 * i as u64)
        );
    }
    out
}

/// `gd addr` on a terminal: per address a header (`address  loc`) and the
/// facts that apply, one per line.
#[must_use]
pub fn render_addr(rows: &[Json]) -> String {
    use std::fmt::Write;
    let s = |r: &Json, k: &str| r.get(k).and_then(Json::as_str).map(str::to_string);
    let n = |r: &Json, k: &str| r.get(k).and_then(Json::as_u64);
    let mut out = String::new();
    for (i, r) in rows.iter().enumerate() {
        if i > 0 {
            out.push('\n');
        }
        if let Some(err) = s(r, "error") {
            let said = format!("{}: error: {err}", s(r, "input").unwrap_or_default());
            let _ = writeln!(out, "{}", escape_controls(said));
            continue;
        }
        let addr = s(r, "address").unwrap_or_default();
        let loc = match (s(r, "loc"), s(r, "block")) {
            (None, None) => "(not in memory)".into(),
            (loc, _) => loc.unwrap_or_default(),
        };
        let _ = writeln!(out, "{addr}  {}", escape_controls(loc.clone()));
        let mut line = |k: &str, v: String| {
            let _ = writeln!(out, "  {k:<9}{}", escape_controls(v));
        };
        if let Some(b) = s(r, "block") {
            let mut v = format!("{b}+{}", s(r, "block_offset").unwrap_or_default());
            if let Some(p) = s(r, "perms") {
                v.push_str(&format!("  {p}"));
            }
            if let Some(fo) = s(r, "file_offset") {
                v.push_str(&format!("  file {fo}"));
            }
            line("block", v);
        }
        if let Some(f) = s(r, "function") {
            line(
                "function",
                match s(r, "function_offset").as_deref() {
                    None | Some("0x0") => f,
                    Some(off) => format!("{f}+{off}"),
                },
            );
        }
        if let Some(c) = s(r, "code") {
            line(
                "code",
                match s(r, "code_address") {
                    Some(at) => format!("{c}  (instruction at {at})"),
                    None => c,
                },
            );
        }
        if let Some(ty) = s(r, "data") {
            let mut v = ty;
            if let Some(p) = s(r, "data_path") {
                v.push_str(&format!(" {p}"));
            }
            v.push_str(&format!(" @ {}", s(r, "data_address").unwrap_or_default()));
            if let Some(val) = s(r, "value") {
                v.push_str(&format!(" = {val}"));
            }
            if let Some(t) = s(r, "target") {
                v.push_str(&format!(" -> {t}"));
            }
            if let Some(b) = s(r, "bytes") {
                v.push_str(&format!("  [{b}]"));
            }
            line("data", v);
        } else if let Some(p) = s(r, "points_to") {
            line(
                "points",
                format!("{p} -> {}", s(r, "target").unwrap_or_default()),
            );
        }
        if let Some(sym) = s(r, "symbol").filter(|x| *x != loc) {
            line("symbol", sym);
        }
        if let Some(labels) = r.get("labels").and_then(Json::as_array) {
            let all: Vec<String> = labels.iter().map(display).collect();
            line("labels", all.join(", "));
        }
        if let Some(refs) = n(r, "refs_to").filter(|&c| c > 0) {
            line("refs_to", refs.to_string());
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use crate::render::{Format, render};
    use serde_json::json;

    #[test]
    fn c_format_with_headers() {
        let rows = vec![
            json!({"name": "main", "address": "00401000", "code": "int main() {\n  return 0;\n}\n"}),
            json!({"error": "decompile failed"}),
            json!({"name": "f", "address": "00401010", "code": "/* \x1b]0;x\x07 */"}),
        ];
        let out = render(&rows, Format::C).unwrap();
        assert!(out.ends_with("/* \\x1b]0;x\\x07 */\n"), "{out}");
        assert!(out.starts_with("// main @ 00401000\nint main()"));
        assert!(out.contains("// error: decompile failed"));
    }

    #[test]
    fn an_addresss_error_drives_no_terminal() {
        let row = json!({"input": "\x1b[2J", "error": "no \u{9b}2J"});
        let out = super::render_addr(&[row]);
        assert_eq!(out, "\\x1b[2J: error: no \\x9b2J\n");
    }

    #[test]
    fn asm_format_columns() {
        let rows = vec![json!({
            "address": "00401010", "bytes": "897dfc", "mnemonic": "MOV",
            "operands": ["dword ptr [RBP + -0x4]", "EDI"],
            "refs": [{"to": "00404010", "name": "g_counter"}]
        })];
        let out = render(&rows, Format::Asm).unwrap();
        assert!(out.contains("MOV     dword ptr [RBP + -0x4], EDI"), "{out}");
        assert!(out.contains("; g_counter"), "{out}");
    }

    #[test]
    fn asm_labels_comments_and_marks() {
        let rows = vec![
            json!({"address": "00401000", "label": "main", "bytes": "55", "mnemonic": "push", "operands": ["rbp"]}),
            json!({"address": "00401001", "bytes": "c3", "mnemonic": "retn", "operands": [], "comment": "done", "at": true}),
        ];
        let out = render(&rows, Format::Asm).unwrap();
        assert_eq!(
            out, "main:\n  00401000  55  push    rbp\n> 00401001  c3  retn  ; done\n",
            "{out}"
        );
        // a long comment, clipped in the text
        let long = vec![
            json!({"address": "00401000", "bytes": "c3", "mnemonic": "retn", "operands": [], "comment": "x".repeat(300)}),
        ];
        let line = render(&long, Format::Asm).unwrap();
        let tail = line.split("; ").nth(1).unwrap().trim_end();
        assert!(tail.chars().count() == 120 && tail.ends_with('…'), "{line}");
    }
}
