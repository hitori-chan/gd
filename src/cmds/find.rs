//! Search (find) and call-graph commands.

use std::time::Duration;

use serde_json::{Value as Json, json};

use crate::app::{App, Session};
use crate::cli::{CgCmd, Commands, FindCmd};
use crate::cmds::{finish, list, list_with, note, object, print, reply};
use crate::error::{Code, Error};
use crate::pattern::Pattern;
use crate::plan::fetch_to_value;
use crate::render::Format;
use crate::sysreg;
use anyhow::Result;

pub fn find(app: &App, s: &mut Session, cmd: &FindCmd, full: &Commands) -> Result<String> {
    let (cmd, extra) = match cmd {
        FindCmd::Sysreg {
            reg, read, write, ..
        } => {
            let access = match (read, write) {
                (true, _) => Some(sysreg::Access::Read),
                (_, true) => Some(sysreg::Access::Write),
                _ => None,
            };
            let extra = json!({"patterns": sysreg::patterns(reg, access)?, "code": "AARCH64"});
            let extra = extra.as_object().cloned().unwrap_or_default();
            return list_with(app, s, full, "find_bytes", extra, sysreg::row);
        }
        FindCmd::Str { pattern, refs, .. } => {
            ("find_string", json!({"pattern": pattern, "refs": refs}))
        }
        FindCmd::Bytes { hex, .. } => (
            "find_bytes",
            json!({ "patterns": [Pattern::parse(hex)?.to_json()] }),
        ),
        FindCmd::Calls { target, args, .. } => (
            "find_calls",
            json!({"target": target, "args": args, "timeout_secs": app.each_timeout()}),
        ),
        FindCmd::C { pattern, regex, .. } => return c(app, s, full, pattern, *regex),
        FindCmd::Const {
            value,
            size,
            halves,
            no_refs,
            ..
        } => {
            let v = constant(value)?;
            let (values, said) = if *halves {
                split(v)?
            } else {
                (vec![json!({ "value": spelled(v) })], None)
            };
            if let Some(said) = said {
                note(app, &said);
            }
            let size = match size {
                Some(n) => *n,
                None if *halves => 4,
                None => constant_width(v),
            };
            (
                "find_constant",
                json!({"values": values, "size": size, "refs": !no_refs}),
            )
        }
        FindCmd::Insn {
            pattern,
            regex,
            start,
            end,
            ..
        } => (
            "find_instruction",
            json!({"pattern": pattern, "regex": regex, "start": start, "end": end}),
        ),
        FindCmd::Crypto { .. } => ("find_crypto", json!({})),
    };
    list(
        app,
        s,
        full,
        cmd,
        extra.as_object().cloned().unwrap_or_default(),
    )
}

/// `find c`. With a time limit it is the bridge that stops, and answers with
/// the lines it has: they are printed, and the error says what is left.
fn c(app: &App, s: &mut Session, full: &Commands, pattern: &str, regex: bool) -> Result<String> {
    let plan = app.plan_for(full)?;
    let mut args = json!({"pattern": pattern, "regex": regex, "timeout_secs": app.each_timeout()});
    let within = app.search_timeout();
    if let Some(t) = within {
        args["within_ms"] = json!(t.as_millis());
        s.client.set_timeout(Some(t + GRACE));
    }
    let extra = args.as_object().cloned().unwrap_or_default();
    let data = s
        .client
        .call("find_c", fetch_to_value(&plan.fetch, extra))?;
    let left = data["unsearched"].as_u64().unwrap_or(0);
    let of = data["of"].as_u64().unwrap_or(0);
    let text = finish(app, plan.post, data, app.output_format(None))?;
    let Some(t) = within.filter(|_| left > 0) else {
        return Ok(text);
    };
    print(&text);
    Err(Error::hinted(
        Code::Cancelled,
        format!(
            "stopped after {} s: {left} of {of} functions not searched",
            t.as_secs()
        ),
        ["the same command goes on from there; --timeout 0 searches them all"],
    )
    .into())
}

/// What the bridge may take to answer once a search's time is up.
const GRACE: Duration = Duration::from_secs(30);

pub fn cg(app: &App, s: &mut Session, cmd: &CgCmd, full: &Commands) -> Result<String> {
    match cmd {
        CgCmd::Callers { target, depth, .. } | CgCmd::Callees { target, depth, .. } => {
            let up = matches!(cmd, CgCmd::Callers { .. });
            let data = s.client.call(
                if up { "graph_callers" } else { "graph_callees" },
                json!({"target": target, "depth": depth}),
            )?;
            reply(app, full, data, app.output_format(None))
        }
        // DOT is the content (like C for dec), on a pipe too; JSON formats
        // get the nodes and edges.
        CgCmd::Dot { limit } => {
            let data = s.client.call(
                "graph_calls",
                limit.map_or(Json::Null, |l| json!({ "limit": l })),
            )?;
            match app.output_format(Some(Format::C)) {
                Format::Json | Format::Jsonl | Format::Tree => object(app, &data),
                _ => Ok(crate::render::render_dot(&data)),
            }
        }
    }
}

/// A constant as written (`0x85930c04`, `1234`, `-8`): its value, and
/// whether it is negative.
fn constant(text: &str) -> Result<(u64, bool), Error> {
    let t = text.trim().replace('_', "");
    let (neg, digits) = t.strip_prefix('-').map_or((false, &*t), |r| (true, r));
    let v = match digits
        .strip_prefix("0x")
        .or_else(|| digits.strip_prefix("0X"))
    {
        Some(h) => u64::from_str_radix(h, 16),
        None => digits.parse::<u64>(),
    };
    match v {
        Ok(v) if !neg => Ok((v, false)),
        Ok(v) if v <= 1 << 63 => Ok((v.wrapping_neg(), v != 0)),
        _ => Err(Error::Usage(format!(
            "bad value: {text} (0x85930c04, 1234, -8; 64 bits at most)"
        ))),
    }
}

/// A constant as the bridge reads it.
fn spelled((v, neg): (u64, bool)) -> String {
    if neg {
        v.cast_signed().to_string()
    } else {
        format!("{v:#x}")
    }
}

/// Default byte width for `find const`: 4, or 8 when the value does not
/// fit in 32 bits (signed or unsigned).
fn constant_width((v, neg): (u64, bool)) -> usize {
    let fits = if neg {
        i32::try_from(v.cast_signed()).is_ok()
    } else {
        u32::try_from(v).is_ok()
    };
    if fits { 4 } else { 8 }
}

/// A half below this is everywhere: it counts near the other one alone.
const SMALL: u64 = 0x10000;

/// `--halves`: the 32-bit halves of a 64-bit value, as `find_constant`
/// takes them, and what to say of them. A zero half is everywhere, so it is
/// left out; a value of 32 bits is looked for itself (one of a loop's).
fn split((v, neg): (u64, bool)) -> Result<(Vec<Json>, Option<String>), Error> {
    let whole = spelled((v, neg));
    let (low, high) = (v & 0xffff_ffff, v >> 32);
    if constant_width((v, neg)) == 4 {
        let said = format!("{whole} fits in 32 bits: it has no halves, so the value itself");
        return Ok((vec![json!({ "value": whole })], Some(said)));
    }
    if low < SMALL && high < SMALL {
        return Err(Error::hinted(
            Code::BadArgs,
            format!("{whole}'s halves are {low:#x} and {high:#x}: alone, each is everywhere"),
            vec![format!("`gd find const {whole}` finds the whole value")],
        ));
    }
    let halves = [("low", low), ("high", high)];
    let said = if low == 0 {
        Some(format!(
            "{whole}'s low half is 0, which is everywhere: only the high half"
        ))
    } else if low < SMALL || high < SMALL {
        Some("a half below 0x10000 counts only near the other: in the same function, or the next word in data".into())
    } else {
        None
    };
    let values = halves
        .iter()
        .filter(|(_, h)| *h != 0)
        .map(|(name, h)| json!({"value": format!("{h:#x}"), "half": name, "near": low != 0 && *h < SMALL}))
        .collect();
    Ok((values, said))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_constant_and_its_width() {
        for (text, value, width) in [
            ("0xEDB88320", "0xedb88320", 4),
            ("4294967295", "0xffffffff", 4),
            ("-5", "-5", 4),
            ("-0x10", "-16", 4),
            ("0xDEADBEEF_CAFEBABE", "0xdeadbeefcafebabe", 8),
            ("4294967296", "0x100000000", 8),
            ("-2147483648", "-2147483648", 4),
            ("-2147483649", "-2147483649", 8),
        ] {
            let v = constant(text).unwrap();
            assert_eq!(
                (spelled(v).as_str(), constant_width(v)),
                (value, width),
                "{text}"
            );
        }
        for bad in ["", "x", "0x", "0x1ffffffffffffffff", "-0x8000000000000001"] {
            assert!(constant(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn halves_of_a_constant() {
        let of = |text: &str| match split(constant(text).unwrap()) {
            Ok((halves, said)) => {
                let halves: Vec<String> = halves
                    .iter()
                    .map(|h| {
                        let near = if h["near"] == true { " near" } else { "" };
                        format!(
                            "{} {}{near}",
                            h["half"].as_str().unwrap_or("-"),
                            h["value"].as_str().unwrap()
                        )
                    })
                    .collect();
                format!("{} | {}", halves.join(", "), said.unwrap_or_default())
            }
            Err(e) => e.to_string(),
        };
        assert_eq!(
            of("0x1234567890abcdef"),
            "low 0x90abcdef, high 0x12345678 | "
        );
        assert!(
            of("0x1234567800000005").starts_with("low 0x5 near, high 0x12345678 | a half below")
        );
        assert!(
            of("0x1234567800000000")
                .starts_with("high 0x12345678 | 0x1234567800000000's low half is 0")
        );
        assert!(of("-2").starts_with("- -2 | -2 fits in 32 bits"));
        assert!(of("0x12345678").starts_with("- 0x12345678 | 0x12345678 fits in 32 bits"));
        for bad in ["0x500000000", "0x500000006"] {
            assert!(!of(bad).contains('|'), "{bad}: {}", of(bad));
        }
    }
}
