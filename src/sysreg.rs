//! ARM64's system registers: what `find sysreg` looks for in the encodings
//! of MRS and MSR, and how it reads the ones found.

use serde_json::{Value as Json, json};

use crate::error::{Code, Error};
use crate::pattern::Pattern;

/// `op0 op1 CRn CRm op2 NAME`, with `r` or `w` when the encoding has
/// another name the other way: the names LLVM 23's disassembler gives every
/// MRS and MSR (`llvm-mc --disassemble --mattr=+all`), in capitals. They
/// are Arm's and those of Ghidra's listing, but for one encoding Ghidra has
/// wrong, the last line.
const REGISTERS: &str = include_str!("sysregs.txt");

/// PSTATE's fields, which MSR (immediate) writes: op1, op2 and, for those
/// that share them, the immediate's high bits.
const PSTATE: [(&str, u32, u32, Option<u32>); 13] = [
    ("UAO", 0, 3, None),
    ("PAN", 0, 4, None),
    ("SPSel", 0, 5, None),
    ("ALLINT", 1, 0, Some(0)),
    ("PM", 1, 0, Some(1)),
    ("SSBS", 3, 1, None),
    ("DIT", 3, 2, None),
    ("SVCRSM", 3, 3, Some(1)),
    ("SVCRZA", 3, 3, Some(2)),
    ("SVCRSMZA", 3, 3, Some(3)),
    ("TCO", 3, 4, None),
    ("DAIFSet", 3, 6, None),
    ("DAIFClr", 3, 7, None),
];

/// MRS (read) or MSR (write).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Access {
    Read,
    Write,
}

/// op0, op1, CRn, CRm, op2.
type Encoding = [u32; 5];

/// The instructions reading or writing REG, as the bridge's `find_bytes`
/// matches them. REG is an encoding (`S3_5_C15_C6_2`, Ghidra's `sreg(3, 5,
/// c15, c6, 2)`), or a register's or a PSTATE field's name.
pub fn patterns(reg: &str, access: Option<Access>) -> Result<Vec<Json>, Error> {
    let mut out = Vec::new();
    if let Some(e) = encoding(reg)? {
        out.extend(register(e, access));
        return Ok(words(&out));
    }
    let mut known = false;
    for (e, name, way) in registers() {
        if name.eq_ignore_ascii_case(reg) {
            known = true;
            match (way, access) {
                (Some(w), Some(a)) if w != a => {}
                (way, access) => out.extend(register(e, access.or(way))),
            }
        }
    }
    let field = match reg.split_once('.') {
        Some((p, "SP" | "sp")) if p.eq_ignore_ascii_case("pstate") => "SPSel",
        Some((p, f)) if p.eq_ignore_ascii_case("pstate") => f,
        _ => reg,
    };
    for (name, op1, op2, high) in PSTATE {
        if name.eq_ignore_ascii_case(field) {
            known = true;
            if access != Some(Access::Read) {
                let value = 0xD500_401F | op1 << 16 | op2 << 5 | high.unwrap_or(0) << 9;
                out.push((
                    value,
                    if high.is_some() {
                        0xFFFF_FEFF
                    } else {
                        0xFFFF_F0FF
                    },
                ));
            }
        }
    }
    if !known {
        return Err(unknown(reg));
    }
    if out.is_empty() {
        let only = if access == Some(Access::Read) {
            "written"
        } else {
            "read"
        };
        return Err(Error::Usage(format!("{reg} is only {only}")));
    }
    Ok(words(&out))
}

/// MRS, MSR or both of a register: value and mask of the instruction.
fn register([op0, op1, n, m, op2]: Encoding, access: Option<Access>) -> Option<(u32, u32)> {
    let value = 0xD510_0000 | (op0 - 2) << 19 | op1 << 16 | n << 12 | m << 8 | op2 << 5;
    Some(match access {
        None => (value, 0xFFDF_FFE0),
        Some(Access::Read) => (value | 1 << 21, 0xFFFF_FFE0),
        Some(Access::Write) => (value, 0xFFFF_FFE0),
    })
}

/// ARM64's instructions are little-endian, whatever its data are.
fn words(all: &[(u32, u32)]) -> Vec<Json> {
    all.iter()
        .map(|(v, m)| Pattern::new(&v.to_le_bytes(), &m.to_le_bytes()).to_json())
        .collect()
}

fn registers() -> impl Iterator<Item = (Encoding, &'static str, Option<Access>)> {
    REGISTERS.lines().filter_map(|l| {
        let mut w = l.split(' ');
        let mut e = Encoding::default();
        for x in &mut e {
            *x = w.next()?.parse().ok()?;
        }
        let name = w.next()?;
        let way = w.next().map(|a| {
            if a == "r" {
                Access::Read
            } else {
                Access::Write
            }
        });
        Some((e, name, way))
    })
}

/// `S3_5_C15_C6_2`, `sreg(3, 5, c15, c6, 2)`; None for a name.
fn encoding(reg: &str) -> Result<Option<Encoding>, Error> {
    let low = reg.trim().to_ascii_lowercase();
    let parts: Vec<&str> = match low.strip_prefix("sreg(").and_then(|r| r.strip_suffix(')')) {
        Some(inside) => inside.split(',').map(str::trim).collect(),
        None => match low.strip_prefix('s') {
            Some(rest)
                if rest.starts_with(|c: char| c.is_ascii_digit()) && rest[1..].starts_with('_') =>
            {
                rest.split('_').collect()
            }
            _ => return Ok(None),
        },
    };
    let numbers: Option<Vec<u32>> = parts
        .iter()
        .map(|p| p.strip_prefix('c').unwrap_or(p).parse().ok())
        .collect();
    let bad = |why: &str| Error::Usage(format!("{reg}: {why}"));
    match numbers.as_deref() {
        Some(&[op0, op1, n, m, op2]) => {
            if !(2..=3).contains(&op0) || op1 > 7 || n > 15 || m > 15 || op2 > 7 {
                return Err(bad(
                    "op0 is 2 or 3, op1 and op2 are 0 to 7, CRn and CRm 0 to 15",
                ));
            }
            Ok(Some([op0, op1, n, m, op2]))
        }
        _ => Err(bad(
            "an encoding is S<op0>_<op1>_C<CRn>_C<CRm>_<op2>, as S3_5_C15_C6_2",
        )),
    }
}

/// No register of that name: the closest ones.
fn unknown(reg: &str) -> Error {
    let want = reg.to_uppercase();
    let mut near: Vec<(usize, &str)> = registers()
        .map(|(_, n, _)| n)
        .chain(PSTATE.iter().map(|p| p.0))
        .filter_map(|n| {
            let up = n.to_uppercase();
            // a part of it (TPIDR), else a few letters off
            let d = if want.len() >= 3 && up.contains(&want) {
                0
            } else {
                1 + strsim::damerau_levenshtein(&up, &want)
            };
            (d <= 1 + want.len() / 4).then_some((d, n))
        })
        .collect();
    near.sort_by_key(|(d, n)| (*d, n.len(), *n));
    near.dedup_by_key(|(_, n)| *n);
    let names: Vec<&str> = near.iter().take(5).map(|(_, n)| *n).collect();
    let mut tips = Vec::new();
    if !names.is_empty() {
        tips.push(format!("did you mean: {}?", names.join(", ")));
    }
    tips.push("a register's encoding finds it whatever its name: S3_5_C15_C6_2".to_string());
    Error::hinted(
        Code::NotFound,
        format!("no system register or PSTATE field is called {reg}"),
        tips,
    )
}

/// A `find_bytes` row as `find sysreg`'s: `access` and `encoding`, read
/// from the instruction's bytes, in their place.
pub fn row(r: &mut Json) {
    let word = r["bytes"]
        .as_str()
        .and_then(|b| u32::from_str_radix(b, 16).ok())
        .map(u32::swap_bytes);
    let (Some(word), Some(m)) = (word, r.as_object_mut()) else {
        return;
    };
    let old = std::mem::take(m);
    let get = |k: &str| old.get(k).cloned().unwrap_or(Json::Null);
    let write = word >> 21 & 1 == 0;
    let field = word & 0xFFF8_F01F == 0xD500_401F;
    let (op1, op2) = (word >> 16 & 7, word >> 5 & 7);
    let spelled = format!(
        "S{}_{op1}_C{}_C{}_{op2}",
        2 + (word >> 19 & 1),
        word >> 12 & 15,
        word >> 8 & 15,
    );
    for (k, v) in [
        ("address", get("address")),
        ("loc", get("loc")),
        ("function", get("function")),
        ("access", json!(if write { "write" } else { "read" })),
        ("encoding", if field { Json::Null } else { json!(spelled) }),
        ("text", get("text")),
    ] {
        if !v.is_null() {
            m.insert(k.to_string(), v);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// REG's patterns, as `value/mask` instruction words.
    fn find(reg: &str, access: Option<Access>) -> String {
        let word = |j: &Json, k: &str| {
            u32::from_str_radix(j[k].as_str().unwrap(), 16)
                .unwrap()
                .swap_bytes()
        };
        patterns(reg, access)
            .unwrap()
            .iter()
            .map(|p| format!("{:08x}/{:08x}", word(p, "value"), word(p, "mask")))
            .collect::<Vec<_>>()
            .join(" ")
    }

    #[test]
    fn registers_by_name_and_encoding() {
        use Access::{Read, Write};
        // mrs x0, tpidr_el1 is d538d080; msr tpidr_el1, x0 is d518d080
        for reg in [
            "TPIDR_EL1",
            "tpidr_el1",
            "S3_0_C13_C0_4",
            "sreg(3, 0, c13, c0, 4)",
        ] {
            assert_eq!(find(reg, None), "d518d080/ffdfffe0", "{reg}");
            assert_eq!(find(reg, Some(Read)), "d538d080/ffffffe0", "{reg}");
            assert_eq!(find(reg, Some(Write)), "d518d080/ffffffe0", "{reg}");
        }
        assert_eq!(find("S3_5_C15_C6_2", None), "d51df640/ffdfffe0");
        // names that begin as an encoding does
        for reg in ["S2POR_EL1", "S2PIR_EL2"] {
            assert_eq!(find(reg, None).split(' ').count(), 1, "{reg}");
        }
        // one encoding, a name each way
        assert_eq!(find("DBGDTRTX_EL0", None), "d5130500/ffffffe0");
        assert!(patterns("DBGDTRTX_EL0", Some(Read)).is_err());
        // a PSTATE field: its register and msr's immediate form
        assert_eq!(find("PAN", None), "d5184260/ffdfffe0 d500409f/fffff0ff");
        assert_eq!(find("PState.SP", None), "d50040bf/fffff0ff");
        assert_eq!(find("DAIFSet", None), "d50340df/fffff0ff");
        assert_eq!(
            find("PM", Some(Write)),
            "d5184320/ffffffe0 d501421f/fffffeff"
        );
        let e = patterns("DAIFSet", Some(Read)).unwrap_err().to_string();
        assert!(e.contains("DAIFSet is only written"), "{e}");
    }

    #[test]
    fn a_miss_names_close_registers() {
        let tips = |reg: &str| match patterns(reg, None).unwrap_err() {
            Error::Wire(w) => w.hints.join(" | "),
            e => panic!("{e}"),
        };
        assert!(
            tips("TPIDR_EL").contains("TPIDR_EL1"),
            "{}",
            tips("TPIDR_EL")
        );
        assert!(
            tips("SCTRL_EL1").contains("SCTLR_EL1"),
            "{}",
            tips("SCTRL_EL1")
        );
        assert!(tips("qqqqqqqq").starts_with("a register's encoding"));
        for bad in ["S3_5_C16_C6_2", "S3_5_C15", "S1_5_C15_C6_2"] {
            assert!(matches!(patterns(bad, None), Err(Error::Usage(_))), "{bad}");
        }
    }

    #[test]
    fn a_row_reads_the_instruction() {
        let of = |bytes: &str| {
            let mut r = json!({"address": "0", "bytes": bytes, "function": "f", "loc": "f+0x4", "text": "t"});
            row(&mut r);
            r.to_string()
        };
        let want = |access: &str| {
            format!(
                r#"{{"address":"0","loc":"f+0x4","function":"f","access":{access},"text":"t"}}"#
            )
        };
        assert_eq!(of("80d038d5"), want(r#""read","encoding":"S3_0_C13_C0_4""#));
        assert_eq!(
            of("41f61dd5"),
            want(r#""write","encoding":"S3_5_C15_C6_2""#)
        );
        assert_eq!(of("9f4100d5"), want(r#""write""#));
    }

    #[test]
    fn the_table_reads() {
        assert_eq!(registers().count(), REGISTERS.lines().count());
    }
}
