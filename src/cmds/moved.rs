//! Addresses of this program in another build of it, through the matches
//! of the two: `diff addr` prints them.

use anyhow::Result;
use serde_json::{Value as Json, json};

use super::{input_text, matches, note, on_other, rows, rows_of};
use crate::app::{App, Session};
use crate::cli::Commands;
use rda_common::matching::evidence::Step;
use rda_common::matching::pair::{Match, Pair, lean, round};

/// Where an address is there, and how that was found; None: only its
/// symbol can tell.
struct Moved<'a> {
    at: Option<u64>,
    how: &'static str,
    by: Option<&'a Match>,
    /// The share of the references that say so, for data.
    share: Option<f64>,
}

/// `at` in the function that starts at `function`, there: its match, or the
/// instruction it is in its match.
fn code(p: &Pair, function: u64, at: u64) -> Option<Moved<'_>> {
    let m = p.of(function).filter(|m| !m.weak())?;
    let (to, how) = if at == function {
        let how = if m.step == Step::Slot {
            "slot"
        } else {
            "match"
        };
        (m.b, how)
    } else {
        match m.instruction(at) {
            Some(to) => (to, "insn"),
            None => (m.near(at), "near"),
        }
    };
    Some(Moved {
        at: Some(to),
        how,
        by: Some(m),
        share: None,
    })
}

/// `at` in the data that starts at `item`, there: what the matched code
/// refers to in its place.
fn data(p: &Pair, item: u64, at: u64) -> Option<Moved<'_>> {
    let (from, to, share) = p.data(at).or_else(|| p.data(item))?;
    Some(Moved {
        at: Some(to.wrapping_add(at.wrapping_sub(*from))),
        how: "refs",
        by: None,
        share: Some(*share),
    })
}

/// `diff addr`: a row for each target, in order.
pub fn diff_addresses(
    app: &App,
    s: &mut Session,
    targets: &[String],
    other: &str,
    full: &Commands,
) -> Result<String> {
    app.local_plan(full)?; // a bad filter fails before the work
    let targets = asked(targets)?;
    let here = rows_of(s.client.call("places", json!({"targets": targets}))?);
    let p = matches::pair(app, s, other)?;
    let found: Vec<Option<Moved>> = here.iter().map(|r| find(&p, r)).collect();
    // a symbol both have says where data is; what refers to it, else
    let asks: Vec<Json> = here
        .iter()
        .zip(&found)
        .map(|(r, m)| {
            json!({
                "symbol": r["symbol"],
                "offset": r["offset"],
                "address": m.as_ref().and_then(|m| m.at).map(|a| p.there.print(a)),
            })
        })
        .collect();
    let (_, there) = on_other(app, s, Some(other), |s| {
        Ok(rows_of(s.client.call("placed", json!({"places": asks}))?))
    })?;
    let out: Vec<Json> = targets
        .iter()
        .zip(here.iter().zip(found).zip(&there))
        .map(|(asked, ((r, m), t))| row(asked, r, m.as_ref(), t))
        .collect();
    let lost = out.iter().filter(|r| r["other_address"].is_null()).count();
    if lost > 0 {
        note(
            app,
            &format!(
                "{lost} of {} not found in {other}: no `other_address` (-f 'not other_address')",
                out.len()
            ),
        );
    }
    rows(app, full, out, app.output_format(None))
}

/// The targets, those of stdin in the place of `-`.
fn asked(targets: &[String]) -> Result<Vec<String>> {
    let mut out = Vec::new();
    for t in targets {
        if t == "-" {
            let text = input_text(None, "diff addr -")?;
            out.extend(
                text.lines()
                    .map(str::trim)
                    .filter(|l| !l.is_empty())
                    .map(str::to_string),
            );
        } else {
            out.push(t.clone());
        }
    }
    Ok(out)
}

/// Where a row of `places` is there, by the matches.
fn find<'a>(p: &'a Pair, r: &Json) -> Option<Moved<'a>> {
    let address = |k: &str| p.here.read(r[k].as_str()?);
    let at = address("address")?;
    match address("function") {
        Some(f) => code(p, f, at),
        None => data(p, address("item").unwrap_or(at), at),
    }
}

fn row(asked: &str, r: &Json, m: Option<&Moved>, there: &Json) -> Json {
    let by = m.and_then(|m| m.by);
    let flag = |f: fn(&Match) -> bool| by.is_some_and(f).then_some(true);
    let named = there["by"] == "name";
    let how = if named {
        Some("name")
    } else {
        m.map(|m| m.how)
    };
    let sure = by.map(|m| m.confidence).or_else(|| m.and_then(|m| m.share));
    let found = !there["address"].is_null();
    lean(json!({
        "input": input(asked, r["address"].as_str()),
        "address": r["address"],
        "loc": r["loc"],
        "other": there["loc"],
        "other_address": there["address"],
        "how": how.filter(|_| found),
        "similarity": by.map(|m| round(m.similarity)),
        "confidence": sure.filter(|_| found && !named).map(round),
        "changed": flag(|m| m.changed),
        "numbers": flag(|m| m.numbers),
        "renamed": flag(|m| m.renamed),
        "error": r["error"],
    }))
}

/// What was asked, when it isn't the address as it prints.
fn input<'a>(asked: &'a str, address: Option<&str>) -> Option<&'a str> {
    let plain = |s: &str| {
        let s = s.to_ascii_lowercase();
        s.trim_start_matches("0x")
            .trim_start_matches('0')
            .to_string()
    };
    (address.map(plain) != Some(plain(asked))).then_some(asked)
}

#[cfg(test)]
mod tests {
    use super::*;
    use rda_common::matching::pair::Side;

    fn pair() -> Pair {
        let m = |a: u64, b: u64, step, confidence, runs: &[(u64, u64, u64)]| Match {
            a,
            b,
            step,
            similarity: 0.9,
            confidence,
            changed: true,
            numbers: false,
            renamed: false,
            runs: runs.to_vec(),
        };
        Pair {
            here: Side::default(),
            there: Side::default(),
            matches: vec![
                m(
                    0x1000,
                    0x2000,
                    Step::Calls,
                    0.9,
                    &[(0x1000, 0x100c, 0x2000), (0x1014, 0x1020, 0x2030)],
                ),
                m(0x1100, 0x2100, Step::Slot, 0.9, &[]),
                m(
                    0x1200,
                    0x2200,
                    Step::Similar,
                    0.4,
                    &[(0x1200, 0x1210, 0x2200)],
                ),
            ],
            data: vec![(0x8000, 0x9100, 1.0)],
        }
    }

    #[test]
    fn an_address_goes_with_its_function_and_data_with_its_references() {
        let p = pair();
        let to = |r: Json| find(&p, &r).map(|m| (m.at.unwrap(), m.how));
        let at = |f: &str, a: &str| to(json!({"address": a, "function": f}));
        assert_eq!(at("00001000", "00001000"), Some((0x2000, "match")));
        assert_eq!(at("00001000", "00001018"), Some((0x2034, "insn")));
        // between two runs: as far as the last one before it goes
        assert_eq!(at("00001000", "00001010"), Some((0x200c, "near")));
        assert_eq!(at("00001100", "00001100"), Some((0x2100, "slot")));
        assert_eq!(at("00001100", "00001104"), Some((0x2100, "near")));
        // not sure of it: no address
        assert_eq!(at("00001200", "00001204"), None);
        let data = |item: &str, a: &str| to(json!({"address": a, "item": item}));
        assert_eq!(data("00008000", "00008008"), Some((0x9108, "refs")));
        assert_eq!(data("00008100", "00008100"), None);
        assert_eq!(to(json!({"error": "nothing"})), None);
    }

    #[test]
    fn what_was_asked_shows_when_it_is_not_the_address() {
        assert_eq!(input("0x1000", Some("00001000")), None);
        assert_eq!(input("main+0x4", Some("00001000")), Some("main+0x4"));
        assert_eq!(input("nope", None), Some("nope"));
    }
}
