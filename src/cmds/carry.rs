//! `export --for`: the commands an export has, for another build of the
//! program: each address moved through the functions the two matched.

use std::collections::{BTreeMap, HashMap, HashSet};

use serde_json::Value as Json;

use rda_common::matching::pair::{Item, Match, Pair};
use rda_common::matching::symbols::symbol_key;

/// The commands that go, and what came of the rest.
#[derive(Debug, Default)]
pub struct Carried {
    pub rows: Vec<Vec<String>>,
    /// Settings left out, by kind.
    left: BTreeMap<Kind, usize>,
    /// Names the function there needs none of: it has a symbol.
    had: usize,
}

/// What a command's address is in here.
#[derive(Clone, Copy)]
struct Place {
    at: u64,
    function: Option<u64>,
}

/// `rows`: an export's commands, as words; `places`: what each address in
/// them (`addresses`) is in.
#[must_use]
pub fn carried(p: &Pair, rows: Vec<Vec<String>>, places: &[Json]) -> Carried {
    let known: HashMap<String, Place> = addresses(&rows)
        .into_iter()
        .zip(places)
        .filter_map(|(a, r)| {
            let read = |k: &str| p.here.read(r[k].as_str()?);
            let place = Place {
                at: read("address")?,
                function: read("function"),
            };
            Some((a, place))
        })
        .collect();
    let mut out = Carried::default();
    for mut row in rows {
        let kind = kind(&row);
        // a type goes as it is
        let Some(on) = target(&row) else {
            if kind == TYPES {
                out.rows.push(row);
            } else {
                *out.left.entry(kind).or_default() += 1;
            }
            continue;
        };
        let to = match known.get(&row[on]) {
            // an import has its name for an address
            None => imported(p, &row[on]),
            Some(place) => moved(p, *place, kind),
        };
        let Some(to) = to else {
            *out.left.entry(kind).or_default() += 1;
            continue;
        };
        if kind == NAMES
            && let Some(place) = known.get(&row[on])
            && let Some(f) = p.here.function(place.at)
            && let Some(g) = p.of(place.at).and_then(|m| p.there.function(m.b))
            && !takes(f, g, &row[3])
        {
            out.had += 1;
            continue;
        }
        row[on] = to;
        out.rows.push(row);
    }
    out
}

/// The addresses in an export's commands, once each.
#[must_use]
pub fn addresses(rows: &[Vec<String>]) -> Vec<String> {
    let mut seen = HashSet::new();
    rows.iter()
        .filter_map(|r| Some(&r[target(r)?]))
        .filter(|t| t.starts_with("0x") || t.contains(':') && !t.contains("::"))
        .filter(|t| seen.insert(t.as_str()))
        .cloned()
        .collect()
}

/// Which word of a command is what it is on; None: none that can move.
fn target(row: &[String]) -> Option<usize> {
    let word = |i: usize| row.get(i).map(String::as_str);
    match (word(0)?, word(1)?) {
        ("sym", "rename")
        | ("fn", "noret")
        | ("type", "apply")
        | ("lvar", _)
        | ("cmt", _)
        | ("tag", _) => (row.len() > 2).then_some(2),
        _ => None,
    }
}

/// What a command sets, as a message counts it: one, and more.
type Kind = [&'static str; 2];

const TYPES: Kind = ["type", "types"];
const NAMES: Kind = ["name", "names"];
const VARIABLES: Kind = ["variable", "variables"];

fn kind(row: &[String]) -> Kind {
    let word = |i: usize| row.get(i).map_or("", String::as_str);
    match (word(0), word(1)) {
        ("patch", _) => ["patch", "patches"],
        ("fn", "rm") => ["function removed", "functions removed"],
        ("fn", "noret") => ["function that never returns", "functions that never return"],
        ("fn", _) => ["function made", "functions made"],
        ("type", "create") => TYPES,
        ("type", _) => ["type applied", "types applied"],
        ("sym", _) => NAMES,
        ("lvar", _) => VARIABLES,
        ("cmt", _) => ["comment", "comments"],
        ("tag", _) => ["function's tags", "functions' tags"],
        _ => ["setting", "settings"],
    }
}

fn count(n: usize, kind: Kind) -> String {
    format!("{n} {}", kind[usize::from(n != 1)])
}

/// Where a setting on `place` goes there: a function's to its match, one
/// inside it to the same instruction, when the code is the same.
fn moved(p: &Pair, place: Place, kind: Kind) -> Option<String> {
    let m: &Match = p.of(place.function?).filter(|m| !m.weak())?;
    let entry = Some(place.at) == place.function;
    let to = if entry && (kind != VARIABLES || !m.changed) {
        m.b
    } else if !entry && !m.changed {
        m.instruction(place.at)?
    } else {
        return None;
    };
    let printed = p.there.print(to);
    Some(if printed.contains(':') {
        printed
    } else {
        format!("0x{printed}")
    })
}

/// A function named, not at an address: an import both have.
fn imported(p: &Pair, name: &str) -> Option<String> {
    let has = |f: &&Item| f.import.is_some() && f.name == name;
    p.there.functions.iter().find(has).map(|f| f.name.clone())
}

/// The function there takes a name `f` was given: it has no symbol, or the
/// one the name took the place of.
fn takes(f: &Item, g: &Item, name: &str) -> bool {
    if g.given {
        return false;
    }
    let keys = |f: &Item| -> HashSet<String> {
        let own = f.symbols.iter().filter(|s| *s != name && **s != f.name);
        own.map(|s| symbol_key(s).to_string()).collect()
    };
    let there: HashSet<String> = g
        .symbols
        .iter()
        .map(|s| symbol_key(s).to_string())
        .collect();
    g.import.is_none() && (there.is_empty() || !keys(f).is_disjoint(&there))
}

impl Carried {
    /// What went and what did not, for the export's second line.
    #[must_use]
    pub fn said(&self, p: &Pair) -> String {
        let n = p.counts();
        let mut s = format!(
            "moved through the {} functions diff prog matched",
            n.matched - n.weak
        );
        if n.weak > 0 {
            s += &format!(" ({} more with confidence < 0.5 left out)", n.weak);
        }
        if !self.left.is_empty() {
            let what: Vec<String> = self.left.iter().map(|(k, n)| count(*n, *k)).collect();
            s += &format!(
                "; left out: {} (not on a function matched, or inside one whose code changed)",
                what.join(", ")
            );
        }
        if self.had > 0 {
            s += &format!(
                "; {} not needed: the function has a symbol there",
                count(self.had, NAMES)
            );
        }
        s
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rda_common::matching::evidence::Step;
    use rda_common::matching::pair::Side;
    use serde_json::json;

    fn item(at: u64, name: &str, symbols: &[&str]) -> Item {
        Item {
            at,
            name: name.into(),
            symbols: symbols.iter().map(ToString::to_string).collect(),
            import: None,
            given: false,
            image: None,
        }
    }

    fn pair() -> Pair {
        let m = |a: u64, b: u64, changed, confidence| Match {
            a,
            b,
            step: Step::Calls,
            similarity: 0.9,
            confidence,
            changed,
            numbers: false,
            renamed: false,
            runs: vec![(a, a + 0x20, b)],
        };
        let side = |functions| Side {
            functions,
            ..Side::default()
        };
        let mut puts = item(0x5000, "puts", &[]);
        puts.import = Some("puts".into());
        Pair {
            here: side(vec![
                item(0x1000, "same", &["same"]),
                item(0x1100, "grew", &["grew"]),
                item(0x1200, "unsure", &["unsure"]),
                item(0x1300, "mine", &["_theirs", "mine"]),
                item(0x1400, "other", &["other"]),
            ]),
            there: side(vec![
                item(0x2000, "FUN_00002000", &[]),
                item(0x2100, "FUN_00002100", &[]),
                item(0x2200, "FUN_00002200", &[]),
                item(0x2300, "theirs", &["_theirs"]),
                item(0x2400, "its_own", &["its_own"]),
                puts,
            ]),
            matches: vec![
                m(0x1000, 0x2000, false, 0.9),
                m(0x1100, 0x2100, true, 0.9),
                m(0x1200, 0x2200, false, 0.3),
                m(0x1300, 0x2300, false, 1.0),
                m(0x1400, 0x2400, false, 0.9),
            ],
            data: vec![(0x8000, 0x9000, 1.0)],
        }
    }

    fn rows(lines: &[&str]) -> Vec<Vec<String>> {
        lines
            .iter()
            .map(|l| l.split(' ').map(str::to_string).collect())
            .collect()
    }

    #[test]
    fn a_setting_goes_with_its_function() {
        let all = rows(&[
            "patch bytes 0x1000 90",
            "fn create 0x1080",
            "type create struct_s",
            "sym rename 0x1000 same",
            "sym rename 0x1100 grew",
            "sym rename 0x1200 unsure",
            "sym rename 0x1300 mine",
            "sym rename 0x1400 other",
            "sym rename 0x8000 table",
            "type apply 0x1100 int_f()",
            "type apply puts int_puts()",
            "type apply gone int_gone()",
            "lvar rename 0x1000 a1 n",
            "lvar rename 0x1100 a1 n",
            "cmt set 0x1010 --kind line x",
            "cmt set 0x1110 --kind line x",
            "cmt set 0x1100 --kind func x",
            "tag add 0x1100 todo",
        ]);
        let asked = addresses(&all);
        assert_eq!(asked.len(), 8, "{asked:?}");
        let places: Vec<Json> = asked
            .iter()
            .map(|a| {
                let at = u64::from_str_radix(&a[2..], 16).unwrap();
                match at {
                    0x8000 => json!({"address": "00008000", "item": "00008000"}),
                    _ => json!({"address": format!("{at:08x}"), "function": format!("{:08x}", at & !0xff)}),
                }
            })
            .collect();
        let p = pair();
        let c = carried(&p, all, &places);
        let got: Vec<String> = c.rows.iter().map(|r| r.join(" ")).collect();
        assert_eq!(
            got,
            [
                "type create struct_s",
                "sym rename 0x00002000 same",
                "sym rename 0x00002100 grew",
                "sym rename 0x00002300 mine",
                "type apply 0x00002100 int_f()",
                "type apply puts int_puts()",
                "lvar rename 0x00002000 a1 n",
                "cmt set 0x00002010 --kind line x",
                "cmt set 0x00002100 --kind func x",
                "tag add 0x00002100 todo",
            ]
        );
        assert_eq!(
            c.said(&p),
            "moved through the 4 functions diff prog matched (1 more with confidence < 0.5 left out); \
             left out: 1 comment, 1 function made, 2 names, 1 patch, 1 type applied, 1 variable (not on a function matched, or inside one whose code changed); \
             1 name not needed: the function has a symbol there"
        );
    }

    #[test]
    fn a_name_someone_gave_there_stays() {
        let f = item(1, "mine", &["_f", "mine"]);
        let mut g = item(2, "yours", &["_f", "yours"]);
        assert!(takes(&f, &g, "mine"));
        g.given = true;
        assert!(!takes(&f, &g, "mine"));
    }
}
