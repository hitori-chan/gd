//! What is done here with the rows the bridge sent: filter, sort, fields,
//! limit, count.

use std::cmp::Ordering;

use serde_json::Value as Json;

use crate::error::{Error, Result};
use rda_common::filter::{Filter, Number, address_value, member};

/// `--fields`.
#[derive(Debug)]
pub enum Columns {
    /// These, in this order.
    Keep(Vec<String>),
    /// All but these.
    Drop(Vec<String>),
}

impl Columns {
    /// `a,b`, or `-a,b` to drop them. One without a name is an error: it would
    /// print blank rows.
    pub fn parse(fields: &str) -> Result<Columns> {
        let names = || fields.split(',').map(str::trim).filter(|n| !n.is_empty());
        let drops = names().next().is_some_and(|n| n.starts_with('-'));
        let mut seen = std::collections::HashSet::new();
        let names: Vec<String> = names()
            .map(|n| n.strip_prefix('-').filter(|_| drops).unwrap_or(n).trim())
            .filter(|n| !n.is_empty() && seen.insert(*n))
            .map(str::to_string)
            .collect();
        match (names.is_empty(), drops) {
            (true, _) => Err(Error::Usage(format!("--fields {fields:?} names no field"))),
            (_, true) => Ok(Columns::Drop(names)),
            (_, false) => Ok(Columns::Keep(names)),
        }
    }

    /// Those asked for, in their order; none for `-a,b`.
    #[must_use]
    pub fn asked(&self) -> &[String] {
        match self {
            Columns::Keep(names) => names,
            Columns::Drop(_) => &[],
        }
    }

    /// The row with these fields; what is no object stays as it is.
    fn apply(&self, row: &mut Json) {
        let Json::Object(m) = row else { return };
        match self {
            Columns::Keep(names) => {
                let mut kept = serde_json::Map::with_capacity(names.len());
                for (k, v) in names.iter().filter_map(|n| m.swap_remove_entry(n)) {
                    kept.insert(k, v);
                }
                *m = kept;
            }
            Columns::Drop(names) => m.retain(|k, _| !names.contains(k)),
        }
    }
}

/// `--sort`: its fields, the first one's order first.
#[derive(Debug)]
pub struct Order(Vec<SortKey>);

#[derive(Debug)]
struct SortKey {
    field: String,
    descending: bool,
}

impl Order {
    /// `a,-b`: by `a`, then by `b` descending.
    #[must_use]
    pub fn parse(keys: &str) -> Order {
        let key = |k: &str| {
            let field = k.strip_prefix('-');
            SortKey {
                field: field.unwrap_or(k).trim().into(),
                descending: field.is_some(),
            }
        };
        let keys = keys.split(',').map(str::trim).filter(|k| !k.is_empty());
        Order(keys.map(key).collect())
    }

    /// The rows in order; equal ones stay as they came.
    pub(super) fn sort(&self, mut rows: Vec<Json>) -> Vec<Json> {
        let n = self.0.len();
        let ranks: Vec<Rank> = (rows.iter())
            .flat_map(|r| self.0.iter().map(|k| Rank::of(member(r, &k.field))))
            .collect();
        let mut order: Vec<usize> = (0..rows.len()).collect();
        order.sort_by(|&a, &b| {
            (self.0.iter().zip(&ranks[a * n..]).zip(&ranks[b * n..]))
                .map(|((key, a), b)| a.order(b, key.descending))
                .find(|o| o.is_ne())
                .unwrap_or(Ordering::Equal)
        });
        drop(ranks);
        order.into_iter().map(|i| rows[i].take()).collect()
    }
}

/// A row's value for a sort: the kinds in their order.
enum Rank<'a> {
    Number(Number),
    Address(u64),
    Text(&'a str),
    /// As JSON.
    Other(String),
    Absent,
}

impl<'a> Rank<'a> {
    fn of(v: Option<&'a Json>) -> Rank<'a> {
        match v {
            None | Some(Json::Null) => Rank::Absent,
            Some(Json::Number(n)) => Rank::Number(Number::of(n)),
            Some(Json::String(s)) => address_value(s).map_or(Rank::Text(s), Rank::Address),
            Some(other) => Rank::Other(other.to_string()),
        }
    }

    fn kind(&self) -> u8 {
        match self {
            Rank::Number(_) => 0,
            Rank::Address(_) => 1,
            Rank::Text(_) => 2,
            Rank::Other(_) => 3,
            Rank::Absent => 4,
        }
    }

    /// `descending` turns the order around within a kind only.
    fn order(&self, other: &Rank, descending: bool) -> Ordering {
        let order = match (self, other) {
            (Rank::Number(a), Rank::Number(b)) => a.order(*b),
            (Rank::Address(a), Rank::Address(b)) => a.cmp(b),
            (Rank::Text(a), Rank::Text(b)) => a.cmp(b),
            (Rank::Other(a), Rank::Other(b)) => a.cmp(b),
            _ => return self.kind().cmp(&other.kind()),
        };
        if descending { order.reverse() } else { order }
    }
}

/// What is left to do with the rows here, in this order: the filter, the
/// sort, the limit, the fields.
#[derive(Debug, Default)]
pub struct Post {
    pub filter: Option<Filter>,
    pub fields: Option<Columns>,
    pub sort: Option<Order>,
    /// None or 0: all.
    pub limit: Option<usize>,
    pub count_only: bool,
    /// The limit is the default one: a cut is worth a note.
    pub hint: bool,
}

impl Post {
    /// Which rows, in what order; and how those are shown.
    #[must_use]
    pub fn split(self) -> (Self, Self) {
        let show = Self {
            fields: self.fields,
            count_only: self.count_only,
            ..Self::default()
        };
        let choose = Self {
            fields: None,
            count_only: false,
            ..self
        };
        (choose, show)
    }

    /// `--count` where the bridge counted: the limit applied to its total.
    #[must_use]
    pub fn count_from_total(&self, total: u64) -> String {
        let total = usize::try_from(total).unwrap_or(usize::MAX);
        format!("{}\n", total.min(self.cap()))
    }

    /// The fields that `--fields` asks for.
    #[must_use]
    pub fn asked(&self) -> Vec<String> {
        self.fields.as_ref().map_or_default(|c| c.asked().to_vec())
    }

    /// The rows that are left. `more`: the bridge stopped before the last
    /// one. `quiet`: no note on a field that no row has.
    pub fn kept(self, mut rows: Vec<Json>, more: bool, quiet: bool) -> Result<Vec<Json>> {
        if let Some(f) = &self.filter {
            let keep: Vec<bool> =
                (rows.iter().map(|r| f.keeps(r))).collect::<rda_common::filter::Result<_>>()?;
            if !quiet && !keep.contains(&true) {
                absent_fields(&rows, "-f", &f.fields());
            }
            let mut keep = keep.into_iter();
            rows.retain(|_| keep.next().unwrap_or_default());
        }
        if let Some(order) = &self.sort {
            if !quiet {
                let fields: Vec<&str> = order.0.iter().map(|k| k.field.as_str()).collect();
                absent_fields(&rows, "--sort", &fields);
            }
            rows = order.sort(rows);
        }
        if let Some(Columns::Keep(names)) = &self.fields {
            check_fields(&rows, names)?;
        }
        let (all, limit) = (rows.len(), self.cap());
        rows.truncate(limit);
        if self.hint && !self.count_only && (all > limit || more) {
            let of = if more {
                String::new()
            } else {
                format!(" of {all}")
            };
            // -q drops notes, never the word that the answer was cut
            crate::notes::after(&format!("{}{of} rows: --limit 0 for all", rows.len()));
        }
        if !matches!(self.fields, Some(Columns::Keep(_))) {
            drop_repeats(&mut rows);
        }
        if let Some(columns) = &self.fields {
            for r in &mut rows {
                columns.apply(r);
            }
        }
        Ok(rows)
    }

    fn cap(&self) -> usize {
        self.limit.filter(|&l| l > 0).unwrap_or(usize::MAX)
    }
}

/// Leave out a row's `function` when its `loc` names it (`main+0x12`):
/// filters and sorts see it first, and `--fields function` keeps it.
pub fn drop_repeats(rows: &mut [Json]) {
    for m in rows.iter_mut().filter_map(Json::as_object_mut) {
        let named = match (
            m.get("loc").and_then(Json::as_str),
            m.get("function").and_then(Json::as_str),
        ) {
            (Some(loc), Some(f)) => loc.strip_prefix(f).is_some_and(|rest| {
                rest.is_empty() || rest.starts_with("+0x") || rest.starts_with("-0x")
            }),
            _ => false,
        };
        if named {
            m.shift_remove("function"); // the others keep their order
        }
    }
}

/// `flag` (a filter that kept nothing, a sort) reads a field no row has (a
/// typo, or one rows leave out when false or empty): a note naming it.
fn absent_fields(rows: &[Json], flag: &str, fields: &[&str]) {
    let objects = || rows.iter().filter_map(Json::as_object);
    if objects().next().is_none() {
        return;
    }
    let mut missing: Vec<&str> = fields
        .iter()
        .copied()
        .filter(|f| {
            let has = |k: &String| {
                k.strip_prefix(f)
                    .is_some_and(|r| r.is_empty() || r.starts_with(['.', '[']))
            };
            !objects().any(|m| m.keys().any(has))
        })
        .collect();
    missing.dedup();
    if missing.is_empty() {
        return;
    }
    let have = fields_of(rows);
    crate::notes::note(
        false,
        &format!(
            "{flag}: no row has {} (fields here: {}; rows leave out false and empty ones)",
            missing.join(", "),
            have.join(", ")
        ),
    );
}

/// The fields the rows have, in the order met.
fn fields_of(rows: &[Json]) -> Vec<&str> {
    let mut have: Vec<&str> = Vec::new();
    for k in rows
        .iter()
        .filter_map(Json::as_object)
        .flat_map(|m| m.keys())
    {
        if !have.contains(&k.as_str()) {
            have.push(k);
        }
    }
    have
}

/// `--fields` naming nothing the rows have would print blank lines: an
/// error listing the fields there are, and for `count` the flag that
/// counts. (One missing name among others is fine: optional fields are
/// absent from rows that lack them.)
pub(super) fn check_fields(rows: &[Json], names: &[String]) -> Result<()> {
    let objects = || rows.iter().filter_map(Json::as_object);
    if objects().next().is_none() || names.iter().any(|n| objects().any(|m| m.contains_key(n))) {
        return Ok(());
    }
    let have = fields_of(rows);
    let count = if names.iter().any(|n| n == "count") {
        "; --count prints the row count"
    } else {
        ""
    };
    Err(Error::Usage(format!(
        "--fields {}: no row has it (fields here: {}){count}",
        names.join(","),
        have.join(", ")
    )))
}

/// `--fields` on one object (`fn get`, `class get`): its fields kept, in
/// order, or `-a,b` dropped.
pub fn project_object(mut v: Json, fields: &str) -> Result<Json> {
    let columns = Columns::parse(fields)?;
    if let Columns::Keep(names) = &columns {
        check_fields(std::slice::from_ref(&v), names)?;
    }
    columns.apply(&mut v);
    Ok(v)
}
