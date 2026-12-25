//! What a list takes: fields, filters, sorting, limits.

use clap::Args;

/// A size as users write it: decimal, or hex with `0x` (`0x200`).
pub fn size(s: &str) -> Result<usize, String> {
    let r = match s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        Some(h) => usize::from_str_radix(h, 16),
        None => s.parse(),
    };
    r.map_err(|_| "a size: 64, or 0x40".to_string())
}

/// List options, shared by every command that prints rows.
#[derive(Args, Debug, Clone, Default)]
#[command(next_help_heading = "List options")]
pub struct QueryOpts {
    /// Keep rows matching EXPR: 'size > 100 AND name ~ init' (gd help filter); -f again ANDs
    #[arg(short = 'f', long, value_name = "EXPR")]
    pub filter: Vec<String>,
    /// Columns to keep, in order; -a,b drops instead
    #[arg(long, value_name = "A,B", allow_hyphen_values = true)]
    pub fields: Option<String>,
    /// Sort by fields; -field descends
    #[arg(long, value_name = "A,-B", allow_hyphen_values = true)]
    pub sort: Option<String>,
    /// At most N rows, 0 for all [default: 100 on a terminal, all in a pipe]
    #[arg(long, value_name = "N")]
    pub limit: Option<usize>,
    /// Print the row count
    #[arg(long)]
    pub count: bool,
}

/// `--limit` where rows aren't capped: their number is what was asked for
/// (a function's instructions, the addresses given, a class's slots).
pub(super) fn uncapped(a: clap::Arg) -> clap::Arg {
    a.help("At most N rows [default: all]")
}

impl QueryOpts {
    /// Any list option given: rows are wanted, not the default layout.
    #[must_use]
    pub fn any(&self) -> bool {
        !self.filter.is_empty()
            || self.fields.is_some()
            || self.sort.is_some()
            || self.limit.is_some()
            || self.count
    }

    /// As a `plan::QueryArgs`.
    #[must_use]
    pub fn to_plan(
        &self,
        start: Option<&str>,
        end: Option<&str>,
        pattern: Option<&str>,
    ) -> crate::plan::QueryArgs {
        crate::plan::QueryArgs {
            filter: self.filter.clone(),
            pattern: pattern.map(str::to_string),
            fields: self.fields.clone(),
            sort: self.sort.clone(),
            limit: self.limit,
            count: self.count,
            start: start.map(str::to_string),
            end: end.map(str::to_string),
        }
    }
}

/// `--as` value types.
pub(super) const MEMORY_TYPES: [&str; 11] = [
    "u8", "u16", "u32", "u64", "i8", "i16", "i32", "i64", "f32", "f64", "ptr",
];
