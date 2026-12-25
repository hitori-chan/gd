//! Output formats of rows, and the view of a single object.
//!
//! Without a format asked for: `table` on a terminal, `compact` in a pipe.

mod code;
mod graph;
mod rows;
mod table;
mod text;

use serde_json::Value as Json;

use crate::error::{Error, Result};

pub use code::{render_addr, render_hexdump};
pub use graph::render_dot;
pub use table::render_object;
pub(crate) use text::is_blank;
pub use text::printable;

/// `-o`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Format {
    Table,
    Compact,
    Json,
    Jsonl,
    Csv,
    Tsv,
    Ids,
    Tree,
    C,
    Asm,
}

const FORMATS: [(&str, Format); 10] = [
    ("table", Format::Table),
    ("compact", Format::Compact),
    ("json", Format::Json),
    ("jsonl", Format::Jsonl),
    ("csv", Format::Csv),
    ("tsv", Format::Tsv),
    ("ids", Format::Ids),
    ("tree", Format::Tree),
    ("c", Format::C),
    ("asm", Format::Asm),
];

impl Format {
    /// A format by its name, in any case.
    pub fn parse(name: &str) -> Result<Format> {
        let lower = name.to_ascii_lowercase();
        let lower = match lower.as_str() {
            "ndjson" => "jsonl",
            "code" => "c",
            "assembly" => "asm",
            "count" => {
                return Err(Error::Usage(
                    "--count prints how many rows there are".into(),
                ));
            }
            other => other,
        };
        (FORMATS.iter().find(|(n, _)| *n == lower))
            .map(|&(_, format)| format)
            .ok_or_else(|| Error::Format(name.into()))
    }

    /// Every format's name.
    #[must_use]
    pub fn all() -> [&'static str; 10] {
        FORMATS.map(|(name, _)| name)
    }

    /// The format when none is asked for.
    #[must_use]
    pub fn auto(terminal: bool) -> Format {
        if terminal {
            Format::Table
        } else {
            Format::Compact
        }
    }

    /// For people: a terminal's, and a pipe's compact rows.
    #[must_use]
    pub fn is_human(self) -> bool {
        matches!(self, Format::Table | Format::Compact)
    }
}

/// The rows as text.
pub fn render(rows: &[Json], format: Format) -> Result<String> {
    let json = |e: serde_json::Error| Error::Other(format!("write JSON: {e}"));
    Ok(match format {
        Format::Table => table::render_table(rows),
        Format::Compact => rows::render_compact(rows),
        Format::Json => serde_json::to_string_pretty(rows).map_err(json)? + "\n",
        Format::Jsonl => {
            let mut out = Vec::new();
            for r in rows {
                serde_json::to_writer(&mut out, r).map_err(json)?;
                out.push(b'\n');
            }
            String::from_utf8(out).map_err(|e| Error::Other(format!("write JSON: {e}")))?
        }
        Format::Csv => rows::render_delimited(rows, ','),
        Format::Tsv => rows::render_delimited(rows, '\t'),
        Format::Ids => rows::render_ids(rows),
        Format::Tree => graph::render_tree(rows)?,
        Format::C => code::render_c(rows),
        Format::Asm => code::render_asm(rows),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    pub(super) fn fixture() -> Vec<Json> {
        vec![
            json!({"name": "main", "address": "00401000", "size": 78, "tags": ["entry", "auth"]}),
            json!({"address": "00401010", "bytes": "55", "mnemonic": "PUSH", "operands": ["RBP"]}),
            json!({"name": "helper", "address": "00401050", "call_site": "00401060", "depth": 1}),
        ]
    }

    #[test]
    fn formats_have_names() {
        for (name, format) in [
            ("TABLE", Format::Table),
            ("NDJson", Format::Jsonl),
            ("code", Format::C),
            ("Assembly", Format::Asm),
        ] {
            assert_eq!(Format::parse(name).unwrap(), format, "{name}");
        }
        assert_eq!(
            Format::all().join(" "),
            "table compact json jsonl csv tsv ids tree c asm"
        );
        let e = Format::parse("Count").unwrap_err();
        assert_eq!(e.to_string(), "--count prints how many rows there are");
        assert!(matches!(Format::parse("XML"), Err(Error::Format(f)) if f == "XML"));
        let auto = [true, false].map(Format::auto);
        assert_eq!(auto, [Format::Table, Format::Compact]);
        assert!(auto.iter().all(|f| f.is_human()) && !Format::Asm.is_human());
    }

    #[test]
    fn every_format_ends_its_last_line() {
        for f in Format::all() {
            let f = Format::parse(f).unwrap();
            if let Ok(out) = render(&fixture(), f) {
                assert!(
                    out.ends_with('\n') && !out.ends_with("\n\n"),
                    "{f:?}: {out:?}"
                );
            }
        }
    }

    #[test]
    fn jsonl_one_line_per_row() {
        let out = render(&fixture(), Format::Jsonl).unwrap();
        assert_eq!(out.lines().count(), 3);
        for line in out.lines() {
            serde_json::from_str::<Json>(line).unwrap();
        }
    }

    #[test]
    fn empty_table_is_no_results() {
        assert_eq!(render(&[], Format::Table).unwrap(), "no results\n");
        assert_eq!(render(&[], Format::Tree).unwrap(), "no results\n");
    }

    #[test]
    fn human_formats_escape_terminal_controls() {
        let rows = vec![json!({"address": "00401000", "value": "a\u{1b}[31mred\nx\u{9b}"})];
        for fmt in [Format::Table, Format::Compact] {
            let out = render(&rows, fmt).unwrap();
            assert!(
                !out.contains('\u{1b}') && !out.contains('\u{9b}'),
                "{fmt:?}: {out:?}"
            );
            assert!(out.contains("\\x1b[31mred\\nx\\x9b"), "{fmt:?}: {out:?}");
        }
        // Machine formats keep the exact bytes.
        assert!(render(&rows, Format::Jsonl).unwrap().contains("\\u001b"));
    }
}
