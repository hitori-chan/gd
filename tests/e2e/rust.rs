//! Rust programs: their literals, which have no NUL between them.

use crate::harness::*;

#[test]
fn rust() {
    subject("rust", &[], phases![literals, again, copied]);
}

/// What `literals.rs` has, in the order of its addresses.
const LITERALS: [&str; 17] = [
    "north by northwest",
    "south of the border",
    "east of eden",
    "west side story",
    "crimson",
    "ultramarine",
    "chartreuse",
    "vermilion",
    "aquamarine",
    "burnt sienna",
    "transparent",
    " of ",
    " files are left to send",
    "connection refused",
    "broken pipe",
    "already exists",
    "other error",
];

fn strings(program: &str) -> Vec<String> {
    let mut all: Vec<String> = rows(&gd_ok(&["str", "ls", "-d", program]))
        .iter()
        .map(|r| r["value"].as_str().unwrap().to_string())
        .collect();
    // core::fmt's "00" to "99", which code points into the middle of.
    let digits = all.pop().unwrap_or_default();
    assert!(
        digits.starts_with("000102") && digits.len() == 200,
        "{digits}"
    );
    all
}

/// Each a string of its own: by the length in the code, in a table of
/// slices, in what a `match` became, in a format string's template.
fn literals() {
    let out = gd_ok(&["open", "literals.so", "-o", "json"]);
    assert_eq!(json_obj("open", &out)["rust_literals"], 17, "{out}");
    assert_eq!(strings("literals"), LITERALS);
    let say = gd_ok(&["dec", "say"]);
    assert!(say.contains("emit(\"broken pipe\",0xb)"), "{say}");
    let left = gd_ok(&["dec", "left"]);
    assert!(
        left.contains("&fmt____of____files_are_left_to_send_"),
        "{left}"
    );
    // None of it is the user's work.
    let work = gd_ok(&["export"]);
    assert!(work.lines().all(|l| l.starts_with('#')), "{work}");
}

/// Analysed again, nothing is found that isn't there already, and data
/// someone gave a type keeps it.
fn again() {
    let at = first_row(&gd_ok(&["str", "ls", "broken pipe"]))["address"]
        .as_str()
        .unwrap()
        .to_string();
    gd_ok(&["type", "apply", &at, "char[6]"]);
    let out = gd_ok(&["open", "literals", "--analyze", "-o", "json"]);
    assert!(
        json_obj("open", &out)["rust_literals"].is_null(),
        "found again: {out}"
    );
    let row = first_row(&gd_ok(&["mem", "data", "--start", &at, "--limit", "1"]));
    assert_eq!(row["type"], "char[6]", "{row}");
    let mut all = strings("literals");
    let i = all.iter().position(|s| s == "broken").unwrap();
    all[i] = "broken pipe".into();
    assert_eq!(all, LITERALS);
}

/// arm64: one the code copies, part of it from the data and the rest as a
/// number.
fn copied() {
    gd_ok(&["open", "literals_arm64.so"]);
    let mut all = LITERALS.to_vec();
    all.push("files sent");
    assert_eq!(strings("literals_arm64"), all);
}
