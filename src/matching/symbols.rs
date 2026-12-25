//! Symbols as two builds have them.

use std::collections::HashSet;

use super::fingerprint::Function;

/// Both have a symbol, and none is the other's.
#[must_use]
pub fn apart(f: &Function, g: &Function) -> bool {
    let keys = |f: &Function| -> HashSet<String> {
        let own = f.symbols.iter().filter(|s| !numbered(s));
        own.map(|s| symbol_key(s).to_string())
            .chain(f.import.clone())
            .collect()
    };
    let (x, y) = (keys(f), keys(g));
    !x.is_empty() && !y.is_empty() && x.is_disjoint(&y)
}

/// The compiler numbers these as it makes them: another build's of one name
/// is another function.
pub fn numbered(symbol: &str) -> bool {
    symbol
        .trim_start_matches('_')
        .strip_prefix("OUTLINED_FUNCTION_")
        .is_some_and(|n| !n.is_empty() && n.bytes().all(|c| c.is_ascii_digit()))
}

/// A symbol without the number a link adds to a local one's (`….4105`).
#[must_use]
pub fn symbol_key(s: &str) -> &str {
    match s.rsplit_once('.') {
        Some((base, n))
            if !base.is_empty() && !n.is_empty() && n.bytes().all(|c| c.is_ascii_digit()) =>
        {
            base
        }
        _ => s,
    }
}
