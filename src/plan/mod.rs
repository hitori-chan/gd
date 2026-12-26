//! Query planning: what the bridge fetches (`fetch`) vs what the client does
//! (`post`). Single home for the fetch rules:
//!
//! * sort/count need the full (server-filtered) dataset — no bridge cap;
//! * an exact pushdown (`field~v` on the bridge field) ships only matching
//!   rows and may carry the row cap server-side; superset pushdowns never cap;
//! * the cap is `--limit`, else the default, on what is shown: a filter or a
//!   sort narrows the rows, never lifts it; a count sees every row;
//! * the client pipeline is authoritative in every case.

mod rows;

pub use rows::{Columns, Order, Post, drop_repeats, project_object};

use crate::error::{Error, Result};
use rda_common::filter::Filter;
use serde_json::Value as Json;

/// Shared query options as passed by the CLI layer.
#[derive(Debug, Clone, Default)]
pub struct QueryArgs {
    /// `-f` expressions, all of which a row must match.
    pub filter: Vec<String>,
    /// `ls PATTERN`: the bridge field contains it, or matches it when it is
    /// a regular expression (any case); ANDed with `filter`.
    pub pattern: Option<String>,
    pub fields: Option<String>,
    pub sort: Option<String>,
    /// `Some(0)` = all rows (convention); `None` = config default.
    pub limit: Option<usize>,
    pub count: bool,
    /// Server-side start/end for functions/defined_data ranges.
    pub start: Option<String>,
    pub end: Option<String>,
}

/// Server-side fetch parameters.
#[derive(Debug, Clone, Default)]
pub struct Fetch {
    /// Row cap (None = uncapped).
    pub limit: Option<usize>,
    /// Case-insensitive substring pre-filter on the bridge field.
    pub filter: Option<String>,
    /// Server-side page start.
    pub start: Option<String>,
    pub end: Option<String>,
    /// Only the matching-row total is needed (no rows): the client pipeline
    /// cannot change membership. Bridges that honour it reply
    /// `{"total":N,"count_only":true}`; others send rows as usual.
    pub count_only: bool,
    /// The `kind`s of row the filter can keep (None: any).
    pub kinds: Option<Vec<String>>,
}

/// A full plan.
#[derive(Debug)]
pub struct Plan {
    pub fetch: Fetch,
    pub post: Post,
}

impl Plan {
    /// Build a plan. `bridge_field`: the row field the bridge `filter`
    /// argument matches (None = no pushdown possible).
    pub fn build(
        args: &QueryArgs,
        default_limit: Option<usize>,
        bridge_field: Option<&str>,
    ) -> Result<Plan> {
        let full_scan = args.sort.is_some() || args.count;

        // Everything wrong with a filter is an error here, before anything is
        // fetched.
        let pattern = match &args.pattern {
            Some(p) => pattern_filter(p, bridge_field.unwrap_or("name"))?,
            None => None,
        };
        let mut filters: Vec<Filter> = pattern.into_iter().collect();
        for f in &args.filter {
            filters.push(Filter::parse(f)?);
        }
        let filter = filters.into_iter().reduce(Filter::and);
        let cap = cap(args, default_limit);
        let pushed = (filter.as_ref().zip(bridge_field)).and_then(|(f, field)| f.text_for(field));
        let exact = pushed.as_ref().is_some_and(|(_, whole)| *whole);

        // The bridge pages only what the client pipeline leaves as it is:
        // no sort or count, and no filter but one the bridge applies.
        let whole = !full_scan && (filter.is_none() || exact);
        let fetch = Fetch {
            limit: cap.filter(|_| whole),
            filter: pushed.map(|(text, _)| text),
            start: args.start.clone(),
            end: args.end.clone(),
            count_only: args.count && (filter.is_none() || exact),
            kinds: filter.as_ref().and_then(|f| f.choices("kind")),
        };
        let post = Post {
            filter,
            fields: args.fields.as_deref().map(Columns::parse).transpose()?,
            sort: args.sort.as_deref().map(Order::parse),
            limit: cap,
            count_only: args.count,
            hint: args.limit.is_none() && cap.is_some(),
        };
        Ok(Plan { fetch, post })
    }

    /// The pipeline for rows that came without a plan's `fetch` (made here,
    /// or by a command that takes no paging): every option runs here.
    pub fn local(args: &QueryArgs, default_limit: Option<usize>) -> Result<Post> {
        Ok(Self::build(args, default_limit, None)?.post)
    }
}

/// The rows shown: `--limit` (0 = all), else the default; a count sees
/// every row.
fn cap(args: &QueryArgs, default_limit: Option<usize>) -> Option<usize> {
    match args.limit {
        Some(n) => (n > 0).then_some(n),
        None => default_limit.filter(|_| !args.count),
    }
}

/// `ls PATTERN`: `field` contains it, or matches it when it is a regular
/// expression (`is_regex`: `a|b|c`, `^init`), any case. In a name, `*` is
/// any text (`fn ls '*hrottl*'`, `'AGX*Queue'`); a string's or a comment's
/// text holds `*` as itself. A `*` matches the character too, so the rows
/// are those of the plain text and maybe more; a part of the name still
/// goes to the bridge. An empty alternative (`a|`) would match every row: an error.
fn pattern_filter(p: &str, field: &str) -> Result<Option<Filter>> {
    if is_regex(p) {
        if p.split('|').any(str::is_empty) || p.contains("(|") || p.contains("|)") {
            return Err(Error::Usage(format!(
                "PATTERN {p:?}: an empty alternative matches every {field}; drop the extra |"
            )));
        }
        return Ok(Some(Filter::matching(field, p)?));
    }
    if !matches!(field, "name" | "class") || !p.contains('*') {
        return Ok(Some(Filter::containing(field, p)));
    }
    let parts: Vec<&str> = p.split('*').filter(|s| !s.is_empty()).collect();
    let Some(longest) = parts.iter().max_by_key(|s| s.len()) else {
        return Ok(None);
    };
    let longest = Filter::containing(field, longest);
    if parts.len() == 1 {
        return Ok(Some(longest));
    }
    let any: Vec<String> = parts.iter().map(|s| regex::escape(s)).collect();
    Ok(Some(longest.and(Filter::matching(field, &any.join(".*"))?)))
}

/// A PATTERN written as a regular expression (`a|b|c`, `^init`, `x$`,
/// `(?i)…`, `f[0-9]`, `a.*b`) that compiles as one. Names that hold such
/// characters stay text: an Objective-C method (`-[Cls sel:]`), a C++
/// operator (`operator|`), a `$` inside a name (`objc_msgSend$save:`).
#[must_use]
pub fn is_regex(p: &str) -> bool {
    if p.starts_with("-[") || p.starts_with("+[") || p.contains("operator") {
        return false;
    }
    let looks = p.contains('|')
        || p.starts_with('^')
        || (p.ends_with('$') && !p.ends_with("\\$"))
        || p.contains("(?")
        || p.contains(".*")
        || p.contains(".+")
        || p.contains('\\')
        || p.contains('?')
        || p.contains('+')
        || p.find('[').is_some_and(|i| p[i..].contains(']'));
    looks && regex::Regex::new(p).is_ok()
}

/// Build the bridge `args` JSON object from a Fetch for a list command that
/// takes (limit, filter[, start, end, tags, untagged]).
pub fn fetch_to_value(fetch: &Fetch, extra: serde_json::Map<String, Json>) -> Json {
    let mut m = serde_json::Map::new();
    // Always explicit (0 = all): absent, it means the bridge's own default,
    // which would cut a sort or a count.
    m.insert("limit".into(), Json::from(fetch.limit.unwrap_or(0)));
    if fetch.count_only {
        m.insert("count_only".into(), Json::Bool(true));
    }
    if let Some(f) = &fetch.filter {
        m.insert("filter".into(), Json::from(f.as_str()));
    }
    if let Some(s) = &fetch.start {
        m.insert("start".into(), Json::from(s.as_str()));
    }
    if let Some(e) = &fetch.end {
        m.insert("end".into(), Json::from(e.as_str()));
    }
    if let Some(k) = &fetch.kinds {
        m.insert("kinds".into(), Json::from(k.clone()));
    }
    for (k, v) in extra {
        m.insert(k, v);
    }
    Json::Object(m)
}

#[cfg(test)]
mod tests;
