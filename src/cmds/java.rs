//! `gd java`: Java statements run on the program. The bridge compiles and
//! runs them; the code is read, and the answer and the errors laid out, here.

use std::path::Path;

use anyhow::Result;
use serde_json::{Value as Json, json};

use super::{input_text, note, object_fields, print, reply, tools::script_arg};
use crate::app::{App, Session};
use crate::cli::{Commands, JavaArgs};
use crate::error::Error;
use crate::proto::ErrAt;
use crate::render::Format;

pub fn java(app: &App, s: &mut Session, a: &JavaArgs, full: &Commands) -> Result<String> {
    let what = "java takes CODE, -F FILE or the code on stdin";
    let code = match (&a.code, &a.file) {
        (Some(c), _) if c != "-" => c.clone(),
        (_, f) => input_text(f.as_deref(), what)?,
    };
    if code.trim().is_empty() {
        return Err(Error::Usage(format!("{what}: it is empty")).into());
    }
    let file = a.file.as_deref().filter(|f| *f != Path::new("-"));
    let args: Vec<String> = a.args.iter().map(|x| script_arg(x)).collect();
    let mut d = s
        .client
        .call(
            "java",
            json!({"code": code, "args": args, "title": title(&code, file),
                   "timeout_secs": app.decompile_timeout()}),
        )
        .map_err(|e| match e {
            Error::Wire(mut w) => {
                print(w.output.take().as_deref().unwrap_or_default());
                if !w.at.is_empty() {
                    w.msg = failure(&w.at, &code, file);
                }
                Error::Wire(w)
            }
            e => e,
        })?;
    print(d["output"].as_str().unwrap_or_default());
    if d["rows"].is_array() {
        return reply(app, full, d, app.output_format(None));
    }
    let object = d["object"].take();
    let (mut q, fields) = (a.q.clone(), a.q.fields.as_deref());
    if object.is_object() {
        q.fields = None;
    }
    if q.any() {
        note(
            app,
            "the answer is no list of rows: the list options change nothing",
        );
    }
    if object.is_object() {
        return object_fields(app, &object, fields);
    }
    let json = matches!(app.output_format(None), Format::Json | Format::Jsonl);
    Ok(match d["value"].take() {
        Json::Null => String::new(),
        Json::String(s) if !json && s.ends_with('\n') => s,
        Json::String(s) if !json => s + "\n",
        v => format!("{v}\n"),
    })
}

/// `s`, `n` characters of it at most.
fn clip(s: &str, n: usize) -> String {
    if s.chars().count() <= n {
        return s.to_string();
    }
    s.chars().take(n - 1).chain(['…']).collect()
}

/// What `undo --list` calls the code's writes: its file, or its first line
/// that does something.
fn title(code: &str, file: Option<&Path>) -> String {
    if let Some(name) = file.and_then(Path::file_name) {
        return name.to_string_lossy().into_owned();
    }
    let line = code
        .lines()
        .map(str::trim)
        .find(|l| !l.is_empty() && !l.starts_with("//") && !l.starts_with("import "));
    clip(line.unwrap_or_default(), 60)
}

/// The code's wrong lines, each with its text: ``line 3 (`for (…)`): …``.
fn failure(at: &[ErrAt], code: &str, file: Option<&Path>) -> String {
    const SHOWN: usize = 5;
    let name = file.map_or_else(String::new, |f| format!("{} ", f.display()));
    let mut lines: Vec<String> = at
        .iter()
        .take(SHOWN)
        .map(|e| {
            let text = clip(
                code.lines().nth(e.line.max(1) - 1).unwrap_or("").trim(),
                100,
            );
            let text = if text.is_empty() {
                text
            } else {
                format!(" (`{text}`)")
            };
            format!("{name}line {}{text}: {}", e.line, e.msg)
        })
        .collect();
    if at.len() > SHOWN {
        lines.push(format!("… {} more errors", at.len() - SHOWN));
    }
    lines.join("\n")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(line: usize, msg: &str) -> ErrAt {
        ErrAt {
            line,
            msg: msg.into(),
        }
    }

    #[test]
    fn failures_quote_their_lines() {
        let code = "int x = 1;\n\n  f.getNam();\n";
        assert_eq!(
            failure(&[at(3, "no method"), at(2, "m")], code, None),
            "line 3 (`f.getNam();`): no method\nline 2: m"
        );
        assert_eq!(
            failure(&[at(1, "m")], code, Some(Path::new("a/b.java"))),
            "a/b.java line 1 (`int x = 1;`): m"
        );
        let many: Vec<ErrAt> = (1..8).map(|_| at(1, "m")).collect();
        assert!(failure(&many, "x", None).ends_with("\n… 2 more errors"));
    }

    #[test]
    fn writes_are_named_by_the_code() {
        let code = "// why\nimport java.util.List;\n\n  f.setName(\"x\");\n";
        assert_eq!(title(code, None), "f.setName(\"x\");");
        assert_eq!(title(code, Some(Path::new("a/b.java"))), "b.java");
        assert_eq!(title(&"é".repeat(80), None).chars().count(), 60);
    }
}
