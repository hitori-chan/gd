//! Tools: scripts, batch, raw.

use serde_json::{Value as Json, json};

use std::path::Path;

use crate::app::{App, Session};
use crate::cli::{BatchArgs, Cli, Commands, RawArgs, ScriptCmd};
use anyhow::{Context, Result, anyhow};

// ── scripts ─────────────────────────────────────────────────────────────────

/// A script argument, absolute when it is a path: `./x`, `../x`, or a
/// file or dir that exists here (the bridge resolves relative paths in its
/// own working directory). Anything else is passed as is.
pub(crate) fn script_arg(arg: &str) -> String {
    let pathish = arg.starts_with("./")
        || arg.starts_with("../")
        || (!arg.starts_with('-') && !arg.is_empty() && std::path::Path::new(arg).exists());
    if pathish && !std::path::Path::new(arg).is_absolute() {
        crate::cmds::abs_path(arg)
    } else {
        arg.to_string()
    }
}

/// An `--expect PATH[:MIN_ROWS]` spec with PATH made absolute.
fn expect_spec(spec: &str) -> String {
    match spec.rsplit_once(':') {
        Some((path, n))
            if !path.is_empty() && !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()) =>
        {
            format!("{}:{n}", crate::cmds::abs_path(path))
        }
        _ => crate::cmds::abs_path(spec),
    }
}

pub fn script(app: &App, s: &mut Session, cmd: &ScriptCmd) -> Result<String> {
    let fmt = app.output_format(None);
    match cmd {
        ScriptCmd::Run {
            script,
            expect,
            allow_empty,
            args,
        } => {
            let mut path = find_script(app, script)?;
            if path.extension().is_some_and(|x| x == "java") {
                path = super::script_cache::compiled(app, s, &path)?;
            }
            let args: Vec<String> = args.iter().map(|a| script_arg(a)).collect();
            let mut payload = json!({"path": path.to_string_lossy(), "args": args});
            if !expect.is_empty() {
                let specs: Vec<String> = expect.iter().map(|e| expect_spec(e)).collect();
                payload["expect"] = json!(specs);
                payload["allow_empty"] = json!(allow_empty);
            }
            let d = s.client.call("script_run", payload)?;
            if app.format_explicit() {
                return crate::cmds::object(app, &d);
            }
            // What the script printed, as it printed it (its own format, on
            // a pipe too), then the files it was expected to write.
            let mut out = d
                .get("output")
                .and_then(Json::as_str)
                .unwrap_or("")
                .to_string();
            if !out.is_empty() && !out.ends_with('\n') {
                out.push('\n');
            }
            if let Some(files) = d.get("artifacts").and_then(Json::as_array)
                && !files.is_empty()
            {
                out.push_str(&crate::render::render(files, fmt)?);
            }
            Ok(out)
        }
        ScriptCmd::Ls { .. } => unreachable!("script ls runs without a bridge"),
    }
}

/// A script argument as written: a path, or a bare name (`Foo`,
/// `Foo.java`) in scripts_dir, then among Ghidra's own scripts.
fn find_script(app: &App, script: &Path) -> Result<std::path::PathBuf> {
    if script.exists() || script.components().count() != 1 {
        return script
            .canonicalize()
            .with_context(|| format!("cannot resolve script {}", script.display()));
    }
    let name = script.to_string_lossy();
    let names = if name.ends_with(".java") || name.ends_with(".class") {
        vec![name.to_string()]
    } else {
        vec![format!("{name}.java"), format!("{name}.class")]
    };
    let mut dirs = vec![app.config.scripts_dir()];
    if let Ok(g) = app.ghidra() {
        dirs.extend(super::script_cache::bundled_dirs(&g));
    }
    dirs.iter()
        .flat_map(|d| names.iter().map(move |n| d.join(n)))
        .find(|p| p.is_file())
        .ok_or_else(|| {
            anyhow!(
                "no script {name} in scripts_dir ({}) or Ghidra's scripts (`gd script ls PATTERN` finds one)",
                crate::config::tilde(&app.config.scripts_dir())
            )
        })
}

/// `script ls [PATTERN]`: scripts_dir's scripts, then Ghidra's bundled
/// ones, by name with the first sentence of their header comment.
pub fn script_list(app: &App, pattern: Option<&str>, full: &Commands) -> Result<String> {
    let mut rows: Vec<Json> = Vec::new();
    let mut seen = std::collections::HashSet::new();
    let mut add = |dir: &Path, bundled: bool, rows: &mut Vec<Json>| {
        let Ok(rd) = std::fs::read_dir(dir) else {
            return;
        };
        let mut files: Vec<std::path::PathBuf> = rd.flatten().map(|e| e.path()).collect();
        files.sort();
        for f in files {
            let ext = f.extension().and_then(|x| x.to_str()).unwrap_or("");
            let Some(stem) = f.file_stem().map(|s| s.to_string_lossy().into_owned()) else {
                continue;
            };
            if !matches!(ext, "java" | "class") || !seen.insert(stem.clone()) {
                continue;
            }
            let mut row = serde_json::Map::new();
            row.insert("name".into(), json!(stem));
            if let Some(d) = script_description(&f) {
                row.insert("description".into(), json!(d));
            }
            if bundled {
                row.insert("bundled".into(), json!(true));
            } else {
                row.insert("path".into(), json!(f.to_string_lossy()));
            }
            rows.push(Json::Object(row));
        }
    };
    add(&app.config.scripts_dir(), false, &mut rows);
    if let Ok(g) = app.ghidra() {
        for d in super::script_cache::bundled_dirs(&g) {
            add(&d, true, &mut rows);
        }
    }
    if let Some(p) = pattern.map(str::to_lowercase) {
        let has = |r: &Json, k: &str| {
            r.get(k)
                .and_then(Json::as_str)
                .is_some_and(|v| v.to_lowercase().contains(&p))
        };
        rows.retain(|r| has(r, "name") || has(r, "description"));
    }
    crate::cmds::rows(app, full, rows, app.output_format(None))
}

/// A GhidraScript's description: the first sentence of its leading `//`
/// comment block (Ghidra's script manager shows the same block).
fn script_description(path: &Path) -> Option<String> {
    if path.extension().is_none_or(|x| x != "java") {
        return None;
    }
    let text = std::fs::read_to_string(path).ok()?;
    let mut lines = Vec::new();
    for l in text.lines().map(str::trim) {
        match l.strip_prefix("//") {
            Some(c) if c.starts_with('@') => {}
            Some(c) => lines.push(c.trim()),
            // Past the header: code without a description.
            None if lines.is_empty() && (l.starts_with("import ") || l.starts_with("public ")) => {
                break;
            }
            None if lines.is_empty() => {}
            None => break,
        }
    }
    let text = lines.join(" ");
    let first = text.split_inclusive(". ").next()?.trim();
    if first.chars().count() <= 160 {
        return (!first.is_empty()).then(|| first.to_string());
    }
    // Cut at a word: "… Make sure your table entry…".
    let cut: String = first.chars().take(160).collect();
    let cut = cut.rsplit_once(' ').map_or(cut.as_str(), |(head, _)| head);
    Some(format!("{cut}…"))
}

// ── batch ───────────────────────────────────────────────────────────────────

pub fn batch(app: &App, session: &mut Option<Session>, a: &BatchArgs) -> Result<String> {
    let text = crate::cmds::input_text(Some(&a.file), "batch")?;
    use std::io::Write;
    let mut failed: Vec<usize> = Vec::new();
    let mut stdout = std::io::stdout().lock();
    let lines: Vec<(usize, &str)> = text
        .lines()
        .map(str::trim)
        .enumerate()
        .filter(|(_, l)| !l.is_empty() && !l.starts_with('#'))
        .collect();
    let mut stopped_at = None;
    for (n, &(i, line)) in lines.iter().enumerate() {
        // Each command's output under `# command`, the batch's own comment
        // syntax: which output is whose stays clear (an empty one too).
        let written = writeln!(stdout, "# {line}").and_then(|()| stdout.flush());
        if written
            .as_ref()
            .is_err_and(|e| e.kind() == std::io::ErrorKind::BrokenPipe)
        {
            return Ok(String::new());
        }
        let result = batch_tokens(line)
            .and_then(|tokens| {
                // `gd fn ls` too, as pasted from a shell.
                let skip = usize::from(tokens.first().is_some_and(|t| t == "gd"));
                let argv = std::iter::once("gd".to_string()).chain(tokens.into_iter().skip(skip));
                // clap's first line says what is wrong ("unexpected
                // argument '--bogus' found"); its usage block would bury it.
                crate::cli::try_parse_from(argv).map_err(|e| {
                    let msg = e.to_string();
                    let first = msg.lines().next().unwrap_or("bad command");
                    let tips: Vec<&str> = msg
                        .lines()
                        .filter_map(|l| l.trim().strip_prefix("tip: "))
                        .collect();
                    let first = first.trim_start_matches("error: ");
                    if tips.is_empty() {
                        anyhow!("{first}")
                    } else {
                        anyhow!("{first} ({})", tips.join("; "))
                    }
                })
            })
            .and_then(|cli| batch_line_app(app, cli))
            .and_then(|line_app| {
                if line_app.cli.command.requires_bridge() {
                    line_session(&line_app, session)?;
                }
                crate::cmds::run(&line_app, session, &line_app.cli.command)
            });
        match result {
            // Stream each line's output as it completes (long batches show
            // progress; nothing accumulates in memory).
            Ok(s) => {
                let written = stdout.write_all(s.as_bytes()).and_then(|()| stdout.flush());
                crate::notes::flush();
                if let Err(e) = written {
                    if e.kind() == std::io::ErrorKind::BrokenPipe {
                        return Ok(String::new()); // reader went away: stop quietly
                    }
                    return Err(anyhow!("write stdout: {e}"));
                }
            }
            Err(e) => {
                failed.push(i + 1);
                // as main prints an error: the message, then its ways on
                eprintln!("error: line {}: {e:#}", i + 1);
                for t in e
                    .downcast_ref::<crate::error::Error>()
                    .map(crate::error::Error::hints)
                    .unwrap_or_default()
                {
                    eprintln!("  tip: {t}");
                }
                if crate::watch::interrupted() || (!a.keep_going && n + 1 < lines.len()) {
                    stopped_at = Some(i + 1);
                    break;
                }
            }
        }
    }
    if let Some(at) = stopped_at {
        return Err(crate::error::Error::hinted(
            crate::error::Code::Internal,
            format!("batch stopped at line {at}"),
            ["--keep-going runs the rest"],
        )
        .into());
    }
    if !failed.is_empty() {
        let list: Vec<String> = failed.iter().map(ToString::to_string).collect();
        let s = if failed.len() == 1 { "" } else { "s" };
        return Err(anyhow!(
            "{} of {} commands failed: line{s} {}",
            failed.len(),
            lines.len(),
            list.join(", ")
        ));
    }
    Ok(String::new())
}

/// Per-line context: the line's own global flags (`-d`, `-o`, `--json`,
/// …) win; unset ones inherit from the outer invocation. The workspace is
/// read again: a line's `open` may have added an alias.
fn batch_line_app(outer: &App, mut cli: Cli) -> Result<App> {
    if matches!(cli.command, Commands::Batch(_)) {
        return Err(anyhow!("nested `batch` is not allowed"));
    }
    cli.db = cli.db.or_else(|| outer.cli.db.clone());
    if cli.format.is_none() && !cli.json {
        cli.format = outer.cli.format;
        cli.json = outer.cli.json;
    }
    cli.quiet |= outer.cli.quiet;
    cli.verbose = cli.verbose.max(outer.cli.verbose);
    cli.timeout = cli.timeout.or(outer.cli.timeout);
    App::with_config(cli, outer.config.clone())
}

/// The line's program: the batch's bridge scoped to it, or, in another
/// project, that project's bridge.
fn line_session(app: &App, session: &mut Option<Session>) -> Result<()> {
    let t = app.db()?;
    match session {
        Some(s) if s.project == t.project => s.turn_to(t.program),
        _ => *session = Some(Session::open(app, t.project, t.program)?),
    }
    Ok(())
}

/// Split a batch line like a shell: whitespace separates words, `'…'` is
/// literal, `"…"` honours `\"` and `\\`, `$'…'` honours `\n`, `\t`, `\r`,
/// `\\`, `\'` and `\"`, a backslash escapes the next character, and a word
/// starting with `#` begins a comment. An unquoted `{` starting a word runs
/// to the end of the line (raw JSON args need no quoting).
pub(crate) fn batch_tokens(line: &str) -> Result<Vec<String>> {
    let unterminated = || anyhow!("unterminated quote in batch line: {line}");
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut word = false;
    let mut chars = line.char_indices();
    while let Some((i, c)) = chars.next() {
        match c {
            c if c.is_whitespace() => {
                if word {
                    out.push(std::mem::take(&mut cur));
                    word = false;
                }
            }
            '{' if !word => {
                out.push(line[i..].trim_end().to_string());
                return Ok(out);
            }
            '#' if !word => break,
            '$' if !word && line[i + 1..].starts_with('\'') => {
                word = true;
                chars.next();
                loop {
                    match chars.next() {
                        Some((_, '\'')) => break,
                        Some((_, '\\')) => match chars.next() {
                            Some((_, 'n')) => cur.push('\n'),
                            Some((_, 't')) => cur.push('\t'),
                            Some((_, 'r')) => cur.push('\r'),
                            Some((_, ch @ ('\'' | '"' | '\\'))) => cur.push(ch),
                            Some((_, ch)) => {
                                return Err(anyhow!("unknown escape \\{ch} in $'…': {line}"));
                            }
                            None => return Err(unterminated()),
                        },
                        Some((_, ch)) => cur.push(ch),
                        None => return Err(unterminated()),
                    }
                }
            }
            '\'' => {
                word = true;
                loop {
                    match chars.next() {
                        Some((_, '\'')) => break,
                        Some((_, ch)) => cur.push(ch),
                        None => return Err(unterminated()),
                    }
                }
            }
            '"' => {
                word = true;
                loop {
                    match chars.next() {
                        Some((_, '"')) => break,
                        Some((_, '\\')) => match chars.next() {
                            Some((_, ch @ ('"' | '\\'))) => cur.push(ch),
                            Some((_, ch)) => {
                                cur.push('\\');
                                cur.push(ch);
                            }
                            None => return Err(unterminated()),
                        },
                        Some((_, ch)) => cur.push(ch),
                        None => return Err(unterminated()),
                    }
                }
            }
            '\\' => {
                word = true;
                if let Some((_, ch)) = chars.next() {
                    cur.push(ch);
                }
            }
            c => {
                word = true;
                cur.push(c);
            }
        }
    }
    if word {
        out.push(cur);
    }
    Ok(out)
}

// ── raw ─────────────────────────────────────────────────────────────────────

pub fn raw(app: &App, s: &mut Session, a: &RawArgs, full: &Commands) -> Result<String> {
    let fmt = app.output_format(None);
    // No command: the bridge's command table (`help`, the source of truth).
    let Some(cmd) = &a.command else {
        let h = s.client.call("help", Json::Null)?;
        return crate::cmds::reply(app, full, h, fmt);
    };
    let args: Json = serde_json::from_str(&a.json_args)
        .map_err(|e| crate::error::Error::Usage(format!("invalid JSON args: {e}")))?;
    let d = s.client.call(cmd, args)?;
    if a.q.any() && d.get("rows").is_some_and(Json::is_array) {
        return crate::cmds::reply(app, full, d, fmt);
    }
    crate::cmds::object(app, &d)
}

#[cfg(test)]
mod tests {
    use super::batch_tokens;

    #[test]
    fn plain_tokens() {
        assert_eq!(
            batch_tokens("fn ls --limit 3").unwrap(),
            vec!["fn", "ls", "--limit", "3"]
        );
    }

    #[test]
    fn json_tail_is_one_token() {
        assert_eq!(
            batch_tokens(r#"raw functions {"limit": 5, "filter": "a b"}"#).unwrap(),
            vec!["raw", "functions", r#"{"limit": 5, "filter": "a b"}"#]
        );
    }

    #[test]
    fn a_word_starting_with_a_hash_begins_a_comment() {
        assert_eq!(
            batch_tokens("cfg get limit # why").unwrap(),
            ["cfg", "get", "limit"]
        );
        assert_eq!(
            batch_tokens("find str '#define' a#b").unwrap(),
            ["find", "str", "#define", "a#b"]
        );
    }

    #[test]
    fn ansi_c_quotes_hold_line_breaks() {
        assert_eq!(
            batch_tokens(r"cmt set main $'two\nlines, it\'s a \\'").unwrap(),
            ["cmt", "set", "main", "two\nlines, it's a \\"]
        );
        assert_eq!(
            batch_tokens("sym rename a$b $c").unwrap()[2..],
            ["a$b", "$c"]
        );
        assert!(batch_tokens(r"x $'\q'").is_err());
        assert!(batch_tokens(r"x $'open").is_err());
    }

    #[test]
    fn quotes_and_escapes() {
        assert_eq!(
            batch_tokens(r#"cmt set main "two words" --kind post"#).unwrap(),
            vec!["cmt", "set", "main", "two words", "--kind", "post"]
        );
        assert_eq!(
            batch_tokens(r#"x 'it''s' "a \"q\" \n" b\ c"#).unwrap(),
            vec!["x", "its", r#"a "q" \n"#, "b c"]
        );
        assert!(batch_tokens(r#"x "open"#).is_err());
        assert_eq!(batch_tokens("x {").unwrap(), vec!["x", "{"]);
    }

    #[test]
    fn script_args_become_absolute_when_paths() {
        use super::script_arg;
        let cwd = std::env::current_dir().unwrap();
        assert_eq!(
            script_arg("./out.json"),
            cwd.join("out.json").to_string_lossy()
        );
        assert_eq!(
            script_arg("Cargo.toml"),
            cwd.join("Cargo.toml").to_string_lossy()
        );
        assert_eq!(script_arg("--verbose"), "--verbose");
        assert_eq!(script_arg("0x401000"), "0x401000");
        assert_eq!(script_arg("/abs/path"), "/abs/path");
    }
}
