use super::help::GROUPS;
use super::query::size;
use super::*;

#[test]
fn menu_is_brief() {
    let help = command().render_help().to_string();
    let head = "Ghidra from the command line\n\nUsage: gd [OPTIONS] <COMMAND>\n\nProgram:\n";
    assert!(help.starts_with(head), "{help}");
    // every command on a line of its own, its description one short line
    for c in Cli::command()
        .get_subcommands()
        .filter(|c| !c.is_hide_set())
    {
        let about = c.get_about().map(ToString::to_string).unwrap_or_default();
        let line = format!("  {:<6}  {about}\n", c.get_name());
        assert!(help.contains(&line), "{line}");
        assert!(about.len() <= 60 && !about.contains(':'), "{about}");
    }
    for line in help.lines() {
        assert!(line.chars().count() <= 110, "too wide: {line}");
    }
    assert!(help.ends_with("for the syntax.\n"), "{help}");
    assert!(!help.contains("  raw "), "raw is hidden: {help}");
}

#[test]
fn every_command_in_one_group() {
    let root = Cli::command();
    for c in root.get_subcommands().filter(|c| !c.is_hide_set()) {
        let n = GROUPS
            .iter()
            .filter(|g| g.1.contains(&c.get_name()))
            .count();
        assert_eq!(n, 1, "{} is in {n} groups", c.get_name());
    }
    for (_, names) in GROUPS {
        for n in *names {
            assert!(
                root.find_subcommand(n).is_some() || *n == "setup",
                "group names {n}, which isn't a command"
            );
        }
    }
}

#[test]
fn examples_name_commands() {
    let root = Cli::command();
    for (path, lines) in EXAMPLES {
        let mut c = &root;
        for w in path.split(' ') {
            c = c
                .find_subcommand(w)
                .unwrap_or_else(|| panic!("examples for {path}: no {w}"));
        }
        assert!(lines[0].0.starts_with(&format!("gd {path}")), "{path}");
        for (cmd, _) in *lines {
            // each example parses (a pipe's first command)
            let first = cmd.split(" | ").next().unwrap();
            let words = crate::cmds::tools::batch_tokens(first).unwrap();
            try_parse_from(&words).unwrap_or_else(|e| panic!("{cmd}: {e}"));
        }
    }
}

#[test]
fn every_argument_says_what_it_is() {
    fn walk(c: &clap::Command, path: &str, out: &mut Vec<String>) {
        for a in c.get_arguments() {
            let builtin = matches!(a.get_id().as_str(), "help" | "version");
            if !builtin && !a.is_hide_set() && a.get_help().is_none() {
                out.push(format!("{path} {}", a.get_id()));
            }
        }
        for s in c.get_subcommands().filter(|s| !s.is_hide_set()) {
            walk(s, &format!("{path} {}", s.get_name()), out);
        }
    }
    let mut missing = Vec::new();
    walk(&command(), "gd", &mut missing);
    assert!(
        missing.is_empty(),
        "arguments without help:\n{}",
        missing.join("\n")
    );
}

#[test]
fn no_argument_shares_an_id_with_a_global_flag() {
    // A shared id fills the argument from the global flag (`gd -d x
    // use` set x) and rejects the flag after the subcommand.
    fn walk(c: &clap::Command, globals: &[String], path: &str, out: &mut Vec<String>) {
        for a in c.get_arguments().filter(|a| !a.is_global_set()) {
            if globals.iter().any(|g| g == a.get_id().as_str()) {
                out.push(format!("{path} {}", a.get_id()));
            }
        }
        for s in c.get_subcommands() {
            walk(s, globals, &format!("{path} {}", s.get_name()), out);
        }
    }
    let root = command();
    let globals: Vec<String> = root
        .get_arguments()
        .filter(|a| a.is_global_set())
        .map(|a| a.get_id().to_string())
        .collect();
    let mut clash = Vec::new();
    for s in root.get_subcommands() {
        walk(s, &globals, &format!("gd {}", s.get_name()), &mut clash);
    }
    assert!(
        clash.is_empty(),
        "ids shared with global flags:\n{}",
        clash.join("\n")
    );
    let cli = try_parse_from(["gd", "-d", "x86", "use"]).unwrap();
    assert!(matches!(cli.command, Commands::Use { db: None }));
    assert_eq!(cli.db.as_deref(), Some("x86"));
}

#[test]
fn one_name_per_command() {
    fn walk(c: &clap::Command, path: &str, out: &mut Vec<String>) {
        if c.get_all_aliases().next().is_some() {
            out.push(path.to_string());
        }
        for a in c.get_arguments() {
            if a.get_all_aliases().is_some() || a.get_all_short_aliases().is_some() {
                out.push(format!("{path} {}", a.get_id()));
            }
        }
        for s in c.get_subcommands() {
            walk(s, &format!("{path} {}", s.get_name()), out);
        }
    }
    let mut aliased = Vec::new();
    walk(&command(), "gd", &mut aliased);
    assert!(aliased.is_empty(), "aliases:\n{}", aliased.join("\n"));
    // another's word for one runs it, and says so (src/words/)
    assert!(
        command()
            .try_get_matches_from(["gd", "function", "list"])
            .is_err()
    );
}

#[test]
fn subcommand_help_is_short() {
    let mut c = command();
    c.build();
    let help = c
        .find_subcommand_mut("fn")
        .and_then(|f| f.find_subcommand_mut("ls"))
        .unwrap()
        .render_help()
        .to_string();
    assert!(help.contains("List options:"), "{help}");
    assert!(
        help.contains("Global options: -d -o --json -q -v --timeout"),
        "{help}"
    );
    assert!(!help.contains("--db <DB>"), "{help}");
}

/// A second paragraph switches clap to its long layout: details go in
/// the arguments' help and the examples.
#[test]
fn every_help_is_short() {
    fn walk(c: &clap::Command, path: &str, bad: &mut Vec<String>) {
        if c.get_long_about().is_some() {
            bad.push(path.to_string());
        }
        for a in c.get_arguments().filter(|a| a.get_long_help().is_some()) {
            bad.push(format!("{path} {}", a.get_id()));
        }
        for s in c.get_subcommands() {
            walk(s, &format!("{path} {}", s.get_name()), bad);
        }
    }
    let mut bad = Vec::new();
    walk(&command(), "gd", &mut bad);
    assert!(bad.is_empty(), "long help: {bad:?}");
}

#[test]
fn list_pattern_and_options() {
    let c = try_parse_from(argv("fn ls init -f size>5 --limit 5")).unwrap();
    assert_eq!(c.command.pattern(), Some("init"));
    let q = c.command.query_opts().unwrap();
    assert_eq!(q.filter, ["size>5"]);
    assert_eq!(q.limit, Some(5));
}

#[test]
fn sizes_take_hex() {
    assert_eq!(size("0x200"), Ok(0x200));
    assert_eq!(size("64"), Ok(64));
    assert!(size("4k").is_err());
}

#[test]
fn a_timeout_has_a_limit() {
    let secs = |n: &str| try_parse_from(argv(&format!("info --timeout {n}"))).map(|c| c.timeout);
    assert_eq!(secs("0").unwrap(), Some(0));
    assert_eq!(secs("2147483").unwrap(), Some(2_147_483));
    for much in ["2147484", "99999999999999999"] {
        assert!(secs(much).is_err(), "{much}");
    }
}

#[test]
fn requires_bridge_matrix() {
    for (line, needs) in [
        ("doctor", false),
        ("cfg ls", false),
        ("gui install", false),
        ("help filter", false),
        ("open x", false),
        ("ls", false),
        ("close", false),
        ("proj ls", false),
        ("diff images --vs kc", false),
        ("diff prog --vs old", true),
        ("fn ls", true),
        ("undo", true),
        ("raw", true),
        ("fn mem main", true),
    ] {
        let c = try_parse_from(argv(line)).unwrap();
        assert_eq!(c.command.requires_bridge(), needs, "{line}");
    }
}

#[test]
fn cli_definition_is_valid() {
    command().debug_assert();
}
