//! `gd help [COMMAND…|TOPIC]`: a command's help, or a short syntax
//! reference. Colored like `--help` when stdout is a terminal.

use std::io::IsTerminal;

use clap::builder::StyledStr;

use crate::cli::{STYLES, command};
use crate::error::{Error, Result};

/// Syntax references: (name, body). In bodies `*x*` is a heading,
/// `` `x` `` a literal, and a tab starts a line's second column (aligned
/// across the lines around it).
const TOPICS: &[(&str, &str)] = &[
    (
        "targets",
        "\
*Addresses and names,* anywhere a command takes ADDR or FUNC:
  `00401000`, `0x401000`\thex; bare: digits alone, or 8 or more hex digits
  `ram:00401000`\tan address space and offset
  `main`, `Foo::bar`\ta name as gd prints it, exactly
  `_ZN3Foo3barEv`\ta mangled name
  `FUN_00401000`, `DAT_…`\tGhidra's made-up names
  '`\"power-gate\"`'\ta string, by its text
  `main+0x2c`, `Foo::vtable+8`\tany of these plus an offset
  '`-[Store save:]`'\tan Objective-C method; `+[…]`: the class's own
Every `loc` gd prints goes back in. A name that matches nothing lists the
close ones (`tip: did you mean …`).
*Methods, slots and selectors,* in `find calls`, `xref to`, `cg callers`:
  `Foo::vtable+0x20`\tthe calls through that vtable slot
  `Base::method`\ta method no function has (pure virtual)
  `save:`, `sel_save:`\tthe messages with that selector
  '`-[NSString length]`'\ta method of another image: what may reach it
*Memory,* in `xref to`: its reads and writes
  `AGXAccelerator.fw`\ta structure's member
  '`*(g + 0x10)`'\twhat a global points to, as `dec` prints it
  '`g_recs[$k]`'\tany element of an array; `g_recs[3]`: one
  '`*($p + 0x280)`'\tthat offset from any pointer
*Types:* C type strings: `int`, `char *`, `uint[8]`, `struct foo *`
*Other side* (`diff --vs`, `xref to --in`, `mem read --in`,
`export --for`): as -d takes it
",
    ),
    (
        "filter",
        "\
*Usage:* `-f` 'EXPR'   on any command that prints rows
*Expressions:*
  `field OP value`\tOP: = != > >= < <= ~ !~ ^ $ =~
  `field IN [a, b]`\tone of these; (a, b) too
  `field EXISTS`\talso EMPTY, NULL; a field alone means EXISTS
  `A AND B`, `A OR B`\talso && and ||; `NOT A` or !A; parentheses group;
  \tthe words in any case; a second -f ANDs
*Operators:*
  `=  !=`\texact, case-sensitive; on lists: any element / none
  `>  >=  <  <=`\tnumbers, and addresses: address >= 0x401000
  `~  ^  $`\tcontains / starts with / ends with, any case
  `!~`\tdoes not contain
  `=~`\tregular expression, any case; unquoted too: name =~ ^Foo_
*Patterns:* `ls PATTERN` keeps the names containing it, any case; `*` in a name
is any text; one written as a regular expression (`a|b`, `^AGX`) is one.
*Other list options:*
  `--fields a,b`\tkeep these columns, in this order; -a,b drops them
  `--sort a,-b`\tsort by a, then b descending
  `--limit N`\tat most N rows, 0 for all [default: 100 on a terminal,
  \tall in a pipe]
  `--count`\tprint the number of rows
*Examples:*
  gd fn ls -f 'size > 200 AND name ~ crypt' --sort -size
  gd xref to Foo::vtable+0x10 -f function --fields from,function
  gd diff prog --vs old -f changed
",
    ),
    (
        "formats",
        "\
*Default:* a table on a terminal, compact rows in a pipe; `dis` prints
assembly and `dec` C in both. `-o` or `--json` picks one command's; the
`format` setting every command's (`gd cfg set format jsonl` for scripts
that parse JSON, `--local` for this workspace):
  `table`\taligned columns; one object prints as key-value lines
  `compact`\ta row a line: address, name, (size), value bare; the rest key=value
  `json`\tone JSON document (`--json`)
  `jsonl`\tone JSON object per line
  `csv`, `tsv`\twith a header row
  `ids`\tthe first column (address or name) only
  `tree`\tcg rows nested under their caller or callee
  `c`, `asm`\tdec and dis text
*Numbers:* addresses 00401000, offsets and values 0x…, sizes and counts
decimal. Rows leave out empty fields.
*stderr* carries only notes that change what an answer means (a cut list,
what was not found): don't discard it. `-q` drops them, but not the note
that a list was cut.
",
    ),
    (
        "java",
        "\
*Usage:* gd java 'CODE' | gd java -F FILE [-- ARGS] | gd java - <<'EOF'
Runs Java statements on the program, inside the bridge. The usual packages
need no import: java.base's, ghidra.program.model's, the decompiler's.
*In scope:*
  `p`, `monitor`\tthe program; the job's monitor
  `args`\tthe words after `--`
  `resolve(t)`\ta target (gd help targets) or an offset: its Address
  `func(t)`\tthe Function it names, or the one holding it
  `addr(x)`, `hx(v)`\t\"00401000\", \"0x10\"
  `loc(a)`\t\"name+0x10\"
  `qualified(f)`\ta function's or a symbol's name, as gd prints it
  `row(k, v, …)`\ta row, without its empty fields
  `functions()`, `blocks()`\tthose gd fn ls lists; the memory blocks
  `decompile(f)`\tits C, as gd dec prints it
  `print(x)`, `println(x)`\tto stdout, before the answer; `printf` too
*The answer* is the last expression's value, or what `return` gives: a list
of maps (or of records) prints as rows, so -f, --sort and -o apply; a map as
one object; anything else as text.
*Errors* name the code's line; a name that isn't there gets the close ones.
*Writes* are one `gd undo`. An error or Ctrl-C takes them back.
*Examples:*
  gd java 'p.getImageBase()'
  gd java 'functions().stream().map(f -> row(\"name\", qualified(f),
           \"params\", f.getParameterCount())).toList()' --sort -params
",
    ),
    (
        "workspace",
        "\
*.gd.toml,* in the working directory or a parent: the workspace's Ghidra
project, its programs by alias, the default, and settings.
*.gd.local.toml* beside it takes the same keys, read on top. `gd open` and
`gd use` write .gd.toml, or .gd.local.toml when there is one or git tracks
.gd.toml.
  `project = \"agx\"`\tthe project, in projects_dir (or a path)
  `[db]`\t
  `default = \"kext\"`\tthe program without -d
  `kext = \"kexts/AGXG15C_1483.macho\"`\ta binary, imported as the program kext
Paths are relative to the file. Settings go above `[db]`
(`limit = 200`; `gd cfg` lists them). A fat Mach-O's slice, a
kernelcache's kext and a dyld shared cache's image are tables:
  `tool_arm64 = { file = \"tool\", arch = \"arm64\" }`
  `AGXG15C = { kernelcache = \"kc\", kext = \"com.apple.AGXG15C\" }`
  `libobjc_A = { dyld_cache = \"dsc\", image = \"/usr/lib/libobjc.A.dylib\" }`
*Programs:*
  `gd open FILE`\timport it under its name (the first one: the default)
  `gd open ALIAS --analyze`\tanalysis again
  `gd ls [--all]`\tthe workspace's programs (--all: every project's)
  `gd use DB`\tthe default
  `gd -d old:v1 …`\ta program of another project
  `gd close`\tsave and stop the project's bridge
",
    ),
];

pub fn help(topic: &[String]) -> Result<String> {
    if topic.is_empty() {
        return Ok(paint(&command().render_help()));
    }
    if let [name] = topic
        && let Some((_, body)) = TOPICS.iter().find(|t| t.0 == name)
    {
        return Ok(paint(&styled(body)));
    }
    let mut cmd = command();
    cmd.build(); // subcommands' usage reads `gd fn ls`
    let mut cur = &mut cmd;
    for t in topic {
        match cur.find_subcommand_mut(t) {
            Some(c) => cur = c,
            None => {
                let names: Vec<&str> = TOPICS.iter().map(|t| t.0).collect();
                return Err(Error::Usage(format!(
                    "no command or topic '{}' (topics: {})",
                    topic.join(" "),
                    names.join(", ")
                )));
            }
        }
    }
    Ok(paint(&cur.render_help()))
}

/// `*heading*` → header style, `` `literal` `` → literal style; the
/// second columns of adjacent lines aligned.
fn styled(body: &str) -> StyledStr {
    let (head, lit) = (STYLES.get_header(), STYLES.get_literal());
    // as printed: markup gone, a `*` inside a literal kept
    let plain_width = |t: &str| {
        let mut open: Option<char> = None;
        t.chars()
            .filter(|&c| match (c, open) {
                ('*' | '`', None) => {
                    open = Some(c);
                    false
                }
                (c, Some(o)) if c == o => {
                    open = None;
                    false
                }
                _ => true,
            })
            .count()
    };
    let lines: Vec<&str> = body.split('\n').collect();
    let mut aligned = Vec::with_capacity(lines.len());
    let mut i = 0;
    while i < lines.len() {
        if !lines[i].contains('\t') {
            aligned.push(lines[i].to_string());
            i += 1;
            continue;
        }
        let run: Vec<(&str, &str)> = lines[i..]
            .iter()
            .take_while(|l| l.contains('\t'))
            .filter_map(|l| l.split_once('\t'))
            .collect();
        let w = run.iter().map(|(a, _)| plain_width(a)).max().unwrap_or(0);
        for (a, b) in &run {
            aligned.push(
                format!("{a}{}  {b}", " ".repeat(w - plain_width(a)))
                    .trim_end()
                    .to_string(),
            );
        }
        i += run.len();
    }
    let mut out = String::new();
    let mut open: Option<char> = None;
    for c in aligned.join("\n").chars() {
        match (c, open) {
            ('*', None) => {
                out.push_str(&head.render().to_string());
                open = Some('*');
            }
            ('`', None) => {
                out.push_str(&lit.render().to_string());
                open = Some('`');
            }
            (c, Some(o)) if c == o => {
                out.push_str(&head.render_reset().to_string());
                open = None;
            }
            (c, _) => out.push(c),
        }
    }
    StyledStr::from(out)
}

/// Colors when stdout is a terminal that takes them, as clap decides for
/// `--help`: `NO_COLOR` and `TERM=dumb` turn them off, `CLICOLOR_FORCE`
/// on.
fn paint(text: &StyledStr) -> String {
    let set = |k: &str| std::env::var_os(k).is_some_and(|v| !v.is_empty() && v != "0");
    let color = set("CLICOLOR_FORCE")
        || (!set("NO_COLOR")
            && std::env::var("TERM").is_ok_and(|t| t != "dumb")
            && std::io::stdout().is_terminal());
    if color {
        text.ansi().to_string()
    } else {
        text.to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn topics_render_plain_without_markup() {
        for (name, body) in TOPICS {
            let plain = styled(body).to_string();
            assert!(!plain.contains('`'), "{name}: {plain}");
            assert!(
                !plain.lines().any(|l| l.starts_with('*')),
                "{name}: {plain}"
            );
            assert!(!plain.contains('\t'), "{name}: {plain}");
            assert!(plain.lines().all(|l| l.chars().count() <= 80), "{name}");
        }
    }

    #[test]
    fn topics_and_commands() {
        assert!(help(&["filter".into()]).unwrap().contains("EXISTS"));
        let h = help(&["fn".into(), "ls".into()]).unwrap();
        assert!(h.contains("Usage: gd fn ls"), "{h}");
        assert!(help(&["no-such".into()]).is_err());
    }
}
