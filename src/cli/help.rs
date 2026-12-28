//! The help: its colors, the menu, the commands' groups and examples.

use clap::builder::StyledStr;
use clap::builder::styling::{AnsiColor, Effects, Style, Styles};

/// Help colors, as cargo's: bold green headings, bold cyan literals.
pub const STYLES: Styles = Styles::styled()
    .header(AnsiColor::Green.on_default().effects(Effects::BOLD))
    .usage(AnsiColor::Green.on_default().effects(Effects::BOLD))
    .literal(AnsiColor::Cyan.on_default().effects(Effects::BOLD))
    .placeholder(AnsiColor::Cyan.on_default())
    .error(AnsiColor::Red.on_default().effects(Effects::BOLD))
    .valid(AnsiColor::Cyan.on_default().effects(Effects::BOLD))
    .invalid(AnsiColor::Yellow.on_default().effects(Effects::BOLD));

/// The command groups of `gd --help`, in order. Names and descriptions
/// come from the definitions; every visible command is in exactly one group
/// (unit test).
pub(super) const GROUPS: &[(&str, &[&str])] = &[
    (
        "Program",
        &[
            "open", "info", "ls", "use", "save", "close", "status", "rm", "proj", "prune",
        ],
    ),
    ("Code", &["dis", "dec", "fn", "xref", "cg", "addr", "class"]),
    ("Data", &["mem", "sym", "str", "type", "find"]),
    (
        "Annotate",
        &["lvar", "cmt", "tag", "patch", "undo", "export"],
    ),
    ("Tools", &["diff", "java", "script", "batch"]),
    ("Setup", &["cfg", "doctor", "gui", "setup", "help"]),
];

/// Examples under a command's help: its path, then (command line, what it
/// does). Every path is a command (unit test).
pub(super) const EXAMPLES: &[(&str, &[(&str, &str)])] = &[
    (
        "open",
        &[
            (
                "gd open kext.macho",
                "import and analyze a binary into the workspace's project",
            ),
            (
                "gd open kext.macho --name old",
                "another copy, under another alias",
            ),
            ("gd open kext --analyze", "again, by its alias: analysis"),
            (
                "gd open tool --arch arm64e",
                "a fat Mach-O's slice, as tool_arm64e",
            ),
            (
                "gd open kernelcache --kext AGXG15C",
                "a kernelcache's kext, as AGXG15C",
            ),
            (
                "gd open dyld_shared_cache_arm64e --image QuartzCore",
                "a dyld shared cache's image, as QuartzCore",
            ),
            (
                "gd open dm-mod.ko --btf /sys/kernel/btf/vmlinux",
                "a Linux module, with the running kernel's types",
            ),
        ],
    ),
    (
        "dis",
        &[
            ("gd dis main", "all of a function"),
            ("gd dis 401000 -n 40", "40 instructions from an address"),
            ("gd dis main+0x2c -C 5", "5 on each side, > marking it"),
        ],
    ),
    (
        "dec",
        &[
            ("gd dec main", "its C, plain"),
            ("gd dec main --lines 120:180", "lines 120 to 180, numbered"),
            (
                "gd dec main --grep timeout -C 2",
                "matching lines, 2 around each",
            ),
            ("gd dec --at 401234", "the statement holding an address"),
            ("gd dec main --case 0x40", "one case of its switch"),
            ("gd dec F G H --out dir/", "one file per function"),
            (
                "gd fn ls -f 'name ~ init' --limit 0 | gd dec - --out dir/",
                "the functions a list names (-: stdin)",
            ),
        ],
    ),
    (
        "fn mem",
        &[
            (
                "gd fn mem main -f 'base = this'",
                "the fields of this it reads and writes",
            ),
            (
                "gd fn mem start --depth 2 -f 'kind = store'",
                "what it and its helpers write, in order",
            ),
        ],
    ),
    (
        "class slots",
        &[
            ("gd class slots Foo", "slot by slot: what each holds"),
            (
                "gd class slots Foo -f 'slot = 0x190'",
                "one slot (0x… compares as a number)",
            ),
            (
                "gd class slots Foo -f 'target ^ Foo::'",
                "the slots Foo fills itself: its overrides, its new methods",
            ),
        ],
    ),
    (
        "class external",
        &[
            (
                "gd class external",
                "every user client's external methods: selector, handler, checks",
            ),
            (
                "gd class external Surface -f 'selector = 9'",
                "the handler of one selector",
            ),
            (
                "gd class external -f 'entitlement NULL'",
                "what anybody who opens the client may call",
            ),
        ],
    ),
    (
        "xref",
        &[
            ("gd xref to Foo::bar", "calls, jumps, data references"),
            (
                "gd xref to '*(g_dev + 0x10)' -f 'kind = write'",
                "who writes memory a global points to",
            ),
            (
                "gd xref from main -f 'kind ~ call'",
                "what a function calls",
            ),
        ],
    ),
    (
        "cg",
        &[(
            "gd cg callers Foo::bar --depth 3 -o tree",
            "the call chains above a function",
        )],
    ),
    (
        "mem read",
        &[
            (
                "gd mem read Foo::vtable --as ptr -n 8",
                "pointers, with their targets",
            ),
            ("gd mem read 401000 0x40 --as u32", "64 bytes as u32 values"),
            (
                "gd mem read ops --as 'struct { char *name; void *fn; }' -n 8",
                "a table, one row per record",
            ),
            (
                "gd mem read 0x40 --file-offset --file-bytes",
                "the input file's bytes at an offset",
            ),
            (
                "gd mem read Foo::vtable --as ptr -n 8 --in kernel",
                "pointers into another program, named there",
            ),
        ],
    ),
    (
        "type",
        &[
            (
                "gd type create 'struct S { int n; char *p; };'",
                "types from C",
            ),
            (
                "gd type field S 0x40 ring 'Ring *'",
                "the member at an offset",
            ),
            (
                "gd type apply main 'int main(int argc, char **argv)'",
                "a prototype",
            ),
        ],
    ),
    (
        "find",
        &[
            (
                "gd find const 0x1e58",
                "operands, values built in registers, data",
            ),
            (
                "gd find insn 'msr ttbr0_el1'",
                "instruction text, any case and spacing",
            ),
            ("gd find bytes '7f 23 ?? d5'", "a byte pattern"),
            (
                "gd find sysreg S3_5_C15_C6_2 --write",
                "where a system register is written",
            ),
            ("gd find calls Foo::bar", "its call sites, virtual ones too"),
            (
                "gd find calls save: --args",
                "the Objective-C messages with a selector",
            ),
            (
                "gd find calls IOLog --args --fields loc,arg0",
                "what each call passes",
            ),
            ("gd find c '0x1e58)'", "in every function's C"),
        ],
    ),
    (
        "tag",
        &[
            ("gd tag add F decoded", "mark a function, or any address"),
            ("gd tag ls decoded --count", "how many have the tag"),
            ("gd fn ls -f 'NOT tags'", "the functions not tagged yet"),
        ],
    ),
    (
        "export",
        &[
            ("gd export --out kext.gd", "what you set, as gd commands"),
            ("gd batch kext.gd", "set it again, on a --fresh import"),
            (
                "gd export --for new --out new.gd",
                "the same for another build",
            ),
        ],
    ),
    (
        "patch",
        &[
            ("gd patch nop 401234", "NOP one instruction"),
            ("gd patch bytes main+0x10 '20 00 80 52'", "write bytes"),
            ("gd patch asm main+0x10 'mov w0,#0x1'", "assemble"),
            ("gd patch export patched.bin", "the binary with the patches"),
        ],
    ),
    (
        "diff",
        &[
            (
                "gd diff prog --vs old -f changed",
                "matched functions whose code differs",
            ),
            (
                "gd diff addr 0x401234 main --vs old",
                "where they are in another build",
            ),
            (
                "gd diff fn main --vs old --normalize",
                "one function's C, line by line",
            ),
            (
                "gd diff images --vs kc_new -d kc_old",
                "the kexts a new kernelcache changed",
            ),
        ],
    ),
    (
        "java",
        &[
            (
                "gd java 'functions().size()'",
                "the last expression is the answer",
            ),
            (
                "gd java -F sizes.java --sort -size -- 0x100",
                "a file; args holds the words after --",
            ),
        ],
    ),
    (
        "script",
        &[
            (
                "gd script run Foo.java -- arg1 ./out.json",
                "a GhidraScript, compiled and cached",
            ),
            ("gd script ls switch", "Ghidra's own scripts by name"),
        ],
    ),
    (
        "gui install",
        &[(
            "gd gui install",
            "from Ghidra's next start, gd works on the project open there",
        )],
    ),
];

/// `gd --help`, as rustup's: what gd is, usage, the commands by group,
/// then the global options. The version is `--version`'s.
pub(super) fn menu(root: &clap::Command) -> StyledStr {
    let (head, lit) = (STYLES.get_header(), STYLES.get_literal());
    let mut out = String::from("{about-with-newline}\n{usage-heading} {usage}\n");
    let commands: Vec<&clap::Command> = root
        .get_subcommands()
        .filter(|c| !c.is_hide_set())
        .collect();
    let w = commands
        .iter()
        .map(|c| c.get_name().chars().count())
        .max()
        .unwrap_or(0);
    for (heading, names) in GROUPS {
        out.push_str(&format!("\n{head}{heading}:{head:#}\n"));
        for c in names
            .iter()
            .filter_map(|n| commands.iter().find(|c| c.get_name() == *n))
        {
            let l = c.get_name();
            let pad = " ".repeat(w - l.chars().count());
            let about = c.get_about().map(ToString::to_string).unwrap_or_default();
            out.push_str(&format!("  {lit}{l}{lit:#}{pad}  {about}\n"));
        }
    }
    out.push_str(&format!("\n{head}Options:{head:#}\n"));
    let mut opts: Vec<(String, String, String)> = root
        .get_arguments()
        .filter(|a| a.is_global_set())
        .map(|a| (flag_text(a, false), flag_text(a, true), help_text(a)))
        .collect();
    for (long, short, help) in [
        ("help", 'h', "Print help"),
        ("version", 'V', "Print version"),
    ] {
        let plain = format!("-{short}, --{long}");
        opts.push((plain.clone(), format!("{lit}{plain}{lit:#}"), help.into()));
    }
    let w = opts.iter().map(|o| o.0.chars().count()).max().unwrap_or(0);
    for (plain, styled, help) in &opts {
        let pad = " ".repeat(w - plain.chars().count());
        out.push_str(&format!("  {styled}{pad}  {help}\n"));
    }
    out.push_str(
        "\nA program opens with the first command that uses it. What you change is saved\n\
         by `gd save` or `gd close`: a session needs one of them, at its end.\n",
    );
    out.push_str(&format!(
        "\nSee '{lit}gd help <command>{lit:#}' for more on a command,\n\
         and '{lit}gd help targets|filter|formats|java|workspace{lit:#}' for the syntax.\n"
    ));
    StyledStr::from(out)
}

/// `-d, --db <DB>`, styled or plain.
pub(super) fn flag_text(a: &clap::Arg, styled: bool) -> String {
    let (lit, ph) = if styled {
        (*STYLES.get_literal(), *STYLES.get_placeholder())
    } else {
        (Style::new(), Style::new())
    };
    let mut t = match (a.get_short(), a.get_long()) {
        (Some(s), Some(l)) => format!("{lit}-{s}{lit:#}, {lit}--{l}{lit:#}"),
        (None, Some(l)) => format!("    {lit}--{l}{lit:#}"),
        (Some(s), None) => format!("{lit}-{s}{lit:#}"),
        (None, None) => String::new(),
    };
    if a.get_action().takes_values() {
        for v in a.get_value_names().unwrap_or_default() {
            t.push_str(&format!(" {ph}<{v}>{ph:#}"));
        }
    }
    t
}

pub(super) fn help_text(a: &clap::Arg) -> String {
    a.get_help().map(ToString::to_string).unwrap_or_default()
}

/// A command's examples: a heading, then each command line and what it
/// does, aligned.
pub(super) fn examples(lines: &[(&str, &str)]) -> String {
    let (head, lit) = (STYLES.get_header(), STYLES.get_literal());
    let w = lines.iter().map(|l| l.0.chars().count()).max().unwrap_or(0);
    let mut out = format!("{head}Examples:{head:#}");
    for (cmd, what) in lines {
        let pad = " ".repeat(w - cmd.chars().count());
        out.push_str(&format!("\n  {lit}{cmd}{lit:#}{pad}  {what}"));
    }
    out
}

/// One line under every subcommand's help naming the global flags.
pub(super) fn global_footer(root: &clap::Command) -> StyledStr {
    let (head, lit) = (STYLES.get_header(), STYLES.get_literal());
    let flags: Vec<String> = root
        .get_arguments()
        .filter(|a| a.is_global_set())
        .filter_map(|a| {
            let f = match (a.get_short(), a.get_long()) {
                (Some(s), _) => format!("-{s}"),
                (None, Some(l)) => format!("--{l}"),
                (None, None) => return None,
            };
            Some(format!("{lit}{f}{lit:#}"))
        })
        .collect();
    StyledStr::from(format!(
        "{head}Global options:{head:#} {} (gd --help)",
        flags.join(" ")
    ))
}
