//! Command lines as people and other tools write them: another tool's word
//! for a command (`decompile F`), its flags gd can take (`dis --count N`),
//! names that look like flags (`-[Store save:]`), and the tips under an
//! error, which name what gd takes instead.

mod commands;
mod dash;
mod flags;

use clap::FromArgMatches;
use commands::name_subcommands;
use dash::values_last;
use flags::{case_flag, command_at, dis_count, flag_tip, size_flag};

use crate::cli::{Cli, command};

/// Parse the process arguments (exits with usage or help).
#[must_use]
pub fn parse() -> Cli {
    try_parse_from(std::env::args_os()).unwrap_or_else(|e| e.exit())
}

/// Parse `argv` (`argv[0]` is the program name).
pub fn try_parse_from<I, T>(argv: I) -> Result<Cli, clap::Error>
where
    I: IntoIterator<Item = T>,
    T: Into<std::ffi::OsString> + Clone,
{
    let argv: Vec<std::ffi::OsString> = argv.into_iter().map(Into::into).collect();
    as_given(argv.clone()).or_else(|e| match read_meant(&e) {
        Some(line) => {
            let cli = as_given(words_of(&line)).map_err(|m| match m.kind() {
                clap::error::ErrorKind::DisplayHelp => m, // `fn list --help`: what it takes
                _ => e,
            })?;
            crate::notes::note(cli.quiet, &format!("ran {line}"));
            Ok(cli)
        }
        None => Err(e),
    })
}

/// The command line an unknown subcommand's error has a tip for, when
/// there is one and it only reads (`gd decompile F`: `gd dec F`): run
/// it. One that writes, or a choice of several, stays an error.
fn read_meant(e: &clap::Error) -> Option<String> {
    use clap::error::{ContextKind, ContextValue, ErrorKind};
    if e.kind() != ErrorKind::InvalidSubcommand {
        return None;
    }
    let Some(ContextValue::StyledStrs(tips)) = e.get(ContextKind::Suggested) else {
        return None;
    };
    let mut lines = tips
        .iter()
        .map(ToString::to_string)
        .filter(|t| t.starts_with("gd ") && !t.contains(" has: "));
    let line = lines.next().filter(|_| lines.next().is_none())?;
    let root = command();
    let (path, _) = command_at(&root, &words_of(&line));
    let reads = match path[..] {
        [
            "dec" | "dis" | "find" | "ls" | "status" | "info" | "addr",
            ..,
        ] => true,
        [_, verb] => [
            "ls", "get", "to", "from", "callers", "callees", "read", "map", "data", "slots",
            "fields", "mem",
        ]
        .contains(&verb),
        _ => false,
    };
    reads.then_some(line)
}

/// A tip's command line as its words.
fn words_of(line: &str) -> Vec<std::ffi::OsString> {
    let words = crate::cmds::tools::batch_tokens(line).unwrap_or_default();
    words.into_iter().map(Into::into).collect()
}

/// `argv` as gd's commands take it, or the error with its tips.
fn as_given(argv: Vec<std::ffi::OsString>) -> Result<Cli, clap::Error> {
    let mut argv = values_last(&argv).unwrap_or(argv);
    let mut m = command()
        .try_get_matches_from(&argv)
        .or_else(|e| {
            if let Some(i) = size_flag(&e, &argv) {
                // the size goes last: ADDR may come after the flag
                argv.remove(i);
                let size = argv.remove(i);
                if !argv.iter().any(|a| a == "--") {
                    argv.push("--".into());
                }
                argv.push(size);
                return command().try_get_matches_from(&argv).map_err(|_| e);
            }
            // grep's -i where every match ignores case already: the same
            // answer
            if let Some(i) = case_flag(&e, &argv) {
                argv.remove(i);
                return command().try_get_matches_from(&argv);
            }
            // `dis ADDR --count 40`: other tools' count of instructions
            if let Some(i) = dis_count(&e, &argv) {
                argv[i] = "-n".into();
                return command().try_get_matches_from(&argv).map_err(|_| e);
            }
            Err(e)
        })
        .map_err(|e| name_subcommands(e, &argv))
        .map_err(|e| flag_tip(e, &argv))?;
    Cli::from_arg_matches_mut(&mut m)
}

#[cfg(test)]
mod tests;
