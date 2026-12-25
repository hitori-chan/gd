//! App/Session: the per-invocation context. Resolves the settings, the
//! workspace and the program `-d` names, ensures the program's bridge is
//! up, and picks the output format.

use std::io::IsTerminal;
use std::path::{Path, PathBuf};

use crate::bridge::{self, Start, project_name};
use crate::cli::{Cli, Commands};
use crate::client::BridgeClient;
use crate::config::Config;
use crate::error::{Code, Error};
use crate::ghidra::{self, Ghidra};
use crate::plan::{Plan, Post, QueryArgs};
use crate::render::Format;
use crate::workspace::{Entry, Workspace};

/// The resolved application context for one invocation.
pub struct App {
    pub cli: Cli,
    pub config: Config,
    /// Resolved projects base dir (env > workspace > global > default).
    pub projects_dir: PathBuf,
    /// The workspace's programs, by alias.
    pub ws: Workspace,
    pub tty: bool,
}

/// A program as `-d` names it: its project, and its name there.
#[derive(Debug, Clone, PartialEq)]
pub struct Target {
    /// The project's path (`<dir>/<name>`, beside `<name>.gpr`).
    pub project: PathBuf,
    /// None: the bridge's current program (the first one, at start).
    pub program: Option<String>,
    /// The workspace's alias for it, when one names it.
    pub alias: Option<String>,
    /// The project as it was named with it (`old` of `old:kext`).
    pub named: Option<String>,
}

impl Target {
    /// How a message names it, which `-d` takes too: `alias`, `program`,
    /// `project:program`, `project:`.
    #[must_use]
    pub fn label(&self) -> String {
        match (&self.named, self.alias.as_ref().or(self.program.as_ref())) {
            (Some(p), name) => format!("{p}:{}", name.map_or("", String::as_str)),
            (None, Some(name)) => name.clone(),
            (None, None) => format!("{}:", project_name(&self.project)),
        }
    }
}

impl App {
    pub fn new(cli: Cli) -> anyhow::Result<Self> {
        use crate::cli::CfgCmd::Unset;
        let config = match (Config::load(), &cli.command) {
            // what it takes out may be why the file isn't read
            (
                Err(_),
                Commands::Cfg {
                    cmd: Some(Unset { .. }),
                },
            ) => Config::unread()?,
            (config, _) => config?,
        };
        Self::with_config(cli, config)
    }

    pub fn with_config(cli: Cli, config: Config) -> anyhow::Result<Self> {
        let projects_dir = config.projects_dir();
        let ws = Workspace::load(config.workspace())?;
        Ok(Self {
            cli,
            config,
            projects_dir,
            ws,
            tty: std::io::stdout().is_terminal(),
        })
    }

    /// A project's path: an absolute path as is, a name under projects_dir.
    pub fn project_at(&self, name: &str) -> anyhow::Result<PathBuf> {
        let name = name.strip_suffix(".gpr").unwrap_or(name);
        let path = if Path::new(name).is_absolute() {
            PathBuf::from(name)
        } else {
            self.projects_dir.join(name)
        };
        bridge::check_project_path(&path)?;
        Ok(path)
    }

    /// The workspace's project: the `project` setting (GD_PROJECT, the
    /// workspace's, the global file's).
    pub fn project_path(&self) -> anyhow::Result<PathBuf> {
        let name = self.config.project().ok_or_else(|| {
            Error::hinted(
                Code::NotFound,
                "no project here",
                ["`gd open FILE` imports a binary"],
            )
        })?;
        self.project_at(&name)
    }

    /// The program `name` stands for: `PROJECT:NAME` (`PROJECT:` its first
    /// program), an alias of the workspace, a binary one of its aliases
    /// names, or a program of the workspace's project.
    pub fn resolve(&self, name: &str) -> anyhow::Result<Target> {
        let file = self.config.cwd().join(name);
        if let Some((project, program)) = name.rsplit_once(':').filter(|_| !file.exists()) {
            return Ok(Target {
                project: self.project_at(project)?,
                program: (!program.is_empty()).then(|| program.to_string()),
                alias: None,
                named: Some(project.to_string()),
            });
        }
        let alias = self.ws.alias(name).map(|_| name.to_string()).or_else(|| {
            file.is_file()
                .then(|| self.ws.alias_of(&Entry::whole(&file)).map(str::to_string))
                .flatten()
        });
        if let Some(a) = alias {
            return Ok(Target {
                project: self.project_path()?,
                program: Some(a.clone()),
                alias: Some(a),
                named: None,
            });
        }
        if file.is_file() {
            return Err(Error::hinted(
                Code::NotFound,
                format!("{name} is not open in this workspace"),
                [format!(
                    "`gd open {}` imports it",
                    crate::cmds::shell_word(name)
                )],
            )
            .into());
        }
        Ok(Target {
            project: self.project_path()?,
            program: Some(name.to_string()),
            alias: None,
            named: None,
        })
    }

    /// The program this command acts on: `-d`'s, else the workspace's
    /// default, else the project's current one.
    pub fn db(&self) -> anyhow::Result<Target> {
        if let Some(d) = &self.cli.db {
            return self.resolve(d);
        }
        if let Some(d) = &self.ws.default {
            return self.resolve(d);
        }
        Ok(Target {
            project: self.project_path()?,
            program: None,
            alias: None,
            named: None,
        })
    }

    /// The workspace's default when it picked the program among several
    /// (no -d): an error about a name says where it looked.
    #[must_use]
    pub fn implicit_db(&self) -> Option<&str> {
        if self.cli.db.is_some() || self.ws.dbs.len() < 2 {
            return None;
        }
        self.ws.default.as_deref()
    }

    pub fn ghidra(&self) -> crate::Result<Ghidra> {
        self.config.ghidra()
    }

    /// The JDK the resolved Ghidra launches with.
    pub fn jdk(&self) -> crate::Result<ghidra::Jdk> {
        ghidra::resolve_jdk(&self.ghidra()?)
    }

    /// Ghidra + JDK, resolved only when a bridge actually has to be spawned
    /// (a warm bridge needs neither — no filesystem probing per command).
    pub fn toolchain(&self) -> anyhow::Result<(Ghidra, ghidra::Jdk)> {
        let g = self.ghidra()?;
        let j = ghidra::resolve_jdk(&g)?;
        Ok((g, j))
    }

    /// The decompiler's time per function: `--timeout`, else
    /// `timeout.decompile`.
    #[must_use]
    pub fn decompile_timeout(&self) -> u32 {
        self.cli
            .timeout
            .unwrap_or_else(|| self.config.decompile_timeout_secs())
    }

    /// The decompiler's time per function when a command reads many: one it
    /// can't settle doesn't hold the rest, so there is always a limit.
    #[must_use]
    pub fn each_timeout(&self) -> u32 {
        match self.decompile_timeout() {
            0 => 60,
            t => t,
        }
    }

    /// How long a search goes on: `--timeout`, else `timeout.call` where it
    /// is set; `None`: to its end.
    #[must_use]
    pub fn search_timeout(&self) -> Option<std::time::Duration> {
        self.cli.timeout.map_or_else(
            || self.config.long_read_timeout(),
            |t| (t > 0).then(|| std::time::Duration::from_secs(t.into())),
        )
    }

    /// True when this invocation picked the format (`-o`, `--json`).
    #[must_use]
    pub fn format_explicit(&self) -> bool {
        self.cli.format.is_some() || self.cli.json
    }

    /// The output format: `--json`, `-o`, the command's own (C for dec,
    /// asm for dis), the `format` setting, else a table on a terminal and
    /// compact rows in a pipe.
    #[must_use]
    pub fn output_format(&self, text: Option<Format>) -> Format {
        if self.cli.json {
            return Format::Json;
        }
        if let Some(f) = self.cli.format {
            return f;
        }
        if let Some(t) = text {
            return t;
        }
        // Any format but `auto`, checked as the settings were read.
        Format::parse(&self.config.format()).unwrap_or_else(|_| Format::auto(self.tty))
    }

    /// The rows a list over the program shows without `--limit`: the `limit`
    /// setting's (100) on a terminal, which says so when it cuts; every row
    /// elsewhere, unless someone set it. A program reads them there (grep,
    /// wc, a file), and a cut it can't see is a wrong answer.
    #[must_use]
    pub fn default_limit(&self) -> Option<usize> {
        if !self.tty && self.config.lookup("limit").is_none() {
            return None;
        }
        self.config.limit()
    }

    /// The query plan for a list command the bridge pages (fails on a bad
    /// filter).
    pub fn plan_for(&self, command: &crate::cli::Commands) -> anyhow::Result<Plan> {
        let (args, cap) = self.query(command);
        Ok(Plan::build(&args, cap, bridge_filter_field(command))?)
    }

    /// The list options for rows that come whole: made here, or by a bridge
    /// command that takes no paging.
    pub fn local_plan(&self, command: &crate::cli::Commands) -> anyhow::Result<Post> {
        let (args, cap) = self.query(command);
        Ok(Plan::local(&args, cap)?)
    }

    /// `command`'s list options, and its rows without `--limit`.
    fn query(&self, command: &crate::cli::Commands) -> (QueryArgs, Option<usize>) {
        let q = command.query_opts();
        let args = q
            .map(|q| {
                let (start, end) = command.range();
                q.to_plan(start, end, command.pattern())
            })
            .unwrap_or_default();
        let cap = if command.uncapped() {
            None
        } else {
            self.default_limit()
        };
        (args, cap)
    }
}

/// The row field the bridge `filter` argument matches (case-insensitive
/// contains) for this command, if any — enables server-side pushdown.
#[must_use]
pub fn bridge_filter_field(command: &crate::cli::Commands) -> Option<&'static str> {
    use crate::cli::{ClassCmd, CmtCmd, Commands, FindCmd, FnCmd, StrCmd, SymCmd, TypeCmd};
    match command {
        Commands::Fn {
            cmd: FnCmd::Ls { .. },
        }
        | Commands::Sym {
            cmd: SymCmd::Ls { .. },
        }
        | Commands::Type {
            cmd: TypeCmd::Ls { .. },
        } => Some("name"),
        Commands::Str {
            cmd: StrCmd::Ls { .. },
        } => Some("value"),
        Commands::Cmt {
            cmd: CmtCmd::Ls { .. },
        } => Some("text"),
        Commands::Class {
            cmd: ClassCmd::Ls { .. } | ClassCmd::External { .. },
        } => Some("class"),
        Commands::Find {
            cmd: FindCmd::C { .. },
        } => Some("function"),
        _ => None,
    }
}

/// A live bridge session: one connected client for the whole invocation.
pub struct Session {
    pub client: BridgeClient,
    /// Project path the bridge serves.
    pub project: PathBuf,
    /// The bridge's `ping` reply when this session connected.
    pub ping: serde_json::Value,
}

impl Session {
    /// The bridge of the program `-d` names (started as needed), every
    /// request scoped to that program.
    pub fn ensure(app: &App) -> anyhow::Result<Self> {
        let t = app.db()?;
        let named = t.program.is_some();
        let s = Self::open(app, t.project, t.program)?;
        if !named && let Some(p) = s.program_name() {
            crate::used::mark(&s.project, &p, None);
        }
        Ok(s)
    }

    /// Every request from here on is about `program`.
    pub fn turn_to(&mut self, program: Option<String>) {
        if let Some(p) = &program {
            crate::used::mark(&self.project, p, None);
        }
        self.client.set_program(program);
    }

    /// A session on `project` (its bridge started as needed), every request
    /// scoped to `program` (None = the bridge's current program).
    pub fn open(app: &App, project: PathBuf, program: Option<String>) -> anyhow::Result<Self> {
        let start = Start {
            program: program.clone(),
            create: false,
        };
        let live = bridge::ensure(
            &project,
            || app.toolchain(),
            start,
            &app.config,
            app.cli.quiet,
        )?;
        if let Some(p) = &program {
            crate::used::mark(&project, p, None);
        }
        let mut session = Self::from_live(live, project, app);
        session.client.set_program(program);
        Ok(session)
    }

    /// Wrap a connected bridge.
    #[must_use]
    pub fn from_live(live: bridge::Live, project: PathBuf, app: &App) -> Self {
        let mut s = Self {
            client: live.client,
            project,
            ping: live.ping,
        };
        s.serve(app);
        s
    }

    /// Requests from here on are of `app`'s command line: its `-v`, `-q` and
    /// `--timeout`.
    pub fn serve(&mut self, app: &App) {
        let client = &mut self.client;
        client.set_verbose(app.cli.verbose > 0);
        client.set_quiet(app.cli.quiet);
        client.set_timeouts(&app.config);
        // --timeout 0: as long as it takes
        if let Some(t) = app.cli.timeout {
            client.set_timeout((t > 0).then(|| std::time::Duration::from_secs(t.into())));
        }
        client.set_watch(!app.cli.quiet && std::io::stderr().is_terminal());
    }

    /// The program this session's requests act on: the `-d` scope, else
    /// the bridge's current program (from the connect-time `ping`).
    #[must_use]
    pub fn program_name(&self) -> Option<String> {
        self.client.program().map(str::to_string).or_else(|| {
            self.ping
                .get("program")
                .and_then(|v| v.as_str())
                .map(str::to_string)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn app(dir: &Path, argv: &str, env: &[(&str, &str)]) -> App {
        let global = dir.join("cfg/config.toml");
        let env: Vec<(String, String)> = env
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect();
        let config = Config::load_with(dir, &global, |k| {
            env.iter().find(|(n, _)| n == k).map(|(_, v)| v.clone())
        })
        .unwrap();
        App::with_config(
            crate::cli::try_parse_from(crate::cli::argv(argv)).unwrap(),
            config,
        )
        .unwrap()
    }

    #[test]
    fn db_names_resolve_through_the_workspace() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path();
        std::fs::write(p.join("k.macho"), b"x").unwrap();
        std::fs::write(p.join("other.bin"), b"x").unwrap();
        std::fs::write(
            p.join(".gd.toml"),
            "project = \"agx\"\nprojects_dir = \"/projects\"\n\n[db]\ndefault = \"k\"\nk = \"k.macho\"\nfw = \"fw.bin\"\n",
        )
        .unwrap();
        let t = |argv: &str| app(p, argv, &[]).db().map_err(|e| e.to_string());
        let agx = PathBuf::from("/projects/agx");
        let prog = |n: &str, alias: Option<&str>| Target {
            project: agx.clone(),
            program: Some(n.into()),
            alias: alias.map(Into::into),
            named: None,
        };
        assert_eq!(t("info"), Ok(prog("k", Some("k"))));
        assert_eq!(t("-d fw info"), Ok(prog("fw", Some("fw"))));
        // a binary an alias names: that alias
        assert_eq!(t("-d k.macho info"), Ok(prog("k", Some("k"))));
        // a binary none names: open it first
        let e = t("-d other.bin info").unwrap_err();
        assert!(e.contains("not open in this workspace"), "{e}");
        // a program of the project, and of another project
        assert_eq!(t("-d crackme info"), Ok(prog("crackme", None)));
        assert_eq!(
            t("-d old:v1 info"),
            Ok(Target {
                project: "/projects/old".into(),
                program: Some("v1".into()),
                alias: None,
                named: Some("old".into()),
            })
        );
        assert_eq!(
            t("-d /p/old: info").map(|t| (t.project, t.program)),
            Ok(("/p/old".into(), None))
        );
        // each named as -d takes it
        for name in ["k", "crackme", "old:v1", "agx:k", "/p/old:v1", "/p/old:"] {
            assert_eq!(t(&format!("-d {name} info")).unwrap().label(), name);
        }
        assert_eq!(app(p, "info", &[]).implicit_db(), Some("k"));
        assert_eq!(app(p, "-d fw info", &[]).implicit_db(), None);
        // GD_PROJECT picks the project; the aliases stay the workspace's
        let e = app(p, "-d fw info", &[("GD_PROJECT", "two")]).db().unwrap();
        assert_eq!(e.project, PathBuf::from("/projects/two"));
    }

    #[test]
    fn a_list_is_cut_on_a_terminal_or_when_asked() {
        let d = tempfile::tempdir().unwrap();
        let limit = |line: &str, tty: bool, env: &[(&str, &str)]| {
            let mut a = app(d.path(), line, env);
            a.tty = tty;
            let c = &a.cli.command;
            (
                a.plan_for(c).unwrap().post.limit,
                a.local_plan(c).unwrap().limit,
            )
        };
        assert_eq!(limit("fn ls", true, &[]), (Some(100), Some(100)));
        assert_eq!(limit("fn ls", false, &[]), (None, None));
        let set = [("GD_LIMIT", "7")];
        assert_eq!(limit("fn ls", false, &set), (Some(7), Some(7)));
        assert_eq!(limit("fn ls --limit 0", true, &set), (None, None));
        // what was asked for is shown whole
        assert_eq!(limit("dis main", true, &set), (None, None));
    }

    #[test]
    fn no_workspace_no_project() {
        let d = tempfile::tempdir().unwrap();
        let e = app(d.path(), "info", &[]).db().unwrap_err();
        assert!(e.to_string().contains("no project here"), "{e}");
    }

    #[test]
    fn bridge_filter_field_matrix() {
        let field = |argv: &str| {
            bridge_filter_field(
                &crate::cli::try_parse_from(crate::cli::argv(argv))
                    .unwrap()
                    .command,
            )
        };
        assert_eq!(field("fn ls"), Some("name"));
        assert_eq!(field("str ls"), Some("value"));
        assert_eq!(field("cmt ls x"), Some("text"));
        assert_eq!(field("find c x"), Some("function"));
        assert_eq!(field("xref to main"), None);
    }
}
