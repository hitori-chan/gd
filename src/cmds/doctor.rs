//! `gd doctor`: Ghidra, the JDK, the bridge build, locks and bridges.

use crate::app::App;
use crate::bridge::{self, Plugin};
use crate::config::tilde;
use crate::error::Error;
use crate::render::Format;
use anyhow::Result;
use serde_json::{Value as Json, json};

pub fn doctor(app: &App, clear_stale: bool) -> Result<String> {
    // A row per check.
    let mut out: Vec<Json> = Vec::new();
    let mut failures = 0u32;
    let mut line = |out: &mut Vec<Json>, ok: bool, warn: bool, label: &str, detail: String| {
        let state = if ok {
            "ok"
        } else if warn {
            "warn"
        } else {
            failures += 1;
            "FAIL"
        };
        out.push(json!({"check": label, "ok": state, "detail": detail}));
    };

    line(
        &mut out,
        true,
        false,
        "gd",
        format!(
            "{} (bridge api {})",
            env!("CARGO_PKG_VERSION"),
            crate::proto::API_V
        ),
    );
    let global = &app.config.global.path;
    let state = if global.exists() {
        ""
    } else {
        " (not created)"
    };
    line(
        &mut out,
        true,
        false,
        "config",
        format!("{}{state}", tilde(global)),
    );
    let local = app
        .config
        .local
        .as_ref()
        .map_or("none".into(), |l| tilde(&l.path));
    line(&mut out, true, false, "workspace", local);

    // Ghidra.
    match app.ghidra() {
        Ok(g) => line(
            &mut out,
            true,
            false,
            "ghidra",
            format!("{} ({}, {})", g.dir.display(), g.version, g.source),
        ),
        Err(e) => line(&mut out, false, false, "ghidra", e.to_string()),
    }

    // JDK.
    match app.jdk() {
        Ok(j) => line(
            &mut out,
            true,
            false,
            "jdk",
            format!("{} ({}, from {})", j.home.display(), j.major, j.source),
        ),
        Err(e) => line(&mut out, false, false, "jdk", e.to_string()),
    }

    // Bridge compile (doctor explicitly checks it; shared cache).
    match (app.ghidra(), app.jdk()) {
        (Ok(g), Ok(j)) => match bridge::ensure_compiled(&g, &j) {
            Ok(dir) => line(
                &mut out,
                true,
                false,
                "bridge compile",
                dir.display().to_string(),
            ),
            Err(e) => line(&mut out, false, false, "bridge compile", format!("{e:#}")),
        },
        _ => line(
            &mut out,
            false,
            false,
            "bridge compile",
            "skipped (ghidra/jdk missing)".into(),
        ),
    }

    // The plugin in Ghidra's GUI: optional.
    if let Ok(g) = app.ghidra() {
        let dir = tilde(&bridge::plugin_dir(&g)?);
        match bridge::plugin(&g)? {
            Plugin::Missing => out.push(json!({
                "check": "gui plugin",
                "ok": "-",
                "detail": "not installed: gd gui install lets gd work on the project open in Ghidra's GUI",
            })),
            Plugin::Ours => line(&mut out, true, false, "gui plugin", dir),
            Plugin::Outdated => line(
                &mut out,
                false,
                true,
                "gui plugin",
                format!("{dir} is another gd's: gd gui install, then restart Ghidra"),
            ),
        }
    }

    // Stale project locks (under the projects dir, if it exists).
    let projects_dir = &app.projects_dir;
    if projects_dir.exists() {
        let stale = bridge::find_stale_locks(projects_dir);
        if stale.is_empty() {
            line(
                &mut out,
                true,
                false,
                "project locks",
                "no stale locks".into(),
            );
        } else {
            line(
                &mut out,
                false,
                true,
                "project locks",
                format!(
                    "{} unheld lock file(s){}",
                    stale.len(),
                    if clear_stale {
                        ""
                    } else {
                        " (harmless; --clear-stale removes)"
                    }
                ),
            );
            if clear_stale {
                for p in bridge::clear_stale_locks(projects_dir) {
                    out.push(json!({"check": "project locks", "ok": "ok", "detail": format!("cleared {}", p.display())}));
                }
            }
        }
    } else {
        line(
            &mut out,
            true,
            false,
            "project locks",
            format!("projects dir not created yet ({})", projects_dir.display()),
        );
    }

    // Bridges of known projects (`<projects_dir>/<name>.gpr`): stale
    // endpoint files (dead pid) are harmless — the next start cleans them —
    // so they are warnings.
    for project in bridge::projects_in(projects_dir) {
        let name = bridge::project_name(&project);
        let Ok(bd) = bridge::state_dir(&project) else {
            continue;
        };
        match bridge::probe(&project) {
            bridge::Probe::Live(l) => line(
                &mut out,
                true,
                false,
                &format!("bridge {name}"),
                if l.ef.gui {
                    format!("in Ghidra's GUI (pid {})", l.ef.pid)
                } else {
                    format!("running (pid {})", l.ef.pid)
                },
            ),
            bridge::Probe::Stale { ef, reason } => line(
                &mut out,
                false,
                true,
                &format!("bridge {name}"),
                format!("pid {} stale: {reason} (restarted on next use)", ef.pid),
            ),
            bridge::Probe::Refused(e) => line(
                &mut out,
                false,
                true,
                &format!("bridge {name}"),
                e.to_string(),
            ),
            bridge::Probe::Down => {
                let endpoint = bridge::endpoint_path(&bd);
                if endpoint.exists() {
                    let hangs = bridge::live_endpoint(&bd);
                    line(
                        &mut out,
                        false,
                        true,
                        &format!("bridge {name}"),
                        hangs.map_or("stale endpoint file (pid dead)".into(), |ef| {
                            format!("pid {} does not answer", ef.pid)
                        }),
                    );
                    if clear_stale
                        && bridge::cleanup_endpoint_files(&bd, &project).is_ok()
                        && !endpoint.exists()
                    {
                        out.push(json!({"check": format!("bridge {name}"), "ok": "ok", "detail": "cleared the stale endpoint"}));
                    }
                }
            }
        }
    }

    let text = crate::render::render(&out, app.output_format(Some(Format::Table)))?;
    if failures > 0 {
        // The report is the point of `doctor`: print it before failing.
        use std::io::Write;
        let _ = std::io::stdout().lock().write_all(text.as_bytes());
        Err(Error::DoctorFailed.into())
    } else {
        Ok(text)
    }
}
