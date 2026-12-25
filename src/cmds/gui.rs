//! `gd gui install|uninstall`: gd's plugin in Ghidra's GUI, which lets gd
//! work on the project open there (`bridge/gui.rs`).

use anyhow::Result;

use super::message;
use crate::app::App;
use crate::bridge;
use crate::cli::GuiCmd;
use crate::config::tilde;

pub fn gui(app: &App, cmd: &GuiCmd) -> Result<String> {
    let ghidra = app.ghidra()?;
    let said = match cmd {
        GuiCmd::Install => {
            let dir = bridge::install(&ghidra, &app.jdk()?)?;
            format!(
                "installed {}: from its next start, Ghidra's GUI lets gd work on the project open there",
                tilde(&dir)
            )
        }
        GuiCmd::Uninstall => match bridge::uninstall(&ghidra)? {
            Some(dir) => format!(
                "removed {} (a Ghidra that runs has it until it exits)",
                tilde(&dir)
            ),
            None => format!("not installed ({})", tilde(&bridge::plugin_dir(&ghidra)?)),
        },
    };
    Ok(message(app, &said))
}
