//! gd: Ghidra from the command line.
//!
//! Architecture: a Java bridge (`bridge/`, compiled by gd into a Ghidra
//! module) runs inside a headless Ghidra JVM, one per project, exposing the
//! Ghidra API over a newline-delimited JSON protocol on a Unix socket.
//! This crate is the client: CLI, query planner, filter engine, rendering.
//! Linux only.

#[cfg(not(target_os = "linux"))]
compile_error!("gd supports Linux only");

pub mod app;
pub mod bridge;
pub mod cases;
pub mod cli;
pub mod client;
pub mod cmds;
pub mod config;
pub mod dsc;
pub mod error;
pub mod fat;
mod files;
pub mod filter;
pub mod ghidra;
mod git;
pub mod kc;
pub mod kcdiff;
mod macho;
pub mod matching;
pub mod notes;
pub mod pattern;
pub mod plan;
pub mod proto;
pub mod render;
#[cfg(feature = "setup")]
pub mod setup;
pub mod sysreg;
pub mod textdiff;
pub mod transport;
pub mod used;
mod wait;
pub mod watch;
pub mod words;
pub mod workspace;

pub use error::{Error, Result};
