//! End-to-end tests: the real `gd` against a real Ghidra. A missing or
//! broken environment fails them, never skips them.
//!
//! One test per subject, in a workspace, project and bridge of its own:
//! `cargo test --test e2e cxx` runs one. Its phases run in order; one that
//! fails is reported, and the rest still run.

#[macro_use]
mod harness;

mod assembler;
mod bridge;
mod bytes;
mod code;
mod cxx;
mod diff;
mod golang;
mod gui;
mod images;
mod linux;
mod memory;
mod objc;
mod patches;
mod ports;
mod program;
mod read;
mod rust;
mod script;
mod search;
mod unwind;
mod workspace;
mod write;
