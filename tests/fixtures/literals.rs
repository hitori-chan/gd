//! gd e2e fixture: a Rust library's literals (bridge/rust/RustStrings).
//! They lie one after another with nothing between them, and what uses one
//! has its length: the code beside the address (`say`), a table of slices
//! (`NAMES`), the two arrays LLVM makes of a `match` (`color`). A format
//! string is a template, each piece behind its length (`left`). arm64 code
//! copies a short one: 8 bytes loaded, the rest a number (`sent`).
//!
//! Built with:
//!   rustc -O -C panic=abort -C strip=symbols --crate-type cdylib \
//!     -C link-arg=-nostdlib -o literals.so literals.rs
//!   the same with --target aarch64-unknown-linux-gnu -C linker=rust-lld
//!     -C linker-flavor=ld.lld -o literals_arm64.so
//! Both hold parts of Rust's core, under Rust's license: rust-LICENSE.
#![no_std]
use core::fmt::{self, Write};

#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    loop {}
}

#[no_mangle]
#[inline(never)]
pub extern "C" fn emit(p: *const u8, n: usize) -> i32 {
    unsafe { core::ptr::read_volatile(p.wrapping_add(n)) as i32 }
}

struct Out;
impl Write for Out {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        emit(s.as_ptr(), s.len());
        Ok(())
    }
}

#[no_mangle]
pub extern "C" fn say(k: u32, x: i32) -> i32 {
    let s = |s: &str| emit(s.as_ptr(), s.len());
    match k {
        0 => s("connection refused") + x,
        1 => s("broken pipe") * x,
        2 => s("already exists") - x,
        _ => s("other error"),
    }
}

static NAMES: [&str; 4] = ["north by northwest", "south of the border", "east of eden", "west side story"];
#[no_mangle]
pub extern "C" fn pick(i: usize) -> i32 {
    let s = NAMES[i & 3];
    emit(s.as_ptr(), s.len())
}

#[no_mangle]
pub extern "C" fn color(n: u32) -> i32 {
    let s = match n {
        0 => "crimson",
        1 => "ultramarine",
        2 => "chartreuse",
        3 => "vermilion",
        4 => "aquamarine",
        5 => "burnt sienna",
        _ => "transparent",
    };
    emit(s.as_ptr(), s.len())
}

#[no_mangle]
pub extern "C" fn left(n: u32, of: u32) -> i32 {
    write!(Out, "{n} of {of} files are left to send").is_ok() as i32
}

#[no_mangle]
pub extern "C" fn sent(out: &mut [u8; 10]) {
    *out = *b"files sent";
}
