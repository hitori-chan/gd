//! An image out of a kernelcache, as a Mach-O of its own.

use std::borrow::Cow;

use super::*;
use crate::macho::{Moved, put64};

const LC_DYLD_CHAINED_FIXUPS: u32 = 0x8000_0034;
/// DYLD_CHAINED_PTR_64_KERNEL_CACHE: a target of 30 bits past the cache's
/// base, two bits of its cache's level, the pointer's signature, and how
/// far the next one is, in words.
const KERNEL_CACHE_POINTERS: u16 = 8;
/// DYLD_CHAINED_PTR_START_NONE: a page without pointers.
const NO_POINTERS: u16 = 0xffff;

/// The image `bundle` of the kernelcache `d`, whose header is at `at`, as a
/// Mach-O of its own: its segments one after the other, each pointer of the
/// cache's chains in them the address it points to, and a `__LINKEDIT` of
/// its own symbols and functions' starts alone. The addresses stay, so what
/// it uses of other images is where the cache has it.
pub fn extract(d: &[u8], bundle: &str, at: usize) -> Result<Vec<u8>> {
    let fail = |why: &str| bad(&format!("{bundle}: {why}"));
    let head = d.get(at..).and_then(macho::head);
    let head = head.ok_or_else(|| fail("its load commands are cut short"))?;
    let (mut out, moved) = macho::pack(head, d.len(), &fail, |s| {
        let bytes = d.get(s.offset..s.offset.saturating_add(s.size));
        let bytes = bytes.ok_or_else(|| fail("a segment runs past the file"))?;
        Ok(Some(Cow::Borrowed(bytes)))
    })?;
    point(d, &moved, &mut out)?;
    macho::link(&mut out, d, &[], d.len(), &fail)?;
    Ok(out)
}

/// Write into `out` what each pointer of the cache's chains points to, in
/// the segments `moved` there.
fn point(d: &[u8], moved: &[Moved], out: &mut [u8]) -> Result<()> {
    let Some((_, off, _)) = load_commands(d, 0).find(|&(cmd, _, _)| cmd == LC_DYLD_CHAINED_FIXUPS)
    else {
        return Ok(()); // its pointers are addresses
    };
    let whole = segments(d, 0);
    // the cache's own __TEXT: its header is at the file's start
    let base = base(&whole);
    let fixups = u32_le(d, off + 8) as usize;
    let image = fixups + u32_le(d, fixups + 4) as usize;
    for (i, s) in whole.iter().enumerate().take(u32_le(d, image) as usize) {
        let starts = u32_le(d, image + 4 + 4 * i) as usize;
        if starts == 0 || s.offset >= d.len() {
            continue; // a segment without pointers
        }
        let starts = image + starts;
        let (page, format) = (u16_le(d, starts + 4) as usize, u16_le(d, starts + 6));
        if format != KERNEL_CACHE_POINTERS || page == 0 {
            return Err(bad(&format!(
                "its pointers are of a format gd doesn't know ({format})"
            )));
        }
        for n in 0..u16_le(d, starts + 20) as usize {
            let first = u16_le(d, starts + 22 + 2 * n);
            let from = s.offset + n * page;
            let ours = |m: &Moved| m.offset < from + page && from < m.offset + m.size;
            if first == NO_POINTERS || !moved.iter().any(ours) {
                continue;
            }
            let mut at = from + first as usize;
            loop {
                let v = u64_le(d, at);
                if let Some(m) = moved
                    .iter()
                    .find(|m| m.offset <= at && at + 8 <= m.offset + m.size)
                {
                    if v >> 30 & 3 != 0 {
                        return Err(bad("a pointer into another kernel collection"));
                    }
                    let target = base.wrapping_add(v & 0x3fff_ffff);
                    put64(out, m.to + (at - m.offset), target);
                }
                let next = (v >> 51 & 0xfff) as usize * 4;
                // a chain ends in its page: the next one has its own
                if next == 0 || at + next >= from + page {
                    break;
                }
                at += next;
            }
        }
    }
    Ok(())
}
