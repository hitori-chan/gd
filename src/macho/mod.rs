//! 64-bit Mach-O files as the caches Apple links its images into hold them:
//! a kernelcache's kexts, a dyld shared cache's libraries. Reading a header,
//! and taking an image out as a file of its own.

mod image;

pub(crate) use image::*;

use std::borrow::Cow;

pub(crate) const MH_MAGIC_64: u32 = 0xfeed_facf;
pub(crate) const LC_SEGMENT_64: u32 = 0x19;
pub(crate) const LC_SYMTAB: u32 = 0x2;
pub(crate) const LC_DYSYMTAB: u32 = 0xb;
pub(crate) const LC_UUID: u32 = 0x1b;
/// S_ATTR_PURE_INSTRUCTIONS and S_ATTR_SOME_INSTRUCTIONS.
pub(crate) const INSTRUCTIONS: u32 = 0x8000_0400;

pub(crate) fn u32_le(b: &[u8], at: usize) -> u32 {
    b.get(at..at.saturating_add(4))
        .map_or(0, |s| u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

pub(crate) fn u64_le(b: &[u8], at: usize) -> u64 {
    u64::from(u32_le(b, at)) | u64::from(u32_le(b, at.saturating_add(4))) << 32
}

pub(crate) fn u16_le(b: &[u8], at: usize) -> u16 {
    b.get(at..at.saturating_add(2))
        .map_or(0, |s| u16::from_le_bytes([s[0], s[1]]))
}

pub(crate) fn until_nul(b: &[u8]) -> &[u8] {
    &b[..b.iter().position(|&c| c == 0).unwrap_or(b.len())]
}

/// The build id of the Mach-O whose header is at `at`, if it has one.
#[must_use]
pub fn uuid(d: &[u8], at: usize) -> Option<&[u8]> {
    let (_, off, _) = load_commands(d, at).find(|&(cmd, _, _)| cmd == LC_UUID)?;
    d.get(off + 8..off + 24)
}

/// A symbol an image defines.
pub(crate) struct Symbol<'a> {
    pub address: u64,
    pub external: bool,
    /// Its section holds instructions.
    pub code: bool,
    name: &'a [u8],
}

impl<'a> Symbol<'a> {
    pub fn name(&self) -> Cow<'a, str> {
        String::from_utf8_lossy(self.name)
    }
}

/// The symbols the Mach-O header at `at` defines in a section, without a
/// debugger's entries.
pub(crate) fn defined(d: &[u8], at: usize) -> impl Iterator<Item = Symbol<'_>> {
    // a symbol's section is a number: from 1, in the load commands' order
    let code: Vec<bool> = segments(d, at)
        .iter()
        .flat_map(|s| sections(d, s))
        .map(|s| u32_le(d, s + 64) & INSTRUCTIONS != 0)
        .collect();
    load_commands(d, at)
        .filter(|&(cmd, _, _)| cmd == LC_SYMTAB)
        .flat_map(move |(_, off, _)| nlists(d, off))
        .filter_map(move |(n, name)| {
            let kind = n[4];
            (kind & 0xe0 == 0 && kind & 0x0e == 0x0e && !name.is_empty()).then(|| Symbol {
                address: u64_le(n, 8),
                external: kind & 1 != 0,
                code: code.get(usize::from(n[5]).wrapping_sub(1)) == Some(&true),
                name,
            })
        })
}

/// The entries of the symbol table the LC_SYMTAB at `off` names, each with
/// its name.
pub(crate) fn nlists(d: &[u8], off: usize) -> impl Iterator<Item = (&[u8; 16], &[u8])> {
    let (symbols, count) = (u32_le(d, off + 8) as usize, u32_le(d, off + 12) as usize);
    let (names, size) = (u32_le(d, off + 16) as usize, u32_le(d, off + 20) as usize);
    let names = d.get(names..names.saturating_add(size)).unwrap_or(&[]);
    let table = d.get(symbols..).unwrap_or(&[]).as_chunks::<16>().0;
    table.iter().take(count).map(move |n| {
        let name = names.get(u32_le(n, 0) as usize..).unwrap_or(&[]);
        (n, until_nul(name))
    })
}

/// The load commands of the Mach-O header at `at`: (cmd, offset, size).
pub(crate) fn load_commands(d: &[u8], at: usize) -> impl Iterator<Item = (u32, usize, usize)> + '_ {
    let ncmds = if u32_le(d, at) == MH_MAGIC_64 {
        u32_le(d, at + 16) as usize
    } else {
        0
    };
    let mut off = at + 32;
    (0..ncmds).map_while(move |_| {
        let (cmd, size) = (u32_le(d, off), u32_le(d, off + 4) as usize);
        if size < 8 || off + size > d.len() {
            return None;
        }
        let here = off;
        off += size;
        Some((cmd, here, size))
    })
}

/// A segment: its load command, its name, and where it is.
pub(crate) struct Segment<'a> {
    pub command: usize,
    pub name: &'a [u8],
    pub address: u64,
    pub offset: usize,
    pub size: usize,
}

pub(crate) fn segments(d: &[u8], at: usize) -> Vec<Segment<'_>> {
    load_commands(d, at)
        .filter(|&(cmd, _, size)| cmd == LC_SEGMENT_64 && size >= 72)
        .map(|(_, off, _)| Segment {
            command: off,
            name: until_nul(&d[off + 8..off + 24]),
            address: u64_le(d, off + 24),
            offset: u64_le(d, off + 40) as usize,
            size: u64_le(d, off + 48) as usize,
        })
        .collect()
}

/// Where the sections of a segment are described.
pub(crate) fn sections(d: &[u8], s: &Segment) -> impl Iterator<Item = usize> + use<> {
    let size = u32_le(d, s.command + 4) as usize;
    let count = (u32_le(d, s.command + 64) as usize).min((size - 72) / 80);
    let first = s.command + 72;
    (0..count).map(move |i| first + 80 * i)
}
