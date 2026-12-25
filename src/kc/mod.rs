//! Kernelcaches: an MH_FILESET Mach-O (macOS 11+, iOS 15+ Apple silicon)
//! holding the kernel and its kexts, a fileset entry each: a Mach-O header
//! whose segments lie where the cache put them, its pointers in the
//! cache's chains, its symbols in the cache's `__LINKEDIT`. gd reads the
//! file itself, and takes an image out of it as a Mach-O of its own.

mod extract;
#[cfg(test)]
mod tests;

pub use extract::extract;

use std::collections::{HashMap, HashSet};
use std::path::Path;

use crate::error::{Error, Result};
use crate::macho::{
    self, Kind, MH_MAGIC_64, Segment, Symbol, defined, load_commands, segments, u16_le, u32_le,
    u64_le, until_nul,
};

const MH_FILESET: u32 = 0xc;
const CPU_TYPE_ARM64: u32 = 0x0100_000c;
const LC_FILESET_ENTRY: u32 = 0x8000_0035;

/// Kexts go by their bundle ids.
const KEXT: Kind = Kind {
    one: "kext",
    before: '.',
    after: "",
    tip: "a kext is named by its bundle id (com.apple.AGXG15C), or the last part of it",
};

fn bad(msg: &str) -> Error {
    Error::Usage(format!("not a kernelcache gd can read: {msg}"))
}

/// The file at `path` is a kernelcache (its header only: cheap).
#[must_use]
pub fn is(path: &Path) -> bool {
    let mut head = [0u8; 32];
    std::fs::File::open(path)
        .and_then(|mut f| std::io::Read::read_exact(&mut f, &mut head))
        .is_ok_and(|()| fileset(&head))
}

fn fileset(d: &[u8]) -> bool {
    u32_le(d, 0) == MH_MAGIC_64 && u32_le(d, 12) == MH_FILESET
}

/// A kernelcache's bytes.
pub fn read(path: &Path) -> Result<Vec<u8>> {
    std::fs::read(path).map_err(|e| Error::Other(format!("{}: {e}", path.display())))
}

/// The images of a kernelcache (the kernel, the kexts with code): each
/// one's bundle id, and where its Mach-O header is in the file.
pub fn entries(d: &[u8]) -> Result<Vec<(String, usize)>> {
    if !fileset(d) {
        return Err(bad("not an MH_FILESET Mach-O"));
    }
    if u32_le(d, 4) != CPU_TYPE_ARM64 {
        return Err(bad("only arm64 ones are read"));
    }
    let images: Vec<(String, usize)> = load_commands(d, 0)
        .filter(|&(cmd, _, _)| cmd == LC_FILESET_ENTRY)
        .map(|(_, off, size)| {
            let name = d
                .get(off + u32_le(d, off + 24) as usize..off + size)
                .ok_or_else(|| bad("a kext's name is past its load command"))?;
            let name = String::from_utf8_lossy(until_nul(name)).into_owned();
            let at = u64_le(d, off + 16) as usize;
            if at >= d.len() {
                return Err(bad(&format!("{name} is past the file's end")));
            }
            Ok((name, at))
        })
        .collect::<Result<_>>()?;
    if images.is_empty() {
        return Err(bad("it has no images"));
    }
    Ok(images)
}

/// The image `name` names, as [`named`] finds it: its bundle id, and where
/// its Mach-O header is.
pub fn image(d: &[u8], name: &str) -> Result<(String, usize)> {
    let mut images = entries(d)?;
    let ids: Vec<&str> = images.iter().map(|(id, _)| id.as_str()).collect();
    let id = named(&ids, name)?;
    let i = ids.iter().position(|k| *k == id).unwrap_or_default();
    Ok(images.swap_remove(i))
}

/// The image whose Mach-O header is loaded at `address`: its bundle id, and
/// where the header is in the file.
pub fn image_at(d: &[u8], address: u64) -> Result<Option<(String, usize)>> {
    let mut images = entries(d)?.into_iter();
    Ok(images.find(|&(_, at)| {
        segments(d, at)
            .first()
            .is_some_and(|s| s.address == address)
    }))
}

/// The one of `images` that `name` names: by its bundle id, or the one
/// bundle id ending in `.name`, in any case.
pub fn named<'a>(images: &[&'a str], name: &str) -> Result<&'a str> {
    macho::named(images, name, &KEXT)
}

/// Where the images of a kernelcache lie: the first address, and the last.
#[must_use]
pub fn span(d: &[u8]) -> (u64, u64) {
    let whole = segments(d, 0);
    let last = |s: &Segment| s.address.saturating_add(s.size as u64).saturating_sub(1);
    (
        base(&whole),
        whole.iter().map(last).max().unwrap_or_default(),
    )
}

/// What a kernelcache's images name each of `wanted`, and whether it is
/// code: an external symbol before a local one at the same address.
pub fn names(d: &[u8], wanted: &HashSet<u64>) -> Result<HashMap<u64, (String, bool)>> {
    let mut found: HashMap<u64, Symbol> = HashMap::new();
    for (_, at) in entries(d)? {
        for s in defined(d, at).filter(|s| wanted.contains(&s.address)) {
            if found
                .get(&s.address)
                .is_none_or(|was| s.external && !was.external)
            {
                found.insert(s.address, s);
            }
        }
    }
    Ok(found
        .into_iter()
        .map(|(a, s)| (a, (s.name().into_owned(), s.code)))
        .collect())
}

/// Where a kernelcache's chained pointers count from.
fn base(whole: &[Segment]) -> u64 {
    whole
        .iter()
        .find(|s| s.offset == 0 && s.size > 0)
        .map_or(0, |s| s.address)
}
