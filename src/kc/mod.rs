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

use rda_common::kc::{base, head};

use crate::error::{Error, Result};
use crate::macho::{self, Kind, Segment, load_commands, segments, u16_le, u32_le, u64_le};

/// Kexts go by their bundle ids.
const KEXT: Kind = Kind {
    one: "kext",
    before: '.',
    after: "",
    tip: "a kext is named by its bundle id (com.apple.AGXG15C), or the last part of it",
};

fn bad(why: impl std::fmt::Display) -> Error {
    Error::Usage(format!("not a kernelcache gd can read: {why}"))
}

/// The file at `path` is a kernelcache (its header only: cheap).
#[must_use]
pub fn is(path: &Path) -> bool {
    head(path).is_some()
}

/// A kernelcache's bytes.
pub fn read(path: &Path) -> Result<Vec<u8>> {
    std::fs::read(path).map_err(|e| Error::Other(format!("{}: {e}", path.display())))
}

/// The images of a kernelcache (the kernel, the kexts with code): each
/// one's bundle id, and where its Mach-O header is in the file.
pub fn entries(d: &[u8]) -> Result<Vec<(String, usize)>> {
    rda_common::kc::images(d).map_err(bad)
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
    let last = |s: &Segment| s.address.saturating_add(s.size as u64).saturating_sub(1);
    let end = segments(d, 0).iter().map(last).max();
    (base(d), end.unwrap_or_default())
}

/// What a kernelcache's images name each of `wanted`, and whether it is
/// code.
pub fn names(d: &[u8], wanted: &HashSet<u64>) -> Result<HashMap<u64, (String, bool)>> {
    rda_common::kc::names(d, wanted).map_err(bad)
}
