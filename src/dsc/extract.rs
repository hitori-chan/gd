//! An image out of a dyld shared cache, as a Mach-O of its own.

use std::borrow::Cow;

use super::*;
use crate::macho::{MH_MAGIC_64, segments};

/// More than any image has, of segments or of symbols: a header that says
/// more is broken.
const MOST: usize = 1 << 29;
/// What the cache's builder gives libobjc: every image's selectors and
/// class tables, 120 MB, in segments without a section.
const OF_ALL_IMAGES: [&[u8]; 2] = [b"__OBJC_RO", b"__OBJC_RW"];

/// The image `name` of the cache, whose header is at `address`, as a Mach-O
/// of its own: its segments one after the other, each pointer in them the
/// address it points to, and a `__LINKEDIT` of its own symbols, functions'
/// starts and exports alone. The addresses stay, so what it uses of other
/// images is where the cache has it.
pub fn extract(cache: &Cache, name: &str, address: u64) -> Result<Vec<u8>> {
    let fail = |why: &str| bad(&format!("{name}: {why}"));
    let head = header(cache, address)?.ok_or_else(|| fail("it has no 64-bit Mach-O header"))?;
    let head = macho::head(&head).ok_or_else(|| fail("its load commands are cut short"))?;
    let (mut out, moved) = macho::pack(head, MOST, &fail, |s| {
        if OF_ALL_IMAGES.contains(&s.name) {
            return Ok(None);
        }
        let bytes = cache.read(s.address, s.size)?;
        let bytes = bytes.ok_or_else(|| fail("a segment is outside the cache"))?;
        Ok(Some(Cow::Owned(bytes)))
    })?;
    for m in moved.iter().filter(|m| m.size > 0) {
        if let Some((file, map)) = cache.at(m.address)? {
            slide::point(file, map, m.address, &mut out[m.to..m.to + m.size])?;
        }
    }
    // the tables' offsets are of the file that has their segment
    let shared = segments(head, 0);
    let shared = shared.iter().find(|s| s.name == b"__LINKEDIT");
    let shared = shared.ok_or_else(|| fail("it has no __LINKEDIT"))?;
    let (file, _) = cache
        .at(shared.address)?
        .ok_or_else(|| fail("its __LINKEDIT is outside the cache"))?;
    macho::link(&mut out, file, &cache.locals(address)?, MOST, &fail)?;
    Ok(out)
}

/// The Mach-O header at `address` and its load commands.
pub(super) fn header(cache: &Cache, address: u64) -> Result<Option<Vec<u8>>> {
    let Some(head) = cache.read(address, 32)? else {
        return Ok(None);
    };
    if u32_le(&head, 0) != MH_MAGIC_64 {
        return Ok(None);
    }
    cache.read(address, 32 + u32_le(&head, 20).min(1 << 20) as usize)
}
