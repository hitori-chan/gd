//! One file of a dyld shared cache: its header, what it maps where.

use std::borrow::Cow;
use std::os::unix::fs::FileExt;
use std::path::Path;

use super::bad;
use crate::error::{Error, Result};
use crate::macho::{Bytes, Extra, u32_le, u64_le, until_nul};

/// What each file starts with; its version and architecture follow.
pub(super) const MAGIC: &[u8; 7] = b"dyld_v1";
/// The header's `mappingWithSlideOffset`: a cache without it is older than
/// macOS 11.
const MAPS: usize = 0x138;
/// A name longer than this is cut short.
const LONGEST: usize = 1 << 16;

pub(super) struct File {
    file: std::fs::File,
    size: u64,
    /// The header's bytes, as many as gd knows fields in.
    head: Vec<u8>,
    /// How long the header is, by where its mappings start.
    pub header: usize,
    pub uuid: [u8; 16],
    pub maps: Vec<Map>,
}

/// A run of a file, and where it is in memory.
pub(super) struct Map {
    pub address: u64,
    pub size: u64,
    pub offset: u64,
    /// It is mapped to run.
    pub code: bool,
    /// Where in the file its pointers' chains are described, and the size
    /// of that; 0: it has no pointers.
    pub slide: (u64, u64),
}

impl Map {
    /// It has the `size` bytes at `address`.
    pub fn holds(&self, address: u64, size: u64) -> bool {
        address
            .checked_sub(self.address)
            .and_then(|n| n.checked_add(size))
            .is_some_and(|n| n <= self.size)
    }
}

pub(super) fn uuid_at(b: &[u8], at: usize) -> [u8; 16] {
    b.get(at..at + 16)
        .and_then(|u| u.try_into().ok())
        .unwrap_or_default()
}

impl File {
    pub fn open(path: &Path) -> Result<File> {
        let fail = |e: std::io::Error| Error::Other(format!("{}: {e}", path.display()));
        let file = std::fs::File::open(path).map_err(fail)?;
        let size = file.metadata().map_err(fail)?.len();
        let mut f = File {
            file,
            size,
            head: Vec::new(),
            header: 0,
            uuid: [0; 16],
            maps: Vec::new(),
        };
        f.head = f
            .read(0, size.min(0x200) as usize)
            .filter(|h| h.starts_with(MAGIC))
            .ok_or_else(|| bad("it doesn't start as one"))?;
        f.header = f.u32(0x10) as usize;
        f.uuid = f.uuid_at(0x58);
        if f.header <= MAPS {
            return Err(bad("it is of a format from before macOS 11"));
        }
        let table = f
            .read(f.u32(MAPS).into(), f.u32(MAPS + 4) as usize * 56)
            .ok_or_else(|| bad("its mappings run past the file"))?;
        let map = |m: &[u8; 56]| Map {
            address: u64_le(m, 0),
            size: u64_le(m, 8),
            offset: u64_le(m, 16),
            code: u32_le(m, 52) & 4 != 0,
            slide: (u64_le(m, 24), u64_le(m, 32)),
        };
        f.maps = table.as_chunks::<56>().0.iter().map(map).collect();
        let inside = |m: &Map| m.offset.checked_add(m.size).is_some_and(|end| end <= size);
        if !f.maps.iter().all(inside) {
            let name = path.file_name().unwrap_or_default().to_string_lossy();
            return Err(bad(&format!("{name} is cut short")));
        }
        Ok(f)
    }

    /// The header's word at `at`.
    pub fn u32(&self, at: usize) -> u32 {
        u32_le(&self.head, at)
    }

    pub fn u64(&self, at: usize) -> u64 {
        u64_le(&self.head, at)
    }

    pub fn uuid_at(&self, at: usize) -> [u8; 16] {
        uuid_at(&self.head, at)
    }

    /// The `size` bytes at `at`; None when they aren't all there.
    pub fn read(&self, at: u64, size: usize) -> Option<Vec<u8>> {
        let end = at.checked_add(size as u64)?;
        if end > self.size {
            return None;
        }
        let mut b = vec![0u8; size];
        self.file.read_exact_at(&mut b, at).ok()?;
        Some(b)
    }

    /// The local symbols of the image `offset` past the cache's first
    /// address, in the table this file has of all images'.
    pub fn locals(&self, offset: u64) -> Option<Vec<Extra>> {
        let at = u64_le(&self.head, 0x48);
        if at == 0 {
            return None;
        }
        let info = self.read(at, 24)?;
        let field = |n: usize| at + u64::from(u32_le(&info, n));
        let (names, end) = (field(8), field(8) + u64::from(u32_le(&info, 12)));
        // an image's offset is of 64 bits since the files are split
        let wide = self.header >= 0x190;
        let each = if wide { 16 } else { 12 };
        let entries = self.read(field(16), u32_le(&info, 20) as usize * each)?;
        let of = |e: &&[u8]| {
            let is = if wide {
                u64_le(e, 0)
            } else {
                u32_le(e, 0).into()
            };
            is == offset
        };
        let e = entries.chunks_exact(each).find(of)?;
        let (first, count) = (u32_le(e, each - 8), u32_le(e, each - 4));
        if first.checked_add(count)? > u32_le(&info, 4) {
            return None;
        }
        let table = self.read(field(0) + 16 * u64::from(first), 16 * count as usize)?;
        let symbol = |n: &[u8; 16]| {
            let name = self.text(names + u64::from(u32_le(n, 0)), end);
            (*n, name.into_owned())
        };
        Some(table.as_chunks::<16>().0.iter().map(symbol).collect())
    }
}

impl Bytes for File {
    fn bytes(&self, at: u64, size: usize) -> Option<Cow<'_, [u8]>> {
        self.read(at, size).map(Cow::Owned)
    }

    fn text(&self, at: u64, end: u64) -> Cow<'_, [u8]> {
        let end = end.min(self.size).min(at.saturating_add(LONGEST as u64));
        let mut out = Vec::new();
        let mut at = at;
        while at < end {
            // most names are shorter than this
            let some = self.read(at, (end - at).min(128) as usize);
            let Some(some) = some else { break };
            let part = until_nul(&some);
            out.extend_from_slice(part);
            if part.len() < some.len() {
                break;
            }
            at += some.len() as u64;
        }
        Cow::Owned(out)
    }
}
