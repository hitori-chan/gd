//! Dyld shared caches: Apple's system libraries linked into one image of
//! memory (macOS 11, iOS 15 on: split into a file and its subcaches, `.01`,
//! `.25.dylddata`, `.81.dyldlinkedit`). Each library is a Mach-O header
//! whose segments lie where the cache put them, its pointers in the cache's
//! chains, its symbols in the `__LINKEDIT` all share. The files are several
//! GB: gd reads the parts it needs, and takes an image out as a Mach-O of
//! its own.

mod exports;
mod extract;
mod file;
mod names;
mod slide;
#[cfg(test)]
mod tests;

pub use extract::extract;

use std::cell::OnceCell;
use std::path::{Path, PathBuf};

use crate::error::{Code, Error, Result};
use crate::macho::{self, Bytes, Extra, Kind, u32_le, u64_le};
use file::{File, Map};

/// Images go by their install paths.
const IMAGE: Kind = Kind {
    one: "image",
    before: '/',
    after: ".dylib",
    tip: "an image is named by its install path (/usr/lib/libobjc.A.dylib), or the last part of it",
};

fn bad(msg: &str) -> Error {
    Error::Usage(format!("not a dyld shared cache gd can read: {msg}"))
}

/// The file at `path` is a dyld shared cache, or a part of one (its first
/// bytes only: cheap).
#[must_use]
pub fn is(path: &Path) -> bool {
    let mut head = [0u8; file::MAGIC.len()];
    std::fs::File::open(path)
        .and_then(|mut f| std::io::Read::read_exact(&mut f, &mut head))
        .is_ok_and(|()| head == *file::MAGIC)
}

/// A cache: the files it is split into, opened when an address in one is
/// read, and the images it holds.
pub struct Cache {
    path: PathBuf,
    parts: Vec<Part>,
    /// Each image's install path, and where its Mach-O header is loaded.
    pub images: Vec<(String, u64)>,
    /// The UUID of its `.symbols` file; zeros: it has none.
    symbols: [u8; 16],
    /// Where dyld maps it: the first address, and how much it takes.
    region: (u64, u64),
}

/// One of a cache's files, by where it starts in memory.
struct Part {
    start: u64,
    suffix: String,
    uuid: [u8; 16],
    file: OnceCell<File>,
}

impl Cache {
    /// The cache at `path`, its first file: the one without a suffix.
    pub fn open(path: &Path) -> Result<Cache> {
        let file = File::open(path)?;
        let base = file.maps.first().map_or(0, |m| m.address);
        // a header from before a field was added ends before it
        let field = |at: usize| if at < file.header { file.u32(at) } else { 0 };
        let (at, count) = match field(0x1c0) {
            0 => (field(0x18), field(0x1c)),
            at => (at, field(0x1c4)),
        };
        let table = file
            .bytes(at.into(), count as usize * 32)
            .ok_or_else(|| bad("its images run past the file"))?;
        let images: Vec<(String, u64)> = table
            .as_chunks::<32>()
            .0
            .iter()
            .map(|i| {
                let path = file.text(u32_le(i, 24).into(), u64::MAX);
                (String::from_utf8_lossy(&path).into_owned(), u64_le(i, 0))
            })
            .collect();
        if images.is_empty() {
            let name = path.file_name().unwrap_or_default().to_string_lossy();
            return Err(Error::hinted(
                Code::BadArgs,
                format!("{name} names no images: it is a part of a dyld shared cache"),
                ["the cache is the file without a suffix (dyld_shared_cache_arm64e)"],
            ));
        }
        let (at, count) = (field(0x188), field(0x18c));
        // an entry had no suffix before cacheSubType was a field
        let each = if file.header > 0x1c8 { 56 } else { 24 };
        let table = file
            .bytes(at.into(), count as usize * each)
            .ok_or_else(|| bad("its subcaches run past the file"))?;
        let mut parts: Vec<Part> = table
            .chunks_exact(each)
            .enumerate()
            .map(|(i, e)| Part {
                start: base.wrapping_add(u64_le(e, 16)),
                suffix: match e.get(24..) {
                    Some(s) if !s.is_empty() => {
                        String::from_utf8_lossy(macho::until_nul(s)).into_owned()
                    }
                    _ => format!(".{}", i + 1),
                },
                uuid: file::uuid_at(e, 0),
                file: OnceCell::new(),
            })
            .collect();
        let symbols = if file.header > 0x190 {
            file.uuid_at(0x190)
        } else {
            [0; 16]
        };
        let region = (file.u64(0xe0), file.u64(0xe8));
        parts.push(Part {
            start: base,
            suffix: String::new(),
            uuid: file.uuid,
            file: OnceCell::from(file),
        });
        parts.sort_by_key(|p| p.start);
        Ok(Cache {
            path: path.to_path_buf(),
            parts,
            images,
            symbols,
            region,
        })
    }

    /// The image `name` names: by its install path, or the last part of it.
    pub fn image(&self, name: &str) -> Result<(&str, u64)> {
        let paths: Vec<&str> = self.images.iter().map(|(p, _)| p.as_str()).collect();
        let path = macho::named(&paths, name, &IMAGE)?;
        let i = paths.iter().position(|p| *p == path).unwrap_or_default();
        Ok((path, self.images[i].1))
    }

    /// The image whose Mach-O header is loaded at `address`: its install
    /// path, and the header.
    pub fn image_at(&self, address: u64) -> Result<Option<(String, Vec<u8>)>> {
        let Some((path, _)) = self.images.iter().find(|(_, a)| *a == address) else {
            return Ok(None);
        };
        Ok(extract::header(self, address)?.map(|head| (path.clone(), head)))
    }

    /// The file the cache has beside it, by its suffix.
    fn beside(&self, suffix: &str) -> PathBuf {
        let mut p = self.path.clone().into_os_string();
        p.push(suffix);
        p.into()
    }

    /// The file and the mapping of it that hold `address`; None: no part of
    /// the cache does. An error: the file isn't there, or is another's.
    fn at(&self, address: u64) -> Result<Option<(&File, &Map)>> {
        let after = self.parts.partition_point(|p| p.start <= address);
        let Some(part) = after.checked_sub(1).map(|i| &self.parts[i]) else {
            return Ok(None);
        };
        let file = match part.file.get() {
            Some(f) => f,
            None => {
                let f = self.part(&part.suffix, &part.uuid)?;
                part.file.get_or_init(|| f)
            }
        };
        let map = file.maps.iter().find(|m| m.holds(address, 1));
        Ok(map.map(|m| (file, m)))
    }

    /// The file `suffix` of the cache, whose UUID is `uuid`.
    fn part(&self, suffix: &str, uuid: &[u8; 16]) -> Result<File> {
        let path = self.beside(suffix);
        let name = path.file_name().unwrap_or_default().to_string_lossy();
        if !path.is_file() {
            return Err(Error::hinted(
                Code::NotFound,
                format!("{name} is missing: the image has a part in it"),
                ["a shared cache is split: its files belong in one directory"],
            ));
        }
        let file = File::open(&path)?;
        if file.uuid != *uuid {
            return Err(Error::hinted(
                Code::BadArgs,
                format!("{name} is of another cache: its UUID isn't the one the cache names"),
                ["a shared cache is split: all its files come from one build"],
            ));
        }
        Ok(file)
    }

    /// The `size` bytes at `address`, as the files have them.
    fn read(&self, address: u64, size: usize) -> Result<Option<Vec<u8>>> {
        Ok(self
            .at(address)?
            .filter(|(_, m)| m.holds(address, size as u64))
            .and_then(|(f, m)| f.read(m.offset + (address - m.address), size)))
    }

    /// The file of the images' local symbols the cache has and this
    /// directory doesn't.
    #[must_use]
    pub fn missing_symbols(&self) -> Option<String> {
        let path = self.beside(".symbols");
        (self.symbols != [0; 16] && !path.is_file()).then(|| {
            path.file_name()
                .unwrap_or_default()
                .to_string_lossy()
                .into()
        })
    }

    /// The local symbols of the image at `address`, which the cache keeps
    /// apart from the image's own table: in its `.symbols` file, or at its
    /// own end. None are there when Apple left them out.
    fn locals(&self, address: u64) -> Result<Vec<Extra>> {
        let apart;
        let base = self.parts.first().map_or(0, |p| p.start);
        let file = if self.symbols != [0; 16] {
            if self.missing_symbols().is_some() {
                return Ok(Vec::new());
            }
            apart = self.part(".symbols", &self.symbols)?;
            &apart
        } else {
            match self.at(base)? {
                Some((f, _)) => f,
                None => return Ok(Vec::new()),
            }
        };
        Ok(file.locals(address.wrapping_sub(base)).unwrap_or_default())
    }
}
