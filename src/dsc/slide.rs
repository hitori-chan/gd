//! A shared cache's pointers: each page of data has a chain of them, a
//! word that holds what it points to and how far the next one is, so that
//! dyld can slide the cache.

use super::bad;
use super::file::{File, Map};
use crate::error::Result;
use crate::macho::{Bytes, put64, u16_le, u32_le, u64_le};

/// A page without pointers.
const NONE: u16 = 0xffff;
/// Version 2: a page without pointers, one with several chains, which an
/// index into the extra starts names, and the last of those.
const NONE_2: u16 = 0x4000;
const EXTRA: u16 = 0x8000;

/// How a mapping's pointers are written.
struct Slide {
    format: Format,
    page: u64,
    /// Where in the file the pages' first pointers are listed, and how many
    /// pages there are.
    starts: u64,
    pages: u64,
    /// What a pointer counts from.
    add: u64,
}

enum Format {
    /// `delta`: the bits that say how far the next one is.
    V2 {
        delta: u64,
        extras: u64,
    },
    /// arm64e, to iOS 17 and macOS 14.
    V3,
    V5,
}

impl Slide {
    fn read(file: &File, map: &Map) -> Result<Option<Slide>> {
        let (at, size) = map.slide;
        if size == 0 {
            return Ok(None);
        }
        let head = file.read(at, 40.min(size as usize));
        let head = head.ok_or_else(|| bad("its pointers' chains run past the file"))?;
        let word = |n: usize| u64::from(u32_le(&head, n));
        let (format, starts, pages, add) = match word(0) {
            2 => {
                let format = Format::V2 {
                    delta: u64_le(&head, 24),
                    extras: at.saturating_add(word(16)),
                };
                let starts = at.saturating_add(word(8));
                (format, starts, word(12), u64_le(&head, 32))
            }
            3 => (Format::V3, at + 24, word(8), u64_le(&head, 16)),
            5 => (Format::V5, at + 24, word(8), u64_le(&head, 16)),
            n => {
                return Err(bad(&format!(
                    "its pointers are of a format gd doesn't know (slide info version {n})"
                )));
            }
        };
        let page = word(4);
        if !page.is_power_of_two() || !(0x1000..=0x1_0000).contains(&page) {
            return Err(bad("its pointers' pages have no size"));
        }
        Ok(Some(Slide {
            format,
            page,
            starts,
            pages,
            add,
        }))
    }

    /// What the word `raw` of a chain points to, and how far the next one
    /// is; 0: it is the last.
    fn pointer(&self, raw: u64) -> (u64, u64) {
        let signed = raw >> 63 != 0;
        match self.format {
            Format::V2 { delta, .. } => {
                let value = raw & !delta;
                let next = (raw & delta) >> delta.trailing_zeros().min(63) << 2;
                (
                    if value == 0 {
                        0
                    } else {
                        value.wrapping_add(self.add)
                    },
                    next,
                )
            }
            Format::V3 => {
                let value = if signed {
                    (raw & 0xffff_ffff).wrapping_add(self.add)
                } else {
                    // the top byte is a tag's
                    (raw & 0x7_f800_0000_0000) << 13 | raw & 0x7ff_ffff_ffff
                };
                (value, (raw >> 51 & 0x7ff) * 8)
            }
            Format::V5 => {
                let value = (raw & 0x3_ffff_ffff).wrapping_add(self.add);
                let tag = if signed { 0 } else { raw >> 34 & 0xff };
                (value | tag << 56, (raw >> 52 & 0x7ff) * 8)
            }
        }
    }

    /// Where the chains of the page `n` start in it.
    fn chains(&self, file: &File, n: u64) -> Result<Vec<u64>> {
        let cut = || bad("its pointers' chains run past the file");
        let start = |at: u64, i: u64| {
            let b = file.bytes(at.saturating_add(2 * i), 2);
            b.map(|b| u16_le(&b, 0)).ok_or_else(cut)
        };
        if n >= self.pages {
            return Ok(Vec::new());
        }
        let first = start(self.starts, n)?;
        let Format::V2 { extras, .. } = self.format else {
            return Ok((first != NONE)
                .then_some(first.into())
                .into_iter()
                .collect());
        };
        if first & EXTRA == 0 {
            let first = (first != NONE_2).then_some(u64::from(first) * 4);
            return Ok(first.into_iter().collect());
        }
        let mut out = Vec::new();
        for i in u64::from(first & 0x3fff).. {
            let s = start(extras, i)?;
            out.push(u64::from(s & 0x3fff) * 4);
            // a chain a word at most
            if s & EXTRA != 0 || out.len() as u64 > self.page / 4 {
                break;
            }
        }
        Ok(out)
    }
}

/// Write into `out`, the bytes of `map` from `address` on, what each
/// pointer in them points to. Of the cache's chains only those of their
/// pages are read.
pub(super) fn point(file: &File, map: &Map, address: u64, out: &mut [u8]) -> Result<()> {
    let Some(slide) = Slide::read(file, map)? else {
        return Ok(());
    };
    // where `out` is in the mapping
    let from = address - map.address;
    let end = from + out.len() as u64;
    for n in from / slide.page..end.div_ceil(slide.page) {
        let chains = slide.chains(file, n)?;
        if chains.is_empty() {
            continue;
        }
        let start = n * slide.page;
        // the last pointer of a page may end in the next one
        let size = (slide.page + 4).min(map.size - start);
        let page = file
            .read(map.offset + start, size as usize)
            .ok_or_else(|| bad("a page of it is past the file"))?;
        for mut at in chains {
            loop {
                if at >= slide.page || at + 8 > size {
                    return Err(bad("a chain of pointers leaves its page"));
                }
                let (value, next) = slide.pointer(u64_le(&page, at as usize));
                let here = start + at;
                // the page may hold another image's too
                if here >= from && here + 8 <= end {
                    put64(out, (here - from) as usize, value);
                }
                if next == 0 {
                    break;
                }
                at += next;
            }
        }
    }
    Ok(())
}

/// What the pointer at `address`, in `map`, points to; None: it isn't one.
pub(super) fn pointer(file: &File, map: &Map, address: u64) -> Result<Option<u64>> {
    let Some(slide) = Slide::read(file, map)? else {
        return Ok(None);
    };
    let raw = file.read(map.offset + (address - map.address), 8);
    let raw = raw.map_or(0, |b| u64_le(&b, 0));
    Ok((raw != 0).then(|| slide.pointer(raw).0))
}
