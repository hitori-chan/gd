//! An image of a cache (a kernelcache's kexts, a dyld shared cache's
//! libraries): found by its name, and made a Mach-O of its own.

use std::borrow::Cow;

pub(crate) use rda_common::macho::*;

use crate::error::{Code, Error, Result};

/// What a cache calls its images.
pub(crate) struct Kind {
    /// One of them, in a message.
    pub one: &'static str,
    /// What the last part of a name comes after.
    pub before: char,
    /// What a name may end with that a user leaves out.
    pub after: &'static str,
    /// How an image is named, for who has it all wrong.
    pub tip: &'static str,
}

impl Kind {
    fn last(&self, name: &str) -> String {
        let last = name.rsplit(self.before).next().unwrap_or(name);
        last.strip_suffix(self.after).unwrap_or(last).to_lowercase()
    }
}

/// The one of `images` that `name` names: by all of its name, or the one
/// whose name ends in it, in any case.
pub(crate) fn named<'a>(images: &[&'a str], name: &str, kind: &Kind) -> Result<&'a str> {
    if let Some(k) = images.iter().find(|k| **k == name) {
        return Ok(k);
    }
    let low = name.to_lowercase();
    let end = format!("{}{low}", kind.before);
    let ends = |k: &&str| {
        let k = k.to_lowercase();
        k.ends_with(&end)
            || k.strip_suffix(kind.after)
                .is_some_and(|k| k.ends_with(&end))
    };
    let last: Vec<&str> = images.iter().copied().filter(ends).collect();
    if let [one] = last[..] {
        return Ok(one);
    }
    let one = kind.one;
    let (msg, close) = if last.is_empty() {
        (
            format!("no {one} {name} among the {} images", images.len()),
            close(images, &low, kind),
        )
    } else {
        (format!("{} {one}s are named {name}", last.len()), last)
    };
    let tip = if close.is_empty() {
        kind.tip.into()
    } else {
        format!("did you mean {}?", close.join(", "))
    };
    Err(Error::hinted(Code::NotFound, msg, [tip]))
}

/// Up to eight names close to `low`: those holding it, else those whose
/// last part is a few letters off.
fn close<'a>(images: &[&'a str], low: &str, kind: &Kind) -> Vec<&'a str> {
    let holds = images
        .iter()
        .copied()
        .filter(|k| !low.is_empty() && k.to_lowercase().contains(low));
    let holds: Vec<&str> = holds.take(8).collect();
    if !holds.is_empty() {
        return holds;
    }
    let last = kind.last(low);
    let most = (last.chars().count() / 3).max(1);
    let mut near: Vec<(usize, &str)> = images
        .iter()
        .map(|k| (strsim::levenshtein(&kind.last(k), &last), *k))
        .filter(|(n, _)| *n <= most)
        .collect();
    near.sort_unstable();
    near.into_iter().take(8).map(|(_, k)| k).collect()
}

/// What the offsets in an image's load commands count in: a cache's file.
pub(crate) trait Bytes {
    /// The `size` bytes at `at`; None when they run past the end.
    fn bytes(&self, at: u64, size: usize) -> Option<Cow<'_, [u8]>>;
    /// The string at `at`, up to its NUL, or to `end`.
    fn text(&self, at: u64, end: u64) -> Cow<'_, [u8]>;
}

impl Bytes for [u8] {
    fn bytes(&self, at: u64, size: usize) -> Option<Cow<'_, [u8]>> {
        let at = usize::try_from(at).ok()?;
        self.get(at..at.checked_add(size)?).map(Cow::Borrowed)
    }

    fn text(&self, at: u64, end: u64) -> Cow<'_, [u8]> {
        let (at, end) = (at as usize, (end as usize).min(self.len()));
        Cow::Borrowed(until_nul(self.get(at..end).unwrap_or(&[])))
    }
}

/// The header at the start of `d` and all its load commands.
pub(crate) fn head(d: &[u8]) -> Option<&[u8]> {
    let end = load_commands(d, 0).last().map_or(32, |(_, o, n)| o + n);
    let all = load_commands(d, 0).count() == u32_le(d, 16) as usize;
    d.get(..end).filter(|_| all)
}

/// A segment's bytes: where the cache has them, and where the image does.
pub(crate) struct Moved {
    pub address: u64,
    pub offset: usize,
    pub size: usize,
    pub to: usize,
}

/// The segments of the image whose header and load commands are `head`, one
/// after the other, as `read` gives their bytes, up to `limit` of them.
/// One it gives None for is empty in the image; `__LINKEDIT` is left for
/// [`link`]. `fail` makes the error of a reason.
pub(crate) fn pack<'a>(
    head: &[u8],
    mut limit: usize,
    fail: &impl Fn(&str) -> Error,
    mut read: impl FnMut(&Segment) -> Result<Option<Cow<'a, [u8]>>>,
) -> Result<(Vec<u8>, Vec<Moved>)> {
    let mut out = Vec::new();
    let mut moved = Vec::new();
    for (i, s) in segments(head, 0).iter().enumerate() {
        let linkedit = s.name == b"__LINKEDIT";
        if linkedit && i > 0 {
            continue;
        }
        limit = limit
            .checked_sub(s.size)
            .ok_or_else(|| fail("its segments overlap"))?;
        let bytes = match read(s)? {
            Some(b) => b,
            None if i > 0 => {
                out[s.command + 32..s.command + 56].fill(0);
                continue;
            }
            None => Cow::Borrowed(&[][..]),
        };
        if i == 0 && (linkedit || !bytes.starts_with(head)) {
            return Err(fail("its first segment doesn't start with its header"));
        }
        align(&mut out);
        let to = if s.size == 0 { 0 } else { out.len() };
        out.extend_from_slice(&bytes);
        put64(&mut out, s.command + 40, to as u64);
        for section in sections(head, s) {
            // zero-filled ones have none
            if u32_le(head, section + 48) != 0 {
                let is = u64_le(head, section + 32)
                    .checked_sub(s.address)
                    .filter(|n| *n <= s.size as u64)
                    .ok_or_else(|| fail("a section is outside its segment"))?;
                put32(&mut out, section + 48, to + is as usize);
            }
        }
        moved.push(Moved {
            address: s.address,
            offset: s.offset,
            size: s.size,
            to,
        });
    }
    if moved.is_empty() {
        return Err(fail("it has no segments"));
    }
    Ok((out, moved))
}

/// A symbol a cache keeps apart from its image's table: an `nlist_64` and
/// its name.
pub(crate) type Extra = ([u8; 16], Vec<u8>);

/// The commands that name a run of `__LINKEDIT` by its offset and size, at 8
/// in them: the code signature, the split information, the functions'
/// starts, data in code, the signing requirements, the linker's hints, the
/// exports.
const LINKEDIT_DATA: [u32; 7] = [0x1d, 0x1e, 0x26, 0x29, 0x2b, 0x2e, 0x8000_0033];
/// LC_DYLD_INFO, and as LC_DYLD_INFO_ONLY.
const DYLD_INFO: [u32; 2] = [0x22, 0x8000_0022];

/// Append to the image `out` a `__LINKEDIT` of what its load commands name
/// in the cache's, `from`: its symbols with the names they use, and `more`
/// after them, the indirect ones (whose each stub and slot is), the
/// functions' starts, the exports. Up to `limit` bytes.
pub(crate) fn link(
    out: &mut Vec<u8>,
    from: &(impl Bytes + ?Sized),
    more: &[Extra],
    limit: usize,
    fail: &impl Fn(&str) -> Error,
) -> Result<()> {
    let too_much = || fail("its symbols are more than the file can hold");
    let head = head(out).unwrap_or_default().to_vec();
    align(out);
    let start = out.len();
    let mut table_done = false;
    for (cmd, at, size) in load_commands(&head, 0) {
        // (offset, count) at `field`, of `each` bytes: kept, or none
        let run = |out: &mut Vec<u8>, field: usize, each: usize, keep: bool| {
            let (off, n) = (u32_le(&head, at + field), u32_le(&head, at + field + 4));
            let bytes = Some(n as usize * each).filter(|&n| keep && n != 0);
            match bytes.and_then(|n| from.bytes(off.into(), n)) {
                Some(b) => append(out, at + field, &b),
                None => out[at + field..at + field + 8].fill(0),
            }
        };
        if cmd == LC_SYMTAB && size >= 24 && !table_done {
            table_done = true;
            let (table, names) = symbols(&head, at, from, more, limit).ok_or_else(too_much)?;
            put32(out, at + 12, table.len() / 16);
            append(out, at + 8, &table);
            put32(out, at + 20, names.len());
            append(out, at + 16, &names);
        } else if cmd == LC_DYSYMTAB && size >= 80 {
            // the contents, the modules, the references, the indirect
            // symbols, the relocations
            for field in [32, 40, 48, 56, 64, 72] {
                run(out, field, 4, field == 56);
            }
        } else if LINKEDIT_DATA.contains(&cmd) && size >= 16 {
            run(out, 8, 1, true);
        } else if DYLD_INFO.contains(&cmd) && size >= 48 {
            // what to rebase and bind is done; the exports
            for field in [8, 16, 24, 32, 40] {
                run(out, field, 1, field == 40);
            }
        }
        if out.len() - start > limit {
            return Err(too_much());
        }
    }
    let size = (out.len() - start) as u64;
    for s in segments(&head, 0)
        .iter()
        .filter(|s| s.name == b"__LINKEDIT")
    {
        put64(out, s.command + 32, size);
        put64(out, s.command + 40, start as u64);
        put64(out, s.command + 48, size);
    }
    Ok(())
}

/// The symbol table the LC_SYMTAB at `at` names and `more`, with a string
/// table of the names they use; None: past `limit`. Each keeps its place,
/// which the indirect symbols count by.
fn symbols(
    head: &[u8],
    at: usize,
    from: &(impl Bytes + ?Sized),
    more: &[Extra],
    limit: usize,
) -> Option<(Vec<u8>, Vec<u8>)> {
    let field = |n: usize| u64::from(u32_le(head, at + n));
    let count = field(12) as usize;
    let own = from.bytes(field(8), 16 * count).unwrap_or_default();
    let end = field(16) + field(20);
    let own = own.as_chunks::<16>().0.iter().map(|n| {
        let name = from.text(field(16) + u64::from(u32_le(n, 0)), end);
        (n, name)
    });
    let more = more.iter().map(|(n, name)| (n, Cow::Borrowed(&name[..])));
    let (mut table, mut names) = (Vec::new(), vec![0u8]);
    for (n, name) in own.chain(more) {
        // a cache with its local names in a file of their own has this one
        let name: &[u8] = if *name == *b"<redacted>" { b"" } else { &name };
        let at = if name.is_empty() { 0 } else { names.len() };
        table.extend(u32::try_from(at).ok()?.to_le_bytes());
        table.extend(&n[4..]);
        if at != 0 {
            names.extend(name);
            names.push(0);
        }
        if table.len() + names.len() > limit {
            return None;
        }
    }
    Some((table, names))
}

fn align(out: &mut Vec<u8>) {
    out.resize(out.len().next_multiple_of(16), 0);
}

pub(crate) fn put32(out: &mut [u8], at: usize, v: usize) {
    let v = u32::try_from(v).unwrap_or(u32::MAX);
    out[at..at + 4].copy_from_slice(&v.to_le_bytes());
}

pub(crate) fn put64(out: &mut [u8], at: usize, v: u64) {
    out[at..at + 8].copy_from_slice(&v.to_le_bytes());
}

/// Append `bytes`, their offset written at `field`.
fn append(out: &mut Vec<u8>, field: usize, bytes: &[u8]) {
    out.resize(out.len().next_multiple_of(8), 0);
    let at = out.len();
    put32(out, field, at);
    out.extend_from_slice(bytes);
}
