//! What a shared cache's images call the addresses another uses.

use std::collections::{HashMap, HashSet};

use super::*;
use crate::macho::{INSTRUCTIONS, LC_SYMTAB, load_commands, sections, segments};

/// The segment with every image's selectors.
const SELECTORS: &[u8] = b"__OBJC_RO";
/// Instructions of a stub, at most.
const STUB: usize = 8;

/// A segment of an image: where it is, and the image's header.
struct Span {
    start: u64,
    end: u64,
    image: u64,
    selectors: bool,
}

/// What an address outside the images leads to.
enum Leads {
    /// It is an image's: its symbol.
    Symbol,
    /// Code of the cache's builder that goes to one: an import's stub, or a
    /// branch island.
    Stub,
    /// A stub that calls `objc_msgSend` with this selector.
    Send(String),
    /// A slot that holds one's address.
    Slot,
}

/// Where a stub goes, and the selector's address it sets.
struct Jump {
    to: u64,
    x1: Option<u64>,
}

/// An address as a register holds it: itself, or what is at it.
#[derive(Clone, Copy)]
enum Held {
    Address(u64),
    At(u64),
}

impl Cache {
    /// What the images name each of `wanted`, and whether it is code, for
    /// the image whose header is at `of`: the name it imports before
    /// another, an external symbol before a local one. A stub between the
    /// images is what it goes to, a slot of their shared `__got`
    /// `PTR_name`, and a selector `sel_name`.
    pub fn names(&self, wanted: &HashSet<u64>, of: u64) -> Result<HashMap<u64, (String, bool)>> {
        let spans = self.spans()?;
        let span = |a: u64| {
            let i = spans.partition_point(|s| s.start <= a).checked_sub(1)?;
            Some(&spans[i]).filter(|s| a < s.end)
        };
        let mut found = HashMap::new();
        let mut leads = Vec::new(); // (wanted, the symbol's address, how)
        for &a in wanted {
            match span(a) {
                Some(s) if s.selectors => {
                    if let Some(name) = self.selector(a)? {
                        found.insert(a, (format!("sel_{name}"), false));
                    }
                }
                Some(_) => leads.push((a, a, Leads::Symbol)),
                None => {
                    if let Some((to, how)) = self.follow(a, &|a| span(a).is_some())? {
                        leads.push((a, to, how));
                    }
                }
            }
        }
        // the images that hold them, each one's tables read once
        let mut by_image: HashMap<u64, HashSet<u64>> = HashMap::new();
        for (_, to, _) in &leads {
            if let Some(s) = span(*to) {
                by_image.entry(s.image).or_default().insert(*to);
            }
        }
        let imports = self.imports(of)?;
        let mut names = HashMap::new();
        for (image, wanted) in &by_image {
            self.symbols_of(*image, wanted, &imports, &mut names)?;
        }
        for (a, to, how) in leads {
            let symbol = names.get(&to);
            let name = match (how, symbol) {
                (Leads::Send(selector), _) => (format!("_objc_msgSend${selector}"), true),
                (_, None) => continue,
                (Leads::Symbol, Some((name, code, _))) => (name.clone(), *code),
                (Leads::Stub, Some((name, _, _))) => (name.clone(), true),
                (Leads::Slot, Some((name, _, _))) => (format!("PTR_{name}"), false),
            };
            found.insert(a, name);
        }
        Ok(found)
    }

    /// Where the cache's addresses are: the first one, and the last.
    #[must_use]
    pub fn span(&self) -> (u64, u64) {
        (self.region.0, self.region.0.saturating_add(self.region.1))
    }

    /// Every image's segments, by address.
    fn spans(&self) -> Result<Vec<Span>> {
        let mut out = Vec::new();
        for &(_, image) in &self.images {
            let Some(head) = extract::header(self, image)? else {
                continue;
            };
            for s in segments(&head, 0) {
                if s.name != b"__LINKEDIT" {
                    out.push(Span {
                        start: s.address,
                        end: s.address.saturating_add(s.size as u64),
                        image,
                        selectors: s.name == SELECTORS,
                    });
                }
            }
        }
        out.sort_by_key(|s| s.start);
        Ok(out)
    }

    /// The selector at `a`.
    fn selector(&self, a: u64) -> Result<Option<String>> {
        let Some((file, map)) = self.at(a)? else {
            return Ok(None);
        };
        let at = map.offset + (a - map.address);
        let name = file.text(at, map.offset + map.size);
        let plain = !name.is_empty() && name.iter().all(u8::is_ascii_graphic);
        Ok(plain.then(|| String::from_utf8_lossy(&name).into_owned()))
    }

    /// The address in an image (which `image` tells) that `a`, in none,
    /// leads to, through a stub to another when it has to.
    fn follow(&self, a: u64, image: &dyn Fn(u64) -> bool) -> Result<Option<(u64, Leads)>> {
        let mut here = a;
        for _ in 0..4 {
            let Some((file, map)) = self.at(here)? else {
                return Ok(None);
            };
            if !map.code {
                // a slot, wanted itself
                let to = slide::pointer(file, map, here)?;
                return Ok(to.filter(|_| here == a).map(|to| (to, Leads::Slot)));
            }
            let size = (map.address + map.size - here).min(4 * STUB as u64) as usize;
            let code = self.read(here, size)?.unwrap_or_default();
            let Some(jump) = self.jump(&code, here)? else {
                return Ok(None);
            };
            if let Some(name) = jump.x1.map(|x| self.selector(x)).transpose()?.flatten() {
                return Ok(Some((jump.to, Leads::Send(name))));
            }
            if image(jump.to) {
                return Ok(Some((jump.to, Leads::Stub)));
            }
            here = jump.to;
        }
        Ok(None)
    }

    /// Where the stub `code`, at `at`, jumps: it makes an address of a page
    /// and an offset, loads what is there or not, and branches.
    fn jump(&self, code: &[u8], at: u64) -> Result<Option<Jump>> {
        let mut x: [Option<Held>; 32] = [None; 32];
        for (i, w) in code.as_chunks::<4>().0.iter().enumerate() {
            let w = u32::from_le_bytes(*w);
            let pc = at + 4 * i as u64;
            let (d, n) = ((w & 31) as usize, (w >> 5 & 31) as usize);
            let imm = u64::from(w >> 10 & 0xfff);
            let to = if w & 0x9f00_0000 == 0x9000_0000 {
                // ADRP
                let pages = u64::from(w >> 5 & 0x7_ffff) << 2 | u64::from(w >> 29 & 3);
                let pages = (pages << 43).cast_signed() >> 31;
                x[d] = Some(Held::Address((pc & !0xfff).wrapping_add_signed(pages)));
                continue;
            } else if let (0x9100_0000, Some(Held::Address(a))) = (w & 0xffc0_0000, x[n]) {
                // ADD, an offset in the page
                x[d] = Some(Held::Address(a.wrapping_add(imm)));
                continue;
            } else if let (0xf940_0000, Some(Held::Address(a))) = (w & 0xffc0_0000, x[n]) {
                // LDR
                x[d] = Some(Held::At(a.wrapping_add(8 * imm)));
                continue;
            } else if w & 0xfc00_0000 == 0x1400_0000 {
                // B
                let words = (u64::from(w) << 38).cast_signed() >> 36;
                Held::Address(pc.wrapping_add_signed(words))
            } else if let (true, Some(to)) = (
                // BR, BRAA and BRAB, BRAAZ and BRABZ
                w & 0xffff_fc1f == 0xd61f_0000
                    || w & 0xffff_f800 == 0xd71f_0800
                    || w & 0xffff_f81f == 0xd61f_081f,
                x[n],
            ) {
                to
            } else {
                return Ok(None);
            };
            let to = match to {
                Held::Address(a) => Some(a),
                Held::At(slot) => match self.at(slot)? {
                    Some((file, map)) => slide::pointer(file, map, slot)?,
                    None => None,
                },
            };
            let x1 = match x[1] {
                Some(Held::Address(a)) => Some(a),
                _ => None,
            };
            return Ok(to.map(|to| Jump { to, x1 }));
        }
        Ok(None)
    }

    /// The symbol table of the image at `image`.
    fn table(&self, image: u64) -> Result<Option<Table<'_>>> {
        let Some(head) = extract::header(self, image)? else {
            return Ok(None);
        };
        let shared = segments(&head, 0);
        let Some(shared) = shared.iter().find(|s| s.name == b"__LINKEDIT") else {
            return Ok(None);
        };
        let Some((file, _)) = self.at(shared.address)? else {
            return Ok(None);
        };
        let symtab = load_commands(&head, 0).find(|&(cmd, _, size)| cmd == LC_SYMTAB && size >= 24);
        let Some((_, at, _)) = symtab else {
            return Ok(None);
        };
        let field = |n: usize| u32_le(&head, at + n);
        let nlists = file.read(field(8).into(), 16 * field(12) as usize);
        let names = u64::from(field(16));
        let end = names + u64::from(field(20));
        // LC_DYLD_EXPORTS_TRIE, or in LC_DYLD_INFO
        let trie = load_commands(&head, 0).find_map(|(cmd, at, size)| match cmd {
            0x8000_0033 if size >= 16 => Some(at + 8),
            0x22 | 0x8000_0022 if size >= 48 => Some(at + 40),
            _ => None,
        });
        let trie = trie.map_or((0, 0), |at| (u32_le(&head, at), u32_le(&head, at + 4)));
        Ok(nlists.map(|nlists| Table {
            code: segments(&head, 0)
                .iter()
                .flat_map(|s| sections(&head, s))
                .map(|s| u32_le(&head, s + 64) & INSTRUCTIONS != 0)
                .collect(),
            nlists,
            trie,
            names,
            end,
            file,
        }))
    }

    /// The names the image at `image` imports.
    fn imports(&self, image: u64) -> Result<HashSet<Vec<u8>>> {
        let Some(table) = self.table(image)? else {
            return Ok(HashSet::new());
        };
        let undefined = |n: &&[u8; 16]| n[4] & 0xee == 0 && n[4] & 1 != 0;
        let all = table.nlists.as_chunks::<16>().0.iter();
        Ok(all.filter(undefined).map(|n| table.name(n)).collect())
    }

    /// Into `out`, what the image at `image` names each of `wanted`,
    /// whether it is code, and how good a name it is.
    fn symbols_of(
        &self,
        image: u64,
        wanted: &HashSet<u64>,
        imports: &HashSet<Vec<u8>>,
        out: &mut HashMap<u64, (String, bool, u8)>,
    ) -> Result<()> {
        let Some(table) = self.table(image)? else {
            return Ok(());
        };
        let mut add = |n: &[u8; 16], name: &[u8]| {
            let rank = 1 + n[4] % 2 + 2 * u8::from(imports.contains(name));
            let a = u64_le(n, 8);
            let better = out.get(&a).is_none_or(|(_, _, was)| *was < rank);
            if better && !name.is_empty() && name != b"<redacted>" {
                let code = table.code.get(usize::from(n[5]).wrapping_sub(1)) == Some(&true);
                out.insert(a, (String::from_utf8_lossy(name).into_owned(), code, rank));
            }
        };
        // in a section, and no debugger's
        let ours = |n: &[u8; 16]| n[4] & 0xee == 0x0e && wanted.contains(&u64_le(n, 8));
        let all = table.nlists.as_chunks::<16>().0.iter();
        for n in all.filter(|n| ours(n)) {
            add(n, &table.name(n));
        }
        for (n, name) in self.locals(image)?.iter().filter(|(n, _)| ours(n)) {
            add(n, name);
        }
        let left = |a| wanted.contains(&a) && !out.contains_key(&a);
        if wanted.iter().any(|a| left(*a)) {
            let (at, size) = table.trie;
            let trie = table.file.read(at.into(), size as usize);
            for (a, name) in exports::resolved(&trie.unwrap_or_default(), image, left) {
                out.insert(a, (String::from_utf8_lossy(&name).into_owned(), true, 1));
            }
        }
        Ok(())
    }
}

/// An image's symbol table.
struct Table<'a> {
    nlists: Vec<u8>,
    /// Where its exports are in `file`, and their size.
    trie: (u32, u32),
    /// Where its names are in `file`, and where they end.
    names: u64,
    end: u64,
    file: &'a File,
    /// Which of its sections, from 1, have instructions.
    code: Vec<bool>,
}

impl Table<'_> {
    fn name(&self, n: &[u8; 16]) -> Vec<u8> {
        let at = self.names + u64::from(u32_le(n, 0));
        self.file.text(at, self.end).into_owned()
    }
}
