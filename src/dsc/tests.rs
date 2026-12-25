use super::*;
use crate::macho::{
    LC_DYSYMTAB, LC_SYMTAB, defined, load_commands, nlists, sections, segments, until_nul,
};

const FOO: u64 = 0x1_8000_5000;
/// The files beside the cache's first.
const PARTS: [&str; 5] = [".01", ".02", ".03.dylddata", ".04.dyldlinkedit", ".symbols"];

fn fixture() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/dsc")
}

/// A copy of the fixture to break.
fn copy() -> (tempfile::TempDir, PathBuf) {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("dsc");
    for suffix in PARTS.iter().chain(&[""]) {
        let to = path.with_file_name(format!("dsc{suffix}"));
        std::fs::copy(fixture().with_file_name(format!("dsc{suffix}")), to).unwrap();
    }
    (dir, path)
}

fn part(path: &Path, suffix: &str) -> PathBuf {
    path.with_file_name(format!("dsc{suffix}"))
}

/// Write `bytes` at `at` of a file.
fn patch(path: &Path, at: u64, bytes: &[u8]) {
    use std::os::unix::fs::FileExt;
    let f = std::fs::File::options().write(true).open(path).unwrap();
    f.write_all_at(bytes, at).unwrap();
}

fn foo(path: &Path) -> Result<Vec<u8>> {
    let c = Cache::open(path)?;
    let (name, at) = c.image("libfoo")?;
    extract(&c, name, at)
}

#[test]
fn images_by_name() {
    let c = Cache::open(&fixture()).unwrap();
    for name in [
        "/usr/lib/libobjc.A.dylib",
        "libobjc.A.dylib",
        "libobjc.A",
        "LIBOBJC.a",
    ] {
        let want = ("/usr/lib/libobjc.A.dylib", 0x1_8000_7000);
        assert_eq!(c.image(name).unwrap(), want, "{name}");
    }
    let miss = |name: &str| {
        let e = c.image(name).unwrap_err();
        (e.to_string(), e.hints().join(" "))
    };
    let (msg, tip) = miss("libbar");
    assert_eq!(msg, "no image libbar among the 3 images");
    assert_eq!(tip, "did you mean: /usr/lib/system/libbar.1.dylib?");
    assert_eq!(miss("libfop").1, "did you mean: /usr/lib/libfoo.dylib?");
    assert!(miss("zzzzzzzz").1.contains("install path"));

    // A part of the cache, and no cache.
    assert!(is(&fixture()) && is(&part(&fixture(), ".01")));
    let e = Cache::open(&part(&fixture(), ".01")).err().unwrap();
    assert!(e.to_string().contains("part of a dyld shared cache"), "{e}");
    let script = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/dscs.py");
    assert!(!is(&script) && Cache::open(&script).is_err());
}

#[test]
fn an_image_as_a_mach_o_of_its_own() {
    let out = foo(&fixture()).unwrap();
    let all = segments(&out, 0);
    let names: Vec<&[u8]> = all.iter().map(|s| s.name).collect();
    assert_eq!(names, [&b"__TEXT"[..], b"__DATA_CONST", b"__LINKEDIT"]);
    assert_eq!((all[0].address, all[0].offset), (FOO, 0));
    let of_text: Vec<_> = sections(&out, &all[0])
        .map(|s| u32_le(&out, s + 48))
        .collect();
    assert_eq!(of_text, [0x800, 0xc00]);
    let of_data: Vec<_> = sections(&out, &all[1])
        .map(|s| u32_le(&out, s + 48) as usize - all[1].offset)
        .collect();
    assert_eq!(of_data, [0, 0x10, 0x30, 0x38, 0x60, 0xd8]);

    // Its symbols, with the local one's name from the cache's .symbols.
    let symbols: Vec<(u64, String)> = defined(&out, 0)
        .map(|s| (s.address, s.name().into_owned()))
        .collect();
    let of = |name: &str| symbols.iter().find(|(_, n)| n == name).unwrap().0;
    let (first, helper, table) = (of("_foo"), of("_helper"), of("_table"));
    assert_eq!((first, helper), (FOO + 0x800, FOO + 0x820));
    assert_eq!(of("-[Foo run]"), FOO + 0x828);
    assert_eq!(symbols.len(), 7, "{symbols:?}");

    // Which symbol its slot is.
    let command = |want: u32| {
        let mut all = load_commands(&out, 0);
        all.find(|&(cmd, _, _)| cmd == want).unwrap().1
    };
    let at = command(LC_DYSYMTAB);
    assert_eq!(u32_le(&out, at + 60), 1);
    let indirect = u32_le(&out, u32_le(&out, at + 56) as usize) as usize;
    let (_, name) = nlists(&out, command(LC_SYMTAB)).nth(indirect).unwrap();
    assert_eq!(name, b"_bar_data");

    // Its functions' starts, and its exports.
    let run = |cmd: u32| {
        let (from, size) = (
            u32_le(&out, command(cmd) + 8) as usize,
            u32_le(&out, command(cmd) + 12) as usize,
        );
        &out[from..from + size]
    };
    assert_eq!(run(0x26), [0x80, 0x10, 0x20, 8, 8, 0]);
    assert_eq!(until_nul(&run(0x8000_0033)[2..]), b"_foo");

    // Its pointers are what they point to, without a signature.
    let data = &all[1];
    let at = |address: u64| u64_le(&out, data.offset + (address - data.address) as usize);
    let bar_data = 0x1_8002_1000;
    assert_eq!(at(data.address), bar_data);
    assert_eq!(at(table), helper);
    assert_eq!(at(table + 8), 0x80 << 56 | (FOO + 0xc00), "its tag stays");
    assert_eq!(at(table + 0x10), bar_data + 8);
    assert_eq!(at(table + 0x18), first);
    assert_eq!(at(table + 0x28), 0, "a class's isa, none here");
}

/// What the cache's builder put into libobjc isn't libobjc's.
#[test]
fn an_image_without_every_images_selectors() {
    let c = Cache::open(&fixture()).unwrap();
    let (name, at) = c.image("libobjc.A").unwrap();
    let out = extract(&c, name, at).unwrap();
    let ro = &segments(&out, 0)[1];
    assert_eq!((ro.name, ro.size, ro.offset), (&b"__OBJC_RO"[..], 0, 0));
    assert_eq!(u64_le(&out, ro.command + 32), 0, "nor in memory");
}

/// What an image uses of the others, as they name it, and through what the
/// cache's builder put between them.
#[test]
fn what_is_outside_an_image() {
    let c = Cache::open(&fixture()).unwrap();
    let (stubs, data) = (0x1_8001_1000, 0x1_8002_0000);
    let bar = 0x1_8000_6800;
    let want = [
        (bar, "_bar", true),
        (bar + 0x10, "_bar_local", true),
        (bar + 0x18, "_bar_resolved", true),
        (data + 0x1000, "_bar_data", false),
        (data + 0x1010, "_OBJC_CLASS_$_Base", false),
        (stubs, "_bar", true),
        (stubs + 0x10, "_bar2", true),
        (stubs + 0x20, "_objc_msgSend$greet:", true),
        (stubs + 0x30, "_objc_autoreleaseReturnValue", true),
        (data, "PTR__bar", false),
        (data + 8, "PTR__bar_data", false),
        (0x1_8000_7c00, "sel_greet:", false),
    ];
    // nothing at the cache's header, in a function, past the stubs, past
    // the cache
    let none = [0x1_8000_0000, bar + 4, stubs + 0x40, 0x1_8100_0000, 0];
    let wanted = want.iter().map(|(a, _, _)| *a).chain(none).collect();
    let names = c.names(&wanted, FOO).unwrap();
    for (a, name, code) in want {
        assert_eq!(names.get(&a), Some(&(name.into(), code)), "{a:x}");
    }
    assert_eq!(names.len(), want.len());
    let (from, to) = c.span();
    assert!(from == 0x1_8000_0000 && to > data);

    // The program's own image, and none.
    let (name, head) = c.image_at(FOO).unwrap().unwrap();
    assert_eq!(name, "/usr/lib/libfoo.dylib");
    assert_eq!(macho::uuid(&head, 0).unwrap().len(), 16);
    assert!(c.image_at(FOO + 1).unwrap().is_none());
}

/// The files a cache is split into: those an image needs, of its build.
#[test]
fn a_part_that_is_not_there() {
    let (_dir, path) = copy();
    let whole = foo(&path).unwrap();
    std::fs::remove_file(part(&path, ".02")).unwrap();
    assert!(foo(&path).unwrap() == whole, "it has nothing in the stubs");

    std::fs::remove_file(part(&path, ".symbols")).unwrap();
    let c = Cache::open(&path).unwrap();
    assert_eq!(c.missing_symbols().as_deref(), Some("dsc.symbols"));
    let out = foo(&path).unwrap();
    let names: Vec<_> = defined(&out, 0).map(|s| s.name().into_owned()).collect();
    assert_eq!(
        names,
        ["_foo", "_OBJC_CLASS_$_Foo", "_table"],
        "no <redacted>"
    );

    let data = part(&path, ".03.dylddata");
    patch(&data, 0x58, b"another");
    let e = foo(&path).unwrap_err().to_string();
    assert!(e.contains("dsc.03.dylddata is of another cache"), "{e}");
    std::fs::remove_file(&data).unwrap();
    let e = foo(&path).unwrap_err().to_string();
    assert!(e.contains("dsc.03.dylddata is missing"), "{e}");
}

/// The other ways a cache writes its pointers, and one gd doesn't know.
#[test]
fn pointers_of_each_version() {
    let (_dir, path) = copy();
    let whole = foo(&path).unwrap();
    let data = part(&path, ".03.dylddata");
    let read = std::fs::read(&data).unwrap();
    let info = 0x3000;
    // each page's chain, as (place, target, signed)
    let chain = |page: usize| {
        let mut at = u16_at(&read, info + 0x18 + 2 * page) as usize;
        let mut out = Vec::new();
        loop {
            let v = u64_le(&read, 0x1000 + 0x1000 * page + at);
            let target = v & 0x3_ffff_ffff;
            out.push((at, target, v >> 63 != 0, v >> 34 & 0xff));
            match (v >> 52 & 0x7ff) as usize * 8 {
                0 => return out,
                n => at += n,
            }
        }
    };
    let rewrite = |head: &[u8], word: &dyn Fn(u64, bool, u64, u64) -> u64| {
        patch(&data, info as u64, head);
        for page in 0..2 {
            let all = chain(page);
            for (i, &(at, target, signed, tag)) in all.iter().enumerate() {
                let next = all.get(i + 1).map_or(0, |n| n.0 - at) as u64;
                let v = word(target, signed, tag, next);
                patch(
                    &data,
                    (0x1000 + 0x1000 * page + at) as u64,
                    &v.to_le_bytes(),
                );
            }
        }
    };
    let base = 0x1_8000_0000u64;
    let head = |words: &[u32], long: &[u64], short: &[u16]| {
        let mut b = Vec::new();
        b.extend(words.iter().flat_map(|w| w.to_le_bytes()));
        b.extend(long.iter().flat_map(|w| w.to_le_bytes()));
        b.extend(short.iter().flat_map(|w| w.to_le_bytes()));
        b
    };

    // Version 3: a signed one counts from the base, another is an address
    // whose tag is above its 43 bits.
    let starts = [u16_at(&read, info + 0x18), u16_at(&read, info + 0x1a)];
    let three = head(&[3, 0x1000, 2, 0], &[base], &starts);
    rewrite(&three, &|target, signed, tag, next| {
        let next = (next / 8) << 51;
        if signed {
            1 << 63 | next | target
        } else {
            next | tag << 43 | (target + base)
        }
    });
    assert!(foo(&path).unwrap() == whole);

    // Version 2: how far the next one is in the top byte, and a page with
    // two chains. No tags.
    let (first, second) = (chain(0), chain(1)[0].0 as u16);
    let two = head(
        &[2, 0x1000, 40, 2, 44, 2],
        &[0xff00_0000_0000_0000, base],
        &[
            0x8000,
            second / 4,
            first[0].0 as u16 / 4,
            0x8000 | (first[2].0 as u16 / 4),
        ],
    );
    patch(&data, 0x240, &[two.len() as u8]); // in the file's mapping
    let last_of_first = first[1].1;
    rewrite(&two, &|target, _, _, next| {
        // the first chain ends at its second pointer
        let next = if target == last_of_first && next > 0x20 {
            0
        } else {
            next
        };
        (next / 4) << 56 | target
    });
    let mut untagged = whole.clone();
    let table = segments(&whole, 0)[1].offset + 0x10;
    untagged[table + 15] = 0;
    assert!(foo(&path).unwrap() == untagged);

    patch(&data, info as u64, &[9]);
    let e = foo(&path).unwrap_err().to_string();
    assert!(e.contains("slide info version 9"), "{e}");
}

fn u16_at(b: &[u8], at: usize) -> u16 {
    crate::macho::u16_le(b, at)
}

/// Files broken at random, the same ones each run.
#[test]
fn files_of_any_bytes_do_no_harm() {
    let mut seed = 0x9e37_79b9_7f4a_7c15u64;
    let mut random = move |below: u64| {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        (seed >> 16) % below
    };
    let (_dir, path) = copy();
    // each file, and where what an image is made from is in it
    let files: Vec<(PathBuf, Vec<u8>, std::ops::Range<u64>)> = [
        ("", 0..0x500),
        (".01", 0..0x400),
        (".01", 0x1000..0x1500),
        (".02", 0x200..0x240),
        (".02", 0x1000..0x1040),
        (".03.dylddata", 0..0x400),
        (".03.dylddata", 0x1000..0x1140),
        (".03.dylddata", 0x3000..0x301c),
        (".04.dyldlinkedit", 0x1000..0x1200),
        (".symbols", 0..0x80),
        (".symbols", 0x1000..0x10f0),
    ]
    .map(|(suffix, range)| {
        let path = part(&path, suffix);
        let whole = std::fs::read(&path).unwrap();
        (path, whole, range)
    })
    .into();
    let mut made = 0;
    for _ in 0..4_000 {
        let mut undo = Vec::new();
        for _ in 0..=random(3) {
            let (path, whole, range) = &files[random(files.len() as u64) as usize];
            let word = |at: u64| u32_le(whole, at as usize);
            let at = (range.start + random(range.end - range.start)) & !3;
            let v = match random(5) {
                0 => random(0x100) as u32,
                1 => u32::MAX - random(0x100) as u32,
                2 => random(whole.len() as u64) as u32,
                3 => word((range.start + random(range.end - range.start)) & !3),
                _ => random(1 << 32) as u32,
            };
            patch(path, at, &v.to_le_bytes());
            undo.push((path, at, word(at)));
        }
        if let Ok(c) = Cache::open(&path) {
            let all = [
                0x1_8001_1000,
                0x1_8001_1020,
                0x1_8002_0000,
                0x1_8000_6800,
                0x1_8000_6818,
            ];
            let _ = c.names(&all.into(), FOO);
        }
        if let Ok(out) = foo(&path) {
            assert!(out.len() < 1 << 20, "{} bytes", out.len());
            made += 1;
        }
        for (path, at, v) in undo {
            patch(path, at, &v.to_le_bytes());
        }
    }
    assert!(made > 100, "{made} came out, broken as they are");
    assert!(foo(&path).unwrap() == foo(&fixture()).unwrap());
}

/// What random bytes don't make.
#[test]
fn files_made_to_break_it_are_errors() {
    let word = |v: u32| v.to_le_bytes();
    // Counts the file has no room for: its images, its subcaches, its
    // mappings; and a cache of no images.
    for at in [0x1c4, 0x18c, 0x13c] {
        let (_dir, path) = copy();
        patch(&path, at, &word(u32::MAX));
        assert!(Cache::open(&path).is_err(), "{at:x}");
    }
    let (_dir, path) = copy();
    patch(&path, 0x10, &word(0x138));
    let e = Cache::open(&path).err().unwrap().to_string();
    assert!(e.contains("before macOS 11"), "{e}");

    // libfoo's header, at a page of .01: a segment it leaves out first, a
    // segment past the cache, one that is the whole of the text over and
    // over.
    let set = |at: u64, bytes: &[u8]| {
        let (dir, path) = copy();
        patch(&part(&path, ".01"), 0x1000 + at, bytes);
        let out = foo(&path);
        drop(dir);
        out
    };
    assert!(set(32 + 8, b"__OBJC_RO\0").is_err());
    assert!(set(32 + 24, &u64::MAX.to_le_bytes()).is_err());
    assert!(set(32 + 48, &(1u64 << 40).to_le_bytes()).is_err());
    assert!(set(16, &word(u32::MAX)).is_err(), "more commands");
    assert!(set(20, &word(16)).is_err(), "commands cut short");

    // A chain that goes past its page, and a page's start that does.
    let (_dir, path) = copy();
    let data = part(&path, ".03.dylddata");
    patch(&data, 0x3018, &0xff8u16.to_le_bytes());
    patch(&data, 0x1ff8, &(1u64 << 52).to_le_bytes());
    assert!(foo(&path).is_err());
    patch(&data, 0x3018, &0x1008u16.to_le_bytes());
    assert!(foo(&path).is_err());

    // Symbols that are more than their file holds: none.
    let (_dir, path) = copy();
    let out = foo(&path).unwrap();
    let mut all = load_commands(&out, 0);
    let (_, at, _) = all.find(|&(cmd, _, _)| cmd == LC_SYMTAB).unwrap();
    let count = 0x1000 + at as u64 + 12;
    patch(&part(&path, ".01"), count, &word(u32::MAX));
    let names: Vec<_> = defined(&foo(&path).unwrap(), 0)
        .map(|s| s.name().into_owned())
        .collect();
    assert_eq!(
        names,
        [
            "_helper",
            "-[Foo run]",
            "-[Base(Rest) stop]",
            "__OBJC_$_CATEGORY_Base_$_More"
        ]
    );
}

/// The table of exports alone: one that goes in circles, one whose nodes
/// share their text, and any bytes.
#[test]
fn exports_of_any_bytes() {
    let all = |d: &[u8]| exports::resolved(d, 0x1000, |_| true);
    // the root's edge `ab` to a function with a resolver, whose edge `c`
    // goes to another, or back to the root
    let trie = |back: u8| {
        let c = [3, 0x10, 0x20, 0x30, 1, b'c', 0, back, 2, 0x10, 0x40, 0];
        [&[0, 1, b'a', b'b', 0, 6][..], &c].concat()
    };
    let named = |a: u64, name: &str| (a, name.as_bytes().to_vec());
    assert_eq!(
        all(&trie(14)),
        [named(0x1020, "ab"), named(0x1040, "abc")].into()
    );
    assert_eq!(all(&trie(0)), [named(0x1020, "ab")].into());
    // 255 edges from every node to the next: 255^n ways, each of its bytes
    // in one node of a sound trie
    let mut wide = Vec::new();
    for n in 0..60u16 {
        let next = (n + 1) * (2 + 255 * 3);
        wide.extend([0, 255]);
        wide.extend([0, next as u8 | 0x80, (next >> 7) as u8 & 0x7f].repeat(255));
    }
    assert!(all(&wide).is_empty());
    let mut seed = 1u32;
    for size in 0..3_000 {
        let any: Vec<u8> = (0..size % 300)
            .map(|_| {
                seed = seed.wrapping_mul(0x0019_660d).wrapping_add(0x3c6e_f35f);
                [(seed >> 24) as u8, (seed >> 24) as u8 & 0x1f][size % 2]
            })
            .collect();
        all(&any);
    }
}
