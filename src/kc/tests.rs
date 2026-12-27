use super::*;
use crate::macho::{
    LC_DYSYMTAB, LC_SYMTAB, LC_UUID, MH_MAGIC_64, defined, nlists, put32, sections, uuid,
};

const OLD: &[u8] = include_bytes!("../../tests/fixtures/kc_old");
const NEW: &[u8] = include_bytes!("../../tests/fixtures/kc_new");

#[test]
fn images_by_name() {
    let all = entries(OLD).unwrap();
    let ids: Vec<&str> = all.iter().map(|(id, _)| id.as_str()).collect();
    let want = [
        "com.apple.kernel",
        "com.test.one",
        "com.test.two",
        "com.test.old",
    ];
    assert_eq!(ids, want);
    for name in ["com.test.one", "one", "ONE"] {
        let (id, at) = image(OLD, name).unwrap();
        assert_eq!((id.as_str(), at), ("com.test.one", all[1].1), "{name}");
    }
    let miss = |ids: &[&str], name: &str| {
        let e = named(ids, name).unwrap_err();
        (e.to_string(), e.hints().join(" "))
    };
    let (msg, tip) = miss(&ids, "test");
    assert_eq!(msg, "no kext test among the 4 images");
    assert_eq!(
        tip,
        "did you mean com.test.one, com.test.two, com.test.old?"
    );
    assert_eq!(miss(&ids, "kernle").1, "did you mean com.apple.kernel?");
    assert!(miss(&ids, "zzzzzz").1.contains("bundle id"));
    let two = ["com.a.Foo", "com.b.foo", "com.c.Bar"];
    let (msg, tip) = miss(&two, "foo");
    assert_eq!(msg, "2 kexts are named foo");
    assert_eq!(tip, "did you mean com.a.Foo, com.b.foo?");
    assert_eq!(named(&two, "com.b.foo").unwrap(), "com.b.foo");
}

#[test]
fn an_image_as_a_mach_o_of_its_own() {
    for d in [OLD, NEW] {
        let (id, at) = image(d, "one").unwrap();
        let out = extract(d, &id, at).unwrap();
        assert_eq!(u32_le(&out, 12), 0xb, "MH_KEXT_BUNDLE");

        // The segments are where the cache has them, their code as it is.
        let (was, is) = (segments(d, at), segments(&out, 0));
        assert_eq!(was.len(), is.len());
        for (a, b) in was.iter().zip(&is) {
            assert_eq!((a.name, a.address), (b.name, b.address));
            assert!(b.offset + b.size <= out.len());
            if a.name == b"__TEXT_EXEC" {
                assert_eq!(
                    d[a.offset..a.offset + a.size],
                    out[b.offset..b.offset + b.size]
                );
            }
        }
        let text = &is[2];
        let of_text: Vec<_> = sections(&out, text).map(|s| u32_le(&out, s + 48)).collect();
        assert_eq!(of_text[1] as usize, text.offset, "__auth_stubs is first");
        assert_eq!(of_text[0] as usize, text.offset + 0x20, "__text");

        // Its symbols, and the functions' starts.
        let symbols = |d: &[u8], at: usize| -> Vec<(u64, String)> {
            defined(d, at)
                .map(|s| (s.address, s.name().into_owned()))
                .collect()
        };
        let all = symbols(&out, 0);
        assert_eq!(all, symbols(d, at));
        let linkedit = |d: &[u8], at: usize, want: u32| -> Vec<u8> {
            let find = |&(cmd, _, _): &(u32, usize, usize)| cmd == want;
            let (_, off, _) = load_commands(d, at).find(find).unwrap();
            let from = u32_le(d, off + 8) as usize;
            d[from..from + u32_le(d, off + 12) as usize].to_vec()
        };
        assert_eq!(linkedit(&out, 0, 0x26), linkedit(d, at, 0x26));
        assert!(uuid(&out, 0).is_some() && uuid(&out, 0) == uuid(d, at));

        // Which symbol each stub is.
        let find = |&(cmd, _, _): &(u32, usize, usize)| cmd == LC_DYSYMTAB;
        let (_, off, _) = load_commands(&out, 0).find(find).unwrap();
        let from = u32_le(&out, off + 56) as usize;
        assert_eq!(u32_le(&out, off + 60), 2);
        let (_, table, _) = load_commands(&out, 0)
            .find(|&(cmd, _, _)| cmd == LC_SYMTAB)
            .unwrap();
        let symbol: Vec<_> = nlists(&out, table).map(|(_, name)| name).collect();
        let stub = |i: usize| symbol[u32_le(&out, from + 4 * i) as usize];
        assert_eq!((stub(0), stub(1)), (&b"_IOLog"[..], &b"_panic"[..]));

        // The chains' pointers are what they point to.
        let kernel = symbols(d, image(d, "kernel").unwrap().1);
        let of = |name: &str| {
            let all = kernel.iter().chain(&all);
            all.clone().find(|(_, n)| n == name).unwrap().0
        };
        let data = &is[1];
        let at = |address: u64| u64_le(&out, data.offset + (address - data.address) as usize);
        assert_eq!(at(data.address), of("_IOLog"));
        assert_eq!(at(data.address + 8), of("_panic"));
        let vtable = of("__ZTV3Foo") + 16;
        assert_eq!(at(vtable), of("__ZN3Foo3barEi"));
        assert_eq!(at(vtable + 8), of("__ZNK8OSObject7releaseEv"));
        assert_eq!(at(vtable + 16), 0);

        // What the cache names an address, and where its addresses are.
        let (panic, first) = (of("_panic"), was[0].address);
        let named = names(d, &[panic, panic + 4, vtable - 16].into()).unwrap();
        assert_eq!(named.len(), 2);
        assert_eq!(named[&panic], ("_panic".into(), true));
        assert_eq!(named[&(vtable - 16)], ("__ZTV3Foo".into(), false));
        assert_eq!(image_at(d, first).unwrap().unwrap().0, id);
        assert!(image_at(d, first + 4).unwrap().is_none());
        let (from, to) = span(d);
        assert!(from < first && first < to && to - from == d.len() as u64 - 1);
    }
}

#[test]
fn a_build_id() {
    let mut d = vec![0u8; 32 + 16 + 24];
    put32(&mut d, 0, MH_MAGIC_64 as usize);
    put32(&mut d, 16, 2);
    put32(&mut d, 32 + 4, 16); // a command before it
    put32(&mut d, 48, LC_UUID as usize);
    put32(&mut d, 52, 24);
    d[56..].copy_from_slice(b"sixteen bytes id");
    assert_eq!(uuid(&d, 0), Some(&b"sixteen bytes id"[..]));
    assert_eq!(uuid(&d[..60], 0), None);
    assert_eq!(uuid(OLD, 0), None);
}

#[test]
fn a_broken_file_is_an_error() {
    assert!(entries(b"not a Mach-O").is_err());
    assert!(
        entries(&OLD[..0x400]).is_err(),
        "its kexts are past the end"
    );
    let (id, at) = image(OLD, "one").unwrap();
    for n in [at + 32, at + 0x800, at + 0x1800, at + 0x2800, at + 0x3010] {
        // no segment is past the end: an error, or tables cut short
        let _ = extract(&OLD[..n], &id, at);
    }
    let mut d = OLD.to_vec();
    // the cache's header, the kext's, its data, the chains
    let end = OLD.len() & !3;
    for i in (0..0x400)
        .chain(at..at + 0x400)
        .chain(at + 0x1000..at + 0x1020)
        .chain(end - 0x48..end)
        .step_by(4)
    {
        let was: [u8; 4] = d[i..i + 4].try_into().unwrap();
        for bad in [0xffu8, 0] {
            d[i..i + 4].fill(bad);
            let _ = extract(&d, &id, at);
            let _ = names(&d, &[1].into());
            let _ = span(&d);
        }
        d[i..i + 4].copy_from_slice(&was);
    }
}

/// Files broken at random, the same ones each run.
#[test]
fn a_file_of_any_bytes_does_no_harm() {
    let mut seed = 0x9e37_79b9_7f4a_7c15u64;
    let mut random = move |below: usize| {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        (seed >> 16) as usize % below
    };
    let (id, at) = image(OLD, "one").unwrap();
    let commands = |at: usize| load_commands(OLD, at).last().map_or(at, |(_, o, n)| o + n);
    let (cache, kext, end) = (commands(0), commands(at), OLD.len() & !3);
    for _ in 0..20_000 {
        let mut d = OLD.to_vec();
        for _ in 0..=random(4) {
            // in the cache's commands, the kext's, or the chains
            let i = match random(3) {
                0 => random(cache),
                1 => at + random(kext - at),
                _ => end - 0x60 + random(0x60),
            } & !3;
            let other = (at + random(kext - at)) & !3;
            let v = match random(5) {
                0 => random(0x100) as u32,
                1 => u32::MAX - random(0x100) as u32,
                2 => random(end) as u32,
                3 => u32_le(OLD, other), // a word from elsewhere in it
                _ => random(1 << 32) as u32,
            };
            d[i..i + 4].copy_from_slice(&v.to_le_bytes());
        }
        if let Ok(out) = extract(&d, &id, at) {
            assert!(out.len() < 16 * d.len(), "{} bytes", out.len());
        }
        let _ = names(&d, &[1].into());
        let _ = (image_at(&d, 1), span(&d), uuid(&d, at));
    }
}

/// What random bytes don't make.
#[test]
fn a_file_made_to_break_it_is_an_error() {
    let (id, at) = image(OLD, "one").unwrap();
    let kext = segments(OLD, at);
    let set64 = |d: &mut [u8], i: usize, v: u64| d[i..i + 8].copy_from_slice(&v.to_le_bytes());

    // Its first segment is the one left for last.
    let mut d = OLD.to_vec();
    let name = kext[0].command + 8;
    d[name..name + 16].copy_from_slice(b"__LINKEDIT\0\0\0\0\0\0");
    assert!(extract(&d, &id, at).is_err(), "no first segment");

    // One segment that ends with its commands, the last too short for a
    // symbol table.
    let mut d = OLD.to_vec();
    let size = u32_le(OLD, kext[0].command + 4) as usize;
    let table = kext[0].command + size;
    put32(&mut d, at + 16, 2);
    put32(&mut d, table, LC_SYMTAB as usize);
    put32(&mut d, table + 4, 8);
    set64(&mut d, kext[0].command + 48, (table + 8 - at) as u64);
    put32(&mut d, kext[0].command + 64, 0);
    let _ = extract(&d, &id, at);

    // A segment of the cache at the end of all addresses.
    let mut d = OLD.to_vec();
    for s in segments(OLD, 0) {
        set64(&mut d, s.command + 40, u64::MAX - 1);
    }
    let _ = extract(&d, &id, at);

    // Each segment the whole file.
    let mut d = OLD.to_vec();
    for s in &kext[1..] {
        set64(&mut d, s.command + 40, 0);
        set64(&mut d, s.command + 48, OLD.len() as u64);
        put32(&mut d, s.command + 64, 0);
    }
    assert!(extract(&d, &id, at).is_err(), "more than the file holds");
}
