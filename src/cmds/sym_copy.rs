//! `gd sym copy`: what a program uses of other images, named as they do.

use std::collections::{HashMap, HashSet};
use std::path::Path;

use serde_json::{Value as Json, json};

use crate::app::{App, Session};
use crate::cmds::{mutation_output, on_other, rows_of};
use crate::error::{Code, Error};
use crate::workspace::Part;
use crate::{dsc, kc, macho};
use anyhow::Result;

/// A file of many images, read here for their symbols.
enum Cache {
    Kernel(Vec<u8>),
    Shared(dsc::Cache),
}

impl Cache {
    /// The cache at `path`; None when it is another kind of file.
    fn read(path: &Path) -> Result<Option<Cache>> {
        Ok(if kc::is(path) {
            Some(Cache::Kernel(kc::read(path)?))
        } else if dsc::is(path) {
            Some(Cache::Shared(dsc::Cache::open(path)?))
        } else {
            None
        })
    }

    /// What it is, and what comes out of it.
    fn kind(&self) -> (&'static str, &'static str) {
        match self {
            Cache::Kernel(_) => ("kernelcache", "kext"),
            Cache::Shared(_) => ("dyld shared cache", "image"),
        }
    }

    /// Where its images are: the first address, and the last.
    fn span(&self) -> (u64, u64) {
        match self {
            Cache::Kernel(d) => kc::span(d),
            Cache::Shared(c) => c.span(),
        }
    }

    /// The image at `address`: its name, and its header.
    fn image_at(&self, address: u64) -> Result<Option<(String, Vec<u8>)>> {
        Ok(match self {
            Cache::Kernel(d) => kc::image_at(d, address)?
                .map(|(id, at)| (id, macho::head(&d[at..]).unwrap_or_default().to_vec())),
            Cache::Shared(c) => c.image_at(address)?,
        })
    }

    /// What its images name each of `used`, for the one at `of`.
    fn names(&self, used: &HashSet<u64>, of: u64) -> Result<HashMap<u64, (String, bool)>> {
        Ok(match self {
            Cache::Kernel(d) => kc::names(d, used)?,
            Cache::Shared(c) => c.names(used, of)?,
        })
    }
}

/// `sym copy OTHER`: the addresses this program uses in other images
/// (calls, pointers, the vtable slots a class inherits), named as OTHER
/// names them: a kernelcache or a dyld shared cache, read here, or a
/// program. The alias of a whole kernelcache is its file: the program
/// Ghidra makes of one has few of the images' symbols.
pub fn sym_copy(app: &App, s: &mut Session, other: &str) -> Result<String> {
    let file = match app.ws.alias(other) {
        None => Some(app.config.cwd().join(other)),
        Some(e) if e.part == Part::Whole => Some(e.file.clone()),
        Some(_) => None,
    };
    let cache = match file {
        Some(f) => Cache::read(&f)?,
        None => None,
    };
    let mut base = 0;
    let (start, end) = match &cache {
        Some(c) => {
            base = same_build(s, other, c)?;
            let (start, end) = c.span();
            (format!("{start:x}"), format!("{end:x}"))
        }
        None => program_span(app, s, other)?,
    };
    let used = s
        .client
        .call("symbol_outside", json!({"start": start, "end": end}))?["addresses"]
        .take();
    let used: Vec<&str> = used
        .as_array()
        .map(|a| a.iter().filter_map(Json::as_str).collect())
        .unwrap_or_default();
    let names = match &cache {
        Some(c) => {
            let address = |a: &str| u64::from_str_radix(a, 16).ok();
            let names = c.names(&used.iter().filter_map(|a| address(a)).collect(), base)?;
            let row = |a: &&str| {
                let (name, code) = names.get(&address(a)?)?;
                Some(json!({"address": a, "name": name, "code": code}))
            };
            used.iter().filter_map(row).collect()
        }
        None => {
            let ask = json!({ "addresses": used });
            let (_, d) = on_other(app, s, Some(other), |s| {
                Ok(s.client.call("symbol_names", ask)?)
            })?;
            rows_of(d)
        }
    };
    let found = names.len();
    let mut d = s
        .client
        .call("symbol_copy", json!({"names": names, "from": other}))?;
    d["addresses"] = json!(used.len());
    let named = d["named"].as_u64().unwrap_or(0);
    let mut text = format!(
        "named {named} of the {} addresses this program uses in other images",
        used.len()
    );
    if let Some(kept) = d["kept"].as_u64() {
        text += &format!(", kept your names of {kept}");
    }
    let had = (found as u64).saturating_sub(named + d["kept"].as_u64().unwrap_or(0));
    if had > 0 {
        text += &format!(", {had} had their names");
    }
    if let Some(slots) = d["slots"].as_u64() {
        text += &format!(", and {slots} inherited slots of its classes");
    }
    if let Some(tables) = d["dispatch_tables"].as_u64() {
        let handlers = d["external_methods_named"].as_u64().unwrap_or(0);
        text += &format!(
            "; {tables} table{} of external methods read, {handlers} handlers named by their selectors",
            if tables == 1 { "" } else { "s" }
        );
    }
    if found < used.len() {
        text += &format!("; {other} has no name for {}", used.len() - found);
    }
    mutation_output(app.output_format(None), &d, &text)
}

/// `cache` has this program's image, at its address and of its build:
/// another's addresses are other functions, whose names would be wrong
/// without a sign of it. The address.
fn same_build(s: &mut Session, other: &str, cache: &Cache) -> Result<u64> {
    let info = s.client.call("program_info", json!({"detail": "meta"}))?;
    let base = info["imagebase"].as_str().unwrap_or_default();
    let address = u64::from_str_radix(base, 16).unwrap_or(0);
    let why = match cache.image_at(address)? {
        None => format!("it has no image at {base}"),
        Some((name, there)) => match (macho::uuid(&there, 0), macho::uuid(&header(s, base), 0)) {
            (Some(there), Some(here)) if there != here => format!("its {name} is another build"),
            _ => return Ok(address),
        },
    };
    let (kind, part) = cache.kind();
    let msg = format!("sym copy {other}: this program isn't from that {kind}: {why}");
    let tip =
        format!("another build's names would be wrong: give the {kind} the {part} came out of");
    Err(Error::hinted(Code::BadArgs, msg, [tip]).into())
}

/// The Mach-O header and load commands at `base` in this program; empty
/// when they aren't in it.
fn header(s: &mut Session, base: &str) -> Vec<u8> {
    let mut read = |size: u32| -> Vec<u8> {
        let d = s
            .client
            .call("memory_read", json!({"address": base, "size": size}));
        let hex = d.map(|d| d["hex"].as_str().unwrap_or_default().to_string());
        let hex = hex.unwrap_or_default().into_bytes();
        let byte = |b: &[u8]| u8::from_str_radix(std::str::from_utf8(b).ok()?, 16).ok();
        hex.chunks(2).map_while(byte).collect()
    };
    let size = macho::u32_le(&read(32), 20);
    read(32 + size.min(0x10000))
}

/// From the first address of the program `other` to its last.
fn program_span(app: &App, s: &mut Session, other: &str) -> Result<(String, String)> {
    let here = (s.project.clone(), s.program_name());
    let (_, (blocks, same)) = on_other(app, s, Some(other), |s| {
        let same = (s.project.clone(), s.program_name()) == here;
        Ok((rows_of(s.client.call("memory_map", json!({}))?), same))
    })?;
    if same {
        return Err(Error::hinted(
            Code::BadArgs,
            format!("sym copy {other}: OTHER is this program"),
            ["it is a kernelcache or dyld shared cache file, or a program that holds the images this one uses"],
        )
        .into());
    }
    // addresses are as wide as each other; another space's has its name
    let of = |k: &str| -> Vec<&str> {
        let all = blocks.iter().filter(|b| b["name"] != "EXTERNAL");
        let all = all.filter_map(|b| b[k].as_str());
        all.filter(|a| !a.contains(':')).collect()
    };
    let first = of("start").into_iter().min().unwrap_or("0").to_string();
    Ok((
        first,
        of("end").into_iter().max().unwrap_or("0").to_string(),
    ))
}
