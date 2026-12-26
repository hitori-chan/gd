//! Files that hold several programs: a fat Mach-O's slices, a kernelcache's
//! kexts, a dyld shared cache's images. What `gd open` imports of one,
//! taken out of the file for Ghidra.

use std::io::Read;
use std::path::{Path, PathBuf};

use crate::app::App;
use crate::bridge::{self, Scratch};
use crate::cli::OpenArgs;
use crate::cmds::program::rel_to_cwd;
use crate::cmds::{shell_path, shell_word};
use crate::dsc;
use crate::error::{Code, Error};
use crate::fat::{self, Slice};
use crate::kc;
use crate::workspace::{self, Entry, Part};
use anyhow::{Context, Result};

/// What `gd open FILE` names: the file, or the part of it asked for.
pub fn entry(app: &App, a: &OpenArgs, file: PathBuf) -> Result<Entry> {
    let shown = rel_to_cwd(app, &file);
    if let Some(name) = &a.kext {
        if !kc::is(&file) {
            let tip = if dsc::is(&file) {
                format!(
                    "gd open {} --image {}",
                    shell_path(&shown),
                    shell_word(name)
                )
            } else {
                "it is an MH_FILESET Mach-O, decompressed: img4tool -e unpacks an .im4p".into()
            };
            let msg = format!("--kext {name}: {shown} is not a kernelcache gd reads");
            return Err(Error::hinted(Code::BadArgs, msg, [tip]).into());
        }
        let part = Part::Kext(kc::image(&kc::read(&file)?, name)?.0);
        return Ok(Entry { file, part });
    }
    if let Some(name) = &a.image {
        if !dsc::is(&file) {
            let tip = if kc::is(&file) {
                format!("gd open {} --kext {}", shell_path(&shown), shell_word(name))
            } else {
                "it is the file dyld_shared_cache_arm64e, its subcaches beside it".into()
            };
            let msg = format!("--image {name}: {shown} is not a dyld shared cache");
            return Err(Error::hinted(Code::BadArgs, msg, [tip]).into());
        }
        let part = Part::Image(dsc::Cache::open(&file)?.image(name)?.0.to_string());
        return Ok(Entry { file, part });
    }
    let Some(arch) = &a.arch else {
        // no program is a cache's gigabytes: --language takes them as bytes
        if a.language.is_none() && dsc::is(&file) {
            let n = dsc::Cache::open(&file)?.images.len();
            let msg = format!("{shown} is a dyld shared cache of {n} images: which one?");
            let tip = format!(
                "`gd open {} --image QuartzCore` opens one",
                shell_path(&shown)
            );
            return Err(Error::hinted(Code::BadArgs, msg, [tip]).into());
        }
        return Ok(Entry::whole(file));
    };
    if let Some(slices) = fat::read(&file)? {
        let arch = fat::find(&slices, arch, Path::new(&shown))?.arch.clone();
        let part = Part::Arch(arch);
        return Ok(Entry { file, part });
    }
    // a thin file of that architecture is what was asked for
    let msg = match fat::thin_arch(&file) {
        Some(thin) if thin.eq_ignore_ascii_case(arch) => return Ok(Entry::whole(file)),
        Some(thin) => format!("{shown} has no {arch} slice: it is a thin {thin} Mach-O"),
        None => format!("--arch {arch}: {shown} is not a Mach-O"),
    };
    let tip = format!("`gd open {}` opens it as it is", shell_path(&shown));
    Err(Error::hinted(Code::BadArgs, msg, [tip]).into())
}

/// The file Ghidra imports for a program: the binary itself, or a part of
/// it in a scratch file. Ghidra keeps the bytes it loads in the program, so
/// the file goes once they are.
pub struct Input {
    pub path: PathBuf,
    _scratch: Option<Scratch>,
}

impl Input {
    /// The entry's file as it is.
    #[must_use]
    pub fn file(entry: &Entry) -> Self {
        Self {
            path: entry.file.clone(),
            _scratch: None,
        }
    }

    /// The bridge may still read it: a copy stays, for the next `gd open`
    /// of a part to delete.
    pub fn leave(self) {
        std::mem::forget(self);
    }
}

/// An error for a compressed file, as Linux's modules come: no loader reads it.
fn unpacked(file: &Path, shown: &str) -> Result<()> {
    let mut start = Vec::new();
    std::fs::File::open(file)
        .and_then(|f| f.take(6).read_to_end(&mut start))
        .with_context(|| format!("cannot read {shown}"))?;
    let (kind, tool) = match start[..] {
        [0x28, 0xb5, 0x2f, 0xfd, ..] => ("zstd", "zstd -d"),
        [0xfd, b'7', b'z', b'X', b'Z', 0] => ("xz", "xz -dk"),
        [0x1f, 0x8b, ..] => ("gzip", "gzip -dk"),
        _ => return Ok(()),
    };
    Err(Error::hinted(
        Code::BadArgs,
        format!("{shown} is compressed ({kind})"),
        [format!("{tool} {} unpacks it", shell_path(shown))],
    )
    .into())
}

/// `entry` as a file for Ghidra, its scratch in the project's state dir. A
/// fat file asked for whole is its first slice, and a note names the rest;
/// `--language` picks one itself, and `--base` takes the bytes as they are.
pub fn input(app: &App, a: &OpenArgs, entry: &Entry, project: &Path) -> Result<Input> {
    if entry.part == Part::Whole && a.language.is_some() {
        return Ok(Input::file(entry));
    }
    let shown = rel_to_cwd(app, &entry.file);
    unpacked(&entry.file, &shown)?;
    // under the name the file has, an image's its alias
    let scratch = |name: &Path| -> Result<(PathBuf, Option<Scratch>)> {
        let dir = Scratch::new(&bridge::state_dir(project)?, "part")?;
        Ok((dir.path().join(name), Some(dir)))
    };
    let image = match &entry.part {
        Part::Kext(bundle) => {
            let cache = kc::read(&entry.file)?;
            let (bundle, at) = kc::image(&cache, bundle)?;
            Some(kc::extract(&cache, &bundle, at)?)
        }
        Part::Image(name) => {
            let cache = dsc::Cache::open(&entry.file)?;
            let (name, at) = cache.image(name)?;
            if let Some(file) = cache.missing_symbols() {
                let what = "the names of its local functions are in it";
                crate::cmds::note(app, &format!("{file} is missing: {what}"));
            }
            Some(dsc::extract(&cache, name, at)?)
        }
        _ => None,
    };
    if let Some(image) = image {
        let (path, scratch) = scratch(Path::new(&workspace::alias_for(entry)))?;
        std::fs::write(&path, image).with_context(|| format!("cannot write {}", path.display()))?;
        return Ok(Input {
            path,
            _scratch: scratch,
        });
    }
    let slices = fat::read(&entry.file)?;
    let slice = match (&entry.part, slices.as_deref()) {
        (Part::Arch(arch), all) => fat::find(all.unwrap_or_default(), arch, Path::new(&shown))?,
        (_, None) => {
            if kc::is(&entry.file) {
                crate::cmds::note(app, &whole_cache(entry, &shown)?);
            }
            return Ok(Input::file(entry));
        }
        (_, Some(all)) => {
            if let [first, other, ..] = all {
                crate::cmds::note(app, &others(entry, &shown, all, first, other));
            }
            &all[0]
        }
    };
    let (path, scratch) = scratch(Path::new(entry.file.file_name().unwrap_or_default()))?;
    fat::extract(&entry.file, slice, &path)?;
    Ok(Input {
        path,
        _scratch: scratch,
    })
}

/// What opening a kernelcache whole is, and how to open one kext of it.
fn whole_cache(entry: &Entry, shown: &str) -> Result<String> {
    let n = kc::entries(&kc::read(&entry.file)?)?.len();
    Ok(format!(
        "{shown} is a kernelcache: opening its {n} images as one program (`gd open {} --kext BUNDLE` opens one)",
        shell_path(shown),
    ))
}

/// Which slice of a fat file opens unasked, and how to open another.
fn others(entry: &Entry, shown: &str, all: &[Slice], first: &Slice, other: &Slice) -> String {
    let (file, arch) = (shell_path(shown), &other.arch);
    let alias = workspace::alias_for(&Entry {
        part: Part::Arch(arch.clone()),
        ..entry.clone()
    });
    format!(
        "{shown} is a fat Mach-O of {}: opening {}, the first; `gd open {file} --arch {arch}` opens {arch} (alias {alias})",
        fat::names(all),
        first.arch,
    )
}
