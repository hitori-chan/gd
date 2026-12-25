//! A file written whole or not at all, and a file's hash.

use std::io::{self, Read};
use std::path::Path;

use sha2::{Digest, Sha256};

/// The file's sha256, in hex.
pub fn sha256(file: &Path) -> io::Result<String> {
    let (mut from, mut sum) = (std::fs::File::open(file)?, Sha256::new());
    let mut buf = vec![0; 1 << 16];
    loop {
        match from.read(&mut buf)? {
            0 => return Ok(crate::bridge::hex_of(sum.finalize())),
            n => sum.update(&buf[..n]),
        }
    }
}

/// `text` is all of `file` now, or on an error what it held before. It keeps
/// its permissions, and a link to it stays one. What is no regular file (a
/// pipe, `/dev/stdout`) is written into.
pub fn write_whole(file: &Path, text: impl AsRef<[u8]>) -> io::Result<()> {
    let file = &file.canonicalize().unwrap_or_else(|_| file.to_path_buf());
    let old = std::fs::metadata(file).ok();
    if old.as_ref().is_some_and(|m| !m.is_file()) {
        return std::fs::write(file, text);
    }
    let mut new = file.as_os_str().to_owned();
    new.push(format!(".{}.new", std::process::id()));
    let written = std::fs::write(&new, text)
        .and_then(|()| old.map_or(Ok(()), |m| std::fs::set_permissions(&new, m.permissions())))
        .and_then(|()| std::fs::rename(&new, file));
    if written.is_err() {
        let _ = std::fs::remove_file(&new);
    }
    written
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn a_file_is_replaced_as_it_was() {
        let d = tempfile::tempdir().unwrap();
        let (file, link) = (d.path().join("f"), d.path().join("l"));
        write_whole(&file, "one").unwrap();
        std::fs::set_permissions(&file, PermissionsExt::from_mode(0o640)).unwrap();
        std::os::unix::fs::symlink("f", &link).unwrap();
        write_whole(&link, "two").unwrap();
        assert!(link.is_symlink());
        assert_eq!(std::fs::read_to_string(&file).unwrap(), "two");
        let mode = file.metadata().unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o640);
        assert_eq!(std::fs::read_dir(d.path()).unwrap().count(), 2);
        write_whole(Path::new("/dev/null"), "gone").unwrap();
    }

    #[test]
    fn a_failure_leaves_what_was() {
        let d = tempfile::tempdir().unwrap();
        let file = d.path().join("f");
        std::fs::write(&file, "one").unwrap();
        // what it is written to first can't be
        let new = format!("f.{}.new", std::process::id());
        std::fs::create_dir(d.path().join(new)).unwrap();
        assert!(write_whole(&file, "two").is_err());
        assert_eq!(std::fs::read_to_string(&file).unwrap(), "one");
    }
}
