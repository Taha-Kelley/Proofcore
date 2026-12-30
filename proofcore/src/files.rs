//! File-system helpers: durable directory updates, and output files (bundles, backups) that
//! are either complete or absent.
use crate::crypto::random;
use crate::error::{Error, Result};
use std::fs::{self, File};
use std::io;
use std::path::Path;

/// Make file names added to `dir` survive a power cut.
pub(crate) fn sync_dir(dir: &Path) -> io::Result<()> {
    #[cfg(unix)]
    match File::open(dir)?.sync_all() {
        // Some file systems cannot flush a directory; there is nothing more to do on those.
        Err(e) if !matches!(e.kind(), io::ErrorKind::InvalidInput | io::ErrorKind::Unsupported) => return Err(e),
        _ => {}
    }
    #[cfg(not(unix))]
    let _ = dir;
    Ok(())
}

pub(crate) fn parent_of(path: &Path) -> &Path {
    match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    }
}

/// Create the file `path` with what `fill` writes. An existing file is never replaced, and if
/// anything fails nothing is left under that name.
pub fn write_new<T>(path: &Path, fill: impl FnOnce(&mut File) -> Result<T>) -> Result<T> {
    let exists = || Error::Input(format!("{} already exists", path.display()));
    if path.symlink_metadata().is_ok() {
        return Err(exists());
    }
    let parent = parent_of(path);
    let tmp = parent.join(format!(".tmp-{}", hex::encode(random::<12>()?)));
    let mut file = File::options().read(true).write(true).create_new(true).open(&tmp)?;
    let result = fill(&mut file).and_then(|value| {
        file.sync_all()?;
        match fs::hard_link(&tmp, path) {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => return Err(exists()),
            // FAT and some phone storage have no hard links.
            Err(_) if path.symlink_metadata().is_err() => fs::rename(&tmp, path)?,
            Err(_) => return Err(exists()),
        }
        Ok(value)
    });
    drop(file);
    let _ = fs::remove_file(&tmp);
    let value = result?;
    sync_dir(parent)?;
    Ok(value)
}
