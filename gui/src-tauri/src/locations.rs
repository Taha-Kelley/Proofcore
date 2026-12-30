//! File access that works with desktop paths and Android content URIs.
//! On Android the native pickers return SAF URIs; the same commands accept them
//! as opaque strings so the command layer stays platform independent.
use crate::error::CmdError;
use proofcore::vault::Input;
use serde::Serialize;
use std::fs::File;
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use tauri::Manager;
use tauri_plugin_android_fs::{AndroidFsExt, Entry, FsUri};

pub const MAX_INPUTS: usize = 100_000;
const MAX_DIR_DEPTH: usize = 64;

#[derive(Debug, Clone, Serialize)]
pub struct Picked {
    /// Opaque location: an absolute path on desktop, an encoded SAF URI on Android.
    pub location: String,
    pub name: String,
}

pub fn io_err(e: std::io::Error) -> CmdError {
    CmdError::new("io", format!("File error: {e}"))
}

pub fn is_android_uri(location: &str) -> bool {
    let l = location.trim_start();
    l.starts_with("content://") || (l.starts_with('{') && l.contains("\"uri\""))
}

fn fs_uri(location: &str) -> Result<FsUri, CmdError> {
    let l = location.trim();
    if l.starts_with('{') {
        FsUri::from_json_str(l).map_err(|e| CmdError::input(format!("Invalid file reference: {e}")))
    } else {
        Ok(FsUri::from_uri(l))
    }
}

fn temp_name(prefix: &str) -> String {
    let rnd = proofcore::crypto::random::<12>()
        .map(hex::encode)
        .unwrap_or_else(|_| format!("{:x}", std::process::id()));
    format!("{prefix}-{rnd}.tmp")
}

fn plugin_err(what: &str, e: impl std::fmt::Display) -> CmdError {
    CmdError::new("io", format!("{what}: {e}"))
}

/// Read a whole file (bundle side files: headers, roots, revocations, witnesses, backups).
pub fn read_bytes(app: Option<&tauri::AppHandle>, location: &str, max_bytes: u64) -> Result<Vec<u8>, CmdError> {
    let location = location.trim();
    if location.is_empty() {
        return Err(CmdError::input("No file was selected."));
    }
    if is_android_uri(location) {
        let app = app.ok_or_else(|| plugin_err("Could not open the file", "file access is not available"))?;
        let uri = fs_uri(location)?;
        let fs = app.android_fs();
        if let Ok(len) = fs.get_len(&uri) {
            if len > max_bytes {
                return Err(CmdError::input(format!("That file is too large ({len} bytes).")));
            }
        }
        let data = fs.read(&uri).map_err(|e| plugin_err("Could not read the selected file", e))?;
        if data.len() as u64 > max_bytes {
            return Err(CmdError::input("That file is too large."));
        }
        Ok(data)
    } else {
        let path = Path::new(location);
        let meta = std::fs::metadata(path).map_err(|e| CmdError::new("io", format!("Could not open the file: {e}")))?;
        if meta.len() > max_bytes {
            return Err(CmdError::input(format!("That file is too large ({} bytes).", meta.len())));
        }
        std::fs::read(path).map_err(|e| CmdError::new("io", format!("Could not read the file: {e}")))
    }
}

/// Write bytes to a user-chosen location (witness, revocation file).
pub fn write_bytes(app: Option<&tauri::AppHandle>, location: &str, bytes: &[u8]) -> Result<u64, CmdError> {
    let ((), len) = write_file(app, location, |f| {
        f.write_all(bytes).map_err(io_err)?;
        Ok(())
    })?;
    Ok(len)
}

/// Create the output and let `fill` stream into it. Returns the callback result and byte count.
/// On Android the file is produced in the private cache first and then copied to the SAF URI.
pub fn write_file<T>(
    app: Option<&tauri::AppHandle>,
    location: &str,
    fill: impl FnOnce(&mut File) -> Result<T, CmdError>,
) -> Result<(T, u64), CmdError> {
    let location = location.trim();
    if location.is_empty() {
        return Err(CmdError::input("Choose where to save the file."));
    }
    if is_android_uri(location) {
        let app = app.ok_or_else(|| plugin_err("Could not save the file", "file access is not available"))?;
        let uri = fs_uri(location)?;
        let cache = app
            .path()
            .app_cache_dir()
            .map_err(|e| plugin_err("Could not open the app cache", e))?;
        std::fs::create_dir_all(&cache).map_err(io_err)?;
        let temp = cache.join(temp_name("out"));
        let result = (|| -> Result<(T, u64), CmdError> {
            let (out, len) = {
                let mut f = File::create(&temp).map_err(io_err)?;
                let out = fill(&mut f)?;
                f.flush().map_err(io_err)?;
                f.sync_all().map_err(io_err)?;
                let len = f.metadata().map(|m| m.len()).unwrap_or(0);
                (out, len)
            };
            let fs = app.android_fs();
            let mut src = File::open(&temp).map_err(io_err)?;
            let mut dst = fs
                .open_file_writable(&uri)
                .map_err(|e| plugin_err("Could not write the selected file", e))?;
            std::io::copy(&mut src, &mut dst).map_err(io_err)?;
            dst.flush().map_err(io_err)?;
            Ok((out, len))
        })();
        let _ = std::fs::remove_file(&temp);
        result
    } else {
        let path = Path::new(location);
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() && !parent.exists() {
                std::fs::create_dir_all(parent).map_err(io_err)?;
            }
        }
        let mut f = File::create(path).map_err(|e| CmdError::new("io", format!("Could not create the file: {e}")))?;
        match fill(&mut f) {
            Ok(out) => {
                f.flush().map_err(io_err)?;
                f.sync_all().map_err(io_err)?;
                let len = f.metadata().map(|m| m.len()).unwrap_or(0);
                Ok((out, len))
            }
            Err(e) => {
                drop(f);
                let _ = std::fs::remove_file(path);
                Err(e)
            }
        }
    }
}

/// A readable, seekable file. On Android the content is copied to a private temp file
/// that is removed when this value is dropped.
pub struct OpenedFile {
    file: File,
    temp: Option<PathBuf>,
}

impl Read for OpenedFile {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        self.file.read(buf)
    }
}

impl Seek for OpenedFile {
    fn seek(&mut self, pos: SeekFrom) -> std::io::Result<u64> {
        self.file.seek(pos)
    }
}

impl Drop for OpenedFile {
    fn drop(&mut self) {
        if let Some(p) = &self.temp {
            let _ = std::fs::remove_file(p);
        }
    }
}

pub fn open_seekable(app: Option<&tauri::AppHandle>, location: &str) -> Result<OpenedFile, CmdError> {
    let location = location.trim();
    if location.is_empty() {
        return Err(CmdError::input("No file was selected."));
    }
    if is_android_uri(location) {
        let app = app.ok_or_else(|| plugin_err("Could not open the file", "file access is not available"))?;
        let uri = fs_uri(location)?;
        let fs = app.android_fs();
        let mut src = fs
            .open_file_readable(&uri)
            .map_err(|e| plugin_err("Could not read the selected file", e))?;
        let cache = app
            .path()
            .app_cache_dir()
            .map_err(|e| plugin_err("Could not open the app cache", e))?;
        std::fs::create_dir_all(&cache).map_err(io_err)?;
        let temp = cache.join(temp_name("in"));
        let copy_result = (|| -> std::io::Result<()> {
            let mut out = File::create(&temp)?;
            std::io::copy(&mut src, &mut out)?;
            out.flush()?;
            out.sync_all()?;
            Ok(())
        })();
        if let Err(e) = copy_result {
            let _ = std::fs::remove_file(&temp);
            return Err(io_err(e));
        }
        let file = File::open(&temp).map_err(|e| {
            let _ = std::fs::remove_file(&temp);
            io_err(e)
        })?;
        Ok(OpenedFile { file, temp: Some(temp) })
    } else {
        let file = File::open(location).map_err(|e| CmdError::new("io", format!("Could not open the file: {e}")))?;
        Ok(OpenedFile { file, temp: None })
    }
}

fn file_name_of(path: &Path) -> Result<String, CmdError> {
    path.file_name()
        .and_then(|n| n.to_str())
        .filter(|n| !n.is_empty())
        .map(str::to_owned)
        .ok_or_else(|| CmdError::input(format!("Cannot use {}: it has no file name.", path.display())))
}

fn collect_dir(path: &Path, name: String, out: &mut Vec<Input>, depth: usize) -> Result<(), CmdError> {
    if depth > MAX_DIR_DEPTH {
        return Err(CmdError::input("The folder is nested too deeply."));
    }
    let meta = std::fs::symlink_metadata(path).map_err(|e| CmdError::new("io", format!("Could not read {}: {e}", path.display())))?;
    if meta.file_type().is_symlink() {
        return Err(CmdError::input(format!("Symbolic links are not allowed: {}", path.display())));
    }
    if meta.is_file() {
        out.push(Input::file(name, path.to_path_buf()));
    } else if meta.is_dir() {
        let mut entries: Vec<_> = std::fs::read_dir(path)
            .map_err(|e| CmdError::new("io", format!("Could not read {}: {e}", path.display())))?
            .collect::<Result<Vec<_>, _>>()
            .map_err(io_err)?;
        entries.sort_by_key(|e| e.file_name());
        for entry in entries {
            let child = entry
                .file_name()
                .into_string()
                .map_err(|_| CmdError::input("A file name is not valid UTF-8."))?;
            collect_dir(&entry.path(), format!("{name}/{child}"), out, depth + 1)?;
            if out.len() > MAX_INPUTS {
                return Err(CmdError::input("Too many files: the limit is 100000."));
            }
        }
    } else {
        return Err(CmdError::input(format!("{} is a link or special file.", path.display())));
    }
    Ok(())
}

fn collect_android_dir(
    app: &tauri::AppHandle,
    uri: &FsUri,
    name: &str,
    out: &mut Vec<Input>,
    depth: usize,
) -> Result<(), CmdError> {
    if depth > MAX_DIR_DEPTH {
        return Err(CmdError::input("The folder is nested too deeply."));
    }
    let fs = app.android_fs();
    let entries = fs
        .read_dir(uri)
        .map_err(|e| plugin_err("Could not read the selected folder", e))?;
    for entry in entries {
        match entry {
            Entry::File { uri, name: child, .. } => {
                let file = fs
                    .open_file_readable(&uri)
                    .map_err(|e| plugin_err(&format!("Could not open {child}"), e))?;
                out.push(Input::reader(format!("{name}/{child}"), file));
            }
            Entry::Dir { uri, name: child, .. } => {
                collect_android_dir(app, &uri, &format!("{name}/{child}"), out, depth + 1)?;
            }
        }
        if out.len() > MAX_INPUTS {
            return Err(CmdError::input("Too many files: the limit is 100000."));
        }
    }
    Ok(())
}

/// Turn picked files and folders into proofcore inputs. Symbolic links are refused.
pub fn collect_inputs(
    app: Option<&tauri::AppHandle>,
    files: &[String],
    folders: &[String],
) -> Result<Vec<Input>, CmdError> {
    let mut inputs: Vec<Input> = Vec::new();
    for raw in files {
        let loc = raw.trim();
        if loc.is_empty() {
            continue;
        }
        if is_android_uri(loc) {
            let app = app.ok_or_else(|| plugin_err("Could not open the file", "file access is not available"))?;
            let uri = fs_uri(loc)?;
            let fs = app.android_fs();
            let name = fs.get_name(&uri).map_err(|e| plugin_err("Could not read the selected file name", e))?;
            let file = fs
                .open_file_readable(&uri)
                .map_err(|e| plugin_err(&format!("Could not open {name}"), e))?;
            inputs.push(Input::reader(name, file));
        } else {
            let path = PathBuf::from(loc);
            let meta = std::fs::symlink_metadata(&path)
                .map_err(|e| CmdError::new("io", format!("Could not open {}: {e}", path.display())))?;
            if meta.file_type().is_symlink() {
                return Err(CmdError::input(format!("Symbolic links are not allowed: {}", path.display())));
            }
            if !meta.is_file() {
                return Err(CmdError::input(format!("{} is not a regular file.", path.display())));
            }
            let name = file_name_of(&path)?;
            inputs.push(Input::file(name, path));
        }
        if inputs.len() > MAX_INPUTS {
            return Err(CmdError::input("Too many files: the limit is 100000."));
        }
    }
    for raw in folders {
        let loc = raw.trim();
        if loc.is_empty() {
            continue;
        }
        if is_android_uri(loc) {
            let app = app.ok_or_else(|| plugin_err("Could not open the folder", "file access is not available"))?;
            let uri = fs_uri(loc)?;
            let name = app
                .android_fs()
                .get_name(&uri)
                .map_err(|e| plugin_err("Could not read the selected folder name", e))?;
            collect_android_dir(app, &uri, &name, &mut inputs, 0)?;
        } else {
            let path = PathBuf::from(loc);
            let meta = std::fs::symlink_metadata(&path)
                .map_err(|e| CmdError::new("io", format!("Could not open {}: {e}", path.display())))?;
            if meta.file_type().is_symlink() {
                return Err(CmdError::input(format!("Symbolic links are not allowed: {}", path.display())));
            }
            if !meta.is_dir() {
                return Err(CmdError::input(format!("{} is not a folder.", path.display())));
            }
            let name = file_name_of(&path)?;
            collect_dir(&path, name, &mut inputs, 0)?;
        }
    }
    Ok(inputs)
}

fn picked(uri: FsUri, name: String) -> Result<Picked, CmdError> {
    let location = uri
        .to_json_string()
        .map_err(|e| CmdError::internal(format!("Could not encode the file reference: {e}")))?;
    Ok(Picked { location, name })
}

fn android_only() -> Result<(), CmdError> {
    if cfg!(target_os = "android") {
        Ok(())
    } else {
        Err(CmdError::new("unsupported", "This picker is only used on Android."))
    }
}

pub async fn pick_files_android<R: tauri::Runtime>(app: &tauri::AppHandle<R>) -> Result<Vec<Picked>, CmdError> {
    android_only()?;
    let fs = app.android_fs_async();
    let uris = fs
        .picker()
        .pick_files(None, &["*/*"], false)
        .await
        .map_err(|e| plugin_err("The file picker failed", e))?;
    let mut out = Vec::new();
    for uri in uris {
        let name = fs.get_name(&uri).await.unwrap_or_else(|_| "file".to_string());
        out.push(picked(uri, name)?);
    }
    Ok(out)
}

pub async fn pick_folder_android<R: tauri::Runtime>(app: &tauri::AppHandle<R>) -> Result<Option<Picked>, CmdError> {
    android_only()?;
    let fs = app.android_fs_async();
    let uri = fs
        .picker()
        .pick_dir(None, false)
        .await
        .map_err(|e| plugin_err("The folder picker failed", e))?;
    match uri {
        Some(uri) => {
            let name = fs.get_name(&uri).await.unwrap_or_else(|_| "folder".to_string());
            Ok(Some(picked(uri, name)?))
        }
        None => Ok(None),
    }
}

pub async fn pick_open_file_android<R: tauri::Runtime>(app: &tauri::AppHandle<R>) -> Result<Option<Picked>, CmdError> {
    android_only()?;
    let fs = app.android_fs_async();
    let uri = fs
        .picker()
        .pick_file(None, &["*/*"], false)
        .await
        .map_err(|e| plugin_err("The file picker failed", e))?;
    match uri {
        Some(uri) => {
            let name = fs.get_name(&uri).await.unwrap_or_else(|_| "file".to_string());
            Ok(Some(picked(uri, name)?))
        }
        None => Ok(None),
    }
}

pub async fn pick_save_android<R: tauri::Runtime>(
    app: &tauri::AppHandle<R>,
    suggested_name: &str,
    mime: Option<&str>,
) -> Result<Option<String>, CmdError> {
    android_only()?;
    let fs = app.android_fs_async();
    let uri = fs
        .picker()
        .save_file(None, suggested_name, mime, false)
        .await
        .map_err(|e| plugin_err("The save dialog failed", e))?;
    match uri {
        Some(uri) => Ok(Some(
            uri.to_json_string()
                .map_err(|e| CmdError::internal(format!("Could not encode the file reference: {e}")))?,
        )),
        None => Ok(None),
    }
}
