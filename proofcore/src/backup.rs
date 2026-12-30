//! Encrypted backup, readable with the recovery words only. Layout inside the sealed
//! stream: repeated `u16 name_len, name, (u32 len, bytes)*, u32 0`, then `u16 0`.
//! Device keys are never included: a restored vault enrols a fresh device.
use crate::cbor::{self, bytes, Value};
use crate::crypto::{DeviceSigner, PublicKeys};
use crate::error::{bad, Error, Result};
use crate::model::Signed;
use crate::seal::{OpenReader, SealWriter};
use crate::vault::{id_from_hex, identity, projects_from, projects_value, Draft, Vault};
use std::collections::HashSet;
use std::io::{Read, Write};
use std::path::Path;

const MAGIC: &[u8; 5] = b"PSBK1";
const KINDS: [&str; 5] = ["certs", "records", "manifests", "docs", "proofs"];
const MAX_OBJECT: u64 = 128 * 1024 * 1024;

fn entry<W: Write>(w: &mut W, name: &str, data: &mut dyn Read) -> Result<()> {
    w.write_all(&(name.len() as u16).to_be_bytes())?;
    w.write_all(name.as_bytes())?;
    let mut buf = vec![0u8; 64 * 1024];
    loop {
        let n = crate::seal::read_full(data, &mut buf)?;
        w.write_all(&(n as u32).to_be_bytes())?;
        if n == 0 {
            return Ok(());
        }
        w.write_all(&buf[..n])?;
    }
}

/// Write everything that can still be read. The returned list describes what could not be:
/// when it is not empty, the backup is incomplete.
pub fn create(vault: &Vault, out: impl Write) -> Result<Vec<String>> {
    let mut missing = vault.check(false)?;
    let mut out = out;
    out.write_all(MAGIC)?;
    let mut w = SealWriter::new(vault.backup_key(), "backup", out)?;
    let m = vault.master();
    let id = cbor::encode(&Value::A(vec![bytes(&m.p256), bytes(&m.mldsa)]));
    entry(&mut w, "identity", &mut &id[..])?;
    entry(&mut w, "projects", &mut &cbor::encode(&projects_value(vault.projects_raw()))[..])?;
    let headers = vault.headers_text().unwrap_or_default();
    entry(&mut w, "headers", &mut headers.as_bytes())?;
    // Each file once, however many versions hold it.
    let mut seen = HashSet::new();
    for head in vault.ids("records")? {
        for f in vault.manifest(&head).unwrap_or_default() {
            if !seen.insert(f.sha256) {
                continue;
            }
            // Checked in full first: a half-written entry would spoil the whole backup.
            if vault.blob_is_intact(&f.sha256) {
                entry(&mut w, &format!("blobs/{}", hex::encode(f.sha256)), &mut vault.open_blob(&f.sha256)?)?;
            } else {
                missing.push(format!("the stored copy of {:?} is damaged or missing", f.path));
            }
        }
    }
    for kind in KINDS {
        for id in vault.ids(kind)? {
            if let Ok(data) = vault.object(kind, &id) {
                entry(&mut w, &format!("{kind}/{}", hex::encode(id)), &mut &data[..])?;
            }
        }
    }
    w.write_all(&0u16.to_be_bytes())?;
    w.finish()?.flush()?;
    Ok(missing)
}

/// Reads one entry's chunks as a stream.
struct Chunks<'a, R: Read> {
    r: &'a mut R,
    left: usize,
    done: bool,
}

impl<R: Read> Read for Chunks<'_, R> {
    fn read(&mut self, out: &mut [u8]) -> std::io::Result<usize> {
        if self.left == 0 && !self.done {
            let mut n = [0u8; 4];
            self.r.read_exact(&mut n)?;
            self.left = u32::from_be_bytes(n) as usize;
            self.done = self.left == 0;
        }
        if self.done {
            return Ok(0);
        }
        let want = out.len().min(self.left);
        let n = self.r.read(&mut out[..want])?;
        if n == 0 && want > 0 {
            return Err(std::io::ErrorKind::UnexpectedEof.into());
        }
        self.left -= n;
        Ok(n)
    }
}

/// Restore into a new or empty folder. The vault appears only when everything is in place;
/// an interrupted or failed restore can simply be run again.
pub fn restore(input: impl Read, words: &str, dir: &Path, passphrase: &str) -> Result<Vault> {
    let (master, backup_key) = identity(words)?;
    let mut input = input;
    let mut magic = [0u8; 5];
    input.read_exact(&mut magic)?;
    if &magic != MAGIC {
        return Err(bad("not a backup file"));
    }
    let mut r = OpenReader::new(&backup_key, "backup", input)?;
    let mut draft = None;
    match fill(&mut r, &mut draft, &master.public(), words, dir, passphrase) {
        Ok(()) => draft.ok_or_else(|| bad("empty backup"))?.publish(),
        Err(e) => {
            if let Some(d) = draft {
                d.discard();
            }
            Err(e)
        }
    }
}

fn fill<R: Read>(
    r: &mut OpenReader<R>,
    draft: &mut Option<Draft>,
    owner: &PublicKeys,
    words: &str,
    dir: &Path,
    passphrase: &str,
) -> Result<()> {
    loop {
        let mut n = [0u8; 2];
        r.read_exact(&mut n)?;
        let n = u16::from_be_bytes(n) as usize;
        if n == 0 {
            break;
        }
        if n > 80 {
            return Err(bad("backup entry name"));
        }
        let mut name = vec![0u8; n];
        r.read_exact(&mut name)?;
        let name = String::from_utf8(name).map_err(|_| bad("backup entry name"))?;
        let mut data = Chunks { r, left: 0, done: false };
        if name == "identity" {
            let mut b = Vec::new();
            data.take(8192).read_to_end(&mut b)?;
            let v = cbor::decode(&b)?;
            let f = v.fields(2)?;
            let stored = PublicKeys { p256: f[0].b()?.to_vec(), mldsa: f[1].b()?.to_vec() };
            if stored != *owner || draft.is_some() {
                return Err(Error::Crypto("backup identity does not match the recovery words".into()));
            }
            // Nothing touched the disk before the backup proved to belong to these words.
            *draft = Some(Draft::new(dir, passphrase, words)?);
            continue;
        }
        let v = &mut draft.as_mut().ok_or_else(|| bad("backup order"))?.vault;
        if let Some(h) = name.strip_prefix("blobs/") {
            let expected = id_from_hex(h)?;
            if v.store_blob(&mut data)?.1 != expected {
                return Err(Error::Crypto("backup file content is damaged".into()));
            }
            continue;
        }
        let mut b = Vec::new();
        (&mut data).take(MAX_OBJECT).read_to_end(&mut b)?;
        if data.read(&mut [0u8; 1])? != 0 {
            return Err(bad("backup object too large"));
        }
        match name.split_once('/') {
            None if name == "projects" => v.set_projects(projects_from(&cbor::decode(&b)?)?)?,
            None if name == "headers" => {
                if !b.is_empty() {
                    v.put("headers", &b)?;
                }
            }
            Some((kind, id)) if KINDS.contains(&kind) => {
                let id = id_from_hex(id)?;
                if kind == "records" && Signed::decode(&b)?.id() != id {
                    return Err(Error::Crypto("backup record is damaged".into()));
                }
                v.put(&format!("{kind}/{}", hex::encode(id)), &b)?;
            }
            _ => return Err(bad("unknown backup entry")),
        }
    }
    // The stream must end exactly here, with its authenticated final chunk.
    if r.read(&mut [0u8; 1])? != 0 {
        return Err(bad("data after the end of the backup"));
    }
    Ok(())
}
