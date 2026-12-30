//! Local storage and the operations a user interface calls. Everything on disk except the
//! small unlock header is encrypted; objects are written atomically and never edited in place.
use crate::anchors::bitcoin::HeaderSource;
use crate::anchors::{decode_proofs, encode_proofs, ots, tsa, Http, Proof};
use crate::bundle::{self, Bundle, Disclosed};
use crate::cbor::{self, bytes, text, Value};
use crate::crypto::{hkdf32, random, DeviceSigner, Hash, PublicKeys, SoftwareKeys};
use crate::error::{bad, Error, Result};
use crate::files::{parent_of, sync_dir};
use crate::model::{self, DeviceCert, FileEntry, Renewal, Revocation, Signed, Version, Witness};
use crate::network::{next_state, NetworkState, POLICY};
use crate::seal::{self, OpenReader, SealWriter};
use crate::verify::{digest_stream, encode_revocation_file};
use argon2::{Algorithm, Argon2, Params, Version as ArgonVersion};
use bip39::Mnemonic;
use hmac::{Hmac, KeyInit, Mac};
use serde::Serialize;
use sha2::Sha256;
use std::collections::{BTreeSet, HashMap, HashSet};
use std::fs::{self, File};
use std::io::{Read, Seek, Write};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};
use zeroize::Zeroizing;

const ARGON_MEMORY_KIB: u32 = 64 * 1024;
const ARGON_PASSES: u32 = 3;
pub const MIN_PASSPHRASE: usize = 10;
const MAX_FILES: usize = 100_000;
/// One version must stay small enough to be exported and verified (`bundle::MAX_INDEX`).
const MAX_VERSION_INDEX: u64 = 100 * 1024 * 1024;
/// Upper estimate of one file's entry in a bundle index, without its path.
const INDEX_PER_FILE: u64 = 800;
/// A bundle holds at most this many versions of a project.
const MAX_VERSIONS: usize = 10_000;
/// Present while a vault is being created or restored.
const UNFINISHED: &str = "unfinished";
const FOLDERS: [&str; 6] = ["blobs", "certs", "docs", "manifests", "proofs", "records"];

pub fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs())
}

/// One file to register. `path` is the relative name recorded in the proof.
pub struct Input {
    pub path: String,
    source: Option<PathBuf>,
    open: Box<dyn FnOnce() -> std::io::Result<Box<dyn Read>>>,
}

impl Input {
    pub fn file(path: impl Into<String>, source: PathBuf) -> Self {
        let from = source.clone();
        let open = Box::new(move || Ok(Box::new(File::open(from)?) as Box<dyn Read>));
        Self { path: path.into(), source: Some(source), open }
    }
    pub fn reader(path: impl Into<String>, r: impl Read + 'static) -> Self {
        Self { path: path.into(), source: None, open: Box::new(move || Ok(Box::new(r) as Box<dyn Read>)) }
    }
}

#[derive(Debug, Serialize)]
pub struct DeviceInfo {
    pub id: String,
    pub created: u64,
    pub current: bool,
    pub revoked: bool,
}

#[derive(Debug, Serialize)]
pub struct VersionInfo {
    pub head: String,
    pub parents: Vec<String>,
    pub message: String,
    pub file_count: u64,
    pub device_time: u64,
    /// "local" (no proof), "pending", or "anchored" (not yet checked by `verify`).
    pub evidence: &'static str,
}

#[derive(Debug, Serialize)]
pub struct ProjectInfo {
    pub name: String,
    pub id: String,
    pub versions: Vec<VersionInfo>,
}

#[derive(Debug, Serialize)]
pub struct AnchorResult {
    pub id: String,
    pub error: Option<String>,
}

#[derive(Clone)]
struct Meta {
    master: PublicKeys,
    backup_key: Zeroizing<Hash>,
    cert: Signed,
    state: NetworkState,
    projects: Vec<([u8; 16], String)>,
}

impl Meta {
    fn encode(&self) -> Vec<u8> {
        cbor::encode(&Value::A(vec![
            text("proof/v1/meta"),
            bytes(&self.master.p256),
            bytes(&self.master.mldsa),
            bytes(self.backup_key.as_ref()),
            self.cert.to_value(),
            Value::U(self.state.code()),
            projects_value(&self.projects),
        ]))
    }
    fn decode(b: &[u8]) -> Result<Self> {
        let v = cbor::decode(b)?;
        let f = v.fields(7)?;
        Ok(Self {
            master: PublicKeys { p256: f[1].b()?.to_vec(), mldsa: f[2].b()?.to_vec() },
            backup_key: Zeroizing::new(f[3].arr()?),
            cert: Signed::from_value(&f[4])?,
            state: NetworkState::from_code(f[5].u()?),
            projects: projects_from(&f[6])?,
        })
    }
}

pub(crate) fn projects_value(p: &[([u8; 16], String)]) -> Value {
    Value::A(p.iter().map(|(i, n)| Value::A(vec![bytes(i), text(n)])).collect())
}
pub(crate) fn projects_from(v: &Value) -> Result<Vec<([u8; 16], String)>> {
    v.a()?
        .iter()
        .map(|x| {
            let x = x.fields(2)?;
            Ok((x[0].arr()?, x[1].t()?.to_owned()))
        })
        .collect()
}

pub(crate) fn id_from_hex(s: &str) -> Result<Hash> {
    let v = hex::decode(s).map_err(|_| Error::Input("not a hex id".into()))?;
    v.try_into().map_err(|_| Error::Input("an id has 64 hex characters".into()))
}

fn derive_kek(passphrase: &str, salt: &[u8], memory: u32, passes: u32) -> Result<Zeroizing<Hash>> {
    let params = Params::new(memory, passes, 1, Some(32)).map_err(|_| bad("KDF parameters"))?;
    let mut out = Zeroizing::new([0u8; 32]);
    Argon2::new(Algorithm::Argon2id, ArgonVersion::V0x13, params)
        .hash_password_into(passphrase.as_bytes(), salt, out.as_mut())
        .map_err(|_| Error::Crypto("key derivation".into()))?;
    Ok(out)
}

/// Recovery words -> master keys and backup key.
pub(crate) fn identity(words: &str) -> Result<(SoftwareKeys, Zeroizing<Hash>)> {
    let m = Mnemonic::parse(words.trim()).map_err(|_| Error::Input("invalid recovery words".into()))?;
    let entropy = Zeroizing::new(m.to_entropy());
    let entropy: &Hash = entropy.as_slice().try_into().map_err(|_| Error::Input("24 words are required".into()))?;
    Ok((SoftwareKeys::master(entropy)?, hkdf32(b"proof/v1", entropy, b"backup")))
}

pub fn generate_recovery_words() -> Result<Zeroizing<String>> {
    let entropy = Zeroizing::new(random::<32>()?);
    let m = Mnemonic::from_entropy(entropy.as_ref()).map_err(|_| Error::Crypto("mnemonic".into()))?;
    Ok(Zeroizing::new(m.to_string()))
}

pub struct Vault {
    dir: PathBuf,
    key: Zeroizing<Hash>,
    meta: Meta,
    signer: Box<dyn DeviceSigner>,
    _lock: Lock,
}

/// Held while a vault is open.
struct Lock(File);

impl Drop for Lock {
    fn drop(&mut self) {
        // Closing is not enough: a process being started holds a copy of the handle for a
        // moment, and the lock would stay with it.
        let _ = self.0.unlock();
    }
}

fn lock(dir: &Path) -> Result<Lock> {
    let f = File::options().create(true).truncate(false).write(true).open(dir.join("lock"))?;
    f.try_lock().map_err(|_| Error::Input("the vault is open in another process".into()))?;
    Ok(Lock(f))
}

/// Names this program puts in a vault folder.
fn is_vault_entry(name: &str) -> bool {
    matches!(name, "vault.cbor" | "meta" | "device" | "headers" | UNFINISHED)
        || FOLDERS.contains(&name)
        || name.starts_with(".tmp-")
}

/// A new vault may go where there is nothing, or only what an interrupted creation left.
fn check_free(dir: &Path) -> Result<()> {
    let entries = match fs::read_dir(dir) {
        Ok(e) => e,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e.into()),
    };
    if dir.join("vault.cbor").exists() {
        return Err(Error::Input("a vault already exists there".into()));
    }
    let unfinished = dir.join(UNFINISHED).exists();
    for entry in entries {
        let name = entry?.file_name();
        if !name.to_str().is_some_and(|n| n == "lock" || (unfinished && is_vault_entry(n))) {
            return Err(Error::Input("choose a new or empty folder for the vault".into()));
        }
    }
    Ok(())
}

/// Remove what an unfinished vault holds. Anything this program did not write stays.
/// The marker goes last, so an interrupted clean-up can be repeated.
fn clear_unfinished(dir: &Path) {
    let _ = fs::remove_file(dir.join("vault.cbor"));
    let Ok(entries) = fs::read_dir(dir) else { return };
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(name) = name.to_str() else { continue };
        if FOLDERS.contains(&name) {
            let _ = fs::remove_dir_all(entry.path());
        } else if name != UNFINISHED && is_vault_entry(name) {
            let _ = fs::remove_file(entry.path());
        }
    }
}

/// A vault being filled. Until `publish` it cannot be opened.
pub(crate) struct Draft {
    pub(crate) vault: Vault,
    header: Vec<u8>,
    made_dir: bool,
}

impl Draft {
    pub(crate) fn new(dir: &Path, passphrase: &str, words: &str) -> Result<Self> {
        if passphrase.chars().count() < MIN_PASSPHRASE {
            return Err(Error::Input(format!("passphrase needs at least {MIN_PASSPHRASE} characters")));
        }
        let (master, backup_key) = identity(words)?;
        let key = Zeroizing::new(random::<32>()?);
        let salt = random::<16>()?;
        let kek = derive_kek(passphrase, &salt, ARGON_MEMORY_KIB, ARGON_PASSES)?;
        let header = cbor::encode(&Value::A(vec![
            text("proof/v1/vault"),
            Value::U(1),
            Value::U(ARGON_MEMORY_KIB as u64),
            Value::U(ARGON_PASSES as u64),
            bytes(&salt),
            bytes(&seal::seal_bytes(&kek, "datakey", key.as_ref())?),
        ]));

        let device = SoftwareKeys::generate()?;
        let cert = DeviceCert { master: master.public(), device: device.public(), created: now() }.sign(&master)?;
        let (p, m) = device.secrets();
        let device_secret = Zeroizing::new(cbor::encode(&Value::A(vec![bytes(p), bytes(m)])));

        check_free(dir)?;
        let made_dir = !dir.exists();
        fs::create_dir_all(dir)?;
        let guard = lock(dir)?;
        check_free(dir)?; // again, now that nobody else can change it
        let vault = Vault {
            dir: dir.to_owned(),
            key,
            meta: Meta { master: master.public(), backup_key, cert, state: NetworkState::Normal, projects: vec![] },
            signer: Box::new(device),
            _lock: guard,
        };
        let draft = Self { vault, header, made_dir };
        match draft.fill(&device_secret) {
            Ok(()) => Ok(draft),
            Err(e) => {
                draft.discard();
                Err(e)
            }
        }
    }

    fn fill(&self, device_secret: &[u8]) -> Result<()> {
        let v = &self.vault;
        File::create(v.dir.join(UNFINISHED))?.sync_all()?;
        sync_dir(&v.dir)?;
        clear_unfinished(&v.dir);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&v.dir, fs::Permissions::from_mode(0o700))?;
        }
        for folder in FOLDERS {
            fs::create_dir(v.dir.join(folder))?;
        }
        v.put("device", device_secret)?;
        v.save_cert(&v.meta.cert)?;
        v.put("meta", &v.meta.encode())?;
        // The folder's own name; not every parent can be opened, so this is best effort.
        let _ = sync_dir(parent_of(&v.dir));
        Ok(())
    }

    /// Mark the vault complete. This is the last write of a creation or a restore.
    pub(crate) fn publish(self) -> Result<Vault> {
        if let Err(e) = self.vault.write_atomic("vault.cbor", |f| Ok(f.write_all(&self.header)?)) {
            self.discard();
            return Err(e);
        }
        let _ = fs::remove_file(self.vault.dir.join(UNFINISHED));
        Ok(self.vault)
    }

    /// Give up: remove what was written here, and the folder if we made it.
    pub(crate) fn discard(self) {
        let dir = self.vault.dir.clone();
        clear_unfinished(&dir);
        let _ = fs::remove_file(dir.join(UNFINISHED));
        if self.made_dir {
            let _ = fs::remove_file(dir.join("lock"));
            drop(self);
            let _ = fs::remove_dir(dir); // fails, harmlessly, if someone else's files are in it
        }
    }
}

impl Vault {
    /// New identity. The returned words are shown once and never stored.
    /// `dir` must be new or empty.
    pub fn create(dir: &Path, passphrase: &str) -> Result<(Self, Zeroizing<String>)> {
        let words = generate_recovery_words()?;
        let v = Draft::new(dir, passphrase, &words)?.publish()?;
        Ok((v, words))
    }

    pub fn open(dir: &Path, passphrase: &str) -> Result<Self> {
        let header = fs::read(dir.join("vault.cbor")).map_err(|_| Error::NotFound("no vault there".into()))?;
        let header = cbor::decode(&header)?;
        let f = header.fields(6)?;
        if f[0].t()? != "proof/v1/vault" || f[1].u()? != 1 {
            return Err(bad("unknown vault version; update the software"));
        }
        let (memory, passes) = (f[2].u()?, f[3].u()?);
        if !(19 * 1024..=1024 * 1024).contains(&memory) || !(2..=16).contains(&passes) {
            return Err(bad("unreasonable KDF parameters"));
        }
        let guard = lock(dir)?;
        let kek = derive_kek(passphrase, f[4].b()?, memory as u32, passes as u32)?;
        let key_bytes = seal::open_bytes(&kek, "datakey", f[5].b()?)?;
        let key: Zeroizing<Hash> = Zeroizing::new(key_bytes.as_slice().try_into().map_err(|_| Error::Unlock)?);

        let read = |name: &str| -> Result<Zeroizing<Vec<u8>>> { seal::open_bytes(&key, name, &fs::read(dir.join(name))?) };
        let meta = Meta::decode(&read("meta")?)?;
        let secret = read("device")?;
        let secret = cbor::decode(&secret)?;
        let s = secret.fields(2)?;
        let device = SoftwareKeys::from_secrets(&s[0].arr()?, &s[1].arr()?)?;
        let v = Self { dir: dir.to_owned(), key, meta, signer: Box::new(device), _lock: guard };
        let (_, cert) = DeviceCert::open(&v.meta.cert)?;
        if cert.device != v.signer.public() || cert.master != v.meta.master {
            return Err(Error::Crypto("device key and certificate disagree".into()));
        }
        // We hold the lock, so temporary files are leftovers of an interrupted run.
        let _ = fs::remove_file(v.dir.join(UNFINISHED));
        for folder in std::iter::once("").chain(FOLDERS) {
            for entry in fs::read_dir(v.dir.join(folder)).into_iter().flatten().flatten() {
                if entry.file_name().to_str().is_some_and(|n| n.starts_with(".tmp-") || n.starts_with(".in-")) {
                    let _ = fs::remove_file(entry.path());
                }
            }
        }
        // The current certificate is also held in `meta`: repair its copy if needed.
        if v.cert(&DeviceCert::open(&v.meta.cert)?.0).is_err() {
            let _ = v.save_cert(&v.meta.cert);
        }
        Ok(v)
    }

    /// Replace the software device key, e.g. with a hardware keystore implementation.
    /// The recovery words are needed only the first time, to certify that key.
    /// Call again after each `open`.
    pub fn use_external_signer(&mut self, signer: Box<dyn DeviceSigner>, words: Option<&str>) -> Result<()> {
        let public = signer.public();
        let mut known = None;
        for id in self.ids("certs")? {
            if let Ok((signed, cert)) = self.cert(&id)
                && cert.device == public
            {
                known = Some(signed);
            }
        }
        let cert = match known {
            Some(c) => c,
            None => {
                let words = words.ok_or_else(|| Error::Input("recovery words are needed to certify a new key".into()))?;
                let (master, _) = identity(words)?;
                let c = DeviceCert { master: self.meta.master.clone(), device: public, created: now() }.sign(&master)?;
                self.save_cert(&c)?;
                c
            }
        };
        self.meta.cert = cert;
        self.signer = signer;
        Ok(())
    }

    /// Every device ever certified for this identity; needed to revoke a lost one.
    pub fn devices(&self) -> Result<Vec<DeviceInfo>> {
        let mut revoked = HashSet::new();
        for (_, kind, data) in self.docs()? {
            if kind == "revoke" {
                revoked.insert(Revocation::open(&Signed::decode(&data)?)?.cert_id);
            }
        }
        let current = DeviceCert::open(&self.meta.cert)?.0;
        let mut out = Vec::new();
        for id in self.ids("certs")? {
            let Ok((_, cert)) = self.cert(&id) else { continue };
            out.push(DeviceInfo {
                id: hex::encode(id),
                created: cert.created,
                current: id == current,
                revoked: revoked.contains(&id),
            });
        }
        out.sort_by(|a, b| (a.created, &a.id).cmp(&(b.created, &b.id)));
        Ok(out)
    }

    pub fn fingerprint(&self) -> String {
        hex::encode(self.meta.master.fingerprint())
    }
    pub fn device_cert_id(&self) -> Result<String> {
        Ok(hex::encode(DeviceCert::open(&self.meta.cert)?.0))
    }
    pub fn network_state(&self) -> NetworkState {
        self.meta.state
    }

    /// Feed the newest block time seen by each independent source.
    pub fn update_network(&mut self, block_times: &[u64], at: u64) -> Result<NetworkState> {
        let state = next_state(self.meta.state, block_times, at, &POLICY);
        self.commit_meta(|m| m.state = state)?;
        Ok(state)
    }

    // ---- storage ----

    fn write_atomic(&self, name: &str, fill: impl FnOnce(&mut File) -> Result<()>) -> Result<()> {
        let target = self.dir.join(name);
        let parent = target.parent().ok_or_else(|| bad("object name"))?;
        if !parent.is_dir() {
            fs::create_dir_all(parent)?;
            sync_dir(&self.dir)?;
        }
        let tmp = parent.join(format!(".tmp-{}", hex::encode(random::<12>()?)));
        let result = (|| {
            let mut f = File::options().write(true).create_new(true).open(&tmp)?;
            fill(&mut f)?;
            f.sync_all()?;
            fs::rename(&tmp, &target)?;
            sync_dir(parent)?;
            Ok(())
        })();
        if result.is_err() {
            let _ = fs::remove_file(&tmp);
        }
        result
    }

    pub(crate) fn put(&self, name: &str, data: &[u8]) -> Result<()> {
        let sealed = seal::seal_bytes(&self.key, name, data)?;
        self.write_atomic(name, |f| Ok(f.write_all(&sealed)?))
    }

    pub(crate) fn get(&self, name: &str) -> Result<Option<Zeroizing<Vec<u8>>>> {
        match fs::read(self.dir.join(name)) {
            Ok(d) => seal::open_bytes(&self.key, name, &d)
                .map(Some)
                .map_err(|_| Error::Crypto(format!("{name} in the vault is damaged"))),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e.into()),
        }
    }

    pub(crate) fn must(&self, name: &str) -> Result<Zeroizing<Vec<u8>>> {
        self.get(name)?.ok_or_else(|| Error::NotFound(name.into()))
    }

    /// Ids stored under `records`, `manifests`, `docs`, `certs` or `proofs`.
    pub(crate) fn ids(&self, kind: &str) -> Result<Vec<Hash>> {
        let mut out = Vec::new();
        match fs::read_dir(self.dir.join(kind)) {
            Ok(entries) => {
                for e in entries {
                    if let Some(id) = e?.file_name().to_str().and_then(|n| id_from_hex(n).ok()) {
                        out.push(id);
                    }
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(e.into()),
        }
        out.sort_unstable();
        Ok(out)
    }

    fn blob_name(&self, sha256: &Hash) -> Result<String> {
        let mut mac = Hmac::<Sha256>::new_from_slice(self.key.as_ref()).map_err(|_| bad("mac key"))?;
        mac.update(sha256);
        Ok(format!("blobs/{}", hex::encode(mac.finalize().into_bytes())))
    }

    pub(crate) fn open_blob(&self, sha256: &Hash) -> Result<OpenReader<File>> {
        let name = self.blob_name(sha256)?;
        OpenReader::new(&self.key, &name, File::open(self.dir.join(&name))?)
    }

    /// Store a stream as an immutable blob, hashing exactly the bytes that are stored.
    pub(crate) fn store_blob(&self, source: &mut dyn Read) -> Result<(u64, Hash, Hash)> {
        fs::create_dir_all(self.dir.join("blobs"))?;
        // The final name depends on the content, so encrypt under a temporary key and label.
        let tmp = self.dir.join(format!("blobs/.in-{}", hex::encode(random::<12>()?)));
        let tmp_key = Zeroizing::new(random::<32>()?);
        let result = (|| {
            let mut w = SealWriter::new(&tmp_key, "incoming", File::options().write(true).create_new(true).open(&tmp)?)?;
            let digests = digest_stream(source, Some(&mut w))?;
            w.finish()?;
            let name = self.blob_name(&digests.1)?;
            if !self.blob_is_intact(&digests.1) {
                let mut r = OpenReader::new(&tmp_key, "incoming", File::open(&tmp)?)?;
                self.write_atomic(&name, |f| {
                    let mut w = SealWriter::new(&self.key, &name, f)?;
                    std::io::copy(&mut r, &mut w)?;
                    w.finish()?;
                    Ok(())
                })?;
            }
            Ok(digests)
        })();
        let _ = fs::remove_file(&tmp);
        result
    }

    pub(crate) fn blob_is_intact(&self, sha256: &Hash) -> bool {
        let Ok(mut r) = self.open_blob(sha256) else { return false };
        matches!(digest_stream(&mut r, None), Ok((_, h, _)) if h == *sha256)
    }

    /// Change `meta` on disk first, so memory never holds what was not saved.
    fn commit_meta(&mut self, change: impl FnOnce(&mut Meta)) -> Result<()> {
        let mut next = self.meta.clone();
        change(&mut next);
        self.put("meta", &next.encode())?;
        self.meta = next;
        Ok(())
    }
    fn save_cert(&self, cert: &Signed) -> Result<()> {
        let (id, _) = DeviceCert::open(cert)?;
        self.put(&format!("certs/{}", hex::encode(id)), &cert.encode())
    }

    pub(crate) fn projects_raw(&self) -> &[([u8; 16], String)] {
        &self.meta.projects
    }
    pub(crate) fn master(&self) -> &PublicKeys {
        &self.meta.master
    }
    pub(crate) fn backup_key(&self) -> &Hash {
        &self.meta.backup_key
    }
    pub(crate) fn set_projects(&mut self, p: Vec<([u8; 16], String)>) -> Result<()> {
        self.commit_meta(|m| m.projects = p)
    }

    // Every object is checked against its own name, so a damaged one is recognised.

    fn record(&self, id: &Hash) -> Result<(Signed, Version)> {
        let name = format!("records/{}", hex::encode(id));
        let s = Signed::decode(&self.must(&name)?)?;
        if s.id() != *id {
            return Err(Error::Crypto(format!("{name} does not hold that version")));
        }
        let v = Version::parse(&s)?;
        Ok((s, v))
    }

    fn cert(&self, id: &Hash) -> Result<(Signed, DeviceCert)> {
        let name = format!("certs/{}", hex::encode(id));
        let s = Signed::decode(&self.must(&name)?)?;
        let (found, c) = DeviceCert::open(&s)?;
        if found != *id || c.master != self.meta.master {
            return Err(Error::Crypto(format!("{name} does not hold that certificate")));
        }
        Ok((s, c))
    }

    fn doc(&self, id: &Hash) -> Result<(String, Vec<u8>)> {
        let name = format!("docs/{}", hex::encode(id));
        let v = cbor::decode(&self.must(&name)?)?;
        let f = v.fields(2)?;
        let data = f[1].b()?.to_vec();
        if crate::crypto::sha256(&[&data]) != *id {
            return Err(Error::Crypto(format!("{name} does not hold that document")));
        }
        Ok((f[0].t()?.to_owned(), data))
    }

    /// The versions that can still be read; `check` names the others.
    pub(crate) fn records(&self) -> Result<HashMap<Hash, (Signed, Version)>> {
        Ok(self.ids("records")?.into_iter().filter_map(|id| Some((id, self.record(&id).ok()?))).collect())
    }

    pub(crate) fn manifest(&self, head: &Hash) -> Result<Vec<FileEntry>> {
        let b = self.must(&format!("manifests/{}", hex::encode(head)))?;
        cbor::decode(&b)?.a()?.iter().map(FileEntry::from_value).collect()
    }

    /// A stored object as it goes into a backup; an error if it is damaged.
    pub(crate) fn object(&self, kind: &str, id: &Hash) -> Result<Zeroizing<Vec<u8>>> {
        match kind {
            "records" => drop(self.record(id)?),
            "certs" => drop(self.cert(id)?),
            "docs" => drop(self.doc(id)?),
            "manifests" => drop(self.manifest(id)?),
            "proofs" => drop(self.proofs(id)?),
            _ => return Err(bad("object kind")),
        }
        self.must(&format!("{kind}/{}", hex::encode(id)))
    }

    /// Stored side documents as (id, kind, bytes); kind is "revoke", "witness" or "renew".
    fn docs(&self) -> Result<Vec<(Hash, String, Vec<u8>)>> {
        Ok(self
            .ids("docs")?
            .into_iter()
            .filter_map(|id| self.doc(&id).ok().map(|(kind, data)| (id, kind, data)))
            .collect())
    }
    fn save_doc(&self, kind: &str, data: &[u8]) -> Result<Hash> {
        let id = crate::crypto::sha256(&[data]);
        let wrapped = cbor::encode(&Value::A(vec![text(kind), bytes(data)]));
        self.put(&format!("docs/{}", hex::encode(id)), &wrapped)?;
        Ok(id)
    }

    pub fn proofs(&self, id: &Hash) -> Result<Vec<Proof>> {
        match self.get(&format!("proofs/{}", hex::encode(id)))? {
            Some(b) => decode_proofs(&b),
            None => Ok(vec![]),
        }
    }
    /// Proofs to add to. An unreadable file is renamed, not written over.
    fn proofs_to_extend(&self, id: &Hash) -> Result<Vec<Proof>> {
        self.proofs(id).or_else(|_| {
            let path = self.dir.join(format!("proofs/{}", hex::encode(id)));
            fs::rename(&path, path.with_extension("damaged"))?;
            Ok(vec![])
        })
    }
    fn save_proofs(&self, id: &Hash, p: &[Proof]) -> Result<()> {
        self.put(&format!("proofs/{}", hex::encode(id)), &encode_proofs(p))
    }

    /// Describe everything in the vault that is damaged or missing. With `files`, every stored
    /// file is also decrypted and compared, which takes long for a large vault.
    pub fn check(&self, files: bool) -> Result<Vec<String>> {
        let mut found = Vec::new();
        if !self.meta.projects.is_empty() && !self.dir.join("records").is_dir() {
            found.push("the records folder is missing: versions were lost".to_owned());
        }
        for kind in ["records", "certs", "docs", "proofs"] {
            for id in self.ids(kind)? {
                if let Err(e) = self.object(kind, &id) {
                    found.push(format!("{kind}/{} cannot be used: {e}", hex::encode(id)));
                }
            }
        }
        if self.headers_text().is_err() {
            found.push("the archived block headers are damaged; run `upgrade` to fetch them again".to_owned());
        }
        let records = self.records()?;
        let mut ids: Vec<&Hash> = records.keys().collect();
        ids.sort_unstable();
        let mut checked = HashSet::new();
        for id in ids {
            let version = &records[id].1;
            let short = &hex::encode(id)[..16];
            for p in version.parents.iter().filter(|p| !records.contains_key(*p)) {
                found.push(format!("version {short} has lost the earlier version {}", &hex::encode(p)[..16]));
            }
            if self.cert(&version.cert_id).is_err() {
                found.push(format!("version {short} has lost the certificate of the device that signed it"));
            }
            match self.manifest(id) {
                Ok(entries) if files => {
                    for e in entries {
                        if checked.insert(e.sha256) && !self.blob_is_intact(&e.sha256) {
                            found.push(format!("the stored copy of {:?} (version {short}) is damaged or missing", e.path));
                        }
                    }
                }
                Ok(_) => {}
                Err(e) => found.push(format!("the file list of version {short} cannot be used: {e}")),
            }
        }
        Ok(found)
    }

    // ---- operations ----

    /// Record a new version of a project (created on first use). Returns the version id.
    pub fn register(&mut self, project: &str, inputs: Vec<Input>, message: &str) -> Result<String> {
        if self.meta.state == NetworkState::Suspended {
            return Err(Error::Suspended);
        }
        if project.trim().is_empty() || project.len() > 200 || message.len() > model::MAX_MESSAGE {
            return Err(Error::Input("project name or message length".into()));
        }
        if inputs.is_empty() || inputs.len() > MAX_FILES {
            return Err(Error::Input("choose between 1 and 100000 files".into()));
        }
        let mut seen = HashSet::new();
        let mut checked = Vec::new();
        let vault_dir = fs::canonicalize(&self.dir)?;
        let mut index = 0;
        for i in inputs {
            let path = model::normalize_path(&i.path)?;
            if !seen.insert(path.to_lowercase()) {
                return Err(Error::Input(format!("two files are named {path:?} (letter case is ignored)")));
            }
            if i.source.is_some_and(|s| fs::canonicalize(s).is_ok_and(|s| s.starts_with(&vault_dir))) {
                return Err(Error::Input(format!("{path:?} is part of the vault, which holds your keys")));
            }
            index += path.len() as u64 + INDEX_PER_FILE;
            checked.push((path, i.open));
        }
        if index > MAX_VERSION_INDEX {
            return Err(Error::Input("too many files, or too long names, for one version; use several projects".into()));
        }
        // A name cannot be both a file and a folder.
        for (path, _) in &checked {
            let lower = path.to_lowercase();
            if lower.match_indices('/').any(|(i, _)| seen.contains(&lower[..i])) {
                return Err(Error::Input(format!("{path:?} is inside another file's name")));
            }
        }
        let existing = self.meta.projects.iter().find(|p| p.1 == project).map(|p| p.0);
        let project_id = match existing {
            Some(id) => id,
            None => random::<16>()?,
        };
        let records = self.records()?;
        if records.values().filter(|r| r.1.project == project_id).count() >= MAX_VERSIONS {
            return Err(Error::Input(format!("a project holds at most {MAX_VERSIONS} versions; start a new one")));
        }
        let mut entries = Vec::new();
        for (path, open) in checked {
            let named = |e: std::io::Error| Error::Input(format!("cannot read {path:?}: {e}"));
            let (size, sha256, sha3) = self.store_blob(&mut open().map_err(named)?)?;
            entries.push(FileEntry { path, size, salt: random::<32>()?, sha256, sha3 });
        }
        entries.sort_by(|a, b| a.path.as_bytes().cmp(b.path.as_bytes()));
        let leaves: Vec<Hash> = entries.iter().map(FileEntry::leaf).collect();

        let used: HashSet<Hash> = records.values().flat_map(|(_, v)| v.parents.iter().copied()).collect();
        let mut parents: Vec<Hash> = records
            .iter()
            .filter(|(id, (_, v))| v.project == project_id && !used.contains(*id))
            .map(|(id, _)| *id)
            .collect();
        parents.sort_unstable();
        parents.truncate(model::MAX_PARENTS);

        let (cert_id, _) = DeviceCert::open(&self.meta.cert)?;
        let version = Version {
            project: project_id,
            parents,
            root: crate::merkle::root(&leaves),
            file_count: entries.len() as u64,
            message: message.to_owned(),
            device_time: now(),
            cert_id,
        };
        let signed = Signed::create(version.to_value(), self.signer.as_ref())?;
        let head = hex::encode(signed.id());
        let manifest = cbor::encode(&Value::A(entries.iter().map(FileEntry::to_value).collect()));
        self.put(&format!("manifests/{head}"), &manifest)?;
        if existing.is_none() {
            self.commit_meta(|m| m.projects.push((project_id, project.to_owned())))?;
        }
        // The record is the commit point.
        self.put(&format!("records/{head}"), &signed.encode())?;
        Ok(head)
    }

    fn evidence(&self, records: &HashMap<Hash, (Signed, Version)>) -> HashMap<Hash, u8> {
        let mut own: Vec<(u8, Hash)> = Vec::new();
        for id in records.keys() {
            for p in self.proofs(id).unwrap_or_default() {
                let l = match p.anchor.as_str() {
                    "ots" => {
                        let mut a = Vec::new();
                        if ots::decode_file(&p.data).and_then(|(d, t)| t.walk(&d, &mut a)).is_err() {
                            continue;
                        }
                        if a.iter().any(|(_, a)| matches!(a, ots::Attestation::Bitcoin(_))) { 2 } else { 1 }
                    }
                    "rfc3161" => 2,
                    _ => 1,
                };
                own.push((l, *id));
            }
        }
        // A proof covers the earlier versions too. Best first, so each version is set once.
        own.sort_unstable_by(|a, b| b.cmp(a));
        let mut level = HashMap::new();
        for (l, id) in own {
            let mut todo = vec![id];
            while let Some(id) = todo.pop() {
                if level.get(&id).copied().unwrap_or(0) < l {
                    level.insert(id, l);
                    todo.extend(records.get(&id).into_iter().flat_map(|r| &r.1.parents));
                }
            }
        }
        level
    }

    /// The project tree, oldest version first.
    pub fn projects(&self) -> Result<Vec<ProjectInfo>> {
        let records = self.records()?;
        let level = self.evidence(&records);
        Ok(self
            .meta
            .projects
            .iter()
            .map(|(pid, name)| {
                let mut versions: Vec<VersionInfo> = records
                    .iter()
                    .filter(|(_, (_, v))| v.project == *pid)
                    .map(|(id, (_, v))| VersionInfo {
                        head: hex::encode(id),
                        parents: v.parents.iter().map(hex::encode).collect(),
                        message: v.message.clone(),
                        file_count: v.file_count,
                        device_time: v.device_time,
                        evidence: match level.get(id) {
                            Some(2) => "anchored",
                            Some(1) => "pending",
                            _ => "local",
                        },
                    })
                    .collect();
                versions.sort_by(|a, b| (a.device_time, &a.head).cmp(&(b.device_time, &b.head)));
                ProjectInfo { name: name.clone(), id: hex::encode(pid), versions }
            })
            .collect())
    }

    /// Every document that should carry a timestamp.
    fn anchorable(&self) -> Result<Vec<Hash>> {
        let mut ids = self.ids("records")?;
        ids.extend(self.ids("docs")?);
        Ok(ids)
    }

    /// Submit documents that have no OpenTimestamps proof yet. With `again`, resubmit the
    /// others too (useful when a calendar never confirms).
    pub fn anchor(&self, http: &dyn Http, calendars: &[String], again: bool) -> Result<Vec<AnchorResult>> {
        let mut out = Vec::new();
        for id in self.anchorable()? {
            let mut proofs = self.proofs_to_extend(&id)?;
            let have = proofs.iter().filter(|p| p.anchor == "ots").count();
            if (have > 0 && !again) || have >= 16 {
                continue;
            }
            let error = match ots::submit(http, calendars, &id) {
                Ok(files) => {
                    proofs.extend(files.into_iter().map(|f| Proof::new("ots", f)));
                    self.save_proofs(&id, &proofs)?;
                    None
                }
                Err(e) => Some(e.to_string()),
            };
            out.push(AnchorResult { id: hex::encode(id), error });
        }
        Ok(out)
    }

    /// Fetch Bitcoin paths for pending proofs and archive the block headers they rely on.
    pub fn upgrade(&self, http: &dyn Http, headers: Option<&dyn HeaderSource>, extra_calendars: &[String]) -> Result<usize> {
        let mut upgraded = 0;
        // A damaged archive is rebuilt from the proofs below.
        let mut archive = self.headers_text().unwrap_or_default();
        for id in self.anchorable()? {
            let mut proofs = self.proofs(&id).unwrap_or_default();
            let mut changed = false;
            for p in proofs.iter_mut().filter(|p| p.anchor == "ots") {
                let attestations = |file: &[u8]| {
                    let mut atts = Vec::new();
                    ots::decode_file(file).and_then(|(d, t)| t.walk(&d, &mut atts)).map(|_| atts)
                };
                // A damaged proof must not stop the others from being upgraded.
                if let Ok(Some(new)) = ots::upgrade(http, extra_calendars, &p.data) {
                    // Keep the pending proof if a calendar answers with a path no block has.
                    let contradicted = attestations(&new)?.into_iter().any(|(msg, a)| {
                        let (ots::Attestation::Bitcoin(height), Some(src)) = (a, headers) else { return false };
                        src.header(height).is_ok_and(|h| msg != h.merkle_root())
                    });
                    if !contradicted {
                        p.data = new;
                        changed = true;
                    }
                }
                for (msg, a) in attestations(&p.data).unwrap_or_default() {
                    let (ots::Attestation::Bitcoin(height), Some(src)) = (a, headers) else { continue };
                    let Ok(h) = src.header(height) else { continue };
                    let line = format!("{height} {}\n", hex::encode(h.0));
                    if msg == h.merkle_root() && h.has_valid_work() && !archive.contains(&line) {
                        archive.push_str(&line);
                    }
                }
            }
            if changed {
                self.save_proofs(&id, &proofs)?;
                upgraded += 1;
            }
        }
        if !archive.is_empty() {
            self.put("headers", archive.as_bytes())?;
        }
        Ok(upgraded)
    }

    pub(crate) fn headers_text(&self) -> Result<String> {
        Ok(match self.get("headers")? {
            Some(b) => String::from_utf8(b.to_vec()).map_err(|_| bad("headers"))?,
            None => String::new(),
        })
    }

    /// Add an RFC 3161 timestamp to a version or document.
    pub fn add_tsa(&self, http: &dyn Http, url: &str, id: &str) -> Result<()> {
        let id = id_from_hex(id)?;
        if !self.anchorable()?.contains(&id) {
            return Err(Error::NotFound("no such document".into()));
        }
        // Plain HTTP is common for this protocol; the reply is signed.
        if !(url.starts_with("https://") || url.starts_with("http://")) {
            return Err(Error::Input("timestamp authority URL".into()));
        }
        let nonce = tsa::fresh_nonce()?;
        let reply = http.request(url, Some(("application/timestamp-query", &tsa::request(&id, nonce))))?;
        if reply.len() > 64 * 1024 || tsa::inspect(&reply, &id)?.1 != Some(nonce) {
            return Err(Error::Crypto("timestamp reply is too large or has the wrong nonce".into()));
        }
        // Refuse a damaged signature now; which authority to trust is the verifier's choice.
        tsa::verify(&reply, &id, &[])?;
        let mut proofs = self.proofs_to_extend(&id)?;
        proofs.push(Proof::new("rfc3161", reply));
        self.save_proofs(&id, &proofs)
    }

    /// Revoke a device certificate. Send the returned file to anyone who verifies for you.
    pub fn revoke(&self, words: &str, cert_id: &str) -> Result<Vec<u8>> {
        let (master, _) = identity(words)?;
        let cert_id = id_from_hex(cert_id)?;
        let s = Revocation { master: self.meta.master.clone(), cert_id, created: now() }.sign(&master)?;
        self.save_doc("revoke", &s.encode())?;
        Ok(encode_revocation_file(&s, &[]))
    }

    /// The revocation file including whatever timestamps it has by now.
    pub fn revocation_files(&self) -> Result<Vec<Vec<u8>>> {
        self.docs()?
            .into_iter()
            .filter(|d| d.1 == "revoke")
            .map(|(id, _, b)| Ok(encode_revocation_file(&Signed::decode(&b)?, &self.proofs(&id).unwrap_or_default())))
            .collect()
    }

    /// Co-sign somebody's version id (after you have checked their bundle).
    pub fn witness(&self, head: &str) -> Result<Vec<u8>> {
        let w = Witness::create(id_from_hex(head)?, self.meta.cert.clone(), self.signer.as_ref(), now())?;
        Ok(w.encode())
    }

    /// Attach a co-signature received for one of your versions.
    pub fn add_witness(&self, data: &[u8]) -> Result<String> {
        let (w, identity) = Witness::open(&cbor::decode(data)?)?;
        if !self.ids("records")?.contains(&w.head) {
            return Err(Error::NotFound("the witnessed version is not in this vault".into()));
        }
        self.save_doc("witness", &w.encode())?;
        Ok(hex::encode(identity))
    }

    /// Commit to a version and all evidence it has now, so it can be timestamped again.
    pub fn renew(&self, head: &str) -> Result<String> {
        let head = id_from_hex(head)?;
        if !self.ids("records")?.contains(&head) {
            return Err(Error::NotFound("no such version".into()));
        }
        let proof_hashes = self.proofs(&head)?.iter().map(|p| crate::crypto::sha256(&[&p.data])).collect();
        let r = Renewal { head, proof_hashes, created: now() };
        Ok(hex::encode(self.save_doc("renew", &r.encode())?))
    }

    /// Write a proof bundle. `only` limits which files are disclosed.
    pub fn export<W: Write + Seek>(&self, head: &str, only: Option<&[String]>, out: W) -> Result<()> {
        let target = id_from_hex(head)?;
        let records = self.records()?;
        let Some(project) = records.get(&target).map(|r| r.1.project) else {
            // A version that is there but unreadable is named as such.
            return Err(match self.record(&target) {
                Err(e) if self.dir.join("records").join(head).exists() => e,
                _ => Error::NotFound("no such version".into()),
            });
        };
        let entries = self.manifest(&target)?;
        let leaves: Vec<Hash> = entries.iter().map(FileEntry::leaf).collect();
        let wanted: Option<HashSet<&str>> = only.map(|o| o.iter().map(String::as_str).collect());
        if let Some(wanted) = &wanted {
            let have: HashSet<&str> = entries.iter().map(|e| e.path.as_str()).collect();
            if let Some(w) = wanted.iter().find(|w| !have.contains(*w)) {
                return Err(Error::NotFound(format!("no file {w:?} in this version")));
            }
        }
        let chosen: Vec<usize> = (0..entries.len())
            .filter(|&i| wanted.as_ref().is_none_or(|w| w.contains(entries[i].path.as_str())))
            .collect();
        let files: Vec<Disclosed> = chosen
            .iter()
            .zip(crate::merkle::paths(&leaves, &chosen))
            .map(|(&i, path)| Disclosed { entry: entries[i].clone(), index: i as u64, path })
            .collect();

        // The target, its ancestors (the version chain) and its descendants (their timestamps
        // cover it). Unrelated branches and their messages stay private.
        let mut ancestors = HashSet::new();
        let mut todo = vec![target];
        while let Some(id) = todo.pop() {
            for p in &records[&id].1.parents {
                if !records.contains_key(p) {
                    let p = &hex::encode(p)[..16];
                    return Err(Error::Crypto(format!("the earlier version {p} is damaged or missing")));
                }
                if ancestors.insert(*p) {
                    todo.push(*p);
                }
            }
        }
        let mut children: HashMap<Hash, Vec<Hash>> = HashMap::new();
        for (id, (_, v)) in records.iter().filter(|r| r.1.1.project == project) {
            for p in &v.parents {
                children.entry(*p).or_default().push(*id);
            }
        }
        let mut later = HashSet::new();
        let mut todo = vec![target];
        while let Some(id) = todo.pop() {
            for c in children.get(&id).into_iter().flatten() {
                // A later version that cannot be verified any more is left out.
                if self.cert(&records[c].1.cert_id).is_ok() && later.insert(*c) {
                    todo.push(*c);
                }
            }
        }
        let mine: BTreeSet<Hash> = [target].into_iter().chain(ancestors.iter().copied()).chain(later).collect();
        let signers: BTreeSet<Hash> = mine.iter().map(|id| records[id].1.cert_id).collect();
        let certs = signers.iter().map(|id| Ok(self.cert(id)?.0)).collect::<Result<_>>()?;
        let mut b = Bundle {
            target,
            certs,
            records: Vec::new(),
            files,
            revocations: Vec::new(),
            witnesses: Vec::new(),
            renewals: Vec::new(),
            proofs: Vec::new(),
        };
        let mut documents = Vec::new();
        for id in &mine {
            let s = &records[id].0;
            b.records.push(s.clone());
            documents.push((*id, s.encode()));
        }
        for (id, kind, data) in self.docs()? {
            match kind.as_str() {
                "revoke" => b.revocations.push(Signed::decode(&data)?),
                "witness" => {
                    let v = cbor::decode(&data)?;
                    if !mine.contains(&Witness::open(&v)?.0.head) {
                        continue;
                    }
                    b.witnesses.push(v);
                }
                "renew" => {
                    if !mine.contains(&Renewal::decode(&data)?.head) {
                        continue;
                    }
                    b.renewals.push(data.clone());
                }
                _ => continue,
            }
            documents.push((id, data));
        }
        for (id, _) in &documents {
            for p in self.proofs(id).unwrap_or_default() {
                b.proofs.push((*id, p));
            }
        }
        if b.encode().len() as u64 > bundle::MAX_INDEX {
            // The target's date does not depend on the timestamps of earlier versions.
            b.proofs.retain(|(id, _)| !ancestors.contains(id));
            b.renewals.retain(|r| Renewal::decode(r).is_ok_and(|d| !ancestors.contains(&d.head)));
            if b.encode().len() as u64 > bundle::MAX_INDEX {
                return Err(Error::Input("this version's history is too large for one bundle".into()));
            }
        }
        let shas: Vec<Hash> = b.files.iter().map(|f| f.entry.sha256).collect();
        let headers = self.headers_text().unwrap_or_default();
        bundle::write(out, &b, &documents, &headers, |i| Ok(Box::new(self.open_blob(&shas[i])?)))
    }
}
