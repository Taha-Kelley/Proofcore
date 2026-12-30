//! Signed documents. Every document starts with a type string (domain separation).
use crate::cbor::{self, bytes, text, Value};
use crate::crypto::{sha256, DeviceSigner, Hash, HybridSig, PublicKeys, MLDSA_SIG, P256_SIG};
use crate::error::{bad, Error, Result};
use crate::merkle;
use unicode_normalization::UnicodeNormalization;

pub const VERSION: u64 = 1;
/// SHA-256 + SHA3-256 + ECDSA P-256 + ML-DSA-65.
pub const SUITE: u64 = 1;
pub const MAX_MESSAGE: usize = 4096;
pub const MAX_PARENTS: usize = 64;
pub const MAX_RENEWAL_PROOFS: usize = 1000;

fn header<'a>(v: &'a Value, kind: &str, n: usize) -> Result<&'a [Value]> {
    let f = v.fields(n)?;
    if f[0].t()? != kind {
        return Err(bad(format!("not a {kind} document")));
    }
    if f[1].u()? != VERSION {
        return Err(bad("unknown format version; update the software"));
    }
    Ok(f)
}

fn suite(v: &Value) -> Result<()> {
    if v.u()? != SUITE {
        return Err(bad("unknown algorithm suite; update the software"));
    }
    Ok(())
}

pub fn hashes(v: &Value) -> Result<Vec<Hash>> {
    v.a()?.iter().map(|h| h.arr::<32>()).collect()
}
pub fn hash_list(h: &[Hash]) -> Value {
    Value::A(h.iter().map(|x| bytes(x)).collect())
}

#[derive(Clone, Debug)]
pub struct Signed {
    pub body: Vec<u8>,
    pub sig: HybridSig,
}

impl Signed {
    pub fn create(body: Value, signer: &dyn DeviceSigner) -> Result<Self> {
        let body = cbor::encode(&body);
        let sig = signer.sign(&body)?;
        // Catch a faulty signer (e.g. broken hardware) before anything is stored.
        signer.public().verify(&body, &sig)?;
        Ok(Self { body, sig })
    }
    pub fn to_value(&self) -> Value {
        Value::A(vec![bytes(&self.body), bytes(&self.sig.p256), bytes(&self.sig.mldsa)])
    }
    pub fn from_value(v: &Value) -> Result<Self> {
        let f = v.fields(3)?;
        let sig = HybridSig { p256: f[1].b()?.to_vec(), mldsa: f[2].b()?.to_vec() };
        if sig.p256.len() != P256_SIG || sig.mldsa.len() != MLDSA_SIG {
            return Err(bad("signature length"));
        }
        Ok(Self { body: f[0].b()?.to_vec(), sig })
    }
    pub fn encode(&self) -> Vec<u8> {
        cbor::encode(&self.to_value())
    }
    pub fn decode(b: &[u8]) -> Result<Self> {
        Self::from_value(&cbor::decode(b)?)
    }
    /// Document id: the digest that gets timestamped.
    pub fn id(&self) -> Hash {
        sha256(&[&self.encode()])
    }
}

#[derive(Clone, Debug)]
pub struct DeviceCert {
    pub master: PublicKeys,
    pub device: PublicKeys,
    pub created: u64,
}

impl DeviceCert {
    pub fn sign(&self, master: &dyn DeviceSigner) -> Result<Signed> {
        if master.public() != self.master {
            return Err(Error::Input("these recovery words belong to another identity".into()));
        }
        Signed::create(
            Value::A(vec![
                text("proof/v1/device"),
                Value::U(VERSION),
                Value::U(SUITE),
                bytes(&self.master.p256),
                bytes(&self.master.mldsa),
                bytes(&self.device.p256),
                bytes(&self.device.mldsa),
                Value::U(self.created),
            ]),
            master,
        )
    }

    /// Returns (certificate id, certificate) after checking the master signature.
    pub fn open(s: &Signed) -> Result<(Hash, Self)> {
        let v = cbor::decode(&s.body)?;
        let f = header(&v, "proof/v1/device", 8)?;
        suite(&f[2])?;
        let c = Self {
            master: PublicKeys { p256: f[3].b()?.to_vec(), mldsa: f[4].b()?.to_vec() },
            device: PublicKeys { p256: f[5].b()?.to_vec(), mldsa: f[6].b()?.to_vec() },
            created: f[7].u()?,
        };
        c.device.check_lengths()?;
        c.master.verify(&s.body, &s.sig)?;
        // The id covers the body only, so it is stable across re-signing.
        Ok((sha256(&[&s.body]), c))
    }
}

#[derive(Clone, Debug)]
pub struct Version {
    pub project: [u8; 16],
    pub parents: Vec<Hash>,
    pub root: Hash,
    pub file_count: u64,
    pub message: String,
    pub device_time: u64,
    pub cert_id: Hash,
}

impl Version {
    pub fn to_value(&self) -> Value {
        Value::A(vec![
            text("proof/v1/version"),
            Value::U(VERSION),
            Value::U(SUITE),
            bytes(&self.project),
            hash_list(&self.parents),
            bytes(&self.root),
            Value::U(self.file_count),
            text(&self.message),
            Value::U(self.device_time),
            bytes(&self.cert_id),
        ])
    }
    /// Parses only; the caller verifies the signature with the device key named by `cert_id`.
    pub fn parse(s: &Signed) -> Result<Self> {
        let v = cbor::decode(&s.body)?;
        let f = header(&v, "proof/v1/version", 10)?;
        suite(&f[2])?;
        let r = Self {
            project: f[3].arr()?,
            parents: hashes(&f[4])?,
            root: f[5].arr()?,
            file_count: f[6].u()?,
            message: f[7].t()?.to_owned(),
            device_time: f[8].u()?,
            cert_id: f[9].arr()?,
        };
        if r.parents.len() > MAX_PARENTS || r.message.len() > MAX_MESSAGE || r.file_count == 0 {
            return Err(bad("record limits"));
        }
        Ok(r)
    }
}

#[derive(Clone, Debug)]
pub struct Revocation {
    pub master: PublicKeys,
    pub cert_id: Hash,
    pub created: u64,
}

impl Revocation {
    pub fn sign(&self, master: &dyn DeviceSigner) -> Result<Signed> {
        if master.public() != self.master {
            return Err(Error::Input("these recovery words belong to another identity".into()));
        }
        Signed::create(
            Value::A(vec![
                text("proof/v1/revoke"),
                Value::U(VERSION),
                Value::U(SUITE),
                bytes(&self.master.p256),
                bytes(&self.master.mldsa),
                bytes(&self.cert_id),
                Value::U(self.created),
            ]),
            master,
        )
    }
    pub fn open(s: &Signed) -> Result<Self> {
        let v = cbor::decode(&s.body)?;
        let f = header(&v, "proof/v1/revoke", 7)?;
        suite(&f[2])?;
        let r = Self {
            master: PublicKeys { p256: f[3].b()?.to_vec(), mldsa: f[4].b()?.to_vec() },
            cert_id: f[5].arr()?,
            created: f[6].u()?,
        };
        r.master.verify(&s.body, &s.sig)?;
        Ok(r)
    }
}

/// A co-signature by somebody else who saw a version.
pub struct Witness {
    pub head: Hash,
    pub cert: Signed,
    pub statement: Signed,
}

impl Witness {
    pub fn create(head: Hash, cert: Signed, device: &dyn DeviceSigner, now: u64) -> Result<Self> {
        let statement = Signed::create(
            Value::A(vec![
                text("proof/v1/witness"),
                Value::U(VERSION),
                Value::U(SUITE),
                bytes(&head),
                bytes(&cert.id()),
                Value::U(now),
            ]),
            device,
        )?;
        Ok(Self { head, cert, statement })
    }
    pub fn to_value(&self) -> Value {
        Value::A(vec![self.cert.to_value(), self.statement.to_value()])
    }
    pub fn encode(&self) -> Vec<u8> {
        cbor::encode(&self.to_value())
    }
    pub fn id(&self) -> Hash {
        sha256(&[&self.encode()])
    }
    /// Verifies both signatures; returns the witness and its identity fingerprint.
    pub fn open(v: &Value) -> Result<(Self, Hash)> {
        let f = v.fields(2)?;
        let cert = Signed::from_value(&f[0])?;
        let statement = Signed::from_value(&f[1])?;
        let (_, c) = DeviceCert::open(&cert)?;
        c.device.verify(&statement.body, &statement.sig)?;
        let body = cbor::decode(&statement.body)?;
        let s = header(&body, "proof/v1/witness", 6)?;
        suite(&s[2])?;
        if s[4].arr::<32>()? != cert.id() {
            return Err(Error::Crypto("witness certificate mismatch".into()));
        }
        s[5].u()?; // creation time: unused, but it must be well formed
        Ok((Self { head: s[3].arr()?, cert, statement }, c.master.fingerprint()))
    }
}

/// Re-timestamp of older evidence, anchored like any other document.
pub struct Renewal {
    pub head: Hash,
    pub proof_hashes: Vec<Hash>,
    pub created: u64,
}

impl Renewal {
    pub fn encode(&self) -> Vec<u8> {
        cbor::encode(&Value::A(vec![
            text("proof/v1/renew"),
            Value::U(VERSION),
            bytes(&self.head),
            hash_list(&self.proof_hashes),
            Value::U(self.created),
        ]))
    }
    pub fn decode(b: &[u8]) -> Result<Self> {
        let v = cbor::decode(b)?;
        let f = header(&v, "proof/v1/renew", 5)?;
        let proof_hashes = hashes(&f[3])?;
        if proof_hashes.len() > MAX_RENEWAL_PROOFS {
            return Err(bad("renewal proof list too long"));
        }
        Ok(Self { head: f[2].arr()?, proof_hashes, created: f[4].u()? })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FileEntry {
    pub path: String,
    pub size: u64,
    pub salt: Hash,
    pub sha256: Hash,
    pub sha3: Hash,
}

impl FileEntry {
    pub fn to_value(&self) -> Value {
        Value::A(vec![
            text(&self.path),
            Value::U(self.size),
            bytes(&self.salt),
            bytes(&self.sha256),
            bytes(&self.sha3),
        ])
    }
    pub fn from_value(v: &Value) -> Result<Self> {
        let f = v.fields(5)?;
        let path = f[0].t()?.to_owned();
        if normalize_path(&path)? != path {
            return Err(bad("path is not normalised"));
        }
        Ok(Self { path, size: f[1].u()?, salt: f[2].arr()?, sha256: f[3].arr()?, sha3: f[4].arr()? })
    }
    pub fn leaf(&self) -> Hash {
        merkle::leaf_hash(&cbor::encode(&self.to_value()))
    }
}

/// Relative, `/`-separated, NFC, no traversal. Safe to create under an empty directory.
pub fn normalize_path(p: &str) -> Result<String> {
    let p: String = p.nfc().collect();
    let reject = |why: &str| Err(Error::Input(format!("unsafe path ({why}): {p:?}")));
    if p.is_empty() || p.len() > 1024 {
        return reject("length");
    }
    // The second set reorders text on screen and can disguise a file's real name.
    let bidi = |c| matches!(c, '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}');
    if p.chars().any(|c| c.is_control() || bidi(c) || c == '\\' || c == ':') {
        return reject("character");
    }
    // Windows strips trailing dots/spaces and reserves device names, with or without an extension.
    let reserved = |c: &str| {
        let base = c.split('.').next().unwrap_or("").to_ascii_uppercase();
        matches!(base.as_str(), "CON" | "PRN" | "AUX" | "NUL")
            || (base.len() == 4
                && (base.starts_with("COM") || base.starts_with("LPT"))
                && matches!(base.as_bytes()[3], b'1'..=b'9'))
    };
    if p.split('/').any(|c| {
        c.is_empty() || c == "." || c == ".." || c.len() > 255 || c.ends_with('.') || c.ends_with(' ') || reserved(c)
    }) {
        return reject("component");
    }
    Ok(p)
}
