//! Authenticated streaming encryption at rest: AES-256-GCM in the STREAM construction.
//! Layout: "PSE1" || salt(32) || chunks. A fresh key is derived per object; the label
//! binds a ciphertext to its name so objects cannot be swapped.
use crate::crypto::{hkdf32, random};
use crate::error::{Error, Result};
use aead_stream::{DecryptorBE32, EncryptorBE32};
use aes_gcm::{Aes256Gcm, KeyInit};
use std::io::{Read, Write};
use zeroize::Zeroizing;

const MAGIC: &[u8; 4] = b"PSE1";
const CHUNK: usize = 64 * 1024;
const TAG: usize = 16;

/// Fill `buf` completely unless the input ends first.
pub fn read_full(r: &mut dyn Read, buf: &mut [u8]) -> std::io::Result<usize> {
    let mut n = 0;
    while n < buf.len() {
        match r.read(&mut buf[n..]) {
            Ok(0) => break,
            Ok(k) => n += k,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    Ok(n)
}

fn cipher(key: &[u8; 32], salt: &[u8], label: &str) -> Aes256Gcm {
    let k = hkdf32(salt, key, label.as_bytes());
    Aes256Gcm::new((&*k).into())
}

type Enc = EncryptorBE32<Aes256Gcm>;
type Dec = DecryptorBE32<Aes256Gcm>;

/// Encrypts everything written to it. `finish` must be called or the object is unreadable.
pub struct SealWriter<W: Write> {
    enc: Enc,
    buf: Zeroizing<Vec<u8>>,
    out: W,
}

impl<W: Write> SealWriter<W> {
    pub fn new(key: &[u8; 32], label: &str, mut out: W) -> Result<Self> {
        let salt = random::<32>()?;
        out.write_all(MAGIC)?;
        out.write_all(&salt)?;
        let enc = Enc::from_aead(cipher(key, &salt, label), &Default::default());
        Ok(Self { enc, buf: Zeroizing::new(Vec::with_capacity(2 * CHUNK)), out })
    }
    pub fn finish(mut self) -> Result<W> {
        let last = self.enc.encrypt_last(self.buf.as_slice()).map_err(|_| Error::Crypto("encryption".into()))?;
        self.out.write_all(&last)?;
        Ok(self.out)
    }
}

impl<W: Write> Write for SealWriter<W> {
    fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
        let n = data.len().min(CHUNK);
        self.buf.extend_from_slice(&data[..n]);
        // Always keep at least one byte back so that the final chunk can be flagged.
        while self.buf.len() > CHUNK {
            let c = self
                .enc
                .encrypt_next(&self.buf[..CHUNK])
                .map_err(|_| std::io::Error::other("encryption"))?;
            self.out.write_all(&c)?;
            self.buf.drain(..CHUNK);
        }
        Ok(n)
    }
    fn flush(&mut self) -> std::io::Result<()> {
        self.out.flush()
    }
}

/// Streaming decryption. Data is only complete and trustworthy once `read` returned 0.
pub struct OpenReader<R: Read> {
    dec: Option<Dec>,
    inner: R,
    pending: Vec<u8>,
    plain: Zeroizing<Vec<u8>>,
    pos: usize,
    failed: bool,
}

fn corrupt() -> std::io::Error {
    std::io::Error::new(std::io::ErrorKind::InvalidData, "decryption failed: wrong key or damaged data")
}

impl<R: Read> OpenReader<R> {
    pub fn new(key: &[u8; 32], label: &str, mut inner: R) -> Result<Self> {
        let mut head = [0u8; 36];
        if read_full(&mut inner, &mut head)? != head.len() || &head[..4] != MAGIC {
            return Err(Error::Unlock);
        }
        let dec = Dec::from_aead(cipher(key, &head[4..], label), &Default::default());
        Ok(Self { dec: Some(dec), inner, pending: Vec::new(), plain: Zeroizing::new(Vec::new()), pos: 0, failed: false })
    }

    fn refill(&mut self) -> std::io::Result<()> {
        // One byte of look-ahead tells whether this chunk is the last one.
        let have = self.pending.len();
        let mut block = std::mem::take(&mut self.pending);
        block.resize(CHUNK + TAG + 1, 0);
        let n = have + read_full(&mut self.inner, &mut block[have..])?;
        block.truncate(n);
        let last = n <= CHUNK + TAG;
        if !last {
            self.pending = block.split_off(CHUNK + TAG);
        }
        let plain = if last {
            self.dec.take().ok_or_else(corrupt)?.decrypt_last(block.as_slice())
        } else {
            self.dec.as_mut().ok_or_else(corrupt)?.decrypt_next(block.as_slice())
        };
        self.plain = Zeroizing::new(plain.map_err(|_| corrupt())?);
        self.pos = 0;
        Ok(())
    }
}

impl<R: Read> Read for OpenReader<R> {
    fn read(&mut self, out: &mut [u8]) -> std::io::Result<usize> {
        while self.pos == self.plain.len() {
            if self.failed {
                return Err(corrupt()); // never report a clean end after an error
            }
            if self.dec.is_none() {
                return Ok(0);
            }
            if let Err(e) = self.refill() {
                self.failed = true;
                return Err(e);
            }
        }
        let n = out.len().min(self.plain.len() - self.pos);
        out[..n].copy_from_slice(&self.plain[self.pos..self.pos + n]);
        self.pos += n;
        Ok(n)
    }
}

pub fn seal(key: &[u8; 32], label: &str, input: &mut dyn Read, out: &mut dyn Write) -> Result<()> {
    let mut w = SealWriter::new(key, label, out)?;
    std::io::copy(input, &mut w)?;
    w.finish()?;
    Ok(())
}

pub fn open(key: &[u8; 32], label: &str, input: &mut dyn Read, out: &mut dyn Write) -> Result<()> {
    let mut r = OpenReader::new(key, label, input)?;
    std::io::copy(&mut r, out).map_err(|e| match e.kind() {
        std::io::ErrorKind::InvalidData => Error::Unlock,
        _ => Error::Io(e),
    })?;
    Ok(())
}

pub fn seal_bytes(key: &[u8; 32], label: &str, data: &[u8]) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    seal(key, label, &mut &data[..], &mut out)?;
    Ok(out)
}

pub fn open_bytes(key: &[u8; 32], label: &str, data: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    let mut out = Zeroizing::new(Vec::new());
    open(key, label, &mut &data[..], &mut *out)?;
    Ok(out)
}
