//! The proof bundle: a zip holding one signed index plus the disclosed files, stored by
//! number (never by name, so a bundle cannot write outside the folder it is extracted to).
use crate::anchors::{ots, Proof};
use crate::cbor::{self, bytes, text, Value};
use crate::crypto::Hash;
use crate::error::{bad, Error, Result};
use crate::model::{hash_list, hashes, FileEntry, Signed, VERSION};
use crate::seal::read_full;
use std::collections::HashSet;
use std::io::{Read, Seek, SeekFrom, Write};
use zip::write::SimpleFileOptions;

pub const MAX_INDEX: u64 = 128 * 1024 * 1024;
pub const SPEC: &str = include_str!("../SPEC.md");
pub const VERIFY_PY: &str = include_str!("../verify.py");

pub struct Disclosed {
    pub entry: FileEntry,
    pub index: u64,
    pub path: Vec<Hash>,
}

pub struct Bundle {
    pub target: Hash,
    pub certs: Vec<Signed>,
    pub records: Vec<Signed>,
    pub files: Vec<Disclosed>,
    pub revocations: Vec<Signed>,
    pub witnesses: Vec<Value>,
    pub renewals: Vec<Vec<u8>>,
    pub proofs: Vec<(Hash, Proof)>,
}

impl Bundle {
    pub fn encode(&self) -> Vec<u8> {
        let signed = |v: &[Signed]| Value::A(v.iter().map(Signed::to_value).collect());
        cbor::encode(&Value::A(vec![
            text("proof/v1/bundle"),
            Value::U(VERSION),
            bytes(&self.target),
            signed(&self.certs),
            signed(&self.records),
            Value::A(self
                .files
                .iter()
                .map(|f| Value::A(vec![f.entry.to_value(), Value::U(f.index), hash_list(&f.path)]))
                .collect()),
            signed(&self.revocations),
            Value::A(self.witnesses.clone()),
            Value::A(self.renewals.iter().map(|r| bytes(r)).collect()),
            Value::A(self
                .proofs
                .iter()
                .map(|(t, p)| Value::A(vec![bytes(t), p.to_value()]))
                .collect()),
        ]))
    }

    pub fn decode(data: &[u8]) -> Result<Self> {
        let v = cbor::decode(data)?;
        let f = v.fields(10)?;
        if f[0].t()? != "proof/v1/bundle" || f[1].u()? != VERSION {
            return Err(bad("unknown bundle format; update the software"));
        }
        let signed = |v: &Value| -> Result<Vec<Signed>> { v.a()?.iter().map(Signed::from_value).collect() };
        let b = Self {
            target: f[2].arr()?,
            certs: signed(&f[3])?,
            records: signed(&f[4])?,
            files: f[5]
                .a()?
                .iter()
                .map(|x| {
                    let x = x.fields(3)?;
                    Ok(Disclosed { entry: FileEntry::from_value(&x[0])?, index: x[1].u()?, path: hashes(&x[2])? })
                })
                .collect::<Result<_>>()?,
            revocations: signed(&f[6])?,
            witnesses: f[7].a()?.to_vec(),
            renewals: f[8].a()?.iter().map(|r| Ok(r.b()?.to_vec())).collect::<Result<_>>()?,
            proofs: f[9]
                .a()?
                .iter()
                .map(|x| {
                    let x = x.fields(2)?;
                    Ok((x[0].arr()?, Proof::from_value(&x[1])?))
                })
                .collect::<Result<_>>()?,
        };
        if b.certs.len() > 1000
            || b.records.len() > 10_000
            || b.files.len() > 100_000
            || b.proofs.len() > 200_000
            || b.revocations.len() > 1000
            || b.witnesses.len() > 1000
            || b.renewals.len() > 1000
        {
            return Err(bad("bundle limits"));
        }
        Ok(b)
    }
}

fn reaches_bitcoin(file: &[u8]) -> bool {
    let mut atts = Vec::new();
    ots::decode_file(file).and_then(|(d, t)| t.walk(&d, &mut atts)).is_ok()
        && atts.iter().any(|(_, a)| matches!(a, ots::Attestation::Bitcoin(_)))
}

/// Refuse zip files that different tools could read differently: one directory at the very
/// end, no comment, nothing between the parts, unique plain ASCII names.
pub fn check_layout<R: Read + Seek>(r: &mut R) -> Result<()> {
    let odd = || bad("unusual or ambiguous zip structure");
    let num = |b: &[u8]| b.iter().rev().fold(0u64, |a, &x| (a << 8) | x as u64);
    let read_at = |r: &mut R, at: u64, n: usize| -> Result<Vec<u8>> {
        let mut b = vec![0; n];
        r.seek(SeekFrom::Start(at))?;
        r.read_exact(&mut b)?;
        Ok(b)
    };
    let len = r.seek(SeekFrom::End(0))?;
    let end_at = len.checked_sub(22).ok_or_else(odd)?;
    let end = read_at(r, end_at, 22)?;
    if end[..4] != *b"PK\x05\x06" || num(&end[20..22]) != 0 || num(&end[4..8]) != 0 {
        return Err(odd());
    }
    let (mut count, mut size, mut start, mut stop) = (num(&end[10..12]), num(&end[12..16]), num(&end[16..20]), end_at);
    if end_at >= 76 {
        let locator = read_at(r, end_at - 20, 20)?;
        if locator[..4] == *b"PK\x06\x07" {
            stop = num(&locator[8..16]);
            if stop.checked_add(76) != Some(end_at) {
                return Err(odd());
            }
            let big = read_at(r, stop, 56)?;
            if big[..4] != *b"PK\x06\x06" || num(&big[4..12]) != 44 {
                return Err(odd());
            }
            (count, size, start) = (num(&big[32..40]), num(&big[40..48]), num(&big[48..56]));
        }
    }
    if start.checked_add(size) != Some(stop) || size > MAX_INDEX {
        return Err(odd());
    }
    let dir = read_at(r, start, size as usize)?;
    let (mut at, mut names) = (0usize, HashSet::new());
    while at < dir.len() {
        let head = dir.get(at..at + 46).ok_or_else(odd)?;
        let (name_len, extra, comment) = (num(&head[28..30]) as usize, num(&head[30..32]) as usize, num(&head[32..34]) as usize);
        let name = dir.get(at + 46..at + 46 + name_len).ok_or_else(odd)?;
        if head[..4] != *b"PK\x01\x02" || !name.iter().all(|c| c.is_ascii_graphic()) || !names.insert(name.to_vec()) {
            return Err(bad("duplicate or unusual zip entry name"));
        }
        at += 46 + name_len + extra + comment;
    }
    if at != dir.len() || names.len() as u64 != count {
        return Err(odd());
    }
    r.seek(SeekFrom::Start(0))?;
    Ok(())
}

/// `open_file(i)` yields the plaintext of `bundle.files[i]`.
pub fn write<W: Write + Seek>(
    out: W,
    bundle: &Bundle,
    documents: &[(Hash, Vec<u8>)],
    headers: &str,
    mut open_file: impl FnMut(usize) -> Result<Box<dyn Read>>,
) -> Result<()> {
    let mut z = zip::ZipWriter::new(out);
    let opt = SimpleFileOptions::default().large_file(true);
    let put = |z: &mut zip::ZipWriter<W>, name: String, data: &[u8]| -> Result<()> {
        z.start_file(name, opt)?;
        z.write_all(data)?;
        Ok(())
    };
    put(&mut z, "bundle.cbor".into(), &bundle.encode())?;
    put(&mut z, "SPEC.md".into(), SPEC.as_bytes())?;
    put(&mut z, "verify.py".into(), VERIFY_PY.as_bytes())?;
    if !headers.is_empty() {
        put(&mut z, "headers.txt".into(), headers.as_bytes())?;
    }
    // Ready-made inputs for the official client: `ots verify ots/<id>.bin.ots`.
    for (id, doc) in documents {
        let name = hex::encode(id);
        let mine = || bundle.proofs.iter().filter(|(t, p)| t == id && p.anchor == "ots");
        // Prefer a proof that already reaches Bitcoin.
        if let Some((_, p)) = mine().find(|(_, p)| reaches_bitcoin(&p.data)).or_else(|| mine().next()) {
            put(&mut z, format!("ots/{name}.bin"), doc)?;
            put(&mut z, format!("ots/{name}.bin.ots"), &p.data)?;
        }
    }
    for (i, f) in bundle.files.iter().enumerate() {
        z.start_file(format!("files/{}", f.index), opt)?;
        // Told apart from a failure to write the bundle, such as a full disk.
        let damaged = |e: &dyn std::fmt::Display| {
            Error::Crypto(format!("the stored copy of {:?} is damaged or missing: {e}", f.entry.path))
        };
        let mut source = open_file(i).map_err(|e| damaged(&e))?;
        let mut buf = vec![0; 64 * 1024];
        loop {
            let n = read_full(&mut source, &mut buf).map_err(|e| damaged(&e))?;
            if n == 0 {
                break;
            }
            z.write_all(&buf[..n])?;
        }
    }
    z.finish()?;
    Ok(())
}
