//! OpenTimestamps proof files, byte-compatible with the official `ots` client.
use super::{require_https, Http};
use crate::crypto::{random, Hash};
use crate::error::{bad, Error, Result};
use ripemd::Ripemd160;
use sha1::Sha1;
use sha2::{Digest, Sha256};

const MAGIC: &[u8] = b"\x00OpenTimestamps\x00\x00Proof\x00\xbf\x89\xe2\xe8\x84\xe8\x92\x94";
const PENDING: [u8; 8] = [0x83, 0xdf, 0xe3, 0x0d, 0x2e, 0xf9, 0x0c, 0x8e];
const BITCOIN: [u8; 8] = [0x05, 0x88, 0x96, 0x0d, 0x73, 0xd7, 0x19, 0x01];
const MAX_MSG: usize = 4096;
const MAX_NODES: usize = 10_000;
/// Largest reply accepted from a calendar (the official client's limit).
const MAX_REPLY: usize = 10_000;
const MAX_FILE: usize = 64 * 1024;

pub const DEFAULT_CALENDARS: [&str; 4] = [
    "https://a.pool.opentimestamps.org",
    "https://b.pool.opentimestamps.org",
    "https://a.pool.eternitywall.com",
    "https://ots.btc.catallaxy.com",
];
/// Calendars that may be contacted when upgrading; URLs inside a proof are untrusted.
const TRUSTED_SUFFIXES: [&str; 3] = [
    ".calendar.opentimestamps.org",
    ".calendar.eternitywall.com",
    ".calendar.catallaxy.com",
];

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Attestation {
    Pending(String),
    Bitcoin(u64),
    Other([u8; 8], Vec<u8>),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Op {
    Sha1,
    Ripemd160,
    Sha256,
    Append(Vec<u8>),
    Prepend(Vec<u8>),
}

impl Op {
    fn apply(&self, msg: &[u8]) -> Result<Vec<u8>> {
        let out = match self {
            Op::Sha1 => Sha1::digest(msg).to_vec(),
            Op::Ripemd160 => Ripemd160::digest(msg).to_vec(),
            Op::Sha256 => Sha256::digest(msg).to_vec(),
            Op::Append(a) => [msg, a].concat(),
            Op::Prepend(a) => [a, msg].concat(),
        };
        if out.len() > MAX_MSG {
            return Err(bad("timestamp message too long"));
        }
        Ok(out)
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Timestamp {
    pub attestations: Vec<Attestation>,
    pub ops: Vec<(Op, Timestamp)>,
}

struct Reader<'a> {
    b: &'a [u8],
    nodes: usize,
}

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        if n > self.b.len() {
            return Err(bad("truncated timestamp"));
        }
        let (a, r) = self.b.split_at(n);
        self.b = r;
        Ok(a)
    }
    fn byte(&mut self) -> Result<u8> {
        Ok(self.take(1)?[0])
    }
    fn varuint(&mut self) -> Result<u64> {
        let mut v = 0u64;
        for shift in (0..56).step_by(7) {
            let b = self.byte()?;
            v |= ((b & 0x7f) as u64) << shift;
            if b & 0x80 == 0 {
                return Ok(v);
            }
        }
        Err(bad("integer too large"))
    }
    fn varbytes(&mut self, max: usize) -> Result<&'a [u8]> {
        let n = self.varuint()?;
        if n > max as u64 {
            return Err(bad("field too long"));
        }
        self.take(n as usize)
    }

    fn attestation(&mut self) -> Result<Attestation> {
        let tag: [u8; 8] = self.take(8)?.try_into().map_err(|_| bad("tag"))?;
        let payload = self.varbytes(8192)?;
        let mut p = Reader { b: payload, nodes: 0 };
        Ok(match tag {
            PENDING => {
                let uri = String::from_utf8(p.varbytes(1000)?.to_vec()).map_err(|_| bad("uri"))?;
                if !p.b.is_empty() {
                    return Err(bad("attestation trailing bytes"));
                }
                Attestation::Pending(uri)
            }
            BITCOIN => {
                let h = p.varuint()?;
                if !p.b.is_empty() {
                    return Err(bad("attestation trailing bytes"));
                }
                Attestation::Bitcoin(h)
            }
            _ => Attestation::Other(tag, payload.to_vec()),
        })
    }

    fn timestamp(&mut self, msg: &[u8], depth: usize) -> Result<Timestamp> {
        self.nodes += 1;
        if depth > 256 || self.nodes > MAX_NODES {
            return Err(bad("timestamp too deep"));
        }
        let mut t = Timestamp::default();
        loop {
            let mut tag = self.byte()?;
            let more = tag == 0xff;
            if more {
                tag = self.byte()?;
            }
            if tag == 0x00 {
                self.nodes += 1;
                if self.nodes > MAX_NODES {
                    return Err(bad("too many attestations"));
                }
                t.attestations.push(self.attestation()?);
            } else {
                let op = match tag {
                    0x02 => Op::Sha1,
                    0x03 => Op::Ripemd160,
                    0x08 => Op::Sha256,
                    0xf0 => Op::Append(self.varbytes(MAX_MSG)?.to_vec()),
                    0xf1 => Op::Prepend(self.varbytes(MAX_MSG)?.to_vec()),
                    _ => return Err(bad("unsupported timestamp operation")),
                };
                let next = op.apply(msg)?;
                let child = self.timestamp(&next, depth + 1)?;
                t.ops.push((op, child));
            }
            if !more {
                return Ok(t);
            }
        }
    }
}

fn varuint(out: &mut Vec<u8>, mut v: u64) {
    loop {
        let b = (v & 0x7f) as u8;
        v >>= 7;
        if v == 0 {
            out.push(b);
            return;
        }
        out.push(b | 0x80);
    }
}
fn varbytes(out: &mut Vec<u8>, b: &[u8]) {
    varuint(out, b.len() as u64);
    out.extend_from_slice(b);
}

impl Timestamp {
    pub fn parse(data: &[u8], msg: &[u8]) -> Result<Self> {
        let mut r = Reader { b: data, nodes: 0 };
        let t = r.timestamp(msg, 0)?;
        if !r.b.is_empty() {
            return Err(bad("trailing bytes after timestamp"));
        }
        Ok(t)
    }

    pub fn serialize(&self, out: &mut Vec<u8>) {
        let total = self.attestations.len() + self.ops.len();
        let mut i = 0;
        let mut sep = |out: &mut Vec<u8>| {
            i += 1;
            if i < total {
                out.push(0xff);
            }
        };
        for a in &self.attestations {
            sep(out);
            out.push(0x00);
            let mut p = Vec::new();
            let tag = match a {
                Attestation::Pending(u) => {
                    varbytes(&mut p, u.as_bytes());
                    PENDING
                }
                Attestation::Bitcoin(h) => {
                    varuint(&mut p, *h);
                    BITCOIN
                }
                Attestation::Other(t, data) => {
                    p = data.clone();
                    *t
                }
            };
            out.extend(tag);
            varbytes(out, &p);
        }
        for (op, child) in &self.ops {
            sep(out);
            match op {
                Op::Sha1 => out.push(0x02),
                Op::Ripemd160 => out.push(0x03),
                Op::Sha256 => out.push(0x08),
                Op::Append(a) => {
                    out.push(0xf0);
                    varbytes(out, a);
                }
                Op::Prepend(a) => {
                    out.push(0xf1);
                    varbytes(out, a);
                }
            }
            child.serialize(out);
        }
    }

    pub fn merge(&mut self, other: Timestamp) {
        for a in other.attestations {
            if !self.attestations.contains(&a) {
                self.attestations.push(a);
            }
        }
        for (op, child) in other.ops {
            match self.ops.iter_mut().find(|(o, _)| *o == op) {
                Some((_, mine)) => mine.merge(child),
                None => self.ops.push((op, child)),
            }
        }
    }

    /// Every attestation together with the message it commits to.
    pub fn walk(&self, msg: &[u8], out: &mut Vec<(Vec<u8>, Attestation)>) -> Result<()> {
        for a in &self.attestations {
            out.push((msg.to_vec(), a.clone()));
        }
        for (op, child) in &self.ops {
            child.walk(&op.apply(msg)?, out)?;
        }
        Ok(())
    }
}

pub fn encode_file(digest: &Hash, t: &Timestamp) -> Vec<u8> {
    let mut out = MAGIC.to_vec();
    out.push(1); // major version
    out.push(0x08); // file hash: SHA-256
    out.extend(digest);
    t.serialize(&mut out);
    out
}

pub fn decode_file(data: &[u8]) -> Result<(Hash, Timestamp)> {
    let rest = data.strip_prefix(MAGIC).ok_or_else(|| bad("not an OpenTimestamps file"))?;
    if rest.len() < 34 || rest[0] != 1 || rest[1] != 0x08 {
        return Err(bad("unsupported OpenTimestamps file"));
    }
    let digest: Hash = rest[2..34].try_into().map_err(|_| bad("digest"))?;
    Ok((digest, Timestamp::parse(&rest[34..], &digest)?))
}

fn reply(body: &[u8], msg: &[u8]) -> Result<Timestamp> {
    if body.len() > MAX_REPLY {
        return Err(bad("calendar reply too large"));
    }
    Timestamp::parse(body, msg)
}

/// A first reply may only promise a later attestation.
fn promise(t: Timestamp, msg: &[u8]) -> Result<Timestamp> {
    let mut a = Vec::new();
    t.walk(msg, &mut a)?;
    if a.is_empty() || a.iter().any(|(_, a)| !matches!(a, Attestation::Pending(_))) {
        return Err(bad("calendar reply is not a pending promise"));
    }
    Ok(t)
}

/// Send `digest` (blinded by a random nonce) to the calendars. Each calendar that answers
/// yields its own proof file, so a faulty one cannot spoil the others. One success is enough.
pub fn submit(http: &dyn Http, calendars: &[String], digest: &Hash) -> Result<Vec<Vec<u8>>> {
    let mut files = Vec::new();
    let mut errors = Vec::new();
    for cal in calendars {
        let nonce = random::<16>()?.to_vec();
        let salted = Op::Append(nonce.clone()).apply(digest)?;
        let commitment = Op::Sha256.apply(&salted)?;
        let res = require_https(cal)
            .and_then(|_| http.request(&format!("{cal}/digest"), Some(("application/x-www-form-urlencoded", &commitment))))
            .and_then(|body| reply(&body, &commitment))
            .and_then(|t| promise(t, &commitment));
        match res {
            Ok(t) => {
                let hashed = Timestamp { attestations: vec![], ops: vec![(Op::Sha256, t)] };
                let file = Timestamp { attestations: vec![], ops: vec![(Op::Append(nonce), hashed)] };
                files.push(encode_file(digest, &file));
            }
            Err(e) => errors.push(e.to_string()),
        }
    }
    if files.is_empty() {
        return Err(Error::Network(format!("no calendar accepted the digest: {}", errors.join("; "))));
    }
    Ok(files)
}

fn trusted(uri: &str, extra: &[String]) -> bool {
    if extra.iter().any(|e| e == uri) {
        return true;
    }
    uri.strip_prefix("https://").is_some_and(|host| {
        host.chars().all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-')
            && TRUSTED_SUFFIXES.iter().any(|s| host.ends_with(s))
    })
}

fn upgrade_node(http: &dyn Http, extra: &[String], t: &mut Timestamp, msg: &[u8], changed: &mut bool) -> Result<()> {
    for (op, child) in &mut t.ops {
        upgrade_node(http, extra, child, &op.apply(msg)?, changed)?;
    }
    let pending: Vec<String> = t
        .attestations
        .iter()
        .filter_map(|a| match a {
            Attestation::Pending(u) if trusted(u, extra) => Some(u.clone()),
            _ => None,
        })
        .take(8)
        .collect();
    for uri in pending {
        let url = format!("{uri}/timestamp/{}", hex::encode(msg));
        // "not yet in a block" is a normal answer; try again later.
        let Ok(body) = http.request(&url, None) else { continue };
        let Ok(new) = reply(&body, msg) else { continue };
        let before = t.clone();
        t.merge(new);
        *changed |= *t != before;
    }
    Ok(())
}

/// Ask calendars for the Bitcoin path. Returns the new file only if something was added.
pub fn upgrade(http: &dyn Http, extra_trusted: &[String], file: &[u8]) -> Result<Option<Vec<u8>>> {
    let (digest, mut t) = decode_file(file)?;
    let mut changed = false;
    upgrade_node(http, extra_trusted, &mut t, &digest, &mut changed)?;
    let out = encode_file(&digest, &t);
    // Never replace a readable proof by one that is too large to read back.
    Ok((changed && out.len() <= MAX_FILE && decode_file(&out).is_ok()).then_some(out))
}
