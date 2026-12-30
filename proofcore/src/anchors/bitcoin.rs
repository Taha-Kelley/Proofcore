//! Bitcoin block headers. A header is accepted only from a source the VERIFIER chose,
//! and must additionally carry real proof of work.
use super::{require_https, Http};
use crate::error::{bad, Error, Result};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;

/// Far below present mainnet difficulty, far above anything cheap to forge.
pub const DEFAULT_MIN_DIFFICULTY: f64 = 1e12;
pub const DEFAULT_MIN_CONFIRMATIONS: u64 = 6;
/// A header timestamp further ahead of the verifier's clock is not accepted.
pub const MAX_FUTURE_SECONDS: u64 = 7200;

pub const DEFAULT_EXPLORERS: [&str; 3] = [
    "https://blockstream.info/api",
    "https://mempool.space/api",
    "https://mempool.emzy.de/api",
];

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Header(pub [u8; 80]);

impl Header {
    pub fn from_hex(s: &str) -> Result<Self> {
        let v = hex::decode(s.trim()).map_err(|_| bad("header hex"))?;
        Ok(Self(v.try_into().map_err(|_| bad("header must be 80 bytes"))?))
    }
    pub fn merkle_root(&self) -> &[u8] {
        &self.0[36..68]
    }
    /// The previous block hash as stored in the header (internal byte order).
    pub fn prev_hash(&self) -> &[u8] {
        &self.0[4..36]
    }
    /// Double-SHA256 of this header in internal byte order, as the next header stores it.
    pub fn hash(&self) -> [u8; 32] {
        Sha256::digest(Sha256::digest(self.0)).into()
    }
    /// Block hash in the usual display order (reversed hex).
    pub fn hash_hex(&self) -> String {
        let mut h = self.hash();
        h.reverse();
        hex::encode(h)
    }
    fn le32(&self, at: usize) -> u32 {
        u32::from_le_bytes([self.0[at], self.0[at + 1], self.0[at + 2], self.0[at + 3]])
    }
    pub fn time(&self) -> u64 {
        self.le32(68) as u64
    }
    fn bits(&self) -> u32 {
        self.le32(72)
    }

    fn target(&self) -> Option<[u8; 32]> {
        let (exp, mant) = ((self.bits() >> 24) as usize, self.bits() & 0x00ff_ffff);
        if !(3..=32).contains(&exp) || mant == 0 || mant >= 0x80_0000 {
            return None;
        }
        let mut t = [0u8; 32];
        let m = mant.to_be_bytes();
        t[32 - exp..32 - exp + 3].copy_from_slice(&m[1..]);
        Some(t)
    }

    pub fn difficulty(&self) -> f64 {
        let (exp, mant) = ((self.bits() >> 24) as i32, self.bits() & 0x00ff_ffff);
        if mant == 0 {
            return 0.0;
        }
        (0xffff as f64 / mant as f64) * 256f64.powi(0x1d - exp)
    }

    /// Double-SHA256 of the header is at or below its own target.
    pub fn has_valid_work(&self) -> bool {
        let mut h = self.hash();
        h.reverse();
        self.target().is_some_and(|t| h <= t)
    }
}

pub trait HeaderSource {
    fn header(&self, height: u64) -> Result<Header>;
    fn tip_height(&self) -> Result<u64>;
    /// Confirmations for a block, checking the header chain where the source allows it.
    fn confirmations(&self, height: u64, tip: u64) -> u64 {
        tip.saturating_add(1).saturating_sub(height)
    }
}

/// Headers the verifier obtained themselves (own node, archive): `tip N` and `height hex`.
/// The tip line is only a consistency check: confirmations are counted from linked headers.
#[derive(Default)]
pub struct TrustedHeaders {
    map: BTreeMap<u64, Header>,
}

impl TrustedHeaders {
    pub fn parse(text: &str) -> Result<Self> {
        let mut s = Self::default();
        let mut declared_tip: Option<u64> = None;
        for line in text.lines().map(str::trim).filter(|l| !l.is_empty() && !l.starts_with('#')) {
            let (a, b) = line.split_once(' ').ok_or_else(|| bad("headers file line"))?;
            if a == "tip" {
                let t: u64 = b.trim().parse().map_err(|_| bad("tip height"))?;
                if declared_tip.is_some_and(|old| old != t) {
                    return Err(bad("conflicting tip lines"));
                }
                declared_tip = Some(t);
            } else {
                let h: u64 = a.parse().map_err(|_| bad("block height"))?;
                if s.map.contains_key(&h) {
                    return Err(bad(format!("duplicate block height {h}")));
                }
                s.map.insert(h, Header::from_hex(b)?);
            }
        }
        let max = s.map.keys().next_back().copied().unwrap_or(0);
        if let Some(t) = declared_tip
            && t != max
        {
            return Err(bad("tip line does not match the headers present"));
        }
        Ok(s)
    }
}

impl HeaderSource for TrustedHeaders {
    fn header(&self, height: u64) -> Result<Header> {
        self.map.get(&height).copied().ok_or_else(|| Error::NotFound(format!("header {height}")))
    }
    fn tip_height(&self) -> Result<u64> {
        Ok(self.map.keys().next_back().copied().unwrap_or(0))
    }
    fn confirmations(&self, height: u64, _tip: u64) -> u64 {
        let Some(mut prev) = self.map.get(&height).copied() else { return 0 };
        let mut count = 1u64;
        let mut h = height;
        while let Some(next) = self.map.get(&(h + 1)).copied() {
            if next.prev_hash() != prev.hash() {
                break;
            }
            count += 1;
            prev = next;
            h += 1;
        }
        count
    }
}

/// Several independent Esplora servers. At least two must agree and none may disagree.
pub struct Explorers {
    pub http: Box<dyn Http>,
    pub urls: Vec<String>,
}

impl Explorers {
    fn text(&self, url: String) -> Result<String> {
        require_https(&url)?;
        String::from_utf8(self.http.request(&url, None)?).map_err(|_| bad("explorer reply"))
    }
    fn header_at(&self, base: &str, height: u64) -> Result<Header> {
        let hash = self.text(format!("{base}/block-height/{height}"))?;
        let hash = hash.trim();
        if hash.len() != 64 || !hash.chars().all(|c| c.is_ascii_hexdigit()) {
            return Err(bad("explorer block hash"));
        }
        let header = Header::from_hex(&self.text(format!("{base}/block/{hash}/header"))?)?;
        if !header.hash_hex().eq_ignore_ascii_case(hash) {
            return Err(bad("explorer returned a header that does not match the block hash"));
        }
        Ok(header)
    }
    fn tip_of(&self, base: &str) -> Result<u64> {
        self.text(format!("{base}/blocks/tip/height"))?.trim().parse().map_err(|_| bad("tip height"))
    }
    /// Newest block time seen by each reachable source (drives the suspension state).
    pub fn newest_block_times(&self) -> Vec<u64> {
        self.urls
            .iter()
            .filter_map(|u| self.header_at(u, self.tip_of(u).ok()?).ok())
            .filter(Header::has_valid_work)
            .map(|h| h.time())
            .collect()
    }
}

impl HeaderSource for Explorers {
    fn header(&self, height: u64) -> Result<Header> {
        let got: Vec<Header> = self.urls.iter().filter_map(|u| self.header_at(u, height).ok()).collect();
        match got.as_slice() {
            [a, b, rest @ ..] if a == b && rest.iter().all(|c| c == a) => Ok(*a),
            [_, _, ..] => Err(Error::Network(format!("explorers disagree about block {height}"))),
            _ => Err(Error::Network(format!("fewer than two explorers returned block {height}"))),
        }
    }
    fn tip_height(&self) -> Result<u64> {
        let mut tips: Vec<u64> = self.urls.iter().filter_map(|u| self.tip_of(u).ok()).collect();
        if tips.len() < 2 {
            return Err(Error::Network("fewer than two explorers reachable".into()));
        }
        // The second highest: at least two sources reach it.
        tips.sort_unstable_by(|a, b| b.cmp(a));
        Ok(tips[1])
    }
}
