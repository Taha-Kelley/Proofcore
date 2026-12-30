//! External time witnesses. Proofs are network-agnostic `(anchor, version, data)` triples;
//! unknown anchors are preserved so later updates can add networks without migrating data.
pub mod bitcoin;
pub mod ots;
pub mod tsa;

use crate::cbor::{self, bytes, text, Value};
use crate::error::{bad, Error, Result};
use std::time::Duration;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Proof {
    pub anchor: String,
    pub version: u64,
    pub data: Vec<u8>,
}

impl Proof {
    pub fn new(anchor: &str, data: Vec<u8>) -> Self {
        Self { anchor: anchor.into(), version: 1, data }
    }
    pub fn to_value(&self) -> Value {
        Value::A(vec![text(&self.anchor), Value::U(self.version), bytes(&self.data)])
    }
    pub fn from_value(v: &Value) -> Result<Self> {
        let f = v.fields(3)?;
        if f[0].t()?.len() > 32 || f[2].b()?.len() > 256 * 1024 {
            return Err(bad("proof limits"));
        }
        Ok(Self { anchor: f[0].t()?.into(), version: f[1].u()?, data: f[2].b()?.to_vec() })
    }
}

pub fn encode_proofs(p: &[Proof]) -> Vec<u8> {
    cbor::encode(&Value::A(p.iter().map(Proof::to_value).collect()))
}
pub fn decode_proofs(b: &[u8]) -> Result<Vec<Proof>> {
    cbor::decode(b)?.a()?.iter().map(Proof::from_value).collect()
}

/// Minimal HTTP so hosts (and tests) can supply their own transport.
pub trait Http {
    /// GET when `body` is None, otherwise POST `(content_type, bytes)`.
    fn request(&self, url: &str, body: Option<(&str, &[u8])>) -> Result<Vec<u8>>;
}

pub struct UreqHttp(ureq::Agent);

impl Default for UreqHttp {
    fn default() -> Self {
        Self(
            ureq::Agent::config_builder()
                .timeout_global(Some(Duration::from_secs(20)))
                .max_redirects(0)
                .build()
                .into(),
        )
    }
}

impl Http for UreqHttp {
    fn request(&self, url: &str, body: Option<(&str, &[u8])>) -> Result<Vec<u8>> {
        let net = |e: ureq::Error| Error::Network(format!("{url}: {e}"));
        let mut res = match body {
            None => self.0.get(url).header("Accept", "application/vnd.opentimestamps.v1").call(),
            Some((ct, data)) => self.0.post(url).header("Content-Type", ct).send(data),
        }
        .map_err(net)?;
        if res.status().as_u16() != 200 {
            return Err(Error::Network(format!("{url}: HTTP {}", res.status())));
        }
        res.body_mut().with_config().limit(256 * 1024).read_to_vec().map_err(net)
    }
}

/// HTTPS only; plain HTTP is tolerated for loopback (tests, local nodes).
pub fn require_https(url: &str) -> Result<()> {
    let local = url.starts_with("http://127.0.0.1:") || url.starts_with("http://localhost:");
    if url.starts_with("https://") || local {
        Ok(())
    } else {
        Err(Error::Input(format!("refusing non-HTTPS URL {url}")))
    }
}
