//! Test doubles: a calendar that "mines" easy regtest-style blocks, and zip helpers.
#![allow(dead_code)]
use proofcore::anchors::bitcoin::{Header, TrustedHeaders};
use proofcore::anchors::ots::{Attestation, Op, Timestamp};
use proofcore::anchors::Http;
use proofcore::vault::{Input, Vault};
use proofcore::verify::{verify, Policy, Report, Verdict};
use sha2::{Digest, Sha256};
use std::cell::{Cell, RefCell};
use std::collections::BTreeMap;
use std::io::{Cursor, Read, Write};
use std::path::{Path, PathBuf};
use std::process::Command;

pub const PASS: &str = "a long test passphrase";
pub const CAL: &str = "https://t.calendar.opentimestamps.org";

fn mine_from(prev_hash: [u8; 32], merkle_root: &[u8], time: u64) -> Header {
    let mut h = [0u8; 80];
    h[0] = 2;
    h[4..36].copy_from_slice(&prev_hash);
    h[36..68].copy_from_slice(merkle_root);
    h[68..72].copy_from_slice(&(time as u32).to_le_bytes());
    h[72..76].copy_from_slice(&0x207f_ffffu32.to_le_bytes());
    for nonce in 0u32.. {
        h[76..80].copy_from_slice(&nonce.to_le_bytes());
        let header = Header(h);
        if header.has_valid_work() {
            return header;
        }
    }
    unreachable!()
}

pub fn mine(merkle_root: &[u8], time: u64) -> Header {
    mine_from([0; 32], merkle_root, time)
}

pub fn mine_after(prev: &Header, merkle_root: &[u8], time: u64) -> Header {
    mine_from(prev.hash(), merkle_root, time)
}

pub struct FakeNet {
    pub time: Cell<u64>,
    pub next_height: Cell<u64>,
    pub headers: RefCell<BTreeMap<u64, Header>>,
}

impl FakeNet {
    pub fn new(time: u64) -> Self {
        Self { time: Cell::new(time), next_height: Cell::new(1000), headers: Default::default() }
    }
    pub fn headers_text(&self, confirmations: u64) -> String {
        let mut map = self.headers.borrow().clone();
        let max = map.keys().next_back().copied().unwrap_or(0);
        let tip = if map.is_empty() { 0 } else { max + confirmations.saturating_sub(1) };
        let mut prev = map.values().next_back().copied();
        for h in (max + 1)..=tip {
            let p = prev.expect("a header to build on");
            let next = mine_after(&p, &[0; 32], p.time() + 1);
            map.insert(h, next);
            prev = Some(next);
        }
        let mut s = format!("tip {tip}\n");
        for (h, header) in map.iter() {
            s += &format!("{h} {}\n", hex::encode(header.0));
        }
        s
    }
    pub fn source(&self) -> TrustedHeaders {
        TrustedHeaders::parse(&self.headers_text(10)).unwrap()
    }
}

fn step(op: Op, then: Timestamp) -> Timestamp {
    Timestamp { attestations: vec![], ops: vec![(op, then)] }
}
fn att(a: Attestation) -> Timestamp {
    Timestamp { attestations: vec![a], ops: vec![] }
}
fn ser(t: Timestamp) -> Vec<u8> {
    let mut v = Vec::new();
    t.serialize(&mut v);
    v
}

impl Http for FakeNet {
    fn request(&self, url: &str, body: Option<(&str, &[u8])>) -> proofcore::Result<Vec<u8>> {
        if body.is_some() {
            assert!(url.ends_with("/digest"));
            return Ok(ser(step(
                Op::Prepend(vec![7; 8]),
                step(Op::Sha256, att(Attestation::Pending(CAL.into()))),
            )));
        }
        let msg = hex::decode(url.rsplit('/').next().unwrap()).unwrap();
        let height = self.next_height.get();
        self.next_height.set(height + 1);
        let root = Sha256::digest([msg.as_slice(), &[9; 4]].concat());
        let prev = self.headers.borrow().values().next_back().map(|h| h.hash()).unwrap_or([0; 32]);
        self.headers.borrow_mut().insert(height, mine_from(prev, &root, self.time.get()));
        Ok(ser(step(Op::Append(vec![9; 4]), step(Op::Sha256, att(Attestation::Bitcoin(height))))))
    }
}

pub fn files() -> Vec<(&'static str, Vec<u8>)> {
    vec![
        ("app/main.rs", b"fn main() {}\n".to_vec()),
        ("app/data.bin", (0..200_000u32).map(|i| (i % 251) as u8).collect()),
        ("Übersicht – résumé.txt", "Héllo wörld ✓".as_bytes().to_vec()),
    ]
}
pub fn inputs(f: &[(&str, Vec<u8>)]) -> Vec<Input> {
    f.iter().map(|(n, d)| Input::reader(*n, Cursor::new(d.clone()))).collect()
}

pub struct Setup {
    pub tmp: tempfile::TempDir,
    pub vault: Vault,
    pub words: String,
    pub head: String,
    pub net: FakeNet,
}

/// A vault with one anchored version whose block time is `time`.
pub fn anchored(time: u64) -> Setup {
    let tmp = tempfile::tempdir().unwrap();
    let (mut vault, words) = Vault::create(&tmp.path().join("v"), PASS).unwrap();
    let head = vault.register("demo", inputs(&files()), "first").unwrap();
    let net = FakeNet::new(time);
    anchor(&vault, &net);
    Setup { words: words.to_string(), tmp, vault, head, net }
}

pub fn anchor(v: &Vault, net: &FakeNet) {
    for r in v.anchor(net, &[CAL.to_string()], false).unwrap() {
        assert_eq!(r.error, None);
    }
    let src = TrustedHeaders::parse("tip 0").unwrap();
    v.upgrade(net, Some(&src), &[]).unwrap();
}

pub fn export(v: &Vault, head: &str) -> Vec<u8> {
    let mut c = Cursor::new(Vec::new());
    v.export(head, None, &mut c).unwrap();
    c.into_inner()
}

pub fn fp(v: &Vault) -> [u8; 32] {
    hex::decode(v.fingerprint()).unwrap().try_into().unwrap()
}

pub fn check(bundle: &[u8], v: &Vault, net: &FakeNet) -> Report {
    let src = net.source();
    let policy = Policy { fingerprint: Some(fp(v)), headers: Some(&src), min_difficulty: 0.0, ..Default::default() };
    verify(Cursor::new(bundle), &policy, None)
}

pub fn entries(zip: &[u8]) -> Vec<(String, Vec<u8>)> {
    let mut z = zip::ZipArchive::new(Cursor::new(zip)).unwrap();
    (0..z.len())
        .map(|i| {
            let mut f = z.by_index(i).unwrap();
            let name = f.name().unwrap().into_owned();
            let mut d = Vec::new();
            f.read_to_end(&mut d).unwrap();
            (name, d)
        })
        .collect()
}
pub fn rezip(e: &[(String, Vec<u8>)]) -> Vec<u8> {
    let mut w = zip::ZipWriter::new(Cursor::new(Vec::new()));
    for (n, d) in e {
        w.start_file(n.as_str(), zip::write::SimpleFileOptions::default()).unwrap();
        w.write_all(d).unwrap();
    }
    w.finish().unwrap().into_inner()
}

/// Run the independent Python verifier on the same bundle.
pub fn python(dir: &Path, bundle: &[u8], args: &[String]) -> (Verdict, serde_json::Value) {
    let path: PathBuf = dir.join(format!("py-{}.zip", rand_name()));
    std::fs::write(&path, bundle).unwrap();
    let out = Command::new("python3")
        .arg(concat!(env!("CARGO_MANIFEST_DIR"), "/verify.py"))
        .arg(&path)
        .args(args)
        .output()
        .unwrap();
    let json: serde_json::Value = serde_json::from_slice(&out.stdout)
        .unwrap_or_else(|_| panic!("python: {}", String::from_utf8_lossy(&out.stderr)));
    std::fs::remove_file(path).unwrap();
    let v = match json["verdict"].as_str().unwrap() {
        "VALID" => Verdict::Valid,
        "PENDING" => Verdict::Pending,
        "INVALID" => Verdict::Invalid,
        _ => Verdict::Unverifiable,
    };
    (v, json)
}
fn rand_name() -> String {
    hex::encode(proofcore::crypto::random::<8>().unwrap())
}

pub fn py_args(dir: &Path, v: &Vault, net: &FakeNet) -> Vec<String> {
    let h = dir.join("headers.txt");
    std::fs::write(&h, net.headers_text(10)).unwrap();
    vec![
        "--fingerprint".into(),
        v.fingerprint(),
        "--headers".into(),
        h.display().to_string(),
        "--min-difficulty".into(),
        "0".into(),
    ]
}
