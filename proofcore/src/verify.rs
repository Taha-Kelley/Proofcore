//! Bundle verification. The verifier supplies every trust root: the owner's fingerprint,
//! block headers and timestamp-authority certificates. Nothing in a bundle is trusted.
//! Any doubt yields something other than `Valid`.
use crate::anchors::bitcoin::{
    HeaderSource, DEFAULT_MIN_CONFIRMATIONS, DEFAULT_MIN_DIFFICULTY, MAX_FUTURE_SECONDS,
};
use crate::anchors::{ots, tsa, Proof};
use crate::bundle::{self, Bundle, MAX_INDEX, VERIFY_PY};
use crate::cbor;
use crate::crypto::Hash;
use crate::error::{bad, Error, Result};
use crate::model::{DeviceCert, Renewal, Revocation, Signed, Version, Witness};
use crate::seal::read_full;
use serde::Serialize;
use sha2::{Digest, Sha256};
use sha3::Sha3_256;
use std::collections::{HashMap, HashSet};
use std::io::{Read, Seek, Write};
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum Verdict {
    Valid,
    Pending,
    Invalid,
    Unverifiable,
}

#[derive(Debug, Serialize)]
pub struct FileReport {
    pub path: String,
    pub size: u64,
}

#[derive(Debug, Serialize)]
pub struct WitnessReport {
    pub identity: String,
    pub proven_time: Option<u64>,
}

#[derive(Debug, Serialize)]
pub struct Report {
    pub verdict: Verdict,
    /// Unix seconds: the files existed no later than this.
    pub proven_time: Option<u64>,
    pub time_source: Option<String>,
    pub identity: Option<String>,
    pub target: Option<String>,
    pub message: String,
    pub files: Vec<FileReport>,
    pub total_files: u64,
    pub witnesses: Vec<WitnessReport>,
    pub problems: Vec<String>,
    pub notes: Vec<String>,
}

pub struct Policy<'a> {
    /// The owner's identity fingerprint, received from the owner beforehand.
    pub fingerprint: Option<Hash>,
    pub headers: Option<&'a dyn HeaderSource>,
    pub tsa_roots: Vec<Vec<u8>>,
    pub min_difficulty: f64,
    pub min_confirmations: u64,
    /// The verifier's clock in Unix seconds; headers further ahead are rejected.
    pub now: u64,
    /// Revocation files received directly from the owner.
    pub revocations: Vec<Vec<u8>>,
    /// Largest total size that will be written to disk when extracting.
    pub max_extract_bytes: u64,
}

fn unix_now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs())
}

impl Default for Policy<'_> {
    fn default() -> Self {
        Self {
            fingerprint: None,
            headers: None,
            tsa_roots: Vec::new(),
            min_difficulty: DEFAULT_MIN_DIFFICULTY,
            min_confirmations: DEFAULT_MIN_CONFIRMATIONS,
            now: unix_now(),
            revocations: Vec::new(),
            max_extract_bytes: 8 << 30,
        }
    }
}

/// Block and device clocks differ by up to this much.
const CLOCK_MARGIN: u64 = 7200;

enum Eval {
    Confirmed(u64, String),
    Pending,
    Unavailable(String),
    Bad(String),
}

fn eval_ots(p: &Proof, target: &Hash, policy: &Policy) -> Eval {
    let parsed = ots::decode_file(&p.data).and_then(|(digest, t)| {
        let mut atts = Vec::new();
        t.walk(&digest, &mut atts)?;
        Ok((digest, atts))
    });
    let (digest, atts) = match parsed {
        Ok(x) => x,
        Err(e) => return Eval::Bad(format!("OpenTimestamps proof: {e}")),
    };
    if digest != *target {
        return Eval::Bad("OpenTimestamps proof is for another document".into());
    }
    let mut best: Option<(u64, String)> = None;
    let (mut pending, mut missing, mut wrong) = (false, None, None);
    for (msg, att) in atts {
        let height = match att {
            ots::Attestation::Pending(_) => {
                pending = true;
                continue;
            }
            ots::Attestation::Bitcoin(h) => h,
            ots::Attestation::Other(..) => continue,
        };
        let Some(source) = policy.headers else {
            missing = Some("no trusted block headers were provided".to_string());
            continue;
        };
        let (header, tip) = match source.header(height).and_then(|h| Ok((h, source.tip_height()?))) {
            Ok(x) => x,
            Err(e) => {
                missing = Some(e.to_string());
                continue;
            }
        };
        if msg != header.merkle_root() {
            wrong = Some(format!("proof does not match Bitcoin block {height}"));
            continue;
        }
        if !header.has_valid_work() || header.difficulty() < policy.min_difficulty {
            missing = Some(format!("block {height} lacks the required proof of work"));
        } else if header.time() > policy.now.saturating_add(MAX_FUTURE_SECONDS) {
            missing = Some(format!("block {height} timestamp is too far in the future"));
        } else if source.confirmations(height, tip) < policy.min_confirmations {
            pending = true;
        } else if best.as_ref().is_none_or(|(t, _)| header.time() < *t) {
            best = Some((header.time(), format!("Bitcoin block {height} (block time, about ±2h)")));
        }
    }
    // A wrong attestation only matters if nothing else in this proof holds.
    if let (None, Some(m)) = (&best, wrong) {
        return Eval::Bad(m);
    }
    match (best, missing, pending) {
        (Some((t, s)), _, _) => Eval::Confirmed(t, s),
        (None, Some(m), _) => Eval::Unavailable(m),
        (None, None, true) => Eval::Pending,
        _ => Eval::Unavailable("proof carries no usable attestation".into()),
    }
}

fn eval(p: &Proof, target: &Hash, policy: &Policy) -> Eval {
    match (p.anchor.as_str(), p.version) {
        ("ots", 1) => eval_ots(p, target, policy),
        ("rfc3161", 1) => {
            if policy.tsa_roots.is_empty() {
                return Eval::Unavailable("RFC 3161 token present; no trusted authority certificate given".into());
            }
            match tsa::verify(&p.data, target, &policy.tsa_roots) {
                Ok(tsa::Outcome::Trusted(t)) => Eval::Confirmed(t, "RFC 3161 timestamp authority".into()),
                Ok(tsa::Outcome::Untrusted(_)) => Eval::Unavailable("RFC 3161 authority is not one you trust".into()),
                Err(Error::Input(m)) => Eval::Unavailable(m),
                Err(e) => Eval::Bad(e.to_string()),
            }
        }
        (other, v) => Eval::Unavailable(format!("unknown anchor {other} v{v}; a newer verifier may read it")),
    }
}

/// Hash a stream; returns (length, SHA-256, SHA3-256). Copies to `sink` when given.
pub fn digest_stream(r: &mut dyn Read, mut sink: Option<&mut dyn Write>) -> Result<(u64, Hash, Hash)> {
    let (mut a, mut b, mut len) = (Sha256::new(), Sha3_256::new(), 0u64);
    let mut buf = vec![0u8; 64 * 1024];
    loop {
        let n = read_full(r, &mut buf)?;
        if n == 0 {
            break;
        }
        a.update(&buf[..n]);
        sha3::Digest::update(&mut b, &buf[..n]);
        if let Some(s) = sink.as_mut() {
            s.write_all(&buf[..n])?;
        }
        len += n as u64;
    }
    Ok((len, a.finalize().into(), sha3::Digest::finalize(b).into()))
}

fn lower(map: &mut HashMap<Hash, (u64, String)>, id: Hash, t: (u64, String)) -> bool {
    if map.get(&id).is_none_or(|old| t.0 < old.0) {
        map.insert(id, t);
        true
    } else {
        false
    }
}

fn allowed_entry(name: &str, listed: &HashSet<String>) -> bool {
    let ots_name = |n: &str| {
        n.strip_suffix(".bin.ots")
            .or_else(|| n.strip_suffix(".bin"))
            .is_some_and(|h| h.len() == 64 && h.bytes().all(|c| c.is_ascii_hexdigit()))
    };
    matches!(name, "bundle.cbor" | "SPEC.md" | "verify.py" | "headers.txt")
        || listed.contains(name)
        || name.strip_prefix("ots/").is_some_and(ots_name)
}

struct Revoked {
    cert: Hash,
    created: u64,
    doc: Hash,
}

fn run<R: Read + Seek>(input: R, policy: &Policy, extract: Option<&Path>, out: &mut Report) -> Result<()> {
    let mut input = input;
    bundle::check_layout(&mut input)?;
    let mut zip = zip::ZipArchive::new(input)?;
    let mut index = Vec::new();
    zip.by_name("bundle.cbor")?.take(MAX_INDEX + 1).read_to_end(&mut index)?;
    if index.len() as u64 > MAX_INDEX {
        return Err(bad("index too large"));
    }
    let b = Bundle::decode(&index)?;
    out.target = Some(hex::encode(b.target));

    // Device certificates, all issued by one owner.
    let mut certs = HashMap::new();
    let mut owner = None;
    for s in &b.certs {
        let (id, c) = DeviceCert::open(s)?;
        if owner.get_or_insert_with(|| c.master.clone()) != &c.master {
            return Err(Error::Crypto("certificates from different identities".into()));
        }
        certs.insert(id, c);
    }
    let owner = owner.ok_or_else(|| bad("no device certificate"))?;
    out.identity = Some(hex::encode(owner.fingerprint()));

    let mut records: HashMap<Hash, Version> = HashMap::new();
    for s in &b.records {
        let v = Version::parse(s)?;
        let cert = certs.get(&v.cert_id).ok_or_else(|| bad("record signed by an unknown device"))?;
        cert.device.verify(&s.body, &s.sig)?;
        records.insert(s.id(), v);
    }
    let target = records.get(&b.target).ok_or_else(|| bad("target record missing"))?.clone();
    if records.values().any(|r| r.project != target.project) {
        return Err(bad("records from different projects"));
    }
    let mut todo = target.parents.clone();
    let mut seen = HashSet::new();
    while let Some(p) = todo.pop() {
        if seen.insert(p) {
            let r = records.get(&p).ok_or_else(|| bad("version chain is broken"))?;
            todo.extend(&r.parents);
        }
    }
    out.message = target.message.clone();
    out.total_files = target.file_count;

    // Files against the signed Merkle root.
    if b.files.is_empty() {
        return Err(bad("no files disclosed"));
    }
    if let Some(dir) = extract {
        let total = b.files.iter().fold(0u64, |a, f| a.saturating_add(f.entry.size));
        if total > policy.max_extract_bytes {
            return Err(Error::Input(format!("{total} bytes exceed the extraction limit")));
        }
        std::fs::create_dir(dir)?; // must not exist: nothing can be overwritten or followed
    }
    let (mut indices, mut paths, mut listed) = (HashSet::new(), HashSet::new(), HashSet::new());
    for f in &b.files {
        if !indices.insert(f.index) || !paths.insert(f.entry.path.clone()) {
            return Err(bad("duplicate file"));
        }
        if !crate::merkle::verify_path(f.entry.leaf(), f.index, target.file_count, &f.path, &target.root) {
            return Err(Error::Crypto(format!("{}: not part of the signed tree", f.entry.path)));
        }
        let name = format!("files/{}", f.index);
        let mut member = zip.by_name(&name)?.take(f.entry.size.saturating_add(1));
        let mut file = match extract {
            None => None,
            Some(dir) => {
                let p = dir.join(&f.entry.path);
                if let Some(parent) = p.parent() {
                    std::fs::create_dir_all(parent)?;
                }
                Some(std::fs::File::options().write(true).create_new(true).open(p)?)
            }
        };
        let (len, h2, h3) = digest_stream(&mut member, file.as_mut().map(|f| f as &mut dyn Write))?;
        if len != f.entry.size || h2 != f.entry.sha256 || h3 != f.entry.sha3 {
            return Err(Error::Crypto(format!("{}: content was changed", f.entry.path)));
        }
        out.files.push(FileReport { path: f.entry.path.clone(), size: f.entry.size });
        listed.insert(name);
    }
    for name in zip.file_names() {
        let name = name?;
        if !allowed_entry(&name, &listed) {
            return Err(bad(format!("bundle holds an uncovered extra entry: {name:?}")));
        }
    }
    if let Ok(member) = zip.by_name("verify.py") {
        let mut shipped = Vec::new();
        member.take(VERIFY_PY.len() as u64 + 1).read_to_end(&mut shipped)?;
        if shipped != VERIFY_PY.as_bytes() {
            out.notes.push("WARNING: the verify.py inside this bundle differs from this program's copy; do not run it".into());
        }
    }
    if (b.files.len() as u64) < target.file_count {
        out.notes.push(format!("partial disclosure: {} of {} files", b.files.len(), target.file_count));
    }

    // Other documents.
    let mut known: HashSet<Hash> = records.keys().copied().collect();
    let mut revoked = Vec::new();
    let mut external_proofs = Vec::new();
    let revocation = |s: &Signed| -> Result<Revoked> {
        let r = Revocation::open(s)?;
        if r.master != owner {
            return Err(bad("revocation from another identity"));
        }
        Ok(Revoked { cert: r.cert_id, created: r.created, doc: s.id() })
    };
    for s in &b.revocations {
        revoked.push(revocation(s)?);
    }
    for file in &policy.revocations {
        let (s, proofs) = decode_revocation_file(file)?;
        let r = revocation(&s)?;
        external_proofs.extend(proofs.into_iter().map(|p| (r.doc, p)));
        revoked.push(r);
    }
    known.extend(revoked.iter().map(|r| r.doc));

    let mut witnesses = Vec::new();
    let mut covers = Vec::new(); // (document that commits to a record, that record)
    for w in &b.witnesses {
        let (w, identity) = Witness::open(w)?;
        if !records.contains_key(&w.head) {
            return Err(bad("witness for an unknown version"));
        }
        covers.push((w.id(), w.head));
        known.insert(w.id());
        witnesses.push((w.id(), hex::encode(identity), identity == owner.fingerprint()));
    }
    for r in &b.renewals {
        let d = Renewal::decode(r)?;
        if !records.contains_key(&d.head) {
            return Err(bad("renewal for an unknown version"));
        }
        let id = crate::crypto::sha256(&[r]);
        covers.push((id, d.head));
        known.insert(id);
    }

    // Time evidence.
    let mut times: HashMap<Hash, (u64, String)> = HashMap::new();
    let mut pending = HashSet::new();
    let mut broken = Vec::new();
    for (id, p) in b.proofs.iter().chain(&external_proofs) {
        if !known.contains(id) {
            return Err(bad("proof for an unknown document"));
        }
        match eval(p, id, policy) {
            Eval::Confirmed(t, s) => {
                lower(&mut times, *id, (t, s));
            }
            Eval::Pending => {
                pending.insert(*id);
            }
            Eval::Unavailable(m) => out.notes.push(m),
            Eval::Bad(m) => broken.push(m),
        }
    }
    // A later document that commits to a version by hash also dates that version.
    for (doc, head) in &covers {
        if let Some(t) = times.get(doc).cloned() {
            lower(&mut times, *head, t);
        }
        if pending.contains(doc) {
            pending.insert(*head);
        }
    }
    // A version's proof also covers the versions before it. Earliest first, so that each
    // version is reached only once.
    let mut dated: Vec<(u64, Hash)> = records.keys().filter_map(|id| times.get(id).map(|t| (t.0, *id))).collect();
    dated.sort_unstable();
    for (_, id) in dated {
        let Some(t) = times.get(&id).cloned() else { continue };
        let mut todo = records[&id].parents.clone();
        while let Some(p) = todo.pop() {
            if lower(&mut times, p, t.clone()) {
                todo.extend(records.get(&p).into_iter().flat_map(|r| &r.parents));
            }
        }
    }
    let mut todo: Vec<Hash> = records.keys().filter(|id| pending.contains(*id)).copied().collect();
    while let Some(id) = todo.pop() {
        for p in records.get(&id).into_iter().flat_map(|r| &r.parents) {
            if pending.insert(*p) {
                todo.push(*p);
            }
        }
    }

    for (id, identity, own) in witnesses {
        if own {
            out.notes.push("a witness signature comes from the owner and adds no independence".into());
        }
        out.witnesses.push(WitnessReport { identity, proven_time: times.get(&id).map(|t| t.0) });
    }

    let proven = times.get(&b.target).cloned();
    // Proofs are unsigned evidence: a broken one adds nothing and takes nothing away
    // from another that holds. Alone, it is a sign of tampering.
    let backed = proven.is_some() || pending.contains(&b.target);
    for m in broken {
        if backed {
            out.notes.push(format!("ignored a broken time proof: {m}"));
        } else {
            out.problems.push(m);
        }
    }
    let mut doubt = false;
    for r in revoked.iter().filter(|r| r.cert == target.cert_id) {
        let cutoff = times.get(&r.doc).map_or(r.created, |t| t.0.min(r.created));
        match &proven {
            Some((t, _)) if t.saturating_add(CLOCK_MARGIN) < cutoff => {
                out.notes.push("signing device was revoked later; this proof is older".into())
            }
            Some((t, _)) if *t < cutoff => {
                out.notes.push("the time proof is too close to the revocation to tell which came first".into());
                doubt = true;
            }
            Some(_) => out.problems.push("signed by a revoked device and not proven to be older than the revocation".into()),
            None => {
                out.notes.push("signing device is revoked and no earlier time is proven".into());
                doubt = true;
            }
        }
    }

    out.proven_time = proven.as_ref().map(|t| t.0);
    out.time_source = proven.map(|t| t.1);
    out.verdict = if !out.problems.is_empty() {
        Verdict::Invalid
    } else if let Some(expected) = policy.fingerprint {
        if expected != owner.fingerprint() {
            out.problems.push("identity fingerprint does not match the one you were given".into());
            Verdict::Invalid
        } else if doubt {
            Verdict::Unverifiable
        } else if out.proven_time.is_some() {
            Verdict::Valid
        } else if pending.contains(&b.target) {
            Verdict::Pending
        } else {
            Verdict::Unverifiable
        }
    } else {
        out.notes.push("no expected identity fingerprint given: ownership cannot be checked".into());
        Verdict::Unverifiable
    };
    Ok(())
}

/// Check a bundle. With `extract`, the verified files are written into that new directory;
/// only those copies should be opened. It is removed again if verification fails.
pub fn verify<R: Read + Seek>(input: R, policy: &Policy, extract: Option<&Path>) -> Report {
    let mut out = Report {
        verdict: Verdict::Invalid,
        proven_time: None,
        time_source: None,
        identity: None,
        target: None,
        message: String::new(),
        files: Vec::new(),
        total_files: 0,
        witnesses: Vec::new(),
        problems: Vec::new(),
        notes: Vec::new(),
    };
    let existed = extract.is_some_and(Path::exists);
    if let Err(e) = run(input, policy, extract, &mut out) {
        out.verdict = Verdict::Invalid;
        out.proven_time = None;
        out.time_source = None;
        out.problems.push(e.to_string());
    }
    if let (Some(dir), false, Verdict::Invalid) = (extract, existed, out.verdict) {
        let _ = std::fs::remove_dir_all(dir);
    }
    out
}

/// `["proof/v1/revfile", signed revocation, proofs]`
pub fn encode_revocation_file(s: &Signed, proofs: &[Proof]) -> Vec<u8> {
    cbor::encode(&cbor::Value::A(vec![
        cbor::text("proof/v1/revfile"),
        s.to_value(),
        cbor::Value::A(proofs.iter().map(Proof::to_value).collect()),
    ]))
}

pub fn decode_revocation_file(b: &[u8]) -> Result<(Signed, Vec<Proof>)> {
    let v = cbor::decode(b)?;
    let f = v.fields(3)?;
    if f[0].t()? != "proof/v1/revfile" {
        return Err(bad("not a revocation file"));
    }
    Ok((Signed::from_value(&f[1])?, f[2].a()?.iter().map(Proof::from_value).collect::<Result<_>>()?))
}
