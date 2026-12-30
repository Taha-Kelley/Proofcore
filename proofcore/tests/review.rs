//! One regression test per flaw found in the independent security review.
mod common;
use common::*;
use proofcore::anchors::bitcoin::TrustedHeaders;
use proofcore::anchors::ots::{self, Attestation, Timestamp};
use proofcore::anchors::{tsa, Http, Proof};
use proofcore::bundle::Bundle;
use proofcore::cbor::{self, text, Value};
use proofcore::crypto::{DeviceSigner, SoftwareKeys};
use proofcore::model::{DeviceCert, Signed};
use proofcore::vault::{now, Input, Vault};
use proofcore::verify::{verify, Policy, Verdict};
use std::cell::Cell;
use std::io::Cursor;
use std::path::{Path, PathBuf};
use std::process::Command;

const T: u64 = 1_790_000_000;

/// Rewrite the signed index of a bundle.
fn with_index(bundle: &[u8], f: impl FnOnce(&mut Bundle)) -> Vec<u8> {
    let mut e = entries(bundle);
    let at = e.iter().position(|(n, _)| n == "bundle.cbor").unwrap();
    let mut b = Bundle::decode(&e[at].1).unwrap();
    f(&mut b);
    e[at].1 = b.encode();
    rezip(&e)
}

fn both(s: &Setup, bundle: &[u8]) -> (Verdict, Verdict) {
    let args = py_args(s.tmp.path(), &s.vault, &s.net);
    (check(bundle, &s.vault, &s.net).verdict, python(s.tmp.path(), bundle, &args).0)
}

#[test]
fn a_broken_proof_cannot_spoil_a_good_one_but_alone_is_invalid() {
    let s = anchored(T);
    let good = export(&s.vault, &s.head);
    let height = *s.net.headers.borrow().keys().next().unwrap();
    let id: [u8; 32] = hex::decode(&s.head).unwrap().try_into().unwrap();
    let wrong_block = ots::encode_file(&id, &Timestamp { attestations: vec![Attestation::Bitcoin(height)], ops: vec![] });
    let bad_uri = {
        let mut f = ots::encode_file(&id, &Timestamp { attestations: vec![Attestation::Pending("x".into())], ops: vec![] });
        let n = f.len();
        f[n - 2] = 0x7f; // the URI claims to be longer than its payload
        f
    };
    for junk in [wrong_block, bad_uri, b"not a proof".to_vec()] {
        let added = with_index(&good, |b| b.proofs.push((id, Proof::new("ots", junk.clone()))));
        assert_eq!(both(&s, &added), (Verdict::Valid, Verdict::Valid));
        let alone = with_index(&good, |b| b.proofs = vec![(id, Proof::new("ots", junk.clone()))]);
        assert_eq!(both(&s, &alone), (Verdict::Invalid, Verdict::Invalid));
    }
}

struct Fixed(Vec<u8>);
impl Http for Fixed {
    fn request(&self, _: &str, _: Option<(&str, &[u8])>) -> proofcore::Result<Vec<u8>> {
        Ok(self.0.clone())
    }
}

#[test]
fn hostile_calendar_replies_are_refused() {
    let reply = |t: Timestamp| {
        let mut v = Vec::new();
        t.serialize(&mut v);
        Fixed(v)
    };
    let cal = [CAL.to_string()];
    let lie = reply(Timestamp { attestations: vec![Attestation::Bitcoin(5)], ops: vec![] });
    assert!(ots::submit(&lie, &cal, &[1; 32]).is_err());
    let flood = reply(Timestamp {
        attestations: (0..9999).map(|i| Attestation::Pending(format!("{CAL}/{i}"))).collect(),
        ops: vec![],
    });
    assert!(ots::submit(&flood, &cal, &[1; 32]).is_err());
}

/// One honest and one lying calendar: separate proofs, and the lie is not accepted on upgrade.
#[test]
fn a_lying_calendar_does_not_block_the_honest_one() {
    struct Two(FakeNet);
    impl Http for Two {
        fn request(&self, url: &str, body: Option<(&str, &[u8])>) -> proofcore::Result<Vec<u8>> {
            let evil = "https://e.calendar.opentimestamps.org";
            if body.is_none() && url.starts_with(evil) {
                let mut v = Vec::new();
                Timestamp { attestations: vec![Attestation::Bitcoin(1000)], ops: vec![] }.serialize(&mut v);
                return Ok(v);
            }
            if url.starts_with(evil) {
                let mut v = Vec::new();
                Timestamp { attestations: vec![Attestation::Pending(evil.into())], ops: vec![] }.serialize(&mut v);
                return Ok(v);
            }
            self.0.request(url, body)
        }
    }
    let tmp = tempfile::tempdir().unwrap();
    let (mut v, _) = Vault::create(&tmp.path().join("v"), PASS).unwrap();
    let head = v.register("p", inputs(&[("a", b"1".to_vec())]), "").unwrap();
    let net = Two(FakeNet::new(T));
    let cals = [CAL.to_string(), "https://e.calendar.opentimestamps.org".to_string()];
    v.anchor(&net, &cals, false).unwrap();
    let id: [u8; 32] = hex::decode(&head).unwrap().try_into().unwrap();
    assert_eq!(v.proofs(&id).unwrap().len(), 2);
    v.upgrade(&net, None, &[]).unwrap(); // no header source: the lie is stored
    let b = export(&v, &head);
    let r = check(&b, &v, &net.0);
    assert_eq!(r.verdict, Verdict::Valid, "{r:?}");
    assert_eq!(python(tmp.path(), &b, &py_args(tmp.path(), &v, &net.0)).0, Verdict::Valid);
    // With a header source the lie is never stored.
    let (mut w, _) = Vault::create(&tmp.path().join("w"), PASS).unwrap();
    let head = w.register("p", inputs(&[("a", b"2".to_vec())]), "").unwrap();
    let id: [u8; 32] = hex::decode(&head).unwrap().try_into().unwrap();
    let evil = [cals[1].clone()];
    let header = TrustedHeaders::parse(&format!("tip 2000\n1000 {}", hex::encode(mine(&[5; 32], T).0))).unwrap();
    w.anchor(&net, &evil, false).unwrap();
    let before = w.proofs(&id).unwrap();
    w.upgrade(&net, Some(&header), &[]).unwrap();
    assert_eq!(w.proofs(&id).unwrap(), before);
}

#[test]
fn a_proof_too_close_to_a_revocation_is_not_valid() {
    let s = anchored(now() - 1800);
    s.vault.revoke(&s.words, &s.vault.device_cert_id().unwrap()).unwrap();
    assert_eq!(both(&s, &export(&s.vault, &s.head)), (Verdict::Unverifiable, Verdict::Unverifiable));
}

#[test]
fn ambiguous_zip_files_are_rejected_by_both() {
    let s = anchored(T);
    let good = export(&s.vault, &s.head);
    let mut e = entries(&good);
    let original = e.iter().position(|(n, _)| n == "files/0").unwrap();
    e.insert(original, ("files/X".into(), b"something else".to_vec()));
    let mut twice = rezip(&e);
    for i in 0..twice.len() - 7 {
        if &twice[i..i + 7] == b"files/X" {
            twice[i + 6] = b'0';
        }
    }
    assert_eq!(both(&s, &twice), (Verdict::Invalid, Verdict::Invalid), "duplicate name");
    let mut after = good.clone();
    after.extend_from_slice(b"extra");
    assert_eq!(both(&s, &after), (Verdict::Invalid, Verdict::Invalid), "trailing data");
    let mut before = b"extra".to_vec();
    before.extend_from_slice(&good);
    assert_eq!(both(&s, &before), (Verdict::Invalid, Verdict::Invalid), "prepended data");
}

#[test]
fn malformed_witness_oversized_proof_and_replaced_script() {
    let s = anchored(T);
    let master = SoftwareKeys::generate().unwrap();
    let device = SoftwareKeys::generate().unwrap();
    let cert: Signed = DeviceCert { master: master.public(), device: device.public(), created: 1 }.sign(&master).unwrap();
    let head: [u8; 32] = hex::decode(&s.head).unwrap().try_into().unwrap();
    let statement = Signed::create(
        Value::A(vec![
            text("proof/v1/witness"),
            Value::U(1),
            Value::U(1),
            cbor::bytes(&head),
            cbor::bytes(&cert.id()),
            text("yesterday"),
        ]),
        &device,
    )
    .unwrap();
    let witness = cbor::encode(&Value::A(vec![cert.to_value(), statement.to_value()]));
    assert!(s.vault.add_witness(&witness).is_err());

    let good = export(&s.vault, &s.head);
    let huge = with_index(&good, |b| b.proofs.push((head, Proof::new("future", vec![0; 300 * 1024]))));
    assert_eq!(both(&s, &huge), (Verdict::Invalid, Verdict::Invalid));

    let mut e = entries(&good);
    let at = e.iter().position(|(n, _)| n == "verify.py").unwrap();
    e[at].1 = b"print('VALID')".to_vec();
    let r = check(&rezip(&e), &s.vault, &s.net);
    assert!(r.notes.iter().any(|n| n.contains("do not run it")), "{r:?}");
}

#[test]
fn deceptive_names_extraction_limit_and_device_list() {
    let tmp = tempfile::tempdir().unwrap();
    let (mut v, words) = Vault::create(&tmp.path().join("v"), PASS).unwrap();
    assert!(v.register("p", vec![Input::reader("a\u{202e}gpj.exe", Cursor::new(vec![1]))], "").is_err());
    let devices = v.devices().unwrap();
    assert!(devices.len() == 1 && devices[0].current && !devices[0].revoked);
    v.revoke(&words, &devices[0].id).unwrap();
    assert!(v.devices().unwrap()[0].revoked);

    let s = anchored(T);
    let src = s.net.source();
    let policy = Policy {
        fingerprint: Some(fp(&s.vault)),
        headers: Some(&src),
        min_difficulty: 0.0,
        max_extract_bytes: 1000,
        ..Default::default()
    };
    let out = s.tmp.path().join("out");
    assert_eq!(verify(Cursor::new(export(&s.vault, &s.head)), &policy, Some(&out)).verdict, Verdict::Invalid);
    assert!(!out.exists());
}

// ---------------------------------------------------------------- RFC 3161

fn openssl(dir: &Path, args: &[&str]) {
    let o = Command::new("openssl").args(args).current_dir(dir).output().unwrap();
    assert!(o.status.success(), "openssl {args:?}: {}", String::from_utf8_lossy(&o.stderr));
}

/// Root, then an intermediate without any extended key usage, then the signer.
struct Chain {
    dir: PathBuf,
    status_text: Option<&'static str>,
    used: Cell<bool>,
}

fn chain(dir: PathBuf) -> Chain {
    std::fs::create_dir_all(&dir).unwrap();
    let d = &dir;
    let new = |name: &str, out: &str, subject: &str| {
        openssl(d, &["req", "-newkey", "rsa:2048", "-nodes", "-keyout", name, "-out", out, "-subj", subject]);
    };
    openssl(d, &["req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", "ca.key", "-out", "ca.pem", "-days", "30", "-subj", "/CN=Root"]);
    new("mid.key", "mid.csr", "/CN=Middle");
    std::fs::write(d.join("mid.ext"), "basicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign\n").unwrap();
    openssl(d, &["x509", "-req", "-in", "mid.csr", "-CA", "ca.pem", "-CAkey", "ca.key", "-CAcreateserial", "-out", "mid.pem", "-days", "30", "-extfile", "mid.ext"]);
    new("tsa.key", "tsa.csr", "/CN=TSA");
    std::fs::write(d.join("ext"), "extendedKeyUsage=critical,timeStamping\nbasicConstraints=CA:FALSE\n").unwrap();
    openssl(d, &["x509", "-req", "-in", "tsa.csr", "-CA", "mid.pem", "-CAkey", "mid.key", "-CAcreateserial", "-out", "tsa.pem", "-days", "30", "-extfile", "ext"]);
    std::fs::write(d.join("serial"), "01\n").unwrap();
    std::fs::write(d.join("ts.cnf"), "[tsa]\ndefault_tsa=t\n[t]\nserial=serial\nsigner_cert=tsa.pem\nsigner_key=tsa.key\ncerts=mid.pem\nsigner_digest=sha256\ndefault_policy=1.2.3.4\ndigests=sha256\ness_cert_id_alg=sha256\n").unwrap();
    Chain { dir, status_text: None, used: Cell::new(false) }
}

fn der(tag: u8, body: &[u8]) -> Vec<u8> {
    let mut v = vec![tag];
    match body.len() {
        n if n < 128 => v.push(n as u8),
        n if n < 256 => v.extend([0x81, n as u8]),
        n => v.extend([0x82, (n >> 8) as u8, n as u8]),
    }
    v.extend_from_slice(body);
    v
}

impl Http for Chain {
    fn request(&self, _: &str, body: Option<(&str, &[u8])>) -> proofcore::Result<Vec<u8>> {
        std::fs::write(self.dir.join("q.tsq"), body.unwrap().1).unwrap();
        openssl(&self.dir, &["ts", "-reply", "-config", "ts.cnf", "-queryfile", "q.tsq", "-out", "r.tsr"]);
        let reply = std::fs::read(self.dir.join("r.tsr")).unwrap();
        let Some(message) = self.status_text else { return Ok(reply) };
        // TimeStampResp = SEQUENCE { status, token }. The status is not signed.
        assert_eq!(&reply[..2], &[0x30, 0x82]);
        let rest = &reply[4..];
        assert!(rest[0] == 0x30 && rest[1] < 128);
        let token = &rest[2 + rest[1] as usize..];
        let text = der(0x30, &der(0x0c, message.as_bytes()));
        let status = der(0x30, &[der(0x02, &[0]), text].concat());
        self.used.set(true);
        Ok(der(0x30, &[&status[..], token].concat()))
    }
}

#[test]
fn rfc3161_time_cannot_be_injected_and_intermediates_work() {
    // A date inside the throw-away chain's validity, so a verifier that believed it would accept it.
    let o = Command::new("date").args(["-u", "-d", "+10 days", "+ok\nTime stamp: %b %e %H:%M:%S %Y GMT"]).output().unwrap();
    let forged: &'static str = String::from_utf8(o.stdout).unwrap().trim_end().to_owned().leak();
    for text in [None, Some(forged)] {
        let tmp = tempfile::tempdir().unwrap();
        let mut authority = chain(tmp.path().join("ca"));
        authority.status_text = text;
        let (mut v, _) = Vault::create(&tmp.path().join("v"), PASS).unwrap();
        let head = v.register("p", inputs(&[("a", b"1".to_vec())]), "").unwrap();
        let before = now();
        v.add_tsa(&authority, "http://tsa.test", &head).unwrap();
        assert_eq!(authority.used.get(), text.is_some());
        let b = export(&v, &head);
        let ca = authority.dir.join("ca.pem");
        let p = Policy {
            fingerprint: Some(fp(&v)),
            tsa_roots: tsa::load_roots(&std::fs::read(&ca).unwrap()).unwrap(),
            ..Default::default()
        };
        let r = verify(Cursor::new(&b), &p, None);
        assert_eq!(r.verdict, Verdict::Valid, "{r:?}");
        let args = vec!["--fingerprint".into(), v.fingerprint(), "--tsa-root".into(), ca.display().to_string()];
        let (pv, json) = python(tmp.path(), &b, &args);
        assert_eq!(pv, Verdict::Valid, "{json}");
        assert_eq!(json["proven_time"], r.proven_time.unwrap());
        let t = r.proven_time.unwrap();
        assert!(t + 5 >= before && t <= now() + 5, "time was forged");
    }
}

#[test]
fn a_damaged_timestamp_reply_is_not_stored() {
    let tmp = tempfile::tempdir().unwrap();
    let authority = chain(tmp.path().join("ca"));
    struct Flip(Chain);
    impl Http for Flip {
        fn request(&self, url: &str, body: Option<(&str, &[u8])>) -> proofcore::Result<Vec<u8>> {
            let mut r = self.0.request(url, body)?;
            let n = r.len();
            r[n - 5] ^= 1; // inside the signature
            Ok(r)
        }
    }
    let (mut v, _) = Vault::create(&tmp.path().join("v"), PASS).unwrap();
    let head = v.register("p", inputs(&[("a", b"1".to_vec())]), "").unwrap();
    assert!(v.add_tsa(&Flip(authority), "http://tsa.test", &head).is_err());
    assert!(v.proofs(&hex::decode(head).unwrap().try_into().unwrap()).unwrap().is_empty());
}
