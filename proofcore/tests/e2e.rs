mod common;
use common::*;
use proofcore::anchors::bitcoin::{TrustedHeaders, MAX_FUTURE_SECONDS};
use proofcore::network::NetworkState;
use proofcore::vault::{now, Input, Vault};
use proofcore::verify::{verify, Policy, Verdict};
use proofcore::{backup, Error};
use std::io::Cursor;

const T: u64 = 1_790_000_000;

#[test]
fn valid_bundle_in_both_verifiers_and_extraction_is_exact() {
    let s = anchored(T);
    let b = export(&s.vault, &s.head);
    let r = check(&b, &s.vault, &s.net);
    assert_eq!(r.verdict, Verdict::Valid, "{r:?}");
    assert_eq!(r.proven_time, Some(T));
    assert_eq!(r.files.len(), 3);

    let out = s.tmp.path().join("out");
    let src = s.net.source();
    let policy = Policy { fingerprint: Some(fp(&s.vault)), headers: Some(&src), min_difficulty: 0.0, ..Default::default() };
    assert_eq!(verify(Cursor::new(&b), &policy, Some(&out)).verdict, Verdict::Valid);
    for (name, data) in files() {
        assert_eq!(std::fs::read(out.join(name)).unwrap(), data, "{name}");
    }
    // Refuses to write into a folder that already exists, and leaves it alone.
    assert_eq!(verify(Cursor::new(&b), &policy, Some(&out)).verdict, Verdict::Invalid);
    assert!(out.join("app/main.rs").exists());

    let (v, json) = python(s.tmp.path(), &b, &py_args(s.tmp.path(), &s.vault, &s.net));
    assert_eq!(v, Verdict::Valid, "{json}");
    assert_eq!(json["proven_time"], T);
    assert_eq!(json["identity"], s.vault.fingerprint());
}

#[test]
fn doubt_is_never_valid() {
    let s = anchored(T);
    let b = export(&s.vault, &s.head);
    let src = s.net.source();
    let base = || Policy { fingerprint: Some(fp(&s.vault)), headers: Some(&src), min_difficulty: 0.0, ..Default::default() };
    let run = |p: &Policy| verify(Cursor::new(&b), p, None).verdict;

    assert_eq!(run(&Policy { fingerprint: None, ..base() }), Verdict::Unverifiable);
    assert_eq!(run(&Policy { fingerprint: Some([1; 32]), ..base() }), Verdict::Invalid);
    assert_eq!(run(&Policy { headers: None, ..base() }), Verdict::Unverifiable);
    // Production difficulty floor rejects an easy block.
    assert_eq!(run(&Policy { min_difficulty: 1e12, ..base() }), Verdict::Unverifiable);
    let few = TrustedHeaders::parse(&s.net.headers_text(3)).unwrap();
    assert_eq!(run(&Policy { headers: Some(&few), ..base() }), Verdict::Pending);
    // A source whose block at that height is different.
    let h = *s.net.headers.borrow().keys().next().unwrap();
    let lie = TrustedHeaders::parse(&format!("{h} {}", hex::encode(mine(&[3; 32], T).0))).unwrap();
    assert_eq!(run(&Policy { headers: Some(&lie), ..base() }), Verdict::Invalid);
}

#[test]
fn headers_must_be_linked_and_tip_must_match() {
    let s = anchored(T);
    let b = export(&s.vault, &s.head);
    let h = *s.net.headers.borrow().get(&1000).unwrap();
    let hhex = hex::encode(h.0);
    let run = |text: &str| {
        let src = TrustedHeaders::parse(text).unwrap();
        let p = Policy { fingerprint: Some(fp(&s.vault)), headers: Some(&src), min_difficulty: 0.0, ..Default::default() };
        verify(Cursor::new(&b), &p, None).verdict
    };
    // A self-declared tip above the headers present is refused, and duplicate heights too.
    assert!(TrustedHeaders::parse(&format!("tip 1009\n1000 {hhex}\n")).is_err());
    assert!(TrustedHeaders::parse(&format!("1000 {hhex}\n1000 {hhex}\n")).is_err());
    assert_eq!(run(&format!("1000 {hhex}\n")), Verdict::Pending);
    // Five linked headers give five confirmations; one more gives six.
    let mut text = format!("1000 {hhex}\n");
    let mut prev = h;
    for height in 1001..=1004 {
        let next = mine_after(&prev, &[0; 32], prev.time() + 1);
        text += &format!("{height} {}\n", hex::encode(next.0));
        prev = next;
    }
    assert_eq!(run(&text), Verdict::Pending);
    let next = mine_after(&prev, &[0; 32], prev.time() + 1);
    text += &format!("1005 {}\n", hex::encode(next.0));
    assert_eq!(run(&text), Verdict::Valid);
    // A header timestamp far in the future is not accepted.
    let future = mine(h.merkle_root(), now() + MAX_FUTURE_SECONDS + 1);
    assert_eq!(run(&format!("1000 {}\n", hex::encode(future.0))), Verdict::Unverifiable);
}

/// Flip two bits in every byte of the signed index: no change may alter what is VALID.
#[test]
fn tampering_with_the_index_never_changes_a_valid_result() {
    let s = anchored(T);
    let b = export(&s.vault, &s.head);
    let good = check(&b, &s.vault, &s.net);
    // Keep only what verification reads, to make each round fast.
    let parts: Vec<_> = entries(&b).into_iter().filter(|(n, _)| n == "bundle.cbor" || n.starts_with("files/")).collect();
    let at = parts.iter().position(|(n, _)| n == "bundle.cbor").unwrap();
    let index = parts[at].1.clone();
    let src = s.net.source();
    let policy = Policy { fingerprint: Some(fp(&s.vault)), headers: Some(&src), min_difficulty: 0.0, ..Default::default() };
    // The tail holds the time proofs, which are evidence rather than signed content.
    let proofs_len: usize = s.vault.proofs(&hex::decode(&s.head).unwrap().try_into().unwrap()).unwrap()[0].data.len();
    let signed_region = index.len() - proofs_len - 48;

    let mut still_valid = 0;
    let mut work = parts.clone();
    for i in 0..index.len() {
        for mask in [0x01u8, 0x80] {
            work[at].1 = index.clone();
            work[at].1[i] ^= mask;
            let r = verify(Cursor::new(rezip(&work)), &policy, None);
            if r.verdict == Verdict::Valid {
                still_valid += 1;
                assert!(i >= signed_region, "byte {i} of {} is unprotected", index.len());
                assert_eq!((r.proven_time, &r.identity, &r.target), (good.proven_time, &good.identity, &good.target));
                assert_eq!(r.message, good.message);
                let names = |x: &proofcore::verify::Report| x.files.iter().map(|f| (f.path.clone(), f.size)).collect::<Vec<_>>();
                assert_eq!(names(&r), names(&good));
            }
        }
    }
    println!("index bytes: {}, flips: {}, still valid (proof metadata only): {still_valid}", index.len(), index.len() * 2);
}

#[test]
fn file_changes_and_extra_entries_are_rejected_by_both_verifiers() {
    let s = anchored(T);
    let e = entries(&export(&s.vault, &s.head));
    let args = py_args(s.tmp.path(), &s.vault, &s.net);
    let both = |e: &[(String, Vec<u8>)], what: &str| {
        let z = rezip(e);
        assert_eq!(check(&z, &s.vault, &s.net).verdict, Verdict::Invalid, "rust: {what}");
        assert_eq!(python(s.tmp.path(), &z, &args).0, Verdict::Invalid, "python: {what}");
    };
    for i in 0..e.len() {
        if !e[i].0.starts_with("files/") {
            continue;
        }
        let mut m = e.clone();
        let mid = m[i].1.len() / 2;
        m[i].1[mid] ^= 1;
        both(&m, "one flipped bit");
        let mut m = e.clone();
        m[i].1.push(0);
        both(&m, "appended byte");
        let mut m = e.clone();
        m[i].1.pop();
        both(&m, "truncated");
        let mut m = e.clone();
        m.remove(i);
        both(&m, "missing file");
    }
    for name in ["files/99", "files/../../x", "secret.txt", "../evil"] {
        let mut m = e.clone();
        m.push((name.into(), b"x".to_vec()));
        both(&m, name);
    }
    // Sampled index corruption: Python must agree that none of it is silently accepted.
    let at = e.iter().position(|(n, _)| n == "bundle.cbor").unwrap();
    let len = e[at].1.len();
    for i in (0..len - 600).step_by(len / 40) {
        let mut m = e.clone();
        m[at].1[i] ^= 4;
        both(&m, &format!("index byte {i}"));
    }
}

#[test]
fn partial_disclosure() {
    let s = anchored(T);
    let mut c = Cursor::new(Vec::new());
    s.vault.export(&s.head, Some(&["app/main.rs".to_string()]), &mut c).unwrap();
    let b = c.into_inner();
    let r = check(&b, &s.vault, &s.net);
    assert_eq!((r.verdict, r.files.len(), r.total_files), (Verdict::Valid, 1, 3), "{r:?}");
    let secret = "Héllo wörld ✓".as_bytes();
    assert!(!entries(&b).iter().any(|(_, d)| d.windows(secret.len()).any(|w| w == secret)), "hidden file leaked");
    assert_eq!(python(s.tmp.path(), &b, &py_args(s.tmp.path(), &s.vault, &s.net)).0, Verdict::Valid);
}

#[test]
fn later_timestamp_covers_earlier_versions_and_states_are_reported() {
    let tmp = tempfile::tempdir().unwrap();
    let (mut v, _) = Vault::create(&tmp.path().join("v"), PASS).unwrap();
    let net = FakeNet::new(T);
    let first = v.register("p", inputs(&[("a", b"1".to_vec())]), "v1").unwrap();
    assert_eq!(check(&export(&v, &first), &v, &net).verdict, Verdict::Unverifiable);
    v.anchor(&net, &[CAL.to_string()], false).unwrap();
    assert_eq!(check(&export(&v, &first), &v, &net).verdict, Verdict::Pending);
    assert_eq!(v.projects().unwrap()[0].versions[0].evidence, "pending");

    let tmp2 = tempfile::tempdir().unwrap();
    let (mut w, _) = Vault::create(&tmp2.path().join("v"), PASS).unwrap();
    let a = w.register("p", inputs(&[("a", b"1".to_vec())]), "v1").unwrap();
    let b = w.register("p", inputs(&[("a", b"2".to_vec())]), "v2").unwrap();
    assert_eq!(w.projects().unwrap()[0].versions.iter().filter(|x| x.parents == vec![a.clone()]).count(), 1);
    // Anchor only the second version.
    w.anchor(&net, &[CAL.to_string()], false).unwrap();
    std::fs::remove_file(tmp2.path().join("v/proofs").join(&a)).unwrap();
    w.upgrade(&net, None, &[]).unwrap();
    let r = check(&export(&w, &a), &w, &net);
    assert_eq!(r.verdict, Verdict::Valid, "{r:?}");
    assert_eq!(check(&export(&w, &b), &w, &net).verdict, Verdict::Valid);
    assert!(w.projects().unwrap()[0].versions.iter().all(|x| x.evidence == "anchored"));
    assert_eq!(python(tmp2.path(), &export(&w, &a), &py_args(tmp2.path(), &w, &net)).0, Verdict::Valid);
}

#[test]
fn revocation_cuts_off_later_signatures_only() {
    for (time, expected) in [(now() - 10_000, Verdict::Valid), (now() + 7_000, Verdict::Invalid)] {
        let s = anchored(time);
        let file = s.vault.revoke(&s.words, &s.vault.device_cert_id().unwrap()).unwrap();
        let src = s.net.source();
        let bundle = export(&s.vault, &s.head);
        assert_eq!(check(&bundle, &s.vault, &s.net).verdict, expected, "revocation inside bundle");
        assert_eq!(
            python(s.tmp.path(), &bundle, &py_args(s.tmp.path(), &s.vault, &s.net)).0,
            expected,
            "python"
        );
        // A thief strips the revocation; the verifier still has the owner's file.
        let clean = anchored(time);
        let without = export(&clean.vault, &clean.head);
        let rev = clean.vault.revoke(&clean.words, &clean.vault.device_cert_id().unwrap()).unwrap();
        let src2 = clean.net.source();
        let p = Policy {
            fingerprint: Some(fp(&clean.vault)),
            headers: Some(&src2),
            min_difficulty: 0.0,
            revocations: vec![rev],
            ..Default::default()
        };
        assert_eq!(verify(Cursor::new(&without), &p, None).verdict, expected, "external revocation");
        drop((src, file));
    }
    // Another identity cannot revoke.
    let a = anchored(T);
    let b = anchored(T);
    assert!(a.vault.revoke(&b.words, &a.vault.device_cert_id().unwrap()).is_err());
}

#[test]
fn witness_and_renewal() {
    let s = anchored(T);
    let other = anchored(T);
    let w = other.vault.witness(&s.head).unwrap();
    assert_eq!(s.vault.add_witness(&w).unwrap(), other.vault.fingerprint());
    s.vault.renew(&s.head).unwrap();
    anchor(&s.vault, &s.net);
    let b = export(&s.vault, &s.head);
    let r = check(&b, &s.vault, &s.net);
    assert_eq!(r.verdict, Verdict::Valid, "{r:?}");
    assert_eq!(r.witnesses[0].identity, other.vault.fingerprint());
    assert!(r.witnesses[0].proven_time.is_some());
    assert_eq!(python(s.tmp.path(), &b, &py_args(s.tmp.path(), &s.vault, &s.net)).0, Verdict::Valid);
}

#[test]
fn backup_restore_keeps_every_project() {
    let s = anchored(T);
    let old_bundle = export(&s.vault, &s.head);
    let old_device = s.vault.device_cert_id().unwrap();
    let mut file = Vec::new();
    backup::create(&s.vault, &mut file).unwrap();
    assert!(!file.windows(9).any(|w| w == b"fn main()"), "backup is not encrypted");

    let dir = s.tmp.path().join("restored");
    let wrong = proofcore::vault::generate_recovery_words().unwrap();
    assert!(backup::restore(&file[..], &wrong, &dir, PASS).is_err());
    assert!(!dir.exists());
    for cut in [file.len() - 1, file.len() / 2, 20] {
        assert!(backup::restore(&file[..cut], &s.words, &dir, PASS).is_err(), "truncated at {cut}");
        assert!(!dir.exists());
    }
    let mut broken = file.clone();
    let mid = broken.len() / 2;
    broken[mid] ^= 1;
    assert!(backup::restore(&broken[..], &s.words, &dir, PASS).is_err());

    let mut v = backup::restore(&file[..], &s.words, &dir, "another good passphrase").unwrap();
    assert_eq!(v.fingerprint(), s.vault.fingerprint());
    assert_ne!(v.device_cert_id().unwrap(), old_device);
    assert_eq!(v.projects().unwrap()[0].versions[0].head, s.head);
    assert_eq!(check(&export(&v, &s.head), &v, &s.net).verdict, Verdict::Valid);
    assert_eq!(check(&old_bundle, &v, &s.net).verdict, Verdict::Valid);
    let next = v.register("demo", inputs(&[("new", b"x".to_vec())]), "after restore").unwrap();
    anchor(&v, &s.net);
    assert_eq!(check(&export(&v, &next), &v, &s.net).verdict, Verdict::Valid);
}

#[test]
fn halt_blocks_only_new_registrations() {
    let mut s = anchored(T);
    let stale = [T - 200_000; 3];
    assert_eq!(s.vault.update_network(&stale[..2], T).unwrap(), NetworkState::Offline);
    assert_eq!(s.vault.update_network(&[], T).unwrap(), NetworkState::Offline);
    s.vault.register("demo", inputs(&[("a", b"1".to_vec())]), "offline is allowed").unwrap();
    assert_eq!(s.vault.update_network(&stale, T).unwrap(), NetworkState::Suspended);
    assert!(matches!(s.vault.register("demo", inputs(&[("a", b"2".to_vec())]), ""), Err(Error::Suspended)));
    // Losing connectivity or one lying source does not lift it.
    assert_eq!(s.vault.update_network(&[], T).unwrap(), NetworkState::Suspended);
    assert_eq!(s.vault.update_network(&[T], T).unwrap(), NetworkState::Suspended);
    assert_eq!(s.vault.update_network(&[T, T - 200_000, T - 200_000], T).unwrap(), NetworkState::Suspended);
    // Everything else keeps working, also after reopening.
    let dir = s.tmp.path().join("v");
    drop(s.vault);
    let mut v = Vault::open(&dir, PASS).unwrap();
    assert_eq!(v.network_state(), NetworkState::Suspended);
    assert_eq!(check(&export(&v, &s.head), &v, &s.net).verdict, Verdict::Valid);
    let mut file = Vec::new();
    backup::create(&v, &mut file).unwrap();
    assert_eq!(v.update_network(&[T, T, T - 200_000], T).unwrap(), NetworkState::Normal);
}

#[test]
fn storage_rejects_bad_input_and_wrong_secrets() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("v");
    assert!(Vault::create(&dir, "short").is_err());
    let (mut v, _) = Vault::create(&dir, PASS).unwrap();
    for bad in ["../x", "/etc/passwd", "a//b", "a/./b", "c:\\x", "", "a\nb", "CON", "NUL.txt", "a.", "a ", "com1"] {
        assert!(v.register("p", vec![Input::reader(bad, Cursor::new(vec![1]))], "").is_err(), "{bad:?}");
    }
    let two = |a: &str, b: &str| inputs(&[]).into_iter().chain([a, b].map(|n| Input::reader(n, Cursor::new(vec![1])))).collect();
    assert!(v.register("p", two("A", "a"), "").is_err());
    assert!(v.register("p", two("a/b", "a"), "").is_err());
    v.register("p", inputs(&[("secret-name.txt", b"SECRET-CONTENT".to_vec())]), "SECRET-MESSAGE").unwrap();
    // Nothing readable on disk.
    fn scan(d: &std::path::Path) {
        for e in std::fs::read_dir(d).unwrap().map(|e| e.unwrap()) {
            if e.path().is_dir() {
                scan(&e.path());
            } else {
                let b = std::fs::read(e.path()).unwrap();
                for s in ["SECRET-CONTENT", "SECRET-MESSAGE", "secret-name"] {
                    assert!(!b.windows(s.len()).any(|w| w == s.as_bytes()), "{s} in {:?}", e.path());
                }
            }
        }
    }
    scan(&dir);
    assert!(Vault::open(&dir, PASS).is_err(), "second process must be locked out");
    drop(v);
    assert!(matches!(Vault::open(&dir, "wrong passphrase here"), Err(Error::Unlock)));
    Vault::open(&dir, PASS).unwrap();
}
