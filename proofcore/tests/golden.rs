//! A bundle written by the first release must keep verifying in every later one.
//! `cargo test --release --test golden -- --ignored` rewrites it (only on a deliberate format change).
mod common;
use common::*;
use proofcore::anchors::bitcoin::TrustedHeaders;
use proofcore::verify::{verify, Policy, Verdict};
use std::io::Cursor;
use std::path::PathBuf;

fn dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("testdata/golden")
}

#[test]
#[ignore]
fn write_golden() {
    let s = anchored(1_798_000_000);
    std::fs::create_dir_all(dir()).unwrap();
    std::fs::write(dir().join("bundle.zip"), export(&s.vault, &s.head)).unwrap();
    std::fs::write(dir().join("headers.txt"), s.net.headers_text(10)).unwrap();
    std::fs::write(dir().join("fingerprint.txt"), s.vault.fingerprint()).unwrap();
}

#[test]
fn golden_bundle_still_verifies() {
    let bundle = std::fs::read(dir().join("bundle.zip")).unwrap();
    let headers = TrustedHeaders::parse(&std::fs::read_to_string(dir().join("headers.txt")).unwrap()).unwrap();
    let fp = std::fs::read_to_string(dir().join("fingerprint.txt")).unwrap();
    let policy = Policy {
        fingerprint: Some(hex::decode(&fp).unwrap().try_into().unwrap()),
        headers: Some(&headers),
        min_difficulty: 0.0,
        ..Default::default()
    };
    let r = verify(Cursor::new(&bundle), &policy, None);
    assert_eq!((r.verdict, r.proven_time, r.files.len()), (Verdict::Valid, Some(1_798_000_000), 3), "{r:?}");
    let args = vec![
        "--fingerprint".into(), fp,
        "--headers".into(), dir().join("headers.txt").display().to_string(),
        "--min-difficulty".into(), "0".into(),
    ];
    let tmp = tempfile::tempdir().unwrap();
    assert_eq!(python(tmp.path(), &bundle, &args).0, Verdict::Valid);
}
