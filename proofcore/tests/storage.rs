//! Data safety: interrupted creation and restore, damaged objects, large versions, and
//! output files.
mod common;
use common::*;
use proofcore::files::write_new;
use proofcore::vault::{Input, Vault};
use proofcore::verify::Verdict;
use proofcore::{backup, merkle, Error};
use std::fs;
use std::io::{Cursor, Read};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::path::{Path, PathBuf};

const T: u64 = 1_700_000_000;

fn names(dir: &Path, folder: &str) -> Vec<PathBuf> {
    let mut v: Vec<PathBuf> = fs::read_dir(dir.join(folder)).unwrap().map(|e| e.unwrap().path()).collect();
    v.sort();
    v
}
fn damage(path: &Path) {
    let mut b = fs::read(path).unwrap();
    let n = b.len();
    b[n - 3] ^= 0x55;
    fs::write(path, b).unwrap();
}
fn backup_of(v: &Vault) -> (Vec<u8>, Vec<String>) {
    let mut out = Vec::new();
    let missing = backup::create(v, &mut out).unwrap();
    (out, missing)
}

/// Stops the program, as a power cut would, after `left` bytes.
struct Cut<'a> {
    data: &'a [u8],
    left: usize,
}
impl Read for Cut<'_> {
    fn read(&mut self, out: &mut [u8]) -> std::io::Result<usize> {
        assert!(self.left > 0, "power cut");
        let n = out.len().min(self.left).min(self.data.len());
        out[..n].copy_from_slice(&self.data[..n]);
        self.data = &self.data[n..];
        self.left -= n;
        Ok(n)
    }
}

#[test]
fn a_restore_cut_off_anywhere_leaves_no_vault_and_can_be_run_again() {
    let s = anchored(T);
    let (file, missing) = backup_of(&s.vault);
    assert!(missing.is_empty(), "{missing:?}");
    let dir = s.tmp.path().join("restored");
    for i in 1..8 {
        let left = file.len() * i / 8;
        let cut = catch_unwind(AssertUnwindSafe(|| backup::restore(Cut { data: &file, left }, &s.words, &dir, PASS)));
        assert!(cut.is_err(), "the cut at {left} did not happen");
        assert!(Vault::open(&dir, PASS).is_err(), "a half restored vault opened (cut at {left})");
    }
    let v = backup::restore(&file[..], &s.words, &dir, PASS).unwrap();
    assert!(v.check(true).unwrap().is_empty());
    assert_eq!(v.projects().unwrap()[0].versions[0].evidence, "anchored");
    assert_eq!(check(&export(&v, &s.head), &v, &s.net).verdict, Verdict::Valid);
}

#[test]
fn what_an_interrupted_init_left_behind_is_cleared() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("v");
    fs::create_dir_all(dir.join("certs")).unwrap();
    fs::write(dir.join("unfinished"), b"").unwrap();
    fs::write(dir.join("certs").join("ab".repeat(32)), b"sealed under a lost key").unwrap();
    fs::write(dir.join("meta"), b"old").unwrap();
    fs::write(dir.join(".tmp-00"), b"old").unwrap();
    assert!(Vault::open(&dir, PASS).is_err());

    let (mut v, _) = Vault::create(&dir, PASS).unwrap();
    let head = v.register("p", inputs(&files()), "m").unwrap();
    assert!(v.check(true).unwrap().is_empty());
    assert_eq!(v.devices().unwrap().len(), 1);
    export(&v, &head);
    assert!(backup_of(&v).1.is_empty());
    assert!(!dir.join("unfinished").exists() && !dir.join(".tmp-00").exists());
}

#[test]
fn creation_and_restore_never_touch_a_folder_in_use() {
    let s = anchored(T);
    let (file, _) = backup_of(&s.vault);

    // Somebody's folder, with names the vault also uses.
    let mine = s.tmp.path().join("mine");
    fs::create_dir_all(mine.join("records")).unwrap();
    for n in ["meta", "device", "records/notes"] {
        fs::write(mine.join(n), b"my own file").unwrap();
    }
    assert!(matches!(Vault::create(&mine, PASS), Err(Error::Input(_))));
    assert!(matches!(backup::restore(&file[..], &s.words, &mine, PASS), Err(Error::Input(_))));
    for n in ["meta", "device", "records/notes"] {
        assert_eq!(fs::read(mine.join(n)).unwrap(), b"my own file");
    }

    // Another vault: neither call may remove or change it.
    let other = s.tmp.path().join("other");
    let (mut o, _) = Vault::create(&other, PASS).unwrap();
    let head = o.register("keep", inputs(&files()), "").unwrap();
    assert!(backup::restore(&file[..], &s.words, &other, PASS).is_err(), "restore into an open vault");
    drop(o);
    assert!(backup::restore(&file[..], &s.words, &other, PASS).is_err(), "restore into a closed vault");
    assert!(Vault::create(&other, PASS).is_err());
    let o = Vault::open(&other, PASS).unwrap();
    assert!(o.check(true).unwrap().is_empty());
    export(&o, &head);

    // A failed restore removes a folder it made, and keeps one it was given.
    let cut = &file[..file.len() - 5];
    let made = s.tmp.path().join("made");
    assert!(backup::restore(cut, &s.words, &made, PASS).is_err());
    assert!(!made.exists());
    let given = s.tmp.path().join("given");
    fs::create_dir(&given).unwrap();
    assert!(backup::restore(cut, &s.words, &given, PASS).is_err());
    assert!(given.is_dir() && Vault::open(&given, PASS).is_err());
    backup::restore(&file[..], &s.words, &given, PASS).unwrap();
}

#[test]
fn a_project_is_not_lost_when_saving_it_failed_once() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("v");
    let (mut v, _) = Vault::create(&dir, PASS).unwrap();
    let meta = fs::read(dir.join("meta")).unwrap();
    fs::remove_file(dir.join("meta")).unwrap();
    fs::create_dir(dir.join("meta")).unwrap(); // the next save of `meta` fails
    assert!(v.register("thesis", inputs(&files()), "").is_err());
    fs::remove_dir(dir.join("meta")).unwrap();
    fs::write(dir.join("meta"), meta).unwrap();
    let head = v.register("thesis", inputs(&files()), "").unwrap();
    drop(v);
    let v = Vault::open(&dir, PASS).unwrap();
    let p = v.projects().unwrap();
    assert_eq!((p.len(), p[0].name.as_str(), p[0].versions[0].head.as_str()), (1, "thesis", head.as_str()));
}

#[test]
fn a_damaged_object_is_named_and_the_rest_stays_usable() {
    let mut s = anchored(T);
    let dir = s.tmp.path().join("v");
    let other = s.vault.register("other", inputs(&[("alone", b"alone".to_vec())]), "").unwrap();
    assert!(s.vault.check(true).unwrap().is_empty());

    // A timestamp proof: everything still lists and exports, without that proof.
    let proof = names(&dir, "proofs")[0].clone();
    let good = fs::read(&proof).unwrap();
    damage(&proof);
    assert_eq!(s.vault.projects().unwrap().len(), 2);
    export(&s.vault, &s.head);
    assert!(s.vault.check(false).unwrap().iter().any(|m| m.starts_with("proofs/")));
    assert!(!backup_of(&s.vault).1.is_empty());
    // Anchoring again sets the damaged file aside instead of writing over it.
    anchor(&s.vault, &s.net);
    assert!(proof.with_extension("damaged").exists() && s.vault.check(false).unwrap().is_empty());
    fs::write(&proof, good).unwrap();

    // A version record of another project.
    let record = dir.join("records").join(&other);
    let good = fs::read(&record).unwrap();
    damage(&record);
    assert_eq!(s.vault.projects().unwrap()[0].versions.len(), 1);
    export(&s.vault, &s.head);
    assert!(matches!(s.vault.export(&other, None, Cursor::new(Vec::new())), Err(Error::Crypto(_))));
    assert!(s.vault.check(false).unwrap().iter().any(|m| m.contains(&other)));
    let (file, missing) = backup_of(&s.vault);
    assert!(!missing.is_empty());
    let restored = backup::restore(&file[..], &s.words, &s.tmp.path().join("r1"), PASS).unwrap();
    export(&restored, &s.head);
    drop(restored);
    fs::write(&record, good).unwrap();

    // The stored copy of one file.
    let blobs = names(&dir, "blobs");
    let big = blobs.iter().max_by_key(|p| fs::metadata(p).unwrap().len()).unwrap();
    damage(big);
    let found = s.vault.check(true).unwrap();
    assert!(found.len() == 1 && found[0].contains("app/data.bin"), "{found:?}");
    let failed = s.vault.export(&s.head, None, Cursor::new(Vec::new())).unwrap_err().to_string();
    assert!(failed.contains("app/data.bin"), "{failed}");
    s.vault.export(&s.head, Some(&["app/main.rs".into()]), Cursor::new(Vec::new())).unwrap();
    let (file, missing) = backup_of(&s.vault);
    assert!(missing.len() == 1 && missing[0].contains("app/data.bin"), "{missing:?}");
    let restored = backup::restore(&file[..], &s.words, &s.tmp.path().join("r2"), PASS).unwrap();
    restored.export(&other, None, Cursor::new(Vec::new())).unwrap();
    restored.export(&s.head, Some(&["app/main.rs".into()]), Cursor::new(Vec::new())).unwrap();
}

#[test]
fn a_lost_file_list_or_earlier_version_is_reported() {
    let mut s = anchored(T);
    let dir = s.tmp.path().join("v");
    let second = s.vault.register("demo", inputs(&[("b", b"b".to_vec())]), "").unwrap();
    fs::remove_file(dir.join("manifests").join(&second)).unwrap();
    assert!(!s.vault.check(false).unwrap().is_empty());
    assert!(!backup_of(&s.vault).1.is_empty());
    export(&s.vault, &s.head);

    fs::remove_file(dir.join("records").join(&s.head)).unwrap();
    assert!(s.vault.check(false).unwrap().iter().any(|m| m.contains("earlier version")));
    assert!(s.vault.export(&second, None, Cursor::new(Vec::new())).is_err());

    fs::remove_dir_all(dir.join("records")).unwrap();
    assert!(!backup_of(&s.vault).1.is_empty(), "an empty backup was called complete");
}

#[test]
fn the_current_certificate_is_repaired_when_the_vault_opens() {
    let s = anchored(T);
    let dir = s.tmp.path().join("v");
    drop(s.vault);
    damage(&names(&dir, "certs")[0]);
    let v = Vault::open(&dir, PASS).unwrap();
    assert!(v.check(true).unwrap().is_empty());
}

#[test]
fn the_vault_itself_cannot_be_registered() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("v");
    let (mut v, _) = Vault::create(&dir, PASS).unwrap();
    for name in ["device", "vault.cbor"] {
        let r = v.register("p", vec![Input::file("x", dir.join(name))], "");
        assert!(matches!(r, Err(Error::Input(_))), "{name}");
    }
    let gone = v.register("p", vec![Input::file("notes.txt", tmp.path().join("nothing"))], "");
    assert!(gone.unwrap_err().to_string().contains("notes.txt"));
    assert!(v.projects().unwrap().is_empty());
}

#[test]
fn a_backup_holds_each_file_once() {
    let tmp = tempfile::tempdir().unwrap();
    let (mut v, words) = Vault::create(&tmp.path().join("v"), PASS).unwrap();
    let data = vec![7u8; 1_000_000];
    let heads: Vec<String> =
        (0..4).map(|i| v.register("p", inputs(&[("big", data.clone())]), &i.to_string()).unwrap()).collect();
    let (file, missing) = backup_of(&v);
    assert!(missing.is_empty() && file.len() < 1_200_000, "{} bytes", file.len());
    let r = backup::restore(&file[..], &words, &tmp.path().join("r"), PASS).unwrap();
    for h in &heads {
        export(&r, h);
    }
}

#[test]
fn an_output_file_is_complete_or_absent() {
    let tmp = tempfile::tempdir().unwrap();
    let out = tmp.path().join("bundle.zip");
    let failed = write_new(&out, |f| {
        std::io::Write::write_all(f, b"half")?;
        Err::<(), _>(Error::Input("disk full".into()))
    });
    assert!(failed.is_err() && fs::read_dir(tmp.path()).unwrap().count() == 0);
    write_new(&out, |f| Ok(std::io::Write::write_all(f, b"whole")?)).unwrap();
    assert!(write_new(&out, |f| Ok(std::io::Write::write_all(f, b"other")?)).is_err());
    assert_eq!(fs::read(&out).unwrap(), b"whole");
    assert_eq!(fs::read_dir(tmp.path()).unwrap().count(), 1);
}

#[test]
fn paths_built_together_match_paths_built_one_by_one() {
    let leaves: Vec<[u8; 32]> = (0..200u32).map(|i| merkle::leaf_hash(&i.to_le_bytes())).collect();
    for n in 1..=leaves.len() {
        let all: Vec<usize> = (0..n).collect();
        for (i, p) in merkle::paths(&leaves[..n], &all).into_iter().enumerate() {
            assert_eq!(p, merkle::path(&leaves[..n], i), "size {n}, leaf {i}");
        }
    }
}

#[test]
fn a_version_too_large_to_be_exported_is_refused() {
    let tmp = tempfile::tempdir().unwrap();
    let (mut v, _) = Vault::create(&tmp.path().join("v"), PASS).unwrap();
    let long = "d".repeat(200);
    let many = (0..100_000)
        .map(|i| Input::reader(format!("{long}/{long}/{long}/{long}/{long}/{i}"), Cursor::new(Vec::new())))
        .collect();
    let e = v.register("p", many, "").unwrap_err().to_string();
    assert!(e.contains("too many files"), "{e}");
    assert!(v.projects().unwrap().is_empty());
}

/// Both verifiers must still read a version far larger than the old limit of the decoder.
fn large(count: usize) {
    let tmp = tempfile::tempdir().unwrap();
    let (mut v, words) = Vault::create(&tmp.path().join("v"), PASS).unwrap();
    let inputs = (0..count).map(|i| Input::reader(format!("src/{i:06}.txt"), Cursor::new(b"same".to_vec()))).collect();
    let head = v.register("big", inputs, "").unwrap();
    let net = FakeNet::new(T);
    anchor(&v, &net);
    let bundle = export(&v, &head);
    let report = check(&bundle, &v, &net);
    assert_eq!((report.verdict, report.files.len()), (Verdict::Valid, count), "{:?}", report.problems);
    let (verdict, json) = python(tmp.path(), &bundle, &py_args(tmp.path(), &v, &net));
    assert_eq!(verdict, Verdict::Valid, "{json}");
    let (file, missing) = backup_of(&v);
    assert!(missing.is_empty());
    let r = backup::restore(&file[..], &words, &tmp.path().join("r"), PASS).unwrap();
    assert_eq!(r.projects().unwrap()[0].versions[0].file_count, count as u64);
}

#[test]
fn twenty_five_thousand_files_round_trip() {
    large(25_000);
}

/// More entries than a classic zip holds. Slow: `cargo test --release -- --ignored seventy`.
#[test]
#[ignore]
fn seventy_thousand_files_round_trip() {
    large(70_000);
}

/// A process being started holds a copy of every open file for a moment. The lock must not
/// outlive the vault because of that.
#[test]
fn the_lock_is_released_at_once_even_while_processes_start() {
    use std::sync::atomic::{AtomicBool, Ordering};
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("v");
    drop(Vault::create(&dir, PASS).unwrap());
    let stop = AtomicBool::new(false);
    std::thread::scope(|s| {
        for _ in 0..4 {
            s.spawn(|| {
                while !stop.load(Ordering::Relaxed) {
                    let _ = std::process::Command::new("true").status();
                }
            });
        }
        let failed = (0..100).filter_map(|_| Vault::open(&dir, PASS).err()).map(|e| e.to_string()).next();
        stop.store(true, Ordering::Relaxed);
        assert_eq!(failed, None);
    });
}
