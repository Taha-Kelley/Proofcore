//! RFC 3161 against a real `openssl ts` authority with a throw-away root.
mod common;
use common::*;
use proofcore::anchors::{tsa, Http};
use proofcore::vault::{now, Vault};
use proofcore::verify::{verify, Policy, Verdict};
use std::io::Cursor;
use std::path::{Path, PathBuf};
use std::process::Command;

fn openssl(dir: &Path, args: &[&str]) {
    let o = Command::new("openssl").args(args).current_dir(dir).output().unwrap();
    assert!(o.status.success(), "openssl {args:?}: {}", String::from_utf8_lossy(&o.stderr));
}

struct Authority {
    dir: PathBuf,
}

impl Authority {
    fn new(dir: PathBuf, key: &[&str]) -> Self {
        std::fs::create_dir_all(&dir).unwrap();
        let d = &dir;
        let ca = [&["req", "-x509"][..], key, &["-nodes", "-keyout", "ca.key", "-out", "ca.pem", "-days", "30", "-subj", "/CN=Test Root"]].concat();
        openssl(d, &ca);
        let csr = [&["req"][..], key, &["-nodes", "-keyout", "tsa.key", "-out", "tsa.csr", "-subj", "/CN=Test TSA"]].concat();
        openssl(d, &csr);
        std::fs::write(d.join("ext"), "extendedKeyUsage=critical,timeStamping\nkeyUsage=critical,digitalSignature\nbasicConstraints=CA:FALSE\n").unwrap();
        openssl(d, &["x509", "-req", "-in", "tsa.csr", "-CA", "ca.pem", "-CAkey", "ca.key", "-CAcreateserial", "-out", "tsa.pem", "-days", "30", "-extfile", "ext"]);
        std::fs::write(d.join("serial"), "01\n").unwrap();
        std::fs::write(d.join("ts.cnf"), "[tsa]\ndefault_tsa=t\n[t]\nserial=serial\nsigner_cert=tsa.pem\nsigner_key=tsa.key\ncerts=ca.pem\nsigner_digest=sha256\ndefault_policy=1.2.3.4\ndigests=sha256\ness_cert_id_alg=sha256\n").unwrap();
        Self { dir }
    }
    fn roots(&self) -> Vec<Vec<u8>> {
        tsa::load_roots(&std::fs::read(self.dir.join("ca.pem")).unwrap()).unwrap()
    }
}

impl Http for Authority {
    fn request(&self, _: &str, body: Option<(&str, &[u8])>) -> proofcore::Result<Vec<u8>> {
        std::fs::write(self.dir.join("q.tsq"), body.unwrap().1).unwrap();
        openssl(&self.dir, &["ts", "-reply", "-config", "ts.cnf", "-queryfile", "q.tsq", "-out", "r.tsr"]);
        Ok(std::fs::read(self.dir.join("r.tsr")).unwrap())
    }
}

const RSA: &[&str] = &["-newkey", "rsa:2048"];
const EC: &[&str] = &["-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256"];

#[test]
fn rfc3161_alone_proves_the_time_only_for_a_trusted_root() {
    for key in [RSA, EC] {
        let tmp = tempfile::tempdir().unwrap();
        let real = Authority::new(tmp.path().join("real"), key);
        let other = Authority::new(tmp.path().join("other"), key);
        let (mut v, _) = Vault::create(&tmp.path().join("v"), PASS).unwrap();
        let head = v.register("p", inputs(&files()), "tsa").unwrap();
        let before = now();
        v.add_tsa(&real, "http://tsa.test", &head).unwrap();
        let b = export(&v, &head);

        let run = |bundle: &[u8], roots: Vec<Vec<u8>>| {
            let p = Policy { fingerprint: Some(fp(&v)), tsa_roots: roots, ..Default::default() };
            verify(Cursor::new(bundle), &p, None)
        };
        let r = run(&b, real.roots());
        assert_eq!(r.verdict, Verdict::Valid, "{key:?} {r:?}");
        let t = r.proven_time.unwrap();
        assert!(t + 5 >= before && t <= now() + 5);
        assert_eq!(run(&b, other.roots()).verdict, Verdict::Unverifiable);
        assert_eq!(run(&b, vec![]).verdict, Verdict::Unverifiable);

        let args = |ca: &Authority| {
            vec!["--fingerprint".into(), v.fingerprint(), "--tsa-root".into(), ca.dir.join("ca.pem").display().to_string()]
        };
        let (pv, json) = python(tmp.path(), &b, &args(&real));
        assert_eq!(pv, Verdict::Valid, "{key:?} {json}");
        assert_eq!(json["proven_time"], t);
        assert_eq!(python(tmp.path(), &b, &args(&other)).0, Verdict::Unverifiable);

        // Damage the token anywhere: it must never confirm a different time.
        let id: [u8; 32] = hex::decode(&head).unwrap().try_into().unwrap();
        let token = v.proofs(&id).unwrap().into_iter().find(|p| p.anchor == "rfc3161").unwrap().data;
        let roots = real.roots();
        let mut accepted = 0;
        for i in 0..token.len() {
            let mut bad = token.clone();
            bad[i] ^= 0x04;
            if let Ok(tsa::Outcome::Trusted(x)) = tsa::verify(&bad, &id, &roots) {
                assert_eq!(x, t, "byte {i} changed the accepted time");
                accepted += 1;
            }
        }
        println!("{key:?}: {accepted}/{} single-byte changes left the token valid (unsigned fields)", token.len());
        assert!(tsa::verify(&token, &[0; 32], &roots).is_err(), "token for another document");
        for cut in 0..token.len() {
            assert!(tsa::verify(&token[..cut], &id, &roots).is_err());
        }
    }
}
