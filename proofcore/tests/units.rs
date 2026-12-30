mod common;
use common::mine;
use proofcore::anchors::bitcoin::{Explorers, Header, HeaderSource};
use proofcore::anchors::{ots, Http};
use proofcore::crypto::{DeviceSigner, SoftwareKeys};
use proofcore::{cbor, merkle, seal};
use std::collections::HashMap;

#[test]
fn cbor_accepts_only_the_canonical_form() {
    for bad in [
        &[0x18, 0x17][..],       // 23 in two bytes
        &[0x19, 0x00, 0xff],     // 255 in three bytes
        &[0x9f, 0xff],           // indefinite array
        &[0x00, 0x00],           // trailing byte
        &[0xa0],                 // map
        &[0x20],                 // negative
        &[0x5a, 0xff, 0xff, 0xff, 0xff], // huge length
        &[0x9b, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff],
        &[0x61, 0xff],           // bad UTF-8
    ] {
        assert!(cbor::decode(bad).is_err(), "{bad:x?}");
    }
    assert!(cbor::decode(&[0x81; 1000]).is_err());
}

#[test]
fn merkle_matches_the_rfc6962_reference_tree() {
    let data = ["", "00", "10", "2021", "3031", "40414243", "5051525354555657", "606162636465666768696a6b6c6d6e6f"];
    let roots = [
        "6e340b9cffb37a989ca544e6bb780a2c78901d3fb33738768511a30617afa01d",
        "fac54203e7cc696cf0dfcb42c92a1d9dbaf70ad9e621f4bd8d98662f00e3c125",
        "aeb6bcfe274b70a14fb067a5e5578264db0fa9b51af5e0ba159158f329e06e77",
        "d37ee418976dd95753c1c73862b9398fa2a2cf9b4ff0fdfe8b30cd95209614b7",
        "4e3bbb1f7b478dcfe71fb631631519a3bca12c9aefca1612bfce4c13a86264d4",
        "76e67dadbcdf1e10e1b74ddc608abd2f98dfb16fbce75277b5232a127f2087ef",
        "ddb89be403809e325750d3d263cd78929c2942b7942a34b77e122c9594a74c8c",
        "5dc9da79a70659a9ad559cb701ded9a2ab9d823aad2f4960cfe370eff4604328",
    ];
    let leaves: Vec<_> = data.iter().map(|d| merkle::leaf_hash(&hex::decode(d).unwrap())).collect();
    for n in 1..=8 {
        assert_eq!(hex::encode(merkle::root(&leaves[..n])), roots[n - 1], "n={n}");
    }
}

#[test]
fn audit_paths() {
    let leaves: Vec<_> = (0u32..40).map(|i| merkle::leaf_hash(&i.to_be_bytes())).collect();
    for n in 1..=40usize {
        let root = merkle::root(&leaves[..n]);
        for i in 0..n {
            let p = merkle::path(&leaves[..n], i);
            assert!(merkle::verify_path(leaves[i], i as u64, n as u64, &p, &root));
            assert!(!merkle::verify_path(leaves[(i + 1) % 40], i as u64, n as u64, &p, &root));
            if n > 1 {
                assert!(!merkle::verify_path(leaves[i], ((i + 1) % n) as u64, n as u64, &p, &root));
            }
        }
    }
}

/// Recovery must keep working in future versions and other implementations.
/// The expected value was derived separately with Python `cryptography`.
#[test]
fn key_derivation_is_stable() {
    let entropy: [u8; 32] = std::array::from_fn(|i| i as u8);
    let k = SoftwareKeys::master(&entropy).unwrap();
    assert_eq!(hex::encode(k.public().fingerprint()), "7d64bddbef498870dc412d2653baede90f7013cd172f4edd98d1d72780d4b81f");
}

#[test]
fn both_signatures_are_required() {
    let a = SoftwareKeys::generate().unwrap();
    let b = SoftwareKeys::generate().unwrap();
    let (sa, sb) = (a.sign(b"doc").unwrap(), b.sign(b"doc").unwrap());
    a.public().verify(b"doc", &sa).unwrap();
    assert!(a.public().verify(b"doc2", &sa).is_err());
    let mixed1 = proofcore::crypto::HybridSig { p256: sa.p256.clone(), mldsa: sb.mldsa.clone() };
    let mixed2 = proofcore::crypto::HybridSig { p256: sb.p256.clone(), mldsa: sa.mldsa.clone() };
    assert!(a.public().verify(b"doc", &mixed1).is_err());
    assert!(a.public().verify(b"doc", &mixed2).is_err());
}

#[test]
fn sealed_objects() {
    let key = [5u8; 32];
    for n in [0, 1, 65_535, 65_536, 65_537, 131_072, 200_000] {
        let data: Vec<u8> = (0..n).map(|i| (i % 253) as u8).collect();
        let s = seal::seal_bytes(&key, "a", &data).unwrap();
        assert_eq!(&*seal::open_bytes(&key, "a", &s).unwrap(), &data);
        assert!(seal::open_bytes(&key, "b", &s).is_err(), "swapped name");
        assert!(seal::open_bytes(&[6; 32], "a", &s).is_err());
        for cut in [s.len() - 1, s.len().saturating_sub(17), 36, 35] {
            assert!(seal::open_bytes(&key, "a", &s[..cut]).is_err(), "n={n} cut={cut}");
        }
        if n > 65_536 {
            assert!(seal::open_bytes(&key, "a", &s[..36 + 65_552]).is_err(), "cut at a chunk boundary");
        }
        let mut t = s.clone();
        t[s.len() / 2] ^= 1;
        assert!(seal::open_bytes(&key, "a", &t).is_err());
    }
}

/// A real proof from the official repository: our parser must reach the same Bitcoin
/// merkle root that the official client prints for block 358391.
#[test]
fn reads_a_real_mainnet_proof() {
    let file = include_bytes!("../testdata/hello-world.txt.ots");
    let (digest, t) = ots::decode_file(file).unwrap();
    assert_eq!(digest, proofcore::crypto::sha256(&[b"Hello World!\n"]));
    let mut atts = Vec::new();
    t.walk(&digest, &mut atts).unwrap();
    let (mut msg, height) = atts
        .into_iter()
        .find_map(|(m, a)| match a {
            ots::Attestation::Bitcoin(h) => Some((m, h)),
            _ => None,
        })
        .unwrap();
    msg.reverse(); // display order
    assert_eq!(height, 358_391);
    assert_eq!(hex::encode(msg), "8a1b66ecb7cbd07d8139a7e7d7f2c41aab1f5009b8364aaf61d03ad245e47e00");
    assert_eq!(ots::encode_file(&digest, &t), file, "re-serialisation is byte-identical");
    for i in 0..file.len() {
        let _ = ots::decode_file(&file[..i]); // never panics
        let mut f = file.to_vec();
        f[i] ^= 0xff;
        let _ = ots::decode_file(&f);
    }
}

#[test]
fn proof_of_work_on_the_real_genesis_header() {
    let h = Header::from_hex(
        "0100000000000000000000000000000000000000000000000000000000000000000000003ba3edfd7a7b12b27ac72c3e\
         67768f617fc81bc3888a51323a9fb8aa4b1e5e4a29ab5f49ffff001d1dac2b7c",
    )
    .unwrap();
    assert!(h.has_valid_work());
    assert!((h.difficulty() - 1.0).abs() < 1e-9);
    assert_eq!(h.time(), 1_231_006_505);
    let mut bad = h;
    bad.0[76] ^= 1;
    assert!(!bad.has_valid_work());
}

struct Servers(HashMap<String, Vec<u8>>);
impl Http for Servers {
    fn request(&self, url: &str, _: Option<(&str, &[u8])>) -> proofcore::Result<Vec<u8>> {
        self.0.get(url).cloned().ok_or_else(|| proofcore::Error::Network("down".into()))
    }
}

#[test]
fn explorers_need_agreement() {
    let good = mine(&[1; 32], 100);
    let evil = mine(&[2; 32], 100);
    let serve = |list: &[(&str, Header)]| {
        let mut m = HashMap::new();
        for (base, h) in list {
            let hash = "a".repeat(64);
            m.insert(format!("https://{base}/block-height/5"), hash.clone().into_bytes());
            m.insert(format!("https://{base}/block/{hash}/header"), hex::encode(h.0).into_bytes());
        }
        Explorers { http: Box::new(Servers(m)), urls: ["x", "y", "z"].map(|b| format!("https://{b}")).to_vec() }
    };
    assert!(serve(&[("x", good), ("y", good)]).header(5).is_ok());
    assert!(serve(&[("x", good)]).header(5).is_err());
    assert!(serve(&[("x", good), ("y", evil)]).header(5).is_err());
    assert!(serve(&[("x", good), ("y", good), ("z", evil)]).header(5).is_err());
}

#[test]
fn a_hostile_proof_cannot_send_requests_elsewhere() {
    use ots::{Attestation, Timestamp};
    struct Forbidden;
    impl Http for Forbidden {
        fn request(&self, url: &str, _: Option<(&str, &[u8])>) -> proofcore::Result<Vec<u8>> {
            panic!("contacted {url}");
        }
    }
    let urls = ["http://127.0.0.1:1", "https://evil.example", "https://evil.example/.calendar.opentimestamps.org",
        "https://a@evil.calendar.opentimestamps.org.example"];
    let t = Timestamp {
        attestations: urls.iter().map(|u| Attestation::Pending(u.to_string())).collect(),
        ops: vec![],
    };
    assert!(ots::upgrade(&Forbidden, &[], &ots::encode_file(&[0; 32], &t)).unwrap().is_none());
}

/// A GUI keeps the vault in shared state and calls it from worker threads.
#[test]
fn vault_and_report_can_cross_threads() {
    fn send<T: Send + 'static>() {}
    send::<proofcore::vault::Vault>();
    send::<std::sync::Mutex<Option<proofcore::vault::Vault>>>();
    send::<proofcore::verify::Report>();
}
