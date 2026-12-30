//! Hashing, randomness, key derivation and hybrid (classical + post-quantum) signatures.
//! All primitives come from RustCrypto; nothing here is a custom algorithm.
use crate::error::{Error, Result};
use hkdf::Hkdf;
use ml_dsa::{signature::Keypair, MlDsa65};
use p256::ecdsa::signature::{Signer, Verifier};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

pub type Hash = [u8; 32];

pub const P256_PK: usize = 33;
pub const MLDSA_PK: usize = 1952;
pub const P256_SIG: usize = 64;
pub const MLDSA_SIG: usize = 3309;
const SIG_PREFIX: &[u8] = b"proof/v1/sig\0";

pub fn sha256(parts: &[&[u8]]) -> Hash {
    let mut h = Sha256::new();
    parts.iter().for_each(|p| h.update(p));
    h.finalize().into()
}

pub fn random<const N: usize>() -> Result<[u8; N]> {
    let mut b = [0u8; N];
    getrandom::fill(&mut b).map_err(|e| Error::Crypto(format!("system RNG: {e}")))?;
    Ok(b)
}

pub fn hkdf32(salt: &[u8], ikm: &[u8], info: &[u8]) -> Zeroizing<Hash> {
    let mut out = Zeroizing::new([0u8; 32]);
    Hkdf::<Sha256>::new(Some(salt), ikm)
        .expand(info, out.as_mut())
        .expect("32 bytes is a valid HKDF length");
    out
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PublicKeys {
    pub p256: Vec<u8>,
    pub mldsa: Vec<u8>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HybridSig {
    pub p256: Vec<u8>,
    pub mldsa: Vec<u8>,
}

/// Anything that can sign with a device key. A hardware keystore can implement this.
pub trait DeviceSigner: Send {
    fn public(&self) -> PublicKeys;
    fn sign(&self, body: &[u8]) -> Result<HybridSig>;
}

pub struct SoftwareKeys {
    p256: p256::ecdsa::SigningKey,
    mldsa: ml_dsa::SigningKey<MlDsa65>,
    p256_secret: Zeroizing<Hash>,
    mldsa_seed: Zeroizing<Hash>,
}

impl SoftwareKeys {
    pub fn from_secrets(p256_secret: &Hash, mldsa_seed: &Hash) -> Result<Self> {
        let p256 = p256::ecdsa::SigningKey::from_slice(p256_secret)
            .map_err(|_| Error::Crypto("invalid P-256 scalar".into()))?;
        let mldsa = ml_dsa::SigningKey::<MlDsa65>::from_seed(&(*mldsa_seed).into());
        Ok(Self {
            p256,
            mldsa,
            p256_secret: Zeroizing::new(*p256_secret),
            mldsa_seed: Zeroizing::new(*mldsa_seed),
        })
    }

    pub fn generate() -> Result<Self> {
        loop {
            let a = Zeroizing::new(random::<32>()?);
            let b = Zeroizing::new(random::<32>()?);
            if let Ok(k) = Self::from_secrets(&a, &b) {
                return Ok(k);
            }
        }
    }

    /// Master identity keys, derived from the 256-bit entropy of the 24 recovery words.
    pub fn master(entropy: &[u8; 32]) -> Result<Self> {
        let seed = hkdf32(b"proof/v1", entropy, b"master/mldsa65");
        for counter in 0u8..=255 {
            let mut info = b"master/p256".to_vec();
            info.push(counter);
            let scalar = hkdf32(b"proof/v1", entropy, &info);
            if let Ok(k) = Self::from_secrets(&scalar, &seed) {
                return Ok(k);
            }
        }
        Err(Error::Crypto("key derivation".into()))
    }

    pub fn secrets(&self) -> (&Hash, &Hash) {
        (&self.p256_secret, &self.mldsa_seed)
    }
}

impl DeviceSigner for SoftwareKeys {
    fn public(&self) -> PublicKeys {
        PublicKeys {
            p256: self.p256.verifying_key().to_sec1_point(true).as_bytes().to_vec(),
            mldsa: self.mldsa.verifying_key().encode().to_vec(),
        }
    }

    fn sign(&self, body: &[u8]) -> Result<HybridSig> {
        let msg = [SIG_PREFIX, body].concat();
        let c: p256::ecdsa::Signature = self.p256.sign(&msg);
        let q: ml_dsa::Signature<MlDsa65> = self
            .mldsa
            .try_sign(&msg)
            .map_err(|_| Error::Crypto("ML-DSA signing".into()))?;
        Ok(HybridSig { p256: c.to_bytes().to_vec(), mldsa: q.encode().to_vec() })
    }
}

impl PublicKeys {
    pub fn check_lengths(&self) -> Result<()> {
        if self.p256.len() != P256_PK || self.mldsa.len() != MLDSA_PK {
            return Err(Error::Crypto("public key length".into()));
        }
        Ok(())
    }

    /// Succeeds only when BOTH signatures are valid.
    pub fn verify(&self, body: &[u8], sig: &HybridSig) -> Result<()> {
        self.check_lengths()?;
        let fail = |w: &str| Error::Crypto(format!("{w} signature"));
        let msg = [SIG_PREFIX, body].concat();

        let vk = p256::ecdsa::VerifyingKey::from_sec1_bytes(&self.p256).map_err(|_| fail("P-256 key"))?;
        let s = p256::ecdsa::Signature::from_slice(&sig.p256).map_err(|_| fail("P-256"))?;
        vk.verify(&msg, &s).map_err(|_| fail("P-256"))?;

        let enc = ml_dsa::EncodedVerifyingKey::<MlDsa65>::try_from(self.mldsa.as_slice())
            .map_err(|_| fail("ML-DSA key"))?;
        let vk = ml_dsa::VerifyingKey::<MlDsa65>::decode(&enc);
        let s = ml_dsa::Signature::<MlDsa65>::try_from(sig.mldsa.as_slice()).map_err(|_| fail("ML-DSA"))?;
        ml_dsa::signature::Verifier::verify(&vk, &msg, &s).map_err(|_| fail("ML-DSA"))
    }

    /// Identity fingerprint the owner hands to the employer in advance.
    pub fn fingerprint(&self) -> Hash {
        let enc = crate::cbor::encode(&crate::cbor::Value::A(vec![
            crate::cbor::bytes(&self.p256),
            crate::cbor::bytes(&self.mldsa),
        ]));
        sha256(&[b"proof/v1/identity", &enc])
    }
}
