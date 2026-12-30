//! RFC 3161 timestamps. Signatures and certificate chains are checked by rustls-webpki;
//! only the DER container is walked here, strictly.
use crate::crypto::Hash;
use crate::error::{bad, Error, Result};
use rustls_pki_types::{pem::PemObject, CertificateDer, SignatureVerificationAlgorithm, UnixTime};
use sha1::Sha1;
use sha2::{Digest, Sha256, Sha384, Sha512};
use std::time::Duration;
use webpki::ring as alg;

const SIGNED_DATA: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x02];
const TST_INFO: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x10, 0x01, 0x04];
const CONTENT_TYPE: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x03];
const MESSAGE_DIGEST: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x04];
const CERT_V1: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x10, 0x02, 0x0c];
const CERT_V2: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x10, 0x02, 0x2f];
const EXT_KEY_USAGE: &[u8] = &[0x55, 0x1d, 0x25];
const SHA256: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01];
const SHA384: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x02];
const SHA512: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x03];
/// id-kp-timeStamping 1.3.6.1.5.5.7.3.8
const EKU_TIMESTAMPING: &[u8] = &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x08];

#[derive(Clone, Copy)]
struct Tlv<'a> {
    tag: u8,
    body: &'a [u8],
    raw: &'a [u8],
}

fn next<'a>(input: &mut &'a [u8]) -> Result<Tlv<'a>> {
    let all = *input;
    let err = || bad("malformed DER");
    let (&tag, rest) = all.split_first().ok_or_else(err)?;
    let (&l, mut rest) = rest.split_first().ok_or_else(err)?;
    let len = if l < 0x80 {
        l as usize
    } else {
        let n = (l & 0x7f) as usize;
        if n == 0 || n > 3 || n > rest.len() {
            return Err(err());
        }
        let v = rest[..n].iter().fold(0usize, |a, &b| (a << 8) | b as usize);
        rest = &rest[n..];
        v
    };
    if tag & 0x1f == 0x1f || len > rest.len() {
        return Err(err());
    }
    let header = all.len() - rest.len();
    *input = &rest[len..];
    Ok(Tlv { tag, body: &rest[..len], raw: &all[..header + len] })
}

fn children(t: Tlv<'_>, tag: u8) -> Result<Vec<Tlv<'_>>> {
    if t.tag != tag {
        return Err(bad("unexpected DER tag"));
    }
    let mut b = t.body;
    let mut v = Vec::new();
    while !b.is_empty() {
        v.push(next(&mut b)?);
        if v.len() > 64 {
            return Err(bad("too many DER elements"));
        }
    }
    Ok(v)
}
fn seq(t: Tlv<'_>) -> Result<Vec<Tlv<'_>>> {
    children(t, 0x30)
}
fn get<'a>(v: &[Tlv<'a>], i: usize) -> Result<Tlv<'a>> {
    v.get(i).copied().ok_or_else(|| bad("missing DER element"))
}
fn single(mut b: &[u8]) -> Result<Tlv<'_>> {
    let t = next(&mut b)?;
    if !b.is_empty() {
        return Err(bad("trailing DER bytes"));
    }
    Ok(t)
}
fn oid<'a>(t: Tlv<'a>) -> Result<&'a [u8]> {
    if t.tag != 0x06 {
        return Err(bad("expected OID"));
    }
    Ok(t.body)
}

fn tlv(tag: u8, body: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    let n = body.len();
    if n < 128 {
        out.push(n as u8);
    } else if n < 256 {
        out.extend([0x81, n as u8]);
    } else {
        out.extend([0x82, (n >> 8) as u8, n as u8]);
    }
    out.extend_from_slice(body);
    out
}

fn integer(v: u64) -> Vec<u8> {
    let b = v.to_be_bytes();
    let start = b.iter().position(|&x| x != 0).unwrap_or(7);
    let mut body = b[start..].to_vec();
    if body[0] & 0x80 != 0 {
        body.insert(0, 0);
    }
    tlv(0x02, &body)
}

/// DER TimeStampReq for `digest`, requesting the signing certificate.
pub fn request(digest: &Hash, nonce: u64) -> Vec<u8> {
    let alg_id = tlv(0x30, &[tlv(0x06, SHA256), tlv(0x05, &[])].concat());
    let imprint = tlv(0x30, &[alg_id, tlv(0x04, digest)].concat());
    tlv(0x30, &[integer(1), imprint, integer(nonce), tlv(0x01, &[0xff])].concat())
}

struct Parsed<'a> {
    e_content: &'a [u8],
    certs: Vec<CertificateDer<'a>>,
    digest_alg: &'a [u8],
    sig_alg: &'a [u8],
    signed_attrs: Tlv<'a>,
    signature: &'a [u8],
    imprint: &'a [u8],
    time: u64,
    nonce: Option<u64>,
}

fn unix_time(s: &[u8]) -> Result<u64> {
    let e = || bad("genTime");
    let s = std::str::from_utf8(s).map_err(|_| e())?.strip_suffix('Z').ok_or_else(e)?;
    let (main, frac) = s.split_once('.').unwrap_or((s, ""));
    if main.len() != 14 || !main.bytes().chain(frac.bytes()).all(|c| c.is_ascii_digit()) {
        return Err(e());
    }
    let n = |a: usize, b: usize| main[a..b].parse::<i64>().map_err(|_| e());
    let (y, m, d, h, mi, sec) = (n(0, 4)?, n(4, 6)?, n(6, 8)?, n(8, 10)?, n(10, 12)?, n(12, 14)?);
    if !(1970..3000).contains(&y) || !(1..=12).contains(&m) || !(1..=31).contains(&d) || h > 23 || mi > 59 || sec > 60 {
        return Err(e());
    }
    // days_from_civil (proleptic Gregorian)
    let y2 = if m <= 2 { y - 1 } else { y };
    let era = y2 / 400;
    let yoe = y2 - era * 400;
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    Ok((days * 86_400 + h * 3600 + mi * 60 + sec) as u64)
}

fn parse(response: &[u8]) -> Result<Parsed<'_>> {
    let resp = seq(single(response)?)?;
    let status = seq(get(&resp, 0)?)?;
    let code = get(&status, 0)?;
    if code.tag != 0x02 || !(code.body == [0] || code.body == [1]) {
        return Err(bad("timestamp request was not granted"));
    }
    let ci = seq(get(&resp, 1)?)?;
    if oid(get(&ci, 0)?)? != SIGNED_DATA {
        return Err(bad("not SignedData"));
    }
    let sd = seq(get(&children(get(&ci, 1)?, 0xa0)?, 0)?)?;
    let encap = seq(get(&sd, 2)?)?;
    if oid(get(&encap, 0)?)? != TST_INFO {
        return Err(bad("not a TSTInfo"));
    }
    let octets = get(&children(get(&encap, 1)?, 0xa0)?, 0)?;
    if octets.tag != 0x04 {
        return Err(bad("eContent"));
    }
    let mut certs = Vec::new();
    for t in &sd[3..] {
        if t.tag == 0xa0 {
            certs = children(*t, 0xa0)?.iter().map(|c| CertificateDer::from(c.raw)).collect();
        }
    }
    let signers = children(get(&sd, sd.len().saturating_sub(1))?, 0x31)?;
    if signers.len() != 1 {
        return Err(bad("expected exactly one signer"));
    }
    let si = seq(signers[0])?;
    let signed_attrs = get(&si, 3)?;
    if signed_attrs.tag != 0xa0 {
        return Err(bad("signed attributes missing"));
    }
    let signature = get(&si, 5)?;
    if signature.tag != 0x04 {
        return Err(bad("signature"));
    }

    let tst = seq(single(octets.body)?)?;
    let mi = seq(get(&tst, 2)?)?;
    if oid(get(&seq(get(&mi, 0)?)?, 0)?)? != SHA256 {
        return Err(bad("imprint algorithm"));
    }
    let gen_time = get(&tst, 4)?;
    if gen_time.tag != 0x18 {
        return Err(bad("genTime"));
    }
    let nonce = tst[5..].iter().find(|t| t.tag == 0x02).map(|t| {
        t.body.iter().fold(0u64, |a, &b| (a << 8) | b as u64)
    });
    Ok(Parsed {
        e_content: octets.body,
        certs,
        digest_alg: oid(get(&seq(get(&si, 2)?)?, 0)?)?,
        sig_alg: oid(get(&seq(get(&si, 4)?)?, 0)?)?,
        signed_attrs,
        signature: signature.body,
        imprint: get(&mi, 1)?.body,
        time: unix_time(gen_time.body)?,
        nonce,
    })
}

fn hash_by(oid: &[u8], data: &[u8]) -> Result<Vec<u8>> {
    Ok(match oid {
        SHA256 => Sha256::digest(data).to_vec(),
        SHA384 => Sha384::digest(data).to_vec(),
        SHA512 => Sha512::digest(data).to_vec(),
        _ => return Err(Error::Input("unsupported timestamp digest algorithm".into())),
    })
}

fn algorithms(sig: &[u8], digest: &[u8]) -> Result<Vec<&'static dyn SignatureVerificationAlgorithm>> {
    const PKCS1: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01];
    const ECDSA: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03];
    let rsa = sig.len() == 9 && sig.starts_with(PKCS1) && [1, 11, 12, 13].contains(&sig[8]);
    let ec = sig.len() == 8 && sig.starts_with(ECDSA) && [2, 3].contains(&sig[7]);
    Ok(match (rsa, ec, digest) {
        (true, _, SHA256) => vec![alg::RSA_PKCS1_2048_8192_SHA256],
        (true, _, SHA384) => vec![alg::RSA_PKCS1_2048_8192_SHA384],
        (true, _, SHA512) => vec![alg::RSA_PKCS1_2048_8192_SHA512],
        (_, true, SHA256) => vec![alg::ECDSA_P256_SHA256, alg::ECDSA_P384_SHA256],
        (_, true, SHA384) => vec![alg::ECDSA_P256_SHA384, alg::ECDSA_P384_SHA384],
        _ => return Err(Error::Input("unsupported timestamp signature algorithm".into())),
    })
}

/// RFC 3161: the signer's only extended key usage is time stamping, and it is critical.
fn is_timestamping_cert(der: &[u8]) -> Result<bool> {
    let cert = seq(single(der)?)?;
    let tbs = seq(get(&cert, 0)?)?;
    let Some(wrapper) = tbs.iter().find(|t| t.tag == 0xa3) else { return Ok(false) };
    for ext in seq(get(&children(*wrapper, 0xa3)?, 0)?)? {
        let e = seq(ext)?;
        if oid(get(&e, 0)?)? != EXT_KEY_USAGE {
            continue;
        }
        let flag = get(&e, 1)?;
        let critical = flag.tag == 0x01 && flag.body != [0];
        let value = get(&e, e.len() - 1)?;
        let usages = seq(single(value.body)?)?;
        return Ok(critical && usages.len() == 1 && oid(usages[0])? == EKU_TIMESTAMPING);
    }
    Ok(false)
}

fn check_ess(attr: &[u8], value: Tlv<'_>, cert: &[u8]) -> Result<bool> {
    let ids = seq(get(&seq(value)?, 0)?)?;
    let id = seq(get(&ids, 0)?)?;
    let first = get(&id, 0)?;
    Ok(if attr == CERT_V1 {
        first.body == Sha1::digest(cert).as_slice()
    } else if first.tag == 0x04 {
        first.body == Sha256::digest(cert).as_slice()
    } else {
        let alg_oid = oid(get(&seq(first)?, 0)?)?;
        get(&id, 1)?.body == hash_by(alg_oid, cert)?.as_slice()
    })
}

/// Unverified fields, used to sanity-check a fresh reply before storing it.
pub fn inspect(response: &[u8], digest: &Hash) -> Result<(u64, Option<u64>)> {
    let p = parse(response)?;
    if p.imprint != digest {
        return Err(Error::Crypto("timestamp is for a different digest".into()));
    }
    Ok((p.time, p.nonce))
}

#[derive(Debug, PartialEq, Eq)]
pub enum Outcome {
    Trusted(u64),
    /// Well formed and signed, but not chaining to a root the verifier trusts.
    Untrusted(u64),
}

pub fn load_roots(pem_or_der: &[u8]) -> Result<Vec<Vec<u8>>> {
    if pem_or_der.starts_with(b"-----") || pem_or_der.windows(11).any(|w| w == b"-----BEGIN ") {
        let certs: std::result::Result<Vec<_>, _> = CertificateDer::pem_slice_iter(pem_or_der).collect();
        Ok(certs.map_err(|_| bad("PEM certificate"))?.iter().map(|c| c.as_ref().to_vec()).collect())
    } else {
        Ok(vec![pem_or_der.to_vec()])
    }
}

/// Err means the token is wrong for this digest (tampering).
pub fn verify(response: &[u8], digest: &Hash, roots: &[Vec<u8>]) -> Result<Outcome> {
    let p = parse(response)?;
    let fail = |m: &str| Error::Crypto(format!("timestamp: {m}"));
    if p.imprint != digest {
        return Err(fail("different digest"));
    }

    let mut b = p.signed_attrs.body;
    let (mut content_ok, mut digest_ok, mut ess) = (false, false, None);
    while !b.is_empty() {
        let a = seq(next(&mut b)?)?;
        let kind = oid(get(&a, 0)?)?;
        let value = get(&children(get(&a, 1)?, 0x31)?, 0)?;
        match kind {
            CONTENT_TYPE => content_ok = oid(value)? == TST_INFO,
            MESSAGE_DIGEST => digest_ok = value.body == hash_by(p.digest_alg, p.e_content)?.as_slice(),
            CERT_V1 | CERT_V2 => ess = Some((kind, value)),
            _ => {}
        }
    }
    if !content_ok || !digest_ok {
        return Err(fail("signed attributes do not match the content"));
    }
    let (ess_kind, ess_value) = ess.ok_or_else(|| fail("signing certificate attribute missing"))?;

    // The signature covers the attributes re-tagged as SET OF.
    let mut message = p.signed_attrs.raw.to_vec();
    message[0] = 0x31;
    let algs = algorithms(p.sig_alg, p.digest_alg)?;

    let mut signer = None;
    for der in &p.certs {
        if !check_ess(ess_kind, ess_value, der)? {
            continue;
        }
        let ee = webpki::EndEntityCert::try_from(der).map_err(|_| fail("bad certificate"))?;
        if algs.iter().any(|a| ee.verify_signature(*a, &message, p.signature).is_ok()) {
            signer = Some(der);
        }
    }
    let signer = signer.ok_or_else(|| fail("signature"))?;

    let roots: Vec<CertificateDer<'_>> = roots.iter().map(|r| CertificateDer::from(r.as_slice())).collect();
    let anchors: Vec<_> = roots
        .iter()
        .map(|r| webpki::anchor_from_trusted_cert(r).map_err(|_| Error::Input("unusable trusted root".into())))
        .collect::<Result<_>>()?;
    let intermediates: Vec<CertificateDer<'_>> = p.certs.iter().filter(|c| *c != signer).cloned().collect();
    let ee = webpki::EndEntityCert::try_from(signer).map_err(|_| fail("bad certificate"))?;
    let at = UnixTime::since_unix_epoch(Duration::from_secs(p.time));
    let chain = ee.verify_for_usage(
        webpki::ALL_VERIFICATION_ALGS,
        &anchors,
        &intermediates,
        at,
        // Intermediate authorities often carry no EKU; the signer itself is checked above.
        webpki::KeyUsage::required_if_present(EKU_TIMESTAMPING),
        None,
        None,
    );
    let trusted = chain.is_ok() && is_timestamping_cert(signer)?;
    Ok(if trusted { Outcome::Trusted(p.time) } else { Outcome::Untrusted(p.time) })
}

pub fn fresh_nonce() -> Result<u64> {
    Ok(u64::from_be_bytes(crate::crypto::random::<8>()?) | 1)
}

