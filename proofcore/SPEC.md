# Proof-of-existence format, version 1

This document is enough to write an independent verifier (`verify.py` is one).

## What a VALID result means
The listed files existed, bit for bit, no later than `proven_time`, and were signed by a device
certified by the identity whose fingerprint the verifier was given beforehand.
It does **not** prove authorship, originality, or the moment of creation.

## 1. Encoding
CBOR (RFC 8949) core deterministic encoding, limited to: unsigned integer (major 0), byte string
(2), text string (3, UTF-8), array (4). Definite, shortest-form lengths only. No trailing bytes.
Nesting depth at most 16. Anything else MUST be rejected.

Notation: `[a, b]` array, `"..."` text, `h(x)` = SHA-256(x), `||` concatenation.

## 2. Identity and keys
Recovery words: BIP-39 English, 24 words = 256-bit entropy `E` (no BIP-39 seed or passphrase).
`KDF(info) = HKDF-SHA256(salt = "proof/v1", ikm = E, info, L = 32)`

* master ML-DSA-65 seed (FIPS 204 `ξ`): `KDF("master/mldsa65")`
* master P-256 scalar: `KDF("master/p256" || c)` for the first byte `c = 0,1,...` giving a valid scalar
* backup key: `KDF("backup")`

Public keys: P-256 compressed SEC1 (33 bytes), ML-DSA-65 (1952 bytes).
**Fingerprint** = `h("proof/v1/identity" || CBOR[p256, mldsa])` of the master public keys.
Device keys are random and live on the device.

## 3. Signatures
Message: `M = "proof/v1/sig" || 0x00 || body`, where `body` is the CBOR document.
Both are required:
* ECDSA P-256 with SHA-256, 64 bytes `r || s`
* ML-DSA-65, pure mode, empty context, 3309 bytes

`Signed = [body: bytes, p256_sig: bytes, mldsa_sig: bytes]`; `id(Signed) = h(CBOR(Signed))`.

## 4. Documents
Field 0 is the type, field 1 the format version (1). `suite` 1 = SHA-256, SHA3-256, P-256, ML-DSA-65.

| Type | Fields after type and version | Signed by | Id |
|---|---|---|---|
| `proof/v1/device` | suite, master_p256, master_mldsa, device_p256, device_mldsa, created | master | **cert_id = h(body)** |
| `proof/v1/version` | suite, project(16), parents[h32], root(32), file_count, message, device_time, cert_id | device in cert_id | id(Signed), called `head` |
| `proof/v1/revoke` | suite, master_p256, master_mldsa, cert_id, created | master | id(Signed) |
| `proof/v1/witness` | suite, head, id(witness's Signed cert), created | witness's device | h(CBOR[Signed cert, Signed statement]) |
| `proof/v1/renew` | head, [h(proof.data)], created | unsigned | h(body) |

Limits: `message` ≤ 4096 bytes, ≤ 64 parents, `file_count` ≥ 1. `device_time` is informational and
is never evidence of a date.

## 5. Files and Merkle tree
`entry = [path, size, salt(32 random), SHA-256(file), SHA3-256(file)]`
`path`: relative, `/`-separated, NFC, ≤ 1024 bytes; no control characters, `\` or `:`; no empty,
`.` or `..` component; component ≤ 255 bytes.
`leaf = h(0x00 || CBOR(entry))`, `node = h(0x01 || left || right)`; tree shape and audit paths as
in RFC 6962 / RFC 9162 §2.1. Entries are ordered by the UTF-8 bytes of `path`.

## 6. Time proofs
`proof = [anchor: text, version: uint, data: bytes]`, attached to a document id.
Unknown anchors are kept and ignored.

* `ots`, 1: an OpenTimestamps detached file (SHA-256) whose file digest is the document id.
  Operations: append, prepend, SHA-256, SHA-1, RIPEMD-160; any other operation rejects the proof.
  A Bitcoin attestation counts only if the computed message equals the merkle-root bytes of the
  header at that height, the header has valid proof of work at or above the verifier's minimum
  difficulty (default 1e12), and it has ≥ 6 confirmations. Time = header time (about ±2 h).
  Headers MUST come from a source the verifier chose; `headers.txt` in a bundle is only an archive
  copy for the day public sources disappear.
* `rfc3161`, 1: DER `TimeStampResp`, SHA-256 imprint = document id. Exactly one signer, signed
  attributes and ESS signing-certificate required, chain to a root **the verifier supplies** with
  EKU id-kp-timeStamping, validated at `genTime`. Certificate revocation is not checked.

**Coverage:** a version's proven time is the earliest verified time of itself, of any descendant
(through `parents`), or of any witness or renewal document naming it or a descendant.

## 7. Bundle (zip)
Entries allowed: `bundle.cbor` (≤ 64 MiB), `files/<index>`, `SPEC.md`, `verify.py`,
`headers.txt`, `ots/<hex id>.bin[.ots]`. Anything else makes the bundle INVALID.

`bundle.cbor = ["proof/v1/bundle", 1, target_head, [Signed cert], [Signed version],
[[entry, index, audit_path]], [Signed revoke], [[Signed cert, Signed witness]], [renew bytes],
[[doc_id, proof]]]`

Revocation file sent directly by the owner: `["proof/v1/revfile", Signed revoke, [proof]]`.

## 8. Verification
INVALID if any of these fails: canonical parsing; every cert signed by one same master; every
version signed by its device; one project; target and all its ancestors present; every disclosed
file has a unique index and path, a correct audit path, and matching size and both hashes; no
uncovered zip entry; every witness, renewal and revocation well formed; every proof names a known
document; no proof contradicts its document; fingerprint matches.

Revocation: cutoff = min(`created`, proven time of the revocation). A target signed by the revoked
cert is INVALID unless its proven time is earlier than the cutoff (UNVERIFIABLE if it has none).
Verifiers can only apply revocations they have, so the owner must send them.

Otherwise: VALID if a time is proven; PENDING if proofs await Bitcoin; UNVERIFIABLE otherwise,
and always when no expected fingerprint was given.

Exit codes of the command-line tools: VALID 0, INVALID 1, usage error 2, PENDING 3, UNVERIFIABLE 4.

## 9. Storage at rest
Sealed object: `"PSE1" || salt(32) || chunks`; chunk key = HKDF-SHA256(salt, data_key, label), label =
the object's relative name; AES-256-GCM STREAM (BE32 counter, zero nonce prefix), 64 KiB chunks.

`vault.cbor = ["proof/v1/vault", 1, argon_mem_kib, passes, salt(16), seal(Argon2id(passphrase), "datakey", data_key)]`
(64 MiB, 3 passes, 1 lane). Blob names are HMAC-SHA256(data_key, SHA-256(content)).

Backup: `"PSBK1" || seal(backup_key, "backup", entries)`; entry =
`u16 name_len, name, (u32 len, bytes)*, u32 0`; end = `u16 0`. Device keys are never included.

## 10. Registration state
`NORMAL`, `OFFLINE`, `SUSPENDED`, `MIGRATED`. SUSPENDED when at least 3 independent sources answer
and none has a block newer than 24 h, or an app update declares a halt. Fewer answers is never
treated as a halt. Leaving SUSPENDED needs ≥ 3 answers with a fresh majority. Only registration is
blocked; viewing, export, verification, backup and restore always work. There is no remote switch.
This is a product rule enforced by the app, not a cryptographic protection.
