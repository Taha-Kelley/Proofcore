# Security Policy

## Supported versions

| Version | Supported |
| --- | --- |
| 0.2.x | Yes |
| 0.1.x | No (superseded; upgrade to 0.2.0 for the audit fixes) |

ProofCore 0.2.0 is an early release. The core format and security policy may change before 1.0.

## Reporting a vulnerability

Do not open a public issue for security problems. Use GitHub's private vulnerability reporting: open the repository's **Security** tab and choose **Report a vulnerability**, or contact the maintainer through the GitHub profile [Taha-Kelley](https://github.com/Taha-Kelley). Include steps to reproduce, affected versions and, if possible, a minimal bundle or proof. Expect an initial reply within a few days.

Never include recovery words, passphrases, private keys, real vault folders or other secrets in a report. Use synthetic test data.

## Known security findings

A 540-case time-forgery audit of the Rust and Python verifiers at version 0.1.0 is published in [`docs/SECURITY_AUDIT.md`](docs/SECURITY_AUDIT.md) with the baseline results in `gui/audit/results.csv` and `gui/audit/results.json`. ProofCore 0.2.0 applies targeted fixes with regression tests:

- **F1 (High) — fixed:** `tip` is only a consistency check and must equal the highest header present; confirmations are counted from contiguous `prev_hash`-linked headers in both verifiers. Spoofed tips and duplicate heights are refused.
- **F2 (High) — partially mitigated, still open:** header timestamps more than 7200 s ahead of the verifier's clock are rejected, explorer headers must hash to the returned block hash, and confirmations require linked headers. Median-time-past, cumulative work, retargeting, chain selection, a chain-derived difficulty floor (the default stays `1e12`, about two orders of magnitude below 2026 Bitcoin difficulty) and independent explorer trust are still missing. Do not treat F2 as closed.
- **F3 (Medium/Low) — fixed:** Windows reserved device names (case-insensitive, with or without an extension) and trailing dots/spaces are rejected in bundle paths.
- **F4 (Low) — limits and documented semantics:** renewal `proof_hashes` are capped at 1,000 32-byte hashes in both verifiers; membership in the current bundle is intentionally not required because proof bytes change on upgrade, and `SPEC.md` documents this. It has no effect on proven time.
- **F5 (Low) — fixed:** duplicate header heights and conflicting `tip` lines are rejected.
- **F8 (DoS) — fixed:** revocations, witnesses and renewals are capped at 1,000 each in both verifiers.

Open or accepted findings: **F6** (Rust/Python differences on malformed RFC 3161 tokens), **F7** (RFC 3161 revocation and future `genTime`), **F9** (revocation only for the target certificate) and **F10** (proofs are unsigned external evidence). No human expert has audited this code. Do not rely on ProofCore 0.2.0 for high-value legal or commercial claims without an independent review and the remaining mitigations discussed in the audit.

## Scope and data handling

- **Local-first:** files are hashed, encrypted and stored on the device. No account, telemetry, analytics or remote script/font exists.
- **Network access:** only when the user registers/anchors/upgrades/verifies online or uses an RFC 3161 TSA. Requests carry a blinded digest, a version/record id or a block height; files are never uploaded. All HTTP goes through Rust (`ureq`): HTTPS only (plain HTTP only for loopback), 12 s global timeout, 5 s connect timeout, no redirects, 256 KiB response cap.
- **Vault:** Argon2id + AES-256-GCM encrypted at rest; passphrase and 24 recovery words are never stored, logged or sent. The device signing key is currently software-only; the `DeviceSigner` interface exists for a future TPM or Android Keystore implementation.
- **Exported bundles:** unencrypted. Use partial disclosure (`--only` / "partial export") when sharing with a verifier, and never run a bundle's own copy of `verify.py`; use your own copy from this repository.
- **Verifier trust:** `headers.txt` must come from a source the verifier trusts; a bundle's headers cannot prove themselves. Explorer and calendar addresses are configurable and validated (at least two explorers and one calendar in the GUI; HTTPS required except localhost).
- **Android:** `FLAG_SECURE` blocks screenshots, screen recording and the recents preview. Files are read and written through SAF content URIs; extraction goes to a private `verified/` folder inside the app data directory.
