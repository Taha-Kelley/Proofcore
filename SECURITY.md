# Security Policy

## Supported versions

| Version | Supported |
| --- | --- |
| 0.1.x | Yes |

ProofCore 0.1.0 is an early release. The core format and security policy may change before 1.0.

## Reporting a vulnerability

Do not open a public issue for security problems. Use GitHub's private vulnerability reporting: open the repository's **Security** tab and choose **Report a vulnerability**, or contact the maintainer through the GitHub profile [Taha-Kelley](https://github.com/Taha-Kelley). Include steps to reproduce, affected versions and, if possible, a minimal bundle or proof. Expect an initial reply within a few days.

Never include recovery words, passphrases, private keys, real vault folders or other secrets in a report. Use synthetic test data.

## Known security findings

A 540-case time-forgery audit of the Rust and Python verifiers is published in [`docs/SECURITY_AUDIT.md`](docs/SECURITY_AUDIT.md) with full results in `gui/audit/results.csv` and `gui/audit/results.json`. Three findings are confirmed and remain unfixed in the untouched core at version 0.1.0:

- **F1 (High):** the `tip` line in a headers file is trusted without supporting headers, so a single header can claim 6+ confirmations.
- **F2 (High):** headers are validated independently without chain/consensus-time checks; the default `1e12` difficulty floor is about two orders of magnitude below 2026 Bitcoin difficulty; explorers are trusted without matching returned block hashes to headers.
- **F3 (Medium/Low):** Windows reserved device names and trailing dots/spaces are accepted in bundle paths.

Additional low/info findings (F4–F10) cover renewal `proof_hashes` validation, duplicate header heights, Rust/Python differences on malformed RFC 3161 tokens, TSA revocation/future `genTime`, document-count limits and unsigned proof fields. No human expert has audited this code. Do not rely on ProofCore 0.1.0 for high-value legal or commercial claims without an independent review and the mitigations discussed in the audit.

## Scope and data handling

- **Local-first:** files are hashed, encrypted and stored on the device. No account, telemetry, analytics or remote script/font exists.
- **Network access:** only when the user registers/anchors/upgrades/verifies online or uses an RFC 3161 TSA. Requests carry a blinded digest, a version/record id or a block height; files are never uploaded. All HTTP goes through Rust (`ureq`): HTTPS only (plain HTTP only for loopback), 12 s global timeout, 5 s connect timeout, no redirects, 256 KiB response cap.
- **Vault:** Argon2id + AES-256-GCM encrypted at rest; passphrase and 24 recovery words are never stored, logged or sent. The device signing key is currently software-only; the `DeviceSigner` interface exists for a future TPM or Android Keystore implementation.
- **Exported bundles:** unencrypted. Use partial disclosure (`--only` / "partial export") when sharing with a verifier, and never run a bundle's own copy of `verify.py`; use your own copy from this repository.
- **Verifier trust:** `headers.txt` must come from a source the verifier trusts; a bundle's headers cannot prove themselves. Explorer and calendar addresses are configurable and validated (at least two explorers and one calendar in the GUI; HTTPS required except localhost).
- **Android:** `FLAG_SECURE` blocks screenshots, screen recording and the recents preview. Files are read and written through SAF content URIs; extraction goes to a private `verified/` folder inside the app data directory.
