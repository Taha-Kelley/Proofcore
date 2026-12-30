# Changelog

All notable changes to this project are documented here.
The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/)
and this project adheres to [Semantic Versioning](https://semver.org/).

## [Unreleased]

## [0.2.0] - 2026-12-30

Merges the storage-hardening core (v3) with the 0.1.0 core and applies targeted fixes for the published time-forgery audit.

### Added

- Atomic storage layer in `proofcore/src/files.rs` (`sync_dir`, `parent_of`, `write_new` complete-or-absent output), a `Draft`/`unfinished` marker for vault creation and restore, atomic metadata commits, lock release on drop, object validation and `Vault::check(files)`.
- `proof check` CLI command and **Check stored data** in the GUI Security screen (`check_vault` Tauri command), reporting damaged or missing records, proofs, certificates and file copies while the rest of the vault stays usable.
- `proofcore/tests/storage.rs`: 15 storage tests (14 active, one ignored 70,000-file round trip) covering interrupted/failed restore retries, damaged objects, backup deduplication, lock release, the vault-folder exclusion, the 25,000-file round trip and export size limits.
- Encrypted backup `create` now returns the list of items it could not read; the GUI shows **Backup incomplete** with the list instead of reporting a clean backup.
- Restore can retry into an unfinished draft folder without a replace confirmation; a failed restore never leaves a published `vault.cbor`.
- Verifier hardening in Rust and Python: `Policy.now` (verifier clock), `MAX_FUTURE_SECONDS = 7200` header future bound, `TrustedHeaders` requiring a consistent `tip` (equal to the highest header present) and rejecting duplicate heights, confirmations counted only from contiguous `prev_hash`-linked headers, and explorer headers required to hash to the block hash returned for that height.
- Limits: renewal `proof_hashes` ≤ 1,000; bundle caps of 1,000 revocations, 1,000 witnesses and 1,000 renewals; CBOR items ≤ 5,000,000; bundle index ≤ 128 MiB; `MAX_VERSIONS = 10_000`; `MAX_VERSION_INDEX = 100 MB`.
- Windows path hardening in `normalize_path` and Python `safe_path`: reserved device names (case-insensitive, with or without an extension) and components ending in a dot or space are refused.
- Regression tests for linked-header confirmation counting, spoofed tips and duplicate heights, the future bound, explorer hash mismatch, reserved/trailing path names, renewal limits and bundle document caps.
- Golden and test header fixtures now use contiguous linked header chains (`tip` matches the highest header); `FakeNet` mines linked headers.

### Changed

- `Vault` storage rewritten for crash safety: draft/unfinished cleanup, atomic metadata writes, damaged proof renaming, export refinements and ancestor-proof pruning, vault-folder registration refusal, and lock cleanup.
- Time coverage propagation is earliest-first and linear; Merkle paths are generated in bulk; the Python verifier uses zip order/name checks and the same header-chain rules.
- `Vault::renew` semantics clarified in `SPEC.md`: `proof_hashes` are an informational record of proofs at renewal time, validated for type, length (≤ 1,000) and 32-byte hash size, but not required to match current proofs after upgrades or pruning.
- Versions bumped to 0.2.0 across the core crate, GUI crate, Tauri config and npm package; docs, audit status, screenshots and release notes updated.

### Fixed

- Audit F1 (High): confirmation inflation through a self-declared `tip` line.
- Audit F3 (Medium/Low): Windows reserved device names and trailing dots/spaces in extraction paths.
- Audit F4 (Low): renewal `proof_hashes` now have strict limits and documented semantics (membership is intentionally not required; no time-forgery effect).
- Audit F5 (Low): duplicate header heights and conflicting tips are explicit errors.
- Audit F8 (Medium, DoS): revocations, witnesses and renewals are capped in bundle decoding in both verifiers.
- Audit F2 (High): partial mitigations only — future-time bound, linked-header confirmations and explorer block-hash matching. Median-time-past, cumulative work, retargeting, chain selection, a chain-derived difficulty floor and independent explorer trust remain open.

### Known issues and limitations

- Core test `tests/e2e.rs::storage_rejects_bad_input_and_wrong_secrets` still fails on Windows because it reads the vault file while Windows holds its mandatory byte-range lock on it (OS error 33); all other 50 active tests pass locally on Windows. Do not weaken the test; run the core suite on Linux or macOS to see all 51 active tests pass.
- F2 remains open as described above; F6 (Rust/Python RFC 3161 token classification), F7 (TSA revocation/future `genTime`), F9 (ancestor revocation) and F10 (unsigned proof fields) remain open or accepted as documented in `docs/SECURITY_AUDIT.md`.
- The 540-case differential harness was not rerun against 0.2.0; `gui/audit/results.*` and the audit tables are the 0.1.0 baseline, with 0.2.0 remediation status documented separately.
- Android is still a debug APK; the 0.2.0 APK was rebuilt, but no release signing, Play Store packaging or other ABIs are included. Desktop installers were built for Windows 0.2.0; macOS and Linux desktop builds were not tested.
- Real Bitcoin confirmation to `VALID` was not observed end-to-end; RFC 3161 was exercised against local OpenSSL authorities.

## [0.1.0] - 2026-12-30

First public source release.

### Added

- `proofcore` 0.1.0 Rust library and `proof` CLI: encrypted vault (Argon2id + AES-256-GCM), hybrid ECDSA P-256 + ML-DSA-65 signatures, device certificates and revocation, Merkle-rooted file versions, full and partial bundle export, backup/restore, OpenTimestamps anchoring with Bitcoin block-header upgrades, RFC 3161 timestamps, witnesses and renewals.
- Independent Python verifier `proofcore/verify.py` (needs `cryptography>=47`; OpenSSL CLI only for RFC 3161 tokens) sharing no code with the Rust implementation.
- Byte-level format specification in `proofcore/SPEC.md` and golden compatibility bundle in `proofcore/testdata/golden/`.
- ProofCore GUI for desktop and Android built with Tauri v2, React 19, TypeScript, Tailwind CSS v4 and shadcn/ui: Welcome, Onboarding, Unlock, Restore, Projects, Register, Version, Verify, Security and Guide screens.
- Smart floating navigation: pinned/collapsible sidebar rail with hover overlay, Ctrl/Cmd+K command palette, G-then-letter shortcuts, scroll-aware mobile pill bar, light/dark themes, lazy-loaded screens and strict CSP.
- Android support: `FLAG_SECURE`, SAF content URIs via `tauri-plugin-android-fs`, private app storage, edge-to-edge inset handling in `gui/src-tauri/android/MainActivity.kt`.
- Security audit report `docs/SECURITY_AUDIT.md` with 540 time-forgery cases and machine-readable results in `gui/audit/`.
- Curated screenshots in `docs/screenshots/`, user guide, architecture notes, Android build notes, contributing and security policies.
- GitHub Actions CI: core tests on Ubuntu, frontend lint/build on Ubuntu, and GUI Rust tests on Windows (using the source-archive workaround for this SHA-256 repository).

### Known issues and limitations

- Core test `tests/e2e.rs::storage_rejects_bad_input_and_wrong_secrets` fails on Windows because it reads the vault file while Windows holds a mandatory byte-range lock on it (OS error 33); all 33 active tests passed in the Ubuntu CI job for commit `8d7a8d0`. The product behaviour is correct.
- Confirmed audit findings F1 (High), F2 (High) and F3 (Medium/Low) remain unfixed in the untouched core; see `docs/SECURITY_AUDIT.md`.
- Android is tested as a debug APK on one device (Samsung SM-A366B, Android 17/API 37, arm64-v8a) only; no release signing, Play Store packaging or other ABIs.
- The desktop release was smoke-launched as a standalone executable; MSI and NSIS installers were built but not installed. Visual checks used the production frontend with mocked IPC. macOS and Linux desktop builds were not tested.
- Real Bitcoin confirmation to `VALID` was not observed end-to-end; RFC 3161 was exercised against local OpenSSL authorities.

[0.1.0]: https://github.com/Taha-Kelley/Proofcore/releases/tag/v0.1.0
[0.2.0]: https://github.com/Taha-Kelley/Proofcore/releases/tag/v0.2.0
