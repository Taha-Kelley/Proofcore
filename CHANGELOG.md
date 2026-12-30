# Changelog

All notable changes to this project are documented here.
The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/)
and this project adheres to [Semantic Versioning](https://semver.org/).

## [Unreleased]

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
