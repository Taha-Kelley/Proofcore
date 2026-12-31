# ProofCore

**Local-first proof that files existed, unchanged, by a date.** ProofCore is a desktop and Android app backed by a Rust core: it registers files or folders on your device, anchors a blinded digest in public timestamp services (OpenTimestamps and Bitcoin block headers, plus optional RFC 3161 timestamps), and exports proof bundles that anyone can verify without unlocking your vault.

Built with **Rust · Tauri v2 · React 19 · TypeScript · Tailwind CSS v4**, designed and developed by **[Taha-Kelley](https://github.com/Taha-Kelley)**.

[![Rust](https://img.shields.io/badge/Rust-1.92%2B-000000?logo=rust&logoColor=white)](https://www.rust-lang.org/)
[![Tauri](https://img.shields.io/badge/Tauri-2.x-24C8DB?logo=tauri&logoColor=white)](https://tauri.app/)
[![React](https://img.shields.io/badge/React-19-61DAFB?logo=react&logoColor=black)](https://react.dev/)
[![License](https://img.shields.io/badge/License-Apache%202.0-blue.svg)](LICENSE)

| Projects — light | Projects — dark |
| --- | --- |
| ![ProofCore Projects screen in light theme](docs/screenshots/projects-desktop.png) | ![ProofCore Projects screen in dark theme](docs/screenshots/projects-dark-initial-desktop.png) |

## Demo video

Watch the 2.5-minute English demo video — no voice-over, original soundtrack, fast left/right motion:

https://github.com/user-attachments/assets/066f2f85-9a21-41a2-8d13-ac966b1b0e5a

- [Persian version (MP4)](https://github.com/Taha-Kelley/Proofcore/releases/download/demo-v1/ProofCore-Demo-FA.mp4) — Persian captions and RTL layout.
- [English version (MP4)](https://github.com/Taha-Kelley/Proofcore/releases/download/demo-v1/ProofCore-Demo-EN.mp4) — direct MP4 download (English captions and LTR layout).
- [Remotion source project](https://github.com/Taha-Kelley/Proofcore/releases/download/demo-v1/ProofCore-Demo-Source.zip) — both compositions (`ProofCoreDemo`, `ProofCoreDemoEN`).

## Highlights

- **Proof, not promises.** SHA-256 + SHA3-256 file hashing, Merkle roots, hybrid ECDSA P-256 + ML-DSA-65 signatures, device certificates and revocation are specified byte-for-byte in [`proofcore/SPEC.md`](proofcore/SPEC.md).
- **Your files stay on your device.** The vault is encrypted locally with Argon2id and AES-256-GCM; only a blinded digest leaves the device for timestamp services. No accounts, telemetry, ads or remote scripts/fonts. Storage writes are atomic, interrupted restores can be retried safely, **Check stored data** (`proof check`) reports damaged or missing vault objects, and a backup reports any items it could not read instead of claiming success.
- **Bitcoin + RFC 3161 anchors.** OpenTimestamps calendars (four defaults) are upgraded against Bitcoin block headers with a 6-confirmation and `1e12` minimum-difficulty policy. Confirmations are counted only from `prev_hash`-linked headers (a `tip` line cannot inflate them), headers more than 7200 s in the future are rejected, and an explorer's header must match the block hash it returned. Optional RFC 3161 timestamp tokens are checked against verifier-supplied roots.
- **Verify without unlocking.** The Verify screen needs no passphrase. `proof verify` and the independent Python verifier `verify.py` share no code and return four verdicts: `VALID`, `PENDING`, `INVALID`, `UNVERIFIABLE`.
- **Desktop and Android from one codebase.** React 19 + Tauri v2 UI with a floating sidebar rail, Ctrl/Cmd+K command palette, G-shortcuts, scroll-aware mobile pill navigation, light/dark themes, lazy-loaded screens and a strict CSP.
- **Android hardening.** `FLAG_SECURE` blocks screenshots, screen recording and the recents preview; files are read and written through SAF content URIs; the vault lives in the app's private data directory.
- **Safety halt.** New registrations are suspended when at least three network sources answer and none has seen a Bitcoin block for more than 24 hours. Existing proofs and verification keep working.
- **Published security audit and 0.2.0 fixes.** A 540-case time-forgery audit of both verifiers (0.1.0 baseline) is included in [`docs/SECURITY_AUDIT.md`](docs/SECURITY_AUDIT.md). ProofCore 0.2.0 fixes F1 (spoofed `tip`), F3 (Windows reserved paths), F5 (duplicate header heights) and F8 (document-count caps), tightens F4 (renewal limits and documented semantics) and partially mitigates F2 (linked-header confirmations, future-time bound, explorer block-hash matching). F2 is still open — no median-time-past, cumulative work, retargeting, chain selection or chain-derived difficulty floor — and F6, F7, F9 and F10 remain open or accepted. Read the audit before relying on the default policy for high-value claims.

## How it works

```mermaid
flowchart LR
  A[Files or folder] -->|SHA-256, Merkle root| B[Encrypted local vault]
  B --> C[Signed version record]
  C -->|blinded digest| D[OpenTimestamps calendars]
  D -->|Bitcoin block header path| E[Proof bundle]
  C -.optional.-> F[RFC 3161 timestamp authority]
  F -.-> E
  E --> G[Verifier: proof verify or verify.py]
  G --> H{Verdict}
```

1. **Register.** Files are hashed locally and stored encrypted in the vault. A version record with a Merkle root and file metadata is signed by the device key, which is certified by the identity master key (hybrid P-256 + ML-DSA-65).
2. **Anchor.** Pending digests are submitted to OpenTimestamps calendars (and optionally an RFC 3161 authority). Later, `upgrade` or the background sync collects the path to a Bitcoin block header and counts confirmations only from contiguous `prev_hash`-linked headers supplied by the verifier's trusted header file or explorers; a `tip` line is checked for consistency but never trusted on its own.
3. **Export.** A bundle contains the signed records, timestamp proofs, block headers (as evidence, not as trust) and either all files or a chosen subset. Bundles are **not encrypted**; a copy of `verify.py` is included for long-term reference.
4. **Verify.** The verifier supplies the owner's fingerprint (received in advance) and either trusted block headers or online explorers, plus any trusted TSA roots or revocation files. The bundle is accepted as `VALID` only when every required check passes.

### What a proof proves — and what it does not

A `VALID` verdict means the listed files existed, bit for bit, no later than the proven time and were signed by a device certified by the identity whose fingerprint the verifier was given beforehand.

It does **not** prove authorship, originality or the creation date; Bitcoin block time is accurate to about ±2 hours and the device clock carries no weight. Revocation only helps a verifier who has the revocation file. Witnesses are key fingerprints, so an owner can create several "independent" ones. Partial disclosure reveals only "k of N files". The backup key never changes, so anyone who once unlocked the vault can still read older backups. The device signing key is currently software-only (`DeviceSigner` exists for a future TPM or Android Keystore implementation).

## Components

| Component | Stack | What it does |
| --- | --- | --- |
| `proofcore/` | Rust 2024 (edition 2024), crate `proofcore` 0.2.0 | Vault encryption, atomic storage and unfinished-restore cleanup, integrity check, hybrid signatures, Merkle roots, OpenTimestamps, Bitcoin headers, RFC 3161, bundle format, verification, backup/restore |
| `proofcore/src/bin/proof.rs` | Rust CLI (`clap`) | `proof init`, `register`, `anchor`, `upgrade`, `export`, `verify`, `tsa`, `witness`, `revoke`, `renew`, `restore`, `backup`, `network`, `devices`, `check`, `info`, `list` |
| `proofcore/verify.py` | Python 3.9+ (`cryptography>=47`, OpenSSL CLI only for RFC 3161) | Independent verifier with no shared code with Rust |
| `gui/` | Tauri v2.13, React 19, TypeScript ~6, Tailwind CSS v4, shadcn/ui, Vite 8 | Desktop and Android interface; all cryptography and verdicts stay in Rust |
| `gui/src-tauri/` | Rust crate `proofcore-gui` 0.2.0 | `#[tauri::command]` handlers, app state, background sync/idle lock, settings, desktop/SAF file access, QR generation, vault health check |

## Using the app

| Screen | What you can do |
| --- | --- |
| Welcome | Create a new identity or restore from an encrypted backup |
| Onboarding | Choose a passphrase (at least 10 characters, entered twice), write down the 24 recovery words shown once, confirm four random words, then receive the fingerprint, QR code and copy button |
| Unlock | Unlock with the passphrase; verify a bundle without unlocking; restore from backup |
| Restore | Restore an encrypted backup with the 24 words and a new passphrase; replacing an existing vault keeps the old folder as `vault.previous-<timestamp>`. An interrupted restore leaves an unfinished draft that can simply be retried without a replace confirmation |
| Projects | Projects and versions newest first with "Local only / Waiting for Bitcoin / Proven" badges, network banners (suspended/offline/migrated), sync status and **Check now** |
| Register | Project name, message (max 4096 bytes), files or a folder (symlinks refused), automatic timestamp submission and per-calendar results |
| Version | Record and evidence, proofs, full or partial export with an unencrypted-export warning, RFC 3161 timestamp, witness attach/create, submit again, renew |
| Verify | Works without unlocking: bundle, expected fingerprint, header source (online/file/none), optional trusted TSA roots and revocation files, extraction into a new folder, verdict, proven date, file list, Problems and Notes cards |
| Security | Fingerprint and QR, encrypted backup (warns and lists items when the backup is incomplete), **Check stored data** for vault health, device list with revocation, OpenTimestamps calendars (at least 1) and block explorers (at least 2) |
| Guide | Six steps from files to proof, what the four verdicts mean, what a proof does and does not say, good-to-know answers, safety rules and quick actions |

| Smart navigation | Verification result |
| --- | --- |
| ![Command palette](docs/screenshots/command-palette.png) | ![Valid verification result](docs/screenshots/verify-valid-desktop.png) |

More screens are in [`docs/screenshots/`](docs/screenshots/) and the full walkthrough is in [`docs/USER_GUIDE.md`](docs/USER_GUIDE.md).

## Requirements

| | Minimum | Tested here |
| --- | --- | --- |
| Desktop OS | Windows 10/11 x64 with WebView2; Linux/macOS build prerequisites for Tauri | Windows 11 (build 10.0.28000) x64 |
| Rust | 1.92+ (GUI crate declares `rust-version = "1.92"`) | 1.100.1 |
| Node.js / npm | Node 20+ | Node 24.13.1, npm 11.8.0 |
| Python (verifier and tests) | Python 3.9+ with `cryptography>=47` | Python 3.12.10 |
| OpenSSL CLI | Needed for RFC 3161 tokens and the RFC 3161 tests | OpenSSL 3.x |
| Android build | Android SDK, NDK 29, JDK 17+ (tested with platform 37) | Debug APK built with NDK 29.0.14206865, JDK 17 |
| Android device | Android 15+ recommended (edge-to-edge inset handling) | Samsung SM-A366B, Android 17 / API 37, arm64-v8a |
| Disk | About 5 MB for the source tree; a vault grows with the encrypted files you register | 160 source files, 4.4 MB staging tree |

## Installation

```bash
git clone https://github.com/Taha-Kelley/Proofcore.git
cd Proofcore

# 1. Core library, CLI and tests
cd proofcore
python3 -m pip install "cryptography>=47"
cargo build --release
cargo test --release --no-fail-fast
cd ..

# 2. GUI frontend and desktop app
cd gui
npm ci
npm run lint
npm run build          # tsc -b && vite build
npx tauri dev          # run the desktop app in development
npx tauri build        # desktop release build and installers
cd ..
```

`npm run dev` starts only the Vite frontend; screens call Tauri commands and will not work outside the Tauri shell. Use `npx tauri dev`.

For Android, see [`docs/ANDROID.md`](docs/ANDROID.md). Prebuilt Windows artifacts (`ProofCore_0.2.0_x64-setup.exe`, `ProofCore_0.2.0_x64_en-US.msi` and a portable `ProofCore_0.2.0_x64-portable.exe`) and a debug Android APK are attached to the [GitHub Releases](https://github.com/Taha-Kelley/Proofcore/releases) page.

## Running

### Desktop and Android GUI

```bash
cd gui
npx tauri dev
```

The desktop window is 1280×840 by default (minimum 380×600). On Android, build and install with the commands in [`docs/ANDROID.md`](docs/ANDROID.md).

### Core CLI

```bash
cd proofcore
cargo build --release
alias proof="$PWD/target/release/proof"

proof init                                  # write down the 24 words; share the fingerprint
proof register --project myapp -m "v1" ./myapp
proof anchor                                # submit pending digests to OpenTimestamps calendars
# some hours later:
proof upgrade                               # collect the path to a Bitcoin block
proof export <HEAD> -o proof.zip            # <HEAD> is printed by register
proof backup -o backup.bin                  # encrypted backup
proof check                                 # read everything back and report damage
```

The vault directory defaults to `./vault`; override it with `--vault <DIR>` or `PROOF_VAULT`. `proof --help` and `proof <command> --help` list all flags; `proof verify --help` shows the verifier options.

### Verifying a bundle

With the Rust CLI:

```bash
proof verify proof.zip --fingerprint <hex> --headers headers.txt --extract ./files
# or, online:
proof verify proof.zip --fingerprint <hex> --online --extract ./files
```

With the independent Python verifier:

```bash
python3 -m pip install "cryptography>=47"
python3 verify.py proof.zip --fingerprint <hex> --headers headers.txt
```

`headers.txt` must come from a source the verifier trusts. Its format is `tip N` (optional consistency line that must equal the highest header present) followed by `height hex` lines; duplicate heights and conflicting tips are refused, and confirmations are counted only from headers linked by `prev_hash`. A header timestamp more than 7200 seconds ahead of the verifier's clock is rejected, and when explorers are used the returned header must hash to the block hash returned for that height. A bundle also carries a copy of `verify.py` for long-term reference; never run the copy inside a bundle from someone you do not trust. Use your own copy from this repository; `proof verify` adds a note when the two differ.

| Verdict | Exit code | Meaning |
| --- | --- | --- |
| `VALID` | 0 | Proven: signatures, fingerprint, files, Merkle roots and timestamp proofs all check out |
| `INVALID` | 1 | Tampered or inconsistent |
| `PENDING` | 3 | A timestamp proof exists but is not yet confirmed deeply enough in Bitcoin |
| `UNVERIFIABLE` | 4 | Something needed to judge is missing (for example no fingerprint or no trusted headers/root) |

Any doubt means the result is not `VALID`. A damaged time proof is ignored, with a note, only when another proof of the same bundle holds.

## Configuration and data layout

The GUI stores app data in the Tauri app-data directory for `org.proofcore.app`:

```text
Windows:  %APPDATA%\org.proofcore.app\
Linux:    ~/.local/share/org.proofcore.app/
macOS:    ~/Library/Application Support/org.proofcore.app/
  vault/                     open vault folder
    vault.cbor               KDF header: Argon2id salt/params + wrapped data key
    lock                     single-instance lock file
    unfinished               marker present only while a create/restore is in progress
    device                   encrypted device signing key
    meta                     encrypted identity metadata and network state
    blobs/                   encrypted registered file contents (keyed by HMAC name)
    certs/                   device certificates
    records/                 signed version records
    manifests/               encrypted file manifests
    docs/                    signed documents (witnesses, renewals, revocations)
    proofs/                  OpenTimestamps and RFC 3161 proofs
  settings.json              non-secret settings: explorers, calendars, tsa_url
  verified/                  default extraction folder for verified files
```

The CLI uses the same vault folder layout under `./vault` (or `--vault`). Restoring a backup over an existing vault renames the old folder to `vault.previous-<timestamp>` and keeps it; a failed or interrupted restore leaves no published `vault.cbor` and can be run again. `settings.json` is non-secret and stored next to the vault, never inside it. `proof check` (or **Check stored data** in the GUI) reads every stored object and, with `--files`, every encrypted file copy, reporting damaged or missing items while the rest of the vault stays usable.

Defaults (from `proofcore/src/anchors/bitcoin.rs`, `proofcore/src/anchors/ots.rs` and `gui/src-tauri/src/settings.rs`):

- **Block explorers (3):** `https://blockstream.info/api`, `https://mempool.space/api`, `https://mempool.emzy.de/api`. The GUI requires at least two, allows up to 16, and rejects plain HTTP except loopback.
- **OpenTimestamps calendars (4):** `https://a.pool.opentimestamps.org`, `https://b.pool.opentimestamps.org`, `https://a.pool.eternitywall.com`, `https://ots.btc.catallaxy.com`. The GUI requires at least one and allows up to 16.
- **RFC 3161 TSA:** empty until the user enters an address (HTTPS or loopback only).
- **Policy:** `min_difficulty = 1e12`, `min_confirmations = 6`, clock margin 7200 s, header future bound 7200 s, maximum extraction size 8 GiB, up to 100,000 input files and folder depth 64. The GUI never sends `min_difficulty`, `min_confirmations` or `now`; the backend always starts from `Policy::default()` with the current clock.
- **Bundle and document limits:** bundle index ≤ 128 MiB, 100,000 disclosed files, 10,000 versions, 1,000 certificates, 200,000 proofs, 1,000 revocations, 1,000 witnesses, 1,000 renewals, renewal `proof_hashes` ≤ 1,000, CBOR items ≤ 5,000,000, CBOR depth ≤ 16, vault versions per project ≤ 10,000.
- **Idle lock:** 5 minutes without activity drops the vault handle and returns to the Unlock screen. Background sync runs on start and then hourly.

## Privacy and ethics

- **Files never leave the device.** Registering hashes files locally and stores encrypted copies in the vault. Only a blinded digest (plus public record ids where needed) is sent to OpenTimestamps calendars, block explorers or an RFC 3161 authority.
- **No accounts, no telemetry.** There are no analytics, ads, remote scripts, remote fonts or remote images. Inter is bundled with the app; the CSP is `default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self'; connect-src 'self' ipc: http://ipc.localhost; object-src 'none'; base-uri 'self'; form-action 'self'; frame-ancestors 'none'`.
- **Minimal permissions.** Tauri capabilities grant only `core:default`, `dialog:allow-open` and `dialog:allow-save`; no shell, HTTP or filesystem plugin permissions.
- **Network rules.** All HTTP goes through Rust (`ureq`): HTTPS only except loopback, 12 s global timeout, 5 s connect timeout, no redirects, 256 KiB response cap. Calendar URLs inside a proof are untrusted and may only be contacted if they match trusted calendars.
- **Secrets handling.** The passphrase and 24 recovery words are never stored, logged or sent. They live in component state while a form is open and are zeroized in Rust after use. The words are shown once with no copy button, and copy is blocked on that step.
- **Untrusted bundle content.** Messages, paths, problems, notes and ids from a bundle render as plain React text wrapped in `<bdi>`; nothing from a bundle is interpreted as HTML or executed, and a bundle's own `verify.py` is never run.
- **Exported bundles are not encrypted.** Use partial export to disclose only what the verifier needs, and remember that the bundle still lists the messages of earlier and later versions.

## Testing and quality

Observed on the development machine (Windows 11 build 10.0.28000 x64, Intel Core i9-13900H, 15.6 GB RAM, rustc/cargo 1.100.1, Node 24.13.1, Python 3.12.10):

| Check | Command | Observed result |
| --- | --- | --- |
| Core tests | `cd proofcore && cargo test --release --no-fail-fast` | 51 active tests + 2 ignored long tests (golden writer, 70,000-file round trip): **50 passed, 1 failed on Windows** (`e2e::storage_rejects_bad_input_and_wrong_secrets` panics at `tests/e2e.rs:336` reading the vault file while Windows holds its mandatory byte-range lock, OS error 33). Other suites: e2e 11/12, golden 1 pass + 1 ignored, review 9/9, storage 14/14 + 1 ignored, tsa 1/1, units 14/14. The same suite runs on Ubuntu in CI where file locks are advisory. |
| GUI Rust tests | `cd gui/src-tauri && cargo test` | **9/9 passed** (5 unit + 4 integration): settings defaults/validation, plain HTTP only for loopback, one explorer refused, repair never lowers values, QR SVG; mock-IPC register/export/verify flow, local OpenSSL RFC 3161 authority, backup/restore, vault check, incomplete-backup warnings, unfinished-restore retry, idle lock and device revocation |
| Frontend | `cd gui && npm run lint && npm run build` | **Passed**: `tsc -b`, ESLint and Vite production build; main JS bundle 492.52 kB (156.53 kB gzip), CSS 112.93 kB, Inter fonts bundled locally |
| Browser UI checks (local harness, not in this repository) | Playwright driving Edge against the production build with mocked IPC | **115 checks, 0 issues, 0 console errors**: 86 flow checks + 29 smart-navigation checks at 1280×860 and 360×800, light and dark, no horizontal overflow at 360 px; includes the new vault-health check |
| Time-forgery audit (local differential harness, not in this repository) | 540 generated attacks run through the Rust verifier and `verify.py` | **0.1.0 baseline: 540 cases** (474 PASS, 3 PASS-REJECTED, 38 BENIGN, 15 POLICY-VALID, 3 FORGERY F1, 7 DIFF). ProofCore 0.2.0 adds targeted fixes and regression tests for F1/F3/F4 limits/F5/F8 and partial F2 mitigations; the 540-case harness was not rerun. Status in [`docs/SECURITY_AUDIT.md`](docs/SECURITY_AUDIT.md) and baseline results in `gui/audit/results.csv` |
| Desktop build | `cd gui && npx tauri build` | `proofcore-gui.exe` (18,612,224 bytes) plus `ProofCore_0.2.0_x64_en-US.msi` (6.55 MiB / 6,873,088 bytes) and `ProofCore_0.2.0_x64-setup.exe` (4.57 MiB / 4,790,794 bytes); the standalone exe was started and showed a responding window titled "ProofCore" |
| Android debug build | `cd gui && npx tauri android build --debug --target aarch64 --apk` | `ProofCore_0.2.0_android-arm64-debug.apk` (244,998,425 bytes) rebuilt; no device was connected, so the on-device test record is from the 0.1.0 debug APK (see [`docs/ANDROID.md`](docs/ANDROID.md)) |

CI (`.github/workflows/ci.yml`) runs three jobs on every push to `main`, pull request and manual dispatch: `core` on `ubuntu-latest` (Rust tests with Python `cryptography` and OpenSSL), `gui-frontend` on `ubuntu-latest` (Node 24 `npm ci`, lint, build), and `gui-rust` on `windows-latest` (Node build + `cargo test`). Because this repository uses Git's SHA-256 object format, the workflow downloads the source archive from codeload instead of using `actions/checkout`.

Not tested or not verified:

- A complete proof confirmed in a real Bitcoin block (6 confirmations → `VALID`). RFC 3161 was tested against local OpenSSL authorities; a live OpenTimestamps calendar submission was exercised once from the Android phone (PENDING), not end-to-end to a confirmed block.
- Android release build, signing, Play Store packaging, Android versions below 15, other devices and other ABIs (armv7, x86_64). Only a debug APK was built and installed.
- macOS and Linux desktop builds of the GUI.
- Rendering of the real Tauri desktop window (visual checks used the production frontend in Edge with mocked IPC; the built executable was smoke-launched only, without screenshots). The MSI and NSIS installers were built but not installed or launched in this pass.
- The local browser UI harness and the time-forgery harness are not part of this repository; only their results and the audit CSV/JSON are published.

## Project structure

```text
Proofcore/
  README.md                  this file
  LICENSE                    Apache License 2.0 (preserved verbatim)
  NOTICE                     copyright and third-party credits
  CONTRIBUTING.md            development setup, tests and PR rules
  SECURITY.md                security policy and known findings
  CHANGELOG.md               release history
  .github/workflows/ci.yml   core, frontend and GUI Rust CI
  docs/
    USER_GUIDE.md            task-oriented user guide
    ARCHITECTURE.md          layers, modules, data flow, persistence, testing
    ANDROID.md               Android build, SAF, FLAG_SECURE and limitations
    SECURITY_AUDIT.md        540-case time-forgery audit and findings
    screenshots/             curated UI screenshots (no personal data)
  proofcore/
    Cargo.toml, Cargo.lock   crate proofcore 0.2.0
    SPEC.md                  byte-level proof format specification
    src/                     core library and proof CLI (including atomic files.rs storage helpers)
    tests/                   e2e, review, storage, tsa, units, golden tests
    testdata/                golden bundle and sample .ots fixture
    verify.py                independent Python verifier
    README.md                core crate notes
  gui/
    package.json (0.2.0), package-lock.json, vite.config.ts, tsconfig*.json
    src/                     React 19 frontend (screens, components, lib)
    public/                  app icon
    src-tauri/
      src/                   Tauri commands, state, settings, locations, QR
      tests/                 mock-IPC and RFC 3161 command tests
      capabilities/          minimal Tauri permissions
      icons/                 desktop and store icons
      android/MainActivity.kt  edge-to-edge inset fix to copy after android init
      Cargo.toml, Cargo.lock, build.rs, tauri.conf.json
    audit/                   540-case results.csv and results.json
    README.md                GUI architecture, security properties and test notes
    INNOVATIONS.md           500 UI/security/engineering items (196 shipped, 304 proposed)
```

## Documentation

- [User guide](docs/USER_GUIDE.md) — install, screens, workflows, storage, CLI and troubleshooting.
- [Architecture](docs/ARCHITECTURE.md) — layers, modules, data flow, persistence, threading, security and testing.
- [Android notes](docs/ANDROID.md) — SDK/NDK build, `MainActivity.kt`, SAF, `FLAG_SECURE` and device test record.
- [Security audit](docs/SECURITY_AUDIT.md) — 540-case time-forgery audit, findings F1–F10 and proposed fixes.
- [GUI notes](gui/README.md) — frontend architecture, layout, smart navigation, security properties and test record.
- [GUI innovations](gui/INNOVATIONS.md) — 500 concrete UI, security, performance and engineering items.
- [Core format specification](proofcore/SPEC.md) — byte-level bundle, vault, signature and proof format.
- [Core crate notes](proofcore/README.md) — CLI quick start, verification table, limits and tests.
- [Contributing](CONTRIBUTING.md), [Security policy](SECURITY.md), [Changelog](CHANGELOG.md), [Notice](NOTICE).

## Troubleshooting

| Symptom | Likely cause | Fix |
| --- | --- | --- |
| Core test fails at `tests/e2e.rs:336` with `Os { code: 33 ... locked a portion of the file }` | The test reads the vault file while this process holds Windows' mandatory lock on it | Expected on Windows; run the core suite on Linux or macOS (CI does) or accept 50/51 on Windows. Do not edit the test to skip the check. |
| `python3: command not found` or `No module named cryptography` | Python or the verifier dependency is missing | Install Python 3 and run `python3 -m pip install "cryptography>=47"` |
| RFC 3161 tests fail or print `openssl must run` / skip | OpenSSL CLI is not on `PATH` | Install OpenSSL 3.x; the GUI test prints a skip message when it is missing, core tests require it |
| Screens fail with `invoke` errors in the browser | Running `npm run dev` without Tauri | Use `npx tauri dev` or the built desktop app |
| Header buttons sit under the status bar on Android 15+ | `tauri android init` overwrote `MainActivity.kt` | Copy `gui/src-tauri/android/MainActivity.kt` to `gui/src-tauri/gen/android/app/src/main/java/org/proofcore/app/MainActivity.kt` and rebuild |
| Settings refuse an address | Only `https://` (or `http://localhost` / `http://127.0.0.1`) is accepted; at least 1 calendar and 2 explorers are required | Use HTTPS addresses and add enough entries |
| "Registration is suspended" banner | At least three sources answered and none has seen a Bitcoin block for more than 24 hours | Existing projects still view, export, verify and back up; new registration resumes automatically once blocks are seen |
| Verification returns `UNVERIFIABLE` | Fingerprint, trusted headers, TSA root or revocation file is missing | Supply the fingerprint received beforehand and trusted headers or online explorers; read the Notes and Problems cards |
| Verification returns `PENDING` | The timestamp proof is not yet confirmed deeply enough in Bitcoin (fewer than 6 confirmations) | Check again later with **Check now** |
| Extraction is refused | The target folder already exists | Choose a new folder name |
| `the vault is open in another process` | Another app or CLI process holds the vault lock | Close the other process and retry |
| **Backup incomplete** or `proof backup` lists items | Some stored objects or encrypted file copies are damaged or missing | Run **Check stored data** / `proof check --files`, keep the damaged vault for inspection and restore from an earlier good backup if available |
| `headers.txt` rejected or verification `PENDING` unexpectedly | Spoofed `tip`, duplicate height, broken `prev_hash` link, header time too far ahead, or fewer than 6 linked headers | Supply contiguous `prev_hash`-linked headers and a `tip` equal to the highest height present; confirmations count only linked headers |
| **Vault health** reports issues | One or more stored objects or file copies cannot be decrypted or read | The report names each item; export/verify unaffected versions and restore from backup when needed |

## Limitations and roadmap

- **Audit findings: F2 remains open and F6/F7/F9/F10 are open or accepted.** ProofCore 0.2.0 fixes F1 (spoofed `tip`), F3 (Windows reserved/trailing paths), F5 (duplicate header heights) and F8 (document-count caps), and tightens F4 (renewal limits and documented semantics). F2 is only partially mitigated: linked-header confirmations, a 7200 s future bound and explorer block-hash matching are in place, but median-time-past, cumulative work, retargeting, chain selection, a chain-derived difficulty floor (default `1e12`) and independent explorer trust are not implemented. F6 (Rust/Python RFC 3161 token classification), F7 (TSA revocation/future `genTime`), F9 (ancestor revocation) and F10 (unsigned proof fields) remain open or accepted. The 540-case audit results are the 0.1.0 baseline and the harness was not rerun for 0.2.0. See [`docs/SECURITY_AUDIT.md`](docs/SECURITY_AUDIT.md). No human expert has audited this code; do not use it for legal or commercial claims without an independent review.
- **Device keys are software-only.** TPM and Android Keystore support would require implementing `DeviceSigner`.
- **Android is debug-only.** No release keystore, signing config, Play Store packaging or release APK/AAB is included; the debug APK is large because it is unstripped.
- **Platform coverage is uneven.** The desktop app was built and smoke-tested on Windows 11 only; macOS and Linux GUI builds were not tested. The core has run on Linux and Windows (with the lock-file test caveat above).
- **Real Bitcoin confirmation was not observed end-to-end.** Run the throw-away project flow in [`proofcore/README.md`](proofcore/README.md) before relying on a real proof.
- **No live TSA/explorer guarantee.** Public calendars, explorers and RFC 3161 authorities are third-party services and can change or disappear; the GUI lets you configure your own addresses.

## License and credits

ProofCore is released under the [Apache License 2.0](LICENSE). Copyright (c) 2026 Taha-Kelley. Third-party components and their licenses are listed in [NOTICE](NOTICE); the exact Rust and npm dependency versions are pinned in `proofcore/Cargo.lock`, `gui/src-tauri/Cargo.lock` and `gui/package-lock.json`.
