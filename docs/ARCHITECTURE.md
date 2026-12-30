# Architecture

This document describes how ProofCore is organised, how data moves through it, where it is stored, how concurrency and security are handled, and what has actually been verified. It describes version 0.1.0.

## 1. Overview

ProofCore proves that a set of files existed, unchanged, no later than a timestamp anchored in Bitcoin (or an RFC 3161 authority), and that the record was signed by a device certified by an identity whose fingerprint the verifier knew in advance.

Design goals:

- **Local-first:** files are hashed and encrypted on the device; only blinded digests leave it.
- **Independent verification:** the Rust verifier (`proofcore`) and the Python verifier (`verify.py`) share no code and are both exercised by the test suite.
- **Byte-exact format:** [`proofcore/SPEC.md`](../proofcore/SPEC.md) defines the CBOR structures, vault header, signatures, proofs and bundle layout.
- **Minimal trusted computing base in the UI:** all cryptography, file hashing, timestamp validation and verdicts happen in Rust; the frontend renders results and never decides validity.
- **Deterministic, network-free tests:** tests use local fakes, loopback HTTP servers and throw-away OpenSSL authorities.

## 2. Layer map

```text
┌──────────────────────────────────────────────────────────────────────┐
│ UI layer: React 19 + TypeScript + Tailwind v4 + shadcn/ui           │
│ gui/src/{App.tsx,screens/,components/,lib/}                          │
│  • renders status, screens, dialogs; calls typed invoke() wrappers   │
│  • no hashing, key derivation, signature or timestamp logic          │
└───────────────────────────────┬──────────────────────────────────────┘
                                │ Tauri IPC (JSON commands)
┌───────────────────────────────▼──────────────────────────────────────┐
│ Command layer: Tauri v2 crate proofcore-gui (gui/src-tauri/src/)     │
│  commands.rs  state.rs  settings.rs  locations.rs  qr.rs  error.rs   │
│  • AppState holds Mutex<Option<Vault>>, settings, sync status         │
│  • blocking work runs in spawn_blocking                              │
│  • desktop paths or Android SAF content URIs                         │
└───────────────────────────────┬──────────────────────────────────────┘
                                │ library calls (path dependency)
┌───────────────────────────────▼──────────────────────────────────────┐
│ Core layer: Rust crate proofcore (proofcore/src/)                    │
│  vault  seal  crypto  model  merkle  cbor  bundle  backup            │
│  verify  network  anchors/{ots,bitcoin,tsa}  error  bin/proof.rs     │
│  • encrypted vault, hybrid signatures, timestamp proofs, verdicts    │
└───────────────────────────────┬──────────────────────────────────────┘
                                │ HTTPS (ureq, Rust only)
┌───────────────────────────────▼──────────────────────────────────────┐
│ External services: OpenTimestamps calendars, Esplora block explorers, │
│ RFC 3161 timestamp authorities                                        │
└──────────────────────────────────────────────────────────────────────┘

Independent verifier: proofcore/verify.py (Python 3, cryptography, OpenSSL
CLI only for RFC 3161) reads bundles and headers without sharing Rust code.
```

## 3. Module reference

### `proofcore` (Rust library and CLI)

| File | Responsibility |
| --- | --- |
| `src/lib.rs` | Crate root; `#![forbid(unsafe_code)]`; exports modules and `Error`/`Result` |
| `src/cbor.rs` | Deterministic CBOR subset (unsigned ints, byte/text strings, arrays), shortest-form lengths, depth limit 16, no trailing bytes |
| `src/crypto.rs` | SHA-256 helpers, HKDF-SHA256, random bytes, hybrid ECDSA P-256 + ML-DSA-65 keys/signatures, `DeviceSigner` trait, `SoftwareKeys`, fingerprint |
| `src/model.rs` | Signed values (`Signed`), `DeviceCert`, `Version`, `Revocation`, `Witness`, `Renewal`, `FileEntry`, path normalisation |
| `src/merkle.rs` | Leaf/node hashing, Merkle root and inclusion path generation/verification |
| `src/seal.rs` | Streaming AES-256-GCM sealing (`SealWriter`/`OpenReader`) bound to a label, plus byte helpers |
| `src/vault.rs` | Vault create/open with Argon2id (64 MiB, 3 passes) + single-instance lock; register versions, store encrypted blobs, manage devices/certs/proofs; `Input` readers; `MIN_PASSPHRASE = 10`, `MAX_FILES = 100_000` |
| `src/backup.rs` | Encrypted backup file create/restore (recovery words + backup key, 128 MiB object cap) |
| `src/bundle.rs` | Bundle encode/decode, zip layout checks, bundle writer; 64 MiB index cap; embeds a copy of `verify.py` |
| `src/verify.rs` | `Policy`, `Report`, `Verdict`, file/record/signature/chain/proof checks, optional extraction (8 GiB cap), revocation file encode/decode |
| `src/network.rs` | `NetworkState` (`Normal`, `Offline`, `Suspended`, `Migrated`), halt `Policy`, `STALE_SECONDS = 24h`, `MIN_SOURCES = 3`, `next_state` |
| `src/anchors/mod.rs` | `Proof` records, proof encoding, `Http` trait with `ureq` implementation, `require_https` |
| `src/anchors/ots.rs` | OpenTimestamps parsing, serialisation, merging and walking; calendar submission and upgrade; limits (message 4096, nodes 10,000, reply 10,000, file 64 KiB); default calendars |
| `src/anchors/bitcoin.rs` | 80-byte `Header`, PoW check, difficulty, `TrustedHeaders` parsing, `Explorers` queries; `DEFAULT_MIN_DIFFICULTY = 1e12`, `DEFAULT_MIN_CONFIRMATIONS = 6`, default explorers |
| `src/anchors/tsa.rs` | RFC 3161 request construction, reply inspection, root loading, token verification against roots |
| `src/error.rs` | `Error` variants (`Input`, `NotFound`, `Unlock`, `Crypto`, `Network`, `Unavailable`, `Suspended`, …) |
| `src/bin/proof.rs` | `clap` CLI: init, info, register, list, network, anchor, devices, upgrade, tsa, export, verify, witness, add-witness, revoke, revocations, renew, backup, restore |
| `verify.py` | Independent Python verifier; same verdicts and exit codes; OpenSSL CLI only for RFC 3161 |

### `proofcore-gui` (Tauri backend)

| File | Responsibility |
| --- | --- |
| `src/main.rs` | Desktop entry point (`proofcore_gui_lib::run`) |
| `src/lib.rs` | Tauri builder, plugin setup (`dialog`, `android-fs`), window hardening (`FLAG_SECURE` on Android), background loop (10 s tick: idle lock check; hourly sync on start and every hour), `configure` helper used by tests |
| `src/state.rs` | `AppState`: `Mutex<Option<Vault>>`, cached identity/fingerprint/QR, settings, sync status, activity timestamp; `IDLE_LOCK_SECS = 5 * 60`, `SYNC_INTERVAL_SECS`; vault dir `app_data_dir()/vault`, settings `app_data_dir()/settings.json` |
| `src/commands.rs` | All `#[tauri::command]` handlers and blocking implementations: status, create/unlock/lock, restore, projects, register, version detail, export, timestamp, witness, renew, resubmit, verify, sync, settings, backup, devices, revoke, save revocation, pickers; sync loop calls `upgrade` + `update_network` |
| `src/settings.rs` | `Settings { explorers, calendars, tsa_url }`; HTTPS validation (loopback HTTP allowed); `validated()` requires ≥1 calendar and ≥2 explorers, ≤16 addresses; `repaired()` never lowers security minimums |
| `src/locations.rs` | Unified file access for desktop paths and Android SAF `content://` URIs; `collect_inputs` refuses symlinks, enforces `MAX_INPUTS = 100_000` and depth 64; pickers for files/folders/save |
| `src/qr.rs` | Fingerprint QR code rendered as self-contained SVG |
| `src/error.rs` | `CmdError { code, message }` serialized to the frontend |
| `tests/commands.rs` | Command-layer integration tests through Tauri mock IPC and a local OpenSSL RFC 3161 authority |

### GUI frontend (`gui/src/`)

| File / folder | Responsibility |
| --- | --- |
| `main.tsx`, `App.tsx` | Bootstrap, theme provider, lazy-loaded screens, app state machine (locked modes, unlock, projects, version, public verify, public guide), Tauri event listeners for lock and sync |
| `index.css` | Tailwind v4 theme tokens, light/dark palettes, radial glows and dot grid, reduced-motion rules |
| `lib/api.ts` | TypeScript types and typed `invoke()` wrappers for every command |
| `lib/files.ts` | File and folder pickers (desktop dialog plugin or Android SAF via commands) |
| `lib/format.ts` | Byte size, date (local + UTC), hex and path display helpers; no cryptography |
| `lib/qr.ts`, `lib/utils.ts` | QR data-URL helper and `cn` class merge |
| `components/app-shell.tsx` | Floating sidebar rail (pinned 240 px / 64 px, hover/focus overlay, persisted), top bar, mobile pill navigation, skip link |
| `components/public-shell.tsx` | Shell for unauthenticated Verify and Guide screens |
| `components/command-palette.tsx` | Ctrl/Cmd+K palette with multi-token filtering, grouped commands, keyboard navigation and ARIA combobox/listbox |
| `components/guide-screen.tsx` | In-app "How it works" guide with six steps, verdicts, FAQ, safety rules and quick actions |
| `components/theme-provider.tsx`, `theme-toggle.tsx` | Light/dark/system theme persistence |
| `components/brand.tsx`, `copy-button.tsx`, `date-both.tsx`, `page-header.tsx`, `password-input.tsx`, `status-badges.tsx` | Shared UI building blocks and exact-label badges |
| `components/ui/*` | shadcn/ui primitives (button, card, dialog, dropdown, select, tabs, tooltip, sonner, …) |
| `screens/welcome-screen.tsx` | Create identity or restore from backup |
| `screens/onboarding-screen.tsx` | Passphrase, 24-word display (copy blocked), 4-word check, fingerprint/QR |
| `screens/unlock-screen.tsx` | Passphrase unlock, verify without unlocking, restore link |
| `screens/restore-screen.tsx` | Backup file, 24 words, new passphrase, replace confirmation |
| `screens/projects-screen.tsx` | Project/version cards, badges, network banners, sync status, Check now |
| `screens/register-screen.tsx` | Project name, message, file/folder selection, per-calendar results |
| `screens/version-screen.tsx` | Record details, proofs, export (full/partial), TSA, witness, resubmit, renew |
| `screens/verify-screen.tsx` | Public verification flow, verdict, details, Problems and Notes |
| `screens/security-screen.tsx` | Identity, backup, devices/revocation, calendar/explorer/TSA settings |

## 4. Data flow

### Registering files

1. The frontend collects file or folder locations through `pick_files` / `pick_folder` (desktop dialog or Android SAF) and calls `register`.
2. `locations::collect_inputs` validates paths or SAF URIs, refuses symlinks and enforces input/depth limits.
3. `proofcore::Vault::register` streams each input through `verify::digest_stream` (SHA-256 and SHA3-256) while `seal::SealWriter` writes an encrypted blob to `vault/blobs/<HMAC name>`.
4. `merkle::root` computes the file Merkle root; a `Version` record is built with file entries, parent heads and message, then signed by the device key (`Signed::create`) and stored under `vault/records/`.
5. The command returns the version id (`head`) and the UI refreshes the project list.

### Anchoring and upgrading

1. `anchor` / `resubmit` collect pending version ids, hash each signed record into a digest and submit it to configured calendars with `ots::submit` (HTTPS only). Each reply is stored as an OpenTimestamps proof.
2. `upgrade` (run by `sync_now`, the hourly background loop, or the CLI) asks trusted calendars for upgraded proofs (`ots::upgrade`), walks the resulting timestamp tree, extracts Bitcoin block-header attestations and checks them against trusted headers or explorer responses (`TrustedHeaders`, `Explorers`).
3. `Vault::update_network` combines explorer block times with `network::next_state` to set `Normal`, `Offline` or `Suspended`; the state is persisted in `meta`.

### Exporting and verifying

1. `export_bundle` builds a `Bundle` (`bundle::write`): zip entries for `bundle.cbor` (signed records, manifests, proofs, certs, witnesses, renewals, revocations) and the selected files, plus an embedded copy of `verify.py`. Partial exports record the disclosed subset.
2. `verify_bundle` (or `proof verify` / `verify.py`) checks the zip layout and CBOR, verifies hybrid signatures and device certificates against the expected fingerprint, checks the version chain and Merkle roots, hashes the files, evaluates OpenTimestamps and RFC 3161 proofs against trusted headers/explorers/roots, applies revocation files and returns a `Report { verdict, proven_time, files, witnesses, problems, notes, … }`.
3. If `extract` is provided, `verify` writes the verified files into a new directory after path normalisation and size checks.

## 5. Persistence and data layout

The vault is a directory (GUI: `app_data_dir()/vault`; CLI: `./vault` or `--vault`):

| Entry | Contents |
| --- | --- |
| `vault.cbor` | Argon2id salt/params (64 MiB, 3 passes) and the data key sealed under the passphrase-derived KEK |
| `lock` | File lock held while the vault is open; a second process is refused |
| `device` | Sealed device signing secrets (P-256 scalar and ML-DSA seed) |
| `meta` | Sealed identity metadata: master public key, backup key, device certificate, network state, projects |
| `blobs/` | Sealed file contents, named by HMAC-SHA256 of the file digest so names reveal nothing |
| `certs/`, `records/`, `manifests/`, `docs/`, `proofs/` | Sealed certificates, signed version records, manifests, witness/renewal/revocation documents and timestamp proofs |

Outside the vault, `app_data_dir()/settings.json` holds non-secret preferences (`explorers`, `calendars`, `tsa_url`), and `app_data_dir()/verified/` is the default extraction target on Android (private app storage).

What is safe to delete: `verified/` extraction output and old `vault.previous-*` folders after a successful restore. What must be backed up: the encrypted backup file and the 24 recovery words on paper. The vault folder is encrypted but deleting it without a backup loses the identity and projects.

## 6. Concurrency and threading

- The Tauri runtime is async; all heavy operations (Argon2 create/open/restore, registration hashing/encryption, verification, network calls) run inside `spawn_blocking`.
- `AppState` owns `Mutex<Option<Vault>>`; only one vault instance is open at a time. A file lock in the vault directory prevents another process from opening the same vault.
- The background loop in `lib.rs` wakes every 10 seconds: it calls `lock_if_idle` (dropping the vault after 5 minutes without activity) and triggers sync on startup and hourly. Sync emits `sync-finished` and lock emits `vault-locked` events to the frontend.
- Network requests use `ureq` with a 12 s global timeout, 5 s connect timeout, no redirects and a 256 KiB response cap.
- On Android, SAF reads are copied to a private cache temp file for seeking and removed when dropped; writes stream to a cache file and then copy to the SAF URI.

## 7. Security and privacy

- **Local encryption:** Argon2id derives a KEK from the passphrase; a random data key seals all vault objects with AES-256-GCM via `aead-stream`, bound to object labels. The passphrase, recovery words and derived keys are zeroized (`zeroize`).
- **Hybrid signatures:** every signed record carries both ECDSA P-256 and ML-DSA-65 signatures over the same body; verification requires both. Device certificates chain to the identity master key; fingerprint is derived from the master public key.
- **Network boundary:** only Rust performs HTTP. Calendar URLs inside proofs are untrusted and only contacted when they match trusted calendars. HTTPS is required except loopback. The frontend CSP blocks remote connections except Tauri IPC and blocks inline scripts.
- **Untrusted input:** bundle text is rendered as plain React text (with `<bdi>`); the bundle's embedded `verify.py` is never executed. Zip layout checks reject extra entries, prefix bytes, bad sizes and non-canonical CBOR. Path normalisation rejects `..`, absolute paths, backslashes and empty components (see audit F3 for Windows reserved names).
- **Android:** `FLAG_SECURE` is set on the window; vault and extraction live in private app storage; SAF URIs are handled through `tauri-plugin-android-fs`.
- **Tauri capabilities:** only `core:default`, `dialog:allow-open` and `dialog:allow-save`.
- **Known weaknesses:** the 540-case audit in [SECURITY_AUDIT.md](SECURITY_AUDIT.md) documents F1 (`tip` spoofing), F2 (no chain/consensus-time validation, weak `1e12` floor, explorer trust), F3 (Windows reserved names) and F4–F10. These remain unfixed in the core at 0.1.0.

## 8. Error handling

- Core errors use `proofcore::Error` (input, not found, unlock, crypto, network, unavailable, suspended, and wrapped I/O/CBOR errors). The CLI prints the error and exits non-zero; `verify` maps verdicts to exit codes 0/1/3/4.
- The command layer maps errors to `CmdError { code, message }` with stable codes such as `input`, `io`, `unlock`, `words`, `not_found`, `unsupported`, `network`, `internal`. The frontend displays `message` in a toast or inline alert.
- Verification never throws on damaged input: it returns a `Report` with `problems` and `notes`, and the UI always shows both cards (including "No problems found." / "No notes.").
- Logging: no vault secrets, passphrases, recovery words or file contents are logged. The GUI surfaces sync errors in the status area and as toasts.

## 9. Testing strategy

| Suite | Location | What it covers | Observed result (Windows 11 x64, Rust 1.100.1) |
| --- | --- | --- | --- |
| Core unit tests | `proofcore/tests/units.rs` | CBOR, crypto, Merkle, sealing, model/path rules, network state | 11/11 passed |
| Core e2e | `proofcore/tests/e2e.rs` | Vault lifecycle, registration, export, tamper detection, backup/restore, halt, storage hygiene, Python verifier agreement | 10/11 passed on Windows; `storage_rejects_bad_input_and_wrong_secrets` fails at `tests/e2e.rs:304` because Windows holds a mandatory lock on the vault file (OS error 33); expected to pass on Linux CI |
| Core review regressions | `proofcore/tests/review.rs` | Adversarial review fixes, including forged RFC 3161 replies and certificate chains | 9/9 passed |
| Core TSA | `proofcore/tests/tsa.rs` | Real `openssl ts` authority, trusted/untrusted roots, Python agreement | 1/1 passed |
| Golden compatibility | `proofcore/tests/golden.rs` | A bundle written by the first release keeps verifying; `write_golden` is ignored and only run on a deliberate format change | 1 passed, 1 ignored |
| GUI Rust unit tests | `gui/src-tauri/src/{settings,qr}.rs` | Settings defaults/validation/repair, loopback HTTP rule, QR SVG | 5/5 passed |
| GUI command integration | `gui/src-tauri/tests/commands.rs` | Mock Tauri IPC: create/unlock, register Unicode folder, export, verify (fingerprint/tamper/partial), local OpenSSL RFC 3161, backup/restore, idle lock, devices/revocation | 3/3 passed (12.3 s) |
| Frontend checks | `gui/` | `tsc -b`, ESLint, Vite production build | Passed; main JS 492,481 bytes, CSS 112,933 bytes |
| Browser UI checks (local harness, not committed) | Playwright + Edge against production build with mocked IPC | Onboarding, verify verdicts, projects/banners, version, security, backup/revoke, dark mode, smart navigation, no overflow at 360 px | 114 checks, 0 issues, 0 console errors |
| Time-forgery audit (local harness, not committed) | Rust + Python differential runs | 540 attacks across OTS, bundle/index, chain/coverage, witness/renewal/revocation, RFC 3161, explorer mocks | 474 PASS, 3 PASS-REJECTED, 38 BENIGN, 15 POLICY-VALID, 3 FORGERY, 7 DIFF |

CI (`.github/workflows/ci.yml`) runs the core suite on `ubuntu-latest`, frontend lint/build on `ubuntu-latest`, and the GUI Rust tests on `windows-latest`. The workflow downloads the source archive from codeload because the repository uses Git's SHA-256 object format, which `actions/checkout` cannot fetch yet.

## 10. Interface architecture

- **State:** `App.tsx` holds `status` (`AppStatus` from `get_status`), locked mode (`auto`/`create`/`restore`/`restore-replace`), public verify/guide flags, active screen and version head. Child screens receive callbacks and reload data through `api.ts`.
- **Lazy screens:** Guide, Register, Security, Verify and Version are loaded with `React.lazy` and a spinner fallback; Welcome, Onboarding, Unlock, Restore and Projects are eagerly loaded.
- **Navigation:** `AppShell` renders the floating sidebar rail (desktop) or the mobile pill bar; `PublicShell` wraps Verify and Guide when the vault is locked. Navigation resets scroll to the top. The command palette exposes the same navigation plus theme and lock actions.
- **Theming:** `next-themes` with class-based light/dark/system; CSS variables in `index.css` define the neutral/teal palette; Inter is bundled via `@fontsource-variable/inter`.
- **Error isolation:** each command call is wrapped in try/catch; errors convert through `toCmdError` and show in toasts or inline alerts; sync errors are stored in `SyncStatus` and shown on Projects. The app never crashes on a failed command.
- **Accessibility:** skip link, semantic landmarks, ARIA combobox/listbox in the palette, focus-visible rings, native titles on collapsed nav items and `prefers-reduced-motion` support.

## 11. Configuration

| Setting | Default | Validation |
| --- | --- | --- |
| `explorers` | `https://blockstream.info/api`, `https://mempool.space/api`, `https://mempool.emzy.de/api` | ≥2 required, ≤16, HTTPS only (HTTP only for `localhost` / `127.0.0.1`), trailing slash removed, duplicates removed |
| `calendars` | `https://a.pool.opentimestamps.org`, `https://b.pool.opentimestamps.org`, `https://a.pool.eternitywall.com`, `https://ots.btc.catallaxy.com` | ≥1 required, ≤16, same address rules |
| `tsa_url` | empty | empty or HTTPS (HTTP only for localhost) |
| Policy | `min_difficulty = 1e12`, `min_confirmations = 6`, `CLOCK_MARGIN = 7200` s | The GUI never overrides `min_difficulty` or `min_confirmations`; the backend starts from `Policy::default()` |
| Idle lock | 300 s | `IDLE_LOCK_SECS` in `state.rs` |
| Sync interval | hourly, plus on startup | `SYNC_INTERVAL_SECS` in `state.rs` |
| Vault path | `app_data_dir()/vault` (GUI), `./vault` (CLI) | `--vault` / `PROOF_VAULT` override for the CLI |
| Input limits | 100,000 files, depth 64, message ≤ 4096 bytes | Enforced in `locations.rs` and `proofcore` |

## 12. Extension points

- **New Tauri command:** add a `#[tauri::command]` handler in `gui/src-tauri/src/commands.rs`, register it in `generate_handler!` in `lib.rs`, add a typed wrapper in `gui/src/lib/api.ts`, then call it from a screen.
- **New screen:** add a component in `gui/src/screens/`, add it to `NavScreen` and `AppShell` navigation, route it in `App.tsx` (lazy-load it if it is not needed on first paint), and add the command-palette entry and `G` shortcut if it belongs in navigation.
- **New anchor type:** add a module under `proofcore/src/anchors/`, extend `Proof` handling in `anchors/mod.rs` and `verify.rs`, update `SPEC.md`, `verify.py` and add golden/review tests. The core README notes that a software update can add an anchor via `POLICY` plus a new proof type.
- **New storage backend or platform picker:** extend `locations.rs` so desktop paths and SAF URIs share the same `Input` abstraction.
- **Android project:** run `npx tauri android init` in `gui/`, copy `gui/src-tauri/android/MainActivity.kt` over the generated file, and keep `gen/` untracked.

## 13. Verification status and known constraints

Verified on the development machine (Windows 11 build 10.0.28000 x64, Intel Core i9-13900H, 15.6 GB RAM, Rust 1.100.1, Node 24.13.1, Python 3.12.10):

- Core: 33 active tests, 32 pass on Windows; one lock-scan test fails on Windows due to mandatory byte-range locking (OS error 33); all 33 active tests passed in the Ubuntu CI job for commit `8d7a8d0`.
- GUI Rust: 8/8 pass (settings, QR, mock IPC flows, local OpenSSL RFC 3161, backup/restore/idle lock/revocation).
- Frontend: `tsc -b`, ESLint and production build pass.
- Browser UI: 114 local Playwright checks against the production build with mocked IPC (0 issues, 0 console errors).
- Time-forgery audit: 540 cases; three confirmed forgery findings (F1, F2, F3) remain unfixed in the core; full report in [SECURITY_AUDIT.md](SECURITY_AUDIT.md).
- Desktop: `npx tauri build` produced `proofcore-gui.exe` (18,416,128 bytes), `ProofCore_0.1.0_x64_en-US.msi` (6.49 MiB) and `ProofCore_0.1.0_x64-setup.exe` (4.53 MiB); the standalone exe was smoke-launched (window titled "ProofCore"); the installers were built but not installed.
- Android: debug APK built with NDK 29, SDK platform 37 and JDK 17, installed and exercised on a Samsung SM-A366B (Android 17 / API 37, arm64-v8a): FLAG_SECURE, onboarding, SAF register/submit, export, verify (PENDING/INVALID/UNVERIFIABLE), backup, relaunch. Not tested: release signing/store packaging, other devices/ABIs/Android versions, on-device VALID with a confirmed Bitcoin proof.
- Not verified: macOS/Linux GUI builds, real Tauri window rendering screenshots, a complete Bitcoin confirmation to `VALID` end-to-end, live public TSA/explorer guarantees. See the [README](../README.md#limitations-and-roadmap) for the full list.
