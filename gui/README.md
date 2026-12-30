# ProofCore GUI

A desktop and Android interface for the `proofcore` library, built with Tauri v2, React 19, TypeScript, Tailwind CSS v4 and shadcn/ui (style `base-nova`, neutral base, teal theme, Inter, Lucide icons).

Everything the app decides — encryption, hashing, signing, timestamp verification and the final verdict — happens in Rust through `proofcore`. The frontend only renders what the Rust commands return.

## Screens

| Screen | What it does |
| --- | --- |
| Welcome | Create an identity or restore from backup |
| Onboarding | Passphrase (twice, at least `MIN_PASSPHRASE`), the 24 words shown once with no copy button, a random 4-word check, then the fingerprint with copy button, QR code and "Give this to your verifier now" |
| Unlock | Passphrase unlock, plus links to verify a bundle without unlocking and to restore from backup |
| Restore | Encrypted backup file, 24 words, new passphrase; explicit confirmation before replacing an existing vault (the old vault folder is kept aside as `vault.previous-<timestamp>`); an interrupted restore leaves an unfinished draft that can simply be retried |
| Projects | Projects and versions newest first, with "Local only / Waiting for Bitcoin / Proven" badges, network banners (suspended / offline / migrated) and sync status |
| Register | Project name, message (max 4096 bytes), files or a folder (symlinks refused), automatic timestamp submission, per-calendar result |
| Version | Record and evidence, proofs list, full or partial export with an "exported files are not encrypted" warning, RFC 3161 timestamp, witness attach/create, submit again, renew |
| Verify | Works without unlocking: bundle, expected fingerprint, header source (online / file / none), optional trusted TSA roots and revocation files, extraction into a new folder, large verdict, proven date, file list, and Problems and Notes cards that are always shown |
| Security | Identity fingerprint + QR, encrypted backup (warns and lists items when incomplete), **Check stored data** vault-health check, device list with revocation (requires the 24 words; saves the revocation file to send to verifiers), OpenTimestamps calendars (at least 1) and block explorers (at least 2) |
| Guide | "How it works": six steps from files to proof, what the four verdicts mean, what a proof does and does not say, good-to-know answers (Bitcoin timing, RFC 3161, witnesses, partial exports, verification without unlocking, recovery, revocation), safety rules, and quick actions. Also reachable from the Welcome and Unlock screens without unlocking |

## Architecture

```
gui/
  src/                     React frontend
    lib/api.ts             typed invoke() wrappers for every Rust command
    lib/files.ts           file/folder pickers (desktop dialog plugin, Android SAF)
    lib/format.ts          byte/date/hex/path helpers (no crypto)
    lib/qr.ts              data-URL wrapper around the Rust-generated QR SVG
    components/            app shell, public shell, guide screen, theme toggle, badges, copy buttons, UI primitives
    screens/               the screens listed above
  src-tauri/               Rust crate proofcore-gui
    src/lib.rs             plugin setup, window hardening, background loop (idle lock + hourly sync)
    src/commands.rs        all #[tauri::command] handlers and the blocking implementations
    src/state.rs           AppState: Mutex<Option<Vault>>, cached identity, sync status, events
    src/settings.rs        persisted calendars/explorers/TSA address, validated and repaired
    src/locations.rs       desktop paths and Android SAF content URIs
    src/qr.rs              fingerprint QR code rendered to SVG
    src/error.rs           CmdError { code, message }
    tests/commands.rs      command-layer integration tests through real Tauri mock IPC
    android/MainActivity.kt  edge-to-edge inset fix to copy into gen/android after init
  src-tauri/capabilities/default.json
```

- `Vault` lives in `Mutex<Option<Vault>>` inside the app's private data directory (`app_data_dir()/vault`). Only one vault instance is open at a time. `export_backup` returns `warnings` when stored data could not be read, `restore_backup` accepts an unfinished draft folder for retry, and `check_vault(files)` runs `Vault::check`.
- Argon2 work (`create`, `open`, `restore`), registration, verification and all network calls run in `spawn_blocking`.
- The background loop runs every 10 seconds: it locks the vault after 5 idle minutes and runs `upgrade` + `update_network` (sync) on start and then hourly. Emits `vault-locked` and `sync-finished` events to the UI.
- `proofcore` is referenced as `proofcore = { path = "../../proofcore" }` in `src-tauri/Cargo.toml` because the Tauri crate lives in `src-tauri/`, one level below `gui/` (a `path = ".."` from there would resolve to `gui/`, not the core). The GUI uses core 0.2.0 (storage hardening, vault check, backup warnings, verifier fixes).

## Layout

The interface is a fluid, floating layout that adapts to the window size: a rounded sidebar pinned 12 px from the window edge, a pill top bar, and a content area that fills the remaining width with compact 4/8/12/16 spacing. On wide screens the pages switch to multi-column grids (Projects, Security, Register, Verify and Version at `lg`/`xl`, Guide steps and FAQ at `xl`), and on small screens a floating pill navigation bar sits above the bottom edge. Buttons, inputs and cards use rounded shapes, the palette uses the shadcn/ui `base-nova` style (neutral base, teal primary, Inter, Lucide icons), and soft radial glows with a faint dot grid mark the canvas in light and dark themes. Navigating between screens scrolls back to the top.

### Smart floating navigation

- **Sidebar rail:** the desktop sidebar is pinned open by default (240 px). The pin button collapses it to a 64 px floating rail; hovering or focusing the rail expands it as an overlay (content never shifts) and the choice is stored locally. Each item shows its keyboard hint.
- **Command palette:** `Ctrl+K` / `Cmd+K`, the header `Jump to…` button, or the mobile search icon opens a filterable palette of screens and actions (theme, lock) with arrow-key navigation, `Enter` to run, and `Esc` to close.
- **Keyboard shortcuts:** press `G` then `P` (Projects), `R` (Register), `V` (Verify), `S` (Security) or `G` (Guide) outside text fields.
- **Mobile bar:** the active tab expands into a labelled pill, and the bar slides away while scrolling down and returns on scroll up, near the top, or at the bottom.
- **Accessibility:** skip-to-content link, ARIA combobox/listbox palette, visible focus rings, and `prefers-reduced-motion` handling.

A numbered list of 500 UI, security, performance and engineering items (196 implemented and verified, 304 proposed) is in [`INNOVATIONS.md`](./INNOVATIONS.md). A 540-case time-forgery audit of the verifiers (0.1.0 baseline) with 0.2.0 remediation status is in [`docs/SECURITY_AUDIT.md`](../docs/SECURITY_AUDIT.md) and `audit/results.csv`.

## Security properties

- **Passphrase and 24 words**: never logged, never stored, never sent anywhere. They exist only in component state while a form is open, and are zeroized in Rust (`zeroize`) after use. The words are shown once with no copy button and copy is blocked on that step.
- **No cryptography or validity logic in JavaScript**: no hashing, no key derivation, no signature or timestamp checks. `VALID` is rendered as green "Verified" only when Rust returns `report.verdict === "VALID"`; `PENDING`, `INVALID` and `UNVERIFIABLE` use distinct colors, icons and wording. `problems` and `notes` are always rendered, even when empty ("No problems found." / "No notes.").
- **Fixed policy limits**: the UI never sends `min_difficulty` or `min_confirmations`; the backend always starts from `Policy::default()`. Explorers must number at least 2 and calendars at least 1 — enforced in the form and again in Rust (`Settings::validated()`), and repair never lowers values below the defaults.
- **Strict CSP**: `default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self'; connect-src 'self' ipc: http://ipc.localhost; object-src 'none'; base-uri 'self'; form-action 'self'; frame-ancestors 'none'`. Inter is bundled via `@fontsource-variable/inter`; there are no remote scripts, fonts, images or analytics.
- **Minimal permissions**: only `core:default`, `dialog:allow-open`, `dialog:allow-save`. No shell, HTTP or filesystem plugin permissions.
- **Untrusted text**: messages, file paths, problems, notes, witness and device ids are rendered as plain React text, wrapped in `<bdi>` where they come from a bundle. Nothing from a bundle is interpreted as HTML or executed; a bundle's own `verify.py` is never run.
- **Android**: `FLAG_SECURE` is set on the window (screenshots, screen recording and the recents preview are blocked), the vault lives in the app's private data directory, files are read/written through SAF content URIs via `tauri-plugin-android-fs`, and extraction goes to a private `verified/` folder inside the app data directory.
- **Idle lock**: after 5 minutes without activity the vault handle is dropped and the UI returns to the unlock screen.
- **Network**: all HTTP goes through Rust (`ureq`, 12 s global timeout, 5 s connect timeout, no redirects, 256 KiB response cap). Settings accept only `https://` (plain `http://` only for loopback).
- **Storage health and backups**: atomic vault writes and unfinished-draft cleanup live in the core; the GUI surfaces incomplete backups with the exact missing/damaged items and runs `Vault::check(files)` from **Check stored data**.

## Running and building

Prerequisites: Node 20+, Rust 1.92+, and for desktop builds the Tauri prerequisites (on Windows: WebView2 and MSVC build tools). For Android: Android Studio with SDK, NDK, and JDK 17+.

```bash
cd gui
npm install
npm run dev          # Vite frontend only (no Tauri backend; screens call invoke and will fail outside Tauri)
npm run build        # tsc -b && vite build
npm run lint         # eslint
npx tauri dev        # desktop app in development
npx tauri build      # desktop release build + installers
```

Desktop tests (unit + command-layer integration tests through Tauri's mock IPC runtime):

```bash
cd gui/src-tauri
cargo test
```

Android:

```bash
cd gui
npx tauri android init     # generates gui/src-tauri/gen/android (needs Android SDK + NDK + JDK 17+)
npx tauri android dev      # run on a connected device or emulator
npx tauri android build --apk --target aarch64   # debug/release APK for 64-bit ARM
```

Notes for Android builds:

- `src-tauri/gen/android` is generated by `tauri android init` and is not committed. The customised activity that adds a `WindowInsets` listener (padding the web view below the status bar and above the navigation bar) is tracked at `src-tauri/android/MainActivity.kt`; copy it over `src-tauri/gen/android/app/src/main/java/org/proofcore/app/MainActivity.kt` after every init. Android 15+ forces edge-to-edge drawing, and without that padding the header buttons (theme, Lock) sit under the status bar and cannot be tapped. See [`docs/ANDROID.md`](../docs/ANDROID.md).
- `package.json` has a `"tauri": "tauri"` script because the generated Gradle plugin invokes `npm run -- tauri android android-studio-script` to rebuild the Rust libraries.
- If Gradle cannot reach Google Maven or Maven Central on your network (TLS resets or 404s), redirect `google()`, `mavenCentral()` and the plugin portal to reachable mirrors with a Gradle init script in `~/.gradle/init.d/`.

## What was really tested, and what was not

### Tested

- **Core 0.2.0**: `proofcore/` merges the v3 storage hardening with the 0.1.0 core and applies the audit fixes. `cargo test --release --no-fail-fast` in `proofcore/` gives 50 of 51 active tests passing on this Windows machine (plus 2 ignored long tests); the single failure is `tests/e2e.rs::storage_rejects_bad_input_and_wrong_secrets`, where the test scans the vault directory while Windows still holds a mandatory byte-range lock on the `lock` file (OS error 33). The core suite runs on Linux in CI where file locks are advisory.
- **Backend tests (9/9 pass)** via `cd gui/src-tauri && cargo test` (a new command-layer test covers vault-health damage reporting, incomplete-backup warnings and unfinished-restore retry):
  - 5 unit tests: settings defaults, plain-HTTP-only-for-loopback, one explorer refused, repair never lowers values; QR is self-contained SVG.
  - `register_export_and_verify_through_ipc`: drives the real `#[tauri::command]` handlers through Tauri's mock IPC runtime — vault creation and passphrase validation (words never appear on disk), registering a folder with Unicode file names, `list_projects` shows "local" evidence, `version_detail`, full export, verification with fingerprint but no headers is `UNVERIFIABLE`, **without a fingerprint is `UNVERIFIABLE`** with the note "no expected identity fingerprint given: ownership cannot be checked", wrong fingerprint is `INVALID`, malformed fingerprint is an input error, **tampered files and a tampered `bundle.cbor` are `INVALID`** with "content was changed", partial export (1 of 2 files) carries the partial-disclosure note, empty-only export is refused, settings validation, lock/unlock, duplicate vault creation refused.
  - `rfc3161_timestamp_makes_a_bundle_valid_only_with_the_trusted_root`: starts a real local OpenSSL RFC 3161 authority and a loopback HTTP server, adds the timestamp through the command, verifies: without the root → `UNVERIFIABLE`; with the root, fingerprint and a fresh extraction folder → **`VALID`** with a proven time and extracted files matching byte-for-byte (including Unicode names); without fingerprint → `UNVERIFIABLE`; tampered → `INVALID`; an existing extraction folder is refused; unknown version → `not_found`.
  - `backup_restore_idle_lock_and_devices`: encrypted backup file (PSBK1) with empty warnings, restore with wrong words → error code `words`, restore with correct words and a new passphrase into a fresh state → same fingerprint, new device id, projects preserved, export + verify → `UNVERIFIABLE`; idle lock after 5 minutes, activity prevents it; `list_devices`, revoke with wrong words → `words`, revoke with words → revoked and the saved revocation file equals the returned bytes; restoring over an existing vault requires the vault to be locked and explicit `replaceExisting`, and keeps the old vault as `vault.previous-*`.
  - `check_vault_reports_damage_backup_warns_and_unfinished_restore_retries`: a healthy vault check is empty; deleting a stored blob makes `check_vault(true)` and the next backup report it; restoring a good backup into a folder with only an `unfinished` marker succeeds without a replace confirmation.
- **Frontend**: `tsc -b`, `npm run build`, `npm run lint` pass. The built `dist/` contains no remote scripts, fonts or images (only XML namespace URIs and the default calendar/explorer/TSA addresses shown in settings).
- **UI checks in a real browser** (Playwright driving Edge against the production build with a mocked IPC backend): desktop 1280×860 and mobile 360×800, light and dark themes, 115 checks, 0 issues and 0 console/page errors. Covered: fresh onboarding on both sizes (words shown once, no copy button, fingerprint copy + QR), verify flow (`VALID` shows green "Verified" with Problems/Notes cards present; `INVALID`, `PENDING`, `UNVERIFIABLE` never show "Verified"; no-fingerprint result explains why), projects badges and suspended-network banner (registration disabled), version screen (Unicode paths, timestamp proof, export warning, partial export requires a selection), security screen (current/revoked devices, explorer minimum enforced, **Check stored data** reports no damage), backup and revoke dialog, dark theme, and no horizontal overflow on every screen at 360 px.
- **Desktop build**: `npx tauri build` compiled and linked `src-tauri/target/release/proofcore-gui.exe` (18,612,224 bytes) and produced `ProofCore_0.2.0_x64_en-US.msi` (6,873,088 bytes / 6.55 MiB) and `ProofCore_0.2.0_x64-setup.exe` (4,790,794 bytes / 4.57 MiB). The standalone exe was started: it stayed alive, showed a responding window titled "ProofCore", and closed cleanly. The MSI and NSIS installers were built but not installed or launched in this pass.
- **Android on a real phone (0.1.0 test record; 0.2.0 APK rebuilt)**: the 0.2.0 debug APK was rebuilt with `npx tauri android build --debug --target aarch64 --apk` (NDK 29, SDK platform 37, build-tools 37, JDK 17; 244,998,425 bytes); no device was connected, so it was not re-exercised on a phone in this pass. The on-device record below is from the 0.1.0 debug APK, installed with `adb install` and driven on a Samsung SM-A366B (Android 17 / API 37, arm64-v8a) through ADB + the accessibility tree:
  - Cold launch renders the Welcome screen.
  - **`FLAG_SECURE` works**: `adb exec-out screencap` returns a black frame for the app window (only the system status and navigation bars are drawn), and the window flags contain `0x2000`.
  - Full onboarding: passphrase → identity creation (Argon2 on device) → 24 words rendered (24 entries, warning "Shown only now — no copy button on purpose", zero copy buttons) → acknowledgement checkbox → 4 random words confirmed → fingerprint (64 hex), copy button, QR image, "Give this to your verifier now" → Projects empty state with all four bottom tabs.
  - Lock → Unlock screen → wrong/empty rejected, correct passphrase unlocks.
  - **Real registration through the Android file picker**: picked a pushed file from Downloads via SAF, project "phone-test", message "First on-device test", registered and **submitted to 1 public OpenTimestamps calendar** over the phone's network; version screen shows "Waiting for Bitcoin", the OTS proof and the file.
  - **Export through SAF**: saved `proof-phone-test-a32bad51.zip` (29 KB) to Downloads; UI reported "Saved 1 file (28.3 KB)".
  - **Public verify without unlocking** (same exported bundle):
    - with fingerprint and online explorers → **PENDING** (correct for a fresh timestamp not yet in a Bitcoin block), identity "Matches the fingerprint you entered", file hash checked, Problems 0 / Notes 0, no green "Verified";
    - without fingerprint → **UNVERIFIABLE** with note "no expected identity fingerprint given: ownership cannot be checked";
    - tampered bundle (file content modified on the PC and pushed back) with fingerprint → **INVALID** "Not valid" with problem "cryptographic check failed: proofcore-test.txt: content was changed".
  - **Encrypted backup through SAF**: `proofcore-backup-2026-12-29.bin` (13.9 KB) saved to Downloads, UI shows "Backup saved".
  - After Android killed the backgrounded process, relaunching opened the Unlock screen with the vault still intact.
  - Two device-only bugs were found and fixed during this run: a background sync event used to replace the onboarding screen with Projects before the 24 words were shown (fixed in `App.tsx`), and Android 15+ edge-to-edge drawing put the header controls under the status bar so Lock was untappable (fixed with the `WindowInsets` listener in `MainActivity.kt`).

### Not tested

- **Android 0.2.0 on-device testing**: the 0.2.0 debug APK was rebuilt but not reinstalled or exercised on the phone; the detailed device record above is from 0.1.0. **Android release build, signing and store packaging**: only a debug APK was built and installed (`org.proofcore.app.debug`); no release APK/AAB, no signing config, no Play Store packaging. Android versions below 15, other devices and other ABIs (armv7, x86_64) were not run.
- **On-device VALID verdict**: a fresh timestamp is only PENDING until it is confirmed in a Bitcoin block (hours). The VALID path was verified in the Rust integration tests with a local RFC 3161 authority, and the desktop browser UI test used mocked IPC; it was not observed on the phone with a confirmed Bitcoin proof.
- **Real Bitcoin block-header upgrade / 6-confirmation flow and live explorer responses on the device**: the device did reach the network for calendar submission and online verification, but no proof was old enough to be confirmed in a block, and explorer agreement was not exercised with a real block header.
- **Installer installation**: MSI and NSIS bundles were built, but neither was installed, uninstalled or launched on this machine; only the standalone release exe was smoke-launched.
- **The real desktop app window's rendering**: visual checks were done against the production frontend in Edge with mocked IPC; the built Tauri exe was only smoke-launched (window title and responsiveness checked), not screenshotted, because this machine has no remote desktop. On the phone the UI was inspected through the accessibility tree and `FLAG_SECURE` blocks screenshots by design.
