# ProofCore user guide

This guide covers installing ProofCore, creating an identity, registering files, waiting for Bitcoin, exporting and verifying bundles, managing security settings, and understanding the data stored on your device. The same workflows exist in the desktop and Android GUI; differences are called out where they matter.

For build instructions and architecture, see the [README](../README.md) and [ARCHITECTURE.md](ARCHITECTURE.md).

## Quick start

1. Install the app from the [Releases](https://github.com/Taha-Kelley/Proofcore/releases) page or build it from source with `npx tauri dev` / `npx tauri build` (see the [README](../README.md)).
2. On first launch, choose **Create identity**, set a passphrase of at least 10 characters, write down the 24 recovery words shown once, confirm four random words, and copy or photograph the fingerprint and QR code.
3. Give your fingerprint to the person who will verify your work **before** you start.
4. Register a project's files or folder, wait for the OpenTimestamps calendars and Bitcoin confirmations, then export a bundle for the verifier.
5. The verifier opens **Verify** (no passphrase needed), enters your fingerprint and chooses a header source, or runs `proof verify` / `verify.py` from a terminal.

## The window at a glance

- **Sidebar (desktop):** Projects, Register, Verify, Security and Guide, each with a keyboard hint (`G P`, `G R`, `G V`, `G S`, `G G`). The pin button collapses the sidebar to a 64 px rail; hovering or focusing the rail expands it as an overlay without shifting the page.
- **Top bar:** vault status, **Jump to…** (`Ctrl K` / `Cmd K`) command palette, network status, theme toggle and **Lock**.
- **Mobile:** a compact header with search (opens the command palette), theme toggle and lock; a floating pill navigation bar sits above the bottom edge and slides away while scrolling down, returning on scroll up, near the top, or at the bottom.
- **Command palette:** filter screens and actions (navigate, toggle theme, lock), use arrow keys and `Enter`, or `Esc` to close.
- **Keyboard shortcuts:** press `G` then `P` (Projects), `R` (Register), `V` (Verify), `S` (Security) or `G` (Guide) outside text fields.

| Projects | Command palette |
| --- | --- |
| ![Projects screen](screenshots/projects-desktop.png) | ![Command palette](screenshots/command-palette.png) |

## Pages and workflows

### Welcome and Onboarding

The Welcome screen offers **Create identity** and **Restore from backup**.

Creating an identity takes four steps:

1. **Passphrase** — at least 10 characters, entered twice. There is no password reset and the passphrase is never stored or sent anywhere.
2. **24 words** — the BIP-39 recovery words are shown once. Copy is blocked on this step and there is no copy button; write them on paper in order.
3. **Check** — confirm four random words from your paper copy.
4. **Fingerprint** — copy or scan the fingerprint QR code and give it to your verifier before work starts.

![Onboarding passphrase step](screenshots/onboarding-passphrase-desktop.png)

The recovery words are the only way to restore the identity on another device or after losing the vault. If both the words and the device are lost, the identity cannot be recovered.

### Unlock

Enter the passphrase to unlock the vault, or choose **Verify a bundle without unlocking** or **Forgot your passphrase? Restore from backup**. The vault locks automatically after 5 minutes without activity, and the **Lock** button locks it immediately.

![Unlock screen](screenshots/unlock-split.png)

### Restore

Choose an encrypted backup file, enter the 24 recovery words and a new passphrase. Restoring into a state that already has a vault requires the vault to be locked and an explicit confirmation; the old vault folder is kept aside as `vault.previous-<timestamp>`. The restored identity keeps the same fingerprint but gets a new device id; projects and versions are preserved. If a restore is interrupted or fails, no vault is published; an unfinished draft folder can simply be retried with the same backup without choosing to replace an existing vault.

### Projects

Projects lists every project and its versions newest first. Each version carries a badge:

- **Local only** — registered on this device, not yet submitted for timestamping.
- **Waiting for Bitcoin** — submitted to calendars; waiting for a Bitcoin block and enough confirmations.
- **Proven** — anchored in a Bitcoin block with the required confirmations (or an RFC 3161 timestamp).

The status strip shows the last check time and how many explorers answered. **Check now** runs an immediate sync (upgrade pending proofs and refresh the network state). Network banners appear when the app is **suspended** (new registration disabled), **offline**, or **migrated**. Selecting a version opens the Version screen.

![Projects dark theme](screenshots/projects-dark-initial-desktop.png)

### Register

1. Enter a **project name** and an optional **message** (up to 4096 bytes).
2. Pick one or more files or a folder. Symbolic links are refused; up to 100,000 files and folder depth 64 are allowed.
3. Confirm registration. Files are hashed and encrypted locally, a signed version record is created, and pending digests are submitted automatically to the configured OpenTimestamps calendars. Per-calendar results are shown.

On Android, files and folders are chosen through the system file picker (SAF). On desktop, the native open dialog is used.

### Version

The Version screen shows the record, its evidence, and every proof attached to it:

- **Export a bundle** — choose all files or a subset (partial disclosure). The export screen warns that exported files are **not encrypted**.
- **RFC 3161 timestamp** — request a timestamp from a configured TSA address and attach it.
- **Witness** — attach a witness file or create a witness co-signature for another person's version id.
- **Submit again** — resubmit pending digests to calendars.
- **Renew** — commit to current evidence so it can be timestamped again later.

### Verify

Verification works without unlocking and without the owner's passphrase.

1. Choose a bundle file.
2. Enter the expected **fingerprint** (the one received from the owner in advance). Without it the result is `UNVERIFIABLE` with the note "no expected identity fingerprint given: ownership cannot be checked".
3. Choose the **header source**: online explorers, a trusted `headers.txt` file, or none. A bundle's own headers cannot prove themselves.
4. Optionally add trusted TSA root certificates and revocation files.
5. Optionally choose a new folder for extraction. The folder must not already exist; on Android extraction goes to a private `verified/` folder inside the app data directory.
6. Review the verdict, proven date, file list, **Problems** and **Notes** cards.

![Valid verification result](screenshots/verify-valid-desktop.png)

| Verdict | Meaning |
| --- | --- |
| `Verified` (`VALID`) | Every required check passed: files unchanged, identity matches the fingerprint entered, timestamp confirmed deeply enough |
| `Pending` (`PENDING`) | A timestamp proof exists but is not confirmed deeply enough in Bitcoin yet; check again later |
| `Not valid` (`INVALID`) | At least one check failed, such as changed file content or a wrong fingerprint |
| `Unverifiable` (`UNVERIFIABLE`) | Not enough information to judge — for example no fingerprint, no trusted headers/root, or a missing required file |

Only a green **Verified** means every check passed. Problems and Notes are always shown, even when empty ("No problems found." / "No notes.").

### Security

- **Identity** — fingerprint with copy button and QR code, device ID, and the vault folder path.
- **Encrypted backup** — save a backup file encrypted with your 24 recovery words. Keep it separate from the device. If some stored item cannot be read, the app says **Backup incomplete**, lists the affected items and still writes everything readable; treat that backup as incomplete and keep the original vault.
- **Vault health** — **Check stored data** reads every stored record, proof, certificate and file copy and reports damaged or missing items by name; the rest of the vault stays usable. It does not detect a clean rollback to an older copy of the vault.
- **Devices** — every device certified for this identity. **Revoke…** requires the 24 words and saves a revocation file to send to verifiers; the device stops signing new versions once a verifier has the revocation file.
- **Timestamp calendars and block explorers** — add or remove OpenTimestamps calendars (at least 1) and Esplora-style block explorers (at least 2), plus the optional RFC 3161 TSA address. Addresses must start with `https://`; plain `http://` is accepted only for `localhost` or `127.0.0.1`. Up to 16 addresses per list. **Save addresses** validates and persists the settings.

![Security screen](screenshots/security-desktop.png)

### Guide

The built-in Guide explains the six steps from files to proof, the four verdicts, what a proof does and does not say, answers to common questions (Bitcoin timing, RFC 3161, witnesses, partial exports, verification without unlocking, recovery, revocation), safety rules and quick actions. It is also reachable from Welcome and Unlock without unlocking.

![Guide screen](screenshots/guide-desktop.png)

## Smart navigation

| Collapsed sidebar rail | Rail expanded on hover |
| --- | --- |
| ![Collapsed sidebar](screenshots/sidebar-collapsed.png) | ![Sidebar hover overlay](screenshots/sidebar-hover.png) |

| Mobile navigation | Wide layout |
| --- | --- |
| ![Mobile projects screen](screenshots/mobile-nav.png) | ![Wide projects screen](screenshots/wide-projects.png) |

The sidebar starts pinned at 240 px. Use the pin button to collapse it to a 64 px rail; the choice is stored locally. Hovering or focusing the rail expands it as an overlay. On mobile, the active tab expands into a labelled pill and the bar hides while scrolling down. All animations respect `prefers-reduced-motion`.

## Command-line options

The `proof` CLI (built by `cargo build --release` in `proofcore/`) shares the vault format with the GUI. Global option:

| Option | Default | Notes |
| --- | --- | --- |
| `--vault <VAULT>` | `vault` | Vault folder; also read from `PROOF_VAULT` |

Commands (run `proof <command> --help` for every flag):

| Command | Purpose |
| --- | --- |
| `proof init` | Create a new identity and print the recovery words once |
| `proof info` | Show fingerprint, device id and network state |
| `proof register --project <NAME> [-m <MESSAGE>] [PATHS]...` | Register files or folders as a new version |
| `proof list` | Show projects and versions as JSON |
| `proof network` | Check the Bitcoin network and update the registration state |
| `proof anchor` | Send pending digests to the OpenTimestamps calendars |
| `proof devices` | List this identity's devices |
| `proof upgrade` | Collect Bitcoin confirmations (run some hours after `anchor`) |
| `proof tsa` | Add an RFC 3161 timestamp |
| `proof export --out <OUT> [--only <ONLY>] <HEAD>` | Write a proof bundle (`<HEAD>` is printed by `register`) |
| `proof verify [OPTIONS] <BUNDLE>` | Check a bundle without a vault |
| `proof witness` / `proof add-witness` | Co-sign another person's version id / attach a witness |
| `proof revoke` | Revoke a device (needs the recovery words) |
| `proof revocations` | Write revocation files with the timestamps they have by now |
| `proof renew` | Commit to current evidence so it can be timestamped again |
| `proof backup` | Write an encrypted backup; reports items that could not be read |
| `proof restore` | Restore a backup into `--vault` (needs the recovery words); an interrupted restore can be retried |
| `proof check` | Read stored objects (and with `--files` every encrypted file copy) and report damage |

`proof verify` options (verified with `proof verify --help`):

| Option | Purpose |
| --- | --- |
| `--fingerprint <FINGERPRINT>` | The owner's fingerprint, as given to you earlier |
| `--headers <HEADERS>` | Block headers you obtained yourself |
| `--online` | Ask public block explorers instead |
| `--explorer <EXPLORER>` | Explorer to ask with `--online` (give at least two) |
| `--tsa-root <TSA_ROOT>` | Trusted RFC 3161 root certificate |
| `--revocation <REVOCATION>` | Revocation file to apply |
| `--extract <EXTRACT>` | Write the verified files to this new folder |
| `--min-difficulty <MIN_DIFFICULTY>` | Override the minimum header difficulty (default `1e12`) |

The independent Python verifier accepts the same core options except `--online`/`--explorer`:

```bash
python3 verify.py bundle.zip --fingerprint <hex> --headers headers.txt --extract ./files
python3 verify.py bundle.zip --fingerprint <hex> --tsa-root tsa-root.pem
```

## Where your data lives

The GUI uses the Tauri app-data directory for `org.proofcore.app`:

```text
Windows:  %APPDATA%\org.proofcore.app\
Linux:    ~/.local/share/org.proofcore.app/
macOS:    ~/Library/Application Support/org.proofcore.app/
  vault/
    vault.cbor        KDF header (Argon2id salt and parameters, wrapped data key)
    lock              single-instance lock
    unfinished        present only while a create or restore is in progress
    device            encrypted device signing key
    meta              encrypted identity metadata and network state
    blobs/            encrypted file contents
    certs/            device certificates
    records/          signed version records
    manifests/        encrypted file manifests
    docs/             witnesses, renewals and revocations
    proofs/           OpenTimestamps and RFC 3161 proofs
  settings.json       explorers, calendars and optional TSA address (not secret)
  verified/           default extraction folder for verified files
```

The CLI stores the same structure under `./vault` or the folder given with `--vault` / `PROOF_VAULT`.

- **Safe to delete:** `verified/` extraction output; old `vault.previous-*` folders once you are sure the restored vault is the one you want.
- **Back up:** the encrypted backup file and your 24 words on paper. A backup cannot be opened without the words.
- **Never share:** the `vault/` folder, backup file, passphrase or 24 words. The vault is encrypted, but anyone with the words can restore it.
- **Settings:** `settings.json` is not secret and can be deleted to restore the default calendars and explorers (minimums are re-applied on load).

## Privacy notes

- Registering hashes and encrypts files locally. Only a blinded digest leaves the device for timestamping; block explorers receive block-height queries; an RFC 3161 TSA receives a timestamp query digest.
- The passphrase and 24 words are never stored, logged or sent. They are zeroized in Rust after use.
- No accounts, telemetry, ads or remote scripts/fonts. Inter is bundled. The content security policy blocks remote connections except Tauri IPC.
- Exported bundles are unencrypted. Use partial export to share only the needed files, and remember the bundle still lists messages from earlier and later versions.
- Never run the `verify.py` copy inside a bundle from an untrusted person; use your own copy from this repository.
- `headers.txt` must come from a source the verifier trusts. A bundle's headers cannot prove themselves. The optional `tip N` line must equal the highest header present; duplicate heights and conflicting tips are refused; confirmations are counted only from headers linked by `prev_hash`; a header more than 7200 seconds ahead of the verifier's clock is rejected. The default `1e12` difficulty floor is still much lower than Bitcoin's 2026 difficulty and full consensus validation is not implemented; see the audit notes.
- Android sets `FLAG_SECURE`, so screenshots, screen recording and the recents preview are blocked. The vault is stored in the app's private data directory; extraction goes to `verified/` there.

## Troubleshooting

| Symptom | Cause | Fix |
| --- | --- | --- |
| "Registration is suspended" banner | At least three sources answered and none has seen a Bitcoin block for more than 24 hours | Existing projects stay usable; new registration resumes automatically when blocks are seen again |
| Verification shows `UNVERIFIABLE` | Missing fingerprint, trusted headers/root, or required file | Enter the fingerprint received in advance and supply trusted headers or choose online explorers; read the Notes card |
| Verification shows `PENDING` | Timestamp proof is not yet 6 confirmations deep | Wait and use **Check now** later |
| "The folder already exists" during extraction | Extraction requires a new folder | Choose a new folder name |
| "At least two block explorers are required." / "At least one OpenTimestamps calendar is required." | Too few addresses in Security | Add the required addresses and press **Save addresses** |
| "address must start with https:// (plain http is only allowed for localhost)" | An address uses `http://` on a non-loopback host | Use `https://` or a local node on `localhost` / `127.0.0.1` |
| "the vault is open in another process" | Another app or CLI process holds the vault lock | Close the other process and retry |
| **Backup incomplete** or `proof backup` lists items | Some stored objects or encrypted file copies are damaged or missing | Run **Check stored data** / `proof check --files`, restore from an earlier good backup if available, and keep the damaged vault for inspection |
| Verification rejects `headers.txt` or shows `PENDING` unexpectedly | Spoofed `tip`, duplicate height, broken `prev_hash` link, wrong header timestamp, or too few linked headers | Use a header file from your own node/archive with contiguous linked headers 1000..1000+N and a matching `tip` line; confirmations count only linked headers |
| Vault check reports damage | One or more vault objects or file copies cannot be decrypted or read | The report names each item; export/verify unaffected versions and restore from backup when needed |
| Android header buttons are under the status bar | The generated `MainActivity.kt` was overwritten by `tauri android init` | Copy `gui/src-tauri/android/MainActivity.kt` into the generated project and rebuild (see [ANDROID.md](ANDROID.md)) |
| The passphrase is lost | There is no password reset | Restore from an encrypted backup with the 24 recovery words; without the words the identity cannot be recovered |
