# proofcore: proof that a project existed

Register a project's files on your own device and later show an employer, or anyone else:

**"These exact files, unchanged to the last bit, existed by this date and were signed with my identity."**

There is no server of our own. Files never leave the device; only a blinded hash is sent to public timestamp services.

## What it does not prove

- **Not authorship.** Anyone can register someone else's files. The strength comes from registering before others do, and from giving your fingerprint to the other party **in advance** (for example when a contract starts).
- **Not the creation date**, only "no later than". Bitcoin block time is accurate to about ±2 hours.
- The device clock carries no weight in the proof.

## Quick start

Needs stable Rust (built and tested with 1.100).

```bash
cargo build --release
alias proof=$PWD/target/release/proof

proof init                                  # write the 24 words on paper; give the fingerprint to the verifier
proof register --project myapp -m "v1" ./myapp
proof anchor                                # submit to the OpenTimestamps calendars
# some hours later:
proof upgrade                               # collect the path to a Bitcoin block
proof export <HEAD> -o proof.zip            # HEAD is what `register` printed
proof backup -o backup.bin                  # encrypted backup
```

`proof --help` lists the rest: `tsa` (RFC 3161 timestamp), `witness`, `devices` and `revoke` (a lost device), `renew`, `restore`, `network`.

## How the other party verifies

```bash
proof verify proof.zip --fingerprint <the one received earlier> --online --extract ./files
```

Or with the second verifier, which shares no code with the app:

```bash
pip install "cryptography>=47"
python3 verify.py proof.zip --fingerprint <...> --headers headers.txt
```

`headers.txt` must come from a source **the verifier** trusts.

> Warning: every bundle also carries a copy of `verify.py` for long-term reference. **Never run the copy inside a bundle** from someone you do not trust; use your own from the source code. `proof verify` adds a note when the two differ.

| Verdict | Exit code | Meaning |
|---|---|---|
| VALID | 0 | Proven |
| INVALID | 1 | Tampered or inconsistent |
| PENDING | 3 | Not yet confirmed deeply enough in Bitcoin |
| UNVERIFIABLE | 4 | Something needed to judge is missing |

Any doubt means the result is not VALID. A damaged time proof is ignored, with a note, only when another proof of the same bundle holds.

## If Bitcoin stops

- Existing projects and proofs stay on the device and in backups. Block headers are archived and exported with the proof.
- Only **new registration** is blocked. That happens when at least three sources answer and none has seen a block for more than 24 hours. Losing the internet connection does not trigger it.
- A software update can add another anchor (`POLICY` in `src/network.rs` plus a new proof type).

This stop is a product rule, not a cryptographic protection.

## Layout

| Path | Purpose |
|---|---|
| `SPEC.md` | Byte-level format specification |
| `src/crypto.rs`, `src/model.rs` | Hybrid signatures (ECDSA P-256 and ML-DSA-65), device certificates, revocation |
| `src/vault.rs`, `src/seal.rs`, `src/backup.rs` | Encrypted storage (Argon2id, AES-256-GCM) and backup |
| `src/anchors/` | OpenTimestamps, Bitcoin headers, RFC 3161 |
| `src/verify.rs`, `verify.py` | Two independent implementations of verification |
| `src/bin/proof.rs` | Small command-line front end |

## Tests

```bash
cargo test --release     # needs python3 with cryptography>=47, and the openssl program
```

**Tested:** 33 active automated tests plus one ignored golden-bundle writer, including a change to every byte of the bundle index, file tampering, ambiguous zip files, revocation, backup and restore, the halt state, RFC 3161 against local `openssl` authorities, reading a real `.ots` file from the official OpenTimestamps repository, and agreement of the two verifiers. The command-line flow was run against fake servers on the same machine. `cargo clippy` was clean and `cargo audit` had no findings. On Windows 11 x64 (rustc 1.100.1), 32 of 33 pass: `tests/e2e.rs::storage_rejects_bad_input_and_wrong_secrets` reads the vault file while this process holds Windows' mandatory byte-range lock on it (OS error 33). The product behaviour is correct; all 33 active tests passed in the Ubuntu CI job for commit `8d7a8d0`, where file locks are advisory.

**Not tested:**
- Real OpenTimestamps calendars, block explorers and public RFC 3161 authorities from the core test suite (the build environment could not reach them; a live calendar submission was exercised once from the Android GUI, see `../docs/ANDROID.md`).
- A complete proof on the Bitcoin main network. **Do this first:** register a throw-away project, `anchor`, `upgrade` some hours later, then `verify --online`.
- macOS. The core has run on Linux and Windows (with the lock-scan caveat above); Android was exercised through the debug GUI build, not the core test suite.

**Security review:** a second AI agent reviewed the code adversarially and found real flaws, the worst being that `verify.py` could be made to report a false RFC 3161 date. The reported flaws were fixed, with regression tests in `tests/review.rs`. The fixes themselves have not had a second review. No human expert has audited this code; get one before legal or commercial use.

## Limits

- The device key is kept in software. For Android Keystore or a TPM only the interface (`DeviceSigner`) exists.
- Revocation works only if the verifier has the revocation file.
- The backup key never changes. Someone who once unlocked your vault can still read, or forge, backups.
- Witnesses are just key fingerprints. An owner can create any number of "independent" ones, so trust only witnesses you know.
- With partial disclosure the verifier sees "1 of N files". An owner could timestamp many variants and reveal only the convenient one.
- Anyone who can edit the vault folder cannot read or forge its contents, but can delete them or roll them back. Keep backups.
- An exported bundle holds the files **unencrypted**. Use `--only` to disclose a part. It also lists the messages of the version's earlier and later versions.
- The `headers.txt` inside a bundle cannot prove itself. Verifiers should obtain headers from their own source.
- RFC 3161 certificate revocation is not checked.
- If both the 24 words and the device are lost, the identity is gone. A backup cannot be opened without the words.
