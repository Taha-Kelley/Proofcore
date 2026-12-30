# Contributing

Thanks for your interest. Issues and pull requests are welcome.

## Development setup

Prerequisites: stable Rust (1.92 or newer; tested with 1.100.1), Node.js 20 or newer (tested with 24.13.1), Python 3.9 or newer for the independent verifier, and the OpenSSL command-line program for the RFC 3161 tests. Desktop builds also need the Tauri prerequisites for your platform (on Windows: WebView2 and MSVC build tools).

```bash
# core library and CLI
cd proofcore
cargo build --release

# independent Python verifier (used by the test suite)
python3 -m pip install "cryptography>=47"

# GUI dependencies
cd ../gui
npm ci
```

## Tests

Run the same commands CI runs:

```bash
# core tests: 51 active tests plus two ignored long tests (golden writer, 70k-file round trip)
cd proofcore
cargo test --release --no-fail-fast

# GUI command-layer and unit tests
cd ../gui/src-tauri
cargo test

# frontend typecheck, lint and production build
cd ..
npm run lint
npm run build
```

Notes:

- Core tests need `python3` with `cryptography>=47` and the `openssl` program on `PATH`.
- One core test (`tests/e2e.rs::storage_rejects_bad_input_and_wrong_secrets`) fails on Windows because it reads the vault file while this process holds Windows' mandatory byte-range lock on it (OS error 33). The product behaviour is correct; run the core suite on Linux or macOS to see all 51 active tests pass. Do not weaken the test.
- The RFC 3161 GUI test starts a throw-away `openssl ts` authority on localhost; it prints a skip message if `openssl` is not installed.
- Tests must be deterministic and must not require network access. Fakes and loopback servers live in `tests/` only.
- The browser UI harness and the time-forgery harness are local development tools and are not committed; their published results are in `docs/SECURITY_AUDIT.md` and `gui/audit/`.

## Pull requests

1. Keep changes focused; match the existing style and structure.
2. Update docs and screenshots when user-facing behaviour changes. Screenshots live in `docs/screenshots/` and must not contain personal paths or data.
3. Add or update tests for behaviour changes and make sure the suites above pass.
4. Do not edit `proofcore/SPEC.md` or the verifier behaviour without updating both `proofcore` and `verify.py` and explaining the format change. The golden bundle in `proofcore/testdata/golden/` is a compatibility fixture: only rewrite it with `cargo test --release --test golden -- --ignored` on a deliberate format change.
5. Header fixtures (`tests/common`, `testdata/golden/headers.txt`) must contain contiguous `prev_hash`-linked headers with a `tip` line equal to the highest height present; confirmations are counted from linked headers only. Do not lower the default difficulty or confirmation policy to make a test pass.

## Never commit

- personal data, real vault folders, backups, recovery words, passphrases or proof bundles.
- `.env` files, API tokens, private keys, keystores or `local.properties`.
- `node_modules/`, `dist/`, `target/`, `gui/src-tauri/gen/`, Gradle output, APK/AAB/exe files, logs or archives (the golden test fixture is the single tracked `.zip`).

## Code of conduct and credits

- Be respectful and discuss ideas on their merits.
- Preserve the author credit, the Apache-2.0 `LICENSE` and the `NOTICE` file.
