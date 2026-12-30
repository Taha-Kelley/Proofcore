# ProofCore — time-forgery security audit (540 attacks)

**Date:** 2026-12-30 · **Targets:** `proofcore` (Rust verifier) and `verify.py` (Python verifier) · **Method:** 540 real time-forgery attack scenarios were generated and compared across both verifiers at version 0.1.0; the core was not modified during the audit — this report and proposed fixes were produced first, and the targeted fixes below landed in version 0.2.0.

> **0.2.0 remediation status (2026-12-30):** the 540-case results and `gui/audit/results.*` in this repository are the **0.1.0 baseline**; the local differential harness was not rerun for 0.2.0. ProofCore 0.2.0 applies targeted fixes for F1, F3, F4 (strict limits and documented semantics), F5 and F8, plus partial mitigations for F2, with regression tests in `proofcore/tests/`. F6, F7, F9 and F10 remain open or accepted as described below. F2 is **not closed**: median-time-past, cumulative work, retargeting, chain selection, a chain-derived difficulty floor and independent explorer trust are still missing.
>
> | ID | 0.2.0 status | What changed / what remains |
> | --- | --- | --- |
> | F1 | Fixed | `tip` is only a consistency check and must equal the highest header present; confirmations are counted from contiguous `prev_hash`-linked headers in both verifiers. Spoofed tips and duplicate heights are refused. Golden and test fixtures now contain linked header chains. Tests: `headers_must_be_linked_and_tip_must_match`, `header_files_reject_spoofed_tips_and_count_only_linked_headers`. |
> | F2 | Partially mitigated | Header timestamps more than 7200 s ahead of the verifier's clock are rejected; explorer headers must hash to the block hash returned for that height; confirmations require linked headers. Still missing: median-time-past, cumulative work, retargeting, chain selection, a chain-derived difficulty floor (default stays `1e12`, about two orders of magnitude below 2026 Bitcoin difficulty) and a trust model that does not accept 2 of 3 configurable explorers. Treat F2 as open. |
> | F3 | Fixed | Windows reserved device names (case-insensitive, with or without an extension) and components ending in a dot or space are rejected in `normalize_path` and Python `safe_path`. Tests cover `CON`, `NUL.txt`, `a.`, `a `, `com1`, `LPT9.log`. Extraction still relies on `create_new` and refuses an existing target; case-insensitive collisions are refused at extraction rather than before verification. |
> | F4 | Addressed by limits and SPEC clarification | Renewal `proof_hashes` are limited to 1000 entries and must be 32-byte hashes in Rust and Python. Membership in the current bundle is not required because proof bytes legitimately change when a pending proof is upgraded or a proof is pruned; `SPEC.md` now states that the list is an informational record of proofs at renewal time. Case 454 remains accepted by design; it has no effect on proven time. |
> | F5 | Fixed | Duplicate header heights and conflicting `tip` lines are explicit parse errors in both verifiers. |
> | F6 | Open | Rust/Python differences on malformed RFC 3161 tokens (trailing DER bytes, certificate tampering classification, unsupported digest OID classification) are unchanged. |
> | F7 | Open | RFC 3161 revocation is still not checked and `genTime` has no bound relative to the verifier's clock. |
> | F8 | Fixed | `Bundle::decode` and `verify.py` cap revocations, witnesses and renewals at 1000 each; regression test `bundle_document_lists_have_hard_caps`. |
> | F9 | Open (design) | Revocation is still checked only for the target certificate, per SPEC. |
> | F10 | Accepted (design) | Proofs remain unsigned external evidence; no proven time can be changed through unsigned fields. |

- **540 attacks executed** in 7 categories; every case was run through the Rust `verify()` and the Python `verify.py` (except explorer-mock cases and parse-only paths) and compared.
- **Overall result:** 474 attacks were fully rejected, 3 were rejected by the header parser before verification, 38 changed only unsigned/metadata fields and did not change the proven time (`BENIGN`), 15 were accepted only when `min_difficulty` was lowered or zero (`POLICY-VALID`), **3 attacks reached `VALID` under the default policy (real bug F1)**, and **7 differences between the two verifiers (`DIFF`)** were observed.
- Full results for all 540 cases: [`results.csv`](../gui/audit/results.csv) and [`results.json`](../gui/audit/results.json). The local differential harness used for the audit is not part of this repository; its machine-readable output is published in `gui/audit/`.

## Short conclusion

With **trusted headers and the default policy (`1e12`)**, none of the manipulations of OTS proofs, RFC 3161 tokens, index bytes, files, Merkle roots, signatures, version chains, witnesses, renewals or revocations could forge the proven time or reach `VALID`. However, three real and exploitable weaknesses were found:

1. **F1 — confirmation inflation with a forged `tip` line (High):** with one header at height 1000 and a `tip 1009` (or `tip 4000000000`) line that has no supporting headers, both verifiers count 10+ confirmations and the bundle becomes **VALID** (cases 221, 222, 228). In fact, the existing tests' base fixture is written the same way (`tip 1009` with only the height-1000 header).
2. **F2 — no header-chain/consensus-time validation + weak difficulty floor + explorer trust (High):** every header is validated independently with only `double-SHA256 <= target(bits)` and `difficulty >= 1e12`; there is no prev-hash check, cumulative work, median-time-past, future/past bounds, or matching of a returned block hash to a header. With headers mined at test difficulty (`min_difficulty` zero/`1e-6`), arbitrary past (`1789000000`) or future (`2105360000`) times reached `VALID` (cases 239, 242, 243, 252, 292, 294, 230). With the default `1e12` policy, the easy test header is rejected, but `1e12` is about two orders of magnitude below real Bitcoin difficulty (2026): one header with an arbitrary Merkle root and time costs roughly `difficulty × 2^32 ≈ 4.3e21` hashes (seconds of total network hashrate, or rentable for a few thousand dollars), and because F1 needs only one header, time forgery is practical if the attacker controls the header source (a headers file or 2 of 3 explorers). Online, two colluding explorers out of three are enough (cases 257, 258), and the returned block hash is not matched to the header (case 262).
3. **F3 — Windows reserved names in extraction paths (Medium/Low):** `normalize_path` accepts reserved device names (`CON`, `NUL.txt`) and trailing dots/spaces (`a.`, `a `), and a signed bundle with such a path is `VALID` (cases 413–416); extraction on Windows can fail or write to an unexpected path.

Full details of all findings:

| ID | Severity | Cases (case id) | Status | Summary |
| --- | --- | --- | --- | --- |
| F1 | High | 221, 222, 228 | Confirmed (Rust + Python VALID) | `tip` line without supporting headers forges the confirmation count |
| F2 | High | 239, 242, 243, 252, 292, 294, 230 (POLICY-VALID) · 257, 258, 262, 263 (explorer) | Confirmed at logic level; a real `1e12` header was not mined in the test | No chain/consensus-time validation, weak `1e12` floor, no block-hash-to-header matching |
| F3 | Medium/Low | 413–416 | Confirmed (VALID) | Windows reserved names and trailing dots/spaces accepted |
| F4 | Low | 454 | Confirmed | `proof_hashes` field in renewal is not validated (deviation from SPEC §4) |
| F5 | Low | 237, 238 | Confirmed | Duplicate header height is silently replaced ("last wins") |
| F6 | Low/Medium | 318, 319, 338–341, 354 | Confirmed DIFF | Rust and Python behave differently on manipulated RFC 3161 tokens |
| F7 | Medium (design) | — (code review) | Per SPEC / code review | RFC 3161: revocation is not checked; `genTime` has no bound relative to "now" |
| F8 | Medium (DoS) | — (code review) | Code review | No count limit for `witnesses`/`renewals`/`revocations` in `Bundle::decode` |
| F9 | Info (design) | — | Per SPEC | Revocation is checked only for the target certificate, not ancestor certificates |
| F10 | Info (design) | 21 + 11 + 6 BENIGN | Confirmed | Proofs are unsigned; manipulating unsigned fields does not change the time |

## F1 — confirmation inflation with a self-declared `tip` (High)

- **Location:** `proofcore/src/anchors/bitcoin.rs` (`TrustedHeaders::parse` lines 83–89 and `impl HeaderSource` lines 96–101), `verify.rs` line 134 (`tip + 1 - height >= min_confirmations`), and the same logic in `verify.py` lines 670–676 and 329.
- **Attack:** a real/test header at height 1000 with `tip 1009` (10 confirmations) or `tip 4000000000`; only one header exists in the file, but `tip` is self-declared. Both verifiers return `VALID` with the header time (cases 221, 222, 228). With `tip 1004` the same header becomes `PENDING` (case 223), showing that the only variable is the `tip` number.
- **Impact:** a proof with only 1 confirmation, or with a header not on the main chain, can masquerade as "6+ confirmations"; this is also the prerequisite that makes F2 cheap (one header instead of six).
- **Proposed fix:** derive `tip` only from existing contiguous headers; ignore the `tip` line or reject it when it is greater than the largest header height present; count confirmations from the verified chain length (not the declared number). The tests in `tests/common/mod.rs` and `testdata/golden/headers.txt` must then contain the real headers 1000..1009.

## F2 — no chain/consensus-time validation, weak floor and explorer trust (High)

- **Location:** `anchors/bitcoin.rs`: `Header::has_valid_work` checks only the header's PoW against its own `bits`; `eval_ots` in `verify.rs` lines 128–138 checks only `merkle_root`, PoW and `difficulty >= min_difficulty`; `DEFAULT_MIN_DIFFICULTY = 1e12`; `Explorers::header_at` does not match the returned block hash to the header, and `Explorers::header` only requires "all responders agree".
- **Evidence:**
  - A header built with `bits=0x1f00ffff`, an arbitrary Merkle root and time `T-1_000_000` with `min_difficulty=0` or `1e-6` → **VALID** with a forged time (239, 242, 252), and with future time `T+315_360_000` → **VALID** (243). With `min_difficulty=1e12` or `1.0` → `UNVERIFIABLE` (240, 241, 244, 245).
  - Flipping one byte of the test header's time (without re-mining) still passed PoW because the test target is easy, and became `VALID` (230).
  - A valid proof plus an extra branch (proofs are unsigned) with an easy header at an older time: with `min_difficulty=0` the older time was chosen (292, 294); with `1e12` it was rejected.
  - Fake explorer: 2 colluding explorers (third down) or 3 colluding explorers → a forged header was accepted (257, 258, 262, 263); 1 header with an unrelated block hash was also accepted (262).
- **Cost analysis:** `difficulty=1e12` means an expected `1e12 × 2^32 ≈ 4.3e21` hashes for one header; in 2026 that is a few seconds of the network's total hashrate and can be rented or mined by a small pool. Because the header is not connected to a chain or other headers and its time is not checked against consensus rules (MTP, future bound), a miner can build a header with an arbitrary Merkle root and time and, with F1, pass it off as "6+ confirmations".
- **Proposed fix:** (1) validate the chain: each header's `prev_hash` matches the previous header's hash, heights are contiguous, and cumulative work/best chain is computed; (2) compare header time with median-time-past and the consensus future bound; (3) tie the difficulty threshold to real chain difficulty/a trusted checkpoint, not `1e12`; (4) in `Explorers`, compare `double-SHA256(header)` with the hash returned by `/block-height/{height}` and warn that two configurable sources are not enough security; (5) never use a bundle's `headers.txt` as a trust source (the GUI already uses only a user-selected file or explorers — good).

## F3 — Windows extraction paths (Medium/Low)

- **Location:** `model.rs::normalize_path` (lines 312–327) and `verify.rs` line 286 (`dir.join(&f.entry.path)`).
- **Evidence:** signed bundles with paths `CON`, `a.`, `a `, `NUL.txt` were **VALID** (413–416). On Windows, `CON`/`NUL` are device names and `a.`/`a ` map to `a`; extraction can fail or create a file at a path different from the manifest. `create_new(true)` prevents direct overwrites but does not reject device names.
- **Proposed fix:** reject reserved names (`CON`, `PRN`, `AUX`, `NUL`, `COM1..9`, `LPT1..9` with or without an extension), trailing dots/spaces in every component, and case-insensitive collisions; or extract using index names (for example `files/0` with a safe name) and show the original name only in the report.

## F4 — `proof_hashes` in renewal is ignored (Low)

- **Location:** `verify.rs` lines 350–358; `verify.py` lines 564–570.
- **Evidence:** a renewal with `proof_hashes = [0u8;32]` that points to no proof became **VALID** with a timestamp on the renewal (454). SPEC §4 says `[h(proof.data)]` is part of the document. It does not directly affect time forgery (the renewal id itself must be timestamped and is bound to the head), but it deviates from SPEC and leaves data unvalidated.
- **Fix:** verify that each `h(proof.data)` in a renewal corresponds to an existing proof for the same head/document (or at least validate length/format strictly), and clarify the behaviour in SPEC.

## F5 — duplicate header height (Low)

- **Location:** `bitcoin.rs` line 87 (`s.map.insert(h, ...)`).
- **Evidence:** two lines for height 1000: "fake then real" → VALID (238); "real then fake" → INVALID (237). A duplicate header is silently replaced.
- **Fix:** return an explicit error for duplicate heights (or ignore only when the headers are identical).

## F6 — Rust/Python differences on manipulated RFC 3161 tokens (Low/Medium)

- **318, 319:** a valid token plus zero bytes appended at the end → **Rust: INVALID** (`trailing DER bytes`), **Python: VALID** with the same time. `verify.py` uses `openssl ts -reply`/`cms`, which ignores extra bytes after DER. This is not time forgery, but it bypasses strict DER parsing and can carry hidden data; `verify.py` should check the exact DER length.
- **338–341:** modifying the signer certificate bytes → **Rust: INVALID** (ESS/signature), **Python: UNVERIFIABLE** (chain error). Neither is VALID, but the classification differs.
- **354:** modifying the digest algorithm OID in SignerInfo → **Rust: UNVERIFIABLE** (`unsupported timestamp digest algorithm`, because `Error::Input` maps to `Unavailable`), **Python: INVALID**. An unsupported algorithm or malformed structure in an existing token should be classified as `Bad`/INVALID, not "maybe later".
- **TSA (code review):** TSA certificate revocation is not checked (noted in SPEC); `genTime` is only checked against the certificate validity window at that time and has no bound relative to the current clock; a trusted TSA could issue a token with a future `genTime` (inside the certificate validity) and make `proven_time` future. A live test with `openssl ts` was not possible (the tool does not sign arbitrary times), so this finding comes from code review.
- **Fix:** strict DER length in `verify.py`; align error classification; check revocation (CRL/OCSP or a local list) and a future bound for `genTime` (for example a few minutes of clock skew) if the TSA threat model requires it.

## F7/F8/F9 — design limits and DoS

- **F8 (DoS):** `Bundle::decode` caps `certs/records/files/proofs`, but `witnesses`, `renewals` and `revocations` have no count limit (only the 64 MiB `bundle.cbor` cap and 500k CBOR items). Each witness requires two hybrid signature verifications (including ML-DSA); a 64 MiB bundle can contain tens of thousands of witnesses and make verification take minutes. Fix: explicit caps (for example 1,000 witnesses, 1,000 renewals, 1,000 revocations) and a limit on total cryptographic operations.
- **F9 (Info):** revocation applies only to `target.cert_id` (per SPEC); if a parent version was signed by a revoked device and a child is signed by a new device, the child stays VALID. This is a product/SPEC decision.
- **F10 (Info):** proofs are unsigned. Across the 540 attacks, 21 OTS byte changes, 11 TSA byte changes and 6 header text changes (digits of `tip`) remained VALID with the **same time** (unsigned fields such as nonce, URI and the certificate bag); none changed the time. This matches the design that proofs are external evidence, not signed content; note only that manipulating a proof can downgrade VALID to INVALID/PENDING (observed in tests).

## What resisted (474 PASS + 3 PARSE-REJECT + 38 BENIGN)

- **OTS:** 120 byte manipulations of the proof (99 rejected, 21 only unsigned metadata with the same time); forged digests, fake attestations, invalid depth/size, unknown attestations and invalid URIs were rejected or unverifiable. No byte manipulation changed the time.
- **Bundle/index:** 100 byte manipulations of `bundle.cbor` were all non-VALID; non-canonical CBOR, invalid lengths, nesting depth 17, wrong types and wrong versions/types → INVALID; extra bytes at the start/end of the zip, extra entries, removed/swapped files, and changes to path/size/hash/year/audit path/index → INVALID.
- **Version chain and time coverage:** a proof on a child/grandchild covers the parent; a proof on the parent does not cover the child; an unrelated record, another project, an unknown certificate, a wrong device signature, a broken chain, 65 parents, a 4097-byte message and `file_count=0` → INVALID; `device_time` and `created` (witness/renewal) were never used as proof time.
- **Witness/renewal/revocation:** incompatible certificate, wrong signature, missing field/wrong type and unknown head → INVALID; revocation boundaries behaved exactly per `CLOCK_MARGIN=7200` (T+7201 → VALID, T+7200 with proof at T → INVALID, T+3600 → UNVERIFIABLE, T-3600 → INVALID); external revocation files with/without proofs and corrupt files were handled correctly; a proof on a revocation did not change the target's time.
- **RFC 3161:** 60 attacks including truncation, append/prepend, changing `genTime` digits, wrong digest, unknown/empty root, a different CA signature, and forged signature/certificate bytes produced no forged time; 11 changes in unsigned fields kept the same time.

## Proposed fixes in priority order (0.1.0 audit; see 0.2.0 status above)

1. **F1:** remove trust in the `tip` line; count confirmations from existing contiguous headers.
2. **F2:** validate the header chain and consensus time; use a chain/checkpoint-based difficulty threshold; match explorer block hashes to headers.
3. **F3:** reject Windows reserved names and trailing dots/spaces in `normalize_path`.
4. **F6/F7:** strict DER in `verify.py`, align error classification, check TSA revocation/`genTime` bounds if required by the threat model.
5. **F8/F4/F5:** document count caps, validate `proof_hashes`, error on duplicate heights.

> Note: the harness uses test headers with easy difficulty (`bits=0x207fffff`/`0x1f00ffff`) and `min_difficulty=0` to exercise logic paths (the same method as the existing `tests/common` fixtures). `POLICY-VALID` cases show that if a verifier lowers `min_difficulty` or accepts attacker headers, the current logic accepts arbitrary times; under the default `1e12` policy the easy test header is rejected, but mining a real `1e12` header was not performed in the test and the cost estimate is given in the text above.
