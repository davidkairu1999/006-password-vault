# Project 006/100 — Password Vault

**Result: PASS. Curriculum status: Implemented. Personal learning: pending.**

This report records verified application publication and the consolidated 006–010 portfolio/index integration. It does not claim personal mastery or completion. Verification timestamps are recorded in UTC; the live check occurred at 2026-12-02T05:23:42.445Z.

## Repository and verified release

- Public repository: [006-password-vault](https://github.com/davidkairu1999/006-password-vault). Owner: `davidkairu1999`; default branch: `main`.
- Application release SHA: `90823deeefa85e99748b78990f058ccdd5b34cc1`.
- Matching successful application CI: [run 46814345979](https://github.com/davidkairu1999/006-password-vault/actions/runs/46814345979).
- Published file hashes matched the local release tree; the release working tree was clean and synchronized.

This report is an evidence-only follow-up to that verified application release. The consolidated batch handoff records the final report commit and its own matching CI after publication; the application evidence above remains tied to its exact tested revision.

## Implemented features

`vault` and `python -m password_vault` provide explicit-path initialization, add, sorted list, concealed show, interactive explicit reveal, edit and confirmed deletion. Entire credential payloads, including labels and usernames, are encrypted. Hidden TTY prompts refuse noninteractive fallback; passwords are never accepted as CLI arguments or environment inputs.

## Architecture and safety decisions

A src-based package separates CLI and terminal gates, bounded payload models, established cryptography, credential operations and filesystem storage. A fixed RFC 9106 memory-constrained Argon2id profile derives the Fernet key. Entire credential payloads are encrypted; exclusive initialization and ciphertext-only atomic replacement protect existing files.

- Use maintained cryptography primitives: fresh 16-byte salts, 32-byte keys, Argon2id with 64 MiB/three iterations/four lanes, and authenticated Fernet encryption.
- Require TTY-only secret input and explicit reveal/deletion gates; provide no command-line password, environment input or plaintext export.
- Bound plaintext/envelopes at 128/256 KiB; document single-operator races, visible token timestamps, absent memory erasure and no recovery.

## Observed verification

| Check | Actual result |
|---|---|
| Python / packaging | Python 3.12; src package; console and module entry points |
| Automated tests | 36 passed |
| Statement coverage | 274/295 = 92.88% |
| Branch coverage | 88/100 = 88.00% |
| Combined coverage | 91.65% |
| Ruff lint and formatting | Passed |
| Dependency consistency | Passed |
| Pinned dependency vulnerability audit | Zero known findings at execution time |
| Source distribution and wheel builds | Passed |
| Clean installed wheel outside source checkout | Passed, including both entry points |
| Synthetic end-to-end demonstration | Passed; intentional negative outcomes were checked |

At least one integration round trip uses the real production Argon2id profile. Other focused tests use an isolated test-only derivation double; the production CLI never selects it. The public transcript uses concealed show; reveal is verified only in captured synthetic tests so no stored secret is published.

Actual installed-wheel synthetic vault transcript: hidden prompts, initialization, add, sorted list, concealed show, edit, confirmed delete and module entry point. No secret inputs are displayed.

The [actual terminal transcript](demo.txt) and [rendered demonstration](demo.png) use only synthetic fixtures. No personal credentials, private downloads or unknown external test suites were used. The dependency audit is a time-specific advisory check, not a guarantee of future vulnerability absence.

## Shared publication evidence

- Portfolio commit: `195cc2d3bdaebe972f72e868933df8a25dd3e2d9`.
- Matching successful validation/deployment: [run 46816537109](https://github.com/davidkairu1999/davidkairu1999.github.io/actions/runs/46816537109).
- Local portfolio checks: npm ci, lint, TypeScript, 73 unit/component tests, production build and 20 browser/accessibility tests passed.
- [Live portfolio](https://davidkairu1999.github.io/#project100): this record rendered Implemented with its verified source link and matching demonstration-image hash. All five new records passed; no browser errors or external browser requests were observed.
- Master index commit: `e8eb56ba9d22a6866e10edc38d0f10492d5e7558`. [Published index](https://github.com/davidkairu1999/project100-index): remote README bytes matched the local file.
- Curriculum totals: **10 Implemented / 100; 0 Completed / 100**. Project 000 is excluded.
- All original IDs, titles, levels and ordering were preserved, along with prior progress records and learning flags. Projects 001–005, the home/profile repositories, global Git/authentication configuration and unrelated projects were not modified by this batch.

## Learning artifacts and independent practice

Read [architecture.md](architecture.md), [learning-guide.md](learning-guide.md), [verification.md](verification.md) and [demo.txt](demo.txt). The learning guide includes source-reading order, explanations, prediction/debugging exercises and interview questions.

Reserved independent change: **`vault generate --length N`: use `secrets` and a documented character alphabet.** This feature is deliberately not implemented.

Documentation review, personal code walkthrough and independently implemented change remain **pending**. All corresponding portfolio completion flags remain false.

## Draft résumé evidence

Built an educational encrypted Python vault with Argon2id and Fernet, hidden terminal input and atomic ciphertext storage; verified 36 synthetic tests and real production-parameter cryptographic round trips.

Review this draft against personal understanding before using it. It describes implemented evidence, not independent mastery or production service experience.

## Limitations and blockers

Educational, unaudited MVP: no recovery, secure memory erasure, key rotation or production-hardening claim. Fernet creation time and file size are observable. Single-operator path checks do not eliminate hostile filesystem races. Use synthetic credentials for learning.

No implementation, publication or shared-integration blocker remains. Personal learning and the reserved challenge remain pending. Project 011 was not started.
