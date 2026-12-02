# Verification — Project 006

Local verification used Python 3.12.2 and cryptography 51.0.0. All test data and
demonstrations are synthetic; no personal credential stores were inspected.

| Check | Actual result |
|---|---|
| Ruff lint / format | Passed |
| pytest | 36 passed, zero skips |
| Statement coverage | 274/295 = 92.88% |
| Branch coverage | 88/100 = 88.00% |
| Combined coverage | 362/395 = 91.65% |
| pip check | No broken requirements |
| pip-audit of pinned dependencies | No known vulnerabilities found |
| Source distribution and wheel | Built successfully |
| Clean installed wheel | Passed from outside the source checkout with isolated Python |
| Actual pseudo-terminal demonstration | Initialization, add, list, concealed show, edit, confirmed delete and module version passed |

Commands are documented in README and repeated in `.github/workflows/ci.yml`.
The cryptography integration test performs real Argon2id with 64 MiB, three
iterations and four lanes, real Fernet round-trip authentication and wrong-password
failure. Other focused tests cover malformed envelopes before derivation, random
salts/tokens, tampering, plaintext absence, duplicate labels, CRUD, atomic-write
failures, permissions, symlinks/hardlinks/FIFOs, input fallback and explicit reveal.
A test-only injected derivation double keeps filesystem cases inexpensive; the
production CLI never selects it.

Coverage excludes execution inside installed subprocesses; those checks are
verified separately. Uncovered branches include defensive race/error paths. The
suite does not prove resistance to a hostile operating system or constitute an
independent cryptographic audit. Dependency versions are pinned, not hash locked;
the vulnerability result describes the audit database at execution time.

[demo.txt](demo.txt) is actual clean-wheel output captured through a pseudo-terminal.
Trailing prompt whitespace is trimmed for publication; no report content is invented.
Neither master nor entry secrets were echoed or included. It uses `show` without
`--reveal`; the explicit reveal behavior is tested only in captured synthetic tests.
The verifier confirms installed site-packages imports with isolated Python and a
working directory outside the checkout, and writes fixtures only under `.qa`.
