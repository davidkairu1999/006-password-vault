# Project 006 — Password Vault implementation report

Status: local implementation and verification PASS; publication and shared batch
integration evidence will be recorded after those steps are verified. Personal
learning is pending. This is an educational MVP, not an audited password manager.

Repository target: https://github.com/davidkairu1999/006-password-vault

## Implemented features and architecture

The `vault` executable and `python -m password_vault` support explicit-path init,
add, sorted list, concealed/explicit reveal, edit and confirmed deletion. Hidden
TTY-only prompts reject noninteractive fallback; passwords are not arguments or
environment inputs. Argon2id uses the fixed RFC 9106 memory-constrained profile
(64 MiB, three iterations, four lanes, 16-byte random salt and 32-byte key), followed
by Fernet authenticated encryption of the entire bounded credential payload.

CLI, validated models, cryptography, storage and credential service are separate.
The envelope is validated before expensive derivation. Storage uses exclusive
initialization, restrictive permissions, ciphertext-only atomic replacement,
original-byte rechecks and owned-temp cleanup. Symlinks, hardlinks, special files,
wrong passwords and tampering fail closed. No custom cryptographic primitive exists.

## Actual evidence

36 tests passed; 274/295 statements (92.88%), 88/100 branches (88.00%), combined
91.65%. Ruff lint/format, pip check, vulnerability audit (no known findings), sdist,
wheel and clean installed-wheel checks passed. The real production KDF was used in
integration tests and the actual pseudo-terminal CRUD demonstration. See
[verification.md](verification.md), [demo.txt](demo.txt), [architecture.md](architecture.md)
and [learning-guide.md](learning-guide.md).

## Learning and résumé evidence

Documentation review, personal walkthrough and independent change are all pending.
Reserved challenge: `vault generate --length N` using `secrets` and a documented
alphabet; deliberately not implemented.

Draft résumé bullet: Built an educational encrypted Python vault with Argon2id and
Fernet, hidden terminal input and atomic ciphertext storage; verified 35 synthetic
tests and real production-parameter cryptographic round trips.

## Limits

No recovery, secure memory erasure, master-password rotation, clipboard integration,
production hardening or independent security audit. Fernet exposes creation time;
file size is observable. Single-operator path checks do not eliminate adversarial
filesystem races. No plaintext exports or secret-bearing public demonstrations.
Use fake credentials for learning. No personal learning completion is claimed.
