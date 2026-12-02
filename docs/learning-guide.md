# Learning guide — Password Vault

All learning activities below remain pending until you perform them. Implementation
and passing automation do not demonstrate personal mastery.

## New concepts and reading order

1. Read `models.py`: distinguish validating an outer storage format from validating
   authenticated plaintext. Predict which values fail without revealing them.
2. Read `crypto.py`: trace salt → expensive password derivation → encoded key →
   authenticated encryption. Explain why a salt can be public while a key cannot.
3. Read `storage.py`: compare exclusive creation with replacement. Understand why
   temporary files contain ciphertext and why permissions and hard links matter.
4. Read `service.py`: follow one add and one failed duplicate add end-to-end.
5. Read `cli.py`: find the terminal, reveal and deletion gates.
6. Read `tests/test_vault.py`, then the installed pseudo-terminal demo script.
   Identify the real cryptography integration test versus the test-only double.

Argon2id makes guessing costly rather than making weak passwords unguessable.
Fernet authenticates content, so a corrupted encrypted byte cannot quietly become
a modified credential. Atomic storage protects the previous file from ordinary
write failure; it does not erase secrets from process memory or stop malware.

## Prediction exercises

- Will encrypting identical credentials with the same passphrase produce identical
  files? Predict the salt and token behavior before running a synthetic example.
- What happens when the stored memory-cost parameter becomes one billion? Identify
  the rejection that happens before derivation.
- Will `show` reveal a password if stdout is redirected? Explain both the terminal
  input gate and the explicit reveal gate.
- Can an add failure caused by a duplicate label alter existing ciphertext?
- Why does losing a master passphrase prevent recovery in this implementation?

## Debugging exercises

Use a fresh scratch vault and fake values only. Corrupt one ciphertext byte and
observe the generic unlock failure. Try a symlink path and an overly permissive
POSIX mode. Inject an os.replace failure in a test and compare old bytes. Inspect
which test double speeds storage tests up without changing production defaults.
Do not inspect real password stores or put real secrets into test assertions.

## Interview questions

- What is the difference between encryption, authentication and password hashing?
- Why is a fresh salt useful even when the master passphrase is unchanged?
- Why must KDF parameters be validated before running the KDF?
- What can an attacker still learn from the envelope and file size?
- Which failures does atomic replacement address, and which races remain?
- Why are command-line passwords and environment-based secret inputs undesirable?
- What does an authenticated-encryption test establish that a storage mock cannot?

## Reserved challenge: password generation

Implement `vault generate --length N` yourself after the walkthrough. Use Python's
`secrets` module and a documented character alphabet. Define and validate sensible
minimum/maximum lengths, avoid biased selection, and add focused tests for length,
alphabet membership, invalid input and the CLI. Decide and document the explicit
interactive display behavior so generation does not bypass the project's secret
handling principles. Do not persist generated plaintext automatically. This
feature is deliberately absent from the initial implementation.

Record your own reviewed files, explanation, independent commit and tests only
after doing them; then the learning gates can be reviewed truthfully.
