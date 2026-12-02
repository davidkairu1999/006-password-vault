# Project 006 — Password Vault

An educational Python 3.12 local credential vault with Argon2id key derivation,
Fernet authenticated encryption, hidden terminal prompts, and ciphertext-only
atomic storage. This is **not a production-ready or independently audited password
manager**. Use synthetic credentials while learning.

## Install

```sh
python3.12 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements-dev.txt
python -m pip install --no-build-isolation -e .
vault --version
python -m password_vault --help
```

Development and cryptography dependencies are pinned. No global packages or
settings are changed. The verified platforms are Python 3.12 on macOS and Linux;
the terminal demonstration uses POSIX pseudo-terminals.

## Commands

Create a private scratch directory, then use an explicit path:

```sh
mkdir -m 700 -p .qa
vault --file .qa/demo.vault init
vault --file .qa/demo.vault add example-account --username demo-user
vault --file .qa/demo.vault list
vault --file .qa/demo.vault show example-account
vault --file .qa/demo.vault show example-account --reveal
vault --file .qa/demo.vault edit example-account
vault --file .qa/demo.vault edit example-account --username updated-user --keep-password
vault --file .qa/demo.vault delete example-account --yes
```

Each data command prompts for a master passphrase. Initialization also confirms
it. Use a long unique passphrase: the application accepts 12–1024 printable
characters. Entry passwords accept 1–4096 printable characters; labels accept
1–100 and usernames 0–200. Labels are case-sensitive and unique, and listing is
lexicographically sorted. The payload holds at most 500 entries and 128 KiB of
serialized plaintext, whichever limit is reached first.

Passwords are never command-line or environment inputs. stdin, stdout and stderr
must be terminals; hidden prompting refuses getpass's insecure fallback. `show`
conceals passwords unless `--reveal` is supplied on an interactive terminal.
Deletion requires `--yes`; that is explicit deletion confirmation. Default edit
prompts for a replacement entry password; `--keep-password` permits a username-only
edit. There is no plaintext export, password generation, recovery or master-password
rotation command. Exit 0 means success, 1 an application/storage/unlock failure,
and 2 invalid arguments. Argument errors do not echo rejected argument values.

## Encryption and storage

The maintained `cryptography` package supplies both cryptographic algorithms:

- Argon2id: fresh random 16-byte salt per encryption, 32-byte derived key, 65,536
  KiB memory (64 MiB), three iterations and four lanes. This is RFC 9106's second,
  memory-constrained profile. The derived key is URL-safe-base64 encoded for Fernet.
- Fernet encrypts and authenticates the whole JSON payload, including labels,
  usernames and passwords. Wrong passphrases and tampering fail closed.
- A versioned plaintext envelope stores only the format, fixed KDF profile, salt
  and ciphertext. Envelope structure/parameters/encoding and the 256 KiB file limit
  are validated before derivation. The encrypted payload is validated after
  authentication. Fernet's token creation timestamp is visible by design.

Initialization uses exclusive creation and never overwrites. On POSIX, vault and
ciphertext temporary files are owner-only; overly permissive vaults are rejected.
Paths must have existing directory parents, contain no `..`, and traverse no
symlinks. Existing vaults must be regular files with exactly one hard link.
Updates write only encrypted bytes to a private temporary file in the same
directory, flush/fsync, then atomically replace after rechecking the prior bytes.
Failed writes preserve existing encrypted data. No plaintext temporary files are
created. An unfinished failed initialization removes only its newly created file.

The design assumes a single trusted operator. Checks narrow but do not eliminate
concurrent filesystem races, and directory fsync/power-loss durability is not
claimed. Python cannot guarantee secure memory erasure. Malware, screen recording,
terminal history capture during explicit reveal, OS compromise, lost passphrases,
and malicious code with your privileges are outside this MVP's protection.
Keep backups encrypted and private. Neither the program nor demo accesses browser
passwords, macOS Keychain, personal vaults or external services.

## Verification and learning

```sh
ruff check .
ruff format --check .
pytest --cov=password_vault --cov-branch --cov-report=term-missing --cov-report=json
python -m pip check
pip-audit --disable-pip --no-deps -r requirements-dev.txt
python -m build --no-isolation
python scripts/verify_wheel.py
```

The suite includes a real production-parameter Argon2id encryption/decryption
round trip and wrong-passphrase check. Most remaining tests use an isolated
**test-only** key-derivation double so storage/failure tests remain fast; the
installed CLI cannot select that double. The clean-wheel verifier drives actual
commands through a pseudo-terminal outside the source checkout, without echoing
or publishing even the synthetic secret inputs.

See [verification](docs/verification.md), the [actual sanitized demonstration](docs/demo.txt),
[architecture](docs/architecture.md), [learning guide](docs/learning-guide.md),
and [project report](docs/project-report.md). Personal documentation review,
walkthrough and independent practice are pending. Reserve `vault generate --length N`
for your independent challenge; it is not implemented.

Official references reviewed during this implementation:
[Fernet](https://cryptography.io/en/stable/fernet/),
[Argon2id API](https://cryptography.io/en/stable/hazmat/primitives/key-derivation-functions/#argon2id),
[RFC 9106](https://www.rfc-editor.org/rfc/rfc9106).
