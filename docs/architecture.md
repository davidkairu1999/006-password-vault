# Architecture — Password Vault

## Data flow and modules

`cli.py` parses explicit paths and operation names, applies reveal/deletion gates,
and obtains hidden input. `service.py` implements credential CRUD.
`models.py` validates bounded strings and the decrypted document. `crypto.py`
validates the envelope, derives a key and delegates authentication/encryption to
cryptography. `storage.py` owns path checks, exclusive creation and atomic writes.

A command follows: parse → validate terminal/path → hidden passphrase → bounded
ciphertext read → envelope validation → Argon2id → Fernet authentication/decryption
→ payload validation → operation → fresh-salt encryption → safe persistence.
Read-only list/show never rewrite ciphertext. A failed operation cannot persist a
partially modified plaintext dictionary because re-encryption and replacement
happen only after the mutation validates.

## Passwords, keys and authentication

A password is human-selected material; a cryptographic key is fixed-length binary
material. Argon2id makes repeated guesses consume time and memory. A salt prevents
identical passwords from deriving the same key across vault encryptions; it is not
secret. Use `Argon2id(salt=16 random bytes, length=32, iterations=3, lanes=4,
memory_cost=65536)`, where memory_cost is in KiB. A new KDF instance is used per
operation because instances are single-use. Backend incompatibility is reported
without sensitive data.

Fernet requires a URL-safe-base64-encoded 32-byte key. Its authenticated token
contains randomized encryption and a visible creation timestamp. Authentication
must succeed before any plaintext is returned. Wrong password and damaged token
share one generic error: callers cannot distinguish them from that message.
Do not replace these primitives with custom encryption, password hashes used as
ciphertexts, or unauthenticated encryption.

## Bounded versioned contracts

The outer JSON document has exactly format/version/kdf/salt/ciphertext. Only the
fixed profile is accepted; integer parameters must actually be integers. Salt is
canonical base64 and exactly 16 bytes. The token encoding and broad size are
checked before the expensive KDF. Duplicate JSON fields are rejected.

The inner document has version 1 and an entries mapping. Labels and usernames are
inside encryption, not outer metadata. Entry keys are unique; each entry has
exactly username/password strings. Bounds: 500 entries, 128 KiB serialized
plaintext, 256 KiB envelope. Label/username/password maxima are 100/200/4096
printable characters. Those application limits constrain memory use; they are not
cryptographic strength guarantees.

## Filesystem guarantees and limits

Initialization opens with O_CREAT|O_EXCL and 0600 permissions. Replacement uses a
new exclusive 0600 temporary file, containing ciphertext only, in the destination
directory; flush and fsync precede os.replace. The original bytes are checked before
and after staging. A failed replacement leaves the old file. Cleanup targets only
the operation's own temporary file. Root components are checked without resolving
away symlinks; open-time identity/type checks reduce path substitution hazards.
Multiple hard links and group/other POSIX permissions are rejected.

Atomic replacement prevents readers from seeing a half-written new file. It does
not make a multi-command transaction, guarantee durability through power loss, or
protect against an adversary replacing parent directories during execution. There
is no lock manager. Use one trusted operator and a private directory.

## Secret input and testing

Hidden getpass prompts are permitted only when all standard streams are terminals.
GetPassWarning is promoted to an error, preventing a plaintext fallback. CLI
arguments and environment variables never supply passwords. Generic parser and
filesystem diagnostics avoid echoing sensitive input. Reveal requires a flag and
terminal; normal show hides the password. No application logging or network calls
exist.

Tests inject a cheap derivation double only at Python function boundaries. At
least one integration test and the installed-wheel demonstration use the real
64 MiB profile. Pseudo-terminal automation sends synthetic values after hidden
prompts and refuses to publish a transcript containing those inputs. This tests
real entry points without weakening production settings or exposing passwords.
