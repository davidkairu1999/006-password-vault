"""Established authenticated encryption with the fixed RFC 9106 low-memory KDF."""

import base64
import binascii
import json
import os

from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.fernet import Fernet, InvalidToken
from cryptography.hazmat.primitives.kdf.argon2 import Argon2id

from .models import MAX_FILE, MAX_PAYLOAD, VaultError, passphrase, validate_payload

PROFILE = {
    "name": "argon2id",
    "memory_kib": 65536,
    "iterations": 3,
    "lanes": 4,
    "length": 32,
}


def unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("Duplicate field")
        result[key] = value
    return result


def parse_json(raw):
    try:
        return json.loads(raw.decode("utf-8"), object_pairs_hook=unique_object)
    except (ValueError, UnicodeError, RecursionError):
        raise VaultError("Invalid vault JSON.") from None


def derive_key(master, salt):
    passphrase(master)
    try:
        key = Argon2id(
            salt=salt, length=32, iterations=3, lanes=4, memory_cost=65536
        ).derive(master.encode("utf-8"))
    except UnsupportedAlgorithm:
        raise VaultError(
            "This cryptography backend does not support Argon2id."
        ) from None
    return base64.urlsafe_b64encode(key)


def envelope(raw):
    if len(raw) > MAX_FILE:
        raise VaultError("Vault exceeds the 256 KiB file limit.")
    data = parse_json(raw)
    if (
        not isinstance(data, dict)
        or set(data) != {"format", "version", "kdf", "salt", "ciphertext"}
        or data["format"] != "project100-password-vault"
        or type(data["version"]) is not int
        or data["version"] != 1
        or data["kdf"] != PROFILE
        or not isinstance(data["kdf"], dict)
        or any(
            type(data["kdf"][key]) is not int
            for key in ("memory_kib", "iterations", "lanes", "length")
        )
    ):
        raise VaultError("Unsupported vault envelope or KDF profile.")
    try:
        if not isinstance(data["salt"], str) or len(data["salt"]) != 24:
            raise ValueError
        salt = base64.b64decode(data["salt"], altchars=b"-_", validate=True)
        if len(salt) != 16 or base64.urlsafe_b64encode(salt).decode() != data["salt"]:
            raise ValueError
        if not isinstance(data["ciphertext"], str):
            raise ValueError
        token = data["ciphertext"].encode("ascii")
        decoded = base64.b64decode(token, altchars=b"-_", validate=True)
        if (
            len(decoded) < 73
            or len(decoded) > MAX_PAYLOAD + 128
            or decoded[0] != 0x80
            or (len(decoded) - 57) % 16 != 0
        ):
            raise ValueError
    except (ValueError, UnicodeError, binascii.Error):
        raise VaultError("Invalid salt or encrypted token encoding.") from None
    return salt, token


def decrypt(raw, master, *, derive=derive_key):
    salt, token = envelope(raw)  # Check bounds and supported parameters before KDF.
    try:
        plaintext = Fernet(derive(master, salt)).decrypt(token)
    except InvalidToken:
        raise VaultError(
            "Unable to unlock vault: wrong passphrase or damaged data."
        ) from None
    if len(plaintext) > MAX_PAYLOAD:
        raise VaultError("Encrypted payload exceeds the 128 KiB limit.")
    return validate_payload(parse_json(plaintext))


def encrypt(data, master, *, derive=derive_key):
    validate_payload(data)
    raw = json.dumps(
        data, sort_keys=True, separators=(",", ":"), ensure_ascii=True
    ).encode()
    if len(raw) > MAX_PAYLOAD:
        raise VaultError("Credential payload exceeds the 128 KiB limit.")
    salt = os.urandom(16)
    token = Fernet(derive(master, salt)).encrypt(raw)
    result = {
        "format": "project100-password-vault",
        "version": 1,
        "kdf": PROFILE,
        "salt": base64.urlsafe_b64encode(salt).decode(),
        "ciphertext": token.decode(),
    }
    encoded = json.dumps(result, sort_keys=True, separators=(",", ":")).encode() + b"\n"
    if len(encoded) > MAX_FILE:
        raise VaultError("Encrypted vault exceeds the file limit.")
    return encoded
