"""Bounded plaintext data contract; exception messages never include secrets."""

MAX_PAYLOAD = 128 * 1024
MAX_FILE = 256 * 1024
MAX_ENTRIES = 500


class VaultError(Exception):
    """An actionable failure without sensitive input values."""


def text(value, label, maximum, *, empty=False):
    if (
        not isinstance(value, str)
        or len(value) > maximum
        or (not empty and not value)
        or (value and not value.isprintable())
    ):
        raise VaultError(f"Invalid {label}: expected bounded printable text.")
    return value


def passphrase(value):
    text(value, "master passphrase", 1024)
    if len(value) < 12:
        raise VaultError("Master passphrase must contain at least 12 characters.")
    return value


def validate_payload(data):
    if not isinstance(data, dict) or set(data) != {"version", "entries"}:
        raise VaultError("Invalid encrypted payload.")
    if type(data["version"]) is not int or data["version"] != 1:
        raise VaultError("Unsupported encrypted payload version.")
    entries = data["entries"]
    if not isinstance(entries, dict) or len(entries) > MAX_ENTRIES:
        raise VaultError("Invalid or excessive entry count.")
    for label, entry in entries.items():
        text(label, "label", 100)
        if not isinstance(entry, dict) or set(entry) != {"username", "password"}:
            raise VaultError("Invalid credential entry.")
        text(entry["username"], "username", 200, empty=True)
        text(entry["password"], "entry password", 4096)
    return data
