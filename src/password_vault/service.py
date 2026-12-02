"""Small credential operations over validated encrypted storage."""

from . import crypto, storage
from .models import VaultError, passphrase, text


class Vault:
    def __init__(self, path, *, derive=crypto.derive_key):
        self.path = storage.safe_path(path)
        self.derive = derive

    def initialize(self, master):
        if self.path.exists() or self.path.is_symlink():
            raise VaultError(
                "Vault path already exists; initialization refuses overwrites."
            )
        raw = crypto.encrypt(
            {"version": 1, "entries": {}}, passphrase(master), derive=self.derive
        )
        storage.initialize(self.path, raw)

    def load(self, master):
        raw = storage.read(self.path)
        return crypto.decrypt(raw, passphrase(master), derive=self.derive)

    def change(self, master, operation, label, username=None, password=None):
        text(label, "label", 100)
        raw = storage.read(self.path)
        data = crypto.decrypt(raw, passphrase(master), derive=self.derive)
        entries = data["entries"]
        if operation == "add":
            if label in entries:
                raise VaultError("An entry with this label already exists.")
            entries[label] = {"username": username or "", "password": password}
        elif operation == "edit":
            if label not in entries:
                raise VaultError("Entry not found.")
            if username is None and password is None:
                raise VaultError("No entry changes supplied.")
            if username is not None:
                entries[label]["username"] = username
            if password is not None:
                entries[label]["password"] = password
        elif operation == "delete":
            if label not in entries:
                raise VaultError("Entry not found.")
            del entries[label]
        else:
            raise VaultError("Unknown credential operation.")
        encrypted = crypto.encrypt(data, master, derive=self.derive)
        storage.replace(self.path, raw, encrypted)
