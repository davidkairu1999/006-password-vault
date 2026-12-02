import base64
import getpass
import hashlib
import json
import os
from unittest.mock import Mock

import pytest
from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.fernet import Fernet

from password_vault import cli, crypto, storage
from password_vault.models import MAX_FILE, MAX_PAYLOAD, VaultError, validate_payload
from password_vault.service import Vault

MASTER = "synthetic master phrase only"
SECRET = "synthetic-entry-value-only"
DATA = {
    "version": 1,
    "entries": {"example": {"username": "demo-user", "password": SECRET}},
}


def fast_key(master, salt):
    """Test-only double. Never exported by the installed CLI."""
    return base64.urlsafe_b64encode(hashlib.sha256(master.encode() + salt).digest())


@pytest.fixture
def vault(tmp_path):
    result = Vault(tmp_path / "test.vault", derive=fast_key)
    result.initialize(MASTER)
    return result


def test_real_production_argon2id_roundtrip_and_wrong_password():
    raw = crypto.encrypt(DATA, MASTER)
    assert crypto.decrypt(raw, MASTER) == DATA
    assert json.loads(raw)["kdf"] == crypto.PROFILE
    with pytest.raises(VaultError, match="wrong passphrase or damaged"):
        crypto.decrypt(raw, "a different synthetic phrase")
    for value in ["example", "demo-user", SECRET, MASTER]:
        assert value.encode() not in raw


def test_real_profile_arguments(monkeypatch):
    constructor = Mock(return_value=Mock(derive=Mock(return_value=b"k" * 32)))
    monkeypatch.setattr(crypto, "Argon2id", constructor)
    crypto.derive_key(MASTER, b"s" * 16)
    constructor.assert_called_once_with(
        salt=b"s" * 16, length=32, iterations=3, lanes=4, memory_cost=65536
    )
    constructor.side_effect = UnsupportedAlgorithm("backend detail")
    with pytest.raises(VaultError, match="does not support"):
        crypto.derive_key(MASTER, b"s" * 16)


def test_random_salts_and_authenticated_tampering():
    one = crypto.encrypt(DATA, MASTER, derive=fast_key)
    two = crypto.encrypt(DATA, MASTER, derive=fast_key)
    assert one != two and json.loads(one)["salt"] != json.loads(two)["salt"]
    value = json.loads(one)
    token = bytearray(base64.urlsafe_b64decode(value["ciphertext"]))
    token[30] ^= 1
    value["ciphertext"] = base64.urlsafe_b64encode(token).decode()
    with pytest.raises(VaultError, match="wrong passphrase or damaged"):
        crypto.decrypt(json.dumps(value).encode(), MASTER, derive=fast_key)


@pytest.mark.parametrize(
    "mutation",
    [
        lambda d: d.update(version=True),
        lambda d: d.update(version=2),
        lambda d: d.update(extra=1),
        lambda d: d.update(salt="bad"),
        lambda d: d.update(ciphertext="!not-base64!"),
        lambda d: d.update(ciphertext=None),
        lambda d: d.update(
            ciphertext=base64.urlsafe_b64encode(
                base64.urlsafe_b64decode(d["ciphertext"])[:-1]
            ).decode()
        ),
        lambda d: d["kdf"].update(memory_kib=65536.0),
        lambda d: d["kdf"].update(memory_kib=1000000000),
        lambda d: d.update(kdf={}),
    ],
)
def test_envelope_rejected_before_derivation(mutation):
    data = json.loads(crypto.encrypt(DATA, MASTER, derive=fast_key))
    mutation(data)
    derive = Mock(side_effect=AssertionError("KDF must not execute"))
    with pytest.raises(VaultError):
        crypto.decrypt(json.dumps(data).encode(), MASTER, derive=derive)
    derive.assert_not_called()


@pytest.mark.parametrize(
    "raw",
    [b"no json", b"\xff", b"[]", b'{"version":1,"version":1}', b"x" * (MAX_FILE + 1)],
)
def test_invalid_envelope_bytes(raw):
    with pytest.raises(VaultError):
        crypto.decrypt(raw, MASTER, derive=fast_key)


@pytest.mark.parametrize(
    "data",
    [
        None,
        {},
        {"version": True, "entries": {}},
        {"version": 1, "entries": []},
        {"version": 1, "entries": {"x": {}}},
        {"version": 1, "entries": {"bad\nlabel": {"username": "", "password": "x"}}},
        {"version": 1, "entries": {"x": {"username": "", "password": ""}}},
        {"version": 1, "entries": {"x": {"username": "x" * 201, "password": "p"}}},
    ],
)
def test_payload_contract(data):
    with pytest.raises(VaultError):
        validate_payload(data)


def test_payload_size_bound():
    data = {
        "version": 1,
        "entries": {
            str(i): {"username": "", "password": "x" * 4096} for i in range(40)
        },
    }
    with pytest.raises(VaultError, match="128 KiB"):
        crypto.encrypt(data, MASTER, derive=fast_key)
    salt = b"s" * 16
    token = Fernet(fast_key(MASTER, salt)).encrypt(b"x" * (MAX_PAYLOAD + 1))
    raw = json.dumps(
        {
            "format": "project100-password-vault",
            "version": 1,
            "kdf": crypto.PROFILE,
            "salt": base64.urlsafe_b64encode(salt).decode(),
            "ciphertext": token.decode(),
        }
    ).encode()
    with pytest.raises(VaultError):
        crypto.decrypt(raw, MASTER, derive=fast_key)


def test_crud_and_duplicate_preservation(vault):
    vault.change(MASTER, "add", "zeta", "demo-user", SECRET)
    vault.change(MASTER, "add", "alpha", "", "another synthetic password")
    before = vault.path.read_bytes()
    with pytest.raises(VaultError, match="already exists"):
        vault.change(MASTER, "add", "alpha", "", "duplicate")
    assert vault.path.read_bytes() == before
    vault.change(MASTER, "edit", "zeta", "updated-user", None)
    assert vault.load(MASTER)["entries"]["zeta"]["password"] == SECRET
    vault.change(MASTER, "edit", "zeta", None, "changed synthetic secret")
    vault.change(MASTER, "delete", "alpha")
    assert list(vault.load(MASTER)["entries"]) == ["zeta"]
    for operation in ["edit", "delete"]:
        with pytest.raises(VaultError, match="not found"):
            vault.change(MASTER, operation, "absent")
    with pytest.raises(VaultError, match="No entry changes"):
        vault.change(MASTER, "edit", "zeta")
    with pytest.raises(VaultError):
        vault.change(MASTER, "unknown", "zeta")


def test_exclusive_initialization_and_permissions(vault):
    original = vault.path.read_bytes()
    with pytest.raises(VaultError, match="already exists"):
        vault.initialize(MASTER)
    assert vault.path.read_bytes() == original
    if os.name == "posix":
        assert vault.path.stat().st_mode & 0o777 == 0o600
        vault.path.chmod(0o644)
        with pytest.raises(VaultError, match="permissions"):
            vault.load(MASTER)


def test_write_failure_preserves_ciphertext(vault, monkeypatch):
    original = vault.path.read_bytes()
    monkeypatch.setattr(
        storage.os, "replace", Mock(side_effect=OSError("synthetic failure"))
    )
    with pytest.raises(OSError):
        vault.change(MASTER, "add", "example", "demo", SECRET)
    assert vault.path.read_bytes() == original
    assert list(vault.path.parent.glob(".vault-*")) == []


def test_fsync_failure_preserves_or_removes_only_new_file(vault, monkeypatch):
    original = vault.path.read_bytes()
    monkeypatch.setattr(
        storage.os, "fsync", Mock(side_effect=OSError("synthetic failure"))
    )
    with pytest.raises(OSError):
        vault.change(MASTER, "add", "example", "demo", SECRET)
    assert vault.path.read_bytes() == original
    path = vault.path.parent / "new.vault"
    with pytest.raises(OSError):
        storage.initialize(path, b"ciphertext-only")
    assert not path.exists()


def test_stale_replacement_refused(vault):
    with pytest.raises(VaultError, match="changed since"):
        storage.replace(vault.path, b"outdated ciphertext", b"new ciphertext")


def test_unsafe_paths(tmp_path, vault):
    link = tmp_path / "link"
    link.symlink_to(vault.path)
    with pytest.raises(VaultError):
        Vault(link, derive=fast_key).load(MASTER)
    hard = tmp_path / "hard"
    os.link(vault.path, hard)
    with pytest.raises(VaultError):
        vault.load(MASTER)
    hard.unlink()
    directory_link = tmp_path / "dir-link"
    directory_link.symlink_to(tmp_path, target_is_directory=True)
    with pytest.raises(VaultError):
        Vault(directory_link / "a.vault")
    with pytest.raises(VaultError):
        Vault(tmp_path / ".." / "a.vault")
    with pytest.raises(VaultError):
        Vault(tmp_path).load(MASTER)
    if hasattr(os, "mkfifo"):
        fifo = tmp_path / "fifo"
        os.mkfifo(fifo)
        with pytest.raises(VaultError):
            Vault(fifo).load(MASTER)


def test_hidden_input_and_no_fallback(monkeypatch):
    monkeypatch.setattr(cli, "interactive", lambda: False)
    getter = Mock(return_value=SECRET)
    monkeypatch.setattr(cli.getpass, "getpass", getter)
    with pytest.raises(VaultError, match="fallback refused"):
        cli.hidden("Entry password: ")
    getter.assert_not_called()
    monkeypatch.setattr(cli, "interactive", lambda: True)
    assert cli.hidden("Entry password: ") == SECRET

    def fallback(prompt):
        import warnings

        warnings.warn("unsafe fallback", getpass.GetPassWarning, stacklevel=2)

    monkeypatch.setattr(cli.getpass, "getpass", fallback)
    with pytest.raises(VaultError, match="securely"):
        cli.hidden("Entry password: ")


def test_cli_secret_gates_and_safe_errors(vault, monkeypatch, capsys):
    monkeypatch.setattr(cli, "Vault", lambda path: vault)
    monkeypatch.setattr(cli, "hidden", lambda prompt: MASTER)
    monkeypatch.setattr(cli, "interactive", lambda: False)
    assert cli.main(["--file", str(vault.path), "delete", "example"]) == 1
    assert cli.main(["--file", str(vault.path), "show", "example", "--reveal"]) == 1
    assert SECRET not in capsys.readouterr().err
    with pytest.raises(SystemExit) as result:
        cli.main(["--file", str(vault.path), "add", "x", "--password", SECRET])
    assert result.value.code == 2
    assert SECRET not in capsys.readouterr().err


def test_cli_operations_and_reveal(vault, monkeypatch, capsys):
    monkeypatch.setattr(cli, "Vault", lambda path: vault)
    monkeypatch.setattr(cli, "interactive", lambda: True)
    monkeypatch.setattr(
        cli, "hidden", lambda prompt: SECRET if prompt == "Entry password: " else MASTER
    )
    base = ["--file", str(vault.path)]
    assert cli.main([*base, "add", "zeta", "--username", "demo"]) == 0
    assert cli.main([*base, "add", "alpha"]) == 0
    capsys.readouterr()
    assert cli.main([*base, "list"]) == 0
    assert capsys.readouterr().out == "Entries: 2\nalpha\nzeta\n"
    assert cli.main([*base, "show", "zeta"]) == 0
    assert SECRET not in capsys.readouterr().out
    assert cli.main([*base, "show", "zeta", "--reveal"]) == 0
    assert (
        SECRET in capsys.readouterr().out
    )  # Captured test assertion; never published.
    assert (
        cli.main([*base, "edit", "zeta", "--username", "changed", "--keep-password"])
        == 0
    )
    assert cli.main([*base, "delete", "zeta", "--yes"]) == 0
