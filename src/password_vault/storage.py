"""Exclusive initialization and atomic replacement of ciphertext only."""

import os
import stat
import tempfile
from pathlib import Path

from .models import MAX_FILE, VaultError


def safe_path(path):
    path = Path(path)
    if ".." in path.parts:
        raise VaultError("Parent traversal is not accepted in a vault path.")
    path = path.absolute()
    current = Path(path.anchor)
    for part in path.parts[1:-1]:
        current /= part
        info = current.lstat()
        if not stat.S_ISDIR(info.st_mode) or stat.S_ISLNK(info.st_mode):
            raise VaultError(
                "Vault parents must be existing directories without symlinks."
            )
    return path


def regular(info):
    if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
        raise VaultError("Vault must be a regular file with exactly one link.")
    if os.name == "posix" and info.st_mode & 0o077:
        raise VaultError(
            "Unsafe vault permissions: only the owner may access the file."
        )
    if info.st_size > MAX_FILE:
        raise VaultError("Vault exceeds the 256 KiB file limit.")


def read(path):
    path = safe_path(path)
    info = path.lstat()
    regular(info)
    fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    with os.fdopen(fd, "rb") as stream:
        opened = os.fstat(stream.fileno())
        regular(opened)
        if (opened.st_dev, opened.st_ino) != (info.st_dev, info.st_ino):
            raise VaultError("Vault changed while opening.")
        raw = stream.read(MAX_FILE + 1)
    if len(raw) > MAX_FILE:
        raise VaultError("Vault exceeds the 256 KiB file limit.")
    return raw


def initialize(path, raw):
    path = safe_path(path)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    identity = os.fstat(fd)
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(raw)
            stream.flush()
            os.fsync(stream.fileno())
    except BaseException:
        now = path.lstat()
        if (now.st_dev, now.st_ino) == (identity.st_dev, identity.st_ino):
            path.unlink()
        raise


def replace(path, original, raw):
    path = safe_path(path)
    if read(path) != original:
        raise VaultError("Vault changed since unlock; retry the command.")
    temporary = None
    try:
        fd, name = tempfile.mkstemp(prefix=".vault-", suffix=".tmp", dir=path.parent)
        temporary = Path(name)
        with os.fdopen(fd, "wb") as stream:
            stream.write(raw)
            stream.flush()
            os.fsync(stream.fileno())
        if read(path) != original:
            raise VaultError("Vault changed before replacement; retry the command.")
        os.replace(temporary, path)
        temporary = None
    finally:
        if temporary is not None:
            temporary.unlink(missing_ok=True)
