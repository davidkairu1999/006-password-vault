"""Drive real installed commands through a pseudo-terminal using fake secrets only."""

import argparse
import errno
import os
import pty
import select
import subprocess
import sys
import time
from pathlib import Path

MASTER = "synthetic demo master only"
ENTRY = "synthetic demo entry only"


def terminal(command, prompts, cwd):
    parent, child = pty.openpty()
    process = subprocess.Popen(
        command,
        stdin=child,
        stdout=child,
        stderr=child,
        cwd=cwd,
        start_new_session=True,
    )
    os.close(child)
    raw = bytearray()
    cursor = 0
    deadline = time.monotonic() + 20
    try:
        while time.monotonic() < deadline:
            readable, _, _ = select.select([parent], [], [], 0.1)
            if readable:
                try:
                    chunk = os.read(parent, 4096)
                except OSError as error:
                    if error.errno == errno.EIO:
                        break
                    raise
                if not chunk:
                    break
                raw.extend(chunk)
                if len(raw) > 32768:
                    raise RuntimeError("Unexpected excessive terminal output")
                if cursor < len(prompts) and prompts[cursor][0].encode() in raw:
                    # getpass disabled echo before this hidden input.
                    os.write(parent, prompts[cursor][1].encode() + b"\n")
                    cursor += 1
            if process.poll() is not None and not readable:
                break
        if process.poll() is None:
            process.wait(timeout=2)
        assert process.returncode == 0, "Synthetic terminal command failed"
        assert cursor == len(prompts), "Not all hidden prompts were exercised"
        text = raw.decode("utf-8").replace("\r\n", "\n")
        assert MASTER not in text and ENTRY not in text, (
            "Secret echoed; transcript withheld"
        )
        return "\n".join(line.rstrip() for line in text.splitlines()) + "\n"
    finally:
        if process.poll() is None:
            process.kill()
            process.wait()
        os.close(parent)


def run(python, directory, cwd):
    directory.mkdir(parents=True, exist_ok=True)
    vault_path = directory / "synthetic.vault"
    assert not vault_path.exists(), "Use a new demo directory"
    console = str(python.parent / "vault")
    base = [console, "--file", str(vault_path)]
    transcript = [
        "PROJECT 006 — ACTUAL INSTALLED CLI / SYNTHETIC CREDENTIALS ONLY",
        "Hidden inputs are never echoed or included in this transcript.",
        "",
    ]
    commands = [
        (
            ["init"],
            [("Master passphrase:", MASTER), ("Confirm master passphrase:", MASTER)],
        ),
        (
            ["add", "example-account", "--username", "demo-user"],
            [("Master passphrase:", MASTER), ("Entry password:", ENTRY)],
        ),
        (["list"], [("Master passphrase:", MASTER)]),
        (["show", "example-account"], [("Master passphrase:", MASTER)]),
        (
            [
                "edit",
                "example-account",
                "--username",
                "updated-user",
                "--keep-password",
            ],
            [("Master passphrase:", MASTER)],
        ),
        (["delete", "example-account", "--yes"], [("Master passphrase:", MASTER)]),
        (["list"], [("Master passphrase:", MASTER)]),
    ]
    for args, prompts in commands:
        transcript.append("$ vault --file <synthetic.vault> " + " ".join(args))
        transcript.append(terminal([*base, *args], prompts, cwd).rstrip())
    result = subprocess.run(
        [str(python), "-I", "-m", "password_vault", "--version"],
        cwd=cwd,
        capture_output=True,
        text=True,
        check=True,
    )
    transcript.extend(["$ python -m password_vault --version", result.stdout.strip()])
    raw = vault_path.read_bytes()
    assert MASTER.encode() not in raw and ENTRY.encode() not in raw
    transcript.append(
        "Verified: hidden TTY input, encrypted CRUD, module entry point; "
        "no plaintext secrets persisted or displayed."
    )
    return "\n".join(transcript) + "\n"


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--directory", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    output = run(Path(sys.executable), args.directory.resolve(), Path.cwd())
    args.output.write_text(output)
    print(output, end="")
