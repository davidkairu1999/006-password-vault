"""Hidden TTY-only prompts and explicit reveal/delete gates."""

import argparse
import getpass
import sys
import warnings
from pathlib import Path

from . import __version__
from .models import VaultError
from .service import Vault


def interactive():
    return sys.stdin.isatty() and sys.stdout.isatty() and sys.stderr.isatty()


def hidden(prompt):
    if not interactive():
        raise VaultError(
            "Secret entry requires an interactive terminal; input fallback refused."
        )
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("error", getpass.GetPassWarning)
            return getpass.getpass(prompt)
    except (getpass.GetPassWarning, EOFError):
        raise VaultError(
            "Unable to read secret securely from an interactive terminal."
        ) from None


class SafeParser(argparse.ArgumentParser):
    def error(self, message):
        self.exit(2, "vault: Invalid arguments; use --help for supported syntax.\n")


def parser():
    result = SafeParser(prog="vault", description="Educational encrypted local vault.")
    result.add_argument(
        "--version", action="version", version=f"%(prog)s {__version__}"
    )
    result.add_argument(
        "--file", type=Path, required=True, help="Explicit vault file path"
    )
    commands = result.add_subparsers(dest="command", required=True)
    commands.add_parser("init")
    commands.add_parser("list")
    add = commands.add_parser("add")
    add.add_argument("label")
    add.add_argument("--username", default="")
    show = commands.add_parser("show")
    show.add_argument("label")
    show.add_argument("--reveal", action="store_true")
    edit = commands.add_parser("edit")
    edit.add_argument("label")
    edit.add_argument("--username")
    edit.add_argument(
        "--keep-password", action="store_true", help="Change username only"
    )
    delete = commands.add_parser("delete")
    delete.add_argument("label")
    delete.add_argument("--yes", action="store_true")
    return result


def main(argv=None):
    args = parser().parse_args(argv)
    try:
        if args.command == "delete" and not args.yes:
            raise VaultError("Deletion requires explicit --yes confirmation.")
        if args.command == "show" and args.reveal and not interactive():
            raise VaultError("Revealing a secret requires an interactive terminal.")
        vault = Vault(args.file)
        master = hidden("Master passphrase: ")
        if args.command == "init":
            if master != hidden("Confirm master passphrase: "):
                raise VaultError("Master passphrase confirmation did not match.")
            vault.initialize(master)
            print("Initialized encrypted vault.")
        elif args.command in {"add", "edit", "delete"}:
            username = getattr(args, "username", None)
            password = None
            if args.command == "add" or (
                args.command == "edit" and not args.keep_password
            ):
                password = hidden("Entry password: ")
            vault.change(master, args.command, args.label, username, password)
            print(
                {
                    "add": "Added entry.",
                    "edit": "Updated entry.",
                    "delete": "Deleted entry.",
                }[args.command]
            )
        else:
            entries = vault.load(master)["entries"]
            if args.command == "list":
                print("Entries: " + str(len(entries)))
                for label in sorted(entries):
                    print(label)
            else:
                if args.label not in entries:
                    raise VaultError("Entry not found.")
                entry = entries[args.label]
                print("Label: " + args.label)
                print("Username: " + entry["username"])
                print(
                    "Password: "
                    + (entry["password"] if args.reveal else "[hidden; use --reveal]")
                )
    except VaultError as error:
        print("vault: " + str(error), file=sys.stderr)
        return 1
    except OSError:
        print("vault: Unable to safely access the vault file.", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        print("vault: Cancelled.", file=sys.stderr)
        return 1
    return 0
