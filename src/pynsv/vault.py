"""The vault: logins in one encrypted file, for a pyNSV that runs without anybody to type them.

The file is of no use without its key, which is a file of its own and belongs somewhere else:
a copy of one, in a backup say, is then not a copy of both. Whoever can read both, or run
programs as the user pyNSV runs as, can get at the logins. Nothing that has to log in by itself
can prevent that, so give pyNSV a read-only account.

It is one JSON file. ``data`` is everything in it, names included, under AES-256-GCM, which also
notices any change that was made without the key.
"""
from __future__ import annotations

import base64
import binascii
import contextlib
import getpass
import json
import os
import re
import secrets
import stat
import sys
import tempfile
from collections.abc import Mapping
from pathlib import Path
from typing import TYPE_CHECKING, Any

from .logins import KEY_FILE, VAULT, LoginError

if TYPE_CHECKING:
    import argparse

FORMAT = 1
_ABOUT = f"pynsv vault {FORMAT}".encode()       # part of what the encryption vouches for
USUAL = ("PYNSV_USERNAME", "PYNSV_PASSWORD")


class VaultError(LoginError):
    pass


def _cipher(key: bytes) -> Any:
    try:
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    except ModuleNotFoundError as exc:
        if (exc.name or "").partition(".")[0] != "cryptography":
            raise
        raise VaultError('the vault needs one more package: pip install "pynsv[vault]"') from exc
    return AESGCM(key)


class Vault:
    def __init__(self, path: Path, key_file: Path) -> None:
        self.path, self.key_file = path, key_file

    @classmethod
    def from_environment(cls) -> Vault:
        given = {name: os.environ.get(name) for name in (VAULT, KEY_FILE)}
        if missing := [name for name, value in given.items() if not value]:
            raise VaultError(f"set {' and '.join(missing)}: a vault is a file and its key. "
                             "pynsv vault create makes both")
        return cls(Path(given[VAULT] or "").expanduser(), Path(given[KEY_FILE] or "").expanduser())

    @classmethod
    def create(cls, path: Path, key_file: Path) -> Vault:
        """An empty vault and its key. Neither may be there yet."""
        path, key_file = path.expanduser(), key_file.expanduser()
        if path.resolve().parent == key_file.resolve().parent:
            raise VaultError("keep the key in another folder than the vault. Otherwise a copy of "
                             "that folder is all it takes to read the logins")
        if path.exists():
            raise VaultError(f"there is something at {path} already")
        made = cls(path, key_file)
        key = _new_key(key_file)
        try:
            made._write({}, key, None)
        except BaseException:
            key_file.unlink()
            raise
        return made

    def names(self) -> list[str]:
        return sorted(self._read()[0])

    def get(self, name: str) -> str | None:
        return self._read()[0].get(name)

    def set(self, given: Mapping[str, str]) -> None:
        for name, value in given.items():
            check_name(name)
            if not value or not value.isprintable():
                raise VaultError(f"{name}: a login can't be empty or have a line break or another "
                                 "control character in it")
        held, before = self._read()
        self._write({**held, **given}, self._key(), before)

    def remove(self, names: list[str]) -> None:
        held, before = self._read()
        if unknown := [name for name in names if name not in held]:
            raise VaultError(f"not in the vault: {', '.join(unknown)}")
        self._write({name: value for name, value in held.items() if name not in names},
                    self._key(), before)

    def rekey(self, key_file: Path) -> None:
        """Encrypt everything anew with a new key. The old key file stays: older backups of the
        vault need it."""
        key_file = key_file.expanduser()
        if self.path.resolve().parent == key_file.resolve().parent:
            raise VaultError("keep the key in another folder than the vault")
        held, before = self._read()
        key = _new_key(key_file)        # there before anything needs it
        try:
            self._write(held, key, before)
        except BaseException:
            key_file.unlink()
            raise
        self.key_file = key_file

    # The two files

    def _key(self) -> bytes:
        try:
            if os.name == "posix" and self.key_file.stat().st_mode & stat.S_IRWXO:
                raise VaultError(f"everybody on this machine can get at the key {self.key_file}. "
                                 f"Change that with: chmod 600 '{self.key_file}'")
            key = base64.b64decode(self.key_file.read_bytes().strip(), validate=True)
        except OSError as exc:
            raise VaultError(f"can't read the key {self.key_file}: {exc.strerror}") from exc
        except binascii.Error:
            key = b""
        if len(key) != 32:
            raise VaultError(f"{self.key_file} isn't the key of a vault")
        return key

    def _read(self) -> tuple[dict[str, str], bytes]:
        """What is in the vault, and the file as it was."""
        try:
            raw = self.path.read_bytes()
        except OSError as exc:
            raise VaultError(f"can't read the vault {self.path}: {exc.strerror}") from exc
        try:
            outer = json.loads(raw)
            version = outer["pynsv_vault"]
            nonce, data = (base64.b64decode(outer[part], validate=True)
                           for part in ("nonce", "data"))
        except (ValueError, KeyError, TypeError) as exc:
            raise VaultError(f"{self.path} isn't a vault, or it is damaged") from exc
        if version != FORMAT:
            raise VaultError(f"{self.path} was made by a newer pyNSV")
        cipher = _cipher(self._key())
        from cryptography.exceptions import InvalidTag
        try:
            return json.loads(cipher.decrypt(nonce, data, _ABOUT)), raw
        except (InvalidTag, ValueError):
            # Without what was raised: nothing in it helps, and it is about what is secret
            raise VaultError(f"the key {self.key_file} doesn't open {self.path}: it is that of "
                             "another vault, or somebody changed the file") from None

    def _write(self, held: Mapping[str, str], key: bytes, before: bytes | None) -> None:
        """Put the new file in the place of the old one in one step. ``before`` is what the
        change was made to: if that is no longer there, somebody else was quicker."""
        nonce = secrets.token_bytes(12)
        data = _cipher(key).encrypt(nonce, json.dumps(dict(held)).encode(), _ABOUT)
        text = json.dumps({"pynsv_vault": FORMAT, "nonce": base64.b64encode(nonce).decode(),
                           "data": base64.b64encode(data).decode()}, indent=2) + "\n"
        try:
            number, name = tempfile.mkstemp(dir=self.path.resolve().parent, prefix=".pynsv-vault-")
            try:
                with os.fdopen(number, "w", encoding="utf-8") as file:
                    file.write(text)
                    file.flush()
                    os.fsync(file.fileno())
                if before is not None:
                    if self.path.read_bytes() != before:
                        raise VaultError(f"{self.path} was changed at the same time. Nothing was "
                                         "done; try again")
                    _same_owner(self.path, name)
                os.replace(name, self.path.resolve())       # which can be behind a link
            except BaseException:
                with contextlib.suppress(OSError):
                    os.unlink(name)
                raise
        except OSError as exc:
            raise VaultError(f"can't write the vault {self.path}: {exc.strerror}") from exc


def _same_owner(old: Path, new: str) -> None:
    """An administrator's change must not take the file away from the user pyNSV runs as."""
    if os.name != "posix":
        return
    was, now = old.stat(), os.stat(new)
    if (was.st_uid, was.st_gid) != (now.st_uid, now.st_gid):
        os.chown(new, was.st_uid, was.st_gid)
    os.chmod(new, stat.S_IMODE(was.st_mode))


def _new_key(path: Path) -> bytes:
    key = secrets.token_bytes(32)
    try:
        with os.fdopen(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "wb") as file:
            file.write(base64.b64encode(key) + b"\n")
            file.flush()
            os.fsync(file.fileno())
    except FileExistsError:
        raise VaultError(f"there is something at {path} already") from None
    except OSError as exc:
        raise VaultError(f"can't write the key {path}: {exc.strerror}") from exc
    return key


def check_name(name: str) -> None:
    if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", name):
        raise VaultError("name the variable, such as PYNSV_PASSWORD. pyNSV then asks for what "
                         "goes in it")
    if name in (VAULT, KEY_FILE):
        raise VaultError(f"{name} says where the vault is, so it can't be in it")


# The commands

def options(p: argparse.ArgumentParser) -> None:
    sub = p.add_subparsers(dest="what", required=True)
    one = sub.add_parser("create", help="make an empty vault and its key")
    one.add_argument("vault", help="the file to make, such as /var/lib/pynsv/vault.json")
    one.add_argument("key", help="the file for its key, in another folder, such as "
                                 "/etc/pynsv/vault.key")
    one = sub.add_parser("set", help="ask for a login and keep it", description=(
        "Asks for each value, so none of them is on the command line. A value whose name ends in "
        "USERNAME shows while you type; the others don't."))
    one.add_argument("names", nargs="*", default=list(USUAL), metavar="NAME",
                     help=f"the variables to set (default: {' '.join(USUAL)})")
    one.add_argument("--stdin", action="store_true",
                     help="read the value of one variable from standard input")
    sub.add_parser("list", help="the names that are in the vault, without the values")
    one = sub.add_parser("remove", help="take a login out")
    one.add_argument("names", nargs="+", metavar="NAME")
    one = sub.add_parser("rekey", help="encrypt the vault anew with a new key")
    one.add_argument("key", help="the file for the new key")


def run(args: argparse.Namespace) -> int:
    if args.what == "create":
        made = Vault.create(Path(args.vault), Path(args.key))
        print(f"Made an empty vault. pyNSV uses it where these are set:\n"
              f"  {VAULT}={made.path.resolve()}\n  {KEY_FILE}={made.key_file.resolve()}\n"
              "Without the key nobody can read the vault, and that includes you: keep a copy of "
              "it, apart from those of the vault.")
        return 0
    vault = Vault.from_environment()
    if args.what == "set":
        for name in args.names:
            check_name(name)
        vault.names()           # before anybody types a password for nothing
        given = _from_stdin(args.names) if args.stdin else _ask(args.names)
        if all(vault.get(name) == value for name, value in given.items()):
            print(f"In the vault already: {', '.join(given)}")      # for what runs this again
            return 0
        vault.set(given)
        print(f"In the vault: {', '.join(args.names)}")
    elif args.what == "remove":
        vault.remove(args.names)
        print(f"No longer in the vault: {', '.join(args.names)}")
    elif args.what == "rekey":
        vault.rekey(Path(args.key))
        print(f"The vault has a new key. Set {KEY_FILE}={vault.key_file.resolve()}\n"
              "Backups from before still need the old one. If somebody may have had the old key "
              "and the vault, change the passwords themselves too.")
    else:
        for name in vault.names():
            print(name + ("  (not used: the environment has one too)" if os.environ.get(name)
                          else ""))
    return 0


def _from_stdin(names: list[str]) -> dict[str, str]:
    if len(names) != 1:
        raise VaultError("--stdin is for one variable. Name it")
    return {names[0]: sys.stdin.read().removesuffix("\n").removesuffix("\r")}


def _ask(names: list[str]) -> dict[str, str]:
    if not sys.stdin.isatty():
        raise VaultError("there is nobody to ask. With --stdin the value is read from there")
    given = {}
    for name in names:
        if name.upper().endswith("USERNAME"):
            given[name] = input(f"{name}: ")
            continue
        given[name] = getpass.getpass(f"{name} (doesn't show): ")
        if getpass.getpass("Once more: ") != given[name]:
            raise VaultError(f"{name}: those two weren't the same. Nothing was changed")
    return given
