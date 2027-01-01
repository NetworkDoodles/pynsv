"""The settings file of ``pynsv serve``, and everything that has to be right before it starts."""
from __future__ import annotations

import os
import ssl
import stat
from collections.abc import Callable
from pathlib import Path
from urllib.parse import urlsplit

import yaml
from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator, model_validator

from .. import logins
from ..inventory import InventoryError
from ..vault import Vault
from .folder import Folder
from .security import is_local
from .signon import SignOn, web_address


class Settings(BaseModel):
    """Every path in it is taken from the folder the file is in."""

    model_config = ConfigDict(extra="forbid")

    address: str                # where people find it: https://pynsv.example.com
    folder: str                 # the testbed, the checks and the snapshots
    sign_on: SignOn
    vault: str
    vault_key: str
    known_hosts: str            # the SSH keys of the devices. A device with another one is not read
    listen: str = "127.0.0.1"
    port: int = Field(8443, ge=1, le=65535)
    # Without them something in front of pyNSV has to do the HTTPS, on the same machine.
    certificate: str = ""
    certificate_key: str = ""
    audit_log: str = ""         # a file. Without one it goes to standard output
    workers: int = Field(10, ge=1, le=100)

    @field_validator("address")
    @classmethod
    def _secure(cls, value: str) -> str:
        """The way a browser writes it, since that is what gets compared."""
        value = web_address(value.strip(), "the address").rstrip("/")
        parts = urlsplit(value)
        if parts.scheme != "https":
            raise ValueError("the address has to start with https://")
        if parts.path:
            raise ValueError("the address can't have a path: pyNSV needs a name of its own")
        return f"https://{parts.netloc.lower().removesuffix(':443')}"

    @field_validator("folder", "vault", "vault_key", "known_hosts")
    @classmethod
    def _there(cls, value: str) -> str:
        if not value.strip():
            raise ValueError("this can't be empty")
        return value

    @model_validator(mode="after")
    def _encrypted(self) -> Settings:
        if bool(self.certificate) != bool(self.certificate_key):
            raise ValueError("certificate and certificate_key go together")
        if not self.certificate and not is_local(self.listen):
            raise ValueError(f"without a certificate, what people send to {self.listen} isn't "
                             "encrypted. Name one, or listen on 127.0.0.1 behind something on "
                             "this machine that does the HTTPS")
        return self


def load(path: Path) -> Settings:
    try:
        said = yaml.safe_load(path.expanduser().read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError) as exc:
        raise ValueError(f"can't read the settings {path}: "
                         f"{getattr(exc, 'strerror', None) or 'this is no text'}") from exc
    except yaml.YAMLError as exc:
        raise ValueError(f"{path} isn't YAML: {' '.join(str(exc).split())}") from exc
    if not isinstance(said, dict):
        raise ValueError(f"{path} has no settings in it, such as address: https://...")
    try:
        return Settings.model_validate(said)
    except ValidationError as exc:
        # Without what was given: somebody may have put a secret where its name belongs.
        raise ValueError(f"{path}:\n" + "\n".join(
            "  - " + ": ".join(part for part in (".".join(map(str, one["loc"])),
                                                one["msg"].removeprefix("Value error, ")) if part)
            for one in exc.errors())) from None


def missing(settings: Settings, at: Callable[[str], Path]) -> list[str]:
    """What keeps the server from starting, all of it at once."""
    wrong = []
    folder = at(settings.folder)
    if not folder.is_dir():
        wrong.append(f"folder: there is no folder {folder}")
    elif not os.access(folder, os.W_OK):
        wrong.append(f"folder: pyNSV can't write to {folder}, where the snapshots go")
    try:
        Vault(at(settings.vault), at(settings.vault_key)).names()
        name = settings.sign_on.client_secret_env
        if not logins.get(name):
            wrong.append(f"sign_on: {name} isn't in the vault. Put it there with: pynsv vault set "
                         f"{name}")
    except logins.LoginError as exc:
        wrong.append(f"vault: {exc}")
    if not at(settings.known_hosts).is_file():
        wrong.append(f"known_hosts: there is no file {at(settings.known_hosts)} with the devices' "
                     "SSH keys. pynsv learn --known-hosts FILE collects them")
    if settings.certificate:
        wrong += _certificate(at(settings.certificate), at(settings.certificate_key))
    if settings.audit_log:
        try:
            os.close(os.open(at(settings.audit_log), os.O_WRONLY | os.O_APPEND | os.O_CREAT,
                             0o600))
        except OSError as exc:
            wrong.append(f"audit_log: can't write {at(settings.audit_log)}: {exc.strerror}")
    return wrong


def _certificate(certificate: Path, key: Path) -> list[str]:
    try:
        if os.name == "posix" and key.stat().st_mode & stat.S_IRWXO:
            return [f"certificate_key: everybody on this machine can get at {key}. Change that "
                    f"with: chmod 600 '{key}'"]
        # With a password to try, OpenSSL doesn't ask for one in a terminal nobody looks at.
        ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER).load_cert_chain(certificate, key, lambda: "")
    except ssl.SSLError:
        return [f"certificate: {certificate} and {key} aren't a certificate and its key, both in "
                "PEM and the key without a password"]
    except OSError as exc:
        return [f"certificate: can't read {exc.filename or certificate}: {exc.strerror}"]
    return []


def without_login(folder: Folder) -> list[str]:
    """The variables that devices need and that have no value. Those can come later."""
    try:
        devices = folder.devices().devices.values()
    except InventoryError:          # the page about the devices says what is wrong
        return []
    names = dict.fromkeys(name for one in devices for name in (one.username_env, one.password_env))
    return [name for name in names if not logins.get(name)]
