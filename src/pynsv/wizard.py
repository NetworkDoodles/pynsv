"""``pynsv setup``: asks for what an integration or a server needs, tries it, and writes it down.

Nothing is written before it has been tried, and no secret goes in a file other than the vault.
The files are the ones a person would write, so they can be changed by hand later.
"""
from __future__ import annotations

import argparse
import getpass
import os
import sys
import tempfile
from collections.abc import Callable
from pathlib import Path
from typing import Any, TypeVar

import yaml
from pydantic import ValidationError

from . import logins, sources
from .inventory import InventoryError, load_testbed, named_sources

T = TypeVar("T")

# What each product takes to log in. The others take a token, under PRODUCT_TOKEN.
_PASSWORDS = ("servicenow", "solarwinds")
_EXAMPLES = {
    "netbox": ("https://netbox.example.com", "site=hq status=active"),
    "nautobot": ("https://nautobot.example.com", "location=hq status=Active"),
    "servicenow": ("https://example.service-now.com", "location.name=HQ"),
    "solarwinds": ("https://solarwinds.example.com", "Vendor=Cisco"),
    "suzieq": ("https://suzieq.example.com", "namespace=hq"),
    "infrahub": ("https://infrahub.example.com", "site__name__value=hq"),
}


class SetupError(ValueError):
    pass


def options(p: argparse.ArgumentParser) -> None:
    sub = p.add_subparsers(dest="what", required=True)
    one = sub.add_parser("integration", help="take devices from NetBox, ServiceNow and so on",
                         description="Asks for the address and the login, looks whether that gives "
                                     "devices, and then adds it to the testbed.")
    one.add_argument("product", nargs="?", choices=sorted(sources.NAMES), metavar="PRODUCT",
                     help=", ".join(sorted(sources.NAMES)))
    one.add_argument("--testbed", default="testbed.yaml", metavar="FILE",
                     help="the file to add it to (default: testbed.yaml)")
    one = sub.add_parser("server", help="the settings of pynsv serve and its vault",
                         description="Asks for the address, the certificate and the sign-on, makes "
                                     "the vault, and says what is still missing.")
    one.add_argument("settings", help="the file to write, such as /etc/pynsv/server.yaml")


def run(args: argparse.Namespace) -> int:
    if not sys.stdin.isatty():
        raise SetupError("there is nobody to ask. Write the files yourself, or use the Ansible "
                         "role: https://pynsv.readthedocs.io/en/latest/ansible/")
    try:
        if args.what == "integration":
            return integration(Path(args.testbed).expanduser(), args.product)
        return server(Path(args.settings).expanduser())
    except (EOFError, KeyboardInterrupt):
        print("\nStopped. What wasn't finished isn't written.", file=sys.stderr)
        return 2


# Asking

def _ask(what: str, usual: str = "", needed: bool = True) -> str:
    while True:
        said = input(f"{what}{f' [{usual}]' if usual else ''}: ").strip() or usual
        if said or not needed:
            return said
        print("  This can't be empty.")


def _ask_right(what: str, usual: str, right: Callable[[str], T], needed: bool = True) -> T:
    """Ask again until ``right`` takes the answer."""
    while True:
        said = _ask(what, usual, needed)
        try:
            return right(said)
        except ValidationError as exc:
            print("  " + _said(exc))
        except ValueError as exc:
            print(f"  {exc}")


def _yes(what: str, usual: bool = True) -> bool:
    said = input(f"{what} [{'Y/n' if usual else 'y/N'}]: ").strip().lower()
    return usual if not said else said in ("y", "yes")


def _hidden(what: str) -> str:
    """A password or a token. It doesn't show."""
    while True:
        said = getpass.getpass(f"{what} (doesn't show): ")
        if said:
            return said
        print("  This can't be empty.")


def _said(exc: ValidationError) -> str:
    """Without what was given: somebody may have put a secret there."""
    return "; ".join(one["msg"].removeprefix("Value error, ") for one in exc.errors())


# An integration

def integration(testbed: Path, product: str | None = None) -> int:
    if testbed.suffix.lower() == ".csv":
        raise SetupError(f"{testbed} is a CSV file, and those only have devices. Give a YAML file "
                         "with --testbed")
    there = named_sources(testbed) if testbed.is_file() else {}
    left = [one for one in sorted(sources.NAMES) if one not in there]
    if product is None:
        if not left:
            raise SetupError(f"{testbed} has all of them already")
        product = _ask_right("Which one? " + ", ".join(left), "", lambda said: _one_of(said, left))
    if product in there:
        raise SetupError(f"{testbed} has {sources.NAMES[product]} already. Change it there")
    name = sources.NAMES[product]
    address, filters = _EXAMPLES[product]
    kind = sources.KINDS[product]
    while True:
        print(f"\nThe address of {name}, such as {address}")
        said: dict[str, Any] = {"url": _ask_right("Address", "",
                                                  lambda url: kind(url=url).url)}
        if said["url"].startswith("https:") and (
                ca := _ask("A CA file, if its certificate is from a CA of your own",
                           needed=False)):
            said["ca_file"] = str(Path(ca).expanduser().resolve())
        said |= _which(product, kind, said, filters)
        given = _login(product, name)
        found = _try(product, said, testbed.parent, given)
        if found is not None:
            break
        if not _yes("Try again?"):
            print("Nothing was written.")
            return 1
    devices, left_out = found
    if product == "servicenow" and "table" not in said:
        print(f"\n{name} is used for results only, so the login hasn't been tried.")
    else:
        print(f"\n{name} gives {len(devices)} device(s), and {len(left_out)} that pyNSV can't use.")
    for one, body in sorted(devices.items())[:10]:
        print(f"  {one}  {body.get('platform', '')}  {body.get('host', '')}")
    if len(devices) > 10:
        print(f"  and {len(devices) - 10} more")
    for one, why in sorted(left_out.items())[:5]:
        print(f"  left out: {one}: {why}")
    lines = yaml.safe_dump({product: said}, sort_keys=False, allow_unicode=True)
    print(f"\nThis goes in {testbed}:\n\n{lines}")
    if not _yes("Add it?"):
        print("Nothing was written.")
        return 1
    _add(testbed, product, lines)
    print(f"Added to {testbed}.")
    try:
        with _for_now(given):
            load_testbed(testbed)
    except InventoryError as exc:       # such as a device that another source has too
        print(f"But the testbed as a whole doesn't work: {exc}")
    _keep(given)
    print(f"\nLook at the list with: pynsv devices --testbed {testbed}\n"
          "pyNSV will log in to every device on it.")
    return 0


def _one_of(said: str, left: list[str]) -> str:
    wanted = said.lower().replace(" ", "")
    if wanted not in left:
        raise ValueError(f"Write one of these: {', '.join(left)}")
    return wanted


def _which(product: str, kind: type[sources.Source], said: dict[str, Any],
           example: str) -> dict[str, Any]:
    """Which devices to take. ServiceNow needs a table for that, and none to only get results."""
    chosen: dict[str, Any] = {}
    if product == "servicenow":
        table = _ask_right(
            "The table with your devices, such as cmdb_ci_netgear. Empty to only send results",
            "", lambda one: one if kind.model_validate({**said, "table": one}) else "", False)
        if not table:
            return {}
        chosen["table"] = table
    print(f"Which devices? Filters such as {example}. Empty for all of them")
    if wanted := _ask_filters(kind, {**said, **chosen}):
        chosen["filters"] = wanted
    return chosen


def _ask_filters(kind: type[sources.Source], said: dict[str, Any]) -> dict[str, Any]:
    while True:
        answer = _ask("Filters", needed=False)
        try:
            wanted = _filters(answer)
            kind(**said, filters=wanted)
            return wanted
        except ValidationError as exc:
            print("  " + _said(exc))
        except ValueError as exc:
            print(f"  {exc}")


def _filters(said: str) -> dict[str, Any]:
    found: dict[str, Any] = {}
    for part in said.split():
        name, equals, value = part.partition("=")
        if not name or not equals or not value:
            raise ValueError("Write them as name=value, with a space in between")
        values = [*found.get(name, []), *value.split(",")]
        found[name] = values
    return {name: value[0] if len(value) == 1 else value for name, value in found.items()}


def _login(product: str, name: str) -> dict[str, str]:
    """What isn't known yet of the login, by the names of its variables."""
    upper = product.upper()
    if product in _PASSWORDS:
        names = [f"{upper}_USERNAME", f"{upper}_PASSWORD"]
        if product == "servicenow" and logins.get("SERVICENOW_TOKEN"):
            names = ["SERVICENOW_TOKEN"]
    else:
        names = [f"{upper}_TOKEN"]
    known = [one for one in names if logins.get(one)]
    if len(known) == len(names) and _yes(f"{' and '.join(names)} is known already. Use it?"):
        return {}
    print(f"A login for {name} that can only read is enough.")
    return {one: _ask("User name") if one.endswith("_USERNAME")
            else _hidden("Password" if one.endswith("_PASSWORD") else "Token") for one in names}


class _for_now:  # noqa: N801 - reads as what it does
    """Logins in the environment, for as long as it takes to try them."""

    def __init__(self, given: dict[str, str]) -> None:
        self.given = given

    def __enter__(self) -> None:
        self.before = {name: os.environ.get(name) for name in self.given}
        os.environ.update(self.given)

    def __exit__(self, *_: object) -> None:
        for name, value in self.before.items():
            if value is None:
                os.environ.pop(name, None)
            else:
                os.environ[name] = value


def _try(product: str, said: dict[str, Any], base: Path, given: dict[str, str]
         ) -> sources.Found | None:
    print("\nAsking it ...")
    try:
        with _for_now(given):
            sources.forget()
            return sources.devices(product, sources.KINDS[product](**said), base)
    except sources.SourceError as exc:
        print(f"That didn't work: {exc}")
        return None


def _add(testbed: Path, product: str, lines: str) -> None:
    """At the end of the testbed, if it then still says what it said before."""
    old = testbed.read_text(encoding="utf-8") if testbed.is_file() else ""
    before = (yaml.safe_load(old) or {}) if old.strip() else {}
    text = f"{old.rstrip(chr(10))}\n\n{lines}" if old.strip() else lines
    try:
        after = yaml.safe_load(text)
    except yaml.YAMLError:
        after = None
    if not isinstance(after, dict) or after.pop(product, None) is None or after != before:
        raise SetupError(f"{testbed} is laid out in a way that nothing can be added to it from "
                         f"here. Add this to it yourself:\n{lines}")
    _write(testbed, text, named_sources)


def _write(path: Path, text: str, right: Callable[[Path], object]) -> None:
    """Replace a file in one go, once ``right`` can read the new one."""
    path.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=path.parent, prefix=".pynsv-") as room:
        new = Path(room) / path.name
        new.write_text(text, encoding="utf-8")
        new.chmod(path.stat().st_mode & 0o777 if path.exists() else 0o600)
        try:
            right(new)
        except ValueError as exc:
            raise SetupError(f"That can't be written: {str(exc).replace(str(new), str(path))}"
                             ) from None
        new.replace(path)


def _keep(given: dict[str, str]) -> None:
    """In the vault if there is one. Otherwise it is up to the person."""
    if not given:
        return
    if os.environ.get(logins.VAULT):
        from .vault import Vault
        Vault.from_environment().set(given)
        print(f"In the vault: {', '.join(given)}")
    else:
        print(f"The login isn't kept. Set {' and '.join(given)} before you use pyNSV, or keep it "
              "in a vault: https://pynsv.readthedocs.io/en/latest/vault/")


# A server

def server(path: Path) -> int:
    try:
        import cryptography  # noqa: F401 - for the vault

        from .gui import settings as rules
        from .gui.serve import run as serve
    except ModuleNotFoundError as exc:
        raise SetupError('a server needs more than pyNSV itself: pip install "pynsv[server]"'
                         ) from exc
    from .vault import Vault
    old = _old(path)
    base = path.resolve().parent
    sign: dict[str, Any] = old.get("sign_on") or {}

    def fits(name: str) -> Callable[[str], str]:
        """Whether the settings would take an answer as ``name``."""
        def right(said: str) -> str:
            sign_on = {"issuer": "https://sso.example.com", "client_id": "x", "viewers": ["x"]}
            whole = {"folder": "f", "vault": "v", "vault_key": "k", "known_hosts": "h",
                     "address": "https://pynsv.example.com", "sign_on": sign_on}
            (sign_on if name in sign_on else whole)[name] = said
            try:
                rules.Settings.model_validate(whole)
            except ValidationError as exc:
                raise ValueError(_said(exc)) from None
            return said
        return right

    print("The address people will open, such as https://pynsv.example.com. Its name has to lead "
          "to this\nserver, and be for pyNSV alone.")
    address = _ask_right("Address", _real(old.get("address")), fits("address")).rstrip("/")
    new: dict[str, Any] = {"address": address}
    print("\nFor HTTPS: the certificate and its key, both in PEM. Leave it empty only if a web "
          "server on\nthis machine does the HTTPS.")
    certificate = _ask("Certificate", str(old.get("certificate") or ""), needed=False)
    if certificate:
        new |= {"listen": old.get("listen") or "0.0.0.0", "port": int(
            _ask_right("Port", str(old.get("port") or 443), fits("port"))),
            "certificate": certificate,
            "certificate_key": _ask("Its key", str(old.get("certificate_key") or ""))}
    else:
        new |= {"listen": "127.0.0.1", "port": int(
            _ask_right("Port", str(old.get("port") or 8443), fits("port")))}
    print(f"\nAt your identity provider, pyNSV needs a client with a secret and these two "
          f"addresses:\n  {address}/signed-in\n  {address}/signed-out\n"
          "Its guide: https://pynsv.readthedocs.io/en/latest/advanced-install/#single-sign-on\n")
    issuer = _ask_right("The provider's issuer, such as https://sso.example.com/realms/example",
                        _real(sign.get("issuer")), fits("issuer"))
    client = _ask("The client's ID", str(sign.get("client_id") or "pynsv"))
    print("Groups, as the provider writes them, with a comma in between.")
    while True:
        viewers = _names(_ask("Groups that may look", _real(", ".join(sign.get("viewers") or [])),
                              needed=False))
        operators = _names(_ask("Groups that may take snapshots too",
                                _real(", ".join(sign.get("operators") or [])), needed=False))
        if viewers or operators:
            break
        print("  Name at least one group. Otherwise nobody gets in.")
    new["sign_on"] = {**sign, "issuer": issuer, "client_id": client,
                      "viewers": viewers, "operators": operators}
    for name, usual in (("folder", "network"), ("known_hosts", "known_hosts"),
                        ("vault", "data/vault.json"), ("vault_key", "vault.key")):
        new[name] = old.get(name) or usual
    new |= {name: value for name, value in old.items() if name not in new
            and name not in ("certificate", "certificate_key")}
    text = ("# The settings of pynsv serve: https://pynsv.readthedocs.io/en/latest/server/\n"
            + yaml.safe_dump(new, sort_keys=False, allow_unicode=True))
    print(f"\nThis goes in {path}:\n\n{text}")
    if not _yes(f"Write it{' in place of what is there' if path.exists() else ''}?"):
        print("Nothing was written.")
        return 1
    _write(path, text, rules.load)
    settings = rules.load(path)

    def at(name: str) -> Path:
        return base / Path(name).expanduser()

    at(settings.folder).mkdir(parents=True, exist_ok=True)
    os.environ[logins.VAULT] = str(at(settings.vault))
    os.environ[logins.KEY_FILE] = str(at(settings.vault_key))
    if at(settings.vault).exists() or at(settings.vault_key).exists():
        vault = Vault.from_environment()
    else:
        at(settings.vault).parent.mkdir(parents=True, exist_ok=True)
        vault = Vault.create(at(settings.vault), at(settings.vault_key))
        print(f"\nMade a vault. Keep a copy of {at(settings.vault_key)} in another place than "
              "your backups:\nwithout it nobody can read the vault.")
    held = vault.names()
    secret = settings.sign_on.client_secret_env
    if secret not in held or _yes("The client's secret is in the vault already. Change it?", False):
        vault.set({secret: _hidden("The client's secret")})
    if "PYNSV_PASSWORD" not in held or _yes("The devices' login is in the vault already. Change "
                                            "it?", False):
        print("The login pyNSV reads your devices with. One that can only read is enough.")
        vault.set({"PYNSV_USERNAME": _ask("User name"), "PYNSV_PASSWORD": _hidden("Password")})

    print("\nLooking whether everything is there, and asking the identity provider ...")
    try:
        serve(path, only_check=True)
    except ValueError as exc:
        print(exc)
        print("\nPut that right, and look again with: pynsv serve "
              f"{path} --check")
        return 1
    return 0


def _old(path: Path) -> dict[str, Any]:
    if not path.exists():
        return {}
    try:
        said = yaml.safe_load(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, yaml.YAMLError) as exc:
        raise SetupError(f"can't read {path}. Move it away to start anew") from exc
    if not isinstance(said, dict):
        raise SetupError(f"{path} isn't a settings file. Move it away to start anew")
    return said


def _real(said: object) -> str:
    """What is in the file, unless it is still the example."""
    text = str(said or "")
    made_up = ("example.com" in text, text in ("network-readers", "network-operators"))
    return "" if any(made_up) else text


def _names(said: str) -> list[str]:
    return [one.strip() for one in said.split(",") if one.strip()]
