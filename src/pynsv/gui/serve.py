"""``pynsv serve``: the pages on a server, for several people.

Needs the ``server`` extra: ``pip install "pynsv[server]"``. What ``pynsv gui`` leaves to the
person in front of it has to be settled here before anybody can connect: HTTPS, who gets in, where
the logins are, which SSH keys the devices have, and where it is written down who did what. If
any of it is missing, this says so and doesn't start.
"""
from __future__ import annotations

import contextlib
import os
import sys
from pathlib import Path

from .. import logins

_NEEDS = ("cryptography", "jinja2", "joserfc", "markupsafe", "starlette", "uvicorn")


def run(path: Path, only_check: bool = False) -> int:
    try:
        import cryptography  # noqa: F401 - the vault says so too, but only when it is opened
        import uvicorn

        from . import _listen, reader
        from . import settings as rules
        from .app import Gui
        from .audit import Audit
        from .folder import Folder
        from .patience import Patient
        from .signon import Provider, SignOnError
    except ModuleNotFoundError as exc:
        if (exc.name or "").partition(".")[0] not in _NEEDS:
            raise
        raise ValueError('a server needs more than pyNSV itself: pip install "pynsv[server]"'
                         ) from exc
    settings = rules.load(path)
    base = path.expanduser().resolve().parent

    def at(name: str) -> Path:
        return base / Path(name).expanduser()

    # The vault says where it is in the environment, so what pyNSV starts finds it as well.
    os.environ[logins.VAULT] = str(at(settings.vault))
    os.environ[logins.KEY_FILE] = str(at(settings.vault_key))
    wrong = rules.missing(settings, at)
    provider = None
    try:
        provider = Provider(settings.sign_on, settings.address, base)
        if only_check:
            provider.describe()
    except SignOnError as exc:
        wrong.append(str(exc))
    except ValueError as exc:
        wrong.append(f"sign_on: {exc}")
    if wrong or provider is None:
        raise ValueError("the server can't start:\n" + "\n".join(f"  - {one}" for one in wrong))
    folder = Folder(at(settings.folder))
    for name in rules.without_login(folder):
        print(f"pynsv: {name} isn't in the vault, and a device needs it", file=sys.stderr)
    if only_check:
        print(f"Everything is there for {settings.address}")
        return 0
    audit = Audit(at(settings.audit_log) if settings.audit_log else None)
    gui = Gui(folder, reader(folder, None, str(at(settings.known_hosts)), settings.workers,
                             add_keys=False),
              sign_on=(provider, settings.address), audit=audit)
    secure = bool(settings.certificate)
    with contextlib.closing(_listen(settings.listen, settings.port)) as listening:
        print(f"pyNSV is at {settings.address} and listens on {settings.listen} port "
              f"{settings.port}", file=sys.stderr, flush=True)
        server = uvicorn.Server(uvicorn.Config(
            # Only errors: a warning for everything that isn't HTTP is a way to fill the disk.
            gui.app, http=Patient, log_level="error", access_log=False,
            server_header=False, ws="none", lifespan="off", timeout_graceful_shutdown=5,
            # Who is asking: only what stands in front of it may say so, and then it is on this
            # machine. Without that, nobody may.
            proxy_headers=not secure, forwarded_allow_ips=["127.0.0.1", "::1"],
            ssl_certfile=str(at(settings.certificate)) if secure else None,
            ssl_keyfile=str(at(settings.certificate_key)) if secure else None))
        with contextlib.suppress(KeyboardInterrupt):
            server.run(sockets=[listening])
    print("pyNSV has stopped", file=sys.stderr)
    return 0

