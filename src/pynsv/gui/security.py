"""Who gets to see the pages, and what a browser may do with them.

The pages show how a network is built and can make pyNSV log in to it. They are for one
person, on the machine pyNSV runs on. What stands in the way of everyone else:

- A key, made up at every start and part of the address ``pynsv gui`` prints. The browser
  gets it as a cookie that no script can read and no other site can use.
- The name the browser asked for has to be this machine's own, so a site can't point its
  own name at 127.0.0.1 and read along.
- Anything that does something has to come from a page of ours. Other programs on this
  machine serve pages too, and to a cookie their ports are all the same site.
- The pages load nothing from elsewhere and run no script or style written into them, so a
  neighbour that calls itself ``<script>`` stays a name.
"""
from __future__ import annotations

import ipaddress
import secrets
from collections.abc import Callable
from urllib.parse import urlsplit

from starlette.requests import Request
from starlette.responses import Response
from starlette.types import ASGIApp, Message, Receive, Scope, Send

OPEN = "/static/"       # the look of the page that says no is no secret

HEADERS = {
    "Content-Security-Policy": (
        "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; "
        "font-src 'self'; connect-src 'self'; form-action 'self'; base-uri 'none'; "
        "frame-ancestors 'none'"),
    "X-Content-Type-Options": "nosniff",
    # Not no-referrer: a browser then leaves out where a form came from.
    "Referrer-Policy": "same-origin",
    "Cross-Origin-Resource-Policy": "same-origin",
    "Cache-Control": "no-store",
}


def is_local(host: str) -> bool:
    """Whether only this machine can reach an address."""
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


class Keys:
    """The key to the pages, and one that works once, to open the browser with.

    A program's arguments can be read by everyone on the machine, and opening a browser
    puts the address there for a moment.
    """

    def __init__(self) -> None:
        self.key = secrets.token_urlsafe(24)
        self._once: set[str] = set()

    def once(self) -> str:
        key = secrets.token_urlsafe(24)
        self._once.add(key)
        return key

    def fits(self, given: str) -> bool:
        return secrets.compare_digest(given.encode(), self.key.encode())

    def opens(self, given: str) -> bool:
        """Whether a key from an address is good. One that works once has then been used."""
        if self.fits(given):
            return True
        for key in list(self._once):
            if secrets.compare_digest(given.encode(), key.encode()):
                self._once.discard(key)
                return True
        return False


class Guard:
    """Stands before the whole application."""

    def __init__(self, app: ASGIApp, keys: Keys, host: str, port: int,
                 refuse: Callable[[int, str], Response], welcome: Callable[[], Response]):
        self.app = app
        self.keys = keys
        self.local = is_local(host)
        self.cookie = f"pynsv-{port}"       # cookies don't look at the port
        self.refuse = refuse
        self.welcome = welcome

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] == "lifespan":
            await self.app(scope, receive, send)
        if scope["type"] != "http":
            return

        async def protected(message: Message) -> None:
            if message["type"] == "http.response.start":
                there = {name.lower() for name, _ in message.get("headers", ())}
                message["headers"] = [*message.get("headers", ()), *(
                    (name.lower().encode(), value.encode()) for name, value in HEADERS.items()
                    if name.lower().encode() not in there)]
            await send(message)

        answer = self._answer(Request(scope))
        await (answer or self.app)(scope, receive, protected)

    def _answer(self, request: Request) -> Response | None:
        """What to say instead of the page. None if the page may be seen."""
        host = request.headers.get("host", "")
        if self.local and not is_local(_name(host)):
            return self.refuse(421, "This isn't an address of this machine. Open the one that "
                                    "pynsv gui printed.")
        if request.url.path.startswith(OPEN) and request.method in ("GET", "HEAD"):
            return None
        given = request.query_params.get("key")
        if given and request.method == "GET" and self.keys.opens(given):
            answer = self.welcome()
            answer.set_cookie(self.cookie, self.keys.key, httponly=True, samesite="strict")
            return answer
        if not self.keys.fits(request.cookies.get(self.cookie, "")):
            return self.refuse(403, "These pages need the key that pynsv gui made up when it "
                                    "started. Open the address it printed.")
        if request.method not in ("GET", "HEAD") and not _from_here(request, host):
            return self.refuse(403, "That didn't come from a page of pyNSV, so nothing was done.")
        return None


def _name(host: str) -> str:
    """The name in a Host header, without the port."""
    try:
        return urlsplit(f"//{host}").hostname or ""
    except ValueError:
        return ""


def _from_here(request: Request, host: str) -> bool:
    """Whether the page that sent a form is one of ours. Every browser says which it was."""
    try:
        return bool(host) and urlsplit(request.headers.get("origin", "")).netloc == host
    except ValueError:
        return False
