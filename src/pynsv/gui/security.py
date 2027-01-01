"""Who gets to see the pages, and what a browser may do with them.

The pages show how a network is built and can make pyNSV log in to it. With ``pynsv gui`` they
are for one person, on the machine pyNSV runs on. What stands in the way of everyone else:

- A key, made up at every start and part of the address ``pynsv gui`` prints. The browser
  gets it as a cookie that no script can read and no other site can use.
- The name the browser asked for has to be this machine's own, so a site can't point its
  own name at 127.0.0.1 and read along.
- Anything that does something has to come from a page of ours. Other programs on this
  machine serve pages too, and to a cookie their ports are all the same site.
- The pages load nothing from elsewhere and run no script or style written into them, so a
  neighbour that calls itself ``<script>`` stays a name.

On a server they are for the people an identity provider vouches for: ``signon`` finds out who
somebody is, and ``SignOnGuard`` lets nobody through without that. The last two points hold there
as well.
"""
from __future__ import annotations

import asyncio
import hashlib
import ipaddress
import secrets
import threading
import time
from collections.abc import Callable, Mapping
from concurrent.futures import ThreadPoolExecutor
from contextvars import ContextVar
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any, Literal, Protocol
from urllib.parse import quote, urlsplit

from starlette.requests import Request
from starlette.responses import RedirectResponse, Response
from starlette.types import ASGIApp, Message, Receive, Scope, Send

if TYPE_CHECKING:
    from .audit import Audit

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


Role = Literal["viewer", "operator"]


@dataclass(frozen=True)
class Person:
    """Somebody who signed on. ``issuer`` and ``subject`` say who it is; ``name`` is for showing."""

    issuer: str
    subject: str
    name: str
    role: Role = "viewer"


@dataclass
class Desk:
    """What the pages remember for one person between two of them. Nobody else gets to see it."""

    notice: tuple[str, str] | None = None       # its look and its words, shown once
    more: tuple[str, ...] = ()                  # tables to read besides the usual ones
    offers: dict[str, Any] = field(default_factory=dict)    # what was shown and can be sent


desk: ContextVar[Desk] = ContextVar("desk")

# Who asked for the page that is being made. None where there is no sign-on.
person: ContextVar[Person | None] = ContextVar("person", default=None)

# Pages that get something ready to be done. Everything that does something is a form, and a
# viewer can send none, so these are the only ones that need a name.
OPERATORS = ("/login", "/change", "/send")


def may_act() -> bool:
    """Whether who asked may do more than look. Without a sign-on it is the one with the key."""
    who = person.get()
    return who is None or who.role == "operator"


class Guard:
    """Stands before the whole application."""

    def __init__(self, app: ASGIApp) -> None:
        self.app, self.headers = app, HEADERS

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] == "lifespan":
            await self.app(scope, receive, send)
        if scope["type"] != "http":
            return

        async def protected(message: Message) -> None:
            if message["type"] == "http.response.start":
                there = {name.lower() for name, _ in message.get("headers", ())}
                message["headers"] = [*message.get("headers", ()), *(
                    (name.lower().encode(), value.encode()) for name, value in self.headers.items()
                    if name.lower().encode() not in there)]
            await send(message)

        person.set(None)
        answer = await self._answer(Request(scope))
        await (answer or self.app)(scope, receive, protected)

    async def _answer(self, request: Request) -> Response | None:
        """What to say instead of the page. None if the page may be seen: then ``desk`` is set,
        and ``person`` if there is one."""
        raise NotImplementedError


class KeyGuard(Guard):
    """For one person, who has the key."""

    def __init__(self, app: ASGIApp, keys: Keys, host: str, port: int,
                 refuse: Callable[[int, str], Response], welcome: Callable[[], Response]):
        super().__init__(app)
        self.keys, self.desk = keys, Desk()
        self.local = is_local(host)
        self.cookie = f"pynsv-{port}"       # cookies don't look at the port
        self.refuse = refuse
        self.welcome = welcome

    async def _answer(self, request: Request) -> Response | None:
        host = request.headers.get("host", "")
        if self.local and not is_local(_name(host)):
            return self.refuse(421, "This isn't an address of this machine. Open the one that "
                                    "pynsv gui printed.")
        # Not request.url: that is put together with what the browser says is the host.
        if request.scope["path"].startswith(OPEN) and request.method in ("GET", "HEAD"):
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
        desk.set(self.desk)
        return None


@dataclass
class Session:
    person: Person
    started: float
    last: float
    token: str = ""     # what the provider said, to sign out there as well
    desk: Desk = field(default_factory=Desk)


class Sessions:
    """Who is signed on. Only in memory: a restart signs everybody out."""

    LONGEST = 8 * 3600      # seconds from signing on
    IDLE = 3600             # seconds without asking for a page

    def __init__(self, clock: Callable[[], float] = time.monotonic) -> None:
        self._clock = clock
        self._lock = threading.Lock()
        # By a digest of the session's key: what is in memory here opens nothing.
        self._open: dict[bytes, Session] = {}

    def start(self, who: Person, token: str = "") -> str:
        key, now = secrets.token_urlsafe(32), self._clock()
        with self._lock:
            self._open = {one: held for one, held in self._open.items() if self._good(held, now)}
            self._open[_digest(key)] = Session(who, now, now, token)
        return key

    def find(self, key: str) -> Session | None:
        now, digest = self._clock(), _digest(key)
        with self._lock:
            held = self._open.get(digest)
            if held is None:
                return None
            if not self._good(held, now):
                del self._open[digest]
                return None
            held.last = now
            return held

    def end(self, key: str) -> Session | None:
        with self._lock:
            return self._open.pop(_digest(key), None)

    def _good(self, held: Session, now: float) -> bool:
        return now - held.started < self.LONGEST and now - held.last < self.IDLE


class SignsOn(Protocol):
    """What ``signon.Provider`` does."""

    def leave(self, to: str) -> tuple[str, str]: ...
    def arrive(self, given: Mapping[str, str], cookie: str) -> tuple[Person, str, str]: ...
    def goodbye(self, token: str) -> str | None: ...


class _Few:
    """Which refusals to write down. Anybody can be refused as often as they like, and a full disk
    would keep everybody else from doing anything."""

    MOST, WHILE = 30, 60    # so many of one person, or of nobody we know, in so many seconds

    def __init__(self, clock: Callable[[], float] = time.monotonic) -> None:
        self._clock = clock
        self._seen: dict[str, tuple[float, int]] = {}       # since when, and how many

    def left_out(self, of: str) -> int | None:
        """None if this one is too many. Otherwise how many were, before it."""
        now = self._clock()
        since, many = self._seen.get(of, (now, 0))
        over = 0
        if now - since >= self.WHILE:
            since, many, over = now, 0, max(0, many - self.MOST)
        self._seen[of] = since, many + 1
        return over if many < self.MOST else None


class SignOnGuard(Guard):
    """For everybody the identity provider vouches for."""

    WAITING = 100       # people who can be on their way to or from the provider at once

    def __init__(self, app: ASGIApp, provider: SignsOn, address: str,
                 say: Callable[..., Response], sessions: Sessions | None = None,
                 audit: Audit | None = None) -> None:
        """``address`` is where people find the pages, without a slash at the end. ``say`` makes
        a page for somebody who isn't let in: a status, a title, a text, and maybe where to go
        on to."""
        super().__init__(app)
        self.provider, self.say = provider, say
        self.sessions, self.audit = sessions or Sessions(), audit
        # Threads of its own: with a provider that doesn't answer, those of the pages would
        # all end up waiting for it.
        self._threads, self._waiting = ThreadPoolExecutor(4, "pynsv-sign-on"), 0
        self._few = _Few()
        parts = urlsplit(address)
        self.address, self.host = address, parts.netloc
        self.secure = parts.scheme == "https"
        # A browser takes __Host- only over HTTPS and from this very host, so no neighbour under
        # the same domain can slip one in.
        first = "__Host-" if self.secure else ""
        self.cookie, self.leaving = f"{first}pynsv", f"{first}pynsv-sign-in"
        if self.secure and not is_local(parts.hostname or ""):
            # For this name only. On somebody's own machine it would count for every port.
            self.headers = HEADERS | {"Strict-Transport-Security": "max-age=31536000"}

    async def _answer(self, request: Request) -> Response | None:
        if request.headers.get("host", "").lower() != self.host:
            return self.say(421, "Not from here", f"These pages are at {self.address}.")
        path, reading = request.scope["path"], request.method in ("GET", "HEAD")
        if path.startswith(OPEN) and reading:
            return None
        if not reading and request.headers.get("origin") != self.address:
            return self.say(403, "Not from here",
                            "That didn't come from a page of pyNSV, so nothing was done.")
        key = request.cookies.get(self.cookie, "")
        if path == "/sign-out" and request.method == "POST":
            return await self._sign_out(request, key)
        if path == "/signed-out" and request.method == "GET":
            return self.say(200, "You are signed out", "", go=("/sign-in", "Sign in again"))
        if path == "/sign-in" and request.method == "GET":
            return await self._leave(request)
        if path == "/signed-in" and request.method == "GET":
            return await self._arrive(request, key)
        session = self.sessions.find(key)
        if session:
            who = session.person
            if who.role != "operator" and (not reading or path in OPERATORS):
                self._note(request, "page", "refused", who, page=path[:200])
                return self.say(403, "You can only look here", "Nothing was done. For more than "
                                "looking, ask whoever runs pyNSV to make you an operator.",
                                go=("/", "To the dashboard"))
            person.set(who)
            desk.set(session.desk)
            return None
        if reading:
            raw = request.scope.get("raw_path") or path.encode()
            query = request.scope.get("query_string", b"")
            to = (raw + (b"?" + query if query else b"")).decode("latin-1")
            return self.say(401, "Sign in", "Sign in with your organisation's account to see "
                            "these pages.", go=(f"/sign-in?to={quote(to, safe='')}", "Sign in"))
        return self.say(401, "You are signed out", "That was too long ago, so nothing was done.",
                        go=("/sign-in", "Sign in"))

    async def _ask(self, do: Callable[..., Any], *given: Any) -> Any:
        """Something the provider has to be asked for."""
        if self._waiting >= self.WAITING:
            raise ValueError("Too many people are signing in at once. Wait a moment")
        self._waiting += 1
        try:
            return await asyncio.get_running_loop().run_in_executor(self._threads, do, *given)
        finally:
            self._waiting -= 1

    async def _leave(self, request: Request) -> Response:
        try:
            to, taken = await self._ask(self.provider.leave, request.query_params.get("to", "/"))
        except ValueError as exc:
            return self._failed(exc)
        answer = RedirectResponse(to, 303)
        # Lax: the browser has to bring it back when the provider sends it here.
        answer.set_cookie(self.leaving, taken, max_age=600, httponly=True, samesite="lax",
                          secure=self.secure)
        return answer

    async def _arrive(self, request: Request, before: str) -> Response:
        try:
            who, to, token = await self._ask(
                self.provider.arrive, dict(request.query_params),
                request.cookies.get(self.leaving, ""))
        except ValueError as exc:
            self._note(request, "sign-in", "refused", None,
                       why=str(exc.__cause__ or exc)[:300])
            return self._without(self.leaving, self._failed(exc))
        if self.audit:
            try:
                self.audit.write("sign-in", "done", who, _client(request))
            except OSError:
                return self._without(self.leaving, self.say(
                    500, "Nobody was signed in", "pyNSV can't write its audit log. Tell whoever "
                    "runs it."))
        self.sessions.end(before)
        answer = RedirectResponse(to, 303)
        # Lax: a link to a page, in a ticket say, then opens for somebody who is signed on.
        # Looking at a page does nothing, and what does something has to come from here.
        answer.set_cookie(self.cookie, self.sessions.start(who, token), httponly=True,
                          samesite="lax", secure=self.secure)
        return self._without(self.leaving, answer)

    async def _sign_out(self, request: Request, key: str) -> Response:
        """Here, and then at the provider: as long as that one knows somebody, the next person at
        the same browser gets in as them."""
        session = self.sessions.end(key)
        if session:
            self._note(request, "sign-out", "done", session.person)
        try:
            to = await self._ask(self.provider.goodbye, session.token if session else "")
        except ValueError:
            to = None
        if to is None:
            return self._without(self.cookie, self.say(
                200, "You are signed out", "Your identity provider may still know you. On a "
                "computer you share, sign out there too.", go=("/sign-in", "Sign in again")))
        # Not a redirect: after a form, a browser holds those to form-action.
        return self._without(self.cookie, self.say(
            200, "You are signed out of pyNSV", "Next is your identity provider.", refresh=to,
            go=(to, "Sign out there too")))

    def _note(self, request: Request, event: str, outcome: str, who: Person | None,
              **about: Any) -> None:
        if outcome == "refused":
            left_out = self._few.left_out(who.subject if who else "")
            if left_out is None:
                return
            if left_out:
                about["left_out"] = left_out
        if self.audit:
            self.audit.after(event, outcome, who, _client(request), **about)

    def _failed(self, exc: ValueError) -> Response:
        return self.say(403, "Nobody was signed in", f"{exc}.", go=("/sign-in", "Try again"))

    def _without(self, cookie: str, answer: Response) -> Response:
        answer.delete_cookie(cookie, httponly=True, secure=self.secure)
        return answer


def _client(request: Request) -> str:
    return request.client.host if request.client else ""


def _digest(key: str) -> bytes:
    return hashlib.sha256(key.encode()).digest()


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
