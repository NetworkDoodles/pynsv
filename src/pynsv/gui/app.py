"""The pages. Every one of them is made here from the files in the folder, so there is no
state to lose: reload, restart or use the commands in between."""
from __future__ import annotations

import ipaddress
import os
import re
import secrets
import threading
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass, field
from datetime import datetime
from importlib.resources import files
from pathlib import Path
from typing import Any
from urllib.parse import parse_qsl, urlencode

import jinja2
from markupsafe import Markup
from starlette.applications import Starlette
from starlette.concurrency import run_in_threadpool
from starlette.exceptions import HTTPException
from starlette.requests import Request
from starlette.responses import HTMLResponse, JSONResponse, RedirectResponse, Response
from starlette.routing import Mount, Route
from starlette.staticfiles import StaticFiles

from .. import __version__, logins, report, servicenow, sources
from .._words import count
from ..checks import CheckError
from ..collectors import PLATFORMS, available
from ..compare import Comparison, tried
from ..firewall import Flow
from ..firewall.as_data import change_data, flow_data, rules_data
from ..inventory import InventoryError, Testbed
from ..models import MODELS, MORE_FEATURES
from ..paths import Network, faults, told, trace
from ..paths import words as path_words
from ..paths.network import show
from ..report import _checks as check_words
from ..report.per_device import per_device
from ..snapshot import Snapshot
from ..sources import Source, SourceError
from . import connect, draw, edit, ideas, words
from .audit import Audit, new_id
from .folder import Folder, Problem, Saved
from .jobs import Job, Jobs, Read
from .security import OPEN, KeyGuard, Keys, SignOnGuard, SignsOn, desk, may_act, person

MAX_BODY = 100_000      # bytes in a form
OFFERS = 8              # reports that were shown and can still be sent
MAX_ROWS = 1000         # in one table. A browser has to be able to open it
HEAVY = 10_000_000      # bytes of snapshots, from where the dashboard doesn't follow every path
DOCS = "https://pynsv.readthedocs.io/en/latest/"
_WRONG = (Problem, InventoryError, CheckError, OSError, ValueError)


@dataclass(frozen=True)
class Same:
    """The same change on one or more devices."""

    said: words.Said
    devices: list[str] = field(default_factory=list)


def _together(found: Comparison) -> list[Same]:
    """What is down first, and one line for what happened to several devices alike."""
    order = {name: number for number, name in enumerate(
        ("failover", "interfaces", "port_channels", "vpn", "bgp", "ospf", "ospfv3", "isis",
         "gateways", "spanning_tree", "vlans", "vxlan", "health", "lldp", "routes", "arp"))}
    same: dict[tuple[str, ...], Same] = {}
    for change in found.changes:
        said = words.said(change)
        key = (change.feature, said.what, said.fields, said.before, said.after, said.result)
        same.setdefault(key, Same(said)).devices.append(change.device)
    return sorted(same.values(), key=lambda one: (
        one.said.rank, order.get(one.said.change.feature, len(order)), -len(one.devices)))


@dataclass(frozen=True)
class _Offer:
    """What somebody has seen, and can now put on a change. Only that is sent."""

    number: str
    source: Source
    said: str
    name: str
    html: str
    back: Mapping[str, str]


@dataclass(frozen=True)
class _Parcel:
    """The same for the results of every device, on their way to a NetBox or a Nautobot."""

    product: str
    source: Source
    entries: list[dict[str, Any]]
    back: Mapping[str, str]


class Gui:
    """``read`` is what takes a snapshot: of the devices, of recordings, or of a made-up
    network."""

    def __init__(self, folder: Folder, read: Read, host: str = "127.0.0.1", port: int = 8765,
                 needs_login: bool = True, demo: bool = False,
                 sign_on: tuple[SignsOn, str] | None = None, audit: Audit | None = None):
        """``sign_on`` is who finds out who somebody is, and the address people know the pages
        by. Without it, they are for whoever has the key.

        With it, pyNSV logs in to the devices for everybody, with logins that none of them may
        have. So nobody can name another machine to log in to: the testbed, the checks and the
        logins are then up to whoever runs pyNSV, and the pages don't change them."""
        self.folder, self.demo, self.needs_login = folder, demo, needs_login
        self.jobs, self.keys = Jobs(folder, read), Keys()
        self._typed: set[str] = set()                   # the variables a login was typed for
        self.served, self.audit = sign_on is not None, audit
        self._writing = threading.Lock()                # the files in the folder, one at a time
        self.pages = jinja2.Environment(
            loader=jinja2.PackageLoader("pynsv.gui"), autoescape=True,
            undefined=jinja2.StrictUndefined, trim_blocks=True, lstrip_blocks=True)
        self.pages.filters |= {"clock": _clock, "count": count, "clean": report.clean,
                               "query": lambda given: urlencode(
                                   {name: value for name, value in given.items() if value})}
        self.pages.globals |= {
            "version": __version__, "docs": DOCS, "features": words.FEATURES,
            "platforms": words.PLATFORMS, "field": words.field, "demo": demo, "may": may_act,
            "edits": lambda: may_act() and not self.served, "served": self.served,
            "wordmark": Markup(files("pynsv.report").joinpath("wordmark.svg").read_text("utf-8"))}
        get, post = ["GET"], ["POST"]
        routes = [
            Route("/", self.dashboard, methods=get),
            Route("/compare", self.compare, methods=get),
            Route("/report", self.report, methods=get),
            Route("/change", self.change, methods=get),
            Route("/checks", self.checks, methods=get),
            Route("/devices", self.devices, methods=get),
            Route("/device", self.device, methods=get),
            Route("/paths", self.paths, methods=get),
            Route("/firewall", self.firewall, methods=get),
            Route("/send", self.send, methods=get),
            Route("/snapshots", self.snapshots, methods=get),
            Route("/integrations", self.integrations, methods=get),
            Route("/integration", self.integration, methods=get),
            Route("/snapshot", self.progress, methods=get),
            Route("/job", self.job, methods=get),
            Route("/snapshot", self._does(self.take, "/snapshots"), methods=post),
            Route("/login", self.login, methods=get),
            Route("/login", self._does(self.log_in, "/login"), methods=post),
            Route("/logout", self._does(self.log_out, "/snapshots"), methods=post),
            Route("/baseline", self._does(self.make_baseline, "/snapshots"), methods=post),
            Route("/devices", self._does(self.add_device, "/devices"), methods=post),
            Route("/checks", self._does(self.add_check, "/checks"), methods=post),
            Route("/integration", self._does(self.add_file, "/integrations"), methods=post),
            Route("/change", self._does(self.put_on_change, "/compare"), methods=post),
            Route("/send", self._does(self.send_results, "/compare"), methods=post),
            Mount("/static", StaticFiles(packages=[("pynsv.gui", "static")])),
        ]
        inner = Starlette(routes=routes, exception_handlers={
            HTTPException: self._not_there, Exception: self._broken,
            **dict.fromkeys(_WRONG, self._wrong)})
        self.app = (SignOnGuard(inner, *sign_on, self._plain, audit=audit) if sign_on else
                    KeyGuard(inner, self.keys, host, port, self._refused, self._welcome))

    @property
    def notice(self) -> tuple[str, str] | None:
        """What to tell whoever asked, on the next page they see."""
        return desk.get().notice

    @notice.setter
    def notice(self, said: tuple[str, str] | None) -> None:
        desk.get().notice = said

    # Putting a page together

    def page(self, file: str, nav: str, title: str, status: int = 200, **given: Any) -> Response:
        notice, self.notice = self.notice, None
        text = self.pages.get_template(f"{file}.html").render(
            nav=nav, title=title, notice=notice, folder=self.folder,
            job=self.jobs.last if self.jobs.running else None, person=person.get(), **given)
        return HTMLResponse(text, status)

    def _plain(self, status: int, title: str, said: str, refresh: str = "",
               go: tuple[str, str] | None = None) -> Response:
        """A page for somebody who isn't let in, or not yet: it says nothing of the network."""
        return HTMLResponse(self.pages.get_template("plain.html").render(
            title=title, said=said, refresh=refresh, go=go), status)

    def _refused(self, status: int, said: str) -> Response:
        return self._plain(status, "Not from here", said)

    def _welcome(self) -> Response:
        # Not a redirect: after a link from another site, the browser wouldn't show the cookie.
        return self._plain(200, "Opening pyNSV", "", refresh="/")

    async def _not_there(self, request: Request, exc: Exception) -> Response:
        status = exc.status_code if isinstance(exc, HTTPException) else 404
        said = "There is no such page" if status == 404 else str(exc)
        if _anybody(request):
            return self._plain(status, said, "")
        return self.page("message", "", said, status, said="", back="/")

    async def _wrong(self, request: Request, exc: Exception) -> Response:
        if _anybody(request):
            return self._plain(400, "That didn't work", "")
        return self.page("message", "", "That didn't work", 400, said=str(exc), back="/")

    async def _broken(self, request: Request, exc: Exception) -> Response:
        if _anybody(request):
            return self._plain(500, "Something went wrong in pyNSV", "")
        return self.page("message", "", "Something went wrong in pyNSV", 500, back="/", said=(
            "The terminal it runs in, or its log, says more. Please report it, with what is "
            "there."))

    def _does(self, do: Callable[[Mapping[str, str]], str], back: str) -> Callable[..., Any]:
        """What a form does. It says where to go next, and that page says what happened."""
        async def answer(request: Request) -> Response:
            body = b""
            async for part in request.stream():
                body += part
                if len(body) > MAX_BODY:
                    raise HTTPException(413, "That is too long")
            form = dict(parse_qsl(body.decode("utf-8", "replace"), keep_blank_values=True))
            try:
                to = await run_in_threadpool(self._recorded, do, request, form)
            except _WRONG as exc:
                self.notice, to = ("red", str(exc)), back
            return RedirectResponse(to, 303)
        return answer

    def _recorded(self, do: Callable[[Mapping[str, str]], str], request: Request,
                  form: Mapping[str, str]) -> str:
        """Do it, and write down who did it and how that went."""
        if self.audit is None:
            return do(form)
        what, who = request.url.path.strip("/"), person.get()
        address = request.client.host if request.client else ""
        about = {"id": new_id(), **self._about(form)}
        self.audit.write(what, "asked", who, address, **about)
        before = self.notice
        try:
            to = do(form)
        except Exception as exc:
            self.audit.after(what, "failed", who, address, **about, why=str(exc)[:300])
            raise
        said = self.notice
        if said and said is not before and said[0] == "red":
            self.audit.after(what, "failed", who, address, **about, why=said[1][:300])
        elif to == "/snapshot":         # goes on after this
            job = self.jobs.last
            if job:
                job.then(lambda: self.audit and self.audit.after(
                    what, "failed" if job.error else "done", who, address, **about,
                    **({"why": job.error[:300]} if job.error else {"saved": job.saved})))
        else:
            self.audit.after(what, "done", who, address, **about)
        return to

    def _about(self, form: Mapping[str, str]) -> dict[str, Any]:
        """What a form is about. Only what is listed here gets written down."""
        offer = desk.get().offers.get(form.get("key", ""))
        if isinstance(offer, _Offer):
            return {"change": offer.number, "to": offer.source.url, **offer.back}
        if isinstance(offer, _Parcel):
            return {"to": offer.source.url, **offer.back}
        return {"snapshot": form["name"][:200]} if "name" in form else {}

    def _only_here(self) -> None:
        if self.served:
            raise Problem("The devices, the checks and the logins are up to whoever runs this "
                          "pyNSV. Ask them to change the files")

    # What the pages are about

    def _pick(self, request: Request) -> tuple[Saved | None, Saved | None]:
        """The two snapshots asked for, or the baseline and the newest."""
        before, after = self.folder.pair()
        if name := request.query_params.get("before"):
            before = self.folder.find(name)
        if name := request.query_params.get("after"):
            after = self.folder.find(name)
        return before, after

    def _checked(self, after: Saved, before: Saved | None) -> tuple[Any, list[str]]:
        """The result of the checks, and what is wrong with the file they are in."""
        base = before if before and self.folder.is_baseline(before) else None
        try:
            return self.folder.check(after, base), []
        except CheckError as exc:
            return None, exc.mistakes

    # The pages

    def dashboard(self, request: Request) -> Response:
        before, after = self._pick(request)
        if after is None or before is None:
            return self.page("start", "dashboard", "Dashboard", before=before, after=after,
                             testbed=self._testbed())
        found = self.folder.compare(before, after)
        checked, mistakes = self._checked(after, before)
        same = _together(found)
        paths = None
        if before.size + after.size < HEAVY:
            paths = self._paths(before, after, most=2)
        now = self.folder.load(after)
        changes = {device: 0 for device in now.devices}
        for change in found.changes:
            changes[change.device] = changes.get(change.device, 0) + 1
        return self.page(
            "dashboard", "dashboard", "Dashboard", before=before, after=after, found=found,
            headline=report.headline(found, checked), sentence=_sentence(same), same=same,
            checked=checked, mistakes=mistakes, paths=paths, now=now, changes=changes,
            lines=check_words.by_check(checked) if checked else [],
            read=[name for name, entry in now.devices.items() if not entry.errors],
            rose=[change for change in found.changes if change.kind == "rose"],
            hosts=self._testbed().devices, links=connect.links(self.folder))

    def compare(self, request: Request) -> Response:
        before, after = self._pick(request)
        if after is None or before is None:
            return self.page("start", "compare", "Compare", before=before, after=after,
                             testbed=self._testbed())
        found = self.folder.compare(before, after)
        asked = {name: request.query_params.get(name, "") for name in (
            "device", "feature", "result")}
        every = [words.said(change) for change in found.changes]
        shown = [one for one in every if asked["device"] in ("", one.change.device)
                 and asked["feature"] in ("", one.change.feature)
                 and asked["result"] in ("", one.result)]
        shown.sort(key=lambda one: one.rank)
        devices: dict[str, list[words.Said]] = {}
        for one in shown[:MAX_ROWS]:
            devices.setdefault(one.change.device, []).append(one)
        return self.page(
            "compare", "compare", "Compare", before=before, after=after, found=found,
            change=self._servicenow() is not None, plugins=self._plugins(),
            asked=asked, shown=len(shown), left=max(0, len(shown) - MAX_ROWS),
            devices=dict(sorted(devices.items())), every=self.folder.snapshots(),
            headline=report.headline(found), ignored=report.ignored(found),
            gaps=[(gap.device, gap.name, report.why(gap, found)) for gap in found.gaps],
            choices={"device": _unique(one.change.device for one in every),
                     "feature": _unique(one.change.feature for one in every),
                     "result": _unique(one.result for one in every)})

    def report(self, request: Request) -> Response:
        before, after = self._pick(request)
        kind = request.query_params.get("format", "html")
        if after is None or before is None or kind not in _FILES:
            raise Problem("There is nothing to report on yet")
        ending, media = _FILES[kind]
        checked, _ = self._checked(after, before)
        text = report.FORMATS[kind](self.folder.compare(before, after), checked)
        name = re.sub(r"[^\w.-]", "-", after.path.stem)
        return Response(text, media_type=media, headers={
            "Content-Disposition": f'attachment; filename="pynsv-{name}.{ending}"'})

    def _servicenow(self) -> Source | None:
        """Where the changes are, if the testbed says so. The made-up network stays out of it."""
        try:
            return None if self.demo else self.folder.sources().get("servicenow")
        except InventoryError:
            return None

    def change(self, request: Request) -> Response:
        """What would be put on a change. Nothing is sent, or asked of ServiceNow, yet."""
        before, after = self._pick(request)
        source = self._servicenow()
        if after is None or before is None:
            raise Problem("There is nothing to put on a change yet")
        if source is None:
            raise Problem("The testbed doesn't name a ServiceNow. The page Integrations says how")
        number, _ = servicenow.ticket(request.query_params.get("number", ""))
        found = self.folder.compare(before, after)
        checked, mistakes = self._checked(after, before)
        missing = ""
        try:
            servicenow.login(source)
        except SourceError as exc:
            missing = str(exc)
        back = {"before": before.name, "after": after.name}
        offer = _Offer(number, source, report.text(found, checked), servicenow.file_name(number),
                       report.html(found, checked), back)
        return self.page("change", "compare", f"Put it on {number}", offer=offer,
                         key=self._offered(offer),
                         note=servicenow.note(offer.said, offer.name), before=before, after=after,
                         mistakes=mistakes, missing=missing)

    def _offered(self, offer: _Offer | _Parcel) -> str:
        """Keep what somebody is looking at, and return the key it can be sent with once."""
        key = secrets.token_urlsafe(16)
        offers = desk.get().offers
        offers[key] = offer
        for old in list(offers)[:-OFFERS]:
            offers.pop(old, None)
        return key

    def put_on_change(self, form: Mapping[str, str]) -> str:
        offer = desk.get().offers.pop(form.get("key", ""), None)
        if not isinstance(offer, _Offer):
            raise Problem("This was sent already, or it is no longer known here. Look at the "
                          "change before you send it again")
        base = self.folder.testbed.parent if self.folder.testbed else self.folder.root
        try:
            servicenow.report(offer.source, base, offer.number, offer.said, offer.name, offer.html)
        except SourceError as exc:
            self.notice = "red", str(exc)
            return f"/change?{urlencode({**offer.back, 'number': offer.number})}"
        self.notice = "green", f"The work note and the report are on {offer.number}"
        return f"/compare?{urlencode(offer.back)}"

    def _plugins(self) -> dict[str, Source]:
        """The NetBox and the Nautobot of the testbed. Their plugin shows results of pyNSV."""
        try:
            named = {} if self.demo else self.folder.sources()
        except InventoryError:
            return {}
        return {product: named[product] for product in _PLUGINS if product in named}

    def send(self, request: Request) -> Response:
        """What would go to a NetBox or a Nautobot. Nothing is sent yet."""
        before, after = self._pick(request)
        product = request.query_params.get("product", "")
        source = self._plugins().get(product)
        if source is None:
            raise Problem("The testbed doesn't name that. The page Integrations says how")
        if after is None or before is None:
            raise Problem("There is nothing to send yet")
        checked, mistakes = self._checked(after, before)
        entries = per_device(self.folder.compare(before, after), checked)
        missing = ""
        try:
            sources.login_headers(product, source)
        except SourceError as exc:
            missing = str(exc)
        parcel = _Parcel(product, source, entries, {"before": before.name, "after": after.name})
        return self.page("send", "compare", f"Send it to {_PLUGINS[product]}", parcel=parcel,
                         called=_PLUGINS[product], key=self._offered(parcel), before=before,
                         after=after, mistakes=mistakes, missing=missing)

    def send_results(self, form: Mapping[str, str]) -> str:
        parcel = desk.get().offers.pop(form.get("key", ""), None)
        if not isinstance(parcel, _Parcel):
            raise Problem("This was sent already, or it is no longer known here. Look at it again "
                          "before you send it")
        base = self.folder.testbed.parent if self.folder.testbed else self.folder.root
        try:
            unknown = sources.send(parcel.product, parcel.source, base, parcel.entries)
        except SourceError as exc:
            self.notice = "red", str(exc)
            return f"/send?{urlencode({**parcel.back, 'product': parcel.product})}"
        sent = f"Sent to {parcel.source.url}: {count(len(parcel.entries) - len(unknown), 'device')}"
        self.notice = ("green", sent) if not unknown else (
            "amber", f"{sent}. It has no single device called {path_words.some(unknown)}")
        return f"/compare?{urlencode(parcel.back)}"

    def checks(self, request: Request) -> Response:
        before, after = self._pick(request)
        after = after or before
        checked, mistakes, ready = None, [], []
        if after:
            checked, mistakes = self._checked(after, before if before is not after else None)
            if not mistakes:
                ready = ideas.ready(self.folder.load(after), self.folder.listed())
        else:
            try:
                self.folder.listed()
            except CheckError as exc:
                mistakes = exc.mistakes
        return self.page(
            "checks", "checks", "Checks", after=after, checked=checked, mistakes=mistakes,
            ready=ready, lines=check_words.by_check(checked) if checked else [],
            headline=report.headline(None, checked) if checked else "",
            files=[self.folder.called(path) for path in self.folder.checks],
            every=self.folder.snapshots())

    def _testbed(self) -> Testbed:
        """The devices, or none if the file has a mistake in it: the page about them says so."""
        try:
            return self.folder.devices()
        except InventoryError:
            return Testbed()

    def devices(self, request: Request) -> Response:
        before, after = self.folder.pair()
        last = after or before
        now = self.folder.load(last) if last else Snapshot()
        mistake = ""
        try:
            testbed = self.folder.devices()
        except InventoryError as exc:
            testbed, mistake = Testbed(), str(exc)
        changes: dict[str, int] = {}
        if before and after:
            for change in self.folder.compare(before, after).changes:
                changes[change.device] = changes.get(change.device, 0) + 1
        return self.page(
            "devices", "devices", "Devices", testbed=testbed, now=now, last=last,
            changes=changes, mistake=mistake, known=PLATFORMS,
            names=_unique([*testbed.devices, *now.devices]),
            source=self.folder.called(self.folder.testbed) if self.folder.testbed else "")

    def device(self, request: Request) -> Response:
        name = request.query_params.get("name", "")
        before, after = self.folder.pair()
        last = after or before
        entry = self.folder.load(last).devices.get(name) if last else None
        host = self._testbed().devices.get(name)
        if entry is None or last is None:
            if host is None:
                raise Problem(f"There is no device '{name}'")
            return self.page("device", "devices", name, name=name, host=host, entry=None,
                             last=last, tabs=[], feature="", table=None, gone=[], ask="")
        held, extra = tried(entry)
        tabs = [feature for feature in MODELS if feature in held | entry.unsupported.keys()]
        tabs += sorted(extra)
        feature = request.query_params.get("feature") or (tabs[0] if tabs else "")
        since: list[words.Said] = []
        if before and after:
            since = [words.said(change) for change in self.folder.compare(before, after).changes
                     if (change.device, change.feature) == (name, feature)]
        ask = request.query_params.get("find", "")
        table = _table(entry.features.get(feature), feature, since, ask) if (
            feature in entry.features and feature in MODELS) else None
        gone = [one for one in since if one.change.kind == "removed" and not one.fields]
        return self.page(
            "device", "devices", name, name=name, host=host, entry=entry, last=last, tabs=tabs,
            feature=feature, table=table, gone=gone, ask=ask)

    def paths(self, request: Request) -> Response:
        asked = {name: request.query_params.get(name, "").strip()
                 for name in ("from", "to", "vrf")}
        before, after = self._pick(request)
        last = after or before
        if last is None:
            return self.page("start", "paths", "Paths", before=None, after=None,
                             testbed=self._testbed())
        known = self.folder.known(last)
        starts = sorted({device for device, _ in known.tables})
        given: dict[str, Any] = {"asked": asked, "last": last, "before": before, "starts": starts,
                                 "vrfs": sorted({vrf for _, vrf in known.tables},
                                                key=lambda vrf: (vrf != "default", vrf)),
                                 "places": _places(self.folder.load(last))}
        if asked["from"] and asked["to"]:
            was = before if before and before is not last else None
            return self.page("path", "paths", "Paths", **given, **self._path(asked, last, was))
        network, every, wrong = faults(known)
        return self.page(
            "paths", "paths", "Paths", **given, every=len(every),
            changed=self._paths(before, last) if before and before is not last else None,
            faults=[(path_words.told(end), told.concerned(some, every, known))
                    for end, some in wrong.items()], unread=known.unread)

    def firewall(self, request: Request) -> Response:
        """What a firewall does with a connection, and what its rules are worth."""
        asked = {name: request.query_params.get(name, "").strip() for name in (
            "config", "from", "to", "service", "interface", "source_port", "with")}
        every = self.folder.firewalls()
        if not every:
            return self.page("firewall", "firewall", "Firewall", every=[], asked=asked)
        asked["config"] = asked["config"] or next(iter(every))
        config = self.folder.firewall(asked["config"])
        given: dict[str, Any] = {"answer": None, "wrong": "", "keep": "", "change": None}
        if asked["from"] and asked["to"] and asked["service"]:
            port = asked["source_port"]
            try:
                if port and not (port.isascii() and port.isdigit() and int(port) < 65536):
                    raise ValueError("The source port is a number up to 65535")
                given["answer"] = found = flow_data(config, Flow(
                    asked["from"], asked["to"], asked["service"], int(port) if port else None,
                    asked["interface"] or None))
            except ValueError as exc:
                given["wrong"] = str(exc)
            else:
                if found["verdict"] in ("allowed", "blocked"):
                    given["keep"] = ideas.flow_check(self._from_checks(every[asked["config"]]), {
                        name: asked[name] for name in (
                            "from", "to", "service", "interface", "source_port")},
                        found["verdict"])
        if asked["with"]:
            given["change"] = change_data(config, self.folder.firewall(asked["with"]))
        return self.page("firewall", "firewall", "Firewall", every=list(every), asked=asked,
                         config=config, rules=rules_data(config), most=MAX_ROWS // 5, **given)

    def _from_checks(self, path: Path) -> str:
        """A file the way a check names it: from the folder the checks are in."""
        there = self.folder.checks
        base = (there[0] if there[0].is_dir() else there[0].parent) if there else self.folder.root
        return Path(os.path.relpath(path.resolve(), base.resolve())).as_posix()

    def _path(self, asked: Mapping[str, str], now: Saved, was: Saved | None) -> dict[str, Any]:
        """One path, and what it was before if that is something else."""
        known = self.folder.known(now)
        start = told.start(known, asked["from"], asked["vrf"] or "default")
        address = told.destination(asked["to"])
        other = self.folder.known(was) if was else None
        found = trace(Network(known, other) if other else Network(known), start, address)
        ends, old, earlier = found.fate.ends, None, None
        outside = any(end.kind in ("out", "vpn") for end in ends)
        state = {True: ("cyan", "Leaves") if outside else ("green", "Arrives"),
                 False: ("red", "Lost"), None: ("amber", "Can't be told")}[told.arrives(ends)]
        moved = False
        if other and start in other.tables:
            earlier = trace(Network(other, known), start, address)
            if earlier.hops == found.hops:
                earlier = None
        if earlier and other:
            # What was inside and now goes out is as lost as if it were dropped.
            moved = bool(told.arrives(ends)) and outside and not any(
                end.kind in ("out", "vpn") for end in earlier.fate.ends) and bool(
                told.arrives(earlier.fate.ends))
            old = _Way(draw.picture(earlier, other, found, "lost"), told.table(earlier, other),
                       told.verdict(earlier.fate.ends), earlier.fate.ways)
        keep = ""
        at = {end.node[0] for end in ends}
        if told.arrives(ends) and len(at) == 1 and not moved:
            keep = ideas.path_check(start[0], start[1], show(address), next(iter(at)),
                                    outside)
        return {"start": path_words.called(start), "address": show(address), "keep": keep,
                "state": ("red", "Used to arrive") if moved else state, "old": old,
                "same": bool(other) and earlier is None,
                "now": _Way(draw.picture(found, known, earlier, "new"),
                            told.table(found, known), told.verdict(ends), found.fate.ways)}

    def _paths(self, before: Saved, after: Saved, most: int = 6) -> dict[str, Any] | None:
        """What became of the paths. None if one of the two has no routes in it."""
        try:
            found = self.folder.paths(before, after)
        except Problem:
            return None
        kinds = []
        for kind, groups in told.ordered(found).items():
            some = []
            for group in groups[:most]:
                was, now = told.example(found, group)
                prefix, nodes = next(iter(group.paths.items()))
                some.append({
                    "what": told.happened(group), "was": told.line(was, "did not have"),
                    "now": told.line(now, "no longer has"),
                    "from": nodes[0][0], "vrf": nodes[0][1], "to": show(now.address),
                    "concerned": told.concerned(group.paths, found.destinations,
                                                found.before.known, found.after.known)})
            kinds.append({"kind": kind, "title": told.TITLES[kind], "groups": some,
                          "size": sum(map(told.size, groups)), "left": len(groups) - len(some),
                          "look": _PATHS.get(kind, "cyan")})
        return {"kinds": kinds, "missing": found.missing, "every": len(found.destinations),
                "changed": sum(one["size"] for one in kinds if one["kind"] != "unknown")}

    def snapshots(self, request: Request) -> Response:
        return self.page("snapshots", "snapshots", "Snapshots", every=self.folder.snapshots(),
                         testbed=self._testbed(),
                         missing=self._missing() if may_act() else {},
                         more=self._offered_tables(), chosen=desk.get().more)

    def _offered_tables(self) -> list[str]:
        """The tables that are only read when asked for, and that one of the devices can have."""
        there = {device.platform for device in self._testbed().devices.values()}
        read = {found.feature for found in available() if found.platform in there}
        return [] if self.demo else [name for name in MORE_FEATURES if name in read]

    def integrations(self, request: Request) -> Response:
        return self.page("integrations", "integrations", "Integrations",
                         links=connect.links(self.folder), there=connect.there(self.folder))

    def integration(self, request: Request) -> Response:
        link = next((one for one in connect.links(self.folder)
                     if one.key == request.query_params.get("key")), None)
        if link is None:
            raise Problem("There is no such integration")
        return Response(link.text, media_type="text/plain", headers={
            "Content-Disposition": f'attachment; filename="{link.file.rpartition("/")[2]}"'})

    # Taking a snapshot

    def _missing(self) -> dict[tuple[str, str], list[str]]:
        """The logins that aren't there yet: the two variables, and the devices they are for."""
        wanted: dict[tuple[str, str], list[str]] = {}
        if self.needs_login:
            for name, device in self._testbed().devices.items():
                names = device.username_env, device.password_env
                if not all(map(logins.get, names)):
                    wanted.setdefault(names, []).append(name)
        return wanted

    def take(self, form: Mapping[str, str]) -> str:
        testbed = self.folder.devices()
        if "tables" in form:        # the page with the choice says so, also if none is chosen
            desk.get().more = tuple(name for name in MORE_FEATURES if name in form)
        if missing := self._missing():
            if self.served:
                names = _unique(name for names in missing for name in names)
                devices = [name for some in missing.values() for name in some]
                raise Problem(f"pyNSV has no login for {path_words.some(devices)}. Whoever runs "
                              f"it has to put {' and '.join(names)} in the vault")
            return "/login"
        self.jobs.start(testbed, desk.get().more)
        return "/snapshot"

    def login(self, request: Request) -> Response:
        self._only_here()
        try:
            return self.page("login", "snapshots", "Log in", missing=self._missing(),
                             enable=self._enable(), jumps=self._jumps(), typed=bool(self._typed))
        except logins.LoginError as exc:
            return self._plain(500, "The logins can't be read", f"{exc}.")

    def _enable(self) -> dict[tuple[str, str], list[str]]:
        """The variables for the enable password of an ASA, by the login they go with. It is only
        needed if it isn't the login's own, so not having one is no reason to ask."""
        found: dict[tuple[str, str], list[str]] = {}
        for device in self._testbed().devices.values():
            names = found.setdefault((device.username_env, device.password_env), [])
            if device.platform == "asa" and device.enable_env not in names \
                    and logins.get(device.enable_env) is None:
                names.append(device.enable_env)
        return found

    def _jumps(self) -> dict[tuple[str, str], list[str]]:
        """The variables for the login to a jump host, and which hosts. An SSH key does without,
        so this is no reason to ask either."""
        found: dict[tuple[str, str], list[str]] = {}
        for device in self._testbed().devices.values():
            if device.jump and logins.get(device.jump.password_env) is None:
                hosts = found.setdefault((device.jump.username_env, device.jump.password_env), [])
                if device.jump.host not in hosts:
                    hosts.append(device.jump.host)
        return found

    def log_in(self, form: Mapping[str, str]) -> str:
        """Keep a login where the devices look for it: in this program's environment. It goes
        into no file, and is gone when the program stops."""
        self._only_here()
        enable = self._enable()
        jumps = [name for names in self._jumps() for name in names]
        for names in self._missing():
            given = [form.get(name, "") for name in names]
            if not all(given):
                raise Problem("Fill in both the username and the password")
            for name, value in zip(names, given, strict=True):
                os.environ[name] = value
                self._typed.add(name)
            for name in enable.get(names, ()):
                if value := form.get(name, ""):
                    os.environ[name] = value
                    self._typed.add(name)
        for name in jumps:
            if value := form.get(name, ""):
                os.environ[name] = value
                self._typed.add(name)
        return self.take({})

    def log_out(self, form: Mapping[str, str]) -> str:
        while self._typed:
            os.environ.pop(self._typed.pop(), None)
        self.notice = "green", "The login is forgotten"
        return "/snapshots"

    def progress(self, request: Request) -> Response:
        job = self.jobs.last
        if job is None:
            return RedirectResponse("/snapshots", 303)
        return self.page("progress", "snapshots", "Taking a snapshot", last=job,
                         next=self._after(job), typed=bool(self._typed))

    def _after(self, job: Job) -> str:
        before, after = self.folder.pair()
        return "/" if before and after else "/snapshots"

    def job(self, request: Request) -> Response:
        job = self.jobs.last
        if job is None:
            raise HTTPException(404)
        return JSONResponse({"over": job.over, "finished": job.finished, "of": len(job.rows),
                             "rows": {name: [row.state, report.clean(row.said)]
                                      for name, row in job.rows.items()}})

    # What the forms do

    def make_baseline(self, form: Mapping[str, str]) -> str:
        saved = self.folder.find(form.get("name", ""))
        self.folder.load(saved)
        with self._writing:
            self.folder.make_baseline(saved)
        self.notice = "green", f"From now on, everything is compared with {_clock(saved.at)}"
        return "/snapshots"

    def add_device(self, form: Mapping[str, str]) -> str:
        name = form.get("name", "")
        self._only_here()
        with self._writing:
            edit.add_device(self.folder, name, form.get("host", ""), form.get("platform", ""))
        self.notice = "green", f"{name} is in the testbed"
        return "/devices"

    def add_check(self, form: Mapping[str, str]) -> str:
        self._only_here()
        with self._writing:
            edit.add_check(self.folder, form.get("text", "").replace("\r\n", "\n"))
        self.notice = "green", "The check is added"
        return "/checks"

    def add_file(self, form: Mapping[str, str]) -> str:
        self._only_here()
        with self._writing:
            name = connect.add(self.folder, form.get("key", ""))
        self.notice = "green", f"{name} is in the folder. What is left to do is next to it"
        return "/integrations"


@dataclass(frozen=True)
class _Way:
    picture: Markup
    rows: list[tuple[str, str, str]]
    verdict: str
    ways: int


_PATHS = {"lost": "red", "elsewhere": "red", "still": "amber", "fewer": "amber",
          "unknown": "amber", "found": "green"}
_PLUGINS = {"netbox": "NetBox", "nautobot": "Nautobot"}
_FILES = {"html": ("html", "text/html"), "markdown": ("md", "text/markdown"),
          "junit": ("xml", "application/xml"), "json": ("json", "application/json"),
          "text": ("txt", "text/plain")}


def _anybody(request: Request) -> bool:
    """Whether this is a part of the pages that takes no login, so nobody knows who asks."""
    return request.scope["path"].startswith(OPEN)


def _clock(at: datetime) -> str:
    """'28 December, 09:20', by the clock of this machine. With the year if it is another."""
    at = at.astimezone()
    year = "" if at.year == datetime.now().year else f" {at.year}"
    return f"{at.day} {at:%B}{year}, {at:%H:%M}"


def _unique(names: Iterable[str]) -> list[str]:
    return list(dict.fromkeys(names))


def _sentence(same: list[Same]) -> str:
    """What is down, in a sentence: 'Ethernet4 link on spine2 is down and Vlan21 on leaf2 is
    gone'"""
    some = [f"{one.said.what} on {path_words.some(one.devices)} is {one.said.result.lower()}"
            for one in same if one.said.look == "red"]
    return f"{path_words.some(some[:3])}." if some else ""


def _places(snapshot: Snapshot) -> list[tuple[str, str]]:
    """Addresses to send a packet to, and what they are: ('10.0.20.1', 'leaf2 Vlan20')"""
    found = []
    for device, entry in snapshot.devices.items():
        for port in entry.features.get("interfaces", {}).get("interfaces", {}).values():
            for one in port.get("ipv4") or ():
                try:
                    address = ipaddress.ip_interface(one)
                except ValueError:
                    continue
                found.append((address.network.prefixlen > 29, str(address.ip),
                              f"{device} {port.get('name')}"))
    return [(address, what) for _, address, what in sorted(found, key=lambda one: one[0])[:400]]


@dataclass(frozen=True)
class _Table:
    columns: list[str]
    rows: list[tuple[list[str], list[words.Said]]]
    every: int
    left: int


def _table(data: Any, feature: str, since: list[words.Said], find: str) -> _Table:
    """The rows of one table of a device, with what changed in each. Columns that hold nothing
    are left out."""
    rows = next((of for of in (data or {}).values() if isinstance(of, dict)), {})
    changed: dict[str, list[words.Said]] = {}
    for one in since:
        if len(path := list(one.change.path)) > 1:
            changed.setdefault(path[1], []).append(one)
    names = _unique(name for row in rows.values() for name in row)
    text = {key: [words.value(name, row.get(name)) for name in names]
            for key, row in rows.items()}
    wanted = find.casefold().split()
    kept = {key: row for key, row in text.items()
            if all(any(word in value.casefold() for value in row) for word in wanted)}
    full = [number for number in range(len(names)) if any(row[number] for row in text.values())]
    if feature != "routes" and len({row.get("vrf") for row in rows.values()}) == 1:
        full = [number for number in full if names[number] != "vrf"]
    keys = sorted(kept, key=lambda key: key not in changed)
    return _Table([names[number] for number in full],
                  [([kept[key][number] for number in full], changed.get(key, []))
                   for key in keys[:MAX_ROWS]], len(rows), max(0, len(kept) - MAX_ROWS))
