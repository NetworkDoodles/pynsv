"""pynsv serve: what it takes to start, several people at once, and who did what."""
import asyncio
import contextlib
import datetime
import http.client
import ipaddress
import json
import os
import re
import signal
import socket
import ssl
import subprocess
import sys
import threading
import time
from pathlib import Path
from urllib.parse import parse_qs, urlencode, urlsplit

import pytest

pytest.importorskip("starlette")
pytest.importorskip("joserfc")
pytest.importorskip("cryptography")

import yaml  # noqa: E402
from cryptography import x509  # noqa: E402
from cryptography.hazmat.primitives import hashes, serialization  # noqa: E402
from cryptography.hazmat.primitives.asymmetric import ec  # noqa: E402

from idp import CLIENT, SECRET  # noqa: E402
from pynsv.cli import main  # noqa: E402
from pynsv.gui import demo, settings  # noqa: E402
from pynsv.gui.app import Gui  # noqa: E402
from pynsv.gui.audit import Audit  # noqa: E402
from pynsv.gui.folder import Folder  # noqa: E402
from pynsv.gui.security import Person  # noqa: E402
from pynsv.sources import Source, SourceError  # noqa: E402
from pynsv.vault import Vault  # noqa: E402
from test_signon import HERE, Site, idp, refused  # noqa: E402, F401

FROM_HERE = {"Origin": HERE}
posix = pytest.mark.skipif(os.name != "posix", reason="about file modes")


@pytest.fixture
def site(tmp_path, idp):  # noqa: F811
    folder = tmp_path / "network"
    folder.mkdir()
    one = Site(folder, idp)
    one.log = tmp_path / "audit.log"
    one.gui = Gui(Folder(folder), demo.Reader(0), needs_login=False, sign_on=(one.provider, HERE),
                  audit=Audit(one.log))
    one.sessions = one.gui.app.sessions
    return one


def somebody(site, name, group="net-ops"):
    site.idp.person = {"sub": f"u-{name}", "name": name, "groups": [group]}
    return site.signed_in()


def lines(site):
    return [json.loads(line) for line in site.log.read_text().splitlines()]


def wait(site):
    for _ in range(500):
        if site.gui.jobs.last and not site.gui.jobs.running:
            return
        time.sleep(0.01)
    raise AssertionError("the snapshot doesn't end")


# Several people at once

def test_what_pynsv_says_goes_to_who_asked(site):
    ann, bob = somebody(site, "Ann"), somebody(site, "Bob")
    wrong = ann.post("/baseline", data={"name": "nothing-like-it"}, headers=FROM_HERE)
    assert wrong.status_code == 303
    assert "nothing-like-it" not in bob.get("/snapshots").text
    assert "nothing-like-it" in ann.get("/snapshots").text
    assert "nothing-like-it" not in ann.get("/snapshots").text      # once


def test_what_somebody_saw_can_not_be_sent_by_another(site, monkeypatch):
    source, sent = Source(url="https://tool.example.com"), []
    monkeypatch.setattr(Folder, "sources", lambda self: {"servicenow": source})
    monkeypatch.setenv("SERVICENOW_USERNAME", "x")
    monkeypatch.setenv("SERVICENOW_PASSWORD", "x")
    monkeypatch.setattr("pynsv.servicenow.report", lambda *given: sent.append(given))
    ann, bob = somebody(site, "Ann"), somebody(site, "Bob")
    page = ann.get("/change?number=CHG0030001").text
    key = re.search(r'name="key" value="([^"]+)"', page)[1]
    bob.post("/change", data={"key": key}, headers=FROM_HERE)
    assert not sent
    for _ in range(20):         # nor can they push it out
        bob.get("/change?number=CHG0030002")
    ann.post("/change", data={"key": key}, headers=FROM_HERE)
    assert len(sent) == 1
    done = [line for line in lines(site) if line["event"] == "change"]
    assert [(line["who"]["name"], line["outcome"]) for line in done] == [
        ("Bob", "asked"), ("Bob", "failed"), ("Ann", "asked"), ("Ann", "done")]
    assert done[-1]["change"] == "CHG0030001" and done[-1]["to"] == source.url


def test_what_could_not_be_sent_is_not_logged_as_done(site, monkeypatch):
    def away(*_):
        raise SourceError("it is away")
    monkeypatch.setattr(Folder, "sources", lambda self: {
        "servicenow": Source(url="https://tool.example.com")})
    monkeypatch.setenv("SERVICENOW_USERNAME", "x")
    monkeypatch.setenv("SERVICENOW_PASSWORD", "x")
    monkeypatch.setattr("pynsv.servicenow.report", away)
    ann = somebody(site, "Ann")
    page = ann.get("/change?number=CHG0030001").text
    ann.post("/change", data={"key": re.search(r'name="key" value="([^"]+)"', page)[1]},
             headers=FROM_HERE)
    last = lines(site)[-1]
    assert (last["event"], last["outcome"]) == ("change", "failed") and "away" in last["why"]


def test_the_same_person_in_two_browsers(site):
    one, two = somebody(site, "Ann"), somebody(site, "Ann")
    one.post("/baseline", data={"name": "nothing-like-it"}, headers=FROM_HERE)
    assert "nothing-like-it" not in two.get("/snapshots").text


def test_two_snapshots_at_once(site):
    go = threading.Event()
    read = site.gui.jobs._read
    site.gui.jobs._read = lambda testbed, job: (go.wait(5), read(testbed, job))[1]
    ann, bob = somebody(site, "Ann"), somebody(site, "Bob")
    assert ann.post("/snapshot", headers=FROM_HERE).headers["location"] == "/snapshot"
    assert bob.post("/snapshot", headers=FROM_HERE).headers["location"] == "/snapshots"
    assert "being taken already" in bob.get("/snapshots").text
    go.set()
    wait(site)
    ends = {(line["who"]["name"], line["outcome"]) for line in lines(site)
            if line["event"] == "snapshot"}
    assert ends == {("Ann", "asked"), ("Ann", "done"), ("Bob", "asked"), ("Bob", "failed")}


# What is up to whoever runs it

def test_nobody_names_a_machine_to_log_in_to(site):
    """It would be sent the login from the vault."""
    ann = somebody(site, "Ann")
    root = site.gui.folder.root
    before = {one: one.read_bytes() for one in root.rglob("*") if one.is_file()}
    for path, form in [("/devices", {"name": "x", "host": "192.0.2.66", "platform": "eos"}),
                       ("/checks", {"text": "- name: x\n  bgp: {}"}),
                       ("/integration", {"key": "gitlab"}),
                       ("/login", {"PYNSV_USERNAME": "x", "PYNSV_PASSWORD": "typed-here"})]:
        ann.post(path, data=form, headers=FROM_HERE)
        assert "up to whoever runs" in ann.get("/snapshots").text, path
    assert ann.get("/login").status_code == 400
    assert before == {one: one.read_bytes() for one in root.rglob("*") if one.is_file()}
    assert os.environ.get("PYNSV_PASSWORD") != "typed-here"
    assert "typed-here" not in site.log.read_text()


def test_a_login_that_is_not_in_the_vault(site, monkeypatch):
    for name in ("PYNSV_USERNAME", "PYNSV_PASSWORD"):
        monkeypatch.delenv(name, raising=False)
    site.gui.needs_login = True
    ann = somebody(site, "Ann")
    answer = ann.post("/snapshot", headers=FROM_HERE)
    assert answer.headers["location"] == "/snapshots" and site.gui.jobs.last is None
    page = ann.get("/snapshots").text
    assert "PYNSV_USERNAME and PYNSV_PASSWORD in the vault" in page
    assert lines(site)[-1]["outcome"] == "failed"


# Who did what

def test_the_log(site):
    ann = somebody(site, "Ann\nExample")
    ann.post("/snapshot", headers=FROM_HERE)
    wait(site)
    ann.post("/sign-out", headers=FROM_HERE)
    looks = somebody(site, "Vic", "net-view")
    looks.post("/snapshot", headers=FROM_HERE)
    site.idp.person["groups"] = ["others"]
    refused(site, "none of your groups")
    said = lines(site)
    assert [(one["event"], one["outcome"]) for one in said] == [
        ("sign-in", "done"), ("snapshot", "asked"), ("snapshot", "done"), ("sign-out", "done"),
        ("sign-in", "done"), ("page", "refused"), ("sign-in", "refused")]
    assert said[1]["id"] == said[2]["id"] and said[2]["saved"].startswith("snapshots/")
    assert said[0]["who"] == {"name": "Ann Example", "role": "operator", "subject":
                              "u-Ann\nExample", "issuer": site.idp.issuer}
    assert said[5]["who"]["name"] == "Vic" and said[5]["page"] == "/snapshot"
    assert all(one["address"] and one["time"].endswith("+00:00") for one in said)
    for secret in (SECRET, *(held.token for held in site.sessions._open.values())):
        assert secret not in site.log.read_text()


@posix
def test_only_pynsv_reads_the_log(tmp_path):
    Audit(tmp_path / "a.log").write("x", "done", None, "")
    assert (tmp_path / "a.log").stat().st_mode & 0o777 == 0o600


def test_nothing_is_done_that_can_not_be_written_down(site):
    ann = somebody(site, "Ann")
    site.log.unlink()
    site.log.mkdir()            # nothing can be added to it
    ann.post("/snapshot", headers=FROM_HERE)
    assert site.gui.jobs.last is None
    browser = site.browser()
    answer = browser.get(site.leave(browser))
    assert answer.status_code == 500 and "audit log" in answer.text
    assert browser.get("/").status_code == 401
    assert ann.post("/sign-out", headers=FROM_HERE).status_code == 200      # that always works
    assert ann.get("/").status_code == 401


def test_lines_written_at_once_stay_whole(tmp_path):
    audit = Audit(tmp_path / "a.log")
    who = Person("i", "s", "Ann")
    some = [threading.Thread(target=lambda: [audit.write("x", "done", who, "a", why="y" * 300)
                                             for _ in range(100)]) for _ in range(8)]
    for one in some:
        one.start()
    for one in some:
        one.join()
    assert len([json.loads(line) for line in audit.path.read_text().splitlines()]) == 800


# Signing out at the provider too

def test_signing_out_there_as_well(site):
    site.idp.described = {"end_session_endpoint": f"{site.idp.issuer}/end"}
    ann = somebody(site, "Ann")
    token = next(iter(site.sessions._open.values())).token
    answer = ann.post("/sign-out", headers=FROM_HERE)
    to = re.search(r'url=([^"]+)"', answer.text)[1].replace("&amp;", "&")
    assert to.startswith(f"{site.idp.issuer}/end?") and answer.status_code == 200
    assert parse_qs(urlsplit(to).query) == {
        "client_id": [CLIENT], "post_logout_redirect_uri": [f"{HERE}/signed-out"],
        "id_token_hint": [token]}
    assert ann.get("/").status_code == 401 and not site.sessions._open
    back = ann.get("/signed-out")
    assert back.status_code == 200 and "You are signed out" in back.text


def test_a_token_too_long_for_an_address(site):
    site.idp.described = {"end_session_endpoint": f"{site.idp.issuer}/end?a=b"}
    to = site.provider.goodbye("x" * 5000)
    assert to.startswith(f"{site.idp.issuer}/end?a=b&client_id=") and "hint" not in to


@pytest.mark.parametrize("end", [None, 7, "", "http://sso.example.com/end", "javascript:alert(1)",
                                 "https://a@sso.example.com/", "https://sso.example.com/?a b"])
def test_a_provider_without_a_page_to_sign_out_on(site, end):
    site.idp.described = {"end_session_endpoint": end}
    answer = somebody(site, "Ann").post("/sign-out", headers=FROM_HERE)
    assert "sign out there too" in answer.text and "http-equiv" not in answer.text


def test_signing_out_while_the_provider_is_away(site):
    ann = somebody(site, "Ann")
    site.provider._published = None
    site.idp.close()
    assert "You are signed out" in ann.post("/sign-out", headers=FROM_HERE).text
    assert ann.get("/").status_code == 401


def test_https_from_then_on(site):
    answer = site.browser().get("/")
    assert answer.headers["strict-transport-security"] == "max-age=31536000"


# What it takes to start

def certificate(folder):
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, "localhost")])
    now = datetime.datetime.now(datetime.UTC)
    made = (x509.CertificateBuilder().subject_name(name).issuer_name(name)
            .public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(now - datetime.timedelta(1))
            .not_valid_after(now + datetime.timedelta(1))
            .add_extension(x509.SubjectAlternativeName([
                x509.DNSName("localhost"), x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]),
                critical=False).sign(key, hashes.SHA256()))
    (folder / "tls.pem").write_bytes(made.public_bytes(serialization.Encoding.PEM))
    (folder / "tls.key").write_bytes(key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption()))
    (folder / "tls.key").chmod(0o600)


@pytest.fixture
def server(tmp_path, idp, monkeypatch):  # noqa: F811
    """Everything a server needs. Returns its settings and what writes them down."""
    monkeypatch.delenv("PYNSV_OIDC_CLIENT_SECRET")
    for name in ("PYNSV_VAULT", "PYNSV_VAULT_KEY_FILE"):        # the command sets them
        monkeypatch.setenv(name, "")
    for name in ("PYNSV_USERNAME", "PYNSV_PASSWORD"):
        monkeypatch.delenv(name, raising=False)
    for name in ("network", "etc"):
        (tmp_path / name).mkdir()
    demo.fill(tmp_path / "network")
    vault = Vault.create(tmp_path / "vault.json", tmp_path / "etc" / "vault.key")
    vault.set({"PYNSV_OIDC_CLIENT_SECRET": SECRET, "PYNSV_USERNAME": "ro",
               "PYNSV_PASSWORD": "not-to-be-seen"})
    (tmp_path / "known_hosts").touch()
    certificate(tmp_path)
    with socket.create_server(("127.0.0.1", 0)) as free:
        port = free.getsockname()[1]
    given = {"address": f"https://localhost:{port}", "folder": "network", "port": port,
             "vault": "vault.json", "vault_key": "etc/vault.key", "known_hosts": "known_hosts",
             "certificate": "tls.pem", "certificate_key": "tls.key", "audit_log": "audit.log",
             "sign_on": {"issuer": idp.issuer, "client_id": CLIENT, "operators": ["net-ops"]}}

    def write(**other):
        said = {name: value for name, value in (given | other).items() if value is not None}
        (tmp_path / "server.yaml").write_text(yaml.safe_dump(said))
        return str(tmp_path / "server.yaml")
    write.given, write.root, write.vault = given, tmp_path, vault
    return write


def test_everything_is_there(server, capsys):
    assert main(["serve", server(), "--check"]) == 0
    said = capsys.readouterr()
    assert "Everything is there for https://localhost" in said.out and not said.err


@pytest.mark.parametrize("other, said", [
    ({"address": "http://pynsv.example.com"}, "https://"),
    ({"address": "http://localhost:8443"}, "has to start with https://"),
    ({"address": "https://example.com/pynsv"}, "can't have a path"),
    ({"address": None}, "address: Field required"),
    ({"vault": None}, "vault: Field required"),
    ({"vault": " "}, "vault: this can't be empty"),
    ({"sign_on": None}, "sign_on: Field required"),
    ({"known_hosts": None}, "known_hosts: Field required"),
    ({"certificate": None, "certificate_key": None, "listen": "0.0.0.0"}, "isn't encrypted"),
    ({"certificate": None}, "go together"),
    ({"passwort": "x"}, "passwort: Extra inputs"),
    ({"port": 0}, "port:"),
])
def test_settings_that_can_not_be_right(server, capsys, other, said):
    assert main(["serve", server(**other)]) == 2
    assert said in capsys.readouterr().err


def test_a_secret_in_the_wrong_place_is_not_repeated(server, capsys):
    sign_on = server.given["sign_on"] | {"client_secret": "hunter2"}
    assert main(["serve", server(sign_on=sign_on)]) == 2
    said = capsys.readouterr().err
    assert "client_secret" in said and "hunter2" not in said


def test_all_that_is_missing_at_once(server, capsys):
    other = {name: f"nowhere/{name}" for name in (
        "folder", "vault", "known_hosts", "certificate", "audit_log")}
    assert main(["serve", server(**other)]) == 2
    said = capsys.readouterr().err
    for name in other:
        assert f"  - {name}: " in said


def test_no_secret_for_the_provider(server, capsys):
    server.vault.remove(["PYNSV_OIDC_CLIENT_SECRET"])
    assert main(["serve", server()]) == 2
    assert "pynsv vault set PYNSV_OIDC_CLIENT_SECRET" in capsys.readouterr().err


def test_no_login_for_the_devices_yet(server, capsys):
    server.vault.remove(["PYNSV_PASSWORD"])
    assert main(["serve", server(), "--check"]) == 0
    assert "PYNSV_PASSWORD isn't in the vault" in capsys.readouterr().err


def test_a_provider_that_is_away(server, capsys, idp):  # noqa: F811
    path = server()
    idp.close()
    assert main(["serve", path, "--check"]) == 2
    assert "can't reach your identity provider" in capsys.readouterr().err


@posix
def test_a_key_everybody_can_read(server, capsys):
    (server.root / "tls.key").chmod(0o644)
    assert main(["serve", server()]) == 2
    assert "chmod 600" in capsys.readouterr().err


def test_a_key_with_a_password_or_of_another_certificate(server, capsys):
    for text in ("nonsense", (server.root / "tls.pem").read_text()):
        (server.root / "tls.key").write_text(text)
        assert main(["serve", server()]) == 2
        assert "aren't a certificate and its key" in capsys.readouterr().err


@pytest.mark.parametrize("text, said", [
    ("", "no settings"), ("a: [", "not valid YAML"), (None, "can't read")])
def test_a_file_that_is_none(tmp_path, capsys, text, said):
    if text is not None:
        (tmp_path / "s.yaml").write_text(text)
    assert main(["serve", str(tmp_path / "s.yaml")]) == 2
    assert said in capsys.readouterr().err


@pytest.mark.parametrize("address", ["https://PyNSV.example.com/", "https://pynsv.example.com:443"])
def test_the_address_the_way_a_browser_has_it(server, address):
    found = settings.load(server.root.joinpath(server(address=address)))
    assert found.address == "https://pynsv.example.com"


def test_an_ssh_key_nobody_knows_is_not_taken(server, monkeypatch):
    """Whoever answers would get the login from the vault."""
    import uvicorn
    asked = []
    monkeypatch.setattr("pynsv.gui.make_factory", lambda *given, **more: asked.append(
        (given, more)) or pytest.fail("no device is there"))
    monkeypatch.setattr(uvicorn.Server, "run", lambda self, sockets: self.config.app)
    made = []
    monkeypatch.setattr("pynsv.gui.app.Gui", lambda folder, read, **_: made.append(
        (folder, read)) or type("Made", (), {"app": None}))
    assert main(["serve", server()]) == 0
    [(folder, read)] = made
    with pytest.raises(pytest.fail.Exception):
        read(folder.devices(), type("Job", (), {"more": ()}))
    assert asked == [((None, None, str((server.root / "known_hosts").resolve())),
                      {"add_keys": False})]


# The whole of it

@pytest.fixture
def running(server):
    path = server()
    process = subprocess.Popen([sys.executable, "-m", "pynsv.cli", "serve", path],
                               stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    try:
        for line in process.stdout:
            if "listens on" in line:
                break
        else:
            raise AssertionError("it didn't start")
        server.process = process
        yield server
    finally:
        process.kill()
        process.wait()
        process.stdout.close()


class Browser:
    def __init__(self, server):
        self.port, self.jar = server.given["port"], {}
        self.trust = ssl.create_default_context(cafile=str(server.root / "tls.pem"))

    def ask(self, method, path, body="", **headers):
        line = http.client.HTTPSConnection("localhost", self.port, context=self.trust, timeout=10)
        cookies = "; ".join(f"{name}={value}" for name, value in self.jar.items())
        try:
            line.request(method, path, body, {"Cookie": cookies, **headers})
            answer = line.getresponse()
            text = answer.read().decode()
        finally:
            line.close()
        for name, value in answer.getheaders():
            if name.lower() == "set-cookie":
                cookie, _, kept = value.partition("=")
                self.jar[cookie] = kept.split(";")[0].strip('"')
        return answer.status, dict(answer.getheaders()), text


def test_a_server_from_start_to_stop(running, idp):  # noqa: F811
    browser, here = Browser(running), running.given["address"]
    assert browser.ask("GET", "/")[0] == 401
    status, headers, _ = browser.ask("GET", "/sign-in")
    assert status == 303
    back = idp.sign_in(idp.fields(urlsplit(headers["location"]).query))
    assert back.startswith(f"{here}/signed-in?")
    assert browser.ask("GET", back.removeprefix(here))[0] == 303
    status, headers, page = browser.ask("GET", "/")
    assert status == 200 and "Ann Example" in page and "server" not in headers
    assert "strict-transport-security" not in headers       # it is this machine
    # No device has an SSH key that is known, so none of them is sent the login.
    status, headers, _ = browser.ask("POST", "/baseline", urlencode({"name": "nothing"}),
                                     Origin=here, **{"X-Forwarded-For": "192.0.2.99"})
    assert status == 303
    said = [json.loads(line) for line in (running.root / "audit.log").read_text().splitlines()]
    assert [(one["event"], one["outcome"]) for one in said] == [
        ("sign-in", "done"), ("baseline", "asked"), ("baseline", "failed")]
    assert {one["address"] for one in said} == {"127.0.0.1"}        # whatever a header says
    # Nothing but HTTPS
    line = http.client.HTTPConnection("127.0.0.1", running.given["port"], timeout=5)
    with pytest.raises((http.client.HTTPException, OSError)):
        line.request("GET", "/")
        line.getresponse()
    line.close()
    if os.name == "posix":
        running.process.send_signal(signal.SIGTERM)
        assert running.process.wait(10) in (0, -signal.SIGTERM)


def test_the_settings_in_the_docs(tmp_path):
    page = (Path(__file__).parent.parent / "docs" / "server.md").read_text(encoding="utf-8")
    (tmp_path / "s.yaml").write_text(re.search(r"```yaml\n(.+?)```", page, re.S)[1])
    found = settings.load(tmp_path / "s.yaml")
    assert found.port == 443 and found.sign_on.operators == ["network-operators"]
    for name in settings.Settings.model_fields:
        assert f"`{name}`" in page or name == "sign_on", name
    for line in re.findall(r'^\{"time.+$', page, re.M):
        assert list(json.loads(line))[:5] == ["time", "event", "outcome", "address", "who"]


# What somebody without a login can do to it

def test_a_provider_that_hangs_does_not_stop_the_pages(site):
    ann, go = somebody(site, "Ann"), threading.Event()
    there = []

    def leave(to):
        there.append(to)
        go.wait(20)
        return "https://sso.example.com/", "x"
    site.provider.leave = leave
    asked = [threading.Thread(target=lambda: site.browser().get("/sign-in")) for _ in range(60)]
    for one in asked:
        one.start()
    try:
        began = time.monotonic()
        assert ann.get("/snapshots").status_code == 200
        assert time.monotonic() - began < 5
        time.sleep(0.5)
        assert len(there) == 4      # the others wait without a thread of their own
    finally:
        go.set()
        for one in asked:
            one.join()


def test_only_so_many_are_on_their_way_at_once(site):
    site.gui.app._waiting = site.gui.app.WAITING
    answer = site.browser().get("/sign-in")
    assert answer.status_code == 403 and "Too many people" in answer.text
    site.gui.app._waiting = 0
    somebody(site, "Ann")


def test_a_provider_that_failed_is_left_alone_for_a_moment(site, monkeypatch):
    site.provider._published = None
    site.idp.described = {"issuer": "https://other.example.com"}
    before = len(site.idp.fetched)
    for _ in range(5):
        assert site.browser().get("/sign-in").status_code == 403
    assert len(site.idp.fetched) == before + 1
    site.idp.described, now = {}, time.time() + 6
    monkeypatch.setattr("pynsv.gui.signon.time.time", lambda: now)
    assert site.browser().get("/sign-in").status_code == 303


def test_refusals_do_not_fill_the_disk(site, monkeypatch):
    browser = site.browser()
    for _ in range(200):
        browser.get("/signed-in?code=x&state=y")
    assert len(lines(site)) == 30
    vic = somebody(site, "Vic", "net-view")
    for _ in range(200):
        vic.post("/snapshot", headers=FROM_HERE)
    assert len(lines(site)) == 61       # of each person, and one is about signing in
    later = time.monotonic() + 61
    monkeypatch.setattr(site.gui.app._few, "_clock", lambda: later)
    browser.get("/signed-in?code=x&state=y")
    assert lines(site)[-1]["left_out"] == 170 and lines(site)[-1]["outcome"] == "refused"


@pytest.mark.parametrize("path", ["/static/none.css", "/static/..%2freport", "/static/a%00b"])
def test_what_is_not_there_without_a_login(site, path, caplog):
    answer = site.browser().get(path)
    assert answer.status_code == 404 and "no such page" in answer.text
    assert site.gui.folder.root.name not in answer.text and not caplog.records


def test_where_the_logins_are_is_not_for_everybody(site, monkeypatch, tmp_path):
    monkeypatch.delenv("PYNSV_OIDC_CLIENT_SECRET")
    monkeypatch.setenv("PYNSV_VAULT", str(tmp_path / "secret-place.json"))
    monkeypatch.setenv("PYNSV_VAULT_KEY_FILE", str(tmp_path / "key"))
    assert "secret-place" not in refused(site, "can&#39;t read its logins")
    assert "secret-place" in lines(site)[-1]["why"]


def test_a_password_in_the_wrong_place_is_not_shown(site):
    (site.gui.folder.root / "testbed.yaml").write_text(
        "devices:\n  r1: {host: 192.0.2.1, platform: eos, password: hunter2}\n")
    ann = somebody(site, "Ann")
    page = ann.get("/devices").text
    assert "password: Extra inputs" in page and "hunter2" not in page
    ann.post("/snapshot", headers=FROM_HERE)
    assert "hunter2" not in site.log.read_text() + ann.get("/snapshots").text


def test_half_a_request_does_not_stay(monkeypatch):
    import uvicorn

    from pynsv.gui.patience import Patient
    monkeypatch.setattr("pynsv.gui.patience.PATIENCE", 0.6)

    async def app(scope, receive, send):
        await asyncio.sleep(1)      # an answer may take longer than that
        await send({"type": "http.response.start", "status": 204, "headers": []})
        await send({"type": "http.response.body"})
    one = uvicorn.Server(uvicorn.Config(app, http=Patient, log_level="error", lifespan="off"))
    with socket.create_server(("127.0.0.1", 0)) as listening:
        thread = threading.Thread(target=one.run, kwargs={"sockets": [listening]})
        thread.start()
        try:
            there = listening.getsockname()
            silent, half, slow, whole = (socket.create_connection(there, 5) for _ in range(4))
            began = time.monotonic()
            half.sendall(b"GET / HTTP/1.1\r\n")
            whole.sendall(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n")
            with pytest.raises(OSError):        # a byte now and then doesn't keep it open
                while time.monotonic() - began < 5:
                    slow.sendall(b"G")
                    time.sleep(0.05)
            assert time.monotonic() - began < 3
            for gone in (silent, half):
                with contextlib.suppress(ConnectionError):
                    assert gone.recv(1) == b""
            assert whole.recv(100).startswith(b"HTTP/1.1 204")
        finally:
            one.should_exit = True
            thread.join()
