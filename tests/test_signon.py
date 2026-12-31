"""Signing on with an identity provider, and what doesn't get anybody in."""
import base64
import hmac
import json
import logging
import time
from urllib.parse import parse_qs, urlencode, urlsplit

import pytest

pytest.importorskip("starlette")
pytest.importorskip("joserfc")

from joserfc import jwk  # noqa: E402
from pydantic import ValidationError  # noqa: E402
from starlette.testclient import TestClient  # noqa: E402

from idp import CLIENT, SECRET, Idp  # noqa: E402
from pynsv.gui import demo  # noqa: E402
from pynsv.gui.app import Gui  # noqa: E402
from pynsv.gui.folder import Folder  # noqa: E402
from pynsv.gui.security import Person, Sessions  # noqa: E402
from pynsv.gui.signon import Provider, SignOn, own_page  # noqa: E402

HERE = "https://pynsv.example.com"


@pytest.fixture
def idp(monkeypatch):
    monkeypatch.setenv("PYNSV_OIDC_CLIENT_SECRET", SECRET)
    one = Idp()
    yield one
    one.close()


class Site:
    def __init__(self, root, idp, **settings):
        demo.fill(root)
        self.idp = idp
        self.provider = Provider(SignOn(issuer=idp.issuer, client_id=CLIENT, **settings), HERE)
        self.gui = Gui(Folder(root), demo.Reader(0), needs_login=False,
                       sign_on=(self.provider, HERE))
        self.sessions = self.gui.app.sessions

    def browser(self):
        return TestClient(self.gui.app, base_url=HERE, follow_redirects=False,
                          raise_server_exceptions=False)

    def leave(self, browser, to="/"):
        """Go to the provider. The address it sends the browser back to."""
        answer = browser.get("/sign-in", params={"to": to})
        assert answer.status_code == 303, answer.text
        return self.idp.sign_in(self.idp.fields(urlsplit(answer.headers["location"]).query))

    def signed_in(self, to="/"):
        browser = self.browser()
        answer = browser.get(self.leave(browser, to))
        assert answer.status_code == 303, answer.text
        return browser


@pytest.fixture
def site(tmp_path, idp):
    return Site(tmp_path, idp)


def refused(site, said, browser=None, back=None):
    browser = browser or site.browser()
    answer = browser.get(back or site.leave(browser))
    assert answer.status_code == 403, answer.text
    assert said in answer.text and "__Host-pynsv" not in browser.cookies
    assert browser.get("/").status_code == 401
    return answer.text


# How it goes when all is well

def test_signing_in_and_out(site):
    browser = site.browser()
    page = browser.get("/device?name=leaf2")
    assert page.status_code == 401 and "leaf" not in page.text.replace("name%3Dleaf2", "")
    assert 'href="/sign-in?to=%2Fdevice%3Fname%3Dleaf2"' in page.text
    answer = browser.get(site.leave(browser, "/device?name=leaf2"))
    assert (answer.status_code, answer.headers["location"]) == (303, "/device?name=leaf2")
    page = browser.get("/device?name=leaf2")
    assert page.status_code == 200 and "Ann Example" in page.text
    key = browser.cookies["__Host-pynsv"]
    assert browser.post("/sign-out").status_code == 403         # from nowhere
    answer = browser.post("/sign-out", headers={"Origin": HERE})
    assert "You are signed out" in answer.text and "__Host-pynsv" not in browser.cookies
    # The session itself is over, not only the cookie.
    assert browser.get("/", headers={"Cookie": f"__Host-pynsv={key}"}).status_code == 401


def test_what_the_browser_is_given(site):
    browser = site.browser()
    answer = browser.get("/sign-in")
    asked = parse_qs(urlsplit(answer.headers["location"]).query)
    assert asked["code_challenge_method"] == ["S256"] and asked["response_type"] == ["code"]
    assert asked["redirect_uri"] == [f"{HERE}/signed-in"] and asked["scope"] == [
        "openid profile email"]
    leaving = answer.headers["set-cookie"].lower()
    for part in ("__host-pynsv-sign-in=", "httponly", "secure", "samesite=lax", "path=/",
                 "max-age=600"):
        assert part in leaving
    assert "domain" not in leaving
    back = browser.get(site.idp.sign_in(site.idp.fields(urlsplit(
        answer.headers["location"]).query)))
    kept = next(one.lower() for one in back.headers.get_list("set-cookie")
                if "__Host-pynsv=" in one)
    assert all(part in kept for part in ("httponly", "secure", "samesite=lax", "path=/"))
    assert back.headers["cache-control"] == "no-store"
    assert "frame-ancestors 'none'" in back.headers["content-security-policy"]


def test_the_secret_goes_to_the_provider_alone(site, caplog):
    with caplog.at_level(logging.DEBUG):
        browser = site.signed_in()
    header, given = site.idp.asked[0]
    assert header.startswith("Basic ") and "client_secret" not in given
    assert SECRET not in caplog.text + str(browser.cookies) + browser.get("/").text


def test_a_provider_that_wants_the_secret_among_the_fields(site):
    site.idp.described = {"token_endpoint_auth_methods_supported": ["client_secret_post"]}
    site.signed_in()
    header, given = site.idp.asked[0]
    assert header is None and given["client_secret"] == SECRET


def test_who_somebody_is_does_not_hang_on_a_name(site):
    site.idp.person = {"sub": "u-2", "name": " ", "email": "<b>x</b>@example.com"}
    page = site.signed_in().get("/").text
    assert "&lt;b&gt;x&lt;/b&gt;@example.com" in page and "<b>x</b>" not in page
    [(who, _, _)] = site.sessions._open.values()
    assert (who.issuer, who.subject) == (site.idp.issuer, "u-2")


def test_two_people_at_once(site):
    ann = site.signed_in()
    site.idp.person = {"sub": "u-2", "name": "Bob Example"}
    bob = site.signed_in()
    for _ in range(3):
        assert "Ann Example" in ann.get("/").text and "Bob Example" in bob.get("/").text
    assert "Example" not in site.browser().get("/").text.replace("organisation", "")


# What doesn't get anybody in

@pytest.mark.parametrize("path", ["/", "/devices", "/report", "/job", "/snapshot", "/nothing",
                                  "/login", "/integrations", "//evil.example", "/static/../"])
def test_no_page_without_signing_in(site, path):
    answer = site.browser().get(HERE + path)
    assert answer.status_code == 401 and "leaf1" not in answer.text


def test_nothing_is_done_without_signing_in(site):
    browser = site.browser()
    for path in ("/snapshot", "/devices", "/checks", "/baseline", "/send", "/logout", "/login"):
        answer = browser.post(path, headers={"Origin": HERE})
        assert answer.status_code == 401 and "nothing was done" in answer.text
    assert site.gui.jobs.last is None
    signed_in = site.signed_in()
    for origin in ({}, {"Origin": "https://evil.example"}, {"Origin": "null"},
                   {"Origin": HERE.replace("https", "http")}, {"Origin": HERE + ":8443"}):
        assert signed_in.post("/snapshot", headers=origin).status_code == 403
    assert site.gui.jobs.last is None


def test_another_name_for_this_machine(site):
    browser = site.signed_in()
    for host in ("evil.example", "127.0.0.1", "pynsv.example.com:80", ""):
        assert browser.get("/", headers={"Host": host}).status_code == 421


def test_the_key_of_pynsv_gui_is_no_way_round(site):
    browser = site.browser()
    assert browser.get("/", params={"key": site.gui.keys.key}).status_code == 401
    assert browser.get("/", params={"key": site.gui.keys.once()}).status_code == 401


def test_a_sign_in_somebody_else_started(site):
    theirs = site.leave(site.browser())
    refused(site, "wasn&#39;t started in this browser", back=theirs)            # no cookie
    mine = site.browser()
    site.leave(mine)
    refused(site, "wasn&#39;t started in this browser", mine, theirs)           # another one's
    assert site.idp.asked == []         # the code didn't go anywhere


def test_a_cookie_nobody_here_made(site):
    browser = site.browser()
    back = site.leave(browser)
    state = parse_qs(urlsplit(back).query)["state"][0]
    text, _, seal = browser.cookies["__Host-pynsv-sign-in"].partition(".")
    made = base64.urlsafe_b64encode(json.dumps({
        "state": state, "nonce": "n", "verifier": "v", "to": "https://evil.example",
        "until": time.time() + 99}).encode()).decode().rstrip("=")
    for cookie in ("", ".", "x", f"{made}.{seal}", f"{made}.", text, f"{text}.{seal[:-2]}xx"):
        answer = site.browser().get(back, headers={"Cookie": f"__Host-pynsv-sign-in={cookie}"})
        assert answer.status_code == 403 and "set-cookie" in answer.headers
    assert site.idp.asked == []


def test_a_sign_in_that_took_too_long(site, monkeypatch):
    browser = site.browser()
    back = site.leave(browser)
    cookie = browser.cookies["__Host-pynsv-sign-in"]
    monkeypatch.setattr("pynsv.gui.signon.PATIENCE", -1)
    late = site.browser()
    refused(site, "took too long", late, site.leave(late))
    monkeypatch.undo()
    # Not because the browser threw the cookie away: it can bring it all the same.
    now = time.time()
    monkeypatch.setattr("pynsv.gui.signon.time.time", lambda: now + 601)
    answer = site.browser().get(back, headers={"Cookie": f"__Host-pynsv-sign-in={cookie}"})
    assert answer.status_code == 403 and "took too long" in answer.text


def test_a_code_works_once(site):
    browser = site.browser()
    back = site.leave(browser)
    cookie = browser.cookies["__Host-pynsv-sign-in"]
    assert browser.get(back).status_code == 303
    again = site.browser().get(back, headers={"Cookie": f"__Host-pynsv-sign-in={cookie}"})
    assert again.status_code == 403 and "SECRET-DETAIL" not in again.text


NOW = int(time.time())


@pytest.mark.parametrize(("claims", "said"), [
    ({"iss": "https://other.example"}, "another provider"),
    ({"aud": "another-app"}, "another program"),
    ({"aud": ["another-app"]}, "another program"),
    ({"aud": None}, "another program"),
    ({"aud": [CLIENT, "another-app"]}, "another program"),
    ({"aud": [CLIENT, "another-app"], "azp": "another-app"}, "another program"),
    ({"exp": NOW - 3600}, "clocks"),
    ({"iat": NOW + 3600, "exp": NOW + 7200}, "clocks"),
    ({"exp": None}, "how long"),
    ({"exp": True}, "how long"),
    ({"iat": "now"}, "how long"),
    ({"nonce": "x"}, "another sign-in"),
    ({"nonce": None}, "another sign-in"),
    ({"sub": None}, "who you are"),
    ({"sub": ""}, "who you are"),
    ({"sub": 5}, "who you are"),
])
def test_a_signed_answer_that_is_not_for_us(site, claims, said):
    site.idp.claims = claims
    refused(site, said)


def test_an_answer_for_two_programs_that_is_for_us(site):
    site.idp.claims = {"aud": ["another-app", CLIENT], "azp": CLIENT}
    site.signed_in()


def test_a_signature_of_somebody_else(site):
    site.idp.signs = jwk.ECKey.generate_key("P-256", {"kid": "one"})
    refused(site, "signature")


def test_a_published_key_as_a_shared_secret(site, monkeypatch):
    """The old trick: sign with HS256 and the public key, for whoever checks it with that key."""
    real, public = site.idp.trade, site.idp.key.as_pem(private=False)

    def trade(*given):
        answer, status = real(*given)
        body = f"{_part({'alg': 'HS256', 'kid': 'one'})}.{answer['id_token'].split('.')[1]}"
        seal = base64.urlsafe_b64encode(hmac.digest(public, body.encode(), "sha256"))
        return {"id_token": f"{body}.{seal.decode().rstrip('=')}"}, status
    with monkeypatch.context() as patched:
        patched.setattr(site.idp, "trade", trade)
        refused(site, "signature")
    # Nor a shared secret the provider publishes among its keys.
    shared = jwk.OctKey.import_key(b"x" * 32, {"kid": "one"})
    site.idp.signs = shared
    site.idp.header = {"alg": "HS256"}
    site.idp.published = [shared.as_dict(private=True)]
    site.provider._keys = None
    refused(site, "no keys to check")


@pytest.mark.parametrize("change", [
    lambda head, body, seal: (_part({"alg": "none"}), body, ""),
    lambda head, body, seal: (_part({"alg": "none", "kid": "one"}), body, seal),
    lambda head, body, seal: (head, body, ""),
    lambda head, body, seal: (head, _part({"sub": "admin"}), seal),
    lambda head, body, seal: ("a", "b", "c"),
])
def test_a_token_that_was_tampered_with(site, monkeypatch, change):
    real = site.idp.trade

    def trade(*given):
        answer, status = real(*given)
        return answer | {"id_token": ".".join(change(*answer["id_token"].split(".")))}, status
    monkeypatch.setattr(site.idp, "trade", trade)
    refused(site, "signature")


def _part(said):
    return base64.urlsafe_b64encode(json.dumps(said).encode()).decode().rstrip("=")


def test_new_keys_at_the_provider(site):
    site.signed_in()
    site.signed_in()
    assert site.idp.fetched.count("/keys") == 1 and len(site.idp.fetched) == 2
    site.idp.new_key("two")
    site.signed_in()
    assert site.idp.fetched.count("/keys") == 2
    site.idp.published.insert(0, {"kty": "new-kind", "kid": "x"})
    site.provider._keys = None
    site.signed_in()


@pytest.mark.parametrize(("token", "said"), [
    (({"access_token": "x"}, 200), "say who you are"),
    (({"id_token": 5}, 200), "say who you are"),
    ((b"<html>", 200), "can&#39;t read"),
    ((b"[1]", 200), "can&#39;t read"),
    ((b"{}" + b" " * 1_000_000, 200), "can&#39;t read"),
    (({"error_description": "SECRET-DETAIL"}, 500), "refused the sign-in (500)"),
])
def test_an_answer_that_makes_no_sense(site, token, said):
    site.idp.token = token
    assert "SECRET-DETAIL" not in refused(site, said)


@pytest.mark.parametrize(("described", "said"), [
    ({"issuer": "https://other.example"}, "calls itself https://other.example"),
    ({"token_endpoint": "http://sso.example.com/token"}, "has to start with https://"),
    ({"authorization_endpoint": "javascript:alert(1)"}, "authorization_endpoint"),
    ({"jwks_uri": None}, "jwks_uri"),
])
def test_a_description_that_is_not_right(site, described, said):
    site.idp.described = described
    answer = site.browser().get("/sign-in")
    assert answer.status_code == 403 and said in answer.text


def test_the_provider_says_no(site):
    for error, shown in (("access_denied", "access_denied"), ("<script>", "no")):
        browser = site.browser()
        state = parse_qs(urlsplit(site.leave(browser)).query)["state"][0]
        text = refused(site, f"What it said: {shown}", browser, "/signed-in?" + urlencode(
            {"error": error, "state": state, "error_description": "Call 555-0100"}))
        assert "555" not in text


def test_a_provider_that_names_itself_has_to(site):
    site.idp.described = {"authorization_response_iss_parameter_supported": True}
    refused(site, "isn&#39;t from the provider")
    browser = site.browser()
    refused(site, "isn&#39;t from the provider", browser,
            site.leave(browser) + "&iss=https%3A%2F%2Fother.example")
    browser = site.browser()
    assert browser.get(site.leave(browser) + "&" + urlencode({"iss": site.idp.issuer})
                       ).status_code == 303


def test_a_provider_that_is_away(site):
    site.idp.close()
    answer = site.browser().get("/sign-in")
    assert answer.status_code == 403 and "can&#39;t reach your identity provider" in answer.text


def test_no_secret_to_show(site, monkeypatch):
    monkeypatch.delenv("PYNSV_OIDC_CLIENT_SECRET")
    refused(site, "PYNSV_OIDC_CLIENT_SECRET")


@pytest.mark.parametrize("to", ["https://evil.example", "//evil.example", "/\\evil.example",
                                "\\\\evil", "", "javascript:x", "/a b", "/a\r\nX: y", "/é",
                                "/sign-in", "/signed-in?code=x", "/job", "/" + "x" * 2000])
def test_going_on_to_somebody_elses_page(site, to):
    assert own_page(to) == "/"
    browser = site.browser()
    assert browser.get(site.leave(browser, to)).headers["location"] == "/"


# How long it lasts

def test_a_session_ends():
    now = [0.0]
    sessions = Sessions(lambda: now[0])
    who = Person("https://sso.example.com", "u-1", "Ann")
    idle, busy = sessions.start(who), sessions.start(who)
    for _ in range(8):
        now[0] += 3500
        assert sessions.find(busy) == who
    assert sessions.find(idle) is None          # an hour without asking for anything
    now[0] = 8 * 3600
    assert sessions.find(busy) is None          # and eight in all
    assert not sessions._open and sessions.find("") is None


def test_every_sign_in_is_a_new_session(site):
    browser = site.signed_in()
    before = browser.cookies["__Host-pynsv"]
    browser.get(site.leave(browser))
    assert browser.cookies["__Host-pynsv"] != before
    assert site.sessions.find(before) is None and len(site.sessions._open) == 1
    assert before.encode() not in b"".join(site.sessions._open)


# The settings

@pytest.mark.parametrize(("given", "said"), [
    ({"issuer": "http://sso.example.com"}, "https://"),
    ({"issuer": "sso.example.com"}, "whole address"),
    ({"issuer": "https://ann:pw@sso.example.com"}, "whole address"),
    ({"issuer": "https://sso.example.com/?a=b"}, "whole address"),
    ({"client_id": " "}, "client ID"),
    ({"scopes": ["a b"]}, "one word"),
    ({"client_secret": "x"}, "Extra inputs"),
])
def test_settings_that_can_not_be_right(given, said):
    with pytest.raises(ValidationError, match=said):
        SignOn(**{"issuer": "https://sso.example.com", "client_id": "pynsv"} | given)


def test_settings():
    one = SignOn(issuer="https://sso.example.com/realms/net", client_id="pynsv", scopes=["groups"])
    assert one.scopes == ["openid", "groups"]
    with pytest.raises(ValueError, match="ca_file nowhere.pem can't be read"):
        Provider(one.model_copy(update={"ca_file": "nowhere.pem"}), HERE)
