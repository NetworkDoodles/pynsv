"""Signing on with an identity provider, over OpenID Connect.

The authorization code flow, with PKCE. pyNSV never sees anybody's password: the browser goes to
the provider, comes back with a code that works once, and pyNSV trades the code for a signed
statement of who that is. What has to be right before anybody is let in:

- The browser that comes back is the one that left. What it left with is in a cookie that only
  this program can have signed, and the state in the address has to fit it.
- The statement is signed with one of the provider's published keys, by a method that uses such
  keys. It is from this provider, for this pyNSV, for this very sign-in, and still good.

A person is the provider and its own identifier for them. A name or an e-mail address can be
changed or given to somebody else, so those are only for showing.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import math
import re
import secrets
import ssl
import threading
import time
import urllib.error
import urllib.request
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib.parse import quote_plus, urlencode, urlsplit

from joserfc import jwk, jwt
from joserfc.errors import InvalidKeyIdError, JoseError
from pydantic import BaseModel, ConfigDict, field_validator, model_validator

from .. import __version__, logins
from .._source import _NoRedirect
from .security import Person, Role, is_local

# Signed with a private key only the provider has. Never "none", and none of the methods whose
# key is a shared secret: with those, a published key would be all it takes.
METHODS = ["RS256", "RS384", "RS512", "PS256", "PS384", "PS512", "ES256", "ES384", "ES512",
           "EdDSA", "Ed25519"]
RETURN = "/signed-in"       # where the provider sends the browser back to
OUT = "/signed-out"         # and after signing out there
PATIENCE = 600              # seconds to sign in at the provider
SKEW = 60                   # seconds two clocks may differ
FRESH = 3600                # seconds what the provider publishes is kept
AGAIN = 5                   # seconds before a provider that failed is asked again
MOST = 1_000_000            # bytes of an answer
LONG = 4000                 # characters of a token that still fit in an address


class SignOnError(ValueError):
    """Nobody was let in. The text is for the person in front of the browser."""


def web_address(value: str, what: str) -> str:
    """An address that is safe to send people and secrets to."""
    parts = urlsplit(value)
    try:
        host, _ = parts.hostname or "", parts.port
    except ValueError:
        host = ""
    if not host or parts.username or parts.password or parts.query or parts.fragment:
        raise ValueError(f"write {what} as a whole address, such as https://sso.example.com")
    if parts.scheme != "https" and not (parts.scheme == "http" and is_local(host)):
        raise ValueError(f"{what} has to start with https://")
    return value


class SignOn(BaseModel):
    """How to reach the identity provider, and who pyNSV is to it."""

    model_config = ConfigDict(extra="forbid")

    issuer: str
    client_id: str
    # The name of the login variable that holds the secret, not the secret itself. The vault is a
    # good place for it.
    client_secret_env: str = "PYNSV_OIDC_CLIENT_SECRET"
    scopes: list[str] = ["openid", "profile", "email"]
    ca_file: str = ""       # for a provider whose certificate is from a CA of your own
    # Where the provider says which groups somebody is in. For something further down, the way
    # there: realm_access.roles
    groups_claim: str = "groups"
    # The groups that may look, and those that may do things too. Written as the provider does.
    # Whoever is in none of them doesn't get in.
    viewers: list[str] = []
    operators: list[str] = []

    @field_validator("issuer")
    @classmethod
    def _whole(cls, value: str) -> str:
        return web_address(value, "the issuer")

    @field_validator("client_id")
    @classmethod
    def _there(cls, value: str) -> str:
        if not value.strip():
            raise ValueError("the client ID is what the provider calls pyNSV")
        return value

    @field_validator("scopes")
    @classmethod
    def _openid(cls, value: list[str]) -> list[str]:
        if any(not one or one.split() != [one] for one in value):
            raise ValueError("a scope is one word")
        return value if "openid" in value else ["openid", *value]

    @field_validator("groups_claim")
    @classmethod
    def _claim(cls, value: str) -> str:
        if not value.strip():
            raise ValueError("name the claim that has somebody's groups, such as groups")
        return value

    @field_validator("viewers", "operators")
    @classmethod
    def _named(cls, value: list[str]) -> list[str]:
        if any(not one.strip() for one in value):
            raise ValueError("a group needs a name")
        return value

    @model_validator(mode="after")
    def _somebody(self) -> SignOn:
        if not self.viewers and not self.operators:
            raise ValueError("name the groups that get in, under viewers, operators or both")
        return self


@dataclass(frozen=True)
class _Published:
    """What the provider says of itself."""

    authorization: str
    token: str
    keys_at: str
    basic: bool             # whether the secret goes in a header or among the fields
    names_itself: bool      # whether it says who it is when it sends the browser back
    leaving: str            # where to sign out, if it has such a page
    until: float


class Provider:
    def __init__(self, settings: SignOn, address: str, base: Path = Path()) -> None:
        """``address`` is where people find these pages."""
        self.settings = settings
        self.address, self.back = address, address + RETURN
        try:
            context = ssl.create_default_context(
                cafile=str(base / Path(settings.ca_file).expanduser())
                if settings.ca_file else None)
        except OSError as exc:
            raise ValueError(f"ca_file {settings.ca_file} can't be read: {exc}") from None
        self._opener = urllib.request.build_opener(
            _NoRedirect(), urllib.request.HTTPSHandler(context=context))
        # What stands in front of a provider may turn away the name Python gives itself.
        self._opener.addheaders = [("User-Agent", f"pyNSV/{__version__}")]
        self._secret = secrets.token_bytes(32)      # signs what a browser leaves with
        self._lock = threading.Lock()
        self._published: _Published | None = None
        self._failed = "", 0.0      # what was wrong, and until when that is the answer
        self._keys: tuple[jwk.KeySet, float] | None = None

    # Leaving

    def leave(self, to: str) -> tuple[str, str]:
        """Where to send the browser, and the cookie it takes along. ``to`` is the page it was
        after."""
        published = self.describe()
        state, nonce, verifier = (secrets.token_urlsafe(32) for _ in range(3))
        challenge = _b64(hashlib.sha256(verifier.encode()).digest())
        asked = urlencode({
            "response_type": "code", "client_id": self.settings.client_id,
            "redirect_uri": self.back, "scope": " ".join(self.settings.scopes), "state": state,
            "nonce": nonce, "code_challenge": challenge, "code_challenge_method": "S256"})
        sign = "&" if urlsplit(published.authorization).query else "?"
        return f"{published.authorization}{sign}{asked}", self._seal({
            "state": state, "nonce": nonce, "verifier": verifier, "to": own_page(to),
            "until": time.time() + PATIENCE})

    def _seal(self, taken: dict[str, Any]) -> str:
        text = _b64(json.dumps(taken).encode())
        return f"{text}.{_b64(hmac.digest(self._secret, text.encode(), 'sha256'))}"

    def _unseal(self, cookie: str) -> dict[str, Any] | None:
        text, _, seal = cookie.partition(".")
        good = _b64(hmac.digest(self._secret, text.encode(), "sha256"))
        if not hmac.compare_digest(seal.encode(), good.encode()):
            return None
        taken = json.loads(base64.urlsafe_b64decode(text + "=" * (-len(text) % 4)))
        return taken if taken["until"] > time.time() else None

    # Coming back

    def arrive(self, given: Mapping[str, str], cookie: str) -> tuple[Person, str, str]:
        """Who came back, the page they were after, and the statement about them."""
        taken = self._unseal(cookie)
        if taken is None or not hmac.compare_digest(given.get("state", "").encode(),
                                                    taken["state"].encode()):
            raise SignOnError("That sign-in took too long, or it wasn't started in this browser. "
                              "Start again")
        published = self.describe()
        if given.get("iss", None if published.names_itself else self.settings.issuer) != (
                self.settings.issuer):
            raise SignOnError("The answer isn't from the provider pyNSV asked")
        if "error" in given:
            said = given["error"] if re.fullmatch(r"[a-z_]{1,40}", given["error"]) else "no"
            raise SignOnError("Your identity provider didn't let you use pyNSV. "
                              f"What it said: {said}")
        if not given.get("code"):
            raise SignOnError("Your identity provider sent you back without a code")
        token = self._trade(published, given["code"], taken["verifier"])
        claims = self._verify(token, taken["nonce"])
        return _person(claims, self._role(claims)), taken["to"], token

    def goodbye(self, token: str) -> str | None:
        """Where to send a browser to sign out at the provider too. With the statement it knows
        whom it is about and needn't ask; without, it usually does. None if it has no such page,
        or is away."""
        try:
            to = self.describe().leaving
        except SignOnError:
            return None
        if not to:
            return None
        asked = {"client_id": self.settings.client_id,
                 "post_logout_redirect_uri": f"{self.address}{OUT}"}
        if 0 < len(token) <= LONG:
            asked["id_token_hint"] = token
        return f"{to}{'&' if urlsplit(to).query else '?'}{urlencode(asked)}"

    def _role(self, claims: Mapping[str, Any]) -> Role:
        """What somebody may do. In a group of each kind, the one that may do more counts."""
        groups = _groups(claims, self.settings.groups_claim)
        if groups & set(self.settings.operators):
            return "operator"
        if groups & set(self.settings.viewers):
            return "viewer"
        if not groups:
            raise SignOnError("Your identity provider doesn't say which groups you are in. It has "
                              f"to put them in the claim {self.settings.groups_claim}")
        raise SignOnError("You signed in, but none of your groups may use pyNSV. Ask whoever runs "
                          "it")

    def _trade(self, published: _Published, code: str, verifier: str) -> str:
        """The code for the signed statement."""
        name = self.settings.client_secret_env
        try:
            secret = logins.get(name)
        except logins.LoginError as exc:
            # The rest is in the audit log: it says where the files are.
            raise SignOnError("pyNSV can't read its logins. Tell whoever runs it") from exc
        if not secret:
            raise SignOnError(f"pyNSV has no secret for the identity provider. Set {name}, or put "
                              "it in the vault")
        fields = {"grant_type": "authorization_code", "code": code, "redirect_uri": self.back,
                  "code_verifier": verifier}
        headers = {"Accept": "application/json",
                   "Content-Type": "application/x-www-form-urlencoded"}
        if published.basic:
            pair = f"{quote_plus(self.settings.client_id)}:{quote_plus(secret)}"
            headers["Authorization"] = "Basic " + base64.b64encode(pair.encode()).decode()
        else:
            fields |= {"client_id": self.settings.client_id, "client_secret": secret}
        answer = self._json(urllib.request.Request(
            published.token, urlencode(fields).encode(), headers), "the sign-in")
        token = answer.get("id_token")
        if not isinstance(token, str):
            raise SignOnError("Your identity provider didn't say who you are. Does pyNSV's "
                              "client there have the scope openid?")
        return token

    def _verify(self, token: str, nonce: str) -> dict[str, Any]:
        """What the statement says, if it is a good one."""
        try:
            try:
                claims = jwt.decode(token, self._key_set(), algorithms=METHODS).claims
            except InvalidKeyIdError:       # the provider has new keys since
                claims = jwt.decode(token, self._key_set(again=True), algorithms=METHODS).claims
        except SignOnError:     # about the keys, and it says so better
            raise
        except (JoseError, ValueError, TypeError, KeyError) as exc:
            raise SignOnError("The signature of your identity provider isn't right "
                              f"({type(exc).__name__})") from None
        now, client = time.time(), self.settings.client_id
        audience = claims.get("aud")
        audience = audience if isinstance(audience, list) else [audience]
        if claims.get("iss") != self.settings.issuer:
            raise SignOnError("The answer is from another provider than the one pyNSV asked")
        if client not in audience or claims.get("azp", client) != client or (
                len(audience) > 1 and "azp" not in claims):
            raise SignOnError("The answer is meant for another program than pyNSV")
        if not _time(claims.get("exp")) or not _time(claims.get("iat")):
            raise SignOnError("The answer doesn't say how long it is good for")
        if claims["exp"] <= now - SKEW or claims["iat"] > now + SKEW:
            raise SignOnError("The answer isn't good at this time. Are the clocks of pyNSV and "
                              "of your identity provider right?")
        if not hmac.compare_digest(str(claims.get("nonce", "")).encode(), nonce.encode()):
            raise SignOnError("The answer belongs to another sign-in. Start again")
        if not isinstance(claims.get("sub"), str) or not claims["sub"]:
            raise SignOnError("The answer doesn't say who you are")
        return claims

    # What the provider publishes

    def describe(self) -> _Published:
        with self._lock:
            if self._published and self._published.until > time.time():
                return self._published
            if self._failed[1] > time.time():
                raise SignOnError(self._failed[0])
            try:
                self._published = self._described()
            except SignOnError as exc:
                self._failed = str(exc), time.time() + AGAIN
                raise
            return self._published

    def _described(self) -> _Published:
        issuer = self.settings.issuer
        said = self._json(urllib.request.Request(
            issuer.rstrip("/") + "/.well-known/openid-configuration"), "its description")
        if said.get("issuer") != issuer:
            raise SignOnError(f"The provider at {issuer} calls itself "
                              f"{str(said.get('issuer'))[:200]}. The issuer in pyNSV's "
                              "settings has to be exactly that")
        try:
            where = [web_address(str(said.get(f"{name}")), name).strip() for name in (
                "authorization_endpoint", "token_endpoint", "jwks_uri")]
        except ValueError as exc:
            raise SignOnError(f"The provider's description isn't right: {exc}") from None
        try:
            leaving = _with_query(said.get("end_session_endpoint"))
        except ValueError:
            leaving = ""
        ways = said.get("token_endpoint_auth_methods_supported") or ["client_secret_basic"]
        return _Published(
            *where, basic="client_secret_basic" in ways,
            names_itself=said.get("authorization_response_iss_parameter_supported") is True,
            leaving=leaving, until=time.time() + FRESH)

    def _key_set(self, again: bool = False) -> jwk.KeySet:
        published = self.describe()
        with self._lock:
            if self._keys and self._keys[1] > time.time() and not again:
                return self._keys[0]
            said = self._json(urllib.request.Request(published.keys_at), "its keys").get("keys")
            good = []
            for one in said if isinstance(said, list) else []:
                # Others it may have: for encryption, or of a kind this program doesn't know
                if isinstance(one, dict) and one.get("kty") in ("RSA", "EC", "OKP") and (
                        one.get("use", "sig") == "sig"):
                    try:
                        good.append(jwk.import_key(one))
                    except (JoseError, ValueError, TypeError, KeyError):
                        continue
            if not good:
                raise SignOnError("Your identity provider has no keys to check its answer with")
            self._keys = jwk.KeySet(good), time.time() + FRESH
            return self._keys[0]

    def _json(self, request: urllib.request.Request, what: str) -> dict[str, Any]:
        """An answer of the provider. What went wrong doesn't say more than a status: the rest
        could have something in it that isn't for the person in front of the browser."""
        try:
            with self._opener.open(request, timeout=10) as answer:
                raw = answer.read(MOST + 1)
            said = json.loads(raw) if len(raw) <= MOST else None
        except urllib.error.HTTPError as exc:
            with exc:
                raise SignOnError(f"Your identity provider refused {what} ({exc.code})") from None
        except ValueError:
            said = None
        except OSError as exc:
            raise SignOnError("pyNSV can't reach your identity provider: "
                              f"{getattr(exc, 'reason', None) or exc}") from None
        if not isinstance(said, dict):
            raise SignOnError(f"pyNSV can't read what your identity provider answered to {what}")
        return said


def _with_query(said: Any) -> str:
    """The page to sign out on. Some providers have a query in its address."""
    if not isinstance(said, str):
        return ""
    address = web_address(said.partition("?")[0], "the page to sign out on")
    return address + said[len(address):] if re.fullmatch(r"[\x21-\x7e]+", said) else ""


def own_page(to: str) -> str:
    """A page of ours to go on to, and never one of somebody else's site."""
    good = re.fullmatch(r"/(?!/)[\x21-\x7e]{0,1500}", to) and "\\" not in to
    return to if good and not to.startswith(("/sign", "/job")) else "/"


def _groups(claims: Mapping[str, Any], name: str) -> set[str]:
    """The groups in a claim. Its whole name comes first: some providers have dots in it."""
    found: Any = claims.get(name)
    if found is None:
        found = claims
        for part in name.split("."):
            found = found.get(part) if isinstance(found, dict) else None
    if isinstance(found, str):
        return {found}
    return {one for one in found if isinstance(one, str)} if isinstance(found, list) else set()


def _person(claims: Mapping[str, Any], role: Role) -> Person:
    names = (claims.get(name) for name in ("name", "preferred_username", "email", "sub"))
    shown = next(name for name in names if isinstance(name, str) and name.strip())
    return Person(claims["iss"], claims["sub"], " ".join(shown.split())[:80], role)


def _time(value: Any) -> bool:
    return (isinstance(value, int | float) and not isinstance(value, bool)
            and math.isfinite(value))


def _b64(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()
