"""An identity provider on this computer. It signs in whoever it is told to, and can be told to
get something wrong."""
import base64
import hashlib
import json
import secrets
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, unquote_plus, urlencode, urlsplit

from joserfc import jwk, jwt

CLIENT, SECRET = "pynsv", "s3cret/+&="


class Idp:
    def __init__(self, port=0):
        self.person = {"sub": "u-1", "name": "Ann Example", "groups": ["net-ops", "staff"]}
        self.claims = {}            # what to say instead in the next token
        self.header = {}
        self.described = {}         # what to say instead in the description
        self.signs = None           # another key to sign with
        self.token = None           # what to answer instead of a token
        self.asked = []             # the requests for a token
        self.fetched = []           # every path
        self.agents = set()         # what whoever asked calls itself
        self.codes = {}
        self.new_key("one")
        idp = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *_):
                pass

            def do_GET(self):
                idp.agents.add(self.headers["User-Agent"])
                idp.fetched.append(self.path)
                path, given = urlsplit(self.path).path, idp.fields(urlsplit(self.path).query)
                if path == "/.well-known/openid-configuration":
                    self.say(idp.description() | idp.described)
                elif path == "/keys":
                    self.say({"keys": idp.published})
                elif path == "/authorize":
                    self.send_response(303)
                    self.send_header("Location", idp.sign_in(given))
                    self.end_headers()
                else:
                    self.say({}, 404)

            def do_POST(self):
                idp.agents.add(self.headers["User-Agent"])
                size = int(self.headers["Content-Length"])
                given = idp.fields(self.rfile.read(size).decode())
                idp.asked.append((self.headers.get("Authorization"), given))
                self.say(*idp.trade(self.headers.get("Authorization"), given))

            def say(self, answer, status=200):
                raw = answer if isinstance(answer, bytes) else json.dumps(answer).encode()
                self.send_response(status)
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

        self.server = ThreadingHTTPServer(("127.0.0.1", port), Handler)
        self.issuer = f"http://127.0.0.1:{self.server.server_port}"
        threading.Thread(target=self.server.serve_forever, args=(0.01,), daemon=True).start()

    @staticmethod
    def fields(text):
        return {name: value[0] for name, value in parse_qs(text).items()}

    def new_key(self, kid):
        self.key = jwk.ECKey.generate_key("P-256", {"kid": kid, "use": "sig", "alg": "ES256"})
        self.published = [self.key.as_dict(private=False)]

    def description(self):
        return {"issuer": self.issuer, "authorization_endpoint": f"{self.issuer}/authorize",
                "token_endpoint": f"{self.issuer}/token", "jwks_uri": f"{self.issuer}/keys"}

    def sign_in(self, given):
        """Where the browser goes next. Nobody has to type anything here."""
        code = secrets.token_urlsafe(8)
        self.codes[code] = given
        return f"{given['redirect_uri']}?{urlencode({'code': code, 'state': given['state']})}"

    def trade(self, header, given):
        if self.token is not None:
            return self.token
        if header:
            pair = base64.b64decode(header.removeprefix("Basic ")).decode().split(":")
            client, secret = map(unquote_plus, pair)
        else:
            client, secret = given.get("client_id"), given.get("client_secret")
        left = self.codes.pop(given.get("code"), None)
        proof = hashlib.sha256(given.get("code_verifier", "").encode()).digest()
        if (client, secret) != (CLIENT, SECRET) or not left or (
                left["redirect_uri"] != given["redirect_uri"] or left["code_challenge"]
                != base64.urlsafe_b64encode(proof).rstrip(b"=").decode()):
            return {"error": "invalid_grant", "error_description": "SECRET-DETAIL"}, 400
        now = int(time.time())
        claims = {"iss": self.issuer, "aud": CLIENT, "iat": now, "exp": now + 300,
                  "nonce": left["nonce"]} | self.person | self.claims
        header = {"alg": "ES256", "kid": self.key.kid} | self.header
        signed = jwt.encode(header, {k: v for k, v in claims.items() if v is not None},
                            self.signs or self.key, algorithms=[header["alg"]])
        return {"id_token": signed, "access_token": "x", "token_type": "Bearer"}, 200

    def close(self):
        self.server.shutdown()
        self.server.server_close()
