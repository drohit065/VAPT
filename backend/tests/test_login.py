"""Username/password login for website scans, against a local test server (fake accounts)."""
import json
import threading
import urllib.parse
from dataclasses import dataclass
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from app.security import ValidationError, parse_login
from app.worker import login as login_mod

TOKEN = "eyJfake.test.token-0123456789abcdef"
SESSION = "sess-0123456789abcdef"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _send(self, status, body=b"", ctype="text/html", headers=()):
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        for k, v in headers:
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _body(self):
        return self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode()

    def do_GET(self):
        if self.path == "/login":
            self._send(200, b'<html><form method="post" action="/do-login">'
                            b'<input type="hidden" name="_csrf" value="csrf123">'
                            b'<input type="text" name="email"><input type="password" name="pwd">'
                            b'</form></html>', headers=[("Set-Cookie", "PRE=1; Path=/")])
        elif self.path == "/app":
            self._send(200, b'<html><div id="root"></div></html>')
        elif self.path == "/api/me":
            ok = self.headers.get("Authorization") == f"Bearer {TOKEN}" or f"SID={SESSION}" in (
                self.headers.get("Cookie") or "")
            self._send(200 if ok else 401, b'{"id": 1}', "application/json")
        elif self.path == "/home":
            self._send(200, b"<html>welcome</html>")
        else:
            self._send(404)

    def do_POST(self):
        body = self._body()
        if self.path == "/api/auth/login":
            data = json.loads(body)
            if data.get("username") == "alice" and data.get("password") == "Secret-1":
                self._send(200, json.dumps({"data": {"accessToken": TOKEN}}).encode(), "application/json")
            else:
                self._send(401, b'{"error": "bad"}', "application/json")
        elif self.path == "/api/oauth/login":  # FastAPI OAuth2PasswordRequestForm: form-encoded only
            if (self.headers.get("Content-Type") or "").startswith("application/json"):
                return self._send(422, b'{"detail": "field required"}', "application/json")
            f = dict(urllib.parse.parse_qsl(body))
            ok = f.get("username") == "carol" and f.get("password") == "Secret-3"
            self._send(200 if ok else 401, json.dumps({"access_token": TOKEN} if ok else {"detail": "bad"}).encode(),
                       "application/json")
        elif self.path == "/do-login":
            f = dict(urllib.parse.parse_qsl(body))
            if f.get("_csrf") == "csrf123" and f.get("email") == "bob" and f.get("pwd") == "Secret-2" \
                    and "PRE=1" in (self.headers.get("Cookie") or ""):
                self._send(302, headers=[("Location", "/home"), ("Set-Cookie", f"SID={SESSION}; HttpOnly")])
            else:
                self.path = "/login"
                self.do_GET()
        else:
            self._send(404)


@dataclass
class T:
    url: str
    ip: str = "127.0.0.1"
    verify: bool = False


@pytest.fixture(scope="module")
def server():
    srv = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{srv.server_address[1]}"
    srv.shutdown()


def session(base, path, user, pw, kind="auto", check=None, scrub=None):
    cfg = {"url": base + path, "type": kind, "user_field": None, "pass_field": None,
           "check_url": base + check if check else None}
    return login_mod.Session(cfg, user, pw, [T(base + "/")], scrub if scrub is not None else [])


def test_api_login_finds_nested_token(server):
    scrub = []
    s = session(server, "/api/auth/login", "alice", "Secret-1", check="/api/me", scrub=scrub)
    assert s.headers() == {"Authorization": f"Bearer {TOKEN}"}
    assert s.kind_used == "api"
    assert TOKEN in scrub and "Secret-1" in scrub


def test_form_login_with_csrf_and_cookies(server):
    s = session(server, "/login", "bob", "Secret-2", check="/api/me")
    h = s.headers()
    assert s.kind_used == "form" and f"SID={SESSION}" in h["Cookie"]


def test_api_login_falls_back_to_form_encoding(server):
    s = session(server, "/api/oauth/login", "carol", "Secret-3", kind="api", check="/api/me")
    assert s.headers() == {"Authorization": f"Bearer {TOKEN}"}
    with pytest.raises(login_mod.LoginError, match="HTTP 401"):
        session(server, "/api/oauth/login", "carol", "wrong", kind="api").headers()


def test_wrong_password_is_a_clear_error(server):
    with pytest.raises(login_mod.LoginError, match="HTTP 401"):
        session(server, "/api/auth/login", "alice", "nope", kind="api").headers()
    with pytest.raises(login_mod.LoginError, match="login page came back"):
        session(server, "/login", "bob", "nope", kind="form").headers()


def test_spa_page_points_to_api_login(server):
    with pytest.raises(login_mod.LoginError, match="API login URL"):
        session(server, "/app", "bob", "x", kind="form").headers()


def test_relogin_after_session_age(server, monkeypatch):
    s = session(server, "/api/auth/login", "alice", "Secret-1")
    s.headers()
    calls = []
    monkeypatch.setattr(s, "login", lambda: calls.append(1) or {"Authorization": "x"})
    s.headers()
    assert not calls
    s._at -= login_mod.RELOGIN_SECONDS + 1
    s.headers()
    assert calls == [1]


def test_login_only_contacts_targets(server):
    cfg = {"url": "http://elsewhere.example/login", "type": "api", "check_url": None}
    with pytest.raises(login_mod.LoginError, match="not on one of the scan targets"):
        login_mod.Session(cfg, "a", "b", [T(server + "/")], []).headers()


def test_parse_login_validation():
    targets = ["https://app.example.com"]
    assert parse_login(targets, "", "", "", "") is None
    got = parse_login(targets, "/api/auth/login", "api", "alice", "pw", check_url="/api/me")
    assert got["cfg"]["url"] == "https://app.example.com/api/auth/login"
    assert got["cfg"]["check_url"] == "https://app.example.com/api/me" and got["b"] is None
    for bad in [("https://other.example.com/login", "api", "a", "p"), ("/login", "api", "a", ""),
                ("/login", "weird", "a", "p")]:
        with pytest.raises(ValidationError):
            parse_login(targets, *bad)
