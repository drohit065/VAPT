"""Log in with a test account's username and password at the start of a website scan, and again
every few minutes, and hand the scan the resulting request headers (Authorization: Bearer ...,
Cookie: ...). Everything after the login works exactly as with headers pasted by the operator.

Two kinds of login:
- api:  POST {"username": ..., "password": ...} as JSON; the token is taken from the JSON reply
        (access_token, token, jwt, ...) and/or the session cookies it sets.
- form: an HTML login page: read the form (hidden fields such as CSRF tokens included), fill in the
        username and password, submit it, and keep the session cookies.
- auto: form if the login URL serves an HTML page with a password field, else api.

Only the target hosts the operator confirmed are contacted, through dast.fetch (pinned, pre-validated
IPs). Credentials and the session values are added to the scan's scrub list as soon as they exist.
"""
from __future__ import annotations

import html.parser
import json
import re
import time
import urllib.parse

from . import dast

RELOGIN_SECONDS = 600
TOKEN_KEYS = ("access_token", "accessToken", "token", "jwt", "id_token", "idToken", "authToken", "auth_token",
              "bearerToken", "jwtToken", "sessionToken")
_USER_NAME = re.compile(r"user|email|login|account|mail|name", re.I)


class LoginError(Exception):
    pass


# ---------------------------------------------------------------- parsing

def find_token(obj, depth: int = 0) -> str | None:
    """The first token-like string under a well-known key, searched breadth-first a few levels deep."""
    if depth > 4:
        return None
    if isinstance(obj, dict):
        for k in TOKEN_KEYS:
            v = obj.get(k)
            if isinstance(v, str) and len(v) >= 16 and not re.search(r"\s", v):
                return v
        for v in obj.values():
            if isinstance(v, (dict, list)):
                t = find_token(v, depth + 1)
                if t:
                    return t
    elif isinstance(obj, list):
        for v in obj[:5]:
            t = find_token(v, depth + 1)
            if t:
                return t
    return None


def set_cookies(resp: dast.Resp) -> dict[str, str | None]:
    """name -> value from Set-Cookie headers; None for a cookie the server deletes."""
    out: dict[str, str | None] = {}
    for raw in resp.header_all("set-cookie"):
        first, _, attrs = raw.partition(";")
        name, sep, value = first.partition("=")
        name, value = name.strip(), value.strip()
        if not sep or not name:
            continue
        a = attrs.lower()
        deleted = (not value or re.search(r"max-age\s*=\s*(0|-\d+)\b", a)
                   or re.search(r"expires\s*=[^;]*19[0-9]{2}", a))
        out[name] = None if deleted else value
    return out


class _Forms(html.parser.HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.forms: list[dict] = []
        self._cur: dict | None = None

    def handle_starttag(self, tag, attrs):
        a = {k: (v or "") for k, v in attrs}
        if tag == "form":
            self._cur = {"action": a.get("action", ""), "method": (a.get("method") or "get").lower(), "inputs": []}
            self.forms.append(self._cur)
        elif tag == "input" and self._cur is not None and a.get("name"):
            self._cur["inputs"].append({"name": a["name"], "type": (a.get("type") or "text").lower(),
                                        "value": a.get("value", "")})

    def handle_endtag(self, tag):
        if tag == "form":
            self._cur = None


def find_login_form(page: str) -> dict | None:
    """The first form with a password field: {action, method, inputs, user, password}."""
    p = _Forms()
    try:
        p.feed(page)
    except Exception:  # malformed HTML: use what was parsed
        pass
    for f in p.forms:
        pw = next((i for i in f["inputs"] if i["type"] == "password"), None)
        if not pw:
            continue
        texts = [i for i in f["inputs"] if i["type"] in ("text", "email", "tel", "") and i is not pw]
        user = next((i for i in texts if _USER_NAME.search(i["name"])), texts[0] if texts else None)
        return {**f, "password": pw["name"], "user": user["name"] if user else None}
    return None


# ---------------------------------------------------------------- session

class Session:
    """A logged-in session for one test account. headers() logs in again when the session is older
    than RELOGIN_SECONDS, so long scans keep running authenticated."""

    def __init__(self, cfg: dict, username: str, password: str, targets: list, scrub: list[str],
                 label: str = "user A"):
        self.cfg, self.username, self.password, self.label = cfg, username, password, label
        self.scrub = scrub
        scrub.extend(v for v in (username, password) if v)
        self.hosts = {urllib.parse.urlsplit(t.url).netloc: t for t in targets}
        self._headers: dict[str, str] = {}
        self._at = 0.0
        self.kind_used = ""

    # -- network (target hosts only)
    def _fetch(self, url: str, method: str = "GET", headers: dict | None = None, body: bytes | None = None):
        t = self.hosts.get(urllib.parse.urlsplit(url).netloc)
        if t is None:
            raise LoginError(f"{url} is not on one of the scan targets.")
        try:
            return dast.fetch(url, t.ip, method=method, headers=headers, verify=t.verify, body=body)
        except Exception as e:
            raise LoginError(f"{url} could not be reached: {e.__class__.__name__}")

    def _follow(self, resp, jar: dict, headers: dict, hops: int = 3):
        """Follow same-target redirects with GET, collecting cookies on the way."""
        while resp.status in (301, 302, 303, 307, 308) and hops > 0 and resp.header("location"):
            url = urllib.parse.urljoin(resp.url, resp.header("location"))
            if urllib.parse.urlsplit(url).netloc not in self.hosts:
                break
            resp = self._fetch(url, headers={**headers, **_cookie_header(jar)})
            _merge(jar, set_cookies(resp))
            hops -= 1
        return resp

    # -- login kinds
    def _api(self) -> dict[str, str]:
        url = self.cfg["url"]
        fields = [self.cfg.get("user_field") or "username"]
        if not self.cfg.get("user_field"):
            fields.append("email")
        pf = self.cfg.get("pass_field") or "password"
        resp = None
        # JSON first, then form-encoded (FastAPI / OAuth2 password flow, Spring form login), each with
        # "username" and then "email". The next shape is tried only when the request shape was rejected
        # (400/415/422); a 401/403 is a wrong password, and repeating it would count towards a lockout.
        for uf in fields:
            for enc in ("json", "form"):
                if enc == "json":
                    body = json.dumps({uf: self.username, pf: self.password}).encode()
                    ctype = "application/json"
                else:
                    body = urllib.parse.urlencode({uf: self.username, pf: self.password}).encode()
                    ctype = "application/x-www-form-urlencoded"
                resp = self._fetch(url, "POST", {"Content-Type": ctype, "Accept": "application/json"}, body)
                if resp.status not in (400, 415, 422):
                    break
            if resp.status not in (400, 415, 422):
                break
        jar: dict = {}
        _merge(jar, set_cookies(resp))
        if resp.status >= 400:
            raise LoginError(f"API login at {url} failed: HTTP {resp.status}. Check the username and password, "
                             "the login URL (the API endpoint, e.g. /api/auth/login) and the field names.")
        token = None
        try:
            token = find_token(json.loads(resp.body.decode("utf-8", errors="replace")))
        except ValueError:
            pass
        token = token or _bearer(resp.header("authorization"))
        headers: dict[str, str] = {}
        if token:
            headers["Authorization"] = f"Bearer {token}"
        headers.update(_cookie_header(jar))
        if not headers:
            raise LoginError(f"API login at {url} answered HTTP {resp.status} but returned no token or session "
                             "cookie. Paste the session headers instead, or check the login URL.")
        return headers

    def _form(self, page_resp=None) -> dict[str, str]:
        url = self.cfg["url"]
        jar: dict = {}
        if page_resp is None:
            page_resp = self._fetch(url, headers={"Accept": "text/html"})
            _merge(jar, set_cookies(page_resp))
            page_resp = self._follow(page_resp, jar, {"Accept": "text/html"})
        else:
            _merge(jar, set_cookies(page_resp))
        form = find_login_form(page_resp.text) if page_resp.is_html else None
        if not form:
            raise LoginError(f"No HTML login form with a password field was found at {url}. For a single-page "
                             "app (React, Angular, Vue) choose 'API login' and enter the API login URL "
                             "(e.g. /api/auth/login).")
        user_field = self.cfg.get("user_field") or form["user"]
        pass_field = self.cfg.get("pass_field") or form["password"]
        if not user_field:
            raise LoginError(f"The login form at {url} has no username field; enter its field name.")
        data = [(i["name"], i["value"]) for i in form["inputs"]
                if i["name"] not in (user_field, pass_field) and i["type"] in ("hidden", "checkbox") and
                (i["type"] == "hidden" or i["value"])]
        data += [(user_field, self.username), (pass_field, self.password)]
        action = urllib.parse.urljoin(page_resp.url, form["action"] or page_resp.url)
        if urllib.parse.urlsplit(action).netloc not in self.hosts:
            raise LoginError("The login form submits to another host, which is not one of the scan targets.")
        method = "POST" if form["method"] == "post" else "GET"
        enc = urllib.parse.urlencode(data)
        if method == "GET":
            action += ("&" if "?" in action else "?") + enc
        resp = self._fetch(action, method, {"Content-Type": "application/x-www-form-urlencoded",
                                            "Referer": page_resp.url, **_cookie_header(jar)},
                           enc.encode() if method == "POST" else None)
        _merge(jar, set_cookies(resp))
        resp = self._follow(resp, jar, {"Accept": "text/html"})
        if resp.status in (401, 403) or (resp.is_html and find_login_form(resp.text)):
            raise LoginError(f"Form login at {url} failed (the login page came back, HTTP {resp.status}): check "
                             "the username and password.")
        if not jar:
            raise LoginError(f"Form login at {url} set no session cookie, so the scan cannot stay logged in.")
        return _cookie_header(jar)

    def _check(self, headers: dict) -> None:
        url = self.cfg.get("check_url")
        if not url:
            return
        r = self._fetch(url, headers={**headers, "Accept": "application/json, text/html"})
        loc = (r.header("location") or "").lower()
        if r.status in (401, 403) or (r.status in (301, 302, 303, 307, 308) and re.search(r"log.?in|sign.?in|auth",
                                                                                           loc)) \
                or (r.is_html and find_login_form(r.text)) or r.status >= 500:
            raise LoginError(f"Logged-in check failed: {url} answered HTTP {r.status} after logging in as "
                             f"{self.label}.")

    def login(self) -> dict[str, str]:
        kind = self.cfg.get("type") or "auto"
        if kind == "auto":
            page = self._fetch(self.cfg["url"], headers={"Accept": "text/html"})
            if page.status in (301, 302, 303, 307, 308):
                page = self._follow(page, {}, {"Accept": "text/html"})
            if page.is_html and find_login_form(page.text):
                kind, headers = "form", self._form(page)
            else:
                kind, headers = "api", self._api()
        else:
            headers = self._form() if kind == "form" else self._api()
        self._check(headers)
        self.kind_used = kind
        self.scrub.extend(v.split(" ", 1)[-1] for v in headers.values())
        self.scrub.extend(p.split("=", 1)[1] for v in headers.values() for p in v.split("; ") if "=" in p)
        self._headers, self._at = headers, time.monotonic()
        return dict(headers)

    def headers(self) -> dict[str, str]:
        if not self._headers or time.monotonic() - self._at >= RELOGIN_SECONDS:
            return self.login()
        return dict(self._headers)


def _merge(jar: dict, new: dict) -> None:
    for k, v in new.items():
        if v is None:
            jar.pop(k, None)
        else:
            jar[k] = v


def _cookie_header(jar: dict) -> dict[str, str]:
    return {"Cookie": "; ".join(f"{k}={v}" for k, v in jar.items())} if jar else {}


def _bearer(value: str | None) -> str | None:
    m = re.match(r"(?i)bearer\s+(\S{16,})", value or "")
    return m.group(1) if m else None
