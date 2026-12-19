"""Input validation and secret handling shared by the API and the worker."""
import ipaddress
import re
import socket
from urllib.parse import urlsplit, urlunsplit

from cryptography.fernet import Fernet, InvalidToken

from .config import get_settings

# ---------------------------------------------------------------- Git URLs

_HOST_RE = re.compile(r"^[A-Za-z0-9.-]{1,253}$")
_PATH_RE = re.compile(r"^/[A-Za-z0-9._~/%+-]{1,500}$")
_BRANCH_RE = re.compile(r"^[A-Za-z0-9._/+-]{1,200}$")


class ValidationError(ValueError):
    pass


def validate_git_url(url: str) -> str:
    """Return a normalised http(s) Git URL or raise ValidationError.

    Rules: https:// or http://, host name (no IP literals), no embedded credentials, no query
    or fragment, conservative character set. Never passed to a shell. Access tokens are only
    ever sent over https:// (see git_url_allows_token).
    """
    url = (url or "").strip()
    if not url or len(url) > 1000 or any(c.isspace() for c in url):
        raise ValidationError("Enter a Git repository URL.")
    parts = urlsplit(url)
    scheme = parts.scheme.lower()
    if scheme not in ("https", "http"):
        raise ValidationError("Only https:// and http:// Git URLs are allowed.")
    if parts.username or parts.password or "@" in parts.netloc:
        raise ValidationError("Do not put credentials in the URL. Use the access token field.")
    if parts.query or parts.fragment:
        raise ValidationError("The URL must not contain a query string or fragment.")
    host = (parts.hostname or "").lower()
    if not host or not _HOST_RE.match(host) or host.startswith("-") or "." not in host:
        raise ValidationError("The URL must contain a valid host name.")
    try:
        ipaddress.ip_address(host)
        is_ip = True
    except ValueError:
        is_ip = False
    if is_ip:
        raise ValidationError("Use a host name, not an IP address.")
    port = parts.port  # raises ValueError on garbage
    if not _PATH_RE.match(parts.path or "") or ".." in parts.path:
        raise ValidationError("The URL path is not a valid repository path.")
    default_port = 443 if scheme == "https" else 80
    netloc = host if port in (None, default_port) else f"{host}:{port}"
    path = parts.path.rstrip("/")
    return urlunsplit((scheme, netloc, path, "", ""))


def git_url_allows_token(url: str) -> bool:
    """A token would travel unencrypted over http://: by default it is only used with https://
    (an http:// URL needs the user's explicit confirmation)."""
    return urlsplit(url).scheme.lower() == "https"


def assert_public_host(url: str) -> list[str]:
    """Block clones from private, loopback, link-local (cloud metadata) and reserved ranges.
    Returns the validated addresses so the caller can pin the connection to them."""
    host = urlsplit(url).hostname or ""
    try:
        infos = socket.getaddrinfo(host, 443, proto=socket.IPPROTO_TCP)
    except socket.gaierror:
        raise ValidationError(f"Could not resolve host {host}.")
    ips: list[str] = []
    for info in infos:
        ip = ipaddress.ip_address(info[4][0])
        if not ip.is_global:
            raise ValidationError("The repository host resolves to a private or internal address.")
        if str(ip) not in ips:
            ips.append(str(ip))
    return ips


# ---------------------------------------------------------------- Live URL targets (DAST)

MAX_TARGETS = 5


def validate_target_url(url: str) -> str:
    """Return a normalised http(s) URL for a live scan target or raise ValidationError.

    Host names and public IP literals are allowed; credentials, fragments, whitespace and
    control characters are not. Never passed to a shell.
    """
    url = (url or "").strip()
    if not url or len(url) > 2000:
        raise ValidationError("Enter a target URL.")
    if any(not (0x21 <= ord(c) <= 0x7E) for c in url):
        raise ValidationError(f"The URL contains spaces or characters that are not allowed: {url[:100]}")
    parts = urlsplit(url)
    if parts.scheme.lower() not in ("http", "https"):
        raise ValidationError(f"Only http:// and https:// URLs can be scanned: {url[:100]}")
    if parts.username or parts.password or "@" in parts.netloc:
        raise ValidationError("Do not put credentials in the URL.")
    host = (parts.hostname or "").lower()
    if not host:
        raise ValidationError(f"The URL must contain a host name: {url[:100]}")
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        ip = None
    if ip is not None:
        if not ip.is_global:
            raise ValidationError("Private, loopback and link-local addresses cannot be scanned.")
    elif not _HOST_RE.match(host) or host.startswith("-") or "." not in host:
        raise ValidationError(f"The URL must contain a valid host name: {url[:100]}")
    port = parts.port  # raises ValueError on garbage
    scheme = parts.scheme.lower()
    default = 443 if scheme == "https" else 80
    hostpart = f"[{host}]" if ip is not None and ip.version == 6 else host
    netloc = hostpart if port in (None, default) else f"{hostpart}:{port}"
    return urlunsplit((scheme, netloc, parts.path or "/", parts.query, ""))


def validate_targets(raw: str | None) -> list[str]:
    """One URL per line (or comma separated), de-duplicated, at most MAX_TARGETS."""
    items = [x.strip() for x in re.split(r"[\n,]", raw or "") if x.strip()]
    if not items:
        raise ValidationError("Enter at least one URL to scan.")
    urls: list[str] = []
    for item in items:
        u = validate_target_url(item)
        if u not in urls:
            urls.append(u)
    if len(urls) > MAX_TARGETS:
        raise ValidationError(f"Scan at most {MAX_TARGETS} URLs at a time.")
    return urls


def assert_public_target(url: str) -> list[str]:
    """Resolve the target and return its addresses; refuse anything non-public (SSRF guard)."""
    parts = urlsplit(url)
    host = parts.hostname or ""
    port = parts.port or (443 if parts.scheme == "https" else 80)
    try:
        infos = socket.getaddrinfo(host, port, proto=socket.IPPROTO_TCP)
    except socket.gaierror:
        raise ValidationError(f"Could not resolve host {host}.")
    ips: list[str] = []
    for info in infos:
        ip = ipaddress.ip_address(info[4][0])
        if not ip.is_global:
            raise ValidationError(f"{host} resolves to a private or internal address; it cannot be scanned.")
        if str(ip) not in ips:
            ips.append(str(ip))
    return ips


_HEADER_NAME = re.compile(r"^[A-Za-z0-9-]{1,64}$")
_FORBIDDEN_HEADERS = {"host", "content-length", "transfer-encoding", "connection", "upgrade", "te",
                      "proxy-authorization", "expect"}
MAX_ENDPOINTS = 50


def parse_auth_headers(raw: str | None) -> dict[str, str]:
    """'Name: value' per line -> dict. Used for authenticated scanning (e.g. Authorization, Cookie)."""
    headers: dict[str, str] = {}
    for line in (raw or "").splitlines():
        line = line.strip()
        if not line:
            continue
        if ":" not in line:
            raise ValidationError("Each authentication line must look like 'Header-Name: value'.")
        name, value = (x.strip() for x in line.split(":", 1))
        if not _HEADER_NAME.match(name) or name.lower() in _FORBIDDEN_HEADERS:
            raise ValidationError(f"Header name not allowed: {name[:64]}")
        if not value or len(value) > 8000 or any(ord(c) < 0x20 or ord(c) == 0x7F for c in value):
            raise ValidationError(f"Invalid value for header {name}.")
        headers[name] = value
    if len(headers) > 5:
        raise ValidationError("Use at most 5 authentication headers per user.")
    return headers


def validate_endpoints(raw: str | None, targets: list[str]) -> list[str]:
    """Endpoints for the access-control check: full URLs or paths relative to the first target.
    Every endpoint must be on one of the target hosts (the operator confirmed authorisation for those)."""
    hosts = {urlsplit(t).netloc for t in targets}
    base = urlsplit(targets[0])
    out: list[str] = []
    for item in re.split(r"[\n,]", raw or ""):
        item = item.strip()
        if not item:
            continue
        if item.startswith("/"):
            item = urlunsplit((base.scheme, base.netloc, "", "", "")) + item
        url = validate_target_url(item)
        if urlsplit(url).netloc not in hosts:
            raise ValidationError(f"Endpoint is not on one of the target hosts: {item[:100]}")
        if url not in out:
            out.append(url)
    if len(out) > MAX_ENDPOINTS:
        raise ValidationError(f"Use at most {MAX_ENDPOINTS} endpoints.")
    return out


LOGIN_TYPES = ("auto", "api", "form")
_FIELD_NAME = re.compile(r"^[A-Za-z0-9_.\-\[\]]{1,100}$")


def parse_login(targets: list[str], url: str | None, kind: str | None, user_a: str | None, pass_a: str | None,
                user_b: str | None = None, pass_b: str | None = None, user_field: str | None = None,
                pass_field: str | None = None, check_url: str | None = None) -> dict | None:
    """Username/password login settings for a website scan, or None when no login was entered.
    The login URL and the logged-in check URL must be on one of the target hosts."""
    url, user_a, pass_a = (url or "").strip(), (user_a or "").strip(), pass_a or ""
    user_b, pass_b = (user_b or "").strip(), pass_b or ""
    if not (url or user_a or pass_a or user_b or pass_b):
        return None
    if not url:
        raise ValidationError("Enter the login URL.")
    if not user_a or not pass_a:
        raise ValidationError("Enter user A's username and password for the login.")
    if bool(user_b) != bool(pass_b):
        raise ValidationError("Enter both user B's username and password, or neither.")
    if any(len(x) > 500 for x in (user_a, user_b)) or any(len(x) > 1000 for x in (pass_a, pass_b)):
        raise ValidationError("The login username or password is too long.")
    kind = (kind or "auto").strip().lower()
    if kind not in LOGIN_TYPES:
        raise ValidationError("Login type must be auto, api or form.")
    fields = {}
    for name, val in (("user_field", user_field), ("pass_field", pass_field)):
        val = (val or "").strip()
        if val and not _FIELD_NAME.match(val):
            raise ValidationError("Login field names may contain only letters, digits, _ . - [ ].")
        fields[name] = val or None
    login_url = validate_endpoints(url, targets)[0]
    check = validate_endpoints(check_url, targets)[:1]
    return {"cfg": {"url": login_url, "type": kind, **fields, "check_url": check[0] if check else None},
            "a": {"u": user_a, "p": pass_a}, "b": {"u": user_b, "p": pass_b} if user_b else None}


# ---------------------------------------------------------------- container images

_IMAGE_RE = re.compile(
    r"^(?:(?P<registry>[A-Za-z0-9.-]+(?::\d{1,5})?)/)?"
    r"(?P<repo>[a-z0-9]+(?:(?:[._]|__|-+)[a-z0-9]+)*(?:/[a-z0-9]+(?:(?:[._]|__|-+)[a-z0-9]+)*)*)"
    r"(?::(?P<tag>[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}))?"
    r"(?:@(?P<digest>sha256:[a-f0-9]{64}))?$"
)


def parse_image_ref(ref: str) -> dict:
    """Validate a container image reference. Returns {ref, registry, repo, tag, digest}.
    A first path component with '.', ':' or 'localhost' is a registry host; it must be public."""
    ref = (ref or "").strip()
    if not ref or len(ref) > 500 or ref.startswith("-"):
        raise ValidationError("Enter an image reference, e.g. nginx:1.27 or ghcr.io/org/app:1.2.")
    m = _IMAGE_RE.match(ref)
    if not m:
        raise ValidationError("That is not a valid image reference (e.g. nginx:1.27, ghcr.io/org/app:1.2).")
    registry, repo = m.group("registry"), m.group("repo")
    if registry and not ("." in registry or ":" in registry or registry == "localhost"):
        # e.g. "library/nginx": the first component is part of the repository, which must be lowercase
        if not re.fullmatch(r"[a-z0-9]+(?:(?:[._]|__|-+)[a-z0-9]+)*", registry):
            raise ValidationError("Image repository names must be lowercase.")
        repo, registry = f"{registry}/{repo}", None
    if registry:
        host = registry.split(":")[0].lower()
        if host == "localhost":
            raise ValidationError("Local registries cannot be scanned.")
        try:
            ip = ipaddress.ip_address(host)
        except ValueError:
            ip = None
        if ip is not None and not ip.is_global:
            raise ValidationError("Private registry addresses cannot be scanned.")
    return {"ref": ref, "registry": registry or "docker.io", "repo": repo,
            "tag": m.group("tag") or ("" if m.group("digest") else "latest"), "digest": m.group("digest")}


def assert_public_registry(info: dict) -> None:
    host = info["registry"]
    if host == "docker.io":
        return
    assert_public_target(f"https://{host}/")


def target_project_name(urls: list[str]) -> str:
    first = urlsplit(urls[0]).hostname or "website"
    return first if len(urls) == 1 else f"{first} (+{len(urls) - 1})"


def validate_branch(branch: str | None) -> str | None:
    branch = (branch or "").strip()
    if not branch:
        return None
    if (
        not _BRANCH_RE.match(branch)
        or branch.startswith(("-", "/", "."))
        or branch.endswith(("/", ".", ".lock"))
        or ".." in branch
        or "//" in branch
    ):
        raise ValidationError("Branch name contains characters that are not allowed.")
    return branch


def project_name_from_url(url: str) -> str:
    name = urlsplit(url).path.rstrip("/").rsplit("/", 1)[-1]
    if name.endswith(".git"):
        name = name[:-4]
    return name or urlsplit(url).hostname or "repository"


def canonical_repo_source(url: str) -> str:
    """Key used to group scans of the same repository into one project."""
    return url[:-4] if url.endswith(".git") else url


# ---------------------------------------------------------------- Tokens


def _fernet() -> Fernet:
    key = get_settings().token_encryption_key.strip()
    if not key or key.startswith("replace-with"):
        raise RuntimeError("TOKEN_ENCRYPTION_KEY is not configured")
    return Fernet(key.encode())


def encrypt_token(token: str) -> bytes:
    return _fernet().encrypt(token.encode())


def decrypt_token(blob: bytes) -> str:
    try:
        return _fernet().decrypt(blob).decode()
    except InvalidToken:
        raise RuntimeError("Stored Git token could not be decrypted (TOKEN_ENCRYPTION_KEY changed?)")


def scrub(text: str, *secrets: str | None) -> str:
    """Remove secrets from text that may be logged or stored (e.g. git stderr)."""
    text = text or ""
    for s in secrets:
        if s:
            text = text.replace(s, "***")
    # Also mask any credentials that slipped into a URL.
    return re.sub(r"(https?://)[^/@\s]+@", r"\1***@", text)
