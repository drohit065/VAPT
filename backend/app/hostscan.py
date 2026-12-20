"""Server / IP scans: parsing targets and deciding which addresses may be scanned.

Rules
- Public addresses and host names may always be scanned (the operator confirms authorisation).
- Private / internal addresses (10.x, 172.16-31.x, 192.168.x, 100.64.x, fc00::/7 ...) only when an admin
  has added a covering range in Settings -> Server scans.
- Never: loopback, link-local (incl. the cloud metadata address 169.254.169.254), multicast, reserved,
  unspecified, and the networks the scanner itself is attached to (its own database and services).
- At most MAX_ADDRESSES addresses per scan; CIDR ranges are limited to /24 (IPv4) and /120 (IPv6).

Pure functions are unit tested; `own_networks` reads /proc/net/route of the running container.
"""
from __future__ import annotations

import ipaddress
import re
import socket

from .security import ValidationError

MAX_ENTRIES = 32
MAX_ADDRESSES = 64
MAX_RANGES = 20
_HOST_RE = re.compile(r"^(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$")

ALWAYS_BLOCKED = [ipaddress.ip_network(n) for n in (
    "0.0.0.0/8", "127.0.0.0/8", "169.254.0.0/16", "224.0.0.0/4", "240.0.0.0/4",
    "::/128", "::1/128", "fe80::/10", "ff00::/8", "::ffff:0:0/96",
)]


def _blocked_reason(ip: ipaddress._BaseAddress) -> str | None:
    if any(ip in n for n in ALWAYS_BLOCKED) or ip.is_loopback or ip.is_link_local or ip.is_multicast \
            or ip.is_unspecified or ip.is_reserved:
        return "loopback, link-local, multicast and reserved addresses (incl. the cloud metadata address) are never scanned"
    return None


def parse_ranges(raw: str | list | None) -> list[str]:
    """Admin allow-list of private ranges. Returns normalised CIDR strings or raises ValidationError."""
    items = raw if isinstance(raw, list) else re.split(r"[\s,]+", raw or "")
    out: list[str] = []
    for item in (i.strip() for i in items):
        if not item:
            continue
        try:
            net = ipaddress.ip_network(item, strict=False)
        except ValueError:
            raise ValidationError(f"Not a valid IP range: {item[:60]}. Use CIDR notation, e.g. 10.0.1.0/24.")
        if net.version == 4 and net.prefixlen < 8 or net.version == 6 and net.prefixlen < 32:
            raise ValidationError(f"{net} is too large. Use /8 or smaller for IPv4 (/32 or smaller for IPv6).")
        if net.is_global or not (net.is_private or net.network_address in ipaddress.ip_network("100.64.0.0/10")):
            raise ValidationError(f"{net} is not a private range. Public addresses never need to be allowed here.")
        if any(net.overlaps(b) for b in ALWAYS_BLOCKED) or net.network_address.is_loopback \
                or net.network_address.is_link_local:
            raise ValidationError(f"{net} includes loopback or link-local addresses, which are never scanned.")
        if str(net) not in out:
            out.append(str(net))
    if len(out) > MAX_RANGES:
        raise ValidationError(f"At most {MAX_RANGES} ranges.")
    return out


def own_networks(route_file: str = "/proc/net/route") -> list[ipaddress.IPv4Network]:
    """IPv4 networks this container is directly attached to (its Docker networks)."""
    nets = []
    try:
        with open(route_file) as fh:
            next(fh, None)
            for line in fh:
                f = line.split()
                if len(f) < 8:
                    continue
                dest, mask = int(f[1], 16), int(f[7], 16)
                if dest == 0 or mask == 0:
                    continue  # default route
                to_ip = lambda v: ipaddress.IPv4Address(socket.ntohl(v))  # noqa: E731
                prefix = bin(mask).count("1")
                nets.append(ipaddress.ip_network(f"{to_ip(dest)}/{prefix}", strict=False))
    except OSError:
        pass
    return nets


def parse_targets(raw: str | None) -> list[str]:
    """Split and normalise the target list: IPs, CIDR ranges and host names."""
    items = [i.strip().lower() for i in re.split(r"[\s,;]+", raw or "") if i.strip()]
    if not items:
        raise ValidationError("Enter at least one IP address, range or host name.")
    if len(items) > MAX_ENTRIES:
        raise ValidationError(f"At most {MAX_ENTRIES} targets per scan.")
    out: list[str] = []
    for item in items:
        if "://" in item or "/" in item and not re.match(r"^[0-9a-f:.]+/\d{1,3}$", item):
            raise ValidationError(f"{item[:80]}: enter an IP address, a range like 10.0.1.0/28 or a host name "
                                  "(no http:// and no paths). Use the Website / API scan for URLs.")
        if "/" in item:
            try:
                net = ipaddress.ip_network(item, strict=False)
            except ValueError:
                raise ValidationError(f"Not a valid IP range: {item[:80]}")
            if net.version == 4 and net.prefixlen < 24 or net.version == 6 and net.prefixlen < 120:
                raise ValidationError(f"{item}: ranges can be at most /24 (IPv4) or /120 (IPv6).")
            norm = str(net)
        else:
            try:
                norm = str(ipaddress.ip_address(item))
            except ValueError:
                if not _HOST_RE.match(item):
                    raise ValidationError(f"Not a valid IP address or host name: {item[:80]}")
                norm = item
        if norm not in out:
            out.append(norm)
    return out


def _addresses(entry: str, resolver) -> list[ipaddress._BaseAddress]:
    if "/" in entry:
        net = ipaddress.ip_network(entry, strict=False)
        hosts = list(net.hosts()) if net.num_addresses > 2 else list(net)
        return hosts
    try:
        return [ipaddress.ip_address(entry)]
    except ValueError:
        pass
    try:
        infos = resolver(entry)
    except OSError:
        raise ValidationError(f"{entry} could not be resolved.")
    ips = []
    for info in infos:
        ip = ipaddress.ip_address(info[4][0].split("%")[0])
        if ip not in ips:
            ips.append(ip)
    if not ips:
        raise ValidationError(f"{entry} could not be resolved.")
    return ips


def _default_resolver(host: str):
    return socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)


def resolve_targets(entries: list[str], allowed_private: list[str], blocked_nets: list | None = None,
                    resolver=_default_resolver) -> list[dict]:
    """[{"target": entry, "ip": "1.2.3.4", "private": bool}] for every address to scan, or ValidationError."""
    allowed = [ipaddress.ip_network(n) for n in allowed_private or []]
    blocked = list(blocked_nets or [])
    out: list[dict] = []
    seen: set[str] = set()
    for entry in entries:
        for ip in _addresses(entry, resolver):
            reason = _blocked_reason(ip)
            if reason:
                raise ValidationError(f"{entry} ({ip}): {reason}.")
            if any(ip in n for n in blocked):
                raise ValidationError(f"{entry} ({ip}) is on the scanner's own internal network and cannot be scanned.")
            private = not ip.is_global
            if private and not any(ip in n for n in allowed):
                raise ValidationError(
                    f"{entry} ({ip}) is a private / internal address. An admin must allow its range in "
                    "Settings -> Server scans before it can be scanned.")
            if str(ip) in seen:
                continue
            seen.add(str(ip))
            out.append({"target": entry, "ip": str(ip), "private": private})
            if len(out) > MAX_ADDRESSES:
                raise ValidationError(f"Too many addresses: at most {MAX_ADDRESSES} per scan. Use smaller ranges.")
    return out


def project_name(entries: list[str]) -> str:
    first = entries[0]
    return first if len(entries) == 1 else f"{first} +{len(entries) - 1}"


INTERNET_PROBES = (("1.1.1.1", 443), ("8.8.8.8", 443), ("9.9.9.9", 443))


def internet_reachable(probes=INTERNET_PROBES, timeout: float = 4.0, connect=socket.create_connection) -> bool:
    """True if this scanner can open a TCP connection to at least one well-known public address."""
    for host, port in probes:
        try:
            connect((host, port), timeout).close()
            return True
        except OSError:
            continue
    return False


NO_INTERNET = ("This scanner has no internet access, so public addresses cannot be reached and every port would "
               "look closed. Fix the scanner server's outbound network (or scan from a server that has internet "
               "access) and run the scan again.")
