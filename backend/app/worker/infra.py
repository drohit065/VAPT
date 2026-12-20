"""Infrastructure checks with nmap: TLS protocols/ciphers and open ports / exposed services.

nmap always targets the IP address that was validated as public for the target host (never a name
it would resolve again), runs as an unprivileged TCP connect scan (-sT) and writes XML that is
parsed here. Parsing functions are pure and unit tested.
"""
from __future__ import annotations

import os
import xml.etree.ElementTree as ET
from urllib.parse import urlsplit

from ..knowledge import A02, A05
from ..normalize import make_finding

# port -> (service, severity, why it matters)
RISKY_PORTS = {
    21: ("FTP", "High", "FTP sends credentials and data unencrypted and is a frequent brute-force target."),
    23: ("Telnet", "High", "Telnet sends credentials in clear text and should never face the internet."),
    135: ("MS RPC", "High", "Windows RPC exposed to the internet is a common entry point for worms."),
    139: ("NetBIOS/SMB", "High", "SMB exposed to the internet enables ransomware-style exploits (e.g. EternalBlue)."),
    445: ("SMB", "High", "SMB exposed to the internet enables ransomware-style exploits (e.g. EternalBlue)."),
    1433: ("Microsoft SQL Server", "High", "A database port open to the internet invites brute force and exploits."),
    1521: ("Oracle DB", "High", "A database port open to the internet invites brute force and exploits."),
    2375: ("Docker API (no TLS)", "Critical", "An unauthenticated Docker API gives full control of the host."),
    2376: ("Docker API (TLS)", "Medium", "The Docker API should only be reachable from management networks."),
    2379: ("etcd", "Critical", "etcd often holds cluster secrets and may allow unauthenticated reads/writes."),
    3306: ("MySQL", "High", "A database port open to the internet invites brute force and exploits."),
    3389: ("RDP", "High", "RDP exposed to the internet is a top ransomware entry point (brute force, BlueKeep)."),
    5432: ("PostgreSQL", "High", "A database port open to the internet invites brute force and exploits."),
    5601: ("Kibana", "Medium", "Kibana can expose log data and has had remote code execution flaws."),
    5672: ("RabbitMQ", "Medium", "Message brokers should not be reachable from the internet."),
    5900: ("VNC", "High", "VNC often has weak or no authentication and gives full desktop control."),
    5984: ("CouchDB", "High", "CouchDB has had unauthenticated admin and RCE flaws."),
    6379: ("Redis", "High", "Redis frequently runs without authentication; exposed instances are hijacked within hours."),
    6443: ("Kubernetes API", "High", "The Kubernetes API server should only be reachable from trusted networks."),
    8500: ("Consul", "High", "Consul's HTTP API can allow remote command execution when exposed."),
    9090: ("Prometheus", "Medium", "Prometheus exposes internal metrics, hostnames and sometimes secrets."),
    9200: ("Elasticsearch", "High", "Elasticsearch without authentication leaks all indexed data."),
    9300: ("Elasticsearch transport", "High", "The Elasticsearch transport port should never face the internet."),
    10250: ("Kubelet", "High", "An exposed kubelet can allow command execution in pods."),
    11211: ("Memcached", "High", "Exposed memcached leaks cached data and is abused for DDoS amplification."),
    15672: ("RabbitMQ management", "Medium", "Admin consoles should not be reachable from the internet."),
    27017: ("MongoDB", "High", "MongoDB without authentication has caused many mass data leaks."),
    22: ("SSH", "Low", "SSH is exposed to the internet; make sure only key-based login is allowed and limit source IPs."),
}
WEB_PORTS = {80, 443}
# Well-known ports 1-1024, every port in RISKY_PORTS (several, e.g. Redis 6379 or MongoDB 27017, are not in
# nmap's "top 1000") and common alternative web / admin ports.
PORT_SPEC = ",".join(["1-1024", "3000", "5000", "7001", "8000-8100", "8443", "8888", "9000-9100"]
                     + [str(p) for p in sorted(RISKY_PORTS) if p > 1024])
CDN_MARKERS = (("server", "cloudflare"), ("server", "akamaighost"), ("server", "cloudfront"), ("via", "cloudfront"),
               ("x-amz-cf-id", ""), ("cf-ray", ""), ("x-akamai-transformed", ""), ("x-served-by", "cache-"),
               ("server", "sucuri"), ("x-sucuri-id", ""), ("server", "imperva"), ("x-cdn", ""))


def behind_cdn(headers: list[tuple[str, str]]) -> str | None:
    for name, needle in CDN_MARKERS:
        for k, v in headers:
            if k == name and needle in v.lower():
                return f"{k}: {v[:60]}"
    return None


# ---------------------------------------------------------------- parsing (pure)


def parse_ports_xml(xml_text: str) -> list[dict]:
    """Open TCP ports from nmap -oX output: [{port, service, product, version, extrainfo}]."""
    return _open_ports(ET.fromstring(xml_text))


def _open_ports(root) -> list[dict]:
    out = []
    for port in root.iter("port"):
        state = port.find("state")
        if port.get("protocol") != "tcp" or state is None or state.get("state") != "open":
            continue
        svc = port.find("service")
        out.append({
            "port": int(port.get("portid")),
            "service": (svc.get("name") if svc is not None else "") or "",
            "product": (svc.get("product") if svc is not None else "") or "",
            "version": (svc.get("version") if svc is not None else "") or "",
            "extrainfo": (svc.get("extrainfo") if svc is not None else "") or "",
            "tunnel": (svc.get("tunnel") if svc is not None else "") or "",
        })
    return out


def port_findings(host: str, ip: str, ports: list[dict], expected: set[int], private: bool = False) -> list[dict]:
    out = []
    reach = "the internal network" if private else "the internet"
    for p in ports:
        n = p["port"]
        if n in expected or n in WEB_PORTS and n not in RISKY_PORTS:
            continue
        banner = " ".join(x for x in (p["product"], p["version"], p["extrainfo"]) if x).strip()
        evidence = f"{ip}:{n}/tcp open  {p['service'] or '?'}" + (f"  ({banner})" if banner else "")
        where = f"{ip}:{n}/tcp" if host == ip else f"{host} ({ip}):{n}/tcp"
        if n in RISKY_PORTS:
            name, sev, why = RISKY_PORTS[n]
            title = f"{name} port {n} is open to {reach}"
            if private and sev in ("High", "Critical") and n not in (2375, 2379):
                sev = "Medium"  # reachable only from inside the network
        else:
            name, sev = (p["service"] or "unknown service"), "Low"
            why = f"An open port that may not need to be reachable from {reach}."
            title = f"Unexpected open port {n} ({name})"
        out.append(make_finding(
            severity=sev, title=title, file_path=where, line=None, snippet=evidence,
            description=f"{why} Detected service: {banner or p['service'] or 'unknown'}.",
            check="ports", scanner="nmap", rule_id=f"ports.{n}", cwe="CWE-668", owasp=A05,
            exploitation="Attackers scan the whole internet continuously; exposed management, database and "
                         "file-sharing ports are found within hours and attacked with brute force or known exploits.",
            recommendation="Close the port in the firewall / security group, or allow it only from specific "
                           "trusted IP ranges or a VPN. Bind internal services to private interfaces.",
        ))
    return out


WEAK_GRADES = {"C": "Medium", "D": "Medium", "E": "High", "F": "High"}


def parse_tls_xml(xml_text: str) -> dict:
    """ssl-enum-ciphers output -> {"protocols": {name: [ciphers]}, "least": grade, "warnings": [...],
    "weak": [(protocol, cipher, grade)]}."""
    root = ET.fromstring(xml_text)
    res = {"protocols": {}, "least": None, "warnings": [], "weak": []}
    script = next((s for s in root.iter("script") if s.get("id") == "ssl-enum-ciphers"), None)
    if script is None:
        return res
    for elem in script.findall("elem"):
        if elem.get("key") == "least strength":
            res["least"] = (elem.text or "").strip()
    for proto in script.findall("table"):
        pname = proto.get("key")
        ciphers = []
        for t in proto.findall("table"):
            if t.get("key") == "ciphers":
                for c in t.findall("table"):
                    name = next((e.text for e in c.findall("elem") if e.get("key") == "name"), "")
                    grade = next((e.text for e in c.findall("elem") if e.get("key") == "strength"), "")
                    ciphers.append(name)
                    if grade in WEAK_GRADES:
                        res["weak"].append((pname, name, grade))
            if t.get("key") == "warnings":
                res["warnings"] += [(e.text or "").strip() for e in t.findall("elem") if e.text]
        res["protocols"][pname] = ciphers
    res["warnings"] = sorted(set(res["warnings"]))
    return res


def tls_enum_findings(url: str, info: dict) -> list[dict]:
    out = []
    protos = set(info.get("protocols") or {})
    where = urlsplit(url).netloc
    listing = "\n".join(f"{p}: {len(c)} cipher(s)" for p, c in sorted((info.get("protocols") or {}).items()))
    old = sorted(p for p in protos if p in ("SSLv3", "TLSv1.0", "TLSv1.1"))
    if old:
        sev = "High" if "SSLv3" in old else "Medium"
        out.append(make_finding(
            severity=sev, title=f"Deprecated protocol(s) enabled: {', '.join(old)}", file_path=f"https://{where}",
            line=None, snippet=listing, check="tls", scanner="nmap", rule_id="tls.old-protocols", cwe="CWE-327",
            owasp=A02, description="The server still accepts deprecated SSL/TLS versions.",
            exploitation="Downgrade and protocol attacks (POODLE, BEAST) can let a network attacker decrypt traffic; "
                         "PCI DSS and most compliance standards forbid these versions.",
            recommendation="Allow only TLS 1.2 and TLS 1.3 on the server or load balancer "
                           "(e.g. AWS ELB policy ELBSecurityPolicy-TLS13-1-2-2021-06).",
        ))
    weak = info.get("weak") or []
    if weak or info.get("warnings"):
        worst = max((g for _, _, g in weak), default=info.get("least") or "C")
        sev = WEAK_GRADES.get(worst, "Medium")
        lines = [f"{p}  {c}  (grade {g})" for p, c, g in weak[:15]] + [f"warning: {w}" for w in info["warnings"][:10]]
        out.append(make_finding(
            severity=sev, title=f"Weak TLS ciphers accepted (least strength: {info.get('least') or worst})",
            file_path=f"https://{where}", line=None, snippet="\n".join(lines), check="tls", scanner="nmap",
            rule_id="tls.weak-ciphers", cwe="CWE-326", owasp=A02,
            description="The server accepts cipher suites that are weak or have known problems "
                        "(e.g. 3DES/SWEET32, RC4, CBC with SHA1, no forward secrecy).",
            exploitation="A network attacker may be able to recover parts of encrypted traffic or force a weak cipher.",
            recommendation="Disable weak cipher suites; prefer ECDHE with AES-GCM or ChaCha20-Poly1305.",
        ))
    return out


# ---------------------------------------------------------------- orchestration


def run_tls(targets, out_dir, home, budget, run_tool) -> tuple[list[dict], str]:
    findings, scanned = [], 0
    seen = set()
    for t in targets:
        p = urlsplit(t.url)
        if p.scheme != "https" or (p.netloc in seen):
            continue
        seen.add(p.netloc)
        port = p.port or 443
        out = os.path.join(out_dir, f"tls-{scanned}.xml")
        cmd = ["nmap", "-sT", "-Pn", "-n", "-p", str(port), "--script", "ssl-enum-ciphers",
               "--script-args", f"tls.servername={p.hostname}", "-oX", out, t.ip]
        run_tool(cmd, out_dir, home, min(budget(), 300))
        scanned += 1
        if os.path.exists(out):
            with open(out, encoding="utf-8", errors="replace") as fh:
                findings += tls_enum_findings(t.url, parse_tls_xml(fh.read()))
    if not scanned:
        return [], "No https:// targets"
    return findings, f"{len(findings)} issue(s) on {scanned} TLS endpoint(s)"


def run_ports(targets, out_dir, home, budget, run_tool) -> tuple[list[dict], str, list[str]]:
    findings, notes, scanned = [], [], 0
    by_ip: dict[str, tuple] = {}
    for t in targets:
        cdn = behind_cdn(t.resp.headers)
        host = urlsplit(t.url).hostname
        if cdn:
            notes.append(f"Port scan skipped for {host}: it is behind a CDN/WAF ({cdn}), so the scan would only "
                         "reach the CDN. Scan the origin server's address directly if you are allowed to.")
            continue
        p = urlsplit(t.url)
        by_ip.setdefault(t.ip, (host, set()))[1].add(p.port or (443 if p.scheme == "https" else 80))
    for ip, (host, expected) in by_ip.items():
        if budget() < 120:
            notes.append(f"Port scan of {host} skipped: time limit.")
            continue
        out = os.path.join(out_dir, f"ports-{scanned}.xml")
        cmd = ["nmap", "-sT", "-Pn", "-n", "-p", PORT_SPEC, "-sV", "--version-light", "-T3",
               "--max-retries", "1", "--host-timeout", f"{int(min(budget() - 60, 900))}s", "-oX", out, ip]
        run_tool(cmd, out_dir, home, min(budget(), 960))
        scanned += 1
        if os.path.exists(out):
            with open(out, encoding="utf-8", errors="replace") as fh:
                ports = parse_ports_xml(fh.read())
            findings += port_findings(host, ip, ports, expected)
            notes.append(f"Open TCP ports on {host} ({ip}): " + (", ".join(str(p["port"]) for p in ports) or "none"))
    detail = f"{len(findings)} issue(s) on {scanned} host(s)" if scanned else "No hosts scanned"
    return findings, detail, notes


# ---------------------------------------------------------------- Server / IP scans


def _by_ip(xml_text: str) -> dict[str, list[dict]]:
    """nmap XML with several hosts -> {ip: [open ports]}."""
    root = ET.fromstring(xml_text)
    out = {}
    for h in root.iter("host"):
        addr = next((a.get("addr") for a in h.iter("address") if a.get("addrtype") in ("ipv4", "ipv6")), None)
        if addr:
            out[addr] = _open_ports(h)
    return out


def _responsive(xml_text: str) -> set[str]:
    """IPs that answered on at least one port (open, or closed = TCP reset). All-filtered hosts are silent."""
    out = set()
    for h in ET.fromstring(xml_text).iter("host"):
        addr = next((a.get("addr") for a in h.iter("address") if a.get("addrtype") in ("ipv4", "ipv6")), None)
        states = [p.find("state").get("state") for p in h.iter("port") if p.find("state") is not None]
        states += [e.get("state") for e in h.iter("extraports")]
        if addr and any(s in ("open", "closed") for s in states):
            out.add(addr)
    return out


def _ports_from_spec(spec: str) -> list[int]:
    out = []
    for part in (spec or "").split(","):
        part = part.strip()
        if "-" in part:
            a, b = part.split("-", 1)
            if a.isdigit() and b.isdigit():
                out.extend(range(int(a), int(b) + 1))
        elif part.isdigit():
            out.append(int(part))
    return out


def port_ranges(ports) -> str:
    """[80, 8080, 8081, 8082] -> '80, 8080-8082'"""
    ports = sorted(set(ports))
    parts, i = [], 0
    while i < len(ports):
        j = i
        while j + 1 < len(ports) and ports[j + 1] == ports[j] + 1:
            j += 1
        parts.append(str(ports[i]) if i == j else f"{ports[i]}-{ports[j]}")
        i = j + 1
    return ", ".join(parts)


def _closed(xml_text: str) -> dict[str, dict]:
    """{ip: {"ports": [...known closed ports], "count": total closed}} from nmap XML."""
    out = {}
    for h in ET.fromstring(xml_text).iter("host"):
        addr = next((a.get("addr") for a in h.iter("address") if a.get("addrtype") in ("ipv4", "ipv6")), None)
        if not addr:
            continue
        ports, count = [], 0
        for p in h.iter("port"):
            st = p.find("state")
            if st is not None and st.get("state") == "closed":
                ports.append(int(p.get("portid")))
                count += 1
        for e in h.iter("extraports"):
            if e.get("state") != "closed":
                continue
            count += int(e.get("count") or 0)
            for r in e.iter("extrareasons"):
                ports.extend(_ports_from_spec(r.get("ports") or ""))
        if count:
            out[addr] = {"ports": sorted(set(ports)), "count": count}
    return out


def closed_port_finding(host: str, ip: str, closed: dict) -> dict:
    """Ports the firewall lets through from the internet while nothing listens on them (TCP reset)."""
    ports, count = closed["ports"], closed["count"]
    where = ip if host == ip else f"{host} ({ip})"
    listed = port_ranges(ports) if ports and len(ports) == count else ""
    if count > 200:
        title = f"No firewall filtering: {count} TCP ports answer from the internet"
        what = (f"{where} replied 'closed' on {count} TCP ports instead of ignoring them, so no network firewall "
                "(cloud security group / NSG) filters traffic to this server, or a rule allows everything.")
    else:
        title = f"{count} port(s) allowed through the firewall with no service running"
        what = (f"{where} replied 'closed' on {count} TCP port(s)" + (f" ({listed})" if listed else "")
                + ": the firewall lets this traffic in from the internet, but nothing is listening yet.")
    return make_finding(
        severity="Low", title=title, file_path=f"{where} ({listed or str(count) + ' ports'})/tcp", line=None,
        snippet=f"{ip}: {count} closed TCP port(s)" + (f": {listed}" if listed else ""),
        description=what + " Nothing is exposed today, which is why these ports have no other findings.",
        check="ports", scanner="nmap", rule_id="ports.firewall-allows-unused", cwe="CWE-668", owasp=A05,
        exploitation="Any service started on one of these ports later (a debug server, a database, a new "
                     "container) becomes reachable from the whole internet immediately, without anyone "
                     "changing the firewall.",
        recommendation="Remove these ports from the firewall rule (Azure NSG, AWS security group) and allow only "
                       "the ports that serve a public purpose, or limit them to trusted source IPs / a VPN.",
    )


SILENT = ("no response on any port: a firewall drops traffic from this scanner (e.g. an Azure NSG or AWS security "
          "group that allows only some source IPs) or the server is down. This is NOT a clean result: allow the "
          "scanner's public IP in the firewall and scan again")


def is_tls_port(p: dict) -> bool:
    return p.get("tunnel") == "ssl" or p["service"] in ("https", "ssl", "imaps", "pop3s", "smtps", "ldaps", "ftps") \
        or p["port"] in (443, 465, 636, 853, 993, 995, 8443)


def full_sweep_cmd(xml: str, timeout_s: int) -> list[str]:
    """Phase 1 of a full scan: which of all 65,535 TCP ports are open (no version detection)."""
    return ["nmap", "-sT", "-Pn", "-n", "-p-", "-T4", "--min-rate", "800", "--max-retries", "1",
            "--host-timeout", f"{timeout_s}s", "-oX", xml]


def run_host_ports(addresses, out_dir, home, budget, run_tool, full=False) -> tuple[list[dict], str, list[str], dict]:
    """addresses: [{"target", "ip", "private"}]. Returns (findings, detail, notes, {ip: open ports}).

    full=True sweeps all 65,535 TCP ports first, then reads service versions only on the open ones."""
    if budget() < 120:
        raise TimeoutError("not enough time left for the port scan")
    out = os.path.join(out_dir, "host-ports.xml")
    ips = [a["ip"] for a in addresses]
    six = [ip for ip in ips if ":" in ip]
    four = [ip for ip in ips if ":" not in ip]
    inventory: dict[str, list[dict]] = {}
    responded: set[str] = set()
    closed: dict[str, dict] = {}
    for fam, group in (("4", four), ("6", six)):
        if not group:
            continue
        xml = out.replace(".xml", f"-v{fam}.xml")
        spec = PORT_SPEC
        if full:
            sweep = out.replace(".xml", f"-v{fam}-all.xml")
            t = int(max(120, min(budget() - 300, 2700)))
            cmd = full_sweep_cmd(sweep, t) + (["-6"] if fam == "6" else [])
            run_tool(cmd + group, out_dir, home, min(budget(), t + 120))
            found_ports = set()
            if os.path.exists(sweep):
                with open(sweep, encoding="utf-8", errors="replace") as fh:
                    text = fh.read()
                responded |= _responsive(text)
                closed.update(_closed(text))
                for ports in _by_ip(text).values():
                    found_ports.update(p["port"] for p in ports)
            if not found_ports:
                continue
            spec = ",".join(str(p) for p in sorted(found_ports))
            if budget() < 90:
                raise TimeoutError("not enough time left to identify services on the open ports")
        cmd = ["nmap", "-sT", "-Pn", "-n", "-p", spec, "-sV", "--version-light", "-T4",
               "--max-retries", "1", "--host-timeout", f"{int(max(60, min(budget() - 60, 1800)))}s", "-oX", xml]
        if fam == "6":
            cmd.append("-6")
        run_tool(cmd + group, out_dir, home, min(budget(), 1860))
        if os.path.exists(xml):
            with open(xml, encoding="utf-8", errors="replace") as fh:
                text = fh.read()
            inventory.update(_by_ip(text))
            responded |= _responsive(text)
            if not full:
                closed.update(_closed(text))
    silent = [a for a in addresses if a["ip"] not in responded]
    if silent and len(silent) == len(addresses):
        raise RuntimeError(("No address answered: " if len(addresses) > 1 else f"{addresses[0]['ip']}: ") + SILENT + ".")
    findings, notes = [], []
    for a in addresses:
        ports = inventory.get(a["ip"], [])
        label = a["target"] if a["target"] == a["ip"] else f"{a['target']}"
        findings += port_findings(label, a["ip"], ports, set(), private=a["private"])
        services = ", ".join(f"{p['port']}/{p['service'] or '?'}"
                             + (f" ({' '.join(x for x in (p['product'], p['version']) if x)})"
                                if p["product"] else "") for p in ports)
        name = a["ip"] + (f" ({a['target']})" if a["target"] != a["ip"] else "")
        if a["ip"] not in responded:
            notes.append(f"{name}: {SILENT}.")
            continue
        notes.append(f"Open TCP ports on {name}: {services or 'none found'}")
        if closed.get(a["ip"]) and not a["private"]:
            findings.append(closed_port_finding(label, a["ip"], closed[a["ip"]]))
            c = closed[a["ip"]]
            shown = port_ranges(c["ports"]) if c["ports"] and len(c["ports"]) == c["count"] else f"{c['count']} ports"
            notes.append(f"Allowed through the firewall but nothing running on {name}: {shown}")
    up = sum(1 for a in addresses if inventory.get(a["ip"]))
    quiet = f"; {len(silent)} did not respond at all" if silent else ""
    scope = "all 65,535 TCP ports" if full else "~1,300 common TCP ports"
    return (findings, f"{len(findings)} issue(s); open ports on {up} of {len(addresses)} address(es) ({scope}){quiet}",
            notes, inventory)


def run_host_tls(addresses, inventory, out_dir, home, budget, run_tool) -> tuple[list[dict], str]:
    """TLS protocols/ciphers on every TLS port found (or 443 when the port scan was not run)."""
    findings, scanned = [], 0
    for i, a in enumerate(addresses):
        ports = inventory.get(a["ip"]) if inventory else None
        tls_ports = sorted({p["port"] for p in ports if is_tls_port(p)}) if ports is not None else [443]
        for port in tls_ports[:10]:
            if budget() < 60:
                return findings, f"{len(findings)} issue(s) on {scanned} TLS endpoint(s) (stopped at the time limit)"
            out = os.path.join(out_dir, f"host-tls-{i}-{port}.xml")
            cmd = ["nmap", "-sT", "-Pn", "-n", "-p", str(port), "--script", "ssl-enum-ciphers", "-oX", out]
            if ":" in a["ip"]:
                cmd.append("-6")
            if a["target"] != a["ip"] and "/" not in a["target"]:
                cmd += ["--script-args", f"tls.servername={a['target']}"]
            run_tool(cmd + [a["ip"]], out_dir, home, min(budget(), 300))
            if os.path.exists(out):
                with open(out, encoding="utf-8", errors="replace") as fh:
                    info = parse_tls_xml(fh.read())
                if info["protocols"]:
                    scanned += 1
                    host = f"[{a['ip']}]" if ":" in a["ip"] else a["ip"]
                    findings += tls_enum_findings(f"https://{host}:{port}", info)
    if not scanned:
        return [], "No TLS services found"
    return findings, f"{len(findings)} issue(s) on {scanned} TLS endpoint(s)"
